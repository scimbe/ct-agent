// What only the product has, `ct-agent expose --web` (gate G17, the provider side): tests
// that make no sense against the reference provider because they are about the agent's own
// command line, its journal and its listener.
//
//  1. a bundle changed after `expose init` is refused by `expose run`: exit 65, nothing bound;
//  2. a renewed browser grant belongs to its member: `expose revoke` ends the session and
//     refuses the renewed grant as well as the first one, also after a restart of the agent;
//  3. the entrance with a certificate speaks TLS 1.3 with X25519MLKEM768 and nothing else,
//     and a browser enrols through it;
//  4. `expose web <name> off` ends the running browser sessions;
//  5. the one-command form prints one invite code and the link a browser opens.
//
//   CT_WRAP_BUNDLE=... CT_WRAP_PROVIDER=... CT_WRAP_AGENT=... node --test agent.mjs
import test from 'node:test';
import assert from 'node:assert/strict';
import { execFile, execFileSync, spawn } from 'node:child_process';
import { cpSync, existsSync, mkdtempSync, readFileSync, readdirSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import tls from 'node:tls';
import vm from 'node:vm';
import { launch } from './harness.mjs';

const chromium = { launch: (options) => launch('chromium', options) };
import { freePort, here, startStack } from './lib.mjs';

const agent = process.env.CT_WRAP_AGENT;
const bundle = process.env.CT_WRAP_BUNDLE;
assert.ok(agent && bundle, 'CT_WRAP_AGENT and CT_WRAP_BUNDLE must be set (use run.sh)');
const manifest = JSON.parse(readFileSync(path.join(bundle, 'manifest.json'), 'utf8'));
const hex = (b) => Buffer.from(b).toString('hex');
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

for (const name of ['ct-wrap-wasm.js', 'ct-wrap.js']) {
  vm.runInThisContext(readFileSync(path.join(bundle, name), 'utf8'), { filename: name });
}
const CtWrap = globalThis.CtWrap;
await CtWrap.init({ wasm: readFileSync(path.join(bundle, 'ct-wrap.wasm')), sha256: manifest.files['ct-wrap.wasm'].sha256 });

// node's WebSocket sends no Origin; a browser always does, and the provider insists on it.
function withOrigin(origin) {
  const Plain = globalThis.WebSocket;
  globalThis.WebSocket = class extends Plain {
    constructor(url) {
      super(url, { headers: { Origin: origin } });
    }
  };
  return () => {
    globalThis.WebSocket = Plain;
  };
}

async function poll(what, check, timeoutMs = 15000) {
  const end = Date.now() + timeoutMs;
  for (;;) {
    const got = await check();
    if (got) return got;
    if (Date.now() > end) assert.fail(what);
    await sleep(100);
  }
}

// Redeem an invite code the way the shell does, with fresh keys.
async function enrol(stack) {
  const w = CtWrap.wasm;
  const get = async (what, init) => {
    const response = await fetch(stack.keysOrigin + '/.ct-wrap/' + what, init);
    assert.equal(response.status, 200, what + ': ' + (await response.clone().text()).slice(0, 200));
    return new Uint8Array(await response.arrayBuffer());
  };
  const invite = w.WrapInvite.parse(await stack.invite());
  const channel = invite.channelId();
  const descriptor = await get('channel');
  w.wrapVerifyDescriptor(channel, descriptor);
  const invitation = await get('invitation/' + hex(invite.seedCommit()));
  const identity = w.WrapIdentity.generate();
  const now = Math.floor(Date.now() / 1000);
  const request = invite.redeemRequest(identity, descriptor, invitation, now);
  const grant = await get('redeem', { method: 'POST', body: request });
  w.wrapVerifyGrant(identity, channel, descriptor, grant, now);
  return { identity, channel, descriptor, grant, request, commit: hex(invite.seedCommit()) };
}

test('a bundle changed after init is refused by `expose run`: exit 65, nothing bound', async (t) => {
  const work = mkdtempSync(path.join(tmpdir(), 'ct-wrap-agent-run-'));
  t.after(() => rmSync(work, { recursive: true, force: true }));
  const dir = path.join(work, 'bundle');
  cpSync(bundle, dir, { recursive: true });
  const key = path.join(work, 'release.pub');
  execFileSync(process.env.CT_WRAP_PROVIDER, ['--sign-bundle', dir, '--key-out', key]);
  const state = path.join(work, 'state');
  const env = { ...process.env, CT_AGENT_STATE_DIR: state };
  const port = await freePort();
  execFileSync(agent, ['expose', 'init', 'web', '--web', '127.0.0.1:9', '--web-listen', '127.0.0.1:' + port, '--web-bundle', dir, '--web-signed-by', key], { env, stdio: 'pipe' });

  const run = () =>
    new Promise((resolve) => {
      execFile(agent, ['expose', 'run', 'web'], { env, timeout: 20000 }, (error, _stdout, stderr) => resolve({ code: error ? error.code : 0, stderr }));
    });
  // The signed manifest names another worker than the one on disk now.
  writeFileSync(path.join(dir, 'sw.js'), Buffer.concat([readFileSync(path.join(dir, 'sw.js')), Buffer.from('\n// changed\n')]));
  let refused = await run();
  assert.equal(refused.code, 65, refused.stderr);
  assert.match(refused.stderr, /bundle refused: .*sw\.js is not the file the manifest names/);
  await assert.rejects(fetch('http://127.0.0.1:' + port + '/'), 'the entrance of the refused agent answers');
  assert.ok(!existsSync(path.join(state, 'wrap', 'expose', 'web', 'status.json')), 'the refused agent never ran');

  // The file is restored, the signature is not the pinned key's any more.
  cpSync(path.join(bundle, 'sw.js'), path.join(dir, 'sw.js'));
  execFileSync(process.env.CT_WRAP_PROVIDER, ['--sign-bundle', dir, '--key-out', path.join(work, 'other.pub')]);
  refused = await run();
  assert.equal(refused.code, 65, refused.stderr);
  assert.match(refused.stderr, /manifest signature rejected: does not verify with the pinned key/);
  await assert.rejects(fetch('http://127.0.0.1:' + port + '/'));
});

test('a renewed grant belongs to its member: revoking the member ends the session and refuses every grant it ever got', async () => {
  const stack = await startStack({ grantSecs: 12 });
  const restore = withOrigin(stack.keysOrigin);
  try {
    const w = CtWrap.wasm;
    const member = await enrol(stack);
    const bystander = await enrol(stack);
    const url = 'ws://' + stack.keysHost + '/.ct-wrap/ws';
    const first = w.wrapGrantClaims(member.grant).expiresAt;
    assert.ok(first - Date.now() / 1000 <= 13, 'what the browser holds is short-lived, whatever the invitation said');

    const session = await CtWrap.Channel.connect(url, member.grant, member);
    // Asked again at once, the member gets the grant it has: no signature per request.
    assert.deepEqual(await session.renewGrant(member), member.grant);
    // A quarter of the lifetime later a renewal is a new grant.
    await sleep(4000);
    const renewed = await session.renewGrant(member);
    assert.notDeepEqual(renewed, member.grant);
    assert.ok(w.wrapGrantClaims(renewed).expiresAt > first, 'the renewed grant expires later');
    // It opens a session of its own, and the journal knows whose it is.
    const second = await CtWrap.Channel.connect(url, renewed, member);
    assert.ok(second.alive);
    const other = await CtWrap.Channel.connect(url, bystander.grant, bystander);

    await stack.revokeMember(member.commit);
    await poll('the sessions of the revoked member end', () => !session.alive && !second.alive, 5000);
    for (const [what, grant] of [['the first grant', member.grant], ['the renewed grant', renewed]]) {
      await assert.rejects(CtWrap.Channel.connect(url, grant, member), (e) => e.code === 'handshake_failed' || e.code === 'pq_refused', what + ' of a revoked member opens no session');
    }
    // The other member is untouched: its session lives and renews.
    assert.ok(other.alive);
    await other.renewGrant(bystander);
    // The redemption cannot be replayed into a fresh grant either.
    const replay = await fetch(stack.keysOrigin + '/.ct-wrap/redeem', { method: 'POST', body: member.request });
    assert.equal(replay.status, 403, 'a revoked member replays its redemption');
    assert.equal((await fetch(stack.keysOrigin + '/.ct-wrap/redeem', { method: 'POST', body: bystander.request })).status, 200);
    assert.equal((await stack.sessions()).length, 3);

    // After a restart the journal is all the agent knows: the renewed grant is still refused.
    await stack.restart();
    await assert.rejects(CtWrap.Channel.connect(url, renewed, member), (e) => e.code === 'handshake_failed' || e.code === 'pq_refused', 'the renewed grant after a restart');
    const again = await CtWrap.Channel.connect(url, bystander.grant, bystander);
    assert.ok(again.alive, 'a member in good standing gets a session after the restart');
    again.close();
  } finally {
    restore();
    stack.stop();
  }
});

test('with a certificate the entrance speaks TLS 1.3 with X25519MLKEM768 only, and a browser enrols through it', async (t) => {
  const work = mkdtempSync(path.join(tmpdir(), 'ct-wrap-agent-tls-'));
  t.after(() => rmSync(work, { recursive: true, force: true }));
  const [cert, key] = [path.join(work, 'cert.pem'), path.join(work, 'key.pem')];
  execFileSync('openssl', ['req', '-x509', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:P-256', '-nodes', '-days', '2', '-subj', '/CN=app.t.localhost',
    '-addext', 'subjectAltName=DNS:app.t.localhost,DNS:app-keys.t.localhost,IP:127.0.0.1', '-keyout', key, '-out', cert], { stdio: 'pipe' });
  const stack = await startStack({ tls: { cert, key } });
  const browser = await chromium.launch({ args: ['--ignore-certificate-errors'] });
  t.after(async () => {
    await browser.close();
    stack.stop();
  });
  assert.match(stack.origin, /^https:/);
  const port = Number(new URL(stack.origin).port);
  const handshake = (options) =>
    new Promise((resolve) => {
      const socket = tls.connect({ host: '127.0.0.1', port, rejectUnauthorized: false, ...options }, () => {
        const got = { ok: true, protocol: socket.getProtocol(), group: (socket.getEphemeralKeyInfo() || {}).name || null };
        socket.destroy();
        resolve(got);
      });
      socket.on('error', (e) => resolve({ ok: false, error: e.code || e.message }));
    });
  const hybrid = await handshake({ ecdhCurve: 'X25519MLKEM768' });
  assert.equal(hybrid.ok, true, JSON.stringify(hybrid));
  assert.equal(hybrid.protocol, 'TLSv1.3');
  // A client that offers only a classical group, or only TLS 1.2, gets no connection.
  assert.equal((await handshake({ ecdhCurve: 'X25519' })).ok, false, 'X25519 alone was accepted');
  assert.equal((await handshake({ ecdhCurve: 'P-256:P-384' })).ok, false, 'NIST curves alone were accepted');
  assert.equal((await handshake({ maxVersion: 'TLSv1.2' })).ok, false, 'TLS 1.2 was accepted');

  const page = await (await browser.newContext({ ignoreHTTPSErrors: true })).newPage();
  await page.goto(stack.origin + '/#' + (await stack.invite()));
  await page.waitForURL(stack.origin + '/login');
  assert.equal(await page.title(), 'Login');
  assert.equal((await stack.sessions()).length, 1);
  assert.ok(stack.events().some((e) => e.kind === 'pq_e2e_established' && e.path === 'web' && e.hop_key_exchange === 'X25519MLKEM768'), 'the event names the hop');
});

test('`expose web off` ends the running browser sessions; `on` takes new members again', async (t) => {
  const stack = await startStack();
  const restore = withOrigin(stack.keysOrigin);
  t.after(() => {
    restore();
    stack.stop();
  });
  const member = await enrol(stack);
  const url = 'ws://' + stack.keysHost + '/.ct-wrap/ws';
  const session = await CtWrap.Channel.connect(url, member.grant, member);
  await stack.kill();
  await poll('the session ends after the kill switch', () => !session.alive, 5000);
  assert.match(stack.log.join(''), /browser session of member [0-9a-f]{16} ended \(switched off\)/);
  await assert.rejects(CtWrap.Channel.connect(url, member.grant, member), (e) => e.code === 'connect_failed');
  for (const what of ['channel', 'redeem', 'invitation/' + '0'.repeat(64)]) {
    const response = await fetch(stack.keysOrigin + '/.ct-wrap/' + what, { method: what === 'redeem' ? 'POST' : 'GET', body: what === 'redeem' ? 'x' : undefined });
    assert.equal(response.status, 503, what);
    assert.equal(response.headers.get('clear-site-data'), '"storage"');
  }
  assert.match(await stack.show(), /state\s+off/);
  await stack.unkill();
  assert.match(await stack.show(), /state\s+on/);
  const back = await CtWrap.Channel.connect(url, member.grant, member);
  assert.ok(back.alive);
  back.close();
});

test('one command for the provider: `expose --web` creates the channel, serves it and prints one invite code and the link', async (t) => {
  const state = mkdtempSync(path.join(tmpdir(), 'ct-wrap-agent-quick-'));
  const env = { ...process.env, CT_AGENT_STATE_DIR: state };
  const [appPort, port] = [await freePort(), await freePort()];
  const app = spawn('python3', [path.join(here, 'webapp', 'app.py'), String(appPort)], { stdio: 'ignore' });
  const origin = 'http://app.t.localhost:' + port;
  const keysOrigin = 'http://app-keys.t.localhost:' + port;
  const child = spawn(agent, ['expose', '--web', String(appPort), '--web-listen', '127.0.0.1:' + port, '--web-origin', origin, '--web-bundle', bundle], { env, stdio: ['ignore', 'pipe', 'pipe'] });
  let [out, err] = ['', ''];
  child.stdout.on('data', (c) => (out += c));
  child.stderr.on('data', (c) => (err += c));
  const exited = new Promise((resolve) => child.on('close', resolve));
  t.after(() => {
    app.kill('SIGKILL');
    child.kill('SIGKILL');
    rmSync(state, { recursive: true, force: true });
  });
  await poll('the invite code on standard output: ' + err, () => /\n$/.test(out));
  assert.match(out, /^ctw1-\S+\n$/, 'standard output carries the code and nothing else');
  assert.ok(err.includes('the member opens once, in a browser:  ' + origin + '/.ct-wrap/invite#<code>'), err);
  assert.match(err, /PolyForm Noncommercial[\s\S]*LICENSE-COMMERCIAL\.md/, 'the licence notice is shown when it starts');
  assert.equal((await fetch(keysOrigin + '/.ct-wrap/channel')).status, 200);
  assert.equal((await fetch(origin + '/.ct-wrap/channel')).status, 404, 'the application\'s host does not serve the provider\'s calls');
  assert.equal((await fetch(origin + '/api/whoami')).status, 503, 'nothing of the application outside the tunnel');
  const browser = await chromium.launch();
  try {
    const page = await (await browser.newContext()).newPage();
    await page.goto(origin + '/.ct-wrap/invite#' + out.trim());
    await page.waitForURL(origin + '/login');
    assert.equal(await page.title(), 'Login');
  } finally {
    await browser.close();
  }
  child.kill('SIGTERM');
  assert.equal(await exited, 0, err);
  // Removal leaves nothing of the channel behind.
  execFileSync(agent, ['expose', 'remove', 'web' + appPort, '--yes'], { env, stdio: 'pipe' });
  const left = existsSync(state) ? readdirSync(state) : [];
  assert.deepEqual(left, [], 'the state directory is empty or gone after `expose remove`: ' + left);
});
