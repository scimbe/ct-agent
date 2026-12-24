// Interoperability of the shipped bundle with the native implementation (gate G2 for the
// browser side), in node:
//
//  1. the wasm module of the bundle reproduces the pinned vectors of ct-e2e/1 byte for byte
//     (fixtures/ct_e2e1_vectors.txt, copied unchanged from CADS-Tunnel
//     crates/common/tests/fixtures/, where the native code is pinned against the same file).
//     Both ends of each vector run inside the wasm module: wasm<->wasm equals native<->native;
//  2. a live session of the SDK against the native responder (the reference provider) ends
//     with the same handshake hash on both sides and carries HTTP through a forward stream;
//  3. the native responder refuses a member it does not know, and the SDK refuses a provider
//     that is not the one the channel id names.
//
//   CT_WRAP_BUNDLE=... CT_WRAP_PROVIDER=... node --test interop.mjs
import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { createHash } from 'node:crypto';
import path from 'node:path';
import vm from 'node:vm';
import { here, startStack } from './lib.mjs';

const bundle = process.env.CT_WRAP_BUNDLE;
const manifest = JSON.parse(readFileSync(path.join(bundle, 'manifest.json'), 'utf8'));
const unhex = (s) => Uint8Array.from(Buffer.from(s, 'hex'));
const hex = (b) => Buffer.from(b).toString('hex');

// The bundle's own files, loaded the way a page loads them: two classic scripts.
for (const name of ['ct-wrap-wasm.js', 'ct-wrap.js']) {
  const source = readFileSync(path.join(bundle, name));
  assert.equal(createHash('sha256').update(source).digest('hex'), manifest.files[name].sha256, name + ' matches the manifest');
  vm.runInThisContext(source.toString('utf8'), { filename: name });
}
const wasmBytes = readFileSync(path.join(bundle, 'ct-wrap.wasm'));
const CtWrap = globalThis.CtWrap;

test('a wasm module with another hash is not instantiated', async () => {
  const changed = Uint8Array.from(wasmBytes);
  changed[changed.length - 1] ^= 1;
  await assert.rejects(CtWrap.init({ wasm: changed, sha256: manifest.files['ct-wrap.wasm'].sha256 }), (e) => e.code === 'integrity');
  await assert.rejects(CtWrap.init({ wasm: wasmBytes }), (e) => e.code === 'bad_argument');
  assert.throws(() => CtWrap.wasm, (e) => e.code === 'not_loaded');
});

test('the bundle reproduces the pinned ct-e2e/1 vectors byte for byte', async () => {
  await CtWrap.init({ wasm: wasmBytes, sha256: manifest.files['ct-wrap.wasm'].sha256 });
  const fixture = {};
  for (const line of readFileSync(path.join(here, 'fixtures', 'ct_e2e1_vectors.txt'), 'utf8').split('\n')) {
    if (!line || line.startsWith('#')) continue;
    const i = line.indexOf('=');
    fixture[line.slice(0, i)] = line.slice(i + 1);
  }
  let compared = 0;
  for (const v of ['v1', 'v2', 'v3']) {
    const out = CtWrap.wasm.wrapE2eVector(
      unhex(fixture['in.channel']),
      unhex(fixture[v + '.in.initiator_rng_chacha20_seed']),
      unhex(fixture[v + '.in.responder_rng_chacha20_seed']),
      unhex(fixture['in.initiator_noise_private']),
      unhex(fixture['in.initiator_mlkem_seed']),
      unhex(fixture['in.responder_noise_private']),
      unhex(fixture['in.responder_mlkem_seed']),
      unhex(fixture[v + '.in.payload1']),
      unhex(fixture[v + '.in.payload2']),
    );
    const got = {
      msg1: out.msg1, msg2: out.msg2, confirmation: out.confirmation, handshake_hash: out.handshakeHash,
      transport_i2r: out.transportI2R, transport_r2i: out.transportR2I, transcript_sha256: out.transcriptSha256,
    };
    for (const [name, bytes] of Object.entries(got)) {
      assert.equal(hex(bytes), fixture[v + '.out.' + name], v + '.out.' + name);
      compared++;
    }
  }
  assert.equal(compared, 21);
  // Another seed is another transcript: the comparison above is not vacuous.
  const other = CtWrap.wasm.wrapE2eVector(
    unhex(fixture['in.channel']), new Uint8Array(32).fill(1), unhex(fixture['v1.in.responder_rng_chacha20_seed']),
    unhex(fixture['in.initiator_noise_private']), unhex(fixture['in.initiator_mlkem_seed']),
    unhex(fixture['in.responder_noise_private']), unhex(fixture['in.responder_mlkem_seed']), new Uint8Array(0), new Uint8Array(0));
  assert.notEqual(hex(other.transcriptSha256), fixture['v1.out.transcript_sha256']);
});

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

async function redeem(stack, w) {
  const get = async (what, init) => {
    const response = await fetch(stack.keysOrigin + '/.ct-wrap/' + what, init);
    assert.equal(response.status, 200, what);
    return new Uint8Array(await response.arrayBuffer());
  };
  const invite = w.WrapInvite.parse(await stack.invite());
  const channel = invite.channelId();
  assert.equal(hex(channel), stack.channel);
  const descriptor = await get('channel');
  w.wrapVerifyDescriptor(channel, descriptor);
  const invitation = await get('invitation/' + hex(invite.seedCommit()));
  const identity = w.WrapIdentity.generate();
  const now = Math.floor(Date.now() / 1000);
  const request = invite.redeemRequest(identity, descriptor, invitation, now);
  const grant = await get('redeem', { method: 'POST', body: request });
  w.wrapVerifyGrant(identity, channel, descriptor, grant, now);
  // One code is one grant: the same request again returns the same grant, other keys nothing.
  assert.deepEqual(await get('redeem', { method: 'POST', body: request }), grant);
  const thief = w.WrapIdentity.generate();
  const again = await fetch(stack.keysOrigin + '/.ct-wrap/redeem', { method: 'POST', body: invite.redeemRequest(thief, descriptor, invitation, now) });
  assert.equal(again.status, 403, 'a used code does not issue a grant for other keys');
  return { identity, channel, descriptor, grant };
}

test('a live session against the native responder: same handshake hash, HTTP through a stream', async () => {
  const stack = await startStack();
  const restore = withOrigin(stack.keysOrigin);
  try {
    const w = CtWrap.wasm;
    const member = await redeem(stack, w);
    const url = 'ws://' + stack.keysHost + '/.ct-wrap/ws';
    const session = await CtWrap.Channel.connect(url, member.grant, member);
    const ours = hex(session.handshakeHash);
    assert.deepEqual(await stack.sessions(), [ours], 'the native side derived the same handshake hash');

    const answer = await session.request({ method: 'GET', target: '/login', host: 'app.test', headers: [['Accept', 'text/html']] });
    assert.equal(answer.status, 200);
    const cookie = answer.headers.find(([n]) => n.toLowerCase() === 'set-cookie');
    assert.match(cookie[1], /^csrftoken=/);
    const text = await new Response(answer.body).text();
    assert.match(text, /<h1>Login<\/h1>/);

    // A second exchange on the same session, with a large request head.
    const big = await session.request({ method: 'GET', target: '/headers', host: 'app.test', headers: [['X-Test', 'a'.repeat(1000)]] });
    assert.equal(JSON.parse(await new Response(big.body).text())['x-test'].length, 1000);
    assert.equal(session.openStreams, 0, 'finished exchanges leave no stream behind');

    // An unknown service is refused by the accept side, the session lives on.
    const stream = session.open('ssh');
    await assert.rejects(stream.readable.getReader().read(), (e) => e.code === 'stream_reset');
    assert.ok(session.alive);

    // A fresh grant over the session; it verifies for this member's keys.
    const renewed = await session.renewGrant(member);
    assert.equal(renewed.length, member.grant.length);
    assert.ok(w.wrapGrantClaims(renewed).expiresAt >= w.wrapGrantClaims(member.grant).expiresAt);

    // Membership ended: no renewal, and no new session with the old grant.
    await stack.revoke();
    // The reference provider refuses on the stream. The product does that and also ends the
    // member's session; which of the two the member sees first is not defined, that the
    // session is gone within the deadline of a revocation is.
    const product = !!process.env.CT_WRAP_AGENT;
    await assert.rejects(session.renewGrant(member), (e) => e.code === 'stream_reset' || (product && e.code === 'closed'));
    if (product) {
      const deadline = Date.now() + 3000;
      while (session.alive && Date.now() < deadline) await new Promise((r) => setTimeout(r, 50));
      assert.ok(!session.alive, 'a revocation ends the session of the member');
    }
    session.close();
    await assert.rejects(CtWrap.Channel.connect(url, member.grant, member), (e) => e.code === 'handshake_failed' || e.code === 'pq_refused', 'a revoked member gets no session');
  } finally {
    restore();
    stack.stop();
  }
});

test('a request that is given up before its head has arrived ends its stream and the connection to the application', async () => {
  const stack = await startStack();
  const restore = withOrigin(stack.keysOrigin);
  try {
    const member = await redeem(stack, CtWrap.wasm);
    const session = await CtWrap.Channel.connect('ws://' + stack.keysHost + '/.ct-wrap/ws', member.grant, member);
    const get = (target, signal) => session.request({ method: 'GET', target, host: 'app.test', headers: [], signal });
    const waiting = async () => Number(await new Response((await get('/slowhead-waiting')).body).text());
    const until = async (n) => {
      const end = Date.now() + 5000;
      let last;
      while ((last = await waiting()) !== n && Date.now() < end) await new Promise((r) => setTimeout(r, 50));
      return last;
    };
    const stop = new AbortController();
    const requests = Array.from({ length: 5 }, () => get('/slowhead?s=30', stop.signal));
    requests.forEach((r) => r.catch(() => {}));
    assert.equal(await until(5), 5, 'the application works on all of them');
    assert.equal(session.openStreams, 5);
    stop.abort();
    for (const r of requests) await assert.rejects(r, (e) => e.code === 'aborted');
    assert.equal(session.openStreams, 0, 'no stream is left');
    assert.equal(await until(0), 0, 'the application is not kept waiting for a reader that has gone');
    await assert.rejects(get('/login', stop.signal), (e) => e.code === 'aborted', 'a signal that is aborted already sends nothing');
    assert.ok(session.alive);
    session.close();
  } finally {
    restore();
    stack.stop();
  }
});

test('streams that are reset while their answer is on its way do not use up the window of the session', async () => {
  const stack = await startStack();
  const restore = withOrigin(stack.keysOrigin);
  try {
    const member = await redeem(stack, CtWrap.wasm);
    const session = await CtWrap.Channel.connect('ws://' + stack.keysHost + '/.ct-wrap/ws', member.grant, member);
    const WINDOW = 256 * 1024;
    const CHUNK = 16 * 1024;
    const text = (s) => new TextEncoder().encode(s);
    const ws = session._ws;
    const receive = ws.onmessage;
    let sent = 0;
    let at = 0;
    const count = (event) => {
      sent += event.data.byteLength;
      at = Date.now();
    };
    // Four big answers, and nothing that acknowledges them leaves this side (`held`): the provider sends as much as
    // the window allows, and stops with every one of them waiting for more. Returns how much that was.
    let held = null;
    ws.send = (bytes) => (held ? held.push(bytes.slice()) : WebSocket.prototype.send.call(ws, bytes));
    const fill = async () => {
      const streams = Array.from({ length: 4 }, () => session.open('web'));
      for (const stream of streams) await stream.write(text('GET /plain?n=2000000 HTTP/1.1\r\nHost: app.test\r\n\r\n'));
      held = [];
      sent = 0;
      at = Date.now();
      while (Date.now() - at < 1500) await new Promise((r) => setTimeout(r, 50));
      return { streams, sent };
    };
    ws.onmessage = (event) => {
      count(event);
      receive(event);
    };
    // (the product keeps a quarter of it for the first bytes of further streams)
    const first = await fill();
    assert.ok(first.sent > WINDOW / 2, 'the provider sends ' + first.sent + ' bytes ahead, the window is ' + WINDOW);
    // Now in one piece: the acknowledgement, work for the provider, the resets. What the acknowledgement lets it take
    // from the application is there while it still works, and for nobody when it comes to the resets.
    const busy = session.open('web');
    await busy.write(text('POST /login HTTP/1.1\r\nHost: app.test\r\nContent-Length: 1000000\r\n\r\n'));
    await busy.write(new Uint8Array(WINDOW / 2));
    for (const stream of [...first.streams, busy]) stream.reset();
    const burst = Buffer.concat(held);
    held = null;
    ws.send(burst);
    await new Promise((r) => setTimeout(r, 1000));
    const second = await fill();
    // (a rest too small for the next chunk stays unused, in each of the product's two parts)
    assert.ok(second.sent > first.sent - 2 * CHUNK, 'after the resets the provider sends ' + second.sent + ' bytes ahead, before ' + first.sent);
    session.close();
  } finally {
    restore();
    stack.stop();
  }
});

test('the SDK refuses what does not belong to the channel', async () => {
  const stack = await startStack();
  const other = await startStack();
  const restore = withOrigin(stack.keysOrigin);
  try {
    const w = CtWrap.wasm;
    const member = await redeem(stack, w);
    const url = 'ws://' + stack.keysHost + '/.ct-wrap/ws';

    // Another provider's descriptor under this channel's id: refused before any byte is sent.
    const foreign = new Uint8Array(await (await fetch(other.keysOrigin + '/.ct-wrap/channel')).arrayBuffer());
    await assert.rejects(CtWrap.Channel.connect(url, member.grant, { ...member, descriptor: foreign }), (e) => e.code === 'channel_id_mismatch');
    // Another member's grant with this identity.
    const second = await redeem(stack, w);
    await assert.rejects(CtWrap.Channel.connect(url, second.grant, member), (e) => e.code === 'grant_invalid');
    // A member the responder does not know (its grant is from another provider): the native
    // side refuses, no session.
    restore();
    const undo = withOrigin(other.keysOrigin);
    const stranger = await redeem(other, w);
    undo();
    const again = withOrigin(stack.keysOrigin);
    await assert.rejects(
      CtWrap.Channel.connect(url, stranger.grant, { identity: stranger.identity, descriptor: member.descriptor, channel: member.channel }),
      (e) => e.code === 'grant_invalid',
    );
    // A foreign origin does not get the tunnel socket at all.
    again();
    const evil = withOrigin('http://evil.test');
    await assert.rejects(CtWrap.Channel.connect(url, member.grant, member), (e) => e.code === 'connect_failed');
    evil();
    assert.deepEqual(await stack.sessions(), [], 'none of this produced a session on the native side');
  } finally {
    stack.stop();
    other.stop();
  }
});
