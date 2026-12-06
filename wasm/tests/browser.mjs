// Browser test of the ct-wrap shell (gate G17): Chromium, driven by Playwright, uses an
// unchanged web application (webapp/app.py) through the shell and the service worker. The
// provider side is the reference provider (../shell/examples/reference_provider.rs): the
// production delivery and the production responder. The provider never answers a request for
// the application outside the tunnel, so every page and every byte of the application seen
// here came through a forward stream of a ct-e2e/1 session.
//
//   CT_WRAP_BUNDLE=... CT_WRAP_PROVIDER=... node --test browser.mjs
import test from 'node:test';
import assert from 'node:assert/strict';
import { createHash, randomBytes } from 'node:crypto';
import { execFileSync } from 'node:child_process';
import { cpSync, mkdtempSync, readFileSync, rmSync, unlinkSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { chromium } from 'playwright-core';
import { pattern, startStack, websocketPayloads } from './lib.mjs';

const sha256 = (bytes) => createHash('sha256').update(bytes).digest('hex');
const GRANT_SECS = 24;

const inPage = {
  status: () =>
    new Promise((resolve, reject) => {
      const channel = new MessageChannel();
      channel.port1.onmessage = (event) => resolve(event.data);
      setTimeout(() => reject(new Error('the worker did not answer')), 15000);
      navigator.serviceWorker.controller.postMessage({ type: 'ct-wrap-status', connect: true }, [channel.port2]);
    }),
  registrations: async () => (await navigator.serviceWorker.getRegistrations()).length,
  databases: async () => (await indexedDB.databases()).map((d) => d.name),
  json: async (url) => (await fetch(url)).json(),
};

async function poll(what, check, timeoutMs = 20000) {
  const end = Date.now() + timeoutMs;
  let last;
  for (;;) {
    try {
      last = await check();
      if (last) return last;
    } catch (e) {
      last = e; // a navigation in progress
    }
    if (Date.now() > end) assert.fail(what + ' (last: ' + String(last) + ')');
    await new Promise((r) => setTimeout(r, 200));
  }
}

test('an unchanged web application through the shell', async (t) => {
  const stack = await startStack({ scriptCookies: true, grantSecs: GRANT_SECS });
  const browser = await chromium.launch();
  const context = await browser.newContext();
  const page = await context.newPage();
  const consoleErrors = [];
  page.on('console', (m) => m.type() === 'error' && consoleErrors.push(m.text()));
  t.after(async () => {
    await browser.close();
    stack.stop();
  });
  let enrolledAt = 0;
  let firstExpiry = 0;

  await t.test('without an invitation there is the shell and nothing of the application', async () => {
    await page.goto(stack.origin + '/');
    await page.waitForSelector('html[data-ct-wrap=invite]');
    assert.equal(await page.title(), 'Protected connection');
    // Outside the tunnel the provider answers no request for the application.
    for (const [what, init] of [['/api/whoami', {}], ['/login', { method: 'POST', body: 'x' }], ['/app.js', {}]]) {
      assert.equal((await fetch(stack.origin + what, init)).status, 503, what);
    }
    assert.deepEqual(await stack.sessions(), []);
  });

  await t.test('an invite code in the fragment sets the browser up; the application loads through the tunnel', async () => {
    const code = await stack.invite();
    enrolledAt = Date.now();
    await page.goto(stack.origin + '/#' + code);
    // The application redirects its start page to its login page: a navigation redirect
    // that came out of the tunnel.
    await page.waitForURL(stack.origin + '/login');
    assert.equal(await page.title(), 'Login');
    assert.equal(await page.evaluate(() => location.hash), '', 'the code is gone from the address');
    const status = await page.evaluate(inPage.status);
    assert.equal(status.enrolled && status.connected, true);
    assert.equal(status.build, stack.build);
    firstExpiry = status.grantExpiresAt;
    assert.ok(firstExpiry - enrolledAt / 1000 <= GRANT_SECS + 1, 'the browser grant is short-lived');
    assert.ok((await stack.sessions()).includes(status.handshakeHash), 'browser and native side hold the same handshake hash');
  });

  await t.test('cookie login: form post, 303, HttpOnly session cookie stays inside the tunnel', async () => {
    await page.fill('input[name=user]', 'alice');
    await page.fill('input[name=password]', 'correct horse');
    await page.click('#go');
    await page.waitForURL(stack.origin + '/');
    assert.equal(await page.textContent('#user'), 'alice');
    // A script of the application, and its fetch(), came through too.
    await page.waitForFunction(() => document.getElementById('who').textContent === 'alice');
    const who = await page.evaluate(inPage.json, '/api/whoami');
    assert.match(who.cookie, /sid=[0-9a-f]{32}/);
    assert.match(who.cookie, /csrftoken=[0-9a-f]{32}/);
    assert.equal(who.host, stack.host);
    const visible = await page.evaluate(() => document.cookie);
    assert.match(visible, /csrftoken=/, 'a cookie that is not HttpOnly is visible to the application\'s scripts');
    assert.doesNotMatch(visible, /sid=/);
    const real = (await context.cookies()).map((c) => c.name);
    assert.ok(!real.includes('sid'), 'the session cookie exists only in the worker\'s jar: ' + real);
  });

  await t.test('server-sent events stream through', async () => {
    await page.waitForFunction(() => /^([3-9]|\d\d)/.test(document.getElementById('ticks').textContent), null, { timeout: 15000 });
  });

  await t.test('POST with a 1.5 MiB body, CSRF header from a script-visible cookie', async () => {
    const body = pattern(1572864);
    const answer = await page.evaluate(async (n) => {
      const data = new Uint8Array(n);
      for (let i = 0; i < n; i++) data[i] = ((i % 4096) * 7 + 3) % 251;
      const csrf = /csrftoken=([0-9a-f]+)/.exec(document.cookie)[1];
      const response = await fetch('/api/echo', { method: 'POST', headers: { 'X-CSRF': csrf, 'Content-Type': 'application/x-thing' }, body: data });
      return { status: response.status, doc: await response.json() };
    }, body.length);
    assert.equal(answer.status, 200);
    assert.deepEqual(answer.doc, { len: body.length, sha256: sha256(body), type: 'application/x-thing', origin: stack.origin });
  });

  await t.test('multipart upload of 3 MiB and the redirect after it', async () => {
    const file = Buffer.from(pattern(3 * 1024 * 1024));
    await page.setInputFiles('#file', { name: 'blob.bin', mimeType: 'application/octet-stream', buffer: file });
    await page.click('#send');
    await page.waitForURL(/\/uploaded\?/);
    assert.equal(await page.textContent('#result'), sha256(file) + ' ' + file.length);
    await page.goto(stack.origin + '/');
  });

  await t.test('download of 5 MB, chunked and unframed answers, redirects, HEAD, 404', async () => {
    const got = await page.evaluate(async () => {
      const hex = (b) => Array.from(new Uint8Array(b), (x) => x.toString(16).padStart(2, '0')).join('');
      const down = await fetch('/download?n=5000000');
      const bytes = await down.arrayBuffer();
      const chunked = await (await fetch('/chunked')).text();
      const unframed = await (await fetch('/until-close')).text();
      const redirected = await (await fetch('/redirect/3')).json();
      const head = await fetch('/download?n=1234', { method: 'HEAD' });
      const missing = await fetch('/nothing-here');
      return {
        len: bytes.byteLength, sha: hex(await crypto.subtle.digest('SHA-256', bytes)), disposition: down.headers.get('content-disposition'),
        chunked, unframed, redirected: redirected.user, headLength: head.headers.get('content-length'), headBody: (await head.arrayBuffer()).byteLength,
        missing: missing.status,
      };
    });
    assert.equal(got.len, 5000000);
    assert.equal(got.sha, sha256(pattern(5000000)));
    assert.equal(got.disposition, 'attachment; filename="blob.bin"');
    assert.equal(got.chunked, Array.from({ length: 20 }, (_, i) => 'part ' + i + ';').join(''));
    assert.equal(got.unframed, 'no length, ends with the connection');
    assert.equal(got.redirected, 'alice');
    assert.deepEqual([got.headLength, got.headBody, got.missing], ['1234', 0, 404]);
  });

  await t.test('a cookie set by a page script reaches the application', async () => {
    await page.evaluate(() => {
      document.cookie = 'pref=dark; path=/';
    });
    const who = await page.evaluate(inPage.json, '/api/whoami');
    assert.match(who.cookie, /pref=dark/);
    assert.match(who.cookie, /sid=/);
  });

  await t.test('the worker is stopped: keys, grant and cookies come back from sealed storage', async () => {
    const before = (await stack.sessions()).length;
    const cdp = await context.newCDPSession(page);
    await cdp.send('ServiceWorker.enable');
    await cdp.send('ServiceWorker.stopAllWorkers');
    const who = await page.evaluate(inPage.json, '/api/whoami');
    assert.equal(who.user, 'alice', 'still logged in after the restart');
    assert.ok((await stack.sessions()).length > before, 'the restarted worker built a new session');
    // What is stored is sealed: no key material in the clear in IndexedDB.
    const stored = await page.evaluate(async () => {
      const db = await new Promise((resolve) => {
        const r = indexedDB.open('ct-wrap');
        r.onsuccess = () => resolve(r.result);
      });
      const get = (k) => new Promise((resolve) => {
        const r = db.transaction('kv').objectStore('kv').get(k);
        r.onsuccess = () => resolve(r.result);
      });
      const [member, key, cookies] = [await get('member'), await get('seal-key'), await get('cookies')];
      let exported = 'exported';
      try {
        await crypto.subtle.exportKey('raw', key);
      } catch (e) {
        exported = e.name;
      }
      return { fields: Object.keys(member).sort(), identity: Object.keys(member.identity).sort(), sealedLen: member.identity.ct.length,
        extractable: key.extractable, exported, cookieFields: Object.keys(cookies).sort() };
    });
    assert.deepEqual(stored.fields, ['channel', 'descriptor', 'grant', 'grantSince', 'identity', 'v']);
    assert.deepEqual(stored.identity, ['ct', 'iv']);
    assert.equal(stored.sealedLen, 128 + 16, 'the three private keys, AES-GCM sealed');
    assert.deepEqual([stored.extractable, stored.exported], [false, 'InvalidAccessError'], 'the sealing key cannot be exported');
    assert.deepEqual(stored.cookieFields, ['ct', 'iv']);
  });

  await t.test('the tunnel socket is cut: the next request gets a new session', async () => {
    assert.ok(Number(await stack.drop()) >= 1);
    const who = await page.evaluate(inPage.json, '/api/whoami');
    assert.equal(who.user, 'alice');
  });

  await t.test('the short-lived grant is renewed over the tunnel and outlives its first expiry', async () => {
    const wait = firstExpiry * 1000 + 3000 - Date.now();
    // Requests while waiting: renewal happens at half of the lifetime, on a request.
    for (let left = wait; left > 0; left -= 2000) {
      await new Promise((r) => setTimeout(r, Math.min(2000, left)));
      assert.equal((await page.evaluate(inPage.json, '/api/whoami')).user, 'alice');
    }
    assert.ok(Date.now() / 1000 > firstExpiry, 'the first grant has expired by now');
    const status = await page.evaluate(inPage.status);
    assert.ok(status.connected);
    assert.ok(status.grantExpiresAt > firstExpiry, 'a later grant is in use');
    assert.ok((await stack.sessions()).includes(status.handshakeHash));
  });

  await t.test('status page, and the user\'s own kill switch deletes keys, cookies and the worker', async () => {
    await page.goto(stack.origin + '/.ct-wrap/');
    await page.waitForSelector('html[data-ct-wrap=ready]');
    assert.match(await page.textContent('#fingerprint'), /^\S{5}( \S{5}){3}$|^\S+$/);
    assert.match(await page.textContent('#session'), /^established, [0-9a-f]{16}$/);
    await page.click('#forget');
    await page.waitForSelector('html[data-ct-wrap=invite]');
    assert.equal(await page.evaluate(inPage.registrations), 0, 'the worker is unregistered');
    const names = await page.evaluate(inPage.databases);
    const member = names.includes('ct-wrap')
      ? await page.evaluate(() => new Promise((resolve) => {
          const r = indexedDB.open('ct-wrap');
          r.onsuccess = () => {
            const s = r.result.objectStoreNames.contains('kv') ? r.result.transaction('kv').objectStore('kv').get('member') : null;
            if (!s) return resolve(null);
            s.onsuccess = () => resolve(s.result || null);
          };
        }))
      : null;
    assert.equal(member, null, 'no member state is left');
    assert.doesNotMatch(await page.evaluate(() => document.cookie), /csrftoken|pref/, 'mirrored cookies are gone');
    assert.equal((await fetch(stack.origin + '/api/whoami')).status, 503);
  });

  await t.test('the provider\'s kill switch removes a running worker and its keys', async () => {
    await page.goto(stack.origin + '/#' + (await stack.invite()));
    await page.waitForURL(stack.origin + '/login');
    assert.equal(await page.evaluate(inPage.registrations), 1);
    await stack.kill();
    // The next navigation is enough to end the registration: the browser checks the worker
    // script and the provider's answer clears the origin's storage.
    await page.goto(stack.origin + '/login').catch(() => {});
    await poll('the worker is unregistered after the kill switch', async () => (await page.evaluate(inPage.registrations)) === 0);
    // The open page has lost its worker with that: what it asks now goes to the provider,
    // which answers nothing of the application.
    const after = await page.evaluate(async () => ({
      controlled: !!navigator.serviceWorker.controller,
      status: (await fetch('/api/whoami')).status,
    }));
    assert.deepEqual(after, { controlled: false, status: 503 });
    assert.equal((await page.goto(stack.origin + '/')).status(), 503);
    assert.match(await page.content(), /switched off/);
    const names = await page.evaluate(inPage.databases);
    assert.ok(!names.includes('ct-wrap'), 'the key database is deleted: ' + names);
    await stack.unkill();
  });

  assert.deepEqual(consoleErrors.filter((e) => !/503|Failed to load resource/.test(e)), [], 'no unexpected console errors');
});

// A bundle in which one file was changed after the build. The manifest is adjusted so that
// the provider still delivers it: what is tested is the browser's own check.
function tampered(file, change) {
  const dir = mkdtempSync(path.join(tmpdir(), 'ct-wrap-tampered-'));
  cpSync(process.env.CT_WRAP_BUNDLE, dir, { recursive: true });
  const bytes = change(readFileSync(path.join(dir, file)));
  writeFileSync(path.join(dir, file), bytes);
  const manifest = JSON.parse(readFileSync(path.join(dir, 'manifest.json'), 'utf8'));
  manifest.files[file].sha256 = sha256(bytes);
  writeFileSync(path.join(dir, 'manifest.json'), JSON.stringify(manifest));
  return dir;
}

const appendComment = (b) => Buffer.concat([b, Buffer.from('\n// changed\n')]);
const cases = [
  ['ct-wrap.wasm', (b) => Buffer.concat([b, Buffer.from([0])]), 'integrity'],
  ['sw.js', appendComment, 'integrity'],
  ['shell.js', appendComment, null],
  ['ct-wrap.js', appendComment, null],
  ['ct-wrap-wasm.js', appendComment, null],
];

for (const [file, change, code] of cases) {
  test('a changed ' + file + ' starts nothing', async (t) => {
    const dir = tampered(file, change);
    const stack = await startStack({ bundle: dir });
    const browser = await chromium.launch();
    t.after(async () => {
      await browser.close();
      stack.stop();
      rmSync(dir, { recursive: true, force: true });
    });
    const page = await (await browser.newContext()).newPage();
    const errors = [];
    page.on('console', (m) => m.type() === 'error' && errors.push(m.text()));
    await page.goto(stack.origin + '/#' + (await stack.invite()));
    if (code) {
      // The shell runs, finds the hash wrong and says so.
      await page.waitForSelector('html[data-ct-wrap=error]');
      assert.equal(await page.evaluate(() => document.documentElement.dataset.ctWrapError), code);
    } else {
      // The browser refuses the script itself (SRI): the shell never starts.
      await poll('the browser reports the integrity failure', async () => errors.some((e) => /integrity/i.test(e)));
      if (file === 'shell.js') {
        assert.equal(await page.textContent('#state'), 'Starting.', 'the shell itself did not run');
      } else {
        // The shell ran without the refused script and stops there.
        await page.waitForSelector('html[data-ct-wrap=error]');
        assert.equal(await page.evaluate(() => document.documentElement.dataset.ctWrapError), 'integrity');
      }
    }
    await new Promise((r) => setTimeout(r, 500));
    assert.equal(await page.evaluate(inPage.registrations), 0, 'no service worker is registered');
    assert.deepEqual(await stack.sessions(), [], 'no session was built');
    assert.equal(page.url().replace(/#.*/, ''), stack.origin + '/', 'the application was not loaded');
  });
}

// The provider pins the key the bundle's manifest is signed with (Trust::Signed, what a
// released ct-agent does with the release key). A bundle whose signature does not verify is
// delivered to nobody: the provider says why, exits, and has not bound its port.
test('a wrong manifest signature starts nothing: the provider refuses the bundle and listens nowhere', async (t) => {
  const work = mkdtempSync(path.join(tmpdir(), 'ct-wrap-signed-'));
  t.after(() => rmSync(work, { recursive: true, force: true }));
  const sign = (dir, key) => execFileSync(process.env.CT_WRAP_PROVIDER, ['--sign-bundle', dir, '--key-out', key]);
  const copy = (name, from) => {
    const dir = path.join(work, name);
    cpSync(from, dir, { recursive: true });
    return dir;
  };
  const signed = copy('signed', process.env.CT_WRAP_BUNDLE);
  const key = path.join(work, 'release.pub');
  sign(signed, key);

  await t.test('control: with the signature of the pinned key the shell is delivered and a browser enrols', async () => {
    const stack = await startStack({ bundle: signed, signedBy: key });
    const browser = await chromium.launch();
    try {
      const page = await (await browser.newContext()).newPage();
      await page.goto(stack.origin + '/#' + (await stack.invite()));
      await page.waitForURL(stack.origin + '/login');
      assert.equal((await stack.sessions()).length, 1);
    } finally {
      await browser.close();
      stack.stop();
    }
  });

  const cases = [
    ['one bit of the signature is inverted', (dir) => {
      const sig = readFileSync(path.join(dir, 'manifest.sig'));
      sig[sig.length >> 1] ^= 1;
      writeFileSync(path.join(dir, 'manifest.sig'), sig);
    }, /manifest signature rejected: does not verify with the pinned key/],
    ['the signature is another key\'s', (dir) => sign(dir, path.join(work, 'other.pub')),
      /manifest signature rejected: does not verify with the pinned key/],
    ['a file and its hash in the manifest were changed after signing', (dir) => {
      const bytes = Buffer.concat([readFileSync(path.join(dir, 'shell.js')), Buffer.from('\n// changed\n')]);
      writeFileSync(path.join(dir, 'shell.js'), bytes);
      const manifest = JSON.parse(readFileSync(path.join(dir, 'manifest.json'), 'utf8'));
      manifest.files['shell.js'].sha256 = sha256(bytes);
      writeFileSync(path.join(dir, 'manifest.json'), JSON.stringify(manifest));
    }, /manifest signature rejected: does not verify with the pinned key/],
    ['the signature is not a signature', (dir) => writeFileSync(path.join(dir, 'manifest.sig'), 'signed, honestly'),
      /manifest signature rejected: not a hybrid signature/],
    ['the signature file is missing', (dir) => unlinkSync(path.join(dir, 'manifest.sig')), /manifest\.sig/],
  ];
  for (const [what, change, why] of cases) {
    await t.test('wrong signature: ' + what, async () => {
      const dir = copy('case-' + cases.findIndex((c) => c[0] === what), signed);
      change(dir);
      let failure;
      try {
        (await startStack({ bundle: dir, signedBy: key })).stop();
      } catch (e) {
        failure = e;
      }
      assert.ok(failure, 'the provider started with a bundle whose signature is wrong');
      assert.equal(failure.code, 65, failure.message);
      assert.match(failure.message, why);
      // Nothing was bound: no shell, no worker script, no tunnel socket for any browser.
      await assert.rejects(fetch('http://127.0.0.1:' + failure.port + '/'), 'the port of the refused provider answers');
      const browser = await chromium.launch();
      try {
        const page = await (await browser.newContext()).newPage();
        await assert.rejects(page.goto('http://127.0.0.1:' + failure.port + '/#' + 'ctw1-any'), /ERR_CONNECTION_REFUSED/);
      } finally {
        await browser.close();
      }
    });
  }
});

// Gate G3 on the browser path. A recorder sits on each leg: between the browser and the
// provider (what a network observer, a proxy or the hoster of the shell sees) and between
// the provider and the application (the plaintext, as the control). The key-schedule oracle
// of G3 works on a native recording with both sides' ephemeral secrets; a browser exports
// none, so here the recording is searched for what the user typed and what the application
// answered.
test('a recording in the middle of the tunnel socket holds ciphertext only: the canary of a login is on the application\'s leg and nowhere in the recording', async (t) => {
  const stack = await startStack({ record: true });
  const browser = await chromium.launch();
  t.after(async () => {
    await browser.close();
    stack.stop();
  });
  const page = await (await browser.newContext()).newPage();
  const canary = 'canary' + randomBytes(12).toString('hex');
  await page.goto(stack.origin + '/#' + (await stack.invite()));
  await page.waitForURL(stack.origin + '/login');
  await page.fill('input[name=user]', canary);
  await page.fill('input[name=password]', 'correct horse');
  await page.click('#go');
  await page.waitForURL(stack.origin + '/');
  assert.equal(await page.textContent('#user'), canary, 'the application answered with the canary, through the tunnel');
  const who = await page.evaluate(inPage.json, '/api/whoami');
  const sid = /sid=([0-9a-f]{32})/.exec(who.cookie)[1];
  await new Promise((r) => setTimeout(r, 500)); // both recorders have what was sent

  // Control: on the application's leg all of it is readable, in both directions.
  const appLeg = stack.back.recorded();
  const appUp = Buffer.concat(appLeg.map((c) => c.up));
  const appDown = Buffer.concat(appLeg.map((c) => c.down));
  assert.ok(appUp.includes('user=' + canary) && appUp.includes('password=correct+horse'), 'the login form is readable on the way to the application');
  assert.ok(appDown.includes('sid=' + sid), 'the session cookie is readable on the way back');
  assert.ok(appDown.includes(canary), 'the page with the user name is readable on the way back');

  // The recording between browser and provider: every connection raw, and the payloads of
  // the tunnel socket's frames with the client's masking removed.
  const legs = stack.front.recorded();
  const sockets = legs.filter((c) => /^GET \/\.ct-wrap\/\S* HTTP\/1\.1\r\n/.test(c.up.subarray(0, 200).toString('latin1'))
    && /\r\nupgrade: websocket\r\n/i.test(c.up.subarray(0, 4096).toString('latin1')));
  assert.ok(sockets.length >= 1, 'the tunnel socket is in the recording');
  const seen = legs.flatMap((c) => [c.up, c.down]);
  let frames = 0;
  let carried = 0;
  for (const c of sockets) {
    for (const raw of [c.up, c.down]) {
      const payloads = websocketPayloads(raw.subarray(raw.indexOf('\r\n\r\n') + 4));
      frames += payloads.length;
      carried += payloads.reduce((n, p) => n + p.length, 0);
      seen.push(Buffer.concat(payloads));
    }
  }
  assert.ok(frames >= 8, 'frames of the tunnel socket were recorded: ' + frames);
  assert.ok(carried >= appUp.length + appDown.length,
    'the recorded socket carried at least what reached the application (' + carried + ' >= ' + (appUp.length + appDown.length) + ')');
  for (const secret of [canary, 'correct horse', 'correct+horse', 'correct%20horse', sid]) {
    for (const bytes of seen) assert.ok(!bytes.includes(secret), JSON.stringify(secret) + ' occurs in the recording');
  }
  // The search itself: a masked frame carrying the canary is found once it is unmasked.
  const key = randomBytes(4);
  const plain = Buffer.from(canary);
  const frame = Buffer.concat([Buffer.from([0x82, 0x80 | plain.length]), key, plain.map((b, i) => b ^ key[i & 3])]);
  assert.ok(!frame.includes(canary) && Buffer.concat(websocketPayloads(frame)).includes(canary));
  t.diagnostic(frames + ' frames, ' + carried + ' bytes on the tunnel socket; ' + (appUp.length + appDown.length) + ' bytes on the application leg');
});
