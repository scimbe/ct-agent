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
import { createHash } from 'node:crypto';
import { cpSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { chromium } from 'playwright-core';
import { pattern, startStack } from './lib.mjs';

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
