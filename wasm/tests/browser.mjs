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
import { createServer as createHttpServer, request as httpRequest } from 'node:http';
import { cpSync, mkdtempSync, readFileSync, rmSync, unlinkSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { connect as connectTcp } from 'node:net';
import path from 'node:path';
import { pattern, startStack, websocketPayloads } from './lib.mjs';
import { launch } from './harness.mjs';

// The browser the suite runs in: Chromium unless CT_WRAP_BROWSER names another (firefox, webkit).
const NAME = process.env.CT_WRAP_BROWSER || (process.env.CT_WRAP_BROWSERS || 'chromium').split(' ')[0];
const chromium = { launch: (options) => launch(NAME, options) };

const sha256 = (bytes) => createHash('sha256').update(bytes).digest('hex');
const GRANT_SECS = 24;

const inPage = {
  // The key origin's status, asked through the relay of the page (what the shell's own page does).
  status: async () => (await CtWrapRelay.call('status', { connect: true })).status,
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

  // Script-visible cookies are written by the application's worker with the Cookie Store API. In WebKit's workers
  // (as tested: `cookieStore.set` resolves, `cookieStore.get` finds nothing) they are not kept, so scripts do not see
  // them there; the jar still sends them. Not a change of this branch: the worker's code for it is main's.
  const seesCookies = NAME !== 'webkit';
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
    if (seesCookies) assert.match(visible, /csrftoken=/, 'a cookie that is not HttpOnly is visible to the application\'s scripts');
    assert.doesNotMatch(visible, /sid=/);
    const real = (await context.cookies()).map((c) => c.name);
    assert.ok(!real.includes('sid'), 'the session cookie exists only in the worker\'s jar: ' + real);
  });

  await t.test('server-sent events stream through', async () => {
    await page.waitForFunction(() => /^([3-9]|\d\d)/.test(document.getElementById('ticks').textContent), null, { timeout: 15000 });
  });

  await t.test('POST with a 1.5 MiB body, CSRF header from a script-visible cookie', async (st) => {
    if (!seesCookies) return st.skip('this browser\'s workers do not keep script-visible cookies');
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
    // By a navigation of the application's own page: one typed into the address bar has no
    // referrer and would arrive without the SameSite=Strict session cookie.
    await page.evaluate(() => { location.href = '/'; });
    await page.waitForURL(stack.origin + '/');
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

  await t.test('the worker is stopped: the login survives; the page is reloaded: the keys come back from sealed storage in the key origin', async () => {
    // Both workers end: the application's (it holds nothing) and the key origin's (it holds the session).
    // Stopping workers is the DevTools protocol's, so only in Chromium; the other browsers go on to the reload.
    if (NAME === 'chromium') {
      const cdp = await context.newCDPSession(page);
      await cdp.send('ServiceWorker.enable');
      const beforeStop = (await stack.sessions()).length;
      await cdp.send('ServiceWorker.stopAllWorkers');
      const who = await page.evaluate(inPage.json, '/api/whoami');
      assert.equal(who.user, 'alice', 'still logged in after the workers restarted: keys, grant and cookies come back from sealed storage');
      assert.ok((await stack.sessions()).length > beforeStop, 'the restarted engine built a new session');
    }
    // A new page while the engine of the key origin lives on: the same session carries it (no new handshake).
    const before = (await stack.sessions()).length;
    await page.reload();
    await page.waitForFunction(() => document.getElementById('who') && document.getElementById('who').textContent === 'alice');
    assert.equal((await page.evaluate(inPage.json, '/api/whoami')).user, 'alice', 'still logged in after the page was reloaded');
    assert.equal((await stack.sessions()).length, before, 'the key origin\'s engine outlives the page: no new session for a reload');
    // What is stored is sealed: no key material in the clear in the key origin's IndexedDB, and nothing at all in the application's.
    assert.deepEqual(await page.evaluate(inPage.databases), [], 'the application\'s origin stores nothing');
    const keysFrame = page.frames().find((f) => f.url().startsWith(stack.keysOrigin));
    const stored = await keysFrame.evaluate(async () => {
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

  await t.test('status page, and the user\'s own sign-out (a page of the key origin, opened by itself) deletes keys, cookies and the worker', async () => {
    await page.goto(stack.origin + '/.ct-wrap/');
    await page.waitForSelector('html[data-ct-wrap=ready]');
    assert.match(await page.textContent('#fingerprint'), /^\S{5}( \S{5}){3}$|^\S+$/);
    assert.match(await page.textContent('#session'), /^established, [0-9a-f]{16}$/);
    assert.equal(await page.getAttribute('#forget', 'href'), stack.keysOrigin + '/.ct-wrap/forget');
    // Signing out in the page: the key origin's own frame is shown, and the user types the word it draws (the same
    // in every browser; the window of its own is tested in signout.mjs, which also says what it finds in WebKit).
    await page.click('#signout');
    await page.waitForSelector('iframe.ct-keys-open');
    const door = () => page.frames().find((f) => f.url().startsWith(stack.keysOrigin) && f.url().includes('k.html'));
    await poll('the box is shown', async () => door().evaluate(() => document.visibilityState === 'visible' && window.innerWidth >= 280));
    const phrase = await door().evaluate(() => document.getElementById('so-phrase').textContent);
    assert.equal(phrase, 'sign out ' + new URL(stack.origin).host, 'the phrase names the effect and the host');
    await door().locator('#so-input').click();
    await door().locator('#so-input').pressSequentially(phrase);
    await poll('the button is on', async () => door().evaluate(() => !document.getElementById('so-go').disabled));
    // A browser ignores mouse presses for a moment in a frame that has just been shown (a protection against being
    // clicked before it was seen): the user needs longer than that to read and type the word; the test waits.
    await new Promise((r) => setTimeout(r, 1500));
    await door().locator('#so-go').click();
    // The shell page learns of it from the key origin and shows the invitation form again.
    await page.waitForSelector('html[data-ct-wrap=invite]');
    await poll('the worker is unregistered', async () => (await page.evaluate(inPage.registrations)) === 0);
    const keysFrame = page.frames().find((f) => f.url().startsWith(stack.keysOrigin));
    const member = await keysFrame.evaluate(() => new Promise((resolve) => {
      const r = indexedDB.open('ct-wrap');
      r.onsuccess = () => {
        const s = r.result.objectStoreNames.contains('kv') ? r.result.transaction('kv').objectStore('kv').get('member') : null;
        if (!s) return resolve(null);
        s.onsuccess = () => resolve(s.result || null);
      };
    }));
    assert.equal(member, null, 'no member state is left in the key origin');
    assert.doesNotMatch(await page.evaluate(() => document.cookie), seesCookies ? /csrftoken|pref/ : /csrftoken/, 'mirrored cookies are gone');
    assert.equal((await fetch(stack.origin + '/api/whoami')).status, 503);
  });

  await t.test('the provider\'s kill switch removes a running worker and the keys of the key origin', async () => {
    await page.goto(stack.origin + '/#' + (await stack.invite()));
    await page.waitForURL(stack.origin + '/login');
    assert.equal(await page.evaluate(inPage.registrations), 1);
    await stack.kill();
    if (NAME === 'firefox') {
      // Firefox keeps the application's worker after Clear-Site-Data, and a navigation of the open tab after the key origin
      // has carried out the kill does not complete there (measured: the page's first script, answered with
      // Clear-Site-Data, never finishes; the same when the key origin looks every 15 s). So no navigation here: the
      // provider answers nothing of the application, and the open key origin deletes its own database by itself.
      assert.equal((await fetch(stack.origin + '/api/whoami')).status, 503, 'the provider answers nothing of the application');
      // The key origin deletes its member when a page of it starts and finds the provider switched off (no navigation
      // of the application's page needed). A page that says hello afterwards can open the database again, empty:
      // look for the member.
      const visit = await page.context().newPage();
      await visit.goto(stack.keysOrigin + '/.ct-wrap/k.html');
      await poll('the key origin deleted its member', async () =>
        visit.evaluate(async () => {
          if (!(await indexedDB.databases()).some((d) => d.name === 'ct-wrap')) return true;
          const db = await new Promise((resolve, reject) => {
            const r = indexedDB.open('ct-wrap');
            r.onsuccess = () => resolve(r.result);
            r.onerror = () => reject(r.error);
          });
          try {
            if (!db.objectStoreNames.contains('kv')) return true;
            return await new Promise((resolve) => {
              const r = db.transaction('kv').objectStore('kv').get('member');
              r.onsuccess = () => resolve(r.result === undefined);
              r.onerror = () => resolve(false);
            });
          } finally {
            db.close();
          }
        }),
      );
      await visit.close();
      await stack.unkill();
      return;
    }
    // The next navigation is enough to end the registration: the browser checks the worker
    // script and the provider's answer clears the origin's storage.
    await page.goto(stack.origin + '/login').catch(() => {});
    // (The worker of the application's origin is removed by the browser's Clear-Site-Data: Chromium and WebKit do it.)
    await poll('the worker is unregistered after the kill switch', async () => (await page.evaluate(inPage.registrations)) === 0);
    // What the application's address answers now comes from the provider, which answers nothing of the application.
    assert.equal((await fetch(stack.origin + '/api/whoami')).status, 503, 'the provider answers nothing of the application');
    assert.equal((await page.goto(stack.origin + '/')).status(), 503);
    assert.match(await page.content(), /switched off/);
    // The kill page frames the key origin, which deletes its own database (no Clear-Site-Data in WebKit).
    await poll('the key origin deleted its database', async () => {
      const frame = page.frames().find((f) => f.url().startsWith(stack.keysOrigin));
      return frame && !(await frame.evaluate(() => indexedDB.databases())).map((d) => d.name).includes('ct-wrap');
    });
    await stack.unkill();
  });

  // (The kill switch makes the provider answer the key origin's files with errors and Clear-Site-Data.)
  // Firefox adds three of its own, which the browser prints on main too: its favicon loader meets the shell's
  // `default-src 'none'`, and a page that is left while its event stream is open ("interrupted while the page was
  // loading", "A ServiceWorker intercepted the request and encountered an unexpected error").
  // WebKit names the answers it did not get (a cut tunnel, an expired grant, a key origin script the kill switch
  // answered with nothing), which this suite makes happen.
  const own = NAME === 'firefox' ? /favicon\.ico|ServiceWorker intercepted the request|was interrupted while the page was loading/ : NAME === 'webkit' ? /FetchEvent\.respondWith received an error: Error: (the connection closed|the grant has expired)|Failed integrity metadata check\. Content length: \(no content\)/ : /^$\b/;
  assert.deepEqual(consoleErrors.filter((e) => !/503|Failed to load resource|Clear-Site-Data|MIME type/.test(e) && !own.test(e)), [], 'no unexpected console errors');
});

// A browser set up by a pre-release build kept its keys in the application's origin. The shell deletes them,
// says so, and asks for a new invitation; the old worker is gone.
test('a browser set up by a pre-release build is reset once, with a message, and can enrol again', async (t) => {
  const stack = await startStack();
  const browser = await launch(NAME);
  t.after(async () => {
    await browser.close();
    stack.stop();
  });
  const page = await (await browser.newContext()).newPage();
  await page.goto(stack.origin + '/.ct-wrap/nothing-here').catch(() => {});
  // What the pre-release left in this origin: a database `ct-wrap` with a member record.
  await page.evaluate(() => new Promise((resolve) => {
    const r = indexedDB.open('ct-wrap', 1);
    r.onupgradeneeded = () => r.result.createObjectStore('kv');
    r.onsuccess = () => {
      const tx = r.result.transaction('kv', 'readwrite');
      tx.objectStore('kv').put({ old: true }, 'member');
      tx.oncomplete = () => { r.result.close(); resolve(); };
    };
  }));
  await page.goto(stack.origin + '/');
  await page.waitForSelector('html[data-ct-wrap=invite]');
  assert.match(await page.textContent('html'), /set up with a pre-release version/);
  assert.equal((await page.evaluate(() => indexedDB.databases())).some((d) => d.name === 'ct-wrap'), false, 'the old keys are deleted');
  await page.goto(stack.origin + '/#' + (await stack.invite()));
  await page.waitForSelector('input[name=user]', { timeout: 30000 });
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
  ['k.js', appendComment, 'keys_unavailable'],
  // The engine is one file with the SDK and the wasm glue; its page compares it with the hash it was built with.
  ['ke.js', appendComment, 'integrity'],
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
        // The shell ran; the key origin did without the refused script and says so.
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
        await assert.rejects(page.goto('http://127.0.0.1:' + failure.port + '/#' + 'ctw1-any'), /ERR_CONNECTION_REFUSED|CONNECTION_REFUSED|Could not connect|connection was refused/i);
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
  // (the login form, not the load event: the page that follows the enrolment is already loaded when this is asked)
  await page.waitForSelector('input[name=user]', { timeout: 30000 });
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

// ---------------------------------------------------------------------------------------
// Hardening against broken classic cryptography (order 30b).
//
// The attacker here sits between the browser and the provider and is, for the browser, the
// origin: what a forged WebPKI certificate gives. It answers the files of the shell itself
// and passes everything else on. The provider is untouched and signs its own bundle.

const sri = (bytes) => 'sha384-' + createHash('sha384').update(bytes).digest('base64');

async function inTheMiddle(stack, replaced) {
  const seen = [];
  const port = new URL(stack.origin).port;
  const server = createHttpServer(async (request, response) => {
    const url = new URL(request.url, 'http://x');
    seen.push(request.method + ' ' + url.pathname);
    try {
      const mine = replaced.get(url.pathname);
      if (mine) {
        response.writeHead(200, { 'Content-Type': mine.type, 'Cache-Control': 'no-store', 'Service-Worker-Allowed': '/' });
        response.end(mine.bytes);
        return;
      }
      // Passed on as it came, but for the hop's own headers (the Host is the provider's: the same name, its port).
      const headers = { ...request.headers, host: String(request.headers.host).replace(/:\d+$/, ':' + port) };
      delete headers.connection;
      const onward = httpRequest({ host: '127.0.0.1', port, path: url.pathname + url.search, method: request.method, headers }, (answer) => {
        // The provider names its own port in the policies it sends (frame-ancestors, frame-src, connect-src): the browser is at this one.
        const out = { ...answer.headers };
        if (out['content-security-policy']) out['content-security-policy'] = out['content-security-policy'].replaceAll(':' + port, ':' + server.address().port);
        response.writeHead(answer.statusCode, out);
        answer.pipe(response);
      });
      onward.on('error', (e) => {
        response.writeHead(502);
        response.end(String(e));
      });
      request.pipe(onward);
    } catch (e) {
      response.writeHead(502);
      response.end(String(e));
    }
  });
  // The tunnel socket is passed on byte for byte, with the names the provider expects (its own port in Host and Origin).
  server.on('upgrade', (request, socket, head) => {
    const onward = connectTcp(Number(port), '127.0.0.1', () => {
      const lines = [request.method + ' ' + request.url + ' HTTP/1.1'];
      for (let i = 0; i < request.rawHeaders.length; i += 2) {
        let value = request.rawHeaders[i + 1];
        if (/^(host|origin)$/i.test(request.rawHeaders[i])) value = value.replace(/:\d+$/, ':' + port);
        lines.push(request.rawHeaders[i] + ': ' + value);
      }
      onward.write(lines.join('\r\n') + '\r\n\r\n');
      if (head.length) onward.write(head);
      socket.pipe(onward);
      onward.pipe(socket);
    });
    onward.on('error', () => socket.destroy());
    socket.on('error', () => onward.destroy());
  });
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  const mid = server.address().port;
  return { origin: 'http://' + stack.names.app + ':' + mid, keysOrigin: 'http://' + stack.names.keys + ':' + mid, seen, close: () => server.close() };
}

// What the attacker delivers: `change(files)` edits files of the published bundle; the page,
// the shell and (with rewriteManifest) the manifest are then made consistent with the edit,
// as someone who controls the delivery would: SRI values, the hashes the shell names, the
// manifest's list. The one thing the attacker cannot make is the operator's signature.
function forgedShell(change, rewriteManifest) {
  const dir = process.env.CT_WRAP_BUNDLE;
  const names = ['index.html', 'k.html', 'k.js', 'ke.js', 'relay.js', 'shell.js', 'shell.css', 'ct-wrap.js', 'ct-wrap-wasm.js', 'ct-wrap.wasm', 'sw.js'];
  const files = Object.fromEntries(names.map((n) => [n, readFileSync(path.join(dir, n))]));
  const before = Object.fromEntries(names.map((n) => [n, { sha256: sha256(files[n]), sri: sri(files[n]) }]));
  change(files);
  const text = (n) => files[n].toString('utf8');
  // By SHA-256: shell.js names the worker, ke.js the wasm module, k.js the engine (in this order: k.js last).
  for (const [n, user] of [['sw.js', 'shell.js'], ['ct-wrap.wasm', 'ke.js'], ['ke.js', 'k.js']]) {
    files[user] = Buffer.from(text(user).replaceAll(before[n].sha256, sha256(files[n])));
  }
  // The pages name their scripts and the style sheet by SRI.
  for (const n of ['shell.css', 'k.js', 'relay.js', 'shell.js']) {
    for (const page of ['index.html', 'k.html']) files[page] = Buffer.from(text(page).replaceAll(before[n].sri, sri(files[n])));
  }
  const manifest = JSON.parse(readFileSync(path.join(dir, 'manifest.json'), 'utf8'));
  const replaced = new Map();
  for (const n of names) {
    if (sha256(files[n]) === before[n].sha256) continue;
    manifest.files[n].sha256 = sha256(files[n]);
    manifest.files[n].sri = sri(files[n]);
    manifest.files[n].bytes = files[n].length;
    replaced.set('/.ct-wrap/' + n, { bytes: files[n], type: manifest.files[n].type });
  }
  if (replaced.has('/.ct-wrap/index.html')) {
    replaced.set('/', replaced.get('/.ct-wrap/index.html'));
    replaced.set('/.ct-wrap/', replaced.get('/.ct-wrap/index.html'));
  }
  if (rewriteManifest) replaced.set('/.ct-wrap/manifest.json', { bytes: Buffer.from(JSON.stringify(manifest)), type: 'application/json' });
  return replaced;
}

const forgeries = [
  ['a key origin script with one more line, everything else made consistent with it, the manifest too', (f) => { f['k.js'] = appendComment(f['k.js']); }, true, /operator did not sign/],
  ['a key origin script with one more line, the signed manifest passed on unchanged', (f) => { f['k.js'] = appendComment(f['k.js']); }, false, /not the signed one/],
  ['a style sheet with one more rule, the pages made consistent with it', (f) => { f['shell.css'] = Buffer.concat([f['shell.css'], Buffer.from('\n#detail{display:none}\n')]); }, false, /not the signed one/],
  ['an engine (the SDK and the wasm glue are in it) with one more line, the pages and the manifest made consistent with it', (f) => { f['ke.js'] = appendComment(f['ke.js']); }, true, /operator did not sign/],
];

for (const [what, change, rewriteManifest, why] of forgeries) {
  test('a shell changed on its way under a valid certificate starts nothing: ' + what, async (t) => {
    const stack = await startStack();
    const middle = await inTheMiddle(stack, forgedShell(change, rewriteManifest));
    const browser = await chromium.launch();
    t.after(async () => {
      await browser.close();
      middle.close();
      stack.stop();
    });
    const page = await (await browser.newContext()).newPage();
    await page.goto(middle.origin + '/#' + (await stack.invite()));
    // No file fails its SRI value or the hash the shell names: the forgery is consistent.
    // The key origin stops at the operator's statement, before the invitation is redeemed.
    await page.waitForSelector('html[data-ct-wrap=error]');
    assert.equal(await page.evaluate(() => document.documentElement.dataset.ctWrapError), 'integrity');
    assert.match(await page.textContent('#detail'), why);
    await new Promise((r) => setTimeout(r, 500));
    assert.equal(await page.evaluate(inPage.registrations), 0, 'no service worker is registered');
    assert.ok(!middle.seen.some((line) => /redeem/.test(line)), 'the invite code was not redeemed: ' + middle.seen.filter((l) => /POST/.test(l)));
    assert.ok(!middle.seen.some((line) => /\/ws$/.test(line)), 'no tunnel socket was opened');
    assert.deepEqual(await stack.sessions(), [], 'no session was built');
  });
}

test('the same way without a change: the shell starts (the check refuses forgeries, not the path)', async (t) => {
  const stack = await startStack();
  const middle = await inTheMiddle(stack, new Map());
  const browser = await chromium.launch();
  t.after(async () => {
    await browser.close();
    middle.close();
    stack.stop();
  });
  const page = await (await browser.newContext()).newPage();
  await page.goto(middle.origin + '/#' + (await stack.invite()));
  // This relay carries no WebSocket. What it shows: the key origin gets past the operator's
  // statement and redeems the invite code, the step every forgery above was stopped before.
  await poll('the key origin redeems the invite code', async () => middle.seen.includes('POST /.ct-wrap/redeem'));
  assert.ok(middle.seen.includes('GET /.ct-wrap/shell.sig') && middle.seen.includes('GET /.ct-wrap/manifest.json'));
});

// What the browser holds is anchored in the channel id stored with the member: a key origin that
// starts with a member checks that the build it was delivered is one the operator signed, every start.
// (The application's own files -- worker, relay, page -- are not part of that check: they hold no keys.
// A forged worker there sees the application's requests as the provider's own delivery could; it gets
// nothing of the keys, which tests/isolation.mjs shows from a script in that origin.)
test('a key origin changed on its way after enrolment is found when the engine next starts with the member: it stops at the operator\'s statement and builds no session', async (t) => {
  const stack = await startStack();
  const replaced = new Map();
  const middle = await inTheMiddle(stack, replaced);
  const browser = await chromium.launch();
  t.after(async () => {
    await browser.close();
    middle.close();
    stack.stop();
  });
  const page = await (await browser.newContext()).newPage();
  // Enrol up to the member, through the middle (which passes the tunnel socket on unchanged).
  await page.goto(middle.origin + '/#' + (await stack.invite()));
  await poll('the key origin holds a member', async () => {
    const frame = page.frames().find((f) => f.url().startsWith(middle.keysOrigin));
    // (opening a database that does not exist yet would create it empty: look first)
    return frame && (await frame.evaluate(async () => (await indexedDB.databases()).some((d) => d.name === 'ct-wrap') && await new Promise((resolve) => {
      const r = indexedDB.open('ct-wrap');
      r.onsuccess = () => {
        if (!r.result.objectStoreNames.contains('kv')) return resolve(false);
        const g = r.result.transaction('kv').objectStore('kv').get('member');
        g.onsuccess = () => resolve(!!g.result);
      };
    })));
  });
  // (the shell goes on to the application's page after enrolment, and the engine to its first session: wait for both)
  await page.waitForURL(middle.origin + '/login', { timeout: 30000 });
  await poll('the engine has its session', async () => (await stack.sessions()).length >= 1);
  const sessions = (await stack.sessions()).length;
  for (const [key, value] of forgedShell((f) => { f['k.js'] = appendComment(f['k.js']); }, true)) replaced.set(key, value);
  // What is checked is what the engine reads when it starts with the member: after it let go of the keys (10 s idle).
  // The check finds a damaged or stale delivery; it does not bind whoever delivers (docs/wrap-key-origin.md).
  await new Promise((r) => setTimeout(r, 13000));
  await page.goto(middle.origin + '/.ct-wrap/');
  await page.waitForSelector('html[data-ct-wrap=error]');
  assert.equal(await page.evaluate(() => document.documentElement.dataset.ctWrapError), 'integrity');
  assert.match(await page.textContent('#detail'), /operator did not sign/);
  assert.equal((await stack.sessions()).length, sessions, 'no session was built by the changed code');
});

// A site the user did not come from by a link of the application: a navigation without a
// referrer may be the address bar -- or another site that suppressed it. SameSite=Strict
// cookies do not travel with it, and the application is told `cross-site`.
test('a navigation without a referrer is cross-site: another site that suppresses the referrer gets no SameSite=Strict cookie', async (t) => {
  const stack = await startStack();
  const browser = await chromium.launch();
  const target = stack.origin + '/headers';
  // `foreign.localhost` is another site than the application's.
  const foreign = createHttpServer((request, response) => {
    response.writeHead(200, { 'Content-Type': 'text/html' });
    response.end('<!doctype html><title>elsewhere</title><a id="quiet" rel="noreferrer" href="' + target + '">quiet</a> <a id="loud" href="' + target + '">loud</a>');
  });
  await new Promise((resolve) => foreign.listen(0, '127.0.0.1', resolve));
  t.after(async () => {
    await browser.close();
    foreign.close();
    stack.stop();
  });
  const page = await (await browser.newContext()).newPage();
  await page.goto(stack.origin + '/#' + (await stack.invite()));
  await page.waitForURL(stack.origin + '/login');
  await page.fill('input[name=user]', 'alice');
  await page.fill('input[name=password]', 'correct horse');
  await page.click('#go');
  await page.waitForURL(stack.origin + '/');
  // (A navigation that found no page of the application open first gets the bootstrap page at the same address.)
  const seen = async () => {
    await page.waitForFunction(() => /^\s*\{/.test(document.body.innerText), null, { timeout: 15000 });
    return JSON.parse(await page.textContent('body'));
  };

  // From a page of the application: same-site, both cookies.
  await page.evaluate(() => { location.href = '/headers'; });
  await page.waitForURL(target);
  let headers = await seen();
  assert.match(headers.cookie, /sid=[0-9a-f]{32}/, 'the application\'s own navigation carries the Strict cookie');
  assert.equal(headers['sec-fetch-site'], 'same-origin');

  for (const link of ['#quiet', '#loud']) {
    await page.goto('http://' + stack.names.foreign + ':' + foreign.address().port + '/');
    await page.click(link);
    await page.waitForURL(target);
    headers = await seen();
    assert.doesNotMatch(headers.cookie || '', /sid=/, link + ': the Strict cookie stays behind');
    assert.match(headers.cookie || '', /csrftoken=/, link + ': a Lax cookie travels with a safe top-level navigation');
    assert.equal(headers['sec-fetch-site'], 'cross-site', link);
  }

  // The address bar cannot be told from the quiet link: treated the same.
  await page.goto(target);
  headers = await seen();
  assert.doesNotMatch(headers.cookie || '', /sid=/);
  assert.equal(headers['sec-fetch-site'], 'cross-site');
});

// ---------------------------------------------------------------------------------------
// The hop is not the protection (order 30e). The connection to the entrance is authenticated
// by a certificate, classically; whoever can forge that, or sits on the hop, has a tunnel
// socket. A tunnel socket alone carries nothing to the application: every byte before the
// end of the ct-e2e/1 handshake (grant and key confirmation included) is a handshake byte
// or the end of the socket.
function rawTunnelSocket(stack, frames) {
  const url = new URL(stack.keysOrigin);
  return new Promise((resolve) => {
    const socket = connectTcp(Number(url.port), '127.0.0.1');
    const got = [];
    const done = () => resolve(Buffer.concat(got));
    socket.setTimeout(8000, () => socket.destroy());
    socket.on('error', () => {});
    socket.on('close', done);
    socket.on('data', (chunk) => got.push(chunk));
    socket.on('connect', () => {
      socket.write('GET /.ct-wrap/ws HTTP/1.1\r\nHost: ' + url.host + '\r\nOrigin: ' + stack.keysOrigin + '\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n' +
        'Sec-WebSocket-Version: 13\r\nSec-WebSocket-Key: ' + randomBytes(16).toString('base64') + '\r\n\r\n');
      for (const payload of frames) {
        // One masked binary frame per payload (a client must mask).
        const mask = randomBytes(4);
        const head = payload.length < 126 ? Buffer.from([0x82, 0x80 | payload.length]) : Buffer.from([0x82, 0x80 | 126, payload.length >> 8, payload.length & 255]);
        socket.write(Buffer.concat([head, mask, Buffer.from(payload.map((b, i) => b ^ mask[i % 4]))]));
      }
    });
  });
}

test('a tunnel socket without the end-to-end handshake carries nothing to the application', async (t) => {
  const stack = await startStack({ record: true });
  t.after(() => stack.stop());
  // What the provider itself said to the application before anyone came (ct-agent asks a
  // loopback service once, at `expose init`, whether it trusts loopback): the baseline.
  const toApplication = () => stack.back.recorded().map((c) => c.up.toString('latin1'));
  const baseline = toApplication();
  const request = Buffer.from('GET /api/whoami HTTP/1.1\r\nHost: ' + stack.host + '\r\n\r\n');
  // The forward wire a member speaks after the handshake: open a stream to `web`, then data.
  const open = Buffer.concat([Buffer.from([0, 0, 0, 1, 1, 0, 0, 0, 3]), Buffer.from('web')]);
  const attempts = [
    [request], // the application's protocol, as if the socket were the application
    [open, request], // the member's protocol without a session under it
    [Buffer.concat([Buffer.from('CTH'), Buffer.from([1, 1]), randomBytes(1300)])], // a preamble and noise for a first message
    [Buffer.concat([Buffer.from('CTH'), Buffer.from([1, 1]), randomBytes(1300)]), open, request], // ... and data right behind it
    [randomBytes(48), randomBytes(4096), request],
  ];
  for (const frames of attempts) {
    const answer = await rawTunnelSocket(stack, frames);
    assert.match(answer.subarray(0, 12).toString('latin1'), /^HTTP\/1\.1 101/, 'the hop itself is open: the entrance upgrades the socket');
    const text = answer.toString('latin1');
    assert.ok(!/whoami|"user"|"cookie"|text\/html|Set-Cookie/i.test(text.slice(text.indexOf('\r\n\r\n'))), 'nothing of the application in the answer');
  }
  await new Promise((r) => setTimeout(r, 500));
  assert.deepEqual(await stack.sessions(), [], 'no session came out of any of them');
  assert.deepEqual(toApplication(), baseline, 'not one connection and not one byte more went to the application');
});

// What a script of the wrapped application can ask for. It shares the origin with the worker and the
// relay, so it can post to the worker and call the relay; the key origin knows four operations and none
// of them deletes anything (the sign-out is a page of the key origin, opened by itself).
test('a script of the application cannot delete the keys; Clear-Site-Data from the application is not passed on', async (t) => {
  const stack = await startStack();
  const browser = await chromium.launch();
  t.after(async () => {
    await browser.close();
    stack.stop();
  });
  const page = await (await browser.newContext()).newPage();
  await page.goto(stack.origin + '/#' + (await stack.invite()));
  await page.waitForURL(stack.origin + '/login');
  // (the key origin's engine starts at the first page: ask until it answers, then try the operations that must be refused)
  await poll('the key origin answers', async () => (await page.evaluate(async () => (await CtWrapRelay.call('status')).ok)) === true);
  const answers = await page.evaluate(async () => {
    const out = [];
    for (const op of ['forget', 'wipe', 'ct-wrap-kill']) out.push(await CtWrapRelay.call(op));
    // The old worker message: nothing listens for it.
    navigator.serviceWorker.controller.postMessage({ type: 'ct-wrap-kill' });
    return out;
  });
  for (const answer of answers) {
    assert.equal(answer.ok, false);
    assert.equal(answer.error.code, 'refused');
  }
  await new Promise((r) => setTimeout(r, 500));
  const status = await page.evaluate(inPage.status);
  assert.ok(status.enrolled && status.connected, 'keys and worker are still there');
  assert.equal(await page.evaluate(inPage.registrations), 1);

  // The application asks the browser to clear the site's storage: that is not its business.
  const seen = await page.evaluate(async () => {
    const response = await fetch('/clear-site-data');
    return { text: await response.text(), header: response.headers.get('clear-site-data') };
  });
  assert.equal(seen.text, 'cleared');
  assert.equal(seen.header, null);
  assert.ok((await page.evaluate(inPage.status)).enrolled, 'the key store is still there');
});

// Freshness of the signed shell: the browser remembers the highest signed version it has
// verified and refuses an older (still validly signed) one.
test('a signed shell older than one this browser has verified is refused', async (t) => {
  const stack = await startStack();
  const browser = await chromium.launch();
  t.after(async () => {
    await browser.close();
    stack.stop();
  });
  const page = await (await browser.newContext()).newPage();
  await page.goto(stack.origin + '/#' + (await stack.invite()));
  await page.waitForURL(stack.origin + '/login');
  const keys = () => page.frames().find((f) => f.url().startsWith(stack.keysOrigin));
  const floor = () =>
    keys().evaluate(
      () =>
        new Promise((resolve) => {
          const r = indexedDB.open('ct-wrap');
          r.onsuccess = () => {
            const q = r.result.transaction('kv').objectStore('kv').get('shell-floor');
            q.onsuccess = () => resolve(q.result);
          };
        }),
    );
  const running = await floor();
  assert.ok(Number.isSafeInteger(running) && running >= 1, 'a verified start leaves its version as the floor');
  // The operator signed a higher version some time before this browser saw the current one.
  await keys().evaluate(
    (value) =>
      new Promise((resolve) => {
        const r = indexedDB.open('ct-wrap');
        r.onsuccess = () => {
          const tx = r.result.transaction('kv', 'readwrite');
          tx.objectStore('kv').put(value, 'shell-floor');
          tx.oncomplete = () => resolve();
        };
      }),
    running + 5,
  );
  // The floor is read when the engine starts with the member: after it let go of the keys (10 s idle).
  await new Promise((r) => setTimeout(r, 13000));
  await page.goto(stack.origin + '/.ct-wrap/');
  await page.waitForSelector('html[data-ct-wrap=error]');
  assert.equal(await page.evaluate(() => document.documentElement.dataset.ctWrapError), 'integrity');
  assert.match(await page.textContent('#detail'), /older builds are refused/);
  assert.equal(await floor(), running + 5, 'a refused build does not lower the floor');
});

// A third-party page that frames the application. The application inside such a frame is cross-site
// for the browser, and must get nothing of the member's: the key origin's frame-ancestors name the
// application's origin alone, so a page of the application inside a foreign frame cannot open the
// key origin at all (the chain of ancestors includes the foreign page), and a browser that partitions
// storage (Chromium with ThirdPartyStoragePartitioning, which tests/harness.mjs switches on) gives that
// frame neither the worker nor the keys. What stays from the earlier tests: no SameSite cookie, and
// nothing of the logged-in application, reaches the frame.
test('a third-party page that frames the application gets nothing of the member: no cookie, no page, no tunnel', async (t) => {
  const stack = await startStack();
  const browser = await chromium.launch();
  const framing = createHttpServer((request, response) => {
    response.writeHead(200, { 'Content-Type': 'text/html' });
    response.end('<!doctype html><title>framing</title><iframe id="f" src="' + stack.origin + '/login"></iframe>');
  });
  await new Promise((resolve) => framing.listen(0, '127.0.0.1', resolve));
  t.after(async () => {
    await browser.close();
    framing.close();
    stack.stop();
  });
  const context = await browser.newContext();
  const page = await context.newPage();
  await page.goto(stack.origin + '/#' + (await stack.invite()));
  await page.waitForURL(stack.origin + '/login');
  await page.fill('input[name=user]', 'alice');
  await page.fill('input[name=password]', 'correct horse');
  await page.click('#go');
  await page.waitForURL(stack.origin + '/');
  const headers = (target) => target.evaluate(async () => (await fetch('/headers')).text());
  const own = JSON.parse(await headers(page));
  assert.match(own.cookie, /sid=[0-9a-f]{32}/, 'in its own tab the application has its session cookie');
  assert.equal(own['sec-fetch-site'], 'same-origin');
  const sessions = (await stack.sessions()).length;

  const other = await context.newPage();
  await other.goto('http://' + stack.names.foreign + ':' + framing.address().port + '/');
  await new Promise((r) => setTimeout(r, 2500));
  // Whatever the browser does with the frame (it may refuse to show the shell page in a frame, or give it no
  // worker and no keys), nothing of the member is in it.
  for (const frame of other.frames().slice(1)) {
    const text = await frame.evaluate(() => document.documentElement.outerHTML).catch(() => '');
    assert.doesNotMatch(text, /sid=|csrftoken=|alice/, 'nothing of the member in the frame ' + frame.url());
    const sent = await frame.evaluate(async () => (await (await fetch('/headers')).text())).catch(() => '');
    assert.doesNotMatch(sent, /sid=|csrftoken=|alice/, 'no cookie reaches a request from a cross-site frame');
  }
  assert.ok(!other.frames().some((f) => f.url().startsWith(stack.keysOrigin)), 'the key origin is not open inside the foreign frame');
  assert.equal((await stack.sessions()).length, sessions, 'the frame built no session');
  // Back in the application's own tab nothing changed.
  assert.match(JSON.parse(await headers(page)).cookie, /sid=/);
});
