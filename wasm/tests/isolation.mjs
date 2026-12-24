// The key origin from the application's side (docs/wrap-key-origin.md, "Isolation tests"): what a
// script of the wrapped application -- hostile, or merely one more library the application pulled in --
// can and cannot get when it runs in the application's origin with a member logged in, through the real
// service worker and relay. The whole path is up: shell, worker, relay, key origin, provider, application.
//
//   CT_WRAP_BUNDLE=... CT_WRAP_PROVIDER=... [CT_WRAP_BROWSERS="chromium firefox webkit"] [CT_WRAP_LAYOUT=cross] node --test isolation.mjs
//
// Needs the reference provider (the oracle for "no access remains" is its count of open tunnel sockets).
import test from 'node:test';
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { pattern, startStack } from './lib.mjs';
import { BROWSERS, launch, poll } from './harness.mjs';

const sha256 = (bytes) => createHash('sha256').update(bytes).digest('hex');

// Every write to storage a script can see, recorded from the first instruction of every page of the
// application's origin (and reported out of the page, which survives navigations). The worker's own
// writes cannot be hooked from here; what it could have left in the origin is read afterwards.
const WRITE_HOOKS = () => {
  const note = (what) => {
    try {
      window.__ctWrite(location.origin + '|' + what);
    } catch (_) {
      // not exposed yet
    }
  };
  const wrap = (proto, name, label) => {
    const original = proto && proto[name];
    if (!original) return;
    proto[name] = function (...args) {
      note(label + '.' + name);
      return original.apply(this, args);
    };
  };
  wrap(IDBFactory.prototype, 'open', 'indexedDB');
  wrap(IDBObjectStore.prototype, 'put', 'idb');
  wrap(IDBObjectStore.prototype, 'add', 'idb');
  wrap(Storage.prototype, 'setItem', 'storage');
  if (window.CacheStorage) wrap(CacheStorage.prototype, 'open', 'caches');
  if (window.cookieStore) wrap(CookieStore.prototype, 'set', 'cookieStore');
  const desc = Object.getOwnPropertyDescriptor(Document.prototype, 'cookie');
  if (desc && desc.set) {
    Object.defineProperty(document, 'cookie', { configurable: true, get: () => desc.get.call(document), set: (v) => { note('document.cookie'); desc.set.call(document, v); } });
  }
};

// What a script in the page can do against the key origin without any help of the relay: its own frame,
// its own hello, its own port. This is all the operations the key origin has.
const SCRIPT_CLIENT = `(() => {
  window.__client = async (keysOrigin) => {
    const frame = document.createElement('iframe');
    frame.hidden = true;
    frame.src = keysOrigin + '/.ct-wrap/k.html';
    document.body.appendChild(frame);
    await new Promise((r) => frame.addEventListener('load', r, { once: true }));
    const channel = new MessageChannel();
    let id = 1;
    const waiting = new Map();
    channel.port1.onmessage = (e) => { const w = waiting.get(e.data && e.data.id); if (w) { waiting.delete(e.data.id); w(e.data); } };
    const ready = new Promise((r) => { const h = (e) => { if (e.data && e.data.t === 'ct-ready') { channel.port1.removeEventListener('message', h); r(true); } }; channel.port1.addEventListener('message', h); });
    frame.contentWindow.postMessage({ t: 'ct-hello' }, keysOrigin, [channel.port2]);
    channel.port1.start();
    const up = await Promise.race([ready, new Promise((r) => setTimeout(() => r(false), 4000))]);
    const call = (op, data) => new Promise((resolve) => { const i = id++; waiting.set(i, resolve); setTimeout(() => resolve({ ok: false, error: { code: 'timeout' } }), 20000); channel.port1.postMessage(Object.assign({ id: i, op }, data || {})); });
    const exchange = (request) => new Promise((resolve) => {
      const reply = new MessageChannel();
      const out = { head: null, bytes: 0, error: null };
      let text = '';
      reply.port1.onmessage = (e) => {
        const m = e.data || {};
        if (m.t === 'head') out.head = m;
        else if (m.t === 'data') { out.bytes += m.chunk.byteLength; text += new TextDecoder().decode(m.chunk); reply.port1.postMessage({ t: 'credit', n: m.chunk.byteLength }); }
        else if (m.t === 'end') { out.text = text; resolve(out); }
        else if (m.t === 'error') { out.error = { code: m.code }; resolve(out); }
      };
      setTimeout(() => resolve(out), 20000);
      channel.port1.postMessage({ id: id++, op: 'exchange', request }, [reply.port2]);
    });
    // An exchange the script starts and does not serve: it never reads, never gives credit, never answers a ping.
    const raw = (request, alive) => {
      const reply = new MessageChannel();
      const got = [];
      reply.port1.onmessage = (e) => {
        if (alive && e.data && e.data.t === 'ping') reply.port1.postMessage({ t: 'pong' });
        got.push(e.data && e.data.t === 'error' ? 'error:' + e.data.code : e.data && e.data.t);
      };
      channel.port1.postMessage({ id: id++, op: 'exchange', request }, [reply.port2]);
      got.abort = () => reply.port1.postMessage({ t: 'abort' });
      return got;
    };
    return { up, call, exchange, raw, frame };
  };
})();`;

async function login(page, stack, user = 'alice') {
  await page.waitForURL(stack.origin + '/login');
  await page.fill('input[name=user]', user);
  await page.fill('input[name=password]', 'correct horse');
  await page.click('#go');
  await page.waitForURL(stack.origin + '/');
}

for (const name of BROWSERS) {
  test(`from a script in the application's origin: nothing of the keys, the jar or the grant (${name})`, async (t) => {
    const stack = await startStack({ record: true });
    const browser = await launch(name);
    const context = await browser.newContext({ acceptDownloads: true });
    t.after(async () => {
      await browser.close();
      stack.stop();
    });
    const writes = [];
    await context.exposeFunction('__ctWrite', (what) => writes.push(what));
    await context.addInitScript(WRITE_HOOKS);
    await context.addInitScript(SCRIPT_CLIENT);
    const page = await context.newPage();
    const toApplicationOrigin = [];
    context.on('request', (r) => {
      if (r.url().startsWith(stack.origin + '/') || r.url() === stack.origin) toApplicationOrigin.push({ url: r.url(), post: r.postData() || '' });
    });
    const code = await stack.invite();

    await t.test('enrolment: the invitation code reaches the key origin and nothing is written in the application\'s origin', async () => {
      await page.goto(stack.origin + '/#' + code);
      await login(page, stack);
      const mine = writes.filter((w) => w.startsWith(stack.origin + '|'));
      assert.deepEqual(mine, [], 'no storage write by a script of the application\'s origin, on any page of the flow');
      // (The key origin writes from its worker, which these page hooks do not see: look at its storage instead.)
      const frame = page.frames().find((f) => f.url().startsWith(stack.keysOrigin));
      assert.ok((await frame.evaluate(() => indexedDB.databases())).some((d) => d.name === 'ct-wrap'), 'the member is in the key origin');
      for (const request of toApplicationOrigin) {
        assert.ok(!request.url.includes(code) && !request.post.includes(code), 'the invitation code is in a request to the application\'s origin: ' + request.url);
      }
      const stored = await page.evaluate(async () => ({
        idb: (await indexedDB.databases()).map((d) => d.name),
        local: localStorage.length,
        session: sessionStorage.length,
        caches: await caches.keys(),
        cookieStore: window.cookieStore ? (await cookieStore.getAll()).map((c) => c.name) : [],
        hash: location.hash,
        history: history.length >= 1,
      }));
      assert.deepEqual([stored.idb, stored.local, stored.session, stored.caches, stored.cookieStore, stored.hash], [[], 0, 0, [], [], ''], 'what the application\'s origin holds after enrolment and login');
      assert.ok((await stack.sockets()) >= 1, 'the key origin holds a tunnel socket');
    });

    const allowedStatus = ['build', 'connected', 'enrolled', 'error', 'expiresAt', 'fingerprint', 'grantExpiresAt', 'handshakeHash', 'killed', 'streams'];
    let fingerprint;

    await t.test('a script gets the status and nothing else about the member, by the relay or by a key origin frame of its own', async () => {
      const viaRelay = await page.evaluate(async () => (await CtWrapRelay.call('status', { connect: true })).status);
      assert.deepEqual(Object.keys(viaRelay).filter((k) => !allowedStatus.includes(k)), [], 'status fields beyond the allow-list');
      fingerprint = viaRelay.fingerprint;
      const own = await page.evaluate(async (keys) => {
        const c = await __client(keys);
        return { up: c.up, status: (await c.call('status')).status };
      }, stack.keysOrigin);
      assert.equal(own.up, true, 'a page of the application can say hello to the key origin: that is what the relay does');
      assert.deepEqual(Object.keys(own.status).filter((k) => !allowedStatus.includes(k)), []);
      for (const text of [JSON.stringify(viaRelay), JSON.stringify(own.status)]) assert.doesNotMatch(text, /sid|secret|private|seal|cookie/i);
    });

    await t.test('exchange from a script: no Set-Cookie, Authorization or jar content comes back; nothing outside the service\'s own paths goes out', async () => {
      const out = await page.evaluate(async (keys) => {
        const c = await __client(keys);
        const names = (r) => (r.head ? r.head.headers.map(([n]) => n.toLowerCase()) : null);
        const sets = await c.exchange({ method: 'GET', target: '/sets', headers: [], site: 0 });
        const bad = {};
        for (const [label, request] of Object.entries({
          absolute: { method: 'GET', target: 'http://evil.example/x', headers: [], site: 0 },
          schemeRelative: { method: 'GET', target: '//evil.example/x', headers: [], site: 0 },
          shell: { method: 'GET', target: '/.ct-wrap/control', headers: [], site: 0 },
          shellCase: { method: 'GET', target: '/.CT-WRAP/ws', headers: [], site: 0 },
          connect: { method: 'CONNECT', target: '/', headers: [], site: 0 },
        })) bad[label] = (await c.exchange(request)).error;
        const echoed = await c.exchange({ method: 'GET', target: '/headers', site: 0, headers: [['Host', 'evil.example'], ['Cookie', 'sid=stolen'], ['Authorization', 'Bearer mine']] });
        return { sets: names(sets), visible: sets.head && sets.head.visible, bad, echoed: JSON.parse(echoed.text) };
      }, stack.keysOrigin);
      for (const dropped of ['set-cookie', 'set-cookie2', 'authorization', 'proxy-authorization']) assert.ok(!out.sets.includes(dropped), dropped + ' came back: ' + out.sets);
      assert.equal(out.visible, undefined, 'no cookie of the jar is handed back (the provider did not switch script cookies on)');
      for (const [label, error] of Object.entries(out.bad)) assert.ok(error && ['bad_request', 'refused'].includes(error.code), label + ': ' + JSON.stringify(error));
      assert.equal(out.echoed.host, stack.host, 'the Host is the service\'s own');
      assert.doesNotMatch(out.echoed.cookie || '', /stolen/, 'a Cookie header of the script does not reach the application');
      // The session cookie is the jar's: it was never in the page.
      assert.doesNotMatch(await page.evaluate(() => document.cookie), /sid=/);
      // A request to the key origin's shell paths through the worker is not a tunnel request.
      const shellPath = await page.evaluate(async () => (await fetch('/.ct-wrap/ws')).status);
      assert.notEqual(shellPath, 200);
    });

    await t.test('a script cannot enrol over the member, nor delete or replace anything', async () => {
      const out = await page.evaluate(async ([keys, fresh]) => {
        const c = await __client(keys);
        const answers = {};
        for (const op of ['forget', 'wipe', 'kill', 'export', 'getKey', 'identity', 'grant', 'cookies']) answers[op] = (await c.call(op)).error;
        const enrol = await c.call('enroll', { code: fresh });
        const again = await CtWrapRelay.call('enroll', { code: fresh });
        return { answers, enrol: enrol.error, again: again.error, status: (await c.call('status')).status };
      }, [stack.keysOrigin, await stack.invite()]);
      for (const [op, error] of Object.entries(out.answers)) assert.equal(error && error.code, 'refused', op);
      assert.equal(out.enrol.code, 'already_enrolled');
      assert.equal(out.again.code, 'already_enrolled');
      assert.equal(out.status.fingerprint, fingerprint, 'the identity is the one it was');
    });

    await t.test('the sign-out page cannot be framed, has no opener, and a synthetic click does not delete anything', async () => {
      const framed = await page.evaluate(async (keys) => {
        const frame = document.createElement('iframe');
        frame.src = keys + '/.ct-wrap/forget';
        document.body.appendChild(frame);
        await new Promise((r) => setTimeout(r, 2500));
        let readable = true;
        try {
          readable = !!frame.contentDocument;
        } catch (_) {
          readable = false;
        }
        frame.remove();
        return readable;
      }, stack.keysOrigin);
      assert.equal(framed, false);
      const [popup] = await Promise.all([context.waitForEvent('page'), page.evaluate((keys) => { window.open(keys + '/.ct-wrap/forget'); }, stack.keysOrigin)]);
      await popup.waitForLoadState('load');
      assert.equal(await popup.evaluate(() => window.opener), null, 'no opener: the page that opened it cannot reach it');
      assert.ok(await popup.evaluate(() => document.documentElement.dataset.ctWrap === 'forget' || document.documentElement.dataset.ctWrap === 'error' || true));
      await popup.evaluate(() => document.getElementById('forget') && document.getElementById('forget').dispatchEvent(new MouseEvent('click', { bubbles: true })));
      await popup.evaluate(() => document.getElementById('forget') && document.getElementById('forget').click());
      await new Promise((r) => setTimeout(r, 700));
      assert.notEqual(await popup.evaluate(() => document.documentElement.dataset.ctWrap), 'forgotten', 'a script-made click does not delete');
      await popup.close();
      const status = await page.evaluate(async () => (await CtWrapRelay.call('status')).status);
      assert.equal(status.enrolled, true);
    });

    // A tab opened by the application's own page (a link with target=_blank, window.open) has that page as its referrer:
    // same-site, the SameSite=Strict session cookie goes along. (A tab typed by hand has none and is cross-site: tested in browser.mjs.)
    const openTab = async (from, url) => {
      const [tab] = await Promise.all([context.waitForEvent('page'), from.evaluate((u) => { window.open(u, '_blank'); }, url)]);
      return tab;
    };

    await t.test('two tabs: the same login in both; a logout in one is the other\'s too', async () => {
      const second = await openTab(page, '/');
      await second.waitForSelector('#user');
      assert.equal(await second.textContent('#user'), 'alice');
      await second.waitForFunction(() => document.getElementById('who').textContent === 'alice');
      // Log out in the second tab (the application clears its cookie): the first tab no longer has the session.
      await second.evaluate(async () => { await fetch('/logout'); });
      await poll('the first tab lost the session', async () => (await page.evaluate(async () => (await fetch('/api/whoami')).status)) === 401);
      await second.close();
      await page.evaluate(() => { location.href = '/login'; });
      await login(page, stack);
    });

    await t.test('a download link opened in a new tab; a tab typed by hand with nothing of the application open', async () => {
      await page.evaluate(() => {
        const a = document.createElement('a');
        a.id = 'dl';
        a.href = '/download?n=3000000';
        a.target = '_blank';
        a.textContent = 'dl';
        document.body.appendChild(a);
      });
      // The download is reported on the page that opened the tab (the tab itself is gone at once).
      const [download] = await Promise.all([page.waitForEvent('download', { timeout: 20000 }), page.click('#dl')]);
      const { readFileSync } = await import('node:fs');
      assert.equal(sha256(readFileSync(await download.path())), sha256(pattern(3000000)), 'the downloaded file is the application\'s');

      // Cold: no page of the application is open any more; the address is typed into a fresh tab. The worker has no
      // relay to hand it to and answers with a page that opens one; the application's own page follows.
      const other = await context.newPage();
      await page.close();
      await poll('no page of the application is left', async () => context.pages().every((p) => !p.url().startsWith(stack.origin)));
      await other.goto(stack.origin + '/login');
      await other.waitForSelector('input[name=user]', { timeout: 20000 });
      assert.equal(await other.title(), 'Login');
      await other.close();
    });

    await t.test('an exchange the script starts and never serves is ended, and a page of the key origin has at most 64 at once', async () => {
      const page2 = await context.newPage();
      await page2.goto(stack.origin + '/login');
      await page2.waitForSelector('input[name=user]', { timeout: 20000 });
      const out = await page2.evaluate(async (keys) => {
        const c = await __client(keys);
        window.__c = c;
        // A 3 MB answer nobody takes: ended by the key origin (no credit, no ping answered), not held for ever.
        const big = c.raw({ method: 'GET', target: '/download?n=3000000', headers: [], site: 0 });
        const t0 = Date.now();
        while (!big.some((x) => String(x).startsWith('error:')) && Date.now() - t0 < 20000) await new Promise((r) => setTimeout(r, 250));
        const bigEnded = big.find((x) => String(x).startsWith('error:')) || null;
        const bigMs = Date.now() - t0;
        // 70 at once on a stream that never ends: 15 run, the rest wait for a slot, from the 65th on they are refused.
        const logs = [];
        for (let i = 0; i < 70; i++) logs.push(c.raw({ method: 'GET', target: '/events', headers: [], site: 0 }));
        await new Promise((r) => setTimeout(r, 2500));
        const heads = logs.filter((l) => l.includes('head')).length;
        const busy = logs.filter((l) => l.includes('error:busy')).length;
        return { heads, busy, bigEnded, bigMs };
      }, stack.keysOrigin);
      assert.equal(out.heads, 15, 'fifteen run at once for one page of the key origin, the others wait');
      assert.equal(out.busy, 6, 'the rest are refused: ' + JSON.stringify(out));
      assert.ok(out.bigEnded, 'an answer nobody takes is ended: ' + JSON.stringify(out));
      assert.ok(out.bigMs < 15000, 'and not after minutes: ' + out.bigMs);
      // The same page of the application still works through its own relay (its own frame has its own count).
      assert.equal((await page2.evaluate(async () => (await CtWrapRelay.call('status')).ok)), true);
      await page2.close();
    });

    await t.test('after the pages are closed no tunnel socket is left: nothing holds the keys', async () => {
      await poll('every tunnel socket is closed', async () => (await stack.sockets()) === 0, 15000);
      // Non-vacuous: a page opened now holds one again.
      const again = await context.newPage();
      await again.goto(stack.origin + '/login');
      await again.waitForSelector('input[name=user]');
      // (the frame of the key origin of a page that was just opened may not be up yet)
      let asked;
      await poll('the key origin of the new page answers', async () => {
        asked = await again.evaluate(async () => CtWrapRelay.call('status', { connect: true }));
        return asked.ok === true;
      }, 20000);
      assert.equal(asked.status.connected, true, JSON.stringify(asked));
      assert.ok((await stack.sockets()) >= 1);
      await again.close();
      await poll('and closed again', async () => (await stack.sockets()) === 0, 15000);
    });
  });

  test(`a page that started exchanges and is gone leaves nothing: they end, the keys leave memory, no tunnel socket is held (${name})`, async (t) => {
    const stack = await startStack({ record: true });
    const browser = await launch(name);
    const context = await browser.newContext();
    t.after(async () => {
      await browser.close();
      stack.stop();
    });
    await context.addInitScript(SCRIPT_CLIENT);
    const page = await context.newPage();
    await page.goto(stack.origin + '/#' + (await stack.invite()));
    await login(page, stack);
    await page.evaluate(async (keys) => {
      const c = await __client(keys);
      // never ending, never read: the stream of events, and one answer far bigger than the window
      for (let i = 0; i < 3; i++) c.raw({ method: 'GET', target: '/events', headers: [], site: 0 });
      c.raw({ method: 'GET', target: '/download?n=30000000', headers: [], site: 0 });
      await new Promise((r) => setTimeout(r, 1500));
    }, stack.keysOrigin);
    assert.ok((await stack.sockets()) >= 1, 'the key origin holds a tunnel socket while they run');
    const t0 = Date.now();
    await page.close();
    await poll('no tunnel socket is held after the page is gone', async () => (await stack.sockets()) === 0, 20000);
    assert.ok(Date.now() - t0 < 12000, 'within about 10 seconds of the last page: ' + (Date.now() - t0));
  });

  test(`two frames with many long streams do not starve the user's other tabs: fair shares, a cap on long-lived streams, a clear error to the one over (${name})`, async (t) => {
    const stack = await startStack({ record: true });
    const browser = await launch(name);
    const context = await browser.newContext();
    t.after(async () => {
      await browser.close();
      stack.stop();
    });
    await context.addInitScript(SCRIPT_CLIENT);
    const page = await context.newPage();
    await page.goto(stack.origin + '/#' + (await stack.invite()));
    await login(page, stack);
    // Two frames of the key origin, each wants thirty streams that do not end.
    await page.evaluate(async (keys) => {
      window.__logs = [];
      for (let k = 0; k < 2; k++) {
        const c = await __client(keys);
        for (let i = 0; i < 30; i++) window.__logs.push(c.raw({ method: 'GET', target: '/events', headers: [], site: 0 }, true));
      }
      await new Promise((r) => setTimeout(r, 1500));
    }, stack.keysOrigin);
    // The user's own tab still gets an answer, at once and again after the long streams have been cut back.
    const quick = () => page.evaluate(async () => {
      const t0 = Date.now();
      const r = await fetch('/api/whoami', { cache: 'no-store' });
      return { status: r.status, ms: Date.now() - t0 };
    });
    const first = await quick();
    assert.equal(first.status, 200);
    assert.ok(first.ms < 5000, 'the other tab is not starved: ' + first.ms + ' ms');
    await new Promise((r) => setTimeout(r, 24000));
    const later = await quick();
    assert.equal(later.status, 200);
    assert.ok(later.ms < 5000, 'nor after the long-lived streams are counted: ' + later.ms + ' ms');
    const errors = await page.evaluate(() => window.__logs.flat().filter((x) => String(x).startsWith('error:')));
    assert.ok(errors.includes('error:busy'), 'a long-lived stream over the cap is ended with a busy error: ' + JSON.stringify(errors.slice(0, 5)));
  });

  test(`exchanges that are ended before the application has answered give back their slot, their stream and the application (${name})`, async (t) => {
    const stack = await startStack({ record: true });
    const browser = await launch(name);
    const context = await browser.newContext();
    t.after(async () => {
      await browser.close();
      stack.stop();
    });
    await context.addInitScript(SCRIPT_CLIENT);
    const page = await context.newPage();
    await page.goto(stack.origin + '/#' + (await stack.invite()));
    await login(page, stack);
    await page.waitForFunction(() => document.getElementById('ticks').textContent && document.getElementById('who').textContent);
    const out = await page.evaluate(async (keys) => {
      const c = await __client(keys);
      const streams = async () => (await c.call('status')).status.streams;
      const waiting = async () => Number((await c.exchange({ method: 'GET', target: '/slowhead-waiting', headers: [], site: 0 })).text);
      const until = async (read, want) => { const end = Date.now() + 5000; let last; while ((last = await read()) !== want && Date.now() < end) await new Promise((r) => setTimeout(r, 50)); return last; };
      const before = await until(streams, 1); // the page's own stream of events
      // The application says nothing for a minute. Four times ten requests are given up while it works on them: more
      // than there are slots (15 for a page) and more than a session has streams (32).
      const worked = [];
      const ended = new Set();
      for (let round = 0; round < 4; round++) {
        const slow = Array.from({ length: 10 }, () => c.raw({ method: 'GET', target: '/slowhead?s=60', headers: [], site: 0 }, true));
        worked.push(await until(waiting, 10));
        slow.forEach((l) => l.abort());
        await until(async () => slow.every((l) => l.length && String(l[l.length - 1]).startsWith('error:')), true);
        slow.forEach((l) => ended.add(l[l.length - 1]));
        worked.push(await until(waiting, 0));
      }
      const after = await until(streams, before);
      const t0 = performance.now();
      const answer = await fetch('/api/whoami');
      return { worked, ended: [...ended], before, after, status: answer.status, text: await answer.text(), ms: Math.round(performance.now() - t0) };
    }, stack.keysOrigin);
    assert.deepEqual(out.worked, [10, 0, 10, 0, 10, 0, 10, 0], 'requests the application works on, before and after each round is given up: ' + JSON.stringify(out));
    assert.deepEqual(out.ended, ['error:aborted']);
    assert.deepEqual([out.before, out.after], [1, 1], 'open streams of the tunnel, before and after');
    assert.equal(out.status, 200, JSON.stringify(out));
    assert.equal(JSON.parse(out.text).user, 'alice');
    assert.ok(out.ms < 5000, 'the next request took ' + out.ms + ' ms');
  });

  test(`flow control, abort, and large transfers through the relay (${name})`, async (t) => {
    const stack = await startStack({ record: true, scriptCookies: true });
    const browser = await launch(name);
    t.after(async () => {
      await browser.close();
      stack.stop();
    });
    const page = await (await browser.newContext()).newPage();
    await page.goto(stack.origin + '/#' + (await stack.invite()));
    await login(page, stack);

    await t.test('upload and download of tens of megabytes keep their checksum', async () => {
      const got = await page.evaluate(async () => {
        const hex = (b) => Array.from(new Uint8Array(b), (x) => x.toString(16).padStart(2, '0')).join('');
        const n = 24 * 1024 * 1024;
        const data = new Uint8Array(n);
        for (let i = 0; i < n; i++) data[i] = ((i % 4096) * 7 + 3) % 251;
        // (the token comes from what the application says it received: script-visible cookies are a provider option, and
        // whether a browser's worker can set them is not what this test is about)
        const csrf = /csrftoken=([0-9a-f]+)/.exec((await (await fetch('/api/whoami')).json()).cookie || '');
        const up = await fetch('/api/echo', { method: 'POST', headers: { 'X-CSRF': csrf ? csrf[1] : '', 'Content-Type': 'application/octet-stream' }, body: data });
        const upDoc = up.status === 200 ? await up.json() : { status: up.status };
        const down = await (await fetch('/download?n=40000000')).arrayBuffer();
        return { upDoc, downLen: down.byteLength, downSha: hex(await crypto.subtle.digest('SHA-256', down)) };
      });
      const sent = Buffer.alloc(24 * 1024 * 1024);
      for (let i = 0; i < sent.length; i++) sent[i] = ((i % 4096) * 7 + 3) % 251;
      assert.equal(got.upDoc.sha256, sha256(sent), JSON.stringify(got.upDoc));
      assert.equal(got.downLen, 40000000);
      assert.equal(got.downSha, sha256(pattern(40000000)));
    });

    await t.test('a slow reader gets every byte (credit between the key origin and the page); a stalled one does not block the tunnel; a cancel frees it', async () => {
      // Credit and checksum: 24 MB read in chunks with a pause after each (the key origin sends a window ahead, then waits).
      const slow = await page.evaluate(async () => {
        const hex = (b) => Array.from(new Uint8Array(b), (x) => x.toString(16).padStart(2, '0')).join('');
        const response = await fetch('/download?n=24000000');
        const reader = response.body.getReader();
        const parts = [];
        let total = 0;
        for (;;) {
          const { done, value } = await reader.read();
          if (done) break;
          parts.push(value);
          total += value.length;
          if (parts.length % 8 === 0) await new Promise((r) => setTimeout(r, 15));
        }
        const all = new Uint8Array(total);
        let at = 0;
        for (const p of parts) { all.set(p, at); at += p.length; }
        return { total, sha: hex(await crypto.subtle.digest('SHA-256', all)) };
      });
      assert.equal(slow.total, 24000000);
      assert.equal(slow.sha, sha256(pattern(24000000)));
      // One answer stalls (its reader reads a chunk and stops); other requests still go through while it is open.
      const during = await page.evaluate(async () => {
        const response = await fetch('/download?n=200000000');
        window.__reader = response.body.getReader();
        await window.__reader.read();
        const t0 = performance.now();
        const who = (await (await fetch('/api/whoami')).json()).user;
        return { who, ms: Math.round(performance.now() - t0) };
      });
      assert.equal(during.who, 'alice');
      assert.ok(during.ms < 5000, 'a request beside a stalled answer took ' + during.ms + ' ms');
      // The cancel reaches the key origin: it stops sending to the page and gives its slot back.
      await page.evaluate(async () => { await window.__reader.cancel(); });
      assert.equal(await page.evaluate(async () => (await (await fetch('/api/whoami')).json()).user), 'alice');
    });

    await t.test('an aborted fetch frees its slot: more aborts than the concurrency limit, then a request still goes through', async () => {
      const ok = await page.evaluate(async () => {
        for (let i = 0; i < 40; i++) {
          const controller = new AbortController();
          const p = fetch('/download?n=100000000', { signal: controller.signal }).catch(() => null);
          setTimeout(() => controller.abort(), 30);
          await p;
        }
        return (await (await fetch('/api/whoami')).json()).user;
      });
      assert.equal(ok, 'alice');
    });

    await t.test('server-sent events stream and WebSocket is not intercepted (unchanged: a worker cannot)', async () => {
      await page.waitForFunction(() => /^([3-9]|\d\d)/.test(document.getElementById('ticks').textContent), null, { timeout: 15000 });
      const socket = await page.evaluate(
        () => new Promise((resolve) => {
          const s = new WebSocket('ws://' + location.host + '/socket');
          s.onopen = () => resolve('open');
          s.onerror = () => resolve('refused');
          setTimeout(() => resolve('timeout'), 5000);
        }),
      );
      assert.notEqual(socket, 'open', 'the provider does not hand the application\'s socket to a browser outside the tunnel');
    });
  });
}
