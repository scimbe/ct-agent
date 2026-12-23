// The key origin on its own (docs/wrap-key-origin.md, step 2): a script that runs in the application's
// origin -- here a page the test serves at that origin, with no worker and no relay -- frames the key
// origin and speaks its operations. What the script gets, and what it cannot get, is what this file
// pins; the relay, the worker and the whole application through them are tested in browser.mjs.
//
//   CT_WRAP_BUNDLE=... CT_WRAP_PROVIDER=... [CT_WRAP_BROWSERS="chromium firefox webkit"] node --test keys.mjs
import test from 'node:test';
import assert from 'node:assert/strict';
import { startStack } from './lib.mjs';
import { BROWSERS, launch, openHarness, poll } from './harness.mjs';

const headerNames = (head) => head.headers.map(([n]) => n.toLowerCase());
const databases = async (frame) => (await frame.evaluate(() => indexedDB.databases())).map((d) => d.name);
const keysFrame = (page, stack) => page.frames().find((f) => f.url().startsWith(stack.keysOrigin));

for (const name of BROWSERS) {
  test(`the key origin: operations, what a script of the application cannot get, forget and kill (${name})`, async (t) => {
    const stack = await startStack({ grantSecs: 900 });
    const browser = await launch(name);
    const context = await browser.newContext();
    t.after(async () => {
      await browser.close();
      stack.stop();
    });
    const page = await openHarness(context, stack);
    const call = (op, data) => page.evaluate(([o, d]) => H.call(o, d), [op, data]);
    const exchange = (request, options) => page.evaluate(([r, o]) => H.exchange(r, o), [request, options]);
    let fingerprint;

    await t.test('hello and status without a member', async () => {
      assert.equal(await page.evaluate((k) => H.start(k), stack.keysOrigin), true, 'the key origin answered the page of its application');
      const hello = await call('hello');
      assert.equal(hello.ok, true);
      assert.equal(hello.enrolled, false);
      assert.equal(hello.build, stack.build);
      const status = (await call('status')).status;
      assert.equal(status.enrolled, false);
      assert.equal(status.build, stack.build);
    });

    await t.test('an invitation code reaches the key origin and enrols it; nothing of it is in the application\'s origin', async () => {
      const code = await stack.invite();
      const answer = await call('enroll', { code });
      assert.equal(answer.ok, true, JSON.stringify(answer));
      fingerprint = answer.result.fingerprint;
      assert.match(fingerprint, /^([a-z2-7]{5}-){3}[a-z2-7]{5}$/);
      const status = (await call('status', { connect: true })).status;
      assert.equal(status.enrolled, true);
      assert.equal(status.connected, true, JSON.stringify(status.error));
      assert.equal(status.fingerprint, fingerprint);
      assert.ok((await stack.sessions()).includes(status.handshakeHash), 'the key origin holds the session the provider saw');
      // The application's origin stores nothing.
      assert.deepEqual(await page.evaluate(async () => ({ idb: (await indexedDB.databases()).map((d) => d.name), ls: localStorage.length, ss: sessionStorage.length, caches: await caches.keys(), cookies: document.cookie })), { idb: [], ls: 0, ss: 0, caches: [], cookies: '' });
      assert.ok((await databases(keysFrame(page, stack))).includes('ct-wrap'), 'it is in the key origin');
    });

    await t.test('a second enrolment is refused and leaves the identity as it was', async () => {
      const again = await call('enroll', { code: await stack.invite() });
      assert.equal(again.ok, false);
      assert.equal(again.error.code, 'already_enrolled');
      assert.equal((await call('status')).status.fingerprint, fingerprint);
    });

    await t.test('exchange: sign in through the tunnel; the jar is the key origin\'s and the cookies never come back', async () => {
      const login = await exchange({ method: 'GET', target: '/login', headers: [['Accept', 'text/html']], site: 0 });
      assert.equal(login.head.status, 200, JSON.stringify(login.error));
      assert.match(login.text, /<h1>Login<\/h1>/);
      assert.ok(!headerNames(login.head).includes('set-cookie'), 'no Set-Cookie reaches the page: ' + headerNames(login.head));
      const csrf = /name="csrf" value="([0-9a-f]+)"/.exec(login.text)[1];
      const post = await exchange({
        method: 'POST', target: '/login', site: 0,
        headers: [['Content-Type', 'application/x-www-form-urlencoded']],
        bodyText: 'user=alice&password=correct+horse&csrf=' + csrf,
      });
      assert.equal(post.head.status, 303, JSON.stringify(post.error));
      assert.ok(!headerNames(post.head).includes('set-cookie'));
      const who = JSON.parse((await exchange({ method: 'GET', target: '/api/whoami', headers: [], site: 0 })).text);
      assert.equal(who.user, 'alice');
      assert.match(who.cookie, /sid=[0-9a-f]{32}/, 'the application got the session cookie from the jar');
      assert.equal(who.host, stack.host, 'the Host the application sees is its own public one');
      assert.equal(await page.evaluate(() => document.cookie), '', 'a script of the application sees no cookie');
    });

    await t.test('exchange hands back no Set-Cookie, Set-Cookie2, Authorization or Proxy-Authorization, and the jar still has the cookies', async () => {
      const sets = await exchange({ method: 'GET', target: '/sets', headers: [], site: 0 });
      assert.equal(sets.head.status, 200);
      const names = headerNames(sets.head);
      for (const dropped of ['set-cookie', 'set-cookie2', 'authorization', 'proxy-authorization']) assert.ok(!names.includes(dropped), dropped + ' in ' + names);
      assert.ok(names.includes('x-plain'), 'other headers pass');
      assert.equal(sets.head.visible, undefined, 'script-visible cookies are not handed back unless the provider switched that on');
      const echoed = JSON.parse((await exchange({ method: 'GET', target: '/headers', headers: [], site: 0 })).text);
      assert.match(echoed.cookie, /hidden=top-secret-cookie/, 'the HttpOnly cookie went from the jar to the application');
      assert.match(echoed.cookie, /sid=/);
    });

    await t.test('exchange cannot name the host, a cookie, the shell\'s paths or another service', async () => {
      const echoed = JSON.parse((await exchange({ method: 'GET', target: '/headers', site: 0, headers: [['Host', 'evil.example'], ['Cookie', 'sid=stolen'], ['X-Plain', 'kept'], ['Content-Length', '999']] })).text);
      assert.equal(echoed.host, stack.host);
      assert.doesNotMatch(echoed.cookie || '', /stolen/);
      assert.equal(echoed['x-plain'], 'kept');
      for (const [target, code] of [['/.ct-wrap/control', 'refused'], ['/.CT-wrap/ws', 'refused'], ['//evil.example/x', 'bad_request'], ['/a b', 'bad_request'], ['x', 'bad_request']]) {
        const out = await exchange({ method: 'GET', target, headers: [], site: 0 });
        assert.equal(out.error && out.error.code, code, target + ' ' + JSON.stringify(out));
        assert.equal(out.head, null);
      }
      const connect = await exchange({ method: 'CONNECT', target: '/', headers: [], site: 0 });
      assert.equal(connect.error.code, 'bad_request');
      // The request names a service: it is ignored, the stream is `web`.
      const service = await exchange({ method: 'GET', target: '/api/whoami', headers: [], site: 0, service: 'ct-wrap:grant' });
      assert.equal(service.head.status, 200);
      assert.equal(JSON.parse(service.text).user, 'alice');
    });

    await t.test('no operation reads, signs, decrypts, exports or deletes', async () => {
      for (const op of ['forget', 'wipe', 'kill', 'export', 'getKey', 'identity', 'sign', 'decrypt', 'cookies', 'grant', 'token', 'enrol', '__proto__', '']) {
        const out = await call(op);
        assert.equal(out.ok, false, op);
        assert.equal(out.error.code, 'refused', op);
      }
      assert.equal((await call('status')).status.enrolled, true, 'nothing was deleted');
    });

    await t.test('a sibling subdomain and a foreign site cannot talk to the key origin, nor frame it', async () => {
      for (const host of [stack.names.sibling, stack.names.foreign]) {
        const other = await openHarness(context, stack, host);
        const ready = await other.evaluate((k) => H.start(k), stack.keysOrigin);
        assert.equal(ready, false, host + ' got an answer');
        const frame = keysFrame(other, stack);
        const shown = frame ? await frame.evaluate(() => document.documentElement.dataset.ctWrap).catch(() => 'blocked') : 'blocked';
        assert.notEqual(shown, 'keys', host + ' framed the key origin');
        await other.close();
      }
      // The key origin's own page, opened by itself, answers nobody: there is no parent.
      const top = await context.newPage();
      await top.goto(stack.keysOrigin + '/.ct-wrap/k.html');
      assert.equal(await top.evaluate(() => document.documentElement.dataset.ctWrap), 'keys');
      await top.close();
      assert.equal((await call('status')).status.enrolled, true, 'and the real page still works');
    });

    await t.test('the forget page cannot be framed', async () => {
      const other = await openHarness(context, stack);
      const ready = await other.evaluate((k) => H.start(k, '/.ct-wrap/forget'), stack.keysOrigin);
      assert.equal(ready, false);
      const frame = other.frames().find((f) => f.url().includes('/.ct-wrap/forget'));
      const shown = frame ? await frame.evaluate(() => document.documentElement.dataset.ctWrap).catch(() => 'blocked') : 'blocked';
      assert.notEqual(shown, 'forget');
      await other.close();
    });

    await t.test('the forget page, opened by itself, deletes the keys on a click; WebKit keeps a separate store for the frame', async () => {
      const forget = await context.newPage();
      await forget.goto(stack.keysOrigin + '/.ct-wrap/forget');
      await forget.waitForSelector('html[data-ct-wrap=forget]');
      assert.equal(await forget.isDisabled('#forget'), false);
      assert.deepEqual(await forget.evaluate(() => [window.top === window, window.opener]), [true, null], 'top-level, no opener');
      await forget.click('#forget');
      await forget.waitForSelector('html[data-ct-wrap=forgotten]');
      await forget.close();
      const fresh = await openHarness(context, stack);
      await fresh.evaluate((k) => H.start(k), stack.keysOrigin);
      const status = (await fresh.evaluate(() => H.call('status'))).status;
      if (name === 'webkit') {
        // WebKit gives a frame its own storage, apart from the same origin's top-level storage: the
        // sign-out page deletes the latter. Documented limit (docs/wrap-key-origin.md).
        assert.equal(status.enrolled, true);
      } else {
        assert.equal(status.enrolled, false, 'the keys are gone');
      }
      await fresh.close();
    });

    await t.test('the provider\'s kill switch empties the key origin without any page of the application running it', async () => {
      // Chromium and Firefox are empty after the forget test; WebKit's framed store is not (see above).
      if (!(await call('status')).status.enrolled) {
        const again = await call('enroll', { code: await stack.invite() });
        assert.equal(again.ok, true, JSON.stringify(again));
      }
      assert.ok((await databases(keysFrame(page, stack))).includes('ct-wrap'));
      await stack.kill();
      const killed = await openHarness(context, stack);
      await killed.evaluate((k) => H.start(k), stack.keysOrigin);
      await poll('the key origin deletes its database', async () => !(await databases(keysFrame(killed, stack))).includes('ct-wrap'));
      const status = (await killed.evaluate(() => H.call('status'))).status;
      assert.equal(status.enrolled, false);
      assert.equal(status.killed, true);
      await stack.unkill();
      await killed.close();
    });
  });
}

test('with a key origin on another site a browser that partitions third-party storage keeps the framed store apart from the top-level one (Chromium, partitioning switched on)', async (t) => {
  if (!BROWSERS.includes('chromium')) return t.skip('chromium not selected');
  const stack = await startStack({ layout: 'cross' });
  const browser = await launch('chromium');
  const context = await browser.newContext();
  t.after(async () => {
    await browser.close();
    stack.stop();
  });
  const page = await openHarness(context, stack);
  assert.equal(await page.evaluate((k) => H.start(k), stack.keysOrigin), true);
  const answer = await page.evaluate(([c]) => H.call('enroll', { code: c }), [await stack.invite()]);
  assert.equal(answer.ok, true, JSON.stringify(answer));
  assert.ok((await databases(keysFrame(page, stack))).includes('ct-wrap'));
  // The same origin, opened by itself: another partition. (If this were the same store, partitioning would be off.)
  const top = await context.newPage();
  await top.goto(stack.keysOrigin + '/.ct-wrap/k.html');
  assert.ok(!(await top.evaluate(() => indexedDB.databases()).then((d) => d.map((x) => x.name))).includes('ct-wrap'), 'a top-level visit of the key origin is not the framed store');
});
