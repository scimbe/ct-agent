// What a hostile party can try against the key origin, beyond a script in the application's page (isolation.mjs):
// an invitation made by another provider, the provider's kill switch while the engine runs. (Downgrade to the
// single-origin shell is argued in docs/wrap-key-origin.md; it has no test here because the old shell is another
// tree.)
//
//   CT_WRAP_BUNDLE=... CT_WRAP_PROVIDER=... [CT_WRAP_BROWSERS="chromium firefox webkit"] node --test hostile.mjs
import test from 'node:test';
import assert from 'node:assert/strict';
import { startStack } from './lib.mjs';
import { BROWSERS, launch, poll } from './harness.mjs';

const memberIn = (frame) =>
  frame.evaluate(async () => {
    if (!(await indexedDB.databases()).some((d) => d.name === 'ct-wrap')) return false;
    const db = await new Promise((resolve, reject) => {
      const r = indexedDB.open('ct-wrap');
      r.onsuccess = () => resolve(r.result);
      r.onerror = () => reject(r.error);
    });
    try {
      if (!db.objectStoreNames.contains('kv')) return false;
      return await new Promise((resolve) => {
        const r = db.transaction('kv').objectStore('kv').get('member');
        r.onsuccess = () => resolve(r.result !== undefined);
        r.onerror = () => resolve(false);
      });
    } finally {
      db.close();
    }
  });
const keysFrame = (page, stack) => page.frames().find((f) => f.url().startsWith(stack.keysOrigin) && f.url().includes('k.html'));

for (const name of BROWSERS) {
  test(`an invitation made by another provider does not bind this browser to that provider's service (${name})`, async (t) => {
    const mine = await startStack({});
    const other = await startStack({});
    const browser = await launch(name);
    t.after(async () => {
      await browser.close();
      mine.stop();
      other.stop();
    });
    const page = await (await browser.newContext()).newPage();
    await page.goto(mine.origin + '/');
    await page.waitForSelector('html[data-ct-wrap=invite]', { timeout: 30000 });
    const hostile = await other.invite();
    // The application's own script can hand the key origin any code it likes (that is its right); it must not take.
    const answer = await page.evaluate(async (code) => CtWrapRelay.call('enroll', { code }), hostile);
    assert.equal(answer.ok, false, 'the code of another provider is refused: ' + JSON.stringify(answer));
    assert.equal(await memberIn(keysFrame(page, mine)), false, 'nothing was stored');
    assert.deepEqual(await mine.sessions(), [], 'no session was built');
    assert.deepEqual(await other.sessions(), [], 'and the other provider saw no session either');
    // The same code, made by this provider, works: the refusal was about the provider, not the shape.
    const good = await page.evaluate(async (code) => CtWrapRelay.call('enroll', { code }), await mine.invite());
    assert.equal(good.ok, true, JSON.stringify(good));
  });

  test(`the provider's kill switch holds while the engine runs: the next request is refused and the keys are deleted (${name})`, async (t) => {
    const stack = await startStack({});
    const browser = await launch(name);
    t.after(async () => {
      await browser.close();
      stack.stop();
    });
    const page = await (await browser.newContext()).newPage();
    await page.goto(stack.origin + '/#' + (await stack.invite()));
    await page.waitForURL(stack.origin + '/login', { timeout: 30000 });
    await page.fill('input[name=user]', 'alice');
    await page.fill('input[name=password]', 'correct horse');
    await page.click('#go');
    await page.waitForURL(stack.origin + '/');
    assert.equal(await page.evaluate(async () => (await fetch('/api/whoami')).status), 200);
    // Longer than the engine's look at the control document is old; the engine is running and holds the session.
    await new Promise((r) => setTimeout(r, 2500));
    await stack.kill();
    // Within seconds: the engine looks at the control document for a request that comes more than 2 s after its last look.
    let after;
    await poll('the request is no longer answered by the application', async () => {
      after = await page.evaluate(async () => {
        try {
          const r = await fetch('/api/whoami');
          return { status: r.status, text: (await r.text()).slice(0, 200) };
        } catch (e) {
          return { status: 'error', text: String(e) };
        }
      });
      return after.status !== 200;
    }, 8000);
    assert.doesNotMatch(after.text, /alice/);
    // A script's own exchange through its own frame is refused as well, not carried on the open session.
    await poll('the keys are deleted by the engine', async () => {
      const f = keysFrame(page, stack);
      return f ? !(await memberIn(f).catch(() => true)) : true;
    }, 15000);
    await stack.unkill();
  });

  test(`after the kill switch an open tab ends cleanly within seconds: its pending request, its next navigation, the member gone (${name})`, async (t) => {
    const stack = await startStack({});
    const browser = await launch(name);
    t.after(async () => {
      await browser.close();
      stack.stop();
    });
    const page = await (await browser.newContext()).newPage();
    await page.goto(stack.origin + '/#' + (await stack.invite()));
    await page.waitForURL(stack.origin + '/login', { timeout: 30000 });
    await page.fill('input[name=user]', 'alice');
    await page.fill('input[name=password]', 'correct horse');
    await page.click('#go');
    await page.waitForURL(stack.origin + '/');
    // A request that is still running when the switch is thrown: a stream that does not end by itself.
    await page.evaluate(() => {
      window.__pending = fetch('/events').then(async (r) => { const reader = r.body.getReader(); for (;;) { const { done } = await reader.read(); if (done) return 'done'; } }).then((x) => x, (e) => 'error');
    });
    await new Promise((r) => setTimeout(r, 1500));
    const t0 = Date.now();
    await stack.kill();
    const ended = await page.evaluate(() => Promise.race([window.__pending, new Promise((r) => setTimeout(() => r('still running'), 15000))]));
    assert.notEqual(ended, 'still running', 'the pending request ends');
    // The next navigation of the same tab: a clear page, not a hang.
    // (The application's worker reloads the tab when it leaves, which can interrupt a navigation: try again.)
    let answer = null;
    for (let i = 0; i < 4 && !answer; i++) answer = await page.goto(stack.origin + '/login', { timeout: 15000 }).catch(() => null);
    assert.ok(answer, 'the navigation completes');
    assert.equal(answer.status(), 503, 'the switched-off page');
    assert.match(await page.content(), /switched off/);
    assert.ok(Date.now() - t0 < 25000, 'within seconds of the switch: ' + (Date.now() - t0));
    await poll('the member is gone from the key origin', async () => {
      const f = keysFrame(page, stack);
      return f ? !(await memberIn(f).catch(() => true)) : true;
    }, 15000);
    assert.equal((await fetch(stack.origin + '/api/whoami')).status, 503);
    // The application's worker has left as well, in every browser.
    await poll('the application\'s worker is unregistered', async () => (await page.evaluate(async () => (await navigator.serviceWorker.getRegistrations()).length)) === 0, 15000);
    await stack.unkill();
  });

  test(`an invitation link opened in a browser that is already set up never reaches the application's scripts: the link points at the shell (${name})`, async (t) => {
    const stack = await startStack({});
    const browser = await launch(name);
    t.after(async () => {
      await browser.close();
      stack.stop();
    });
    const context = await browser.newContext();
    // Every document the browser loads on the application's host outside the shell, with the address it sees.
    const seen = [];
    await context.exposeFunction('__ctSeen', (href) => seen.push(href));
    await context.addInitScript(() => {
      if (location.pathname.startsWith('/.ct-wrap/')) return;
      window.__ctSeen(location.href);
      window.addEventListener('hashchange', () => window.__ctSeen(location.href));
    });
    const page = await context.newPage();
    // First visit by the link of the new form: the shell takes the code to the key origin and goes on to the application.
    await page.goto(stack.origin + '/.ct-wrap/invite#' + (await stack.invite()));
    await page.waitForURL(stack.origin + '/login', { timeout: 30000 });
    // Set up now: a second invitation link of the same form says so and drops the code; the application's scripts do not see it.
    const second = await stack.invite();
    await page.goto(stack.origin + '/.ct-wrap/invite#' + second);
    await page.waitForURL((u) => !u.pathname.startsWith('/.ct-wrap/'), { timeout: 15000 });
    assert.ok(!seen.some((h) => h.includes('ctw1-')), 'no script of the application saw a code in its address: ' + JSON.stringify(seen.filter((h) => h.includes('ctw1-'))));
    // (Links of the earlier form still set a browser up.)
    const other = await (await browser.newContext()).newPage();
    await other.goto(stack.origin + '/#' + second);
    await other.waitForURL(stack.origin + '/login', { timeout: 30000 });
  });
}
