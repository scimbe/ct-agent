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
    const after = await page.evaluate(async () => {
      try {
        const r = await fetch('/api/whoami');
        return { status: r.status, text: (await r.text()).slice(0, 200) };
      } catch (e) {
        return { status: 'error', text: String(e) };
      }
    });
    assert.notEqual(after.status, 200, 'the request is not answered by the application: ' + JSON.stringify(after));
    assert.doesNotMatch(after.text, /alice/);
    // A script's own exchange through its own frame is refused as well, not carried on the open session.
    await poll('the keys are deleted by the engine', async () => {
      const f = keysFrame(page, stack);
      return f ? !(await memberIn(f).catch(() => true)) : true;
    }, 15000);
    await stack.unkill();
  });
}
