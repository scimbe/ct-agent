// Signing out, from the application's status page, in every browser and layout (docs/wrap-key-origin.md,
// "Signing out"): the key origin's own frame is shown, the user types the word that frame draws, and the keys
// are gone from the storage the application's pages use -- also where a window of its own would not reach it
// (WebKit; a key origin on another site with partitioned storage). What a page of the application cannot do:
// start it, fill it in, press it. And the window of its own says truthfully what it found.
//
//   CT_WRAP_BUNDLE=... CT_WRAP_PROVIDER=... [CT_WRAP_BROWSERS="chromium firefox webkit"] node --test signout.mjs
import test from 'node:test';
import assert from 'node:assert/strict';
import { startStack } from './lib.mjs';
import { BROWSERS, launch, poll } from './harness.mjs';

// Whether the key origin's store holds the member: the database may exist empty (a page that asks the engine
// about its state opens it), so "gone" is asked of the record, without creating anything.
const hasMember = (frame) =>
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

async function enrolled(browser, stack) {
  const context = await browser.newContext();
  const page = await context.newPage();
  await page.goto(stack.origin + '/#' + (await stack.invite()));
  await page.waitForSelector('input[name=user]', { timeout: 30000 });
  await page.goto(stack.origin + '/.ct-wrap/');
  await page.waitForSelector('html[data-ct-wrap=ready]', { timeout: 30000 });
  await page.waitForSelector('#signout:not([hidden])', { timeout: 30000 });
  return { context, page };
}

for (const layout of ['sibling', 'cross']) {
  for (const name of BROWSERS) {
    test(`sign out in the key origin's own frame: typed word, the user's own keystrokes, the keys really gone (${name}, ${layout})`, async (t) => {
      const stack = await startStack({ layout });
      const browser = await launch(name);
      t.after(async () => {
        await browser.close();
        stack.stop();
      });
      const { page } = await enrolled(browser, stack);
      const frame = () => keysFrame(page, stack);
      assert.equal(await hasMember(frame()), true, 'the framed key origin holds the member');

      // Not shown: nothing to press. A script cannot make it deletable from the outside: the page's own
      // buttons and fields are in another origin, and what it can send over its port has no such operation.
      assert.equal(await frame().evaluate(() => document.getElementById('so-go').disabled), true);
      const refused = await page.evaluate(async (origin) => {
        const f = document.createElement('iframe');
        f.hidden = true;
        f.src = origin + '/.ct-wrap/k.html';
        document.body.appendChild(f);
        await new Promise((r) => f.addEventListener('load', r, { once: true }));
        const c = new MessageChannel();
        const answers = [];
        c.port1.onmessage = (e) => answers.push(e.data);
        f.contentWindow.postMessage({ t: 'ct-hello' }, origin, [c.port2]);
        await new Promise((r) => setTimeout(r, 800));
        for (const op of ['wipe', 'forget', 'signout', 'delete']) c.port1.postMessage({ id: op, op });
        await new Promise((r) => setTimeout(r, 800));
        return answers.filter((a) => typeof a.id === 'string').map((a) => [a.id, a.ok, a.error && a.error.code]);
      }, stack.keysOrigin);
      assert.deepEqual(refused, [['wipe', false, 'refused'], ['forget', false, 'refused'], ['signout', false, 'refused'], ['delete', false, 'refused']]);
      assert.equal(await hasMember(frame()), true, 'nothing was deleted by a script');

      // The status page shows the frame. Its word is in the key origin's document only.
      await page.click('#signout');
      await page.waitForSelector('iframe.ct-keys-open');
      await poll('the box is enabled for typing', async () => (await frame().evaluate(() => document.visibilityState + ':' + window.innerWidth)).startsWith('visible:'));
      const word = await frame().evaluate(() => document.getElementById('so-word').textContent);
      assert.match(word, /^[a-z]+-\d\d$/);
      assert.equal(await page.evaluate((w) => document.documentElement.outerHTML.includes(w), word), false, 'the word is not in the application\'s page');

      // A script's synthetic input and submit (even run inside the frame: stronger than the application can) change nothing.
      await frame().evaluate((w) => {
        const input = document.getElementById('so-input');
        input.value = w;
        input.dispatchEvent(new Event('input', { bubbles: true }));
        document.getElementById('so-form').requestSubmit();
      }, word);
      await new Promise((r) => setTimeout(r, 800));
      assert.equal(await hasMember(frame()), true, 'synthetic events delete nothing');
      assert.equal(await frame().evaluate(() => document.getElementById('so-input').value), '', 'a synthetic input is not taken');

      // Wrong word: still disabled. Right word, typed: the button turns on; the press deletes.
      await frame().locator('#so-input').click();
      await page.keyboard.type('wrong-00');
      assert.equal(await frame().evaluate(() => document.getElementById('so-go').disabled), true);
      await frame().locator('#so-input').fill('');
      await frame().locator('#so-input').pressSequentially(word);
      await poll('the button is on', async () => (await frame().evaluate(() => !document.getElementById('so-go').disabled)));
      // (a browser ignores mouse presses for a moment in a frame that has just been shown; a person types longer than that)
      await new Promise((r) => setTimeout(r, 1500));
      await frame().locator('#so-go').click();
      // The application's page learns of it (the frame is hidden again, the invitation is asked for) and the
      // record is gone from the store, asked of the browser.
      await page.waitForSelector('html[data-ct-wrap=invite]', { timeout: 20000 });
      assert.equal(await hasMember(frame()), false, 'the member of the key origin is gone');
      // Only the reference provider can be asked how many tunnel sockets are open.
      if (stack.sockets) assert.ok((await stack.sockets()) <= 1, 'no second session was opened');
    });

    test(`the window of its own says what it found: ${name}, ${layout}`, async (t) => {
      const stack = await startStack({ layout });
      const browser = await launch(name);
      t.after(async () => {
        await browser.close();
        stack.stop();
      });
      const { context, page } = await enrolled(browser, stack);
      const [forget] = await Promise.all([context.waitForEvent('page'), page.click('#forget')]);
      await forget.waitForSelector('html[data-ct-wrap=forget]');
      await forget.waitForTimeout(500);
      const found = await forget.evaluate(() => document.documentElement.dataset.ctWrapFound || 'yes');
      assert.equal(await hasMember(keysFrame(page, stack)), true);
      await forget.click('#forget');
      await forget.waitForSelector('html[data-ct-wrap=forgotten], #forget:not([disabled])', { timeout: 20000 });
      await forget.waitForTimeout(500);
      const text = await forget.textContent('#state');
      const framedAfter = await hasMember(keysFrame(page, stack)).catch(() => false);
      if (found === 'none') {
        // This window cannot see the storage the pages use: it says so, and the keys are still where they were.
        assert.match(text, /no keys|nothing was deleted/i);
        assert.equal(framedAfter, true, 'the window said nothing was deleted, and nothing was');
      } else {
        assert.match(text, /deleted/i);
        assert.equal(framedAfter, false, 'the window said it deleted them, and they are gone from the frame\'s storage');
      }
    });
  }
}
