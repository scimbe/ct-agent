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

      // The status page shows the frame. What it asks the user to type is fixed and names the effect and the host.
      await page.click('#signout');
      await page.waitForSelector('iframe.ct-keys-open');
      await poll('the box is shown', async () => (await frame().evaluate(() => document.visibilityState + ':' + window.innerWidth)).startsWith('visible:'));
      const phrase = await frame().evaluate(() => document.getElementById('so-phrase').textContent);
      assert.equal(phrase, 'sign out ' + new URL(stack.origin).host);
      assert.equal(await frame().evaluate(() => document.getElementById('so-word')), null, 'no random word any more');
      const input = () => frame().locator('#so-input');
      const goDisabled = () => frame().evaluate(() => document.getElementById('so-go').disabled);

      // Typing counts only after a press in the field. Focused by a script (what the application's own script does
      // to a frame of its own), with typing that is trusted keys: nothing arrives.
      await frame().evaluate(() => document.getElementById('so-input').focus());
      await page.keyboard.type(phrase);
      assert.equal(await input().inputValue(), '', 'typing into a field nobody pressed is not taken');
      assert.equal(await goDisabled(), true);

      // Not typed key by key: inserted as a whole (what a paste or an input method does), the field is emptied.
      await input().click();
      await page.keyboard.insertText(phrase);
      assert.equal(await input().inputValue(), '', 'an insertion as a whole is not taken');
      assert.equal(await goDisabled(), true);
      // Set by a script (inside the frame: more than the application can do): nothing, and emptied.
      await frame().evaluate((p) => {
        const i = document.getElementById('so-input');
        i.value = p;
        i.dispatchEvent(new Event('input', { bubbles: true }));
        document.getElementById('so-go').click();
      }, phrase);
      await new Promise((r) => setTimeout(r, 600));
      assert.equal(await hasMember(frame()), true, 'synthetic events delete nothing');
      assert.equal(await input().inputValue(), '', 'a script\'s input is not taken');
      // Typed right, then the window loses the focus (the user clicks outside the frame): emptied.
      await input().click();
      await input().pressSequentially(phrase);
      assert.equal(await input().inputValue(), phrase);
      await page.mouse.click(5, 5);
      await poll('the field is emptied by the focus leaving it', async () => (await input().inputValue()) === '');
      assert.equal(await goDisabled(), true);
      // Typed right, then the application hides and shows its frame again, or focuses it: emptied (a press is needed again).
      let which = 0;
      for (const change of [
        async (f) => { f.style.display = 'none'; await new Promise((r) => setTimeout(r, 400)); f.style.display = ''; },
        async () => { /* nothing from outside: the user paused */ await new Promise((r) => setTimeout(r, 9000)); },
      ]) {
        await input().click();
        await input().pressSequentially(phrase);
        assert.equal(await input().inputValue(), phrase);
        await page.evaluate(`(${change.toString()})(document.querySelector('iframe.ct-keys-open'))`);
        await new Promise((r) => setTimeout(r, 300));
        if (which === 1) {
          // Paused for longer than a press counts for, then more typing: refused (a field pressed earlier and brought back to the front).
          await page.keyboard.type('x');
          await poll('typing after a pause is not taken', async () => (await input().inputValue()) === '' || (await goDisabled()));
          which++;
          await new Promise((r) => setTimeout(r, 1200));
          continue;
        }
        await poll('the field is emptied by a change from outside (' + which++ + ')', async () => (await input().inputValue()) === '');
        assert.equal(await goDisabled(), true);
        await new Promise((r) => setTimeout(r, 1200));
      }
      // Wrong phrase: no.
      await input().click();
      await page.keyboard.type('sign out elsewhere');
      assert.equal(await goDisabled(), true);
      await input().click({ clickCount: 3 });
      await page.keyboard.press('Backspace');
      // Right phrase, typed after a press, then Enter, and then the button reached by keys: nothing is deleted.
      await input().click();
      await input().pressSequentially(phrase);
      await poll('the button is on', async () => !(await goDisabled()));
      await page.keyboard.press('Enter');
      await new Promise((r) => setTimeout(r, 600));
      assert.equal(await hasMember(frame()), true, 'Enter deletes nothing');
      await page.keyboard.press('Tab');
      await page.keyboard.press('Space');
      await new Promise((r) => setTimeout(r, 600));
      assert.equal(await hasMember(frame()), true, 'a key press on the button deletes nothing');
      // Typed again after a press, then the separate press on the button deletes. (A browser ignores mouse presses for
      // a moment in a frame that has just been shown; a person types longer than that.)
      await new Promise((r) => setTimeout(r, 1500));
      await input().click();
      await input().pressSequentially(phrase);
      await poll('the button is on', async () => !(await goDisabled()));
      await frame().locator('#so-go').click();
      // The application's page learns of it (the frame is hidden again, the invitation is asked for) and the
      // record is gone from the store, asked of the browser.
      await page.waitForSelector('html[data-ct-wrap=invite]', { timeout: 20000 });
      assert.equal(await hasMember(frame()), false, 'the member of the key origin is gone');
      // Only the reference provider can be asked how many tunnel sockets are open.
      if (stack.sockets) assert.ok((await stack.sockets()) <= 1, 'no second session was opened');
    });

    // Losing the focus is never graced (the rule in k.js: gaining it with the user's own press may be, losing it never):
    // an armed or filled field in a document without the focus is emptied, whatever the pointer did just before. Each case
    // below is one the old grace window (100 ms after a release, and while a button was thought to be down) let through.
    test(`a field filled in a document that lost the focus is emptied, whatever the pointer did before (${name}, ${layout})`, async (t) => {
      const stack = await startStack({ layout });
      const browser = await launch(name);
      t.after(async () => {
        await browser.close();
        stack.stop();
      });
      const { page } = await enrolled(browser, stack);
      const frame = () => keysFrame(page, stack);
      await page.click('#signout');
      await page.waitForSelector('iframe.ct-keys-open');
      await poll('the box is shown', async () => (await frame().evaluate(() => document.visibilityState + ':' + window.innerWidth)).startsWith('visible:'));
      const phrase = await frame().evaluate(() => document.getElementById('so-phrase').textContent);
      const input = () => frame().locator('#so-input');
      const goDisabled = () => frame().evaluate(() => document.getElementById('so-go').disabled);
      const emptied = async (what) => {
        await poll(what, async () => (await input().inputValue()) === '');
        assert.equal(await goDisabled(), true, what + ': the button is off');
      };
      await new Promise((r) => setTimeout(r, 1500)); // (a frame that has just been shown ignores presses for a moment)

      // 1. The loss falls inside 100 ms of the release: the clock of the frame stands still from the press on (what a fast
      //    runner does by itself: press, the whole phrase, and the press outside, all within one tenth of a second).
      await input().click();
      await frame().evaluate(() => { window.__now = Date.now; const t = Date.now(); Date.now = () => t; });
      await input().pressSequentially(phrase);
      assert.equal(await input().inputValue(), phrase);
      await page.mouse.click(5, 5);
      await emptied('the loss within 100 ms of the release');
      await frame().evaluate(() => { Date.now = window.__now; });
      await new Promise((r) => setTimeout(r, 400));

      // 2. The button is released outside the frame (the frame may never see the release), then the focus leaves.
      const box = await input().boundingBox();
      await page.mouse.move(box.x + box.width / 2, box.y + box.height / 2);
      await page.mouse.down();
      await page.keyboard.type(phrase);
      assert.equal(await input().inputValue(), phrase);
      await page.mouse.move(5, 5);
      await page.mouse.up();
      await page.mouse.click(5, 5);
      await emptied('the release outside the frame, then the loss');
      await new Promise((r) => setTimeout(r, 400));

      // 3. A button that is still down (a release that never comes) cannot hold a loss of focus off, nor any later reset.
      await page.mouse.move(box.x + box.width / 2, box.y + box.height / 2);
      await page.mouse.down();
      await page.keyboard.type(phrase);
      assert.equal(await input().inputValue(), phrase);
      await page.evaluate(() => { document.body.tabIndex = -1; document.body.focus(); window.focus(); });
      await emptied('the loss with the button still down');
      await page.mouse.up();
      await new Promise((r) => setTimeout(r, 400));

      // 4. And the user's ordinary use is not hindered: the press that gives the frame the focus keeps it, the
      //    typing is taken (also over several quarters of a second), and the button turns on.
      await page.mouse.click(5, 5); // the frame has no focus now
      await new Promise((r) => setTimeout(r, 600));
      await input().click();
      await input().pressSequentially(phrase, { delay: 30 });
      await new Promise((r) => setTimeout(r, 900));
      assert.equal(await input().inputValue(), phrase, 'what was typed after the press stays');
      await poll('the button is on', async () => !(await goDisabled()));
      assert.equal(await hasMember(frame()), true, 'and nothing was deleted by it');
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

// Entering an invitation code happens in the key origin's frame: the application's page has no field for it, so no
// script of the application (in this tab, or in a window it opened) can read what is typed there.
for (const layout of ['sibling', 'cross']) {
  for (const name of BROWSERS) {
    test(`the invitation code is entered in the key origin's frame, not in a field of the application's page (${name}, ${layout})`, async (t) => {
      const stack = await startStack({ layout });
      const browser = await launch(name);
      t.after(async () => {
        await browser.close();
        stack.stop();
      });
      const context = await browser.newContext();
      // Every input event and every field value a script of the application's origin could see, from the first instruction on.
      await context.addInitScript(() => {
        window.__seen = [];
        window.addEventListener('input', (e) => window.__seen.push('input:' + (e.target && e.target.id)), true);
        window.addEventListener('keydown', (e) => window.__seen.push('key'), true);
      });
      const page = await context.newPage();
      await page.goto(stack.origin + '/');
      await page.waitForSelector('html[data-ct-wrap=invite]', { timeout: 30000 });
      assert.equal(await page.evaluate(() => document.querySelectorAll('input, textarea, [contenteditable]').length), 0, 'the application\'s page has no field for the code');
      await page.waitForSelector('iframe.ct-keys-open');
      const frame = () => keysFrame(page, stack);
      await poll('the frame offers the code box', async () => frame().evaluate(() => !document.getElementById('en').hidden && document.getElementById('so').hidden));
      const code = await stack.invite();
      // A code left in the field is let go with the focus (the same rule as for the sign-out phrase).
      await frame().locator('#en-input').click();
      await frame().locator('#en-input').fill(code);
      await page.mouse.click(5, 5);
      await poll('the code is emptied by the focus leaving the frame', async () => (await frame().locator('#en-input').inputValue()) === '');
      await new Promise((r) => setTimeout(r, 1000));
      await frame().locator('#en-input').click();
      await frame().locator('#en-input').fill(code);
      await poll('the button is on', async () => frame().evaluate(() => !document.getElementById('en-go').disabled));
      // What was typed in the frame was seen by nothing in the application's origin: no input event, no code in its page.
      assert.deepEqual((await page.evaluate(() => window.__seen)).filter((x) => x.startsWith('input:')), [], 'no input event reached the application\'s origin');
      assert.equal(await page.evaluate((c) => document.documentElement.outerHTML.includes(c), code), false);
      // (a browser ignores mouse presses for a moment in a frame that has just been shown)
      await new Promise((r) => setTimeout(r, 1500));
      await frame().locator('#en-go').click();
      await page.waitForURL(stack.origin + '/login', { timeout: 30000 });
      // (the page's navigation may still be replacing the frame: ask until it can be asked)
      await poll('enrolled from the frame', async () => hasMember(frame()));
    });
  }
}
