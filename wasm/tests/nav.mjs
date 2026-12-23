// Same-tab navigation to documents whose body arrives after the first bytes or is large: the old page (and its
// key origin) is gone when the new one starts, so the body must not depend on it.
import test from 'node:test';
import assert from 'node:assert/strict';
import { startStack } from './lib.mjs';
import { launch, BROWSERS } from './harness.mjs';

for (const name of BROWSERS) {
  test(`a navigation in the same tab gets the whole document, whenever its body arrives (${name})`, async (t) => {
    const stack = await startStack({});
    const browser = await launch(name);
    t.after(async () => {
      await browser.close();
      stack.stop();
    });
    const page = await (await browser.newContext()).newPage();
    await page.goto(stack.origin + '/#' + (await stack.invite()));
    await page.waitForSelector('input[name=user]', { timeout: 30000 });
    await page.fill('input[name=user]', 'alice');
    await page.fill('input[name=password]', 'correct horse');
    await page.click('#go');
    await page.waitForSelector('#who');
    for (const [path, what] of [['/slowpage', 'a body that follows its first bytes by half a second'], ['/bigpage?n=1000000', 'a document of 1 MB'], ['/slowpage', 'again']]) {
      await page.evaluate((p) => { location.href = p; }, path);
      await page.waitForSelector('#end', { state: 'attached', timeout: 15000 }).catch(() => assert.fail('the end of the document never came: ' + what));
      await page.evaluate(() => { location.href = '/'; });
      await page.waitForSelector('#who');
    }
  });
}
