// What the shell costs, measured the same way on any tree that has this suite (main and the key-origin
// branch both): first load, a second tab, a download in a new tab, provider sessions over many page
// navigations, and navigation with no tab of the application open. Prints one JSON object.
//
//   CT_WRAP_BUNDLE=... CT_WRAP_PROVIDER=... [CT_WRAP_RUNS=5] [CT_WRAP_BROWSER=chromium] node cost.mjs
import { startStack } from './lib.mjs';
import { chromium, firefox, webkit } from 'playwright-core';

const runs = Number(process.env.CT_WRAP_RUNS || 5);
const kind = process.env.CT_WRAP_BROWSER || 'chromium';
const launch = () => (kind === 'chromium'
  ? chromium.launch({ args: ['--disable-features=Translate,LocalNetworkAccessChecks,BlockInsecurePrivateNetworkRequests', '--enable-features=ThirdPartyStoragePartitioning'] })
  : { firefox, webkit }[kind].launch());
const median = (xs) => xs.slice().sort((a, b) => a - b)[Math.floor(xs.length / 2)];
const ms = (t0) => Math.round(performance.now() - t0);

async function once() {
  const stack = await startStack({});
  const browser = await launch();
  const context = await browser.newContext({ acceptDownloads: true });
  const page = await context.newPage();
  const out = {};
  try {
    // First load: from the invitation link to the application's login page, everything cold.
    let t0 = performance.now();
    await page.goto(stack.origin + '/#' + (await stack.invite()));
    await page.waitForURL(stack.origin + '/login', { timeout: 60000 });
    out.firstLoadMs = ms(t0);
    out.sessionsAfterFirstLoad = (await stack.sessions()).length;
    await page.fill('input[name=user]', 'alice');
    await page.fill('input[name=password]', 'correct horse');
    await page.click('#go');
    await page.waitForURL(stack.origin + '/');
    await page.waitForFunction(() => document.getElementById('who').textContent === 'alice');

    // Second tab: another page of the application while the first is open.
    const before = (await stack.sessions()).length;
    t0 = performance.now();
    // (opened by the application's own page: a typed address is cross-site and would not carry the session cookie)
    const [second] = await Promise.all([context.waitForEvent('page'), page.evaluate(() => { window.open('/', '_blank'); })]);
    await second.waitForFunction(() => document.getElementById('who') && document.getElementById('who').textContent === 'alice');
    out.secondTabMs = ms(t0);
    out.sessionsForSecondTab = (await stack.sessions()).length - before;
    await second.close();

    // A download in a new tab (5 MB), link clicked in the open page.
    await page.evaluate(() => {
      const a = document.createElement('a');
      a.id = 'dl';
      a.href = '/download?n=5000000';
      a.target = '_blank';
      a.textContent = 'dl';
      document.body.appendChild(a);
    });
    const beforeDl = (await stack.sessions()).length;
    t0 = performance.now();
    // (the download is reported on the page that opened the tab)
    const [download] = await Promise.all([page.waitForEvent('download', { timeout: 60000 }), page.click('#dl')]);
    await download.path();
    out.downloadNewTabMs = ms(t0);
    out.sessionsForDownload = (await stack.sessions()).length - beforeDl;

    // Same-tab navigation: 20 clicks between two pages of the application.
    const beforeNav = (await stack.sessions()).length;
    const times = [];
    for (let i = 0; i < 20; i++) {
      t0 = performance.now();
      await page.goto(stack.origin + '/?page=' + (i % 2), { waitUntil: 'load' });
      times.push(ms(t0));
    }
    out.navigationMedianMs = median(times);
    out.navigationMaxMs = Math.max(...times);
    out.sessionsFor20Navigations = (await stack.sessions()).length - beforeNav;

    // Navigation with no tab of the application open (a fresh tab after the others are closed): the first
    // request of a tab that finds nothing running.
    const cold = await context.newPage();
    await page.close();
    t0 = performance.now();
    await cold.goto(stack.origin + '/headers', { waitUntil: 'load' });
    out.noTabOpenMs = ms(t0);
    await cold.close();
  } finally {
    await browser.close();
    stack.stop();
  }
  return out;
}

const all = [];
for (let i = 0; i < runs; i++) all.push(await once());
const keys = Object.keys(all[0]);
const result = { browser: kind, runs, median: Object.fromEntries(keys.map((k) => [k, median(all.map((r) => r[k]))])), all };
console.log(JSON.stringify(result));
