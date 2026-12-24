// What the browser tests share: which browsers run, how they are launched, and a page that stands
// in for "a script in the application's origin" and talks to the key origin the way the relay does
// (docs/wrap-key-origin.md): it frames https://<app>-keys.<domain>/.ct-wrap/k.html, says hello over a
// MessageChannel it hands the frame, and then speaks the four operations.
import { chromium, firefox, webkit } from 'playwright-core';

// CT_WRAP_BROWSERS="chromium firefox webkit": which browsers the suites that can run in several do.
export const BROWSERS = (process.env.CT_WRAP_BROWSERS || 'chromium').split(/\s+/).filter(Boolean);

// Playwright's Chromium starts with ThirdPartyStoragePartitioning switched off; Chromium takes the last
// --disable-features it is given, so the one below (without it) wins, and the feature is switched on as
// a stock browser has it. (tests/keys.mjs checks that it is on, by behaviour.)
export function launch(name, options = {}) {
  if (name === 'chromium') return chromium.launch({ ...options, args: ['--disable-features=Translate,LocalNetworkAccessChecks,BlockInsecurePrivateNetworkRequests', '--enable-features=ThirdPartyStoragePartitioning', ...(options.args || [])] });
  return { firefox, webkit }[name].launch(options);
}

export const HARNESS_PATH = '/__harness';

// The page's script. `H.start(keysOrigin)` frames the key origin and hands it a port; the operations
// return what came back. `H.exchange` collects the whole answer (a test of streaming, abort and
// flow control uses `H.exchangeStream`).
const HARNESS = `<!doctype html><meta charset="utf-8"><title>harness</title><body><script>
(function () {
  let port = null, next = 1, frame = null;
  const waiting = new Map();
  const events = [];
  window.H = {
    events,
    async start(keysOrigin, path) {
      frame = document.createElement('iframe');
      frame.style.display = 'none';
      frame.src = keysOrigin + (path || '/.ct-wrap/k.html');
      document.body.appendChild(frame);
      await new Promise((r) => frame.addEventListener('load', r, { once: true }));
      const channel = new MessageChannel();
      port = channel.port1;
      port.onmessage = (e) => {
        const m = e.data || {};
        if (m.event) events.push(m.event);
        const w = waiting.get(m.id);
        if (w) { waiting.delete(m.id); w(m); }
      };
      const ready = new Promise((r) => { channel.port1.addEventListener('message', function once(e) { if (e.data && e.data.t === 'ct-ready') { channel.port1.removeEventListener('message', once); r(true); } }); });
      frame.contentWindow.postMessage({ t: 'ct-hello' }, keysOrigin, [channel.port2]);
      return Promise.race([ready, new Promise((r) => setTimeout(() => r(false), 4000))]);
    },
    call(op, data, timeoutMs) {
      return new Promise((resolve) => {
        const id = next++;
        waiting.set(id, resolve);
        setTimeout(() => { if (waiting.delete(id)) resolve({ id, ok: false, error: { code: 'timeout' } }); }, timeoutMs || 30000);
        port.postMessage(Object.assign({ id, op }, data || {}));
      });
    },
    async exchange(request, options) {
      options = options || {};
      if (request.bodyText != null) { request = Object.assign({}, request, { body: new TextEncoder().encode(request.bodyText).buffer }); delete request.bodyText; }
      const channel = new MessageChannel();
      const out = { head: null, chunks: 0, bytes: 0, error: null, ended: false };
      let text = '';
      const hasher = options.sha ? [] : null;
      const done = new Promise((resolve) => {
        channel.port1.onmessage = async (e) => {
          const m = e.data || {};
          if (m.t === 'head') { out.head = m; }
          else if (m.t === 'data') {
            out.chunks++; out.bytes += m.chunk.byteLength;
            if (hasher) hasher.push(new Uint8Array(m.chunk));
            else if (out.bytes < 4 * 1024 * 1024) text += new TextDecoder().decode(m.chunk);
            if (options.stallMs) await new Promise((r) => setTimeout(r, options.stallMs));
            channel.port1.postMessage({ t: 'credit', n: m.chunk.byteLength });
            if (options.abortAfter && out.bytes >= options.abortAfter) { channel.port1.postMessage({ t: 'abort' }); out.aborted = true; out.ended = true; resolve(); }
          }
          else if (m.t === 'end') { out.ended = true; resolve(); }
          else if (m.t === 'error') { out.error = { code: m.code, message: m.message }; resolve(); }
        };
        setTimeout(resolve, options.timeoutMs || 60000);
      });
      const id = next++;
      port.postMessage({ id, op: 'exchange', request }, [channel.port2]);
      await done;
      if (hasher) {
        const all = new Uint8Array(out.bytes); let at = 0;
        for (const c of hasher) { all.set(c, at); at += c.length; }
        out.sha256 = Array.from(new Uint8Array(await crypto.subtle.digest('SHA-256', all)), (b) => b.toString(16).padStart(2, '0')).join('');
      } else out.text = text;
      return out;
    },
  };
})();
</script>`;

// Open the stand-in page in `context` at the application's origin (the document is served by the test, so
// it is a page of that origin and nothing else: no worker, no relay, no provider answer).
export async function openHarness(context, stack, host) {
  const origin = host ? stack.origin.replace('//' + stack.names.app, '//' + host) : stack.origin;
  await context.route(origin + HARNESS_PATH, (route) => route.fulfill({ status: 200, contentType: 'text/html', body: HARNESS }));
  const page = await context.newPage();
  await page.goto(origin + HARNESS_PATH);
  return page;
}

export async function poll(what, check, timeoutMs = 20000) {
  const end = Date.now() + timeoutMs;
  let last;
  for (;;) {
    try {
      last = await check();
      if (last) return last;
    } catch (e) {
      last = e;
    }
    if (Date.now() > end) throw new Error(what + ' (last: ' + String(last) + ')');
    await new Promise((r) => setTimeout(r, 200));
  }
}
