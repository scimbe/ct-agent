// ct-wrap service worker, application side (docs/wrap-key-origin.md): the unchanged web application's
// requests, carried to the key origin and answered from there.
//
// This worker holds no key, no grant, no token and no cookie jar, and runs no engine. It cannot reach
// the tunnel: it hands each request to a page of the application that has the key origin open (the
// relay, relay.js), which passes it on, and the key origin streams the answer straight back over the
// port the worker made for it. The worker keeps nothing that a restart would lose: it finds a relay
// afresh for every request.
//
// Built by build.sh with self.CT_WRAP_BUILD = { build, version } in front. Requests below /.ct-wrap/ are
// the shell's own and go to the network (the provider agent that delivered this file); everything else
// of this origin goes to the key origin and never to the network.
(function () {
  'use strict';

  const BASE = '/.ct-wrap/';
  const BUILD = self.CT_WRAP_BUILD;
  const MAX_REDIRECTS = 20;
  const MAX_CONCURRENT = 30;
  // How often an active worker asks the provider's control document (the kill switch).
  const CONTROL_INTERVAL_MS = 15000;
  const DEFAULT_MAX_BODY = 64 * 1024 * 1024;
  // How long a page of the application has to say it can carry requests, and how long the key origin
  // has to answer a request with its head (the body streams for as long as it takes).
  const PING_MS = 300; // a navigation from a page that is no relay (a non-HTML document) waits this long for an answer that never comes
  const PING_BUSY_MS = 5000; // a request of a page waits longer: the page may be busy (a script loop), and it is the relay
  const START_MS = 25000; // a page that says its key origin is starting is waited for this long
  const HEAD_TIMEOUT_MS = 120000;
  // A navigation that found no relay is answered with a page that opens one and asks again. A second
  // such answer for the same address within this time is an error, not another round.
  const BOOT_WINDOW_MS = 20000;
  const BOOT_MAX = 256;
  // Never forwarded from the application's answer to the page (the key origin drops cookies and
  // credentials already; these are the connection's own).
  const RESPONSE_DROP = new Set(['set-cookie', 'set-cookie2', 'connection', 'keep-alive', 'transfer-encoding', 'upgrade', 'proxy-connection', 'trailer', 'clear-site-data', 'authorization', 'proxy-authorization']);
  const NULL_BODY = new Set([101, 204, 205, 304]);
  const RELAY_TAG = '<script src="' + BASE + 'relay.js"></script>';

  class CtError extends Error {
    constructor(code, message) {
      super(message);
      this.code = code;
    }
  }

  let killed = false;
  let control = { kill: false, scriptCookies: false, maxBodyBytes: DEFAULT_MAX_BODY };
  let controlAt = 0;
  let active = 0;
  let relayHint = null; // the client id of the relay that served last: tried first
  const waiting = [];
  const mirrored = new Map(); // script-visible cookies as last written to the browser
  const boots = new Map(); // address -> { site, at, n } of a navigation that was answered with the bootstrap page

  self.addEventListener('install', (event) => event.waitUntil(self.skipWaiting()));
  self.addEventListener('activate', (event) => event.waitUntil(self.clients.claim()));

  // -------------------------------------------------------------------------------------
  // Control channel, kill switch

  // The provider's control document. It is the kill switch and carries the few settings the
  // provider decides. Unreachable or unreadable means "no change": the tunnel does not
  // depend on it, and a provider that wants the worker gone can always answer.
  async function refreshControl(wait, maxAge) {
    if (Date.now() - controlAt < (maxAge === undefined ? CONTROL_INTERVAL_MS : maxAge) && controlAt) return;
    controlAt = Date.now();
    const run = (async () => {
      try {
        const response = await fetch(BASE + 'control', { cache: 'no-store', credentials: 'omit' });
        if (!response.ok) return;
        const doc = await response.json();
        if (doc && doc.kill === true) {
          await selfDestruct();
          return;
        }
        control = {
          kill: false,
          scriptCookies: doc.scriptCookies === true,
          maxBodyBytes: Number.isFinite(doc.maxBodyBytes) && doc.maxBodyBytes > 0 ? doc.maxBodyBytes : DEFAULT_MAX_BODY,
        };
        if (typeof doc.build === 'string' && doc.build !== BUILD.build) self.registration.update().catch(() => {});
      } catch (_) {
        // no change
      }
    })();
    if (wait) await run;
  }

  // Kill switch: leave. The keys are not here; the key origin deletes them itself (it polls the same
  // document). After this the origin is as if the shell had never been loaded.
  async function selfDestruct() {
    if (killed) return;
    killed = true;
    await clearMirrored();
    if (self.caches) {
      for (const name of await self.caches.keys()) await self.caches.delete(name);
    }
    await self.registration.unregister();
    for (const client of await self.clients.matchAll({ type: 'window' })) {
      try {
        await client.navigate(client.url);
      } catch (_) {
        // the page reloads on its own next navigation
      }
    }
  }

  async function clearMirrored() {
    if (self.cookieStore) {
      for (const key of mirrored.keys()) {
        const [name, path] = key.split('\n');
        try {
          await self.cookieStore.delete({ name, path });
        } catch (_) {
          // gone already
        }
      }
    }
    mirrored.clear();
  }

  // A relay says its key origin holds no member (the keys were deleted, or never were): there is
  // nothing to carry. Leave; the next navigation goes to the network, which answers with the shell.
  async function leave() {
    await clearMirrored();
    await self.registration.unregister();
  }

  self.addEventListener('message', (event) => {
    const type = event.data && event.data.t;
    // The key origin saw the provider's kill switch: go too, before the next navigation. (A page that this worker
    // still controls when the provider answers its scripts with Clear-Site-Data does not finish loading in Firefox,
    // which waits for the registration to be released: the worker leaves first, so that the answer reaches a page
    // that has no worker.)
    if (type === 'ct-event' && event.data.event === 'killed') event.waitUntil(selfDestruct());
    else if (type === 'ct-unenrolled' || (type === 'ct-event' && event.data.enrolled === false)) event.waitUntil(leave());
  });

  // -------------------------------------------------------------------------------------
  // Finding a relay

  // Ask one page whether it can carry requests. A page that is not a relay does not answer; one whose key
  // origin is still starting says so, and the answer follows when it is up.
  function ping(client, wait) {
    return new Promise((resolve) => {
      const channel = new MessageChannel();
      let timer = setTimeout(() => resolve(null), wait);
      channel.port1.onmessage = (event) => {
        clearTimeout(timer);
        const m = event.data || {};
        if (m.t === 'pong' && m.starting) {
          timer = setTimeout(() => resolve(null), START_MS);
          return;
        }
        resolve(m.t === 'pong' ? { client, up: m.up === true, enrolled: m.enrolled, keys: m.keys || null } : null);
      };
      try {
        client.postMessage({ t: 'ct-ping' }, [channel.port2]);
      } catch (_) {
        clearTimeout(timer);
        resolve(null);
      }
    });
  }

  // A relay for this request: the first of the pages that can carry it. Looked at, in this order: the page
  // the request came from, the page a navigation was started on (its referrer), the relay that served last,
  // any other page of the application. `unenrolled` is set if a relay answered that its key origin has no
  // member. Any relay will do: the jar and the keys are the key origin's, not the page's.
  async function findRelay(event) {
    const request = event.request;
    const candidates = [];
    const seen = new Set();
    const add = (client) => {
      if (client && client.type === 'window' && !seen.has(client.id)) {
        seen.add(client.id);
        candidates.push(client);
      }
    };
    if (event.clientId) add(await self.clients.get(event.clientId).catch(() => null));
    const windows = await self.clients.matchAll({ type: 'window', includeUncontrolled: true }).catch(() => []);
    if (request.mode === 'navigate' && request.referrer) windows.filter((w) => w.url === request.referrer).forEach(add);
    if (relayHint) windows.filter((w) => w.id === relayHint).forEach(add);
    windows.forEach(add);
    return new Promise((resolve) => {
      let left = candidates.length;
      let unenrolled = false;
      if (!left) return resolve({ relay: null, unenrolled });
      candidates.forEach((client) =>
        ping(client, request.mode === 'navigate' ? PING_MS : PING_BUSY_MS).then((answer) => {
          if (answer && answer.up && answer.enrolled !== false) {
            relayHint = answer.client.id;
            return resolve({ relay: answer.client, keys: answer.keys });
          }
          if (answer && answer.up && answer.enrolled === false) unenrolled = true;
          if (--left === 0) resolve({ relay: null, unenrolled });
        }),
      );
    });
  }

  // -------------------------------------------------------------------------------------
  // Cookies page scripts see (only if the provider allows it: the jar itself is the key origin's)

  // The cookies page scripts hold and the key origin may not know, as Set-Cookie lines for it.
  async function scriptLines() {
    if (!control.scriptCookies || !self.cookieStore) return [];
    let all;
    try {
      all = await self.cookieStore.getAll();
    } catch (_) {
      return [];
    }
    const lines = [];
    const seen = new Set();
    for (const c of all) {
      const path = c.path || '/';
      const key = c.name + '\n' + path;
      seen.add(key);
      if (mirrored.get(key) === c.value) continue;
      let line = c.name + '=' + c.value + '; Path=' + path;
      if (c.expires) line += '; Expires=' + new Date(c.expires).toUTCString();
      lines.push(line);
      mirrored.set(key, c.value);
    }
    for (const key of Array.from(mirrored.keys())) {
      if (seen.has(key)) continue;
      const [name, path] = key.split('\n');
      lines.push(name + '=; Path=' + path + '; Max-Age=0');
      mirrored.delete(key);
    }
    return lines;
  }

  // The cookies the application set that page scripts may see (not HttpOnly), as the key origin
  // reports them with the answer.
  async function cookiesToScripts(visible) {
    if (!control.scriptCookies || !self.cookieStore || !Array.isArray(visible)) return;
    const seen = new Set();
    for (const c of visible) {
      const key = c.name + '\n' + c.path;
      seen.add(key);
      if (mirrored.get(key) === c.value) continue;
      try {
        await self.cookieStore.set({ name: c.name, value: c.value, path: c.path, expires: c.expires ? c.expires * 1000 : null, sameSite: c.sameSite });
        // Counted as mirrored only if the browser keeps it: a cookie it accepted and does not show again would
        // later look like one a script deleted, and the deletion would be passed on to the jar.
        const back = await self.cookieStore.get({ name: c.name });
        if (back && back.value === c.value) mirrored.set(key, c.value);
      } catch (_) {
        // A cookie the browser refuses is not visible to scripts; the jar still sends it.
      }
    }
    for (const key of Array.from(mirrored.keys())) {
      if (seen.has(key)) continue;
      const [name, path] = key.split('\n');
      try {
        await self.cookieStore.delete({ name, path });
      } catch (_) {
        // gone already
      }
      mirrored.delete(key);
    }
  }

  // -------------------------------------------------------------------------------------
  // Requests

  // 0 same-site, 1 cross-site safe top-level navigation, 2 any other cross-site request.
  // A service worker sees the referrer of a navigation and nothing else about where it came
  // from: Sec-Fetch-Site and Origin are added below it and are not in event.request. A
  // navigation without a referrer is the address bar or a bookmark -- or another site that
  // suppressed the referrer (rel=noreferrer, Referrer-Policy: no-referrer). The two cannot
  // be told apart here, so it counts as cross-site: SameSite=Strict cookies stay behind,
  // SameSite=Lax ones travel with a safe navigation, as from a link on another site.
  function siteOf(request) {
    const safe = request.method === 'GET' || request.method === 'HEAD';
    if (request.referrer) {
      let origin = null;
      try {
        origin = new URL(request.referrer).origin;
      } catch (_) {
        // treated as unknown
      }
      if (origin === self.location.origin) return 0;
      return request.mode === 'navigate' && safe ? 1 : 2;
    }
    if (request.mode === 'navigate') return safe ? 1 : 2;
    // Subresource requests reach this worker only from pages of this origin.
    return 0;
  }

  // The browser decides SameSite by the site of the top-level page, not by the origin of the
  // document that makes the request. A page of this application inside a frame of another
  // site is "cross-site" for every request it makes, and the cookies a browser withholds
  // there must stay behind here too, or a third-party page that frames the application finds
  // it logged in (and a click in the frame is authenticated). The worker cannot see the
  // top-level page; it sees what a frame was loaded with:
  //   - a navigation to a frame whose referrer is another origin (or none): remembered for
  //     the frame's client (`framedBy`),
  //   - a nested client it has no record of (the worker was stopped in between): foreign
  //     unless a top-level window of this origin is open. Open in another tab, the
  //     application cannot be told from its own embedding -- the one case this misses.
  const framedBy = new Map(); // clientId -> true when another site loaded the frame
  const FRAMED_MAX = 256;
  const FRAME_DESTINATIONS = new Set(['iframe', 'frame', 'embed', 'object']);

  async function nestedAndForeign(clientId) {
    if (!clientId) return false;
    let client = null;
    try {
      client = await self.clients.get(clientId);
    } catch (_) {
      return false;
    }
    if (!client || client.frameType !== 'nested') return false;
    if (framedBy.has(clientId)) return framedBy.get(clientId);
    try {
      const windows = await self.clients.matchAll({ type: 'window', includeUncontrolled: true });
      return !windows.some((w) => w.frameType === 'top-level');
    } catch (_) {
      return true;
    }
  }

  async function siteOfEvent(event) {
    const request = event.request;
    let site = siteOf(request);
    if (request.mode === 'navigate') {
      if (FRAME_DESTINATIONS.has(request.destination)) {
        // A frame's own navigation: its referrer is the page that embeds it, or, after a click
        // inside the frame, the frame's own document -- whose standing is remembered.
        let foreign = site !== 0;
        if (!foreign && request.referrer) {
          const windows = await self.clients.matchAll({ type: 'window', includeUncontrolled: true }).catch(() => []);
          foreign = windows.some((w) => w.url === request.referrer && w.frameType === 'nested' && framedBy.get(w.id) === true);
        }
        if (event.resultingClientId) {
          if (framedBy.size >= FRAMED_MAX) framedBy.delete(framedBy.keys().next().value);
          framedBy.set(event.resultingClientId, foreign);
        }
        // Not a top-level navigation: a cross-site frame gets no Lax cookies either.
        if (foreign) site = 2;
      }
      return site;
    }
    if (site === 0 && (await nestedAndForeign(event.clientId))) return 2;
    return site;
  }

  async function acquire() {
    if (active >= MAX_CONCURRENT) await new Promise((resolve) => waiting.push(resolve));
    else active++;
  }

  function release() {
    const next = waiting.shift();
    if (next) next();
    else active--;
  }

  const esc = (s) => String(s).replace(/[&<>"]/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;' })[c]);

  function errorPage(status, code, message) {
    const body =
      '<!doctype html><meta charset="utf-8"><title>ct-wrap</title>' +
      '<h1>The protected connection is not available</h1>' +
      '<p>' + esc(message) + '</p><p><code>' + esc(code) + '</code></p>' +
      '<p><a href="' + BASE + '">Connection status</a></p>';
    return new Response(body, {
      status,
      headers: { 'Content-Type': 'text/html; charset=utf-8', 'Cache-Control': 'no-store', 'X-Ct-Wrap-Error': code, 'Content-Security-Policy': "default-src 'none'" },
    });
  }

  function failure(request, e) {
    const code = (e && e.code) || 'internal';
    const message = String((e && e.message) || e);
    const status = code === 'body_too_large' ? 413 : code === 'not_enrolled' || code === 'keys_unavailable' ? 503 : 502;
    if (request.mode === 'navigate') return errorPage(status, code, message);
    return new Response(code + ': ' + message, {
      status,
      headers: { 'Content-Type': 'text/plain; charset=utf-8', 'Cache-Control': 'no-store', 'X-Ct-Wrap-Error': code },
    });
  }

  // The page a navigation gets when no page of the application has the key origin open yet: it opens
  // one (relay.js, data-boot) and asks for the same address again, which then goes through it.
  function bootstrapPage() {
    return new Response('<!doctype html><meta charset="utf-8"><title></title><script src="' + BASE + 'relay.js" data-boot></script>', {
      status: 200,
      headers: { 'Content-Type': 'text/html; charset=utf-8', 'Cache-Control': 'no-store', 'Content-Security-Policy': "default-src 'none'; script-src 'self'; frame-src *" },
    });
  }

  // One request to the key origin through a relay. Resolves with its head and a body stream whose
  // reading is the flow control: the key origin sends up to a window ahead, and gets credit back as the
  // page takes chunks.
  function viaRelay(relay, request) {
    return new Promise((resolve, reject) => {
      const channel = new MessageChannel();
      const port = channel.port1;
      const queue = [];
      let wake = null;
      let ended = false;
      let failed = null;
      let gotHead = false;
      const poke = () => {
        if (wake) {
          const w = wake;
          wake = null;
          w();
        }
      };
      const timer = setTimeout(() => {
        if (gotHead) return;
        port.close();
        reject(new CtError('keys_unavailable', 'the key origin did not answer'));
      }, HEAD_TIMEOUT_MS);
      const body = new ReadableStream(
        {
          async pull(controller) {
            while (!queue.length && !ended && !failed) await new Promise((r) => (wake = r));
            if (queue.length) {
              const chunk = queue.shift();
              try {
                port.postMessage({ t: 'credit', n: chunk.byteLength });
              } catch (_) {
                // the key origin is gone
              }
              controller.enqueue(new Uint8Array(chunk));
            } else if (failed) {
              controller.error(failed);
            } else {
              port.close();
              controller.close();
            }
          },
          cancel() {
            ended = true;
            try {
              port.postMessage({ t: 'abort' });
            } catch (_) {
              // gone
            }
            port.close();
          },
        },
        { highWaterMark: 0 },
      );
      port.onmessage = (event) => {
        const m = event.data || {};
        if (m.t === 'head') {
          gotHead = true;
          clearTimeout(timer);
          resolve({
            status: m.status,
            reason: m.reason || '',
            headers: m.headers || [],
            visible: m.visible,
            body: m.hasBody ? body : null,
            abort() {
              ended = true;
              try {
                port.postMessage({ t: 'abort' });
              } catch (_) {
                // gone
              }
              port.close();
            },
          });
        } else if (m.t === 'ping') {
          // The key origin asks whether anyone still reads this answer; a worker that does, says so.
          try {
            port.postMessage({ t: 'pong' });
          } catch (_) {
            // gone
          }
        } else if (m.t === 'data') {
          queue.push(m.chunk);
          poke();
        } else if (m.t === 'end') {
          ended = true;
          poke();
        } else if (m.t === 'error') {
          clearTimeout(timer);
          const err = new CtError(m.code || 'internal', m.message || 'the key origin refused the request');
          if (gotHead) {
            failed = err;
            poke();
          } else {
            port.close();
            reject(err);
          }
        }
      };
      const transfer = [channel.port2];
      if (request.body instanceof ArrayBuffer) transfer.push(request.body);
      try {
        relay.postMessage({ t: 'ct-exchange', request }, transfer);
      } catch (e) {
        clearTimeout(timer);
        port.close();
        reject(new CtError('keys_unavailable', 'the page that holds the key origin is gone'));
      }
    });
  }

  function requestHeaders(request, site) {
    const out = [];
    for (const [name, value] of request.headers) out.push([name, value]);
    const has = (n) => out.some(([name]) => name.toLowerCase() === n);
    if (!has('user-agent')) out.push(['User-Agent', self.navigator.userAgent]);
    if (!has('accept-language') && self.navigator.languages && self.navigator.languages.length) {
      out.push(['Accept-Language', self.navigator.languages.map((l, i) => (i ? l + ';q=' + Math.max(0.1, 1 - i / 10).toFixed(1) : l)).join(', ')]);
    }
    if (request.referrer) out.push(['Referer', request.referrer]);
    const safe = request.method === 'GET' || request.method === 'HEAD';
    if (!safe) {
      let origin = 'null';
      if (request.referrer) {
        try {
          origin = new URL(request.referrer).origin;
        } catch (_) {
          // stays null
        }
      } else if (site === 0) {
        origin = self.location.origin;
      }
      out.push(['Origin', origin]);
    }
    out.push(['Sec-Fetch-Site', site === 0 ? 'same-origin' : 'cross-site']);
    out.push(['Sec-Fetch-Mode', request.mode]);
    out.push(['Sec-Fetch-Dest', request.destination || 'empty']);
    return out;
  }

  // -------------------------------------------------------------------------------------
  // HTML navigations get the relay in front of the application's own markup

  // Does a Content-Security-Policy source list admit this origin (or, for scripts, 'self')?
  function admits(tokens, origin) {
    const u = new URL(origin);
    for (const raw of tokens) {
      const t = raw.toLowerCase();
      if (t === "'none'") continue;
      if (t === '*') return true;
      if (t === u.protocol) return true;
      if (t === "'self'" && origin === self.location.origin) return true;
      if (t === u.origin.toLowerCase() || t === u.host.toLowerCase() || t === u.hostname.toLowerCase()) return true;
      const m = /^(?:(https?):\/\/)?\*\.([^/:]+)(?::(\d+|\*))?$/.exec(t);
      if (m && u.hostname.toLowerCase().endsWith('.' + m[2]) && (!m[1] || m[1] + ':' === u.protocol) && (!m[3] || m[3] === '*' || m[3] === u.port)) return true;
    }
    return false;
  }

  // The application's own Content-Security-Policy must let the relay run and frame the key origin. A
  // policy that does not is reported, not loosened here (the application's policy is its own).
  function cspProblem(headers, keysOrigin) {
    for (const [name, value] of headers) {
      if (name.toLowerCase() !== 'content-security-policy') continue;
      for (const policy of value.split(',')) {
        const directives = new Map();
        for (const part of policy.split(';')) {
          const [d, ...tokens] = part.trim().split(/\s+/);
          if (d && !directives.has(d.toLowerCase())) directives.set(d.toLowerCase(), tokens);
        }
        const pick = (...names) => {
          for (const n of names) if (directives.has(n)) return [n, directives.get(n)];
          return null;
        };
        const script = pick('script-src-elem', 'script-src', 'default-src');
        if (script && !admits(script[1], self.location.origin)) return 'its Content-Security-Policy (' + script[0] + ') does not allow the script /.ct-wrap/relay.js of its own origin';
        const frame = keysOrigin && pick('frame-src', 'child-src', 'default-src');
        if (frame && !admits(frame[1], keysOrigin)) return 'its Content-Security-Policy (' + frame[0] + ') does not allow framing ' + keysOrigin;
      }
    }
    return null;
  }

  // The stream with the relay tag after the doctype (before it, the page would fall into quirks mode).
  function withRelay(body) {
    const reader = body.getReader();
    const encoder = new TextEncoder();
    let first = true;
    return new ReadableStream(
      {
        async pull(controller) {
          if (!first) {
            const { done, value } = await reader.read();
            if (done) controller.close();
            else controller.enqueue(value);
            return;
          }
          first = false;
          // Collect up to 1 KiB or the end of the doctype, whichever comes first.
          let head = new Uint8Array(0);
          let at = -1;
          let eof = false;
          while (at < 0 && head.length < 1024) {
            const { done, value } = await reader.read();
            if (done) {
              eof = true;
              break;
            }
            const joined = new Uint8Array(head.length + value.length);
            joined.set(head);
            joined.set(value, head.length);
            head = joined;
            const text = new TextDecoder('latin1').decode(head);
            const m = /^(?:\xef\xbb\xbf)?\s*(?:<!--[\s\S]*?-->\s*)*<!doctype[^>]*>/i.exec(text);
            if (m) at = m[0].length;
            else if (/^(?:\xef\xbb\xbf)?\s*(?:<!--[\s\S]*?-->\s*)*(?:<[a-z]|[^<\s])/i.test(text)) at = text.startsWith('\xef\xbb\xbf') ? 3 : 0;
          }
          if (at < 0) at = head.length >= 3 && head[0] === 0xef && head[1] === 0xbb && head[2] === 0xbf ? 3 : 0;
          const tag = encoder.encode(RELAY_TAG);
          const out = new Uint8Array(head.length + tag.length);
          out.set(head.subarray(0, at));
          out.set(tag, at);
          out.set(head.subarray(at), at + tag.length);
          controller.enqueue(out);
          if (eof) controller.close();
        },
        cancel(reason) {
          return reader.cancel(reason);
        },
      },
      { highWaterMark: 0 },
    );
  }

  async function tunnel(event, relay, keys) {
    const request = event.request;
    let site = await siteOfEvent(event);
    // A navigation that was first answered with the bootstrap page keeps the standing it had then (the
    // second request comes from that page and would otherwise count as the application's own).
    const boot = boots.get(request.url);
    if (boot && request.mode === 'navigate' && Date.now() - boot.at < BOOT_WINDOW_MS * 2) {
      site = Math.max(site, boot.site);
      boots.delete(request.url);
    }
    let method = request.method.toUpperCase();
    let headers = requestHeaders(request, site);
    let body = null;
    if (method !== 'GET' && method !== 'HEAD') {
      body = await request.arrayBuffer();
      if (body.byteLength > control.maxBodyBytes) throw new CtError('body_too_large', 'the request body exceeds ' + control.maxBodyBytes + ' bytes');
    }
    let url = new URL(request.url);
    const document = request.mode === 'navigate' && request.destination === 'document';
    await acquire();
    let released = false;
    const done = () => {
      if (!released) {
        released = true;
        release();
      }
    };
    try {
      for (let hop = 0; ; hop++) {
        const lines = await scriptLines();
        const answer = await viaRelay(relay, { method, target: url.pathname + url.search, headers, site, body, scriptLines: lines.length ? lines : undefined });
        body = null; // transferred: a redirect that keeps the method is given the body again below
        // (Chromium 160, Firefox 162 and WebKit 27 do not tell a worker before it has answered that the page gave up,
        // neither by this signal nor otherwise: the slot of such a request is taken until its head is here.)
        if (request.signal && request.signal.aborted) {
          // The page gave up while the answer was on its way: give the stream and the
          // concurrency slot back now, not when the upstream is done.
          answer.abort();
          throw new CtError('aborted', 'the request was aborted');
        }
        const out = new Headers();
        let location = null;
        let html = false;
        for (const [name, value] of answer.headers) {
          const lower = name.toLowerCase();
          if (RESPONSE_DROP.has(lower)) continue;
          if (lower === 'location' && location === null) location = value;
          if (lower === 'content-type' && /^\s*text\/html/i.test(value)) html = true;
          try {
            out.append(name, value);
          } catch (_) {
            // A header the browser refuses to represent is dropped, not the response.
          }
        }
        await cookiesToScripts(answer.visible);
        const status = answer.status;
        if (status < 200 || status > 599) {
          answer.abort();
          throw new CtError('bad_response', 'status ' + status);
        }
        const redirect = [301, 302, 303, 307, 308].includes(status) && location !== null;
        if (redirect && request.redirect === 'error') {
          answer.abort();
          done();
          return Response.error();
        }
        if (redirect && request.redirect === 'follow') {
          answer.abort();
          if (hop >= MAX_REDIRECTS) throw new CtError('bad_response', 'too many redirects');
          let next;
          try {
            next = new URL(location, url);
          } catch (_) {
            throw new CtError('bad_response', 'unusable redirect target');
          }
          if (next.origin !== self.location.origin || next.pathname.startsWith(BASE)) {
            // Out of the application: an ordinary request of the browser.
            done();
            return fetch(next.href, { credentials: request.credentials, mode: request.mode === 'navigate' ? 'cors' : request.mode });
          }
          if (status === 303 || ((status === 301 || status === 302) && method === 'POST')) {
            if (method !== 'HEAD') method = 'GET';
            headers = headers.filter(([name]) => !/^content-/i.test(name) && name.toLowerCase() !== 'origin');
          } else if (method !== 'GET' && method !== 'HEAD') {
            // 307 and 308 repeat the request with its body, which went to the key origin with the first one.
            throw new CtError('bad_response', 'a redirect that repeats a request with a body is not supported');
          }
          url = next;
          continue;
        }
        const init = { status, statusText: answer.reason.replace(/[^\t\x20-\x7e]/g, ''), headers: out };
        if (!answer.body || NULL_BODY.has(status) || method === 'HEAD') {
          if (answer.body) answer.abort();
          done();
          return new Response(null, init);
        }
        let stream = answer.body;
        if (document && html) {
          const problem = cspProblem(answer.headers, keys);
          if (problem) {
            answer.abort();
            throw new CtError('csp_incompatible', 'This page cannot be shown through the protected connection: ' + problem + '.');
          }
          out.delete('content-length');
          stream = withRelay(stream);
        }
        // Hand the body through and keep the worker alive until the page has it all.
        const reader = stream.getReader();
        let finish;
        event.waitUntil(new Promise((resolve) => (finish = resolve)));
        const end = () => {
          done();
          finish();
        };
        if (request.signal) {
          request.signal.addEventListener('abort', () => {
            end();
            reader.cancel().catch(() => {});
          }, { once: true });
        }
        return new Response(
          new ReadableStream(
            {
              async pull(controller) {
                try {
                  const { done: eof, value } = await reader.read();
                  if (eof) {
                    end();
                    controller.close();
                  } else {
                    controller.enqueue(value);
                  }
                } catch (e) {
                  end();
                  controller.error(e);
                }
              },
              cancel(reason) {
                end();
                return reader.cancel(reason);
              },
            },
            { highWaterMark: 0 },
          ),
          init,
        );
      }
    } catch (e) {
      done();
      throw e;
    }
  }

  async function handle(event) {
    const request = event.request;
    try {
      // A navigation looks at the control document first if the last look is older than 2 s (a kill switch is
      // answered at the next page, not at the next quarter minute); other requests, at the usual interval.
      if (request.mode === 'navigate') await refreshControl(true, 2000);
      else await refreshControl(!controlAt);
      refreshControl(false);
      if (killed) return fetch(request);
      const found = await findRelay(event);
      if (found.unenrolled) {
        // No grant in this browser: the worker is of no use here; the network answers with the shell.
        event.waitUntil(leave());
        return fetch(request);
      }
      if (!found.relay) {
        if (request.mode === 'navigate' && request.destination === 'document') {
          const before = boots.get(request.url);
          if (before && Date.now() - before.at < BOOT_WINDOW_MS && before.n >= 2) {
            boots.delete(request.url);
            throw new CtError('keys_unavailable', 'no page could open the key origin for this address');
          }
          if (boots.size >= BOOT_MAX) boots.delete(boots.keys().next().value);
          boots.set(request.url, { site: before ? before.site : await siteOfEvent(event), at: Date.now(), n: before && Date.now() - before.at < BOOT_WINDOW_MS ? before.n + 1 : 1 });
          return bootstrapPage();
        }
        throw new CtError('keys_unavailable', 'no page of the application has the key origin open');
      }
      return await tunnel(event, found.relay, found.keys);
    } catch (e) {
      return failure(request, e);
    }
  }

  self.addEventListener('fetch', (event) => {
    let url;
    try {
      url = new URL(event.request.url);
    } catch (_) {
      return;
    }
    if (url.origin !== self.location.origin) return; // other origins are the browser's business
    if (url.pathname === BASE.slice(0, -1) || url.pathname.startsWith(BASE)) return; // the shell itself
    event.respondWith(handle(event));
  });
})();
