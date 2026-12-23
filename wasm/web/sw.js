// ct-wrap service worker: the unchanged web application's requests, as HTTP/1.1 over
// forward streams of a ct-e2e/1 session.
//
// Built into one file together with the wasm glue and the SDK (build.sh); the build writes
// self.CT_WRAP_BUILD = { build, wasmSha256 } in front. Requests below /.ct-wrap/ are the
// shell's own and go to the network (the provider agent that delivered this file);
// everything else of this origin goes through the tunnel and never to the network.
(function () {
  'use strict';

  const BASE = '/.ct-wrap/';
  const BUILD = self.CT_WRAP_BUILD;
  const MAX_REDIRECTS = 20;
  const MAX_CONCURRENT = 30;
  // How often an active worker asks the provider's control document (the kill switch).
  const CONTROL_INTERVAL_MS = 15000;
  const COOKIE_SAVE_DELAY_MS = 300;
  const DEFAULT_MAX_BODY = 64 * 1024 * 1024;
  // Never forwarded from the application's answer to the page.
  const RESPONSE_DROP = new Set(['set-cookie', 'set-cookie2', 'connection', 'keep-alive', 'transfer-encoding', 'upgrade', 'proxy-connection', 'trailer', 'clear-site-data']);
  const NULL_BODY = new Set([101, 204, 205, 304]);
  const E = self.CtWrap.CtWrapError;

  let booting = null;
  let pool = null;
  let jar = null;
  let killed = false;
  let control = { kill: false, build: BUILD.build, scriptCookies: false, host: null, maxBodyBytes: DEFAULT_MAX_BODY };
  let controlAt = 0;
  let cookieTimer = null;
  let active = 0;
  const waiting = [];
  const mirrored = new Map(); // script-visible cookies as last written to the browser

  const nowSecs = () => Math.floor(Date.now() / 1000);

  // This build, or the build `expect` names, is one the operator of the member's channel
  // signed (CtWrap.verifyShell: hybrid signature, anchored in the channel id stored with the
  // member). A worker is registered by the shell after enrollment only, so a worker without
  // a member has nothing to carry and does not install.
  async function signedBuild(expect, files) {
    const record = await self.CtWrap.Store.get('member');
    if (!record || record.v !== 1) throw new E('not_enrolled', 'this browser holds no grant for the channel');
    await self.CtWrap.init({ wasm: BASE + 'ct-wrap.wasm', sha256: BUILD.wasmSha256 });
    return self.CtWrap.verifyShell(record.channel, record.descriptor, expect, { base: BASE, files });
  }

  // A worker takes over only as a signed build: a rejected install leaves the worker that
  // is running in place. Never skipWaiting before the check.
  self.addEventListener('install', (event) =>
    event.waitUntil(signedBuild({ build: BUILD.build, version: BUILD.version, wasmSha256: BUILD.wasmSha256 }, ['sw.js']).then(() => self.skipWaiting())),
  );
  self.addEventListener('activate', (event) => event.waitUntil(self.clients.claim()));

  // -------------------------------------------------------------------------------------
  // Start, control channel, kill switch

  function boot() {
    if (!booting) {
      booting = (async () => {
        await refreshControl(true);
        if (killed) return;
        await self.CtWrap.init({ wasm: BASE + 'ct-wrap.wasm', sha256: BUILD.wasmSha256 });
        const w = self.CtWrap.wasm;
        jar = new w.WrapCookieJar(self.location.hostname, self.location.protocol === 'https:');
        try {
          const stored = await self.CtWrap.Store.loadCookies();
          if (stored) jar.import(stored, nowSecs());
        } catch (_) {
          // A jar that cannot be opened is an empty jar: the user logs in again.
        }
        for (const c of jar.scriptVisible(nowSecs())) mirrored.set(c.name + '\n' + c.path, c.value);
        const scheme = self.location.protocol === 'https:' ? 'wss://' : 'ws://';
        pool = new self.CtWrap.Pool({ url: scheme + self.location.host + BASE + 'ws', session: { maxStreams: MAX_CONCURRENT + 2 } });
      })();
      booting.catch(() => {
        booting = null;
      });
    }
    return booting;
  }

  // The provider's control document. It is the kill switch and carries the few settings the
  // provider decides. Unreachable or unreadable means "no change": the tunnel does not
  // depend on it, and a provider that wants the worker gone can always answer.
  async function refreshControl(wait) {
    if (Date.now() - controlAt < CONTROL_INTERVAL_MS && controlAt) return;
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
        control = Object.assign({}, control, {
          scriptCookies: doc.scriptCookies === true,
          host: typeof doc.host === 'string' && doc.host ? doc.host : null,
          maxBodyBytes: Number.isFinite(doc.maxBodyBytes) && doc.maxBodyBytes > 0 ? doc.maxBodyBytes : DEFAULT_MAX_BODY,
        });
        if (typeof doc.build === 'string' && doc.build !== BUILD.build) {
          // The provider names another build. The control document is not authenticated
          // beyond TLS: the build is fetched only if the operator signed it, and it takes
          // over only after its own check at install.
          try {
            await signedBuild({ build: doc.build });
            self.registration.update().catch(() => {});
          } catch (_) {
            // not a signed build: this worker stays
          }
        }
      } catch (_) {
        // no change
      }
    })();
    if (wait) await run;
  }

  // Kill switch: forget everything and leave. After this the origin is as if the shell had
  // never been loaded; the next navigation goes to the network.
  async function selfDestruct() {
    if (killed) return;
    killed = true;
    if (cookieTimer) clearTimeout(cookieTimer);
    try {
      if (pool) pool.forget();
    } catch (_) {
      // nothing to forget
    }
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
    await self.CtWrap.Store.wipe();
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

  // The message came from a page of the shell (/.ct-wrap/...), not from the application.
  async function fromShell(source) {
    if (!source || !source.id) return false;
    try {
      const client = await self.clients.get(source.id);
      if (!client || client.type !== 'window') return false;
      const url = new URL(client.url);
      return url.origin === self.location.origin && (url.pathname === BASE.slice(0, -1) || url.pathname.startsWith(BASE));
    } catch (_) {
      return false;
    }
  }

  self.addEventListener('message', (event) => {
    const reply = (data) => {
      if (event.ports && event.ports[0]) event.ports[0].postMessage(data);
    };
    const type = event.data && event.data.type;
    if (type === 'ct-wrap-kill') {
      // Wipes the keys of this browser. Only the shell page asks for it: a script of the
      // wrapped application shares this origin and must not be able to log the member out by
      // posting a message. (A same-origin script can still open the shell page in a window of
      // its own and ask from there; see ADR-0028 N14. This closes the plain postMessage.)
      event.waitUntil(
        fromShell(event.source).then((ok) => {
          if (!ok) return reply({ ok: false, error: { code: 'refused', message: 'only the shell page may delete the keys' } });
          return selfDestruct().then(() => reply({ ok: true }));
        }),
      );
    } else if (type === 'ct-wrap-status') {
      event.waitUntil(
        (async () => {
          const out = { build: BUILD.build, killed, enrolled: false, connected: false };
          try {
            await boot();
            if (!killed) {
              if (event.data.connect) {
                try {
                  await pool.session();
                } catch (_) {
                  // reported through status().error
                }
              } else {
                try {
                  await pool._load();
                } catch (_) {
                  // not enrolled
                }
              }
              Object.assign(out, pool.status());
            }
          } catch (e) {
            out.error = { code: e.code || 'internal', message: String(e.message || e) };
          }
          reply(out);
        })(),
      );
    }
  });

  // -------------------------------------------------------------------------------------
  // Cookies

  function saveCookiesSoon() {
    if (cookieTimer || killed) return;
    cookieTimer = setTimeout(() => {
      cookieTimer = null;
      if (killed || !jar) return;
      self.CtWrap.Store.saveCookies(jar.export(true, nowSecs())).catch(() => {});
    }, COOKIE_SAVE_DELAY_MS);
  }

  // Cookies page scripts changed through document.cookie since the last look.
  async function cookiesFromScripts(pagePath) {
    if (!control.scriptCookies || !self.cookieStore) return;
    let all;
    try {
      all = await self.cookieStore.getAll();
    } catch (_) {
      return;
    }
    const seen = new Set();
    let changed = false;
    for (const c of all) {
      const path = c.path || '/';
      const key = c.name + '\n' + path;
      seen.add(key);
      if (mirrored.get(key) === c.value) continue;
      let line = c.name + '=' + c.value + '; Path=' + path;
      if (c.expires) line += '; Expires=' + new Date(c.expires).toUTCString();
      if (jar.setFromScript(line, pagePath, nowSecs())) {
        mirrored.set(key, c.value);
        changed = true;
      }
    }
    for (const key of Array.from(mirrored.keys())) {
      if (seen.has(key)) continue;
      const [name, path] = key.split('\n');
      jar.setFromScript(name + '=; Path=' + path + '; Max-Age=0', pagePath, nowSecs());
      mirrored.delete(key);
      changed = true;
    }
    if (changed) saveCookiesSoon();
  }

  // Cookies the application set that page scripts may see (not HttpOnly).
  async function cookiesToScripts() {
    if (!control.scriptCookies || !self.cookieStore) return;
    const seen = new Set();
    for (const c of jar.scriptVisible(nowSecs())) {
      const key = c.name + '\n' + c.path;
      seen.add(key);
      if (mirrored.get(key) === c.value) continue;
      try {
        await self.cookieStore.set({
          name: c.name,
          value: c.value,
          path: c.path,
          expires: c.expires ? c.expires * 1000 : null,
          sameSite: c.sameSite,
        });
        mirrored.set(key, c.value);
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

  function errorPage(status, code, message) {
    const esc = (s) => String(s).replace(/[&<>"]/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;' })[c]);
    const body =
      '<!doctype html><meta charset="utf-8"><title>ct-wrap</title>' +
      '<h1>The protected connection is not available</h1>' +
      '<p>' + esc(message) + '</p><p><code>' + esc(code) + '</code></p>' +
      '<p><a href="' + BASE + '">Connection status</a></p>';
    return new Response(body, {
      status,
      headers: { 'Content-Type': 'text/html; charset=utf-8', 'Cache-Control': 'no-store', 'X-Ct-Wrap-Error': code,
        'Content-Security-Policy': "default-src 'none'" },
    });
  }

  function failure(request, e) {
    const code = (e && e.code) || 'internal';
    const message = String((e && e.message) || e);
    const status = code === 'body_too_large' ? 413 : code === 'not_enrolled' ? 503 : 502;
    if (request.mode === 'navigate') return errorPage(status, code, message);
    return new Response(code + ': ' + message, {
      status,
      headers: { 'Content-Type': 'text/plain; charset=utf-8', 'Cache-Control': 'no-store', 'X-Ct-Wrap-Error': code },
    });
  }

  // One exchange through the tunnel. Returns the SDK's answer.
  async function exchange(method, url, headers, body, site, retry) {
    await cookiesFromScripts(url.pathname);
    const list = headers.slice();
    const cookie = jar.header(url.pathname, site, nowSecs());
    if (cookie) list.push(['Cookie', cookie]);
    let session;
    try {
      session = await pool.session();
      return await session.request({ method, target: url.pathname + url.search, host: control.host || self.location.host, headers: list, body });
    } catch (e) {
      // A session that died under an idempotent request (the socket idled out, the worker
      // was resumed) is replaced once. Anything else is the caller's error.
      const transient = e && ['closed', 'connect_failed', 'stream_reset', 'decrypt_failed', 'protocol_error', 'forward_error'].includes(e.code);
      if (retry && transient && (method === 'GET' || method === 'HEAD') && session && !session.alive) {
        return exchange(method, url, headers, body, site, false);
      }
      throw e;
    }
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

  async function tunnel(event) {
    const request = event.request;
    const site = await siteOfEvent(event);
    let method = request.method.toUpperCase();
    let headers = requestHeaders(request, site);
    let body = null;
    if (method !== 'GET' && method !== 'HEAD') {
      body = new Uint8Array(await request.arrayBuffer());
      if (body.length > control.maxBodyBytes) {
        throw new E('body_too_large', 'the request body exceeds ' + control.maxBodyBytes + ' bytes');
      }
    }
    let url = new URL(request.url);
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
        const answer = await exchange(method, url, headers, body, site, true);
        if (request.signal && request.signal.aborted) {
          // The page gave up while the answer was on its way: give the stream and the
          // concurrency slot back now, not when the upstream is done.
          answer.abort();
          throw new E('aborted', 'the request was aborted');
        }
        let changed = false;
        const out = new Headers();
        let location = null;
        for (const [name, value] of answer.headers) {
          const lower = name.toLowerCase();
          if (lower === 'set-cookie') {
            if (jar.set(value, url.pathname, nowSecs())) changed = true;
            continue;
          }
          if (RESPONSE_DROP.has(lower)) continue;
          if (lower === 'location' && location === null) location = value;
          try {
            out.append(name, value);
          } catch (_) {
            // A header the browser refuses to represent is dropped, not the response.
          }
        }
        if (changed) {
          saveCookiesSoon();
          await cookiesToScripts();
        }
        const status = answer.status;
        if (status < 200 || status > 599) {
          answer.abort();
          throw new E('bad_response', 'status ' + status);
        }
        const redirect = [301, 302, 303, 307, 308].includes(status) && location !== null;
        if (redirect && request.redirect === 'error') {
          answer.abort();
          done();
          return Response.error();
        }
        if (redirect && request.redirect === 'follow') {
          answer.abort();
          if (hop >= MAX_REDIRECTS) throw new E('bad_response', 'too many redirects');
          let next;
          try {
            next = new URL(location, url);
          } catch (_) {
            throw new E('bad_response', 'unusable redirect target');
          }
          if (next.origin !== self.location.origin || next.pathname.startsWith(BASE)) {
            // Out of the application: an ordinary request of the browser.
            done();
            return fetch(next.href, { credentials: request.credentials, mode: request.mode === 'navigate' ? 'cors' : request.mode });
          }
          if (status === 303 || ((status === 301 || status === 302) && method === 'POST')) {
            if (method !== 'HEAD') method = 'GET';
            body = null;
            headers = headers.filter(([name]) => !/^content-/i.test(name) && name.toLowerCase() !== 'origin');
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
        // Hand the body through and keep the worker alive until the page has it all.
        const reader = answer.body.getReader();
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
        const stream = new ReadableStream(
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
        );
        return new Response(stream, init);
      }
    } catch (e) {
      done();
      throw e;
    }
  }

  async function handle(event) {
    const request = event.request;
    try {
      await boot();
      refreshControl(false);
      if (killed) return fetch(request);
      let member = null;
      try {
        member = await pool._load();
      } catch (e) {
        if (e.code !== 'not_enrolled') throw e;
      }
      if (!member) {
        // No grant in this browser: a navigation gets the shell from the provider (the
        // network), anything else has no business yet.
        if (request.mode === 'navigate') return fetch(request);
        throw new E('not_enrolled', 'this browser holds no grant for the channel');
      }
      return await tunnel(event);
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
