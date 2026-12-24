// ct-wrap key engine (docs/wrap-key-origin.md): the service worker of the key origin.
//
// It holds what must not be in the application's origin: the member's identity (unsealed only while it
// is used), the cookie jar (HttpOnly cookies included), the wasm engine and the tunnel socket. It is a
// worker of the key origin, not of the application: only pages of this origin can send it a message, and
// the only pages of this origin are k.html (framed by the application's pages, which authenticates them
// before it passes anything on) and the sign-out page. A worker survives the page that started it, so a
// navigation inside the application does not end the tunnel session or cut an answer still on its way.
//
// What it is asked, by k.html:
//   hello | status { connect } | enroll { code } | exchange { request } (+ the reply port) | wipe | tick
// It answers on the port that comes with the message. `exchange` answers straight to the application's
// service worker: a MessagePort the page handed along (head, then credited chunks, end or error).
//
// When nothing has used it for IDLE_MS, it drops the keys, the jar and the session from memory; the
// browser ends the worker itself soon after. A page that comes later starts it again.
//
// The build writes self.CT_WRAP_BUILD = { build, version, wasmSha256 } in front and the wasm glue and the
// SDK after it: one file. The page that registers it compares it with the hash it was built with, and this
// worker checks the files of this origin against the manifest the operator of the member's channel signed
// (CtWrap.verifyShell) at its start and after every idle release. What that is for: it finds a stale or
// damaged delivery (a half-updated cache, a changed file, an older signed version). What it is not: a
// constraint on whoever delivers this origin. The browser fetches a service worker's script with requests
// of its own (`Service-Worker: script`), which a deliverer can answer differently from the fetch() these
// checks use, and the deliverer chooses the page that talks to the worker as well. Whoever delivers this
// origin can run other code in it; the design assumes the provider delivers it honestly (see
// docs/wrap-key-origin.md, "What the check is and is not").
(function () {
  'use strict';

  const BASE = '/.ct-wrap/';
  const BUILD = self.CT_WRAP_BUILD;
  const KEYS_SUFFIX = '-keys';
  // The files of this origin; checked against the signed manifest at every start.
  const SIGNED = {
    expect: { build: BUILD.build, version: BUILD.version, wasmSha256: BUILD.wasmSha256 },
    files: ['k.html', 'k.js', 'ke.js', 'shell.css', 'ct-wrap.js', 'ct-wrap-wasm.js', 'ct-wrap.wasm'],
  };
  const MAX_CONCURRENT = 30;
  // Fair shares of those slots. One page of this origin (one frame) holds at most MAX_SLOTS_PER_CLIENT at a time, the last
  // RESERVED slots go only to pages that hold fewer than LIGHT,
  // and when slots are given back the page with the fewest goes first; so that two frames that open many streams
  // leave the others (the user's own tabs) their slots. An exchange that runs longer than LONG_MS counts as
  // long-lived (a stream, a big download): at most MAX_LONG_TOTAL of them at once and MAX_LONG_PER_CLIENT for a page,
  // which leaves MAX_CONCURRENT - MAX_LONG_TOTAL slots for short requests; the one that is over is ended with a
  // `busy` error that says so.
  const MAX_SLOTS_PER_CLIENT = 15;
  // The last RESERVED slots are for pages that hold fewer than LIGHT of them: the user's other tabs are not
  // shut out by pages that hold many.
  const RESERVED = 6;
  const LIGHT = 3;
  const LONG_MS = 20000;
  const MAX_LONG_TOTAL = 20;
  const MAX_LONG_PER_CLIENT = 6;
  const CONTROL_INTERVAL_MS = 15000;
  const IDLE_MS = 10000;
  const DEFAULT_MAX_BODY = 64 * 1024 * 1024;
  // Flow control of an answer's body towards the page: bytes sent but not yet credited.
  const BODY_WINDOW = 512 * 1024;
  const CREDIT_TIMEOUT_MS = 30000;
  // An exchange belongs to the application page that started it: its reply port is pinged, and an exchange
  // whose end has not been heard from for ALIVE_MS (a page that is gone, a script that never reads) is ended.
  const PING_MS = 1000;
  const ALIVE_MS = 5000;
  // At most this many exchanges at once for one page of this origin (one key origin frame), running or waiting
  // for one of the MAX_CONCURRENT slots; the rest are refused.
  const MAX_PER_CLIENT = 64;
  // Keys leave memory this long after the last page of this origin is gone (a navigation reaches the next page sooner).
  const CLIENT_GRACE_MS = 3000;
  // Never handed to the application's page, whatever the provider's application sent.
  const RESPONSE_DROP = new Set([
    'set-cookie', 'set-cookie2', 'authorization', 'proxy-authorization', 'connection', 'keep-alive', 'transfer-encoding',
    'upgrade', 'proxy-connection', 'trailer', 'clear-site-data',
  ]);
  // Never taken from the application's page: this origin decides them.
  const REQUEST_DROP = new Set([
    'cookie', 'cookie2', 'host', 'content-length', 'transfer-encoding', 'connection', 'keep-alive', 'upgrade', 'proxy-authorization',
    'proxy-connection', 'te', 'trailer', 'expect',
  ]);
  const NULL_BODY = new Set([101, 204, 205, 304]);
  const nowSecs = () => Math.floor(Date.now() / 1000);

  // The application's host for this key origin's host: the inverse of `keyhost::key_host`
  // (wasm/shell/src/keyhost.rs): strip the suffix of the first label.
  function appHostOf(host) {
    const m = /^([a-z0-9-]+)\.(.+)$/.exec(host.toLowerCase());
    if (!m || !m[1].endsWith(KEYS_SUFFIX) || m[1].length === KEYS_SUFFIX.length) return null;
    const base = m[1].slice(0, -KEYS_SUFFIX.length);
    return /^-|-$/.test(base) || base.endsWith(KEYS_SUFFIX) ? null : base + '.' + m[2];
  }

  // -------------------------------------------------------------------------------------
  // Control document: the provider's kill switch and settings, polled by this worker itself.

  let control = { kill: false, scriptCookies: false, host: null, appHost: null, maxBodyBytes: DEFAULT_MAX_BODY };
  let controlAt = 0;
  let killed = false;
  let killing = null;

  // Tell the pages of this origin (they pass it on to the application's page that framed them).
  async function tell(event) {
    for (const client of await self.clients.matchAll({ type: 'window', includeUncontrolled: true })) client.postMessage({ t: 'ct-event', event });
  }

  async function wipe() {
    // Without the SDK (a switched-off provider does not deliver it): the database by name.
    if (self.CtWrap && self.CtWrap.Store) await self.CtWrap.Store.wipe();
    await new Promise((resolve) => {
      const request = indexedDB.deleteDatabase('ct-wrap');
      request.onsuccess = request.onerror = request.onblocked = () => resolve();
    });
  }

  // True if the database is gone: asked of the browser, not assumed from the delete's callback.
  async function wiped() {
    try {
      if (indexedDB.databases) return !(await indexedDB.databases()).some((d) => d.name === 'ct-wrap');
    } catch (_) {
      // cannot be asked
    }
    return false;
  }

  async function refreshControl(force, maxAge) {
    if (!force && controlAt && Date.now() - controlAt < (maxAge === undefined ? CONTROL_INTERVAL_MS : maxAge)) return;
    controlAt = Date.now();
    try {
      const response = await fetch(BASE + 'control', { cache: 'no-store', credentials: 'omit' });
      if (!response.ok) return;
      const doc = await response.json();
      if (doc && doc.kill === true) {
        // From here on every request is refused; the clean-up runs on its own, so that the request that noticed
        // it is answered at once (a wipe can wait for connections that other pages hold open).
        killed = true;
        for (const entry of exchanges) entry.abort();
        killing = (async () => {
          release();
          await wipe();
          await tell('killed');
          try {
            await self.registration.unregister();
          } catch (_) {
            // gone anyway
          }
        })();
        return;
      }
      control = Object.assign({}, control, {
        scriptCookies: doc.scriptCookies === true,
        host: typeof doc.host === 'string' && doc.host ? doc.host : null,
        appHost: typeof doc.appHost === 'string' ? doc.appHost : null,
        maxBodyBytes: Number.isFinite(doc.maxBodyBytes) && doc.maxBodyBytes > 0 ? doc.maxBodyBytes : DEFAULT_MAX_BODY,
      });
    } catch (_) {
      // unreachable or unreadable means "no change": the tunnel does not depend on it
    }
  }

  // The origin of the application this key origin belongs to: from its own host name, else (a
  // key host the provider was given by hand) from the provider's control document.
  async function appOrigin() {
    const derived = appHostOf(location.host);
    if (derived) return location.protocol + '//' + derived;
    await refreshControl(false);
    if (!control.appHost) throw new Error('no application host for this key origin');
    return location.protocol + '//' + control.appHost;
  }

  // -------------------------------------------------------------------------------------
  // The engine

  // `ready`: the wasm module is up and the shell is verified: for the life of this worker.
  // `pool` and `jar`: the member's, dropped when idle.
  let ready = null;
  let verified = null;
  let pool = null;
  let loading = null;
  let jar = null;
  let active = 0;
  let lastUse = Date.now();
  const waiting = [];
  const CtWrap = () => self.CtWrap;
  const touch = () => {
    lastUse = Date.now();
  };

  function coded(e) {
    return { code: (e && e.code) || 'internal', message: String((e && e.message) || e) };
  }

  function release() {
    if (pool) pool.forget();
    pool = null;
    jar = null;
    loading = null;
    verified = null;
  }

  async function boot() {
    touch();
    if (!ready) {
      ready = (async () => {
        await refreshControl(true);
        if (killed) throw Object.assign(new Error('switched off'), { code: 'killed' });
        const sdk = CtWrap();
        /* global wasm_bindgen */
        if (!sdk || typeof wasm_bindgen === 'undefined') throw Object.assign(new Error('a script of the key origin was not loaded'), { code: 'integrity' });
        await sdk.init({ wasm: BASE + 'ct-wrap.wasm', sha256: BUILD.wasmSha256 });
      })();
      ready.catch(() => {
        ready = null;
      });
    }
    await ready;
    if (killed) throw Object.assign(new Error('switched off'), { code: 'killed' });
    if (!verified) {
      verified = (async () => {
        const sdk = CtWrap();
        const record = await sdk.Store.get('member');
        // After every idle release, not only at the first start: the channel id stored with the member is the anchor.
        if (record) await sdk.verifyShell(record.channel, record.descriptor, SIGNED.expect, { base: BASE, files: SIGNED.files });
      })();
      verified.catch(() => {
        verified = null;
      });
    }
    await verified;
    if (!pool) {
      if (!loading) {
        loading = openMember().finally(() => {
          loading = null;
        });
      }
      await loading;
    }
  }

  // Pool and jar for the member in the store (none, if there is none yet).
  async function openMember() {
    const sdk = CtWrap();
    if (pool) pool.forget();
    const origin = await appOrigin();
    const hostname = new URL(origin).hostname;
    const fresh = new sdk.wasm.WrapCookieJar(hostname, origin.startsWith('https:'));
    try {
      const stored = await sdk.Store.loadCookies();
      if (stored) fresh.import(stored, nowSecs());
    } catch (_) {
      // A jar that cannot be opened is an empty jar: the user signs in again.
    }
    const scheme = location.protocol === 'https:' ? 'wss://' : 'ws://';
    jar = fresh;
    pool = new sdk.Pool({ url: scheme + location.host + BASE + 'ws', session: { maxStreams: MAX_CONCURRENT + 2 } });
  }

  // The jar is saved before the answer that changed it is handed on: the page may navigate at once, and a
  // save that waited could be lost with the worker.
  async function saveCookiesNow() {
    if (killed || !jar) return;
    try {
      await CtWrap().Store.saveCookies(jar.export(true, nowSecs()));
    } catch (_) {
      // the next change saves again
    }
  }

  const slotsBy = new Map();
  const longBy = new Map();
  let longTotal = 0;

  const mayTake = (client) => {
    const mine = slotsBy.get(client) || 0;
    return active < MAX_CONCURRENT && mine < MAX_SLOTS_PER_CLIENT && (active < MAX_CONCURRENT - RESERVED || mine < LIGHT);
  };

  function take(client) {
    active++;
    slotsBy.set(client, (slotsBy.get(client) || 0) + 1);
  }

  async function acquire(client) {
    while (!mayTake(client)) await new Promise((resolve) => waiting.push({ client, resolve }));
    take(client);
  }

  // Give a slot back; the waiting page with the fewest slots that may take one now goes next.
  function release_slot(client) {
    active--;
    slotsBy.set(client, (slotsBy.get(client) || 1) - 1);
    if (!slotsBy.get(client)) slotsBy.delete(client);
    let best = -1;
    for (let i = 0; i < waiting.length; i++) {
      if (!mayTake(waiting[i].client)) continue;
      if (best < 0 || (slotsBy.get(waiting[i].client) || 0) < (slotsBy.get(waiting[best].client) || 0)) best = i;
    }
    if (best >= 0) waiting.splice(best, 1)[0].resolve();
  }

  // Exchanges in flight, and how many each page of this origin has.
  const exchanges = new Set();
  const perClient = new Map();
  let lastClientAt = Date.now();

  // Every second: ping what the exchanges answer to, end those whose other end is silent (the application's
  // page is gone, or never reads); note whether any page of this origin is left; and let keys, jar and session
  // leave memory when nothing has used them for IDLE_MS, or when no page of this origin has been there for
  // CLIENT_GRACE_MS, and no answer is on its way.
  setInterval(async () => {
    const now = Date.now();
    for (const entry of exchanges) {
      if (now - entry.alive > ALIVE_MS) {
        entry.abort();
      } else {
        try {
          entry.reply.postMessage({ t: 'ping' });
        } catch (_) {
          entry.abort();
        }
      }
    }
    // The kill switch, while something is running: every 3 s with an exchange in flight, else at the usual interval
    // (a page's tick also asks, but a request that is running must not wait for it).
    if (pool || exchanges.size) refreshControl(false, exchanges.size ? 3000 : CONTROL_INTERVAL_MS).catch(() => {});
    try {
      if ((await self.clients.matchAll({ type: 'window', includeUncontrolled: true })).length) lastClientAt = now;
    } catch (_) {
      lastClientAt = now;
    }
    // (looked at again after the await: a page that said hello meanwhile has touched lastUse and keeps the keys)
    const later = Date.now();
    if (pool && active === 0 && (later - lastUse > IDLE_MS || (now - lastClientAt > CLIENT_GRACE_MS && later - lastUse > 2000))) release();
  }, PING_MS);

  function status(connect) {
    return (async () => {
      const out = { build: BUILD.build, enrolled: false, connected: false, killed };
      try {
        await boot();
        if (!killed) {
          try {
            if (connect) await pool.session();
            else await pool._load();
          } catch (_) {
            // reported through status().error; not enrolled otherwise
          }
          Object.assign(out, pool.status());
        }
      } catch (e) {
        out.error = coded(e);
      }
      return out;
    })();
  }

  async function enroll(code) {
    const sdk = CtWrap();
    if (typeof code !== 'string' || !/^ctw1-/.test(code) || code.length > 4096) throw Object.assign(new Error('an invitation code starts with ctw1-'), { code: 'bad_code' });
    await boot();
    const run = async () => {
      // One identity per browser and key origin. Checked before the invitation is spent, and again
      // by the store when the member is written (add, never put).
      if (await sdk.Store.get('member')) throw Object.assign(new Error('this browser holds a member for this application already'), { code: 'already_enrolled' });
      return sdk.enroll(code, { base: BASE, shell: SIGNED, ifAbsent: true });
    };
    const result = navigator.locks ? await navigator.locks.request('ct-wrap-enroll', run) : await run();
    await openMember();
    await tell('enrolled');
    return { fingerprint: result.fingerprint };
  }

  // Delete the keys: the identity, the seal key, the jar. The answer says whether the database is gone.
  async function forget() {
    release();
    await wipe();
    const gone = await wiped();
    if (gone) await tell('forgotten');
    return { wiped: gone };
  }

  // One exchange with the application through the tunnel; answers on `reply` (a MessagePort the
  // page's worker transferred along). Messages: head, data (credited), end, error.
  async function exchange(request, reply, clientId) {
    const sdk = CtWrap();
    const send = (message, transfer) => {
      try {
        reply.postMessage(message, transfer || []);
      } catch (_) {
        // the other end is gone
      }
    };
    let slot = false;
    let aborted = false;
    let answer = null;
    let reader = null;
    let credit = BODY_WINDOW;
    let wake = null;
    const mine = perClient.get(clientId) || 0;
    if (mine >= MAX_PER_CLIENT) {
      send({ t: 'error', code: 'busy', message: 'too many requests at once from this page' });
      try {
        reply.close();
      } catch (_) {
        // closed
      }
      return;
    }
    perClient.set(clientId, mine + 1);
    const entry = { alive: Date.now(), reply, abort: null, reason: null, long: false };
    exchanges.add(entry);
    const stop = new AbortController();
    let abortHead = null;
    const abortedBeforeHead = new Promise((_, reject) => {
      abortHead = reject;
    });
    abortedBeforeHead.catch(() => {});
    entry.abort = () => {
      aborted = true;
      stop.abort();
      abortHead(Object.assign(new Error('the request was aborted'), { code: 'aborted' }));
      if (answer) answer.abort();
      if (reader) reader.cancel().catch(() => {});
      if (wake) wake();
    };
    reply.onmessage = (event) => {
      const m = event.data || {};
      entry.alive = Date.now();
      if (m.t === 'credit' && Number.isFinite(m.n) && m.n > 0) {
        credit += m.n;
        if (wake) wake();
      } else if (m.t === 'abort') {
        entry.abort();
      }
    };
    try {
      await boot();
      // The kill switch is looked at for every request that is not within 2 s of the last look.
      await refreshControl(false, 2000);
      if (killed) throw Object.assign(new Error('switched off'), { code: 'killed' });
      const member = await pool._load();
      if (!member) throw Object.assign(new Error('this browser holds no grant for the channel'), { code: 'not_enrolled' });
      const method = String(request.method || '').toUpperCase();
      if (!/^[A-Z]{3,10}$/.test(method) || method === 'CONNECT') throw Object.assign(new Error('method'), { code: 'bad_request' });
      const target = String(request.target || '');
      const path = target.split('?')[0];
      // The host is the service's own, fixed here; the stream is `web`; nothing below the shell's path.
      if (!target.startsWith('/') || target.startsWith('//') || /[\u0000-\u0020\u007f]/.test(target) || target.length > 8192) {
        throw Object.assign(new Error('target'), { code: 'bad_request' });
      }
      if (path.toLowerCase().startsWith(BASE)) throw Object.assign(new Error('the shell\'s own paths are not the application\'s'), { code: 'refused' });
      const site = request.site === 0 || request.site === 1 || request.site === 2 ? request.site : 2;
      let body = null;
      if (request.body != null) {
        body = new Uint8Array(request.body);
        if (body.length > control.maxBodyBytes) throw Object.assign(new Error('the request body exceeds ' + control.maxBodyBytes + ' bytes'), { code: 'body_too_large' });
      }
      const headers = [];
      for (const pair of Array.isArray(request.headers) ? request.headers : []) {
        if (!Array.isArray(pair) || pair.length !== 2) continue;
        const [name, value] = [String(pair[0]), String(pair[1])];
        if (!/^[!#$%&'*+.^_`|~0-9A-Za-z-]+$/.test(name) || REQUEST_DROP.has(name.toLowerCase())) continue;
        headers.push([name, value]);
      }
      await acquire(clientId);
      slot = true;
      entry.longTimer = setTimeout(() => {
        entry.longTimer = null;
        if (longTotal >= MAX_LONG_TOTAL || (longBy.get(clientId) || 0) >= MAX_LONG_PER_CLIENT) {
          entry.reason = { code: 'busy', message: 'too many long-lived requests at once (a stream or a big transfer): this one was ended so that other requests keep their share' };
          entry.abort();
          return;
        }
        entry.long = true;
        longTotal++;
        longBy.set(clientId, (longBy.get(clientId) || 0) + 1);
      }, LONG_MS);
      if (aborted) throw Object.assign(new Error('the request was ended before it started'), { code: 'aborted' });
      // Cookies page scripts set (document.cookie), if the provider lets scripts see cookies at all.
      let changed = false;
      if (control.scriptCookies && Array.isArray(request.scriptLines)) {
        for (const line of request.scriptLines.slice(0, 64)) {
          if (typeof line === 'string' && line.length < 4200 && jar.setFromScript(line, path, nowSecs())) changed = true;
        }
      }
      const cookie = jar.header(path, site, nowSecs());
      if (cookie) headers.push(['Cookie', cookie]);
      const attempt = async (retry) => {
        let session;
        try {
          session = await pool.session();
          return await session.request({ method, target, host: control.host || control.appHost || new URL(await appOrigin()).host, headers, body, signal: stop.signal });
        } catch (e) {
          // A session that died under an idempotent request (the socket idled out) is replaced once.
          const transient = e && ['closed', 'connect_failed', 'stream_reset', 'decrypt_failed', 'protocol_error', 'forward_error'].includes(e.code);
          if (retry && transient && (method === 'GET' || method === 'HEAD') && session && !session.alive) return attempt(false);
          throw e;
        }
      };
      // An end before the head resets the stream with the slot: streams that stayed open would use up the session's
      // limit of them, and the application would go on working for nobody. (The race is for the time a session is
      // still being connected.)
      const pending = attempt(true);
      pending.then((late) => aborted && late && late.abort(), () => {});
      answer = await Promise.race([pending, abortedBeforeHead]);
      if (aborted) {
        answer.abort();
        send({ t: 'error', code: 'aborted', message: 'the request was aborted' });
        return;
      }
      const out = [];
      for (const [name, value] of answer.headers) {
        const lower = name.toLowerCase();
        if (lower === 'set-cookie') {
          if (jar.set(value, path, nowSecs())) changed = true;
          continue;
        }
        if (RESPONSE_DROP.has(lower)) continue;
        out.push([name, value]);
      }
      if (changed) await saveCookiesNow();
      const head = { t: 'head', status: answer.status, reason: answer.reason, headers: out, hasBody: !!answer.body && !NULL_BODY.has(answer.status) && method !== 'HEAD' };
      // The cookies a page script may see (not HttpOnly), only if the provider allows it.
      if (control.scriptCookies) head.visible = jar.scriptVisible(nowSecs());
      if (answer.status < 200 || answer.status > 599) {
        answer.abort();
        throw Object.assign(new Error('status ' + answer.status), { code: 'bad_response' });
      }
      if (!head.hasBody) {
        if (answer.body) answer.abort();
        send(head);
        send({ t: 'end' });
        return;
      }
      send(head);
      reader = answer.body.getReader();
      let sent = 0;
      for (;;) {
        if (aborted) break;
        if (credit <= 0) {
          // The page stopped taking: wait for its credit, not for ever.
          await new Promise((resolve, reject) => {
            const timer = setTimeout(() => reject(Object.assign(new Error('the page stopped reading'), { code: 'aborted' })), CREDIT_TIMEOUT_MS);
            wake = () => {
              clearTimeout(timer);
              wake = null;
              resolve();
            };
          });
          continue;
        }
        const { done, value } = await reader.read().catch((e) => {
          if (aborted) return { done: true, value: undefined, aborted: true };
          throw e;
        });
        touch();
        if (aborted) break;
        if (done) {
          send({ t: 'end' });
          return;
        }
        // A chunk of its own buffer, transferred: the bytes are handed over, not copied.
        const chunk = value.byteOffset === 0 && value.byteLength === value.buffer.byteLength ? value : value.slice();
        credit -= chunk.byteLength;
        sent += chunk.byteLength;
        send({ t: 'data', chunk: chunk.buffer }, [chunk.buffer]);
      }
      void sent;
      // (ended from this side: the page is gone, or nobody takes what it asked for)
      send(Object.assign({ t: 'error' }, entry.reason || { code: 'aborted', message: 'the request was ended' }));
    } catch (e) {
      if (answer) answer.abort();
      send(Object.assign({ t: 'error' }, entry.reason || coded(e)));
    } finally {
      exchanges.delete(entry);
      perClient.set(clientId, (perClient.get(clientId) || 1) - 1);
      if (entry.longTimer) clearTimeout(entry.longTimer);
      if (entry.long) {
        longTotal--;
        longBy.set(clientId, (longBy.get(clientId) || 1) - 1);
      }
      if (slot) release_slot(clientId);
      touch();
      reply.onmessage = null;
      try {
        reply.close();
      } catch (_) {
        // closed
      }
      if (reader) reader.cancel().catch(() => {});
    }
  }

  // -------------------------------------------------------------------------------------
  // The pages of this origin

  self.addEventListener('install', (event) => event.waitUntil(self.skipWaiting()));
  self.addEventListener('activate', (event) => event.waitUntil(self.clients.claim()));

  self.addEventListener('message', (event) => {
    const m = event.data || {};
    const port = event.ports && event.ports[0];
    if (!port || typeof m.op !== 'string') return;
    // A tick keeps the worker and the control document alive, not the keys: those idle out.
    if (m.op !== 'tick') touch();
    const answer = (payload) => {
      try {
        port.postMessage(payload);
      } catch (_) {
        // the page is gone
      }
    };
    if (m.op === 'exchange') {
      if (!m.request || typeof m.request !== 'object') {
        answer({ t: 'error', code: 'bad_request', message: 'an exchange needs a request and a port' });
        return;
      }
      exchange(m.request, port, event.source && event.source.id ? event.source.id : '?');
      return;
    }
    if (killing) event.waitUntil(killing);
    const work = (async () => {
      try {
        switch (m.op) {
          case 'hello': {
            const s = await status(false);
            answer({ ok: true, build: BUILD.build, enrolled: s.enrolled, error: s.error || null });
            break;
          }
          case 'status':
            answer({ ok: true, status: await status(m.connect === true) });
            break;
          case 'enroll':
            answer({ ok: true, result: await enroll(m.code) });
            break;
          case 'wipe':
            answer({ ok: true, result: await forget() });
            break;
          case 'tick':
            await refreshControl(false);
            if (killing) await killing;
            answer({ ok: true });
            break;
          default:
            answer({ ok: false, error: { code: 'refused', message: 'unknown operation' } });
        }
      } catch (e) {
        answer({ ok: false, error: coded(e) });
      }
    })();
    event.waitUntil(work);
  });
})();
