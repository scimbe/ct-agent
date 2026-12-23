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
// SDK after it: one file, which the page that registers it compares with the hash it was built with (a
// worker cannot check a script it imports before it runs). Once a member exists it checks every file of
// this origin against the manifest the operator of the member's channel signed (CtWrap.verifyShell) when
// it starts, and the files of the page that talks to it whenever a page says hello.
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
  // What a page of this origin is made of: checked each time a page says hello (the worker outlives pages).
  const DOOR_FILES = ['k.html', 'k.js', 'ke.js', 'shell.css'];
  const MAX_CONCURRENT = 30;
  const CONTROL_INTERVAL_MS = 15000;
  const IDLE_MS = 10000;
  const DEFAULT_MAX_BODY = 64 * 1024 * 1024;
  // Flow control of an answer's body towards the page: bytes sent but not yet credited.
  const BODY_WINDOW = 512 * 1024;
  const CREDIT_TIMEOUT_MS = 120000;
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

  async function refreshControl(force) {
    if (!force && controlAt && Date.now() - controlAt < CONTROL_INTERVAL_MS) return;
    controlAt = Date.now();
    try {
      const response = await fetch(BASE + 'control', { cache: 'no-store', credentials: 'omit' });
      if (!response.ok) return;
      const doc = await response.json();
      if (doc && doc.kill === true) {
        killed = true;
        release();
        await wipe();
        await tell('killed');
        try {
          await self.registration.unregister();
        } catch (_) {
          // gone anyway
        }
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
        const record = await sdk.Store.get('member');
        if (record) {
          // Every start, not only the first: the channel id stored with the member is the anchor.
          await sdk.verifyShell(record.channel, record.descriptor, SIGNED.expect, { base: BASE, files: SIGNED.files });
        }
      })();
      ready.catch(() => {
        ready = null;
      });
    }
    await ready;
    if (killed) throw Object.assign(new Error('switched off'), { code: 'killed' });
    if (!pool) {
      if (!loading) {
        loading = openMember().finally(() => {
          loading = null;
        });
      }
      await loading;
    }
  }

  // The page that talks to this worker is part of what the operator signed: with a member in the store, its
  // files (and the signed version floor) are checked before this worker serves it. A worker that was verified
  // when it started is not thereby a guarantee about a page delivered later.
  const doors = new Set();
  async function door(client, fresh) {
    if (!fresh && client && doors.has(client.id)) return;
    await boot();
    const sdk = CtWrap();
    const record = await sdk.Store.get('member');
    if (record) await sdk.verifyShell(record.channel, record.descriptor, SIGNED.expect, { base: BASE, files: DOOR_FILES });
    if (client) doors.add(client.id);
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

  async function acquire() {
    if (active >= MAX_CONCURRENT) await new Promise((resolve) => waiting.push(resolve));
    else active++;
  }

  function release_slot() {
    const next = waiting.shift();
    if (next) next();
    else active--;
  }

  // Keys, jar and session leave memory when nothing has used them for a while and no answer is on its way.
  setInterval(() => {
    if (pool && active === 0 && Date.now() - lastUse > IDLE_MS) release();
  }, 2000);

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
    ready = null;
    await wipe();
    const gone = await wiped();
    if (gone) await tell('forgotten');
    return { wiped: gone };
  }

  // One exchange with the application through the tunnel; answers on `reply` (a MessagePort the
  // page's worker transferred along). Messages: head, data (credited), end, error.
  async function exchange(request, reply) {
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
    reply.onmessage = (event) => {
      const m = event.data || {};
      if (m.t === 'credit' && Number.isFinite(m.n) && m.n > 0) {
        credit += m.n;
        if (wake) wake();
      } else if (m.t === 'abort') {
        aborted = true;
        if (answer) answer.abort();
        if (reader) reader.cancel().catch(() => {});
        if (wake) wake();
      }
    };
    try {
      await boot();
      await refreshControl(false);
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
      await acquire();
      slot = true;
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
          return await session.request({ method, target, host: control.host || control.appHost || new URL(await appOrigin()).host, headers, body });
        } catch (e) {
          // A session that died under an idempotent request (the socket idled out) is replaced once.
          const transient = e && ['closed', 'connect_failed', 'stream_reset', 'decrypt_failed', 'protocol_error', 'forward_error'].includes(e.code);
          if (retry && transient && (method === 'GET' || method === 'HEAD') && session && !session.alive) return attempt(false);
          throw e;
        }
      };
      answer = await attempt(true);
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
        const { done, value } = await reader.read();
        touch();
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
    } catch (e) {
      if (answer) answer.abort();
      send(Object.assign({ t: 'error' }, coded(e)));
    } finally {
      if (slot) release_slot();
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
      door(event.source, false).then(
        () => exchange(m.request, port),
        (e) => answer(Object.assign({ t: 'error' }, coded(e))),
      );
      return;
    }
    const work = (async () => {
      try {
        switch (m.op) {
          case 'hello': {
            await door(event.source, true);
            const s = await status(false);
            answer({ ok: true, build: BUILD.build, enrolled: s.enrolled, error: s.error || null });
            break;
          }
          case 'status':
            await door(event.source, false);
            answer({ ok: true, status: await status(m.connect === true) });
            break;
          case 'enroll':
            await door(event.source, false);
            answer({ ok: true, result: await enroll(m.code) });
            break;
          case 'wipe':
            answer({ ok: true, result: await forget() });
            break;
          case 'tick':
            await refreshControl(false);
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
