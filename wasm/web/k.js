// ct-wrap key origin (docs/wrap-key-origin.md): the page at https://<app>-keys.<domain>/.ct-wrap/k.html.
//
// This origin holds what must not be in the application's origin: the member's identity, the
// seal key, the cookie jar (HttpOnly cookies included), the wasm engine and the tunnel socket.
// The application's pages frame this page (hidden) and talk to it over a MessageChannel they
// hand it; the application's worker has no key of any kind.
//
// What a page of the application can ask for, and nothing else:
//   hello                    -> { build, enrolled }
//   status { connect }       -> { enrolled, fingerprint, grantExpiresAt, connected, handshakeHash, error }
//   enroll { code }          -> { fingerprint }; refused (already_enrolled) once a member exists
//   exchange { request }     -> head, then the body in credited chunks, on the port that came with it
// No operation returns key material, a grant, a Cookie header or a Set-Cookie; none signs or
// decrypts what the caller chooses. `exchange` is the one oracle, and it is the application.
//
// Deleting the keys is not an operation of the framed page. It is a button on this same page
// opened as a top-level window at /.ct-wrap/forget (delivered so that nothing can frame it).
//
// The build writes window.CT_WRAP_BUILD = { build, version, wasmSha256 } in front. The chain of
// integrity: k.html names this file, the SDK and the wasm glue with SRI; this file names the wasm
// module by SHA-256, and once a member exists checks every file of this origin against the
// manifest the operator of the member's channel signed (CtWrap.verifyShell).
(function () {
  'use strict';

  const BASE = '/.ct-wrap/';
  const BUILD = window.CT_WRAP_BUILD;
  const KEYS_SUFFIX = '-keys';
  const FORGET = location.pathname === BASE + 'forget';
  // The files of this origin; checked against the signed manifest at every start.
  const SIGNED = {
    expect: { build: BUILD.build, version: BUILD.version, wasmSha256: BUILD.wasmSha256 },
    files: ['k.html', 'k.js', 'shell.css', 'ct-wrap.js', 'ct-wrap-wasm.js', 'ct-wrap.wasm'],
  };
  const MAX_CONCURRENT = 30;
  const CONTROL_INTERVAL_MS = 15000;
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
  const $ = (id) => document.getElementById(id);

  // The application's host for this key origin's host: the inverse of `keyhost::key_host`
  // (wasm/shell/src/keyhost.rs): strip the suffix of the first label.
  function appHostOf(host) {
    const m = /^([a-z0-9-]+)\.(.+)$/.exec(host.toLowerCase());
    if (!m || !m[1].endsWith(KEYS_SUFFIX) || m[1].length === KEYS_SUFFIX.length) return null;
    const base = m[1].slice(0, -KEYS_SUFFIX.length);
    return /^-|-$/.test(base) || base.endsWith(KEYS_SUFFIX) ? null : base + '.' + m[2];
  }

  // -------------------------------------------------------------------------------------
  // Control document: the provider's kill switch and settings, polled by this origin itself.

  let control = { kill: false, scriptCookies: false, host: null, appHost: null, maxBodyBytes: DEFAULT_MAX_BODY };
  let controlAt = 0;
  let killed = false;
  let onGone = () => {};

  async function wipe() {
    killed = true;
    // Without the SDK (a switched-off provider does not deliver it): the database by name.
    if (window.CtWrap && window.CtWrap.Store) await window.CtWrap.Store.wipe();
    await new Promise((resolve) => {
      const request = indexedDB.deleteDatabase('ct-wrap');
      request.onsuccess = request.onerror = request.onblocked = () => resolve();
    });
  }

  async function refreshControl(force) {
    if (!force && controlAt && Date.now() - controlAt < CONTROL_INTERVAL_MS) return;
    controlAt = Date.now();
    try {
      const response = await fetch(BASE + 'control', { cache: 'no-store', credentials: 'omit' });
      if (!response.ok) return;
      const doc = await response.json();
      if (doc && doc.kill === true) {
        await wipe();
        onGone('killed');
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
  // The page that deletes the keys (top-level only)

  function forgetPage() {
    const E = window.CtWrap && window.CtWrap.CtWrapError;
    const show = (text) => {
      $('state').textContent = text;
    };
    document.documentElement.dataset.ctWrap = 'forget';
    document.body.innerHTML =
      '<main><h1>Delete the keys of this browser</h1><p id="state" role="status"></p>' +
      '<dl><dt>This page</dt><dd id="where"></dd></dl>' +
      '<p><button id="forget" type="button">Sign out and delete the keys of this browser</button></p>' +
      '<p class="note">This removes the identity, the sealing key and the sign-in cookies that this browser holds for the application. A new invitation is needed afterwards.</p></main>';
    $('where').textContent = location.host;
    // Never inside a frame and never with a handle on the window that opened it: nothing of the
    // application can have put this page in front of the user, or can watch it.
    if (window.top !== window || window.opener) {
      show('This page only works when it is opened by itself, in a window of its own.');
      $('forget').disabled = true;
      return;
    }
    show('Nothing is deleted until you press the button.');
    $('forget').addEventListener('click', async (event) => {
      if (!event.isTrusted) return;
      $('forget').disabled = true;
      show('Deleting.');
      try {
        await wipe();
        try {
          const channel = new BroadcastChannel('ct-wrap-keys');
          channel.postMessage({ t: 'forgotten' });
          channel.close();
        } catch (_) {
          // no BroadcastChannel: the framed pages find out at their next request
        }
        document.documentElement.dataset.ctWrap = 'forgotten';
        show('The keys of this browser are deleted. You can close this window.');
      } catch (e) {
        show('The keys could not be deleted: ' + String((e && e.message) || e));
        $('forget').disabled = false;
      }
    });
    void E;
  }

  // -------------------------------------------------------------------------------------
  // The framed page

  let booting = null;
  let pool = null;
  let jar = null;
  let jarStale = false;
  let active = 0;
  const waiting = [];
  const CtWrap = () => window.CtWrap;

  function coded(e) {
    return { code: (e && e.code) || 'internal', message: String((e && e.message) || e) };
  }

  async function boot() {
    if (!booting) {
      booting = (async () => {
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
        await openMember();
      })();
      booting.catch(() => {
        booting = null;
      });
    }
    return booting;
  }

  // Pool and jar for the member in the store (none, if there is none yet).
  async function openMember() {
    const sdk = CtWrap();
    if (pool) pool.forget();
    const origin = await appOrigin();
    const hostname = new URL(origin).hostname;
    jar = new sdk.wasm.WrapCookieJar(hostname, origin.startsWith('https:'));
    try {
      const stored = await sdk.Store.loadCookies();
      if (stored) jar.import(stored, nowSecs());
    } catch (_) {
      // A jar that cannot be opened is an empty jar: the user signs in again.
    }
    const scheme = location.protocol === 'https:' ? 'wss://' : 'ws://';
    pool = new sdk.Pool({ url: scheme + location.host + BASE + 'ws', session: { maxStreams: MAX_CONCURRENT + 2 } });
  }

  // Other framed pages of this origin (other tabs) share one sealed jar in the store: a sign-in
  // in one tab is seen by the next request of another.
  let channel = null;
  function broadcast(message) {
    try {
      if (channel) channel.postMessage(message);
    } catch (_) {
      // nobody to tell
    }
  }

  // The jar is saved before the answer that changed it is handed to the page: the page may navigate
  // at once, and this frame goes with it; a save that waited would be lost, and the next page's key
  // origin would start without the cookie (a login would not hold).
  async function saveCookiesNow() {
    if (killed) return;
    if (!jar) return;
    try {
      await CtWrap().Store.saveCookies(jar.export(true, nowSecs()));
      broadcast({ t: 'jar' });
    } catch (_) {
      // the next change saves again
    }
  }

  async function freshJar() {
    if (!jarStale || !jar) return;
    jarStale = false;
    try {
      const stored = await CtWrap().Store.loadCookies();
      if (stored) jar.import(stored, nowSecs());
    } catch (_) {
      // keep what is in memory
    }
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
    broadcast({ t: 'enrolled' });
    return { fingerprint: result.fingerprint };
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
      await freshJar();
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
      if (slot) release();
      reply.onmessage = null;
      try {
        reply.close();
      } catch (_) {
        // closed
      }
      if (reader) reader.cancel().catch(() => {});
    }
  }

  // The page of the application sent a MessagePort with its hello; everything after is on it.
  function serve(port) {
    const say = (message) => {
      try {
        port.postMessage(message);
      } catch (_) {
        // the page is gone
      }
    };
    onGone = (why) => {
      if (pool) pool.forget();
      pool = null;
      say({ event: why });
    };
    port.onmessage = async (event) => {
      const m = event.data || {};
      const reply = (payload) => say(Object.assign({ id: m.id }, payload));
      try {
        switch (m.op) {
          case 'hello': {
            const s = await status(false);
            reply({ ok: true, build: BUILD.build, enrolled: s.enrolled, error: s.error || null });
            break;
          }
          case 'status':
            reply({ ok: true, status: await status(m.connect === true) });
            break;
          case 'enroll':
            reply({ ok: true, result: await enroll(m.code) });
            break;
          case 'exchange': {
            const replyPort = event.ports && event.ports[0];
            if (!replyPort || !m.request || typeof m.request !== 'object') {
              reply({ ok: false, error: { code: 'bad_request', message: 'an exchange needs a request and a port' } });
              break;
            }
            exchange(m.request, replyPort);
            break;
          }
          default:
            // No other operation exists. In particular none that deletes, signs, decrypts or reads.
            reply({ ok: false, error: { code: 'refused', message: 'unknown operation' } });
        }
      } catch (e) {
        reply({ ok: false, error: coded(e) });
      }
    };
  }

  function frame() {
    document.documentElement.dataset.ctWrap = 'keys';
    const allowedFor = appOrigin().catch(() => null);
    let served = false;
    // Registered before anything is awaited: the page that frames this one says hello as soon as
    // this document has loaded.
    window.addEventListener('message', async (event) => {
      // Only the page that frames this one, and only if it is a page of the application this key
      // origin belongs to: derived from this origin's own host name, enforced by the provider's
      // frame-ancestors, and checked again here.
      if (served || event.source !== window.parent) return;
      const m = event.data;
      if (!m || m.t !== 'ct-hello' || !event.ports || event.ports.length !== 1) return;
      const allowed = await allowedFor;
      if (served || !allowed || event.origin !== allowed) return;
      served = true;
      serve(event.ports[0]);
      event.ports[0].postMessage({ t: 'ct-ready' });
    });
    try {
      channel = new BroadcastChannel('ct-wrap-keys');
      channel.onmessage = (event) => {
        const t = event.data && event.data.t;
        if (t === 'jar') jarStale = true;
        else if (t === 'forgotten') {
          killed = false;
          if (pool) pool.forget();
          pool = null;
          booting = null;
          onGone('forgotten');
        } else if (t === 'enrolled') {
          booting = null;
          onGone('enrolled');
        }
      };
    } catch (_) {
      // single tab behaviour
    }
    // The provider's kill switch, polled here: the application's worker cannot be asked to.
    const timer = setInterval(() => {
      if (killed) clearInterval(timer);
      else refreshControl(true);
    }, CONTROL_INTERVAL_MS);
    // The tunnel socket is not kept for a page that is gone.
    window.addEventListener('pagehide', () => {
      if (pool) pool.forget();
    });
    // Start now rather than at the first request: wasm, jar and member are ready when it comes. A
    // provider that switched itself off is seen here, and the database deleted.
    boot().catch(() => {});
  }

  if (FORGET) forgetPage();
  else frame();
})();
