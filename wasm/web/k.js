// ct-wrap key origin page (docs/wrap-key-origin.md): the page at https://<app>-keys.<domain>/.ct-wrap/k.html.
//
// This origin holds what must not be in the application's origin: the member's identity, the seal key, the
// cookie jar (HttpOnly cookies included), the wasm engine and the tunnel socket. They live in this origin's
// service worker (ke.js), which outlives the pages: a navigation inside the application does not end the
// session. This page is the door: the application's pages frame it (hidden) and talk to it over a
// MessageChannel they hand it; it authenticates them and passes on four operations and nothing else.
//
// What a page of the application can ask for, and nothing else:
//   hello                    -> { build, enrolled }
//   status { connect }       -> { enrolled, fingerprint, grantExpiresAt, connected, handshakeHash, error }
//   enroll { code }          -> { fingerprint }; refused (already_enrolled) once a member exists
//   exchange { request }     -> head, then the body in credited chunks, on the port that came with it
// No operation returns key material, a grant, a Cookie header or a Set-Cookie; none signs or decrypts what
// the caller chooses. `exchange` is the one oracle, and it is the application.
//
// Deleting the keys is not an operation a page of the application can ask for. There are two ways, both
// started by the user in a document of this origin that the application cannot drive:
//   * this page, made visible by the application's status page (the application can show it, it cannot
//     press anything in it): the user types the word this page shows, in this page. It works wherever
//     the application's pages and this page share storage, which is where the keys are.
//   * /.ct-wrap/forget, the same file opened by itself in a window of its own (never framed, no opener),
//     one button. It reports whether it found keys in its own storage: where the browser keeps a window
//     of its own apart from the frame (WebKit, a key origin on another site) it finds none.
//
// The build writes window.CT_WRAP_BUILD = { build, version, keSha256 } in front. k.html names this file
// with SRI; the engine (ke.js) checks every file of this origin against the signed manifest at its start.
(function () {
  'use strict';

  const BASE = '/.ct-wrap/';
  const BUILD = window.CT_WRAP_BUILD;
  const KEYS_SUFFIX = '-keys';
  const FORGET = location.pathname === BASE + 'forget';
  const TICK_MS = 10000;
  const ENGINE_TIMEOUT_MS = 60000;
  const $ = (id) => document.getElementById(id);

  // The application's host for this key origin's host: the inverse of `keyhost::key_host`
  // (wasm/shell/src/keyhost.rs): strip the suffix of the first label.
  function appHostOf(host) {
    const m = /^([a-z0-9-]+)\.(.+)$/.exec(host.toLowerCase());
    if (!m || !m[1].endsWith(KEYS_SUFFIX) || m[1].length === KEYS_SUFFIX.length) return null;
    const base = m[1].slice(0, -KEYS_SUFFIX.length);
    return /^-|-$/.test(base) || base.endsWith(KEYS_SUFFIX) ? null : base + '.' + m[2];
  }

  async function control() {
    try {
      const response = await fetch(BASE + 'control', { cache: 'no-store', credentials: 'omit' });
      return response.ok ? await response.json() : null;
    } catch (_) {
      return null;
    }
  }

  // The origin of the application this key origin belongs to: from its own host name, else (a key host the
  // provider was given by hand) from the provider's control document.
  async function appOrigin() {
    const derived = appHostOf(location.host);
    if (derived) return location.protocol + '//' + derived;
    const doc = await control();
    if (!doc || typeof doc.appHost !== 'string' || !doc.appHost) throw new Error('no application host for this key origin');
    return location.protocol + '//' + doc.appHost;
  }

  function coded(e) {
    return { code: (e && e.code) || 'internal', message: String((e && e.message) || e) };
  }

  // -------------------------------------------------------------------------------------
  // The engine: this origin's service worker

  let engineWait = null;
  function engine() {
    if (!engineWait) {
      engineWait = (async () => {
        if (!navigator.serviceWorker) throw Object.assign(new Error('this browser gives this page no service worker'), { code: 'keys_unavailable' });
        // The engine is the file this page was built with: a worker cannot be given a subresource-integrity
        // value, so the page compares the bytes (the provider's kill switch replaces them on purpose).
        const bytes = await (await fetch(BASE + 'ke.js', { cache: 'no-store', credentials: 'omit' })).arrayBuffer();
        const digest = Array.from(new Uint8Array(await crypto.subtle.digest('SHA-256', bytes)), (x) => x.toString(16).padStart(2, '0')).join('');
        if (digest !== BUILD.keSha256) {
          const doc = await control();
          if (doc && doc.kill === true) throw Object.assign(new Error('the provider switched the connection off'), { code: 'killed' });
          throw Object.assign(new Error('the engine of this key origin is not the one this page was built with'), { code: 'integrity' });
        }
        let registration;
        try {
          registration = await navigator.serviceWorker.register(BASE + 'ke.js', { scope: BASE, updateViaCache: 'none' });
        } catch (e) {
          throw Object.assign(new Error('the engine could not be started: ' + String((e && e.message) || e)), { code: 'keys_unavailable' });
        }
        if (registration.active) return registration;
        await Promise.race([navigator.serviceWorker.ready, new Promise((_, reject) => setTimeout(() => reject(Object.assign(new Error('the engine did not start'), { code: 'keys_unavailable' })), ENGINE_TIMEOUT_MS))]);
        return (await navigator.serviceWorker.getRegistration(BASE)) || registration;
      })();
      engineWait.catch(() => {
        engineWait = null;
      });
    }
    return engineWait;
  }

  // One request to the engine, one answer. The engine may have been ended by the browser since the last
  // one; posting to it starts it again.
  async function ask(op, data, timeoutMs) {
    const registration = await engine();
    const worker = registration.active || registration.waiting || registration.installing;
    if (!worker) throw Object.assign(new Error('the engine is not running'), { code: 'keys_unavailable' });
    return new Promise((resolve, reject) => {
      const channel = new MessageChannel();
      const timer = setTimeout(() => {
        channel.port1.close();
        reject(Object.assign(new Error('the engine did not answer'), { code: 'timeout' }));
      }, timeoutMs || ENGINE_TIMEOUT_MS);
      channel.port1.onmessage = (event) => {
        clearTimeout(timer);
        channel.port1.close();
        resolve(event.data);
      };
      worker.postMessage(Object.assign({ op }, data || {}), [channel.port2]);
    });
  }

  // -------------------------------------------------------------------------------------
  // Deleting the keys from a page of this origin

  // Whether this window's storage holds a member (without creating the database by looking).
  async function memberHere() {
    try {
      if (!indexedDB.databases) return null;
      if (!(await indexedDB.databases()).some((d) => d.name === 'ct-wrap')) return false;
      return await new Promise((resolve) => {
        const request = indexedDB.open('ct-wrap');
        request.onerror = () => resolve(null);
        request.onsuccess = () => {
          const db = request.result;
          if (!db.objectStoreNames.contains('kv')) {
            db.close();
            return resolve(false);
          }
          const get = db.transaction('kv').objectStore('kv').get('member');
          get.onsuccess = () => {
            db.close();
            resolve(!!get.result);
          };
          get.onerror = () => {
            db.close();
            resolve(null);
          };
        };
      });
    } catch (_) {
      return null;
    }
  }

  async function wipeLocal() {
    await new Promise((resolve) => {
      const request = indexedDB.deleteDatabase('ct-wrap');
      request.onsuccess = request.onerror = request.onblocked = () => resolve();
    });
    try {
      return !(await indexedDB.databases()).some((d) => d.name === 'ct-wrap');
    } catch (_) {
      return false;
    }
  }

  // Delete what this window's storage holds for the application, by the engine if there is one here.
  // Returns { found, wiped }: whether keys were there, and whether the database is gone afterwards.
  async function wipeKeys() {
    const found = await memberHere();
    let wiped = false;
    let registration = null;
    try {
      registration = navigator.serviceWorker ? await navigator.serviceWorker.getRegistration(BASE) : null;
    } catch (_) {
      // none
    }
    if (registration && (registration.active || registration.waiting)) {
      try {
        const answer = await ask('wipe', null, 15000);
        wiped = answer.ok === true && answer.result && answer.result.wiped === true;
      } catch (_) {
        wiped = false;
      }
    }
    if (!wiped) wiped = await wipeLocal();
    return { found, wiped };
  }

  // -------------------------------------------------------------------------------------
  // The page that deletes the keys (top-level only)

  function forgetPage() {
    document.documentElement.dataset.ctWrap = 'forget';
    document.body.innerHTML =
      '<main><h1>Delete the keys of this browser</h1><p id="state" role="status"></p>' +
      '<dl><dt>This page</dt><dd id="where"></dd></dl>' +
      '<p><button id="forget" type="button">Sign out and delete the keys of this browser</button></p>' +
      '<p class="note">This removes the identity, the sealing key and the sign-in cookies that this window\'s storage holds for the application. A new invitation is needed afterwards.</p></main>';
    const show = (text) => {
      $('state').textContent = text;
    };
    $('where').textContent = location.host;
    // Never inside a frame and never with a handle on the window that opened it: nothing of the
    // application can have put this page in front of the user, or can watch it.
    if (window.top !== window || window.opener) {
      show('This page only works when it is opened by itself, in a window of its own.');
      $('forget').disabled = true;
      return;
    }
    memberHere().then((found) => {
      if (found === false) {
        document.documentElement.dataset.ctWrapFound = 'none';
        show('This window\'s storage holds no keys for the application. Some browsers keep the storage the application\'s pages use apart from the one of a window of its own: if the application still says this browser is set up, go back to it and use "Sign out in this page" there.');
      } else {
        show('Nothing is deleted until you press the button.');
      }
    });
    $('forget').addEventListener('click', async (event) => {
      if (!event.isTrusted) return;
      $('forget').disabled = true;
      show('Deleting.');
      try {
        const result = await wipeKeys();
        if (result.wiped && result.found !== false) {
          document.documentElement.dataset.ctWrap = 'forgotten';
          show('The keys of this window\'s storage are deleted. You can close this window.');
        } else if (result.wiped) {
          document.documentElement.dataset.ctWrap = 'forgotten';
          document.documentElement.dataset.ctWrapFound = 'none';
          show('There were no keys in this window\'s storage, so nothing was deleted. If the application still says this browser is set up, its keys are in the storage of its own pages: go back and use "Sign out in this page".');
        } else {
          show('The keys could not be deleted: the storage still holds them.');
          $('forget').disabled = false;
        }
      } catch (e) {
        show('The keys could not be deleted: ' + String((e && e.message) || e));
        $('forget').disabled = false;
      }
    });
  }

  // -------------------------------------------------------------------------------------
  // The framed page

  // The sign-out box of the framed page. The application can show this frame (it is its frame) and cannot
  // type in it: the user types a word this page draws at random and shows nowhere else. Nothing is deleted
  // unless: this page was said hello to by the application's own origin; it is displayed (size, visibility,
  // focus, not covered where the browser can tell); and the typing and the final press are the user's own.
  function signoutBox(authorised, afterWipe) {
    const WORDS = ['maple', 'river', 'amber', 'cobalt', 'violet', 'meadow', 'harbor', 'copper', 'willow', 'ember', 'quartz', 'lantern'];
    const main = document.createElement('main');
    main.id = 'signout';
    main.innerHTML =
      '<h1>Sign out</h1><p id="so-text"></p><form id="so-form" autocomplete="off"><p><label>Type <strong id="so-word"></strong> to confirm: <input id="so-input" type="text" autocomplete="off" autocapitalize="off" spellcheck="false"></label></p>' +
      '<p><button id="so-go" type="submit" disabled>Delete the keys of this browser</button></p></form><p id="so-state" role="status"></p>';
    document.body.appendChild(main);
    const word = WORDS[crypto.getRandomValues(new Uint32Array(1))[0] % WORDS.length] + '-' + String(crypto.getRandomValues(new Uint32Array(1))[0] % 90 + 10);
    $('so-word').textContent = word;
    $('so-text').textContent = 'This removes the identity, the sealing key and the sign-in cookies this browser holds for ' + (appHostOf(location.host) || location.host) + '. A new invitation is needed afterwards.';
    let seen = true;
    // Where the browser can tell whether the frame is covered or hidden by something of the application's page,
    // require it of the three things the user has to see: the word, the field, the button.
    if (typeof IntersectionObserver !== 'undefined' && 'isVisible' in IntersectionObserverEntry.prototype) {
      seen = false;
      try {
        const parts = new Map();
        const observer = new IntersectionObserver(
          (entries) => {
            for (const entry of entries) parts.set(entry.target, entry.isVisible === true && entry.intersectionRatio >= 0.99);
            seen = parts.size === 3 && [...parts.values()].every(Boolean);
          },
          { threshold: [0, 0.99, 1], trackVisibility: true, delay: 100 },
        );
        for (const id of ['so-word', 'so-input', 'so-go']) observer.observe($(id));
      } catch (_) {
        seen = true;
      }
    }
    const shown = () =>
      document.visibilityState === 'visible' && document.hasFocus() && window.innerWidth >= 280 && window.innerHeight >= 160 && seen;
    const refresh = () => {
      $('so-go').disabled = !($('so-input').value === word && shown());
    };
    $('so-input').addEventListener('input', (event) => {
      if (!event.isTrusted) {
        $('so-input').value = '';
        return;
      }
      refresh();
    });
    $('so-form').addEventListener('submit', async (event) => {
      event.preventDefault();
      // `submit` is a trusted event only when the user pressed Enter or the button; a script's requestSubmit() is not.
      if (!event.isTrusted || !authorised() || $('so-input').value !== word || !shown()) return;
      $('so-go').disabled = true;
      $('so-input').disabled = true;
      $('so-state').textContent = 'Deleting.';
      try {
        const result = await wipeKeys();
        if (result.wiped) {
          $('so-state').textContent = result.found === false ? 'There were no keys here.' : 'Deleted: the keys of this browser are gone.';
          afterWipe(result);
        } else {
          $('so-state').textContent = 'Not deleted: the storage still holds the keys.';
          $('so-input').disabled = false;
        }
      } catch (e) {
        $('so-state').textContent = 'Not deleted: ' + String((e && e.message) || e);
        $('so-input').disabled = false;
      }
    });
    window.addEventListener('focus', refresh);
    window.addEventListener('blur', refresh);
    document.addEventListener('visibilitychange', refresh);
    window.addEventListener('resize', refresh);
    setInterval(refresh, 250);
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
    // What the engine says unasked (switched off, deleted, enrolled in another tab) goes to the page.
    if (navigator.serviceWorker) {
      navigator.serviceWorker.addEventListener('message', (event) => {
        const m = event.data;
        if (m && m.t === 'ct-event' && typeof m.event === 'string') say({ event: m.event });
      });
    }
    port.onmessage = async (event) => {
      const m = event.data || {};
      const reply = (payload) => say(Object.assign({ id: m.id }, payload));
      try {
        if (switchedOff) {
          // The provider switched the connection off: there are no keys, and nothing to ask the engine.
          const out = { build: BUILD.build, enrolled: false, connected: false, killed: true };
          if (m.op === 'hello') reply({ ok: true, build: BUILD.build, enrolled: false, error: null });
          else if (m.op === 'status') reply({ ok: true, status: out });
          else if (m.op === 'exchange' && event.ports && event.ports[0]) event.ports[0].postMessage({ t: 'error', code: 'killed', message: 'the provider switched the connection off' });
          else reply({ ok: false, error: { code: 'killed', message: 'the provider switched the connection off' } });
          return;
        }
        switch (m.op) {
          case 'hello': {
            const answer = await ask('hello');
            reply(answer.ok ? { ok: true, build: BUILD.build, enrolled: answer.enrolled, error: answer.error || null } : answer);
            break;
          }
          case 'status':
            reply(await ask('status', { connect: m.connect === true }));
            break;
          case 'enroll':
            reply(await ask('enroll', { code: m.code }));
            break;
          case 'exchange': {
            const replyPort = event.ports && event.ports[0];
            if (!replyPort || !m.request || typeof m.request !== 'object') {
              reply({ ok: false, error: { code: 'bad_request', message: 'an exchange needs a request and a port' } });
              break;
            }
            // The answer goes from the engine to the application's worker over the port: this page is not in
            // its way, and may be gone before the answer ends.
            const registration = await engine();
            const worker = registration.active || registration.waiting || registration.installing;
            const transfer = [replyPort];
            if (m.request.body instanceof ArrayBuffer) transfer.push(m.request.body);
            worker.postMessage({ op: 'exchange', request: m.request }, transfer);
            break;
          }
          default:
            // No other operation exists. In particular none that deletes, signs, decrypts or reads.
            reply({ ok: false, error: { code: 'refused', message: 'unknown operation' } });
        }
      } catch (e) {
        if (m.op === 'exchange' && event.ports && event.ports[0]) {
          try {
            event.ports[0].postMessage(Object.assign({ t: 'error' }, coded(e)));
          } catch (_) {
            // gone
          }
        } else {
          reply({ ok: false, error: coded(e) });
        }
      }
    };
  }

  let switchedOff = false;

  async function frame() {
    document.documentElement.dataset.ctWrap = 'keys';
    const allowedFor = appOrigin().catch(() => null);
    let served = false;
    let authorisedOrigin = null;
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
      authorisedOrigin = allowed;
      serve(event.ports[0]);
      event.ports[0].postMessage({ t: 'ct-ready' });
    });
    signoutBox(
      () => served && authorisedOrigin !== null && window.parent !== window,
      (result) => {
        // Told to the application's page by the engine (event 'forgotten'); if there is no engine here, by this.
        void result;
      },
    );
    // The provider's kill switch: seen by the engine; also here, so that a page that finds the provider switched
    // off deletes this origin's storage and engine even if the engine was never started again (no
    // Clear-Site-Data in WebKit).
    const doc = await control();
    if (doc && doc.kill === true) {
      switchedOff = true;
      await wipeKeys();
      try {
        const registration = navigator.serviceWorker && (await navigator.serviceWorker.getRegistration(BASE));
        if (registration) await registration.unregister();
      } catch (_) {
        // gone anyway
      }
      return;
    }
    // Start the engine now rather than at the first request: it is up when the request comes. It keeps the
    // key origin's storage alive and the provider's control document polled while a page of the application is open.
    ask('hello').catch(() => {});
    setInterval(() => ask('tick', null, 15000).catch(() => {}), TICK_MS);
  }

  if (FORGET) forgetPage();
  else frame();
})();
