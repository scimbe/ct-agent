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
//     press anything in it): the user types a fixed phrase naming the effect and the host, in this page.
//     It works wherever the application's pages and this page share storage, which is where the keys are.
//   * /.ct-wrap/forget, the same file opened by itself in a window of its own (never framed, no opener),
//     one button. It reports whether it found keys in its own storage: where the browser keeps a window
//     of its own apart from the frame (WebKit, a key origin on another site) it finds none.
//
// The build writes window.CT_WRAP_BUILD = { build, version, keSha256 } in front. k.html names this file
// with SRI, and this page compares ke.js with keSha256 before it registers it. Both find damaged or stale
// files; neither constrains whoever delivers this origin (docs/wrap-key-origin.md, "What the check is and is not").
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

  // The two boxes of the framed page, one shown at a time: where this browser holds no member, the box that
  // takes an invitation code; where it holds one, the box that signs out. The application can show the frame
  // (it is its frame) and cannot see into it, type in it or press anything in it.
  //
  // Signing out. The user types a fixed phrase that says what happens and for which application
  // ("sign out app.example", in the page's language), key by key: a paste, a drop, a script's input, an
  // input method that inserts more than one character, or any other edit empties the field. Typing counts only
  // after a trusted pointer press in the field since the frame was last shown, hidden, resized or focused from
  // outside; each of those, and a blur, empties the field. Confirming is a second trusted pointer press on a button
  // that keys do not reach and that sits away from the field. Nothing is deleted unless this page was said hello to
  // by the application's own origin, the phrase stands in the field as typed, the page is displayed (size,
  // visibility, focus; and, where the browser offers IntersectionObserver v2, really visible) and both presses
  // are trusted.
  // What this does not stop: a page of the application that shows this frame under something of its own (opacity,
  // an overlay: no browser tells a frame it is covered) and gets the user to press in the field, type the phrase and
  // press the button. Each of these is something the user does with their own hands, and the phrase names the
  // effect and the host; what it gains is a new invitation for the user, no key leaves. A user who types
  // "sign out app.example" meaning it, signs out.
  //
  // Entering a code. The code is typed or pasted here, in this document, and goes to the engine from here: a
  // script of the application, in this tab or another, cannot read it (it is not in the application's
  // origin). A code that arrives in a link passes the application's address bar once, before the shell
  // takes it out.
  // How long a press in the field lets typing begin (and how long a pause in typing is allowed): a field the user
  // pressed some time ago, that the application brings back to the front, does not take typing.
  const ARM_MS = 8000;

  const TEXT = {
    en: {
      soTitle: 'Sign out',
      soText: (host) => 'This removes the identity, the sealing key and the sign-in cookies this browser holds for ' + host + '. A new invitation is needed afterwards.',
      soPhrase: (host) => 'sign out ' + host,
      soLabel: 'To confirm, type this phrase, key by key (no pasting):',
      soGo: 'Delete the keys of this browser',
      soWorking: 'Deleting.',
      soDone: 'Deleted: the keys of this browser are gone.',
      soNone: 'There were no keys here.',
      soFailed: 'Not deleted: the storage still holds the keys.',
      enTitle: 'Invitation code',
      enText: (host) => 'Enter the invitation code for ' + host + '. It is read in this frame only, not by the application.',
      enLabel: 'Code',
      enGo: 'Set this browser up',
      enWorking: 'Redeeming the invitation.',
      enFailed: 'Not set up: ',
    },
    de: {
      soTitle: 'Abmelden',
      soText: (host) => 'Das entfernt die Identität, den Siegelschlüssel und die Anmelde-Cookies, die dieser Browser für ' + host + ' hält. Danach ist eine neue Einladung nötig.',
      soPhrase: (host) => 'abmelden ' + host,
      soLabel: 'Zur Bestätigung diese Wortfolge Taste für Taste eintippen (kein Einfügen):',
      soGo: 'Schlüssel dieses Browsers löschen',
      soWorking: 'Lösche.',
      soDone: 'Gelöscht: Die Schlüssel dieses Browsers sind weg.',
      soNone: 'Hier waren keine Schlüssel.',
      soFailed: 'Nicht gelöscht: Der Speicher enthält die Schlüssel noch.',
      enTitle: 'Einladungscode',
      enText: (host) => 'Geben Sie den Einladungscode für ' + host + ' ein. Er wird nur in diesem Rahmen gelesen, nicht von der Anwendung.',
      enLabel: 'Code',
      enGo: 'Diesen Browser einrichten',
      enWorking: 'Löse die Einladung ein.',
      enFailed: 'Nicht eingerichtet: ',
    },
  };

  function boxes(authorised) {
    const lang = /^de(-|$)/i.test(navigator.language || '') ? 'de' : 'en';
    const T = TEXT[lang];
    document.documentElement.lang = lang;
    const host = appHostOf(location.host) || location.host;
    const phrase = T.soPhrase(host);
    const main = document.createElement('main');
    main.id = 'keybox';
    main.innerHTML =
      '<section id="so" hidden><h1></h1><p id="so-text"></p><div id="so-form"><p><label>' +
      '<span id="so-label"></span> <strong id="so-phrase"></strong><br>' +
      '<input id="so-input" type="text" autocomplete="off" autocapitalize="off" autocorrect="off" spellcheck="false"></label></p>' +
      '<p id="so-gap"><button id="so-go" type="button" disabled></button></p></div><p id="so-state" role="status"></p></section>' +
      '<section id="en" hidden><h1></h1><p id="en-text"></p><form id="en-form" autocomplete="off"><p><label><span id="en-label"></span> ' +
      '<input id="en-input" type="password" autocomplete="off" spellcheck="false"></label></p>' +
      '<p><button id="en-go" type="submit" disabled></button></p></form><p id="en-state" role="status"></p></section>';
    document.body.appendChild(main);
    main.querySelector('#so h1').textContent = T.soTitle;
    main.querySelector('#en h1').textContent = T.enTitle;
    $('so-text').textContent = T.soText(host);
    $('so-label').textContent = T.soLabel;
    $('so-phrase').textContent = phrase;
    $('so-go').textContent = T.soGo;
    $('en-text').textContent = T.enText(host);
    $('en-label').textContent = T.enLabel;
    $('en-go').textContent = T.enGo;

    const shown = () => document.visibilityState === 'visible' && document.hasFocus() && window.innerWidth >= 280 && window.innerHeight >= 160;

    // Signing out: the field holds only what was typed, one character per trusted key, and typing counts only after
    // the user pressed a pointer button inside this document since this frame was last shown, hidden, resized or
    // focused from outside (the application can do all of those to its frame; it cannot press anything in it, and
    // nothing it does arms the field). The phrase is confirmed by a second, separate trusted press on a button that
    // keys do not reach (no form, Enter does nothing, a key press on the button does nothing) and that sits away from
    // the field. Where the browser can say whether the frame is really visible to the user (IntersectionObserver v2),
    // that is required as well.
    let typed = '';
    let armed = false; // a trusted pointer press in the field since the last change from outside
    let armedAt = 0; // and when: it counts for ARM_MS after the press or the last key typed
    let pressedGo = 0; // when the last trusted pointer press on the button was
    let proof = !('isVisible' in IntersectionObserverEntry.prototype); // true where there is no proof to ask
    const input = $('so-input');
    const clear = () => {
      typed = '';
      input.value = '';
      refresh();
    };
    // Something changed from outside: nothing typed so far counts, the field is let go.
    const live = () => armed && Date.now() - armedAt < ARM_MS;
    const reset = () => {
      armed = false;
      pressedGo = 0;
      if (document.activeElement === input) input.blur();
      clear();
    };
    const refresh = () => {
      $('so-go').disabled = !(typed === phrase && input.value === phrase && live() && shown() && proof);
      $('en-go').disabled = $('en-input').value.trim().length === 0 || !shown();
    };
    document.addEventListener('pointerdown', (event) => {
      if (!event.isTrusted) return;
      if (event.target === input) {
        armed = true;
        armedAt = Date.now();
      }
      if (event.target === $('so-go')) pressedGo = Date.now();
    }, true);
    input.addEventListener('focus', () => {
      // Focus that did not come with a press (a script of the application focusing the frame, a tab key, a field
      // focused earlier): nothing is typed into it.
      if (!live()) {
        input.blur();
        clear();
      }
    });
    input.addEventListener('keydown', (event) => {
      if (event.key === 'Enter') event.preventDefault();
    });
    input.addEventListener('beforeinput', (event) => {
      if (!event.isTrusted || !live()) {
        event.preventDefault();
        clear();
      } else if (event.inputType === 'insertText' && typeof event.data === 'string' && event.data.length === 1) {
        typed += event.data;
        armedAt = Date.now();
      } else if (event.inputType === 'deleteContentBackward') {
        typed = typed.slice(0, -1);
      } else {
        // a paste, a drop, a replacement, a cut, an input method, a word deleted at once: not typed
        event.preventDefault();
        clear();
      }
    });
    input.addEventListener('input', (event) => {
      if (!event.isTrusted || !live() || input.value !== typed) clear();
      else refresh();
    });
    for (const type of ['paste', 'drop', 'cut']) input.addEventListener(type, (event) => {
      event.preventDefault();
      clear();
    });
    $('en-input').addEventListener('input', refresh);
    // Changes from outside: the window loses or gets the focus (the application focuses its frame, the user leaves),
    // the page is hidden or shown, the frame is shown, hidden, moved into view or resized.
    // Losing the focus is never excused, and neither is anything that is armed or filled in a document without the focus
    // (a browser may report the loss late or not at all): the blur empties the field at once and again a moment later,
    // and the interval below looks at the state, not at a change.
    // Gaining the focus is the user's own when it comes with a press in the field (which arms it, before the focus
    // arrives); anything armed is lost with the focus, so an armed field here can only come from such a press.
    const gainedFocus = () => {
      if (!live()) reset();
    };
    const letGo = () => {
      reset();
      $('en-input').value = '';
      refresh();
    };
    const lostFocus = () => {
      letGo();
      setTimeout(() => {
        if (!document.hasFocus()) letGo();
      }, 60);
    };
    window.addEventListener('blur', lostFocus);
    window.addEventListener('focus', gainedFocus);
    document.addEventListener('visibilitychange', reset);
    window.addEventListener('resize', reset);
    if (typeof IntersectionObserver === 'function') {
      let last = null;
      const options = { threshold: [0, 0.9] };
      if ('isVisible' in IntersectionObserverEntry.prototype) Object.assign(options, { trackVisibility: true, delay: 100 });
      new IntersectionObserver((entries) => {
        const entry = entries[entries.length - 1];
        const now = entry.isIntersecting && entry.intersectionRatio >= 0.9 && ('isVisible' in entry ? entry.isVisible : true);
        if ('isVisible' in entry) proof = now;
        if (last !== null && last !== now) reset();
        last = now;
        refresh();
      }, options).observe(main);
    }
    // Where an event is missed (a browser that does not tell a frame about every change of focus), a change in whether
    // this document has the focus is noticed within a quarter of a second.
    let hadFocus = document.hasFocus();
    setInterval(() => {
      const has = document.hasFocus();
      if (!has) {
        // The state, whatever the last tick saw: nothing armed or filled stays in a document that has no focus.
        if (armed || typed || input.value || $('en-input').value) letGo();
      } else if (!hadFocus) {
        gainedFocus();
      }
      hadFocus = has;
      refresh();
    }, 250);

    $('so-go').addEventListener('click', async (event) => {
      // A press with a pointer, on this button, just before (a key press on it, or a script's click(), has no
      // pointer press and `detail` 0).
      const pressed = Date.now() - pressedGo < 3000 && event.detail > 0;
      pressedGo = 0;
      const ok = event.isTrusted && pressed && authorised() && live() && typed === phrase && input.value === phrase && shown() && proof;
      if (!ok) {
        reset();
        return;
      }
      $('so-go').disabled = true;
      input.disabled = true;
      $('so-state').textContent = T.soWorking;
      try {
        const result = await wipeKeys();
        $('so-state').textContent = result.wiped ? (result.found === false ? T.soNone : T.soDone) : T.soFailed;
      } catch (e) {
        $('so-state').textContent = T.soFailed + ' ' + String((e && e.message) || e);
      }
      input.disabled = false;
      reset();
      void refreshBoxes();
    });

    $('en-form').addEventListener('submit', async (event) => {
      event.preventDefault();
      const value = $('en-input').value.trim().replace(/^.*#/, '');
      $('en-input').value = '';
      if (!event.isTrusted || !authorised() || !/^ctw1-/.test(value) || !shown()) {
        $('en-state').textContent = T.enFailed + (/^ctw1-/.test(value) ? '' : 'an invitation code starts with ctw1-');
        refresh();
        return;
      }
      $('en-go').disabled = true;
      $('en-state').textContent = T.enWorking;
      try {
        const answer = await ask('enroll', { code: value });
        if (!answer.ok) throw Object.assign(new Error((answer.error && answer.error.message) || 'refused'), answer.error || {});
        $('en-state').textContent = '';
      } catch (e) {
        $('en-state').textContent = T.enFailed + String((e && e.message) || e);
      }
      void refreshBoxes();
    });

    // Which box: by whether this browser holds a member. Asked of the engine, again whenever it says something.
    async function refreshBoxes() {
      let enrolled = null;
      try {
        const answer = await ask('status', { connect: false }, 15000);
        if (answer.ok) enrolled = answer.status.enrolled === true;
      } catch (_) {
        // the engine could not be asked: neither box
      }
      $('so').hidden = enrolled !== true;
      $('en').hidden = enrolled !== false;
      main.dataset.state = enrolled === null ? 'unknown' : enrolled ? 'member' : 'none';
      refresh();
    }
    return refreshBoxes;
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
        if (m && m.t === 'ct-event' && typeof m.event === 'string') {
          say({ event: m.event });
          void refreshBoxes();
        }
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
  let refreshBoxes = () => Promise.resolve();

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
    refreshBoxes = boxes(() => served && authorisedOrigin !== null && window.parent !== window);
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
    ask('hello').then(() => refreshBoxes(), () => {});
    setInterval(() => ask('tick', null, 15000).catch(() => {}), TICK_MS);
  }

  if (FORGET) forgetPage();
  else frame();
})();
