// ct-wrap shell, application side: brings a browser from "nothing" to "the service worker carries the
// application", and shows the state. It holds no key and runs no engine: the invitation code is handed
// to the key origin (a hidden frame of the key host, reached through relay.js), which redeems it and
// keeps everything it yields (docs/wrap-key-origin.md). Nothing of it is stored in this origin.
//
// The build writes window.CT_WRAP_BUILD = { build, version, swSha256 } in front. index.html names this
// file, relay.js and the stylesheet with SRI; this file checks the service worker by SHA-256 before it
// is registered. The signed chain (the operator's signature over the manifest, anchored in the channel id
// of the invitation) is checked by the key origin, for the code that holds the keys.
(function () {
  'use strict';

  const BASE = '/.ct-wrap/';
  const BUILD = window.CT_WRAP_BUILD;
  const relay = window.CtWrapRelay;
  const $ = (id) => document.getElementById(id);

  function show(state, detail) {
    $('state').textContent = state;
    $('detail').textContent = detail || '';
    $('detail').hidden = !detail;
  }

  const MESSAGES = {
    unsupported: 'This browser cannot run the protected connection. Use the native client (ct-agent wrap) instead.',
    integrity: 'The delivered code is not the published build. Nothing was started.',
    self_test_failed: 'This browser computes the key agreement differently from the reference. Nothing was started.',
    invitation_refused: 'The provider did not accept this invitation code. It may be used up, withdrawn or expired.',
    invitation_invalid: 'This is not a valid invitation for this application.',
    channel_id_mismatch: 'The provider answering here is not the one the invitation was issued for. Nothing was started.',
    bad_code: 'This is not an invitation code.',
    storage: 'The browser did not allow storing the keys (private window, or storage is blocked).',
    already_enrolled: 'This browser is already set up for this application. To use another invitation, delete its keys first.',
    keys_unavailable: 'The part of the connection that holds the keys could not be reached. Browsers that block third-party storage or frames can prevent it.',
    reload_loop: 'The service worker is registered but does not take over this page.',
    killed: 'The provider has switched the protected connection off.',
  };

  function fail(e) {
    const code = (e && e.code) || 'internal';
    document.documentElement.dataset.ctWrap = 'error';
    document.documentElement.dataset.ctWrapError = code;
    show(MESSAGES[code] || 'The protected connection could not be set up.', code + ': ' + String((e && e.message) || e));
  }

  class ShellError extends Error {
    constructor(code, message) {
      super(message);
      this.code = code;
    }
  }

  async function ask(op, data) {
    const answer = await relay.call(op, data, op === 'enroll' ? 120000 : 60000);
    if (!answer.ok) throw new ShellError(answer.error.code, answer.error.message);
    return answer;
  }

  // The worker's bytes are checked before the invitation is redeemed and before it is registered. The
  // browser fetches the file again for the registration; both answers come from the provider agent --
  // this check is against a damaged or half-updated delivery.
  async function checkWorker() {
    const response = await fetch(BASE + 'sw.js', { cache: 'no-store', credentials: 'omit' });
    if (!response.ok) throw new ShellError('provider_error', 'service worker: HTTP ' + response.status);
    const bytes = new Uint8Array(await crypto.subtle.digest('SHA-256', await response.arrayBuffer()));
    const digest = Array.from(bytes, (b) => b.toString(16).padStart(2, '0')).join('');
    if (digest !== BUILD.swSha256) throw new ShellError('integrity', 'the service worker is not the published one (sha256 ' + digest + ')');
  }

  async function registerWorker() {
    await navigator.serviceWorker.register(BASE + 'sw.js', { scope: '/', updateViaCache: 'none' });
    await navigator.serviceWorker.ready;
    if (!navigator.serviceWorker.controller) {
      await new Promise((resolve) => {
        navigator.serviceWorker.addEventListener('controllerchange', resolve, { once: true });
        // A worker that was active before this page loaded without it (hard reload) claims nothing new.
        setTimeout(resolve, 3000);
      });
    }
  }

  // A browser set up by a pre-release build kept its keys in this origin. They are deleted here, once,
  // and the invitation is asked for again: the keys now live in the key origin.
  async function migrate() {
    let found = false;
    try {
      const list = indexedDB.databases ? await indexedDB.databases() : [];
      for (const db of list) {
        if (db.name === 'ct-wrap') {
          found = true;
          await new Promise((resolve) => {
            const request = indexedDB.deleteDatabase('ct-wrap');
            request.onsuccess = request.onerror = request.onblocked = () => resolve();
          });
        }
      }
    } catch (_) {
      // nothing to migrate
    }
    if (found) {
      for (const registration of await navigator.serviceWorker.getRegistrations()) await registration.unregister();
    }
    return found;
  }

  function facts(s) {
    $('facts').hidden = !s.enrolled;
    $('actions').hidden = !s.enrolled;
    $('build').textContent = s.build || BUILD.build;
    if (s.enrolled) {
      $('fingerprint').textContent = s.fingerprint;
      $('expires').textContent = s.grantExpiresAt ? new Date(s.grantExpiresAt * 1000).toLocaleString() : '';
      $('session').textContent = s.connected ? 'established, ' + String(s.handshakeHash || '').slice(0, 16) : 'not connected';
    }
  }

  async function main() {
    $('build').textContent = BUILD.build;
    if (!window.isSecureContext || !('serviceWorker' in navigator) || !window.MessageChannel || !window.crypto || !crypto.subtle) {
      throw new ShellError('unsupported', 'needs a secure context, service workers, MessageChannel and WebCrypto');
    }
    // An invitation code arrives in the fragment, which is never sent to a server. Take it out of the
    // address bar and the history before anything else happens; it goes to the key origin and nowhere else.
    let code = null;
    if (location.hash.length > 1) {
      let candidate = '';
      try {
        candidate = decodeURIComponent(location.hash.slice(1));
      } catch (_) {
        // not a code
      }
      if (/^ctw1-/.test(candidate)) {
        code = candidate;
        history.replaceState(history.state, '', location.pathname + location.search);
      }
    }
    const migrated = await migrate();
    const ready = await relay.ready;
    if (!ready.up) throw new ShellError((ready.error && ready.error.code) || 'keys_unavailable', (ready.error && ready.error.message) || 'the key origin is not available');
    if (ready.error) throw new ShellError(ready.error.code, ready.error.message);
    $('forget').href = relay.keysOrigin + BASE + 'forget';
    $('signout').addEventListener('click', () => relay.showKeys(true));
    await checkWorker();

    const onStatusPage = location.pathname === BASE || location.pathname === BASE.slice(0, -1) || location.pathname === BASE + 'index.html';
    // An invitation link points here (`/.ct-wrap/invite#<code>`), at a path of the shell that the application never
    // serves: a link at the application's own addresses would reach its scripts, in a browser that is set up
    // already, with the code in `location.hash`. Links of the earlier form (`/#<code>`) work as before.
    const onInvitePage = location.pathname === BASE + 'invite';
    let enrolled = ready.enrolled === true;

    const enrol = async (value) => {
      show('Redeeming the invitation.');
      const result = (await ask('enroll', { code: value })).result;
      $('fingerprint').textContent = result.fingerprint;
      // A worker that is running has to start again with the new member: it holds nothing, so there is nothing to carry over.
      const old = await navigator.serviceWorker.getRegistration('/');
      if (old) await old.unregister();
    };

    if (code && !enrolled) {
      const value = code;
      code = null;
      await enrol(value);
      enrolled = true;
    } else if (code && onInvitePage) {
      // Already set up: the code is not used and is gone from the address (above). On to the application.
      document.documentElement.dataset.ctWrap = 'already';
      show('This browser is already set up for this application: you are signed in, the invitation was not used.');
      setTimeout(() => location.replace('/'), 1500);
      return;
    } else if (code) {
      throw new ShellError('already_enrolled', 'this browser is already set up for this application');
    } else if (onInvitePage && enrolled) {
      location.replace('/');
      return;
    }

    if (!enrolled) {
      document.documentElement.dataset.ctWrap = 'invite';
      show(
        migrated
          ? 'This browser was set up with a pre-release version of the protected connection. Its keys were deleted. Ask for a new invitation code, and enter it in the frame below.'
          : 'This application is reached through a protected channel. Enter your invitation code in the frame below to set this browser up.',
      );
      // The code is entered in the key origin's own frame, which the application's scripts cannot read: shown here.
      relay.showKeys(true);
      let proceeding = false;
      const proceed = async (work) => {
        if (proceeding) return;
        proceeding = true;
        try {
          await work();
          relay.showKeys(false);
          await started(onStatusPage);
        } catch (e) {
          proceeding = false;
          fail(e);
        }
      };
      // The frame redeemed a code: the keys are in place; the old worker (if any) starts again with them.
      window.addEventListener('ct-wrap-keys', (event) => {
        if (event.detail.event !== 'enrolled') return;
        proceed(async () => {
          const old = await navigator.serviceWorker.getRegistration('/');
          if (old) await old.unregister();
        });
      });
      // An invitation link opened while this page is showing changes only the fragment: the browser does
      // not load the page again by itself. (A code in a link passes the address bar of the application's
      // origin once; it is taken out at once.)
      window.addEventListener('hashchange', () => {
        let candidate = '';
        try {
          candidate = decodeURIComponent(location.hash.slice(1));
        } catch (_) {
          return;
        }
        if (/^ctw1-/.test(candidate)) {
          history.replaceState(history.state, '', location.pathname + location.search);
          proceed(() => enrol(candidate));
        }
      });
      return;
    }
    await started(onStatusPage);

    async function started(statusPage) {
      show('Starting the protected connection.');
      await registerWorker();
      if (onInvitePage) {
        // The worker now answers for the application's address: go there (the shell page of the link is not it).
        location.replace('/');
        return;
      }
      if (!statusPage) {
        // The worker now answers for this address: load the application. Counted in the history entry, not
        // in storage; only a loop is stopped.
        const reloads = (history.state && history.state.ctReloads) || 0;
        if (reloads >= 2) throw new ShellError('reload_loop', 'still in the shell after ' + reloads + ' reloads');
        history.replaceState({ ctReloads: reloads + 1 }, '');
        location.reload();
        return;
      }
      history.replaceState(null, '');
      const s = (await ask('status', { connect: true })).status;
      facts(s);
      if (s.error && !s.connected) {
        fail(s.error);
      } else {
        document.documentElement.dataset.ctWrap = 'ready';
        show('The protected connection is established.');
      }
    }
  }

  // The keys were deleted (or created) in another window, or the provider switched the connection off.
  window.addEventListener('ct-wrap-keys', (event) => {
    if (event.detail.event === 'killed') fail(new ShellError('killed', 'the provider switched the connection off'));
    else if (event.detail.enrolled === false) location.reload();
  });

  /* global CtWrapRelay */
  if (!relay) {
    // The browser refused relay.js (subresource integrity).
    document.documentElement.dataset.ctWrap = 'error';
    document.documentElement.dataset.ctWrapError = 'integrity';
    show(MESSAGES.integrity, 'integrity: a script of the shell was not loaded');
    return;
  }
  main().catch(fail);
})();
