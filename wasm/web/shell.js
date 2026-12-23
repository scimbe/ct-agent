// ct-wrap shell: brings a browser from "nothing" to "the service worker carries the
// application". The provider agent delivers this page for every navigation the service
// worker does not answer, and at /.ct-wrap/ as the status page.
//
// The build writes window.CT_WRAP_BUILD = { build, version, wasmSha256, swSha256 } in front. The
// chain of integrity: index.html names this file, the SDK and the wasm glue with SRI; this
// file names the wasm module and the service worker by SHA-256 and checks both before use.
//
// That chain starts at a page delivered under a WebPKI certificate. The second chain starts
// at the invite code: the channel id in it fixes the operator's hybrid key, and the operator
// signs the manifest of the shell (CtWrap.verifyShell). An invite code is redeemed and a
// worker is registered only if this code is the signed build and every file the provider
// delivers has the signed hash. What stays: this file is the one that checks. Who replaces
// the page as a whole on its way runs code that does not (ADR-0028, "Browser path").
// `version` (wasm/web/VERSION) is signed with the manifest; the browser keeps the highest it
// has verified and refuses a lower one, so a signed older build cannot be put back.
(function () {
  'use strict';

  const BASE = '/.ct-wrap/';
  const BUILD = window.CT_WRAP_BUILD;
  const RELOAD_KEY = 'ct-wrap-reloads';
  const SIGNED = {
    expect: { build: BUILD.build, version: BUILD.version, wasmSha256: BUILD.wasmSha256, swSha256: BUILD.swSha256 },
    files: ['index.html', 'shell.js', 'shell.css', 'ct-wrap.js', 'ct-wrap-wasm.js', 'ct-wrap.wasm', 'sw.js'],
  };
  const $ = (id) => document.getElementById(id);

  function show(state, detail) {
    $('state').textContent = state;
    $('detail').textContent = detail || '';
    $('detail').hidden = !detail;
  }

  function fail(e) {
    const code = (e && e.code) || 'internal';
    document.documentElement.dataset.ctWrap = 'error';
    document.documentElement.dataset.ctWrapError = code;
    show(MESSAGES[code] || 'The protected connection could not be set up.', code + ': ' + String((e && e.message) || e));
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
    reload_loop: 'The service worker is registered but does not take over this page.',
  };

  function askWorker(message) {
    return new Promise((resolve, reject) => {
      const worker = navigator.serviceWorker.controller;
      if (!worker) {
        reject(new CtWrap.CtWrapError('no_worker', 'no service worker controls this page'));
        return;
      }
      const channel = new MessageChannel();
      const timer = setTimeout(() => reject(new CtWrap.CtWrapError('no_worker', 'the service worker did not answer')), 30000);
      channel.port1.onmessage = (event) => {
        clearTimeout(timer);
        resolve(event.data);
      };
      worker.postMessage(message, [channel.port2]);
    });
  }

  async function registerWorker() {
    // The worker's bytes are checked here before it is registered. The browser fetches the
    // file again for the registration; both answers come from the provider agent, which is
    // also the far end of the tunnel -- this check is against a damaged or half-updated
    // delivery, the SRI chain is against a changed one.
    const response = await fetch(BASE + 'sw.js', { cache: 'no-store', credentials: 'omit' });
    if (!response.ok) throw new CtWrap.CtWrapError('provider_error', 'service worker: HTTP ' + response.status);
    const digest = CtWrap.hex(new Uint8Array(await crypto.subtle.digest('SHA-256', await response.arrayBuffer())));
    if (digest !== BUILD.swSha256) {
      throw new CtWrap.CtWrapError('integrity', 'the service worker is not the published one (sha256 ' + digest + ')');
    }
    const registration = await navigator.serviceWorker.register(BASE + 'sw.js', { scope: '/', updateViaCache: 'none' });
    await navigator.serviceWorker.ready;
    if (!navigator.serviceWorker.controller) {
      await new Promise((resolve) => {
        navigator.serviceWorker.addEventListener('controllerchange', resolve, { once: true });
        // A worker that was active before this page loaded without it (hard reload) claims
        // nothing new; ask again.
        setTimeout(resolve, 3000);
      });
    }
    return registration;
  }

  async function status(connect) {
    const s = await askWorker({ type: 'ct-wrap-status', connect });
    $('facts').hidden = !s.enrolled;
    $('actions').hidden = !s.enrolled;
    $('build').textContent = s.build || BUILD.build;
    if (s.enrolled) {
      $('fingerprint').textContent = s.fingerprint;
      $('expires').textContent = new Date(s.grantExpiresAt * 1000).toLocaleString();
      $('session').textContent = s.connected ? 'established, ' + s.handshakeHash.slice(0, 16) : 'not connected';
    }
    return s;
  }

  async function main() {
    $('build').textContent = BUILD.build;
    if (!window.isSecureContext || !('serviceWorker' in navigator) || !window.WebAssembly || !window.indexedDB || !window.crypto || !crypto.subtle) {
      throw new CtWrap.CtWrapError('unsupported', 'needs a secure context, service workers, WebAssembly, IndexedDB and WebCrypto');
    }
    // An invitation code arrives in the fragment, which is never sent to a server. Take it
    // out of the address bar and the history before anything else happens.
    let code = null;
    if (location.hash.length > 1) {
      const candidate = decodeURIComponent(location.hash.slice(1));
      if (/^ctw1-/.test(candidate)) {
        code = candidate;
        history.replaceState(null, '', location.pathname + location.search);
      }
    }
    await CtWrap.init({ wasm: BASE + 'ct-wrap.wasm', sha256: BUILD.wasmSha256 });

    const onStatusPage = location.pathname === BASE || location.pathname === BASE.slice(0, -1) || location.pathname === BASE + 'index.html';
    let enrolled = !!(await CtWrap.Store.get('member'));

    if (code) {
      show('Redeeming the invitation.');
      const result = await CtWrap.enroll(code, { base: BASE, shell: SIGNED });
      code = null;
      enrolled = true;
      $('fingerprint').textContent = result.fingerprint;
      // Another grant may be in use by a running worker: it has to load the new one.
      const old = await navigator.serviceWorker.getRegistration('/');
      if (old) await old.unregister();
    }

    if (!enrolled) {
      document.documentElement.dataset.ctWrap = 'invite';
      show('This application is reached through a protected channel. Enter your invitation code to set this browser up.');
      $('invite').hidden = false;
      // An invitation link opened while this page is showing changes only the fragment: the
      // browser does not load the page again by itself.
      window.addEventListener('hashchange', () => {
        if (/^#ctw1-/.test(decodeURIComponent(location.hash))) location.reload();
      });
      $('invite').addEventListener('submit', (event) => {
        event.preventDefault();
        const value = $('code').value.trim().replace(/^.*#/, '');
        $('code').value = '';
        $('invite').hidden = true;
        if (!/^ctw1-/.test(value)) {
          fail(new CtWrap.CtWrapError('bad_code', 'an invitation code starts with ctw1-'));
          $('invite').hidden = false;
          return;
        }
        location.hash = '#' + encodeURIComponent(value);
        location.reload();
      });
      return;
    }

    show('Starting the protected connection.');
    // Every start, not only the first: the channel id stored with the member is the anchor.
    const member = await CtWrap.Store.get('member');
    await CtWrap.verifyShell(member.channel, member.descriptor, SIGNED.expect, { base: BASE, files: SIGNED.files });
    await registerWorker();

    if (!onStatusPage) {
      // The worker now answers for this address: load the application.
      // Counted only within a short time: a later, unrelated visit of the shell starts at 0.
      const [count, at] = (sessionStorage.getItem(RELOAD_KEY) || '0:0').split(':').map(Number);
      const reloads = Date.now() - at < 30000 ? count : 0;
      if (reloads >= 2) {
        sessionStorage.removeItem(RELOAD_KEY);
        throw new CtWrap.CtWrapError('reload_loop', 'still in the shell after ' + reloads + ' reloads');
      }
      sessionStorage.setItem(RELOAD_KEY, reloads + 1 + ':' + Date.now());
      location.reload();
      return;
    }

    sessionStorage.removeItem(RELOAD_KEY);
    $('forget').addEventListener('click', async () => {
      $('forget').disabled = true;
      show('Deleting the keys of this browser.');
      try {
        await askWorker({ type: 'ct-wrap-kill' });
      } catch (_) {
        // No worker to ask: delete here.
        await CtWrap.Store.wipe();
        const registration = await navigator.serviceWorker.getRegistration('/');
        if (registration) await registration.unregister();
        location.reload();
      }
    });
    const s = await status(true);
    if (s.error && !s.connected) {
      fail(s.error);
    } else {
      document.documentElement.dataset.ctWrap = 'ready';
      show('The protected connection is established.');
    }
  }

  /* global wasm_bindgen */
  if (typeof CtWrap === 'undefined' || typeof wasm_bindgen === 'undefined') {
    // The browser refused the SDK or the wasm glue (subresource integrity).
    document.documentElement.dataset.ctWrap = 'error';
    document.documentElement.dataset.ctWrapError = 'integrity';
    show(MESSAGES.integrity, 'integrity: a script of the shell was not loaded');
    return;
  }
  main().catch(fail);
})();
