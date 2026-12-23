// ct-wrap relay (docs/wrap-key-origin.md): the script a page of the application runs so that its service
// worker can reach the key origin. The worker cannot frame a page; a page can. The relay frames the key
// origin (hidden), hands it a MessageChannel, and passes what the worker sends it on to the key origin
// without looking into it. It holds nothing: no key, grant, cookie or token passes through its variables
// except what it forwards for the moment it takes to forward it, and none is written anywhere.
//
// The worker puts <script src="/.ct-wrap/relay.js"> in front of every HTML navigation answer; the shell
// page loads it too. A page that finds the browser holds no member does not reload itself into a loop: the
// worker is told and takes itself away, and the page goes to the network, where the provider answers
// with the shell.
//
//   CtWrapRelay.ready          Promise: { up, enrolled, error }
//   CtWrapRelay.call(op, data) one operation of the key origin (hello, status, enroll)
//   CtWrapRelay.keysOrigin     the key origin's origin
//   CtWrapRelay.showKeys(show) show or hide the key origin's frame (it carries the sign-out box; see k.js)
(function () {
  'use strict';

  const BASE = '/.ct-wrap/';
  const KEYS_SUFFIX = '-keys';
  const script = document.currentScript;
  const dataset = (script && script.dataset) || {};
  const HELLO_TRIES = 3;
  const READY_TIMEOUT_MS = 20000;

  // The key origin's host for this page's host: first label plus the suffix (wasm/shell/src/keyhost.rs).
  function derive(host) {
    const m = /^([a-z0-9-]+)\.(.+)$/.exec(host.toLowerCase());
    return m && !m[1].endsWith(KEYS_SUFFIX) && m[1].length + KEYS_SUFFIX.length <= 63 ? m[1] + KEYS_SUFFIX + '.' + m[2] : null;
  }

  const state = { frame: null, settled: false, port: null, up: false, enrolled: null, error: null, keysOrigin: null, next: 1, waiting: new Map(), started: null };

  function worker() {
    return navigator.serviceWorker && navigator.serviceWorker.controller;
  }

  // Tell the worker this page can carry requests (or why it cannot). The worker keeps nothing of it
  // beyond its own memory; it may also ask by ping.
  function announce() {
    const w = worker();
    if (w) w.postMessage({ t: 'ct-up', up: state.up, enrolled: state.enrolled, error: state.error });
  }

  function fail(code, message) {
    state.up = false;
    state.error = { code, message };
    announce();
  }

  function call(op, data, timeoutMs) {
    return new Promise((resolve) => {
      if (!state.port) return resolve({ ok: false, error: state.error || { code: 'keys_unavailable', message: 'the key origin is not available' } });
      const id = state.next++;
      state.waiting.set(id, (answer) => {
        // A key origin that has just taken a member is enrolled for the worker's next question.
        if (op === 'enroll' && answer.ok) {
          state.enrolled = true;
          announce();
        }
        resolve(answer);
      });
      setTimeout(() => {
        if (state.waiting.delete(id)) resolve({ ok: false, error: { code: 'timeout', message: 'the key origin did not answer' } });
      }, timeoutMs || 60000);
      state.port.postMessage(Object.assign({ id, op }, data || {}));
    });
  }

  // The key origin said something unasked: it was switched off by the provider, or its keys were
  // deleted (or created) in another window.
  function onKeysEvent(event) {
    if (event === 'enrolled') {
      state.enrolled = true;
    } else {
      state.enrolled = false;
      if (event === 'killed' || event === 'forgotten') state.up = true;
      showKeys(false);
    }
    const w = worker();
    if (w) w.postMessage({ t: 'ct-event', event, enrolled: state.enrolled });
    window.dispatchEvent(new CustomEvent('ct-wrap-keys', { detail: { event, enrolled: state.enrolled } }));
  }

  // The key origin's frame, shown (the page that offers the sign-out puts it in front of the user) or hidden.
  // The frame is the application's to show; what is typed in it is not the application's to see or to fake.
  function showKeys(show) {
    if (!state.frame) return;
    state.frame.hidden = !show;
    state.frame.className = show ? 'ct-keys-open' : '';
    state.frame.title = show ? 'Sign out' : '';
    if (show) state.frame.setAttribute('aria-hidden', 'false');
    else state.frame.setAttribute('aria-hidden', 'true');
  }

  // From the worker: a request for the key origin (the port the answer goes to rides along; the key
  // origin writes to it directly), or a ping.
  function onWorkerMessage(event) {
    const m = event.data;
    if (!m || typeof m !== 'object') return;
    if (m.t === 'ct-ping' && event.ports && event.ports[0]) {
      // A page whose key origin is still starting says so at once and answers again when it is up: a request
      // of this page (its script runs before the frame has loaded) waits for that, not for a second page.
      const port = event.ports[0];
      const answer = () => port.postMessage({ t: 'pong', up: state.up, enrolled: state.enrolled, keys: state.keysOrigin });
      if (state.started && !state.settled) {
        port.postMessage({ t: 'pong', starting: true });
        state.started.then(answer);
      } else {
        answer();
      }
    } else if (m.t === 'ct-exchange' && event.ports && event.ports[0]) {
      const reply = event.ports[0];
      if (!state.up || !state.port) {
        reply.postMessage({ t: 'error', code: 'keys_unavailable', message: (state.error && state.error.message) || 'the key origin is not available' });
        return;
      }
      const request = m.request || {};
      const transfer = [reply];
      if (request.body instanceof ArrayBuffer) transfer.push(request.body);
      state.port.postMessage({ id: state.next++, op: 'exchange', request }, transfer);
    }
  }

  function start(options) {
    if (state.started) return state.started;
    options = options || {};
    state.started = new Promise((resolve) => {
      const host = options.keysHost || dataset.keys || derive(location.host);
      if (!host) {
        fail('keys_unavailable', 'no key origin can be named for ' + location.host);
        resolve({ up: false, enrolled: null, error: state.error });
        return;
      }
      state.keysOrigin = location.protocol + '//' + host;
      const frame = document.createElement('iframe');
      frame.hidden = true;
      frame.title = '';
      frame.setAttribute('aria-hidden', 'true');
      frame.referrerPolicy = 'no-referrer';
      frame.src = state.keysOrigin + BASE + 'k.html';
      state.frame = frame;
      let settled = false;
      const settle = (value) => {
        if (settled) return;
        settled = true;
        state.settled = true;
        clearTimeout(timer);
        resolve(value);
      };
      const timer = setTimeout(() => {
        fail('keys_unavailable', 'the key origin did not answer (blocked, storage denied or offline)');
        settle({ up: false, enrolled: null, error: state.error });
      }, READY_TIMEOUT_MS);
      const hello = (tries) => {
        const channel = new MessageChannel();
        let acknowledged = false;
        channel.port1.onmessage = (e) => {
          const m = e.data || {};
          if (m.t === 'ct-ready' && !acknowledged) {
            acknowledged = true;
            state.port = channel.port1;
            return;
          }
          if (m.event) return onKeysEvent(m.event);
          const waiter = state.waiting.get(m.id);
          if (waiter) {
            state.waiting.delete(m.id);
            waiter(m);
          }
        };
        frame.contentWindow.postMessage({ t: 'ct-hello' }, state.keysOrigin, [channel.port2]);
        setTimeout(async () => {
          if (acknowledged || settled) return;
          if (tries > 1) return hello(tries - 1);
          fail('keys_unavailable', 'the key origin did not accept this page');
          settle({ up: false, enrolled: null, error: state.error });
        }, 1500);
        const poll = setInterval(async () => {
          if (!acknowledged) return;
          clearInterval(poll);
          const answer = await call('hello', null, READY_TIMEOUT_MS);
          state.up = answer.ok === true;
          // A key origin that could not start (the signed-build check failed, the provider switched off) is not "unenrolled".
          state.enrolled = answer.ok && !answer.error ? answer.enrolled : null;
          state.error = answer.ok ? answer.error || null : answer.error;
          announce();
          settle({ up: state.up, enrolled: state.enrolled, error: state.error });
        }, 20);
      };
      frame.addEventListener('load', () => hello(HELLO_TRIES), { once: true });
      (document.documentElement || document).appendChild(frame);
    });
    return state.started;
  }

  if (navigator.serviceWorker) {
    navigator.serviceWorker.addEventListener('message', onWorkerMessage);
    // Messages of the worker are held back until the document has been parsed; a script that is still being
    // loaded (it blocks the parser) already waits for this page to answer.
    if (navigator.serviceWorker.startMessages) navigator.serviceWorker.startMessages();
    navigator.serviceWorker.addEventListener('controllerchange', announce);
  }

  // A page the worker answered with nothing but this script (a navigation with no page of the application
  // open yet) goes on to the address it was asked for as soon as the key origin is there; the navigation then
  // goes through this page's relay, with the application's own status and headers. The worker remembers
  // what kind of navigation the first one was and ends a loop by itself (it answers the third time with an
  // error page); nothing is kept here.
  async function bootstrap() {
    const result = await start();
    if (!result.up) {
      document.documentElement.dataset.ctWrap = 'error';
      document.body = document.createElement('body');
      const h = document.createElement('h1');
      h.textContent = 'The protected connection is not available';
      const p = document.createElement('p');
      p.textContent = (result.error && result.error.message) || 'The keys of this browser could not be reached.';
      const code = document.createElement('p');
      code.textContent = (result.error && result.error.code) || 'keys_unavailable';
      const a = document.createElement('a');
      a.href = BASE;
      a.textContent = 'Connection status';
      document.body.append(h, p, code, a);
      return;
    }
    if (result.enrolled === false) {
      // Nothing to carry: the worker takes itself away; the network answers with the shell.
      const w = worker();
      if (w) w.postMessage({ t: 'ct-unenrolled' });
      setTimeout(() => location.reload(), 300);
      return;
    }
    location.replace(location.href);
  }

  window.CtWrapRelay = {
    get ready() {
      return start();
    },
    start,
    call,
    get keysOrigin() {
      return state.keysOrigin;
    },
    showKeys,
  };

  if (dataset.start !== 'manual') {
    if (dataset.boot !== undefined) bootstrap();
    else start();
  }
})();
