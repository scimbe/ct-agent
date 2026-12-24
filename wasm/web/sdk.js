// ct-wrap browser SDK (profile legacy-forward).
//
// Glue between the browser and the state machines in the wasm module (src/wrap/): the
// WebSocket, IndexedDB, WebCrypto and the streams API. Everything that decides something
// about the protocol -- which grant is acceptable, what the handshake bytes are, how much a
// stream may send -- is in the wasm module and is tested natively against the code the
// native agent runs. This file is a classic script so that the same bytes run in a page
// (<script integrity=...>) and in a service worker (as part of sw.js).
//
//   await CtWrap.init({ wasm: '/.ct-wrap/ct-wrap.wasm', sha256: '<hex>' });
//   const session = await CtWrap.Channel.connect(url, grant, { identity, descriptor, channel });
//   const stream = session.open('web');          // a forward stream to a named service
//   const answer = await session.request({ method: 'GET', target: '/', host: 'app' });
(function (root) {
  'use strict';

  const DB_NAME = 'ct-wrap';
  const DB_STORE = 'kv';
  const STATE_AAD = 'ct-wrap member state v1';
  const COOKIE_AAD = 'ct-wrap cookie jar v1';
  const GRANT_TARGET = 'ct-wrap:grant';
  const GRANT_MAX_LEN = 16384;
  const RENEW_TIMEOUT_MS = 30000;
  const WRITE_SLICE = 65536;

  class CtWrapError extends Error {
    constructor(code, message) {
      super(message);
      this.name = 'CtWrapError';
      this.code = code;
    }
  }

  // Errors of the wasm module carry "code: text".
  function coded(e) {
    if (e instanceof CtWrapError) return e;
    const text = String((e && e.message) || e);
    const m = /^([a-z0-9_]+): ([\s\S]*)$/.exec(text);
    return m ? new CtWrapError(m[1], m[2]) : new CtWrapError('internal', text);
  }

  const hex = (bytes) => Array.from(bytes, (b) => b.toString(16).padStart(2, '0')).join('');
  function unhex(text) {
    if (typeof text !== 'string' || text.length % 2 || /[^0-9a-f]/i.test(text)) {
      throw new CtWrapError('bad_argument', 'not a hex string');
    }
    const out = new Uint8Array(text.length / 2);
    for (let i = 0; i < out.length; i++) out[i] = parseInt(text.substr(2 * i, 2), 16);
    return out;
  }
  const u8 = (x) => (x instanceof Uint8Array ? x : new Uint8Array(x));
  const nowSecs = () => Math.floor(Date.now() / 1000);
  const nowMs = () => performance.now();
  function equalBytes(a, b) {
    if (a.length !== b.length) return false;
    let d = 0;
    for (let i = 0; i < a.length; i++) d |= a[i] ^ b[i];
    return d === 0;
  }

  // ---------------------------------------------------------------------------------------
  // Loading the wasm module

  let W = null;
  let initializing = null;

  // Load the wasm module. `sha256` (hex) is the digest the bytes must have; the module is
  // not instantiated otherwise. After instantiation the module runs the known-answer
  // handshake of ct-e2e/1 and refuses to work if this build computes anything else.
  function init(options) {
    if (initializing) return initializing;
    initializing = (async () => {
      // The glue declares `wasm_bindgen` with `let` at the top of a classic script: a global
      // binding, but not a property of the global object.
      /* global wasm_bindgen */
      if (typeof wasm_bindgen !== 'function') {
        throw new CtWrapError('not_loaded', 'the wasm glue (ct-wrap-wasm.js) is not loaded');
      }
      let bytes = options.wasm;
      if (typeof bytes === 'string' || bytes instanceof URL) {
        const response = await fetch(bytes, { cache: 'no-cache', credentials: 'omit' });
        if (!response.ok) throw new CtWrapError('not_loaded', 'wasm module: HTTP ' + response.status);
        bytes = await response.arrayBuffer();
      }
      bytes = u8(bytes);
      if (!options.sha256) throw new CtWrapError('bad_argument', 'init needs the expected sha256 of the wasm module');
      const digest = hex(new Uint8Array(await crypto.subtle.digest('SHA-256', bytes)));
      if (digest !== String(options.sha256).toLowerCase()) {
        throw new CtWrapError('integrity', 'the wasm module is not the published one (sha256 ' + digest + ')');
      }
      await wasm_bindgen({ module_or_path: bytes });
      try {
        wasm_bindgen.wrapSelfTest();
      } catch (e) {
        throw new CtWrapError('self_test_failed', coded(e).message);
      }
      W = wasm_bindgen;
      return true;
    })();
    initializing.catch(() => {
      initializing = null;
    });
    return initializing;
  }

  function wasm() {
    if (!W) throw new CtWrapError('not_loaded', 'call CtWrap.init first');
    return W;
  }

  // ---------------------------------------------------------------------------------------
  // A forward stream

  class Stream {
    constructor(session, id) {
      this.id = id;
      this._session = session;
      this._queue = [];
      this._waiter = null; // a pending pull: { controller, resolve }
      this._ended = false;
      this._error = null;
      this._finished = false;
      this._writable = [];
      // Pull-based on purpose: credit goes back to the peer only for bytes the consumer
      // took, so a slow reader slows the sender down instead of filling memory.
      this.readable = new ReadableStream(
        {
          pull: (controller) => this._pull(controller),
          cancel: () => this.reset(),
        },
        { highWaterMark: 0 },
      );
    }

    _deliver(controller, chunk) {
      controller.enqueue(chunk);
      this._session._consumed(this.id, chunk.length);
    }

    _pull(controller) {
      if (this._queue.length) {
        this._deliver(controller, this._queue.shift());
        if (!this._queue.length && this._ended) controller.close();
        return undefined;
      }
      if (this._error) {
        controller.error(this._error);
        return undefined;
      }
      if (this._ended) {
        controller.close();
        return undefined;
      }
      return new Promise((resolve) => {
        this._waiter = { controller, resolve };
      });
    }

    _onData(chunk) {
      const w = this._waiter;
      if (w) {
        this._waiter = null;
        this._deliver(w.controller, chunk);
        w.resolve();
      } else {
        this._queue.push(chunk);
      }
    }

    _onEnd() {
      this._ended = true;
      const w = this._waiter;
      if (w) {
        this._waiter = null;
        w.controller.close();
        w.resolve();
      }
      this._session._streamDone(this);
    }

    _onError(error) {
      if (this._error || (this._ended && this._finished)) return;
      this._error = error;
      const w = this._waiter;
      if (w) {
        this._waiter = null;
        w.controller.error(error);
        w.resolve();
      }
      for (const wake of this._writable.splice(0)) wake();
      this._session._streamDone(this);
    }

    _onWritable() {
      for (const wake of this._writable.splice(0)) wake();
    }

    // Send bytes. Resolves when the stream can take more (flow control of the tunnel).
    async write(data) {
      data = u8(data);
      for (let off = 0; off < data.length; off += WRITE_SLICE) {
        if (this._error) throw this._error;
        if (this._finished) throw new CtWrapError('closed', 'the stream is finished');
        const congested = this._session._write(this.id, data.subarray(off, off + WRITE_SLICE));
        if (congested) {
          await new Promise((resolve) => this._writable.push(resolve));
        }
      }
      if (this._error) throw this._error;
    }

    // No more bytes from this side; the other direction stays open.
    finish() {
      if (this._finished || this._error) return;
      this._finished = true;
      this._session._finish(this.id);
      if (this._ended) this._session._streamDone(this);
    }

    // Abort both directions.
    reset() {
      if (this._error) return;
      this._session._reset(this.id);
      this._onError(new CtWrapError('stream_reset', 'the stream was reset locally'));
    }
  }

  // ---------------------------------------------------------------------------------------
  // A session: one WebSocket, one ct-e2e/1 handshake, many streams

  class Session {
    constructor(ws, inner, tickMs) {
      this._ws = ws;
      this._s = inner;
      this._streams = new Map();
      this._dead = null;
      this._ready = false;
      this._onReady = null;
      this.draining = false;
      this.closed = new Promise((resolve) => {
        this._resolveClosed = resolve;
      });
      ws.onmessage = (event) => {
        if (this._dead) return;
        if (typeof event.data === 'string') {
          this._fail(new CtWrapError('protocol_error', 'text frame on the tunnel socket'));
          return;
        }
        this._guard(() => this._s.onBytes(new Uint8Array(event.data), nowMs()));
      };
      ws.onclose = () => {
        if (this._dead) return;
        let reason;
        try {
          reason = coded(new Error(this._s.onClose()));
        } catch (e) {
          reason = coded(e);
        }
        this._fail(reason);
      };
      ws.onerror = () => {};
      this._timer = setInterval(() => {
        if (!this._dead) this._guard(() => this._s.onTick(nowMs()));
      }, tickMs);
    }

    _guard(step) {
      try {
        step();
        this._pump();
      } catch (e) {
        this._fail(coded(e));
      }
    }

    _pump() {
      if (this._dead) return;
      const out = this._s.takeOutgoing();
      if (out.length) this._ws.send(out);
      for (const event of this._s.takeEvents()) {
        const stream = this._streams.get(event.id);
        if (!stream) continue;
        if (event.type === 'data') stream._onData(event.data);
        else if (event.type === 'end') stream._onEnd();
        else if (event.type === 'reset') stream._onError(new CtWrapError('stream_reset', event.reason));
        else if (event.type === 'writable') stream._onWritable();
      }
      if (!this._ready && this._s.isReady()) {
        this._ready = true;
        if (this._onReady) this._onReady();
      }
    }

    _fail(error) {
      if (this._dead) return;
      this._dead = error;
      clearInterval(this._timer);
      for (const stream of Array.from(this._streams.values())) stream._onError(error);
      this._streams.clear();
      try {
        // Whatever the state machine still wants to say (nothing after an error).
        this._ws.close();
      } catch (_) {
        // already closed
      }
      try {
        this._s.free();
      } catch (_) {
        // already freed
      }
      if (this._onReady) this._onReady();
      this._resolveClosed(error);
    }

    _write(id, data) {
      if (this._dead) throw this._dead;
      let congested;
      try {
        congested = this._s.write(id, data);
        this._pump();
      } catch (e) {
        const error = coded(e);
        this._fail(error);
        throw error;
      }
      return congested;
    }

    _finish(id) {
      if (this._dead) return;
      this._guard(() => this._s.finish(id));
    }

    _reset(id) {
      if (this._dead) return;
      this._guard(() => this._s.reset(id));
    }

    _consumed(id, n) {
      if (this._dead) return;
      this._guard(() => this._s.consumed(id, n));
    }

    _streamDone(stream) {
      if (stream._error || (stream._ended && stream._finished)) {
        this._streams.delete(stream.id);
        if (this.draining && this._streams.size === 0) this.close();
      }
    }

    get alive() {
      return !this._dead;
    }

    get openStreams() {
      return this._streams.size;
    }

    // The handshake hash: the same 32 bytes on both ends of this session.
    get handshakeHash() {
      if (this._dead) throw this._dead;
      return this._s.handshakeHash();
    }

    // Unix seconds at which this session ends because its grant expires.
    get grantExpiresAt() {
      if (this._dead) throw this._dead;
      return this._s.grantExpiresAt();
    }

    // True when the profile's key lifetime (bytes or age) asks for a fresh session.
    get mustRebuild() {
      return !!this._dead || this._s.mustRebuild(nowMs());
    }

    // Open a forward stream to a service the accept side exposes by name.
    open(target) {
      if (this._dead) throw this._dead;
      let id;
      try {
        id = this._s.open(target);
      } catch (e) {
        throw coded(e);
      }
      const stream = new Stream(this, id);
      this._streams.set(id, stream);
      this._pump();
      return stream;
    }

    // One HTTP/1.1 exchange on its own stream.
    //   request: { method, target, host, headers: [[name, value], ...], body: Uint8Array|null,
    //              signal: AbortSignal (optional; resets the stream, before the head has arrived as after it) }
    //   result:  { status, reason, headers: [[name, value], ...], body: ReadableStream|null, abort() }
    async request(request) {
      const w = wasm();
      const method = String(request.method || 'GET').toUpperCase();
      const body = request.body == null ? null : u8(request.body);
      const flat = [];
      for (const [name, value] of request.headers || []) flat.push(String(name), String(value));
      let head;
      try {
        head = w.wrapHttpRequestHead(method, request.target, request.host, flat, body ? body.length : -1);
      } catch (e) {
        throw coded(e);
      }
      const signal = request.signal || null;
      const aborted = () => new CtWrapError('aborted', 'the request was aborted');
      if (signal && signal.aborted) throw aborted();
      const stream = this.open(request.service || 'web');
      const parser = new w.WrapHttpResponse(method === 'HEAD');
      const reader = stream.readable.getReader();
      const pending = [];
      let finished = false;
      const cleanup = (error) => {
        if (finished) return;
        finished = true;
        try {
          parser.free();
        } catch (_) {
          // already freed
        }
        if (error) stream.reset();
        else {
          // The response is complete: nothing more to say, nothing more to hear.
          stream.finish();
          reader.cancel().catch(() => {});
        }
      };
      if (signal) signal.addEventListener('abort', () => cleanup(aborted()), { once: true });
      // Read from the tunnel until the parser has produced at least one event.
      const more = async () => {
        while (!pending.length) {
          const { done, value } = await reader.read();
          let events;
          try {
            events = done ? parser.eof() : parser.feed(value);
          } catch (e) {
            throw coded(e);
          }
          for (const event of events) pending.push(event);
          if (done && !pending.length) throw new CtWrapError('bad_response', 'the stream ended inside the response');
        }
      };
      try {
        await stream.write(head);
        if (body && body.length) await stream.write(body);
        await more();
      } catch (e) {
        cleanup(e);
        throw signal && signal.aborted ? aborted() : coded(e);
      }
      const first = pending.shift();
      if (first.type !== 'head') {
        cleanup(new Error('no head'));
        throw new CtWrapError('bad_response', 'the response did not start with a head');
      }
      const result = {
        status: first.status,
        reason: first.reason,
        headers: first.headers,
        body: null,
        abort: () => cleanup(new CtWrapError('aborted', 'aborted')),
      };
      if (!first.hasBody) {
        cleanup(null);
        return result;
      }
      result.body = new ReadableStream(
        {
          pull: async (controller) => {
            try {
              for (;;) {
                if (!pending.length) await more();
                const event = pending.shift();
                if (event.type === 'end') {
                  cleanup(null);
                  controller.close();
                  return;
                }
                if (event.type === 'body' && event.data.length) {
                  controller.enqueue(event.data);
                  return;
                }
              }
            } catch (e) {
              cleanup(e);
              controller.error(coded(e));
            }
          },
          cancel: () => cleanup(new CtWrapError('aborted', 'the consumer cancelled')),
        },
        { highWaterMark: 0 },
      );
      return result;
    }

    // Ask the accept side for a fresh short-lived grant for this member's keys. The session
    // itself is the proof of who asks. Returns the verified grant bytes.
    async renewGrant(member) {
      const stream = this.open(GRANT_TARGET);
      const reader = stream.readable.getReader();
      const parts = [];
      let total = 0;
      // A renewal that never answers would leave the member without a retry (the caller
      // holds `_renewing` until this returns): give it a deadline.
      let timedOut = false;
      const timer = setTimeout(() => {
        timedOut = true;
        stream.reset();
      }, RENEW_TIMEOUT_MS);
      try {
        for (;;) {
          const { done, value } = await reader.read();
          if (done) break;
          total += value.length;
          if (total > GRANT_MAX_LEN) {
            stream.reset();
            throw new CtWrapError('grant_invalid', 'the renewal answer is too long');
          }
          parts.push(value);
        }
      } catch (e) {
        if (timedOut) throw new CtWrapError('timeout', 'the grant renewal did not answer in ' + RENEW_TIMEOUT_MS / 1000 + ' s');
        throw e;
      } finally {
        clearTimeout(timer);
      }
      stream.finish();
      const grant = new Uint8Array(total);
      let off = 0;
      for (const part of parts) {
        grant.set(part, off);
        off += part.length;
      }
      try {
        wasm().wrapVerifyGrant(member.identity, member.channel, member.descriptor, grant, nowSecs());
      } catch (e) {
        throw coded(e);
      }
      return grant;
    }

    // Stop accepting new streams; close when the open ones are done.
    drain() {
      this.draining = true;
      if (this._streams.size === 0) this.close();
    }

    close() {
      this._fail(new CtWrapError('closed', 'the session was closed'));
    }
  }

  const Channel = {
    // Open a session on a ct-wrap channel.
    //   url:    wss:// address of the accept side's tunnel socket (or of an edge with
    //           options.edgeEndpoint set)
    //   grant:  the member's grant v2 (Uint8Array)
    //   options.identity    WrapIdentity (required)
    //   options.descriptor  the channel descriptor (required)
    //   options.channel     the channel id the caller trusts; without it the id in the grant
    //                       is used, which is only as trustworthy as the place the grant
    //                       was stored in
    async connect(url, grant, options) {
      const w = wasm();
      options = options || {};
      if (!options.identity || !options.descriptor) {
        throw new CtWrapError('bad_argument', 'connect needs options.identity and options.descriptor');
      }
      grant = u8(grant);
      let channel = options.channel;
      const o = new w.WrapSessionOptions();
      let inner;
      const ws = new WebSocket(url);
      ws.binaryType = 'arraybuffer';
      const timeoutMs = options.connectTimeoutMs || 20000;
      let timer;
      const timeout = new Promise((_, reject) => {
        timer = setTimeout(() => reject(new CtWrapError('connect_timeout', 'no session within ' + timeoutMs + ' ms')), timeoutMs);
      });
      try {
        if (!channel) channel = w.wrapGrantClaims(grant).channel;
        if (options.maxGrantLifetimeSecs) o.setMaxGrantLifetime(options.maxGrantLifetimeSecs);
        if (options.edgeEndpoint) o.setEdgeAdmission(options.edgeEndpoint);
        if (options.windowBytes) o.setWindow(options.windowBytes);
        if (options.maxStreams) o.setMaxStreams(options.maxStreams);
        if (options.rekey) o.setRekey(options.rekey.maxBytes, options.rekey.maxAgeSecs);
        await Promise.race([
          new Promise((resolve, reject) => {
            ws.onopen = resolve;
            ws.onerror = () => reject(new CtWrapError('connect_failed', 'the tunnel socket could not be opened'));
            ws.onclose = () => reject(new CtWrapError('connect_failed', 'the tunnel socket was closed'));
          }),
          timeout,
        ]);
        inner = w.WrapSession.start(options.identity, u8(channel), u8(options.descriptor), grant, o, nowSecs(), nowMs());
      } catch (e) {
        clearTimeout(timer);
        try {
          ws.close();
        } catch (_) {
          // not open
        }
        o.free();
        throw coded(e);
      }
      o.free();
      const session = new Session(ws, inner, options.tickMs || 50);
      const ready = new Promise((resolve) => {
        session._onReady = resolve;
      });
      session._guard(() => {});
      try {
        await Promise.race([ready, timeout]);
      } catch (e) {
        session._fail(coded(e));
      } finally {
        clearTimeout(timer);
      }
      session._onReady = null;
      if (session._dead) throw session._dead;
      return session;
    },
  };

  // ---------------------------------------------------------------------------------------
  // Storage: IndexedDB, sealed with a WebCrypto key that cannot be exported

  function idb(request) {
    return new Promise((resolve, reject) => {
      request.onsuccess = () => resolve(request.result);
      request.onerror = () => reject(new CtWrapError('storage', String(request.error)));
    });
  }

  const Store = {
    _db: null,

    async _open() {
      if (this._db) return this._db;
      const request = indexedDB.open(DB_NAME, 1);
      request.onupgradeneeded = () => request.result.createObjectStore(DB_STORE);
      this._db = await idb(request);
      this._db.onversionchange = () => {
        this._db.close();
        this._db = null;
      };
      return this._db;
    },

    async get(key) {
      const db = await this._open();
      return idb(db.transaction(DB_STORE, 'readonly').objectStore(DB_STORE).get(key));
    },

    async put(key, value) {
      const db = await this._open();
      const tx = db.transaction(DB_STORE, 'readwrite');
      tx.objectStore(DB_STORE).put(value, key);
      return new Promise((resolve, reject) => {
        tx.oncomplete = () => resolve();
        tx.onerror = tx.onabort = () => reject(new CtWrapError('storage', String(tx.error)));
      });
    },

    // Store `value` under `key` unless something is there already. True if this call stored it.
    async putIfAbsent(key, value) {
      const db = await this._open();
      const tx = db.transaction(DB_STORE, 'readwrite');
      const request = tx.objectStore(DB_STORE).add(value, key);
      let stored = true;
      request.onerror = (event) => {
        // ConstraintError: another context was first. Not a failure of the transaction.
        stored = false;
        event.preventDefault();
      };
      return new Promise((resolve, reject) => {
        tx.oncomplete = () => resolve(stored);
        tx.onerror = tx.onabort = () => reject(new CtWrapError('storage', String(tx.error)));
      });
    },

    async del(key) {
      const db = await this._open();
      const tx = db.transaction(DB_STORE, 'readwrite');
      tx.objectStore(DB_STORE).delete(key);
      return new Promise((resolve, reject) => {
        tx.oncomplete = () => resolve();
        tx.onerror = tx.onabort = () => reject(new CtWrapError('storage', String(tx.error)));
      });
    },

    // Remove everything this SDK stored for the origin.
    async wipe() {
      if (this._db) {
        this._db.close();
        this._db = null;
      }
      await new Promise((resolve) => {
        const request = indexedDB.deleteDatabase(DB_NAME);
        request.onsuccess = request.onerror = request.onblocked = () => resolve();
      });
    },

    // The sealing key: AES-256-GCM, generated here, not extractable. IndexedDB stores the
    // handle; the key bytes are never visible to script, this one included.
    async _key() {
      let key = await this.get('seal-key');
      if (!key) {
        key = await crypto.subtle.generateKey({ name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt']);
        // `add`, not `put`: the page and the worker may both get here on the first use, and
        // a later put would replace the key the other already sealed a record with. The
        // first one stays; whichever is in the database is the key.
        await this.putIfAbsent('seal-key', key);
        key = await this.get('seal-key');
      }
      return key;
    },

    async seal(aad, plain) {
      const key = await this._key();
      const iv = crypto.getRandomValues(new Uint8Array(12));
      const ct = await crypto.subtle.encrypt({ name: 'AES-GCM', iv, additionalData: new TextEncoder().encode(aad) }, key, plain);
      return { iv, ct: new Uint8Array(ct) };
    },

    async unseal(aad, sealed) {
      const key = await this._key();
      try {
        const plain = await crypto.subtle.decrypt(
          { name: 'AES-GCM', iv: sealed.iv, additionalData: new TextEncoder().encode(aad) },
          key,
          sealed.ct,
        );
        return new Uint8Array(plain);
      } catch (_) {
        throw new CtWrapError('storage', 'stored state cannot be opened with this browser profile');
      }
    },

    // member: { channel, descriptor, grant, identity (WrapIdentity), grantSince }
    // options.ifAbsent: write only if there is no member yet (otherwise 'already_enrolled'); the
    // check and the write are one transaction, so two enrolments cannot both succeed.
    async saveMember(member, options) {
      const secret = member.identity.secretBytes();
      try {
        const sealed = await this.seal(STATE_AAD + ' ' + hex(member.channel), secret);
        const record = {
          v: 1,
          channel: u8(member.channel),
          descriptor: u8(member.descriptor),
          grant: u8(member.grant),
          grantSince: member.grantSince || nowSecs(),
          identity: sealed,
        };
        if (options && options.ifAbsent) {
          if (!(await this.putIfAbsent('member', record))) throw new CtWrapError('already_enrolled', 'this browser holds a member already');
        } else {
          await this.put('member', record);
        }
      } finally {
        secret.fill(0);
      }
    },

    async loadMember() {
      const record = await this.get('member');
      if (!record || record.v !== 1) return null;
      const secret = await this.unseal(STATE_AAD + ' ' + hex(record.channel), record.identity);
      try {
        return {
          channel: record.channel,
          descriptor: record.descriptor,
          grant: record.grant,
          grantSince: record.grantSince,
          identity: wasm().WrapIdentity.fromSecretBytes(secret),
        };
      } catch (e) {
        throw coded(e);
      } finally {
        secret.fill(0);
      }
    },

    async saveGrant(grant) {
      const record = await this.get('member');
      if (!record) return;
      record.grant = u8(grant);
      record.grantSince = nowSecs();
      await this.put('member', record);
    },

    async saveCookies(bytes) {
      await this.put('cookies', await this.seal(COOKIE_AAD, bytes));
    },

    async loadCookies() {
      const sealed = await this.get('cookies');
      return sealed ? this.unseal(COOKIE_AAD, sealed) : null;
    },
  };

  // ---------------------------------------------------------------------------------------
  // Enrollment: invite code -> keys -> grant

  async function fetchBytes(url, init) {
    const response = await fetch(url, Object.assign({ cache: 'no-store', credentials: 'omit', redirect: 'error' }, init));
    if (!response.ok) {
      let detail = '';
      try {
        detail = (await response.text()).slice(0, 200);
      } catch (_) {
        // no body
      }
      throw new CtWrapError(response.status === 403 || response.status === 409 || response.status === 410 ? 'invitation_refused' : 'provider_error',
        'HTTP ' + response.status + (detail ? ': ' + detail : ''));
    }
    return new Uint8Array(await response.arrayBuffer());
  }

  // Check the code this origin delivers against the channel's operator key. The provider
  // delivers manifest.json (the SHA-256 of every file of the shell) and shell.sig, the
  // operator's hybrid signature (Ed25519 and ML-DSA-65) over channel id and manifest. The
  // channel id is the anchor: it comes from the invite code, later from the stored member,
  // never from this origin's TLS certificate.
  //   expect.build, expect.version, expect.wasmSha256, expect.swSha256: what the running code was built with
  //     (CT_WRAP_BUILD); each given value must be the signed one.
  //   options.base: the provider's ct-wrap path, default '/.ct-wrap/'
  //   options.files: names of bundle files to fetch and compare with the signed hashes
  // Returns the signed manifest. Throws 'integrity' and starts nothing otherwise.
  async function verifyShell(channel, descriptor, expect, options) {
    const base = (options && options.base) || '/.ct-wrap/';
    const refuse = (why) => new CtWrapError('integrity', why);
    let manifestBytes;
    let statement;
    try {
      manifestBytes = await fetchBytes(base + 'manifest.json');
      statement = await fetchBytes(base + 'shell.sig');
    } catch (e) {
      throw refuse('the provider delivers no signed statement about this shell (' + coded(e).message + ')');
    }
    try {
      wasm().wrapVerifyShell(u8(channel), u8(descriptor), manifestBytes, statement);
    } catch (e) {
      throw refuse(coded(e).message);
    }
    let manifest;
    try {
      manifest = JSON.parse(new TextDecoder().decode(manifestBytes));
    } catch (_) {
      throw refuse('the signed manifest is not JSON');
    }
    const files = (manifest && manifest.files) || {};
    const signed = (name) => (files[name] && typeof files[name].sha256 === 'string' ? files[name].sha256 : null);
    const want = expect || {};
    if (want.build && manifest.build !== want.build) {
      throw refuse('this code is build ' + want.build + ', the operator signed build ' + manifest.build);
    }
    // Freshness: the manifest names a version number (a counter the build carries; the
    // statement signs the manifest, so the operator signs the number). This code is the
    // signed version, and this browser never goes back below the highest one it has seen
    // verified: a provider cannot keep a member on an older build the operator signed
    // before, however consistent that build is in itself.
    if (!Number.isSafeInteger(manifest.version) || manifest.version < 1) throw refuse('the signed manifest names no version');
    if (want.version !== undefined && manifest.version !== want.version) {
      throw refuse('this code is version ' + want.version + ', the operator signed version ' + manifest.version);
    }
    const floor = await Store.get('shell-floor');
    if (Number.isSafeInteger(floor) && manifest.version < floor) {
      throw refuse('the operator signed version ' + manifest.version + ' but this browser has seen version ' + floor + ': older builds are refused');
    }
    if (want.wasmSha256 && signed('ct-wrap.wasm') !== want.wasmSha256) throw refuse('the wasm module of this code is not the signed one');
    if (want.swSha256 && signed('sw.js') !== want.swSha256) throw refuse('the service worker of this code is not the signed one');
    for (const name of (options && options.files) || []) {
      let bytes;
      try {
        bytes = await fetchBytes(base + name);
      } catch (e) {
        throw refuse(name + ' is not delivered (' + coded(e).message + ')');
      }
      const digest = hex(new Uint8Array(await crypto.subtle.digest('SHA-256', bytes)));
      if (digest !== signed(name)) throw refuse(name + ' is not the signed one (sha256 ' + digest + ')');
    }
    // Raise the floor only once every check passed.
    if (!Number.isSafeInteger(floor) || manifest.version > floor) await Store.put('shell-floor', manifest.version);
    return manifest;
  }

  // Redeem an invite code at the provider that delivered this page. Creates the member's
  // three keys in the wasm module, proves possession of the code, verifies the grant that
  // comes back against the channel id in the code, and stores the sealed result.
  //   options.base: the provider's ct-wrap path, default '/.ct-wrap/'
  //   options.shell: { expect, files } for verifyShell. The code is redeemed only at a
  //     provider whose shell the operator of the code's channel signed.
  //   options.ifAbsent: never replace a member that is stored already (see Store.saveMember).
  async function enroll(code, options) {
    const w = wasm();
    const base = (options && options.base) || '/.ct-wrap/';
    let invite;
    try {
      invite = w.WrapInvite.parse(code);
    } catch (e) {
      throw coded(e);
    }
    let identity = null;
    try {
      const channel = invite.channelId();
      const descriptor = await fetchBytes(base + 'channel');
      // Everything the provider says from here on is checked against the id in the code.
      const fingerprint = w.wrapVerifyDescriptor(channel, descriptor);
      if (options && options.shell) {
        await verifyShell(channel, descriptor, options.shell.expect, { base, files: options.shell.files });
      }
      const invitation = await fetchBytes(base + 'invitation/' + hex(invite.seedCommit()));
      identity = w.WrapIdentity.generate();
      const request = invite.redeemRequest(identity, descriptor, invitation, nowSecs());
      const grant = await fetchBytes(base + 'redeem', {
        method: 'POST',
        headers: { 'Content-Type': 'application/octet-stream' },
        body: request,
      });
      const expiresAt = w.wrapVerifyGrant(identity, channel, descriptor, grant, nowSecs());
      await Store.saveMember({ channel, descriptor, grant, identity, grantSince: nowSecs() }, { ifAbsent: !!(options && options.ifAbsent) });
      return { channel, fingerprint, expiresAt };
    } catch (e) {
      throw coded(e);
    } finally {
      if (identity) identity.free();
      invite.free();
    }
  }

  // ---------------------------------------------------------------------------------------
  // A pool: the current session of a stored member, renewed and rotated

  class Pool {
    // options.url: the tunnel socket; options.session: passed to Channel.connect
    constructor(options) {
      this._options = options;
      this._member = null;
      this._current = null;
      this._connecting = null;
      this._renewing = null;
      this.lastError = null;
      this.onGrant = null;
    }

    async _load() {
      if (!this._member) {
        this._member = await Store.loadMember();
        if (!this._member) throw new CtWrapError('not_enrolled', 'this browser holds no grant for the channel');
      }
      return this._member;
    }

    // Forget the member in memory (after a wipe).
    forget() {
      if (this._current) this._current.close();
      this._current = null;
      if (this._member) {
        try {
          this._member.identity.free();
        } catch (_) {
          // already freed
        }
      }
      this._member = null;
    }

    _usable(session) {
      if (!session || !session.alive || session.draining || session.mustRebuild) return false;
      // A session ends with its grant; stop putting new streams on it shortly before.
      return session.grantExpiresAt - nowSecs() > 30 || !this._newerGrant(session);
    }

    _newerGrant(session) {
      try {
        return wasm().wrapGrantClaims(this._member.grant).expiresAt > session.grantExpiresAt;
      } catch (_) {
        return false;
      }
    }

    async session() {
      if (this._usable(this._current)) {
        this._maybeRenew(this._current);
        return this._current;
      }
      if (!this._connecting) {
        this._connecting = (async () => {
          const member = await this._load();
          const session = await Channel.connect(
            this._options.url,
            member.grant,
            Object.assign({}, this._options.session, {
              identity: member.identity,
              descriptor: member.descriptor,
              channel: member.channel,
            }),
          );
          if (this._current && this._current.alive) this._current.drain();
          this._current = session;
          this.lastError = null;
          return session;
        })();
        this._connecting
          .catch((e) => {
            this.lastError = coded(e);
          })
          .then(() => {
            this._connecting = null;
          });
      }
      const session = await this._connecting;
      this._maybeRenew(session);
      return session;
    }

    // Renew at half of the grant's lifetime, over the session the grant opened.
    _maybeRenew(session) {
      const member = this._member;
      if (!member || this._renewing) return;
      let expiresAt;
      try {
        expiresAt = wasm().wrapGrantClaims(member.grant).expiresAt;
      } catch (_) {
        return;
      }
      const now = nowSecs();
      const half = member.grantSince + (expiresAt - member.grantSince) / 2;
      if (now < half || now < (this._renewAfter || 0)) return;
      // Several contexts (tabs of one origin) share one stored member: one of them renews, the
      // others find the renewed grant in the store afterwards (Web Lock, where there is one).
      const renew = async () => {
        const record = await Store.get('member');
        if (record && record.v === 1) {
          let stored = 0;
          try {
            stored = wasm().wrapGrantClaims(record.grant).expiresAt;
          } catch (_) {
            // unreadable: renew
          }
          if (stored > expiresAt) {
            member.grant = record.grant;
            member.grantSince = record.grantSince;
            return;
          }
        }
        const grant = await session.renewGrant(member);
        member.grant = grant;
        member.grantSince = nowSecs();
        await Store.saveGrant(grant);
        if (this.onGrant) this.onGrant(wasm().wrapGrantClaims(grant).expiresAt);
      };
      this._renewing = (async () => {
        try {
          if (typeof navigator !== 'undefined' && navigator.locks) await navigator.locks.request('ct-wrap-grant', renew);
          else await renew();
        } catch (e) {
          // The accept side may not offer renewal, or membership has ended. The current
          // grant stays valid until it expires; try again later, not on every request.
          this.lastError = coded(e);
          this._renewAfter = nowSecs() + 60;
        } finally {
          this._renewing = null;
        }
      })();
    }

    status() {
      const out = { enrolled: !!this._member, connected: !!(this._current && this._current.alive), streams: 0, error: null };
      if (this.lastError) out.error = { code: this.lastError.code, message: this.lastError.message };
      if (this._member) {
        out.fingerprint = wasm().wrapFingerprint(this._member.channel);
        out.grantExpiresAt = wasm().wrapGrantClaims(this._member.grant).expiresAt;
      }
      if (out.connected) {
        out.streams = this._current.openStreams;
        out.handshakeHash = hex(this._current.handshakeHash);
      }
      return out;
    }
  }

  root.CtWrap = {
    init,
    Channel,
    Session,
    Stream,
    Store,
    Pool,
    enroll,
    verifyShell,
    CtWrapError,
    hex,
    unhex,
    equalBytes,
    // The wasm exports, for callers that need the pieces (identities, grants, vectors).
    get wasm() {
      return wasm();
    },
  };
})(typeof self !== 'undefined' ? self : globalThis);
