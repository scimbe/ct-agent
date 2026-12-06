//! The JavaScript interface of the ct-wrap browser member.
//!
//! Thin by intent: each function converts its arguments and calls one function of the
//! modules next to it. Errors cross as `Error` objects whose message starts with a stable
//! code and a colon (`grant_too_long_lived: ...`), which `ct-wrap.js` turns into
//! `error.code`.
//!
//! Private keys cross this boundary in exactly one form: the 128 raw bytes of
//! [`WrapIdentity::secret_bytes`], which the caller encrypts with a non-extractable WebCrypto
//! key and overwrites. There is no hex or text form of a private key in this interface.

use js_sys::{Array, Object, Reflect, Uint8Array};
use wasm_bindgen::prelude::*;

use ct_common::channel::ChannelId;
use ct_common::ctwrap::channel_id::{short_fingerprint, WrapChannelDescriptor};
use ct_common::ctwrap::e2e::RekeyPolicy;
use ct_common::ctwrap::grant::{verify_grant_for_wrap_channel, SignedChannelGrantV2};
use ct_common::ctwrap::invite::{InviteCode, RedeemRequest, SignedWrapInvitation};

use super::cookies::{CookieJar, SameSite, Site};
use super::http1::{encode_request_head, HttpEvent, ResponseParser};
use super::identity::{Identity, IDENTITY_SECRET_LEN};
use super::mux::MuxEvent;
use super::session::{Admission, Session, SessionConfig, SessionError};
use super::vector;

fn coded(code: &str, text: impl std::fmt::Display) -> JsError {
    JsError::new(&format!("{code}: {text}"))
}

fn session_error(e: SessionError) -> JsError {
    coded(e.code(), &e)
}

fn array32(bytes: &[u8], what: &str) -> Result<[u8; 32], JsError> {
    <[u8; 32]>::try_from(bytes).map_err(|_| coded("bad_argument", format!("{what} must be 32 bytes")))
}

fn set(obj: &Object, key: &str, value: impl Into<JsValue>) {
    // Setting a property on a fresh plain object cannot fail.
    let _ = Reflect::set(obj, &JsValue::from_str(key), &value.into());
}

fn bytes(b: &[u8]) -> Uint8Array {
    Uint8Array::from(b)
}

/// Run the known-answer handshake of `ct-e2e/1` and compare it with the transcript the
/// native code produced. Throws if this build computes anything else.
#[wasm_bindgen(js_name = wrapSelfTest)]
pub fn wrap_self_test() -> Result<(), JsError> {
    vector::self_test().map_err(|what| coded("self_test_failed", what))
}

/// Both ends of `ct-e2e/1` with fixed randomness; returns every byte of the run. For the
/// interoperability test against the pinned vectors. Returns transcripts only, no session.
#[wasm_bindgen(js_name = wrapE2eVector)]
#[allow(clippy::too_many_arguments)]
pub fn wrap_e2e_vector(
    channel: &[u8],
    initiator_rng_seed: &[u8],
    responder_rng_seed: &[u8],
    initiator_noise_private: &[u8],
    initiator_mlkem_seed: &[u8],
    responder_noise_private: &[u8],
    responder_mlkem_seed: &[u8],
    payload1: &[u8],
    payload2: &[u8],
) -> Result<JsValue, JsError> {
    let seed64 = |b: &[u8], what: &str| {
        <[u8; 64]>::try_from(b).map_err(|_| coded("bad_argument", format!("{what} must be 64 bytes")))
    };
    let out = vector::run(&vector::VectorInput {
        channel: array32(channel, "channel")?,
        initiator_rng_seed: array32(initiator_rng_seed, "initiator rng seed")?,
        responder_rng_seed: array32(responder_rng_seed, "responder rng seed")?,
        initiator_noise_private: array32(initiator_noise_private, "initiator noise key")?,
        initiator_mlkem_seed: seed64(initiator_mlkem_seed, "initiator ML-KEM seed")?,
        responder_noise_private: array32(responder_noise_private, "responder noise key")?,
        responder_mlkem_seed: seed64(responder_mlkem_seed, "responder ML-KEM seed")?,
        payload1,
        payload2,
    })
    .map_err(|e| coded("handshake_failed", e))?;
    let o = Object::new();
    set(&o, "msg1", bytes(&out.msg1));
    set(&o, "msg2", bytes(&out.msg2));
    set(&o, "confirmation", bytes(&out.confirmation));
    set(&o, "handshakeHash", bytes(&out.handshake_hash));
    set(&o, "transportI2R", bytes(&out.transport_i2r));
    set(&o, "transportR2I", bytes(&out.transport_r2i));
    set(&o, "transcriptSha256", bytes(&out.transcript_sha256));
    Ok(o.into())
}

/// The three static keys of a browser member.
#[wasm_bindgen]
pub struct WrapIdentity {
    inner: Identity,
}

#[wasm_bindgen]
impl WrapIdentity {
    /// Fresh keys from the browser's random source.
    pub fn generate() -> WrapIdentity {
        WrapIdentity { inner: Identity::generate(&mut rand::rngs::OsRng) }
    }

    /// Rebuild the keys from the 128 bytes of [`WrapIdentity::secret_bytes`].
    #[wasm_bindgen(js_name = fromSecretBytes)]
    pub fn from_secret_bytes(secret: &[u8]) -> Result<WrapIdentity, JsError> {
        let secret = <[u8; IDENTITY_SECRET_LEN]>::try_from(secret)
            .map_err(|_| coded("bad_argument", "an identity secret is 128 bytes"))?;
        let secret = zeroize::Zeroizing::new(secret);
        Ok(WrapIdentity { inner: Identity::from_secret_bytes(&secret) })
    }

    /// The secret as 128 raw bytes, for encrypted storage. Encrypt, then overwrite.
    #[wasm_bindgen(js_name = secretBytes)]
    pub fn secret_bytes(&self) -> Vec<u8> {
        self.inner.secret_bytes().to_vec()
    }

    /// The holder public key (Ed25519, 32 bytes).
    #[wasm_bindgen(js_name = holderPublic)]
    pub fn holder_public(&self) -> Vec<u8> {
        self.inner.holder_public().to_vec()
    }

    /// The Noise public key (X25519, 32 bytes).
    #[wasm_bindgen(js_name = noisePublic)]
    pub fn noise_public(&self) -> Vec<u8> {
        self.inner.noise_public().to_vec()
    }

    /// The ML-KEM-768 public key (1184 bytes).
    #[wasm_bindgen(js_name = mlkemPublic)]
    pub fn mlkem_public(&self) -> Vec<u8> {
        self.inner.mlkem_public().as_bytes().to_vec()
    }
}

/// An invite code (`ctw1-...`): the channel id, the one-time seed and the URL to redeem at.
#[wasm_bindgen]
pub struct WrapInvite {
    code: InviteCode,
}

#[wasm_bindgen]
impl WrapInvite {
    /// Parse a code as typed or pasted.
    pub fn parse(text: &str) -> Result<WrapInvite, JsError> {
        InviteCode::parse(text).map(|code| WrapInvite { code }).map_err(|e| coded("invite_invalid", e))
    }

    /// The channel id the code names (32 bytes): the anchor everything else is checked against.
    #[wasm_bindgen(js_name = channelId)]
    pub fn channel_id(&self) -> Vec<u8> {
        self.code.channel.0.to_vec()
    }

    /// The control-plane URL in the code.
    /// The commitment to the code's one-time seed: public, it names the invitation at the
    /// provider.
    #[wasm_bindgen(js_name = seedCommit)]
    pub fn seed_commit(&self) -> Vec<u8> {
        self.code.seed_commit().to_vec()
    }

    #[wasm_bindgen(js_name = cpUrl)]
    pub fn cp_url(&self) -> String {
        self.code.cp_url.clone()
    }

    /// Build the redemption request for `identity`: verifies `descriptor` against the code's
    /// channel id and `invitation` against the descriptor's operator, then proves possession
    /// of the code with a MAC over the three public keys.
    #[wasm_bindgen(js_name = redeemRequest)]
    pub fn redeem_request(
        &self,
        identity: &WrapIdentity,
        descriptor: &[u8],
        invitation: &[u8],
        now_secs: f64,
    ) -> Result<Vec<u8>, JsError> {
        let descriptor = WrapChannelDescriptor::decode(descriptor).map_err(|e| coded("descriptor_invalid", e))?;
        descriptor.verify_against(&self.code.channel).map_err(|e| coded("channel_id_mismatch", e))?;
        let invitation = SignedWrapInvitation::decode(invitation).map_err(|e| coded("invitation_invalid", e))?;
        let request = RedeemRequest::build(
            &self.code,
            &invitation,
            &descriptor,
            identity.inner.holder(),
            identity.inner.noise_public(),
            identity.inner.mlkem_public(),
            now_secs as u64,
        )
        .map_err(|e| coded("invitation_invalid", e))?;
        Ok(request.encode())
    }
}

/// Verify a channel descriptor against the channel id the caller trusts and return the
/// fingerprint to show to the user (four groups of five characters).
#[wasm_bindgen(js_name = wrapVerifyDescriptor)]
pub fn wrap_verify_descriptor(channel: &[u8], descriptor: &[u8]) -> Result<String, JsError> {
    let channel = ChannelId(array32(channel, "channel")?);
    let descriptor = WrapChannelDescriptor::decode(descriptor).map_err(|e| coded("descriptor_invalid", e))?;
    descriptor.verify_against(&channel).map_err(|e| coded("channel_id_mismatch", e))?;
    Ok(short_fingerprint(&channel))
}

/// Verify the operator's statement about the shell: `manifest` (the bytes of `manifest.json`)
/// is signed, Ed25519 and ML-DSA-65, by the operator key of the channel the caller trusts
/// (the id from the invite code or the stored grant). Throws `shell_unsigned` otherwise.
#[wasm_bindgen(js_name = wrapVerifyShell)]
pub fn wrap_verify_shell(channel: &[u8], descriptor: &[u8], manifest: &[u8], statement: &[u8]) -> Result<(), JsError> {
    let channel = ChannelId(array32(channel, "channel")?);
    let descriptor = WrapChannelDescriptor::decode(descriptor).map_err(|e| coded("descriptor_invalid", e))?;
    ct_common::ctwrap::shell::verify_shell(&channel, &descriptor, manifest, statement).map_err(|e| coded("shell_unsigned", e))
}

/// The fingerprint of a channel id for display.
#[wasm_bindgen(js_name = wrapFingerprint)]
pub fn wrap_fingerprint(channel: &[u8]) -> Result<String, JsError> {
    Ok(short_fingerprint(&ChannelId(array32(channel, "channel")?)))
}

/// Verify a grant v2 for `identity` on the channel and return its expiry (unix seconds).
/// This is the check on a grant that came back from a redemption or a renewal.
#[wasm_bindgen(js_name = wrapVerifyGrant)]
pub fn wrap_verify_grant(
    identity: &WrapIdentity,
    channel: &[u8],
    descriptor: &[u8],
    grant: &[u8],
    now_secs: f64,
) -> Result<f64, JsError> {
    let channel = ChannelId(array32(channel, "channel")?);
    let descriptor = WrapChannelDescriptor::decode(descriptor).map_err(|e| coded("descriptor_invalid", e))?;
    descriptor.verify_against(&channel).map_err(|e| coded("channel_id_mismatch", e))?;
    let signed = verify_grant_for_wrap_channel(
        &descriptor,
        grant,
        &identity.inner.holder_public(),
        identity.inner.noise_public(),
        identity.inner.mlkem_public(),
        now_secs as u64,
    )
    .map_err(|e| coded("grant_invalid", e))?;
    Ok(signed.grant.base.expires_at as f64)
}

/// The unverified claims of a grant v2, for display: `{channel, holder, expiresAt}`.
#[wasm_bindgen(js_name = wrapGrantClaims)]
pub fn wrap_grant_claims(grant: &[u8]) -> Result<JsValue, JsError> {
    let signed = SignedChannelGrantV2::decode(grant).map_err(|e| coded("grant_invalid", e))?;
    let o = Object::new();
    set(&o, "channel", bytes(&signed.grant.base.channel.0));
    set(&o, "holder", bytes(&signed.grant.base.holder));
    set(&o, "expiresAt", signed.grant.base.expires_at as f64);
    Ok(o.into())
}

/// Options of [`WrapSession::start`]. Every field has the profile default.
#[wasm_bindgen]
pub struct WrapSessionOptions {
    max_grant_lifetime: u64,
    require_peer_grant: bool,
    edge_endpoint: Option<String>,
    window: usize,
    max_streams: usize,
    rekey_bytes: u64,
    rekey_age_secs: u64,
}

#[wasm_bindgen]
impl WrapSessionOptions {
    /// The profile defaults.
    #[wasm_bindgen(constructor)]
    pub fn new() -> WrapSessionOptions {
        WrapSessionOptions {
            max_grant_lifetime: super::session::DEFAULT_MAX_GRANT_LIFETIME,
            require_peer_grant: true,
            edge_endpoint: None,
            window: super::mux::SESSION_WINDOW,
            max_streams: super::session::DEFAULT_MAX_STREAMS,
            rekey_bytes: RekeyPolicy::DEFAULT.max_bytes,
            rekey_age_secs: RekeyPolicy::DEFAULT.max_age.as_secs(),
        }
    }

    /// Refuse a grant that is valid for longer than this many seconds. Can only be lowered
    /// below the default of 24 hours.
    #[wasm_bindgen(js_name = setMaxGrantLifetime)]
    pub fn set_max_grant_lifetime(&mut self, secs: f64) {
        self.max_grant_lifetime = (secs.max(1.0) as u64).min(super::session::DEFAULT_MAX_GRANT_LIFETIME);
    }

    /// Whether the accept side must present its own grant in message 2 (default: yes).
    #[wasm_bindgen(js_name = setRequirePeerGrant)]
    pub fn set_require_peer_grant(&mut self, required: bool) {
        self.require_peer_grant = required;
    }

    /// Join the channel at an edge's browser listener first, advertising `endpoint`
    /// (`relay-only` for a browser).
    #[wasm_bindgen(js_name = setEdgeAdmission)]
    pub fn set_edge_admission(&mut self, endpoint: &str) {
        self.edge_endpoint = Some(endpoint.to_string());
    }

    /// The session window granted to the peer, in bytes (64 KiB to 16 MiB).
    #[wasm_bindgen(js_name = setWindow)]
    pub fn set_window(&mut self, bytes: f64) {
        self.window = bytes.max(0.0) as usize;
    }

    /// Streams open at the same time.
    #[wasm_bindgen(js_name = setMaxStreams)]
    pub fn set_max_streams(&mut self, n: u32) {
        self.max_streams = n.max(1) as usize;
    }

    /// Replace the session after this many bytes or seconds. Can only be lowered below the
    /// profile values (1 GiB, 1 hour).
    #[wasm_bindgen(js_name = setRekey)]
    pub fn set_rekey(&mut self, max_bytes: f64, max_age_secs: f64) {
        self.rekey_bytes = (max_bytes.max(1.0) as u64).min(RekeyPolicy::DEFAULT.max_bytes);
        self.rekey_age_secs = (max_age_secs.max(1.0) as u64).min(RekeyPolicy::DEFAULT.max_age.as_secs());
    }
}

impl Default for WrapSessionOptions {
    fn default() -> Self {
        Self::new()
    }
}

/// One session on a ct-wrap channel. JavaScript moves the bytes; see `ct-wrap.js`.
#[wasm_bindgen]
pub struct WrapSession {
    inner: Session,
}

#[wasm_bindgen]
impl WrapSession {
    /// Verify descriptor and grant and build the first bytes for the socket.
    /// `now_secs` is the wall clock (unix seconds), `now_ms` a monotonic clock.
    pub fn start(
        identity: &WrapIdentity,
        channel: &[u8],
        descriptor: &[u8],
        grant: &[u8],
        options: &WrapSessionOptions,
        now_secs: f64,
        now_ms: f64,
    ) -> Result<WrapSession, JsError> {
        let mut config =
            SessionConfig::new(ChannelId(array32(channel, "channel")?), descriptor.to_vec(), grant.to_vec(), now_secs as u64);
        config.max_grant_lifetime = options.max_grant_lifetime;
        config.require_peer_grant = options.require_peer_grant;
        config.window = options.window;
        config.max_streams = options.max_streams;
        config.rekey =
            RekeyPolicy { max_bytes: options.rekey_bytes, max_age: std::time::Duration::from_secs(options.rekey_age_secs) };
        if let Some(endpoint) = &options.edge_endpoint {
            config.admission = Admission::Edge { endpoint: endpoint.clone() };
        }
        Session::start(&identity.inner, config, &mut rand::rngs::OsRng, now_ms as u64)
            .map(|inner| WrapSession { inner })
            .map_err(session_error)
    }

    /// Bytes to send on the socket. Call after every other call.
    #[wasm_bindgen(js_name = takeOutgoing)]
    pub fn take_outgoing(&mut self) -> Vec<u8> {
        self.inner.take_outgoing()
    }

    /// Feed bytes from the socket.
    #[wasm_bindgen(js_name = onBytes)]
    pub fn on_bytes(&mut self, data: &[u8], now_ms: f64) -> Result<(), JsError> {
        self.inner.on_bytes(data, now_ms as u64).map_err(session_error)
    }

    /// Run the timers; call every 50 ms while the session lives.
    #[wasm_bindgen(js_name = onTick)]
    pub fn on_tick(&mut self, now_ms: f64) -> Result<(), JsError> {
        self.inner.on_tick(now_ms as u64).map_err(session_error)
    }

    /// The socket closed: returns `code: text` for what that means in the current phase.
    #[wasm_bindgen(js_name = onClose)]
    pub fn on_close(&mut self) -> String {
        let e = self.inner.on_close();
        format!("{}: {e}", e.code())
    }

    /// True once the handshake is complete.
    #[wasm_bindgen(js_name = isEstablished)]
    pub fn is_established(&self) -> bool {
        self.inner.is_established()
    }

    /// True once streams can be opened (handshake complete and the peer's forward HELLO seen).
    #[wasm_bindgen(js_name = isReady)]
    pub fn is_ready(&mut self) -> bool {
        self.inner.mux().is_some_and(|m| m.is_ready())
    }

    /// The handshake hash (32 bytes), equal on both ends; empty before the handshake.
    #[wasm_bindgen(js_name = handshakeHash)]
    pub fn handshake_hash(&self) -> Vec<u8> {
        self.inner.handshake_hash().map(|h| h.to_vec()).unwrap_or_default()
    }

    /// When the member's grant expires (unix seconds).
    #[wasm_bindgen(js_name = grantExpiresAt)]
    pub fn grant_expires_at(&self) -> f64 {
        self.inner.grant_expires_at() as f64
    }

    /// True if the session should be replaced by a fresh one (rekey by rebuild).
    #[wasm_bindgen(js_name = mustRebuild)]
    pub fn must_rebuild(&self, now_ms: f64) -> bool {
        self.inner.must_rebuild(now_ms as u64)
    }

    /// Number of streams that are not finished.
    #[wasm_bindgen(js_name = openStreams)]
    pub fn open_streams(&mut self) -> u32 {
        self.inner.mux().map(|m| m.open_streams() as u32).unwrap_or(0)
    }

    fn with_mux<T>(&mut self, f: impl FnOnce(&mut super::mux::Mux) -> Result<T, super::mux::MuxError>) -> Result<T, JsError> {
        let mux = self.inner.mux().ok_or_else(|| coded("not_established", "the session is not established"))?;
        f(mux).map_err(|e| {
            let code = match e {
                super::mux::MuxError::NotReady => "not_ready",
                super::mux::MuxError::TooManyStreams => "too_many_streams",
                super::mux::MuxError::NoSuchStream => "no_such_stream",
                super::mux::MuxError::IdsExhausted => "ids_exhausted",
                _ => "forward_error",
            };
            coded(code, e)
        })
    }

    /// Open a forward stream to `target`; returns its id.
    pub fn open(&mut self, target: &str) -> Result<u32, JsError> {
        self.with_mux(|m| m.open(target))
    }

    /// Queue bytes on a stream. Returns true if the stream is congested (wait for `writable`).
    pub fn write(&mut self, id: u32, data: &[u8]) -> Result<bool, JsError> {
        self.with_mux(|m| m.write(id, data))
    }

    /// Half-close a stream after everything queued has been sent.
    pub fn finish(&mut self, id: u32) -> Result<(), JsError> {
        self.with_mux(|m| m.finish(id))
    }

    /// Reset a stream.
    pub fn reset(&mut self, id: u32) {
        if let Some(m) = self.inner.mux() {
            m.reset(id);
        }
    }

    /// The application took `n` bytes of a stream's data; returns credit to the peer.
    pub fn consumed(&mut self, id: u32, n: u32) {
        if let Some(m) = self.inner.mux() {
            m.consumed(id, n as usize);
        }
    }

    /// Stream events since the last call: `{type: "data", id, data}`, `{type: "end", id}`,
    /// `{type: "reset", id, reason}`, `{type: "writable", id}`.
    #[wasm_bindgen(js_name = takeEvents)]
    pub fn take_events(&mut self) -> Array {
        let out = Array::new();
        let Some(m) = self.inner.mux() else { return out };
        for event in m.take_events() {
            let o = Object::new();
            match event {
                MuxEvent::Data { id, payload } => {
                    set(&o, "type", "data");
                    set(&o, "id", id);
                    set(&o, "data", bytes(&payload));
                }
                MuxEvent::End { id } => {
                    set(&o, "type", "end");
                    set(&o, "id", id);
                }
                MuxEvent::Reset { id, reason } => {
                    set(&o, "type", "reset");
                    set(&o, "id", id);
                    set(&o, "reason", reason);
                }
                MuxEvent::Writable { id } => {
                    set(&o, "type", "writable");
                    set(&o, "id", id);
                }
            }
            out.push(&o);
        }
        out
    }
}

/// Serialize an HTTP/1.1 request head. `headers` is a flat list `[name, value, name, value,
/// ...]`; `body_len` is the body length or a negative number for "no body".
#[wasm_bindgen(js_name = wrapHttpRequestHead)]
pub fn wrap_http_request_head(
    method: &str,
    target: &str,
    host: &str,
    headers: Vec<String>,
    body_len: f64,
) -> Result<Vec<u8>, JsError> {
    if headers.len() % 2 != 0 {
        return Err(coded("bad_argument", "headers must be name/value pairs"));
    }
    let pairs: Vec<(String, String)> = headers.chunks(2).map(|p| (p[0].clone(), p[1].clone())).collect();
    let body_len = (body_len >= 0.0).then_some(body_len as u64);
    encode_request_head(method, target, host, &pairs, body_len).map_err(|e| coded("bad_request", e))
}

/// Incremental HTTP/1.1 response parser.
#[wasm_bindgen]
pub struct WrapHttpResponse {
    inner: ResponseParser,
}

fn http_events(events: Vec<HttpEvent>) -> Array {
    let out = Array::new();
    for event in events {
        let o = Object::new();
        match event {
            HttpEvent::Head(head) => {
                set(&o, "type", "head");
                set(&o, "status", head.status);
                set(&o, "reason", head.reason);
                set(&o, "hasBody", head.has_body);
                let headers = Array::new();
                for (name, value) in head.headers {
                    headers.push(&Array::of2(&JsValue::from_str(&name), &JsValue::from_str(&value)));
                }
                set(&o, "headers", headers);
            }
            HttpEvent::Body(data) => {
                set(&o, "type", "body");
                set(&o, "data", bytes(&data));
            }
            HttpEvent::End => set(&o, "type", "end"),
        }
        out.push(&o);
    }
    out
}

#[wasm_bindgen]
impl WrapHttpResponse {
    /// `head_request`: the request was a HEAD.
    #[wasm_bindgen(constructor)]
    pub fn new(head_request: bool) -> WrapHttpResponse {
        WrapHttpResponse { inner: ResponseParser::new(head_request) }
    }

    /// Feed bytes of the stream; returns `{type: "head", status, reason, headers, hasBody}`,
    /// `{type: "body", data}` and `{type: "end"}` in order.
    pub fn feed(&mut self, data: &[u8]) -> Result<Array, JsError> {
        self.inner.feed(data).map(http_events).map_err(|e| coded("bad_response", e))
    }

    /// The stream ended.
    pub fn eof(&mut self) -> Result<Array, JsError> {
        self.inner.on_eof().map(http_events).map_err(|e| coded("bad_response", e))
    }

    /// True once the response is complete.
    #[wasm_bindgen(js_name = isDone)]
    pub fn is_done(&self) -> bool {
        self.inner.is_done()
    }
}

/// The service worker's cookie jar.
#[wasm_bindgen]
pub struct WrapCookieJar {
    inner: CookieJar,
}

fn site(code: u8) -> Site {
    match code {
        0 => Site::Same,
        1 => Site::CrossSafeNavigation,
        _ => Site::Cross,
    }
}

#[wasm_bindgen]
impl WrapCookieJar {
    /// The jar of the origin with host `host`; `secure_origin` for https.
    #[wasm_bindgen(constructor)]
    pub fn new(host: &str, secure_origin: bool) -> WrapCookieJar {
        WrapCookieJar { inner: CookieJar::new(host, secure_origin) }
    }

    /// Take one `Set-Cookie` value of a response to a request for `request_path`.
    pub fn set(&mut self, header: &str, request_path: &str, now_secs: f64) -> bool {
        self.inner.set(header, request_path, now_secs as u64)
    }

    /// Take a cookie a page wrote to `document.cookie`.
    #[wasm_bindgen(js_name = setFromScript)]
    pub fn set_from_script(&mut self, cookie: &str, page_path: &str, now_secs: f64) -> bool {
        self.inner.set_from_script(cookie, page_path, now_secs as u64)
    }

    /// The `Cookie` header for a request. `site`: 0 same-site, 1 cross-site safe top-level
    /// navigation, 2 any other cross-site request.
    pub fn header(&self, request_path: &str, site_code: u8, now_secs: f64) -> Option<String> {
        self.inner.header(request_path, site(site_code), now_secs as u64)
    }

    /// The cookies a page script may see: `{name, value, domain, path, expires, secure,
    /// sameSite}` (expires in unix seconds, 0 for a session cookie).
    #[wasm_bindgen(js_name = scriptVisible)]
    pub fn script_visible(&self, now_secs: f64) -> Array {
        let out = Array::new();
        for c in self.inner.script_visible(now_secs as u64) {
            let o = Object::new();
            set(&o, "name", c.name.as_str());
            set(&o, "value", c.value.as_str());
            set(&o, "domain", if c.host_only { JsValue::NULL } else { JsValue::from_str(&c.domain) });
            set(&o, "path", c.path.as_str());
            set(&o, "expires", c.expires.unwrap_or(0) as f64);
            set(&o, "secure", c.secure);
            set(
                &o,
                "sameSite",
                match c.same_site {
                    SameSite::None => "none",
                    SameSite::Lax => "lax",
                    SameSite::Strict => "strict",
                },
            );
            out.push(&o);
        }
        out
    }

    /// Serialize the jar for (encrypted) storage.
    pub fn export(&self, with_session: bool, now_secs: f64) -> Vec<u8> {
        self.inner.export(with_session, now_secs as u64)
    }

    /// Load an export; false if the bytes are not one.
    pub fn import(&mut self, data: &[u8], now_secs: f64) -> bool {
        self.inner.import(data, now_secs as u64)
    }

    /// Number of cookies.
    pub fn size(&self) -> u32 {
        self.inner.len() as u32
    }
}
