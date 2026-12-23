//! The browser entrance of an `expose` (`expose --web`).
//!
//! A browser needs no installation to be a member of a channel: the provider's agent delivers
//! the code that makes it one. This module is the provider's side of that:
//!
//! - an HTTP listener that delivers the shell ([`ct_wrap_shell::Delivery`]: page, service
//!   worker, SDK, wasm module, each checked against the bundle's manifest, the manifest
//!   against a pinned signature key if one is configured) and never anything of the
//!   application;
//! - the shell's four provider calls below `/.ct-wrap/`: the channel descriptor, a signed
//!   invitation, the redemption of an invite code, and the tunnel socket;
//! - the far end of that socket: the same `ct-e2e/1` responder a native member meets
//!   ([`ct_common::ctwrap::e2e::e2e_respond`]), with the same order -- rate limit, handshake,
//!   grant, revocation, key confirmation -- and only then a forward engine.
//!
//! ## What a browser may reach
//!
//! One thing: the channel's service `web`. The browser's mux speaks the wire of the classic
//! channel forward (three frames and credit flow control); the engine behind the session is
//! that forward's accept engine, with an allow list of exactly the addresses the service
//! resolved to under this channel's target policy. [`bridge`] stands between the two and
//! turns the names a browser uses into what the engine takes: `web` becomes that address,
//! `ct-wrap:grant` is answered here, everything else is refused here.
//!
//! ## Grants of a browser
//!
//! A browser stores its keys where a page script of the application's origin could reach
//! them, so what it holds is short-lived ([`WebConfig::grant_secs`]). The redemption of an
//! invite code makes the member (journal, as for `wrap`) and answers with a short grant; the
//! browser asks for the next one over its session (`ct-wrap:grant`) before that one expires.
//! Every such grant is recorded under the member, and `expose revoke` revokes the member:
//! all of them at once ([`super::state::Journal`]). Membership ends when the invitation said.
//!
//! ## Kill switch
//!
//! `expose web <name> off` creates `web.off` in the channel's directory. From the next
//! request on every answer tells browsers to delete their keys and unregister the worker,
//! the provider calls are refused, and every browser session is ended. `on` removes it.

use std::collections::{HashMap, HashSet};
use std::convert::Infallible;
use std::net::{IpAddr, SocketAddr};
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::body::Body;
use axum::extract::ws::{Message, WebSocket, WebSocketUpgrade};
use axum::extract::FromRequestParts;
use axum::http::{header, HeaderMap, Request, Response, StatusCode};
use axum::response::IntoResponse;
use ct_common::ctwrap::e2e::{e2e_respond, Admission, Authorized, E2eError, SUITE_NAME};
use ct_common::ctwrap::grant::{authorize_handshake_peer, SignedChannelGrantV2};
use ct_common::ctwrap::hybrid_sig::HybridPublicKey;
use ct_wrap_shell::keyhost::{place_of, Place, PlaceError};
use ct_wrap_shell::{is_navigation, provider_headers, Bundle, Delivery, Outcome, ProviderCall, Req, Settings, Trust, MAX_PROVIDER_BODY};
use futures_util::{SinkExt, StreamExt};
use rand::rngs::OsRng;
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt};
use tokio::sync::{mpsc, watch};
use tokio::time::Instant;

use super::plane::{RenewRefusal, Shared};
use super::policy::{resolve_checked, ServiceTarget};
use super::session::{refused, source_key, stopped, HOP_KEY_EXCHANGE};
use super::state::{WebConfig, WEB_SERVICE};
use crate::channel_run::forward_stream::forward_accept_local_with;
use crate::channel_run::forward_wire::Frame;
use crate::codec::{hex_encode, now_unix};
use crate::events;
use crate::task_guard::TaskGuard;

/// The stream target a browser asks for a fresh grant with.
pub const GRANT_TARGET: &str = "ct-wrap:grant";
/// File in the channel's directory that switches the browser entrance off.
pub const KILL_FILE: &str = "web.off";

/// Connections the entrance serves at once. Each is a request or one tunnel socket.
const MAX_CONNECTIONS: usize = 2048;
const HEADER_READ_TIMEOUT: Duration = Duration::from_secs(10);
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(20);
/// Largest message of the tunnel socket. A browser sends Noise records (at most 64 KiB each),
/// one or a few per message.
const MAX_SOCKET_MESSAGE: usize = 1 << 20;
/// Bytes between the socket and the session that may wait in memory, per direction.
const SOCKET_BUFFER: usize = 1 << 18;
/// The part of the session window a browser grants that is kept for answers of this module
/// (grants): the engine is told a window smaller by this much, so that an answer written
/// between its frames never puts more on the wire than the browser allowed.
const WINDOW_RESERVE: u32 = 16 * 1024;
/// A browser's window must leave the engine at least its own minimum (four chunks of 16 KiB).
const ENGINE_WINDOW_MIN: u32 = 64 * 1024;

/// Why the entrance cannot start.
#[derive(Debug)]
pub enum WebError {
    /// The bundle, or its signature key, does not verify or cannot be read.
    Bundle(String),
    /// A file of the configuration (certificate, key) is unusable.
    Config(String),
}

impl std::fmt::Display for WebError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            WebError::Bundle(why) => write!(f, "bundle refused: {why}"),
            WebError::Config(why) => f.write_str(why),
        }
    }
}

/// Load and verify the shell bundle of `web`. Called before anything is bound: a bundle that
/// does not verify is delivered to nobody.
pub fn load_bundle(web: &WebConfig) -> Result<Bundle, WebError> {
    let dir = web.bundle_dir().map_err(WebError::Bundle)?;
    let pinned = match &web.signed_by {
        Some(path) => {
            let bytes = std::fs::read(path).map_err(|e| WebError::Bundle(format!("signature key {path}: {e}")))?;
            Some(HybridPublicKey::decode(&bytes).map_err(|_| WebError::Bundle(format!("signature key {path}: not a hybrid public key")))?)
        }
        None => None,
    };
    let trust = match &pinned {
        Some(key) => Trust::Signed(key),
        None => Trust::Manifest,
    };
    Bundle::load(&dir, trust).map_err(|e| WebError::Bundle(format!("{}: {e}", dir.display())))
}

fn pem_blocks(text: &str, label: &str) -> Vec<Vec<u8>> {
    use base64::Engine;
    let (begin, end) = (format!("-----BEGIN {label}-----"), format!("-----END {label}-----"));
    let mut out = Vec::new();
    let mut rest = text;
    while let Some((_, after)) = rest.split_once(&begin) {
        let Some((body, tail)) = after.split_once(&end) else { break };
        let compact: String = body.chars().filter(|c| !c.is_whitespace()).collect();
        if let Ok(der) = base64::engine::general_purpose::STANDARD.decode(compact) {
            out.push(der);
        }
        rest = tail;
    }
    out
}

/// The TLS side of the listener, if the configuration has a certificate: TLS 1.3, one key
/// exchange group (X25519MLKEM768), HTTP/1.1.
fn tls_acceptor(web: &WebConfig) -> Result<Option<tokio_rustls::TlsAcceptor>, WebError> {
    let (Some(cert_path), Some(key_path)) = (&web.tls_cert, &web.tls_key) else { return Ok(None) };
    let read = |path: &str| std::fs::read_to_string(path).map_err(|e| WebError::Config(format!("web: {path}: {e}")));
    let chain: Vec<rustls::pki_types::CertificateDer<'static>> =
        pem_blocks(&read(cert_path)?, "CERTIFICATE").into_iter().map(Into::into).collect();
    if chain.is_empty() {
        return Err(WebError::Config(format!("web: {cert_path}: no certificate in this PEM file")));
    }
    let key = pem_blocks(&read(key_path)?, "PRIVATE KEY")
        .into_iter()
        .next()
        .ok_or_else(|| WebError::Config(format!("web: {key_path}: no PKCS#8 private key (BEGIN PRIVATE KEY) in this PEM file")))?;
    let key = rustls::pki_types::PrivateKeyDer::Pkcs8(rustls::pki_types::PrivatePkcs8KeyDer::from(key));
    // The provider lock (gate G10): this module builds no TLS configuration of its own. The
    // one for a listener that requires the hybrid group comes from ct-common.
    let config = ct_common::tls_provider::tls_server_config_hybrid_required(chain, key, &[b"http/1.1"])
        .map_err(|e| WebError::Config(format!("web: certificate and key: {e}")))?;
    Ok(Some(tokio_rustls::TlsAcceptor::from(Arc::new(config))))
}

/// A running browser entrance.
pub struct WebRunning {
    /// The address it listens on.
    pub addr: SocketAddr,
    /// Whether the listener speaks TLS itself.
    pub tls: bool,
    /// Build id of the shell bundle it delivers.
    pub build: String,
    _task: TaskGuard<()>,
}

struct Web {
    shared: Arc<Shared>,
    config: WebConfig,
    on: Delivery,
    off: Delivery,
    target: ServiceTarget,
    /// Tunnel sockets up right now.
    sockets: AtomicU64,
}

impl Web {
    fn killed(&self) -> bool {
        killed(&self.shared.state.dir)
    }
}

/// Whether the browser entrance of the channel in `dir` is switched off.
pub fn killed(dir: &Path) -> bool {
    dir.join(KILL_FILE).exists()
}

/// Start the browser entrance of `shared`'s channel with a verified bundle. It runs until
/// `shutdown` turns true or the returned [`WebRunning`] is dropped.
pub async fn start(shared: Arc<Shared>, bundle: Bundle, shutdown: watch::Receiver<bool>) -> Result<WebRunning, WebError> {
    let config = shared.state.config.web.clone().ok_or_else(|| WebError::Config("no browser entrance is configured".to_string()))?;
    let target = shared
        .state
        .config
        .targets()
        .map_err(WebError::Config)?
        .into_iter()
        .find(|t| t.name == WEB_SERVICE)
        .ok_or_else(|| WebError::Config(format!("web: the channel has no service {WEB_SERVICE:?}")))?;
    let tls = tls_acceptor(&config)?;
    let settings = Settings {
        kill: false,
        script_cookies: config.script_cookies,
        host: config.host.clone(),
        max_body_bytes: config.max_body_bytes,
    };
    let build = bundle.build_id().to_string();
    // The operator's statement about the bundle: the browser checks it against the channel id
    // of its invite code (hybrid signature), so that the WebPKI certificate of this entrance
    // is not the only thing that says which code a member runs.
    let statement = ct_common::ctwrap::shell::sign_shell(&shared.state.operator, &shared.descriptor.channel_id(), bundle.manifest(), &mut OsRng)
        .map_err(|_| WebError::Bundle("the operator key cannot sign the shell statement".to_string()))?;
    let on = Delivery::new(bundle.clone(), settings.clone()).with_statement(statement);
    let off = Delivery::new(bundle, Settings { kill: true, ..settings });
    let listen: SocketAddr = config.listen.parse().map_err(|e| WebError::Config(format!("web listen: {e}")))?;
    let listener = tokio::net::TcpListener::bind(listen)
        .await
        .map_err(|e| WebError::Config(format!("browser entrance {listen}: {e}")))?;
    let addr = listener.local_addr().map_err(|e| WebError::Config(e.to_string()))?;
    let has_tls = tls.is_some();
    let web = Arc::new(Web { shared, config, on, off, target, sockets: AtomicU64::new(0) });
    let task = TaskGuard::spawn(accept_loop(web, listener, tls, shutdown));
    Ok(WebRunning { addr, tls: has_tls, build, _task: task })
}

async fn accept_loop(web: Arc<Web>, listener: tokio::net::TcpListener, tls: Option<tokio_rustls::TlsAcceptor>, mut shutdown: watch::Receiver<bool>) {
    let slots = Arc::new(tokio::sync::Semaphore::new(MAX_CONNECTIONS));
    // Owned here: when this task ends, every connection and every session behind it ends.
    let mut connections = tokio::task::JoinSet::new();
    loop {
        while connections.try_join_next().is_some() {}
        let accepted = tokio::select! {
            a = listener.accept() => a,
            _ = stopped(&mut shutdown) => return,
        };
        let (stream, peer) = match accepted {
            Ok(pair) => pair,
            Err(_) => {
                tokio::time::sleep(Duration::from_millis(50)).await;
                continue;
            }
        };
        let Ok(slot) = slots.clone().try_acquire_owned() else { continue };
        let (web, tls, shutdown) = (web.clone(), tls.clone(), shutdown.clone());
        connections.spawn(crate::task_guard::tracked(async move {
            let _slot = slot;
            let _ = stream.set_nodelay(true);
            match tls {
                Some(acceptor) => {
                    // Not a TLS 1.3 client with the hybrid group, or too slow: no answer.
                    if let Ok(Ok(stream)) = tokio::time::timeout(HEADER_READ_TIMEOUT, acceptor.accept(stream)).await {
                        serve_connection(web, stream, peer, shutdown).await;
                    }
                }
                None => serve_connection(web, stream, peer, shutdown).await,
            }
        }));
    }
}

async fn serve_connection<S>(web: Arc<Web>, stream: S, peer: SocketAddr, shutdown: watch::Receiver<bool>)
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let service = hyper::service::service_fn(move |request: Request<hyper::body::Incoming>| {
        let (web, shutdown) = (web.clone(), shutdown.clone());
        async move { Ok::<_, Infallible>(handle(web, peer, request.map(Body::new), shutdown).await) }
    });
    let connection = hyper::server::conn::http1::Builder::new()
        .timer(hyper_util::rt::TokioTimer::new())
        .header_read_timeout(HEADER_READ_TIMEOUT)
        .serve_connection(hyper_util::rt::TokioIo::new(stream), service)
        .with_upgrades();
    let _ = connection.await;
}

fn answer(status: u16, headers: &[(&'static str, String)], body: Vec<u8>) -> Response<Body> {
    let mut response = Response::builder().status(StatusCode::from_u16(status).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR));
    for (name, value) in headers {
        response = response.header(*name, value);
    }
    response.body(Body::from(body)).unwrap_or_else(|_| StatusCode::INTERNAL_SERVER_ERROR.into_response())
}

fn provider_answer(status: u16, body: impl Into<Vec<u8>>) -> Response<Body> {
    answer(status, &provider_headers(), body.into())
}

fn header(headers: &HeaderMap, name: header::HeaderName) -> Option<&str> {
    headers.get(name).and_then(|v| v.to_str().ok())
}

/// Whether a page of `origin` may have the tunnel socket: pages of the key origin and no other.
/// (The application's own host has no socket: it holds no key.)
fn origin_allowed(place: &Place, origin: Option<&str>) -> bool {
    origin.is_some_and(|origin| place.is_keys_origin(origin))
}

/// The answer to a request for a host this entrance does not serve (or cannot serve: no key
/// origin can be named for it).
fn misdirected(why: PlaceError) -> Response<Body> {
    let text = match why {
        PlaceError::NoHost => "ct-wrap: no Host header\n",
        PlaceError::NotServed => "ct-wrap: this host is not served here\n",
        PlaceError::NoKeyOrigin => {
            "ct-wrap: the browser entrance needs a host that has a key origin (app.example.org -> app-keys.example.org): an address or a single label has none. Name the application's host (--web-origin) or the key origin (--web-keys-host)\n"
        }
    };
    answer(421, &provider_headers(), text.as_bytes().to_vec())
}

/// Who the rate limit counts a tunnel socket against.
fn socket_source(config: &WebConfig, peer: SocketAddr, headers: &HeaderMap) -> IpAddr {
    if config.forwarded_for && peer.ip().is_loopback() {
        // The last entry is the one the terminator on this host wrote.
        let forwarded = headers
            .get("x-forwarded-for")
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.rsplit(',').next())
            .and_then(|last| last.trim().parse::<IpAddr>().ok());
        if let Some(ip) = forwarded {
            return ip;
        }
    }
    peer.ip()
}

async fn handle(web: Arc<Web>, peer: SocketAddr, request: Request<Body>, shutdown: watch::Receiver<bool>) -> Response<Body> {
    let (mut parts, body) = request.into_parts();
    let navigation = is_navigation(header(&parts.headers, header::ACCEPT), parts.headers.get("sec-fetch-mode").and_then(|v| v.to_str().ok()));
    let delivery = if web.killed() { &web.off } else { &web.on };
    let host = header(&parts.headers, header::HOST).map(str::to_string);
    let place = match place_of(&web.config.names(), host.as_deref()) {
        Ok(place) => place,
        Err(why) => return misdirected(why),
    };
    let if_none_match = header(&parts.headers, header::IF_NONE_MATCH).map(str::to_string);
    let req = Req { method: parts.method.as_str(), path: parts.uri.path(), navigation, if_none_match: if_none_match.as_deref() };
    let call = match delivery.respond(&place, &req) {
        // For HEAD the server sends the headers of this answer, its length among them, and no body.
        Outcome::Response(r) => return answer(r.status, &r.headers, r.body),
        Outcome::Provider(call) => call,
    };
    match call {
        ProviderCall::Channel => provider_answer(200, web.shared.descriptor.encode()),
        ProviderCall::Invitation { seed_commit } => {
            // A withdrawn invitation is as unknown as one that never existed.
            let shared = web.shared.clone();
            match tokio::task::spawn_blocking(move || shared.invitation(&seed_commit)).await {
                Ok(Some(bytes)) => provider_answer(200, bytes),
                _ => provider_answer(404, "unknown invitation"),
            }
        }
        ProviderCall::Redeem => {
            let Ok(body) = axum::body::to_bytes(body, MAX_PROVIDER_BODY).await else {
                return provider_answer(400, "bad request");
            };
            let (shared, lifetime) = (web.shared.clone(), web.config.grant_secs());
            let source = socket_source(&web.config, peer, &parts.headers);
            let redeemed = tokio::task::spawn_blocking(move || redeem(&shared, &body, lifetime, source)).await;
            match redeemed {
                Ok((status, body)) => provider_answer(status, body),
                Err(_) => provider_answer(500, "internal error"),
            }
        }
        ProviderCall::Socket => {
            if !origin_allowed(&place, header(&parts.headers, header::ORIGIN)) {
                return provider_answer(403, "foreign origin");
            }
            let source = socket_source(&web.config, peer, &parts.headers);
            match WebSocketUpgrade::from_request_parts(&mut parts, &()).await {
                Ok(upgrade) => upgrade
                    .max_message_size(MAX_SOCKET_MESSAGE)
                    .max_frame_size(MAX_SOCKET_MESSAGE)
                    .on_upgrade(move |socket| tunnel(web, socket, SocketAddr::new(source, peer.port()), shutdown)),
                Err(_) => provider_answer(400, "websocket expected"),
            }
        }
    }
}

/// The redemption of an invite code by a browser: the member comes into existence exactly as
/// for `wrap` (journal, one time), the answer is a short-lived grant for the same keys.
/// Statuses as the shell expects them: 200 with the grant, 403 for every refusal, 429 and 503
/// for "later".
fn redeem(shared: &Shared, body: &[u8], lifetime: u64, source: IpAddr) -> (u16, Vec<u8>) {
    let (status, answer) = shared.redeem_from(body, Some(source));
    match status {
        StatusCode::OK => {}
        StatusCode::TOO_MANY_REQUESTS | StatusCode::SERVICE_UNAVAILABLE => return (status.as_u16(), answer),
        _ => return (403, answer),
    }
    let Ok(member) = SignedChannelGrantV2::decode(&answer) else {
        return (500, b"internal error".to_vec());
    };
    match shared.member_grant(&member, lifetime) {
        Ok(grant) => (200, grant),
        Err(RenewRefusal::Unavailable) => (503, b"journal unavailable".to_vec()),
        Err(_) => (403, b"membership ended".to_vec()),
    }
}

/// One tunnel socket: the WebSocket as a byte stream, then the session.
async fn tunnel(web: Arc<Web>, socket: WebSocket, source: SocketAddr, shutdown: watch::Receiver<bool>) {
    let (mut socket_tx, mut socket_rx) = socket.split();
    let (near, far) = tokio::io::duplex(SOCKET_BUFFER);
    let (mut far_rd, mut far_wr) = tokio::io::split(far);
    let inbound = TaskGuard::spawn(async move {
        while let Some(Ok(message)) = socket_rx.next().await {
            match message {
                Message::Binary(bytes) => {
                    if far_wr.write_all(&bytes).await.is_err() {
                        break;
                    }
                }
                Message::Close(_) => break,
                // Text is not part of the protocol; pings are answered by the socket itself.
                Message::Text(_) => break,
                _ => {}
            }
        }
        let _ = far_wr.shutdown().await;
    });
    let outbound = tokio::spawn(crate::task_guard::tracked(async move {
        use tokio::io::AsyncReadExt;
        let mut buf = vec![0u8; 64 * 1024];
        loop {
            match far_rd.read(&mut buf).await {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    if socket_tx.send(Message::Binary(buf[..n].to_vec())).await.is_err() {
                        break;
                    }
                }
            }
        }
        let _ = socket_tx.close().await;
    }));
    web.sockets.fetch_add(1, Ordering::Relaxed);
    session(&web, near, source, shutdown).await;
    web.sockets.fetch_sub(1, Ordering::Relaxed);
    // The session dropped its side: what it wrote last (a refusal, typically) still goes out,
    // then the socket is closed. A browser that does not read holds this for two seconds.
    let mut outbound = outbound;
    if tokio::time::timeout(Duration::from_secs(2), &mut outbound).await.is_err() {
        outbound.abort();
    }
    drop(inbound);
}

/// One session of a browser, from the first byte of the handshake to its end. The same steps
/// in the same order as `session::serve_session`; what differs is the engine behind it.
async fn session(web: &Arc<Web>, carrier: tokio::io::DuplexStream, source: SocketAddr, mut shutdown: watch::Receiver<bool>) {
    let shared = &web.shared;
    let channel = hex_encode(&shared.channel.0[..8]);
    let (mut rd, mut wr) = tokio::io::split(carrier);
    let handshake = async {
        let mut member: Option<SignedChannelGrantV2> = None;
        let mut why: Option<String> = None;
        let own = shared.own_grant();
        let result = e2e_respond(
            &mut wr,
            &mut rd,
            &shared.channel,
            &shared.state.noise_private,
            &shared.state.mlkem,
            Admission::new(&shared.gate, source_key(source)),
            |peer_static, payload| match authorize_handshake_peer(&shared.descriptor, payload, peer_static, now_unix()) {
                Ok(signed) if shared.is_revoked(&signed.digest()) => {
                    why = Some("grant revoked".to_string());
                    None
                }
                Ok(signed) => {
                    let peer_mlkem = signed.grant.holder_mlkem.clone();
                    member = Some(signed);
                    Some(Authorized { peer_mlkem, answer: own })
                }
                Err(e) => {
                    why = Some(format!("grant: {e}"));
                    None
                }
            },
            &mut OsRng,
        )
        .await;
        match (result, member) {
            (Ok(established), Some(member)) => Ok((established, member)),
            (Ok(_), None) => Err("no grant".to_string()),
            (Err(e), _) => Err(match (why, &e) {
                (Some(w), _) => w,
                (None, E2eError::PqRefused(r)) => format!("pq_refused: {}", r.label()),
                (None, e) => e.to_string(),
            }),
        }
    };
    let outcome = match tokio::time::timeout(HANDSHAKE_TIMEOUT, handshake).await {
        Ok(outcome) => outcome,
        Err(_) => Err("handshake timeout".to_string()),
    };
    let (established, member) = match outcome {
        Ok(parts) => parts,
        Err(reason) => {
            let _ = wr.shutdown().await;
            shared.counters.refused.fetch_add(1, Ordering::Relaxed);
            refused("expose", &channel, Some(source), &reason);
            return;
        }
    };
    if web.killed() {
        let _ = wr.shutdown().await;
        return;
    }
    let digest = member.digest();
    let expires_at = member.grant.base.expires_at;
    let holder = hex_encode(&member.grant.base.holder[..8]);
    shared.counters.established.fetch_add(1, Ordering::Relaxed);
    shared.counters.sessions.fetch_add(1, Ordering::Relaxed);
    events::emit(
        events::PQ_E2E_ESTABLISHED,
        serde_json::json!({
            "side": "expose", "channel": channel, "member": holder, "suite": SUITE_NAME,
            "path": "web", "hop_key_exchange": if web.config.tls_cert.is_some() { HOP_KEY_EXCHANGE } else { "none (plain HTTP listener)" },
            // The value the shell's status page shows as "established, ...": both ends of
            // one session hold the same one.
            "handshake": hex_encode(&established.handshake_hash),
        }),
    );

    // The service, resolved under the channel's target policy now; the engine may dial
    // exactly these addresses for the life of this session.
    let policy = shared.state.config.policy();
    let addresses = resolve_checked(&web.target, policy).await.unwrap_or_default();
    let limits = shared.state.config.limits.limits().unwrap_or_default();
    let engine = forward_accept_local_with(
        Some(addresses.iter().map(SocketAddr::to_string).collect::<Vec<_>>().join(",")).filter(|a| !a.is_empty()),
        policy.allow_remote.then(|| "1".to_string()),
        limits.max_streams,
        limits.stream_idle.unwrap_or(Duration::from_secs(365 * 86_400)),
        true,
    );
    let (plain, bridged) = tokio::io::duplex(1 << 16);
    let ctx = BridgeCtx {
        shared: shared.clone(),
        member: Arc::new(member),
        holder: holder.clone(),
        lifetime: web.config.grant_secs(),
        dial: addresses.first().map(SocketAddr::to_string),
    };
    let bridge_task = TaskGuard::spawn(bridge(bridged, engine, ctx));
    let pump = ct_common::noise::noise_pump(established.transport, tokio::io::join(rd, wr), plain);
    tokio::pin!(pump);
    let mut revocations = shared.revocations.subscribe();
    let mut tick = tokio::time::interval(Duration::from_secs(1));
    let why: &str = loop {
        tokio::select! {
            _ = &mut pump => break "closed",
            _ = revocations.changed() => {
                if shared.is_revoked(&digest) {
                    break "revoked";
                }
            }
            _ = tick.tick() => {
                if shared.is_revoked(&digest) {
                    break "revoked";
                }
                if now_unix() >= expires_at {
                    break "expired";
                }
                if web.killed() {
                    break "switched off";
                }
            }
            _ = stopped(&mut shutdown) => break "shutdown",
        }
    };
    // Dropping the bridge drops the engine: every connection to the application closes now.
    drop(bridge_task);
    shared.counters.sessions.fetch_sub(1, Ordering::Relaxed);
    if matches!(why, "revoked" | "expired") {
        shared.counters.revoked.fetch_add(1, Ordering::Relaxed);
        refused("expose", &channel, Some(source), &format!("session ended: grant {why}"));
    }
    eprintln!("ct-agent expose: browser session of member {holder} ended ({why})");
}

// ---- between the browser's mux and the forward engine ---------------------------------

struct BridgeCtx {
    shared: Arc<Shared>,
    /// The grant the session was opened with.
    member: Arc<SignedChannelGrantV2>,
    holder: String,
    lifetime: u64,
    /// The address `web` stands for, if the service resolved.
    dial: Option<String>,
}

/// One forwarded stream, for the audit record.
struct Audited {
    started: Instant,
    to_member: u64,
    from_member: u64,
    up_done: bool,
    down_done: bool,
}

fn control(payload: Vec<u8>) -> Frame {
    Frame::Data { id: 0, payload }
}

fn be32(bytes: &[u8]) -> u32 {
    u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]])
}

struct Streams {
    shared: Arc<Shared>,
    holder: String,
    open: Mutex<HashMap<u32, Audited>>,
}

impl Streams {
    fn with<R>(&self, f: impl FnOnce(&mut HashMap<u32, Audited>) -> R) -> R {
        f(&mut self.open.lock().unwrap_or_else(std::sync::PoisonError::into_inner))
    }

    fn opened(&self, id: u32) {
        self.shared.stats.streams_total.fetch_add(1, Ordering::Relaxed);
        self.shared.stats.streams_open.fetch_add(1, Ordering::Relaxed);
        self.with(|open| open.insert(id, Audited { started: Instant::now(), to_member: 0, from_member: 0, up_done: false, down_done: false }));
    }

    fn record(&self, end: &str, s: &Audited) {
        self.shared.stats.streams_open.fetch_sub(1, Ordering::Relaxed);
        events::emit(
            events::WRAP_STREAM,
            serde_json::json!({
                "member": self.holder, "service": WEB_SERVICE, "proto": "tcp", "end": end,
                "bytes_to_member": s.to_member, "bytes_from_member": s.from_member,
                "ms": s.started.elapsed().as_millis() as u64,
            }),
        );
    }

    /// A frame of stream `id` passed, in the direction `up` (from the member) or down.
    fn passed(&self, up: bool, frame: &Frame) {
        let ended = self.with(|open| {
            let (id, bytes, close) = match frame {
                Frame::Data { id, payload } => (*id, payload.len() as u64, None),
                Frame::Close { id, reason } => (*id, 0, Some(reason.is_some())),
                Frame::Open { .. } => return None,
            };
            let s = open.get_mut(&id)?;
            if up {
                s.from_member += bytes;
                self.shared.stats.bytes_in.fetch_add(bytes, Ordering::Relaxed);
            } else {
                s.to_member += bytes;
                self.shared.stats.bytes_out.fetch_add(bytes, Ordering::Relaxed);
            }
            match close {
                None => return None,
                Some(true) => return open.remove(&id).map(|s| (if up { "reset by member" } else { "reset" }, s)),
                Some(false) if up => s.up_done = true,
                Some(false) => s.down_done = true,
            }
            if s.up_done && s.down_done {
                return open.remove(&id).map(|s| ("closed", s));
            }
            None
        });
        if let Some((end, s)) = ended {
            self.record(end, &s);
        }
    }
}

impl Drop for Streams {
    fn drop(&mut self) {
        let left: Vec<Audited> = self.with(|open| open.drain().map(|(_, s)| s).collect());
        for s in left {
            self.record("session ended", &s);
        }
    }
}

/// Carry frames between the session's plaintext (`member`) and the forward accept engine
/// (`engine`), translating on the way. From the member:
///
/// - `Open web`: the target becomes the address the service resolved to; the engine's allow
///   list holds nothing else.
/// - `Open ct-wrap:grant`: answered here with a fresh grant for the session's member and a
///   close, or with a reset if membership has ended. The engine never sees the stream.
/// - `Open` of anything else: reset here. The engine never sees it.
/// - the member's HELLO: the session window in it is passed on smaller by
///   [`WINDOW_RESERVE`]; a grant written here uses that part, and the member's
///   acknowledgements for it are kept from the engine, so the engine's account of the window
///   stays exact.
///
/// From the engine everything passes unchanged; answers of this module go between its frames.
async fn bridge<M, E>(member: M, engine: E, ctx: BridgeCtx)
where
    M: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    E: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let (mut member_rd, mut member_wr) = tokio::io::split(member);
    let (mut engine_rd, mut engine_wr) = tokio::io::split(engine);
    let streams = Arc::new(Streams { shared: ctx.shared.clone(), holder: ctx.holder.clone(), open: Mutex::new(HashMap::new()) });
    // Answers of this module on their way to the member.
    let (inject, mut injected) = mpsc::channel::<Frame>(16);
    // Bytes of such answers the member has not acknowledged on the session window yet.
    let owed = Arc::new(AtomicU64::new(0));

    let down_streams = streams.clone();
    let down = async move {
        // Frames are read in a task of their own: a read that lost a `select!` would have
        // consumed part of a frame.
        let (frames_tx, mut frames) = mpsc::channel::<Frame>(8);
        let _reader = TaskGuard::spawn(async move {
            while let Ok(frame) = Frame::read(&mut engine_rd).await {
                if frames_tx.send(frame).await.is_err() {
                    break;
                }
            }
        });
        loop {
            let frame = tokio::select! {
                f = frames.recv() => match f { Some(f) => f, None => break },
                f = injected.recv() => match f { Some(f) => f, None => break },
            };
            down_streams.passed(false, &frame);
            if frame.write(&mut member_wr).await.is_err() {
                break;
            }
        }
        let _ = member_wr.shutdown().await;
    };

    let up = async move {
        // FC_ON travels right before its Open; it is held until the Open says whose it is.
        let mut held: Option<(u32, Frame)> = None;
        // Streams answered here. Their later frames are not the engine's business -- except
        // data, which the engine acknowledges on the session window like any data it drops.
        let mut own: HashSet<u32> = HashSet::new();
        let mut reserve = false;
        let mut renewals = tokio::task::JoinSet::new();
        loop {
            while renewals.try_join_next().is_some() {}
            let Ok(frame) = Frame::read(&mut member_rd).await else { break };
            let forward = match frame {
                Frame::Data { id: 0, ref payload } => match payload.first() {
                    // HELLO v2 [1, "CFC", 2, window]
                    Some(1) if payload.len() == 9 && payload[4] >= 2 => {
                        let window = be32(&payload[5..9]);
                        reserve = window >= ENGINE_WINDOW_MIN + WINDOW_RESERVE;
                        let mut p = payload.clone();
                        if reserve {
                            p[5..9].copy_from_slice(&(window - WINDOW_RESERVE).to_be_bytes());
                        }
                        Some(control(p))
                    }
                    // WINDOW [2, id, bytes]
                    Some(2) if payload.len() == 9 && own.contains(&be32(&payload[1..5])) => None,
                    // FC_ON [3, id]
                    Some(3) if payload.len() == 5 => {
                        held = Some((be32(&payload[1..5]), frame));
                        None
                    }
                    // SWINDOW [4, bytes]: what is owed for answers written here stays here.
                    Some(4) if payload.len() == 5 => {
                        let acked = be32(&payload[1..5]) as u64;
                        let mut kept = 0;
                        let _ = owed.fetch_update(Ordering::Relaxed, Ordering::Relaxed, |o| {
                            kept = o.min(acked);
                            Some(o - kept)
                        });
                        let rest = (acked - kept) as u32;
                        (rest > 0).then(|| control([&[4u8][..], &rest.to_be_bytes()].concat()))
                    }
                    _ => Some(frame),
                },
                Frame::Open { id, ref target } => {
                    let fc_on = held.take().filter(|(of, _)| *of == id).map(|(_, f)| f);
                    let refusal = |reason: &str| Frame::Close { id, reason: Some(reason.to_string()) };
                    if target == GRANT_TARGET {
                        own.insert(id);
                        let grant_len = SignedChannelGrantV2::WIRE_LEN as u64;
                        // One answer has to fit into what is left of the reserve.
                        let fits = reserve
                            && owed
                                .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |o| (o + grant_len <= WINDOW_RESERVE as u64).then_some(o + grant_len))
                                .is_ok();
                        if !fits {
                            let _ = inject.send(refusal("busy")).await;
                        } else {
                            let (shared, shown, lifetime, inject, owed) = (ctx.shared.clone(), ctx.member.clone(), ctx.lifetime, inject.clone(), owed.clone());
                            renewals.spawn(crate::task_guard::tracked(async move {
                                let issued = tokio::task::spawn_blocking(move || shared.member_grant(&shown, lifetime)).await;
                                match issued {
                                    Ok(Ok(grant)) if grant.len() as u64 == grant_len => {
                                        let _ = inject.send(Frame::Data { id, payload: grant }).await;
                                        let _ = inject.send(Frame::Close { id, reason: None }).await;
                                    }
                                    other => {
                                        owed.fetch_sub(grant_len, Ordering::Relaxed);
                                        let reason = match other {
                                            Ok(Err(RenewRefusal::Unavailable)) | Err(_) | Ok(Ok(_)) => "unavailable",
                                            Ok(Err(_)) => "membership ended",
                                        };
                                        let _ = inject.send(Frame::Close { id, reason: Some(reason.to_string()) }).await;
                                    }
                                }
                            }));
                        }
                        None
                    } else if target != WEB_SERVICE {
                        own.insert(id);
                        ctx.shared.stats.streams_refused.fetch_add(1, Ordering::Relaxed);
                        let _ = inject.send(refusal("unknown service")).await;
                        None
                    } else if ctx.shared.observe {
                        own.insert(id);
                        ctx.shared.stats.streams_refused.fetch_add(1, Ordering::Relaxed);
                        let _ = inject.send(refusal("the provider is in observe mode")).await;
                        None
                    } else if let Some(address) = &ctx.dial {
                        if let Some(fc_on) = fc_on {
                            if fc_on.write(&mut engine_wr).await.is_err() {
                                break;
                            }
                        }
                        streams.opened(id);
                        Some(Frame::Open { id, target: address.clone() })
                    } else {
                        own.insert(id);
                        ctx.shared.stats.streams_refused.fetch_add(1, Ordering::Relaxed);
                        let _ = inject.send(refusal("service unreachable")).await;
                        None
                    }
                }
                Frame::Close { id, .. } if own.contains(&id) => None,
                other => Some(other),
            };
            if let Some(frame) = forward {
                streams.passed(true, &frame);
                if frame.write(&mut engine_wr).await.is_err() {
                    break;
                }
            }
        }
        let _ = engine_wr.shutdown().await;
    };
    // Either direction ending ends the bridge: the session is over, or the engine is.
    tokio::select! {
        _ = down => {}
        _ = up => {}
    }
}

#[cfg(test)]
mod tests;
