//! Agent → Edge transport (ADR-0004).
//!
//! The Agent dials outbound (no inbound ports). QUIC/UDP-443 is primary; when
//! outbound UDP is blocked it falls back to HTTP/2 over TCP/443.
//!
//! This module holds the transport-selection decision, the QUIC dialer, the
//! TLS-TCP fallback register primitives and the direct-TCP listener; the
//! fallback pool that drives them lives in `serve.rs`
//! (`run_agent_tcp_fallback_until_quic_recovers`).

use std::net::{Ipv4Addr, SocketAddr};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;

use std::path::Path;

use ct_common::RoutingToken;
use quinn::{Connection, Endpoint};
use rustls::client::ClientSessionStore;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;

type BoxError = Box<dyn std::error::Error + Send + Sync>;

/// Generate a self-signed cert/key for the Agent's direct-path listener.
fn self_signed() -> Result<(CertificateDer<'static>, PrivateKeyDer<'static>), BoxError> {
    let certified = rcgen::generate_simple_self_signed(vec!["localhost".to_string()])?;
    let cert = certified.cert.der().clone();
    let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(certified.key_pair.serialize_der()));
    Ok((cert, key))
}

/// Build the Agent's direct-path QUIC **server** endpoint bound to `addr`
/// (M11.3b) — a listener for direct Client connections that bypass the Edge
/// relay. Returns the endpoint and its self-signed cert (advertised to Clients
/// so they can trust the direct path).
pub fn build_direct_listener_at(
    addr: SocketAddr,
) -> Result<(Endpoint, CertificateDer<'static>), BoxError> {
    install_crypto_provider();
    let (cert, key) = self_signed()?;
    let server_config = ct_common::tls_provider::quic_server_config(vec![cert.clone()], key)?;
    let endpoint = Endpoint::server(server_config, addr)?;
    Ok((endpoint, cert))
}

/// The tunnel's own direct-path listener (`serve.rs`): like [`build_direct_listener`], but quinn is
/// told that one bi-stream per connection is all it will ever serve. With the defaults a peer
/// could open 100 streams and have quinn buffer data on each of them, against a connection
/// window that is practically unbounded -- per unauthenticated connection. One bidi stream, no
/// uni streams, and a connection window equal to the stream window (quinn's default, so the
/// served stream's throughput is unchanged) bound that to one stream window per connection.
pub fn build_tunnel_direct_listener() -> Result<(Endpoint, CertificateDer<'static>), BoxError> {
    install_crypto_provider();
    let (cert, key) = self_signed()?;
    let mut server_config = ct_common::tls_provider::quic_server_config(vec![cert.clone()], key)?;
    server_config.transport_config(std::sync::Arc::new(tunnel_direct_transport()));
    let endpoint = Endpoint::server(server_config, SocketAddr::from((Ipv4Addr::UNSPECIFIED, 0)))?;
    Ok((endpoint, cert))
}

fn tunnel_direct_transport() -> quinn::TransportConfig {
    const STREAM_WINDOW: u32 = 1_250_000; // quinn's default stream_receive_window
    let mut t = quinn::TransportConfig::default();
    t.max_concurrent_bidi_streams(1u32.into());
    t.max_concurrent_uni_streams(0u32.into());
    t.stream_receive_window(STREAM_WINDOW.into());
    t.receive_window(STREAM_WINDOW.into());
    t
}

/// Build the direct-path listener on `0.0.0.0:0` (reachable on the container's
/// bridge IP, ephemeral port).
pub fn build_direct_listener() -> Result<(Endpoint, CertificateDer<'static>), BoxError> {
    build_direct_listener_at(SocketAddr::from((Ipv4Addr::UNSPECIFIED, 0)))
}

/// The Agent-Fabric A2A channel **dialer** (#72/#100): a QUIC client endpoint that trusts any
/// responder transport cert (the real authentication is the Noise_IK session, not the QUIC
/// cert), with the #114 once-built client config and the #139 idle/keepalive bounds.
/// Phase-2 PR5: the verifier and the builder moved VERBATIM to ct_common's `channel_quic`
/// (their normative home now); re-exported here so every `transport::build_channel_dialer`
/// call site is unchanged. The cert-PINNED tunnel dialer below (`quic_client_config`,
/// `dial_quic`) is a different thing and stays in this crate.
pub use ct_common::channel_quic::build_channel_dialer;

/// #296/#104: ONE UDP socket that is both the accept-any channel dialer
/// ([`build_channel_dialer`]) and a self-signed direct listener. A reflexive address learned
/// THROUGH it (the edge's `'W'` echo, `channel_run::whoami_via`) is this listener's own NAT
/// mapping, so a peer that dials it reaches this socket. [`build_direct_listener`] binds a
/// second socket instead: whatever reflexive a member learned before (a throwaway `'W'` query,
/// the admission connection's `r=`) then names a port nothing listens on -- the #296 failure.
pub fn build_channel_endpoint() -> Result<(Endpoint, CertificateDer<'static>), BoxError> {
    let endpoint = build_channel_dialer()?;
    install_crypto_provider();
    let (cert, key) = self_signed()?;
    endpoint.set_server_config(Some(ct_common::tls_provider::quic_server_config(vec![cert.clone()], key)?));
    Ok((endpoint, cert))
}

/// Advertise the Agent's direct-path listener to the Edge (M11.4b-ii): send a
/// `'D'` message — `token(32) | addr_len(1) | addr | cert_len(2 BE) | cert` — so
/// Clients querying with `'P'` can discover and connect to it directly.
pub async fn advertise_direct_listener(
    conn: &Connection,
    token: &RoutingToken,
    addr: SocketAddr,
    cert: &CertificateDer<'_>,
) -> Result<(), BoxError> {
    let a = addr.to_string();
    let ab = a.as_bytes();
    let cb = cert.as_ref();
    let mut msg = Vec::with_capacity(1 + 32 + 1 + ab.len() + 2 + cb.len());
    msg.push(b'D');
    msg.extend_from_slice(&token.0);
    msg.push(ab.len() as u8);
    msg.extend_from_slice(ab);
    msg.extend_from_slice(&(cb.len() as u16).to_be_bytes());
    msg.extend_from_slice(cb);
    let ack = quic_control_exchange(conn, &msg, 8, "direct-listener advertisement", REGISTER_ACK_TIMEOUT).await?;
    if ack == b"OK" {
        Ok(())
    } else {
        Err("direct-listener advertisement rejected".into())
    }
}

/// Post-quantum hybrid key exchange (X25519MLKEM768, classical fallback unless
/// `CT_TLS_PQ_ONLY=1`): the policy lives in ct_common::tls_provider, shared with the edge.
pub(crate) fn install_crypto_provider() {
    ct_common::tls_provider::install_default();
}

/// #290: how many client configs each memo below keeps. A process dials one edge with a
/// handful of ALPN offers (tunnel `ct-edge`, channel `-ka`/legacy, boring `h2`, relay) and one
/// QUIC posture, so only a few entries are ever live; the bound only stops an endless stream
/// of distinct trust anchors from growing a memo forever. Past it the least recently used
/// entry goes, and what that costs is one full handshake -- the behaviour before #290.
const CLIENT_CONFIG_MEMO_CAP: usize = 64;

/// #290: a small least-recently-used memo of client configs.
///
/// Why configs are kept at all: rustls holds its TLS 1.3 session tickets in the
/// `ClientConfig` (`resumption`, one in-memory store per config). A config built per dial
/// never has a ticket to offer, so every redial to the same edge -- each `:443` re-park, each
/// TLS-TCP fallback re-registration, each QUIC reconnect -- paid a full handshake, and the
/// edge's JA4 counter saw no PSK offer in ~145k parked legs. Configs own no task and no
/// socket, so unlike a quinn `Endpoint` (runtime-bound, `channel_quic.rs` caches only its
/// config for that reason) they can be shared process-wide.
///
/// Why every key carries the trust anchor: a resumed handshake carries no certificate, so a
/// session is only as good as the anchor it was verified under. One config per anchor means
/// one session store per anchor; rustls on top refuses to resume under a different verifier.
/// The SNI is not part of any key -- it is chosen per dial, and the store is keyed by it.
struct ClientConfigMemo<K, V> {
    entries: std::sync::Mutex<Vec<(K, V)>>,
}

impl<K: PartialEq, V: Clone> ClientConfigMemo<K, V> {
    const fn new() -> Self {
        Self { entries: std::sync::Mutex::new(Vec::new()) }
    }

    /// The config kept for `key`, or the one `build` makes, which is kept from then on. A
    /// failed build is returned as is and keeps nothing. With `keep` false (the
    /// `CT_TLS_RESUMPTION` opt-out, [`tls_resumption_on`]) `build` runs on every call and the
    /// memo is neither read nor written: one config per dial, as before #290.
    fn get_or_build(&self, keep: bool, key: K, build: impl FnOnce() -> Result<V, BoxError>) -> Result<V, BoxError> {
        if !keep {
            return build();
        }
        let mut entries = self.entries.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(at) = entries.iter().position(|(k, _)| *k == key) {
            // The most recently used entry goes last, so the front is always the one to evict.
            let hit = entries.remove(at);
            let config = hit.1.clone();
            entries.push(hit);
            return Ok(config);
        }
        let config = build()?;
        if entries.len() >= CLIENT_CONFIG_MEMO_CAP {
            entries.remove(0);
        }
        entries.push((key, config.clone()));
        Ok(config)
    }
}

/// #290: SHA-256 of a trust anchor's DER, the part of every memo key that keeps sessions from
/// crossing anchors.
fn anchor_digest(anchor: &CertificateDer<'_>) -> [u8; 32] {
    use sha2::{Digest, Sha256};
    Sha256::digest(anchor.as_ref()).into()
}

/// #290: `CT_TLS_RESUMPTION`, on unless set to `0`/`false`/`no`/`off`. Pure.
fn tls_resumption_from(value: Option<&str>) -> bool {
    crate::envflag::flag_named("CT_TLS_RESUMPTION", value, true)
}

/// #290: whether TLS dials to the edge (and to the MASQUE front door) keep their client
/// configs, and with them their sessions. `CT_TLS_RESUMPTION=0` is the #182 opt-out for a
/// network path that mishandles a resumed ClientHello (the boring rung exists because some
/// paths inspect hellos): a fresh config per dial again, so every hello is the pre-#290 one --
/// no `pre_shared_key`, the empty `session_ticket` request as before. Not rustls's
/// `Resumption::disabled()`: that also drops the `session_ticket` request, a second change to
/// the hello. Read once per process, reported once when off.
pub(crate) fn tls_resumption_on() -> bool {
    static ON: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *ON.get_or_init(|| {
        let on = tls_resumption_from(std::env::var("CT_TLS_RESUMPTION").ok().as_deref());
        if !on {
            eprintln!("ct-agent: CT_TLS_RESUMPTION is off -- every TLS dial to the edge is a full handshake (#290)");
        }
        on
    })
}

/// #290: the session store of every client config this crate keeps -- TLS 1.3 tickets only.
///
/// A TLS 1.3 resumption is PSK-DHE (the only mode rustls offers): a fresh key exchange, only
/// the certificate and its signature are skipped. A TLS 1.2 resumption reuses the old master
/// secret without a fresh key exchange, and rustls resumes one by session id whenever its store
/// holds a 1.2 session -- `Tls12Resumption::Disabled` only drops the ticket extension (and
/// changes the ClientHello with it). So no 1.2 session is ever stored, and the hello stays the
/// one rustls sends by default. The edge always negotiates 1.3 with us; the MASQUE front door
/// (`crate::masque`) is a server this crate does not build.
#[derive(Debug)]
struct Tls13TicketsOnly(rustls::client::ClientSessionMemoryCache);

impl ClientSessionStore for Tls13TicketsOnly {
    fn set_kx_hint(&self, server_name: ServerName<'static>, group: rustls::NamedGroup) {
        self.0.set_kx_hint(server_name, group);
    }

    fn kx_hint(&self, server_name: &ServerName<'_>) -> Option<rustls::NamedGroup> {
        self.0.kx_hint(server_name)
    }

    fn set_tls12_session(&self, _server_name: ServerName<'static>, _value: rustls::client::Tls12ClientSessionValue) {}

    fn tls12_session(&self, _server_name: &ServerName<'_>) -> Option<rustls::client::Tls12ClientSessionValue> {
        None
    }

    fn remove_tls12_session(&self, _server_name: &ServerName<'static>) {}

    fn insert_tls13_ticket(&self, server_name: ServerName<'static>, value: rustls::client::Tls13ClientSessionValue) {
        self.0.insert_tls13_ticket(server_name, value);
    }

    fn take_tls13_ticket(&self, server_name: &ServerName<'static>) -> Option<rustls::client::Tls13ClientSessionValue> {
        self.0.take_tls13_ticket(server_name)
    }
}

/// #290: the `resumption` of every client config this crate keeps: rustls's default (an
/// in-memory store for 256 server names, the same ClientHello) without TLS 1.2 sessions
/// ([`Tls13TicketsOnly`]).
pub(crate) fn tls13_only_resumption() -> rustls::client::Resumption {
    rustls::client::Resumption::store(Arc::new(Tls13TicketsOnly(rustls::client::ClientSessionMemoryCache::new(256))))
}

/// The rustls client config of an edge dial: `edge_cert` as the only trust anchor, `alpns` as
/// the offer. #290: built on a memo miss only ([`edge_tls_client_config`],
/// [`quic_client_config`]).
fn build_edge_rustls_config(
    edge_cert: CertificateDer<'static>,
    alpns: &[&[u8]],
) -> Result<rustls::ClientConfig, BoxError> {
    install_crypto_provider();
    let mut roots = rustls::RootCertStore::empty();
    roots.add(edge_cert)?;
    let mut cfg = crate::tls_config::client_builder()
        .with_root_certificates(roots)
        .with_no_client_auth();
    cfg.alpn_protocols = alpns.iter().map(|a| a.to_vec()).collect();
    // #290: resumption yes, 0-RTT never. Early data can be replayed and would let the edge act
    // on a join or a registration before the handshake has authenticated it -- and the edge's
    // QUIC listeners accept it (quinn's server default). The builder default is already off;
    // this pins it, because a kept config now outlives the dial that built it.
    cfg.enable_early_data = false;
    // #290: and TLS 1.3 sessions only ([`Tls13TicketsOnly`]).
    cfg.resumption = tls13_only_resumption();
    Ok(cfg)
}

/// #290: what makes two QUIC client configs interchangeable: the trust anchor and the
/// transport posture.
#[derive(PartialEq)]
struct QuicConfigKey {
    anchor: [u8; 32],
    keep_alive: Option<Duration>,
    max_idle: Duration,
}

static QUIC_CLIENT_CONFIGS: ClientConfigMemo<QuicConfigKey, quinn::ClientConfig> = ClientConfigMemo::new();

/// QUIC keepalive on the Agent's control connection to the Edge (issue #2).
/// Without it, quinn's idle timeout tears down the registered connection, the
/// Edge evicts the tunnel, and a Client arriving seconds later gets "no relay".
/// 5s also keeps the cross-host NAT/UDP mapping warm; the idle timeout sits
/// comfortably above it.
const AGENT_KEEPALIVE: Duration = Duration::from_secs(5);
const AGENT_MAX_IDLE: Duration = Duration::from_secs(30);

fn client_endpoint(edge_cert: CertificateDer<'static>, edge_addr: SocketAddr) -> Result<Endpoint, BoxError> {
    client_endpoint_with(edge_cert, Some(AGENT_KEEPALIVE), AGENT_MAX_IDLE, edge_addr)
}

/// The wildcard address of `peer`'s own family, port 0: a socket bound to
/// `0.0.0.0` cannot reach an IPv6 peer (and `resolve_addr` may well return one
/// for a hostname), so every socket that talks to a configured peer binds this.
pub(crate) fn unspecified_for(peer: SocketAddr) -> SocketAddr {
    match peer {
        SocketAddr::V4(_) => SocketAddr::from((Ipv4Addr::UNSPECIFIED, 0)),
        SocketAddr::V6(_) => SocketAddr::from((std::net::Ipv6Addr::UNSPECIFIED, 0)),
    }
}

/// Build the `quinn::ClientConfig` trusting `edge_cert`, applying a
/// `keep_alive_interval` and `max_idle_timeout` so the registered control
/// connection to the Edge stays alive across idle gaps (issue #2). Split out of
/// [`client_endpoint_with`] (ADR-0024 M3) so the MASQUE dial path
/// (`crate::masque`) can share the EXACT same TLS/cert-pinning and keepalive
/// posture as the real QUIC dial below, rather than a second, driftable copy of
/// this logic -- the two paths differ only in what socket the resulting
/// `quinn::Endpoint` is bound to (a real kernel UDP socket here, an
/// `AsyncUdpSocket` bridging to the CONNECT-UDP tunnel there).
///
/// #290: memoized per (trust anchor, keepalive, idle timeout). A clone shares the rustls
/// config and with it the session store, so the next connection to the same edge resumes
/// instead of repeating the full handshake. The endpoint (the UDP socket) stays per dial: the
/// edge pays per connection, not per socket, so reusing it would take no load off the edge.
pub(crate) fn quic_client_config(
    edge_cert: CertificateDer<'static>,
    keep_alive: Option<Duration>,
    max_idle: Duration,
) -> Result<quinn::ClientConfig, BoxError> {
    let key = QuicConfigKey { anchor: anchor_digest(&edge_cert), keep_alive, max_idle };
    QUIC_CLIENT_CONFIGS.get_or_build(tls_resumption_on(), key, || build_quic_client_config(edge_cert, keep_alive, max_idle))
}

/// The body of [`quic_client_config`] on a memo miss: no ALPN (the edge's QUIC listener
/// carries none), the issue-#2 keepalive and idle bounds.
fn build_quic_client_config(
    edge_cert: CertificateDer<'static>,
    keep_alive: Option<Duration>,
    max_idle: Duration,
) -> Result<quinn::ClientConfig, BoxError> {
    let crypto = build_edge_rustls_config(edge_cert, &[])?;
    let mut cfg = quinn::ClientConfig::new(Arc::new(
        quinn::crypto::rustls::QuicClientConfig::try_from(crypto)?,
    ));
    let mut transport = quinn::TransportConfig::default();
    transport.keep_alive_interval(keep_alive);
    transport.max_idle_timeout(Some(
        quinn::IdleTimeout::try_from(max_idle).map_err(|_| "agent max_idle_timeout out of range")?,
    ));
    cfg.transport_config(Arc::new(transport));
    Ok(cfg)
}

/// Build the Agent's QUIC client endpoint trusting `edge_cert`, applying a
/// `keep_alive_interval` and `max_idle_timeout` so the registered control
/// connection to the Edge stays alive across idle gaps (issue #2).
fn client_endpoint_with(
    edge_cert: CertificateDer<'static>,
    keep_alive: Option<Duration>,
    max_idle: Duration,
    edge_addr: SocketAddr,
) -> Result<Endpoint, BoxError> {
    let cfg = quic_client_config(edge_cert, keep_alive, max_idle)?;
    // Bind all interfaces (not loopback) so the Agent can reach a non-local Edge.
    let mut endpoint = Endpoint::client(unspecified_for(edge_addr))?;
    endpoint.set_default_client_config(cfg);
    Ok(endpoint)
}

/// `AGENT_KEEPALIVE`/`AGENT_MAX_IDLE` (this module's own constants), exposed for
/// [`crate::masque`]'s dial path to reuse -- same reasoning as
/// [`quic_client_config`]'s doc: one posture, not two.
pub(crate) fn agent_keepalive_and_max_idle() -> (Duration, Duration) {
    (AGENT_KEEPALIVE, AGENT_MAX_IDLE)
}

/// Dial the Edge over QUIC, returning the established connection. `edge_cert` is
/// the Edge's certificate the Agent trusts for this dial.
pub async fn dial_quic(
    edge_addr: SocketAddr,
    edge_cert: CertificateDer<'static>,
) -> Result<Connection, BoxError> {
    let endpoint = client_endpoint(edge_cert, edge_addr)?;
    let conn = endpoint.connect(edge_addr, "localhost")?.await?;
    Ok(conn)
}

/// Dial the Edge over QUIC within `timeout`, mapping a timeout/failure to a
/// clear, actionable error instead of quinn's bare `TimedOut` (issue #3 /
/// P1.2c-1). A blocked outbound UDP path is the common cause, so the error
/// names it -- and, since ct-agent#207, says what the caller does next: the
/// registration loop in `serve.rs` falls through this error into the MASQUE
/// relay (when configured) and then the TLS-TCP fallback pool, so the tunnel
/// still comes up. The text must not claim that fallback is missing: two
/// operators read the old wording as "TCP fallback is unimplemented" and
/// reported that as their diagnosis while their agents were already serving
/// over the fallback.
pub async fn dial_quic_or_blocked_error(
    edge_addr: SocketAddr,
    edge_cert: CertificateDer<'static>,
    timeout: Duration,
) -> Result<Connection, BoxError> {
    match tokio::time::timeout(timeout, dial_quic(edge_addr, edge_cert)).await {
        Ok(Ok(conn)) => Ok(conn),
        _ => Err(format!(
            "edge UDP/QUIC unreachable at {edge_addr} (no QUIC handshake within {timeout:?}); \
             falling back to the TLS-TCP registration path (MASQUE relay first when \
             configured) until UDP/QUIC recovers. Open UDP/{} between hosts to restore \
             the primary transport; only a failing TCP fallback keeps the tunnel down.",
            edge_addr.port()
        )
        .into()),
    }
}

/// The Edge's wire `NO` to a tunnel registration, typed (ct-agent#45 slice 3).
///
/// `Display` is the exact historical string ("edge rejected tunnel
/// registration") -- operators grep it and the reconnect loop prints it
/// unchanged -- but in-process classification is a downcast
/// ([`is_registration_refusal`]), never a substring search, the same pattern as
/// `channel_run::errors::AdmissionRefused` (#20/#524). What it means depends on
/// the path that produced it:
///
/// * over QUIC ([`register_tunnel`]) the Edge's role-`'A'` arm writes `NO` for
///   exactly one reason: `register_with_candidate_unless_revoked` refused the
///   token, i.e. it is REVOKED at the plane (CADS-Tunnel `serve_connection`,
///   #27/#421). Every other failure on that path -- dial, stream, a reset or
///   ack-less drop -- is an I/O error, not this type;
/// * over the TLS-TCP fallback (`'A'`/`'K'`, [`register_tunnel_stream`] and
///   its ping-capable sibling) the Edge's `admit_tcp_agent_a` also writes a
///   bare `NO` when its per-listener agent sub-cap is momentarily full (#410),
///   so ONE refusal there is not proof of revocation -- the caller counts.
#[derive(Debug)]
pub struct RegistrationRefused;

impl std::fmt::Display for RegistrationRefused {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("edge rejected tunnel registration")
    }
}

impl std::error::Error for RegistrationRefused {}

impl RegistrationRefused {
    /// Boxed, ready to return from a `Result<_, BoxError>`.
    pub fn boxed() -> BoxError {
        Box::new(RegistrationRefused)
    }
}

/// Whether `e` is the Edge's wire `NO` to a tunnel registration
/// ([`RegistrationRefused`]) rather than a transport/I-O failure. The
/// reconnect loops use this to feed the direct-connect revocation view
/// (ct-agent#45 slice 3) -- a network error must never count as a refusal.
pub fn is_registration_refusal(e: &BoxError) -> bool {
    e.downcast_ref::<RegistrationRefused>().is_some()
}

/// Register this Agent's tunnel for `token` with the Edge over `conn`: open a
/// control stream, send `role='A' | token(32)`, and await the Edge's `OK`.
///
/// A `NO` ack surfaces as the typed [`RegistrationRefused`]; on this (QUIC)
/// path that is a definitive "revoked at the plane" (see that type's doc).
/// Any other non-`OK` ack (an ack-less finish, an unknown reply) stays an
/// untyped error, so only the Edge's literal refusal vocabulary is ever
/// classified as a refusal.
pub async fn register_tunnel(conn: &Connection, token: &RoutingToken) -> Result<(), BoxError> {
    let mut msg = vec![b'A'];
    msg.extend_from_slice(&token.0);
    let ack = quic_control_exchange(conn, &msg, 8, "tunnel registration", REGISTER_ACK_TIMEOUT).await?;
    if ack == b"OK" {
        Ok(())
    } else if ack.starts_with(b"NO") {
        Err(RegistrationRefused::boxed())
    } else {
        Err("edge rejected tunnel registration".into())
    }
}

/// Bind a public hostname to this Agent's routing token at the Edge (#23 BP3b):
/// open a control stream and send `role='H' | token(32) | host_len(2 BE) | host`,
/// then await the Edge's `OK`. Enables SNI-routed browser access to this tunnel.
pub async fn bind_hostname(
    conn: &Connection,
    token: &RoutingToken,
    host: &str,
) -> Result<(), BoxError> {
    let hb = host.as_bytes();
    if hb.is_empty() || hb.len() > 253 {
        return Err("hostname length out of range (1..=253)".into());
    }
    let mut msg = Vec::with_capacity(1 + 32 + 2 + hb.len());
    msg.push(b'H');
    msg.extend_from_slice(&token.0);
    msg.extend_from_slice(&(hb.len() as u16).to_be_bytes());
    msg.extend_from_slice(hb);
    let ack = quic_control_exchange(conn, &msg, 8, "hostname binding", REGISTER_ACK_TIMEOUT).await?;
    if ack == b"OK" {
        Ok(())
    } else {
        Err("edge rejected hostname binding".into())
    }
}

/// Register this Agent's tunnel for `token` over a generic byte stream — the
/// TLS-over-TCP fallback (issue #3 / P1.2c-2): write `role='A' | token(32)` and
/// await the Edge's `OK`. Unlike the QUIC path (which opens a fresh bi-stream
/// per client), a TCP agent uses one stream, so the *same* stream then carries
/// the relayed tunnel — a TCP-fallback agent serves one client at a time.
pub async fn register_tunnel_stream<S>(
    stream: &mut S,
    token: &RoutingToken,
) -> Result<(), BoxError>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    register_tunnel_stream_with_role(stream, token, b'A').await
}

/// First byte of a parked-registration PING frame (Edge → ping-capable Agent):
/// `0xF9 | counter(8 BE)`, 9 bytes total.
const TCP_PING_MAGIC: u8 = 0xF9;

/// First byte of the matching PONG reply (Agent → Edge): `0xFA | counter(8 BE)`,
/// echoing the PING's counter verbatim, 9 bytes total.
const TCP_PONG_MAGIC: u8 = 0xFA;

/// Single-byte STOP sentinel the Edge writes exactly once, strictly before any
/// relayed byte, to end the ping phase unambiguously. It is deliberately NOT a
/// 9-byte frame: the reader must consume this one byte and nothing more, so the
/// Noise handshake that follows starts on a byte-exact stream boundary.
const TCP_PING_STOP: u8 = 0xFB;

/// Register this Agent's tunnel over a generic byte stream as **ping-capable**
/// (ct-agent#15): identical to [`register_tunnel_stream`] except the role byte is
/// `'K'` instead of `'A'`. A `'K'`-aware Edge parks the registration exactly as
/// it parks an `'A'`, but additionally sends real-payload PING frames over the
/// otherwise-idle connection while waiting for a Client — see
/// [`await_ping_phase_end`], which the caller MUST drive before treating the
/// stream as carrying relayed bytes.
///
/// Why this exists: a bare TCP keepalive is an ACK-only segment, and some
/// enterprise firewall/DPI/SASE gateways do not count ACK-only segments as
/// activity for their own idle-timeout bookkeeping, so a parked fallback
/// connection still got torn down after the 10s/10s keepalive tightening
/// (9b42d9e). PING/PONG puts genuine payload on the wire in both directions.
pub async fn register_tunnel_stream_ping_capable<S>(
    stream: &mut S,
    token: &RoutingToken,
) -> Result<(), BoxError>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    register_tunnel_stream_with_role(stream, token, b'K').await
}

/// Bound on the registration write+ack round trip (#589 forensics, 2026-08-26
/// sort recurrence): every other blocking step in this file already has one
/// (`TCP_TLS_CONNECT_TIMEOUT` on the dial), but the registration write/read
/// itself did not -- so a stalled edge (or a middlebox that completes the TLS
/// handshake but then silently drops the connection) left a fallback worker
/// blocked on `read_exact` forever, with no error to trigger the caller's
/// existing reconnect/backoff ladder. That worker never re-parks, so the pool
/// slot it should hold degrades to zero and stays there -- only a process
/// restart clears it, which matches exactly what was observed live: a 28-minute
/// outage where `tcp_fallback_pool=0` on 100% of the edge's connection attempts
/// and zero of the edge's own dead-park reaps (#522) fired, i.e. the connection
/// never got far enough to be parked (and later die) at all. The round trip is
/// normally sub-second; 15s is generous headroom for a loaded edge or a slow
/// path, while still being finite so the ladder can recover on its own.
pub(crate) const REGISTER_ACK_TIMEOUT: Duration = Duration::from_secs(15);

/// One request/ack round trip on a fresh QUIC control stream, bounded by
/// [`REGISTER_ACK_TIMEOUT`]. The agent's own QUIC keepalive keeps the connection
/// alive, so an edge handler that stalls would otherwise never let the ack read
/// return -- the same hang #589 fixed on the TCP path.
async fn quic_control_exchange(
    conn: &Connection,
    msg: &[u8],
    max_ack: usize,
    what: &str,
    bound: Duration,
) -> Result<Vec<u8>, BoxError> {
    tokio::time::timeout(bound, async {
        let (mut send, mut recv) = conn.open_bi().await?;
        send.write_all(msg).await?;
        send.finish()?;
        Ok::<Vec<u8>, BoxError>(recv.read_to_end(max_ack).await?)
    })
    .await
    .map_err(|_| -> BoxError { format!("{what} ack timed out after {bound:?}").into() })?
}

/// Shared body of the `'A'`/`'K'` TCP-fallback registration: both roles have a
/// byte-identical wire format (`role(1) | token(32)` → 2-byte `OK`/`NO` ack), so
/// the only thing that varies is the role byte itself.
async fn register_tunnel_stream_with_role<S>(
    stream: &mut S,
    token: &RoutingToken,
    role: u8,
) -> Result<(), BoxError>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let mut msg = vec![role];
    msg.extend_from_slice(&token.0);
    tokio::time::timeout(REGISTER_ACK_TIMEOUT, async {
        stream.write_all(&msg).await?;
        stream.flush().await?;
        let mut ack = [0u8; 2];
        stream.read_exact(&mut ack).await?;
        Ok::<[u8; 2], BoxError>(ack)
    })
    .await
    .map_err(|_| -> BoxError {
        format!("tunnel registration ack timed out after {REGISTER_ACK_TIMEOUT:?}").into()
    })?
    .and_then(|ack| {
        if &ack == b"OK" {
            Ok(())
        } else if &ack == b"NO" {
            // Typed (ct-agent#45 slice 3) so the fallback worker can count it
            // toward the revocation view; on THIS path a single `NO` is still
            // ambiguous (#410 sub-cap vs. revoked) -- see `RegistrationRefused`.
            Err(RegistrationRefused::boxed())
        } else {
            Err("edge rejected tunnel registration".into())
        }
    })
}

/// Drive the ping phase of a `'K'` registration to its end: answer every PING
/// with a PONG until the Edge writes [`TCP_PING_STOP`], then return with the
/// stream positioned exactly at the first relayed byte.
///
/// Wire contract (Edge side: `park_and_ping` / `send_ping_and_await_pong`):
/// * `0xF9 | counter(8 BE)` — PING. Reply `0xFA | counter(8 BE)`, same counter.
/// * `0xFB` — STOP, a lone byte. Ping phase over; a Client is now spliced in.
///
/// Note the framing asymmetry: STOP is one byte, PING is nine, so this reads the
/// discriminator byte first and only then the counter. Blindly reading 9 bytes
/// would swallow the first 8 bytes of the Noise handshake.
///
/// The Edge fully awaits each PONG before the next PING and writes STOP strictly
/// before it starts relaying, so TCP ordering guarantees the only bytes that can
/// arrive here are `0xF9` and `0xFB` frames. Anything else — an unexpected
/// discriminator or an I/O error — means the peer is not a conforming Edge or
/// the stream has desynchronised; both are propagated as a connection error
/// rather than guessed at, because handing a desynchronised stream to the Noise
/// handshake would fail later and far more confusingly. The caller's reconnect
/// ladder then redials, which is the correct recovery.
pub async fn await_ping_phase_end<S>(stream: &mut S) -> Result<(), BoxError>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    await_ping_phase_end_within(stream, PING_PHASE_READ_TIMEOUT).await
}

/// The longest the ping phase may hear nothing from the Edge (F7). The Edge pings every 8 s, so
/// this is more than seven missed pings; a silent Edge or a middlebox that swallowed the
/// connection used to hold the worker until TCP keepalive gave up (about 200 s).
const PING_PHASE_READ_TIMEOUT: Duration = Duration::from_secs(60);

async fn await_ping_phase_end_within<S>(stream: &mut S, silence: Duration) -> Result<(), BoxError>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let silent = || -> BoxError {
        format!("edge sent nothing for {} s during the ping phase; connection dropped", silence.as_secs_f64()).into()
    };
    loop {
        let mut disc = [0u8; 1];
        tokio::time::timeout(silence, stream.read_exact(&mut disc)).await.map_err(|_| silent())??;
        match disc[0] {
            TCP_PING_MAGIC => {
                let mut counter = [0u8; 8];
                tokio::time::timeout(silence, stream.read_exact(&mut counter)).await.map_err(|_| silent())??;
                let mut pong = [0u8; 9];
                pong[0] = TCP_PONG_MAGIC;
                pong[1..].copy_from_slice(&counter);
                stream.write_all(&pong).await?;
                stream.flush().await?;
                // ct-agent#178: a PING the edge sent is proof it is alive -- feeds /healthz.
                crate::status::note_keepalive();
            }
            TCP_PING_STOP => return Ok(()),
            other => {
                return Err(format!(
                    "edge sent an unexpected byte 0x{other:02X} during the ping phase \
                     (expected PING 0x{TCP_PING_MAGIC:02X} or STOP 0x{TCP_PING_STOP:02X})"
                )
                .into())
            }
        }
    }
}

/// Register **and** bind a public hostname in one message over a TLS-TCP stream
/// (issue #41 FB3): the Browser Plane's TCP fallback. Sends the `'B'` frame —
/// `'B' | token(32) | host_len(u16 BE) | host` — so a UDP-blocked browser-mode
/// agent both registers its token and claims its hostname atomically, mirroring
/// the QUIC path's separate `'A'` register + `'H'` bind. Awaits the 2-byte "OK".
pub async fn register_tunnel_stream_browser<S>(
    stream: &mut S,
    token: &RoutingToken,
    host: &str,
) -> Result<(), BoxError>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    register_tunnel_stream_browser_with_role(stream, token, host, b'B').await
}

/// The ping-capable Browser-Plane registration: exactly what
/// [`register_tunnel_stream_ping_capable`] (`'K'`) is to the Noise path's `'A'`,
/// but for `'B'`. Byte-identical wire format to `'B'` apart from the role byte;
/// after the `OK`, the Edge PINGs this connection while it sits parked, so the
/// caller must drive [`await_ping_phase_end`] before treating the stream as
/// carrying relayed bytes.
///
/// Why this exists, beyond symmetry: `'K'` only ever covered the Noise/mesh path,
/// so a Browser-Plane agent (`CT_AGENT_MODE=browser`) could not benefit from the
/// ping treatment at all -- upgrading such an agent to the release carrying `'K'`
/// changed nothing for it. Measured on the deployment where this was found: a
/// parked fallback connection dies after ~10-15s idle (5s request spacing -> 4/4
/// OK, 20s spacing -> 1/4), because the middlebox on that path ignores ACK-only
/// keepalive segments. Real payload traffic is the only thing that keeps it alive.
pub async fn register_tunnel_stream_browser_ping_capable<S>(
    stream: &mut S,
    token: &RoutingToken,
    host: &str,
) -> Result<(), BoxError>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    register_tunnel_stream_browser_with_role(stream, token, host, b'L').await
}

/// The **framed** Browser-Plane registration (CADS-Tunnel#528): byte-identical to
/// `'B'`/`'L'` apart from the role byte `'F'`, and it keeps the whole `'L'` park
/// phase — the Edge PINGs this connection while it sits parked, so the caller
/// still drives [`await_ping_phase_end`] first. What `'F'` changes is what comes
/// **after** the `STOP` byte: the relay phase is length-prefix framed in both
/// directions on the edge↔agent hop (`ct_common::fallback_framing`), instead of
/// being a raw byte pump. Drive it with [`crate::serve::serve_framed_duplex_to_origin`].
///
/// Why: `'L'` only keeps a *parked* connection alive. Once a request is delivered
/// the framing stops and the connection is transparent again, so a request whose
/// Origin is silent longer than the middlebox idle timeout — an LLM cold model
/// load is the case this was found on — has neither relay traffic nor any way to
/// inject a keepalive, and the middlebox drops the connection mid-request. Framing
/// the relay phase makes a payload-carrying keepalive interleavable *during* an
/// in-flight request, the same trick HTTP/2 PING (RFC 7540 §6.7) exists for.
///
/// Same fallback shape as `'L'`: an Edge that predates `'F'` treats the unknown
/// role byte as a hard protocol error and drops the connection without an ack, so
/// any failure here means redialing and registering `'L'` (then `'B'`) on a fresh
/// stream — see `serve::tcp_connect_register_serve`.
pub async fn register_tunnel_stream_browser_framed_capable<S>(
    stream: &mut S,
    token: &RoutingToken,
    host: &str,
) -> Result<(), BoxError>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    register_tunnel_stream_browser_with_role(stream, token, host, b'F').await
}

/// Shared body of the `'B'`/`'L'`/`'F'` Browser-Plane registration: all three roles
/// have a byte-identical wire format (`role(1) | token(32) | host_len(2 BE) | host`
/// → 2-byte `OK`/`NO` ack), so only the role byte varies.
async fn register_tunnel_stream_browser_with_role<S>(
    stream: &mut S,
    token: &RoutingToken,
    host: &str,
    role: u8,
) -> Result<(), BoxError>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let host_bytes = host.as_bytes();
    let host_len: u16 = host_bytes
        .len()
        .try_into()
        .map_err(|_| "hostname too long for the browser-register frame")?;
    let mut msg = vec![role];
    msg.extend_from_slice(&token.0);
    msg.extend_from_slice(&host_len.to_be_bytes());
    msg.extend_from_slice(host_bytes);
    // See REGISTER_ACK_TIMEOUT's doc (#589 forensics) -- this is the exact live
    // path a `CT_AGENT_MODE=browser` agent (e.g. sort.bunsenbrenner.org) uses.
    tokio::time::timeout(REGISTER_ACK_TIMEOUT, async {
        stream.write_all(&msg).await?;
        stream.flush().await?;
        let mut ack = [0u8; 2];
        stream.read_exact(&mut ack).await?;
        Ok::<[u8; 2], BoxError>(ack)
    })
    .await
    .map_err(|_| -> BoxError {
        format!("browser hostname registration ack timed out after {REGISTER_ACK_TIMEOUT:?}")
            .into()
    })?
    .and_then(|ack| {
        if &ack == b"OK" {
            Ok(())
        } else {
            Err("edge rejected browser hostname registration".into())
        }
    })
}

/// Connect to the Edge over **TLS-over-TCP** — the UDP-blocked fallback dialer
/// (issue #3 / P1.2c-4), trusting `edge_cert` (the CA root). Mirrors the Client's
/// `tcp_tls_connect`; the returned stream is then used with
/// [`register_tunnel_stream`] to register the Agent when QUIC/UDP is unavailable.
pub async fn tcp_tls_connect(
    addr: SocketAddr,
    edge_cert: CertificateDer<'static>,
) -> Result<tokio_rustls::client::TlsStream<TcpStream>, BoxError> {
    // #46 FB-b: advertise ALPN `ct-edge` so the unified :443 front door (#31 FD2)
    // classifies this as the data-plane relay (EdgeRelay) and routes it to
    // serve_tcp_connection — the register ('A'/'B') + revoke ('R') path.
    tcp_tls_connect_with_alpn(addr, edge_cert, b"ct-edge").await
}

/// Connect to the unified `:443` **front door** for the Agent-Fabric A2A channel
/// route (#106): TLS-over-TCP to `addr`, trusting `edge_cert`, advertising ALPN
/// `ct-edge-channel` so the front door (#31/#46 pattern) classifies this as the
/// channel broker/relay and dispatches it to the channel admit+pair path — the
/// fallback dialer for a restrictive network that blocks the direct channel ports.
/// The returned stream is then split and driven with
/// [`crate::channel::present_channel_join_on_stream`].
pub async fn tcp_tls_connect_channel(
    addr: SocketAddr,
    edge_cert: CertificateDer<'static>,
) -> Result<tokio_rustls::client::TlsStream<TcpStream>, BoxError> {
    // #500 K2 (v0.4.13): offer the park-keepalive-capable id FIRST, the legacy id as
    // fallback. A current edge's server-preference selects `-ka` (it will send one NUL of
    // application payload per 10s while this member is parked -- stripped by the ack
    // readers -- and treats a clean EOF as unambiguous member death, enabling instant
    // corpse detection); an older edge only knows the bare id and behaves exactly as
    // before. The whole capability handshake lives in this ALPN list.
    tcp_tls_connect_channel_sni(addr, edge_cert, front_door_sni_override().as_deref()).await
}

/// [`tcp_tls_connect_channel`] with the SNI chosen explicitly: `None` keeps [`DEFAULT_SNI`]
/// (byte-identical to the pre-`CT_CHANNEL_FRONT_DOOR_SNI` dial), `Some(host)` presents `host`.
pub async fn tcp_tls_connect_channel_sni(
    addr: SocketAddr,
    edge_cert: CertificateDer<'static>,
    sni: Option<&str>,
) -> Result<tokio_rustls::client::TlsStream<TcpStream>, BoxError> {
    tcp_tls_connect_with_alpns_sni(
        addr,
        edge_cert,
        &[b"ct-edge-channel-ka", b"ct-edge-channel"],
        sni.unwrap_or(DEFAULT_SNI),
    )
    .await
}

/// Dial the `:443` front door for the `ct-edge-relay` (relay-gate) leg, honouring
/// `CT_CHANNEL_FRONT_DOOR_SNI` like the channel dial does.
pub async fn tcp_tls_connect_relay(
    addr: SocketAddr,
    edge_cert: CertificateDer<'static>,
) -> Result<tokio_rustls::client::TlsStream<TcpStream>, BoxError> {
    tcp_tls_connect_relay_sni(addr, edge_cert, front_door_sni_override().as_deref()).await
}

/// [`tcp_tls_connect_relay`] with the SNI chosen explicitly (`None` = [`DEFAULT_SNI`]).
pub async fn tcp_tls_connect_relay_sni(
    addr: SocketAddr,
    edge_cert: CertificateDer<'static>,
    sni: Option<&str>,
) -> Result<tokio_rustls::client::TlsStream<TcpStream>, BoxError> {
    tcp_tls_connect_with_alpn_sni(addr, edge_cert, b"ct-edge-relay", sni.unwrap_or(DEFAULT_SNI)).await
}

/// Process-wide `CT_CHANNEL_FRONT_DOOR_SNI` (set once from the validated config by
/// `run_channel_join_command`). `None` (the default) leaves every dial byte-identical.
static FRONT_DOOR_SNI: std::sync::Mutex<Option<String>> = std::sync::Mutex::new(None);

/// Install (or clear) the SNI the channel/relay front-door dials present.
pub fn set_front_door_sni(sni: Option<String>) {
    *FRONT_DOOR_SNI.lock().unwrap_or_else(|e| e.into_inner()) = sni;
}

fn front_door_sni_override() -> Option<String> {
    FRONT_DOOR_SNI.lock().unwrap_or_else(|e| e.into_inner()).clone()
}

/// Validate a `CT_CHANNEL_FRONT_DOOR_SNI` value: a DNS hostname `ServerName::try_from`
/// accepts (an IP literal is refused -- rustls sends no SNI for those, which would
/// silently defeat the setting).
pub fn validate_front_door_sni(raw: &str) -> Result<String, String> {
    let v = raw.trim();
    match rustls::pki_types::ServerName::try_from(v) {
        Ok(rustls::pki_types::ServerName::DnsName(_)) => Ok(v.to_string()),
        Ok(_) => Err(format!("{v:?} is an IP address; a DNS hostname is required")),
        Err(e) => Err(format!("{v:?} is not a valid DNS hostname ({e})")),
    }
}

/// The SNI every non-fallback TLS-TCP dial presents. The client pins the edge's certificate
/// as its only trust anchor (`roots.add(edge_cert)`), but rustls still checks this name
/// against the SAN of the leaf the edge presents. It works because the edge issues its
/// leaves for "localhost"; any other SNI (`CT_CHANNEL_FRONT_DOOR_SNI`) needs a matching SAN.
const DEFAULT_SNI: &str = "localhost";

/// The synthetic SNI hostname of the DPI-resistant `:443` fallback route (#106
/// boring-alpn). An RFC 2606 `.invalid` TLD: it deliberately never resolves, and never
/// needs to — the client dials a raw [`SocketAddr`], so no name lookup happens on either
/// end; the edge uses it purely as a routing key in the ClientHello. Locked in lockstep
/// with the edge side (CADS-Tunnel front door): changing it here alone breaks the route.
pub const CHANNEL_FALLBACK_SNI: &str = "edge-cdn.invalid";

/// The "boring" ALPN of the DPI-resistant `:443` fallback route (#106 boring-alpn):
/// ordinary HTTP/2, i.e. exactly what a middlebox expects to see offered to a `:443`
/// endpoint. Paired with [`CHANNEL_FALLBACK_SNI`]; also locked with the edge side.
pub const CHANNEL_FALLBACK_ALPN: &[u8] = b"h2";

/// Connect to the unified `:443` front door for the channel route the **DPI-resistant**
/// way (#106 boring-alpn): same endpoint and same wire protocol as
/// [`tcp_tls_connect_channel`], but the ClientHello offers ALPN `h2` under SNI
/// `edge-cdn.invalid` instead of the distinctive `ct-edge-channel` ALPN under an
/// obviously-wrong `localhost` SNI. Motivated by a real support case (2026-08-12): a
/// corporate/sandbox network fingerprinted both giveaways and dropped the join bytes
/// before they ever reached the broker. The edge routes this pair to the SAME channel
/// broker handler, so nothing about the join/possession/ack protocol changes — only the
/// outer TLS ClientHello.
pub async fn tcp_tls_connect_channel_boring(
    addr: SocketAddr,
    edge_cert: CertificateDer<'static>,
) -> Result<tokio_rustls::client::TlsStream<TcpStream>, BoxError> {
    // #500 K2 (v0.4.13): [h2, http/1.1] -- the single most ordinary ClientHello on the
    // internet, so the DPI camouflage is fully preserved. A current edge deliberately
    // SELECTS `http/1.1` as the keepalive signal (its server-preference lists it before
    // h2); an older edge only knows h2 and behaves exactly as before. Unremarkable to any
    // observer, unambiguous to both ends.
    tcp_tls_connect_with_alpns_sni(
        addr,
        edge_cert,
        &[CHANNEL_FALLBACK_ALPN, b"http/1.1"],
        CHANNEL_FALLBACK_SNI,
    )
    .await
}

/// #500/#495-2a: whether this channel dial's TLS negotiation selected a KA-generation id
/// (plain `ct-edge-channel-ka`, or `http/1.1` on the boring leg -- the edge's deliberate
/// keepalive signal). A KA-generation edge understands the park keepalive AND the
/// optional `[0xFF, phase]` join preamble; an old edge selected a legacy id and must
/// receive byte-identical legacy traffic.
pub fn ka_negotiated(tls: &tokio_rustls::client::TlsStream<TcpStream>) -> bool {
    matches!(
        tls.get_ref().1.alpn_protocol(),
        Some(p) if p == b"ct-edge-channel-ka" || p == b"http/1.1"
    )
}

/// Enable TCP keepalive on `stream` (#229): a parked TLS-TCP fallback
/// registration is otherwise a plain, silent TCP connection with nothing to
/// refresh it over however long it sits waiting for a Client -- over a real,
/// geographically distant network, any NAT/firewall between the Agent and
/// the Edge can drop an idle mapping without either endpoint noticing, so a
/// Client later delivered onto that "parked" connection gets nothing back.
/// Best-effort: unsupported platforms or an already-broken socket just
/// don't get the option.
///
/// **20s/20s with the OS-default retry count** (~200s worst-case dead-connection
/// detection on Linux). These were briefly 10s/10s + `with_retries(3)` (~40s) to
/// mirror an edge-side tightening (CADS-Tunnel #15, `5e3dd3c`) -- but the edge
/// REVERTED that a day later (`58864ae`) and the agent side was never pulled back
/// with it, so this end kept claiming to mirror an edge setting that no longer
/// exists. The revert's two reasons apply verbatim here:
///
/// * It didn't fix what it targeted. The parked-registration flapping continued at
///   exactly the same rate after the tightening (measured next day on the same
///   deployment: 5s request spacing -> 4/4 OK, 20s -> 1/4). The cause is a middlebox
///   that ignores ACK-only segments entirely, so no keepalive *timing* can help --
///   which is why the real-payload `'K'`/`'L'` park roles, and now #528's framed
///   relay keepalive, exist instead.
/// * Its blast radius was wider than intended, in the exact direction #528 is about:
///   this runs on EVERY TLS-TCP dial, not just parked registrations, so a 5x tighter
///   window also cut how long a legitimately quiet *in-flight* connection may stay
///   quiet. On the edge that produced a live regression (an LLM call going quiet for
///   15-20s), and an agent-side kill during the same silence is the same user-visible
///   failure seen from the other end of the wire.
///
/// So dead-connection detection here is deliberately slow; liveness during a relay is
/// the framed keepalive's job (`serve::serve_framed_duplex_to_origin`, ~24s verdict),
/// not TCP's.
pub(crate) fn apply_tcp_keepalive(stream: &TcpStream) {
    let sock = socket2::SockRef::from(stream);
    // No `with_retries`: an explicit TCP_KEEPCNT bound is what made the reverted
    // tightening kill quiet in-flight connections early. The OS default (~9 on Linux)
    // is the value the edge went back to, and this side matches it again.
    let ka = socket2::TcpKeepalive::new()
        .with_time(Duration::from_secs(20))
        .with_interval(Duration::from_secs(20));
    let _ = sock.set_tcp_keepalive(&ka);
}

/// TLS-over-TCP dialer to `addr` trusting `edge_cert`, advertising `alpn` in the
/// ClientHello (issue #3 / P1.2c-4 core, generalized for #106). The ALPN selects
/// which unified `:443` front-door route the connection is classified into:
/// `ct-edge` → the data-plane relay, `ct-edge-channel` → the A2A channel broker.
/// Harmless on the direct TLS listeners (they advertise no ALPN, so the offer is
/// ignored). The thin [`tcp_tls_connect`] / [`tcp_tls_connect_channel`] wrappers
/// pin the two protocol strings.
pub async fn tcp_tls_connect_with_alpn(
    addr: SocketAddr,
    edge_cert: CertificateDer<'static>,
    alpn: &[u8],
) -> Result<tokio_rustls::client::TlsStream<TcpStream>, BoxError> {
    tcp_tls_connect_with_alpn_sni(addr, edge_cert, alpn, DEFAULT_SNI).await
}

/// [`tcp_tls_connect_with_alpn`] with the ClientHello's **SNI** chosen by the caller too.
/// Both are free-form here: the certificate is pinned by value, so neither participates in
/// validation — they are the two routing keys the unified `:443` front door classifies on,
/// and (being plaintext in the ClientHello) the only part of the connection a middlebox can
/// see. The existing `ct-edge` / `ct-edge-channel` / `ct-edge-relay` callers keep
/// [`DEFAULT_SNI`] deliberately: those routes work on the networks that already use them,
/// and the edge now classifies on SNI as well (#106 boring-alpn), so changing their SNI
/// would silently re-route them. Only the new fallback rung opts into a different pair.
pub async fn tcp_tls_connect_with_alpn_sni(
    addr: SocketAddr,
    edge_cert: CertificateDer<'static>,
    alpn: &[u8],
    sni: &str,
) -> Result<tokio_rustls::client::TlsStream<TcpStream>, BoxError> {
    tcp_tls_connect_with_alpns_sni(addr, edge_cert, &[alpn], sni).await
}

/// ct-agent#57: bound on the whole TCP connect + TLS handshake for a `:443` TLS-TCP
/// fallback dial. Neither `TcpStream::connect` nor `tokio_rustls`'s `connect` carry any
/// built-in bound on their own -- a black-holed SYN (a firewall that silently drops
/// rather than resets a blocked port, exactly the kind of restrictive network these
/// `:443` fallback rungs exist to route around) leaves this hanging for however long the
/// OS TCP stack keeps retrying, far outlasting the rest of a dial ladder that exists
/// specifically to fail fast and fall through. 10s matches CADS-Tunnel's own
/// `RELAY_UPSTREAM_CONNECT_TIMEOUT` for the structurally equivalent internal upstream
/// connect (#616) -- generous for a real handshake, short enough that a blocked rung
/// gives the ladder a chance to fall through promptly.
const TCP_TLS_CONNECT_TIMEOUT: Duration = Duration::from_secs(10);

/// [`tcp_tls_connect_with_alpn_sni`] offering an ordered LIST of ALPN ids (#500 K2): the
/// server's preference over this list is the capability negotiation -- see the channel
/// dialers above for the two concrete offer tables. Single-id callers use the thin wrapper.
///
/// #290: the rustls config comes from [`edge_tls_client_config`], kept per (trust anchor,
/// ALPN offer), so a redial to the same edge resumes the TLS 1.3 session. The SNI, the ALPN
/// offer and with them the edge's routing and KA negotiation are unchanged on a resumed dial.
pub async fn tcp_tls_connect_with_alpns_sni(
    addr: SocketAddr,
    edge_cert: CertificateDer<'static>,
    alpns: &[&[u8]],
    sni: &str,
) -> Result<tokio_rustls::client::TlsStream<TcpStream>, BoxError> {
    let connector = tokio_rustls::TlsConnector::from(edge_tls_client_config(tls_resumption_on(), edge_cert, alpns)?);
    let server_name = rustls::pki_types::ServerName::try_from(sni)?.to_owned();
    let tls = tokio::time::timeout(TCP_TLS_CONNECT_TIMEOUT, async {
        let tcp = TcpStream::connect(addr).await?;
        apply_tcp_keepalive(&tcp);
        connector.connect(server_name, tcp).await.map_err(BoxError::from)
    })
    .await
    .map_err(|_| -> BoxError {
        format!("TLS-TCP connect to {addr} stalled after {TCP_TLS_CONNECT_TIMEOUT:?} (ct-agent#57)").into()
    })??;
    note_tls_tcp_handshake(tls.get_ref().1.handshake_kind());
    Ok(tls)
}

/// #290: what makes two TLS-TCP client configs interchangeable: the trust anchor and the
/// ALPN offer (a field of the config itself, so each offer needs its own).
#[derive(PartialEq)]
struct TlsTcpConfigKey {
    anchor: [u8; 32],
    alpns: Vec<Vec<u8>>,
}

static TLS_TCP_CLIENT_CONFIGS: ClientConfigMemo<TlsTcpConfigKey, Arc<rustls::ClientConfig>> =
    ClientConfigMemo::new();

/// #290: the rustls config for a TLS-TCP dial that trusts `edge_cert` and offers `alpns`: the
/// kept one, or with `keep` false a fresh one ([`ClientConfigMemo::get_or_build`]).
fn edge_tls_client_config(
    keep: bool,
    edge_cert: CertificateDer<'static>,
    alpns: &[&[u8]],
) -> Result<Arc<rustls::ClientConfig>, BoxError> {
    let key = TlsTcpConfigKey {
        anchor: anchor_digest(&edge_cert),
        alpns: alpns.iter().map(|a| a.to_vec()).collect(),
    };
    TLS_TCP_CLIENT_CONFIGS.get_or_build(keep, key, || Ok(Arc::new(build_edge_rustls_config(edge_cert, alpns)?)))
}

/// #290: completed TLS-TCP handshakes to the edge by kind, process-wide like the other agent
/// series (`/metrics`, [`render_tls_handshakes_prometheus`]). A failed dial counts nowhere.
static TLS_TCP_HANDSHAKES_FULL: AtomicU64 = AtomicU64::new(0);
static TLS_TCP_HANDSHAKES_RESUMED: AtomicU64 = AtomicU64::new(0);
/// Sequence number of the handshake being counted, so exactly one dial logs each summary.
static TLS_TCP_HANDSHAKES_SEEN: AtomicU64 = AtomicU64::new(0);

/// #290: the first handshake count that gets a summary line; below it every process would
/// log its startup dials.
const TLS_TCP_HANDSHAKE_LOG_FLOOR: u64 = 16;

/// #290: count one completed TLS-TCP handshake. `channel run` serves no `/metrics`, so a
/// summary line goes to stderr at 16, 32, 64, ... handshakes: enough to read off a member's
/// log whether its re-parks resume, without a line per park.
fn note_tls_tcp_handshake(kind: Option<rustls::HandshakeKind>) {
    let counter = match kind {
        Some(rustls::HandshakeKind::Resumed) => &TLS_TCP_HANDSHAKES_RESUMED,
        _ => &TLS_TCP_HANDSHAKES_FULL,
    };
    counter.fetch_add(1, Ordering::Relaxed);
    let seen = TLS_TCP_HANDSHAKES_SEEN.fetch_add(1, Ordering::Relaxed) + 1;
    if seen >= TLS_TCP_HANDSHAKE_LOG_FLOOR && seen.is_power_of_two() {
        eprintln!(
            "ct-agent: {seen} TLS-TCP handshakes to the edge so far, {} of them resumed (#290)",
            TLS_TCP_HANDSHAKES_RESUMED.load(Ordering::Relaxed)
        );
    }
}

/// #290: the `/metrics` block for the TLS-TCP handshake counters ([`note_tls_tcp_handshake`]).
pub(crate) fn render_tls_handshakes_prometheus() -> String {
    format!(
        "# HELP ct_agent_tls_handshakes_total Completed TLS-over-TCP handshakes to the edge, by kind \
         (resumed = TLS 1.3 session resumption, #290).\n\
         # TYPE ct_agent_tls_handshakes_total counter\n\
         ct_agent_tls_handshakes_total{{kind=\"full\"}} {}\n\
         ct_agent_tls_handshakes_total{{kind=\"resumed\"}} {}\n",
        TLS_TCP_HANDSHAKES_FULL.load(Ordering::Relaxed),
        TLS_TCP_HANDSHAKES_RESUMED.load(Ordering::Relaxed),
    )
}

/// Load an Edge certificate (DER) the Edge published to a shared path.
pub fn load_cert(path: impl AsRef<Path>) -> std::io::Result<CertificateDer<'static>> {
    Ok(CertificateDer::from(std::fs::read(path)?))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn apply_tcp_keepalive_actually_sets_the_socket_option() {
        // #229: a parked TLS-TCP fallback connection is otherwise a plain,
        // silent TCP socket an idle NAT/firewall can drop unnoticed. Prove
        // apply_tcp_keepalive isn't a silent no-op -- read the option back.
        let bind = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = bind.local_addr().unwrap();
        let accept = tokio::spawn(async move { bind.accept().await.unwrap().0 });
        let client = TcpStream::connect(addr).await.unwrap();
        let _server = accept.await.unwrap();

        let sock = socket2::SockRef::from(&client);
        assert!(!sock.keepalive().unwrap(), "keepalive is off by default before applying it");
        apply_tcp_keepalive(&client);
        assert!(sock.keepalive().unwrap(), "apply_tcp_keepalive must actually enable SO_KEEPALIVE");
    }

    #[tokio::test]
    async fn apply_tcp_keepalive_stays_at_20s_20s_with_no_explicit_retry_bound() {
        // The values, and the fact that they land on the wire at all (not just that
        // apply_tcp_keepalive compiles). They were briefly 10s/10s + TCP_KEEPCNT=3 to
        // mirror an edge tightening; the EDGE reverted that a day later (CADS-Tunnel
        // 58864ae) because it didn't reduce the flapping it targeted -- the middlebox
        // ignores ACK-only segments, so no timing helps -- and because it killed quiet
        // in-flight connections early (a 15-20s silent LLM call), which is a
        // user-visible failure. This side kept the tightened values and a doc claiming
        // to "mirror the edge" until #528. Pin the reverted values so the two ends of
        // the same connection cannot silently drift apart again.
        let bind = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = bind.local_addr().unwrap();
        let accept = tokio::spawn(async move { bind.accept().await.unwrap().0 });
        let client = TcpStream::connect(addr).await.unwrap();
        let _server = accept.await.unwrap();

        apply_tcp_keepalive(&client);
        let sock = socket2::SockRef::from(&client);
        assert!(sock.keepalive().unwrap_or(false), "SO_KEEPALIVE must be enabled");
        assert_eq!(
            sock.keepalive_time().unwrap(),
            Duration::from_secs(20),
            "TCP_KEEPIDLE stays at 20s -- matching the edge after its revert"
        );
        assert_eq!(
            sock.keepalive_interval().unwrap(),
            Duration::from_secs(20),
            "TCP_KEEPINTVL stays at 20s -- matching the edge after its revert"
        );
        assert!(
            sock.keepalive_retries().unwrap() > 3,
            "TCP_KEEPCNT must be left at the OS default (~9 on Linux), NOT bounded to 3: \
             an explicit low bound is what killed quiet in-flight connections early"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn tcp_tls_connect_with_alpns_sni_times_out_instead_of_hanging_forever_57() {
        // ct-agent#57: a peer that accepts the TCP connection and then never speaks TLS
        // at all (the post-connect analog of a black-holed SYN -- both leave this call
        // with nothing to wait on but time) must not hang forever. Bind a real listener,
        // accept the connection, and deliberately never write a single TLS byte.
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let _held = tokio::spawn(async move {
            // Held for the test's lifetime so the socket stays open (connected, silent)
            // rather than the peer resetting it, which would surface as a fast connection
            // error instead of exercising the timeout path this test is about.
            let (stream, _) = listener.accept().await.unwrap();
            std::future::pending::<()>().await;
            drop(stream);
        });
        let (cert, _key) = self_signed().unwrap();

        let started = tokio::time::Instant::now();
        let result = tcp_tls_connect_with_alpns_sni(addr, cert, &[b"ct-edge"], DEFAULT_SNI).await;
        let elapsed = started.elapsed();

        assert!(result.is_err(), "a peer that never speaks TLS must surface as an error, not hang");
        assert_eq!(
            elapsed, TCP_TLS_CONNECT_TIMEOUT,
            "must fail at exactly the timeout bound (virtual clock, #57) -- not immediately \
             (which would mean the connect itself failed for an unrelated reason) and not \
             later (which would mean something is still unbounded)"
        );
    }

    #[tokio::test]
    async fn direct_listener_accepts_a_connection() {
        // M11.3b: the Agent's direct-path listener accepts a Client that trusts
        // its advertised cert and connects directly (bypassing the Edge relay).
        let (listener, cert) =
            build_direct_listener_at((Ipv4Addr::LOCALHOST, 0).into()).expect("listener");
        let addr = listener.local_addr().expect("addr");

        let srv = tokio::spawn(async move {
            let conn = listener.accept().await.unwrap().await.unwrap();
            let (mut s, mut r) = conn.accept_bi().await.unwrap();
            let data = r.read_to_end(64).await.unwrap();
            s.write_all(&data).await.unwrap();
            s.finish().unwrap();
            conn.closed().await;
        });

        let client = ct_edge::transport::build_client_endpoint(cert).expect("client");
        let conn = client
            .connect(addr, "localhost")
            .expect("cfg")
            .await
            .expect("direct conn");
        let (mut s, mut r) = conn.open_bi().await.unwrap();
        s.write_all(b"direct-hello").await.unwrap();
        s.finish().unwrap();
        let echoed = r.read_to_end(64).await.unwrap();
        assert_eq!(echoed, b"direct-hello", "direct listener accepts and echoes");
        conn.close(0u32.into(), b"done");
        let _ = srv.await;
    }

    #[tokio::test]
    async fn agent_connects_and_registers_over_tls_tcp() {
        // issue #3 / P1.2c-4: the agent dials the real edge over TLS-TCP and
        // registers ('A') through the edge's TCP handler, which parks it.
        use ct_common::pow::Challenge;
        use ct_edge::pki::{build_dual_edge_from_ca, Ca};
        use ct_edge::serve::serve_tcp_connection;
        use ct_edge::state::EdgeState;
        use quinn::Connection;

        let ca = Ca::new("test-ca").expect("ca");
        let (_ep, tcp_listener, acceptor, ca_root) = build_dual_edge_from_ca(
            &ca,
            (Ipv4Addr::LOCALHOST, 0).into(),
            (Ipv4Addr::LOCALHOST, 0).into(),
            vec!["localhost".to_string()],
        )
        .await
        .expect("dual edge");
        let tcp_addr = tcp_listener.local_addr().unwrap();
        let token = RoutingToken([0x77; 32]);
        let state = std::sync::Arc::new(EdgeState::<Connection>::new());
        let challenge = Challenge {
            nonce: [0u8; 16],
            difficulty: 0,
        };

        // Minimal edge TCP loop: accept one TLS connection, serve it.
        let state_e = state.clone();
        let edge = tokio::spawn(async move {
            let (tcp, peer) = tcp_listener.accept().await.unwrap();
            let tls = acceptor.accept(tcp).await.unwrap();
            // The trailing None is ct-edge's per-connection cap (no cap in this test);
            // peer.ip() (#603) is the real accept()-time address.
            let _ = serve_tcp_connection(tls, &state_e, &challenge, None, peer.ip()).await;
        });

        // Agent: connect over TLS-TCP (trusting the CA root) and register.
        let mut stream = tcp_tls_connect(tcp_addr, ca_root)
            .await
            .expect("agent TLS-TCP connect");
        register_tunnel_stream(&mut stream, &token)
            .await
            .expect("register over TLS-TCP");

        // The edge's 'A' handler parked this TCP agent.
        for _ in 0..100 {
            if state.has_tcp_agent(&token) {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert!(
            state.has_tcp_agent(&token),
            "agent registered over TLS-TCP and is parked at the edge"
        );
        edge.abort();
    }

    #[tokio::test]
    async fn agent_registers_through_the_443_front_door_via_alpn() {
        // #46 FB-b: the agent's TLS-TCP connect advertises ALPN=ct-edge, so the
        // unified :443 front door (#31 FD2) classifies it as EdgeRelay and routes
        // it to serve_tcp_connection — the firewall-fallback register path. Same as
        // the direct-listener test above, but the edge runs the FRONT DOOR.
        use ct_common::pow::Challenge;
        use ct_edge::pki::{build_dual_edge_from_ca, Ca};
        use ct_edge::serve::serve_front_door;
        use ct_edge::state::EdgeState;
        use quinn::Connection;

        let ca = Ca::new("test-ca").expect("ca");
        let (_ep, tcp_listener, acceptor, ca_root) = build_dual_edge_from_ca(
            &ca,
            (Ipv4Addr::LOCALHOST, 0).into(),
            (Ipv4Addr::LOCALHOST, 0).into(),
            vec!["localhost".to_string()],
        )
        .await
        .expect("dual edge");
        let fd_addr = tcp_listener.local_addr().unwrap();
        let token = RoutingToken([0x46; 32]);
        let state = std::sync::Arc::new(EdgeState::<Connection>::new());
        let challenge = Challenge {
            nonce: [0u8; 16],
            difficulty: 0,
        };

        // Edge FRONT DOOR: classify by ALPN/SNI and dispatch (no portal wired).
        let state_e = state.clone();
        let edge = tokio::spawn(async move {
            let (tcp, _) = tcp_listener.accept().await.unwrap();
            let proxies: std::collections::HashMap<String, ct_edge::serve::ProxyTarget> =
                std::collections::HashMap::new();
            // The two trailing Nones are ct-edge's per-connection cap and admission permit.
            let _ = serve_front_door(tcp, &state_e, &acceptor, &proxies, None, &challenge, None, None, None, None, None, None, None).await;
        });

        // Agent: TLS-TCP connect (ALPN=ct-edge set in tcp_tls_connect) + register.
        let mut stream = tcp_tls_connect(fd_addr, ca_root)
            .await
            .expect("agent TLS-TCP connect via the front door");
        register_tunnel_stream(&mut stream, &token)
            .await
            .expect("register through the :443 front door");

        for _ in 0..100 {
            if state.has_tcp_agent(&token) {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert!(
            state.has_tcp_agent(&token),
            "agent registered through the front door (ALPN=ct-edge -> EdgeRelay)"
        );
        edge.abort();
    }

    /// Accept one TCP connection on `listener` and return the raw ClientHello's SNI and
    /// ALPN offer, without completing the handshake — the only place those two values are
    /// observable is the plaintext ClientHello, which is exactly what a DPI middlebox sees.
    async fn observe_client_hello(
        listener: tokio::net::TcpListener,
    ) -> (Option<String>, Vec<Vec<u8>>) {
        let (tcp, _) = listener.accept().await.unwrap();
        let start = tokio_rustls::LazyConfigAcceptor::new(rustls::server::Acceptor::default(), tcp)
            .await
            .expect("read ClientHello");
        let hello = start.client_hello();
        let sni = hello.server_name().map(|s| s.to_string());
        let alpn = hello
            .alpn()
            .map(|it| it.map(|p| p.to_vec()).collect())
            .unwrap_or_default();
        (sni, alpn)
    }

    #[tokio::test]
    async fn the_boring_fallback_dial_puts_h2_and_the_invalid_sni_on_the_wire() {
        // #106 boring-alpn (real 2026-08-12 support case): the whole point of this rung is
        // what a middlebox sees in the plaintext ClientHello. The distinctive
        // `ct-edge-channel` ALPN and the obviously-wrong `localhost` SNI are the two
        // fingerprints that got the tester's join dropped, so assert the ACTUAL bytes
        // offered, not just that the wrapper compiles.
        install_crypto_provider();
        let listener = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(observe_client_hello(listener));

        let (cert, _key) = self_signed().unwrap();
        // The handshake cannot complete (the server never answers), which is fine: the
        // ClientHello is already on the wire by then.
        let _ = tcp_tls_connect_channel_boring(addr, cert).await;

        let (sni, alpn) = server.await.unwrap();
        assert_eq!(
            sni.as_deref(),
            Some(CHANNEL_FALLBACK_SNI),
            "the fallback rung presents the reserved .invalid SNI, not {DEFAULT_SNI:?}"
        );
        // #500 K2 (v0.4.13): [h2, http/1.1] -- both ids ordinary web ALPNs, camouflage
        // preserved; a current edge selects http/1.1 as the keepalive signal, an old edge
        // (h2-only list) keeps behaving exactly as before.
        assert_eq!(
            alpn,
            vec![CHANNEL_FALLBACK_ALPN.to_vec(), b"http/1.1".to_vec()],
            "the boring offer is the ordinary [h2, http/1.1] pair"
        );
        assert_eq!(CHANNEL_FALLBACK_SNI, "edge-cdn.invalid", "locked with the edge front door");
        assert_eq!(CHANNEL_FALLBACK_ALPN, b"h2", "locked with the edge front door");
    }

    /// #25 (the v0.4.14 compatibility promise, previously untested): [`ka_negotiated`]
    /// is the half of the phase-marker gate that keeps a legacy edge byte-identical —
    /// complete a REAL TLS handshake with [`tcp_tls_connect_channel`] against a server
    /// that only speaks the legacy channel id and assert the dial is classified non-KA
    /// (so no `[0xFF, phase]` preamble may ever be sent there); a `-ka`-selecting
    /// server is the positive control.
    #[tokio::test]
    async fn ka_negotiated_is_false_on_a_legacy_alpn_edge_and_true_on_a_ka_edge_25() {
        install_crypto_provider();
        async fn handshake_with_server_alpns(
            alpns: Vec<Vec<u8>>,
        ) -> tokio_rustls::client::TlsStream<TcpStream> {
            let (cert, key) = self_signed().unwrap();
            let mut sc = crate::tls_config::server_builder()
                .with_no_client_auth()
                .with_single_cert(vec![cert.clone()], key)
                .unwrap();
            sc.alpn_protocols = alpns;
            let acceptor = tokio_rustls::TlsAcceptor::from(std::sync::Arc::new(sc));
            let listener = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
            let addr = listener.local_addr().unwrap();
            tokio::spawn(async move {
                let (tcp, _) = listener.accept().await.unwrap();
                if let Ok(mut tls) = acceptor.accept(tcp).await {
                    // Hold the accepted stream open until the client side is done.
                    let _ = tokio::io::AsyncReadExt::read(&mut tls, &mut [0u8; 1]).await;
                }
            });
            tcp_tls_connect_channel(addr, cert).await.expect("handshake completes")
        }

        let legacy = handshake_with_server_alpns(vec![b"ct-edge-channel".to_vec()]).await;
        assert!(
            !ka_negotiated(&legacy),
            "a legacy-only edge must classify non-KA -- no marker, no NUL keepalive"
        );
        let ka = handshake_with_server_alpns(vec![
            b"ct-edge-channel-ka".to_vec(),
            b"ct-edge-channel".to_vec(),
        ])
        .await;
        assert!(ka_negotiated(&ka), "a -ka-selecting edge classifies KA-generation");
    }

    #[tokio::test]
    async fn the_existing_channel_front_door_dial_keeps_its_alpn_and_sni() {
        // The DPI-resistant rung is ADDITIVE: the established `ct-edge-channel` route must
        // keep offering exactly what today's edge classifies on, or every network where the
        // current fallback already works would silently re-route (the edge now dispatches on
        // SNI as well). This pins that the boring dialer did not leak into the shared path.
        install_crypto_provider();
        let listener = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(observe_client_hello(listener));

        let (cert, _key) = self_signed().unwrap();
        let _ = tcp_tls_connect_channel(addr, cert).await;

        let (sni, alpn) = server.await.unwrap();
        assert_eq!(sni.as_deref(), Some(DEFAULT_SNI), "unchanged SNI on the established route");
        // #500 K2 (v0.4.13): the -ka id is offered FIRST, the legacy id stays as the
        // fallback every old edge selects -- the route itself is unchanged (both ids
        // classify to the channel broker).
        assert_eq!(
            alpn,
            vec![b"ct-edge-channel-ka".to_vec(), b"ct-edge-channel".to_vec()],
            "the channel offer is [ka, legacy] with the legacy id preserved"
        );
    }

    #[tokio::test]
    async fn front_door_sni_override_reaches_the_wire_on_channel_and_relay_dials() {
        // CT_CHANNEL_FRONT_DOOR_SNI: the channel dial keeps its ALPN offer but presents the
        // custom SNI; the relay dial keeps `ct-edge-relay`; None stays DEFAULT_SNI.
        install_crypto_provider();
        let (cert, _key) = self_signed().unwrap();
        for (sni, expect) in [(Some("core.cads.inf.haw-hamburg.de"), "core.cads.inf.haw-hamburg.de"), (None, DEFAULT_SNI)] {
            let listener = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
            let addr = listener.local_addr().unwrap();
            let server = tokio::spawn(observe_client_hello(listener));
            let _ = tcp_tls_connect_channel_sni(addr, cert.clone(), sni).await;
            let (got, alpn) = server.await.unwrap();
            assert_eq!(got.as_deref(), Some(expect));
            assert_eq!(alpn, vec![b"ct-edge-channel-ka".to_vec(), b"ct-edge-channel".to_vec()]);

            let listener = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
            let addr = listener.local_addr().unwrap();
            let server = tokio::spawn(observe_client_hello(listener));
            let _ = tcp_tls_connect_relay_sni(addr, cert.clone(), sni).await;
            let (got, alpn) = server.await.unwrap();
            assert_eq!(got.as_deref(), Some(expect));
            assert_eq!(alpn, vec![b"ct-edge-relay".to_vec()]);
        }
    }

    #[test]
    fn validate_front_door_sni_accepts_dns_names_only() {
        assert_eq!(validate_front_door_sni(" core.cads.inf.haw-hamburg.de ").unwrap(), "core.cads.inf.haw-hamburg.de");
        for bad in ["", "192.0.2.1", "::1", "a b", "a..b", "-x.example"] {
            assert!(validate_front_door_sni(bad).is_err(), "{bad:?}");
        }
    }

    #[tokio::test]
    async fn register_tunnel_stream_sends_role_and_token_and_reads_ok() {
        // issue #3 / P1.2c-2: the TCP-fallback register primitive writes
        // 'A' | token(32) and accepts the edge's OK over a generic stream.
        let (mut agent_side, mut edge_side) = tokio::io::duplex(1024);
        let token = RoutingToken([0x42; 32]);

        // Mock edge: read role+token, verify, ack "OK".
        let t = token.clone();
        let edge = tokio::spawn(async move {
            let mut hdr = [0u8; 33];
            edge_side.read_exact(&mut hdr).await.unwrap();
            assert_eq!(hdr[0], b'A', "role byte");
            assert_eq!(&hdr[1..], &t.0, "token echoed");
            edge_side.write_all(b"OK").await.unwrap();
            edge_side.flush().await.unwrap();
        });

        register_tunnel_stream(&mut agent_side, &token)
            .await
            .expect("register over a TLS-TCP-style stream");
        edge.await.unwrap();
    }

    #[tokio::test]
    async fn register_tunnel_stream_browser_sends_b_frame_token_and_host() {
        // issue #41 FB3: the browser-mode TCP fallback writes a single
        // 'B' | token(32) | host_len(u16 BE) | host frame and accepts the OK.
        let (mut agent_side, mut edge_side) = tokio::io::duplex(1024);
        let token = RoutingToken([0x37; 32]);
        let host = "help.bunsenbrenner.org";

        let t = token.clone();
        let edge = tokio::spawn(async move {
            let mut role = [0u8; 1];
            edge_side.read_exact(&mut role).await.unwrap();
            assert_eq!(role[0], b'B', "browser register role byte");
            let mut tok = [0u8; 32];
            edge_side.read_exact(&mut tok).await.unwrap();
            assert_eq!(&tok, &t.0, "token echoed");
            let mut len = [0u8; 2];
            edge_side.read_exact(&mut len).await.unwrap();
            let n = u16::from_be_bytes(len) as usize;
            let mut host_buf = vec![0u8; n];
            edge_side.read_exact(&mut host_buf).await.unwrap();
            assert_eq!(host_buf, b"help.bunsenbrenner.org", "hostname echoed");
            edge_side.write_all(b"OK").await.unwrap();
            edge_side.flush().await.unwrap();
        });

        register_tunnel_stream_browser(&mut agent_side, &token, host)
            .await
            .expect("browser-register over a TLS-TCP-style stream");
        edge.await.unwrap();
    }

    #[tokio::test]
    async fn register_tunnel_stream_browser_ping_capable_sends_l_and_an_otherwise_identical_frame() {
        // The Browser-Plane counterpart to 'K'. 'K' only ever covered the Noise path,
        // so a CT_AGENT_MODE=browser agent -- which registers with 'B' -- could not
        // get the ping treatment at all, and kept flapping on every release. Its
        // parked fallback connection dies after ~10-15s idle when the path's
        // middlebox ignores ACK-only keepalives (measured live: 5s request spacing
        // -> 4/4 OK, 20s spacing -> 1/4).
        //
        // Pin that 'L' differs from 'B' in the role byte ONLY: same token, same
        // length-prefixed hostname, same 2-byte ack. Anything else would make the
        // two arms diverge on the edge, which is exactly what the shared
        // `admit_tcp_agent_b` there is built to prevent.
        let (mut agent_side, mut edge_side) = tokio::io::duplex(1024);
        let token = RoutingToken([0x41; 32]);
        let host = "sort.bunsenbrenner.org";

        let t = token.clone();
        let edge = tokio::spawn(async move {
            let mut role = [0u8; 1];
            edge_side.read_exact(&mut role).await.unwrap();
            assert_eq!(role[0], b'L', "ping-capable browser role byte");
            let mut tok = [0u8; 32];
            edge_side.read_exact(&mut tok).await.unwrap();
            assert_eq!(&tok, &t.0, "token echoed, exactly as in 'B'");
            let mut len = [0u8; 2];
            edge_side.read_exact(&mut len).await.unwrap();
            let n = u16::from_be_bytes(len) as usize;
            let mut host_buf = vec![0u8; n];
            edge_side.read_exact(&mut host_buf).await.unwrap();
            assert_eq!(host_buf, b"sort.bunsenbrenner.org", "hostname echoed, exactly as in 'B'");
            edge_side.write_all(b"OK").await.unwrap();
            edge_side.flush().await.unwrap();
        });

        register_tunnel_stream_browser_ping_capable(&mut agent_side, &token, host)
            .await
            .expect("ping-capable browser-register over a TLS-TCP-style stream");
        edge.await.unwrap();
    }

    #[tokio::test]
    async fn register_tunnel_stream_browser_framed_capable_sends_f_and_an_otherwise_identical_frame()
    {
        // #528: 'F' is 'L' with a framed relay phase. The REGISTRATION frame must stay
        // byte-identical apart from the role byte -- the edge admits all three browser
        // roles ('B'/'L'/'F') through one shared parser, so any divergence here would
        // fork that parser for no reason. What differs comes strictly after STOP.
        let (mut agent_side, mut edge_side) = tokio::io::duplex(1024);
        let token = RoutingToken([0x4f; 32]);
        let host = "sort.bunsenbrenner.org";

        let t = token.clone();
        let edge = tokio::spawn(async move {
            let mut role = [0u8; 1];
            edge_side.read_exact(&mut role).await.unwrap();
            assert_eq!(role[0], b'F', "framed browser role byte");
            let mut tok = [0u8; 32];
            edge_side.read_exact(&mut tok).await.unwrap();
            assert_eq!(&tok, &t.0, "token echoed, exactly as in 'B'/'L'");
            let mut len = [0u8; 2];
            edge_side.read_exact(&mut len).await.unwrap();
            let n = u16::from_be_bytes(len) as usize;
            let mut host_buf = vec![0u8; n];
            edge_side.read_exact(&mut host_buf).await.unwrap();
            assert_eq!(host_buf, host.as_bytes(), "hostname echoed, exactly as in 'B'/'L'");
            edge_side.write_all(b"OK").await.unwrap();
            edge_side.flush().await.unwrap();
        });

        register_tunnel_stream_browser_framed_capable(&mut agent_side, &token, host)
            .await
            .expect("framed browser-register over a TLS-TCP-style stream");
        edge.await.unwrap();
    }

    #[tokio::test]
    async fn the_framed_registration_keeps_the_park_phase_byte_for_byte() {
        // #528's contract in one test: 'F' changes ONLY what follows the STOP byte.
        // The park phase (PING/PONG, then a lone 0xFB) is the shared `'L'` one, so a
        // framed agent must answer pings exactly as before -- and the first byte after
        // STOP is already relay FRAMING, not raw payload.
        let (mut agent_side, mut edge_side) = tokio::io::duplex(1024);
        let token = RoutingToken([0x4e; 32]);
        let host = "sort.bunsenbrenner.org";

        let edge = tokio::spawn(async move {
            let mut role = [0u8; 1];
            edge_side.read_exact(&mut role).await.unwrap();
            assert_eq!(role[0], b'F');
            let mut tok = [0u8; 32];
            edge_side.read_exact(&mut tok).await.unwrap();
            let mut len = [0u8; 2];
            edge_side.read_exact(&mut len).await.unwrap();
            let mut host_buf = vec![0u8; u16::from_be_bytes(len) as usize];
            edge_side.read_exact(&mut host_buf).await.unwrap();
            edge_side.write_all(b"OK").await.unwrap();
            edge_side.flush().await.unwrap();

            let mut ping = [0u8; 9];
            ping[0] = TCP_PING_MAGIC;
            ping[1..].copy_from_slice(&7u64.to_be_bytes());
            edge_side.write_all(&ping).await.unwrap();
            edge_side.flush().await.unwrap();
            let mut pong = [0u8; 9];
            edge_side.read_exact(&mut pong).await.unwrap();
            assert_eq!(pong[0], TCP_PONG_MAGIC, "a framed agent still PONGs while parked");
            assert_eq!(&pong[1..], &7u64.to_be_bytes());

            // STOP and the first relay frame in one write: the agent must consume the
            // single STOP byte and leave the DATA frame's discriminator untouched.
            let mut after = vec![TCP_PING_STOP];
            ct_common::fallback_framing::FrameWriter::new(&mut after)
                .data(b"hi")
                .await
                .unwrap();
            edge_side.write_all(&after).await.unwrap();
            edge_side.flush().await.unwrap();
        });

        register_tunnel_stream_browser_framed_capable(&mut agent_side, &token, host)
            .await
            .expect("register");
        await_ping_phase_end(&mut agent_side).await.expect("ping phase ends at STOP");
        assert_eq!(
            ct_common::fallback_framing::FrameReader::new(&mut agent_side).next().await.unwrap(),
            Some(ct_common::fallback_framing::Frame::Data(b"hi".to_vec())),
            "the bytes after STOP parse as a relay frame -- no park byte leaked into them"
        );
        edge.await.unwrap();
    }

    #[tokio::test]
    async fn a_ping_capable_browser_registration_answers_pings_then_relays_after_stop() {
        // End-to-end shape of the 'L' path as the agent sees it: register, answer the
        // Edge's PINGs while parked, and treat the first byte AFTER stop as relayed
        // browser data -- not as another ping frame. `await_ping_phase_end` is shared
        // with 'K', so this proves it composes correctly with the browser frame too.
        let (mut agent_side, mut edge_side) = tokio::io::duplex(1024);
        let token = RoutingToken([0x42; 32]);
        let host = "sort.bunsenbrenner.org";

        let edge = tokio::spawn(async move {
            // Consume the 'L' registration frame.
            let mut role = [0u8; 1];
            edge_side.read_exact(&mut role).await.unwrap();
            assert_eq!(role[0], b'L');
            let mut tok = [0u8; 32];
            edge_side.read_exact(&mut tok).await.unwrap();
            let mut len = [0u8; 2];
            edge_side.read_exact(&mut len).await.unwrap();
            let mut host_buf = vec![0u8; u16::from_be_bytes(len) as usize];
            edge_side.read_exact(&mut host_buf).await.unwrap();
            edge_side.write_all(b"OK").await.unwrap();
            edge_side.flush().await.unwrap();

            // Two ping/pong round trips while "parked", each echoed with its counter.
            for counter in [1u64, 2u64] {
                let mut ping = [0u8; 9];
                ping[0] = 0xF9;
                ping[1..].copy_from_slice(&counter.to_be_bytes());
                edge_side.write_all(&ping).await.unwrap();
                edge_side.flush().await.unwrap();
                let mut pong = [0u8; 9];
                edge_side.read_exact(&mut pong).await.unwrap();
                assert_eq!(pong[0], 0xFA, "PONG magic");
                assert_eq!(&pong[1..], &counter.to_be_bytes(), "counter echoed verbatim");
            }

            // STOP, then a real relayed byte in the SAME write -- the sharp case: the
            // agent must consume exactly the 1-byte STOP and leave the payload intact.
            edge_side.write_all(&[0xFB, b'X']).await.unwrap();
            edge_side.flush().await.unwrap();
        });

        register_tunnel_stream_browser_ping_capable(&mut agent_side, &token, host)
            .await
            .expect("register");
        await_ping_phase_end(&mut agent_side).await.expect("ping phase ends at STOP");

        let mut first_relayed = [0u8; 1];
        agent_side.read_exact(&mut first_relayed).await.expect("relayed byte follows STOP");
        assert_eq!(
            first_relayed[0], b'X',
            "the byte after STOP is relayed payload -- no ping byte may leak into it"
        );
        edge.await.unwrap();
    }

    #[tokio::test]
    async fn register_tunnel_stream_ping_capable_sends_k_and_the_same_token_frame() {
        // ct-agent#15: the 'K' registration is byte-identical to 'A' except for
        // the role byte -- 'K' | token(32), then the same 2-byte OK ack.
        let (mut agent_side, mut edge_side) = tokio::io::duplex(1024);
        let token = RoutingToken([0x5a; 32]);

        let t = token.clone();
        let edge = tokio::spawn(async move {
            let mut hdr = [0u8; 33];
            edge_side.read_exact(&mut hdr).await.unwrap();
            assert_eq!(hdr[0], b'K', "ping-capable role byte");
            assert_eq!(&hdr[1..], &t.0, "token echoed");
            edge_side.write_all(b"OK").await.unwrap();
            edge_side.flush().await.unwrap();
        });

        register_tunnel_stream_ping_capable(&mut agent_side, &token)
            .await
            .expect("ping-capable register over a TLS-TCP-style stream");
        edge.await.unwrap();
    }

    #[tokio::test]
    async fn ping_phase_answers_every_ping_with_a_counter_echoing_pong_then_stops() {
        // ct-agent#15 core contract: PING 0xF9|counter(8 BE) -> PONG
        // 0xFA|<same counter>, repeated, until the single-byte STOP 0xFB ends
        // the phase. Counters are deliberately NOT 0,1,2 so a PONG that echoed
        // a loop index instead of the received counter would fail here.
        let (mut agent_side, mut edge_side) = tokio::io::duplex(1024);
        let counters: [u64; 3] = [0, 7, u64::MAX];

        let edge = tokio::spawn(async move {
            for c in counters {
                let mut ping = [0u8; 9];
                ping[0] = TCP_PING_MAGIC;
                ping[1..].copy_from_slice(&c.to_be_bytes());
                edge_side.write_all(&ping).await.unwrap();
                edge_side.flush().await.unwrap();

                let mut pong = [0u8; 9];
                edge_side.read_exact(&mut pong).await.unwrap();
                assert_eq!(pong[0], TCP_PONG_MAGIC, "PONG magic byte");
                assert_eq!(
                    u64::from_be_bytes(pong[1..].try_into().unwrap()),
                    c,
                    "PONG echoes the PING's counter verbatim"
                );
            }
            edge_side.write_all(&[TCP_PING_STOP]).await.unwrap();
            edge_side.flush().await.unwrap();
            edge_side
        });

        await_ping_phase_end(&mut agent_side)
            .await
            .expect("ping phase ends cleanly on STOP");
        edge.await.unwrap();
    }

    /// F7: an Edge that goes silent in the ping phase (or stops halfway through a PING) ends the
    /// worker after the silence bound instead of leaving it to TCP keepalive; a live Edge that
    /// pings within the bound is not affected.
    #[tokio::test(start_paused = true)]
    async fn ping_phase_gives_up_on_a_silent_edge() {
        let (mut agent_side, mut edge_side) = tokio::io::duplex(1024);
        let silence = Duration::from_secs(60);
        let agent = tokio::spawn(async move { await_ping_phase_end_within(&mut agent_side, silence).await });
        // A ping inside the bound resets the clock ...
        tokio::time::sleep(Duration::from_secs(50)).await;
        let mut ping = vec![TCP_PING_MAGIC];
        ping.extend_from_slice(&7u64.to_be_bytes());
        edge_side.write_all(&ping).await.unwrap();
        let mut pong = [0u8; 9];
        edge_side.read_exact(&mut pong).await.unwrap();
        tokio::time::sleep(Duration::from_secs(50)).await;
        assert!(!agent.is_finished(), "50 s after a ping is inside the bound");
        // ... and then the Edge says nothing at all.
        tokio::time::sleep(Duration::from_secs(20)).await;
        let err = agent.await.unwrap().expect_err("a silent edge ends the ping phase");
        assert!(err.to_string().contains("sent nothing"), "{err}");

        // Silence in the middle of a PING (the counter never arrives) is silence too.
        let (mut agent_side, mut edge_side) = tokio::io::duplex(1024);
        let agent = tokio::spawn(async move { await_ping_phase_end_within(&mut agent_side, silence).await });
        edge_side.write_all(&[TCP_PING_MAGIC, 0, 0]).await.unwrap();
        tokio::time::sleep(Duration::from_secs(61)).await;
        assert!(agent.await.unwrap().is_err());
    }

    #[tokio::test]
    async fn ping_phase_consumes_the_stop_byte_and_not_one_byte_more() {
        // The whole point of the single-byte STOP sentinel: the Noise handshake
        // that follows must start on a byte-exact stream boundary. STOP is 1
        // byte while PING is 9, so a reader that blindly pulled 9 bytes per
        // frame would swallow the first 8 handshake bytes. Write STOP
        // immediately followed by relayed payload and prove every payload byte
        // survives untouched.
        let (mut agent_side, mut edge_side) = tokio::io::duplex(1024);
        const RELAYED: &[u8] = b"\xe9first-noise-handshake-bytes";

        let edge = tokio::spawn(async move {
            let mut ping = [0u8; 9];
            ping[0] = TCP_PING_MAGIC;
            ping[1..].copy_from_slice(&42u64.to_be_bytes());
            edge_side.write_all(&ping).await.unwrap();
            let mut pong = [0u8; 9];
            edge_side.read_exact(&mut pong).await.unwrap();
            // STOP and the relayed bytes in ONE write: nothing about the
            // hand-off may depend on them arriving in separate segments.
            let mut tail = vec![TCP_PING_STOP];
            tail.extend_from_slice(RELAYED);
            edge_side.write_all(&tail).await.unwrap();
            edge_side.flush().await.unwrap();
            edge_side
        });

        await_ping_phase_end(&mut agent_side).await.unwrap();
        let mut relayed = [0u8; RELAYED.len()];
        agent_side.read_exact(&mut relayed).await.unwrap();
        assert_eq!(
            &relayed, RELAYED,
            "the post-STOP stream is handed off completely unmodified"
        );
        let _edge = edge.await.unwrap();
    }

    #[tokio::test]
    async fn ping_phase_rejects_an_unexpected_discriminator_byte() {
        // A conforming Edge only ever writes 0xF9 or 0xFB before the hand-off,
        // so anything else means a desynchronised stream / non-conforming peer.
        // Feeding that to the Noise handshake would fail later and far more
        // confusingly, so it is surfaced here as a connection error.
        let (mut agent_side, mut edge_side) = tokio::io::duplex(1024);
        let edge = tokio::spawn(async move {
            edge_side.write_all(&[0x01]).await.unwrap();
            edge_side.flush().await.unwrap();
            edge_side
        });
        let e = await_ping_phase_end(&mut agent_side)
            .await
            .expect_err("a non-PING/non-STOP byte is a protocol violation");
        assert!(
            e.to_string().contains("0x01"),
            "the offending byte is named in the error: {e}"
        );
        let _edge = edge.await.unwrap();
    }

    #[tokio::test]
    async fn ping_phase_propagates_eof_mid_frame() {
        // The Edge died between the PING discriminator and its counter. The
        // stream is unusable; propagate rather than hand a truncated frame on.
        let (mut agent_side, mut edge_side) = tokio::io::duplex(1024);
        tokio::spawn(async move {
            edge_side.write_all(&[TCP_PING_MAGIC, 0x00]).await.unwrap();
            edge_side.flush().await.unwrap();
            drop(edge_side);
        });
        assert!(
            await_ping_phase_end(&mut agent_side).await.is_err(),
            "a truncated PING frame is a connection error"
        );
    }

    #[tokio::test]
    async fn ping_capable_registration_round_trips_over_a_real_tcp_socket() {
        // End-to-end over a real socket rather than an in-memory duplex: a fake
        // Edge that implements just the 'K' admission + one real PING/PONG +
        // STOP + a payload echo, driven by the real client functions. Proves
        // the register -> ping-phase -> hand-off sequence works when the frames
        // can be split across real TCP segments.
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let token = RoutingToken([0x6b; 32]);

        let t = token.clone();
        let edge = tokio::spawn(async move {
            let (mut s, _) = listener.accept().await.unwrap();
            let mut hdr = [0u8; 33];
            s.read_exact(&mut hdr).await.unwrap();
            assert_eq!(hdr[0], b'K');
            assert_eq!(&hdr[1..], &t.0);
            s.write_all(b"OK").await.unwrap();

            // One parked PING round trip, fully awaited (as the real Edge does).
            let mut ping = [0u8; 9];
            ping[0] = TCP_PING_MAGIC;
            ping[1..].copy_from_slice(&9u64.to_be_bytes());
            s.write_all(&ping).await.unwrap();
            let mut pong = [0u8; 9];
            s.read_exact(&mut pong).await.unwrap();
            assert_eq!(pong[0], TCP_PONG_MAGIC);
            assert_eq!(u64::from_be_bytes(pong[1..].try_into().unwrap()), 9);

            // A Client arrived: STOP, then relay (echo one payload).
            s.write_all(&[TCP_PING_STOP]).await.unwrap();
            let mut payload = [0u8; 5];
            s.read_exact(&mut payload).await.unwrap();
            s.write_all(&payload).await.unwrap();
            s.flush().await.unwrap();
        });

        let mut stream = TcpStream::connect(addr).await.unwrap();
        register_tunnel_stream_ping_capable(&mut stream, &token)
            .await
            .unwrap();
        await_ping_phase_end(&mut stream).await.unwrap();
        stream.write_all(b"relay").await.unwrap();
        let mut back = [0u8; 5];
        stream.read_exact(&mut back).await.unwrap();
        assert_eq!(&back, b"relay", "post-STOP payload relays verbatim");
        edge.await.unwrap();
    }

    #[tokio::test]
    async fn a_legacy_edge_drops_a_k_registration_without_any_ack() {
        // The compatibility premise, pinned as a test: a pre-'K' Edge does NOT
        // reply "NO" to an unknown role byte -- it treats it as a hard protocol
        // error and closes the connection with no ack at all. So the failure the
        // caller's fallback must trigger on is an EOF reading the ack, not a
        // "NO". (The 'A' path's own "NO" rejection is covered separately by
        // register_tunnel_stream_errors_on_non_ok_ack.)
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let edge = tokio::spawn(async move {
            let (mut s, _) = listener.accept().await.unwrap();
            let mut role = [0u8; 1];
            s.read_exact(&mut role).await.unwrap();
            assert_eq!(role[0], b'K');
            drop(s); // unknown role byte -> hard error, connection dropped
        });
        let mut stream = TcpStream::connect(addr).await.unwrap();
        let r = register_tunnel_stream_ping_capable(&mut stream, &RoutingToken([0x11; 32])).await;
        let err = r.expect_err("a legacy Edge's ack-less drop surfaces as a registration error");
        assert!(
            !is_registration_refusal(&err),
            "#45 slice 3: an ack-less drop is a transport failure, never the Edge's `NO` -- \
             it must not count toward the revocation view: {err}"
        );
        edge.await.unwrap();
    }

    #[tokio::test]
    async fn register_tunnel_stream_errors_on_non_ok_ack() {
        let (mut agent_side, mut edge_side) = tokio::io::duplex(1024);
        let token = RoutingToken([0x01; 32]);
        let edge = tokio::spawn(async move {
            let mut hdr = [0u8; 33];
            edge_side.read_exact(&mut hdr).await.unwrap();
            edge_side.write_all(b"NO").await.unwrap(); // rejection
            edge_side.flush().await.unwrap();
        });
        let r = register_tunnel_stream(&mut agent_side, &token).await;
        let err = r.expect_err("a non-OK ack is a rejection");
        assert!(err.to_string().contains("rejected tunnel registration"), "{err}");
        assert!(
            is_registration_refusal(&err),
            "#45 slice 3: the Edge's wire `NO` is the typed RegistrationRefused"
        );
        edge.await.unwrap();
    }

    #[tokio::test]
    async fn register_tunnel_stream_treats_only_the_edges_no_as_a_typed_refusal_for_revocation() {
        // #45 slice 3: the revocation view must only ever be fed by the Edge's
        // literal refusal vocabulary. An unknown 2-byte reply is still an error
        // (the stream is unusable), but NOT a RegistrationRefused.
        let (mut agent_side, mut edge_side) = tokio::io::duplex(1024);
        let edge = tokio::spawn(async move {
            let mut hdr = [0u8; 33];
            edge_side.read_exact(&mut hdr).await.unwrap();
            edge_side.write_all(b"??").await.unwrap();
            edge_side.flush().await.unwrap();
        });
        let err = register_tunnel_stream(&mut agent_side, &RoutingToken([0x01; 32]))
            .await
            .expect_err("an unknown ack is still a failed registration");
        assert!(!is_registration_refusal(&err), "unknown ack is not the Edge's `NO`: {err}");
        edge.await.unwrap();
    }

    #[tokio::test(start_paused = true)]
    async fn register_tunnel_stream_ack_times_out_instead_of_hanging_forever_589() {
        // #589 forensics (2026-08-26 sort recurrence): a peer that reads the
        // registration frame but then never sends the ack -- an edge-side stall, or
        // a middlebox that black-holes just the return path after completing the
        // TLS handshake -- must not leave this call blocked forever. Before this
        // fix a fallback worker wedged here indefinitely: no error, no backoff
        // retry, nothing to re-park with, and no way to recover short of killing
        // the whole agent process. Mirrors #57's proof for the TLS-connect step.
        let (mut agent_side, edge_side) = tokio::io::duplex(1024);
        let token = RoutingToken([0x42; 32]);
        // Held for the test's lifetime: the peer accepted the write, but never acks.
        let _held = edge_side;

        let started = tokio::time::Instant::now();
        let result = register_tunnel_stream(&mut agent_side, &token).await;
        let elapsed = started.elapsed();

        assert!(result.is_err(), "a stalled ack must surface as an error, not hang");
        assert_eq!(
            elapsed, REGISTER_ACK_TIMEOUT,
            "must fail at exactly the timeout bound (virtual clock, #589) -- not \
             immediately (unrelated failure) and not never (the bug this fixes)"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn register_tunnel_stream_browser_ack_times_out_instead_of_hanging_forever_589() {
        // Same proof as above, for the Browser-Plane 'B'/'L'/'F' registration --
        // the live path a CT_AGENT_MODE=browser agent (e.g. sort.bunsenbrenner.org)
        // actually uses, and the one implicated by tonight's outage.
        let (mut agent_side, edge_side) = tokio::io::duplex(1024);
        let token = RoutingToken([0x37; 32]);
        let _held = edge_side;

        let started = tokio::time::Instant::now();
        let result = register_tunnel_stream_browser(&mut agent_side, &token, "sort.bunsenbrenner.org").await;
        let elapsed = started.elapsed();

        assert!(result.is_err(), "a stalled ack must surface as an error, not hang");
        assert_eq!(elapsed, REGISTER_ACK_TIMEOUT, "must fail at exactly the timeout bound (#589)");
    }

    #[tokio::test]
    async fn keepalive_holds_the_connection_across_an_idle_gap() {
        // issue #2: a server with a 1s idle timeout evicts an idle peer, but a
        // client with a 300ms keepalive holds the connection open past 2s of no
        // application traffic — so the edge retains the tunnel registration
        // instead of leaving a later client with "no relay".
        install_crypto_provider();
        let (cert, key) = self_signed().unwrap();
        let mut sc = ct_common::tls_provider::quic_server_config(vec![cert.clone()], key).unwrap();
        let mut st = quinn::TransportConfig::default();
        st.max_idle_timeout(Some(quinn::IdleTimeout::try_from(Duration::from_secs(1)).unwrap()));
        // Deliberately NO keepalive on the server side.
        sc.transport_config(std::sync::Arc::new(st));
        let server = Endpoint::server(sc, (Ipv4Addr::LOCALHOST, 0).into()).unwrap();
        let addr = server.local_addr().unwrap();

        let srv = tokio::spawn(async move {
            let conn = server.accept().await.unwrap().await.unwrap();
            if let Ok((mut s, mut r)) = conn.accept_bi().await {
                let mut buf = [0u8; 4];
                if r.read_exact(&mut buf).await.is_ok() {
                    let _ = s.write_all(&buf).await;
                    let _ = s.finish();
                }
            }
            conn.closed().await;
        });

        // Client with a keepalive shorter than the server's idle timeout.
        let ep =
            client_endpoint_with(cert, Some(Duration::from_millis(300)), Duration::from_secs(30), addr)
                .unwrap();
        let conn = ep.connect(addr, "localhost").unwrap().await.unwrap();

        // Idle longer than the server's 1s timeout — keepalive must hold it open.
        tokio::time::sleep(Duration::from_secs(2)).await;

        // Bounded round-trip: with keepalive it completes fast; without it the
        // connection is dead and this fails within the timeout (never hangs).
        let got = tokio::time::timeout(Duration::from_secs(4), async {
            let (mut s, mut r) = conn.open_bi().await.expect("connection alive after idle gap");
            s.write_all(b"ping").await.unwrap();
            s.finish().unwrap();
            let mut got = [0u8; 4];
            r.read_exact(&mut got).await.unwrap();
            got
        })
        .await
        .expect("round-trip within 4s — keepalive should hold the connection open");
        assert_eq!(&got, b"ping", "keepalive kept the connection past the idle timeout");
        srv.abort();
    }

    #[tokio::test]
    async fn dial_quic_or_blocked_error_reports_udp_blocked() {
        // Nothing listening at this UDP address → the QUIC dial cannot complete;
        // the agent must surface a clear, actionable error (issue #3 / P1.2c-1)
        // instead of a bare TimedOut.
        let (_ep, cert) =
            build_direct_listener_at((Ipv4Addr::LOCALHOST, 0).into()).expect("cert");
        let dead = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let dead_addr = dead.local_addr().unwrap();
        drop(dead);
        let start = std::time::Instant::now();
        let r = dial_quic_or_blocked_error(dead_addr, cert, Duration::from_millis(400)).await;
        assert!(r.is_err(), "blocked UDP must error, not hang");
        let msg = r.unwrap_err().to_string();
        assert!(
            msg.contains("UDP") && msg.contains("falling back to the TLS-TCP"),
            "error must be clear + actionable, got: {msg}"
        );
        // ct-agent#207: the text is shown on the way INTO a working fallback, so it
        // must never claim the fallback does not exist.
        assert!(
            !msg.contains("not yet implemented"),
            "error must not deny the TCP fallback that follows it, got: {msg}"
        );
        assert!(
            start.elapsed() < Duration::from_secs(2),
            "must fail fast, not after a long timeout"
        );
    }

    #[tokio::test]
    async fn agent_dials_edge_over_quic() {
        let (server, cert) =
            ct_edge::transport::build_server_endpoint_with_cert().expect("edge server");
        let addr = server.local_addr().expect("edge addr");

        let server_task = tokio::spawn(async move {
            ct_edge::transport::accept_and_echo_one(&server)
                .await
                .expect("edge echo");
        });

        let conn = dial_quic(addr, cert).await.expect("agent dial");
        let (mut send, mut recv) = conn.open_bi().await.expect("open bi");
        send.write_all(b"agent-hello").await.expect("write");
        send.finish().expect("finish");
        let echoed = recv.read_to_end(64 * 1024).await.expect("read echo");
        assert_eq!(&echoed, b"agent-hello", "agent must round-trip via the Edge");

        conn.close(0u32.into(), b"done");
        server_task.await.expect("edge task join");
    }

    #[tokio::test]
    async fn agent_registers_tunnel_with_edge() {
        use ct_edge::state::EdgeState;
        use quinn::Connection;
        use std::sync::Arc;

        let token = RoutingToken([9u8; 32]);
        let state = Arc::new(EdgeState::<Connection>::new());
        let (server, cert) = ct_edge::transport::build_server_endpoint_with_cert().expect("edge");
        let addr = server.local_addr().expect("addr");

        let state_e = state.clone();
        let edge = tokio::spawn(async move {
            let conn = server.accept().await.unwrap().await.unwrap();
            ct_edge::serve::register_agent(&conn, &state_e)
                .await
                .map_err(|e| e.to_string())?;
            conn.closed().await;
            Ok::<(), String>(())
        });

        let conn = dial_quic(addr, cert).await.expect("dial");
        register_tunnel(&conn, &token)
            .await
            .expect("agent registers tunnel");
        assert!(state.is_known(&token), "edge now routes the agent's token");
        conn.close(0u32.into(), b"done");
        let _ = edge.await;
    }

    #[tokio::test]
    async fn load_cert_reads_written_der() {
        let (_endpoint, cert) =
            ct_edge::transport::build_server_endpoint_with_cert().expect("cert");
        let path = std::env::temp_dir().join(format!("ct-agent-cert-{}.der", std::process::id()));
        std::fs::write(&path, cert.as_ref()).unwrap();
        let loaded = load_cert(&path).expect("load");
        assert_eq!(loaded, cert, "agent loads the edge cert from the shared file");
        let _ = std::fs::remove_file(&path);
    }

    #[tokio::test]
    async fn a_quic_control_ack_that_never_comes_times_out_instead_of_hanging() {
        // The edge reads the request and then goes silent while the connection stays
        // up (quinn keeps it alive): without a bound the ack read never returns.
        let (server, cert) = ct_edge::transport::build_server_endpoint_with_cert().expect("edge");
        let addr = server.local_addr().expect("addr");
        let edge = tokio::spawn(async move {
            let conn = server.accept().await.unwrap().await.unwrap();
            let (_send, mut recv) = conn.accept_bi().await.unwrap();
            let _ = recv.read_to_end(8192).await.unwrap();
            conn.closed().await;
        });
        let conn = dial_quic(addr, cert).await.expect("dial");
        let bound = Duration::from_millis(300);
        let start = std::time::Instant::now();
        let e = quic_control_exchange(&conn, b"Axxxx", 8, "tunnel registration", bound)
            .await
            .expect_err("a silent edge must not hang the ack read");
        assert!(e.to_string().contains("tunnel registration ack timed out"), "{e}");
        assert!(start.elapsed() < Duration::from_secs(5), "returned at the bound, not later");
        conn.close(0u32.into(), b"done");
        let _ = edge.await;
    }

    // #20 TC3: a mock edge that reads one bi-stream request and replies with a
    // fixed ack — lets us drive the reject branches the real edge never takes.
    async fn mock_edge_replying(
        ack: &'static [u8],
    ) -> (SocketAddr, CertificateDer<'static>, tokio::task::JoinHandle<()>) {
        let (server, cert) = ct_edge::transport::build_server_endpoint_with_cert().expect("edge");
        let addr = server.local_addr().expect("addr");
        let h = tokio::spawn(async move {
            let conn = server.accept().await.unwrap().await.unwrap();
            let (mut send, mut recv) = conn.accept_bi().await.unwrap();
            let _ = recv.read_to_end(8192).await.unwrap();
            send.write_all(ack).await.unwrap();
            send.finish().unwrap();
            conn.closed().await;
        });
        (addr, cert, h)
    }

    #[tokio::test]
    async fn register_tunnel_surfaces_an_edge_rejection() {
        let (addr, cert, edge) = mock_edge_replying(b"NO").await;
        let conn = dial_quic(addr, cert).await.expect("dial");
        let err = register_tunnel(&conn, &RoutingToken([3u8; 32]))
            .await
            .expect_err("non-OK ack must error");
        assert!(err.to_string().contains("rejected tunnel registration"), "{err}");
        // #45 slice 3: over QUIC the Edge's role-'A' `NO` has exactly one cause
        // (the token is revoked), so it is the typed refusal the reconnect loop
        // feeds straight into the direct-connect revocation view.
        assert!(is_registration_refusal(&err), "the wire `NO` is typed: {err}");
        conn.close(0u32.into(), b"done");
        let _ = edge.await;
    }

    #[tokio::test]
    async fn register_tunnel_over_quic_types_only_a_no_ack_as_a_refusal_for_revocation() {
        // #45 slice 3: an ack that is neither OK nor NO (a future Edge, a garbled
        // reply) still fails the registration but must not be mistaken for the
        // definitive revocation signal.
        let (addr, cert, edge) = mock_edge_replying(b"??").await;
        let conn = dial_quic(addr, cert).await.expect("dial");
        let err = register_tunnel(&conn, &RoutingToken([3u8; 32]))
            .await
            .expect_err("non-OK ack must error");
        assert!(!is_registration_refusal(&err), "not the Edge's `NO`: {err}");
        conn.close(0u32.into(), b"done");
        let _ = edge.await;
    }

    #[tokio::test]
    async fn advertise_direct_listener_roundtrips_and_surfaces_rejection() {
        let (_ep, dcert) = build_direct_listener().expect("direct listener");
        let dummy: SocketAddr = "10.5.0.4:40001".parse().unwrap();
        let token = RoutingToken([4u8; 32]);

        for (ack, expect_ok) in [(&b"OK"[..], true), (&b"NO"[..], false)] {
            let (addr, cert, edge) = mock_edge_replying(ack).await;
            let conn = dial_quic(addr, cert).await.expect("dial");
            let res = advertise_direct_listener(&conn, &token, dummy, &dcert).await;
            assert_eq!(res.is_ok(), expect_ok, "ack={ack:?}");
            if !expect_ok {
                assert!(res
                    .expect_err("rejected")
                    .to_string()
                    .contains("advertisement rejected"));
            }
            conn.close(0u32.into(), b"done");
            let _ = edge.await;
        }
    }

    // #23 BP3b: bind_hostname writes 'H' | token | len | host and surfaces the ack.
    #[tokio::test]
    async fn bind_hostname_sends_h_and_surfaces_the_ack() {
        let token = RoutingToken([7u8; 32]);

        let (addr, cert, edge) = mock_edge_replying(b"OK").await;
        let conn = dial_quic(addr, cert).await.expect("dial");
        bind_hostname(&conn, &token, "shop.example.test").await.expect("bind ok");
        // An empty hostname is rejected locally, before any network use.
        assert!(bind_hostname(&conn, &token, "").await.is_err(), "empty hostname rejected");
        conn.close(0u32.into(), b"done");
        let _ = edge.await;

        let (addr2, cert2, edge2) = mock_edge_replying(b"NO").await;
        let conn2 = dial_quic(addr2, cert2).await.expect("dial");
        let err = bind_hostname(&conn2, &token, "x.test")
            .await
            .expect_err("non-OK ack must error");
        assert!(err.to_string().contains("rejected hostname"), "{err}");
        conn2.close(0u32.into(), b"done");
        let _ = edge2.await;
    }

    // ---- #290: TLS session resumption across redials -------------------------------------

    use rustls::server::StoresServerSessions;
    use rustls::HandshakeKind;

    /// #290: rustls's own server-side session cache, counting what clients present. Stateful
    /// TLS 1.3 tickets are single use, so the server calls `take` once per ticket a client
    /// offers: `offered` counts PSK offers, `resumed` the ones the server still knew.
    #[derive(Debug)]
    struct CountingSessions {
        inner: Arc<rustls::server::ServerSessionMemoryCache>,
        offered: std::sync::atomic::AtomicUsize,
        resumed: std::sync::atomic::AtomicUsize,
    }

    impl CountingSessions {
        fn new() -> Arc<Self> {
            Arc::new(Self {
                inner: rustls::server::ServerSessionMemoryCache::new(64),
                offered: Default::default(),
                resumed: Default::default(),
            })
        }

        fn offered(&self) -> usize {
            self.offered.load(std::sync::atomic::Ordering::SeqCst)
        }

        fn resumed(&self) -> usize {
            self.resumed.load(std::sync::atomic::Ordering::SeqCst)
        }
    }

    impl StoresServerSessions for CountingSessions {
        fn put(&self, key: Vec<u8>, value: Vec<u8>) -> bool {
            self.inner.put(key, value)
        }

        fn get(&self, key: &[u8]) -> Option<Vec<u8>> {
            self.inner.get(key)
        }

        fn take(&self, key: &[u8]) -> Option<Vec<u8>> {
            self.offered.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            let hit = self.inner.take(key);
            if hit.is_some() {
                self.resumed.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            }
            hit
        }

        fn can_cache(&self) -> bool {
            self.inner.can_cache()
        }
    }

    /// #290: a TLS-TCP stand-in for an edge acceptor. The edge builds its acceptors once, so
    /// ONE session cache serves every connection -- this one does the same. Each accepted
    /// connection reports its handshake kind (`None`: the handshake failed), writes `ok` --
    /// the client reads it, and with it the NewSessionTicket records the server sends right
    /// after the handshake -- and is held until the client closes. No ALPN list, like the
    /// edge's shared acceptor the `ct-edge` fallback lands on.
    struct ResumptionEdge {
        addr: SocketAddr,
        sessions: Arc<CountingSessions>,
        kinds: tokio::sync::mpsc::UnboundedReceiver<Option<HandshakeKind>>,
    }

    impl ResumptionEdge {
        async fn start(cert: CertificateDer<'static>, key: PrivateKeyDer<'static>) -> Self {
            Self::start_with_versions(cert, key, rustls::DEFAULT_VERSIONS).await
        }

        /// [`Self::start`] speaking only `versions` -- TLS 1.2 alone stands in for a server
        /// that does not negotiate 1.3 (the edge always does).
        async fn start_with_versions(
            cert: CertificateDer<'static>,
            key: PrivateKeyDer<'static>,
            versions: &[&'static rustls::SupportedProtocolVersion],
        ) -> Self {
            install_crypto_provider();
            let sessions = CountingSessions::new();
            let mut sc = crate::tls_config::server_builder_with_versions(versions)
                .with_no_client_auth()
                .with_single_cert(vec![cert], key)
                .unwrap();
            sc.session_storage = sessions.clone();
            let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(sc));
            let listener = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
            let addr = listener.local_addr().unwrap();
            let (tx, kinds) = tokio::sync::mpsc::unbounded_channel();
            tokio::spawn(async move {
                while let Ok((tcp, _)) = listener.accept().await {
                    let (acceptor, tx) = (acceptor.clone(), tx.clone());
                    tokio::spawn(async move {
                        let Ok(mut tls) = acceptor.accept(tcp).await else {
                            let _ = tx.send(None);
                            return;
                        };
                        let _ = tx.send(tls.get_ref().1.handshake_kind());
                        let _ = tls.write_all(b"ok").await;
                        let _ = tls.flush().await;
                        let _ = tls.read(&mut [0u8; 1]).await;
                    });
                }
            });
            Self { addr, sessions, kinds }
        }

        /// The handshake kind of the next connection this edge saw.
        async fn next_kind(&mut self) -> Option<HandshakeKind> {
            tokio::time::timeout(Duration::from_secs(10), self.kinds.recv())
                .await
                .expect("the edge saw the dial")
                .expect("the edge task is alive")
        }
    }

    /// #290: one TLS-TCP fallback dial through the production path ([`tcp_tls_connect`]),
    /// trusting `anchor`, that reads the edge's `ok`.
    async fn dial_and_read_ok(
        edge: SocketAddr,
        anchor: CertificateDer<'static>,
    ) -> Result<tokio_rustls::client::TlsStream<TcpStream>, BoxError> {
        let mut tls = tcp_tls_connect(edge, anchor).await?;
        let mut ok = [0u8; 2];
        tls.read_exact(&mut ok).await?;
        assert_eq!(&ok, b"ok");
        Ok(tls)
    }

    #[tokio::test]
    async fn tls_tcp_redial_resumes_the_session_290() {
        // #290: every :443 re-park and every TLS-TCP fallback re-registration is a fresh dial
        // to the same edge. With a new rustls ClientConfig per dial there was never a session
        // to offer, so every one of them paid a full handshake (key exchange, certificate,
        // CertificateVerify) -- the edge's JA4 counter saw no PSK offer in ~145k parked legs.
        // Two dials through the production path: the second must resume, seen from both ends.
        let (cert, key) = self_signed().unwrap();
        let mut edge = ResumptionEdge::start(cert.clone(), key).await;

        let first = dial_and_read_ok(edge.addr, cert.clone()).await.expect("first dial");
        assert_eq!(first.get_ref().1.handshake_kind(), Some(HandshakeKind::Full), "nothing to resume yet");
        assert_eq!(edge.next_kind().await, Some(HandshakeKind::Full));
        drop(first);

        let second = dial_and_read_ok(edge.addr, cert).await.expect("redial");
        assert_eq!(
            second.get_ref().1.handshake_kind(),
            Some(HandshakeKind::Resumed),
            "the redial resumes the session the first dial left behind"
        );
        assert_eq!(edge.next_kind().await, Some(HandshakeKind::Resumed), "and the edge agrees");
        assert_eq!((edge.sessions.offered(), edge.sessions.resumed()), (1, 1));
    }

    /// #290: a QUIC stand-in for the edge's listeners, built the way they are (quinn's
    /// `with_single_cert`: TLS 1.3 only and `max_early_data_size = u32::MAX`, so every ticket
    /// it issues ALLOWS 0-RTT), with the counting session cache. Each connection echoes one bi
    /// stream; the echo round trip matters, because the NewSessionTicket CRYPTO frames reach
    /// the client no later than the echoed bytes do.
    struct QuicResumptionEdge {
        addr: SocketAddr,
        sessions: Arc<CountingSessions>,
    }

    impl QuicResumptionEdge {
        fn start(cert: CertificateDer<'static>, key: PrivateKeyDer<'static>) -> Self {
            install_crypto_provider();
            let sessions = CountingSessions::new();
            let mut tls = crate::tls_config::server_builder_with_versions(&[&rustls::version::TLS13])
                .with_no_client_auth()
                .with_single_cert(vec![cert], key)
                .unwrap();
            tls.max_early_data_size = u32::MAX;
            tls.session_storage = sessions.clone();
            let sc = quinn::ServerConfig::with_crypto(Arc::new(
                quinn::crypto::rustls::QuicServerConfig::try_from(tls).unwrap(),
            ));
            let server = Endpoint::server(sc, (Ipv4Addr::LOCALHOST, 0).into()).unwrap();
            let addr = server.local_addr().unwrap();
            tokio::spawn(async move {
                while let Some(incoming) = server.accept().await {
                    tokio::spawn(async move {
                        let Ok(conn) = incoming.await else { return };
                        let Ok((mut s, mut r)) = conn.accept_bi().await else { return };
                        let Ok(data) = r.read_to_end(64).await else { return };
                        let _ = s.write_all(&data).await;
                        let _ = s.finish();
                        conn.closed().await;
                    });
                }
            });
            Self { addr, sessions }
        }
    }

    /// #290: one echo round trip on `conn` (see [`QuicResumptionEdge`]), then close it.
    async fn echo_and_close(conn: Connection) {
        let (mut s, mut r) = conn.open_bi().await.unwrap();
        s.write_all(b"park").await.unwrap();
        s.finish().unwrap();
        assert_eq!(r.read_to_end(64).await.unwrap(), b"park");
        conn.close(0u32.into(), b"done");
    }

    #[tokio::test]
    async fn dial_quic_redial_offers_a_ticket_290() {
        // #290, QUIC half: the tunnel's reconnect loop, the fallback pool's QUIC re-probe and
        // the MASQUE inner handshake all go through `quic_client_config`. A redial to the same
        // edge must present the ticket the first connection received, and the edge must take
        // it. The stand-in's tickets allow 0-RTT like the edge's, so the third dial pins that a
        // kept config never offers early data -- quinn's own client default
        // (`ClientConfig::with_root_certificates`) would.
        let (cert, key) = self_signed().unwrap();
        let edge = QuicResumptionEdge::start(cert.clone(), key);

        echo_and_close(dial_quic(edge.addr, cert.clone()).await.expect("first dial")).await;
        assert_eq!(edge.sessions.offered(), 0, "the first dial has nothing to offer");

        echo_and_close(dial_quic(edge.addr, cert.clone()).await.expect("redial")).await;
        assert_eq!(
            (edge.sessions.offered(), edge.sessions.resumed()),
            (1, 1),
            "the redial presented exactly one ticket, and the edge resumed with it"
        );

        // A ticket that allows 0-RTT is in the store now; the dial must still wait for the
        // 1-RTT handshake (a replayed join or registration must never reach the edge).
        let endpoint = client_endpoint(cert, edge.addr).unwrap();
        let Err(connecting) = endpoint.connect(edge.addr, "localhost").unwrap().into_0rtt() else {
            panic!("#290: a kept QUIC config must never send 0-RTT, even holding a ticket that allows it");
        };
        echo_and_close(connecting.await.expect("the 1-RTT handshake completes")).await;
        assert_eq!(
            (edge.sessions.offered(), edge.sessions.resumed()),
            (2, 2),
            "that dial still resumed, only without early data"
        );
    }

    #[tokio::test]
    async fn dial_quic_never_resumes_across_anchors_290() {
        // #290: the QUIC memo keys on the trust anchor too. One edge and one keepalive posture,
        // but a dial that trusts only B must get B's own config and fail on A's certificate.
        // With A's config it would offer A's ticket, and the resumed handshake would skip the
        // certificate check outright.
        let (cert_a, key_a) = self_signed().unwrap();
        let (cert_b, _) = self_signed().unwrap();
        let edge_a = QuicResumptionEdge::start(cert_a.clone(), key_a);

        echo_and_close(dial_quic(edge_a.addr, cert_a.clone()).await.expect("dial under A")).await;
        let err = dial_quic(edge_a.addr, cert_b)
            .await
            .expect_err("an edge that B does not vouch for must be refused under B");
        assert_eq!(edge_a.sessions.offered(), 0, "no ticket of A's was offered under B ({err})");

        // A's tickets survived that: the next dial under A still resumes.
        echo_and_close(dial_quic(edge_a.addr, cert_a).await.expect("redial under A")).await;
        assert_eq!((edge_a.sessions.offered(), edge_a.sessions.resumed()), (1, 1));
    }

    #[tokio::test]
    async fn a_kept_config_never_resumes_a_tls12_session_290() {
        // #290: a TLS 1.3 resumption is PSK-DHE -- a fresh key exchange; only the certificate
        // and its signature are skipped. A TLS 1.2 resumption reuses the old master secret, and
        // rustls resumes one by session id whenever its store holds a 1.2 session, even with
        // `Tls12Resumption::Disabled` (that only drops the ticket extension). The edge always
        // negotiates 1.3 with us; against a server that negotiates 1.2, every dial on a kept
        // config must stay a full handshake.
        let (cert, key) = self_signed().unwrap();
        let mut edge = ResumptionEdge::start_with_versions(cert.clone(), key, &[&rustls::version::TLS12]).await;
        for round in 0..3 {
            let tls = dial_and_read_ok(edge.addr, cert.clone()).await.expect("dial");
            assert_eq!(tls.get_ref().1.protocol_version(), Some(rustls::ProtocolVersion::TLSv1_2));
            assert_eq!(
                tls.get_ref().1.handshake_kind(),
                Some(HandshakeKind::Full),
                "round {round}: no TLS 1.2 session may be kept"
            );
            assert_eq!(edge.next_kind().await, Some(HandshakeKind::Full), "round {round}: edge side");
        }
    }

    #[tokio::test]
    async fn resumption_never_crosses_trust_anchors_290() {
        // #290: a resumed handshake carries no certificate, so a session is only as good as
        // the trust anchor it was verified under. One edge, one SNI, one ALPN offer -- but a
        // caller that now trusts only B must get B's verification, never A's session (that
        // would skip the certificate check outright) and never A's config.
        let (cert_a, key_a) = self_signed().unwrap();
        let (cert_b, key_b) = self_signed().unwrap();
        let mut edge_a = ResumptionEdge::start(cert_a.clone(), key_a).await;

        drop(dial_and_read_ok(edge_a.addr, cert_a.clone()).await.expect("dial under A"));
        assert_eq!(edge_a.next_kind().await, Some(HandshakeKind::Full));

        let err = dial_and_read_ok(edge_a.addr, cert_b.clone())
            .await
            .expect_err("an edge that B does not vouch for must be refused under B");
        assert_eq!(edge_a.next_kind().await, None, "the edge saw the handshake fail too: {err}");
        assert_eq!(edge_a.sessions.offered(), 0, "no session of A's was offered under B");

        // An edge B does vouch for: a full handshake, since nothing was ever kept under B.
        let mut edge_b = ResumptionEdge::start(cert_b.clone(), key_b).await;
        drop(dial_and_read_ok(edge_b.addr, cert_b).await.expect("dial under B"));
        assert_eq!(edge_b.next_kind().await, Some(HandshakeKind::Full));
        assert_eq!(edge_b.sessions.offered(), 0, "no ticket from A's edge was offered to B's");

        // A's sessions survived all of that: the next dial under A still resumes.
        let again = dial_and_read_ok(edge_a.addr, cert_a).await.expect("redial under A");
        assert_eq!(again.get_ref().1.handshake_kind(), Some(HandshakeKind::Resumed));
        assert_eq!(edge_a.next_kind().await, Some(HandshakeKind::Resumed));
    }

    #[tokio::test]
    async fn the_front_door_dial_keeps_its_alpn_and_sni_with_a_cached_config_290() {
        // The edge routes a :443 connection on its plaintext ClientHello (SNI + ALPN) and
        // negotiates the KA generation over ALPN (#500 K2). A resumed hello must offer both
        // unchanged, and the resumed dial must still classify KA -- ALPN is negotiated on
        // every handshake, resumed or not.
        install_crypto_provider();
        let (cert, key) = self_signed().unwrap();
        let mut sc = crate::tls_config::server_builder()
            .with_no_client_auth()
            .with_single_cert(vec![cert.clone()], key)
            .unwrap();
        sc.alpn_protocols = vec![b"ct-edge-channel-ka".to_vec(), b"ct-edge-channel".to_vec()];
        let sc = Arc::new(sc);
        let listener = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (tx, mut seen) = tokio::sync::mpsc::unbounded_channel();
        tokio::spawn(async move {
            while let Ok((tcp, _)) = listener.accept().await {
                let (sc, tx) = (sc.clone(), tx.clone());
                tokio::spawn(async move {
                    let start = tokio_rustls::LazyConfigAcceptor::new(rustls::server::Acceptor::default(), tcp)
                        .await
                        .expect("read ClientHello");
                    let hello = start.client_hello();
                    let sni = hello.server_name().map(|s| s.to_string());
                    let alpn: Vec<Vec<u8>> =
                        hello.alpn().map(|it| it.map(|p| p.to_vec()).collect()).unwrap_or_default();
                    let mut tls = start.into_stream(sc).await.expect("handshake");
                    let _ = tx.send((sni, alpn, tls.get_ref().1.handshake_kind()));
                    let _ = tls.write_all(b"ok").await;
                    let _ = tls.flush().await;
                    let _ = tls.read(&mut [0u8; 1]).await;
                });
            }
        });

        for expect in [HandshakeKind::Full, HandshakeKind::Resumed] {
            let mut tls = tcp_tls_connect_channel_sni(addr, cert.clone(), None).await.expect("channel dial");
            let mut ok = [0u8; 2];
            tls.read_exact(&mut ok).await.unwrap();
            let (sni, alpn, kind) = tokio::time::timeout(Duration::from_secs(10), seen.recv())
                .await
                .expect("the edge reported the handshake")
                .unwrap();
            assert_eq!(sni.as_deref(), Some(DEFAULT_SNI), "{expect:?}: unchanged SNI");
            assert_eq!(
                alpn,
                vec![b"ct-edge-channel-ka".to_vec(), b"ct-edge-channel".to_vec()],
                "{expect:?}: unchanged [ka, legacy] offer"
            );
            assert_eq!(kind, Some(expect), "edge side");
            assert_eq!(tls.get_ref().1.handshake_kind(), Some(expect), "client side");
            assert!(ka_negotiated(&tls), "{expect:?}: the KA generation is negotiated on this handshake too");
        }
    }

    #[tokio::test]
    async fn a_resumed_hello_passes_the_edges_443_front_door_290() {
        // #290 against the edge's own code (`serve_front_door`): the front door reads the
        // ClientHello to route it and replays those bytes into its acceptor. A resumed hello
        // carries a pre_shared_key extension whose binder covers the hello itself, so the
        // routing must take it and the replay must be byte-exact. Two TLS-TCP fallback
        // registrations through the front door: the second resumes and registers like the
        // first, and the edge's JA4 counter -- the field signal for this change -- sees two
        // fingerprints that differ only in the extension hash.
        use ct_common::pow::Challenge;
        use ct_edge::pki::{build_dual_edge_from_ca, Ca};
        use ct_edge::serve::serve_front_door;
        use ct_edge::state::EdgeState;

        let ca = Ca::new("test-ca").expect("ca");
        let (_ep, tcp_listener, acceptor, ca_root) = build_dual_edge_from_ca(
            &ca,
            (Ipv4Addr::LOCALHOST, 0).into(),
            (Ipv4Addr::LOCALHOST, 0).into(),
            vec!["localhost".to_string()],
        )
        .await
        .expect("dual edge");
        let fd_addr = tcp_listener.local_addr().unwrap();
        let state = Arc::new(EdgeState::<Connection>::new());
        let state_e = state.clone();
        tokio::spawn(async move {
            while let Ok((tcp, _)) = tcp_listener.accept().await {
                let (state, acceptor) = (state_e.clone(), acceptor.clone());
                tokio::spawn(async move {
                    let proxies: std::collections::HashMap<String, ct_edge::serve::ProxyTarget> =
                        std::collections::HashMap::new();
                    let challenge = Challenge { nonce: [0u8; 16], difficulty: 0 };
                    let _ = serve_front_door(tcp, &state, &acceptor, &proxies, None, &challenge, None, None, None, None, None, None, None).await;
                });
            }
        });

        let mut parked = Vec::new();
        for (byte, expect) in [(0x91u8, HandshakeKind::Full), (0x92, HandshakeKind::Resumed)] {
            let token = RoutingToken([byte; 32]);
            let mut stream = tcp_tls_connect(fd_addr, ca_root.clone()).await.expect("TLS-TCP via the front door");
            register_tunnel_stream(&mut stream, &token).await.expect("register through the front door");
            assert_eq!(stream.get_ref().1.handshake_kind(), Some(expect));
            for _ in 0..100 {
                if state.has_tcp_agent(&token) {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            assert!(state.has_tcp_agent(&token), "{expect:?}: the edge parked the registration");
            parked.push(stream);
        }

        let mut seen = state.ja4_observations().snapshot();
        seen.sort();
        assert_eq!(seen.len(), 2, "a full and a resumed hello fingerprint differently: {seen:?}");
        assert!(seen.iter().all(|(_, n)| *n == 1), "{seen:?}");
        let (full_ab, full_ext) = seen[0].0.rsplit_once('_').unwrap();
        let (resumed_ab, resumed_ext) = seen[1].0.rsplit_once('_').unwrap();
        assert_eq!(full_ab, resumed_ab, "same version, extension count, ALPN and ciphers: {seen:?}");
        assert_ne!(full_ext, resumed_ext, "only the extension hash moves (session_ticket -> pre_shared_key)");
    }

    #[test]
    fn one_kept_tls_config_per_trust_anchor_and_alpn_offer_and_none_sends_early_data_290() {
        // #290: the memo key is (anchor, ALPN offer). The same pair must hand back the very
        // same config (its session store is the point); another anchor or another offer
        // must not. No kept config may ever send 0-RTT.
        let (a, _) = self_signed().unwrap();
        let (b, _) = self_signed().unwrap();
        let channel: &[&[u8]] = &[b"ct-edge-channel-ka", b"ct-edge-channel"];
        let first = edge_tls_client_config(true, a.clone(), channel).unwrap();
        let again = edge_tls_client_config(true, a.clone(), channel).unwrap();
        assert!(Arc::ptr_eq(&first, &again), "same anchor, same offer: the same config");
        let relay = edge_tls_client_config(true, a.clone(), &[b"ct-edge-relay"]).unwrap();
        assert!(!Arc::ptr_eq(&first, &relay), "another offer gets its own config");
        let other_anchor = edge_tls_client_config(true, b, channel).unwrap();
        assert!(!Arc::ptr_eq(&first, &other_anchor), "another anchor gets its own config");
        assert_eq!(first.alpn_protocols, vec![b"ct-edge-channel-ka".to_vec(), b"ct-edge-channel".to_vec()]);
        for cfg in [&first, &relay, &other_anchor] {
            assert!(!cfg.enable_early_data, "#290: resumption, never 0-RTT");
        }
        assert!(!build_edge_rustls_config(a, &[]).unwrap().enable_early_data, "the QUIC configs' rustls half too");
    }

    #[test]
    fn the_config_memo_evicts_the_least_recently_used_entry_past_its_cap_290() {
        // #290: bounded, and an entry in use is not the one that goes.
        let memo: ClientConfigMemo<usize, Arc<usize>> = ClientConfigMemo::new();
        let keep = |memo: &ClientConfigMemo<usize, Arc<usize>>, key: usize| {
            memo.get_or_build(true, key, || Ok(Arc::new(key))).unwrap()
        };
        let zero = keep(&memo, 0);
        for key in 1..CLIENT_CONFIG_MEMO_CAP {
            keep(&memo, key);
        }
        assert!(Arc::ptr_eq(&zero, &keep(&memo, 0)), "a hit returns the kept value and refreshes it");
        keep(&memo, CLIENT_CONFIG_MEMO_CAP); // one past the cap: evicts the least recently used, key 1
        let entries = memo.entries.lock().unwrap();
        assert_eq!(entries.len(), CLIENT_CONFIG_MEMO_CAP, "never more than the cap");
        assert!(entries.iter().any(|(k, _)| *k == 0), "the refreshed entry stayed");
        assert!(!entries.iter().any(|(k, _)| *k == 1), "the least recently used one went");
        drop(entries);
        let failed: Result<Arc<usize>, BoxError> = memo.get_or_build(true, usize::MAX, || Err("no".into()));
        assert!(failed.is_err());
        assert!(!memo.entries.lock().unwrap().iter().any(|(k, _)| *k == usize::MAX), "a failed build keeps nothing");
        // The CT_TLS_RESUMPTION opt-out: a fresh value even for a kept key, and nothing kept.
        let fresh = memo.get_or_build(false, 0, || Ok(Arc::new(0))).unwrap();
        assert!(!Arc::ptr_eq(&zero, &fresh), "the opt-out builds anew instead of handing out the kept value");
        memo.get_or_build(false, usize::MAX - 1, || Ok(Arc::new(7))).unwrap();
        assert!(!memo.entries.lock().unwrap().iter().any(|(k, _)| *k == usize::MAX - 1), "the opt-out keeps nothing");
    }

    #[test]
    fn tls_resumption_is_on_unless_switched_off_290() {
        // #290: the #182 opt-out. Unset or empty (compose's `${VAR:-}`) keeps resumption on.
        for on in [None, Some(""), Some("1"), Some("on"), Some("TRUE")] {
            assert!(tls_resumption_from(on), "{on:?}");
        }
        for off in [Some("0"), Some("false"), Some("no"), Some(" OFF ")] {
            assert!(!tls_resumption_from(off), "{off:?}");
        }
    }

    #[tokio::test]
    async fn the_opt_out_dials_with_a_fresh_config_and_offers_no_ticket_290() {
        // #290: `CT_TLS_RESUMPTION=0` restores the pre-#290 dial: a config of its own per dial
        // (so no store ever holds a ticket to offer), nothing kept for later dials, and a full
        // handshake every time. Same ALPN offer and anchor as the tunnel fallback's dial.
        let (cert, key) = self_signed().unwrap();
        let mut edge = ResumptionEdge::start(cert.clone(), key).await;
        let mut used: Vec<Arc<rustls::ClientConfig>> = Vec::new();
        for round in 0..2 {
            let cfg = edge_tls_client_config(false, cert.clone(), &[b"ct-edge"]).unwrap();
            assert!(!used.iter().any(|u| Arc::ptr_eq(u, &cfg)), "round {round}: a fresh config per dial");
            let tcp = TcpStream::connect(edge.addr).await.unwrap();
            let sni = ServerName::try_from(DEFAULT_SNI).unwrap();
            let mut tls = tokio_rustls::TlsConnector::from(cfg.clone()).connect(sni, tcp).await.unwrap();
            tls.read_exact(&mut [0u8; 2]).await.unwrap();
            assert_eq!(tls.get_ref().1.handshake_kind(), Some(HandshakeKind::Full), "round {round}");
            assert_eq!(edge.next_kind().await, Some(HandshakeKind::Full), "round {round}: edge side");
            used.push(cfg);
        }
        assert_eq!(edge.sessions.offered(), 0, "no ticket was ever offered");
        let anchor = anchor_digest(&cert);
        assert!(
            !TLS_TCP_CLIENT_CONFIGS.entries.lock().unwrap().iter().any(|(k, _)| k.anchor == anchor),
            "nothing was kept under this anchor"
        );
    }

    #[tokio::test]
    async fn tls_tcp_handshakes_are_counted_by_kind_290() {
        // #290: `/metrics` (and the log summary) count full and resumed handshakes. Other
        // tests dial in parallel against the same process-wide counters, so the two dials
        // here are bracketed rather than pinned.
        let (cert, key) = self_signed().unwrap();
        let mut edge = ResumptionEdge::start(cert.clone(), key).await;
        let full_before = TLS_TCP_HANDSHAKES_FULL.load(Ordering::Relaxed);
        let resumed_before = TLS_TCP_HANDSHAKES_RESUMED.load(Ordering::Relaxed);
        drop(dial_and_read_ok(edge.addr, cert.clone()).await.expect("first dial"));
        assert_eq!(edge.next_kind().await, Some(HandshakeKind::Full));
        drop(dial_and_read_ok(edge.addr, cert).await.expect("redial"));
        assert_eq!(edge.next_kind().await, Some(HandshakeKind::Resumed));
        assert!(TLS_TCP_HANDSHAKES_FULL.load(Ordering::Relaxed) > full_before, "the first dial counted as full");
        assert!(TLS_TCP_HANDSHAKES_RESUMED.load(Ordering::Relaxed) > resumed_before, "the redial counted as resumed");
        let text = render_tls_handshakes_prometheus();
        assert!(text.starts_with("# HELP ct_agent_tls_handshakes_total "), "{text}");
        assert!(text.contains("\n# TYPE ct_agent_tls_handshakes_total counter\n"), "{text}");
        assert!(text.contains("\nct_agent_tls_handshakes_total{kind=\"full\"} "), "{text}");
        assert!(text.contains("\nct_agent_tls_handshakes_total{kind=\"resumed\"} "), "{text}");
        assert!(text.ends_with('\n'), "the next series starts on its own line");
    }
}
