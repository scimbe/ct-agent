//! ADR-0024 M3: dial the Edge's real QUIC endpoint through an RFC 9298 CONNECT-UDP
//! tunnel (CADS-Tunnel's `masque-proxy`, M2) when raw UDP is blocked but outbound
//! TCP/443 (HTTPS) isn't -- restoring genuine QUIC properties (connection
//! migration, loss recovery) that the existing bare TLS-TCP-framed fallback
//! (`transport.rs`'s TCP-fallback ladder) doesn't have, over a path that's
//! otherwise indistinguishable from ordinary HTTPS traffic on the wire.
//!
//! See CADS-Tunnel's `docs/adr/0024-masque-connect-udp-fallback.md` for the full
//! design and M1 (the since-removed spike)/M2 (`masque-proxy`) that proved the transport
//! layer this module's [`dial_quic_via_masque`] builds on. The agent's reconnect loop
//! tries it (`serve.rs`, `try_dial_via_masque`) before the TLS-TCP fallback when
//! `CT_AGENT_MASQUE_*` is configured.

mod capsule;
// ct-agent#179: `pub(crate)` so the soak harness drives the bounded pumps directly.
pub(crate) mod socket;
#[cfg(test)]
mod tests;
mod varint;

use crate::transport::{agent_keepalive_and_max_idle, quic_client_config};
use h2::ext::Protocol;
use http::{Method, Request};
use quinn::Endpoint;
use rustls::pki_types::CertificateDer;
use std::net::SocketAddr;
use std::sync::Arc;
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;

type BoxError = Box<dyn std::error::Error + Send + Sync>;

/// `(outbound, inbound)` datagrams dropped on full MASQUE pumps, summed over every
/// tunnel this process has opened (ct-agent#177) -- see `socket.rs` for the bound.
pub fn dropped_datagrams_total() -> (u64, u64) {
    socket::dropped_datagrams_total()
}

/// The Prometheus text-exposition block for [`dropped_datagrams_total`], appended to
/// the agent's `/metrics` scrape by `crate::observe` (ct-agent#177). One counter,
/// labeled by `direction`.
pub fn render_dropped_datagrams_prometheus() -> String {
    let (outbound, inbound) = dropped_datagrams_total();
    format!(
        "# HELP ct_agent_masque_dropped_datagrams_total Datagrams dropped on a full MASQUE tunnel pump \
         (bounded, ct-agent#177).\n\
         # TYPE ct_agent_masque_dropped_datagrams_total counter\n\
         ct_agent_masque_dropped_datagrams_total{{direction=\"outbound\"}} {outbound}\n\
         ct_agent_masque_dropped_datagrams_total{{direction=\"inbound\"}} {inbound}\n"
    )
}

const CONNECT_UDP_PATH_PREFIX: &str = "/.well-known/masque/udp";

/// How long to wait for the MASQUE proxy's SETTINGS_ENABLE_CONNECT_PROTOCOL=1
/// frame to be processed after the h2 handshake completes (ct-agent#110) -- see
/// the call site's own doc for why this was widened from an original 500ms.
const EXTENDED_CONNECT_POLL_INTERVAL: std::time::Duration = std::time::Duration::from_millis(10);
const EXTENDED_CONNECT_POLL_ATTEMPTS: u32 = 400;
const EXTENDED_CONNECT_BUDGET: std::time::Duration = std::time::Duration::from_millis(
    EXTENDED_CONNECT_POLL_INTERVAL.as_millis() as u64 * EXTENDED_CONNECT_POLL_ATTEMPTS as u64,
);

/// RFC 9298 section 2's target_host encoding -- see CADS-Tunnel's `masque-proxy`
/// crate for the matching server-side function; must produce byte-identical output
/// to it, since the proxy compares this client's request path against its own
/// precomputed value verbatim (ADR-0024 M2's by-construction target restriction).
fn encode_target_host(addr: &SocketAddr) -> String {
    match addr {
        SocketAddr::V4(v4) => v4.ip().to_string(),
        SocketAddr::V6(v6) => v6.ip().to_string().replace(':', "%3A"),
    }
}

fn connect_udp_path(target: SocketAddr) -> String {
    format!("{CONNECT_UDP_PATH_PREFIX}/{}/{}/", encode_target_host(&target), target.port())
}

/// Dials the Edge's real QUIC endpoint through a MASQUE (RFC 9298 CONNECT-UDP)
/// tunnel and returns an ordinary [`quinn::Connection`] -- indistinguishable, to
/// the rest of this agent's code, from one [`crate::transport::dial_quic`] itself
/// would return, since it's the same real QUIC handshake and connection state
/// machine, just carried over a bridged transport instead of a kernel UDP socket.
///
/// * `proxy_tcp_addr` -- where to dial TCP+TLS+h2 (the Edge's own public front
///   door, e.g. `(edge_ip, 443)` -- see `crates/masque-proxy`'s own doc for why
///   this is the SAME port the existing TLS-TCP fallback already uses, not a new
///   listener).
/// * `sni_host` -- the TLS SNI / `:authority` hostname routing this connection to
///   the Edge's registered MASQUE proxy target (`CT_EDGE_MASQUE_HOST` on the Edge
///   side -- ADR-0024 M2).
/// * `target` -- the RFC 9298 CONNECT-UDP target this client is requesting. Must
///   match, byte-for-byte once encoded, whatever `masque-proxy`'s own
///   `CT_MASQUE_PROXY_TARGET_ADDR` is configured to on that deployment (its own
///   by-construction restriction, M2) -- an operator-maintained convention across
///   the two processes, not something this function can verify on its own.
/// * `edge_cert` -- the Edge's certificate this agent already trusts for QUIC
///   (reused here for BOTH the outer TLS-to-the-proxy-front-door layer and the
///   inner tunneled QUIC handshake's own cert pinning -- one trust anchor, not two).
/// * `token` -- the shared secret sent as `x-ct-masque-token`. `masque-proxy`
///   hard-restricts *where* a tunnel can go (its one configured target) but that
///   alone says nothing about *who* may open one -- since the target is the
///   Edge's own INTERNAL QUIC listener, the proxy also requires this token from
///   every caller (fail-closed on its own side: `CT_MASQUE_PROXY_TOKEN`). Must
///   match that deployment's token byte-for-byte.
pub async fn dial_quic_via_masque(
    proxy_tcp_addr: SocketAddr,
    sni_host: &str,
    target: SocketAddr,
    edge_cert: CertificateDer<'static>,
    token: &str,
) -> Result<quinn::Connection, BoxError> {
    // This hop terminates at the Edge's public masque.<zone> front door, which
    // presents a REAL publicly-trusted cert (Let's Encrypt via deSEC DNS-01, same
    // as Portal/Auth) -- not the Edge's own self-signed QUIC-pinned `edge_cert`.
    // `edge_cert` is still the right (and only) trust anchor for the INNER
    // tunneled QUIC handshake, which really is that pinned cert (the inner config
    // comes from `quic_client_config`, see `dial_quic_via_masque_unbounded`).
    dial_quic_via_masque_within(MASQUE_DIAL_TIMEOUT, proxy_tcp_addr, sni_host, target, edge_cert, token, public_front_door_tls())
        .await
}

/// The OUTER (agent-to-proxy-front-door) TLS config of a MASQUE dial: `roots` as
/// the trust anchors, ALPN `h2`, never early data, TLS 1.3 sessions only (#290, the
/// same rules as the edge dials in `crate::transport`). The front door is a server
/// this crate does not build; should it negotiate TLS 1.2, a kept 1.2 session would
/// resume without a fresh key exchange, with the `x-ct-masque-token` bearer inside.
fn outer_tls_config(roots: rustls::RootCertStore) -> Arc<rustls::ClientConfig> {
    crate::transport::install_crypto_provider();
    let mut tls_config = crate::tls_config::client_builder()
        .with_root_certificates(roots)
        .with_no_client_auth();
    tls_config.alpn_protocols = vec![b"h2".to_vec()];
    tls_config.enable_early_data = false;
    tls_config.resumption = crate::transport::tls13_only_resumption();
    Arc::new(tls_config)
}

/// #290: the production outer config -- the real public CA set -- built once per
/// process. A config per dial kept no TLS session, so every MASQUE redial paid a full
/// handshake with the front door (and rebuilt the root store); the kept one lets the
/// redial resume. `CT_TLS_RESUMPTION=0` builds one per dial again
/// ([`crate::transport::tls_resumption_on`]).
fn public_front_door_tls() -> Arc<rustls::ClientConfig> {
    static CONFIG: std::sync::OnceLock<Arc<rustls::ClientConfig>> = std::sync::OnceLock::new();
    let build = || {
        let mut roots = rustls::RootCertStore::empty();
        roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        outer_tls_config(roots)
    };
    if !crate::transport::tls_resumption_on() {
        return build();
    }
    Arc::clone(CONFIG.get_or_init(build))
}

/// Same as [`dial_quic_via_masque`], but with the OUTER (agent-to-proxy-front-door)
/// trust root injected rather than hardcoded to the real public CA set -- lets
/// tests exercise this function against a self-signed test cert without needing a
/// real publicly-trusted one, while production always goes through the wrapper
/// above.
#[cfg(test)]
async fn dial_quic_via_masque_with_proxy_roots(
    proxy_tcp_addr: SocketAddr,
    sni_host: &str,
    target: SocketAddr,
    edge_cert: CertificateDer<'static>,
    token: &str,
    proxy_roots: rustls::RootCertStore,
) -> Result<quinn::Connection, BoxError> {
    let proxy_tls = outer_tls_config(proxy_roots);
    dial_quic_via_masque_within(MASQUE_DIAL_TIMEOUT, proxy_tcp_addr, sni_host, target, edge_cert, token, proxy_tls)
        .await
}

/// Upper bound on one whole MASQUE dial (TCP connect, TLS, h2, extended CONNECT,
/// inner QUIC handshake). Without it a proxy that accepts TCP and then stays silent
/// stalls the reconnect loop before it ever reaches the TLS-TCP fallback.
const MASQUE_DIAL_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(30);

/// Dropping the inner future on timeout is safe: the h2 driver is a `TaskGuard`
/// and aborts with it.
async fn dial_quic_via_masque_within(
    bound: std::time::Duration,
    proxy_tcp_addr: SocketAddr,
    sni_host: &str,
    target: SocketAddr,
    edge_cert: CertificateDer<'static>,
    token: &str,
    proxy_tls: Arc<rustls::ClientConfig>,
) -> Result<quinn::Connection, BoxError> {
    tokio::time::timeout(
        bound,
        dial_quic_via_masque_unbounded(proxy_tcp_addr, sni_host, target, edge_cert, token, proxy_tls),
    )
    .await
    .map_err(|_| -> BoxError { format!("MASQUE dial via {proxy_tcp_addr} timed out after {bound:?}").into() })?
}

async fn dial_quic_via_masque_unbounded(
    proxy_tcp_addr: SocketAddr,
    sni_host: &str,
    target: SocketAddr,
    edge_cert: CertificateDer<'static>,
    token: &str,
    proxy_tls: Arc<rustls::ClientConfig>,
) -> Result<quinn::Connection, BoxError> {
    let tcp = TcpStream::connect(proxy_tcp_addr).await?;
    // ct-agent#395: small QUIC datagrams (ACKs, keepalives) over this TCP hop would
    // otherwise sit behind Nagle's algorithm, same reasoning as ssh_access.rs's
    // interactive stream. Best-effort: a failure here is not worth tearing down the dial.
    let _ = tcp.set_nodelay(true);

    let connector = TlsConnector::from(proxy_tls);
    let server_name = rustls::pki_types::ServerName::try_from(sni_host.to_string())
        .map_err(|e| format!("invalid MASQUE SNI host {sni_host:?}: {e}"))?;
    let tls = connector.connect(server_name, tcp).await?;

    let (send_request, connection) = h2::client::handshake(tls).await?;
    // ADR-0024 M4: found live causing a real outage on kali.bunsenbrenner.org --
    // this task (and the TCP+TLS socket it owns, driving the h2 Connection for
    // its whole life) MUST be aborted on every failure path below, not just left
    // to `tokio::spawn`'s fire-and-forget default. Before the outer-TLS trust-
    // anchor fix, every dial attempt failed at the TLS handshake above, before
    // this point was ever reached, so the leak was dormant; once TLS started
    // succeeding, every subsequent failure (extended-CONNECT timeout, a
    // non-200 response, a QUIC handshake failure) leaked one socket + one
    // zombie task per attempt -- on kali's flaky network, repeated reconnect
    // attempts exhausted file descriptors within seconds, silently breaking the
    // UNRELATED TLS-TCP fallback's own real traffic (no crash, no error logged,
    // just "connection reset" once the process ran out of sockets to open).
    // The guard (`crate::task_guard`, ct-agent#180 -- formerly a private
    // `AbortOnDrop` here) guarantees the abort on every `?`/early-return exit
    // below via ordinary Rust drop semantics; only `connection_task.detach()` on
    // the one actual success path skips it, since the connection must keep being
    // driven for the tunnel's whole lifetime once it's real.
    let connection_task = crate::task_guard::TaskGuard::spawn(async move {
        let _ = connection.await; // driven for its side effects, same as ADR-0024 M1's own client
    });

    let mut send_request = send_request.ready().await?;
    // ADR-0024 M1 finding: `ready()` resolving does not guarantee the proxy's
    // SETTINGS_ENABLE_CONNECT_PROTOCOL=1 frame has already been processed --
    // bounded poll, not a one-shot check.
    //
    // ct-agent#110: the original 500ms budget (50 x 10ms) was a placeholder from
    // when M1/M3 were built, not derived from measured real-world proxy
    // negotiation latency -- and it was live-caught missing on sort.bunsenbrenner.org
    // (2026-08-26), causing a real dial failure and reconnect flap. Widened 8x to
    // absorb realistic negotiation/scheduling delay under load. Still bounded and
    // still fails fast for a genuinely unreachable/non-conforming proxy -- a truly
    // dead proxy is silent from the first poll, so it pays this budget in full
    // either way; only a slow-but-real proxy benefits from the wider window.
    for _ in 0..EXTENDED_CONNECT_POLL_ATTEMPTS {
        if send_request.is_extended_connect_protocol_enabled() {
            break;
        }
        tokio::time::sleep(EXTENDED_CONNECT_POLL_INTERVAL).await;
    }
    if !send_request.is_extended_connect_protocol_enabled() {
        return Err(format!(
            "MASQUE proxy never enabled the HTTP/2 extended CONNECT protocol (RFC 9220) \
             within {EXTENDED_CONNECT_BUDGET:?} -- not a real CONNECT-UDP proxy, or unreachable"
        )
        .into());
    }

    let path = connect_udp_path(target);
    let mut request = Request::builder()
        .method(Method::CONNECT)
        .uri(format!("https://{sni_host}{path}"))
        .header("x-ct-masque-token", token)
        .body(())?;
    request.extensions_mut().insert(Protocol::from_static("connect-udp"));

    let (response_fut, client_send) = send_request.send_request(request, false)?;
    let response = response_fut.await?;
    if response.status() != 200 {
        return Err(format!("MASQUE proxy refused the CONNECT-UDP request: HTTP {}", response.status()).into());
    }

    // `peer_addr` is a synthetic label, not a real route (see socket.rs's own doc):
    // there is only one real peer on this bridged transport, reached via the h2
    // stream. It must be the SAME value the socket itself will report in every
    // `RecvMeta::addr` -- `MasqueUdpSocket::spawn` derives and returns it so this
    // caller and the socket can never disagree on it.
    let (masque_socket, peer_addr) = socket::MasqueUdpSocket::spawn(client_send, response.into_body(), target);

    let (keep_alive, max_idle) = agent_keepalive_and_max_idle();
    let client_cfg = quic_client_config(edge_cert, Some(keep_alive), max_idle)?;
    let mut endpoint = Endpoint::new_with_abstract_socket(
        quinn::EndpointConfig::default(),
        None,
        Arc::new(masque_socket),
        Arc::new(quinn::TokioRuntime),
    )?;
    endpoint.set_default_client_config(client_cfg);

    let connecting = endpoint.connect(peer_addr, "localhost")?;
    let conn = connecting.await?;
    // Real tunnel established -- the connection-driving task must now keep
    // running for the tunnel's whole life, not be aborted on this function
    // returning (every prior `?`/early-return above still aborts it correctly).
    // Its lifetime is the h2 connection's own: it ends when the proxy hop closes.
    connection_task.detach();
    Ok(conn)
}

