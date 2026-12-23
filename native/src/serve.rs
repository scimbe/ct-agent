//! Agent origin-serving (M5.2b).
//!
//! When the Edge relays a Client stream to this Agent, the Agent dials the local
//! Origin (TCP) and pipes the QUIC stream to it. The Client↔Origin payload is
//! Noise-encrypted end to end (ADR-0013); the Agent forwards opaque bytes to the
//! Origin, which terminates the Noise session (P3). The Agent never inspects
//! them beyond forwarding.
//!
//! trace: REQ-0006, AUF-20260929-006

use std::io;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::{Duration, Instant, SystemTime};

use quinn::{Connection, Endpoint, RecvStream, SendStream};

use crate::reconnect::{Backoff, ReconnectPolicy, Retry, EDGE_RESTARTING_CLOSE_CODE};
use rustls::pki_types::CertificateDer;
use tokio::io::{
    copy_bidirectional, join, split, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf,
};
use tokio::net::{TcpStream, UdpSocket};

use crate::config::{AgentConfig, DialTarget, MasqueFallbackConfig, OriginProto};
use crate::local_auth;
use crate::task_guard::{tracked, LiveGauge, TaskGuard, TASKS_LIVE};
use crate::transport::{
    await_ping_phase_end, bind_hostname, dial_quic, dial_quic_or_blocked_error,
    is_registration_refusal, register_tunnel_stream,
    register_tunnel_stream_browser,
    register_tunnel_stream_browser_framed_capable, register_tunnel_stream_browser_ping_capable,
    register_tunnel_stream_ping_capable,
    tcp_tls_connect,
};
// #528: the relay-phase frame codec. Imported as a module, not by item, because
// this file already has its own `read_frame` (the 2-byte Noise framing) -- except
// for the two timing constants, which are pulled in by name precisely because they
// must NOT be local choices: the keepalive cadence (8s of own send silence) and the
// dead-peer bound (24s, 3x the cadence) have one definition shared by both
// endpoints, which is the whole reason they cannot drift apart. The cadence is the
// park phase's measured interval, calibrated against a real middlebox that kills an
// idle flow in ~10-15s (5s request spacing -> 4/4 OK, 20s -> 1/4 on the deployment
// this was found on); the dead bound tolerates two lost keepalives and still fires
// long before this socket's own TCP keepalive would (~200s, see
// `transport::apply_tcp_keepalive`).
use ct_common::fallback_framing;
use ct_common::fallback_framing::{KEEPALIVE_DEAD_AFTER, KEEPALIVE_INTERVAL};
use ct_common::metrics::{Metered, TunnelMetrics};
use ct_common::noise::{frame, noise_pump, origin_handshake};
use ct_common::sync::MutexExt;
use ct_common::RoutingToken;

type BoxError = Box<dyn std::error::Error + Send + Sync>;

/// Read one length-prefixed frame (2-byte big-endian length + body) into `buf`,
/// returning the body length. `buf` is cleared and resized to exactly the body,
/// so its capacity is kept across calls: the relay loops that read one frame per
/// datagram for the lifetime of a tunnel reuse a single buffer instead of
/// allocating (and freeing) a fresh `Vec` per frame -- a per-packet allocation
/// churn that adds up in a process meant to run for months.
async fn read_frame_into<R: AsyncRead + Unpin>(recv: &mut R, buf: &mut Vec<u8>) -> Result<usize, BoxError> {
    let mut len = [0u8; 2];
    recv.read_exact(&mut len).await?;
    let n = u16::from_be_bytes(len) as usize;
    buf.clear();
    buf.resize(n, 0);
    recv.read_exact(&mut buf[..n]).await?;
    Ok(n)
}

/// Read one length-prefixed frame into a fresh `Vec` -- the one-shot handshake
/// sites, where a frame is read once per connection and owned afterwards.
/// Built on [`read_frame_into`] so there is one framing decoder, not two.
async fn read_frame<R: AsyncRead + Unpin>(recv: &mut R) -> Result<Vec<u8>, BoxError> {
    let mut body = Vec::new();
    read_frame_into(recv, &mut body).await?;
    Ok(body)
}

/// ct-agent#58: bound on dialing the locally-configured Origin. Shorter than
/// `transport::TCP_TLS_CONNECT_TIMEOUT` (10s, #57) because that one crosses the
/// internet to the Edge; this one is typically localhost or the same LAN/container
/// network. Every relay-serving entry point in this file dials the Origin exactly
/// once per relayed connection, so an unbounded connect here means a stalled Origin
/// path (a firewall/router that drops rather than resets, an Origin host up but not
/// accepting on that port) leaks one hung task per incoming Client connection
/// instead of failing fast with an operator-visible error.
const ORIGIN_CONNECT_TIMEOUT: Duration = Duration::from_secs(5);

/// Dial one Origin address, bounded by [`ORIGIN_CONNECT_TIMEOUT`].
async fn dial_origin_addr(addr: SocketAddr) -> Result<TcpStream, BoxError> {
    tokio::time::timeout(ORIGIN_CONNECT_TIMEOUT, TcpStream::connect(addr))
        .await
        .map_err(|_| -> BoxError {
            format!(
                "connect to origin {addr} stalled after {ORIGIN_CONNECT_TIMEOUT:?} (ct-agent#58)"
            )
            .into()
        })?
        .map_err(BoxError::from)
}

/// Dial the locally-configured Origin, bounded by [`ORIGIN_CONNECT_TIMEOUT`] — the
/// one place every relay-serving function in this file reaches the Origin, so the
/// bound can never drift between call sites (ct-agent#58).
///
/// AUF-20260929-006: the Origin is a [`DialTarget`], not a `SocketAddr` frozen at startup.
/// The common case is unchanged and costs nothing extra -- one dial to the address already
/// known. Only when that dial FAILS is the name looked up again, and only if the answer
/// really moved is the dial retried, once, against the new address. That is what turns a
/// recreated Origin container (new IP, same name) from a permanently broken tunnel into a
/// single failed connection; a genuinely down Origin still fails fast with its own error,
/// because a name that did not move is never re-dialed.
async fn connect_origin(origin: &DialTarget) -> Result<TcpStream, BoxError> {
    let addr = origin.current();
    let first = match dial_origin_addr(addr).await {
        Ok(tcp) => return Ok(tcp),
        Err(e) => e,
    };
    let Some(moved) = origin.resolve_again().await else {
        return Err(first);
    };
    eprintln!(
        "ct-agent: origin {origin} did not answer at {addr} ({first}); it resolves to {moved} \
         now -- re-dialing there (AUF-20260929-006)"
    );
    dial_origin_addr(moved).await
}

/// Serve one relayed QUIC stream: dial the local `origin` (TCP) and relay bytes
/// bidirectionally between the QUIC stream and the Origin connection. `terminator`
/// is the Agent-side TLS termination for raw-TCP Origins (scimbe/ct-agent#204),
/// `None` for verbatim passthrough -- see [`serve_duplex_to_origin`].
pub async fn serve_stream_to_origin(
    quic_send: SendStream,
    quic_recv: RecvStream,
    origin: impl Into<DialTarget>,
    terminator: Option<Arc<OriginTerminator>>,
) -> Result<(), BoxError> {
    serve_duplex_to_origin_within(
        join(quic_recv, quic_send),
        origin.into(),
        terminator,
        Some(RELAYED_FIRST_READ_TIMEOUT),
    )
    .await
}

/// How often [`OriginTerminator::acceptor`] is willing to stat the certificate and key
/// files for a change. A renewal (`ct-agent certificate`, every ~60 days) is rare, so a
/// once-per-30 s check costs nothing and picks the new pair up long before the old one
/// expires -- while never stat'ing twice per second under a connection burst.
const ORIGIN_TLS_RELOAD_CHECK_INTERVAL: Duration = Duration::from_secs(30);

/// The mutable half of [`OriginTerminator`]: the served config plus what it was built from.
struct TerminatorState {
    /// The rustls config every accepted connection uses; replaced wholesale on reload.
    config: Arc<rustls::ServerConfig>,
    /// Modification times of the cert/key files the current `config` was built from
    /// (`None` when unreadable at build time), compared on each reload check.
    cert_mtime: Option<SystemTime>,
    key_mtime: Option<SystemTime>,
    /// When the files were last stat'ed, so the check runs at most once per
    /// [`ORIGIN_TLS_RELOAD_CHECK_INTERVAL`].
    last_check: Instant,
    /// Whether a failed reload has been logged already -- the failure is logged ONCE, not
    /// once per 30 s forever, and the flag resets when a reload succeeds again.
    reload_failure_logged: bool,
}

/// Agent-side TLS termination for raw-TCP Origins (scimbe/ct-agent#204).
///
/// WHY a struct with state rather than a `ServerConfig`: the certificate it serves is the
/// hostname's ACME pair, which `ct-agent certificate` renews on disk every ~60 days without
/// restarting this process. A config loaded once at startup would keep serving the expired
/// certificate until someone noticed; this keeps the paths and reloads the pair when either
/// file's modification time changes (checked at most once per 30 s). A reload that fails
/// (a half-written renewal, a key that does not match the new chain) keeps the LAST GOOD
/// config and logs once, so an operator's `ssh` never starts failing because of a renewal
/// race.
pub struct OriginTerminator {
    cert: PathBuf,
    key: PathBuf,
    state: Mutex<TerminatorState>,
    /// scimbe/ct-agent#214: the SSH owner-auth preamble every terminated stream must pass.
    /// `Off` only on the explicit opt-out; `load` starts with `Off` and `main` sets the policy.
    owner_auth: crate::ssh_owner::OwnerAuth,
}

impl std::fmt::Debug for OriginTerminator {
    /// Paths only: the loaded server config holds key material and is deliberately not printed.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OriginTerminator").field("cert", &self.cert).field("key", &self.key).finish_non_exhaustive()
    }
}

impl OriginTerminator {
    /// Load the PEM certificate chain at `cert` (leaf first, as `fullchain.pem`) and the PEM
    /// private key at `key`. Every error names the file, because "TLS terminate failed" with
    /// no path is exactly the startup message an operator cannot act on.
    pub fn load(cert: &Path, key: &Path) -> Result<Self, String> {
        let config = build_origin_server_config(cert, key)?;
        Ok(Self {
            cert: cert.to_path_buf(),
            key: key.to_path_buf(),
            owner_auth: crate::ssh_owner::OwnerAuth::Off,
            state: Mutex::new(TerminatorState {
                config,
                cert_mtime: file_mtime(cert),
                key_mtime: file_mtime(key),
                last_check: Instant::now(),
                reload_failure_logged: false,
            }),
        })
    }

    /// The certificate path this terminator serves (for startup logging).
    /// scimbe/ct-agent#214: set the owner-auth policy (the default is `Required` with the agent's
    /// owner key; `main` resolves it from the environment and the state dir).
    pub fn with_owner_auth(mut self, policy: crate::ssh_owner::OwnerAuth) -> Self {
        self.owner_auth = policy;
        self
    }

    /// The owner-auth policy in force.
    pub fn owner_auth(&self) -> &crate::ssh_owner::OwnerAuth {
        &self.owner_auth
    }

    pub fn cert_path(&self) -> &Path {
        &self.cert
    }

    /// The private-key path this terminator serves (for startup logging).
    pub fn key_path(&self) -> &Path {
        &self.key
    }

    /// An acceptor for one connection, on the current config -- reloading it first when
    /// either file changed on disk (see the struct doc for why a reload failure keeps the
    /// old config).
    pub fn acceptor(&self) -> tokio_rustls::TlsAcceptor {
        let mut st = self.state.lock_safe();
        if st.last_check.elapsed() >= ORIGIN_TLS_RELOAD_CHECK_INTERVAL {
            st.last_check = Instant::now();
            let (cert_mtime, key_mtime) = (file_mtime(&self.cert), file_mtime(&self.key));
            if cert_mtime != st.cert_mtime || key_mtime != st.key_mtime {
                match build_origin_server_config(&self.cert, &self.key) {
                    Ok(config) => {
                        st.config = config;
                        st.cert_mtime = cert_mtime;
                        st.key_mtime = key_mtime;
                        st.reload_failure_logged = false;
                        eprintln!(
                            "ct-agent: origin TLS terminate: reloaded certificate {} / key {} (changed on disk)",
                            self.cert.display(),
                            self.key.display()
                        );
                    }
                    Err(e) => {
                        if !st.reload_failure_logged {
                            st.reload_failure_logged = true;
                            eprintln!(
                                "ct-agent: origin TLS terminate: reload failed, keeping the previous certificate: {e}"
                            );
                        }
                    }
                }
            }
        }
        tokio_rustls::TlsAcceptor::from(Arc::clone(&st.config))
    }
}

/// The file's modification time, `None` when it cannot be stat'ed (missing mid-renewal, say).
/// `None` is a value like any other for the change comparison: a file that disappears and
/// comes back is a change, and the reload then re-reads it.
fn file_mtime(path: &Path) -> Option<SystemTime> {
    std::fs::metadata(path).and_then(|m| m.modified()).ok()
}

/// Build the rustls server config from a PEM chain and a PEM key, each error naming its file.
fn build_origin_server_config(cert: &Path, key: &Path) -> Result<Arc<rustls::ServerConfig>, String> {
    use rustls::pki_types::pem::PemObject;
    use rustls::pki_types::PrivateKeyDer;
    crate::transport::install_crypto_provider();
    let chain: Vec<CertificateDer<'static>> = CertificateDer::pem_file_iter(cert)
        .map_err(|e| format!("cannot read certificate {}: {e}", cert.display()))?
        .collect::<Result<_, _>>()
        .map_err(|e| format!("cannot parse certificate {}: {e}", cert.display()))?;
    if chain.is_empty() {
        return Err(format!("no certificate found in {}", cert.display()));
    }
    let key_der =
        PrivateKeyDer::from_pem_file(key).map_err(|e| format!("cannot read private key {}: {e}", key.display()))?;
    let config = crate::tls_config::server_builder()
        .with_no_client_auth()
        .with_single_cert(chain, key_der)
        .map_err(|e| format!("certificate {} and key {} rejected: {e}", cert.display(), key.display()))?;
    Ok(Arc::new(config))
}

/// Does `first` (the first bytes a client sent) start a TLS handshake? The sniff that lets
/// `CT_AGENT_ORIGIN_TLS=terminate` stay correct in BOTH deployment colours (scimbe/ct-agent#204):
/// in Grün the client's TLS reaches the Agent and this is true; in Gelb the Edge already
/// stripped it, the bytes are plain (an SSH banner, an HTTP request) and this is false, so
/// they are forwarded raw exactly as before. Pure: a TLS record header is `0x16` (handshake),
/// `0x03 0x0N` (the legacy record version, SSLv3 through TLS 1.3 -- every real client sends
/// 0x0301 or 0x0303) and a big-endian length that fits one record; when the handshake type
/// byte is present too it must be `0x01` (ClientHello).
pub fn looks_like_tls_client_hello(first: &[u8]) -> bool {
    if first.len() < 5 {
        return false;
    }
    let (kind, major, minor) = (first[0], first[1], first[2]);
    let record_len = u16::from_be_bytes([first[3], first[4]]) as usize;
    // A ClientHello is at least a 4-byte handshake header plus a 2-byte version; a record
    // is at most 2^14 bytes of payload (RFC 8446 s5.1), with a little slack for the
    // pre-standard oversize records some middleboxes emit.
    let plausible_len = (6..=16 * 1024 + 2048).contains(&record_len);
    let hello = first.get(5).map(|t| *t == 0x01).unwrap_or(true);
    kind == 0x16 && major == 0x03 && (0x00..=0x04).contains(&minor) && plausible_len && hello
}

/// A stream that first replays `prefix` (the bytes already read off `inner` to sniff
/// them) and then continues with `inner`; writes go straight through. This is how the
/// sniffed ClientHello is handed back to the TLS acceptor without a second, driftable
/// copy of tokio-rustls's handshake driver: the acceptor reads the record it expects,
/// unaware anything looked at it first.
struct Prefixed<T> {
    prefix: Vec<u8>,
    pos: usize,
    inner: T,
}

impl<T> Prefixed<T> {
    fn new(prefix: Vec<u8>, inner: T) -> Self {
        Self { prefix, pos: 0, inner }
    }
}

impl<T: AsyncRead + Unpin> AsyncRead for Prefixed<T> {
    fn poll_read(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        let this = &mut *self;
        if this.pos < this.prefix.len() {
            let n = buf.remaining().min(this.prefix.len() - this.pos);
            buf.put_slice(&this.prefix[this.pos..this.pos + n]);
            this.pos += n;
            return Poll::Ready(Ok(()));
        }
        Pin::new(&mut this.inner).poll_read(cx, buf)
    }
}

impl<T: AsyncWrite + Unpin> AsyncWrite for Prefixed<T> {
    fn poll_write(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

/// How long a client has to complete the TLS handshake the terminator runs. Its own constant
/// (the same 10 s as the SSH owner-auth preamble today) so tuning one never moves the other.
const ORIGIN_TLS_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);

/// Terminate the client's TLS on `client` (whose sniffed first bytes are replayed by the
/// [`Prefixed`] wrapper), then relay the plaintext to the Origin. The handshake failure is
/// logged here, once, with the rustls reason: it is the one failure an operator will hit
/// while getting `ct-agent ssh --ca` and the served chain to agree, and the callers of the
/// serve functions discard the `Err`.
async fn terminate_tls_then_forward<T>(
    client: Prefixed<T>,
    origin: &DialTarget,
    terminator: &OriginTerminator,
) -> Result<(), BoxError>
where
    T: AsyncRead + AsyncWrite + Unpin,
{
    // Bounded like the SSH owner preamble: a client that stalls mid-handshake would
    // otherwise hold a serving slot (a parked fallback registration, a QUIC stream).
    let handshake = tokio::time::timeout(ORIGIN_TLS_HANDSHAKE_TIMEOUT, terminator.acceptor().accept(client));
    let mut tls = match handshake.await {
        Ok(Ok(tls)) => tls,
        Ok(Err(e)) => {
            // Throttled like the events below, but never blind: the next written line says how
            // many were dropped, so an operator's own failure (the reason above) stays findable.
            if let Some(suppressed) = crate::events::allow("origin_tls_handshake_failed") {
                let dropped = if suppressed > 0 { format!(" ({suppressed} earlier ones not logged)") } else { String::new() };
                eprintln!("ct-agent: origin TLS terminate: handshake failed: {e}{dropped}");
            }
            return Err(format!("origin TLS terminate: handshake failed: {e}").into());
        }
        Err(_) => {
            return Err(format!(
                "origin TLS terminate: no handshake within {}s",
                ORIGIN_TLS_HANDSHAKE_TIMEOUT.as_secs()
            )
            .into())
        }
    };
    let sni = tls.get_ref().1.server_name().map(str::to_string);
    crate::events::emit_limited(crate::events::ORIGIN_TLS_TERMINATED, serde_json::json!({ "sni": sni }));
    // scimbe/ct-agent#214: the owner-auth preamble, before a single byte reaches sshd. A refusal
    // is logged once and the stream dropped; the Origin is never dialed for it.
    if let crate::ssh_owner::OwnerAuth::Required(key) = terminator.owner_auth() {
        if let Err(e) = crate::ssh_owner::server_handshake(&mut tls, key).await {
            if crate::events::emit_limited(
                crate::events::SSH_OWNER_AUTH_REFUSED,
                serde_json::json!({ "sni": sni, "error": e }),
            ) {
                eprintln!("ct-agent: origin TLS terminate: {e}; stream refused (#214)");
            }
            return Err(format!("origin TLS terminate: {e}").into());
        }
    }
    let mut tcp = connect_origin(origin).await?;
    copy_bidirectional(&mut tls, &mut tcp).await?;
    Ok(())
}

/// Raw-forward any relayed duplex byte stream to the Origin verbatim (issue #41
/// FB3): the transport-agnostic core of [`serve_stream_to_origin`]. The QUIC
/// path joins its two half-streams; the TLS-TCP fallback hands its whole stream
/// straight in. Either way the browser's TLS terminates AT the Origin — the
/// Edge only ever relays opaque bytes.
///
/// Dials the Origin **lazily**, only once the Client has actually sent its
/// first bytes (#229 follow-up), rather than eagerly the moment this function
/// is entered. The TCP-fallback path in particular can sit parked for an
/// arbitrary amount of time — however long until the Edge delivers a real
/// Client — waiting with an Origin connection already open the whole time.
/// An eagerly-opened connection can idle past the Origin's own read/keep-alive
/// timeout before a Client ever arrives, so the very first real request lands
/// on an already-dead connection and never completes, even though the
/// Client↔Edge TLS layer works perfectly every time. Since this relay only
/// ever carries request/response protocols (HTTP, or a Noise handshake), the
/// Client always speaks first, so waiting for
/// its first chunk before dialing costs nothing.
///
/// scimbe/ct-agent#204: with a `terminator` (`CT_AGENT_ORIGIN_TLS=terminate`) and a
/// first chunk that [`looks_like_tls_client_hello`], the client's TLS is terminated
/// HERE and the plaintext relayed to the Origin -- for an sshd or any other raw-TCP
/// Origin that cannot terminate TLS itself. A first chunk that is not a ClientHello
/// (the Edge already stripped TLS in Gelb, or a plain client) is forwarded raw exactly
/// as without a terminator -- unless the terminator requires SSH owner auth (#214), in which
/// case it is refused; `None` never inspects the bytes beyond the read it always did.
pub async fn serve_duplex_to_origin<T>(
    client: T,
    origin: impl Into<DialTarget>,
    terminator: Option<Arc<OriginTerminator>>,
) -> Result<(), BoxError>
where
    T: AsyncRead + AsyncWrite + Unpin,
{
    serve_duplex_to_origin_within(client, origin.into(), terminator, None).await
}

/// How long a QUIC stream the Edge opened may stay silent before its first byte (F10). The Edge
/// opens one when a client has arrived, and a TLS ClientHello follows within round trips.
const RELAYED_FIRST_READ_TIMEOUT: Duration = Duration::from_secs(30);

/// [`serve_duplex_to_origin`] with a bound on the wait for the client's first bytes. `None` waits
/// as long as it takes -- right for a parked fallback worker, which sits here until a client is
/// paired with it (#229); `Some` for a stream that only exists because a client arrived.
async fn serve_duplex_to_origin_within<T>(
    mut client: T,
    origin: DialTarget,
    terminator: Option<Arc<OriginTerminator>>,
    first_read_limit: Option<Duration>,
) -> Result<(), BoxError>
where
    T: AsyncRead + AsyncWrite + Unpin,
{
    let mut first = [0u8; 4096];
    let n = match first_read_limit {
        None => client.read(&mut first).await?,
        Some(limit) => tokio::time::timeout(limit, client.read(&mut first))
            .await
            .map_err(|_| -> BoxError {
                format!("relayed stream sent nothing within {} s; closed", limit.as_secs_f64().max(1.0)).into()
            })??,
    };
    if n == 0 {
        return Ok(()); // Client closed before ever sending anything -- nothing to relay.
    }
    if let Some(terminator) = terminator {
        if looks_like_tls_client_hello(&first[..n]) {
            let client = Prefixed::new(first[..n].to_vec(), client);
            return terminate_tls_then_forward(client, &origin, &terminator).await;
        }
        // #214 fails closed: the owner-auth preamble runs inside the terminated TLS session, so a
        // stream that never offered a ClientHello this sniff accepts (TLS stripped upstream, or a
        // client that dodges the sniff) cannot pass it and must not reach the Origin raw.
        if let crate::ssh_owner::OwnerAuth::Required(_) = terminator.owner_auth() {
            let e = "stream did not start with a TLS ClientHello, so owner authentication cannot run";
            eprintln!("ct-agent: origin TLS terminate: {e}; stream refused (#214)");
            crate::events::emit(
                crate::events::SSH_OWNER_AUTH_REFUSED,
                serde_json::json!({ "sni": serde_json::Value::Null, "error": e }),
            );
            return Err(format!("origin TLS terminate: {e}").into());
        }
    }
    let mut tcp = connect_origin(&origin).await?;
    tcp.write_all(&first[..n]).await?;
    copy_bidirectional(&mut client, &mut tcp).await?;
    Ok(())
}


/// Chunk size for Origin→Edge [`fallback_framing::FRAME_DATA`] frames. Well under
/// `MAX_FRAME_PAYLOAD` (256 KiB), so a chunk can never be rejected by the far
/// side's cap, and around a max TLS record so a typical response body needs no
/// artificial re-chunking. Also the buffer whose "short read" drives the #338
/// flush heuristic below.
const FRAMED_CHUNK: usize = 16 * 1024;

/// Depth of the queue into the single edge-writer owner. Bounded on purpose: it is
/// the backpressure that stops a fast Origin from buffering an unbounded response
/// in memory while the edge↔agent hop is slow. 16 × [`FRAMED_CHUNK`] = 256 KiB in
/// flight, the same order as one `MAX_FRAME_PAYLOAD`.
const FRAMED_WRITE_QUEUE: usize = 16;

/// One unit of work for the edge direction's single writer-owner. Everything that
/// wants to put bytes on the edge↔agent hop — relayed Origin data, keepalive ACKs,
/// the FIN — goes through this queue rather than touching the stream, because the
/// #528 contract requires exactly one writer per direction: `write_all` is not
/// atomic against concurrent writers (it loops over `poll_write` and can yield
/// under backpressure, and a split `WriteHalf` locks per `poll_write`, not per
/// call), so two writers would interleave and desynchronise the framing.
enum EdgeWrite {
    /// Relayed Origin bytes. `flush` carries the #338 short-read verdict.
    Data { payload: Vec<u8>, flush: bool },
    /// ACK a keepalive the reader decided is ack-worthy (`should_ack`).
    Ack(u64),
    /// An ACK the peer sent us — bookkeeping only, nothing goes on the wire.
    AckReceived(u64),
    /// The Origin is done: send the in-band half-close.
    Fin,
    /// The peer is done sending data (explicit FIN or a clean EOF) — bookkeeping
    /// only, but it is half of the termination condition, which only the writer
    /// sees in full (it knows `fin_sent`, the reader knows `peer_fin`).
    PeerFin,
}

/// Apply one [`EdgeWrite`] to the writer-owner's state. Factored out ONLY so the
/// dead-peer deadline arm can drain the queue through the exact same handling
/// before it judges (#528 review A2) — two divergent copies of this would be a far
/// worse bug than the one it fixes.
///
/// `last_data` is the post-peer-FIN progress clock (#528 review N2, mirrored from
/// CADS-Tunnel's edge relay): the moment of the last DATA write, distinct from
/// `last_write` on purpose — keepalives and ACKs refresh the middlebox, but only
/// DATA is progress.
async fn apply_edge_write<W>(
    ev: EdgeWrite,
    w: &mut fallback_framing::FrameWriter<W>,
    tracker: &mut fallback_framing::KeepaliveTracker,
    peer_fin: &mut bool,
    last_write: &mut tokio::time::Instant,
    last_data: &mut tokio::time::Instant,
) -> Result<(), BoxError>
where
    W: AsyncWrite + Unpin,
{
    match ev {
        EdgeWrite::Data { payload, flush } => {
            w.data(&payload).await?;
            // #338: flush exactly on the short-read boundary the Origin reader
            // marked, not per chunk. `data` deliberately does not auto-flush so
            // bulk chunks can coalesce.
            if flush {
                w.flush().await?;
            }
            *last_write = tokio::time::Instant::now();
            *last_data = *last_write;
        }
        EdgeWrite::Ack(c) => {
            w.keepalive_ack(c).await?;
            *last_write = tokio::time::Instant::now();
        }
        EdgeWrite::AckReceived(c) => {
            tracker.ack(c);
            // ct-agent#178: the edge answered our keepalive -- feeds /healthz.
            crate::status::note_keepalive();
        }
        EdgeWrite::Fin => {
            w.fin().await?;
            *last_write = tokio::time::Instant::now();
        }
        EdgeWrite::PeerFin => {
            // N2: the idle bound measures from the START of the post-peer-FIN
            // phase (or the last DATA within it) -- guarded so the duplicate
            // PeerFin the edge reader sends (explicit FIN, then again when its
            // loop ends) cannot extend the phase.
            if !*peer_fin {
                *last_data = tokio::time::Instant::now();
            }
            *peer_fin = true;
            // Stop JUDGING the peer once its data direction is over (#528
            // contract: inject until both FINs, judge only until the peer's). A
            // half-closed peer is winding down and may legitimately stop ACKing;
            // keeping the outstanding set would turn an ordinary clean shutdown
            // into a dead verdict at 24s -- a spurious error return and a
            // pointless redial on a connection that was ending correctly. A
            // genuinely dead peer still surfaces here, as a write error.
            *tracker = fallback_framing::KeepaliveTracker::new();
        }
    }
    Ok(())
}

/// Forward a relayed **framed** duplex stream to the Origin (CADS-Tunnel#528) —
/// the `'F'`-registration counterpart to [`serve_duplex_to_origin`].
///
/// Only the edge↔agent hop is framed; the Origin side stays raw, so this unframes
/// on the way in and frames on the way out. The point of the framing is the one
/// thing a raw pump cannot do: inject a keepalive *during* an in-flight request,
/// because in a raw pump every byte on the wire belongs to the browser↔Origin
/// conversation and there is no way to say "still here" while the Origin is quiet.
///
/// Shape (all four rules are the #528 contract, not local choices):
/// * **One writer-owner.** All edge-bound frames are funnelled through one task
///   holding the [`fallback_framing::FrameWriter`] — see [`EdgeWrite`].
/// * **Bidirectional keepalive.** After [`KEEPALIVE_INTERVAL`] of *our own*
///   send silence the writer emits a counter-carrying keepalive and records it in
///   the [`fallback_framing::KeepaliveTracker`]; inbound keepalives are ACKed iff
///   the reader's bounded-ACK verdict says so, and an unacknowledged keepalive
///   older than [`KEEPALIVE_DEAD_AFTER`] ends the connection (the worker redials).
///   The verdict runs only until the PEER's FIN: a half-closed peer is winding down
///   and may stop ACKing, and judging it then would turn a clean shutdown into a
///   spurious error. Injection continues until FIN has passed BOTH ways, and the
///   post-peer-FIN phase is therefore bounded by
///   [`fallback_framing::POST_PEER_FIN_IDLE_BOUND`] (#528 review N2, CADS-Tunnel#529):
///   once no Origin DATA has been written for that long after the peer's FIN, this
///   side FINs its own direction and the both-FINs rule terminates the relay.
///   Without it the untracked injection would hold a data-idle half-closed relay
///   open forever — the keepalives reset the TCP idle timer and a live peer host
///   keeps ACKing them, so neither the kernel keepalive nor retransmit escalation
///   ever fires. DATA progress resets the clock, so a slow-but-alive Origin
///   streaming past an early-FINning browser is never cut.
/// * **In-band FIN.** Origin EOF sends `FIN`, not a TCP shutdown, so keepalives
///   can keep flowing while the other direction is still in flight; a received
///   `FIN` (or a clean EOF, which the contract defines as an implicit FIN)
///   half-closes the Origin. Once FIN has passed both ways the writer shuts the
///   stream down promptly — two mutually-FINed sides must not ping forever.
/// * **Lazy Origin dial on the first non-empty `DATA`.** A keepalive or an empty
///   DATA frame must NOT count as "the client spoke" (#528 finding 16): dialling
///   on one would re-open the eagerly-dialled-Origin bug (#229 follow-up) that
///   [`serve_duplex_to_origin`] documents, since the Origin connection would then
///   sit idle from the moment the hop was merely kept alive.
///
/// Cancel-safety note: [`fallback_framing::FrameReader::next`] performs several
/// `read_exact` calls per frame and is NOT cancel-safe, so it is never raced
/// against anything — the edge reader owns it and blocks on it alone. The only
/// `select!` on the read side is the writer's, over its (cancel-safe) queue and a
/// timer; the Origin reader likewise races nothing.
pub async fn serve_framed_duplex_to_origin<T>(
    edge: T,
    origin: impl Into<DialTarget>,
) -> Result<(), BoxError>
where
    T: AsyncRead + AsyncWrite + Unpin,
{
    let origin = origin.into();
    let (edge_r, edge_w) = split(edge);
    let (tx, mut rx) = tokio::sync::mpsc::channel::<EdgeWrite>(FRAMED_WRITE_QUEUE);
    // The Origin is dialed by the edge→origin half (it sees the first DATA); its
    // read half is handed to the origin→edge half over this oneshot.
    let (origin_r_tx, origin_r_rx) = tokio::sync::oneshot::channel();

    // ---- Edge → Origin: unframe, forward, and drive the frame-level protocol.
    let tx_up = tx.clone();
    let up = async move {
        // Rebound as a body local ON PURPOSE (#528 review I2): a variable captured
        // by an async block lives in the generator's environment and is dropped only
        // when the FUTURE is dropped -- and this future stays pinned and alive while
        // the writer half is awaited below. As an upvar the sender would therefore
        // never be released, `rx.recv()` could never observe a closed channel, and
        // the writer's "both halves are gone" arm would be unreachable code. As a
        // body local it is dropped the moment this body returns, which is what makes
        // that arm real.
        let tx_up = tx_up;
        let mut reader = fallback_framing::FrameReader::new(edge_r);
        let mut origin_w: Option<tokio::net::tcp::OwnedWriteHalf> = None;
        let mut origin_r_tx = Some(origin_r_tx);
        loop {
            let frame = match reader.next().await? {
                Some(f) => f,
                // Clean EOF at a frame boundary. The contract calls this an
                // implicit FIN, so it takes exactly the explicit FIN's path.
                None => break,
            };
            match frame {
                fallback_framing::Frame::Data(d) => {
                    // Empty DATA is a legal no-op and never an EOF — in particular
                    // it must not trigger the lazy dial (#528 finding 16).
                    if d.is_empty() {
                        continue;
                    }
                    let w = match origin_w.as_mut() {
                        Some(w) => w,
                        None => {
                            let (r, w) = connect_origin(&origin).await?.into_split();
                            // `origin_w` is only ever `None` before the first dial, so
                            // the oneshot is still here; a missing sender would be a
                            // logic error -- reported, not panicked on (ct-agent#176).
                            // A send error means the writer half already ended, so
                            // this relay is over regardless.
                            let dial_tx = origin_r_tx.take().ok_or("origin dialed twice on one relay")?;
                            let _ = dial_tx.send(r);
                            origin_w.insert(w)
                        }
                    };
                    w.write_all(&d).await?;
                }
                fallback_framing::Frame::Keepalive { counter, should_ack } => {
                    // The bounded-ACK verdict is the reader's, not ours: a flood
                    // with a constant or regressing counter earns no reply.
                    if should_ack && tx_up.send(EdgeWrite::Ack(counter)).await.is_err() {
                        break;
                    }
                }
                fallback_framing::Frame::KeepaliveAck { counter } => {
                    if tx_up.send(EdgeWrite::AckReceived(counter)).await.is_err() {
                        break;
                    }
                }
                fallback_framing::Frame::Fin => {
                    // Data-EOF of the edge direction: half-close the Origin so it
                    // sees the request end. Keep reading — keepalives and ACKs are
                    // still legal (and still needed) after the peer's FIN.
                    if let Some(mut w) = origin_w.take() {
                        let _ = w.shutdown().await;
                    }
                    // Nothing was ever dialed and nothing ever will be: DATA after
                    // the peer's FIN is a protocol error the codec rejects, so no
                    // first byte can still arrive. Dropping the dial channel tells
                    // the origin→edge half that at once; leaving it alive would park
                    // that half on a dial that can never happen, and with it the FIN
                    // it owes the peer (#528 review I2).
                    drop(origin_r_tx.take());
                    if tx_up.send(EdgeWrite::PeerFin).await.is_err() {
                        break;
                    }
                }
            }
        }
        // Reached on a clean EOF (implicit FIN) or a closed writer queue. Half-close
        // the Origin if the peer never sent an explicit FIN; doing it here rather
        // than by dropping matters, because this future stays alive (pinned below)
        // while the other halves are awaited.
        if let Some(mut w) = origin_w.take() {
            let _ = w.shutdown().await;
        }
        let _ = tx_up.send(EdgeWrite::PeerFin).await;
        Ok::<(), BoxError>(())
    };

    // ---- Origin → Edge: read the Origin, hand frames to the writer-owner.
    let down = async move {
        let tx = tx; // body-local, for the reason spelled out on `up` above
        let Ok(mut origin_r) = origin_r_rx.await else {
            // No Origin will ever be dialed for this relay: either the peer FINed
            // before any non-empty DATA (a browser that connects and closes without
            // speaking -- a TLS probe or health check), or the edge half ended.
            // Either way OUR data direction is finished and the peer is owed an
            // explicit FIN. Without it `fin_sent` stays false forever, the both-FIN
            // termination can never fire, and the dead verdict cannot save us either
            // (a healthy peer keeps ACKing), so both sides hang until something
            // external kills them -- leaking a fallback registration and its
            // admission permits per incident (#528 review I2).
            let _ = tx.send(EdgeWrite::Fin).await;
            return Ok::<(), BoxError>(());
        };
        let mut buf = vec![0u8; FRAMED_CHUNK];
        loop {
            let n = origin_r.read(&mut buf).await?;
            if n == 0 {
                let _ = tx.send(EdgeWrite::Fin).await;
                return Ok(());
            }
            // #338 short-read heuristic (the house rule, cf. ct-edge's
            // `relay_streams`): a read that returned fewer bytes than the buffer
            // holds marks a likely message boundary the far side is waiting on, so
            // that frame is flushed. Flushing every chunk instead would trade the
            // pipelining away; flushing none strands response bytes in a buffer
            // while the browser waits.
            let flush = n < buf.len();
            if tx
                .send(EdgeWrite::Data { payload: buf[..n].to_vec(), flush })
                .await
                .is_err()
            {
                return Ok(()); // writer gone: the connection is ending anyway
            }
        }
    };

    // ---- The single writer-owner for the edge direction.
    let writer = async move {
        let mut w = fallback_framing::FrameWriter::new(edge_w);
        let mut tracker = fallback_framing::KeepaliveTracker::new();
        let mut counter: u64 = 0;
        let mut peer_fin = false;
        // tokio's Instant, not std's, so a `start_paused` test's virtual clock is
        // the same clock the cadence and the dead-verdict are measured on.
        let start = tokio::time::Instant::now();
        let now_ms = |t: tokio::time::Instant| t.duration_since(start).as_millis() as u64;
        let mut last_write = tokio::time::Instant::now();
        // The post-peer-FIN progress clock (#528 review N2): the moment of the last
        // Origin DATA write, re-based to "now" when the peer's FIN lands, so the
        // bound measures idleness WITHIN the post-peer-FIN phase. See
        // `apply_edge_write`, which owns both updates.
        let mut last_data = tokio::time::Instant::now();
        loop {
            // Snapshot before the select so the N2 arm's precondition does not
            // borrow `w` while the branch handlers write through it.
            let own_fin = w.fin_sent();
            // Termination is the caller's duty: the writer knows `fin_sent`, the
            // reader knows `peer_fin`, and only here do both meet. Once FIN has
            // passed in both directions, close promptly instead of keepaliving a
            // finished relay forever — the registration is single-use and the pool
            // worker re-registers.
            if own_fin && peer_fin {
                w.shutdown().await?;
                return Ok::<(), BoxError>(());
            }
            // The dead-peer deadline as an EXPLICIT wakeup, not a side effect of the
            // next keepalive: checking only after the select would let the verdict
            // land anywhere up to one cadence late (24-32s instead of 24s), since
            // nothing else is scheduled to wake us in between (#528 review I5).
            // `None` = nothing outstanding, so there is no verdict pending and the
            // branch must never fire — a plain `pending()` future is exactly that.
            let deadline = tracker
                .oldest_outstanding_age_ms(now_ms(tokio::time::Instant::now()))
                .map(|age| {
                    tokio::time::Instant::now() + KEEPALIVE_DEAD_AFTER.saturating_sub(
                        Duration::from_millis(age),
                    )
                });
            tokio::select! {
                cmd = rx.recv() => match cmd {
                    Some(ev) => {
                        apply_edge_write(
                            ev,
                            &mut w,
                            &mut tracker,
                            &mut peer_fin,
                            &mut last_write,
                            &mut last_data,
                        )
                        .await?
                    }
                    // Both halves are gone and the queue is drained: nothing further
                    // can be written, so close rather than keepalive into the void.
                    None => {
                        w.shutdown().await?;
                        return Ok(());
                    }
                },
                // Our own send silence, measured from the last frame WE wrote —
                // receiving an ACK is not a reason to postpone a keepalive.
                _ = tokio::time::sleep_until(last_write + KEEPALIVE_INTERVAL) => {
                    counter += 1;
                    w.keepalive(counter).await?;
                    // Injected but deliberately NOT tracked once the peer has FINed:
                    // it is middlebox food for the direction still in flight, not a
                    // probe we may hang a verdict on. See the PeerFin arm.
                    if !peer_fin {
                        tracker.sent(counter, now_ms(tokio::time::Instant::now()));
                    }
                    last_write = tokio::time::Instant::now();
                }
                _ = tokio::time::sleep_until(last_data + fallback_framing::POST_PEER_FIN_IDLE_BOUND),
                    if peer_fin && !own_fin =>
                {
                    // #528 review N2 / CADS-Tunnel#529: the post-peer-FIN
                    // progress-idle bound, the exact mirror of the edge relay's.
                    // The peer has FINed and the Origin direction has written no
                    // DATA for the whole bound -- only the untracked keepalives
                    // above have kept the hop alive, and they would keep it alive
                    // FOREVER (they reset the TCP idle timer and keep earning
                    // transport ACKs, so neither the kernel keepalive nor
                    // retransmit escalation ever fires). End cleanly: own FIN
                    // now, then the loop-top both-FINs rule shuts the hop down.
                    // No A2-style drain before THIS verdict, deliberately: every
                    // input (peer_fin -- monotone and already true per the guard
                    // -- plus last_data and own_fin, both owned by this task) is
                    // unfalsifiable by a queued event, so a drain would document
                    // a safeguard that does not exist. A queued DATA losing this
                    // arm's race in the unbiased select does not falsify it
                    // either: at firing time "no DATA written for the whole
                    // bound" is a fact, and the queued frame belongs to a relay
                    // that is ending -- the pool worker re-registers.
                    w.fin().await?;
                    last_write = tokio::time::Instant::now();
                }
                _ = async {
                    match deadline {
                        Some(d) => tokio::time::sleep_until(d).await,
                        None => std::future::pending::<()>().await,
                    }
                } => {
                    // Drain the queue BEFORE judging (#528 review A2). The race is
                    // real -- an ACK can arrive while this timer is already due --
                    // but at that moment it sits in the mpsc channel, NOT in the
                    // tracker, so re-reading the tracker alone would never see it
                    // and the verdict would be a foregone conclusion (the deadline
                    // arithmetic guarantees `age == KEEPALIVE_DEAD_AFTER` exactly
                    // when this fires). Draining through the same handler is what
                    // gives the peer credit for an ACK it did send in time.
                    // Deliberately NOT `biased`: that would starve this arm and the
                    // keepalive timer whenever the channel is busy.
                    while let Ok(ev) = rx.try_recv() {
                        apply_edge_write(
                            ev,
                            &mut w,
                            &mut tracker,
                            &mut peer_fin,
                            &mut last_write,
                            &mut last_data,
                        )
                        .await?;
                    }
                    if let Some(age) =
                        tracker.oldest_outstanding_age_ms(now_ms(tokio::time::Instant::now()))
                    {
                        if age >= KEEPALIVE_DEAD_AFTER.as_millis() as u64 {
                            return Err(format!(
                                "framed relay: peer did not answer a keepalive for {age}ms \
                                 (>= {}ms) — treating the connection as dead",
                                KEEPALIVE_DEAD_AFTER.as_millis()
                            )
                            .into());
                        }
                    }
                }
            }
        }
    };

    // The writer decides when the relay is over (it owns the termination
    // condition); the two readers feed it. An error anywhere ends the relay at
    // once — dropping the other futures is safe, the stream is unusable anyway.
    let readers = async { tokio::try_join!(up, down).map(|_| ()) };
    tokio::pin!(readers, writer);
    tokio::select! {
        r = &mut writer => r,
        r = &mut readers => {
            r?;
            writer.await
        }
    }
}

/// Encrypt `plaintext` as one Noise frame and write it to `send` -- the one
/// place [`run_local_auth_gate`] writes a challenge/rejection back to the
/// Client, since that happens BEFORE [`noise_pump`] takes ownership of the
/// transport.
async fn write_gate_message<S>(
    transport: &mut snow::TransportState,
    send: &mut S,
    plaintext: &[u8],
) -> Result<(), BoxError>
where
    S: AsyncWrite + Unpin,
{
    let mut buf = vec![0u8; 65535 + 256];
    let n = transport
        .write_message(plaintext, &mut buf)
        .map_err(|e| -> BoxError { format!("local-auth gate: noise encrypt: {e}").into() })?;
    send.write_all(&frame(&buf[..n])).await?;
    send.flush().await?;
    Ok(())
}

/// Read and decrypt one Noise frame -- the counterpart to
/// [`write_gate_message`], used to read the Client's credential attempt.
async fn read_gate_message<R>(
    transport: &mut snow::TransportState,
    recv: &mut R,
) -> Result<Vec<u8>, BoxError>
where
    R: AsyncRead + Unpin,
{
    let ct = read_frame(recv).await?;
    let mut buf = vec![0u8; 65535];
    let n = transport
        .read_message(&ct, &mut buf)
        .map_err(|e| -> BoxError { format!("local-auth gate: noise decrypt: {e}").into() })?;
    Ok(buf[..n].to_vec())
}

/// The opening of an HTTP request through the gate (F2): the first Noise message, and -- when it
/// does not hold the whole head yet (a client that writes the request line and the headers in
/// separate writes, or a head spread over several Noise messages) -- more messages until the
/// `\r\n\r\n` terminator, at most [`local_auth::MAX_HEADER_BYTES`] bytes and
/// [`local_auth::HEADER_READ_TIMEOUT`] long. Whatever was read is returned in order (it is
/// forwarded to the Origin on success); a head that never completes is simply what the
/// credential check then rejects, as before.
async fn read_gate_head<R>(
    transport: &mut snow::TransportState,
    recv: &mut R,
) -> Result<Vec<u8>, BoxError>
where
    R: AsyncRead + Unpin,
{
    let mut head = read_gate_message(transport, recv).await?;
    let terminated = |b: &[u8]| b.windows(4).any(|w| w == b"\r\n\r\n");
    if terminated(&head) || head.len() >= local_auth::MAX_HEADER_BYTES {
        return Ok(head);
    }
    let more = async {
        while !terminated(&head) && head.len() < local_auth::MAX_HEADER_BYTES {
            let next = read_gate_message(transport, recv).await?;
            head.extend_from_slice(&next);
        }
        Ok::<(), BoxError>(())
    };
    // A timeout, or the peer closing or sending garbage mid-head, is not an error here: the
    // credential check judges what was read.
    let _ = tokio::time::timeout(local_auth::HEADER_READ_TIMEOUT, more).await;
    Ok(head)
}

/// Run the local-auth credential gate (operator-directed hardening pass,
/// [`local_auth`]) against an already-handshaken Mesh-Plane stream, BEFORE
/// [`noise_pump`] takes over -- the gate needs to read/write its own Noise
/// frames for the credential exchange, which `noise_pump` has no hook for.
///
/// Returns:
/// - `Ok(GateOutcome::Proceed(Some(bytes)))`: the gate passed AND `bytes`
///   (the Client's first real request, already decrypted by the HTTP
///   sub-mode's credential check) must be forwarded to the Origin before
///   starting the pump -- the request line was already consumed reading the
///   credential, so it cannot be read twice.
/// - `Ok(GateOutcome::Proceed(None))`: the gate passed with nothing pending
///   to forward (mode is `Off`, or `TextChallenge` -- its prompt/reply
///   exchange never touches the Origin at all).
/// - `Ok(GateOutcome::Closed)`: the gate answered the Client itself and the
///   connection is done -- a share link's 302 (#185). Not a rejection: the
///   caller returns `Ok(())` without dialing the Origin.
/// - `Err(_)`: the gate rejected the connection. The caller must tear the
///   connection down WITHOUT ever dialing the Origin -- a rejection response
///   has already been written to the Client.
async fn run_local_auth_gate<S, R>(
    gate: &local_auth::LocalAuthGate,
    transport: &mut snow::TransportState,
    send: &mut S,
    recv: &mut R,
) -> Result<GateOutcome, BoxError>
where
    S: AsyncWrite + Unpin,
    R: AsyncRead + Unpin,
{
    match gate.mode {
        local_auth::GateMode::Off => Ok(GateOutcome::Proceed(None)),
        local_auth::GateMode::Http => {
            let plaintext = read_gate_head(transport, recv).await?;
            if let Some((user, pass)) = local_auth::parse_basic_auth(&plaintext) {
                return match gate.verify(&user, &pass) {
                    Ok(()) => Ok(GateOutcome::Proceed(Some(plaintext))),
                    Err(_) => {
                        write_gate_message(transport, send, &local_auth::http_401_challenge()).await?;
                        Err("local-auth gate: HTTP credential rejected".into())
                    }
                };
            }
            // No Authorization header. A share link (#185) may still carry the
            // request: `?ct_link=<token>` on the target (answered with a 302
            // that moves the token into a cookie) or the cookie itself.
            match gate.check_share_link(&plaintext) {
                local_auth::LinkGateVerdict::Authenticated { .. } => Ok(GateOutcome::Proceed(Some(plaintext))),
                local_auth::LinkGateVerdict::Redirect { response, .. } => {
                    write_gate_message(transport, send, &response).await?;
                    Ok(GateOutcome::Closed)
                }
                local_auth::LinkGateVerdict::Rejected(why) => {
                    write_gate_message(transport, send, &local_auth::http_401_challenge()).await?;
                    Err(format!("local-auth gate: share link rejected ({why})").into())
                }
                // Nothing offered at all -- a browser's very first attempt,
                // before it has ever seen the 401. Rejected the same as a wrong
                // credential, but NOT counted against the rate limiter (neither
                // gate.verify() nor a link check ran) -- that natural first pass
                // must not burn part of a real attacker's failure budget away
                // from a legitimate browser's normal flow.
                local_auth::LinkGateVerdict::NotPresented => {
                    write_gate_message(transport, send, &local_auth::http_401_challenge()).await?;
                    Err("local-auth gate: HTTP credential rejected".into())
                }
            }
        }
        local_auth::GateMode::TextChallenge => {
            write_gate_message(transport, send, local_auth::TEXT_CHALLENGE_PROMPT).await?;
            let attempt = read_gate_message(transport, recv).await?;
            let attempt = trim_trailing_line_ending(&attempt);
            match gate.verify_password_only(attempt) {
                Ok(()) => Ok(GateOutcome::Proceed(None)),
                Err(_) => {
                    write_gate_message(transport, send, local_auth::TEXT_CHALLENGE_DENIED).await?;
                    Err("local-auth gate: text-challenge credential rejected".into())
                }
            }
        }
    }
}

/// What [`run_local_auth_gate`] decided about a connection it did not reject.
enum GateOutcome {
    /// Dial the Origin; `Some(bytes)` is the Client's already-consumed first
    /// request that must be written ahead of the pump.
    Proceed(Option<Vec<u8>>),
    /// The gate answered the Client itself (a share link's 302, #185) and the
    /// connection is finished -- cleanly, not as a rejection. The Origin is
    /// never dialed; the browser comes back with the cookie on a fresh one.
    Closed,
}

/// Strip one trailing `\r\n`/`\n` from an interactive text-challenge reply --
/// `nc`/`telnet`/a shell's `read` all send the line terminator the operator
/// typed, which is never part of the actual password.
fn trim_trailing_line_ending(bytes: &[u8]) -> &[u8] {
    bytes.strip_suffix(b"\r\n").or_else(|| bytes.strip_suffix(b"\n")).unwrap_or(bytes)
}

// ---------------------------------------------------------------------------
// ct-agent#45 slice 1: the RoutingToken in the direct-connect Noise handshake
// ---------------------------------------------------------------------------
//
// The relayed path is gated at the Edge (RoutingToken + PoW) before a stream
// ever reaches `serve_noise_stream`; the direct-connect path (`serve_direct`)
// bypasses the Edge entirely, so a token revoked at the control plane
// (CADS-Tunnel#554) never cut a direct client off. Operator decision 23.08.:
// the client carries its RoutingToken inside the Noise handshake and the agent
// checks it. Slice 1: agent side only, rollout-compatible. Slice 2:
// CADS-Tunnel's client sends the payload. Slice 3 (below, `RevocationView`):
// the agent consults its cached revocation status at the check.
//
// Slice 3 design note -- why there is no control-plane poll. The plane's only
// revocation list (`GET /internal/revoked-tokens`) is gated by the edge<->plane
// admin token, which an agent does not hold. The agent DOES already receive the
// revocation from the one place that enforces it: the Edge. `revoke_token`
// (CADS-Tunnel #27/#421/#554) removes the registration and then refuses every
// re-registration of that token with a wire `NO` -- and this agent's reconnect
// loop re-registers on every drop. So the cached status is fed by the
// registration path (`RevocationTracker`), with no new wire contract and no new
// credential. #291: on QUIC the revoke does not drop the agent's connection, so
// no re-registration follows it -- see `RevocationView` for what that leaves open.

/// The payload's version tag and v1 length are shared with the client side
/// (`ct_common::noise::direct_handshake_payload`, CADS-Tunnel#770), so both halves
/// of the contract come from one definition.
pub use ct_common::noise::{DIRECT_HS_PAYLOAD_TOKEN_V1, DIRECT_HS_PAYLOAD_TOKEN_V1_LEN};

/// ct-agent#291: the first CADS-Tunnel release whose ct-client presents the routing token
/// on the direct path (#770; the agent half is ct-agent v0.7.26). Since the token is
/// required by default, a token-less direct handshake is a ct-client built before it -- or
/// a peer leaving the token out on purpose. Named once, so the log lines that cite it
/// cannot drift apart (the CADS-Tunnel#575 failure: a floor naming a release never cut).
pub const DIRECT_TOKEN_MIN_CLIENT: &str = "CADS-Tunnel v0.4.20";

/// What the initiator's Noise_IK **message-1 payload** said on the
/// direct-connect path (ct-agent#45 slice 1).
///
/// Wire encoding of that payload (it rides inside Noise message 1, which
/// Noise_IK encrypts to the Origin's static key -- a passive observer never
/// sees the token, and only the real Origin key can read it):
///
/// | payload bytes            | meaning                                                        |
/// |--------------------------|----------------------------------------------------------------|
/// | (empty)                  | pre-#45 client, no token -> [`Legacy`](Self::Legacy)            |
/// | `0x01 ‖ token(32)`       | v1: the client's `RoutingToken.0`, raw -> [`Token`](Self::Token)|
/// | `0x01 ‖ <not 32 bytes>`  | v1 tag with the wrong length -> [`Malformed`](Self::Malformed)  |
/// | first byte != `0x01`     | unknown tag -> [`Legacy`](Self::Legacy), i.e. "no token"        |
///
/// The token's wire form is the same raw 32 bytes the relay path already puts
/// on the wire in `register_tunnel`'s `role='A' | token(32)` control frame --
/// no new serialization. Only the first byte is versioned: a future encoding
/// picks a new tag rather than changing what `0x01` means. The relayed path
/// never inspects this payload ([`serve_noise_stream`] passes no policy).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DirectHandshakePayload {
    /// Empty payload, or one that does not start with the v1 tag: a client
    /// that predates #45 (or speaks a tag this agent does not know).
    Legacy,
    /// `0x01 ‖ token(32)`: the client claims this RoutingToken.
    Token(RoutingToken),
    /// Starts with the v1 tag but is not exactly [`DIRECT_HS_PAYLOAD_TOKEN_V1_LEN`] bytes.
    Malformed,
}

/// Classify the initiator's handshake payload per the table on
/// [`DirectHandshakePayload`].
pub fn parse_direct_handshake_payload(payload: &[u8]) -> DirectHandshakePayload {
    match payload.first() {
        Some(&DIRECT_HS_PAYLOAD_TOKEN_V1) => {
            if payload.len() != DIRECT_HS_PAYLOAD_TOKEN_V1_LEN {
                return DirectHandshakePayload::Malformed;
            }
            let mut t = [0u8; 32];
            t.copy_from_slice(&payload[1..]);
            DirectHandshakePayload::Token(RoutingToken(t))
        }
        _ => DirectHandshakePayload::Legacy,
    }
}

/// Named log line for a token mismatch (grep target, see ct-agent#45).
pub const DIRECT_REFUSED_MISMATCH: &str =
    "ct-agent: direct-connect refused: routing token does not match this tunnel (#45)";
/// Named log line for a token-less handshake while the token is required -- the default
/// since #291. The prefix up to "routing token" is unchanged, so existing greps still
/// match; the tail names the likely cause and its fix instead of the variable, because
/// the variable is no longer what turned the check on. Cites [`DIRECT_TOKEN_MIN_CLIENT`]
/// (a test keeps the two equal).
pub const DIRECT_REFUSED_MISSING: &str = "ct-agent: direct-connect refused: handshake carried no \
     routing token, which is required (default since #291; ct-clients built before CADS-Tunnel \
     v0.4.20 send none -- update the client) (#45)";
/// Named log line for a v1-tagged payload of the wrong length.
pub const DIRECT_REFUSED_MALFORMED: &str =
    "ct-agent: direct-connect refused: malformed routing-token handshake payload (#45)";
/// Named log line for ANY direct handshake while the tunnel's token is revoked
/// at the plane (ct-agent#45 slice 3) -- token or not, matching or not.
pub const DIRECT_REFUSED_REVOKED: &str =
    "ct-agent: direct-connect refused: this tunnel's token is revoked at the plane (#45)";

/// Outcome of [`DirectTokenPolicy::decide`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DirectTokenDecision {
    /// The client presented this tunnel's token.
    Serve,
    /// No token (pre-#45 client), and the operator opted out of requiring one
    /// (`CT_DIRECT_REQUIRE_TOKEN` off, #291). Counted as `direct_legacy_served`.
    ServeLegacy,
    /// A token was presented, but it is not this tunnel's.
    RefuseMismatch,
    /// No token, and the policy requires one (`CT_DIRECT_REQUIRE_TOKEN`, on by default
    /// since #291).
    RefuseMissing,
    /// A v1-tagged payload that is not `0x01 ‖ token(32)`.
    RefuseMalformed,
    /// The tunnel's own token is revoked at the plane ([`RevocationView`]):
    /// refused regardless of what the handshake carried (slice 3).
    RefuseRevoked,
}

impl DirectTokenDecision {
    /// The refusal's log line (and error text); `None` when the client is served.
    pub fn refusal_line(self) -> Option<&'static str> {
        match self {
            DirectTokenDecision::Serve | DirectTokenDecision::ServeLegacy => None,
            DirectTokenDecision::RefuseMismatch => Some(DIRECT_REFUSED_MISMATCH),
            DirectTokenDecision::RefuseMissing => Some(DIRECT_REFUSED_MISSING),
            DirectTokenDecision::RefuseMalformed => Some(DIRECT_REFUSED_MALFORMED),
            DirectTokenDecision::RefuseRevoked => Some(DIRECT_REFUSED_REVOKED),
        }
    }
}

/// The typed error a token refusal returns, so [`serve_direct`] can tell it from
/// an ordinary serve failure (origin down, client hung up) and close the QUIC
/// connection itself instead of waiting for the refused client to go away.
#[derive(Debug)]
pub struct DirectConnectRefused(pub DirectTokenDecision);

impl std::fmt::Display for DirectConnectRefused {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.0.refusal_line().unwrap_or("ct-agent: direct-connect refused (#45)"))
    }
}

impl std::error::Error for DirectConnectRefused {}

/// QUIC application close code [`serve_direct`] uses for a refused client.
pub const DIRECT_REFUSED_CLOSE_CODE: u32 = 1;

/// Named log line for the not-revoked -> revoked transition (slice 3).
pub const REVOCATION_LOG_REVOKED: &str = "ct-agent: this tunnel's routing token is REVOKED at \
     the plane (the edge refuses its registration) -- direct-connect handshakes are refused \
     until a registration is accepted again (#45)";
/// Named log line for the revoked -> not-revoked transition (slice 3).
pub const REVOCATION_LOG_RESTORED: &str = "ct-agent: this tunnel's routing token registered \
     at the edge again -- direct-connect handshakes resume (#45)";

/// The agent's cached answer to "is this tunnel's token revoked at the plane?"
/// (ct-agent#45 slice 3). One per agent, shared between the edge registration
/// loop that learns the answer ([`RevocationTracker`]) and the
/// [`DirectTokenPolicy`] that acts on it for every direct-connect handshake.
///
/// Cached, not polled: the agent holds no credential for the plane's
/// revocation list, but the Edge refuses a revoked token's registration with a
/// wire `NO` on every reconnect (see the module note above), so the freshest
/// status the agent can have is "what the last registration attempt said".
/// Staleness is therefore bounded by the NEXT registration attempt, and on
/// QUIC that comes only when the registration connection ends (#291, measured
/// against ct-edge v0.4.20; `revoke_token` is the same on CADS-Tunnel main): the
/// Edge's revoke removes the registration from its routing table and cuts live
/// relays (#554), but leaves the agent's QUIC connection open. A QUIC-registered
/// agent therefore keeps a clear flag -- and keeps serving direct clients that
/// present the revoked token -- until that connection drops for another reason
/// (edge restart, network loss, agent restart). A TLS-TCP fallback registration
/// is a parked one-shot that the revoke drops (read, not measured), so that path
/// re-registers and flips after [`AMBIGUOUS_REFUSALS_BEFORE_REVOKED`] refusals.
///
/// Two more limits (#291 review). The flag is read once per handshake, in
/// [`DirectTokenPolicy::decide`]: a direct session admitted before it sets runs
/// on until the client or the Origin ends it (measured for #291: still carried
/// 12 s after the flip, while a new handshake with the same token was refused).
/// And it starts clear in every process: [`run_agent`] serves the direct listener
/// before the first registration verdict, and a transient failure never sets it,
/// so a restarted agent serves a revoked token's direct clients until that
/// verdict -- and for as long as it cannot reach the Edge, which the direct path
/// is built not to depend on. Closing the revoke gap takes both halves: the Edge
/// closing the agent connection on revoke, and this agent closing its open direct
/// sessions when the flag sets.
#[derive(Debug, Default)]
pub struct RevocationView {
    revoked: AtomicBool,
}

impl RevocationView {
    /// Whether the token is currently believed revoked.
    pub fn is_revoked(&self) -> bool {
        self.revoked.load(Ordering::Acquire)
    }

    /// Set the flag; `true` if it was clear before (the caller logs transitions).
    fn set(&self) -> bool {
        !self.revoked.swap(true, Ordering::AcqRel)
    }

    /// Clear the flag; `true` if it was set before.
    fn clear(&self) -> bool {
        self.revoked.swap(false, Ordering::AcqRel)
    }
}

/// What one edge registration attempt told the agent about its token
/// (ct-agent#45 slice 3), as classified by the registration loop that made it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RegistrationOutcome {
    /// The Edge acked `OK`: the token is live at the plane.
    Succeeded,
    /// The Edge acked `NO` on a path where that has exactly one meaning -- the
    /// token is revoked. Today: the QUIC role-`'A'` registration
    /// ([`crate::transport::register_tunnel`], CADS-Tunnel `serve_connection`).
    RefusedDefinitive,
    /// The Edge acked `NO` on a path where the same bytes also mean "try again
    /// later" -- the TLS-TCP fallback's `'A'`/`'K'` admission, whose `NO` is
    /// also its #410 sub-cap-full reply. Counted, not trusted alone.
    RefusedAmbiguous,
    /// No verdict from the Edge at all: dial failure, reset, timeout, ack-less
    /// drop, a serve failure after a registration that had already succeeded.
    /// Never moves the flag in either direction.
    Transient,
}

/// How many consecutive [`RegistrationOutcome::RefusedAmbiguous`] verdicts one
/// registration loop must see before the view flips to revoked.
///
/// Why 3: on the TLS-TCP fallback the only other cause of a bare `NO` is the
/// Edge's per-listener agent sub-cap being full (#410) -- a momentary
/// condition that clears as parked registrations are consumed or time out,
/// while a revoked token is refused on every attempt forever. Three refusals in
/// a row, each separated by the loop's own backoff (`CT_AGENT_RECONNECT_BASE_MS`
/// upwards, jittered), is beyond what a full cap plausibly produces for one
/// worker; and a false positive costs little -- direct-connect is refused only
/// while this agent cannot register at the edge either, and the first accepted
/// registration clears it. One (the definitive path's threshold) would turn a
/// cap-full edge into a spurious "revoked" on the very first `NO`.
pub const AMBIGUOUS_REFUSALS_BEFORE_REVOKED: u32 = 3;

/// The flag's observable transitions, so the loop logs each exactly once.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RevocationTransition {
    /// Not revoked -> revoked.
    Revoked,
    /// Revoked -> not revoked.
    Restored,
}

impl RevocationTransition {
    /// The named log line for this transition.
    pub fn log_line(self) -> &'static str {
        match self {
            RevocationTransition::Revoked => REVOCATION_LOG_REVOKED,
            RevocationTransition::Restored => REVOCATION_LOG_RESTORED,
        }
    }
}

/// One registration loop's feed into the shared [`RevocationView`]
/// (ct-agent#45 slice 3). Each loop -- the QUIC reconnect loop, every TLS-TCP
/// fallback pool worker -- owns its own tracker, so the ambiguous-refusal count
/// is "consecutive refusals as seen by ONE loop": a pool of N workers all
/// bouncing off a full sub-cap in the same second must not add up to N.
#[derive(Debug)]
pub struct RevocationTracker {
    view: Arc<RevocationView>,
    /// Consecutive ambiguous refusals since the last success. Untouched by
    /// transients (a network blip neither confirms nor disproves a revocation).
    ambiguous_refusals: u32,
}

impl RevocationTracker {
    pub fn new(view: Arc<RevocationView>) -> Self {
        RevocationTracker { view, ambiguous_refusals: 0 }
    }

    /// Pure transition helper: fold one registration outcome into the view and
    /// report the flag's transition, if it moved. No I/O, no logging --
    /// [`note`](Self::note) does the logging.
    pub fn apply(&mut self, outcome: RegistrationOutcome) -> Option<RevocationTransition> {
        match outcome {
            RegistrationOutcome::Succeeded => {
                self.ambiguous_refusals = 0;
                self.view.clear().then_some(RevocationTransition::Restored)
            }
            RegistrationOutcome::RefusedDefinitive => {
                self.ambiguous_refusals = 0;
                self.view.set().then_some(RevocationTransition::Revoked)
            }
            RegistrationOutcome::RefusedAmbiguous => {
                self.ambiguous_refusals = self.ambiguous_refusals.saturating_add(1);
                if self.ambiguous_refusals >= AMBIGUOUS_REFUSALS_BEFORE_REVOKED {
                    self.view.set().then_some(RevocationTransition::Revoked)
                } else {
                    None
                }
            }
            RegistrationOutcome::Transient => None,
        }
    }

    /// [`apply`](Self::apply) plus the one log line per transition.
    pub fn note(&mut self, outcome: RegistrationOutcome) {
        if let Some(t) = self.apply(outcome) {
            eprintln!("{}", t.log_line());
        }
    }

    /// Classify a failed registration by its error: the typed wire `NO`
    /// ([`crate::transport::RegistrationRefused`]) is a refusal -- definitive or
    /// ambiguous per the path, the caller's `definitive` -- and anything else
    /// (dial, reset, timeout, ack-less drop) is transient.
    pub fn classify_failure(e: &BoxError, definitive: bool) -> RegistrationOutcome {
        if !is_registration_refusal(e) {
            RegistrationOutcome::Transient
        } else if definitive {
            RegistrationOutcome::RefusedDefinitive
        } else {
            RegistrationOutcome::RefusedAmbiguous
        }
    }
}

/// Agent-side policy for the direct-connect token check (ct-agent#45 slice 1).
/// Built once per agent in [`run_agent`] from the tunnel's own token and
/// `CT_DIRECT_REQUIRE_TOKEN`; shared by every direct connection.
#[derive(Debug, Clone)]
pub struct DirectTokenPolicy {
    /// The RoutingToken this agent registered its tunnel under at the Edge --
    /// [`run_agent`]'s `token`, i.e. the capability's token (`CT_AGENT_TOKEN`
    /// when the portal supplied it, otherwise the one minted into the
    /// capability file). A direct client presenting a token must present this one.
    pub own_token: RoutingToken,
    /// [`AgentConfig::direct_require_token`]: a token-less (pre-#45) handshake is
    /// refused too. On by default since #291; off only through the explicit
    /// `CT_DIRECT_REQUIRE_TOKEN` opt-out (the old rollout mode).
    pub require_token: bool,
    /// `CT_DEBUG_DIRECT_TOKEN` set: log each accepted token-less handshake
    /// (once per connection). Off by default -- a fleet of pre-#45 clients
    /// would otherwise flood the log during rollout.
    pub debug: bool,
    /// Slice 3: the cached "revoked at the plane" status, fed by the edge
    /// registration loop ([`RevocationTracker`]). While set, EVERY direct
    /// handshake is refused -- see [`decide`](Self::decide).
    pub revocation: Arc<RevocationView>,
}

impl DirectTokenPolicy {
    /// A policy with its own, initially clear, [`RevocationView`] -- for a
    /// process whose registration loop does not feed one (tests, harnesses).
    /// [`run_agent`] uses [`with_revocation`](Self::with_revocation) instead so
    /// the loop and the policy share the view.
    pub fn new(own_token: RoutingToken, require_token: bool) -> Self {
        Self::with_revocation(own_token, require_token, Arc::new(RevocationView::default()))
    }

    /// [`new`](Self::new) sharing `revocation` with the registration loop.
    pub fn with_revocation(
        own_token: RoutingToken,
        require_token: bool,
        revocation: Arc<RevocationView>,
    ) -> Self {
        DirectTokenPolicy { own_token, require_token, debug: false, revocation }
    }

    /// The one-line startup notice [`run_agent`] prints when the direct listener
    /// comes up, stating which mode the check runs in. #291: the opt-out is the
    /// line that has to speak loudest -- it is the state an operator must notice
    /// and later undo, and the one a redeploy can carry along unnoticed.
    pub fn startup_line(&self) -> String {
        if self.require_token {
            format!(
                "ct-agent: direct-connect routing-token check: REQUIRED (default since #291) -- \
                 a direct client must present this tunnel's routing token; one that sends none \
                 (a ct-client built before {DIRECT_TOKEN_MIN_CLIENT}) is refused on the direct \
                 path. CT_DIRECT_REQUIRE_TOKEN=0 is the opt-out (#45)"
            )
        } else {
            format!(
                "ct-agent: WARNING: direct-connect routing-token check is OFF \
                 (CT_DIRECT_REQUIRE_TOKEN opt-out, #291) -- a direct client that sends no token \
                 is served (counted as direct_legacy_served), so knowing the Origin Identity \
                 that every capability carries is enough: cutting off a former capability \
                 holder takes an Origin-key rotation, not a token rotation. A presented token \
                 must still match. Remove the opt-out once no ct-client built before \
                 {DIRECT_TOKEN_MIN_CLIENT} is left (#45)"
            )
        }
    }

    /// Pure decision: what to do with a direct handshake whose payload parsed to
    /// `payload`. No I/O, no logging -- [`check_direct_token`] does those.
    pub fn decide(&self, payload: &DirectHandshakePayload) -> DirectTokenDecision {
        // Slice 3: a revoked tunnel serves nobody on the direct path -- not the
        // client presenting the (now revoked) matching token, and not a pre-#45
        // client sending none, which is exactly the client a revoke is meant to
        // cut off. Checked first so the rollout-mode legacy tolerance below can
        // never outrank a revocation.
        if self.revocation.is_revoked() {
            return DirectTokenDecision::RefuseRevoked;
        }
        match payload {
            DirectHandshakePayload::Token(t) => {
                if routing_token_eq_ct(t, &self.own_token) {
                    // Matches this tunnel, and the revocation view above says
                    // the tunnel is live at the plane: serve.
                    DirectTokenDecision::Serve
                } else {
                    DirectTokenDecision::RefuseMismatch
                }
            }
            DirectHandshakePayload::Legacy => {
                if self.require_token {
                    DirectTokenDecision::RefuseMissing
                } else {
                    DirectTokenDecision::ServeLegacy
                }
            }
            DirectHandshakePayload::Malformed => DirectTokenDecision::RefuseMalformed,
        }
    }
}

/// Constant-time equality over the two 32-byte tokens: the token is the secret
/// that gates the tunnel, so its comparison must not leak how many leading
/// bytes a guess got right (`RoutingToken`'s derived `PartialEq` short-circuits).
fn routing_token_eq_ct(a: &RoutingToken, b: &RoutingToken) -> bool {
    crate::codec::ct_eq(&a.0, &b.0)
}

/// Apply `policy` to the payload the initiator put into Noise message 1 and
/// log the outcome. `None` (the relayed path, where the Edge already checked
/// the token) skips the check entirely. Called BEFORE message 2 is written, so
/// a refused client never completes a session, let alone reaches the Origin.
fn check_direct_token(
    policy: Option<&DirectTokenPolicy>,
    payload: &[u8],
) -> Result<(), DirectConnectRefused> {
    let Some(policy) = policy else {
        return Ok(());
    };
    let decision = policy.decide(&parse_direct_handshake_payload(payload));
    if let Some(line) = decision.refusal_line() {
        if crate::events::emit_limited(crate::events::DIRECT_REFUSED, serde_json::json!({ "reason": line })) {
            eprintln!("{line}");
        }
        return Err(DirectConnectRefused(decision));
    }
    if decision == DirectTokenDecision::ServeLegacy {
        // #291: the one outcome the token check lets through on the direct path, so it is
        // counted. Always on the /metrics counter; the event line within the peer-triggered
        // budget, since a peer can produce one per connection before it is authenticated.
        crate::events::emit_limited(crate::events::DIRECT_LEGACY_SERVED, serde_json::json!({}));
        if policy.debug {
            eprintln!(
                "ct-agent: direct-connect: handshake carried no routing token (pre-#45 client); \
                 accepted because CT_DIRECT_REQUIRE_TOKEN is off (#45)"
            );
        }
    }
    Ok(())
}

/// `ct_common::noise::origin_handshake_any` plus the initiator's message-1
/// **payload**, which the ct-common helper decrypts into a scratch buffer and
/// drops (#45 needs it). Same key-selection semantics: in Noise_IK only the
/// Origin key the client pinned authenticates `msg1`, so during a rotation
/// window (#12) the candidates are tried in order and the first that decrypts
/// wins. `None` when no candidate matches.
fn origin_handshake_any_with_payload(
    candidates: &[[u8; 32]],
    msg1: &[u8],
) -> Option<(snow::HandshakeState, Vec<u8>)> {
    // The payload can never be longer than the message that carried it.
    let mut payload = vec![0u8; msg1.len()];
    for key in candidates {
        if let Ok(mut hs) = origin_handshake(key) {
            if let Ok(n) = hs.read_message(msg1, &mut payload) {
                payload.truncate(n);
                return Some((hs, payload));
            }
        }
    }
    None
}

/// Wait for the first bytes the Edge relays into a parked plain registration (see the 'A' arm
/// of the TCP fallback). EOF before any byte is the park dying, reported as an error.
async fn await_first_relayed_bytes<S: AsyncRead + Unpin>(stream: &mut S) -> Result<Vec<u8>, BoxError> {
    let mut first = vec![0u8; 4096];
    let n = stream.read(&mut first).await?;
    if n == 0 {
        return Err("parked registration closed before a client arrived".into());
    }
    first.truncate(n);
    Ok(first)
}

/// Serve one relayed stream as the Origin's Noise responder with a **full-duplex
/// streaming** bridge (M9.2): terminate the `Noise_IK` handshake, then
/// [`noise_pump`] between the decrypted Client stream and the local Origin TCP
/// socket — arbitrary bidirectional, multi-message traffic, not a single
/// request/response. Generic over the byte transport (QUIC live, duplex in tests).
pub async fn serve_noise_stream<S, R>(
    send: S,
    recv: R,
    origin: impl Into<DialTarget>,
    origin_keys: &[[u8; 32]],
    metrics: Arc<TunnelMetrics>,
    gate: &local_auth::LocalAuthGate,
) -> Result<(), BoxError>
where
    S: AsyncWrite + Unpin,
    R: AsyncRead + Unpin,
{
    serve_noise_stream_with_policy(send, recv, origin, origin_keys, metrics, gate, None, None, None).await
}

/// A stream half that fails with `TimedOut` once `deadline` has passed, until [`PreAuth::lift`]
/// -- how the direct path bounds everything before a peer is authenticated without threading a
/// timeout through every read and write of the handshake and the local-auth gate. `None` never
/// times out (the relayed paths, whose pre-auth phase the Edge already bounds).
struct PreAuth<T> {
    inner: T,
    deadline: Option<Pin<Box<tokio::time::Sleep>>>,
}

impl<T> PreAuth<T> {
    fn new(inner: T, deadline: Option<tokio::time::Instant>) -> Self {
        Self { inner, deadline: deadline.map(|d| Box::pin(tokio::time::sleep_until(d))) }
    }

    /// The peer is authenticated: no deadline from here on.
    fn lift(&mut self) {
        self.deadline = None;
    }

    fn expired(&mut self, cx: &mut Context<'_>) -> bool {
        self.deadline.as_mut().is_some_and(|d| std::future::Future::poll(d.as_mut(), cx).is_ready())
    }
}

fn preauth_timed_out() -> io::Error {
    io::Error::new(io::ErrorKind::TimedOut, "direct connection not authenticated in time")
}

impl<T: AsyncRead + Unpin> AsyncRead for PreAuth<T> {
    fn poll_read(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        if self.expired(cx) {
            return Poll::Ready(Err(preauth_timed_out()));
        }
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl<T: AsyncWrite + Unpin> AsyncWrite for PreAuth<T> {
    fn poll_write(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
        if self.expired(cx) {
            return Poll::Ready(Err(preauth_timed_out()));
        }
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if self.expired(cx) {
            return Poll::Ready(Err(preauth_timed_out()));
        }
        Pin::new(&mut self.inner).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

/// The PQ admission source of a stream: the client's address on the direct path, the Edge
/// (one source) when relayed (F1).
fn tunnel_source(peer_ip: Option<std::net::IpAddr>) -> crate::mesh_pq::TunnelSource {
    peer_ip.map_or(crate::mesh_pq::TunnelSource::Relayed, crate::mesh_pq::TunnelSource::Direct)
}

/// [`serve_noise_stream`] with the direct-connect routing-token check
/// (ct-agent#45 slice 1). `direct_policy = Some(..)` is the direct path
/// ([`serve_direct`]): the initiator's handshake payload is parsed as a
/// [`DirectHandshakePayload`] and judged by [`DirectTokenPolicy::decide`]
/// before message 2 is written; a refusal returns [`DirectConnectRefused`]
/// without ever dialing the Origin. `None` is the relayed path, where the Edge
/// has already checked the token: the payload is ignored, exactly as before.
// The relayed wrapper above passes `None` for the two direct-only arguments.
#[allow(clippy::too_many_arguments)]
pub async fn serve_noise_stream_with_policy<S, R>(
    send: S,
    recv: R,
    origin: impl Into<DialTarget>,
    origin_keys: &[[u8; 32]],
    metrics: Arc<TunnelMetrics>,
    gate: &local_auth::LocalAuthGate,
    direct_policy: Option<&DirectTokenPolicy>,
    preauth_deadline: Option<tokio::time::Instant>,
    peer_ip: Option<std::net::IpAddr>,
) -> Result<(), BoxError>
where
    S: AsyncWrite + Unpin,
    R: AsyncRead + Unpin,
{
    let origin = origin.into();
    let mut buf = vec![0u8; 65535];
    // The direct path bounds everything before the peer is authenticated -- handshake and
    // local-auth gate -- by one deadline (see `DirectLimits::setup_timeout`); lifted below.
    let mut send = PreAuth::new(send, preauth_deadline);
    let mut recv = PreAuth::new(recv, preauth_deadline);

    // <- handshake message 1, -> handshake message 2. Time it and count the
    // outcome for observability (M14.1b). During a key rotation (#12) the Agent
    // may hold several Origin keys; `origin_handshake_any_with_payload` selects
    // whichever one the Client pinned. A completed handshake is an opened
    // tunnel; a failed one increments the failure counter.
    let started = Instant::now();
    // Profile mesh-pq (mesh_pq.rs): with CT_TUNNEL_E2E unset this is `read_frame` and the
    // classic handshake below, unchanged. Otherwise a client that opens with the ct-e2e/1
    // preamble gets the whole hybrid handshake here, direct-token check included.
    let opening = crate::mesh_pq::read_tunnel_opening(&mut send, &mut recv, origin_keys, tunnel_source(peer_ip), |payload| {
        check_direct_token(direct_policy, payload).is_ok()
    })
    .await;
    let opening = match opening {
        Ok(opening) => opening,
        Err(e) => {
            metrics.tunnels_failed.inc();
            return Err(e);
        }
    };
    let mut transport = match opening {
        crate::mesh_pq::TunnelOpening::Pq(transport) => {
            metrics.observe_handshake(started.elapsed());
            metrics.tunnels_opened.inc();
            transport
        }
        crate::mesh_pq::TunnelOpening::Classic(m1) => {
            let (mut hs, hs_payload) = match origin_handshake_any_with_payload(origin_keys, &m1) {
                Some(x) => x,
                None => {
                    metrics.tunnels_failed.inc();
                    return Err("no origin identity matched the client handshake".into());
                }
            };
            // #45 slice 1: on the direct path the message-1 payload must name this
            // tunnel's RoutingToken (a token-less pre-#45 client is refused unless the
            // operator opted out with CT_DIRECT_REQUIRE_TOKEN=0, #291). Decided before
            // message 2 goes out, so a refused client gets no session and the Origin is
            // never dialed.
            if let Err(refused) = check_direct_token(direct_policy, &hs_payload) {
                metrics.tunnels_failed.inc();
                return Err(refused.into());
            }
            let write_msg2 = async {
                let n = hs.write_message(&[], &mut buf)?;
                send.write_all(&frame(&buf[..n])).await?;
                send.flush().await?;
                Ok::<(), BoxError>(())
            }
            .await;
            if let Err(e) = write_msg2 {
                metrics.tunnels_failed.inc();
                return Err(e);
            }
            match hs.into_transport_mode() {
                Ok(t) => {
                    metrics.observe_handshake(started.elapsed());
                    metrics.tunnels_opened.inc();
                    t
                }
                Err(e) => {
                    metrics.tunnels_failed.inc();
                    return Err(e.into());
                }
            }
        }
    };

    // Local-auth gate (operator-directed hardening pass): runs its own Noise
    // frame exchange BEFORE the Origin is ever dialed, so a rejected
    // connection never reaches it at all -- see `local_auth`'s module doc for
    // the threat model this defends (and does not defend).
    let gate_prefix = match run_local_auth_gate(gate, &mut transport, &mut send, &mut recv).await? {
        GateOutcome::Proceed(prefix) => prefix,
        // A share link's 302 (#185) already answered this connection.
        GateOutcome::Closed => return Ok(()),
    };
    send.lift();
    recv.lift();

    // Bridge the Noise session <-> the Origin TCP socket, both ways, streaming.
    // Meter the Origin socket: bytes read from it flow back to the Client
    // (bytes_to_client); bytes written to it came from the Client
    // (bytes_to_origin).
    let tcp = connect_origin(&origin).await?;
    let mut tcp = Metered::new(
        tcp,
        Arc::clone(&metrics.bytes_to_client),
        Arc::clone(&metrics.bytes_to_origin),
    );
    // HTTP gate mode already consumed the Client's first request reading the
    // credential (the Authorization header lives in that same request) -- it
    // must still reach the Origin, just via this explicit write instead of
    // noise_pump's own inbound loop, which starts fresh from here.
    let gate_prefix_sent = gate_prefix.is_some();
    if let Some(prefix) = gate_prefix {
        tcp.write_all(&prefix).await?;
    }
    let cipher = join(recv, send);
    if preauth_deadline.is_none() {
        // The relayed path: the Edge decides when a stream exists, and bounds it.
        noise_pump(transport, cipher, tcp).await?;
        return Ok(());
    }
    // The direct path (F6): the deadline above ended with the handshake and the gate, and the
    // Origin is already dialed. A peer that replays a captured opening, or only connects, and
    // then says nothing would keep the slot and the Origin connection for as long as the
    // connection lives. So the first data -- from the client, or the Origin's own greeting --
    // has to come within `DIRECT_FIRST_DATA_TIMEOUT`; after it the tunnel is as long-lived as
    // ever. (A server-first Origin that greets a silent peer still counts as data.)
    let seen = Arc::new(std::sync::atomic::AtomicBool::new(gate_prefix_sent));
    let pump = noise_pump(transport, FirstData::new(cipher, seen.clone()), FirstData::new(tcp, seen.clone()));
    tokio::pin!(pump);
    tokio::select! {
        done = &mut pump => done?,
        () = first_data_missing(&seen, DIRECT_FIRST_DATA_TIMEOUT) => {
            return Err(format!(
                "direct tunnel carried no data within {} s of its handshake; closed",
                DIRECT_FIRST_DATA_TIMEOUT.as_secs()
            )
            .into());
        }
    }
    Ok(())
}

/// How long a direct tunnel may stay silent in both directions after the handshake (F6).
const DIRECT_FIRST_DATA_TIMEOUT: Duration = Duration::from_secs(30);

/// Resolves when `limit` has passed and `seen` is still unset; stays pending for good once it is set.
async fn first_data_missing(seen: &std::sync::atomic::AtomicBool, limit: Duration) {
    let end = tokio::time::Instant::now() + limit;
    loop {
        if seen.load(std::sync::atomic::Ordering::Relaxed) {
            std::future::pending::<()>().await;
        }
        if tokio::time::Instant::now() >= end {
            return;
        }
        tokio::time::sleep(Duration::from_millis(250).min(end - tokio::time::Instant::now())).await;
    }
}

/// Sets a flag the first time anything is read from the wrapped stream.
struct FirstData<T> {
    inner: T,
    seen: Arc<std::sync::atomic::AtomicBool>,
}

impl<T> FirstData<T> {
    fn new(inner: T, seen: Arc<std::sync::atomic::AtomicBool>) -> Self {
        Self { inner, seen }
    }
}

impl<T: AsyncRead + Unpin> AsyncRead for FirstData<T> {
    fn poll_read(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        let before = buf.filled().len();
        let poll = Pin::new(&mut self.inner).poll_read(cx, buf);
        if matches!(poll, Poll::Ready(Ok(()))) && buf.filled().len() > before {
            self.seen.store(true, std::sync::atomic::Ordering::Relaxed);
        }
        poll
    }
}

impl<T: AsyncWrite + Unpin> AsyncWrite for FirstData<T> {
    fn poll_write(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

/// Serve one relayed stream as the Origin's Noise responder bridging to a **UDP**
/// Origin (M10.1). One Noise frame carries exactly one UDP datagram, so the
/// tunnel's framing preserves datagram boundaries: each decrypted frame is `send`
/// as a datagram to the Origin, and each datagram `recv`d from the Origin is
/// encrypted back as one frame. Runs until the Client closes the tunnel.
pub async fn serve_noise_udp<S, R>(
    send: S,
    recv: R,
    origin: impl Into<DialTarget>,
    origin_keys: &[[u8; 32]],
) -> Result<(), BoxError>
where
    S: AsyncWrite + Unpin,
    R: AsyncRead + Unpin,
{
    serve_noise_udp_with_policy(send, recv, origin, origin_keys, None, None, None).await
}

/// [`serve_noise_udp`] with the direct-connect routing-token check (ct-agent#45
/// slice 1) -- same contract as [`serve_noise_stream_with_policy`]: `Some(..)`
/// on the direct path judges the handshake payload before message 2, `None`
/// (relayed) ignores it.
pub async fn serve_noise_udp_with_policy<S, R>(
    send: S,
    recv: R,
    origin: impl Into<DialTarget>,
    origin_keys: &[[u8; 32]],
    direct_policy: Option<&DirectTokenPolicy>,
    preauth_deadline: Option<tokio::time::Instant>,
    peer_ip: Option<std::net::IpAddr>,
) -> Result<(), BoxError>
where
    S: AsyncWrite + Unpin,
    R: AsyncRead + Unpin,
{
    // A UDP "connection" has no handshake that could fail, so there is nothing here to
    // re-resolve ON: the newest address this process has learned for the name (from a TCP
    // dial that failed, or an earlier tunnel) is taken per tunnel (AUF-20260929-006).
    let origin = origin.into().current();
    let mut hbuf = vec![0u8; 65535];
    // See serve_noise_stream_with_policy: the handshake is bounded on the direct path.
    let mut send = PreAuth::new(send, preauth_deadline);
    let mut recv = PreAuth::new(recv, preauth_deadline);
    // Profile mesh-pq: see serve_noise_stream_with_policy.
    let opening = crate::mesh_pq::read_tunnel_opening(&mut send, &mut recv, origin_keys, tunnel_source(peer_ip), |payload| {
        check_direct_token(direct_policy, payload).is_ok()
    })
    .await?;
    let transport = match opening {
        crate::mesh_pq::TunnelOpening::Pq(transport) => transport,
        crate::mesh_pq::TunnelOpening::Classic(m1) => {
            let (mut hs, hs_payload) = origin_handshake_any_with_payload(origin_keys, &m1)
                .ok_or("no origin identity matched the client handshake")?;
            // #45 slice 1: see serve_noise_stream_with_policy -- refused before message 2.
            check_direct_token(direct_policy, &hs_payload)?;
            let n = hs.write_message(&[], &mut hbuf)?;
            send.write_all(&frame(&hbuf[..n])).await?;
            send.flush().await?;
            hs.into_transport_mode()?
        }
    };
    send.lift();
    recv.lift();

    let udp = UdpSocket::bind(crate::transport::unspecified_for(origin)).await?;
    udp.connect(origin).await?;

    // Locked with ct_common's poison-tolerant `lock_safe` (ct-agent#176): a panic
    // inside one pump's critical section must not turn the other pump's next
    // `lock()` into a second panic that takes the whole tunnel task down.
    let ts = Mutex::new(transport);
    // `e` is inferred as snow::Error from the map_err call sites (naming it would
    // need snow as a direct dep, which ct-agent gets only transitively).
    let noise_err = |e| io::Error::other(format!("{e}"));

    // Client -> decrypt frame -> UDP datagram to Origin.
    let to_origin = async {
        let mut tmp = vec![0u8; 65535];
        // One frame buffer for the tunnel's lifetime (see `read_frame_into`):
        // sized for the largest 2-byte-length frame so it never regrows.
        let mut fr = Vec::with_capacity(65535);
        loop {
            if read_frame_into(&mut recv, &mut fr).await.is_err() {
                break; // tunnel closed
            }
            let len = ts.lock_safe().read_message(&fr, &mut tmp).map_err(noise_err)?;
            udp.send(&tmp[..len]).await?;
        }
        Ok::<(), io::Error>(())
    };

    // Origin datagram -> encrypt -> frame to Client.
    let to_client = async {
        let mut dgram = vec![0u8; 65535];
        let mut ct = vec![0u8; 65535 + 256];
        loop {
            let n = udp.recv(&mut dgram).await?;
            let len = ts.lock_safe().write_message(&dgram[..n], &mut ct).map_err(noise_err)?;
            send.write_all(&frame(&ct[..len])).await?;
            send.flush().await?;
        }
        #[allow(unreachable_code)]
        Ok::<(), io::Error>(())
    };

    // The Client closing the tunnel ends `to_origin`; UDP has no EOF, so
    // `to_client` only ends on error — whichever finishes first tears down.
    tokio::select! {
        r = to_origin => r?,
        r = to_client => r?,
    }
    Ok(())
}

/// Serve the Agent's **direct-path** listener (M11.4b-iii): accept direct Client
/// connections (which bypass the Edge relay) and serve each one as the Origin's
/// Noise responder — streaming for TCP, datagram-preserving for UDP. Loops until
/// the listener closes.
///
/// ct-agent#45 slice 1: every connection is judged by `token_policy` (the
/// tunnel's own RoutingToken + `CT_DIRECT_REQUIRE_TOKEN`) during the Noise
/// handshake -- see [`DirectHandshakePayload`] for what the client sends. A
/// refused client's QUIC connection is closed by the agent (code
/// [`DIRECT_REFUSED_CLOSE_CODE`]) rather than left open until the client gives up.
///
/// ct-agent#180: every accepted connection's task lives in a `JoinSet` owned by this
/// accept loop, so aborting the loop (see [`DirectListener`]) aborts the connections
/// it accepted, and finished tasks are reaped as they end rather than accumulating.
pub async fn serve_direct(
    listener: Endpoint,
    origin: DialTarget,
    origin_keys: Arc<Vec<[u8; 32]>>,
    proto: OriginProto,
    metrics: Arc<TunnelMetrics>,
    gate: Arc<local_auth::LocalAuthGate>,
    token_policy: Arc<DirectTokenPolicy>,
) -> Result<(), BoxError> {
    let limits = DirectLimits::DEFAULT;
    serve_direct_within(
        listener,
        origin,
        origin_keys,
        proto,
        metrics,
        gate,
        token_policy,
        limits,
    )
    .await
}

/// Bounds on the direct listener, which anyone who knows the address can reach before
/// any authentication has happened.
#[derive(Clone, Copy)]
pub(crate) struct DirectLimits {
    /// Connections served at once; further ones are refused at the QUIC layer.
    pub(crate) max_connections: usize,
    /// From an accepted connection to its first bi-stream: a peer that connects and
    /// never opens one would otherwise hold its slot for the connection's whole life.
    pub(crate) setup_timeout: Duration,
    /// After the stream was served, how long the client gets to close the connection
    /// itself (a clean close keeps unacknowledged tail bytes) before the agent does.
    pub(crate) linger: Duration,
}

impl DirectLimits {
    pub(crate) const DEFAULT: Self = Self {
        max_connections: 256,
        setup_timeout: Duration::from_secs(10),
        linger: Duration::from_secs(30),
    };
}

// `serve_direct`'s signature plus the limits; the test seam for them.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn serve_direct_within(
    listener: Endpoint,
    origin: DialTarget,
    origin_keys: Arc<Vec<[u8; 32]>>,
    proto: OriginProto,
    metrics: Arc<TunnelMetrics>,
    gate: Arc<local_auth::LocalAuthGate>,
    token_policy: Arc<DirectTokenPolicy>,
    limits: DirectLimits,
) -> Result<(), BoxError> {
    let mut conns = tokio::task::JoinSet::new();
    loop {
        let incoming = tokio::select! {
            accepted = listener.accept() => match accepted {
                Some(incoming) => incoming,
                None => break,
            },
            // Reap a finished connection task; when the set is empty this branch is
            // simply disabled for the round (`accept` is what the loop waits on).
            Some(_) = conns.join_next() => continue,
        };
        while conns.try_join_next().is_some() {}
        if conns.len() >= limits.max_connections {
            incoming.refuse();
            note_direct_refused_at_capacity(limits.max_connections);
            continue;
        }
        let metrics = Arc::clone(&metrics);
        let keys = Arc::clone(&origin_keys);
        let gate = Arc::clone(&gate);
        let policy = Arc::clone(&token_policy);
        // One clone per accepted connection: the target carries its name, and every clone
        // shares the one process-wide address learned for it (AUF-20260929-006).
        let origin = origin.clone();
        conns.spawn(tracked(async move {
            // One deadline for everything before the peer is authenticated: the QUIC/TLS
            // handshake, its first bi-stream, the Noise handshake and the local-auth gate. A
            // peer that stalls anywhere in there gives its slot back when it passes.
            let deadline = tokio::time::Instant::now() + limits.setup_timeout;
            let setup = tokio::time::timeout_at(deadline, async {
                let conn = incoming.await.ok()?;
                match conn.accept_bi().await {
                    Ok(streams) => Some((conn, streams)),
                    Err(_) => None,
                }
            })
            .await;
            let Ok(Some((conn, (send, recv)))) = setup else {
                return; // dropping an unfinished handshake or connection closes it
            };
            let served = match proto {
                OriginProto::Tcp => {
                    serve_noise_stream_with_policy(
                        send,
                        recv,
                        origin,
                        &keys,
                        metrics,
                        &gate,
                        Some(&policy),
                        Some(deadline),
                        Some(conn.remote_address().ip()),
                    )
                    .await
                }
                OriginProto::Udp => {
                    serve_noise_udp_with_policy(
                        send,
                        recv,
                        origin,
                        &keys,
                        Some(&policy),
                        Some(deadline),
                        Some(conn.remote_address().ip()),
                    )
                    .await
                }
            };
            match &served {
                // A failed or refused session gets no linger: close at once, so a stream of
                // garbage handshakes cannot keep the slots full for `linger` each.
                Err(e) if e.downcast_ref::<DirectConnectRefused>().is_some() => {
                    conn.close(DIRECT_REFUSED_CLOSE_CODE.into(), b"direct-connect refused (#45)");
                }
                Err(_) => conn.close(0u32.into(), b"failed"),
                // A served one lets the client close first (a clean close keeps unacknowledged
                // tail bytes), for at most `linger`.
                Ok(()) => {
                    if tokio::time::timeout(limits.linger, conn.closed()).await.is_err() {
                        conn.close(0u32.into(), b"served");
                    }
                }
            }
        }));
    }
    Ok(())
}

/// Direct connections refused because [`DirectLimits::max_connections`] were in use.
static DIRECT_REFUSED_AT_CAPACITY: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

/// Count a refusal at the cap and say so at most once a minute: a limit whose triggering
/// nobody can see is undiagnosable ("clients do not get through").
fn note_direct_refused_at_capacity(max: usize) {
    use std::sync::atomic::Ordering;
    static LAST_LOGGED: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let total = DIRECT_REFUSED_AT_CAPACITY.fetch_add(1, Ordering::Relaxed) + 1;
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_secs());
    let last = LAST_LOGGED.load(Ordering::Relaxed);
    if now >= last + 60 && LAST_LOGGED.compare_exchange(last, now, Ordering::Relaxed, Ordering::Relaxed).is_ok() {
        eprintln!(
            "ct-agent: direct listener at its connection cap ({max}); refusing new direct connections \
             ({total} refused so far, ct_agent_direct_refused_at_capacity_total)"
        );
    }
}

/// The `/metrics` series for [`note_direct_refused_at_capacity`].
pub(crate) fn render_direct_refused_prometheus() -> String {
    format!(
        "# HELP ct_agent_direct_refused_at_capacity_total Direct connections refused because the listener was at its connection cap.\n\
         # TYPE ct_agent_direct_refused_at_capacity_total counter\n\
         ct_agent_direct_refused_at_capacity_total {}\n",
        DIRECT_REFUSED_AT_CAPACITY.load(std::sync::atomic::Ordering::Relaxed)
    )
}

/// Everything the direct-connect accept loop needs, kept by [`run_agent`] so the
/// loop can be (re)spawned deliberately (ct-agent#180).
///
/// Intended lifetime of the accept-loop task: **`run_agent`'s own**. The direct
/// path bypasses the edge entirely, so it is deliberately NOT restarted per
/// reconnect iteration or transport switch (that would cut every in-flight direct
/// session each time the edge link flaps -- the one thing the direct path exists
/// to be independent of). It is owned by a guard local to `run_agent`, so the
/// task is aborted -- with every connection it accepted -- exactly when
/// `run_agent` returns: shutdown, or a reconnect budget exhausted. Before #180
/// the task was spawned with no handle and outlived all of that. If the accept
/// loop ever ends on its own (the endpoint closed under it), the reconnect loop
/// re-spawns it on its next iteration and says so.
struct DirectListener {
    listener: Endpoint,
    origin: DialTarget,
    proto: OriginProto,
    origin_keys: Arc<Vec<[u8; 32]>>,
    metrics: Arc<TunnelMetrics>,
    gate: Arc<local_auth::LocalAuthGate>,
    policy: Arc<DirectTokenPolicy>,
}

impl DirectListener {
    /// Spawn the accept loop; the returned guard aborts it when dropped.
    fn spawn(&self) -> TaskGuard<()> {
        let listener = self.listener.clone();
        let (origin, proto) = (self.origin.clone(), self.proto);
        let keys = Arc::clone(&self.origin_keys);
        let metrics = Arc::clone(&self.metrics);
        let gate = Arc::clone(&self.gate);
        let policy = Arc::clone(&self.policy);
        TaskGuard::spawn(async move {
            let _ = serve_direct(listener, origin, keys, proto, metrics, gate, policy).await;
        })
    }

    /// Re-spawn the loop if its task ended (ct-agent#180) -- called once per
    /// reconnect iteration; a healthy task is left alone.
    fn ensure_running(&self, task: &mut TaskGuard<()>) {
        if task.is_finished() {
            eprintln!("ct-agent: direct-connect accept loop had ended; re-spawning it (#180)");
            *task = self.spawn();
        }
    }
}

/// Run the Agent: dial the Edge, register the tunnel for `token`, then serve each
/// relayed stream as the Origin's Noise responder, bridging plaintext to the
/// local Origin (M8.4c-i). `origin_private` is the Agent-held Origin static key.
/// Loops until the connection closes.
///
/// `terminator` (scimbe/ct-agent#204) is the Agent-side TLS termination built once
/// at startup from `config.origin_tls` -- `None` for passthrough. It is threaded
/// down to the two raw-forward paths (the QUIC browser path and the TLS-TCP fallback
/// worker) rather than rebuilt per connection, because it owns the reloading
/// certificate state.
pub async fn run_agent(
    config: &AgentConfig,
    edge_cert: CertificateDer<'static>,
    token: RoutingToken,
    origin_keys: Arc<Vec<[u8; 32]>>,
    gate: Arc<local_auth::LocalAuthGate>,
    terminator: Option<Arc<OriginTerminator>>,
) -> Result<(), BoxError> {
    // Shared tunnel metrics for this Agent (M14.1b), plus optional one-time
    // endpoints — set up once, outside the reconnect loop.
    let metrics = Arc::new(TunnelMetrics::new());
    // ct-agent#180: owned here, so the scrape endpoint ends with `run_agent`.
    let _metrics_task = config.metrics_listen.map(|addr| {
        let mmetrics = Arc::clone(&metrics);
        TaskGuard::spawn(async move {
            // Real gap found live 2026-08-24: serve_metrics's TcpListener::bind
            // can genuinely fail (port already in use, permission denied on a
            // privileged port) -- the failure was discarded with no log line
            // anywhere in this spawned task. An operator who opted into
            // --metrics-listen would see it silently never come up, with zero
            // signal in the agent's own logs -- only discoverable by noticing
            // missing scrape data on the monitoring side.
            if let Err(e) = crate::observe::serve_metrics(addr, mmetrics).await {
                eprintln!("ct-agent: metrics listener on {addr} failed: {e}");
            }
        })
    });
    // #45 slice 3: the cached revocation status. Fed by whichever registration
    // loop below is active (QUIC, or the TLS-TCP fallback's pool workers), read
    // by the direct-connect policy. Created unconditionally -- it is one bool.
    let revocation = Arc::new(RevocationView::default());
    // ct-agent#180: the direct-connect listener and its accept-loop task are owned
    // by THIS scope -- see `DirectListener` for the intended lifetime.
    let mut direct: Option<(DirectListener, TaskGuard<()>)> = None;
    if let Some(ip) = config.direct_advertise_ip {
        if let Ok((listener, cert)) = crate::transport::build_tunnel_direct_listener() {
            if let Ok(bound) = listener.local_addr() {
                let advertised = SocketAddr::new(ip, bound.port());
                if let Ok(adv) =
                    dial_quic(config.resolve_edge_or(config.edge).await, edge_cert.clone()).await
                {
                    let _ = crate::transport::advertise_direct_listener(
                        &adv, &token, advertised, &cert,
                    )
                    .await;
                    adv.close(0u32.into(), b"advertised");
                }
                let (origin, proto) = (config.origin.clone(), config.origin_proto);
                let dmetrics = Arc::clone(&metrics);
                let dkeys = Arc::clone(&origin_keys);
                let dgate = Arc::clone(&gate);
                // #45 slice 1: direct clients must present THIS tunnel's token
                // (the one registered at the edge below). Mode stated once at
                // startup so an operator can see whether pre-#45 clients are
                // still tolerated. CT_DEBUG_DIRECT_TOKEN is presence-based like
                // CT_DEBUG_A2A_TIMING.
                let mut dpolicy = DirectTokenPolicy::with_revocation(
                    token.clone(),
                    config.direct_require_token,
                    Arc::clone(&revocation),
                );
                dpolicy.debug = std::env::var_os("CT_DEBUG_DIRECT_TOKEN").is_some();
                eprintln!("{}", dpolicy.startup_line());
                let dpolicy = Arc::new(dpolicy);
                let direct_listener = DirectListener {
                    listener,
                    origin,
                    proto,
                    origin_keys: dkeys,
                    metrics: dmetrics,
                    gate: dgate,
                    policy: dpolicy,
                };
                let task = direct_listener.spawn();
                direct = Some((direct_listener, task));
            }
        }
    }

    // Reconnect loop (issue #5 / P1.2b): (re)dial + (re)register + serve until the
    // connection drops, then back off and retry, so a transient edge/network
    // failure doesn't kill the tunnel. ANY dial failure means UDP is (currently)
    // blocked → serve over the TLS-TCP fallback until UDP/QUIC answers again
    // (issue #3, regression re-fixed as #16).
    //
    // #16: this used to fall back only on the *first* dial (`if first { ... }`) —
    // an agent that had ever registered over QUIC retried QUIC-only forever, so a
    // mid-life UDP outage ("UDP flapping") took the whole demo down for exactly as
    // long as the flap lasted, with the working, tested TCP fallback sitting
    // unused. Live-diagnosed 2026-08-13 across four production demos flapping in
    // unison. Now every dial failure enters the fallback, and the fallback itself
    // returns once a QUIC probe succeeds (see
    // [`run_agent_tcp_fallback_until_quic_recovers`]) — so the agent serves over
    // TCP through the flap and upgrades back to QUIC afterwards, instead of
    // choosing between "down until UDP heals" and "TCP forever".
    // #16 escape hatch: CT_AGENT_REGISTER_TCP_ONLY pins the agent to the TLS-TCP
    // fallback permanently — no QUIC dial, no probing, no upgrade. For operators
    // whose UDP path is known-flaky and who prefer the stable transport outright.
    // scimbe/ct-agent#524: `'V'` when there is an agent key and the edge takes it, `'A'` as before
    // otherwise; one gate for the whole run, so the loop and the pool's QUIC reprobe share the
    // memory of a failed proof.
    let proof_gate = Arc::new(crate::agent_key::ProofGate::new(config.agent_key.clone()));
    // scimbe/ct-agent#524: fetch and renew the key binding in the background when a control
    // plane address and a state directory are configured. Never touches a registration.
    if let (Some(files), Some(url)) = (&config.agent_key, &config.agent_key_cp_url) {
        match crate::agent_key_enrol::check_cp_url(url) {
            Ok(url) => {
                tokio::spawn(crate::agent_key_enrol::run(files.clone(), url, token.clone(), Arc::clone(&proof_gate)));
            }
            Err(why) => eprintln!("ct-agent: agent-key enrolment off: {why}"),
        }
    }
    let fallback_ctx = FallbackCtx {
        config: config.clone(),
        edge_cert: edge_cert.clone(),
        token: token.clone(),
        origin_keys: Arc::clone(&origin_keys),
        gate: Arc::clone(&gate),
        revocation: Arc::clone(&revocation),
        terminator: terminator.clone(),
        metrics: Arc::clone(&metrics),
        proof_gate: Arc::clone(&proof_gate),
    };
    if config.register_tcp_only {
        eprintln!(
            "ct-agent: CT_AGENT_REGISTER_TCP_ONLY set — registering over TLS-TCP exclusively (no QUIC)"
        );
        switch_transport(crate::status::Transport::TcpFallback);
        return run_agent_tcp_fallback_with_ctx(&fallback_ctx).await;
    }
    let (reconnect_base, reconnect_max) = reconnect_backoff_bounds();
    // ct-agent#179: the retry policy is a value (`reconnect::ReconnectPolicy`), so the
    // soak harness walks the very same one through simulated hours of failures.
    let mut policy = ReconnectPolicy::new(reconnect_base, reconnect_max, reconnect_max_attempts());
    // #45 slice 3: this loop's feed into the revocation view. Over QUIC the
    // edge's `NO` to a role-'A' registration is definitive (see
    // `RegistrationRefused`), so one refusal flips the view.
    let mut revocation_tracker = RevocationTracker::new(Arc::clone(&revocation));
    // CADS-Tunnel#799: consecutive short-lived QUIC sessions, feeding the fallback
    // pool's reprobe hysteresis (see `reprobe_policy_after`).
    let mut quic_flaps: u32 = 0;
    let mut edge = config.edge;
    loop {
        if let Some((listener, task)) = direct.as_mut() {
            listener.ensure_running(task);
        }
        let resolved = config.resolve_edge_or(edge).await;
        if resolved != edge {
            eprintln!("ct-agent: edge {} now resolves to {resolved} (was {edge})", config.edge_host.as_deref().unwrap_or("?"));
            edge = resolved;
        }
        // `pre_registered`: the TLS-TCP fallback pool already registered this
        // connection before handing it over (make-before-break, CADS-Tunnel#799),
        // so the registration below is skipped for it.
        let (conn, pre_registered) = match dial_quic_or_blocked_error(
            edge,
            edge_cert.clone(),
            Duration::from_secs(5),
        )
        .await
        {
            Ok(conn) => {
                switch_transport(crate::status::Transport::Quic);
                (conn, false)
            }
            Err(e) => {
                // ct-agent#178: the dial is the first step of a registration attempt;
                // its failure is what an operator wants on the timeline, whichever
                // transport ends up carrying the tunnel.
                crate::status::set_last_error(format!("edge dial failed: {e}"));
                crate::events::emit(
                    crate::events::REGISTRATION_FAILED,
                    serde_json::json!({ "error": format!("edge dial failed: {e}") }),
                );
                // ct-agent#504: the edge announced a restart a moment ago. It is coming back
                // on the same address, so a failed dial is "not up yet": wait the short
                // restart interval and dial QUIC again, instead of leaving for the MASQUE or
                // TLS-TCP fallback (whose reprobe would then decide when QUIC is tried next).
                if policy.in_restart_window(tokio::time::Instant::now()) {
                    if let Retry::After(d) = policy.after_failure(rand::random::<f64>()) {
                        crate::status::note_reconnect();
                        tokio::time::sleep(d).await;
                        continue;
                    }
                }
                match try_dial_via_masque(config, edge_cert.clone()).await {
                    Some(conn) => {
                        eprintln!(
                            "ct-agent: edge dial failed ({e}); reached the edge instead through the \
                             RFC 9298 CONNECT-UDP (MASQUE) tunnel"
                        );
                        switch_transport(crate::status::Transport::Masque);
                        (conn, false)
                    }
                    None => {
                        eprintln!(
                            "ct-agent: edge dial failed ({e}); serving over the TLS-TCP fallback until UDP/QUIC recovers (#16)"
                        );
                        switch_transport(crate::status::Transport::TcpFallback);
                        match run_agent_tcp_fallback_until_quic_recovers(
                            &fallback_ctx,
                            reprobe_policy_after(quic_flaps),
                        )
                        .await
                        {
                            FallbackExit::QuicRecovered(conn) => {
                                // The pool's probe answered and the pool already
                                // registered over it: serve on that connection with a
                                // fresh budget, no second registration.
                                policy.after_success();
                                crate::status::note_reconnect();
                                switch_transport(crate::status::Transport::Quic);
                                (conn, true)
                            }
                            FallbackExit::AllWorkersGaveUp => {
                                // ct-agent#180: every pool worker burned its (finite,
                                // configured) budget. That is this loop's own budget to
                                // spend, not a reason to exit the process: back off one
                                // step and go around again -- which re-dials QUIC and,
                                // failing that, spawns a fresh pool.
                                eprintln!(
                                    "ct-agent: every TLS-TCP fallback worker exhausted its reconnect budget; \
                                     re-entering the reconnect loop (#180)"
                                );
                                crate::events::emit(crate::events::FALLBACK_EXHAUSTED, serde_json::json!({}));
                                crate::status::set_registered(None);
                                crate::status::note_reconnect();
                                match policy.after_failure(rand::random::<f64>()) {
                                    Retry::After(d) => {
                                        tokio::time::sleep(d).await;
                                        continue;
                                    }
                                    Retry::GiveUp => {
                                        return Err("ct-agent: gave up: the TLS-TCP fallback pool and the \
                                                    reconnect loop both exhausted their budgets"
                                            .into())
                                    }
                                }
                            }
                        }
                    }
                }
            }
        };
        if !pre_registered {
            // ct-agent#178: one connection id per registration attempt; every event
            // until the next attempt carries it.
            crate::events::next_conn_id();
            if let Err(e) = proof_gate.register(&conn, &token).await {
                // #45 slice 3: a wire `NO` here means the token is revoked at the
                // plane; a dial/stream error means nothing about the token.
                revocation_tracker.note(RevocationTracker::classify_failure(&e, true));
                eprintln!("ct-agent: registration failed ({e}); will reconnect");
                crate::status::set_registered(None);
                crate::status::set_last_error(format!("registration failed: {e}"));
                crate::events::emit(
                    crate::events::REGISTRATION_FAILED,
                    serde_json::json!({ "error": format!("registration failed: {e}") }),
                );
                crate::status::note_reconnect();
                // ct-agent#504: the edge may announce its restart while we are registering.
                policy.after_close(conn.close_reason().as_ref(), tokio::time::Instant::now());
                match policy.after_failure(rand::random::<f64>()) {
                    Retry::After(d) => {
                        tokio::time::sleep(d).await;
                        continue;
                    }
                    Retry::GiveUp => return Err("ct-agent: gave up re-registering with the edge".into()),
                }
            }
        }
        revocation_tracker.note(RegistrationOutcome::Succeeded);
        policy.after_success();
        // Browser Plane (#23 BP3b): bind the public hostname to this token so an
        // SNI-routed browser reaches this tunnel. Re-bound on every reconnect.
        // Retried with backoff (#502): a fresh onboard's authorize-host call can
        // reach the edge a moment after this bind, and a one-shot bind then left
        // the agent serving without its hostname until a process restart.
        // ct-agent#180: the bind task is owned by this iteration -- it is aborted when
        // the connection it binds over is gone (it already gave up on its own then).
        let _host_bind = match (&config.hostname, config.browser_forward) {
            (Some(host), true) => {
                // CADS-Tunnel#1187 (3): unbound until the edge says OK.
                crate::status::set_hostname_bound(Some(false));
                let conn = conn.clone();
                let token = token.clone();
                let host = host.clone();
                Some(TaskGuard::spawn(async move {
                    let backoff = Backoff::new(
                        HOST_BIND_RETRY_BASE,
                        HOST_BIND_RETRY_MAX,
                        HOST_BIND_RETRY_ATTEMPTS,
                    );
                    bind_hostname_with_retry(&conn, &token, &host, backoff, HOST_BIND_RETRY_SLOW)
                        .await;
                }))
            }
            _ => {
                crate::status::set_hostname_bound(None);
                None
            }
        };
        eprintln!(
            "ct-agent: registered with edge {} (serving){}",
            edge,
            config.hostname_bind_note()
        );
        crate::status::set_registered_now();
        crate::events::emit(
            crate::events::REGISTERED,
            serde_json::json!({
                "edge": edge.to_string(),
                "transport": crate::status::STATUS.transport().as_str(),
                // CADS-Tunnel#795: whether this registration also bound the public hostname.
                "hostname_bound": config.binds_hostname(),
            }),
        );
        let session_started = Instant::now();
        serve_quic_connection(
            &conn,
            &config.origin,
            config.origin_proto,
            config.browser_forward,
            &origin_keys,
            Arc::clone(&metrics),
            &gate,
            terminator.clone(),
        )
        .await;
        // CADS-Tunnel#799: a session this short after a dial that worked is a flap;
        // the next fallback stint probes less eagerly and wants two answers.
        quic_flaps = next_quic_flaps(quic_flaps, session_started.elapsed());
        let close = conn.close_reason();
        // ct-agent#504: an edge that closes with its restart code is back shortly; drop the
        // backoff and retry fast for a while (see `ReconnectPolicy::after_close`).
        let edge_restarting = policy.after_close(close.as_ref(), tokio::time::Instant::now());
        if edge_restarting {
            eprintln!("ct-agent: edge is restarting (close code {EDGE_RESTARTING_CLOSE_CODE}); reconnecting");
        } else {
            eprintln!("ct-agent: edge connection dropped; reconnecting");
        }
        let reason = close
            .map(|e| e.to_string())
            .unwrap_or_else(|| "edge connection dropped".to_string());
        crate::status::set_registered(None);
        crate::status::set_last_error(reason.clone());
        crate::events::emit(crate::events::DISCONNECTED, serde_json::json!({ "reason": reason }));
        crate::status::note_reconnect();
        match policy.after_failure(rand::random::<f64>()) {
            Retry::After(d) => tokio::time::sleep(d).await,
            Retry::GiveUp => return Err("ct-agent: gave up reconnecting after the connection dropped".into()),
        }
    }
}

/// ct-agent#178: record the serving transport on `/status` and emit one
/// `transport_switch {from, to}` event when it actually changed (a fallback
/// re-entered from the fallback is not a switch).
fn switch_transport(to: crate::status::Transport) {
    let from = crate::status::set_transport(to);
    if from != to {
        crate::events::emit(
            crate::events::TRANSPORT_SWITCH,
            serde_json::json!({ "from": from.as_str(), "to": to.as_str() }),
        );
    }
}

/// ADR-0024 M3-followup: one MASQUE dial attempt, tried between a failed direct
/// QUIC dial and falling all the way back to the TLS-TCP framing fallback.
/// Returns `None` (never blocking on retries itself) when MASQUE isn't
/// configured or the attempt fails -- either way the caller's existing TLS-TCP
/// fallback path is the safety net, so a MASQUE misconfiguration or a down
/// `masque-proxy` degrades to today's behavior rather than a hard failure.
async fn try_dial_via_masque(
    config: &AgentConfig,
    edge_cert: CertificateDer<'static>,
) -> Option<quinn::Connection> {
    let masque = config.masque_fallback.as_ref()?;
    let first = match dial_via_masque_once(masque, edge_cert.clone()).await {
        Ok(conn) => return Some(conn),
        Err(e) => e,
    };
    // AUF-20260929-006: the front door and the CONNECT-UDP target are configured by name
    // just like the Origin is, and were likewise resolved once at startup. A failed dial
    // is the moment to ask DNS again -- and only then; the retry happens solely when one
    // of the two actually moved, so a down proxy still costs exactly one attempt.
    let proxy_moved = masque.proxy_addr.resolve_again().await.is_some();
    let target_moved = masque.target.resolve_again().await.is_some();
    let second = if proxy_moved || target_moved {
        eprintln!("ct-agent: MASQUE proxy/target moved; re-dialing once (AUF-20260929-006)");
        match dial_via_masque_once(masque, edge_cert).await {
            Ok(conn) => return Some(conn),
            Err(e) => e,
        }
    } else {
        first
    };
    eprintln!(
        "ct-agent: MASQUE dial to {} also failed ({second})",
        masque.proxy_addr
    );
    let error = format!("MASQUE dial to {} failed: {second}", masque.proxy_addr);
    crate::status::set_last_error(error.clone());
    crate::events::emit(
        crate::events::REGISTRATION_FAILED,
        serde_json::json!({ "error": error }),
    );
    None
}

/// One MASQUE dial attempt against the addresses the two [`DialTarget`]s currently hold.
async fn dial_via_masque_once(
    masque: &MasqueFallbackConfig,
    edge_cert: CertificateDer<'static>,
) -> Result<quinn::Connection, BoxError> {
    crate::masque::dial_quic_via_masque(
        masque.proxy_addr.current(),
        &masque.sni_host,
        masque.target.current(),
        edge_cert,
        &masque.token,
    )
    .await
}

/// Hostname-bind retry parameters (#502). The window they span (~75s) is sized
/// for the race they heal: an agent that onboards at boot binds its hostname
/// within milliseconds of the control plane's authorize-host call reaching the
/// edge, so a lost race resolves in seconds — not minutes.
const HOST_BIND_RETRY_BASE: Duration = Duration::from_secs(1);
const HOST_BIND_RETRY_MAX: Duration = Duration::from_secs(15);
const HOST_BIND_RETRY_ATTEMPTS: u32 = 8;
/// CADS-Tunnel#1187 (2): once the fast budget above is spent, the bind keeps
/// being retried at this capped interval for as long as the connection lives.
/// Giving up left a 0.6.9 agent registered but unbound for hours after a token
/// drift was fixed on the control plane; one bind attempt per minute is cheap
/// for the edge and heals such a case within a minute.
const HOST_BIND_RETRY_SLOW: Duration = Duration::from_secs(60);

/// Bind the public hostname, retrying a rejection with backoff (#502).
///
/// The edge answers `NO` both for a *permanent* refusal (hostname bound to a
/// different token, no authorization) and for the *transient* case where this
/// token's authorize-host call from the control plane hasn't landed yet — a
/// freshly onboarded agent loses that race routinely. A one-shot bind turned
/// the transient case into "serving without a hostname until process restart"
/// (field incident 2026-08-14). Retrying is safe for the permanent case too:
/// the edge's answer is idempotent. After `backoff` is spent the bind is
/// retried every `slow` (CADS-Tunnel#1187 (2)) -- it never stops while the
/// connection lives, because a refusal that is permanent now (an unauthorized
/// token) can be fixed on the control plane later. Stops once the connection
/// is gone — the reconnect loop re-binds on the next connection anyway.
async fn bind_hostname_with_retry(
    conn: &Connection,
    token: &RoutingToken,
    host: &str,
    mut backoff: Backoff,
    slow: Duration,
) {
    let mut retries = 0u32;
    let mut slow_attempts = 0u32;
    loop {
        match bind_hostname(conn, token, host).await {
            Ok(()) => {
                crate::status::set_hostname_bound(Some(true));
                if retries > 0 {
                    eprintln!(
                        "ct-agent: hostname binding for '{host}' established after {retries} retry(s) (#502)"
                    );
                }
                return;
            }
            Err(e) => {
                if conn.close_reason().is_some() {
                    return;
                }
                match backoff.next_delay_jittered(rand::random::<f64>()) {
                    Some(d) => {
                        eprintln!(
                            "ct-agent: hostname binding for '{host}' failed ({e}); retrying in {}ms (#502)",
                            d.as_millis()
                        );
                        tokio::time::sleep(d).await;
                        retries += 1;
                    }
                    None => {
                        // Logged once when the fast budget runs out, then every
                        // tenth slow attempt, so a long refusal stays visible
                        // without one line per minute (CADS-Tunnel#1187).
                        if slow_attempts.is_multiple_of(10) {
                            eprintln!(
                                "ct-agent: WARNING hostname binding for '{host}' still refused ({e}) after \
                                 {retries} retry(s); registered but NOT reachable by browsers, retrying every \
                                 {}s (CADS-Tunnel#1187)",
                                slow.as_secs()
                            );
                        }
                        tokio::time::sleep(slow).await;
                        retries += 1;
                        slow_attempts += 1;
                    }
                }
            }
        }
    }
}

/// Reconnect backoff parameters (issue #5 / P1.2b), used when
/// `CT_AGENT_RECONNECT_BASE_MS` / `CT_AGENT_RECONNECT_MAX_MS` are unset. The
/// defaults are deliberately unchanged from the constants they replace: they suit
/// a fleet sharing one edge, where a slow first retry is the cheap side of the
/// trade-off.
///
/// They are overridable because that trade-off is not universal. A path reset on
/// the llm route (2026-08-16) took 15-20s end to end, of which ~7.5s was pure
/// backoff sleep — the peer had already been reachable for seconds. For a single
/// agent on a campus link (HAW), dialing the base down converts most of that wait
/// into recovered service; for a large fleet it would not, which is why this is a
/// knob and not a new default.
///
/// Scope: the two *tunnel* reconnect loops only — the QUIC one and the TLS-TCP
/// fallback worker. The channel-side backoffs (#231/#250) answer to a different
/// peer and stay on their own constants.
const RECONNECT_BASE: Duration = Duration::from_millis(500);
const RECONNECT_MAX: Duration = Duration::from_secs(30);

/// Floor for the configured reconnect base delay.
///
/// A base below this turns the first seconds after an edge restart into a retry
/// flood: every agent that lost the same edge re-dials in near-lockstep (the
/// jitter in [`Backoff::next_delay_jittered`] halves the spread at best), so the
/// edge is hit hardest exactly while it is least able to answer. The same
/// thundering-herd reasoning bounds the channel-side backoffs (#231/#250). 100ms
/// still cuts the dominant part of the observed reconnect wait while keeping the
/// first retry off the edge's recovery path; values below it are clamped up
/// rather than rejected, so a too-eager setting degrades to "fast" instead of
/// failing the agent's start.
const RECONNECT_BASE_FLOOR: Duration = Duration::from_millis(100);

/// The reconnect backoff's `(base, max)` from the environment. See
/// [`RECONNECT_BASE`] for why these are configurable and
/// [`RECONNECT_BASE_FLOOR`] for the lower bound on the base.
fn reconnect_backoff_bounds() -> (Duration, Duration) {
    parse_reconnect_backoff_bounds(
        std::env::var("CT_AGENT_RECONNECT_BASE_MS").ok(),
        std::env::var("CT_AGENT_RECONNECT_MAX_MS").ok(),
    )
}

/// Pure core of [`reconnect_backoff_bounds`]: each value is a millisecond count,
/// with unset/empty/garbage falling back to the default (as with
/// [`parse_reconnect_max_attempts`] — a typo must not change the timing silently
/// in some third way). A base below [`RECONNECT_BASE_FLOOR`] is raised to it, and
/// a max below the resulting base is raised to that base, so the pair can never
/// describe an inverted backoff where the cap sits under the first delay.
pub(crate) fn parse_reconnect_backoff_bounds(
    base_raw: Option<String>,
    max_raw: Option<String>,
) -> (Duration, Duration) {
    let base = parse_millis(base_raw)
        .map(|d| d.max(RECONNECT_BASE_FLOOR))
        .unwrap_or(RECONNECT_BASE);
    let max = parse_millis(max_raw).unwrap_or(RECONNECT_MAX).max(base);
    (base, max)
}

/// A millisecond count from an env value, or `None` if unset/empty/unparsable.
fn parse_millis(raw: Option<String>) -> Option<Duration> {
    raw.and_then(|s| s.trim().parse::<u64>().ok())
        .map(Duration::from_millis)
}
/// Reconnect attempts before giving up, when `CT_AGENT_RECONNECT_MAX_ATTEMPTS` is
/// unset. **Unbounded by default** — an onboarded agent IS the tunnel, so exiting
/// takes the service down permanently rather than failing over to anything.
///
/// This was `10` until a real production outage (2026-08-13) traced to exactly
/// that: `sort.bunsenbrenner.org`'s agent burned its 10-attempt budget
/// (0.5s+1+2+4+8+16+30+30+30+30 ≈ **2 minutes** of backoff) during an edge
/// redeploy that took longer than two minutes, exited, and stayed dead for hours
/// — the edge answered `no agent tunnel for token` for every request until a human
/// restarted it by hand. It then died again the same way. A bounded default turns
/// any edge restart, deploy, or network partition longer than ~2 minutes into a
/// permanent, human-only-recoverable outage.
///
/// Exiting also can't self-heal even with a supervisor: the process holds a
/// single-use join token, so a bare `restart:` policy just crash-loops redeeming a
/// spent token (#36). Retrying forever keeps the onboarded credential and simply
/// waits the edge out — the behavior every long-lived deployment actually wants.
///
/// A finite budget remains available via the env var for short-lived or scripted
/// runs where failing fast genuinely is better than hanging.
const RECONNECT_MAX_ATTEMPTS: u32 = u32::MAX;

/// How many reconnect attempts before the agent gives up and exits, from the
/// environment. See [`RECONNECT_MAX_ATTEMPTS`] for why the default is unbounded.
fn reconnect_max_attempts() -> u32 {
    parse_reconnect_max_attempts(std::env::var("CT_AGENT_RECONNECT_MAX_ATTEMPTS").ok())
}

/// Pure core of [`reconnect_max_attempts`]: `Some("0")` → unbounded (`u32::MAX`),
/// a valid count → itself, anything else (unset/garbage) → the default.
pub(crate) fn parse_reconnect_max_attempts(raw: Option<String>) -> u32 {
    match raw.and_then(|s| s.trim().parse::<u32>().ok()) {
        Some(0) => u32::MAX,
        Some(n) => n,
        None => RECONNECT_MAX_ATTEMPTS,
    }
}

/// Serve Client tunnels over a live QUIC `conn` until it drops, then return so
/// the caller can reconnect. Each accepted bi-stream is one Client's Noise tunnel.
///
/// ct-agent#180: the per-stream tasks live in a `JoinSet` owned by this call, so
/// returning (the connection dropped) aborts whatever was still being served over
/// it -- those streams are dead with the connection anyway -- and finished tasks
/// are reaped as they end.
// pre-existing signature plus the #204 terminator; refactor tracked separately
#[allow(clippy::too_many_arguments)]
async fn serve_quic_connection(
    conn: &Connection,
    origin: &DialTarget,
    proto: OriginProto,
    browser_forward: bool,
    origin_keys: &[[u8; 32]],
    metrics: Arc<TunnelMetrics>,
    gate: &Arc<local_auth::LocalAuthGate>,
    terminator: Option<Arc<OriginTerminator>>,
) {
    let mut streams = tokio::task::JoinSet::new();
    // ct-agent#178: QUIC keepalives are quinn's business (nothing here sees a PING
    // or its ACK), so liveness is read off the connection's own counters: any new
    // datagram from the edge since the last tick -- an ACK to our keepalive
    // included -- refreshes /healthz's last-seen.
    let mut liveness = tokio::time::interval(QUIC_LIVENESS_PROBE_INTERVAL);
    liveness.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let mut last_rx_datagrams = conn.stats().udp_rx.datagrams;
    loop {
        let (send, recv) = tokio::select! {
            accepted = conn.accept_bi() => match accepted {
                Ok(x) => x,
                Err(_) => return,
            },
            Some(_) = streams.join_next() => continue,
            _ = liveness.tick() => {
                let rx = conn.stats().udp_rx.datagrams;
                if rx > last_rx_datagrams {
                    last_rx_datagrams = rx;
                    crate::status::note_keepalive();
                }
                continue;
            }
        };
        // A stream the edge relayed to us is the edge being alive, too.
        crate::status::note_keepalive();
        // Browser Plane (#23): forward the relayed stream to the Origin verbatim
        // (raw TLS passthrough); the browser's TLS terminates at the Origin.
        // Out of scope for the local-auth gate -- see `local_auth`'s module doc.
        if browser_forward {
            let terminator = terminator.clone();
            let origin = origin.clone();
            streams.spawn(tracked(async move {
                let _ = serve_stream_to_origin(send, recv, origin, terminator).await;
            }));
            continue;
        }
        let origin = origin.clone();
        let keys = origin_keys.to_vec();
        let m = Arc::clone(&metrics);
        let gate = Arc::clone(gate);
        streams.spawn(tracked(async move {
            let _ = match proto {
                OriginProto::Tcp => serve_noise_stream(send, recv, origin, &keys, m, &gate).await,
                OriginProto::Udp => serve_noise_udp(send, recv, origin, &keys).await,
            };
        }));
    }
}

/// Serve the Agent over the **TLS-TCP fallback** when UDP/QUIC to the Edge is
/// blocked (issue #3 / P1.2c-4): run [`config.tcp_fallback_pool_size`]
/// independent registration workers concurrently (#229) rather than just
/// one. Each individual registration is still single-use/single-Client (no
/// QUIC-style multiplexing within one TCP connection) -- pooling several of
/// them is what lets more than one simultaneous Client be served at once, the
/// way a real browser's several-parallel-connections-per-origin page load
/// needs. A pool of 1 (`CT_AGENT_TCP_FALLBACK_POOL_SIZE=1`) reproduces the
/// old, implicit one-at-a-time behavior exactly.
///
/// [`config.tcp_fallback_pool_size`]: AgentConfig::tcp_fallback_pool_size
///
/// #16: on a DIAL failure `run_agent` now uses
/// [`run_agent_tcp_fallback_until_quic_recovers`] (serve through the flap, then
/// upgrade back to QUIC); this PERMANENT variant remains the entry point for
/// `CT_AGENT_REGISTER_TCP_ONLY` (an operator pinning a known-flaky-UDP
/// deployment to TCP outright) and for the e2e tests of the pool/worker
/// mechanics (they need "fallback forever", deterministically, without a 30s
/// probe racing the assertion).
///
/// #45 slice 3: production now enters through
/// [`run_agent_tcp_fallback_with_ctx`] (it needs the shared revocation view);
/// this argument-compatible wrapper stays for the e2e tests only.
#[cfg(test)]
async fn run_agent_tcp_fallback(
    config: &AgentConfig,
    edge_cert: CertificateDer<'static>,
    token: RoutingToken,
    origin_keys: Arc<Vec<[u8; 32]>>,
    gate: Arc<local_auth::LocalAuthGate>,
) -> Result<(), BoxError> {
    run_agent_tcp_fallback_with_ctx(&FallbackCtx::for_test(config, edge_cert, token, origin_keys, gate)).await
}

/// [`run_agent_tcp_fallback`] sharing `revocation` with [`run_agent`]'s
/// direct-connect policy (#45 slice 3): each pool worker owns one
/// [`RevocationTracker`] over it.
///
/// ct-agent#180: a worker that gives up (its finite, configured
/// `CT_AGENT_RECONNECT_MAX_ATTEMPTS` budget exhausted) ends THAT worker only --
/// the remaining workers keep serving (see [`run_tcp_fallback_pool`]). Only once
/// every worker is gone does this mode back off one step of its own reconnect
/// budget and spawn a fresh pool; only that outer budget running out returns
/// `Err`. With the default unbounded budget none of this ever ends. Before #180,
/// ONE worker's exhaustion returned `Err` from here -- and exited the process.
async fn run_agent_tcp_fallback_with_ctx(ctx: &FallbackCtx) -> Result<(), BoxError> {
    let (reconnect_base, reconnect_max) = reconnect_backoff_bounds();
    let mut outer = Backoff::new(reconnect_base, reconnect_max, reconnect_max_attempts());
    loop {
        // No reprobe: this is the permanent (CT_AGENT_REGISTER_TCP_ONLY / e2e) mode,
        // so the pool only ever ends with every worker gone.
        let _exit = run_tcp_fallback_pool(ctx, FallbackBudget::from_env(), None).await;
        crate::events::emit(crate::events::FALLBACK_EXHAUSTED, serde_json::json!({}));
        crate::status::set_registered(None);
        match outer.next_delay_jittered(rand::random::<f64>()) {
            Some(d) => {
                eprintln!(
                    "ct-agent: every TLS-TCP fallback worker exhausted its reconnect budget; \
                     spawning a fresh pool in {}ms (#180)",
                    d.as_millis()
                );
                crate::status::note_reconnect();
                tokio::time::sleep(d).await;
            }
            None => {
                return Err("ct-agent: gave up: the TLS-TCP fallback pool exhausted its reconnect budget".into())
            }
        }
    }
}

/// How often [`serve_quic_connection`] reads the connection's datagram counter
/// for `/healthz`'s liveness (ct-agent#178). Well under `HEALTHZ_MAX_SILENCE_SECS`
/// (90 s) and the agent's own keepalive cadence, so a healthy idle connection
/// is seen alive several times per limit.
const QUIC_LIVENESS_PROBE_INTERVAL: Duration = Duration::from_secs(15);

/// How often the TCP-fallback mode probes whether UDP/QUIC to the edge has
/// recovered (#16). One cheap dial per interval: rare enough to cost nothing,
/// frequent enough that a healed network upgrades the agent back to QUIC (and
/// its multiplexed, pooled-connection-free serving) within a minute.
///
/// CADS-Tunnel#799: this is the interval with NO recent flap; see
/// [`reprobe_policy_after`] for how it stretches once QUIC has proven flaky.
const QUIC_REPROBE_INTERVAL: Duration = Duration::from_secs(30);

/// How long one reprobe waits for the edge's QUIC handshake (#16). An open UDP
/// path answers within a round trip; on a path that drops UDP the dial never
/// completes, so every probe there runs this long -- beside the pool loop, not
/// in it (#329).
const QUIC_REPROBE_TIMEOUT: Duration = Duration::from_secs(5);

/// CADS-Tunnel#799: a QUIC session that lasted shorter than this counts as a
/// flap. On a path where UDP works for a few seconds and then blackholes again
/// (a NAT that drops the mapping, a middlebox that rate-limits new flows) the
/// old 30 s probe found QUIC "recovered" every time, tore the whole TCP pool
/// down, registered over QUIC, lost the connection, fell back, and did it all
/// again -- with every Client of the switch-over window getting "no agent
/// tunnel for token". Two minutes is comfortably longer than any of those
/// failure cycles observed and still short enough that a genuinely healed path
/// is trusted again within minutes.
const QUIC_STABLE_AFTER: Duration = Duration::from_secs(120);

/// CADS-Tunnel#799: how many times the reprobe interval doubles at most --
/// `30 s * 2^4 = 8 min` between probes on a path that keeps flapping.
const QUIC_REPROBE_MAX_DOUBLINGS: u32 = 4;

/// CADS-Tunnel#799: how the TLS-TCP fallback pool decides that UDP/QUIC is back.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct ReprobePolicy {
    /// Time between probe dials.
    pub(crate) interval: Duration,
    /// How many CONSECUTIVE probe dials must answer before the pool registers
    /// over QUIC. 1 = the first answer is trusted (no recent flap).
    pub(crate) confirmations: u32,
}

/// The reprobe policy after `flaps` consecutive short-lived QUIC sessions
/// (CADS-Tunnel#799 hysteresis): the interval doubles per flap (capped by
/// [`QUIC_REPROBE_MAX_DOUBLINGS`]) and, once QUIC has flapped at all, two
/// consecutive answered probes are required instead of one. Pure, so it is
/// unit-tested on its own.
fn reprobe_policy_after(flaps: u32) -> ReprobePolicy {
    ReprobePolicy {
        interval: QUIC_REPROBE_INTERVAL * (1u32 << flaps.min(QUIC_REPROBE_MAX_DOUBLINGS)),
        confirmations: if flaps == 0 { 1 } else { 2 },
    }
}

/// The flap counter after a QUIC session of length `session` ended
/// (CADS-Tunnel#799): a session shorter than [`QUIC_STABLE_AFTER`] is one more
/// flap; a longer one proves the path and clears the counter.
fn next_quic_flaps(flaps: u32, session: Duration) -> u32 {
    if session < QUIC_STABLE_AFTER {
        flaps.saturating_add(1)
    } else {
        0
    }
}

/// How one QUIC reprobe of the TLS-TCP fallback pool ended (see [`quic_reprobe`]).
enum ReprobeOutcome {
    /// No QUIC handshake within [`QUIC_REPROBE_TIMEOUT`]: UDP is still blocked.
    Unanswered,
    /// The edge at this address answered; the probe connection was closed again
    /// because the policy wants more consecutive answers (CADS-Tunnel#799).
    Answered(SocketAddr),
    /// The edge answered and accepted the registration over the probe connection:
    /// the pool hands over to it (make-before-break, CADS-Tunnel#799).
    Registered(SocketAddr, Connection),
    /// The edge answered, but registering over the probe connection failed; the
    /// connection was closed again.
    RegisterFailed(SocketAddr, BoxError),
}

/// One QUIC reprobe (#16): resolve the edge, dial it, and -- when `register` is
/// set, i.e. this answer completes the CADS-Tunnel#799 confirmation streak --
/// register over the probe connection; an answer short of that is closed again.
/// Everything is owned because the pool polls this as a future of its own beside
/// its loop instead of awaiting it in one of the loop's arms (#329).
async fn quic_reprobe(
    config: AgentConfig,
    edge_cert: CertificateDer<'static>,
    token: RoutingToken,
    register: bool,
    proof_gate: Arc<crate::agent_key::ProofGate>,
) -> ReprobeOutcome {
    let edge = config.resolve_edge_or(config.edge).await;
    let conn = match tokio::time::timeout(QUIC_REPROBE_TIMEOUT, dial_quic(edge, edge_cert)).await {
        Ok(Ok(conn)) => conn,
        _ => return ReprobeOutcome::Unanswered,
    };
    // ct-agent#178: a probe the edge answered is a liveness observation.
    crate::status::note_keepalive();
    if !register {
        conn.close(0u32.into(), b"quic probe answered - confirming before leaving the tcp fallback");
        return ReprobeOutcome::Answered(edge);
    }
    // Make-before-break (CADS-Tunnel#799): register over the probe connection
    // while every TCP slot is still parked. Only once the edge has accepted that
    // registration does the pool let the parked slots go.
    crate::events::next_conn_id();
    match proof_gate.register(&conn, &token).await {
        Ok(_) => ReprobeOutcome::Registered(edge, conn),
        Err(e) => {
            conn.close(0u32.into(), b"quic registration failed - staying on the tcp fallback");
            ReprobeOutcome::RegisterFailed(edge, e)
        }
    }
}

/// Why a TLS-TCP fallback pool run ended (ct-agent#180). Neither is an error:
/// the caller decides what a whole pool giving up means for ITS loop.
#[derive(Debug)]
pub(crate) enum FallbackExit {
    /// UDP/QUIC recovered AND the pool already registered this connection with
    /// the edge (make-before-break, CADS-Tunnel#799): the caller serves on it
    /// directly, without a registration gap in which the parked TCP slots are
    /// gone and the QUIC one is not there yet.
    QuicRecovered(Connection),
    /// Every worker exhausted its reconnect budget (only possible with a finite
    /// `CT_AGENT_RECONNECT_MAX_ATTEMPTS`); the pool is empty.
    AllWorkersGaveUp,
}

/// One fallback worker's reconnect budget: the same `(base, max, attempts)` the
/// QUIC loop reads from the environment, made a value so the pool tests can hand
/// a worker a tiny finite budget without touching the process environment.
#[derive(Debug, Clone, Copy)]
pub(crate) struct FallbackBudget {
    pub(crate) base: Duration,
    pub(crate) max: Duration,
    pub(crate) attempts: u32,
}

impl FallbackBudget {
    /// The production budget: `CT_AGENT_RECONNECT_{BASE_MS,MAX_MS,MAX_ATTEMPTS}`.
    /// Read here rather than once per worker so every worker of one pool sees the
    /// same values (the fallback is the degraded path an operator most wants to
    /// shorten, so a knob that stopped applying the moment UDP broke would go
    /// quiet exactly when it matters).
    fn from_env() -> Self {
        let (base, max) = reconnect_backoff_bounds();
        Self { base, max, attempts: reconnect_max_attempts() }
    }
}

/// Everything a TLS-TCP fallback worker serves with, shared by the pool (cheap to
/// clone: handles and `Arc`s). `metrics` is `run_agent`'s own, so tunnels served
/// over the fallback show up on the `/metrics` scrape like QUIC ones.
#[derive(Clone)]
pub(crate) struct FallbackCtx {
    pub(crate) config: AgentConfig,
    pub(crate) edge_cert: CertificateDer<'static>,
    pub(crate) token: RoutingToken,
    pub(crate) origin_keys: Arc<Vec<[u8; 32]>>,
    pub(crate) gate: Arc<local_auth::LocalAuthGate>,
    pub(crate) revocation: Arc<RevocationView>,
    pub(crate) terminator: Option<Arc<OriginTerminator>>,
    pub(crate) metrics: Arc<TunnelMetrics>,
    /// Role `'V'` or `'A'` for the QUIC registration made by a reprobe (scimbe/ct-agent#524).
    pub(crate) proof_gate: Arc<crate::agent_key::ProofGate>,
}

#[cfg(test)]
impl FallbackCtx {
    /// A pool context with no revocation history, no terminator and its own metrics.
    pub(crate) fn for_test(
        config: &AgentConfig,
        edge_cert: CertificateDer<'static>,
        token: RoutingToken,
        origin_keys: Arc<Vec<[u8; 32]>>,
        gate: Arc<local_auth::LocalAuthGate>,
    ) -> Self {
        Self {
            config: config.clone(),
            edge_cert,
            token,
            origin_keys,
            gate,
            revocation: Arc::new(RevocationView::default()),
            terminator: None,
            metrics: Arc::new(TunnelMetrics::new()),
            proof_gate: Arc::new(crate::agent_key::ProofGate::new(config.agent_key.clone())),
        }
    }
}

/// [`run_agent_tcp_fallback`], but temporary (#16): serve over the TLS-TCP
/// fallback pool while probing UDP/QUIC per `reprobe`, and return
/// [`FallbackExit::QuicRecovered`] as soon as the probe policy is satisfied AND
/// the pool has registered over the probe connection (CADS-Tunnel#799) — the
/// caller ([`run_agent`]'s reconnect loop) then serves on that connection. The
/// pool workers are spawned on a [`tokio::task::JoinSet`]; on the way out the
/// parked (idle) workers are aborted and the workers mid-tunnel are detached to
/// finish their relayed Client, so no live tunnel is cut and no worker keeps
/// re-registering over TCP alongside the revived QUIC registration.
///
/// ct-agent#180: a worker that gives up ends that worker only; the pool returns
/// [`FallbackExit::AllWorkersGaveUp`] once none is left, and `run_agent` treats
/// that as one step of ITS reconnect budget rather than a process exit.
async fn run_agent_tcp_fallback_until_quic_recovers(ctx: &FallbackCtx, reprobe: ReprobePolicy) -> FallbackExit {
    run_tcp_fallback_pool(ctx, FallbackBudget::from_env(), Some(reprobe)).await
}

/// The TLS-TCP fallback pool itself (#229, ct-agent#180, CADS-Tunnel#799):
/// `config.tcp_fallback_pool_size` registrations kept PARKED at the edge at all
/// times, each worker on `budget`. When the edge consumes a parked registration
/// (a Client arrived; the worker now relays that one tunnel) the pool spawns a
/// replacement at once, so a burst of Clients never drains the pool -- before
/// #799 the pool held N registrations total, and the (N+1)th Client of a burst
/// got "no agent tunnel for token" until some tunnel finished. The total is
/// capped at `pool_size + config.tcp_fallback_max_serving`.
///
/// Ends with [`FallbackExit::AllWorkersGaveUp`] once every worker has returned,
/// or -- when `reprobe` is set -- with [`FallbackExit::QuicRecovered`] once the
/// probe policy is satisfied and a registration over the probe connection
/// succeeded. A single worker giving up is logged once, with how many are left,
/// and is otherwise NOT an event: the mode stays up on the remaining workers
/// (before #180 it was fatal to the whole mode). A given-up worker is not
/// replaced, so a finite budget still ends the pool.
async fn run_tcp_fallback_pool(ctx: &FallbackCtx, budget: FallbackBudget, reprobe: Option<ReprobePolicy>) -> FallbackExit {
    run_tcp_fallback_pool_on(&TASKS_LIVE, ctx, budget, reprobe).await
}

/// CADS-Tunnel#799: a worker's way of telling its pool "the edge consumed my
/// parked registration -- a Client is being relayed on it now". Fired exactly
/// once per consumed registration, right after the STOP byte; the pool then
/// tops the parked count back up. `None` (a worker outside a pool) is a no-op.
pub(crate) struct ConsumedSignal {
    id: usize,
    tx: Option<tokio::sync::mpsc::UnboundedSender<usize>>,
}

impl ConsumedSignal {
    fn fire(&self) {
        if let Some(tx) = &self.tx {
            // The pool dropping its receiver means it is already gone (its
            // JoinSet aborts us next); nothing to report to then.
            let _ = tx.send(self.id);
        }
    }
}

/// [`run_tcp_fallback_pool`] with its workers counted on `gauge` instead of the
/// process-wide [`TASKS_LIVE`] (ct-agent#179): the soak harness asserts that weeks
/// of worker churn leak no task, on a gauge of its own so no other test's tasks
/// can skew the sample. Production only ever calls it through the wrapper above.
pub(crate) async fn run_tcp_fallback_pool_on(
    gauge: &'static LiveGauge,
    ctx: &FallbackCtx,
    budget: FallbackBudget,
    reprobe: Option<ReprobePolicy>,
) -> FallbackExit {
    let config = &ctx.config;
    use std::collections::{HashMap, HashSet};

    let n = config.tcp_fallback_pool_size.max(1);
    let max_serving = config.tcp_fallback_max_serving.max(1);
    let (consumed_tx, mut consumed_rx) = tokio::sync::mpsc::unbounded_channel::<usize>();
    let mut workers: tokio::task::JoinSet<(usize, Result<(), BoxError>)> = tokio::task::JoinSet::new();
    // Every worker not yet joined, by id -- the abort handles are what lets the
    // QUIC hand-over close the parked ones and leave the serving ones alone.
    let mut handles: HashMap<usize, tokio::task::AbortHandle> = HashMap::new();
    // The workers whose registration the edge consumed (relaying one Client).
    let mut serving: HashSet<usize> = HashSet::new();
    let mut next_id = 0usize;
    // ct-agent#180: a worker that burned its budget is not replaced.
    let mut given_up = 0usize;
    let spawn_one = |workers: &mut tokio::task::JoinSet<(usize, Result<(), BoxError>)>, id: usize| {
        let ctx = ctx.clone();
        let tracker = RevocationTracker::new(Arc::clone(&ctx.revocation));
        let consumed = ConsumedSignal { id, tx: Some(consumed_tx.clone()) };
        workers.spawn(gauge.track(async move {
            let r = run_agent_tcp_fallback_worker(&ctx, tracker, budget, consumed).await;
            (id, r)
        }))
    };
    // Keep `n - given_up` registrations parked, within the total cap.
    macro_rules! top_up {
        () => {{
            let target = n.saturating_sub(given_up);
            while handles.len() - serving.len() < target && handles.len() < target + max_serving {
                let id = next_id;
                next_id += 1;
                let h = spawn_one(&mut workers, id);
                handles.insert(id, h);
            }
        }};
    }
    top_up!();
    // CADS-Tunnel#799: consecutive probe dials that answered.
    let mut probe_ok_streak: u32 = 0;
    // An absolute deadline, re-armed only when a probe fires: a sleep built fresh
    // on every loop pass would restart on each worker join or consumed signal, so
    // a pool serving traffic more often than `interval` would never probe.
    let mut next_probe = reprobe.map(|p| tokio::time::Instant::now() + p.interval);
    // #329: the probe in flight, polled by the `select!` below beside the worker
    // joins and consumed signals. Awaited inside the reprobe arm instead, it
    // stalled the pool's refill for its whole dial -- QUIC_REPROBE_TIMEOUT, every
    // interval, where UDP is dropped -- and the Clients beyond the parked
    // registrations ran out the edge's delivery wait. A future, not a task: it
    // goes with the pool, however the pool ends.
    let mut probe: Option<Pin<Box<dyn std::future::Future<Output = ReprobeOutcome> + Send>>> = None;
    loop {
        if handles.is_empty() {
            return FallbackExit::AllWorkersGaveUp;
        }
        // With no reprobe policy this arm never fires; the pool then only ends
        // once every worker has.
        let reprobe_due = async {
            match next_probe {
                Some(at) => tokio::time::sleep_until(at).await,
                None => std::future::pending::<()>().await,
            }
        };
        tokio::select! {
            ended = workers.join_next() => {
                // A worker whose relay was over within milliseconds of the STOP (a health check,
                // a registry ping) sends its consumed signal and finishes back to back; `select!`
                // may then hand us the join first. Drain the signals that are already queued so
                // that worker is booked as consumed, not logged as an unexplained end.
                while let Ok(id) = consumed_rx.try_recv() {
                    if handles.contains_key(&id) {
                        serving.insert(id);
                    }
                }
                match ended {
                    Some(Ok((id, result))) => {
                        let was_serving = serving.remove(&id);
                        handles.remove(&id);
                        match result {
                            // The normal end of a consumed registration: its Client
                            // was relayed, its replacement is long parked. Not news.
                            Ok(()) if was_serving => {}
                            Ok(()) => eprintln!(
                                "ct-agent: a TLS-TCP fallback worker ended; {} of {n} parked (#180)",
                                handles.len() - serving.len()
                            ),
                            Err(e) => {
                                given_up += 1;
                                eprintln!(
                                    "ct-agent: a TLS-TCP fallback worker gave up ({e}); {} of {n} parked, \
                                     {} relaying (#180)",
                                    handles.len() - serving.len(),
                                    serving.len()
                                );
                            }
                        }
                    }
                    Some(Err(join)) => {
                        // A panicked worker carries no id: drop every finished handle.
                        given_up += 1;
                        handles.retain(|_, h| !h.is_finished());
                        serving.retain(|id| handles.contains_key(id));
                        eprintln!(
                            "ct-agent: a TLS-TCP fallback worker ended abnormally ({join}); {} of {n} parked (#180)",
                            handles.len() - serving.len()
                        );
                    }
                    None => {}
                }
                top_up!();
            }
            consumed = consumed_rx.recv() => {
                // The sender lives in `spawn_one` for this whole function, so
                // `None` cannot happen; a stale id (worker already joined) is
                // simply not marked.
                if let Some(id) = consumed {
                    if handles.contains_key(&id) {
                        serving.insert(id);
                    }
                }
                top_up!();
            }
            // One probe at a time: the deadline counts again once the probe in
            // flight has its outcome.
            _ = reprobe_due, if probe.is_none() => {
                let Some(policy) = reprobe else { continue };
                next_probe = Some(tokio::time::Instant::now() + policy.interval);
                // CADS-Tunnel#799: only the answer that completes the streak
                // registers; the answers before it are closed again.
                let register = probe_ok_streak + 1 >= policy.confirmations;
                probe = Some(Box::pin(quic_reprobe(
                    config.clone(),
                    ctx.edge_cert.clone(),
                    ctx.token.clone(),
                    register,
                    Arc::clone(&ctx.proof_gate),
                )));
            }
            outcome = async {
                match probe.as_mut() {
                    Some(in_flight) => in_flight.await,
                    None => std::future::pending().await,
                }
            } => {
                // The probe is over; its finished future must not be polled again.
                probe = None;
                let Some(policy) = reprobe else { continue };
                match outcome {
                    ReprobeOutcome::Unanswered => probe_ok_streak = 0,
                    ReprobeOutcome::Answered(edge) => {
                        probe_ok_streak += 1;
                        eprintln!(
                            "ct-agent: UDP/QUIC to {} answered a probe ({probe_ok_streak}/{}); staying on the \
                             TLS-TCP fallback until it holds (CADS-Tunnel#799)",
                            edge, policy.confirmations
                        );
                    }
                    ReprobeOutcome::Registered(edge, conn) => {
                        let parked = handles.len() - serving.len();
                        eprintln!(
                            "ct-agent: UDP/QUIC to {} recovered and the QUIC registration is up — leaving \
                             the TLS-TCP fallback: {parked} parked registration(s) closed, {} relayed \
                             tunnel(s) left to finish (#16, CADS-Tunnel#799)",
                            edge,
                            serving.len()
                        );
                        // A worker whose STOP arrived while we were probing is relaying a
                        // Client now: book it before deciding which slots are parked.
                        while let Ok(id) = consumed_rx.try_recv() {
                            if handles.contains_key(&id) {
                                serving.insert(id);
                            }
                        }
                        for (id, h) in &handles {
                            if !serving.contains(id) {
                                h.abort();
                            }
                        }
                        // The relaying workers end on their own (a consumed worker
                        // never re-registers); dropping the set must not abort them.
                        workers.detach_all();
                        return FallbackExit::QuicRecovered(conn);
                    }
                    ReprobeOutcome::RegisterFailed(edge, e) => {
                        eprintln!(
                            "ct-agent: UDP/QUIC to {} answered a probe but registering over it failed ({e}); \
                             staying on the TLS-TCP fallback (CADS-Tunnel#799)",
                            edge
                        );
                        probe_ok_streak = 0;
                    }
                }
            }
        }
    }
}

/// CADS-Tunnel#799: a parked registration that the edge ends within this long
/// of accepting it is "short-lived". One is normal (the edge reaps a stale
/// park slot, a NAT rebinds); several in a row mean the registration itself
/// is not sticking, and the worker paces itself like a failing one.
const SHORT_REGISTRATION: Duration = Duration::from_secs(2);
/// How many consecutive short-lived registrations before the worker backs off.
const SHORT_REGISTRATION_STRIKES: u32 = 3;
/// The pause between re-registrations while short-lived ones are still below
/// the strike count: long enough not to hammer the edge, short enough that a
/// single reaped slot is back within a Client's connect timeout.
const SHORT_REGISTRATION_PAUSE: Duration = Duration::from_millis(500);

/// How one TLS-TCP attempt ended after the edge accepted the registration
/// (CADS-Tunnel#799).
#[derive(Debug)]
pub(crate) enum TcpServed {
    /// The edge relayed a Client on this registration (STOP received, the
    /// pool told) and the tunnel ran to its end.
    Consumed,
    /// A plain ('A'/'B', no ping phase) registration served one tunnel. There is
    /// no STOP on that path, so the pool was not told; the worker re-registers.
    Plain,
}

/// How one TLS-TCP attempt failed (CADS-Tunnel#799). The split is what the
/// worker's pacing turns on: before the edge accepted the registration the
/// failure is a dial/handshake/refusal and spends reconnect budget; after it,
/// the registration WORKED and what ended was a parked or relaying connection
/// -- the worker re-registers at once, with no "registration failed" on the
/// event log and no backoff step. Before #799 every post-registration end (the
/// edge reaping a stale slot, a Client aborting its tunnel) was logged as
/// "all TLS-TCP rungs failed", emitted `registration_failed`, and cost one
/// backoff step -- so a pool under real traffic backed off exactly when it
/// should have re-parked.
#[derive(Debug)]
pub(crate) enum TcpAttemptEnd {
    /// Dial, TLS, or registration failed: no slot was ever parked.
    NotRegistered(BoxError),
    /// The edge accepted the registration and the connection ended `parked_for`
    /// later; `consumed` says whether the STOP had arrived (a Client was being
    /// relayed) or not (the parked slot itself went away).
    Registered {
        parked_for: Duration,
        consumed: bool,
        err: BoxError,
    },
}

impl From<BoxError> for TcpAttemptEnd {
    fn from(err: BoxError) -> Self {
        TcpAttemptEnd::NotRegistered(err)
    }
}

impl TcpAttemptEnd {
    fn registered(since: Instant, consumed: bool, err: BoxError) -> Self {
        TcpAttemptEnd::Registered { parked_for: since.elapsed(), consumed, err }
    }
}

/// One TCP-fallback pool worker (#229): connect, register, park, relay one
/// Client -- the body [`run_agent_tcp_fallback`] runs N of concurrently. Each
/// registration is still single-use/single-Client; see that function's doc
/// for why several of these run at once.
///
/// CADS-Tunnel#799: returns `Ok(())` once its registration was consumed and the
/// relayed tunnel is over (the pool spawned the replacement at consumption, see
/// [`ConsumedSignal`]); returns `Err` only when `budget` is exhausted. A parked
/// registration the edge ends without a Client is re-registered immediately
/// (see [`TcpAttemptEnd`]); a plain ('A'/'B') registration re-registers after
/// its tunnel as before.
async fn run_agent_tcp_fallback_worker(
    ctx: &FallbackCtx,
    mut revocation: RevocationTracker,
    budget: FallbackBudget,
    consumed: ConsumedSignal,
) -> Result<(), BoxError> {
    let config = &ctx.config;
    // Reconnect loop (issue #5 / P1.2b): re-register and serve again after each
    // single tunnel ends or the connection drops, with backoff on failure. The
    // budget is the pool's (`FallbackBudget::from_env` in production).
    let mut backoff = Backoff::new(budget.base, budget.max, budget.attempts);
    // #46 FB-c: the TCP-fallback rungs to try in order — the configured edge port,
    // then the unified :443 front door when CT_AGENT_FALLBACK_443 is set. The first
    // rung that connects+registers serves the client; if all fail, back off.
    let mut edge = config.edge;
    // CADS-Tunnel#799: consecutive parked registrations the edge ended within
    // `SHORT_REGISTRATION`.
    let mut short_lived: u32 = 0;
    loop {
        // Re-resolved per attempt, like the QUIC loop: a long fallback stint must follow
        // the edge to a new address too.
        edge = config.resolve_edge_or(edge).await;
        let rungs = crate::ladder::tcp_rungs(edge, config.fallback_443);
        // `Some(d)`: a rung got registered and its parked slot ended without a
        // Client after `d`. `None` with `served`: a plain tunnel completed.
        let mut parked_ended: Option<Duration> = None;
        let mut served = false;
        let mut last_err: Option<BoxError> = None;
        for addr in &rungs {
            // ct-agent#178: every rung is one registration attempt (see the QUIC loop).
            crate::events::next_conn_id();
            match tcp_connect_register_serve(ctx, *addr, &mut revocation, &consumed).await
            {
                // The relayed Client is done; the pool parked a replacement the
                // moment this registration was consumed. This worker is finished.
                Ok(TcpServed::Consumed) => return Ok(()),
                // A plain tunnel completed cleanly — re-register (re-walk from the primary).
                Ok(TcpServed::Plain) => {
                    backoff.reset();
                    short_lived = 0;
                    served = true;
                    break;
                }
                Err(TcpAttemptEnd::Registered { parked_for, consumed: true, err }) => {
                    // The Client's tunnel ended with an error (an aborted handshake,
                    // a dropped browser): that tunnel's business, not a registration
                    // failure. The replacement is parked already.
                    eprintln!(
                        "ct-agent: relayed TLS-TCP tunnel at {addr} ended after {:.1}s ({err}) (CADS-Tunnel#799)",
                        parked_for.as_secs_f64()
                    );
                    return Ok(());
                }
                Err(TcpAttemptEnd::Registered { parked_for, consumed: false, err }) => {
                    eprintln!(
                        "ct-agent: parked TLS-TCP registration at {addr} ended after {:.1}s without a \
                         Client ({err}); re-registering (CADS-Tunnel#799)",
                        parked_for.as_secs_f64()
                    );
                    crate::status::note_reconnect();
                    parked_ended = Some(parked_for);
                    break;
                }
                Err(TcpAttemptEnd::NotRegistered(e)) => {
                    eprintln!("ct-agent: TLS-TCP rung {addr} failed: {e}; trying next rung");
                    last_err = Some(e);
                }
            }
        }
        if served {
            continue;
        }
        if let Some(parked_for) = parked_ended {
            if parked_for >= SHORT_REGISTRATION {
                // A registration that held: the edge reaping it (or the path
                // dropping it) after that long is routine, not a fault.
                backoff.reset();
                short_lived = 0;
                continue;
            }
            short_lived += 1;
            if short_lived < SHORT_REGISTRATION_STRIKES {
                tokio::time::sleep(SHORT_REGISTRATION_PAUSE).await;
                continue;
            }
            // Registrations keep dying within seconds of being accepted: the
            // edge is accepting and then dropping us. Pace like a failure (the
            // backoff keeps growing until one registration holds), but say what
            // is actually happening rather than "registration failed".
            let msg = format!(
                "TLS-TCP registrations keep ending within {}s of being accepted ({short_lived} in a row)",
                SHORT_REGISTRATION.as_secs()
            );
            eprintln!("ct-agent: {msg}; backing off (CADS-Tunnel#799)");
            crate::status::set_last_error(msg);
            match backoff.next_delay_jittered(rand::random::<f64>()) {
                Some(d) => tokio::time::sleep(d).await,
                None => return Err("ct-agent: gave up reconnecting over the TLS-TCP fallback".into()),
            }
            continue;
        }
        let e = last_err
            .map(|e| e.to_string())
            .unwrap_or_else(|| "no TCP rung configured".to_string());
        eprintln!("ct-agent: all TLS-TCP rungs failed ({e}); will reconnect");
        // ct-agent#178: with a pool larger than one, another worker may still be
        // parked and registered, so `registered` is left alone here -- the pool's
        // end (`fallback_exhausted`) is what clears it.
        crate::status::set_last_error(format!("all TLS-TCP rungs failed: {e}"));
        crate::events::emit(
            crate::events::REGISTRATION_FAILED,
            serde_json::json!({ "error": format!("all TLS-TCP rungs failed: {e}") }),
        );
        crate::status::note_reconnect();
        match backoff.next_delay_jittered(rand::random::<f64>()) {
            Some(d) => tokio::time::sleep(d).await,
            None => return Err("ct-agent: gave up reconnecting over the TLS-TCP fallback".into()),
        }
    }
}

/// scimbe/ct-agent#524: [`crate::agent_key::register_tunnel_stream_proven`] over a fallback
/// connection, signing over THIS connection's TLS exporter value.
async fn tcp_register_proven(
    stream: &mut tokio_rustls::client::TlsStream<tokio::net::TcpStream>,
    token: &RoutingToken,
    role: u8,
    host: Option<&str>,
    key: &crate::agent_key::LoadedKey,
) -> Result<(), BoxError> {
    let channel = crate::agent_key::tcp_channel_binding(stream)?;
    crate::agent_key::register_tunnel_stream_proven(stream, token, role, host, key, &channel).await
}

/// Connect over TLS-TCP to `target`, register the tunnel over the stream, and
/// serve one Client's Noise tunnel over it — the single-shot body of the
/// TCP-fallback reconnect loop (issue #5 / P1.2b), one rung of the #46 ladder.
///
/// #45 slice 3: `revocation` is this worker's feed into the revocation view --
/// an accepted registration (any role) clears it, the Edge's typed `NO` to the
/// final `'A'` counts as an AMBIGUOUS refusal (on this path the same bytes also
/// mean "#410 sub-cap full"), and every other failure is transient.
///
/// CADS-Tunnel#799: failures before and after the edge accepted the
/// registration are told apart in the error (see [`TcpAttemptEnd`]), and the
/// STOP byte that ends the ping phase fires `consumed` so the pool re-parks.
async fn tcp_connect_register_serve(
    ctx: &FallbackCtx,
    target: SocketAddr,
    revocation: &mut RevocationTracker,
    consumed: &ConsumedSignal,
) -> Result<TcpServed, TcpAttemptEnd> {
    let FallbackCtx { config, edge_cert, token, origin_keys, gate, terminator, metrics, proof_gate, .. } = ctx;
    let terminator = terminator.clone();
    let mut stream = tcp_tls_connect(target, edge_cert.clone()).await?;
    // Browser Plane over the TCP fallback (#41 FB3): register+bind the public
    // hostname in one 'B' frame, then raw-forward the relayed browser stream to
    // the Origin verbatim — the browser's TLS terminates AT the Origin, so this
    // agent never speaks Noise. Mirrors the QUIC browser path in serve_quic_connection.
    if config.browser_forward {
        if let Some(host) = &config.hostname {
            // Prefer the ping-capable 'L' registration for exactly the reason 'K'
            // exists on the Noise path (see the comment below): a parked fallback
            // connection carrying no payload is silently dropped by middleboxes that
            // ignore ACK-only keepalive segments. Browser-Plane agents were left out
            // of that fix -- 'K' only ever covered the Noise path, so a
            // `CT_AGENT_MODE=browser` agent kept flapping no matter which release it
            // ran. Measured on the live deployment this was found on: a parked
            // connection dies after ~10-15s idle (5s request spacing -> 4/4 OK, 20s
            // spacing -> 1/4), which for sporadic real-user traffic means most
            // requests fail.
            //
            // Same fallback shape as 'K': a pre-'L' Edge treats the unknown role byte
            // as a hard protocol error and drops the connection without an ack, so any
            // failure means redialing and registering plain 'B' on a fresh stream.
            //
            // #528 adds one more rung ABOVE 'L', opt-in via CT_AGENT_FRAMED_FALLBACK:
            // 'F' is 'L' plus a framed relay phase, which is the only way to keep the
            // connection alive during an in-flight request whose Origin is silent (an
            // LLM cold model load) -- 'L' stops framing the moment a request is
            // delivered. The rungs degrade one at a time, each on a fresh connection:
            // 'F' -> 'L' -> 'B'.
            let mut framed = false;
            // The framed relay cannot terminate TLS (see below), so with a terminator it would hand
            // the client's TLS -- and, past #214, an unauthenticated stream -- to the Origin raw.
            if config.framed_fallback && terminator.is_some() {
                static WARNED: std::sync::Once = std::sync::Once::new();
                WARNED.call_once(|| {
                    eprintln!(
                        "ct-agent: CT_AGENT_FRAMED_FALLBACK is ignored with CT_AGENT_ORIGIN_TLS=terminate; \
                         registering the raw fallback so the terminator applies"
                    )
                });
            }
            if config.framed_fallback && terminator.is_none() {
                match register_tunnel_stream_browser_framed_capable(&mut stream, token, host).await {
                    Ok(()) => framed = true,
                    Err(e) => {
                        eprintln!(
                            "ct-agent: framed browser ('F') registration at {target} failed ({e}); \
                             falling back to 'L' on a fresh connection"
                        );
                        stream = tcp_tls_connect(target, edge_cert.clone()).await?;
                    }
                }
            }
            let mut ping_capable = true;
            // scimbe/ct-agent#524: with a usable agent key, register with the proof first ('P' + 'L');
            // an edge that does not know it closes the connection and the ladder below runs as before.
            let mut proven = false;
            if !framed {
                if let Some(key) = proof_gate.tcp_key(token) {
                    match tcp_register_proven(&mut stream, token, b'L', Some(host), &key).await {
                        Ok(()) => {
                            proof_gate.note_tcp_proof_ok(&key);
                            proven = true;
                        }
                        Err(e) => {
                            proof_gate.note_tcp_proof_failed(&e);
                            stream = tcp_tls_connect(target, edge_cert.clone()).await?;
                        }
                    }
                }
            }
            if !framed && !proven {
                if let Err(e) = register_tunnel_stream_browser_ping_capable(&mut stream, token, host).await {
                    eprintln!(
                        "ct-agent: ping-capable browser ('L') registration at {target} failed ({e}); \
                         falling back to a plain 'B' registration on a fresh connection"
                    );
                    stream = tcp_tls_connect(target, edge_cert.clone()).await?;
                    // #45 slice 3: the final verdict counts, as on the Noise path below.
                    if let Err(e) = register_tunnel_stream_browser(&mut stream, token, host).await {
                        revocation.note(RevocationTracker::classify_failure(&e, false));
                        return Err(TcpAttemptEnd::NotRegistered(e));
                    }
                    ping_capable = false;
                }
            }
            // The edge admits 'B'/'L'/'F' only for a live token (#665), so an
            // accepted browser registration clears the revocation view too.
            revocation.note(RegistrationOutcome::Succeeded);
            let registered_at = Instant::now();
            eprintln!(
                "ct-agent: browser-registered '{host}' over the TLS-TCP fallback (UDP blocked){}, \
                 {}-forwarding to {}",
                match (framed, ping_capable) {
                    (true, _) => ", framed ('F')",
                    (false, true) => ", ping-capable ('L')",
                    (false, false) => "",
                },
                if framed { "framed" } else { "raw" },
                config.origin
            );
            crate::status::set_registered_now();
            crate::events::emit(
                crate::events::REGISTERED,
                serde_json::json!({ "edge": target.to_string(), "transport": "tcp-fallback", "hostname_bound": true }),
            );
            let mut was_consumed = false;
            if framed || ping_capable {
                // Answer the Edge's PINGs until it writes STOP; the stream is then
                // positioned exactly at the first relayed browser byte. Identical
                // contract to the 'K' path -- `await_ping_phase_end` is shared, and
                // 'F' keeps the park phase byte-for-byte ('F' only changes what
                // comes AFTER the STOP byte).
                if let Err(e) = await_ping_phase_end(&mut stream).await {
                    return Err(TcpAttemptEnd::registered(registered_at, false, e));
                }
                consumed.fire();
                was_consumed = true;
            }
            // scimbe/ct-agent#204: the terminator applies to the raw ('L'/'B') relay only.
            // The framed 'F' relay carries the browser bytes inside keepalive frames on
            // this hop, so terminating TLS there needs a frame-to-stream adapter first;
            // until that exists an 'F' registration forwards verbatim, terminator or not.
            let relayed = if framed {
                serve_framed_duplex_to_origin(stream, config.origin.clone()).await
            } else {
                serve_duplex_to_origin(stream, config.origin.clone(), terminator).await
            };
            return match relayed {
                Ok(()) if was_consumed => Ok(TcpServed::Consumed),
                Ok(()) => Ok(TcpServed::Plain),
                Err(e) => Err(TcpAttemptEnd::registered(registered_at, was_consumed, e)),
            };
        }
    }
    // ct-agent#15: prefer the ping-capable 'K' registration, which has the Edge
    // put real payload on this connection while it sits parked waiting for a
    // Client. A bare TCP keepalive is an ACK-only segment that some enterprise
    // firewall/DPI/SASE gateways don't count as activity, so the parked
    // connection still flapped after the 10s/10s keepalive tightening (9b42d9e).
    //
    // Fallback: a pre-'K' Edge doesn't just refuse 'K', it treats an unknown role
    // byte as a hard protocol error and drops the connection WITHOUT any ack — so
    // the failure surfaces here as an EOF reading the ack, not as a "NO". The
    // stream is unusable either way (a 'K'-aware Edge also shuts down after a
    // "NO"), so the retry has to be a fresh connection rather than a second
    // registration on this one. Any 'K' failure therefore falls back to a plain
    // 'A' on a redial: that keeps us compatible with every Edge without having to
    // tell "didn't understand 'K'" apart from "refused this token", at the cost
    // of one extra dial on a registration that was going to fail anyway.
    let mut ping_capable = true;
    // scimbe/ct-agent#524: with a usable agent key, register with the proof first ('P' + 'K'); an
    // edge that does not know it closes the connection and the ladder below runs as before.
    let mut proven = false;
    if let Some(key) = proof_gate.tcp_key(token) {
        match tcp_register_proven(&mut stream, token, b'K', None, &key).await {
            Ok(()) => {
                proof_gate.note_tcp_proof_ok(&key);
                proven = true;
            }
            Err(e) => {
                proof_gate.note_tcp_proof_failed(&e);
                stream = tcp_tls_connect(target, edge_cert.clone()).await?;
            }
        }
    }
    if proven {
        // Registered with the proof: the edge parked it as a ping-capable registration.
    } else if let Err(e) = register_tunnel_stream_ping_capable(&mut stream, token).await {
        eprintln!(
            "ct-agent: ping-capable ('K') registration at {target} failed ({e}); \
             falling back to a plain 'A' registration on a fresh connection"
        );
        stream = tcp_tls_connect(target, edge_cert.clone()).await?;
        // #45 slice 3: only the FINAL verdict of this attempt is counted (the
        // 'K' failure above may just be a pre-'K' edge), and a `NO` here is the
        // ambiguous kind -- see `tcp_connect_register_serve`'s doc.
        if let Err(e) = register_tunnel_stream(&mut stream, token).await {
            revocation.note(RevocationTracker::classify_failure(&e, false));
            return Err(TcpAttemptEnd::NotRegistered(e));
        }
        ping_capable = false;
    }
    revocation.note(RegistrationOutcome::Succeeded);
    let registered_at = Instant::now();
    eprintln!(
        "ct-agent: registered over the TLS-TCP fallback (UDP blocked){}, serving one tunnel to {}{}",
        if ping_capable { ", ping-capable" } else { "" },
        config.origin,
        config.hostname_bind_note()
    );
    crate::status::set_registered_now();
    crate::events::emit(
        crate::events::REGISTERED,
        // CADS-Tunnel#795: the Noise 'K'/'A' frames carry the token only -- never a hostname.
        serde_json::json!({ "edge": target.to_string(), "transport": "tcp-fallback", "hostname_bound": false }),
    );
    // Answer the Edge's parked-connection PINGs until it signals STOP. Returns
    // with the stream byte-exactly at the first relayed byte, so the Noise
    // handshake below sees an untouched stream.
    let mut was_consumed = false;
    let stream = if ping_capable {
        if let Err(e) = await_ping_phase_end(&mut stream).await {
            return Err(TcpAttemptEnd::registered(registered_at, false, e));
        }
        consumed.fire();
        was_consumed = true;
        Prefixed::new(Vec::new(), stream)
    } else {
        // 'A' parks with no ping phase: the park ends when the Edge relays the Client's first
        // bytes. Wait for them HERE, so a parked registration that dies idle (a middlebox drop,
        // an Edge restart) ends the attempt without counting as a failed tunnel -- the Noise
        // handshake, and with it the tunnel metrics, starts only once a Client is there.
        match await_first_relayed_bytes(&mut stream).await {
            Ok(first) => Prefixed::new(first, stream),
            Err(e) => return Err(TcpAttemptEnd::registered(registered_at, false, e)),
        }
    };
    let (recv, send) = split(stream);
    let origin = config.origin.clone();
    let served = match config.origin_proto {
        OriginProto::Tcp => {
            serve_noise_stream(send, recv, origin, origin_keys, Arc::clone(metrics), gate).await
        }
        OriginProto::Udp => serve_noise_udp(send, recv, origin, origin_keys).await,
    };
    match served {
        Ok(()) if was_consumed => Ok(TcpServed::Consumed),
        Ok(()) => Ok(TcpServed::Plain),
        Err(e) => Err(TcpAttemptEnd::registered(registered_at, was_consumed, e)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::transport::dial_quic;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    #[tokio::test]
    async fn read_frame_into_reuses_one_buffer_across_frames() {
        // Two frames back to back on one reader: a 3-byte body, then a 5-byte one.
        let wire: Vec<u8> = [&[0u8, 3][..], b"abc", &[0u8, 5][..], b"hello"].concat();
        let mut reader = wire.as_slice();
        let mut buf = Vec::with_capacity(65535);
        let cap_before = buf.capacity();

        let n = read_frame_into(&mut reader, &mut buf).await.unwrap();
        assert_eq!(n, 3);
        assert_eq!(&buf[..], b"abc");

        let n = read_frame_into(&mut reader, &mut buf).await.unwrap();
        assert_eq!(n, 5);
        assert_eq!(&buf[..], b"hello", "the second frame replaces the first, nothing leaks over");
        assert!(buf.capacity() >= cap_before, "the buffer is reused, never shrunk, across frames");

        // Reader exhausted: the next read is an error, not a phantom empty frame.
        assert!(read_frame_into(&mut reader, &mut buf).await.is_err());
        // `read_frame` is the same decoder with an owned result.
        let mut reader = wire.as_slice();
        assert_eq!(read_frame(&mut reader).await.unwrap(), b"abc");
        assert_eq!(read_frame(&mut reader).await.unwrap(), b"hello");
    }

    #[test]
    fn parse_reconnect_max_attempts_maps_zero_to_unbounded() {
        // #36: unset/garbage keeps the default; an explicit 0 means retry forever
        // (so the public-demo agent rejoins a redeployed edge instead of exiting).
        assert_eq!(parse_reconnect_max_attempts(None), RECONNECT_MAX_ATTEMPTS);
        assert_eq!(parse_reconnect_max_attempts(Some("not-a-number".into())), RECONNECT_MAX_ATTEMPTS);
        assert_eq!(parse_reconnect_max_attempts(Some("0".into())), u32::MAX, "0 -> retry forever");
        assert_eq!(parse_reconnect_max_attempts(Some(" 7 ".into())), 7);
    }

    #[test]
    fn reprobe_policy_stretches_and_demands_confirmation_after_quic_flaps_799() {
        // CADS-Tunnel#799: with no flap the pool probes every 30 s and trusts the
        // first answer (today's behavior). Each short-lived QUIC session doubles
        // the interval (capped at 8 min) and, once QUIC has flapped at all, two
        // consecutive answers are needed before the parked TCP slots are given up.
        let p0 = reprobe_policy_after(0);
        assert_eq!(p0, ReprobePolicy { interval: QUIC_REPROBE_INTERVAL, confirmations: 1 });
        assert_eq!(reprobe_policy_after(1).interval, QUIC_REPROBE_INTERVAL * 2);
        assert_eq!(reprobe_policy_after(1).confirmations, 2);
        assert_eq!(reprobe_policy_after(3).interval, QUIC_REPROBE_INTERVAL * 8);
        assert_eq!(reprobe_policy_after(4).interval, Duration::from_secs(480), "8 min cap");
        assert_eq!(reprobe_policy_after(40).interval, Duration::from_secs(480), "stays capped");
        assert_eq!(reprobe_policy_after(u32::MAX).confirmations, 2);

        // The counter: a session under the stability bar is one more flap; one
        // over it proves the path and clears everything.
        assert_eq!(next_quic_flaps(0, Duration::from_secs(5)), 1);
        assert_eq!(next_quic_flaps(1, Duration::from_secs(119)), 2);
        assert_eq!(next_quic_flaps(2, QUIC_STABLE_AFTER), 0, "a stable session resets");
        assert_eq!(next_quic_flaps(u32::MAX, Duration::ZERO), u32::MAX, "saturates");
    }

    #[test]
    fn unset_or_unparsable_reconnect_bounds_keep_todays_timing() {
        // The knob must be invisible to everyone who doesn't set it: a typo'd or
        // empty value falls back to the shipped defaults rather than inventing a
        // third timing that nobody chose.
        for raw in [None, Some("".into()), Some("   ".into()), Some("soon".into()), Some("-1".into())] {
            assert_eq!(
                parse_reconnect_backoff_bounds(raw.clone(), raw),
                (RECONNECT_BASE, RECONNECT_MAX),
                "unset/garbage must keep the defaults"
            );
        }
        assert_eq!(RECONNECT_BASE, Duration::from_millis(500));
        assert_eq!(RECONNECT_MAX, Duration::from_secs(30));
    }

    #[test]
    fn configured_reconnect_bounds_are_taken_as_milliseconds() {
        assert_eq!(
            parse_reconnect_backoff_bounds(Some("150".into()), Some("5000".into())),
            (Duration::from_millis(150), Duration::from_secs(5))
        );
        // Each side falls back independently, so an operator can shorten the first
        // retry without also restating the cap.
        assert_eq!(
            parse_reconnect_backoff_bounds(Some(" 200 ".into()), None),
            (Duration::from_millis(200), RECONNECT_MAX)
        );
        assert_eq!(
            parse_reconnect_backoff_bounds(None, Some("10000".into())),
            (RECONNECT_BASE, Duration::from_secs(10))
        );
    }

    #[test]
    fn a_base_below_the_floor_is_clamped_up_to_protect_the_edge() {
        // Thundering herd (#231/#250 reasoning): agents that lost the same edge
        // re-dial together, so a sub-100ms first retry hits the edge hardest while
        // it is least able to answer. Too-eager settings degrade to "fast", they
        // don't fail the agent's start.
        assert_eq!(
            parse_reconnect_backoff_bounds(Some("50".into()), None).0,
            RECONNECT_BASE_FLOOR
        );
        assert_eq!(parse_reconnect_backoff_bounds(Some("0".into()), None).0, RECONNECT_BASE_FLOOR);
        assert_eq!(RECONNECT_BASE_FLOOR, Duration::from_millis(100));
        // At and above the floor the operator's value stands unchanged.
        assert_eq!(
            parse_reconnect_backoff_bounds(Some("100".into()), None).0,
            Duration::from_millis(100)
        );
    }

    #[test]
    fn a_max_below_the_base_is_clamped_up_so_the_backoff_is_never_inverted() {
        // A cap under the first delay would make `max` shrink the very delay it is
        // supposed to bound. Clamping degenerates to a constant delay instead.
        let (base, max) = parse_reconnect_backoff_bounds(Some("2000".into()), Some("500".into()));
        assert_eq!((base, max), (Duration::from_millis(2000), Duration::from_millis(2000)));
        // Also when the base only reaches its value via the floor.
        let (base, max) = parse_reconnect_backoff_bounds(Some("10".into()), Some("20".into()));
        assert_eq!((base, max), (RECONNECT_BASE_FLOOR, RECONNECT_BASE_FLOOR));
        // And when a lowered cap meets the default base.
        let (base, max) = parse_reconnect_backoff_bounds(None, Some("100".into()));
        assert_eq!((base, max), (RECONNECT_BASE, RECONNECT_BASE));
    }

    #[test]
    fn clamped_bounds_still_drive_a_monotonic_capped_backoff() {
        // The clamping must hand `Backoff` a usable pair: delays never decrease and
        // never exceed the cap, whichever rule did the clamping.
        for (base_raw, max_raw) in [
            (Some("50".into()), Some("400".into())),   // base floored
            (Some("2000".into()), Some("500".into())), // max raised to base
            (Some("150".into()), Some("5000".into())), // both as configured
        ] {
            let (base, max) = parse_reconnect_backoff_bounds(base_raw, max_raw);
            assert!(base >= RECONNECT_BASE_FLOOR && max >= base);
            let mut b = Backoff::new(base, max, 12);
            let mut prev = Duration::ZERO;
            while let Some(d) = b.next_delay() {
                assert!(d >= prev, "backoff went backwards: {prev:?} -> {d:?}");
                assert!(d >= base && d <= max, "delay {d:?} outside [{base:?}, {max:?}]");
                prev = d;
            }
            assert_eq!(prev, max, "a long enough outage must reach the cap");
        }
    }

    #[test]
    fn the_default_reconnect_budget_is_unbounded_so_an_agent_never_exits_on_a_long_outage() {
        // Real production outage (2026-08-13): with the previous default of 10, an
        // onboarded agent burned its whole budget in ~2 minutes of backoff
        // (0.5+1+2+4+8+16+30+30+30+30 = 151.5s) during an edge redeploy that took
        // longer than that, exited, and stayed dead for hours -- the edge answered
        // `no agent tunnel for token` for every request until a human restarted it.
        // An onboarded agent IS the tunnel: exiting is a permanent outage, not a
        // failover, and it can't even self-heal under a supervisor because the join
        // token is single-use. So the DEFAULT specifically must be unbounded.
        assert_eq!(
            parse_reconnect_max_attempts(None),
            u32::MAX,
            "an agent with no explicit budget must retry forever, never exit"
        );

        // Prove the claim behind the regression: the old default really did cap out
        // in ~2 minutes, i.e. it could not survive an ordinary redeploy.
        let mut b = Backoff::new(RECONNECT_BASE, RECONNECT_MAX, 10);
        let mut total = Duration::ZERO;
        let mut handed_out = 0;
        while let Some(d) = b.next_delay() {
            total += d;
            handed_out += 1;
        }
        assert_eq!(handed_out, 10, "the old default handed out exactly 10 delays");
        assert!(
            total < Duration::from_secs(180),
            "the old 10-attempt default exhausted in {total:?} -- under 3 minutes, \
             which is shorter than a routine edge rebuild+restart"
        );

        // An explicitly-configured finite budget still works, for short-lived or
        // scripted runs that genuinely want to fail fast.
        assert_eq!(parse_reconnect_max_attempts(Some("3".into())), 3);
    }

    /// #502: a mock edge whose 'H' arm answers a fixed sequence of acks over
    /// successive bi-streams — drives the refuse-then-accept race a freshly
    /// onboarded agent loses against the control plane's authorize-host call.
    async fn mock_edge_ack_sequence(
        acks: &'static [&'static [u8]],
    ) -> (SocketAddr, rustls::pki_types::CertificateDer<'static>, tokio::task::JoinHandle<u32>) {
        let (server, cert) = ct_edge::transport::build_server_endpoint_with_cert().expect("edge");
        let addr = server.local_addr().expect("addr");
        let h = tokio::spawn(async move {
            let conn = server.accept().await.unwrap().await.unwrap();
            let mut served = 0u32;
            for ack in acks {
                let Ok((mut send, mut recv)) = conn.accept_bi().await else { break };
                let _ = recv.read_to_end(8192).await.unwrap();
                send.write_all(ack).await.unwrap();
                send.finish().unwrap();
                served += 1;
            }
            conn.closed().await;
            served
        });
        (addr, cert, h)
    }

    /// #502 acceptance: a bind the edge first refuses (authorize-host not yet
    /// landed) is retried and establishes once the edge accepts — the agent no
    /// longer serves hostname-less until a process restart.
    #[tokio::test]
    async fn hostname_bind_retries_a_transient_rejection_until_it_lands() {
        let (addr, cert, edge) = mock_edge_ack_sequence(&[b"NO", b"OK"]).await;
        let conn = dial_quic(addr, cert).await.expect("dial");
        let backoff = Backoff::new(Duration::from_millis(20), Duration::from_millis(40), 5);
        bind_hostname_with_retry(
            &conn,
            &RoutingToken([9u8; 32]),
            "retry.example.test",
            backoff,
            Duration::from_millis(20),
        )
        .await;
        conn.close(0u32.into(), b"done");
        assert_eq!(edge.await.unwrap(), 2, "exactly one refused bind + one accepted retry");
    }

    /// CADS-Tunnel#1187 (2): the bind never gives up while the connection
    /// lives -- after the fast budget it keeps retrying at the capped slow
    /// interval, so a refusal fixed later on the control plane (token drift)
    /// heals without a restart. Before, the agent stopped after the budget and
    /// sat registered but unbound for hours.
    #[tokio::test]
    async fn hostname_bind_keeps_retrying_past_the_budget_at_the_slow_cap() {
        let (addr, cert, edge) =
            mock_edge_ack_sequence(&[b"NO", b"NO", b"NO", b"NO", b"NO", b"OK"]).await;
        let conn = dial_quic(addr, cert).await.expect("dial");
        let backoff = Backoff::new(Duration::from_millis(10), Duration::from_millis(20), 2);
        let bound = tokio::time::timeout(
            Duration::from_secs(10),
            bind_hostname_with_retry(
                &conn,
                &RoutingToken([9u8; 32]),
                "drift.example.test",
                backoff,
                Duration::from_millis(15),
            ),
        )
        .await;
        conn.close(0u32.into(), b"done");
        assert!(bound.is_ok(), "the bind returned once the edge accepted");
        assert_eq!(edge.await.unwrap(), 6, "initial attempt + 2 budgeted + 3 slow retries");
    }

    /// CADS-Tunnel#1187 (2): the endless retry still ends with the connection.
    #[tokio::test]
    async fn hostname_bind_stops_retrying_once_the_connection_is_gone() {
        let (addr, cert, _edge) = mock_edge_ack_sequence(&[b"NO", b"NO", b"NO"]).await;
        let conn = dial_quic(addr, cert).await.expect("dial");
        let backoff = Backoff::new(Duration::from_millis(10), Duration::from_millis(20), 1);
        let closer = conn.clone();
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(100)).await;
            closer.close(0u32.into(), b"gone");
        });
        let ended = tokio::time::timeout(
            Duration::from_secs(10),
            bind_hostname_with_retry(
                &conn,
                &RoutingToken([9u8; 32]),
                "gone.example.test",
                backoff,
                Duration::from_millis(20),
            ),
        )
        .await;
        assert!(ended.is_ok(), "the retry loop ends when the connection closes");
    }

    /// issue #3 acceptance: with UDP blocked, the agent registers over the TLS-TCP
    /// fallback and a Client completes a full Noise round-trip through the edge to
    /// the origin — the cross-host tunnel works without QUIC/UDP.
    #[tokio::test]
    async fn tcp_fallback_agent_serves_a_noise_round_trip_end_to_end() {
        use ct_common::noise::generate_static_keypair;
        use ct_common::pow::Challenge;
        use ct_common::{Capability, OriginIdentity};
        use ct_edge::pki::{build_dual_edge_from_ca, Ca};
        use ct_edge::serve::serve_tcp_connection;
        use ct_edge::state::EdgeState;
        use quinn::Connection;
        use std::net::Ipv4Addr;

        // Real dual edge (TCP + QUIC); we exercise only the TCP fallback side.
        let ca = Ca::new("e2e-ca").unwrap();
        let (_ep, tcp_listener, acceptor, ca_root) = build_dual_edge_from_ca(
            &ca,
            (Ipv4Addr::LOCALHOST, 0).into(),
            (Ipv4Addr::LOCALHOST, 0).into(),
            vec!["localhost".to_string()],
        )
        .await
        .unwrap();
        let tcp_addr = tcp_listener.local_addr().unwrap();
        let token = RoutingToken([0x33; 32]);
        let state = Arc::new(EdgeState::<Connection>::new());
        let challenge = Challenge { nonce: [0u8; 16], difficulty: 0 };

        // Edge: accept each TCP connection and serve it ('A' parks, 'C' delivers).
        //
        // ct-agent#15: this is the REAL pinned ct-edge, which predates role 'K'
        // and rejects an unknown role byte by erroring out and dropping the
        // connection with no ack. That makes this test a genuine end-to-end proof
        // of the legacy-Edge fallback: the Agent's 'K' attempt gets dropped
        // ack-less, it redials and registers with plain 'A', and the tunnel works
        // exactly as before. Accept in an unbounded loop rather than a fixed count
        // so the extra probe dial isn't a brittle magic number.
        let state_e = state.clone();
        let edge = tokio::spawn(async move {
            loop {
                let (tcp, peer) = tcp_listener.accept().await.unwrap();
                let (acc, st, ch) = (acceptor.clone(), state_e.clone(), challenge.clone());
                tokio::spawn(async move {
                    if let Ok(tls) = acc.accept(tcp).await {
                        // The trailing None is ct-edge's per-connection cap (no cap in this
                        // test); peer.ip() (#603) is the real accept()-time address.
                        let _ = serve_tcp_connection(tls, &st, &ch, None, peer.ip()).await;
                    }
                });
            }
        });

        // Origin: a streaming TCP echo (copy) — echoes bytes as they arrive, so
        // the round-trip does not depend on a half-close propagating through the
        // relay chain (matches the known-good TCP-fallback harness).
        let origin_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let origin_addr = origin_listener.local_addr().unwrap();
        tokio::spawn(async move {
            let (mut s, _) = origin_listener.accept().await.unwrap();
            let (mut r, mut w) = s.split();
            let _ = tokio::io::copy(&mut r, &mut w).await;
            let _ = w.shutdown().await;
        });

        // The agent holds the origin private key; the Capability pins its public.
        let origin_kp = generate_static_keypair();
        let cap = Capability {
            token: token.clone(),
            origin: OriginIdentity(origin_kp.public),
            edge_addr: tcp_addr.to_string(),
        };

        // Agent: run the TCP fallback (connect + register + serve one tunnel).
        // Pool size 1: the real edge parks one registration per token, and a
        // larger pool would just have the Agent's own workers supersede each
        // other's park slot before the Client arrives.
        let mut cfg = AgentConfig::parse(&tcp_addr.to_string(), &origin_addr.to_string()).unwrap();
        cfg.tcp_fallback_pool_size = 1;
        let ca_root_a = ca_root.clone();
        let a_token = token.clone();
        let agent = tokio::spawn(async move {
            let (gate, _) = local_auth::LocalAuthGate::from_env(None, |_| None).unwrap();
            let _ = run_agent_tcp_fallback(
                &cfg,
                ca_root_a,
                a_token,
                std::sync::Arc::new(vec![origin_kp.private]),
                std::sync::Arc::new(gate),
            )
            .await;
        });

        // Wait until the agent has registered (parked) at the edge.
        for _ in 0..200 {
            if state.has_tcp_agent(&token) {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert!(state.has_tcp_agent(&token), "agent parked over TLS-TCP");

        // Client: tunnel over TLS-TCP through the edge to the origin, expect echo.
        let client_kp = generate_static_keypair();
        let client_stream = ct_client::transport::tcp_tls_connect(tcp_addr, ca_root)
            .await
            .unwrap();
        let resp = tokio::time::timeout(
            Duration::from_secs(15),
            ct_client::transport::client_tunnel_noise_tcp(
                client_stream,
                &token,
                &cap,
                &client_kp.private,
                b"hello-tcp-fallback",
            ),
        )
        .await
        .expect("round-trip timed out (relay/serve deadlock)")
        .unwrap();
        assert_eq!(
            resp, b"hello-tcp-fallback",
            "cross-host TCP-fallback Noise round-trip succeeds"
        );

        agent.abort();
        edge.abort();
    }

    /// The pool serves with `run_agent`'s metrics, so the scrape sees fallback tunnels.
    #[tokio::test]
    async fn tunnels_served_over_the_fallback_reach_the_agents_metrics() {
        use ct_common::noise::generate_static_keypair;
        use ct_common::pow::Challenge;
        use ct_common::{Capability, OriginIdentity};
        use ct_edge::pki::{build_dual_edge_from_ca, Ca};
        use ct_edge::serve::serve_tcp_connection;
        use ct_edge::state::EdgeState;
        use quinn::Connection;
        use std::net::Ipv4Addr;

        // Real dual edge (TCP + QUIC); we exercise only the TCP fallback side.
        let ca = Ca::new("e2e-ca").unwrap();
        let (_ep, tcp_listener, acceptor, ca_root) = build_dual_edge_from_ca(
            &ca,
            (Ipv4Addr::LOCALHOST, 0).into(),
            (Ipv4Addr::LOCALHOST, 0).into(),
            vec!["localhost".to_string()],
        )
        .await
        .unwrap();
        let tcp_addr = tcp_listener.local_addr().unwrap();
        let token = RoutingToken([0x33; 32]);
        let state = Arc::new(EdgeState::<Connection>::new());
        let challenge = Challenge { nonce: [0u8; 16], difficulty: 0 };

        // Edge: accept each TCP connection and serve it ('A' parks, 'C' delivers).
        //
        // ct-agent#15: this is the REAL pinned ct-edge, which predates role 'K'
        // and rejects an unknown role byte by erroring out and dropping the
        // connection with no ack. That makes this test a genuine end-to-end proof
        // of the legacy-Edge fallback: the Agent's 'K' attempt gets dropped
        // ack-less, it redials and registers with plain 'A', and the tunnel works
        // exactly as before. Accept in an unbounded loop rather than a fixed count
        // so the extra probe dial isn't a brittle magic number.
        let state_e = state.clone();
        let edge = tokio::spawn(async move {
            loop {
                let (tcp, peer) = tcp_listener.accept().await.unwrap();
                let (acc, st, ch) = (acceptor.clone(), state_e.clone(), challenge.clone());
                tokio::spawn(async move {
                    if let Ok(tls) = acc.accept(tcp).await {
                        // The trailing None is ct-edge's per-connection cap (no cap in this
                        // test); peer.ip() (#603) is the real accept()-time address.
                        let _ = serve_tcp_connection(tls, &st, &ch, None, peer.ip()).await;
                    }
                });
            }
        });

        // Origin: a streaming TCP echo (copy) — echoes bytes as they arrive, so
        // the round-trip does not depend on a half-close propagating through the
        // relay chain (matches the known-good TCP-fallback harness).
        let origin_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let origin_addr = origin_listener.local_addr().unwrap();
        tokio::spawn(async move {
            let (mut s, _) = origin_listener.accept().await.unwrap();
            let (mut r, mut w) = s.split();
            let _ = tokio::io::copy(&mut r, &mut w).await;
            let _ = w.shutdown().await;
        });

        // The agent holds the origin private key; the Capability pins its public.
        let origin_kp = generate_static_keypair();
        let cap = Capability {
            token: token.clone(),
            origin: OriginIdentity(origin_kp.public),
            edge_addr: tcp_addr.to_string(),
        };

        // Agent: run the TCP fallback (connect + register + serve one tunnel).
        // Pool size 1: the real edge parks one registration per token, and a
        // larger pool would just have the Agent's own workers supersede each
        // other's park slot before the Client arrives.
        let mut cfg = AgentConfig::parse(&tcp_addr.to_string(), &origin_addr.to_string()).unwrap();
        cfg.tcp_fallback_pool_size = 1;
        let ca_root_a = ca_root.clone();
        let a_token = token.clone();
        let metrics = Arc::new(TunnelMetrics::new());
        let ctx_metrics = Arc::clone(&metrics);
        let agent = tokio::spawn(async move {
            let (gate, _) = local_auth::LocalAuthGate::from_env(None, |_| None).unwrap();
            let mut ctx = FallbackCtx::for_test(
                &cfg,
                ca_root_a,
                a_token,
                std::sync::Arc::new(vec![origin_kp.private]),
                std::sync::Arc::new(gate),
            );
            ctx.metrics = ctx_metrics;
            let _ = run_agent_tcp_fallback_with_ctx(&ctx).await;
        });

        // Wait until the agent has registered (parked) at the edge.
        for _ in 0..200 {
            if state.has_tcp_agent(&token) {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert!(state.has_tcp_agent(&token), "agent parked over TLS-TCP");

        // Client: tunnel over TLS-TCP through the edge to the origin, expect echo.
        let client_kp = generate_static_keypair();
        let client_stream = ct_client::transport::tcp_tls_connect(tcp_addr, ca_root)
            .await
            .unwrap();
        let resp = tokio::time::timeout(
            Duration::from_secs(15),
            ct_client::transport::client_tunnel_noise_tcp(
                client_stream,
                &token,
                &cap,
                &client_kp.private,
                b"hello-tcp-fallback",
            ),
        )
        .await
        .expect("round-trip timed out (relay/serve deadlock)")
        .unwrap();
        assert_eq!(
            resp, b"hello-tcp-fallback",
            "cross-host TCP-fallback Noise round-trip succeeds"
        );

        assert!(metrics.tunnels_opened.get() >= 1, "the fallback tunnel was counted in the shared metrics");
        assert!(metrics.bytes_to_origin.get() > 0, "and its bytes");
        agent.abort();
        edge.abort();
    }

    /// #242 review: on the non-ping 'A' rung the registration parks INSIDE the relay read. A
    /// parked registration that dies with no client ever arriving (superseded by the pool's own
    /// next worker here; a middlebox idle drop in the field) is not a failed tunnel and must not
    /// count as one -- otherwise an idle fallback agent reports a steady failure rate.
    #[tokio::test]
    async fn a_parked_fallback_registration_that_dies_idle_is_not_a_failed_tunnel() {
        use ct_common::noise::generate_static_keypair;
        use ct_common::pow::Challenge;
        use ct_edge::pki::{build_dual_edge_from_ca, Ca};
        use ct_edge::serve::serve_tcp_connection;
        use ct_edge::state::EdgeState;
        use quinn::Connection;
        use std::net::Ipv4Addr;

        let ca = Ca::new("e2e-ca").unwrap();
        let (_ep, tcp_listener, acceptor, ca_root) = build_dual_edge_from_ca(
            &ca,
            (Ipv4Addr::LOCALHOST, 0).into(),
            (Ipv4Addr::LOCALHOST, 0).into(),
            vec!["localhost".to_string()],
        )
        .await
        .unwrap();
        let tcp_addr = tcp_listener.local_addr().unwrap();
        let token = RoutingToken([0x34; 32]);
        let token_probe = token.clone();
        let state = Arc::new(EdgeState::<Connection>::new());
        let challenge = Challenge { nonce: [0u8; 16], difficulty: 0 };
        // The edge's per-connection tasks are kept so the test can drop every parked
        // registration at once -- what a middlebox's idle timeout does in the field.
        let conns: Arc<std::sync::Mutex<Vec<tokio::task::AbortHandle>>> = Arc::default();
        let (state_e, conns_e) = (state.clone(), Arc::clone(&conns));
        let edge = tokio::spawn(async move {
            loop {
                let (tcp, peer) = tcp_listener.accept().await.unwrap();
                let (acc, st, ch) = (acceptor.clone(), state_e.clone(), challenge.clone());
                let task = tokio::spawn(async move {
                    let Ok(mut tls) = acc.accept(tcp).await else { return };
                    // An edge without role 'K' (the rung this is about): drop a 'K' registration
                    // unacknowledged, as a pre-'K' edge does, so the agent falls back to 'A'.
                    let mut role = [0u8; 1];
                    if tls.read_exact(&mut role).await.is_err() || role[0] == b'K' {
                        return;
                    }
                    let _ = serve_tcp_connection(Prefixed::new(role.to_vec(), tls), &st, &ch, None, peer.ip()).await;
                });
                conns_e.lock().unwrap().push(task.abort_handle());
            }
        });

        let origin = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mut cfg = AgentConfig::parse(&tcp_addr.to_string(), &origin.local_addr().unwrap().to_string()).unwrap();
        cfg.tcp_fallback_pool_size = 1;
        let metrics = Arc::new(TunnelMetrics::new());
        let ctx_metrics = Arc::clone(&metrics);
        let agent = tokio::spawn(async move {
            let (gate, _) = local_auth::LocalAuthGate::from_env(None, |_| None).unwrap();
            let mut ctx = FallbackCtx::for_test(
                &cfg,
                ca_root,
                token,
                Arc::new(vec![generate_static_keypair().private]),
                Arc::new(gate),
            );
            ctx.metrics = ctx_metrics;
            let _ = run_agent_tcp_fallback_with_ctx(&ctx).await;
        });
        let mut drops = 0;
        for _ in 0..3 {
            for _ in 0..200 {
                if state.has_tcp_agent(&token_probe) {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            assert!(state.has_tcp_agent(&token_probe), "the agent parked a registration");
            for c in conns.lock().unwrap().drain(..) {
                c.abort();
            }
            drops += 1;
            tokio::time::sleep(Duration::from_millis(300)).await;
        }
        agent.abort();
        edge.abort();
        assert_eq!(metrics.tunnels_opened.get(), 0, "no client ever came");
        assert_eq!(metrics.tunnels_failed.get(), 0, "and no tunnel failed: {drops} parks died idle");
    }

    /// #242 review: the struct literal in `run_agent` is the only thing that makes the fallback
    /// pool count on the metrics the scrape serves. Prove it end to end: `run_agent` on the TLS-TCP
    /// fallback, one tunnel through the real edge, then `/metrics` over the agent's own listener.
    #[tokio::test]
    async fn run_agents_metrics_listener_sees_tunnels_served_over_the_fallback() {
        use ct_common::noise::generate_static_keypair;
        use ct_common::pow::Challenge;
        use ct_common::{Capability, OriginIdentity};
        use ct_edge::pki::{build_dual_edge_from_ca, Ca};
        use ct_edge::serve::serve_tcp_connection;
        use ct_edge::state::EdgeState;
        use quinn::Connection;
        use std::net::Ipv4Addr;

        let ca = Ca::new("e2e-ca").unwrap();
        let (_ep, tcp_listener, acceptor, ca_root) = build_dual_edge_from_ca(
            &ca,
            (Ipv4Addr::LOCALHOST, 0).into(),
            (Ipv4Addr::LOCALHOST, 0).into(),
            vec!["localhost".to_string()],
        )
        .await
        .unwrap();
        let tcp_addr = tcp_listener.local_addr().unwrap();
        let token = RoutingToken([0x35; 32]);
        let state = Arc::new(EdgeState::<Connection>::new());
        let challenge = Challenge { nonce: [0u8; 16], difficulty: 0 };
        let state_e = state.clone();
        let edge = tokio::spawn(async move {
            loop {
                let (tcp, peer) = tcp_listener.accept().await.unwrap();
                let (acc, st, ch) = (acceptor.clone(), state_e.clone(), challenge.clone());
                tokio::spawn(async move {
                    if let Ok(tls) = acc.accept(tcp).await {
                        let _ = serve_tcp_connection(tls, &st, &ch, None, peer.ip()).await;
                    }
                });
            }
        });
        let origin_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let origin_addr = origin_listener.local_addr().unwrap();
        tokio::spawn(async move {
            let (mut s, _) = origin_listener.accept().await.unwrap();
            let (mut r, mut w) = s.split();
            let _ = tokio::io::copy(&mut r, &mut w).await;
            let _ = w.shutdown().await;
        });

        let origin_kp = generate_static_keypair();
        let cap = Capability {
            token: token.clone(),
            origin: OriginIdentity(origin_kp.public),
            edge_addr: tcp_addr.to_string(),
        };
        let metrics_addr = {
            let probe = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            probe.local_addr().unwrap()
        };
        let mut cfg = AgentConfig::parse(&tcp_addr.to_string(), &origin_addr.to_string()).unwrap();
        cfg.register_tcp_only = true;
        cfg.tcp_fallback_pool_size = 1;
        cfg.metrics_listen = Some(metrics_addr);
        let (a_root, a_token) = (ca_root.clone(), token.clone());
        let agent = tokio::spawn(async move {
            let (gate, _) = local_auth::LocalAuthGate::from_env(None, |_| None).unwrap();
            let _ = run_agent(&cfg, a_root, a_token, Arc::new(vec![origin_kp.private]), Arc::new(gate), None).await;
        });
        for _ in 0..500 {
            if state.has_tcp_agent(&token) {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert!(state.has_tcp_agent(&token), "agent parked over TLS-TCP");

        let client_stream = ct_client::transport::tcp_tls_connect(tcp_addr, ca_root).await.unwrap();
        let resp = tokio::time::timeout(
            Duration::from_secs(15),
            ct_client::transport::client_tunnel_noise_tcp(
                client_stream,
                &token,
                &cap,
                &generate_static_keypair().private,
                b"scrape-me",
            ),
        )
        .await
        .expect("round-trip timed out")
        .unwrap();
        assert_eq!(resp, b"scrape-me");

        let mut body = String::new();
        for _ in 0..50 {
            if let Ok(mut sock) = tokio::net::TcpStream::connect(metrics_addr).await {
                sock.write_all(b"GET /metrics HTTP/1.0\r\nHost: 127.0.0.1\r\n\r\n").await.unwrap();
                body.clear();
                let _ = sock.read_to_string(&mut body).await;
                if body.contains("ct_tunnels_opened_total 1") {
                    break;
                }
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        agent.abort();
        edge.abort();
        assert!(body.contains("ct_tunnels_opened_total 1"), "the scrape sees the fallback tunnel: {body:.400}");
    }

    /// A `CT_AGENT_ORIGIN_PROTO=udp` agent on the TLS-TCP fallback must bridge
    /// datagrams to its UDP origin, as the QUIC path does.
    #[tokio::test]
    async fn tcp_fallback_agent_serves_a_udp_origin_end_to_end() {
        use ct_common::noise::generate_static_keypair;
        use ct_common::pow::Challenge;
        use ct_common::{Capability, OriginIdentity};
        use ct_edge::pki::{build_dual_edge_from_ca, Ca};
        use ct_edge::serve::serve_tcp_connection;
        use ct_edge::state::EdgeState;
        use quinn::Connection;
        use std::net::Ipv4Addr;

        // Real dual edge (TCP + QUIC); we exercise only the TCP fallback side.
        let ca = Ca::new("e2e-ca").unwrap();
        let (_ep, tcp_listener, acceptor, ca_root) = build_dual_edge_from_ca(
            &ca,
            (Ipv4Addr::LOCALHOST, 0).into(),
            (Ipv4Addr::LOCALHOST, 0).into(),
            vec!["localhost".to_string()],
        )
        .await
        .unwrap();
        let tcp_addr = tcp_listener.local_addr().unwrap();
        let token = RoutingToken([0x33; 32]);
        let state = Arc::new(EdgeState::<Connection>::new());
        let challenge = Challenge { nonce: [0u8; 16], difficulty: 0 };

        // Edge: accept each TCP connection and serve it ('A' parks, 'C' delivers).
        //
        // ct-agent#15: this is the REAL pinned ct-edge, which predates role 'K'
        // and rejects an unknown role byte by erroring out and dropping the
        // connection with no ack. That makes this test a genuine end-to-end proof
        // of the legacy-Edge fallback: the Agent's 'K' attempt gets dropped
        // ack-less, it redials and registers with plain 'A', and the tunnel works
        // exactly as before. Accept in an unbounded loop rather than a fixed count
        // so the extra probe dial isn't a brittle magic number.
        let state_e = state.clone();
        let edge = tokio::spawn(async move {
            loop {
                let (tcp, peer) = tcp_listener.accept().await.unwrap();
                let (acc, st, ch) = (acceptor.clone(), state_e.clone(), challenge.clone());
                tokio::spawn(async move {
                    if let Ok(tls) = acc.accept(tcp).await {
                        // The trailing None is ct-edge's per-connection cap (no cap in this
                        // test); peer.ip() (#603) is the real accept()-time address.
                        let _ = serve_tcp_connection(tls, &st, &ch, None, peer.ip()).await;
                    }
                });
            }
        });

        // Origin: a UDP echo. Before the fix the fallback dialed it over TCP.
        let origin_sock = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let origin_addr = origin_sock.local_addr().unwrap();
        tokio::spawn(async move {
            let mut b = vec![0u8; 2048];
            while let Ok((n, peer)) = origin_sock.recv_from(&mut b).await {
                let _ = origin_sock.send_to(&b[..n], peer).await;
            }
        });

        // The agent holds the origin private key; the Capability pins its public.
        let origin_kp = generate_static_keypair();
        let cap = Capability {
            token: token.clone(),
            origin: OriginIdentity(origin_kp.public),
            edge_addr: tcp_addr.to_string(),
        };

        // Agent: run the TCP fallback (connect + register + serve one tunnel).
        // Pool size 1: the real edge parks one registration per token, and a
        // larger pool would just have the Agent's own workers supersede each
        // other's park slot before the Client arrives.
        let mut cfg = AgentConfig::parse(&tcp_addr.to_string(), &origin_addr.to_string()).unwrap();
        cfg.tcp_fallback_pool_size = 1;
        cfg.origin_proto = OriginProto::Udp;
        let ca_root_a = ca_root.clone();
        let a_token = token.clone();
        let agent = tokio::spawn(async move {
            let (gate, _) = local_auth::LocalAuthGate::from_env(None, |_| None).unwrap();
            let _ = run_agent_tcp_fallback(
                &cfg,
                ca_root_a,
                a_token,
                std::sync::Arc::new(vec![origin_kp.private]),
                std::sync::Arc::new(gate),
            )
            .await;
        });

        // Wait until the agent has registered (parked) at the edge.
        for _ in 0..200 {
            if state.has_tcp_agent(&token) {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert!(state.has_tcp_agent(&token), "agent parked over TLS-TCP");

        // Client: tunnel over TLS-TCP through the edge to the origin, expect echo.
        let client_kp = generate_static_keypair();
        let client_stream = ct_client::transport::tcp_tls_connect(tcp_addr, ca_root)
            .await
            .unwrap();
        let resp = tokio::time::timeout(
            Duration::from_secs(15),
            ct_client::transport::client_tunnel_noise_tcp(
                client_stream,
                &token,
                &cap,
                &client_kp.private,
                b"hello-udp-origin",
            ),
        )
        .await
        .expect("round-trip timed out (relay/serve deadlock)")
        .unwrap();
        assert_eq!(
            resp, b"hello-udp-origin",
            "a UDP origin is served over the TLS-TCP fallback"
        );

        agent.abort();
        edge.abort();
    }
    use tokio::net::TcpListener;

    async fn echo_origin() -> (std::net::SocketAddr, tokio::task::JoinHandle<()>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let handle = tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            let mut buf = [0u8; 64];
            let n = sock.read(&mut buf).await.unwrap();
            sock.write_all(&buf[..n]).await.unwrap();
            sock.shutdown().await.unwrap();
        });
        (addr, handle)
    }

    #[tokio::test]
    async fn agent_relays_quic_stream_to_local_origin() {
        // Local TCP echo origin that closes its write side after echoing.
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let origin_addr = listener.local_addr().unwrap();
        let origin = tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            let mut buf = [0u8; 64];
            let n = sock.read(&mut buf).await.unwrap();
            sock.write_all(&buf[..n]).await.unwrap();
            sock.shutdown().await.unwrap();
        });

        let (server, cert) = ct_edge::transport::build_server_endpoint_with_cert().expect("edge");
        let addr = server.local_addr().expect("addr");

        // "Edge": open a relayed stream to the Agent, send "ping", read the echo.
        let edge = tokio::spawn(async move {
            let conn = server.accept().await.unwrap().await.unwrap();
            let (mut send, mut recv) = conn.open_bi().await.unwrap();
            send.write_all(b"ping").await.unwrap();
            send.finish().unwrap();
            recv.read_to_end(64).await.unwrap()
        });

        // Agent: dial the edge, accept the relayed stream, serve it to origin.
        let conn = dial_quic(addr, cert).await.expect("agent dial");
        let (a_send, a_recv) = conn.accept_bi().await.unwrap();
        serve_stream_to_origin(a_send, a_recv, origin_addr, None)
            .await
            .expect("serve to origin");

        let echoed = edge.await.unwrap();
        assert_eq!(echoed, b"ping", "edge gets the origin's echo through the agent");
        let _ = origin.await;
    }

    #[tokio::test]
    async fn serve_noise_stream_bridges_streaming_to_origin() {
        use ct_common::noise::{
            client_handshake_for, frame, generate_static_keypair, noise_pump, read_frame,
        };
        use ct_common::{Capability, OriginIdentity, RoutingToken};
        use tokio::net::TcpListener;

        let origin_kp = generate_static_keypair();
        let client_kp = generate_static_keypair();
        let cap = Capability {
            token: RoutingToken([0u8; 32]),
            origin: OriginIdentity(origin_kp.public),
            edge_addr: "edge:443".into(),
        };

        // Streaming TCP echo Origin (echoes bytes as they arrive).
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let origin_addr = listener.local_addr().unwrap();
        let origin = tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            let (mut r, mut w) = sock.split();
            let _ = tokio::io::copy(&mut r, &mut w).await;
            let _ = w.shutdown().await;
        });

        let (ini_cipher, agent_cipher) = tokio::io::duplex(64 * 1024);

        // Agent under test: serve_noise_stream over the relayed cipher stream.
        let origin_priv = origin_kp.private;
        let metrics = std::sync::Arc::new(ct_common::metrics::TunnelMetrics::new());
        let mcheck = std::sync::Arc::clone(&metrics);
        let (a_read, a_write) = tokio::io::split(agent_cipher);
        let (gate, _) = local_auth::LocalAuthGate::from_env(None, |_| None).unwrap();
        let agent = tokio::spawn(async move {
            serve_noise_stream(a_write, a_read, origin_addr, &[origin_priv], metrics, &gate).await
        });

        // Initiator: handshake, then pump a 100 KB app stream over the session.
        let (mut i_read, mut i_write) = tokio::io::split(ini_cipher);
        let mut hs = client_handshake_for(&client_kp.private, &cap).unwrap();
        let mut buf = vec![0u8; 65535];
        let mut tmp = vec![0u8; 65535];
        let n = hs.write_message(&[], &mut buf).unwrap();
        i_write.write_all(&frame(&buf[..n])).await.unwrap();
        let m2 = read_frame(&mut i_read).await.unwrap();
        hs.read_message(&m2, &mut tmp).unwrap();
        let ini_t = hs.into_transport_mode().unwrap();

        let (app_local, app_remote) = tokio::io::duplex(1024 * 1024);
        let cipher = tokio::io::join(i_read, i_write);
        let pump = tokio::spawn(noise_pump(ini_t, cipher, app_local));

        let expected: Vec<u8> = (0..100_000u32).map(|i| (i % 251) as u8).collect();
        let (mut app_r, mut app_w) = tokio::io::split(app_remote);
        let payload = expected.clone();
        let writer = tokio::spawn(async move {
            app_w.write_all(&payload).await.unwrap();
            app_w.shutdown().await.unwrap();
        });
        let mut got = Vec::new();
        app_r.read_to_end(&mut got).await.unwrap();

        assert_eq!(got, expected, "100 KB streams through serve_noise_stream to the echo Origin");
        writer.await.unwrap();
        pump.await.unwrap().unwrap();
        agent.await.unwrap().unwrap();
        origin.abort();

        // The serve task recorded the handshake and metered both directions.
        assert_eq!(mcheck.tunnels_opened.get(), 1, "one tunnel opened");
        assert_eq!(mcheck.tunnels_failed.get(), 0, "no failures");
        assert_eq!(mcheck.handshakes.get(), 1, "one handshake observed");
        assert_eq!(mcheck.bytes_to_origin.get(), 100_000, "100 KB forwarded to the origin");
        assert_eq!(mcheck.bytes_to_client.get(), 100_000, "100 KB echoed back to the client");
    }

    /// Shared scaffolding for the local-auth gate integration tests below: a real
    /// Noise handshake over an in-memory duplex, an origin TCP listener that
    /// records whether it was EVER dialed (the key thing a rejected gate must
    /// prevent), and the gate itself under test.
    struct GateTestRig {
        origin_dialed: std::sync::Arc<std::sync::atomic::AtomicBool>,
        transport: snow::TransportState,
        c_read: tokio::io::ReadHalf<tokio::io::DuplexStream>,
        c_write: tokio::io::WriteHalf<tokio::io::DuplexStream>,
        agent_task: tokio::task::JoinHandle<Result<(), BoxError>>,
    }

    async fn setup_gate_test(gate: local_auth::LocalAuthGate) -> GateTestRig {
        use ct_common::noise::{client_handshake_for, generate_static_keypair};
        use ct_common::{Capability, OriginIdentity, RoutingToken};
        use tokio::net::TcpListener;

        let origin_kp = generate_static_keypair();
        let client_kp = generate_static_keypair();
        let cap = Capability {
            token: RoutingToken([0u8; 32]),
            origin: OriginIdentity(origin_kp.public),
            edge_addr: "edge:443".into(),
        };

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let origin_addr = listener.local_addr().unwrap();
        let origin_dialed = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let dialed = std::sync::Arc::clone(&origin_dialed);
        tokio::spawn(async move {
            if let Ok((mut sock, _)) = listener.accept().await {
                dialed.store(true, std::sync::atomic::Ordering::SeqCst);
                let (mut r, mut w) = sock.split();
                let _ = tokio::io::copy(&mut r, &mut w).await;
                let _ = w.shutdown().await;
            }
        });

        let (ini_cipher, agent_cipher) = tokio::io::duplex(64 * 1024);
        let metrics = std::sync::Arc::new(ct_common::metrics::TunnelMetrics::new());
        let (a_read, a_write) = tokio::io::split(agent_cipher);
        let agent_task = tokio::spawn(async move {
            serve_noise_stream(a_write, a_read, origin_addr, &[origin_kp.private], metrics, &gate)
                .await
        });

        let (mut i_read, mut i_write) = tokio::io::split(ini_cipher);
        let mut hs = client_handshake_for(&client_kp.private, &cap).unwrap();
        let mut buf = vec![0u8; 65535];
        let mut tmp = vec![0u8; 65535];
        let n = hs.write_message(&[], &mut buf).unwrap();
        i_write.write_all(&frame(&buf[..n])).await.unwrap();
        let m2 = read_frame(&mut i_read).await.unwrap();
        hs.read_message(&m2, &mut tmp).unwrap();
        let transport = hs.into_transport_mode().unwrap();

        let _ = origin_addr;
        GateTestRig {
            origin_dialed,
            transport,
            c_read: i_read,
            c_write: i_write,
            agent_task,
        }
    }

    fn gate_for_test(mode: &str, username: &str, password: &str) -> local_auth::LocalAuthGate {
        let dir = std::env::temp_dir()
            .join(format!("ct-gate-test-{}-{}", std::process::id(), rand::random::<u64>()));
        std::fs::create_dir_all(&dir).unwrap();
        local_auth::set_credential(&dir, username, password).unwrap();
        let mode = mode.to_string();
        local_auth::LocalAuthGate::from_env(Some(&dir), move |k| {
            (k == "CT_AGENT_LOCAL_AUTH").then(|| mode.clone())
        })
        .unwrap()
        .0
    }

    #[tokio::test]
    async fn local_auth_http_gate_rejects_a_request_with_no_credential_and_never_dials_origin() {
        // Fails against the pre-gate code: without this gate, ANY request reaches
        // the origin regardless of credentials -- this is the exact behavior #A
        // of the security-hardening design exists to change.
        let gate = gate_for_test("http", "agent", "s3cret");
        let mut rig = setup_gate_test(gate).await;

        let mut buf = vec![0u8; 65535];
        let mut tmp = vec![0u8; 65535];
        let req = b"GET / HTTP/1.1\r\nHost: x\r\n\r\n";
        let n = rig.transport.write_message(req, &mut buf).unwrap();
        rig.c_write.write_all(&frame(&buf[..n])).await.unwrap();

        let resp_ct = read_frame(&mut rig.c_read).await.unwrap();
        let n = rig.transport.read_message(&resp_ct, &mut tmp).unwrap();
        let resp = String::from_utf8_lossy(&tmp[..n]);
        assert!(resp.starts_with("HTTP/1.1 401"), "got: {resp}");
        assert!(resp.contains("WWW-Authenticate: Basic"), "got: {resp}");

        let result = rig.agent_task.await.unwrap();
        assert!(result.is_err(), "the gate must fail the connection, not silently drop it");
        assert!(
            !rig.origin_dialed.load(std::sync::atomic::Ordering::SeqCst),
            "origin must NEVER be dialed for a rejected connection"
        );
    }

    #[tokio::test]
    async fn local_auth_http_gate_forwards_the_first_request_after_a_valid_credential() {
        let gate = gate_for_test("http", "agent", "s3cret");
        let mut rig = setup_gate_test(gate).await;

        let creds_b64 = {
            use base64::Engine;
            base64::engine::general_purpose::STANDARD.encode(b"agent:s3cret")
        };
        let req = format!("GET /ok HTTP/1.1\r\nHost: x\r\nAuthorization: Basic {creds_b64}\r\n\r\n");

        let mut buf = vec![0u8; 65535];
        let n = rig.transport.write_message(req.as_bytes(), &mut buf).unwrap();
        rig.c_write.write_all(&frame(&buf[..n])).await.unwrap();
        rig.c_write.shutdown().await.unwrap();

        // The origin echoes back whatever it receives -- proving the exact
        // request (including the Authorization header) reached it, not just
        // that the gate returned "ok".
        let mut tmp = vec![0u8; 65535];
        let mut echoed = Vec::new();
        while let Ok(ct) = read_frame(&mut rig.c_read).await {
            let n = rig.transport.read_message(&ct, &mut tmp).unwrap();
            echoed.extend_from_slice(&tmp[..n]);
        }
        assert_eq!(echoed, req.as_bytes(), "the gated request reached the origin unmodified");
        assert!(
            rig.origin_dialed.load(std::sync::atomic::Ordering::SeqCst),
            "a valid credential must let the origin be dialed"
        );
        rig.agent_task.await.unwrap().expect("gate passed, serving completed cleanly");
    }

    /// F2: a client that writes the request line and the headers in separate Noise messages, or
    /// that spells the scheme `basic`, is judged on the whole head -- it used to get a 401 from
    /// the first message alone. The whole head, in order, reaches the origin.
    #[tokio::test]
    async fn local_auth_http_gate_reads_a_head_in_pieces_and_takes_a_lowercase_scheme() {
        let gate = gate_for_test("http", "agent", "s3cret");
        let mut rig = setup_gate_test(gate).await;
        let creds_b64 = {
            use base64::Engine;
            base64::engine::general_purpose::STANDARD.encode(b"agent:s3cret")
        };
        let pieces = [
            "GET /pieces HTTP/1.1\r\nHost: x\r\n".to_string(),
            format!("Authorization: basic {creds_b64}\r\n"),
            "\r\n".to_string(),
        ];
        let mut buf = vec![0u8; 65535];
        for piece in &pieces {
            let n = rig.transport.write_message(piece.as_bytes(), &mut buf).unwrap();
            rig.c_write.write_all(&frame(&buf[..n])).await.unwrap();
        }
        rig.c_write.shutdown().await.unwrap();
        let mut tmp = vec![0u8; 65535];
        let mut echoed = Vec::new();
        while let Ok(ct) = read_frame(&mut rig.c_read).await {
            let n = rig.transport.read_message(&ct, &mut tmp).unwrap();
            echoed.extend_from_slice(&tmp[..n]);
        }
        assert_eq!(echoed, pieces.concat().as_bytes(), "the whole head reached the origin, in order");
        rig.agent_task.await.unwrap().expect("gate passed");
    }

    /// F2: a head that never ends is cut off at the byte bound and rejected, not buffered.
    #[tokio::test]
    async fn local_auth_http_gate_stops_reading_a_head_that_never_ends_at_the_bound() {
        let gate = gate_for_test("http", "agent", "s3cret");
        let mut rig = setup_gate_test(gate).await;
        let mut buf = vec![0u8; 65535];
        let chunk = format!("GET / HTTP/1.1\r\nX-Pad: {}\r\n", "a".repeat(3000));
        for _ in 0..4 {
            let n = rig.transport.write_message(chunk.as_bytes(), &mut buf).unwrap();
            rig.c_write.write_all(&frame(&buf[..n])).await.unwrap();
        }
        let mut tmp = vec![0u8; 65535];
        let resp_ct = read_frame(&mut rig.c_read).await.unwrap();
        let n = rig.transport.read_message(&resp_ct, &mut tmp).unwrap();
        assert!(String::from_utf8_lossy(&tmp[..n]).starts_with("HTTP/1.1 401"));
        assert!(rig.agent_task.await.unwrap().is_err());
        assert!(!rig.origin_dialed.load(std::sync::atomic::Ordering::SeqCst), "origin never dialed");
    }

    #[tokio::test]
    async fn local_auth_http_gate_redeems_a_share_link_by_url_with_a_302_and_never_dials_origin() {
        // #185: a valid `?ct_link=` answers with a 302 back to the same target
        // minus the parameter, carrying the session cookie -- the connection
        // ends there, cleanly, without the origin ever being dialed.
        let gate = gate_for_test("http", "agent", "s3cret");
        let minted = gate.links().unwrap().mint(std::time::Duration::from_secs(3600), false, "guest").unwrap();
        let mut rig = setup_gate_test(gate).await;

        let req = format!("GET /app?{}={}&x=1 HTTP/1.1\r\nHost: x\r\n\r\n", local_auth::LINK_QUERY_PARAM, minted.token);
        let mut buf = vec![0u8; 65535];
        let mut tmp = vec![0u8; 65535];
        let n = rig.transport.write_message(req.as_bytes(), &mut buf).unwrap();
        rig.c_write.write_all(&frame(&buf[..n])).await.unwrap();

        let resp_ct = read_frame(&mut rig.c_read).await.unwrap();
        let n = rig.transport.read_message(&resp_ct, &mut tmp).unwrap();
        let resp = String::from_utf8_lossy(&tmp[..n]);
        assert!(resp.starts_with("HTTP/1.1 302 Found\r\n"), "got: {resp}");
        assert!(resp.contains("\r\nLocation: /app?x=1\r\n"), "got: {resp}");
        let cookie_prefix = format!("\r\nSet-Cookie: {}=", local_auth::LINK_COOKIE_NAME);
        assert!(resp.contains(&cookie_prefix), "got: {resp}");
        assert!(resp.contains("; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age="), "got: {resp}");
        assert!(!resp.contains(&minted.token), "the cookie is a session secret, never the URL token: {resp}");

        let result = rig.agent_task.await.unwrap();
        assert!(result.is_ok(), "a redeemed link ends the connection cleanly, not as a rejection: {result:?}");
        assert!(
            !rig.origin_dialed.load(std::sync::atomic::Ordering::SeqCst),
            "the 302 is answered by the gate itself; the origin must not be dialed"
        );
    }

    #[tokio::test]
    async fn local_auth_http_gate_accepts_a_share_link_cookie_and_forwards_the_request() {
        let gate = gate_for_test("http", "agent", "s3cret");
        let minted = gate.links().unwrap().mint(std::time::Duration::from_secs(3600), false, "guest").unwrap();
        let session =
            gate.links().unwrap().redeem(&minted.token, local_auth::LinkPresentation::Query).unwrap().session.unwrap();
        let mut rig = setup_gate_test(gate).await;

        let req = format!(
            "GET /ok HTTP/1.1\r\nHost: x\r\nCookie: theme=dark; {}={}\r\n\r\n",
            local_auth::LINK_COOKIE_NAME,
            session
        );
        let mut buf = vec![0u8; 65535];
        let n = rig.transport.write_message(req.as_bytes(), &mut buf).unwrap();
        rig.c_write.write_all(&frame(&buf[..n])).await.unwrap();
        rig.c_write.shutdown().await.unwrap();

        let mut tmp = vec![0u8; 65535];
        let mut echoed = Vec::new();
        while let Ok(ct) = read_frame(&mut rig.c_read).await {
            let n = rig.transport.read_message(&ct, &mut tmp).unwrap();
            echoed.extend_from_slice(&tmp[..n]);
        }
        assert_eq!(echoed, req.as_bytes(), "the cookie-authenticated request reached the origin unmodified");
        assert!(rig.origin_dialed.load(std::sync::atomic::Ordering::SeqCst));
        rig.agent_task.await.unwrap().expect("gate passed, serving completed cleanly");
    }

    #[tokio::test]
    async fn local_auth_http_gate_refuses_an_expired_share_link_with_the_401_challenge() {
        let gate = gate_for_test("http", "agent", "s3cret");
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs();
        // Minted two hours ago with a one-hour TTL: expired an hour ago.
        let stale = gate
            .links()
            .unwrap()
            .mint_at(now - 7200, std::time::Duration::from_secs(3600), false, "stale")
            .unwrap();
        // Its session was opened while the link was still valid.
        let session = gate
            .links()
            .unwrap()
            .redeem_at(now - 7000, &stale.token, local_auth::LinkPresentation::Query)
            .unwrap()
            .session
            .unwrap();
        let mut rig = setup_gate_test(gate).await;

        let req = format!(
            "GET /app HTTP/1.1\r\nHost: x\r\nCookie: {}={}\r\n\r\n",
            local_auth::LINK_COOKIE_NAME,
            session
        );
        let mut buf = vec![0u8; 65535];
        let mut tmp = vec![0u8; 65535];
        let n = rig.transport.write_message(req.as_bytes(), &mut buf).unwrap();
        rig.c_write.write_all(&frame(&buf[..n])).await.unwrap();

        let resp_ct = read_frame(&mut rig.c_read).await.unwrap();
        let n = rig.transport.read_message(&resp_ct, &mut tmp).unwrap();
        let resp = String::from_utf8_lossy(&tmp[..n]);
        assert!(resp.starts_with("HTTP/1.1 401"), "got: {resp}");
        assert!(resp.contains("WWW-Authenticate: Basic"), "got: {resp}");

        let result = rig.agent_task.await.unwrap();
        let err = result.expect_err("an expired link is a rejection").to_string();
        assert!(err.contains("share link rejected (link expired)"), "{err}");
        assert!(!rig.origin_dialed.load(std::sync::atomic::Ordering::SeqCst));
    }

    #[tokio::test]
    async fn local_auth_text_challenge_gate_rejects_the_wrong_password_and_never_dials_origin() {
        let gate = gate_for_test("text", "agent", "hunter2");
        let mut rig = setup_gate_test(gate).await;

        // The prompt arrives first -- read and discard it (this test only checks
        // the reply path), then answer with a wrong password.
        let mut tmp = vec![0u8; 65535];
        let prompt_ct = read_frame(&mut rig.c_read).await.unwrap();
        let n = rig.transport.read_message(&prompt_ct, &mut tmp).unwrap();
        assert_eq!(&tmp[..n], local_auth::TEXT_CHALLENGE_PROMPT);

        let mut buf = vec![0u8; 65535];
        let n = rig.transport.write_message(b"wrong-password", &mut buf).unwrap();
        rig.c_write.write_all(&frame(&buf[..n])).await.unwrap();

        let resp_ct = read_frame(&mut rig.c_read).await.unwrap();
        let n = rig.transport.read_message(&resp_ct, &mut tmp).unwrap();
        assert_eq!(&tmp[..n], local_auth::TEXT_CHALLENGE_DENIED);

        let result = rig.agent_task.await.unwrap();
        assert!(result.is_err());
        assert!(!rig.origin_dialed.load(std::sync::atomic::Ordering::SeqCst));
    }

    #[tokio::test]
    async fn local_auth_text_challenge_gate_passes_the_correct_password_then_streams() {
        let gate = gate_for_test("text", "agent", "hunter2");
        let mut rig = setup_gate_test(gate).await;

        let mut tmp = vec![0u8; 65535];
        let prompt_ct = read_frame(&mut rig.c_read).await.unwrap();
        rig.transport.read_message(&prompt_ct, &mut tmp).unwrap();

        let mut buf = vec![0u8; 65535];
        // A real interactive client sends the typed line INCLUDING the newline
        // -- the gate must strip it before comparing.
        let n = rig.transport.write_message(b"hunter2\n", &mut buf).unwrap();
        rig.c_write.write_all(&frame(&buf[..n])).await.unwrap();

        // Gate passed -- now behaves exactly like the ungated stream: whatever
        // is sent next reaches the origin and echoes back.
        let n = rig.transport.write_message(b"post-auth-payload", &mut buf).unwrap();
        rig.c_write.write_all(&frame(&buf[..n])).await.unwrap();
        rig.c_write.shutdown().await.unwrap();

        let mut echoed = Vec::new();
        while let Ok(ct) = read_frame(&mut rig.c_read).await {
            let n = rig.transport.read_message(&ct, &mut tmp).unwrap();
            echoed.extend_from_slice(&tmp[..n]);
        }
        assert_eq!(echoed, b"post-auth-payload", "no gate bytes leaked into the origin stream");
        assert!(rig.origin_dialed.load(std::sync::atomic::Ordering::SeqCst));
        rig.agent_task.await.unwrap().expect("gate passed, serving completed cleanly");
    }

    #[tokio::test]
    async fn serve_noise_stream_selects_the_pinned_key_from_a_rotation_set() {
        // #12 K2: an agent serving a SET of origin keys (a rotation window)
        // terminates the handshake for the identity the client pinned, even when
        // it isn't the first key in the set.
        use ct_common::noise::{
            client_handshake_for, frame, generate_static_keypair, noise_pump, read_frame,
        };
        use ct_common::{Capability, OriginIdentity, RoutingToken};
        use tokio::net::TcpListener;

        let old_kp = generate_static_keypair();
        let new_kp = generate_static_keypair(); // the client pins THIS one
        let client_kp = generate_static_keypair();
        let cap = Capability {
            token: RoutingToken([0u8; 32]),
            origin: OriginIdentity(new_kp.public),
            edge_addr: "edge:443".into(),
        };

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let origin_addr = listener.local_addr().unwrap();
        let origin = tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            let (mut r, mut w) = sock.split();
            let _ = tokio::io::copy(&mut r, &mut w).await;
            let _ = w.shutdown().await;
        });

        let (ini_cipher, agent_cipher) = tokio::io::duplex(64 * 1024);
        // Rotation window: old key first, the pinned new key second.
        let key_set = vec![old_kp.private, new_kp.private];
        let metrics = std::sync::Arc::new(ct_common::metrics::TunnelMetrics::new());
        let mcheck = std::sync::Arc::clone(&metrics);
        let (a_read, a_write) = tokio::io::split(agent_cipher);
        let (gate, _) = local_auth::LocalAuthGate::from_env(None, |_| None).unwrap();
        let agent = tokio::spawn(async move {
            serve_noise_stream(a_write, a_read, origin_addr, &key_set, metrics, &gate).await
        });

        let (mut i_read, mut i_write) = tokio::io::split(ini_cipher);
        let mut hs = client_handshake_for(&client_kp.private, &cap).unwrap();
        let mut buf = vec![0u8; 65535];
        let mut tmp = vec![0u8; 65535];
        let n = hs.write_message(&[], &mut buf).unwrap();
        i_write.write_all(&frame(&buf[..n])).await.unwrap();
        let m2 = read_frame(&mut i_read).await.unwrap();
        hs.read_message(&m2, &mut tmp).unwrap();
        let ini_t = hs.into_transport_mode().unwrap();

        let (app_local, app_remote) = tokio::io::duplex(1024 * 1024);
        let cipher = tokio::io::join(i_read, i_write);
        let pump = tokio::spawn(noise_pump(ini_t, cipher, app_local));
        let (mut app_r, mut app_w) = tokio::io::split(app_remote);
        let writer = tokio::spawn(async move {
            app_w.write_all(b"hello-rotation").await.unwrap();
            app_w.shutdown().await.unwrap();
        });
        let mut got = Vec::new();
        app_r.read_to_end(&mut got).await.unwrap();

        assert_eq!(got, b"hello-rotation", "round-trip via the pinned (non-first) key");
        writer.await.unwrap();
        pump.await.unwrap().unwrap();
        agent.await.unwrap().unwrap();
        origin.abort();
        assert_eq!(mcheck.tunnels_opened.get(), 1, "agent selected the pinned key and served");
    }

    #[tokio::test]
    async fn serve_noise_udp_bridges_datagrams_to_origin() {
        use ct_common::noise::{client_handshake_for, frame, generate_static_keypair, read_frame};
        use ct_common::{Capability, OriginIdentity, RoutingToken};
        use tokio::io::AsyncWriteExt;
        use tokio::net::UdpSocket;

        let origin_kp = generate_static_keypair();
        let client_kp = generate_static_keypair();
        let cap = Capability {
            token: RoutingToken([0u8; 32]),
            origin: OriginIdentity(origin_kp.public),
            edge_addr: "edge:443".into(),
        };

        // UDP echo Origin.
        let origin_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let origin_addr = origin_sock.local_addr().unwrap();
        let origin = tokio::spawn(async move {
            let mut b = vec![0u8; 65535];
            while let Ok((n, peer)) = origin_sock.recv_from(&mut b).await {
                let _ = origin_sock.send_to(&b[..n], peer).await;
            }
        });

        let (ini_cipher, agent_cipher) = tokio::io::duplex(64 * 1024);
        let origin_priv = origin_kp.private;
        let (a_read, a_write) = tokio::io::split(agent_cipher);
        let agent =
            tokio::spawn(async move { serve_noise_udp(a_write, a_read, origin_addr, &[origin_priv]).await });

        // Initiator: handshake, then send discrete datagrams and read echoes.
        let (mut i_read, mut i_write) = tokio::io::split(ini_cipher);
        let mut hs = client_handshake_for(&client_kp.private, &cap).unwrap();
        let mut buf = vec![0u8; 65535];
        let mut tmp = vec![0u8; 65535];
        let n = hs.write_message(&[], &mut buf).unwrap();
        i_write.write_all(&frame(&buf[..n])).await.unwrap();
        let m2 = read_frame(&mut i_read).await.unwrap();
        hs.read_message(&m2, &mut tmp).unwrap();
        let mut transport = hs.into_transport_mode().unwrap();

        for msg in [b"one".as_slice(), b"two", b"a-longer-datagram-payload"] {
            let n = transport.write_message(msg, &mut buf).unwrap();
            i_write.write_all(&frame(&buf[..n])).await.unwrap();
            let fr = read_frame(&mut i_read).await.unwrap();
            let n = transport.read_message(&fr, &mut tmp).unwrap();
            assert_eq!(&tmp[..n], msg, "UDP datagram boundary + content preserved through the tunnel");
        }

        // Close the tunnel so serve_noise_udp's reader hits EOF and returns.
        // NOTE: `drop(i_write)` does NOT signal EOF while the split ReadHalf is
        // alive (the DuplexStream stays open) — an explicit shutdown is required.
        i_write.shutdown().await.unwrap();
        agent.await.unwrap().unwrap();
        origin.abort();
    }

    #[tokio::test]
    async fn serve_direct_bridges_a_direct_connection() {
        // M11.4b-iii: serve_direct accepts a direct Client connection and serves
        // it as the Noise responder straight to the Origin (no Edge).
        use crate::transport::build_direct_listener_at;
        use ct_common::noise::{client_handshake_for, frame, generate_static_keypair, read_frame};
        use ct_common::{Capability, OriginIdentity, RoutingToken};
        use std::net::Ipv4Addr;

        let origin_kp = generate_static_keypair();
        let client_kp = generate_static_keypair();
        let cap = Capability {
            token: RoutingToken([0u8; 32]),
            origin: OriginIdentity(origin_kp.public),
            edge_addr: "edge:443".into(),
        };

        let (origin_addr, origin) = echo_origin().await;
        let (listener, cert) =
            build_direct_listener_at((Ipv4Addr::LOCALHOST, 0).into()).expect("listener");
        let laddr = listener.local_addr().expect("laddr");
        let opriv = origin_kp.private;
        let dmetrics = std::sync::Arc::new(ct_common::metrics::TunnelMetrics::new());
        let srv = tokio::spawn(async move {
            let (gate, _) = local_auth::LocalAuthGate::from_env(None, |_| None).unwrap();
            let _ = serve_direct(
                listener,
                origin_addr.into(),
                std::sync::Arc::new(vec![opriv]),
                OriginProto::Tcp,
                dmetrics,
                std::sync::Arc::new(gate),
                // #45: rollout mode -- this pre-#45 client sends no token and is still served.
                std::sync::Arc::new(DirectTokenPolicy::new(RoutingToken([0u8; 32]), false)),
            )
            .await;
        });

        // Inline Client: connect directly to the listener, handshake, one payload.
        let client = ct_edge::transport::build_client_endpoint(cert).expect("client");
        let conn = client.connect(laddr, "localhost").expect("cfg").await.expect("conn");
        let (mut send, mut recv) = conn.open_bi().await.unwrap();
        let mut hs = client_handshake_for(&client_kp.private, &cap).unwrap();
        let mut buf = vec![0u8; 65535];
        let mut tmp = vec![0u8; 65535];
        let n = hs.write_message(&[], &mut buf).unwrap();
        send.write_all(&frame(&buf[..n])).await.unwrap();
        let m2 = read_frame(&mut recv).await.unwrap();
        hs.read_message(&m2, &mut tmp).unwrap();
        let mut transport = hs.into_transport_mode().unwrap();
        let n = transport.write_message(b"direct-serve", &mut buf).unwrap();
        send.write_all(&frame(&buf[..n])).await.unwrap();
        let resp = read_frame(&mut recv).await.unwrap();
        let n = transport.read_message(&resp, &mut tmp).unwrap();
        assert_eq!(&tmp[..n], b"direct-serve", "serve_direct bridged the direct connection to the origin");

        conn.close(0u32.into(), b"done");
        srv.abort();
        let _ = origin.await;
    }

    /// A direct listener with `limits`, serving nothing useful (origin :9); returns its
    /// address and the client endpoint that trusts it.
    async fn direct_listener_with(limits: DirectLimits) -> (SocketAddr, quinn::Endpoint, tokio::task::JoinHandle<()>) {
        use crate::transport::build_direct_listener_at;
        use std::net::Ipv4Addr;
        let (listener, cert) = build_direct_listener_at((Ipv4Addr::LOCALHOST, 0).into()).expect("listener");
        let laddr = listener.local_addr().expect("laddr");
        let srv = tokio::spawn(async move {
            let (gate, _) = local_auth::LocalAuthGate::from_env(None, |_| None).unwrap();
            let _ = serve_direct_within(
                listener,
                DialTarget::literal("127.0.0.1:9".parse().unwrap()),
                std::sync::Arc::new(vec![[0u8; 32]]),
                OriginProto::Tcp,
                std::sync::Arc::new(ct_common::metrics::TunnelMetrics::new()),
                std::sync::Arc::new(gate),
                std::sync::Arc::new(DirectTokenPolicy::new(RoutingToken([0u8; 32]), false)),
                limits,
            )
            .await;
        });
        let client = ct_edge::transport::build_client_endpoint(cert).expect("client");
        (laddr, client, srv)
    }

    #[tokio::test]
    async fn the_direct_listener_refuses_connections_beyond_its_cap() {
        let limits = DirectLimits { max_connections: 1, setup_timeout: Duration::from_secs(20), linger: Duration::from_secs(30) };
        let (laddr, client, srv) = direct_listener_with(limits).await;
        // Holds the one slot: connected, never opens a stream.
        let first = client.connect(laddr, "localhost").unwrap().await.expect("first connection accepted");
        let second = tokio::time::timeout(Duration::from_secs(5), client.connect(laddr, "localhost").unwrap())
            .await
            .expect("the refusal is immediate, not a hang");
        assert!(second.is_err(), "a connection beyond the cap is refused");
        assert!(
            !render_direct_refused_prometheus().contains("ct_agent_direct_refused_at_capacity_total 0\n"),
            "and the refusal is counted on /metrics"
        );
        first.close(0u32.into(), b"done");
        srv.abort();
    }

    #[tokio::test]
    async fn a_direct_peer_that_stalls_inside_the_handshake_is_closed() {
        // Review on #240: the setup bound ended at accept_bi, so a peer that opened a stream
        // and then went silent held its slot in read_frame forever (QUIC keepalive keeps the
        // connection itself alive). The bound now covers the Noise handshake and gate too.
        let limits = DirectLimits { max_connections: 8, setup_timeout: Duration::from_millis(300), linger: Duration::from_secs(30) };
        let (laddr, client, srv) = direct_listener_with(limits).await;
        let conn = client.connect(laddr, "localhost").unwrap().await.expect("connected");
        let (mut send, _recv) = conn.open_bi().await.unwrap();
        send.write_all(&[0u8]).await.unwrap(); // half a frame length: accept_bi fires, read_frame waits
        tokio::time::timeout(Duration::from_secs(5), conn.closed())
            .await
            .expect("the agent closed the stalled connection instead of holding it");
        srv.abort();
    }

    #[tokio::test]
    async fn a_failed_direct_session_frees_its_slot_at_once() {
        // Review on #240: every exit used to linger up to 30 s, so a garbage handshake held a
        // slot for the whole linger. A failed session is now closed at once, and the cap
        // recovers: the next connection is accepted.
        let limits = DirectLimits { max_connections: 1, setup_timeout: Duration::from_secs(20), linger: Duration::from_secs(30) };
        let (laddr, client, srv) = direct_listener_with(limits).await;
        let first = client.connect(laddr, "localhost").unwrap().await.expect("first connection accepted");
        let (mut send, _recv) = first.open_bi().await.unwrap();
        send.write_all(&[0, 4, 1, 2, 3, 4]).await.unwrap(); // a frame no origin key accepts
        tokio::time::timeout(Duration::from_secs(5), first.closed())
            .await
            .expect("the failed session was closed at once, not lingered");
        tokio::time::sleep(Duration::from_millis(50)).await;
        let second = tokio::time::timeout(Duration::from_secs(5), client.connect(laddr, "localhost").unwrap())
            .await
            .expect("no hang");
        assert!(second.is_ok(), "the slot came back: the next connection is accepted");
        srv.abort();
    }

    #[tokio::test]
    async fn a_direct_connection_that_never_opens_a_stream_is_closed() {
        let limits = DirectLimits { max_connections: 8, setup_timeout: Duration::from_millis(300), linger: Duration::from_secs(30) };
        let (laddr, client, srv) = direct_listener_with(limits).await;
        let conn = client.connect(laddr, "localhost").unwrap().await.expect("connected");
        tokio::time::timeout(Duration::from_secs(5), conn.closed())
            .await
            .expect("the agent closed the idle connection instead of holding it");
        srv.abort();
    }

    // ---- ct-agent#45 slice 1: the RoutingToken in the direct-connect handshake ----

    #[test]
    fn direct_handshake_payload_encoding_is_tag_plus_raw_token() {
        // The wire contract on `DirectHandshakePayload`: `0x01 ‖ token(32)`, the
        // token as the same raw 32 bytes the relay path's register frame carries,
        // plus the classification table (empty/unknown = legacy, bad v1 = malformed).
        let token = RoutingToken([0xab; 32]);
        let enc = ct_common::noise::direct_handshake_payload(&token).to_vec();
        assert_eq!(enc.len(), DIRECT_HS_PAYLOAD_TOKEN_V1_LEN, "1 tag byte + 32 token bytes");
        assert_eq!(enc[0], DIRECT_HS_PAYLOAD_TOKEN_V1);
        assert_eq!(&enc[1..], &token.0[..], "raw token bytes, no extra serialization");
        assert_eq!(
            parse_direct_handshake_payload(&enc),
            DirectHandshakePayload::Token(token.clone()),
            "round-trips"
        );
        assert_eq!(
            parse_direct_handshake_payload(&[]),
            DirectHandshakePayload::Legacy,
            "empty payload = pre-#45 client"
        );
        assert_eq!(
            parse_direct_handshake_payload(&[0x02; 33]),
            DirectHandshakePayload::Legacy,
            "unknown tag = treated like no token, never like a wrong one"
        );
        assert_eq!(
            parse_direct_handshake_payload(&enc[..20]),
            DirectHandshakePayload::Malformed,
            "v1 tag but short"
        );
        let mut long = enc.clone();
        long.push(0);
        assert_eq!(
            parse_direct_handshake_payload(&long),
            DirectHandshakePayload::Malformed,
            "v1 tag but trailing bytes"
        );
    }

    #[test]
    fn direct_token_policy_rollout_mode_accepts_missing_and_refuses_foreign_tokens() {
        // Rollout mode -- the default before #291, now only the explicit opt-out
        // (CT_DIRECT_REQUIRE_TOKEN=0): a token must match if present, a pre-#45 client
        // without one is still served.
        let own = RoutingToken([0x45; 32]);
        let policy = DirectTokenPolicy::new(own.clone(), false);
        assert_eq!(
            policy.decide(&DirectHandshakePayload::Legacy),
            DirectTokenDecision::ServeLegacy
        );
        assert_eq!(
            policy.decide(&DirectHandshakePayload::Token(own.clone())),
            DirectTokenDecision::Serve
        );
        assert_eq!(
            policy.decide(&DirectHandshakePayload::Token(RoutingToken([0x46; 32]))),
            DirectTokenDecision::RefuseMismatch
        );
        assert_eq!(
            policy.decide(&DirectHandshakePayload::Malformed),
            DirectTokenDecision::RefuseMalformed
        );
        assert!(policy.startup_line().contains("WARNING"), "{}", policy.startup_line());
        assert_eq!(DirectTokenDecision::Serve.refusal_line(), None);
        assert_eq!(DirectTokenDecision::ServeLegacy.refusal_line(), None);
        assert_eq!(
            DirectTokenDecision::RefuseMismatch.refusal_line(),
            Some(DIRECT_REFUSED_MISMATCH)
        );
        assert_eq!(
            DirectTokenDecision::RefuseMalformed.refusal_line(),
            Some(DIRECT_REFUSED_MALFORMED)
        );
    }

    #[test]
    fn direct_token_policy_required_mode_refuses_a_missing_token() {
        // (d) CT_DIRECT_REQUIRE_TOKEN=1, tested on the pure decision helper so no
        // test mutates the process environment. The right token is still served;
        // no token is now a refusal with its own named line.
        let own = RoutingToken([0x45; 32]);
        let policy = DirectTokenPolicy::new(own.clone(), true);
        assert_eq!(
            policy.decide(&DirectHandshakePayload::Legacy),
            DirectTokenDecision::RefuseMissing
        );
        assert_eq!(
            DirectTokenDecision::RefuseMissing.refusal_line(),
            Some(DIRECT_REFUSED_MISSING)
        );
        assert_eq!(
            policy.decide(&DirectHandshakePayload::Token(own.clone())),
            DirectTokenDecision::Serve,
            "the tunnel's own token is served in required mode too"
        );
        // Off by one bit in the LAST byte: the constant-time compare must still
        // report a plain mismatch.
        let mut near = own.0;
        near[31] ^= 1;
        assert_eq!(
            policy.decide(&DirectHandshakePayload::Token(RoutingToken(near))),
            DirectTokenDecision::RefuseMismatch
        );
        assert!(policy.startup_line().contains("REQUIRED"), "{}", policy.startup_line());
    }

    // ---- ct-agent#45 slice 3: revocation-aware direct-connect ----

    #[test]
    fn direct_token_policy_refuses_everything_while_revoked_and_resumes_after_clear() {
        // While the view says "revoked", EVERY handshake is refused with the one
        // named line -- the matching token, a foreign token, no token at all
        // (rollout mode would otherwise serve it), a malformed payload. Once a
        // registration is accepted again, the slice-1 decisions return unchanged.
        let own = RoutingToken([0x45; 32]);
        let view = Arc::new(RevocationView::default());
        let policy = DirectTokenPolicy::with_revocation(own.clone(), false, Arc::clone(&view));
        let mut tracker = RevocationTracker::new(Arc::clone(&view));
        let foreign = RoutingToken([0x99; 32]);
        let all = [
            DirectHandshakePayload::Token(own.clone()),
            DirectHandshakePayload::Token(foreign),
            DirectHandshakePayload::Legacy,
            DirectHandshakePayload::Malformed,
        ];

        assert!(!policy.revocation.is_revoked(), "a fresh policy starts live");
        assert_eq!(policy.decide(&all[0]), DirectTokenDecision::Serve);

        assert_eq!(
            tracker.apply(RegistrationOutcome::RefusedDefinitive),
            Some(RevocationTransition::Revoked)
        );
        assert!(policy.revocation.is_revoked(), "the policy sees the shared view");
        for payload in &all {
            assert_eq!(
                policy.decide(payload),
                DirectTokenDecision::RefuseRevoked,
                "refused while revoked: {payload:?}"
            );
        }
        assert_eq!(
            DirectTokenDecision::RefuseRevoked.refusal_line(),
            Some(DIRECT_REFUSED_REVOKED)
        );
        assert_eq!(
            DIRECT_REFUSED_REVOKED,
            "ct-agent: direct-connect refused: this tunnel's token is revoked at the plane (#45)"
        );

        assert_eq!(
            tracker.apply(RegistrationOutcome::Succeeded),
            Some(RevocationTransition::Restored)
        );
        assert!(!policy.revocation.is_revoked());
        assert_eq!(policy.decide(&all[0]), DirectTokenDecision::Serve);
        assert_eq!(policy.decide(&all[1]), DirectTokenDecision::RefuseMismatch);
        assert_eq!(policy.decide(&all[2]), DirectTokenDecision::ServeLegacy);
        assert_eq!(policy.decide(&all[3]), DirectTokenDecision::RefuseMalformed);

        // A policy built with `new` owns a private, clear view -- slice-1 callers
        // and tests are unaffected.
        assert!(!DirectTokenPolicy::new(own, false).revocation.is_revoked());
    }

    #[test]
    fn revocation_tracker_flips_only_on_definitive_refusals_and_clears_on_success() {
        // Transient failures never move the flag in either direction; a
        // definitive refusal flips it once (the transition is reported exactly
        // once, so the log line prints once); a success clears it once.
        let view = Arc::new(RevocationView::default());
        let mut t = RevocationTracker::new(Arc::clone(&view));
        for _ in 0..10 {
            assert_eq!(t.apply(RegistrationOutcome::Transient), None);
        }
        assert!(!view.is_revoked(), "network errors are not revocations");
        assert_eq!(t.apply(RegistrationOutcome::Succeeded), None, "already live: no transition");

        assert_eq!(
            t.apply(RegistrationOutcome::RefusedDefinitive),
            Some(RevocationTransition::Revoked)
        );
        assert!(view.is_revoked());
        assert_eq!(
            t.apply(RegistrationOutcome::RefusedDefinitive),
            None,
            "still revoked: logged once"
        );
        assert_eq!(t.apply(RegistrationOutcome::Transient), None);
        assert!(view.is_revoked(), "a transient while revoked does not clear it");

        assert_eq!(t.apply(RegistrationOutcome::Succeeded), Some(RevocationTransition::Restored));
        assert!(!view.is_revoked());
        assert_eq!(t.apply(RegistrationOutcome::Succeeded), None);
        assert_eq!(RevocationTransition::Revoked.log_line(), REVOCATION_LOG_REVOKED);
        assert_eq!(RevocationTransition::Restored.log_line(), REVOCATION_LOG_RESTORED);
    }

    #[test]
    fn revocation_tracker_needs_three_consecutive_ambiguous_refusals() {
        // The TLS-TCP fallback's `NO` also means "#410 sub-cap full", so one is
        // not enough: the flag flips on the Nth consecutive refusal of ONE loop,
        // transients in between neither count nor reset, and a success resets
        // the count so the next streak starts from zero.
        assert_eq!(AMBIGUOUS_REFUSALS_BEFORE_REVOKED, 3);
        let view = Arc::new(RevocationView::default());
        let mut t = RevocationTracker::new(Arc::clone(&view));
        assert_eq!(t.apply(RegistrationOutcome::RefusedAmbiguous), None);
        assert_eq!(t.apply(RegistrationOutcome::Transient), None);
        assert_eq!(t.apply(RegistrationOutcome::RefusedAmbiguous), None);
        assert!(!view.is_revoked(), "two refusals: still live");
        assert_eq!(
            t.apply(RegistrationOutcome::RefusedAmbiguous),
            Some(RevocationTransition::Revoked),
            "the third consecutive refusal flips it"
        );
        assert_eq!(t.apply(RegistrationOutcome::RefusedAmbiguous), None, "logged once");

        assert_eq!(t.apply(RegistrationOutcome::Succeeded), Some(RevocationTransition::Restored));
        assert_eq!(t.apply(RegistrationOutcome::RefusedAmbiguous), None);
        assert_eq!(t.apply(RegistrationOutcome::RefusedAmbiguous), None);
        assert!(!view.is_revoked(), "the streak restarted after the success");

        // Two loops (a pool of workers) over one view do not pool their counts.
        let mut other = RevocationTracker::new(Arc::clone(&view));
        assert_eq!(other.apply(RegistrationOutcome::RefusedAmbiguous), None);
        assert!(!view.is_revoked(), "2 + 1 across two trackers is not 3");
    }

    #[test]
    fn revocation_tracker_classifies_the_typed_no_and_never_a_transport_error() {
        // The bridge from the registration helpers' errors: only the Edge's typed
        // wire `NO` is a refusal -- definitive on the QUIC path, ambiguous on the
        // TLS-TCP one -- and any other error (dial, reset, timeout) is transient.
        let no: BoxError = crate::transport::RegistrationRefused::boxed();
        assert_eq!(
            RevocationTracker::classify_failure(&no, true),
            RegistrationOutcome::RefusedDefinitive
        );
        assert_eq!(
            RevocationTracker::classify_failure(&no, false),
            RegistrationOutcome::RefusedAmbiguous
        );
        assert_eq!(no.to_string(), "edge rejected tunnel registration", "historical text kept");
        let io: BoxError = Box::new(io::Error::new(io::ErrorKind::ConnectionReset, "reset"));
        assert_eq!(RevocationTracker::classify_failure(&io, true), RegistrationOutcome::Transient);
        let text: BoxError = "edge rejected tunnel registration".into();
        assert_eq!(
            RevocationTracker::classify_failure(&text, true),
            RegistrationOutcome::Transient,
            "a same-text untyped error is NOT a refusal: classification is a downcast"
        );
    }

    /// #45 scaffolding for the stream path: an agent serving ONE in-memory
    /// stream under `policy` (`None` = the relayed path), a TCP echo origin that
    /// records whether it was EVER dialed (the thing a refusal must prevent),
    /// and a client that has already sent Noise message 1 carrying `payload`.
    struct DirectTokenRig {
        origin_dialed: std::sync::Arc<std::sync::atomic::AtomicBool>,
        metrics: std::sync::Arc<ct_common::metrics::TunnelMetrics>,
        agent: tokio::task::JoinHandle<Result<(), BoxError>>,
        hs: snow::HandshakeState,
        c_read: tokio::io::ReadHalf<tokio::io::DuplexStream>,
        c_write: tokio::io::WriteHalf<tokio::io::DuplexStream>,
    }

    async fn direct_token_rig(
        policy: Option<DirectTokenPolicy>,
        payload: Vec<u8>,
    ) -> DirectTokenRig {
        use ct_common::noise::{client_handshake_for, generate_static_keypair};
        use ct_common::{Capability, OriginIdentity};
        use tokio::net::TcpListener;

        let origin_kp = generate_static_keypair();
        let client_kp = generate_static_keypair();
        let cap = Capability {
            token: RoutingToken([0u8; 32]),
            origin: OriginIdentity(origin_kp.public),
            edge_addr: "edge:443".into(),
        };

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let origin_addr = listener.local_addr().unwrap();
        let origin_dialed = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let dialed = std::sync::Arc::clone(&origin_dialed);
        tokio::spawn(async move {
            if let Ok((mut sock, _)) = listener.accept().await {
                dialed.store(true, std::sync::atomic::Ordering::SeqCst);
                let (mut r, mut w) = sock.split();
                let _ = tokio::io::copy(&mut r, &mut w).await;
                let _ = w.shutdown().await;
            }
        });

        let (ini_cipher, agent_cipher) = tokio::io::duplex(64 * 1024);
        let metrics = std::sync::Arc::new(ct_common::metrics::TunnelMetrics::new());
        let m = std::sync::Arc::clone(&metrics);
        let (a_read, a_write) = tokio::io::split(agent_cipher);
        let origin_priv = origin_kp.private;
        let agent = tokio::spawn(async move {
            let (gate, _) = local_auth::LocalAuthGate::from_env(None, |_| None).unwrap();
            serve_noise_stream_with_policy(
                a_write,
                a_read,
                origin_addr,
                &[origin_priv],
                m,
                &gate,
                policy.as_ref(),
                None,
                None,
            )
            .await
        });

        let (c_read, mut c_write) = tokio::io::split(ini_cipher);
        let mut hs = client_handshake_for(&client_kp.private, &cap).unwrap();
        let mut buf = vec![0u8; 65535];
        let n = hs.write_message(&payload, &mut buf).unwrap();
        c_write.write_all(&frame(&buf[..n])).await.unwrap();
        DirectTokenRig { origin_dialed, metrics, agent, hs, c_read, c_write }
    }

    /// The client was served: message 2 arrives, and `msg` echoes through the
    /// origin. Returns (origin dialed?, metrics) for the caller's assertions.
    async fn direct_token_rig_expect_served(
        rig: DirectTokenRig,
        msg: &[u8],
    ) -> (bool, std::sync::Arc<ct_common::metrics::TunnelMetrics>) {
        let DirectTokenRig {
            origin_dialed,
            metrics,
            agent,
            mut hs,
            mut c_read,
            mut c_write,
        } = rig;
        let mut buf = vec![0u8; 65535];
        let mut tmp = vec![0u8; 65535];
        let m2 = read_frame(&mut c_read).await.expect("message 2 -- the agent served this client");
        hs.read_message(&m2, &mut tmp).unwrap();
        let mut transport = hs.into_transport_mode().unwrap();
        let n = transport.write_message(msg, &mut buf).unwrap();
        c_write.write_all(&frame(&buf[..n])).await.unwrap();
        let echo = read_frame(&mut c_read).await.expect("echo frame back from the origin");
        let n = transport.read_message(&echo, &mut tmp).unwrap();
        assert_eq!(&tmp[..n], msg, "round-trip through the origin");
        agent.abort();
        (origin_dialed.load(std::sync::atomic::Ordering::SeqCst), metrics)
    }

    /// The client was refused: the serve task returned the named refusal (typed,
    /// so `serve_direct` can close the connection), message 2 never arrives, the
    /// origin was never dialed, and the failure was counted.
    async fn direct_token_rig_expect_refused(rig: DirectTokenRig, expected_line: &str) {
        let DirectTokenRig {
            origin_dialed,
            metrics,
            agent,
            hs: _hs,
            mut c_read,
            c_write: _w,
        } = rig;
        let result = tokio::time::timeout(Duration::from_secs(5), agent)
            .await
            .expect("the serve task returns promptly on a refusal")
            .unwrap();
        let err = result.expect_err("refused, not served");
        assert_eq!(err.to_string(), expected_line, "the named refusal line is the error text");
        assert!(
            err.downcast_ref::<DirectConnectRefused>().is_some(),
            "typed refusal so serve_direct can tell it from an ordinary serve failure"
        );
        assert!(read_frame(&mut c_read).await.is_err(), "no message 2 for a refused client");
        assert!(
            !origin_dialed.load(std::sync::atomic::Ordering::SeqCst),
            "the origin must never be dialed for a refused client"
        );
        assert_eq!(metrics.tunnels_opened.get(), 0, "no tunnel opened");
        assert_eq!(metrics.tunnels_failed.get(), 1, "the refusal counts as a failed handshake");
    }

    #[tokio::test]
    async fn direct_pre_45_client_with_an_empty_payload_is_still_served() {
        // (a) rollout compatibility: a client that predates #45 sends an empty
        // handshake payload and is served exactly as before.
        let policy = DirectTokenPolicy::new(RoutingToken([0x45; 32]), false);
        let rig = direct_token_rig(Some(policy), Vec::new()).await;
        let (dialed, metrics) = direct_token_rig_expect_served(rig, b"legacy-direct").await;
        assert!(dialed, "origin dialed for the legacy client");
        assert_eq!(metrics.tunnels_opened.get(), 1);
        assert_eq!(metrics.tunnels_failed.get(), 0);
    }

    #[tokio::test]
    async fn a_served_tokenless_direct_client_is_counted_as_direct_legacy_served_291() {
        // #291: a token-less handshake served because CT_DIRECT_REQUIRE_TOKEN is off is
        // counted on /metrics (ct_agent_events_total{kind="direct_legacy_served"}). `>`, not
        // `+ 1`: other tests in this binary serve token-less clients in parallel.
        let before = crate::events::EVENT_COUNTS.get(crate::events::DIRECT_LEGACY_SERVED);
        let policy = DirectTokenPolicy::new(RoutingToken([0x45; 32]), false);
        let rig = direct_token_rig(Some(policy), Vec::new()).await;
        let (dialed, _) = direct_token_rig_expect_served(rig, b"counted-legacy").await;
        assert!(dialed, "served, not refused");
        assert!(
            crate::events::EVENT_COUNTS.get(crate::events::DIRECT_LEGACY_SERVED) > before,
            "the served token-less handshake was counted"
        );
    }

    #[tokio::test]
    async fn direct_client_presenting_the_tunnels_token_is_served() {
        // (b) a #45-aware client sends `0x01 ‖ token`, and it is this tunnel's token.
        let own = RoutingToken([0x45; 32]);
        let policy = DirectTokenPolicy::new(own.clone(), false);
        let rig = direct_token_rig(Some(policy), ct_common::noise::direct_handshake_payload(&own).to_vec()).await;
        let (dialed, metrics) = direct_token_rig_expect_served(rig, b"tokened-direct").await;
        assert!(dialed, "origin dialed for the matching token");
        assert_eq!(metrics.tunnels_opened.get(), 1);
        assert_eq!(metrics.tunnels_failed.get(), 0);
    }

    #[tokio::test]
    async fn direct_client_presenting_the_tunnels_token_is_refused_while_the_token_is_revoked() {
        // Slice 3, end to end: the SAME client as
        // `direct_client_presenting_the_tunnels_token_is_served`, but the
        // registration loop has seen the edge's definitive `NO` -- refused before
        // message 2, before any origin byte, counted as a failed handshake, typed
        // so serve_direct closes the QUIC connection (code 1).
        let own = RoutingToken([0x45; 32]);
        let view = Arc::new(RevocationView::default());
        RevocationTracker::new(Arc::clone(&view)).note(RegistrationOutcome::RefusedDefinitive);
        let policy = DirectTokenPolicy::with_revocation(own.clone(), false, view);
        let rig = direct_token_rig(Some(policy), ct_common::noise::direct_handshake_payload(&own).to_vec()).await;
        direct_token_rig_expect_refused(rig, DIRECT_REFUSED_REVOKED).await;
    }

    #[tokio::test]
    async fn direct_pre_45_client_is_refused_too_while_the_token_is_revoked() {
        // The revoke must also cut the client a revoke is really aimed at: one
        // that never sends a token. Rollout tolerance does not outrank revocation.
        let view = Arc::new(RevocationView::default());
        RevocationTracker::new(Arc::clone(&view)).note(RegistrationOutcome::RefusedDefinitive);
        let policy = DirectTokenPolicy::with_revocation(RoutingToken([0x45; 32]), false, view);
        let rig = direct_token_rig(Some(policy), Vec::new()).await;
        direct_token_rig_expect_refused(rig, DIRECT_REFUSED_REVOKED).await;
    }

    #[tokio::test]
    async fn direct_client_with_a_foreign_token_is_refused_before_any_origin_byte() {
        // (c) a token for SOME OTHER tunnel: refused during the handshake, with
        // the named log line, and the origin is never dialed. Fails against the
        // pre-#45 code, which served every client that knew the origin key.
        let policy = DirectTokenPolicy::new(RoutingToken([0x45; 32]), false);
        let foreign = RoutingToken([0x99; 32]);
        let rig = direct_token_rig(Some(policy), ct_common::noise::direct_handshake_payload(&foreign).to_vec()).await;
        direct_token_rig_expect_refused(rig, DIRECT_REFUSED_MISMATCH).await;
    }

    #[tokio::test]
    async fn direct_client_without_a_token_is_refused_when_the_policy_requires_one() {
        // (d) end to end: CT_DIRECT_REQUIRE_TOKEN=1 modelled as the policy flag
        // (no process env), an empty payload is now a refusal.
        let policy = DirectTokenPolicy::new(RoutingToken([0x45; 32]), true);
        let rig = direct_token_rig(Some(policy), Vec::new()).await;
        direct_token_rig_expect_refused(rig, DIRECT_REFUSED_MISSING).await;
    }

    #[tokio::test]
    async fn direct_client_with_a_malformed_v1_payload_is_refused() {
        // A v1 tag that is not followed by exactly 32 bytes is neither "no
        // token" nor a token: refused, so a truncated token can never pass as legacy.
        let policy = DirectTokenPolicy::new(RoutingToken([0x45; 32]), false);
        let truncated = vec![DIRECT_HS_PAYLOAD_TOKEN_V1, 0x45, 0x45];
        let rig = direct_token_rig(Some(policy), truncated).await;
        direct_token_rig_expect_refused(rig, DIRECT_REFUSED_MALFORMED).await;
    }

    #[tokio::test]
    async fn relayed_path_without_direct_policy_ignores_the_handshake_payload() {
        // The relayed path (`serve_noise_stream`, no policy) is untouched by #45:
        // the Edge already checked the token there, so even a payload naming a
        // foreign token is simply not looked at.
        let foreign = RoutingToken([0x99; 32]);
        let rig = direct_token_rig(None, ct_common::noise::direct_handshake_payload(&foreign).to_vec()).await;
        let (dialed, metrics) = direct_token_rig_expect_served(rig, b"relayed").await;
        assert!(dialed);
        assert_eq!(metrics.tunnels_opened.get(), 1);
    }

    /// #45 scaffolding for the UDP path: `serve_noise_udp_with_policy` bridging
    /// to a UDP echo origin that records whether a datagram ever reached it.
    /// The client has already sent message 1 carrying `payload`.
    struct DirectTokenUdpRig {
        origin_reached: std::sync::Arc<std::sync::atomic::AtomicBool>,
        agent: tokio::task::JoinHandle<Result<(), BoxError>>,
        hs: snow::HandshakeState,
        c_read: tokio::io::ReadHalf<tokio::io::DuplexStream>,
        c_write: tokio::io::WriteHalf<tokio::io::DuplexStream>,
    }

    async fn direct_token_udp_rig(
        policy: DirectTokenPolicy,
        payload: Vec<u8>,
    ) -> DirectTokenUdpRig {
        use ct_common::noise::{client_handshake_for, generate_static_keypair};
        use ct_common::{Capability, OriginIdentity};
        use tokio::net::UdpSocket;

        let origin_kp = generate_static_keypair();
        let client_kp = generate_static_keypair();
        let cap = Capability {
            token: RoutingToken([0u8; 32]),
            origin: OriginIdentity(origin_kp.public),
            edge_addr: "edge:443".into(),
        };

        let origin_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let origin_addr = origin_sock.local_addr().unwrap();
        let origin_reached = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let reached = std::sync::Arc::clone(&origin_reached);
        tokio::spawn(async move {
            let mut b = vec![0u8; 65535];
            while let Ok((n, peer)) = origin_sock.recv_from(&mut b).await {
                reached.store(true, std::sync::atomic::Ordering::SeqCst);
                let _ = origin_sock.send_to(&b[..n], peer).await;
            }
        });

        let (ini_cipher, agent_cipher) = tokio::io::duplex(64 * 1024);
        let (a_read, a_write) = tokio::io::split(agent_cipher);
        let origin_priv = origin_kp.private;
        let agent = tokio::spawn(async move {
            serve_noise_udp_with_policy(a_write, a_read, origin_addr, &[origin_priv], Some(&policy), None, None)
                .await
        });

        let (c_read, mut c_write) = tokio::io::split(ini_cipher);
        let mut hs = client_handshake_for(&client_kp.private, &cap).unwrap();
        let mut buf = vec![0u8; 65535];
        let n = hs.write_message(&payload, &mut buf).unwrap();
        c_write.write_all(&frame(&buf[..n])).await.unwrap();
        DirectTokenUdpRig { origin_reached, agent, hs, c_read, c_write }
    }

    #[tokio::test]
    async fn direct_udp_client_presenting_the_tunnels_token_is_served() {
        // (b) on the datagram path: matching token -> one datagram echoes through.
        let own = RoutingToken([0x45; 32]);
        let policy = DirectTokenPolicy::new(own.clone(), false);
        let rig = direct_token_udp_rig(policy, ct_common::noise::direct_handshake_payload(&own).to_vec()).await;
        let DirectTokenUdpRig { origin_reached, agent, mut hs, mut c_read, mut c_write } = rig;
        let mut buf = vec![0u8; 65535];
        let mut tmp = vec![0u8; 65535];
        let m2 = read_frame(&mut c_read).await.expect("message 2 -- served");
        hs.read_message(&m2, &mut tmp).unwrap();
        let mut transport = hs.into_transport_mode().unwrap();
        let n = transport.write_message(b"udp-tokened", &mut buf).unwrap();
        c_write.write_all(&frame(&buf[..n])).await.unwrap();
        let echo = read_frame(&mut c_read).await.expect("echoed datagram");
        let n = transport.read_message(&echo, &mut tmp).unwrap();
        assert_eq!(&tmp[..n], b"udp-tokened");
        assert!(origin_reached.load(std::sync::atomic::Ordering::SeqCst));
        // Explicit shutdown: dropping the write half alone does not EOF a duplex.
        c_write.shutdown().await.unwrap();
        agent.await.unwrap().unwrap();
    }

    #[tokio::test]
    async fn direct_udp_client_with_a_foreign_token_is_refused_before_any_datagram() {
        // (c) on the datagram path: refused during the handshake, the origin
        // never sees a datagram, the named line is the error.
        let policy = DirectTokenPolicy::new(RoutingToken([0x45; 32]), false);
        let foreign = RoutingToken([0x99; 32]);
        let rig = direct_token_udp_rig(policy, ct_common::noise::direct_handshake_payload(&foreign).to_vec()).await;
        let DirectTokenUdpRig { origin_reached, agent, hs: _hs, mut c_read, c_write: _w } = rig;
        let err = tokio::time::timeout(Duration::from_secs(5), agent)
            .await
            .expect("returns promptly")
            .unwrap()
            .expect_err("refused");
        assert_eq!(err.to_string(), DIRECT_REFUSED_MISMATCH);
        assert!(err.downcast_ref::<DirectConnectRefused>().is_some());
        assert!(read_frame(&mut c_read).await.is_err(), "no message 2 for a refused client");
        assert!(
            !origin_reached.load(std::sync::atomic::Ordering::SeqCst),
            "no datagram reached the origin"
        );
    }

    #[tokio::test]
    async fn serve_direct_closes_the_quic_connection_on_a_foreign_token() {
        // The real listener: a refused client gets no message 2 AND the agent
        // closes the QUIC connection itself (application close, code 1), instead
        // of leaving it open until the client gives up.
        use crate::transport::build_direct_listener_at;
        use ct_common::noise::{client_handshake_for, generate_static_keypair};
        use ct_common::{Capability, OriginIdentity};
        use std::net::Ipv4Addr;

        let origin_kp = generate_static_keypair();
        let client_kp = generate_static_keypair();
        let cap = Capability {
            token: RoutingToken([0u8; 32]),
            origin: OriginIdentity(origin_kp.public),
            edge_addr: "edge:443".into(),
        };

        // An origin that must never be reached.
        let origin_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let origin_addr = origin_listener.local_addr().unwrap();
        let origin_dialed = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let dialed = std::sync::Arc::clone(&origin_dialed);
        tokio::spawn(async move {
            if origin_listener.accept().await.is_ok() {
                dialed.store(true, std::sync::atomic::Ordering::SeqCst);
            }
        });

        let (listener, cert) =
            build_direct_listener_at((Ipv4Addr::LOCALHOST, 0).into()).expect("listener");
        let laddr = listener.local_addr().expect("laddr");
        let opriv = origin_kp.private;
        let dmetrics = std::sync::Arc::new(ct_common::metrics::TunnelMetrics::new());
        let mcheck = std::sync::Arc::clone(&dmetrics);
        let srv = tokio::spawn(async move {
            let (gate, _) = local_auth::LocalAuthGate::from_env(None, |_| None).unwrap();
            let _ = serve_direct(
                listener,
                origin_addr.into(),
                std::sync::Arc::new(vec![opriv]),
                OriginProto::Tcp,
                dmetrics,
                std::sync::Arc::new(gate),
                std::sync::Arc::new(DirectTokenPolicy::new(RoutingToken([0x45; 32]), false)),
            )
            .await;
        });

        let client = ct_edge::transport::build_client_endpoint(cert).expect("client");
        let conn = client.connect(laddr, "localhost").expect("cfg").await.expect("conn");
        let (mut send, mut recv) = conn.open_bi().await.unwrap();
        let mut hs = client_handshake_for(&client_kp.private, &cap).unwrap();
        let mut buf = vec![0u8; 65535];
        let foreign = RoutingToken([0x99; 32]);
        let n = hs.write_message(&ct_common::noise::direct_handshake_payload(&foreign), &mut buf).unwrap();
        send.write_all(&frame(&buf[..n])).await.unwrap();

        assert!(read_frame(&mut recv).await.is_err(), "no message 2 for a refused client");
        let reason = tokio::time::timeout(Duration::from_secs(5), conn.closed())
            .await
            .expect("the agent closes a refused connection itself");
        match reason {
            quinn::ConnectionError::ApplicationClosed(close) => assert_eq!(
                close.error_code,
                quinn::VarInt::from(DIRECT_REFUSED_CLOSE_CODE),
                "closed with the #45 refusal code"
            ),
            other => panic!("expected an application close by the agent, got {other:?}"),
        }
        assert!(
            !origin_dialed.load(std::sync::atomic::Ordering::SeqCst),
            "origin never dialed"
        );
        assert_eq!(mcheck.tunnels_failed.get(), 1);
        assert_eq!(mcheck.tunnels_opened.get(), 0);
        srv.abort();
    }

    // ---- ct-agent#291: the token is required by default ----

    /// The direct-connect policy exactly as `run_agent` builds it from the environment
    /// (`AgentConfig::from_env_with`), with `CT_DIRECT_REQUIRE_TOKEN` as given.
    fn direct_policy_from_env_291(require: Option<&str>) -> DirectTokenPolicy {
        let cfg = AgentConfig::from_env_with(|k| match k {
            "CT_DIRECT_REQUIRE_TOKEN" => require.map(str::to_string),
            _ => None,
        })
        .unwrap();
        DirectTokenPolicy::new(RoutingToken([0x45; 32]), cfg.direct_require_token)
    }

    #[test]
    fn the_default_config_refuses_a_tokenless_handshake_and_only_an_explicit_off_serves_it_291() {
        // Unset, Compose's empty `${VAR:-}` and a typo all mean REQUIRED: a token-less
        // handshake is refused with the named line. Only an explicit off spelling brings
        // the old rollout mode back, and then the startup line is a WARNING.
        let own = DirectHandshakePayload::Token(RoutingToken([0x45; 32]));
        let foreign = DirectHandshakePayload::Token(RoutingToken([0x99; 32]));
        for unset in [None, Some(""), Some("enforce")] {
            let policy = direct_policy_from_env_291(unset);
            assert_eq!(
                policy.decide(&DirectHandshakePayload::Legacy),
                DirectTokenDecision::RefuseMissing,
                "{unset:?}"
            );
            assert_eq!(policy.decide(&own), DirectTokenDecision::Serve, "{unset:?}");
            assert_eq!(policy.decide(&foreign), DirectTokenDecision::RefuseMismatch, "{unset:?}");
            let line = policy.startup_line();
            assert!(line.contains("REQUIRED") && !line.contains("WARNING"), "{unset:?}: {line}");
        }
        for off in ["0", "false", "off", "no"] {
            let policy = direct_policy_from_env_291(Some(off));
            assert_eq!(
                policy.decide(&DirectHandshakePayload::Legacy),
                DirectTokenDecision::ServeLegacy,
                "{off:?} restores the rollout mode"
            );
            assert_eq!(policy.decide(&own), DirectTokenDecision::Serve, "{off:?}");
            assert_eq!(
                policy.decide(&foreign),
                DirectTokenDecision::RefuseMismatch,
                "{off:?}: a presented token must still match"
            );
            let line = policy.startup_line();
            assert!(line.starts_with("ct-agent: WARNING: "), "{off:?}: {line}");
            assert!(line.contains("OFF") && line.contains("direct_legacy_served"), "{off:?}: {line}");
        }
    }

    #[test]
    fn every_token_line_names_the_same_first_client_release_291() {
        // The client floor is one constant; the refusal line (a literal, so it can stay a
        // `const`) and both startup lines must cite it, or they drift like CADS-Tunnel#575.
        assert!(DIRECT_REFUSED_MISSING.contains(DIRECT_TOKEN_MIN_CLIENT), "{DIRECT_REFUSED_MISSING}");
        assert!(
            DIRECT_REFUSED_MISSING
                .starts_with("ct-agent: direct-connect refused: handshake carried no routing token"),
            "the grep prefix of the #45 line is unchanged"
        );
        for require in [true, false] {
            let line = DirectTokenPolicy::new(RoutingToken([0u8; 32]), require).startup_line();
            assert!(line.contains(DIRECT_TOKEN_MIN_CLIENT), "{line}");
        }
    }

    #[tokio::test]
    async fn the_opt_out_serves_a_tokenless_client_again_and_counts_it_291() {
        // CT_DIRECT_REQUIRE_TOKEN=0 restores the pre-#291 behaviour end to end: the empty
        // payload is served and reaches the origin -- and is counted, because that is the
        // number that says when the opt-out can go. `>`, not `+ 1`: other tests in this
        // binary serve token-less clients in parallel.
        let before = crate::events::EVENT_COUNTS.get(crate::events::DIRECT_LEGACY_SERVED);
        let rig = direct_token_rig(Some(direct_policy_from_env_291(Some("0"))), Vec::new()).await;
        let (dialed, metrics) = direct_token_rig_expect_served(rig, b"opted-out").await;
        assert!(dialed, "origin dialed for the token-less client under the opt-out");
        assert_eq!(metrics.tunnels_opened.get(), 1);
        assert!(crate::events::EVENT_COUNTS.get(crate::events::DIRECT_LEGACY_SERVED) > before);
    }

    #[tokio::test]
    async fn by_default_a_tokenless_client_is_refused_direct_while_the_relay_still_serves_it_291() {
        // ct-agent#291 end to end, nothing stubbed on the agent side: a REAL edge (ct-edge's
        // per-connection handling exactly as its daemon runs it), the REAL agent loop with a
        // direct listener and the DEFAULT configuration, and the two client generations:
        //  1. the pre-#770 ct-client wire form (empty message-1 payload, byte for byte what
        //     `client_noise_exchange` sends) on the direct path: refused before message 2,
        //     the QUIC connection closed by the agent with code 1, the origin never dialed;
        //  2. the same client over the relay, on its own edge connection: served -- the
        //     relayed path does not read the flag. (ct-client's p2p mode retries the relay on
        //     the connection it used for the 'P' query, and ct-edge serves no second stream
        //     on a client connection, so THAT retry times out. A client-side defect older
        //     than #291 that bites on any direct failure; not what this test asserts.)
        //  3. the ct-client this crate is pinned to (CADS-Tunnel v0.4.20), which presents
        //     the token: keeps the direct path under the new default.
        // On the old default (off) step 1 is served instead, so this fails there.
        use ct_common::noise::generate_static_keypair;
        use ct_common::pow::Challenge;
        use ct_common::{Capability, OriginIdentity};
        use ct_edge::state::EdgeState;
        use std::sync::atomic::{AtomicUsize, Ordering::SeqCst};

        // Origin: echoes every connection and counts the dials.
        let origin_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let origin_addr = origin_listener.local_addr().unwrap();
        let origin_dials = Arc::new(AtomicUsize::new(0));
        let dials = Arc::clone(&origin_dials);
        let origin = tokio::spawn(async move {
            while let Ok((mut sock, _)) = origin_listener.accept().await {
                dials.fetch_add(1, SeqCst);
                tokio::spawn(async move {
                    let (mut r, mut w) = sock.split();
                    let _ = tokio::io::copy(&mut r, &mut w).await;
                });
            }
        });

        // Edge: every connection is served the way ct-edge's own accept loop does it.
        let (server, edge_cert) = ct_edge::transport::build_server_endpoint_with_cert().expect("edge");
        let edge_addr = server.local_addr().unwrap();
        let state = Arc::new(EdgeState::<quinn::Connection>::new());
        let st = Arc::clone(&state);
        let edge = tokio::spawn(async move {
            while let Some(incoming) = server.accept().await {
                let st = Arc::clone(&st);
                tokio::spawn(async move {
                    if let Ok(conn) = incoming.await {
                        // difficulty 0: the PoW gate is not what this test is about.
                        let challenge = Challenge { nonce: [0u8; 16], difficulty: 0 };
                        let _ = ct_edge::serve::serve_agent_connection(&conn, &st, &challenge).await;
                        conn.closed().await;
                    }
                });
            }
        });

        // Agent: the DEFAULT configuration -- only the addresses and the direct listener set.
        let (edge_s, origin_s) = (edge_addr.to_string(), origin_addr.to_string());
        let cfg = AgentConfig::from_env_with(|k| match k {
            "CT_AGENT_EDGE" => Some(edge_s.clone()),
            "CT_AGENT_ORIGIN" => Some(origin_s.clone()),
            "CT_AGENT_DIRECT_ADVERTISE" => Some("127.0.0.1".to_string()),
            _ => None,
        })
        .unwrap();
        assert!(cfg.direct_require_token, "the default under test");
        let token = RoutingToken([0x29; 32]);
        let origin_kp = generate_static_keypair();
        let cap = Capability {
            token: token.clone(),
            origin: OriginIdentity(origin_kp.public),
            edge_addr: edge_addr.to_string(),
        };
        let (a_cert, a_token, a_key) = (edge_cert.clone(), token.clone(), origin_kp.private);
        let agent = tokio::spawn(async move {
            let (gate, _) = local_auth::LocalAuthGate::from_env(None, |_| None).unwrap();
            let _ = run_agent(&cfg, a_cert, a_token, Arc::new(vec![a_key]), Arc::new(gate), None).await;
        });
        for _ in 0..500 {
            if state.is_known(&token) && state.direct_endpoint(&token).is_some() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert!(state.is_known(&token), "agent registered over QUIC");

        // The client learns the direct endpoint from the edge ('P'), as ct-client does.
        let q = ct_client::transport::dial_edge(edge_addr, edge_cert.clone()).await.unwrap();
        let (direct_addr, agent_cert) = ct_client::transport::query_direct_endpoint(&q, &token)
            .await
            .unwrap()
            .expect("the agent advertised its direct listener");
        q.close(0u32.into(), b"done");
        let client_priv = generate_static_keypair().private;

        // 1. pre-#770 wire form on the direct path: refused, closed with code 1, no origin dial.
        let conn = ct_client::transport::client_direct_connect(direct_addr, agent_cert.clone(), Duration::from_secs(5))
            .await
            .expect("the QUIC connection itself is accepted");
        let (mut send, mut recv) = conn.open_bi().await.unwrap();
        let legacy = tokio::time::timeout(
            Duration::from_secs(5),
            ct_client::noise::client_noise_exchange(&mut send, &mut recv, &client_priv, &cap, b"legacy"),
        )
        .await
        .expect("refused promptly, not left hanging");
        assert!(legacy.is_err(), "a token-less direct handshake is refused by default");
        let closed = tokio::time::timeout(Duration::from_secs(5), conn.closed())
            .await
            .expect("the agent closes a refused connection itself");
        match closed {
            quinn::ConnectionError::ApplicationClosed(c) => {
                assert_eq!(c.error_code, quinn::VarInt::from(DIRECT_REFUSED_CLOSE_CODE), "the #45 refusal code")
            }
            other => panic!("expected the agent's application close, got {other:?}"),
        }
        assert_eq!(origin_dials.load(SeqCst), 0, "the origin is never dialed for a refused client");

        // 2. the same client over the relay (a fresh edge connection): served.
        let r = ct_client::transport::dial_edge(edge_addr, edge_cert.clone()).await.unwrap();
        let relayed = ct_client::transport::client_tunnel_noise_timed(
            &r,
            &token,
            &cap,
            &client_priv,
            b"via-relay",
            Duration::from_secs(10),
        )
        .await
        .expect("the relayed path still serves the token-less client");
        assert_eq!(relayed, b"via-relay");
        r.close(0u32.into(), b"done");
        assert_eq!(origin_dials.load(SeqCst), 1);

        // 3. the pinned ct-client presents the token: served on the direct path.
        let conn = ct_client::transport::client_direct_connect(direct_addr, agent_cert, Duration::from_secs(5))
            .await
            .unwrap();
        let direct = tokio::time::timeout(
            Duration::from_secs(10),
            ct_client::transport::client_tunnel_direct(&conn, &token, &cap, &client_priv, b"direct"),
        )
        .await
        .expect("no hang")
        .expect("a client that presents the token keeps the direct path");
        assert_eq!(direct, b"direct");
        conn.close(0u32.into(), b"done");
        assert_eq!(origin_dials.load(SeqCst), 2);

        agent.abort();
        edge.abort();
        origin.abort();
    }

    #[tokio::test]
    async fn run_agent_reconnects_after_the_edge_connection_drops() {
        // issue #5 / P1.2b: when the registered edge connection closes, the agent
        // re-dials and re-registers instead of dying.
        use ct_edge::serve::register_agent;
        use ct_edge::state::EdgeState;
        use ct_edge::transport::build_server_endpoint_with_cert;
        use quinn::Connection;
        use std::sync::atomic::{AtomicUsize, Ordering::SeqCst};
        use std::sync::Arc;

        let (server, cert) = build_server_endpoint_with_cert().expect("edge");
        let addr = server.local_addr().unwrap();
        let state = Arc::new(EdgeState::<Connection>::new());
        let regs = Arc::new(AtomicUsize::new(0));

        let state_e = state.clone();
        let regs_e = regs.clone();
        let edge = tokio::spawn(async move {
            // First registration, then close the connection to force a reconnect.
            let c1 = server.accept().await.unwrap().await.unwrap();
            register_agent(&c1, &state_e).await.unwrap();
            regs_e.fetch_add(1, SeqCst);
            c1.close(0u32.into(), b"drop");
            // A second registration proves the agent reconnected + re-registered.
            let c2 = server.accept().await.unwrap().await.unwrap();
            register_agent(&c2, &state_e).await.unwrap();
            regs_e.fetch_add(1, SeqCst);
            c2.closed().await;
        });

        let cfg = AgentConfig::parse(&addr.to_string(), "127.0.0.1:9").unwrap();
        let agent = tokio::spawn(async move {
            let (gate, _) = local_auth::LocalAuthGate::from_env(None, |_| None).unwrap();
            let _ = run_agent(
                &cfg,
                cert,
                RoutingToken([1u8; 32]),
                std::sync::Arc::new(vec![[0u8; 32]]),
                std::sync::Arc::new(gate),
                None,
            )
            .await;
        });

        // Initial registration + one reconnect, within the backoff window.
        for _ in 0..400 {
            if regs.load(SeqCst) >= 2 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert_eq!(
            regs.load(SeqCst),
            2,
            "agent re-registered after the edge connection dropped"
        );
        agent.abort();
        edge.abort();
    }

    /// ct-agent#504: the edge closes the agent's connection with its restart code and is not
    /// reachable for a while (its listener comes back only after the first redial timed out).
    /// Inside the restart window a failed dial is retried on QUIC after about a second -- the
    /// agent must not leave for the TLS-TCP fallback, whose reprobe would only try QUIC again
    /// after 30 s. Real time, about 8 s.
    #[tokio::test]
    async fn run_agent_keeps_redialling_quic_after_the_edge_announced_its_restart_504() {
        use ct_edge::serve::register_agent;
        use ct_edge::state::EdgeState;
        use ct_edge::transport::build_server_endpoint_with_cert;
        use quinn::Connection;
        use std::sync::atomic::{AtomicUsize, Ordering::SeqCst};

        let (server, cert) = build_server_endpoint_with_cert().expect("edge");
        let addr = server.local_addr().unwrap();
        let state = Arc::new(EdgeState::<Connection>::new());
        let regs = Arc::new(AtomicUsize::new(0));

        let (state_e, regs_e) = (state.clone(), regs.clone());
        let edge = tokio::spawn(async move {
            let c1 = server.accept().await.unwrap().await.unwrap();
            register_agent(&c1, &state_e).await.unwrap();
            regs_e.fetch_add(1, SeqCst);
            c1.close(EDGE_RESTARTING_CLOSE_CODE.into(), b"edge restarting");
            // The new edge process is not listening yet: the agent's next dial runs into its
            // 5 s timeout.
            tokio::time::sleep(Duration::from_secs(7)).await;
            loop {
                let Ok(c2) = server.accept().await.unwrap().await else { continue };
                if register_agent(&c2, &state_e).await.is_ok() {
                    regs_e.fetch_add(1, SeqCst);
                    c2.closed().await;
                    break;
                }
            }
        });

        let cfg = AgentConfig::parse(&addr.to_string(), "127.0.0.1:9").unwrap();
        let agent = tokio::spawn(async move {
            let (gate, _) = local_auth::LocalAuthGate::from_env(None, |_| None).unwrap();
            let _ = run_agent(&cfg, cert, RoutingToken([4u8; 32]), Arc::new(vec![[0u8; 32]]), Arc::new(gate), None).await;
        });

        let back = tokio::time::timeout(Duration::from_secs(20), async {
            while regs.load(SeqCst) < 2 {
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        })
        .await;
        agent.abort();
        edge.abort();
        assert!(back.is_ok(), "the agent re-registered over QUIC within the restart window");
    }

    /// #245 review: pins re-resolution at the place it has to happen -- inside the reconnect
    /// loop. The edge's name answers A; A registers the agent, then goes away for good; the name
    /// now answers B. The agent must end up registered at B. Resolving once before the loop
    /// (the pre-#245 shape) keeps dialing the dead A forever.
    #[tokio::test]
    async fn run_agent_follows_its_edge_name_to_a_new_address() {
        use ct_edge::serve::register_agent;
        use ct_edge::state::EdgeState;
        use quinn::Connection;
        use rustls::pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer};

        // Two edges with one certificate, as one edge that moved.
        let certified = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
        let cert = certified.cert.der().clone();
        let endpoint = || {
            let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(certified.key_pair.serialize_der()));
            let cfg = ct_common::tls_provider::quic_server_config(vec![cert.clone()], key).unwrap();
            quinn::Endpoint::server(cfg, "127.0.0.1:0".parse().unwrap()).unwrap()
        };
        let (edge_a, edge_b) = (endpoint(), endpoint());
        let (addr_a, addr_b) = (edge_a.local_addr().unwrap(), edge_b.local_addr().unwrap());
        let host = "moved.edge.test:4433";
        crate::config::test_dns::set(host, vec![addr_a]);

        let (st_a, st_b) = (Arc::new(EdgeState::<Connection>::new()), Arc::new(EdgeState::<Connection>::new()));
        let registered_at_b = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let flag_b = Arc::clone(&registered_at_b);
        let at_a = tokio::spawn(async move {
            let conn = edge_a.accept().await.unwrap().await.unwrap();
            register_agent(&conn, &st_a).await.unwrap();
            // The edge moves: the name now points at B, and A is gone for good.
            crate::config::test_dns::set(host, vec![addr_b]);
            conn.close(0u32.into(), b"moved");
            edge_a.close(0u32.into(), b"moved");
        });
        let at_b = tokio::spawn(async move {
            let conn = edge_b.accept().await.unwrap().await.unwrap();
            register_agent(&conn, &st_b).await.unwrap();
            flag_b.store(true, std::sync::atomic::Ordering::SeqCst);
            conn.closed().await;
        });

        let mut cfg = AgentConfig::parse(&addr_a.to_string(), "127.0.0.1:9").unwrap();
        cfg.edge_host = Some(host.to_string());
        let agent = tokio::spawn(async move {
            let (gate, _) = local_auth::LocalAuthGate::from_env(None, |_| None).unwrap();
            let _ = run_agent(&cfg, cert, RoutingToken([7u8; 32]), Arc::new(vec![[0u8; 32]]), Arc::new(gate), None).await;
        });

        at_a.await.unwrap();
        let moved = tokio::time::timeout(Duration::from_secs(30), async {
            while !registered_at_b.load(std::sync::atomic::Ordering::SeqCst) {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await;
        agent.abort();
        at_b.abort();
        assert!(moved.is_ok(), "the agent re-resolved its edge name and registered at the new address");
    }

    /// ct-agent#15 acceptance for the ping-capable role, end to end through the
    /// real `tcp_connect_register_serve`: a 'K'-aware Edge admits the Agent,
    /// keeps the parked connection busy with real payload PING/PONG round trips,
    /// then writes STOP and splices a Client in — and the Noise tunnel to the
    /// origin still completes on that same stream. This is the whole point of
    /// the change: the ping traffic must keep a middlebox from tearing the
    /// parked connection down WITHOUT disturbing the tunnel that follows.
    #[tokio::test]
    async fn tcp_fallback_ping_capable_role_pings_while_parked_then_serves_noise() {
        use ct_common::noise::{client_handshake_for, frame, generate_static_keypair};
        use ct_common::{Capability, OriginIdentity};
        use ct_edge::pki::{build_dual_edge_from_ca, Ca};
        use std::net::Ipv4Addr;

        let (origin_addr, origin) = echo_origin().await;

        let ca = Ca::new("k-e2e-ca").unwrap();
        let (_ep, tcp_listener, acceptor, ca_root) = build_dual_edge_from_ca(
            &ca,
            (Ipv4Addr::LOCALHOST, 0).into(),
            (Ipv4Addr::LOCALHOST, 0).into(),
            vec!["localhost".to_string()],
        )
        .await
        .unwrap();
        let tcp_addr = tcp_listener.local_addr().unwrap();

        let token = RoutingToken([0x6b; 32]);
        let origin_kp = generate_static_keypair();
        let client_kp = generate_static_keypair();
        let cap = Capability {
            token: token.clone(),
            origin: OriginIdentity(origin_kp.public),
            edge_addr: tcp_addr.to_string(),
        };

        // Mock 'K'-aware Edge: admit, ping while parked, STOP, then play the
        // relayed Client by driving the Noise handshake on the same stream.
        let t = token.clone();
        let client_priv = client_kp.private;
        let edge = tokio::spawn(async move {
            let (tcp, _) = tcp_listener.accept().await.unwrap();
            let mut tls = acceptor.accept(tcp).await.unwrap();
            let mut hdr = [0u8; 33];
            tls.read_exact(&mut hdr).await.unwrap();
            assert_eq!(hdr[0], b'K', "agent registers as ping-capable");
            assert_eq!(&hdr[1..], &t.0, "token echoed");
            tls.write_all(b"OK").await.unwrap();
            tls.flush().await.unwrap();

            // Parked: real payload round trips, each fully awaited before the
            // next, exactly as the Edge's park_and_ping does.
            for c in [0u64, 1] {
                let mut ping = [0u8; 9];
                ping[0] = 0xF9;
                ping[1..].copy_from_slice(&c.to_be_bytes());
                tls.write_all(&ping).await.unwrap();
                tls.flush().await.unwrap();
                let mut pong = [0u8; 9];
                tls.read_exact(&mut pong).await.unwrap();
                assert_eq!(pong[0], 0xFA, "PONG magic");
                assert_eq!(
                    u64::from_be_bytes(pong[1..].try_into().unwrap()),
                    c,
                    "PONG echoes the counter"
                );
            }

            // A Client arrived: STOP, then relayed bytes — written back to back,
            // so this also proves the Agent stops reading ping frames at exactly
            // the right byte rather than eating handshake bytes.
            tls.write_all(&[0xFB]).await.unwrap();
            let (mut recv, mut send) = split(tls);
            let mut hs = client_handshake_for(&client_priv, &cap).unwrap();
            let mut buf = vec![0u8; 65535];
            let mut tmp = vec![0u8; 65535];
            let n = hs.write_message(&[], &mut buf).unwrap();
            send.write_all(&frame(&buf[..n])).await.unwrap();
            send.flush().await.unwrap();
            let m2 = read_frame(&mut recv).await.unwrap();
            hs.read_message(&m2, &mut tmp).unwrap();
            let mut transport = hs.into_transport_mode().unwrap();
            let n = transport.write_message(b"ping-role", &mut buf).unwrap();
            send.write_all(&frame(&buf[..n])).await.unwrap();
            send.flush().await.unwrap();
            let resp = read_frame(&mut recv).await.unwrap();
            let n = transport.read_message(&resp, &mut tmp).unwrap();
            tmp[..n].to_vec()
        });

        let mut cfg = AgentConfig::parse(&tcp_addr.to_string(), &origin_addr.to_string()).unwrap();
        cfg.tcp_fallback_pool_size = 1;
        let origin_priv = origin_kp.private;
        let agent = tokio::spawn(async move {
            let (gate, _) = local_auth::LocalAuthGate::from_env(None, |_| None).unwrap();
            let _ =
                run_agent_tcp_fallback(&cfg, ca_root, token, Arc::new(vec![origin_priv]), Arc::new(gate))
                    .await;
        });

        let echoed = tokio::time::timeout(Duration::from_secs(15), edge)
            .await
            .expect("ping-capable round trip timed out")
            .unwrap();
        assert_eq!(
            echoed, b"ping-role",
            "the Noise tunnel completes on a stream that carried a ping phase first"
        );
        agent.abort();
        let _ = origin.await;
    }

    /// scimbe/ct-agent#524: a state directory with an agent key and a binding for `token`.
    fn tcp_proof_key_files(token: &RoutingToken) -> (tempfile::TempDir, crate::agent_key::AgentKeyFiles, ed25519_dalek::VerifyingKey) {
        use ct_common::agent_binding::{AgentBinding, SignedAgentBinding};
        use sha2::{Digest, Sha256};
        let dir = tempfile::tempdir().unwrap();
        let identity = crate::identity::AgentIdentity::generate();
        identity.save_secret_to(&dir.path().join("agent-key.key")).unwrap();
        let issuer = ed25519_dalek::SigningKey::from_bytes(&[0x53; 32]);
        let issued_at = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs() - 60;
        let binding = AgentBinding {
            tunnel_id: "tunnel-tcp".to_string(),
            token_hash: Sha256::digest(token.0).into(),
            agent_pubkey: identity.public_key_bytes(),
            issued_at,
            expires_at: issued_at + 3600,
        };
        std::fs::write(dir.path().join("agent-key.binding"), SignedAgentBinding::mint(&issuer, binding).encode()).unwrap();
        let files = crate::agent_key::AgentKeyFiles::from_env_with(&|k| (k == "CT_AGENT_STATE_DIR").then(|| dir.path().display().to_string()))
            .unwrap()
            .unwrap();
        (dir, files, issuer.verifying_key())
    }

    /// The agent with a key registers over the fallback WITH the proof ('P' + 'K'), signed over the
    /// exporter value of the very TLS session the edge sees; against an edge that predates 'P' it
    /// costs one dropped connection and then registers exactly as before ('K' on a fresh dial).
    #[tokio::test]
    async fn tcp_fallback_registers_with_the_key_proof_and_as_before_on_an_old_edge() {
        use ct_edge::pki::{build_dual_edge_from_ca, Ca};
        use std::net::Ipv4Addr;
        for new_edge in [true, false] {
            let ca = Ca::new("p-e2e-ca").unwrap();
            let (_ep, tcp_listener, acceptor, ca_root) = build_dual_edge_from_ca(
                &ca,
                (Ipv4Addr::LOCALHOST, 0).into(),
                (Ipv4Addr::LOCALHOST, 0).into(),
                vec!["localhost".to_string()],
            )
            .await
            .unwrap();
            let tcp_addr = tcp_listener.local_addr().unwrap();
            let token = RoutingToken([0x6c; 32]);
            let (_dir, files, issuer_pub) = tcp_proof_key_files(&token);
            let (origin_addr, origin) = echo_origin().await;
            let t = token.clone();
            // The mock edge: roles seen, in order, and whether a proof verified.
            let edge = tokio::spawn(async move {
                let mut seen: Vec<u8> = Vec::new();
                let mut verified = false;
                for _ in 0..2 {
                    let (tcp, _) = tcp_listener.accept().await.unwrap();
                    let mut tls = acceptor.accept(tcp).await.unwrap();
                    let mut role = [0u8; 1];
                    tls.read_exact(&mut role).await.unwrap();
                    seen.push(role[0]);
                    if role[0] == b'P' {
                        if !new_edge {
                            drop(tls); // what an edge without 'P' does with an unknown role byte
                            continue;
                        }
                        let mut hdr = [0u8; 33];
                        tls.read_exact(&mut hdr).await.unwrap();
                        assert_eq!(hdr[0], b'K');
                        assert_eq!(&hdr[1..], &t.0);
                        let nonce = [0x77u8; 32];
                        tls.write_all(&nonce).await.unwrap();
                        let mut len = [0u8; 2];
                        tls.read_exact(&mut len).await.unwrap();
                        let mut binding = vec![0u8; u16::from_be_bytes(len) as usize];
                        tls.read_exact(&mut binding).await.unwrap();
                        let mut sig = [0u8; 64];
                        tls.read_exact(&mut sig).await.unwrap();
                        let mut channel = [0u8; 32];
                        tls.get_ref().1.export_keying_material(&mut channel[..], ct_common::agent_binding::CHANNEL_BINDING_LABEL, None).unwrap();
                        let signed = ct_common::agent_binding::SignedAgentBinding::decode(&binding).unwrap();
                        let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs();
                        verified = ct_common::agent_binding::verify_registration_v2(&[issuer_pub.to_bytes()], &signed, &t.0, &nonce, &channel, &sig, now).is_ok();
                        tls.write_all(b"OK").await.unwrap();
                        tls.flush().await.unwrap();
                        tokio::time::sleep(Duration::from_secs(5)).await;
                        return (seen, verified);
                    }
                    // A plain registration ('K'): token, OK, hold.
                    let mut tok = [0u8; 32];
                    tls.read_exact(&mut tok).await.unwrap();
                    tls.write_all(b"OK").await.unwrap();
                    tls.flush().await.unwrap();
                    tokio::time::sleep(Duration::from_secs(5)).await;
                    return (seen, verified);
                }
                (seen, verified)
            });
            let mut cfg = AgentConfig::parse(&tcp_addr.to_string(), &origin_addr.to_string()).unwrap();
            cfg.tcp_fallback_pool_size = 1;
            cfg.agent_key = Some(files);
            let agent = tokio::spawn(async move {
                let (gate, _) = local_auth::LocalAuthGate::from_env(None, |_| None).unwrap();
                let _ = run_agent_tcp_fallback(&cfg, ca_root, token, Arc::new(vec![[0u8; 32]]), Arc::new(gate)).await;
            });
            let (seen, verified) = tokio::time::timeout(Duration::from_secs(20), edge).await.expect("the mock edge saw a registration").unwrap();
            agent.abort();
            if new_edge {
                assert_eq!(seen, vec![b'P'], "one registration, with the proof");
                assert!(verified, "the proof verifies over the edge's own exporter value of that connection");
            } else {
                assert_eq!(seen, vec![b'P', b'K'], "one dropped 'P', then exactly the old registration");
                assert!(!verified);
            }
            origin.abort();
        }
    }

    /// A test-side Edge peer for the framed relay: the two halves of the duplex,
    /// each wrapped in the very codec the real Edge uses. One owner for the write
    /// half, exactly as the #528 contract demands of both endpoints.
    fn edge_peer(
        s: tokio::io::DuplexStream,
    ) -> (
        fallback_framing::FrameReader<tokio::io::ReadHalf<tokio::io::DuplexStream>>,
        fallback_framing::FrameWriter<tokio::io::WriteHalf<tokio::io::DuplexStream>>,
    ) {
        let (r, w) = split(s);
        (fallback_framing::FrameReader::new(r), fallback_framing::FrameWriter::new(w))
    }

    /// #528: the framed relay's round trip, driven from the Edge side with the very
    /// codec the Edge uses. Everything the Edge writes is a frame; everything the
    /// Origin says comes back as a frame; and the Origin itself never sees framing.
    /// Also pins the termination contract: once FIN has passed BOTH ways the agent
    /// closes the hop instead of keepaliving a finished relay forever.
    #[tokio::test]
    async fn the_framed_relay_unframes_to_the_origin_and_reframes_the_response() {
        // The Origin asserts the concatenation itself with a read_exact: the relay
        // forwards each DATA frame as its own write, so a plain single `read` here
        // would race the second one and make the test flaky rather than wrong.
        let ol = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let origin_addr = ol.local_addr().unwrap();
        let origin = tokio::spawn(async move {
            let (mut sock, _) = ol.accept().await.unwrap();
            let mut got = [0u8; 14];
            sock.read_exact(&mut got).await.unwrap();
            assert_eq!(&got, b"GET / HTTP/1.1", "the Origin sees raw bytes -- no framing reaches it");
            // The agent must have half-closed us on the peer's FIN, so this is EOF.
            assert_eq!(sock.read(&mut [0u8; 1]).await.unwrap(), 0, "a received FIN half-closes the Origin");
            sock.write_all(b"HTTP/1.1 200 OK").await.unwrap();
            sock.shutdown().await.unwrap();
        });
        let (edge_side, agent_side) = tokio::io::duplex(1 << 16);
        let relay =
            tokio::spawn(async move { serve_framed_duplex_to_origin(agent_side, origin_addr).await });
        let (mut er, mut ew) = edge_peer(edge_side);

        // Two DATA frames, then the in-band half-close: the Origin must receive the
        // concatenation, unframed -- relay chunking is not request structure.
        ew.data(b"GET / ").await.unwrap();
        ew.data(b"HTTP/1.1").await.unwrap();
        ew.fin().await.unwrap();

        let mut got = Vec::new();
        let mut saw_fin = false;
        loop {
            match er.next().await.expect("relay framing stays valid") {
                Some(fallback_framing::Frame::Data(d)) => got.extend_from_slice(&d),
                Some(fallback_framing::Frame::Keepalive { counter, .. }) => {
                    ew.keepalive_ack(counter).await.unwrap()
                }
                Some(fallback_framing::Frame::KeepaliveAck { .. }) => {}
                Some(fallback_framing::Frame::Fin) => saw_fin = true,
                // The agent closed the hop -- which it may only do once BOTH sides
                // have FINed, so reaching this proves the termination rule.
                None => break,
            }
        }
        assert_eq!(got, b"HTTP/1.1 200 OK", "the Origin's raw response comes back framed");
        assert!(saw_fin, "Origin EOF is signalled in-band with FIN, not by tearing down TCP");

        relay.await.unwrap().expect("the framed relay ends cleanly");
        let _ = origin.await;
    }

    #[tokio::test]
    async fn the_framed_relay_acks_keepalives_and_never_forwards_them_to_the_origin() {
        // Two rules at once. (a) A keepalive is injectable at ANY frame boundary --
        // before a request, between its chunks, after it -- and must never reach the
        // Origin; a single leaked byte would corrupt the very request the keepalive
        // exists to protect. (b) The ACK is bounded (PING-flood class, cf.
        // CVE-2019-9512): only a counter strictly greater than the last one acked
        // earns a reply, so a flood with a constant counter earns nothing.
        let ol = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let origin_addr = ol.local_addr().unwrap();
        let origin = tokio::spawn(async move {
            let (mut sock, _) = ol.accept().await.unwrap();
            let mut got = [0u8; 4];
            sock.read_exact(&mut got).await.unwrap();
            assert_eq!(&got, b"ABCD", "exactly the DATA payloads reached the Origin");
            assert_eq!(sock.read(&mut [0u8; 1]).await.unwrap(), 0, "no keepalive leaked in behind them");
            sock.write_all(b"done").await.unwrap();
            sock.shutdown().await.unwrap();
        });
        let (edge_side, agent_side) = tokio::io::duplex(1 << 16);
        let relay =
            tokio::spawn(async move { serve_framed_duplex_to_origin(agent_side, origin_addr).await });
        let (mut er, mut ew) = edge_peer(edge_side);

        ew.keepalive(1).await.unwrap();
        ew.data(b"AB").await.unwrap();
        ew.keepalive(1).await.unwrap(); // repeat -- must NOT be acked
        ew.data(b"CD").await.unwrap();
        ew.keepalive(2).await.unwrap();
        ew.fin().await.unwrap();

        let mut acks = Vec::new();
        let mut got = Vec::new();
        loop {
            match er.next().await.expect("relay framing stays valid") {
                Some(fallback_framing::Frame::KeepaliveAck { counter }) => acks.push(counter),
                Some(fallback_framing::Frame::Data(d)) => got.extend_from_slice(&d),
                Some(fallback_framing::Frame::Keepalive { counter, .. }) => {
                    ew.keepalive_ack(counter).await.unwrap()
                }
                Some(fallback_framing::Frame::Fin) => {}
                None => break,
            }
        }
        assert_eq!(acks, vec![1, 2], "every ack-worthy keepalive is acked, the repeat is not");
        assert_eq!(got, b"done", "the Origin answered the un-keepalived request");

        relay.await.unwrap().expect("the framed relay ends cleanly");
        let _ = origin.await;
    }

    #[tokio::test(start_paused = true)]
    async fn the_framed_relay_keepalives_while_the_origin_is_silent() {
        // The regression this whole feature exists for (#528): an in-flight request
        // whose Origin says nothing for a long time -- an LLM cold model load -- used
        // to leave the hop completely silent, and the middlebox dropped it. Under a
        // paused clock, prove the agent puts real payload on the wire during exactly
        // that silence, at the 8s cadence and with monotonic counters, WITHOUT
        // touching the Origin's answer.
        let ol = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let origin_addr = ol.local_addr().unwrap();
        let slow_origin = tokio::spawn(async move {
            let (mut sock, _) = ol.accept().await.unwrap();
            let mut buf = [0u8; 64];
            let n = sock.read(&mut buf).await.unwrap();
            assert_eq!(&buf[..n], b"prompt");
            // "Cold model load": far longer than the ~10-15s middlebox idle timeout.
            tokio::time::sleep(Duration::from_secs(45)).await;
            sock.write_all(b"answer").await.unwrap();
            sock.shutdown().await.unwrap();
        });

        let (edge_side, agent_side) = tokio::io::duplex(1 << 16);
        let relay =
            tokio::spawn(async move { serve_framed_duplex_to_origin(agent_side, origin_addr).await });
        let (mut er, mut ew) = edge_peer(edge_side);
        ew.data(b"prompt").await.unwrap();

        let mut counters = Vec::new();
        let mut answer = Vec::new();
        loop {
            match er.next().await.expect("relay framing stays valid") {
                Some(fallback_framing::Frame::Keepalive { counter, should_ack }) => {
                    assert!(should_ack, "a monotonically rising counter is always ack-worthy");
                    counters.push(counter);
                    // Answering matters: an unanswered keepalive is what the 24s
                    // dead-verdict is for, and 45s of silence would trip it.
                    ew.keepalive_ack(counter).await.unwrap();
                }
                Some(fallback_framing::Frame::Data(d)) => answer.extend_from_slice(&d),
                Some(fallback_framing::Frame::Fin) => ew.fin().await.unwrap(),
                Some(fallback_framing::Frame::KeepaliveAck { .. }) => {}
                None => break,
            }
        }
        assert_eq!(answer, b"answer", "the response still arrives intact");
        assert!(
            counters.len() >= 4,
            "45s of Origin silence must produce keepalives at the {}s cadence, got {}",
            KEEPALIVE_INTERVAL.as_secs(),
            counters.len()
        );
        let mut sorted = counters.clone();
        sorted.dedup();
        assert!(
            counters.windows(2).all(|w| w[1] > w[0]) && sorted == counters,
            "keepalive counters must rise strictly, or the peer's bounded ACK would drop them: {counters:?}"
        );

        relay.await.unwrap().expect("the framed relay ends cleanly");
        let _ = slow_origin.await;
    }

    #[tokio::test(start_paused = true)]
    async fn the_framed_relay_declares_a_peer_that_never_acks_dead() {
        // The other half of the bidirectional keepalive: it is not just middlebox
        // food, it is this side's liveness probe. A peer that has silently gone away
        // (or a path that black-holes) leaves our keepalives unanswered, and the
        // relay must give up on its own -- TCP's keepalive on this socket would take
        // ~200s to notice, by which time the browser is long gone. Nothing else here
        // ever ends: the Origin never answers and the Edge never closes.
        let ol = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let origin_addr = ol.local_addr().unwrap();
        let mute_origin = tokio::spawn(async move {
            let (mut sock, _) = ol.accept().await.unwrap();
            let mut buf = [0u8; 64];
            let _ = sock.read(&mut buf).await.unwrap();
            std::future::pending::<()>().await;
        });

        let (edge_side, agent_side) = tokio::io::duplex(1 << 16);
        let relay =
            tokio::spawn(async move { serve_framed_duplex_to_origin(agent_side, origin_addr).await });
        let (_er, mut ew) = edge_peer(edge_side);
        ew.data(b"prompt").await.unwrap();

        let err = tokio::time::timeout(Duration::from_secs(120), relay)
            .await
            .expect("the relay must give up on its own, not hang")
            .unwrap()
            .expect_err("an unanswered keepalive past the dead-verdict must end the relay");
        assert!(
            err.to_string().contains("dead"),
            "the error must name the liveness verdict, got: {err}"
        );
        mute_origin.abort();
    }

    #[tokio::test]
    async fn the_framed_relay_dials_the_origin_only_on_the_first_non_empty_data_frame() {
        // #528 finding 16. The lazy dial exists because a fallback registration can
        // sit parked arbitrarily long before a real Client shows up, and an Origin
        // connection opened early enough can idle past the Origin's own keep-alive
        // timeout, so the FIRST real request lands on an already-dead connection
        // (the #229 follow-up documented on serve_duplex_to_origin). Framing adds two
        // new ways to trip that trigger prematurely -- a keepalive, and an empty DATA
        // frame, which the codec defines as a no-op and never an EOF. Neither may
        // count as "the client spoke".
        let ol = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let origin_addr = ol.local_addr().unwrap();
        let dialed = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let dialed_w = dialed.clone();
        let origin = tokio::spawn(async move {
            let (mut sock, _) = ol.accept().await.unwrap();
            dialed_w.store(true, std::sync::atomic::Ordering::SeqCst);
            let mut b = [0u8; 64];
            let n = sock.read(&mut b).await.unwrap();
            assert_eq!(&b[..n], b"real request");
            sock.write_all(b"ok").await.unwrap();
            sock.shutdown().await.unwrap();
        });

        let (edge_side, agent_side) = tokio::io::duplex(1 << 16);
        let relay =
            tokio::spawn(async move { serve_framed_duplex_to_origin(agent_side, origin_addr).await });
        let (mut er, mut ew) = edge_peer(edge_side);

        // Everything that is NOT a client speaking.
        ew.keepalive(1).await.unwrap();
        ew.data(b"").await.unwrap();
        ew.keepalive(2).await.unwrap();
        // Drain the two ACKs, which also proves the frames were processed and not
        // merely sitting unread in the buffer while we assert below.
        for _ in 0..2 {
            match er.next().await.unwrap() {
                Some(fallback_framing::Frame::KeepaliveAck { .. }) => {}
                other => panic!("expected a keepalive ack, got {other:?}"),
            }
        }
        assert!(
            !dialed.load(std::sync::atomic::Ordering::SeqCst),
            "neither a keepalive nor an empty DATA frame may dial the Origin"
        );

        // Now a client actually speaks.
        ew.data(b"real request").await.unwrap();
        ew.fin().await.unwrap();
        let mut got = Vec::new();
        loop {
            match er.next().await.expect("relay framing stays valid") {
                Some(fallback_framing::Frame::Data(d)) => got.extend_from_slice(&d),
                Some(fallback_framing::Frame::Keepalive { counter, .. }) => {
                    ew.keepalive_ack(counter).await.unwrap()
                }
                Some(_) => {}
                None => break,
            }
        }
        assert!(dialed.load(std::sync::atomic::Ordering::SeqCst), "a non-empty DATA frame dials it");
        assert_eq!(got, b"ok");

        relay.await.unwrap().expect("the framed relay ends cleanly");
        let _ = origin.await;
    }


    #[tokio::test]
    async fn an_empty_browser_connect_terminates_both_sides_instead_of_hanging() {
        // #528 review I2. A browser that connects and immediately closes without
        // speaking -- a TLS probe, an uptime check, a user hitting Escape -- gives
        // the relay a peer FIN and NO non-empty DATA, so the Origin is never dialed.
        // The relay must still finish: our data direction is over, so the peer is
        // owed a FIN, and once FIN has passed both ways the hop closes.
        //
        // The bound below is the real assertion, and it has to wrap the WHOLE
        // scenario rather than each read: the broken version is not slow, it is
        // non-terminating, and it stays lively while it hangs -- the agent keeps
        // injecting keepalives every 8s and this side keeps ACKing them, so a
        // per-read timeout never fires and the test would hang until something
        // external killed it (verified: it did exactly that). A correct relay
        // finishes this in milliseconds, so the bound is only ever paid on a
        // regression.
        let ol = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let origin_addr = ol.local_addr().unwrap();
        let dialed = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let dialed_w = dialed.clone();
        let origin = tokio::spawn(async move {
            let _ = ol.accept().await;
            dialed_w.store(true, std::sync::atomic::Ordering::SeqCst);
        });

        let (edge_side, agent_side) = tokio::io::duplex(1 << 16);
        let relay =
            tokio::spawn(async move { serve_framed_duplex_to_origin(agent_side, origin_addr).await });

        let scenario = async {
            let (mut er, mut ew) = edge_peer(edge_side);
            // The browser said nothing at all: straight to FIN.
            ew.fin().await.unwrap();
            let mut saw_fin = false;
            loop {
                match er.next().await.expect("relay framing stays valid") {
                    Some(fallback_framing::Frame::Fin) => saw_fin = true,
                    Some(fallback_framing::Frame::Keepalive { counter, .. }) => {
                        ew.keepalive_ack(counter).await.unwrap()
                    }
                    Some(other) => panic!("nothing but a FIN is owed here, got {other:?}"),
                    None => break, // the agent shut the hop down: both FINs are through
                }
            }
            assert!(saw_fin, "the agent owes an explicit FIN even when it never dialed the Origin");
            relay
                .await
                .unwrap()
                .expect("an empty browser connect is a clean end, not an error");
        };
        tokio::time::timeout(Duration::from_secs(30), scenario)
            .await
            .expect("the relay must terminate on a FIN-without-data, not keepalive forever");
        assert!(
            !dialed.load(std::sync::atomic::Ordering::SeqCst),
            "and the Origin was never dialed for a browser that never spoke"
        );
        origin.abort();
    }

    #[tokio::test]
    async fn an_empty_browser_connect_that_ends_in_a_clean_eof_terminates_too() {
        // #528 review A1: the twin of the test above, for the IMPLICIT FIN. The
        // codec defines a clean EOF at a frame boundary as a FIN, and a conforming
        // peer may end that way instead of sending 0xFE -- so this path is legal and
        // must terminate identically. It is also a DIFFERENT code path: the explicit
        // FIN releases the dial channel inside the frame loop, whereas here the loop
        // simply ends and the body's locals (the dial channel, the writer queue
        // sender) are what must be released. Testing only the explicit path would
        // leave the two fixes that cover this one unexercised.
        let ol = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let origin_addr = ol.local_addr().unwrap();
        let dialed = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let dialed_w = dialed.clone();
        let origin = tokio::spawn(async move {
            let _ = ol.accept().await;
            dialed_w.store(true, std::sync::atomic::Ordering::SeqCst);
        });

        let (edge_side, agent_side) = tokio::io::duplex(1 << 16);
        let relay =
            tokio::spawn(async move { serve_framed_duplex_to_origin(agent_side, origin_addr).await });

        let scenario = async {
            let (mut er, mut ew) = edge_peer(edge_side);
            // No frame at all: just half-close, which the contract reads as a FIN.
            ew.shutdown().await.unwrap();
            let mut saw_fin = false;
            loop {
                match er.next().await.expect("relay framing stays valid") {
                    Some(fallback_framing::Frame::Fin) => saw_fin = true,
                    Some(fallback_framing::Frame::Keepalive { counter, .. }) => {
                        // The write half is shut; a keepalive here would mean the
                        // relay failed to notice the EOF at all.
                        panic!("unexpected keepalive {counter} after a clean EOF")
                    }
                    Some(other) => panic!("nothing but a FIN is owed here, got {other:?}"),
                    None => break,
                }
            }
            assert!(saw_fin, "an implicit FIN is answered with a real one, like the explicit case");
            relay.await.unwrap().expect("a clean EOF is a clean end, not an error");
        };
        tokio::time::timeout(Duration::from_secs(30), scenario)
            .await
            .expect("the relay must terminate on a clean EOF, not keepalive forever");
        assert!(
            !dialed.load(std::sync::atomic::Ordering::SeqCst),
            "and the Origin was never dialed for a browser that never spoke"
        );
        origin.abort();
    }

    #[tokio::test(start_paused = true)]
    async fn a_peer_fin_with_a_keepalive_still_outstanding_is_a_clean_end_not_a_dead_verdict() {
        // #528 contract: inject until BOTH FINs, but judge only until the PEER's FIN.
        // A half-closed peer is winding down and may legitimately stop ACKing; if the
        // outstanding set survived its FIN, an ordinary shutdown would trip the 24s
        // dead verdict and return an error -- a spurious failure plus a pointless
        // redial on a connection that ended correctly. Set that up exactly: leave a
        // keepalive unanswered, FIN, and then stay silent well past the verdict.
        let ol = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let origin_addr = ol.local_addr().unwrap();
        let origin = tokio::spawn(async move {
            let (mut sock, _) = ol.accept().await.unwrap();
            let mut b = [0u8; 64];
            let _ = sock.read(&mut b).await.unwrap();
            // Far longer than KEEPALIVE_DEAD_AFTER, so a surviving verdict would fire.
            tokio::time::sleep(Duration::from_secs(60)).await;
            sock.write_all(b"late answer").await.unwrap();
            sock.shutdown().await.unwrap();
        });

        let (edge_side, agent_side) = tokio::io::duplex(1 << 16);
        let relay =
            tokio::spawn(async move { serve_framed_duplex_to_origin(agent_side, origin_addr).await });
        let (mut er, mut ew) = edge_peer(edge_side);
        ew.data(b"request").await.unwrap();

        // Take exactly one keepalive and DON'T ack it -- that is the outstanding
        // counter -- then half-close and go quiet.
        loop {
            match er.next().await.unwrap() {
                Some(fallback_framing::Frame::Keepalive { .. }) => break,
                Some(_) => {}
                None => panic!("the hop closed before the first keepalive"),
            }
        }
        ew.fin().await.unwrap();

        // Everything after the peer's FIN must still work: no verdict, and the late
        // response still crosses.
        let mut answer = Vec::new();
        loop {
            match er.next().await.expect("no dead verdict may fire after the peer's FIN") {
                Some(fallback_framing::Frame::Data(d)) => answer.extend_from_slice(&d),
                Some(fallback_framing::Frame::Keepalive { .. }) => {} // still injected, still unacked
                Some(_) => {}
                None => break,
            }
        }
        assert_eq!(answer, b"late answer", "the in-flight direction still completes");
        relay
            .await
            .unwrap()
            .expect("a peer FIN with an outstanding keepalive is a clean end, not a dead verdict");
        let _ = origin.await;
    }

    #[tokio::test(start_paused = true)]
    async fn the_framed_relay_ends_the_data_idle_post_peer_fin_phase_at_the_n2_bound() {
        // #528 review N2 / CADS-Tunnel#529, the agent side of the edge's bound.
        // After the peer's FIN the dead verdict is over (the test above), injection
        // continues -- and a data-idle Origin direction would then be held open
        // FOREVER by our own untracked keepalives: they reset the TCP idle timer, and
        // a live peer host keeps ACKing the segments, so neither the kernel keepalive
        // nor retransmit escalation ever fires. After POST_PEER_FIN_IDLE_BOUND with
        // no DATA written the relay must FIN its own direction and end cleanly.
        let ol = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let origin_addr = ol.local_addr().unwrap();
        let hung_origin = tokio::spawn(async move {
            let (mut sock, _) = ol.accept().await.unwrap();
            let mut b = [0u8; 64];
            let n = sock.read(&mut b).await.unwrap();
            assert_eq!(&b[..n], b"request");
            assert_eq!(sock.read(&mut [0u8; 1]).await.unwrap(), 0, "the peer's FIN half-closed us");
            // ...and then it never answers and never closes: the hazard shape.
            std::future::pending::<()>().await;
        });

        let (edge_side, agent_side) = tokio::io::duplex(1 << 16);
        let relay =
            tokio::spawn(async move { serve_framed_duplex_to_origin(agent_side, origin_addr).await });
        let (mut er, mut ew) = edge_peer(edge_side);

        let start = tokio::time::Instant::now();
        ew.data(b"request").await.unwrap();
        ew.fin().await.unwrap();

        // The hop stays middlebox-protected for the whole idle window (untracked
        // keepalives, which this side deliberately does not ack), then ends.
        let mut keepalives = 0u32;
        loop {
            match er.next().await.expect("relay framing stays valid") {
                // The cap is the real regression assertion: without the bound this
                // relay does not END, and under a paused clock it would keepalive
                // through virtual time forever -- the test would hang instead of
                // failing (the same trap the FIN-without-data test documents).
                // 60 cadences = 480s, far past the 180s bound.
                Some(fallback_framing::Frame::Keepalive { .. }) if keepalives < 60 => {
                    keepalives += 1
                }
                Some(fallback_framing::Frame::Keepalive { .. }) => {
                    panic!("the data-idle post-peer-FIN phase was never bounded: still keepaliving")
                }
                Some(fallback_framing::Frame::Fin) => break,
                other => panic!("expected keepalives then the N2 FIN, got {other:?}"),
            }
        }
        assert!(
            keepalives >= 20,
            "the idle window stays keepalived until the bound (got {keepalives} keepalives)"
        );
        assert_eq!(
            er.next().await.unwrap(),
            None,
            "the FIN is followed by the both-FINs shutdown of the hop"
        );
        let elapsed = start.elapsed();
        assert!(
            elapsed >= fallback_framing::POST_PEER_FIN_IDLE_BOUND,
            "the relay must not end before the bound (ended after {elapsed:?})"
        );
        assert!(
            elapsed < fallback_framing::POST_PEER_FIN_IDLE_BOUND + KEEPALIVE_INTERVAL,
            "the relay must end promptly AT the bound (ended after {elapsed:?})"
        );
        relay.await.unwrap().expect("the N2 ending is a clean return, not an error");
        hung_origin.abort();
    }

    #[tokio::test(start_paused = true)]
    async fn the_framed_relay_keeps_a_progressing_origin_alive_past_the_n2_bound() {
        // #528 review N2, the reason the bound gates PROGRESS instead of wall time:
        // an Origin may HTTP-legally keep streaming long after the browser has
        // finished its request and FINed (a download, an SSE stream, an LLM emitting
        // tokens). Chunks spaced inside the bound but totalling far beyond it must
        // keep the relay alive -- every DATA write resets the clock.
        let ol = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let origin_addr = ol.local_addr().unwrap();
        let streaming_origin = tokio::spawn(async move {
            let (mut sock, _) = ol.accept().await.unwrap();
            let mut b = [0u8; 64];
            let n = sock.read(&mut b).await.unwrap();
            assert_eq!(&b[..n], b"request");
            assert_eq!(sock.read(&mut [0u8; 1]).await.unwrap(), 0, "the peer's FIN half-closed us");
            // Three chunks, each 2/3 of the bound apart: 360s inside the
            // post-peer-FIN phase, twice the bound, never 180s idle.
            for _ in 0..3u32 {
                tokio::time::sleep(2 * fallback_framing::POST_PEER_FIN_IDLE_BOUND / 3).await;
                sock.write_all(b"chunk").await.unwrap();
            }
            sock.shutdown().await.unwrap();
        });

        let (edge_side, agent_side) = tokio::io::duplex(1 << 16);
        let relay =
            tokio::spawn(async move { serve_framed_duplex_to_origin(agent_side, origin_addr).await });
        let (mut er, mut ew) = edge_peer(edge_side);

        let start = tokio::time::Instant::now();
        ew.data(b"request").await.unwrap();
        ew.fin().await.unwrap();

        let mut got = Vec::new();
        let mut saw_fin = false;
        loop {
            match er.next().await.expect("relay framing stays valid") {
                Some(fallback_framing::Frame::Data(d)) => got.extend_from_slice(&d),
                Some(fallback_framing::Frame::Keepalive { .. }) => {}
                Some(fallback_framing::Frame::Fin) => saw_fin = true,
                Some(other) => panic!("unexpected frame during the stream: {other:?}"),
                None => break,
            }
        }
        assert_eq!(got, b"chunkchunkchunk", "every chunk crossed, none was cut by the bound");
        assert!(saw_fin, "the stream's own end is what FINs this direction");
        let elapsed = start.elapsed();
        assert!(
            elapsed >= 2 * fallback_framing::POST_PEER_FIN_IDLE_BOUND,
            "the relay must outlive twice the bound while it makes progress (lived {elapsed:?})"
        );
        relay.await.unwrap().expect("a progressing stream ends cleanly at its own EOF");
        let _ = streaming_origin.await;
    }

    #[tokio::test(start_paused = true)]
    async fn the_n2_bound_leaves_the_own_fin_only_phase_alone() {
        // The mirror phase -- own FIN sent (the Origin answered early and closed),
        // peer NOT FINed -- is governed by the keepalive dead verdict, not by the N2
        // bound: a browser may legitimately keep uploading far longer than the bound
        // after such an early reply, and that upload is exactly what the post-FIN
        // injection exists to protect. Judging it by the N2 clock would cut it.
        let ol = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let origin_addr = ol.local_addr().unwrap();
        let early_origin = tokio::spawn(async move {
            let (mut sock, _) = ol.accept().await.unwrap();
            let mut head = [0u8; 4];
            sock.read_exact(&mut head).await.unwrap();
            assert_eq!(&head, b"head");
            // Reply and half-close at once: our data direction is over, the
            // browser's is not.
            sock.write_all(b"early reply").await.unwrap();
            sock.shutdown().await.unwrap();
            let mut rest = Vec::new();
            sock.read_to_end(&mut rest).await.unwrap();
            assert_eq!(rest, b"late upload", "the upload still reaches the Origin");
        });

        let (edge_side, agent_side) = tokio::io::duplex(1 << 16);
        let relay =
            tokio::spawn(async move { serve_framed_duplex_to_origin(agent_side, origin_addr).await });
        let (mut er, mut ew) = edge_peer(edge_side);

        let start = tokio::time::Instant::now();
        ew.data(b"head").await.unwrap();

        // The early reply, its FIN, and then 40 acked keepalive cadences (320s, well
        // past the 180s bound) in which this side sends no DATA at all.
        let mut early = Vec::new();
        let mut saw_fin = false;
        let mut acked = 0u32;
        while acked < 40 {
            match er.next().await.expect("relay framing stays valid") {
                Some(fallback_framing::Frame::Keepalive { counter, should_ack }) => {
                    assert!(should_ack, "injected counters rise strictly");
                    // Acking matters: the verdict DOES run in this phase (the peer
                    // has not FINed), and 320s unanswered would trip it at 24s.
                    ew.keepalive_ack(counter).await.unwrap();
                    acked += 1;
                }
                Some(fallback_framing::Frame::Data(d)) => early.extend_from_slice(&d),
                Some(fallback_framing::Frame::Fin) => saw_fin = true,
                other => panic!("expected the early reply, its FIN and keepalives, got {other:?}"),
            }
        }
        assert_eq!(early, b"early reply");
        assert!(saw_fin, "the Origin's EOF is the own-FIN half of this phase");

        // ...and the upload still goes through afterwards: the bound never fired.
        ew.data(b"late upload").await.unwrap();
        ew.fin().await.unwrap();
        loop {
            match er.next().await.expect("relay framing stays valid") {
                Some(fallback_framing::Frame::Keepalive { .. }) => {}
                Some(other) => panic!("nothing is owed after both FINs, got {other:?}"),
                None => break,
            }
        }
        let elapsed = start.elapsed();
        assert!(
            elapsed > fallback_framing::POST_PEER_FIN_IDLE_BOUND,
            "the own-FIN-only phase must survive past the bound (lived {elapsed:?})"
        );
        relay.await.unwrap().expect("the late upload's own FIN is the clean end");
        let _ = early_origin.await;
    }

    /// #528 acceptance for the `'F'` rung through the real
    /// `tcp_connect_register_serve`: an Edge that does not know `'F'` drops the
    /// connection without an ack (exactly how a pre-`'F'` Edge treats an unknown
    /// role byte), and the Agent must degrade to `'L'` on a fresh connection and
    /// serve the browser stream RAW — not framed — on that one. Getting this wrong
    /// would make an opted-in agent unusable against every not-yet-upgraded Edge.
    #[tokio::test]
    async fn a_framed_agent_falls_back_to_l_against_an_edge_that_refuses_f() {
        use ct_edge::pki::{build_dual_edge_from_ca, Ca};
        use std::net::Ipv4Addr;

        let (origin_addr, origin) = echo_origin().await;
        let ca = Ca::new("f-fallback-ca").unwrap();
        let (_ep, tcp_listener, acceptor, ca_root) = build_dual_edge_from_ca(
            &ca,
            (Ipv4Addr::LOCALHOST, 0).into(),
            (Ipv4Addr::LOCALHOST, 0).into(),
            vec!["localhost".to_string()],
        )
        .await
        .unwrap();
        let tcp_addr = tcp_listener.local_addr().unwrap();
        let token = RoutingToken([0x7f; 32]);

        let edge = tokio::spawn(async move {
            // Connection 1: a pre-'F' Edge reads the unknown role byte and hangs up
            // without an ack.
            let (tcp, _) = tcp_listener.accept().await.unwrap();
            let mut tls = acceptor.accept(tcp).await.unwrap();
            let mut role = [0u8; 1];
            tls.read_exact(&mut role).await.unwrap();
            assert_eq!(role[0], b'F', "the opted-in agent offers 'F' first");
            drop(tls);

            // Connection 2: the same agent must now come back as 'L'.
            let (tcp, _) = tcp_listener.accept().await.unwrap();
            let mut tls = acceptor.accept(tcp).await.unwrap();
            let mut hdr = [0u8; 33];
            tls.read_exact(&mut hdr).await.unwrap();
            assert_eq!(hdr[0], b'L', "'F' degrades to 'L', not straight to 'B'");
            let mut len = [0u8; 2];
            tls.read_exact(&mut len).await.unwrap();
            let mut host = vec![0u8; u16::from_be_bytes(len) as usize];
            tls.read_exact(&mut host).await.unwrap();
            assert_eq!(host, b"framed.bunsenbrenner.org");
            tls.write_all(b"OK").await.unwrap();
            tls.flush().await.unwrap();

            // Park briefly, STOP, then relay RAW browser bytes — the 'L' contract.
            tls.write_all(&[0xFB]).await.unwrap();
            tls.write_all(b"raw-browser-bytes").await.unwrap();
            tls.flush().await.unwrap();
            let mut echoed = [0u8; 17];
            tls.read_exact(&mut echoed).await.unwrap();
            echoed.to_vec()
        });

        let mut cfg = AgentConfig::parse(&tcp_addr.to_string(), &origin_addr.to_string()).unwrap();
        cfg.browser_forward = true;
        cfg.hostname = Some("framed.bunsenbrenner.org".to_string());
        cfg.framed_fallback = true;
        cfg.tcp_fallback_pool_size = 1;
        let agent = tokio::spawn(async move {
            let (gate, _) = local_auth::LocalAuthGate::from_env(None, |_| None).unwrap();
            let _ =
                run_agent_tcp_fallback(&cfg, ca_root, token, Arc::new(vec![[0u8; 32]]), Arc::new(gate))
                    .await;
        });

        let echoed = tokio::time::timeout(Duration::from_secs(15), edge)
            .await
            .expect("'F' -> 'L' fallback timed out")
            .unwrap();
        assert_eq!(
            echoed, b"raw-browser-bytes",
            "after degrading to 'L' the relay is the RAW pump, with no framing applied"
        );
        agent.abort();
        let _ = origin.await;
    }

    /// Bring up a REAL edge (`ct_edge::serve::serve_tcp_connection`) on a real
    /// TLS-TCP listener and a REAL agent (`run_agent_tcp_fallback`, framed opt-in),
    /// and hand back everything the #528 end-to-end scenarios need: the edge state
    /// (to deliver a browser into the parked registration and to assert what the
    /// registration actually bound), the token, and the Origin's address.
    ///
    /// Everything here is the production path -- no hand-rolled edge, no stubbed
    /// registration. That is the point: the stub tests on both sides were green
    /// while the two `'F'` frames disagreed about their own shape, and only a real
    /// pairing could see it.
    async fn framed_e2e_edge_and_agent(
        origin_addr: SocketAddr,
        host: &str,
    ) -> (
        Arc<ct_edge::state::EdgeState<quinn::Connection>>,
        RoutingToken,
        tokio::task::JoinHandle<()>,
        tokio::task::JoinHandle<()>,
    ) {
        use ct_common::pow::Challenge;
        use ct_edge::pki::{build_dual_edge_from_ca, Ca};
        use ct_edge::state::EdgeState;
        use std::net::Ipv4Addr;

        let ca = Ca::new("f-e2e-ca").unwrap();
        let (_ep, tcp_listener, acceptor, ca_root) = build_dual_edge_from_ca(
            &ca,
            (Ipv4Addr::LOCALHOST, 0).into(),
            (Ipv4Addr::LOCALHOST, 0).into(),
            vec!["localhost".to_string()],
        )
        .await
        .unwrap();
        let tcp_addr = tcp_listener.local_addr().unwrap();
        let state = Arc::new(EdgeState::<quinn::Connection>::new());
        let token = RoutingToken([0x46; 32]);

        let st = state.clone();
        let edge = tokio::spawn(async move {
            // difficulty 0: the PoW gate is not what this test is about.
            let challenge = Challenge { nonce: [0u8; 16], difficulty: 0 };
            loop {
                let Ok((tcp, peer)) = tcp_listener.accept().await else { break };
                let acc = acceptor.clone();
                let st = st.clone();
                let ch = challenge.clone();
                tokio::spawn(async move {
                    if let Ok(tls) = acc.accept(tcp).await {
                        // #603: this test's own local mini-edge, so the real peer
                        // address the OS handed back at accept() is the genuine
                        // one to report, not a placeholder.
                        let _ = ct_edge::serve::serve_tcp_connection(tls, &st, &ch, None, peer.ip()).await;
                    }
                });
            }
        });

        let mut cfg = AgentConfig::parse(&tcp_addr.to_string(), &origin_addr.to_string()).unwrap();
        cfg.browser_forward = true;
        cfg.hostname = Some(host.to_string());
        cfg.framed_fallback = true; // the whole point: register 'F'
        cfg.tcp_fallback_pool_size = 1;
        let token_a = token.clone();
        let agent = tokio::spawn(async move {
            let (gate, _) = local_auth::LocalAuthGate::from_env(None, |_| None).unwrap();
            let _ =
                run_agent_tcp_fallback(&cfg, ca_root, token_a, Arc::new(vec![[0u8; 32]]), Arc::new(gate))
                    .await;
        });

        (state, token, edge, agent)
    }

    /// Wait until the edge has a parked TCP agent for `token` AND the hostname is
    /// bound to it. These two are the PROBE assertions from the `'F'`-shape
    /// investigation, and they belong here permanently: when the two sides
    /// disagreed about the registration frame, the agent's registration returned
    /// `Ok(())` while the edge had bound NOTHING -- a silent success that no
    /// byte-level assertion on either side alone could catch.
    async fn await_framed_registration(
        state: &ct_edge::state::EdgeState<quinn::Connection>,
        token: &RoutingToken,
        host: &str,
    ) {
        for _ in 0..400 {
            if state.has_tcp_agent(token) && state.route_host(host).as_ref() == Some(token) {
                return;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        panic!(
            "the 'F' registration never took effect at the edge: parked={}, host binding={:?} \
             (an agent that thinks it registered while the edge bound nothing is exactly the \
             silent failure this assertion exists for)",
            state.has_tcp_agent(token),
            state.route_host(host)
        );
    }

    /// #528 SCENARIO A, the whole reason the feature exists — real edge, real agent,
    /// real sockets. A browser request is in flight when the Origin goes silent for
    /// LONGER than the dead-peer bound (an LLM cold model load). Before #528 the
    /// relay was a raw byte pump with nothing on the wire, and a middlebox dropped
    /// the connection; now both sides exchange counted keepalives and ACK them, so
    /// the silence is survived and the late response still reaches the browser.
    ///
    /// Deliberately on the REAL clock, not a paused one: two independent state
    /// machines (the edge's park/ping/admission timers and the agent's keepalive
    /// cadence) drive real sockets here, and a virtual clock would auto-advance
    /// past the edge's 10s admission timeout while a socket read was merely
    /// pending. The ~30s runtime buys determinism, and it is the only test in this
    /// file that pays it.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn e2e_a_a_silent_origin_past_the_dead_bound_still_answers_the_browser() {
        const HOST: &str = "framed-e2e.bunsenbrenner.org";
        // The Origin: takes the request, says nothing for longer than the 24s
        // dead-peer bound, then answers.
        let ol = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let origin_addr = ol.local_addr().unwrap();
        let origin = tokio::spawn(async move {
            let (mut sock, _) = ol.accept().await.unwrap();
            let mut buf = [0u8; 128];
            let n = sock.read(&mut buf).await.unwrap();
            assert_eq!(&buf[..n], b"GET /slow HTTP/1.1\r\n\r\n", "the Origin sees raw HTTP, unframed");
            tokio::time::sleep(KEEPALIVE_DEAD_AFTER + Duration::from_secs(6)).await;
            sock.write_all(b"HTTP/1.1 200 OK\r\n\r\ncold-model-answer").await.unwrap();
            sock.shutdown().await.unwrap();
        });

        let (state, token, edge, agent) = framed_e2e_edge_and_agent(origin_addr, HOST).await;
        await_framed_registration(&state, &token, HOST).await;

        // Splice a browser in, exactly as the front door does after SNI routing.
        // The browser side is RAW: framing lives only on the edge<->agent hop.
        let (mut browser, edge_side) = tokio::io::duplex(1 << 16);
        state
            .deliver_to_tcp_agent_draining(&token, Box::new(edge_side))
            .map_err(|_| "no parked agent to deliver the browser to")
            .unwrap();

        browser.write_all(b"GET /slow HTTP/1.1\r\n\r\n").await.unwrap();
        browser.flush().await.unwrap();

        let mut answer = Vec::new();
        tokio::time::timeout(
            KEEPALIVE_DEAD_AFTER + Duration::from_secs(30),
            browser.read_to_end(&mut answer),
        )
        .await
        .expect("the relay must survive the silence, not stall or be torn down")
        .unwrap();
        assert_eq!(
            answer, b"HTTP/1.1 200 OK\r\n\r\ncold-model-answer",
            "the late response crosses intact after {}s+ of Origin silence -- unframed, and \
             with every keepalive discarded rather than forwarded",
            KEEPALIVE_DEAD_AFTER.as_secs()
        );

        let _ = origin.await;
        agent.abort();
        edge.abort();
    }

    /// #528 SCENARIO B: clean termination over the real pairing. The Origin answers
    /// and closes, so the agent sends its in-band FIN; the browser then closes, the
    /// edge FINs back, and both sides shut the hop down. The assertion is that
    /// everything ENDS -- a relay that keeps pinging a finished conversation leaks
    /// a fallback registration and its admission permits, so the timeout is the
    /// real check here.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn e2e_b_a_finished_exchange_terminates_both_sides() {
        const HOST: &str = "framed-e2e-fin.bunsenbrenner.org";
        let ol = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let origin_addr = ol.local_addr().unwrap();
        let origin = tokio::spawn(async move {
            let (mut sock, _) = ol.accept().await.unwrap();
            let mut buf = [0u8; 128];
            let n = sock.read(&mut buf).await.unwrap();
            assert_eq!(&buf[..n], b"GET / HTTP/1.1\r\n\r\n");
            sock.write_all(b"HTTP/1.1 200 OK\r\n\r\ndone").await.unwrap();
            sock.shutdown().await.unwrap();
        });

        let (state, token, edge, agent) = framed_e2e_edge_and_agent(origin_addr, HOST).await;
        await_framed_registration(&state, &token, HOST).await;

        let (mut browser, edge_side) = tokio::io::duplex(1 << 16);
        state
            .deliver_to_tcp_agent_draining(&token, Box::new(edge_side))
            .map_err(|_| "no parked agent to deliver the browser to")
            .unwrap();

        browser.write_all(b"GET / HTTP/1.1\r\n\r\n").await.unwrap();
        browser.flush().await.unwrap();

        // read_to_end returns only once the edge closed the browser leg, which it
        // may only do after the agent's FIN travelled the framed hop.
        let mut answer = Vec::new();
        tokio::time::timeout(Duration::from_secs(30), browser.read_to_end(&mut answer))
            .await
            .expect("the browser leg must be closed after the Origin finished, not held open")
            .unwrap();
        assert_eq!(answer, b"HTTP/1.1 200 OK\r\n\r\ndone");

        // The browser closes, as a real one does once it has its response. Until it
        // does, the edge is RIGHT to hold the hop open -- it has not sent its own
        // FIN yet, and the termination rule needs FIN in both directions. (Dropping
        // this line is how the first version of this test failed: it waited for a
        // re-registration that the agent was correctly refusing to make.)
        drop(browser);

        // And the agent re-registers rather than sitting in a finished relay: the
        // registration is single-use, so a fresh parked slot proves the previous
        // one was torn down and the worker looped.
        tokio::time::timeout(Duration::from_secs(30), async {
            loop {
                if state.has_tcp_agent(&token) {
                    return;
                }
                tokio::time::sleep(Duration::from_millis(25)).await;
            }
        })
        .await
        .expect("after a finished exchange the worker must re-register, not linger in the relay");

        let _ = origin.await;
        agent.abort();
        edge.abort();
    }

    #[tokio::test]
    async fn tcp_fallback_reconnects_after_a_tunnel_drops() {
        // issue #5 / P1.2b: the TLS-TCP fallback re-registers after each tunnel.
        use ct_edge::pki::{build_dual_edge_from_ca, Ca};
        use std::net::Ipv4Addr;
        use std::sync::atomic::{AtomicUsize, Ordering::SeqCst};
        use std::sync::Arc;

        let ca = Ca::new("f53-ca").unwrap();
        let (_ep, tcp_listener, acceptor, ca_root) = build_dual_edge_from_ca(
            &ca,
            (Ipv4Addr::LOCALHOST, 0).into(),
            (Ipv4Addr::LOCALHOST, 0).into(),
            vec!["localhost".to_string()],
        )
        .await
        .unwrap();
        let tcp_addr = tcp_listener.local_addr().unwrap();
        let regs = Arc::new(AtomicUsize::new(0));

        // Edge: accept two TLS registrations, ack each, then drop the stream.
        // Models a 'K'-aware Edge (ct-agent#15), so this also pins that the
        // Agent now prefers the ping-capable role -- and that an EOF while it
        // sits in the ping phase waiting for a Client still drives a reconnect.
        let regs_e = regs.clone();
        let edge = tokio::spawn(async move {
            for _ in 0..2 {
                let (tcp, _) = tcp_listener.accept().await.unwrap();
                let mut tls = acceptor.accept(tcp).await.unwrap();
                let mut hdr = [0u8; 33];
                tls.read_exact(&mut hdr).await.unwrap();
                assert_eq!(hdr[0], b'K', "agent prefers the ping-capable role");
                tls.write_all(b"OK").await.unwrap();
                tls.flush().await.unwrap();
                regs_e.fetch_add(1, SeqCst);
                // drop `tls` -> the agent's serve sees EOF -> reconnects.
            }
        });

        let cfg = AgentConfig::parse(&tcp_addr.to_string(), "127.0.0.1:9").unwrap();
        let agent = tokio::spawn(async move {
            let (gate, _) = local_auth::LocalAuthGate::from_env(None, |_| None).unwrap();
            let _ = run_agent_tcp_fallback(
                &cfg,
                ca_root,
                RoutingToken([2u8; 32]),
                std::sync::Arc::new(vec![[0u8; 32]]),
                std::sync::Arc::new(gate),
            )
            .await;
        });

        for _ in 0..400 {
            if regs.load(SeqCst) >= 2 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert_eq!(
            regs.load(SeqCst),
            2,
            "TLS-TCP fallback re-registered after the tunnel dropped"
        );
        agent.abort();
        edge.abort();
    }

    #[tokio::test]
    async fn tcp_fallback_pool_holds_n_registrations_parked_concurrently() {
        // #229: a real browser page load opens several parallel connections
        // per origin. With the old implicit pool-of-1, only ever one
        // registration was parked at a time -- every simultaneous Client
        // beyond the first got "no agent tunnel for token" even though the
        // Agent process was completely healthy. Proves a pool of N actually
        // holds N registrations parked AT ONCE (not released until this test
        // says so), rather than one-at-a-time.
        use ct_edge::pki::{build_dual_edge_from_ca, Ca};
        use std::net::Ipv4Addr;
        use std::sync::atomic::{AtomicUsize, Ordering::SeqCst};

        const POOL: usize = 4;

        let ca = Ca::new("pool-ca").unwrap();
        let (_ep, tcp_listener, acceptor, ca_root) = build_dual_edge_from_ca(
            &ca,
            (Ipv4Addr::LOCALHOST, 0).into(),
            (Ipv4Addr::LOCALHOST, 0).into(),
            vec!["localhost".to_string()],
        )
        .await
        .unwrap();
        let tcp_addr = tcp_listener.local_addr().unwrap();
        let registered = Arc::new(AtomicUsize::new(0));

        // Edge: accept POOL registrations, ack each, then hold every stream
        // open (parked, not dropped/relayed) so they stay outstanding at once
        // -- proving the Agent actually opened POOL concurrent connections
        // rather than opening #2 only after #1 finished.
        let registered_e = registered.clone();
        let edge = tokio::spawn(async move {
            let mut held = Vec::with_capacity(POOL);
            for _ in 0..POOL {
                let (tcp, _) = tcp_listener.accept().await.unwrap();
                let mut tls = acceptor.accept(tcp).await.unwrap();
                let mut hdr = [0u8; 33];
                tls.read_exact(&mut hdr).await.unwrap();
                assert_eq!(hdr[0], b'K', "agent prefers the ping-capable role");
                tls.write_all(b"OK").await.unwrap();
                tls.flush().await.unwrap();
                registered_e.fetch_add(1, SeqCst);
                // Keep it open -- prove it doesn't need to close first. Each
                // worker is now sitting in its ping phase, i.e. genuinely parked.
                held.push(tls);
            }
            // Hold until the test has observed all POOL, then let them drop.
            tokio::time::sleep(Duration::from_millis(200)).await;
        });

        let mut cfg = AgentConfig::parse(&tcp_addr.to_string(), "127.0.0.1:9").unwrap();
        cfg.tcp_fallback_pool_size = POOL;
        let agent = tokio::spawn(async move {
            let _ =
                {
                    let (gate, _) = local_auth::LocalAuthGate::from_env(None, |_| None).unwrap();
                    run_agent_tcp_fallback(
                        &cfg,
                        ca_root,
                        RoutingToken([0x44u8; 32]),
                        Arc::new(vec![[0u8; 32]]),
                        Arc::new(gate),
                    )
                    .await
                };
        });

        // If pooling didn't work (still one-at-a-time), this never reaches
        // POOL within the bound -- the 2nd+ registration would only start
        // once the edge released the 1st, which it deliberately never does
        // here until the sleep above ends.
        let mut reached = 0;
        for _ in 0..300 {
            reached = registered.load(SeqCst);
            if reached >= POOL {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert_eq!(reached, POOL, "all {POOL} registrations were parked concurrently, not one-at-a-time");

        agent.abort();
        edge.abort();
    }

    #[tokio::test]
    async fn tcp_fallback_pool_survives_one_worker_exhausting_its_budget_180() {
        // ct-agent#180: a worker that burns its FINITE reconnect budget ends that
        // worker only. Before, the pool returned the first worker's `Err` -- and the
        // process exited -- while the other workers were serving perfectly well.
        // Edge: acks + parks the FIRST registration, refuses (drops before TLS)
        // every later connection until `admit_again`, then acks + parks again.
        use ct_edge::pki::{build_dual_edge_from_ca, Ca};
        use std::net::Ipv4Addr;
        use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering::SeqCst};

        let ca = Ca::new("pool-180-ca").unwrap();
        let (_ep, tcp_listener, acceptor, ca_root) = build_dual_edge_from_ca(
            &ca,
            (Ipv4Addr::LOCALHOST, 0).into(),
            (Ipv4Addr::LOCALHOST, 0).into(),
            vec!["localhost".to_string()],
        )
        .await
        .unwrap();
        let tcp_addr = tcp_listener.local_addr().unwrap();
        let registered = Arc::new(AtomicUsize::new(0));
        let refused = Arc::new(AtomicUsize::new(0));
        let admit_again = Arc::new(AtomicBool::new(false));
        let drop_parked = Arc::new(tokio::sync::Notify::new());

        let registered_e = Arc::clone(&registered);
        let refused_e = Arc::clone(&refused);
        let admit_e = Arc::clone(&admit_again);
        let drop_e = Arc::clone(&drop_parked);
        let edge = tokio::spawn(async move {
            let mut parked = Vec::new();
            loop {
                tokio::select! {
                    accepted = tcp_listener.accept() => {
                        let (tcp, _) = accepted.unwrap();
                        let first = registered_e.load(SeqCst) == 0;
                        if !first && !admit_e.load(SeqCst) {
                            refused_e.fetch_add(1, SeqCst);
                            drop(tcp); // before TLS: the worker's rung fails, it backs off
                            continue;
                        }
                        let mut tls = acceptor.accept(tcp).await.unwrap();
                        let mut hdr = [0u8; 33];
                        tls.read_exact(&mut hdr).await.unwrap();
                        assert_eq!(hdr[0], b'K', "agent prefers the ping-capable role");
                        tls.write_all(b"OK").await.unwrap();
                        tls.flush().await.unwrap();
                        registered_e.fetch_add(1, SeqCst);
                        parked.push(tls);
                    }
                    _ = drop_e.notified() => {
                        // EOF for the parked worker -> it re-registers (issue #5).
                        parked.clear();
                    }
                }
            }
        });

        let mut cfg = AgentConfig::parse(&tcp_addr.to_string(), "127.0.0.1:9").unwrap();
        cfg.tcp_fallback_pool_size = 2;
        // Two delays (20ms, 40ms), then the third failure gives up.
        let budget = FallbackBudget {
            base: Duration::from_millis(20),
            max: Duration::from_millis(40),
            attempts: 2,
        };
        let pool = tokio::spawn(async move {
            let (gate, _) = local_auth::LocalAuthGate::from_env(None, |_| None).unwrap();
            run_tcp_fallback_pool(
                &FallbackCtx::for_test(&cfg, ca_root, RoutingToken([0x18u8; 32]), Arc::new(vec![[0u8; 32]]), Arc::new(gate)),
                budget,
                None,
            )
            .await
        });

        // Worker A: the initial failure plus two retries = three refused connections.
        for _ in 0..400 {
            if refused.load(SeqCst) >= 3 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert_eq!(registered.load(SeqCst), 1, "worker B is parked on the one accepted registration");
        assert!(refused.load(SeqCst) >= 3, "worker A walked its whole budget");
        // A stays gone (no further attempts) and the pool stays up on B alone.
        tokio::time::sleep(Duration::from_millis(300)).await;
        let quiet = refused.load(SeqCst);
        tokio::time::sleep(Duration::from_millis(300)).await;
        assert_eq!(refused.load(SeqCst), quiet, "the exhausted worker does not come back");
        assert!(!pool.is_finished(), "one worker giving up must not end the fallback mode (#180)");

        // B is genuinely still serving: drop its parked registration and it re-registers.
        admit_again.store(true, SeqCst);
        drop_parked.notify_one();
        for _ in 0..400 {
            if registered.load(SeqCst) >= 2 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert_eq!(registered.load(SeqCst), 2, "the surviving worker re-registered after its tunnel dropped");
        assert!(!pool.is_finished());

        pool.abort();
        edge.abort();
    }

    #[tokio::test]
    async fn tcp_fallback_pool_reports_all_workers_gone_instead_of_an_error_180() {
        // ct-agent#180: with EVERY worker's budget exhausted the pool ends with
        // `AllWorkersGaveUp` -- a value the caller feeds into its own reconnect
        // budget -- not an `Err` that used to propagate straight out of `run_agent`.
        use ct_edge::pki::{build_dual_edge_from_ca, Ca};
        use std::net::Ipv4Addr;
        use std::sync::atomic::{AtomicUsize, Ordering::SeqCst};

        let ca = Ca::new("pool-180-refuse-ca").unwrap();
        let (_ep, tcp_listener, _acceptor, ca_root) = build_dual_edge_from_ca(
            &ca,
            (Ipv4Addr::LOCALHOST, 0).into(),
            (Ipv4Addr::LOCALHOST, 0).into(),
            vec!["localhost".to_string()],
        )
        .await
        .unwrap();
        let tcp_addr = tcp_listener.local_addr().unwrap();
        let refused = Arc::new(AtomicUsize::new(0));
        let refused_e = Arc::clone(&refused);
        // Edge: refuses everything (drops each connection before TLS).
        let edge = tokio::spawn(async move {
            loop {
                let (tcp, _) = tcp_listener.accept().await.unwrap();
                refused_e.fetch_add(1, SeqCst);
                drop(tcp);
            }
        });

        let mut cfg = AgentConfig::parse(&tcp_addr.to_string(), "127.0.0.1:9").unwrap();
        cfg.tcp_fallback_pool_size = 2;
        let budget = FallbackBudget {
            base: Duration::from_millis(10),
            max: Duration::from_millis(20),
            attempts: 1,
        };
        let (gate, _) = local_auth::LocalAuthGate::from_env(None, |_| None).unwrap();
        let exit = tokio::time::timeout(
            Duration::from_secs(10),
            run_tcp_fallback_pool(
                &FallbackCtx::for_test(&cfg, ca_root, RoutingToken([0x19u8; 32]), Arc::new(vec![[0u8; 32]]), Arc::new(gate)),
                budget,
                None,
            ),
        )
        .await
        .expect("the pool ends once every worker has given up");
        assert!(matches!(exit, FallbackExit::AllWorkersGaveUp), "{exit:?}");
        // Each of the two workers: one initial failure + one retry.
        assert!(refused.load(SeqCst) >= 4, "both workers walked their budgets: {}", refused.load(SeqCst));
        edge.abort();
    }

    #[tokio::test]
    async fn tcp_fallback_reaped_registration_re_registers_without_backoff_799() {
        // CADS-Tunnel#799 (a): the edge ACCEPTS the registration and then ends the
        // parked connection (reaps a stale slot, drops the mapping). Before, the
        // worker booked that as "all TLS-TCP rungs failed", emitted
        // `registration_failed`, and slept one backoff step -- with a 10 s base
        // that is one registration per ~5-10 s while the edge would have taken a
        // fresh one at once. Now a post-registration end re-registers immediately
        // (a short pause between short-lived ones), so three registrations land
        // well inside 2 s where the old code managed one.
        use ct_edge::pki::{build_dual_edge_from_ca, Ca};
        use std::net::Ipv4Addr;
        use std::sync::atomic::{AtomicUsize, Ordering::SeqCst};

        let ca = Ca::new("reap-799-ca").unwrap();
        let (_ep, tcp_listener, acceptor, ca_root) = build_dual_edge_from_ca(
            &ca,
            (Ipv4Addr::LOCALHOST, 0).into(),
            (Ipv4Addr::LOCALHOST, 0).into(),
            vec!["localhost".to_string()],
        )
        .await
        .unwrap();
        let tcp_addr = tcp_listener.local_addr().unwrap();
        let accepted = Arc::new(AtomicUsize::new(0));
        let accepted_e = Arc::clone(&accepted);
        // Edge: admit every registration ('K' or 'A'), ack it, then close the
        // parked connection right away -- the reaping edge.
        let edge = tokio::spawn(async move {
            loop {
                let (tcp, _) = tcp_listener.accept().await.unwrap();
                let mut tls = acceptor.accept(tcp).await.unwrap();
                let mut hdr = [0u8; 33];
                tls.read_exact(&mut hdr).await.unwrap();
                tls.write_all(b"OK").await.unwrap();
                tls.flush().await.unwrap();
                accepted_e.fetch_add(1, SeqCst);
                drop(tls);
            }
        });

        let mut cfg = AgentConfig::parse(&tcp_addr.to_string(), "127.0.0.1:9").unwrap();
        cfg.tcp_fallback_pool_size = 1;
        // A budget whose FIRST step alone is longer than the whole assertion window:
        // if a post-registration end still cost a backoff step, the count stays at 1.
        let budget = FallbackBudget {
            base: Duration::from_secs(10),
            max: Duration::from_secs(20),
            attempts: 5,
        };
        let (gate, _) = local_auth::LocalAuthGate::from_env(None, |_| None).unwrap();
        let agent = tokio::spawn(async move {
            let _ = run_tcp_fallback_pool(
                &FallbackCtx::for_test(&cfg, ca_root, RoutingToken([0x79u8; 32]), Arc::new(vec![[0u8; 32]]), Arc::new(gate)),
                budget,
                None,
            )
            .await;
        });

        let started = Instant::now();
        let mut reached = 0;
        while started.elapsed() < Duration::from_secs(2) {
            reached = accepted.load(SeqCst);
            if reached >= SHORT_REGISTRATION_STRIKES as usize {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert!(
            reached >= SHORT_REGISTRATION_STRIKES as usize,
            "a reaped registration is re-registered without a backoff step: {reached} in 2 s"
        );
        agent.abort();
        edge.abort();
    }

    #[tokio::test]
    async fn tcp_fallback_pool_re_parks_a_consumed_registration_799() {
        // CADS-Tunnel#799 (b): the pool keeps N registrations PARKED, not N in
        // total. The edge consumes one (STOP: a Client is being relayed on it) and
        // the pool must open a replacement while that tunnel is still running --
        // before, the next Client of a burst found no parked slot until some
        // tunnel finished ("no agent tunnel for token" on a healthy agent).
        use ct_edge::pki::{build_dual_edge_from_ca, Ca};
        use std::net::Ipv4Addr;
        use std::sync::atomic::{AtomicUsize, Ordering::SeqCst};

        const POOL: usize = 2;

        let ca = Ca::new("repark-799-ca").unwrap();
        let (_ep, tcp_listener, acceptor, ca_root) = build_dual_edge_from_ca(
            &ca,
            (Ipv4Addr::LOCALHOST, 0).into(),
            (Ipv4Addr::LOCALHOST, 0).into(),
            vec!["localhost".to_string()],
        )
        .await
        .unwrap();
        let tcp_addr = tcp_listener.local_addr().unwrap();
        let registered = Arc::new(AtomicUsize::new(0));
        let registered_e = Arc::clone(&registered);
        // Edge: park POOL registrations, then consume the first (STOP) and hold
        // everything open: the consumed one sits in its tunnel waiting for the
        // Client's first Noise frame, the other stays parked. A (POOL+1)th
        // registration can only come from the pool re-parking.
        let edge = tokio::spawn(async move {
            let mut held = Vec::new();
            for i in 0..POOL + 1 {
                let (tcp, _) = tcp_listener.accept().await.unwrap();
                let mut tls = acceptor.accept(tcp).await.unwrap();
                let mut hdr = [0u8; 33];
                tls.read_exact(&mut hdr).await.unwrap();
                assert_eq!(hdr[0], b'K', "agent prefers the ping-capable role");
                tls.write_all(b"OK").await.unwrap();
                tls.flush().await.unwrap();
                registered_e.fetch_add(1, SeqCst);
                if i == 0 {
                    // A Client arrived on this one: STOP ends the ping phase.
                    tls.write_all(&[0xFB]).await.unwrap();
                    tls.flush().await.unwrap();
                }
                held.push(tls);
            }
            // Keep every connection open until the test has seen the third.
            tokio::time::sleep(Duration::from_secs(5)).await;
        });

        let mut cfg = AgentConfig::parse(&tcp_addr.to_string(), "127.0.0.1:9").unwrap();
        cfg.tcp_fallback_pool_size = POOL;
        let (gate, _) = local_auth::LocalAuthGate::from_env(None, |_| None).unwrap();
        let agent = tokio::spawn(async move {
            let _ = run_tcp_fallback_pool(
                &FallbackCtx::for_test(&cfg, ca_root, RoutingToken([0x7au8; 32]), Arc::new(vec![[0u8; 32]]), Arc::new(gate)),
                FallbackBudget { base: Duration::from_secs(10), max: Duration::from_secs(20), attempts: 5 },
                None,
            )
            .await;
        });

        let mut reached = 0;
        for _ in 0..300 {
            reached = registered.load(SeqCst);
            if reached > POOL {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert_eq!(
            reached,
            POOL + 1,
            "the consumed registration was replaced while its tunnel is still open"
        );
        agent.abort();
        edge.abort();
    }

    #[tokio::test]
    async fn tcp_fallback_pool_caps_serving_registrations_799() {
        // CADS-Tunnel#799 (b): the re-parking is bounded. With `max_serving = 1`
        // and a pool of 1, the edge consuming the first registration gets one
        // replacement (1 parked + 1 relaying); consuming THAT one gets none until a
        // tunnel finishes -- the total never exceeds pool + max_serving.
        use ct_edge::pki::{build_dual_edge_from_ca, Ca};
        use std::net::Ipv4Addr;
        use std::sync::atomic::{AtomicUsize, Ordering::SeqCst};

        let ca = Ca::new("cap-799-ca").unwrap();
        let (_ep, tcp_listener, acceptor, ca_root) = build_dual_edge_from_ca(
            &ca,
            (Ipv4Addr::LOCALHOST, 0).into(),
            (Ipv4Addr::LOCALHOST, 0).into(),
            vec!["localhost".to_string()],
        )
        .await
        .unwrap();
        let tcp_addr = tcp_listener.local_addr().unwrap();
        let registered = Arc::new(AtomicUsize::new(0));
        let registered_e = Arc::clone(&registered);
        // Edge: consume EVERY registration the moment it is parked, hold all open.
        let edge = tokio::spawn(async move {
            let mut held = Vec::new();
            loop {
                let (tcp, _) = tcp_listener.accept().await.unwrap();
                let mut tls = acceptor.accept(tcp).await.unwrap();
                let mut hdr = [0u8; 33];
                tls.read_exact(&mut hdr).await.unwrap();
                tls.write_all(b"OK").await.unwrap();
                tls.flush().await.unwrap();
                registered_e.fetch_add(1, SeqCst);
                tls.write_all(&[0xFB]).await.unwrap();
                tls.flush().await.unwrap();
                held.push(tls);
            }
        });

        let mut cfg = AgentConfig::parse(&tcp_addr.to_string(), "127.0.0.1:9").unwrap();
        cfg.tcp_fallback_pool_size = 1;
        cfg.tcp_fallback_max_serving = 1;
        let (gate, _) = local_auth::LocalAuthGate::from_env(None, |_| None).unwrap();
        let agent = tokio::spawn(async move {
            let _ = run_tcp_fallback_pool(
                &FallbackCtx::for_test(&cfg, ca_root, RoutingToken([0x7bu8; 32]), Arc::new(vec![[0u8; 32]]), Arc::new(gate)),
                FallbackBudget { base: Duration::from_secs(10), max: Duration::from_secs(20), attempts: 5 },
                None,
            )
            .await;
        });

        // Two registrations (the original and its one allowed replacement), then
        // the cap holds: no third even though the edge would consume it at once.
        tokio::time::sleep(Duration::from_millis(1500)).await;
        assert_eq!(registered.load(SeqCst), 2, "pool 1 + max_serving 1 = at most 2 registrations");
        agent.abort();
        edge.abort();
    }

    #[tokio::test]
    async fn tcp_fallback_pool_serves_a_burst_of_browsers_far_beyond_its_size_799() {
        // CADS-Tunnel#799 / "stable under load": a REAL pinned edge, a Browser-Plane
        // agent ('L' registrations, raw relay -- the production shape of the lab
        // hosts and rn-praktikum) with a pool of 6, and 30 browsers arriving at
        // once, each holding its connection open for 2 s (an origin that answers
        // slowly). The front door does what production does on a miss: wait the
        // bounded deliver wait for a parked slot, then deliver. Every parked slot
        // is a single-use delivery ticket, so before #799 the 7th..30th browser
        // waited for a relay to finish (2 s a round, 5 rounds) and the 3 s wait ran
        // out for most of them: "no agent tunnel for token" on a healthy agent.
        // With the spare-slot pool every consumed slot is re-parked at once, so all
        // 30 are delivered inside the wait and every one gets its echo, and the
        // whole burst takes about one hold, not five.
        use ct_common::pow::Challenge;
        use ct_edge::pki::{build_dual_edge_from_ca, Ca};
        use ct_edge::serve::serve_tcp_connection;
        use ct_edge::state::EdgeState;
        use quinn::Connection;
        use std::net::Ipv4Addr;

        const POOL: usize = 6;
        const BROWSERS: usize = 30;
        const HOLD: Duration = Duration::from_secs(2);
        const DELIVER_WAIT: Duration = Duration::from_secs(3);
        const HOST: &str = "burst.example.test";

        let ca = Ca::new("burst-799-ca").unwrap();
        let (_ep, tcp_listener, acceptor, ca_root) = build_dual_edge_from_ca(
            &ca,
            (Ipv4Addr::LOCALHOST, 0).into(),
            (Ipv4Addr::LOCALHOST, 0).into(),
            vec!["localhost".to_string()],
        )
        .await
        .unwrap();
        let tcp_addr = tcp_listener.local_addr().unwrap();
        let token = RoutingToken([0x99; 32]);
        let state = Arc::new(EdgeState::<Connection>::new());
        let challenge = Challenge { nonce: [0u8; 16], difficulty: 0 };

        // The production edge: 'L' parks (queued per token) and binds the host.
        let state_e = state.clone();
        let edge = tokio::spawn(async move {
            loop {
                let (tcp, peer) = tcp_listener.accept().await.unwrap();
                let (acc, st, ch) = (acceptor.clone(), state_e.clone(), challenge.clone());
                tokio::spawn(async move {
                    if let Ok(tls) = acc.accept(tcp).await {
                        if let Err(e) = serve_tcp_connection(tls, &st, &ch, None, peer.ip()).await {
                            eprintln!("edge: {e}");
                        }
                    }
                });
            }
        });

        // Origin: a slow echo -- every relay stays open for HOLD, so the pool's
        // slots are genuinely tied up, not recycled within milliseconds.
        let origin_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let origin_addr = origin_listener.local_addr().unwrap();
        let origin = tokio::spawn(async move {
            loop {
                let (mut s, _) = origin_listener.accept().await.unwrap();
                tokio::spawn(async move {
                    let mut buf = [0u8; 64];
                    let n = s.read(&mut buf).await.unwrap_or(0);
                    tokio::time::sleep(HOLD).await;
                    let _ = s.write_all(&buf[..n]).await;
                    let _ = s.shutdown().await;
                });
            }
        });

        let mut cfg = AgentConfig::parse(&tcp_addr.to_string(), &origin_addr.to_string()).unwrap();
        cfg.browser_forward = true;
        cfg.hostname = Some(HOST.to_string());
        cfg.tcp_fallback_pool_size = POOL;
        let a_token = token.clone();
        let agent = tokio::spawn(async move {
            let (gate, _) = local_auth::LocalAuthGate::from_env(None, |_| None).unwrap();
            let _ = run_agent_tcp_fallback(&cfg, ca_root, a_token, Arc::new(vec![[0u8; 32]]), Arc::new(gate))
                .await;
        });

        // The full pool is parked and the host bound before the burst.
        for _ in 0..300 {
            if state.tcp_parked_for(&token) >= POOL && state.route_host(HOST).as_ref() == Some(&token) {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert_eq!(state.tcp_parked_for(&token), POOL, "the whole pool is parked");
        assert_eq!(state.route_host(HOST).as_ref(), Some(&token), "hostname bound");

        // The burst: BROWSERS connections at once through the front door's
        // wait-then-deliver, each expecting its own echo.
        let started = Instant::now();
        let mut browsers = tokio::task::JoinSet::new();
        for i in 0..BROWSERS {
            let (state, token) = (Arc::clone(&state), token.clone());
            browsers.spawn(async move {
                let t0 = Instant::now();
                let (mut browser, edge_side) = tokio::io::duplex(1 << 16);
                let mut stream: ct_edge::state::BoxedStream = Box::new(edge_side);
                // Exactly the front door's miss handling: deliver, else wait and retry.
                loop {
                    match state.deliver_to_tcp_agent_draining(&token, stream) {
                        Ok(()) => break,
                        Err(back) => {
                            stream = back;
                            if t0.elapsed() >= DELIVER_WAIT {
                                return Err::<usize, BoxError>(
                                    format!("browser {i}: no agent tunnel after {:?}", t0.elapsed()).into(),
                                );
                            }
                            let _ = state.wait_for_tcp_agent(&token, DELIVER_WAIT - t0.elapsed()).await;
                        }
                    }
                }
                let payload = format!("burst-{i}");
                browser.write_all(payload.as_bytes()).await?;
                browser.flush().await?;
                let mut answer = Vec::new();
                tokio::time::timeout(Duration::from_secs(20), browser.read_to_end(&mut answer))
                    .await
                    .map_err(|_| format!("browser {i}: no answer within 20 s"))??;
                if answer == payload.as_bytes() {
                    Ok(i)
                } else {
                    Err(format!("browser {i}: wrong echo {:?}", String::from_utf8_lossy(&answer)).into())
                }
            });
        }
        let mut ok = 0usize;
        let mut failures = Vec::new();
        while let Some(r) = browsers.join_next().await {
            match r.unwrap() {
                Ok(_) => ok += 1,
                Err(e) => failures.push(e.to_string()),
            }
        }
        let elapsed = started.elapsed();
        assert!(
            failures.is_empty(),
            "{} of {BROWSERS} browsers failed through a pool of {POOL}: {failures:?}",
            failures.len()
        );
        assert_eq!(ok, BROWSERS);
        // All relays overlapped: the whole burst took about one HOLD, not
        // BROWSERS / POOL rounds of it.
        assert!(
            elapsed < HOLD * 3,
            "the burst was served in rounds ({elapsed:?}); the pool did not re-park on consumption"
        );

        agent.abort();
        edge.abort();
        origin.abort();
    }

    /// #329: the agent dials ONE edge address for both transports -- its pool
    /// workers over TLS-TCP, its QUIC reprobe over UDP. The dual edge with its
    /// QUIC endpoint and its TLS-TCP listener on the same loopback port, so the
    /// probe is answered by the edge the workers are parked at.
    async fn dual_edge_on_one_port(
        ca: &ct_edge::pki::Ca,
    ) -> (Endpoint, TcpListener, tokio_rustls::TlsAcceptor, CertificateDer<'static>) {
        use std::net::Ipv4Addr;
        for _ in 0..20 {
            let (quic, _, acceptor, ca_root) = ct_edge::pki::build_dual_edge_from_ca(
                ca,
                (Ipv4Addr::LOCALHOST, 0).into(),
                (Ipv4Addr::LOCALHOST, 0).into(),
                vec!["localhost".to_string()],
            )
            .await
            .unwrap();
            // The OS picked a free UDP port; that number is almost always free for TCP too.
            if let Ok(tcp_listener) = TcpListener::bind(quic.local_addr().unwrap()).await {
                return (quic, tcp_listener, acceptor, ca_root);
            }
        }
        panic!("no loopback port was free for both UDP and TCP");
    }

    #[tokio::test]
    async fn tcp_fallback_pool_hands_over_to_an_answered_reprobe_make_before_break_329() {
        // #329 moves the QUIC reprobe out of the pool loop's arm; the hand-over it
        // ends in must stay as CADS-Tunnel#799 built it. With two confirmations the
        // first answered probe is closed again without a registration; the second
        // registers over its connection while every TCP slot is still parked
        // (make-before-break); only then are the parked slots closed, and that very
        // connection is what the pool hands to its caller.
        use std::sync::atomic::{AtomicUsize, Ordering::SeqCst};

        const POOL: usize = 2;
        let ca = ct_edge::pki::Ca::new("handover-329-ca").unwrap();
        let (quic, tcp_listener, acceptor, ca_root) = dual_edge_on_one_port(&ca).await;
        let edge_addr = tcp_listener.local_addr().unwrap();

        // TLS-TCP side: park every registration and count the slots still parked.
        let parked = Arc::new(AtomicUsize::new(0));
        let parked_e = Arc::clone(&parked);
        let tcp_edge = tokio::spawn(async move {
            loop {
                let (tcp, _) = tcp_listener.accept().await.unwrap();
                let Ok(mut tls) = acceptor.accept(tcp).await else { continue };
                let mut hdr = [0u8; 33];
                if tls.read_exact(&mut hdr).await.is_err()
                    || tls.write_all(b"OK").await.is_err()
                    || tls.flush().await.is_err()
                {
                    continue;
                }
                parked_e.fetch_add(1, SeqCst);
                let parked_w = Arc::clone(&parked_e);
                tokio::spawn(async move {
                    // A parked agent writes nothing unless pinged: this read ends
                    // only when the agent closes the slot.
                    let _ = tls.read(&mut [0u8; 1]).await;
                    parked_w.fetch_sub(1, SeqCst);
                });
            }
        });

        // QUIC side: the close reason of every probe the agent closed again, then
        // the registration -- acked only after a pause, with the slots still parked
        // counted at its end.
        let parked_q = Arc::clone(&parked);
        let endpoint = quic.clone();
        let quic_edge = tokio::spawn(async move {
            let reason = |e: quinn::ConnectionError| match e {
                quinn::ConnectionError::ApplicationClosed(close) => String::from_utf8_lossy(&close.reason).into_owned(),
                other => other.to_string(),
            };
            let mut closed_probes = Vec::new();
            while let Some(incoming) = endpoint.accept().await {
                let conn = match incoming.await {
                    Ok(conn) => conn,
                    Err(e) => {
                        closed_probes.push(reason(e));
                        continue;
                    }
                };
                let (mut send, mut recv) = match conn.accept_bi().await {
                    Ok(streams) => streams,
                    Err(e) => {
                        closed_probes.push(reason(e));
                        continue;
                    }
                };
                let hdr = recv.read_to_end(33).await.unwrap();
                assert_eq!(hdr[0], b'A', "a QUIC tunnel registration");
                // The agent must hold its parked slots until this ack; one it closed
                // before registering has long shown by the end of the pause.
                tokio::time::sleep(Duration::from_millis(200)).await;
                let parked_while_pending = parked_q.load(SeqCst);
                send.write_all(b"OK").await.unwrap();
                send.finish().unwrap();
                return (conn, parked_while_pending, closed_probes);
            }
            panic!("the QUIC endpoint closed before the agent registered");
        });

        let mut cfg = AgentConfig::parse(&edge_addr.to_string(), "127.0.0.1:9").unwrap();
        cfg.tcp_fallback_pool_size = POOL;
        let (gate, _) = local_auth::LocalAuthGate::from_env(None, |_| None).unwrap();
        let ctx = FallbackCtx::for_test(&cfg, ca_root, RoutingToken([0x2bu8; 32]), Arc::new(vec![[0u8; 32]]), Arc::new(gate));
        // The registering probe is the second one, two intervals in: the pool has
        // long parked both slots by then.
        let reprobe = ReprobePolicy { interval: Duration::from_millis(500), confirmations: 2 };
        let budget = FallbackBudget { base: Duration::from_secs(10), max: Duration::from_secs(20), attempts: 5 };
        let exit = tokio::time::timeout(Duration::from_secs(20), run_tcp_fallback_pool(&ctx, budget, Some(reprobe)))
            .await
            .expect("two answered probes hand the pool over to QUIC");
        let FallbackExit::QuicRecovered(conn) = exit else {
            panic!("expected the hand-over to QUIC, got {exit:?}");
        };
        let (edge_conn, parked_while_pending, closed_probes) = quic_edge.await.unwrap();
        assert_eq!(
            closed_probes,
            ["quic probe answered - confirming before leaving the tcp fallback"],
            "the first answer only counts toward the confirmations: closed again, nothing registered over it"
        );
        assert_eq!(
            parked_while_pending, POOL,
            "make-before-break: every TCP slot stays parked while the QUIC registration is pending"
        );
        // Only the hand-over lets the parked slots go.
        for _ in 0..300 {
            if parked.load(SeqCst) == 0 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert_eq!(parked.load(SeqCst), 0, "the parked TCP slots are closed once QUIC carries the tunnel");
        // And the connection handed over is the one the edge registered.
        conn.close(0u32.into(), b"handed over");
        match tokio::time::timeout(Duration::from_secs(5), edge_conn.closed())
            .await
            .expect("the edge sees the agent close the registered connection")
        {
            quinn::ConnectionError::ApplicationClosed(close) => assert_eq!(&close.reason[..], b"handed over"),
            other => panic!("expected the agent's close on the registered connection, got {other:?}"),
        }
        tcp_edge.abort();
    }

    /// #329: like [`dual_edge_on_one_port`], but the edge's UDP port is a socket
    /// that takes the probe's QUIC packets and never answers -- UDP silently
    /// dropped, as on the networks #329 was measured on. The first datagram it
    /// reads tells a test that a probe is in flight.
    async fn tls_tcp_edge_with_udp_black_hole(
        ca: &ct_edge::pki::Ca,
    ) -> (TcpListener, tokio_rustls::TlsAcceptor, CertificateDer<'static>, tokio::net::UdpSocket) {
        use std::net::Ipv4Addr;
        for _ in 0..20 {
            let (_, tcp_listener, acceptor, ca_root) = ct_edge::pki::build_dual_edge_from_ca(
                ca,
                (Ipv4Addr::LOCALHOST, 0).into(),
                (Ipv4Addr::LOCALHOST, 0).into(),
                vec!["localhost".to_string()],
            )
            .await
            .unwrap();
            // The OS picked a free TCP port; that number is almost always free for UDP too.
            if let Ok(black_hole) = tokio::net::UdpSocket::bind(tcp_listener.local_addr().unwrap()).await {
                return (tcp_listener, acceptor, ca_root, black_hole);
            }
        }
        panic!("no loopback port was free for both TCP and UDP");
    }

    #[tokio::test]
    async fn tcp_fallback_pool_re_parks_while_a_quic_reprobe_hangs_329() {
        // #329: since #231 the QUIC reprobe fires on a fixed schedule, and it ran
        // INLINE in the pool loop's `select!` arm. Where UDP is dropped its dial
        // held the loop for the whole QUIC_REPROBE_TIMEOUT on every probe, so a
        // parked registration the edge consumed in that window was not replaced,
        // and the Clients behind it ran out the edge's delivery wait: hangs of
        // about 3 s every 30 s on agents in a network without UDP. Here the edge's
        // UDP port swallows the probe; once it is in flight the edge consumes one
        // parked registration, and its replacement must park while the probe
        // still hangs.
        use std::sync::atomic::{AtomicUsize, Ordering::SeqCst};

        const POOL: usize = 2;
        let ca = ct_edge::pki::Ca::new("reprobe-329-ca").unwrap();
        let (tcp_listener, acceptor, ca_root, black_hole) = tls_tcp_edge_with_udp_black_hole(&ca).await;
        let edge_addr = tcp_listener.local_addr().unwrap();
        let registered = Arc::new(AtomicUsize::new(0));
        let consume = Arc::new(tokio::sync::Notify::new());

        // TLS-TCP side: park every registration; on `consume` a Client arrives on
        // the oldest parked one (STOP), and its tunnel stays open.
        let registered_e = Arc::clone(&registered);
        let consume_e = Arc::clone(&consume);
        let edge = tokio::spawn(async move {
            let mut parked = std::collections::VecDeque::new();
            let mut relaying = Vec::new();
            loop {
                tokio::select! {
                    accepted = tcp_listener.accept() => {
                        let (tcp, _) = accepted.unwrap();
                        let mut tls = acceptor.accept(tcp).await.unwrap();
                        let mut hdr = [0u8; 33];
                        tls.read_exact(&mut hdr).await.unwrap();
                        assert_eq!(hdr[0], b'K', "agent prefers the ping-capable role");
                        tls.write_all(b"OK").await.unwrap();
                        tls.flush().await.unwrap();
                        registered_e.fetch_add(1, SeqCst);
                        parked.push_back(tls);
                    }
                    _ = consume_e.notified() => {
                        let mut tls = parked.pop_front().expect("a parked registration to consume");
                        tls.write_all(&[0xFB]).await.unwrap();
                        tls.flush().await.unwrap();
                        relaying.push(tls);
                    }
                }
            }
        });

        let mut cfg = AgentConfig::parse(&edge_addr.to_string(), "127.0.0.1:9").unwrap();
        cfg.tcp_fallback_pool_size = POOL;
        let (gate, _) = local_auth::LocalAuthGate::from_env(None, |_| None).unwrap();
        let ctx = FallbackCtx::for_test(&cfg, ca_root, RoutingToken([0x29u8; 32]), Arc::new(vec![[0u8; 32]]), Arc::new(gate));
        // Production probes every 30 s; all this needs is a probe in flight while
        // the edge consumes a registration.
        let reprobe = ReprobePolicy { interval: Duration::from_millis(300), confirmations: 1 };
        let budget = FallbackBudget { base: Duration::from_secs(10), max: Duration::from_secs(20), attempts: 5 };
        let pool = tokio::spawn(async move { run_tcp_fallback_pool(&ctx, budget, Some(reprobe)).await });

        for _ in 0..300 {
            if registered.load(SeqCst) >= POOL {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert_eq!(registered.load(SeqCst), POOL, "the whole pool is parked");
        // The probe is in flight once its first QUIC packet reaches the black hole.
        let mut packet = [0u8; 1500];
        tokio::time::timeout(Duration::from_secs(10), black_hole.recv_from(&mut packet))
            .await
            .expect("the pool sends its QUIC reprobe")
            .unwrap();
        let probe_started = Instant::now();
        consume.notify_one();

        // The probe cannot end before its own timeout; the replacement must not wait for it.
        let bound = QUIC_REPROBE_TIMEOUT / 2;
        while registered.load(SeqCst) == POOL && probe_started.elapsed() < bound {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert_eq!(
            registered.load(SeqCst),
            POOL + 1,
            "the consumed registration was not replaced within {bound:?} while the QUIC reprobe hung (#329)"
        );
        pool.abort();
        edge.abort();
    }

    #[tokio::test]
    async fn tcp_fallback_pool_ends_without_waiting_out_a_hanging_reprobe_329() {
        // #329: the probe in flight is a future the pool owns, not a task. A pool
        // whose last worker gave up (ct-agent#180) returns at once and drops the
        // probe with it; with the probe inline, the loop first sat out its dial.
        let ca = ct_edge::pki::Ca::new("gave-up-329-ca").unwrap();
        let (tcp_listener, _, ca_root, black_hole) = tls_tcp_edge_with_udp_black_hole(&ca).await;
        let edge_addr = tcp_listener.local_addr().unwrap();
        // TLS-TCP side: holds the worker's connection unanswered until told to refuse it.
        let refuse = Arc::new(tokio::sync::Notify::new());
        let refuse_e = Arc::clone(&refuse);
        let edge = tokio::spawn(async move {
            let (held, _) = tcp_listener.accept().await.unwrap();
            refuse_e.notified().await;
            drop(held);
        });

        let mut cfg = AgentConfig::parse(&edge_addr.to_string(), "127.0.0.1:9").unwrap();
        cfg.tcp_fallback_pool_size = 1;
        let (gate, _) = local_auth::LocalAuthGate::from_env(None, |_| None).unwrap();
        let ctx = FallbackCtx::for_test(&cfg, ca_root, RoutingToken([0x2au8; 32]), Arc::new(vec![[0u8; 32]]), Arc::new(gate));
        let reprobe = ReprobePolicy { interval: Duration::from_millis(100), confirmations: 1 };
        // No retry: the worker's first failure ends it, and with it the pool.
        let budget = FallbackBudget { base: Duration::from_millis(10), max: Duration::from_millis(10), attempts: 0 };
        let pool = tokio::spawn(async move { run_tcp_fallback_pool(&ctx, budget, Some(reprobe)).await });

        let mut packet = [0u8; 1500];
        tokio::time::timeout(Duration::from_secs(10), black_hole.recv_from(&mut packet))
            .await
            .expect("the pool sends its QUIC reprobe")
            .unwrap();
        let probe_started = Instant::now();
        refuse.notify_one();
        let exit = tokio::time::timeout(Duration::from_secs(20), pool).await.expect("the pool ends").unwrap();
        let waited = probe_started.elapsed();
        assert!(matches!(exit, FallbackExit::AllWorkersGaveUp), "{exit:?}");
        assert!(
            waited < QUIC_REPROBE_TIMEOUT / 2,
            "the pool ended {waited:?} into a probe that never answers: it sat the probe out (#329)"
        );
        edge.abort();
    }

    #[tokio::test]
    async fn run_agent_registers_and_serves_relayed_streams() {
        use ct_common::noise::{client_handshake_for, frame, generate_static_keypair};
        use ct_common::{Capability, OriginIdentity};
        use ct_edge::state::EdgeState;
        use quinn::Connection;
        use std::sync::Arc;

        let (origin_addr, origin) = echo_origin().await;

        let origin_kp = generate_static_keypair();
        let client_kp = generate_static_keypair();
        let token = RoutingToken([3u8; 32]);
        let cap = Capability {
            token: token.clone(),
            origin: OriginIdentity(origin_kp.public),
            edge_addr: "edge:443".into(),
        };

        let state = Arc::new(EdgeState::<Connection>::new());
        let (server, cert) = ct_edge::transport::build_server_endpoint_with_cert().expect("edge");
        let edge_addr = server.local_addr().expect("addr");

        // Edge: accept the Agent, register it, then act as the Noise initiator
        // over a relayed stream and return the decrypted echo.
        let state_e = state.clone();
        let cap_e = cap.clone();
        let client_priv = client_kp.private;
        let edge = tokio::spawn(async move {
            let agent_conn = server.accept().await.unwrap().await.unwrap();
            ct_edge::serve::register_agent(&agent_conn, &state_e)
                .await
                .map_err(|e| e.to_string())?;
            let (mut send, mut recv) = agent_conn.open_bi().await.unwrap();

            let mut hs = client_handshake_for(&client_priv, &cap_e).map_err(|e| e.to_string())?;
            let mut buf = vec![0u8; 65535];
            let mut tmp = vec![0u8; 65535];
            let n = hs.write_message(&[], &mut buf).unwrap();
            send.write_all(&frame(&buf[..n])).await.unwrap();
            let m2 = read_frame(&mut recv).await.map_err(|e| e.to_string())?;
            hs.read_message(&m2, &mut tmp).unwrap();
            let mut transport = hs.into_transport_mode().unwrap();
            let n = transport.write_message(b"ping", &mut buf).unwrap();
            send.write_all(&frame(&buf[..n])).await.unwrap();
            let resp_ct = read_frame(&mut recv).await.map_err(|e| e.to_string())?;
            let n = transport.read_message(&resp_ct, &mut tmp).unwrap();
            Ok::<Vec<u8>, String>(tmp[..n].to_vec())
        });

        // Agent: run the full loop (dial → register → accept-and-serve-noise).
        let config = AgentConfig {
            edge_host: None,
            edge: edge_addr,
            origin: origin_addr.into(),
            origin_proto: OriginProto::Tcp,
            direct_advertise_ip: None,
            metrics_listen: None,
            browser_forward: false,
            hostname: None,
            fallback_443: false,
            tcp_fallback_pool_size: 4,
            tcp_fallback_max_serving: 32,
            framed_fallback: false,
            register_tcp_only: false,
            masque_fallback: None,
            direct_require_token: false,
            origin_tls: crate::config::OriginTls::Passthrough,
            agent_key: None,
            agent_key_cp_url: None,
        };
        let token_a = token.clone();
        let origin_priv = origin_kp.private;
        let agent = tokio::spawn(async move {
            let (gate, _) = local_auth::LocalAuthGate::from_env(None, |_| None).unwrap();
            let _ = run_agent(
                &config,
                cert,
                token_a,
                std::sync::Arc::new(vec![origin_priv]),
                std::sync::Arc::new(gate),
                None,
            )
            .await;
        });

        let echoed = edge.await.unwrap().unwrap();
        assert_eq!(echoed, b"ping", "Noise-relayed stream reaches origin and echoes back");
        assert!(state.is_known(&token), "agent registered its tunnel");
        agent.abort();
        let _ = origin.await;
    }

    #[tokio::test]
    async fn serve_stream_to_origin_carries_a_full_tls_session() {
        // #23 BP2: the Agent's browser-forward mode pipes a relayed stream to the
        // Origin verbatim, so a browser's TLS terminates AT the Origin. Prove a
        // full TLS handshake + HTTP exchange survives serve_stream_to_origin.
        use rustls::pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer};
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        crate::transport::install_crypto_provider();
        let certified =
            rcgen::generate_simple_self_signed(vec!["browser.test".to_string()]).unwrap();
        let origin_cert = certified.cert.der().clone();
        let origin_key =
            PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(certified.key_pair.serialize_der()));
        let scfg = crate::tls_config::server_builder()
            .with_no_client_auth()
            .with_single_cert(vec![origin_cert.clone()], origin_key)
            .unwrap();
        let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(scfg));
        let ol = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let origin_addr = ol.local_addr().unwrap();
        let origin = tokio::spawn(async move {
            let (s, _) = ol.accept().await.unwrap();
            let mut tls = acceptor.accept(s).await.expect("origin TLS handshake");
            let mut b = [0u8; 1024];
            let n = tls.read(&mut b).await.unwrap();
            assert!(b[..n].starts_with(b"GET "), "origin got an HTTP request over TLS");
            tls.write_all(b"HTTP/1.0 200 OK\r\nContent-Length: 5\r\n\r\nhello")
                .await
                .unwrap();
            tls.shutdown().await.unwrap();
        });

        // Agent under test: QUIC server; accept a bi-stream, raw-forward to origin.
        let (server, cert) =
            ct_edge::transport::build_server_endpoint_with_cert().expect("agent quic");
        let agent_addr = server.local_addr().unwrap();
        let agent = tokio::spawn(async move {
            let conn = server.accept().await.unwrap().await.unwrap();
            let (send, recv) = conn.accept_bi().await.unwrap();
            let _ = serve_stream_to_origin(send, recv, origin_addr, None).await;
            conn.closed().await;
        });

        // "Browser" over a QUIC bi-stream (standing in for the edge relay).
        let ep = ct_edge::transport::build_client_endpoint(cert).expect("client");
        let conn = ep
            .connect(agent_addr, "localhost")
            .expect("cfg")
            .await
            .expect("conn");
        let (send, recv) = conn.open_bi().await.unwrap();
        let stream = tokio::io::join(recv, send);
        let mut roots = rustls::RootCertStore::empty();
        roots.add(origin_cert).unwrap();
        let ccfg = crate::tls_config::client_builder()
            .with_root_certificates(roots)
            .with_no_client_auth();
        let connector = tokio_rustls::TlsConnector::from(Arc::new(ccfg));
        let sni = rustls::pki_types::ServerName::try_from("browser.test").unwrap();
        let mut tls = connector
            .connect(sni, stream)
            .await
            .expect("browser TLS completes end-to-end through the raw forward");
        tls.write_all(b"GET / HTTP/1.0\r\nHost: browser.test\r\n\r\n").await.unwrap();
        tls.flush().await.unwrap();
        let mut resp = Vec::new();
        tls.read_to_end(&mut resp).await.unwrap();
        let page = String::from_utf8_lossy(&resp);
        assert!(
            page.contains("200 OK") && page.contains("hello"),
            "HTTP 200 over TLS survives the agent raw forward: {page}"
        );
        conn.close(0u32.into(), b"done");
        agent.abort();
        origin.abort();
    }

    /// AUF-20260929-006 at the enforcement point. The Origin moves: A is dead, B answers,
    /// and the name resolves to B from the move onwards. The pre-fix `connect_origin` took
    /// a `SocketAddr` resolved once at startup, so it dialed the dead A for the rest of the
    /// process's life -- this test is red against that code and green with the re-dial.
    #[tokio::test]
    async fn connect_origin_re_resolves_once_after_a_failed_dial_and_reaches_the_moved_origin() {
        // A: bound, then dropped -- a port nothing listens on, so the dial is refused fast.
        let dead = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let a = dead.local_addr().unwrap();
        drop(dead);
        let moved = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let b = moved.local_addr().unwrap();
        let accepted = tokio::spawn(async move { moved.accept().await.map(|_| ()) });

        let host = format!("moved-origin-at-the-dial.test:{}", b.port());
        crate::config::test_dns::set(&host, vec![a]);
        let origin = DialTarget::parse("CT_AGENT_ORIGIN", &host).expect("startup resolution");
        assert_eq!(
            origin.current(),
            a,
            "configured by name, resolved to A at startup"
        );

        // The container is recreated with a new IP; the agent is NOT restarted.
        crate::config::test_dns::set(&host, vec![b]);
        let tcp = connect_origin(&origin)
            .await
            .expect("re-resolves once after the failed dial and reaches the moved Origin");
        assert_eq!(
            tcp.peer_addr().unwrap(),
            b,
            "landed on B, not stuck dialing the dead A"
        );
        let _ = accepted.await;
    }

    /// F10: a stream the Edge opened and that never sends is closed, not held; the same function
    /// without a limit (a parked fallback worker) keeps waiting.
    #[tokio::test(start_paused = true)]
    async fn a_relayed_stream_that_never_sends_is_closed_after_the_first_read_limit() {
        let (_client_side, agent_side) = tokio::io::duplex(1024);
        let origin_addr: SocketAddr = "127.0.0.1:9".parse().unwrap();
        let bounded = tokio::spawn(async move {
            serve_duplex_to_origin_within(agent_side, DialTarget::literal(origin_addr), None, Some(Duration::from_secs(30))).await
        });
        tokio::time::sleep(Duration::from_secs(31)).await;
        let err = bounded.await.unwrap().expect_err("closed, not held");
        assert!(err.to_string().contains("sent nothing"), "{err}");

        let (_c2, agent2) = tokio::io::duplex(1024);
        let parked = tokio::spawn(async move { serve_duplex_to_origin(agent2, origin_addr, None).await });
        tokio::time::sleep(Duration::from_secs(3600)).await;
        assert!(!parked.is_finished(), "an unbounded (parked) worker keeps waiting");
        parked.abort();
    }

    /// F6, through the real serve function: a direct-path tunnel whose peer finishes the handshake
    /// and then says nothing is ended with the first-data error, and the Origin was dialed (so it
    /// is the clock, not a refusal, that ends it).
    #[tokio::test(start_paused = true)]
    async fn a_silent_direct_tunnel_is_ended_by_serve_noise_stream_with_policy() {
        use ct_common::noise::{client_handshake_for, generate_static_keypair};
        use ct_common::{Capability, OriginIdentity, RoutingToken};
        let origin_kp = generate_static_keypair();
        let client_kp = generate_static_keypair();
        let cap = Capability {
            token: RoutingToken([0u8; 32]),
            origin: OriginIdentity(origin_kp.public),
            edge_addr: "edge:443".into(),
        };
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let origin_addr = listener.local_addr().unwrap();
        let dialed = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let d = dialed.clone();
        tokio::spawn(async move {
            let (_sock, _) = listener.accept().await.unwrap(); // accepts and stays silent
            d.store(true, std::sync::atomic::Ordering::SeqCst);
            std::future::pending::<()>().await;
        });
        let (ini_cipher, agent_cipher) = tokio::io::duplex(64 * 1024);
        let metrics = Arc::new(ct_common::metrics::TunnelMetrics::new());
        let (a_read, a_write) = tokio::io::split(agent_cipher);
        let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
        let agent = tokio::spawn(async move {
            let (gate, _) = local_auth::LocalAuthGate::from_env(None, |_| None).unwrap();
            serve_noise_stream_with_policy(
                a_write,
                a_read,
                origin_addr,
                &[origin_kp.private],
                metrics,
                &gate,
                None,
                Some(deadline),
                Some("127.0.0.1".parse().unwrap()),
            )
            .await
        });
        let (mut i_read, mut i_write) = tokio::io::split(ini_cipher);
        let mut hs = client_handshake_for(&client_kp.private, &cap).unwrap();
        let mut buf = vec![0u8; 65535];
        let mut tmp = vec![0u8; 65535];
        let n = hs.write_message(&[], &mut buf).unwrap();
        i_write.write_all(&frame(&buf[..n])).await.unwrap();
        let m2 = read_frame(&mut i_read).await.unwrap();
        hs.read_message(&m2, &mut tmp).unwrap();
        // The handshake is done; the peer now says nothing.
        tokio::time::sleep(DIRECT_FIRST_DATA_TIMEOUT + Duration::from_secs(5)).await;
        let err = agent.await.unwrap().expect_err("a silent tunnel is closed");
        assert!(err.to_string().contains("no data within"), "{err}");
        assert!(dialed.load(std::sync::atomic::Ordering::SeqCst), "the Origin had been dialed");
    }

    /// F6: a direct tunnel that carries nothing in either direction after its handshake is closed
    /// after DIRECT_FIRST_DATA_TIMEOUT; one that carries data is not.
    #[tokio::test(start_paused = true)]
    async fn a_direct_tunnel_with_no_first_data_is_closed_and_one_with_data_is_not() {
        let seen_idle = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let waiter = tokio::spawn({
            let s = seen_idle.clone();
            async move { first_data_missing(&s, DIRECT_FIRST_DATA_TIMEOUT).await }
        });
        tokio::time::sleep(DIRECT_FIRST_DATA_TIMEOUT + Duration::from_secs(1)).await;
        assert!(waiter.is_finished(), "silence for the whole limit fires");

        let seen = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let waiter = tokio::spawn({
            let s = seen.clone();
            async move { first_data_missing(&s, DIRECT_FIRST_DATA_TIMEOUT).await }
        });
        tokio::time::sleep(Duration::from_secs(5)).await;
        let (mut a, b) = tokio::io::duplex(64);
        let mut watched = FirstData::new(b, seen.clone());
        a.write_all(b"x").await.unwrap();
        let mut one = [0u8; 1];
        watched.read_exact(&mut one).await.unwrap();
        tokio::time::sleep(DIRECT_FIRST_DATA_TIMEOUT * 4).await;
        assert!(!waiter.is_finished(), "once data was seen the tunnel is no longer on the clock");
        waiter.abort();
    }

    #[tokio::test]
    async fn serve_duplex_to_origin_dials_the_origin_lazily_after_the_clients_first_bytes() {
        // #229 follow-up: dialing the Origin eagerly (before any Client has
        // actually arrived) leaves an idle connection open for however long
        // this Agent sits parked waiting for a real Client -- long enough, in
        // practice, to outlive the Origin's own idle/keep-alive timeout, so
        // the very first real request lands on an already-dead connection.
        // Prove the Origin is untouched while the Client side is silent, and
        // only dialed once real bytes actually arrive.
        let ol = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let origin_addr = ol.local_addr().unwrap();
        let accepted = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let accepted_w = accepted.clone();
        let origin = tokio::spawn(async move {
            let (mut s, _) = ol.accept().await.unwrap();
            accepted_w.store(true, std::sync::atomic::Ordering::SeqCst);
            let mut b = [0u8; 1024];
            let n = s.read(&mut b).await.unwrap();
            assert_eq!(&b[..n], b"hello origin");
            s.write_all(b"hi client").await.unwrap();
        });

        let (mut client_side, agent_side) = tokio::io::duplex(1024);
        let relay = tokio::spawn(async move { serve_duplex_to_origin(agent_side, origin_addr, None).await });

        // Give the relay every chance to have dialed already, if it were going
        // to dial eagerly -- it must not have.
        tokio::time::sleep(Duration::from_millis(150)).await;
        assert!(!accepted.load(std::sync::atomic::Ordering::SeqCst), "must not dial the Origin before the Client sends anything");

        client_side.write_all(b"hello origin").await.unwrap();
        client_side.flush().await.unwrap();
        let mut resp = [0u8; 1024];
        let n = client_side.read(&mut resp).await.unwrap();
        assert_eq!(&resp[..n], b"hi client");
        assert!(accepted.load(std::sync::atomic::Ordering::SeqCst), "dials once the Client actually speaks");

        drop(client_side);
        let _ = relay.await;
        let _ = origin.await;
    }

    #[tokio::test]
    async fn connect_origin_succeeds_promptly_against_a_real_listener_58() {
        // ct-agent#58: the happy path must stay fast and unaffected by the new bound --
        // a real, already-listening Origin is accepted well within ORIGIN_CONNECT_TIMEOUT.
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let accept = tokio::spawn(async move { listener.accept().await.unwrap() });

        let started = Instant::now();
        let result = connect_origin(&DialTarget::literal(addr)).await;
        assert!(
            result.is_ok(),
            "a real listener must be reachable: {:?}",
            result.err()
        );
        assert!(
            started.elapsed() < ORIGIN_CONNECT_TIMEOUT,
            "a live Origin must connect long before the timeout bound"
        );
        let _ = accept.await;
    }

    #[tokio::test]
    async fn connect_origin_reports_a_real_refusal_distinctly_not_as_a_generic_timeout_58() {
        // ct-agent#58: an ordinary "nothing is listening here" failure (ECONNREFUSED on
        // loopback) must surface immediately as itself, not get swallowed into looking
        // like the new timeout fired -- the two are different problems for an operator
        // to act on (a wrong/down Origin vs. a genuinely stalled network path).
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        drop(listener); // frees the port; nothing is listening on it now

        let started = Instant::now();
        let err = connect_origin(&DialTarget::literal(addr))
            .await
            .expect_err("nothing listens on this port");
        assert!(
            started.elapsed() < Duration::from_secs(1),
            "a real refusal must be fast, not wait out the connect timeout"
        );
        assert!(
            !err.to_string().contains("ct-agent#58"),
            "a real connection refusal must not be misreported as the timeout firing: {err}"
        );
    }
}

/// ct-agent#176: the UDP Noise pump's `TransportState` mutex is locked with
/// ct_common's poison-tolerant `lock_safe` (see `serve_noise_udp_with_policy`).
/// This pins the property the pump relies on -- a poisoned `std::sync::Mutex`
/// yields a usable guard instead of a second panic -- against the ct-common
/// version this crate actually pins, so a future ct-common bump that changed the
/// helper's semantics would fail here, not in a live tunnel.
/// scimbe/ct-agent#204: the Agent-side TLS terminator for raw-TCP Origins.
#[cfg(test)]
mod origin_tls_tests {
    use super::*;
    use crate::ssh_access::test_pki;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    #[test]
    fn client_hello_sniff_accepts_real_record_headers_and_rejects_plain_protocols() {
        // TLS 1.3 ClientHello as every modern client sends it: record version 0x0301, a
        // plausible length, handshake type 1.
        assert!(looks_like_tls_client_hello(&[0x16, 0x03, 0x01, 0x02, 0x00, 0x01, 0x00, 0x01, 0xfc]));
        // TLS 1.2 record version, minimal length, no handshake byte visible yet.
        assert!(looks_like_tls_client_hello(&[0x16, 0x03, 0x03, 0x00, 0x40]));
        // SSLv3 record version (0x0300) is still a handshake record.
        assert!(looks_like_tls_client_hello(&[0x16, 0x03, 0x00, 0x00, 0x80, 0x01]));

        assert!(!looks_like_tls_client_hello(b"SSH-2.0-OpenSSH_9.6\r\n"), "an SSH banner is plain");
        assert!(!looks_like_tls_client_hello(b"GET / HTTP/1.1\r\n"), "an HTTP request is plain");
        assert!(!looks_like_tls_client_hello(&[0x16, 0x03, 0x01]), "too short to be a record header");
        assert!(!looks_like_tls_client_hello(&[]), "empty");
        assert!(!looks_like_tls_client_hello(&[0x17, 0x03, 0x03, 0x00, 0x40, 0x01]), "application data, not handshake");
        assert!(!looks_like_tls_client_hello(&[0x16, 0x02, 0x01, 0x00, 0x40, 0x01]), "not a 0x03 major");
        assert!(!looks_like_tls_client_hello(&[0x16, 0x03, 0x09, 0x00, 0x40, 0x01]), "minor beyond TLS 1.3");
        assert!(!looks_like_tls_client_hello(&[0x16, 0x03, 0x01, 0x00, 0x00, 0x01]), "zero-length record");
        assert!(!looks_like_tls_client_hello(&[0x16, 0x03, 0x01, 0xff, 0xff, 0x01]), "record too long");
        assert!(!looks_like_tls_client_hello(&[0x16, 0x03, 0x01, 0x00, 0x40, 0x02]), "ServerHello, not ClientHello");
    }

    #[test]
    fn terminator_load_names_the_missing_or_mismatched_file() {
        let dir = tempfile::tempdir().unwrap();
        let pki = test_pki::issue("ssh.test.invalid");
        let (_ca, cert, key) = test_pki::write_to(&pki, dir.path());
        assert!(OriginTerminator::load(&cert, &key).is_ok());

        let missing = dir.path().join("nope.pem");
        let err = OriginTerminator::load(&missing, &key).unwrap_err();
        assert!(err.contains("nope.pem"), "{err}");
        let err = OriginTerminator::load(&cert, &missing).unwrap_err();
        assert!(err.contains("nope.pem"), "{err}");

        // A key that does not belong to the chain is refused, naming both.
        let other = test_pki::issue("ssh.test.invalid");
        let other_key = dir.path().join("other.key");
        std::fs::write(&other_key, &other.key_pem).unwrap();
        let err = OriginTerminator::load(&cert, &other_key).unwrap_err();
        assert!(err.contains("fullchain.pem") && err.contains("other.key"), "{err}");
    }

    /// A plaintext TCP echo on loopback: the stand-in for sshd.
    async fn spawn_plain_echo() -> SocketAddr {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            loop {
                let (mut s, _) = match listener.accept().await {
                    Ok(x) => x,
                    Err(_) => return,
                };
                tokio::spawn(async move {
                    let (mut rd, mut wr) = s.split();
                    let _ = tokio::io::copy(&mut rd, &mut wr).await;
                    let _ = wr.shutdown().await;
                });
            }
        });
        addr
    }

    fn client_trusting(ca: &rustls::pki_types::CertificateDer<'static>) -> tokio_rustls::TlsConnector {
        crate::transport::install_crypto_provider();
        let mut roots = rustls::RootCertStore::empty();
        roots.add(ca.clone()).unwrap();
        let cfg = crate::tls_config::client_builder().with_root_certificates(roots).with_no_client_auth();
        tokio_rustls::TlsConnector::from(Arc::new(cfg))
    }

    #[tokio::test]
    async fn terminator_unwraps_client_tls_and_relays_plaintext_to_the_origin() {
        let dir = tempfile::tempdir().unwrap();
        let pki = test_pki::issue("ssh.test.invalid");
        let (_ca, cert, key) = test_pki::write_to(&pki, dir.path());
        let terminator = Arc::new(OriginTerminator::load(&cert, &key).unwrap());
        let origin_addr = spawn_plain_echo().await;

        // The relayed stream: `client_side` is what the Edge would hand us; TLS runs over it.
        let (client_side, agent_side) = tokio::io::duplex(8192);
        let relay =
            tokio::spawn(async move { serve_duplex_to_origin(agent_side, origin_addr, Some(terminator)).await });

        let sni = rustls::pki_types::ServerName::try_from("ssh.test.invalid").unwrap();
        let mut tls = client_trusting(&pki.ca_der)
            .connect(sni, client_side)
            .await
            .expect("the agent terminates TLS with the leaf for ssh.test.invalid");
        tls.write_all(b"SSH-2.0-client\r\n").await.unwrap();
        tls.flush().await.unwrap();
        let mut echoed = [0u8; 64];
        let n = tls.read(&mut echoed).await.unwrap();
        assert_eq!(&echoed[..n], b"SSH-2.0-client\r\n", "the origin saw plaintext and echoed it back through TLS");

        tls.shutdown().await.unwrap();
        drop(tls);
        let _ = tokio::time::timeout(Duration::from_secs(5), relay).await.expect("relay ends after the client closes");
    }

    #[tokio::test]
    async fn terminator_rejects_a_client_expecting_a_different_ca_and_reports_it() {
        let dir = tempfile::tempdir().unwrap();
        let served = test_pki::issue("ssh.test.invalid");
        let other = test_pki::issue("ssh.test.invalid");
        let (_ca, cert, key) = test_pki::write_to(&served, dir.path());
        let terminator = Arc::new(OriginTerminator::load(&cert, &key).unwrap());
        let origin_addr = spawn_plain_echo().await;
        let (client_side, agent_side) = tokio::io::duplex(8192);
        let relay =
            tokio::spawn(async move { serve_duplex_to_origin(agent_side, origin_addr, Some(terminator)).await });
        let sni = rustls::pki_types::ServerName::try_from("ssh.test.invalid").unwrap();
        let client_err = client_trusting(&other.ca_der).connect(sni, client_side).await.err();
        assert!(client_err.is_some(), "the client must not trust the served chain");
        let relay_err = tokio::time::timeout(Duration::from_secs(5), relay).await.unwrap().unwrap().unwrap_err();
        assert!(relay_err.to_string().contains("handshake failed"), "{relay_err}");
    }

    #[tokio::test]
    async fn terminator_leaves_a_plain_stream_alone() {
        // Gelb with owner auth explicitly off (`load` starts `Off`): the Edge already stripped
        // TLS, the first bytes are an SSH banner -- forwarded raw, and the answer comes back raw.
        let dir = tempfile::tempdir().unwrap();
        let pki = test_pki::issue("ssh.test.invalid");
        let (_ca, cert, key) = test_pki::write_to(&pki, dir.path());
        let terminator = Arc::new(OriginTerminator::load(&cert, &key).unwrap());
        let origin_addr = spawn_plain_echo().await;
        let (mut client_side, agent_side) = tokio::io::duplex(8192);
        let relay =
            tokio::spawn(async move { serve_duplex_to_origin(agent_side, origin_addr, Some(terminator)).await });
        client_side.write_all(b"SSH-2.0-plain\r\n").await.unwrap();
        client_side.flush().await.unwrap();
        let mut echoed = [0u8; 64];
        let n = client_side.read(&mut echoed).await.unwrap();
        assert_eq!(&echoed[..n], b"SSH-2.0-plain\r\n");
        drop(client_side);
        let _ = tokio::time::timeout(Duration::from_secs(5), relay).await.expect("relay ends");
    }

    /// An Origin that records whether anyone ever connected to it.
    async fn spawn_connect_counter() -> (SocketAddr, Arc<std::sync::atomic::AtomicUsize>) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let hits = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let h = Arc::clone(&hits);
        tokio::spawn(async move {
            while let Ok((_s, _)) = listener.accept().await {
                h.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            }
        });
        (addr, hits)
    }

    #[tokio::test]
    async fn owner_auth_refuses_a_stream_that_skips_tls() {
        // #214 bypass: with owner auth required, a stream whose first bytes are not a ClientHello
        // the sniff accepts -- plain SSH (TLS stripped upstream), or a record with a version byte
        // the sniff rejects but an SNI router would still route -- must never reach the Origin.
        let dir = tempfile::tempdir().unwrap();
        let pki = test_pki::issue("ssh.test.invalid");
        let (_ca, cert, key) = test_pki::write_to(&pki, dir.path());
        let owner = crate::ssh_owner::OwnerKey::generate();
        let terminator = Arc::new(
            OriginTerminator::load(&cert, &key)
                .unwrap()
                .with_owner_auth(crate::ssh_owner::OwnerAuth::Required(Arc::new(owner))),
        );
        let (origin_addr, hits) = spawn_connect_counter().await;
        let odd_hello = [0x16, 0x03, 0x05, 0x00, 0x08, 0x01, 0x00, 0x00, 0x04, 0x03, 0x03, 0xaa, 0xbb];
        for first in [&b"SSH-2.0-attacker\r\n"[..], &odd_hello[..]] {
            let (mut client_side, agent_side) = tokio::io::duplex(8192);
            let t = Arc::clone(&terminator);
            let relay = tokio::spawn(async move { serve_duplex_to_origin(agent_side, origin_addr, Some(t)).await });
            client_side.write_all(first).await.unwrap();
            client_side.flush().await.unwrap();
            let err = tokio::time::timeout(Duration::from_secs(5), relay).await.unwrap().unwrap().unwrap_err();
            assert!(err.to_string().contains("owner authentication cannot run"), "{err}");
            let mut buf = [0u8; 16];
            assert_eq!(client_side.read(&mut buf).await.unwrap(), 0, "nothing comes back, the stream is closed");
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert_eq!(hits.load(std::sync::atomic::Ordering::SeqCst), 0, "the Origin was never dialed");
    }

    #[tokio::test]
    async fn owner_auth_still_gates_a_terminated_stream() {
        // The TLS path is unchanged: the preamble runs inside the session and the right key passes.
        let dir = tempfile::tempdir().unwrap();
        let pki = test_pki::issue("ssh.test.invalid");
        let (_ca, cert, key) = test_pki::write_to(&pki, dir.path());
        let owner = crate::ssh_owner::OwnerKey::generate();
        let terminator = Arc::new(
            OriginTerminator::load(&cert, &key)
                .unwrap()
                .with_owner_auth(crate::ssh_owner::OwnerAuth::Required(Arc::new(owner.clone()))),
        );
        let origin_addr = spawn_plain_echo().await;
        let (client_side, agent_side) = tokio::io::duplex(8192);
        let relay =
            tokio::spawn(async move { serve_duplex_to_origin(agent_side, origin_addr, Some(terminator)).await });
        let sni = rustls::pki_types::ServerName::try_from("ssh.test.invalid").unwrap();
        let mut tls = client_trusting(&pki.ca_der).connect(sni, client_side).await.expect("TLS");
        let pre = crate::ssh_owner::client_handshake(&mut tls, Some(&owner)).await.expect("owner auth");
        assert_eq!(pre, crate::ssh_owner::ClientPreamble::Authenticated);
        tls.write_all(b"SSH-2.0-owner\r\n").await.unwrap();
        tls.flush().await.unwrap();
        let mut echoed = [0u8; 64];
        let n = tls.read(&mut echoed).await.unwrap();
        assert_eq!(&echoed[..n], b"SSH-2.0-owner\r\n");
        tls.shutdown().await.unwrap();
        drop(tls);
        let _ = tokio::time::timeout(Duration::from_secs(5), relay).await.expect("relay ends");
    }

    #[tokio::test]
    async fn no_terminator_forwards_a_client_hello_raw_to_the_origin() {
        // Passthrough (the default) must not sniff-and-terminate: the ClientHello bytes reach
        // the origin untouched, exactly as before #204.
        let origin_addr = spawn_plain_echo().await;
        let (mut client_side, agent_side) = tokio::io::duplex(8192);
        let relay = tokio::spawn(async move { serve_duplex_to_origin(agent_side, origin_addr, None).await });
        let hello = [0x16, 0x03, 0x01, 0x00, 0x08, 0x01, 0x00, 0x00, 0x04, 0x03, 0x03, 0xaa, 0xbb];
        client_side.write_all(&hello).await.unwrap();
        client_side.flush().await.unwrap();
        let mut echoed = [0u8; 64];
        let n = client_side.read(&mut echoed).await.unwrap();
        assert_eq!(&echoed[..n], &hello[..], "raw passthrough: the origin got the record verbatim");
        drop(client_side);
        let _ = tokio::time::timeout(Duration::from_secs(5), relay).await.expect("relay ends");
    }

    #[tokio::test]
    async fn terminator_reloads_a_renewed_pair_after_the_check_interval() {
        // A renewal rewrites both files; the next acceptor after the 30 s check window must
        // serve the new leaf (proved by which CA the client has to trust), and a broken
        // renewal must keep the old one.
        let dir = tempfile::tempdir().unwrap();
        let first = test_pki::issue("ssh.test.invalid");
        let (_ca, cert, key) = test_pki::write_to(&first, dir.path());
        let terminator = Arc::new(OriginTerminator::load(&cert, &key).unwrap());
        let origin_addr = spawn_plain_echo().await;

        let second = test_pki::issue("ssh.test.invalid");
        std::fs::write(&cert, &second.leaf_pem).unwrap();
        std::fs::write(&key, &second.key_pem).unwrap();
        // Force the window to have elapsed (and a different mtime, on filesystems with coarse
        // timestamps the rewrite alone might not change it -- the content check is by mtime).
        {
            let mut st = terminator.state.lock_safe();
            st.last_check = Instant::now()
                .checked_sub(ORIGIN_TLS_RELOAD_CHECK_INTERVAL + Duration::from_secs(1))
                .expect("monotonic clock older than the reload window");
            st.cert_mtime = None;
        }
        let (client_side, agent_side) = tokio::io::duplex(8192);
        let t = Arc::clone(&terminator);
        let relay = tokio::spawn(async move { serve_duplex_to_origin(agent_side, origin_addr, Some(t)).await });
        let sni = rustls::pki_types::ServerName::try_from("ssh.test.invalid").unwrap();
        let mut tls = client_trusting(&second.ca_der)
            .connect(sni, client_side)
            .await
            .expect("after the reload the SECOND CA's leaf is served");
        tls.shutdown().await.unwrap();
        drop(tls);
        let _ = tokio::time::timeout(Duration::from_secs(5), relay).await;

        // A broken renewal (key does not match the chain) keeps the second pair in service.
        std::fs::write(&key, &first.key_pem).unwrap();
        {
            let mut st = terminator.state.lock_safe();
            st.last_check = Instant::now()
                .checked_sub(ORIGIN_TLS_RELOAD_CHECK_INTERVAL + Duration::from_secs(1))
                .expect("monotonic clock older than the reload window");
            st.key_mtime = None;
        }
        let (client_side, agent_side) = tokio::io::duplex(8192);
        let t = Arc::clone(&terminator);
        let relay = tokio::spawn(async move { serve_duplex_to_origin(agent_side, origin_addr, Some(t)).await });
        let sni = rustls::pki_types::ServerName::try_from("ssh.test.invalid").unwrap();
        let mut tls = client_trusting(&second.ca_der)
            .connect(sni, client_side)
            .await
            .expect("a failed reload keeps the last good pair");
        tls.shutdown().await.unwrap();
        drop(tls);
        let _ = tokio::time::timeout(Duration::from_secs(5), relay).await;
        assert!(terminator.state.lock_safe().reload_failure_logged, "the failure was logged (once)");
    }
}

#[cfg(test)]
mod lock_safe_tests {
    use ct_common::sync::MutexExt;
    use std::sync::{Arc, Mutex};

    #[test]
    fn a_poisoned_transport_mutex_is_recovered_instead_of_panicking_the_pump() {
        let ts = Arc::new(Mutex::new(0u32));
        let poisoner = Arc::clone(&ts);
        let _ = std::thread::spawn(move || {
            let mut g = poisoner.lock().unwrap();
            *g = 7;
            panic!("panic while holding the transport lock");
        })
        .join();
        assert!(ts.lock().is_err(), "std's lock() reports the poison");
        let mut g = ts.lock_safe();
        assert_eq!(*g, 7, "the guard is usable and the last write survived");
        *g += 1;
        drop(g);
        assert_eq!(*ts.lock_safe(), 8, "the recovered mutex keeps working for every later lock");
    }
}
