//! The forward engines of the `legacy-forward` profile: one per session and side, speaking
//! [`super::fwd_wire`] on the plaintext side of the session.
//!
//! - The **initiating** engine ([`spawn_initiator`], `wrap`) takes connections and UDP flows
//!   from the local entrances (loopback ports, SOCKS, host-name redirects) and opens one stream
//!   per connection, naming the service it is for.
//! - The **accepting** engine ([`spawn_acceptor`], `expose`) resolves each name through its
//!   [`Resolver`], connects to that one address and pumps.
//!
//! Both are one loop that owns every per-stream task in a `JoinSet`: when the engine ends (the
//! session ended, the grant ended, the peer went silent), every stream ends with it and every
//! local socket is closed. Nothing of a session survives the session.
//!
//! ## Transparency
//!
//! A TCP stream is two independent directions. End of input on one side becomes a
//! [`Frame::Fin`] and a write shutdown on the other side, while the opposite direction keeps
//! running (half-close). A stream that ends abnormally on one side is reset on the other: the
//! local socket is closed with a TCP reset, not with a clean end, so an application never
//! mistakes a cut transfer for a complete one. A UDP flow carries one datagram per frame;
//! boundaries are never merged or split, and a datagram that cannot be queued is dropped, as on
//! a real network.
//!
//! ## Bounds
//!
//! Every stream has a receive window ([`Limits::window`]). A sender never has more than one
//! window of unacknowledged bytes in flight, so the memory this side holds for a session is at
//! most `max_streams * window`, whatever the peer or the local application does; a peer that
//! sends beyond its credit ends the session. A slow stream holds back only itself.

use std::collections::HashMap;
use std::io;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, AtomicI64, AtomicU64, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream};
use tokio::net::{TcpStream, UdpSocket};
use tokio::sync::{mpsc, watch, Notify, oneshot};
use tokio::task::JoinSet;

use super::fwd_wire::{capabilities_of, capability_ping, Frame, Proto, RenewalKind, ResetCode, CAP_RENEWAL, FWD_VERSION, MAX_PAYLOAD};
use super::policy::{self, ServiceTarget, TargetPolicy};
use crate::task_guard::TaskGuard;

/// Bytes read from a local socket per frame.
const CHUNK: usize = 16 * 1024;
/// Data frames queued towards the session before the stream pumps wait.
const DATA_QUEUE: usize = 64;
/// Frames read from the session and not yet dispatched.
const READ_QUEUE: usize = 64;
/// Datagrams of one flow queued towards its local socket before new ones are dropped.
const DGRAM_QUEUE: usize = 256;
/// Buffer of the duplex between the engine and the session pump.
const SESSION_DUPLEX_BUF: usize = 1 << 16;
/// How long the peer has to send its HELLO after the session is up.
const HELLO_TIMEOUT: Duration = Duration::from_secs(10);
/// Smallest and largest per-stream window a side may configure.
pub const WINDOW_MIN: u32 = 64 * 1024;
/// See [`WINDOW_MIN`].
pub const WINDOW_MAX: u32 = 16 * 1024 * 1024;

/// The limits of one engine. They are local decisions: each side enforces its own.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Limits {
    /// Streams and flows served at once.
    pub max_streams: usize,
    /// Receive window per stream in bytes.
    pub window: u32,
    /// How long the accepting side waits for the service to accept a connection.
    pub dial_timeout: Duration,
    /// End a TCP stream after this long without a byte in either direction. `None`: never; the
    /// session keepalive detects a dead peer, and an idle but healthy database connection is
    /// exactly what a legacy client expects to keep.
    pub stream_idle: Option<Duration>,
    /// End a UDP flow after this long without a datagram.
    pub udp_idle: Duration,
    /// Keepalive interval of the session; zero switches it off.
    pub keepalive: Duration,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            max_streams: 256,
            window: 256 * 1024,
            dial_timeout: Duration::from_secs(10),
            stream_idle: None,
            udp_idle: Duration::from_secs(60),
            keepalive: Duration::from_secs(15),
        }
    }
}

impl Limits {
    /// Check the values a configuration supplied.
    pub fn validate(&self) -> Result<(), String> {
        if self.max_streams == 0 || self.max_streams > 65_536 {
            return Err("max_streams must be between 1 and 65536".to_string());
        }
        if !(WINDOW_MIN..=WINDOW_MAX).contains(&self.window) {
            return Err(format!("window must be between {} and {} KiB", WINDOW_MIN / 1024, WINDOW_MAX / 1024));
        }
        if self.dial_timeout.is_zero() || self.dial_timeout > Duration::from_secs(120) {
            return Err("dial_timeout must be between 1 and 120 seconds".to_string());
        }
        if self.udp_idle < Duration::from_secs(1) {
            return Err("udp_idle must be at least 1 second".to_string());
        }
        if !self.keepalive.is_zero() && self.keepalive > Duration::from_secs(3600) {
            return Err("keepalive must be at most 3600 seconds (0 switches it off)".to_string());
        }
        Ok(())
    }
}

/// Counters of one side, shared by all its sessions. Read by `status` and `/metrics`.
#[derive(Debug, Default)]
pub struct FwdStats {
    /// Streams and flows open right now.
    pub streams_open: AtomicU64,
    /// Streams and flows opened since start.
    pub streams_total: AtomicU64,
    /// Requests that ended in a refusal (policy, unknown service, limit, observe).
    pub streams_refused: AtomicU64,
    /// Bytes received from the peer and written to local sockets.
    pub bytes_in: AtomicU64,
    /// Bytes read from local sockets and sent to the peer.
    pub bytes_out: AtomicU64,
    /// Datagrams delivered to local sockets.
    pub datagrams_in: AtomicU64,
    /// Datagrams sent to the peer.
    pub datagrams_out: AtomicU64,
    /// Datagrams dropped because a queue was full.
    pub datagrams_dropped: AtomicU64,
    /// Sessions that ended because the peer went silent past the keepalive bound.
    pub keepalive_timeouts: AtomicU64,
    /// Streams and flows that were ended because their session used up its rekey drain limit
    /// (reset code [`ResetCode::RekeyDrain`], sent or received).
    pub streams_cut: AtomicU64,
}

/// The detail every [`ResetCode::RekeyDrain`] reset carries.
pub const CUT_DETAIL: &str = "rekey drain limit reached";
/// How long an engine that ended in order waits for its last frames to be written out.
const FLUSH_TIMEOUT: Duration = Duration::from_secs(2);
/// How long the stream tasks of a session that was cut get to reset their local ends.
const CUT_DELIVERY: Duration = Duration::from_secs(1);
/// How long the streams of a session that ended under them have to hand what they already
/// received to their local ends.
const END_DELIVERY: Duration = Duration::from_secs(10);

/// Key renewal messages of the peer that the session has not taken yet. The session answers
/// each at once, and a correct peer has one renewal in flight; more than this is a peer that
/// floods, and ends the session.
const RENEWAL_QUEUE: usize = 4;

/// What an engine tells its session about in-band key renewal.
#[derive(Debug)]
pub enum RenewalIn {
    /// The peer announced that it renews keys in-band.
    PeerCapable,
    /// A [`Frame::Renewal`] of the peer.
    Message {
        /// Which message.
        kind: RenewalKind,
        /// The attempt it belongs to.
        seq: u32,
        /// The handshake message, or the reason byte of a refusal.
        body: Vec<u8>,
    },
}

/// The engine's end of the path between a session and its engine for in-band key renewal.
/// An engine that has one announces the capability to the peer; one without it is, on the
/// wire, a side that does not know the capability.
///
/// The handshake itself is the session's business (it holds the keys). The engine carries
/// its messages as [`Frame::Renewal`], in order with everything else it sends.
pub struct RenewalLink {
    to_session: mpsc::Sender<RenewalIn>,
    from_session: mpsc::UnboundedReceiver<Frame>,
}

/// The session's end of a [`RenewalLink`].
pub struct RenewalPort {
    /// What the peer sent, and that it announced the capability.
    pub from_peer: mpsc::Receiver<RenewalIn>,
    /// [`Frame::Renewal`] frames for the peer. Send none before [`RenewalIn::PeerCapable`].
    pub to_peer: mpsc::UnboundedSender<Frame>,
}

/// A connected pair: the link for the engine and the port for its session.
pub fn renewal_link() -> (RenewalLink, RenewalPort) {
    let (to_session, from_peer) = mpsc::channel(RENEWAL_QUEUE);
    let (to_peer, from_session) = mpsc::unbounded_channel();
    (RenewalLink { to_session, from_session }, RenewalPort { from_peer, to_peer })
}

/// Where the accepting side sends a stream: the one decision that is policy.
pub trait Resolver: Send + Sync + 'static {
    /// The target of `service` over `proto`, or the reset to answer with.
    fn resolve(&self, service: &str, proto: Proto) -> Result<ServiceTarget, (ResetCode, String)>;
    /// The policy every dial is checked against.
    fn policy(&self) -> TargetPolicy;
    /// The stream of a built-in service of this process ([`ServiceTarget::is_builtin`]) for the
    /// member whose grant-authenticated holder key is `holder`: the member's bytes go to it in
    /// place of a dialled socket, and no port is opened for it. `None`: this side offers no such
    /// service, and the stream is refused.
    fn local(&self, _target: &ServiceTarget, _holder: &[u8; 32]) -> Option<DuplexStream> {
        None
    }
}

/// What an entrance hands the initiating engine.
pub enum OpenRequest {
    /// One accepted TCP connection for `service`.
    Tcp {
        /// Service name.
        service: String,
        /// The local connection.
        socket: TcpStream,
        /// Written to the connection once the peer accepted (a SOCKS or CONNECT success reply).
        on_accept: Vec<u8>,
        /// Written to the connection if the peer refused.
        on_refuse: Vec<u8>,
    },
    /// One stream of this process for `service` (`ct-agent mcp`, `channel call`): no local
    /// socket, so no other local process can use it. A refused stream is dropped (its reader
    /// sees the end of the stream).
    Local {
        /// Service name.
        service: String,
        /// This process's end of the stream.
        stream: DuplexStream,
    },
    /// One UDP flow (one local source address) for `service`.
    Udp {
        /// Service name.
        service: String,
        /// Datagrams from the local sender.
        from_client: mpsc::Receiver<Vec<u8>>,
        /// Where answers go.
        reply: UdpReply,
    },
}

/// The return path of a UDP flow: the entrance's socket and the local sender's address.
#[derive(Clone)]
pub struct UdpReply {
    /// The entrance's socket.
    pub socket: Arc<UdpSocket>,
    /// The local sender.
    pub peer: SocketAddr,
}

/// The entrances' queue of open requests. It outlives any one session: requests made while no
/// session is up wait here for the next one.
pub type OpenQueue = Arc<tokio::sync::Mutex<mpsc::Receiver<OpenRequest>>>;

/// How a per-stream task ended.
#[derive(Debug)]
enum End {
    /// Both directions ended cleanly.
    Clean,
    /// The peer reset the stream.
    PeerReset(ResetCode, String),
    /// This side ends the stream and tells the peer.
    Local(ResetCode, String),
    /// The engine is gone.
    SessionGone,
}

impl End {
    fn label(&self) -> &'static str {
        match self {
            End::Clean => "closed",
            End::PeerReset(code, _) | End::Local(code, _) => code.label(),
            End::SessionGone => "session-ended",
        }
    }
}

/// What the engine loop hands a stream task.
enum In {
    Accepted,
    Data(Vec<u8>),
    Fin,
    Reset(ResetCode, String),
    Datagram(Vec<u8>),
}

/// Send credit of one stream: bytes the peer has granted and this side has not used.
struct Credit {
    avail: AtomicU64,
    notify: Notify,
}

impl Credit {
    fn new(initial: u32) -> Arc<Self> {
        Arc::new(Self { avail: AtomicU64::new(u64::from(initial)), notify: Notify::new() })
    }

    fn add(&self, n: u64) {
        // Saturating: a peer that grants more than u64 can hold gains nothing by it.
        let mut cur = self.avail.load(Ordering::Acquire);
        loop {
            let next = cur.saturating_add(n);
            match self.avail.compare_exchange_weak(cur, next, Ordering::AcqRel, Ordering::Acquire) {
                Ok(_) => break,
                Err(seen) => cur = seen,
            }
        }
        self.notify.notify_one();
    }

    /// Take between 1 and `max` bytes of credit, waiting for the peer if there is none.
    async fn acquire(&self, max: usize) -> usize {
        loop {
            let cur = self.avail.load(Ordering::Acquire);
            if cur > 0 {
                let take = cur.min(max as u64);
                if self.avail.compare_exchange(cur, cur - take, Ordering::AcqRel, Ordering::Acquire).is_ok() {
                    return take as usize;
                }
                continue;
            }
            self.notify.notified().await;
        }
    }
}

/// The engine's record of one stream.
struct Entry {
    tx: mpsc::UnboundedSender<In>,
    credit: Arc<Credit>,
    /// Bytes the peer may still send before this side grants more. Below zero is a violation.
    budget: Arc<AtomicI64>,
    /// Datagrams queued for the stream task.
    queued: Arc<AtomicUsize>,
    proto: Proto,
}

/// Everything a stream task needs to talk back.
#[derive(Clone)]
struct StreamCtx {
    id: u32,
    data_tx: mpsc::Sender<Frame>,
    ctrl_tx: mpsc::UnboundedSender<Frame>,
    credit: Arc<Credit>,
    budget: Arc<AtomicI64>,
    queued: Arc<AtomicUsize>,
    window: u32,
    stats: Arc<FwdStats>,
    limits: Arc<Limits>,
}

impl StreamCtx {
    fn reset(&self, code: ResetCode, detail: &str) {
        let _ = self.ctrl_tx.send(Frame::Reset { id: self.id, code, detail: detail.to_string() });
    }
}

/// Close `socket` with a TCP reset when it is dropped, so the local application sees an
/// abnormal end as one.
fn reset_on_drop(socket: &TcpStream) {
    let _ = socket2::SockRef::from(socket).set_linger(Some(Duration::ZERO));
}

/// The local end of a stream: a socket, or a stream of this process.
trait LocalEnd: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin {
    /// Make dropping it an abort rather than an orderly close, where the end has the notion.
    fn abort_on_drop(&self);
}

impl LocalEnd for TcpStream {
    fn abort_on_drop(&self) {
        reset_on_drop(self);
    }
}

impl LocalEnd for DuplexStream {
    /// A stream of this process ends when it is dropped; its reader sees the end.
    fn abort_on_drop(&self) {}
}

/// A short, stable word for an I/O error. The full text may name local paths or addresses and
/// stays on this side.
fn io_word(e: &io::Error) -> &'static str {
    match e.kind() {
        io::ErrorKind::ConnectionRefused => "connection refused",
        io::ErrorKind::ConnectionReset => "connection reset",
        io::ErrorKind::ConnectionAborted => "connection aborted",
        io::ErrorKind::TimedOut => "timed out",
        io::ErrorKind::PermissionDenied => "not permitted",
        io::ErrorKind::BrokenPipe => "broken pipe",
        io::ErrorKind::NotFound => "not found",
        _ => "i/o error",
    }
}

/// Pump one TCP connection against its stream until both directions ended or one failed.
/// Returns how it ended and the bytes moved (to the peer, from the peer).
async fn pump_tcp<S: LocalEnd>(ctx: &StreamCtx, mut socket: S, in_rx: &mut mpsc::UnboundedReceiver<In>) -> (End, u64, u64) {
    let started = Instant::now();
    let last_activity = AtomicU64::new(0);
    let touch = || last_activity.store(started.elapsed().as_millis() as u64, Ordering::Relaxed);
    let sent = AtomicU64::new(0);
    let received = AtomicU64::new(0);
    let fin_received = AtomicBool::new(false);
    let fin_notify = Notify::new();

    let end = {
        let (mut rd, mut wr) = tokio::io::split(&mut socket);
        let up = async {
            let mut buf = vec![0u8; CHUNK];
            loop {
                let take = ctx.credit.acquire(CHUNK).await;
                let n = match rd.read(&mut buf[..take]).await {
                    Ok(n) => n,
                    Err(e) => return Err(End::Local(ResetCode::Abort, io_word(&e).to_string())),
                };
                if n < take {
                    ctx.credit.add((take - n) as u64);
                }
                if n == 0 {
                    // End of input: the peer shuts its write side down, the other direction stays.
                    if ctx.data_tx.send(Frame::Fin { id: ctx.id }).await.is_err() {
                        return Err(End::SessionGone);
                    }
                    return Ok(());
                }
                touch();
                sent.fetch_add(n as u64, Ordering::Relaxed);
                ctx.stats.bytes_out.fetch_add(n as u64, Ordering::Relaxed);
                if ctx.data_tx.send(Frame::Data { id: ctx.id, bytes: buf[..n].to_vec() }).await.is_err() {
                    return Err(End::SessionGone);
                }
            }
        };
        // Never returns `Ok`: after the peer's FIN it keeps watching for a reset.
        let down = async {
            let mut consumed: u32 = 0;
            loop {
                match in_rx.recv().await {
                    None => return End::SessionGone,
                    Some(In::Data(bytes)) => {
                        if fin_received.load(Ordering::Acquire) {
                            return End::Local(ResetCode::Protocol, "data after FIN".to_string());
                        }
                        if let Err(e) = wr.write_all(&bytes).await {
                            return End::Local(ResetCode::Abort, io_word(&e).to_string());
                        }
                        touch();
                        received.fetch_add(bytes.len() as u64, Ordering::Relaxed);
                        ctx.stats.bytes_in.fetch_add(bytes.len() as u64, Ordering::Relaxed);
                        consumed = consumed.saturating_add(bytes.len() as u32);
                        if consumed >= ctx.window / 2 {
                            // Grant first, then tell: the peer can use the credit only after the
                            // frame, so the budget is never behind what the peer knows.
                            ctx.budget.fetch_add(i64::from(consumed), Ordering::AcqRel);
                            let _ = ctx.ctrl_tx.send(Frame::Window { id: ctx.id, credit: consumed });
                            consumed = 0;
                        }
                    }
                    Some(In::Fin) => {
                        if fin_received.swap(true, Ordering::AcqRel) {
                            return End::Local(ResetCode::Protocol, "second FIN".to_string());
                        }
                        let _ = wr.shutdown().await;
                        fin_notify.notify_one();
                    }
                    Some(In::Reset(code, detail)) => return End::PeerReset(code, detail),
                    Some(In::Accepted) | Some(In::Datagram(_)) => {
                        return End::Local(ResetCode::Protocol, "unexpected frame on a TCP stream".to_string())
                    }
                }
            }
        };
        let idle = async {
            match ctx.limits.stream_idle {
                None => std::future::pending::<()>().await,
                Some(limit) => loop {
                    let idle_for = started.elapsed().saturating_sub(Duration::from_millis(last_activity.load(Ordering::Relaxed)));
                    if idle_for >= limit {
                        return;
                    }
                    tokio::time::sleep(limit - idle_for).await;
                },
            }
        };
        tokio::pin!(up, down, idle);
        let mut up_done = false;
        loop {
            if up_done && fin_received.load(Ordering::Acquire) {
                break End::Clean;
            }
            tokio::select! {
                r = &mut up, if !up_done => match r {
                    Ok(()) => up_done = true,
                    Err(e) => break e,
                },
                e = &mut down => break e,
                () = fin_notify.notified(), if up_done => {}
                () = &mut idle => break End::Local(ResetCode::Idle, "idle".to_string()),
            }
        }
    };
    match &end {
        End::Clean => {}
        End::Local(code, detail) => {
            ctx.reset(*code, detail);
            socket.abort_on_drop();
        }
        End::PeerReset(..) | End::SessionGone => socket.abort_on_drop(),
    }
    (end, sent.load(Ordering::Relaxed), received.load(Ordering::Relaxed))
}

/// The local end of a UDP flow.
enum UdpLocal {
    /// `wrap`: the entrance's socket, shared by all flows of the service, and this flow's
    /// local sender.
    Entrance { from_client: mpsc::Receiver<Vec<u8>>, reply: UdpReply },
    /// `expose`: a socket of this flow alone, connected to the service.
    Target { socket: UdpSocket, buf: Vec<u8> },
}

impl UdpLocal {
    fn target(socket: UdpSocket) -> Self {
        // One byte more than the largest datagram the wire carries, so an oversized one is
        // recognized (and dropped) instead of silently truncated.
        UdpLocal::Target { socket, buf: vec![0u8; MAX_PAYLOAD + 1] }
    }

    /// The next datagram of the local side; `None` when the local side is gone. Cancel safe.
    async fn recv(&mut self) -> Option<io::Result<Vec<u8>>> {
        match self {
            UdpLocal::Entrance { from_client, .. } => from_client.recv().await.map(Ok),
            UdpLocal::Target { socket, buf } => Some(socket.recv(buf).await.map(|n| buf[..n].to_vec())),
        }
    }

    async fn send(&self, datagram: &[u8]) -> io::Result<()> {
        match self {
            UdpLocal::Entrance { reply, .. } => reply.socket.send_to(datagram, reply.peer).await.map(|_| ()),
            UdpLocal::Target { socket, .. } => socket.send(datagram).await.map(|_| ()),
        }
    }
}

/// Pump one UDP flow between its local end and the session.
async fn pump_udp(ctx: &StreamCtx, in_rx: &mut mpsc::UnboundedReceiver<In>, mut local: UdpLocal) -> (End, u64, u64) {
    let (mut out_bytes, mut in_bytes) = (0u64, 0u64);
    let idle_limit = ctx.limits.udp_idle;
    let mut deadline = tokio::time::Instant::now() + idle_limit;
    let end = loop {
        tokio::select! {
            got = local.recv() => match got {
                None => break End::Local(ResetCode::Abort, "local side closed".to_string()),
                Some(Err(e)) => break End::Local(ResetCode::Abort, io_word(&e).to_string()),
                Some(Ok(datagram)) => {
                    deadline = tokio::time::Instant::now() + idle_limit;
                    if datagram.len() > MAX_PAYLOAD {
                        ctx.stats.datagrams_dropped.fetch_add(1, Ordering::Relaxed);
                        continue;
                    }
                    let len = datagram.len() as u64;
                    // Like a network: a datagram that cannot be queued is dropped, never held.
                    match ctx.data_tx.try_send(Frame::Datagram { id: ctx.id, bytes: datagram }) {
                        Ok(()) => {
                            out_bytes += len;
                            ctx.stats.datagrams_out.fetch_add(1, Ordering::Relaxed);
                        }
                        Err(mpsc::error::TrySendError::Full(_)) => {
                            ctx.stats.datagrams_dropped.fetch_add(1, Ordering::Relaxed);
                        }
                        Err(mpsc::error::TrySendError::Closed(_)) => break End::SessionGone,
                    }
                }
            },
            msg = in_rx.recv() => match msg {
                None => break End::SessionGone,
                Some(In::Datagram(datagram)) => {
                    ctx.queued.fetch_sub(1, Ordering::AcqRel);
                    deadline = tokio::time::Instant::now() + idle_limit;
                    let len = datagram.len() as u64;
                    match local.send(&datagram).await {
                        Ok(()) => {
                            in_bytes += len;
                            ctx.stats.datagrams_in.fetch_add(1, Ordering::Relaxed);
                        }
                        // An ICMP unreachable surfaces as an error on a connected UDP socket.
                        // The flow survives it, as it would without the tunnel.
                        Err(_) => {
                            ctx.stats.datagrams_dropped.fetch_add(1, Ordering::Relaxed);
                        }
                    }
                }
                Some(In::Reset(code, detail)) => break End::PeerReset(code, detail),
                Some(In::Accepted) | Some(In::Data(_)) | Some(In::Fin) => {
                    break End::Local(ResetCode::Protocol, "unexpected frame on a UDP flow".to_string())
                }
            },
            () = tokio::time::sleep_until(deadline) => break End::Local(ResetCode::Idle, "idle".to_string()),
        }
    };
    if let End::Local(code, detail) = &end {
        ctx.reset(*code, detail);
    }
    (end, out_bytes, in_bytes)
}

/// Wait for the peer's answer to an OPEN.
async fn await_accept(ctx: &StreamCtx, in_rx: &mut mpsc::UnboundedReceiver<In>) -> Result<(), End> {
    // The peer dials within its own timeout; allow for that plus the way there and back.
    let wait = ctx.limits.dial_timeout + Duration::from_secs(10);
    match tokio::time::timeout(wait, in_rx.recv()).await {
        Ok(Some(In::Accepted)) => Ok(()),
        Ok(Some(In::Reset(code, detail))) => Err(End::PeerReset(code, detail)),
        Ok(Some(_)) => Err(End::Local(ResetCode::Protocol, "frame before ACCEPT".to_string())),
        Ok(None) => Err(End::SessionGone),
        Err(_) => Err(End::Local(ResetCode::Abort, "no answer to OPEN".to_string())),
    }
}

/// The initiating side of one TCP stream.
async fn initiator_tcp(
    ctx: StreamCtx,
    service: String,
    mut socket: TcpStream,
    on_accept: Vec<u8>,
    on_refuse: Vec<u8>,
    mut in_rx: mpsc::UnboundedReceiver<In>,
) {
    if let Err(end) = await_accept(&ctx, &mut in_rx).await {
        if let End::Local(code, detail) = &end {
            ctx.reset(*code, detail);
        }
        ctx.stats.streams_refused.fetch_add(1, Ordering::Relaxed);
        let (code, detail) = match &end {
            End::PeerReset(code, detail) | End::Local(code, detail) => (code.label(), detail.as_str()),
            _ => ("session-ended", ""),
        };
        // The detail is the peer's own text (a RESET frame): escaped, so it cannot forge log lines
        // or drive this terminal (F20).
        let detail = crate::events::escape_control(detail);
        eprintln!("ct-agent wrap: {service}: the peer did not open the stream ({code}{}{detail})", if detail.is_empty() { "" } else { ": " });
        if on_refuse.is_empty() {
            reset_on_drop(&socket);
        } else {
            let _ = socket.write_all(&on_refuse).await;
            let _ = socket.shutdown().await;
        }
        return;
    }
    if !on_accept.is_empty() && socket.write_all(&on_accept).await.is_err() {
        ctx.reset(ResetCode::Abort, "local connection closed");
        return;
    }
    let _ = pump_tcp(&ctx, socket, &mut in_rx).await;
}

/// The initiating side of one stream of this process ([`OpenRequest::Local`]).
async fn initiator_local(ctx: StreamCtx, service: String, stream: DuplexStream, mut in_rx: mpsc::UnboundedReceiver<In>) {
    if let Err(end) = await_accept(&ctx, &mut in_rx).await {
        if let End::Local(code, detail) = &end {
            ctx.reset(*code, detail);
        }
        ctx.stats.streams_refused.fetch_add(1, Ordering::Relaxed);
        let code = match &end {
            End::PeerReset(code, _) | End::Local(code, _) => code.label(),
            _ => "session-ended",
        };
        eprintln!("ct-agent wrap: {service}: the peer did not open the stream ({code})");
        return;
    }
    let _ = pump_tcp(&ctx, stream, &mut in_rx).await;
}

/// The initiating side of one UDP flow.
async fn initiator_udp(
    ctx: StreamCtx,
    service: String,
    from_client: mpsc::Receiver<Vec<u8>>,
    reply: UdpReply,
    mut in_rx: mpsc::UnboundedReceiver<In>,
) {
    if let Err(end) = await_accept(&ctx, &mut in_rx).await {
        if let End::Local(code, detail) = &end {
            ctx.reset(*code, detail);
        }
        ctx.stats.streams_refused.fetch_add(1, Ordering::Relaxed);
        eprintln!("ct-agent wrap: {service}/udp: the peer did not open the flow ({})", end.label());
        return;
    }
    let _ = pump_udp(&ctx, &mut in_rx, UdpLocal::Entrance { from_client, reply }).await;
}

/// What the accepting side records about one stream.
struct Audit {
    member: Arc<str>,
    service: String,
    proto: Proto,
    started: Instant,
}

impl Audit {
    fn close(&self, end: &str, bytes_to_member: u64, bytes_from_member: u64) {
        crate::events::emit(
            crate::events::WRAP_STREAM,
            serde_json::json!({
                "member": &*self.member,
                "service": self.service,
                "proto": self.proto.label(),
                "end": end,
                "bytes_to_member": bytes_to_member,
                "bytes_from_member": bytes_from_member,
                "ms": self.started.elapsed().as_millis() as u64,
            }),
        );
    }
}

/// The accepting side of one stream or flow: resolve, connect, answer, pump, record.
async fn acceptor_stream(
    ctx: StreamCtx,
    proto: Proto,
    service: String,
    resolver: Arc<dyn Resolver>,
    member: Arc<str>,
    holder: [u8; 32],
    mut in_rx: mpsc::UnboundedReceiver<In>,
) {
    let audit = Audit { member, service: service.clone(), proto, started: Instant::now() };
    let target = match resolver.resolve(&service, proto) {
        Ok(target) => target,
        Err((code, detail)) => {
            ctx.stats.streams_refused.fetch_add(1, Ordering::Relaxed);
            ctx.reset(code, &detail);
            audit.close(code.label(), 0, 0);
            return;
        }
    };
    if target.is_builtin() {
        // A service of this process: handed the stream, never dialled. A built-in target that
        // this side does not serve is refused, never looked up as a host name.
        let Some(stream) = (proto == Proto::Tcp).then(|| resolver.local(&target, &holder)).flatten() else {
            ctx.stats.streams_refused.fetch_add(1, Ordering::Relaxed);
            ctx.reset(ResetCode::Refused, "the service is not offered here");
            audit.close(ResetCode::Refused.label(), 0, 0);
            return;
        };
        let _ = ctx.ctrl_tx.send(Frame::Accept { id: ctx.id });
        let (end, to_member, from_member) = pump_tcp(&ctx, stream, &mut in_rx).await;
        audit.close(end.label(), to_member, from_member);
        return;
    }
    let policy = resolver.policy();
    match proto {
        Proto::Tcp => {
            let socket = match policy::dial_tcp(&target, policy, ctx.limits.dial_timeout).await {
                Ok(socket) => socket,
                Err(e) => {
                    let code = if e.kind() == io::ErrorKind::PermissionDenied { ResetCode::Refused } else { ResetCode::DialFailed };
                    eprintln!("ct-agent expose: {service}: could not reach {}: {e}", target.address());
                    ctx.stats.streams_refused.fetch_add(1, Ordering::Relaxed);
                    ctx.reset(code, io_word(&e));
                    audit.close(code.label(), 0, 0);
                    return;
                }
            };
            let _ = ctx.ctrl_tx.send(Frame::Accept { id: ctx.id });
            let (end, to_member, from_member) = pump_tcp(&ctx, socket, &mut in_rx).await;
            audit.close(end.label(), to_member, from_member);
        }
        Proto::Udp => {
            let socket = match policy::connect_udp(&target, policy).await {
                Ok(socket) => socket,
                Err(e) => {
                    let code = if e.kind() == io::ErrorKind::PermissionDenied { ResetCode::Refused } else { ResetCode::DialFailed };
                    eprintln!("ct-agent expose: {service}/udp: could not reach {}: {e}", target.address());
                    ctx.stats.streams_refused.fetch_add(1, Ordering::Relaxed);
                    ctx.reset(code, io_word(&e));
                    audit.close(code.label(), 0, 0);
                    return;
                }
            };
            let _ = ctx.ctrl_tx.send(Frame::Accept { id: ctx.id });
            let (end, to_member, from_member) = pump_udp(&ctx, &mut in_rx, UdpLocal::target(socket)).await;
            audit.close(end.label(), to_member, from_member);
        }
    }
}

/// Which side an engine is.
enum Role {
    Initiate { queue: OpenQueue },
    Accept { resolver: Arc<dyn Resolver>, member: Arc<str>, holder: [u8; 32] },
}

fn protocol(msg: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, msg.into())
}

/// The engine loop of either side.
#[allow(clippy::too_many_arguments)]
async fn run_engine(
    role: Role,
    session: DuplexStream,
    limits: Limits,
    stats: Arc<FwdStats>,
    mut stop: watch::Receiver<bool>,
    mut cut: watch::Receiver<bool>,
    mut closed_to_new: Option<oneshot::Sender<()>>,
    renewal: Option<RenewalLink>,
    side: &'static str,
) -> io::Result<()> {
    let limits = Arc::new(limits);
    let (mut session_rd, mut session_wr) = tokio::io::split(session);
    let (ctrl_tx, mut ctrl_rx) = mpsc::unbounded_channel::<Frame>();
    let (data_tx, mut data_rx) = mpsc::channel::<Frame>(DATA_QUEUE);
    let (frames_tx, mut frames_rx) = mpsc::channel::<io::Result<Frame>>(READ_QUEUE);

    // The writer: control frames first, then data, in order within each kind. It ends by
    // itself, after the last frame, once every sender is gone.
    let mut writer = TaskGuard::spawn(async move {
        loop {
            let frame = tokio::select! {
                biased;
                Some(f) = ctrl_rx.recv() => f,
                Some(f) = data_rx.recv() => f,
                else => break,
            };
            if frame.write(&mut session_wr).await.is_err() {
                break;
            }
        }
        let _ = session_wr.shutdown().await;
    });
    // The reader: `Frame::read` is not cancel safe, so it has a task of its own.
    let _reader = TaskGuard::spawn(async move {
        loop {
            match Frame::read(&mut session_rd).await {
                Ok(Some(frame)) => {
                    if frames_tx.send(Ok(frame)).await.is_err() {
                        break;
                    }
                }
                Ok(None) => break,
                Err(e) => {
                    let _ = frames_tx.send(Err(e)).await;
                    break;
                }
            }
        }
    });

    let keepalive_secs = limits.keepalive.as_secs().min(u64::from(u16::MAX)) as u16;
    let _ = ctrl_tx.send(Frame::Hello {
        version: FWD_VERSION,
        window: limits.window,
        max_streams: limits.max_streams.min(u32::MAX as usize) as u32,
        keepalive_secs,
    });
    // Right behind the HELLO: what this side can do beyond ct-fwd/3. A peer that does not
    // know the announcement answers it like a keepalive.
    let (renewal_to_session, mut renewal_from_session) = match renewal {
        Some(link) => {
            let _ = ctrl_tx.send(capability_ping(CAP_RENEWAL));
            (Some(link.to_session), Some(link.from_session))
        }
        None => (None, None),
    };
    // Whether the peer announced in-band key renewal (and this side did as well).
    let mut peer_renews = false;
    let (peer_window, peer_max_streams) = match tokio::time::timeout(HELLO_TIMEOUT, frames_rx.recv()).await {
        Ok(Some(Ok(Frame::Hello { version, window, max_streams, .. }))) => {
            if version != FWD_VERSION {
                return Err(protocol(format!("the peer speaks forward version {version}, this side {FWD_VERSION}")));
            }
            if window == 0 || max_streams == 0 {
                return Err(protocol("the peer's HELLO grants nothing"));
            }
            (window, max_streams as usize)
        }
        Ok(Some(Ok(_))) => return Err(protocol("the peer's first frame is not a HELLO")),
        Ok(Some(Err(e))) => return Err(e),
        Ok(None) => return Ok(()),
        Err(_) => return Err(io::Error::new(io::ErrorKind::TimedOut, "no HELLO from the peer")),
    };

    let mut streams: HashMap<u32, Entry> = HashMap::new();
    let mut tasks: JoinSet<u32> = JoinSet::new();
    let mut next_id: u32 = 1;
    let mut last_peer_id: u32 = 0;
    let mut last_rx = tokio::time::Instant::now();
    let mut ping_nonce: u64 = 0;
    let keepalive = limits.keepalive;
    let mut tick = tokio::time::interval(if keepalive.is_zero() {
        Duration::from_secs(3600)
    } else {
        (keepalive / 2).max(Duration::from_millis(100))
    });
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let mut stopping = *stop.borrow();
    if stopping {
        drop(closed_to_new.take());
    }
    // Whether a cut can still be asked for: not after one, and not when nobody holds the
    // sender any more.
    let mut cut_armed = true;
    // Whether a stream of this session was reset at the rekey drain limit, by either side.
    let mut cut_seen = false;

    let new_stream = |id: u32, proto: Proto| {
        let (tx, rx) = mpsc::unbounded_channel();
        let entry = Entry {
            tx,
            credit: Credit::new(peer_window),
            budget: Arc::new(AtomicI64::new(i64::from(limits.window))),
            queued: Arc::new(AtomicUsize::new(0)),
            proto,
        };
        let ctx = StreamCtx {
            id,
            data_tx: data_tx.clone(),
            ctrl_tx: ctrl_tx.clone(),
            credit: entry.credit.clone(),
            budget: entry.budget.clone(),
            queued: entry.queued.clone(),
            window: limits.window,
            stats: stats.clone(),
            limits: limits.clone(),
        };
        (entry, ctx, rx)
    };

    let result = loop {
        // A stop is a drain: no new stream, the open ones finish, then the session ends. (To
        // end a session at once, drop the engine's guard.)
        if stopping && streams.is_empty() {
            break Ok(());
        }
        let may_open = match &role {
            Role::Initiate { .. } => !stopping && streams.len() < limits.max_streams.min(peer_max_streams),
            Role::Accept { .. } => false,
        };
        tokio::select! {
            frame = frames_rx.recv() => {
                let frame = match frame {
                    None => break Ok(()),
                    Some(Err(e)) => break Err(e),
                    Some(Ok(frame)) => frame,
                };
                last_rx = tokio::time::Instant::now();
                match frame {
                    Frame::Hello { .. } => break Err(protocol("second HELLO")),
                    Frame::Ping { nonce } => {
                        if let (Some(caps), Some(to_session)) = (capabilities_of(nonce), &renewal_to_session) {
                            if caps & CAP_RENEWAL != 0 && !peer_renews {
                                peer_renews = true;
                                if matches!(to_session.try_send(RenewalIn::PeerCapable), Err(mpsc::error::TrySendError::Full(_))) {
                                    break Err(protocol("the peer floods key renewal messages"));
                                }
                            }
                        }
                        let _ = ctrl_tx.send(Frame::Pong { nonce });
                    }
                    Frame::Renewal { kind, seq, body } => {
                        // Only between two sides that both announced it: to any other
                        // session this frame is what an unknown tag is.
                        let Some(to_session) = renewal_to_session.as_ref().filter(|_| peer_renews) else {
                            break Err(protocol("a key renewal frame on a session that did not agree on in-band renewal"));
                        };
                        match to_session.try_send(RenewalIn::Message { kind, seq, body }) {
                            Ok(()) => {}
                            Err(mpsc::error::TrySendError::Full(_)) => break Err(protocol("the peer floods key renewal messages")),
                            // The session is ending; so is this engine.
                            Err(mpsc::error::TrySendError::Closed(_)) => {}
                        }
                    }
                    Frame::Pong { .. } => {}
                    Frame::Open { id, proto, service } => {
                        let Role::Accept { resolver, member, holder } = &role else {
                            break Err(protocol("the accepting side sent an OPEN"));
                        };
                        if id <= last_peer_id {
                            break Err(protocol("stream ids must increase"));
                        }
                        last_peer_id = id;
                        if stopping {
                            let _ = ctrl_tx.send(Frame::Reset { id, code: ResetCode::Shutdown, detail: String::new() });
                            continue;
                        }
                        if streams.len() >= limits.max_streams {
                            stats.streams_refused.fetch_add(1, Ordering::Relaxed);
                            let _ = ctrl_tx.send(Frame::Reset { id, code: ResetCode::Limit, detail: "stream limit".to_string() });
                            crate::events::emit_limited(
                                crate::events::WRAP_STREAM,
                                serde_json::json!({ "member": &**member, "service": service, "proto": proto.label(), "end": "limit" }),
                            );
                            continue;
                        }
                        let (entry, ctx, rx) = new_stream(id, proto);
                        streams.insert(id, entry);
                        stats.streams_open.fetch_add(1, Ordering::Relaxed);
                        stats.streams_total.fetch_add(1, Ordering::Relaxed);
                        let (resolver, member, holder) = (resolver.clone(), member.clone(), *holder);
                        tasks.spawn(async move {
                            acceptor_stream(ctx, proto, service, resolver, member, holder, rx).await;
                            id
                        });
                    }
                    Frame::Accept { id } => {
                        if matches!(role, Role::Accept { .. }) {
                            break Err(protocol("the initiating side sent an ACCEPT"));
                        }
                        if let Some(entry) = streams.get(&id) {
                            let _ = entry.tx.send(In::Accepted);
                        }
                    }
                    Frame::Data { id, bytes } => {
                        // A stream that already ended here is still being written to by a peer
                        // that has not seen the end yet: drop, do not treat as a violation.
                        if let Some(entry) = streams.get(&id) {
                            if entry.proto != Proto::Tcp {
                                break Err(protocol("DATA on a UDP flow"));
                            }
                            let left = entry.budget.fetch_sub(bytes.len() as i64, Ordering::AcqRel) - bytes.len() as i64;
                            if left < 0 {
                                break Err(protocol("the peer sent more than the stream's window"));
                            }
                            let _ = entry.tx.send(In::Data(bytes));
                        }
                    }
                    Frame::Datagram { id, bytes } => {
                        if let Some(entry) = streams.get(&id) {
                            if entry.proto != Proto::Udp {
                                break Err(protocol("DGRAM on a TCP stream"));
                            }
                            if entry.queued.load(Ordering::Acquire) >= DGRAM_QUEUE {
                                stats.datagrams_dropped.fetch_add(1, Ordering::Relaxed);
                            } else {
                                entry.queued.fetch_add(1, Ordering::AcqRel);
                                let _ = entry.tx.send(In::Datagram(bytes));
                            }
                        }
                    }
                    Frame::Fin { id } => {
                        if let Some(entry) = streams.get(&id) {
                            let _ = entry.tx.send(In::Fin);
                        }
                    }
                    Frame::Reset { id, code, detail } => {
                        if let Some(entry) = streams.get(&id) {
                            if code == ResetCode::RekeyDrain {
                                stats.streams_cut.fetch_add(1, Ordering::Relaxed);
                                cut_seen = true;
                            }
                            let _ = entry.tx.send(In::Reset(code, detail));
                        }
                    }
                    Frame::Window { id, credit } => {
                        if let Some(entry) = streams.get(&id) {
                            entry.credit.add(u64::from(credit));
                        }
                    }
                }
            }
            request = async {
                match &role {
                    Role::Initiate { queue } => queue.lock().await.recv().await,
                    Role::Accept { .. } => std::future::pending().await,
                }
            }, if may_open => {
                let Some(request) = request else {
                    // Every entrance is gone: nothing can ask for a stream any more.
                    break Ok(());
                };
                let id = next_id;
                next_id = match next_id.checked_add(1) {
                    Some(n) => n,
                    // 2^32 streams in one session: end it, the next session starts at 1.
                    None => break Ok(()),
                };
                let (proto, service) = match &request {
                    OpenRequest::Tcp { service, .. } | OpenRequest::Local { service, .. } => (Proto::Tcp, service.clone()),
                    OpenRequest::Udp { service, .. } => (Proto::Udp, service.clone()),
                };
                let open = Frame::Open { id, proto, service: service.clone() };
                if open.encode().is_err() {
                    // An entrance asked for a name the wire cannot carry. Refuse it locally.
                    eprintln!("ct-agent wrap: refusing a request for the invalid service name {service:?}");
                    stats.streams_refused.fetch_add(1, Ordering::Relaxed);
                    if let OpenRequest::Tcp { mut socket, on_refuse, .. } = request {
                        tasks.spawn(async move {
                            let _ = socket.write_all(&on_refuse).await;
                            0
                        });
                    }
                    continue;
                }
                let (entry, ctx, rx) = new_stream(id, proto);
                streams.insert(id, entry);
                stats.streams_open.fetch_add(1, Ordering::Relaxed);
                stats.streams_total.fetch_add(1, Ordering::Relaxed);
                let _ = ctrl_tx.send(open);
                match request {
                    OpenRequest::Tcp { service, socket, on_accept, on_refuse } => {
                        tasks.spawn(async move {
                            initiator_tcp(ctx, service, socket, on_accept, on_refuse, rx).await;
                            id
                        });
                    }
                    OpenRequest::Local { service, stream } => {
                        tasks.spawn(async move {
                            initiator_local(ctx, service, stream, rx).await;
                            id
                        });
                    }
                    OpenRequest::Udp { service, from_client, reply } => {
                        tasks.spawn(async move {
                            initiator_udp(ctx, service, from_client, reply, rx).await;
                            id
                        });
                    }
                }
            }
            Some(done) = tasks.join_next() => {
                match done {
                    Ok(0) => {}
                    Ok(id) => {
                        if streams.remove(&id).is_some() {
                            stats.streams_open.fetch_sub(1, Ordering::Relaxed);
                        }
                    }
                    Err(e) if e.is_cancelled() => {}
                    Err(e) => break Err(io::Error::other(format!("a forward stream task failed: {e}"))),
                }
            }
            _ = tick.tick(), if !keepalive.is_zero() => {
                let silent = last_rx.elapsed();
                if silent >= keepalive * 3 {
                    stats.keepalive_timeouts.fetch_add(1, Ordering::Relaxed);
                    break Err(io::Error::new(
                        io::ErrorKind::TimedOut,
                        format!("the peer has been silent for {silent:?} (keepalive {keepalive:?})"),
                    ));
                }
                if silent >= keepalive {
                    ping_nonce = ping_nonce.wrapping_add(1);
                    let _ = ctrl_tx.send(Frame::Ping { nonce: ping_nonce });
                }
            }
            changed = stop.changed(), if !stopping => {
                // A dropped sender means nobody can ask for a stop any more; keep running.
                if changed.is_ok() && *stop.borrow() {
                    stopping = true;
                    // From here on this engine never looks at the queue of the entrances
                    // again (`may_open` above): say so to whoever waits to hand that queue
                    // to another session. Dropping the sender is the message.
                    drop(closed_to_new.take());
                }
            }
            changed = cut.changed(), if cut_armed => {
                if changed.is_err() {
                    cut_armed = false;
                } else if *cut.borrow() {
                    // The drain limit of the session's keys: every stream that is still open
                    // ends now, in order. The peer is told per stream, with a code of its
                    // own; the local end of each stream sees a reset, not a clean end, so
                    // nothing takes a cut transfer for a complete one. Then this engine ends
                    // like after any drain, and its last frames are written out below.
                    cut_armed = false;
                    cut_seen = true;
                    stopping = true;
                    drop(closed_to_new.take());
                    for (id, entry) in &streams {
                        let _ = ctrl_tx.send(Frame::Reset { id: *id, code: ResetCode::RekeyDrain, detail: CUT_DETAIL.to_string() });
                        let _ = entry.tx.send(In::Reset(ResetCode::RekeyDrain, CUT_DETAIL.to_string()));
                    }
                    let n = streams.len() as u64;
                    stats.streams_cut.fetch_add(n, Ordering::Relaxed);
                    if n > 0 {
                        eprintln!("ct-agent {side}: ending {n} stream(s) at the rekey drain limit (reset {})", ResetCode::RekeyDrain.label());
                    }
                }
            }
            frame = async {
                match renewal_from_session.as_mut() {
                    Some(rx) => rx.recv().await,
                    None => std::future::pending().await,
                }
            } => {
                match frame {
                    // In order with everything else this side sends.
                    Some(frame @ Frame::Renewal { .. }) if peer_renews => {
                        let _ = ctrl_tx.send(frame);
                    }
                    // Not a renewal frame, or the peer never announced it: not sent.
                    Some(_) => {}
                    None => renewal_from_session = None,
                }
            }
            () = data_tx.closed() => break Ok(()),
        }
    };
    // Every stream of this session ends here; its sockets close when the tasks are dropped.
    let open = streams.len() as u64;
    if cut_seen {
        // The side that cuts ends its session right after its resets, so the end of the
        // session can be here before a stream task has taken the reset that is queued for
        // it. A task that is dropped closes its socket like a finished transfer; one that
        // takes the reset (or finds the engine gone) resets it. So the tasks get what is
        // queued for them and a moment to end by themselves, and only then are dropped.
        streams.clear();
        let _ = tokio::time::timeout(CUT_DELIVERY, async { while tasks.join_next().await.is_some() {} }).await;
    } else if !streams.is_empty() {
        // The session ended under streams that were still open: the peer closed it, or it
        // failed. What a stream had received by then is still owed to its local end, and
        // how the stream ends there must say what happened. A task that is dropped closes
        // its socket like a finished transfer, with whatever it had not written yet lost:
        // a transfer cut short that looks complete. So the tasks are told that the session
        // is gone (their queue ends) and get the time to act on it: one that has the
        // peer's FIN in its queue writes everything out and ends cleanly, every other one
        // writes what it has and resets its socket.
        streams.clear();
        let _ = tokio::time::timeout(END_DELIVERY, async { while tasks.join_next().await.is_some() {} }).await;
    }
    tasks.abort_all();
    while tasks.join_next().await.is_some() {}
    stats.streams_open.fetch_sub(open, Ordering::Relaxed);
    if result.is_ok() {
        // An end in order: what the streams and this loop queued (a last FIN, the resets of
        // a cut) reaches the session before its write side is closed. Every stream task is
        // gone, so these two are the last senders; the writer ends after the last frame.
        drop(ctrl_tx);
        drop(data_tx);
        let _ = tokio::time::timeout(FLUSH_TIMEOUT, &mut writer).await;
    }
    result
}

/// A cut signal nobody can send: for an engine whose session has no drain limit to enforce.
fn never_cut() -> watch::Receiver<bool> {
    watch::channel(false).1
}

fn spawn(
    role: Role,
    limits: Limits,
    stats: Arc<FwdStats>,
    stop: watch::Receiver<bool>,
    cut: watch::Receiver<bool>,
    closed_to_new: Option<oneshot::Sender<()>>,
    renewal: Option<RenewalLink>,
) -> (DuplexStream, TaskGuard<()>) {
    let side = match role {
        Role::Initiate { .. } => "wrap",
        Role::Accept { .. } => "expose",
    };
    let (session_side, engine_side) = tokio::io::duplex(SESSION_DUPLEX_BUF);
    let pump = TaskGuard::spawn(async move {
        if let Err(e) = run_engine(role, engine_side, limits, stats, stop, cut, closed_to_new, renewal, side).await {
            eprintln!("ct-agent {side}: forward session ended: {e}");
        }
    });
    (session_side, pump)
}

/// Start the initiating engine of one session. Returns the session's plaintext side and the
/// guard of the engine task; dropping the guard ends every stream of the session.
pub fn spawn_initiator(
    queue: OpenQueue,
    limits: Limits,
    stats: Arc<FwdStats>,
    stop: watch::Receiver<bool>,
) -> (DuplexStream, TaskGuard<()>) {
    spawn(Role::Initiate { queue }, limits, stats, stop, never_cut(), None, None)
}

/// [`spawn_initiator`] for a session that will hand the entrances' queue to a successor.
/// The returned receiver completes (with an error: the sender is dropped, never used) at the
/// moment this engine has stopped taking requests from the queue for good -- after `stop`
/// turned true, or when the engine ended. A request taken before that moment belongs to this
/// session; none is taken after it.
///
/// `cut` turning true ends every stream that is still open, each with a reset of the code
/// [`ResetCode::RekeyDrain`] to the peer and to its local end, and then the engine, with its
/// last frames written out: the end of a drain that used up its limit.
///
/// `renewal`: the engine's end of the path for in-band key renewal ([`renewal_link`]); with
/// `None` this engine does not announce the capability.
pub fn spawn_initiator_handing_over(
    queue: OpenQueue,
    limits: Limits,
    stats: Arc<FwdStats>,
    stop: watch::Receiver<bool>,
    cut: watch::Receiver<bool>,
    renewal: Option<RenewalLink>,
) -> (DuplexStream, TaskGuard<()>, oneshot::Receiver<()>) {
    let (closed_tx, closed_rx) = oneshot::channel();
    let (session, guard) = spawn(Role::Initiate { queue }, limits, stats, stop, cut, Some(closed_tx), renewal);
    (session, guard, closed_rx)
}

/// Start the accepting engine of one session with the member whose grant-authenticated holder
/// key is `holder` (its first 8 bytes, hex, label the audit record; built-in services see all
/// of it). `cut` and `renewal` as in
/// [`spawn_initiator_handing_over`].
pub fn spawn_acceptor(
    resolver: Arc<dyn Resolver>,
    holder: &[u8; 32],
    limits: Limits,
    stats: Arc<FwdStats>,
    stop: watch::Receiver<bool>,
    cut: watch::Receiver<bool>,
    renewal: Option<RenewalLink>,
) -> (DuplexStream, TaskGuard<()>) {
    let member: String = holder[..8].iter().map(|b| format!("{b:02x}")).collect();
    spawn(Role::Accept { resolver, member: Arc::from(member), holder: *holder }, limits, stats, stop, cut, None, renewal)
}

#[cfg(test)]
mod tests;
