//! The session between `wrap` and `expose`: one QUIC connection to a pinned certificate, one
//! `ct-e2e/1` handshake on its one stream, the forward engine inside.
//!
//! The stream runs straight from `wrap` to the listener of `expose` (*direct*), or through
//! an edge relay both sides dial (*relay*): each presents its grant v2 to the edge (join
//! v2), the edge pairs the two and forwards the bytes of the stream. The session is the same
//! one either way and is end-to-end: the edge sees the handshake messages and ciphertext,
//! holds no key of the session, and what it could do to it is what any network could. A
//! provider behind NAT needs no reachable address for this; it keeps one leg parked at the
//! relay ([`relay_accept_loop`]) and parks the next one the moment a member is paired to it.
//!
//! Order on the accepting side, and nothing may move ahead of its place in it: rate limit by
//! source address, then the handshake, in which the member's grant v2 must authorize exactly
//! the key the handshake proves and must not be revoked, then the initiator's key
//! confirmation -- and only then does a forward engine exist that could open a connection to
//! a service. A peer that fails anywhere before that has caused no byte at any service.
//!
//! Revocation is `require` on both sides. The accepting side is the authority (its journal)
//! and looks again every second; the initiating side fetches the operator-signed list before
//! it connects and every [`plane::REVOCATION_RECHECK`], checks its own grant and the accepting
//! side's, and ends the session when it cannot get a list younger than
//! [`plane::REVOCATION_MAX_AGE`].
//!
//! The hop under the session is QUIC with TLS 1.3 on a provider that has one key-exchange
//! group, X25519MLKEM768 ([`ct_common::tls_provider::provider_hybrid_required`]): the profile
//! requires the hybrid hop on its own, whatever `CT_TLS_PQ_ONLY` says, on the listener of
//! `expose` and on every dial of `wrap`. [`HOP_KEY_EXCHANGE`] is what `status` shows; it is
//! the only group a handshake on these configurations can complete with.
//!
//! Keys are renewed after 1 GiB or 1 h ([`RekeyPolicy`]), and **no stream is cut for it**.
//!
//! Between two sides that both announced it, keys are renewed **in-band** (CTO decision 29,
//! ADR-0027 section 7.1): the initiating side starts a fresh `ct-e2e/1` handshake inside
//! the session at three quarters of a bound, the accepting side checks the member's grant
//! again and answers, and the session moves to the new keys while every stream it carries
//! keeps running (`ct_common::ctwrap::rekey`, [`super::renew`]). There is no second
//! session and nothing drains. Key use counts from the last renewal on both sides.
//!
//! With a peer that does not announce the capability (an older `ct-agent`, or
//! [`Tuning::inband`] off), and on a session whose renewal failed three times in a row, keys
//! are renewed by building a new session, as they were before in-band renewal existed. The
//! initiating side decides. Past three quarters of either bound
//! it moves on at the first moment no stream is open; at a bound it moves on regardless: the
//! old session takes no new stream from then on, the streams it carries run to their own end
//! under the keys they started with, and every new stream goes to a session with fresh keys
//! that is built at that moment (see [`Client::run`]). A session that only finishes its
//! streams is *draining*, and a drain is never unbounded: [`Tuning::drain_max`] is a time and
//! a number of bytes since the drain began (2 hours or 2 GiB unless configured), and
//! whichever is used up first ends it. At 80 % of either the log says so. At the limit the
//! streams that are still open are ended in order, none of them silently: each gets a reset
//! with the code `rekey-drain` on the wire and at its local end, the path is closed with
//! [`CLOSE_DRAIN_LIMIT`], and the session is counted ([`Counters::drain_forced`]). The
//! accepting side does not end a session for its age or volume while the member may still
//! move on; at twice a bound it stops accepting new streams on it, which a correct initiator
//! never notices, and from then on the same drain limit runs on its side. So no set of keys
//! is in use for longer than twice the key bound plus the drain limit, whatever the peer does.

use std::collections::HashMap;
use std::io;
use std::net::SocketAddr;
use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use ct_common::channel::CHANNEL_ENDPOINT_RELAY_ONLY;
use ct_common::channel_wire::{ChannelJoinOutcome, PHASE_MARKER_RELAY};
use ct_common::ctwrap::channel_id::{EdgeEntry, WrapChannelDescriptor};
use ct_common::ctwrap::drain::{DrainBound, DrainPolicy, DrainState};
use ct_common::ctwrap::join::{present_wrap_join_quic, WrapJoinRequest};
use ct_common::ctwrap::e2e::{
    e2e_initiate, e2e_respond, Admission, Authorized, E2eError, Established, GateKey, Initiator, RekeyPolicy, Responder, SUITE_NAME,
};
use ct_common::ctwrap::rekey::e2e_pump;
use ct_common::ctwrap::grant::{authorize_handshake_peer, verify_grant_for_wrap_channel, SignedChannelGrantV2};
use quinn::VarInt;
use rand::rngs::OsRng;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use tokio::sync::{mpsc, oneshot, watch};
use tokio::task::JoinSet;
use tokio::time::Instant;

use super::fwd::{self, FwdStats, Limits, OpenQueue, RenewalIn, Resolver};
use super::fwd_wire::{Frame, Proto, RenewalKind, RenewalRefusal, ResetCode};
use super::renew::{self, KeyUse, MemberKeys, RENEWAL_ATTEMPTS, RENEWAL_CHECK, RENEWAL_TIMEOUT};
use super::plane::{self, Counters, PlaneClient, PlaneError, RevocationList, Shared};
use super::policy::{ServiceTarget, TargetPolicy};
use super::state::JoinState;
use super::{EXIT_REFUSED, EXIT_VERIFY};
use crate::codec::{hex_encode, now_unix};
use crate::events;
use crate::task_guard::TaskGuard;

/// QUIC application close code: the session ended normally.
pub const CLOSE_NORMAL: u32 = 0;
/// QUIC application close code: the handshake was refused.
pub const CLOSE_REFUSED: u32 = 76;
/// QUIC application close code: the member's grant is revoked or expired.
pub const CLOSE_REVOKED: u32 = 77;
/// QUIC application close code: the session ended because its keys reached their bound and
/// its last stream is done; the next stream runs on a session with fresh keys.
pub const CLOSE_REKEY: u32 = 78;
/// QUIC application close code: the session was past its key bound and used up the time or
/// the bytes it had to finish its streams ([`Tuning::drain_max`]). The streams it still
/// carried were reset with the code `rekey-drain`; a new connection runs under fresh keys.
pub const CLOSE_DRAIN_LIMIT: u32 = 79;
/// The reason text that goes with [`CLOSE_DRAIN_LIMIT`].
const DRAIN_LIMIT_REASON: &str = "rekey drain limit";
/// How often a draining session is measured against its limit. The byte bound is exceeded by
/// at most what the session carries in this time.
const DRAIN_TICK: Duration = Duration::from_millis(200);
/// After the streams of a session were reset at its drain limit: how long the session waits
/// for both directions to end in order before it closes the path regardless.
const CUT_GRACE: Duration = Duration::from_secs(3);

/// The key exchange of the hop under a session, as `status` names it: the one group of the
/// provider every listener and dial of this module is built on.
pub const HOP_KEY_EXCHANGE: &str = ct_common::tls_provider::HYBRID_REQUIRED_KX;
/// Keepalive of the hop on the dialling side: keeps the NAT mapping and notices a dead path.
const HOP_KEEPALIVE: Duration = Duration::from_secs(5);
/// A hop without a packet for this long is gone.
const HOP_MAX_IDLE: Duration = Duration::from_secs(30);

const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(20);
const DIAL_TIMEOUT: Duration = Duration::from_secs(8);
/// How long `wrap` tries the direct path alone before it also asks the relay. Whichever path
/// is up first carries the session.
const DIRECT_HEAD_START: Duration = Duration::from_secs(2);
/// After the edge paired a parked leg, the member's stream must arrive within this.
const RELAY_STREAM_TIMEOUT: Duration = Duration::from_secs(10);
/// Longest pause between two attempts of `expose` to park a leg at a relay that refuses or
/// cannot be reached.
const RELAY_RETRY_MAX: Duration = Duration::from_secs(15);
const MAX_CONNECTIONS: usize = 4096;

/// The timing rules of a session. The defaults are the product's; tests shorten them.
#[derive(Debug, Clone, Copy)]
pub struct Tuning {
    /// When a session's keys are too old or have carried too much.
    pub rekey: RekeyPolicy,
    /// How often the revocation state is looked at again.
    pub recheck: Duration,
    /// The oldest revocation list the initiating side accepts.
    pub revocation_max_age: Duration,
    /// How long, and for how many bytes, a session past its key bound may go on finishing
    /// the streams it carries. There is no value that means "until they end by themselves".
    pub drain_max: DrainPolicy,
    /// Whether this side renews a session's keys in-band, so that the streams it carries
    /// keep running over a key change. It takes both sides: with a peer that does not, a
    /// session past its key bound is replaced by a new one and drains within `drain_max`.
    pub inband: bool,
    /// The shortest time between two key renewals of one session: what the accepting side
    /// grants a member, and how long the initiating side waits after a renewal or a failed
    /// attempt before the next.
    pub renew_min_interval: Duration,
}

impl Default for Tuning {
    fn default() -> Self {
        Self {
            rekey: RekeyPolicy::DEFAULT,
            recheck: plane::REVOCATION_RECHECK,
            revocation_max_age: plane::REVOCATION_MAX_AGE,
            drain_max: DrainPolicy::DEFAULT,
            inband: true,
            renew_min_interval: Duration::from_secs(1),
        }
    }
}

/// Resolves when `rx` turns true. A sender that is gone can never ask for a stop: then this
/// never resolves.
pub(crate) async fn stopped(rx: &mut watch::Receiver<bool>) {
    if rx.wait_for(|s| *s).await.is_err() {
        std::future::pending::<()>().await;
    }
}

/// Whether the initiating side must move on to a session with fresh keys now: at a bound in
/// any case, past three quarters of one as soon as no stream is open. Moving on cuts nothing;
/// the session this is asked about keeps the streams it has.
fn rekey_due(policy: &RekeyPolicy, bytes: u64, age: Duration, streams_open: u64) -> bool {
    if policy.must_rebuild(bytes, age) {
        return true;
    }
    let soft = RekeyPolicy { max_bytes: policy.max_bytes / 4 * 3, max_age: policy.max_age / 4 * 3 };
    streams_open == 0 && soft.must_rebuild(bytes, age)
}

/// Whether the accepting side stops taking new streams on a session: at twice a bound. The
/// initiating side has moved on at the bound itself, so this is reached only by a peer that
/// does not follow the policy, and even then no running stream is cut.
fn backstop_due(policy: &RekeyPolicy, bytes: u64, age: Duration) -> bool {
    bytes >= policy.max_bytes.saturating_mul(2) || age >= policy.max_age.saturating_mul(2)
}

/// A session that takes no new stream and finishes the ones it carries, measured against
/// [`Tuning::drain_max`] from the moment that began.
struct Draining {
    since: Instant,
    /// What the session had carried when the drain began; only what comes after counts.
    bytes_at_start: u64,
    warned: bool,
    /// Set when the limit was reached: which bound, and until when the session waits for an
    /// end in order.
    cut: Option<(DrainBound, Instant)>,
}

/// What a draining session has to do now.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DrainStep {
    Nothing,
    /// 80 % of this bound is used: say so, once.
    Warn(DrainBound),
    /// This bound is reached: reset the streams that are left.
    Cut(DrainBound),
    /// The streams were reset and the path did not end in order in time: close it.
    GraceOver,
}

impl Draining {
    fn begin(session_bytes: u64) -> Self {
        Self { since: Instant::now(), bytes_at_start: session_bytes, warned: false, cut: None }
    }

    /// Seconds and bytes of the limit that are used.
    fn used(&self, session_bytes: u64) -> (u64, u64) {
        (self.since.elapsed().as_secs(), session_bytes.saturating_sub(self.bytes_at_start))
    }

    /// Whether the limit was reached (and the streams reset).
    fn forced(&self) -> bool {
        self.cut.is_some()
    }

    fn step(&mut self, policy: &DrainPolicy, session_bytes: u64) -> DrainStep {
        if let Some((_, deadline)) = self.cut {
            return if Instant::now() >= deadline { DrainStep::GraceOver } else { DrainStep::Nothing };
        }
        match policy.state(self.since.elapsed(), session_bytes.saturating_sub(self.bytes_at_start)) {
            DrainState::Over(bound) => {
                self.cut = Some((bound, Instant::now() + CUT_GRACE));
                DrainStep::Cut(bound)
            }
            DrainState::Warn(bound) if !self.warned => {
                self.warned = true;
                DrainStep::Warn(bound)
            }
            DrainState::Warn(_) | DrainState::Within => DrainStep::Nothing,
        }
    }

    /// `time: 480 of 600 s, 1024 of 268435456 bytes`: where the session stands, for the log.
    fn progress(&self, bound: DrainBound, policy: &DrainPolicy, session_bytes: u64) -> String {
        let (secs, bytes) = self.used(session_bytes);
        format!("{}: {secs} of {} s, {bytes} of {} bytes", bound.label(), policy.max_age().as_secs(), policy.max_bytes())
    }
}

fn drain_tick() -> tokio::time::Interval {
    let mut tick = tokio::time::interval(DRAIN_TICK);
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    tick
}

/// What a session runs over: one QUIC stream and the connection it belongs to. The session
/// does not care whether the stream ends at the other side itself or at an edge that splices
/// it there; it needs to read, write, name the other end of the hop, and end the path.
pub(crate) struct Carrier {
    send: quinn::SendStream,
    recv: quinn::RecvStream,
    conn: quinn::Connection,
    /// The address the hop runs to (the other side itself, or the edge).
    pub(crate) remote: SocketAddr,
    /// `direct` or `relay`.
    pub(crate) path: &'static str,
}

impl Carrier {
    /// The first bidirectional stream of a QUIC connection straight to the other side.
    pub(crate) fn direct(conn: quinn::Connection, send: quinn::SendStream, recv: quinn::RecvStream) -> Self {
        let remote = conn.remote_address();
        Self { send, recv, conn, remote, path: "direct" }
    }

    /// A stream an edge relay splices to the other side, on the connection to that edge.
    pub(crate) fn relayed(conn: quinn::Connection, send: quinn::SendStream, recv: quinn::RecvStream) -> Self {
        let remote = conn.remote_address();
        Self { send, recv, conn, remote, path: "relay" }
    }

    fn close(&self, code: u32, why: &[u8]) {
        self.conn.close(VarInt::from_u32(code), why);
    }
}

/// The join v2 this side presents to an edge relay: its grant, the channel's descriptor, and
/// no address (the relay carries the bytes; nobody dials anybody).
fn relay_join(descriptor: &WrapChannelDescriptor, grant: &[u8]) -> Result<WrapJoinRequest, String> {
    let grant = SignedChannelGrantV2::decode(grant).map_err(|e| format!("own grant: {e}"))?;
    Ok(WrapJoinRequest { grant, descriptor: descriptor.clone(), endpoint: CHANNEL_ENDPOINT_RELAY_ONLY.to_string() })
}

/// Dial the edge relay `relay` (`host:port`), pinned to one of `cas`, hybrid key exchange only.
async fn dial_relay(relay: &str, cas: &[Vec<u8>]) -> Result<quinn::Connection, String> {
    let addrs = tokio::net::lookup_host(relay).await.map_err(|e| format!("{relay}: {e}"))?.collect::<Vec<_>>();
    let mut last = format!("{relay}: the name has no address");
    for addr in addrs {
        // The CA list of a channel is its own listener's certificate followed by the CAs of
        // its relays (`ExposeState::ca_list`), so a relay's CA is found from the end. Every
        // entry is tried either way; the order only saves a refused handshake.
        for ca in cas.iter().rev() {
            match tokio::time::timeout(DIAL_TIMEOUT, dial_hop(addr, CertificateDer::from(ca.clone()))).await {
                Ok(Ok(conn)) => return Ok(conn),
                Ok(Err(e)) => last = format!("{addr}: {e}"),
                Err(_) => last = format!("{addr}: no answer within {DIAL_TIMEOUT:?}"),
            }
        }
    }
    Err(last)
}

fn refusal_text(category: Option<String>) -> String {
    match category {
        Some(c) => format!("the edge refused the join ({c})"),
        None => "the edge refused the join".to_string(),
    }
}

/// The application close code the other side ended the path with, if it did.
fn peer_close_code(conn: &quinn::Connection) -> Option<u32> {
    match conn.close_reason() {
        Some(quinn::ConnectionError::ApplicationClosed(c)) => u32::try_from(c.error_code.into_inner()).ok(),
        _ => None,
    }
}

fn lost(conn: &quinn::Connection) -> String {
    match conn.close_reason() {
        Some(e) => format!("session lost: {e}"),
        None => "session ended".to_string(),
    }
}

fn session_bytes(stats: &FwdStats) -> u64 {
    stats.bytes_in.load(Ordering::Relaxed).saturating_add(stats.bytes_out.load(Ordering::Relaxed))
}

/// Adds what one session counted to the counters of the whole process, tick by tick.
struct Fold {
    last: [u64; 7],
}

impl Fold {
    fn new() -> Self {
        Self { last: [0; 7] }
    }

    fn run(&mut self, session: &FwdStats, total: &FwdStats) {
        let pairs = [
            (&session.bytes_in, &total.bytes_in),
            (&session.bytes_out, &total.bytes_out),
            (&session.streams_total, &total.streams_total),
            (&session.streams_refused, &total.streams_refused),
            (&session.datagrams_in, &total.datagrams_in),
            (&session.datagrams_out, &total.datagrams_out),
            (&session.streams_cut, &total.streams_cut),
        ];
        for (i, (from, to)) in pairs.into_iter().enumerate() {
            let now = from.load(Ordering::Relaxed);
            to.fetch_add(now.saturating_sub(self.last[i]), Ordering::Relaxed);
            self.last[i] = now;
        }
    }
}

// ---- expose ---------------------------------------------------------------------------

/// Sends a member's stream to the configured service, or nowhere in observe mode.
struct ExposeResolver {
    targets: HashMap<(String, Proto), ServiceTarget>,
    policy: TargetPolicy,
    observe: bool,
    /// The tools of the built-in MCP service, when the channel offers it.
    mcp: Option<Arc<ct_common::mcp::ToolRegistry>>,
}

impl Resolver for ExposeResolver {
    fn resolve(&self, service: &str, proto: Proto) -> Result<ServiceTarget, (ResetCode, String)> {
        let Some(target) = self.targets.get(&(service.to_string(), proto)) else {
            return Err((ResetCode::UnknownService, "no such service".to_string()));
        };
        if self.observe {
            return Err((ResetCode::Observe, "the provider is in observe mode".to_string()));
        }
        Ok(target.clone())
    }

    fn policy(&self) -> TargetPolicy {
        self.policy
    }

    fn local(&self, target: &ServiceTarget, holder: &[u8; 32]) -> Option<tokio::io::DuplexStream> {
        let registry = self.mcp.as_ref().filter(|_| target.host == super::policy::BUILTIN_MCP)?;
        Some(super::mcp::serve(registry.clone(), *holder))
    }
}

/// A running `expose`: its two listeners and the tasks behind them.
pub struct Running {
    /// Address of the session listener (UDP).
    pub quic: SocketAddr,
    /// Address of the byte store (TCP), if this `expose` runs one (it does not when a control
    /// plane serves the channel).
    pub plane: Option<SocketAddr>,
    endpoint: quinn::Endpoint,
    tasks: Vec<TaskGuard<()>>,
}

impl Running {
    /// Stop accepting, close every session, and wait until the listeners are gone.
    pub async fn stop(self) {
        self.endpoint.close(VarInt::from_u32(CLOSE_NORMAL), b"shutdown");
        drop(self.tasks);
        self.endpoint.wait_idle().await;
    }
}

fn server_endpoint(shared: &Shared, addr: SocketAddr) -> io::Result<quinn::Endpoint> {
    let cert = CertificateDer::from(shared.state.tls_cert.clone());
    let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(shared.state.tls_key.to_vec()));
    // The hop is hybrid or it does not exist: this listener has no classical key exchange to
    // fall back to, with or without CT_TLS_PQ_ONLY.
    let mut config = ct_common::tls_provider::quic_server_config_hybrid_required(vec![cert], key).map_err(io::Error::other)?;
    let mut transport = quinn::TransportConfig::default();
    // One stream per connection is all a session uses; nothing else is buffered for a peer.
    transport.max_concurrent_bidi_streams(VarInt::from_u32(1));
    transport.max_concurrent_uni_streams(VarInt::from_u32(0));
    transport.max_idle_timeout(Some(Duration::from_secs(45).try_into().map_err(io::Error::other)?));
    config.transport_config(Arc::new(transport));
    quinn::Endpoint::server(config, addr)
}

/// Start the listeners of an `expose`. They run until `shutdown` turns true or the returned
/// [`Running`] is stopped or dropped.
pub async fn start_expose(shared: Arc<Shared>, tuning: Tuning, shutdown: watch::Receiver<bool>) -> io::Result<Running> {
    let config = &shared.state.config;
    let listen: SocketAddr = config.listen.parse().map_err(io::Error::other)?;
    let plane_listen: SocketAddr = match &config.plane_listen {
        Some(p) => p.parse().map_err(io::Error::other)?,
        None => listen,
    };
    let limits = config.limits.limits().map_err(io::Error::other)?;
    let targets = config.targets().map_err(io::Error::other)?;
    let mcp = targets.iter().any(ServiceTarget::is_builtin).then(|| Arc::new(super::mcp::channel_registry()));
    let resolver: Arc<dyn Resolver> = Arc::new(ExposeResolver {
        targets: targets.into_iter().map(|t| ((t.name.clone(), t.proto), t)).collect(),
        policy: config.policy(),
        observe: shared.observe,
        mcp,
    });
    let endpoint = server_endpoint(&shared, listen).map_err(|e| io::Error::new(e.kind(), format!("session listener {listen}: {e}")))?;
    let quic = endpoint.local_addr()?;
    let mut tasks = Vec::new();
    let plane_addr = match &config.control_plane {
        None => {
            let http = tokio::net::TcpListener::bind(plane_listen)
                .await
                .map_err(|e| io::Error::new(e.kind(), format!("byte store listener {plane_listen}: {e}")))?;
            let plane_addr = http.local_addr()?;
            let app = plane::router(shared.clone());
            let mut http_shutdown = shutdown.clone();
            tasks.push(TaskGuard::spawn(async move {
                let stop = async move {
                    while !*http_shutdown.borrow_and_update() {
                        if http_shutdown.changed().await.is_err() {
                            std::future::pending::<()>().await;
                        }
                    }
                };
                if let Err(e) = axum::serve(http, app.into_make_service_with_connect_info::<std::net::SocketAddr>())
                    .with_graceful_shutdown(stop).await {
                    eprintln!("ct-agent expose: byte store listener ended: {e}");
                }
            }));
            Some(plane_addr)
        }
        Some(cp) => {
            // A control plane serves the channel: this side publishes there and answers what
            // members leave there. No listener of its own for that.
            let owner = plane::OwnerClient::new(cp, &shared.state).map_err(io::Error::other)?;
            let publisher = shared.clone();
            let cp = cp.clone();
            tasks.push(TaskGuard::spawn(async move {
                let mut done = plane::Published::default();
                let mut tick = tokio::time::interval(Duration::from_secs(1));
                tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
                let mut failing = String::new();
                let mut announced = false;
                let mut revoked = publisher.revocations.subscribe();
                loop {
                    // Once a second, and at once when a grant was revoked: members and the
                    // edge learn of a revocation from the list this round uploads.
                    tokio::select! {
                        _ = tick.tick() => {}
                        _ = revoked.changed() => {}
                    }
                    match plane::publish(&publisher, &owner, &mut done).await {
                        Ok(()) => {
                            publisher.published_at.store(now_unix(), Ordering::Relaxed);
                            if !announced || !failing.is_empty() {
                                eprintln!("ct-agent expose: channel published at {cp}");
                                announced = true;
                                failing.clear();
                            }
                        }
                        Err(e) => {
                            let e = e.to_string();
                            if e != failing {
                                eprintln!("ct-agent expose: cannot publish at {cp}: {e}; trying again every second");
                                failing = e;
                            }
                        }
                    }
                }
            }));
            None
        }
    };
    // The journal another process may have extended, and the own grant, which expires.
    let housekeeping = shared.clone();
    tasks.push(TaskGuard::spawn(async move {
        let mut tick = tokio::time::interval(Duration::from_secs(1));
        let mut renewed = Instant::now();
        loop {
            tick.tick().await;
            if let Err(e) = housekeeping.refresh() {
                eprintln!("ct-agent expose: cannot read the journal: {e}");
            }
            if renewed.elapsed() >= plane::OWN_GRANT_RENEW {
                match housekeeping.renew_own_grant() {
                    Ok(()) => renewed = Instant::now(),
                    Err(e) => eprintln!("ct-agent expose: cannot renew the own grant: {e}"),
                }
            }
        }
    }));
    for relay in config.edges.clone() {
        let (shared, resolver, limits, shutdown) = (shared.clone(), resolver.clone(), limits.clone(), shutdown.clone());
        tasks.push(TaskGuard::spawn(relay_accept_loop(shared, relay, resolver, limits, tuning, shutdown)));
    }
    let accepting = endpoint.clone();
    let slots = Arc::new(tokio::sync::Semaphore::new(MAX_CONNECTIONS));
    let mut accept_shutdown = shutdown.clone();
    tasks.push(TaskGuard::spawn(async move {
        loop {
            let incoming = tokio::select! {
                i = accepting.accept() => i,
                _ = stopped(&mut accept_shutdown) => None,
            };
            let Some(incoming) = incoming else {
                accepting.close(VarInt::from_u32(CLOSE_NORMAL), b"shutdown");
                return;
            };
            let Ok(slot) = slots.clone().try_acquire_owned() else {
                incoming.refuse();
                continue;
            };
            let (shared, resolver, limits, shutdown) = (shared.clone(), resolver.clone(), limits.clone(), accept_shutdown.clone());
            tokio::spawn(crate::task_guard::tracked(async move {
                let _slot = slot;
                serve_member(shared, incoming, resolver, limits, tuning, shutdown).await;
            }));
        }
    }));
    Ok(Running { quic, plane: plane_addr, endpoint, tasks })
}

/// What became of one leg parked at a relay.
enum Parked {
    /// A member was paired to it; its stream is here. The holder key is the member's, as the
    /// edge authenticated it, when the edge said so.
    Paired(Carrier, Option<[u8; 32]>),
    /// Nobody came within the edge's park time. Not an error: park again.
    Expired,
}

/// Park one leg at `relay` and wait for a member.
async fn park_relay_leg(shared: &Shared, relay: &str) -> Result<Parked, String> {
    let conn = dial_relay(relay, &shared.state.edge_cas).await?;
    let request = relay_join(&shared.descriptor, &shared.own_grant())?;
    match present_wrap_join_quic(&conn, &request, &shared.state.holder, Some(PHASE_MARKER_RELAY)).await {
        Ok(ChannelJoinOutcome::Admitted { peer_holder, .. }) => {
            // The edge opens the stream towards this side when the member's first bytes arrive.
            match tokio::time::timeout(RELAY_STREAM_TIMEOUT, conn.accept_bi()).await {
                Ok(Ok((send, recv))) => Ok(Parked::Paired(Carrier::relayed(conn, send, recv), peer_holder)),
                Ok(Err(e)) => Err(format!("paired, but the relay closed before the member's stream: {e}")),
                Err(_) => {
                    conn.close(VarInt::from_u32(CLOSE_NORMAL), b"no stream");
                    Err("paired, but no stream from the member".to_string())
                }
            }
        }
        Ok(ChannelJoinOutcome::ParkExpired) => {
            conn.close(VarInt::from_u32(CLOSE_NORMAL), b"park again");
            Ok(Parked::Expired)
        }
        Ok(ChannelJoinOutcome::Refused { category }) => {
            conn.close(VarInt::from_u32(CLOSE_NORMAL), b"refused");
            Err(refusal_text(category))
        }
        Err(e) => Err(e.to_string()),
    }
}

/// Keep one leg parked at the edge relay `relay` for as long as this `expose` runs. Every
/// member paired to a leg gets a session of its own on that leg's connection, exactly the
/// session a directly connected member gets; the next leg is parked at once.
async fn relay_accept_loop(
    shared: Arc<Shared>,
    relay: String,
    resolver: Arc<dyn Resolver>,
    limits: Limits,
    tuning: Tuning,
    mut shutdown: watch::Receiver<bool>,
) {
    let mut pause = Duration::from_millis(500);
    let mut failing = String::new();
    let mut announced = false;
    loop {
        let parked = tokio::select! {
            p = park_relay_leg(&shared, &relay) => p,
            _ = stopped(&mut shutdown) => return,
        };
        match parked {
            Ok(outcome) => {
                if !announced || !failing.is_empty() {
                    eprintln!("ct-agent expose: waiting for members at the relay {relay}");
                    announced = true;
                    failing.clear();
                }
                pause = Duration::from_millis(500);
                shared.relay_parked_at.store(now_unix(), Ordering::Relaxed);
                if let Parked::Paired(carrier, peer_holder) = outcome {
                    // Every relayed member arrives from the edge's address, so the limit in
                    // front of the handshake counts per member key the edge authenticated.
                    let gate = match peer_holder {
                        Some(holder) => GateKey::holder(&holder),
                        None => source_key(carrier.remote),
                    };
                    let source = carrier.remote;
                    let (shared, resolver, limits, shutdown) = (shared.clone(), resolver.clone(), limits.clone(), shutdown.clone());
                    tokio::spawn(crate::task_guard::tracked(async move {
                        serve_session(shared, carrier, source, gate, resolver, limits, tuning, shutdown).await;
                    }));
                }
            }
            Err(reason) => {
                if reason != failing {
                    eprintln!("ct-agent expose: no leg at the relay {relay}: {reason}; trying again");
                    failing = reason;
                }
                tokio::select! {
                    _ = tokio::time::sleep(pause) => {}
                    _ = stopped(&mut shutdown) => return,
                }
                pause = (pause * 2).min(RELAY_RETRY_MAX);
            }
        }
    }
}

pub(super) fn source_key(addr: SocketAddr) -> GateKey {
    match addr.ip() {
        std::net::IpAddr::V4(ip) => GateKey::source(&ip.octets()),
        // One /64 is one source: an attacker with a prefix does not get 2^64 budgets.
        std::net::IpAddr::V6(ip) => match ip.to_ipv4_mapped() {
            Some(v4) => GateKey::source(&v4.octets()),
            None => GateKey::source(&ip.octets()[..8]),
        },
    }
}

pub(super) fn refused(side: &str, channel: &str, source: Option<SocketAddr>, reason: &str) {
    events::emit_limited(
        events::PQ_REFUSED,
        serde_json::json!({
            "side": side,
            "channel": channel,
            "reason": reason,
            "source": source.map(|s| s.ip().to_string()),
            "suite": SUITE_NAME,
        }),
    );
}

/// One QUIC connection on the accepting side: the hop handshake and the session's stream.
async fn serve_member(
    shared: Arc<Shared>,
    incoming: quinn::Incoming,
    resolver: Arc<dyn Resolver>,
    limits: Limits,
    tuning: Tuning,
    shutdown: watch::Receiver<bool>,
) {
    let source = incoming.remote_address();
    let channel = hex_encode(&shared.channel.0[..8]);
    let opened = async {
        let conn = incoming.await.map_err(|e| format!("transport: {e}"))?;
        let (send, recv) = conn.accept_bi().await.map_err(|e| format!("transport: {e}"))?;
        Ok::<_, String>(Carrier::direct(conn, send, recv))
    };
    let carrier = match tokio::time::timeout(HANDSHAKE_TIMEOUT, opened).await {
        Ok(Ok(carrier)) => carrier,
        Ok(Err(reason)) => {
            shared.counters.refused.fetch_add(1, Ordering::Relaxed);
            refused("expose", &channel, Some(source), &reason);
            return;
        }
        Err(_) => {
            shared.counters.refused.fetch_add(1, Ordering::Relaxed);
            refused("expose", &channel, Some(source), "handshake timeout");
            return;
        }
    };
    serve_session(shared, carrier, source, source_key(source), resolver, limits, tuning, shutdown).await;
}

/// One session on the accepting side, from the first byte of the handshake to its end, over
/// whatever path `carrier` is. `gate` is who the rate limit counts the handshake against;
/// `source` is the address the events name.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn serve_session(
    shared: Arc<Shared>,
    mut carrier: Carrier,
    source: SocketAddr,
    gate: GateKey,
    resolver: Arc<dyn Resolver>,
    limits: Limits,
    tuning: Tuning,
    mut shutdown: watch::Receiver<bool>,
) {
    let channel = hex_encode(&shared.channel.0[..8]);
    let handshake = async {
        let mut member: Option<SignedChannelGrantV2> = None;
        let mut why: Option<String> = None;
        let own = shared.own_grant();
        let result = e2e_respond(
            &mut carrier.send,
            &mut carrier.recv,
            &shared.channel,
            &shared.state.noise_private,
            &shared.state.mlkem,
            Admission::new(&shared.gate, gate),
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
        if result.is_err() {
            // The refusal (pq_refused, busy) is on the stream: let it reach the peer before
            // the path is closed under it. "Acknowledged" is not "read": a connection closed
            // right after the transport's acknowledgement takes the bytes away from a peer
            // that has not read them yet. So the peer closes, having read; this side only
            // when the peer does not, and bounded: a peer that never reads holds this slot
            // two seconds and no longer.
            let _ = carrier.send.finish();
            let _ = tokio::time::timeout(Duration::from_secs(2), async {
                let _ = carrier.send.stopped().await;
                carrier.conn.closed().await;
            })
            .await;
        }
        match (result, member) {
            (Ok(established), Some(member)) => Ok((established, member)),
            (Ok(_), None) => Err(("no grant".to_string(), false)),
            (Err(e), _) => {
                let revoked = why.as_deref() == Some("grant revoked");
                let reason = match (why, &e) {
                    (Some(w), _) => w,
                    (None, E2eError::PqRefused(r)) => format!("pq_refused: {}", r.label()),
                    (None, e) => e.to_string(),
                };
                Err((reason, revoked))
            }
        }
    };
    let (established, member) = match tokio::time::timeout(HANDSHAKE_TIMEOUT, handshake).await {
        Ok(Ok(parts)) => parts,
        Ok(Err((reason, revoked))) => {
            carrier.close(if revoked { CLOSE_REVOKED } else { CLOSE_REFUSED }, b"refused");
            shared.counters.refused.fetch_add(1, Ordering::Relaxed);
            refused("expose", &channel, Some(source), &reason);
            return;
        }
        Err(_) => {
            carrier.close(CLOSE_REFUSED, b"timeout");
            shared.counters.refused.fetch_add(1, Ordering::Relaxed);
            refused("expose", &channel, Some(source), "handshake timeout");
            return;
        }
    };
    let mut digest = member.digest();
    let mut expires_at = member.grant.base.expires_at;
    let holder_key = member.grant.base.holder;
    let holder = hex_encode(&holder_key[..8]);
    // In this order: whoever sees the session counted as established sees it running too.
    shared.counters.sessions.fetch_add(1, Ordering::Relaxed);
    shared.counters.established.fetch_add(1, Ordering::Release);
    events::emit(
        events::PQ_E2E_ESTABLISHED,
        serde_json::json!({
            "side": "expose", "channel": channel, "member": holder, "suite": SUITE_NAME,
            "path": carrier.path, "hop_key_exchange": HOP_KEY_EXCHANGE,
        }),
    );

    let Carrier { send, recv, conn, .. } = carrier;
    let (stop, stop_rx) = watch::channel(false);
    let (cut, cut_rx) = watch::channel(false);
    let stats = Arc::new(FwdStats::default());
    let (link, mut port) = match tuning.inband {
        true => Some(fwd::renewal_link()).unzip(),
        false => (None, None),
    };
    let (plain, engine) = fwd::spawn_acceptor(resolver, &holder_key, limits, stats.clone(), stop_rx, cut_rx, link);
    // The keys in use are named by their handshake hash; a renewal is bound to it.
    let mut chain = established.handshake_hash;
    let (renewal, pump) = e2e_pump(established.transport, tokio::io::join(recv, send), plain);
    tokio::pin!(pump);
    let mut completed = renewal.completed();
    let mut generation = *completed.borrow_and_update();
    // A renewal this side answered and the member has not completed yet: what the session
    // is once it has.
    let mut answered: Option<Renewed> = None;
    let mut last_offer: Option<Instant> = None;
    // Whether the member announced that it renews keys in-band.
    let mut peer_renews = false;
    let mut renewals = 0u64;
    let mut key_use = KeyUse::begin(0);
    let mut draining: Option<Draining> = None;
    let mut revocations = shared.revocations.subscribe();
    let mut tick = tokio::time::interval(Duration::from_secs(1));
    let mut drain_tick = drain_tick();
    let mut fold = Fold::new();
    let (code, why): (u32, &str) = loop {
        tokio::select! {
            _ = &mut pump => {
                // Why the member ended the session is in the code it closes the connection
                // with, right after its last frame: a session that moved on to fresh keys
                // and finished its last stream says so, and so does one that reset the
                // streams it had left at its drain limit.
                let _ = tokio::time::timeout(Duration::from_secs(2), conn.closed()).await;
                let peer = peer_close_code(&conn);
                let forced = draining.as_ref().is_some_and(Draining::forced) || peer == Some(CLOSE_DRAIN_LIMIT);
                let rekeyed = draining.is_some() || peer == Some(CLOSE_REKEY);
                break if forced {
                    (CLOSE_DRAIN_LIMIT, "rekey: drain limit")
                } else if rekeyed {
                    (CLOSE_REKEY, "rekey")
                } else {
                    (CLOSE_NORMAL, "closed")
                };
            }
            _ = revocations.changed() => {
                if shared.is_revoked(&digest) {
                    break (CLOSE_REVOKED, "revoked");
                }
            }
            _ = tick.tick() => {
                fold.run(&stats, &shared.stats);
                if shared.is_revoked(&digest) {
                    break (CLOSE_REVOKED, "revoked");
                }
                if now_unix() >= expires_at {
                    break (CLOSE_REVOKED, "expired");
                }
                let total = session_bytes(&stats);
                // A member that renews in-band may do so once per `renew_min_interval`, and
                // no bound can ask for more: keys younger than a few of those intervals
                // are not past anything, however much they carried.
                let renewing = peer_renews && key_use.age() < tuning.renew_min_interval * 4;
                if draining.is_none() && !renewing && backstop_due(&tuning.rekey, key_use.bytes(total), key_use.age()) {
                    // The member neither renewed the keys nor moved on at the bound. This
                    // session takes no new stream; the ones it carries may finish within
                    // the drain limit, which starts here, then it ends.
                    draining = Some(Draining::begin(session_bytes(&stats)));
                    let _ = stop.send(true);
                    eprintln!("ct-agent expose: session of member {holder} is past twice its key bound; it takes no new stream");
                }
            }
            _ = drain_tick.tick(), if draining.is_some() => {
                let Some(drain) = draining.as_mut() else { continue };
                let (bytes, open) = (session_bytes(&stats), stats.streams_open.load(Ordering::Relaxed));
                match drain.step(&tuning.drain_max, bytes) {
                    DrainStep::Nothing => {}
                    DrainStep::Warn(bound) => eprintln!(
                        "ct-agent expose: warning: session of member {holder} has used {} % of its rekey drain limit ({}); {open} stream(s) still open will be reset at the limit",
                        ct_common::ctwrap::drain::DRAIN_WARN_PERCENT,
                        drain.progress(bound, &tuning.drain_max, bytes)
                    ),
                    DrainStep::Cut(bound) => {
                        eprintln!(
                            "ct-agent expose: session of member {holder} reached its rekey drain limit ({}); resetting {open} stream(s) (code rekey-drain)",
                            drain.progress(bound, &tuning.drain_max, bytes)
                        );
                        // The engine resets every stream and ends in order; the pump above
                        // ends with it. The grace bounds a peer that does not follow.
                        let _ = cut.send(true);
                    }
                    DrainStep::GraceOver => break (CLOSE_DRAIN_LIMIT, "rekey: drain limit"),
                }
            }
            changed = completed.changed(), if generation != u64::MAX => {
                if changed.is_err() {
                    // The pump is gone; its end is reported above.
                    generation = u64::MAX;
                    continue;
                }
                let now = *completed.borrow_and_update();
                if now != generation {
                    generation = now;
                    if let Some(next) = answered.take() {
                        // The member confirmed the new keys and both directions run under
                        // them. The session is the one the renewal's handshake made.
                        chain = next.hash;
                        digest = next.digest;
                        expires_at = next.expires_at;
                        key_use = KeyUse::begin(session_bytes(&stats));
                        renewals += 1;
                        shared.counters.rekeys.fetch_add(1, Ordering::Relaxed);
                        shared.counters.renewed_inband.fetch_add(1, Ordering::Relaxed);
                        eprintln!(
                            "ct-agent expose: session of member {holder} renewed its keys in-band (renewal {renewals}); {} open stream(s) keep running",
                            stats.streams_open.load(Ordering::Relaxed)
                        );
                    }
                }
            }
            message = renew::next(&mut port) => {
                let (seq, body) = match message {
                    RenewalIn::PeerCapable => {
                        peer_renews = true;
                        continue;
                    }
                    RenewalIn::Message { kind: RenewalKind::Offer, seq, body } => (seq, body),
                    // An answer or a refusal answers nothing this side asked.
                    RenewalIn::Message { .. } => continue,
                };
                let Some(to_peer) = port.as_ref().map(|p| p.to_peer.clone()) else { continue };
                let refuse = |why: RenewalRefusal| {
                    let _ = to_peer.send(Frame::Renewal { kind: RenewalKind::Refuse, seq, body: vec![why.as_byte()] });
                };
                // One renewal per interval and member session: an offer costs this side two
                // ML-KEM operations and a signature check, whatever comes of it.
                if draining.is_some() || last_offer.is_some_and(|t| t.elapsed() < tuning.renew_min_interval) {
                    refuse(RenewalRefusal::TooSoon);
                    continue;
                }
                last_offer = Some(Instant::now());
                if answered.is_some() && *completed.borrow() != generation {
                    // The renewal answered before is complete; the loop has not come to it
                    // yet. The offer was made against the new keys: let that be seen first.
                    refuse(RenewalRefusal::TooSoon);
                    continue;
                }
                let read = Responder::read_message1_renewal(&shared.channel, &shared.state.noise_private, &shared.state.mlkem, &body, &chain, &mut OsRng);
                let (responder, payload) = match read {
                    Ok(parts) => parts,
                    Err(e) => {
                        eprintln!("ct-agent expose: session of member {holder}: key renewal refused ({e})");
                        refuse(RenewalRefusal::Invalid);
                        continue;
                    }
                };
                // The grant is checked like the one that opened the session, and it must be
                // the same member's: a renewal changes keys, not who the session belongs to.
                let signed = match authorize_handshake_peer(&shared.descriptor, &payload, responder.peer_static(), now_unix()) {
                    Ok(signed) if signed.grant.base.holder != holder_key => {
                        eprintln!("ct-agent expose: session of member {holder}: key renewal refused (the grant is another member's)");
                        refuse(RenewalRefusal::Grant);
                        continue;
                    }
                    Ok(signed) if shared.is_revoked(&signed.digest()) => break (CLOSE_REVOKED, "revoked"),
                    Ok(signed) => signed,
                    Err(e) => {
                        eprintln!("ct-agent expose: session of member {holder}: key renewal refused (grant: {e})");
                        refuse(RenewalRefusal::Grant);
                        continue;
                    }
                };
                let (message2, pending) = match responder.write_message2(&signed.grant.holder_mlkem, &shared.own_grant(), &mut OsRng) {
                    Ok(parts) => parts,
                    Err(e) => {
                        eprintln!("ct-agent expose: session of member {holder}: key renewal refused ({e})");
                        refuse(RenewalRefusal::Invalid);
                        continue;
                    }
                };
                let next = Renewed { hash: *pending.handshake_hash(), digest: signed.digest(), expires_at: signed.grant.base.expires_at };
                // The new keys are in place before the answer leaves: the member's move can
                // not arrive ahead of them. They are used for nothing until the member has
                // confirmed them.
                if renewal.install_responder(pending).is_err() {
                    refuse(RenewalRefusal::Other);
                    continue;
                }
                answered = Some(next);
                let _ = to_peer.send(Frame::Renewal { kind: RenewalKind::Answer, seq, body: message2 });
            }
            _ = stopped(&mut shutdown) => {
                let _ = stop.send(true);
                break (CLOSE_NORMAL, "shutdown");
            }
        }
    };
    // Dropping the engine closes every connection it holds to a service, at once.
    drop(engine);
    fold.run(&stats, &shared.stats);
    conn.close(VarInt::from_u32(code), if code == CLOSE_DRAIN_LIMIT { DRAIN_LIMIT_REASON.as_bytes() } else { why.as_bytes() });
    shared.counters.sessions.fetch_sub(1, Ordering::Relaxed);
    match code {
        CLOSE_REVOKED => {
            shared.counters.revoked.fetch_add(1, Ordering::Relaxed);
            refused("expose", &channel, Some(source), &format!("session ended: grant {why}"));
        }
        CLOSE_REKEY => {
            shared.counters.rekeys.fetch_add(1, Ordering::Relaxed);
        }
        CLOSE_DRAIN_LIMIT => {
            shared.counters.rekeys.fetch_add(1, Ordering::Relaxed);
            shared.counters.drain_forced.fetch_add(1, Ordering::Relaxed);
        }
        _ => {}
    }
    eprintln!("ct-agent expose: session of member {holder} ended ({why})");
}

// ---- wrap -----------------------------------------------------------------------------

/// What `status` shows about the session of a running `wrap`.
#[derive(Debug, Clone, Default, serde::Serialize, serde::Deserialize, PartialEq, Eq)]
pub struct Link {
    /// `connecting`, `connected` or `stopped`.
    pub state: String,
    /// Unix seconds since when.
    pub since: u64,
    /// The address the session runs to, or the last reason there is none.
    pub detail: String,
    /// While connected: how the session's bytes travel, `direct` or `relay`.
    #[serde(default)]
    pub path: String,
    /// While connected: the key exchange of the hop under the session ([`HOP_KEY_EXCHANGE`]).
    #[serde(default)]
    pub hop_key_exchange: String,
    /// Sessions past their key bound that are finishing the streams they carry.
    #[serde(default)]
    pub draining: u64,
}

/// Everything a running `wrap` needs to keep a session up.
pub struct Client {
    /// The member's keys, channel and pin.
    pub join: JoinState,
    /// The byte store.
    pub plane: PlaneClient,
    /// The member's grant.
    pub grant: Vec<u8>,
    /// Requests of the local entrances.
    pub queue: OpenQueue,
    /// Engine limits.
    pub limits: Limits,
    /// Stream counters over all sessions.
    pub stats: Arc<FwdStats>,
    /// Session counters.
    pub counters: Arc<Counters>,
    /// Timing rules.
    pub tuning: Tuning,
    /// What `status` shows.
    pub link: Arc<Mutex<Link>>,
}

/// How a session, or an attempt at one, ended.
#[derive(Debug)]
enum End {
    Shutdown,
    /// The process ends with this exit code and message.
    Fatal(i32, String),
    /// Try again after a pause; the string says why there is no session.
    Retry(String),
    /// The session was past its key bound and its last stream is done (or the accepting side
    /// ended it for its age). Nothing to report; the successor is up already or built at once.
    Rekey,
    /// The session was past its key bound and its drain limit was used up, here or on the
    /// accepting side: the streams it still carried were reset. The session said so in the
    /// log; the successor is up already or built at once.
    DrainLimit,
}

/// A session that is up, before its loop starts.
struct Session {
    carrier: Carrier,
    established: Established,
    descriptor: WrapChannelDescriptor,
    own_digest: [u8; 32],
    own_expiry: u64,
    peer_digest: [u8; 32],
    peer_expiry: u64,
}

/// What a session is after a key renewal that is not complete yet.
struct Renewed {
    /// The handshake hash of the new keys.
    hash: [u8; 32],
    /// The peer's grant as the renewal's handshake carried it.
    digest: [u8; 32],
    expires_at: u64,
}

/// What the loop of one session needs from the client it belongs to.
#[derive(Clone)]
struct Shared2 {
    keys: Arc<MemberKeys>,
    plane: PlaneClient,
    queue: OpenQueue,
    limits: Limits,
    stats: Arc<FwdStats>,
    counters: Arc<Counters>,
    tuning: Tuning,
}

/// The current revocation list, verified, or why there is none.
async fn revocation_list(plane: &PlaneClient, tuning: &Tuning, descriptor: &WrapChannelDescriptor) -> Result<RevocationList, String> {
    let bytes = match tokio::time::timeout(tuning.recheck.max(Duration::from_secs(2)), plane.revocations()).await {
        Ok(Ok(b)) => b,
        Ok(Err(e)) => return Err(e.to_string()),
        Err(_) => return Err("byte store unreachable: timeout".to_string()),
    };
    RevocationList::verify(descriptor, &bytes, now_unix(), tuning.revocation_max_age.as_secs()).map_err(|e| e.to_string())
}

fn hop_client_config(anchor: CertificateDer<'static>) -> Result<quinn::ClientConfig, String> {
    let mut config = ct_common::tls_provider::quic_client_config_hybrid_required(anchor).map_err(|e| e.to_string())?;
    let mut transport = quinn::TransportConfig::default();
    transport.keep_alive_interval(Some(HOP_KEEPALIVE));
    transport.max_idle_timeout(Some(quinn::IdleTimeout::try_from(HOP_MAX_IDLE).map_err(|e| e.to_string())?));
    config.transport_config(Arc::new(transport));
    Ok(config)
}

/// Dial `addr` over QUIC, accepting only the certificate `anchor` and only the hybrid key
/// exchange.
pub(crate) async fn dial_hop(addr: SocketAddr, anchor: CertificateDer<'static>) -> Result<quinn::Connection, String> {
    let mut endpoint = quinn::Endpoint::client(crate::transport::unspecified_for(addr)).map_err(|e| e.to_string())?;
    endpoint.set_default_client_config(hop_client_config(anchor)?);
    endpoint.connect(addr, "localhost").map_err(|e| e.to_string())?.await.map_err(|e| e.to_string())
}

impl Client {
    fn set_link(&self, state: &str, detail: &str, path: &str, draining: u64) {
        let mut link = self.link.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        let hop = if state == "connected" { HOP_KEY_EXCHANGE } else { "" };
        if link.state != state || link.detail != detail || link.path != path || link.draining != draining {
            let since = if link.state == state && link.detail == detail { link.since } else { now_unix() };
            *link = Link {
                state: state.to_string(),
                since,
                detail: detail.to_string(),
                path: path.to_string(),
                hop_key_exchange: hop.to_string(),
                draining,
            };
        }
    }

    /// Dial the provider's own listener at one of the directly reachable entries of `edges`.
    pub(crate) async fn dial(&self, edges: &[String], cas: &[Vec<u8>]) -> Result<(quinn::Connection, SocketAddr), String> {
        let mut last = "the manifest names no address of the provider".to_string();
        for edge in edges.iter().filter(|e| matches!(EdgeEntry::parse(e), EdgeEntry::Direct(_))) {
            let addrs = match tokio::net::lookup_host(edge.as_str()).await {
                Ok(a) => a.collect::<Vec<_>>(),
                Err(e) => {
                    last = format!("{edge}: {e}");
                    continue;
                }
            };
            for addr in addrs {
                for ca in cas {
                    // The certificate is the trust anchor: a listener with any other one
                    // fails the TLS handshake. There is no path without a pin, and none
                    // with a classical key exchange.
                    let pinned = CertificateDer::from(ca.clone());
                    match tokio::time::timeout(DIAL_TIMEOUT, dial_hop(addr, pinned)).await {
                        Ok(Ok(conn)) => return Ok((conn, addr)),
                        Ok(Err(e)) => last = format!("{addr}: {e}"),
                        Err(_) => last = format!("{addr}: no answer within {DIAL_TIMEOUT:?}"),
                    }
                }
            }
        }
        Err(last)
    }

    /// Meet the provider at one of the relay entries of `edges`: join v2 with this member's
    /// grant, then the session's stream on the same connection.
    async fn dial_via_relay(&self, descriptor: &WrapChannelDescriptor, edges: &[String], cas: &[Vec<u8>]) -> Result<Carrier, String> {
        let request = relay_join(descriptor, &self.grant)?;
        let mut last = "the manifest names no relay".to_string();
        for edge in edges {
            let EdgeEntry::Relay(relay) = EdgeEntry::parse(edge) else { continue };
            let conn = match dial_relay(relay, cas).await {
                Ok(c) => c,
                Err(e) => {
                    last = e;
                    continue;
                }
            };
            match present_wrap_join_quic(&conn, &request, &self.join.holder, Some(PHASE_MARKER_RELAY)).await {
                Ok(ChannelJoinOutcome::Admitted { .. }) => match conn.open_bi().await {
                    Ok((send, recv)) => return Ok(Carrier::relayed(conn, send, recv)),
                    Err(e) => last = format!("relay {relay}: {e}"),
                },
                Ok(ChannelJoinOutcome::ParkExpired) => {
                    conn.close(VarInt::from_u32(CLOSE_NORMAL), b"nobody there");
                    last = format!("relay {relay}: the provider is not connected to it");
                }
                Ok(ChannelJoinOutcome::Refused { category }) => {
                    conn.close(VarInt::from_u32(CLOSE_NORMAL), b"refused");
                    last = format!("relay {relay}: {}", refusal_text(category));
                }
                Err(e) => last = format!("relay {relay}: {e}"),
            }
        }
        Err(last)
    }

    /// A path to the provider with the session's stream open on it. The direct path gets a
    /// head start; if it is not up by then the relay is asked as well and the first one up
    /// carries the session.
    async fn open_path(&self, descriptor: &WrapChannelDescriptor, edges: &[String], cas: &[Vec<u8>]) -> Result<Carrier, String> {
        let has = |relay: bool| edges.iter().any(|e| matches!(EdgeEntry::parse(e), EdgeEntry::Relay(_)) == relay && !matches!(EdgeEntry::parse(e), EdgeEntry::Unknown(_)));
        let direct = async {
            let (conn, _) = self.dial(edges, cas).await?;
            let (send, recv) = conn.open_bi().await.map_err(|e| format!("transport: {e}"))?;
            Ok::<_, String>(Carrier::direct(conn, send, recv))
        };
        if !has(true) {
            return direct.await;
        }
        if !has(false) {
            return self.dial_via_relay(descriptor, edges, cas).await;
        }
        let relay = async {
            tokio::time::sleep(DIRECT_HEAD_START).await;
            self.dial_via_relay(descriptor, edges, cas).await
        };
        tokio::pin!(direct, relay);
        let (mut direct_err, mut relay_err) = (None, None);
        loop {
            tokio::select! {
                d = &mut direct, if direct_err.is_none() => match d {
                    Ok(carrier) => return Ok(carrier),
                    Err(e) => direct_err = Some(e),
                },
                r = &mut relay, if relay_err.is_none() => match r {
                    Ok(carrier) => return Ok(carrier),
                    Err(e) => relay_err = Some(e),
                },
            }
            if let (Some(d), Some(r)) = (&direct_err, &relay_err) {
                return Err(format!("direct: {d}; {r}"));
            }
        }
    }

    fn for_sessions(&self) -> Result<Shared2, String> {
        Ok(Shared2 {
            keys: Arc::new(MemberKeys::of(&self.join, &self.grant)?),
            plane: self.plane.clone(),
            queue: self.queue.clone(),
            limits: self.limits.clone(),
            stats: self.stats.clone(),
            counters: self.counters.clone(),
            tuning: self.tuning,
        })
    }

    /// Build one session: the manifest, the grants, the revocation list, the path, the
    /// handshake. Nothing of the session runs yet when this returns.
    async fn connect(&mut self) -> Result<Session, End> {
        let channel = hex_encode(&self.join.channel.0[..8]);
        let manifest = match self.plane.manifest().await {
            Ok(bytes) => match self.join.accept_manifest(&bytes) {
                Ok(m) => m,
                Err(e) => return Err(End::Fatal(EXIT_VERIFY, e)),
            },
            Err(PlaneError::Refused(404, _)) => return Err(End::Retry("the byte store does not know this channel".to_string())),
            Err(e) => return Err(End::Retry(e.to_string())),
        };
        let descriptor = manifest.descriptor.clone();
        let own = match verify_grant_for_wrap_channel(
            &descriptor,
            &self.grant,
            &self.join.holder.verifying_key().to_bytes(),
            &self.join.noise_public,
            self.join.mlkem.public(),
            now_unix(),
        ) {
            Ok(g) => g,
            Err(e) => return Err(End::Fatal(EXIT_REFUSED, format!("this member's grant is not valid any more: {e}"))),
        };
        let own_digest = own.digest();
        let own_expiry = own.grant.base.expires_at;
        // Revocation is required: no list, no session.
        let list = match revocation_list(&self.plane, &self.tuning, &descriptor).await {
            Ok(l) => l,
            Err(e) => return Err(End::Retry(format!("revocation state unavailable: {e}"))),
        };
        if list.contains(&own_digest) {
            return Err(End::Fatal(EXIT_REFUSED, "this member's grant was revoked".to_string()));
        }
        let mut carrier = match self.open_path(&descriptor, &manifest.body.edges, &manifest.body.edge_cas).await {
            Ok(c) => c,
            Err(e) => return Err(End::Retry(format!("cannot reach the provider: {e}"))),
        };
        let addr = carrier.remote;
        let conn = carrier.conn.clone();
        let handshake = async {
            let established = e2e_initiate(
                &mut carrier.send,
                &mut carrier.recv,
                &self.join.channel,
                &self.join.noise_private,
                &self.join.mlkem,
                &descriptor.noise,
                &descriptor.mlkem,
                &self.grant,
                &mut OsRng,
            )
            .await
            .map_err(|e| e.to_string())?;
            Ok::<_, String>(established)
        };
        let established = match tokio::time::timeout(HANDSHAKE_TIMEOUT, handshake).await {
            Ok(Ok(parts)) => parts,
            Ok(Err(reason)) => {
                self.counters.refused.fetch_add(1, Ordering::Relaxed);
                refused("wrap", &channel, Some(addr), &reason);
                conn.close(VarInt::from_u32(CLOSE_REFUSED), b"refused");
                return Err(End::Retry(format!("handshake with {addr} failed: {reason}")));
            }
            Err(_) => {
                self.counters.refused.fetch_add(1, Ordering::Relaxed);
                refused("wrap", &channel, Some(addr), "handshake timeout");
                conn.close(VarInt::from_u32(CLOSE_REFUSED), b"timeout");
                return Err(End::Retry(format!("handshake with {addr} timed out")));
            }
        };
        // The accepting side answers with its own grant; this side checks it like the other
        // side checked this one's.
        let peer = match verify_grant_for_wrap_channel(
            &descriptor,
            &established.payload,
            &descriptor.holder,
            &descriptor.noise,
            &descriptor.mlkem,
            now_unix(),
        ) {
            Ok(g) if list.contains(&g.digest()) => Err("the provider's grant is revoked".to_string()),
            Ok(g) => Ok(g),
            Err(e) => Err(format!("the provider's grant: {e}")),
        };
        let peer = match peer {
            Ok(g) => g,
            Err(reason) => {
                self.counters.refused.fetch_add(1, Ordering::Relaxed);
                refused("wrap", &channel, Some(addr), &reason);
                conn.close(VarInt::from_u32(CLOSE_REFUSED), b"refused");
                return Err(End::Retry(reason));
            }
        };
        // In this order: whoever sees the session counted as established sees it running too.
        self.counters.sessions.fetch_add(1, Ordering::Relaxed);
        self.counters.established.fetch_add(1, Ordering::Release);
        events::emit(
            events::PQ_E2E_ESTABLISHED,
            serde_json::json!({
                "side": "wrap", "channel": channel, "peer": carrier.remote.to_string(), "suite": SUITE_NAME,
                "path": carrier.path, "hop_key_exchange": HOP_KEY_EXCHANGE,
            }),
        );
        Ok(Session {
            carrier,
            established,
            descriptor,
            own_digest,
            own_expiry,
            peer_digest: peer.digest(),
            peer_expiry: peer.grant.base.expires_at,
        })
    }

    /// Keep a session up until `shutdown` turns true or the channel refuses this member for
    /// good. Returns the exit code and what to tell the user.
    ///
    /// There is one *current* session, which takes the requests of the entrances, and any
    /// number of *draining* ones: sessions past their key bound that finish the streams they
    /// carry. When the current session reports that it is past its bound, its successor is
    /// built first; once that attempt is over the predecessor takes no new stream and ends
    /// when its last stream does. A refusal for good (the grant revoked or expired) ends all
    /// of them.
    pub async fn run(mut self, mut shutdown: watch::Receiver<bool>) -> (i32, String) {
        let channel = hex_encode(&self.join.channel.0[..8]);
        let for_sessions = match self.for_sessions() {
            Ok(shared) => shared,
            Err(e) => return (EXIT_VERIFY, e),
        };
        let mut sessions: JoinSet<(u64, End)> = JoinSet::new();
        let (moved_on_tx, mut moved_on) = mpsc::unbounded_channel::<u64>();
        let mut next_id = 0u64;
        let mut current: Option<Current> = None;
        let mut want_successor = false;
        let mut pause = Duration::from_millis(500);
        let mut connect_at = Instant::now();
        let mut why = String::new();
        let fatal = loop {
            if *shutdown.borrow() {
                break None;
            }
            let draining = (sessions.len() as u64).saturating_sub(u64::from(current.is_some()));
            match &current {
                Some(c) => self.set_link("connected", &c.peer, c.path, draining),
                None => self.set_link("connecting", &why, "", draining),
            }
            if (current.is_none() || want_successor) && Instant::now() >= connect_at {
                let connected = tokio::select! {
                    c = self.connect() => c,
                    _ = stopped(&mut shutdown) => Err(End::Shutdown),
                };
                // Whatever came of the attempt, the session past its bound takes no new
                // stream from here on. The ones it carries stay with it.
                // Handing over is ordered: the old session stops taking requests first, then
                // the new one starts. A request is never taken by a session past its bound
                // while its successor is up, so every stream opened from here on runs under
                // the fresh keys.
                if want_successor {
                    if let Some(old) = current.take() {
                        let _ = old.retire.send(true);
                        let _ = tokio::time::timeout(Duration::from_secs(2), old.retired).await;
                    }
                    want_successor = false;
                }
                match connected {
                    Ok(session) => {
                        next_id += 1;
                        let (retire, retire_rx) = watch::channel(false);
                        let (retired_tx, retired) = oneshot::channel();
                        current = Some(Current {
                            id: next_id,
                            peer: session.carrier.remote.to_string(),
                            path: session.carrier.path,
                            since: Instant::now(),
                            retire,
                            retired,
                        });
                        why.clear();
                        sessions.spawn(crate::task_guard::tracked(run_session(
                            next_id,
                            session,
                            for_sessions.clone(),
                            moved_on_tx.clone(),
                            retire_rx,
                            retired_tx,
                            shutdown.clone(),
                        )));
                    }
                    Err(End::Shutdown) => break None,
                    Err(End::Fatal(code, message)) => break Some((code, message)),
                    Err(End::Retry(reason)) => {
                        eprintln!("ct-agent wrap: no session ({reason}); next attempt in {pause:?}");
                        why = reason;
                        connect_at = Instant::now() + pause;
                        pause = (pause * 2).min(Duration::from_secs(30));
                    }
                    Err(End::Rekey | End::DrainLimit) => connect_at = Instant::now(),
                }
                continue;
            }
            tokio::select! {
                Some(joined) = sessions.join_next(), if !sessions.is_empty() => {
                    let (id, end) = match joined {
                        Ok(done) => done,
                        Err(e) => (0, End::Retry(format!("a session task failed: {e}"))),
                    };
                    let was_current = current.as_ref().is_some_and(|c| c.id == id);
                    let lived = current.as_ref().map(|c| c.since.elapsed());
                    if was_current {
                        current = None;
                    }
                    match end {
                        End::Shutdown => {}
                        End::Fatal(code, message) => break Some((code, message)),
                        End::Rekey | End::DrainLimit => {
                            if was_current {
                                pause = Duration::from_millis(500);
                                connect_at = Instant::now();
                            }
                        }
                        End::Retry(reason) if was_current => {
                            if lived.is_some_and(|l| l > Duration::from_secs(30)) {
                                pause = Duration::from_millis(500);
                            }
                            eprintln!("ct-agent wrap: no session ({reason}); next attempt in {pause:?}");
                            why = reason;
                            connect_at = Instant::now() + pause;
                            pause = (pause * 2).min(Duration::from_secs(30));
                        }
                        End::Retry(reason) => eprintln!("ct-agent wrap: a session past its key bound ended early ({reason})"),
                    }
                }
                Some(id) = moved_on.recv() => {
                    if current.as_ref().is_some_and(|c| c.id == id) {
                        want_successor = true;
                        connect_at = Instant::now();
                    }
                }
                _ = tokio::time::sleep_until(connect_at), if current.is_none() => {}
                _ = stopped(&mut shutdown) => break None,
            }
        };
        match fatal {
            Some((code, message)) => {
                // Refused for good: nothing of this member's stays up, draining or not.
                sessions.shutdown().await;
                refused("wrap", &channel, None, &message);
                self.set_link("stopped", &message, "", 0);
                (code, message)
            }
            None => {
                // Every session watches `shutdown` itself and closes its path with a code;
                // a session that does not within five seconds is ended here.
                let _ = tokio::time::timeout(Duration::from_secs(5), async { while sessions.join_next().await.is_some() {} }).await;
                sessions.shutdown().await;
                self.set_link("stopped", "shutdown", "", 0);
                (0, String::new())
            }
        }
    }
}

/// The session the entrances' requests go to.
struct Current {
    id: u64,
    peer: String,
    path: &'static str,
    since: Instant,
    /// Turned true when a successor is ready (or could not be built): no new stream here.
    retire: watch::Sender<bool>,
    /// Completes when the session has stopped taking requests of the entrances for good.
    retired: oneshot::Receiver<()>,
}

/// One session of a member from the moment it is up to its end.
///
/// At its key bound the session says so on `moved_on` and keeps working until `retire` turns
/// true; from then on it opens no stream, and it ends when the last one it carries does.
async fn run_session(
    id: u64,
    session: Session,
    shared: Shared2,
    moved_on: mpsc::UnboundedSender<u64>,
    mut retire: watch::Receiver<bool>,
    retired: oneshot::Sender<()>,
    mut shutdown: watch::Receiver<bool>,
) -> (u64, End) {
    let Session { carrier, established, descriptor, own_digest, own_expiry, mut peer_digest, mut peer_expiry } = session;
    let Carrier { send, recv, conn, .. } = carrier;
    let (stop, stop_rx) = watch::channel(false);
    let (cut, cut_rx) = watch::channel(false);
    let stats = Arc::new(FwdStats::default());
    let (link, mut port) = match shared.tuning.inband {
        true => Some(fwd::renewal_link()).unzip(),
        false => (None, None),
    };
    let (plain, engine, closed_to_new) =
        fwd::spawn_initiator_handing_over(shared.queue.clone(), shared.limits.clone(), stats.clone(), stop_rx, cut_rx, link);
    // The keys in use are named by their handshake hash; a renewal is bound to it.
    let mut chain = established.handshake_hash;
    let (renewal, pump) = e2e_pump(established.transport, tokio::io::join(recv, send), plain);
    tokio::pin!(pump);
    let keys = shared.keys.clone();
    let mut completed = renewal.completed();
    let mut generation = *completed.borrow_and_update();
    // Whether the provider announced that it renews keys in-band.
    let mut peer_renews = false;
    // A renewal that was offered and not answered yet: its number, the handshake, and until
    // when the answer is waited for.
    let mut offered: Option<(u32, Initiator<'_>, Instant)> = None;
    // A renewal whose answer verified: this side sends under the new keys already and waits
    // for the provider to do the same.
    let mut moving: Option<(Renewed, Instant)> = None;
    let mut seq = 0u32;
    let mut failures = 0u32;
    let mut renew_at = Instant::now();
    let mut renewals = 0u64;
    let mut key_use = KeyUse::begin(0);
    let mut renew_check = tokio::time::interval(RENEWAL_CHECK);
    renew_check.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    // The engine's word that it is closed to new requests is passed on as it is: `retired`
    // is dropped (which is the message) when `closed_to_new` completes or this session ends.
    let mut retired = Some(retired);
    tokio::pin!(closed_to_new);
    let mut asked = false;
    let mut draining: Option<Draining> = None;
    let mut last_list = Instant::now();
    let mut tick = tokio::time::interval(Duration::from_secs(1));
    let mut drain_tick = drain_tick();
    let mut recheck = tokio::time::interval_at(Instant::now() + shared.tuning.recheck, shared.tuning.recheck);
    let mut fold = Fold::new();
    let end = loop {
        tokio::select! {
            _ = &mut pump => {
                break match peer_close_code(&conn) {
                    Some(CLOSE_REVOKED) => match revocation_list(&shared.plane, &shared.tuning, &descriptor).await {
                        Ok(l) if l.contains(&own_digest) => End::Fatal(EXIT_REFUSED, "this member's grant was revoked".to_string()),
                        _ if now_unix() >= own_expiry => End::Fatal(EXIT_REFUSED, "this member's grant has expired".to_string()),
                        _ => End::Retry("the provider ended the session: grant revoked".to_string()),
                    },
                    // The streams this session had left were reset at its drain limit and both
                    // directions ended in order: the end this side asked for.
                    _ if draining.as_ref().is_some_and(Draining::forced) => End::DrainLimit,
                    // The accepting side enforced its own drain limit (this session was past
                    // twice its key bound): its resets with the code rekey-drain are counted.
                    Some(CLOSE_DRAIN_LIMIT) => End::DrainLimit,
                    _ if stats.streams_cut.load(Ordering::Relaxed) > 0 => {
                        eprintln!("ct-agent wrap: session {id}: the provider reset its streams at the rekey drain limit (code rekey-drain); new connections use fresh keys");
                        End::DrainLimit
                    }
                    Some(CLOSE_REKEY) => End::Rekey,
                    // Its last stream is done: the end this session was waiting for.
                    _ if draining.is_some() => End::Rekey,
                    _ => End::Retry(lost(&conn)),
                };
            }
            _ = recheck.tick() => {
                match revocation_list(&shared.plane, &shared.tuning, &descriptor).await {
                    Ok(l) if l.contains(&own_digest) => break End::Fatal(EXIT_REFUSED, "this member's grant was revoked".to_string()),
                    Ok(l) if l.contains(&peer_digest) => break End::Retry("the provider's grant was revoked".to_string()),
                    Ok(_) => last_list = Instant::now(),
                    Err(e) if last_list.elapsed() > shared.tuning.revocation_max_age => {
                        break End::Retry(format!("revocation state unavailable: {e}"));
                    }
                    Err(_) => {}
                }
            }
            _ = tick.tick() => {
                fold.run(&stats, &shared.stats);
                let now = now_unix();
                if now >= own_expiry {
                    break End::Fatal(EXIT_REFUSED, "this member's grant has expired".to_string());
                }
                if now >= peer_expiry {
                    break End::Retry("the provider's grant has expired".to_string());
                }
            }
            _ = renew_check.tick(), if !asked => {
                let now = Instant::now();
                if offered.as_ref().is_some_and(|(_, _, deadline)| now >= *deadline) {
                    offered = None;
                    failures += 1;
                    renew_at = now + shared.tuning.renew_min_interval;
                    eprintln!("ct-agent wrap: session {id}: the provider did not answer a key renewal within {RENEWAL_TIMEOUT:?} (attempt {failures} of {RENEWAL_ATTEMPTS})");
                }
                if moving.as_ref().is_some_and(|(_, deadline)| now >= *deadline) {
                    // This side sends under the new keys already; there is no way back to
                    // the old ones, and a provider that does not follow is not one to wait
                    // for. The session is rebuilt.
                    break End::Retry("the provider did not complete a key renewal".to_string());
                }
                let (used, age) = (key_use.bytes(session_bytes(&stats)), key_use.age());
                let inband = peer_renews && port.is_some() && failures < RENEWAL_ATTEMPTS;
                if inband {
                    if offered.is_none() && moving.is_none() && now >= renew_at && renew::renew_due(&shared.tuning.rekey, used, age) {
                        seq = seq.wrapping_add(1);
                        let start = Initiator::start_renewal(
                            &keys.channel,
                            &keys.noise_private,
                            &keys.mlkem,
                            &descriptor.noise,
                            &descriptor.mlkem,
                            &keys.grant,
                            &chain,
                            &mut OsRng,
                        );
                        match (start, port.as_ref()) {
                            (Ok((initiator, message1)), Some(p)) => {
                                let _ = p.to_peer.send(Frame::Renewal { kind: RenewalKind::Offer, seq, body: message1 });
                                offered = Some((seq, initiator, now + RENEWAL_TIMEOUT));
                            }
                            (Err(e), _) => {
                                failures += 1;
                                renew_at = now + shared.tuning.renew_min_interval;
                                eprintln!("ct-agent wrap: session {id}: no key renewal ({e}; attempt {failures} of {RENEWAL_ATTEMPTS})");
                            }
                            (Ok(_), None) => {}
                        }
                    }
                } else if rekey_due(&shared.tuning.rekey, used, age, stats.streams_open.load(Ordering::Relaxed)) {
                    // No in-band renewal with this provider (it does not know it, it is
                    // switched off, or it failed too often): the keys are renewed the way
                    // they always were, by a successor session. This one drains.
                    if failures >= RENEWAL_ATTEMPTS {
                        eprintln!("ct-agent wrap: session {id}: in-band key renewal failed {failures} times; a new session takes over and this one drains");
                    }
                    asked = true;
                    let _ = moved_on.send(id);
                }
            }
            changed = completed.changed(), if generation != u64::MAX => {
                if changed.is_err() {
                    // The pump is gone; its end is reported above.
                    generation = u64::MAX;
                    continue;
                }
                let now = *completed.borrow_and_update();
                if now != generation {
                    generation = now;
                    if let Some((next, _)) = moving.take() {
                        // Both directions run under the new keys. The session is the one
                        // the renewal's handshake made.
                        chain = next.hash;
                        peer_digest = next.digest;
                        peer_expiry = next.expires_at;
                        key_use = KeyUse::begin(session_bytes(&stats));
                        failures = 0;
                        renewals += 1;
                        renew_at = Instant::now() + shared.tuning.renew_min_interval;
                        shared.counters.rekeys.fetch_add(1, Ordering::Relaxed);
                        shared.counters.renewed_inband.fetch_add(1, Ordering::Relaxed);
                        eprintln!(
                            "ct-agent wrap: session {id} renewed its keys in-band (renewal {renewals}); {} open stream(s) keep running",
                            stats.streams_open.load(Ordering::Relaxed)
                        );
                    }
                }
            }
            message = renew::next(&mut port) => {
                match message {
                    RenewalIn::PeerCapable => peer_renews = true,
                    RenewalIn::Message { kind: RenewalKind::Answer, seq: answered, body } => {
                        // An answer to anything but the offer that is waiting is late: the
                        // offer it belongs to was given up.
                        let Some((_, initiator, _)) = offered.take_if(|(n, _, _)| *n == answered) else { continue };
                        let installed = initiator.finish(&body).map_err(|e| e.to_string()).and_then(|(established, confirmation)| {
                            // The provider answers with its grant, as in the handshake that
                            // opened the session, and it is checked the same way.
                            let peer = verify_grant_for_wrap_channel(
                                &descriptor,
                                &established.payload,
                                &descriptor.holder,
                                &descriptor.noise,
                                &descriptor.mlkem,
                                now_unix(),
                            )
                            .map_err(|e| format!("the provider's grant: {e}"))?;
                            let next = Renewed { hash: established.handshake_hash, digest: peer.digest(), expires_at: peer.grant.base.expires_at };
                            renewal.install_initiator(established, &confirmation).map_err(|e| e.to_string())?;
                            Ok(next)
                        });
                        match installed {
                            Ok(next) => moving = Some((next, Instant::now() + RENEWAL_TIMEOUT)),
                            Err(reason) => {
                                failures += 1;
                                renew_at = Instant::now() + shared.tuning.renew_min_interval;
                                eprintln!("ct-agent wrap: session {id}: key renewal failed ({reason}; attempt {failures} of {RENEWAL_ATTEMPTS})");
                            }
                        }
                    }
                    RenewalIn::Message { kind: RenewalKind::Refuse, seq: refused, body } => {
                        if offered.take_if(|(n, _, _)| *n == refused).is_some() {
                            failures += 1;
                            renew_at = Instant::now() + shared.tuning.renew_min_interval;
                            let why = body.first().map_or("?", |b| RenewalRefusal::from_byte(*b).label());
                            eprintln!("ct-agent wrap: session {id}: the provider refused a key renewal ({why}; attempt {failures} of {RENEWAL_ATTEMPTS})");
                        }
                    }
                    // Only this side offers.
                    RenewalIn::Message { kind: RenewalKind::Offer, seq: theirs, .. } => {
                        if let Some(p) = port.as_ref() {
                            let _ = p.to_peer.send(Frame::Renewal { kind: RenewalKind::Refuse, seq: theirs, body: vec![RenewalRefusal::Other.as_byte()] });
                        }
                    }
                }
            }
            _ = drain_tick.tick(), if draining.is_some() => {
                let Some(drain) = draining.as_mut() else { continue };
                let (bytes, open) = (session_bytes(&stats), stats.streams_open.load(Ordering::Relaxed));
                match drain.step(&shared.tuning.drain_max, bytes) {
                    DrainStep::Nothing => {}
                    DrainStep::Warn(bound) => eprintln!(
                        "ct-agent wrap: warning: session {id} has used {} % of its rekey drain limit ({}); {open} stream(s) still open will be reset at the limit",
                        ct_common::ctwrap::drain::DRAIN_WARN_PERCENT,
                        drain.progress(bound, &shared.tuning.drain_max, bytes)
                    ),
                    DrainStep::Cut(bound) => {
                        eprintln!(
                            "ct-agent wrap: session {id} reached its rekey drain limit ({}); resetting {open} stream(s) (code rekey-drain), new connections use fresh keys",
                            drain.progress(bound, &shared.tuning.drain_max, bytes)
                        );
                        // The engine resets every stream and ends in order; the pump above
                        // ends with it. The grace bounds a peer that does not follow.
                        let _ = cut.send(true);
                    }
                    DrainStep::GraceOver => break End::DrainLimit,
                }
            }
            _ = &mut closed_to_new, if retired.is_some() => {
                retired = None;
            }
            changed = retire.changed(), if draining.is_none() => {
                if changed.is_ok() && *retire.borrow() {
                    draining = Some(Draining::begin(session_bytes(&stats)));
                    // A stop is a drain: no new stream, the open ones finish, then the engine
                    // ends and with it the pump above.
                    let _ = stop.send(true);
                    let open = stats.streams_open.load(Ordering::Relaxed);
                    if open > 0 {
                        eprintln!("ct-agent wrap: session {id} is past its key bound; it finishes {open} open stream(s), new ones use fresh keys");
                    }
                } else if changed.is_err() {
                    // Nobody can retire this session any more; it runs on as it is.
                    std::future::pending::<()>().await;
                }
            }
            _ = stopped(&mut shutdown) => {
                let _ = stop.send(true);
                break End::Shutdown;
            }
        }
    };
    drop(engine);
    fold.run(&stats, &shared.stats);
    shared.counters.sessions.fetch_sub(1, Ordering::Relaxed);
    let code = match &end {
        End::Rekey => {
            shared.counters.rekeys.fetch_add(1, Ordering::Relaxed);
            CLOSE_REKEY
        }
        End::DrainLimit => {
            shared.counters.rekeys.fetch_add(1, Ordering::Relaxed);
            shared.counters.drain_forced.fetch_add(1, Ordering::Relaxed);
            CLOSE_DRAIN_LIMIT
        }
        End::Fatal(..) => {
            shared.counters.revoked.fetch_add(1, Ordering::Relaxed);
            CLOSE_REVOKED
        }
        _ => CLOSE_NORMAL,
    };
    conn.close(VarInt::from_u32(code), if code == CLOSE_DRAIN_LIMIT { DRAIN_LIMIT_REASON.as_bytes() } else { b"" });
    (id, end)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_member_moves_on_at_a_bound_and_earlier_when_idle() {
        let p = RekeyPolicy::DEFAULT;
        let (gib, hour) = (1u64 << 30, Duration::from_secs(3600));
        assert!(!rekey_due(&p, 0, Duration::ZERO, 0));
        assert!(!rekey_due(&p, gib / 2, hour / 2, 0));
        // Past three quarters: only while no stream is open.
        assert!(rekey_due(&p, gib / 4 * 3, Duration::ZERO, 0));
        assert!(!rekey_due(&p, gib / 4 * 3, Duration::ZERO, 1));
        assert!(rekey_due(&p, 0, hour / 4 * 3, 0));
        assert!(!rekey_due(&p, 0, hour / 4 * 3, 5));
        // At a bound: regardless.
        assert!(rekey_due(&p, gib, Duration::ZERO, 9));
        assert!(rekey_due(&p, 0, hour, 9));
    }

    #[test]
    fn the_accepting_side_only_stops_new_streams_and_only_at_twice_a_bound() {
        let p = RekeyPolicy::DEFAULT;
        let (gib, hour) = (1u64 << 30, Duration::from_secs(3600));
        assert!(!backstop_due(&p, gib, hour), "at the bound the member moves on by itself");
        assert!(!backstop_due(&p, 2 * gib - 1, 2 * hour - Duration::from_secs(1)));
        assert!(backstop_due(&p, 2 * gib, Duration::ZERO));
        assert!(backstop_due(&p, 0, 2 * hour));
    }

    #[test]
    fn a_drain_always_has_a_limit_and_the_default_is_two_hours_or_2_gib() {
        let d = Tuning::default().drain_max;
        assert_eq!((d.max_age(), d.max_bytes()), (Duration::from_secs(7200), 2 << 30));
        assert_eq!(d, DrainPolicy::DEFAULT);
    }

    /// The steps of a draining session against a limit of ten minutes and 256 MiB, on a clock the test
    /// moves: nothing below 80 %, one warning, the cut at the limit and not a tick before,
    /// then the grace.
    #[tokio::test(start_paused = true)]
    async fn a_draining_session_warns_once_at_80_percent_and_is_cut_at_the_time_limit_not_before() {
        let policy = DrainPolicy::new(600, 256 << 20).unwrap();
        let mut d = Draining::begin(5000);
        assert_eq!(d.step(&policy, 5000), DrainStep::Nothing);
        tokio::time::advance(Duration::from_secs(479)).await;
        assert_eq!(d.step(&policy, 5000), DrainStep::Nothing);
        assert!(!d.forced());
        tokio::time::advance(Duration::from_secs(1)).await;
        assert_eq!(d.step(&policy, 5000), DrainStep::Warn(DrainBound::Time), "80 % of ten minutes");
        assert_eq!(d.progress(DrainBound::Time, &policy, 5100), "time: 480 of 600 s, 100 of 268435456 bytes");
        tokio::time::advance(Duration::from_secs(60)).await;
        assert_eq!(d.step(&policy, 5000), DrainStep::Nothing, "the warning is said once");
        tokio::time::advance(Duration::from_millis(59_999)).await;
        assert_eq!(d.step(&policy, 5000), DrainStep::Nothing, "one millisecond before the limit nothing is cut");
        assert!(!d.forced());
        tokio::time::advance(Duration::from_millis(1)).await;
        assert_eq!(d.step(&policy, 5000), DrainStep::Cut(DrainBound::Time));
        assert!(d.forced());
        assert_eq!(d.step(&policy, 5000), DrainStep::Nothing, "the cut is asked for once; then the session waits for the end in order");
        tokio::time::advance(CUT_GRACE - Duration::from_millis(1)).await;
        assert_eq!(d.step(&policy, 5000), DrainStep::Nothing);
        tokio::time::advance(Duration::from_millis(1)).await;
        assert_eq!(d.step(&policy, 5000), DrainStep::GraceOver);
    }

    /// The byte bound counts what the session carried since the drain began, not before, and
    /// ends the drain when the time bound is far away.
    #[tokio::test(start_paused = true)]
    async fn a_draining_session_is_cut_at_the_byte_limit_whichever_comes_first() {
        let policy = DrainPolicy::new(600, 256 << 20).unwrap();
        let before: u64 = 900 << 20;
        let mut d = Draining::begin(before);
        tokio::time::advance(Duration::from_secs(5)).await;
        assert_eq!(d.step(&policy, before), DrainStep::Nothing, "what the session carried before the drain does not count");
        assert_eq!(d.step(&policy, before + 214_748_364), DrainStep::Nothing);
        assert_eq!(d.step(&policy, before + 214_748_365), DrainStep::Warn(DrainBound::Bytes), "80 % of 256 MiB");
        assert_eq!(d.step(&policy, before + (256 << 20) - 1), DrainStep::Nothing, "one byte before the limit nothing is cut");
        assert!(!d.forced());
        assert_eq!(d.step(&policy, before + (256 << 20)), DrainStep::Cut(DrainBound::Bytes));
        assert_eq!(d.used(before + (256 << 20)), (5, 256 << 20));
        // A drain that reaches a bound without passing 80 % first (a burst between two
        // looks) is cut all the same.
        let mut burst = Draining::begin(0);
        assert_eq!(burst.step(&policy, 300 << 20), DrainStep::Cut(DrainBound::Bytes));
        // Time first, when time comes first.
        let mut slow = Draining::begin(0);
        tokio::time::advance(Duration::from_secs(600)).await;
        assert_eq!(slow.step(&policy, 1), DrainStep::Cut(DrainBound::Time));
    }

    #[test]
    fn rate_limit_sources_are_addresses_and_ipv6_prefixes() {
        let a: SocketAddr = "192.0.2.1:1000".parse().unwrap();
        let b: SocketAddr = "192.0.2.1:2000".parse().unwrap();
        let c: SocketAddr = "192.0.2.2:1000".parse().unwrap();
        assert_eq!(source_key(a), source_key(b), "the port does not make a new source");
        assert_ne!(source_key(a), source_key(c));
        let v6a: SocketAddr = "[2001:db8:1:2::1]:1".parse().unwrap();
        let v6b: SocketAddr = "[2001:db8:1:2:ffff::9]:1".parse().unwrap();
        let v6c: SocketAddr = "[2001:db8:1:3::1]:1".parse().unwrap();
        assert_eq!(source_key(v6a), source_key(v6b), "one /64 is one source");
        assert_ne!(source_key(v6a), source_key(v6c));
        let mapped: SocketAddr = "[::ffff:192.0.2.1]:1".parse().unwrap();
        assert_eq!(source_key(mapped), source_key(a));
    }
}
