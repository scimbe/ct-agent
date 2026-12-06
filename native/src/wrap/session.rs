//! The session between `wrap` and `expose`: one QUIC connection to a pinned certificate, one
//! `ct-e2e/1` handshake on its one stream, the forward engine inside.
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
//! Keys are renewed by rebuilding the session ([`RekeyPolicy`]: 1 GiB or 1 h). A session past
//! three quarters of either bound is rebuilt at the first moment no stream is open; one that
//! reaches a bound is rebuilt regardless.

use std::collections::HashMap;
use std::io;
use std::net::SocketAddr;
use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use ct_common::ctwrap::channel_id::WrapChannelDescriptor;
use ct_common::ctwrap::e2e::{e2e_initiate, e2e_respond, Admission, Authorized, E2eError, GateKey, RekeyPolicy, SUITE_NAME};
use ct_common::ctwrap::grant::{authorize_handshake_peer, verify_grant_for_wrap_channel, SignedChannelGrantV2};
use quinn::VarInt;
use rand::rngs::OsRng;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use tokio::sync::watch;
use tokio::time::Instant;

use super::fwd::{self, FwdStats, Limits, OpenQueue, Resolver};
use super::fwd_wire::{Proto, ResetCode};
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
/// QUIC application close code: the session is being rebuilt for fresh keys.
pub const CLOSE_REKEY: u32 = 78;

const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(20);
const DIAL_TIMEOUT: Duration = Duration::from_secs(8);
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
}

impl Default for Tuning {
    fn default() -> Self {
        Self { rekey: RekeyPolicy::DEFAULT, recheck: plane::REVOCATION_RECHECK, revocation_max_age: plane::REVOCATION_MAX_AGE }
    }
}

/// Resolves when `rx` turns true. A sender that is gone can never ask for a stop: then this
/// never resolves.
pub(crate) async fn stopped(rx: &mut watch::Receiver<bool>) {
    if rx.wait_for(|s| *s).await.is_err() {
        std::future::pending::<()>().await;
    }
}

/// Whether a session with `bytes` carried and `age` must be rebuilt now.
fn rebuild_due(policy: &RekeyPolicy, bytes: u64, age: Duration, streams_open: u64) -> bool {
    if policy.must_rebuild(bytes, age) {
        return true;
    }
    let soft = RekeyPolicy { max_bytes: policy.max_bytes / 4 * 3, max_age: policy.max_age / 4 * 3 };
    streams_open == 0 && soft.must_rebuild(bytes, age)
}

fn session_bytes(stats: &FwdStats) -> u64 {
    stats.bytes_in.load(Ordering::Relaxed).saturating_add(stats.bytes_out.load(Ordering::Relaxed))
}

/// Adds what one session counted to the counters of the whole process, tick by tick.
struct Fold {
    last: [u64; 6],
}

impl Fold {
    fn new() -> Self {
        Self { last: [0; 6] }
    }

    fn run(&mut self, session: &FwdStats, total: &FwdStats) {
        let pairs = [
            (&session.bytes_in, &total.bytes_in),
            (&session.bytes_out, &total.bytes_out),
            (&session.streams_total, &total.streams_total),
            (&session.streams_refused, &total.streams_refused),
            (&session.datagrams_in, &total.datagrams_in),
            (&session.datagrams_out, &total.datagrams_out),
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
}

/// A running `expose`: its two listeners and the tasks behind them.
pub struct Running {
    /// Address of the session listener (UDP).
    pub quic: SocketAddr,
    /// Address of the byte store (TCP).
    pub plane: SocketAddr,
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
    crate::transport::install_crypto_provider();
    let cert = CertificateDer::from(shared.state.tls_cert.clone());
    let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(shared.state.tls_key.to_vec()));
    let mut config = ct_common::tls_provider::quic_server_config(vec![cert], key).map_err(io::Error::other)?;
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
    let resolver: Arc<dyn Resolver> = Arc::new(ExposeResolver {
        targets: config.targets().map_err(io::Error::other)?.into_iter().map(|t| ((t.name.clone(), t.proto), t)).collect(),
        policy: config.policy(),
        observe: shared.observe,
    });
    let endpoint = server_endpoint(&shared, listen).map_err(|e| io::Error::new(e.kind(), format!("session listener {listen}: {e}")))?;
    let quic = endpoint.local_addr()?;
    let http = tokio::net::TcpListener::bind(plane_listen)
        .await
        .map_err(|e| io::Error::new(e.kind(), format!("byte store listener {plane_listen}: {e}")))?;
    let plane_addr = http.local_addr()?;

    let mut tasks = Vec::new();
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
        if let Err(e) = axum::serve(http, app).with_graceful_shutdown(stop).await {
            eprintln!("ct-agent expose: byte store listener ended: {e}");
        }
    }));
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

fn source_key(addr: SocketAddr) -> GateKey {
    match addr.ip() {
        std::net::IpAddr::V4(ip) => GateKey::source(&ip.octets()),
        // One /64 is one source: an attacker with a prefix does not get 2^64 budgets.
        std::net::IpAddr::V6(ip) => match ip.to_ipv4_mapped() {
            Some(v4) => GateKey::source(&v4.octets()),
            None => GateKey::source(&ip.octets()[..8]),
        },
    }
}

fn refused(side: &str, channel: &str, source: Option<SocketAddr>, reason: &str) {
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

/// One connection on the accepting side, from the first packet to the end of the session.
async fn serve_member(
    shared: Arc<Shared>,
    incoming: quinn::Incoming,
    resolver: Arc<dyn Resolver>,
    limits: Limits,
    tuning: Tuning,
    mut shutdown: watch::Receiver<bool>,
) {
    let source = incoming.remote_address();
    let channel = hex_encode(&shared.channel.0[..8]);
    let handshake = async {
        let conn = incoming.await.map_err(|e| format!("transport: {e}"))?;
        let (mut send, mut recv) = conn.accept_bi().await.map_err(|e| format!("transport: {e}"))?;
        let mut member: Option<SignedChannelGrantV2> = None;
        let mut why: Option<String> = None;
        let own = shared.own_grant();
        let result = e2e_respond(
            &mut send,
            &mut recv,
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
        if result.is_err() {
            // The refusal (pq_refused, busy) is on the stream: let it reach the peer before
            // the connection is closed under it. Bounded, so a peer that never reads holds
            // this slot two seconds and no longer.
            let _ = send.finish();
            let _ = tokio::time::timeout(Duration::from_secs(2), send.stopped()).await;
        }
        match (result, member) {
            (Ok(established), Some(member)) => Ok((conn, send, recv, established, member)),
            (Ok(_), None) => Err((Some(conn), "no grant".to_string(), false)),
            (Err(e), _) => {
                let revoked = why.as_deref() == Some("grant revoked");
                let reason = match (why, &e) {
                    (Some(w), _) => w,
                    (None, E2eError::PqRefused(r)) => format!("pq_refused: {}", r.label()),
                    (None, e) => e.to_string(),
                };
                Err((Some(conn), reason, revoked))
            }
        }
        .map_err(|(conn, reason, revoked)| {
            if let Some(conn) = conn {
                let code = if revoked { CLOSE_REVOKED } else { CLOSE_REFUSED };
                conn.close(VarInt::from_u32(code), b"refused");
            }
            reason
        })
    };
    let (conn, send, recv, established, member) = match tokio::time::timeout(HANDSHAKE_TIMEOUT, handshake).await {
        Ok(Ok(parts)) => parts,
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
    let digest = member.digest();
    let expires_at = member.grant.base.expires_at;
    let holder = hex_encode(&member.grant.base.holder[..8]);
    shared.counters.established.fetch_add(1, Ordering::Relaxed);
    shared.counters.sessions.fetch_add(1, Ordering::Relaxed);
    events::emit(
        events::PQ_E2E_ESTABLISHED,
        serde_json::json!({ "side": "expose", "channel": channel, "member": holder, "suite": SUITE_NAME }),
    );

    let (stop, stop_rx) = watch::channel(false);
    let stats = Arc::new(FwdStats::default());
    let (plain, engine) = fwd::spawn_acceptor(resolver, &holder, limits, stats.clone(), stop_rx);
    let pump = ct_common::noise::noise_pump(established.transport, tokio::io::join(recv, send), plain);
    tokio::pin!(pump);
    let started = Instant::now();
    let mut revocations = shared.revocations.subscribe();
    let mut tick = tokio::time::interval(Duration::from_secs(1));
    let mut fold = Fold::new();
    let (code, why): (u32, &str) = loop {
        tokio::select! {
            _ = &mut pump => break (CLOSE_NORMAL, "closed"),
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
                if rebuild_due(&tuning.rekey, session_bytes(&stats), started.elapsed(), stats.streams_open.load(Ordering::Relaxed)) {
                    break (CLOSE_REKEY, "rekey");
                }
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
    conn.close(VarInt::from_u32(code), why.as_bytes());
    shared.counters.sessions.fetch_sub(1, Ordering::Relaxed);
    match code {
        CLOSE_REVOKED => {
            shared.counters.revoked.fetch_add(1, Ordering::Relaxed);
            refused("expose", &channel, Some(source), &format!("session ended: grant {why}"));
        }
        CLOSE_REKEY => {
            shared.counters.rekeys.fetch_add(1, Ordering::Relaxed);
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

enum End {
    Shutdown,
    /// The process ends with this exit code and message.
    Fatal(i32, String),
    /// Try again after a pause; the string says why there is no session.
    Retry(String),
    /// Rebuild at once.
    Rekey,
}

impl Client {
    fn set_link(&self, state: &str, detail: &str) {
        let mut link = self.link.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        if link.state != state || link.detail != detail {
            *link = Link { state: state.to_string(), since: now_unix(), detail: detail.to_string() };
        }
    }

    /// The current revocation list, verified, or why there is none.
    async fn revocations(&self, descriptor: &WrapChannelDescriptor) -> Result<RevocationList, String> {
        let bytes = match tokio::time::timeout(self.tuning.recheck.max(Duration::from_secs(2)), self.plane.revocations()).await {
            Ok(Ok(b)) => b,
            Ok(Err(e)) => return Err(e.to_string()),
            Err(_) => return Err("byte store unreachable: timeout".to_string()),
        };
        RevocationList::verify(descriptor, &bytes, now_unix(), self.tuning.revocation_max_age)
    }

    pub(crate) async fn dial(&self, edges: &[String], cas: &[Vec<u8>]) -> Result<(quinn::Connection, SocketAddr), String> {
        let mut last = "the manifest names no address".to_string();
        for edge in edges {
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
                    // fails the TLS handshake. There is no path without a pin.
                    let pinned = CertificateDer::from(ca.clone());
                    match tokio::time::timeout(DIAL_TIMEOUT, crate::transport::dial_quic(addr, pinned)).await {
                        Ok(Ok(conn)) => return Ok((conn, addr)),
                        Ok(Err(e)) => last = format!("{addr}: {e}"),
                        Err(_) => last = format!("{addr}: no answer within {DIAL_TIMEOUT:?}"),
                    }
                }
            }
        }
        Err(last)
    }

    /// One session, from the manifest to its end.
    async fn attempt(&mut self, shutdown: &mut watch::Receiver<bool>) -> End {
        let channel = hex_encode(&self.join.channel.0[..8]);
        let manifest = match self.plane.manifest().await {
            Ok(bytes) => match self.join.accept_manifest(&bytes) {
                Ok(m) => m,
                Err(e) => return End::Fatal(EXIT_VERIFY, e),
            },
            Err(PlaneError::Refused(404, _)) => return End::Retry("the byte store does not know this channel".to_string()),
            Err(e) => return End::Retry(e.to_string()),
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
            Err(e) => return End::Fatal(EXIT_REFUSED, format!("this member's grant is not valid any more: {e}")),
        };
        let own_digest = own.digest();
        let own_expiry = own.grant.base.expires_at;
        // Revocation is required: no list, no session.
        let list = match self.revocations(&descriptor).await {
            Ok(l) => l,
            Err(e) => return End::Retry(format!("revocation state unavailable: {e}")),
        };
        if list.contains(&own_digest) {
            return End::Fatal(EXIT_REFUSED, "this member's grant was revoked".to_string());
        }
        let (conn, addr) = match self.dial(&manifest.body.edges, &manifest.body.edge_cas).await {
            Ok(c) => c,
            Err(e) => return End::Retry(format!("cannot reach the provider: {e}")),
        };
        let handshake = async {
            let (mut send, mut recv) = conn.open_bi().await.map_err(|e| format!("transport: {e}"))?;
            let established = e2e_initiate(
                &mut send,
                &mut recv,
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
            Ok::<_, String>((send, recv, established))
        };
        let (send, recv, established) = match tokio::time::timeout(HANDSHAKE_TIMEOUT, handshake).await {
            Ok(Ok(parts)) => parts,
            Ok(Err(reason)) => {
                self.counters.refused.fetch_add(1, Ordering::Relaxed);
                refused("wrap", &channel, Some(addr), &reason);
                conn.close(VarInt::from_u32(CLOSE_REFUSED), b"refused");
                return End::Retry(format!("handshake with {addr} failed: {reason}"));
            }
            Err(_) => {
                self.counters.refused.fetch_add(1, Ordering::Relaxed);
                refused("wrap", &channel, Some(addr), "handshake timeout");
                conn.close(VarInt::from_u32(CLOSE_REFUSED), b"timeout");
                return End::Retry(format!("handshake with {addr} timed out"));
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
                return End::Retry(reason);
            }
        };
        let (peer_digest, peer_expiry) = (peer.digest(), peer.grant.base.expires_at);
        self.counters.established.fetch_add(1, Ordering::Relaxed);
        self.counters.sessions.fetch_add(1, Ordering::Relaxed);
        events::emit(
            events::PQ_E2E_ESTABLISHED,
            serde_json::json!({ "side": "wrap", "channel": channel, "peer": addr.to_string(), "suite": SUITE_NAME }),
        );
        self.set_link("connected", &addr.to_string());

        let (stop, stop_rx) = watch::channel(false);
        let stats = Arc::new(FwdStats::default());
        let (plain, engine) = fwd::spawn_initiator(self.queue.clone(), self.limits.clone(), stats.clone(), stop_rx);
        let pump = ct_common::noise::noise_pump(established.transport, tokio::io::join(recv, send), plain);
        tokio::pin!(pump);
        let started = Instant::now();
        let mut last_list = Instant::now();
        let mut tick = tokio::time::interval(Duration::from_secs(1));
        let mut recheck = tokio::time::interval_at(Instant::now() + self.tuning.recheck, self.tuning.recheck);
        let mut fold = Fold::new();
        let end = loop {
            tokio::select! {
                _ = &mut pump => {
                    break match conn.close_reason() {
                        Some(quinn::ConnectionError::ApplicationClosed(c)) if c.error_code == VarInt::from_u32(CLOSE_REKEY) => End::Rekey,
                        Some(quinn::ConnectionError::ApplicationClosed(c)) if c.error_code == VarInt::from_u32(CLOSE_REVOKED) => {
                            match self.revocations(&descriptor).await {
                                Ok(l) if l.contains(&own_digest) => End::Fatal(EXIT_REFUSED, "this member's grant was revoked".to_string()),
                                _ if now_unix() >= own_expiry => End::Fatal(EXIT_REFUSED, "this member's grant has expired".to_string()),
                                _ => End::Retry("the provider ended the session: grant revoked".to_string()),
                            }
                        }
                        Some(e) => End::Retry(format!("session lost: {e}")),
                        None => End::Retry("session ended".to_string()),
                    };
                }
                _ = recheck.tick() => {
                    match self.revocations(&descriptor).await {
                        Ok(l) if l.contains(&own_digest) => break End::Fatal(EXIT_REFUSED, "this member's grant was revoked".to_string()),
                        Ok(l) if l.contains(&peer_digest) => break End::Retry("the provider's grant was revoked".to_string()),
                        Ok(_) => last_list = Instant::now(),
                        Err(e) if last_list.elapsed() > self.tuning.revocation_max_age => {
                            break End::Retry(format!("revocation state unavailable: {e}"));
                        }
                        Err(_) => {}
                    }
                }
                _ = tick.tick() => {
                    fold.run(&stats, &self.stats);
                    let now = now_unix();
                    if now >= own_expiry {
                        break End::Fatal(EXIT_REFUSED, "this member's grant has expired".to_string());
                    }
                    if now >= peer_expiry {
                        break End::Retry("the provider's grant has expired".to_string());
                    }
                    if rebuild_due(&self.tuning.rekey, session_bytes(&stats), started.elapsed(), stats.streams_open.load(Ordering::Relaxed)) {
                        break End::Rekey;
                    }
                }
                _ = stopped(shutdown) => {
                    let _ = stop.send(true);
                    break End::Shutdown;
                }
            }
        };
        drop(engine);
        fold.run(&stats, &self.stats);
        self.counters.sessions.fetch_sub(1, Ordering::Relaxed);
        let code = match &end {
            End::Rekey => {
                self.counters.rekeys.fetch_add(1, Ordering::Relaxed);
                CLOSE_REKEY
            }
            End::Fatal(..) => {
                self.counters.revoked.fetch_add(1, Ordering::Relaxed);
                CLOSE_REVOKED
            }
            _ => CLOSE_NORMAL,
        };
        conn.close(VarInt::from_u32(code), b"");
        end
    }

    /// Keep a session up until `shutdown` turns true or the channel refuses this member for
    /// good. Returns the exit code and what to tell the user.
    pub async fn run(mut self, mut shutdown: watch::Receiver<bool>) -> (i32, String) {
        let mut pause = Duration::from_millis(500);
        loop {
            if *shutdown.borrow() {
                self.set_link("stopped", "shutdown");
                return (0, String::new());
            }
            self.set_link("connecting", "");
            let began = Instant::now();
            match self.attempt(&mut shutdown).await {
                End::Shutdown => {
                    self.set_link("stopped", "shutdown");
                    return (0, String::new());
                }
                End::Fatal(code, message) => {
                    refused("wrap", &hex_encode(&self.join.channel.0[..8]), None, &message);
                    self.set_link("stopped", &message);
                    return (code, message);
                }
                End::Rekey => {
                    pause = Duration::from_millis(500);
                    continue;
                }
                End::Retry(reason) => {
                    if began.elapsed() > Duration::from_secs(30) {
                        pause = Duration::from_millis(500);
                    }
                    eprintln!("ct-agent wrap: no session ({reason}); next attempt in {pause:?}");
                    self.set_link("connecting", &reason);
                    tokio::select! {
                        _ = tokio::time::sleep(pause) => {}
                        _ = stopped(&mut shutdown) => {}
                    }
                    pause = (pause * 2).min(Duration::from_secs(30));
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_session_is_rebuilt_at_a_bound_and_earlier_when_idle() {
        let p = RekeyPolicy::DEFAULT;
        let (gib, hour) = (1u64 << 30, Duration::from_secs(3600));
        assert!(!rebuild_due(&p, 0, Duration::ZERO, 0));
        assert!(!rebuild_due(&p, gib / 2, hour / 2, 0));
        // Past three quarters: only while no stream is open.
        assert!(rebuild_due(&p, gib / 4 * 3, Duration::ZERO, 0));
        assert!(!rebuild_due(&p, gib / 4 * 3, Duration::ZERO, 1));
        assert!(rebuild_due(&p, 0, hour / 4 * 3, 0));
        assert!(!rebuild_due(&p, 0, hour / 4 * 3, 5));
        // At a bound: regardless.
        assert!(rebuild_due(&p, gib, Duration::ZERO, 9));
        assert!(rebuild_due(&p, 0, hour, 9));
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
