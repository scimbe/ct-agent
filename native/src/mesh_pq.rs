//! Profile `mesh-pq` in the agent: the hybrid suite `ct-e2e/1` (X25519 and ML-KEM-768) for
//! channel sessions and for the tunnels of `ct-client`, switched on per process by
//! configuration (`ct_common::ctwrap::mesh` has the protocol).
//!
//! **Without configuration nothing changes.** With none of the variables below set (or both
//! modes `classic`) every call site takes the branch it always took and calls the classic
//! function directly; no first frame is inspected and no byte differs.
//!
//! **`pq-required` is the default of a plane the profile is configured for.** Pinning the
//! channel peers (`CT_MESH_PQ_PEERS`) without saying a mode means `pq-required` for channel
//! sessions; pinning the tunnel clients (`CT_TUNNEL_PQ_CLIENTS`) means it for tunnels.
//! `classic` on such a plane has to be asked for by name. `pq-accept` and `pq-prefer` are the
//! two steps of a rollout and still answer classic handshakes, so they are accepted only
//! with the day the transition ends; the agent warns at start while one is in force, shows
//! it in `ct-agent mesh-pq status`, and from that day on runs `pq-required` whatever the
//! configuration still says (`ct_common::ctwrap::mesh::ModePolicy`).
//!
//! | variable | meaning |
//! |---|---|
//! | `CT_MESH_E2E` | channel sessions: `classic`, `pq-accept`, `pq-prefer`, `pq-required`. Unset: `pq-required` if `CT_MESH_PQ_PEERS` is set, `classic` otherwise |
//! | `CT_MESH_E2E_UNTIL` | the day (`YYYY-MM-DD`, UTC, at most 90 days ahead) a `pq-accept`/`pq-prefer` on channel sessions ends; required with those two, an error with the others |
//! | `CT_TUNNEL_E2E` | tunnels this agent serves as Origin: the same four values; an Origin only responds, so `pq-accept` and `pq-prefer` both mean "answer either suite". Unset: `pq-required` if `CT_TUNNEL_PQ_CLIENTS` is set, `classic` otherwise |
//! | `CT_TUNNEL_E2E_UNTIL` | the same deadline for tunnels |
//! | `CT_MESH_PQ_KEY` | file with this node's ML-KEM key (`ct-mesh-pq-key:v1:...`), from `ct-agent mesh-pq keygen`; required as soon as one of the two modes is not `classic` |
//! | `CT_MESH_PQ_PEERS` | file with one `ct-mesh-pq-peer:v1:...` line per channel peer; required when `CT_MESH_E2E` is not `classic` |
//! | `CT_TUNNEL_PQ_CLIENTS` | optional file of client descriptors: the Origin then answers only these clients under `ct-e2e/1`; without it every client that holds the capability, as in the classic tunnel |
//! | `CT_MESH_PQ_REKEY_BYTES`, `CT_MESH_PQ_REKEY_SECS` | a `ct-e2e/1` channel session is ended, to be rebuilt with fresh keys, after this many bytes or seconds (default 1 GiB and 3600 s; `0` switches that limit off) |
//! | `CT_TUNNEL_PQ_HANDSHAKES_PER_10S` | ceiling on `ct-e2e/1` tunnel handshakes this Origin answers per 10 s, for relayed streams and, as a separate bucket, for the direct listener (default 200); one direct client address (an IPv6 /64) gets an eighth of it |
//!
//! Rollout of a mesh, node by node: `classic` → `pq-accept` everywhere → `pq-prefer`
//! everywhere → `pq-required` everywhere; rollback is the same list backwards. Two nodes one
//! step apart always get a session; two steps apart (`classic` against an initiating
//! `pq-prefer`/`pq-required`) fail closed.
//!
//! A peer that is missing from `CT_MESH_PQ_PEERS`: in `pq-accept` the session with it stays
//! classic (this node could not answer `ct-e2e/1` for it anyway); in `pq-prefer` and
//! `pq-required` the session is refused before any byte is sent. There is no fallback from
//! `ct-e2e/1` to the classic suite anywhere.

use std::future::Future;
use std::io;
use std::path::Path;
use std::pin::Pin;
use std::sync::OnceLock;
use std::task::{Context, Poll};
use std::time::Duration;

use ct_common::ctwrap::e2e::{GateKey, RekeyPolicy, WindowKemGate, DEFAULT_HANDSHAKE_READ_TIMEOUT};
use ct_common::ctwrap::mesh::{
    self, FirstFrame, MeshE2eMode, MeshPq, MeshPqPeer, MeshPqPeers, MeshSuite, ModePolicy, TunnelAdmission,
    TunnelClients,
};
use ct_common::ctwrap::mlkem::MlKemKeypair;
use ct_common::delivery::SessionCaps;
use ct_common::noise::read_frame;
use ct_common::upgrade::UpgradeCoordinator;
use snow::TransportState;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

type BoxError = Box<dyn std::error::Error + Send + Sync>;

/// Bound on a `ct-e2e/1` channel handshake, like the classic one's (#126).
pub const MESH_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);

/// What this process was configured with. Built once, from the environment.
pub struct MeshPqSettings {
    /// Channel sessions: the configured mode and, for a transition, its end.
    pub mesh: ModePolicy,
    /// Tunnels served as Origin: likewise.
    pub tunnel: ModePolicy,
    /// Unix time, for the end of a transition. The system clock outside tests.
    clock: fn() -> u64,
    key: MlKemKeypair,
    peers: MeshPqPeers,
    tunnel_clients: Option<MeshPqPeers>,
    rekey: Option<RekeyLimits>,
    tunnel_gate: WindowKemGate<fn() -> u64>,
    /// The same budget for the direct listener (F1): keyed by the client's address, so one
    /// anonymous client can use up only its own share; `per_window` stays its bound in all, and
    /// it is a bucket of its own, so a flood at the direct port cannot starve relayed streams.
    direct_gate: WindowKemGate<fn() -> u64>,
}

impl std::fmt::Debug for MeshPqSettings {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "MeshPqSettings {{ mesh: {}, tunnel: {}, peers: {}, .. }}",
            self.mesh.configured(),
            self.tunnel.configured(),
            self.peers.len()
        )
    }
}

/// When a `ct-e2e/1` channel session ends to be rebuilt. `None` in a field: that limit is off.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RekeyLimits {
    pub max_bytes: Option<u64>,
    pub max_age: Option<Duration>,
}

impl RekeyLimits {
    /// 1 GiB or one hour, whichever comes first (`ct_common::ctwrap::e2e::RekeyPolicy::DEFAULT`).
    pub const DEFAULT: RekeyLimits =
        RekeyLimits { max_bytes: Some(RekeyPolicy::DEFAULT.max_bytes), max_age: Some(RekeyPolicy::DEFAULT.max_age) };
}

fn ten_second_window() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() / 10)
        .unwrap_or(0)
}

fn parse_limit(name: &str, raw: Option<String>, default: u64) -> Result<Option<u64>, String> {
    let value = match raw {
        None => default,
        Some(s) => s.parse::<u64>().map_err(|_| format!("{name}={s:?} is not a whole number"))?,
    };
    Ok((value != 0).then_some(value))
}

impl MeshPqSettings {
    /// Build the settings from `get` (the environment). `Ok(None)`: both planes are classic.
    /// Every malformed or missing value is an error; nothing is guessed.
    pub fn from_lookup(get: impl Fn(&str) -> Option<String>) -> Result<Option<Self>, String> {
        Self::from_lookup_at(get, system_now)
    }

    /// [`MeshPqSettings::from_lookup`] with the clock that decides when a transition ends.
    pub fn from_lookup_at(get: impl Fn(&str) -> Option<String>, clock: fn() -> u64) -> Result<Option<Self>, String> {
        let now = clock();
        // A plane the profile is configured for (its peers or clients are pinned) runs
        // pq-required unless a mode says otherwise; a transition needs its end.
        let policy = |mode_var: &str, until_var: &str, pinned_var: &str| -> Result<ModePolicy, String> {
            ModePolicy::resolve(
                mode_var,
                get(mode_var).as_deref(),
                until_var,
                get(until_var).as_deref(),
                get(pinned_var).is_some(),
                now,
            )
            .map_err(|e| e.to_string())
        };
        let mesh = policy("CT_MESH_E2E", "CT_MESH_E2E_UNTIL", "CT_MESH_PQ_PEERS")?;
        let tunnel = policy("CT_TUNNEL_E2E", "CT_TUNNEL_E2E_UNTIL", "CT_TUNNEL_PQ_CLIENTS")?;
        let (mesh_mode, tunnel_mode) = (mesh.configured(), tunnel.configured());
        if mesh_mode == MeshE2eMode::Classic && tunnel_mode == MeshE2eMode::Classic {
            return Ok(None);
        }
        let key_path = get("CT_MESH_PQ_KEY").ok_or(
            "CT_MESH_PQ_KEY is required when CT_MESH_E2E or CT_TUNNEL_E2E is not \"classic\": the file with this \
             node's ML-KEM key (create it with `ct-agent mesh-pq keygen`)",
        )?;
        let key = mesh::read_key_file(Path::new(&key_path)).map_err(|e| format!("CT_MESH_PQ_KEY {key_path}: {e}"))?;
        let peers = if mesh_mode == MeshE2eMode::Classic {
            MeshPqPeers::new()
        } else {
            let path = get("CT_MESH_PQ_PEERS").ok_or(
                "CT_MESH_PQ_PEERS is required when CT_MESH_E2E is not \"classic\": the file with one \
                 ct-mesh-pq-peer:v1 line per channel peer",
            )?;
            mesh::read_peers_file(Path::new(&path)).map_err(|e| format!("CT_MESH_PQ_PEERS {path}: {e}"))?
        };
        let tunnel_clients = match get("CT_TUNNEL_PQ_CLIENTS") {
            None => None,
            Some(path) => Some(
                mesh::read_peers_file(Path::new(&path)).map_err(|e| format!("CT_TUNNEL_PQ_CLIENTS {path}: {e}"))?,
            ),
        };
        let max_bytes =
            parse_limit("CT_MESH_PQ_REKEY_BYTES", get("CT_MESH_PQ_REKEY_BYTES"), RekeyPolicy::DEFAULT.max_bytes)?;
        let max_age = parse_limit(
            "CT_MESH_PQ_REKEY_SECS",
            get("CT_MESH_PQ_REKEY_SECS"),
            RekeyPolicy::DEFAULT.max_age.as_secs(),
        )?
        .map(Duration::from_secs);
        let rekey = (max_bytes.is_some() || max_age.is_some()).then_some(RekeyLimits { max_bytes, max_age });
        let per_window =
            parse_limit("CT_TUNNEL_PQ_HANDSHAKES_PER_10S", get("CT_TUNNEL_PQ_HANDSHAKES_PER_10S"), 200)?
                .ok_or("CT_TUNNEL_PQ_HANDSHAKES_PER_10S must not be 0")?;
        let per_window = u32::try_from(per_window).map_err(|_| "CT_TUNNEL_PQ_HANDSHAKES_PER_10S is too large")?;
        Ok(Some(Self {
            mesh,
            tunnel,
            clock,
            key,
            peers,
            tunnel_clients,
            rekey,
            // A relayed tunnel stream has no source this agent could tell apart (the Edge is
            // the peer of every stream), so the per-source limit is the total.
            tunnel_gate: WindowKemGate::new(per_window, per_window, ten_second_window as fn() -> u64),
            direct_gate: WindowKemGate::new(
                (per_window / DIRECT_SHARE_DIVISOR).max(1),
                per_window,
                ten_second_window as fn() -> u64,
            ),
        }))
    }

    /// What a channel session with the member `peer_noise` runs under. `Ok(None)`: classic,
    /// the classic call. See the module doc for a peer that is not pinned.
    pub fn channel_pq(&self, peer_noise: &[u8; 32]) -> io::Result<Option<MeshPq<'_>>> {
        // The mode in force now: a transition past its end is pq-required.
        let mode = self.mesh_mode();
        if mode == MeshE2eMode::Classic {
            return Ok(None);
        }
        match self.peers.get(peer_noise) {
            Some(peer_mlkem) => Ok(Some(MeshPq { mode, own_mlkem: &self.key, peer_mlkem, binding: [0u8; 32] })),
            None if mode == MeshE2eMode::PqAccept => Ok(None),
            None => Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!(
                    "CT_MESH_E2E={} but CT_MESH_PQ_PEERS has no descriptor for the channel peer with Noise key \
                     {}..; no session, and no classic one instead",
                    self.mesh.describe((self.clock)()),
                    ct_common::hex::encode(&peer_noise[..8])
                ),
            )),
        }
    }

    /// The mode of channel sessions in force now.
    pub fn mesh_mode(&self) -> MeshE2eMode {
        self.mesh.effective((self.clock)())
    }

    /// The mode of tunnels in force now.
    pub fn tunnel_mode(&self) -> MeshE2eMode {
        self.tunnel.effective((self.clock)())
    }

    /// What `ct-agent mesh-pq status --json` prints: per plane the configured mode, the mode
    /// in force, where it comes from and, for a transition, its end and what is left of it.
    pub fn status(&self) -> serde_json::Value {
        let now = (self.clock)();
        let plane = |policy: &ModePolicy, pinned: Option<usize>| {
            serde_json::json!({
                "configured": policy.configured().as_str(),
                "effective": policy.effective(now).as_str(),
                "default": policy.is_default(),
                "transition": policy.until().is_some(),
                "until": policy.until(),
                "remaining_secs": policy.remaining(now),
                "answers_classic": policy.effective(now).accepts_classic(),
                "pinned": pinned,
                "text": policy.describe(now),
            })
        };
        serde_json::json!({
            "channel_sessions": plane(&self.mesh, Some(self.peers.len())),
            "tunnels": plane(&self.tunnel, self.tunnel_clients.as_ref().map(MeshPqPeers::len)),
        })
    }

    /// The warnings of this configuration: one line per plane that runs a transition.
    pub fn warnings(&self) -> Vec<String> {
        let now = (self.clock)();
        [self.mesh.warning("channel sessions", now), self.tunnel.warning("tunnels", now)].into_iter().flatten().collect()
    }

    /// The rekey limits of a `ct-e2e/1` channel session.
    pub fn rekey(&self) -> Option<RekeyLimits> {
        self.rekey
    }

    /// This node's descriptor for the Noise key `noise_public`.
    pub fn descriptor(&self, noise_public: [u8; 32]) -> MeshPqPeer {
        MeshPqPeer { noise: noise_public, mlkem: self.key.public().clone() }
    }
}

fn system_now() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

static SETTINGS: OnceLock<Result<Option<MeshPqSettings>, String>> = OnceLock::new();

tokio::task_local! {
    /// Settings for the current task instead of the process settings; see [`with_settings`].
    static TASK_SETTINGS: Option<&'static MeshPqSettings>;
}

/// Run `fut` with `settings` in place of the process settings. A process has one
/// configuration, so nothing in the agent calls this; it exists for tests that hold several
/// mesh nodes with different modes in one process. It covers the task it is awaited on, not
/// tasks spawned from inside `fut`.
pub async fn with_settings<F: Future>(settings: Option<&'static MeshPqSettings>, fut: F) -> F::Output {
    TASK_SETTINGS.scope(settings, fut).await
}

/// The settings of this process, read from the environment on first use. An invalid
/// configuration is an error on every call: a node whose `CT_MESH_E2E` cannot be honoured
/// opens no session at all rather than a classic one.
pub fn current() -> io::Result<Option<&'static MeshPqSettings>> {
    if let Ok(settings) = TASK_SETTINGS.try_with(|s| *s) {
        return Ok(settings);
    }
    match SETTINGS.get_or_init(|| MeshPqSettings::from_lookup(|k| std::env::var(k).ok())) {
        Ok(settings) => Ok(settings.as_ref()),
        Err(e) => Err(io::Error::new(io::ErrorKind::InvalidInput, format!("ct-agent mesh-pq: {e}"))),
    }
}

/// [`MeshPqSettings::channel_pq`] of the process settings.
pub fn channel_pq(peer_noise: &[u8; 32]) -> io::Result<Option<MeshPq<'static>>> {
    match current()? {
        None => Ok(None),
        Some(settings) => settings.channel_pq(peer_noise),
    }
}

/// The rekey limits that go with `pq` (`None` for a classic session).
pub fn rekey_for(pq: Option<&MeshPq<'_>>) -> Option<RekeyLimits> {
    pq?;
    // A caller that built its own `MeshPq` without process settings gets the profile default.
    current().ok().flatten().map_or(Some(RekeyLimits::DEFAULT), |s| s.rekey())
}

/// The startup line that says what this process runs, or `None` when both planes are classic.
pub fn startup_line() -> io::Result<Option<String>> {
    Ok(current()?.map(|s| {
        let now = (s.clock)();
        let mut line = format!(
            "ct-agent mesh-pq: channel sessions {} ({} pinned peers), tunnels {}{}",
            s.mesh.describe(now),
            s.peers.len(),
            s.tunnel.describe(now),
            match &s.tunnel_clients {
                Some(c) => format!(" ({} pinned clients)", c.len()),
                None => String::new(),
            }
        );
        for warning in s.warnings() {
            line.push_str(&format!("\nct-agent mesh-pq: {warning}"));
        }
        line
    }))
}

/// `ct-agent mesh-pq status`: what the configuration of this environment means right now.
/// `Ok(None)`: both planes are classic.
pub fn status(json: bool) -> io::Result<Option<String>> {
    Ok(current()?.map(|s| {
        let status = s.status();
        if json {
            return status.to_string();
        }
        let mut text = format!(
            "channel sessions  {}\ntunnels           {}",
            status["channel_sessions"]["text"].as_str().unwrap_or_default(),
            status["tunnels"]["text"].as_str().unwrap_or_default()
        );
        for warning in s.warnings() {
            text.push_str(&format!("\n{warning}"));
        }
        text
    }))
}

fn log_suite(what: &str, suite: MeshSuite, mode: MeshE2eMode) {
    eprintln!("ct-agent mesh-pq: {what} runs {} (mode {mode})", suite.label());
    crate::events::emit(
        crate::events::MESH_PQ_SESSION,
        serde_json::json!({ "what": what, "suite": suite.label(), "mode": mode.as_str() }),
    );
}

/// The channel handshake of one side under `pq`, bounded by [`MESH_HANDSHAKE_TIMEOUT`].
pub async fn channel_handshake<W, R>(
    send: &mut W,
    recv: &mut R,
    initiate: bool,
    own_noise_private: &[u8; 32],
    peer_noise_public: &[u8; 32],
    pq: &MeshPq<'_>,
    what: &str,
) -> io::Result<(TransportState, MeshSuite)>
where
    W: AsyncWrite + Unpin,
    R: AsyncRead + Unpin,
{
    let handshake = async {
        if initiate {
            mesh::mesh_initiate(send, recv, own_noise_private, peer_noise_public, SessionCaps::NONE, Some(pq)).await
        } else {
            mesh::mesh_respond_verified(send, recv, own_noise_private, peer_noise_public, SessionCaps::NONE, Some(pq))
                .await
        }
    };
    let session = tokio::time::timeout(MESH_HANDSHAKE_TIMEOUT, handshake)
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "mesh-pq channel handshake timed out"))??;
    log_suite(what, session.suite, pq.mode);
    Ok((session.transport, session.suite))
}

/// `ct_common::a2a::establish_direct_session` under `pq` (`None`: that function itself).
pub async fn direct_session<W, R>(
    send: W,
    recv: R,
    initiator: bool,
    own_noise_private: &[u8; 32],
    peer_noise_public: &[u8; 32],
    pq: Option<MeshPq<'_>>,
) -> io::Result<(TransportState, R, W)>
where
    W: AsyncWrite + Unpin,
    R: AsyncRead + Unpin,
{
    let Some(pq) = pq else {
        return ct_common::a2a::establish_direct_session(send, recv, initiator, own_noise_private, peer_noise_public)
            .await;
    };
    let established =
        mesh::establish_direct_session(send, recv, initiator, own_noise_private, peer_noise_public, Some(&pq));
    let (transport, recv, send, suite) = tokio::time::timeout(MESH_HANDSHAKE_TIMEOUT, established)
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "mesh-pq direct handshake timed out"))??;
    log_suite("direct channel session", suite, pq.mode);
    Ok((transport, recv, send))
}

/// `ct_common::a2a::establish_direct_over_duplex` under `pq`.
pub async fn direct_over_duplex<S>(
    stream: S,
    initiator: bool,
    own_noise_private: &[u8; 32],
    peer_noise_public: &[u8; 32],
    pq: Option<MeshPq<'_>>,
) -> io::Result<(TransportState, tokio::io::ReadHalf<S>, tokio::io::WriteHalf<S>)>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let (recv, send) = tokio::io::split(stream);
    direct_session(send, recv, initiator, own_noise_private, peer_noise_public, pq).await
}

/// `ct_common::upgrade::run_upgradable_session_initiator` under `pq` (`None`: that function
/// itself, with the same arguments).
#[allow(clippy::too_many_arguments)]
pub async fn upgradable_initiator<RW, RR, P, DR, DW, DF, DFut, EF, EFut>(
    mut relay_send: RW,
    mut relay_recv: RR,
    local: P,
    own_noise_private: &[u8; 32],
    peer_noise_public: &[u8; 32],
    coord: UpgradeCoordinator,
    now: u64,
    pq: Option<MeshPq<'_>>,
    discover_direct: DF,
    accept_and_establish: EF,
) -> io::Result<()>
where
    RW: AsyncWrite + Unpin,
    RR: AsyncRead + Unpin,
    P: AsyncRead + AsyncWrite + Unpin,
    DR: AsyncRead + Unpin,
    DW: AsyncWrite + Unpin,
    DF: FnOnce() -> DFut,
    DFut: std::future::Future<Output = Option<String>>,
    EF: FnOnce() -> EFut,
    EFut: std::future::Future<Output = Option<(TransportState, DR, DW)>>,
{
    let Some(pq) = pq else {
        return ct_common::upgrade::run_upgradable_session_initiator(
            relay_send,
            relay_recv,
            local,
            own_noise_private,
            peer_noise_public,
            coord,
            now,
            discover_direct,
            accept_and_establish,
        )
        .await;
    };
    let (relay_ts, suite) = channel_handshake(
        &mut relay_send,
        &mut relay_recv,
        true,
        own_noise_private,
        peer_noise_public,
        &pq,
        "relay channel session",
    )
    .await?;
    ct_common::upgrade::run_upgradable_session_initiator_established(
        relay_ts,
        relay_send,
        relay_recv,
        RekeyLocal::new(local, rekey_for(Some(&pq)).filter(|_| suite == MeshSuite::CtE2e1)),
        *peer_noise_public,
        coord,
        now,
        discover_direct,
        move |_expected_peer: [u8; 32]| accept_and_establish(),
    )
    .await
}

/// `ct_common::upgrade::run_upgradable_session_responder_verified` under `pq` (`None`: that
/// function itself, with the same arguments).
#[allow(clippy::too_many_arguments)]
pub async fn upgradable_responder_verified<RW, RR, P, DR, DW, DF, DFut, EF, EFut>(
    mut relay_send: RW,
    mut relay_recv: RR,
    local: P,
    own_noise_private: &[u8; 32],
    peer_noise_public: &[u8; 32],
    coord: UpgradeCoordinator,
    now: u64,
    pq: Option<MeshPq<'_>>,
    dial_probe: DF,
    dial_and_establish: EF,
) -> io::Result<()>
where
    RW: AsyncWrite + Unpin,
    RR: AsyncRead + Unpin,
    P: AsyncRead + AsyncWrite + Unpin,
    DR: AsyncRead + Unpin,
    DW: AsyncWrite + Unpin,
    DF: FnOnce(String) -> DFut,
    DFut: std::future::Future<Output = bool>,
    EF: FnOnce(String, [u8; 32]) -> EFut,
    EFut: std::future::Future<Output = Option<(TransportState, DR, DW)>>,
{
    let Some(pq) = pq else {
        return ct_common::upgrade::run_upgradable_session_responder_verified(
            relay_send,
            relay_recv,
            local,
            own_noise_private,
            peer_noise_public,
            coord,
            now,
            dial_probe,
            dial_and_establish,
        )
        .await;
    };
    let (relay_ts, suite) = channel_handshake(
        &mut relay_send,
        &mut relay_recv,
        false,
        own_noise_private,
        peer_noise_public,
        &pq,
        "relay channel session",
    )
    .await?;
    let expected_peer = *peer_noise_public;
    ct_common::upgrade::run_upgradable_session_responder_established(
        relay_ts,
        relay_send,
        relay_recv,
        RekeyLocal::new(local, rekey_for(Some(&pq)).filter(|_| suite == MeshSuite::CtE2e1)),
        coord,
        now,
        dial_probe,
        move |endpoint: String| dial_and_establish(endpoint, expected_peer),
    )
    .await
}

/// The error a session ends with when it reached a rekey limit.
pub const REKEY_REASON: &str =
    "ct-e2e/1 session reached its rekey limit and ends here; the next session runs a fresh handshake";

/// The exit status of a one-shot `ct-agent channel` whose session ended at its rekey limit
/// (EX_TEMPFAIL): a supervisor can tell it from a crash, and a restart is the right answer.
pub const REKEY_EXIT: i32 = 75;

/// Whether a channel command ended because its ct-e2e/1 session reached the rekey limit.
pub fn is_rekey_end(e: &(dyn std::error::Error + 'static)) -> bool {
    e.downcast_ref::<io::Error>().is_some_and(|io| io.to_string() == REKEY_REASON)
}

/// The local side of a channel session with the rekey limits of `ct-e2e/1` on it.
///
/// `ct-e2e/1` has no in-band rekey: a session that carried [`RekeyLimits::max_bytes`] or
/// lived for [`RekeyLimits::max_age`] is ended, and whoever keeps the channel up (the forward
/// initiator's reconnect, the serve loop) builds the next one with a fresh handshake. The
/// limit shows as a read error of the local side with [`REKEY_REASON`], which every session
/// runner already turns into a bounded session end. Without limits this passes everything
/// through.
pub struct RekeyLocal<P> {
    inner: P,
    max_bytes: Option<u64>,
    bytes: u64,
    deadline: Option<Pin<Box<tokio::time::Sleep>>>,
    /// The parked reader, woken when a write takes the session over the byte limit: a side
    /// that only receives would otherwise never look at the limit again.
    parked_reader: Option<std::task::Waker>,
}

impl<P> RekeyLocal<P> {
    /// `limits = None`: a pass-through.
    pub fn new(inner: P, limits: Option<RekeyLimits>) -> Self {
        Self {
            inner,
            max_bytes: limits.and_then(|l| l.max_bytes),
            bytes: 0,
            deadline: limits.and_then(|l| l.max_age).map(|age| Box::pin(tokio::time::sleep(age))),
            parked_reader: None,
        }
    }

    fn rekey_error() -> io::Error {
        io::Error::other(REKEY_REASON)
    }
}

impl<P: AsyncRead + Unpin> AsyncRead for RekeyLocal<P> {
    fn poll_read(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        if self.max_bytes.is_some_and(|max| self.bytes >= max) {
            return Poll::Ready(Err(Self::rekey_error()));
        }
        if let Some(deadline) = self.deadline.as_mut() {
            if deadline.as_mut().poll(cx).is_ready() {
                // Stays elapsed: every later read reports the limit again.
                return Poll::Ready(Err(Self::rekey_error()));
            }
        }
        let before = buf.filled().len();
        let polled = Pin::new(&mut self.inner).poll_read(cx, buf);
        match &polled {
            Poll::Ready(Ok(())) => {
                self.bytes = self.bytes.saturating_add((buf.filled().len() - before) as u64);
            }
            Poll::Pending if self.max_bytes.is_some() => self.parked_reader = Some(cx.waker().clone()),
            _ => {}
        }
        polled
    }
}

impl<P: AsyncWrite + Unpin> AsyncWrite for RekeyLocal<P> {
    fn poll_write(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
        let polled = Pin::new(&mut self.inner).poll_write(cx, buf);
        if let Poll::Ready(Ok(n)) = &polled {
            self.bytes = self.bytes.saturating_add(*n as u64);
            if self.max_bytes.is_some_and(|max| self.bytes >= max) {
                if let Some(reader) = self.parked_reader.take() {
                    reader.wake();
                }
            }
        }
        polled
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

/// How a tunnel stream opened, as far as the Origin has dealt with it.
pub enum TunnelOpening {
    /// A classic `Noise_IK` message 1, exactly what `read_frame` returned; the classic
    /// responder code continues with it.
    Classic(Vec<u8>),
    /// A completed `ct-e2e/1` handshake.
    Pq(TransportState),
}

/// One direct-listener source gets this fraction of `CT_TUNNEL_PQ_HANDSHAKES_PER_10S` (at least 1).
const DIRECT_SHARE_DIVISOR: u32 = 8;

/// Where a tunnel stream came from, as far as the PQ admission gate can tell.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TunnelSource {
    /// Through the Edge: every stream has the Edge as its peer, so there is one source.
    Relayed,
    /// Straight to the direct listener, from this address.
    Direct(std::net::IpAddr),
}

impl TunnelSource {
    /// The gate key. An IPv6 client is keyed by its /64 (one subscriber holds a whole /64, and
    /// would otherwise get a fresh key for every handshake); an IPv4-mapped one by its IPv4.
    fn gate_key(self) -> GateKey {
        match self {
            TunnelSource::Relayed => GateKey::source(b"relayed tunnel stream"),
            TunnelSource::Direct(ip) => {
                let ip = match ip {
                    std::net::IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or(std::net::IpAddr::V6(v6), std::net::IpAddr::V4),
                    v4 => v4,
                };
                match ip {
                    std::net::IpAddr::V4(v4) => GateKey::source(&[&b"direct4"[..], &v4.octets()].concat()),
                    std::net::IpAddr::V6(v6) => GateKey::source(&[&b"direct6"[..], &v6.octets()[..8]].concat()),
                }
            }
        }
    }
}

/// Read the opening of a tunnel stream as the Origin.
///
/// With `settings` absent or the tunnel mode `classic` this is `read_frame` and nothing else.
/// Otherwise the first frame decides: a classic message 1 is handed back if the mode still
/// accepts it and refused with a `pq_refused` frame if not; a `ct-e2e/1` preamble is answered
/// with the whole `ct-e2e/1` handshake. `check_classic_payload` is the direct-connect token
/// check, run before message 2 as in the classic path.
pub async fn read_tunnel_opening_with<W, R, C>(
    settings: Option<&MeshPqSettings>,
    send: &mut W,
    recv: &mut R,
    origin_keys: &[[u8; 32]],
    source: TunnelSource,
    check_classic_payload: C,
) -> Result<TunnelOpening, BoxError>
where
    W: AsyncWrite + Unpin,
    R: AsyncRead + Unpin,
    C: FnOnce(&[u8]) -> bool,
{
    let Some(settings) = settings.filter(|s| s.tunnel.configured() != MeshE2eMode::Classic) else {
        return Ok(TunnelOpening::Classic(read_frame(recv).await?));
    };
    // The mode in force for this handshake: a transition past its end is pq-required.
    let tunnel_mode = settings.tunnel_mode();
    match mesh::read_first_frame(recv).await? {
        FirstFrame::Classic(message1) if tunnel_mode.accepts_classic() => Ok(TunnelOpening::Classic(message1)),
        FirstFrame::Classic(_) => {
            let refused = mesh::tunnel_refuse_classic(send).await;
            Err(format!(
                "CT_TUNNEL_E2E={}: classic tunnel handshake refused ({refused})",
                settings.tunnel.describe((settings.clock)())
            )
            .into())
        }
        FirstFrame::PqPreamble => {
            let clients = match &settings.tunnel_clients {
                Some(pinned) => TunnelClients::Pinned(pinned),
                None => TunnelClients::Bearer,
            };
            let admission = TunnelAdmission {
                gate: match source {
                    TunnelSource::Relayed => &settings.tunnel_gate,
                    TunnelSource::Direct(_) => &settings.direct_gate,
                },
                source: source.gate_key(),
                read_timeout: DEFAULT_HANDSHAKE_READ_TIMEOUT,
            };
            let session =
                mesh::tunnel_respond(send, recv, origin_keys, &settings.key, clients, admission, check_classic_payload)
                    .await
                    .map_err(|e| format!("ct-e2e/1 tunnel handshake failed: {e}"))?;
            log_suite("tunnel", MeshSuite::CtE2e1, tunnel_mode);
            Ok(TunnelOpening::Pq(session.transport))
        }
    }
}

/// [`read_tunnel_opening_with`] under the process settings.
pub async fn read_tunnel_opening<W, R, C>(
    send: &mut W,
    recv: &mut R,
    origin_keys: &[[u8; 32]],
    source: TunnelSource,
    check_classic_payload: C,
) -> Result<TunnelOpening, BoxError>
where
    W: AsyncWrite + Unpin,
    R: AsyncRead + Unpin,
    C: FnOnce(&[u8]) -> bool,
{
    read_tunnel_opening_with(current()?, send, recv, origin_keys, source, check_classic_payload).await
}

/// `ct-agent mesh-pq keygen`: create the key file `path` (never overwriting one).
pub fn keygen(path: &str) -> Result<(), String> {
    mesh::write_new_key_file(Path::new(path), &mesh::generate_key()).map_err(|e| e.to_string())
}

/// `ct-agent mesh-pq descriptor`: the descriptor of the key file `path` for the Noise public
/// key `noise_public`.
pub fn descriptor(path: &str, noise_public: [u8; 32]) -> Result<MeshPqPeer, String> {
    let key = mesh::read_key_file(Path::new(path)).map_err(|e| e.to_string())?;
    Ok(MeshPqPeer { noise: noise_public, mlkem: key.public().clone() })
}

/// The X25519 public key of the Noise private key `noise_private`.
pub fn noise_public_of(noise_private: &[u8; 32], path: &str) -> Result<[u8; 32], String> {
    let key = mesh::read_key_file(Path::new(path)).map_err(|e| e.to_string())?;
    Ok(MeshPqPeer::of(noise_private, &key).noise)
}

#[cfg(test)]
#[path = "mesh_pq_tests.rs"]
mod tests;

/// Write the node's ML-KEM key in the format of `CT_MESH_PQ_KEY` (0600, replaced atomically).
pub fn write_mesh_key(path: &std::path::Path, seed: &[u8; 64]) -> std::io::Result<()> {
    let text = ct_common::ctwrap::mesh::encode_key_file(&ct_common::ctwrap::mlkem::MlKemKeypair::from_seed(seed)).map_err(|e| std::io::Error::other(e.0))?;
    crate::secret_file::write_private(path, text.as_bytes())
}

/// Write the `CT_MESH_PQ_PEERS` file of one channel: one descriptor per peer.
pub fn write_peers<'a>(path: &std::path::Path, peers: impl Iterator<Item = ([u8; 32], &'a [u8])>) -> std::io::Result<()> {
    let mut text = String::new();
    for (noise, mlkem) in peers {
        let mlkem = ct_common::ctwrap::mlkem::MlKemPublicKey::from_bytes(mlkem).map_err(|_| std::io::Error::new(std::io::ErrorKind::InvalidData, "a peer's ML-KEM key is not valid"))?;
        text.push_str(&ct_common::ctwrap::mesh::MeshPqPeer { noise, mlkem }.encode());
        text.push('\n');
    }
    crate::secret_file::write_private(path, text.as_bytes())
}


