//! The persistent "serve" admission cluster (#200): how an accept-side member with
//! `CT_CHANNEL_SERVE` set stays parked and handles many successive peers concurrently.
//!
//! Herausgeloest aus `channel_run/mod.rs` (Konsolidierungsprogramm, Modulsplit Schnitt 5,
//! #38): admit -> serve, the shared per-member context, and the concurrency-bounding loop
//! that drives them. `run_channel_join_command` (still in `mod.rs`) builds the
//! [`ServeSessionCtx`] once and hands `admit_one_peer`/`serve_admitted_session` to
//! [`serve_loop_concurrent`] as closures.
//!
//! Reiner Verschiebeschnitt: kein Verhalten geaendert. Sichtbarkeiten wurden nur so weit
//! geoeffnet, wie der Umzug es verlangt (`ServeSessionCtx`'s Felder eingeschlossen -- seine
//! Konstruktion bleibt in `mod.rs`'s `run_channel_join_command`).

use super::*;

/// #200: the owned, `Send + Sync` context a persistent serve member needs to run each of its
/// concurrent sessions independently of the parking loop. Built ONCE (cloning the config's
/// request/holder/ladders + cert, and binding the shared direct listener) so each spawned session
/// borrows only from an `Arc<ServeSessionCtx>` and never from the loop's stack.
pub(crate) struct ServeSessionCtx {
    pub(crate) request: ChannelJoinRequest,
    pub(crate) holder: SigningKey,
    pub(crate) role: ChannelRole,
    pub(crate) own_noise_private: [u8; 32],
    pub(crate) broker_addr: SocketAddr,
    pub(crate) relay_addr: SocketAddr,
    pub(crate) broker_ladder: Vec<ChannelDialRung>,
    pub(crate) relay_ladder: Vec<ChannelDialRung>,
    /// The raw `CT_CHANNEL_BROKER` / `CT_CHANNEL_RELAY` / `CT_CHANNEL_FRONT_DOOR` values the
    /// ladders above were resolved from: the key under which [`ladder_known`] looks up the
    /// address the background refresher learned last.
    pub(crate) broker_raw: String,
    pub(crate) relay_raw: String,
    pub(crate) front_door_raw: Option<String>,
    /// Re-resolves those names in the background (the ladders' names with a front-door cert,
    /// else the plain broker/relay names, ct-agent#360); `None` when every value is an IP literal.
    pub(crate) join_refresh: Option<JoinRefresher>,
    pub(crate) front_door_cert: Option<CertificateDer<'static>>,
    /// Bound once (Accept + not relay-only) and cloned per session; `None` for relay-only members
    /// (they can't be dialed directly) — those serve purely over the edge relay.
    pub(crate) listener: Option<Endpoint>,
    /// #104, mirrors [`ChannelJoinCliConfig::direct_upgrade`] (`CT_CHANNEL_DIRECT_UPGRADE`).
    pub(crate) direct_upgrade: bool,
    /// ct-agent#22 (b), mirrors [`ChannelJoinCliConfig::accept_race`] (`CT_CHANNEL_ACCEPT_RACE`).
    pub(crate) accept_race: bool,
    /// #292, mirrors [`ChannelJoinCliConfig::peer_pin`] (`CT_CHANNEL_PEER_PIN`).
    pub(crate) peer_pin: Option<PeerPin>,
}

impl ServeSessionCtx {
    /// Build the context of a persistent serve member from its config -- the ONE place that
    /// copies the raw join names next to the ladders and starts the background refresher.
    /// Must be called inside the runtime (the refresher is a spawned task, aborted with the
    /// context).
    pub(crate) fn from_cfg(
        cfg: &ChannelJoinCliConfig,
        request: ChannelJoinRequest,
        listener: Option<Endpoint>,
    ) -> Self {
        let broker_ladder = cfg.broker_ladder();
        let relay_ladder = cfg.relay_ladder();
        let join_refresh = cfg.spawn_join_refresher();
        Self {
            request,
            holder: cfg.holder.clone(),
            role: cfg.role,
            own_noise_private: cfg.own_noise_private,
            broker_addr: cfg.broker_addr,
            relay_addr: cfg.relay_addr,
            broker_ladder,
            relay_ladder,
            broker_raw: cfg.broker_raw.clone(),
            relay_raw: cfg.relay_raw.clone(),
            front_door_raw: cfg.front_door_raw.clone(),
            join_refresh,
            front_door_cert: cfg.front_door_cert.clone(),
            listener,
            direct_upgrade: cfg.direct_upgrade,
            accept_race: cfg.accept_race,
            peer_pin: cfg.peer_pin.clone(),
        }
    }

    /// `start` (one of the two ladders) with the addresses the refresher learned last.
    fn known(&self, start: &[ChannelDialRung], direct_raw: &str) -> Vec<ChannelDialRung> {
        ladder_known(start, direct_raw, self.front_door_raw.as_deref())
    }
}

/// #200: present the grant to the broker and park until the edge pairs the NEXT peer, returning that
/// peer's admission. This is the sequential part of the serve loop — only one admission is ever
/// parked, so the pairer is never asked to hold two accepts for one channel. Mirrors the admission
/// half of [`run_one_admission_session`], reading from the shared `Arc` instead of borrowed config.
///
/// A **refused** outcome (a clean broker round-trip whose answer is "no") is turned into an `Err`
/// here — not returned as `Ok(ChannelJoinOutcome::Refused)` — so [`serve_loop_concurrent`] routes it
/// through its existing error/backoff path instead of its `Ok(work) => spawn(..)` path. Before this,
/// a refusal-as-a-value was indistinguishable from a real admission at that match: it got spawned as
/// a full session (through `channel_local()`'s "--serve mode" setup and the rest of
/// [`run_channel_join_with_admission`]) only to immediately fail there with the very same "refused
/// the channel join" message — resetting `consecutive_refusals` to 0 on every attempt (since the
/// outer loop saw `Ok`, not `Err`) and so **never** engaging #231's exponential backoff for this
/// failure mode. Live-observed via #248: a channel's outer loop hammering `admit_one_peer` at a near-
/// zero-backoff rate whenever every admission attempt came back refused-as-a-value, spawning (and
/// immediately discarding) hundreds of sessions an hour instead of backing off between attempts.
pub(crate) async fn admit_one_peer(ctx: &ServeSessionCtx) -> Result<ChannelJoinOutcome, BoxError> {
    let outcome = match &ctx.front_door_cert {
        Some(edge_cert) => {
            // The rungs carry the address the background refresher learned
            // last -- a lookup, never a wait for DNS. A failed join asks for a refresh.
            let rungs = ctx.known(&ctx.broker_ladder, &ctx.broker_raw);
            let joined = present_channel_join_via_ladder(
                &rungs,
                &ctx.request,
                &ctx.holder,
                edge_cert.clone(),
                DIRECT_DIAL_TIMEOUT,
            )
            .await;
            if let (Err(_), Some(refresh)) = (&joined, &ctx.join_refresh) {
                refresh.kick();
            }
            joined?
        }
        None => {
            // #25: name the path -- rung log lines exist only on the ladder above, and
            // their absence here has been misread as a failure during live debugging.
            eprintln!("ct-agent channel: direct-QUIC broker admission (no front-door cert configured -- no ladder)");
            // ct-agent#360: the address the refresher learned last (a lookup, never a wait for
            // DNS), not the one resolved at start; a failed join asks for a refresh.
            let broker_addr = join_addr_known(&ctx.broker_raw, ctx.broker_addr);
            let joined: Result<ChannelJoinOutcome, BoxError> = async {
                let broker_conn = crate::transport::build_channel_dialer()?
                    .connect(broker_addr, "localhost")?
                    .await?;
                // CADS-Tunnel#495 U2 (a'): broker_conn is admission-only -- PHASE_MARKER_RENDEZVOUS.
                // Parked from here on, for `/readyz` (health.rs) -- the ladder counts its legs alike.
                super::health::health()
                    .parked(present_channel_join_marked(&broker_conn, &ctx.request, &ctx.holder, PHASE_MARKER_RENDEZVOUS))
                    .await
            }
            .await;
            if joined.is_err() {
                JoinRefresher::kick_opt(ctx.join_refresh.as_ref());
            }
            joined?
        }
    };
    reject_refused_outcome(outcome)
}

/// Pure translation step for [`admit_one_peer`], pulled out so it's unit-testable without a real
/// broker: turn a **refused** outcome into the same `Err` string [`is_definitive_admission_refusal`]
/// already recognizes, so [`serve_loop_concurrent`] routes it through its error/backoff path instead
/// of spawning it as if it were a real session. See [`admit_one_peer`]'s doc comment for why this
/// matters (#248).
pub(crate) fn reject_refused_outcome(outcome: ChannelJoinOutcome) -> Result<ChannelJoinOutcome, BoxError> {
    match outcome {
        ChannelJoinOutcome::Refused { ref category } => {
            // #524: base string frozen, category appended when present.
            Err(AdmissionRefused::boxed_with_category(
                "edge broker refused the channel join",
                category.as_deref(),
            ))
        }
        // #21: a park expiry becomes the DISTINCT typed error so [`serve_loop_concurrent`]
        // routes it through its re-park path (a short jittered pause, no refusal backoff, no
        // ladder advance) instead of spawning it as a session or backing off as if refused.
        ChannelJoinOutcome::ParkExpired => Err(ParkExpired::boxed(
            "channel park expired with no partner within the edge park window (#21) -- re-parking",
        )),
        admitted => Ok(admitted),
    }
}

/// #21: the serve loop's park-expiry line -- the error's text unchanged as its prefix (the #21
/// measurement greps for it) plus how long the park was held, from the start of the admission to
/// the `EX`. That is about the lease the edge gave the park, now readable from client logs: 30 s
/// base, longer for a persistent acceptor on an edge with adaptive park leases.
pub(crate) fn park_expired_line(e: &BoxError, held: std::time::Duration) -> String {
    format!("{e} (held {:.1}s)", held.as_secs_f64())
}

/// #200: run one already-admitted peer's session to completion — the SPAWNED part of the serve loop.
/// Rebuilds the relay fallback + a fresh local app stream and clones the shared direct listener, then
/// runs the session exactly as [`run_one_admission_session`] does. A fresh `channel_local()` per
/// session matches the pre-existing per-session behaviour (the #179 loop rebuilt it each peer too).
pub(crate) async fn serve_admitted_session(
    ctx: std::sync::Arc<ServeSessionCtx>,
    admission: ChannelJoinOutcome,
) -> Result<(), BoxError> {
    // As in `admit_one_peer` -- a lookup, never a wait for DNS.
    let relay_rungs = match &ctx.front_door_cert {
        Some(_) => ctx.known(&ctx.relay_ladder, &ctx.relay_raw),
        None => Vec::new(),
    };
    let relay = match &ctx.front_door_cert {
        Some(edge_cert) => RelayFallback::Ladder {
            rungs: &relay_rungs,
            edge_cert: edge_cert.clone(),
            direct_timeout: DIRECT_DIAL_TIMEOUT,
        },
        // ct-agent#360: the relay as the refresher knows it now.
        None => RelayFallback::QuicLazy(join_addr_known(&ctx.relay_raw, ctx.relay_addr)),
    };
    let listener = ctx.listener.clone(); // cheap quinn handle; shared across concurrent sessions
    // The peer's attested Noise key is already resolved in `admission` at this point (broker
    // admission happened in `admit_one_peer`, before this session-spawning step) -- threading
    // it into `channel_local` is what lets bridge-gated tools (see `register_bridge_tools`)
    // check the calling session's actual identity instead of always seeing an anonymous caller.
    let peer = match &admission {
        ChannelJoinOutcome::Admitted { peer_noise_pubkey, .. } => *peer_noise_pubkey,
        _ => None,
    };
    // #292: a pairing the pin refuses gets no local side -- no handler process, no forward engine
    // (and no "accepting TCP forward requests" line) for a member that is refused anyway. Its
    // session still takes and closes its leg; an inert duplex stands in for the local side.
    let local = if pin_refuses_admission(ctx.peer_pin.as_ref(), &ctx.request, &admission) {
        ChannelLocal::Serve(tokio::io::duplex(1).0.into())
    } else {
        channel_local(peer)
    };
    run_channel_join_with_admission(
        admission,
        relay,
        &ctx.request,
        &ctx.holder,
        ctx.role,
        &ctx.own_noise_private,
        listener,
        DIRECT_DIAL_TIMEOUT,
        CHANNEL_ACCEPT_TIMEOUT,
        local,
        ctx.direct_upgrade,
        ctx.accept_race,
        ctx.peer_pin.as_ref(),
    )
    .await
}

/// #200: default number of concurrent serve sessions when `CT_CHANNEL_SERVE_CONCURRENCY` is unset —
/// comfortably covers realistic demo concurrency (central's 5/10-at-once test) while bounding the
/// fan-out of handler subprocesses (`claude -p`) a flood of Builds can trigger.
pub(crate) const DEFAULT_SERVE_CONCURRENCY: usize = 8;

/// ct-agent#95: how long a one-shot Initiate keeps retrying admission before giving up, in case
/// the acceptor it's trying to reach is simply between #21 park windows (each a few tens of
/// seconds). ~75s comfortably covers at least two such cycles.
pub(crate) const DEFAULT_INITIATE_RETRY_SECS: u64 = 75;
/// How long between retry attempts within the window above.
const INITIATE_RETRY_INTERVAL: std::time::Duration = std::time::Duration::from_secs(3);

/// ct-agent#95: how long ONE admission attempt of an initiator may stay parked. The window above
/// is checked only between attempts, and a keepalive `:443` attempt has no total bound of its own
/// (35 s per read, refreshed by the edge's ticks): it waits until the edge ends the park -- 30 s
/// by default, up to the edge's keepalive park TTL where an operator raised it (CADS-Tunnel#506),
/// so a one-shot call could wait about 115 s, or that TTL, instead of its window.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum InitiateWait {
    /// Pipe and `--call` callers were promised the window: an attempt still parked when it
    /// closes is dropped, and the window's named error follows.
    OneShot,
    /// Forward (#267) and persistent CALL (#47) initiators: a long park is what they want (they
    /// are paired the moment the acceptor parks), so an attempt waits as long as the edge holds it.
    Persistent,
}

/// Parse `CT_CHANNEL_INITIATE_RETRY_SECS` into the retry window: a positive integer overrides the
/// default; anything absent/blank/zero/malformed falls back to [`DEFAULT_INITIATE_RETRY_SECS`].
/// Pure, same shape as [`serve_concurrency_from_env`] below.
pub(crate) fn initiate_retry_window_from_env(value: Option<&str>) -> std::time::Duration {
    std::time::Duration::from_secs(
        value.and_then(|s| s.trim().parse::<u64>().ok()).filter(|&n| n >= 1).unwrap_or(DEFAULT_INITIATE_RETRY_SECS),
    )
}

/// ct-agent#95: retry a one-shot Initiate's admission attempt for up to `window` instead of
/// failing (or, per the reported bug, sometimes silently succeeding-shaped-as-nothing) on the
/// very first attempt. Only the ADMISSION step is retried here -- once a real
/// `ChannelJoinOutcome::Admitted` comes back, the caller runs the rest of the session (dial,
/// Noise attestation, data pump) exactly once, unchanged; retrying past that point would risk
/// masking a genuine post-admission failure as "peer unavailable".
///
/// Every non-`Admitted` result is treated as retryable within the window -- a `ParkExpired` is
/// retryable by definition (#21), and even a `Refused`/transport error gets the same bounded
/// tolerance here (unlike the accept side's infinite exponential backoff) because this is a
/// SHORT, bounded window aimed squarely at the timing gap the issue describes, not a standing
/// service. When the window closes without an `Admitted` outcome, returns ct-agent#95's own
/// named timeout error (naming the channel, the window, and the attempt count) instead of
/// whatever the last raw outcome/error happened to be -- the whole point being an actionable,
/// distinguishable message instead of the prior silent-stall/silent-exit nondeterminism.
///
/// `wait` (see [`InitiateWait`]): a `OneShot` attempt is cut at the window itself, so a caller
/// never waits past it however long the edge parks it, and no attempt is started that could only
/// begin at the deadline.
pub(crate) async fn admit_one_shot_with_retry<A, Fut>(
    window: std::time::Duration,
    channel: &ct_common::channel::ChannelId,
    wait: InitiateWait,
    mut admit: A,
) -> Result<ChannelJoinOutcome, BoxError>
where
    A: FnMut() -> Fut,
    Fut: std::future::Future<Output = Result<ChannelJoinOutcome, BoxError>>,
{
    let deadline = tokio::time::Instant::now() + window;
    let mut attempt: u32 = 0;
    // The last finished attempt's result, named with a cut attempt's (see below).
    let mut previous: Option<String> = None;
    loop {
        attempt += 1;
        // ct-agent#95: dropping a cut attempt drops its TLS stream; the edge's park pump reads
        // that as the death of a keepalive park at once, so no stale park is left for a partner.
        // The deadline check below then returns the named error. An attempt started shortly
        // before the deadline may be cut while still connecting, so the previous attempt's
        // result goes with the cut: a real cause (a refusal, an unreachable edge) stays visible.
        let result = match wait {
            InitiateWait::OneShot => match tokio::time::timeout_at(deadline, admit()).await {
                Ok(r) => r,
                Err(_) => Err(match previous.take() {
                    None => "the attempt was still parked when the one-shot window closed".into(),
                    Some(p) => {
                        format!("the attempt was still parked when the one-shot window closed (previous attempt: {p})").into()
                    }
                }),
            },
            InitiateWait::Persistent => admit().await,
        };
        if let Ok(outcome @ ChannelJoinOutcome::Admitted { .. }) = result {
            return Ok(outcome);
        }
        if let Err(e) = &result {
            if is_revoked_grant_refusal(e) {
                return result; // never valid again: stop at once, the error carries the operator hint
            }
        }
        let now = tokio::time::Instant::now();
        // ct-agent#95: a one-shot attempt that could only start at the deadline would be cut on
        // its first poll, before its first byte -- a dial thrown away, and a "still parked" in
        // place of this attempt's real result. The window ends here instead.
        let no_time_left = wait == InitiateWait::OneShot && now + INITIATE_RETRY_INTERVAL >= deadline;
        if now >= deadline || no_time_left {
            let reason = match &result {
                Ok(outcome) => format!("-- the peer may be between park windows (#21), offline, or parked at a different pairer (last outcome: {outcome:?})"),
                Err(e) => format!("-- last error: {e}"),
            };
            return Err(format!(
                "no acceptor for channel {} parked at this edge within {}s (attempt {attempt}, ct-agent#95) {reason}",
                hex_encode(&channel.0),
                window.as_secs()
            )
            .into());
        }
        // Sleep only until whichever comes first: the next retry, or the deadline -- a short
        // window (as a fast test wants, or in principle a caller wanting a snappy failure) must
        // not overshoot by up to a whole INITIATE_RETRY_INTERVAL just because the deadline check
        // above already passed before this sleep. The deadline is rechecked at the top of the
        // next iteration regardless (this sleep is a ceiling, not a guarantee of full duration).
        let next_check = deadline.min(now + INITIATE_RETRY_INTERVAL);
        match &result {
            Ok(outcome) => eprintln!(
                "ct-agent channel: admission attempt {attempt} got {outcome:?}, retrying in {:?} \
                 (ct-agent#95 -- the peer may be between #21 park windows)",
                next_check - now
            ),
            Err(e) => eprintln!(
                "ct-agent channel: admission attempt {attempt} error, retrying in {:?} (ct-agent#95): {e}",
                next_check - now
            ),
        }
        previous = Some(match &result {
            Ok(outcome) => format!("{outcome:?}"),
            Err(e) => e.to_string(),
        });
        tokio::time::sleep_until(next_check).await;
    }
}

/// Parse `CT_CHANNEL_SERVE_CONCURRENCY` into a concurrency cap: a positive integer overrides the
/// default; anything absent/blank/zero/malformed falls back to [`DEFAULT_SERVE_CONCURRENCY`]. Pure.
pub(crate) fn serve_concurrency_from_env(value: Option<&str>) -> usize {
    value
        .and_then(|s| s.trim().parse::<usize>().ok())
        .filter(|&n| n >= 1)
        .unwrap_or(DEFAULT_SERVE_CONCURRENCY)
}

/// #250: atomically record one just-ended session's flap outcome on the shared streak counter.
/// A single [`AtomicU32::fetch_add`]/[`AtomicU32::store`] — never a separate load followed by a
/// store — because [`serve_loop_concurrent`] runs up to `max` sessions concurrently and their
/// completions (and therefore their calls here) can race: a `load`-then-`store` sequence lets two
/// concurrently-completing flapping sessions both read the same pre-increment value and one
/// increment is then silently lost on write-back, undercounting the very streak #250's backoff
/// escalates on (and, symmetrically, a `store(0)` from a session that raced in between a
/// concurrent flap's load and store could itself be clobbered by that flap's stale write).
pub(crate) fn record_flap_outcome(counter: &std::sync::atomic::AtomicU32, flapped: bool) {
    if flapped {
        counter.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    } else {
        counter.store(0, std::sync::atomic::Ordering::Relaxed);
    }
}

/// #200: the serve loop's capacity line. With every serve slot busy the loop does not park
/// (backpressure, by design), so the member is unreachable for new peers until a session ends
/// -- and that used to happen without a word. Reported once when such an episode starts and once
/// when it ends, never per iteration. Pure: the loop feeds it the semaphore's state.
#[derive(Debug, Default)]
pub(crate) struct SaturationLog {
    logged: bool,
}

impl SaturationLog {
    /// Before waiting for a slot: the line to print when all `slots` are busy and this episode
    /// has not been reported yet.
    pub(crate) fn before_acquire(&mut self, available: usize, slots: usize) -> Option<String> {
        if available > 0 || self.logged {
            return None;
        }
        self.logged = true;
        Some(format!("ct-agent channel: all {slots} serve slots busy -- not parking until a session ends (#200)"))
    }

    /// After a slot was acquired: the line that ends a reported episode.
    pub(crate) fn after_acquire(&mut self) -> Option<&'static str> {
        if !std::mem::take(&mut self.logged) {
            return None;
        }
        Some("ct-agent channel: a serve slot is free again -- parking (#200)")
    }
}

/// #200: drive a persistent serve member as CONCURRENT sessions. `admit` parks at the broker and
/// returns the next paired peer's session work `W` (called sequentially — only one admission is ever
/// in flight); `serve` runs a session to completion and is SPAWNED, so the loop returns to `admit`
/// the next peer immediately instead of blocking on the whole session. `max` bounds in-flight
/// sessions via a semaphore whose permit is taken BEFORE parking (backpressure: we never admit a peer
/// we have no capacity to serve) and released when the session ends. A transient `admit` error is
/// logged and retried after `retry_backoff`, doubling per consecutive transient up to 10 s
/// ([`transient_admission_backoff`]); a **refused** (definitive, not-a-member) admission
/// backs off exponentially instead — see [`admission_retry_backoff`]. A `serve` error is a single
/// peer's problem, logged and dropped. Injectable so the concurrency contract is unit-testable
/// without a real broker/relay.
///
/// ct-agent#308: `own_expires_at` is this member's own grant expiry (`None`: no own grant to
/// watch, the tests' shape). The loop ends with [`OwnGrantEnded`] -- the process then exits with
/// [`OWN_GRANT_ENDED_EXIT`] -- when that grant expires, wherever the loop is (parked at the edge,
/// backing off, at capacity), and when an admission refusal says the same (`[grant-revoked]`, or
/// `[grant-verify]` past the own expiry, see [`own_grant_refusal`]). The process holds that one
/// grant for its whole life, so retrying either only loads the edge, for ever. Otherwise it
/// never returns under normal operation.
///
/// The sessions belong to the loop (a `JoinSet`, as the #180 connection tasks do): before it
/// returns an own grant end it winds them down ([`end_running_sessions`]), because the process
/// exits right after (`std::process::exit` runs no destructor, and a stream handler's process
/// group is only killed by its session's Drop, #183).
pub(crate) async fn serve_loop_concurrent<A, Fa, S, Fs, W>(
    max: usize,
    retry_backoff: std::time::Duration,
    own_expires_at: Option<u64>,
    admit: A,
    serve: S,
) -> Result<(), BoxError>
where
    A: FnMut() -> Fa,
    Fa: std::future::Future<Output = Result<W, BoxError>> + Send + 'static,
    S: Fn(W) -> Fs,
    Fs: std::future::Future<Output = Result<(), BoxError>> + Send + 'static,
    W: Send + 'static,
{
    let mut sessions = tokio::task::JoinSet::new();
    let expiry = async {
        match own_expires_at {
            Some(at) => {
                grant_expiry_timer(at).await;
                at
            }
            None => std::future::pending().await,
        }
    };
    // `biased`: an own grant that is already over stops the loop before it parks once more.
    let (served, expired) = tokio::select! {
        biased;
        at = expiry => {
            let reason = format!("this member's channel grant expired (expires_at {at})");
            eprintln!("ct-agent channel: {reason} -- stopping the persistent serve loop (#308)");
            (Err(OwnGrantEnded::boxed(reason)), true)
        }
        served = serve_loop_admitting(max, retry_backoff, own_expires_at, &mut sessions, admit, serve) => (served, false),
    };
    if served.as_ref().is_err_and(|e| is_own_grant_end(e.as_ref())) {
        end_running_sessions(&mut sessions, expired).await;
    }
    served
}

/// ct-agent#308: the sessions a serve loop still runs when it stops for its own grant end. After
/// the own expiry (`expired`) every running session's gate holds the same expiry (R1) and fires
/// within a second of the loop's timer, ending its session the regular way, close event included;
/// they get [`GRANT_TEARDOWN_BUDGET`] for that. What still runs then -- and every session after a
/// `[grant-revoked]` admission, which no gate learns about -- is aborted and awaited, so its
/// future is dropped (and a stream handler's process group killed) before the process exits.
async fn end_running_sessions(sessions: &mut tokio::task::JoinSet<()>, expired: bool) {
    if expired {
        let _ = tokio::time::timeout(GRANT_TEARDOWN_BUDGET, async {
            while sessions.join_next().await.is_some() {}
        })
        .await;
    }
    sessions.abort_all();
    let _ = tokio::time::timeout(GRANT_TEARDOWN_BUDGET, async {
        while sessions.join_next().await.is_some() {}
    })
    .await;
}

/// The admit/serve cycle of [`serve_loop_concurrent`], without its own-expiry stop. Its sessions
/// run in `sessions`, owned by the caller.
async fn serve_loop_admitting<A, Fa, S, Fs, W>(
    max: usize,
    retry_backoff: std::time::Duration,
    own_expires_at: Option<u64>,
    sessions: &mut tokio::task::JoinSet<()>,
    mut admit: A,
    serve: S,
) -> Result<(), BoxError>
where
    A: FnMut() -> Fa,
    Fa: std::future::Future<Output = Result<W, BoxError>> + Send + 'static,
    S: Fn(W) -> Fs,
    Fs: std::future::Future<Output = Result<(), BoxError>> + Send + 'static,
    W: Send + 'static,
{
    let sem = std::sync::Arc::new(tokio::sync::Semaphore::new(max.max(1)));
    let mut consecutive_refusals: u32 = 0;
    // #40 (CADS-Tunnel#335): independent from `consecutive_refusals` -- a TLS-handshake-EOF
    // admission failure (a saturated edge connection cap shedding pre-handshake) has a
    // different cause and a different natural resolution time than a definitive refusal, so
    // its own streak must not affect, or be affected by, the refusal streak.
    let mut consecutive_handshake_eofs: u32 = 0;
    // Independent from both streaks above: a TRANSIENT failure (connection refused while the edge
    // restarts, a dropped leg, a stalled exchange) escalates on its own streak instead of
    // retrying at a flat 100-200 ms for the whole outage. Any other outcome resets it.
    let mut consecutive_transients: u32 = 0;
    // #250: shared across spawned sessions (all admissions on this loop are for the SAME
    // channel/holder -- an accept-side member has exactly one fixed remote grant, so there is
    // no "other peer" a global backoff could unfairly delay). Incremented by a session that
    // dies within FLAPPING_SESSION_THRESHOLD of being admitted; reset by any session that
    // either succeeds or simply lives long enough to not look like a flap.
    let consecutive_flaps = std::sync::Arc::new(std::sync::atomic::AtomicU32::new(0));
    let mut saturation = SaturationLog::default();
    loop {
        // Finished sessions leave their (empty) result in the set until it is read.
        while sessions.try_join_next().is_some() {}
        // #200: at capacity the loop waits here instead of parking -- say so, once per episode.
        if let Some(line) = saturation.before_acquire(sem.available_permits(), max.max(1)) {
            eprintln!("{line}");
        }
        // `sem` is local and never closed, so `acquire_owned` cannot fail; if it ever
        // did, ending the loop with an error is the right answer, not a panic
        // (ct-agent#176).
        let Ok(permit) = sem.clone().acquire_owned().await else {
            return Err("serve concurrency semaphore closed".into());
        };
        if let Some(line) = saturation.after_acquire() {
            eprintln!("{line}");
        }
        // #250: back off BEFORE the next admit if the last several sessions all died
        // near-instantly -- otherwise a flapping peer re-pairs and dies again at native RTT
        // speed forever, with no gap for the underlying interference (if transient) to clear
        // and no relief for the edge (every pairing round-trips a full admission + relay
        // splice for nothing).
        let flaps = consecutive_flaps.load(std::sync::atomic::Ordering::Relaxed);
        if flaps > 0 {
            let backoff = equal_jitter(flapping_session_backoff(retry_backoff, flaps), rand::random::<f64>());
            eprintln!(
                "ct-agent channel: {flaps} consecutive session(s) died within {}ms of pairing (#250) -- \
                 backing off {backoff:?} before the next admit (peer may be experiencing network \
                 interference: AV/firewall DPI killing the connection post-handshake is the leading \
                 cause seen in the field)",
                FLAPPING_SESSION_THRESHOLD.as_millis()
            );
            tokio::time::sleep(backoff).await;
        }
        // #21: the park-expiry line below reports how long this admission's park was held.
        let admit_started = tokio::time::Instant::now();
        // ct-agent#64: admit() is run inside its own spawned task (joined immediately below,
        // so this is NOT concurrency -- purely panic isolation). serve() has been isolated via
        // tokio::spawn since #200 ("A serve error is a single peer's problem, logged and
        // dropped"); admit() had no equivalent, so a panic deep in it (it drives
        // present_channel_join_via_ladder/build_channel_dialer, both processing broker/edge-
        // supplied network data -- the same threat-model class CADS-Tunnel's own
        // convergence.rs::drain_probe_round (#490) already isolates for its DNS probes) used to
        // propagate out of this whole function and crash the persistent serve process, tearing
        // down every concurrently-running session with it -- a far larger blast radius than one
        // bad admission attempt. Guarded (ct-agent#308): when the loop is dropped mid-admission
        // -- its own grant expired while parked -- the parked admission goes with it.
        match crate::task_guard::TaskGuard::from_handle(tokio::spawn(admit())).await {
            Ok(Ok(work)) => {
                consecutive_refusals = 0;
                consecutive_transients = 0;
                consecutive_handshake_eofs = 0;
                // ct-agent#308: inside a grant-end record, so the session runner bounds its wait
                // for a peer that never closes after a grant end, and reports such a session as
                // not ok. Spawned into the loop's set (see `serve_loop_concurrent`).
                let fut = with_grant_end_record(GrantEndRecord::default(), serve(work));
                let flap_counter = consecutive_flaps.clone();
                sessions.spawn(async move {
                    let _permit = permit; // held for the whole session; frees a slot on drop
                    let started = std::time::Instant::now();
                    let result = fut.await;
                    // #292: a pin refusal is a decision about that one peer, not a sign of
                    // interference on the path -- it neither feeds nor resets the #250 streak, so
                    // a member that keeps getting paired with this endpoint does not raise the
                    // backoff before the pinned partner's next admission.
                    let refused = matches!(&result, Err(e) if is_peer_not_pinned(e));
                    if !refused {
                        let flapped = is_flapping_session(started.elapsed(), result.is_err());
                        record_flap_outcome(&flap_counter, flapped);
                    }
                    // A pin refusal is already reported by its rate-limited `channel_session`
                    // event; this line is not rate-limited, and the refused member sets its pace.
                    if let Err(e) = result {
                        if !refused {
                            eprintln!("ct-agent channel: serve session ended with error (#200): {e}");
                        }
                    }
                });
            }
            Err(join_err) => {
                // A panic inside admit() itself -- see this match's own doc comment above.
                // Not a refusal, not a handshake-EOF, and not on the transient streak either: it
                // is retried after the flat `retry_backoff`, as it always was, and every streak
                // starts over -- a panic is a bug to fix, not an outage the backoff waits out.
                drop(permit);
                consecutive_handshake_eofs = 0;
                consecutive_refusals = 0;
                consecutive_transients = 0;
                eprintln!(
                    "ct-agent channel: WARNING -- an admission attempt panicked ({join_err}); treating \
                     it as a transient admission error rather than crashing the persistent serve loop \
                     (ct-agent#64, mirrors CADS-Tunnel#490's probe-panic isolation)"
                );
                tokio::time::sleep(retry_backoff).await;
            }
            Ok(Err(e)) => {
                drop(permit);
                // ct-agent#308: the edge says this member's own grant is over. It never becomes
                // valid again in this process, so the loop stops instead of backing off for ever.
                if let Some(reason) = own_grant_refusal(&e, own_expires_at, crate::codec::now_unix()) {
                    eprintln!("ct-agent channel: {reason} -- stopping the persistent serve loop (#308)");
                    return Err(OwnGrantEnded::boxed(reason));
                }
                // #21: a park expiry re-parks IMMEDIATELY on the same transport -- it is neither
                // a refusal (never counts toward the #231 backoff) nor a failure worth the
                // generic "admission error" log line (the named line below is the field-visible
                // contract the #21 measurement greps for; its held-time suffix shows the lease).
                // "Immediately" means without any backoff: only a short sleep ([`ex_repark_delay`],
                // 100-500 ms in production), a tight-loop guard against a misbehaving edge that
                // reaps instantly, jittered so the parks one sweep ended do not all return in the
                // same instant. The re-park is a fresh admission and walks the ladder from rung 0
                // again; a healthy edge parks for the full lease between expiries.
                if is_park_expired(&e) {
                    consecutive_refusals = 0;
                    consecutive_handshake_eofs = 0;
                    consecutive_transients = 0;
                    eprintln!("ct-agent channel: {}", park_expired_line(&e, admit_started.elapsed()));
                    tokio::time::sleep(ex_repark_delay(retry_backoff, rand::random::<f64>())).await;
                    continue;
                }
                // #40 (CADS-Tunnel#335): checked before refusal classification -- a
                // TLS-handshake-EOF is not a refusal (nothing about the grant or holder was
                // even reached), so it must not feed or reset `consecutive_refusals` either.
                // Escalates on its own streak instead of retrying at native speed against a
                // saturated cap (CADS-Tunnel#335's field-observed failure mode).
                if is_transport_handshake_eof(&e) {
                    consecutive_refusals = 0;
                    consecutive_transients = 0;
                    consecutive_handshake_eofs = consecutive_handshake_eofs.saturating_add(1);
                    let backoff = equal_jitter(
                        handshake_eof_backoff(retry_backoff, consecutive_handshake_eofs),
                        rand::random::<f64>(),
                    );
                    eprintln!(
                        "ct-agent channel: {consecutive_handshake_eofs} consecutive TLS-handshake-EOF \
                         admission attempt(s) (#40/CADS-Tunnel#335) -- backing off {backoff:?} before \
                         the next admit (a saturated edge connection cap is the leading known cause; \
                         it clears on its own once load drops)"
                    );
                    tokio::time::sleep(backoff).await;
                    continue;
                }
                consecutive_handshake_eofs = 0;
                let refused = is_definitive_admission_refusal(&e);
                consecutive_refusals = if refused { consecutive_refusals.saturating_add(1) } else { 0 };
                // A transient that ended a long attempt (a park a slow admission or a silent path
                // ended after tens of seconds) already paced the loop by itself: it starts a new
                // streak instead of stretching every re-park towards the cap.
                if admit_started.elapsed() >= TRANSIENT_ADMISSION_BACKOFF_CAP {
                    consecutive_transients = 0;
                }
                consecutive_transients = if refused { 0 } else { consecutive_transients.saturating_add(1) };
                let backoff = equal_jitter(
                    if refused {
                        admission_retry_backoff(retry_backoff, refused, consecutive_refusals)
                    } else {
                        transient_admission_backoff(retry_backoff, consecutive_transients)
                    },
                    rand::random::<f64>(),
                );
                eprintln!("ct-agent channel: admission error, re-admitting (#200): {e}");
                tokio::time::sleep(backoff).await;
            }
        }
    }
}

/// #179: should `ct-agent channel` stay parked and re-admit successive peers? Only the **accept**
/// side in **serve** mode (`CT_CHANNEL_SERVE` truthy) — the parking side of a role a pipeline dials
/// repeatedly. An initiator (or a non-serve accept) does exactly one session and exits. Pure.
pub(crate) fn should_serve_loop(role: ChannelRole, serve_env: Option<&str>) -> bool {
    role == ChannelRole::Accept && crate::envflag::flag(serve_env, false)
}

/// One admit→serve cycle of the plane-brokered flow: re-present the grant to the broker (a fresh
/// admission per peer), build the relay fallback + optional direct listener, and run the session
/// with a fresh local app stream. Factored out so [`run_channel_join_command`]'s #179 serve loop can
/// repeat it for each successive peer without re-parsing config.
///
/// Thin wrapper over [`run_one_admission_session_with_local`] that builds the local app stream via
/// [`channel_local`] itself — the shape every existing caller (this one-shot CALL path, the #179
/// serve loop) wants. ct-agent#47's persistent-CALL reconnect loop needs the OTHER split: it must
/// call `channel_local()` itself ONCE (setting up the stdin-reading thread), then reuse the shared
/// `mpsc` feed across many redials — calling `channel_local()` again per attempt would re-enter the
/// already-documented #248 trap (stdin is only readable to EOF once). See
/// [`run_one_admission_session_with_local`].
pub(crate) async fn run_one_admission_session(
    cfg: &ChannelJoinCliConfig,
    request: &ChannelJoinRequest,
    broker_ladder: &[ChannelDialRung],
    relay_ladder: &[ChannelDialRung],
    front_door_cert: &Option<CertificateDer<'static>>,
) -> Result<(), BoxError> {
    // Unlike `serve_admitted_session`, admission happens INSIDE
    // `run_one_admission_session_with_local` below, after this `channel_local()` call --
    // the peer's Noise key isn't known yet at this call site.
    let local = channel_local(None);
    run_one_admission_session_with_local(cfg, request, broker_ladder, relay_ladder, front_door_cert, local, InitiateWait::OneShot, None).await
}

/// ct-agent#308 (R1): a one-shot session that a grant end cut short -- this member's own expiry,
/// or the peer's grant -- reaches its pump as a clean EOF and returns `Ok`: a pipe transfer cut
/// at the expiry looked like a complete one, exit status 0. Run inside a grant-end record, such a
/// session is an error (`PermissionDenied`, exit status 1 like every one-shot failure). The peer
/// of an ungated session cannot tell: it only sees a clean close.
pub(crate) async fn one_shot_session<F>(session: F) -> Result<(), BoxError>
where
    F: std::future::Future<Output = Result<(), BoxError>>,
{
    let record = GrantEndRecord::default();
    let ran = with_grant_end_record(record.clone(), session).await;
    match (ran, record.ended()) {
        (Ok(()), Some(end)) => Err(Box::new(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            format!("the session was cut short: {}", end.reason),
        ))),
        (ran, _) => ran,
    }
}

/// ct-agent#267: the plane-brokered one-shot path with `CT_CHANNEL_FORWARD`
/// set. Binds the forward listener ONCE and keeps re-admitting sessions over it with backoff
/// ([`super::forward_stream::run_forward_initiate_reconnect_loop`]) instead of running exactly
/// one session: a peer restart, a relay/network drop or the end of the PEER's grant no longer
/// ends the forward, only this member's own grant end does (ct-agent#308: exit status 77, or
/// refusing for good with `CT_CHANNEL_FORWARD_ON_GRANT_END=refuse`). A bad spec, a bad
/// `CT_CHANNEL_FORWARD_ON_GRANT_END` or a listener that cannot bind still fails loudly before any
/// admission, as `channel_local`'s forward branch does.
//
pub(crate) async fn run_forward_initiate_sessions(
    raw_spec: &str,
    cfg: &ChannelJoinCliConfig,
    request: &ChannelJoinRequest,
    broker_ladder: &[ChannelDialRung],
    relay_ladder: &[ChannelDialRung],
    front_door_cert: &Option<CertificateDer<'static>>,
) -> Result<(), BoxError> {
    use super::forward_stream as fs;
    let spec = fs::parse_forward_spec(raw_spec)?;
    let on_own_end = fs::on_own_grant_end_from(std::env::var(fs::FORWARD_ON_GRANT_END_ENV).ok().as_deref())?;
    let (max_streams, idle) = fs::forward_limits_from_env();
    let (listener, bound) = fs::bind_forward_listener(spec.listen)?;
    eprintln!(
        "ct-agent channel: CT_CHANNEL_FORWARD {bound} -> {} (max_streams={max_streams}, \
         idle={idle:?}, scimbe/ct-agent#255; reconnects after a session end, #267; on its own \
         grant end: {on_own_end:?}, #308)",
        spec.target
    );
    let own_expires_at = request.grant.grant.expires_at;
    // ct-agent#360: every reconnect attempt dials the broker/relay as this refresher knows them
    // now; it lives as long as the loop.
    let refresh = cfg.spawn_join_refresher();
    let refresh = refresh.as_ref();
    fs::run_forward_initiate_reconnect_loop(
        listener,
        spec.target,
        max_streams,
        idle,
        own_expires_at,
        on_own_end,
        |local| {
            run_one_admission_session_with_local(
                cfg,
                request,
                broker_ladder,
                relay_ladder,
                front_door_cert,
                ChannelLocal::Forward(Ok(local)),
                InitiateWait::Persistent,
                refresh,
            )
        },
        |e: &BoxError| own_grant_refusal(e, Some(own_expires_at), crate::codec::now_unix()).is_some(),
    )
    .await
}

/// [`run_one_admission_session`]'s body, minus its own `channel_local()` call — `local` is supplied
/// by the caller instead. Exists so a caller that must control the local app stream's lifecycle
/// itself (ct-agent#47: redialing this admission cycle repeatedly while reusing ONE stdin feed
/// across attempts) can drive the identical admission/relay/session logic without re-entering
/// `channel_local()`. `wait` is how long one initiator attempt may stay parked ([`InitiateWait`]).
// 8 parameters: `refresh` (ct-agent#360) joined the seven that every redialing caller already passes.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn run_one_admission_session_with_local<L>(
    cfg: &ChannelJoinCliConfig,
    request: &ChannelJoinRequest,
    broker_ladder: &[ChannelDialRung],
    relay_ladder: &[ChannelDialRung],
    front_door_cert: &Option<CertificateDer<'static>>,
    local: L,
    wait: InitiateWait,
    refresh: Option<&JoinRefresher>,
) -> Result<(), BoxError>
where
    L: AsyncRead + AsyncWrite + Unpin,
{
    // ct-agent#360: `broker_ladder`/`relay_ladder` are the START rungs (resolved once in
    // `from_lookup`). Every attempt -- also each retry inside `admit_one_shot_with_retry` and
    // every redial of the caller's loop -- re-reads the address the refresher learned last
    // (a lookup, never a wait for DNS); `refresh` is kicked when an attempt fails.
    let fd_raw = cfg.front_door_raw.as_deref();
    let admit_once = || async {
        let admitted: Result<ChannelJoinOutcome, BoxError> = match front_door_cert {
            Some(edge_cert) => {
                let rungs = ladder_known(broker_ladder, &cfg.broker_raw, fd_raw);
                present_channel_join_via_ladder(&rungs, request, &cfg.holder, edge_cert.clone(), DIRECT_DIAL_TIMEOUT).await
            }
            None => {
                let broker_addr = cfg.broker_addr_known();
                async {
                    let broker_conn = crate::transport::build_channel_dialer()?.connect(broker_addr, "localhost")?.await?;
                    // CADS-Tunnel#495 U2 (a'): broker_conn is admission-only -- PHASE_MARKER_RENDEZVOUS.
                    // Parked from here on, for `/readyz` (health.rs).
                    super::health::health()
                        .parked(present_channel_join_marked(&broker_conn, request, &cfg.holder, PHASE_MARKER_RENDEZVOUS))
                        .await
                }
                .await
            }
        };
        if admitted.is_err() {
            JoinRefresher::kick_opt(refresh);
        }
        admitted
    };
    // ct-agent#95: the accept side got persistent re-admission (#200) and park-expiry re-parking
    // (#21), so it's resilient to timing by default -- but a one-shot Initiate had exactly one
    // silent attempt. If admission lands inside the gap between two of the acceptor's park
    // windows, that one attempt gets ParkExpired (or a transient broker error) and the whole call
    // fails nondeterministically, with nothing telling the caller a retry would help. Bounded
    // retry closes that gap for Initiate specifically -- Accept's own one-shot semantics (a
    // non-serve Accept parks once and waits) are unchanged, matching the issue's scope.
    let admission = if cfg.role == ChannelRole::Initiate {
        admit_one_shot_with_retry(
            initiate_retry_window_from_env(std::env::var("CT_CHANNEL_INITIATE_RETRY_SECS").ok().as_deref()),
            &request.grant.grant.channel,
            wait,
            admit_once,
        )
        .await?
    } else {
        admit_once().await?
    };
    // The relay data leg mirrors the broker leg (#106 relay-leg-443): with a `:443` front-door cert
    // the relay fallback walks its own ladder — direct QUIC to the relay port, then the `:443` front
    // door — so a member whose relay port is ALSO filtered can still relay. Without a cert, the eager
    // direct-QUIC relay dial is unchanged.
    let relay_rungs = ladder_known(relay_ladder, &cfg.relay_raw, fd_raw);
    let relay = match front_door_cert {
        Some(edge_cert) => RelayFallback::Ladder {
            rungs: &relay_rungs,
            edge_cert: edge_cert.clone(),
            direct_timeout: DIRECT_DIAL_TIMEOUT,
        },
        // #103: dial the relay LAZILY (only on direct-dial failure).
        None => RelayFallback::QuicLazy(cfg.relay_addr_known()),
    };
    // #121: a relay-only member skips binding the direct listener even in Accept — it can't be dialed.
    let listener = match cfg.role {
        ChannelRole::Accept if !cfg.relay_only => Some(crate::transport::build_direct_listener_at(cfg.listen_addr)?.0),
        _ => None,
    };
    let session = run_channel_join_with_admission(
        admission,
        relay,
        request,
        &cfg.holder,
        cfg.role,
        &cfg.own_noise_private,
        listener,
        DIRECT_DIAL_TIMEOUT,
        CHANNEL_ACCEPT_TIMEOUT,
        local,
        cfg.direct_upgrade,
        cfg.accept_race,
        cfg.peer_pin.as_ref(),
    )
    .await;
    // A session that ended in error (a dead relay address, say) asks for a refresh before the
    // caller's loop dials again.
    if session.is_err() {
        JoinRefresher::kick_opt(refresh);
    }
    session
}
