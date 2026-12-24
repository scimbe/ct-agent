//! The node's loop: fetch, verify, persist, then act. Everything it does is one of the steps
//! of [`Engine::tick`], in this order, and every step that writes or starts or stops passes a
//! fault point, so that a test can kill the node there.
//!
//! * **Outage.** A failing source is logged and waited out with a backoff. It never stops a
//!   process: only a verified removal, the end of the freshness proof or the operator does.
//! * **Deadline.** [`Engine::run`] sleeps until the proof ends and then plans again; with no
//!   proof there is no desired state and everything stops (`reconcile::plan(None, ..)`).
//! * **Start.** [`Engine::open`] replays the log through the same checks as fresh input;
//!   [`Engine::startup`] then reaps processes an earlier run left behind.

use std::collections::BTreeMap;
use std::future::Future;
use std::sync::Arc;
use std::time::Duration;

use super::cleanup;
use super::lease::{Entry, Follower, OwnKeys, Refusal};
use super::reconcile::{plan, Action, ChannelId, ChannelSpec, Live, Overlap};
use super::source::{ChainSource, SourceError};
use super::state::Dir;
use crate::reconnect::Backoff;
use crate::topology::keys::Store;

/// A place where a test can end the node, as `kill -9` would: nothing after it runs.
#[derive(Debug, PartialEq, Eq)]
pub struct Crashed(pub &'static str);

/// Fault injection. The real node uses [`NoFault`].
pub trait Fault: Send + Sync {
    /// Called before each side effect. `Err` means the node is killed here.
    fn point(&self, what: &'static str) -> Result<(), Crashed>;
}

/// No faults.
pub struct NoFault;

impl Fault for NoFault {
    fn point(&self, _what: &'static str) -> Result<(), Crashed> {
        Ok(())
    }
}

/// The node's clock, in unix seconds.
pub trait Clock: Send + Sync {
    /// Now.
    fn now(&self) -> u64;
}

/// The real clock.
pub struct SystemClock;

impl Clock for SystemClock {
    fn now(&self) -> u64 {
        std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
    }
}

/// A clock that follows tokio's (pausable) time from a given start: for tests.
pub struct TokioClock {
    base: u64,
    start: tokio::time::Instant,
}

impl TokioClock {
    /// `base` unix seconds at the moment of the call.
    pub fn new(base: u64) -> Self {
        TokioClock { base, start: tokio::time::Instant::now() }
    }
}

impl Clock for TokioClock {
    fn now(&self) -> u64 {
        self.base + self.start.elapsed().as_secs()
    }
}

/// What starts and stops the channel processes.
#[allow(async_fn_in_trait)]
pub trait Runner {
    /// What runs, as the node knows it.
    fn live(&mut self, now: u64) -> BTreeMap<ChannelId, Live>;
    /// Start a process for `spec`. `lease_secs` is the grace of its grant check.
    async fn start(&mut self, spec: &ChannelSpec, lease_secs: u64, now: u64) -> Result<(), String>;
    /// Stop the process of `id` and wait until it is gone.
    async fn stop(&mut self, id: &ChannelId);
    /// End processes an earlier run of the node left behind. Returns how many.
    async fn reap(&mut self) -> usize;
}

/// Timing of the loop, in seconds.
#[derive(Clone, Copy, Debug)]
pub struct Timing {
    /// Between two fetches when all is well.
    pub poll: u64,
    /// Between two plans without a fetch (readiness, overlap, deadline).
    pub housekeeping: u64,
    /// The overlap rule.
    pub overlap: Overlap,
}

impl Default for Timing {
    fn default() -> Self {
        Timing { poll: 30, housekeeping: 5, overlap: Overlap::default() }
    }
}

/// How the engine ended.
#[derive(Debug, PartialEq, Eq)]
pub enum Exit {
    /// The operator asked it to stop.
    Stopped,
    /// A verified revision took this node out; keys and processes were removed.
    Removed(cleanup::Report),
}

/// What can end a tick abnormally.
#[derive(Debug)]
pub enum EngineError {
    /// A fault point fired (tests only).
    Crashed(Crashed),
    /// The disk refused.
    Io(std::io::Error),
    /// The pinned data does not fit (genesis against id).
    Refused(Refusal),
}

impl From<Crashed> for EngineError {
    fn from(c: Crashed) -> Self {
        EngineError::Crashed(c)
    }
}

impl From<std::io::Error> for EngineError {
    fn from(e: std::io::Error) -> Self {
        EngineError::Io(e)
    }
}

impl std::fmt::Display for EngineError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            EngineError::Crashed(c) => write!(f, "killed at {}", c.0),
            EngineError::Io(e) => write!(f, "{e}"),
            EngineError::Refused(r) => write!(f, "{r}"),
        }
    }
}

impl std::error::Error for EngineError {}

/// The loop.
pub struct Engine<S: ChainSource, R: Runner> {
    follower: Follower,
    dir: Dir,
    store: Store,
    scope: String,
    source: S,
    runner: R,
    timing: Timing,
    fault: Arc<dyn Fault>,
    backoff: Backoff,
    last_fetch_ok: bool,
    /// Lines for the operator; kept short and free of secrets.
    pub log: Vec<String>,
}

impl<S: ChainSource, R: Runner> Engine<S, R> {
    /// Build the follower from the pinned data and replay the log through it.
    #[allow(clippy::too_many_arguments)]
    pub fn open(dir: Dir, store: Store, scope: &str, keys: OwnKeys, source: S, runner: R, timing: Timing, fault: Arc<dyn Fault>, now: u64) -> Result<Self, EngineError> {
        let pinned = dir.load_pinned()?;
        let id = decode32(&pinned.topology).ok_or_else(|| EngineError::Io(std::io::Error::new(std::io::ErrorKind::InvalidData, "node.json: topology is not 64 hex")))?;
        let genesis = decode_hex(&pinned.genesis).ok_or_else(|| EngineError::Io(std::io::Error::new(std::io::ErrorKind::InvalidData, "node.json: genesis is not hex")))?;
        let mut follower = Follower::start(id, &genesis, keys).map_err(EngineError::Refused)?;
        let mut log = Vec::new();
        for entry in dir.load_log()? {
            if let Err(e) = follower.replay(&entry, now) {
                // A proof that ran out while the node was down, an old slice: not an error of the file.
                log.push(format!("replay: {e}"));
            }
        }
        Ok(Engine { follower, dir, store, scope: scope.to_string(), source, runner, timing, fault, backoff: Backoff::new(Duration::from_secs(1), Duration::from_secs(300), u32::MAX), last_fetch_ok: true, log })
    }

    /// The follower, read only.
    pub fn follower(&self) -> &Follower {
        &self.follower
    }

    /// The runner (tests look at it).
    pub fn runner(&self) -> &R {
        &self.runner
    }

    /// End what an earlier run left behind.
    pub async fn startup(&mut self) -> Result<(), EngineError> {
        self.fault.point("reap")?;
        let n = self.runner.reap().await;
        if n > 0 {
            self.log.push(format!("ended {n} channel process(es) an earlier run left behind"));
        }
        Ok(())
    }

    /// One cycle: fetch and verify, persist, then act on what is verified.
    pub async fn tick(&mut self, now: u64) -> Result<Option<Exit>, EngineError> {
        self.fault.point("tick")?;
        self.last_fetch_ok = self.fetch(now).await;
        self.persist().await?;
        if self.last_fetch_ok {
            self.backoff.reset();
        }
        if self.follower.removed() {
            return Ok(Some(self.remove_self().await?));
        }
        self.apply(now).await?;
        Ok(None)
    }

    /// Plan and act without fetching (the deadline, readiness, overlap).
    pub async fn housekeeping(&mut self, now: u64) -> Result<Option<Exit>, EngineError> {
        if self.follower.removed() {
            return Ok(Some(self.remove_self().await?));
        }
        self.apply(now).await?;
        Ok(None)
    }

    /// Fetch and verify. Returns whether the source answered at all. Refusals are logged and
    /// leave the state as it was.
    async fn fetch(&mut self, now: u64) -> bool {
        let mut answered = true;
        // A long chain comes in pages: take them one after the other, each checked before the
        // next is asked for, with a bound so a source that never ends cannot keep the node here.
        for _ in 0..64 {
            let epoch = self.follower.chain().epoch();
            match self.source.chain_after(self.follower.number(), epoch).await {
                Ok(batch) => {
                    let before = self.follower.number();
                    if batch.checkpoint.is_some() || !batch.bundles.is_empty() {
                        if let Err(e) = self.follower.ingest_chain(&batch.bundles, batch.checkpoint.as_deref(), now) {
                            if !matches!(e, Refusal::Older { .. }) {
                                self.log.push(format!("chain: {e}"));
                            }
                        }
                    }
                    // The proof is for the head: only the last page is followed by it.
                    if let (false, Some(p)) = (batch.more, batch.lease) {
                        if let Err(e) = self.follower.ingest_lease(&p.lease, &p.delegation, p.renewal.as_deref(), now) {
                            self.log.push(format!("proof: {e}"));
                        }
                    }
                    // Only a page that moved the chain is followed by another.
                    if !(batch.more && self.follower.number() != before) {
                        break;
                    }
                }
                Err(e) => {
                    answered = false;
                    self.note_source_error(&e);
                    break;
                }
            }
        }
        let wanted = self.follower.slice_number() != Some(self.follower.number());
        if let (true, Some(slot)) = (wanted, self.follower.slot()) {
            match self.source.slice(slot, self.follower.number().saturating_sub(1)).await {
                Ok(Some(sealed)) => {
                    if let Err(e) = self.follower.ingest_slice(&sealed, now) {
                        self.log.push(format!("slice: {e}"));
                    }
                }
                Ok(None) => {}
                Err(e) => {
                    answered = false;
                    self.note_source_error(&e);
                }
            }
        }
        answered
    }

    fn note_source_error(&mut self, e: &SourceError) {
        // Waiting is all an outage does. The line is the same each time so a log shows a pattern.
        self.log.push(format!("source: {e}"));
        if self.log.len() > 200 {
            self.log.drain(..100);
        }
    }

    async fn persist(&mut self) -> Result<(), EngineError> {
        for e in self.follower.take_log() {
            self.fault.point("persist")?;
            self.dir.append(&e)?;
            self.fault.point("persisted")?;
        }
        Ok(())
    }

    async fn apply(&mut self, now: u64) -> Result<(), EngineError> {
        let desired = self.follower.desired(now);
        let live = self.runner.live(now);
        let steps = plan(desired.as_ref(), &live, now, self.timing.overlap);
        for step in steps {
            match step {
                Action::Stop(id, why) => {
                    self.fault.point("stop")?;
                    self.runner.stop(&id).await;
                    self.log.push(format!("stopped {} ({why:?})", short(&id)));
                }
                Action::Start(id) => {
                    let Some(spec) = desired.as_ref().and_then(|d| d.channels.get(&id)) else { continue };
                    self.fault.point("start")?;
                    if let Err(e) = self.runner.start(spec, self.follower.lease_secs(), now).await {
                        self.log.push(format!("start {}: {e}", short(&id)));
                    }
                }
            }
        }
        Ok(())
    }

    async fn remove_self(&mut self) -> Result<Exit, EngineError> {
        let live: Vec<ChannelId> = self.runner.live(0).keys().copied().collect();
        for id in live {
            self.fault.point("stop")?;
            self.runner.stop(&id).await;
        }
        let fault = self.fault.clone();
        let report = cleanup::cleanup_with(&self.dir, &self.store, &self.scope, &mut |at| fault.point(at))?;
        Ok(Exit::Removed(report))
    }

    /// Run until `stop` resolves or a verified revision removes this node.
    pub async fn run(&mut self, clock: &dyn Clock, stop: impl Future<Output = ()>) -> Result<Exit, EngineError> {
        self.startup().await?;
        tokio::pin!(stop);
        let mut next_fetch = 0u64;
        loop {
            let now = clock.now();
            let exit = if now >= next_fetch {
                let e = self.tick(now).await?;
                // A failed fetch waits longer, up to five minutes; a good one waits `poll`.
                let wait = if self.last_fetch_ok { self.timing.poll } else { self.backoff.next_delay().map(|d| d.as_secs()).unwrap_or(300) };
                next_fetch = now + wait.max(1);
                e
            } else {
                self.housekeeping(now).await?
            };
            if let Some(e) = exit {
                return Ok(e);
            }
            // Sleep to the nearest of: housekeeping, the next fetch, the end of the proof.
            let now = clock.now();
            let mut wake = self.timing.housekeeping.max(1);
            wake = wake.min(next_fetch.saturating_sub(now).max(1));
            let until = self.follower.proof_until();
            if until > now {
                wake = wake.min(until - now);
            }
            tokio::select! {
                _ = tokio::time::sleep(Duration::from_secs(wake)) => {}
                _ = &mut stop => {
                    self.fault.point("stop-all")?;
                    let live: Vec<ChannelId> = self.runner.live(clock.now()).keys().copied().collect();
                    for id in live {
                        self.runner.stop(&id).await;
                    }
                    return Ok(Exit::Stopped);
                }
            }
        }
    }
}

fn short(id: &ChannelId) -> String {
    id.hex().chars().take(8).collect()
}

/// 64 hex characters to 32 bytes.
pub fn decode32(s: &str) -> Option<[u8; 32]> {
    decode_hex(s)?.try_into().ok()
}

/// Hex to bytes.
pub fn decode_hex(s: &str) -> Option<Vec<u8>> {
    if !s.len().is_multiple_of(2) || !s.is_ascii() {
        return None;
    }
    (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).ok()).collect()
}

/// A log entry for tests that need to inspect what was persisted.
pub fn entries_of(dir: &Dir) -> std::io::Result<Vec<Entry>> {
    dir.load_log()
}
