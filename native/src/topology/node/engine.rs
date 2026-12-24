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
use super::reconcile::{plan, Action, ChannelId, ChannelSpec, Desired, Live, Overlap};
use super::source::{ChainSource, Enrolment, SourceError};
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

/// Most lines the operator log keeps.
pub const LOG_LINES: usize = 200;

/// Timing of the loop, in seconds.
#[derive(Clone, Copy, Debug)]
pub struct Timing {
    /// Between two fetches when all is well.
    pub poll: u64,
    /// Between two plans without a fetch (readiness, overlap, deadline).
    pub housekeeping: u64,
    /// The longest a whole round of fetching may take; what is not done by then is dropped.
    pub tick_budget: u64,
    /// The overlap rule.
    pub overlap: Overlap,
}

impl Default for Timing {
    fn default() -> Self {
        Timing { poll: 30, housekeeping: 5, tick_budget: 20, overlap: Overlap::default() }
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
    /// What the control plane was last told, by channel: the grant that was enrolled.
    enrolled: BTreeMap<[u8; 32], Vec<u8>>,
    /// Print notices to standard error (the real binary does; tests do not).
    pub print: bool,
    /// Not before this time is a failed enrolment tried again (the control plane limits requests).
    next_enrol: u64,
    said_at: BTreeMap<String, u64>,
    last_refusal: String,
    /// The verified state gives this machine no connection (or no proof is left): ask slowly.
    no_connection: bool,
    /// Since when (Unix seconds) the machine has had no connection.
    no_connection_since: u64,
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
        Ok(Engine { follower, dir, store, scope: scope.to_string(), source, runner, timing, fault, backoff: Backoff::new(Duration::from_secs(1), Duration::from_secs(300), u32::MAX), last_fetch_ok: true, enrolled: BTreeMap::new(), print: false, next_enrol: 0, said_at: BTreeMap::new(), last_refusal: String::new(), no_connection: false, no_connection_since: 0, log })
    }

    /// The hosts this machine agrees to dial besides itself (see `--allow-target`).
    pub fn allow_targets(&mut self, hosts: Vec<String>) {
        self.follower.set_allowed_hosts(hosts);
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
            self.note(format!("ended {n} channel process(es) an earlier run left behind"));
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
                                self.refused("chain", &e);
                            }
                        }
                    }
                    // The proof is for the head: only the last page is followed by it.
                    if let (false, Some(p)) = (batch.more, batch.lease) {
                        if let Err(e) = self.follower.ingest_lease(&p.lease, &p.delegation, p.renewal.as_deref(), now) {
                            self.refused("freshness proof", &e);
                        }
                    }
                    // Only a page that moved the chain is followed by another.
                    if !(batch.more && self.follower.number() != before) {
                        break;
                    }
                }
                Err(e) => {
                    answered = false;
                    self.note_source_error("chain", &e);
                    break;
                }
            }
        }
        let wanted = self.follower.slice_number() != Some(self.follower.number());
        if let (true, Some(slot)) = (wanted, self.follower.slot()) {
            match self.source.slice(slot, self.follower.number().saturating_sub(1)).await {
                Ok(Some(sealed)) => {
                    if let Err(e) = self.follower.ingest_slice(&sealed, now) {
                        self.refused("slice", &e);
                    }
                }
                Ok(None) => {}
                Err(e) => {
                    answered = false;
                    self.note_source_error("slice", &e);
                }
            }
        }
        answered
    }

    /// An answer that did not verify: said in words, once per distinct reason, and the state
    /// stays as it was verified before.
    fn refused(&mut self, what: &str, why: &Refusal) {
        let line = format!("the control plane's {what} was refused ({why}); this machine keeps what it verified before");
        if self.last_refusal != line {
            if self.print {
                eprintln!("ct-agent node: {line}");
            }
            self.last_refusal = line.clone();
        }
        self.note(line);
    }

    fn note_source_error(&mut self, what: &str, e: &SourceError) {
        // Waiting is all an outage does. Said once in five minutes, in words.
        self.say(format!("the control plane's {what} answer could not be used ({e}); this machine keeps what it verified before and asks again"));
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
        let proof_over = desired.is_none() && self.follower.proof_until() != 0 && now >= self.follower.proof_until();
        let no_connection = desired.as_ref().is_some_and(|d| d.channels.is_empty());
        let was = self.no_connection;
        self.no_connection = proof_over || no_connection;
        if self.no_connection && !was {
            self.no_connection_since = now;
        }
        if self.no_connection {
            self.say(format!(
                "This topology currently gives this machine no connection{}; the owner may have removed it. Its keys are kept. Ask the owner, or leave with `ct-agent node leave --scope {}` (not available yet in this preview: until then remove the folder of this scope). This machine asks again every few minutes.",
                if proof_over { " and nothing proves any longer that it belongs to it" } else { "" },
                self.scope
            ));
        }
        if desired.is_some() && self.follower.slice_pending() {
            self.say(format!("revision {} is verified but its slice for this machine has not come; the connections of the earlier slice run no longer than the proof of the earlier revision allows (until {})", self.follower.number(), self.follower.slice_until_for_say()));
        }
        let refused = self.follower.refused_targets();
        if !refused.is_empty() {
            self.say(format!("this machine refuses to dial {} for the owner's slice: it was not allowed here; name a host you accept with --allow-target <host>", refused.join(", ")));
        }
        self.enrol(desired.as_ref(), now).await;
        let live = self.runner.live(now);
        // A process whose grant ended is held, not started again with it: say that it waits.
        if let Some(d) = desired.as_ref() {
            for (id, l) in &live {
                if l.ended && d.channels.get(id).is_some_and(|s| s.grant_digest() == l.grant) {
                    self.say(format!("connection {}: its grant has ended and no new one has come. Either the owner's machine (the keeper) is not running, or the control plane holds the renewal back; the connection starts again by itself when a new grant is there", short(id)));
                }
            }
        }
        let steps = plan(desired.as_ref(), &live, now, self.timing.overlap);
        for step in steps {
            match step {
                Action::Stop(id, why) => {
                    self.fault.point("stop")?;
                    self.runner.stop(&id).await;
                    self.note(format!("stopped {} ({why:?})", short(&id)));
                }
                Action::Start(id) => {
                    let Some(spec) = desired.as_ref().and_then(|d| d.channels.get(&id)) else { continue };
                    self.fault.point("start")?;
                    if let Err(e) = self.runner.start(spec, self.follower.lease_secs(), now).await {
                        self.say(format!("connection {} not started: {e}", short(&id)));
                    }
                }
            }
        }
        Ok(())
    }

    #[cfg(test)]
    pub async fn bounded_tick_for_tests(&mut self, clock: &dyn Clock, now: u64) -> Result<Option<Exit>, EngineError> {
        self.bounded_tick(clock, now).await
    }

    #[cfg(test)]
    pub fn proof_until_for_tests(&self) -> u64 {
        self.follower.proof_until()
    }

    /// Keep a line for the operator; the log is bounded (the newest lines stay).
    fn note(&mut self, line: String) {
        self.log.push(line);
        if self.log.len() > LOG_LINES {
            let drop = self.log.len() - LOG_LINES / 2;
            self.log.drain(..drop);
        }
    }

    /// Say a line to the person (and keep it in the log). The same line twice in a row is said once.
    fn say(&mut self, line: String) {
        // The same line again only after five minutes, however many other lines came between.
        let at = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0);
        let fresh = self.said_at.get(&line).is_none_or(|t| at >= t + 300);
        if fresh {
            if self.print {
                eprintln!("ct-agent node: {line}");
            }
            self.said_at.insert(line.clone(), at);
            if self.said_at.len() > 64 {
                self.said_at.retain(|_, t| at < *t + 300);
            }
            self.note(line);
        }
    }

    /// Tell the control plane which channels this node serves, whenever the grant of one is new.
    /// Without it the edge does not know the node. A refusal is said with the reason; the next
    /// round tries again (a signed answer never depends on it).
    async fn enrol(&mut self, desired: Option<&Desired>, now: u64) {
        let Some(d) = desired else {
            if self.follower.slot().is_none() {
                self.say("waiting: this machine has not been approved yet (no place in the topology)".to_string());
            } else {
                self.say("waiting: no valid freshness proof or no connection to serve yet".to_string());
            }
            return;
        };
        let want: Vec<Enrolment> = d.channels.iter().filter(|(id, c)| self.enrolled.get(&id.0) != Some(&c.grant)).map(|(id, c)| Enrolment { channel: id.0, grant: c.grant.clone() }).collect();
        if want.is_empty() {
            if !d.channels.is_empty() {
                self.say(format!("running {} connection(s) of revision {}", d.channels.len(), d.number));
            }
            return;
        }
        if now < self.next_enrol {
            return;
        }
        match self.source.enroll(&want).await {
            Ok(()) => {
                for w in &want {
                    self.enrolled.insert(w.channel, w.grant.clone());
                }
                self.say(format!("enrolled {} connection(s) with the control plane", want.len()));
            }
            Err(e) => {
                self.next_enrol = now + 30;
                self.say(format!("enrolment with the control plane failed ({e}); connections cannot start until it succeeds; trying again"));
            }
        }
    }

    async fn remove_self(&mut self) -> Result<Exit, EngineError> {
        if let Err(e) = self.source.withdraw().await {
            self.note(format!("withdraw: {e}"));
        }
        let live: Vec<ChannelId> = self.runner.live(0).keys().copied().collect();
        for id in live {
            self.fault.point("stop")?;
            self.runner.stop(&id).await;
        }
        let fault = self.fault.clone();
        let report = cleanup::cleanup_with(&self.dir, &self.store, &self.scope, &mut |at| fault.point(at))?;
        Ok(Exit::Removed(report))
    }

    /// Seconds to the next fetch. Normally `poll`; after a failed fetch the growing backoff. A
    /// machine that has had no connection for ten minutes asks every two to five minutes,
    /// jittered (`rand01` in [0, 1)), so a removed machine does not hammer the control plane;
    /// in the first ten minutes (an outage that just ended) it asks every half minute at most, so
    /// it is back soon after the control plane is.
    pub fn next_wait(&mut self, now: u64, rand01: f64) -> u64 {
        if self.no_connection {
            if now >= self.no_connection_since + 600 {
                return 120 + (rand01.clamp(0.0, 0.999) * 180.0) as u64;
            }
            return self.timing.poll.min(30);
        }
        if self.last_fetch_ok {
            self.timing.poll
        } else {
            self.backoff.next_delay().map(|d| d.as_secs()).unwrap_or(300)
        }
    }

    /// One round of fetching, bounded as a whole and by the end of the proof: whichever comes
    /// first ends it, and what is then due (the stop at the end of a lease) is done at once with
    /// the time as it is then. A provider that answers a byte at a time cannot delay it.
    async fn bounded_tick(&mut self, clock: &dyn Clock, now: u64) -> Result<Option<Exit>, EngineError> {
        let until = self.follower.proof_until();
        let to_proof = until.saturating_sub(now);
        let budget = if to_proof > 0 { self.timing.tick_budget.min(to_proof) } else { self.timing.tick_budget }.max(1);
        let done = tokio::time::timeout(Duration::from_secs(budget), self.tick(now)).await;
        match done {
            Ok(r) => {
                let exit = r?;
                // The awaits took time: plan again with the time as it is now.
                if exit.is_none() {
                    return self.housekeeping(clock.now()).await;
                }
                Ok(exit)
            }
            Err(_) => {
                self.last_fetch_ok = false;
                self.say("the control plane answered too slowly; what it did not finish is dropped".to_string());
                self.housekeeping(clock.now()).await
            }
        }
    }

    /// Run until `stop` resolves or a verified revision removes this node.
    pub async fn run(&mut self, clock: &dyn Clock, stop: impl Future<Output = ()>) -> Result<Exit, EngineError> {
        self.startup().await?;
        tokio::pin!(stop);
        let mut next_fetch = 0u64;
        loop {
            let now = clock.now();
            let exit = if now >= next_fetch {
                let e = self.bounded_tick(clock, now).await?;
                // A failed fetch waits longer, up to five minutes; a good one waits `poll`.
                let wait = self.next_wait(clock.now(), rand::random::<f64>());
                next_fetch = clock.now() + wait.max(1);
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
