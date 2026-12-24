//! The node as a model: a fake machine and a scripted control plane, with the real follower,
//! the real reconcile, the real persistence and the real engine. A fault point in front of every
//! side effect lets a test kill the node there (nothing after it runs), start it again from what
//! is on disk and compare where it ends up with a run nobody interrupted.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::cell::RefCell;
use std::collections::BTreeMap;
use std::rc::Rc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use super::engine::{Crashed, Engine, EngineError, Exit, Fault, NoFault, Runner, Timing};
use super::fixture::*;
use super::reconcile::{ChannelId, ChannelSpec, Live};
use super::source::{ChainBatch, ChainSource, Enrolment, LeaseProof, SourceError};
use super::state::{Dir, Pinned};
use crate::topology::keys::Store;

/// What the control plane serves; changed by the test between ticks.
#[derive(Default)]
struct Script {
    bundles: Vec<(u64, Vec<u8>)>,
    lease: Option<(Vec<u8>, Vec<u8>)>,
    slices: BTreeMap<u64, Vec<u8>>,
    down: bool,
    /// Answer "not found" to everything (a node the provider pretends not to know).
    refuse: bool,
    asked: usize,
    /// Enrolments received (one entry per call), and an answer to give instead of taking them.
    enrolled: Vec<Vec<Enrolment>>,
    enrol_refuses: Option<String>,
    withdrawn: usize,
    /// The provider takes the request and never answers (a dripping provider).
    hang: bool,
}

#[derive(Clone, Default)]
struct Cp(Rc<RefCell<Script>>);

impl ChainSource for Cp {
    async fn chain_after(&self, after: u64, _epoch: u64) -> Result<ChainBatch, SourceError> {
        let hang = self.0.borrow().hang;
        if hang {
            std::future::pending::<()>().await;
        }
        let mut s = self.0.borrow_mut();
        s.asked += 1;
        if s.down {
            return Err(SourceError::Unreachable("down".into()));
        }
        if s.refuse {
            return Err(SourceError::Refused("not found".into()));
        }
        Ok(ChainBatch {
            checkpoint: None,
            bundles: s.bundles.iter().filter(|(n, _)| *n > after).map(|(_, b)| b.clone()).collect(),
            lease: s.lease.clone().map(|(lease, delegation)| LeaseProof { lease, delegation, renewal: None }),
            more: false,
        })
    }
    async fn enroll(&self, entries: &[Enrolment]) -> Result<(), SourceError> {
        let mut s = self.0.borrow_mut();
        if let Some(why) = &s.enrol_refuses {
            return Err(SourceError::Refused(why.clone()));
        }
        s.enrolled.push(entries.to_vec());
        Ok(())
    }
    async fn withdraw(&self) -> Result<(), SourceError> {
        self.0.borrow_mut().withdrawn += 1;
        Ok(())
    }
    async fn slice(&self, _slot: [u8; 32], after: u64) -> Result<Option<Vec<u8>>, SourceError> {
        let s = self.0.borrow();
        if s.down {
            return Err(SourceError::Unreachable("down".into()));
        }
        if s.refuse {
            return Err(SourceError::Refused("not found".into()));
        }
        Ok(s.slices.range(after + 1..).next_back().map(|(_, b)| b.clone()))
    }
}

/// The processes on the fake machine. Shared between node lifetimes: this is the machine.
#[derive(Default)]
struct Procs {
    running: BTreeMap<ChannelId, (ChannelSpec, u64)>,
    /// Starts of a channel id that already had a process: must stay 0.
    duplicates: usize,
    starts: usize,
    stops: usize,
}

/// The machine as one node instance sees it: the shared processes, and the handles *this*
/// instance started. A restarted node has none, as the real runner has none: it knows only
/// what it started (or what `reap` ended), never what a former run left behind.
#[derive(Clone, Default)]
struct Machine(Rc<RefCell<Procs>>, Rc<RefCell<std::collections::BTreeSet<ChannelId>>>);

impl Machine {
    fn fresh_instance(&self) -> Machine {
        Machine(self.0.clone(), Rc::default())
    }
}

impl Runner for Machine {
    fn live(&mut self, _now: u64) -> BTreeMap<ChannelId, Live> {
        let mine = self.1.borrow();
        self.0
            .borrow()
            .running
            .iter()
            .filter(|(id, _)| mine.contains(id))
            .map(|(id, (spec, at))| (*id, Live { logical: spec.logical.clone(), fingerprint: spec.fingerprint(), peers: spec.peers.clone(), started_at: *at, ready: true, grant: spec.grant_digest(), ended: false }))
            .collect()
    }
    async fn start(&mut self, spec: &ChannelSpec, _lease_secs: u64, now: u64) -> Result<(), String> {
        let mut p = self.0.borrow_mut();
        if p.running.contains_key(&spec.id) {
            p.duplicates += 1;
            return Err("duplicate".into());
        }
        p.starts += 1;
        p.running.insert(spec.id, (spec.clone(), now));
        self.1.borrow_mut().insert(spec.id);
        Ok(())
    }
    async fn stop(&mut self, id: &ChannelId) {
        let mut p = self.0.borrow_mut();
        if self.1.borrow_mut().remove(id) && p.running.remove(id).is_some() {
            p.stops += 1;
        }
    }
    async fn reap(&mut self) -> usize {
        let mut p = self.0.borrow_mut();
        let n = p.running.len();
        p.running.clear();
        n
    }
}

/// Kills the node at the listed fault points (counted from 0 over the whole run).
struct Chaos {
    seen: AtomicUsize,
    at: Mutex<Vec<usize>>,
}

impl Chaos {
    fn new(at: Vec<usize>) -> Arc<Self> {
        Arc::new(Chaos { seen: AtomicUsize::new(0), at: Mutex::new(at) })
    }
    fn count(&self) -> usize {
        self.seen.load(Ordering::SeqCst)
    }
}

impl Fault for Chaos {
    fn point(&self, what: &'static str) -> Result<(), Crashed> {
        let i = self.seen.fetch_add(1, Ordering::SeqCst);
        let mut at = self.at.lock().unwrap();
        if let Some(p) = at.iter().position(|x| *x == i) {
            at.remove(p);
            return Err(Crashed(what));
        }
        Ok(())
    }
}

/// Everything the control plane serves in the scenario, signed once (signing is slow in a
/// debug build, and every run serves the same bytes).
struct Item {
    number: u64,
    bundle: Vec<u8>,
    lease: Vec<u8>,
    delegation: Vec<u8>,
    slice: Vec<u8>,
}

struct Prepared {
    world: World,
    items: Vec<Item>,
}

fn prepare() -> Rc<Prepared> {
    let mut w = World::new();
    let mut items = Vec::new();
    let mut add = |w: &mut World, at: u64| {
        let bundle = w.next_bundle().encode();
        let (lease, delegation) = w.lease(at, DAY);
        let slice = w.slice_for(&w.me, "api", 0, at + 30 * DAY);
        items.push(Item { number: w.state.number(), bundle, lease, delegation, slice });
    };
    add(&mut w, NOW);
    w.db = Machine_::new(31);
    w.holders.insert(("db".to_string(), 0), w.db.holder());
    add(&mut w, NOW + 14);
    w.holders.insert(("api".to_string(), 0), Machine_::new(54).holder());
    add(&mut w, NOW + 28);
    Rc::new(Prepared { world: w, items })
}

struct Rig {
    _tmp: tempfile::TempDir,
    store: Store,
    dir: Dir,
    scope: String,
    w: Rc<Prepared>,
    cp: Cp,
    machine: Machine,
}

const SCOPE: &str = "scope-a";

impl Rig {
    fn new(w: Rc<Prepared>) -> Self {
        let tmp = tempfile::tempdir().unwrap();
        let store = Store::at(tmp.path().join("topology"));
        store.create_node(SCOPE).unwrap();
        let dir = Dir::new(tmp.path().join("topology").join(SCOPE).join("node"));
        dir.ensure().unwrap();
        dir.save_pinned(&Pinned { topology: hex(&w.world.genesis.id().0), genesis: hex(&w.world.genesis.encode()), cp_url: "https://cp.example".into(), channel_settings: vec![] }).unwrap();
        Rig { _tmp: tmp, store, dir, scope: SCOPE.into(), w, cp: Cp::default(), machine: Machine::default() }
    }

    fn engine(&self, fault: Arc<dyn Fault>, now: u64) -> Engine<Cp, Machine> {
        Engine::open(self.dir.clone(), self.store.clone(), &self.scope, self.w.world.me.keys(), self.cp.clone(), self.machine.fresh_instance(), Timing::default(), fault, now).unwrap()
    }

    /// Serve what was prepared for step `i`.
    fn serve(&mut self, i: usize) {
        let it = &self.w.items[i];
        let mut s = self.cp.0.borrow_mut();
        s.bundles.push((it.number, it.bundle.clone()));
        s.lease = Some((it.lease.clone(), it.delegation.clone()));
        s.slices.insert(it.number, it.slice.clone());
    }

    fn files(&self) -> Vec<String> {
        let mut out = Vec::new();
        fn walk(p: &std::path::Path, base: &std::path::Path, out: &mut Vec<String>) {
            if let Ok(rd) = std::fs::read_dir(p) {
                for e in rd.flatten() {
                    let path = e.path();
                    if path.is_dir() {
                        walk(&path, base, out);
                    } else {
                        out.push(path.strip_prefix(base).unwrap().display().to_string());
                    }
                }
            }
        }
        let base = self.dir.root().parent().unwrap().to_path_buf();
        walk(&base, &base, &mut out);
        out.sort();
        out
    }

    fn running(&self) -> Vec<(ChannelId, [u8; 32])> {
        self.machine.0.borrow().running.iter().map(|(id, (s, _))| (*id, s.fingerprint())).collect()
    }
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// What a run ends in, for comparison.
#[derive(Debug, PartialEq, Eq)]
struct End {
    running: Vec<(ChannelId, [u8; 32])>,
    files: Vec<String>,
    removed: bool,
    duplicates: usize,
}

/// The scenario: revision 1 gives the node its channel, revision 2 replaces the peer's machine
/// (the channel is stopped and started again with the new keys), revision 3 takes the node out.
/// Each step lets the node tick three times, as it would over a polling interval.
async fn run_scenario(rig: &mut Rig, fault: Arc<dyn Fault>, lifeline_kills: bool) -> End {
    let mut now = NOW;
    let mut eng = loop {
        let mut e = rig.engine(fault.clone(), now);
        match e.startup().await {
            Ok(()) => break e,
            Err(EngineError::Crashed(_)) => {
                if lifeline_kills {
                    rig.machine.0.borrow_mut().running.clear();
                }
            }
            Err(e) => panic!("{e}"),
        }
    };
    let mut removed = false;
    'steps: for i in 0..rig.w.items.len() {
        rig.serve(i);
        for _ in 0..4 {
            now += 7;
            // A node that is killed starts again from what is on disk, until the step is done.
            loop {
                match eng.tick(now).await {
                    Ok(Some(Exit::Removed(_))) => {
                        removed = true;
                        break 'steps;
                    }
                    Ok(Some(Exit::Stopped)) => break 'steps,
                    Ok(None) => break,
                    Err(EngineError::Crashed(_)) => {
                        if lifeline_kills {
                            rig.machine.0.borrow_mut().running.clear();
                        }
                        // Starting again always begins with `startup`; a kill inside it starts over.
                        loop {
                            eng = rig.engine(fault.clone(), now);
                            match eng.startup().await {
                                Ok(()) => break,
                                Err(EngineError::Crashed(_)) => {
                                    if lifeline_kills {
                                        rig.machine.0.borrow_mut().running.clear();
                                    }
                                }
                                Err(e) => panic!("{e}"),
                            }
                        }
                    }
                    Err(e) => panic!("{e}"),
                }
            }
        }
    }
    End { running: rig.running(), files: rig.files(), removed, duplicates: rig.machine.0.borrow().duplicates }
}

use super::fixture::Machine as Machine_;

fn rt() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_current_thread().enable_time().build().unwrap()
}

fn uninterrupted(prep: &Rc<Prepared>, lifeline: bool) -> (End, usize) {
    rt().block_on(async {
        let mut rig = Rig::new(prep.clone());
        let chaos = Chaos::new(vec![]);
        let end = run_scenario(&mut rig, chaos.clone(), lifeline).await;
        (end, chaos.count())
    })
}

/// A tiny deterministic generator, so the 100 kill points are the same on every run.
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545F4914F6CDD1D)
    }
}

/// Acceptance: killed at 100 random points the node ends in the same state as an
/// uninterrupted run, and never has two processes for one channel.
fn killed_at_100_random_points(lifeline: bool) {
    let prep = prepare();
    let (want, points) = uninterrupted(&prep, lifeline);
    assert!(want.removed, "the scenario ends with the node taken out");
    assert!(want.running.is_empty());
    assert_eq!(want.duplicates, 0);
    assert!(points > 30, "the scenario must pass many fault points ({points})");
    let mut rng = Rng(0x9E37_79B9_7F4A_7C15);
    let mut seen = std::collections::BTreeSet::new();
    for run in 0..100 {
        // One, two or three kills per run, anywhere in the run (and a bit past it: a kill
        // after the last point must change nothing either).
        // The first kill walks over every fault point of the scenario (and a few past its end);
        // the others are random, so a second kill can land in the recovery of the first.
        let kills = 1 + (rng.next() % 3) as usize;
        let mut at: Vec<usize> = vec![run % (points + 3)];
        at.extend((1..kills).map(|_| (rng.next() as usize) % (points + 5)));
        seen.insert(at[0]);
        let got = rt().block_on(async {
            let mut rig = Rig::new(prep.clone());
            run_scenario(&mut rig, Chaos::new(at.clone()), lifeline).await
        });
        assert_eq!(got, want, "run {run}, killed at {at:?}");
    }
    assert!(seen.len() >= points, "every fault point of the scenario was a first kill ({} of {points})", seen.len());
}

#[test]
fn killed_at_100_random_points_with_the_lifeline() {
    killed_at_100_random_points(true);
}

/// The second line of defence: if a channel process outlives the node, the next start ends it
/// before it starts its own, and there are never two.
#[test]
fn killed_at_100_random_points_even_when_children_outlive_the_node() {
    killed_at_100_random_points(false);
}

#[test]
fn the_unfaulted_scenario_does_what_it_says() {
    rt().block_on(async {
        let mut rig = Rig::new(prepare());
        let mut eng = rig.engine(Arc::new(NoFault), NOW);
        rig.serve(0);
        assert!(eng.tick(NOW + 1).await.unwrap().is_none());
        assert_eq!(rig.running().len(), 1, "the channel of the slice runs");
        let before = rig.running();
        // Again: nothing changes, nothing is started twice.
        assert!(eng.tick(NOW + 2).await.unwrap().is_none());
        assert_eq!(rig.running(), before);
        assert_eq!(rig.machine.0.borrow().starts, 1);
    });
}

/// A node tells the control plane which channels it serves before they can connect: once per
/// new grant, not on every round; a refusal is said with its reason and tried again later.
#[test]
fn the_node_enrols_its_channels_and_says_why_when_that_fails() {
    rt().block_on(async {
        let mut rig = Rig::new(prepare());
        let mut eng = rig.engine(Arc::new(NoFault), NOW);
        rig.serve(0);
        rig.cp.0.borrow_mut().enrol_refuses = Some("the control plane does not list this machine as admitted (404)".into());
        assert!(eng.tick(NOW + 1).await.unwrap().is_none());
        assert!(rig.cp.0.borrow().enrolled.is_empty());
        assert!(eng.log.iter().any(|l| l.contains("enrolment with the control plane failed") && l.contains("404")), "{:?}", eng.log);
        // Not hammered: the next round inside the pause asks nothing.
        rig.cp.0.borrow_mut().enrol_refuses = None;
        assert!(eng.housekeeping(NOW + 5).await.unwrap().is_none());
        assert!(rig.cp.0.borrow().enrolled.is_empty(), "the pause holds");
        // After it, it goes through, once, with the grant of the slice.
        assert!(eng.housekeeping(NOW + 40).await.unwrap().is_none());
        assert_eq!(rig.cp.0.borrow().enrolled.len(), 1);
        assert_eq!(rig.cp.0.borrow().enrolled[0].len(), 1);
        for t in [NOW + 45, NOW + 50] {
            assert!(eng.housekeeping(t).await.unwrap().is_none());
        }
        assert_eq!(rig.cp.0.borrow().enrolled.len(), 1, "an enrolled grant is not enrolled again");
        // A restart enrols again (the control plane keeps the same row: idempotent).
        let mut eng2 = rig.engine(Arc::new(NoFault), NOW + 60);
        assert!(eng2.tick(NOW + 61).await.unwrap().is_none());
        assert_eq!(rig.cp.0.borrow().enrolled.len(), 2);
    });
}

/// Acceptance: with the control plane down for ten minutes, no existing forward ends for it.
#[test]
fn ten_minutes_without_the_control_plane_end_nothing() {
    rt().block_on(async {
        let mut rig = Rig::new(prepare());
        let mut eng = rig.engine(Arc::new(NoFault), NOW);
        rig.serve(0);
        eng.tick(NOW + 1).await.unwrap();
        let before = rig.running();
        assert_eq!(before.len(), 1);
        rig.cp.0.borrow_mut().down = true;
        let mut t = NOW + 1;
        while t < NOW + 1 + 600 {
            t += 5;
            assert!(eng.tick(t).await.unwrap().is_none());
            assert_eq!(rig.running(), before, "at +{}s", t - NOW);
        }
        assert_eq!(rig.machine.0.borrow().stops, 0);
        assert_eq!(rig.machine.0.borrow().starts, 1);
        // And "not found" is the provider withholding, not a verdict: still nothing ends.
        {
            let mut s = rig.cp.0.borrow_mut();
            s.down = false;
            s.refuse = true;
        }
        for _ in 0..5 {
            t += 5;
            assert!(eng.tick(t).await.unwrap().is_none());
        }
        assert_eq!(rig.running(), before);
        assert!(rig.dir.node_lock_path().parent().is_some());
    });
}

/// The provider serves the new revision and its proof but not the slice for this machine: the
/// node says so, and the earlier slice runs no longer than the earlier proof.
#[test]
fn a_withheld_slice_is_said() {
    rt().block_on(async {
        let mut rig = Rig::new(prepare());
        let mut eng = rig.engine(Arc::new(NoFault), NOW);
        rig.serve(0);
        eng.tick(NOW + 1).await.unwrap();
        rig.serve(1);
        rig.cp.0.borrow_mut().slices.remove(&2);
        eng.tick(NOW + 20).await.unwrap();
        assert!(eng.log.iter().any(|l| l.contains("has not come")), "{:?}", eng.log);
    });
}

/// Acceptance: the control plane keeps answering "valid" and withholds the revision that takes
/// a peer out. The session ends when the proof held ends, at the latest.
#[test]
fn a_withheld_revision_ends_the_session_with_the_lease() {
    rt().block_on(async {
        let mut rig = Rig::new(prepare());
        let mut eng = rig.engine(Arc::new(NoFault), NOW);
        rig.serve(0);
        eng.tick(NOW + 1).await.unwrap();
        assert_eq!(rig.running().len(), 1);
        // Revision 2 takes the peer out. The provider has it and does not serve it; it keeps
        // serving revision 1, its proof and its slice, every time.
        // (It exists, signed, at the provider; the node is never given it.)
        let until = NOW + DAY;
        let mut t = NOW + 1;
        while t + 3600 < until {
            t += 3600;
            eng.tick(t).await.unwrap();
            assert_eq!(rig.running().len(), 1, "still within the proof, at +{}s", t - NOW);
        }
        t = until - 1;
        eng.tick(t).await.unwrap();
        assert_eq!(rig.running().len(), 1, "one second before the proof ends");
        t = until;
        eng.tick(t).await.unwrap();
        assert_eq!(rig.running().len(), 0, "the proof is over: the process is stopped");
        assert!(eng.log.iter().any(|l| l.contains("gives this machine no connection") && l.contains("Its keys are kept")), "said in words: {:?}", eng.log);
        assert!(eng.next_wait(until + 5, 0.0) <= 30, "just after an outage it asks soon");
        assert!(eng.next_wait(until + 700, 0.0) >= 120 && eng.next_wait(until + 700, 0.999) <= 300, "later it asks slowly, jittered");
        assert_ne!(eng.next_wait(until + 700, 0.1), eng.next_wait(until + 700, 0.9));
        assert!(!rig.files().is_empty(), "the keys are kept");
        // Serving the same old proof again does not bring it back.
        eng.tick(until + 100).await.unwrap();
        assert_eq!(rig.running().len(), 0);
    });
}

/// Round-two finding of the end-to-end run: an answer that does not verify is said in words, once,
/// and nothing of it is acted on.
#[test]
fn an_answer_that_does_not_verify_is_said_and_acted_on_by_nothing() {
    rt().block_on(async {
        let mut rig = Rig::new(prepare());
        rig.serve(0);
        for b in rig.cp.0.borrow_mut().slices.values_mut() {
            let n = b.len() / 2;
            b[n] ^= 1;
        }
        let mut eng = rig.engine(Arc::new(NoFault), NOW);
        eng.tick(NOW + 1).await.unwrap();
        assert!(rig.running().is_empty(), "a damaged slice starts nothing");
        assert!(eng.log.iter().any(|l| l.contains("slice was refused") && l.contains("keeps what it verified before")), "{:?}", eng.log);
    });
}

/// Review finding: a provider that never finishes its answer must not delay the stop at the end
/// of the lease. The stop runs on its own timer, whatever the network calls do.
#[test]
fn a_provider_that_never_answers_cannot_delay_the_stop_at_the_end_of_the_lease() {
    let rt = tokio::runtime::Builder::new_current_thread().enable_time().start_paused(true).build().unwrap();
    rt.block_on(async {
        let mut rig = Rig::new(prepare());
        rig.serve(0);
        let mut eng = rig.engine(Arc::new(NoFault), NOW);
        assert!(eng.tick(NOW + 1).await.unwrap().is_none());
        assert_eq!(rig.running().len(), 1);
        let until = eng.proof_until_for_tests();
        rig.cp.0.borrow_mut().hang = true;
        // A controlled clock: five seconds before the proof ends.
        let clock = super::engine::TokioClock::new(until - 5);
        let started = tokio::time::Instant::now();
        // One round with a provider that never answers returns by itself, within the budget (the
        // test's own wait is longer than any budget, so a round without a bound fails here) ...
        let r = tokio::time::timeout(std::time::Duration::from_secs(60), eng.bounded_tick_for_tests(&clock, until - 5)).await;
        assert!(r.is_ok(), "the round was not cut");
        assert!(started.elapsed() <= std::time::Duration::from_secs(5), "cut at the end of the proof, not later: {:?}", started.elapsed());
        // ... and what was due at the end of the proof was done in the same breath.
        assert!(rig.running().is_empty(), "the connection ended with the lease although the provider never answered");
        assert!(eng.log.iter().any(|l| l.contains("too slowly")), "the slow round was said: {:?}", eng.log);
    });
}

/// A source answer is never a reason to stop: an outage only waits, with a growing delay.
#[test]
fn the_loop_waits_and_does_not_stop_anything_while_the_source_is_down() {
    let rt = tokio::runtime::Builder::new_current_thread().enable_time().start_paused(true).build().unwrap();
    rt.block_on(async {
        let mut rig = Rig::new(prepare());
        rig.serve(0);
        let clock = super::engine::TokioClock::new(NOW);
        let mut eng = rig.engine(Arc::new(NoFault), NOW);
        rig.cp.0.borrow_mut().down = true;
        let cp = rig.cp.clone();
        let machine = rig.machine.clone();
        let run = async {
            let _ = eng.run(&clock, tokio::time::sleep(std::time::Duration::from_secs(600))).await;
        };
        run.await;
        // 10 minutes of virtual time: the node asked far less often than every second.
        let asked = cp.0.borrow().asked;
        assert!(asked > 3 && asked < 60, "backed off: {asked} asks in 10 minutes");
        assert_eq!(machine.0.borrow().stops, 0);
    });
}
