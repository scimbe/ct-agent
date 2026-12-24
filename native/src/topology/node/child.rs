//! One channel process: starting it, keeping it, ending it. Unix only (see `lifeline`).
//!
//! The mechanics of "run a child, tee its stderr, say why it ended" are
//! [`crate::supervise`], shared with `ct-agent-supervisor`. What is the node's own is here:
//!
//! * **Policy.** Exit 77 (the process's own grant ended) is not restarted with the same grant,
//!   as in the supervisor; the node waits for a new spec. Exit 75 (a `mesh-pq` session reached
//!   its limit) restarts after the base delay without growing the backoff. Anything else is a
//!   crash: the backoff grows to its cap and resets after a healthy run.
//! * **Secrets** go through the secrets pipe, never the command line or the starting
//!   environment. The starting environment is cleared and rebuilt from an allow-list.
//! * **Ends with the node.** The lifeline pipe (see `lifeline`); no timer in the node is
//!   involved, so a kill of the node cannot leave a child running.
//! * **One per channel id.** The child takes a lock on `locks/<id>.lock` before any network I/O
//!   ([`super::child_entry`]); a second one for the same id exits with [`EXIT_LOCKED`].

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};

use tokio::sync::watch;
use zeroize::Zeroizing;

use super::engine::Runner;
use super::lifeline::{self, Lifeline};
use super::reconcile::{ChannelId, ChannelSpec, Live, Side};
use super::state::Dir;
use super::config::{write_mesh_key, write_peers};
use crate::reconnect::Backoff;
use crate::supervise::{final_status, run_once_with, CrashReason, RunEnd, BASE_DELAY, HEALTHY_UPTIME_THRESHOLD, MAX_DELAY};

/// A second process for a channel id that is already served ends with this status
/// (sysexits `EX_CANTCREAT`-adjacent, chosen so it is not a status the channel code uses).
pub const EXIT_LOCKED: i32 = 79;

/// The only variables of the node's own environment a child starts with.
pub const PASS_THROUGH: &[&str] = &["PATH", "HOME", "USER", "LOGNAME", "LANG", "LC_ALL", "TMPDIR", "TZ", "RUST_LOG", "SSL_CERT_FILE", "SSL_CERT_DIR", "CT_AGENT_STATE_DIR"];

/// How a child's restarts are paced.
#[derive(Clone, Copy, Debug)]
pub struct Pace {
    /// First delay and the delay after a limit exit.
    pub base: Duration,
    /// Cap of the backoff.
    pub max: Duration,
    /// A run at least this long resets the backoff.
    pub healthy: Duration,
}

impl Default for Pace {
    fn default() -> Self {
        Pace { base: BASE_DELAY, max: MAX_DELAY, healthy: HEALTHY_UPTIME_THRESHOLD }
    }
}

/// What one child task needs.
#[derive(Clone)]
pub struct ChildJob {
    /// The program (the node's own executable).
    pub program: PathBuf,
    /// Its arguments.
    pub args: Vec<String>,
    /// The non-secret environment, on top of [`PASS_THROUGH`].
    pub env: Vec<(String, String)>,
    /// Secrets for the pipe: `(name, value)`, names from `lifeline::SECRET_NAMES`.
    pub secrets: Arc<Vec<(&'static str, Zeroizing<String>)>>,
    /// Where the lock of this channel is.
    pub lock_path: PathBuf,
    /// Pacing.
    pub pace: Pace,
    /// When the grant given to the process ends (Unix seconds; 0: no end known).
    pub grant_until: u64,
    /// The time, to compare with `grant_until`.
    pub clock: Arc<dyn super::engine::Clock>,
}

/// A process is not started with a grant that has this few seconds left or fewer: it would be
/// refused at the edge, or cut at once, and the plain backoff would keep trying the same grant.
pub const GRANT_MARGIN: u64 = 10;

impl ChildJob {
    fn grant_over(&self) -> bool {
        self.grant_until != 0 && self.clock.now() + GRANT_MARGIN >= self.grant_until
    }
}

/// How a child task ended.
#[derive(Debug, PartialEq, Eq)]
pub enum ChildEnd {
    /// It was told to stop.
    Stopped,
    /// The process's own grant ended (exit 77); it is not started again with this grant.
    GrantEnded,
}

/// Run one child until told to stop. Restarts it as the pace says.
pub async fn run_child(job: ChildJob, lifeline: Arc<Lifeline>, mut stop: watch::Receiver<bool>, spawned: Option<tokio::sync::mpsc::UnboundedSender<Instant>>) -> ChildEnd {
    let mut backoff = Backoff::new(job.pace.base, job.pace.max, u32::MAX);
    loop {
        if *stop.borrow() {
            return ChildEnd::Stopped;
        }
        if job.grant_over() {
            eprintln!("ct-agent node: the grant of a channel process has ended; waiting for a new one: the owner's machine (the keeper) is not running, or the control plane holds the renewal back");
            return ChildEnd::GrantEnded;
        }
        let started = Instant::now();
        if let Some(tx) = &spawned {
            let _ = tx.send(started);
        }
        let outcome = spawn_once(&job, &lifeline, &mut stop).await;
        let uptime = started.elapsed();
        let reason = match outcome {
            Ok(RunEnd::Stopped) => return ChildEnd::Stopped,
            Ok(RunEnd::Exited(r)) => r,
            Err(e) => {
                eprintln!("ct-agent node: could not start a channel process: {e}");
                CrashReason::CleanExit(-1)
            }
        };
        // Whatever the exit status: with the grant over, the same grant is never tried again (the
        // accepting side exits 1 where the initiating side exits 77).
        if final_status(&reason).is_some() || job.grant_over() {
            eprintln!("ct-agent node: a channel process's own grant ended; waiting for a new one");
            return ChildEnd::GrantEnded;
        }
        let delay = restart_delay(&mut backoff, &job.pace, &reason, uptime);
        eprintln!("ct-agent node: a channel process ended ({reason}); starting it again in {delay:?}");
        if let Some(why) = explain_end(&reason, uptime, &job.env) {
            eprintln!("ct-agent node: {why}");
        }
        tokio::select! {
            _ = tokio::time::sleep(delay) => {}
            _ = wait_stop(&mut stop) => return ChildEnd::Stopped,
        }
    }
}

/// What a person should look at when a connection did not stay up, from what the node can see:
/// how long it lived and the addresses it was given. `None` for a session limit (not a fault).
pub fn explain_end(reason: &CrashReason, uptime: Duration, env: &[(String, String)]) -> Option<String> {
    if matches!(reason, CrashReason::CleanExit(code) if *code == crate::mesh_pq::REKEY_EXIT) {
        return None;
    }
    let get = |k: &str| env.iter().find(|(n, _)| n == k).map(|(_, v)| v.as_str());
    let (broker, relay) = (get("CT_CHANNEL_BROKER").unwrap_or("?"), get("CT_CHANNEL_RELAY").unwrap_or("?"));
    let mut lines = Vec::new();
    if broker == relay {
        lines.push(format!("the relay address ({relay}) is the broker's; the edge's relay is another port (name it with --relay)"));
    }
    if uptime < Duration::from_secs(15) {
        lines.push(format!("it ended before a session was up: the other machine may not be running yet, not yet approved or enrolled, or the edge ({broker}, relay {relay}) cannot be reached or is not the one that machine uses"));
    } else {
        lines.push(format!("a session that ran for {}s was cut: the other machine stopped, the network dropped, or a grant ended", uptime.as_secs()));
    }
    Some(format!("the connection did not stay up. Likely: {}.", lines.join("; also ")))
}

/// How long to wait before the next start: the base delay after a session-limit exit (not a
/// crash), else the growing backoff, which a long healthy run resets. Pure, so a test gives it
/// the clock (`uptime`) instead of waiting for one.
pub fn restart_delay(backoff: &mut Backoff, pace: &Pace, reason: &CrashReason, uptime: Duration) -> Duration {
    let limit = matches!(reason, CrashReason::CleanExit(code) if *code == crate::mesh_pq::REKEY_EXIT);
    if uptime >= pace.healthy || limit {
        backoff.reset();
    }
    if limit {
        pace.base
    } else {
        backoff.next_delay().unwrap_or(pace.max)
    }
}

async fn wait_stop(stop: &mut watch::Receiver<bool>) {
    loop {
        if *stop.borrow() {
            return;
        }
        if stop.changed().await.is_err() {
            // The sender is gone: the node is gone with it.
            return;
        }
    }
}

async fn spawn_once(job: &ChildJob, lifeline: &Lifeline, stop: &mut watch::Receiver<bool>) -> std::io::Result<RunEnd> {
    let items: Vec<(&str, &Zeroizing<String>)> = job.secrets.iter().map(|(n, v)| (*n, v)).collect();
    let secrets = lifeline::secrets_pipe(&items)?;
    let job_env = job.env.clone();
    let lock = job.lock_path.clone();
    let configure = |c: &mut tokio::process::Command| {
        c.env_clear();
        for name in PASS_THROUGH {
            if let Ok(v) = std::env::var(name) {
                c.env(name, v);
            }
        }
        for (k, v) in &job_env {
            c.env(k, v);
        }
        c.env("CT_NODE_CHANNEL_LOCK", &lock);
        c.stdin(std::process::Stdio::null());
        lifeline::attach(c, lifeline.reader(), &secrets);
    };
    let stop_fut = {
        let mut rx = stop.clone();
        async move { wait_stop(&mut rx).await }
    };
    let end = run_once_with(&job.program.to_string_lossy(), &job.args, configure, tokio::io::stderr(), stop_fut).await;
    drop(secrets);
    end
}

struct Handle {
    stop: watch::Sender<bool>,
    task: tokio::task::JoinHandle<ChildEnd>,
    started: u64,
    spec: ChannelSpec,
}

/// The real [`Runner`]: one task per channel process.
pub struct ProcRunner {
    program: PathBuf,
    dir: Dir,
    lifeline: Arc<Lifeline>,
    holder_seed: Arc<Zeroizing<String>>,
    noise_secret: Arc<Zeroizing<String>>,
    mlkem_seed: Arc<Zeroizing<[u8; 64]>>,
    cp_url: String,
    machine: Vec<(String, String)>,
    forwards: Vec<(String, u16)>,
    chosen: BTreeMap<String, u16>,
    ready_after: u64,
    pace: Pace,
    handles: BTreeMap<ChannelId, Handle>,
}

impl ProcRunner {
    /// `bundle` is this machine's key bundle for the topology.
    pub fn new(program: PathBuf, dir: Dir, bundle: &crate::topology::keys::NodeBundle, cp_url: String, machine: Vec<(String, String)>, ready_after: u64) -> std::io::Result<Self> {
        let hexs = |b: &[u8]| Zeroizing::new(b.iter().map(|x| format!("{x:02x}")).collect::<String>());
        Ok(ProcRunner {
            program,
            dir,
            lifeline: Arc::new(Lifeline::new()?),
            holder_seed: Arc::new(hexs(bundle.ed25519.expose())),
            noise_secret: Arc::new(hexs(bundle.x25519.expose())),
            mlkem_seed: Arc::new(Zeroizing::new(*bundle.mlkem.expose())),
            cp_url,
            machine,
            forwards: Vec::new(),
            chosen: BTreeMap::new(),
            ready_after,
            pace: Pace::default(),
            handles: BTreeMap::new(),
        })
    }

    /// The services this machine listens for locally, `(service name, loopback port)`.
    pub fn with_forwards(mut self, forwards: Vec<(String, u16)>) -> Self {
        self.forwards = forwards;
        self
    }

    /// Different pacing (tests).
    pub fn with_pace(mut self, pace: Pace) -> Self {
        self.pace = pace;
        self
    }
}

impl Runner for ProcRunner {
    fn live(&mut self, now: u64) -> BTreeMap<ChannelId, Live> {
        self.handles
            .iter()
            .map(|(id, h)| {
                let running = !h.task.is_finished();
                (
                    *id,
                    Live {
                        logical: h.spec.logical.clone(),
                        fingerprint: h.spec.fingerprint(),
                        peers: h.spec.peers.clone(),
                        started_at: h.started,
                        // A process that ended with its grant is held (not started again with the
                        // same spec) but is not an established connection.
                        ready: running && now.saturating_sub(h.started) >= self.ready_after,
                        grant: h.spec.grant_digest(),
                        ended: !running,
                    },
                )
            })
            .collect()
    }

    async fn start(&mut self, spec: &ChannelSpec, lease_secs: u64, now: u64) -> Result<(), String> {
        if self.handles.contains_key(&spec.id) {
            return Err("a process for this channel already exists".into());
        }
        if spec.grant_until != 0 && now + GRANT_MARGIN >= spec.grant_until {
            return Err("its grant has ended or is about to, and no new one has come: the owner's machine (the keeper) is not running, or the control plane holds the renewal back".into());
        }
        let id_hex = spec.id.hex();
        let mesh_key = self.dir.mesh_key_path();
        write_mesh_key(&mesh_key, &self.mlkem_seed).map_err(|e| format!("mesh key file: {e}"))?;
        let peers_file = self.dir.peers_path(&id_hex);
        write_peers(&peers_file, spec.peers.iter().map(|p| (p.noise, p.mlkem.as_slice()))).map_err(|e| format!("peers file: {e}"))?;
        let mut env = super::config::child_env(spec, lease_secs, &self.cp_url, &self.machine, &mesh_key, &peers_file);
        // A connection with one service and no --forward for it still gets an address: a free
        // local port, said out loud, the same for every restart of this run.
        let mut forwards = self.forwards.clone();
        if spec.side == Side::Initiate && spec.services.len() == 1 && !forwards.iter().any(|(n, _)| *n == spec.services[0].0) {
            let name = spec.services[0].0.clone();
            // A port chosen earlier is used again only while it is still free: not one that
            // somebody else holds now.
            let kept = self.chosen.get(&name).copied().filter(|p| std::net::TcpListener::bind(("127.0.0.1", *p)).is_ok());
            if kept.is_none() && self.chosen.contains_key(&name) {
                eprintln!("ct-agent node: the local port chosen for service {name} is taken by something else; choosing another");
            }
            let port = match kept {
                Some(p) => p,
                None => {
                    let p = super::config::free_loopback_port().ok_or("no free local port for the service")?;
                    eprintln!("ct-agent node: service {name} will be reachable at 127.0.0.1:{p} (name another port with --forward {name}=<port>)");
                    self.chosen.insert(name.clone(), p);
                    p
                }
            };
            forwards.push((name, port));
        }
        if let Some(f) = super::config::forward_setting(spec, &forwards)? {
            env.push(f);
        }
        let grant = Zeroizing::new(spec.grant.iter().map(|x| format!("{x:02x}")).collect::<String>());
        let job = ChildJob {
            program: self.program.clone(),
            args: vec!["node".into(), "run".into(), "--channel-child".into()],
            env,
            secrets: Arc::new(vec![
                ("CT_CHANNEL_HOLDER_KEY", Zeroizing::new((*self.holder_seed).to_string())),
                ("CT_CHANNEL_NOISE_KEY", Zeroizing::new((*self.noise_secret).to_string())),
                ("CT_CHANNEL_GRANT", grant),
            ]),
            lock_path: self.dir.channel_lock_path(&id_hex),
            pace: self.pace,
            grant_until: spec.grant_until,
            clock: Arc::new(super::engine::SystemClock),
        };
        let (tx, rx) = watch::channel(false);
        let task = tokio::spawn(run_child(job, self.lifeline.clone(), rx, None));
        self.handles.insert(spec.id, Handle { stop: tx, task, started: now, spec: spec.clone() });
        Ok(())
    }

    async fn stop(&mut self, id: &ChannelId) {
        if let Some(h) = self.handles.remove(id) {
            let _ = h.stop.send(true);
            // run_once forwards SIGTERM and kills after its own grace period; wait for that.
            let _ = tokio::time::timeout(crate::supervise::SHUTDOWN_GRACE + Duration::from_secs(5), h.task).await;
        }
    }

    async fn reap(&mut self) -> usize {
        super::orphans::reap(&self.dir).await
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;

    fn job(script: &str, secrets: Vec<(&'static str, &str)>, pace: Pace) -> ChildJob {
        ChildJob {
            program: PathBuf::from("/bin/sh"),
            args: vec!["-c".into(), script.into()],
            env: vec![("CT_CHANNEL_ROLE".into(), "initiate".into())],
            secrets: Arc::new(secrets.into_iter().map(|(n, v)| (n, Zeroizing::new(v.to_string()))).collect()),
            lock_path: PathBuf::from("/nonexistent"),
            pace,
            grant_until: 0,
            clock: Arc::new(super::super::engine::SystemClock),
        }
    }

    fn fast() -> Pace {
        Pace { base: Duration::from_millis(20), max: Duration::from_millis(160), healthy: Duration::from_secs(30) }
    }

    /// Run until the child task ends by itself or `ms` pass; then stop it.
    async fn observe(job: ChildJob, ms: u64) -> (Option<ChildEnd>, Vec<Instant>) {
        let life = Arc::new(Lifeline::new().unwrap());
        let (stop_tx, stop_rx) = watch::channel(false);
        let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
        let mut task = tokio::spawn(run_child(job, life, stop_rx, Some(tx)));
        let ended = tokio::select! {
            r = &mut task => Some(r.unwrap()),
            _ = tokio::time::sleep(Duration::from_millis(ms)) => None,
        };
        let end = match ended {
            Some(e) => Some(e),
            None => {
                stop_tx.send(true).unwrap();
                let _ = tokio::time::timeout(Duration::from_secs(8), &mut task).await;
                None
            }
        };
        let mut at = Vec::new();
        while let Ok(i) = rx.try_recv() {
            at.push(i);
        }
        (end, at)
    }

    struct Steered(std::sync::atomic::AtomicU64);
    impl super::super::engine::Clock for Steered {
        fn now(&self) -> u64 {
            self.0.load(std::sync::atomic::Ordering::SeqCst)
        }
    }

    /// Review of the end-to-end run: the accepting side's process exits 1, not 77, when its grant
    /// ends; it was started again at once with the same, ended grant and the edge refused it.
    /// With the grant over, no exit status makes the node start it again with that grant.
    #[tokio::test]
    async fn a_process_whose_grant_is_over_is_never_started_again_with_it_whatever_its_exit_status() {
        let clock = Arc::new(Steered(std::sync::atomic::AtomicU64::new(900)));
        let mut j = job("exit 1", vec![("CT_CHANNEL_GRANT", "g")], fast());
        j.grant_until = 1000;
        j.clock = clock.clone();
        // Plenty of grant left: an exit 1 is a crash and is started again.
        let (end, at) = observe(j.clone(), 400).await;
        assert!(end.is_none() && at.len() >= 2, "{end:?} {}", at.len());
        // The grant ends while it runs: the next exit is not followed by a start.
        let life = Arc::new(Lifeline::new().unwrap());
        let (_stop_tx, stop_rx) = watch::channel(false);
        let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
        let mut slow = j.clone();
        slow.args = vec!["-c".into(), "sleep 0.3; exit 1".into()];
        let task = tokio::spawn(run_child(slow, life, stop_rx, Some(tx)));
        rx.recv().await.unwrap();
        clock.0.store(995, std::sync::atomic::Ordering::SeqCst);
        assert_eq!(tokio::time::timeout(Duration::from_secs(8), task).await.unwrap().unwrap(), ChildEnd::GrantEnded);
        assert!(rx.try_recv().is_err(), "no second start with the ended grant");
        // A grant about to end is not started at all.
        let (end, at) = observe(j.clone(), 300).await;
        assert_eq!(end, Some(ChildEnd::GrantEnded));
        assert!(at.is_empty(), "never started");
    }

    #[tokio::test]
    async fn secrets_arrive_through_the_pipe_and_never_through_argv_or_the_starting_environment() {
        let dir = tempfile::tempdir().unwrap();
        let out = dir.path().join("seen");
        let done = dir.path().join("done");
        let secret = "5ec7e7-value-that-must-not-leak";
        std::env::set_var("CT_TEST_PARENT_CANARY", "canary-in-the-parents-environment");
        // The child writes its environment and what it reads from fd 4 to files, then makes `done`
        // appear by a rename (so it is never seen half written) and stays alive. It stays alive on
        // purpose: a child that ends is started again, and the next start truncates the very files
        // this test reads. The test waits for `done`, not for a time.
        let script = format!(
            "env > {o}.env; cat <&4 > {o}.fd; echo \"$0 $*\" > {o}.argv; echo ready > {o}.tmp; mv {o}.tmp {d}; exec sleep 60",
            o = out.display(),
            d = done.display()
        );
        let life = Arc::new(Lifeline::new().unwrap());
        let (stop_tx, stop_rx) = watch::channel(false);
        let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
        let mut task = tokio::spawn(run_child(job(&script, vec![("CT_CHANNEL_GRANT", secret)], fast()), life, stop_rx, Some(tx)));
        // The bound is only for a child that never gets there; a healthy one takes milliseconds.
        let deadline = Instant::now() + Duration::from_secs(60);
        while !done.exists() {
            assert!(Instant::now() < deadline, "the child did not report in 60 s");
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        let env = std::fs::read_to_string(format!("{}.env", out.display())).unwrap();
        let fd = std::fs::read_to_string(format!("{}.fd", out.display())).unwrap();
        let argv = std::fs::read_to_string(format!("{}.argv", out.display())).unwrap();
        stop_tx.send(true).unwrap();
        let _ = tokio::time::timeout(Duration::from_secs(8), &mut task).await;
        let mut starts = 0;
        while rx.try_recv().is_ok() {
            starts += 1;
        }
        assert_eq!(starts, 1, "the child was started once and stayed");
        assert!(fd.contains(&format!("CT_CHANNEL_GRANT={secret}")), "the secret is on the descriptor: {fd:?}");
        assert!(!env.contains(secret), "not in the environment the child starts with");
        assert!(!argv.contains(secret), "not on the command line");
        assert!(env.contains("CT_NODE_SECRETS_FD=4") && env.contains("CT_NODE_LIFELINE_FD=3"));
        assert!(env.contains("CT_CHANNEL_ROLE=initiate"));
        assert!(!env.contains("canary-in-the-parents-environment"), "the parent's environment is not handed on");
    }

    fn crash() -> CrashReason {
        CrashReason::CleanExit(1)
    }

    /// The delays the pace computes, with the clock given: no real time passes.
    #[test]
    fn a_crash_loop_backs_off_to_its_cap() {
        let p = Pace { base: Duration::from_millis(20), max: Duration::from_millis(160), healthy: Duration::from_secs(30) };
        let mut b = Backoff::new(p.base, p.max, u32::MAX);
        let delays: Vec<_> = (0..8).map(|_| restart_delay(&mut b, &p, &crash(), Duration::from_millis(5))).collect();
        assert!(delays.windows(2).all(|w| w[1] >= w[0]), "it never shrinks: {delays:?}");
        assert!(delays[0] < delays[3] && delays.iter().all(|d| *d <= Duration::from_millis(160)), "it grows and stops at the cap: {delays:?}");
        assert_eq!(*delays.last().unwrap(), Duration::from_millis(160));
    }

    #[test]
    fn exit_75_comes_back_after_the_base_delay_without_growing() {
        let p = Pace { base: Duration::from_millis(20), max: Duration::from_millis(160), healthy: Duration::from_secs(30) };
        let mut b = Backoff::new(p.base, p.max, u32::MAX);
        let limit = CrashReason::CleanExit(crate::mesh_pq::REKEY_EXIT);
        for _ in 0..20 {
            assert_eq!(restart_delay(&mut b, &p, &limit, Duration::from_millis(5)), p.base, "a session limit is not a crash");
        }
        // And it leaves the backoff at its start: a crash right after begins small.
        assert!(restart_delay(&mut b, &p, &crash(), Duration::from_millis(5)) < Duration::from_millis(80));
    }

    #[test]
    fn a_long_healthy_run_resets_the_backoff() {
        let p = Pace { base: Duration::from_millis(20), max: Duration::from_millis(640), healthy: Duration::from_millis(150) };
        let mut b = Backoff::new(p.base, p.max, u32::MAX);
        for _ in 0..6 {
            restart_delay(&mut b, &p, &crash(), Duration::from_millis(1));
        }
        let grown = restart_delay(&mut b, &p, &crash(), Duration::from_millis(1));
        let after_healthy = restart_delay(&mut b, &p, &crash(), Duration::from_millis(300));
        assert!(after_healthy < grown, "{after_healthy:?} < {grown:?}");
        assert!(after_healthy <= Duration::from_millis(40), "back to the start: {after_healthy:?}");
    }

    #[test]
    fn a_connection_that_does_not_come_up_is_explained_in_words() {
        let env = |relay: &str| vec![("CT_CHANNEL_BROKER".to_string(), "edge.example:4440".to_string()), ("CT_CHANNEL_RELAY".to_string(), relay.to_string())];
        let crash = CrashReason::CleanExit(1);
        let same = explain_end(&crash, Duration::from_secs(3), &env("edge.example:4440")).unwrap();
        assert!(same.contains("relay address") && same.contains("--relay") && same.contains("running yet") && same.contains("not yet approved"), "{same}");
        let other = explain_end(&crash, Duration::from_secs(3), &env("edge.example:4441")).unwrap();
        assert!(!other.contains("--relay") && other.contains("not yet approved or enrolled"), "{other}");
        let late = explain_end(&crash, Duration::from_secs(90), &env("edge.example:4441")).unwrap();
        assert!(late.contains("ran for 90s was cut"), "{late}");
        assert!(explain_end(&CrashReason::CleanExit(crate::mesh_pq::REKEY_EXIT), Duration::from_secs(1), &env("x:1")).is_none(), "a session limit is not a fault");
    }

    /// A real process, no timing: wait for the third start (an event), whatever the load.
    #[tokio::test]
    async fn a_process_that_exits_is_started_again() {
        let life = Arc::new(Lifeline::new().unwrap());
        let (stop_tx, stop_rx) = watch::channel(false);
        let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
        let mut task = tokio::spawn(run_child(job("exit 1", vec![], fast()), life, stop_rx, Some(tx)));
        for _ in 0..3 {
            tokio::time::timeout(Duration::from_secs(60), rx.recv()).await.expect("started again in time").unwrap();
        }
        stop_tx.send(true).unwrap();
        let _ = tokio::time::timeout(Duration::from_secs(10), &mut task).await;
    }

    #[tokio::test]
    async fn exit_77_is_final_for_this_grant() {
        let (end, at) = observe(job("exit 77", vec![], fast()), 3000).await;
        assert_eq!(end, Some(ChildEnd::GrantEnded));
        assert_eq!(at.len(), 1, "not started again with the same grant");
    }

    #[tokio::test]
    async fn stopping_ends_the_process() {
        let started = Instant::now();
        let (end, at) = observe(job("sleep 60", vec![], fast()), 400).await;
        assert!(end.is_none());
        assert_eq!(at.len(), 1);
        assert!(started.elapsed() < Duration::from_secs(8), "the process was ended, not waited for");
    }
}
