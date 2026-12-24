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
use super::reconcile::{ChannelId, ChannelSpec, Live};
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
        if final_status(&reason).is_some() {
            eprintln!("ct-agent node: a channel process's own grant ended; waiting for a new one");
            return ChildEnd::GrantEnded;
        }
        let limit = matches!(reason, CrashReason::CleanExit(code) if code == crate::mesh_pq::REKEY_EXIT);
        if uptime >= job.pace.healthy || limit {
            backoff.reset();
        }
        let delay = if limit { job.pace.base } else { backoff.next_delay().unwrap_or(job.pace.max) };
        eprintln!("ct-agent node: a channel process ended ({reason}); starting it again in {delay:?}");
        tokio::select! {
            _ = tokio::time::sleep(delay) => {}
            _ = wait_stop(&mut stop) => return ChildEnd::Stopped,
        }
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
            ready_after,
            pace: Pace::default(),
            handles: BTreeMap::new(),
        })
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
                    },
                )
            })
            .collect()
    }

    async fn start(&mut self, spec: &ChannelSpec, lease_secs: u64, now: u64) -> Result<(), String> {
        if self.handles.contains_key(&spec.id) {
            return Err("a process for this channel already exists".into());
        }
        let id_hex = spec.id.hex();
        let mesh_key = self.dir.mesh_key_path();
        write_mesh_key(&mesh_key, &self.mlkem_seed).map_err(|e| format!("mesh key file: {e}"))?;
        let peers_file = self.dir.peers_path(&id_hex);
        write_peers(&peers_file, spec.peers.iter().map(|p| (p.noise, p.mlkem.as_slice()))).map_err(|e| format!("peers file: {e}"))?;
        let env = super::config::child_env(spec, lease_secs, &self.cp_url, &self.machine, &mesh_key, &peers_file);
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
