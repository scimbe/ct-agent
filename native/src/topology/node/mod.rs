//! AP-16: the node (running the channel processes of this machine).
//!
//! `node run` follows one signed topology: it fetches the chain and its own slice, verifies
//! them against what joining pinned, and keeps exactly the channel processes that verified
//! state asks for. The modules, in the order data flows:
//!
//! | module | what it is |
//! |---|---|
//! | [`source`] | where signed bytes come from (a trait; the node trusts none of it) |
//! | [`lease`] | the follower: every check of the chain, the proof and the slice |
//! | [`reconcile`] | pure: wanted channels against running ones, to stop/start steps |
//! | [`engine`] | the loop: fetch, persist, then act; fault points for tests |
//! | [`state`] | the files, replayed through the same checks at start |
//! | [`config`] | the settings of a channel process; the fixed ones win |
//! | [`child`], [`lifeline`], [`orphans`], [`child_entry`] | the processes |
//! | [`cleanup`] | what leaving removes, and what stays |

pub mod child_entry;
pub mod cleanup;
pub mod config;
pub mod engine;
pub mod join;
#[cfg(test)]
mod fixture;
#[cfg(all(test, unix))]
mod model_tests;
pub mod lease;
pub mod reconcile;
pub mod source;
pub mod source_http;
pub mod state;
#[cfg(unix)]
pub mod child;
#[cfg(unix)]
pub mod lifeline;
#[cfg(unix)]
pub mod orphans;

use super::{not_available, Group, Spec};

/// The commands this module answers for.
pub const COMMANDS: &[Spec] = &[
    Spec { group: Group::Topology, name: "join", summary: "Join this machine to a topology", available: true },
    Spec { group: Group::Node, name: "run", summary: "Run this machine's channel processes", available: true },
];

/// Run `command` of `group` with the arguments after it; returns the exit code.
pub async fn run(group: Group, command: &str, args: &[String]) -> i32 {
    match (group, command) {
        (Group::Node, "run") => Box::pin(run_node(args)).await,
        (Group::Topology, "join") => Box::pin(join::run(args)).await,
        _ => not_available(group, command),
    }
}

#[cfg(not(unix))]
async fn run_node(_args: &[String]) -> i32 {
    eprintln!("ct-agent node run: not supported on this platform (preview). The channel processes need file locks and inherited descriptors that this build only provides on Linux and macOS.");
    super::EXIT_NOT_AVAILABLE
}

#[cfg(unix)]
async fn run_node(args: &[String]) -> i32 {
    if args.iter().any(|a| a == "--channel-child") {
        return child_entry::run_channel_child().await;
    }
    run_main::run(args).await
}

#[cfg(unix)]
mod run_main {
    use super::engine::{Engine, Exit, NoFault, SystemClock, Timing};
    use super::lease::OwnKeys;
    use super::source_http::HttpSource;
    use super::state::Dir;
    use crate::topology::keys::Store;
    use std::sync::Arc;

    fn scope_of(args: &[String]) -> Result<String, String> {
        let mut it = args.iter();
        let mut scope = None;
        while let Some(a) = it.next() {
            match a.as_str() {
                "--scope" => scope = Some(it.next().ok_or("--scope needs a name")?.clone()),
                other => return Err(format!("unknown argument '{other}'")),
            }
        }
        scope.ok_or_else(|| "--scope <name> is required".to_string())
    }

    pub async fn run(args: &[String]) -> i32 {
        let scope = match scope_of(args) {
            Ok(s) => s,
            Err(e) => {
                eprintln!("ct-agent node run: {e}\nusage: ct-agent node run --scope <name>   (preview)");
                return crate::topology::EXIT_USAGE;
            }
        };
        let store = match Store::default_location() {
            Ok(s) => s,
            Err(e) => {
                eprintln!("ct-agent node run: {e}");
                return 1;
            }
        };
        let dir = Dir::new(store.root().join(&scope).join("node"));
        if super::cleanup::is_partial(&dir, &store, &scope) {
            let r = super::cleanup::finish_partial(&dir, &store, &scope);
            eprintln!("ct-agent node run: an earlier removal of this machine was interrupted; it is finished now ({} files removed).", r.removed.len());
            return 0;
        }
        let bundle = match store.load_node(&scope) {
            Ok(b) => b,
            Err(e) => {
                eprintln!("ct-agent node run: {e}");
                return 1;
            }
        };
        let keys = OwnKeys::from_bundle(&bundle);
        if let Err(e) = dir.ensure() {
            eprintln!("ct-agent node run: {e}");
            return 1;
        }
        // One node per topology on this machine.
        let _lock = match super::orphans::try_lock_file(&dir.node_lock_path()) {
            Ok(Some(f)) => f,
            Ok(None) => {
                eprintln!("ct-agent node run: another node already runs this topology on this machine");
                return 1;
            }
            Err(e) => {
                eprintln!("ct-agent node run: {e}");
                return 1;
            }
        };
        let pinned = match dir.load_pinned() {
            Ok(p) => p,
            Err(e) => {
                eprintln!("ct-agent node run: this machine has not joined '{scope}' ({e})");
                return 1;
            }
        };
        let program = match std::env::current_exe() {
            Ok(p) => p,
            Err(e) => {
                eprintln!("ct-agent node run: {e}");
                return 1;
            }
        };
        let machine = pinned.channel_settings.clone();
        let runner = match super::child::ProcRunner::new(program, dir.clone(), &bundle, pinned.cp_url.clone(), machine, Timing::default().housekeeping) {
            Ok(r) => r,
            Err(e) => {
                eprintln!("ct-agent node run: {e}");
                return 1;
            }
        };
        let topology = match super::engine::decode32(&pinned.topology) {
            Some(t) => t,
            None => {
                eprintln!("ct-agent node run: node.json holds no topology id");
                return 1;
            }
        };
        let source = match HttpSource::new(&pinned.cp_url, topology, bundle.ed25519.expose()) {
            Ok(s) => s,
            Err(e) => {
                eprintln!("ct-agent node run: {e}");
                return 1;
            }
        };
        let clock = SystemClock;
        let mut engine = match Engine::open(dir, store, &scope, keys, source, runner, Timing::default(), Arc::new(NoFault), super::engine::Clock::now(&clock)) {
            Ok(e) => e,
            Err(e) => {
                eprintln!("ct-agent node run: {e}");
                return 1;
            }
        };
        let stop = async {
            let _ = tokio::signal::ctrl_c().await;
        };
        match engine.run(&clock, stop).await {
            Ok(Exit::Stopped) => 0,
            Ok(Exit::Removed(report)) => {
                eprintln!("ct-agent node run: this machine was taken out of the topology; its keys and state here are removed.");
                for r in &report.failed {
                    eprintln!("  could not remove: {r}");
                }
                eprintln!("What stays:");
                for w in super::cleanup::WHAT_STAYS {
                    eprintln!("  - {w}");
                }
                0
            }
            Err(e) => {
                eprintln!("ct-agent node run: {e}");
                1
            }
        }
    }
}
