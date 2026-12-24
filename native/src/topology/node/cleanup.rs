//! Leaving, or being removed: what the node deletes from this machine, and what it cannot.
//!
//! Called with the processes already stopped. The report is printed as it is, so that the
//! person sees what stays instead of assuming everything is gone.

use std::fs;
use std::path::Path;

use super::state::Dir;
use crate::topology::keys::{Role, Store};

/// What was done.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Report {
    /// Files removed from this machine.
    pub removed: Vec<String>,
    /// Things that could not be removed here, with the reason.
    pub failed: Vec<String>,
}

/// What a person must be told stays, whatever this function does. Fixed text: nothing here
/// depends on the state of the machine.
pub const WHAT_STAYS: &[&str] = &[
    "Copies of this node's public keys and of its grants held by the other machines of the topology and by the control plane: they are deleted by the owner's next revision, or expire with the grant.",
    "Records the control plane keeps about this node (enrolment, reports already sent): this machine cannot delete them.",
    "Backups, snapshots or copies of the state directory that someone made outside this program, and entries in the log of the service manager.",
    "The ct-agent program itself and the service unit that started it, if there is one.",
    "On a machine that was off or unreachable for the control plane: nothing was told that this node left, until it is online or a revision removes it.",
];

fn shred_remove(path: &Path, report: &mut Report) {
    match fs::symlink_metadata(path) {
        Ok(m) if m.is_file() => {
            // Best effort: a copy-on-write or journalling file system may keep the old blocks.
            if let Ok(len) = usize::try_from(m.len()) {
                if len <= 1 << 20 {
                    let _ = fs::write(path, vec![0u8; len]);
                }
            }
            match fs::remove_file(path) {
                Ok(()) => report.removed.push(path.display().to_string()),
                Err(e) => report.failed.push(format!("{}: {e}", path.display())),
            }
        }
        Ok(_) => report.failed.push(format!("{}: not a plain file, left alone", path.display())),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => report.failed.push(format!("{}: {e}", path.display())),
    }
}

/// Remove this node's keys and state for one topology. Stop the processes first.
///
/// The order is the order of a safe restart: what a running node needs goes first (the key
/// files of the channel processes, the peers, the locks, the log), the node's own key after
/// them, and `node.json` last. A kill at any point leaves a state from which this function,
/// called again, finishes the job ([`finish_partial`]).
pub fn cleanup(dir: &Dir, store: &Store, scope: &str) -> Report {
    cleanup_with(dir, store, scope, &mut |_| Ok::<(), std::convert::Infallible>(())).unwrap_or_default()
}

/// As [`cleanup`], with a hook called before each removal (the node's fault points).
pub fn cleanup_with<E>(dir: &Dir, store: &Store, scope: &str, before: &mut dyn FnMut(&'static str) -> Result<(), E>) -> Result<Report, E> {
    let mut report = Report::default();
    before("cleanup:mesh-key")?;
    shred_remove(&dir.mesh_key_path(), &mut report);
    for sub in ["ch", "locks"] {
        if let Ok(rd) = fs::read_dir(dir.root().join(sub)) {
            let mut paths: Vec<_> = rd.flatten().map(|e| e.path()).collect();
            paths.sort();
            for p in paths {
                before("cleanup:file")?;
                shred_remove(&p, &mut report);
            }
        }
    }
    before("cleanup:log")?;
    shred_remove(&dir.log_path(), &mut report);
    before("cleanup:node-key")?;
    if let Ok(path) = store.path(scope, Role::Node) {
        shred_remove(&path, &mut report);
    }
    before("cleanup:pinned")?;
    shred_remove(&dir.pinned_path(), &mut report);
    Ok(report)
}

/// A node that was killed in the middle of [`cleanup`] has no key, or no `node.json`, but may
/// still have the rest. True if `dir` is in such a state (it has files, and no key).
pub fn is_partial(dir: &Dir, store: &Store, scope: &str) -> bool {
    let key = store.exists(scope, Role::Node).unwrap_or(false);
    let any = dir.pinned_path().exists() || dir.log_path().exists() || dir.mesh_key_path().exists();
    !key && any
}

/// Finish what a killed [`cleanup`] began.
pub fn finish_partial(dir: &Dir, store: &Store, scope: &str) -> Report {
    cleanup(dir, store, scope)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cleanup_removes_keys_and_state_and_reports_it() {
        let t = tempfile::tempdir().unwrap();
        let store = Store::at(t.path().join("topology"));
        store.create_node("scope-a").unwrap();
        let dir = Dir::new(t.path().join("topology/scope-a/node"));
        dir.ensure().unwrap();
        std::fs::write(dir.mesh_key_path(), b"k").unwrap();
        std::fs::write(dir.log_path(), b"l").unwrap();
        std::fs::write(dir.peers_path("aa"), b"p").unwrap();
        std::fs::write(dir.channel_lock_path("aa"), b"1").unwrap();
        let r = cleanup(&dir, &store, "scope-a");
        assert!(r.failed.is_empty(), "{:?}", r.failed);
        assert_eq!(r.removed.len(), 5, "{:?}", r.removed);
        assert!(!store.exists("scope-a", Role::Node).unwrap());
        assert!(!dir.mesh_key_path().exists() && !dir.log_path().exists() && !dir.peers_path("aa").exists());
        // Nothing left to remove the second time, and that is not an error.
        let again = cleanup(&dir, &store, "scope-a");
        assert!(again.removed.is_empty() && again.failed.is_empty());
        assert!(WHAT_STAYS.len() >= 4);
    }
}
