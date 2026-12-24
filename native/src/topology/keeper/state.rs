//! The keeper's durable state: one file, replaced atomically, and a lock around it.
//!
//! Everything the rules of the keeper depend on is in this file: the numbers it has signed
//! (so that one number never gets two contents), the pending revision it has signed and may
//! not have published yet, the codes it issued, the claims waiting for a fingerprint
//! confirmation and the plans a person has been shown. The secret keys are not in it (they are
//! in the key store), except two secrets that the key store has no role for: the naming secret
//! of the topology and the secret half of the claim key. The file is `0600` for that reason and
//! is part of the backup.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::secret_file::{create_private_dir_all, write_private};

pub const FORMAT: u32 = 1;
const FILE: &str = "keeper.json";

/// One machine that fills a place.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct Slot {
    pub node: String,
    pub index: u16,
    pub label: String,
    /// Ed25519 key of the machine (the holder of its grants), hex.
    pub holder: String,
    /// X25519 static key, hex.
    pub noise: String,
    /// ML-KEM-768 public key, hex.
    pub mlkem: String,
    /// Hybrid public key the machine signs its sealed objects with, hex.
    pub author: String,
    pub joined: u64,
}

/// A one-time code the keeper issued.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct Code {
    /// `ticket_tag` (hex): what the provider stores, and the object of a sealed claim.
    pub tag: String,
    /// Never leaves this machine except inside the invitation text, hex.
    pub code_secret: String,
    pub node: String,
    pub index: u16,
    /// A claim for this code needs the person to confirm the fingerprint. True unless the
    /// keeper was told at issue time that the code goes by a path the provider is not on.
    pub needs_fingerprint: bool,
    /// The code moves an already filled place to another machine (an owner step).
    pub rebind: bool,
    pub expires: u64,
    pub used: bool,
    /// The provider holds the tag. False until the upload went through.
    pub posted: bool,
}

/// A claim whose MAC held and that waits for its fingerprint to be confirmed.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct Awaiting {
    pub claim_id: i64,
    pub code_tag: String,
    pub fingerprint: String,
    pub label: String,
    pub node: String,
    pub index: u16,
    pub holder: String,
    pub noise: String,
    pub mlkem: String,
    pub author: String,
    pub seen: u64,
    pub rebind: bool,
    /// Why this claim waits for the owner beyond the typed fingerprint (an equal label, or an
    /// admission that could not be done unattended). The owner decides when confirming.
    #[serde(default)]
    pub hold: Option<String>,
}

/// A claim that was really refused (it does not open, its MAC does not hold, its code is used or
/// unknown), kept for a while so that `codes list` can say so.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct Refused {
    pub claim_id: i64,
    pub reason: String,
    pub seen: u64,
}

/// What a person was shown, and what the keeper will sign if the person says yes.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct StoredPlan {
    /// SHA-256 over the canonical bytes of the plan (hex): the thing that was approved.
    pub digest: String,
    /// Hash of the difference that was shown (gains, losses, revoked keys), hex.
    pub shown: String,
    /// The number the revision would get, and the head it would follow.
    pub number: u64,
    pub prev: String,
    pub plan: PlanData,
}

/// Every input of a revision that a person decides, and nothing else. The revision is a
/// function of this, the keys, the time and fresh randomness.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct PlanData {
    pub kind: PlanKind,
    pub topology_json: String,
    pub slots: Vec<Slot>,
    pub revoked: Vec<String>,
    pub lease_secs: u64,
    pub admission_secs: u64,
    /// Rebound places: place name, old holder, new holder (hex), signed by the owner.
    pub repairs: Vec<Repair>,
}

#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq)]
pub enum PlanKind {
    /// A change the person wrote.
    Edit,
    /// Old content under a new number.
    Rollback,
    /// The same state, newer expiry dates.
    Renewal,
    /// A machine that was admitted through a claim.
    Admit,
    /// Everyone removed, every key revoked.
    Retire,
    /// A place gets another machine (owner step).
    Rebind,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct Repair {
    pub node: String,
    pub index: u16,
    pub old_holder: String,
    pub new_holder: String,
}

/// A revision that is signed and stored but may not be at the provider yet. While it exists
/// nothing else is signed: the same bytes are sent again until the provider holds them.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct Pending {
    pub number: u64,
    pub epoch: u64,
    pub head: String,
    pub bundle: String,
    pub slices: Vec<(String, String)>,
    pub proofs: Vec<(String, String)>,
    pub grant_key: String,
    pub plan: PlanData,
    pub issued_at: u64,
    /// Set (and stored) before the first byte goes out: after this the revision exists
    /// outside this machine, so it can never be replaced by another one of the same number.
    pub sent: bool,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct Hist {
    pub number: u64,
    pub head: String,
    pub topology_json: String,
    pub lease_secs: u64,
}

#[derive(Serialize, Deserialize, Clone, Debug, Default, PartialEq, Eq)]
pub struct State {
    pub format: u32,
    pub name: String,
    pub cp_url: String,
    pub topology: String,
    pub genesis: String,
    pub epoch: u64,
    pub issuer_delegation: String,
    pub lease_delegation: String,
    /// SECRET: the naming secret of the topology (hex).
    pub naming_secret: String,
    /// SECRET: X25519 secret and ML-KEM seed of the key claims are sealed to (hex).
    pub claim_x25519: String,
    pub claim_mlkem_seed: String,
    pub number: u64,
    pub head: String,
    pub last_issued: u64,
    pub lease_secs: u64,
    pub admission_secs: u64,
    pub revoked: Vec<String>,
    pub topology_json: String,
    pub slots: Vec<Slot>,
    /// `Bundle::encode` (hex) since the last checkpoint.
    pub bundles: Vec<String>,
    pub checkpoint: Option<String>,
    pub history: Vec<Hist>,
    /// `"epoch:number"` -> head (hex) of everything this keeper ever signed.
    pub signed: BTreeMap<String, String>,
    pub highest_checkpoint: Option<u64>,
    pub pending: Option<Pending>,
    pub codes: Vec<Code>,
    pub claim_cursor: i64,
    pub awaiting: Vec<Awaiting>,
    #[serde(default)]
    pub refused: Vec<Refused>,
    pub plans: Vec<StoredPlan>,
    /// Counts durable changes; a backup records the value it was made at.
    pub generation: u64,
    pub backup_generation: Option<u64>,
    pub backup_verified: bool,
    /// Last freshness proof issued: head it was for, and when.
    pub lease_head: String,
    pub lease_issued: u64,
    /// Restored from a backup and the epoch not raised yet: nothing is signed.
    pub recovered: bool,
    /// The genesis is at the provider.
    pub registered: bool,
    /// `Bundle::encode` (hex) of the head a checkpoint was taken at: the old side of the next difference.
    pub baseline: Option<String>,
    /// The checkpoint still has to reach the provider.
    pub checkpoint_unsent: bool,
    /// The edge, the relay and the edge certificate (hex of the DER) the owner's invitations carry.
    #[serde(default)]
    pub route_edge: String,
    #[serde(default)]
    pub route_relay: String,
    #[serde(default)]
    pub route_cert: String,
    /// The state as it was before a recovery signed its checkpoint. If the control plane refuses
    /// that checkpoint, nothing of it is kept: this state comes back, with only the epoch that was
    /// signed remembered, and the recovery can be run again.
    #[serde(default)]
    pub recovery_before: Option<Box<State>>,
    /// Digests of plans that were signed, with their number: approving one again is a no-op that
    /// finishes what is left (the proof), never a second signature.
    pub done: Vec<(String, u64)>,
}

#[derive(Debug)]
pub enum StateError {
    Missing(PathBuf),
    Busy(PathBuf),
    Damaged(PathBuf, String),
    Io(PathBuf, std::io::Error),
    /// A file or directory of the keeper that is not what it must be (a link, not ours, open to
    /// group or others): refused before anything is read from or written to it.
    Unsafe(String),
}

impl std::fmt::Display for StateError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            StateError::Missing(p) => write!(f, "{}: the keeper has no state here (run `topology init` first)", p.display()),
            StateError::Busy(p) => write!(f, "{}: another keeper command holds the lock", p.display()),
            StateError::Damaged(p, why) => write!(f, "{}: the keeper state is damaged ({why}); it was left as it is; restore from the backup", p.display()),
            StateError::Io(p, e) => write!(f, "{}: {e}", p.display()),
            StateError::Unsafe(m) => write!(f, "{m}"),
        }
    }
}

impl std::error::Error for StateError {}

impl From<crate::topology::keys::KeyError> for StateError {
    fn from(e: crate::topology::keys::KeyError) -> Self {
        StateError::Unsafe(e.to_string())
    }
}

/// The directory of a scope and the one above it must be real directories of ours, closed to
/// group and others: the same rule the key files are held to. Nothing that does not exist yet.
pub fn check_state_dirs(dir: &Path) -> Result<(), StateError> {
    for d in [dir.parent(), Some(dir)].into_iter().flatten() {
        if std::fs::symlink_metadata(d).is_ok() {
            crate::topology::keys::check_dir(d)?;
        }
    }
    Ok(())
}

/// The lock of one keeper scope. Held for the whole of a command that may sign.
pub struct Lock {
    _file: std::fs::File,
}

pub fn scope_dir(root: &Path, scope: &str) -> PathBuf {
    root.join(scope)
}

pub fn take_lock(dir: &Path, wait: std::time::Duration) -> Result<Lock, StateError> {
    check_state_dirs(dir)?;
    create_private_dir_all(dir).map_err(|e| StateError::Io(dir.to_path_buf(), e))?;
    check_state_dirs(dir)?;
    let path = dir.join("keeper.lock");
    // Created closed to others and without following a link; then opened again through the same
    // checks the key files get (a link, a file of someone else, a loose mode are refused).
    {
        let mut opts = std::fs::OpenOptions::new();
        opts.create(true).truncate(false).write(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600).custom_flags(libc::O_NOFOLLOW);
        }
        match opts.open(&path) {
            Ok(_) => {}
            // A link at the path: the checked open below says so.
            Err(_) if std::fs::symlink_metadata(&path).is_ok() => {}
            Err(e) => return Err(StateError::Io(path.clone(), e)),
        }
    }
    let file = crate::topology::keys::open_key(&path)?;
    let start = std::time::Instant::now();
    loop {
        #[cfg(unix)]
        {
            use std::os::unix::io::AsRawFd;
            // SAFETY: flock on a descriptor we own; no memory is involved.
            let r = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
            if r == 0 {
                return Ok(Lock { _file: file });
            }
        }
        #[cfg(not(unix))]
        {
            return Ok(Lock { _file: file });
        }
        #[cfg(unix)]
        if start.elapsed() >= wait {
            return Err(StateError::Busy(path));
        }
        #[cfg(unix)]
        std::thread::sleep(std::time::Duration::from_millis(25));
    }
}

impl State {
    pub fn path(dir: &Path) -> PathBuf {
        dir.join(FILE)
    }

    pub fn exists(dir: &Path) -> bool {
        Self::path(dir).exists()
    }

    pub fn load(dir: &Path) -> Result<State, StateError> {
        let p = Self::path(dir);
        check_state_dirs(dir)?;
        let mut file = match crate::topology::keys::open_key(&p) {
            Ok(f) => f,
            Err(crate::topology::keys::KeyError::Missing { .. }) => return Err(StateError::Missing(p.clone())),
            Err(e) => return Err(e.into()),
        };
        let mut bytes = Vec::new();
        std::io::Read::read_to_end(&mut file, &mut bytes).map_err(|e| StateError::Io(p.clone(), e))?;
        let s: State = serde_json::from_slice(&bytes).map_err(|e| StateError::Damaged(p.clone(), e.to_string()))?;
        if s.format != FORMAT {
            return Err(StateError::Damaged(p, format!("format {} is not the one this build reads ({FORMAT})", s.format)));
        }
        Ok(s)
    }

    /// Replace the file atomically and durably. Every change of the state goes through here.
    pub fn save(&mut self, dir: &Path) -> Result<(), StateError> {
        check_state_dirs(dir)?;
        self.generation += 1;
        let p = Self::path(dir);
        let bytes = serde_json::to_vec_pretty(self).map_err(|e| StateError::Damaged(Self::path(dir), e.to_string()))?;
        write_private(&p, &bytes).map_err(|e| StateError::Io(p, e))
    }
}

pub fn key_of(epoch: u64, number: u64) -> String {
    format!("{epoch}:{number}")
}

pub fn now_secs() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}
