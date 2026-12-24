//! What the node keeps on disk, and how it survives being killed at any instruction.
//!
//! ```text
//! <state dir>/topology/<scope>/node/        0700
//!     node.json        what joining pinned: topology id, genesis, control plane address, grant key
//!     chain.log        the signed inputs, append only, one fsync per record
//!     mesh.key         the node's ML-KEM key in the file format of `CT_MESH_PQ_KEY`   0600
//!     ch/<id>.peers    mesh-pq peers of one channel process                            0600
//!     locks/<id>.lock  one lock per channel process; the file holds the holder's pid
//!     node.lock        held by the one `node run` of this topology
//! ```
//!
//! **Persist before acting.** An input is appended and synced before the node does anything
//! on account of it. A kill between the two costs a re-fetch, never a wrong state.
//! **Replay, never trust.** `chain.log` is only a list of signed inputs; on start every one
//! goes through the same checks as a fresh one ([`super::lease::Follower::replay`]), so a
//! damaged or edited file can make the node refuse, never believe something unsigned.
//! **A torn tail is cut.** A record that is not complete (the node was killed in the middle
//! of writing it) is dropped at load; everything before it stands.
//! **No table of what runs.** What runs is derived from the locks, never from a file.

use std::io::{self, Write};
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use super::lease::Entry;
use crate::secret_file::{create_private_dir_all, write_private};

const K_CHECKPOINT: u8 = 1;
const K_BUNDLE: u8 = 2;
const K_LEASE: u8 = 3;
const K_SLICE: u8 = 4;
/// No record is longer than this (a bundle may be 512 KiB; a sealed slice 1 MiB).
const MAX_RECORD: usize = 4 << 20;

/// Open the log for appending without following a symbolic link at its place (where the system
/// has the flag): a link someone put there must not make the node write its records elsewhere.
fn open_private_append(path: &std::path::Path) -> io::Result<std::fs::File> {
    let mut o = std::fs::OpenOptions::new();
    o.create(true).append(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        o.custom_flags(libc::O_NOFOLLOW);
    }
    o.open(path)
}

/// What joining pinned. Read at every start; the genesis is checked against the id each time.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct Pinned {
    /// Topology id, 64 hex.
    pub topology: String,
    /// The genesis, hex; it must hash to `topology`.
    pub genesis: String,
    /// Control plane address (`https://…`), from the invitation.
    pub cp_url: String,
    /// Non-secret settings for every channel process of this node (edge addresses), by name.
    #[serde(default)]
    pub channel_settings: Vec<(String, String)>,
}

/// The directory of one topology's node state.
#[derive(Clone, Debug)]
pub struct Dir {
    root: PathBuf,
}

impl Dir {
    /// `root` is `<state dir>/topology/<scope>/node`.
    pub fn new(root: impl Into<PathBuf>) -> Self {
        Dir { root: root.into() }
    }

    /// The root.
    pub fn root(&self) -> &Path {
        &self.root
    }

    /// Create the directories (`0700`).
    pub fn ensure(&self) -> io::Result<()> {
        create_private_dir_all(&self.root)?;
        create_private_dir_all(&self.root.join("ch"))?;
        create_private_dir_all(&self.root.join("locks"))
    }

    /// `node.json`.
    pub fn pinned_path(&self) -> PathBuf {
        self.root.join("node.json")
    }
    /// `chain.log`.
    pub fn log_path(&self) -> PathBuf {
        self.root.join("chain.log")
    }
    /// `mesh.key`.
    pub fn mesh_key_path(&self) -> PathBuf {
        self.root.join("mesh.key")
    }
    /// `ch/<id>.peers`.
    pub fn peers_path(&self, id_hex: &str) -> PathBuf {
        self.root.join("ch").join(format!("{id_hex}.peers"))
    }
    /// `locks/<id>.lock`.
    pub fn channel_lock_path(&self, id_hex: &str) -> PathBuf {
        self.root.join("locks").join(format!("{id_hex}.lock"))
    }
    /// `node.lock`.
    pub fn node_lock_path(&self) -> PathBuf {
        self.root.join("node.lock")
    }

    /// Write `node.json`.
    pub fn save_pinned(&self, p: &Pinned) -> io::Result<()> {
        let text = serde_json::to_vec_pretty(p).map_err(io::Error::other)?;
        write_private(&self.pinned_path(), &text)
    }

    /// Read `node.json`.
    pub fn load_pinned(&self) -> io::Result<Pinned> {
        let text = std::fs::read(self.pinned_path())?;
        serde_json::from_slice(&text).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, format!("node.json: {e}")))
    }

    /// Append one record and make it durable.
    pub fn append(&self, entry: &Entry) -> io::Result<()> {
        let bytes = encode(entry);
        let mut f = open_private_append(&self.log_path())?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            f.set_permissions(std::fs::Permissions::from_mode(0o600))?;
        }
        f.write_all(&bytes)?;
        f.sync_all()?;
        crate::secret_file::sync_parent_dir(&self.log_path())
    }

    /// Read the log. A torn tail is cut off the file. The entries are compacted when that
    /// shrinks the file: from the last checkpoint on, every bundle, the last proof and the last
    /// slice. (A proof or slice older than the last one is never useful.)
    pub fn load_log(&self) -> io::Result<Vec<Entry>> {
        let raw = match std::fs::read(self.log_path()) {
            Ok(b) => b,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
            Err(e) => return Err(e),
        };
        let (entries, valid) = decode_all(&raw);
        if valid < raw.len() {
            let f = std::fs::OpenOptions::new().write(true).open(self.log_path())?;
            f.set_len(valid as u64)?;
            f.sync_all()?;
        }
        let compact = compact(&entries);
        if compact.len() < entries.len() {
            let mut out = Vec::new();
            for e in &compact {
                out.extend_from_slice(&encode(e));
            }
            write_private(&self.log_path(), &out)?;
        }
        Ok(compact)
    }
}

fn put(out: &mut Vec<u8>, b: &[u8]) {
    out.extend_from_slice(&(b.len() as u32).to_be_bytes());
    out.extend_from_slice(b);
}

/// One record: kind, length, body.
pub fn encode(e: &Entry) -> Vec<u8> {
    let (kind, body) = match e {
        Entry::Checkpoint(b) => (K_CHECKPOINT, b.clone()),
        Entry::Bundle(b) => (K_BUNDLE, b.clone()),
        Entry::Slice(b) => (K_SLICE, b.clone()),
        Entry::Lease { lease, delegation, renewal } => {
            let mut body = Vec::new();
            put(&mut body, lease);
            put(&mut body, delegation);
            match renewal {
                Some(r) => {
                    body.push(1);
                    put(&mut body, r);
                }
                None => body.push(0),
            }
            (K_LEASE, body)
        }
    };
    let mut out = vec![kind];
    out.extend_from_slice(&(body.len() as u32).to_be_bytes());
    out.extend_from_slice(&body);
    out
}

fn take<'a>(b: &mut &'a [u8], n: usize) -> Option<&'a [u8]> {
    if b.len() < n {
        return None;
    }
    let (h, t) = b.split_at(n);
    *b = t;
    Some(h)
}

fn take_len<'a>(b: &mut &'a [u8]) -> Option<&'a [u8]> {
    let n = u32::from_be_bytes(take(b, 4)?.try_into().ok()?) as usize;
    if n > MAX_RECORD {
        return None;
    }
    take(b, n)
}

fn decode_lease(body: &[u8]) -> Option<Entry> {
    let mut b = body;
    let lease = take_len(&mut b)?.to_vec();
    let delegation = take_len(&mut b)?.to_vec();
    let renewal = match take(&mut b, 1)?[0] {
        0 => None,
        1 => Some(take_len(&mut b)?.to_vec()),
        _ => return None,
    };
    b.is_empty().then_some(Entry::Lease { lease, delegation, renewal })
}

/// The complete records at the start of `raw`, and how many bytes they cover.
pub fn decode_all(raw: &[u8]) -> (Vec<Entry>, usize) {
    let mut rest = raw;
    let mut out = Vec::new();
    let mut valid = 0usize;
    loop {
        let before = rest;
        let Some(kind) = take(&mut rest, 1).map(|k| k[0]) else { break };
        let Some(body) = take_len(&mut rest) else { break };
        let entry = match kind {
            K_CHECKPOINT => Entry::Checkpoint(body.to_vec()),
            K_BUNDLE => Entry::Bundle(body.to_vec()),
            K_SLICE => Entry::Slice(body.to_vec()),
            K_LEASE => match decode_lease(body) {
                Some(e) => e,
                None => break,
            },
            _ => break,
        };
        out.push(entry);
        valid += before.len() - rest.len();
    }
    (out, valid)
}

fn compact(entries: &[Entry]) -> Vec<Entry> {
    let last_cp = entries.iter().rposition(|e| matches!(e, Entry::Checkpoint(_)));
    let from = last_cp.unwrap_or(0);
    let tail = &entries[from..];
    let last_lease = tail.iter().rposition(|e| matches!(e, Entry::Lease { .. }));
    let last_slice = tail.iter().rposition(|e| matches!(e, Entry::Slice(_)));
    let mut out = Vec::new();
    for (i, e) in tail.iter().enumerate() {
        let keep = match e {
            Entry::Lease { .. } => Some(i) == last_lease,
            Entry::Slice(_) => Some(i) == last_slice,
            _ => true,
        };
        if keep {
            out.push(e.clone());
        }
    }
    // Replay needs bundles first, then the proof for the head, then the slice.
    out.sort_by_key(|e| match e {
        Entry::Checkpoint(_) => 0,
        Entry::Bundle(_) => 1,
        Entry::Lease { .. } => 2,
        Entry::Slice(_) => 3,
    });
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample() -> Vec<Entry> {
        vec![
            Entry::Bundle(vec![1, 2, 3]),
            Entry::Bundle(vec![4, 5]),
            Entry::Lease { lease: vec![9; 10], delegation: vec![8; 3], renewal: Some(vec![7]) },
            Entry::Slice(vec![6; 100]),
        ]
    }

    #[cfg(unix)]
    #[test]
    fn the_log_is_not_appended_through_a_symbolic_link() {
        let t = tempfile::tempdir().unwrap();
        let dir = Dir::new(t.path().join("node"));
        dir.ensure().unwrap();
        let elsewhere = t.path().join("elsewhere");
        std::fs::write(&elsewhere, b"keep").unwrap();
        std::os::unix::fs::symlink(&elsewhere, dir.log_path()).unwrap();
        assert!(dir.append(&Entry::Bundle(vec![1, 2, 3])).is_err(), "a link at the place of the log is refused");
        assert_eq!(std::fs::read(&elsewhere).unwrap(), b"keep", "nothing was written through it");
    }

    #[test]
    fn records_round_trip() {
        let mut raw = Vec::new();
        for e in sample() {
            raw.extend_from_slice(&encode(&e));
        }
        let (back, valid) = decode_all(&raw);
        assert_eq!(back, sample());
        assert_eq!(valid, raw.len());
    }

    #[test]
    fn a_torn_tail_is_cut_at_every_length() {
        let mut raw = Vec::new();
        let mut ends = vec![0usize];
        for e in sample() {
            raw.extend_from_slice(&encode(&e));
            ends.push(raw.len());
        }
        for cut in 0..=raw.len() {
            let (back, valid) = decode_all(&raw[..cut]);
            let expect = ends.iter().rposition(|e| *e <= cut).unwrap_or(0);
            assert_eq!(back.len(), expect, "cut at {cut}");
            assert_eq!(valid, ends[expect], "cut at {cut}");
        }
    }

    #[test]
    fn load_cuts_the_file_and_compacts() {
        let t = tempfile::tempdir().unwrap();
        let dir = Dir::new(t.path().join("node"));
        dir.ensure().unwrap();
        dir.append(&Entry::Bundle(vec![1])).unwrap();
        dir.append(&Entry::Slice(vec![2])).unwrap();
        dir.append(&Entry::Slice(vec![3])).unwrap();
        let mut f = std::fs::OpenOptions::new().append(true).open(dir.log_path()).unwrap();
        f.write_all(&[K_BUNDLE, 0, 0, 0, 9, 1]).unwrap(); // torn
        drop(f);
        let got = dir.load_log().unwrap();
        assert_eq!(got, vec![Entry::Bundle(vec![1]), Entry::Slice(vec![3])]);
        // And the file now holds exactly that.
        let again = dir.load_log().unwrap();
        assert_eq!(again, got);
    }

    #[test]
    fn pinned_round_trips_and_is_private() {
        let t = tempfile::tempdir().unwrap();
        let dir = Dir::new(t.path().join("node"));
        dir.ensure().unwrap();
        let p = Pinned { topology: "ab".repeat(32), genesis: "00".into(), cp_url: "https://cp.example".into(), channel_settings: vec![] };
        dir.save_pinned(&p).unwrap();
        assert_eq!(dir.load_pinned().unwrap(), p);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(std::fs::metadata(dir.pinned_path()).unwrap().permissions().mode() & 0o777, 0o600);
        }
    }
}
