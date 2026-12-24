//! The readable difference a person approves, and the digest of exactly what was shown.
//!
//! **The old side is the keeper's own verified chain**, not what the provider reports: the
//! admission lines of the head are those of the bundle this keeper signed and replayed through
//! `ct_topology::revision::accept`, and the topology they belong to is the stored text whose
//! hash must be the one the head revision committed to. The new side is computed from the plan
//! by the same function that builds the revision. After the revision is built, the difference of
//! its *actual* admission lines is compared with the one that was shown, and a mismatch stops
//! the signing.

use std::collections::{BTreeMap, BTreeSet};

use ct_common::hex::{decode, decode_32, encode};
use ct_topology::canon::hash_bytes;
use ct_topology::compile::{compile, full_instances, Role};
use ct_topology::diff::{diff, Change};
use ct_topology::file::parse_json;
use ct_topology::model::Topology;
use ct_topology::revision::{channel_ref, slot_ref, AdmissionRecord, Bundle};
use sha2::{Digest, Sha256};

use super::build::{chain_state, records, secret_of, topology_id, tslot, BuildError};
use super::state::{PlanData, Slot, State};

/// One line of access: a machine, in a role, on a connection.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Line {
    pub machine: String,
    pub holder_fp: String,
    pub place: String,
    pub connection: String,
    pub role: &'static str,
    pub with: Vec<String>,
    pub services: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Difference {
    /// Machines that gain access (or gain it to something more).
    pub gains: Vec<Line>,
    /// Machines that lose it.
    pub losses: Vec<Line>,
    /// Keys revoked by this revision.
    pub newly_revoked: Vec<String>,
    /// Changes of the topology text itself.
    pub changes: Vec<Change>,
    /// The raw sets the revision commits to: what the signed lines are checked against.
    pub gained_keys: BTreeSet<LineKey>,
    pub lost_keys: BTreeSet<LineKey>,
}

/// What identifies an admission line, without its expiry date.
pub type LineKey = ([u8; 32], [u8; 32], u8, [u8; 32]);

fn key_of(r: &AdmissionRecord) -> LineKey {
    (r.channel, r.member, if r.role == Role::Initiate { 1 } else { 2 }, r.holder)
}

pub fn short(b: &[u8; 32]) -> String {
    encode(&b[..6])
}

type Named = (String, String, Option<String>, Vec<String>);

/// Names for the opaque refs of one topology and the machines that fill it.
struct Namer {
    channels: BTreeMap<[u8; 32], Named>,
    slots: BTreeMap<[u8; 32], String>,
}

fn namer(s: &State, topology_json: &str, slots: &[Slot]) -> Result<Namer, BuildError> {
    let id = topology_id(s)?;
    let secret = secret_of(s)?;
    let t = parse_json(topology_json).map_err(|e| BuildError(format!("topology: {e}")))?;
    let cp = compile(&t, &full_instances(&t)).map_err(|e| BuildError(e.to_string()))?;
    let mut n = Namer { channels: BTreeMap::new(), slots: BTreeMap::new() };
    let machine: BTreeMap<_, _> = slots.iter().filter_map(|sl| tslot(sl).ok().map(|t| (t, sl))).collect();
    let name_of = |ts: &ct_topology::compile::Slot| match machine.get(ts) {
        Some(sl) => format!("{}#{} \"{}\"", ts.node, ts.index, sl.label),
        None => format!("{}#{} (no machine yet)", ts.node, ts.index),
    };
    for ch in &cp.channels {
        n.channels.insert(
            channel_ref(&id, &secret, &ch.key),
            (
                ch.key.connection.as_str().to_string(),
                name_of(&ch.key.acceptor),
                ch.key.initiator.as_ref().map(&name_of),
                ch.services.iter().map(|(a, b)| format!("{a}={b}")).collect(),
            ),
        );
        n.slots.insert(slot_ref(&id, &secret, &ch.key.acceptor), name_of(&ch.key.acceptor));
        for i in &ch.initiators {
            n.slots.insert(slot_ref(&id, &secret, i), name_of(i));
        }
    }
    Ok(n)
}

fn line(n: &Namer, k: &LineKey) -> Line {
    let (conn, acceptor, initiator, services) = n.channels.get(&k.0).cloned().unwrap_or_else(|| ("(unnamed connection)".into(), "?".into(), None, vec![]));
    let place = n.slots.get(&k.1).cloned().unwrap_or_else(|| "?".into());
    let opens = k.2 == 1;
    let with = if opens { vec![acceptor.clone()] } else { initiator.into_iter().collect::<Vec<_>>() };
    Line { machine: place.clone(), holder_fp: short(&k.3), place, connection: conn, role: if opens { "opens a session to" } else { "accepts sessions on" }, with, services }
}

/// The admission lines of the head, from the verified chain. Empty before the first revision.
pub fn old_lines(s: &State, now: u64) -> Result<Vec<AdmissionRecord>, BuildError> {
    let st = chain_state(s, now)?;
    if st.number() != s.number {
        return Err(BuildError("the stored chain does not end at the stored number".into()));
    }
    let Some(last) = s.bundles.last() else { return Ok(vec![]) };
    let b = Bundle::decode(&decode(last).ok_or_else(|| BuildError("bundle".into()))?).map_err(|e| BuildError(e.to_string()))?;
    if b.revision.head_hash() != *st.head() {
        return Err(BuildError("the last stored bundle is not the head of the verified chain".into()));
    }
    if hash_bytes(&parse_json(&s.topology_json).map_err(|e| BuildError(e.to_string()))?.encode()) != b.revision.body.topology_hash {
        return Err(BuildError("the stored topology text is not the one the head revision commits to".into()));
    }
    Ok(b.admissions)
}

/// Compare two admission lists (the new one given as lines) and name everything.
pub fn difference_of(s: &State, plan: &PlanData, old: &[AdmissionRecord], new: &[AdmissionRecord], new_topology: &Topology) -> Result<Difference, BuildError> {
    let old_set: BTreeSet<LineKey> = old.iter().map(key_of).collect();
    let new_set: BTreeSet<LineKey> = new.iter().map(key_of).collect();
    let gained: BTreeSet<LineKey> = new_set.difference(&old_set).copied().collect();
    let lost: BTreeSet<LineKey> = old_set.difference(&new_set).copied().collect();
    let new_namer = namer(s, &plan.topology_json, &plan.slots)?;
    let old_namer = namer(s, &s.topology_json, &s.slots).or_else(|_| namer(s, &plan.topology_json, &plan.slots))?;
    let old_t = if s.topology_json.is_empty() { None } else { parse_json(&s.topology_json).ok() };
    let changes = match &old_t {
        Some(o) => diff(o, new_topology),
        None => vec![],
    };
    let old_rev: BTreeSet<&String> = s.revoked.iter().collect();
    let mut newly: Vec<String> = plan.revoked.iter().filter(|r| !old_rev.contains(r)).cloned().collect();
    newly.sort();
    Ok(Difference {
        gains: gained.iter().map(|k| line(&new_namer, k)).collect(),
        losses: lost.iter().map(|k| line(&old_namer, k)).collect(),
        newly_revoked: newly,
        changes,
        gained_keys: gained,
        lost_keys: lost,
    })
}

/// The difference of a plan against the keeper's verified head.
pub fn difference(s: &State, plan: &PlanData, now: u64) -> Result<Difference, BuildError> {
    let old = old_lines(s, now)?;
    let (new, t) = records(s, plan, now)?;
    difference_of(s, plan, &old, &new, &t)
}

impl Difference {
    pub fn widens(&self) -> bool {
        !self.gains.is_empty() || ct_topology::diff::widens(&self.changes)
    }
    pub fn removes(&self) -> bool {
        !self.losses.is_empty() || !self.newly_revoked.is_empty()
    }
    /// Nothing changes but dates.
    pub fn is_unchanged(&self) -> bool {
        self.gains.is_empty() && self.losses.is_empty() && self.newly_revoked.is_empty() && self.changes.is_empty()
    }
}

/// The digest of what a person approves: the plan, the number it gets and the head it follows.
pub fn plan_digest(number: u64, prev: &str, plan: &PlanData) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(b"ct-agent topology plan v1");
    h.update(number.to_le_bytes());
    h.update((prev.len() as u32).to_le_bytes());
    h.update(prev.as_bytes());
    let j = serde_json::to_vec(plan).unwrap_or_default();
    h.update((j.len() as u32).to_le_bytes());
    h.update(&j);
    h.finalize().into()
}

/// Whatever is not a plain printable ASCII character is shown as `?`: nothing in the screen can
/// move the text around, hide a part of it or pass for another letter.
pub fn safe(text: &str) -> String {
    text.chars().map(|c| if c.is_ascii_graphic() || c == ' ' { c } else { '?' }).collect()
}

/// What the person reads. Everything in it comes from [`Difference`]; it is the verified chain
/// and the plan, never what the provider says.
pub fn render(d: &Difference, number: u64, digest: &[u8; 32]) -> String {
    let mut out = String::new();
    out.push_str(&format!("Plan {}\nIt becomes revision {number} and replaces what every machine holds now.\n\n", encode(digest)));
    let fmt = |sign: char, l: &Line| {
        let role = if l.role.starts_with("opens") { "can open sessions to" } else { "accepts sessions from others on" };
        let mut s = format!("  {sign} {} [key {}] {role} connection \"{}\"", safe(&l.machine), safe(&l.holder_fp), safe(&l.connection));
        if !l.with.is_empty() {
            s.push_str(&format!(" with {}", safe(&l.with.join(", "))));
        }
        if !l.services.is_empty() {
            s.push_str(&format!("; services: {}", safe(&l.services.join(", "))));
        }
        s.push('\n');
        s
    };
    if d.gains.is_empty() {
        out.push_str("Gains access: nobody.\n");
    } else {
        out.push_str(&format!("GAINS ACCESS ({}):\n", d.gains.len()));
        d.gains.iter().for_each(|l| out.push_str(&fmt('+', l)));
    }
    if d.losses.is_empty() && d.newly_revoked.is_empty() {
        out.push_str("Loses access: nobody.\n");
    } else {
        out.push_str(&format!("LOSES ACCESS ({} lines, {} keys revoked for good):\n", d.losses.len(), d.newly_revoked.len()));
        d.losses.iter().for_each(|l| out.push_str(&fmt('-', l)));
        for r in &d.newly_revoked {
            out.push_str(&format!("  - key {} is revoked\n", safe(&r[..12.min(r.len())])));
        }
    }
    if !d.changes.is_empty() {
        out.push_str("Changes to the topology:\n");
        for c in &d.changes {
            out.push_str(&format!("  {:?} {}: {}{}\n", c.kind, safe(&c.element), safe(&c.detail), if c.widens { "  (widens what can talk to what)" } else { "" }));
        }
    }
    if d.is_unchanged() {
        out.push_str("Nothing changes except expiry dates.\n");
    }
    if !d.newly_revoked.is_empty() {
        out.push_str("\nCANNOT BE UNDONE:\n  * A revoked key is never admitted again, in this or any later plan. A machine that lost its\n    key must be admitted anew with a new code.\n");
    }
    if d.removes() {
        out.push_str("  * Machines that lose access lose it when they next fetch this revision, not at this moment.\n");
    }
    out.push_str("  * A signed revision cannot be taken back; it can only be followed by another one.\n");
    out
}

/// After the revision is built: do the lines it really holds match what was shown?
pub fn signed_matches_shown(shown: &Difference, old: &[AdmissionRecord], signed: &[AdmissionRecord]) -> bool {
    let old_set: BTreeSet<LineKey> = old.iter().map(key_of).collect();
    let new_set: BTreeSet<LineKey> = signed.iter().map(key_of).collect();
    let gained: BTreeSet<LineKey> = new_set.difference(&old_set).copied().collect();
    let lost: BTreeSet<LineKey> = old_set.difference(&new_set).copied().collect();
    gained == shown.gained_keys && lost == shown.lost_keys
}

pub fn holders_of(plan: &PlanData) -> Vec<[u8; 32]> {
    plan.slots.iter().filter_map(|s| decode_32(&s.holder)).collect()
}
