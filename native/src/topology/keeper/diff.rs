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
    /// `"label" (node#index)` of the machine the line is for.
    pub who: String,
    pub holder_fp: String,
    pub connection: String,
    /// The machine opens sessions (true) or accepts them (false).
    pub opens: bool,
    /// The machine on the other end, in the same form as `who`.
    pub other: String,
    pub services: Vec<String>,
    pub channel: [u8; 32],
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Difference {
    /// Machines that gain access (or gain it to something more).
    pub gains: Vec<Line>,
    /// Machines that lose it.
    pub losses: Vec<Line>,
    /// Keys revoked by this revision.
    pub newly_revoked: Vec<String>,
    /// For each of those keys, the machine it belongs to: name and place.
    pub revoked_who: Vec<String>,
    /// Changes of the topology text itself.
    pub changes: Vec<Change>,
    /// The raw sets the revision commits to: what the signed lines are checked against.
    pub gained_keys: BTreeSet<LineKey>,
    pub lost_keys: BTreeSet<LineKey>,
    /// Labels (case folded) that more than one machine of the plan carries, with the short keys.
    pub duplicate_labels: Vec<(String, Vec<String>)>,
    /// The latest expiry among the grants of the lines that are lost: a machine that never
    /// fetches the revision still stops when its own grants run out.
    pub lost_grants_end: Option<u64>,
    /// The topology as it is written, for the first revision (nothing before it to compare with).
    pub first_topology: Vec<String>,
    /// The freshness lease and the grant lifetime, when this revision sets or changes them.
    pub limits: Option<String>,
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
        Some(sl) => format!("\"{}\" ({}#{})", sl.label, ts.node, ts.index),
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
    let who = n.slots.get(&k.1).cloned().unwrap_or_else(|| "?".into());
    let opens = k.2 == 1;
    let other = if opens { acceptor } else { initiator.unwrap_or_else(|| "(several machines)".into()) };
    Line { who, holder_fp: short(&k.3), connection: conn, opens, other, services, channel: k.0 }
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
    let revoked_who: Vec<String> = newly
        .iter()
        .map(|r| s.slots.iter().find(|x| &x.holder == r).map(|x| format!("{} (place {} {})", x.label, x.node, x.index)).unwrap_or_else(|| "a machine that is not in the list".to_string()))
        .collect();
    Ok(Difference {
        revoked_who,
        gains: gained.iter().map(|k| line(&new_namer, k)).collect(),
        losses: lost.iter().map(|k| line(&old_namer, k)).collect(),
        newly_revoked: newly,
        changes,
        gained_keys: gained,
        lost_keys: lost.clone(),
        duplicate_labels: duplicate_labels(&plan.slots),
        first_topology: if old_t.is_none() { describe(new_topology) } else { vec![] },
        limits: limits_line(s, plan, old_t.is_none()),
        lost_grants_end: old.iter().filter(|r| lost.contains(&key_of(r))).map(|r| r.expires).max(),
    })
}

fn hours(secs: u64) -> String {
    let (n, unit) = if secs.is_multiple_of(86_400) {
        (secs / 86_400, "day")
    } else if secs.is_multiple_of(3600) {
        (secs / 3600, "hour")
    } else if secs.is_multiple_of(60) {
        (secs / 60, "minute")
    } else {
        (secs, "second")
    };
    format!("{n} {unit}{}", if n == 1 { "" } else { "s" })
}

/// The lease and grant lifetimes, when this revision is the first or changes either.
fn limits_line(s: &State, plan: &PlanData, first: bool) -> Option<String> {
    if first {
        return Some(format!("Freshness lease {}, grants valid {}.", hours(plan.lease_secs), hours(plan.admission_secs)));
    }
    let mut parts = vec![];
    if plan.lease_secs != s.lease_secs {
        parts.push(format!("the freshness lease changes from {} to {} (a machine stops acting on a revision that long after its last proof)", hours(s.lease_secs), hours(plan.lease_secs)));
    }
    if plan.admission_secs != s.admission_secs {
        parts.push(format!("the grant lifetime changes from {} to {}", hours(s.admission_secs), hours(plan.admission_secs)));
    }
    (!parts.is_empty()).then(|| parts.join("; ") + ".")
}

/// The topology in words, for the first revision: every place and every connection.
pub fn describe(t: &Topology) -> Vec<String> {
    let mut v = vec![];
    for (name, n) in &t.nodes {
        let svc: Vec<String> = n.services.iter().map(|(s, tg)| format!("{}={}:{}", s.as_str(), tg.host, tg.port)).collect();
        v.push(format!("place {} ({:?}{}{})", safe(name.as_str()), n.kind, if n.guest { ", guest" } else { "" }, if svc.is_empty() { String::new() } else { format!("; offers {}", safe(&svc.join(", "))) }));
    }
    for (name, c) in &t.connections {
        let from: Vec<&str> = c.initiators().into_iter().map(|n| n.as_str()).collect();
        v.push(format!("connection {} ({:?}): {} reach {} using {}", safe(name.as_str()), c.shape, safe(&from.join(", ")), safe(c.acceptor().as_str()), safe(&c.uses.iter().map(|u| u.as_str()).collect::<Vec<_>>().join(", "))));
    }
    v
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
        self.gains.is_empty() && self.losses.is_empty() && self.newly_revoked.is_empty() && self.changes.is_empty() && self.first_topology.is_empty() && self.limits.is_none()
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

/// Whatever is not a character a label may hold is shown as `?`: nothing in the screen can move
/// the text around, hide a part of it or pass for another letter.
pub fn safe(text: &str) -> String {
    text.chars().map(|c| if c.is_ascii_graphic() || c == ' ' || crate::topology::messages::is_label_letter(c) { c } else { '?' }).collect()
}

fn services_text(v: &[String]) -> String {
    let names: Vec<String> = v.iter().map(|x| match x.split_once('=') {
        Some((n, t)) => format!("{n} ({t})"),
        None => x.clone(),
    }).collect();
    format!("service{} {}", if names.len() == 1 { "" } else { "s" }, names.join(", "))
}

/// One sentence per connection and machine, in plain words; the technical ids come behind. The
/// machine that offers a service is named in the sentence of the machine that reaches it, with
/// its key, so a connection is never said twice. `peer_key` is that machine's short key when its
/// own line changes in the same plan.
fn sentence(gain: bool, l: &Line, peer_key: Option<&str>) -> String {
    let svc = if l.services.is_empty() { "the connection".to_string() } else { services_text(&l.services) };
    let id = |keys: String| format!("[{keys}; connection {}]", safe(&l.connection));
    if l.opens {
        let verb = if gain { "may reach" } else { "may no longer reach" };
        let keys = match peer_key {
            Some(p) => format!("keys {} and {}", safe(&l.holder_fp), safe(p)),
            None => format!("key {}", safe(&l.holder_fp)),
        };
        format!("{} {verb} {svc} on {}   {}", safe(&l.who), safe(&l.other), id(keys))
    } else {
        let verb = if gain { "will offer" } else { "will no longer offer" };
        format!("{} {verb} {svc}   {}", safe(&l.who), id(format!("key {}", safe(&l.holder_fp))))
    }
}

/// What the person reads. Everything in it comes from [`Difference`]; it is the verified chain
/// and the plan, never what the provider says.
pub fn render(d: &Difference, number: u64, digest: &[u8; 32], timing: Timing) -> String {
    let mut out = String::new();
    out.push_str(&format!("Plan {}\nIt becomes revision {number} and replaces what every machine holds now.\n\n", encode(digest)));
    let mut warn = String::new();
    for (label, keys) in &d.duplicate_labels {
        warn.push_str(&format!("WARNING: {} machines carry the label \"{}\" (keys {}): read the keys, not the label.\n", keys.len(), safe(label), safe(&keys.join(", "))));
    }
    out.push_str(&warn);
    let sentences = |gain: bool, lines: &[Line]| -> Vec<String> {
        let opened: BTreeSet<[u8; 32]> = lines.iter().filter(|l| l.opens).map(|l| l.channel).collect();
        let offers: BTreeMap<[u8; 32], &str> = lines.iter().filter(|l| !l.opens).map(|l| (l.channel, l.holder_fp.as_str())).collect();
        lines.iter().filter(|l| l.opens || !opened.contains(&l.channel)).map(|l| sentence(gain, l, if l.opens { offers.get(&l.channel).copied() } else { None })).collect()
    };
    if !d.first_topology.is_empty() {
        out.push_str("THE TOPOLOGY THIS REVISION STARTS WITH:\n");
        d.first_topology.iter().for_each(|x| out.push_str(&format!("  {x}\n")));
    }
    if let Some(l) = &d.limits {
        out.push_str(&format!("Limits: {l}\n"));
    }
    let g = sentences(true, &d.gains);
    if g.is_empty() {
        out.push_str("Gains access: nobody.\n");
    } else {
        out.push_str(&format!("GAINS ACCESS ({}):\n", g.len()));
        g.iter().for_each(|x| out.push_str(&format!("  + {x}\n")));
    }
    let l = sentences(false, &d.losses);
    if l.is_empty() && d.newly_revoked.is_empty() {
        out.push_str("Loses access: nobody.\n");
    } else {
        out.push_str(&format!("LOSES ACCESS ({} permission{}, {} keys revoked for good):\n", l.len(), if l.len() == 1 { "" } else { "s" }, d.newly_revoked.len()));
        l.iter().for_each(|x| out.push_str(&format!("  - {x}\n")));
        for (r, who) in d.newly_revoked.iter().zip(d.revoked_who.iter()) {
            out.push_str(&format!("  - machine \"{}\": key {} is revoked for good\n", safe(who), safe(&r[..12.min(r.len())])));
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
    if d.removes() {
        out.push_str("\nWHEN A REMOVAL TAKES EFFECT (as the machines enforce it):\n");
        out.push_str("  * Provider reachable: within about 35 seconds after a machine fetches the revision (it asks every 30 seconds; after failures it waits up to 5 minutes).\n");
        let bound = [timing.lease_end, d.lost_grants_end].into_iter().flatten().min();
        match bound {
            Some(t) => out.push_str(&format!("  * Provider holds the revision back: no later than {} (the earlier of the end of the current freshness lease and the expiry of the grants being removed).\n", local_time(t))),
            None => out.push_str("  * Provider holds the revision back: no later than the end of the current freshness lease.\n"),
        }
    }
    if !d.newly_revoked.is_empty() {
        out.push_str("\nCANNOT BE UNDONE:\n  * A revoked key is never admitted again, in this or any later plan. A machine that lost its\n    key must be admitted anew with a new code.\n  * A revoked machine keeps what it already received (earlier revisions, names, anything it fetched),\n    and it keeps working until the times above. It gets no new grants, and a claim with its key is refused.\n");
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

/// Labels two or more machines carry, compared after case folding.
pub fn duplicate_labels(slots: &[Slot]) -> Vec<(String, Vec<String>)> {
    let mut by: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for sl in slots {
        by.entry(fold(&sl.label)).or_default().push(sl.holder.get(..12).unwrap_or(&sl.holder).to_string());
    }
    by.into_iter().filter(|(_, v)| v.len() > 1).collect()
}

/// The form labels are compared in.
pub fn fold(label: &str) -> String {
    label.split_whitespace().collect::<Vec<_>>().join(" ").to_lowercase().replace('\u{df}', "ss")
}

/// When removed machines stop if the provider holds the revision back, as the node enforces it:
/// it stops acting at the end of the signed lease of the head it holds, and drops a grant when the
/// grant runs out, whichever is first. Unix time; shown in the local zone.
#[derive(Clone, Copy, Debug, Default)]
pub struct Timing {
    pub lease_end: Option<u64>,
}

/// `2026-12-24 14:05 (UTC+01:00)`, in the local time zone of this machine.
pub fn local_time(t: u64) -> String {
    #[cfg(unix)]
    {
        let secs = t as libc::time_t;
        // SAFETY: `localtime_r` writes into the struct we own; `secs` is a plain integer.
        let mut tm: libc::tm = unsafe { std::mem::zeroed() };
        let ok = unsafe { !libc::localtime_r(&secs, &mut tm).is_null() };
        if ok {
            let off = tm.tm_gmtoff;
            return format!("{:04}-{:02}-{:02} {:02}:{:02} (UTC{}{:02}:{:02})", tm.tm_year + 1900, tm.tm_mon + 1, tm.tm_mday, tm.tm_hour, tm.tm_min, if off < 0 { '-' } else { '+' }, off.abs() / 3600, off.abs() % 3600 / 60);
        }
    }
    let d = t / 86_400;
    format!("unix day {d} {:02}:{:02} (UTC)", t % 86_400 / 3600, t % 3600 / 60)
}
