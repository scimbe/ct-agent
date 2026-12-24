//! What the node wants, what runs, and the steps between: a pure function.
//!
//! [`plan`] takes the verified desired state (or none), the live set and the clock and returns
//! the steps, stops first. It touches nothing, so the same inputs give the same steps and a
//! second call on the result of the first is empty (the node can be killed at any point and
//! run it again).
//!
//! **Make before break, only across channel ids.** A connection of the topology is named by
//! `logical` (connection and peer place). When a revision gives it a *new* channel id and the
//! peer's keys are the same (a renewed grant, a changed setting), the old process keeps
//! running until the new one is ready or [`Overlap::max`] has passed, then it is stopped. When
//! the peer's keys differ (a repair) or there is no successor, the old process is stopped at
//! once: a key that was replaced is not a key to keep a session with. The same channel id with
//! another content is not an overlap case (one process per channel id, held by a lock):
//! it is stopped and started.

use std::collections::BTreeMap;

use sha2::{Digest, Sha256};

/// A channel id (32 bytes, shown as 64 hex characters).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ChannelId(pub [u8; 32]);

impl ChannelId {
    /// 64 lower-case hex characters.
    pub fn hex(&self) -> String {
        self.0.iter().map(|b| format!("{b:02x}")).collect()
    }
}

/// Which side of the channel a process plays.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Side {
    /// Accepts sessions (and, in a star, serves the builders).
    Accept,
    /// Builds sessions.
    Initiate,
}

/// The keys of the peer, as the signed slice states them. Nothing else identifies a peer.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PeerPin {
    /// The peer's place (opaque reference); its holder key is checked against the chain.
    pub slot: [u8; 32],
    /// Ed25519 key of the peer's grant holder.
    pub holder: [u8; 32],
    /// X25519 Noise key of the peer.
    pub noise: [u8; 32],
    /// ML-KEM-768 encapsulation key of the peer (1184 bytes).
    pub mlkem: Vec<u8>,
}

/// One channel process this node must run, from its verified slice.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ChannelSpec {
    /// The channel.
    pub id: ChannelId,
    /// The connection of the topology this channel carries, with the peer: the key of the
    /// overlap rule.
    pub logical: String,
    /// The side.
    pub side: Side,
    /// Builders of a star on the accepting side, else 1.
    pub builders: u32,
    /// The peers (one in a pair; the builders on the accepting side of a star), ascending by place.
    pub peers: Vec<PeerPin>,
    /// The grant (encoded `SignedChannelGrant`), a secret of the process.
    pub grant: Vec<u8>,
    /// Ed25519 key that signed the grants of the topology (`CT_CHANNEL_OPERATOR_PUBKEY`).
    pub grant_key: [u8; 32],
    /// Non-secret settings the slice gives (edge addresses, listen address, forward targets).
    /// Only names in [`crate::topology::node::config::SLICE_SETTINGS`] reach a process.
    pub settings: Vec<(String, String)>,
    /// The services of the connection, `(name, host:port)`, ascending by name. The accepting
    /// side dials exactly these; the initiating side picks the one it listens for.
    pub services: Vec<(String, String)>,
    /// When the grant ends (Unix seconds; not part of the fingerprint). A process is never
    /// started with a grant that has ended or is about to.
    pub grant_until: u64,
}

impl ChannelSpec {
    /// A hash of the grant (a secret of the process, read once when it starts).
    pub fn grant_digest(&self) -> [u8; 32] {
        Sha256::digest(&self.grant).into()
    }

    /// A hash over everything that decides how the process runs, except the grant: a new grant
    /// for the same connection (every revision issues one) is no reason to end a connection that
    /// works. The old grant carries the process to its end (see [`Live::ended`]). Equal hashes mean the running
    /// process needs no change.
    pub fn fingerprint(&self) -> [u8; 32] {
        let mut h = Sha256::new();
        let mut put = |label: &[u8], bytes: &[u8]| {
            h.update((label.len() as u32).to_le_bytes());
            h.update(label);
            h.update((bytes.len() as u64).to_le_bytes());
            h.update(bytes);
        };
        put(b"id", &self.id.0);
        put(b"logical", self.logical.as_bytes());
        put(b"side", &[self.side as u8]);
        put(b"builders", &self.builders.to_le_bytes());
        for p in &self.peers {
            put(b"peer.slot", &p.slot);
            put(b"peer.holder", &p.holder);
            put(b"peer.noise", &p.noise);
            put(b"peer.mlkem", &p.mlkem);
        }
        put(b"grant_key", &self.grant_key);
        for (n, t) in &self.services {
            put(b"service.name", n.as_bytes());
            put(b"service.target", t.as_bytes());
        }
        for (k, v) in &self.settings {
            put(k.as_bytes(), v.as_bytes());
        }
        h.finalize().into()
    }
}

/// The verified state the node acts on. Built only by [`super::lease::Follower`].
#[derive(Clone, Debug, PartialEq, Eq, Default)]
pub struct Desired {
    /// Revision number it belongs to.
    pub number: u64,
    /// The channels, by id.
    pub channels: BTreeMap<ChannelId, ChannelSpec>,
}

/// What the node knows about one running process.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Live {
    /// The connection it carries.
    pub logical: String,
    /// Fingerprint of the spec it was started with.
    pub fingerprint: [u8; 32],
    /// The peer keys it was started with.
    pub peers: Vec<PeerPin>,
    /// When it started (seconds on the node's own clock).
    pub started_at: u64,
    /// It has run long enough to count as established.
    pub ready: bool,
    /// Digest of the grant it was started with.
    pub grant: [u8; 32],
    /// The process has ended by itself (its grant ran out) and is only held.
    pub ended: bool,
}

/// Why a process is stopped.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Why {
    /// No verified state to act on, or its freshness proof has run out.
    NoProof,
    /// The connection is gone from the verified state.
    Removed,
    /// The peer's keys changed: no overlap.
    PeerChanged,
    /// The channel id stays and its content changed.
    Changed,
    /// A successor for the same connection is established.
    Replaced,
    /// The successor did not become ready within the overlap window.
    OverlapOver,
}

/// One step.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Action {
    /// Stop a process.
    Stop(ChannelId, Why),
    /// Start a process.
    Start(ChannelId),
}

/// The overlap rule's two numbers.
#[derive(Clone, Copy, Debug)]
pub struct Overlap {
    /// A successor counts as ready this long after it started.
    pub ready_after: u64,
    /// The longest an old process runs beside its successor.
    pub max: u64,
}

impl Default for Overlap {
    fn default() -> Self {
        Overlap { ready_after: 5, max: 60 }
    }
}

/// The steps that bring `live` to `desired`. `desired` is `None` when there is nothing the node
/// may act on (no proof, or it has run out): everything stops.
pub fn plan(desired: Option<&Desired>, live: &BTreeMap<ChannelId, Live>, now: u64, overlap: Overlap) -> Vec<Action> {
    let mut stops: Vec<Action> = Vec::new();
    let mut starts: Vec<Action> = Vec::new();
    let Some(desired) = desired else {
        return live.keys().map(|id| Action::Stop(*id, Why::NoProof)).collect();
    };

    for (id, l) in live {
        match desired.channels.get(id) {
            // Same connection, same keys, same settings: it keeps its process, whatever grant the
            // new revision carries. Only a process that ended with its grant is started again,
            // and then with the grant of the verified state.
            Some(spec) if spec.fingerprint() == l.fingerprint && !(l.ended && spec.grant_digest() != l.grant) => {}
            Some(_) => stops.push(Action::Stop(*id, Why::Changed)),
            None => {
                let successor = desired.channels.values().find(|s| s.logical == l.logical && s.id != *id);
                match successor {
                    None => stops.push(Action::Stop(*id, Why::Removed)),
                    Some(s) if s.peers != l.peers => stops.push(Action::Stop(*id, Why::PeerChanged)),
                    Some(s) => {
                        // The successor is live or about to start: overlap only once it exists.
                        let next = live.get(&s.id);
                        let established = next.is_some_and(|n| n.ready);
                        if established {
                            stops.push(Action::Stop(*id, Why::Replaced));
                        } else if now.saturating_sub(l.started_at) >= overlap.max && next.is_some_and(|n| now.saturating_sub(n.started_at) >= overlap.max) {
                            stops.push(Action::Stop(*id, Why::OverlapOver));
                        }
                        // else: keep the old one while the new one comes up
                    }
                }
            }
        }
    }
    // A start only for an id with no process at all: an id that is being stopped is started in
    // the next round, when its process is gone, so two never exist at once.
    for id in desired.channels.keys() {
        if !live.contains_key(id) {
            starts.push(Action::Start(*id));
        }
    }
    stops.extend(starts);
    stops
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pin(n: u8) -> PeerPin {
        PeerPin { slot: [n; 32], holder: [n; 32], noise: [n.wrapping_add(1); 32], mlkem: vec![n; 4] }
    }

    fn spec(id: u8, logical: &str, peer: PeerPin) -> ChannelSpec {
        ChannelSpec { id: ChannelId([id; 32]), logical: logical.into(), side: Side::Initiate, builders: 1, peers: vec![peer], grant: vec![id], grant_key: [9; 32], settings: vec![], services: vec![], grant_until: 0 }
    }

    fn desired(specs: Vec<ChannelSpec>) -> Desired {
        Desired { number: 1, channels: specs.into_iter().map(|s| (s.id, s)).collect() }
    }

    fn live_of(s: &ChannelSpec, started: u64, ready: bool) -> Live {
        Live { logical: s.logical.clone(), fingerprint: s.fingerprint(), peers: s.peers.clone(), started_at: started, ready, grant: s.grant_digest(), ended: false }
    }

    /// Acceptance (D7): a revision that only brings a new grant for an unchanged connection
    /// leaves its process alone. Only a process that ended with its grant is started again.
    #[test]
    fn a_new_grant_for_an_unchanged_connection_does_not_end_it() {
        let old = spec(1, "a-b", pin(7));
        let mut renewed = old.clone();
        renewed.grant = vec![99, 99];
        assert_ne!(old.grant_digest(), renewed.grant_digest());
        assert_eq!(old.fingerprint(), renewed.fingerprint());
        let live = BTreeMap::from([(old.id, live_of(&old, 0, true))]);
        assert!(plan(Some(&desired(vec![renewed.clone()])), &live, 100, Overlap::default()).is_empty());
        // A process that ended with the old grant is replaced once a new one is there ...
        let mut ended = live_of(&old, 0, false);
        ended.ended = true;
        let live = BTreeMap::from([(old.id, ended.clone())]);
        assert_eq!(plan(Some(&desired(vec![renewed])), &live, 100, Overlap::default()), vec![Action::Stop(old.id, Why::Changed)]);
        // ... and not started again over and over with the very grant that ended it.
        assert!(plan(Some(&desired(vec![old.clone()])), &live, 100, Overlap::default()).is_empty());
        // Another peer key or setting under the same id still replaces it.
        let mut other = old.clone();
        other.settings = vec![("CT_CHANNEL_RELAY_ONLY".into(), "1".into())];
        let live = BTreeMap::from([(old.id, live_of(&old, 0, true))]);
        assert_eq!(plan(Some(&desired(vec![other])), &live, 100, Overlap::default()), vec![Action::Stop(old.id, Why::Changed)]);
    }

    #[test]
    fn nothing_to_do_when_live_matches() {
        let a = spec(1, "a-b", pin(7));
        let d = desired(vec![a.clone()]);
        let live = BTreeMap::from([(a.id, live_of(&a, 0, true))]);
        assert!(plan(Some(&d), &live, 100, Overlap::default()).is_empty());
    }

    #[test]
    fn starts_what_is_missing_and_stops_what_is_gone_stops_first() {
        let a = spec(1, "a-b", pin(7));
        let b = spec(2, "a-c", pin(8));
        let d = desired(vec![b.clone()]);
        let live = BTreeMap::from([(a.id, live_of(&a, 0, true))]);
        let steps = plan(Some(&d), &live, 100, Overlap::default());
        assert_eq!(steps, vec![Action::Stop(a.id, Why::Removed), Action::Start(b.id)]);
    }

    #[test]
    fn no_proof_stops_everything() {
        let a = spec(1, "a-b", pin(7));
        let b = spec(2, "a-c", pin(8));
        let live = BTreeMap::from([(a.id, live_of(&a, 0, true)), (b.id, live_of(&b, 0, true))]);
        let steps = plan(None, &live, 100, Overlap::default());
        assert_eq!(steps.len(), 2);
        assert!(steps.iter().all(|s| matches!(s, Action::Stop(_, Why::NoProof))));
    }

    #[test]
    fn the_same_id_with_other_content_is_stopped_then_started_in_the_next_round() {
        let old = spec(1, "a-b", pin(7));
        let mut new = old.clone();
        new.settings = vec![("CT_CHANNEL_RELAY_ONLY".into(), "1".into())];
        let d = desired(vec![new.clone()]);
        let live = BTreeMap::from([(old.id, live_of(&old, 0, true))]);
        let steps = plan(Some(&d), &live, 100, Overlap::default());
        assert_eq!(steps, vec![Action::Stop(old.id, Why::Changed)]);
        // After the stop took effect:
        assert_eq!(plan(Some(&d), &BTreeMap::new(), 101, Overlap::default()), vec![Action::Start(new.id)]);
    }

    #[test]
    fn a_successor_with_the_same_peer_overlaps_until_it_is_ready() {
        let old = spec(1, "a-b", pin(7));
        let new = spec(2, "a-b", pin(7));
        let d = desired(vec![new.clone()]);
        let mut live = BTreeMap::from([(old.id, live_of(&old, 0, true))]);
        // The old keeps running while the new one is started.
        assert_eq!(plan(Some(&d), &live, 100, Overlap::default()), vec![Action::Start(new.id)]);
        live.insert(new.id, live_of(&new, 100, false));
        assert!(plan(Some(&d), &live, 102, Overlap::default()).is_empty(), "both run while the new one comes up");
        live.insert(new.id, live_of(&new, 100, true));
        assert_eq!(plan(Some(&d), &live, 106, Overlap::default()), vec![Action::Stop(old.id, Why::Replaced)]);
    }

    #[test]
    fn a_successor_that_never_gets_ready_does_not_keep_the_old_one_forever() {
        let old = spec(1, "a-b", pin(7));
        let new = spec(2, "a-b", pin(7));
        let d = desired(vec![new.clone()]);
        let live = BTreeMap::from([(old.id, live_of(&old, 0, true)), (new.id, live_of(&new, 0, false))]);
        let o = Overlap { ready_after: 5, max: 60 };
        assert!(plan(Some(&d), &live, 59, o).is_empty());
        assert_eq!(plan(Some(&d), &live, 61, o), vec![Action::Stop(old.id, Why::OverlapOver)]);
    }

    #[test]
    fn a_changed_peer_key_is_never_overlapped() {
        let old = spec(1, "a-b", pin(7));
        let new = spec(2, "a-b", pin(8));
        let d = desired(vec![new.clone()]);
        let live = BTreeMap::from([(old.id, live_of(&old, 0, true))]);
        let steps = plan(Some(&d), &live, 100, Overlap::default());
        assert_eq!(steps, vec![Action::Stop(old.id, Why::PeerChanged), Action::Start(new.id)]);
    }

    #[test]
    fn planning_is_idempotent_and_never_starts_an_id_that_is_live() {
        let a = spec(1, "a-b", pin(7));
        let d = desired(vec![a.clone()]);
        let live = BTreeMap::from([(a.id, live_of(&a, 0, false))]);
        assert!(plan(Some(&d), &live, 1, Overlap::default()).is_empty());
        let mut changed = a.clone();
        changed.settings.push(("CT_X".into(), "1".into()));
        let d2 = desired(vec![changed]);
        for step in plan(Some(&d2), &live, 1, Overlap::default()) {
            assert!(!matches!(step, Action::Start(id) if id == a.id), "a live id is not started beside itself");
        }
    }
}
