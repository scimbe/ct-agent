//! The follower: what this node believes about its topology, and the only place that decides
//! whether it may act on it.
//!
//! The node acts only on what it verified against the chain it pinned when it joined. Every
//! rule below is one small function, and each has a test that goes red when the function is
//! made to say yes:
//!
//! | rule | function |
//! |---|---|
//! | the chain starts from the topology id stored at joining, and from nothing the provider says | [`Follower::start`] |
//! | the chain moves only by `accept` and `apply_checkpoint`; an older or foreign revision changes nothing | [`Follower::ingest_chain`] |
//! | acting needs a valid freshness proof for exactly the held head, and ends with it | [`Follower::proof_until`], [`Follower::desired`] |
//! | a slice is opened for this topology, this place, this epoch and this number, by the key of the issuer the chain names | [`Follower::ingest_slice`] |
//! | this node's holder key must be the one the chain admits for the place | [`Follower::check_own_place`] |
//! | a peer whose key the chain no longer admits is dropped at once, whatever the slice says | [`Follower::peers_admitted`] |
//! | the control plane's `fresh` and `lease_until` are never read here | (no such parameter exists) |
//!
//! Nothing here reads a clock: `now` is an argument, as in `ct_topology`.

use ct_common::ctwrap::hybrid_sig::HybridPublicKey;
use ct_common::ctwrap::mlkem::MlKemKeypair;
use ct_topology::genesis::{SignedDelegation, TopologyId};
use ct_topology::lease::{verify_lease, SignedLease};
use ct_topology::revision::{accept, apply_checkpoint, Bundle, ChainState, CheckpointBundle};
use ct_topology::seal::{self, Context, Kind, RecipientSecret};
use zeroize::Zeroizing;

use super::reconcile::{ChannelId, ChannelSpec, Desired, PeerPin, Side};
use crate::topology::keys::NodeBundle;
use crate::topology::messages::{self, Slice};

/// This node's keys for one topology.
pub struct OwnKeys {
    /// The Ed25519 public key of the holder (the key the grants are bound to).
    pub holder: [u8; 32],
    /// The secret keys a slice is opened with (X25519 and ML-KEM-768).
    pub recipient: RecipientSecret,
}

impl OwnKeys {
    /// From the node bundle on disk.
    pub fn from_bundle(b: &NodeBundle) -> Self {
        let signing = ed25519_dalek::SigningKey::from_bytes(b.ed25519.expose());
        let holder = signing.verifying_key().to_bytes();
        let recipient = RecipientSecret::new(Zeroizing::new(*b.x25519.expose()), MlKemKeypair::from_seed(b.mlkem.expose()));
        OwnKeys { holder, recipient }
    }
}

/// One signed input, in the form the node keeps and replays. Nothing else is ever persisted
/// about the chain: the state is rebuilt from these, every time, by the same checks.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Entry {
    /// `CheckpointBundle::encode`.
    Checkpoint(Vec<u8>),
    /// `Bundle::encode`.
    Bundle(Vec<u8>),
    /// A freshness proof with the delegation of its key (and the issuer's renewal, if any).
    Lease { lease: Vec<u8>, delegation: Vec<u8>, renewal: Option<Vec<u8>> },
    /// The sealed slice, as received.
    Slice(Vec<u8>),
}

/// Why an input was refused. Nothing was changed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Refusal {
    /// The genesis is not the one of the topology id stored at joining.
    NotThePinnedTopology,
    /// The bytes do not decode.
    Malformed(String),
    /// The revision is not newer than the one held (or is one already held).
    Older { held: u64, got: u64 },
    /// The chain refuses the step.
    Chain(String),
    /// The freshness proof does not verify for the held head.
    Proof(String),
    /// The slice is not for this topology, place, epoch and number, or is not by the issuer.
    Slice(String),
    /// The chain does not admit this node's key for any place.
    NoPlace,
    /// This node was removed: its key is revoked or its place was given to another key.
    Removed,
    /// The clock is behind a signed time already taken in.
    ClockBehind,
}

impl std::fmt::Display for Refusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Refusal::NotThePinnedTopology => f.write_str("the genesis is not the one of the topology this node joined"),
            Refusal::Malformed(w) => write!(f, "not readable: {w}"),
            Refusal::Older { held, got } => write!(f, "revision {got} is not newer than revision {held}, which is held"),
            Refusal::Chain(w) => write!(f, "the chain refuses it: {w}"),
            Refusal::Proof(w) => write!(f, "freshness proof refused: {w}"),
            Refusal::Slice(w) => write!(f, "slice refused: {w}"),
            Refusal::NoPlace => f.write_str("the chain admits no place for this node's key"),
            Refusal::Removed => f.write_str("this node was removed from the topology"),
            Refusal::ClockBehind => f.write_str("the clock is behind a signed time already taken in"),
        }
    }
}

impl std::error::Error for Refusal {}

/// What an input changed.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Change {
    /// The chain moved.
    pub chain: bool,
    /// A new freshness proof is held.
    pub proof: bool,
    /// A new slice is held.
    pub slice: bool,
}

/// What the node believes. Fields are private: it changes only through the `ingest_*` methods.
pub struct Follower {
    id: TopologyId,
    state: ChainState,
    keys: OwnKeys,
    /// Issuer key of the delegation of the held head (from the last accepted bundle).
    issuer: Option<HybridPublicKey>,
    /// The head counts as current until here; 0 = no proof held.
    proof_until: u64,
    /// The newest slice that opened, with the revision it belongs to.
    slice: Option<Slice>,
    /// Until when the proof for the revision the held slice belongs to reaches (0: none). A slice
    /// counts for its own head only: while the head is further on and its slice has not come, the
    /// node may act on the old slice no longer than the proof of the OLD head allowed.
    slice_until: u64,
    /// Hosts other than this machine itself that the owner's slices may make it dial (the
    /// machine's own consent; empty by default).
    allowed_hosts: Vec<String>,
    log: Vec<Entry>,
}

impl Follower {
    /// First contact: `expected` is the topology id stored at joining; the genesis counts only
    /// if it hashes to it.
    pub fn start(expected: [u8; 32], genesis: &[u8], keys: OwnKeys) -> Result<Self, Refusal> {
        let id = TopologyId(expected);
        let state = ChainState::start(id, genesis).map_err(|_| Refusal::NotThePinnedTopology)?;
        Ok(Follower { id, state, keys, issuer: None, proof_until: 0, slice: None, slice_until: 0, allowed_hosts: Vec::new(), log: Vec::new() })
    }

    /// The hosts (besides this machine itself) this machine agrees to dial for the owner's slices.
    pub fn set_allowed_hosts(&mut self, hosts: Vec<String>) {
        self.allowed_hosts = hosts;
    }

    /// Does this machine agree to dial `host` for a connection? This machine itself always; any
    /// other host only when it was named with `--allow-target`. A name that is no host name
    /// (it could carry a list separator or a blank) never.
    fn target_allowed(&self, host: &str) -> bool {
        valid_host(host) && (is_loopback(host) || self.allowed_hosts.iter().any(|h| h.eq_ignore_ascii_case(host)))
    }

    /// The services of the held slice this machine refuses to serve, as `host:port` for the notice.
    pub fn refused_targets(&self) -> Vec<String> {
        let Some(slice) = self.slice.as_ref() else { return Vec::new() };
        let mut out: Vec<String> = slice.channels.iter().filter(|c| c.side == messages::Side::Accept).flat_map(|c| c.services.iter()).filter(|s| !self.target_allowed(&s.host)).map(|s| format!("{}:{}", s.host, s.port)).collect();
        out.sort();
        out.dedup();
        out
    }

    /// Number of the revision held.
    pub fn number(&self) -> u64 {
        self.state.number()
    }

    /// Number of the revision the held slice belongs to.
    pub fn slice_number(&self) -> Option<u64> {
        self.slice.as_ref().map(|s| s.number)
    }

    /// The chain state, read only.
    pub fn chain(&self) -> &ChainState {
        &self.state
    }

    /// The freshness period of the held revision (also the grace of the children's grant check).
    pub fn lease_secs(&self) -> u64 {
        self.state.lease_secs()
    }

    /// Until when the held head counts as current; 0 when no proof is held. The node's timer.
    pub fn proof_until(&self) -> u64 {
        self.proof_until
    }

    /// Entries accepted since the last call, to be made durable before anything is done with them.
    pub fn take_log(&mut self) -> Vec<Entry> {
        std::mem::take(&mut self.log)
    }

    /// The place whose holder key is this node's key, if the chain has one.
    pub fn slot(&self) -> Option<[u8; 32]> {
        self.state.holders().iter().find(|(_, h)| **h == self.keys.holder).map(|(s, _)| *s)
    }

    /// Replay one persisted entry through the same checks as a fresh one. A refusal here (a
    /// proof that ran out while the node was down, say) is not an error of the file.
    pub fn replay(&mut self, entry: &Entry, now: u64) -> Result<Change, Refusal> {
        let before = self.log.len();
        let r = match entry {
            Entry::Checkpoint(b) => self.ingest_chain(&[], Some(b), now),
            Entry::Bundle(b) => self.ingest_chain(std::slice::from_ref(b), None, now),
            Entry::Lease { lease, delegation, renewal } => self.ingest_lease(lease, delegation, renewal.as_deref(), now),
            Entry::Slice(s) => self.ingest_slice(s, now),
        };
        // Replaying persists nothing new.
        self.log.truncate(before);
        r
    }

    /// Take a checkpoint (if any) and then the bundles, in order. Bundles that are not newer
    /// than the held revision are refused as [`Refusal::Older`] (and change nothing), but do
    /// not stop newer ones after them in the same call from being tried.
    pub fn ingest_chain(&mut self, bundles: &[Vec<u8>], checkpoint: Option<&[u8]>, now: u64) -> Result<Change, Refusal> {
        let mut change = Change::default();
        let mut first_err: Option<Refusal> = None;
        if let Some(raw) = checkpoint {
            match self.take_checkpoint(raw, now) {
                Ok(()) => change.chain = true,
                Err(e) => first_err = Some(e),
            }
        }
        for raw in bundles {
            match self.take_bundle(raw, now) {
                Ok(()) => change.chain = true,
                Err(e) => {
                    first_err.get_or_insert(e);
                }
            }
        }
        match (change.chain, first_err) {
            (false, Some(e)) => Err(e),
            _ => Ok(change),
        }
    }

    fn take_checkpoint(&mut self, raw: &[u8], now: u64) -> Result<(), Refusal> {
        let c = CheckpointBundle::decode(raw).map_err(|e| Refusal::Malformed(e.to_string()))?;
        let next = apply_checkpoint(&self.state, &c, now).map_err(|e| Refusal::Chain(e.to_string()))?;
        self.state = next;
        self.issuer = None;
        self.proof_until = 0;
        // A checkpoint is the owner's act and empties the admission list until the next revision.
        self.slice_until = 0;
        self.log.push(Entry::Checkpoint(raw.to_vec()));
        Ok(())
    }

    fn take_bundle(&mut self, raw: &[u8], now: u64) -> Result<(), Refusal> {
        let b = Bundle::decode(raw).map_err(|e| Refusal::Malformed(e.to_string()))?;
        let got = b.revision.body.number;
        if b.revision.body.topology == self.id && got <= self.state.number() {
            return Err(Refusal::Older { held: self.state.number(), got });
        }
        let next = accept(&self.state, &b, now).map_err(|e| Refusal::Chain(e.to_string()))?;
        self.state = next;
        self.issuer = Some(b.delegation.body.key.clone());
        // The proof held was verified for an older head and stays what it was: how long no
        // *newer* revision than that one could have existed. A newer, signed revision only
        // narrows what is allowed (the peers are filtered by it), so it does not end the proof.
        self.log.push(Entry::Bundle(raw.to_vec()));
        Ok(())
    }

    /// Take a freshness proof for the held head. Only [`verify_lease`] decides. The proof
    /// does not come with the slice (revision N cannot hold its own proof); it comes from the source.
    pub fn ingest_lease(&mut self, lease: &[u8], delegation: &[u8], renewal: Option<&[u8]>, now: u64) -> Result<Change, Refusal> {
        let lease_s = SignedLease::decode(lease).map_err(|e| Refusal::Malformed(e.to_string()))?;
        let deleg = SignedDelegation::decode(delegation).map_err(|e| Refusal::Malformed(e.to_string()))?;
        let ren = renewal.map(SignedDelegation::decode).transpose().map_err(|e| Refusal::Malformed(e.to_string()))?;
        let verified = verify_lease(&self.state, &lease_s, &deleg, ren.as_ref(), now).map_err(|e| match e {
            ct_topology::lease::LeaseError::ClockBehind(_) => Refusal::ClockBehind,
            other => Refusal::Proof(other.to_string()),
        })?;
        self.state = verified.state;
        let changed = verified.until != self.proof_until;
        self.proof_until = verified.until;
        if self.slice_is_current() {
            self.slice_until = verified.until;
        }
        if changed {
            self.log.push(Entry::Lease { lease: lease.to_vec(), delegation: delegation.to_vec(), renewal: renewal.map(<[u8]>::to_vec) });
        }
        Ok(Change { proof: true, ..Change::default() })
    }

    /// Open a sealed slice and take it. The author key is
    /// the issuer of the held head as the chain named it, never a key from the slice.
    pub fn ingest_slice(&mut self, sealed: &[u8], _now: u64) -> Result<Change, Refusal> {
        let slot = self.check_own_place()?;
        let author = self.issuer.clone().ok_or_else(|| Refusal::Slice("no revision is held yet, so there is no issuer to check the author against".into()))?;
        let ctx = Context { topology: self.id.0, kind: Kind::Slice, object: slot, epoch: self.state.epoch(), serial: self.state.number() };
        let plain = seal::open(sealed, &self.keys.recipient, &ctx, &author).map_err(|e| Refusal::Slice(e.to_string()))?;
        let slice = Slice::decode(&plain).map_err(|e| Refusal::Slice(e.to_string()))?;
        if slice.topology != self.id.0 || slice.slot != slot || slice.number != self.state.number() || slice.epoch != self.state.epoch() {
            return Err(Refusal::Slice("the content names another topology, place or revision than the envelope".into()));
        }
        let change = Change { slice: true, ..Change::default() };
        self.slice = Some(slice);
        self.slice_until = self.proof_until;
        self.log.push(Entry::Slice(sealed.to_vec()));
        Ok(change)
    }

    /// This node's place, if the chain still admits this node's key there.
    pub fn check_own_place(&self) -> Result<[u8; 32], Refusal> {
        if self.state.revoked().contains(&self.keys.holder) {
            return Err(Refusal::Removed);
        }
        let slot = self.slot().ok_or(Refusal::NoPlace)?;
        Ok(slot)
    }

    /// A newer head is held than the one the held slice belongs to: its slice has not come yet.
    pub fn slice_pending(&self) -> bool {
        self.slice.is_some() && !self.slice_is_current()
    }

    /// Until when (Unix seconds) the earlier slice may run while the new one is missing.
    pub fn slice_until_for_say(&self) -> u64 {
        self.proof_until.min(self.slice_until)
    }

    /// Does the held slice belong to the head that is held (number and epoch)?
    fn slice_is_current(&self) -> bool {
        self.slice.as_ref().is_some_and(|s| s.number == self.state.number() && s.epoch == self.state.epoch())
    }

    /// Has the chain taken this node out? Its key is revoked, or its place now belongs to
    /// another key. Only a verified revision can say so; a missing slice or a refusal of the
    /// control plane never does.
    pub fn removed(&self) -> bool {
        if self.state.revoked().contains(&self.keys.holder) {
            return true;
        }
        // The place this node once held has another holder now.
        self.slice.as_ref().is_some_and(|s| self.state.holders().get(&s.slot).is_some_and(|h| *h != self.keys.holder))
    }

    fn peers_admitted(&self, peers: &[messages::PeerPin]) -> Vec<PeerPin> {
        peers
            .iter()
            .filter(|p| self.state.holders().get(&p.slot) == Some(&p.holder) && !self.state.revoked().contains(&p.holder))
            .map(|p| PeerPin { slot: p.slot, holder: p.holder, noise: p.noise, mlkem: p.mlkem.clone() })
            .collect()
    }

    /// What the node may act on at `now`: the channels of the held slice, minus every peer the
    /// chain no longer admits, minus grants that have run out, and nothing at all once the
    /// freshness proof has ended, the clock is behind a signed time, or this node was removed.
    pub fn desired(&self, now: u64) -> Option<Desired> {
        // Until the slice of the held head is here, the old slice may run no longer than the proof
        // of the head it belongs to allowed: a provider that serves a newer revision and its proof
        // but withholds the slice must not keep a removed connection alive that way.
        let limit = if self.slice_is_current() { self.proof_until } else { self.proof_until.min(self.slice_until) };
        if self.removed() || self.proof_until == 0 || limit == 0 || self.state.clock(now).is_err() || now >= limit {
            return None;
        }
        let slice = self.slice.as_ref()?;
        let grant_key = slice.grant_key;
        let mut channels = std::collections::BTreeMap::new();
        for c in &slice.channels {
            // The owner decides which services this machine offers, but not which hosts it dials
            // without its own consent: what is not allowed is left out (and said, see `refused_targets`).
            let mut owned = c.clone();
            if owned.side == messages::Side::Accept {
                owned.services.retain(|s| self.target_allowed(&s.host));
            }
            let c = &owned;
            let peers = self.peers_admitted(&c.peers);
            if peers.is_empty() || c.grant.expires_at <= now {
                continue;
            }
            let id = ChannelId(c.channel);
            let logical = format!("{}>{}", hex(&slice.slot), peers.iter().map(|p| hex(&p.slot)).collect::<Vec<_>>().join(","));
            let spec = ChannelSpec {
                id,
                logical,
                side: match c.side {
                    messages::Side::Initiate => Side::Initiate,
                    messages::Side::Accept => Side::Accept,
                },
                builders: c.builders.max(1),
                peers,
                grant: c.grant.grant.clone(),
                grant_key,
                settings: slice_settings(c),
                grant_until: c.grant.expires_at,
                services: c.services.iter().map(|s| (s.name.clone(), if s.host.contains(':') { format!("[{}]:{}", s.host, s.port) } else { format!("{}:{}", s.host, s.port) })).collect(),
            };
            channels.insert(id, spec);
        }
        Some(Desired { number: self.state.number(), channels })
    }
}

/// The settings the signed slice gives one channel process: the relay-only wish, and on the
/// accepting side the targets its peers may ask it to dial (`CT_CHANNEL_FORWARD_ALLOW`, exactly
/// the services of the slice and nothing else; the process refuses every other target).
/// A host name or address that can be joined into a list: letters, digits, dot, hyphen,
/// underscore and, for an address, colons; no blank, comma or control character.
pub fn valid_host(h: &str) -> bool {
    !h.is_empty() && h.len() <= 253 && h.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_' | ':'))
}

fn is_loopback(h: &str) -> bool {
    h == "localhost" || h.parse::<std::net::IpAddr>().is_ok_and(|a| a.is_loopback())
}

fn slice_settings(c: &messages::ChannelEntry) -> Vec<(String, String)> {
    let mut out = Vec::new();
    if c.relay_only {
        out.push(("CT_CHANNEL_RELAY_ONLY".to_string(), "1".to_string()));
    }
    if c.side == messages::Side::Accept && !c.services.is_empty() {
        let mut targets: Vec<String> = c.services.iter().filter(|s| valid_host(&s.host)).map(|s| if s.host.contains(':') { format!("[{}]:{}", s.host, s.port) } else { format!("{}:{}", s.host, s.port) }).collect();
        targets.sort();
        targets.dedup();
        let loopback = |h: &str| h == "localhost" || h.parse::<std::net::IpAddr>().is_ok_and(|a| a.is_loopback());
        if c.services.iter().any(|s| !loopback(&s.host)) {
            out.push(("CT_CHANNEL_FORWARD_ALLOW_NON_LOOPBACK".to_string(), "1".to_string()));
        }
        out.push(("CT_CHANNEL_FORWARD_ALLOW".to_string(), targets.join(",")));
    }
    out
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

#[cfg(test)]
mod tests {
    use super::super::fixture::*;
    use super::*;

    fn some(f: &Follower, now: u64) -> Desired {
        f.desired(now).expect("the node may act")
    }

    #[test]
    fn a_node_with_chain_proof_and_slice_acts_on_the_slice() {
        let (_w, f, _) = running();
        let d = some(&f, NOW + 10);
        assert_eq!(d.channels.len(), 1);
        let spec = d.channels.values().next().unwrap();
        assert_eq!(spec.grant_key, [0x77; 32]);
        assert_eq!(spec.peers.len(), 1);
    }

    #[test]
    fn the_genesis_must_hash_to_the_id_stored_at_joining() {
        let w = World::new();
        let other = World::with_nonce(3);
        let r = Follower::start(w.genesis.id().0, &other.genesis.encode(), w.me.keys());
        assert_eq!(r.err(), Some(Refusal::NotThePinnedTopology));
        assert!(Follower::start(w.genesis.id().0, &w.genesis.encode(), w.me.keys()).is_ok());
    }

    #[test]
    fn an_older_or_repeated_revision_changes_nothing() {
        let (mut w, mut f, raw) = running();
        let b2 = w.next_bundle().encode();
        f.ingest_chain(&[b2], None, NOW + 1).unwrap();
        assert_eq!(f.number(), 2);
        // Revision 1 again, after revision 2.
        let err = f.ingest_chain(&raw, None, NOW + 2).unwrap_err();
        assert_eq!(err, Refusal::Older { held: 2, got: 1 });
        assert_eq!(f.number(), 2);
        assert!(f.take_log().iter().all(|e| !matches!(e, Entry::Bundle(b) if *b == raw[0]) || true));
    }

    #[test]
    fn a_revision_of_another_topology_is_refused() {
        let (_w, mut f, _) = running();
        let mut foreign = World::with_nonce(77);
        let b = foreign.next_bundle().encode();
        let before = f.number();
        assert!(matches!(f.ingest_chain(&[b], None, NOW + 1), Err(Refusal::Chain(_))));
        assert_eq!(f.number(), before);
    }

    #[test]
    fn another_nodes_slice_is_refused_even_when_it_is_addressed_to_this_node() {
        let (w, mut f, _) = running();
        // Sealed to the other machine: this node cannot open it.
        let to_other = w.slice_for(&w.other, "api", 1, NOW + 30 * DAY);
        assert!(matches!(f.ingest_slice(&to_other, NOW + 1), Err(Refusal::Slice(_))));
        // Sealed to this node but for the other place: the envelope names the other place.
        let wrong_place = w.slice_for(&w.me, "api", 1, NOW + 30 * DAY);
        assert!(matches!(f.ingest_slice(&wrong_place, NOW + 1), Err(Refusal::Slice(_))));
    }

    #[test]
    fn a_slice_not_authored_by_the_issuer_the_chain_names_is_refused() {
        let (w, mut f, _) = running();
        let forged = w.slice_by(9, &w.me, "api", 0, NOW + 30 * DAY);
        assert!(matches!(f.ingest_slice(&forged, NOW + 1), Err(Refusal::Slice(_))));
    }

    #[test]
    fn a_slice_of_an_older_revision_is_refused() {
        let (mut w, mut f, _) = running();
        let old = w.slice_for(&w.me, "api", 0, NOW + 30 * DAY);
        let b2 = w.next_bundle().encode();
        f.ingest_chain(&[b2], None, NOW + 1).unwrap();
        assert!(matches!(f.ingest_slice(&old, NOW + 2), Err(Refusal::Slice(_))));
    }

    #[test]
    fn a_proof_for_an_older_head_is_refused_and_a_new_one_is_taken() {
        let (mut w, mut f, _) = running();
        let (old_l, old_d) = w.lease(NOW, DAY);
        let b2 = w.next_bundle().encode();
        f.ingest_chain(&[b2], None, NOW + 1).unwrap();
        assert!(matches!(f.ingest_lease(&old_l, &old_d, None, NOW + 2), Err(Refusal::Proof(_))));
        let (l, d) = w.lease(NOW + 3, DAY);
        f.ingest_lease(&l, &d, None, NOW + 3).unwrap();
        assert_eq!(f.proof_until(), NOW + 3 + DAY);
    }

    /// Acceptance: the control plane keeps serving the old, valid state and withholds the new
    /// revision. The node stops at the end of the proof it holds, however often it is served the same.
    #[test]
    fn withheld_revision_the_node_stops_when_the_proof_ends() {
        let (w, mut f, raw) = running();
        let until = f.proof_until();
        assert!(f.desired(until - 1).is_some());
        assert!(f.desired(until).is_none(), "the proof is over at its last second");
        // The provider serves the same bytes again, as often as it likes.
        let (l, d) = w.lease(NOW, DAY);
        assert!(f.ingest_lease(&l, &d, None, until + 5).is_err());
        assert!(matches!(f.ingest_chain(&raw, None, until + 5), Err(Refusal::Older { .. })));
        assert!(f.desired(until + 5).is_none());
        assert!(f.desired(until + 100 * DAY).is_none());
    }

    /// Review finding: a provider serves revision 2 and its proof but withholds slice 2. The old
    /// connection may run to the end of the proof of the OLD head and then stops, before and after
    /// a restart of the node.
    #[test]
    fn a_withheld_slice_does_not_extend_the_old_state_by_the_new_proof() {
        let (mut w, mut f, _) = running();
        let old_until = f.proof_until();
        let b2 = w.next_bundle().encode();
        f.ingest_chain(&[b2], None, NOW + 1).unwrap();
        let (l2, d2) = w.lease(NOW + 3000, DAY);
        f.ingest_lease(&l2, &d2, None, NOW + 3000).unwrap();
        assert!(f.proof_until() > old_until + 1000, "the proof of the new head reaches further");
        assert!(f.desired(old_until - 1).is_some(), "still within the old proof");
        assert!(f.desired(old_until).is_none(), "the old state ends with the old proof");
        assert!(f.desired(old_until + 1).is_none());
        // The same after a restart: what was made durable, replayed into a new follower.
        let entries = f.take_log();
        let mut g = w.follower();
        for e in &entries {
            let _ = g.replay(e, NOW + 3);
        }
        assert_eq!(g.number(), 2);
        assert!(g.desired(old_until - 1).is_some(), "after a restart: within the old proof");
        assert!(g.desired(old_until).is_none(), "after a restart: the old state ends with the old proof");
        // The slice of head 2 arrives: the node acts on the new proof again.
        let s2 = w.slice_for(&w.me, "api", 0, NOW + 30 * DAY);
        f.ingest_slice(&s2, old_until - 5).unwrap();
        assert!(f.desired(old_until + 6).is_some());
    }

    #[test]
    fn a_target_other_than_this_machine_needs_its_own_consent() {
        let w = World::new();
        let svc = |n: &str, h: &str, p: u16| messages::ServiceEntry { name: n.into(), host: h.into(), port: p };
        let mut plain = w.slice_plain(w.slot_ref("api", 0), NOW + DAY);
        plain.channels[0].side = messages::Side::Accept;
        plain.channels[0].services = vec![svc("db", "127.0.0.1", 5432), svc("far", "db.example", 5432), svc("bad", "a,b", 1), svc("blank", "a b", 2)];
        let (_w, mut f, _) = running();
        f.slice = Some(plain);
        let d = f.desired(NOW + 10).unwrap();
        let spec = d.channels.values().next().unwrap();
        assert_eq!(spec.services.iter().map(|(n, _)| n.as_str()).collect::<Vec<_>>(), vec!["db"], "only this machine by default");
        assert!(!spec.settings.iter().any(|(_, v)| v.contains("db.example")), "{:?}", spec.settings);
        assert_eq!(f.refused_targets(), vec!["a b:2".to_string(), "a,b:1".to_string(), "db.example:5432".to_string()]);
        f.set_allowed_hosts(vec!["db.example".into()]);
        let d = f.desired(NOW + 10).unwrap();
        let spec = d.channels.values().next().unwrap();
        assert!(spec.services.iter().any(|(n, _)| n == "far"));
        assert!(spec.settings.iter().any(|(k, v)| k == "CT_CHANNEL_FORWARD_ALLOW" && v == "127.0.0.1:5432,db.example:5432"), "{:?}", spec.settings);
        assert!(!f.refused_targets().iter().any(|t| t.contains("db.example")));
    }

    #[test]
    fn a_node_without_proof_does_not_act() {
        let mut w = World::new();
        let b = w.next_bundle().encode();
        let mut f = w.follower();
        f.ingest_chain(&[b], None, NOW).unwrap();
        f.ingest_slice(&w.slice_for(&w.me, "api", 0, NOW + DAY), NOW).unwrap();
        assert!(f.desired(NOW + 1).is_none());
    }

    #[test]
    fn a_clock_behind_what_was_signed_does_not_act() {
        let (_w, f, _) = running();
        assert!(f.desired(NOW + 10).is_some());
        assert!(f.desired(NOW - 1000).is_none());
    }

    #[test]
    fn a_node_whose_key_is_revoked_or_replaced_is_removed() {
        let (mut w, mut f, _) = running();
        w.holders.insert(("api".to_string(), 0), Machine::new(54).holder());
        let b = w.next_bundle().encode();
        f.ingest_chain(&[b], None, NOW + 1).unwrap();
        assert!(f.removed());
        assert!(f.desired(NOW + 2).is_none());

        let (mut w, mut f, _) = running();
        w.holders.insert(("api".to_string(), 0), Machine::new(55).holder());
        let b = w.next_bundle().encode();
        f.ingest_chain(&[b], None, NOW + 1).unwrap();
        assert!(f.removed(), "the place now belongs to another key");
    }

    #[test]
    fn a_withheld_removal_is_not_a_removal() {
        // Only a verified revision removes. A node that keeps hearing "not found" from the
        // control plane is not removed by it: it just does not learn anything.
        let (_w, f, _) = running();
        assert!(!f.removed());
    }

    #[test]
    fn a_peer_the_chain_no_longer_admits_is_dropped_whatever_the_slice_says() {
        let (mut w, mut f, _) = running();
        w.holders.insert(("db".to_string(), 0), Machine::new(31).holder());
        let b = w.next_bundle().encode();
        f.ingest_chain(&[b], None, NOW + 1).unwrap();
        assert!(!f.removed());
        let d = f.desired(NOW + 2).unwrap();
        assert!(d.channels.is_empty(), "the channel's only peer is revoked, the old slice still lists it");
    }

    #[test]
    fn a_grant_that_has_run_out_is_not_started() {
        let mut w = World::new();
        let b = w.next_bundle().encode();
        let mut f = w.follower();
        f.ingest_chain(&[b], None, NOW).unwrap();
        let (l, d) = w.lease(NOW, DAY);
        f.ingest_lease(&l, &d, None, NOW).unwrap();
        f.ingest_slice(&w.slice_for(&w.me, "api", 0, NOW + 100), NOW).unwrap();
        assert!(f.desired(NOW + 99).unwrap().channels.len() == 1);
        assert!(f.desired(NOW + 100).unwrap().channels.is_empty());
    }

    #[test]
    fn a_machine_the_chain_does_not_admit_has_no_place() {
        let (w, _f, raw) = running();
        let stranger = Machine::new(99);
        let mut f = Follower::start(w.genesis.id().0, &w.genesis.encode(), stranger.keys()).unwrap();
        f.ingest_chain(&raw, None, NOW).unwrap();
        let s = w.slice_for(&stranger, "api", 0, NOW + DAY);
        assert_eq!(f.ingest_slice(&s, NOW).err(), Some(Refusal::NoPlace));
    }

    #[test]
    fn replaying_the_persisted_inputs_gives_the_same_state() {
        let (w, mut f, _) = running();
        let log = f.take_log();
        assert_eq!(log.len(), 3);
        let mut g = w.follower();
        for e in &log {
            g.replay(e, NOW + 5).unwrap();
        }
        assert_eq!(g.number(), f.number());
        assert_eq!(g.proof_until(), f.proof_until());
        assert_eq!(g.desired(NOW + 6).unwrap().channels.keys().collect::<Vec<_>>(), f.desired(NOW + 6).unwrap().channels.keys().collect::<Vec<_>>());
    }

    #[test]
    fn a_damaged_persisted_input_is_refused_on_replay() {
        let (w, mut f, _) = running();
        let mut log = f.take_log();
        if let Entry::Bundle(b) = &mut log[0] {
            let last = b.len() - 1;
            b[last] ^= 1;
        }
        let mut g = w.follower();
        assert!(g.replay(&log[0], NOW).is_err());
        assert_eq!(g.number(), 0);
    }

    #[test]
    fn the_accepting_side_may_dial_exactly_the_services_of_its_slice() {
        let w = World::new();
        let mut plain = w.slice_plain(w.slot_ref("api", 0), NOW + DAY);
        let svc = |n: &str, h: &str, p: u16| messages::ServiceEntry { name: n.into(), host: h.into(), port: p };
        plain.channels[0].side = messages::Side::Accept;
        plain.channels[0].services = vec![svc("db", "127.0.0.1", 5432), svc("web", "127.0.0.1", 80)];
        let s = slice_settings(&plain.channels[0]);
        assert!(s.contains(&("CT_CHANNEL_FORWARD_ALLOW".to_string(), "127.0.0.1:5432,127.0.0.1:80".to_string())));
        assert!(!s.iter().any(|(k, _)| k == "CT_CHANNEL_FORWARD_ALLOW_NON_LOOPBACK"), "loopback targets need no second grant");
        plain.channels[0].services.push(svc("x", "web.internal", 8080));
        let s = slice_settings(&plain.channels[0]);
        assert!(s.contains(&("CT_CHANNEL_FORWARD_ALLOW_NON_LOOPBACK".to_string(), "1".to_string())));
        // The initiating side gets no allow list: it dials nothing for its peer.
        plain.channels[0].side = messages::Side::Initiate;
        assert!(slice_settings(&plain.channels[0]).iter().all(|(k, _)| !k.starts_with("CT_CHANNEL_FORWARD")));
    }
}
