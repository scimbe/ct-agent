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
    log: Vec<Entry>,
}

impl Follower {
    /// First contact: `expected` is the topology id stored at joining; the genesis counts only
    /// if it hashes to it.
    pub fn start(expected: [u8; 32], genesis: &[u8], keys: OwnKeys) -> Result<Self, Refusal> {
        let id = TopologyId(expected);
        let state = ChainState::start(id, genesis).map_err(|_| Refusal::NotThePinnedTopology)?;
        Ok(Follower { id, state, keys, issuer: None, proof_until: 0, slice: None, log: Vec::new() })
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
        // A proof is for exactly one head: the one it was verified against is gone.
        self.proof_until = 0;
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
        if self.removed() || self.proof_until == 0 || self.state.clock(now).is_err() || now >= self.proof_until {
            return None;
        }
        let slice = self.slice.as_ref()?;
        let grant_key = slice.grant_key;
        let mut channels = std::collections::BTreeMap::new();
        for c in &slice.channels {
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
                settings: if c.relay_only { vec![("CT_CHANNEL_RELAY_ONLY".to_string(), "1".to_string())] } else { Vec::new() },
            };
            channels.insert(id, spec);
        }
        Some(Desired { number: self.state.number(), channels })
    }
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}
