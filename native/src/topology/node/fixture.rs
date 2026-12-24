//! A signed world for tests: a real owner, issuer and lease key, a real chain, real sealed
//! slices. Nothing here is faked, so a test that passes has been through the real checks.
#![allow(dead_code, clippy::unwrap_used, clippy::expect_used)]

use std::collections::{BTreeMap, BTreeSet};

use ct_common::ctwrap::hybrid_sig::HybridSigningKey;
use ct_common::ctwrap::mlkem::MlKemKeypair;
use ct_topology::canon::hash_bytes;
use ct_topology::codec::Meta;
use ct_topology::compile::{compile, Instances};
use ct_topology::genesis::{Delegation, Genesis, KeyRole, SignedDelegation};
use ct_topology::lease::{Lease, SignedLease};
use ct_topology::model::*;
use ct_topology::revision::*;
use ct_topology::seal::{self, Context, Kind as SealKind, RecipientPublic, RecipientSecret};
use zeroize::Zeroizing;

use super::lease::{Follower, OwnKeys};
use crate::topology::messages::{self, Slice};

pub const NOW: u64 = 1_000_000;
pub const DAY: u64 = 86_400;
const SECRET: [u8; 32] = [0x5E; 32];

pub fn key(seed: u8) -> HybridSigningKey {
    HybridSigningKey::from_secret_bytes(&[seed; 64])
}

fn n(s: &str) -> Name {
    Name::new(s).unwrap()
}

/// The three secrets of one machine.
#[derive(Clone)]
pub struct Machine {
    pub ed: [u8; 32],
    pub x: [u8; 32],
    pub mlkem: [u8; 64],
}

impl Machine {
    pub fn new(seed: u8) -> Self {
        Machine { ed: [seed; 32], x: [seed.wrapping_add(1); 32], mlkem: [seed.wrapping_add(2); 64] }
    }
    pub fn holder(&self) -> [u8; 32] {
        ed25519_dalek::SigningKey::from_bytes(&self.ed).verifying_key().to_bytes()
    }
    pub fn recipient(&self) -> RecipientSecret {
        RecipientSecret::new(Zeroizing::new(self.x), MlKemKeypair::from_seed(&self.mlkem))
    }
    pub fn public(&self) -> RecipientPublic {
        self.recipient().public().clone()
    }
    pub fn keys(&self) -> OwnKeys {
        OwnKeys { holder: self.holder(), recipient: self.recipient() }
    }
    pub fn noise_public(&self) -> [u8; 32] {
        self.public().x25519
    }
    pub fn mlkem_public(&self) -> Vec<u8> {
        MlKemKeypair::from_seed(&self.mlkem).public().as_bytes().to_vec()
    }
}

/// api#0 is the node under test; api#1 and db#0 are its neighbours.
pub struct World {
    pub genesis: Genesis,
    pub topology: Topology,
    pub inst: Instances,
    pub state: ChainState,
    pub me: Machine,
    pub other: Machine,
    pub db: Machine,
    /// Holders by slot (node name, index), overridable to model a replaced machine.
    pub holders: BTreeMap<(String, u16), [u8; 32]>,
    pub revoked: Vec<[u8; 32]>,
    pub lease_secs: u64,
    pub issued_at: u64,
}

pub fn slot(node: &str, index: u16) -> ct_topology::compile::Slot {
    ct_topology::compile::Slot { node: n(node), index }
}

impl World {
    pub fn new() -> Self {
        Self::with_nonce(9)
    }

    pub fn with_nonce(nonce: u8) -> Self {
        let genesis = Genesis::new(key(1).public().clone(), [nonce; 32]);
        let mut db = Node::single();
        db.services.insert(n("postgres"), Target::new("127.0.0.1", 5432).unwrap());
        let mut api = Node::single();
        api.kind = Kind::Many { max: 5 };
        let topology = Topology {
            name: n("lab"),
            nodes: [(n("db"), db), (n("api"), api)].into_iter().collect(),
            connections: [(
                n("api-db"),
                Connection {
                    shape: Shape::Pair { from: n("api"), to: n("db") },
                    uses: [n("postgres")].into_iter().collect::<BTreeSet<_>>(),
                    path: PathPref::Any,
                },
            )]
            .into_iter()
            .collect(),
        };
        let mut inst = Instances::new();
        inst.insert(n("api"), 2);
        let state = ChainState::start(genesis.id(), &genesis.encode()).unwrap();
        let (me, other, db_m) = (Machine::new(10), Machine::new(20), Machine::new(30));
        let mut holders = BTreeMap::new();
        holders.insert(("api".to_string(), 0), me.holder());
        holders.insert(("api".to_string(), 1), other.holder());
        holders.insert(("db".to_string(), 0), db_m.holder());
        World { genesis, topology, inst, state, me, other, db: db_m, holders, revoked: vec![], lease_secs: DAY, issued_at: NOW }
    }

    pub fn slot_ref(&self, node: &str, index: u16) -> [u8; 32] {
        slot_ref(&self.genesis.id(), &SECRET, &slot(node, index))
    }

    pub fn deleg(&self, role: KeyRole, subject: u8, epoch: u64, not_after: u64) -> SignedDelegation {
        let body = Delegation { meta: Meta::default(), topology: self.genesis.id(), role, key: key(subject).public().clone(), epoch, not_after };
        SignedDelegation::sign(&key(1), body, [3; 32])
    }

    /// The next revision, signed by the issuer, from the current ground-truth state.
    pub fn next_bundle(&mut self) -> Bundle {
        let plan = compile(&self.topology, &self.inst).unwrap();
        let holders = self.holders.clone();
        let admissions = records_for(&plan, &self.genesis.id(), &SECRET, |s| holders[&(s.node.as_str().to_string(), s.index)], NOW + 30 * DAY);
        // A place that gets another key needs the owner's repair, and the old key is revoked.
        let number = self.state.number() + 1;
        let mut repairs = Vec::new();
        let mut revoked: Vec<[u8; 32]> = self.state.revoked().iter().copied().collect();
        revoked.extend(self.revoked.iter().copied());
        for ((node, index), new) in &holders {
            let sr = self.slot_ref(node, *index);
            if let Some(old) = self.state.holders().get(&sr).filter(|o| *o != new) {
                let body = RepairBody { meta: Meta::default(), topology: self.genesis.id(), slot: sr, old_holder: *old, new_holder: *new, number };
                repairs.push(SignedRepair::sign(&key(1), body, [4; 32]));
                if !revoked.contains(old) {
                    revoked.push(*old);
                }
            }
        }
        revoked.sort();
        revoked.dedup();
        let body = RevisionBody {
            meta: Meta::default(),
            topology: self.genesis.id(),
            epoch: 1,
            number,
            prev: *self.state.head(),
            topology_hash: hash_bytes(&self.topology.encode()),
            admissions_hash: admissions_hash(&admissions),
            slices_root: [7; 32],
            providers_hash: [0; 32],
            lease_secs: self.lease_secs,
            revoked,
            issuer: key(2).public().fingerprint(),
            issued_at: self.issued_at,
        };
        let b = Bundle { revision: SignedRevision::sign(&key(2), body, [5; 32]), delegation: self.deleg(KeyRole::Issuer, 2, 1, NOW + 365 * DAY), admissions, repairs };
        self.state = accept(&self.state, &b, self.issued_at).expect("an honest revision is accepted");
        b
    }

    /// A freshness proof for the current head, valid from `issued_at` for `secs`.
    pub fn lease(&self, issued_at: u64, secs: u64) -> (Vec<u8>, Vec<u8>) {
        let body = Lease { meta: Meta::default(), topology: self.genesis.id(), epoch: self.state.epoch(), number: self.state.number(), head: *self.state.head(), issued_at, valid_until: issued_at + secs };
        (SignedLease::sign(&key(4), body, [6; 32]).encode(), self.deleg(KeyRole::Lease, 4, self.state.epoch(), NOW + 365 * DAY).encode())
    }

    /// This node's slice for the current head, sealed by the issuer to `to`.
    pub fn slice_for(&self, to: &Machine, slot_node: &str, slot_index: u16, grant_expires: u64) -> Vec<u8> {
        self.slice_by(2, to, slot_node, slot_index, grant_expires)
    }

    /// As [`Self::slice_for`], authored by the key of `author_seed` (2 is the issuer).
    pub fn slice_by(&self, author_seed: u8, to: &Machine, slot_node: &str, slot_index: u16, grant_expires: u64) -> Vec<u8> {
        let slot = self.slot_ref(slot_node, slot_index);
        let ctx = Context { topology: self.genesis.id().0, kind: SealKind::Slice, object: slot, epoch: self.state.epoch(), serial: self.state.number() };
        let plain = self.slice_plain(slot, grant_expires).encode();
        seal::seal(&key(author_seed), &[to.public()], &ctx, &plain, &mut rand::rngs::OsRng).unwrap()
    }

    pub fn slice_plain(&self, slot: [u8; 32], grant_expires: u64) -> Slice {
        let db_slot = self.slot_ref("db", 0);
        let peer = messages::PeerPin { slot: db_slot, label: "db#0".into(), holder: self.db.holder(), noise: self.db.noise_public(), mlkem: self.db.mlkem_public() };
        Slice {
            meta: Meta::current(),
            topology: self.genesis.id().0,
            slot,
            slot_key: [3; 32],
            label: "api#0".into(),
            epoch: self.state.epoch(),
            number: self.state.number(),
            grant_key: [0x77; 32],
            lease: messages::LeaseUse { delegation: self.deleg(KeyRole::Lease, 4, 1, NOW + 365 * DAY).encode(), lease_secs: self.lease_secs },
            channels: vec![messages::ChannelEntry {
                channel: [0xC1; 32],
                channel_key: [0xC2; 32],
                side: messages::Side::Initiate,
                builders: 1,
                relay_only: false,
                services: vec![],
                peers: vec![peer],
                grant: messages::GrantDelivery { grant: vec![1; messages::GRANT_LEN], expires_at: grant_expires },
            }],
            providers: vec![],
            report: messages::ReportPlan { interval_secs: 60, observers: vec![] },
        }
    }

    pub fn follower(&self) -> Follower {
        Follower::start(self.genesis.id().0, &self.genesis.encode(), self.me.keys()).unwrap()
    }
}

/// A follower that holds revision 1, its proof and its slice at `NOW`.
pub fn running() -> (World, Follower, Vec<Vec<u8>>) {
    let mut w = World::new();
    let b1 = w.next_bundle();
    let mut f = w.follower();
    let raw = vec![b1.encode()];
    f.ingest_chain(&raw, None, NOW).unwrap();
    let (l, d) = w.lease(NOW, DAY);
    f.ingest_lease(&l, &d, None, NOW).unwrap();
    f.ingest_slice(&w.slice_for(&w.me, "api", 0, NOW + 30 * DAY), NOW).unwrap();
    (w, f, raw)
}
