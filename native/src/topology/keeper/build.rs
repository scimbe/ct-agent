//! From a plan to a signed revision: pure of the network, and checked against the chain before
//! anything is stored.
//!
//! The order matters for crash safety (ADR-0029 D17): the slices are sealed first (sealing draws
//! fresh randomness, so sealing again would change `slices_root` and with it the body), then the
//! body is signed, then the whole is verified like a reader would verify it. The caller stores
//! the result before a single byte goes out.

use std::collections::{BTreeMap, BTreeSet};

use ct_common::channel::{ChannelGrant, ChannelId, Direction, Rights, SignedChannelGrant};
use ct_common::ctwrap::hybrid_sig::{HybridPublicKey, HybridSigningKey};
use ct_common::ctwrap::mlkem::MlKemPublicKey;
use ct_common::hex::{decode, decode_32, encode};
use ct_topology::canon::hash_bytes;
use ct_topology::codec::Meta;
use ct_topology::compile::{compile, full_instances, Role, Slot as TSlot};
use ct_topology::file::parse_json;
use ct_topology::genesis::{SignedDelegation, TopologyId};
use ct_topology::model::{Name, PathPref};
use ct_topology::revision::{
    accept, admissions_hash, apply_checkpoint_with, channel_key, channel_ref, check_content, slices_root, slot_key, slot_ref, AdmissionRecord, Bundle, CheckpointBundle,
    ChainState, RepairBody, RevisionBody, SignedRepair, SignedRevision,
};
use ct_topology::seal::{seal, Context, Kind, RecipientPublic};
use ed25519_dalek::{Signer, SigningKey};
use rand::rngs::OsRng;
use rand::RngCore;

use super::state::{PlanData, Pending, Slot, State};
use crate::topology::messages::{ChannelEntry, GrantDelivery, LeaseUse, PeerPin, ReportPlan, ServiceEntry, Side, Slice};

#[derive(Debug)]
pub struct BuildError(pub String);

impl std::fmt::Display for BuildError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for BuildError {}

fn err<T>(m: impl Into<String>) -> Result<T, BuildError> {
    Err(BuildError(m.into()))
}

pub fn topology_id(s: &State) -> Result<TopologyId, BuildError> {
    decode_32(&s.topology).map(TopologyId).ok_or_else(|| BuildError("the stored topology id is damaged".into()))
}

pub fn secret_of(s: &State) -> Result<[u8; 32], BuildError> {
    decode_32(&s.naming_secret).ok_or_else(|| BuildError("the stored naming secret is damaged".into()))
}

/// The chain as the keeper itself signed it: genesis, the checkpoint if any, every bundle.
pub fn chain_state(s: &State, now: u64) -> Result<ChainState, BuildError> {
    let id = topology_id(s)?;
    let genesis = decode(&s.genesis).ok_or_else(|| BuildError("the stored genesis is damaged".into()))?;
    let mut st = ChainState::start(id, &genesis).map_err(|e| BuildError(format!("genesis: {e}")))?;
    if let Some(c) = &s.checkpoint {
        let cb = CheckpointBundle::decode(&decode(c).ok_or_else(|| BuildError("stored checkpoint is not hex".into()))?).map_err(|e| BuildError(format!("stored checkpoint: {e}")))?;
        st = apply_checkpoint_with(&st, &cb, now, u64::MAX).map_err(|e| BuildError(format!("stored checkpoint: {e}")))?;
    }
    for (i, b) in s.bundles.iter().enumerate() {
        let b = Bundle::decode(&decode(b).ok_or_else(|| BuildError("stored bundle is not hex".into()))?).map_err(|e| BuildError(format!("stored bundle {i}: {e}")))?;
        st = accept(&st, &b, now).map_err(|e| BuildError(format!("stored bundle {i}: {e}")))?;
    }
    Ok(st)
}

pub fn tslot(s: &Slot) -> Result<TSlot, BuildError> {
    Ok(TSlot { node: Name::new(&s.node).map_err(|e| BuildError(e.to_string()))?, index: s.index })
}

fn role_byte(r: Role) -> u8 {
    match r {
        Role::Initiate => 1,
        Role::Accept => 2,
    }
}

/// The admission lines of a plan, in canonical order, for the machines that fill places.
pub fn records(s: &State, plan: &PlanData, now: u64) -> Result<(Vec<AdmissionRecord>, ct_topology::model::Topology), BuildError> {
    let id = topology_id(s)?;
    let secret = secret_of(s)?;
    let t = parse_json(&plan.topology_json).map_err(|e| BuildError(format!("topology: {e}")))?;
    let cplan = compile(&t, &full_instances(&t)).map_err(|e| BuildError(e.to_string()))?;
    let mut held: BTreeMap<TSlot, [u8; 32]> = BTreeMap::new();
    for sl in &plan.slots {
        let h = decode_32(&sl.holder).ok_or_else(|| BuildError("a holder key is not 32 bytes of hex".into()))?;
        held.insert(tslot(sl)?, h);
    }
    let revoked: BTreeSet<[u8; 32]> = plan.revoked.iter().filter_map(|r| decode_32(r)).collect();
    let mut v = Vec::new();
    for a in cplan.admissions() {
        if let Some(h) = held.get(&a.member) {
            if revoked.contains(h) {
                continue;
            }
            v.push(AdmissionRecord {
                channel: channel_ref(&id, &secret, &a.channel),
                member: slot_ref(&id, &secret, &a.member),
                role: a.role,
                holder: *h,
                expires: now + plan.admission_secs,
            });
        }
    }
    v.sort_by_key(|r| (r.channel, r.member, role_byte(r.role)));
    Ok((v, t))
}

fn signed_grant(grant: &SigningKey, channel: [u8; 32], holder: [u8; 32], dir: Direction, expires_at: u64) -> Vec<u8> {
    let g = ChannelGrant { channel: ChannelId(channel), holder, direction: dir, rights: Rights::ReadWrite, delegable: false, expires_at };
    let signature = grant.sign(&g.signing_bytes()).to_bytes();
    SignedChannelGrant { grant: g, signature }.encode()
}

fn label_of(s: &Slot) -> String {
    format!("{}#{}", s.node, s.index)
}

pub struct Keys<'a> {
    pub issuer: &'a HybridSigningKey,
    pub grant: &'a SigningKey,
    pub owner: Option<&'a HybridSigningKey>,
}

/// Build, sign and verify one revision. `number` and `prev` are the keeper's own record.
pub fn build(s: &State, keys: &Keys, plan: &PlanData, now: u64) -> Result<Pending, BuildError> {
    let id = topology_id(s)?;
    let secret = secret_of(s)?;
    let number = s.number + 1;
    let prev = if s.number == 0 { [0u8; 32] } else { decode_32(&s.head).ok_or_else(|| BuildError("the stored head is damaged".into()))? };
    let (recs, t) = records(s, plan, now)?;
    let cplan = compile(&t, &full_instances(&t)).map_err(|e| BuildError(e.to_string()))?;
    let delegation = SignedDelegation::decode(&decode(&s.issuer_delegation).ok_or_else(|| BuildError("issuer delegation is damaged".into()))?).map_err(|e| BuildError(e.to_string()))?;
    let lease_delegation = decode(&s.lease_delegation).ok_or_else(|| BuildError("lease delegation is damaged".into()))?;
    if delegation.body.key.fingerprint() != keys.issuer.public().fingerprint() {
        return err("the issuer key on disk is not the one the delegation names");
    }
    let grant_pub = keys.grant.verifying_key().to_bytes();

    // Who holds which place, from the plan (revoked keys never get a line).
    let mut by_slot: BTreeMap<TSlot, &Slot> = BTreeMap::new();
    for sl in &plan.slots {
        by_slot.insert(tslot(sl)?, sl);
    }
    let revoked: BTreeSet<[u8; 32]> = plan.revoked.iter().filter_map(|r| decode_32(r)).collect();
    let live = |sl: &&Slot| decode_32(&sl.holder).is_some_and(|h| !revoked.contains(&h));

    // Slices: one per machine that has a line, sealed to its own keys.
    let mut slices: Vec<([u8; 32], Vec<u8>)> = Vec::new();
    let member_slots: BTreeSet<[u8; 32]> = recs.iter().map(|r| r.member).collect();
    for (ts, sl) in &by_slot {
        let sref = slot_ref(&id, &secret, ts);
        if !member_slots.contains(&sref) || !live(sl) {
            continue;
        }
        let holder = decode_32(&sl.holder).ok_or_else(|| BuildError("a holder key is damaged".into()))?;
        let mut channels: Vec<ChannelEntry> = Vec::new();
        for ch in &cplan.channels {
            let side = if &ch.key.acceptor == ts {
                Side::Accept
            } else if ch.initiators.contains(ts) {
                Side::Initiate
            } else {
                continue;
            };
            let cref = channel_ref(&id, &secret, &ch.key);
            let expires = now + plan.admission_secs;
            let peers_of: Vec<&TSlot> = match side {
                Side::Accept => ch.initiators.iter().collect(),
                Side::Initiate => vec![&ch.key.acceptor],
            };
            let mut peers: Vec<PeerPin> = Vec::new();
            for p in peers_of {
                if let Some(ps) = by_slot.get(p).filter(|x| live(x)) {
                    peers.push(PeerPin {
                        slot: slot_ref(&id, &secret, p),
                        label: label_of(ps),
                        holder: decode_32(&ps.holder).ok_or_else(|| BuildError("a holder key is damaged".into()))?,
                        noise: decode_32(&ps.noise).ok_or_else(|| BuildError("a noise key is damaged".into()))?,
                        mlkem: decode(&ps.mlkem).ok_or_else(|| BuildError("an ML-KEM key is damaged".into()))?,
                    });
                }
            }
            peers.sort_by_key(|p| p.slot);
            channels.push(ChannelEntry {
                channel: cref,
                channel_key: channel_key(&id, &secret, &ch.key),
                side,
                builders: if side == Side::Accept { ch.builders.max(1) } else { 1 },
                relay_only: ch.path == PathPref::RelayOnly,
                services: ch.services.iter().map(|(n, tg)| ServiceEntry { name: n.as_str().to_string(), host: tg.host.clone(), port: tg.port }).collect(),
                peers,
                grant: GrantDelivery {
                    grant: signed_grant(keys.grant, cref, holder, if side == Side::Accept { Direction::Accept } else { Direction::Initiate }, expires),
                    expires_at: expires,
                },
            });
        }
        channels.sort_by_key(|c| c.channel);
        let slice = Slice {
            meta: Meta::current(),
            topology: id.0,
            slot: sref,
            slot_key: slot_key(&id, &secret, ts),
            label: label_of(sl),
            epoch: s.epoch,
            number,
            grant_key: grant_pub,
            lease: LeaseUse { delegation: lease_delegation.clone(), lease_secs: plan.lease_secs },
            channels,
            providers: vec![],
            report: ReportPlan { interval_secs: 0, observers: vec![] },
        };
        let to = RecipientPublic {
            x25519: decode_32(&sl.noise).ok_or_else(|| BuildError("a noise key is damaged".into()))?,
            mlkem: MlKemPublicKey::from_bytes(&decode(&sl.mlkem).ok_or_else(|| BuildError("an ML-KEM key is damaged".into()))?).map_err(|e| BuildError(format!("ML-KEM key: {e:?}")))?,
        };
        let ctx = Context { topology: id.0, kind: Kind::Slice, object: sref, epoch: s.epoch, serial: number };
        let sealed = seal(keys.issuer, &[to], &ctx, &slice.encode(), &mut OsRng).map_err(|e| BuildError(format!("sealing the slice of {}: {e:?}", label_of(sl))))?;
        slices.push((sref, sealed));
    }
    let root = slices_root(&slices).map_err(|e| BuildError(format!("a place twice: {e:?}")))?;

    let mut revoked_list: Vec<[u8; 32]> = revoked.iter().copied().collect();
    revoked_list.sort();
    let body = RevisionBody {
        meta: Meta::current(),
        topology: id,
        epoch: s.epoch,
        number,
        prev,
        topology_hash: hash_bytes(&t.encode()),
        admissions_hash: admissions_hash(&recs),
        slices_root: root,
        providers_hash: [0u8; 32],
        lease_secs: plan.lease_secs,
        revoked: revoked_list,
        issuer: keys.issuer.public().fingerprint(),
        issued_at: now.max(s.last_issued),
    };
    let mut rnd = [0u8; 32];
    OsRng.fill_bytes(&mut rnd);
    let revision = SignedRevision::sign(keys.issuer, body.clone(), rnd);

    // Repairs: the owner moves a place to a new holder; the old key is revoked in this revision.
    let mut repairs: Vec<SignedRepair> = Vec::new();
    for r in &plan.repairs {
        let owner = keys.owner.ok_or_else(|| BuildError("a rebind needs the owner key (an offline step)".into()))?;
        let ts = TSlot { node: Name::new(&r.node).map_err(|e| BuildError(e.to_string()))?, index: r.index };
        let mut rnd = [0u8; 32];
        OsRng.fill_bytes(&mut rnd);
        repairs.push(SignedRepair::sign(
            owner,
            RepairBody {
                meta: Meta::current(),
                topology: id,
                slot: slot_ref(&id, &secret, &ts),
                old_holder: decode_32(&r.old_holder).ok_or_else(|| BuildError("old holder".into()))?,
                new_holder: decode_32(&r.new_holder).ok_or_else(|| BuildError("new holder".into()))?,
                number,
            },
            rnd,
        ));
    }
    let bundle = Bundle { revision, delegation, admissions: recs.clone(), repairs };

    // Verify what was just made the way a reader would, before anything is stored.
    let st = chain_state(s, now)?;
    accept(&st, &bundle, now).map_err(|e| BuildError(format!("the new revision does not pass the chain check: {e}")))?;
    check_content(&body, &t.encode(), &full_instances(&t), &recs, &secret).map_err(|e| BuildError(format!("the new revision does not pass the content check: {e}")))?;

    let proofs: Vec<(String, String)> = {
        let mut seen = BTreeSet::new();
        let mut v = Vec::new();
        for ch in &cplan.channels {
            let cref = channel_ref(&id, &secret, &ch.key);
            if recs.iter().any(|r| r.channel == cref) && seen.insert(cref) {
                v.push((encode(&cref), encode(&channel_key(&id, &secret, &ch.key))));
            }
        }
        v
    };
    Ok(Pending {
        number,
        epoch: s.epoch,
        head: encode(&bundle.revision.head_hash()),
        bundle: encode(&bundle.encode()),
        slices: slices.iter().map(|(r, b)| (encode(r), encode(b))).collect(),
        proofs,
        grant_key: encode(&grant_pub),
        plan: plan.clone(),
        issued_at: body.issued_at,
        sent: false,
    })
}

pub fn author_of(hex: &str) -> Option<HybridPublicKey> {
    HybridPublicKey::decode(&decode(hex)?).ok()
}
