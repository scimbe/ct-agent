//! The keeper's operations. Each takes the lock of its scope, loads the state, and ends by
//! saving it; every step that signs follows the same order (ADR-0029 D17):
//!
//! 1. the plan is stored (what a person looks at),
//! 2. the revision is built, checked like a reader checks it, and stored as `pending`
//!    (**together with the sealed slices**, which cannot be sealed again to the same bytes),
//! 3. only then does a byte leave the machine: staging, the revision, the freshness proof,
//! 4. the state records the revision as the head and clears `pending`.
//!
//! A crash anywhere leaves `pending` or the head: the same command sends the stored bytes again
//! or notices that the provider holds them. No path signs a second revision under one number:
//! the numbers ever signed are in `signed`, and a number whose `pending` is cleared without the
//! head moving cannot happen.

use std::path::{Path, PathBuf};

use ct_common::ctwrap::hybrid_sig::HybridSigningKey;
use ct_common::ctwrap::mlkem::MlKemKeypair;
use ct_common::hex::{decode, decode_32, encode};
use ct_topology::codec::Meta;
use ct_topology::genesis::{Delegation, Genesis, KeyRole, SignedDelegation};
use ct_topology::lease::{verify_lease, Lease, SignedLease};
use ct_topology::revision::{Bundle, CheckpointBody, CheckpointBundle, CheckpointSigner};
use ct_topology::seal::{open, unverified_header, Context, Kind, RecipientSecret};
use ed25519_dalek::SigningKey;
use rand::rngs::OsRng;
use rand::RngCore;
use zeroize::Zeroizing;

use super::build::{self, chain_state, topology_id, Keys};
use super::diff::{difference, old_lines, plan_digest, render, signed_matches_shown, Difference};
use super::provider::{PErr, Provider};
use super::state::{key_of, now_secs, take_lock, Awaiting, Code, Hist, Pending, PlanData, PlanKind, Refused, Repair, Slot, State, StateError, StoredPlan};
use crate::topology::keys::{KeyError, Role, Store};
use crate::topology::messages::{claim_mac, claim_seal_secret, key_fingerprint, ticket_tag, Claim, Invitation, Route, Via};

/// One year, the lifetime of the delegations the owner signs.
pub const DELEGATION_SECS: u64 = 365 * 24 * 3600;
pub const DEFAULT_LEASE_SECS: u64 = 24 * 3600;
pub const DEFAULT_ADMISSION_SECS: u64 = 30 * 24 * 3600;
pub const CODE_VALID_SECS: u64 = 24 * 3600;

#[derive(Debug)]
pub enum KErr {
    Msg(String),
    Provider(PErr),
    State(StateError),
    Key(KeyError),
    Crash,
}

impl std::fmt::Display for KErr {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            KErr::Msg(m) => f.write_str(m),
            KErr::Provider(e) => write!(f, "{e}"),
            KErr::State(e) => write!(f, "{e}"),
            KErr::Key(e) => write!(f, "{e}"),
            KErr::Crash => f.write_str("crash (test)"),
        }
    }
}

impl std::error::Error for KErr {}

impl From<PErr> for KErr {
    fn from(e: PErr) -> Self {
        if matches!(e, PErr::Crash) {
            KErr::Crash
        } else {
            KErr::Provider(e)
        }
    }
}
impl From<StateError> for KErr {
    fn from(e: StateError) -> Self {
        KErr::State(e)
    }
}
impl From<KeyError> for KErr {
    fn from(e: KeyError) -> Self {
        KErr::Key(e)
    }
}
impl From<build::BuildError> for KErr {
    fn from(e: build::BuildError) -> Self {
        KErr::Msg(e.0)
    }
}

pub type KResult<T> = Result<T, KErr>;

fn msg<T>(m: impl Into<String>) -> KResult<T> {
    Err(KErr::Msg(m.into()))
}

pub struct Ctx<'a, P: Provider> {
    pub keys: &'a Store,
    pub scope: String,
    pub p: &'a P,
    pub now: u64,
    /// Tests: the name of the step after which the process "dies".
    pub crash_at: Option<&'static str>,
    /// The wall clock at the start of a long-running process and the monotonic clock then: the
    /// wall clock may not move faster or slower than the monotonic one between two signings.
    pub anchor: Option<(std::time::Instant, u64)>,
    /// Where the owner key is read from when it is kept apart from the daily keys.
    pub owner_keys: Option<&'a Store>,
}

impl<'a, P: Provider> Ctx<'a, P> {
    pub fn new(keys: &'a Store, scope: &str, p: &'a P) -> Self {
        Ctx { keys, scope: scope.to_string(), p, now: now_secs(), crash_at: None, anchor: None, owner_keys: None }
    }
    /// The owner key is in `store` (a separate medium) and not with the daily keys.
    pub fn with_owner_keys(mut self, store: &'a Store) -> Self {
        self.owner_keys = Some(store);
        self
    }
    pub fn dir(&self) -> PathBuf {
        self.keys.root().join(&self.scope)
    }
    fn crash(&self, at: &'static str) -> KResult<()> {
        if self.crash_at == Some(at) {
            return Err(KErr::Crash);
        }
        Ok(())
    }
    fn lock(&self) -> KResult<super::state::Lock> {
        Ok(take_lock(&self.dir(), std::time::Duration::from_secs(5))?)
    }
    fn hybrid(&self, role: Role) -> KResult<HybridSigningKey> {
        let k = self.keys.load::<64>(&self.scope, role)?;
        Ok(HybridSigningKey::from_secret_bytes(k.expose()))
    }
    fn issuer(&self) -> KResult<HybridSigningKey> {
        self.hybrid(Role::Issuer)
    }
    /// The owner key. Loaded by init, rebind, recovery, retire/erase and keep only.
    fn owner(&self) -> KResult<HybridSigningKey> {
        let store = self.owner_keys.unwrap_or(self.keys);
        let k = store.load::<64>(&self.scope, Role::Owner).map_err(|e| match e {
            KeyError::Missing { .. } if self.owner_keys.is_none() => KErr::Msg("the owner key is not on this machine (it is kept apart): give the place it is kept with --owner-keys-dir <dir>".into()),
            e => KErr::Key(e),
        })?;
        Ok(HybridSigningKey::from_secret_bytes(k.expose()))
    }
    fn grant(&self) -> KResult<SigningKey> {
        let k = self.keys.load::<32>(&self.scope, Role::Grant)?;
        Ok(SigningKey::from_bytes(k.expose()))
    }
}

/// How far apart clocks may be before a keeper stops signing on its own: five minutes.
const CLOCK_SKEW_SECS: u64 = 300;
const NO_DATE_SKEW_SECS: u64 = 60;

/// Before anything that carries a date is signed unattended: the clock must not be behind what
/// was signed last, must not have jumped against the monotonic clock of this process, and must
/// not differ from the time the server says (a hint: the server is not trusted, but a clock set
/// forward that a provider could keep a future-dated proof from is what this is about).
/// Nothing is signed on a difference; the owner is told and decides.
fn check_clock<P: Provider>(ctx: &Ctx<'_, P>, s: &State, server: Option<u64>) -> KResult<()> {
    // Without a time from the server nothing outside this machine can be compared with its clock:
    // that is said once, and the two local checks get a tight limit.
    let skew = match server {
        Some(_) => CLOCK_SKEW_SECS,
        None => {
            static SAID: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
            if !SAID.swap(true, std::sync::atomic::Ordering::Relaxed) {
                eprintln!("note: the server sent no time (no Date header): the clock of this machine cannot be compared with it. Only the last signed time and the monotonic clock are checked, with a tight limit ({NO_DATE_SKEW_SECS} s).");
            }
            NO_DATE_SKEW_SECS
        }
    };
    let last = s.last_issued.max(s.lease_issued);
    if ctx.now + skew < last {
        return msg(format!("the clock is behind the last time this keeper signed something ({} s earlier): the clock may have been set back. Nothing was signed; set the clock right and run again", last - ctx.now));
    }
    if let Some((at, wall)) = ctx.anchor {
        let expected = wall + at.elapsed().as_secs();
        if ctx.now.abs_diff(expected) > skew {
            return msg(format!("the clock moved by {} s against the monotonic clock while this keeper was running. Nothing was signed; look at the clock and restart the keeper", ctx.now.abs_diff(expected)));
        }
    }
    if let Some(t) = server {
        if ctx.now.abs_diff(t) > skew {
            return msg(format!("this machine's clock and the time the server reports differ by {} s. Either this machine's clock is wrong (a clock set forward would date proofs in the future) or the server's time is (the server is not trusted). Nothing was signed; check the clock first, then run again", ctx.now.abs_diff(t)));
        }
    }
    Ok(())
}

/// The lowest epoch a recovery picks at `now`: the minutes since 2026-01-01 (0 before that)
/// shifted left by 16 bits. A recovery adds 16 random bits to it.
pub fn epoch_floor(now: u64) -> u64 {
    (now.saturating_sub(1_767_225_600) / 60) << 16
}

fn rnd32() -> [u8; 32] {
    let mut b = [0u8; 32];
    OsRng.fill_bytes(&mut b);
    b
}

fn delegation(owner: &HybridSigningKey, id: ct_topology::genesis::TopologyId, role: KeyRole, key: &HybridSigningKey, epoch: u64, now: u64) -> SignedDelegation {
    SignedDelegation::sign(owner, Delegation { meta: Meta::current(), topology: id, role, key: key.public().clone(), epoch, not_after: now + DELEGATION_SECS }, rnd32())
}

pub fn hash_of_difference(d: &Difference) -> String {
    use sha2::{Digest, Sha256};
    let mut h = Sha256::new();
    h.update(b"ct-agent topology shown v1");
    for (tag, set) in [(1u8, &d.gained_keys), (2u8, &d.lost_keys)] {
        h.update([tag]);
        for k in set {
            h.update(k.0);
            h.update(k.1);
            h.update([k.2]);
            h.update(k.3);
        }
    }
    h.update([3u8]);
    for r in &d.newly_revoked {
        h.update(r.as_bytes());
    }
    encode(&h.finalize())
}

// ---- init -------------------------------------------------------------------------------

/// Make the four keys, the genesis and the state; register the genesis. The owner key signs the
/// genesis registration and the two delegations and is not needed again until a rebind, a
/// recovery, a retirement or a deletion.
pub async fn init<P: Provider>(ctx: &Ctx<'_, P>, cp_url: &str, topology_json: &str, login: &str) -> KResult<[u8; 32]> {
    init_with(ctx, cp_url, topology_json, login, None).await
}

/// The freshness lease a topology may have: 1 second to 7 days (ADR-0029).
pub fn check_lease_secs(n: u64) -> KResult<u64> {
    if (1..=7 * 24 * 3600).contains(&n) {
        Ok(n)
    } else {
        msg("the freshness lease is 1 second to 7 days (604800 seconds)")
    }
}

/// The grant lifetime a topology may have: 60 seconds to 365 days (the keeper's own bounds).
pub fn check_grant_secs(n: u64) -> KResult<u64> {
    if (60..=365 * 24 * 3600).contains(&n) {
        Ok(n)
    } else {
        msg("the grant lifetime is 60 seconds to 365 days (31536000 seconds)")
    }
}

/// As [`init`], with the freshness lease the first revision starts with (default one day).
pub async fn init_with<P: Provider>(ctx: &Ctx<'_, P>, cp_url: &str, topology_json: &str, login: &str, lease_secs: Option<u64>) -> KResult<[u8; 32]> {
    init_full(ctx, cp_url, topology_json, login, lease_secs, None).await
}

/// As [`init_with`], also with the grant lifetime (default 30 days).
pub async fn init_full<P: Provider>(ctx: &Ctx<'_, P>, cp_url: &str, topology_json: &str, login: &str, lease_secs: Option<u64>, grant_secs: Option<u64>) -> KResult<[u8; 32]> {
    let admission_secs = match grant_secs {
        Some(n) => check_grant_secs(n)?,
        None => DEFAULT_ADMISSION_SECS,
    };
    let lease_secs = match lease_secs {
        Some(n) => check_lease_secs(n)?,
        None => DEFAULT_LEASE_SECS,
    };
    let dir = ctx.dir();
    let _l = ctx.lock()?;
    if State::exists(&dir) {
        return msg("this scope has a keeper already; nothing was changed");
    }
    ct_topology::file::parse_json(topology_json).map_err(|e| KErr::Msg(format!("the topology does not parse: {e}")))?;
    let owner = HybridSigningKey::from_secret_bytes(ctx.keys.create::<64>(&ctx.scope, Role::Owner)?.expose());
    let issuer = HybridSigningKey::from_secret_bytes(ctx.keys.create::<64>(&ctx.scope, Role::Issuer)?.expose());
    let lease = HybridSigningKey::from_secret_bytes(ctx.keys.create::<64>(&ctx.scope, Role::Lease)?.expose());
    let _grant = ctx.keys.create::<32>(&ctx.scope, Role::Grant)?;
    let genesis = Genesis::new(owner.public().clone(), rnd32());
    let id = genesis.id();
    let mut cx = [0u8; 32];
    let mut seed = Zeroizing::new([0u8; 64]);
    OsRng.fill_bytes(&mut cx);
    OsRng.fill_bytes(&mut seed[..]);
    let claim_pub = MlKemKeypair::from_seed(&seed);
    let _ = claim_pub;
    let idel = delegation(&owner, id, KeyRole::Issuer, &issuer, 1, ctx.now);
    let ldel = delegation(&owner, id, KeyRole::Lease, &lease, 1, ctx.now);
    let mut s = State {
        format: super::state::FORMAT,
        name: scope_name(&ctx.scope),
        cp_url: cp_url.to_string(),
        topology: encode(&id.0),
        genesis: encode(&genesis.encode()),
        epoch: 1,
        issuer_delegation: encode(&idel.encode()),
        lease_delegation: encode(&ldel.encode()),
        naming_secret: encode(&rnd32()),
        claim_x25519: encode(&cx),
        claim_mlkem_seed: encode(&seed[..]),
        lease_secs,
        admission_secs,
        topology_json: String::new(),
        ..Default::default()
    };
    // The first plan is stored with the state: the topology, no machines yet.
    s.plans.push(first_plan(&s, topology_json, ctx.now)?);
    s.save(&dir)?;
    ctx.crash("init_saved")?;
    ctx.p.create(&genesis.encode(), &owner, login).await?;
    s.registered = true;
    s.save(&dir)?;
    Ok(id.0)
}

fn scope_name(scope: &str) -> String {
    scope.to_string()
}

fn first_plan(s: &State, topology_json: &str, now: u64) -> KResult<StoredPlan> {
    let plan = PlanData { kind: PlanKind::Edit, topology_json: topology_json.to_string(), slots: vec![], revoked: vec![], lease_secs: s.lease_secs, admission_secs: s.admission_secs, repairs: vec![] };
    let d = difference(s, &plan, now)?;
    Ok(StoredPlan { digest: encode(&plan_digest(1, "", &plan)), shown: hash_of_difference(&d), number: 1, prev: String::new(), plan })
}

// ---- plan -------------------------------------------------------------------------------

fn base_plan(s: &State, kind: PlanKind) -> PlanData {
    PlanData { kind, topology_json: s.topology_json.clone(), slots: s.slots.clone(), revoked: s.revoked.clone(), lease_secs: s.lease_secs, admission_secs: s.admission_secs, repairs: vec![] }
}

/// Store a plan and show what it would do. The text is computed from the keeper's verified chain.
fn timing_of(s: &State) -> super::diff::Timing {
    super::diff::Timing { lease_end: (s.lease_issued > 0).then_some(s.lease_issued + s.lease_secs) }
}

pub fn store_plan(s: &mut State, plan: PlanData, now: u64) -> KResult<(String, String)> {
    let d = difference(s, &plan, now)?;
    let number = s.number + 1;
    let digest = encode(&plan_digest(number, &s.head, &plan));
    let text = render(&d, number, &decode_32(&digest).unwrap_or([0; 32]), timing_of(s));
    s.plans.retain(|p| p.digest != digest && p.number == number);
    s.plans.push(StoredPlan { digest: digest.clone(), shown: hash_of_difference(&d), number, prev: s.head.clone(), plan });
    if s.plans.len() > 16 {
        s.plans.remove(0);
    }
    Ok((digest, text))
}

pub async fn plan_topology<P: Provider>(ctx: &Ctx<'_, P>, topology_json: &str) -> KResult<(String, String)> {
    plan_topology_with(ctx, topology_json, None).await
}

/// As [`plan_topology`]; `lease_secs` sets the freshness lease from this revision on.
pub async fn plan_topology_with<P: Provider>(ctx: &Ctx<'_, P>, topology_json: &str, lease_secs: Option<u64>) -> KResult<(String, String)> {
    plan_topology_full(ctx, topology_json, lease_secs, None).await
}

/// As [`plan_topology_with`]; `grant_secs` sets the grant lifetime from this revision on.
pub async fn plan_topology_full<P: Provider>(ctx: &Ctx<'_, P>, topology_json: &str, lease_secs: Option<u64>, grant_secs: Option<u64>) -> KResult<(String, String)> {
    plan_topology_removing(ctx, topology_json, lease_secs, grant_secs, &Removals::default()).await
}

/// What the owner says about the machines of the places a plan removes (or lowers): for each
/// place either "lost, stolen or not trusted" (every key of the machine is revoked for good and
/// its place is empty) or "no longer needed" (the key stays usable, the machine can be admitted
/// again). There is no default: a removed place that is in neither list stops the plan.
#[derive(Default, Clone, Debug)]
pub struct Removals {
    pub lost: Vec<String>,
    pub no_longer_needed: Vec<String>,
}

/// The places that hold a machine and are gone from `topology_json`, with the machine's name:
/// those the owner still has to say a case for.
pub fn removed_places(dir: &std::path::Path, topology_json: &str, said: &Removals) -> KResult<Vec<(String, String)>> {
    let s = State::load(dir)?;
    let t = ct_topology::file::parse_json(topology_json).map_err(|e| KErr::Msg(format!("the topology does not parse: {e}")))?;
    let mut v: Vec<(String, String)> = vec![];
    for x in &s.slots {
        let gone = !t.nodes.keys().any(|n| n.as_str() == x.node);
        let said_it = said.lost.contains(&x.node) || said.no_longer_needed.contains(&x.node);
        if gone && !said_it && !v.iter().any(|(n, _)| *n == x.node) {
            v.push((x.node.clone(), x.label.clone()));
        }
    }
    Ok(v)
}

/// As [`plan_topology_full`], with the owner's word on each machine that is removed or distrusted.
pub async fn plan_topology_removing<P: Provider>(ctx: &Ctx<'_, P>, topology_json: &str, lease_secs: Option<u64>, grant_secs: Option<u64>, said: &Removals) -> KResult<(String, String)> {
    let _l = ctx.lock()?;
    let mut s = State::load(&ctx.dir())?;
    let mut plan = base_plan(&s, PlanKind::Edit);
    if let Some(n) = lease_secs {
        plan.lease_secs = check_lease_secs(n)?;
    }
    if let Some(n) = grant_secs {
        plan.admission_secs = check_grant_secs(n)?;
    }
    plan.topology_json = topology_json.to_string();
    ct_topology::file::parse_json(topology_json).map_err(|e| KErr::Msg(format!("the topology does not parse: {e}")))?;
    for n in said.lost.iter().chain(said.no_longer_needed.iter()) {
        if !s.slots.iter().any(|x| &x.node == n) {
            return msg(format!("no machine holds the place {}: nothing was planned", super::diff::safe(n)));
        }
    }
    if let Some(n) = said.lost.iter().find(|n| said.no_longer_needed.contains(n)) {
        return msg(format!("the place {} is named as lost and as no longer needed: nothing was planned", super::diff::safe(n)));
    }
    let open = removed_places(&ctx.dir(), topology_json, said)?;
    if !open.is_empty() {
        let names: Vec<String> = open.iter().map(|(n, l)| format!("{} (machine \"{}\")", super::diff::safe(n), super::diff::safe(l))).collect();
        return msg(format!("the plan removes the place(s) {}: say for each whether the machine is LOST (`--lost <place,...>`: lost, stolen or not trusted; its key is revoked for good) or NO LONGER NEEDED (`--no-longer-needed <place,...>`: its key stays usable and it can be admitted again): nothing was planned", names.join(", ")));
    }
    // Lost: every key of that machine is revoked and every place it holds is emptied, whatever
    // the other places say. Its grants are not renewed (no line is built for a revoked key).
    let lost_holders: std::collections::BTreeSet<String> = s.slots.iter().filter(|x| said.lost.contains(&x.node)).map(|x| x.holder.clone()).collect();
    if !lost_holders.is_empty() {
        plan.slots.retain(|x| !lost_holders.contains(&x.holder));
        plan.revoked.extend(lost_holders.iter().cloned());
        plan.revoked.sort();
        plan.revoked.dedup();
    }
    let warn = outdated_warning(ctx, &s).await;
    let mut r = store_plan(&mut s, plan, ctx.now)?;
    r.1 = format!("{warn}{}", r.1);
    s.save(&ctx.dir())?;
    Ok(r)
}

/// A warning for the screen of a plan when the provider holds a newer state than this keeper
/// (a recovery elsewhere, another keeper): compared with the chain before anything is shown as
/// "the next revision". Empty when the states agree; says so when the comparison is not possible.
async fn outdated_warning<P: Provider>(ctx: &Ctx<'_, P>, s: &State) -> String {
    if s.number == 0 {
        return String::new();
    }
    let id = match topology_id(s) {
        Ok(i) => i,
        Err(_) => return String::new(),
    };
    match ctx.p.head(&id.0).await {
        Err(e) => format!("NOTE: this machine could not compare its state with the provider ({e}); if another keeper has signed since, this plan is out of date.\n\n"),
        Ok(h) if h.epoch > s.epoch || h.number > s.number || (h.number == s.number && h.epoch == s.epoch && encode(&h.head) != s.head) => format!(
            "WARNING: THIS MACHINE IS OUTDATED. The provider holds epoch {} revision {}; this keeper has epoch {} revision {}. Another keeper or a recovery elsewhere has moved the topology on. A plan made here is not on top of that and will not be signed (`approve` refuses it). Find the machine that holds the current state, or restore from its backup, before planning.\n\n",
            h.epoch, h.number, s.epoch, s.number
        ),
        Ok(_) => String::new(),
    }
}

/// The route the invitations of this keeper carry.
pub fn route_of(s: &State) -> KResult<Route> {
    let r = Route { edge: s.route_edge.clone(), relay: s.route_relay.clone(), edge_cert: decode(&s.route_cert).unwrap_or_default() };
    r.check().map_err(|e| KErr::Msg(format!("the stored route is not usable: {e}")))?;
    Ok(r)
}

/// Keep the edge, the relay and the edge certificate (DER) that the invitations carry from now on.
/// Codes issued earlier keep what they had.
pub async fn set_route<P: Provider>(ctx: &Ctx<'_, P>, edge: &str, relay: &str, cert_der: &[u8]) -> KResult<()> {
    let r = Route { edge: edge.to_string(), relay: relay.to_string(), edge_cert: cert_der.to_vec() };
    r.check().map_err(|e| KErr::Msg(format!("the route is not usable: {e}")))?;
    let _l = ctx.lock()?;
    let mut s = State::load(&ctx.dir())?;
    s.route_edge = r.edge;
    s.route_relay = r.relay;
    s.route_cert = encode(&r.edge_cert);
    s.save(&ctx.dir())?;
    Ok(())
}

/// Return to the content of an earlier revision, as a new one. Shown and approved like any plan.
pub async fn plan_rollback<P: Provider>(ctx: &Ctx<'_, P>, to: u64) -> KResult<(String, String)> {
    let _l = ctx.lock()?;
    let mut s = State::load(&ctx.dir())?;
    let h = s.history.iter().find(|h| h.number == to).cloned().ok_or_else(|| KErr::Msg(format!("no record of revision {to}")))?;
    let mut plan = base_plan(&s, PlanKind::Rollback);
    plan.topology_json = h.topology_json;
    plan.lease_secs = h.lease_secs;
    let warn = outdated_warning(ctx, &s).await;
    let mut r = store_plan(&mut s, plan, ctx.now)?;
    r.1 = format!("{warn}{}", r.1);
    s.save(&ctx.dir())?;
    Ok(r)
}

/// Everyone out, every key revoked, nothing admitted: the topology stops working for all.
pub async fn plan_retire<P: Provider>(ctx: &Ctx<'_, P>) -> KResult<(String, String)> {
    let _l = ctx.lock()?;
    let mut s = State::load(&ctx.dir())?;
    let mut plan = base_plan(&s, PlanKind::Retire);
    let mut rev: std::collections::BTreeSet<String> = plan.revoked.iter().cloned().collect();
    rev.extend(plan.slots.iter().map(|x| x.holder.clone()));
    plan.revoked = rev.into_iter().collect();
    plan.slots.clear();
    let warn = outdated_warning(ctx, &s).await;
    let mut r = store_plan(&mut s, plan, ctx.now)?;
    r.1 = format!("{warn}{}", r.1);
    s.save(&ctx.dir())?;
    Ok(r)
}

// ---- approve / sign / publish -------------------------------------------------------------

fn need_backup(s: &State) -> KResult<()> {
    if !s.backup_verified {
        return msg("no backup was made and tried yet: run `topology backup` first. Without one, a lost machine takes the owner key, the naming secret and every code with it, and the topology cannot be recovered");
    }
    Ok(())
}

/// The text a person reads before approving a stored plan, and its full digest. Computed from the
/// keeper's verified chain and the stored plan; the provider is not asked.
pub fn approval_screen(ctx: &Ctx<'_, impl Provider>, digest: &str) -> KResult<(String, String)> {
    let s = State::load(&ctx.dir())?;
    if let Some((d, n)) = s.done.iter().find(|(d, _)| !digest.is_empty() && d.starts_with(digest)) {
        return Ok((d.clone(), format!("This plan was signed already as revision {n}.\n")));
    }
    let sp = s.plans.iter().find(|p| !digest.is_empty() && p.digest.starts_with(digest)).ok_or_else(|| KErr::Msg("no stored plan has this digest (it may be out of date: plan again)".into()))?;
    if sp.number != s.number + 1 || sp.prev != s.head {
        return msg("the chain moved since this plan was made: plan again");
    }
    let d = difference(&s, &sp.plan, ctx.now)?;
    if hash_of_difference(&d) != sp.shown {
        return msg("the difference is not the one that was shown: plan again");
    }
    let raw = decode_32(&sp.digest).ok_or_else(|| KErr::Msg("digest".into()))?;
    Ok((sp.digest.clone(), render(&d, sp.number, &raw, timing_of(&s))))
}

/// Sign what a person approved. `digest` is the digest printed by the plan. The plan is checked
/// against the current chain again; if anything moved, nothing is signed.
pub async fn approve<P: Provider>(ctx: &Ctx<'_, P>, digest: &str) -> KResult<u64> {
    let _l = ctx.lock()?;
    let dir = ctx.dir();
    let mut s = State::load(&dir)?;
    if s.pending.is_some() {
        return publish_locked(ctx, &mut s).await;
    }
    if let Some((_, n)) = s.done.iter().find(|(d, _)| !digest.is_empty() && d.starts_with(digest)).cloned() {
        // Signed before (a restart after the crash): only what is left of the work is done.
        renew_lease_locked(ctx, &mut s, false).await?;
        return Ok(n);
    }
    need_backup(&s)?;
    guard_recovered(&s)?;
    let found: Vec<StoredPlan> = s.plans.iter().filter(|p| !digest.is_empty() && p.digest.starts_with(digest)).cloned().collect();
    let sp = match found.as_slice() {
        [one] => one.clone(),
        [] => return msg("no stored plan has this digest (it may be out of date: plan again)"),
        _ => return msg("the digest is not unique: give more of it"),
    };
    sign_plan(ctx, &mut s, &sp).await
}

fn guard_recovered(s: &State) -> KResult<()> {
    if s.recovered {
        return msg("this keeper was restored from a backup and its epoch is not raised yet: run `topology keeper` (or recovery) with the owner key first");
    }
    Ok(())
}

async fn sign_plan<P: Provider>(ctx: &Ctx<'_, P>, s: &mut State, sp: &StoredPlan) -> KResult<u64> {
    let dir = ctx.dir();
    // What was approved is what the chain says now, or nothing is signed.
    if sp.number != s.number + 1 || sp.prev != s.head || encode(&plan_digest(sp.number, &s.head, &sp.plan)) != sp.digest {
        return msg("the chain moved since this plan was made: plan again");
    }
    // The provider's word decides nothing, but it must not contradict the keeper's own record: a
    // provider that serves an older or another state is not signed on top of.
    let held = ctx.p.head(&topology_id(s)?.0).await?;
    if held.epoch > s.epoch {
        return msg(format!("the provider holds epoch {} and this keeper has epoch {}: another keeper took over; nothing was signed", held.epoch, s.epoch));
    }
    if s.number > 0 && (held.number != s.number || encode(&held.head) != s.head) {
        return msg(format!("the provider shows revision {} where this keeper signed {} last: not signing on top of a state that is not its own", held.number, s.number));
    }
    check_clock(ctx, s, held.server_time)?;
    let shown = difference(s, &sp.plan, ctx.now)?;
    if hash_of_difference(&shown) != sp.shown {
        return msg("the difference is not the one that was shown: plan again");
    }
    if s.signed.contains_key(&key_of(s.epoch, sp.number)) {
        return msg("a revision with this number was signed already and is not the head: refusing to sign a second content under it");
    }
    let issuer = ctx.issuer()?;
    let grant = ctx.grant()?;
    let owner = if sp.plan.repairs.is_empty() { None } else { Some(ctx.owner()?) };
    let pending = build::build(s, &Keys { issuer: &issuer, grant: &grant, owner: owner.as_ref() }, &sp.plan, ctx.now)?;
    // The lines of the signed bundle must be the ones that were shown.
    let b = Bundle::decode(&decode(&pending.bundle).ok_or_else(|| KErr::Msg("bundle".into()))?).map_err(|e| KErr::Msg(e.to_string()))?;
    if !signed_matches_shown(&shown, &old_lines(s, ctx.now)?, &b.admissions) {
        return msg("the signed lines differ from the lines shown: nothing was signed");
    }
    s.signed.insert(key_of(s.epoch, sp.number), pending.head.clone());
    s.pending = Some(pending);
    s.plans.retain(|p| p.digest != sp.digest);
    s.done.push((sp.digest.clone(), sp.number));
    if s.done.len() > 64 {
        s.done.remove(0);
    }
    s.save(&dir)?;
    ctx.crash("pending_saved")?;
    publish_locked(ctx, s).await
}

/// Send what is stored. Safe to run any number of times.
pub async fn publish<P: Provider>(ctx: &Ctx<'_, P>) -> KResult<u64> {
    let _l = ctx.lock()?;
    let mut s = State::load(&ctx.dir())?;
    publish_locked(ctx, &mut s).await
}

async fn publish_locked<P: Provider>(ctx: &Ctx<'_, P>, s: &mut State) -> KResult<u64> {
    let dir = ctx.dir();
    let Some(mut pend) = s.pending.clone() else { return Ok(s.number) };
    let id = topology_id(s)?.0;
    let issuer = ctx.issuer()?;
    let held = ctx.p.head(&id).await?;
    let pend_head = decode_32(&pend.head).ok_or_else(|| KErr::Msg("stored head damaged".into()))?;
    let there = held.epoch == pend.epoch && held.number == pend.number && held.head == pend_head;
    if !there {
        if held.epoch > pend.epoch {
            return msg(format!("the provider holds epoch {} and this keeper signs epoch {}: another keeper has taken over; this one refuses to sign", held.epoch, pend.epoch));
        }
        if held.number >= pend.number {
            return msg(format!("the provider holds revision {} that is not the stored one: stopped; nothing was replaced", held.number));
        }
        if !pend.sent {
            pend.sent = true;
            s.pending = Some(pend.clone());
            s.save(&dir)?;
        }
        let delegation = decode(&s.issuer_delegation).ok_or_else(|| KErr::Msg("delegation".into()))?;
        for (slot, sealed) in &pend.slices {
            let sl = decode_32(slot).ok_or_else(|| KErr::Msg("slot".into()))?;
            ctx.p.stage(&id, &sl, &delegation, &decode(sealed).ok_or_else(|| KErr::Msg("slice".into()))?, &issuer).await?;
        }
        ctx.crash("staged")?;
        let proofs: Vec<([u8; 32], [u8; 32])> = pend.proofs.iter().filter_map(|(c, k)| Some((decode_32(c)?, decode_32(k)?))).collect();
        let grant_key = decode_32(&pend.grant_key).ok_or_else(|| KErr::Msg("grant".into()))?;
        let bundle = decode(&pend.bundle).ok_or_else(|| KErr::Msg("bundle".into()))?;
        let acc = ctx.p.put_revision(&id, &bundle, &grant_key, &proofs, &issuer).await?;
        if acc.number != pend.number || acc.head != pend_head {
            return msg("the provider's answer names another revision than the one sent");
        }
        ctx.crash("revision_put")?;
    }
    // The provider holds it: it is the head now.
    apply(s, &pend);
    s.pending = None;
    s.save(&dir)?;
    ctx.crash("applied")?;
    renew_lease_locked(ctx, s, true).await?;
    Ok(s.number)
}

fn apply(s: &mut State, p: &Pending) {
    s.bundles.push(p.bundle.clone());
    s.number = p.number;
    s.head = p.head.clone();
    s.last_issued = p.issued_at;
    s.lease_secs = p.plan.lease_secs;
    s.admission_secs = p.plan.admission_secs;
    s.topology_json = p.plan.topology_json.clone();
    s.slots = p.plan.slots.clone();
    s.revoked = p.plan.revoked.clone();
    s.history.push(Hist { number: p.number, head: p.head.clone(), topology_json: p.plan.topology_json.clone(), lease_secs: p.plan.lease_secs });
    for r in &p.plan.repairs {
        let _: &Repair = r;
    }
    for c in s.codes.iter_mut() {
        if p.plan.slots.iter().any(|sl| sl.node == c.node && sl.index == c.index) && !c.rebind {
            c.used = true;
        }
    }
}

// ---- freshness proofs -------------------------------------------------------------------

pub async fn renew_lease<P: Provider>(ctx: &Ctx<'_, P>) -> KResult<()> {
    let _l = ctx.lock()?;
    let mut s = State::load(&ctx.dir())?;
    renew_lease_locked(ctx, &mut s, false).await
}

async fn renew_lease_locked<P: Provider>(ctx: &Ctx<'_, P>, s: &mut State, force: bool) -> KResult<()> {
    if s.number == 0 || s.pending.is_some() || s.recovered {
        return Ok(());
    }
    let due = force || s.lease_head != s.head || ctx.now + s.lease_secs / 2 >= s.lease_issued + s.lease_secs;
    if !due {
        return Ok(());
    }
    let id = topology_id(s)?;
    let held = ctx.p.head(&id.0).await?;
    check_clock(ctx, s, held.server_time)?;
    let lk = ctx.hybrid(Role::Lease)?;
    let head = decode_32(&s.head).ok_or_else(|| KErr::Msg("head".into()))?;
    let body = Lease { meta: Meta::current(), topology: id, epoch: s.epoch, number: s.number, head, issued_at: ctx.now, valid_until: ctx.now + s.lease_secs };
    let signed = SignedLease::sign(&lk, body, rnd32());
    let dbytes = decode(&s.lease_delegation).ok_or_else(|| KErr::Msg("lease delegation".into()))?;
    let del = SignedDelegation::decode(&dbytes).map_err(|e| KErr::Msg(e.to_string()))?;
    // Check it the way a reader will before it goes out.
    let st = chain_state(s, ctx.now)?;
    verify_lease(&st, &signed, &del, None, ctx.now).map_err(|e| KErr::Msg(format!("the freshness proof does not verify: {e}")))?;
    ctx.p.put_lease(&id.0, &signed.encode(), &dbytes, None).await?;
    s.lease_head = s.head.clone();
    s.lease_issued = ctx.now;
    s.save(&ctx.dir())?;
    Ok(())
}

// ---- codes and claims -------------------------------------------------------------------

/// Make a one-time code for a place. A code is marked as travelling through the provider unless
/// `direct` says the person carries it to the machine by another way; a code that travels through
/// the provider never leads to an admission without the fingerprint typed back.
pub async fn issue_code<P: Provider>(ctx: &Ctx<'_, P>, node: &str, index: u16, direct: bool, rebind: bool) -> KResult<String> {
    let _l = ctx.lock()?;
    let dir = ctx.dir();
    let mut s = State::load(&dir)?;
    need_backup(&s)?;
    guard_recovered(&s)?;
    if s.number == 0 {
        return msg("the topology has no revision yet: approve the first plan first");
    }
    ct_topology::model::Name::new(node).map_err(|e| KErr::Msg(e.to_string()))?;
    let filled = s.slots.iter().any(|x| x.node == node && x.index == index);
    if filled && !rebind {
        return msg("this place is filled; use a rebind code to move it to another machine");
    }
    if !filled && rebind {
        return msg("this place is empty; use a normal code");
    }
    let id = topology_id(&s)?;
    // A fresh 32-byte ticket and a separate 32-byte secret, both from the system's generator.
    let ticket = rnd32();
    let code_secret = rnd32();
    let tag = ticket_tag(&id.0, &ticket);
    let valid_until = ctx.now + CODE_VALID_SECS;
    let x = decode_32(&s.claim_x25519).ok_or_else(|| KErr::Msg("claim key".into()))?;
    let seed: [u8; 64] = decode(&s.claim_mlkem_seed).and_then(|v| v.try_into().ok()).ok_or_else(|| KErr::Msg("claim key".into()))?;
    let ml = MlKemKeypair::from_seed(&seed);
    let kx = *x25519_dalek::PublicKey::from(&x25519_dalek::StaticSecret::from(x)).as_bytes();
    let inv = Invitation { meta: Meta::current(), topology: id.0, ticket, code_secret, cp_url: s.cp_url.clone(), keeper_x25519: kx, keeper_mlkem: ml.public().as_bytes().to_vec(), valid_until, route: route_of(&s)? };
    s.codes.push(Code { tag: encode(&tag), code_secret: encode(&code_secret), node: node.to_string(), index, needs_fingerprint: !direct, rebind, expires: valid_until, used: false, posted: false });
    s.save(&dir)?;
    ctx.crash("code_saved")?;
    post_codes(ctx, &mut s).await?;
    Ok(inv.to_text())
}

async fn post_codes<P: Provider>(ctx: &Ctx<'_, P>, s: &mut State) -> KResult<()> {
    let tags: Vec<[u8; 32]> = s.codes.iter().filter(|c| !c.posted && !c.used && c.expires > ctx.now).filter_map(|c| decode_32(&c.tag)).collect();
    if tags.is_empty() {
        return Ok(());
    }
    let id = topology_id(s)?.0;
    let issuer = ctx.issuer()?;
    ctx.p.post_invites(&id, &tags, CODE_VALID_SECS, &issuer).await?;
    for c in s.codes.iter_mut() {
        if decode_32(&c.tag).is_some_and(|t| tags.contains(&t)) {
            c.posted = true;
        }
    }
    s.save(&ctx.dir())?;
    Ok(())
}

fn normalized(s: &str) -> String {
    s.chars().filter(|c| c.is_ascii_alphanumeric()).map(|c| c.to_ascii_lowercase()).collect()
}

/// Read the claims at the provider. A claim is opened with the key of its code, checked with the
/// code's MAC and ticket, and either admitted (code issued as direct, claim says direct) or put
/// on the list that waits for a typed fingerprint.
pub async fn process_claims<P: Provider>(ctx: &Ctx<'_, P>) -> KResult<ClaimReport> {
    let _l = ctx.lock()?;
    let dir = ctx.dir();
    let mut s = State::load(&dir)?;
    guard_recovered(&s)?;
    let mut rep = ClaimReport::default();
    if s.number == 0 {
        return Ok(rep);
    }
    post_codes(ctx, &mut s).await?;
    let id = topology_id(&s)?.0;
    let issuer = ctx.issuer()?;
    let got = ctx.p.claims(&id, s.claim_cursor, &issuer).await?;
    let x = decode_32(&s.claim_x25519).ok_or_else(|| KErr::Msg("claim key".into()))?;
    let seed: [u8; 64] = decode(&s.claim_mlkem_seed).and_then(|v| v.try_into().ok()).ok_or_else(|| KErr::Msg("claim key".into()))?;
    let me = RecipientSecret::new(Zeroizing::new(x), MlKemKeypair::from_seed(&seed));
    let mut admit: Vec<Awaiting> = Vec::new();
    let mut top = s.claim_cursor;
    for (cid, bytes) in got {
        top = top.max(cid);
        match read_claim(&s, &me, &id, &bytes, ctx.now) {
            Ok((_, claim)) if s.revoked.contains(&encode(&claim.holder)) => {
                let why = "the key of this machine was revoked for good; it is not admitted again (a machine needs a new key and a new code)".to_string();
                s.refused.push(Refused { claim_id: cid, reason: why.clone(), seen: ctx.now });
                rep.ignored.push((cid, why));
            }
            Ok((code_idx, claim)) => {
                let code = s.codes[code_idx].clone();
                let needs = code.needs_fingerprint || claim.via != Via::Direct || code.rebind;
                let aw = Awaiting {
                    claim_id: cid,
                    code_tag: code.tag.clone(),
                    fingerprint: claim.fingerprint(),
                    label: claim.label.clone(),
                    node: code.node.clone(),
                    index: code.index,
                    holder: encode(&claim.holder),
                    noise: encode(&claim.noise),
                    mlkem: encode(&claim.mlkem),
                    author: encode(&claim.author),
                    seen: ctx.now,
                    rebind: code.rebind,
                    hold: None,
                };
                // An equal label never costs the invitation: the claim waits, with the reason, and
                // the owner names the machine when confirming.
                let mut aw = aw;
                let clash = refuse_equal_label(&s, &aw).err().map(|e| e.to_string());
                aw.hold = clash.clone();
                if needs || clash.is_some() {
                    s.awaiting.retain(|a| a.claim_id != cid);
                    s.awaiting.push(aw);
                    rep.waiting += 1;
                } else {
                    admit.push(aw);
                }
            }
            Err(why) => {
                s.refused.push(Refused { claim_id: cid, reason: why.clone(), seen: ctx.now });
                rep.ignored.push((cid, why));
            }
        }
    }
    let excess = s.refused.len().saturating_sub(32);
    s.refused.drain(..excess);
    // Claims whose code ran out while they waited are not kept.
    let live: Vec<String> = s.codes.iter().filter(|k| !k.used && k.expires > ctx.now).map(|k| k.tag.clone()).collect();
    s.awaiting.retain(|a| live.contains(&a.code_tag));
    s.claim_cursor = top;
    s.save(&dir)?;
    // Only now is the cursor safe to acknowledge: a repeat of a claim finds its code used.
    if top > 0 {
        ctx.p.ack_claims(&id, top, &issuer).await?;
    }
    for mut aw in admit {
        match admit_claim(ctx, &mut s, &aw, false).await {
            Ok(n) => rep.admitted.push(n),
            Err(KErr::Crash) => return Err(KErr::Crash),
            Err(e) => {
                // Not admitted unattended: the claim waits for the owner instead of being lost
                // with its one-time code.
                aw.hold = Some(e.to_string());
                s.awaiting.retain(|a| a.claim_id != aw.claim_id);
                s.awaiting.push(aw);
                rep.waiting += 1;
                s.save(&dir)?;
            }
        }
    }
    Ok(rep)
}

#[derive(Default, Debug)]
pub struct ClaimReport {
    pub waiting: usize,
    pub admitted: Vec<u64>,
    pub ignored: Vec<(i64, String)>,
}

fn read_claim(s: &State, me: &RecipientSecret, id: &[u8; 32], bytes: &[u8], now: u64) -> Result<(usize, Claim), String> {
    let hdr = unverified_header(bytes).map_err(|_| "not an envelope".to_string())?.0;
    let c = hdr.context;
    if c.kind != Kind::Claim || &c.topology != id {
        return Err("not a claim of this topology".into());
    }
    let idx = s.codes.iter().position(|k| decode_32(&k.tag) == Some(c.object)).ok_or_else(|| "no code with this ticket".to_string())?;
    let code = &s.codes[idx];
    if code.used || code.expires <= now {
        return Err("the code is used or expired".into());
    }
    let secret = decode_32(&code.code_secret).ok_or_else(|| "damaged code".to_string())?;
    let author = HybridSigningKey::from_secret_bytes(&claim_seal_secret(&secret));
    let plain = open(bytes, me, &Context { topology: *id, kind: Kind::Claim, object: c.object, epoch: 0, serial: 0 }, author.public()).map_err(|_| "does not open with the key of its code".to_string())?;
    let claim = Claim::decode(&plain).map_err(|e| format!("claim: {e}"))?;
    if &claim.topology != id {
        return Err("claim names another topology".into());
    }
    let want = claim_mac(&secret, &claim);
    if want.iter().zip(claim.mac.iter()).fold(0u8, |a, (x, y)| a | (x ^ y)) != 0 {
        return Err("the code's MAC does not hold".into());
    }
    Ok((idx, claim))
}

/// A person types the fingerprint they read on the machine. Only an equal one admits.
pub async fn confirm<P: Provider>(ctx: &Ctx<'_, P>, claim_id: i64, typed: &str) -> KResult<ConfirmOutcome> {
    confirm_as(ctx, claim_id, typed, None).await
}

/// As [`confirm`]; `label` names the machine in the topology instead of the one it claimed with
/// (the owner's decision: it is needed when another machine carries that label already).
pub async fn confirm_as<P: Provider>(ctx: &Ctx<'_, P>, claim_id: i64, typed: &str, label: Option<&str>) -> KResult<ConfirmOutcome> {
    let _l = ctx.lock()?;
    let mut s = State::load(&ctx.dir())?;
    guard_recovered(&s)?;
    need_backup(&s)?;
    let mut aw = s.awaiting.iter().find(|a| a.claim_id == claim_id).cloned().ok_or_else(|| KErr::Msg("no waiting claim with this id".into()))?;
    match s.codes.iter().find(|k| k.tag == aw.code_tag) {
        Some(k) if k.used => return msg("the code of this claim is used already: nothing was admitted"),
        Some(k) if k.expires <= ctx.now => return msg("the code of this claim has expired: nothing was admitted; issue a new code"),
        None => return msg("the code of this claim is not known any more: nothing was admitted"),
        _ => {}
    }
    if normalized(typed) != normalized(&aw.fingerprint) {
        return msg("the fingerprint is not the one of this claim: nothing was admitted");
    }
    if let Some(l) = label {
        let l = l.trim();
        if !crate::topology::messages::label_ok(l) {
            return msg("that name has characters a person cannot read safely (letters, digits, space and - _ . ' ( ) # @ + : , are fine): nothing was admitted");
        }
        aw.label = l.to_string();
    }
    if let Err(e) = refuse_equal_label(&s, &aw) {
        return msg(format!("{e}; name this machine another way with --label \"<name>\": nothing was admitted"));
    }
    if aw.rebind {
        // Moving a place is an owner step: store the plan, shown and approved like any other.
        let mut plan = base_plan(&s, PlanKind::Rebind);
        let old = plan.slots.iter().find(|x| x.node == aw.node && x.index == aw.index).cloned().ok_or_else(|| KErr::Msg("the place is not filled".into()))?;
        plan.slots.retain(|x| !(x.node == aw.node && x.index == aw.index));
        plan.slots.push(new_slot(&aw, ctx.now));
        plan.revoked.push(old.holder.clone());
        plan.revoked.sort();
        plan.revoked.dedup();
        plan.repairs.push(Repair { node: aw.node.clone(), index: aw.index, old_holder: old.holder, new_holder: aw.holder.clone() });
        let (digest, text) = store_plan(&mut s, plan, ctx.now)?;
        // The claim is handled: it leaves the list and its code is spent, whether or not the plan is
        // approved afterwards.
        s.awaiting.retain(|a| a.code_tag != aw.code_tag);
        for k in s.codes.iter_mut().filter(|k| k.tag == aw.code_tag) {
            k.used = true;
        }
        s.save(&ctx.dir())?;
        return Ok(ConfirmOutcome::PlanStored { digest, text });
    }
    let n = admit_claim(ctx, &mut s, &aw, true).await?;
    Ok(ConfirmOutcome::Admitted(n))
}

#[derive(Debug)]
pub enum ConfirmOutcome {
    Admitted(u64),
    PlanStored { digest: String, text: String },
}

/// Two machines that read the same on the screen cannot be told apart by the person who approves.
fn refuse_equal_label(s: &State, aw: &Awaiting) -> KResult<()> {
    let f = super::diff::fold(&aw.label);
    if s.slots.iter().any(|x| super::diff::fold(&x.label) == f && !(x.node == aw.node && x.index == aw.index)) {
        return msg(format!("another machine already carries the label \"{}\" (compared without regard to case)", aw.label));
    }
    Ok(())
}

fn new_slot(aw: &Awaiting, now: u64) -> Slot {
    Slot { node: aw.node.clone(), index: aw.index, label: aw.label.clone(), holder: aw.holder.clone(), noise: aw.noise.clone(), mlkem: aw.mlkem.clone(), author: aw.author.clone(), joined: now }
}

/// Admit one machine into one place: a plan that adds exactly that machine, signed without a
/// further question because the person's code (and, where required, typed fingerprint) was the
/// approval. It stops if the difference is more than that machine's own lines.
async fn admit_claim<P: Provider>(ctx: &Ctx<'_, P>, s: &mut State, aw: &Awaiting, _typed: bool) -> KResult<u64> {
    need_backup(s)?;
    if s.pending.is_some() {
        publish_locked(ctx, s).await?;
    }
    if s.slots.iter().any(|x| x.node == aw.node && x.index == aw.index) {
        return msg("the place is filled already");
    }
    if s.revoked.contains(&aw.holder) {
        return msg("the key of this machine was revoked for good; it is not admitted again");
    }
    refuse_equal_label(s, aw)?;
    let mut plan = base_plan(s, PlanKind::Admit);
    plan.slots.push(new_slot(aw, ctx.now));
    plan.slots.sort_by(|a, b| (&a.node, a.index).cmp(&(&b.node, b.index)));
    let d = difference(s, &plan, ctx.now)?;
    let holder = decode_32(&aw.holder).ok_or_else(|| KErr::Msg("holder".into()))?;
    // With the topology text and the revoked keys left as they are, the plan can only add this
    // machine's lines: `changes` stays empty and `newly_revoked` too. The remaining way for the
    // difference to be more is a state that does not match its chain (a machine in `slots` whose
    // lines the head does not hold); that is what this refuses, and a test builds it.
    if !d.losses.is_empty() || !d.newly_revoked.is_empty() || !d.changes.is_empty() || d.gained_keys.iter().any(|k| k.3 != holder) {
        return msg("admitting this machine would change more than its own lines: not signed unattended");
    }
    let number = s.number + 1;
    let digest = encode(&plan_digest(number, &s.head, &plan));
    let sp = StoredPlan { digest, shown: hash_of_difference(&d), number, prev: s.head.clone(), plan };
    // The code is spent when the revision is the head.
    let r = sign_plan(ctx, s, &sp).await?;
    s.awaiting.retain(|a| a.code_tag != aw.code_tag);
    for c in s.codes.iter_mut() {
        if c.tag == aw.code_tag {
            c.used = true;
        }
    }
    s.save(&ctx.dir())?;
    Ok(r)
}

// ---- the daily run ---------------------------------------------------------------------

#[derive(Default, Debug)]
pub struct RunReport {
    pub claims: ClaimReport,
    pub alerts: Vec<String>,
    /// Steps that failed; the others were still done.
    pub errors: Vec<String>,
    pub renewed_admissions: bool,
}

/// One pass of the keeper. It never loads the owner key. The steps are separate: one that fails is
/// reported in `errors` and does not stop the others (a claim that cannot be read must not keep a
/// lease or the grants from being renewed). A state that cannot be read at all is an error.
pub async fn run_once<P: Provider>(ctx: &Ctx<'_, P>) -> KResult<RunReport> {
    let mut rep = RunReport::default();
    {
        let _l = ctx.lock()?;
        let mut s = State::load(&ctx.dir())?;
        if s.pending.is_some() {
            if let Err(e) = publish_locked(ctx, &mut s).await {
                rep.errors.push(format!("publishing the stored revision: {e}"));
            }
        }
        if s.recovered {
            rep.alerts.push("restored from a backup: the epoch must be raised with the owner key before anything is signed".into());
            return Ok(rep);
        }
        let id = topology_id(&s)?.0;
        let held = match ctx.p.head(&id).await {
            Ok(h) => h,
            Err(e) => {
                rep.errors.push(format!("asking the control plane for the head: {e}"));
                return Ok(rep);
            }
        };
        if held.epoch > s.epoch {
            rep.alerts.push(format!("the provider holds epoch {} and this keeper has epoch {}: another keeper took over; this one stops", held.epoch, s.epoch));
            return Ok(rep);
        }
        if s.pending.is_none() && s.number > 0 && held.epoch == s.epoch && (held.number > s.number || (held.number == s.number && encode(&held.head) != s.head)) {
            rep.alerts.push(format!("the provider holds revision {} that this keeper never signed: stopped; nothing is signed until you have looked", held.number));
            return Ok(rep);
        }
        if let Some(t) = held.delete_after {
            rep.alerts.push(format!("a deletion of this topology is scheduled for {t} (asked for with the login alone); run `ct-agent topology keeper keep` (owner key) to call it off"));
        }
        if let Err(e) = renew_lease_locked(ctx, &mut s, false).await {
            rep.errors.push(format!("renewing the freshness proof: {e}"));
        }
    }
    match process_claims(ctx).await {
        Ok(c) => rep.claims = c,
        Err(e) => rep.errors.push(format!("reading the claims: {e}")),
    }
    // Admissions that run out soon are renewed when nothing else changes.
    let _l = ctx.lock()?;
    let mut s = State::load(&ctx.dir())?;
    if s.number > 0 && s.pending.is_none() && !s.slots.is_empty() {
        let step = async {
            let soonest = soonest_expiry(&s, ctx.now)?;
            if soonest.is_some_and(|e| e <= ctx.now + s.admission_secs / 3) {
                let plan = base_plan(&s, PlanKind::Renewal);
                let d = difference(&s, &plan, ctx.now)?;
                if d.is_unchanged() {
                    let number = s.number + 1;
                    let sp = StoredPlan { digest: encode(&plan_digest(number, &s.head, &plan)), shown: hash_of_difference(&d), number, prev: s.head.clone(), plan };
                    sign_plan(ctx, &mut s, &sp).await?;
                    return Ok::<_, KErr>(Some(true));
                }
                return Ok(Some(false));
            }
            Ok(None)
        };
        match step.await {
            Ok(Some(true)) => rep.renewed_admissions = true,
            Ok(Some(false)) => rep.alerts.push("admissions run out soon and the plan is not unchanged".into()),
            Ok(None) => {}
            Err(e) => rep.errors.push(format!("renewing the admissions: {e}")),
        }
    }
    Ok(rep)
}

fn soonest_expiry(s: &State, now: u64) -> KResult<Option<u64>> {
    let _ = now;
    Ok(old_lines(s, now)?.iter().map(|r| r.expires).min())
}

// ---- recovery --------------------------------------------------------------------------

/// After a restore: raise the epoch with the owner key, state the line in a checkpoint, make
/// the daily keys valid for the new epoch, and publish. The old machine's keys of the lower
/// epoch are refused from here on by every reader that took the checkpoint.
pub async fn finish_recovery<P: Provider>(ctx: &Ctx<'_, P>, accept_loss: bool) -> KResult<u64> {
    finish_recovery_opts(ctx, accept_loss, false).await
}

/// As [`finish_recovery`]. With `ignore_head_epoch` the epoch the provider names in `head` (which is
/// not signed and which the provider can overstate) does not stop the recovery: the keeper signs
/// above what it can prove and the control plane decides. If it really holds a higher epoch it
/// refuses, and nothing of the refused checkpoint is kept.
pub async fn finish_recovery_opts<P: Provider>(ctx: &Ctx<'_, P>, accept_loss: bool, ignore_head_epoch: bool) -> KResult<u64> {
    let _l = ctx.lock()?;
    let dir = ctx.dir();
    let mut s = State::load(&dir)?;
    if !s.recovered && !s.checkpoint_unsent {
        return msg("nothing to finish");
    }
    let id = topology_id(&s)?;
    let owner = ctx.owner()?;
    if s.recovered {
        let held = ctx.p.head(&id.0).await?;
        if held.number > s.number && !accept_loss {
            return msg(format!("the provider holds revision {} and the backup ends at {}: {} revision(s) made after the backup would be given up. Run again with --accept-loss only if that is what you want", held.number, s.number, held.number - s.number));
        }
        check_clock(ctx, &s, held.server_time)?;
        let st = chain_state(&s, ctx.now)?;
        // The new epoch comes from what this keeper knows: its own epoch (the backup's) and the
        // highest checkpoint it signed. What the provider's unsigned `head` says is not taken.
        // Whatever `head` says, the provider is asked for the checkpoint it stores: one this
        // keeper signed itself (its own signature is checked) raises the floor, and a `head` that
        // names a higher epoch than any such checkpoint is refused as unproven. Nothing is signed
        // before that.
        let mut known = s.epoch.max(s.highest_checkpoint.unwrap_or(0));
        let stored = ctx.p.stored_checkpoint(&id.0, known, &owner).await?;
        let proven = stored.and_then(|b| CheckpointBundle::decode(&b).ok()).and_then(|b| ct_topology::revision::apply_checkpoint_with(&st, &b, ctx.now, u64::MAX).ok().map(|_| b.checkpoint.body.epoch));
        if held.epoch > known && !ignore_head_epoch {
            match proven {
                Some(e) if e >= held.epoch => {}
                Some(e) => return msg(format!("the provider says it holds epoch {} but the newest checkpoint it can show with your signature is epoch {e}: the number is not proven. Nothing was signed. What you can do: use another provider, or run again with --ignore-head-epoch (the control plane then decides; a refusal keeps nothing)", held.epoch)),
                None => return msg(format!("the provider says it holds epoch {} but shows no checkpoint signed with your owner key for it: the number is not proven. Nothing was signed. A provider can name an epoch that does not exist; this stops the recovery for as long as it does. What you can do: use another provider (another control plane address), or run again with --ignore-head-epoch, which signs above what can be proven and lets the control plane decide: if it does hold a higher epoch it refuses, and nothing of the refused checkpoint is kept", held.epoch)),
            }
        }
        if let Some(e) = proven {
            known = known.max(e);
        }
        // A provider can withhold the checkpoint it holds, and then asking proves nothing. The epoch
        // is therefore also never below a floor that rises with time (minutes since a fixed date,
        // shifted left by 16 bits) plus 16 random bits. What holds: two recoveries from stale copies
        // pick the same epoch only if they fall in about the same minute (clocks may differ by up
        // to 5 minutes) AND draw the same 16 random bits, a chance of about 1 in 65536 per pair; it
        // is not impossible. An honest control plane refuses a repeated epoch in any case. Epochs
        // only rise and a checkpoint may jump (ADR-0029 D11); the number range (u64) is far from used.
        let mut r = [0u8; 2];
        OsRng.fill_bytes(&mut r);
        let epoch = (known + 1).max(epoch_floor(ctx.now) | u16::from_le_bytes(r) as u64);
        let before = s.clone();
        let mut signer = CheckpointSigner::new(Some(epoch - 1));
        let body = CheckpointBody {
            meta: Meta::current(),
            topology: id,
            epoch,
            number: st.number(),
            head: *st.head(),
            state_hash: st.snapshot().hash(),
            lease_secs: s.lease_secs,
            current_until: ctx.now + s.lease_secs,
            issued_at: ctx.now.max(st.seen()),
        };
        let cp = signer.sign(&owner, body, rnd32()).map_err(|e| KErr::Msg(e.to_string()))?;
        let cb = CheckpointBundle { checkpoint: cp, state: st.snapshot() };
        let issuer = ctx.issuer()?;
        let lease = ctx.hybrid(Role::Lease)?;
        s.issuer_delegation = encode(&delegation(&owner, id, KeyRole::Issuer, &issuer, epoch, ctx.now).encode());
        s.lease_delegation = encode(&delegation(&owner, id, KeyRole::Lease, &lease, epoch, ctx.now).encode());
        s.baseline = s.bundles.last().cloned().or(s.baseline.clone());
        s.checkpoint = Some(encode(&cb.encode()));
        s.bundles.clear();
        s.epoch = epoch;
        s.highest_checkpoint = signer.highest();
        s.recovered = false;
        s.checkpoint_unsent = true;
        s.recovery_before = Some(Box::new(before));
        s.save(&dir)?;
        ctx.crash("checkpoint_saved")?;
    }
    let cpb = decode(s.checkpoint.as_ref().ok_or_else(|| KErr::Msg("no checkpoint".into()))?).ok_or_else(|| KErr::Msg("checkpoint".into()))?;
    if let Err(e) = ctx.p.put_checkpoint(&id.0, &cpb, &owner).await {
        return match e {
            PErr::Refused { .. } => {
                // A refused checkpoint is not kept: the recovery goes back to where it started, only
                // remembering the epoch it signed (never signed twice), so it can be run again.
                let signed = s.epoch;
                let restored = if let Some(mut b) = s.recovery_before.take() {
                    b.highest_checkpoint = Some(b.highest_checkpoint.unwrap_or(0).max(signed));
                    b.save(&dir)?;
                    true
                } else {
                    false
                };
                let may = "The provider may keep the refused checkpoint: it is signed with your owner key and lists the machines and revoked keys of the backup, which may be older than what the provider holds. The next checkpoint has a higher epoch and replaces it for every reader that receives it; a reader the provider keeps it from stays on what it has.";
                if restored {
                    msg(format!("the control plane refused the checkpoint for epoch {signed} ({e}). It may hold a higher epoch than the backup knows: another keeper may have taken over, or the backup is old. The refused checkpoint was not kept here; the recovery is where it was and can be run again (it will use a higher epoch). {may} Look at what the control plane holds first"))
                } else {
                    msg(format!("the control plane refused the checkpoint for epoch {signed} ({e}). This state file was written before refused checkpoints could be put back, so the checkpoint IS kept here as it is and was not discarded: do not run recover again on it. Restore the backup onto a fresh scope (--scope) and run recover there; it will use a higher epoch. {may}"))
                }
            }
            e => Err(e.into()),
        };
    }
    s.recovery_before = None;
    s.checkpoint_unsent = false;
    s.save(&dir)?;
    drop(_l);
    // The admission list is empty until a revision of the new epoch: renew everything as is.
    let _l2 = ctx.lock()?;
    let mut s = State::load(&dir)?;
    let plan = base_plan(&s, PlanKind::Renewal);
    let d = difference(&s, &plan, ctx.now)?;
    let number = s.number + 1;
    let sp = StoredPlan { digest: encode(&plan_digest(number, &s.head, &plan)), shown: hash_of_difference(&d), number, prev: s.head.clone(), plan };
    sign_plan(ctx, &mut s, &sp).await
}

/// Call a deletion that was asked for with the login alone off. Owner step.
pub async fn keep<P: Provider>(ctx: &Ctx<'_, P>) -> KResult<()> {
    let _l = ctx.lock()?;
    let s = State::load(&ctx.dir())?;
    let owner = ctx.owner()?;
    ctx.p.keep(&topology_id(&s)?.0, &owner).await?;
    Ok(())
}

/// Remove the topology at the provider for good. Owner step, after a retirement.
pub async fn erase<P: Provider>(ctx: &Ctx<'_, P>, login: &str) -> KResult<()> {
    let _l = ctx.lock()?;
    let s = State::load(&ctx.dir())?;
    if !s.slots.is_empty() {
        return msg("retire the topology first: places are still filled");
    }
    let owner = ctx.owner()?;
    ctx.p.delete(&topology_id(&s)?.0, &owner, login).await?;
    Ok(())
}

pub fn status_line(dir: &Path) -> KResult<String> {
    let s = State::load(dir)?;
    Ok(format!("epoch {} revision {} machines {} waiting claims {} pending {} backup {}", s.epoch, s.number, s.slots.len(), s.awaiting.len(), s.pending.is_some(), if s.backup_verified { if s.backup_generation == Some(s.generation) { "current" } else { "older than the state" } } else { "none" }))
}

/// Where the owner key is, in words: on this machine next to the daily keys, or kept apart.
/// Said wherever the owner key is kept apart.
pub const OWNER_APART_WARNING: &str = "If that place is lost and a daily key is stolen, nobody can repair or recover this topology: only the owner key can. Keep it on a medium you will still have, and a second copy of it elsewhere.";

pub fn owner_key_where(keys: &Store, scope: &str) -> String {
    match keys.exists(scope, Role::Owner) {
        Ok(true) => "owner key: ON THIS MACHINE next to the daily keys (and in every backup made here); `topology keeper owner-key export --to <dir> --remove-local` keeps it apart".into(),
        Ok(false) => format!("owner key: not on this machine (kept apart); the steps that need it take --owner-keys-dir <dir>. {OWNER_APART_WARNING}"),
        Err(e) => format!("owner key: cannot be looked at ({e})"),
    }
}

/// Keep the owner key apart: write it to `to` (another place, e.g. a removable medium), read it
/// back from there and compare, and only then, if asked, remove it from this machine. The daily
/// work needs no owner key; the few steps that do take `--owner-keys-dir`.
pub fn export_owner_key(keys: &Store, scope: &str, to: &Store, remove_local: bool) -> KResult<String> {
    let k = keys.load::<64>(scope, Role::Owner)?;
    to.import(scope, Role::Owner, k.expose())?;
    let back = to.load::<64>(scope, Role::Owner)?;
    if back.expose() != k.expose() {
        return msg("the key read back from the other place is not the key that was written: it was not removed here; do not rely on that copy");
    }
    let local = keys.path(scope, Role::Owner)?;
    if remove_local {
        std::fs::remove_file(&local).map_err(|e| KErr::Msg(format!("{}: {e}", local.display())))?;
        Ok(format!("the owner key was written to the other place, read back and found equal, and removed from this machine. A backup made here no longer holds the key, but older backups still do: destroy them or keep them as safely as the key itself. {OWNER_APART_WARNING}"))
    } else {
        Ok("the owner key was written to the other place and read back: it is equal. It is still on this machine too; run again with --remove-local to remove it here.".into())
    }
}

pub fn fingerprint_of(holder: &[u8; 32], noise: &[u8; 32], mlkem: &[u8], author: &[u8]) -> String {
    key_fingerprint(holder, noise, mlkem, author)
}
