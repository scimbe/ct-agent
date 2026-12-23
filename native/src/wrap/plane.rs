//! The byte store between `expose` and `wrap`, and the revocation list.
//!
//! A member needs four things before its first session: the channel's manifest, its
//! invitation, a place to leave its redemption request, and the grant that answers it. All
//! four are bytes that verify on their own (the manifest against the channel id in the invite
//! code, the invitation and the grant against the operator key the manifest carries, the
//! request by a MAC only the provider can check), so the store that passes them along needs
//! no trust and holds no key.
//!
//! There is **one** HTTP contract for that store, the control plane's
//! (`ct_control_plane::wrap`), and this module has every end of it:
//!
//! ```text
//! GET  /wrap/v1/channels/{channel}/manifest                     {manifest, serial}
//! GET  /wrap/v1/channels/{channel}/invitations/{commit}         {invitation}
//! POST /wrap/v1/redemptions  {request}                          {status: pending|issued|rejected}
//! GET  /wrap/v1/channels/{channel}/redemptions/{commit}/{holder} {status, grant?}
//! GET  /wrap/v1/channels/{channel}/revocations                  {revocations, issued_at}
//! ```
//!
//! `{channel}`, `{commit}` and `{holder}` are 64 hex digits; every byte field is the binary
//! encoding of `ct_common::ctwrap` in lowercase hex inside JSON; a refusal is an HTTP status
//! with a line of text. Three ends:
//!
//! - [`router`]: the store inside a running `expose` that serves its channel itself. Requests
//!   are answered by the process that holds the operator key and the journal.
//! - [`PlaneClient`]: the asking end in `wrap`. It does not know, and does not need to know,
//!   whether the URL in the invite code is an `expose` or a control plane.
//! - [`OwnerClient`] and [`publish`]: an `expose` configured with `control_plane` runs no
//!   store of its own. It registers the manifest there, uploads invitations, collects the
//!   deposited redemption requests, answers each with a grant it signs at that moment (or a
//!   rejection), and uploads the signed revocation list. The control plane stores bytes; the
//!   operator key and the journal never leave the provider's host. Every one of these
//!   requests is signed with the operator key, Ed25519 and ML-DSA-65
//!   ([`ct_common::ctwrap::request`]); the account's login is sent once, when a channel id is
//!   registered for the first time, and authenticates nothing by itself.
//!
//! A member refuses a revocation list older than [`REVOCATION_MAX_AGE`], so withholding the
//! current list ends its sessions instead of extending them.

use std::collections::{HashMap, HashSet};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::Duration;

use axum::extract::{DefaultBodyLimit, Path, State};
use axum::http::StatusCode;
use axum::routing::{get, post};
use axum::{Json, Router};
use ct_common::channel::ChannelId;
use ct_common::ctwrap::channel_id::{WrapChannelDescriptor, WrapManifest};
use ct_common::ctwrap::e2e::WindowKemGate;
use ct_common::ctwrap::grant::SignedChannelGrantV2;
use ct_common::ctwrap::hybrid_sig::HybridSigningKey;
use ct_common::ctwrap::request::{Purpose, RequestAuth, AUTH_HEADER, ENDORSE_HEADER};
use ct_common::ctwrap::invite::{issue_grant, InviteError, JournalEntry, MemoryJournal, RedeemRequest, RedemptionJournal};
pub use ct_common::ctwrap::revocation::RevocationList;
use ed25519_dalek::Signer;
use rand::rngs::OsRng;
use serde_json::{json, Value};
use tokio::sync::watch;

use super::fwd::FwdStats;
use super::state::{lock, unhex, ExposeState, Journal};
use crate::codec::{hex_decode, hex_encode, now_unix};

/// Path prefix of the public routes.
pub const PUBLIC_BASE: &str = "/wrap/v1";
/// Path prefix of the owner routes of a control plane.
pub const OWNER_BASE: &str = "/me/wrap/channels";
/// Largest body either end accepts.
pub const MAX_BODY: usize = 256 * 1024;
/// A member refuses a revocation list signed longer ago than this.
pub const REVOCATION_MAX_AGE: Duration = Duration::from_secs(30);
/// How often both sides look at the revocation state again while a session is up.
pub const REVOCATION_RECHECK: Duration = Duration::from_secs(5);
/// How often an `expose` uploads a freshly signed revocation list to its control plane when
/// nothing changed. A change is uploaded at once.
pub const REVOCATION_PUBLISH: Duration = Duration::from_secs(3);

// ---- what a running expose shares between its listeners ---------------------------------

/// Counters of a running `expose` or `wrap`, shown by `status`.
#[derive(Debug, Default)]
pub struct Counters {
    /// Sessions that reached `Established`.
    pub established: AtomicU64,
    /// Handshakes refused before `Established`.
    pub refused: AtomicU64,
    /// Sessions up right now.
    pub sessions: AtomicU64,
    /// Sessions ended because the member's grant was revoked or expired.
    pub revoked: AtomicU64,
    /// Key changes: sessions ended to be rebuilt with fresh keys, and in-band renewals.
    pub rekeys: AtomicU64,
    /// Of those: key changes inside a running session (in-band renewals). No stream noticed.
    pub renewed_inband: AtomicU64,
    /// Of those: sessions that used up their rekey drain limit, so that the streams they
    /// still carried were reset (enforced on this side, or by the peer and seen here).
    pub drain_forced: AtomicU64,
    /// Grants issued.
    pub redemptions: AtomicU64,
}

fn kem_window() -> u64 {
    now_unix() / 10
}

/// A cached browser grant: when it was signed, the lifetime asked for, its bytes.
type WebGrant = (u64, u64, Vec<u8>);

/// Everything the listeners of one running `expose` share.
pub struct Shared {
    /// Keys and configuration.
    pub state: ExposeState,
    /// What the channel id commits to.
    pub descriptor: WrapChannelDescriptor,
    /// The channel id.
    pub channel: ChannelId,
    /// The journal. Extended only under the directory lock.
    pub journal: Mutex<Journal>,
    /// Bumped whenever the set of revoked grants changed.
    pub revocations: watch::Sender<u64>,
    /// The signed manifest.
    pub manifest: Vec<u8>,
    /// Its serial.
    pub manifest_serial: u64,
    /// This side's own grant, re-signed from time to time.
    pub own_grant: RwLock<Vec<u8>>,
    /// Rate limit in front of the KEM: per source address and in total, per 10 s.
    pub gate: WindowKemGate<fn() -> u64>,
    /// Stream counters over all sessions.
    pub stats: Arc<FwdStats>,
    /// Session counters.
    pub counters: Counters,
    /// `--observe`: record what members ask for, open nothing.
    pub observe: bool,
    /// Unix time of the last complete round of publishing at the control plane; 0 before the
    /// first, and always 0 for an `expose` that serves its channel itself.
    pub published_at: AtomicU64,
    /// Unix time a leg was last parked at an edge relay (or a member paired to one); 0 if never.
    pub relay_parked_at: AtomicU64,
    signed_revocations: Mutex<Option<(u64, u64, Vec<u8>)>>,
    redeem_budget: Mutex<RedeemBudget>,
    /// The newest short-lived grant of each member of the browser entrance: member, when it
    /// was signed, the lifetime that was asked for, its bytes. Asked again for the same
    /// lifetime within a quarter of it, a member gets the same bytes: no signature and no
    /// journal line per request.
    web_grants: Mutex<HashMap<[u8; 32], WebGrant>>,
}

/// Why a member did not get a further grant.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RenewRefusal {
    /// The grant shown is not one this journal issued.
    NotAMember,
    /// The member's grant was revoked, or membership has run out.
    Ended,
    /// The journal could not be read or written, or the grant could not be signed.
    Unavailable,
}

/// Handshakes one source address may start per 10 s.
pub const HANDSHAKES_PER_SOURCE: u32 = 20;
/// Handshakes all sources together may start per 10 s.
pub const HANDSHAKES_TOTAL: u32 = 400;
/// Redemptions that reach the signature checks per 10 s, all sources together: a backstop for
/// what costs crypto, no longer the first line (F15).
const REDEMPTIONS_PER_WINDOW: u32 = 40;
/// ... one source address may make per 10 s.
pub const REDEMPTIONS_PER_SOURCE: u32 = 8;
/// ... against one invitation (its seed commitment) per 10 s, whatever the source.
pub const REDEMPTIONS_PER_INVITATION: u32 = 8;
/// Distinct sources and invitations remembered per window; beyond it the window's table is full
/// and an unseen key is refused (its own window ends in 10 s).
const REDEMPTION_TABLE_MAX: usize = 4096;

/// The redemption budget of one 10 s window.
#[derive(Default)]
struct RedeemBudget {
    window: u64,
    total: u32,
    sources: std::collections::HashMap<std::net::IpAddr, u32>,
    invitations: std::collections::HashMap<[u8; 32], u32>,
}

impl Shared {
    /// Assemble the shared state of an `expose` about to run.
    pub fn new(state: ExposeState, observe: bool) -> std::io::Result<Arc<Self>> {
        let descriptor = state.descriptor();
        let channel = descriptor.channel_id();
        let journal = Journal::open(&state.dir)?;
        let manifest = state.manifest_bytes()?;
        let manifest_serial = WrapManifest::decode(&manifest)
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, format!("manifest.bin: {e}")))?
            .body
            .serial;
        let own = state.own_grant(now_unix() + OWN_GRANT_LIFETIME.as_secs())?.encode();
        Ok(Arc::new(Self {
            descriptor,
            channel,
            journal: Mutex::new(journal),
            revocations: watch::channel(0).0,
            manifest,
            manifest_serial,
            own_grant: RwLock::new(own),
            gate: WindowKemGate::new(HANDSHAKES_PER_SOURCE, HANDSHAKES_TOTAL, kem_window as fn() -> u64),
            stats: Arc::new(FwdStats::default()),
            counters: Counters::default(),
            observe,
            published_at: AtomicU64::new(0),
            relay_parked_at: AtomicU64::new(0),
            signed_revocations: Mutex::new(None),
            redeem_budget: Mutex::new(RedeemBudget::default()),
            web_grants: Mutex::new(HashMap::new()),
            state,
        }))
    }

    fn journal(&self) -> std::sync::MutexGuard<'_, Journal> {
        self.journal.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Whether the grant with `digest` is revoked, as of the last look at the journal.
    pub fn is_revoked(&self, digest: &[u8; 32]) -> bool {
        self.journal().is_revoked(digest)
    }

    /// Read what another process appended to the journal; tell the sessions if a grant was
    /// revoked. Called once a second by the running `expose`.
    pub fn refresh(&self) -> std::io::Result<()> {
        let mut journal = self.journal();
        self.reload(&mut journal)
    }

    /// Read what was appended to the journal, and tell the sessions and the publisher if the
    /// set of revoked grants changed by it. Every reload of a running `expose` goes through
    /// here: whichever path reads a revocation first is the one that announces it.
    fn reload(&self, journal: &mut Journal) -> std::io::Result<()> {
        let before = journal.revoked();
        journal.reload()?;
        if before != journal.revoked() {
            self.revocations.send_modify(|g| *g += 1);
        }
        Ok(())
    }

    /// The current own grant.
    pub fn own_grant(&self) -> Vec<u8> {
        self.own_grant.read().unwrap_or_else(std::sync::PoisonError::into_inner).clone()
    }

    /// Sign a new own grant (it expires, like every grant).
    pub fn renew_own_grant(&self) -> std::io::Result<()> {
        let fresh = self.state.own_grant(now_unix() + OWN_GRANT_LIFETIME.as_secs())?.encode();
        *self.own_grant.write().unwrap_or_else(std::sync::PoisonError::into_inner) = fresh;
        Ok(())
    }

    /// The signed revocation list, at most two seconds old.
    pub fn revocation_list(&self) -> Result<Vec<u8>, String> {
        let now = now_unix();
        let generation = *self.revocations.borrow();
        let mut cache = self.signed_revocations.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some((at, gen, bytes)) = cache.as_ref() {
            if *gen == generation && now.saturating_sub(*at) < 2 {
                return Ok(bytes.clone());
            }
        }
        let list = RevocationList { channel: self.channel, issued_at: now, digests: self.journal().revoked() };
        let bytes = list.sign(&self.state.operator, &mut OsRng).map_err(|e| e.to_string())?;
        *cache = Some((now, generation, bytes.clone()));
        Ok(bytes)
    }

    /// The signed invitation with this seed commitment, for the browser entrance: `None` if
    /// there is none or it was withdrawn. `expose invite` and `expose revoke` are other
    /// processes; what they appended to the journal counts from the moment they return, not
    /// from this process's next look at it.
    pub fn invitation(&self, commit: &[u8; 32]) -> Option<Vec<u8>> {
        {
            let mut journal = self.journal();
            self.reload(&mut journal).ok()?;
            if matches!(journal.lookup(commit), None | Some(JournalEntry::Revoked { .. })) {
                return None;
            }
        }
        std::fs::read(self.state.dir.join("invitations").join(hex_encode(commit))).ok()
    }

    /// Charge one redemption attempt against its source, its invitation and the global backstop.
    /// Called only for a request that names an invitation this journal knows (F15): a flood of
    /// requests for invitations that do not exist, which anyone can send, never reaches it.
    fn redemption_allowed(&self, source: Option<std::net::IpAddr>, commit: &[u8; 32]) -> bool {
        let window = kem_window();
        let mut b = self.redeem_budget.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        if b.window != window {
            *b = RedeemBudget { window, ..RedeemBudget::default() };
        }
        let charge = |count: &mut u32, limit: u32| {
            *count += 1;
            *count <= limit
        };
        let by_invitation = if b.invitations.len() >= REDEMPTION_TABLE_MAX && !b.invitations.contains_key(commit) {
            false
        } else {
            charge(b.invitations.entry(*commit).or_insert(0), REDEMPTIONS_PER_INVITATION)
        };
        let by_source = match source {
            None => true,
            Some(ip) if b.sources.len() >= REDEMPTION_TABLE_MAX && !b.sources.contains_key(&ip) => false,
            Some(ip) => charge(b.sources.entry(ip).or_insert(0), REDEMPTIONS_PER_SOURCE),
        };
        if !(by_invitation && by_source) {
            return false;
        }
        b.total += 1;
        b.total <= REDEMPTIONS_PER_WINDOW
    }

    /// [`redeem_from`](Self::redeem_from) for a request whose source is not known (a request a
    /// control plane deposited): it is charged to its invitation and the global backstop only.
    pub fn redeem(&self, body: &[u8]) -> (StatusCode, Vec<u8>) {
        self.redeem_from(body, None)
    }

    /// Whether the journal has an entry for the invitation with this seed commitment (looked at
    /// again after a reload, as `expose invite` is another process).
    fn knows_invitation(&self, commit: &[u8; 32]) -> bool {
        let mut journal = self.journal();
        if journal.lookup(commit).is_some() {
            return true;
        }
        self.reload(&mut journal).is_ok() && journal.lookup(commit).is_some()
    }

    /// Answer a redemption request: issue the grant, or keep the request for `expose confirm`.
    /// `source` is who sent it, when that is known: the budget is per source, per invitation and,
    /// as a backstop, global, and it is charged only once the invitation is one of this journal's.
    pub fn redeem_from(&self, body: &[u8], source: Option<std::net::IpAddr>) -> (StatusCode, Vec<u8>) {
        let Ok(request) = RedeemRequest::decode(body) else {
            return (StatusCode::BAD_REQUEST, b"malformed request".to_vec());
        };
        if request.invitation.invitation.channel != self.channel {
            return (StatusCode::NOT_FOUND, b"unknown channel".to_vec());
        }
        let commit = request.invitation.invitation.seed_commit;
        // An invitation this journal never issued is refused as before, without costing anyone
        // else a share of the budget: the channel id is public, so anybody can send these.
        if !self.knows_invitation(&commit) {
            return (StatusCode::FORBIDDEN, b"refused".to_vec());
        }
        if !self.redemption_allowed(source, &commit) {
            return (StatusCode::TOO_MANY_REQUESTS, b"busy".to_vec());
        }
        let Ok(_lock) = lock(&self.state.dir) else {
            return (StatusCode::SERVICE_UNAVAILABLE, b"journal unavailable".to_vec());
        };
        let mut journal = self.journal();
        if self.reload(&mut journal).is_err() {
            return (StatusCode::SERVICE_UNAVAILABLE, b"journal unavailable".to_vec());
        }
        let now = now_unix();
        if self.state.confirm && matches!(journal.lookup(&commit), Some(JournalEntry::Issued { .. })) {
            // Authenticate the request without spending the invitation: the same check
            // against a copy of the entry. Only then is it kept for the provider to see.
            let Some(entry) = journal.lookup(&commit) else {
                return (StatusCode::FORBIDDEN, b"refused".to_vec());
            };
            let mut scratch = MemoryJournal::new();
            if scratch.record_issued(&commit, entry.redeem_key()).is_err()
                || issue_grant(&self.state.operator, &self.descriptor, &request, &mut scratch, now, &mut OsRng).is_err()
            {
                return (StatusCode::FORBIDDEN, b"refused".to_vec());
            }
            return match journal.record_pending(&commit, body) {
                Ok(()) => (StatusCode::ACCEPTED, b"waiting for the provider's confirmation".to_vec()),
                Err(_) => (StatusCode::SERVICE_UNAVAILABLE, b"journal unavailable".to_vec()),
            };
        }
        match issue_grant(&self.state.operator, &self.descriptor, &request, &mut *journal, now, &mut OsRng) {
            Ok(issued) => {
                if !issued.replayed {
                    self.counters.redemptions.fetch_add(1, Ordering::Relaxed);
                    eprintln!(
                        "ct-agent expose: invitation {} redeemed by holder {}",
                        &hex_encode(&commit)[..12],
                        &hex_encode(&issued.grant.grant.base.holder)[..12]
                    );
                }
                (StatusCode::OK, issued.grant.encode())
            }
            Err(InviteError::AlreadyRedeemed) => (StatusCode::CONFLICT, b"already redeemed".to_vec()),
            Err(InviteError::Revoked) | Err(InviteError::Expired) => (StatusCode::GONE, b"invitation withdrawn or expired".to_vec()),
            Err(InviteError::Journal) => (StatusCode::SERVICE_UNAVAILABLE, b"journal unavailable".to_vec()),
            // One answer for everything else: an unknown invitation, a wrong proof, a bad
            // signature. Nothing here tells a guesser which.
            Err(_) => (StatusCode::FORBIDDEN, b"refused".to_vec()),
        }
    }
}

impl Shared {
    /// A grant of `lifetime` seconds for the member that holds `shown` (a grant of this
    /// journal's: the one of the redemption or an earlier renewal), never past the end of the
    /// membership the invitation set. The browser entrance hands these out: at redemption and
    /// over an established session. A revoked member gets none.
    pub fn member_grant(&self, shown: &SignedChannelGrantV2, lifetime: u64) -> Result<Vec<u8>, RenewRefusal> {
        let now = now_unix();
        let digest = shown.digest();
        {
            // What another process appended (a revocation, above all) counts from now.
            let mut journal = self.journal();
            self.reload(&mut journal).map_err(|_| RenewRefusal::Unavailable)?;
            let member = journal.member_of(&digest).ok_or(RenewRefusal::NotAMember)?;
            if journal.member_revoked(&member) {
                return Err(RenewRefusal::Ended);
            }
            let cache = self.web_grants.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
            if let Some((signed_at, asked, bytes)) = cache.get(&member) {
                // The answer to the same question, asked again a moment later (a lost answer,
                // a second tab): the same bytes, no signature and no journal line.
                if *asked == lifetime && now.saturating_sub(*signed_at) < (lifetime / 4).max(1) {
                    return Ok(bytes.clone());
                }
            }
        }
        // A signature and an fsync, under the lock every writer of the journal takes: "not
        // revoked" is true at the moment this grant comes into existence.
        let _lock = lock(&self.state.dir).map_err(|_| RenewRefusal::Unavailable)?;
        let mut journal = self.journal();
        self.reload(&mut journal).map_err(|_| RenewRefusal::Unavailable)?;
        let member = journal.member_of(&digest).ok_or(RenewRefusal::NotAMember)?;
        if journal.member_revoked(&member) {
            return Err(RenewRefusal::Ended);
        }
        let until = journal
            .grant(&member)
            .and_then(|g| SignedChannelGrantV2::decode(g).ok())
            .map(|g| g.grant.base.expires_at)
            .ok_or(RenewRefusal::NotAMember)?;
        if now >= until {
            return Err(RenewRefusal::Ended);
        }
        let mut claims = shown.grant.clone();
        claims.base.expires_at = (now + lifetime).min(until);
        let fresh = SignedChannelGrantV2::sign(claims, &self.state.operator, &mut OsRng).map_err(|_| RenewRefusal::Unavailable)?;
        journal.record_renewed(&member, &fresh.digest(), fresh.grant.base.expires_at).map_err(|_| RenewRefusal::Unavailable)?;
        let bytes = fresh.encode();
        let mut cache = self.web_grants.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        cache.retain(|_, (signed_at, asked, _)| now.saturating_sub(*signed_at) < *asked);
        cache.insert(member, (now, lifetime, bytes.clone()));
        Ok(bytes)
    }
}

/// Lifetime of the accepting side's own grant; it is re-signed every [`OWN_GRANT_RENEW`].
pub const OWN_GRANT_LIFETIME: Duration = Duration::from_secs(7 * 86_400);
/// How often a running `expose` re-signs its own grant.
pub const OWN_GRANT_RENEW: Duration = Duration::from_secs(86_400);

/// Issue the grant for a request that waited for confirmation. Runs in the `expose confirm`
/// command, under the directory lock.
pub fn confirm_pending(state: &ExposeState, journal: &mut Journal, commit: &[u8; 32]) -> Result<Vec<u8>, String> {
    let Some(request) = journal.pending(commit).map(<[u8]>::to_vec) else {
        return Err("no redemption is waiting under this id".to_string());
    };
    let request = RedeemRequest::decode(&request).map_err(|e| format!("stored request: {e}"))?;
    let issued = issue_grant(&state.operator, &state.descriptor(), &request, journal, now_unix(), &mut OsRng)
        .map_err(|e| format!("cannot issue the grant: {e}"))?;
    Ok(issued.grant.encode())
}

// ---- the serving end ------------------------------------------------------------------

fn channel_matches(shared: &Shared, channel: &str) -> bool {
    hex_decode::<32>(channel).is_some_and(|c| c == shared.channel.0)
}

type Api = Result<Json<Value>, (StatusCode, String)>;

fn refusal(code: StatusCode, text: &str) -> (StatusCode, String) {
    (code, text.to_string())
}

fn not_found() -> (StatusCode, String) {
    refusal(StatusCode::NOT_FOUND, "not found")
}

async fn get_manifest(State(shared): State<Arc<Shared>>, Path(channel): Path<String>) -> Api {
    if !channel_matches(&shared, &channel) {
        return Err(not_found());
    }
    Ok(Json(json!({ "manifest": hex_encode(&shared.manifest), "serial": shared.manifest_serial })))
}

async fn get_invitation(State(shared): State<Arc<Shared>>, Path((channel, commit)): Path<(String, String)>) -> Api {
    let Some(commit) = hex_decode::<32>(&commit).filter(|_| channel_matches(&shared, &channel)) else {
        return Err(not_found());
    };
    match std::fs::read(shared.state.dir.join("invitations").join(hex_encode(&commit))) {
        Ok(bytes) => Ok(Json(json!({ "invitation": hex_encode(&bytes) }))),
        Err(_) => Err(not_found()),
    }
}

#[derive(serde::Deserialize)]
struct DepositReq {
    request: String,
}

async fn post_redemption(
    State(shared): State<Arc<Shared>>,
    axum::extract::ConnectInfo(peer): axum::extract::ConnectInfo<std::net::SocketAddr>,
    Json(req): Json<DepositReq>,
) -> Api {
    let Some(body) = unhex(&req.request) else {
        return Err(refusal(StatusCode::BAD_REQUEST, "malformed request"));
    };
    // Two signature checks and an fsync: not on the reactor.
    let (status, answer) = tokio::task::spawn_blocking(move || shared.redeem_from(&body, Some(peer.ip())))
        .await
        .unwrap_or((StatusCode::INTERNAL_SERVER_ERROR, b"internal error".to_vec()));
    match status {
        // The grant itself is fetched from the status route, by commitment and holder, the
        // same way as from a control plane.
        StatusCode::OK => Ok(Json(json!({ "status": "issued" }))),
        StatusCode::ACCEPTED => Ok(Json(json!({ "status": "pending" }))),
        other => Err((other, String::from_utf8_lossy(&answer).into_owned())),
    }
}

async fn get_redemption(
    State(shared): State<Arc<Shared>>,
    Path((channel, commit, holder)): Path<(String, String, String)>,
) -> Api {
    let (Some(commit), Some(holder)) = (hex_decode::<32>(&commit), hex_decode::<32>(&holder)) else {
        return Err(not_found());
    };
    if !channel_matches(&shared, &channel) {
        return Err(not_found());
    }
    let journal = shared.journal();
    if let Some(grant) = journal.grant(&commit) {
        // Somebody who knows a commitment but is not the holder it was redeemed for learns
        // nothing here, not even that it was redeemed.
        let Ok(signed) = SignedChannelGrantV2::decode(grant) else {
            return Err(refusal(StatusCode::INTERNAL_SERVER_ERROR, "internal error"));
        };
        if signed.grant.base.holder != holder {
            return Err(not_found());
        }
        if journal.is_revoked(&signed.digest()) {
            return Ok(Json(json!({ "status": "revoked" })));
        }
        return Ok(Json(json!({ "status": "issued", "grant": hex_encode(grant) })));
    }
    if journal.pending(&commit).and_then(|p| RedeemRequest::decode(p).ok()).is_some_and(|r| r.holder == holder) {
        return Ok(Json(json!({ "status": "pending" })));
    }
    Err(not_found())
}

async fn get_revocations(State(shared): State<Arc<Shared>>, Path(channel): Path<String>) -> Api {
    if !channel_matches(&shared, &channel) {
        return Err(not_found());
    }
    match tokio::task::spawn_blocking(move || shared.revocation_list()).await {
        Ok(Ok(bytes)) => {
            let issued_at = bytes.get(36..44).and_then(|b| <[u8; 8]>::try_from(b).ok()).map(u64::from_le_bytes).unwrap_or(0);
            Ok(Json(json!({ "revocations": hex_encode(&bytes), "issued_at": issued_at })))
        }
        _ => Err(refusal(StatusCode::SERVICE_UNAVAILABLE, "unavailable")),
    }
}

/// The byte store of one running `expose`: the public routes of the contract, for its channel.
pub fn router(shared: Arc<Shared>) -> Router {
    Router::new()
        .route(&format!("{PUBLIC_BASE}/channels/:channel/manifest"), get(get_manifest))
        .route(&format!("{PUBLIC_BASE}/channels/:channel/invitations/:commit"), get(get_invitation))
        .route(&format!("{PUBLIC_BASE}/redemptions"), post(post_redemption))
        .route(&format!("{PUBLIC_BASE}/channels/:channel/redemptions/:commit/:holder"), get(get_redemption))
        .route(&format!("{PUBLIC_BASE}/channels/:channel/revocations"), get(get_revocations))
        .layer(DefaultBodyLimit::max(64 * 1024))
        .with_state(shared)
}

// ---- the asking end -------------------------------------------------------------------

/// Why a request to the byte store did not yield the object.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PlaneError {
    /// No answer (connection refused, timeout, a 5xx).
    Unreachable(String),
    /// The store answered with a refusal: the HTTP status and its text.
    Refused(u16, String),
}

impl std::fmt::Display for PlaneError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            PlaneError::Unreachable(e) => write!(f, "byte store unreachable: {e}"),
            PlaneError::Refused(code, text) => write!(f, "byte store answered {code}: {text}"),
        }
    }
}

/// The answer to a redemption request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Redeemed {
    /// The grant.
    Grant(Vec<u8>),
    /// The provider has to confirm first; ask again with [`PlaneClient::grant`].
    Pending,
}

fn http_client() -> Result<reqwest::Client, String> {
    // The process default must be the provider with this build's key-exchange policy. If
    // another one got there first, a TLS client built here would silently run on that
    // one: refuse instead of guessing.
    if !ct_common::tls_provider::install_default() {
        return Err("the process-wide TLS provider is not the one of this build (another was installed first); refusing to open a TLS connection on an unknown key-exchange policy".to_string());
    }
    reqwest::Client::builder()
        .timeout(Duration::from_secs(8))
        .connect_timeout(Duration::from_secs(4))
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .map_err(|e| e.to_string())
}

fn checked_url(cp_url: &str) -> Result<String, String> {
    if !(cp_url.starts_with("http://") || cp_url.starts_with("https://")) {
        return Err(format!("{cp_url:?} is not an http(s) URL"));
    }
    Ok(cp_url.trim_end_matches('/').to_string())
}

async fn finish(response: Result<reqwest::Response, reqwest::Error>) -> Result<(u16, Vec<u8>), PlaneError> {
    let mut response = response.map_err(|e| PlaneError::Unreachable(e.without_url().to_string()))?;
    let status = response.status().as_u16();
    let mut body = Vec::new();
    while let Some(chunk) = response.chunk().await.map_err(|e| PlaneError::Unreachable(e.without_url().to_string()))? {
        if body.len() + chunk.len() > MAX_BODY {
            return Err(PlaneError::Unreachable("answer larger than the limit".to_string()));
        }
        body.extend_from_slice(&chunk);
    }
    match status {
        200 | 202 => Ok((status, body)),
        // What the server says about its own failure is the one thing an operator can act on.
        500..=599 => Err(PlaneError::Unreachable(match server_text(&body) {
            text if text.is_empty() => format!("status {status}"),
            text => format!("status {status}: {text}"),
        })),
        _ => Err(PlaneError::Refused(status, server_text(&body))),
    }
}

/// The first 120 printable characters of an error answer.
fn server_text(body: &[u8]) -> String {
    String::from_utf8_lossy(body).chars().filter(|c| !c.is_control()).take(120).collect()
}

fn answer(body: &[u8]) -> Result<Value, PlaneError> {
    serde_json::from_slice(body).map_err(|_| PlaneError::Unreachable("the answer is not JSON of this interface".to_string()))
}

fn hex_field(value: &Value, field: &str) -> Result<Vec<u8>, PlaneError> {
    value
        .get(field)
        .and_then(Value::as_str)
        .and_then(unhex)
        .ok_or_else(|| PlaneError::Unreachable(format!("the answer has no hex field {field:?}")))
}

/// The asking end of the byte store, for one channel.
#[derive(Clone)]
pub struct PlaneClient {
    url: String,
    channel: String,
    http: reqwest::Client,
}

impl PlaneClient {
    /// A client for `channel` at `cp_url`.
    pub fn new(cp_url: &str, channel: &ChannelId) -> Result<Self, String> {
        Ok(Self { url: checked_url(cp_url)?, channel: hex_encode(&channel.0), http: http_client()? })
    }

    async fn fetch(&self, path: &str) -> Result<Value, PlaneError> {
        let sent = self.http.get(format!("{}{PUBLIC_BASE}/channels/{}/{path}", self.url, self.channel)).send().await;
        answer(&finish(sent).await?.1)
    }

    /// The signed manifest.
    pub async fn manifest(&self) -> Result<Vec<u8>, PlaneError> {
        hex_field(&self.fetch("manifest").await?, "manifest")
    }

    /// The signed invitation with the seed commitment `commit`.
    pub async fn invitation(&self, commit: &[u8; 32]) -> Result<Vec<u8>, PlaneError> {
        hex_field(&self.fetch(&format!("invitations/{}", hex_encode(commit))).await?, "invitation")
    }

    /// Deposit a redemption request (its binary encoding). If the answer is "issued", the
    /// grant is fetched right away.
    pub async fn redeem(&self, request: Vec<u8>) -> Result<Redeemed, PlaneError> {
        let sent = self
            .http
            .post(format!("{}{PUBLIC_BASE}/redemptions", self.url))
            .json(&json!({ "request": hex_encode(&request) }))
            .send()
            .await;
        let value = answer(&finish(sent).await?.1)?;
        match value.get("status").and_then(Value::as_str) {
            Some("issued") => {
                let decoded = RedeemRequest::decode(&request)
                    .map_err(|_| PlaneError::Unreachable("a grant was issued for a request that does not decode".to_string()))?;
                self.grant(&decoded.invitation.invitation.seed_commit, &decoded.holder).await
            }
            Some("pending") => Ok(Redeemed::Pending),
            Some("rejected") => Err(rejected(&value)),
            _ => Err(PlaneError::Unreachable("the answer names no status of this interface".to_string())),
        }
    }

    /// The grant for the invitation `commit` redeemed by `holder`, once issued.
    pub async fn grant(&self, commit: &[u8; 32], holder: &[u8; 32]) -> Result<Redeemed, PlaneError> {
        let value = self.fetch(&format!("redemptions/{}/{}", hex_encode(commit), hex_encode(holder))).await?;
        match value.get("status").and_then(Value::as_str) {
            Some("issued") => Ok(Redeemed::Grant(hex_field(&value, "grant")?)),
            Some("pending") => Ok(Redeemed::Pending),
            Some("rejected") => Err(rejected(&value)),
            Some("revoked") => Err(PlaneError::Refused(410, "the grant was revoked".to_string())),
            _ => Err(PlaneError::Unreachable("the answer names no status of this interface".to_string())),
        }
    }

    /// The signed revocation list (not yet verified).
    pub async fn revocations(&self) -> Result<Vec<u8>, PlaneError> {
        hex_field(&self.fetch("revocations").await?, "revocations")
    }
}

fn rejected(value: &Value) -> PlaneError {
    let reason = value.get("reason").and_then(Value::as_str).unwrap_or("refused");
    PlaneError::Refused(403, format!("the provider rejected the request: {}", reason.chars().take(60).collect::<String>()))
}

// ---- an expose that publishes to a control plane -------------------------------------

/// The owner's end of a control plane, for one channel: what an `expose` configured with
/// `control_plane` uses instead of a store of its own.
///
/// Every request is signed with the channel's operator key: a hybrid signature (Ed25519 and
/// ML-DSA-65) over method, path, body hash, the time and a fresh nonce. That signature is the
/// authentication. The provider's login (`ct-agent login`, or `CT_OIDC_TOKEN` /
/// `CT_OIDC_TOKEN_FILE` for a service) is an RS256 token and is sent in one case only: when
/// the control plane says it does not know the channel id yet and needs to know which
/// account to count it against.
#[derive(Clone)]
pub struct OwnerClient {
    url: String,
    channel: String,
    http: reqwest::Client,
    token: Arc<tokio::sync::Mutex<Option<(std::time::Instant, String)>>>,
    signer: Arc<HybridSigningKey>,
    /// The operator key of another service of the same account ([`ExposeConfig::endorse_with`]).
    endorser: Option<Arc<HybridSigningKey>>,
}

/// A redemption request waiting at the control plane.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Deposited {
    /// The control plane's id of the request.
    pub id: i64,
    /// The request (binary encoding).
    pub request: Vec<u8>,
}

impl OwnerClient {
    /// A client for the channel of `state` at the control plane `cp_url`, signing with the
    /// channel's operator key.
    pub fn new(cp_url: &str, state: &ExposeState) -> Result<Self, String> {
        let endorser = match state.config.endorse_with.as_deref() {
            None => None,
            Some(name) => Some(Arc::new(
                super::state::operator_key_of(name).map_err(|e| format!("endorse_with {name:?}: no such service on this host: {e}"))?,
            )),
        };
        Ok(Self {
            url: checked_url(cp_url)?,
            channel: hex_encode(&state.channel().0),
            http: http_client()?,
            token: Arc::new(tokio::sync::Mutex::new(None)),
            signer: Arc::new(HybridSigningKey::from_secret_bytes(&state.operator.to_secret_bytes())),
            endorser,
        })
    }

    /// The header value that signs one request with `key`.
    fn signed(key: &HybridSigningKey, purpose: Purpose, method: &reqwest::Method, path: &str, body: &[u8]) -> Result<String, PlaneError> {
        use rand::RngCore;
        let (mut nonce, mut randomness) = ([0u8; 16], [0u8; 32]);
        OsRng.fill_bytes(&mut nonce);
        OsRng.fill_bytes(&mut randomness);
        RequestAuth::sign(key, purpose, method.as_str(), path, body, now_unix(), nonce, randomness)
            .map(|auth| auth.to_header())
            .map_err(|e| PlaneError::Unreachable(e.to_string()))
    }

    /// The bearer token: the provider's login, looked at again every 30 s so that a renewed
    /// or replaced one is picked up without a restart.
    async fn bearer(&self) -> Result<String, PlaneError> {
        let mut cached = self.token.lock().await;
        if let Some((at, token)) = cached.as_ref() {
            if at.elapsed() < Duration::from_secs(30) {
                return Ok(token.clone());
            }
        }
        let token = crate::login::resolve_oidc_token_with_retry(2, Duration::from_millis(500))
            .await
            .map_err(|e| PlaneError::Refused(401, format!("no login for the control plane: {e}")))?;
        *cached = Some((std::time::Instant::now(), token.clone()));
        Ok(token)
    }

    /// One signed request. With `login`, the account's token and, if configured, the
    /// endorsement of another service go along: only [`OwnerClient::register`] asks for that.
    async fn send_as(&self, method: reqwest::Method, path: &str, body: Option<&Value>, login: bool) -> Result<Vec<u8>, PlaneError> {
        // The signature covers the exact bytes that are sent.
        let bytes = match body {
            Some(body) => serde_json::to_vec(body).map_err(|e| PlaneError::Unreachable(e.to_string()))?,
            None => Vec::new(),
        };
        let mut request = self
            .http
            .request(method.clone(), format!("{}{path}", self.url))
            .header(AUTH_HEADER, Self::signed(&self.signer, Purpose::Request, &method, path, &bytes)?);
        if login {
            request = request.bearer_auth(self.bearer().await?);
            if let Some(endorser) = &self.endorser {
                request = request.header(ENDORSE_HEADER, Self::signed(endorser, Purpose::Endorsement, &method, path, &bytes)?);
            }
        }
        if body.is_some() {
            request = request.header(reqwest::header::CONTENT_TYPE, "application/json").body(bytes);
        }
        let result = finish(request.send().await).await;
        if login && matches!(result, Err(PlaneError::Refused(401, _))) {
            // The token was refused: do not keep presenting it for another 30 s.
            *self.token.lock().await = None;
        }
        result.map(|(_, body)| body)
    }

    async fn send(&self, method: reqwest::Method, path: &str, body: Option<Value>) -> Result<Vec<u8>, PlaneError> {
        self.send_as(method, path, body.as_ref(), false).await
    }

    fn channel_path(&self, rest: &str) -> String {
        format!("{OWNER_BASE}/{}/{rest}", self.channel)
    }

    /// Register the channel with its signed manifest, or store a manifest with a later serial.
    ///
    /// A channel id the control plane knows takes the signature alone. For one it does not
    /// know it answers 401 and wants to hear which account the channel belongs to: only then
    /// is the login sent, together with the endorsement if one is configured.
    pub async fn register(&self, manifest: &[u8]) -> Result<(), PlaneError> {
        let body = json!({ "manifest": hex_encode(manifest) });
        match self.send_as(reqwest::Method::POST, OWNER_BASE, Some(&body), false).await {
            Err(PlaneError::Refused(401, _)) => {
                self.send_as(reqwest::Method::POST, OWNER_BASE, Some(&body), true).await.map(|_| ())
            }
            other => other.map(|_| ()),
        }
    }

    /// A pass that opens this service's page in the provider's signed-in browser: the link
    /// to open, and the unix time until which it can be handed in.
    pub async fn portal_pass(&self) -> Result<(String, u64), PlaneError> {
        let value = answer(&self.send(reqwest::Method::POST, &self.channel_path("portal-pass"), None).await?)?;
        let pass = value.get("pass").and_then(Value::as_str).filter(|p| p.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'.'));
        match (pass, value.get("expires_at").and_then(Value::as_u64)) {
            (Some(pass), Some(expires_at)) => Ok((format!("{}/portal/services/unlock?pass={pass}", self.url), expires_at)),
            _ => Err(PlaneError::Unreachable("the answer carries no pass".to_string())),
        }
    }

    /// Store a member: its grant and the holder's attestation of its Noise key.
    pub async fn add_member(&self, grant: &[u8], noise_attestation: &[u8; 64]) -> Result<(), PlaneError> {
        let body = json!({ "grant": hex_encode(grant), "noise_attestation": hex_encode(noise_attestation) });
        self.send(reqwest::Method::POST, &self.channel_path("members"), Some(body)).await.map(|_| ())
    }

    /// Store a signed invitation for members to fetch.
    pub async fn put_invitation(&self, invitation: &[u8], label: Option<&str>) -> Result<(), PlaneError> {
        let mut body = json!({ "invitation": hex_encode(invitation) });
        if let Some(label) = label.filter(|l| !l.is_empty()) {
            body["label"] = Value::String(label.chars().filter(|c| !c.is_control()).take(80).collect());
        }
        self.send(reqwest::Method::POST, &self.channel_path("invitations"), Some(body)).await.map(|_| ())
    }

    /// The redemption requests waiting for an answer.
    pub async fn pending(&self) -> Result<Vec<Deposited>, PlaneError> {
        let value = answer(&self.send(reqwest::Method::GET, &self.channel_path("redemptions"), None).await?)?;
        let rows = value
            .get("redemptions")
            .and_then(Value::as_array)
            .ok_or_else(|| PlaneError::Unreachable("the answer has no list of redemptions".to_string()))?;
        Ok(rows
            .iter()
            .filter_map(|r| Some(Deposited { id: r.get("id")?.as_i64()?, request: unhex(r.get("request")?.as_str()?)? }))
            .collect())
    }

    /// Answer a request with the grant signed for it.
    pub async fn answer_grant(&self, id: i64, grant: &[u8]) -> Result<(), PlaneError> {
        let path = self.channel_path(&format!("redemptions/{id}/grant"));
        self.send(reqwest::Method::POST, &path, Some(json!({ "grant": hex_encode(grant) }))).await.map(|_| ())
    }

    /// Answer a request with a rejection; `reason` is a short token of `a-z`, `0-9` and `-`.
    pub async fn answer_reject(&self, id: i64, reason: &str) -> Result<(), PlaneError> {
        let path = self.channel_path(&format!("redemptions/{id}/reject"));
        self.send(reqwest::Method::POST, &path, Some(json!({ "reason": reason }))).await.map(|_| ())
    }

    /// Upload the signed revocation list. The control plane verifies the operator's signature,
    /// serves the bytes to members and has its edge cut the sessions of the grants on it.
    pub async fn put_revocations(&self, list: &[u8]) -> Result<(), PlaneError> {
        let body = json!({ "revocations": hex_encode(list) });
        self.send(reqwest::Method::POST, &self.channel_path("revocations"), Some(body)).await.map(|_| ())
    }
}

/// The holder's attestation (v1) of its own Noise key, as the control plane and the edge
/// expect it next to a member's grant.
pub fn own_noise_attestation(state: &ExposeState) -> [u8; 64] {
    let holder = state.holder.verifying_key().to_bytes();
    state
        .holder
        .sign(&ct_common::channel::member_noise_attest_bytes(&state.channel(), &holder, &state.noise_public))
        .to_bytes()
}

/// What [`publish`] remembers between two rounds.
#[derive(Default)]
pub struct Published {
    registered: bool,
    own_grant: Vec<u8>,
    invitations: HashSet<String>,
    /// Requests kept for `expose confirm`: the control plane's id and the commitment.
    waiting: HashMap<i64, [u8; 32]>,
    revocations: Option<(u64, std::time::Instant)>,
}

/// One round of publishing: bring the control plane up to what this `expose` has, and answer
/// what members left there. Idempotent; the first error ends the round and the next round
/// starts over at the first step that is not done.
pub async fn publish(shared: &Arc<Shared>, owner: &OwnerClient, done: &mut Published) -> Result<(), PlaneError> {
    if !done.registered {
        owner.register(&shared.manifest).await?;
        done.registered = true;
        done.own_grant.clear();
    }
    let own = shared.own_grant();
    if done.own_grant != own {
        owner.add_member(&own, &own_noise_attestation(&shared.state)).await?;
        done.own_grant = own;
    }
    // Invitations: every file `expose invite` wrote that is not uploaded yet.
    let mut fresh = Vec::new();
    if let Ok(entries) = std::fs::read_dir(shared.state.dir.join("invitations")) {
        for entry in entries.flatten() {
            let name = entry.file_name().to_string_lossy().into_owned();
            if !done.invitations.contains(&name) {
                if let Ok(bytes) = std::fs::read(entry.path()) {
                    fresh.push((name, bytes));
                }
            }
        }
    }
    if !fresh.is_empty() {
        let labels: HashMap<String, String> =
            shared.journal().members().into_iter().map(|m| (hex_encode(&m.commit), m.label)).collect();
        for (name, bytes) in fresh {
            match owner.put_invitation(&bytes, labels.get(&name).map(String::as_str)).await {
                Ok(()) => {}
                // Expired, malformed for this channel, or over the control plane's limit: not
                // something a retry every second changes. Said once, then left alone.
                Err(PlaneError::Refused(code, text)) if code != 401 && code != 403 => {
                    eprintln!("ct-agent expose: the control plane did not take invitation {}: {code} {text}", &name[..name.len().min(12)]);
                }
                Err(e) => return Err(e),
            }
            done.invitations.insert(name);
        }
    }
    // Redemption requests members deposited.
    let pending = owner.pending().await?;
    done.waiting.retain(|id, _| pending.iter().any(|p| p.id == *id));
    for deposited in pending {
        if let Some(commit) = done.waiting.get(&deposited.id) {
            // Kept for `expose confirm`: nothing to do until the journal has the grant.
            if shared.journal().grant(commit).is_none() {
                continue;
            }
        }
        let commit = RedeemRequest::decode(&deposited.request).ok().map(|r| r.invitation.invitation.seed_commit);
        let request = deposited.request.clone();
        let worker = shared.clone();
        let (status, body) = tokio::task::spawn_blocking(move || worker.redeem(&request))
            .await
            .unwrap_or((StatusCode::SERVICE_UNAVAILABLE, Vec::new()));
        let answered = match status {
            StatusCode::OK => owner.answer_grant(deposited.id, &body).await,
            StatusCode::ACCEPTED => {
                if let Some(commit) = commit {
                    done.waiting.insert(deposited.id, commit);
                }
                continue;
            }
            // Busy or the journal is locked: the request stays where it is for the next round.
            StatusCode::TOO_MANY_REQUESTS | StatusCode::SERVICE_UNAVAILABLE => continue,
            StatusCode::CONFLICT => owner.answer_reject(deposited.id, "already-redeemed").await,
            StatusCode::GONE => owner.answer_reject(deposited.id, "withdrawn-or-expired").await,
            _ => owner.answer_reject(deposited.id, "refused").await,
        };
        match answered {
            // Answered already (a lost reply to an earlier answer), or gone: nothing left to do.
            Ok(()) | Err(PlaneError::Refused(404 | 409, _)) => {}
            Err(e) => return Err(e),
        }
    }
    // The revocation list: at once when it changed, and often enough that no member ever
    // holds one older than it accepts.
    let generation = *shared.revocations.borrow();
    let due = match done.revocations {
        Some((gen, at)) => gen != generation || at.elapsed() >= REVOCATION_PUBLISH,
        None => true,
    };
    if due {
        let worker = shared.clone();
        let list = tokio::task::spawn_blocking(move || worker.revocation_list())
            .await
            .map_err(|e| PlaneError::Unreachable(e.to_string()))?
            .map_err(PlaneError::Unreachable)?;
        owner.put_revocations(&list).await?;
        done.revocations = Some((generation, std::time::Instant::now()));
    }
    Ok(())
}

/// Hex of any length, for a caller outside this module.
pub fn parse_hex(s: &str) -> Option<Vec<u8>> {
    unhex(s)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::wrap::state::{ExposeConfig, JoinState};
    use ct_common::channel::{Direction, Rights};
    use ct_common::ctwrap::grant::verify_grant_for_wrap_channel;
    use ct_common::ctwrap::invite::{create_invitation, IssuedInvitation, SignedWrapInvitation};

    fn config(confirm: bool) -> ExposeConfig {
        ExposeConfig::from_toml(&format!(
            "listen = \"127.0.0.1:0\"\nadvertise = [\"127.0.0.1:1\"]\nconfirm = {confirm}\n[[service]]\nname = \"db\"\ntarget = \"127.0.0.1:5432\"\n"
        ))
        .unwrap()
    }

    struct Rig {
        _tmp: tempfile::TempDir,
        shared: Arc<Shared>,
        client: PlaneClient,
        url: String,
    }

    async fn rig(confirm: bool) -> Rig {
        let tmp = tempfile::tempdir().unwrap();
        let state = ExposeState::create(&tmp.path().join("x"), config(confirm)).unwrap();
        let shared = Shared::new(state, false).unwrap();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        let app = router(shared.clone());
        tokio::spawn(async move {
            axum::serve(listener, app.into_make_service_with_connect_info::<std::net::SocketAddr>()).await.unwrap()
        });
        let client = PlaneClient::new(&url, &shared.channel).unwrap();
        Rig { _tmp: tmp, shared, client, url }
    }

    fn invite(rig: &Rig, ttl: u64) -> IssuedInvitation {
        let now = now_unix();
        let inv = create_invitation(
            &rig.shared.state.operator,
            &rig.shared.descriptor,
            Direction::Initiate,
            Rights::ReadWrite,
            now + ttl,
            now + 3600,
            &rig.url,
            &mut OsRng,
        )
        .unwrap();
        let commit = inv.signed.invitation.seed_commit;
        rig.shared.journal().record_issued(&commit, &inv.redeem_key).unwrap();
        let dir = rig.shared.state.dir.join("invitations");
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join(hex_encode(&commit)), inv.signed.encode()).unwrap();
        inv
    }

    fn member(rig: &Rig, n: &str) -> JoinState {
        JoinState::create(&rig._tmp.path().join(n), rig.shared.channel, &rig.url).unwrap()
    }

    async fn request(rig: &Rig, inv: &IssuedInvitation, m: &JoinState) -> Vec<u8> {
        let fetched = rig.client.invitation(&inv.code.seed_commit()).await.unwrap();
        let signed = SignedWrapInvitation::decode(&fetched).unwrap();
        RedeemRequest::build(&inv.code, &signed, &rig.shared.descriptor, &m.holder, &m.noise_public, m.mlkem.public(), now_unix())
            .unwrap()
            .encode()
    }

    #[tokio::test]
    async fn a_member_gets_manifest_invitation_and_grant_over_http_and_the_code_works_once() {
        let rig = rig(false).await;
        let inv = invite(&rig, 600);
        let mut m = member(&rig, "m");
        m.accept_manifest(&rig.client.manifest().await.unwrap()).unwrap();
        let req = request(&rig, &inv, &m).await;
        let Redeemed::Grant(grant) = rig.client.redeem(req.clone()).await.unwrap() else { panic!("no grant") };
        verify_grant_for_wrap_channel(&rig.shared.descriptor, &grant, &m.holder.verifying_key().to_bytes(), &m.noise_public, m.mlkem.public(), now_unix())
            .unwrap();
        // The same request again (a lost answer): the same grant.
        assert_eq!(rig.client.redeem(req).await.unwrap(), Redeemed::Grant(grant.clone()));
        let holder = m.holder.verifying_key().to_bytes();
        assert_eq!(rig.client.grant(&inv.code.seed_commit(), &holder).await.unwrap(), Redeemed::Grant(grant));
        // The commitment alone gets nobody the grant: the holder it was issued to must be named.
        assert!(matches!(rig.client.grant(&inv.code.seed_commit(), &[9u8; 32]).await, Err(PlaneError::Refused(404, _))));
        // Somebody else with the same code.
        let thief = member(&rig, "thief");
        let stolen = request(&rig, &inv, &thief).await;
        assert_eq!(rig.client.redeem(stolen).await, Err(PlaneError::Refused(409, "already redeemed".into())));
        assert_eq!(rig.shared.counters.redemptions.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn a_member_gets_short_grants_until_it_is_revoked_or_its_membership_runs_out() {
        let rig = rig(false).await;
        let inv = invite(&rig, 600);
        let mut m = member(&rig, "m");
        m.accept_manifest(&rig.client.manifest().await.unwrap()).unwrap();
        let req = request(&rig, &inv, &m).await;
        let Redeemed::Grant(first) = rig.client.redeem(req).await.unwrap() else { panic!("no grant") };
        let first = SignedChannelGrantV2::decode(&first).unwrap();
        let until = first.grant.base.expires_at;
        let holder = m.holder.verifying_key().to_bytes();
        let check = |grant: &[u8]| {
            verify_grant_for_wrap_channel(&rig.shared.descriptor, grant, &holder, &m.noise_public, m.mlkem.public(), now_unix()).unwrap();
            SignedChannelGrantV2::decode(grant).unwrap()
        };

        // A short grant for the same keys, recorded under the member.
        let short = check(&rig.shared.member_grant(&first, 40).unwrap());
        assert!(short.grant.base.expires_at <= now_unix() + 40 && short.grant.base.expires_at < until);
        assert_eq!((short.grant.noise_pubkey, short.grant.base.holder), (first.grant.noise_pubkey, first.grant.base.holder));
        let commit = inv.code.seed_commit();
        assert_eq!(rig.shared.journal().member_of(&short.digest()), Some(commit));
        // Asked again within a quarter of the lifetime: the same bytes, no new journal line.
        let lines = || std::fs::read_to_string(rig.shared.state.dir.join("journal.jsonl")).unwrap().lines().count();
        let before = lines();
        assert_eq!(rig.shared.member_grant(&short, 40).unwrap(), short.encode());
        assert_eq!(rig.shared.member_grant(&first, 40).unwrap(), short.encode());
        assert_eq!(lines(), before);
        // With a lifetime so short that a quarter of it is over: a new grant, shown the short one.
        tokio::time::sleep(Duration::from_millis(1100)).await;
        let next = check(&rig.shared.member_grant(&short, 2).unwrap());
        assert_ne!(next.digest(), short.digest());
        assert_eq!(lines(), before + 1);
        // Never past the end of the membership the invitation set.
        tokio::time::sleep(Duration::from_millis(1100)).await;
        let long = check(&rig.shared.member_grant(&next, 10 * 365 * 86_400).unwrap());
        assert_eq!(long.grant.base.expires_at, until);

        // A grant this journal did not issue gets nothing, whoever signed it.
        let mut foreign = first.grant.clone();
        foreign.base.expires_at += 1;
        let foreign = SignedChannelGrantV2::sign(foreign, &rig.shared.state.operator, &mut OsRng).unwrap();
        assert_eq!(rig.shared.member_grant(&foreign, 40), Err(RenewRefusal::NotAMember));

        // Revoked by another process, the way `expose revoke` does it: nothing more, at once
        // (not a second later), whichever of its grants the member shows.
        let mut other = Journal::open(&rig.shared.state.dir).unwrap();
        other.revoke_grant(&first.digest()).unwrap();
        let mut announced = rig.shared.revocations.subscribe();
        assert_eq!(rig.shared.member_grant(&first, 40), Err(RenewRefusal::Ended));
        assert!(announced.has_changed().unwrap(), "the path that read the revocation first told the sessions");
        announced.borrow_and_update();
        rig.shared.refresh().unwrap();
        assert!(!announced.has_changed().unwrap(), "and it is announced once");
        for shown in [&first, &short, &next, &long] {
            assert_eq!(rig.shared.member_grant(shown, 40), Err(RenewRefusal::Ended));
            assert!(rig.shared.is_revoked(&shown.digest()));
        }
        // The list members and the edge read names the renewed grants too.
        let list = RevocationList::verify(&rig.shared.descriptor, &rig.shared.revocation_list().unwrap(), now_unix(), 30).unwrap();
        for shown in [&first, &short, &next, &long] {
            assert!(list.contains(&shown.digest()));
        }
    }

    #[tokio::test]
    async fn a_request_without_the_seed_a_foreign_channel_and_garbage_are_refused_alike() {
        let rig = rig(false).await;
        let inv = invite(&rig, 600);
        let other = invite(&rig, 600);
        let m = member(&rig, "m");
        // The MAC of another invitation's seed under this invitation.
        let signed = SignedWrapInvitation::decode(&rig.client.invitation(&inv.code.seed_commit()).await.unwrap()).unwrap();
        let mut forged =
            RedeemRequest::build(&other.code, &other.signed, &rig.shared.descriptor, &m.holder, &m.noise_public, m.mlkem.public(), now_unix())
                .unwrap();
        forged.invitation = signed;
        assert_eq!(rig.client.redeem(forged.encode()).await, Err(PlaneError::Refused(403, "refused".into())));
        assert_eq!(rig.client.redeem(vec![7u8; 100]).await, Err(PlaneError::Refused(400, "malformed request".into())));
        let elsewhere = PlaneClient::new(&rig.url, &ChannelId([9u8; 32])).unwrap();
        assert!(matches!(elsewhere.manifest().await, Err(PlaneError::Refused(404, _))));
        assert!(matches!(rig.client.invitation(&[1u8; 32]).await, Err(PlaneError::Refused(404, _))));
        // Nothing was spent: the real request still works.
        let req = request(&rig, &inv, &m).await;
        assert!(matches!(rig.client.redeem(req).await.unwrap(), Redeemed::Grant(_)));
    }

    /// F15: requests for invitations this journal never issued are refused without spending the
    /// budget a real invitation needs. The channel id is public, so anybody can send these.
    #[tokio::test]
    async fn garbage_for_unknown_invitations_does_not_use_up_the_budget_of_a_real_one() {
        let rig = rig(false).await;
        let real = invite(&rig, 600);
        let m = member(&rig, "m");
        let now = now_unix();
        // Signed by this operator for this channel, but never recorded in the journal.
        let phantom = create_invitation(
            &rig.shared.state.operator,
            &rig.shared.descriptor,
            Direction::Initiate,
            Rights::ReadWrite,
            now + 600,
            now + 3600,
            &rig.url,
            &mut OsRng,
        )
        .unwrap();
        let bogus =
            RedeemRequest::build(&phantom.code, &phantom.signed, &rig.shared.descriptor, &m.holder, &m.noise_public, m.mlkem.public(), now)
                .unwrap()
                .encode();
        for i in 0..(REDEMPTIONS_PER_WINDOW * 3) {
            let source = std::net::IpAddr::from([198, 51, 100, (i % 250) as u8]);
            assert_eq!(rig.shared.redeem_from(&bogus, Some(source)).0, StatusCode::FORBIDDEN);
        }
        let req = request(&rig, &real, &m).await;
        assert!(matches!(rig.client.redeem(req).await.unwrap(), Redeemed::Grant(_)), "the real invitation still redeems");
    }

    /// F15: one source, or one invitation, runs out of its own budget -- nobody else's.
    #[tokio::test]
    async fn a_source_and_an_invitation_each_run_out_of_their_own_share_only() {
        // The budgets are per 10 s window: start early in one, so the counts below cannot straddle two.
        while now_unix() % 10 > 3 {
            tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        }
        let rig = rig(false).await;
        let (inv_a, inv_b, inv_c) = (invite(&rig, 600), invite(&rig, 600), invite(&rig, 600));
        let m = member(&rig, "m");
        let (req_a, req_b, req_c) = (request(&rig, &inv_a, &m).await, request(&rig, &inv_b, &m).await, request(&rig, &inv_c, &m).await);
        let ip = |n: u8| std::net::IpAddr::from([203, 0, 113, n]);
        // One source asking again and again (an idempotent replay costs nothing but budget).
        for _ in 0..REDEMPTIONS_PER_SOURCE {
            assert_eq!(rig.shared.redeem_from(&req_a, Some(ip(1))).0, StatusCode::OK);
        }
        assert_eq!(rig.shared.redeem_from(&req_a, Some(ip(1))).0, StatusCode::TOO_MANY_REQUESTS, "the source is out");
        assert_eq!(rig.shared.redeem_from(&req_b, Some(ip(2))).0, StatusCode::OK, "another source, another invitation");
        assert_eq!(
            rig.shared.redeem_from(&req_b, Some(ip(1))).0,
            StatusCode::TOO_MANY_REQUESTS,
            "the exhausted source is refused for every invitation"
        );
        // One invitation asked for by many sources.
        for n in 0..REDEMPTIONS_PER_INVITATION {
            assert_eq!(rig.shared.redeem_from(&req_c, Some(ip(10 + n as u8))).0, StatusCode::OK);
        }
        assert_eq!(rig.shared.redeem_from(&req_c, Some(ip(99))).0, StatusCode::TOO_MANY_REQUESTS, "the invitation is out");
        assert_eq!(rig.shared.redeem_from(&req_b, Some(ip(98))).0, StatusCode::OK, "other invitations are not affected");
    }

    #[tokio::test]
    async fn with_confirm_a_redemption_waits_until_the_provider_confirms() {
        let rig = rig(true).await;
        let inv = invite(&rig, 600);
        let m = member(&rig, "m");
        let commit = inv.code.seed_commit();
        let req = request(&rig, &inv, &m).await;
        assert_eq!(rig.client.redeem(req.clone()).await.unwrap(), Redeemed::Pending);
        let holder = m.holder.verifying_key().to_bytes();
        assert_eq!(rig.client.grant(&commit, &holder).await.unwrap(), Redeemed::Pending);
        assert_eq!(rig.shared.journal().members()[0].state, "pending");
        // A request nobody can authenticate does not become pending.
        let other = invite(&rig, 600);
        let mut bad = RedeemRequest::decode(&request(&rig, &other, &m).await).unwrap();
        bad.redeem_mac[0] ^= 1;
        assert!(matches!(rig.client.redeem(bad.encode()).await, Err(PlaneError::Refused(403, _))));
        assert_eq!(rig.shared.journal().members()[1].state, "invited");
        // The provider confirms from another process.
        let state = ExposeState::load(&rig.shared.state.dir).unwrap();
        let mut journal = Journal::open(&state.dir).unwrap();
        let grant = confirm_pending(&state, &mut journal, &commit).unwrap();
        rig.shared.refresh().unwrap();
        assert_eq!(rig.client.grant(&commit, &holder).await.unwrap(), Redeemed::Grant(grant.clone()));
        assert_eq!(rig.client.redeem(req).await.unwrap(), Redeemed::Grant(grant));
    }

    #[tokio::test]
    async fn an_expired_or_withdrawn_invitation_is_gone() {
        let rig = rig(false).await;
        let inv = invite(&rig, 600);
        let m = member(&rig, "m");
        let req = request(&rig, &inv, &m).await;
        rig.shared.journal().record_revoked(&inv.code.seed_commit()).unwrap();
        assert!(matches!(rig.client.redeem(req).await, Err(PlaneError::Refused(410, _))));
    }

    #[tokio::test]
    async fn the_revocation_list_is_signed_fresh_and_bound_to_the_channel() {
        let rig = rig(false).await;
        let d = &rig.shared.descriptor;
        let now = now_unix();
        let empty = RevocationList::verify(d, &rig.client.revocations().await.unwrap(), now, REVOCATION_MAX_AGE.as_secs()).unwrap();
        assert!(empty.digests.is_empty());
        // Revoked by another process; the running one notices on its next look.
        let generation = rig.shared.revocations.subscribe();
        let mut other = Journal::open(&rig.shared.state.dir).unwrap();
        other.revoke_grant(&[5u8; 32]).unwrap();
        rig.shared.refresh().unwrap();
        assert!(generation.has_changed().unwrap());
        assert!(rig.shared.is_revoked(&[5u8; 32]));
        let bytes = rig.client.revocations().await.unwrap();
        let list = RevocationList::verify(d, &bytes, now_unix(), REVOCATION_MAX_AGE.as_secs()).unwrap();
        assert!(list.contains(&[5u8; 32]) && !list.contains(&[6u8; 32]));
        // Old: refused. Tampered: refused. Another channel's operator: refused.
        assert!(RevocationList::verify(d, &bytes, now + 3600, REVOCATION_MAX_AGE.as_secs()).unwrap_err().to_string().contains("old"));
        let mut cut = bytes.clone();
        cut[44] ^= 1; // the count
        assert!(RevocationList::verify(d, &cut, now_unix(), REVOCATION_MAX_AGE.as_secs()).is_err());
        let mut dropped = RevocationList { channel: rig.shared.channel, issued_at: now_unix(), digests: vec![] }
            .sign(&ct_common::ctwrap::hybrid_sig::HybridSigningKey::generate(&mut OsRng), &mut OsRng)
            .unwrap();
        assert!(RevocationList::verify(d, &dropped, now_unix(), REVOCATION_MAX_AGE.as_secs()).is_err(), "not the operator's signature");
        dropped.truncate(10);
        assert!(RevocationList::verify(d, &dropped, now_unix(), REVOCATION_MAX_AGE.as_secs()).is_err());
    }
}
