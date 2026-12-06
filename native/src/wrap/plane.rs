//! The byte store between `expose` and `wrap`, and the revocation list.
//!
//! A member needs four things before its first session: the channel's manifest, its
//! invitation, a place to leave its redemption request, and the grant that answers it. All
//! four are bytes that verify on their own (the manifest against the channel id in the invite
//! code, the invitation and the grant against the operator key the manifest carries, the
//! request by a MAC only the provider can check), so the store that passes them along needs
//! no trust and holds no key.
//!
//! This module has both ends of that store's HTTP interface:
//!
//! ```text
//! GET  /ct-wrap/v1/channels/{channel}/manifest              signed manifest
//! GET  /ct-wrap/v1/channels/{channel}/invitations/{commit}  signed invitation
//! POST /ct-wrap/v1/channels/{channel}/redemptions           redeem request -> 200 grant | 202 pending
//! GET  /ct-wrap/v1/channels/{channel}/grants/{commit}       grant | 202 pending | 404
//! GET  /ct-wrap/v1/channels/{channel}/revocations           signed revocation list
//! ```
//!
//! `{channel}` and `{commit}` are 64 hex digits, bodies are the binary encodings of
//! `ct_common::ctwrap`. The serving end here is the one inside a running `expose`
//! ([`router`]): requests are answered by the process that holds the operator key and the
//! journal, so a grant is signed at the moment its request arrives and nowhere else.
//!
//! The revocation list is the one object defined here and not in `ct_common`: the digests of
//! the revoked grants of a channel with the time it was signed, under the operator's hybrid
//! signature. A member refuses a list older than [`REVOCATION_MAX_AGE`], so withholding the
//! current list ends its sessions instead of extending them.

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::Duration;

use axum::body::Bytes;
use axum::extract::{DefaultBodyLimit, Path, State};
use axum::http::StatusCode;
use axum::routing::{get, post};
use axum::Router;
use ct_common::channel::ChannelId;
use ct_common::ctwrap::channel_id::WrapChannelDescriptor;
use ct_common::ctwrap::e2e::WindowKemGate;
use ct_common::ctwrap::hybrid_sig::{HybridSignature, HybridSigningKey};
use ct_common::ctwrap::invite::{issue_grant, InviteError, JournalEntry, MemoryJournal, RedeemRequest, RedemptionJournal};
use rand::rngs::OsRng;
use tokio::sync::watch;

use super::fwd::FwdStats;
use super::state::{lock, unhex, ExposeState, Journal};
use crate::codec::{hex_decode, hex_encode, now_unix};

/// Path prefix of the interface.
pub const BASE: &str = "/ct-wrap/v1/channels";
/// Largest body either end accepts.
pub const MAX_BODY: usize = 256 * 1024;
/// A member refuses a revocation list signed longer ago than this.
pub const REVOCATION_MAX_AGE: Duration = Duration::from_secs(30);
/// How often both sides look at the revocation state again while a session is up.
pub const REVOCATION_RECHECK: Duration = Duration::from_secs(5);

const REVOCATION_MAGIC: &[u8; 4] = b"CTR1";
const REVOCATION_DOMAIN: &[u8] = b"ct-wrap-revocations-v1";
const MAX_REVOCATIONS: usize = 7000;

// ---- the revocation list --------------------------------------------------------------

/// The revoked grants of a channel at one moment.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RevocationList {
    /// The channel.
    pub channel: ChannelId,
    /// When the operator signed it (unix seconds).
    pub issued_at: u64,
    /// Digests of the revoked grants, sorted.
    pub digests: Vec<[u8; 32]>,
}

impl RevocationList {
    fn signing_bytes(&self) -> Vec<u8> {
        let mut m = Vec::with_capacity(44 + 32 * self.digests.len());
        m.extend_from_slice(&self.channel.0);
        m.extend_from_slice(&self.issued_at.to_le_bytes());
        m.extend_from_slice(&(self.digests.len() as u32).to_le_bytes());
        for d in &self.digests {
            m.extend_from_slice(d);
        }
        m
    }

    /// `"CTR1" ‖ channel(32) ‖ issued_at(u64 LE) ‖ n(u32 LE) ‖ n × digest(32) ‖ signature`.
    pub fn sign(&self, operator: &HybridSigningKey) -> Result<Vec<u8>, String> {
        if self.digests.len() > MAX_REVOCATIONS {
            return Err(format!("more than {MAX_REVOCATIONS} revoked grants; rotate the channel"));
        }
        let body = self.signing_bytes();
        let signature = operator.sign(REVOCATION_DOMAIN, &body, &mut OsRng).map_err(|e| e.to_string())?;
        let mut out = REVOCATION_MAGIC.to_vec();
        out.extend_from_slice(&body);
        out.extend_from_slice(&signature.encode());
        Ok(out)
    }

    /// Decode and verify a list for the channel `descriptor` describes. `now` and `max_age`
    /// bound its age; a list from the future (beyond a minute of clock difference) is refused
    /// as well.
    pub fn verify(descriptor: &WrapChannelDescriptor, bytes: &[u8], now: u64, max_age: Duration) -> Result<Self, String> {
        let sig_len = HybridSignature::WIRE_LEN;
        if bytes.len() < 4 + 44 + sig_len || &bytes[..4] != REVOCATION_MAGIC {
            return Err("revocation list: malformed".to_string());
        }
        let (body, sig) = bytes[4..].split_at(bytes.len() - 4 - sig_len);
        let n = u32::from_le_bytes([body[40], body[41], body[42], body[43]]) as usize;
        if n > MAX_REVOCATIONS || body.len() != 44 + 32 * n {
            return Err("revocation list: malformed".to_string());
        }
        let signature = HybridSignature::decode(sig).map_err(|e| format!("revocation list: {e}"))?;
        descriptor.operator.verify(REVOCATION_DOMAIN, body, &signature).map_err(|e| format!("revocation list: {e}"))?;
        let mut channel = [0u8; 32];
        channel.copy_from_slice(&body[..32]);
        if ChannelId(channel) != descriptor.channel_id() {
            return Err("revocation list: another channel's".to_string());
        }
        let mut at = [0u8; 8];
        at.copy_from_slice(&body[32..40]);
        let issued_at = u64::from_le_bytes(at);
        if issued_at.saturating_add(max_age.as_secs()) < now {
            return Err(format!("revocation list: {} s old, at most {} s allowed", now - issued_at, max_age.as_secs()));
        }
        if issued_at > now.saturating_add(60) {
            return Err("revocation list: signed in the future".to_string());
        }
        let digests = body[44..]
            .chunks_exact(32)
            .map(|c| {
                let mut d = [0u8; 32];
                d.copy_from_slice(c);
                d
            })
            .collect();
        Ok(Self { channel: ChannelId(channel), issued_at, digests })
    }

    /// Whether the grant with `digest` is on the list.
    pub fn contains(&self, digest: &[u8; 32]) -> bool {
        self.digests.contains(digest)
    }
}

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
    /// Sessions ended to be rebuilt with fresh keys.
    pub rekeys: AtomicU64,
    /// Grants issued.
    pub redemptions: AtomicU64,
}

fn kem_window() -> u64 {
    now_unix() / 10
}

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
    signed_revocations: Mutex<Option<(u64, u64, Vec<u8>)>>,
    redeem_window: Mutex<(u64, u32)>,
}

/// Handshakes one source address may start per 10 s.
pub const HANDSHAKES_PER_SOURCE: u32 = 20;
/// Handshakes all sources together may start per 10 s.
pub const HANDSHAKES_TOTAL: u32 = 400;
const REDEMPTIONS_PER_WINDOW: u32 = 40;

impl Shared {
    /// Assemble the shared state of an `expose` about to run.
    pub fn new(state: ExposeState, observe: bool) -> std::io::Result<Arc<Self>> {
        let descriptor = state.descriptor();
        let channel = descriptor.channel_id();
        let journal = Journal::open(&state.dir)?;
        let manifest = state.manifest_bytes()?;
        let own = state.own_grant(now_unix() + OWN_GRANT_LIFETIME.as_secs())?.encode();
        Ok(Arc::new(Self {
            descriptor,
            channel,
            journal: Mutex::new(journal),
            revocations: watch::channel(0).0,
            manifest,
            own_grant: RwLock::new(own),
            gate: WindowKemGate::new(HANDSHAKES_PER_SOURCE, HANDSHAKES_TOTAL, kem_window as fn() -> u64),
            stats: Arc::new(FwdStats::default()),
            counters: Counters::default(),
            observe,
            signed_revocations: Mutex::new(None),
            redeem_window: Mutex::new((0, 0)),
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
        let (before, after) = {
            let mut j = self.journal();
            let before = j.revoked().len();
            j.reload()?;
            (before, j.revoked().len())
        };
        if before != after {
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
        let bytes = list.sign(&self.state.operator)?;
        *cache = Some((now, generation, bytes.clone()));
        Ok(bytes)
    }

    fn redemption_allowed(&self) -> bool {
        let window = kem_window();
        let mut w = self.redeem_window.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        if w.0 != window {
            *w = (window, 0);
        }
        w.1 += 1;
        w.1 <= REDEMPTIONS_PER_WINDOW
    }

    /// Answer a redemption request: issue the grant, or keep the request for `expose confirm`.
    pub fn redeem(&self, body: &[u8]) -> (StatusCode, Vec<u8>) {
        let Ok(request) = RedeemRequest::decode(body) else {
            return (StatusCode::BAD_REQUEST, b"malformed request".to_vec());
        };
        if request.invitation.invitation.channel != self.channel {
            return (StatusCode::NOT_FOUND, b"unknown channel".to_vec());
        }
        if !self.redemption_allowed() {
            return (StatusCode::TOO_MANY_REQUESTS, b"busy".to_vec());
        }
        let commit = request.invitation.invitation.seed_commit;
        let Ok(_lock) = lock(&self.state.dir) else {
            return (StatusCode::SERVICE_UNAVAILABLE, b"journal unavailable".to_vec());
        };
        let mut journal = self.journal();
        if journal.reload().is_err() {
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

type Reply = (StatusCode, Vec<u8>);

fn not_found() -> Reply {
    (StatusCode::NOT_FOUND, b"not found".to_vec())
}

async fn get_manifest(State(shared): State<Arc<Shared>>, Path(channel): Path<String>) -> Reply {
    if !channel_matches(&shared, &channel) {
        return not_found();
    }
    (StatusCode::OK, shared.manifest.clone())
}

async fn get_invitation(State(shared): State<Arc<Shared>>, Path((channel, commit)): Path<(String, String)>) -> Reply {
    let Some(commit) = hex_decode::<32>(&commit).filter(|_| channel_matches(&shared, &channel)) else {
        return not_found();
    };
    match std::fs::read(shared.state.dir.join("invitations").join(hex_encode(&commit))) {
        Ok(bytes) => (StatusCode::OK, bytes),
        Err(_) => not_found(),
    }
}

async fn post_redemption(State(shared): State<Arc<Shared>>, Path(channel): Path<String>, body: Bytes) -> Reply {
    if !channel_matches(&shared, &channel) {
        return not_found();
    }
    // Two signature checks and an fsync: not on the reactor.
    tokio::task::spawn_blocking(move || shared.redeem(&body))
        .await
        .unwrap_or((StatusCode::INTERNAL_SERVER_ERROR, b"internal error".to_vec()))
}

async fn get_grant(State(shared): State<Arc<Shared>>, Path((channel, commit)): Path<(String, String)>) -> Reply {
    let Some(commit) = hex_decode::<32>(&commit).filter(|_| channel_matches(&shared, &channel)) else {
        return not_found();
    };
    let journal = shared.journal();
    if let Some(grant) = journal.grant(&commit) {
        return (StatusCode::OK, grant.to_vec());
    }
    if journal.pending(&commit).is_some() {
        return (StatusCode::ACCEPTED, b"waiting for the provider's confirmation".to_vec());
    }
    not_found()
}

async fn get_revocations(State(shared): State<Arc<Shared>>, Path(channel): Path<String>) -> Reply {
    if !channel_matches(&shared, &channel) {
        return not_found();
    }
    match tokio::task::spawn_blocking(move || shared.revocation_list()).await {
        Ok(Ok(bytes)) => (StatusCode::OK, bytes),
        _ => (StatusCode::SERVICE_UNAVAILABLE, b"unavailable".to_vec()),
    }
}

/// The byte store of one running `expose`.
pub fn router(shared: Arc<Shared>) -> Router {
    Router::new()
        .route(&format!("{BASE}/:channel/manifest"), get(get_manifest))
        .route(&format!("{BASE}/:channel/invitations/:commit"), get(get_invitation))
        .route(&format!("{BASE}/:channel/redemptions"), post(post_redemption))
        .route(&format!("{BASE}/:channel/grants/:commit"), get(get_grant))
        .route(&format!("{BASE}/:channel/revocations"), get(get_revocations))
        .layer(DefaultBodyLimit::max(16 * 1024))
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

/// The asking end of the byte store, for one channel.
#[derive(Clone)]
pub struct PlaneClient {
    base: String,
    http: reqwest::Client,
}

impl PlaneClient {
    /// A client for `channel` at `cp_url`.
    pub fn new(cp_url: &str, channel: &ChannelId) -> Result<Self, String> {
        if !(cp_url.starts_with("http://") || cp_url.starts_with("https://")) {
            return Err(format!("{cp_url:?} is not an http(s) URL"));
        }
        // The process default must be the provider with this build's key-exchange policy. If
        // another one got there first, a TLS client built here would silently run on that
        // one: refuse instead of guessing.
        if !ct_common::tls_provider::install_default() {
            return Err("the process-wide TLS provider is not the one of this build (another was installed first); refusing to open a TLS connection on an unknown key-exchange policy".to_string());
        }
        let http = reqwest::Client::builder()
            .timeout(Duration::from_secs(8))
            .connect_timeout(Duration::from_secs(4))
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .map_err(|e| e.to_string())?;
        Ok(Self { base: format!("{}{BASE}/{}", cp_url.trim_end_matches('/'), hex_encode(&channel.0)), http })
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
            500..=599 => Err(PlaneError::Unreachable(format!("status {status}"))),
            _ => Err(PlaneError::Refused(status, String::from_utf8_lossy(&body).chars().take(120).collect())),
        }
    }

    async fn fetch(&self, path: &str) -> Result<(u16, Vec<u8>), PlaneError> {
        Self::finish(self.http.get(format!("{}/{path}", self.base)).send().await).await
    }

    /// The signed manifest.
    pub async fn manifest(&self) -> Result<Vec<u8>, PlaneError> {
        self.fetch("manifest").await.map(|(_, b)| b)
    }

    /// The signed invitation with the seed commitment `commit`.
    pub async fn invitation(&self, commit: &[u8; 32]) -> Result<Vec<u8>, PlaneError> {
        self.fetch(&format!("invitations/{}", hex_encode(commit))).await.map(|(_, b)| b)
    }

    /// Deposit a redemption request.
    pub async fn redeem(&self, request: Vec<u8>) -> Result<Redeemed, PlaneError> {
        let sent = self.http.post(format!("{}/redemptions", self.base)).body(request).send().await;
        Self::finish(sent).await.map(|(status, body)| if status == 200 { Redeemed::Grant(body) } else { Redeemed::Pending })
    }

    /// The grant for the invitation `commit`, once issued.
    pub async fn grant(&self, commit: &[u8; 32]) -> Result<Redeemed, PlaneError> {
        self.fetch(&format!("grants/{}", hex_encode(commit)))
            .await
            .map(|(status, body)| if status == 200 { Redeemed::Grant(body) } else { Redeemed::Pending })
    }

    /// The signed revocation list (not yet verified).
    pub async fn revocations(&self) -> Result<Vec<u8>, PlaneError> {
        self.fetch("revocations").await.map(|(_, b)| b)
    }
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
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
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
        assert_eq!(rig.client.grant(&inv.code.seed_commit()).await.unwrap(), Redeemed::Grant(grant));
        // Somebody else with the same code.
        let thief = member(&rig, "thief");
        let stolen = request(&rig, &inv, &thief).await;
        assert_eq!(rig.client.redeem(stolen).await, Err(PlaneError::Refused(409, "already redeemed".into())));
        assert_eq!(rig.shared.counters.redemptions.load(Ordering::SeqCst), 1);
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

    #[tokio::test]
    async fn with_confirm_a_redemption_waits_until_the_provider_confirms() {
        let rig = rig(true).await;
        let inv = invite(&rig, 600);
        let m = member(&rig, "m");
        let commit = inv.code.seed_commit();
        let req = request(&rig, &inv, &m).await;
        assert_eq!(rig.client.redeem(req.clone()).await.unwrap(), Redeemed::Pending);
        assert_eq!(rig.client.grant(&commit).await.unwrap(), Redeemed::Pending);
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
        assert_eq!(rig.client.grant(&commit).await.unwrap(), Redeemed::Grant(grant.clone()));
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
        let empty = RevocationList::verify(d, &rig.client.revocations().await.unwrap(), now, REVOCATION_MAX_AGE).unwrap();
        assert!(empty.digests.is_empty());
        // Revoked by another process; the running one notices on its next look.
        let generation = rig.shared.revocations.subscribe();
        let mut other = Journal::open(&rig.shared.state.dir).unwrap();
        other.revoke_grant(&[5u8; 32]).unwrap();
        rig.shared.refresh().unwrap();
        assert!(generation.has_changed().unwrap());
        assert!(rig.shared.is_revoked(&[5u8; 32]));
        let bytes = rig.client.revocations().await.unwrap();
        let list = RevocationList::verify(d, &bytes, now_unix(), REVOCATION_MAX_AGE).unwrap();
        assert!(list.contains(&[5u8; 32]) && !list.contains(&[6u8; 32]));
        // Old: refused. Tampered: refused. Another channel's operator: refused.
        assert!(RevocationList::verify(d, &bytes, now + 3600, REVOCATION_MAX_AGE).unwrap_err().contains("old"));
        let mut cut = bytes.clone();
        cut[44] ^= 1; // the count
        assert!(RevocationList::verify(d, &cut, now_unix(), REVOCATION_MAX_AGE).is_err());
        let mut dropped = RevocationList { channel: rig.shared.channel, issued_at: now_unix(), digests: vec![] }
            .sign(&HybridSigningKey::generate(&mut OsRng))
            .unwrap();
        assert!(RevocationList::verify(d, &dropped, now_unix(), REVOCATION_MAX_AGE).is_err(), "not the operator's signature");
        dropped.truncate(10);
        assert!(RevocationList::verify(d, &dropped, now_unix(), REVOCATION_MAX_AGE).is_err());
    }
}
