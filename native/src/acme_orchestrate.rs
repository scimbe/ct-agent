//! ACME orchestration (ADR-0003): ties [`crate::acme_jws`]/[`crate::acme_client`]
//! together into what `ct-agent certificate` actually runs — obtain a cert if
//! none exists yet, renew it once it's getting old, and write the result where
//! the origin's own webserver (Caddy, already used by every real deployment —
//! see `docs/ops/runbook.md`) already expects a static `fullchain.pem`/
//! `privkey.pem` pair. Deliberately does **not** add TLS termination to
//! `ct-agent` itself: today's Browser-Plane mode is pure SNI passthrough,
//! and the origin already knows how to load cert files from disk — this
//! automates *writing* those files, it doesn't change who reads them.
//!
//! Renewal uses file age, not certificate parsing: Let's Encrypt issues
//! 90-day certificates, and renewing once the file is more than
//! [`RENEW_AFTER_DAYS`] old (the same ~30-day-before-expiry convention every
//! mainstream ACME client defaults to) needs no X.509 parsing at all — one
//! less place for a subtle bug to hide in security-sensitive code.

use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

use ct_dns::provider::{Dns01Provider, RemoteAgentDns01Client};
use serde::Deserialize;

use crate::acme_client::AcmeClient;
use crate::acme_jws::AccountKey;
use crate::dns01_authoritative::AuthoritativeChecker;
use crate::dns01_propagation::{self, PropagationWaiter};

type BoxError = Box<dyn std::error::Error + Send + Sync>;

/// Renew once the existing cert file is older than this many days (90-day
/// Let's Encrypt certs, renewing with ~30 days of margin left).
pub(crate) const RENEW_AFTER_DAYS: u64 = 60;

/// How often [`run_renewal_loop`] re-checks whether renewal is due. Cheap (a
/// file-mtime check), so this can be frequent without hammering anything —
/// the ACME server itself is only ever contacted when renewal is actually due.
pub(crate) const CHECK_INTERVAL: Duration = Duration::from_secs(6 * 60 * 60);

/// How often to poll the admission broker (#233) while a hostname hasn't
/// reached `gruen` yet — the 48h claim window needs a much tighter loop than
/// a settled renewal cadence does. Once `gruen`, [`CHECK_INTERVAL`] takes
/// back over.
const ADMISSION_POLL_INTERVAL: Duration = Duration::from_secs(15 * 60);

/// ct-agent#361: first wait after a *transient* failure (see [`AdmissionUnreachable`]); doubles
/// per consecutive failure up to [`TRANSIENT_RETRY_CAP`].
pub(crate) const TRANSIENT_RETRY_BASE: Duration = Duration::from_secs(30);

/// ct-agent#361: ceiling of the transient-failure backoff. Far below [`CHECK_INTERVAL`] -- a
/// control plane that comes back is noticed within half an hour at most -- and the loop only
/// ever asks the control plane (one cheap GET) on this cadence, never the CA.
pub(crate) const TRANSIENT_RETRY_CAP: Duration = Duration::from_secs(30 * 60);

/// ct-agent#361: the admission broker could not be asked -- transport error, a 5xx answer or an
/// unparseable body. Raised only at the admission poll, i.e. before the ACME directory is
/// contacted, so no CA order can exist: retrying soon costs the control plane one GET and the CA
/// nothing. Every other failure of [`obtain_or_renew`] (a 401/403/404/429 from the broker, the
/// directory fetch, an order, DNS-01, writing the files) stays an untyped error and keeps the
/// [`CHECK_INTERVAL`] sleep, so "never retry the CA faster" holds by construction and does not
/// depend on recognising any ACME error text.
#[derive(Debug)]
pub(crate) struct AdmissionUnreachable;

impl std::fmt::Display for AdmissionUnreachable {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Same wording the untyped error always had (operators grep for it).
        f.write_str("admission broker did not respond -- cannot determine whether this hostname may issue yet")
    }
}

impl std::error::Error for AdmissionUnreachable {}

/// Whether an admission poll failed in a way a prompt retry may fix ([`AdmissionUnreachable`]),
/// or definitively (the broker answered, with something that will not change within minutes).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PollFailure {
    Transient,
    Definitive,
}

/// ct-agent#361: the wait before the next attempt after `consecutive` (>= 1) transient failures
/// in a row: [`TRANSIENT_RETRY_BASE`] doubling, capped at [`TRANSIENT_RETRY_CAP`]. Pure; the
/// caller jitters it ([`crate::reconnect::equal_jitter`]).
pub(crate) fn transient_retry_delay(consecutive: u32) -> Duration {
    let doublings = consecutive.saturating_sub(1).min(16);
    TRANSIENT_RETRY_BASE.saturating_mul(1u32 << doublings).min(TRANSIENT_RETRY_CAP)
}

/// The CA a control-plane admission broker has assigned a hostname to, as
/// returned by `GET /agent/acme-admission/:token/:hostname`. Mirrors
/// `ct-control-plane`'s `acme_broker::AssignedCaResponse` (duplicated rather
/// than shared across the crate boundary, same precedent as
/// `dns01_challenge.rs`'s `dns01_record_name`).
#[derive(Debug, Clone, PartialEq, Deserialize)]
struct AdmissionCa {
    #[allow(dead_code)]
    name: String,
    directory_url: String,
    requires_eab: bool,
    eab_kid: Option<String>,
    eab_hmac_key_b64url: Option<String>,
}

/// Response shape of `GET /agent/acme-admission/:token/:hostname`.
#[derive(Debug, Clone, PartialEq, Deserialize)]
struct Admission {
    status: String,
    may_issue_now: bool,
    assigned_ca: Option<AdmissionCa>,
}

/// Poll the control-plane's admission broker (#233) for `hostname`. Returns
/// `None` on ANY failure — network error, non-2xx, unparseable body — which
/// is exactly what an older control-plane without this endpoint yet (a 404)
/// or one with the broker feature disabled looks like from here.
///
/// The two callers treat `None` differently on purpose, and neither is a
/// legacy fallback: [`admission_poll_interval`] (a cheap side read, purely to
/// pace [`run_renewal_loop`]'s sleep) folds `None` into its default arm and
/// simply keeps the long [`CHECK_INTERVAL`] — a harmless "nothing to tighten
/// the loop for" outcome. [`obtain_or_renew`] does the opposite: since the
/// admission broker is a hard requirement there (see its own doc comment), a
/// `None` there surfaces as a real, loud error instead of silently proceeding
/// with issuance. Read this function's return value in the context of its
/// caller, not as one shared "backward-compatible" meaning.
/// ct-agent#98/CADS-Tunnel#666: header carrying the routing token on the `:hostname`-only
/// route forms below, so it never lands in a URL path (and therefore never in a
/// proxy/LB/access log). Must match the control-plane's own `AGENT_TOKEN_HEADER`.
const AGENT_TOKEN_HEADER: &str = "x-ct-agent-token";

/// ct-agent#171: whether a response from the header-based route means "this control plane
/// does not have that route" -- the ONE condition under which the legacy token-in-URL route
/// may be tried. An unupgraded control plane answers an unknown path with a plain 404;
/// anything else (5xx, 401/403, a 200 with an unparseable body, a transport error) is a
/// failure OF the header route and is returned as such, never turned into a request that
/// puts the bearer routing token into a URL path (and so into proxy/LB access logs).
fn route_is_missing(status: reqwest::StatusCode) -> bool {
    status == reqwest::StatusCode::NOT_FOUND
}

/// ct-agent#171: say once per process that the legacy route is in use, so an operator can
/// see the control plane needs upgrading -- and so a silent regression back to token-in-URL
/// can never happen unnoticed.
fn note_legacy_route_in_use(what: &str) {
    static LEGACY_ROUTE_LINE: std::sync::Once = std::sync::Once::new();
    LEGACY_ROUTE_LINE.call_once(|| {
        eprintln!(
            "ct-agent: control plane answered 404 on the header-based {what} route -- falling back \
             to the legacy token-in-URL route for this control plane; upgrade it to stop the \
             routing token from appearing in URL paths (ct-agent#98/#171)"
        );
    });
}

/// Per-request bound on every admission-broker call below (poll and completion
/// callback alike), applied on the request builder over the shared client's
/// default: the broker is polled on a fixed cadence, so a slow answer is better
/// dropped and retried next round than allowed to eat into the next one.
const ADMISSION_REQUEST_TIMEOUT: Duration = Duration::from_secs(10);

async fn poll_admission(http: &reqwest::Client, cp_url: &str, token: &str, hostname: &str) -> Option<Admission> {
    poll_admission_checked(http, cp_url, token, hostname).await.ok()
}

/// [`poll_admission`] with the failure class (ct-agent#361): a transport error, a 5xx and an
/// unparseable body are [`PollFailure::Transient`]; any other non-success answer is definitive.
async fn poll_admission_checked(
    http: &reqwest::Client,
    cp_url: &str,
    token: &str,
    hostname: &str,
) -> Result<Admission, PollFailure> {
    let base = cp_url.trim_end_matches('/');
    // ct-agent#98: the host-only route (token via header) first. ct-agent#171: the legacy
    // path-based route is tried ONLY when the control plane answers an explicit 404 there
    // (an older control plane without the route yet -- the "compatibility window for mixed
    // CP/agent versions" CADS-Tunnel#666 asked for). Every other outcome -- a transient 5xx,
    // a malformed body, a network error -- is this route's own failure and stays `None`
    // (the caller retries the header route later); it must never leak the routing token
    // into a URL path as a side effect of a hiccup.
    let new_url = format!("{base}/agent/acme-admission/{hostname}");
    let resp = match http
        .get(&new_url)
        .timeout(ADMISSION_REQUEST_TIMEOUT)
        .header(AGENT_TOKEN_HEADER, token)
        .send()
        .await
    {
        Ok(resp) => resp,
        Err(e) => {
            eprintln!("ct-agent: admission poll failed (transport): {e}");
            return Err(PollFailure::Transient);
        }
    };
    let status = resp.status();
    if status.is_success() {
        return match resp.json::<Admission>().await {
            Ok(admission) => Ok(admission),
            Err(e) => {
                eprintln!("ct-agent: admission poll returned an unparseable body: {e}");
                Err(PollFailure::Transient)
            }
        };
    }
    if !route_is_missing(status) {
        eprintln!("ct-agent: admission poll returned {status}");
        return Err(failure_for_status(status));
    }
    note_legacy_route_in_use("acme-admission");
    let legacy_url = format!("{base}/agent/acme-admission/{token}/{hostname}");
    let resp = http
        .get(&legacy_url)
        .timeout(ADMISSION_REQUEST_TIMEOUT)
        .send()
        .await
        .map_err(|_| PollFailure::Transient)?;
    if !resp.status().is_success() {
        return Err(failure_for_status(resp.status()));
    }
    resp.json::<Admission>().await.map_err(|_| PollFailure::Transient)
}

/// A non-success answer: a 5xx is the control plane's own trouble (transient), everything else
/// (401/403/404/429 ...) is the broker saying no, which a faster retry does not change.
fn failure_for_status(status: reqwest::StatusCode) -> PollFailure {
    if status.is_server_error() {
        PollFailure::Transient
    } else {
        PollFailure::Definitive
    }
}

/// Tell the admission broker an issuance just completed, so it can flip this
/// hostname to `gruen` and record the CA it used against the rate-limit
/// ledger. Best-effort: if this fails, the cert is already safely on disk
/// (the whole point is never blocking on this), and the broker's own
/// `record_issuance_complete` is naturally idempotent — a later successful
/// call (e.g. after a renewal) still records correctly.
async fn notify_issuance_complete(http: &reqwest::Client, cp_url: &str, token: &str, hostname: &str) {
    let base = cp_url.trim_end_matches('/');
    // ct-agent#98/#171: same shape as poll_admission above -- header route first, the legacy
    // token-in-URL route ONLY on an explicit 404 from it. Any other failure is logged and
    // dropped (this callback is best-effort by design, see the doc comment).
    let new_url = format!("{base}/agent/acme-issuance-complete/{hostname}");
    match http.post(&new_url).timeout(ADMISSION_REQUEST_TIMEOUT).header(AGENT_TOKEN_HEADER, token).send().await {
        Ok(resp) if resp.status().is_success() => return,
        Ok(resp) if route_is_missing(resp.status()) => {}
        Ok(resp) => {
            eprintln!(
                "ct-agent: acme-issuance-complete callback returned {} (non-fatal, cert is already written)",
                resp.status()
            );
            return;
        }
        Err(e) => {
            eprintln!("ct-agent: acme-issuance-complete callback failed (non-fatal, cert is already written): {e}");
            return;
        }
    }
    note_legacy_route_in_use("acme-issuance-complete");
    let legacy_url = format!("{base}/agent/acme-issuance-complete/{token}/{hostname}");
    if let Err(e) = http.post(&legacy_url).timeout(ADMISSION_REQUEST_TIMEOUT).send().await {
        // The legacy URL carries the routing token in its path: never let reqwest's Display print it.
        let e = e.without_url();
        eprintln!("ct-agent: acme-issuance-complete callback failed (non-fatal, cert is already written): {e}");
    }
}

/// Everything one issuance/renewal run needs.
pub struct AcmeCertConfig {
    /// Control-plane base URL (proves hostname ownership via `routing_token`).
    pub cp_url: String,
    /// This tunnel's own routing token, hex — never a DNS credential.
    pub routing_token: String,
    /// The hostname to request a certificate for.
    pub hostname: String,
    /// Where to write `fullchain.pem`/`privkey.pem` (created if missing).
    pub cert_out_dir: PathBuf,
    /// Where to persist the ACME account key (PKCS#8 DER) so renewals reuse
    /// the same account instead of registering a new one every run.
    pub account_key_path: PathBuf,
    /// DNS-over-HTTPS resolvers used to confirm the `_acme-challenge` TXT
    /// record is publicly visible before validation is triggered (see
    /// `crate::dns01_propagation`) -- more than one independent resolver
    /// operator, so a single resolver's stale negative cache (from an
    /// earlier attempt at the same hostname) can't block a retry. Reachable
    /// over 443 even when outbound UDP/53 is blocked.
    pub dns01_resolver_urls: Vec<String>,
    /// How long to wait for that TXT record to become publicly resolvable
    /// before giving up (deSEC and similar managed DNS backends replicate to
    /// public nameservers with a short but nonzero delay).
    pub dns01_propagation_timeout: Duration,
    /// How long to wait after publishing before the FIRST public-resolver
    /// lookup. Too low re-poisons the resolver cache with an NXDOMAIN that
    /// outlives the whole timeout (the #229 root cause); too high only costs
    /// issuance time. `None` uses the measured-safe default.
    pub dns01_initial_delay: Option<Duration>,
    /// Verify the challenge record against the zone's own authoritative
    /// nameservers (what Let's Encrypt actually queries, #229) rather than
    /// only public resolvers. Default `true`; set `false` only where direct
    /// DNS to those servers is impossible, or in hermetic tests whose mock
    /// hostname has no real zone.
    pub dns01_use_authoritative: bool,
    /// How many complete ACME orders to attempt when DNS-01 keeps losing the
    /// propagation race (#229). `None` uses the built-in default; keep it low
    /// -- every attempt is a real order against the CA's failed-validation
    /// rate limit.
    pub dns01_attempts: Option<u32>,
    /// ct-agent#172: extra ACME directory hosts (from `CT_ACME_ALLOW_DIRECTORY_HOST`)
    /// this agent may talk to beyond the known-CA registry, see
    /// [`crate::acme_client::directory_url_policy`]. Empty for every public deployment.
    pub acme_directory_extra_hosts: Vec<String>,
}

impl std::fmt::Debug for AcmeCertConfig {
    /// Hand-written so `routing_token` -- sufficient to take a tunnel's traffic -- never appears
    /// in a `{cfg:?}` log line or panic message.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AcmeCertConfig")
            .field("cp_url", &self.cp_url)
            .field("routing_token", &"<redacted>")
            .field("hostname", &self.hostname)
            .field("cert_out_dir", &self.cert_out_dir)
            .field("account_key_path", &self.account_key_path)
            .field("dns01_resolver_urls", &self.dns01_resolver_urls)
            .field("dns01_propagation_timeout", &self.dns01_propagation_timeout)
            .field("dns01_initial_delay", &self.dns01_initial_delay)
            .field("dns01_use_authoritative", &self.dns01_use_authoritative)
            .field("dns01_attempts", &self.dns01_attempts)
            .field("acme_directory_extra_hosts", &self.acme_directory_extra_hosts)
            .finish()
    }
}

impl AcmeCertConfig {
    /// Read from the environment: `CT_AGENT_CP_URL`, `CT_AGENT_TOKEN`,
    /// `CT_AGENT_HOSTNAME` (all required), `CT_ACME_CERT_OUT_DIR` (default
    /// `/shared/acme-cert`), `CT_ACME_ACCOUNT_KEY_PATH` (default
    /// `<cert_out_dir>/acme-account-key.der`), `CT_ACME_DNS01_RESOLVER_URLS`
    /// (comma-separated, defaults to two independent public DoH resolvers),
    /// `CT_ACME_DNS01_PROPAGATION_TIMEOUT_SECS` (default 180),
    /// `CT_ACME_DNS01_ATTEMPTS` (default 3 -- whole-order retries on the
    /// propagation race; every attempt costs a real CA order),
    /// `CT_ACME_DNS01_INITIAL_DELAY_SECS` (default 5 -- see
    /// `dns01_propagation::DEFAULT_INITIAL_DELAY`; lowering it risks
    /// re-poisoning the resolver cache). The ACME directory URL and any EAB
    /// credentials are no longer configured here at all (#233): the
    /// admission broker at `cp_url` is the sole source of both, for every
    /// issuance and every renewal alike -- there is no locally-configured
    /// fallback. The broker's directory URL must still pass
    /// [`crate::acme_client::directory_url_policy`] (ct-agent#172):
    /// `CT_ACME_ALLOW_DIRECTORY_HOST` (comma-separated hosts) extends the
    /// known-CA registry for a private CA.
    pub fn from_env() -> Result<Self, String> {
        Self::from_env_with(|k| std::env::var(k).ok())
    }

    pub(crate) fn from_env_with(get: impl Fn(&str) -> Option<String>) -> Result<Self, String> {
        let cp_url = get("CT_AGENT_CP_URL").filter(|s| !s.is_empty()).ok_or("CT_AGENT_CP_URL is required")?;
        let routing_token =
            get("CT_AGENT_TOKEN").filter(|s| !s.is_empty()).ok_or("CT_AGENT_TOKEN is required")?;
        let hostname =
            get("CT_AGENT_HOSTNAME").filter(|s| !s.is_empty()).ok_or("CT_AGENT_HOSTNAME is required")?;
        let cert_out_dir = PathBuf::from(
            get("CT_ACME_CERT_OUT_DIR").filter(|s| !s.is_empty()).unwrap_or_else(|| "/shared/acme-cert".to_string()),
        );
        let account_key_path = get("CT_ACME_ACCOUNT_KEY_PATH")
            .filter(|s| !s.is_empty())
            .map(PathBuf::from)
            .unwrap_or_else(|| cert_out_dir.join("acme-account-key.der"));
        let dns01_resolver_urls = get("CT_ACME_DNS01_RESOLVER_URLS")
            .filter(|s| !s.is_empty())
            .map(|s| s.split(',').map(|u| u.trim().to_string()).filter(|u| !u.is_empty()).collect::<Vec<_>>())
            // "," or " , " parses to no resolver at all, and an empty list made the
            // propagation check pass without a single lookup.
            .filter(|urls| !urls.is_empty())
            .unwrap_or_else(|| dns01_propagation::DEFAULT_RESOLVER_URLS.iter().map(|s| s.to_string()).collect());
        let dns01_initial_delay = get("CT_ACME_DNS01_INITIAL_DELAY_SECS")
            .filter(|s| !s.is_empty())
            .and_then(|s| s.parse::<u64>().ok())
            .map(Duration::from_secs);
        let dns01_propagation_timeout = get("CT_ACME_DNS01_PROPAGATION_TIMEOUT_SECS")
            .filter(|s| !s.is_empty())
            .and_then(|s| s.parse::<u64>().ok())
            .map(Duration::from_secs)
            .unwrap_or(dns01_propagation::DEFAULT_TIMEOUT);
        Ok(Self {
            cp_url,
            routing_token,
            hostname,
            cert_out_dir,
            account_key_path,
            dns01_resolver_urls,
            dns01_propagation_timeout,
            dns01_initial_delay,
            dns01_attempts: get("CT_ACME_DNS01_ATTEMPTS")
                .filter(|v| !v.is_empty())
                .and_then(|v| v.parse::<u32>().ok()),
            dns01_use_authoritative: crate::envflag::flag_named("CT_ACME_DNS01_AUTHORITATIVE", get("CT_ACME_DNS01_AUTHORITATIVE").as_deref(), true),
            acme_directory_extra_hosts: crate::acme_client::parse_allowed_directory_hosts(
                get(crate::acme_client::ALLOW_DIRECTORY_HOST_ENV).as_deref(),
            ),
        })
    }

    fn cert_path(&self) -> PathBuf {
        self.cert_out_dir.join("fullchain.pem")
    }
    fn key_path(&self) -> PathBuf {
        self.cert_out_dir.join("privkey.pem")
    }
}

/// Whether the cert at `path` is missing or due for renewal: by its own validity
/// window when the chain parses (see [`renewal_due_by_validity`]), else by file age.
fn needs_renewal(path: &Path) -> bool {
    let Ok(pem) = std::fs::read(path) else {
        return true; // no cert yet
    };
    if let Some((not_before, not_after)) = leaf_validity(&pem) {
        return renewal_due_by_validity(not_before, not_after, SystemTime::now());
    }
    let Ok(modified) = std::fs::metadata(path).and_then(|m| m.modified()) else {
        return true; // can't tell how old it is -- renew to be safe
    };
    renewal_due(modified, SystemTime::now())
}

/// F17: `false` only when both files parse and the private key is NOT the key the leaf
/// certificate certifies. The key and the chain are replaced with two renames, so a crash between
/// them leaves a new key with the old chain (or the reverse); such a pair would stay until the old
/// certificate is due, so it counts as "needs issuing". Anything that cannot be read or parsed
/// keeps the previous answer (renewal is decided by the certificate alone).
fn key_matches_certificate(key_path: &Path, cert_path: &Path) -> bool {
    let (Ok(key_pem), Ok(cert_pem)) = (std::fs::read_to_string(key_path), std::fs::read(cert_path)) else {
        return true;
    };
    let Ok(key_pair) = rcgen::KeyPair::from_pem(&key_pem) else {
        return true;
    };
    let Ok((_, block)) = x509_parser::pem::parse_x509_pem(&cert_pem) else {
        return true;
    };
    let Ok(cert) = block.parse_x509() else {
        return true;
    };
    key_pair.public_key_raw() == &*cert.public_key().subject_public_key.data
}

/// The first certificate's (the leaf's) `notBefore`/`notAfter` in a PEM chain.
fn leaf_validity(pem: &[u8]) -> Option<(SystemTime, SystemTime)> {
    let (_, block) = x509_parser::pem::parse_x509_pem(pem).ok()?;
    let cert = block.parse_x509().ok()?;
    let to_system = |t: x509_parser::time::ASN1Time| {
        u64::try_from(t.timestamp()).ok().map(|s| SystemTime::UNIX_EPOCH + Duration::from_secs(s))
    };
    Some((to_system(cert.validity().not_before)?, to_system(cert.validity().not_after)?))
}

/// Renew once two thirds of the certificate's own lifetime have passed -- day 60 of a
/// 90-day certificate, as before, but also day 30 of a 45-day one. A fixed age from the
/// file's mtime breaks as CA lifetimes shrink (Let's Encrypt's move to 45 days), and after
/// a restore with a fresh mtime.
pub(crate) fn renewal_due_by_validity(not_before: SystemTime, not_after: SystemTime, now: SystemTime) -> bool {
    let Ok(lifetime) = not_after.duration_since(not_before) else {
        return true; // nonsensical window -- renew to be safe
    };
    now >= not_before + lifetime * 2 / 3
}

/// Pure core of the file-age fallback in [`needs_renewal`] (ct-agent#179): a cert written
/// at `issued_at` is due at `now` once it is [`RENEW_AFTER_DAYS`] old. A `now` before
/// `issued_at` (the clock stepped back) counts as due, as before -- renew to be safe.
pub(crate) fn renewal_due(issued_at: SystemTime, now: SystemTime) -> bool {
    let age = now.duration_since(issued_at).unwrap_or(Duration::MAX);
    age >= Duration::from_secs(RENEW_AFTER_DAYS * 24 * 60 * 60)
}

/// The ACME account key at `path`, generated only when there is none (F19). Any other outcome of
/// reading it -- a permission error, an I/O error, a file that does not parse -- is an error, not
/// a reason to write a new key over the old path: the account at the CA, its rate limits and its
/// EAB binding belong to that key, and a transient read error would burn all three.
fn load_or_generate_account_key(path: &Path) -> Result<AccountKey, BoxError> {
    match std::fs::read(path) {
        Ok(der) => {
            return AccountKey::from_pkcs8(&der).map_err(|e| -> BoxError {
                format!(
                    "the acme account key at {} exists but does not parse ({e}); not replacing it. Restore it \
                     from a backup, or delete the file yourself to start a new CA account",
                    path.display()
                )
                .into()
            })
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => {
            return Err(format!("cannot read the acme account key at {}: {e}; not replacing it", path.display()).into())
        }
    }
    let key = AccountKey::generate()?;
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    // #31: the ACME ACCOUNT key, not just the certificate key. It authenticates this agent
    // to the CA — whoever reads it can issue and revoke certificates for the hostnames this
    // account is authorized for. `write_private` was already sitting in this file and this
    // one call was simply missing it.
    write_private(path, key.pkcs8_der())?;
    Ok(key)
}

/// Obtain a certificate if none exists yet, or renew it if the existing one
/// is old enough ([`RENEW_AFTER_DAYS`]). No-op (returns `Ok(false)`) when a
/// recent enough cert is already on disk **or** when the admission broker
/// (#233) says this hostname isn't eligible to issue yet (still `rot`, or
/// `gelb` waiting for its turn in the queue) — the caller should simply try
/// again later, exactly like today's "cert is still fresh" no-op.
///
/// The admission broker is a **hard requirement**, not an optional
/// enhancement with a fallback: no legacy/mixed-version compatibility path is
/// maintained here. If it doesn't answer, that is a real failure to surface,
/// not something to silently work around by falling back to a locally
/// configured directory/EAB — the broker is what decides which CA a
/// hostname's own certificate ever comes from, and that decision must never
/// be second-guessed client-side.
pub async fn obtain_or_renew(config: &AcmeCertConfig) -> Result<bool, BoxError> {
    if !needs_renewal(&config.cert_path()) && key_matches_certificate(&config.key_path(), &config.cert_path()) {
        return Ok(false);
    }
    let http = crate::http::shared();
    let admission = poll_admission_checked(&http, &config.cp_url, &config.routing_token, &config.hostname)
        .await
        .map_err(|failure| -> BoxError {
            match failure {
                // ct-agent#361: typed, so `run_renewal_loop` retries soon -- no CA order exists yet.
                PollFailure::Transient => Box::new(AdmissionUnreachable),
                PollFailure::Definitive => {
                    "admission broker did not respond -- cannot determine whether this hostname may issue yet".into()
                }
            }
        })?;
    if !admission.may_issue_now {
        eprintln!(
            "ct-agent: {} not yet eligible to issue (status={}); waiting on the admission broker",
            config.hostname, admission.status
        );
        return Ok(false);
    }
    let ca = admission
        .assigned_ca
        .as_ref()
        .ok_or("admission broker says this hostname may issue now, but assigned it no CA")?;
    let directory_url = ca.directory_url.clone();
    let eab = if ca.requires_eab { ca.eab_kid.clone().zip(ca.eab_hmac_key_b64url.clone()) } else { None };

    std::fs::create_dir_all(&config.cert_out_dir)?;
    let account = load_or_generate_account_key(&config.account_key_path)?;
    // ct-agent#172: the broker-assigned directory must pass the known-CA/override policy
    // before a byte is sent -- a spoofed broker must not turn this agent into an SSRF proxy.
    let mut client =
        AcmeClient::discover_with_allowed_hosts(&directory_url, account, &config.acme_directory_extra_hosts).await?;
    if let Some((kid, hmac_key)) = eab {
        client = client.with_eab(kid, hmac_key);
    }
    let publish = Dns01Provider::RemoteAgent(RemoteAgentDns01Client::new(
        config.cp_url.clone(),
        config.routing_token.clone(),
    ));
    let mut propagation =
        PropagationWaiter::new(config.dns01_resolver_urls.clone(), config.dns01_propagation_timeout);
    if let Some(delay) = config.dns01_initial_delay {
        propagation = propagation.with_initial_delay(delay);
    }
    // The authoritative check is the one that matches how Let's Encrypt
    // actually validates (#229). If this host genuinely cannot query the
    // authoritative servers (outbound 53 blocked), fall back to the weaker
    // public-resolver check rather than refusing to issue at all.
    let authoritative = if config.dns01_use_authoritative {
        match AuthoritativeChecker::from_system() {
            Ok(c) => Some(c),
            Err(e) => {
                eprintln!("ct-agent: authoritative DNS check unavailable ({e}); falling back to public resolvers");
                None
            }
        }
    } else {
        None
    };
    let issued = match config.dns01_attempts {
        Some(n) => {
            client
                .issue_certificate_with_attempts(&config.hostname, &publish, Some(&propagation), authoritative.as_ref(), n)
                .await?
        }
        None => {
            client.issue_certificate(&config.hostname, &publish, Some(&propagation), authoritative.as_ref()).await?
        }
    };

    // Stage both to `.new` temp paths first, promote only once both
    // stage-writes succeed. Two direct writes (the previous shape) leave a
    // crash/write-error window where a FRESH key lands on disk paired with
    // the STALE cert -- an origin's webserver that reloads key material as
    // soon as it changes would then serve a key that doesn't match its own
    // certificate, and nothing self-corrects the mismatch until the next
    // renewal is due (up to `RENEW_AFTER_DAYS`). Renamed key-before-cert,
    // same as before, so a reader polling for the cert file still never sees
    // a cert with no matching key on disk yet.
    let key_path = config.key_path();
    let cert_path = config.cert_path();
    let key_tmp = PathBuf::from(format!("{}.new", key_path.display()));
    let cert_tmp = PathBuf::from(format!("{}.new", cert_path.display()));
    write_private(&key_tmp, issued.key_pem.as_bytes())?;
    if let Err(e) = crate::secret_file::write_durable(&cert_tmp, issued.cert_chain_pem.as_bytes()) {
        let _ = std::fs::remove_file(&key_tmp);
        return Err(e.into());
    }
    std::fs::rename(&key_tmp, &key_path)?;
    std::fs::rename(&cert_tmp, &cert_path)?;
    crate::secret_file::sync_parent_dir(&cert_path)?;
    eprintln!(
        "ct-agent: obtained a certificate for {} ({} -> {})",
        config.hostname,
        directory_url,
        config.cert_out_dir.display()
    );
    // Tell the admission broker (#233) so it can flip this hostname to
    // `gruen` and log the completed issuance against the CA it assigned.
    notify_issuance_complete(&http, &config.cp_url, &config.routing_token, &config.hostname).await;
    Ok(true)
}

// #36: beide Varianten leben jetzt in `crate::secret_file` -- dieselbe Regel stand hier
// und in `Identity::save_secret_to`, und die zweite Kopie hatte die Lehre aus #31 nie
// mitbekommen (sie schrieb unter der umask und verengte erst danach).
use crate::secret_file::write_private;

/// Run [`obtain_or_renew`] once immediately, then keep checking forever — the
/// entry point `ct-agent certificate` runs. A failed attempt is logged, not
/// fatal: the next tick tries again, the same resilience posture as every
/// other long-running `ct-agent` subcommand.
///
/// Sleep interval is dynamic (#233): [`CHECK_INTERVAL`] (6h) once a cert is
/// issued or no admission broker is configured, but [`ADMISSION_POLL_INTERVAL`]
/// (15min) whenever this hostname is known to still be waiting (`rot`/`gelb`)
/// — a 48h claim window needs a much tighter loop than a settled renewal
/// cadence to actually be responsive.
///
/// ct-agent#361: a failure that is [`AdmissionUnreachable`] (the control plane could not be
/// asked: no CA order exists) retries with [`transient_retry_delay`], jittered, instead of
/// sleeping [`CHECK_INTERVAL`]; the first success or any other outcome resets that backoff.
pub async fn run_renewal_loop(config: AcmeCertConfig) -> ! {
    renewal_loop(
        &config.hostname,
        || obtain_or_renew(&config),
        || admission_poll_interval(&config),
        rand::random::<f64>,
    )
    .await
}

/// [`run_renewal_loop`]'s loop with the attempt, the settled-state pacing and the jitter
/// source injected, so the cadence is testable under paused time.
async fn renewal_loop<O, OF, P, PF>(
    hostname: &str,
    mut obtain: O,
    mut poll_interval: P,
    mut jitter: impl FnMut() -> f64,
) -> !
where
    O: FnMut() -> OF,
    OF: std::future::Future<Output = Result<bool, BoxError>>,
    P: FnMut() -> PF,
    PF: std::future::Future<Output = Duration>,
{
    let mut transient_failures: u32 = 0;
    loop {
        let sleep_for = match obtain().await {
            Ok(true) => {
                transient_failures = 0;
                CHECK_INTERVAL
            }
            Ok(false) => {
                transient_failures = 0;
                eprintln!("ct-agent: existing certificate for {hostname} is still fresh, or not yet admitted");
                poll_interval().await
            }
            Err(e) if e.downcast_ref::<AdmissionUnreachable>().is_some() => {
                transient_failures = transient_failures.saturating_add(1);
                let wait = crate::reconnect::equal_jitter(transient_retry_delay(transient_failures), jitter());
                eprintln!(
                    "ct-agent: certificate obtain/renew failed: {e} (no CA order was created;                      retry {transient_failures} in {wait:?})"
                );
                wait
            }
            Err(e) => {
                transient_failures = 0;
                eprintln!("ct-agent: certificate obtain/renew failed: {e}");
                CHECK_INTERVAL
            }
        };
        tokio::time::sleep(sleep_for).await;
    }
}

/// Which interval [`run_renewal_loop`] should sleep for next: a fresh,
/// independent admission poll purely to read `status` (separate from
/// [`obtain_or_renew`]'s own poll, which is already done by the time this
/// runs) — cheap (one HTTP GET, at most every 15 minutes), and keeps this
/// concern decoupled from `obtain_or_renew`'s `Result<bool, _>` return shape
/// rather than growing that into a richer type every existing test asserts
/// against as a plain bool.
async fn admission_poll_interval(config: &AcmeCertConfig) -> Duration {
    let http = crate::http::shared();
    match poll_admission(&http, &config.cp_url, &config.routing_token, &config.hostname).await {
        Some(a) if a.status != "gruen" => ADMISSION_POLL_INTERVAL,
        _ => CHECK_INTERVAL,
    }
}

#[cfg(test)]
mod tests {
    /// F19: only a missing file produces a new account key; a bad or unreadable one is kept.
    /// F17: a key that is not the leaf's key (the state a crash between the two renames leaves)
    /// is "needs issuing"; a matching pair, and files that do not parse, are left to the
    /// certificate's own age.
    #[test]
    fn a_key_that_is_not_the_leafs_key_is_detected() {
        let a = rcgen::generate_simple_self_signed(vec!["a.example".to_string()]).unwrap();
        let b = rcgen::generate_simple_self_signed(vec!["a.example".to_string()]).unwrap();
        let dir = std::env::temp_dir().join(format!("ct-acme-pair-{}-{}", std::process::id(), crate::codec::now_unix()));
        std::fs::create_dir_all(&dir).unwrap();
        let (key, cert) = (dir.join("privkey.pem"), dir.join("fullchain.pem"));
        std::fs::write(&cert, a.cert.pem()).unwrap();
        std::fs::write(&key, a.key_pair.serialize_pem()).unwrap();
        assert!(key_matches_certificate(&key, &cert), "the pair that belongs together");
        std::fs::write(&key, b.key_pair.serialize_pem()).unwrap();
        assert!(!key_matches_certificate(&key, &cert), "the new key with the old chain");
        std::fs::write(&key, "not a pem").unwrap();
        assert!(key_matches_certificate(&key, &cert), "unparseable: decided by the certificate alone");
        std::fs::remove_file(&key).unwrap();
        assert!(key_matches_certificate(&key, &cert), "no key file: unchanged behaviour");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn the_account_key_is_generated_only_when_missing() {
        let dir = std::env::temp_dir().join(format!("ct-acme-key-{}-{}", std::process::id(), crate::codec::now_unix()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("account.der");
        let first = load_or_generate_account_key(&path).expect("missing: generated");
        let again = load_or_generate_account_key(&path).expect("present: reused");
        assert_eq!(first.pkcs8_der(), again.pkcs8_der(), "the same key is read back");
        let garbage = b"not a key".to_vec();
        std::fs::write(&path, &garbage).unwrap();
        let err = load_or_generate_account_key(&path).err().expect("a file that does not parse is refused");
        assert!(err.to_string().contains("not replacing"), "{err}");
        assert_eq!(std::fs::read(&path).unwrap(), garbage, "the file was left alone");
        // A path that cannot be read as a file (a directory) is an error too, never a new key.
        let as_dir = dir.join("is-a-dir");
        std::fs::create_dir(&as_dir).unwrap();
        assert!(load_or_generate_account_key(&as_dir).is_err());
        assert!(as_dir.is_dir(), "nothing replaced the directory");
        let _ = std::fs::remove_dir_all(&dir);
    }

    use super::*;
    use axum::extract::{Json as AxJson, Path, State as AxState};
    use axum::http::{HeaderMap, StatusCode};
    use axum::routing::{get, head, post};
    use axum::Router;
    use serde_json::Value;
    use std::sync::{Arc, Mutex};

    fn env_lookup(present: Vec<(&str, &str)>) -> impl Fn(&str) -> Option<String> {
        let map: std::collections::HashMap<String, String> =
            present.into_iter().map(|(k, v)| (k.to_string(), v.to_string())).collect();
        move |k: &str| map.get(k).cloned()
    }

    #[test]
    fn from_env_requires_the_three_agent_specific_vars_and_defaults_the_rest() {
        for missing in ["CT_AGENT_CP_URL", "CT_AGENT_TOKEN", "CT_AGENT_HOSTNAME"] {
            let mut vars = vec![
                ("CT_AGENT_CP_URL", "https://cp.example"),
                ("CT_AGENT_TOKEN", "deadbeef"),
                ("CT_AGENT_HOSTNAME", "app.example.com"),
            ];
            vars.retain(|(k, _)| *k != missing);
            let err = AcmeCertConfig::from_env_with(env_lookup(vars)).unwrap_err();
            assert!(err.contains(missing), "{err}");
        }

        let cfg = AcmeCertConfig::from_env_with(env_lookup(vec![
            ("CT_AGENT_CP_URL", "https://cp.example"),
            ("CT_AGENT_TOKEN", "deadbeef"),
            ("CT_AGENT_HOSTNAME", "app.example.com"),
        ]))
        .unwrap();
        assert_eq!(cfg.cert_out_dir, PathBuf::from("/shared/acme-cert"));
        assert_eq!(cfg.account_key_path, PathBuf::from("/shared/acme-cert/acme-account-key.der"));
        assert_eq!(
            cfg.dns01_resolver_urls,
            dns01_propagation::DEFAULT_RESOLVER_URLS.iter().map(|s| s.to_string()).collect::<Vec<_>>()
        );
        assert_eq!(cfg.dns01_propagation_timeout, dns01_propagation::DEFAULT_TIMEOUT);
    }

    #[test]
    fn from_env_honors_explicit_overrides() {
        let env = |k: &str| match k {
            "CT_AGENT_CP_URL" => Some("https://cp.example".to_string()),
            "CT_AGENT_TOKEN" => Some("deadbeef".to_string()),
            "CT_AGENT_HOSTNAME" => Some("app.example.com".to_string()),
            "CT_ACME_CERT_OUT_DIR" => Some("/tmp/my-certs".to_string()),
            "CT_ACME_ACCOUNT_KEY_PATH" => Some("/tmp/my-account.der".to_string()),
            "CT_ACME_DNS01_RESOLVER_URLS" => Some("https://dns.google/resolve, https://dns.quad9.net/dns-query".to_string()),
            "CT_ACME_DNS01_PROPAGATION_TIMEOUT_SECS" => Some("30".to_string()),
            _ => None,
        };
        let cfg = AcmeCertConfig::from_env_with(env).unwrap();
        assert_eq!(cfg.cert_out_dir, PathBuf::from("/tmp/my-certs"));
        assert_eq!(cfg.account_key_path, PathBuf::from("/tmp/my-account.der"));
        assert_eq!(
            cfg.dns01_resolver_urls,
            vec!["https://dns.google/resolve".to_string(), "https://dns.quad9.net/dns-query".to_string()]
        );
        assert_eq!(cfg.dns01_propagation_timeout, Duration::from_secs(30));
    }

    fn cert_pem_valid(from: (i32, u8, u8), to: (i32, u8, u8)) -> Vec<u8> {
        let mut params = rcgen::CertificateParams::new(vec!["app.example.com".to_string()]).unwrap();
        params.not_before = rcgen::date_time_ymd(from.0, from.1, from.2);
        params.not_after = rcgen::date_time_ymd(to.0, to.1, to.2);
        let key = rcgen::KeyPair::generate().unwrap();
        params.self_signed(&key).unwrap().pem().into_bytes()
    }

    fn day(y2030_jan_day: u64) -> SystemTime {
        // 2030-01-01T00:00:00Z
        SystemTime::UNIX_EPOCH + Duration::from_secs(1_893_456_000 + (y2030_jan_day - 1) * 86_400)
    }

    #[test]
    fn renewal_follows_the_certificates_own_lifetime() {
        // A 45-day certificate: renewal at day 30, long before the 60-day file-age rule.
        let pem = cert_pem_valid((2030, 1, 1), (2030, 2, 15));
        let (nb, na) = leaf_validity(&pem).expect("parses");
        assert_eq!(nb, day(1));
        assert!(!renewal_due_by_validity(nb, na, day(25)));
        assert!(renewal_due_by_validity(nb, na, day(31)));
        // A 90-day certificate keeps the old day-60 behaviour.
        let pem = cert_pem_valid((2030, 1, 1), (2030, 4, 1));
        let (nb, na) = leaf_validity(&pem).unwrap();
        assert!(!renewal_due_by_validity(nb, na, day(59)));
        assert!(renewal_due_by_validity(nb, na, day(61)));
        assert!(leaf_validity(b"not a pem").is_none(), "falls back to file age");
    }

    #[test]
    fn an_empty_resolver_list_falls_back_to_the_defaults() {
        let env = |k: &str| match k {
            "CT_AGENT_CP_URL" => Some("https://cp.example".to_string()),
            "CT_AGENT_TOKEN" => Some("deadbeef".to_string()),
            "CT_AGENT_HOSTNAME" => Some("app.example.com".to_string()),
            "CT_ACME_DNS01_RESOLVER_URLS" => Some(" , ".to_string()),
            _ => None,
        };
        let cfg = AcmeCertConfig::from_env_with(env).unwrap();
        assert_eq!(
            cfg.dns01_resolver_urls,
            dns01_propagation::DEFAULT_RESOLVER_URLS.iter().map(|s| s.to_string()).collect::<Vec<_>>()
        );
    }

    /// #31: `write_private` must also FIX a file that already exists world-readable.
    ///
    /// `OpenOptions::mode()` applies at creation only, so the previous version silently
    /// left an existing 0644 file at 0644 and wrote the new private key into it. That is
    /// the realistic case, not the exotic one: key files are rewritten on every renewal.
    #[cfg(unix)]
    #[test]
    fn write_private_hardens_a_file_that_already_exists_world_readable_31() {
        use std::os::unix::fs::PermissionsExt;
        let dir = std::env::temp_dir().join(format!("ct-acme-perm-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("account.der");

        // A key file left behind at 0644 by an older agent, a restore, or a `touch`.
        std::fs::write(&path, b"stale").unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();

        write_private(&path, b"fresh-private-key-material").unwrap();

        let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(
            mode, 0o600,
            "an existing world-readable key file must be tightened, not written into as-is \
             (mode {mode:o})"
        );
        assert_eq!(
            std::fs::read(&path).unwrap(),
            b"fresh-private-key-material",
            "and the contents must actually be replaced"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn needs_renewal_is_true_for_a_missing_file_and_false_for_a_fresh_one() {
        let dir = std::env::temp_dir().join(format!("ct-acme-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("fullchain.pem");

        assert!(needs_renewal(&path), "no file yet -> needs issuance");

        std::fs::write(&path, "cert").unwrap();
        assert!(!needs_renewal(&path), "freshly written -> not due for renewal");

        // Backdate the file past the renewal window.
        let old = SystemTime::now() - Duration::from_secs((RENEW_AFTER_DAYS + 1) * 24 * 60 * 60);
        let f = std::fs::File::open(&path).unwrap();
        f.set_modified(old).unwrap();
        assert!(needs_renewal(&path), "older than the renewal window -> due");

        let _ = std::fs::remove_dir_all(&dir);
    }

    // --- End-to-end: obtain_or_renew against a mock ACME + mock control plane ---

    /// The admission broker's answer a mock control plane hands back. Default
    /// (see `spawn_mock_with_doh_delay` below) is "go ahead now, using this
    /// same mock's own ACME directory" -- exactly what every pre-#233 test in
    /// this module needs, since the admission broker is now a hard
    /// requirement for `obtain_or_renew` with no fallback. Tests that need to
    /// exercise the broker's OTHER behaviors (not yet eligible, a different
    /// assigned CA) overwrite this mutex before calling `obtain_or_renew`.
    #[derive(Clone)]
    struct MockAdmission {
        status: &'static str,
        may_issue_now: bool,
        assigned_ca: Option<MockAssignedCa>,
    }
    #[derive(Clone)]
    struct MockAssignedCa {
        directory_url: String,
        requires_eab: bool,
        eab_kid: Option<String>,
        eab_hmac_key_b64url: Option<String>,
    }

    struct MockAll {
        base: String,
        order_status: Mutex<&'static str>,
        dns01_hits: Mutex<Vec<Value>>,
        cp_publish_ok: bool,
        doh_hits: Mutex<u32>,
        doh_answers_after: u32,
        admission: Mutex<MockAdmission>,
        issuance_complete_hits: Mutex<u32>,
    }

    async fn spawn_mock(cp_publish_ok: bool) -> (String, Arc<MockAll>) {
        spawn_mock_with_doh_delay(cp_publish_ok, 0).await
    }

    async fn spawn_mock_with_doh_delay(cp_publish_ok: bool, doh_answers_after: u32) -> (String, Arc<MockAll>) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let base = format!("http://{addr}");
        let state = Arc::new(MockAll {
            base: base.clone(),
            order_status: Mutex::new("pending"),
            dns01_hits: Mutex::new(Vec::new()),
            cp_publish_ok,
            doh_hits: Mutex::new(0),
            doh_answers_after,
            admission: Mutex::new(MockAdmission {
                status: "gelb",
                may_issue_now: true,
                assigned_ca: Some(MockAssignedCa {
                    directory_url: format!("http://{addr}/directory"),
                    requires_eab: false,
                    eab_kid: None,
                    eab_hmac_key_b64url: None,
                }),
            }),
            issuance_complete_hits: Mutex::new(0),
        });

        fn nonce() -> HeaderMap {
            let mut h = HeaderMap::new();
            h.insert("replay-nonce", "n1".parse().unwrap());
            h
        }

        async fn directory(AxState(s): AxState<Arc<MockAll>>) -> impl axum::response::IntoResponse {
            (
                nonce(),
                AxJson(serde_json::json!({
                    "newNonce": format!("{}/new-nonce", s.base),
                    "newAccount": format!("{}/new-account", s.base),
                    "newOrder": format!("{}/new-order", s.base),
                })),
            )
        }
        async fn new_nonce() -> impl axum::response::IntoResponse {
            (StatusCode::OK, nonce())
        }
        async fn new_account(AxState(s): AxState<Arc<MockAll>>) -> impl axum::response::IntoResponse {
            let mut h = nonce();
            h.insert("location", format!("{}/acct/1", s.base).parse().unwrap());
            (StatusCode::OK, h, AxJson(serde_json::json!({"status": "valid"})))
        }
        async fn new_order(AxState(s): AxState<Arc<MockAll>>) -> impl axum::response::IntoResponse {
            let mut h = nonce();
            h.insert("location", format!("{}/order/1", s.base).parse().unwrap());
            (
                StatusCode::OK,
                h,
                AxJson(serde_json::json!({
                    "status": "pending",
                    "authorizations": [format!("{}/authz/1", s.base)],
                    "finalize": format!("{}/finalize/1", s.base),
                })),
            )
        }
        async fn get_authz(AxState(s): AxState<Arc<MockAll>>) -> impl axum::response::IntoResponse {
            (
                nonce(),
                AxJson(serde_json::json!({
                    "status": if *s.order_status.lock().unwrap() == "pending" { "pending" } else { "valid" },
                    "challenges": [{ "type": "dns-01", "token": "dtok", "url": format!("{}/challenge/1", s.base) }]
                })),
            )
        }
        async fn respond_challenge(AxState(s): AxState<Arc<MockAll>>) -> impl axum::response::IntoResponse {
            *s.order_status.lock().unwrap() = "ready";
            (nonce(), AxJson(serde_json::json!({"status": "processing"})))
        }
        async fn get_order(AxState(s): AxState<Arc<MockAll>>) -> impl axum::response::IntoResponse {
            let status = *s.order_status.lock().unwrap();
            let mut body = serde_json::json!({
                "status": status,
                "authorizations": [format!("{}/authz/1", s.base)],
                "finalize": format!("{}/finalize/1", s.base),
            });
            if status == "valid" {
                body["certificate"] = serde_json::json!(format!("{}/cert/1", s.base));
            }
            (nonce(), AxJson(body))
        }
        async fn finalize(AxState(s): AxState<Arc<MockAll>>) -> impl axum::response::IntoResponse {
            *s.order_status.lock().unwrap() = "valid";
            (nonce(), AxJson(serde_json::json!({"status": "valid"})))
        }
        async fn get_cert() -> impl axum::response::IntoResponse {
            (nonce(), "-----BEGIN CERTIFICATE-----\nmock\n-----END CERTIFICATE-----\n")
        }
        async fn dns01_publish(
            AxState(s): AxState<Arc<MockAll>>,
            AxJson(body): AxJson<Value>,
        ) -> StatusCode {
            s.dns01_hits.lock().unwrap().push(body);
            if s.cp_publish_ok {
                StatusCode::OK
            } else {
                StatusCode::FORBIDDEN
            }
        }
        async fn dns01_clear() -> StatusCode {
            StatusCode::OK
        }
        async fn acme_admission(AxState(s): AxState<Arc<MockAll>>) -> impl axum::response::IntoResponse {
            let a = s.admission.lock().unwrap().clone();
            let body = serde_json::json!({
                "status": a.status,
                "may_issue_now": a.may_issue_now,
                "assigned_ca": a.assigned_ca.map(|ca| serde_json::json!({
                    "name": "mock-ca",
                    "directory_url": ca.directory_url,
                    "requires_eab": ca.requires_eab,
                    "eab_kid": ca.eab_kid,
                    "eab_hmac_key_b64url": ca.eab_hmac_key_b64url,
                })),
            });
            (StatusCode::OK, AxJson(body))
        }
        async fn acme_issuance_complete(AxState(s): AxState<Arc<MockAll>>) -> StatusCode {
            *s.issuance_complete_hits.lock().unwrap() += 1;
            StatusCode::OK
        }
        // Stands in for a public DoH resolver: immediately echoes back whatever
        // value the last dns01_publish call recorded, so the propagation check
        // in obtain_or_renew sees the record as already visible -- no real
        // network, no arbitrary sleep needed to keep this test fast.
        async fn doh(AxState(s): AxState<Arc<MockAll>>) -> AxJson<Value> {
            let n = {
                let mut hits = s.doh_hits.lock().unwrap();
                let seen = *hits;
                *hits += 1;
                seen
            };
            if n < s.doh_answers_after {
                return AxJson(serde_json::json!({"Status": 0, "Answer": []}));
            }
            let value = s.dns01_hits.lock().unwrap().last().and_then(|h| h["value"].as_str().map(str::to_string));
            match value {
                Some(v) => AxJson(serde_json::json!({"Status": 0, "Answer": [{"data": format!("\"{v}\"")}]})),
                None => AxJson(serde_json::json!({"Status": 0, "Answer": []})),
            }
        }

        let app = Router::new()
            .route("/directory", get(directory))
            .route("/new-nonce", head(new_nonce))
            .route("/new-account", post(new_account))
            .route("/new-order", post(new_order))
            .route("/authz/1", post(get_authz))
            .route("/challenge/1", post(respond_challenge))
            .route("/order/1", post(get_order))
            .route("/finalize/1", post(finalize))
            .route("/cert/1", post(get_cert))
            .route("/agent/dns01-challenge", post(dns01_publish))
            .route("/agent/dns01-challenge/clear", post(dns01_clear))
            .route("/agent/acme-admission/:token/:hostname", get(acme_admission))
            .route("/agent/acme-issuance-complete/:token/:hostname", post(acme_issuance_complete))
            .route("/doh", get(doh))
            .with_state(state.clone());
        tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });
        (base, state)
    }

    #[tokio::test]
    async fn obtain_or_renew_writes_key_then_cert_and_is_a_no_op_on_the_next_call() {
        let (base, mock) = spawn_mock(true).await;
        let dir = std::env::temp_dir().join(format!("ct-acme-e2e-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);

        let config = AcmeCertConfig {
            cp_url: base.clone(),
            routing_token: "deadbeef".to_string(),
            hostname: "app.example.com".to_string(),
            cert_out_dir: dir.clone(),
            account_key_path: dir.join("account.der"),
            dns01_resolver_urls: vec![format!("{base}/doh")],
            dns01_propagation_timeout: Duration::from_secs(5),
            dns01_initial_delay: Some(Duration::ZERO),
            dns01_use_authoritative: false,
            dns01_attempts: Some(1),
            acme_directory_extra_hosts: vec!["127.0.0.1".to_string()],
        };

        let did_issue = obtain_or_renew(&config).await.unwrap();
        assert!(did_issue, "no cert existed yet -> issued one");
        assert!(std::fs::read_to_string(config.cert_path()).unwrap().contains("BEGIN CERTIFICATE"));
        assert!(std::fs::read_to_string(config.key_path()).unwrap().contains("PRIVATE KEY"));
        assert!(std::fs::metadata(&config.account_key_path).is_ok(), "account key persisted for reuse");

        // The DNS-01 publish call the mock control plane received carries the
        // routing token + bare hostname -- proving the RemoteAgent wiring
        // (not a direct DesecClient) is what obtain_or_renew actually uses.
        {
            let hits = mock.dns01_hits.lock().unwrap();
            assert_eq!(hits.len(), 1);
            assert_eq!(hits[0]["token"], "deadbeef");
            assert_eq!(hits[0]["hostname"], "app.example.com");
        }

        // A second call with the just-written (fresh) cert is a no-op --
        // proving the file-age renewal check actually gates re-issuance.
        let did_issue_again = obtain_or_renew(&config).await.unwrap();
        assert!(!did_issue_again, "a fresh cert must not trigger a redundant issuance");

        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A crash/write-error between the key write and the cert write must
    /// never leave a FRESH key on disk paired with a STALE (or missing)
    /// cert -- an origin reloading key material as soon as it changes would
    /// then serve a key that doesn't match its own certificate.
    ///
    /// Forces the cert stage-write to fail unconditionally: a pre-existing
    /// directory at the exact `.new` target path errors with `EISDIR`
    /// regardless of user/permissions. `chmod`-based fault injection is
    /// silently useless here -- `cargo test` runs as root in this repo's
    /// Docker test environment, and root ignores permission bits entirely
    /// (the #51/#52 lesson).
    #[tokio::test]
    async fn obtain_or_renew_leaves_no_key_cert_pair_on_disk_when_the_cert_write_fails() {
        let (base, _mock) = spawn_mock(true).await;
        let dir = std::env::temp_dir().join(format!("ct-acme-e2e-certfail-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();

        let config = AcmeCertConfig {
            cp_url: base.clone(),
            routing_token: "deadbeef".to_string(),
            hostname: "app.example.com".to_string(),
            cert_out_dir: dir.clone(),
            account_key_path: dir.join("account.der"),
            dns01_resolver_urls: vec![format!("{base}/doh")],
            dns01_propagation_timeout: Duration::from_secs(5),
            dns01_initial_delay: Some(Duration::ZERO),
            dns01_use_authoritative: false,
            dns01_attempts: Some(1),
            acme_directory_extra_hosts: vec!["127.0.0.1".to_string()],
        };

        let cert_tmp = PathBuf::from(format!("{}.new", config.cert_path().display()));
        std::fs::create_dir_all(&cert_tmp).unwrap();

        let result = obtain_or_renew(&config).await;
        assert!(result.is_err(), "cert stage-write failure must surface as an error, not a silent partial write");

        assert!(!config.key_path().exists(), "no key may be promoted when the cert never staged successfully");
        assert!(!config.cert_path().exists(), "no cert may appear either");
        let key_tmp = PathBuf::from(format!("{}.new", config.key_path().display()));
        assert!(!key_tmp.exists(), "no leftover key temp file");

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn obtain_or_renew_surfaces_a_forbidden_dns01_publish_as_an_error_not_a_silent_no_op() {
        let (base, _mock) = spawn_mock(false).await;
        let dir = std::env::temp_dir().join(format!("ct-acme-e2e-forbidden-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let config = AcmeCertConfig {
            cp_url: base.clone(),
            routing_token: "not-the-owner".to_string(),
            hostname: "app.example.com".to_string(),
            cert_out_dir: dir.clone(),
            account_key_path: dir.join("account.der"),
            dns01_resolver_urls: vec![format!("{base}/doh")],
            dns01_propagation_timeout: Duration::from_secs(5),
            dns01_initial_delay: Some(Duration::ZERO),
            dns01_use_authoritative: false,
            dns01_attempts: Some(1),
            acme_directory_extra_hosts: vec!["127.0.0.1".to_string()],
        };
        let err = obtain_or_renew(&config).await.unwrap_err();
        assert!(err.to_string().contains("publishing"), "{err}");
        assert!(!config.cert_path().exists(), "no cert file written on a failed issuance");
        let _ = std::fs::remove_dir_all(&dir);
    }

    // --- Reproduces #229: publish succeeding must not be treated as "the CA
    // can already see it" -- these two pin down the actual reported failure
    // shape (NXDOMAIN at validation time despite a successful publish call).

    #[tokio::test]
    async fn obtain_or_renew_waits_out_a_delayed_dns01_propagation_then_succeeds() {
        // The mock's own DoH-lookalike withholds the TXT answer for the first
        // lookup, simulating deSEC not having replicated the record to public
        // nameservers yet -- issuance must still complete once it appears.
        let (base, mock) = spawn_mock_with_doh_delay(true, 1).await;
        let dir = std::env::temp_dir().join(format!("ct-acme-e2e-delayed-doh-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let config = AcmeCertConfig {
            cp_url: base.clone(),
            routing_token: "deadbeef".to_string(),
            hostname: "app.example.com".to_string(),
            cert_out_dir: dir.clone(),
            account_key_path: dir.join("account.der"),
            dns01_resolver_urls: vec![format!("{base}/doh")],
            dns01_propagation_timeout: Duration::from_secs(10),
            dns01_initial_delay: Some(Duration::ZERO),
            dns01_use_authoritative: false,
            dns01_attempts: Some(1),
            acme_directory_extra_hosts: vec!["127.0.0.1".to_string()],
        };

        let did_issue = obtain_or_renew(&config).await.unwrap();
        assert!(did_issue);
        assert!(std::fs::read_to_string(config.cert_path()).unwrap().contains("BEGIN CERTIFICATE"));
        assert!(*mock.doh_hits.lock().unwrap() >= 2, "retried the DoH lookup at least once before succeeding");

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn obtain_or_renew_fails_clearly_instead_of_racing_the_ca_when_dns01_never_becomes_visible() {
        // The publish call to the control plane succeeds (unlike the
        // already-covered forbidden-token case above), but the record never
        // becomes publicly visible -- must fail with a clear propagation
        // error and never reach/trigger the ACME server's own validation,
        // not the confusing "authorization became invalid: NXDOMAIN" shape
        // an agent would otherwise see straight from Let's Encrypt.
        let (base, _mock) = spawn_mock_with_doh_delay(true, u32::MAX).await;
        let dir = std::env::temp_dir().join(format!("ct-acme-e2e-stuck-doh-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let config = AcmeCertConfig {
            cp_url: base.clone(),
            routing_token: "deadbeef".to_string(),
            hostname: "app.example.com".to_string(),
            cert_out_dir: dir.clone(),
            account_key_path: dir.join("account.der"),
            dns01_resolver_urls: vec![format!("{base}/doh")],
            dns01_propagation_timeout: Duration::from_millis(200),
            dns01_initial_delay: Some(Duration::ZERO),
            dns01_use_authoritative: false,
            dns01_attempts: Some(1),
            acme_directory_extra_hosts: vec!["127.0.0.1".to_string()],
        };

        let err = obtain_or_renew(&config).await.unwrap_err();
        assert!(err.to_string().contains("DNS-01 propagation check failed"), "{err}");
        assert!(!config.cert_path().exists(), "no cert file written when propagation never confirms");
        let _ = std::fs::remove_dir_all(&dir);
    }

    // --- #233: the admission broker is a hard requirement, not an optional
    // enhancement with a legacy fallback -- these pin that down directly.

    #[tokio::test]
    async fn obtain_or_renew_skips_issuance_when_the_admission_broker_says_not_yet() {
        let (base, mock) = spawn_mock(true).await;
        *mock.admission.lock().unwrap() = MockAdmission { status: "gelb", may_issue_now: false, assigned_ca: None };
        let dir = std::env::temp_dir().join(format!("ct-acme-e2e-not-admitted-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let config = AcmeCertConfig {
            cp_url: base.clone(),
            routing_token: "deadbeef".to_string(),
            hostname: "app.example.com".to_string(),
            cert_out_dir: dir.clone(),
            account_key_path: dir.join("account.der"),
            dns01_resolver_urls: vec![format!("{base}/doh")],
            dns01_propagation_timeout: Duration::from_secs(5),
            dns01_initial_delay: Some(Duration::ZERO),
            dns01_use_authoritative: false,
            dns01_attempts: Some(1),
            acme_directory_extra_hosts: vec!["127.0.0.1".to_string()],
        };

        let did_issue = obtain_or_renew(&config).await.unwrap();
        assert!(!did_issue, "admission broker says not yet eligible -> quiet no-op, not an error");
        assert!(!config.cert_path().exists());
        assert!(mock.dns01_hits.lock().unwrap().is_empty(), "never even attempted a DNS-01 publish");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn obtain_or_renew_requires_the_admission_broker_to_answer_at_all() {
        // No mock server, no admission endpoint to reach -- this must be a
        // hard failure (no fallback to some locally-assumed directory).
        let dir = std::env::temp_dir().join(format!("ct-acme-e2e-no-broker-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let config = AcmeCertConfig {
            cp_url: "http://127.0.0.1:1".to_string(),
            routing_token: "deadbeef".to_string(),
            hostname: "app.example.com".to_string(),
            cert_out_dir: dir.clone(),
            account_key_path: dir.join("account.der"),
            dns01_resolver_urls: vec![],
            dns01_propagation_timeout: Duration::from_secs(5),
            dns01_initial_delay: Some(Duration::ZERO),
            dns01_use_authoritative: false,
            dns01_attempts: Some(1),
            acme_directory_extra_hosts: vec!["127.0.0.1".to_string()],
        };
        let err = obtain_or_renew(&config).await.unwrap_err();
        assert!(err.to_string().contains("admission broker did not respond"), "{err}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn obtain_or_renew_uses_the_admission_brokers_assigned_ca_authoritatively() {
        let (base, mock) = spawn_mock(true).await;
        // Point this hostname at a SECOND mock ACME server via the admission
        // response -- proving the broker's assignment is what actually gets
        // used, not just a same-server coincidence.
        let (base2, _mock2) = spawn_mock(true).await;
        *mock.admission.lock().unwrap() = MockAdmission {
            status: "gelb",
            may_issue_now: true,
            assigned_ca: Some(MockAssignedCa {
                directory_url: format!("{base2}/directory"),
                requires_eab: false,
                eab_kid: None,
                eab_hmac_key_b64url: None,
            }),
        };
        let dir = std::env::temp_dir().join(format!("ct-acme-e2e-assigned-ca-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let config = AcmeCertConfig {
            cp_url: base.clone(),
            routing_token: "deadbeef".to_string(),
            hostname: "app.example.com".to_string(),
            cert_out_dir: dir.clone(),
            account_key_path: dir.join("account.der"),
            dns01_resolver_urls: vec![format!("{base}/doh")],
            dns01_propagation_timeout: Duration::from_secs(5),
            dns01_initial_delay: Some(Duration::ZERO),
            dns01_use_authoritative: false,
            dns01_attempts: Some(1),
            acme_directory_extra_hosts: vec!["127.0.0.1".to_string()],
        };

        let did_issue = obtain_or_renew(&config).await.unwrap();
        assert!(did_issue, "succeeded via the admission broker's assigned directory (a different mock server)");
        assert_eq!(*mock.issuance_complete_hits.lock().unwrap(), 1, "completion callback fired exactly once");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// ct-agent#98/CADS-Tunnel#666: the routing token must go via the `x-ct-agent-token`
    /// header on the new host-only route -- proves the new form works standalone (a
    /// server that has ONLY upgraded, no legacy route at all), and that the token
    /// actually arrives as a header, not embedded in the path.
    #[tokio::test]
    async fn poll_admission_uses_the_new_header_route_when_available() {
        async fn admission_new(
            AxState(seen): AxState<Arc<Mutex<Option<String>>>>,
            headers: HeaderMap,
        ) -> AxJson<Value> {
            *seen.lock().unwrap() = headers.get(AGENT_TOKEN_HEADER).and_then(|v| v.to_str().ok()).map(String::from);
            AxJson(serde_json::json!({"status": "rot", "may_issue_now": false, "assigned_ca": null}))
        }
        let seen_token: Arc<Mutex<Option<String>>> = Arc::new(Mutex::new(None));
        let app = Router::new()
            .route("/agent/acme-admission/:hostname", get(admission_new))
            .with_state(seen_token.clone());
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });

        let http = reqwest::Client::new();
        let admission = poll_admission(&http, &format!("http://{addr}"), "deadbeef-token", "app.example.com")
            .await
            .expect("the new route alone (no legacy route mounted) must be enough to succeed");
        assert_eq!(admission.status, "rot");
        assert_eq!(seen_token.lock().unwrap().as_deref(), Some("deadbeef-token"), "token must arrive via the header");
    }

    /// ct-agent#98/CADS-Tunnel#666: an older control-plane that only has the legacy
    /// path-based route (the new route 404s) must still work via fallback -- the
    /// "compatibility window for mixed CP/agent versions" CADS-Tunnel#666 asked for.
    #[tokio::test]
    async fn poll_admission_falls_back_to_the_legacy_path_route_when_the_new_one_is_missing() {
        async fn admission_legacy(Path((token, _hostname)): Path<(String, String)>) -> AxJson<Value> {
            AxJson(serde_json::json!({"status": if token == "deadbeef-token" { "gruen" } else { "rot" }, "may_issue_now": token == "deadbeef-token", "assigned_ca": null}))
        }
        // Deliberately does NOT mount /agent/acme-admission/:hostname -- simulates an
        // unupgraded control-plane that has never heard of the new route.
        let app = Router::new().route("/agent/acme-admission/:token/:hostname", get(admission_legacy));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });

        let http = reqwest::Client::new();
        let admission = poll_admission(&http, &format!("http://{addr}"), "deadbeef-token", "app.example.com")
            .await
            .expect("must fall back to the legacy route and still succeed against an unupgraded control plane");
        assert_eq!(admission.status, "gruen");
        assert!(admission.may_issue_now);
    }

    /// ct-agent#98/CADS-Tunnel#666: same fallback shape, mirrored for the issuance-complete
    /// callback -- proves the fix covers both endpoints, not just admission polling.
    #[tokio::test]
    async fn notify_issuance_complete_falls_back_to_the_legacy_path_route() {
        let hits: Arc<Mutex<u32>> = Arc::new(Mutex::new(0));
        async fn issuance_legacy(AxState(hits): AxState<Arc<Mutex<u32>>>, Path((_token, _hostname)): Path<(String, String)>) -> StatusCode {
            *hits.lock().unwrap() += 1;
            StatusCode::OK
        }
        let app = Router::new()
            .route("/agent/acme-issuance-complete/:token/:hostname", post(issuance_legacy))
            .with_state(hits.clone());
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });

        let http = reqwest::Client::new();
        notify_issuance_complete(&http, &format!("http://{addr}"), "deadbeef-token", "app.example.com").await;
        assert_eq!(*hits.lock().unwrap(), 1, "the legacy callback must still fire once via fallback");
    }

    /// ct-agent#171 test double: a control plane whose header-based routes answer with a
    /// configurable status/body, plus counters on the legacy token-in-URL routes -- the
    /// assertion in every #171 test is that those counters stay at zero.
    struct LegacyHits {
        admission: Mutex<u32>,
        issuance: Mutex<u32>,
    }

    async fn spawn_cp_with_counted_legacy_routes(new_status: StatusCode, new_body: &'static str) -> (String, Arc<LegacyHits>) {
        async fn admission_new(AxState((status, body)): AxState<(StatusCode, &'static str)>) -> (StatusCode, String) {
            (status, body.to_string())
        }
        async fn issuance_new(AxState((status, _)): AxState<(StatusCode, &'static str)>) -> StatusCode {
            status
        }
        async fn admission_legacy(
            AxState(hits): AxState<Arc<LegacyHits>>,
            Path((_token, _hostname)): Path<(String, String)>,
        ) -> AxJson<Value> {
            *hits.admission.lock().unwrap() += 1;
            AxJson(serde_json::json!({"status": "gruen", "may_issue_now": true, "assigned_ca": null}))
        }
        async fn issuance_legacy(
            AxState(hits): AxState<Arc<LegacyHits>>,
            Path((_token, _hostname)): Path<(String, String)>,
        ) -> StatusCode {
            *hits.issuance.lock().unwrap() += 1;
            StatusCode::OK
        }
        let hits = Arc::new(LegacyHits { admission: Mutex::new(0), issuance: Mutex::new(0) });
        let new_routes = Router::new()
            .route("/agent/acme-admission/:hostname", get(admission_new))
            .route("/agent/acme-issuance-complete/:hostname", post(issuance_new))
            .with_state((new_status, new_body));
        let legacy_routes = Router::new()
            .route("/agent/acme-admission/:token/:hostname", get(admission_legacy))
            .route("/agent/acme-issuance-complete/:token/:hostname", post(issuance_legacy))
            .with_state(hits.clone());
        let app = new_routes.merge(legacy_routes);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        (format!("http://{addr}"), hits)
    }

    /// ct-agent#171: a transient 5xx on the header route is that route's own failure --
    /// the legacy token-in-URL route (which would put the bearer routing token into
    /// proxy/LB access logs) must not be touched.
    #[tokio::test]
    async fn poll_admission_never_falls_back_to_the_legacy_url_on_a_500_171() {
        let (base, hits) = spawn_cp_with_counted_legacy_routes(StatusCode::INTERNAL_SERVER_ERROR, "boom").await;
        let http = reqwest::Client::new();
        let admission = poll_admission(&http, &base, "deadbeef-token", "app.example.com").await;
        assert!(admission.is_none(), "a 500 on the header route is a failure, not a legacy success");
        assert_eq!(*hits.admission.lock().unwrap(), 0, "the legacy token-in-URL route must never be hit on a 500");
    }

    /// ct-agent#171: a 200 with an unparseable body is likewise NOT a route-missing signal.
    #[tokio::test]
    async fn poll_admission_never_falls_back_to_the_legacy_url_on_invalid_json_171() {
        let (base, hits) = spawn_cp_with_counted_legacy_routes(StatusCode::OK, "<html>not json</html>").await;
        let http = reqwest::Client::new();
        let admission = poll_admission(&http, &base, "deadbeef-token", "app.example.com").await;
        assert!(admission.is_none(), "an unparseable header-route body is a failure, not a legacy success");
        assert_eq!(*hits.admission.lock().unwrap(), 0, "the legacy token-in-URL route must never be hit on bad JSON");
    }

    /// ct-agent#171: an EXPLICIT 404 from the header route is the one signal that still
    /// selects the legacy route (an unupgraded control plane).
    #[tokio::test]
    async fn poll_admission_falls_back_to_the_legacy_url_only_on_an_explicit_404_171() {
        let (base, hits) = spawn_cp_with_counted_legacy_routes(StatusCode::NOT_FOUND, "no such route").await;
        let http = reqwest::Client::new();
        let admission = poll_admission(&http, &base, "deadbeef-token", "app.example.com").await;
        assert!(admission.is_some_and(|a| a.may_issue_now), "404 -> legacy route answers");
        assert_eq!(*hits.admission.lock().unwrap(), 1);
    }

    /// ct-agent#171: the issuance-complete callback follows the same rule -- 5xx never
    /// reaches the legacy URL, 404 does.
    #[tokio::test]
    async fn notify_issuance_complete_never_falls_back_on_a_500_but_does_on_a_404_171() {
        let http = reqwest::Client::new();
        let (base, hits) = spawn_cp_with_counted_legacy_routes(StatusCode::BAD_GATEWAY, "").await;
        notify_issuance_complete(&http, &base, "deadbeef-token", "app.example.com").await;
        assert_eq!(*hits.issuance.lock().unwrap(), 0, "a 502 must not leak the token into the legacy URL");

        let (base, hits) = spawn_cp_with_counted_legacy_routes(StatusCode::NOT_FOUND, "").await;
        notify_issuance_complete(&http, &base, "deadbeef-token", "app.example.com").await;
        assert_eq!(*hits.issuance.lock().unwrap(), 1, "an explicit 404 still selects the legacy callback");
    }

    // ---- ct-agent#361: a briefly unreachable control plane must not cost six hours ----

    fn config_for_cp(cp_url: &str, dir: &std::path::Path) -> AcmeCertConfig {
        AcmeCertConfig {
            cp_url: cp_url.to_string(),
            routing_token: "deadbeef".to_string(),
            hostname: "app.example.com".to_string(),
            cert_out_dir: dir.to_path_buf(),
            account_key_path: dir.join("account.der"),
            dns01_resolver_urls: vec![],
            dns01_propagation_timeout: Duration::from_secs(5),
            dns01_initial_delay: Some(Duration::ZERO),
            dns01_use_authoritative: false,
            dns01_attempts: Some(1),
            acme_directory_extra_hosts: vec![],
        }
    }

    #[test]
    fn transient_retry_delay_doubles_from_30s_and_caps_at_30min_361() {
        let secs = |n| transient_retry_delay(n).as_secs();
        assert_eq!((1..=8).map(secs).collect::<Vec<_>>(), [30, 60, 120, 240, 480, 960, 1800, 1800]);
        // Total, not an off-by-one: 0 behaves like 1, and a huge count neither overflows nor exceeds the cap.
        assert_eq!(secs(0), 30);
        assert_eq!(transient_retry_delay(u32::MAX), TRANSIENT_RETRY_CAP);
        assert!(TRANSIENT_RETRY_CAP < CHECK_INTERVAL);
    }

    #[tokio::test]
    async fn poll_failures_are_classified_transient_or_definitive_361() {
        let http = reqwest::Client::new();
        for (status, body, want) in [
            (StatusCode::INTERNAL_SERVER_ERROR, "boom", PollFailure::Transient),
            (StatusCode::BAD_GATEWAY, "", PollFailure::Transient),
            (StatusCode::OK, "<html>not json</html>", PollFailure::Transient),
            (StatusCode::UNAUTHORIZED, "", PollFailure::Definitive),
            (StatusCode::FORBIDDEN, "", PollFailure::Definitive),
            (StatusCode::TOO_MANY_REQUESTS, "slow down", PollFailure::Definitive),
        ] {
            let (base, _hits) = spawn_cp_with_counted_legacy_routes(status, body).await;
            let got = poll_admission_checked(&http, &base, "deadbeef-token", "app.example.com").await;
            assert_eq!(got.err(), Some(want), "{status} {body:?}");
        }
        // Nothing listening: a transport error.
        let got = poll_admission_checked(&http, "http://127.0.0.1:1", "deadbeef-token", "app.example.com").await;
        assert_eq!(got.err(), Some(PollFailure::Transient));
    }

    #[tokio::test]
    async fn obtain_or_renew_marks_only_an_unreachable_broker_as_retryable_soon_361() {
        let dir = std::env::temp_dir().join(format!("ct-acme-361-classify-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        // Unreachable (and 5xx): typed, the loop backs off briefly.
        let err = obtain_or_renew(&config_for_cp("http://127.0.0.1:1", &dir)).await.unwrap_err();
        assert!(err.downcast_ref::<AdmissionUnreachable>().is_some(), "{err}");
        assert!(err.to_string().contains("admission broker did not respond"), "wording is unchanged: {err}");
        let (base, _hits) = spawn_cp_with_counted_legacy_routes(StatusCode::SERVICE_UNAVAILABLE, "").await;
        let err = obtain_or_renew(&config_for_cp(&base, &dir)).await.unwrap_err();
        assert!(err.downcast_ref::<AdmissionUnreachable>().is_some(), "{err}");
        // The broker answered "no" (403, 429): same text, but NOT typed -> CHECK_INTERVAL.
        for status in [StatusCode::FORBIDDEN, StatusCode::TOO_MANY_REQUESTS] {
            let (base, _hits) = spawn_cp_with_counted_legacy_routes(status, "").await;
            let err = obtain_or_renew(&config_for_cp(&base, &dir)).await.unwrap_err();
            assert!(err.downcast_ref::<AdmissionUnreachable>().is_none(), "{status}: {err}");
            assert!(err.to_string().contains("admission broker did not respond"), "{status}: {err}");
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// What one scripted `obtain_or_renew` of [`renewal_loop`] does.
    #[derive(Clone, Copy)]
    enum Attempt {
        Unreachable,
        /// An untyped error: a CA order may exist, or the broker said no.
        Definitive,
        /// `Ok(false)`: fresh, or not yet admitted.
        Waiting,
        /// `Ok(true)`.
        Issued,
    }

    /// Drive [`renewal_loop`] through `script` (then `Issued` for ever) on the paused clock for
    /// `run_for`, with the jitter fixed at `jitter`; returns when each attempt started.
    async fn drive_renewal_loop(script: &[Attempt], jitter: f64, run_for: Duration) -> Vec<Duration> {
        use std::collections::VecDeque;
        let script = Arc::new(Mutex::new(script.iter().copied().collect::<VecDeque<_>>()));
        let started = tokio::time::Instant::now();
        let calls: Arc<Mutex<Vec<Duration>>> = Arc::new(Mutex::new(Vec::new()));
        let (script_c, calls_c) = (script.clone(), calls.clone());
        let obtain = move || {
            calls_c.lock().unwrap().push(started.elapsed());
            let next = script_c.lock().unwrap().pop_front().unwrap_or(Attempt::Issued);
            async move {
                match next {
                    Attempt::Unreachable => Err(Box::new(AdmissionUnreachable) as BoxError),
                    Attempt::Definitive => Err("ACME order failed: rateLimited".into()),
                    Attempt::Waiting => Ok(false),
                    Attempt::Issued => Ok(true),
                }
            }
        };
        // The settled-state pacing of a hostname that waits for its turn (gelb): 15 min.
        let poll = || async { ADMISSION_POLL_INTERVAL };
        tokio::select! {
            _ = renewal_loop("app.example.com", obtain, poll, move || jitter) => unreachable!("the renewal loop never returns"),
            () = tokio::time::sleep(run_for) => {}
        }
        let recorded = calls.lock().unwrap().clone();
        recorded
    }

    fn gaps(starts: &[Duration]) -> Vec<u64> {
        starts.windows(2).map(|w| (w[1] - w[0]).as_secs()).collect()
    }

    #[tokio::test(start_paused = true)]
    async fn renewal_loop_retries_an_unreachable_broker_with_capped_backoff_and_resets_361() {
        use Attempt::*;
        // 8 failures, a "not yet admitted", two failures, an untyped error, a failure, issued.
        let script = [
            Unreachable, Unreachable, Unreachable, Unreachable, Unreachable, Unreachable, Unreachable, Unreachable,
            Waiting, Unreachable, Unreachable, Definitive, Unreachable, Issued,
        ];
        // The 15th attempt starts at 49710 s; stop 60 s after it.
        let starts = drive_renewal_loop(&script, 1.0, Duration::from_secs(49_770)).await;
        assert_eq!(starts.len(), 15, "{starts:?}");
        assert_eq!(starts[0], Duration::ZERO, "the first attempt is immediate");
        assert_eq!(
            gaps(&starts),
            [
                30, 60, 120, 240, 480, 960, 1800, 1800, // transient: doubling, capped at 30 min
                900,                                    // Ok(false): the admission poll pace, backoff reset
                30, 60,                                 // transient again: starts over at 30 s
                6 * 3600,                               // an untyped error keeps CHECK_INTERVAL
                30,                                     // ... and resets the backoff
                6 * 3600,                               // Ok(true)
            ]
        );
        assert!(
            gaps(&starts).iter().all(|&g| g <= CHECK_INTERVAL.as_secs()),
            "no wait longer than CHECK_INTERVAL"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn renewal_loop_jitters_the_backoff_within_half_to_full_361() {
        use Attempt::*;
        // jitter 0.0 is the low end of the equal-jitter range: half of 30 s, 60 s, 120 s.
        let starts = drive_renewal_loop(&[Unreachable, Unreachable, Unreachable, Issued], 0.0, Duration::from_secs(400))
            .await;
        assert_eq!(gaps(&starts)[..3], [15, 30, 60], "{starts:?}");
    }

    #[tokio::test(start_paused = true)]
    async fn renewal_loop_never_retries_the_ca_faster_than_check_interval_361() {
        use Attempt::*;
        // Errors that are not an unreachable broker -- after an order exists, a rate limit, a
        // refusing broker -- wait CHECK_INTERVAL every time, however often they repeat.
        let starts = drive_renewal_loop(&[Definitive, Definitive, Definitive], 1.0, Duration::from_secs(3 * 6 * 3600 + 60)).await;
        assert_eq!(starts.len(), 4, "{starts:?}");
        assert!(gaps(&starts).iter().all(|&g| g == CHECK_INTERVAL.as_secs()), "{starts:?}");
    }
}
