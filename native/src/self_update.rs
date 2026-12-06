//! `ct-agent update` (operator-directed hardening pass): check GitHub's
//! releases API for a newer tagged release than this binary's own
//! `CARGO_PKG_VERSION`, and if one exists, download the matching platform
//! asset and replace the running binary with it.
//!
//! Deliberately does NOT touch how `install_docker()` (`scripts/setup.sh`)
//! resolves what to build -- that already pins to the latest release tag
//! independently. This is the other half: an already-running, host-native
//! (non-Docker) install updating itself in place, without the operator
//! having to re-run the installer.
//!
//! **Download safety** (#168): every downloaded asset is checked against the
//! detached `<asset>.sha256` the release pipeline publishes next to it
//! (`.github/workflows/release.yml`, `sha256sum "$asset" > "$asset.sha256"`),
//! BEFORE anything is written to disk -- a mismatch, a missing checksum file
//! or an unparsable one all refuse the update. The download itself is bounded
//! (60 s whole-request timeout, 20 s connect timeout, [`MAX_UPDATE_BYTES`]
//! size cap) so a stalled or runaway transfer can never wedge the auto-update
//! task or fill the disk. `CT_AGENT_UPDATE_SKIP_VERIFY=1` disables only the
//! checksum check (for a private build whose release has no `.sha256`), and
//! says so loudly on stderr every time it is used.
//!
//! **Release provenance** (#184): a per-asset `.sha256` proves integrity of
//! the transfer, not origin -- whoever can write the release can write the
//! checksum next to it. The pipeline therefore also publishes ONE
//! `release-manifest.json` (`{ schema, tag, created_at, assets: { name: sha256 } }`)
//! and, once the operator has created the signing key, a detached
//! `release-manifest.sig` (base64 of an ed25519 signature over the exact
//! manifest bytes). This build pins the release public key(s) in
//! [`RELEASE_SIGNING_PUBKEYS`] (or [`RELEASE_PUBKEY_ENV`] for a private
//! build). **With a key pinned**, a release MUST carry a manifest, the
//! manifest MUST verify against a pinned key, and the downloaded asset MUST
//! hash to the manifest's entry (the per-asset `.sha256` is cross-checked
//! against the same entry -- a disagreement refuses the update). **Without a
//! key pinned** (the state until the operator generates one), behaviour is
//! exactly the #168 per-asset check, and a manifest that is present is only
//! logged as "unverified: no release key pinned". [`ProvenanceOutcome`]
//! reports which of these happened.
//!
//! **Auto-update** (`CT_AGENT_AUTO_UPDATE`, 2026-09-01 operator ask): the
//! manual `update` subcommand above has a real gap it can't close on its
//! own -- an operator has to already know it exists AND remember to run it,
//! and a binary old enough to predate this whole module has no way to
//! discover either (a live incident: a peer maintainer's install had sat so
//! far behind that `update` itself wasn't in that binary's `--help` output).
//! [`run_auto_update_loop`] closes that gap for anyone who opts in: it
//! periodically re-checks and, on finding a newer release, swaps the binary
//! then exits(0) cleanly -- it does NOT re-exec itself. That exit is only
//! useful paired with a process supervisor that restarts on any exit
//! (`ct-agent-supervisor`, systemd `Restart=always`, Docker
//! `--restart=always`); without one, enabling this trades "silently stale
//! forever" for "silently stopped after the next update" -- also bad, just
//! differently. Off by default, and its own startup notice says so.
//!
//! **Reaching the releases API** (#1181): behind a shared or NAT address the
//! anonymous API limit is used up by others and the check gets 403. A
//! `GITHUB_TOKEN` in the environment is sent (to GitHub's API only, never to a
//! mirror, never logged) for the authenticated limit. Every API GET is retried
//! with bounded exponential backoff and equal jitter on a rate limit, a 5xx, a
//! timeout or a connection error -- not on a 404 or another refusal. When the
//! `latest` check still fails that way, the tag is read off the redirect of the
//! release page's `/latest`, which the API limit does not count.

mod swap;
mod version;

use crate::codec::hex_encode;
use crate::wrap::release::PublicKey as HybridPublicKey;
use std::collections::BTreeMap;
use version::Version;
use std::path::{Path, PathBuf};
use std::time::Duration;

use base64::Engine;
use ed25519_dalek::{Signature, VerifyingKey};
use sha2::{Digest, Sha256};

/// The GitHub API endpoint this checks against. Unauthenticated unless
/// [`GITHUB_TOKEN_ENV`] is set (#1181): behind a shared or NAT address the
/// anonymous rate limit is used up by others, and the check then gets 403.
const RELEASES_API: &str = "https://api.github.com/repos/scimbe/ct-agent/releases";

/// The release web page whose `/latest` redirects to `/tag/<tag>` of the newest release. It is
/// not served by the REST API and not counted against the API's anonymous limit, so it is the
/// fallback for the `latest` check when the API keeps refusing (#1181).
const RELEASE_PAGE_ROOT: &str = "https://github.com/scimbe/ct-agent/releases";

/// A GitHub token for the releases API (#1181). Sent only to [`GITHUB_API_ORIGIN`], never to a
/// mirror named by [`RELEASES_API_ENV`] or to a download host, and never written to a log.
pub(crate) const GITHUB_TOKEN_ENV: &str = "GITHUB_TOKEN";

/// The only origin [`GITHUB_TOKEN_ENV`] is sent to.
const GITHUB_API_ORIGIN: &str = "https://api.github.com/";

/// Env override of [`RELEASES_API`] for a private release stream (a mirror that answers
/// `<url>/latest` and `<url>?per_page=N` like GitHub does). What is installed from it is
/// still held to the pinned release keys.
pub(crate) const RELEASES_API_ENV: &str = "CT_AGENT_RELEASES_API";

/// Env override of [`RELEASE_DOWNLOAD_ROOT`], for the same private release stream.
pub(crate) const RELEASE_ROOT_ENV: &str = "CT_AGENT_RELEASE_ROOT";

/// The value of an endpoint override: an http(s) URL without a trailing slash, or the default.
fn endpoint(env: &str, default: &str) -> Result<String, String> {
    match std::env::var(env) {
        Ok(v) if !v.trim().is_empty() => {
            let v = v.trim().trim_end_matches('/');
            if !(v.starts_with("https://") || v.starts_with("http://")) {
                return Err(format!("{env} must be an http(s) URL"));
            }
            Ok(v.to_string())
        }
        _ => Ok(default.to_string()),
    }
}

/// Where a release's assets are downloaded from: `<base>/<tag>/<asset>` is the binary,
/// `<asset>.sha256` its checksum. Always the tag the check decided on, never `latest/download`:
/// "latest" can move between the check and the download, and the files fetched must be the
/// ones of the release that was compared against the running version.
const RELEASE_DOWNLOAD_ROOT: &str = "https://github.com/scimbe/ct-agent/releases/download";

/// The download base for release `tag`. The tag comes from an unauthenticated API response and
/// becomes a URL path segment, so only a version tag is accepted: `v` + MAJOR.MINOR.PATCH,
/// optionally with a pre-release part of letters, digits and dots (`v0.9.0-ctwrap.rc.1`).
#[cfg(test)]
fn release_download_base(tag: &str) -> Result<String, String> {
    release_download_base_at(RELEASE_DOWNLOAD_ROOT, tag)
}

fn release_download_base_at(root: &str, tag: &str) -> Result<String, String> {
    if Version::parse(tag).is_none() || !tag.starts_with('v') {
        return Err(format!("refusing to download release {tag:?}: not a vMAJOR.MINOR.PATCH[-PRE] tag"));
    }
    Ok(format!("{}/{tag}", root.trim_end_matches('/')))
}

/// Hard ceiling on a downloaded release asset (256 MiB). A real `ct-agent`
/// binary is a few tens of MiB; anything past this is not a release we
/// published, and refusing it keeps a spoofed or broken download from
/// exhausting memory/disk on an unattended host.
pub(crate) const MAX_UPDATE_BYTES: u64 = 256 * 1024 * 1024;

/// Ceiling on the `.sha256` file itself -- a real one is a single line.
const MAX_CHECKSUM_FILE_BYTES: u64 = 64 * 1024;

/// Whole-request timeout for each download (connect + headers + the full
/// body). reqwest's client-level timeout covers body streaming too, so a
/// transfer that stalls mid-body fails instead of hanging forever.
const DOWNLOAD_TIMEOUT: Duration = Duration::from_secs(60);

/// Connect-phase timeout, separate from (and shorter than) the whole-request
/// one so an unreachable host is reported quickly.
const DOWNLOAD_CONNECT_TIMEOUT: Duration = Duration::from_secs(20);

/// Env var that disables checksum verification (`1`/`true`). Only for a
/// private build whose release has no `.sha256`; never set it on a fleet.
pub(crate) const SKIP_VERIFY_ENV: &str = "CT_AGENT_UPDATE_SKIP_VERIFY";

/// The release manifest the pipeline publishes once per release (#184), next
/// to the per-asset files: `<base>/release-manifest.json`.
pub(crate) const RELEASE_MANIFEST_NAME: &str = "release-manifest.json";

/// Its detached signature: base64 (standard alphabet, padding, trailing
/// newline tolerated) of a 64-byte ed25519 signature over the EXACT bytes of
/// [`RELEASE_MANIFEST_NAME`]. Only present once the operator has created the
/// signing key -- see `.github/workflows/release.yml`'s `manifest` job.
pub(crate) const RELEASE_MANIFEST_SIG_NAME: &str = "release-manifest.sig";

/// The one manifest schema this build understands.
const RELEASE_MANIFEST_SCHEMA: u64 = 1;

/// Ceiling on the manifest and on its signature file -- a real manifest for
/// the whole matrix is under 2 KiB, the signature under 100 bytes.
const MAX_MANIFEST_BYTES: u64 = 256 * 1024;

/// Pinned release-signing public keys: ed25519, 32 bytes, lower-case hex.
/// Two slots so a key rotation can ship a build that trusts BOTH the outgoing
/// and the incoming key before the first release signed only by the new one.
///
/// Key 1 was generated 2026-09-07 (scimbe's go on #184): `openssl genpkey
/// -algorithm ed25519`, public key hex via `openssl pkey -pubout -outform DER
/// | tail -c 32 | xxd -p -c 64`, the PEM stored ONLY as the
/// `CT_RELEASE_SIGNING_KEY` repository secret (never on a developer machine).
/// From the first release after this build, every self-update refuses a
/// release whose manifest is missing, unsigned, signed by another key, or
/// disagrees with the asset -- see the module doc's "Release provenance"
/// paragraph. Rotation: add the successor as the second slot, ship one release
/// signed by the OLD key, then drop the old slot.
pub(crate) const RELEASE_SIGNING_PUBKEYS: &[&str] = &[
    "73706122db4e9186743ab3aabdf55d80ecf7f08ddc6c5243c9887f7d9bcc9a78",
    // "<64 hex chars: the next key, only during a rotation>",
];

/// Env override for a private build that signs its own releases: one ed25519
/// public key as 64 hex chars. When set (non-empty) it REPLACES
/// [`RELEASE_SIGNING_PUBKEYS`] -- a private release stream cannot be signed by
/// the upstream key, so trusting both would be meaningless.
pub(crate) const RELEASE_PUBKEY_ENV: &str = "CT_AGENT_RELEASE_PUBKEY";

/// The release manifest under the hybrid signature (Ed25519 and ML-DSA-65), in the text form
/// of [`crate::wrap::release`]: one line per artifact with its SHA-256 and size.
pub(crate) const HYBRID_MANIFEST_NAME: &str = "release-manifest.hybrid";

/// Its signature: hex of the hybrid signature over the exact bytes of the manifest.
pub(crate) const HYBRID_MANIFEST_SIG_NAME: &str = "release-manifest.hybrid.sig";

/// Pinned hybrid release keys (hex of the encoded public key: Ed25519 and ML-DSA-65), one
/// per line in `native/release-keys/hybrid.pub`; lines starting with `#` are comments. Two
/// keys are listed only during a rotation.
///
/// With a key pinned here, `ct-agent update` installs a release only if its
/// `release-manifest.hybrid` verifies under BOTH signatures of one pinned key and lists the
/// downloaded asset with this size and digest -- in addition to the checks above, which stay
/// as they are. A release without that manifest (every release before the first one this
/// pipeline signed that way) is refused: stripping the manifest must not be a way around it.
const RELEASE_HYBRID_PUBKEYS: &str = include_str!("../release-keys/hybrid.pub");

/// Env override for a private build that signs its own releases: one hybrid public key as
/// hex. When set (non-empty) it REPLACES the pinned hybrid keys.
pub(crate) const RELEASE_HYBRID_PUBKEY_ENV: &str = "CT_AGENT_RELEASE_HYBRID_PUBKEY";

fn decode_hybrid_pubkey_hex(hex: &str) -> Result<HybridPublicKey, String> {
    crate::wrap::release::decode_public_key(hex)
}

/// The keys in the text of `hybrid.pub`.
fn parse_hybrid_pubkeys(text: &str) -> Result<Vec<HybridPublicKey>, String> {
    text.lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .map(|l| decode_hybrid_pubkey_hex(l).map_err(|e| format!("compiled-in hybrid release key: {e}")))
        .collect()
}

/// The hybrid release keys this build trusts (pinned, or the env override).
pub fn pinned_hybrid_keys() -> Result<Vec<HybridPublicKey>, String> {
    ProvenancePolicy::hybrid_from_lookup(RELEASE_HYBRID_PUBKEYS, |k| std::env::var(k).ok())
}

/// Join the release download base and an asset name into the asset's URL.
fn download_url(base_url: &str, asset_name: &str) -> String {
    format!("{}/{asset_name}", base_url.trim_end_matches('/'))
}

/// `1` / `true` (case-insensitive, whitespace-trimmed) -- the one truthiness
/// rule every boolean env var in this module shares.
fn env_truthy(v: &str) -> bool {
    let v = v.trim();
    v == "1" || v.eq_ignore_ascii_case("true")
}

/// Whether a download must match its published `.sha256` before it is
/// installed. [`ChecksumPolicy::Require`] is the default and the only safe
/// setting for an unattended install; `Skip` exists solely for private builds
/// (see [`SKIP_VERIFY_ENV`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ChecksumPolicy {
    Require,
    Skip,
}

impl ChecksumPolicy {
    /// Read [`SKIP_VERIFY_ENV`] from the process environment.
    pub(crate) fn from_env() -> Self {
        Self::from_lookup(|k| std::env::var(k).ok())
    }

    /// Parse from a variable lookup (testable without touching the real env).
    pub(crate) fn from_lookup(f: impl Fn(&str) -> Option<String>) -> Self {
        match f(SKIP_VERIFY_ENV) {
            Some(v) if env_truthy(&v) => Self::Skip,
            _ => Self::Require,
        }
    }
}

/// The result of checking for an update: what's running, what's latest, and
/// whether they differ.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UpdateCheck {
    pub current_version: String,
    pub latest_version: String,
    pub update_available: bool,
    pub asset_name: String,
}

/// Extract `tag_name` from the GitHub releases API's JSON body. This crate
/// already depends on `serde_json` (e.g. the manifest parsing below), so
/// deserializing the one field we need is no heavier than hand-scanning for
/// it, and doesn't silently match a `"tag_name"` that happens to appear
/// somewhere unexpected (a release body/description, for instance).
fn extract_tag_name(body: &str) -> Option<String> {
    #[derive(serde::Deserialize)]
    struct Latest {
        tag_name: String,
    }
    serde_json::from_str::<Latest>(body).ok().map(|l| l.tag_name)
}

/// Map this process's own platform to the exact asset-name suffix
/// `.github/workflows/release.yml` publishes (`ct-agent-<os>-<arch>[.exe]`).
/// `std::env::consts` doesn't speak this vocabulary directly -- `"macos"` vs.
/// the release asset's `"darwin"`, `"x86"` vs. `"i686"` -- so this is the one
/// translation table both sides need to agree on.
fn asset_name_for_platform(os: &str, arch: &str) -> Result<String, String> {
    let os_name = match os {
        "linux" => "linux",
        "macos" => "darwin",
        "windows" => "windows",
        other => return Err(format!("unsupported OS for self-update: {other}")),
    };
    let arch_name = match arch {
        "x86_64" => "x86_64",
        "aarch64" => "aarch64",
        "x86" => "i686",
        other => return Err(format!("unsupported architecture for self-update: {other}")),
    };
    let ext = if os_name == "windows" { ".exe" } else { "" };
    Ok(format!("ct-agent-{os_name}-{arch_name}{ext}"))
}

/// Whether release `candidate` (`v0.7.12`) is newer than the running `current`
/// (`CARGO_PKG_VERSION`), compared as versions -- not as strings, which would sort "0.7.9"
/// ahead of "0.7.12". The candidate of this check is what the releases API calls the latest
/// release, and that is never a pre-release: a candidate with a pre-release part, or one that
/// is no version at all, is never newer (`v1.0.0-rc1` used to read as `1.0.0` and `vX.9` as
/// `0.9`, so an odd tag could be installed over a real release). The running build may be a
/// candidate itself: `0.9.0-ctwrap.rc.1` is older than `v0.9.0` and newer than `v0.8.1`.
fn version_is_newer(current: &str, candidate: &str) -> bool {
    match (Version::parse(current), Version::parse(candidate)) {
        (Some(current), Some(candidate)) => candidate.is_stable() && candidate > current,
        _ => false,
    }
}

/// The asset of this process's own platform.
fn platform_asset_name() -> Result<String, String> {
    asset_name_for_platform(std::env::consts::OS, std::env::consts::ARCH)
}

/// Check the releases API and decide whether an update is available. Pure
/// I/O in one place (the HTTP GET); everything else ([`extract_tag_name`],
/// [`version_is_newer`], [`asset_name_for_platform`]) is a separately-tested
/// pure function.
pub async fn check_latest(current_version: &str) -> Result<UpdateCheck, String> {
    let client = http_client(current_version)?;
    let api = endpoint(RELEASES_API_ENV, RELEASES_API)?;
    // The web-page fallback belongs to GitHub's own release stream; a mirror has none.
    let page_root = (api == RELEASES_API).then_some(RELEASE_PAGE_ROOT);
    let token = github_token_from(|k| std::env::var(k).ok());
    let token = token_for_url(&api, token.as_deref());
    let latest_version = latest_tag(&client, &api, page_root, token, &RetryPolicy::DEFAULT).await?;
    let asset_name = platform_asset_name()?;
    Ok(UpdateCheck {
        update_available: version_is_newer(current_version, &latest_version),
        current_version: current_version.to_string(),
        latest_version,
        asset_name,
    })
}

/// The tag of the newest release: from `<api>/latest`, and when the API keeps failing with a
/// transient cause (rate limit, 5xx, timeout -- not a 404), from the redirect of
/// `<page_root>/latest` if there is a page root (#1181).
async fn latest_tag(
    client: &reqwest::Client,
    api: &str,
    page_root: Option<&str>,
    token: Option<&str>,
    policy: &RetryPolicy,
) -> Result<String, String> {
    let url = format!("{api}/latest");
    match api_get_with(client, &url, token, policy).await {
        Ok(body) => extract_tag_name(&body).ok_or_else(|| "no tag_name in the releases API response".to_string()),
        Err(e) if e.transient => match page_root {
            Some(root) => {
                eprintln!("ct-agent: releases API failed ({}); asking the release page instead", e.message);
                latest_tag_from_page(client, root, policy)
                    .await
                    .map_err(|fallback| format!("{}; fallback: {fallback}", e.message))
            }
            None => Err(e.message),
        },
        Err(e) => Err(e.message),
    }
}

/// `<root>/latest` answers with a redirect to `<root>/tag/<tag>`; the tag is read off the final
/// URL, the page itself is never read. The tag is held to the same shape as one from the API.
async fn latest_tag_from_page(client: &reqwest::Client, root: &str, policy: &RetryPolicy) -> Result<String, String> {
    let url = format!("{}/latest", root.trim_end_matches('/'));
    let url_ref = url.as_str();
    let final_url = with_retry(policy, || async move {
        let url = url_ref;
        let resp = client.get(url).send().await.map_err(|e| request_failure(url, &e))?;
        let status = resp.status();
        if !status.is_success() {
            return Err(status_failure(url, status, resp.headers(), ""));
        }
        Ok(resp.url().clone())
    })
    .await
    .map_err(|e| e.message)?;
    let tag = final_url
        .path()
        .rsplit_once("/tag/")
        .map(|(_, tag)| tag.trim_end_matches('/').to_string())
        .ok_or_else(|| format!("GET {url}: did not redirect to a release tag (ended at {})", final_url.path()))?;
    if Version::parse(&tag).is_none() || !tag.starts_with('v') {
        return Err(format!("GET {url}: redirected to {tag:?}, not a vMAJOR.MINOR.PATCH[-PRE] tag"));
    }
    Ok(tag)
}

/// The token for the releases API, if any: [`GITHUB_TOKEN_ENV`] when it is set and non-empty. Whether it may go to a given URL is [`token_for_url`]'s decision.
fn github_token_from(f: impl Fn(&str) -> Option<String>) -> Option<String> {
    f(GITHUB_TOKEN_ENV).map(|t| t.trim().to_string()).filter(|t| !t.is_empty())
}

/// The token only ever goes to GitHub's own API over https: never to a mirror, never in clear.
fn token_for_url<'a>(url: &str, token: Option<&'a str>) -> Option<&'a str> {
    token.filter(|_| url.starts_with(GITHUB_API_ORIGIN))
}

async fn api_get(client: &reqwest::Client, url: &str) -> Result<String, String> {
    let token = github_token_from(|k| std::env::var(k).ok());
    api_get_with(client, url, token_for_url(url, token.as_deref()), &RetryPolicy::DEFAULT)
        .await
        .map_err(|e| e.message)
}

/// GET `url` and return its body, retried per `policy` on a transient failure. `token`, when
/// given, is sent as a bearer token in a header marked sensitive; it never appears in a URL or
/// a message. Callers decide with [`token_for_url`] whether it may go to `url`.
async fn api_get_with(
    client: &reqwest::Client,
    url: &str,
    token: Option<&str>,
    policy: &RetryPolicy,
) -> Result<String, FetchFailure> {
    with_retry(policy, || async move {
        let mut req = client.get(url).header(reqwest::header::ACCEPT, "application/vnd.github+json");
        if let Some(token) = token {
            let mut value = reqwest::header::HeaderValue::from_str(&format!("Bearer {token}"))
                .map_err(|_| FetchFailure::permanent(format!("GET {url}: {GITHUB_TOKEN_ENV} is not a valid header value")))?;
            value.set_sensitive(true);
            req = req.header(reqwest::header::AUTHORIZATION, value);
        }
        let resp = req.send().await.map_err(|e| request_failure(url, &e))?;
        let status = resp.status();
        if !status.is_success() {
            let headers = resp.headers().clone();
            // A rate-limit 403 says so in its body when the headers do not; a short read suffices.
            let body = read_body_capped(resp, url, MAX_ERROR_BODY_BYTES).await.unwrap_or_default();
            return Err(status_failure(url, status, &headers, &String::from_utf8_lossy(&body)));
        }
        let body = read_body_capped(resp, url, MAX_API_BYTES).await.map_err(FetchFailure::transient)?;
        String::from_utf8(body).map_err(|e| FetchFailure::permanent(format!("GET {url}: non-UTF-8 body: {e}")))
    })
    .await
}

/// Ceiling on the body of an error response that is read to tell a rate limit from a refusal.
const MAX_ERROR_BODY_BYTES: u64 = 64 * 1024;

/// Why a GET failed, and whether trying again can help.
#[derive(Debug)]
pub(crate) struct FetchFailure {
    message: String,
    /// Rate limit (403/429), 5xx, timeout, connection or body-read error. Not a 404 or any
    /// other refusal: repeating those gives the same answer.
    transient: bool,
    /// The server's own `Retry-After`, in seconds, when it gave one.
    retry_after: Option<Duration>,
}

impl FetchFailure {
    fn transient(message: String) -> Self {
        FetchFailure { message, transient: true, retry_after: None }
    }
    fn permanent(message: String) -> Self {
        FetchFailure { message, transient: false, retry_after: None }
    }
}

fn request_failure(url: &str, e: &reqwest::Error) -> FetchFailure {
    // reqwest's Display carries the URL and the cause, never the request headers.
    let cause = if e.is_timeout() { "timed out" } else if e.is_connect() { "could not connect" } else { "request failed" };
    FetchFailure::transient(format!("GET {url}: {cause}: {e}"))
}

/// Classify a non-2xx answer. A 403 is a rate limit when GitHub says so (`x-ratelimit-remaining:
/// 0`, a `Retry-After`, or "rate limit" in the body) and a plain refusal otherwise.
fn status_failure(url: &str, status: reqwest::StatusCode, headers: &reqwest::header::HeaderMap, body: &str) -> FetchFailure {
    let header = |name: &str| headers.get(name).and_then(|v| v.to_str().ok()).map(str::trim);
    let retry_after = header("retry-after").and_then(|v| v.parse::<u64>().ok()).map(Duration::from_secs);
    let rate_limited = status == reqwest::StatusCode::TOO_MANY_REQUESTS
        || (status == reqwest::StatusCode::FORBIDDEN
            && (header("x-ratelimit-remaining") == Some("0")
                || retry_after.is_some()
                || body.to_ascii_lowercase().contains("rate limit")));
    let (transient, cause) = if rate_limited {
        (true, format!("rate limited (set {GITHUB_TOKEN_ENV} for the authenticated limit)"))
    } else if status.is_server_error() {
        (true, "server error".to_string())
    } else if status == reqwest::StatusCode::NOT_FOUND {
        (false, "not found".to_string())
    } else {
        (false, "refused".to_string())
    };
    FetchFailure { message: format!("GET {url}: HTTP {status}: {cause}"), transient, retry_after }
}

/// Bounded exponential backoff with equal jitter for the releases API and the fallback page.
#[derive(Clone, Copy, Debug)]
pub(crate) struct RetryPolicy {
    /// Attempts in all, the first included.
    attempts: u32,
    base: Duration,
    max: Duration,
}

impl RetryPolicy {
    /// Four attempts, waits of about 2, 4 and 8 s: a transient failure is ridden out within
    /// one check, and a lasting one costs well under a minute before the check gives up.
    pub(crate) const DEFAULT: RetryPolicy =
        RetryPolicy { attempts: 4, base: Duration::from_secs(2), max: Duration::from_secs(30) };

    /// The wait before attempt `retry + 1` (`retry` counts from 0): `base * 2^retry`, capped at
    /// `max`, then jittered into its upper half. A server's `Retry-After` lengthens it, never
    /// beyond `max`.
    fn delay(&self, retry: u32, retry_after: Option<Duration>, rand01: f64) -> Duration {
        let backoff = self.base.saturating_mul(1u32 << retry.min(16)).min(self.max);
        let jittered = crate::reconnect::equal_jitter(backoff, rand01);
        jittered.max(retry_after.unwrap_or_default()).min(self.max)
    }
}

/// Run `attempt` until it succeeds, fails permanently, or `policy` is spent. Each retry is
/// logged with its cause and wait.
async fn with_retry<T, F, Fut>(policy: &RetryPolicy, mut attempt: F) -> Result<T, FetchFailure>
where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = Result<T, FetchFailure>>,
{
    let attempts = policy.attempts.max(1);
    let mut retry = 0;
    loop {
        match attempt().await {
            Ok(v) => return Ok(v),
            Err(e) if e.transient && retry + 1 < attempts => {
                let wait = policy.delay(retry, e.retry_after, rand::random::<f64>());
                retry += 1;
                eprintln!("ct-agent: {} -- retry {retry}/{} in {:.1}s", e.message, attempts - 1, wait.as_secs_f64());
                tokio::time::sleep(wait).await;
            }
            Err(mut e) => {
                if e.transient && attempts > 1 {
                    e.message = format!("{} (gave up after {attempts} attempts)", e.message);
                }
                return Err(e);
            }
        }
    }
}

/// Ceiling on a releases API response (a page of 30 releases with all their assets is
/// around 1 MiB).
const MAX_API_BYTES: u64 = 8 * 1024 * 1024;

/// Decode exactly 64 hex chars into 32 bytes, naming what's wrong otherwise
/// (`what` says which kind of value it was: a digest, a public key). Only a
/// short prefix of the offending token is echoed back -- it may be anything a
/// misbehaving server returned.
fn decode_hex_32(s: &str, what: &str) -> Result<[u8; 32], String> {
    let shown: String = s.chars().take(16).collect();
    if s.len() != 64 {
        return Err(format!(
            "{what} {shown:?}.. is {} chars long, expected exactly 64 hex chars",
            s.len()
        ));
    }
    if let Some(bad) = s.chars().find(|c| !c.is_ascii_hexdigit()) {
        return Err(format!("{what} {shown:?}.. is not hex (contains {bad:?})"));
    }
    crate::codec::hex_decode(s).ok_or_else(|| format!("{what} {shown:?}.. is not hex"))
}

/// Decode exactly 64 hex chars into a SHA-256 digest.
fn decode_sha256_hex(digest: &str) -> Result<[u8; 32], String> {
    decode_hex_32(digest, "digest")
}

/// Decode a 64-hex-char ed25519 public key into a [`VerifyingKey`], refusing
/// a non-canonical / off-curve encoding as well as a malformed string.
pub(crate) fn decode_release_pubkey_hex(hex: &str) -> Result<VerifyingKey, String> {
    let bytes = decode_hex_32(hex.trim(), "release public key")?;
    VerifyingKey::from_bytes(&bytes).map_err(|e| format!("release public key is not a valid ed25519 key: {e}"))
}

/// What the provenance check concluded for one download -- surfaced to the
/// operator in the update log line so "verified" and "checksum only" are
/// never confused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProvenanceOutcome {
    /// A pinned key exists, the release manifest's signature verified against
    /// it, and the asset hashed to the manifest's entry.
    Verified,
    /// As [`Self::Verified`], and the hybrid release manifest verified under both of its
    /// signatures (Ed25519 and ML-DSA-65) against a pinned hybrid key and lists the asset
    /// with this size and digest.
    VerifiedHybrid,
    /// The release publishes a manifest but this build pins no key, so only
    /// the per-asset `.sha256` was checked.
    UnverifiedNoKey,
    /// The release publishes no manifest (it predates #184): per-asset
    /// `.sha256` only.
    NotProvided,
    /// `CT_AGENT_UPDATE_SKIP_VERIFY=1`: nothing was checked at all.
    Skipped,
}

impl ProvenanceOutcome {
    /// One phrase for the update log line.
    pub fn describe(self) -> &'static str {
        match self {
            Self::Verified => "provenance verified (signed release manifest, pinned key)",
            Self::VerifiedHybrid => {
                "provenance verified (release manifest signed with Ed25519 and ML-DSA-65, pinned keys; digest and size match)"
            }
            Self::UnverifiedNoKey => "checksum only (release manifest present but no release key pinned)",
            Self::NotProvided => "checksum only (release publishes no manifest)",
            Self::Skipped => "UNVERIFIED (CT_AGENT_UPDATE_SKIP_VERIFY)",
        }
    }
}

/// `release-manifest.json` as the pipeline writes it (#184):
/// `{ "schema": 1, "tag": "vX.Y.Z", "created_at": <unix secs>, "assets": { "<name>": "<sha256 hex>" } }`.
/// `assets` is a `BTreeMap` so a re-serialised manifest is byte-stable, but
/// verification is always over the ORIGINAL bytes as served, never a
/// re-serialisation.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub(crate) struct ReleaseManifest {
    pub schema: u64,
    pub tag: String,
    pub created_at: u64,
    pub assets: BTreeMap<String, String>,
}

impl ReleaseManifest {
    /// Parse and shape-check: schema 1, a non-empty tag, at least one asset,
    /// every digest exactly 64 hex chars. Structure only -- says nothing
    /// about who wrote it (that is [`verify_manifest_signature`]'s job).
    pub(crate) fn parse(bytes: &[u8]) -> Result<ReleaseManifest, String> {
        let m: ReleaseManifest = serde_json::from_slice(bytes)
            .map_err(|e| format!("{RELEASE_MANIFEST_NAME} is not JSON of the expected shape: {e}"))?;
        if m.schema != RELEASE_MANIFEST_SCHEMA {
            return Err(format!(
                "{RELEASE_MANIFEST_NAME} has schema {}, this build understands only {RELEASE_MANIFEST_SCHEMA}",
                m.schema
            ));
        }
        if m.tag.trim().is_empty() {
            return Err(format!("{RELEASE_MANIFEST_NAME} has an empty tag"));
        }
        if m.assets.is_empty() {
            return Err(format!("{RELEASE_MANIFEST_NAME} lists no assets"));
        }
        for (name, digest) in &m.assets {
            decode_sha256_hex(digest).map_err(|e| format!("{RELEASE_MANIFEST_NAME} entry for {name}: {e}"))?;
        }
        Ok(m)
    }

    /// The manifest's digest for `asset_name`, or an error naming what it
    /// does list.
    pub(crate) fn digest_for(&self, asset_name: &str) -> Result<[u8; 32], String> {
        match self.assets.get(asset_name) {
            Some(d) => decode_sha256_hex(d),
            None => Err(format!(
                "{RELEASE_MANIFEST_NAME} has no entry for {asset_name} (it lists: {})",
                self.assets.keys().cloned().collect::<Vec<_>>().join(", ")
            )),
        }
    }

    /// Release tags are `v0.7.12`; compare leniently on the `v` so a manifest
    /// written as `0.7.12` by hand still matches.
    fn is_for_tag(&self, tag: &str) -> bool {
        self.tag.trim().trim_start_matches('v') == tag.trim().trim_start_matches('v')
    }
}

/// Which release-signing keys this process trusts -- the pinned constants,
/// or the env override, or (today) nothing.
#[derive(Debug, Clone)]
pub(crate) struct ProvenancePolicy {
    keys: Vec<VerifyingKey>,
    hybrid: Vec<HybridPublicKey>,
}

impl ProvenancePolicy {
    /// No key pinned: per-asset checksum behaviour only.
    #[cfg(test)]
    pub(crate) fn none() -> Self {
        Self::with_keys(Vec::new())
    }

    /// Trust exactly these keys.
    pub(crate) fn with_keys(keys: Vec<VerifyingKey>) -> Self {
        Self { keys, hybrid: Vec::new() }
    }

    /// Additionally require the hybrid release manifest under one of these keys.
    pub(crate) fn with_hybrid_keys(mut self, hybrid: Vec<HybridPublicKey>) -> Self {
        self.hybrid = hybrid;
        self
    }

    /// Whether a release must carry a hybrid manifest to be installed.
    pub(crate) fn requires_hybrid(&self) -> bool {
        !self.hybrid.is_empty()
    }

    /// [`RELEASE_SIGNING_PUBKEYS`] unless [`RELEASE_PUBKEY_ENV`] overrides it.
    pub(crate) fn from_env() -> Result<Self, String> {
        let lookup = |k: &str| std::env::var(k).ok();
        Ok(Self::from_lookup(RELEASE_SIGNING_PUBKEYS, lookup)?.with_hybrid_keys(Self::hybrid_from_lookup(RELEASE_HYBRID_PUBKEYS, lookup)?))
    }

    /// The hybrid keys: the pinned ones unless [`RELEASE_HYBRID_PUBKEY_ENV`] replaces them. A
    /// malformed key is an error, never "no key".
    pub(crate) fn hybrid_from_lookup(pinned: &str, f: impl Fn(&str) -> Option<String>) -> Result<Vec<HybridPublicKey>, String> {
        if let Some(v) = f(RELEASE_HYBRID_PUBKEY_ENV) {
            if !v.trim().is_empty() {
                return Ok(vec![decode_hybrid_pubkey_hex(&v).map_err(|e| format!("{RELEASE_HYBRID_PUBKEY_ENV}: {e}"))?]);
            }
        }
        parse_hybrid_pubkeys(pinned)
    }

    /// Resolve from an explicit constant slice and a variable lookup (testable
    /// without touching the real env). A malformed key -- compiled-in or from
    /// the env -- is an error, never silently "no key" (that would quietly
    /// downgrade a fleet to checksum-only).
    pub(crate) fn from_lookup(pinned: &[&str], f: impl Fn(&str) -> Option<String>) -> Result<Self, String> {
        if let Some(v) = f(RELEASE_PUBKEY_ENV) {
            if !v.trim().is_empty() {
                let key = decode_release_pubkey_hex(&v).map_err(|e| format!("{RELEASE_PUBKEY_ENV}: {e}"))?;
                return Ok(Self::with_keys(vec![key]));
            }
        }
        let keys = pinned
            .iter()
            .map(|h| decode_release_pubkey_hex(h).map_err(|e| format!("compiled-in RELEASE_SIGNING_PUBKEYS: {e}")))
            .collect::<Result<Vec<_>, _>>()?;
        Ok(Self::with_keys(keys))
    }

    pub(crate) fn has_pinned_key(&self) -> bool {
        !self.keys.is_empty()
    }
}

/// Check `release-manifest.sig` (base64 of a 64-byte ed25519 signature) over
/// the exact `manifest` bytes against any one of `keys`. `verify_strict`
/// rejects the malleable / small-order encodings plain `verify` tolerates.
pub(crate) fn verify_manifest_signature(manifest: &[u8], sig_file: &[u8], keys: &[VerifyingKey]) -> Result<(), String> {
    let text = std::str::from_utf8(sig_file).map_err(|_| format!("{RELEASE_MANIFEST_SIG_NAME} is not UTF-8"))?;
    let raw = base64::engine::general_purpose::STANDARD
        .decode(text.trim())
        .map_err(|e| format!("{RELEASE_MANIFEST_SIG_NAME} is not base64: {e}"))?;
    let sig = Signature::from_slice(&raw).map_err(|_| {
        format!(
            "{RELEASE_MANIFEST_SIG_NAME} decodes to {} bytes, an ed25519 signature is exactly 64",
            raw.len()
        )
    })?;
    if keys.iter().any(|k| k.verify_strict(manifest, &sig).is_ok()) {
        Ok(())
    } else {
        Err(format!(
            "{RELEASE_MANIFEST_SIG_NAME} does not verify against any of the {} pinned release key(s)",
            keys.len()
        ))
    }
}

/// Fetch `<base_url>/release-manifest.json` and, if it exists, its `.sig`.
/// `Ok(None)`: the manifest is absent (HTTP 404) -- the release predates
/// manifests. `Ok(Some((manifest, None)))`: a manifest but no signature (the
/// pipeline had no signing key yet). Any other non-2xx, or an oversize body,
/// is an error. Both bodies are returned as the exact bytes served: the
/// signature is over those, never over a re-serialisation.
pub(crate) async fn fetch_release_manifest(
    client: &reqwest::Client,
    base_url: &str,
) -> Result<Option<(Vec<u8>, Option<Vec<u8>>)>, String> {
    let url = download_url(base_url, RELEASE_MANIFEST_NAME);
    let resp = client.get(&url).send().await.map_err(|e| format!("GET {url}: {e}"))?;
    let status = resp.status();
    if status == reqwest::StatusCode::NOT_FOUND {
        return Ok(None);
    }
    if !status.is_success() {
        return Err(format!("GET {url}: HTTP {status}"));
    }
    let manifest = read_body_capped(resp, &url, MAX_MANIFEST_BYTES).await?;

    let sig_url = download_url(base_url, RELEASE_MANIFEST_SIG_NAME);
    let resp = client.get(&sig_url).send().await.map_err(|e| format!("GET {sig_url}: {e}"))?;
    let status = resp.status();
    let sig = if status == reqwest::StatusCode::NOT_FOUND {
        None
    } else if !status.is_success() {
        return Err(format!("GET {sig_url}: HTTP {status}"));
    } else {
        Some(read_body_capped(resp, &sig_url, MAX_MANIFEST_BYTES).await?)
    };
    Ok(Some((manifest, sig)))
}

/// Decide what the download must hash to, given what the release publishes
/// and what this build trusts -- the whole #184 policy in one pure function.
///
/// * No key pinned: the per-asset digest is authoritative, exactly as before
///   #184. A manifest that is present is logged as unverified.
/// * A key pinned: the manifest MUST be present AND signed AND verify, MUST
///   be for `expected_tag`, MUST list `asset_name`, and the per-asset
///   `.sha256` MUST agree with it. Any deviation refuses the update -- the
///   per-asset file alone can no longer authorise an install.
pub(crate) fn evaluate_provenance(
    policy: &ProvenancePolicy,
    fetched: Option<(&[u8], Option<&[u8]>)>,
    expected_tag: &str,
    asset_name: &str,
    per_asset_digest: &[u8; 32],
) -> Result<(ProvenanceOutcome, [u8; 32]), String> {
    if !policy.has_pinned_key() {
        return Ok(match fetched {
            None => (ProvenanceOutcome::NotProvided, *per_asset_digest),
            Some((_, sig)) => {
                eprintln!(
                    "ct-agent: release {expected_tag} publishes {RELEASE_MANIFEST_NAME}{} -- unverified: no \
                     release key pinned in this build (RELEASE_SIGNING_PUBKEYS is empty and \
                     {RELEASE_PUBKEY_ENV} is unset); installing on the per-asset .sha256 alone",
                    if sig.is_some() { " with a signature" } else { " without a signature" }
                );
                (ProvenanceOutcome::UnverifiedNoKey, *per_asset_digest)
            }
        });
    }
    let (manifest_bytes, sig) = fetched.ok_or_else(|| {
        format!(
            "a release signing key is pinned but release {expected_tag} publishes no {RELEASE_MANIFEST_NAME} \
             -- refusing to install on the per-asset .sha256 alone (either the release predates signed \
             manifests or the manifest was stripped); {SKIP_VERIFY_ENV}=1 installs unverified (not recommended)"
        )
    })?;
    let sig = sig.ok_or_else(|| {
        format!(
            "a release signing key is pinned but release {expected_tag} publishes {RELEASE_MANIFEST_NAME} \
             without {RELEASE_MANIFEST_SIG_NAME} -- refusing"
        )
    })?;
    verify_manifest_signature(manifest_bytes, sig, &policy.keys).map_err(|e| format!("{e} -- refusing"))?;
    let manifest = ReleaseManifest::parse(manifest_bytes)?;
    if !manifest.is_for_tag(expected_tag) {
        return Err(format!(
            "{RELEASE_MANIFEST_NAME} is for tag {} but the release being installed is {expected_tag} -- refusing",
            manifest.tag
        ));
    }
    let digest = manifest.digest_for(asset_name)?;
    if digest != *per_asset_digest {
        return Err(format!(
            "{asset_name}.sha256 ({}..) disagrees with the signed {RELEASE_MANIFEST_NAME} entry ({}..) -- refusing",
            hex_encode(&per_asset_digest[..8]),
            hex_encode(&digest[..8])
        ));
    }
    Ok((ProvenanceOutcome::Verified, digest))
}

/// Fetch `<base_url>/release-manifest.hybrid` and its `.sig`. `Ok(None)`: the release has no
/// hybrid manifest (HTTP 404 on either file).
pub(crate) async fn fetch_hybrid_manifest(client: &reqwest::Client, base_url: &str) -> Result<Option<(Vec<u8>, Vec<u8>)>, String> {
    let mut out = Vec::new();
    for name in [HYBRID_MANIFEST_NAME, HYBRID_MANIFEST_SIG_NAME] {
        let url = download_url(base_url, name);
        let resp = client.get(&url).send().await.map_err(|e| format!("GET {url}: {e}"))?;
        let status = resp.status();
        if status == reqwest::StatusCode::NOT_FOUND {
            return Ok(None);
        }
        if !status.is_success() {
            return Err(format!("GET {url}: HTTP {status}"));
        }
        out.push(read_body_capped(resp, &url, MAX_MANIFEST_BYTES).await?);
    }
    let sig = out.pop().unwrap_or_default();
    Ok(Some((out.pop().unwrap_or_default(), sig)))
}

/// What the hybrid release manifest says the download must be: its size and SHA-256.
///
/// The manifest MUST be present, MUST verify under both signatures of one pinned hybrid key,
/// MUST be for `expected_tag` and MUST list `asset_name`. Any deviation refuses the update.
pub(crate) fn evaluate_hybrid(
    keys: &[HybridPublicKey],
    fetched: Option<(&[u8], &[u8])>,
    expected_tag: &str,
    asset_name: &str,
) -> Result<([u8; 32], u64), String> {
    let (manifest, sig) = fetched.ok_or_else(|| {
        format!(
            "a hybrid release key is pinned but release {expected_tag} publishes no {HYBRID_MANIFEST_NAME} with \
             its signature -- refusing (either the release predates hybrid signatures or the manifest was \
             stripped); to return to the binary installed before, use `ct-agent update --rollback`"
        )
    })?;
    let text = std::str::from_utf8(manifest).map_err(|_| format!("{HYBRID_MANIFEST_NAME} is not UTF-8 -- refusing"))?;
    let sig = std::str::from_utf8(sig).map_err(|_| format!("{HYBRID_MANIFEST_SIG_NAME} is not UTF-8 -- refusing"))?;
    let manifest = crate::wrap::release::verify(text, sig, keys)
        .map_err(|e| format!("{HYBRID_MANIFEST_NAME}: {e} (Ed25519 and ML-DSA-65 must both verify under a pinned key) -- refusing"))?;
    if Some(manifest.version.as_str()) != expected_tag.strip_prefix('v') {
        return Err(format!(
            "{HYBRID_MANIFEST_NAME} is for version {} but the release being installed is {expected_tag} -- refusing",
            manifest.version
        ));
    }
    let entry = manifest.artifacts.iter().find(|a| a.name == asset_name).ok_or_else(|| {
        format!(
            "{HYBRID_MANIFEST_NAME} has no entry for {asset_name} (it lists: {}) -- refusing",
            manifest.artifacts.iter().map(|a| a.name.as_str()).collect::<Vec<_>>().join(", ")
        )
    })?;
    Ok((entry.sha256, entry.size))
}

/// Parse the published `.sha256` file and return the digest for `asset_name`.
///
/// Accepts every shape the release pipeline (or an operator's hand-made
/// file) can produce: a bare 64-hex line, coreutils' `hex  name` (text mode)
/// and `hex *name` (binary mode) forms, and a combined multi-entry file, from
/// which the entry whose file name matches `asset_name` is picked (a
/// directory prefix on the name is tolerated). Refuses -- with the reason --
/// anything else: no digest at all, a wrong-length or non-hex digest, an
/// entry naming a DIFFERENT asset (e.g. the supervisor binary's checksum
/// served for the agent's), or several unnamed digests it can't choose
/// between. Blank lines and `#` comments are ignored.
pub(crate) fn parse_sha256_file(text: &str, asset_name: &str) -> Result<[u8; 32], String> {
    let mut unnamed: Vec<&str> = Vec::new();
    let mut named: Option<&str> = None;
    let mut other_names: Vec<&str> = Vec::new();
    for raw in text.lines() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let (digest, name) = match line.find(|c: char| c.is_ascii_whitespace()) {
            Some(i) => (&line[..i], line[i..].trim_start()),
            None => (line, ""),
        };
        // coreutils marks a binary-mode entry with `*` in front of the name.
        let name = name.strip_prefix('*').unwrap_or(name);
        if name.is_empty() {
            unnamed.push(digest);
            continue;
        }
        let base = name.rsplit(['/', '\\']).next().unwrap_or(name);
        if base == asset_name {
            if named.is_some() {
                return Err(format!("checksum file lists {asset_name} more than once"));
            }
            named = Some(digest);
        } else {
            other_names.push(name);
        }
    }
    let digest = match (named, unnamed.as_slice()) {
        (Some(d), _) => d,
        (None, [d]) => d,
        (None, []) if other_names.is_empty() => {
            return Err("checksum file contains no digest line".to_string());
        }
        (None, []) => {
            return Err(format!(
                "checksum file has no entry for {asset_name} (it lists: {})",
                other_names.join(", ")
            ));
        }
        (None, many) => {
            return Err(format!(
                "checksum file has {} unnamed digests, cannot tell which one is {asset_name}'s",
                many.len()
            ));
        }
    };
    decode_sha256_hex(digest)
}

/// Compare `bytes`' SHA-256 against `expected`; on mismatch the error names
/// both digests (short prefixes) so a log line is enough to tell "wrong
/// file" from "corrupted transfer".
pub(crate) fn verify_sha256(bytes: &[u8], expected: &[u8; 32]) -> Result<(), String> {
    let actual: [u8; 32] = Sha256::digest(bytes).into();
    if actual == *expected {
        Ok(())
    } else {
        Err(format!(
            "SHA-256 mismatch: expected {}.., got {}.. over {} bytes",
            hex_encode(&expected[..8]),
            hex_encode(&actual[..8]),
            bytes.len()
        ))
    }
}

/// The one HTTP client this module builds -- for the releases-API check and
/// the downloads alike: bounded end-to-end (whole-request and connect
/// timeouts), unlike the bare `reqwest::Client::new()` the download used to
/// be made with, which could hang the auto-update task forever on a stalled
/// transfer.
fn http_client(current_version: &str) -> Result<reqwest::Client, String> {
    reqwest::Client::builder()
        .user_agent(format!("ct-agent/{current_version}"))
        .timeout(DOWNLOAD_TIMEOUT)
        .connect_timeout(DOWNLOAD_CONNECT_TIMEOUT)
        .build()
        .map_err(|e| format!("building HTTP client: {e}"))
}

/// Read a response body in chunks, refusing as soon as it would exceed
/// `max_bytes` -- first via `Content-Length` when the server sends one, then
/// again while streaming, since a header is only a claim.
async fn read_body_capped(mut resp: reqwest::Response, url: &str, max_bytes: u64) -> Result<Vec<u8>, String> {
    if let Some(len) = resp.content_length() {
        if len > max_bytes {
            return Err(format!("GET {url}: Content-Length {len} exceeds the {max_bytes}-byte download cap"));
        }
    }
    let mut body = Vec::new();
    while let Some(chunk) = resp.chunk().await.map_err(|e| format!("GET {url}: reading body: {e}"))? {
        if body.len() as u64 + chunk.len() as u64 > max_bytes {
            return Err(format!("GET {url}: body exceeds the {max_bytes}-byte download cap"));
        }
        body.extend_from_slice(&chunk);
    }
    Ok(body)
}

/// Fetch `<base_url>/<asset_name>.sha256` and parse the expected digest out
/// of it. Any non-2xx (a 404 above all) is a hard error: the release
/// pipeline publishes that file for every asset, so its absence means the
/// download cannot be verified -- the error says how to override for a
/// private build that genuinely has none.
pub(crate) async fn fetch_expected_sha256(
    client: &reqwest::Client,
    base_url: &str,
    asset_name: &str,
) -> Result<[u8; 32], String> {
    let url = format!("{}.sha256", download_url(base_url, asset_name));
    let resp = client.get(&url).send().await.map_err(|e| format!("GET {url}: {e}"))?;
    let status = resp.status();
    if !status.is_success() {
        return Err(format!(
            "GET {url}: HTTP {status} -- the release pipeline publishes {asset_name}.sha256 next to \
             every asset, so without it the download cannot be verified and is refused; for a \
             private build that has no checksum file set {SKIP_VERIFY_ENV}=1 to install unverified \
             (not recommended)"
        ));
    }
    let body = read_body_capped(resp, &url, MAX_CHECKSUM_FILE_BYTES).await?;
    let text = String::from_utf8(body).map_err(|_| format!("GET {url}: checksum file is not UTF-8"))?;
    parse_sha256_file(&text, asset_name).map_err(|e| format!("{url}: {e}"))
}

/// Download `<base_url>/<asset_name>` and return its bytes only once they
/// have been verified, plus what the provenance check concluded. Order
/// matters: the checksum and the release manifest are fetched FIRST, so a
/// missing/unparsable one -- or a manifest that fails its signature under a
/// pinned key -- fails fast before the (much larger) binary is pulled; the
/// binary is then read under `max_bytes` and compared against the digest
/// [`evaluate_provenance`] settled on. Nothing here touches the filesystem.
pub(crate) async fn download_verified(
    client: &reqwest::Client,
    base_url: &str,
    asset_name: &str,
    expected_tag: &str,
    policy: ChecksumPolicy,
    provenance: &ProvenancePolicy,
    max_bytes: u64,
) -> Result<(Vec<u8>, ProvenanceOutcome), String> {
    let mut expected_size = None;
    let (expected, outcome) = match policy {
        ChecksumPolicy::Require => {
            let per_asset = fetch_expected_sha256(client, base_url, asset_name).await?;
            let fetched = fetch_release_manifest(client, base_url).await?;
            let fetched_ref = fetched.as_ref().map(|(m, s)| (m.as_slice(), s.as_deref()));
            let (mut outcome, digest) =
                evaluate_provenance(provenance, fetched_ref, expected_tag, asset_name, &per_asset)?;
            if provenance.requires_hybrid() {
                let hybrid = fetch_hybrid_manifest(client, base_url).await?;
                let hybrid_ref = hybrid.as_ref().map(|(m, s)| (m.as_slice(), s.as_slice()));
                let (hybrid_digest, size) = evaluate_hybrid(&provenance.hybrid, hybrid_ref, expected_tag, asset_name)?;
                if hybrid_digest != digest {
                    return Err(format!(
                        "{asset_name}.sha256 ({}..) disagrees with the signed {HYBRID_MANIFEST_NAME} entry ({}..) -- refusing",
                        hex_encode(&digest[..8]),
                        hex_encode(&hybrid_digest[..8])
                    ));
                }
                if size > max_bytes {
                    return Err(format!("{HYBRID_MANIFEST_NAME} lists {asset_name} with {size} bytes, over the {max_bytes}-byte download cap -- refusing"));
                }
                expected_size = Some(size);
                outcome = ProvenanceOutcome::VerifiedHybrid;
            }
            (Some(digest), outcome)
        }
        ChecksumPolicy::Skip => {
            eprintln!(
                "ct-agent: WARNING: {SKIP_VERIFY_ENV} is set -- installing {asset_name} WITHOUT \
                 verifying it against its published .sha256 or the signed release manifest; only \
                 ever do this for a private build"
            );
            (None, ProvenanceOutcome::Skipped)
        }
    };
    let url = download_url(base_url, asset_name);
    let resp = client.get(&url).send().await.map_err(|e| format!("GET {url}: {e}"))?;
    if !resp.status().is_success() {
        return Err(format!("GET {url}: HTTP {}", resp.status()));
    }
    let body = read_body_capped(resp, &url, expected_size.unwrap_or(max_bytes)).await?;
    if let Some(size) = expected_size {
        if body.len() as u64 != size {
            return Err(format!(
                "{url}: {} bytes arrived, the signed {HYBRID_MANIFEST_NAME} lists {size} (an interrupted download?) -- refusing to install it",
                body.len()
            ));
        }
    }
    if let Some(expected) = &expected {
        verify_sha256(&body, expected).map_err(|e| format!("{url}: {e} -- refusing to install it"))?;
    }
    Ok((body, outcome))
}

/// Download `check.asset_name` and atomically replace the currently running
/// binary with it.
///
/// **Verification** (#168): the asset's published `.sha256` is fetched and
/// parsed first, then the binary is downloaded under [`MAX_UPDATE_BYTES`]
/// with a 60 s whole-request / 20 s connect timeout and its SHA-256 compared
/// against the published digest. A mismatch, a missing or unparsable
/// checksum file, or an oversize/stalled download returns `Err` before a
/// single byte is written to disk. `CT_AGENT_UPDATE_SKIP_VERIFY=1` skips only
/// the checksum comparison (private builds), loudly.
///
/// **Provenance** (#184): with a release key pinned ([`RELEASE_SIGNING_PUBKEYS`]
/// / [`RELEASE_PUBKEY_ENV`]) the signed `release-manifest.json` is required
/// and authoritative -- see [`evaluate_provenance`]. The returned
/// [`ProvenanceOutcome`] says which check actually happened.
///
/// **Unix**: download to a temp file in the SAME directory as the running
/// exe (guarantees the same filesystem, so the final `rename` is atomic),
/// `chmod +x`, then `rename` over the original path. Safe even while the old
/// binary is still executing -- the running process holds its already-open
/// inode; the rename only affects what a FUTURE exec resolves the path to.
/// A `.<asset>.new` left behind by an earlier interrupted update is removed
/// (and logged) right before the fresh one is written.
///
/// **Windows**: cannot overwrite/delete a running executable's file directly
/// (the OS holds an exclusive lock on it), but CAN rename it -- so the
/// current exe is renamed aside first (`.old` suffix, best-effort cleanup on
/// the *next* successful update), then the new binary takes its place.
pub async fn perform_update(check: &UpdateCheck) -> Result<(PathBuf, ProvenanceOutcome), String> {
    let current_exe = std::env::current_exe().map_err(|e| format!("current_exe: {e}"))?;
    let provenance = ProvenancePolicy::from_env()?;
    let base = release_download_base_at(&endpoint(RELEASE_ROOT_ENV, RELEASE_DOWNLOAD_ROOT)?, &check.latest_version)?;
    perform_update_into(
        check,
        &current_exe,
        &base,
        ChecksumPolicy::from_env(),
        &provenance,
        MAX_UPDATE_BYTES,
    )
    .await
}

/// The whole of [`perform_update`] with its environment made explicit -- the
/// path to replace, the release base URL, the checksum policy, the pinned
/// release keys and the size cap -- so tests can drive it against a local
/// HTTP server and a temp file instead of the real binary and GitHub.
pub(crate) async fn perform_update_into(
    check: &UpdateCheck,
    current_exe: &Path,
    base_url: &str,
    policy: ChecksumPolicy,
    provenance: &ProvenancePolicy,
    max_bytes: u64,
) -> Result<(PathBuf, ProvenanceOutcome), String> {
    let dir = current_exe.parent().ok_or("current exe has no parent directory")?;
    let tmp_path = dir.join(format!(".{}.new", check.asset_name));

    let client = http_client(&check.current_version)?;
    let (bytes, outcome) = download_verified(
        &client,
        base_url,
        &check.asset_name,
        &check.latest_version,
        policy,
        provenance,
        max_bytes,
    )
    .await?;

    // Only a verified download gets this far; nothing above touched the disk. The binary
    // being replaced stays beside the new one as `<exe>.previous` (`update --rollback`).
    #[cfg(windows)]
    let _ = std::fs::remove_file(dir.join(format!("{}.old", check.asset_name))); // where builds up to 0.8.1 kept it
    swap::install(current_exe, &tmp_path, &bytes, &check.current_version)?;

    Ok((current_exe.to_path_buf(), outcome))
}

/// Helper for `main.rs`'s `update` subcommand -- ties [`check_latest`] and
/// [`perform_update`] together with the user-facing messages, so the CLI
/// dispatch stays a thin call like every other subcommand there.
pub async fn run_update(current_version: &str) -> Result<(), String> {
    let check = match check_latest(current_version).await {
        Ok(c) => c,
        Err(e) => {
            emit_update_check(&format!("error: {e}"));
            return Err(e);
        }
    };
    if !check.update_available {
        eprintln!(
            "ct-agent: already on the latest release ({} == {})",
            check.current_version, check.latest_version
        );
        emit_update_check("up-to-date");
        return Ok(());
    }
    emit_update_check(&format!("available: {}", check.latest_version));
    eprintln!(
        "ct-agent: updating {} -> {} ({})",
        check.current_version, check.latest_version, check.asset_name
    );
    let (path, outcome) = perform_update(&check).await?;
    eprintln!(
        "ct-agent: updated to {} at {path:?} [{}] -- restart the agent to run the new build",
        check.latest_version,
        outcome.describe()
    );
    crate::events::emit(crate::events::UPDATE_APPLIED, serde_json::json!({ "version": check.latest_version }));
    Ok(())
}

/// `ct-agent update --help`.
pub const UPDATE_USAGE: &str = "\
USAGE:
    ct-agent update                       Install the latest release, if it is newer
    ct-agent update --version <V>         Install exactly release V (0.9.0-ctwrap.rc.1 or v0.9.0-ctwrap.rc.1),
                                          also a candidate and also an older one
    ct-agent update --channel <C>         Install the newest release of a channel:
                                            stable   the latest release (the default)
                                            ct-wrap  the newest of the releases and the ct-wrap candidates
    ct-agent update --version <V> --reinstall
                                          Install V again although it is running (fetches,
                                          verifies and swaps like any update)
    ct-agent update --check [...]         Only say what would be installed
    ct-agent update --rollback            Put back the binary the last update replaced
    ct-agent self-update ...              The same command under another name

Nothing is installed without this command: there is no update on start, and the background
check (CT_AGENT_AUTO_UPDATE=1) is off unless it is switched on and follows the latest release
only, never a candidate.

Every download is checked before a byte is written: the asset must match its published
SHA-256, the release manifest must be signed by the pinned release key, and -- in a build that
pins a hybrid release key -- the hybrid manifest must verify under Ed25519 AND ML-DSA-65 and
list the asset with this size and digest. The new binary takes the place of the old one in one
rename; the old one stays beside it as <binary>.previous until the next update, and
`--rollback` exchanges the two. Restart the agent to run what was installed.

Private release stream: CT_AGENT_RELEASES_API, CT_AGENT_RELEASE_ROOT, CT_AGENT_RELEASE_PUBKEY,
CT_AGENT_RELEASE_HYBRID_PUBKEY (see `ct-agent --help`).";

/// A line of releases to follow.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Channel {
    /// What the releases API calls the latest release.
    Stable,
    /// The newest of the releases and the candidates of the ct-wrap line
    /// (`v0.9.0-ctwrap.rc.1`), so the channel moves on to the release that follows them.
    CtWrap,
}

/// What `ct-agent update ...` was asked to do.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum UpdateRequest {
    Latest,
    Channel(Channel),
    /// A release tag (`v0.9.0-ctwrap.rc.1`).
    Version(String),
    /// A release tag, installed even if that version is the running one.
    Reinstall(String),
    Rollback,
    Help,
}

/// Parse the arguments after `update`. `Err` is a usage error (exit 64).
pub(crate) fn parse_update_args(args: &[String]) -> Result<(UpdateRequest, bool), String> {
    let mut request = None;
    let mut check_only = false;
    let mut reinstall = false;
    let set = |r: UpdateRequest, request: &mut Option<UpdateRequest>| match request {
        Some(_) => Err("give one of --version, --channel and --rollback".to_string()),
        None => {
            *request = Some(r);
            Ok(())
        }
    };
    let mut it = args.iter();
    while let Some(arg) = it.next() {
        let (flag, inline) = match arg.split_once('=') {
            Some((f, v)) if f.starts_with("--") => (f, Some(v.to_string())),
            _ => (arg.as_str(), None),
        };
        let mut value = |name: &str| inline.clone().or_else(|| it.next().cloned()).ok_or_else(|| format!("{name} needs a value"));
        match flag {
            "-h" | "--help" => return Ok((UpdateRequest::Help, false)),
            "--check" => check_only = true,
            "--reinstall" => reinstall = true,
            "--rollback" => set(UpdateRequest::Rollback, &mut request)?,
            "--version" => set(UpdateRequest::Version(version::tag_for(&value("--version")?)?), &mut request)?,
            "--channel" => {
                let channel = match value("--channel")?.as_str() {
                    "stable" => Channel::Stable,
                    "ct-wrap" => Channel::CtWrap,
                    other => return Err(format!("unknown channel {other:?} (stable, ct-wrap)")),
                };
                set(UpdateRequest::Channel(channel), &mut request)?
            }
            other => return Err(format!("unknown option {other:?}")),
        }
    }
    let request = match (request.unwrap_or(UpdateRequest::Latest), reinstall) {
        (UpdateRequest::Version(tag), true) => UpdateRequest::Reinstall(tag),
        (_, true) => return Err("--reinstall goes with --version".to_string()),
        (request, false) => request,
    };
    if check_only && request == UpdateRequest::Rollback {
        return Err("--check does not go with --rollback".to_string());
    }
    Ok((request, check_only))
}

/// The newest release of `channel` in a releases API listing (`GET .../releases`): drafts and
/// tags that are no version are skipped; of the candidates only those of the channel's line
/// count.
pub(crate) fn newest_in_channel(listing: &str, channel: Channel) -> Result<Option<String>, String> {
    #[derive(serde::Deserialize)]
    struct Release {
        tag_name: String,
        #[serde(default)]
        draft: bool,
    }
    let releases: Vec<Release> =
        serde_json::from_str(listing).map_err(|e| format!("the releases API response is not a list of releases: {e}"))?;
    Ok(releases
        .into_iter()
        .filter(|r| !r.draft && r.tag_name.starts_with('v'))
        .filter_map(|r| Version::parse(&r.tag_name).map(|v| (v, r.tag_name)))
        .filter(|(v, _)| v.is_stable() || (channel == Channel::CtWrap && v.pre_line() == Some(crate::wrap::release::CANDIDATE_LINE)))
        .max_by(|a, b| a.0.cmp(&b.0))
        .map(|(_, tag)| tag))
}

/// `ct-agent update [...]` / `ct-agent self-update [...]`: the process exit code.
pub async fn command(current_version: &str, args: &[String]) -> i32 {
    let (request, check_only) = match parse_update_args(args) {
        Ok(parsed) => parsed,
        Err(e) => {
            eprintln!("ct-agent update: {e}\n\n{UPDATE_USAGE}");
            return 64;
        }
    };
    let result = match request {
        UpdateRequest::Help => {
            println!("{UPDATE_USAGE}");
            Ok(())
        }
        UpdateRequest::Rollback => run_rollback(current_version),
        UpdateRequest::Latest | UpdateRequest::Channel(Channel::Stable) if !check_only => run_update(current_version).await,
        UpdateRequest::Latest | UpdateRequest::Channel(Channel::Stable) => match check_latest(current_version).await {
            Ok(check) if check.update_available => {
                println!("would install {} over {} ({})", check.latest_version, check.current_version, check.asset_name);
                Ok(())
            }
            Ok(check) => {
                println!("nothing to install: {} is running, the latest release is {}", check.current_version, check.latest_version);
                Ok(())
            }
            Err(e) => Err(e),
        },
        UpdateRequest::Channel(channel) => run_channel_update(current_version, channel, check_only).await,
        UpdateRequest::Version(tag) => run_install(current_version, &tag, Named::Yes, check_only).await,
        UpdateRequest::Reinstall(tag) => run_install(current_version, &tag, Named::Again, check_only).await,
    };
    match result {
        Ok(()) => 0,
        Err(e) => {
            eprintln!("ct-agent update: {e}");
            1
        }
    }
}

async fn run_channel_update(current_version: &str, channel: Channel, check_only: bool) -> Result<(), String> {
    let client = http_client(current_version)?;
    let url = format!("{}?per_page=100", endpoint(RELEASES_API_ENV, RELEASES_API)?);
    let listing = api_get(&client, &url).await?;
    let tag = newest_in_channel(&listing, channel)?.ok_or("the channel has no release")?;
    run_install(current_version, &tag, Named::No, check_only).await
}

/// How the release to install was chosen.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Named {
    /// By a channel: never the running version, never an older one.
    No,
    /// By `--version`: also an older one.
    Yes,
    /// By `--version --reinstall`: also the running one.
    Again,
}

/// Install release `tag`. A version the operator named is installed even if it is older than
/// the running one; a channel never goes back.
async fn run_install(current_version: &str, tag: &str, named: Named, check_only: bool) -> Result<(), String> {
    let target = Version::parse(tag).ok_or_else(|| format!("{tag:?} is not a release tag"))?;
    let asset_name = platform_asset_name()?;
    match Version::parse(current_version) {
        Some(current) if current == target && named != Named::Again => {
            println!("nothing to install: {current_version} is running");
            return Ok(());
        }
        Some(current) if current > target && named == Named::No => {
            println!("nothing to install: {current_version} is running, the newest release of the channel is {tag}");
            return Ok(());
        }
        Some(current) if current > target => {
            eprintln!("ct-agent: {tag} is OLDER than the running {current_version}; installing it because --version names it");
        }
        _ => {}
    }
    if check_only {
        println!("would install {tag} over {current_version} ({asset_name})");
        return Ok(());
    }
    let check = UpdateCheck {
        current_version: current_version.to_string(),
        latest_version: tag.to_string(),
        update_available: true,
        asset_name,
    };
    eprintln!("ct-agent: updating {current_version} -> {tag} ({})", check.asset_name);
    let (path, outcome) = perform_update(&check).await?;
    eprintln!(
        "ct-agent: updated to {tag} at {path:?} [{}] -- restart the agent to run the new build; the replaced binary is kept at {:?} (`ct-agent update --rollback`)",
        outcome.describe(),
        swap::previous_path(&path)
    );
    crate::events::emit(crate::events::UPDATE_APPLIED, serde_json::json!({ "version": tag }));
    Ok(())
}

fn run_rollback(current_version: &str) -> Result<(), String> {
    let exe = std::env::current_exe().map_err(|e| format!("current_exe: {e}"))?;
    let done = swap::rollback(&exe, current_version)?;
    eprintln!(
        "ct-agent: rolled back {current_version} -> {} at {exe:?} -- restart the agent to run it; {current_version} is kept at {:?} (a second `ct-agent update --rollback` returns to it)",
        done.now.as_deref().unwrap_or("the previous binary (version not recorded)"),
        done.kept_at
    );
    crate::events::emit(crate::events::UPDATE_APPLIED, serde_json::json!({ "version": done.now, "rollback": true }));
    Ok(())
}

/// ct-agent#178: one `update_check {result}` event per release check, from both
/// the manual subcommand and the background loop.
fn emit_update_check(result: &str) {
    crate::events::emit(crate::events::UPDATE_CHECK, serde_json::json!({ "result": result }));
}

/// Default check interval when `CT_AGENT_AUTO_UPDATE` is on but
/// `CT_AGENT_AUTO_UPDATE_INTERVAL_SECS` isn't set: once a day. Frequent enough that a
/// release doesn't sit unnoticed for weeks, infrequent enough that a fleet of agents
/// checking in never looks like anything but background noise to GitHub's API.
const DEFAULT_AUTO_UPDATE_INTERVAL_SECS: u64 = 86_400;

/// Floor on the configured interval -- protects the (unauthenticated, rate-limited)
/// releases API from a misconfigured near-zero value (a typo'd "5" meaning hours, taken
/// as seconds) turning into every deployed agent hammering it in a tight loop.
const MIN_AUTO_UPDATE_INTERVAL_SECS: u64 = 300;

/// Opt-in periodic auto-update config -- `None` (the default) means the feature is
/// entirely off; nothing here runs unless `CT_AGENT_AUTO_UPDATE` is explicitly truthy.
pub struct AutoUpdateConfig {
    pub interval: Duration,
}

impl AutoUpdateConfig {
    /// Read from the process environment. `None` when `CT_AGENT_AUTO_UPDATE` is unset
    /// or falsy -- the caller simply doesn't spawn [`run_auto_update_loop`] in that case.
    pub fn from_env() -> Option<Self> {
        Self::from_lookup(|k| std::env::var(k).ok())
    }

    /// Parse from a variable lookup (testable without touching the real env).
    pub fn from_lookup(f: impl Fn(&str) -> Option<String>) -> Option<Self> {
        let enabled = f("CT_AGENT_AUTO_UPDATE").map(|v| env_truthy(&v)).unwrap_or(false);
        if !enabled {
            return None;
        }
        let interval_secs = f("CT_AGENT_AUTO_UPDATE_INTERVAL_SECS")
            .and_then(|s| s.trim().parse::<u64>().ok())
            .unwrap_or(DEFAULT_AUTO_UPDATE_INTERVAL_SECS)
            .max(MIN_AUTO_UPDATE_INTERVAL_SECS);
        Some(Self { interval: Duration::from_secs(interval_secs) })
    }
}

/// Run forever: sleep [`AutoUpdateConfig::interval`], check for a newer release, and on
/// finding one, download+swap the binary ([`perform_update`]) then `exit(0)` so a
/// supervising process restarts into it -- see this module's doc comment for why a
/// supervisor is required for that exit to actually mean anything. This is the
/// unattended fleet path, so every download goes through the same guards as the manual
/// subcommand: verified against its published `.sha256` before it touches disk, bounded
/// by a 60 s timeout and the [`MAX_UPDATE_BYTES`] cap, so neither a spoofed release nor
/// a stalled transfer can install anything or wedge this task. A failed check or swap is
/// logged and retried next interval, never fatal on its own (auto-update must never be
/// the reason a working tunnel goes down). Spawn as a background task (`tokio::spawn`)
/// alongside the real serve loop -- this never returns on its own.
pub async fn run_auto_update_loop(config: AutoUpdateConfig, current_version: String) -> ! {
    loop {
        // ct-agent#178: every step of the loop is visible on /status as `update_state`.
        crate::status::set_update_state(format!("scheduled: next check in {}s", config.interval.as_secs()));
        tokio::time::sleep(config.interval).await;
        crate::status::set_update_state("checking");
        let check = match check_latest(&current_version).await {
            Ok(c) => c,
            Err(e) => {
                eprintln!("ct-agent: auto-update check failed, will retry next interval: {e}");
                crate::status::set_update_state(format!("check failed: {e}"));
                emit_update_check(&format!("error: {e}"));
                continue;
            }
        };
        if !check.update_available {
            crate::status::set_update_state(format!("up-to-date ({})", check.current_version));
            emit_update_check("up-to-date");
            continue;
        }
        eprintln!(
            "ct-agent: auto-update found {} -> {} ({}) -- downloading",
            check.current_version, check.latest_version, check.asset_name
        );
        emit_update_check(&format!("available: {}", check.latest_version));
        crate::status::set_update_state(format!("downloading {}", check.latest_version));
        match perform_update(&check).await {
            Ok((path, outcome)) => {
                eprintln!(
                    "ct-agent: auto-updated to {} at {path:?} [{}] -- exiting so a process \
                     supervisor restarts into the new build (this exit is only useful \
                     paired with one -- see CT_AGENT_AUTO_UPDATE's own docs)",
                    check.latest_version,
                    outcome.describe()
                );
                crate::status::set_update_state(format!(
                    "applied {}, exiting for the supervisor",
                    check.latest_version
                ));
                crate::events::emit(
                    crate::events::UPDATE_APPLIED,
                    serde_json::json!({ "version": check.latest_version }),
                );
                std::process::exit(0);
            }
            Err(e) => {
                eprintln!("ct-agent: auto-update download/swap failed, will retry next interval: {e}");
                crate::status::set_update_state(format!("apply failed: {e}"));
                emit_update_check(&format!("apply failed: {e}"));
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    use std::collections::HashMap;
    use std::sync::Arc;

    use axum::extract::State as AxState;
    use axum::http::{StatusCode, Uri};
    use axum::response::IntoResponse;
    use axum::Router;

    #[test]
    fn extract_tag_name_finds_the_field_in_a_real_shaped_response() {
        let body = r#"{"url":"...","tag_name":"v0.7.12","name":"v0.7.12","draft":false}"#;
        assert_eq!(extract_tag_name(body), Some("v0.7.12".to_string()));
    }

    #[test]
    fn extract_tag_name_handles_whitespace_after_the_colon() {
        let body = r#"{ "tag_name" :  "v1.2.3" }"#;
        assert_eq!(extract_tag_name(body), Some("v1.2.3".to_string()));
    }

    #[test]
    fn extract_tag_name_returns_none_when_absent() {
        assert_eq!(extract_tag_name(r#"{"message":"Not Found"}"#), None);
    }

    #[test]
    fn version_is_newer_compares_numerically_not_lexicographically() {
        // The exact bug a naive string compare would have: "0.7.9" > "0.7.12"
        // lexicographically, which is wrong.
        assert!(version_is_newer("0.7.9", "v0.7.12"));
        assert!(version_is_newer("0.7.9", "0.7.12"));
        assert!(!version_is_newer("0.7.12", "v0.7.9"));
        assert!(!version_is_newer("0.7.12", "v0.7.12"), "equal versions are not \"newer\"");
        assert!(version_is_newer("0.6.9", "v0.7.0"));
        // Not a plain version: never newer, whatever its numbers say.
        assert!(!version_is_newer("0.7.12", "v9.0.0-rc1"));
        assert!(!version_is_newer("0.7.12", "v9..0"));
        assert!(!version_is_newer("0.7.12", "v9.0.x"));
        assert!(!version_is_newer("0.7.12", ""));
    }

    #[test]
    fn downloads_are_pinned_to_the_checked_tag() {
        assert_eq!(
            release_download_base("v0.7.35").unwrap(),
            "https://github.com/scimbe/ct-agent/releases/download/v0.7.35"
        );
        // A candidate is a release that can be named (`update --version`), so its tag is one too.
        assert_eq!(
            release_download_base("v0.9.0-ctwrap.rc.1").unwrap(),
            "https://github.com/scimbe/ct-agent/releases/download/v0.9.0-ctwrap.rc.1"
        );
        for bad in ["0.7.35", "v0.7.35/../../x", "v0.7.35?x", "latest", "v1.0.0-rc1/..", "v1.0.0-rc1%2f", "v1.0.0+b", ""] {
            assert!(release_download_base(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn asset_name_for_platform_matches_the_release_workflow_matrix() {
        // Every combination `.github/workflows/release.yml` actually builds.
        assert_eq!(asset_name_for_platform("linux", "x86_64").unwrap(), "ct-agent-linux-x86_64");
        assert_eq!(asset_name_for_platform("linux", "x86").unwrap(), "ct-agent-linux-i686");
        assert_eq!(asset_name_for_platform("linux", "aarch64").unwrap(), "ct-agent-linux-aarch64");
        assert_eq!(asset_name_for_platform("macos", "x86_64").unwrap(), "ct-agent-darwin-x86_64");
        assert_eq!(asset_name_for_platform("macos", "aarch64").unwrap(), "ct-agent-darwin-aarch64");
        assert_eq!(
            asset_name_for_platform("windows", "x86_64").unwrap(),
            "ct-agent-windows-x86_64.exe"
        );
        assert_eq!(asset_name_for_platform("windows", "x86").unwrap(), "ct-agent-windows-i686.exe");
        assert_eq!(
            asset_name_for_platform("windows", "aarch64").unwrap(),
            "ct-agent-windows-aarch64.exe"
        );
    }

    #[test]
    fn asset_name_for_platform_rejects_unknown_platforms() {
        assert!(asset_name_for_platform("freebsd", "x86_64").is_err());
        assert!(asset_name_for_platform("linux", "mips").is_err());
    }

    #[test]
    fn download_url_joins_base_and_asset_regardless_of_trailing_slash() {
        assert_eq!(download_url("http://h/base", "a"), "http://h/base/a");
        assert_eq!(download_url("http://h/base/", "a"), "http://h/base/a");
    }

    fn lookup(pairs: &[(&str, &str)]) -> impl Fn(&str) -> Option<String> {
        let m: HashMap<String, String> = pairs.iter().map(|(k, v)| (k.to_string(), v.to_string())).collect();
        move |k: &str| m.get(k).cloned()
    }

    #[test]
    fn auto_update_config_is_off_unless_explicitly_enabled() {
        assert!(AutoUpdateConfig::from_lookup(lookup(&[])).is_none());
        assert!(AutoUpdateConfig::from_lookup(lookup(&[("CT_AGENT_AUTO_UPDATE", "0")])).is_none());
        assert!(AutoUpdateConfig::from_lookup(lookup(&[("CT_AGENT_AUTO_UPDATE", "false")])).is_none());
        assert!(AutoUpdateConfig::from_lookup(lookup(&[("CT_AGENT_AUTO_UPDATE", "garbage")])).is_none());
    }

    #[test]
    fn auto_update_config_enabled_defaults_to_daily() {
        let cfg = AutoUpdateConfig::from_lookup(lookup(&[("CT_AGENT_AUTO_UPDATE", "1")]))
            .expect("explicitly enabled");
        assert_eq!(cfg.interval, Duration::from_secs(DEFAULT_AUTO_UPDATE_INTERVAL_SECS));
        let cfg = AutoUpdateConfig::from_lookup(lookup(&[("CT_AGENT_AUTO_UPDATE", "true")]))
            .expect("\"true\" also enables it");
        assert_eq!(cfg.interval, Duration::from_secs(DEFAULT_AUTO_UPDATE_INTERVAL_SECS));
    }

    #[test]
    fn auto_update_config_respects_a_custom_interval_above_the_floor() {
        let cfg = AutoUpdateConfig::from_lookup(lookup(&[
            ("CT_AGENT_AUTO_UPDATE", "1"),
            ("CT_AGENT_AUTO_UPDATE_INTERVAL_SECS", "3600"),
        ]))
        .unwrap();
        assert_eq!(cfg.interval, Duration::from_secs(3600));
    }

    #[test]
    fn auto_update_config_floors_a_dangerously_small_interval() {
        // A typo'd "5" (meant as hours) taken literally as seconds must not turn into
        // every deployed agent hammering the releases API in a tight loop.
        let cfg = AutoUpdateConfig::from_lookup(lookup(&[
            ("CT_AGENT_AUTO_UPDATE", "1"),
            ("CT_AGENT_AUTO_UPDATE_INTERVAL_SECS", "5"),
        ]))
        .unwrap();
        assert_eq!(cfg.interval, Duration::from_secs(MIN_AUTO_UPDATE_INTERVAL_SECS));
    }

    #[test]
    fn checksum_policy_requires_verification_unless_explicitly_skipped() {
        assert_eq!(ChecksumPolicy::from_lookup(lookup(&[])), ChecksumPolicy::Require);
        assert_eq!(ChecksumPolicy::from_lookup(lookup(&[(SKIP_VERIFY_ENV, "0")])), ChecksumPolicy::Require);
        assert_eq!(ChecksumPolicy::from_lookup(lookup(&[(SKIP_VERIFY_ENV, "yes")])), ChecksumPolicy::Require);
        assert_eq!(ChecksumPolicy::from_lookup(lookup(&[(SKIP_VERIFY_ENV, "1")])), ChecksumPolicy::Skip);
        assert_eq!(ChecksumPolicy::from_lookup(lookup(&[(SKIP_VERIFY_ENV, " TRUE ")])), ChecksumPolicy::Skip);
    }

    // ---- checksum parsing / verification -------------------------------------------

    const ASSET: &str = "ct-agent-linux-x86_64";
    const OTHER_ASSET: &str = "ct-agent-supervisor-linux-x86_64";
    const NEW_BINARY: &[u8] = b"new binary bytes";
    const OLD_BINARY: &[u8] = b"old binary bytes";

    fn sha256_of(bytes: &[u8]) -> [u8; 32] {
        Sha256::digest(bytes).into()
    }

    fn sha256_hex(bytes: &[u8]) -> String {
        hex_encode(&sha256_of(bytes))
    }

    #[test]
    fn parse_sha256_file_accepts_a_bare_digest_line() {
        let hex = sha256_hex(NEW_BINARY);
        assert_eq!(parse_sha256_file(&hex, ASSET).unwrap(), sha256_of(NEW_BINARY));
        assert_eq!(parse_sha256_file(&format!("  {hex}\n"), ASSET).unwrap(), sha256_of(NEW_BINARY));
        // Upper-case hex (`shasum` on macOS prints lower-case, but be lenient).
        assert_eq!(parse_sha256_file(&hex.to_uppercase(), ASSET).unwrap(), sha256_of(NEW_BINARY));
    }

    #[test]
    fn parse_sha256_file_accepts_coreutils_text_and_binary_mode_lines() {
        let hex = sha256_hex(NEW_BINARY);
        // Exactly what release.yml's `sha256sum "$asset" > "$asset.sha256"` writes.
        assert_eq!(parse_sha256_file(&format!("{hex}  {ASSET}\n"), ASSET).unwrap(), sha256_of(NEW_BINARY));
        // `sha256sum -b` / `shasum -b`: binary-mode marker.
        assert_eq!(parse_sha256_file(&format!("{hex} *{ASSET}\n"), ASSET).unwrap(), sha256_of(NEW_BINARY));
        // A directory prefix on the name (checksum taken from a staging dir).
        assert_eq!(
            parse_sha256_file(&format!("{hex}  dist/{ASSET}\n"), ASSET).unwrap(),
            sha256_of(NEW_BINARY)
        );
    }

    #[test]
    fn parse_sha256_file_picks_the_matching_entry_from_a_combined_file() {
        let text = format!(
            "# SHA256SUMS\n{}  {OTHER_ASSET}\n{}  {ASSET}\n\n{} *ct-agent-darwin-aarch64\n",
            sha256_hex(b"supervisor"),
            sha256_hex(NEW_BINARY),
            sha256_hex(b"darwin"),
        );
        assert_eq!(parse_sha256_file(&text, ASSET).unwrap(), sha256_of(NEW_BINARY));
        assert_eq!(parse_sha256_file(&text, OTHER_ASSET).unwrap(), sha256_of(b"supervisor"));
    }

    #[test]
    fn parse_sha256_file_rejects_a_short_digest() {
        let err = parse_sha256_file("abcdef0123  ct-agent-linux-x86_64", ASSET).unwrap_err();
        assert!(err.contains("64 hex chars"), "{err}");
        let err = parse_sha256_file(&format!("{}00", sha256_hex(NEW_BINARY)), ASSET).unwrap_err();
        assert!(err.contains("64 hex chars"), "{err}");
    }

    #[test]
    fn parse_sha256_file_rejects_a_non_hex_digest() {
        let bad = format!("{}zz", &sha256_hex(NEW_BINARY)[..62]);
        let err = parse_sha256_file(&bad, ASSET).unwrap_err();
        assert!(err.contains("not hex"), "{err}");
        // Right length in bytes, but not ASCII -- must not panic on slicing.
        let bad = format!("{}é", &sha256_hex(NEW_BINARY)[..62]);
        assert_eq!(bad.len(), 64);
        let err = parse_sha256_file(&bad, ASSET).unwrap_err();
        assert!(err.contains("not hex"), "{err}");
    }

    #[test]
    fn parse_sha256_file_rejects_a_digest_for_a_different_asset() {
        // The supervisor's checksum served where the agent's should be: the
        // digest is perfectly well-formed and must STILL be refused.
        let text = format!("{}  {OTHER_ASSET}\n", sha256_hex(NEW_BINARY));
        let err = parse_sha256_file(&text, ASSET).unwrap_err();
        assert!(err.contains("no entry for ct-agent-linux-x86_64"), "{err}");
        assert!(err.contains(OTHER_ASSET), "{err}");
    }

    #[test]
    fn parse_sha256_file_rejects_empty_and_ambiguous_files() {
        let err = parse_sha256_file("", ASSET).unwrap_err();
        assert!(err.contains("no digest"), "{err}");
        let err = parse_sha256_file("# just a comment\n\n", ASSET).unwrap_err();
        assert!(err.contains("no digest"), "{err}");
        let two_unnamed = format!("{}\n{}\n", sha256_hex(b"a"), sha256_hex(b"b"));
        let err = parse_sha256_file(&two_unnamed, ASSET).unwrap_err();
        assert!(err.contains("2 unnamed digests"), "{err}");
    }

    #[test]
    fn verify_sha256_accepts_a_match_and_names_both_digests_on_mismatch() {
        assert_eq!(verify_sha256(NEW_BINARY, &sha256_of(NEW_BINARY)), Ok(()));
        let err = verify_sha256(NEW_BINARY, &sha256_of(OLD_BINARY)).unwrap_err();
        assert!(err.contains("SHA-256 mismatch"), "{err}");
        assert!(err.contains(&sha256_hex(OLD_BINARY)[..16]), "expected prefix missing: {err}");
        assert!(err.contains(&sha256_hex(NEW_BINARY)[..16]), "actual prefix missing: {err}");
    }

    // ---- end-to-end against a local release server ---------------------------------

    /// A stand-in for `https://github.com/.../releases/download/<tag>/`: serves the
    /// files it was given by exact path, 404 for anything else. `chunked` streams the
    /// body without a Content-Length so the streaming half of the size cap is hit.
    struct MockRelease {
        files: HashMap<String, Vec<u8>>,
        chunked: bool,
    }

    async fn serve_release_file(AxState(s): AxState<Arc<MockRelease>>, uri: Uri) -> axum::response::Response {
        let name = uri.path().trim_start_matches('/');
        match s.files.get(name) {
            Some(content) if s.chunked => {
                let chunks: Vec<Result<bytes::Bytes, std::io::Error>> =
                    content.chunks(1024).map(|c| Ok(bytes::Bytes::copy_from_slice(c))).collect();
                axum::body::Body::from_stream(tokio_stream::iter(chunks)).into_response()
            }
            Some(content) => content.clone().into_response(),
            None => StatusCode::NOT_FOUND.into_response(),
        }
    }

    async fn spawn_mock_release(files: Vec<(String, Vec<u8>)>, chunked: bool) -> String {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let state = Arc::new(MockRelease { files: files.into_iter().collect(), chunked });
        let app = Router::new().fallback(serve_release_file).with_state(state);
        tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });
        format!("http://{addr}")
    }

    fn checksum_file_for(bytes: &[u8], name: &str) -> Vec<u8> {
        format!("{}  {name}\n", sha256_hex(bytes)).into_bytes()
    }

    fn check_for(asset: &str) -> UpdateCheck {
        UpdateCheck {
            current_version: "0.0.1".to_string(),
            latest_version: "v9.9.9".to_string(),
            update_available: true,
            asset_name: asset.to_string(),
        }
    }

    /// [`perform_update_into`] for [`ASSET`] with no release key pinned -- the
    /// pre-#184 shape every checksum test below drives.
    async fn update_into(
        exe: &Path,
        base: &str,
        policy: ChecksumPolicy,
        max_bytes: u64,
    ) -> Result<(PathBuf, ProvenanceOutcome), String> {
        perform_update_into(&check_for(ASSET), exe, base, policy, &ProvenancePolicy::none(), max_bytes).await
    }

    /// A fake "running binary" in a temp dir; the test never goes near the real exe.
    fn fake_install() -> (tempfile::TempDir, PathBuf) {
        let dir = tempfile::tempdir().unwrap();
        let exe = dir.path().join("ct-agent");
        std::fs::write(&exe, OLD_BINARY).unwrap();
        (dir, exe)
    }

    fn assert_untouched(dir: &Path, exe: &Path) {
        assert_eq!(std::fs::read(exe).unwrap(), OLD_BINARY, "the running binary must not change");
        assert!(!dir.join(format!(".{ASSET}.new")).exists(), "no .new file may be left behind");
    }

    #[tokio::test]
    async fn perform_update_into_installs_a_verified_download_and_cleans_a_stale_new_file() {
        let base = spawn_mock_release(
            vec![
                (ASSET.to_string(), NEW_BINARY.to_vec()),
                (format!("{ASSET}.sha256"), checksum_file_for(NEW_BINARY, ASSET)),
            ],
            false,
        )
        .await;
        let (dir, exe) = fake_install();
        // Leftover from an earlier interrupted swap.
        let stale = dir.path().join(format!(".{ASSET}.new"));
        std::fs::write(&stale, b"half-written junk").unwrap();

        let (installed, outcome) = update_into(&exe, &base, ChecksumPolicy::Require, MAX_UPDATE_BYTES).await.unwrap();

        assert_eq!(installed, exe);
        assert_eq!(outcome, ProvenanceOutcome::NotProvided, "no manifest served, no key pinned");
        assert_eq!(std::fs::read(&exe).unwrap(), NEW_BINARY);
        assert!(!stale.exists(), "the stale .new must be gone after a successful swap");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&exe).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode & 0o111, 0o111, "the replaced binary must be executable");
        }
    }

    #[tokio::test]
    async fn perform_update_into_refuses_a_checksum_mismatch_without_touching_disk() {
        let base = spawn_mock_release(
            vec![
                (ASSET.to_string(), NEW_BINARY.to_vec()),
                // A well-formed checksum -- of some OTHER bytes.
                (format!("{ASSET}.sha256"), checksum_file_for(b"what the release was supposed to be", ASSET)),
            ],
            false,
        )
        .await;
        let (dir, exe) = fake_install();

        let err = update_into(&exe, &base, ChecksumPolicy::Require, MAX_UPDATE_BYTES).await.unwrap_err();

        assert!(err.contains("SHA-256 mismatch"), "{err}");
        assert!(err.contains("refusing to install"), "{err}");
        assert_untouched(dir.path(), &exe);
    }

    #[tokio::test]
    async fn perform_update_into_refuses_a_checksum_published_for_a_different_asset() {
        let base = spawn_mock_release(
            vec![
                (ASSET.to_string(), NEW_BINARY.to_vec()),
                (format!("{ASSET}.sha256"), checksum_file_for(NEW_BINARY, OTHER_ASSET)),
            ],
            false,
        )
        .await;
        let (dir, exe) = fake_install();

        let err = update_into(&exe, &base, ChecksumPolicy::Require, MAX_UPDATE_BYTES).await.unwrap_err();

        assert!(err.contains("no entry for"), "{err}");
        assert_untouched(dir.path(), &exe);
    }

    #[tokio::test]
    async fn perform_update_into_refuses_when_the_checksum_file_is_missing() {
        // Binary present, .sha256 absent (HTTP 404): a hard error naming the override.
        let base = spawn_mock_release(vec![(ASSET.to_string(), NEW_BINARY.to_vec())], false).await;
        let (dir, exe) = fake_install();

        let err = update_into(&exe, &base, ChecksumPolicy::Require, MAX_UPDATE_BYTES).await.unwrap_err();

        assert!(err.contains("HTTP 404"), "{err}");
        assert!(err.contains(".sha256"), "{err}");
        assert!(err.contains(SKIP_VERIFY_ENV), "the error must say how to override: {err}");
        assert_untouched(dir.path(), &exe);
    }

    #[tokio::test]
    async fn perform_update_into_skip_verify_installs_without_a_checksum_file() {
        let base = spawn_mock_release(vec![(ASSET.to_string(), NEW_BINARY.to_vec())], false).await;
        let (_dir, exe) = fake_install();

        let (_, outcome) = update_into(&exe, &base, ChecksumPolicy::Skip, MAX_UPDATE_BYTES).await.unwrap();

        assert_eq!(std::fs::read(&exe).unwrap(), NEW_BINARY);
        assert_eq!(outcome, ProvenanceOutcome::Skipped);
    }

    #[tokio::test]
    async fn perform_update_into_refuses_an_oversize_body_announced_by_content_length() {
        let big = vec![0xAAu8; 4096];
        let base = spawn_mock_release(
            vec![(ASSET.to_string(), big.clone()), (format!("{ASSET}.sha256"), checksum_file_for(&big, ASSET))],
            false,
        )
        .await;
        let (dir, exe) = fake_install();

        // The checksum is CORRECT -- the size cap alone must refuse this.
        let err = update_into(&exe, &base, ChecksumPolicy::Require, 512).await.unwrap_err();

        assert!(err.contains("Content-Length 4096 exceeds the 512-byte download cap"), "{err}");
        assert_untouched(dir.path(), &exe);
    }

    #[tokio::test]
    async fn perform_update_into_refuses_an_oversize_chunked_body() {
        // No Content-Length (chunked transfer): the cap must trip while streaming.
        let big = vec![0xAAu8; 4096];
        let base = spawn_mock_release(
            vec![(ASSET.to_string(), big.clone()), (format!("{ASSET}.sha256"), checksum_file_for(&big, ASSET))],
            true,
        )
        .await;
        let (dir, exe) = fake_install();

        let err = update_into(&exe, &base, ChecksumPolicy::Require, 2048).await.unwrap_err();

        assert!(err.contains("body exceeds the 2048-byte download cap"), "{err}");
        assert_untouched(dir.path(), &exe);
    }

    #[tokio::test]
    async fn perform_update_into_refuses_a_missing_asset() {
        let base = spawn_mock_release(vec![(format!("{ASSET}.sha256"), checksum_file_for(NEW_BINARY, ASSET))], false)
            .await;
        let (dir, exe) = fake_install();

        let err = update_into(&exe, &base, ChecksumPolicy::Require, MAX_UPDATE_BYTES).await.unwrap_err();

        assert!(err.contains("HTTP 404"), "{err}");
        assert_untouched(dir.path(), &exe);
    }

    #[tokio::test]
    async fn fetch_expected_sha256_parses_what_the_release_pipeline_publishes() {
        let base = spawn_mock_release(
            vec![(format!("{ASSET}.sha256"), checksum_file_for(NEW_BINARY, ASSET))],
            false,
        )
        .await;
        let client = http_client("0.0.1").unwrap();
        assert_eq!(fetch_expected_sha256(&client, &base, ASSET).await.unwrap(), sha256_of(NEW_BINARY));
    }

    // ---- release provenance (#184) ---------------------------------------------------

    use ed25519_dalek::{Signer, SigningKey};

    /// The tag every mock release in this module is for (`check_for` says v9.9.9).
    const TAG: &str = "v9.9.9";

    /// A deterministic release key -- fixed seed, so a failure reproduces exactly.
    fn release_key() -> SigningKey {
        SigningKey::from_bytes(&[7u8; 32])
    }

    /// A different key -- a manifest signed by this one must be refused.
    fn wrong_key() -> SigningKey {
        SigningKey::from_bytes(&[9u8; 32])
    }

    fn pubkey_hex(key: &SigningKey) -> String {
        hex_encode(key.verifying_key().as_bytes())
    }

    fn policy_for(key: &SigningKey) -> ProvenancePolicy {
        ProvenancePolicy::with_keys(vec![key.verifying_key()])
    }

    /// What [`fetch_release_manifest`] returns for a signed release.
    fn signed<'a>(manifest: &'a [u8], sig: &'a [u8]) -> Option<(&'a [u8], Option<&'a [u8]>)> {
        Some((manifest, Some(sig)))
    }

    /// ... and for a release whose pipeline had no signing key.
    fn unsigned(manifest: &[u8]) -> Option<(&[u8], Option<&[u8]>)> {
        Some((manifest, None))
    }

    /// [`perform_update_into`] for [`ASSET`] with `key` pinned as the release key.
    async fn update_with_key(
        exe: &Path,
        base: &str,
        policy: ChecksumPolicy,
        key: &SigningKey,
    ) -> Result<(PathBuf, ProvenanceOutcome), String> {
        perform_update_into(&check_for(ASSET), exe, base, policy, &policy_for(key), MAX_UPDATE_BYTES).await
    }

    /// The manifest bytes exactly as release.yml's `manifest` job writes them
    /// (sorted keys, compact JSON).
    fn manifest_bytes(tag: &str, assets: &[(&str, &[u8])]) -> Vec<u8> {
        let m = ReleaseManifest {
            schema: 1,
            tag: tag.to_string(),
            created_at: 1_757_000_000,
            assets: assets.iter().map(|(n, b)| (n.to_string(), sha256_hex(b))).collect(),
        };
        serde_json::to_vec(&m).unwrap()
    }

    /// `release-manifest.sig` as the pipeline writes it: base64 of the raw
    /// 64-byte signature, with the trailing newline `base64` emits.
    fn sig_file(key: &SigningKey, manifest: &[u8]) -> Vec<u8> {
        let sig = key.sign(manifest);
        let mut out = base64::engine::general_purpose::STANDARD.encode(sig.to_bytes()).into_bytes();
        out.push(b'\n');
        out
    }

    /// A full mock release: asset, its `.sha256`, the manifest and its signature.
    fn signed_release(key: &SigningKey, asset_bytes: &[u8]) -> Vec<(String, Vec<u8>)> {
        let manifest = manifest_bytes(TAG, &[(ASSET, asset_bytes), (OTHER_ASSET, b"supervisor")]);
        vec![
            (ASSET.to_string(), asset_bytes.to_vec()),
            (format!("{ASSET}.sha256"), checksum_file_for(asset_bytes, ASSET)),
            (RELEASE_MANIFEST_SIG_NAME.to_string(), sig_file(key, &manifest)),
            (RELEASE_MANIFEST_NAME.to_string(), manifest),
        ]
    }

    #[test]
    fn release_manifest_parses_the_pipeline_shape() {
        let bytes = manifest_bytes(TAG, &[(ASSET, NEW_BINARY), (OTHER_ASSET, b"supervisor")]);
        let m = ReleaseManifest::parse(&bytes).unwrap();
        assert_eq!(m.schema, 1);
        assert_eq!(m.tag, TAG);
        assert_eq!(m.created_at, 1_757_000_000);
        assert_eq!(m.assets.len(), 2);
        assert_eq!(m.digest_for(ASSET).unwrap(), sha256_of(NEW_BINARY));
        assert!(m.is_for_tag("9.9.9"), "the v prefix is not significant");
        assert!(!m.is_for_tag("v9.9.8"));
        // Hand-written with whitespace and a v-less tag: still the same shape.
        let loose = format!(
            "{{\n  \"schema\": 1,\n  \"tag\": \"9.9.9\",\n  \"created_at\": 1,\n  \
             \"assets\": {{ \"{ASSET}\": \"{}\" }}\n}}\n",
            sha256_hex(NEW_BINARY)
        );
        assert!(ReleaseManifest::parse(loose.as_bytes()).unwrap().is_for_tag(TAG));
    }

    #[test]
    fn release_manifest_rejects_malformed_shapes() {
        let err = ReleaseManifest::parse(b"not json").unwrap_err();
        assert!(err.contains("not JSON"), "{err}");
        let err = ReleaseManifest::parse(br#"{"schema":2,"tag":"v1","created_at":1,"assets":{"a":"00"}}"#).unwrap_err();
        assert!(err.contains("schema 2"), "{err}");
        let err = ReleaseManifest::parse(br#"{"schema":1,"tag":"","created_at":1,"assets":{"a":"00"}}"#).unwrap_err();
        assert!(err.contains("empty tag"), "{err}");
        let err = ReleaseManifest::parse(br#"{"schema":1,"tag":"v1","created_at":1,"assets":{}}"#).unwrap_err();
        assert!(err.contains("no assets"), "{err}");
        let err = ReleaseManifest::parse(br#"{"schema":1,"tag":"v1","created_at":1,"assets":{"a":"zz"}}"#).unwrap_err();
        assert!(err.contains("entry for a"), "{err}");
        assert!(err.contains("64 hex chars"), "{err}");
        // Missing field.
        let err = ReleaseManifest::parse(br#"{"schema":1,"tag":"v1","assets":{}}"#).unwrap_err();
        assert!(err.contains("created_at"), "{err}");
        // The right shape but no entry for the asset being installed.
        let m = ReleaseManifest::parse(&manifest_bytes(TAG, &[(OTHER_ASSET, b"supervisor")])).unwrap();
        let err = m.digest_for(ASSET).unwrap_err();
        assert!(err.contains("no entry for ct-agent-linux-x86_64"), "{err}");
        assert!(err.contains(OTHER_ASSET), "{err}");
    }

    #[test]
    fn verify_manifest_signature_accepts_the_signing_key_and_refuses_others() {
        let manifest = manifest_bytes(TAG, &[(ASSET, NEW_BINARY)]);
        let sig = sig_file(&release_key(), &manifest);
        let good = release_key().verifying_key();
        let other = wrong_key().verifying_key();

        assert_eq!(verify_manifest_signature(&manifest, &sig, &[good]), Ok(()));
        // Two-slot rotation: either key may be the one that signed.
        assert_eq!(verify_manifest_signature(&manifest, &sig, &[other, good]), Ok(()));

        let err = verify_manifest_signature(&manifest, &sig, &[other]).unwrap_err();
        assert!(err.contains("does not verify"), "{err}");
        // Signature over DIFFERENT bytes than the ones served.
        let mut tampered = manifest.clone();
        tampered.push(b'\n');
        let err = verify_manifest_signature(&tampered, &sig, &[good]).unwrap_err();
        assert!(err.contains("does not verify"), "{err}");
        // Malformed signature files.
        let err = verify_manifest_signature(&manifest, b"***", &[good]).unwrap_err();
        assert!(err.contains("not base64"), "{err}");
        let short = base64::engine::general_purpose::STANDARD.encode([0u8; 10]);
        let err = verify_manifest_signature(&manifest, short.as_bytes(), &[good]).unwrap_err();
        assert!(err.contains("10 bytes"), "{err}");
    }

    #[test]
    fn evaluate_provenance_verified_when_a_pinned_key_signs_a_matching_manifest() {
        let manifest = manifest_bytes(TAG, &[(ASSET, NEW_BINARY)]);
        let sig = sig_file(&release_key(), &manifest);
        let per_asset = sha256_of(NEW_BINARY);
        let (outcome, digest) = evaluate_provenance(
            &policy_for(&release_key()),
            signed(&manifest, &sig),
            TAG,
            ASSET,
            &per_asset,
        )
        .unwrap();
        assert_eq!(outcome, ProvenanceOutcome::Verified);
        assert_eq!(digest, per_asset);
    }

    #[test]
    fn evaluate_provenance_refuses_the_wrong_key() {
        let manifest = manifest_bytes(TAG, &[(ASSET, NEW_BINARY)]);
        let sig = sig_file(&wrong_key(), &manifest);
        let err = evaluate_provenance(
            &policy_for(&release_key()),
            signed(&manifest, &sig),
            TAG,
            ASSET,
            &sha256_of(NEW_BINARY),
        )
        .unwrap_err();
        assert!(err.contains("does not verify"), "{err}");
        assert!(err.contains("refusing"), "{err}");
    }

    #[test]
    fn evaluate_provenance_refuses_a_manifest_asset_hash_mismatch() {
        // Properly signed manifest, but its entry for the asset is for OTHER bytes
        // than the per-asset .sha256 says -- the two sources disagree, refuse.
        let manifest = manifest_bytes(TAG, &[(ASSET, b"what the release was supposed to be")]);
        let sig = sig_file(&release_key(), &manifest);
        let err = evaluate_provenance(
            &policy_for(&release_key()),
            signed(&manifest, &sig),
            TAG,
            ASSET,
            &sha256_of(NEW_BINARY),
        )
        .unwrap_err();
        assert!(err.contains("disagrees with the signed"), "{err}");
        assert!(err.contains("refusing"), "{err}");
    }

    #[test]
    fn evaluate_provenance_with_a_pinned_key_requires_manifest_signature_tag_and_entry() {
        let policy = policy_for(&release_key());
        let per_asset = sha256_of(NEW_BINARY);

        // No manifest at all.
        let err = evaluate_provenance(&policy, None, TAG, ASSET, &per_asset).unwrap_err();
        assert!(err.contains("publishes no release-manifest.json"), "{err}");
        assert!(err.contains(SKIP_VERIFY_ENV), "the error must say how to override: {err}");

        // Manifest but no signature.
        let manifest = manifest_bytes(TAG, &[(ASSET, NEW_BINARY)]);
        let err = evaluate_provenance(&policy, unsigned(&manifest), TAG, ASSET, &per_asset).unwrap_err();
        assert!(err.contains("without release-manifest.sig"), "{err}");

        // Signed, but for another release (a replayed older manifest).
        let old = manifest_bytes("v9.9.8", &[(ASSET, NEW_BINARY)]);
        let sig = sig_file(&release_key(), &old);
        let err = evaluate_provenance(&policy, signed(&old, &sig), TAG, ASSET, &per_asset).unwrap_err();
        assert!(err.contains("is for tag v9.9.8"), "{err}");

        // Signed, right tag, but no entry for this platform's asset.
        let partial = manifest_bytes(TAG, &[(OTHER_ASSET, b"supervisor")]);
        let sig = sig_file(&release_key(), &partial);
        let err = evaluate_provenance(&policy, signed(&partial, &sig), TAG, ASSET, &per_asset).unwrap_err();
        assert!(err.contains("no entry for"), "{err}");
    }

    #[test]
    fn evaluate_provenance_without_a_pinned_key_proceeds_on_the_per_asset_check() {
        let per_asset = sha256_of(NEW_BINARY);
        let none = ProvenancePolicy::none();

        // No manifest published: the pre-#184 world.
        let (outcome, digest) = evaluate_provenance(&none, None, TAG, ASSET, &per_asset).unwrap();
        assert_eq!(outcome, ProvenanceOutcome::NotProvided);
        assert_eq!(digest, per_asset);

        // A signed manifest is published, but nothing to verify it against: the
        // per-asset digest stays authoritative and the outcome says so (the
        // "unverified: no release key pinned" note goes to stderr).
        let manifest = manifest_bytes(TAG, &[(ASSET, NEW_BINARY)]);
        let sig = sig_file(&release_key(), &manifest);
        let (outcome, digest) = evaluate_provenance(&none, signed(&manifest, &sig), TAG, ASSET, &per_asset).unwrap();
        assert_eq!(outcome, ProvenanceOutcome::UnverifiedNoKey);
        assert_eq!(digest, per_asset);

        // Even a manifest that would NOT verify, or that disagrees with the
        // per-asset file, changes nothing without a key: it is not consulted.
        let bogus = manifest_bytes(TAG, &[(ASSET, b"something else")]);
        let bad_sig = sig_file(&wrong_key(), &bogus);
        let (outcome, digest) = evaluate_provenance(&none, signed(&bogus, &bad_sig), TAG, ASSET, &per_asset).unwrap();
        assert_eq!(outcome, ProvenanceOutcome::UnverifiedNoKey);
        assert_eq!(digest, per_asset);
    }

    #[test]
    fn provenance_policy_resolves_pinned_constants_and_the_env_override() {
        // The shipped constant carries the production key since 2026-09-07 (#184): it
        // must parse as a valid ed25519 point and count as pinned, so every release
        // from here on is verified against the manifest.
        let shipped = ProvenancePolicy::from_lookup(RELEASE_SIGNING_PUBKEYS, lookup(&[])).unwrap();
        assert!(shipped.has_pinned_key());
        assert_eq!(shipped.keys.len(), 1);
        // An empty slice plus a blank env override is the only way to get "no key".
        assert!(!ProvenancePolicy::from_lookup(&[], lookup(&[(RELEASE_PUBKEY_ENV, "  ")])).unwrap().has_pinned_key());

        // Two compiled-in slots.
        let a = pubkey_hex(&release_key());
        let b = pubkey_hex(&wrong_key());
        let both = ProvenancePolicy::from_lookup(&[a.as_str(), b.as_str()], lookup(&[])).unwrap();
        assert_eq!(both.keys.len(), 2);
        assert!(both.keys.contains(&release_key().verifying_key()));
        assert!(both.keys.contains(&wrong_key().verifying_key()));

        // The env override REPLACES the constants (a private build's own key).
        let padded = format!(" {b} \n");
        let env_only =
            ProvenancePolicy::from_lookup(&[a.as_str()], lookup(&[(RELEASE_PUBKEY_ENV, padded.as_str())])).unwrap();
        assert_eq!(env_only.keys, vec![wrong_key().verifying_key()]);

        // A malformed key -- compiled-in or from the env -- is an error, never
        // a silent downgrade to "no key".
        let err = ProvenancePolicy::from_lookup(&["abc"], lookup(&[])).unwrap_err();
        assert!(err.contains("RELEASE_SIGNING_PUBKEYS"), "{err}");
        assert!(err.contains("64 hex chars"), "{err}");
        let err = ProvenancePolicy::from_lookup(&[], lookup(&[(RELEASE_PUBKEY_ENV, "zz")])).unwrap_err();
        assert!(err.contains(RELEASE_PUBKEY_ENV), "{err}");
        // 64 hex chars that are not a valid curve point: y = 2 has no square
        // root for x on ed25519 (checked with a Legendre-symbol computation),
        // so decompression must fail.
        let off_curve = format!("02{}", "00".repeat(31));
        let err = ProvenancePolicy::from_lookup(&[], lookup(&[(RELEASE_PUBKEY_ENV, off_curve.as_str())])).unwrap_err();
        assert!(err.contains("not a valid ed25519 key"), "{err}");
    }

    #[test]
    fn env_override_key_verifies_a_manifest_end_to_end_in_memory() {
        // The operator of a private build pins their own key via the env var and
        // signs their own manifest with it.
        let private_key_hex = pubkey_hex(&wrong_key());
        let policy =
            ProvenancePolicy::from_lookup(&[], lookup(&[(RELEASE_PUBKEY_ENV, private_key_hex.as_str())])).unwrap();
        let manifest = manifest_bytes(TAG, &[(ASSET, NEW_BINARY)]);
        let sig = sig_file(&wrong_key(), &manifest);
        let (outcome, _) =
            evaluate_provenance(&policy, signed(&manifest, &sig), TAG, ASSET, &sha256_of(NEW_BINARY)).unwrap();
        assert_eq!(outcome, ProvenanceOutcome::Verified);
    }

    #[tokio::test]
    async fn fetch_release_manifest_distinguishes_absent_unsigned_and_signed() {
        let client = http_client("0.0.1").unwrap();
        let manifest = manifest_bytes(TAG, &[(ASSET, NEW_BINARY)]);
        let sig = sig_file(&release_key(), &manifest);

        // Release predates manifests: 404 -> None.
        let base = spawn_mock_release(vec![], false).await;
        assert_eq!(fetch_release_manifest(&client, &base).await.unwrap(), None);

        // Manifest, no signature (pipeline ran without the secret).
        let base = spawn_mock_release(vec![(RELEASE_MANIFEST_NAME.to_string(), manifest.clone())], false).await;
        assert_eq!(fetch_release_manifest(&client, &base).await.unwrap(), Some((manifest.clone(), None)));

        // Both, byte-exact.
        let base = spawn_mock_release(
            vec![
                (RELEASE_MANIFEST_NAME.to_string(), manifest.clone()),
                (RELEASE_MANIFEST_SIG_NAME.to_string(), sig.clone()),
            ],
            false,
        )
        .await;
        assert_eq!(fetch_release_manifest(&client, &base).await.unwrap(), Some((manifest, Some(sig))));
    }

    #[tokio::test]
    async fn perform_update_into_verifies_a_signed_manifest_end_to_end() {
        let base = spawn_mock_release(signed_release(&release_key(), NEW_BINARY), false).await;
        let (_dir, exe) = fake_install();

        let (installed, outcome) = update_with_key(&exe, &base, ChecksumPolicy::Require, &release_key()).await.unwrap();

        assert_eq!(installed, exe);
        assert_eq!(outcome, ProvenanceOutcome::Verified);
        assert_eq!(std::fs::read(&exe).unwrap(), NEW_BINARY);
    }

    #[tokio::test]
    async fn perform_update_into_refuses_a_manifest_signed_by_the_wrong_key_end_to_end() {
        // The asset and its .sha256 are perfectly consistent; only the manifest's
        // signer is wrong. With a key pinned that alone must refuse the install.
        let base = spawn_mock_release(signed_release(&wrong_key(), NEW_BINARY), false).await;
        let (dir, exe) = fake_install();

        let err = update_with_key(&exe, &base, ChecksumPolicy::Require, &release_key()).await.unwrap_err();

        assert!(err.contains("does not verify"), "{err}");
        assert_untouched(dir.path(), &exe);
    }

    #[tokio::test]
    async fn perform_update_into_refuses_when_a_key_is_pinned_but_the_release_has_no_manifest() {
        let base = spawn_mock_release(
            vec![
                (ASSET.to_string(), NEW_BINARY.to_vec()),
                (format!("{ASSET}.sha256"), checksum_file_for(NEW_BINARY, ASSET)),
            ],
            false,
        )
        .await;
        let (dir, exe) = fake_install();

        let err = update_with_key(&exe, &base, ChecksumPolicy::Require, &release_key()).await.unwrap_err();

        assert!(err.contains("publishes no release-manifest.json"), "{err}");
        assert_untouched(dir.path(), &exe);
    }

    #[tokio::test]
    async fn perform_update_into_refuses_a_manifest_that_disagrees_with_the_asset_end_to_end() {
        // Signed manifest says the asset should be OTHER bytes; the served asset
        // and its .sha256 agree with each other but not with the manifest.
        let mut files = signed_release(&release_key(), b"what the release was supposed to be");
        for (name, content) in files.iter_mut() {
            if name == ASSET {
                *content = NEW_BINARY.to_vec();
            } else if name == &format!("{ASSET}.sha256") {
                *content = checksum_file_for(NEW_BINARY, ASSET);
            }
        }
        let base = spawn_mock_release(files, false).await;
        let (dir, exe) = fake_install();

        let err = update_with_key(&exe, &base, ChecksumPolicy::Require, &release_key()).await.unwrap_err();

        assert!(err.contains("disagrees with the signed"), "{err}");
        assert_untouched(dir.path(), &exe);
    }

    #[tokio::test]
    async fn perform_update_into_without_a_pinned_key_installs_a_signed_release_as_unverified() {
        // Today's shipped state: the release is signed, the build pins nothing.
        // The per-asset check still gates the install; the outcome records that
        // the manifest went unverified.
        let base = spawn_mock_release(signed_release(&release_key(), NEW_BINARY), false).await;
        let (_dir, exe) = fake_install();

        let (_, outcome) = update_into(&exe, &base, ChecksumPolicy::Require, MAX_UPDATE_BYTES).await.unwrap();

        assert_eq!(outcome, ProvenanceOutcome::UnverifiedNoKey);
        assert_eq!(std::fs::read(&exe).unwrap(), NEW_BINARY);
    }

    #[tokio::test]
    async fn perform_update_into_skip_verify_bypasses_the_manifest_too() {
        // A wrong-key manifest AND a wrong .sha256 -- SKIP_VERIFY installs anyway,
        // loudly, and reports Skipped rather than any flavour of "checked".
        let mut files = signed_release(&wrong_key(), b"something else entirely");
        for (name, content) in files.iter_mut() {
            if name == ASSET {
                *content = NEW_BINARY.to_vec();
            }
        }
        let base = spawn_mock_release(files, false).await;
        let (_dir, exe) = fake_install();

        let (_, outcome) = update_with_key(&exe, &base, ChecksumPolicy::Skip, &release_key()).await.unwrap();

        assert_eq!(outcome, ProvenanceOutcome::Skipped);
        assert_eq!(std::fs::read(&exe).unwrap(), NEW_BINARY);
    }

    // ---- hybrid release manifest (Ed25519 and ML-DSA-65), versions, channels ---------------

    use crate::wrap::release as hybrid_release;
    use crate::wrap::release::SigningKey as HybridSigningKey;

    fn hybrid_key() -> HybridSigningKey {
        HybridSigningKey::from_secret_bytes(&[7u8; 64])
    }

    fn other_hybrid_key() -> HybridSigningKey {
        HybridSigningKey::from_secret_bytes(&[9u8; 64])
    }

    /// The two hybrid files of a release whose manifest lists `listed` under [`ASSET`]'s name,
    /// for version `version`, signed by `key`.
    fn hybrid_files(key: &HybridSigningKey, version: &str, name: &str, listed: &[u8]) -> Vec<(String, Vec<u8>)> {
        let manifest = hybrid_release::ReleaseManifest::build(version, 1_790_000_000, &[(name.to_string(), listed.to_vec()), (OTHER_ASSET.to_string(), b"supervisor".to_vec())]).unwrap();
        let (text, sig) = hybrid_release::sign(&manifest, key).unwrap();
        vec![(HYBRID_MANIFEST_NAME.to_string(), text.into_bytes()), (HYBRID_MANIFEST_SIG_NAME.to_string(), sig.into_bytes())]
    }

    /// A complete release of [`TAG`]: the asset, its checksum, the Ed25519 manifest and the
    /// hybrid manifest, all consistent.
    fn hybrid_signed_release(asset_bytes: &[u8]) -> Vec<(String, Vec<u8>)> {
        let mut files = signed_release(&release_key(), asset_bytes);
        files.extend(hybrid_files(&hybrid_key(), "9.9.9", ASSET, asset_bytes));
        files
    }

    fn replace_file(files: &mut Vec<(String, Vec<u8>)>, name: &str, content: Option<Vec<u8>>) {
        files.retain(|(n, _)| n != name);
        if let Some(content) = content {
            files.push((name.to_string(), content));
        }
    }

    /// [`perform_update_into`] with the Ed25519 key and the hybrid key pinned.
    async fn update_hybrid(exe: &Path, base: &str) -> Result<(PathBuf, ProvenanceOutcome), String> {
        let policy = policy_for(&release_key()).with_hybrid_keys(vec![hybrid_key().public().clone()]);
        perform_update_into(&check_for(ASSET), exe, base, ChecksumPolicy::Require, &policy, MAX_UPDATE_BYTES).await
    }

    fn assert_nothing_installed(dir: &Path, exe: &Path) {
        assert_untouched(dir, exe);
        let names: Vec<_> = std::fs::read_dir(dir).unwrap().map(|e| e.unwrap().file_name()).collect();
        assert_eq!(names.len(), 1, "only the binary itself may be in the directory: {names:?}");
    }

    #[tokio::test]
    async fn hybrid_a_release_signed_by_both_algorithms_installs_and_keeps_the_previous_binary() {
        let base = spawn_mock_release(hybrid_signed_release(NEW_BINARY), false).await;
        let (_dir, exe) = fake_install();
        let (_, outcome) = update_hybrid(&exe, &base).await.unwrap();
        assert_eq!(outcome, ProvenanceOutcome::VerifiedHybrid);
        assert_eq!(std::fs::read(&exe).unwrap(), NEW_BINARY);
        assert_eq!(std::fs::read(swap::previous_path(&exe)).unwrap(), OLD_BINARY, "the replaced binary is the way back");
        assert_eq!(std::fs::read_to_string(swap::previous_version_path(&exe)).unwrap().trim(), "0.0.1");
        let back = swap::rollback(&exe, "9.9.9").unwrap();
        assert_eq!(back.now.as_deref(), Some("0.0.1"));
        assert_eq!(std::fs::read(&exe).unwrap(), OLD_BINARY);
    }

    #[tokio::test]
    async fn hybrid_a_wrong_signature_installs_nothing() {
        // Signed by another hybrid key.
        let mut files = hybrid_signed_release(NEW_BINARY);
        for (name, content) in hybrid_files(&other_hybrid_key(), "9.9.9", ASSET, NEW_BINARY) {
            replace_file(&mut files, &name, Some(content));
        }
        let base = spawn_mock_release(files, false).await;
        let (dir, exe) = fake_install();
        let err = update_hybrid(&exe, &base).await.unwrap_err();
        assert!(err.contains("not by a trusted release key"), "{err}");
        assert_nothing_installed(dir.path(), &exe);

        // One half broken at a time: a bit in the Ed25519 signature, then one in the ML-DSA-65
        // signature. Each alone must refuse -- a hybrid signature holds only as a whole.
        let good = hybrid_signed_release(NEW_BINARY);
        let sig = good.iter().find(|(n, _)| n == HYBRID_MANIFEST_SIG_NAME).unwrap().1.clone();
        let raw = crate::wrap::release::unhex(std::str::from_utf8(&sig).unwrap().trim()).unwrap();
        for (half, index) in [("Ed25519", 5usize), ("ML-DSA-65", 200)] {
            let mut broken = raw.clone();
            broken[index] ^= 1;
            let mut files = good.clone();
            replace_file(&mut files, HYBRID_MANIFEST_SIG_NAME, Some(format!("{}\n", hex_encode(&broken)).into_bytes()));
            let base = spawn_mock_release(files, false).await;
            let (dir, exe) = fake_install();
            let err = update_hybrid(&exe, &base).await.unwrap_err();
            assert!(err.contains("not by a trusted release key"), "{half} half broken: {err}");
            assert_nothing_installed(dir.path(), &exe);
        }

        // The signature of another manifest (another version) under the right key.
        let mut files = good.clone();
        let other = hybrid_files(&hybrid_key(), "9.9.8", ASSET, NEW_BINARY);
        replace_file(&mut files, HYBRID_MANIFEST_SIG_NAME, Some(other[1].1.clone()));
        let base = spawn_mock_release(files, false).await;
        let (dir, exe) = fake_install();
        assert!(update_hybrid(&exe, &base).await.is_err());
        assert_nothing_installed(dir.path(), &exe);
    }

    #[tokio::test]
    async fn hybrid_a_release_without_the_hybrid_manifest_or_for_another_version_installs_nothing() {
        // Everything else in order (checksum, Ed25519 manifest), but no hybrid manifest.
        let base = spawn_mock_release(signed_release(&release_key(), NEW_BINARY), false).await;
        let (dir, exe) = fake_install();
        let err = update_hybrid(&exe, &base).await.unwrap_err();
        assert!(err.contains("publishes no release-manifest.hybrid"), "{err}");
        assert_nothing_installed(dir.path(), &exe);

        // The manifest without its signature.
        let mut files = hybrid_signed_release(NEW_BINARY);
        replace_file(&mut files, HYBRID_MANIFEST_SIG_NAME, None);
        let base = spawn_mock_release(files, false).await;
        let (dir, exe) = fake_install();
        assert!(update_hybrid(&exe, &base).await.unwrap_err().contains("publishes no release-manifest.hybrid"));
        assert_nothing_installed(dir.path(), &exe);

        // A correctly signed manifest of another version, served for this one (a replay).
        let mut files = signed_release(&release_key(), NEW_BINARY);
        files.extend(hybrid_files(&hybrid_key(), "9.9.8", ASSET, NEW_BINARY));
        let base = spawn_mock_release(files, false).await;
        let (dir, exe) = fake_install();
        let err = update_hybrid(&exe, &base).await.unwrap_err();
        assert!(err.contains("is for version 9.9.8"), "{err}");
        assert_nothing_installed(dir.path(), &exe);
    }

    #[tokio::test]
    async fn hybrid_a_wrong_digest_installs_nothing() {
        // The hybrid manifest lists other bytes than the ones served; checksum file and
        // Ed25519 manifest agree with the served bytes.
        let mut files = signed_release(&release_key(), NEW_BINARY);
        files.extend(hybrid_files(&hybrid_key(), "9.9.9", ASSET, b"the binary that was signed"));
        let base = spawn_mock_release(files, false).await;
        let (dir, exe) = fake_install();
        let err = update_hybrid(&exe, &base).await.unwrap_err();
        assert!(err.contains("disagrees with the signed release-manifest.hybrid"), "{err}");
        assert_nothing_installed(dir.path(), &exe);

        // Every signed statement names NEW_BINARY; other bytes of the same length are served.
        let mut files = hybrid_signed_release(NEW_BINARY);
        let mut tampered = NEW_BINARY.to_vec();
        tampered[0] ^= 1;
        replace_file(&mut files, ASSET, Some(tampered));
        let base = spawn_mock_release(files, false).await;
        let (dir, exe) = fake_install();
        let err = update_hybrid(&exe, &base).await.unwrap_err();
        assert!(err.contains("SHA-256 mismatch"), "{err}");
        assert_nothing_installed(dir.path(), &exe);
    }

    #[tokio::test]
    async fn hybrid_the_asset_of_another_platform_is_not_installed() {
        // The manifest is genuine but lists this release for another platform only.
        let mut files = signed_release(&release_key(), NEW_BINARY);
        files.extend(hybrid_files(&hybrid_key(), "9.9.9", "ct-agent-darwin-aarch64", NEW_BINARY));
        let base = spawn_mock_release(files, false).await;
        let (dir, exe) = fake_install();
        let err = update_hybrid(&exe, &base).await.unwrap_err();
        assert!(err.contains(&format!("no entry for {ASSET}")), "{err}");
        assert_nothing_installed(dir.path(), &exe);
    }

    /// A release server whose asset download breaks off: `announce` is the Content-Length it
    /// claims (None: chunked), `sent` the bytes it sends before it closes the connection.
    async fn spawn_breaking_release(files: Vec<(String, Vec<u8>)>, sent: usize, announce: bool) -> String {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let files: HashMap<String, Vec<u8>> = files.into_iter().collect();
        tokio::spawn(async move {
            loop {
                let (mut conn, _) = listener.accept().await.unwrap();
                let files = files.clone();
                tokio::spawn(async move {
                    let mut request = Vec::new();
                    let mut buf = [0u8; 1024];
                    while !request.windows(4).any(|w| w == b"\r\n\r\n") {
                        match conn.read(&mut buf).await {
                            Ok(n) if n > 0 => request.extend_from_slice(&buf[..n]),
                            _ => return,
                        }
                    }
                    let line = String::from_utf8_lossy(&request);
                    let name = line.split_whitespace().nth(1).unwrap_or("/").trim_start_matches('/').to_string();
                    let Some(content) = files.get(&name) else {
                        let _ = conn.write_all(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n").await;
                        return;
                    };
                    if name == ASSET {
                        let head = if announce {
                            format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", content.len())
                        } else {
                            "HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n".to_string()
                        };
                        let _ = conn.write_all(head.as_bytes()).await;
                        let _ = conn.write_all(&content[..sent]).await;
                    } else {
                        let head = format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", content.len());
                        let _ = conn.write_all(head.as_bytes()).await;
                        let _ = conn.write_all(content).await;
                    }
                    let _ = conn.shutdown().await;
                });
            }
        });
        format!("http://{addr}")
    }

    #[tokio::test]
    async fn hybrid_an_interrupted_download_installs_nothing() {
        let big: Vec<u8> = (0..200_000u32).map(|i| (i % 251) as u8).collect();
        // The server announces the whole length and closes after half of it.
        let base = spawn_breaking_release(hybrid_signed_release(&big), big.len() / 2, true).await;
        let (dir, exe) = fake_install();
        let err = update_hybrid(&exe, &base).await.unwrap_err();
        assert!(err.contains("reading body"), "{err}");
        assert_nothing_installed(dir.path(), &exe);

        // No length announced: the body simply ends early. Only the signed size and digest can
        // tell that from a complete download.
        let base = spawn_breaking_release(hybrid_signed_release(&big), big.len() / 2, false).await;
        let (dir, exe) = fake_install();
        let err = update_hybrid(&exe, &base).await.unwrap_err();
        assert!(err.contains("100000 bytes arrived") && err.contains("lists 200000"), "{err}");
        assert_nothing_installed(dir.path(), &exe);

        // The same server, not breaking off, installs: the refusals above are the interruption.
        let base = spawn_breaking_release(hybrid_signed_release(&big), big.len(), false).await;
        let (_dir, exe) = fake_install();
        assert_eq!(update_hybrid(&exe, &base).await.unwrap().1, ProvenanceOutcome::VerifiedHybrid);
        assert_eq!(std::fs::read(&exe).unwrap(), big);
    }

    #[test]
    fn the_pinned_hybrid_keys_parse_and_the_env_override_replaces_them() {
        // What is compiled in must be well-formed: a broken pin would refuse every update.
        let pinned = parse_hybrid_pubkeys(RELEASE_HYBRID_PUBKEYS).unwrap();
        assert!(pinned.len() <= 2, "two keys only during a rotation");
        let hex = hex_encode(&hybrid_key().public().encode());
        let text = format!("# a comment\n\n{hex}\n");
        assert_eq!(parse_hybrid_pubkeys(&text).unwrap().len(), 1);
        assert!(parse_hybrid_pubkeys("abcd\n").is_err(), "a malformed pin is an error, not \"no key\"");
        let other = hex_encode(&other_hybrid_key().public().encode());
        let keys = ProvenancePolicy::hybrid_from_lookup(&text, lookup(&[(RELEASE_HYBRID_PUBKEY_ENV, &other)])).unwrap();
        assert_eq!(keys.len(), 1);
        assert_eq!(keys[0].encode(), other_hybrid_key().public().encode());
        assert!(ProvenancePolicy::hybrid_from_lookup(&text, lookup(&[(RELEASE_HYBRID_PUBKEY_ENV, "zz")])).is_err());
        assert_eq!(ProvenancePolicy::hybrid_from_lookup(&text, lookup(&[(RELEASE_HYBRID_PUBKEY_ENV, " ")])).unwrap().len(), 1);
    }

    #[test]
    fn a_running_candidate_compares_as_a_version() {
        // The latest release is older than the running candidate: nothing to install.
        assert!(!version_is_newer("0.9.0-ctwrap.rc.1", "v0.8.1"));
        // The release that follows the candidates is newer than each of them.
        assert!(version_is_newer("0.9.0-ctwrap.rc.1", "v0.9.0"));
        assert!(version_is_newer("0.9.0-ctwrap.rc.1", "v0.9.1"));
        // A candidate is never what the check against the latest release installs.
        assert!(!version_is_newer("0.8.1", "v0.9.0-ctwrap.rc.1"));
    }

    fn strings(args: &[&str]) -> Vec<String> {
        args.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn update_arguments() {
        assert_eq!(parse_update_args(&[]).unwrap(), (UpdateRequest::Latest, false));
        assert_eq!(parse_update_args(&strings(&["--check"])).unwrap(), (UpdateRequest::Latest, true));
        assert_eq!(
            parse_update_args(&strings(&["--version", "0.9.0-ctwrap.rc.1"])).unwrap(),
            (UpdateRequest::Version("v0.9.0-ctwrap.rc.1".to_string()), false)
        );
        assert_eq!(
            parse_update_args(&strings(&["--version=v0.8.1", "--check"])).unwrap(),
            (UpdateRequest::Version("v0.8.1".to_string()), true)
        );
        assert_eq!(parse_update_args(&strings(&["--channel", "ct-wrap"])).unwrap(), (UpdateRequest::Channel(Channel::CtWrap), false));
        assert_eq!(parse_update_args(&strings(&["--channel=stable"])).unwrap(), (UpdateRequest::Channel(Channel::Stable), false));
        assert_eq!(parse_update_args(&strings(&["--rollback"])).unwrap(), (UpdateRequest::Rollback, false));
        assert_eq!(
            parse_update_args(&strings(&["--reinstall", "--version", "0.9.0"])).unwrap(),
            (UpdateRequest::Reinstall("v0.9.0".to_string()), false)
        );
        assert_eq!(parse_update_args(&strings(&["--rollback", "--help"])).unwrap().0, UpdateRequest::Help);
        for bad in [
            &["--version"][..],
            &["--version", "latest"],
            &["--version", "v0.9.0/../x"],
            &["--channel", "nightly"],
            &["--channel"],
            &["--version", "0.9.0", "--rollback"],
            &["--channel", "stable", "--version", "0.9.0"],
            &["--rollback", "--check"],
            &["--reinstall"],
            &["--channel", "ct-wrap", "--reinstall"],
            &["--rollback", "--reinstall"],
            &["--force"],
            &["0.9.0"],
        ] {
            assert!(parse_update_args(&strings(bad)).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn a_channel_picks_its_newest_release() {
        let listing = r#"[
            {"tag_name":"v0.9.0-ctwrap.rc.2","draft":false,"prerelease":true},
            {"tag_name":"v0.9.0-ctwrap.rc.10","draft":true,"prerelease":true},
            {"tag_name":"v0.9.0-ctwrap.rc.1","draft":false,"prerelease":true},
            {"tag_name":"v0.9.0-other.1","draft":false,"prerelease":true},
            {"tag_name":"v0.8.1","draft":false,"prerelease":false},
            {"tag_name":"v0.7.39-rc.2","draft":false,"prerelease":true},
            {"tag_name":"nightly","draft":false,"prerelease":true},
            {"tag_name":"v0.8.0"}
        ]"#;
        assert_eq!(newest_in_channel(listing, Channel::CtWrap).unwrap().as_deref(), Some("v0.9.0-ctwrap.rc.2"), "drafts and other lines do not count");
        assert_eq!(newest_in_channel(listing, Channel::Stable).unwrap().as_deref(), Some("v0.8.1"));
        // Once the release is out, the channel moves on to it.
        let later = listing.replacen("[", r#"[{"tag_name":"v0.9.0","draft":false},"#, 1);
        assert_eq!(newest_in_channel(&later, Channel::CtWrap).unwrap().as_deref(), Some("v0.9.0"));
        assert_eq!(newest_in_channel("[]", Channel::CtWrap).unwrap(), None);
        assert!(newest_in_channel(r#"{"message":"rate limited"}"#, Channel::CtWrap).is_err());
    }

    // ---- #1181: token, retry with backoff, fallback to the release page ----

    /// One scripted answer of the mock API.
    #[derive(Clone)]
    enum Answer {
        /// Status, extra headers, body.
        Status(u16, Vec<(&'static str, String)>, String),
        /// Hold the request longer than the client waits.
        Hang(Duration),
    }

    #[derive(Default)]
    struct ScriptedApi {
        /// Per path: the answers in order; the last one repeats.
        scripts: std::sync::Mutex<HashMap<String, std::collections::VecDeque<Answer>>>,
        hits: std::sync::Mutex<HashMap<String, usize>>,
        auth: std::sync::Mutex<Vec<String>>,
    }

    impl ScriptedApi {
        fn hits(&self, path: &str) -> usize {
            self.hits.lock().unwrap().get(path).copied().unwrap_or(0)
        }
    }

    async fn serve_scripted(AxState(s): AxState<Arc<ScriptedApi>>, req: axum::extract::Request) -> axum::response::Response {
        let path = req.uri().path().to_string();
        if let Some(a) = req.headers().get("authorization") {
            s.auth.lock().unwrap().push(a.to_str().unwrap().to_string());
        }
        *s.hits.lock().unwrap().entry(path.clone()).or_default() += 1;
        let answer = {
            let mut scripts = s.scripts.lock().unwrap();
            match scripts.get_mut(&path) {
                Some(q) if q.len() > 1 => q.pop_front(),
                Some(q) => q.front().cloned(),
                None => None,
            }
        };
        match answer {
            Some(Answer::Status(code, headers, body)) => {
                let mut resp = (StatusCode::from_u16(code).unwrap(), body).into_response();
                for (k, v) in headers {
                    resp.headers_mut().insert(k, v.parse().unwrap());
                }
                resp
            }
            Some(Answer::Hang(d)) => {
                tokio::time::sleep(d).await;
                StatusCode::OK.into_response()
            }
            None => StatusCode::NOT_FOUND.into_response(),
        }
    }

    async fn spawn_scripted(scripts: Vec<(&str, Vec<Answer>)>) -> (String, Arc<ScriptedApi>) {
        let state = Arc::new(ScriptedApi::default());
        *state.scripts.lock().unwrap() = scripts.into_iter().map(|(p, a)| (p.to_string(), a.into_iter().collect())).collect();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let app = Router::new().fallback(serve_scripted).with_state(state.clone());
        tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });
        (format!("http://{addr}"), state)
    }

    const FAST: RetryPolicy = RetryPolicy { attempts: 4, base: Duration::from_millis(1), max: Duration::from_millis(5) };

    fn rate_limited_403() -> Answer {
        Answer::Status(
            403,
            vec![("x-ratelimit-remaining", "0".into())],
            r#"{"message":"API rate limit exceeded for 192.0.2.1."}"#.into(),
        )
    }

    fn latest_ok(tag: &str) -> Answer {
        Answer::Status(200, vec![], format!(r#"{{"tag_name":"{tag}"}}"#))
    }

    fn client() -> reqwest::Client {
        http_client("0.0.0-test").unwrap()
    }

    #[tokio::test]
    async fn a_rate_limited_403_and_a_503_are_retried_until_the_check_succeeds() {
        let (base, api) =
            spawn_scripted(vec![("/releases/latest", vec![rate_limited_403(), Answer::Status(503, vec![], String::new()), latest_ok("v9.9.9")])])
                .await;
        let tag = latest_tag(&client(), &format!("{base}/releases"), None, None, &FAST).await.unwrap();
        assert_eq!(tag, "v9.9.9");
        assert_eq!(api.hits("/releases/latest"), 3, "403 rate limit, 503, then success");
    }

    #[tokio::test]
    async fn a_429_and_a_retry_after_403_count_as_rate_limits() {
        let (base, api) = spawn_scripted(vec![(
            "/releases/latest",
            vec![
                Answer::Status(429, vec![], String::new()),
                Answer::Status(403, vec![("retry-after", "0".into())], String::new()),
                Answer::Status(403, vec![], "You have exceeded a secondary rate limit".into()),
                latest_ok("v9.9.9"),
            ],
        )])
        .await;
        assert_eq!(latest_tag(&client(), &format!("{base}/releases"), None, None, &FAST).await.unwrap(), "v9.9.9");
        assert_eq!(api.hits("/releases/latest"), 4);
    }

    #[tokio::test]
    async fn a_404_and_a_plain_403_are_not_retried() {
        let (base, api) = spawn_scripted(vec![
            ("/a/latest", vec![Answer::Status(404, vec![], String::new()), latest_ok("v9.9.9")]),
            ("/b/latest", vec![Answer::Status(403, vec![], r#"{"message":"Resource not accessible"}"#.into()), latest_ok("v9.9.9")]),
        ])
        .await;
        let page = format!("{base}/page");
        let e = latest_tag(&client(), &format!("{base}/a"), Some(&page), None, &FAST).await.unwrap_err();
        assert!(e.contains("404") && e.contains("not found"), "{e}");
        assert_eq!(api.hits("/a/latest"), 1, "a 404 is an answer, not a hiccup");
        let e = latest_tag(&client(), &format!("{base}/b"), Some(&page), None, &FAST).await.unwrap_err();
        assert!(e.contains("403") && e.contains("refused") && !e.contains("rate limited"), "{e}");
        assert_eq!(api.hits("/b/latest"), 1);
        assert_eq!(api.hits("/page/latest"), 0, "neither falls back to the page");
    }

    #[tokio::test]
    async fn retries_are_bounded_and_the_last_cause_is_named() {
        let (base, api) = spawn_scripted(vec![("/releases/latest", vec![Answer::Status(503, vec![], String::new())])]).await;
        let policy = RetryPolicy { attempts: 3, ..FAST };
        let e = latest_tag(&client(), &format!("{base}/releases"), None, None, &policy).await.unwrap_err();
        assert_eq!(api.hits("/releases/latest"), 3);
        assert!(e.contains("503") && e.contains("server error") && e.contains("gave up after 3 attempts"), "{e}");
    }

    #[tokio::test]
    async fn a_timeout_is_retried() {
        let (base, api) = spawn_scripted(vec![("/releases/latest", vec![Answer::Hang(Duration::from_secs(5)), latest_ok("v9.9.9")])]).await;
        let client = reqwest::Client::builder().timeout(Duration::from_millis(300)).build().unwrap();
        assert_eq!(latest_tag(&client, &format!("{base}/releases"), None, None, &FAST).await.unwrap(), "v9.9.9");
        assert_eq!(api.hits("/releases/latest"), 2);
    }

    #[tokio::test]
    async fn a_rate_limited_api_falls_back_to_the_redirect_of_the_release_page() {
        let (base, api) = spawn_scripted(vec![
            ("/api/latest", vec![rate_limited_403()]),
            ("/page/latest", vec![Answer::Status(302, vec![("location", "/page/tag/v9.9.9".into())], String::new())]),
            ("/page/tag/v9.9.9", vec![Answer::Status(200, vec![], "<html>".into())]),
        ])
        .await;
        let page = format!("{base}/page");
        let tag = latest_tag(&client(), &format!("{base}/api"), Some(&page), None, &FAST).await.unwrap();
        assert_eq!(tag, "v9.9.9");
        assert_eq!(api.hits("/api/latest"), FAST.attempts as usize, "the API is tried to the bound first");
        assert_eq!(api.hits("/page/latest"), 1);
    }

    #[tokio::test]
    async fn the_page_fallback_refuses_a_redirect_that_is_no_version_tag() {
        let (base, _api) = spawn_scripted(vec![
            ("/api/latest", vec![Answer::Status(502, vec![], String::new())]),
            ("/page/latest", vec![Answer::Status(302, vec![("location", "/page/tag/..%2Fevil".into())], String::new())]),
            ("/page/tag/..%2Fevil", vec![Answer::Status(200, vec![], String::new())]),
            ("/none/latest", vec![Answer::Status(302, vec![("location", "/none".into())], String::new())]),
            ("/none", vec![Answer::Status(200, vec![], String::new())]),
        ])
        .await;
        let api = format!("{base}/api");
        let e = latest_tag(&client(), &api, Some(&format!("{base}/page")), None, &FAST).await.unwrap_err();
        assert!(e.contains("502") && e.contains("fallback") && e.contains("not a vMAJOR"), "{e}");
        let e = latest_tag(&client(), &api, Some(&format!("{base}/none")), None, &FAST).await.unwrap_err();
        assert!(e.contains("did not redirect to a release tag"), "{e}");
    }

    #[tokio::test]
    async fn a_token_is_sent_as_a_bearer_header_and_never_appears_in_a_message() {
        const TOKEN: &str = "ghp_test_secret_value_1181";
        let (base, api) = spawn_scripted(vec![
            ("/ok/latest", vec![rate_limited_403(), latest_ok("v9.9.9")]),
            ("/bad/latest", vec![rate_limited_403()]),
        ])
        .await;
        let tag = latest_tag(&client(), &format!("{base}/ok"), None, Some(TOKEN), &FAST).await.unwrap();
        assert_eq!(tag, "v9.9.9");
        assert_eq!(*api.auth.lock().unwrap(), vec![format!("Bearer {TOKEN}"); 2], "every attempt carries the token");
        let e = latest_tag(&client(), &format!("{base}/bad"), None, Some(TOKEN), &FAST).await.unwrap_err();
        assert!(e.contains("rate limited") && e.contains(GITHUB_TOKEN_ENV), "{e}");
        assert!(!e.contains(TOKEN), "the token leaked into the message: {e}");
        let e = api_get_with(&client(), &format!("{base}/bad/latest"), Some("bad\ntoken"), &FAST).await.unwrap_err();
        assert!(!e.message.contains("bad\ntoken") && !e.transient, "{}", e.message);
    }

    #[test]
    fn the_token_comes_from_the_environment_and_goes_only_to_the_github_api() {
        assert_eq!(github_token_from(lookup(&[])), None);
        assert_eq!(github_token_from(lookup(&[(GITHUB_TOKEN_ENV, "  ")])), None, "blank is unset");
        assert_eq!(github_token_from(lookup(&[(GITHUB_TOKEN_ENV, " t0k ")])).as_deref(), Some("t0k"));
        assert_eq!(token_for_url(&format!("{RELEASES_API}/latest"), Some("t")), Some("t"));
        assert_eq!(token_for_url("https://mirror.example/releases/latest", Some("t")), None, "never to a mirror");
        assert_eq!(token_for_url("http://api.github.com/repos/x/releases", Some("t")), None, "never in clear");
        assert_eq!(token_for_url("https://api.github.com.evil.example/x", Some("t")), None, "never to a look-alike host");
        assert_eq!(token_for_url(&format!("{RELEASE_PAGE_ROOT}/latest"), Some("t")), None, "not to the page");
    }

    #[test]
    fn the_retry_delay_grows_is_jittered_and_stays_bounded() {
        let p = RetryPolicy { attempts: 10, base: Duration::from_secs(2), max: Duration::from_secs(30) };
        assert_eq!(p.delay(0, None, 1.0), Duration::from_secs(2));
        assert_eq!(p.delay(0, None, 0.0), Duration::from_secs(1), "equal jitter: never below half");
        assert_eq!(p.delay(2, None, 1.0), Duration::from_secs(8));
        assert_eq!(p.delay(9, None, 1.0), Duration::from_secs(30), "capped at max");
        assert_eq!(p.delay(40, None, 1.0), Duration::from_secs(30), "no overflow on a huge retry count");
        assert_eq!(p.delay(0, Some(Duration::from_secs(10)), 0.0), Duration::from_secs(10), "Retry-After lengthens");
        assert_eq!(p.delay(0, Some(Duration::from_secs(3600)), 0.0), Duration::from_secs(30), "but never beyond max");
        let d = RetryPolicy::DEFAULT;
        let worst: Duration = (0..d.attempts - 1).map(|r| d.delay(r, None, 1.0)).sum();
        assert!(worst <= Duration::from_secs(30), "the default gives up within half a minute of waiting: {worst:?}");
    }
}
