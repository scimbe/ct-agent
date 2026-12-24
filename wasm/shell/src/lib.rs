//! Delivery of the ct-wrap browser shell by the provider agent (`expose --web`).
//!
//! The provider agent terminates TLS for the application's hostname and is the far end of the
//! tunnel. It also delivers the code that runs the near end: the shell page, the SDK, the wasm
//! module and the service worker. That makes the provider -- not the edge operator -- the one
//! party that can change the client, which is the trust model of the browser path.
//!
//! This crate is that delivery as a function: [`Delivery::respond`] maps a request (method, path,
//! and what the provider knows of it) to a complete response or to one of the four calls only the
//! agent can answer ([`ProviderCall`]). It owns no socket. The agent strand integrates it like this:
//!
//! ```text
//! let place = keyhost::place_of(&names, host)?;   // which of the two names was asked: the application or the key origin
//! match delivery.respond(&place, &Req { method, path, navigation, if_none_match }) {
//!     Outcome::Response(r)                  => write r.status, r.headers, r.body
//!     Outcome::Provider(ProviderCall::Socket)  => WebSocket upgrade (Origin: the key origin), then e2e_respond + forward accept
//!     Outcome::Provider(ProviderCall::Channel) => 200, body = descriptor.encode()
//!     Outcome::Provider(ProviderCall::Invitation { seed_commit }) => 200, body = signed invitation
//!     Outcome::Provider(ProviderCall::Redeem)  => POST body = RedeemRequest; 200, body = grant v2
//! }
//! ```
//!
//! and adds [`provider_headers`] to its own four answers.
//!
//! ## Two origins
//!
//! One listener serves two names (docs/wrap-key-origin.md). The application's host delivers the page,
//! the service worker and the relay script, and holds no keys. The key origin -- a sibling host,
//! first label plus `-keys` -- delivers the page that talks for them (`k.html`, `k.js`) and the
//! service worker that holds them (`ke.js`, with the wasm module and its glue) and answers the four
//! provider calls; it is framed, hidden, by the application's pages and by nothing else (`frame-ancestors`). The Host header decides ([`keyhost::place_of`]).
//!
//! ## What is checked when
//!
//! [`Bundle::load`] reads `manifest.json` and every file it names and compares each file's
//! SHA-256 with the manifest; with [`Trust::Signed`] it first verifies the hybrid signature
//! (`manifest.sig`) over the manifest bytes with the pinned key. A bundle that fails is not
//! served: there is no partial mode. The browser repeats the check from the other end -- the
//! pages name their scripts with SRI, the scripts name the wasm module and the worker by hash --
//! and the key origin checks the signed manifest against the files it was delivered, at
//! enrolment and at every start with a member. These checks find a stale or damaged delivery; they do
//! not constrain the party that delivers the key origin (the browser fetches a worker's script with
//! requests of its own, which that party can answer differently from the checks' fetches).
//!
//! ## Kill switch
//!
//! [`Settings::kill`] turns every answer into "leave": the control document tells a running
//! worker to unregister, the worker script is replaced by one that does only that (for a worker
//! too broken to ask), every response of the key origin except the control document carries
//! `Clear-Site-Data: "storage"` (none of the application's host does: in Firefox a page whose answers clear
//! the storage of a host that has a service worker never finishes loading, and a worker's fetch of such an
//! answer never settles; the application's worker and the kill worker leave by themselves), and the four provider
//! calls are refused. The key origin deletes its own database when it sees it (it polls the same
//! document, and the kill page frames it: no browser needs to support `Clear-Site-Data` for that).

#![cfg_attr(
    not(test),
    deny(clippy::unwrap_used, clippy::expect_used, clippy::panic, clippy::unreachable, clippy::todo, clippy::unimplemented)
)]

use std::collections::BTreeMap;
use std::path::Path;

use ct_common::ctwrap::hybrid_sig::{HybridPublicKey, HybridSignature, HybridSigningKey};
use sha2::{Digest, Sha256};

pub mod keyhost;

use keyhost::{Place, Role};

/// The path prefix of everything the shell owns on the application's origin. The application
/// cannot use paths below it.
pub const BASE: &str = "/.ct-wrap/";

/// Domain separation of the manifest signature.
pub const MANIFEST_SIGNATURE_DOMAIN: &[u8] = b"ct-wrap shell manifest v1";

/// The files a bundle consists of. A manifest that names anything else, or lacks one of these,
/// is not a bundle of this version.
pub const BUNDLE_FILES: [&str; 11] = [
    "ct-wrap-wasm.js",
    "ct-wrap.js",
    "ct-wrap.wasm",
    "index.html",
    "k.html",
    "k.js",
    "ke.js",
    "relay.js",
    "shell.css",
    "shell.js",
    "sw.js",
];

/// What the application's host delivers (`Role::App`): page, worker, relay. No engine, no keys.
const APP_FILES: [&str; 5] = ["index.html", "relay.js", "shell.css", "shell.js", "sw.js"];
/// What the key origin delivers (`Role::Keys`): its page, its script and what its worker (`ke.js`, the engine, delivered by its own rule) imports.
const KEYS_FILES: [&str; 6] = ["ct-wrap-wasm.js", "ct-wrap.js", "ct-wrap.wasm", "k.html", "k.js", "shell.css"];

const MAX_FILE_LEN: u64 = 16 * 1024 * 1024;

/// The worker that replaces `sw.js` when the kill switch is on. It deletes what the shell
/// stored on the application's origin (nothing secret is there any more), unregisters itself and
/// reloads the pages it controlled. It also asks the key origin for a page, whose answer carries
/// `Clear-Site-Data`: browsers that honour it (not WebKit) empty the key origin's storage even
/// when no page of the application is ever opened again. Pages do the same in every browser
/// (the kill page below frames the key origin's `k.html`, which deletes its own database).
pub const KILL_WORKER: &str = "self.addEventListener('install', (e) => e.waitUntil(self.skipWaiting()));\n\
self.addEventListener('activate', (e) => e.waitUntil((async () => {\n\
  // Take the open pages over from the worker this one replaces, so that they can be reloaded.\n\
  try { await self.clients.claim(); } catch (_) {}\n\
  await new Promise((done) => { const r = indexedDB.deleteDatabase('ct-wrap'); r.onsuccess = r.onerror = r.onblocked = () => done(); });\n\
  if (self.caches) { for (const name of await self.caches.keys()) await self.caches.delete(name); }\n\
  try {\n\
    const doc = await (await fetch('/.ct-wrap/control', { cache: 'no-store', credentials: 'omit' })).json();\n\
    if (doc && typeof doc.keysHost === 'string') await fetch(self.location.protocol + '//' + doc.keysHost + '/.ct-wrap/k.html', { mode: 'no-cors', cache: 'no-store', credentials: 'include' });\n\
  } catch (_) {}\n\
  await self.registration.unregister();\n\
  for (const client of await self.clients.matchAll({ type: 'window', includeUncontrolled: true })) {\n\
    try { await client.navigate(client.url); } catch (_) {}\n\
  }\n\
})()));\n";

/// The worker that replaces `ke.js` when the kill switch is on: it deletes the key origin's database and
/// takes itself away. (The running engine also sees the control document and does the same.)
pub const KILL_KEYS_WORKER: &str = "self.addEventListener('install', (e) => e.waitUntil(self.skipWaiting()));\n\
self.addEventListener('activate', (e) => e.waitUntil((async () => {\n\
  await new Promise((done) => { const r = indexedDB.deleteDatabase('ct-wrap'); r.onsuccess = r.onerror = r.onblocked = () => done(); });\n\
  await self.registration.unregister();\n\
})()));\n";

fn kill_page(place: &Place) -> String {
    format!(
        "<!doctype html><html lang=\"en\"><meta charset=\"utf-8\"><title>Not available</title>\
<h1>This access has been switched off</h1>\
<p>The provider has withdrawn the browser access to this application. Keys stored in this browser for it have been deleted.</p>\
<iframe src=\"//{}/.ct-wrap/k.html\" hidden title=\"\"></iframe></html>\n",
        place.keys_host
    )
}

/// Why a bundle was not loaded.
#[derive(Debug)]
pub enum BundleError {
    /// A file could not be read.
    Io(String, std::io::Error),
    /// `manifest.json` is not a manifest of this version.
    Manifest(&'static str),
    /// The manifest signature is missing or does not verify with the pinned key.
    Signature(&'static str),
    /// A file's bytes do not have the SHA-256 the manifest names.
    Mismatch { file: String, expected: String, found: String },
}

impl std::fmt::Display for BundleError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            BundleError::Io(file, e) => write!(f, "cannot read {file}: {e}"),
            BundleError::Manifest(why) => write!(f, "manifest rejected: {why}"),
            BundleError::Signature(why) => write!(f, "manifest signature rejected: {why}"),
            BundleError::Mismatch { file, expected, found } => {
                write!(f, "{file} is not the file the manifest names (sha256 {found}, manifest {expected})")
            }
        }
    }
}

impl std::error::Error for BundleError {}

/// What a bundle must prove before it is served.
#[derive(Clone, Copy)]
pub enum Trust<'a> {
    /// The files match the manifest. The manifest itself is taken as given: for a bundle the
    /// provider built itself (the build is reproducible; compare the build id with the
    /// published one).
    Manifest,
    /// Additionally, `manifest.sig` is a hybrid signature (Ed25519 and ML-DSA-65) over the
    /// manifest bytes by this key.
    Signed(&'a HybridPublicKey),
}

/// One file of the bundle.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Asset {
    pub bytes: Vec<u8>,
    pub content_type: &'static str,
    pub sha256: String,
}

/// A verified bundle, in memory.
#[derive(Debug, Clone)]
pub struct Bundle {
    build: String,
    manifest: Vec<u8>,
    manifest_sha256: String,
    files: BTreeMap<&'static str, Asset>,
}

fn sha256_hex(bytes: &[u8]) -> String {
    Sha256::digest(bytes).iter().map(|b| format!("{b:02x}")).collect()
}

fn content_type(name: &str) -> &'static str {
    match name.rsplit('.').next() {
        Some("html") => "text/html; charset=utf-8",
        Some("js") => "text/javascript; charset=utf-8",
        Some("css") => "text/css; charset=utf-8",
        Some("wasm") => "application/wasm",
        _ => "application/octet-stream",
    }
}

fn is_hex64(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// Sign manifest bytes for [`Trust::Signed`]; the result is the content of `manifest.sig`.
/// For the release process and for tests: the signing key never belongs on a provider's host.
pub fn sign_manifest<R: rand::RngCore + rand::CryptoRng>(
    manifest: &[u8],
    key: &HybridSigningKey,
    rng: &mut R,
) -> Result<Vec<u8>, BundleError> {
    key.sign(MANIFEST_SIGNATURE_DOMAIN, manifest, rng)
        .map(|s| s.encode())
        .map_err(|_| BundleError::Signature("signing failed"))
}

impl Bundle {
    /// Load and verify the bundle in `dir` (the output directory of `wasm/web/build.sh`).
    pub fn load(dir: &Path, trust: Trust<'_>) -> Result<Bundle, BundleError> {
        let read = |name: &str| -> Result<Vec<u8>, BundleError> {
            let path = dir.join(name);
            let meta = std::fs::metadata(&path).map_err(|e| BundleError::Io(name.to_string(), e))?;
            if meta.len() > MAX_FILE_LEN {
                return Err(BundleError::Manifest("a file is larger than any bundle file may be"));
            }
            std::fs::read(&path).map_err(|e| BundleError::Io(name.to_string(), e))
        };
        let manifest = read("manifest.json")?;
        let signature = match trust {
            Trust::Manifest => None,
            Trust::Signed(_) => Some(read("manifest.sig")?),
        };
        Bundle::from_parts(&manifest, signature.as_deref(), trust, |name| read(name))
    }

    /// Verify a bundle whose files come from somewhere else than a directory (embedded in the
    /// agent binary, for example).
    pub fn from_parts(
        manifest: &[u8],
        signature: Option<&[u8]>,
        trust: Trust<'_>,
        mut file: impl FnMut(&str) -> Result<Vec<u8>, BundleError>,
    ) -> Result<Bundle, BundleError> {
        if let Trust::Signed(key) = trust {
            let signature = signature.ok_or(BundleError::Signature("manifest.sig is missing"))?;
            let signature =
                HybridSignature::decode(signature).map_err(|_| BundleError::Signature("not a hybrid signature"))?;
            key.verify(MANIFEST_SIGNATURE_DOMAIN, manifest, &signature)
                .map_err(|_| BundleError::Signature("does not verify with the pinned key"))?;
        }
        let doc: serde_json::Value =
            serde_json::from_slice(manifest).map_err(|_| BundleError::Manifest("not JSON"))?;
        if doc.get("v").and_then(|v| v.as_u64()) != Some(1) {
            return Err(BundleError::Manifest("unknown version"));
        }
        let build = doc.get("build").and_then(|v| v.as_str()).filter(|s| is_hex64(s));
        let build = build.ok_or(BundleError::Manifest("no build id"))?.to_string();
        let listed = doc.get("files").and_then(|v| v.as_object()).ok_or(BundleError::Manifest("no file list"))?;
        if listed.len() != BUNDLE_FILES.len() {
            return Err(BundleError::Manifest("the file list is not the list of this version"));
        }
        let mut files = BTreeMap::new();
        for name in BUNDLE_FILES {
            let expected = listed
                .get(name)
                .and_then(|entry| entry.get("sha256"))
                .and_then(|v| v.as_str())
                .filter(|s| is_hex64(s))
                .ok_or(BundleError::Manifest("a bundle file is not listed with its sha256"))?;
            let bytes = file(name)?;
            let found = sha256_hex(&bytes);
            if found != expected {
                return Err(BundleError::Mismatch { file: name.to_string(), expected: expected.to_string(), found });
            }
            files.insert(name, Asset { bytes, content_type: content_type(name), sha256: found });
        }
        Ok(Bundle { build, manifest: manifest.to_vec(), manifest_sha256: sha256_hex(manifest), files })
    }

    /// The build id: the hash of the bundle's inputs, the value to compare with a published
    /// build.
    pub fn build_id(&self) -> &str {
        &self.build
    }

    /// The manifest bytes: what the operator's shell statement signs
    /// ([`ct_common::ctwrap::shell::sign_shell`]) and what `manifest.json` delivers.
    pub fn manifest(&self) -> &[u8] {
        &self.manifest
    }

    /// SHA-256 of the manifest bytes.
    pub fn manifest_sha256(&self) -> &str {
        &self.manifest_sha256
    }

    /// A file of the bundle.
    pub fn asset(&self, name: &str) -> Option<&Asset> {
        self.files.get(name)
    }
}

/// What the provider decides about the shell at run time.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Settings {
    /// Kill switch: every browser that asks deletes its keys and unregisters the worker.
    pub kill: bool,
    /// Make cookies that are not `HttpOnly` visible to the application's page scripts
    /// (`document.cookie`). Off by default: a cookie a script can see is a cookie the browser
    /// attaches to its own requests below `/.ct-wrap/`, which travel over ordinary web TLS and
    /// not through the tunnel. Switch it on for applications whose scripts read a cookie (a
    /// CSRF token, typically) and accept that for those cookies.
    pub script_cookies: bool,
    /// The `Host` the application expects, if it is not the public hostname.
    pub host: Option<String>,
    /// Upper bound of a request body in bytes (the worker holds a body in memory).
    pub max_body_bytes: Option<u64>,
}

/// A complete response.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Response {
    pub status: u16,
    pub headers: Vec<(&'static str, String)>,
    pub body: Vec<u8>,
}

impl Response {
    /// The value of a header, for tests and logs.
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers.iter().find(|(n, _)| n.eq_ignore_ascii_case(name)).map(|(_, v)| v.as_str())
    }
}

/// A request only the agent can answer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProviderCall {
    /// `GET /.ct-wrap/ws`: the tunnel socket. WebSocket upgrade (binary frames are an opaque
    /// byte stream), then `ct_common::ctwrap::e2e::e2e_respond` with the member's grant v2 as
    /// the payload of message 1 and the accept side's own grant v2 as the payload of message
    /// 2, then the forward accept engine. The stream target `web` is the application; the
    /// target `ct-wrap:grant` answers with a fresh short-lived grant v2 for the session's
    /// member and closes.
    Socket,
    /// `GET /.ct-wrap/channel`: the channel descriptor (`WrapChannelDescriptor::encode`).
    Channel,
    /// `GET /.ct-wrap/invitation/<hex>`: the signed invitation with this seed commitment
    /// (`SignedWrapInvitation::encode`), 404 if unknown or withdrawn.
    Invitation { seed_commit: [u8; 32] },
    /// `POST /.ct-wrap/redeem`: body is a `RedeemRequest`; answer the grant v2
    /// (`ct_common::ctwrap::invite::issue_grant`), 403 if refused.
    Redeem,
}

/// What to do with a request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Outcome {
    Response(Response),
    Provider(ProviderCall),
}

/// Bodies of the provider calls are small; refuse anything larger before reading it.
pub const MAX_PROVIDER_BODY: usize = 64 * 1024;

/// True if a request is a top-level navigation of a browser: `Sec-Fetch-Mode: navigate`
/// where the browser sends it, else an `Accept` that asks for HTML.
pub fn is_navigation(accept: Option<&str>, sec_fetch_mode: Option<&str>) -> bool {
    match sec_fetch_mode {
        Some(mode) => mode.eq_ignore_ascii_case("navigate"),
        None => accept.is_some_and(|a| a.split(',').any(|part| part.trim().starts_with("text/html"))),
    }
}

/// The headers for the agent's own answers to a [`ProviderCall`] (not the socket).
pub fn provider_headers() -> Vec<(&'static str, String)> {
    vec![
        ("Content-Type", "application/octet-stream".to_string()),
        ("Cache-Control", "no-store".to_string()),
        ("X-Content-Type-Options", "nosniff".to_string()),
        ("Referrer-Policy", "no-referrer".to_string()),
    ]
}

/// A request, as far as the delivery needs it.
#[derive(Debug, Clone, Copy)]
pub struct Req<'a> {
    pub method: &'a str,
    /// The request target without the query.
    pub path: &'a str,
    /// [`is_navigation`] of its headers.
    pub navigation: bool,
    /// `If-None-Match`, if the browser sent one: files of the bundle answer `304` to their own hash.
    pub if_none_match: Option<&'a str>,
}

impl<'a> Req<'a> {
    pub fn new(method: &'a str, path: &'a str, navigation: bool) -> Req<'a> {
        Req { method, path, navigation, if_none_match: None }
    }
}

fn ws_origins(place: &Place) -> String {
    place
        .schemes
        .iter()
        .map(|s| format!("{}://{}", if *s == "https" { "wss" } else { "ws" }, place.keys_host))
        .collect::<Vec<_>>()
        .join(" ")
}

fn list(origins: Vec<String>) -> String {
    origins.join(" ")
}

/// The application's page: it frames the key origin and nothing else, and runs no engine.
fn app_page_csp(place: &Place) -> String {
    format!(
        "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; frame-src {}; \
base-uri 'none'; form-action 'none'; frame-ancestors 'none'",
        list(place.keys_origins())
    )
}

/// The key origin's page, framed by the application's pages (and by them only).
fn keys_page_csp(place: &Place) -> String {
    format!(
        "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; worker-src 'self'; \
base-uri 'none'; form-action 'none'; frame-ancestors {}",
        list(place.app_origins())
    )
}

/// The key origin's service worker (`ke.js`): the engine. It compiles the wasm module and opens the
/// tunnel socket to its own origin; it fetches nothing else.
fn keys_worker_csp(place: &Place) -> String {
    format!("default-src 'none'; script-src 'self' 'wasm-unsafe-eval'; connect-src 'self' {}", ws_origins(place))
}

/// The page that deletes the keys: the same bytes as `k.html`, delivered so that nothing can
/// frame it (a script of the application cannot overlay or restyle it) and nothing that opened it
/// keeps a handle on it.
fn forget_page_csp(_place: &Place) -> String {
    "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; worker-src 'self'; \
base-uri 'none'; form-action 'none'; frame-ancestors 'none'"
        .to_string()
}

// The worker follows the application's redirects to other origins on behalf of the page, so
// its connections are not limited to this origin; its code is. It runs no wasm: it holds no key.
const WORKER_CSP: &str = "default-src 'none'; script-src 'self'; connect-src *";

/// The delivery: a verified bundle and the provider's settings.
#[derive(Debug, Clone)]
pub struct Delivery {
    bundle: Bundle,
    settings: Settings,
    statement: Option<Vec<u8>>,
}

impl Delivery {
    pub fn new(bundle: Bundle, settings: Settings) -> Delivery {
        Delivery { bundle, settings, statement: None }
    }

    /// The operator's statement about this bundle ([`ct_common::ctwrap::shell::sign_shell`]
    /// over [`Bundle::manifest`]), delivered as `shell.sig`. A browser starts nothing without
    /// it: the key origin verifies it against the channel id of the invite code.
    pub fn with_statement(mut self, statement: Vec<u8>) -> Delivery {
        self.statement = Some(statement);
        self
    }

    pub fn bundle(&self) -> &Bundle {
        &self.bundle
    }

    pub fn settings(&self) -> &Settings {
        &self.settings
    }

    /// Change the settings of a running delivery (the kill switch, typically).
    pub fn set_settings(&mut self, settings: Settings) {
        self.settings = settings;
    }

    fn common(&self, content_type: &str, cache: &str) -> Vec<(&'static str, String)> {
        let mut h = vec![
            ("Content-Type", content_type.to_string()),
            ("Cache-Control", cache.to_string()),
            ("X-Content-Type-Options", "nosniff".to_string()),
            ("Referrer-Policy", "no-referrer".to_string()),
        ];
        if self.settings.kill {
            h.push(("Clear-Site-Data", "\"storage\"".to_string()));
        }
        h
    }

    fn text(&self, status: u16, text: &str) -> Outcome {
        Outcome::Response(Response {
            status,
            headers: self.common("text/plain; charset=utf-8", "no-store"),
            body: text.as_bytes().to_vec(),
        })
    }

    /// A file of the bundle, revalidated on every use: the names are stable, the content is
    /// what the page's SRI values and hashes say, and `ETag` is that hash.
    fn file(&self, name: &str, req: &Req<'_>, mut extra: Vec<(&'static str, String)>) -> Outcome {
        let Some(asset) = self.bundle.asset(name) else { return self.text(404, "ct-wrap: not found\n") };
        let etag = format!("\"{}\"", asset.sha256);
        let mut headers = self.common(asset.content_type, "no-cache");
        headers.push(("ETag", etag.clone()));
        headers.append(&mut extra);
        let matches = req.if_none_match.is_some_and(|v| v.split(',').any(|t| t.trim().trim_start_matches("W/") == etag));
        if matches {
            return Outcome::Response(Response { status: 304, headers, body: Vec::new() });
        }
        Outcome::Response(Response { status: 200, headers, body: asset.bytes.clone() })
    }

    fn app_page(&self, place: &Place, req: &Req<'_>) -> Outcome {
        if self.settings.kill {
            let mut headers = self.common("text/html; charset=utf-8", "no-store");
            headers.push(("Content-Security-Policy", format!("default-src 'none'; frame-src {}", list(place.keys_origins()))));
            headers.push(("X-Frame-Options", "DENY".to_string()));
            return Outcome::Response(Response { status: 503, headers, body: kill_page(place).into_bytes() });
        }
        // The page itself is never cached: it is the door, and it carries the headers.
        let Some(asset) = self.bundle.asset("index.html") else { return self.text(500, "ct-wrap: the bundle has no page") };
        let _ = req;
        let mut headers = self.common("text/html; charset=utf-8", "no-store");
        headers.push(("Content-Security-Policy", app_page_csp(place)));
        headers.push(("X-Frame-Options", "DENY".to_string()));
        Outcome::Response(Response { status: 200, headers, body: asset.bytes.clone() })
    }

    fn keys_page(&self, place: &Place, req: &Req<'_>, forget: bool) -> Outcome {
        // Also while switched off: k.js sees it in the control document and deletes its own
        // database (WebKit has no Clear-Site-Data). Nothing else of the engine is delivered then.
        let extra = if forget {
            vec![
                ("Content-Security-Policy", forget_page_csp(place)),
                ("X-Frame-Options", "DENY".to_string()),
                ("Cross-Origin-Opener-Policy", "same-origin".to_string()),
            ]
        } else {
            // No X-Frame-Options: it cannot name an origin; frame-ancestors does.
            vec![("Content-Security-Policy", keys_page_csp(place))]
        };
        self.file("k.html", req, extra)
    }

    fn control(&self, place: &Place) -> Outcome {
        let doc = if self.settings.kill {
            serde_json::json!({ "v": 1, "kill": true, "keysHost": place.keys_host })
        } else {
            serde_json::json!({
                "v": 1,
                "kill": false,
                "build": self.bundle.build,
                "scriptCookies": self.settings.script_cookies,
                "host": self.settings.host,
                "maxBodyBytes": self.settings.max_body_bytes,
                "appHost": place.app_host,
                "keysHost": place.keys_host,
            })
        };
        // Without `Clear-Site-Data`, also when switched off: this document is fetched by the workers themselves
        // (the engine, the application's worker, the kill worker), and Firefox does not settle a worker's fetch
        // whose answer clears the storage of the worker's own registration: the fetch never returns, the kill is
        // never carried out and the navigations that wait for the worker never end. Pages and scripts are
        // answered with the header as before.
        let mut headers = self.common("application/json", "no-store");
        headers.retain(|(name, _)| *name != "Clear-Site-Data");
        Outcome::Response(Response {
            status: 200,
            headers,
            body: doc.to_string().into_bytes(),
        })
    }

    /// Answer a request that arrived at `place`: which of the two names it was for decides what
    /// exists. Paths outside [`BASE`] are the application's: the application's host answers a
    /// navigation with the shell page (which sets the browser up and reloads) and refuses
    /// anything else, the key origin has nothing there. Nothing of the application is ever
    /// answered here.
    ///
    /// | | application's host | key origin |
    /// |---|---|---|
    /// | page | `/.ct-wrap/`, `index.html`, any navigation | `k.html` (frameable by the application), `forget` (not frameable) |
    /// | files | `shell.js`, `shell.css`, `relay.js`, `sw.js` | `k.js`, `ke.js`, `ct-wrap.js`, `ct-wrap-wasm.js`, `ct-wrap.wasm`, `shell.css` |
    /// | calls | `control` | `control`, `manifest.json`, `shell.sig`, `ws`, `channel`, `redeem`, `invitation/<hex>` |
    pub fn respond(&self, place: &Place, req: &Req<'_>) -> Outcome {
        let mut out = self.respond_inner(place, req);
        if place.role != Role::Keys {
            if let Outcome::Response(r) = &mut out {
                r.headers.retain(|(name, _)| *name != "Clear-Site-Data");
            }
        }
        out
    }

    fn respond_inner(&self, place: &Place, req: &Req<'_>) -> Outcome {
        let (method, path) = (req.method, req.path);
        let get = method == "GET" || method == "HEAD";
        let keys = place.role == Role::Keys;
        let Some(name) = path.strip_prefix(BASE).or_else(|| (path == BASE.trim_end_matches('/')).then_some("")) else {
            return if keys {
                self.text(404, "ct-wrap: not found\n")
            } else if get && req.navigation {
                self.app_page(place, req)
            } else {
                self.text(503, "ct-wrap: this application is reached through the protected channel only\n")
            };
        };
        if name == "control" {
            return if get { self.control(place) } else { self.text(405, "ct-wrap: method not allowed\n") };
        }
        if keys {
            self.respond_keys(place, req, name, get)
        } else {
            self.respond_app(place, req, name, get)
        }
    }

    fn respond_app(&self, place: &Place, req: &Req<'_>, name: &str, get: bool) -> Outcome {
        match name {
            // `invite` is the page an invitation link opens: the shell, never the application (a link at the
            // application's own addresses would reach its scripts with the code in the fragment).
            "" | "index.html" | "invite" if get => self.app_page(place, req),
            "sw.js" if get => {
                let mut headers = self.common("text/javascript; charset=utf-8", "no-store");
                headers.push(("Service-Worker-Allowed", "/".to_string()));
                headers.push(("Content-Security-Policy", WORKER_CSP.to_string()));
                let body = if self.settings.kill {
                    KILL_WORKER.as_bytes().to_vec()
                } else {
                    match self.bundle.asset("sw.js") {
                        Some(asset) => asset.bytes.clone(),
                        None => return self.text(500, "ct-wrap: the bundle has no worker"),
                    }
                };
                Outcome::Response(Response { status: 200, headers, body })
            }
            "" | "index.html" | "invite" | "sw.js" => self.text(405, "ct-wrap: method not allowed\n"),
            _ if get && !self.settings.kill && APP_FILES.contains(&name) => self.file(name, req, Vec::new()),
            _ => self.text(404, "ct-wrap: not found\n"),
        }
    }

    fn respond_keys(&self, place: &Place, req: &Req<'_>, name: &str, get: bool) -> Outcome {
        let kill = self.settings.kill;
        match name {
            "k.html" if get => return self.keys_page(place, req, false),
            "forget" if get => return self.keys_page(place, req, true),
            "k.html" | "forget" => return self.text(405, "ct-wrap: method not allowed\n"),
            // The script that deletes the key origin's own database when the control document says so.
            "k.js" if get && kill => return self.file("k.js", req, Vec::new()),
            // The engine: a worker of this origin. While switched off, one that deletes the database and goes.
            "ke.js" if get => {
                let mut headers = self.common("text/javascript; charset=utf-8", "no-store");
                headers.push(("Content-Security-Policy", keys_worker_csp(place)));
                let body = if kill {
                    KILL_KEYS_WORKER.as_bytes().to_vec()
                } else {
                    match self.bundle.asset("ke.js") {
                        Some(asset) => asset.bytes.clone(),
                        None => return self.text(500, "ct-wrap: the bundle has no engine"),
                    }
                };
                return Outcome::Response(Response { status: 200, headers, body });
            }
            "ke.js" => return self.text(405, "ct-wrap: method not allowed\n"),
            "ws" | "channel" | "redeem" if kill => return self.text(503, "ct-wrap: switched off\n"),
            "ws" if req.method == "GET" => return Outcome::Provider(ProviderCall::Socket),
            "channel" if req.method == "GET" => return Outcome::Provider(ProviderCall::Channel),
            "redeem" if req.method == "POST" => return Outcome::Provider(ProviderCall::Redeem),
            "ws" | "channel" | "redeem" => return self.text(405, "ct-wrap: method not allowed\n"),
            _ => {}
        }
        if let Some(hex) = name.strip_prefix("invitation/") {
            if kill {
                return self.text(503, "ct-wrap: switched off\n");
            }
            if req.method != "GET" {
                return self.text(405, "ct-wrap: method not allowed\n");
            }
            return match ct_common::hex::decode_32(hex).filter(|_| is_hex64(hex)) {
                Some(seed_commit) => Outcome::Provider(ProviderCall::Invitation { seed_commit }),
                None => self.text(404, "ct-wrap: not found\n"),
            };
        }
        if get && !kill && (name == "manifest.json" || name == "shell.sig") {
            // Never from a cache: the pair is what the key origin compares the running code with.
            let (body, content_type) = match name {
                "manifest.json" => (Some(self.bundle.manifest.clone()), "application/json"),
                _ => (self.statement.clone(), "application/octet-stream"),
            };
            return match body {
                Some(body) => Outcome::Response(Response { status: 200, headers: self.common(content_type, "no-store"), body }),
                None => self.text(404, "ct-wrap: the provider made no statement about this shell\n"),
            };
        }
        if get && !kill && KEYS_FILES.contains(&name) {
            return self.file(name, req, Vec::new());
        }
        self.text(404, "ct-wrap: not found\n")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rand::rngs::OsRng;

    /// A bundle directory that is removed when the test is done with it.
    struct TempBundle(std::path::PathBuf);

    impl Drop for TempBundle {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    impl std::ops::Deref for TempBundle {
        type Target = Path;
        fn deref(&self) -> &Path {
            &self.0
        }
    }

    fn bundle_dir(tag: &str) -> TempBundle {
        // One directory per call: tests run in parallel and each rewrites its bundle.
        static NEXT: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
        let n = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!("ct-wrap-shell-{tag}-{}-{n}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let mut entries = Vec::new();
        for name in BUNDLE_FILES {
            let bytes = format!("content of {name}").into_bytes();
            entries.push(format!("\"{name}\": {{\"sha256\": \"{}\"}}", sha256_hex(&bytes)));
            std::fs::write(dir.join(name), bytes).unwrap();
        }
        let manifest = format!("{{\"v\": 1, \"build\": \"{}\", \"files\": {{{}}}}}", "ab".repeat(32), entries.join(", "));
        std::fs::write(dir.join("manifest.json"), manifest).unwrap();
        TempBundle(dir)
    }

    fn delivery(settings: Settings) -> Delivery {
        let dir = bundle_dir("delivery");
        Delivery::new(Bundle::load(&dir, Trust::Manifest).unwrap(), settings)
    }

    fn response(outcome: Outcome) -> Response {
        match outcome {
            Outcome::Response(r) => r,
            other => panic!("expected a response, got {other:?}"),
        }
    }

    #[test]
    fn a_bundle_loads_only_if_every_file_is_the_one_the_manifest_names() {
        let dir = bundle_dir("tamper");
        let bundle = Bundle::load(&dir, Trust::Manifest).unwrap();
        assert_eq!(bundle.build_id(), "ab".repeat(32));
        assert_eq!(bundle.asset("sw.js").unwrap().bytes, b"content of sw.js");

        // One changed byte in one file: nothing is served.
        std::fs::write(dir.join("ct-wrap.wasm"), b"content of ct-wrap.wasn").unwrap();
        match Bundle::load(&dir, Trust::Manifest) {
            Err(BundleError::Mismatch { file, .. }) => assert_eq!(file, "ct-wrap.wasm"),
            other => panic!("a tampered file must be refused, got {other:?}"),
        }
        // A missing file.
        std::fs::remove_file(dir.join("ct-wrap.wasm")).unwrap();
        assert!(matches!(Bundle::load(&dir, Trust::Manifest), Err(BundleError::Io(..))));
    }

    #[test]
    fn a_manifest_must_list_exactly_the_bundle_files() {
        let dir = bundle_dir("list");
        let text = std::fs::read_to_string(dir.join("manifest.json")).unwrap();
        // An extra file.
        let extra = text.replacen("\"files\": {", &format!("\"files\": {{\"evil.js\": {{\"sha256\": \"{}\"}}, ", "00".repeat(32)), 1);
        std::fs::write(dir.join("manifest.json"), extra).unwrap();
        assert!(matches!(Bundle::load(&dir, Trust::Manifest), Err(BundleError::Manifest(_))));
        // Another version.
        std::fs::write(dir.join("manifest.json"), text.replacen("\"v\": 1", "\"v\": 2", 1)).unwrap();
        assert!(matches!(Bundle::load(&dir, Trust::Manifest), Err(BundleError::Manifest("unknown version"))));
        std::fs::write(dir.join("manifest.json"), b"not json").unwrap();
        assert!(matches!(Bundle::load(&dir, Trust::Manifest), Err(BundleError::Manifest("not JSON"))));
    }

    #[test]
    fn a_signed_bundle_needs_the_signature_of_the_pinned_key() {
        let dir = bundle_dir("signed");
        let key = HybridSigningKey::generate(&mut OsRng);
        let other = HybridSigningKey::generate(&mut OsRng);
        let manifest = std::fs::read(dir.join("manifest.json")).unwrap();

        // No signature file.
        assert!(matches!(Bundle::load(&dir, Trust::Signed(key.public())), Err(BundleError::Io(..))));
        // The right signature.
        std::fs::write(dir.join("manifest.sig"), sign_manifest(&manifest, &key, &mut OsRng).unwrap()).unwrap();
        Bundle::load(&dir, Trust::Signed(key.public())).unwrap();
        // Signed by another key.
        assert!(matches!(Bundle::load(&dir, Trust::Signed(other.public())), Err(BundleError::Signature(_))));
        // A manifest changed after signing (here: consistently, files and all).
        let changed = String::from_utf8(manifest).unwrap().replacen(&"ab".repeat(32), &"cd".repeat(32), 1);
        std::fs::write(dir.join("manifest.json"), changed).unwrap();
        Bundle::load(&dir, Trust::Manifest).unwrap();
        assert!(matches!(Bundle::load(&dir, Trust::Signed(key.public())), Err(BundleError::Signature(_))));
        // Garbage instead of a signature.
        std::fs::write(dir.join("manifest.sig"), b"sig").unwrap();
        assert!(matches!(Bundle::load(&dir, Trust::Signed(key.public())), Err(BundleError::Signature(_))));
    }

    fn place(role: Role) -> Place {
        Place { role, app_host: "app.example.org".into(), keys_host: "app-keys.example.org".into(), schemes: vec!["https"] }
    }

    fn at(d: &Delivery, role: Role, method: &str, path: &str, navigation: bool) -> Outcome {
        d.respond(&place(role), &Req::new(method, path, navigation))
    }

    fn app(d: &Delivery, method: &str, path: &str, navigation: bool) -> Outcome {
        at(d, Role::App, method, path, navigation)
    }

    fn keys(d: &Delivery, method: &str, path: &str) -> Outcome {
        at(d, Role::Keys, method, path, false)
    }

    #[test]
    fn the_application_host_delivers_page_worker_and_relay_and_nothing_with_a_key() {
        let d = delivery(Settings::default());
        let page = response(app(&d, "GET", "/.ct-wrap/", true));
        assert_eq!(page.status, 200);
        assert_eq!(page.body, b"content of index.html");
        let invite = response(app(&d, "GET", "/.ct-wrap/invite", true));
        assert_eq!((invite.status, invite.body.as_slice()), (200, b"content of index.html".as_slice()), "an invitation link opens the shell, never the application");
        assert_eq!(response(keys(&d, "GET", "/.ct-wrap/invite")).status, 404, "and only on the application's host");
        let csp = page.header("content-security-policy").unwrap();
        assert!(csp.contains("script-src 'self';") && !csp.contains("unsafe-inline") && !csp.contains("wasm-unsafe-eval"), "no engine runs here: {csp}");
        assert!(csp.contains("frame-src https://app-keys.example.org;") && csp.contains("frame-ancestors 'none'"), "{csp}");
        assert_eq!(page.header("cache-control"), Some("no-store"));
        assert_eq!(page.header("clear-site-data"), None);

        let worker = response(app(&d, "GET", "/.ct-wrap/sw.js", false));
        assert_eq!(worker.header("service-worker-allowed"), Some("/"));
        assert_eq!(worker.header("content-type"), Some("text/javascript; charset=utf-8"));
        assert!(!worker.header("content-security-policy").unwrap().contains("wasm"));
        assert_eq!(worker.body, b"content of sw.js");
        for name in ["relay.js", "shell.js", "shell.css"] {
            assert_eq!(response(app(&d, "GET", &format!("/.ct-wrap/{name}"), false)).status, 200, "{name}");
        }
        // Everything that is the key origin's is not here: not the engine, not the page that
        // holds the keys, not a call of the provider.
        for name in ["ct-wrap.wasm", "ct-wrap.js", "ct-wrap-wasm.js", "k.html", "k.js", "ke.js", "forget", "manifest.json", "shell.sig", "ws", "channel", "redeem"] {
            assert_eq!(response(app(&d, "GET", &format!("/.ct-wrap/{name}"), false)).status, 404, "{name} on the application's host");
        }
        assert_eq!(response(app(&d, "POST", "/.ct-wrap/redeem", false)).status, 404);
        assert_eq!(response(app(&d, "GET", &format!("/.ct-wrap/invitation/{}", "0f".repeat(32)), false)).status, 404);
        assert_eq!(response(app(&d, "GET", "/.ct-wrap/../etc/passwd", false)).status, 404);
        assert_eq!(response(app(&d, "POST", "/.ct-wrap/sw.js", false)).status, 405);

        let control: serde_json::Value = serde_json::from_slice(&response(app(&d, "GET", "/.ct-wrap/control", false)).body).unwrap();
        assert_eq!(control["kill"], false);
        assert_eq!(control["build"], "ab".repeat(32));
        assert_eq!(control["scriptCookies"], false, "script-visible cookies are off unless the provider asks");
        assert_eq!((control["appHost"].as_str(), control["keysHost"].as_str()), (Some("app.example.org"), Some("app-keys.example.org")));
    }

    #[test]
    fn the_key_origin_delivers_its_page_the_engine_and_the_calls_and_nothing_of_the_application() {
        let d = delivery(Settings::default()).with_statement(b"statement".to_vec());
        let page = response(keys(&d, "GET", "/.ct-wrap/k.html"));
        assert_eq!((page.status, page.body.as_slice()), (200, &b"content of k.html"[..]));
        let csp = page.header("content-security-policy").unwrap();
        assert!(csp.contains("frame-ancestors https://app.example.org") && !csp.contains("frame-ancestors 'none'"), "{csp}");
        assert!(csp.contains("script-src 'self';") && !csp.contains("unsafe"), "the page runs no wasm: {csp}");
        assert!(csp.contains("worker-src 'self'"), "{csp}");
        let engine = response(keys(&d, "GET", "/.ct-wrap/ke.js"));
        assert_eq!((engine.status, engine.body.as_slice()), (200, &b"content of ke.js"[..]));
        let wcsp = engine.header("content-security-policy").unwrap();
        assert!(wcsp.contains("script-src 'self' 'wasm-unsafe-eval'") && wcsp.contains("connect-src 'self' wss://app-keys.example.org"), "{wcsp}");
        assert_eq!(response(keys(&d, "POST", "/.ct-wrap/ke.js")).status, 405);
        assert_eq!(page.header("x-frame-options"), None, "frame-ancestors names the one origin that may frame it");
        for name in ["k.js", "ct-wrap.js", "ct-wrap-wasm.js", "shell.css"] {
            assert_eq!(response(keys(&d, "GET", &format!("/.ct-wrap/{name}"))).status, 200, "{name}");
        }
        let wasm = response(keys(&d, "GET", "/.ct-wrap/ct-wrap.wasm"));
        assert_eq!(wasm.header("content-type"), Some("application/wasm"));
        assert_eq!(wasm.header("x-content-type-options"), Some("nosniff"));
        // Nothing of the page, the worker or the relay lives here, and nothing outside the shell's path.
        for name in ["index.html", "sw.js", "relay.js", "shell.js", ""] {
            assert_eq!(response(keys(&d, "GET", &format!("/.ct-wrap/{name}"))).status, 404, "{name} on the key origin");
        }
        for path in ["/", "/login", "/api/items", "/index.html"] {
            assert_eq!(response(at(&d, Role::Keys, "GET", path, true)).status, 404, "{path}");
        }
        assert_eq!(response(keys(&d, "POST", "/.ct-wrap/k.html")).status, 405);

        // The calls only the agent can answer are the key origin's.
        assert_eq!(keys(&d, "GET", "/.ct-wrap/ws"), Outcome::Provider(ProviderCall::Socket));
        assert_eq!(keys(&d, "GET", "/.ct-wrap/channel"), Outcome::Provider(ProviderCall::Channel));
        assert_eq!(keys(&d, "POST", "/.ct-wrap/redeem"), Outcome::Provider(ProviderCall::Redeem));
        assert_eq!(
            keys(&d, "GET", &format!("/.ct-wrap/invitation/{}", "0f".repeat(32))),
            Outcome::Provider(ProviderCall::Invitation { seed_commit: [0x0f; 32] })
        );
        assert_eq!(response(keys(&d, "GET", "/.ct-wrap/invitation/xyz")).status, 404);
        assert_eq!(response(keys(&d, "GET", "/.ct-wrap/redeem")).status, 405);
        assert_eq!(response(keys(&d, "POST", "/.ct-wrap/channel")).status, 405);

        // The manifest and the operator's statement about it: what the key origin checks its
        // code against. Never cached; without a statement there is none to deliver.
        let manifest = response(keys(&d, "GET", "/.ct-wrap/manifest.json"));
        assert_eq!((manifest.status, manifest.header("cache-control")), (200, Some("no-store")));
        assert_eq!(manifest.body, d.bundle().manifest());
        let statement = response(keys(&d, "GET", "/.ct-wrap/shell.sig"));
        assert_eq!((statement.status, statement.header("cache-control"), statement.body.as_slice()), (200, Some("no-store"), &b"statement"[..]));
        assert_eq!(response(keys(&delivery(Settings::default()), "GET", "/.ct-wrap/shell.sig")).status, 404);
        let control: serde_json::Value = serde_json::from_slice(&response(keys(&d, "GET", "/.ct-wrap/control")).body).unwrap();
        assert_eq!(control["appHost"], "app.example.org");
    }

    #[test]
    fn the_forget_page_cannot_be_framed_and_has_no_opener() {
        let d = delivery(Settings::default());
        let page = response(keys(&d, "GET", "/.ct-wrap/forget"));
        assert_eq!((page.status, page.body.as_slice()), (200, &b"content of k.html"[..]), "the same bytes as k.html");
        let csp = page.header("content-security-policy").unwrap();
        assert!(csp.contains("frame-ancestors 'none'") && !csp.contains("app.example.org"), "{csp}");
        assert_eq!(page.header("x-frame-options"), Some("DENY"));
        assert_eq!(page.header("cross-origin-opener-policy"), Some("same-origin"), "no handle to the window that opened it, from either side");
        assert_eq!(response(app(&d, "GET", "/.ct-wrap/forget", true)).status, 404, "the application's host has no such page");
    }

    #[test]
    fn files_are_revalidated_by_their_hash() {
        let d = delivery(Settings::default());
        let first = response(keys(&d, "GET", "/.ct-wrap/ct-wrap.wasm"));
        let etag = first.header("etag").unwrap().to_string();
        assert_eq!(first.header("cache-control"), Some("no-cache"));
        let again = response(d.respond(&place(Role::Keys), &Req { if_none_match: Some(&etag), ..Req::new("GET", "/.ct-wrap/ct-wrap.wasm", false) }));
        assert_eq!((again.status, again.body.len()), (304, 0));
        assert_eq!(again.header("etag"), Some(etag.as_str()));
        let other = response(d.respond(&place(Role::Keys), &Req { if_none_match: Some("\"x\""), ..Req::new("GET", "/.ct-wrap/ct-wrap.wasm", false) }));
        assert_eq!(other.status, 200);
    }

    #[test]
    fn the_application_is_never_answered_outside_the_tunnel() {
        let d = delivery(Settings::default());
        // A navigation anywhere gets the shell, which sets the browser up and reloads.
        let page = response(app(&d, "GET", "/accounts/login", true));
        assert_eq!((page.status, page.body.as_slice()), (200, &b"content of index.html"[..]));
        // Anything else is refused: a script, an API call, a form post without the worker.
        assert_eq!(response(app(&d, "GET", "/api/items", false)).status, 503);
        assert_eq!(response(app(&d, "POST", "/accounts/login", true)).status, 503);
        // A path that only looks like the prefix is the application's.
        assert_eq!(response(app(&d, "GET", "/.ct-wrapped", false)).status, 503);

        assert!(is_navigation(Some("text/html,application/xhtml+xml"), None));
        assert!(is_navigation(Some("*/*"), Some("navigate")));
        assert!(!is_navigation(Some("text/html"), Some("cors")), "Sec-Fetch-Mode decides where it exists");
        assert!(!is_navigation(Some("application/json"), None));
        assert!(!is_navigation(None, None));
    }

    #[test]
    fn the_kill_switch_turns_every_answer_into_leave_and_reaches_the_key_origin() {
        let d = delivery(Settings { kill: true, ..Settings::default() });
        let control = response(app(&d, "GET", "/.ct-wrap/control", false));
        let doc = serde_json::from_slice::<serde_json::Value>(&control.body).unwrap();
        assert_eq!((doc["kill"].clone(), doc["keysHost"].as_str()), (serde_json::json!(true), Some("app-keys.example.org")));
        assert_eq!(control.header("clear-site-data"), None, "a worker's fetch of this document must be able to end (Firefox)");

        let worker = response(app(&d, "GET", "/.ct-wrap/sw.js", false));
        assert_eq!(worker.body, KILL_WORKER.as_bytes(), "the worker is replaced by the one that only leaves");
        assert!(KILL_WORKER.contains("registration.unregister()") && KILL_WORKER.contains("deleteDatabase('ct-wrap')"));
        assert!(KILL_WORKER.contains("clients.claim()"), "without claiming them it cannot reload the open pages");
        assert!(KILL_WORKER.contains("keysHost"), "and it asks the key origin for a page that carries Clear-Site-Data");
        assert_eq!(worker.header("clear-site-data"), None, "not on the application's host: see the module doc");

        let page = response(app(&d, "GET", "/anything", true));
        assert_eq!(page.status, 503);
        assert!(!page.body.windows(6).any(|w| w == b"script"), "the page of a switched-off access runs no script of its own");
        assert!(
            String::from_utf8_lossy(&page.body).contains("//app-keys.example.org/.ct-wrap/k.html"),
            "it frames the key origin, whose page deletes the keys in every browser"
        );
        assert!(page.header("content-security-policy").unwrap().contains("frame-src https://app-keys.example.org"));
        assert_eq!(page.header("clear-site-data"), None, "not on the application's host: see the module doc");
        for name in ["relay.js", "shell.js"] {
            assert_eq!(response(app(&d, "GET", &format!("/.ct-wrap/{name}"), false)).status, 404, "no code is delivered: {name}");
        }

        // The key origin: its page and the script that deletes its own database, nothing of the engine.
        let k = response(keys(&d, "GET", "/.ct-wrap/k.html"));
        assert_eq!((k.status, k.header("clear-site-data")), (200, Some("\"storage\"")));
        assert_eq!(response(keys(&d, "GET", "/.ct-wrap/k.js")).status, 200);
        assert_eq!(response(keys(&d, "GET", "/.ct-wrap/ke.js")).body, KILL_KEYS_WORKER.as_bytes(), "the engine is replaced by one that deletes and goes");
        let kc = response(keys(&d, "GET", "/.ct-wrap/control"));
        assert_eq!(serde_json::from_slice::<serde_json::Value>(&kc.body).unwrap()["kill"], true);
        assert_eq!(kc.header("clear-site-data"), None);
        for (method, path) in [("GET", "/.ct-wrap/ws"), ("GET", "/.ct-wrap/channel"), ("POST", "/.ct-wrap/redeem")] {
            assert_eq!(response(keys(&d, method, path)).status, 503, "{method} {path}");
        }
        assert_eq!(response(keys(&d, "GET", &format!("/.ct-wrap/invitation/{}", "0f".repeat(32)))).status, 503);
        for name in ["ct-wrap.wasm", "ct-wrap.js", "ct-wrap-wasm.js", "manifest.json", "shell.sig"] {
            assert_eq!(response(keys(&d, "GET", &format!("/.ct-wrap/{name}"))).status, 404, "no code is delivered: {name}");
        }
    }
}
