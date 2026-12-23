//! Delivery of the ct-wrap browser shell by the provider agent (`expose --web`).
//!
//! The provider agent terminates TLS for the application's hostname and is the far end of the
//! tunnel. It also delivers the code that runs the near end: the shell page, the SDK, the wasm
//! module and the service worker. That makes the provider -- not the edge operator -- the one
//! party that can change the client, which is the trust model of the browser path.
//!
//! This crate is that delivery as a function: [`Delivery::respond`] maps a request line to a
//! complete response or to one of the four calls only the agent can answer
//! ([`ProviderCall`]). It owns no socket. The agent strand integrates it like this:
//!
//! ```text
//! match delivery.respond(method, path, is_navigation(accept, sec_fetch_mode)) {
//!     Outcome::Response(r)                  => write r.status, r.headers, r.body
//!     Outcome::Provider(ProviderCall::Socket)  => WebSocket upgrade, then e2e_respond + forward accept
//!     Outcome::Provider(ProviderCall::Channel) => 200, body = descriptor.encode()
//!     Outcome::Provider(ProviderCall::Invitation { seed_commit }) => 200, body = signed invitation
//!     Outcome::Provider(ProviderCall::Redeem)  => POST body = RedeemRequest; 200, body = grant v2
//! }
//! ```
//!
//! and adds [`provider_headers`] to its own four answers.
//!
//! ## What is checked when
//!
//! [`Bundle::load`] reads `manifest.json` and every file it names and compares each file's
//! SHA-256 with the manifest; with [`Trust::Signed`] it first verifies the hybrid signature
//! (`manifest.sig`) over the manifest bytes with the pinned key. A bundle that fails is not
//! served: there is no partial mode. The browser repeats the check from the other end -- the
//! page names its scripts with SRI, the scripts name the wasm module and the worker by hash.
//!
//! ## Kill switch
//!
//! [`Settings::kill`] turns every answer into "leave": the control document tells a running
//! worker to delete its keys and unregister, the worker script is replaced by one that does
//! only that (for a worker too broken to ask), every response carries
//! `Clear-Site-Data: "storage"`, and the four provider calls are refused.

#![cfg_attr(
    not(test),
    deny(clippy::unwrap_used, clippy::expect_used, clippy::panic, clippy::unreachable, clippy::todo, clippy::unimplemented)
)]

use std::collections::BTreeMap;
use std::path::Path;

use ct_common::ctwrap::hybrid_sig::{HybridPublicKey, HybridSignature, HybridSigningKey};
use sha2::{Digest, Sha256};

pub mod keyhost;

/// The path prefix of everything the shell owns on the application's origin. The application
/// cannot use paths below it.
pub const BASE: &str = "/.ct-wrap/";

/// Domain separation of the manifest signature.
pub const MANIFEST_SIGNATURE_DOMAIN: &[u8] = b"ct-wrap shell manifest v1";

/// The files a bundle consists of. A manifest that names anything else, or lacks one of these,
/// is not a bundle of this version.
pub const BUNDLE_FILES: [&str; 7] =
    ["ct-wrap-wasm.js", "ct-wrap.js", "ct-wrap.wasm", "index.html", "shell.css", "shell.js", "sw.js"];

const MAX_FILE_LEN: u64 = 16 * 1024 * 1024;

/// The worker that replaces `sw.js` when the kill switch is on. It deletes what the shell
/// stored, unregisters itself and reloads the pages it controlled.
pub const KILL_WORKER: &str = "self.addEventListener('install', (e) => e.waitUntil(self.skipWaiting()));\n\
self.addEventListener('activate', (e) => e.waitUntil((async () => {\n\
  // Take the open pages over from the worker this one replaces, so that they can be reloaded.\n\
  try { await self.clients.claim(); } catch (_) {}\n\
  await new Promise((done) => { const r = indexedDB.deleteDatabase('ct-wrap'); r.onsuccess = r.onerror = r.onblocked = () => done(); });\n\
  if (self.caches) { for (const name of await self.caches.keys()) await self.caches.delete(name); }\n\
  await self.registration.unregister();\n\
  for (const client of await self.clients.matchAll({ type: 'window', includeUncontrolled: true })) {\n\
    try { await client.navigate(client.url); } catch (_) {}\n\
  }\n\
})()));\n";

const KILL_PAGE: &str = "<!doctype html><html lang=\"en\"><meta charset=\"utf-8\"><title>Not available</title>\
<h1>This access has been switched off</h1>\
<p>The provider has withdrawn the browser access to this application. Keys stored in this browser for it have been deleted.</p></html>\n";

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

const PAGE_CSP: &str = "default-src 'none'; script-src 'self' 'wasm-unsafe-eval'; style-src 'self'; \
connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'";
// The worker follows the application's redirects to other origins on behalf of the page, so
// its connections are not limited to this origin; its code is.
const WORKER_CSP: &str = "default-src 'none'; script-src 'self' 'wasm-unsafe-eval'; connect-src *";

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
    /// it: the shell and the worker verify it against the channel id of the invite code.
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

    fn page(&self) -> Outcome {
        let mut headers = self.common("text/html; charset=utf-8", "no-store");
        headers.push(("Content-Security-Policy", PAGE_CSP.to_string()));
        headers.push(("X-Frame-Options", "DENY".to_string()));
        if self.settings.kill {
            return Outcome::Response(Response { status: 503, headers, body: KILL_PAGE.as_bytes().to_vec() });
        }
        match self.bundle.asset("index.html") {
            Some(asset) => Outcome::Response(Response { status: 200, headers, body: asset.bytes.clone() }),
            None => self.text(500, "ct-wrap: the bundle has no page"),
        }
    }

    fn control(&self) -> Outcome {
        let doc = if self.settings.kill {
            serde_json::json!({ "v": 1, "kill": true })
        } else {
            serde_json::json!({
                "v": 1,
                "kill": false,
                "build": self.bundle.build,
                "scriptCookies": self.settings.script_cookies,
                "host": self.settings.host,
                "maxBodyBytes": self.settings.max_body_bytes,
            })
        };
        Outcome::Response(Response {
            status: 200,
            headers: self.common("application/json", "no-store"),
            body: doc.to_string().into_bytes(),
        })
    }

    /// Answer a request. `path` is the request target without query; `navigation` is
    /// [`is_navigation`] of its headers.
    ///
    /// Paths outside [`BASE`] are the application's, and the application is reached through
    /// the tunnel only: a navigation gets the shell page (which sets the browser up and
    /// reloads), anything else is refused. Nothing of the application is ever answered here.
    pub fn respond(&self, method: &str, path: &str, navigation: bool) -> Outcome {
        let get = method == "GET" || method == "HEAD";
        let Some(name) = path.strip_prefix(BASE).or_else(|| (path == BASE.trim_end_matches('/')).then_some("")) else {
            return if get && navigation {
                self.page()
            } else {
                self.text(503, "ct-wrap: this application is reached through the protected channel only\n")
            };
        };
        match name {
            "" | "index.html" if get => self.page(),
            "control" if get => self.control(),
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
            "ws" | "channel" | "redeem" if self.settings.kill => self.text(503, "ct-wrap: switched off\n"),
            "ws" if method == "GET" => Outcome::Provider(ProviderCall::Socket),
            "channel" if method == "GET" => Outcome::Provider(ProviderCall::Channel),
            "redeem" if method == "POST" => Outcome::Provider(ProviderCall::Redeem),
            "" | "index.html" | "control" | "sw.js" | "ws" | "channel" | "redeem" => {
                self.text(405, "ct-wrap: method not allowed\n")
            }
            _ => {
                if let Some(hex) = name.strip_prefix("invitation/") {
                    if self.settings.kill {
                        return self.text(503, "ct-wrap: switched off\n");
                    }
                    if method != "GET" {
                        return self.text(405, "ct-wrap: method not allowed\n");
                    }
                    return match ct_common::hex::decode_32(hex).filter(|_| is_hex64(hex)) {
                        Some(seed_commit) => Outcome::Provider(ProviderCall::Invitation { seed_commit }),
                        None => self.text(404, "ct-wrap: not found\n"),
                    };
                }
                if get && !self.settings.kill && (name == "manifest.json" || name == "shell.sig") {
                    // Never from a cache: the pair is what the shell and the worker compare
                    // the running code with.
                    let (body, content_type) = match name {
                        "manifest.json" => (Some(self.bundle.manifest.clone()), "application/json"),
                        _ => (self.statement.clone(), "application/octet-stream"),
                    };
                    return match body {
                        Some(body) => {
                            Outcome::Response(Response { status: 200, headers: self.common(content_type, "no-store"), body })
                        }
                        None => self.text(404, "ct-wrap: the provider made no statement about this shell\n"),
                    };
                }
                match self.bundle.asset(name).filter(|_| get && !self.settings.kill) {
                    // Revalidated on every use: the names are stable, the content is what the
                    // page's SRI values and hashes say.
                    Some(asset) => Outcome::Response(Response {
                        status: 200,
                        headers: self.common(asset.content_type, "no-cache"),
                        body: asset.bytes.clone(),
                    }),
                    None => self.text(404, "ct-wrap: not found\n"),
                }
            }
        }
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

    #[test]
    fn the_shell_is_delivered_with_the_headers_it_depends_on() {
        let d = delivery(Settings::default());
        let page = response(d.respond("GET", "/.ct-wrap/", true));
        assert_eq!(page.status, 200);
        assert_eq!(page.body, b"content of index.html");
        let csp = page.header("content-security-policy").unwrap();
        assert!(csp.contains("script-src 'self' 'wasm-unsafe-eval'") && !csp.contains("unsafe-inline"), "{csp}");
        assert_eq!(page.header("cache-control"), Some("no-store"));
        assert_eq!(page.header("clear-site-data"), None);

        let worker = response(d.respond("GET", "/.ct-wrap/sw.js", false));
        assert_eq!(worker.header("service-worker-allowed"), Some("/"));
        assert_eq!(worker.header("content-type"), Some("text/javascript; charset=utf-8"));
        assert_eq!(worker.body, b"content of sw.js");

        let wasm = response(d.respond("GET", "/.ct-wrap/ct-wrap.wasm", false));
        assert_eq!(wasm.header("content-type"), Some("application/wasm"));
        assert_eq!(wasm.header("x-content-type-options"), Some("nosniff"));

        let control: serde_json::Value = serde_json::from_slice(&response(d.respond("GET", "/.ct-wrap/control", false)).body).unwrap();
        assert_eq!(control["kill"], false);
        assert_eq!(control["build"], "ab".repeat(32));
        assert_eq!(control["scriptCookies"], false, "script-visible cookies are off unless the provider asks");

        // The manifest and the operator's statement about it: what a browser checks the
        // delivered code against. Never cached; without a statement there is none to deliver.
        let manifest = response(d.respond("GET", "/.ct-wrap/manifest.json", false));
        assert_eq!((manifest.status, manifest.header("cache-control")), (200, Some("no-store")));
        assert_eq!(manifest.body, d.bundle().manifest());
        assert_eq!(response(d.respond("GET", "/.ct-wrap/shell.sig", false)).status, 404);
        let signed = d.clone().with_statement(b"statement".to_vec());
        let statement = response(signed.respond("GET", "/.ct-wrap/shell.sig", false));
        assert_eq!((statement.status, statement.header("cache-control")), (200, Some("no-store")));
        assert_eq!(statement.body, b"statement");
        let mut off = signed.clone();
        off.set_settings(Settings { kill: true, ..signed.settings().clone() });
        assert_eq!(response(off.respond("GET", "/.ct-wrap/shell.sig", false)).status, 404, "switched off: nothing of the shell");
        assert_eq!(response(off.respond("GET", "/.ct-wrap/manifest.json", false)).status, 404);
        assert_eq!(response(d.respond("GET", "/.ct-wrap/../etc/passwd", false)).status, 404);
        assert_eq!(response(d.respond("POST", "/.ct-wrap/sw.js", false)).status, 405);
    }

    #[test]
    fn the_application_is_never_answered_outside_the_tunnel() {
        let d = delivery(Settings::default());
        // A navigation anywhere gets the shell, which sets the browser up and reloads.
        let page = response(d.respond("GET", "/accounts/login", true));
        assert_eq!((page.status, page.body.as_slice()), (200, &b"content of index.html"[..]));
        // Anything else is refused: a script, an API call, a form post without the worker.
        assert_eq!(response(d.respond("GET", "/api/items", false)).status, 503);
        assert_eq!(response(d.respond("POST", "/accounts/login", true)).status, 503);
        // A path that only looks like the prefix is the application's.
        assert_eq!(response(d.respond("GET", "/.ct-wrapped", false)).status, 503);

        assert!(is_navigation(Some("text/html,application/xhtml+xml"), None));
        assert!(is_navigation(Some("*/*"), Some("navigate")));
        assert!(!is_navigation(Some("text/html"), Some("cors")), "Sec-Fetch-Mode decides where it exists");
        assert!(!is_navigation(Some("application/json"), None));
        assert!(!is_navigation(None, None));
    }

    #[test]
    fn provider_calls_are_routed_to_the_agent() {
        let d = delivery(Settings::default());
        assert_eq!(d.respond("GET", "/.ct-wrap/ws", false), Outcome::Provider(ProviderCall::Socket));
        assert_eq!(d.respond("GET", "/.ct-wrap/channel", false), Outcome::Provider(ProviderCall::Channel));
        assert_eq!(d.respond("POST", "/.ct-wrap/redeem", false), Outcome::Provider(ProviderCall::Redeem));
        assert_eq!(
            d.respond("GET", &format!("/.ct-wrap/invitation/{}", "0f".repeat(32)), false),
            Outcome::Provider(ProviderCall::Invitation { seed_commit: [0x0f; 32] })
        );
        assert_eq!(response(d.respond("GET", "/.ct-wrap/invitation/xyz", false)).status, 404);
        assert_eq!(response(d.respond("GET", "/.ct-wrap/redeem", false)).status, 405);
        assert_eq!(response(d.respond("POST", "/.ct-wrap/channel", false)).status, 405);
    }

    #[test]
    fn the_kill_switch_turns_every_answer_into_leave() {
        let d = delivery(Settings { kill: true, ..Settings::default() });
        let control = response(d.respond("GET", "/.ct-wrap/control", false));
        assert_eq!(serde_json::from_slice::<serde_json::Value>(&control.body).unwrap()["kill"], true);
        assert_eq!(control.header("clear-site-data"), Some("\"storage\""));

        let worker = response(d.respond("GET", "/.ct-wrap/sw.js", false));
        assert_eq!(worker.body, KILL_WORKER.as_bytes(), "the worker is replaced by the one that only leaves");
        assert!(KILL_WORKER.contains("registration.unregister()") && KILL_WORKER.contains("deleteDatabase('ct-wrap')"));
        assert!(KILL_WORKER.contains("clients.claim()"), "without claiming them it cannot reload the open pages");
        assert_eq!(worker.header("clear-site-data"), Some("\"storage\""));

        let page = response(d.respond("GET", "/anything", true));
        assert_eq!(page.status, 503);
        assert!(!page.body.windows(6).any(|w| w == b"script"), "the page of a switched-off access runs nothing");
        assert_eq!(page.header("clear-site-data"), Some("\"storage\""));

        for (method, path) in [("GET", "/.ct-wrap/ws"), ("GET", "/.ct-wrap/channel"), ("POST", "/.ct-wrap/redeem")] {
            assert_eq!(response(d.respond(method, path, false)).status, 503, "{method} {path}");
        }
        assert_eq!(response(d.respond("GET", &format!("/.ct-wrap/invitation/{}", "0f".repeat(32)), false)).status, 503);
        assert_eq!(response(d.respond("GET", "/.ct-wrap/ct-wrap.wasm", false)).status, 404, "no code is delivered");
    }
}
