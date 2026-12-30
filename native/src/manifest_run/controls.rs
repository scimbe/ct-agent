//! Run-time controls of the manifest pipeline (CADS-agent-marketplace ADR-0006, after hoop.dev):
//!
//! 1. **Audit before execution.** [`AuditLog`] appends one JSON line per decision, fsynced and
//!    hash-chained (`prev` is the sha256 of the line before). `manifest activate` writes the
//!    pre-execution record from inside `installer_engine::activate_gated`'s gate, so a record that
//!    cannot be written refuses the activation: an unrecorded start is the one an attacker wants.
//! 2. **Approval bound to the exact bytes, usable once.** [`Approval`] is an approver's ed25519
//!    signature over `manifest_id`, bundle sha256, a random `approval_id` and an expiry. The gate
//!    consumes it by creating `<work_dir>/.ct-agent-approvals/<approval_id>` exclusively. With
//!    `CT_MANIFEST_APPROVALS_REQUIRED=N`, N distinct approvers must each have approved (N of M);
//!    every approval offered is consumed.
//! 3. (`requires`, in `manifest-core`/`installer-engine`.)
//! 4. (`manifest reconcile`, in `super::reconcile`.)
//! 5. **`CT_MANIFEST_STRICT=1`** turns what is silently tolerated today into errors
//!    ([`strict_env_refusals`], unknown manifest keys).
//!
//! Nothing here has a default that loosens a control: approvals are off until
//! `CT_MANIFEST_APPROVERS` names an approver, and then the scope is a required choice.

use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::codec::{hex_decode, hex_encode};

/// Path of the audit log; default `<CT_MANIFEST_WORK_DIR>/.ct-agent-audit.jsonl`.
pub const AUDIT_LOG_ENV: &str = "CT_MANIFEST_AUDIT_LOG";
/// Who acts, as the audit log names them; default the process's user.
pub const PRINCIPAL_ENV: &str = "CT_MANIFEST_PRINCIPAL";
/// Comma-separated 64-hex approver public keys. Unset: approvals are off.
pub const APPROVERS_ENV: &str = "CT_MANIFEST_APPROVERS";
/// `all` or `risky`; required once approvers are named.
pub const APPROVAL_SCOPE_ENV: &str = "CT_MANIFEST_APPROVAL_SCOPE";
/// Comma-separated paths to approval JSON files `manifest approve` printed.
pub const APPROVAL_ENV: &str = "CT_MANIFEST_APPROVAL";
/// How many distinct approvers must approve (N of M); default 1, only with approvers named.
pub const APPROVALS_REQUIRED_ENV: &str = "CT_MANIFEST_APPROVALS_REQUIRED";
/// `manifest approve`: the approver's 64-hex ed25519 private key.
pub const APPROVER_KEY_ENV: &str = "CT_MANIFEST_APPROVER_KEY";
/// `manifest approve`: how long the approval stays usable, in seconds.
pub const APPROVAL_VALID_SECS_ENV: &str = "CT_MANIFEST_APPROVAL_VALID_SECS";
/// `1` turns tolerated deviations into errors.
pub const STRICT_ENV: &str = "CT_MANIFEST_STRICT";

/// The audit log's file name under `CT_MANIFEST_WORK_DIR`.
pub const AUDIT_FILE: &str = ".ct-agent-audit.jsonl";
/// The directory of consumed approvals under `CT_MANIFEST_WORK_DIR`.
pub const APPROVALS_DIR: &str = ".ct-agent-approvals";

/// The longest an approval may stay usable: a week. An approval is for one activation soon.
pub const MAX_APPROVAL_VALID_SECS: u64 = 7 * 24 * 3600;

const APPROVAL_DOMAIN: &[u8] = b"ct-manifest-approval:v1\0";
const GENESIS: &str = "0000000000000000000000000000000000000000000000000000000000000000";

// ---------------------------------------------------------------------------------------------
// 5. Strict mode
// ---------------------------------------------------------------------------------------------

/// `CT_MANIFEST_STRICT`: unset, empty or `0` is off, `1` is on, anything else is an error -- the
/// switch that makes misreadings errors must not itself be misread.
pub fn strict_from(f: &impl Fn(&str) -> Option<String>) -> Result<bool, String> {
    match f(STRICT_ENV).map(|v| v.trim().to_string()).as_deref() {
        None | Some("") | Some("0") => Ok(false),
        Some("1") => Ok(true),
        Some(other) => Err(format!("{STRICT_ENV}={other:?} is neither 1 nor 0")),
    }
}

/// What strict mode refuses in the environment of a manifest command (`harness` adds the harness
/// switches). Each entry names the variable and what it is read as today.
pub fn strict_env_refusals(f: &impl Fn(&str) -> Option<String>, harness: bool) -> Vec<String> {
    let mut refusals = Vec::new();
    let val = |k: &str| f(k).map(|v| v.trim().to_string()).filter(|v| !v.is_empty());
    if let Some(v) = val("CT_REQUIRE_BINARY_SANDBOX") {
        refusals.push(format!(
            "CT_REQUIRE_BINARY_SANDBOX={v:?} is deprecated (fail-closed is the default since #183; set to 1 it silently \
             overrides CT_ALLOW_UNSANDBOXED=1); remove it"
        ));
    }
    // Read by installer-engine as exactly `1`; anything else is silently off.
    let mut exact = vec![installer_engine::ALLOW_UNSANDBOXED_ENV];
    if harness {
        exact.extend(["CT_HARNESS_PLAN", "CT_HARNESS_ALLOW_UNMARKED_BUNDLE"]);
    }
    for k in exact {
        if let Some(v) = val(k) {
            if v != "1" && v != "0" {
                refusals.push(format!("{k}={v:?} is read as off (only exactly 1 turns it on)"));
            }
        }
    }
    if let Some(v) = val("CT_MANIFEST_ALLOW_LOCAL_PATH") {
        if crate::envflag::parse(Some(&v)).is_none() {
            refusals.push(format!("CT_MANIFEST_ALLOW_LOCAL_PATH={v:?} is not a recognized on/off value and is read as off"));
        }
    }
    if harness && val("CT_HARNESS_ALLOW_UNMARKED_BUNDLE").as_deref() == Some("1") {
        refusals.push(
            "CT_HARNESS_ALLOW_UNMARKED_BUNDLE=1 runs a bundle directory no activation marker binds to its manifest"
                .to_string(),
        );
    }
    refusals
}

/// The strict-mode check of a command's environment as one error.
pub fn check_strict_env(f: &impl Fn(&str) -> Option<String>, harness: bool) -> Result<bool, String> {
    let strict = strict_from(f)?;
    if strict {
        let refusals = strict_env_refusals(f, harness);
        if !refusals.is_empty() {
            return Err(format!("{STRICT_ENV}=1 refuses: {}", refusals.join("; ")));
        }
    }
    Ok(strict)
}

/// Strict mode's word on manifest keys this build does not read.
pub fn strict_unknown_fields_refusal(strict: bool, unknown: &[String]) -> Option<String> {
    (strict && !unknown.is_empty()).then(|| {
        format!(
            "{STRICT_ENV}=1 refuses a manifest with keys this build does not read: {unknown:?} (outside the signature, \
             so ignored otherwise)"
        )
    })
}

// ---------------------------------------------------------------------------------------------
// 1. Audit log
// ---------------------------------------------------------------------------------------------

/// Who acts and how that was established.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Principal {
    pub name: String,
    /// `env:CT_MANIFEST_PRINCIPAL`, `os_user` or `unknown`.
    pub source: &'static str,
}

impl Principal {
    /// The same principal, marked as acting through `ct-agent mcp --manifest`: the name stays as
    /// configured, `source` gets the prefix `mcp:` (`mcp:os_user`, ...). Set by the MCP tool
    /// path itself, never by a tool argument: the record says an MCP client drove it.
    pub fn via_mcp(self) -> Self {
        let source = match self.source {
            "env:CT_MANIFEST_PRINCIPAL" => "mcp:env:CT_MANIFEST_PRINCIPAL",
            "os_user" => "mcp:os_user",
            "unknown" => "mcp:unknown",
            s if s.starts_with("mcp") => s,
            _ => "mcp",
        };
        Self { source, ..self }
    }
}

/// `CT_MANIFEST_PRINCIPAL`, else the process's user (`USER`, `USERNAME`), else `unknown`.
pub fn principal_from(f: &impl Fn(&str) -> Option<String>) -> Principal {
    let val = |k: &str| f(k).map(|v| v.trim().to_string()).filter(|v| !v.is_empty());
    if let Some(name) = val(PRINCIPAL_ENV) {
        return Principal { name, source: "env:CT_MANIFEST_PRINCIPAL" };
    }
    if let Some(name) = val("USER").or_else(|| val("USERNAME")) {
        return Principal { name, source: "os_user" };
    }
    Principal { name: "unknown".to_string(), source: "unknown" }
}

/// `CT_MANIFEST_AUDIT_LOG`, else `<work_dir>/.ct-agent-audit.jsonl`.
pub fn audit_path_from(f: &impl Fn(&str) -> Option<String>, work_dir: &Path) -> PathBuf {
    match f(AUDIT_LOG_ENV).map(|v| v.trim().to_string()).filter(|v| !v.is_empty()) {
        Some(p) => PathBuf::from(p),
        None => work_dir.join(AUDIT_FILE),
    }
}

/// Where every audit record is also sent, so the log leaves the host (`https://`, or `http://`
/// to loopback only).
pub const AUDIT_FORWARD_URL_ENV: &str = "CT_MANIFEST_AUDIT_FORWARD_URL";
/// A file holding the bearer token the forward sends. SECRET (the file, not the variable).
pub const AUDIT_FORWARD_TOKEN_FILE_ENV: &str = "CT_MANIFEST_AUDIT_FORWARD_TOKEN_FILE";
/// The whole-request bound of one forward.
pub const AUDIT_FORWARD_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(5);

/// The off-host copy of the audit log: every appended record is POSTed here as JSON.
#[derive(Clone, PartialEq, Eq)]
pub struct AuditForward {
    pub url: String,
    /// `scheme://host[:port]` of `url`: the only part of it any message shows. Error texts
    /// become rejection reasons a bridge peer or MCP client reads and audit records; the path
    /// of a collector is the operator's business.
    origin: String,
    token: Option<String>,
}

impl std::fmt::Debug for AuditForward {
    /// Hand-written so the bearer token (and the URL's path) never appears in a `{cfg:?}` line.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AuditForward")
            .field("origin", &self.origin)
            .field("token", &self.token.as_ref().map(|_| "<redacted>"))
            .finish()
    }
}

/// `CT_MANIFEST_AUDIT_FORWARD_URL` and `CT_MANIFEST_AUDIT_FORWARD_TOKEN_FILE`. Unset: no forward.
/// A token file without a URL is an error (it would be ignored); a token file that cannot be
/// read, or is empty, is an error.
pub fn audit_forward_from(f: &impl Fn(&str) -> Option<String>) -> Result<Option<AuditForward>, String> {
    let val = |k: &str| f(k).map(|v| v.trim().to_string()).filter(|v| !v.is_empty());
    let (url, token_file) = (val(AUDIT_FORWARD_URL_ENV), val(AUDIT_FORWARD_TOKEN_FILE_ENV));
    let Some(url) = url else {
        if token_file.is_some() {
            return Err(format!(
                "{AUDIT_FORWARD_TOKEN_FILE_ENV} is set but {AUDIT_FORWARD_URL_ENV} is not -- name where the audit log \
                 is forwarded, or unset {AUDIT_FORWARD_TOKEN_FILE_ENV}"
            ));
        }
        return Ok(None);
    };
    let origin = require_forward_url(&url)?;
    let token = match token_file {
        None => None,
        Some(path) => {
            let raw = std::fs::read_to_string(&path)
                .map_err(|e| format!("read {AUDIT_FORWARD_TOKEN_FILE_ENV} {path}: {e}"))?;
            let token = raw.trim().to_string();
            if token.is_empty() {
                return Err(format!("{AUDIT_FORWARD_TOKEN_FILE_ENV} {path} is empty -- no bearer token to send"));
            }
            if !token.bytes().all(|b| b.is_ascii_graphic()) {
                return Err(format!(
                    "{AUDIT_FORWARD_TOKEN_FILE_ENV} {path}: the token must be one line of visible ASCII characters"
                ));
            }
            Some(token)
        }
    };
    Ok(Some(AuditForward { url, origin, token }))
}

/// `https://`, or `http://` only to loopback (the record and the token would otherwise cross the
/// network in cleartext); never credentials, a query or a fragment in the URL (a secret belongs
/// in the token file). Parsed with the same crate that sends. Returns `scheme://host[:port]`,
/// the only part of the URL any message -- these errors included -- shows.
fn require_forward_url(url: &str) -> Result<String, String> {
    let parsed = reqwest::Url::parse(url)
        .map_err(|e| format!("{AUDIT_FORWARD_URL_ENV} is not a valid URL ({e}; the value is not repeated here)"))?;
    let origin = parsed.origin().ascii_serialization();
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(format!(
            "{AUDIT_FORWARD_URL_ENV} must not carry credentials -- put the token in {AUDIT_FORWARD_TOKEN_FILE_ENV}"
        ));
    }
    if parsed.query().is_some() || parsed.fragment().is_some() {
        return Err(format!(
            "{AUDIT_FORWARD_URL_ENV} ({origin}) must not carry a query or a fragment -- a secret does not belong \
             in the URL; put the token in {AUDIT_FORWARD_TOKEN_FILE_ENV}"
        ));
    }
    if parsed.scheme() == "https" {
        return Ok(origin);
    }
    if parsed.scheme() == "http" {
        if let Some(host) = parsed.host_str() {
            let host = host.strip_prefix('[').and_then(|h| h.strip_suffix(']')).unwrap_or(host);
            if host == "localhost" || host == "127.0.0.1" || host == "::1" {
                return Ok(origin);
            }
        }
    }
    Err(format!(
        "{AUDIT_FORWARD_URL_ENV} must be https:// (got {origin}) -- the audit records and the bearer token would \
         otherwise cross the network in cleartext; http:// is allowed to 127.0.0.1, localhost or [::1] only"
    ))
}

impl AuditForward {
    /// POST `line` (one audit record) as `application/json`, bounded to
    /// [`AUDIT_FORWARD_TIMEOUT`]. A non-2xx answer is a failure; redirects are not followed (the
    /// token must not travel on). Runs on its own thread with its own runtime and an unpooled
    /// client, so it works from a blocking-pool thread, an async worker and plain code alike.
    pub fn send(&self, line: Vec<u8>) -> Result<(), String> {
        let (url, token) = (self.url.clone(), self.token.clone());
        let worker = std::thread::spawn(move || -> Result<(), String> {
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .map_err(|e| format!("start runtime: {e}"))?;
            rt.block_on(async move {
                let client = reqwest::Client::builder()
                    .connect_timeout(AUDIT_FORWARD_TIMEOUT)
                    .timeout(AUDIT_FORWARD_TIMEOUT)
                    .redirect(reqwest::redirect::Policy::none())
                    .pool_max_idle_per_host(0)
                    .user_agent(format!("ct-agent/{}", env!("CARGO_PKG_VERSION")))
                    .build()
                    .map_err(|e| format!("build client: {e}"))?;
                let mut req = client.post(&url).header(reqwest::header::CONTENT_TYPE, "application/json").body(line);
                if let Some(token) = &token {
                    req = req.bearer_auth(token);
                }
                // `without_url`: a reqwest error names the full URL otherwise.
                let resp = req.send().await.map_err(|e| format!("POST: {}", e.without_url()))?;
                let status = resp.status();
                if !status.is_success() {
                    return Err(format!("HTTP {status}"));
                }
                Ok(())
            })
        });
        worker.join().map_err(|_| "the forward thread panicked".to_string())?
    }
}

/// An append-only, hash-chained JSON-lines log. Every [`AuditLog::append`] takes an exclusive
/// lock on the file, reads the last line, and writes the next with `seq` and `prev` (sha256 of
/// the previous line, all zeros for the first) before `fsync`. The chain shows a removed or edited
/// line; it does not protect against replacing the whole file -- for that the log leaves the
/// host: with an [`AuditForward`] every record is also POSTed off the host.
#[derive(Debug, Clone)]
pub struct AuditLog {
    path: PathBuf,
    forward: Option<AuditForward>,
}

impl AuditLog {
    pub fn new(path: PathBuf) -> Self {
        Self { path, forward: None }
    }

    /// The same log, with every record also sent to `forward` (when `Some`).
    pub fn with_forward(mut self, forward: Option<AuditForward>) -> Self {
        self.forward = forward;
        self
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Append `record` (an object; `seq`, `prev` and `ts` are set here), then forward it when a
    /// forward is configured. Errors name the path; a record written locally but not forwarded is
    /// an error too, so a pre-execution record whose forward fails refuses the execution, while
    /// callers recording a result only warn.
    pub fn append(&self, record: serde_json::Value, now: u64) -> Result<(), String> {
        let line = self.append_local(record, now)?;
        match &self.forward {
            None => Ok(()),
            Some(fwd) => fwd.send(line).map_err(|e| {
                format!(
                    "audit log {}: the record was written locally but not forwarded to {AUDIT_FORWARD_URL_ENV} {}: {e}",
                    self.path.display(),
                    fwd.origin
                )
            }),
        }
    }

    /// The local half of [`AuditLog::append`]; returns the line written (without its newline).
    /// The file (and its lock) is released before anything is forwarded.
    fn append_local(&self, record: serde_json::Value, now: u64) -> Result<Vec<u8>, String> {
        self.append_local_with(record, now, &|file, line| file.write_all(line))
    }

    /// [`AuditLog::append_local`] with the write itself injected, so a test can fail it halfway.
    /// A write (or fsync) that fails truncates the file back to its length before the line: a
    /// half-written line without its newline would refuse every later append.
    fn append_local_with(
        &self,
        mut record: serde_json::Value,
        now: u64,
        write: &dyn Fn(&mut std::fs::File, &[u8]) -> std::io::Result<()>,
    ) -> Result<Vec<u8>, String> {
        let at = || format!("audit log {}", self.path.display());
        if let Some(dir) = self.path.parent().filter(|d| !d.as_os_str().is_empty()) {
            std::fs::create_dir_all(dir).map_err(|e| format!("{}: create directory: {e}", at()))?;
        }
        let mut options = std::fs::OpenOptions::new();
        options.read(true).append(true).create(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let mut file = options.open(&self.path).map_err(|e| format!("{}: open: {e}", at()))?;
        file.lock().map_err(|e| format!("{}: lock: {e}", at()))?;
        let (seq, prev, old_len) = last_link(&mut file).map_err(|e| format!("{}: {e}", at()))?;
        bound_record(&mut record);
        let obj = record.as_object_mut().ok_or_else(|| format!("{}: a record must be a JSON object", at()))?;
        obj.insert("seq".into(), serde_json::json!(seq));
        obj.insert("prev".into(), serde_json::json!(prev));
        obj.insert("ts".into(), serde_json::json!(now));
        let mut line = serde_json::to_vec(&record).map_err(|e| format!("{}: serialize: {e}", at()))?;
        line.push(b'\n');
        let written = write(&mut file, &line)
            .map_err(|e| format!("write: {e}"))
            .and_then(|()| file.sync_data().map_err(|e| format!("fsync: {e}")));
        if let Err(e) = written {
            // Still under the lock: nobody else appended in between.
            let rolled_back = file.set_len(old_len).and_then(|()| file.sync_data());
            return Err(match rolled_back {
                Ok(()) => format!("{}: {e} (the partial line was removed)", at()),
                Err(r) => format!("{}: {e}; removing the partial line failed too: {r}", at()),
            });
        }
        drop(file);
        line.pop();
        Ok(line)
    }
}

/// The longest a foreign text (a reason, a detail, a name or version from a manifest) is in an
/// audit record, in characters; the rest is cut with a note of how much.
pub const AUDIT_TEXT_MAX: usize = 500;
/// The most entries a foreign list (the unknown keys of a manifest) keeps in an audit record.
pub const AUDIT_LIST_MAX: usize = 32;
/// The longest one entry of such a list is, in characters.
pub const AUDIT_LIST_ITEM_MAX: usize = 128;
/// Whatever field it is in, no string of a record is longer than this, in characters ...
const AUDIT_BACKSTOP_TEXT: usize = 2048;
/// ... and no array has more entries: so no record can grow a line [`last_link`] cannot read.
const AUDIT_BACKSTOP_ITEMS: usize = 64;
/// The longest last line [`last_link`] reads back; a line beyond it is not one this code wrote.
const AUDIT_MAX_LINE: u64 = 16 * 1024 * 1024;

/// `s`, cut to `max` characters with a note of how many more there were.
fn cap_chars(s: &str, max: usize) -> String {
    match s.char_indices().nth(max) {
        None => s.to_string(),
        Some((i, _)) => format!("{}... [{} more characters cut]", &s[..i], s[i..].chars().count()),
    }
}

/// A foreign text as an audit record carries it: at most [`AUDIT_TEXT_MAX`] characters.
pub fn audit_text(s: &str) -> String {
    cap_chars(s, AUDIT_TEXT_MAX)
}

/// A foreign list as an audit record carries it: at most [`AUDIT_LIST_MAX`] entries of at most
/// [`AUDIT_LIST_ITEM_MAX`] characters, and how many entries were left out.
pub fn audit_list(items: &[String]) -> (serde_json::Value, usize) {
    let kept: Vec<String> = items.iter().take(AUDIT_LIST_MAX).map(|s| cap_chars(s, AUDIT_LIST_ITEM_MAX)).collect();
    (kept.into(), items.len().saturating_sub(AUDIT_LIST_MAX))
}

/// The backstop every record passes before it is written: strings cut to
/// [`AUDIT_BACKSTOP_TEXT`] characters, arrays to [`AUDIT_BACKSTOP_ITEMS`] entries (plus one
/// note of how many were cut), at every depth. Callers cap foreign fields tighter themselves
/// ([`audit_text`], [`audit_list`]); this only guarantees a bounded line whatever they forgot.
fn bound_record(v: &mut serde_json::Value) {
    match v {
        serde_json::Value::String(s) => {
            if s.chars().nth(AUDIT_BACKSTOP_TEXT).is_some() {
                *s = cap_chars(s, AUDIT_BACKSTOP_TEXT);
            }
        }
        serde_json::Value::Array(a) => {
            a.iter_mut().for_each(bound_record);
            if a.len() > AUDIT_BACKSTOP_ITEMS {
                let cut = a.len() - AUDIT_BACKSTOP_ITEMS;
                a.truncate(AUDIT_BACKSTOP_ITEMS);
                a.push(format!("... [{cut} more entries cut]").into());
            }
        }
        serde_json::Value::Object(m) => m.values_mut().for_each(bound_record),
        _ => {}
    }
}

/// The `seq` and `prev` the next line gets, and the file's length: read the file backwards, in
/// chunks, until the newline before its last line (at most [`AUDIT_MAX_LINE`] back).
fn last_link(file: &mut std::fs::File) -> Result<(u64, String, u64), String> {
    const CHUNK: u64 = 64 * 1024;
    let len = file.seek(SeekFrom::End(0)).map_err(|e| format!("seek: {e}"))?;
    if len == 0 {
        return Ok((0, GENESIS.to_string(), 0));
    }
    let mut end_byte = [0u8; 1];
    file.seek(SeekFrom::Start(len - 1)).map_err(|e| format!("seek: {e}"))?;
    file.read_exact(&mut end_byte).map_err(|e| format!("read: {e}"))?;
    if end_byte[0] != b'\n' {
        return Err("the last line is incomplete (no trailing newline)".to_string());
    }
    // The last line is [start, body_end); the chunks are collected back to front.
    let body_end = len - 1;
    let mut pos = body_end;
    let mut chunks: Vec<Vec<u8>> = Vec::new();
    while pos > 0 {
        if body_end - pos >= AUDIT_MAX_LINE {
            return Err(format!(
                "the last line is longer than {} MiB -- not a record this log writes",
                AUDIT_MAX_LINE / (1024 * 1024)
            ));
        }
        let n = CHUNK.min(pos);
        let mut chunk = vec![0u8; n as usize];
        file.seek(SeekFrom::Start(pos - n)).map_err(|e| format!("seek: {e}"))?;
        file.read_exact(&mut chunk).map_err(|e| format!("read: {e}"))?;
        pos -= n;
        if let Some(i) = chunk.iter().rposition(|b| *b == b'\n') {
            chunks.push(chunk.split_off(i + 1));
            break;
        }
        chunks.push(chunk);
    }
    let last: Vec<u8> = chunks.into_iter().rev().flatten().collect();
    if last.len() as u64 > AUDIT_MAX_LINE {
        return Err(format!(
            "the last line is longer than {} MiB -- not a record this log writes",
            AUDIT_MAX_LINE / (1024 * 1024)
        ));
    }
    let seq = serde_json::from_slice::<serde_json::Value>(&last)
        .ok()
        .and_then(|v| v.get("seq").and_then(|s| s.as_u64()))
        .ok_or("the last line is not an audit record")?;
    Ok((seq + 1, hex_encode(&Sha256::digest(&last)), len))
}

/// Check a log's chain: every line's `seq` counts up from 0 and its `prev` is the sha256 of the
/// line before. Returns the number of records.
pub fn verify_audit_chain(path: &Path) -> Result<u64, String> {
    let raw = std::fs::read(path).map_err(|e| format!("read {}: {e}", path.display()))?;
    let mut prev = GENESIS.to_string();
    let mut n = 0u64;
    for line in raw.split(|b| *b == b'\n').filter(|l| !l.is_empty()) {
        let v: serde_json::Value = serde_json::from_slice(line).map_err(|e| format!("record {n}: {e}"))?;
        if v.get("seq").and_then(|s| s.as_u64()) != Some(n) {
            return Err(format!("record {n}: seq is {:?}", v.get("seq")));
        }
        if v.get("prev").and_then(|p| p.as_str()) != Some(prev.as_str()) {
            return Err(format!("record {n}: prev does not match the line before"));
        }
        prev = hex_encode(&Sha256::digest(line));
        n += 1;
    }
    Ok(n)
}

// ---------------------------------------------------------------------------------------------
// 2. Approvals
// ---------------------------------------------------------------------------------------------

/// What `manifest approve` prints and `CT_MANIFEST_APPROVAL` points at.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Approval {
    /// 32-hex random identifier; consumed once.
    pub approval_id: String,
    /// 64-hex `manifest_id` approved.
    pub manifest_id: String,
    /// 64-hex sha256 of the bundle approved.
    pub bundle_sha256: String,
    /// Unix seconds after which the approval is void.
    pub expires_at: u64,
    /// 64-hex public key of the approver.
    pub approver_pubkey: String,
    /// 128-hex ed25519 signature over the approval's preimage.
    pub signature: String,
}

fn approval_preimage(approval_id: &[u8; 16], manifest_id: &[u8; 32], bundle_sha256: &[u8; 32], expires_at: u64) -> Vec<u8> {
    let mut p = Vec::with_capacity(APPROVAL_DOMAIN.len() + 16 + 32 + 32 + 8);
    p.extend_from_slice(APPROVAL_DOMAIN);
    p.extend_from_slice(approval_id);
    p.extend_from_slice(manifest_id);
    p.extend_from_slice(bundle_sha256);
    p.extend_from_slice(&expires_at.to_be_bytes());
    p
}

/// Sign an approval of exactly `manifest_id` with exactly `bundle_sha256`.
pub fn sign_approval(
    key: &SigningKey,
    approval_id: [u8; 16],
    manifest_id: &[u8; 32],
    bundle_sha256: &[u8; 32],
    expires_at: u64,
) -> Approval {
    let sig = key.sign(&approval_preimage(&approval_id, manifest_id, bundle_sha256, expires_at));
    Approval {
        approval_id: hex_encode(&approval_id),
        manifest_id: hex_encode(manifest_id),
        bundle_sha256: hex_encode(bundle_sha256),
        expires_at,
        approver_pubkey: hex_encode(&key.verifying_key().to_bytes()),
        signature: hex_encode(&sig.to_bytes()),
    }
}

/// Check `approval` for `manifest_id_hex` with `bundle_sha256_hex` at `now`, signed by one of
/// `approvers`. Does not consume it.
pub fn verify_approval(
    approval: &Approval,
    approvers: &[[u8; 32]],
    manifest_id_hex: &str,
    bundle_sha256_hex: &str,
    now: u64,
) -> Result<(), String> {
    let id: [u8; 16] = hex_decode(&approval.approval_id).ok_or("approval_id is not 32 hex")?;
    let manifest_id: [u8; 32] = hex_decode(&approval.manifest_id).ok_or("manifest_id is not 64 hex")?;
    let bundle: [u8; 32] = hex_decode(&approval.bundle_sha256).ok_or("bundle_sha256 is not 64 hex")?;
    let approver: [u8; 32] = hex_decode(&approval.approver_pubkey).ok_or("approver_pubkey is not 64 hex")?;
    let sig: [u8; 64] = hex_decode(&approval.signature).ok_or("signature is not 128 hex")?;
    if !approvers.contains(&approver) {
        return Err(format!("approver {} is not in {APPROVERS_ENV}", approval.approver_pubkey));
    }
    if !approval.manifest_id.eq_ignore_ascii_case(manifest_id_hex) {
        return Err(format!("the approval is for manifest {}, not {manifest_id_hex}", approval.manifest_id));
    }
    if !approval.bundle_sha256.eq_ignore_ascii_case(bundle_sha256_hex) {
        return Err(format!("the approval is for bundle {}, not {bundle_sha256_hex}", approval.bundle_sha256));
    }
    if now >= approval.expires_at {
        return Err(format!("the approval expired at {}", approval.expires_at));
    }
    let vk = VerifyingKey::from_bytes(&approver).map_err(|_| "approver_pubkey is not a valid ed25519 key")?;
    vk.verify(&approval_preimage(&id, &manifest_id, &bundle, approval.expires_at), &Signature::from_bytes(&sig))
        .map_err(|_| "the approval's signature does not verify".to_string())
}

/// The first of `approvals` already consumed under `approvals_dir`, as the refusal. Checks only;
/// [`consume_approval`]'s exclusive create stays the authority (a race is caught there).
pub fn spent_approval(approvals_dir: &Path, approvals: &[Approval]) -> Option<String> {
    approvals
        .iter()
        .find(|a| {
            hex_decode::<16>(&a.approval_id).is_some_and(|id| approvals_dir.join(hex_encode(&id)).exists())
        })
        .map(|a| format!("approval {} was already used (each approval admits one activation)", a.approval_id))
}

/// Consume every one of `approvals`: first refuse if any is already spent (so re-presenting a
/// spent approval burns none of the others), then consume each, in ONE fixed order (by
/// `approval_id`, whatever order they were offered in). Two activations racing over overlapping
/// sets therefore meet at the same first contested approval: one gets it, the other stops there
/// before burning an approval of the winner's set. An approval consumed before a later one
/// loses a race stays spent (ADR-0006: consumed means consumed).
pub fn consume_approvals(approvals_dir: &Path, approvals: &[Approval], now: u64) -> Result<(), String> {
    if let Some(spent) = spent_approval(approvals_dir, approvals) {
        return Err(spent);
    }
    let mut ordered: Vec<&Approval> = approvals.iter().collect();
    ordered.sort_by_key(|a| a.approval_id.to_ascii_lowercase());
    ordered.into_iter().try_for_each(|a| consume_approval(approvals_dir, a, now))
}

/// Consume `approval_id` under `approvals_dir`: exclusive create, so a second use fails.
pub fn consume_approval(approvals_dir: &Path, approval: &Approval, now: u64) -> Result<(), String> {
    let id: [u8; 16] = hex_decode(&approval.approval_id).ok_or("approval_id is not 32 hex")?;
    std::fs::create_dir_all(approvals_dir).map_err(|e| format!("create {}: {e}", approvals_dir.display()))?;
    let path = approvals_dir.join(hex_encode(&id));
    let mut file = match std::fs::OpenOptions::new().write(true).create_new(true).open(&path) {
        Ok(f) => f,
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
            return Err(format!("approval {} was already used (each approval admits one activation)", approval.approval_id))
        }
        Err(e) => return Err(format!("record approval {}: {e}", path.display())),
    };
    let body = serde_json::json!({ "manifest_id": approval.manifest_id, "used_at": now });
    file.write_all(body.to_string().as_bytes())
        .and_then(|_| file.sync_data())
        .map_err(|e| format!("record approval {}: {e}", path.display()))
}

/// Which activations need an approval.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ApprovalScope {
    /// Every activation.
    All,
    /// Activations `installer_engine::approval_reasons` names a reason for.
    Risky,
}

/// The approval configuration of an activation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ApprovalPolicy {
    /// No approvers named: no approval is asked for (the audit log says so).
    NotConfigured,
    Required {
        /// Distinct approver public keys (`CT_MANIFEST_APPROVERS`, duplicates removed).
        approvers: Vec<[u8; 32]>,
        scope: ApprovalScope,
        /// The approval files offered (`CT_MANIFEST_APPROVAL`, comma-separated), in order.
        approvals: Vec<PathBuf>,
        /// How many DISTINCT approvers must approve (`CT_MANIFEST_APPROVALS_REQUIRED`, default 1).
        required: usize,
    },
}

/// Read the approval configuration. A scope, an approval or a required count without approvers
/// is an error: it would be ignored.
pub fn approval_policy_from(f: &impl Fn(&str) -> Option<String>) -> Result<ApprovalPolicy, String> {
    let val = |k: &str| f(k).map(|v| v.trim().to_string()).filter(|v| !v.is_empty());
    let Some(list) = val(APPROVERS_ENV) else {
        for k in [APPROVAL_SCOPE_ENV, APPROVAL_ENV, APPROVALS_REQUIRED_ENV] {
            if val(k).is_some() {
                return Err(format!("{k} is set but {APPROVERS_ENV} is not -- name the approvers, or unset {k}"));
            }
        }
        return Ok(ApprovalPolicy::NotConfigured);
    };
    let mut approvers = Vec::new();
    for item in list.split(',').map(str::trim).filter(|s| !s.is_empty()) {
        let key = hex_decode::<32>(item).ok_or_else(|| format!("{APPROVERS_ENV}: {item:?} is not 64 hex"))?;
        if !approvers.contains(&key) {
            approvers.push(key);
        }
    }
    if approvers.is_empty() {
        return Err(format!("{APPROVERS_ENV} names no approver"));
    }
    let required = match val(APPROVALS_REQUIRED_ENV) {
        None => 1,
        Some(v) => match v.parse::<usize>() {
            Ok(n) if n >= 1 && n <= approvers.len() => n,
            Ok(n) if n >= 1 => {
                return Err(format!(
                    "{APPROVALS_REQUIRED_ENV}={n} but {APPROVERS_ENV} names only {} distinct approver(s) -- no \
                     activation could ever be approved; name more approvers, or lower {APPROVALS_REQUIRED_ENV}",
                    approvers.len()
                ))
            }
            _ => return Err(format!("{APPROVALS_REQUIRED_ENV}={v:?} is not a whole number of at least 1")),
        },
    };
    let approvals = val(APPROVAL_ENV).map(|v| split_paths(&v)).unwrap_or_default();
    let scope = match val(APPROVAL_SCOPE_ENV).as_deref() {
        Some("all") => ApprovalScope::All,
        Some("risky") => ApprovalScope::Risky,
        Some(other) => return Err(format!("{APPROVAL_SCOPE_ENV}={other:?} is neither all nor risky")),
        None => {
            return Err(format!(
                "{APPROVAL_SCOPE_ENV} required once {APPROVERS_ENV} is set (all: every activation; risky: those \
                 installer-engine names a reason for, today Binary manifests)"
            ))
        }
    };
    Ok(ApprovalPolicy::Required { approvers, scope, approvals, required })
}

/// `CT_MANIFEST_APPROVAL`'s comma-separated paths, blanks dropped.
fn split_paths(s: &str) -> Vec<PathBuf> {
    s.split(',').map(str::trim).filter(|p| !p.is_empty()).map(PathBuf::from).collect()
}

/// What the gate concluded about approval, for the audit record.
#[derive(Debug, Clone)]
pub struct ApprovalCheck {
    /// The audit record's `approval` object.
    pub record: serde_json::Value,
    /// Every approval offered (each verified, one per `approval_id`), all consumed when the
    /// activation goes ahead -- also those of an approver who already counted.
    pub to_consume: Vec<Approval>,
}

/// Decide approval for an activation of `manifest_id_hex` with `bundle_sha256_hex`, given the
/// engine's `reasons`. `Err` is the refusal. Consumes nothing.
pub fn check_approval(
    policy: &ApprovalPolicy,
    reasons: &[String],
    manifest_id_hex: &str,
    bundle_sha256_hex: &str,
    now: u64,
) -> Result<ApprovalCheck, String> {
    let ApprovalPolicy::Required { approvers, scope, approvals, required } = policy else {
        return Ok(ApprovalCheck { record: serde_json::json!({ "mode": "not_configured" }), to_consume: Vec::new() });
    };
    let scope_word = if *scope == ApprovalScope::All { "all" } else { "risky" };
    if *scope == ApprovalScope::Risky && reasons.is_empty() {
        return Ok(ApprovalCheck {
            record: serde_json::json!({ "mode": "not_needed", "scope": scope_word }),
            to_consume: Vec::new(),
        });
    }
    let why = if reasons.is_empty() { format!("{APPROVAL_SCOPE_ENV}=all") } else { reasons.join(", ") };
    let who = if *required == 1 {
        "an approver runs".to_string()
    } else {
        format!("{required} distinct approvers of {APPROVERS_ENV} each run")
    };
    if approvals.is_empty() {
        return Err(format!(
            "approval required ({why}) but {APPROVAL_ENV} is not set -- {who} `ct-agent manifest approve` for manifest \
             {manifest_id_hex} with bundle {bundle_sha256_hex}"
        ));
    }
    // Every approval offered must verify: one that does not is refused, never skipped, so a
    // wrong file is noticed rather than silently made up for by the others.
    let mut verified: Vec<Approval> = Vec::new();
    for path in approvals {
        let raw = std::fs::read(path).map_err(|e| format!("read {APPROVAL_ENV} {}: {e}", path.display()))?;
        let parsed: Approval = serde_json::from_slice(&raw)
            .map_err(|e| format!("{APPROVAL_ENV} {} is not an approval: {e}", path.display()))?;
        verify_approval(&parsed, approvers, manifest_id_hex, bundle_sha256_hex, now)
            .map_err(|e| format!("approval refused ({why}): {} ({}): {e}", path.display(), parsed.approval_id))?;
        // The same approval offered twice is one approval.
        if !verified.iter().any(|v| v.approval_id.eq_ignore_ascii_case(&parsed.approval_id)) {
            verified.push(parsed);
        }
    }
    // N of M: what counts is distinct approvers; a second approval of the same approver adds
    // nothing (it is still consumed).
    let mut distinct: Vec<String> = Vec::new();
    for a in &verified {
        let key = a.approver_pubkey.to_ascii_lowercase();
        if !distinct.contains(&key) {
            distinct.push(key);
        }
    }
    if distinct.len() < *required {
        return Err(format!(
            "approval refused ({why}): {required} distinct approvers required ({APPROVALS_REQUIRED_ENV}), {} \
             approved ({}) -- {who} `ct-agent manifest approve` for manifest {manifest_id_hex} with bundle \
             {bundle_sha256_hex}, and {APPROVAL_ENV} lists every approval file",
            distinct.len(),
            distinct.join(", ")
        ));
    }
    Ok(ApprovalCheck {
        record: serde_json::json!({
            "mode": "approved",
            "scope": scope_word,
            "required": required,
            "approval_ids": verified.iter().map(|a| a.approval_id.clone()).collect::<Vec<_>>(),
            "approvers": distinct,
        }),
        to_consume: verified,
    })
}

/// A loopback HTTP server for forward tests, on its own thread (so a test blocking on a forward
/// never starves it): answers every request with one fixed status, keeps what it was sent.
#[cfg(test)]
pub(crate) mod forward_sink {
    use std::io::{Read, Write};
    use std::sync::{Arc, Mutex};

    /// One request as the sink saw it.
    #[derive(Debug, Clone)]
    pub(crate) struct Seen {
        pub(crate) authorization: Option<String>,
        pub(crate) content_type: Option<String>,
        pub(crate) body: Vec<u8>,
    }

    pub(crate) struct Sink {
        pub(crate) url: String,
        pub(crate) seen: Arc<Mutex<Vec<Seen>>>,
    }

    impl Sink {
        pub(crate) fn bodies(&self) -> Vec<serde_json::Value> {
            self.seen.lock().unwrap().iter().map(|s| serde_json::from_slice(&s.body).unwrap()).collect()
        }
    }

    pub(crate) fn start(status: u16) -> Sink {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}/audit", listener.local_addr().unwrap());
        let seen = Arc::new(Mutex::new(Vec::new()));
        let keep = seen.clone();
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                let Ok(mut s) = stream else { continue };
                let _ = s.set_read_timeout(Some(std::time::Duration::from_secs(5)));
                let mut buf = Vec::new();
                let mut chunk = [0u8; 4096];
                let head_end = loop {
                    if let Some(i) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                        break Some(i + 4);
                    }
                    match s.read(&mut chunk) {
                        Ok(0) | Err(_) => break None,
                        Ok(n) => buf.extend_from_slice(&chunk[..n]),
                    }
                };
                let Some(head_end) = head_end else { continue };
                let head = String::from_utf8_lossy(&buf[..head_end]).to_string();
                let header = |name: &str| {
                    head.lines()
                        .find_map(|l| l.split_once(':').filter(|(k, _)| k.eq_ignore_ascii_case(name)).map(|(_, v)| v.trim().to_string()))
                };
                let len: usize = header("content-length").and_then(|v| v.parse().ok()).unwrap_or(0);
                while buf.len() < head_end + len {
                    match s.read(&mut chunk) {
                        Ok(0) | Err(_) => break,
                        Ok(n) => buf.extend_from_slice(&chunk[..n]),
                    }
                }
                let end = buf.len().min(head_end + len);
                keep.lock().unwrap().push(Seen {
                    authorization: header("authorization"),
                    content_type: header("content-type"),
                    body: buf[head_end..end].to_vec(),
                });
                let _ = s.write_all(format!("HTTP/1.1 {status} X\r\ncontent-length: 0\r\nconnection: close\r\n\r\n").as_bytes());
            }
        });
        Sink { url, seen }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    #[test]
    fn the_forward_is_https_or_loopback_http_and_its_token_comes_from_a_file() {
        assert_eq!(audit_forward_from(&env(&[])).unwrap(), None);
        let dir = tempfile::tempdir().unwrap();
        let token = dir.path().join("token");
        std::fs::write(&token, "s3cr3t-token\n").unwrap();
        let token = token.to_str().unwrap();
        assert!(audit_forward_from(&env(&[(AUDIT_FORWARD_TOKEN_FILE_ENV, token)])).unwrap_err().contains(AUDIT_FORWARD_URL_ENV));
        for ok in ["https://logs.example/ingest", "http://127.0.0.1:9000/a", "http://localhost/a", "http://[::1]:1/a"] {
            assert!(audit_forward_from(&env(&[(AUDIT_FORWARD_URL_ENV, ok)])).unwrap().is_some(), "{ok}");
        }
        for bad in [
            "http://logs.example/a",
            "http://127.0.0.1.evil.example/",
            "ftp://x/",
            "https://u:p@logs.example/",
            "not a url",
            "https://logs.example/ingest?key=s3cr3t",
            "https://logs.example/ingest?",
            "https://logs.example/ingest#s3cr3t",
        ] {
            let err = audit_forward_from(&env(&[(AUDIT_FORWARD_URL_ENV, bad)])).unwrap_err();
            assert!(err.contains(AUDIT_FORWARD_URL_ENV), "{bad}: {err}");
            assert!(!err.contains("s3cr3t") && !err.contains("/ingest") && !err.contains("u:p"), "the URL is not echoed: {err}");
        }
        assert!(audit_forward_from(&env(&[(AUDIT_FORWARD_URL_ENV, "https://l.example/a?b=c")])).unwrap_err().contains("query"));
        let fwd = audit_forward_from(&env(&[(AUDIT_FORWARD_URL_ENV, "https://l.example/"), (AUDIT_FORWARD_TOKEN_FILE_ENV, token)]))
            .unwrap()
            .unwrap();
        assert!(!format!("{fwd:?}").contains("s3cr3t"), "the token never reaches Debug");
        let with_path = audit_forward_from(&env(&[(AUDIT_FORWARD_URL_ENV, "https://l.example:8443/tenant-7/ingest")])).unwrap().unwrap();
        assert_eq!(with_path.origin, "https://l.example:8443");
        assert!(!format!("{with_path:?}").contains("tenant-7"), "Debug shows the origin only");
        let empty = dir.path().join("empty");
        std::fs::write(&empty, " \n").unwrap();
        let pairs = [(AUDIT_FORWARD_URL_ENV, "https://l.example/"), (AUDIT_FORWARD_TOKEN_FILE_ENV, empty.to_str().unwrap())];
        assert!(audit_forward_from(&env(&pairs)).unwrap_err().contains("empty"));
        let missing = [(AUDIT_FORWARD_URL_ENV, "https://l.example/"), (AUDIT_FORWARD_TOKEN_FILE_ENV, "/nonexistent/token")];
        assert!(audit_forward_from(&env(&missing)).unwrap_err().contains(AUDIT_FORWARD_TOKEN_FILE_ENV));
    }

    #[test]
    fn every_record_is_forwarded_as_written_and_a_failed_forward_is_an_error() {
        let sink = forward_sink::start(200);
        let dir = tempfile::tempdir().unwrap();
        let token = dir.path().join("token");
        std::fs::write(&token, "tok-1\n").unwrap();
        let fwd = audit_forward_from(&env(&[(AUDIT_FORWARD_URL_ENV, &sink.url), (AUDIT_FORWARD_TOKEN_FILE_ENV, token.to_str().unwrap())]))
            .unwrap();
        let log = AuditLog::new(dir.path().join("audit.jsonl")).with_forward(fwd);
        for i in 0..3 {
            log.append(serde_json::json!({ "event": "test", "i": i }), 10 + i).unwrap();
        }
        let lines: Vec<serde_json::Value> =
            std::fs::read_to_string(log.path()).unwrap().lines().map(|l| serde_json::from_str(l).unwrap()).collect();
        assert_eq!(sink.bodies(), lines, "the same records, seq/prev/ts included");
        let seen = sink.seen.lock().unwrap().clone();
        assert!(seen.iter().all(|s| s.authorization.as_deref() == Some("Bearer tok-1")), "{seen:?}");
        assert!(seen.iter().all(|s| s.content_type.as_deref() == Some("application/json")), "{seen:?}");

        let refusing = forward_sink::start(500);
        let log = log.with_forward(audit_forward_from(&env(&[(AUDIT_FORWARD_URL_ENV, &refusing.url)])).unwrap());
        let err = log.append(serde_json::json!({ "event": "test", "i": 3 }), 13).unwrap_err();
        assert!(err.contains("written locally but not forwarded") && err.contains("HTTP 500"), "{err}");
        assert!(err.contains("http://127.0.0.1:") && !err.contains(&refusing.url), "only scheme, host and port: {err}");
        assert_eq!(verify_audit_chain(log.path()).unwrap(), 4, "the local record is kept, chain intact");

        // Nobody listening: an error too, well within the bound.
        let closed = std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap();
        let log = log.with_forward(audit_forward_from(&env(&[(AUDIT_FORWARD_URL_ENV, &format!("http://{closed}/"))])).unwrap());
        let started = std::time::Instant::now();
        let err = log.append(serde_json::json!({}), 14).unwrap_err();
        assert!(err.contains("not forwarded"), "{err}");
        assert!(!err.contains(&format!("{closed}/")), "the reqwest error carries no URL: {err}");
        assert!(started.elapsed() < AUDIT_FORWARD_TIMEOUT * 2);
    }

    fn env(pairs: &[(&str, &str)]) -> impl Fn(&str) -> Option<String> {
        let m: HashMap<String, String> = pairs.iter().map(|(k, v)| (k.to_string(), v.to_string())).collect();
        move |k: &str| m.get(k).cloned()
    }

    #[test]
    fn strict_is_one_or_zero_and_names_each_misreading() {
        assert!(!strict_from(&env(&[])).unwrap());
        assert!(strict_from(&env(&[(STRICT_ENV, "1")])).unwrap());
        assert!(!strict_from(&env(&[(STRICT_ENV, "0")])).unwrap());
        assert!(strict_from(&env(&[(STRICT_ENV, "yes")])).is_err());
        let f = env(&[
            (STRICT_ENV, "1"),
            ("CT_REQUIRE_BINARY_SANDBOX", "1"),
            ("CT_ALLOW_UNSANDBOXED", "true"),
            ("CT_MANIFEST_ALLOW_LOCAL_PATH", "maybe"),
        ]);
        let r = strict_env_refusals(&f, false);
        assert_eq!(r.len(), 3, "{r:?}");
        assert!(check_strict_env(&f, false).unwrap_err().contains("CT_ALLOW_UNSANDBOXED=\"true\" is read as off"));
        let explicit = env(&[(STRICT_ENV, "1"), ("CT_ALLOW_UNSANDBOXED", "1"), ("CT_MANIFEST_ALLOW_LOCAL_PATH", "1")]);
        assert!(check_strict_env(&explicit, false).unwrap(), "explicit decisions stay allowed");
        let unmarked = env(&[(STRICT_ENV, "1"), ("CT_HARNESS_ALLOW_UNMARKED_BUNDLE", "1")]);
        assert!(check_strict_env(&unmarked, false).is_ok(), "only the harness reads it");
        assert!(check_strict_env(&unmarked, true).unwrap_err().contains("no activation marker"));
        assert!(check_strict_env(&env(&[("CT_ALLOW_UNSANDBOXED", "true")]), false).is_ok(), "without strict: as before");
    }

    #[test]
    fn the_audit_log_chains_every_record_and_a_change_breaks_the_chain() {
        let dir = tempfile::tempdir().unwrap();
        let log = AuditLog::new(dir.path().join("sub").join("audit.jsonl"));
        for i in 0..3 {
            log.append(serde_json::json!({ "event": "test", "i": i }), 100 + i).unwrap();
        }
        assert_eq!(verify_audit_chain(log.path()).unwrap(), 3);
        let text = std::fs::read_to_string(log.path()).unwrap();
        let first: serde_json::Value = serde_json::from_str(text.lines().next().unwrap()).unwrap();
        assert_eq!(first["prev"], GENESIS);
        assert_eq!(first["seq"], 0);
        std::fs::write(log.path(), text.replacen("\"i\":1", "\"i\":9", 1)).unwrap();
        assert!(verify_audit_chain(log.path()).unwrap_err().contains("record 2"), "an edited line breaks the next link");
    }

    #[test]
    fn foreign_text_is_capped_and_no_record_outgrows_the_backstop() {
        let reason = "x".repeat(70 * 1024);
        let capped = audit_text(&reason);
        assert!(capped.starts_with(&"x".repeat(AUDIT_TEXT_MAX)), "the start is kept");
        assert!(capped.chars().count() < AUDIT_TEXT_MAX + 64, "{}", capped.len());
        assert!(capped.ends_with(&format!("[{} more characters cut]", 70 * 1024 - AUDIT_TEXT_MAX)), "{capped}");
        assert_eq!(audit_text("short"), "short");
        assert_eq!(audit_text(&"ä".repeat(AUDIT_TEXT_MAX)), "ä".repeat(AUDIT_TEXT_MAX), "characters, not bytes");

        let keys: Vec<String> = (0..1000).map(|i| format!("{i}-{}", "k".repeat(300))).collect();
        let (list, omitted) = audit_list(&keys);
        let list = list.as_array().unwrap();
        assert_eq!((list.len(), omitted), (AUDIT_LIST_MAX, 1000 - AUDIT_LIST_MAX));
        assert!(list.iter().all(|k| k.as_str().unwrap().chars().count() < AUDIT_LIST_ITEM_MAX + 64));
        assert_eq!(audit_list(&["a".to_string()]), (serde_json::json!(["a"]), 0));

        // A record whose caller forgot to cap: the backstop bounds the line anyway.
        let dir = tempfile::tempdir().unwrap();
        let log = AuditLog::new(dir.path().join("audit.jsonl"));
        let huge = serde_json::json!({ "reason": "r".repeat(200 * 1024), "list": vec!["e"; 10_000], "n": { "deep": "d".repeat(5000) } });
        log.append(huge, 1).unwrap();
        log.append(serde_json::json!({ "after": true }), 2).unwrap();
        let text = std::fs::read_to_string(log.path()).unwrap();
        let first = text.lines().next().unwrap();
        assert!(first.len() < 16 * 1024, "{}", first.len());
        let v: serde_json::Value = serde_json::from_str(first).unwrap();
        assert_eq!(v["list"].as_array().unwrap().len(), AUDIT_BACKSTOP_ITEMS + 1);
        assert!(v["n"]["deep"].as_str().unwrap().contains("more characters cut"));
        assert_eq!(verify_audit_chain(log.path()).unwrap(), 2);
    }

    #[test]
    fn a_log_whose_last_line_is_200_kib_still_takes_an_append() {
        let dir = tempfile::tempdir().unwrap();
        let log = AuditLog::new(dir.path().join("audit.jsonl"));
        log.append(serde_json::json!({ "event": "first" }), 1).unwrap();
        let first = std::fs::read(log.path()).unwrap();
        let prev = hex_encode(&Sha256::digest(first.strip_suffix(b"\n").unwrap()));
        // A long line as an older build (without the caps) wrote it.
        let big = serde_json::json!({ "event": "old", "reason": "z".repeat(200 * 1024), "seq": 1, "prev": prev, "ts": 2 });
        let mut raw = first;
        raw.extend(serde_json::to_vec(&big).unwrap());
        raw.push(b'\n');
        std::fs::write(log.path(), raw).unwrap();
        assert_eq!(verify_audit_chain(log.path()).unwrap(), 2);
        log.append(serde_json::json!({ "event": "after" }), 3).unwrap();
        assert_eq!(verify_audit_chain(log.path()).unwrap(), 3, "the chain runs through the long line");

        // A single line (no newline before it) longer than a chunk works too.
        let solo = AuditLog::new(dir.path().join("solo.jsonl"));
        let line = serde_json::json!({ "seq": 0, "prev": GENESIS, "pad": "p".repeat(100 * 1024) });
        std::fs::write(solo.path(), format!("{line}\n")).unwrap();
        solo.append(serde_json::json!({}), 1).unwrap();
        assert_eq!(verify_audit_chain(solo.path()).unwrap(), 2);

        // Beyond the bound it is an error, not a guess.
        let over = AuditLog::new(dir.path().join("over.jsonl"));
        std::fs::write(over.path(), format!("{}\n", "o".repeat(AUDIT_MAX_LINE as usize + 10))).unwrap();
        assert!(over.append(serde_json::json!({}), 1).unwrap_err().contains("longer than 16 MiB"));
    }

    #[test]
    fn a_failed_write_leaves_no_partial_line() {
        let dir = tempfile::tempdir().unwrap();
        let log = AuditLog::new(dir.path().join("audit.jsonl"));
        log.append(serde_json::json!({ "i": 0 }), 1).unwrap();
        let before = std::fs::read(log.path()).unwrap();
        let half = |f: &mut std::fs::File, line: &[u8]| -> std::io::Result<()> {
            f.write_all(&line[..line.len() / 2])?;
            Err(std::io::Error::other("disk full"))
        };
        let err = log.append_local_with(serde_json::json!({ "i": 1 }), 2, &half).unwrap_err();
        assert!(err.contains("disk full") && err.contains("partial line was removed"), "{err}");
        assert_eq!(std::fs::read(log.path()).unwrap(), before, "back to the length before the line");
        log.append(serde_json::json!({ "i": 2 }), 3).unwrap();
        assert_eq!(verify_audit_chain(log.path()).unwrap(), 2);
    }

    #[cfg(unix)]
    #[test]
    fn an_unwritable_audit_log_is_an_error() {
        let dir = tempfile::tempdir().unwrap();
        let blocker = dir.path().join("file");
        std::fs::write(&blocker, b"x").unwrap();
        let log = AuditLog::new(blocker.join("audit.jsonl"));
        assert!(log.append(serde_json::json!({}), 1).unwrap_err().contains("audit log"));
    }

    #[test]
    fn concurrent_appends_keep_one_chain() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("audit.jsonl");
        let handles: Vec<_> = (0..8)
            .map(|t| {
                let log = AuditLog::new(path.clone());
                std::thread::spawn(move || {
                    for i in 0..10 {
                        log.append(serde_json::json!({ "t": t, "i": i }), 1).unwrap();
                    }
                })
            })
            .collect();
        for h in handles {
            h.join().unwrap();
        }
        assert_eq!(verify_audit_chain(&path).unwrap(), 80);
    }

    #[test]
    fn principal_and_audit_path_defaults() {
        assert_eq!(principal_from(&env(&[(PRINCIPAL_ENV, "ops@site"), ("USER", "root")])).source, "env:CT_MANIFEST_PRINCIPAL");
        assert_eq!(principal_from(&env(&[("USER", "root")])), Principal { name: "root".into(), source: "os_user" });
        assert_eq!(principal_from(&env(&[])).source, "unknown");
        let mcp = principal_from(&env(&[(PRINCIPAL_ENV, "ops@site")])).via_mcp();
        assert_eq!(mcp, Principal { name: "ops@site".into(), source: "mcp:env:CT_MANIFEST_PRINCIPAL" });
        assert_eq!(mcp.clone().via_mcp(), mcp, "marking twice changes nothing");
        assert_eq!(principal_from(&env(&[("USER", "root")])).via_mcp().source, "mcp:os_user");
        assert_eq!(audit_path_from(&env(&[]), Path::new("/w")), Path::new("/w").join(AUDIT_FILE));
        assert_eq!(audit_path_from(&env(&[(AUDIT_LOG_ENV, "/var/log/a")]), Path::new("/w")), Path::new("/var/log/a"));
    }

    fn approver() -> SigningKey {
        SigningKey::from_bytes(&[0x61; 32])
    }

    #[test]
    fn an_approval_admits_exactly_its_manifest_and_bundle_once() {
        let key = approver();
        let approvers = [key.verifying_key().to_bytes()];
        let (mid, bundle) = ([0x01; 32], [0x02; 32]);
        let a = sign_approval(&key, [0x03; 16], &mid, &bundle, 1_000);
        let (mid_hex, bundle_hex) = (hex_encode(&mid), hex_encode(&bundle));
        verify_approval(&a, &approvers, &mid_hex, &bundle_hex, 999).unwrap();
        assert!(verify_approval(&a, &approvers, &hex_encode(&[0x09; 32]), &bundle_hex, 999).unwrap_err().contains("manifest"));
        assert!(verify_approval(&a, &approvers, &mid_hex, &hex_encode(&[0x09; 32]), 999).unwrap_err().contains("bundle"));
        assert!(verify_approval(&a, &approvers, &mid_hex, &bundle_hex, 1_000).unwrap_err().contains("expired"));
        assert!(verify_approval(&a, &[[0x77; 32]], &mid_hex, &bundle_hex, 999).unwrap_err().contains("not in"));
        let mut forged = a.clone();
        forged.expires_at = 5_000;
        assert!(verify_approval(&forged, &approvers, &mid_hex, &bundle_hex, 999).unwrap_err().contains("signature"));

        let dir = tempfile::tempdir().unwrap();
        consume_approval(dir.path(), &a, 999).unwrap();
        assert!(consume_approval(dir.path(), &a, 999).unwrap_err().contains("already used"));
    }

    #[test]
    fn the_policy_needs_approvers_and_an_explicit_scope() {
        assert_eq!(approval_policy_from(&env(&[])).unwrap(), ApprovalPolicy::NotConfigured);
        assert!(approval_policy_from(&env(&[(APPROVAL_ENV, "/a.json")])).unwrap_err().contains(APPROVERS_ENV));
        let hexkey = hex_encode(&approver().verifying_key().to_bytes());
        assert!(approval_policy_from(&env(&[(APPROVERS_ENV, &hexkey)])).unwrap_err().contains(APPROVAL_SCOPE_ENV));
        assert!(approval_policy_from(&env(&[(APPROVERS_ENV, "zz"), (APPROVAL_SCOPE_ENV, "all")])).is_err());
        let p = approval_policy_from(&env(&[(APPROVERS_ENV, &hexkey), (APPROVAL_SCOPE_ENV, "risky")])).unwrap();
        assert!(matches!(p, ApprovalPolicy::Required { scope: ApprovalScope::Risky, required: 1, ref approvals, .. } if approvals.is_empty()));
    }

    #[test]
    fn the_required_count_needs_approvers_and_enough_of_them() {
        let k = |b: u8| hex_encode(&SigningKey::from_bytes(&[b; 32]).verifying_key().to_bytes());
        let three = format!("{},{},{}", k(1), k(2), k(3));
        let base = |extra: &[(&str, &str)]| {
            let mut pairs = vec![(APPROVERS_ENV, three.as_str()), (APPROVAL_SCOPE_ENV, "all")];
            pairs.extend_from_slice(extra);
            approval_policy_from(&env(&pairs))
        };
        assert!(approval_policy_from(&env(&[(APPROVALS_REQUIRED_ENV, "2")])).unwrap_err().contains(APPROVERS_ENV));
        assert!(matches!(base(&[]).unwrap(), ApprovalPolicy::Required { required: 1, .. }));
        assert!(matches!(base(&[(APPROVALS_REQUIRED_ENV, "3")]).unwrap(), ApprovalPolicy::Required { required: 3, .. }));
        let too_many = base(&[(APPROVALS_REQUIRED_ENV, "4")]).unwrap_err();
        assert!(too_many.contains("names only 3") && too_many.contains(APPROVALS_REQUIRED_ENV), "{too_many}");
        for bad in ["0", "-1", "two", "1.5"] {
            assert!(base(&[(APPROVALS_REQUIRED_ENV, bad)]).unwrap_err().contains("at least 1"), "{bad}");
        }
        // The same key listed twice is one approver: 2 of "a,a" is impossible.
        let dup = format!("{},{}", k(1), k(1));
        let err = approval_policy_from(&env(&[(APPROVERS_ENV, &dup), (APPROVAL_SCOPE_ENV, "all"), (APPROVALS_REQUIRED_ENV, "2")]))
            .unwrap_err();
        assert!(err.contains("names only 1"), "{err}");
        // The approval list is comma-separated, blanks dropped.
        let p = base(&[(APPROVAL_ENV, " /a.json, ,/b.json ")]).unwrap();
        assert!(matches!(p, ApprovalPolicy::Required { ref approvals, .. } if approvals == &[PathBuf::from("/a.json"), PathBuf::from("/b.json")]));
    }

    /// Writes `approvals` as files under `dir`, returns the paths in order.
    fn approval_files(dir: &Path, approvals: &[Approval]) -> Vec<PathBuf> {
        approvals
            .iter()
            .enumerate()
            .map(|(i, a)| {
                let p = dir.join(format!("a{i}.json"));
                std::fs::write(&p, serde_json::to_vec(a).unwrap()).unwrap();
                p
            })
            .collect()
    }

    #[test]
    fn n_of_m_counts_distinct_approvers_and_consumes_every_approval() {
        let keys: Vec<SigningKey> = (1..=3u8).map(|b| SigningKey::from_bytes(&[b; 32])).collect();
        let approvers: Vec<[u8; 32]> = keys.iter().map(|k| k.verifying_key().to_bytes()).collect();
        let (mid, bundle) = ([0x21; 32], [0x22; 32]);
        let (mid_hex, bundle_hex) = (hex_encode(&mid), hex_encode(&bundle));
        let sign = |k: &SigningKey, id: u8| sign_approval(k, [id; 16], &mid, &bundle, 1_000);
        let dir = tempfile::tempdir().unwrap();
        let policy = |approvals: Vec<PathBuf>| ApprovalPolicy::Required {
            approvers: approvers.clone(),
            scope: ApprovalScope::All,
            approvals,
            required: 2,
        };

        // 2 of 3: two distinct approvers admit; both approvals are listed and consumed.
        let two = approval_files(dir.path(), &[sign(&keys[0], 1), sign(&keys[2], 2)]);
        let ok = check_approval(&policy(two.clone()), &[], &mid_hex, &bundle_hex, 1).unwrap();
        assert_eq!(ok.record["mode"], "approved");
        assert_eq!(ok.record["required"], 2);
        assert_eq!(ok.record["approval_ids"].as_array().unwrap().len(), 2);
        assert_eq!(ok.record["approvers"], serde_json::json!([hex_encode(&approvers[0]), hex_encode(&approvers[2])]));
        assert_eq!(ok.to_consume.len(), 2);

        // The same approver twice counts once -- refused.
        let sub = dir.path().join("same");
        std::fs::create_dir(&sub).unwrap();
        let same = approval_files(&sub, &[sign(&keys[1], 3), sign(&keys[1], 4)]);
        let err = check_approval(&policy(same), &[], &mid_hex, &bundle_hex, 1).unwrap_err();
        assert!(err.contains("2 distinct approvers required") && err.contains("1 approved"), "{err}");

        // The same approval listed twice is one approval of one approver.
        let err = check_approval(&policy(vec![two[0].clone(), two[0].clone()]), &[], &mid_hex, &bundle_hex, 1).unwrap_err();
        assert!(err.contains("1 approved"), "{err}");

        // One approval that does not verify refuses all of them, even with enough good ones.
        let sub = dir.path().join("bad");
        std::fs::create_dir(&sub).unwrap();
        let expired = sign_approval(&keys[1], [5; 16], &mid, &bundle, 1);
        let mut with_bad = two.clone();
        with_bad.extend(approval_files(&sub, &[expired]));
        let err = check_approval(&policy(with_bad), &[], &mid_hex, &bundle_hex, 1).unwrap_err();
        assert!(err.contains("expired"), "{err}");

        // One already spent: consuming refuses, and burns none of the others.
        let spent_dir = dir.path().join(APPROVALS_DIR);
        consume_approval(&spent_dir, &ok.to_consume[1], 1).unwrap();
        let err = consume_approvals(&spent_dir, &ok.to_consume, 1).unwrap_err();
        assert!(err.contains("already used") && err.contains(&ok.to_consume[1].approval_id), "{err}");
        assert!(spent_approval(&spent_dir, &ok.to_consume[..1]).is_none(), "the unspent one was not consumed");
        consume_approvals(&spent_dir, &ok.to_consume[..1], 1).unwrap();
    }

    /// The order of consumption is the approval_id order, not the order offered: a contested
    /// approval earlier in that order stops the run before a later one is burnt. The "race" is
    /// a dangling symlink at the first id's path: `spent_approval` does not see it (`exists`
    /// follows it), the exclusive create does.
    #[cfg(unix)]
    #[test]
    fn approvals_are_consumed_in_approval_id_order() {
        let key = approver();
        let (mid, bundle) = ([0x31; 32], [0x32; 32]);
        let late = sign_approval(&key, [0x09; 16], &mid, &bundle, 1_000);
        let early = sign_approval(&key, [0x01; 16], &mid, &bundle, 1_000);
        let dir = tempfile::tempdir().unwrap();
        let spent_dir = dir.path().join(APPROVALS_DIR);
        std::fs::create_dir(&spent_dir).unwrap();
        std::os::unix::fs::symlink(dir.path().join("nowhere"), spent_dir.join(&early.approval_id)).unwrap();
        let err = consume_approvals(&spent_dir, &[late.clone(), early.clone()], 1).unwrap_err();
        assert!(err.contains(&early.approval_id) && err.contains("already used"), "{err}");
        assert!(!spent_dir.join(&late.approval_id).exists(), "the later id was not burnt for a lost race");

        let fresh = dir.path().join("fresh");
        consume_approvals(&fresh, &[late.clone(), early.clone()], 1).unwrap();
        assert!(fresh.join(&late.approval_id).exists() && fresh.join(&early.approval_id).exists());
    }

    #[test]
    fn check_approval_by_scope() {
        let key = approver();
        let approvers = vec![key.verifying_key().to_bytes()];
        let (mid, bundle) = ([0x11; 32], [0x12; 32]);
        let (mid_hex, bundle_hex) = (hex_encode(&mid), hex_encode(&bundle));
        let binary = vec!["binary_executable".to_string()];

        let off = check_approval(&ApprovalPolicy::NotConfigured, &binary, &mid_hex, &bundle_hex, 1).unwrap();
        assert_eq!(off.record["mode"], "not_configured");

        let risky =
            ApprovalPolicy::Required { approvers: approvers.clone(), scope: ApprovalScope::Risky, approvals: vec![], required: 1 };
        assert_eq!(check_approval(&risky, &[], &mid_hex, &bundle_hex, 1).unwrap().record["mode"], "not_needed");
        let missing = check_approval(&risky, &binary, &mid_hex, &bundle_hex, 1).unwrap_err();
        assert!(missing.contains("binary_executable") && missing.contains("manifest approve"), "{missing}");

        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("approval.json");
        std::fs::write(&path, serde_json::to_vec(&sign_approval(&key, [0x13; 16], &mid, &bundle, 100)).unwrap()).unwrap();
        let all = ApprovalPolicy::Required { approvers, scope: ApprovalScope::All, approvals: vec![path], required: 1 };
        let ok = check_approval(&all, &[], &mid_hex, &bundle_hex, 1).unwrap();
        assert_eq!(ok.record["mode"], "approved");
        assert_eq!(ok.to_consume.len(), 1);
        assert!(check_approval(&all, &[], &hex_encode(&[0x99; 32]), &bundle_hex, 1).unwrap_err().contains("approval refused"));
    }
}
