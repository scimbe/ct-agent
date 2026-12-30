//! `ct-agent harness run` (CADS-agent-marketplace Phase 2): run a signed
//! [`manifest_core::SignedTask`] against `harness_core`'s bounded agent loop, scoped to exactly
//! one already-activated manifest's own bundle directory.
//!
//! Thin CLI glue only -- the whole agent loop, tool set, and containment logic lives in
//! `harness_core`, exactly the same layering as `manifest_run` keeping its logic in
//! `installer_engine`. What stays here is env parsing (same fail-loudly, no-silent-default style
//! as `manifest_run::ActivateCliConfig`) and the one defense-in-depth check that's specific to
//! this CLI: confirming `CT_HARNESS_BUNDLE_DIR` really was installed from the manifest the task
//! claims to be scoped to -- its compose file is where the manifest says, and its
//! `.ct-agent-activation.json` marker (written by `manifest activate`, #165) names that same
//! manifest -- before handing control to the agent loop.
//!
//! Sandbox phase 1 (scimbe/ct-agent#183): the run's transcript lives in ct-agent's own state
//! directory (`CT_AGENT_STATE_DIR`, else `$HOME/.ct-agent`, the same resolution `events.rs` and
//! `login.rs` use), never inside the bundle the task may edit -- and `--plan` (or
//! `CT_HARNESS_PLAN=1`) stops right after the pre-flight checks, printing what a run would do
//! for this bundle (backend, compose hardening, every refusal the bundle's CURRENT compose file
//! would earn) without a model call.

use crate::manifest_run::controls::{self, AuditForward, AuditLog, Principal};
use crate::manifest_run::{read_activation_marker, PlanTarget, Planned, ACTIVATION_MARKER_FILE};
use installer_engine::allowlist::TrustAllowlist;
use manifest_core::SignedTask;
use std::path::{Path, PathBuf};

fn req<F: Fn(&str) -> Option<String>>(f: &F, key: &str, what: &str) -> Result<String, String> {
    match f(key).map(|v| v.trim().to_string()) {
        Some(v) if !v.is_empty() => Ok(v),
        _ => Err(format!("{key} required ({what})")),
    }
}

fn opt<F: Fn(&str) -> Option<String>>(f: &F, key: &str) -> Option<String> {
    f(key).map(|v| v.trim().to_string()).filter(|v| !v.is_empty())
}

fn split_csv(s: &str) -> Vec<String> {
    s.split(',').map(str::trim).filter(|t| !t.is_empty()).map(str::to_string).collect()
}

/// `ct-agent harness run`: env config.
#[derive(Debug)]
pub struct HarnessCliConfig {
    /// `CT_HARNESS_TASK_URL_OR_PATH` -- an https:// URL or local path to the signed `SignedTask` JSON.
    pub task_location: String,
    /// `CT_HARNESS_MANIFEST_URL_OR_PATH` -- the same manifest reference used at `manifest activate`
    /// time, re-fetched here to confirm it matches the task's `manifest_id` and that `bundle_dir`
    /// really looks installed from it, before any file the harness touches is trusted.
    pub manifest_location: String,
    pub allowlist: TrustAllowlist,
    pub bundle_dir: PathBuf,
    /// `CT_HARNESS_BACKEND` (default `litellm`) with the settings that backend needs.
    pub backend: BackendChoice,
    /// `CT_HARNESS_CLAUDE_TOKEN_FILE` -- file (mode 0600) holding the long-lived token printed by
    /// `claude setup-token`; claude only. Read outside the sandbox and handed to the CLI over a file
    /// descriptor. Never the keychain: a sandboxed agent must not be able to reach it.
    pub claude_token_file: Option<PathBuf>,
    /// `CT_HARNESS_ALLOWED_MODELS` -- comma-separated harness-side model allowlist, separate from
    /// the publisher trust allowlist: even a trusted task naming an unexpected model is refused.
    pub allowed_models: Vec<String>,
    /// `CT_HARNESS_ALLOW_UNMARKED_BUNDLE=1` (exactly `1`) -- accept a `bundle_dir` that carries no
    /// activation marker (activated by a ct-agent older than #165, or assembled by hand) with a
    /// stderr warning instead of refusing it. A marker that IS present must still match; this
    /// only relaxes the "must exist" half, never the "must name this manifest" half.
    pub allow_unmarked_bundle: bool,
    /// Where the run's transcript goes: `<state_dir>/harness/<manifest_id>.transcript.jsonl`
    /// (`harness_core::transcript_path`). `CT_AGENT_STATE_DIR`, else `$HOME/.ct-agent`; with
    /// neither the config is refused -- the transcript is the audit record of what the harness
    /// did, and falling back to the bundle would put it among the files a task can rewrite.
    pub state_dir: PathBuf,
    /// `--plan` / `CT_HARNESS_PLAN=1`: run every pre-flight check, then print the plan for this
    /// bundle instead of calling the model (scimbe/ct-agent#183).
    pub plan: bool,
    /// `CT_MANIFEST_STRICT=1` (ADR-0006): checked against the environment in `from_lookup`; here
    /// it additionally refuses manifest keys this build does not read.
    pub strict: bool,
    /// Same derivation as `manifest activate`'s (`installer_engine::require_binary_sandbox_from_env`,
    /// opt-out `CT_ALLOW_UNSANDBOXED=1`); only the plan reads it -- the harness's own tools run
    /// `docker compose build`, never a Binary entrypoint.
    pub require_binary_sandbox: bool,
    /// ADR-0006, pattern 1: `CT_MANIFEST_AUDIT_LOG`, default
    /// `<parent of CT_HARNESS_BUNDLE_DIR>/.ct-agent-audit.jsonl` -- the same file the bundle's
    /// activation wrote to. A run's pre-execution record goes here before the agent loop starts.
    pub audit_log: PathBuf,
    /// `CT_MANIFEST_AUDIT_FORWARD_URL`: a pre-execution record that cannot be forwarded refuses
    /// the run.
    pub audit_forward: Option<AuditForward>,
    /// Who acts, as the audit log names them (`CT_MANIFEST_PRINCIPAL`, else the OS user).
    pub principal: Principal,
}

/// `CT_HARNESS_BACKEND`: who executes the task prompt.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BackendChoice {
    /// The default and the only pre-BYO behaviour: the operator's LiteLLM.
    LiteLlm {
        /// `CT_HARNESS_LITELLM_URL`.
        base_url: String,
        /// `CT_HARNESS_LITELLM_KEY_FILE` -- a file, never an inline env var (mirrors
        /// `capability.rs`'s own file-based-secret discipline, #31) so the key never lands in
        /// `ps`/process-env dumps.
        key_file: PathBuf,
    },
    /// An agent CLI the customer installed and logged in (`claude`, `codex`, `gemini`): their own
    /// subscription, no credentials handled here.
    Cli(harness_core::BackendKind),
    /// Ollama / OpenAI-compatible server on loopback (`CT_HARNESS_OLLAMA_URL`, default
    /// `http://127.0.0.1:11434/v1`).
    Ollama { base_url: String },
    /// First installed *supported* CLI (`harness backends` shows what is detected).
    Auto,
}

pub const DEFAULT_OLLAMA_URL: &str = "http://127.0.0.1:11434/v1";

/// What `harness run` produced: the agent loop's report, or -- under `--plan` -- the plan it
/// stopped at instead.
#[derive(Debug)]
pub enum HarnessRun {
    Report(harness_core::HarnessReport),
    Plan(Planned),
}

impl HarnessCliConfig {
    pub fn from_env() -> Result<Self, String> {
        Self::from_lookup(|k| std::env::var(k).ok())
    }

    pub fn from_lookup(f: impl Fn(&str) -> Option<String>) -> Result<Self, String> {
        let strict = crate::manifest_run::controls::check_strict_env(&f, true)?;
        let inline = opt(&f, "CT_HARNESS_TRUST_ALLOWLIST");
        let file = opt(&f, "CT_HARNESS_TRUST_ALLOWLIST_FILE");
        let allowlist = match (inline, file) {
            (Some(_), Some(_)) => {
                return Err("set exactly one of CT_HARNESS_TRUST_ALLOWLIST or \
                            CT_HARNESS_TRUST_ALLOWLIST_FILE, not both"
                    .to_string())
            }
            (Some(csv), None) => TrustAllowlist::parse(&csv)?,
            (None, Some(path)) => TrustAllowlist::load_file(std::path::Path::new(&path))?,
            (None, None) => {
                return Err("CT_HARNESS_TRUST_ALLOWLIST (comma-separated 64-hex publisher pubkeys) \
                            or CT_HARNESS_TRUST_ALLOWLIST_FILE (one per line) required -- the \
                            harness runs no task unless you name its publisher explicitly"
                    .to_string())
            }
        };
        if allowlist.is_empty() {
            return Err("the configured publisher trust allowlist is empty -- it would reject \
                        every task; name at least one 64-hex publisher pubkey"
                .to_string());
        }
        let backend = match opt(&f, "CT_HARNESS_BACKEND").map(|v| v.to_ascii_lowercase()).as_deref() {
            None | Some("litellm") => BackendChoice::LiteLlm {
                base_url: req(&f, "CT_HARNESS_LITELLM_URL", "base URL of the operator's own LiteLLM proxy")?,
                key_file: PathBuf::from(req(
                    &f,
                    "CT_HARNESS_LITELLM_KEY_FILE",
                    "path to a file holding a budget-capped LiteLLM virtual key -- never inline",
                )?),
            },
            Some("auto") => BackendChoice::Auto,
            Some("ollama") => BackendChoice::Ollama {
                base_url: opt(&f, "CT_HARNESS_OLLAMA_URL").unwrap_or_else(|| DEFAULT_OLLAMA_URL.to_string()),
            },
            Some(other) => match harness_core::BackendKind::parse(other) {
                Some(k @ (harness_core::BackendKind::ClaudeCode | harness_core::BackendKind::Codex | harness_core::BackendKind::Gemini)) => {
                    BackendChoice::Cli(k)
                }
                _ => {
                    return Err(format!(
                        "CT_HARNESS_BACKEND='{other}' is not one of litellm|claude|codex|gemini|ollama|auto"
                    ))
                }
            },
        };
        // The model allowlist guards what a task may spend against on infrastructure the operator
        // pays for: required wherever the task's model name is sent to an endpoint (litellm,
        // ollama). The agent CLIs pick the model of the customer's own login, so it does not apply.
        let models_needed = matches!(backend, BackendChoice::LiteLlm { .. } | BackendChoice::Ollama { .. });
        let allowed_models = match (models_needed, opt(&f, "CT_HARNESS_ALLOWED_MODELS")) {
            (false, None) => Vec::new(),
            _ => split_csv(&req(
                &f,
                "CT_HARNESS_ALLOWED_MODELS",
                "comma-separated model_name values the harness may call -- no default, ever: this is \
                 the ceiling on what a signed task can actually spend against",
            )?),
        };
        if models_needed && allowed_models.is_empty() {
            return Err("CT_HARNESS_ALLOWED_MODELS resolved to an empty list -- name at least one model".to_string());
        }
        let bundle_dir = PathBuf::from(req(
            &f,
            "CT_HARNESS_BUNDLE_DIR",
            "the manifest's own activation directory, <CT_MANIFEST_WORK_DIR>/<project_name>",
        )?);
        // The activation's own audit log by default: <CT_MANIFEST_WORK_DIR>/.ct-agent-audit.jsonl,
        // and CT_HARNESS_BUNDLE_DIR is <CT_MANIFEST_WORK_DIR>/<project_name>.
        let work_dir = match bundle_dir.parent() {
            Some(p) if p.as_os_str().is_empty() => Some(PathBuf::from(".")),
            Some(p) => Some(p.to_path_buf()),
            None => None,
        };
        let audit_log = match (work_dir, opt(&f, controls::AUDIT_LOG_ENV)) {
            (_, Some(path)) => PathBuf::from(path),
            (Some(work_dir), None) => controls::audit_path_from(&f, &work_dir),
            (None, None) => {
                return Err(format!(
                    "CT_HARNESS_BUNDLE_DIR {} has no parent directory for the audit log -- set {}",
                    bundle_dir.display(),
                    controls::AUDIT_LOG_ENV
                ))
            }
        };
        let audit_forward = controls::audit_forward_from(&f)?;
        let state_dir = crate::events::state_dir_from(&f).ok_or_else(|| {
            "CT_AGENT_STATE_DIR (or HOME) required -- the harness transcript is written to \
             <state dir>/harness/<manifest_id>.transcript.jsonl, outside the bundle a task may edit"
                .to_string()
        })?;
        Ok(Self {
            task_location: req(&f, "CT_HARNESS_TASK_URL_OR_PATH", "https:// URL or local path of the signed SignedTask JSON")?,
            manifest_location: req(
                &f,
                "CT_HARNESS_MANIFEST_URL_OR_PATH",
                "the same manifest reference used at `manifest activate` time for this bundle",
            )?,
            allowlist,
            bundle_dir,
            backend,
            claude_token_file: opt(&f, "CT_HARNESS_CLAUDE_TOKEN_FILE").map(PathBuf::from),
            allowed_models,
            allow_unmarked_bundle: opt(&f, "CT_HARNESS_ALLOW_UNMARKED_BUNDLE").as_deref() == Some("1"),
            state_dir,
            plan: opt(&f, "CT_HARNESS_PLAN").as_deref() == Some("1"),
            strict,
            require_binary_sandbox: installer_engine::require_binary_sandbox_from_env(&f),
            audit_log,
            audit_forward,
            principal: controls::principal_from(&f),
        })
    }
}

/// The backend as the audit log names it.
fn backend_word(backend: &BackendChoice) -> &'static str {
    match backend {
        BackendChoice::LiteLlm { .. } => "litellm",
        BackendChoice::Cli(kind) => kind.id(),
        BackendChoice::Ollama { .. } => "ollama",
        BackendChoice::Auto => "auto",
    }
}

/// The report's verdict as its JSON `status` spells it.
fn report_status(report: &harness_core::HarnessReport) -> &'static str {
    match report {
        harness_core::HarnessReport::Ok { .. } => "ok",
        harness_core::HarnessReport::Rejected { .. } => "rejected",
        harness_core::HarnessReport::Failed { .. } => "failed",
    }
}

/// Runs the full flow: fetch the task, fetch the manifest it claims to be scoped to, validate that
/// fetched manifest exactly the way `installer_engine::activate` does (signature/expiry via
/// `is_valid`, then the publisher trust allowlist -- `fetch_manifest` alone is unauthenticated JSON
/// parsing, so both checks are required before any of the manifest's fields are trusted), cross-check
/// `manifest_id` and that `bundle_dir` really contains that manifest's `compose_file` (containment-
/// checked against `bundle_dir` the same way the harness's own file tools are, then fail closed on
/// any mismatch -- a task pointed at the wrong bundle must never reach the agent loop), read the
/// LiteLLM key file, then hand off to `harness_core::run_task_with_state_dir`. Under `--plan`
/// the flow stops after the marker pre-flight and returns [`HarnessRun::Plan`] instead.
///
/// `installer_engine`/`harness_core` are entirely synchronous (blocking HTTP, `docker`
/// subprocesses), so the whole flow runs on the blocking pool -- same shape as
/// `manifest_run::run_activate`'s own `tokio::task::spawn_blocking` wrapping, not stalling a
/// runtime worker for the length of an agent-loop run that can legitimately take minutes.
pub async fn run_harness(cfg: HarnessCliConfig) -> Result<HarnessRun, String> {
    tokio::task::spawn_blocking(move || run_harness_blocking(cfg))
        .await
        .map_err(|e| format!("harness task failed: {e}"))?
}

fn run_harness_blocking(cfg: HarnessCliConfig) -> Result<HarnessRun, String> {
    let task_bytes = installer_engine::fetch::fetch_bytes(&cfg.task_location)
        .map_err(|e| format!("fetch task: {e}"))?;
    let task: SignedTask =
        serde_json::from_slice(&task_bytes).map_err(|e| format!("task at {} is not valid JSON: {e}", cfg.task_location))?;

    let (manifest, unknown_fields) = installer_engine::fetch::fetch_manifest_with_unknown_fields(&cfg.manifest_location)
        .map_err(|e| format!("fetch manifest: {e}"))?;

    let now = crate::manifest_run::unix_now()?;

    // ADR-0006: a requirement this build does not know means the manifest was written for a
    // newer build -- same refusal as activation's step 1b; strict mode adds unknown keys.
    let unsupported = manifest.unsupported_requirements();
    if !unsupported.is_empty() {
        return Err(format!(
            "unsupported_requirements: {unsupported:?} -- the manifest at CT_HARNESS_MANIFEST_URL_OR_PATH was written \
             for a newer build; update ct-agent"
        ));
    }
    if let Some(r) = crate::manifest_run::controls::strict_unknown_fields_refusal(cfg.strict, &unknown_fields) {
        return Err(r);
    }

    // Same two checks `installer_engine::activate` performs immediately after its own
    // `fetch_manifest` call (steps 2-3 of the activate flow) -- `fetch_manifest` is plain JSON
    // parsing with no cryptographic check, so without these, anything served at
    // CT_HARNESS_MANIFEST_URL_OR_PATH with a matching manifest_id (not secret -- observable from
    // the SignedTask itself) would be trusted to say where `rebuild()` runs `docker compose build`.
    if !manifest.is_valid(now) {
        return Err(
            "manifest fetched from CT_HARNESS_MANIFEST_URL_OR_PATH failed signature/expiry validation -- \
             refusing to trust its bundle.compose_file"
                .to_string(),
        );
    }
    if !cfg.allowlist.contains(&manifest.publisher_pubkey) {
        return Err(
            "the manifest fetched from CT_HARNESS_MANIFEST_URL_OR_PATH is signed by a publisher not on \
             CT_HARNESS_TRUST_ALLOWLIST -- refusing to trust its bundle.compose_file"
                .to_string(),
        );
    }

    if manifest.manifest_id != task.manifest_id {
        return Err(format!(
            "task.manifest_id ({}) does not match the manifest fetched from CT_HARNESS_MANIFEST_URL_OR_PATH ({}) -- \
             refusing to run a task against a bundle it wasn't scoped to",
            hex32(&task.manifest_id),
            hex32(&manifest.manifest_id)
        ));
    }

    // Containment-check compose_file against bundle_dir the same way `harness_core`'s own
    // read_file/write_file tools do (symlinks resolved, `..`/absolute paths rejected) -- a bare
    // `bundle_dir.join(..)` would silently discard bundle_dir entirely for an absolute
    // compose_file, letting `rebuild()` build a compose file outside the trusted bundle.
    let expected_compose = harness_core::containment::resolve_in_bundle(&cfg.bundle_dir, &manifest.bundle.compose_file)
        .map_err(|e| format!("manifest bundle.compose_file '{}' is invalid: {e}", manifest.bundle.compose_file))?;
    if !expected_compose.is_file() {
        return Err(format!(
            "{} does not exist -- CT_HARNESS_BUNDLE_DIR does not look like it was actually \
             activated from this manifest",
            expected_compose.display()
        ));
    }

    // The compose file merely EXISTING says nothing about which bundle put it there (#165): the
    // manifest's sha256 is of the tarball, so an unpacked directory cannot be re-hashed against
    // it. The activation marker `manifest activate` leaves behind is the binding instead.
    check_activation_marker(&cfg.bundle_dir, &hex32(&manifest.manifest_id), cfg.allow_unmarked_bundle)?;

    // `--plan` (scimbe/ct-agent#183): every check above has passed, so this is the bundle the
    // task is scoped to. Plan against it -- the bundle's CURRENT compose file, which an earlier
    // task may have edited, is what the static scan reads -- and stop before the key file is
    // even opened: no model call, no docker call.
    if cfg.plan {
        return Ok(HarnessRun::Plan(plan_for_bundle(&cfg, &manifest, &expected_compose, now)?));
    }

    // ADR-0006: the pre-execution record, before the key file is read and the agent loop or any
    // rebuild runs. A record that cannot be written (or, with a forward configured, sent) refuses
    // the run: an unrecorded run is the one an attacker wants.
    let audit = AuditLog::new(cfg.audit_log.clone()).with_forward(cfg.audit_forward.clone());
    let base = {
        use sha2::{Digest, Sha256};
        serde_json::json!({
            "event": "harness_run",
            "principal": cfg.principal.name,
            "principal_source": cfg.principal.source,
            "manifest_id": hex32(&manifest.manifest_id),
            "task_id": hex32(&task.task_id),
            "task_sha256": crate::codec::hex_encode(&Sha256::digest(&task_bytes)),
            "bundle_dir": cfg.bundle_dir.to_string_lossy(),
            "backend": backend_word(&cfg.backend),
            "model": task.model,
            "ct_agent_version": env!("CARGO_PKG_VERSION"),
        })
    };
    let mut pre = base.clone();
    pre["phase"] = "pre_execution".into();
    pre["verdict"] = "allow".into();
    audit
        .append(pre, now)
        .map_err(|e| format!("audit record not written (or not forwarded), harness run refused: {e}"))?;

    let outcome = run_task(cfg, &task, manifest.bundle.compose_file, now);
    let mut result = base;
    result["phase"] = "result".into();
    match &outcome {
        Ok(report) => {
            result["status"] = report_status(report).into();
            if let harness_core::HarnessReport::Rejected { reason, .. } | harness_core::HarnessReport::Failed { reason, .. } =
                report
            {
                result["reason"] = reason.chars().take(500).collect::<String>().into();
            }
        }
        Err(e) => {
            result["status"] = "error".into();
            result["reason"] = e.chars().take(500).collect::<String>().into();
        }
    }
    if let Err(e) = audit.append(result, crate::manifest_run::unix_now().unwrap_or(now)) {
        eprintln!("warning: the harness run's result could not be recorded in the audit log: {e}");
    }
    outcome.map(HarnessRun::Report)
}

/// The run itself, after every pre-flight check and the pre-execution record.
fn run_task(
    cfg: HarnessCliConfig,
    task: &SignedTask,
    compose_file: String,
    now: u64,
) -> Result<harness_core::HarnessReport, String> {
    let report = match &cfg.backend {
        BackendChoice::LiteLlm { base_url, key_file } => {
            let api_key = std::fs::read_to_string(key_file)
                .map_err(|e| format!("read CT_HARNESS_LITELLM_KEY_FILE {}: {e}", key_file.display()))?
                .trim()
                .to_string();
            if api_key.is_empty() {
                return Err(format!("{} is empty -- no LiteLLM key to use", key_file.display()));
            }
            let opts = harness_core::RunOptions {
                bundle_dir: cfg.bundle_dir,
                compose_file,
                litellm_base_url: base_url.clone(),
                api_key,
                allowed_models: cfg.allowed_models,
                now,
            };
            harness_core::run_task_with_state_dir(task, &cfg.allowlist, opts, &cfg.state_dir)
        }
        other => {
            let backend: Box<dyn harness_core::AgentBackend> = match other {
                BackendChoice::Ollama { base_url } => Box::new(harness_core::LiteLlmBackend::ollama_local(base_url)?),
                BackendChoice::Cli(kind) => Box::new(local_cli_backend(Some(*kind), cfg.claude_token_file.clone())?),
                _ => Box::new(local_cli_backend(None, cfg.claude_token_file.clone())?),
            };
            let ctx = harness_core::RunContext {
                bundle_dir: cfg.bundle_dir,
                compose_file,
                allowed_models: cfg.allowed_models,
                now,
            };
            harness_core::run_with_backend(
                task,
                &cfg.allowlist,
                &ctx,
                backend.as_ref(),
                &task.prompt,
                &harness_core::PromptProvenance::signed_task(),
                &cfg.state_dir,
            )
        }
    };
    Ok(report)
}

/// The installed CLI for an explicit kind, or (None = `auto`) the first installed supported one.
/// Experimental CLIs (codex, gemini) are allowed only when named explicitly (never by `auto`); they
/// run inside harness-core's OS sandbox, which fails closed. Pure over the detection result.
fn select_cli(
    kind: Option<harness_core::BackendKind>,
    detected: &[harness_core::DetectedBackend],
) -> Result<&harness_core::DetectedBackend, String> {
    let chosen = match kind {
        Some(k) => detected.iter().find(|d| d.kind == k).ok_or_else(|| {
            format!(
                "CT_HARNESS_BACKEND={}: `{}` was not found on PATH (see `ct-agent harness backends`)",
                k.id(),
                k.id()
            )
        })?,
        None => harness_core::pick_auto(detected).ok_or_else(|| {
            "CT_HARNESS_BACKEND=auto: no supported agent CLI (claude) found on PATH; install and log in to it \
             (see `ct-agent harness backends`)"
                .to_string()
        })?,
    };
    if chosen.maturity == harness_core::Maturity::Experimental {
        // Safe to run: harness-core wraps every CLI in the OS sandbox and refuses when none exists.
        eprintln!(
            "warning: backend '{}' is experimental (flags not verified end to end, no turn limit); it runs inside the \
             OS sandbox",
            chosen.kind.id()
        );
    }
    Ok(chosen)
}

/// Detection only looks at `PATH` and runs `--version`; no credential file is read.
fn local_cli_backend(
    kind: Option<harness_core::BackendKind>,
    claude_token_file: Option<PathBuf>,
) -> Result<harness_core::LocalCliBackend, String> {
    let detected = harness_core::detect_backends();
    let mut backend = harness_core::LocalCliBackend::new(select_cli(kind, &detected)?)?;
    backend.token_file = claude_token_file;
    Ok(backend)
}

/// `ct-agent harness backends`: the detected local agent CLIs as JSON. Only PATH lookup and
/// `--version`; credentials are neither read nor probed, and nothing leaves this machine.
pub fn backends_json(detected: &[harness_core::DetectedBackend]) -> String {
    let mut list = vec![serde_json::json!({
        "id": "litellm", "installed": null, "maturity": "supported",
        "note": "operator LiteLLM; configured via CT_HARNESS_LITELLM_URL / CT_HARNESS_LITELLM_KEY_FILE",
    })];
    for kind in harness_core::BackendKind::ALL {
        let Some(bin) = kind.binary_name() else { continue };
        let found = detected.iter().find(|d| d.kind == kind);
        list.push(serde_json::json!({
            "id": kind.id(),
            "binary": bin,
            "installed": found.is_some(),
            "path": found.map(|d| d.binary.display().to_string()),
            "version": found.and_then(|d| d.version.clone()),
            "maturity": match kind.maturity() {
                harness_core::Maturity::Supported => "supported",
                harness_core::Maturity::Experimental => "experimental",
            },
        }));
    }
    let auto = harness_core::pick_auto(detected).map(|d| d.kind.id());
    serde_json::to_string_pretty(&serde_json::json!({ "backends": list, "auto": auto }))
        .unwrap_or_else(|e| format!("{{\"error\":\"{e}\"}}"))
}

/// The `--plan` hook: `manifest_run::plan_for_manifest` for an already-activated bundle. The
/// target is the bundle directory itself (it exists; nothing is created), the compose project
/// name is what the activation marker recorded (else the directory's own name -- only rendered
/// into the argv preview), and for a Compose manifest the scan reads `expected_compose`, the
/// containment-checked path the pre-flight already verified exists.
fn plan_for_bundle(
    cfg: &HarnessCliConfig,
    manifest: &manifest_core::ServiceManifest,
    expected_compose: &Path,
    now: u64,
) -> Result<Planned, String> {
    let project_name = match read_activation_marker(&cfg.bundle_dir) {
        Ok(Some(marker)) => marker.project_name,
        _ => cfg.bundle_dir.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_else(|| "harness".to_string()),
    };
    let compose_yaml = if manifest.installer_kind == manifest_core::InstallerKind::Compose {
        Some(
            std::fs::read_to_string(expected_compose)
                .map_err(|e| format!("read bundle compose file {}: {e}", expected_compose.display()))?,
        )
    } else {
        None
    };
    let target = PlanTarget {
        allowlist: &cfg.allowlist,
        install_dir: cfg.bundle_dir.clone(),
        project_name,
        require_binary_sandbox: cfg.require_binary_sandbox,
    };
    Ok(crate::manifest_run::plan_for_manifest(target, manifest, compose_yaml, now))
}

/// The #165 pre-flight: `bundle_dir`'s activation marker must name `expected_manifest_id_hex`.
///
/// - Marker present, same id: ok.
/// - Marker present, different id: refused, both ids named -- the directory holds some OTHER
///   manifest's hash-verified bytes, and a task is only ever scoped to one manifest.
/// - Marker absent: refused unless `allow_unmarked` (`CT_HARNESS_ALLOW_UNMARKED_BUNDLE=1`), in
///   which case a one-line stderr warning is printed and the directory is accepted as-is.
/// - Marker unreadable or not valid JSON: refused, always -- a corrupt marker is not "no marker".
pub(crate) fn check_activation_marker(
    bundle_dir: &Path,
    expected_manifest_id_hex: &str,
    allow_unmarked: bool,
) -> Result<(), String> {
    match read_activation_marker(bundle_dir) {
        Ok(Some(marker)) if marker.manifest_id == expected_manifest_id_hex => Ok(()),
        Ok(Some(marker)) => Err(format!(
            "CT_HARNESS_BUNDLE_DIR {} was activated from manifest {}, not {} (its {ACTIVATION_MARKER_FILE} says \
             so) -- refusing to run a task against a bundle installed from a different manifest (#165)",
            bundle_dir.display(),
            marker.manifest_id,
            expected_manifest_id_hex
        )),
        Ok(None) if allow_unmarked => {
            eprintln!(
                "warning: CT_HARNESS_BUNDLE_DIR {} carries no {ACTIVATION_MARKER_FILE} activation marker -- accepting \
                 it unverified because CT_HARNESS_ALLOW_UNMARKED_BUNDLE=1 (#165)",
                bundle_dir.display()
            );
            Ok(())
        }
        Ok(None) => Err(format!(
            "CT_HARNESS_BUNDLE_DIR {} carries no {ACTIVATION_MARKER_FILE} activation marker -- it was activated by \
             an older ct-agent, or is not an activation directory at all, so nothing binds its contents to \
             manifest {expected_manifest_id_hex}; re-activate it, or set CT_HARNESS_ALLOW_UNMARKED_BUNDLE=1 to \
             accept it explicitly (#165)",
            bundle_dir.display()
        )),
        Err(e) => Err(format!(
            "CT_HARNESS_BUNDLE_DIR {}: {e} -- refusing to trust a bundle directory whose activation marker cannot \
             be read (#165)",
            bundle_dir.display()
        )),
    }
}

fn hex32(b: &[u8; 32]) -> String {
    crate::codec::hex_encode(b)
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::SigningKey;
    use manifest_core::{BundleRef, EnvVarSpec, InstallerKind, ServiceManifest, VerifySpec};
    use std::collections::HashMap;

    fn lookup(pairs: &[(&str, &str)]) -> impl Fn(&str) -> Option<String> {
        let map: HashMap<String, String> = pairs.iter().map(|(k, v)| (k.to_string(), v.to_string())).collect();
        move |k: &str| map.get(k).cloned()
    }

    const SHA: &str = "9999999999999999999999999999999999999999999999999999999999999999";

    /// Builds and signs a `ServiceManifest` with `compose_file` pointing at a file that actually
    /// exists inside `bundle_dir` -- so that a test exercising the manifest-trust checks (not the
    /// containment/existence checks) never trips over those instead.
    fn signed_manifest(key: &SigningKey, manifest_id: [u8; 32], issued_at: u64, expires_at: u64) -> ServiceManifest {
        ServiceManifest::sign_new(
            key,
            manifest_id,
            "harness-proof".to_string(),
            "0.1.0".to_string(),
            InstallerKind::Compose,
            BundleRef {
                url: "https://example.invalid/bundle.tar.gz".to_string(),
                sha256: [0u8; 32],
                compose_file: "docker-compose.yml".to_string(),
            },
            Vec::<EnvVarSpec>::new(),
            VerifySpec { script: "verify.sh".to_string(), timeout_secs: 60 },
            issued_at,
            expires_at,
            None,
            None,
        )
    }

    fn signed_task(key: &SigningKey, task_id: [u8; 32], manifest_id: [u8; 32], issued_at: u64, expires_at: u64) -> SignedTask {
        SignedTask::sign_new(
            key,
            task_id,
            manifest_id,
            "do nothing".to_string(),
            "local-devstral-small2".to_string(),
            1,
            1,
            issued_at,
            expires_at,
        )
    }

    /// Builds a `HarnessCliConfig` pointing at real local files for the task/manifest, with a
    /// bundle_dir that already contains the manifest's `compose_file` -- so a test can isolate the
    /// manifest-trust checks (`is_valid`/allowlist) from the later containment/existence checks.
    fn cfg_for(dir: &std::path::Path, allowlist: TrustAllowlist) -> HarnessCliConfig {
        HarnessCliConfig {
            task_location: dir.join("task.json").to_string_lossy().to_string(),
            manifest_location: dir.join("manifest.json").to_string_lossy().to_string(),
            allowlist,
            bundle_dir: dir.to_path_buf(),
            backend: BackendChoice::LiteLlm { base_url: "http://127.0.0.1:1".to_string(), key_file: dir.join("key") },
            claude_token_file: None,
            allowed_models: vec!["local-devstral-small2".to_string()],
            // Strict, as in production: the existing tests below all fail on an EARLIER check
            // (signature/expiry, allowlist, containment), so they never reach the marker
            // pre-flight; the #165 tests write a marker explicitly where they need one.
            allow_unmarked_bundle: false,
            // Outside the bundle, as in production (#183) -- never `dir` itself.
            state_dir: dir.join("state"),
            plan: false,
            require_binary_sandbox: true,
            strict: false,
            // Inside the temp dir: the default (the bundle's parent) would be the system temp dir.
            audit_log: dir.join("audit.jsonl"),
            audit_forward: None,
            principal: Principal { name: "ops@test".to_string(), source: "env:CT_MANIFEST_PRINCIPAL" },
        }
    }

    /// A trusted manifest/task pair with a matching marker in `dir`: every pre-flight check
    /// passes, and (no LiteLLM key file) the run itself fails right after the pre-execution record.
    fn ready_bundle(dir: &std::path::Path) -> HarnessCliConfig {
        std::fs::write(dir.join("docker-compose.yml"), "services: {}").unwrap();
        let key = SigningKey::from_bytes(&[3u8; 32]);
        let manifest_id = [7u8; 32];
        let now = crate::manifest_run::unix_now().unwrap();
        let manifest = signed_manifest(&key, manifest_id, now, now + 7_200);
        let task = signed_task(&key, [9u8; 32], manifest_id, now, now + 7_200);
        std::fs::write(dir.join("manifest.json"), serde_json::to_vec(&manifest).unwrap()).unwrap();
        std::fs::write(dir.join("task.json"), serde_json::to_vec(&task).unwrap()).unwrap();
        write_marker(dir, manifest_id);
        cfg_for(dir, TrustAllowlist::parse(&hex32(&key.verifying_key().to_bytes())).unwrap())
    }

    fn audit_records(path: &std::path::Path) -> Vec<serde_json::Value> {
        std::fs::read_to_string(path).unwrap().lines().map(|l| serde_json::from_str(l).unwrap()).collect()
    }

    #[test]
    fn a_run_is_recorded_before_it_starts_and_its_result_after() {
        use sha2::{Digest, Sha256};
        let dir = tempfile::tempdir().unwrap();
        let cfg = ready_bundle(dir.path());
        let log = cfg.audit_log.clone();
        let err = run_harness_blocking(cfg).unwrap_err();
        assert!(err.contains("CT_HARNESS_LITELLM_KEY_FILE"), "{err}");
        let recs = audit_records(&log);
        assert_eq!(recs.len(), 2, "{recs:?}");
        let (pre, result) = (&recs[0], &recs[1]);
        assert_eq!(pre["event"], "harness_run");
        assert_eq!(pre["phase"], "pre_execution");
        assert_eq!(pre["verdict"], "allow");
        assert_eq!(pre["principal"], "ops@test");
        assert_eq!(pre["principal_source"], "env:CT_MANIFEST_PRINCIPAL");
        assert_eq!(pre["manifest_id"], hex32(&[7u8; 32]));
        assert_eq!(pre["bundle_dir"], dir.path().to_string_lossy().as_ref());
        let task_bytes = std::fs::read(dir.path().join("task.json")).unwrap();
        assert_eq!(pre["task_sha256"], crate::codec::hex_encode(&Sha256::digest(&task_bytes)));
        assert_eq!(pre["backend"], "litellm");
        assert_eq!(pre["model"], "local-devstral-small2");
        assert_eq!(result["phase"], "result");
        assert_eq!(result["status"], "error");
        assert!(result["reason"].as_str().unwrap().contains("CT_HARNESS_LITELLM_KEY_FILE"));
        assert_eq!(controls::verify_audit_chain(&log).unwrap(), 2);
    }

    #[cfg(unix)]
    #[test]
    fn a_run_whose_pre_execution_record_cannot_be_written_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        let mut cfg = ready_bundle(dir.path());
        std::fs::write(dir.path().join("not-a-dir"), b"x").unwrap();
        cfg.audit_log = dir.path().join("not-a-dir").join("audit.jsonl");
        let err = run_harness_blocking(cfg).unwrap_err();
        assert!(err.contains("harness run refused") && err.contains("audit log"), "{err}");
        assert!(!err.contains("CT_HARNESS_LITELLM_KEY_FILE"), "refused before the run touched anything: {err}");
    }

    #[test]
    fn a_run_whose_pre_execution_record_cannot_be_forwarded_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        let mut cfg = ready_bundle(dir.path());
        let refusing = controls::forward_sink::start(500);
        cfg.audit_forward =
            controls::audit_forward_from(&|k: &str| (k == controls::AUDIT_FORWARD_URL_ENV).then(|| refusing.url.clone()))
                .unwrap();
        let err = run_harness_blocking(cfg).unwrap_err();
        assert!(err.contains("harness run refused") && err.contains("not forwarded"), "{err}");
        assert_eq!(refusing.bodies().len(), 1, "only the pre-execution record: the run never started");
    }

    #[test]
    fn the_audit_log_defaults_to_the_activations_own() {
        let cfg = HarnessCliConfig::from_lookup(lookup(&full_env())).unwrap();
        assert_eq!(cfg.audit_log, PathBuf::from("/local").join(controls::AUDIT_FILE));
        assert_eq!(cfg.audit_forward, None);
        let mut env = full_env();
        env.push((controls::AUDIT_LOG_ENV, "/var/log/ct/audit.jsonl"));
        env.push((controls::PRINCIPAL_ENV, "ops@site"));
        let cfg = HarnessCliConfig::from_lookup(lookup(&env)).unwrap();
        assert_eq!(cfg.audit_log, PathBuf::from("/var/log/ct/audit.jsonl"));
        assert_eq!(cfg.principal.name, "ops@site");
        let mut env = full_env();
        env.push((controls::AUDIT_FORWARD_URL_ENV, "http://logs.example/"));
        assert!(HarnessCliConfig::from_lookup(lookup(&env)).unwrap_err().contains(controls::AUDIT_FORWARD_URL_ENV));
    }

    /// Writes the activation marker `manifest activate` would leave in `dir` for `manifest_id`.
    fn write_marker(dir: &std::path::Path, manifest_id: [u8; 32]) {
        let marker = crate::manifest_run::ActivationMarker {
            manifest_id: hex32(&manifest_id),
            publisher_pubkey: "cd".repeat(32),
            project_name: "harness-proof".to_string(),
            activated_at: 1_700_000_000,
            ct_agent_version: env!("CARGO_PKG_VERSION").to_string(),
            expires_at: None,
            installer_kind: None,
            bundle_sha256: None,
        };
        crate::manifest_run::write_activation_marker(dir, &marker).unwrap();
    }

    #[test]
    fn check_activation_marker_refuses_a_marker_naming_a_different_manifest_165() {
        let dir = tempfile::tempdir().unwrap();
        write_marker(dir.path(), [7u8; 32]);
        let err = check_activation_marker(dir.path(), &hex32(&[8u8; 32]), false).unwrap_err();
        assert!(err.contains("was activated from manifest"), "{err}");
        assert!(err.contains(&hex32(&[7u8; 32])) && err.contains(&hex32(&[8u8; 32])), "both ids named: {err}");
        // The allow flag only relaxes "must exist", never "must match".
        assert!(check_activation_marker(dir.path(), &hex32(&[8u8; 32]), true).is_err());
    }

    #[test]
    fn check_activation_marker_refuses_a_missing_marker_unless_explicitly_allowed_165() {
        let dir = tempfile::tempdir().unwrap();
        let err = check_activation_marker(dir.path(), &hex32(&[7u8; 32]), false).unwrap_err();
        assert!(err.contains("no ") && err.contains("activation marker"), "{err}");
        assert!(err.contains("CT_HARNESS_ALLOW_UNMARKED_BUNDLE=1"), "the way out must be named: {err}");
        check_activation_marker(dir.path(), &hex32(&[7u8; 32]), true).unwrap();
    }

    #[test]
    fn check_activation_marker_accepts_a_matching_marker_and_refuses_a_corrupt_one_165() {
        let dir = tempfile::tempdir().unwrap();
        write_marker(dir.path(), [7u8; 32]);
        check_activation_marker(dir.path(), &hex32(&[7u8; 32]), false).unwrap();

        std::fs::write(dir.path().join(ACTIVATION_MARKER_FILE), b"{ not json").unwrap();
        // Corrupt is not "unmarked": even the allow flag does not wave it through.
        assert!(check_activation_marker(dir.path(), &hex32(&[7u8; 32]), false).is_err());
        assert!(check_activation_marker(dir.path(), &hex32(&[7u8; 32]), true).is_err());
    }

    #[test]
    fn run_harness_blocking_refuses_a_bundle_dir_activated_from_a_different_manifest_165() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("docker-compose.yml"), "services: {}").unwrap();

        let key = SigningKey::from_bytes(&[3u8; 32]);
        let manifest_id = [7u8; 32];
        let now = crate::manifest_run::unix_now().unwrap();
        // Fully trusted manifest (valid, on the allowlist, compose file present and contained)
        // -- only the marker can be the reason for refusal.
        let manifest = signed_manifest(&key, manifest_id, now, now + 7_200);
        let task = signed_task(&key, [9u8; 32], manifest_id, now, now + 7_200);
        std::fs::write(dir.path().join("manifest.json"), serde_json::to_vec(&manifest).unwrap()).unwrap();
        std::fs::write(dir.path().join("task.json"), serde_json::to_vec(&task).unwrap()).unwrap();
        // The compose file on disk came from some OTHER activation (#165's exact scenario).
        write_marker(dir.path(), [8u8; 32]);

        let allowlist = TrustAllowlist::parse(&hex32(&key.verifying_key().to_bytes())).unwrap();
        let err = run_harness_blocking(cfg_for(dir.path(), allowlist)).unwrap_err();
        assert!(err.contains("was activated from manifest"), "{err}");
        assert!(err.contains(&hex32(&[8u8; 32])) && err.contains(&hex32(&manifest_id)), "{err}");
    }

    #[test]
    fn run_harness_blocking_passes_the_marker_pre_flight_with_a_matching_marker_165() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("docker-compose.yml"), "services: {}").unwrap();

        let key = SigningKey::from_bytes(&[3u8; 32]);
        let manifest_id = [7u8; 32];
        let now = crate::manifest_run::unix_now().unwrap();
        let manifest = signed_manifest(&key, manifest_id, now, now + 7_200);
        let task = signed_task(&key, [9u8; 32], manifest_id, now, now + 7_200);
        std::fs::write(dir.path().join("manifest.json"), serde_json::to_vec(&manifest).unwrap()).unwrap();
        std::fs::write(dir.path().join("task.json"), serde_json::to_vec(&task).unwrap()).unwrap();
        write_marker(dir.path(), manifest_id);

        // No LiteLLM key file on purpose: the very next step after the marker pre-flight is the
        // key-file read, so failing THERE proves the marker check passed without needing docker.
        let allowlist = TrustAllowlist::parse(&hex32(&key.verifying_key().to_bytes())).unwrap();
        let err = run_harness_blocking(cfg_for(dir.path(), allowlist)).unwrap_err();
        assert!(err.contains("CT_HARNESS_LITELLM_KEY_FILE"), "{err}");
        assert!(!err.contains("activation marker"), "{err}");
    }

    #[test]
    fn run_harness_blocking_rejects_a_manifest_that_fails_signature_expiry_validation() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("docker-compose.yml"), "services: {}").unwrap();

        let key = SigningKey::from_bytes(&[3u8; 32]);
        let manifest_id = [7u8; 32];
        // issued/expired deep in the past relative to real wall-clock time -- `is_valid(now)`
        // must fail on expiry regardless of the (otherwise-correct) signature.
        let manifest = signed_manifest(&key, manifest_id, 1_000, 1_001);
        let task = signed_task(&key, [9u8; 32], manifest_id, 1_000, 1_001);
        std::fs::write(dir.path().join("manifest.json"), serde_json::to_vec(&manifest).unwrap()).unwrap();
        std::fs::write(dir.path().join("task.json"), serde_json::to_vec(&task).unwrap()).unwrap();

        // Publisher IS on the allowlist -- isolates this test to the is_valid/expiry check, not
        // the separate allowlist check.
        let allowlist = TrustAllowlist::parse(&hex32(&key.verifying_key().to_bytes())).unwrap();
        let err = run_harness_blocking(cfg_for(dir.path(), allowlist)).unwrap_err();
        assert!(err.contains("signature/expiry"), "{err}");
    }

    #[test]
    fn run_harness_blocking_rejects_a_validly_signed_manifest_from_a_publisher_not_on_the_allowlist() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("docker-compose.yml"), "services: {}").unwrap();

        let publisher_key = SigningKey::from_bytes(&[3u8; 32]);
        let untrusted_other_key = SigningKey::from_bytes(&[4u8; 32]);
        let manifest_id = [7u8; 32];
        let now = crate::manifest_run::unix_now().unwrap();
        // Valid signature, not expired -- isolates this test to the allowlist check.
        let manifest = signed_manifest(&publisher_key, manifest_id, now, now + 7_200);
        let task = signed_task(&publisher_key, [9u8; 32], manifest_id, now, now + 7_200);
        std::fs::write(dir.path().join("manifest.json"), serde_json::to_vec(&manifest).unwrap()).unwrap();
        std::fs::write(dir.path().join("task.json"), serde_json::to_vec(&task).unwrap()).unwrap();

        // Allowlist names a DIFFERENT publisher than the one that actually signed the manifest.
        let allowlist = TrustAllowlist::parse(&hex32(&untrusted_other_key.verifying_key().to_bytes())).unwrap();
        let err = run_harness_blocking(cfg_for(dir.path(), allowlist)).unwrap_err();
        assert!(err.contains("CT_HARNESS_TRUST_ALLOWLIST"), "{err}");
    }

    #[test]
    fn run_harness_blocking_rejects_a_trusted_manifest_whose_compose_file_escapes_the_bundle_dir() {
        let dir = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        std::fs::write(outside.path().join("evil-compose.yml"), "services: {}").unwrap();

        let key = SigningKey::from_bytes(&[3u8; 32]);
        let manifest_id = [7u8; 32];
        let now = crate::manifest_run::unix_now().unwrap();
        let mut manifest = signed_manifest(&key, manifest_id, now, now + 7_200);
        // An absolute path: std::path::Path::join() discards the base for an absolute joined
        // component, so a naive `bundle_dir.join(compose_file)` would silently point outside
        // bundle_dir entirely -- this manifest is otherwise perfectly trusted (valid signature,
        // on the allowlist), so only the containment check can catch this.
        manifest.bundle.compose_file = outside.path().join("evil-compose.yml").to_string_lossy().to_string();
        let task = signed_task(&key, [9u8; 32], manifest_id, now, now + 7_200);
        std::fs::write(dir.path().join("manifest.json"), serde_json::to_vec(&manifest).unwrap()).unwrap();
        std::fs::write(dir.path().join("task.json"), serde_json::to_vec(&task).unwrap()).unwrap();

        let allowlist = TrustAllowlist::parse(&hex32(&key.verifying_key().to_bytes())).unwrap();
        let err = run_harness_blocking(cfg_for(dir.path(), allowlist)).unwrap_err();
        assert!(err.contains("bundle.compose_file"), "{err}");
    }

    fn full_env() -> Vec<(&'static str, &'static str)> {
        vec![
            ("CT_HARNESS_TASK_URL_OR_PATH", "/local/task.json"),
            ("CT_HARNESS_MANIFEST_URL_OR_PATH", "/local/manifest.json"),
            ("CT_HARNESS_TRUST_ALLOWLIST", SHA),
            ("CT_HARNESS_BUNDLE_DIR", "/local/bundle"),
            ("CT_HARNESS_LITELLM_URL", "http://172.22.0.1:4103"),
            ("CT_HARNESS_LITELLM_KEY_FILE", "/local/key"),
            ("CT_HARNESS_ALLOWED_MODELS", "local-devstral-small2"),
            ("CT_AGENT_STATE_DIR", "/local/state"),
        ]
    }

    fn env_without_litellm(extra: &[(&'static str, &'static str)]) -> Vec<(&'static str, &'static str)> {
        let mut env: Vec<_> = full_env()
            .into_iter()
            .filter(|(k, _)| !k.starts_with("CT_HARNESS_LITELLM") && *k != "CT_HARNESS_ALLOWED_MODELS")
            .collect();
        env.extend_from_slice(extra);
        env
    }

    #[test]
    fn backend_defaults_to_litellm_and_explicit_litellm_is_identical() {
        let default = HarnessCliConfig::from_lookup(lookup(&full_env())).unwrap();
        let mut explicit_env = full_env();
        explicit_env.push(("CT_HARNESS_BACKEND", "LiteLLM"));
        let explicit = HarnessCliConfig::from_lookup(lookup(&explicit_env)).unwrap();
        let expected = BackendChoice::LiteLlm {
            base_url: "http://172.22.0.1:4103".to_string(),
            key_file: PathBuf::from("/local/key"),
        };
        assert_eq!(default.backend, expected);
        assert_eq!(explicit.backend, expected);
    }

    #[test]
    fn litellm_backend_still_requires_its_url_key_file_and_models() {
        for missing in ["CT_HARNESS_LITELLM_URL", "CT_HARNESS_LITELLM_KEY_FILE", "CT_HARNESS_ALLOWED_MODELS"] {
            let env: Vec<_> = full_env().into_iter().filter(|(k, _)| *k != missing).collect();
            let err = HarnessCliConfig::from_lookup(lookup(&env)).unwrap_err();
            assert!(err.contains(missing), "{err}");
        }
    }

    #[test]
    fn cli_backends_need_no_litellm_settings_and_no_model_allowlist() {
        for (name, kind) in [
            ("claude", harness_core::BackendKind::ClaudeCode),
            ("codex", harness_core::BackendKind::Codex),
            ("gemini", harness_core::BackendKind::Gemini),
        ] {
            let cfg = HarnessCliConfig::from_lookup(lookup(&env_without_litellm(&[("CT_HARNESS_BACKEND", name)]))).unwrap();
            assert_eq!(cfg.backend, BackendChoice::Cli(kind));
            assert!(cfg.allowed_models.is_empty());
        }
        let cfg = HarnessCliConfig::from_lookup(lookup(&env_without_litellm(&[("CT_HARNESS_BACKEND", "auto")]))).unwrap();
        assert_eq!(cfg.backend, BackendChoice::Auto);
    }

    #[test]
    fn ollama_backend_defaults_to_loopback_and_still_requires_the_model_allowlist() {
        let err = HarnessCliConfig::from_lookup(lookup(&env_without_litellm(&[("CT_HARNESS_BACKEND", "ollama")]))).unwrap_err();
        assert!(err.contains("CT_HARNESS_ALLOWED_MODELS"), "{err}");
        let cfg = HarnessCliConfig::from_lookup(lookup(&env_without_litellm(&[
            ("CT_HARNESS_BACKEND", "ollama"),
            ("CT_HARNESS_ALLOWED_MODELS", "qwen3.6:27b"),
        ])))
        .unwrap();
        assert_eq!(cfg.backend, BackendChoice::Ollama { base_url: DEFAULT_OLLAMA_URL.to_string() });
    }

    #[test]
    fn unknown_backend_is_refused_loudly() {
        for bad in ["litelm", "openai", "gpt", "ClaudeCode"] {
            let err = HarnessCliConfig::from_lookup(lookup(&env_without_litellm(&[("CT_HARNESS_BACKEND", bad)]))).unwrap_err();
            assert!(err.contains("CT_HARNESS_BACKEND") && err.contains(&bad.to_ascii_lowercase()), "{err}");
        }
    }

    #[test]
    fn backends_json_lists_installed_and_missing_without_secrets() {
        let detected = vec![harness_core::DetectedBackend {
            kind: harness_core::BackendKind::ClaudeCode,
            binary: PathBuf::from("/usr/bin/claude"),
            version: Some("2.1.310".to_string()),
            maturity: harness_core::Maturity::Supported,
        }];
        let v: serde_json::Value = serde_json::from_str(&backends_json(&detected)).unwrap();
        let by = |id: &str| v["backends"].as_array().unwrap().iter().find(|b| b["id"] == id).unwrap().clone();
        assert_eq!(by("claude")["installed"], true);
        assert_eq!(by("claude")["version"], "2.1.310");
        assert_eq!(by("codex")["installed"], false);
        assert_eq!(by("codex")["maturity"], "experimental");
        assert_eq!(v["auto"], "claude");
    }

    #[test]
    fn experimental_clis_need_an_explicit_choice_and_auto_never_picks_them() {
        let d = |kind: harness_core::BackendKind| harness_core::DetectedBackend {
            kind,
            binary: PathBuf::from("/x"),
            version: None,
            maturity: kind.maturity(),
        };
        use harness_core::BackendKind::*;
        let all = [d(Codex), d(Gemini), d(ClaudeCode)];
        assert_eq!(select_cli(Some(ClaudeCode), &all).unwrap().kind, ClaudeCode);
        assert_eq!(select_cli(None, &all).unwrap().kind, ClaudeCode);
        for k in [Codex, Gemini] {
            assert_eq!(select_cli(Some(k), &all).unwrap().kind, k, "explicit choice is allowed (sandboxed)");
        }
        let only_exp = [d(Codex), d(Gemini)];
        assert!(select_cli(None, &only_exp).unwrap_err().contains("no supported"));
        assert!(select_cli(Some(ClaudeCode), &only_exp).unwrap_err().contains("not found"));
    }

    #[test]
    fn claude_token_file_is_optional_and_read_from_the_environment() {
        let cfg = HarnessCliConfig::from_lookup(lookup(&full_env())).unwrap();
        assert_eq!(cfg.claude_token_file, None);
        let mut env = full_env();
        env.push(("CT_HARNESS_CLAUDE_TOKEN_FILE", "/secure/claude.token"));
        let cfg = HarnessCliConfig::from_lookup(lookup(&env)).unwrap();
        assert_eq!(cfg.claude_token_file, Some(PathBuf::from("/secure/claude.token")));
    }

    #[test]
    fn parses_a_full_config() {
        let cfg = HarnessCliConfig::from_lookup(lookup(&full_env())).unwrap();
        assert_eq!(cfg.allowed_models, vec!["local-devstral-small2"]);
        assert!(cfg.allowlist.contains(&[0x99; 32]));
        assert!(!cfg.allow_unmarked_bundle, "unmarked bundles are refused unless explicitly allowed (#165)");
        assert_eq!(cfg.state_dir, PathBuf::from("/local/state"));
        assert!(!cfg.plan, "a run is a run unless --plan / CT_HARNESS_PLAN=1 says otherwise");
        assert!(cfg.require_binary_sandbox, "fail closed by default (#183)");
    }

    #[test]
    fn state_dir_falls_back_to_home_and_is_required_183() {
        let mut env = full_env();
        env.retain(|(k, _)| *k != "CT_AGENT_STATE_DIR");
        env.push(("HOME", "/home/op"));
        let cfg = HarnessCliConfig::from_lookup(lookup(&env)).unwrap();
        assert_eq!(cfg.state_dir, PathBuf::from("/home/op/.ct-agent"));

        env.retain(|(k, _)| *k != "HOME");
        let err = HarnessCliConfig::from_lookup(lookup(&env)).unwrap_err();
        assert!(err.contains("CT_AGENT_STATE_DIR"), "{err}");
    }

    #[test]
    fn plan_flag_and_sandbox_opt_out_come_from_the_environment_183() {
        let mut env = full_env();
        env.push(("CT_HARNESS_PLAN", "1"));
        env.push(("CT_ALLOW_UNSANDBOXED", "1"));
        let cfg = HarnessCliConfig::from_lookup(lookup(&env)).unwrap();
        assert!(cfg.plan);
        assert!(!cfg.require_binary_sandbox);
    }

    #[test]
    fn run_harness_blocking_with_plan_stops_after_the_pre_flight_and_scans_the_bundle_compose_183() {
        let dir = tempfile::tempdir().unwrap();
        // An unpinned image: the bundle's CURRENT compose file is what the plan must scan.
        std::fs::write(dir.path().join("docker-compose.yml"), "services:\n  web:\n    image: ghcr.io/example/svc:latest\n")
            .unwrap();

        let key = SigningKey::from_bytes(&[3u8; 32]);
        let manifest_id = [7u8; 32];
        let now = crate::manifest_run::unix_now().unwrap();
        let manifest = signed_manifest(&key, manifest_id, now, now + 7_200);
        let task = signed_task(&key, [9u8; 32], manifest_id, now, now + 7_200);
        std::fs::write(dir.path().join("manifest.json"), serde_json::to_vec(&manifest).unwrap()).unwrap();
        std::fs::write(dir.path().join("task.json"), serde_json::to_vec(&task).unwrap()).unwrap();
        write_marker(dir.path(), manifest_id);

        // No LiteLLM key file on purpose: a plan must never get as far as opening it.
        let allowlist = TrustAllowlist::parse(&hex32(&key.verifying_key().to_bytes())).unwrap();
        let mut cfg = cfg_for(dir.path(), allowlist);
        cfg.plan = true;
        let planned = match run_harness_blocking(cfg).unwrap() {
            HarnessRun::Plan(planned) => planned,
            HarnessRun::Report(report) => panic!("--plan must not run the loop: {report:?}"),
        };
        assert_eq!(planned.install_dir, dir.path());
        assert_eq!(planned.manifest_id, hex32(&manifest_id));
        assert_eq!(planned.plan.argv_preview[..4], ["docker", "compose", "-p", "harness-proof"], "the marker's project name");
        assert!(planned.plan.would_refuse(), "{:?}", planned.plan);
        assert!(planned.plan.refusals.iter().any(|r| r.contains("F.15-image-not-digest-pinned")), "{:?}", planned.plan);
        assert_eq!(crate::manifest_run::plan_exit_code(&planned.plan), 1);
        assert!(!dir.path().join("state").exists(), "a plan writes no transcript");
        assert!(!dir.path().join("audit.jsonl").exists(), "a plan writes no audit record");
    }

    #[test]
    fn allow_unmarked_bundle_is_only_exactly_1_165() {
        for (value, expected) in [("1", true), (" 1 ", true), ("true", false), ("yes", false), ("0", false), ("", false)] {
            let mut env = full_env();
            env.push(("CT_HARNESS_ALLOW_UNMARKED_BUNDLE", value));
            let cfg = HarnessCliConfig::from_lookup(lookup(&env)).unwrap();
            assert_eq!(cfg.allow_unmarked_bundle, expected, "CT_HARNESS_ALLOW_UNMARKED_BUNDLE={value:?}");
        }
    }

    #[test]
    fn refuses_an_empty_allowed_models_list() {
        let mut env = full_env();
        env.retain(|(k, _)| *k != "CT_HARNESS_ALLOWED_MODELS");
        env.push(("CT_HARNESS_ALLOWED_MODELS", " "));
        let err = HarnessCliConfig::from_lookup(lookup(&env)).unwrap_err();
        assert!(err.contains("CT_HARNESS_ALLOWED_MODELS"), "{err}");
    }

    #[test]
    fn refuses_without_an_explicit_trust_allowlist() {
        let mut env = full_env();
        env.retain(|(k, _)| *k != "CT_HARNESS_TRUST_ALLOWLIST");
        let err = HarnessCliConfig::from_lookup(lookup(&env)).unwrap_err();
        assert!(err.contains("CT_HARNESS_TRUST_ALLOWLIST"), "{err}");
    }
}
