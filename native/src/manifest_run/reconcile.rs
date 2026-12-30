//! `ct-agent manifest reconcile` (CADS-agent-marketplace ADR-0006, pattern 4, after hoop.dev's
//! reload outcomes): check every activation under `CT_MANIFEST_WORK_DIR` against its manifest's
//! `expires_at` and the CURRENT trust allowlist, and stop or flag what no longer passes.
//!
//! The outcome of each activation is one of a fixed vocabulary -- `valid`, `stopped`, `flagged`,
//! `retry` (the stop failed), `unknown` (a marker written before ADR-0006, without expiry) -- and
//! every outcome is recorded in the audit log. Only a Compose activation leaves a service running;
//! Binary and Wasm runs are bounded and long over by the time this runs, so they are listed as
//! `not_running` and not judged.

use std::path::{Path, PathBuf};
use std::time::Duration;

use installer_engine::allowlist::TrustAllowlist;

use super::controls::{self, AuditLog, Principal};
use super::{allowlist_from, read_activation_marker, req, unix_now, ActivationMarker};

/// `stop` or `flag`; required, no default.
pub const ON_EXPIRY_ENV: &str = "CT_MANIFEST_ON_EXPIRY";

/// What to do with an activation that no longer passes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OnExpiry {
    /// `docker compose -p <project> down` (volumes are kept).
    Stop,
    /// Leave it running, report it (exit 2).
    Flag,
}

/// The configuration of one reconcile run.
pub struct ReconcileConfig {
    pub work_dir: PathBuf,
    pub allowlist: TrustAllowlist,
    pub on_expiry: OnExpiry,
    pub strict: bool,
    pub audit_log: PathBuf,
    /// `CT_MANIFEST_AUDIT_FORWARD_URL`: a record that cannot be forwarded is a stderr warning.
    pub audit_forward: Option<controls::AuditForward>,
    pub principal: Principal,
}

impl ReconcileConfig {
    pub fn from_env() -> Result<Self, String> {
        Self::from_lookup(|k| std::env::var(k).ok())
    }

    pub fn from_lookup(f: impl Fn(&str) -> Option<String>) -> Result<Self, String> {
        let strict = controls::check_strict_env(&f, false)?;
        let on_expiry = match f(ON_EXPIRY_ENV).map(|v| v.trim().to_string()).as_deref() {
            Some("stop") => OnExpiry::Stop,
            Some("flag") => OnExpiry::Flag,
            Some("") | None => {
                return Err(format!(
                    "{ON_EXPIRY_ENV} required (stop: `docker compose down` an expired or no longer trusted \
                     activation; flag: leave it running and exit 2)"
                ))
            }
            Some(other) => return Err(format!("{ON_EXPIRY_ENV}={other:?} is neither stop nor flag")),
        };
        let work_dir = PathBuf::from(req(&f, "CT_MANIFEST_WORK_DIR", "the directory `manifest activate` unpacks into")?);
        Ok(Self {
            allowlist: allowlist_from(&f)?,
            audit_log: controls::audit_path_from(&f, &work_dir),
            audit_forward: controls::audit_forward_from(&f)?,
            principal: controls::principal_from(&f),
            work_dir,
            on_expiry,
            strict,
        })
    }
}

/// The outcome of one activation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Reconciled {
    /// The activation directory's name.
    pub dir: String,
    /// `valid`, `stopped`, `flagged`, `retry`, `unknown` or `not_running` (and, in a dry run,
    /// `would_stop` in place of `stopped`).
    pub outcome: &'static str,
    pub manifest_id: Option<String>,
    /// Why the activation does not pass (`expired`, `publisher_not_trusted`), or why its state is
    /// unknown.
    pub reason: Option<String>,
}

impl Reconciled {
    pub fn to_json(&self) -> serde_json::Value {
        serde_json::json!({
            "dir": self.dir,
            "outcome": self.outcome,
            "manifest_id": self.manifest_id,
            "reason": self.reason,
        })
    }
}

/// The exit code of a run strict mode refused (`CT_MANIFEST_STRICT=1` and an `unknown`
/// activation): distinct from 1 (a stop failed) and 2 (flagged/unknown without strict).
pub const STRICT_REFUSED_EXIT: i32 = 3;

/// What one reconcile run did: every outcome -- stops included, they happened -- and, under
/// `CT_MANIFEST_STRICT=1`, strict mode's refusal of the activations whose state cannot be told.
/// The refusal does not hide the outcomes: the caller reports both.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReconcileRun {
    pub results: Vec<Reconciled>,
    pub strict_refused: Option<String>,
}

impl ReconcileRun {
    /// 1 if any stop failed, else 3 ([`STRICT_REFUSED_EXIT`]) if strict mode refused, else 2 if
    /// anything is flagged or unknown, else 0.
    pub fn exit_code(&self) -> i32 {
        if self.results.iter().any(|r| r.outcome == "retry") {
            1
        } else if self.strict_refused.is_some() {
            STRICT_REFUSED_EXIT
        } else if self.results.iter().any(|r| matches!(r.outcome, "flagged" | "unknown")) {
            2
        } else {
            0
        }
    }

    /// `{activations: [...], strict_refused: null | "..."}`.
    pub fn to_json(&self) -> serde_json::Value {
        serde_json::json!({
            "activations": self.results.iter().map(Reconciled::to_json).collect::<Vec<_>>(),
            "strict_refused": self.strict_refused,
        })
    }
}

/// Why `marker` no longer passes at `now` under `allowlist`; `Ok(None)` when it does, `Err` when
/// it cannot be told.
pub fn judge(marker: &ActivationMarker, allowlist: &TrustAllowlist, now: u64) -> Result<Option<String>, String> {
    let Some(expires_at) = marker.expires_at else {
        return Err("the activation marker predates ADR-0006 and carries no expires_at".to_string());
    };
    let mut reasons = Vec::new();
    if now >= expires_at {
        reasons.push(format!("expired at {expires_at}"));
    }
    let publisher = crate::codec::hex_decode::<32>(&marker.publisher_pubkey)
        .ok_or("the activation marker's publisher_pubkey is not 64 hex")?;
    if !allowlist.contains(&publisher) {
        reasons.push("publisher_not_trusted".to_string());
    }
    Ok((!reasons.is_empty()).then(|| reasons.join(", ")))
}

/// How a stop is carried out; a parameter so tests need no docker.
pub type Stopper<'s> = dyn Fn(&Path, &str) -> Result<(), String> + 's;

/// `docker compose -p <project> down` in the activation directory, bounded to two minutes.
pub fn docker_compose_down(dir: &Path, project: &str) -> Result<(), String> {
    let outcome = installer_engine::process::run_bounded(
        "docker",
        &["compose", "-p", project, "down"],
        dir,
        &[],
        Duration::from_secs(120),
    )?;
    if outcome.timed_out {
        return Err("docker compose down timed out".to_string());
    }
    match outcome.exit_code {
        Some(0) => Ok(()),
        code => Err(format!("docker compose down exited with {code:?}: {}", tail(&outcome.stderr))),
    }
}

fn tail(s: &str) -> String {
    let s = s.trim();
    let start = s.char_indices().rev().nth(300).map_or(0, |(i, _)| i);
    s[start..].to_string()
}

/// Check every activation directory under `cfg.work_dir`. Each outcome is recorded; a record that
/// cannot be written is reported on stderr and does not stop the run (a stop must not wait for a
/// full disk).
pub fn run_reconcile(cfg: &ReconcileConfig, stop: &Stopper<'_>) -> Result<ReconcileRun, String> {
    reconcile_all(cfg, stop, true)
}

/// What [`run_reconcile`] WOULD do, changing nothing: no stop, no audit record. An activation it
/// would stop is reported as `would_stop` (with the reason); every other outcome is the one the
/// real run would report (`flagged` under `CT_MANIFEST_ON_EXPIRY=flag`). Strict mode refuses as
/// in the real run.
pub fn run_reconcile_dry(cfg: &ReconcileConfig) -> Result<ReconcileRun, String> {
    let mut run = reconcile_all(cfg, &|_: &Path, _: &str| Ok(()), false)?;
    for r in &mut run.results {
        if r.outcome == "stopped" {
            r.outcome = "would_stop";
        }
    }
    Ok(run)
}

/// `Err` only when nothing could be checked (the work directory is unreadable); strict mode's
/// word comes back in [`ReconcileRun::strict_refused`], after whatever was stopped.
fn reconcile_all(cfg: &ReconcileConfig, stop: &Stopper<'_>, record: bool) -> Result<ReconcileRun, String> {
    let now = unix_now()?;
    let audit = AuditLog::new(cfg.audit_log.clone()).with_forward(cfg.audit_forward.clone());
    let mut dirs: Vec<_> = std::fs::read_dir(&cfg.work_dir)
        .map_err(|e| format!("read CT_MANIFEST_WORK_DIR {}: {e}", cfg.work_dir.display()))?
        .filter_map(Result::ok)
        .filter(|e| !e.file_name().to_string_lossy().starts_with('.'))
        .filter(|e| e.file_type().map(|t| t.is_dir()).unwrap_or(false))
        .collect();
    dirs.sort_by_key(|e| e.file_name());

    let mut results = Vec::new();
    for entry in dirs {
        let dir = entry.path();
        let name = entry.file_name().to_string_lossy().into_owned();
        let result = match read_activation_marker(&dir) {
            Ok(None) => continue,
            Err(e) => Reconciled { dir: name, outcome: "unknown", manifest_id: None, reason: Some(e) },
            Ok(Some(marker)) => reconcile_one(cfg, &dir, name, &marker, now, stop),
        };
        if record && result.outcome != "not_running" {
            let mut record = result.to_json();
            // The marker is a file in a directory foreign code ran in: its texts are capped.
            record["manifest_id"] = result.manifest_id.as_deref().map(controls::audit_text).into();
            record["reason"] = result.reason.as_deref().map(controls::audit_text).into();
            record["event"] = "manifest_reconcile".into();
            record["principal"] = cfg.principal.name.clone().into();
            record["principal_source"] = cfg.principal.source.into();
            if let Err(e) = audit.append(record, unix_now().unwrap_or(now)) {
                eprintln!("warning: reconcile outcome for {} could not be recorded: {e}", result.dir);
            }
        }
        results.push(result);
    }
    let unknown: Vec<_> = results.iter().filter(|r| r.outcome == "unknown").map(|r| r.dir.as_str()).collect();
    let strict_refused = (cfg.strict && !unknown.is_empty()).then(|| {
        format!(
            "{}=1 refuses activations whose state cannot be told: {unknown:?} (re-activate them, or remove them)",
            controls::STRICT_ENV
        )
    });
    Ok(ReconcileRun { results, strict_refused })
}

fn reconcile_one(
    cfg: &ReconcileConfig,
    dir: &Path,
    name: String,
    marker: &ActivationMarker,
    now: u64,
    stop: &Stopper<'_>,
) -> Reconciled {
    let manifest_id = Some(marker.manifest_id.clone());
    let res = |outcome, reason| Reconciled { dir: name.clone(), outcome, manifest_id: manifest_id.clone(), reason };
    // The activation directory IS the project's name (`prepare_activation_dir`); a marker naming
    // another project was not written for this directory (or was rewritten by what ran in it),
    // and stopping the project it names would stop somebody else's.
    if marker.project_name != name {
        return res(
            "unknown",
            Some(format!(
                "the activation marker names project {:?}, not this directory's {name:?}",
                controls::audit_text(&marker.project_name)
            )),
        );
    }
    match marker.installer_kind.as_deref() {
        Some("compose") => {}
        Some(_) => return res("not_running", None),
        None => return res("unknown", Some("the activation marker predates ADR-0006 and carries no installer_kind".into())),
    }
    let why = match judge(marker, &cfg.allowlist, now) {
        Ok(None) => return res("valid", None),
        Ok(Some(why)) => why,
        Err(e) => return res("unknown", Some(e)),
    };
    match cfg.on_expiry {
        OnExpiry::Flag => res("flagged", Some(why)),
        OnExpiry::Stop => match stop(dir, &name) {
            Ok(()) => res("stopped", Some(why)),
            Err(e) => res("retry", Some(format!("{why}; stop failed: {e}"))),
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::manifest_run::{write_activation_marker, ACTIVATION_MARKER_FILE};
    use std::cell::RefCell;

    const PUB: &str = "1111111111111111111111111111111111111111111111111111111111111111";

    fn marker(project: &str, kind: Option<&str>, expires_at: Option<u64>) -> ActivationMarker {
        ActivationMarker {
            manifest_id: "22".repeat(32),
            publisher_pubkey: PUB.to_string(),
            project_name: project.to_string(),
            activated_at: 1,
            ct_agent_version: "test".to_string(),
            expires_at,
            installer_kind: kind.map(str::to_string),
            bundle_sha256: Some("33".repeat(32)),
        }
    }

    fn cfg(work_dir: &Path, on_expiry: OnExpiry, trusted: &str, strict: bool) -> ReconcileConfig {
        ReconcileConfig {
            work_dir: work_dir.to_path_buf(),
            allowlist: TrustAllowlist::parse(trusted).unwrap(),
            on_expiry,
            strict,
            audit_log: work_dir.join(controls::AUDIT_FILE),
            audit_forward: None,
            principal: Principal { name: "test".into(), source: "os_user" },
        }
    }

    fn activation(root: &Path, project: &str, m: &ActivationMarker) {
        let dir = root.join(project);
        std::fs::create_dir(&dir).unwrap();
        write_activation_marker(&dir, m).unwrap();
    }

    #[test]
    fn each_activation_gets_one_outcome_and_one_record() {
        let root = tempfile::tempdir().unwrap();
        let far = unix_now().unwrap() + 3600;
        activation(root.path(), "a-valid", &marker("a-valid", Some("compose"), Some(far)));
        activation(root.path(), "b-expired", &marker("b-expired", Some("compose"), Some(1)));
        activation(root.path(), "c-old", &marker("c-old", None, None));
        activation(root.path(), "d-binary", &marker("d-binary", Some("binary"), Some(1)));
        activation(root.path(), "e-stopfails", &marker("e-stopfails", Some("compose"), Some(1)));
        std::fs::create_dir(root.path().join("f-unmarked")).unwrap();
        std::fs::create_dir(root.path().join("g-corrupt")).unwrap();
        std::fs::write(root.path().join("g-corrupt").join(ACTIVATION_MARKER_FILE), b"{").unwrap();

        let stopped = RefCell::new(Vec::new());
        let stop = |_: &Path, project: &str| {
            stopped.borrow_mut().push(project.to_string());
            if project == "e-stopfails" { Err("daemon gone".to_string()) } else { Ok(()) }
        };
        let run = run_reconcile(&cfg(root.path(), OnExpiry::Stop, PUB, false), &stop).unwrap();
        let results = &run.results;
        let got: Vec<_> = results.iter().map(|r| (r.dir.as_str(), r.outcome)).collect();
        assert_eq!(
            got,
            [
                ("a-valid", "valid"),
                ("b-expired", "stopped"),
                ("c-old", "unknown"),
                ("d-binary", "not_running"),
                ("e-stopfails", "retry"),
                ("g-corrupt", "unknown"),
            ]
        );
        assert_eq!(*stopped.borrow(), ["b-expired", "e-stopfails"]);
        assert_eq!(run.exit_code(), 1);
        assert_eq!(controls::verify_audit_chain(&root.path().join(controls::AUDIT_FILE)).unwrap(), 5);
    }

    #[test]
    fn a_publisher_dropped_from_the_allowlist_is_flagged_and_strict_refuses_unknown() {
        let root = tempfile::tempdir().unwrap();
        let far = unix_now().unwrap() + 3600;
        activation(root.path(), "a", &marker("a", Some("compose"), Some(far)));
        let other = "44".repeat(32);
        let never = |_: &Path, _: &str| -> Result<(), String> { panic!("flag never stops") };
        let run = run_reconcile(&cfg(root.path(), OnExpiry::Flag, &other, false), &never).unwrap();
        assert_eq!(run.results[0].outcome, "flagged");
        assert_eq!(run.results[0].reason.as_deref(), Some("publisher_not_trusted"));
        assert_eq!(run.exit_code(), 2);

        activation(root.path(), "b", &marker("b", None, None));
        let run = run_reconcile(&cfg(root.path(), OnExpiry::Flag, PUB, true), &never).unwrap();
        assert!(run.strict_refused.as_deref().unwrap().contains("\"b\""), "{run:?}");
        assert_eq!(run.exit_code(), STRICT_REFUSED_EXIT);
    }

    #[test]
    fn strict_reports_every_stop_it_made_before_refusing() {
        let root = tempfile::tempdir().unwrap();
        activation(root.path(), "a-expired", &marker("a-expired", Some("compose"), Some(1)));
        activation(root.path(), "b-old", &marker("b-old", None, None));
        let stopped = RefCell::new(Vec::new());
        let stop = |_: &Path, p: &str| {
            stopped.borrow_mut().push(p.to_string());
            Ok(())
        };
        let run = run_reconcile(&cfg(root.path(), OnExpiry::Stop, PUB, true), &stop).unwrap();
        assert_eq!(*stopped.borrow(), ["a-expired"]);
        let got: Vec<_> = run.results.iter().map(|r| (r.dir.as_str(), r.outcome)).collect();
        assert_eq!(got, [("a-expired", "stopped"), ("b-old", "unknown")], "the stop is reported, not hidden");
        assert_eq!(run.exit_code(), STRICT_REFUSED_EXIT);
        let json = run.to_json();
        assert_eq!(json["activations"][0]["outcome"], "stopped");
        assert!(json["strict_refused"].as_str().unwrap().contains("CT_MANIFEST_STRICT=1"));
        assert_eq!(controls::verify_audit_chain(&root.path().join(controls::AUDIT_FILE)).unwrap(), 2, "both recorded");

        let dry = run_reconcile_dry(&cfg(root.path(), OnExpiry::Stop, PUB, true)).unwrap();
        assert_eq!((dry.results[0].outcome, dry.exit_code()), ("would_stop", STRICT_REFUSED_EXIT));
        let clean = run_reconcile(&cfg(root.path(), OnExpiry::Stop, PUB, false), &stop).unwrap();
        assert_eq!((clean.strict_refused.as_deref(), clean.exit_code(), clean.to_json()["strict_refused"].is_null()), (None, 2, true));
    }

    #[test]
    fn a_marker_naming_another_project_is_unknown_and_nothing_is_stopped() {
        let root = tempfile::tempdir().unwrap();
        activation(root.path(), "mine", &marker("theirs", Some("compose"), Some(1)));
        let never = |_: &Path, p: &str| -> Result<(), String> { panic!("stopped {p}") };
        let run = run_reconcile(&cfg(root.path(), OnExpiry::Stop, PUB, false), &never).unwrap();
        assert_eq!((run.results[0].dir.as_str(), run.results[0].outcome), ("mine", "unknown"));
        let reason = run.results[0].reason.as_deref().unwrap();
        assert!(reason.contains("\"theirs\"") && reason.contains("\"mine\""), "{reason}");
        assert_eq!(run.exit_code(), 2);
    }

    #[test]
    fn a_record_that_cannot_be_forwarded_does_not_stop_a_stop() {
        let root = tempfile::tempdir().unwrap();
        activation(root.path(), "a", &marker("a", Some("compose"), Some(1)));
        let refusing = controls::forward_sink::start(500);
        let mut c = cfg(root.path(), OnExpiry::Stop, PUB, false);
        c.audit_forward = controls::audit_forward_from(&|k: &str| {
            (k == controls::AUDIT_FORWARD_URL_ENV).then(|| refusing.url.clone())
        })
        .unwrap();
        let results = run_reconcile(&c, &|_: &Path, _: &str| Ok(())).unwrap().results;
        assert_eq!(results[0].outcome, "stopped");
        assert_eq!(refusing.bodies().len(), 1, "the forward was tried");
        assert_eq!(controls::verify_audit_chain(&root.path().join(controls::AUDIT_FILE)).unwrap(), 1);
    }

    #[test]
    fn a_dry_run_stops_nothing_and_records_nothing() {
        let root = tempfile::tempdir().unwrap();
        let far = unix_now().unwrap() + 3600;
        activation(root.path(), "a-valid", &marker("a-valid", Some("compose"), Some(far)));
        activation(root.path(), "b-expired", &marker("b-expired", Some("compose"), Some(1)));
        let results = run_reconcile_dry(&cfg(root.path(), OnExpiry::Stop, PUB, false)).unwrap().results;
        let got: Vec<_> = results.iter().map(|r| (r.dir.as_str(), r.outcome)).collect();
        assert_eq!(got, [("a-valid", "valid"), ("b-expired", "would_stop")]);
        assert!(results[1].reason.as_deref().unwrap().contains("expired"));
        let flagged = run_reconcile_dry(&cfg(root.path(), OnExpiry::Flag, PUB, false)).unwrap().results;
        assert_eq!(flagged[1].outcome, "flagged");
        assert!(!root.path().join(controls::AUDIT_FILE).exists(), "a dry run writes no audit record");
    }

    #[test]
    fn on_expiry_is_required() {
        let f = |k: &str| match k {
            "CT_MANIFEST_WORK_DIR" => Some("/w".to_string()),
            "CT_MANIFEST_TRUST_ALLOWLIST" => Some(PUB.to_string()),
            _ => None,
        };
        assert!(ReconcileConfig::from_lookup(f).err().unwrap().contains(ON_EXPIRY_ENV));
        let g = |k: &str| if k == ON_EXPIRY_ENV { Some("later".to_string()) } else { f(k) };
        assert!(ReconcileConfig::from_lookup(g).err().unwrap().contains("neither"));
        let h = |k: &str| if k == ON_EXPIRY_ENV { Some("stop".to_string()) } else { f(k) };
        assert_eq!(ReconcileConfig::from_lookup(h).unwrap().on_expiry, OnExpiry::Stop);
    }
}
