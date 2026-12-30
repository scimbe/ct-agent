//! End to end through `run_activate` (ADR-0006): a real signed Binary manifest with a local
//! bundle, run unsandboxed (`CT_ALLOW_UNSANDBOXED=1`, so the test needs no bwrap), with the
//! audit log and approvals as `manifest activate` reads them from the environment.

use super::controls::{self, sign_approval, verify_audit_chain, AUDIT_FILE};
use super::*;
use std::collections::HashMap;

/// A signed Binary manifest whose local bundle's `run.sh` touches `ran`; shared with the
/// bridge tests in `channel_run` and the `up`/MCP tests (`link::fixture`).
pub(crate) struct Fixture {
    _tmp: tempfile::TempDir,
    pub(crate) root: PathBuf,
    pub(crate) manifest_path: PathBuf,
    pub(crate) publisher: [u8; 32],
    pub(crate) manifest_id: [u8; 32],
    pub(crate) bundle_sha: [u8; 32],
}

pub(crate) fn fixture() -> Fixture {
    use sha2::{Digest, Sha256};
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().to_path_buf();
    let src = root.join("src");
    std::fs::create_dir(&src).unwrap();
    std::fs::write(src.join("run.sh"), "#!/bin/sh\ntouch ran\necho ok\n").unwrap();
    std::fs::write(src.join("verify.sh"), "#!/bin/sh\nexit 0\n").unwrap();
    let bundle = root.join("bundle.tar.gz");
    let status = std::process::Command::new("tar")
        .args(["-czf", bundle.to_str().unwrap(), "-C", src.to_str().unwrap(), "run.sh", "verify.sh"])
        .status()
        .unwrap();
    assert!(status.success());
    let bundle_sha: [u8; 32] = Sha256::digest(std::fs::read(&bundle).unwrap()).into();
    let key = SigningKey::from_bytes(&[0x5a; 32]);
    let manifest_id = [0x6b; 32];
    let manifest = ServiceManifest::sign_new(
        &key,
        manifest_id,
        "adr6-e2e".to_string(),
        "0.1.0".to_string(),
        InstallerKind::Binary,
        BundleRef { url: bundle.to_str().unwrap().to_string(), sha256: bundle_sha, compose_file: "run.sh".to_string() },
        vec![],
        VerifySpec { script: "verify.sh".to_string(), timeout_secs: 30 },
        0,
        u64::MAX / 2,
        None,
        None,
    );
    let manifest_path = root.join("manifest.json");
    std::fs::write(&manifest_path, serde_json::to_vec(&manifest).unwrap()).unwrap();
    Fixture { publisher: key.verifying_key().to_bytes(), _tmp: tmp, root, manifest_path, manifest_id, bundle_sha }
}

fn approver() -> SigningKey {
    SigningKey::from_bytes(&[0x7c; 32])
}

fn env(fx: &Fixture, project: &str, extra: &[(&str, String)]) -> ActivateCliConfig {
    let mut m: HashMap<String, String> = [
        ("CT_MANIFEST_URL", fx.manifest_path.to_str().unwrap().to_string()),
        ("CT_MANIFEST_ALLOW_LOCAL_PATH", "1".to_string()),
        ("CT_MANIFEST_TRUST_ALLOWLIST", hex_encode(&fx.publisher)),
        ("CT_MANIFEST_PROJECT_NAME", project.to_string()),
        ("CT_MANIFEST_WORK_DIR", fx.root.join("work").to_str().unwrap().to_string()),
        ("CT_ALLOW_UNSANDBOXED", "1".to_string()),
        ("CT_MANIFEST_PRINCIPAL", "ops@test".to_string()),
        ("CT_MANIFEST_APPROVERS", hex_encode(&approver().verifying_key().to_bytes())),
        ("CT_MANIFEST_APPROVAL_SCOPE", "risky".to_string()),
    ]
    .into_iter()
    .map(|(k, v)| (k.to_string(), v))
    .collect();
    for (k, v) in extra {
        m.insert(k.to_string(), v.clone());
    }
    ActivateCliConfig::from_lookup(move |k| m.get(k).cloned()).unwrap()
}

fn records(path: &Path) -> Vec<serde_json::Value> {
    std::fs::read_to_string(path).unwrap().lines().map(|l| serde_json::from_str(l).unwrap()).collect()
}

#[tokio::test]
async fn without_an_approval_nothing_runs_and_the_refusal_is_recorded() {
    let fx = fixture();
    let activation = run_activate(env(&fx, "noapproval", &[])).await.unwrap();
    match &activation.report {
        InstallReport::Rejected { reason, .. } => {
            assert!(reason.starts_with("pre_execution_refused: approval required"), "{reason}");
            assert!(reason.contains("binary_executable") && reason.contains("unsandboxed_allowed"), "{reason}");
        }
        other => panic!("expected a refusal, got {other:?}"),
    }
    assert!(!activation.install_dir.join("ran").exists(), "the bundle must not have run");
    let log = fx.root.join("work").join(AUDIT_FILE);
    let recs = records(&log);
    assert_eq!(recs.len(), 2, "{recs:?}");
    assert_eq!(recs[0]["phase"], "pre_execution");
    assert_eq!(recs[0]["verdict"], "deny");
    assert_eq!(recs[0]["principal"], "ops@test");
    assert_eq!(recs[0]["principal_source"], "env:CT_MANIFEST_PRINCIPAL");
    assert_eq!(recs[0]["bundle_sha256"], hex_encode(&fx.bundle_sha));
    assert_eq!(recs[1]["phase"], "result");
    assert_eq!(recs[1]["status"], "rejected");
    assert_eq!(verify_audit_chain(&log).unwrap(), 2);
}

#[tokio::test]
async fn an_approval_admits_one_activation_and_the_marker_carries_what_reconcile_needs() {
    let fx = fixture();
    let approval = sign_approval(&approver(), [0x01; 16], &fx.manifest_id, &fx.bundle_sha, u64::MAX / 4);
    let approval_path = fx.root.join("approval.json");
    std::fs::write(&approval_path, serde_json::to_vec(&approval).unwrap()).unwrap();
    let with = [("CT_MANIFEST_APPROVAL", approval_path.to_str().unwrap().to_string())];

    let first = run_activate(env(&fx, "first", &with)).await.unwrap();
    assert!(report_is_ok(&first.report), "{:?}", first.report);
    assert!(first.install_dir.join("ran").exists());
    let marker = read_activation_marker(&first.install_dir).unwrap().unwrap();
    assert_eq!(marker.expires_at, Some(u64::MAX / 2));
    assert_eq!(marker.installer_kind.as_deref(), Some("binary"));
    assert_eq!(marker.bundle_sha256, Some(hex_encode(&fx.bundle_sha)));

    let second = run_activate(env(&fx, "second", &with)).await.unwrap();
    match &second.report {
        InstallReport::Rejected { reason, .. } => assert!(reason.contains("already used"), "{reason}"),
        other => panic!("a spent approval must not admit a second activation, got {other:?}"),
    }
    assert!(!second.install_dir.join("ran").exists());

    let log = fx.root.join("work").join(AUDIT_FILE);
    let recs = records(&log);
    let verdicts: Vec<_> = recs.iter().map(|r| (r["phase"].as_str().unwrap(), r["verdict"].as_str().or(r["status"].as_str()).unwrap())).collect();
    // The approval is consumed before the pre-execution record is written, so the second attempt
    // is recorded as the refusal it is.
    assert_eq!(verdicts, [("pre_execution", "allow"), ("result", "ok"), ("pre_execution", "deny"), ("result", "rejected")]);
    assert_eq!(recs[0]["approval"]["mode"], "approved");
    assert_eq!(verify_audit_chain(&log).unwrap(), 4);
}

#[tokio::test]
async fn two_of_three_approvers_admit_one_activation_and_a_spent_one_refuses_the_next() {
    let fx = fixture();
    let keys: Vec<SigningKey> = (0x31..=0x33u8).map(|b| SigningKey::from_bytes(&[b; 32])).collect();
    let approvers = keys.iter().map(|k| hex_encode(&k.verifying_key().to_bytes())).collect::<Vec<_>>().join(",");
    let write = |name: &str, key: &SigningKey, id: u8| {
        let path = fx.root.join(name);
        let a = sign_approval(key, [id; 16], &fx.manifest_id, &fx.bundle_sha, u64::MAX / 4);
        std::fs::write(&path, serde_json::to_vec(&a).unwrap()).unwrap();
        path.to_str().unwrap().to_string()
    };
    let (a1, a3, a1b) = (write("a1.json", &keys[0], 0x41), write("a3.json", &keys[2], 0x43), write("a1b.json", &keys[0], 0x44));
    let with = |list: String| {
        vec![
            ("CT_MANIFEST_APPROVERS", approvers.clone()),
            ("CT_MANIFEST_APPROVAL_SCOPE", "all".to_string()),
            ("CT_MANIFEST_APPROVALS_REQUIRED", "2".to_string()),
            ("CT_MANIFEST_APPROVAL", list),
        ]
    };

    // The same approver twice is one approver: refused, and nothing is consumed.
    let same = run_activate(env(&fx, "same", &with(format!("{a1},{a1b}")))).await.unwrap();
    match &same.report {
        InstallReport::Rejected { reason, .. } => assert!(reason.contains("2 distinct approvers required"), "{reason}"),
        other => panic!("expected a refusal, got {other:?}"),
    }
    assert!(!same.install_dir.join("ran").exists());

    let ok = run_activate(env(&fx, "two", &with(format!("{a1},{a3}")))).await.unwrap();
    assert!(report_is_ok(&ok.report), "{:?}", ok.report);

    // a1 is spent now: even with a fresh second approval of approver 1, the spent one refuses.
    let again = run_activate(env(&fx, "again", &with(format!("{a1b},{a1},{a3}")))).await.unwrap();
    match &again.report {
        InstallReport::Rejected { reason, .. } => assert!(reason.contains("already used"), "{reason}"),
        other => panic!("expected a refusal, got {other:?}"),
    }
    assert!(!fx.root.join("work").join(controls::APPROVALS_DIR).join("44".repeat(16)).exists(), "a1b was not burnt");

    let log = fx.root.join("work").join(AUDIT_FILE);
    let recs = records(&log);
    let pre: Vec<_> = recs.iter().filter(|r| r["phase"] == "pre_execution").collect();
    assert_eq!(pre.iter().map(|r| r["verdict"].as_str().unwrap()).collect::<Vec<_>>(), ["deny", "allow", "deny"]);
    assert_eq!(pre[1]["approval"]["required"], 2);
    assert_eq!(pre[1]["approval"]["approval_ids"], serde_json::json!(["41".repeat(16), "43".repeat(16)]));
    assert_eq!(pre[1]["approval"]["approvers"].as_array().unwrap().len(), 2);
    assert_eq!(verify_audit_chain(&log).unwrap(), 6);
}

#[tokio::test]
async fn a_pre_execution_record_that_cannot_be_forwarded_refuses_the_activation() {
    let fx = fixture();
    let refusing = controls::forward_sink::start(503);
    let cfg = env(&fx, "noforward", &[(controls::AUDIT_FORWARD_URL_ENV, refusing.url.clone())]);
    let cfg = ActivateCliConfig { approval: controls::ApprovalPolicy::NotConfigured, ..cfg };
    let activation = run_activate(cfg).await.unwrap();
    match &activation.report {
        InstallReport::Rejected { reason, .. } => {
            assert!(reason.contains("not forwarded") && reason.contains("HTTP 503"), "{reason}")
        }
        other => panic!("expected a refusal, got {other:?}"),
    }
    assert!(!activation.install_dir.join("ran").exists(), "the bundle must not have run");
    // Both records were tried: the pre-execution one (refusing) and the result (a warning only).
    assert_eq!(refusing.bodies().len(), 2);
}

#[tokio::test]
async fn every_activation_record_leaves_the_host() {
    let fx = fixture();
    let sink = controls::forward_sink::start(204);
    let cfg = env(&fx, "forwarded", &[(controls::AUDIT_FORWARD_URL_ENV, sink.url.clone())]);
    let cfg = ActivateCliConfig { approval: controls::ApprovalPolicy::NotConfigured, ..cfg };
    let activation = run_activate(cfg).await.unwrap();
    assert!(report_is_ok(&activation.report), "{:?}", activation.report);
    let local = records(&fx.root.join("work").join(AUDIT_FILE));
    assert_eq!(sink.bodies(), local);
    assert_eq!(local.iter().map(|r| r["phase"].as_str().unwrap()).collect::<Vec<_>>(), ["pre_execution", "result"]);
}

#[tokio::test]
async fn an_audit_log_that_cannot_be_written_refuses_the_activation() {
    let fx = fixture();
    let blocker = fx.root.join("not-a-dir");
    std::fs::write(&blocker, b"x").unwrap();
    let cfg = env(
        &fx,
        "noaudit",
        &[(controls::AUDIT_LOG_ENV, blocker.join("audit.jsonl").to_str().unwrap().to_string())],
    );
    // Approvals off for this one, so only the audit write stands between the manifest and a run.
    let cfg = ActivateCliConfig { approval: controls::ApprovalPolicy::NotConfigured, ..cfg };
    let activation = run_activate(cfg).await.unwrap();
    match &activation.report {
        InstallReport::Rejected { reason, .. } => assert!(reason.contains("audit record not written"), "{reason}"),
        other => panic!("expected a refusal, got {other:?}"),
    }
    assert!(!activation.install_dir.join("ran").exists());
}

#[tokio::test]
async fn an_activation_bound_to_a_plan_refuses_a_different_manifest() {
    let fx = fixture();
    let planned_manifest: ServiceManifest = serde_json::from_slice(&std::fs::read(&fx.manifest_path).unwrap()).unwrap();
    let planned_digest = manifest_digest(&planned_manifest);
    let bound = |project: &str, digest: String| ActivateCliConfig {
        approval: controls::ApprovalPolicy::NotConfigured,
        expected_manifest_digest: Some(digest),
        ..env(&fx, project, &[])
    };
    let refused = |report: &InstallReport| match report {
        InstallReport::Rejected { reason, .. } => assert!(reason.contains("manifest_changed_since_plan"), "{reason}"),
        other => panic!("expected a refusal, got {other:?}"),
    };

    let activation = run_activate(bound("boundplan", "00".repeat(32))).await.unwrap();
    refused(&activation.report);
    assert!(!activation.install_dir.join("ran").exists(), "nothing of the other manifest ran");

    // The same manifest_id, signed by the same (trusted) publisher, with other content: what
    // the URL serves now is not what was planned, whatever its id says.
    for change in ["version", "expiry"] {
        let mut other = planned_manifest.clone();
        match change {
            "version" => other.version = "0.2.0".to_string(),
            _ => other.expires_at -= 1,
        }
        other.sign_in_place(&SigningKey::from_bytes(&[0x5a; 32]));
        assert_eq!(other.manifest_id, planned_manifest.manifest_id);
        assert!(other.is_valid(1), "a validly signed manifest of the trusted publisher");
        assert_ne!(manifest_digest(&other), planned_digest);
        std::fs::write(&fx.manifest_path, serde_json::to_vec(&other).unwrap()).unwrap();
        let project = format!("sameid-{change}");
        let activation = run_activate(bound(&project, planned_digest.clone())).await.unwrap();
        refused(&activation.report);
        assert!(!activation.install_dir.join("ran").exists(), "{change}: nothing of the other manifest ran");
    }
    let recs = records(&fx.root.join("work").join(AUDIT_FILE));
    assert!(recs.iter().filter(|r| r["phase"] == "pre_execution").all(|r| r["verdict"] == "deny"), "{recs:?}");

    std::fs::write(&fx.manifest_path, serde_json::to_vec(&planned_manifest).unwrap()).unwrap();
    let activation = run_activate(bound("sameplan", planned_digest.to_uppercase())).await.unwrap();
    assert!(report_is_ok(&activation.report), "the planned manifest runs: {:?}", activation.report);
    let recs = records(&fx.root.join("work").join(AUDIT_FILE));
    let allow = recs.iter().find(|r| r["verdict"] == "allow").unwrap();
    assert_eq!(allow["manifest_digest"], planned_digest, "the record names the content that ran");
}

#[tokio::test]
async fn a_manifest_with_100_kib_of_unknown_keys_cannot_brick_the_audit_log() {
    let fx = fixture();
    let mut v: serde_json::Value = serde_json::from_slice(&std::fs::read(&fx.manifest_path).unwrap()).unwrap();
    for i in 0..1500 {
        v[format!("unknown_{i:04}_{}", "u".repeat(60))] = serde_json::json!(1);
    }
    std::fs::write(&fx.manifest_path, serde_json::to_vec(&v).unwrap()).unwrap();
    let cfg = env(&fx, "hostile", &[(controls::STRICT_ENV, "1".to_string())]);
    let activation = run_activate(cfg).await.unwrap();
    match &activation.report {
        InstallReport::Rejected { reason, .. } => assert!(reason.len() > 64 * 1024, "the refusal itself is long: {}", reason.len()),
        other => panic!("expected a refusal, got {other:?}"),
    }
    let log = fx.root.join("work").join(AUDIT_FILE);
    let text = std::fs::read_to_string(&log).unwrap();
    assert!(text.lines().all(|l| l.len() < 16 * 1024), "every line is capped");
    let recs = records(&log);
    assert_eq!(recs[0]["unknown_fields"].as_array().unwrap().len(), controls::AUDIT_LIST_MAX);
    assert_eq!(recs[0]["unknown_fields_omitted"], 1500 - controls::AUDIT_LIST_MAX);
    assert!(recs[0]["reason"].as_str().unwrap().contains("more characters cut"), "{}", recs[0]["reason"]);
    assert!(recs[1]["reason"].as_str().unwrap().chars().count() < controls::AUDIT_TEXT_MAX + 64);
    // The log still takes records: the next activation is not refused by its own audit write.
    std::fs::write(&fx.manifest_path, serde_json::to_vec(&{
        let mut v = v;
        v.as_object_mut().unwrap().retain(|k, _| !k.starts_with("unknown_"));
        v
    }).unwrap())
    .unwrap();
    let cfg = ActivateCliConfig { approval: controls::ApprovalPolicy::NotConfigured, ..env(&fx, "after", &[]) };
    assert!(report_is_ok(&run_activate(cfg).await.unwrap().report));
    assert_eq!(verify_audit_chain(&log).unwrap(), 4);
}

#[tokio::test]
async fn strict_refuses_a_manifest_with_keys_this_build_does_not_read() {
    let fx = fixture();
    let mut v: serde_json::Value = serde_json::from_slice(&std::fs::read(&fx.manifest_path).unwrap()).unwrap();
    v["zeta"] = serde_json::json!("unsigned");
    std::fs::write(&fx.manifest_path, serde_json::to_vec(&v).unwrap()).unwrap();
    let cfg = env(&fx, "strict", &[(controls::STRICT_ENV, "1".to_string())]);
    let activation = run_activate(cfg).await.unwrap();
    match &activation.report {
        InstallReport::Rejected { reason, .. } => assert!(reason.contains("[\"zeta\"]"), "{reason}"),
        other => panic!("expected a refusal, got {other:?}"),
    }
}
