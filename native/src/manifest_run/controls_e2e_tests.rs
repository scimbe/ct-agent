//! End to end through `run_activate` (ADR-0006): a real signed Binary manifest with a local
//! bundle, run unsandboxed (`CT_ALLOW_UNSANDBOXED=1`, so the test needs no bwrap), with the
//! audit log and approvals as `manifest activate` reads them from the environment.

use super::controls::{self, sign_approval, verify_audit_chain, AUDIT_FILE};
use super::*;
use std::collections::HashMap;

struct Fixture {
    _tmp: tempfile::TempDir,
    root: PathBuf,
    manifest_path: PathBuf,
    publisher: [u8; 32],
    manifest_id: [u8; 32],
    bundle_sha: [u8; 32],
}

fn fixture() -> Fixture {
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
