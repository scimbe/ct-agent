//! `ct-agent manifest reconcile` against a REAL Docker daemon (CADS-agent-marketplace ADR-0006,
//! pattern 4). Ignored by default -- it needs a running daemon and the `busybox:1.36` image (or
//! network to pull it):
//!
//! ```sh
//! cargo test --test reconcile_docker -- --ignored --nocapture
//! ```
//!
//! Two compose projects are started with `docker compose -p <name> up -d`, each with the
//! activation marker `manifest activate` would have left: one whose manifest expired, one valid.
//! The binary's `manifest reconcile` with `CT_MANIFEST_ON_EXPIRY=stop` must stop exactly the
//! expired one, leave the valid one running, and record both outcomes in a valid audit chain.

use std::path::Path;
use std::process::Command;

const BIN: &str = env!("CARGO_BIN_EXE_ct-agent");
const IMAGE: &str = "busybox:1.36";
const PUBLISHER: &str = "5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a";

fn docker(args: &[&str], dir: &Path) -> std::process::Output {
    Command::new("docker").args(args).current_dir(dir).output().expect("docker CLI on PATH")
}

/// Container ids of `project` that are running.
fn running(project: &str, dir: &Path) -> Vec<String> {
    let filter = format!("label=com.docker.compose.project={project}");
    let out = docker(&["ps", "-q", "--filter", &filter], dir);
    assert!(out.status.success(), "docker ps: {}", String::from_utf8_lossy(&out.stderr));
    String::from_utf8_lossy(&out.stdout).lines().map(str::to_string).collect()
}

/// `<work>/<project>` with a one-service compose file and the activation marker, then `up -d`.
fn start_activation(work: &Path, project: &str, expires_at: u64) {
    let dir = work.join(project);
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(
        dir.join("docker-compose.yml"),
        format!("services:\n  sleeper:\n    image: {IMAGE}\n    command: [\"sleep\", \"3600\"]\n"),
    )
    .unwrap();
    let marker = serde_json::json!({
        "manifest_id": "6b".repeat(32),
        "publisher_pubkey": PUBLISHER,
        "project_name": project,
        "activated_at": 1,
        "ct_agent_version": env!("CARGO_PKG_VERSION"),
        "expires_at": expires_at,
        "installer_kind": "compose",
        "bundle_sha256": "00".repeat(32),
    });
    std::fs::write(dir.join(".ct-agent-activation.json"), serde_json::to_vec_pretty(&marker).unwrap()).unwrap();
    let out = docker(&["compose", "-p", project, "up", "-d"], &dir);
    assert!(out.status.success(), "docker compose up {project}: {}", String::from_utf8_lossy(&out.stderr));
    assert!(!running(project, &dir).is_empty(), "{project} must be running before reconcile");
}

#[test]
#[ignore = "needs a running Docker daemon and the busybox:1.36 image"]
fn reconcile_stops_an_expired_compose_activation_on_a_real_daemon() {
    let info = Command::new("docker").args(["info", "--format", "{{.ServerVersion}}"]).output().expect("docker CLI");
    assert!(info.status.success(), "no Docker daemon reachable: {}", String::from_utf8_lossy(&info.stderr));
    eprintln!("docker daemon {}", String::from_utf8_lossy(&info.stdout).trim());

    let tmp = tempfile::tempdir().unwrap();
    let work = tmp.path().join("work");
    let pid = std::process::id();
    let (expired, valid) = (format!("ctrecon-expired-{pid}"), format!("ctrecon-valid-{pid}"));
    let far = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs() + 3600;
    start_activation(&work, &expired, 1);
    start_activation(&work, &valid, far);

    let out = Command::new(BIN)
        .args(["manifest", "reconcile"])
        .env("CT_MANIFEST_WORK_DIR", &work)
        .env("CT_MANIFEST_TRUST_ALLOWLIST", PUBLISHER)
        .env("CT_MANIFEST_ON_EXPIRY", "stop")
        .env("CT_MANIFEST_PRINCIPAL", "reconcile-test")
        .env_remove("CT_MANIFEST_AUDIT_LOG")
        .env_remove("CT_MANIFEST_AUDIT_FORWARD_URL")
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&out.stdout);
    eprintln!("reconcile exit {:?}\n{stdout}\n{}", out.status.code(), String::from_utf8_lossy(&out.stderr));

    // Clean up the valid project whatever the assertions say.
    let still_valid = running(&valid, &work.join(&valid));
    let stopped_expired = running(&expired, &work.join(&expired));
    let _ = docker(&["compose", "-p", &valid, "down"], &work.join(&valid));
    let _ = docker(&["compose", "-p", &expired, "down"], &work.join(&expired));

    assert_eq!(out.status.code(), Some(0), "nothing flagged or failed");
    let report: serde_json::Value = serde_json::from_str(&stdout).unwrap();
    let outcome = |dir: &str| {
        report["activations"].as_array().unwrap().iter().find(|a| a["dir"] == dir).map(|a| a["outcome"].clone()).unwrap()
    };
    assert_eq!(outcome(&expired), "stopped");
    assert_eq!(outcome(&valid), "valid");
    assert!(stopped_expired.is_empty(), "the expired project still runs: {stopped_expired:?}");
    assert!(!still_valid.is_empty(), "the valid project must be left running");

    let log = work.join(".ct-agent-audit.jsonl");
    assert_eq!(ct_agent::manifest_run::controls::verify_audit_chain(&log).unwrap(), 2);
    let text = std::fs::read_to_string(&log).unwrap();
    assert!(text.contains("\"outcome\":\"stopped\"") && text.contains("\"principal\":\"reconcile-test\""), "{text}");
}
