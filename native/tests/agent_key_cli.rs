//! `ct-agent agent-key init|show|install` as an operator runs them (scimbe/ct-agent#524): the
//! key is created owner-only and its public key printed; a binding is stored only when it
//! belongs to that key (and to `CT_AGENT_TOKEN`) and is still valid.

#![cfg(unix)]

use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::process::{Command, Output, Stdio};

use ct_common::agent_binding::{AgentBinding, SignedAgentBinding};
use sha2::{Digest, Sha256};

const BIN: &str = env!("CARGO_BIN_EXE_ct-agent");

fn run(state: &Path, token: Option<&str>, args: &[&str]) -> Output {
    let mut c = Command::new(BIN);
    c.args(["agent-key"]).args(args).env("CT_AGENT_STATE_DIR", state).env_remove("RUST_LOG").env_remove("CT_AGENT_TOKEN");
    if let Some(t) = token {
        c.env("CT_AGENT_TOKEN", t);
    }
    c.stdin(Stdio::null()).output().expect("ct-agent runs")
}

fn now() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs()
}

fn binding_file(dir: &Path, name: &str, pubkey: [u8; 32], token: [u8; 32], expires_in: i64) -> std::path::PathBuf {
    let issuer = ed25519_dalek::SigningKey::from_bytes(&[0x51; 32]);
    let binding = AgentBinding {
        tunnel_id: "tunnel".into(),
        token_hash: Sha256::digest(token).into(),
        agent_pubkey: pubkey,
        issued_at: now() - 100,
        expires_at: (now() as i64 + expires_in) as u64,
    };
    let path = dir.join(name);
    std::fs::write(&path, SignedAgentBinding::mint(&issuer, binding).encode()).unwrap();
    path
}

#[test]
fn init_creates_an_owner_only_key_and_prints_its_public_key_every_time() {
    let state = tempfile::tempdir().unwrap();
    let first = run(state.path(), None, &["init"]);
    assert!(first.status.success(), "{}", String::from_utf8_lossy(&first.stderr));
    let public = String::from_utf8(first.stdout).unwrap();
    assert_eq!(public.trim().len(), 64, "the public key, hex: {public}");
    let key = state.path().join("agent-key.key");
    assert_eq!(std::fs::metadata(&key).unwrap().permissions().mode() & 0o777, 0o600);
    let before = std::fs::read(&key).unwrap();

    let again = run(state.path(), None, &["init"]);
    assert_eq!(String::from_utf8(again.stdout).unwrap(), public, "init never replaces an existing key");
    assert_eq!(std::fs::read(&key).unwrap(), before);
    let shown = run(state.path(), None, &["show"]);
    assert_eq!(String::from_utf8(shown.stdout).unwrap(), public);
}

#[test]
fn install_stores_a_binding_for_this_key_and_token_and_nothing_else() {
    let state = tempfile::tempdir().unwrap();
    let out = run(state.path(), None, &["init"]);
    let public: [u8; 32] = ct_common::hex::decode_32(String::from_utf8(out.stdout).unwrap().trim()).unwrap();
    let token = [0x33u8; 32];
    let token_hex = ct_common::hex::encode(&token);
    let installed = state.path().join("agent-key.binding");

    // Another key's binding: refused, nothing stored.
    let wrong_key = binding_file(state.path(), "wrong-key.bin", [0x99; 32], token, 3600);
    let r = run(state.path(), Some(&token_hex), &["install", wrong_key.to_str().unwrap()]);
    assert!(!r.status.success());
    assert!(!installed.exists());

    // This key, another token: refused.
    let wrong_token = binding_file(state.path(), "wrong-token.bin", public, [0x44; 32], 3600);
    let r = run(state.path(), Some(&token_hex), &["install", wrong_token.to_str().unwrap()]);
    assert!(!r.status.success());
    assert!(!installed.exists());

    // Expired: refused.
    let expired = binding_file(state.path(), "expired.bin", public, token, -10);
    let r = run(state.path(), Some(&token_hex), &["install", expired.to_str().unwrap()]);
    assert!(!r.status.success());
    assert!(!installed.exists());

    // The right one: stored owner-only, and what the agent reads.
    let good = binding_file(state.path(), "good.bin", public, token, 3600);
    let r = run(state.path(), Some(&token_hex), &["install", good.to_str().unwrap()]);
    assert!(r.status.success(), "{}", String::from_utf8_lossy(&r.stderr));
    assert_eq!(std::fs::read(&installed).unwrap(), std::fs::read(&good).unwrap());
    assert_eq!(std::fs::metadata(&installed).unwrap().permissions().mode() & 0o777, 0o600);
}

#[test]
fn init_force_makes_a_new_key_and_keeps_the_old_file_beside_it() {
    let state = tempfile::tempdir().unwrap();
    let first = run(state.path(), None, &["init"]);
    let old_public = String::from_utf8(first.stdout).unwrap();
    let key = state.path().join("agent-key.key");
    let old_bytes = std::fs::read(&key).unwrap();
    // Without --force the key stays; with it, a new one, and the old file is not destroyed.
    let forced = run(state.path(), None, &["init", "--force"]);
    assert!(forced.status.success(), "{}", String::from_utf8_lossy(&forced.stderr));
    let new_public = String::from_utf8(forced.stdout).unwrap();
    assert_ne!(new_public, old_public);
    assert_eq!(std::fs::metadata(&key).unwrap().permissions().mode() & 0o777, 0o600);
    let kept: Vec<_> = std::fs::read_dir(state.path())
        .unwrap()
        .filter_map(|e| e.ok())
        .filter(|e| e.file_name().to_string_lossy().starts_with("agent-key.key.replaced-"))
        .collect();
    assert_eq!(kept.len(), 1, "the previous key is kept");
    assert_eq!(std::fs::read(kept[0].path()).unwrap(), old_bytes);
}

#[test]
fn enrol_takes_the_reset_code_from_a_file_or_stdin_and_never_from_the_command_line() {
    let state = tempfile::tempdir().unwrap();
    let token = "42".repeat(32);
    // A code as an argument is refused, and does not appear in any output.
    let secret = "QWER-TYUP-ASDF";
    let out = Command::new(BIN)
        .args(["agent-key", "enrol", "--reset-code", secret])
        .env("CT_AGENT_STATE_DIR", state.path())
        .env("CT_AGENT_TOKEN", &token)
        .env("CT_AGENT_CP_URL", "http://127.0.0.1:1")
        .stdin(Stdio::null())
        .output()
        .unwrap();
    assert!(!out.status.success());
    let all = format!("{}{}", String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr));
    assert!(all.contains("unknown option") && all.contains("--reset-code-file"), "{all}");
    // The file and stdin forms are understood (the control plane is not there: that is what fails).
    let file = state.path().join("code");
    std::fs::write(&file, secret).unwrap();
    for args in [vec!["--reset-code-file", file.to_str().unwrap()], vec!["--reset-code-stdin"]] {
        let mut c = Command::new(BIN);
        c.args(["agent-key", "enrol"]).args(&args).env("CT_AGENT_STATE_DIR", state.path()).env("CT_AGENT_TOKEN", &token).env("CT_AGENT_CP_URL", "http://127.0.0.1:1");
        let out = if args[0] == "--reset-code-stdin" {
            use std::io::Write;
            let mut child = c.stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::piped()).spawn().unwrap();
            child.stdin.take().unwrap().write_all(format!("{secret}\n").as_bytes()).unwrap();
            child.wait_with_output().unwrap()
        } else {
            c.stdin(Stdio::null()).output().unwrap()
        };
        let all = format!("{}{}", String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr));
        assert!(!out.status.success() && all.contains("unreachable"), "{args:?}: {all}");
        assert!(!all.contains(secret), "the code is never printed: {all}");
    }
}
