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
