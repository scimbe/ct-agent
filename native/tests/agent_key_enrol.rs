//! scimbe/ct-agent#524: the agent fetches and renews its key binding from the control plane by
//! itself, and stays harmless against one that does not offer that.
//!
//! The control plane here is a small mock that does what the real one does on the wire (checks
//! the possession signature over its challenge, mints a binding with the issuer key), so these
//! tests pin the agent's half: what it sends, what it writes, what it never does.

use std::sync::{Arc, Mutex};

use axum::extract::State;
use axum::http::{HeaderMap, StatusCode};
use axum::response::IntoResponse;
use axum::routing::{get, post};
use axum::{Json, Router};
use ct_agent::agent_key::{AgentKeyFiles, LoadedKey, ProofGate};
use ct_agent::agent_key_enrol::{
    check_cp_url, code_from_text, cp_url_from_env_with, enrol_once, plain_http_beyond_this_machine, read_reset_code_file, run_after, Enroller,
};
use ct_common::agent_binding::{
    enrol_challenge_check, enrol_challenge_mint, token_hash, verify_enrol, verify_enrol_with_code, AgentBinding, EnrolPurpose, SignedAgentBinding, ENROL_CHALLENGE_LEN,
};
use ct_common::RoutingToken;
use serde_json::{json, Value};

const SECRET: [u8; 32] = [0x77; 32];

fn now() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs()
}

fn hex(b: &[u8]) -> String {
    ct_common::hex::encode(b)
}

fn unhex<const N: usize>(s: &str) -> [u8; N] {
    ct_common::hex::decode(s).unwrap().try_into().unwrap()
}

#[derive(Clone, Copy, PartialEq)]
enum Mode {
    /// Issues bindings.
    Offers,
    /// An older control plane: no such route.
    Old,
    /// Answers every bind with 403 (the tunnel is bound to another key).
    Refuses,
    /// The tunnel was reset: a bind is refused unless it carries the owner's code ([`CODE`]) under
    /// the new key's `BindWithCode` signature.
    NeedsCode,
}

const CODE: &str = "QWER-TYUP-ASDF-JKLM-NPQR";

struct Cp {
    url: String,
    /// What the mock saw: (token header, body).
    binds: Arc<Mutex<Vec<(String, Value)>>>,
}

#[derive(Clone)]
struct Shared {
    binds: Arc<Mutex<Vec<(String, Value)>>>,
    challenges: Arc<Mutex<u32>>,
    mode: Mode,
    lifetime: u64,
}

fn issuer() -> ed25519_dalek::SigningKey {
    ed25519_dalek::SigningKey::from_bytes(&[0x51; 32])
}

async fn start_cp(mode: Mode, lifetime: u64) -> Cp {
    let shared = Shared { binds: Arc::default(), challenges: Arc::default(), mode, lifetime };
    let app = if mode == Mode::Old {
        Router::new()
    } else {
        Router::new()
            .route(
                "/agent-key/challenge",
                get(|State(s): State<Shared>| async move {
                    *s.challenges.lock().unwrap() += 1;
                    Json(json!({ "challenge": hex(&enrol_challenge_mint(&SECRET, now(), &[3; 16])) }))
                }),
            )
            .route(
                "/agent-key/bind",
                post(|State(s): State<Shared>, headers: HeaderMap, Json(body): Json<Value>| async move {
                    let tok = headers.get("x-ct-routing-token").and_then(|v| v.to_str().ok()).unwrap_or("").to_string();
                    s.binds.lock().unwrap().push((tok.clone(), body.clone()));
                    if s.mode == Mode::Refuses {
                        return (StatusCode::FORBIDDEN, Json(json!({"error": "refused"}))).into_response();
                    }
                    // What the real endpoint checks: a fresh challenge and the new key's own
                    // signature over challenge, token hash, purpose and key.
                    let challenge = unhex::<ENROL_CHALLENGE_LEN>(body["challenge"].as_str().unwrap());
                    if !enrol_challenge_check(&SECRET, &challenge, now()) {
                        return (StatusCode::UNPROCESSABLE_ENTITY, Json(json!({"error": "challenge"}))).into_response();
                    }
                    let token: [u8; 32] = unhex(&tok);
                    let pubkey: [u8; 32] = unhex(body["pubkey"].as_str().unwrap());
                    let sig: [u8; 64] = unhex(body["signature"].as_str().unwrap());
                    if s.mode == Mode::NeedsCode {
                        let ok = body["reset_code"]
                            .as_str()
                            .is_some_and(|c| c == CODE && verify_enrol_with_code(&pubkey, &challenge, &token_hash(&token), c, &sig));
                        if !ok {
                            return (StatusCode::FORBIDDEN, Json(json!({"error": "refused"}))).into_response();
                        }
                    } else if !verify_enrol(&pubkey, &challenge, &token_hash(&token), EnrolPurpose::Bind, &pubkey, &sig) {
                        return (StatusCode::FORBIDDEN, Json(json!({"error": "refused"}))).into_response();
                    }
                    let issued_at = now();
                    let signed = SignedAgentBinding::mint(
                        &issuer(),
                        AgentBinding {
                            tunnel_id: "t1".into(),
                            token_hash: token_hash(&token),
                            agent_pubkey: pubkey,
                            issued_at,
                            expires_at: issued_at + s.lifetime,
                        },
                    );
                    Json(json!({ "binding": hex(&signed.encode()), "issued_at": issued_at, "outcome": "created" })).into_response()
                }),
            )
            .with_state(shared.clone())
    };
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });
    Cp { url, binds: shared.binds }
}

fn files(dir: &tempfile::TempDir) -> AgentKeyFiles {
    AgentKeyFiles::from_env_with(&|k| (k == "CT_AGENT_STATE_DIR").then(|| dir.path().display().to_string())).unwrap().unwrap()
}

fn client() -> reqwest::Client {
    reqwest::Client::builder().timeout(std::time::Duration::from_secs(5)).build().unwrap()
}

fn token() -> RoutingToken {
    RoutingToken([0x42; 32])
}

#[tokio::test]
async fn a_first_run_creates_a_key_gets_a_binding_and_installs_it_for_the_next_registration() {
    let cp = start_cp(Mode::Offers, 14 * 24 * 3600).await;
    let dir = tempfile::tempdir().unwrap();
    let files = files(&dir);
    let gate = ProofGate::new(Some(files.clone()));
    assert!(LoadedKey::load(&files, &token(), now()).is_err(), "nothing yet");
    let wait = Enroller::default().step(&client(), &cp.url, &files, &token(), &gate).await;
    let key = LoadedKey::load(&files, &token(), now()).expect("key and binding are in place and valid for this token");
    assert!(key.expires_at() > now() + 13 * 24 * 3600);
    assert_eq!(wait, ct_agent::agent_key_enrol::CHECK_EVERY);
    // The token went in the header, never in the URL or the body; the key signed for itself.
    let binds = cp.binds.lock().unwrap();
    assert_eq!(binds.len(), 1);
    assert_eq!(binds[0].0, hex(&token().0));
    assert!(!binds[0].1.to_string().contains(&hex(&token().0)));
}

#[tokio::test]
async fn an_older_control_plane_is_a_quiet_no_op_that_leaves_no_key_behind() {
    let cp = start_cp(Mode::Old, 3600).await;
    let dir = tempfile::tempdir().unwrap();
    let files = files(&dir);
    let gate = ProofGate::new(Some(files.clone()));
    let wait = Enroller::default().step(&client(), &cp.url, &files, &token(), &gate).await;
    assert!(wait >= std::time::Duration::from_secs(3600), "asked again rarely: {wait:?}");
    assert!(!files.key.exists() && !files.binding.exists(), "a control plane that does not offer it must not cost a key file");
}

#[tokio::test]
async fn a_control_plane_that_is_down_changes_nothing_and_retries_soon() {
    let dir = tempfile::tempdir().unwrap();
    let files = files(&dir);
    let gate = ProofGate::new(Some(files.clone()));
    // A binding that works now stays untouched.
    let cp = start_cp(Mode::Offers, 14 * 24 * 3600).await;
    Enroller::default().step(&client(), &cp.url, &files, &token(), &gate).await;
    let before = std::fs::read(&files.binding).unwrap();
    let wait = Enroller::default().step(&client(), "http://127.0.0.1:1", &files, &token(), &gate).await;
    assert!(wait <= ct_agent::agent_key_enrol::CHECK_EVERY && wait >= std::time::Duration::from_secs(60), "{wait:?}");
    assert_eq!(std::fs::read(&files.binding).unwrap(), before);
    assert!(LoadedKey::load(&files, &token(), now()).is_ok());
}

#[tokio::test]
async fn a_refusal_keeps_the_key_and_the_old_binding_and_waits_long() {
    let ok = start_cp(Mode::Offers, 14 * 24 * 3600).await;
    let dir = tempfile::tempdir().unwrap();
    let files = files(&dir);
    let gate = ProofGate::new(Some(files.clone()));
    Enroller::default().step(&client(), &ok.url, &files, &token(), &gate).await;
    let before = std::fs::read(&files.binding).unwrap();
    let refusing = start_cp(Mode::Refuses, 3600).await;
    let wait = Enroller::default().step(&client(), &refusing.url, &files, &token(), &gate).await;
    assert!(wait >= std::time::Duration::from_secs(1800), "{wait:?}");
    assert_eq!(std::fs::read(&files.binding).unwrap(), before, "a refusal never deletes a working binding");
}

#[tokio::test]
async fn a_binding_that_is_not_for_this_key_or_token_or_is_already_expired_is_not_installed() {
    // Lifetime 0: expired the moment it is issued.
    let cp = start_cp(Mode::Offers, 0).await;
    let dir = tempfile::tempdir().unwrap();
    let files = files(&dir);
    let gate = ProofGate::new(Some(files.clone()));
    Enroller::default().step(&client(), &cp.url, &files, &token(), &gate).await;
    assert!(!files.binding.exists(), "an expired binding is not written");
}

#[test]
fn the_control_plane_address_must_be_https_or_local() {
    assert_eq!(check_cp_url("https://cp.example.org/").unwrap(), "https://cp.example.org");
    for local in ["http://127.0.0.1:8080", "http://localhost:8080", "http://control-plane:8090", "http://10.0.0.5"] {
        assert!(check_cp_url(local).is_ok(), "{local}");
    }
    assert!(!plain_http_beyond_this_machine("http://127.0.0.1:8080"));
    assert!(plain_http_beyond_this_machine("http://control-plane:8090"), "a LAN address is allowed, with a warning");
    assert!(!plain_http_beyond_this_machine("https://cp.example.org"));
    assert!(check_cp_url("http://cp.example.org").is_err(), "the routing token would cross the internet in the clear");
    assert!(check_cp_url("http://93.184.216.34").is_err());
    assert!(check_cp_url("ftp://x").is_err());
    assert!(check_cp_url("nonsense").is_err());
}

#[test]
fn the_address_comes_from_cp_url_or_the_edge_cert_url_and_empty_means_none() {
    let with = |pairs: &'static [(&'static str, &'static str)]| cp_url_from_env_with(&|k| pairs.iter().find(|(n, _)| *n == k).map(|(_, v)| v.to_string()));
    assert_eq!(with(&[]), None);
    assert_eq!(with(&[("CT_AGENT_CP_URL", "  ")]), None);
    assert_eq!(with(&[("CT_AGENT_EDGE_CERT_URL", "https://b")]).as_deref(), Some("https://b"));
    assert_eq!(with(&[("CT_AGENT_CP_URL", "https://a"), ("CT_AGENT_EDGE_CERT_URL", "https://b")]).as_deref(), Some("https://a"));
}

/// A refused proof must wake the worker whatever it was sleeping for: with a binding that has
/// two weeks to live the worker looks again in an hour, and an owner's reset cannot wait for that.
/// And it asks the control plane at most once per gap (a minute in production; four seconds here, so that the
/// 1.5 s the test waits cannot run past it on a loaded machine, while the second enrolment, which
/// has to wait the gap out, is given 10 s) however often the edge refuses.
#[tokio::test]
async fn a_refused_proof_wakes_the_worker_but_it_asks_only_once_per_gap() {
    let cp = start_cp(Mode::Offers, 14 * 24 * 3600).await;
    let dir = tempfile::tempdir().unwrap();
    let files = files(&dir);
    let gate = Arc::new(ProofGate::new(Some(files.clone())));
    let worker = tokio::spawn(run_after(std::time::Duration::ZERO, std::time::Duration::from_secs(4), files.clone(), cp.url.clone(), token(), gate.clone()));
    let binds = || cp.binds.lock().unwrap().len();
    let until = |n: usize| async move {
        for _ in 0..100 {
            if binds() >= n {
                return true;
            }
            tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        }
        false
    };
    assert!(until(1).await, "first enrolment");
    tokio::time::sleep(std::time::Duration::from_millis(500)).await;
    assert_eq!(binds(), 1, "a fresh two-week binding is left alone");
    gate.note_proof_refused();
    assert!(until(2).await, "the refusal woke the worker long before its hour was up");
    assert!(!gate.proof_refused_pending(), "the new binding settles it");
    gate.note_proof_refused();
    tokio::time::sleep(std::time::Duration::from_millis(1500)).await;
    assert_eq!(binds(), 2, "not again within the gap");
    worker.abort();
}

fn code_file(dir: &tempfile::TempDir, text: &str) -> std::path::PathBuf {
    let p = dir.path().join("reset-code");
    std::fs::write(&p, text).unwrap();
    p
}

#[tokio::test]
async fn after_a_reset_the_plain_request_is_refused_and_the_owners_code_from_a_file_binds_the_key() {
    let cp = start_cp(Mode::NeedsCode, 14 * 24 * 3600).await;
    let dir = tempfile::tempdir().unwrap();
    let files = files(&dir);
    let gate = ProofGate::new(Some(files.clone()));
    let file = code_file(&dir, &format!("\n  {CODE}  \n"));
    Enroller::with_reset_code_file(Some(file)).step(&client(), &cp.url, &files, &token(), &gate).await;
    let binds = cp.binds.lock().unwrap().clone();
    assert_eq!(binds.len(), 2, "the plain request first, the code request after the refusal");
    assert!(binds[0].1.get("reset_code").is_none(), "the code is not sent when it is not needed");
    assert_eq!(binds[1].1["reset_code"], CODE);
    assert!(LoadedKey::load(&files, &token(), now()).is_ok(), "bound and installed");
}

#[tokio::test]
async fn without_the_code_or_with_a_wrong_one_nothing_is_installed_and_the_agent_goes_on() {
    let cp = start_cp(Mode::NeedsCode, 14 * 24 * 3600).await;
    let dir = tempfile::tempdir().unwrap();
    let files = files(&dir);
    let gate = ProofGate::new(Some(files.clone()));
    Enroller::default().step(&client(), &cp.url, &files, &token(), &gate).await;
    assert_eq!(cp.binds.lock().unwrap().len(), 1, "no code file: one plain request, no guessing");
    let wrong = code_file(&dir, "AAAA-AAAA-AAAA-AAAA-AAAA");
    Enroller::with_reset_code_file(Some(wrong)).step(&client(), &cp.url, &files, &token(), &gate).await;
    assert!(LoadedKey::load(&files, &token(), now()).is_err(), "no binding: the agent registers as before");
    let gone = dir.path().join("nothing-here");
    Enroller::with_reset_code_file(Some(gone)).step(&client(), &cp.url, &files, &token(), &gate).await;
    assert!(LoadedKey::load(&files, &token(), now()).is_err());
}

#[tokio::test]
async fn the_enrol_command_binds_with_the_code_and_says_what_is_wrong_without_it() {
    let cp = start_cp(Mode::NeedsCode, 14 * 24 * 3600).await;
    let dir = tempfile::tempdir().unwrap();
    let files = files(&dir);
    let refused = enrol_once(&files, &cp.url, &token(), None).await.unwrap_err();
    assert!(refused.contains("--reset-code-file"), "{refused}");
    let wrong = enrol_once(&files, &cp.url, &token(), Some("AAAA-AAAA-AAAA-AAAA-AAAA")).await.unwrap_err();
    assert!(wrong.contains("init --force"), "{wrong}");
    let done = enrol_once(&files, &cp.url, &token(), Some(CODE)).await.unwrap();
    assert!(done.contains("binding created"), "{done}");
    assert!(LoadedKey::load(&files, &token(), now()).is_ok());
}

#[test]
fn a_reset_code_is_read_from_a_file_or_text_not_from_anything_else() {
    assert_eq!(code_from_text("\n\n  ABCD-EFGH \nsecond line\n").as_deref(), Some("ABCD-EFGH"));
    assert_eq!(code_from_text("   \n"), None);
    assert_eq!(code_from_text("abc"), None, "too short to be a code");
    assert_eq!(code_from_text(&"A".repeat(200)), None, "not a code");
    let dir = tempfile::tempdir().unwrap();
    assert!(read_reset_code_file(&code_file(&dir, "")).is_err());
    assert!(read_reset_code_file(&dir.path().join("missing")).is_err());
}
