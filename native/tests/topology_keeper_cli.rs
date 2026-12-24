//! The keeper commands as a person meets them: the built `ct-agent` binary, a real control plane
//! (the signed-topology routes, switched on) on a loopback port, real files, no terminal.
//!
//! The control plane runs in this test's process (there is no control-plane binary in this
//! crate's build); the agent is always a separate process.

use std::io::Write;
use std::net::SocketAddr;
use std::path::Path;
use std::process::{Command, Stdio};
use std::sync::Arc;

use base64::Engine;
use ct_control_plane::oidc::{OidcVerifier, OidcVerifierHandle};
use ct_control_plane::storage::SqliteChannelStore;

const TOPO: &str = r#"{"format":"ct-topology/2","name":"demo","nodes":{"a":{"kind":"single"},"b":{"kind":"single","services":{"web":"127.0.0.1:8080"}}},"connections":{"c":{"from":"a","to":"b","use":["web"]}}}"#;
const TOPO2: &str = r#"{"format":"ct-topology/2","name":"demo","nodes":{"a":{"kind":"single"},"b":{"kind":"single","services":{"web":"127.0.0.1:8080"}}}}"#;

fn jwt() -> String {
    let b = |v: &[u8]| base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(v);
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs();
    let head = b(br#"{"alg":"HS256","typ":"JWT"}"#);
    let body = b(format!(r#"{{"sub":"cli-user","iss":"https://kc/realms/ct","exp":{},"iat":{now}}}"#, now + 3600).as_bytes());
    let key = ring::hmac::Key::new(ring::hmac::HMAC_SHA256, b"realm-secret");
    let sig = ring::hmac::sign(&key, format!("{head}.{body}").as_bytes());
    format!("{head}.{body}.{}", b(sig.as_ref()))
}

struct Cp {
    url: String,
    task: tokio::task::JoinHandle<()>,
    _db: tempfile::TempDir,
}

async fn start_cp() -> Cp {
    std::env::set_var("CT_CP_TOPOLOGY_V2", "1");
    std::env::set_var("CT_CP_TOPOLOGY_V2_PEER_ADDR", "1");
    let db = tempfile::tempdir().unwrap();
    let channels = Arc::new(SqliteChannelStore::open_in_memory().unwrap());
    let verifier = OidcVerifierHandle::new(Some(Arc::new(OidcVerifier::from_hs_secret(b"realm-secret", "https://kc/realms/ct"))));
    let app = ct_control_plane::topo_v2::router(&channels, &verifier, b"session-key-for-the-tests", db.path().join("cp.db").to_str().unwrap());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let task = tokio::spawn(async move {
        let _ = axum::serve(listener, app.into_make_service_with_connect_info::<SocketAddr>()).await;
    });
    Cp { url: format!("http://{addr}"), task, _db: db }
}

struct Run {
    code: i32,
    out: String,
    err: String,
}

fn agent(home: &Path, args: &[&str], env: &[(&str, &str)], stdin: Option<&str>) -> Run {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_ct-agent"));
    cmd.args(args).env_clear().env("HOME", home).env("PATH", "/usr/bin:/bin");
    for (k, v) in env {
        cmd.env(k, v);
    }
    cmd.stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::piped());
    let mut child = cmd.spawn().unwrap();
    if let Some(s) = stdin {
        child.stdin.as_mut().unwrap().write_all(s.as_bytes()).unwrap();
    }
    drop(child.stdin.take());
    let o = child.wait_with_output().unwrap();
    Run { code: o.status.code().unwrap_or(-1), out: String::from_utf8_lossy(&o.stdout).into(), err: String::from_utf8_lossy(&o.stderr).into() }
}

async fn head_number(url: &str, id: &str) -> Option<u64> {
    let r = reqwest::get(format!("{url}/topology/v2/{id}/head")).await.ok()?;
    if !r.status().is_success() {
        return None;
    }
    r.json::<serde_json::Value>().await.ok()?["number"].as_u64()
}

fn line_after<'a>(text: &'a str, prefix: &str) -> &'a str {
    text.lines().find_map(|l| l.strip_prefix(prefix)).unwrap_or_else(|| panic!("no line {prefix:?} in {text}")).trim()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 3)]
async fn the_commands_in_order_out_of_order_without_a_terminal_and_without_a_network() {
    let cp = start_cp().await;
    let dir = tempfile::tempdir().unwrap();
    let home = dir.path().join("home");
    std::fs::create_dir_all(&home).unwrap();
    let keys = dir.path().join("keys");
    let keys_s = keys.to_str().unwrap().to_string();
    let f1 = dir.path().join("t1.json");
    let f2 = dir.path().join("t2.json");
    std::fs::write(&f1, TOPO).unwrap();
    std::fs::write(&f2, TOPO2).unwrap();
    let (f1s, f2s) = (f1.to_str().unwrap(), f2.to_str().unwrap());
    let token_file = dir.path().join("token");
    std::fs::write(&token_file, jwt()).unwrap();
    let tf = token_file.to_str().unwrap();
    let a = |args: &[&str], stdin: Option<&str>| agent(&home, args, &[("CT_OIDC_TOKEN_FILE", tf)], stdin);
    let common = ["--scope", "s", "--keys-dir", &keys_s];
    let run = |first: &[&str], extra: &[&str], stdin: Option<&str>| {
        let mut v: Vec<String> = first.iter().map(|s| s.to_string()).collect();
        v.extend(common.iter().map(|s| s.to_string()));
        v.extend(extra.iter().map(|s| s.to_string()));
        let r: Vec<&str> = v.iter().map(String::as_str).collect();
        a(&r, stdin)
    };

    // Out of order: nothing exists yet. Each says so and fails; none creates anything.
    for cmd in [vec!["topology", "plan"], vec!["topology", "approve", "abc"], vec!["topology", "backup"], vec!["topology", "codes", "a"], vec!["topology", "keeper", "--once"]] {
        let extra: Vec<&str> = if cmd[1] == "plan" { vec!["--file", f1s] } else if cmd[1] == "backup" { vec!["--file", "/nonexistent/x"] } else { vec![] };
        let r = run(&cmd, &extra, None);
        assert_eq!(r.code, 1, "{cmd:?}: {}", r.err);
        assert!(r.err.contains("no state here") || r.err.contains("keeper has no state"), "{cmd:?}: {}", r.err);
    }
    assert!(!keys.join("s").exists(), "a failed command created nothing");

    // Without a login there is no start; the message names the way to log in.
    let nologin = agent(&home, &["topology", "init", "--url", &cp.url, "--file", f1s, "--scope", "s", "--keys-dir", &keys_s], &[], None);
    assert_eq!(nologin.code, 1);
    assert!(nologin.err.contains("ct-agent login") || nologin.err.contains("CT_OIDC_TOKEN"), "{}", nologin.err);
    assert!(!keys.join("s").exists());

    // init
    let r = run(&["topology", "init"], &["--url", &cp.url, "--file", f1s], None);
    assert_eq!(r.code, 0, "{}", r.err);
    let id = r.out.split_whitespace().nth(1).unwrap().to_string();
    let digest = line_after(&r.out, "first plan:").to_string();
    assert_eq!(head_number(&cp.url, &id).await, Some(0));
    // A second init does not touch what exists.
    assert_eq!(run(&["topology", "init"], &["--url", &cp.url, "--file", f1s], None).code, 1);

    // Wrong order: approve before the backup. Nothing is signed.
    let r = run(&["topology", "approve", &digest], &["--confirm", &digest], None);
    assert_eq!(r.code, 1);
    assert!(r.err.contains("backup"), "{}", r.err);
    assert_eq!(head_number(&cp.url, &id).await, Some(0));

    // The backup: a recovery code is made, shown once, and the file is tried.
    let bak = dir.path().join("keeper.ctbk");
    // The recovery code is shown on a terminal; here there is none, so the command refuses and writes nothing.
    let r = run(&["topology", "backup"], &["--file", bak.to_str().unwrap()], None);
    assert_eq!(r.code, 1);
    assert!(r.err.contains("terminal") && r.err.contains("--show-code") && !bak.exists() && !r.out.contains("RECOVERY CODE"), "{}", r.err);
    let r = run(&["topology", "backup"], &["--file", bak.to_str().unwrap(), "--show-code"], None);
    assert_eq!(r.code, 0, "{}", r.err);
    assert!(r.out.contains("RECOVERY CODE") && r.out.contains("same disk"), "{}", r.out);
    let code = r.out.lines().find(|l| l.starts_with("    ") && l.trim().len() == 35).unwrap().trim().to_string();
    assert!(r.out.contains("OWNER") || r.out.contains("owner key"));
    // A typing error in the code is noticed as one; the right code works, in other spellings too.
    let mut typo = code.clone().into_bytes();
    typo[2] = if typo[2] == b'a' { b'b' } else { b'a' };
    let r = a(&["topology", "backup", "check", "--file", bak.to_str().unwrap()], Some(&format!("{}\n", String::from_utf8(typo).unwrap())));
    assert_eq!(r.code, 1);
    assert!(r.err.contains("typing error"), "{}", r.err);
    let r = a(&["topology", "backup", "check", "--file", bak.to_str().unwrap()], Some(&format!("{}\n", code.to_uppercase().replace('-', " "))));
    assert_eq!(r.code, 0, "{}", r.err);
    assert!(r.out.contains("the backup restores"));

    // No terminal: the plan is shown and nothing is signed, with or without a wrong answer.
    let r = run(&["topology", "approve", &digest], &[], None);
    assert_eq!(r.code, 1);
    assert!(r.err.contains("no terminal"), "{}", r.err);
    assert!(r.out.contains("It becomes revision 1") && r.out.contains("cannot be taken back"), "{}", r.out);
    let r = run(&["topology", "approve", &digest], &["--confirm", "not-the-digest"], None);
    assert_eq!(r.code, 1);
    assert!(r.err.contains("nothing was signed"), "{}", r.err);
    assert_eq!(head_number(&cp.url, &id).await, Some(0));
    // With the digest it signs.
    let r = run(&["topology", "approve", &digest], &["--confirm", &digest], None);
    assert_eq!(r.code, 0, "{}", r.err);
    assert_eq!(head_number(&cp.url, &id).await, Some(1));
    // The same command again does nothing more.
    assert_eq!(run(&["topology", "approve", &digest], &["--confirm", &digest], None).code, 0);
    assert_eq!(head_number(&cp.url, &id).await, Some(1));

    // A plan, a code, a status.
    let r = run(&["topology", "plan"], &["--file", f2s], None);
    assert_eq!(r.code, 0, "{}", r.err);
    assert!(r.out.contains("Approve with: topology approve"));
    let r = run(&["topology", "codes", "a"], &[], None);
    assert_eq!(r.code, 0, "{}", r.err);
    assert!(r.out.contains("ct-join-2."));
    let r = run(&["topology", "keeper", "status"], &[], None);
    assert!(r.out.contains("revision 1"), "{}", r.out);
    let r = run(&["topology", "keeper", "--once"], &[], None);
    assert_eq!(r.code, 0, "{}", r.err);

    // Broken network: the control plane goes away. The command says so, fails, and signs nothing.
    let plan = run(&["topology", "plan"], &["--file", f2s], None);
    let d2 = line_after(&plan.out, "Approve with: topology approve").to_string();
    cp.task.abort();
    let _ = cp.task.await;
    let r = run(&["topology", "approve", &d2], &["--confirm", &d2], None);
    assert_eq!(r.code, 1);
    assert!(r.err.contains("no answer from the control plane"), "{}", r.err);
    let r = run(&["topology", "keeper", "status"], &[], None);
    assert!(r.out.contains("revision 1") && r.out.contains("pending false"), "{}", r.out);
    // And the keeper's pass reports the failure instead of dying silently.
    let r = run(&["topology", "keeper", "--once"], &[], None);
    assert!(r.err.contains("keeper:"), "{}", r.err);
}

// ---- The way a person really signs in: `ct-agent login`, then a keeper command ----------------

#[derive(Clone, Default)]
struct Idp {
    /// Lifetime the device grant gives the access token, in seconds.
    login_lifetime: Arc<std::sync::atomic::AtomicU64>,
    give_refresh: Arc<std::sync::atomic::AtomicBool>,
    refresh_ok: Arc<std::sync::atomic::AtomicBool>,
    /// The refresh tokens the identity provider was shown.
    refreshes: Arc<std::sync::Mutex<Vec<String>>>,
}

async fn idp_device() -> axum::Json<serde_json::Value> {
    axum::Json(serde_json::json!({"device_code": "dev-1", "user_code": "ABCD-EFGH", "verification_uri": "http://idp.invalid/verify", "expires_in": 60, "interval": 1}))
}

async fn idp_token(
    axum::extract::State(s): axum::extract::State<Idp>,
    axum::Form(f): axum::Form<std::collections::HashMap<String, String>>,
) -> (axum::http::StatusCode, axum::Json<serde_json::Value>) {
    use std::sync::atomic::Ordering::SeqCst;
    if f.get("grant_type").map(String::as_str) == Some("refresh_token") {
        s.refreshes.lock().unwrap().push(f.get("refresh_token").cloned().unwrap_or_default());
        if !s.refresh_ok.load(SeqCst) {
            return (axum::http::StatusCode::BAD_REQUEST, axum::Json(serde_json::json!({"error": "invalid_grant", "error_description": "Token is not active"})));
        }
        return (axum::http::StatusCode::OK, axum::Json(serde_json::json!({"access_token": jwt(), "refresh_token": "r2", "expires_in": 3600, "refresh_expires_in": 7200})));
    }
    let mut v = serde_json::json!({"access_token": jwt(), "expires_in": s.login_lifetime.load(SeqCst)});
    if s.give_refresh.load(SeqCst) {
        v["refresh_token"] = "r1".into();
        v["refresh_expires_in"] = 7200.into();
    }
    (axum::http::StatusCode::OK, axum::Json(v))
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_stored_login_from_ct_agent_login_is_what_the_keeper_uses_fresh_expired_and_dead() {
    use std::sync::atomic::Ordering::SeqCst;
    let cp = start_cp().await;
    let idp = Idp::default();
    let app = axum::Router::new()
        .route("/realms/ct/protocol/openid-connect/auth/device", axum::routing::post(idp_device))
        .route("/realms/ct/protocol/openid-connect/token", axum::routing::post(idp_token))
        .with_state(idp.clone());
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let issuer = format!("http://{}/realms/ct", l.local_addr().unwrap());
    tokio::spawn(async move {
        let _ = axum::serve(l, app).await;
    });

    let dir = tempfile::tempdir().unwrap();
    let home = dir.path().join("home");
    std::fs::create_dir_all(&home).unwrap();
    let f1 = dir.path().join("t1.json");
    std::fs::write(&f1, TOPO).unwrap();
    let f1s = f1.to_str().unwrap().to_string();

    // One scenario: log in the way a person does (no token in the environment), then `init`.
    let scenario = |name: &str, lifetime: u64, refresh: bool, refresh_ok: bool| {
        idp.login_lifetime.store(lifetime, SeqCst);
        idp.give_refresh.store(refresh, SeqCst);
        idp.refresh_ok.store(refresh_ok, SeqCst);
        idp.refreshes.lock().unwrap().clear();
        let stored = dir.path().join(format!("{name}-login.json"));
        let keys = dir.path().join(format!("{name}-keys"));
        let env = [("CT_OIDC_ISSUER", issuer.as_str()), ("CT_AGENT_LOGIN_TOKEN_FILE", stored.to_str().unwrap())];
        let login = agent(&home, &["login"], &env, None);
        assert_eq!(login.code, 0, "{name}: {}", login.err);
        assert!(stored.exists(), "{name}: the login is stored");
        let init = agent(&home, &["topology", "init", "--url", &cp.url, "--file", &f1s, "--scope", "s", "--keys-dir", keys.to_str().unwrap()], &env, None);
        (init, stored, keys)
    };

    // A fresh login: used as it is, the identity provider is not asked again.
    let (r, _, keys) = scenario("fresh", 3600, true, true);
    assert_eq!(r.code, 0, "{}", r.err);
    assert!(idp.refreshes.lock().unwrap().is_empty());
    assert!(keys.join("s").exists());
    let id = r.out.split_whitespace().nth(1).unwrap().to_string();
    assert_eq!(head_number(&cp.url, &id).await, Some(0));

    // Expired, with a refresh token: refreshed on the way, the new login is stored, the command works.
    let (r, stored, keys) = scenario("expired-refreshable", 1, true, true);
    assert_eq!(r.code, 0, "{}", r.err);
    assert_eq!(*idp.refreshes.lock().unwrap(), vec!["r1".to_string()]);
    assert!(keys.join("s").exists());
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs();
    let file: serde_json::Value = serde_json::from_slice(&std::fs::read(&stored).unwrap()).unwrap();
    assert!(file["access_expires_at"].as_u64().unwrap() > now + 1000, "the refreshed login was stored: {file}");
    assert_eq!(file["refresh_token"], "r2");

    // Expired, nothing to refresh with: the command stops, says what to do, creates nothing.
    let (r, _, keys) = scenario("expired-no-refresh", 1, false, true);
    assert_eq!(r.code, 1, "{}", r.out);
    assert!(r.err.contains("expired") && r.err.contains("ct-agent login"), "{}", r.err);
    assert!(idp.refreshes.lock().unwrap().is_empty());
    assert!(!keys.join("s").exists(), "nothing was created without a login");

    // Expired, and the identity provider refuses the refresh token: same, and nothing is created.
    let (r, _, keys) = scenario("expired-refused", 1, true, false);
    assert_eq!(r.code, 1, "{}", r.out);
    assert!(r.err.contains("ct-agent login"), "{}", r.err);
    assert_eq!(idp.refreshes.lock().unwrap().len(), 1);
    assert!(!keys.join("s").exists());
    cp.task.abort();
}

// ---- Claims through the binary: an equal label waits, a refusal is said, nothing needs a keeper run ----

fn now_s() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs()
}

/// What a machine's `join` sends: a claim sealed for the keeper, and the ticket.
async fn send_claim(cp: &str, code_text: &str, n: u8, label: &str, forge_mac: bool) -> String {
    use ct_agent::topology::messages::{claim_mac, claim_seal_secret, ticket_tag, Claim, Invitation, Via};
    use ct_common::ctwrap::hybrid_sig::HybridSigningKey;
    use ct_common::ctwrap::mlkem::{MlKemKeypair, MlKemPublicKey};
    use ct_common::hex::encode;
    use ct_topology::codec::Meta;
    use ct_topology::seal::{seal, Context, Kind, RecipientPublic};
    let inv = Invitation::from_text(code_text).expect("invitation");
    let holder = ed25519_dalek::SigningKey::from_bytes(&[n; 32]);
    let noise = [n.wrapping_add(1); 32];
    let seed = [n.wrapping_add(2); 64];
    let author = HybridSigningKey::from_secret_bytes(&[n.wrapping_add(3); 64]);
    let mut c = Claim {
        meta: Meta::current(),
        topology: inv.topology,
        mac: [0; 32],
        via: Via::Direct,
        label: label.to_string(),
        holder: holder.verifying_key().to_bytes(),
        noise: *x25519_dalek::PublicKey::from(&x25519_dalek::StaticSecret::from(noise)).as_bytes(),
        mlkem: MlKemKeypair::from_seed(&seed).public().as_bytes().to_vec(),
        author: author.public().encode(),
        agent_version: "test".into(),
        created_at: now_s(),
        consent: vec![],
    };
    c.mac = claim_mac(&inv.code_secret, &c);
    if forge_mac {
        c.mac[0] ^= 1;
    }
    let seal_author = HybridSigningKey::from_secret_bytes(&claim_seal_secret(&inv.code_secret));
    let to = RecipientPublic { x25519: inv.keeper_x25519, mlkem: MlKemPublicKey::from_bytes(&inv.keeper_mlkem).unwrap() };
    let ctx = Context { topology: inv.topology, kind: Kind::Claim, object: ticket_tag(&inv.topology, &inv.ticket), epoch: 0, serial: 0 };
    let sealed = seal(&seal_author, &[to], &ctx, &c.encode(), &mut rand::rngs::OsRng).unwrap();
    let st = reqwest::Client::new()
        .post(format!("{cp}/topology/v2/{}/claims", encode(&inv.topology)))
        .json(&serde_json::json!({"claim": encode(&sealed), "ticket": encode(&inv.ticket)}))
        .send()
        .await
        .unwrap()
        .status();
    assert!(st.is_success(), "claim accepted: {st}");
    c.fingerprint()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 3)]
async fn an_equal_label_waits_with_its_reason_a_refusal_is_said_and_codes_need_no_keeper_run() {
    let cp = start_cp().await;
    let dir = tempfile::tempdir().unwrap();
    let home = dir.path().join("home");
    std::fs::create_dir_all(&home).unwrap();
    let keys = dir.path().join("keys");
    let f1 = dir.path().join("t1.json");
    std::fs::write(&f1, TOPO).unwrap();
    let token_file = dir.path().join("token");
    std::fs::write(&token_file, jwt()).unwrap();
    let tf = token_file.to_str().unwrap();
    let run = |args: &[&str]| {
        let mut v: Vec<&str> = args.to_vec();
        let k = keys.to_str().unwrap();
        v.extend(["--scope", "s", "--keys-dir", k]);
        agent(&home, &v, &[("CT_OIDC_TOKEN_FILE", tf)], None)
    };
    let r = run(&["topology", "init", "--url", &cp.url, "--file", f1.to_str().unwrap()]);
    assert_eq!(r.code, 0, "{}", r.err);
    let id = r.out.split_whitespace().nth(1).unwrap().to_string();
    let digest = line_after(&r.out, "first plan:").to_string();
    let bak = dir.path().join("k.ctbk");
    assert_eq!(run(&["topology", "backup", "--file", bak.to_str().unwrap(), "--show-code"]).code, 0);
    assert_eq!(run(&["topology", "approve", &digest, "--confirm", &digest]).code, 0);
    assert_eq!(head_number(&cp.url, &id).await, Some(1));

    // Two machines join with the same name; a third claim does not hold.
    let code_a = line_after(&run(&["topology", "codes", "a", "--direct"]).out, "").to_string();
    let code_b = line_after(&run(&["topology", "codes", "b", "--direct"]).out, "").to_string();
    send_claim(&cp.url, &code_a, 10, "this machine", false).await;
    let fp_b = send_claim(&cp.url, &code_b, 20, "This Machine", false).await;
    let code_a2 = line_after(&run(&["topology", "codes", "a", "1"]).out, "").to_string();
    send_claim(&cp.url, &code_a2, 30, "forged", true).await;

    // `codes list` fetches the claims itself: the first is admitted, the second waits with its
    // reason, the third is refused and said so.
    let r = run(&["topology", "codes", "list"]);
    assert_eq!(r.code, 0, "{}", r.err);
    assert!(r.out.contains("a machine was admitted"), "{}", r.out);
    assert!(r.out.contains("claim 2:") && r.out.contains("waits for you") && r.out.contains("already carries the label"), "{}", r.out);
    assert!(r.out.contains("claim 3 refused:") && r.out.contains("MAC"), "{}", r.out);
    assert!(r.out.contains("--label"), "{}", r.out);
    assert_eq!(head_number(&cp.url, &id).await, Some(2), "only the first machine was admitted");
    // The refusal is also in the keeper's own output, and stays in the list.
    assert!(run(&["topology", "codes", "list"]).out.contains("claim 3 refused:"));

    // The owner names the machine when confirming. The same name again, a bad name and a wrong
    // fingerprint admit nothing.
    let id_b = "2";
    for (label, fp, why) in [("this machine", fp_b.as_str(), "another machine already carries"), ("bad\u{202e}name", fp_b.as_str(), "characters a person cannot read"), ("server 2", "aaaaa-bbbbb-ccccc-ddddd", "fingerprint")] {
        let r = run(&["topology", "codes", "confirm", id_b, fp, "--label", label]);
        assert_eq!(r.code, 1, "{label}: {}", r.out);
        assert!(r.err.contains(why), "{label}: {}", r.err);
    }
    let r = run(&["topology", "codes", "confirm", id_b, &fp_b]);
    assert_eq!(r.code, 1);
    assert!(r.err.contains("--label"), "{}", r.err);
    assert_eq!(head_number(&cp.url, &id).await, Some(2));
    let r = run(&["topology", "codes", "confirm", id_b, &fp_b, "--label", "server 2"]);
    assert_eq!(r.code, 0, "{}", r.err);
    assert!(r.out.contains("admitted"), "{}", r.out);
    assert_eq!(head_number(&cp.url, &id).await, Some(3));
    // The refused claim did not spend the place: a new code for it works.
    assert!(run(&["topology", "codes", "a", "1"]).out.contains("ct-join-2."));

    // The help names the options and gives an example.
    for cmd in ["init", "plan", "approve", "codes", "rebind", "rollback", "retire", "backup", "keeper"] {
        let r = agent(&home, &["topology", cmd, "--help"], &[], None);
        assert_eq!(r.code, 0);
        assert!(r.out.contains("OPTIONS:") && r.out.contains("EXAMPLE:") && r.out.contains("--scope"), "{cmd}: {}", r.out);
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 3)]
async fn the_keeper_files_are_checked_before_the_login_or_anything_else_is_read() {
    use std::os::unix::fs::{symlink, PermissionsExt};
    let cp = start_cp().await;
    let dir = tempfile::tempdir().unwrap();
    let home = dir.path().join("home");
    std::fs::create_dir_all(&home).unwrap();
    let keys = dir.path().join("keys");
    std::fs::create_dir_all(&keys).unwrap();
    std::fs::set_permissions(&keys, std::fs::Permissions::from_mode(0o700)).unwrap();
    let f1 = dir.path().join("t1.json");
    std::fs::write(&f1, TOPO).unwrap();
    // The scope directory is a link: init says so; it does not get as far as the login (none is given).
    let elsewhere = dir.path().join("elsewhere");
    std::fs::create_dir_all(&elsewhere).unwrap();
    std::fs::set_permissions(&elsewhere, std::fs::Permissions::from_mode(0o700)).unwrap();
    symlink(&elsewhere, keys.join("s")).unwrap();
    let args = ["topology", "init", "--url", &cp.url, "--file", f1.to_str().unwrap(), "--scope", "s", "--keys-dir", keys.to_str().unwrap()];
    let r = agent(&home, &args, &[], None);
    assert_eq!(r.code, 1);
    assert!(r.err.contains("link") && !r.err.contains("login"), "{}", r.err);
    assert!(std::fs::read_dir(&elsewhere).unwrap().next().is_none(), "nothing was written through the link");
    // The directory is open to others.
    std::fs::remove_file(keys.join("s")).unwrap();
    std::fs::create_dir(keys.join("s")).unwrap();
    std::fs::set_permissions(keys.join("s"), std::fs::Permissions::from_mode(0o755)).unwrap();
    let r = agent(&home, &args, &[], None);
    assert_eq!(r.code, 1);
    assert!(r.err.contains("permissions") && !r.err.contains("login"), "{}", r.err);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 3)]
async fn a_missing_login_names_ct_agent_login() {
    use std::os::unix::fs::PermissionsExt;
    let cp = start_cp().await;
    let dir = tempfile::tempdir().unwrap();
    let home = dir.path().join("home");
    std::fs::create_dir_all(&home).unwrap();
    let keys = dir.path().join("keys");
    std::fs::create_dir_all(&keys).unwrap();
    std::fs::set_permissions(&keys, std::fs::Permissions::from_mode(0o700)).unwrap();
    let f1 = dir.path().join("t1.json");
    std::fs::write(&f1, TOPO).unwrap();
    let r = agent(&home, &["topology", "init", "--url", &cp.url, "--file", f1.to_str().unwrap(), "--scope", "s", "--keys-dir", keys.to_str().unwrap()], &[], None);
    assert_eq!(r.code, 1);
    assert!(r.err.contains("ct-agent login") && r.err.contains("no login under `topology`"), "{}", r.err);
    let h = agent(&home, &["topology", "retire", "--help"], &[], None);
    assert!(h.out.contains("ct-agent login"), "{}", h.out);
}

const TOPO_ONLY_A: &str = r#"{"format":"ct-topology/2","name":"demo","nodes":{"a":{"kind":"single"}}}"#;

#[tokio::test(flavor = "multi_thread", worker_threads = 3)]
async fn a_lost_machine_is_revoked_for_good_a_no_longer_needed_one_is_not_and_nothing_is_assumed() {
    let cp = start_cp().await;
    let dir = tempfile::tempdir().unwrap();
    let home = dir.path().join("home");
    std::fs::create_dir_all(&home).unwrap();
    let keys = dir.path().join("keys");
    let f1 = dir.path().join("t1.json");
    std::fs::write(&f1, TOPO).unwrap();
    let f2 = dir.path().join("t2.json");
    std::fs::write(&f2, TOPO_ONLY_A).unwrap();
    let token_file = dir.path().join("token");
    std::fs::write(&token_file, jwt()).unwrap();
    let tf = token_file.to_str().unwrap();
    let run = |args: &[&str]| {
        let mut v: Vec<&str> = args.to_vec();
        let k = keys.to_str().unwrap();
        v.extend(["--scope", "s", "--keys-dir", k]);
        agent(&home, &v, &[("CT_OIDC_TOKEN_FILE", tf)], None)
    };
    let r = run(&["topology", "init", "--url", &cp.url, "--file", f1.to_str().unwrap()]);
    assert_eq!(r.code, 0, "{}", r.err);
    let id = r.out.split_whitespace().nth(1).unwrap().to_string();
    let digest = line_after(&r.out, "first plan:").to_string();
    let bak = dir.path().join("k.ctbk");
    assert_eq!(run(&["topology", "backup", "--file", bak.to_str().unwrap(), "--show-code"]).code, 0);
    assert_eq!(run(&["topology", "approve", &digest, "--confirm", &digest]).code, 0);
    let code_a = line_after(&run(&["topology", "codes", "a", "--direct"]).out, "").to_string();
    let code_b = line_after(&run(&["topology", "codes", "b", "--direct"]).out, "").to_string();
    send_claim(&cp.url, &code_a, 10, "laptop a", false).await;
    send_claim(&cp.url, &code_b, 20, "laptop b", false).await;
    let r = run(&["topology", "codes", "list"]);
    assert_eq!(r.code, 0, "{}", r.err);
    assert_eq!(head_number(&cp.url, &id).await, Some(3), "both machines were admitted: {}", r.out);

    // Without a terminal and without the owner's word nothing is planned and nothing is assumed.
    let r = run(&["topology", "plan", "--file", f2.to_str().unwrap()]);
    assert_eq!(r.code, 1, "{}", r.out);
    assert!(r.err.contains("--lost") && r.err.contains("--no-longer-needed") && r.err.contains("laptop b"), "{}", r.err);
    // "No longer needed": the key stays usable, nothing cannot-be-undone is shown.
    let r = run(&["topology", "plan", "--file", f2.to_str().unwrap(), "--no-longer-needed", "b"]);
    assert_eq!(r.code, 0, "{}", r.err);
    assert!(!r.out.contains("CANNOT BE UNDONE"), "{}", r.out);
    // "Lost": name and key are on the screen under CANNOT BE UNDONE, and what a stolen machine keeps.
    let r = run(&["topology", "plan", "--file", f2.to_str().unwrap(), "--lost", "b"]);
    assert_eq!(r.code, 0, "{}", r.err);
    assert!(r.out.contains("CANNOT BE UNDONE") && r.out.contains("laptop b") && r.out.contains("is revoked for good"), "{}", r.out);
    assert!(r.out.contains("keeps what it already received") && r.out.contains("WHEN A REMOVAL TAKES EFFECT"), "{}", r.out);
    let lost_digest = line_after(&r.out, "Approve with: topology approve").to_string();
    assert_eq!(run(&["topology", "approve", &lost_digest, "--confirm", &lost_digest]).code, 0);
    assert_eq!(head_number(&cp.url, &id).await, Some(4));

    // The same key claims a place again with a new code: refused, said so, nothing admitted.
    let r = run(&["topology", "plan", "--file", f1.to_str().unwrap()]);
    assert_eq!(r.code, 0, "{}{}", r.out, r.err);
    let back = line_after(&r.out, "Approve with: topology approve").to_string();
    assert_eq!(run(&["topology", "approve", &back, "--confirm", &back]).code, 0);
    let code_b2 = line_after(&run(&["topology", "codes", "b", "--direct"]).out, "").to_string();
    send_claim(&cp.url, &code_b2, 20, "laptop b", false).await;
    let n = head_number(&cp.url, &id).await;
    let r = run(&["topology", "codes", "list"]);
    assert!(r.out.contains("refused") && r.out.contains("revoked for good"), "{}", r.out);
    assert_eq!(head_number(&cp.url, &id).await, n, "the revoked key was not admitted");
}
