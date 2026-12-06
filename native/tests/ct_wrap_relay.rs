//! One command on each side, through a control plane and an edge relay: `ct-agent expose
//! <HOST:PORT>` on a provider that offers no reachable address, `ct-agent wrap <code>` on
//! the member. The two real binaries, a state directory each; the control plane is
//! `ct_control_plane`'s own routers and the relay is `ct_edge`'s own admission and splice,
//! both in this process on loopback.
//!
//! What this holds in place (gates G9, G13, G18):
//!
//! - `expose` and `wrap` speak the control plane's contract: the channel is registered, the
//!   invitation uploaded, the redemption deposited there and answered by `expose` with a
//!   grant it signs itself, the revocation list uploaded;
//! - with no direct path the session runs through the edge relay, admitted there on the
//!   members' grants v2, and is the same end-to-end session;
//! - a revocation on the provider's host ends the member's session and its process (exit
//!   77) within the deadline, and reaches the control plane's revocation list for the edge;
//! - the control plane takes the provider's requests on the operator key's hybrid signature
//!   and a login alone reaches nothing there (decision 30).

#![cfg(unix)]

use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::Path;
use std::process::{Child, Command, Output, Stdio};
use std::sync::Arc;
use std::time::{Duration, Instant};

use base64::Engine;
use ct_common::channel::ChannelId;
use ct_control_plane::oidc::{OidcVerifier, OidcVerifierHandle};
use ct_control_plane::storage::{SqliteChannelStore, SqliteLedger, SqliteTopologyStore};
use ct_edge::channel_authorize::ChannelAuthorizer;
use ct_edge::serve::ChannelMemberResolver;
use sha2::{Digest, Sha256};

const BIN: &str = env!("CARGO_BIN_EXE_ct-agent");
const ADMIN: [u8; 32] = [0x7a; 32];
const REALM_SECRET: &[u8] = b"ct-wrap-relay-test-realm";
const ISSUER: &str = "https://idp.test/realms/ct";

struct Kill(Child);

impl Drop for Kill {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn hmac_sha256(key: &[u8], message: &[u8]) -> [u8; 32] {
    let mut block = [0u8; 64];
    block[..key.len()].copy_from_slice(key);
    let pad = |x: u8| block.iter().map(|b| b ^ x).collect::<Vec<u8>>();
    let inner = Sha256::new().chain_update(pad(0x36)).chain_update(message).finalize();
    Sha256::new().chain_update(pad(0x5c)).chain_update(inner).finalize().into()
}

/// An access token of the test realm for `subject`: HS256, as the control plane's verifier
/// for local set-ups takes it.
fn token(subject: &str) -> String {
    let b64 = |b: &[u8]| base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(b);
    let exp = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs() + 3600;
    let head = b64(br#"{"alg":"HS256","typ":"JWT"}"#);
    let claims = b64(format!(r#"{{"sub":"{subject}","iss":"{ISSUER}","exp":{exp}}}"#).as_bytes());
    let signature = b64(&hmac_sha256(REALM_SECRET, format!("{head}.{claims}").as_bytes()));
    format!("{head}.{claims}.{signature}")
}

fn agent(state: &Path, args: &[&str]) -> Command {
    let mut c = Command::new(BIN);
    c.args(args)
        .env("CT_AGENT_STATE_DIR", state)
        .env("CT_OIDC_TOKEN", token("alice"))
        .env_remove("RUST_LOG")
        .env_remove("CT_WRAP_CONTROL_PLANE")
        .env_remove("CT_WRAP_EDGE")
        .env_remove("CT_WRAP_EDGE_CA")
        .stdin(Stdio::null());
    c
}

fn run(state: &Path, args: &[&str]) -> Output {
    agent(state, args).output().expect("ct-agent runs")
}

fn ok(state: &Path, args: &[&str]) -> String {
    let out = run(state, args);
    assert!(out.status.success(), "ct-agent {args:?}: {}\n{}", out.status, String::from_utf8_lossy(&out.stderr));
    String::from_utf8(out.stdout).unwrap()
}

fn free_tcp() -> u16 {
    TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port()
}

fn wait_for_port(port: u16, what: &str) {
    let deadline = Instant::now() + Duration::from_secs(40);
    while Instant::now() < deadline {
        if TcpStream::connect(("127.0.0.1", port)).is_ok() {
            return;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    panic!("{what} never listened on {port}");
}

/// A service that answers every connection with what it received, upper-cased.
fn shouting_service() -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut s) = stream else { return };
            std::thread::spawn(move || {
                let mut all = Vec::new();
                let _ = s.read_to_end(&mut all);
                let _ = s.write_all(&all.to_ascii_uppercase());
            });
        }
    });
    port
}

fn exchange(port: u16, payload: &[u8]) -> std::io::Result<Vec<u8>> {
    let mut c = TcpStream::connect(("127.0.0.1", port))?;
    c.set_read_timeout(Some(Duration::from_secs(20)))?;
    c.write_all(payload)?;
    c.shutdown(std::net::Shutdown::Write)?;
    let mut got = Vec::new();
    c.read_to_end(&mut got)?;
    Ok(got)
}

/// The control plane (owner routes, public routes, the edge's authorize routes) and an edge
/// relay that asks it, on loopback. Returns the control plane's URL, the relay's address,
/// its certificate (DER) and the control plane's channel store.
fn testbed(rt: &tokio::runtime::Runtime) -> (String, std::net::SocketAddr, Vec<u8>, Arc<SqliteChannelStore>) {
    rt.block_on(async {
        let channels = Arc::new(SqliteChannelStore::open_in_memory().expect("store"));
        let topologies = Arc::new(SqliteTopologyStore::open_in_memory().expect("topologies"));
        let verifier = Arc::new(OidcVerifier::from_hs_secret(REALM_SECRET, ISSUER));
        let app = ct_control_plane::wrap::wrap_owner_router(
            channels.clone(),
            OidcVerifierHandle::new(Some(verifier)),
            Arc::from(&b"portal-session-key"[..]),
            Arc::new(SqliteLedger::open_in_memory().expect("ledger")),
            None,
        )
        .merge(ct_control_plane::wrap::wrap_public_router(channels.clone()))
        .merge(ct_control_plane::service::internal_channel_authorize_router(channels.clone(), topologies, ADMIN));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let cp_url = format!("http://{}", listener.local_addr().unwrap());
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        // The edge's side: the revocation source and the member authorizer `run_edge` sets
        // up, and a relay listener with the edge's own admission and splice behind it.
        ct_edge::grant_revocation::install_control_plane(&cp_url, &ADMIN);
        let authorizer = Arc::new(ChannelAuthorizer::new(&cp_url, &ADMIN));
        let certified = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).expect("relay certificate");
        let cert = certified.cert.der().to_vec();
        let key = rustls::pki_types::PrivateKeyDer::Pkcs8(rustls::pki_types::PrivatePkcs8KeyDer::from(
            certified.key_pair.serialize_der(),
        ));
        let config = ct_common::tls_provider::quic_server_config(vec![rustls::pki_types::CertificateDer::from(cert.clone())], key)
            .expect("relay TLS");
        let endpoint = quinn::Endpoint::server(config, "127.0.0.1:0".parse().unwrap()).expect("relay endpoint");
        let relay = endpoint.local_addr().unwrap();
        tokio::spawn(async move {
            loop {
                let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs();
                let authorizer = authorizer.clone();
                let authorize = move |c: ChannelId, h: [u8; 32]| {
                    let authorizer = authorizer.clone();
                    async move { authorizer.resolve_member(c, h).await }
                };
                if let Err(e) = ct_edge::channel_broker::broker_channel_relay(&endpoint, now, authorize).await {
                    eprintln!("relay: a pairing ended: {e}");
                }
            }
        });
        (cp_url, relay, cert, channels)
    })
}

#[test]
fn one_command_per_side_through_a_control_plane_and_an_edge_relay() {
    let rt = tokio::runtime::Builder::new_multi_thread().worker_threads(2).enable_all().build().unwrap();
    let (cp_url, relay, relay_cert, channels) = testbed(&rt);
    let tmp = tempfile::tempdir().unwrap();
    let (provider, member) = (tmp.path().join("provider"), tmp.path().join("member"));
    let ca = tmp.path().join("edge-ca.der");
    std::fs::write(&ca, &relay_cert).unwrap();
    let service = shouting_service();
    let relay = relay.to_string();

    // ---- the provider: one command. No --listen, no --advertise: nothing a member could dial.
    let mut expose = agent(
        &provider,
        &["expose", &format!("127.0.0.1:{service}"), "--name", "shout", "--control-plane", &cp_url, "--edge", &relay, "--edge-ca", ca.to_str().unwrap()],
    );
    expose.stdout(Stdio::piped()).stderr(Stdio::piped());
    let mut expose = Kill(expose.spawn().expect("expose starts"));
    let mut stdout = BufReader::new(expose.0.stdout.take().unwrap());
    let stderr = expose.0.stderr.take().unwrap();
    let log = Arc::new(std::sync::Mutex::new(String::new()));
    let sink = log.clone();
    std::thread::spawn(move || {
        for line in BufReader::new(stderr).lines().map_while(Result::ok) {
            sink.lock().unwrap().push_str(&format!("{line}\n"));
        }
    });
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let mut line = String::new();
        let _ = stdout.read_line(&mut line);
        let _ = tx.send(line);
    });
    let code = rx.recv_timeout(Duration::from_secs(40)).unwrap_or_default().trim().to_string();
    assert!(!code.is_empty(), "expose printed no invite code; its log:\n{}", log.lock().unwrap());

    // The control plane has the channel, with relay entries only and the relay's CA pinned.
    let shown = ok(&provider, &["expose", "show", "shout"]);
    let channel_hex = shown.lines().find_map(|l| l.strip_prefix("channel ")).expect("channel line").trim().to_string();
    let mut channel = [0u8; 32];
    for (i, byte) in channel.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&channel_hex[2 * i..2 * i + 2], 16).unwrap();
    }
    let channel = ChannelId(channel);
    let stored = channels
        .wrap_channel(&channel)
        .unwrap()
        .unwrap_or_else(|| panic!("the channel is not registered at the control plane; expose log:\n{}", log.lock().unwrap()));
    let manifest = ct_common::ctwrap::channel_id::WrapManifest::decode(&stored.manifest).unwrap();
    assert_eq!(manifest.body.edges, vec![format!("relay://{relay}")], "no direct address is published");
    assert_eq!(manifest.body.cp_url, cp_url, "members are sent to the control plane, not to the provider");
    assert!(manifest.body.edge_cas.contains(&relay_cert), "the relay's CA is in the pinned list");

    // ---- the member: one command.
    let port = free_tcp();
    let mut wrap = agent(&member, &["wrap", &code, "--name", "shout", "--map", &format!("shout={port}")]);
    wrap.stdout(Stdio::piped()).stderr(Stdio::piped());
    let mut wrap = Kill(wrap.spawn().expect("wrap starts"));
    wait_for_port(port, "wrap");
    let deadline = Instant::now() + Duration::from_secs(40);
    let answer = loop {
        match exchange(port, b"through the relay") {
            Ok(a) if !a.is_empty() => break a,
            _ if Instant::now() > deadline => panic!("no answer through the channel; expose log:\n{}", log.lock().unwrap()),
            _ => std::thread::sleep(Duration::from_millis(200)),
        }
    };
    assert_eq!(answer, b"THROUGH THE RELAY");
    // `status` is what the running process wrote last; it writes every two seconds.
    let deadline = Instant::now() + Duration::from_secs(10);
    let status = loop {
        let status: serde_json::Value = serde_json::from_str(&ok(&member, &["wrap", "status", "shout", "--json"])).unwrap();
        if status[0]["running"]["link"]["state"] == "connected" || Instant::now() > deadline {
            break status;
        }
        std::thread::sleep(Duration::from_millis(200));
    };
    let link = &status[0]["running"]["link"];
    assert_eq!(link["state"], "connected", "{status}");
    assert_eq!(link["path"], "relay", "the session runs through the edge relay: {status}");
    assert_eq!(link["detail"], relay, "and the hop of the member ends at the relay");
    assert_eq!(link["hop_key_exchange"], "X25519MLKEM768");

    // The grant was signed on the provider's host and is what the control plane stores.
    let members: serde_json::Value = serde_json::from_str(&ok(&provider, &["expose", "members", "shout", "--json"])).unwrap();
    let entry = members.as_array().unwrap().iter().find(|m| m["state"] == "member").expect("one member").clone();
    let digest_hex = entry["grant"].as_str().unwrap().to_string();
    let mut digest = [0u8; 32];
    for (i, byte) in digest.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&digest_hex[2 * i..2 * i + 2], 16).unwrap();
    }
    let at_cp = channels.wrap_members(&channel, "alice").unwrap().unwrap();
    assert!(at_cp.iter().any(|m| m.grant_digest == Some(digest)), "the control plane has the member with the grant expose signed");
    assert!(!channels.is_grant_revoked(&channel, &digest).unwrap());

    // ---- revocation on the provider's host: the session and the member's process end.
    let revoked_at = Instant::now();
    ok(&provider, &["expose", "revoke", "shout", entry["id"].as_str().unwrap()]);
    let exit = loop {
        if let Some(status) = wrap.0.try_wait().unwrap() {
            break status;
        }
        assert!(revoked_at.elapsed() < Duration::from_secs(10), "wrap still runs 10 s after the revocation");
        std::thread::sleep(Duration::from_millis(50));
    };
    let took = revoked_at.elapsed();
    let mut wrap_log = String::new();
    let _ = wrap.0.stderr.take().unwrap().read_to_string(&mut wrap_log);
    assert_eq!(exit.code(), Some(77), "exit code of a revoked member; its log:\n{wrap_log}");
    eprintln!("revocation: wrap ended {took:?} after `expose revoke`");
    // The list reached the control plane: its edge's sweep asks for exactly this digest, and
    // a new join of this member is refused there.
    assert!(channels.is_grant_revoked(&channel, &digest).unwrap(), "the control plane's revocation list has the grant");
    let again = run(&member, &["wrap", "run", "shout", "--map", &format!("shout={port}")]);
    assert_eq!(again.status.code(), Some(77), "{}", String::from_utf8_lossy(&again.stderr));
}

#[test]
fn help_is_help_on_every_subcommand_and_a_bare_service_needs_a_place_to_be_found() {
    let tmp = tempfile::tempdir().unwrap();
    for args in [
        &["expose", "run", "--help"][..],
        &["expose", "init", "x", "--help"],
        &["expose", "invite", "-h"],
        &["wrap", "run", "--help"],
        &["wrap", "join", "--help"],
        &["wrap", "status", "-h"],
    ] {
        let out = run(tmp.path(), args);
        let text = String::from_utf8_lossy(&out.stdout);
        assert!(out.status.success() && text.contains("USAGE:"), "{args:?}: {} {}", out.status, String::from_utf8_lossy(&out.stderr));
        assert!(!String::from_utf8_lossy(&out.stderr).contains("unknown option"), "{args:?}");
    }
    assert!(!tmp.path().join("wrap").exists(), "asking for help creates no state");
    // The one-command form without any way for a member to find the channel: a usage error
    // that names the two ways, and no keys on disk.
    let out = run(tmp.path(), &["expose", "127.0.0.1:5432"]);
    assert_eq!(out.status.code(), Some(64));
    let text = String::from_utf8_lossy(&out.stderr);
    assert!(text.contains("--control-plane") && text.contains("--advertise"), "{text}");
    assert!(!tmp.path().join("wrap").exists());
}

/// A control plane that fails its first answers with a server error and accepts everything
/// after that. Returns its URL and the request lines it saw.
fn failing_then_accepting_control_plane(failures: usize) -> (String, Arc<std::sync::Mutex<Vec<String>>>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let seen = Arc::new(std::sync::Mutex::new(Vec::new()));
    let log = seen.clone();
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut s) = stream else { return };
            let mut reader = BufReader::new(s.try_clone().unwrap());
            let mut first = String::new();
            let _ = reader.read_line(&mut first);
            let mut length = 0usize;
            loop {
                let mut line = String::new();
                if reader.read_line(&mut line).unwrap_or(0) == 0 || line == "\r\n" {
                    break;
                }
                if let Some(v) = line.to_ascii_lowercase().strip_prefix("content-length:") {
                    length = v.trim().parse().unwrap_or(0);
                }
            }
            let mut body = vec![0u8; length];
            let _ = reader.read_exact(&mut body);
            let n = {
                let mut log = log.lock().unwrap();
                log.push(first.trim().to_string());
                log.len()
            };
            let answer = if n <= failures {
                "HTTP/1.1 500 Internal Server Error\r\nContent-Length: 18\r\nConnection: close\r\n\r\ndatabase is locked".to_string()
            } else {
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}".to_string()
            };
            let _ = s.write_all(answer.as_bytes());
        }
    });
    (url, seen)
}

/// Found on the host test: the control plane answered the upload of the first invitation
/// with "500 database is locked" for a moment, and `expose` printed a code that did not work
/// yet. A server error is tried again before the code is printed; a control plane that stays
/// down still gets the plain warning.
#[test]
fn an_invitation_is_uploaded_again_after_a_server_error_before_its_code_is_printed() {
    let tmp = tempfile::tempdir().unwrap();
    let (cp_url, seen) = failing_then_accepting_control_plane(3);
    let service = shouting_service();
    let listen = format!("127.0.0.1:{}", free_tcp());
    ok(tmp.path(), &["expose", "init", "late", "--listen", &listen, "--advertise", &listen, "--control-plane", &cp_url, "--service", &format!("late=127.0.0.1:{service}")]);
    let out = run(tmp.path(), &["expose", "invite", "late"]);
    let stderr = String::from_utf8_lossy(&out.stderr).to_string();
    assert!(out.status.success(), "{stderr}");
    assert!(String::from_utf8_lossy(&out.stdout).starts_with("ctw1-"));
    assert!(!stderr.contains("is not at"), "the upload went through after the server errors, no warning:\n{stderr}");
    let seen = seen.lock().unwrap().clone();
    assert!(seen.len() > 3, "the upload was tried again: {seen:?}");
    assert!(seen.last().unwrap().contains("/invitations"), "and ended with the invitation: {seen:?}");

    // A control plane that is not there: the code is still printed, with the warning.
    let dead = format!("http://127.0.0.1:{}", free_tcp());
    let tmp2 = tempfile::tempdir().unwrap();
    ok(tmp2.path(), &["expose", "init", "dead", "--listen", &listen, "--advertise", &listen, "--control-plane", &dead, "--service", &format!("dead=127.0.0.1:{service}")]);
    let out = run(tmp2.path(), &["expose", "invite", "dead"]);
    assert!(out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("is not at"), "{}", String::from_utf8_lossy(&out.stderr));
}

/// One HTTP request to the control plane with exactly these headers; status and body.
fn http(rt: &tokio::runtime::Runtime, method: &str, url: &str, headers: &[(&str, String)], body: Option<&str>) -> (u16, String) {
    rt.block_on(async {
        let client = reqwest::Client::builder().timeout(Duration::from_secs(10)).build().unwrap();
        let mut request = client.request(method.parse().unwrap(), url);
        for (name, value) in headers {
            request = request.header(*name, value);
        }
        if let Some(body) = body {
            request = request.header("content-type", "application/json").body(body.to_string());
        }
        let response = request.send().await.expect("the control plane answers");
        (response.status().as_u16(), response.text().await.unwrap_or_default())
    })
}

fn channel_of(state: &Path, name: &str) -> String {
    ok(state, &["expose", "show", name]).lines().find_map(|l| l.strip_prefix("channel ")).expect("channel line").trim().to_string()
}

/// Decision 30 with the real binary against the control plane's own routers: the provider's
/// requests are authenticated by the operator key's hybrid signature; the account's login is
/// used once and opens nothing by itself.
#[test]
fn the_control_plane_takes_the_operators_signature_and_a_login_alone_reaches_nothing() {
    let rt = tokio::runtime::Builder::new_multi_thread().worker_threads(2).enable_all().build().unwrap();
    // The control plane alone (no edge: `testbed` installs process-wide edge state that
    // belongs to the relay test).
    let (cp_url, channels) = rt.block_on(async {
        let channels = Arc::new(SqliteChannelStore::open_in_memory().expect("store"));
        let verifier = Arc::new(OidcVerifier::from_hs_secret(REALM_SECRET, ISSUER));
        let app = ct_control_plane::wrap::wrap_owner_router(
            channels.clone(),
            OidcVerifierHandle::new(Some(verifier)),
            Arc::from(&b"portal-session-key"[..]),
            Arc::new(SqliteLedger::open_in_memory().expect("ledger")),
            None,
        )
        .merge(ct_control_plane::wrap::wrap_public_router(channels.clone()));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let cp_url = format!("http://{}", listener.local_addr().unwrap());
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        (cp_url, channels)
    });
    let tmp = tempfile::tempdir().unwrap();
    let state = tmp.path();
    let service = shouting_service();
    let listen = format!("127.0.0.1:{}", free_tcp());
    let init = |name: &str, extra: &[&str]| {
        let target = format!("{name}=127.0.0.1:{service}");
        let mut args = vec!["expose", "init", name, "--listen", &listen, "--advertise", &listen, "--control-plane", &cp_url, "--service", &target];
        args.extend_from_slice(extra);
        ok(state, &args);
    };
    // Without a login in the environment: what a service sends once its channel is registered.
    let without_login = |args: &[&str]| {
        let mut c = agent(state, args);
        c.env_remove("CT_OIDC_TOKEN").env("HOME", state).env("XDG_CONFIG_HOME", state.join("no-config"));
        c.output().expect("ct-agent runs")
    };

    // The first service of the account: the login says whose it is, the operator key signs.
    init("first", &[]);
    let out = without_login(&["expose", "invite", "first"]);
    assert!(String::from_utf8_lossy(&out.stderr).contains("is not at"), "no login, no first registration:\n{}", String::from_utf8_lossy(&out.stderr));
    assert_eq!(channels.wrap_channels_owned_by("alice").unwrap().len(), 0);
    let out = run(state, &["expose", "invite", "first"]);
    assert!(out.status.success() && !String::from_utf8_lossy(&out.stderr).contains("is not at"), "{}", String::from_utf8_lossy(&out.stderr));
    assert_eq!(channels.wrap_channels_owned_by("alice").unwrap().len(), 1);
    let first = channel_of(state, "first");

    // From now on the same command needs no login at all.
    let out = without_login(&["expose", "invite", "first"]);
    assert!(out.status.success() && !String::from_utf8_lossy(&out.stderr).contains("is not at"), "{}", String::from_utf8_lossy(&out.stderr));

    // A login alone -- a token the verifier accepts, as an attacker who can forge the
    // identity provider's RS256 signature would hold -- reads and writes nothing.
    let login = [("authorization", format!("Bearer {}", token("alice")))];
    for (method, path, body) in [
        ("GET", format!("/me/wrap/channels/{first}/members"), None),
        ("GET", format!("/me/wrap/channels/{first}/redemptions"), None),
        ("GET", "/me/wrap/channels".to_string(), None),
        ("POST", format!("/me/wrap/channels/{first}/members/{}/revoke", "ab".repeat(32)), None),
        ("POST", format!("/me/wrap/channels/{first}/revocations"), Some(r#"{"revocations":"00"}"#)),
        ("POST", format!("/me/wrap/channels/{first}/invitations"), Some(r#"{"invitation":"00"}"#)),
        ("POST", format!("/me/wrap/channels/{first}/portal-pass"), None),
    ] {
        let (status, text) = http(&rt, method, &format!("{cp_url}{path}"), &login, body);
        assert_eq!(status, 401, "{method} {path}: {text}");
        assert!(text.contains("a login alone is not accepted"), "{text}");
    }

    // A second service has an operator key of its own. The account's login does not add it...
    init("second", &[]);
    let out = run(state, &["expose", "invite", "second"]);
    let stderr = String::from_utf8_lossy(&out.stderr).to_string();
    assert!(stderr.contains("needs an endorsement") && stderr.contains("--endorse-with"), "the refusal says what to do:\n{stderr}");
    assert_eq!(channels.wrap_channels_owned_by("alice").unwrap().len(), 1);
    // ...the endorsement of the first service does.
    let target = format!("second=127.0.0.1:{service}");
    ok(state, &["expose", "reconfigure", "second", "--listen", &listen, "--advertise", &listen, "--control-plane", &cp_url, "--service", &target, "--endorse-with", "first"]);
    let out = run(state, &["expose", "invite", "second"]);
    assert!(out.status.success() && !String::from_utf8_lossy(&out.stderr).contains("is not at"), "{}", String::from_utf8_lossy(&out.stderr));
    assert_eq!(channels.wrap_channels_owned_by("alice").unwrap().len(), 2);
    // An endorsement by a service that is not on this host is said plainly.
    init("third", &["--endorse-with", "nowhere"]);
    let out = run(state, &["expose", "invite", "third"]);
    assert!(String::from_utf8_lossy(&out.stderr).contains("no such service on this host"), "{}", String::from_utf8_lossy(&out.stderr));

    // The portal pass: handed out for the operator's signature, a link into the portal.
    let out = without_login(&["expose", "portal-pass", "first"]);
    let link = String::from_utf8_lossy(&out.stdout).trim().to_string();
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    assert!(link.starts_with(&format!("{cp_url}/portal/services/unlock?pass=p.{first}.")), "{link}");
}
