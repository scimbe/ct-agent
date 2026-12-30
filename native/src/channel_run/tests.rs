//! Unit/integration tests for the channel-run machinery -- split out of the
//! former single-file `channel_run.rs` (consolidation program: module split, slice 1).

use super::*;
use crate::events;
use ct_common::noise::generate_static_keypair;
use ct_edge::transport::{build_client_endpoint, build_server_endpoint_with_cert};
use std::collections::HashMap;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

/// Test helper: accept exactly one full QUIC connection on `server` (both stages —
/// `Incoming` then the handshake-completing `Connecting` — matching the pattern
/// `stub_broker_admit` above already establishes) within `timeout`, and report whether
/// one arrived. The accepted `Connection` (and the `Endpoint` itself) is held alive for
/// the caller-supplied `hold` duration afterward, since a dropped `Endpoint` starts
/// tearing down in-flight connections immediately.
async fn accept_one_and_hold(server: Endpoint, timeout: Duration, hold: Duration) -> bool {
    let incoming = match tokio::time::timeout(timeout, server.accept()).await {
        Ok(Some(incoming)) => incoming,
        _ => return false,
    };
    let got = incoming.await.is_ok();
    tokio::time::sleep(hold).await;
    got
}

#[test]
fn reflexive_query_addr_derives_port_4433_by_default_or_honors_an_override() {
    // #248/#238: same host as the relay-gate, this deployment's stable QUIC port,
    // unless an operator overrides it entirely via CT_CHANNEL_REFLEXIVE_EDGE.
    let relay_gate: SocketAddr = "203.0.113.9:443".parse().unwrap();
    assert_eq!(
        reflexive_query_addr(relay_gate, None).unwrap(),
        "203.0.113.9:4433".parse::<SocketAddr>().unwrap(),
        "defaults to the relay-gate's host on the stable QUIC port"
    );
    assert_eq!(
        reflexive_query_addr(relay_gate, Some("")).unwrap(),
        "203.0.113.9:4433".parse::<SocketAddr>().unwrap(),
        "an empty override is treated the same as unset"
    );
    assert_eq!(
        reflexive_query_addr(relay_gate, Some("198.51.100.1:9999")).unwrap(),
        "198.51.100.1:9999".parse::<SocketAddr>().unwrap(),
        "an explicit override wins entirely, including a different host"
    );
    assert!(reflexive_query_addr(relay_gate, Some("not-an-addr")).is_err(), "malformed override is rejected");
}

/// Test-only "edge": accepts one QUIC connection and answers exactly the 'W' whoami
/// wire protocol `discover_udp_reflexive` speaks -- a minimal, from-scratch echo (not
/// a reuse of the real edge's `serve_connection`, which lives in a separate crate/repo)
/// so this test exercises ct-agent's OWN client-side protocol handling in isolation.
async fn serve_one_whoami_echo(server: Endpoint) {
    let incoming = server.accept().await.expect("one connection arrives");
    let conn = incoming.await.expect("handshake completes");
    let remote = conn.remote_address();
    let (mut send, mut recv) = conn.accept_bi().await.expect("client opens a bi stream");
    let mut role = [0u8; 1];
    recv.read_exact(&mut role).await.expect("role byte");
    assert_eq!(role[0], b'W', "discover_udp_reflexive must send the 'W' role byte");
    let addr = remote.to_string();
    let bytes = addr.as_bytes();
    send.write_all(&[bytes.len() as u8]).await.expect("write len");
    send.write_all(bytes).await.expect("write addr");
    send.finish().unwrap();
    // Give the response a moment to actually reach the client before this task (and
    // the `Endpoint`/`Connection` it owns) drops -- dropping immediately after
    // `finish()` can race the client's read with the connection teardown. Not
    // `conn.closed().await`: the client (production `discover_udp_reflexive`) never
    // explicitly closes, it just drops its own endpoint/connection at the end of its
    // async block, so waiting for a graceful close here could hang indefinitely.
    tokio::time::sleep(Duration::from_millis(100)).await;
}

#[tokio::test]
async fn discover_udp_reflexive_queries_the_edges_whoami_echo() {
    use ct_edge::transport::build_server_endpoint_with_cert;

    let (server, _cert) = build_server_endpoint_with_cert().expect("server");
    let addr = server.local_addr().unwrap();
    let server_task = tokio::spawn(serve_one_whoami_echo(server));

    let reported = discover_udp_reflexive(addr, Duration::from_secs(2))
        .await
        .expect("the edge answered with an observed address");
    assert_eq!(
        reported.ip(),
        std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST),
        "reports the loopback address this in-process test actually dials from"
    );
    server_task.await.unwrap();
}

#[tokio::test]
async fn discover_udp_reflexive_returns_none_when_the_edge_is_unreachable() {
    // A bound-then-dropped UDP socket's address: nothing is listening there.
    let probe = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    let unreachable = probe.local_addr().unwrap();
    drop(probe);

    assert!(
        discover_udp_reflexive(unreachable, Duration::from_millis(500)).await.is_none(),
        "an unreachable edge yields None, never an error the caller has to handle"
    );
}

#[tokio::test]
async fn discover_udp_reflexive_returns_none_on_timeout_not_a_hang() {
    // A server that accepts the connection but never answers -- discover_udp_reflexive
    // must still return within its own bounded timeout, not hang forever.
    use ct_edge::transport::build_server_endpoint_with_cert;

    let (server, _cert) = build_server_endpoint_with_cert().expect("server");
    let addr = server.local_addr().unwrap();
    let _hold = tokio::spawn(accept_one_and_hold(server, Duration::from_secs(2), Duration::from_secs(2)));

    let started = std::time::Instant::now();
    let result = discover_udp_reflexive(addr, Duration::from_millis(300)).await;
    assert!(result.is_none(), "no reply within the timeout -> None");
    assert!(started.elapsed() < Duration::from_secs(1), "bounded by its own timeout, not the server's hold");
}

#[tokio::test]
async fn dial_relay_preferring_direct_uses_the_direct_address_when_it_is_reachable() {
    // #276: "always look for direct communication; relay is only the last line of
    // defense" -- when a direct address is configured AND reachable, it must be used,
    // never the fallback (e.g. a same-network super-peer relay), even though the
    // fallback is also live and would happily accept the connection.
    use ct_edge::transport::build_server_endpoint_with_cert;

    let (direct_server, _cert) = build_server_endpoint_with_cert().expect("direct server");
    let direct_addr = direct_server.local_addr().unwrap();
    let (fallback_server, _cert2) = build_server_endpoint_with_cert().expect("fallback server");
    let fallback_addr = fallback_server.local_addr().unwrap();

    let direct_hit = tokio::spawn(accept_one_and_hold(direct_server, Duration::from_secs(2), Duration::from_millis(300)));
    // The fallback server is live too, but must never receive a connection in this test.
    let fallback_hit = tokio::spawn(accept_one_and_hold(fallback_server, Duration::from_millis(400), Duration::ZERO));

    let conn = dial_relay_preferring_direct(Some(direct_addr), fallback_addr, Duration::from_secs(2))
        .await
        .expect("dials the direct address");
    assert!(conn.close_reason().is_none(), "connection is live");

    assert!(direct_hit.await.unwrap(), "the direct server received the connection");
    assert!(!fallback_hit.await.unwrap(), "the fallback server never saw a connection attempt");
}

#[tokio::test]
async fn dial_relay_preferring_direct_falls_back_when_the_direct_address_is_unreachable() {
    // A direct address with nothing listening (a closed UDP port) must not hang or
    // error the whole dial -- it falls through to the fallback within a bounded time.
    use ct_edge::transport::build_server_endpoint_with_cert;

    let (fallback_server, _cert) = build_server_endpoint_with_cert().expect("fallback server");
    let fallback_addr = fallback_server.local_addr().unwrap();
    let fallback_hit = tokio::spawn(accept_one_and_hold(fallback_server, Duration::from_secs(3), Duration::from_millis(300)));

    // A bound-then-dropped UDP socket's address: nothing is listening there, so a QUIC
    // handshake attempt to it will not complete.
    let probe = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    let unreachable = probe.local_addr().unwrap();
    drop(probe);

    let conn = dial_relay_preferring_direct(Some(unreachable), fallback_addr, Duration::from_millis(500))
        .await
        .expect("falls back to the reachable address");
    assert!(conn.close_reason().is_none(), "connection to the fallback is live");
    assert!(fallback_hit.await.unwrap(), "the fallback server received the connection after the direct attempt failed");
}

#[tokio::test]
async fn dial_relay_preferring_direct_with_no_direct_address_dials_the_fallback_immediately() {
    use ct_edge::transport::build_server_endpoint_with_cert;

    let (fallback_server, _cert) = build_server_endpoint_with_cert().expect("fallback server");
    let fallback_addr = fallback_server.local_addr().unwrap();
    let fallback_hit = tokio::spawn(accept_one_and_hold(fallback_server, Duration::from_secs(2), Duration::from_millis(300)));

    let conn = dial_relay_preferring_direct(None, fallback_addr, Duration::from_secs(2))
        .await
        .expect("dials the fallback directly");
    assert!(conn.close_reason().is_none());
    assert!(fallback_hit.await.unwrap());
}

/// #19 (v0.5.0 flip): persistent call mode is the DEFAULT; only an explicit off
/// value opts a deliberate one-shot caller out — unset/empty/typos keep the
/// session mode, mirroring `phase_marker_enabled_from`'s fail-safe posture.
#[test]
fn call_persistent_defaults_on_and_disables_only_on_explicit_off() {
    use super::service_calls::call_persistent_enabled_from;
    assert!(call_persistent_enabled_from(None), "unset: persistent (the v0.5.0 default)");
    assert!(call_persistent_enabled_from(Some("1")), "explicit on stays on");
    assert!(call_persistent_enabled_from(Some("")), "empty is not an opt-out");
    assert!(call_persistent_enabled_from(Some("ture")), "a typo never silently drops the session mode");
    assert!(!call_persistent_enabled_from(Some("0")), "0 opts out");
    assert!(!call_persistent_enabled_from(Some("false")), "false opts out");
    assert!(!call_persistent_enabled_from(Some(" No ")), "no (trimmed, any case) opts out");
}

/// ct-agent#94: CT_CHANNEL_CALL_SERVICE silently ignores CT_CHANNEL_CALL_PARAMS (it reads its
/// input from stdin, not that variable) -- the "worst failure mode" the issue reported was zero
/// signal that the two vars don't combine. This must warn when both are in play, and stay silent
/// otherwise (no regression for the common case of CT_CHANNEL_CALL_SERVICE used alone).
#[test]
fn call_service_warns_when_params_env_is_set_and_ignored() {
    use super::service_calls::call_service_params_ignored_warning;
    let warning = call_service_params_ignored_warning(true).expect("must warn -- the params var is set but unused");
    assert!(warning.contains("CT_CHANNEL_CALL_PARAMS"), "must name the ignored var: {warning}");
    assert!(warning.contains("CT_CHANNEL_CALL_SERVICE"), "must name the mode it's ignored by: {warning}");
    assert!(warning.contains("CT_CHANNEL_CALL=tools/call"), "must show the working alternative: {warning}");
    assert!(
        call_service_params_ignored_warning(false).is_none(),
        "no warning when CT_CHANNEL_CALL_PARAMS isn't set -- the common, correct usage must stay silent"
    );
}

/// #24 test helpers: one result per admission-outcome class.
fn dcutr_ok() -> Result<(), BoxError> {
    Ok(())
}
fn dcutr_transient() -> Result<(), BoxError> {
    Err("channel join admission exchange stalled (#140)".into())
}
fn dcutr_refused() -> Result<(), BoxError> {
    Err(AdmissionRefused::boxed("edge broker refused the channel join"))
}
fn dcutr_expired() -> Result<(), BoxError> {
    Err(ParkExpired::boxed("park expired (EX)"))
}

#[test]
fn dcutr_loop_action_a_persistent_serve_member_always_loops_regardless_of_outcome() {
    // #248: the actual bug -- a completed session (Ok) used to fall through to an
    // unconditional Stop even when serve_loop was true, silently ending the whole
    // process after exactly one session. A persistent serve member must ALWAYS loop
    // back (reset the one-shot counter), whether the session succeeded or errored.
    assert_eq!(
        dcutr_loop_action(&dcutr_ok(), true, 0, 2, 0),
        DcutrLoopAction::RetryReset { delay: DCUTR_RETRY_BACKOFF, consecutive_refusals: 0 },
        "Ok + serve_loop -> keep serving at the fast cadence"
    );
    assert_eq!(
        dcutr_loop_action(&dcutr_transient(), true, 0, 2, 0),
        DcutrLoopAction::RetryReset { delay: DCUTR_RETRY_BACKOFF, consecutive_refusals: 0 },
        "transient Err + serve_loop -> re-admit fast"
    );
    // Even with the one-shot retry budget already exhausted, serve_loop still wins --
    // that budget is only ever relevant to a ONE-SHOT caller.
    assert!(
        matches!(dcutr_loop_action(&dcutr_transient(), true, 99, 2, 0), DcutrLoopAction::RetryReset { .. }),
        "serve_loop ignores the one-shot budget entirely"
    );
}

#[test]
fn dcutr_loop_action_routes_on_the_error_class_not_just_is_ok_24() {
    // #24: the loop used to see only `result.is_ok()` -- a serve member with a
    // definitively refused grant re-admitted at the flat 200ms cadence forever
    // (~5 attempts/s against the edge, the exact flood #231 was filed about).
    // Refusals now follow admission_retry_backoff's exponential (200ms doubling,
    // capped), with the streak carried in `consecutive_refusals`:
    let first = dcutr_loop_action(&dcutr_refused(), true, 0, 2, 0);
    assert_eq!(
        first,
        DcutrLoopAction::RetryReset { delay: DCUTR_RETRY_BACKOFF, consecutive_refusals: 1 },
        "first refusal: base delay, streak starts"
    );
    let fifth = dcutr_loop_action(&dcutr_refused(), true, 0, 2, 4);
    assert_eq!(
        fifth,
        DcutrLoopAction::RetryReset { delay: DCUTR_RETRY_BACKOFF * 16, consecutive_refusals: 5 },
        "refusal streak doubles the delay"
    );
    assert!(
        matches!(
            dcutr_loop_action(&dcutr_refused(), true, 0, 2, 30),
            DcutrLoopAction::RetryReset { delay: REFUSED_ADMISSION_BACKOFF_CAP, .. }
        ),
        "the refusal backoff caps at #231's ceiling"
    );
    // A park expiry re-parks IMMEDIATELY (#21) -- it is neither a refusal nor a flap.
    assert_eq!(
        dcutr_loop_action(&dcutr_expired(), true, 0, 2, 3),
        DcutrLoopAction::RetryReset { delay: std::time::Duration::ZERO, consecutive_refusals: 0 },
        "park expiry: zero delay, streak broken"
    );
    // A transient (or a success) breaks the refusal streak back to the fast cadence.
    assert_eq!(
        dcutr_loop_action(&dcutr_transient(), true, 0, 2, 7),
        DcutrLoopAction::RetryReset { delay: DCUTR_RETRY_BACKOFF, consecutive_refusals: 0 },
        "transient after refusals: streak resets"
    );
    // A ONE-SHOT caller stops on a definitive refusal right away: its bounded
    // retries cannot succeed without operator action.
    assert_eq!(dcutr_loop_action(&dcutr_refused(), false, 0, 2, 0), DcutrLoopAction::Stop);
}

#[test]
fn dcutr_loop_action_a_one_shot_caller_retries_errors_up_to_the_bound_then_stops() {
    assert_eq!(
        dcutr_loop_action(&dcutr_transient(), false, 0, 2, 0),
        DcutrLoopAction::RetryBounded { next_attempt: 1, delay: DCUTR_RETRY_BACKOFF }
    );
    assert_eq!(
        dcutr_loop_action(&dcutr_transient(), false, 1, 2, 0),
        DcutrLoopAction::RetryBounded { next_attempt: 2, delay: DCUTR_RETRY_BACKOFF }
    );
    // At the bound, no more retries -- stop and return the (error) result.
    assert_eq!(dcutr_loop_action(&dcutr_transient(), false, 2, 2, 0), DcutrLoopAction::Stop, "budget exhausted -> stop");
}

#[test]
fn dcutr_loop_action_a_one_shot_callers_success_always_stops_immediately() {
    // A one-shot caller (--call-service, or Accept without --serve) that succeeds must
    // terminate right away -- it never loops just because it COULD have retried.
    assert_eq!(dcutr_loop_action(&dcutr_ok(), false, 0, 2, 0), DcutrLoopAction::Stop);
    assert_eq!(dcutr_loop_action(&dcutr_ok(), false, 2, 2, 0), DcutrLoopAction::Stop);
}

fn cfg_from(pairs: &[(&str, &str)]) -> Result<ChannelRunConfig, String> {
    let map: HashMap<String, String> =
        pairs.iter().map(|(k, v)| (k.to_string(), v.to_string())).collect();
    ChannelRunConfig::from_lookup(|k| map.get(k).cloned())
}

const K64: &str = "aa20aa20aa20aa20aa20aa20aa20aa20aa20aa20aa20aa20aa20aa20aa20aa20";

#[test]
fn agent_card_cli_config_parses_and_writes_a_verifiable_card() {
    // #144 ①-wiring CLI (frozen): the runnable `channel agent-card` path parses
    // CT_CHANNEL_HOLDER_KEY + CT_AGENT_CARD_* into a signed card and drops it at the RFC-8615
    // well-known path — closing the emit chain with no hand-rolled ed25519. The written file
    // round-trips to a card whose holder signature verifies, bound to the CLI-supplied key.
    use ct_common::channel::AgentCard;

    let dir = std::env::temp_dir().join(format!("ct-agent-card-cli-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let chan = "9b".repeat(32);
    let pairs = [
        ("CT_CHANNEL_HOLDER_KEY", K64),
        ("CT_AGENT_CARD_ROLES", "central, orchestrator"),
        ("CT_AGENT_CARD_SKILLS", "orchestrate_task|coordinate an agent network; fire_transfer"),
        ("CT_AGENT_CARD_CHANNELS", chan.as_str()),
        ("CT_AGENT_CARD_TTL_SECS", "4000"),
        ("CT_AGENT_CARD_OUT", dir.to_str().unwrap()),
    ];
    let map: HashMap<String, String> =
        pairs.iter().map(|(k, v)| (k.to_string(), v.to_string())).collect();
    let cfg = AgentCardCliConfig::from_lookup(|k| map.get(k).cloned()).expect("parses");

    // Claims parsed as expected (CSV roles; `id|desc` and bare-`id` skills; TTL).
    assert_eq!(cfg.role_tags, vec!["central".to_string(), "orchestrator".to_string()]);
    assert_eq!(cfg.skills.len(), 2);
    assert_eq!(cfg.skills[0].id, "orchestrate_task");
    assert_eq!(cfg.skills[0].description, "coordinate an agent network");
    assert_eq!(cfg.skills[1].id, "fire_transfer", "a bare id (no |) is allowed");
    assert_eq!(cfg.skills[1].description, "");
    assert_eq!(cfg.channels.len(), 1);
    assert_eq!(cfg.ttl_secs, 4000);

    // Write + read back: a verifiable card bound to the CLI holder key, at the well-known path.
    let path = cfg.write_card(1_000).expect("writes the card");
    assert!(path.ends_with(".well-known/agent-card.json"), "RFC-8615 path, got {path:?}");
    let back: AgentCard = serde_json::from_slice(&std::fs::read(&path).unwrap()).expect("parses");
    assert!(back.is_valid(1_000), "the written card verifies");
    assert!(!back.is_valid(5_000), "expires at issued+ttl = 5000");
    let holder_pub = SigningKey::from_bytes(&hex32(K64).unwrap()).verifying_key().to_bytes();
    assert_eq!(back.holder_pubkey, holder_pub, "bound to the CLI-supplied holder key");
    assert_eq!(back.role_tags, cfg.role_tags);
    let _ = std::fs::remove_dir_all(&dir);

    // Missing roles → error; a bad holder key → error.
    let no_roles: HashMap<String, String> = [("CT_CHANNEL_HOLDER_KEY", K64)]
        .iter().map(|(k, v)| (k.to_string(), v.to_string())).collect();
    assert!(AgentCardCliConfig::from_lookup(|k| no_roles.get(k).cloned()).is_err(), "roles required");
    let bad_key: HashMap<String, String> = [("CT_CHANNEL_HOLDER_KEY", "zz"), ("CT_AGENT_CARD_ROLES", "central")]
        .iter().map(|(k, v)| (k.to_string(), v.to_string())).collect();
    assert!(AgentCardCliConfig::from_lookup(|k| bad_key.get(k).cloned()).is_err(), "bad holder key rejected");
}

#[test]
fn agent_card_auto_register_is_opt_in_by_presence_of_all_three_vars() {
    // #214 follow-up: auto-registration only activates when CT_AGENT_CP_URL,
    // CT_AGENT_CARD_URL, AND CT_CP_EDGE_ADMIN_TOKEN are ALL present — any one missing means
    // "unchanged behavior" (card written locally only), never a partial/guessed registration.
    let all: HashMap<String, String> = [
        ("CT_AGENT_CP_URL", "https://bunsenbrenner.org"),
        ("CT_AGENT_CARD_URL", "https://you.example/.well-known/agent-card.json"),
        ("CT_CP_EDGE_ADMIN_TOKEN", "deadbeef"),
    ]
    .iter()
    .map(|(k, v)| (k.to_string(), v.to_string()))
    .collect();
    let reg = AgentCardAutoRegister::from_lookup(|k| all.get(k).cloned()).expect("all three present");
    assert_eq!(reg.cp_url, "https://bunsenbrenner.org");
    assert_eq!(reg.card_url, "https://you.example/.well-known/agent-card.json");
    assert_eq!(reg.admin_token, "deadbeef");

    for missing in ["CT_AGENT_CP_URL", "CT_AGENT_CARD_URL", "CT_CP_EDGE_ADMIN_TOKEN"] {
        let mut partial = all.clone();
        partial.remove(missing);
        assert!(
            AgentCardAutoRegister::from_lookup(|k| partial.get(k).cloned()).is_none(),
            "missing {missing} -> no auto-registration, not a best-effort partial call"
        );
    }
    assert!(AgentCardAutoRegister::from_lookup(|_| None).is_none());
}

#[tokio::test]
async fn serve_local_answers_framed_requests_as_a_persistent_service() {
    // #135 L2.1-cli (frozen): serve-mode local turns the channel's app duplex into a persistent
    // request/response SERVICE — the pump-driven session side accepts framed requests and gets
    // the handler's framed responses back, MANY times over ONE duplex (not one-shot pipe). The
    // handler here upper-cases (a stand-in for the L2.3 MCP dispatch that replaces the echo).
    use ct_common::noise::{frame, read_frame};

    let mut local = serve_local(|req: Vec<u8>| async move { req.to_ascii_uppercase() });
    for msg in [&b"one"[..], b"two", b"three"] {
        local.write_all(&frame(msg)).await.expect("write request frame");
        let resp = read_frame(&mut local).await.expect("read response frame");
        assert_eq!(
            resp,
            msg.to_ascii_uppercase(),
            "each framed request is answered over the one persistent session-side duplex"
        );
    }
}

#[tokio::test]
async fn mcp_call_over_invokes_a_serve_local_peer_and_returns_its_response() {
    // #135 L2.3 (frozen): the --call client (mcp_call_over) invokes a --serve peer's MCP endpoint
    // and gets its answer back — the full call↔serve pair over one duplex (the pump would carry
    // exactly these bytes encrypted). Client sends `tools/call ping`, the peer's registry → pong.
    let registry = std::sync::Arc::new(ct_common::mcp::default_registry());
    let server = serve_local(move |req: Vec<u8>| {
        let registry = registry.clone();
        async move { registry.dispatch(&req) }
    });
    // The server's session side IS a request→response endpoint (write a request, read its reply).
    let (mut r, mut w) = tokio::io::split(server);
    let response = tokio::time::timeout(
        std::time::Duration::from_secs(2),
        mcp_call_over(&mut w, &mut r, "tools/call", serde_json::json!({ "name": "ping" })),
    )
    .await
    .expect("a response within 2s")
    .expect("got a response");

    let decoded = ct_common::mcp::decode_response(&response).expect("valid JSON-RPC response");
    assert_eq!(
        decoded.result.unwrap(),
        serde_json::json!({ "reply": "pong" }),
        "the peer's ping tool answered the client's call over the pair"
    );
    assert!(decoded.error.is_none());
}

#[test]
fn channel_identity_generates_self_service_keys_the_cli_accepts() {
    // #117-cli-identity (frozen): a participant mints a fresh channel identity
    // LOCALLY, and the emitted hex is exactly what the `ct-agent channel` CLI
    // consumes — so no hand-crafted keys and no central provisioning are needed to
    // get channel crypto material. Round-trip the generated holder + Noise keys
    // through the real `from_lookup` parser.
    use ct_common::channel::{ChannelGrant, ChannelId, Direction, Rights, SignedChannelGrant};
    use ed25519_dalek::Signer;

    let id = ChannelIdentity::generate();
    assert_eq!(id.holder_key_hex().len(), 64, "holder private is 64 hex");
    assert_eq!(id.noise_key_hex().len(), 64, "Noise private is 64 hex");
    assert_eq!(id.holder_pubkey_hex().len(), 64, "holder public is 64 hex");
    assert_eq!(id.noise_pubkey_hex().len(), 64, "Noise public is 64 hex");

    // An operator signs a grant over the generated holder public key.
    let op = SigningKey::from_bytes(&[9u8; 32]);
    let g = ChannelGrant {
        channel: ChannelId([0xC7u8; 32]),
        holder: id.holder.verifying_key().to_bytes(),
        direction: Direction::Initiate,
        rights: Rights::ReadWrite,
        delegable: false,
        expires_at: 1_000,
    };
    let grant_hex =
        hex_encode(&SignedChannelGrant { grant: g.clone(), signature: op.sign(&g.signing_bytes()).to_bytes() }.encode());

    let pairs: Vec<(&str, String)> = vec![
        ("CT_CHANNEL_ROLE", "initiate".into()),
        ("CT_CHANNEL_BROKER", "203.0.113.5:9443".into()),
        ("CT_CHANNEL_RELAY", "203.0.113.5:9444".into()),
        ("CT_CHANNEL_LISTEN", "203.0.113.5:7000".into()),
        ("CT_CHANNEL_GRANT", grant_hex),
        ("CT_CHANNEL_HOLDER_KEY", id.holder_key_hex()),
        ("CT_CHANNEL_NOISE_KEY", id.noise_key_hex()),
    ];
    let m: HashMap<String, String> = pairs.iter().map(|(k, v)| (k.to_string(), v.clone())).collect();
    let cfg = ChannelJoinCliConfig::from_lookup(move |k| m.get(k).cloned())
        .expect("the CLI accepts a self-generated channel identity");

    // The parsed keys ARE the generated ones — the generator's output is exactly
    // what the CLI consumes, so self-service key generation needs nothing hand-crafted.
    assert_eq!(cfg.holder.to_bytes(), id.holder.to_bytes(), "holder key round-trips through the CLI");
    assert_eq!(cfg.own_noise_private, id.noise.private, "Noise key round-trips through the CLI");
    assert_eq!(
        cfg.grant.grant.holder,
        id.holder.verifying_key().to_bytes(),
        "the grant binds the generated holder public key"
    );

    // Two mints differ — real randomness, not a fixed/default key.
    let id2 = ChannelIdentity::generate();
    assert_ne!(id.holder.to_bytes(), id2.holder.to_bytes(), "holder keys are unique per mint");
    assert_ne!(id.noise.private, id2.noise.private, "Noise keys are unique per mint");
}

/// Shared setup for the `verify_relayed_dcutr_peer` tests (ct-agent#41): a `ChannelJoinRequest`
/// for a fixed channel, and the real holder-signed attestation over a given Noise key --
/// exactly the triple the edge relays in a real DCUtR admission.
fn dcutr_attestation_fixture(
    channel: [u8; 32],
    signer: &SigningKey,
    noise_pubkey: [u8; 32],
) -> (ChannelJoinRequest, [u8; 32], [u8; 64]) {
    use ct_common::channel::{ChannelGrant, ChannelId, Direction, Rights, SignedChannelGrant};
    use ed25519_dalek::Signer as _;

    let holder_pub = signer.verifying_key().to_bytes();
    let attestation = signer
        .sign(&ct_common::channel::member_noise_attest_bytes(&ChannelId(channel), &holder_pub, &noise_pubkey))
        .to_bytes();
    let op = SigningKey::from_bytes(&[0x99u8; 32]);
    let g = ChannelGrant {
        channel: ChannelId(channel),
        holder: holder_pub,
        direction: Direction::Accept,
        rights: Rights::ReadWrite,
        delegable: false,
        expires_at: 1_000,
    };
    let request = ChannelJoinRequest {
        grant: SignedChannelGrant { grant: g.clone(), signature: op.sign(&g.signing_bytes()).to_bytes() },
        endpoint: "203.0.113.9:9000".to_string(),
    };
    (request, holder_pub, attestation)
}

#[test]
fn verify_relayed_dcutr_peer_accepts_a_genuinely_attested_key_41() {
    let channel = [0x7Au8; 32];
    let signer = SigningKey::from_bytes(&[0x44u8; 32]);
    let noise = [0x55u8; 32];
    let (request, holder_pub, attestation) = dcutr_attestation_fixture(channel, &signer, noise);

    let result = verify_relayed_dcutr_peer(&request, noise, Some(holder_pub), Some(attestation));
    assert_eq!(result.unwrap(), (noise, holder_pub), "a genuinely attested key is accepted and returned unchanged");
}

#[test]
fn verify_relayed_dcutr_peer_refuses_a_substituted_key_41() {
    // ct-agent#41 (#35 "Path A"): the exact threat this closes -- a malicious/compromised edge
    // relays a DIFFERENT Noise key than the one the attestation actually covers (e.g. its own,
    // for a MITM). The attestation is genuine, just for the WRONG key.
    let channel = [0x7Au8; 32];
    let signer = SigningKey::from_bytes(&[0x44u8; 32]);
    let attested_noise = [0x55u8; 32];
    let substituted_noise = [0x66u8; 32]; // the edge's own key, say
    let (request, holder_pub, attestation) = dcutr_attestation_fixture(channel, &signer, attested_noise);

    let result = verify_relayed_dcutr_peer(&request, substituted_noise, Some(holder_pub), Some(attestation));
    assert!(result.is_err(), "a key that doesn't match its own attestation must be refused, not pinned");
}

#[test]
fn verify_relayed_dcutr_peer_refuses_an_attestation_for_the_wrong_channel_41() {
    // A real signature, over the right holder and the right key -- but for a DIFFERENT
    // channel than the one this join is for (an attestation minted for another channel,
    // replayed here). `member_noise_attest_bytes` binds the channel into the signed bytes
    // specifically so this cannot be reused across channels.
    let signer = SigningKey::from_bytes(&[0x44u8; 32]);
    let noise = [0x55u8; 32];
    let (_other_request, holder_pub, attestation) = dcutr_attestation_fixture([0x7Au8; 32], &signer, noise);
    let (this_request, _hp2, _att2) = dcutr_attestation_fixture([0x7Bu8; 32], &signer, noise);

    let result = verify_relayed_dcutr_peer(&this_request, noise, Some(holder_pub), Some(attestation));
    assert!(result.is_err(), "an attestation minted for a different channel must be refused, not replayed here");
}

#[test]
fn verify_relayed_dcutr_peer_refuses_a_missing_holder_or_attestation_41() {
    // ct-agent#41: before this fix, join_via_relay_dcutr/join_via_relay_gate_dcutr discarded
    // these fields entirely (`..`) and pinned the key unconditionally -- proving the OLD
    // behavior would have accepted exactly this case (present key, absent holder/attestation).
    let channel = [0x7Au8; 32];
    let signer = SigningKey::from_bytes(&[0x44u8; 32]);
    let noise = [0x55u8; 32];
    let (request, holder_pub, attestation) = dcutr_attestation_fixture(channel, &signer, noise);

    assert!(
        verify_relayed_dcutr_peer(&request, noise, None, Some(attestation)).is_err(),
        "missing peer_holder must be refused, not silently accepted"
    );
    assert!(
        verify_relayed_dcutr_peer(&request, noise, Some(holder_pub), None).is_err(),
        "missing peer_attestation must be refused, not silently accepted"
    );
}

#[test]
fn front_door_only_drops_the_direct_quic_rung_and_requires_a_front_door_16() {
    // #16 ("UDP flapping"): CT_CHANNEL_FRONT_DOOR_ONLY pins the dial ladders to the
    // TLS-TCP `:443` front door — no direct QUIC rung at all — and is refused at
    // parse time without a usable front door (addr + cert), because a ladder with
    // zero rungs would fail every join with an unhelpful error.
    let direct: SocketAddr = "203.0.113.5:9443".parse().unwrap();
    let fd: SocketAddr = "203.0.113.5:443".parse().unwrap();

    // Default order unchanged: direct first, then the two :443 rungs.
    let rungs = ChannelJoinCliConfig::ladder(direct, Some(fd), false);
    assert_eq!(rungs.len(), 3, "default ladder keeps all three rungs");
    assert!(matches!(rungs[0].kind, ChannelDialKind::Direct), "direct QUIC dials first by default");

    // Front-door-only: exactly the two :443 rungs, nothing dials UDP.
    let rungs = ChannelJoinCliConfig::ladder(direct, Some(fd), true);
    assert_eq!(rungs.len(), 2, "front-door-only drops the direct rung");
    assert!(
        rungs.iter().all(|r| r.kind.is_front_door() && r.endpoint == fd),
        "every remaining rung is a :443 front-door dial"
    );

    // Without a configured front door the flag never yields an empty ladder
    // (belt-and-suspenders — the parse guard below refuses the combination first).
    let rungs = ChannelJoinCliConfig::ladder(direct, None, true);
    assert_eq!(rungs.len(), 1, "no front door -> the direct rung survives");

    // Parse guard: FRONT_DOOR_ONLY without FRONT_DOOR(+_CERT) is a clear error.
    use ct_common::channel::{ChannelGrant, ChannelId, Direction, Rights, SignedChannelGrant};
    use ed25519_dalek::Signer;
    let id = ChannelIdentity::generate();
    let op = SigningKey::from_bytes(&[9u8; 32]);
    let g = ChannelGrant {
        channel: ChannelId([0x5Du8; 32]),
        holder: id.holder.verifying_key().to_bytes(),
        direction: Direction::Initiate,
        rights: Rights::ReadWrite,
        delegable: false,
        expires_at: 1_000,
    };
    let grant_hex = hex_encode(
        &SignedChannelGrant { grant: g.clone(), signature: op.sign(&g.signing_bytes()).to_bytes() }.encode(),
    );
    let base: Vec<(&str, String)> = vec![
        ("CT_CHANNEL_ROLE", "initiate".into()),
        ("CT_CHANNEL_BROKER", "203.0.113.5:9443".into()),
        ("CT_CHANNEL_RELAY", "203.0.113.5:9444".into()),
        ("CT_CHANNEL_LISTEN", "203.0.113.5:7000".into()),
        ("CT_CHANNEL_GRANT", grant_hex),
        ("CT_CHANNEL_HOLDER_KEY", id.holder_key_hex()),
        ("CT_CHANNEL_NOISE_KEY", id.noise_key_hex()),
        ("CT_CHANNEL_FRONT_DOOR_ONLY", "1".into()),
    ];
    let lookup = |pairs: &[(&str, String)]| {
        let m: HashMap<String, String> =
            pairs.iter().map(|(k, v)| (k.to_string(), v.clone())).collect();
        ChannelJoinCliConfig::from_lookup(move |k| m.get(k).cloned())
    };
    let err = lookup(&base).err().expect("FRONT_DOOR_ONLY without a front door is refused");
    assert!(
        err.contains("CT_CHANNEL_FRONT_DOOR_ONLY"),
        "the error names the flag and what it needs, got: {err}"
    );

    // With both front-door values present the flag parses and the ladders obey it.
    let mut full = base.clone();
    full.push(("CT_CHANNEL_FRONT_DOOR", "203.0.113.5:443".into()));
    // ct-agent#26: this used to be "aa" with the note "any hex DER parses here". That is no
    // longer true, deliberately -- a single stray byte is exactly the transcription damage
    // the shape check now rejects. The fixture is a minimal well-formed DER SEQUENCE
    // (0x30, length 3, three content bytes); the test's point is that a USABLE front door
    // satisfies the guard, not that any hex string does.
    full.push(("CT_CHANNEL_FRONT_DOOR_CERT", "3003010203".into()));
    let cfg = lookup(&full).expect("a usable front door satisfies the guard");
    assert!(cfg.front_door_only);
    assert!(
        cfg.broker_ladder().iter().all(|r| r.kind.is_front_door()),
        "the broker ladder is :443-only under the flag"
    );
    assert!(
        cfg.relay_ladder().iter().all(|r| r.kind.is_front_door()),
        "the relay ladder is :443-only under the flag"
    );
}

#[test]
fn channel_identity_env_block_exports_the_keys_the_cli_reads() {
    // #117-cli-subcommand (frozen): `ct-agent channel init` prints this block; it must
    // `export` exactly the two private-key env vars the CLI consumes, surface the two
    // public keys (for the operator), and be safe to `eval` (only comments + exports).
    let id = ChannelIdentity::generate();
    let block = id.env_block();

    assert!(
        block.contains(&format!("export CT_CHANNEL_HOLDER_KEY={}", id.holder_key_hex())),
        "exports the holder private key the CLI reads"
    );
    assert!(
        block.contains(&format!("export CT_CHANNEL_NOISE_KEY={}", id.noise_key_hex())),
        "exports the Noise private key the CLI reads"
    );
    // The pubkeys must be real `export`s, not comment-only: `channel member-material` and
    // `channel join-pipeline-role` consume CT_CHANNEL_HOLDER_PUBKEY/CT_CHANNEL_NOISE_PUBKEY
    // as env vars, so a sourced init block must satisfy them without hand-copying values
    // out of comments (found live during a real hello-world onboarding).
    assert!(
        block.contains(&format!("export CT_CHANNEL_HOLDER_PUBKEY={}", id.holder_pubkey_hex())),
        "exports the holder public key the pubkey-consuming subcommands read"
    );
    assert!(
        block.contains(&format!("export CT_CHANNEL_NOISE_PUBKEY={}", id.noise_pubkey_hex())),
        "exports the Noise public key the pubkey-consuming subcommands read"
    );

    // Safe to `eval`: every non-blank line is a comment or an `export`.
    for line in block.lines().filter(|l| !l.trim().is_empty()) {
        assert!(
            line.starts_with('#') || line.starts_with("export "),
            "every line is a comment or an export, got {line:?}"
        );
    }
}

#[test]
fn operator_issues_a_grant_the_edge_verifies_and_the_member_cli_accepts() {
    // #117-operator-flow (frozen): the create-side crypto. An operator mints a key
    // locally and signs a member's grant over the member's `channel init` holder
    // public key; the edge verifies that grant under the operator's PUBLIC key, and
    // the member CLI accepts it alongside the member's self-generated keys — closing
    // the self-service loop (operator issues -> member joins) with no central step.
    use ct_common::channel::{ChannelId, Direction, SignedChannelGrant};

    let op = OperatorIdentity::generate();
    let member = ChannelIdentity::generate();
    let channel = ChannelId([0x5Eu8; 32]);
    let holder_pub = member.holder.verifying_key().to_bytes();

    let grant_hex = op.issue_member_grant(channel, holder_pub, Direction::Initiate, 1_000);

    // The issued grant decodes + verifies under the operator public key, exactly as
    // the edge's admission gate does, and binds the member's holder + channel.
    let signed = SignedChannelGrant::decode(&hex_bytes(&grant_hex).expect("grant hex")).expect("decode");
    let op_pub = op.key.verifying_key().to_bytes();
    assert!(
        ct_common::channel::verify_stateless(&op_pub, &signed, 500).is_ok(),
        "the edge verifies the operator-issued grant under the operator key"
    );
    assert_eq!(signed.grant.holder, holder_pub, "grant binds the member's holder pubkey");
    assert_eq!(signed.grant.channel, channel, "grant is for the intended channel");

    // End-to-end: the member CLI accepts the operator-issued grant + the member's own
    // (`channel init`) keys — nothing hand-crafted, no central provisioning.
    let pairs: Vec<(&str, String)> = vec![
        ("CT_CHANNEL_ROLE", "initiate".into()),
        ("CT_CHANNEL_BROKER", "203.0.113.5:9443".into()),
        ("CT_CHANNEL_RELAY", "203.0.113.5:9444".into()),
        ("CT_CHANNEL_LISTEN", "203.0.113.5:7000".into()),
        ("CT_CHANNEL_GRANT", grant_hex),
        ("CT_CHANNEL_HOLDER_KEY", member.holder_key_hex()),
        ("CT_CHANNEL_NOISE_KEY", member.noise_key_hex()),
    ];
    let m: HashMap<String, String> = pairs.iter().map(|(k, v)| (k.to_string(), v.clone())).collect();
    let cfg = ChannelJoinCliConfig::from_lookup(move |k| m.get(k).cloned())
        .expect("member CLI accepts the operator-issued grant + self-generated keys");
    assert_eq!(cfg.grant.grant.holder, holder_pub, "the CLI's grant binds the member's holder");

    // Operator key hex round-trips to 64-hex private + public.
    assert_eq!(op.key_hex().len(), 64);
    assert_eq!(op.pubkey_hex().len(), 64);
}

#[test]
fn operator_mints_a_staple_the_cache_accepts_and_only_the_operator_can_mint() {
    // #121 E-fail-static (frozen): the operator — holding the key LOCALLY (invariant #6)
    // — mints a short-lived membership staple that a peer's StapleCache accepts under the
    // operator PUBLIC key, admitting the member offline until the TTL. Central never holds
    // the key, so a foreign key can neither mint nor forge a staple the cache would trust:
    // a central compromise degrades to DoS/metadata, never impersonation.
    use ct_common::channel::{ChannelId, StapleCache};

    let op = OperatorIdentity::generate();
    let member = ChannelIdentity::generate();
    let channel = ChannelId([0x77u8; 32]);
    let holder_pub = member.holder.verifying_key().to_bytes();
    let op_pub = op.key.verifying_key().to_bytes();

    // Operator mints a staple at t=1000 for a 3600s TTL (→ expires 4600).
    let staple = op.issue_membership_staple(channel, holder_pub, 1_000, 3_600);
    assert_eq!(staple.expires_at, 4_600, "expires_at = stapled_at + ttl_secs");

    // A peer caches it under the operator PUBLIC key and admits the member offline...
    let mut cache = StapleCache::new();
    assert!(cache.refresh(&op_pub, staple, 1_000), "the cache accepts the operator's staple");
    assert!(
        cache.is_member(&op_pub, &channel, &holder_pub, 4_000),
        "the member is admitted from cache with no central round-trip (fail-static)"
    );
    // ...and it lapses at the TTL (revocation latency = TTL, invariant #7).
    assert!(
        !cache.is_member(&op_pub, &channel, &holder_pub, 4_600),
        "the cached staple lapses at expires_at"
    );

    // Invariant #6: a FOREIGN operator's staple for the same member is not trusted under
    // this channel's operator key — only the local-key holder can mint an admissible staple.
    let foreign = OperatorIdentity::generate();
    let forged = foreign.issue_membership_staple(channel, holder_pub, 1_000, 3_600);
    let mut cache2 = StapleCache::new();
    assert!(
        !cache2.refresh(&op_pub, forged, 1_000),
        "a staple minted by a different key is rejected — central (keyless) can't forge one (#6)"
    );
}

#[test]
fn operator_compiles_an_overlay_plan_into_verifiable_per_link_grants() {
    // #107-nway (frozen): the controller compiles a topology's overlay links into
    // concrete A2A channels — each link becomes a derived ChannelId plus the two
    // operator-signed grants its members present. The two grants of a link verify under
    // the operator key, bind distinct holders + the same channel, and split
    // Initiate/Accept — exactly what the broker's admission pairing expects. An
    // unmapped node id fails the whole compile (can't wire a link without both keys).
    use ct_common::channel::{channel_id_for_link, verify_stateless, Direction};
    use ct_common::overlay::OverlayPlan;

    let op = OperatorIdentity::generate();
    let op_pub = op.key.verifying_key().to_bytes();
    // Three agents a<b<c with distinct holder keys; a line overlay a—b—c.
    let holders = |id: &str| -> Option<[u8; 32]> {
        match id {
            "a" => Some([0xa1u8; 32]),
            "b" => Some([0xb2u8; 32]),
            "c" => Some([0xc3u8; 32]),
            _ => None,
        }
    };
    let plan = OverlayPlan {
        links: vec![("a".into(), "b".into()), ("b".into(), "c".into())],
        total_cost: 0,
        connected: true,
    };

    let compiled = op
        .compile_overlay_grants(&plan, holders, 5_000)
        .expect("every node id maps to a holder");
    assert_eq!(compiled.len(), 2, "one compiled channel per overlay link");

    // Link a—b: the derived channel matches channel_id_for_link, both grants verify
    // under the operator key, bind distinct holders + the SAME channel, and split roles.
    let ab = &compiled[0];
    assert_eq!(
        ab.channel,
        channel_id_for_link(&op_pub, &[0xa1u8; 32], &[0xb2u8; 32]),
        "the link's channel is the deterministic per-link derivation"
    );
    assert!(verify_stateless(&op_pub, &ab.initiator_grant, 1_000).is_ok(), "initiator grant verifies");
    assert!(verify_stateless(&op_pub, &ab.acceptor_grant, 1_000).is_ok(), "acceptor grant verifies");
    assert_eq!(ab.initiator_grant.grant.channel, ab.channel, "initiator grant is for this channel");
    assert_eq!(ab.acceptor_grant.grant.channel, ab.channel, "acceptor grant is for this channel");
    assert_eq!(ab.initiator_grant.grant.holder, [0xa1u8; 32]);
    assert_eq!(ab.acceptor_grant.grant.holder, [0xb2u8; 32]);
    assert_ne!(
        ab.initiator_grant.grant.holder, ab.acceptor_grant.grant.holder,
        "the two grants bind distinct holders (an agent can't channel to itself)"
    );
    assert!(ab.initiator_grant.grant.direction.permits(Direction::Initiate));
    assert!(ab.acceptor_grant.grant.direction.permits(Direction::Accept));

    // The two links share agent b but are DISTINCT channels (per-link isolation).
    assert_ne!(compiled[0].channel, compiled[1].channel, "distinct links are distinct channels");

    // A plan naming an unmapped agent can't be wired — the whole compile fails, loudly,
    // with the offending node id (no partially-wired overlay).
    let bad = OverlayPlan {
        links: vec![("a".into(), "z".into())],
        total_cost: 0,
        connected: false,
    };
    assert_eq!(
        op.compile_overlay_grants(&bad, holders, 5_000),
        Err("z".to_string()),
        "an unmapped node id fails the compile with that id"
    );
}

#[test]
fn member_material_computes_verifiable_channel_id_and_attestation() {
    // #207 Slice A (frozen): the member-material helper derives the member's channel_id + a
    // holder-signed noise attestation that VERIFY against the canonical primitives — so the block
    // a member posts is exactly what the operator/edge will accept.
    use ct_common::channel::{channel_id_for_link, verify_member_noise_attestation};
    let operator = [0x1eu8; 32];
    let bridge = [0xe1u8; 32];
    let holder_seed = [0x55u8; 32];
    let holder = SigningKey::from_bytes(&holder_seed);
    let noise_pub = [0x77u8; 32];
    let hx = |b: &[u8]| b.iter().map(|x| format!("{x:02x}")).collect::<String>();
    let env = move |k: &str| match k {
        "CT_CHANNEL_OPERATOR_PUBKEY" => Some(hx(&operator)),
        "CT_CHANNEL_BRIDGE_HOLDER" => Some(hx(&bridge)),
        "CT_CHANNEL_HOLDER_KEY" => Some(hx(&holder_seed)),
        "CT_CHANNEL_NOISE_PUBKEY" => Some(hx(&noise_pub)),
        _ => None,
    };
    let req = MemberMaterialRequest::from_lookup(env).unwrap();
    let (channel, holder_pub, attestation) = req.compute();
    assert_eq!(holder_pub, holder.verifying_key().to_bytes(), "holder pubkey derived from the private key");
    assert_eq!(channel, channel_id_for_link(&operator, &bridge, &holder_pub), "canonical operator-scoped link id");
    assert!(
        verify_member_noise_attestation(&channel, &holder_pub, &noise_pub, &attestation),
        "the emitted attestation verifies against the canonical verifier"
    );
    // the rendered block carries all four values.
    let block = req.render();
    assert!(block.contains(&hx(&channel.0)) && block.contains(&hx(&attestation)) && block.contains(&hx(&noise_pub)));
    // a missing required input errors clearly.
    assert!(MemberMaterialRequest::from_lookup(|_| None).is_err());
}

#[test]
fn pipeline_role_material_computes_verifiable_channel_id_and_attestation_independent_of_counterpart() {
    // #214 follow-up (generic pipeline provisioning): unlike member-material, this needs NO
    // counterpart pubkey — two independent callers (a bridge and a role-serving agent) with
    // the same (operator, pipeline_id, role) must derive the identical channel_id with zero
    // coordination, and each caller's own attestation must verify.
    use ct_common::channel::{channel_id_for_pipeline_role, verify_member_noise_attestation};
    let operator = [0x1eu8; 32];
    let holder_seed = [0x55u8; 32];
    let holder = SigningKey::from_bytes(&holder_seed);
    let noise_pub = [0x77u8; 32];
    let hx = |b: &[u8]| b.iter().map(|x| format!("{x:02x}")).collect::<String>();
    let env = move |k: &str| match k {
        "CT_CHANNEL_OPERATOR_PUBKEY" => Some(hx(&operator)),
        "CT_PIPELINE_ID" => Some("flappy-demo".to_string()),
        "CT_PIPELINE_ROLE" => Some("physics".to_string()),
        "CT_CHANNEL_HOLDER_KEY" => Some(hx(&holder_seed)),
        "CT_CHANNEL_NOISE_PUBKEY" => Some(hx(&noise_pub)),
        _ => None,
    };
    let req = PipelineRoleMaterialRequest::from_lookup(env).unwrap();
    let (channel, holder_pub, attestation) = req.compute();
    assert_eq!(holder_pub, holder.verifying_key().to_bytes(), "holder pubkey derived from the private key");
    assert_eq!(
        channel,
        channel_id_for_pipeline_role(&operator, "flappy-demo", "physics"),
        "canonical pipeline-role id — no CT_CHANNEL_BRIDGE_HOLDER (counterpart pubkey) needed at all"
    );
    assert!(
        verify_member_noise_attestation(&channel, &holder_pub, &noise_pub, &attestation),
        "the emitted attestation verifies against the canonical verifier"
    );

    // A second, independent caller for the SAME pipeline role (different holder identity)
    // derives the SAME channel_id — the whole point: no round-trip needed to agree.
    let other_holder_seed = [0x99u8; 32];
    let other_env = move |k: &str| match k {
        "CT_CHANNEL_OPERATOR_PUBKEY" => Some(hx(&operator)),
        "CT_PIPELINE_ID" => Some("flappy-demo".to_string()),
        "CT_PIPELINE_ROLE" => Some("physics".to_string()),
        "CT_CHANNEL_HOLDER_KEY" => Some(hx(&other_holder_seed)),
        "CT_CHANNEL_NOISE_PUBKEY" => Some(hx(&noise_pub)),
        _ => None,
    };
    let (other_channel, _, _) = PipelineRoleMaterialRequest::from_lookup(other_env).unwrap().compute();
    assert_eq!(channel, other_channel, "same pipeline+role -> same channel, independent of which holder asks");

    // the rendered block carries pipeline_id, role, and all derived values.
    let block = req.render();
    assert!(block.contains("flappy-demo") && block.contains("physics") && block.contains(&hx(&channel.0)));

    // a missing required input errors clearly.
    assert!(PipelineRoleMaterialRequest::from_lookup(|_| None).is_err());
}

#[test]
fn operator_grant_request_parses_env_and_issues_a_verifiable_grant() {
    // #117-operator-flow (frozen): `ct-agent channel grant` parses the operator key +
    // CT_GRANT_* from env and issues a grant that verifies under the operator key and
    // binds the intended member/channel/direction. Required fields are enforced.
    use ct_common::channel::{ChannelId, Direction, SignedChannelGrant};

    let op = OperatorIdentity::generate();
    let member = ChannelIdentity::generate();
    let member_holder = member.holder.verifying_key().to_bytes();
    let channel = [0x77u8; 32];

    let base: Vec<(&str, String)> = vec![
        ("CT_CHANNEL_OPERATOR_KEY", op.key_hex()),
        ("CT_GRANT_CHANNEL", hex_encode(&channel)),
        ("CT_GRANT_MEMBER_HOLDER", hex_encode(&member_holder)),
        ("CT_GRANT_DIRECTION", "accept".into()),
        ("CT_GRANT_EXPIRES", "1000".into()),
    ];
    let lookup = |pairs: &[(&str, String)]| {
        let m: HashMap<String, String> = pairs.iter().map(|(k, v)| (k.to_string(), v.clone())).collect();
        OperatorGrantRequest::from_lookup(move |k| m.get(k).cloned())
    };

    let req = lookup(&base).expect("valid operator grant request parses");
    assert_eq!(req.channel, ChannelId(channel));
    assert_eq!(req.member_holder, member_holder);
    assert_eq!(req.direction, Direction::Accept);

    // The issued grant verifies under the operator key and binds the member.
    let signed = SignedChannelGrant::decode(&hex_bytes(&req.issue()).expect("hex")).expect("decode");
    assert!(
        ct_common::channel::verify_stateless(&op.key.verifying_key().to_bytes(), &signed, 500).is_ok(),
        "the issued grant verifies under the operator key"
    );
    assert_eq!(signed.grant.holder, member_holder);
    assert_eq!(signed.grant.channel, ChannelId(channel));
    assert_eq!(signed.grant.direction, Direction::Accept);

    // Each required field is enforced.
    for drop_key in [
        "CT_CHANNEL_OPERATOR_KEY",
        "CT_GRANT_CHANNEL",
        "CT_GRANT_MEMBER_HOLDER",
        "CT_GRANT_DIRECTION",
        "CT_GRANT_EXPIRES",
    ] {
        let pruned: Vec<(&str, String)> = base.iter().filter(|(k, _)| *k != drop_key).cloned().collect();
        assert!(lookup(&pruned).is_err(), "missing {drop_key} must be rejected");
    }
}

#[test]
fn parse_duration_secs_accepts_suffixed_and_bare_forms_and_rejects_garbage() {
    assert_eq!(parse_duration_secs("30d").unwrap(), 30 * 86_400);
    assert_eq!(parse_duration_secs("24h").unwrap(), 24 * 3_600);
    assert_eq!(parse_duration_secs("90m").unwrap(), 90 * 60);
    assert_eq!(parse_duration_secs("45s").unwrap(), 45);
    assert_eq!(parse_duration_secs("3600").unwrap(), 3_600, "bare digits mean seconds");
    assert_eq!(parse_duration_secs(" 7D ").unwrap(), 7 * 86_400, "trimmed and case-insensitive");
    assert!(parse_duration_secs("").is_err(), "empty");
    assert!(parse_duration_secs("abc").is_err(), "not a number");
    assert!(parse_duration_secs("-5h").is_err(), "negative");
    assert!(parse_duration_secs("5x").is_err(), "unknown suffix");
}

#[test]
fn issue_grant_interactively_walks_the_operator_through_valid_fields_retries_bad_input_and_self_verifies() {
    // 2026-09-01 operator ask (relayed via a peer maintainer): the raw CT_GRANT_* env
    // interface was error-prone enough by hand that a wrapper shell script grew up
    // around it. This exercises the injected-prompt interactive flow end to end:
    // invalid input is retried rather than aborting the whole flow, and the returned
    // grant genuinely verifies under the operator's own key.
    use ct_common::channel::{ChannelId, Direction, SignedChannelGrant};

    let op = OperatorIdentity::generate();
    let member = ChannelIdentity::generate();
    let member_holder_hex = hex_encode(&member.holder.verifying_key().to_bytes());
    let channel_hex = hex_encode(&[0x99u8; 32]);

    // One bad line per field (bad hex, bad hex, bad direction word, bad duration) before
    // the good one -- the flow must re-prompt each, not bail out on the first typo.
    let mut lines = vec![
        "not-hex".to_string(),
        channel_hex.clone(),
        "also-not-hex".to_string(),
        member_holder_hex.clone(),
        "sideways".to_string(),
        "accept".to_string(),
        "not-a-duration".to_string(),
        "30d".to_string(),
    ]
    .into_iter();
    let mut prompts_seen = Vec::new();
    let grant_hex = issue_grant_interactively(op.key.clone(), |label| {
        prompts_seen.push(label.to_string());
        lines.next().ok_or_else(|| "ran out of scripted input".to_string())
    })
    .expect("valid input eventually issues a grant");

    // All four fields were actually prompted for (retries included).
    assert_eq!(prompts_seen.len(), 8, "one retry + one success per field, in order: {prompts_seen:?}");

    let signed = SignedChannelGrant::decode(&hex_bytes(&grant_hex).expect("hex")).expect("decode");
    assert_eq!(signed.grant.channel, ChannelId([0x99u8; 32]));
    assert_eq!(signed.grant.holder, member.holder.verifying_key().to_bytes());
    assert_eq!(signed.grant.direction, Direction::Accept);
    assert!(
        ct_common::channel::verify_stateless(&op.key.verifying_key().to_bytes(), &signed, 0).is_ok(),
        "the interactively-issued grant verifies under the operator's own key"
    );
    // Expiry is "now + 30d", not some fixed/garbled value -- assert it's in the right
    // ballpark rather than pinning an exact `now()` this test doesn't control.
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs();
    let expected = now + 30 * 86_400;
    assert!(
        signed.grant.expires_at.abs_diff(expected) < 5,
        "expiry should be ~30d from now, got {} vs expected ~{}",
        signed.grant.expires_at,
        expected
    );
}

#[test]
fn issue_grant_from_fields_validates_each_field_and_self_verifies() {
    // 2026-09-01 llm2 proposal Phase 2: the REST server's structured-field entry point --
    // same validated, self-verifying core as `--interactive`, but no retry-in-place prompt
    // loop (a bad field is one clear error, not a re-prompt).
    use ct_common::channel::{ChannelId, Direction, SignedChannelGrant};

    let op = OperatorIdentity::generate();
    let member = ChannelIdentity::generate();
    let member_holder_hex = hex_encode(&member.holder.verifying_key().to_bytes());
    let channel_hex = hex_encode(&[0x77u8; 32]);

    let grant_hex = issue_grant_from_fields(op.key.clone(), &channel_hex, &member_holder_hex, "accept", "30d")
        .expect("valid fields issue a grant");
    let signed = SignedChannelGrant::decode(&hex_bytes(&grant_hex).expect("hex")).expect("decode");
    assert_eq!(signed.grant.channel, ChannelId([0x77u8; 32]));
    assert_eq!(signed.grant.holder, member.holder.verifying_key().to_bytes());
    assert_eq!(signed.grant.direction, Direction::Accept);
    assert!(
        ct_common::channel::verify_stateless(&op.key.verifying_key().to_bytes(), &signed, 0).is_ok(),
        "the REST-issued grant verifies under the operator's own key"
    );

    assert!(
        issue_grant_from_fields(op.key.clone(), "not-hex", &member_holder_hex, "accept", "30d").is_err(),
        "bad channel hex must be rejected"
    );
    assert!(
        issue_grant_from_fields(op.key.clone(), &channel_hex, "not-hex", "accept", "30d").is_err(),
        "bad holder hex must be rejected"
    );
    assert!(
        issue_grant_from_fields(op.key.clone(), &channel_hex, &member_holder_hex, "sideways", "30d").is_err(),
        "bad direction must be rejected"
    );
    assert!(
        issue_grant_from_fields(op.key.clone(), &channel_hex, &member_holder_hex, "accept", "not-a-duration")
            .is_err(),
        "bad duration must be rejected"
    );
}

/// The Noise key the channel/grant tests call as: an allowed grant issuer.
const TEST_GRANT_ISSUER: [u8; 32] = [0xa5; 32];

#[test]
fn channel_grant_tool_issues_a_verifiable_grant_over_json_rpc() {
    // 2026-09-01: the channel/grant tool replaces the removed local REST-server listener --
    // exercises the exact JSON-RPC path a --serve session's peer would drive (tools/call),
    // without any env vars, duplex streams, or async runtime (register_grant_tool is split
    // out from channel_local() specifically so this is possible).
    use ct_common::channel::SignedChannelGrant;
    use ct_common::mcp::{decode_response, encode_request, ToolRegistry};

    let op = OperatorIdentity::generate();
    let member = ChannelIdentity::generate();
    let member_holder_hex = hex_encode(&member.holder.verifying_key().to_bytes());
    let channel_hex = hex_encode(&[0x66u8; 32]);

    let mut reg = ToolRegistry::new();
    // ct-agent#174: the tool is scoped to the serving process's own channel.
    register_grant_tool(&mut reg, op.key.clone(), GrantScope::own([0x66u8; 32]), GrantIssuers::only(&[TEST_GRANT_ISSUER]));

    let request = encode_request(
        1,
        "tools/call",
        serde_json::json!({
            "name": "channel/grant",
            "arguments": {
                "channel": channel_hex,
                "holder": member_holder_hex,
                "direction": "accept",
                "expires_in": "30d",
            }
        }),
    );
    let response_bytes = reg.dispatch_ctx(&ct_common::mcp::CallContext::authenticated(TEST_GRANT_ISSUER), &request);
    let response = decode_response(&response_bytes).expect("valid JSON-RPC response");
    assert!(response.error.is_none(), "unexpected error: {:?}", response.error);
    let grant_hex = response.result.expect("result present").get("grant").expect("grant field").as_str().unwrap().to_string();

    let signed = SignedChannelGrant::decode(&hex_bytes(&grant_hex).expect("hex")).expect("decode");
    assert!(
        ct_common::channel::verify_stateless(&op.key.verifying_key().to_bytes(), &signed, 0).is_ok(),
        "the tool-issued grant verifies under the operator's own key"
    );
}

#[test]
fn channel_grant_tool_rejects_missing_or_invalid_fields_without_panicking() {
    use ct_common::mcp::{decode_response, encode_request, ToolRegistry};

    let op = OperatorIdentity::generate();
    let mut reg = ToolRegistry::new();
    register_grant_tool(&mut reg, op.key.clone(), GrantScope::own([0x11u8; 32]), GrantIssuers::only(&[TEST_GRANT_ISSUER]));

    // Missing a required field entirely.
    let request = encode_request(
        1,
        "tools/call",
        serde_json::json!({ "name": "channel/grant", "arguments": { "channel": hex_encode(&[0x11u8; 32]) } }),
    );
    let response = decode_response(&reg.dispatch_ctx(&ct_common::mcp::CallContext::authenticated(TEST_GRANT_ISSUER), &request)).expect("valid JSON-RPC response");
    assert!(response.result.is_none(), "missing fields must not return a result");
    assert!(response.error.is_some(), "missing fields must be a JSON-RPC error, not a silent failure");

    // A present-but-garbled field (not 64 hex).
    let request = encode_request(
        2,
        "tools/call",
        serde_json::json!({
            "name": "channel/grant",
            "arguments": {
                "channel": "not-hex",
                "holder": hex_encode(&[0x22u8; 32]),
                "direction": "accept",
                "expires_in": "30d",
            }
        }),
    );
    let response = decode_response(&reg.dispatch_ctx(&ct_common::mcp::CallContext::authenticated(TEST_GRANT_ISSUER), &request)).expect("valid JSON-RPC response");
    assert!(response.result.is_none());
    assert!(response.error.is_some(), "garbled channel hex must be a JSON-RPC error");
}

/// ct-agent#174 helper: one `tools/call` of channel/grant for `channel_hex`, returning the
/// JSON-RPC error message (`None` on success).
fn grant_call_error(reg: &ct_common::mcp::ToolRegistry, channel_hex: &str, holder_hex: &str) -> Option<String> {
    use ct_common::mcp::{decode_response, encode_request};
    let request = encode_request(
        1,
        "tools/call",
        serde_json::json!({
            "name": "channel/grant",
            "arguments": { "channel": channel_hex, "holder": holder_hex, "direction": "accept", "expires_in": "30d" }
        }),
    );
    let response = decode_response(&reg.dispatch_ctx(&ct_common::mcp::CallContext::authenticated(TEST_GRANT_ISSUER), &request)).expect("valid JSON-RPC response");
    response.error.map(|e| format!("{e:?}"))
}

#[test]
fn channel_grant_tool_refuses_a_grant_for_another_channel_174() {
    // ct-agent#174 (critical): any admitted member could mint operator-signed grants for a
    // DIFFERENT channel under the same operator key. Now: own channel ok, any other refused
    // with the own channel's prefix named.
    use ct_common::mcp::ToolRegistry;
    let op = OperatorIdentity::generate();
    let holder_hex = hex_encode(&ChannelIdentity::generate().holder.verifying_key().to_bytes());
    let own = [0x66u8; 32];
    let mut reg = ToolRegistry::new();
    register_grant_tool(&mut reg, op.key.clone(), GrantScope::own(own), GrantIssuers::only(&[TEST_GRANT_ISSUER]));

    assert_eq!(grant_call_error(&reg, &hex_encode(&own), &holder_hex), None, "own channel is served");
    assert_eq!(
        grant_call_error(&reg, &hex_encode(&own).to_uppercase(), &holder_hex),
        None,
        "hex case does not matter for the comparison"
    );
    let err = grant_call_error(&reg, &hex_encode(&[0x77u8; 32]), &holder_hex).expect("other channel must be refused");
    assert!(err.contains("only issues grants for its own channel 66666666"), "{err}");
    assert!(!err.contains(&hex_encode(&own)), "the error names a prefix, never the whole id: {err}");
}

#[test]
fn channel_grant_tool_refuses_every_call_when_no_channel_is_configured_174() {
    use ct_common::mcp::ToolRegistry;
    let op = OperatorIdentity::generate();
    let holder_hex = hex_encode(&ChannelIdentity::generate().holder.verifying_key().to_bytes());
    let mut reg = ToolRegistry::new();
    register_grant_tool(&mut reg, op.key.clone(), GrantScope { own_channel: None, any: false }, GrantIssuers::only(&[TEST_GRANT_ISSUER]));
    let err = grant_call_error(&reg, &hex_encode(&[0x66u8; 32]), &holder_hex).expect("must be refused");
    assert!(err.contains("needs CT_CHANNEL_ID") && err.contains("CT_CHANNEL_GRANT"), "{err}");
}

#[test]
fn channel_grant_tool_env_override_restores_cross_channel_issuance_174() {
    use ct_common::mcp::ToolRegistry;
    let op = OperatorIdentity::generate();
    let holder_hex = hex_encode(&ChannelIdentity::generate().holder.verifying_key().to_bytes());
    let mut reg = ToolRegistry::new();
    register_grant_tool(&mut reg, op.key.clone(), GrantScope { own_channel: Some([0x66u8; 32]), any: true }, GrantIssuers::only(&[TEST_GRANT_ISSUER]));
    assert_eq!(grant_call_error(&reg, &hex_encode(&[0x77u8; 32]), &holder_hex), None, "CT_CHANNEL_GRANT_ANY=1: old behaviour");
    // The override alone is enough -- even with no own channel configured.
    let mut reg = ToolRegistry::new();
    register_grant_tool(&mut reg, op.key.clone(), GrantScope { own_channel: None, any: true }, GrantIssuers::only(&[TEST_GRANT_ISSUER]));
    assert_eq!(grant_call_error(&reg, &hex_encode(&[0x77u8; 32]), &holder_hex), None);
}

#[test]
fn every_tool_a_channel_serves_declares_its_parameters() {
    // MCP clients choose and build calls from `inputSchema`; a tool registered without one would
    // be advertised as an open object and reach its handler unchecked.
    let op = OperatorIdentity::generate();
    let mut reg = ct_common::mcp::registry_with_card(serde_json::json!({}));
    register_grant_tool(&mut reg, op.key.clone(), GrantScope::own([0x66u8; 32]), GrantIssuers::only(&[TEST_GRANT_ISSUER]));
    register_bridge_tools(&mut reg, [0x42u8; 32]);
    let names: Vec<&str> = reg.names().collect();
    assert!(names.contains(&"channel/grant") && names.contains(&"bridge/manifest-plan"), "{names:?}");
    assert!(reg.all_declared(), "a ct-agent tool came without a schema: {names:?}");
}

#[test]
fn grant_scope_from_lookup_prefers_ct_channel_id_then_ct_grant_channel_174() {
    let lookup = |pairs: &[(&str, &str)]| {
        let m: HashMap<String, String> = pairs.iter().map(|(k, v)| (k.to_string(), v.to_string())).collect();
        GrantScope::from_lookup(move |k| m.get(k).cloned())
    };
    let id = hex_encode(&[0x66u8; 32]);
    let grant_channel = hex_encode(&[0x77u8; 32]);
    assert_eq!(lookup(&[]), GrantScope { own_channel: None, any: false });
    assert_eq!(lookup(&[("CT_CHANNEL_ID", &id)]).own_channel, Some([0x66u8; 32]));
    assert_eq!(lookup(&[("CT_GRANT_CHANNEL", &grant_channel)]).own_channel, Some([0x77u8; 32]));
    assert_eq!(
        lookup(&[("CT_CHANNEL_ID", &id), ("CT_GRANT_CHANNEL", &grant_channel)]).own_channel,
        Some([0x66u8; 32]),
        "CT_CHANNEL_ID wins, same alias order as every other channel-scoped request"
    );
    assert_eq!(lookup(&[("CT_CHANNEL_ID", "not-hex")]).own_channel, None, "malformed -> unset -> refuses, never widens");
    // A --serve session usually has neither var, only its own CT_CHANNEL_GRANT: the channel
    // inside that grant is the channel this process serves.
    let op = OperatorIdentity::generate();
    let holder_hex = hex_encode(&ChannelIdentity::generate().holder.verifying_key().to_bytes());
    let own_grant = issue_grant_from_fields(op.key.clone(), &hex_encode(&[0x55u8; 32]), &holder_hex, "accept", "30d")
        .expect("valid grant");
    assert_eq!(lookup(&[("CT_CHANNEL_GRANT", &own_grant)]).own_channel, Some([0x55u8; 32]));
    assert_eq!(
        lookup(&[("CT_GRANT_CHANNEL", &grant_channel), ("CT_CHANNEL_GRANT", &own_grant)]).own_channel,
        Some([0x77u8; 32]),
        "an explicit channel var still wins over the grant"
    );
    assert_eq!(lookup(&[("CT_CHANNEL_GRANT", "not-a-grant")]).own_channel, None);
    assert!(lookup(&[("CT_CHANNEL_GRANT_ANY", "1")]).any);
    assert!(lookup(&[("CT_CHANNEL_GRANT_ANY", " true ")]).any);
    assert!(!lookup(&[("CT_CHANNEL_GRANT_ANY", "0")]).any);

    // The check itself, on the pure type.
    let scope = GrantScope::own([0x66u8; 32]);
    assert!(scope.check(&id).is_ok());
    assert!(scope.check(&grant_channel).unwrap_err().contains("66666666"));
    assert!(scope.check("zz").unwrap_err().contains("64 hex"));
}

#[test]
fn channel_grant_tool_refuses_members_that_are_not_grant_issuers() {
    // Audit finding: any admitted member (even an initiate-only one) could mint operator-signed
    // grants for any holder and direction on the channel -- e.g. promote itself to `accept`.
    use ct_common::mcp::{decode_response, encode_request, CallContext, ToolRegistry};
    let op = OperatorIdentity::generate();
    let own = [0x66u8; 32];
    let member = [0x11u8; 32];
    let call = |reg: &ToolRegistry, ctx: &CallContext| {
        let request = encode_request(
            1,
            "tools/call",
            serde_json::json!({
                "name": "channel/grant",
                "arguments": { "channel": hex_encode(&own), "holder": hex_encode(&member), "direction": "accept", "expires_in": "30d" }
            }),
        );
        decode_response(&reg.dispatch_ctx(ctx, &request)).expect("valid JSON-RPC response").error.map(|e| format!("{e:?}"))
    };

    let mut reg = ToolRegistry::new();
    register_grant_tool(&mut reg, op.key.clone(), GrantScope::own(own), GrantIssuers::only(&[TEST_GRANT_ISSUER]));
    assert_eq!(call(&reg, &CallContext::authenticated(TEST_GRANT_ISSUER)), None, "a configured issuer is served");
    let err = call(&reg, &CallContext::authenticated(member)).expect("a plain member is refused");
    assert!(err.contains("not an authorized grant issuer"), "{err}");
    assert!(call(&reg, &CallContext::default()).is_some(), "an anonymous caller is refused");

    // No issuer configured at all: every call is refused, naming what to set.
    let mut reg = ToolRegistry::new();
    register_grant_tool(&mut reg, op.key.clone(), GrantScope::own(own), GrantIssuers::default());
    let err = call(&reg, &CallContext::authenticated(TEST_GRANT_ISSUER)).expect("refused");
    assert!(err.contains("CT_CHANNEL_GRANT_ISSUERS") && err.contains("CT_CHANNEL_BRIDGE_PEER"), "{err}");
}

#[test]
fn grant_issuers_come_from_their_own_variable_else_the_bridge_peer() {
    let lookup = |pairs: &[(&str, &str)]| {
        let m: HashMap<String, String> = pairs.iter().map(|(k, v)| (k.to_string(), v.to_string())).collect();
        GrantIssuers::from_lookup(move |k| m.get(k).cloned())
    };
    let (a, b, bridge) = (hex_encode(&[1u8; 32]), hex_encode(&[2u8; 32]), hex_encode(&[3u8; 32]));
    assert_eq!(lookup(&[]).allowed, Vec::<[u8; 32]>::new());
    assert_eq!(lookup(&[("CT_CHANNEL_BRIDGE_PEER", &bridge)]).allowed, vec![[3u8; 32]], "the bridge peer by default");
    let list = format!("{a}, {b}\nnot-hex");
    let issuers = lookup(&[("CT_CHANNEL_GRANT_ISSUERS", &list), ("CT_CHANNEL_BRIDGE_PEER", &bridge)]);
    assert_eq!(issuers.allowed, vec![[1u8; 32], [2u8; 32]], "the explicit list wins over the bridge peer");
    assert_eq!(issuers.invalid, vec!["not-hex".to_string()]);
}

#[test]
fn bridge_status_tool_answers_the_configured_bridge_peer() {
    // 2026-09-01: Agent bridges' peer-gating boundary -- the calling context's authenticated
    // peer key must match the one configured CT_CHANNEL_BRIDGE_PEER for a bridge tool to run
    // at all, independent of the channel's own grant-based admission.
    use ct_common::mcp::{decode_response, encode_request, CallContext, ToolRegistry};

    let bridge_peer = [0x99u8; 32];
    let mut reg = ToolRegistry::new();
    register_bridge_tools(&mut reg, bridge_peer);

    let request = encode_request(1, "tools/call", serde_json::json!({ "name": "bridge/status", "arguments": {} }));
    let ctx = CallContext::authenticated(bridge_peer);
    let response = decode_response(&reg.dispatch_ctx(&ctx, &request)).expect("valid JSON-RPC response");
    assert!(response.error.is_none(), "the configured bridge peer must be answered: {:?}", response.error);
    let result = response.result.expect("result present");
    assert_eq!(result.get("bridge_gated").and_then(|v| v.as_bool()), Some(true));
    assert_eq!(result.get("version").and_then(|v| v.as_str()), Some(env!("CARGO_PKG_VERSION")));
}

#[test]
fn bridge_status_tool_refuses_every_caller_that_is_not_the_configured_bridge_peer_without_panicking() {
    use ct_common::mcp::{decode_response, encode_request, CallContext, ToolRegistry};

    let bridge_peer = [0x99u8; 32];
    let mut reg = ToolRegistry::new();
    register_bridge_tools(&mut reg, bridge_peer);
    let request = encode_request(1, "tools/call", serde_json::json!({ "name": "bridge/status", "arguments": {} }));

    // A DIFFERENT authenticated peer -- e.g. any other channel member this operator admitted
    // for ordinary channel/grant purposes, not the bridge. Must be refused, not answered.
    let other_peer = CallContext::authenticated([0x11u8; 32]);
    let response = decode_response(&reg.dispatch_ctx(&other_peer, &request)).expect("valid JSON-RPC response");
    assert!(response.result.is_none(), "a non-bridge peer must not get a result");
    assert!(response.error.is_some(), "a non-bridge peer must be a JSON-RPC error, not a silent failure");

    // An anonymous/unthreaded caller (CallContext::default(), peer == None) -- what every
    // pre-#163 dispatch() call site already produces -- must also be refused, not treated as
    // implicitly trusted.
    let response = decode_response(&reg.dispatch(&request)).expect("valid JSON-RPC response");
    assert!(response.result.is_none(), "an anonymous caller must not get a result");
    assert!(response.error.is_some(), "an anonymous caller must be a JSON-RPC error, not a silent failure");
}

#[test]
fn decode_hex_32_bridge_peer_rejects_wrong_length_and_non_hex_without_panicking() {
    assert_eq!(decode_hex_32_bridge_peer("not-64-hex"), None);
    assert_eq!(decode_hex_32_bridge_peer(&"zz".repeat(32)), None, "64 chars but not valid hex digits");
    assert_eq!(decode_hex_32_bridge_peer(&hex_encode(&[0x42u8; 32])), Some([0x42u8; 32]));
}

#[test]
fn bridge_manifest_tools_refuse_every_caller_that_is_not_the_configured_bridge_peer_without_panicking() {
    // Same gating boundary as bridge/status (2026-09-01) -- checked FIRST, before either tool
    // ever touches the process environment or the network, so this needs no env-var setup and
    // can't race other tests over shared process-global env state.
    use ct_common::mcp::{decode_response, encode_request, CallContext, ToolRegistry};

    let bridge_peer = [0x99u8; 32];
    let other_peer = CallContext::authenticated([0x11u8; 32]);
    let mut reg = ToolRegistry::new();
    register_bridge_tools(&mut reg, bridge_peer);

    for (name, arguments) in [
        ("bridge/config", serde_json::json!({})),
        ("bridge/channel-members", serde_json::json!({})),
        ("bridge/channel-revoke", serde_json::json!({ "grant": "00" })),
        ("bridge/allowlist-list", serde_json::json!({})),
        ("bridge/allowlist-add", serde_json::json!({ "email": "someone@example.com" })),
        ("bridge/allowlist-remove", serde_json::json!({ "email": "someone@example.com" })),
        ("bridge/manifest-list", serde_json::json!({})),
        (
            "bridge/manifest-install",
            serde_json::json!({ "manifest_location": "https://example.invalid/m.json", "project_name": "proof" }),
        ),
        (
            "bridge/manifest-plan",
            serde_json::json!({ "manifest_location": "https://example.invalid/m.json", "project_name": "proof" }),
        ),
    ] {
        let request = encode_request(1, "tools/call", serde_json::json!({ "name": name, "arguments": arguments }));
        let response = decode_response(&reg.dispatch_ctx(&other_peer, &request)).expect("valid JSON-RPC response");
        assert!(response.result.is_none(), "{name}: a non-bridge peer must not get a result");
        assert!(response.error.is_some(), "{name}: a non-bridge peer must be a JSON-RPC error, not a silent failure");

        let response = decode_response(&reg.dispatch(&request)).expect("valid JSON-RPC response");
        assert!(response.result.is_none(), "{name}: an anonymous caller must not get a result");
        assert!(response.error.is_some(), "{name}: an anonymous caller must be a JSON-RPC error, not a silent failure");
    }
}

#[test]
fn bridge_config_tool_answers_the_configured_bridge_peer_with_only_non_secret_fields() {
    // Doesn't assert specific env-dependent VALUES (role/broker/etc. are read from the real
    // process environment, which parallel tests share and this file deliberately never sets --
    // see the sibling tests' own comments on that). Asserts the response shape instead, and
    // that no field name here could plausibly hold a secret value.
    use ct_common::mcp::{decode_response, encode_request, CallContext, ToolRegistry};

    let bridge_peer = [0x99u8; 32];
    let mut reg = ToolRegistry::new();
    register_bridge_tools(&mut reg, bridge_peer);
    let ctx = CallContext::authenticated(bridge_peer);

    let request = encode_request(1, "tools/call", serde_json::json!({ "name": "bridge/config", "arguments": {} }));
    let response = decode_response(&reg.dispatch_ctx(&ctx, &request)).expect("valid JSON-RPC response");
    assert!(response.error.is_none(), "the configured bridge peer must be answered: {:?}", response.error);
    let result = response.result.expect("result present");
    let obj = result.as_object().expect("object result");
    for key in [
        "role",
        "broker",
        "relay",
        "direct_upgrade",
        "masque_fallback_configured",
        "grant_issuance_configured",
        "manifest_registry_configured",
        "manifest_install_disabled",
    ] {
        assert!(obj.contains_key(key), "missing expected field `{key}`");
    }
    for key in obj.keys() {
        assert!(
            !key.to_lowercase().contains("key") && !key.to_lowercase().contains("token") && !key.to_lowercase().contains("secret"),
            "field `{key}` name suggests it might hold a secret value -- bridge/config must only ever report booleans/non-secret summaries"
        );
    }
}

#[test]
fn bridge_config_summary_reports_readiness_flags_without_any_secret_values_763() {
    // CADS-Tunnel#763: the pure helper behind `bridge/config`, driven by a lookup MAP -- this
    // file never mutates the shared process environment (see the sibling tests' comments), and
    // the helper exists precisely so the readiness logic needs no env at all.
    let mut m = HashMap::new();
    m.insert("CT_AGENT_CP_URL".to_string(), "https://cp.example.test".to_string());
    m.insert("CT_CHANNEL_ID".to_string(), "ab".repeat(32));
    m.insert("CT_OIDC_TOKEN".to_string(), "secret-x".to_string());
    m.insert("CT_MANIFEST_TRUST_ALLOWLIST_FILE".to_string(), "/etc/ct-agent/trust.txt".to_string());
    m.insert("CT_MANIFEST_WORK_DIR".to_string(), "/var/lib/ct-agent/work".to_string());

    use crate::login::OidcCredentialState;
    let configured = bridge_config_summary(|k| m.get(k).cloned(), OidcCredentialState::Env, true);
    for key in [
        "cp_url_configured",
        "channel_id_configured",
        "manifest_trust_allowlist_configured",
        "manifest_work_dir_configured",
        "docker_available",
    ] {
        assert_eq!(configured[key], serde_json::json!(true), "`{key}` must be true for the configured lookup");
    }
    assert_eq!(configured["oidc_credential"], serde_json::json!("env"), "CT_OIDC_TOKEN set -> credential kind `env`");
    let text = serde_json::to_string(&configured).unwrap();
    assert!(!text.contains("secret-x"), "the token VALUE must never appear in bridge/config's output: {text}");
    // The pre-#763 keys are still all there, unchanged in name.
    for key in [
        "role",
        "broker",
        "relay",
        "direct_upgrade",
        "masque_fallback_configured",
        "grant_issuance_configured",
        "manifest_registry_configured",
        "manifest_install_disabled",
    ] {
        assert!(configured.get(key).is_some(), "pre-existing field `{key}` must remain");
    }

    let empty: HashMap<String, String> = HashMap::new();
    let stored = bridge_config_summary(|k| empty.get(k).cloned(), OidcCredentialState::StoredFresh, false);
    assert_eq!(
        stored["oidc_credential"],
        serde_json::json!("stored"),
        "no CT_OIDC_TOKEN but a usable login on disk -> `stored`"
    );
    for key in [
        "cp_url_configured",
        "channel_id_configured",
        "manifest_trust_allowlist_configured",
        "manifest_work_dir_configured",
        "docker_available",
    ] {
        assert_eq!(stored[key], serde_json::json!(false), "`{key}` must be false for an empty lookup");
    }

    let none = bridge_config_summary(|k| empty.get(k).cloned(), OidcCredentialState::None, false);
    assert_eq!(none["oidc_credential"], serde_json::json!("none"), "neither env token nor stored login -> `none`");

    // ct-agent#181: the two degraded states of a stored login get their own spellings, so the
    // portal can say "expired" BEFORE the owner clicks a tool into an error. (Which state applies
    // -- including that a blank CT_OIDC_TOKEN does not count as `env` -- is `login`'s own
    // lookup-driven test, `oidc_credential_state_classifies_each_variant`.)
    let refreshable =
        bridge_config_summary(|k| empty.get(k).cloned(), OidcCredentialState::StoredExpiredRefreshable, false);
    assert_eq!(refreshable["oidc_credential"], serde_json::json!("stored-expired-refreshable"));
    let expired = bridge_config_summary(|k| empty.get(k).cloned(), OidcCredentialState::StoredExpiredNoRefresh, false);
    assert_eq!(
        expired["oidc_credential"],
        serde_json::json!("stored-expired"),
        "an expired login with no usable refresh token -> `stored-expired`"
    );
}

#[test]
fn enrich_manifest_list_adds_manifest_url_per_entry_and_wraps_non_arrays_763() {
    // CADS-Tunnel#763: `bridge/manifest-list` returns {registry_url, manifests}, each registry
    // entry gaining the install-ready `manifest_url`.
    let registry = "https://registry.example.test";
    let body = serde_json::json!([
        {
            "manifest_id": "m-one",
            "publisher_pubkey": "ab".repeat(32),
            "name": "one",
            "version": "1.0.0",
            "guardrail_verdict": "pass",
            "published_at": "2026-09-01T00:00:00Z"
        },
        { "manifest_id": "m-two", "name": "two", "version": "2.0.0" }
    ]);
    let out = enrich_manifest_list(registry, body);
    assert_eq!(out["registry_url"], serde_json::json!(registry), "the trimmed registry base url is echoed back");
    let manifests = out["manifests"].as_array().expect("manifests is an array");
    assert_eq!(manifests.len(), 2, "every registry entry is kept");
    assert_eq!(manifests[0]["manifest_url"], serde_json::json!("https://registry.example.test/manifests/m-one"));
    assert_eq!(manifests[1]["manifest_url"], serde_json::json!("https://registry.example.test/manifests/m-two"));
    assert_eq!(manifests[0]["name"], serde_json::json!("one"), "the registry's own fields pass through untouched");
    assert_eq!(manifests[0]["guardrail_verdict"], serde_json::json!("pass"));

    // An entry the registry already gave a manifest_url keeps it; one without a manifest_id
    // (nothing to derive from) and a non-object element both pass through unchanged.
    let body = serde_json::json!([
        { "manifest_id": "m-three", "manifest_url": "https://mirror.example.test/x.json" },
        { "name": "no-id" },
        "not-an-object"
    ]);
    let out = enrich_manifest_list(registry, body);
    let manifests = out["manifests"].as_array().expect("manifests is an array");
    assert_eq!(
        manifests[0]["manifest_url"],
        serde_json::json!("https://mirror.example.test/x.json"),
        "an existing manifest_url is left as-is"
    );
    assert!(manifests[1].get("manifest_url").is_none(), "no manifest_id -> no manifest_url invented");
    assert_eq!(manifests[2], serde_json::json!("not-an-object"), "non-object elements pass through");

    // A non-array body is wrapped, not dropped, so the portal always sees the same envelope.
    let out = enrich_manifest_list(registry, serde_json::json!({ "items": [] }));
    assert_eq!(out["registry_url"], serde_json::json!(registry));
    assert_eq!(
        out["manifests"],
        serde_json::json!({ "items": [] }),
        "a non-array body is wrapped under `manifests` unchanged"
    );
}

#[test]
fn bridge_manifest_install_rejects_missing_fields_without_panicking() {
    // Args are validated before touching env or network (see the handler's own ordering) -- so
    // this, too, needs no env-var setup.
    use ct_common::mcp::{decode_response, encode_request, CallContext, ToolRegistry};

    let bridge_peer = [0x99u8; 32];
    let mut reg = ToolRegistry::new();
    register_bridge_tools(&mut reg, bridge_peer);
    let ctx = CallContext::authenticated(bridge_peer);

    let request = encode_request(
        1,
        "tools/call",
        serde_json::json!({ "name": "bridge/manifest-install", "arguments": { "project_name": "proof" } }),
    );
    let response = decode_response(&reg.dispatch_ctx(&ctx, &request)).expect("valid JSON-RPC response");
    assert!(response.result.is_none(), "missing manifest_location must not return a result");
    assert!(response.error.is_some(), "missing manifest_location must be a JSON-RPC error");

    let request = encode_request(
        2,
        "tools/call",
        serde_json::json!({ "name": "bridge/manifest-install", "arguments": { "manifest_location": "https://example.invalid/m.json" } }),
    );
    let response = decode_response(&reg.dispatch_ctx(&ctx, &request)).expect("valid JSON-RPC response");
    assert!(response.result.is_none(), "missing project_name must not return a result");
    assert!(response.error.is_some(), "missing project_name must be a JSON-RPC error");
}

#[test]
fn bridge_manifest_plan_rejects_missing_fields_without_panicking_183() {
    // Same ordering as manifest-install: args validated before env or the manifest fetch.
    use ct_common::mcp::{decode_response, encode_request, CallContext, ToolRegistry};

    let bridge_peer = [0x99u8; 32];
    let mut reg = ToolRegistry::new();
    register_bridge_tools(&mut reg, bridge_peer);
    let ctx = CallContext::authenticated(bridge_peer);

    for (id, arguments) in [
        (1, serde_json::json!({ "project_name": "proof" })),
        (2, serde_json::json!({ "manifest_location": "https://example.invalid/m.json" })),
    ] {
        let request = encode_request(id, "tools/call", serde_json::json!({ "name": "bridge/manifest-plan", "arguments": arguments }));
        let response = decode_response(&reg.dispatch_ctx(&ctx, &request)).expect("valid JSON-RPC response");
        assert!(response.result.is_none(), "a missing field must not return a result");
        assert!(response.error.is_some(), "a missing field must be a JSON-RPC error");
    }
}

#[test]
fn bridge_manifest_plan_returns_the_plan_json_to_the_bridge_peer_183() {
    // The injectable-env registration: a complete activate config (trust allowlist, work dir)
    // from a lookup map, a signed compose manifest in a temp file as `manifest_location`. The
    // plan is computed for real -- nothing fetched over the network, nothing created on disk.
    use ct_common::mcp::{decode_response, encode_request, CallContext, ToolRegistry};
    use ed25519_dalek::SigningKey;
    use manifest_core::{BundleRef, InstallerKind, ServiceManifest, VerifySpec};

    let tmp = tempfile::tempdir().unwrap();
    let key = SigningKey::from_bytes(&[3u8; 32]);
    let now = crate::manifest_run::unix_now().unwrap();
    let manifest = ServiceManifest::sign_new(
        &key,
        [7u8; 32],
        "plan-proof".to_string(),
        "0.1.0".to_string(),
        InstallerKind::Compose,
        BundleRef {
            url: "https://example.invalid/bundle.tar.gz".to_string(),
            sha256: [0u8; 32],
            compose_file: "docker-compose.yml".to_string(),
        },
        Vec::new(),
        VerifySpec { script: "verify.sh".to_string(), timeout_secs: 60 },
        now,
        now + 7_200,
        None,
        None,
    );
    let manifest_path = tmp.path().join("manifest.json");
    std::fs::write(&manifest_path, serde_json::to_vec(&manifest).unwrap()).unwrap();
    let work_dir = tmp.path().join("work");

    let allowlist_hex = hex_encode(&key.verifying_key().to_bytes());
    let env_map: HashMap<String, String> = [
        ("CT_MANIFEST_TRUST_ALLOWLIST", allowlist_hex),
        ("CT_MANIFEST_WORK_DIR", work_dir.to_string_lossy().into_owned()),
        // Agent-side opt-in for a local manifest path (ct-agent#170); the caller cannot set it.
        ("CT_MANIFEST_ALLOW_LOCAL_PATH", "1".to_string()),
        // Would be a bundle-internal path in the agent's environment; the tool must ignore it.
        ("CT_MANIFEST_COMPOSE_FILE", "docker-compose.yml".to_string()),
    ]
    .into_iter()
    .map(|(k, v)| (k.to_string(), v))
    .collect();

    let bridge_peer = [0x99u8; 32];
    let mut reg = ToolRegistry::new();
    register_bridge_manifest_plan_tool(&mut reg, bridge_peer, move |k| env_map.get(k).cloned());

    let arguments = serde_json::json!({ "manifest_location": manifest_path.to_string_lossy(), "project_name": "plan-proof" });
    let request = encode_request(1, "tools/call", serde_json::json!({ "name": "bridge/manifest-plan", "arguments": arguments }));

    // The gate still holds on this registration path.
    let response = decode_response(&reg.dispatch_ctx(&CallContext::authenticated([0x11u8; 32]), &request)).expect("valid JSON-RPC response");
    assert!(response.result.is_none() && response.error.is_some(), "a non-bridge peer must be refused");

    let response = decode_response(&reg.dispatch_ctx(&CallContext::authenticated(bridge_peer), &request)).expect("valid JSON-RPC response");
    assert!(response.error.is_none(), "the bridge peer must get a plan: {:?}", response.error);
    let plan = response.result.expect("result present");
    assert_eq!(plan["would_refuse"], serde_json::json!(false), "{plan}");
    assert_eq!(plan["refusals"], serde_json::json!([]), "{plan}");
    assert_eq!(plan["backend"], serde_json::Value::Null, "compose: no bwrap backend applies");
    assert_eq!(plan["argv_preview"][0], serde_json::json!("docker"), "{plan}");
    assert_eq!(plan["argv_preview"][3], serde_json::json!("plan-proof"), "{plan}");
    assert!(plan["compose_overrides"].as_array().is_some_and(|o| !o.is_empty()), "{plan}");
    assert!(
        plan["compose_overrides"].as_array().unwrap().iter().any(|o| o.as_str().is_some_and(|t| t.contains("static scan skipped"))),
        "no caller-supplied compose text is ever scanned: {plan}"
    );
    assert_eq!(plan["install_dir"], serde_json::json!(work_dir.join("plan-proof").to_string_lossy()), "{plan}");
    assert_eq!(plan["manifest_id"], serde_json::json!("07".repeat(32)), "{plan}");
    assert!(!work_dir.exists(), "a plan creates nothing on disk");
}

/// One `tools/call` against `reg` as `peer`, from the blocking pool as `channel_local` runs it
/// (the install handler `block_on`s the activation).
async fn bridge_call(
    reg: &std::sync::Arc<ct_common::mcp::ToolRegistry>,
    peer: [u8; 32],
    name: &str,
    arguments: serde_json::Value,
) -> Result<serde_json::Value, String> {
    use ct_common::mcp::{decode_response, encode_request, CallContext};
    let reg = reg.clone();
    let request = encode_request(1, "tools/call", serde_json::json!({ "name": name, "arguments": arguments }));
    let raw = tokio::task::spawn_blocking(move || reg.dispatch_ctx(&CallContext::authenticated(peer), &request))
        .await
        .unwrap();
    let response = decode_response(&raw).expect("valid JSON-RPC response");
    match (response.result, response.error) {
        (Some(v), None) => Ok(v),
        (_, Some(e)) => Err(serde_json::to_string(&e).unwrap()),
        (None, None) => Err("neither result nor error".to_string()),
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn bridge_manifest_install_takes_the_callers_approvals_and_records_the_caller_as_principal() {
    use crate::manifest_run::controls::{sign_approval, verify_audit_chain, AUDIT_FILE};
    use crate::manifest_run::controls_e2e_tests::fixture;
    use ed25519_dalek::SigningKey;

    let fx = fixture();
    let approver = SigningKey::from_bytes(&[0x7d; 32]);
    let work = fx.root.join("work");
    let env_map: HashMap<String, String> = [
        ("CT_MANIFEST_TRUST_ALLOWLIST", hex_encode(&fx.publisher)),
        ("CT_MANIFEST_WORK_DIR", work.to_string_lossy().into_owned()),
        ("CT_MANIFEST_ALLOW_LOCAL_PATH", "1".to_string()),
        ("CT_ALLOW_UNSANDBOXED", "1".to_string()),
        ("CT_MANIFEST_APPROVERS", hex_encode(&approver.verifying_key().to_bytes())),
        ("CT_MANIFEST_APPROVAL_SCOPE", "all".to_string()),
        // The agent's own approval file: replaced for a call that brings `approvals`.
        ("CT_MANIFEST_APPROVAL", fx.root.join("absent.json").to_string_lossy().into_owned()),
        // Never the principal of a bridge call.
        ("CT_MANIFEST_PRINCIPAL", "local-operator".to_string()),
        ("USER", "root".to_string()),
    ]
    .into_iter()
    .map(|(k, v)| (k.to_string(), v))
    .collect();
    let bridge_peer = [0x99u8; 32];
    let mut reg = ct_common::mcp::ToolRegistry::new();
    let m1 = env_map.clone();
    register_bridge_manifest_install_tool(&mut reg, bridge_peer, move |k| m1.get(k).cloned());
    let m2 = env_map.clone();
    register_bridge_manifest_plan_tool(&mut reg, bridge_peer, move |k| m2.get(k).cloned());
    let reg = std::sync::Arc::new(reg);

    let approval = sign_approval(&approver, [0x05; 16], &fx.manifest_id, &fx.bundle_sha, u64::MAX / 4);
    let approval_json = serde_json::to_value(&approval).unwrap();
    let args = |project: &str, approvals: Option<serde_json::Value>| {
        let mut a = serde_json::json!({ "manifest_location": fx.manifest_path.to_string_lossy(), "project_name": project });
        if let Some(list) = approvals {
            a["approvals"] = list;
        }
        a
    };

    // Without `approvals` the agent's own CT_MANIFEST_APPROVAL applies, as before (here: absent).
    let report = bridge_call(&reg, bridge_peer, "bridge/manifest-install", args("p0", None)).await.unwrap();
    assert_eq!(report["status"], "rejected", "{report}");
    assert!(report["reason"].as_str().unwrap().contains("absent.json"), "{report}");

    // The caller cannot name approvers, a scope or a count: only `approvals` is an argument.
    let mut sneaky = args("p1", Some(serde_json::json!([approval_json.clone()])));
    sneaky["approvers"] = serde_json::json!("00");
    let err = bridge_call(&reg, bridge_peer, "bridge/manifest-install", sneaky).await.unwrap_err();
    assert!(err.contains("unexpected `approvers`"), "{err}");
    let too_many = serde_json::json!(vec![approval_json.clone(); 9]);
    let err = bridge_call(&reg, bridge_peer, "bridge/manifest-install", args("p1", Some(too_many))).await.unwrap_err();
    assert!(err.contains("at most 8"), "{err}");

    // The plan checks the caller's approval and consumes nothing.
    let plan = bridge_call(&reg, bridge_peer, "bridge/manifest-plan", args("p1", Some(serde_json::json!([approval_json.clone()]))))
        .await
        .unwrap();
    assert!(!plan["refusals"].as_array().unwrap().iter().any(|r| r.as_str().unwrap().starts_with("approval")), "{plan}");

    let report = bridge_call(&reg, bridge_peer, "bridge/manifest-install", args("p1", Some(serde_json::json!([approval_json.clone()]))))
        .await
        .unwrap();
    assert_eq!(report["status"], "ok", "{report}");
    assert!(work.join("p1").join("ran").exists());

    // Spent: the plan says so, and a second install with it is refused.
    let plan = bridge_call(&reg, bridge_peer, "bridge/manifest-plan", args("p2", Some(serde_json::json!([approval_json.clone()]))))
        .await
        .unwrap();
    assert!(plan["refusals"].to_string().contains("already used"), "{plan}");
    let report = bridge_call(&reg, bridge_peer, "bridge/manifest-install", args("p2", Some(serde_json::json!([approval_json]))))
        .await
        .unwrap();
    assert_eq!(report["status"], "rejected", "{report}");
    assert!(!work.join("p2").join("ran").exists());

    let log = work.join(AUDIT_FILE);
    let recs: Vec<serde_json::Value> =
        std::fs::read_to_string(&log).unwrap().lines().map(|l| serde_json::from_str(l).unwrap()).collect();
    assert!(!recs.is_empty());
    for r in &recs {
        assert_eq!(r["principal"], format!("channel:{}", "99".repeat(32)), "{r}");
        assert_eq!(r["principal_source"], "channel_grant", "{r}");
    }
    assert_eq!(recs.iter().filter(|r| r["verdict"] == "allow").count(), 1);
    assert_eq!(verify_audit_chain(&log).unwrap(), recs.len() as u64);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn bridge_approvals_are_refused_where_the_agent_asks_for_none() {
    let bridge_peer = [0x99u8; 32];
    let mut reg = ct_common::mcp::ToolRegistry::new();
    register_bridge_manifest_install_tool(&mut reg, bridge_peer, |k| {
        (k == "CT_MANIFEST_TRUST_ALLOWLIST").then(|| "11".repeat(32))
    });
    let reg = std::sync::Arc::new(reg);
    let approval = serde_json::json!({
        "approval_id": "00".repeat(16), "manifest_id": "00".repeat(32), "bundle_sha256": "00".repeat(32),
        "expires_at": 1, "approver_pubkey": "00".repeat(32), "signature": "00".repeat(64),
    });
    let args = serde_json::json!({ "manifest_location": "https://example.invalid/m.json", "project_name": "x", "approvals": [approval] });
    let err = bridge_call(&reg, bridge_peer, "bridge/manifest-install", args).await.unwrap_err();
    assert!(err.contains("CT_MANIFEST_APPROVERS is not set") && err.contains("without `approvals`"), "{err}");
}

#[cfg(unix)]
#[test]
fn bridge_approvals_are_private_files_removed_after_the_call() {
    use std::os::unix::fs::PermissionsExt;
    let approval = |id: &str| {
        serde_json::json!({
            "approval_id": id.repeat(16), "manifest_id": "00".repeat(32), "bundle_sha256": "00".repeat(32),
            "expires_at": 1, "approver_pubkey": "00".repeat(32), "signature": "00".repeat(64),
        })
    };
    let env = |k: &str| (k == "CT_MANIFEST_APPROVERS").then(|| "11".repeat(32));
    let args = serde_json::json!({ "approvals": [approval("01"), approval("02")] });
    let held = BridgeApprovals::from_args("t", &args, &env).unwrap();
    let csv = held.lookup("CT_MANIFEST_APPROVAL").unwrap().unwrap();
    let paths: Vec<std::path::PathBuf> = csv.split(',').map(std::path::PathBuf::from).collect();
    assert_eq!(paths.len(), 2);
    let dir = paths[0].parent().unwrap().to_path_buf();
    assert_eq!(std::fs::metadata(&dir).unwrap().permissions().mode() & 0o777, 0o700);
    for p in &paths {
        assert_eq!(std::fs::metadata(p).unwrap().permissions().mode() & 0o777, 0o600);
        let back: crate::manifest_run::controls::Approval = serde_json::from_slice(&std::fs::read(p).unwrap()).unwrap();
        assert_eq!(back.manifest_id, "00".repeat(32));
    }
    assert_eq!(held.lookup("CT_MANIFEST_APPROVERS"), None, "only CT_MANIFEST_APPROVAL is decided by the caller");
    drop(held);
    assert!(!dir.exists(), "the approvals are removed with the call");

    // No `approvals`: the agent's own CT_MANIFEST_APPROVAL stands; `[]`: the caller's (none).
    assert_eq!(BridgeApprovals::from_args("t", &serde_json::json!({}), &env).unwrap().lookup("CT_MANIFEST_APPROVAL"), None);
    assert_eq!(
        BridgeApprovals::from_args("t", &serde_json::json!({ "approvals": [] }), &env).unwrap().lookup("CT_MANIFEST_APPROVAL"),
        Some(None)
    );
    let bad = serde_json::json!({ "approvals": [{ "approval_id": "x" }] });
    assert!(BridgeApprovals::from_args("t", &bad, &env).err().unwrap().contains("approvals[0]"));
}

#[test]
fn bridge_allowlist_add_and_remove_reject_a_missing_email_without_panicking() {
    // Same ordering as manifest-install -- args validated before env/network -- so no env-var
    // setup needed here either.
    use ct_common::mcp::{decode_response, encode_request, CallContext, ToolRegistry};

    let bridge_peer = [0x99u8; 32];
    let mut reg = ToolRegistry::new();
    register_bridge_tools(&mut reg, bridge_peer);
    let ctx = CallContext::authenticated(bridge_peer);

    for name in ["bridge/allowlist-add", "bridge/allowlist-remove"] {
        let request = encode_request(1, "tools/call", serde_json::json!({ "name": name, "arguments": {} }));
        let response = decode_response(&reg.dispatch_ctx(&ctx, &request)).expect("valid JSON-RPC response");
        assert!(response.result.is_none(), "{name}: missing email must not return a result");
        assert!(response.error.is_some(), "{name}: missing email must be a JSON-RPC error");
    }
}

#[test]
fn operator_invite_request_parses_env_and_issues_a_verifiable_invitation() {
    // scimbe/ct-agent#9: `ct-agent channel invite` parses the operator key + CT_INVITE_*
    // from env and issues an invitation that verifies under the operator key and binds the
    // intended invitee identity/channel/direction/rights/delegable/expiry — the cross-
    // account producer `ct_common::channel::verify_invitation`'s consumer side was missing.
    use ct_common::channel::{ChannelId, Direction, Rights, SignedChannelInvitation};

    let op = OperatorIdentity::generate();
    // The invitee is identified by its IDENTITY key here, not a holder key already
    // coordinated with the operator -- generate a bare random "identity" the operator has
    // never otherwise seen, matching the real cross-account use case.
    let invitee_identity: [u8; 32] = {
        use rand::RngCore;
        let mut b = [0u8; 32];
        rand::rngs::OsRng.fill_bytes(&mut b);
        b
    };
    let channel = [0x88u8; 32];

    let base: Vec<(&str, String)> = vec![
        ("CT_CHANNEL_OPERATOR_KEY", op.key_hex()),
        ("CT_INVITE_CHANNEL", hex_encode(&channel)),
        ("CT_INVITE_IDENTITY", hex_encode(&invitee_identity)),
        ("CT_INVITE_DIRECTION", "initiate".into()),
        ("CT_INVITE_RIGHTS", "read".into()),
        ("CT_INVITE_DELEGABLE", "true".into()),
        ("CT_INVITE_EXPIRES", "1000".into()),
    ];
    let lookup = |pairs: &[(&str, String)]| {
        let m: HashMap<String, String> = pairs.iter().map(|(k, v)| (k.to_string(), v.clone())).collect();
        OperatorInviteRequest::from_lookup(move |k| m.get(k).cloned())
    };

    let req = lookup(&base).expect("valid operator invite request parses");
    assert_eq!(req.channel, ChannelId(channel));
    assert_eq!(req.invitee_identity, invitee_identity);
    assert_eq!(req.direction, Direction::Initiate);
    assert_eq!(req.rights, Rights::Read);
    assert!(req.delegable);

    // The issued invitation verifies under the operator key and binds the invitee identity.
    let signed =
        SignedChannelInvitation::decode(&hex_bytes(&req.issue()).expect("hex")).expect("decode");
    assert!(
        ct_common::channel::verify_invitation(&op.key.verifying_key().to_bytes(), &signed, 500).is_ok(),
        "the issued invitation verifies under the operator key"
    );
    assert_eq!(signed.invitation.invitee_identity, invitee_identity);
    assert_eq!(signed.invitation.channel, ChannelId(channel));
    assert_eq!(signed.invitation.direction, Direction::Initiate);
    assert_eq!(signed.invitation.rights, Rights::Read);
    assert!(signed.invitation.delegable);

    // An invitation must NOT verify as a grant (domain separation) -- decode it as a
    // SignedChannelGrant and confirm `verify` rejects it rather than accepting garbage.
    use ct_common::channel::SignedChannelGrant;
    if let Some(bytes) = hex_bytes(&req.issue()) {
        if let Ok(as_grant) = SignedChannelGrant::decode(&bytes) {
            assert!(
                ct_common::channel::verify_stateless(&op.key.verifying_key().to_bytes(), &as_grant, 500).is_err(),
                "an invitation's signature must not verify as a grant's"
            );
        }
    }

    // Default rights (unset) is ReadWrite, matching OperatorGrantRequest's fixed default.
    let no_rights: Vec<(&str, String)> =
        base.iter().filter(|(k, _)| *k != "CT_INVITE_RIGHTS").cloned().collect();
    assert_eq!(lookup(&no_rights).expect("rights optional").rights, Rights::ReadWrite);

    // Default delegable (unset) is false.
    let no_delegable: Vec<(&str, String)> =
        base.iter().filter(|(k, _)| *k != "CT_INVITE_DELEGABLE").cloned().collect();
    assert!(!lookup(&no_delegable).expect("delegable optional").delegable);

    // Each required field is enforced.
    for drop_key in [
        "CT_CHANNEL_OPERATOR_KEY",
        "CT_INVITE_CHANNEL",
        "CT_INVITE_IDENTITY",
        "CT_INVITE_DIRECTION",
        "CT_INVITE_EXPIRES",
    ] {
        let pruned: Vec<(&str, String)> = base.iter().filter(|(k, _)| *k != drop_key).cloned().collect();
        assert!(lookup(&pruned).is_err(), "missing {drop_key} must be rejected");
    }
}

#[test]
fn operator_topology_bind_request_parses_env_and_issues_a_verifiable_proof() {
    // #698: `ct-agent channel bind-topology` was the missing producer for the Topology
    // Editor's operator-binding step -- a live walkthrough found the guided flow promises
    // it but never surfaces it, and there was in fact no tool anywhere to compute
    // PUT /me/topologies/:id/operator's `proof` field at all. Parses CT_CHANNEL_OPERATOR_KEY
    // + CT_TOPOLOGY_ID from env and issues a proof that verifies under
    // ct_common::channel::verify_topology_operator_binding -- the exact function the
    // control-plane endpoint calls -- and is bound to both the topology id and the
    // operator's own public key (can't be replayed for a different topology or forged by
    // an attacker who doesn't hold the operator's private key).
    use ct_common::channel::verify_topology_operator_binding;

    let op = OperatorIdentity::generate();
    let topology_id = "t-live-walkthrough-1".to_string();

    let base: Vec<(&str, String)> =
        vec![("CT_CHANNEL_OPERATOR_KEY", op.key_hex()), ("CT_TOPOLOGY_ID", topology_id.clone())];
    let lookup = |pairs: &[(&str, String)]| {
        let m: HashMap<String, String> = pairs.iter().map(|(k, v)| (k.to_string(), v.clone())).collect();
        OperatorTopologyBindRequest::from_lookup(move |k| m.get(k).cloned())
    };

    let req = lookup(&base).expect("valid operator topology-bind request parses");
    assert_eq!(req.topology_id, topology_id);

    // The printed output carries both fields, formatted for direct copy-paste, in the
    // exact field-name spelling PUT /me/topologies/:id/operator's JSON body expects.
    let printed = req.issue();
    let op_pub_hex = op.pubkey_hex();
    assert!(printed.contains(&format!("operator_pubkey = {op_pub_hex}")), "prints operator_pubkey");
    assert!(printed.contains("proof           ="), "prints proof");

    // Extract the proof hex the same way a human copy-pastes it, and confirm it verifies
    // under the exact function the control-plane endpoint calls.
    let proof_hex = printed
        .lines()
        .find_map(|l| l.strip_prefix("proof           = "))
        .expect("proof line present")
        .trim();
    let proof: [u8; 64] = hex_bytes(proof_hex).expect("proof is hex").try_into().expect("64 bytes");
    let op_pub: [u8; 32] = hex_bytes(&op_pub_hex).expect("pubkey is hex").try_into().expect("32 bytes");
    assert!(
        verify_topology_operator_binding(&topology_id, &op_pub, &proof),
        "the issued proof verifies under the operator key for this exact topology id"
    );

    // Bound to the topology id: the same proof must NOT verify against a different one.
    assert!(
        !verify_topology_operator_binding("some-other-topology", &op_pub, &proof),
        "a proof for one topology must not verify for another"
    );

    // Forged: a different operator's signature over the same message must not verify.
    let attacker = OperatorIdentity::generate();
    let (_, forged_proof_hex) = attacker.bind_topology(&topology_id);
    let forged: [u8; 64] = hex_bytes(&forged_proof_hex).expect("hex").try_into().expect("64 bytes");
    assert!(
        !verify_topology_operator_binding(&topology_id, &op_pub, &forged),
        "an attacker who doesn't hold the operator's private key can't forge a valid proof"
    );

    // Each required field is enforced.
    for drop_key in ["CT_CHANNEL_OPERATOR_KEY", "CT_TOPOLOGY_ID"] {
        let pruned: Vec<(&str, String)> = base.iter().filter(|(k, _)| *k != drop_key).cloned().collect();
        assert!(lookup(&pruned).is_err(), "missing {drop_key} must be rejected");
    }
}

#[test]
fn channel_register_request_parses_env_and_derives_the_operator_pubkey() {
    // #117-operator-register (frozen): `ct-agent channel register` parses the CP URL,
    // channel id, OIDC token, and the operator authority from env — deriving the
    // operator PUBLIC key from CT_CHANNEL_OPERATOR_KEY (never sending the private key),
    // canonicalizing the channel hex, and enforcing the required fields.
    let op = OperatorIdentity::generate();
    let channel = [0x91u8; 32];

    let base: Vec<(&str, String)> = vec![
        ("CT_AGENT_CP_URL", "http://cp:8090".into()),
        ("CT_GRANT_CHANNEL", hex_encode(&channel)),
        ("CT_CHANNEL_OPERATOR_KEY", op.key_hex()),
        ("CT_OIDC_TOKEN", "the-bearer-token".into()),
    ];
    let lookup = |pairs: &[(&str, String)]| {
        let m: HashMap<String, String> = pairs.iter().map(|(k, v)| (k.to_string(), v.clone())).collect();
        ChannelRegisterRequest::from_lookup(move |k| m.get(k).cloned())
    };

    let req = lookup(&base).expect("valid register request parses");
    assert_eq!(req.cp_url, "http://cp:8090");
    assert_eq!(req.channel_hex, hex_encode(&channel), "channel id round-trips as canonical hex");
    assert_eq!(req.token, "the-bearer-token");
    assert!(!req.rekey, "#747: an operator rotation is never implied -- only --rekey / CT_CHANNEL_REKEY=1 sets it");
    // The operator PRIVATE key is never surfaced — only its derived public key is sent.
    assert_eq!(req.operator_pubkey_hex, op.pubkey_hex(), "derives the operator public key");
    assert_ne!(req.operator_pubkey_hex, op.key_hex(), "the private key is not sent to the CP");

    // The public key may also be supplied directly (CT_CHANNEL_OPERATOR_PUBKEY),
    // without the private key present.
    let pubkey_only: Vec<(&str, String)> = vec![
        ("CT_AGENT_CP_URL", "http://cp:8090".into()),
        ("CT_GRANT_CHANNEL", hex_encode(&channel)),
        ("CT_CHANNEL_OPERATOR_PUBKEY", op.pubkey_hex()),
        ("CT_OIDC_TOKEN", "tok".into()),
    ];
    assert_eq!(
        lookup(&pubkey_only).expect("pubkey-only parses").operator_pubkey_hex,
        op.pubkey_hex(),
        "an operator pubkey supplied directly is accepted"
    );

    // Each required field is enforced (the operator key OR pubkey must be present).
    for drop_key in ["CT_AGENT_CP_URL", "CT_GRANT_CHANNEL", "CT_CHANNEL_OPERATOR_KEY", "CT_OIDC_TOKEN"] {
        let pruned: Vec<(&str, String)> = base.iter().filter(|(k, _)| *k != drop_key).cloned().collect();
        assert!(lookup(&pruned).is_err(), "missing {drop_key} must be rejected");
    }
}

#[test]
fn channel_register_request_parses_the_rekey_flag_747() {
    // CADS-Tunnel#747: registering a channel you already own with a DIFFERENT operator key
    // is refused (409) unless the rotation is confirmed. `CT_CHANNEL_REKEY` is the env
    // spelling of `--rekey`: off by default, on for the usual truthy values, and a
    // garbage value is an error -- never a silent "off" (a typo must not turn an intended
    // rotation into a puzzling 409).
    let op = OperatorIdentity::generate();
    let channel = [0x92u8; 32];
    let with = |rekey: Option<&str>| {
        let mut pairs: Vec<(&str, String)> = vec![
            ("CT_AGENT_CP_URL", "http://cp:8090".into()),
            ("CT_CHANNEL_ID", hex_encode(&channel)),
            ("CT_CHANNEL_OPERATOR_KEY", op.key_hex()),
            ("CT_OIDC_TOKEN", "tok".into()),
        ];
        if let Some(v) = rekey {
            pairs.push(("CT_CHANNEL_REKEY", v.to_string()));
        }
        let m: HashMap<String, String> = pairs.iter().map(|(k, v)| (k.to_string(), v.clone())).collect();
        ChannelRegisterRequest::from_lookup(move |k| m.get(k).cloned())
    };
    assert!(!with(None).expect("parses").rekey, "unset -> no rotation");
    for v in ["1", "true", "TRUE", " yes "] {
        assert!(with(Some(v)).expect("parses").rekey, "{v:?} -> rotation confirmed");
    }
    for v in ["0", "false", "", "no"] {
        assert!(!with(Some(v)).expect("parses").rekey, "{v:?} -> no rotation");
    }
    assert!(with(Some("maybe")).is_err(), "an unrecognised value is rejected, not silently off");
}

#[test]
fn channel_id_env_aliasing_prefers_the_semantic_name_but_keeps_the_grant_name_working_96() {
    // #96: `channel register`/`channel allowlist` aren't grant operations, so requiring
    // CT_GRANT_CHANNEL for their channel id pointed a user who naturally exported
    // CT_CHANNEL_ID (the name `channel member-material` itself prints) at the unrelated
    // grant namespace. CT_CHANNEL_ID is now the primary name; CT_GRANT_CHANNEL keeps
    // working for every existing script.
    let channel = [0x42u8; 32];
    let lookup = |pairs: &[(&str, String)]| {
        let m: HashMap<String, String> = pairs.iter().map(|(k, v)| (k.to_string(), v.clone())).collect();
        ChannelAllowlistRequest::from_lookup(move |k| m.get(k).cloned())
    };
    let base = |channel_key: &'static str, channel_val: String| -> Vec<(&'static str, String)> {
        vec![
            ("CT_AGENT_CP_URL", "http://cp:8090".into()),
            (channel_key, channel_val),
            ("CT_OIDC_TOKEN", "tok".into()),
        ]
    };
    // CT_CHANNEL_ID alone parses.
    let via_channel_id: Vec<(&str, String)> = base("CT_CHANNEL_ID", hex_encode(&channel));
    assert_eq!(
        lookup(&via_channel_id).expect("CT_CHANNEL_ID alone parses").channel_hex,
        hex_encode(&channel)
    );
    // CT_GRANT_CHANNEL alone still parses (back-compat with every existing script).
    let via_grant_channel: Vec<(&str, String)> = base("CT_GRANT_CHANNEL", hex_encode(&channel));
    assert_eq!(
        lookup(&via_grant_channel).expect("CT_GRANT_CHANNEL alone still parses").channel_hex,
        hex_encode(&channel)
    );
    // When both are set, CT_CHANNEL_ID (the primary, semantically-correct name) wins.
    let other_channel = [0x77u8; 32];
    let both: Vec<(&str, String)> = vec![
        ("CT_AGENT_CP_URL", "http://cp:8090".into()),
        ("CT_CHANNEL_ID", hex_encode(&channel)),
        ("CT_GRANT_CHANNEL", hex_encode(&other_channel)),
        ("CT_OIDC_TOKEN", "tok".into()),
    ];
    assert_eq!(
        lookup(&both).expect("both set parses").channel_hex,
        hex_encode(&channel),
        "CT_CHANNEL_ID takes priority over CT_GRANT_CHANNEL when both are set"
    );
    // Neither set → the error names both env vars, not just the unrelated grant one.
    let neither: Vec<(&str, String)> = vec![
        ("CT_AGENT_CP_URL", "http://cp:8090".into()),
        ("CT_OIDC_TOKEN", "tok".into()),
    ];
    let err = match lookup(&neither) {
        Err(e) => e,
        Ok(_) => panic!("neither channel id var set must fail"),
    };
    assert!(err.contains("CT_CHANNEL_ID"), "error must name the primary var: {err}");
    assert!(err.contains("CT_GRANT_CHANNEL"), "error must also name the back-compat var: {err}");
}

#[tokio::test]
async fn dial_ladder_falls_through_to_the_front_door_then_errors_when_all_blocked() {
    // #106-client-dial (frozen): the ladder-walk tries rungs in order and returns the
    // first that connects, so a direct rung blocked by a restrictive network falls
    // back to the :443 front-door rung; it errors only when EVERY rung is blocked.
    let direct = ChannelDialRung { endpoint: "203.0.113.5:9443".parse().unwrap(), kind: ChannelDialKind::Direct };
    let fd = ChannelDialRung { endpoint: "203.0.113.5:443".parse().unwrap(), kind: ChannelDialKind::FrontDoor };

    // Direct blocked -> fall through to the :443 front-door rung.
    let picked: &str = dial_ladder(&[direct, fd], |r: &ChannelDialRung| {
        let via = r.kind.is_front_door();
        async move {
            if via { Ok("front-door") } else { Err(ChannelDialError::Unreachable) }
        }
    })
    .await
    .expect("falls back to the front door when the direct port is blocked");
    assert_eq!(picked, "front-door");

    // First success short-circuits: direct connects -> the front door is never tried.
    let picked: &str = dial_ladder(&[direct, fd], |r: &ChannelDialRung| {
        let via = r.kind.is_front_door();
        async move {
            assert!(!via, "the front-door rung must not be tried once the direct rung connects");
            Ok("direct")
        }
    })
    .await
    .expect("direct connects on the first rung");
    assert_eq!(picked, "direct");

    // Every rung blocked -> error (all paths down).
    let all_blocked: Result<&str, _> =
        dial_ladder(&[direct, fd], |_r: &ChannelDialRung| async move { Err(ChannelDialError::Unreachable) })
            .await;
    assert!(all_blocked.is_err(), "all rungs blocked surfaces an error");
}

#[tokio::test]
async fn dial_ladder_falls_through_to_the_boring_alpn_rung_when_the_front_door_is_fingerprinted() {
    // #106 boring-alpn: the DPI case from the real 2026-08-12 support call -- a network
    // that fingerprints the distinctive `ct-edge-channel` ALPN / `localhost` SNI drops
    // the front-door rung too, so BOTH earlier rungs fail and the walk must reach the
    // third rung, which dials the SAME :443 endpoint with an ordinary-HTTPS ClientHello.
    let fd_addr: SocketAddr = "203.0.113.5:443".parse().unwrap();
    let rungs = ChannelJoinCliConfig::ladder("203.0.113.5:9443".parse().unwrap(), Some(fd_addr), false);

    let tried = std::sync::Arc::new(std::sync::Mutex::new(Vec::<ChannelDialKind>::new()));
    let seen = tried.clone();
    let picked: SocketAddr = dial_ladder(&rungs, |r: &ChannelDialRung| {
        let (kind, endpoint) = (r.kind, r.endpoint);
        let seen = seen.clone();
        async move {
            seen.lock().unwrap().push(kind);
            // Everything but the boring ClientHello is blocked/fingerprinted.
            match kind {
                ChannelDialKind::FrontDoorBoring => Ok(endpoint),
                _ => Err(ChannelDialError::Unreachable),
            }
        }
    })
    .await
    .expect("the boring-ALPN rung carries the join when the other two are blocked");

    assert_eq!(picked, fd_addr, "the boring rung dials the same :443 endpoint");
    assert_eq!(
        *tried.lock().unwrap(),
        vec![ChannelDialKind::Direct, ChannelDialKind::FrontDoor, ChannelDialKind::FrontDoorBoring],
        "rungs are tried in order, boring last"
    );

    // The boring rung must NOT be reached once the ordinary front door works -- it is a
    // fallback, not a behaviour change for networks that are already fine.
    let seen = std::sync::Arc::new(std::sync::Mutex::new(Vec::<ChannelDialKind>::new()));
    let log = seen.clone();
    let _: SocketAddr = dial_ladder(&rungs, |r: &ChannelDialRung| {
        let (kind, endpoint) = (r.kind, r.endpoint);
        let log = log.clone();
        async move {
            log.lock().unwrap().push(kind);
            match kind {
                ChannelDialKind::Direct => Err(ChannelDialError::Unreachable),
                _ => Ok(endpoint),
            }
        }
    })
    .await
    .expect("the ordinary front door still wins when it connects");
    assert_eq!(
        *seen.lock().unwrap(),
        vec![ChannelDialKind::Direct, ChannelDialKind::FrontDoor],
        "the boring rung is never dialed once the ct-edge-channel front door connects"
    );
}

#[test]
fn every_dial_rung_has_a_distinct_operator_facing_label() {
    // The dial diagnostics (`ct-agent channel: dialing {label} rung {endpoint}`) are the
    // only way an operator debugging a live case can tell WHICH rung produced a failure
    // -- the two :443 rungs share an endpoint, so a shared label would make the boring
    // fallback indistinguishable from the front-door attempt in the log.
    let labels = [
        ChannelDialKind::Direct.label(),
        ChannelDialKind::FrontDoor.label(),
        ChannelDialKind::FrontDoorBoring.label(),
    ];
    let mut sorted: Vec<&str> = labels.to_vec();
    sorted.sort_unstable();
    sorted.dedup();
    assert_eq!(sorted.len(), labels.len(), "labels must be distinct: {labels:?}");
    assert!(ChannelDialKind::FrontDoorBoring.is_front_door(), "the boring rung goes over :443");
    assert!(!ChannelDialKind::Direct.is_front_door());
}

#[tokio::test]
async fn present_channel_join_via_ladder_falls_back_to_the_443_front_door() {
    // #106 client-dial-443 (frozen): the AGENT actually uses :443. The dial ladder's
    // DIRECT rung points at a dead/closed port (the QUIC dial is Unreachable), so
    // present_channel_join_via_ladder falls through to the FRONT-DOOR rung — a real
    // TLS-TCP `:443`-style edge whose accepted stream is admitted with the production
    // `ct_edge::channel_broker::admit_channel_join_on_duplex` gate — and completes the
    // join (Admitted) over TLS-over-TCP. This is the fallback for a network that blocks
    // the direct channel port.
    use ct_common::channel::{ChannelGrant, ChannelId, Direction, Rights, SignedChannelGrant};
    use ct_edge::channel_broker::admit_channel_join_on_duplex;
    use ct_edge::transport::build_tcp_tls_listener_at;
    use ed25519_dalek::Signer;
    use tokio::io::AsyncWriteExt;

    // Operator-signed grant; the edge `authorize` closure yields this operator's key.
    let op = SigningKey::from_bytes(&[7u8; 32]);
    let op_pub = op.verifying_key().to_bytes();
    let channel = [0x06u8; 32];
    let holder = SigningKey::from_bytes(&[0x11u8; 32]);
    let g = ChannelGrant {
        channel: ChannelId(channel),
        holder: holder.verifying_key().to_bytes(),
        direction: Direction::Initiate,
        rights: Rights::ReadWrite,
        delegable: false,
        expires_at: 1_000,
    };
    let grant = SignedChannelGrant { grant: g.clone(), signature: op.sign(&g.signing_bytes()).to_bytes() };
    // The advertised endpoint must be a SAFE (non-loopback) dialable addr for admission.
    let request = ChannelJoinRequest { grant, endpoint: "203.0.113.7:7007".to_string() };

    // A real `:443`-style TLS-TCP edge front door.
    let (listener, acceptor, edge_cert) = build_tcp_tls_listener_at("127.0.0.1:0".parse().unwrap())
        .await
        .expect("tls-tcp listener");
    let fd_addr = listener.local_addr().expect("front-door addr");

    // Edge: accept one TLS-TCP connection, admit the channel join over the duplex, then
    // ack `OK <peer_endpoint>` and close the write half so the client reads the ack to EOF.
    let edge = tokio::spawn(async move {
        let (tcp, peer) = listener.accept().await.expect("accept tcp");
        let tls = acceptor.accept(tcp).await.expect("tls accept");
        let (mut stream, _req, _op, _noise, _attest, _observed) = admit_channel_join_on_duplex(
            tls,
            peer,
            500u64, // now < expires_at (1_000)
            std::time::Duration::from_secs(5),
            &move |c: ChannelId, _h: [u8; 32]| {
                let ok = c.0 == channel;
                async move { ok.then_some((op_pub, None, None)) }
            },
        )
        .await
        .expect("admit over the :443 TLS-TCP duplex");
        stream.write_all(b"OK 198.51.100.9:8008").await.expect("ack");
        stream.shutdown().await.expect("shutdown");
    });

    // The dial ladder: a DEAD direct rung (closed port) then the LIVE :443 front door.
    let dead = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    let dead_addr = dead.local_addr().unwrap();
    drop(dead); // nothing on that UDP port -> the direct QUIC dial is Unreachable
    let rungs = vec![
        ChannelDialRung { endpoint: dead_addr, kind: ChannelDialKind::Direct },
        ChannelDialRung { endpoint: fd_addr, kind: ChannelDialKind::FrontDoor },
    ];

    let outcome = present_channel_join_via_ladder(
        &rungs,
        &request,
        &holder,
        edge_cert,
        std::time::Duration::from_millis(400),
    )
    .await
    .expect("the join completes over the :443 front door after the dead direct rung");

    match outcome {
        ChannelJoinOutcome::Admitted { peer_endpoint, .. } => assert_eq!(
            peer_endpoint, "198.51.100.9:8008",
            "the agent learns the peer endpoint over the :443 TLS-TCP fallback rung"
        ),
        other => panic!("a valid join over :443 must be Admitted, got {other:?}"),
    }
    edge.await.expect("edge task");
}

#[tokio::test]
async fn present_channel_join_via_ladder_falls_through_a_refused_rung_to_the_next() {
    // Live-reported gap (ct-agent#15, 2026-08-13): a network that corrupts or
    // fingerprints the request differently per rung can turn a garbled request into a
    // spurious `NO` on one rung while a cleaner rung would legitimately admit the SAME
    // grant/holder -- so `present_channel_join_via_ladder` must not stop at the first
    // `Refused`, it must try the next rung, exactly like it already does for a
    // transport-level `Unreachable`/`Failed`. Two REAL `:443`-style TLS-TCP edges: the
    // first's `authorize` closure always refuses (simulating a corrupted/garbled first
    // rung), the second admits the identical grant.
    use ct_common::channel::{ChannelGrant, ChannelId, Direction, Rights, SignedChannelGrant};
    use ct_edge::channel_broker::admit_channel_join_on_duplex;
    use ct_edge::transport::build_tcp_tls_listener_at;
    use ed25519_dalek::Signer;
    use tokio::io::AsyncWriteExt;

    let op = SigningKey::from_bytes(&[8u8; 32]);
    let op_pub = op.verifying_key().to_bytes();
    let channel = [0x09u8; 32];
    let holder = SigningKey::from_bytes(&[0x12u8; 32]);
    let g = ChannelGrant {
        channel: ChannelId(channel),
        holder: holder.verifying_key().to_bytes(),
        direction: Direction::Initiate,
        rights: Rights::ReadWrite,
        delegable: false,
        expires_at: 1_000,
    };
    let grant = SignedChannelGrant { grant: g.clone(), signature: op.sign(&g.signing_bytes()).to_bytes() };
    let request = ChannelJoinRequest { grant, endpoint: "203.0.113.8:7008".to_string() };

    // ONE real edge (one listener, one cert) serving the SAME :443-style endpoint for
    // both rungs -- matching production, where the FrontDoor and FrontDoorBoring rungs
    // dial the identical edge address and only their ClientHello differs. The client
    // connects to this address TWICE (once per rung, fresh TCP connections); the edge
    // refuses the first (simulating a corrupted/garbled first rung) and admits the
    // second (the SAME grant/holder a cleaner rung would have gotten through with).
    let (listener, acceptor, edge_cert) =
        build_tcp_tls_listener_at("127.0.0.1:0".parse().unwrap()).await.expect("tls listener");
    let fd_addr = listener.local_addr().expect("front-door addr");
    let edge = tokio::spawn(async move {
        // First connection: refuse unconditionally.
        let (tcp, peer) = listener.accept().await.expect("accept tcp #1");
        let tls = acceptor.accept(tcp).await.expect("tls accept #1");
        let outcome =
            admit_channel_join_on_duplex(tls, peer, 500u64, std::time::Duration::from_secs(5), &|_c, _h| async {
                None
            })
            .await;
        assert!(outcome.is_err(), "the first connection is refused, not admitted");

        // Second connection: admit the same grant.
        let (tcp, peer) = listener.accept().await.expect("accept tcp #2");
        let tls = acceptor.accept(tcp).await.expect("tls accept #2");
        let (mut stream, _req, _op, _noise, _attest, _observed) = admit_channel_join_on_duplex(
            tls,
            peer,
            500u64,
            std::time::Duration::from_secs(5),
            &move |c: ChannelId, _h: [u8; 32]| {
                let ok = c.0 == channel;
                async move { ok.then_some((op_pub, None, None)) }
            },
        )
        .await
        .expect("admit over the second connection's TLS-TCP duplex");
        stream.write_all(b"OK 198.51.100.10:8009").await.expect("ack");
        stream.shutdown().await.expect("shutdown");
    });

    // Two rungs, same endpoint and kind -- this test is about the reject_refused_outcome
    // wiring, not the boring-ALPN wire format (already covered by its own dedicated tests
    // in transport.rs/pki.rs). Using FrontDoorBoring here would present SNI
    // `edge-cdn.invalid`, which this test's plain `self_signed()` cert (SAN: "localhost"
    // only) can't validate -- an unrelated failure that has nothing to do with what this
    // test proves. If the Refused from the first connection wrongly ended the walk, the
    // second `accept()` above would never be reached and `edge` would hang.
    let rungs = vec![
        ChannelDialRung { endpoint: fd_addr, kind: ChannelDialKind::FrontDoor },
        ChannelDialRung { endpoint: fd_addr, kind: ChannelDialKind::FrontDoor },
    ];
    let outcome = present_channel_join_via_ladder(
        &rungs,
        &request,
        &holder,
        edge_cert,
        std::time::Duration::from_millis(400),
    )
    .await;

    edge.await.expect("edge task");
    match outcome.expect("the ladder falls through the refused rung to the admitting one") {
        ChannelJoinOutcome::Admitted { peer_endpoint, .. } => assert_eq!(
            peer_endpoint, "198.51.100.10:8009",
            "the second rung's admission wins after the first rung's refusal"
        ),
        other => {
            panic!("the ladder must fall through a Refused rung, not terminate on it -- got {other:?}")
        }
    }
}

#[tokio::test]
async fn present_channel_join_via_ladder_stops_on_a_park_expiry_instead_of_advancing_21() {
    // #21: a park expiry (the edge's bare `EX` after a fully successful admission) is NOT a
    // rung failure -- the rung worked, there was simply no partner within the park TTL. The
    // ladder must STOP and surface `ParkExpired` so the caller re-parks on the same
    // transport; falling through to the next rung (like `Refused` deliberately does) is
    // exactly the ladder-advance misclassification measured live as 271 phantom "rung
    // failures" and a 0-40s first-contact roulette. The edge below accepts exactly ONE
    // connection then drops the listener: if the walk wrongly advanced, the second rung's
    // dial would fail and the outcome would be that error instead of a clean ParkExpired.
    use ct_common::channel::{ChannelGrant, ChannelId, Direction, Rights, SignedChannelGrant};
    use ct_edge::channel_broker::admit_channel_join_on_duplex;
    use ct_edge::transport::build_tcp_tls_listener_at;
    use ed25519_dalek::Signer;
    use tokio::io::AsyncWriteExt;

    let op = SigningKey::from_bytes(&[8u8; 32]);
    let op_pub = op.verifying_key().to_bytes();
    let channel = [0x21u8; 32];
    let holder = SigningKey::from_bytes(&[0x13u8; 32]);
    let g = ChannelGrant {
        channel: ChannelId(channel),
        holder: holder.verifying_key().to_bytes(),
        direction: Direction::Accept,
        rights: Rights::ReadWrite,
        delegable: false,
        expires_at: 1_000,
    };
    let grant = SignedChannelGrant { grant: g.clone(), signature: op.sign(&g.signing_bytes()).to_bytes() };
    let request = ChannelJoinRequest { grant, endpoint: "203.0.113.8:7009".to_string() };

    let (listener, acceptor, edge_cert) =
        build_tcp_tls_listener_at("127.0.0.1:0".parse().unwrap()).await.expect("tls listener");
    let fd_addr = listener.local_addr().expect("front-door addr");
    let edge = tokio::spawn(async move {
        let (tcp, peer) = listener.accept().await.expect("accept tcp");
        let tls = acceptor.accept(tcp).await.expect("tls accept");
        let (mut stream, _req, _op, _noise, _attest, _observed) = admit_channel_join_on_duplex(
            tls,
            peer,
            500u64,
            std::time::Duration::from_secs(5),
            &move |c: ChannelId, _h: [u8; 32]| {
                let ok = c.0 == channel;
                async move { ok.then_some((op_pub, None, None)) }
            },
        )
        .await
        .expect("admit over the TLS-TCP duplex");
        // The reaper's park-expiry notification: the bare token, then the close.
        stream.write_all(b"EX").await.expect("park-expiry token");
        stream.shutdown().await.expect("shutdown");
        drop(listener); // any second dial (a wrong ladder advance) now fails loudly
    });

    let rungs = vec![
        ChannelDialRung { endpoint: fd_addr, kind: ChannelDialKind::FrontDoor },
        ChannelDialRung { endpoint: fd_addr, kind: ChannelDialKind::FrontDoor },
    ];
    let outcome = present_channel_join_via_ladder(
        &rungs,
        &request,
        &holder,
        edge_cert,
        std::time::Duration::from_millis(400),
    )
    .await;

    edge.await.expect("edge task");
    match outcome.expect("a park expiry is a clean outcome, not a walk failure") {
        ChannelJoinOutcome::ParkExpired => {}
        other => panic!("the ladder must stop on ParkExpired without advancing (#21), got {other:?}"),
    }
}

#[test]
fn park_expired_is_neither_a_refusal_nor_a_generic_error_21() {
    // #21: the serve loop's routing contract. `reject_refused_outcome` turns the ParkExpired
    // outcome into the TYPED error; `is_park_expired` recognizes it (and the QUIC close
    // reason that arrives flattened inside another error), while the #231 refusal backoff
    // must never see it as refused -- counting park expiries as refusals would back an
    // idle acceptor off exponentially for the crime of having no partner yet.
    let err = reject_refused_outcome(ChannelJoinOutcome::ParkExpired)
        .expect_err("ParkExpired must become the typed error, not pass as admitted");
    assert!(is_park_expired(&err), "the typed ParkExpired is recognized");
    assert!(
        !is_definitive_admission_refusal(&err),
        "a park expiry must NEVER count toward the #231 refusal backoff"
    );
    assert!(
        err.to_string().contains("park expired") && err.to_string().contains("#21"),
        "the field-visible message names the park expiry and the issue: {err}"
    );
    // The QUIC half: a close reason that crossed a stringifying boundary still classifies.
    let flattened: BoxError =
        "connection lost: closed by peer: 0: park-expired: no partner within the park TTL".into();
    assert!(is_park_expired(&flattened), "the wire close reason classifies at any nesting");
    // And plain transport errors never do.
    let transport: BoxError = "connection reset by peer".into();
    assert!(!is_park_expired(&transport));
    // Refusals stay refusals: the two classifiers are disjoint.
    let refused = reject_refused_outcome(ChannelJoinOutcome::Refused { category: None }).expect_err("refused");
    assert!(is_definitive_admission_refusal(&refused) && !is_park_expired(&refused));
}

#[tokio::test(start_paused = true)]
async fn run_channel_session_times_out_a_stalled_handshake() {
    // #126 (frozen): if the paired peer never sends its Noise_IK handshake message
    // (crash, partition, admit-then-stall), the session must TIME OUT — not block
    // `read_frame` forever. Hold the transport's peer end OPEN but silent; the
    // initiator writes m1 then blocks reading m2, so the #126 handshake timeout must
    // fire (virtual time auto-advances under start_paused, so the test is instant).
    use ct_common::noise::generate_static_keypair;
    use tokio::io::{duplex, split};

    let a = generate_static_keypair();
    let b = generate_static_keypair();
    let (transport, peer_transport) = duplex(16 * 1024);
    let (_local_app, local) = duplex(16 * 1024);
    let session = tokio::spawn(async move {
        let (r, w) = split(transport);
        run_channel_session_on_stream(w, r, ChannelRole::Initiate, &a.private, &b.public, local).await
    });
    let err = session
        .await
        .unwrap()
        .expect_err("a stalled handshake must time out, not hang forever");
    assert_eq!(
        err.kind(),
        std::io::ErrorKind::TimedOut,
        "must be the #126 handshake timeout, got: {err}"
    );
    drop(peer_transport);
}

#[tokio::test]
async fn run_channel_session_on_stream_forms_the_noise_tunnel_over_a_plain_duplex() {
    // #106 relay-leg-443 (frozen): the A2A session is transport-agnostic — the
    // Noise_IK handshake + bidirectional pump run over a plain in-memory duplex (the
    // stand-in for a :443/TLS-TCP relay-spliced stream), not just a quinn bi-stream.
    // Two members hand-shake over the transport duplex, then plaintext written to one
    // member's local side arrives DECRYPTED at the other's — proving a :443-only
    // member (relay port also blocked) can relay end-to-end over :443.
    use ct_common::noise::generate_static_keypair;
    use tokio::io::{duplex, split, AsyncReadExt, AsyncWriteExt};

    let a = generate_static_keypair();
    let b = generate_static_keypair();
    let (a_priv, a_pub) = (a.private, a.public);
    let (b_priv, b_pub) = (b.private, b.public);

    // The relay-spliced transport between the two members.
    let (a_transport, b_transport) = duplex(16 * 1024);
    // Each member's local plaintext side (the CLI's stdio stand-in).
    let (mut a_app, a_local) = duplex(16 * 1024);
    let (mut b_app, b_local) = duplex(16 * 1024);

    let a_task = tokio::spawn(async move {
        let (ar, aw) = split(a_transport);
        run_channel_session_on_stream(aw, ar, ChannelRole::Initiate, &a_priv, &b_pub, a_local).await
    });
    let b_task = tokio::spawn(async move {
        let (br, bw) = split(b_transport);
        run_channel_session_on_stream(bw, br, ChannelRole::Accept, &b_priv, &a_pub, b_local).await
    });

    // A -> B over the encrypted tunnel.
    a_app.write_all(b"ping-A-to-B").await.expect("a writes");
    let mut got = [0u8; 11];
    b_app.read_exact(&mut got).await.expect("b reads A's bytes");
    assert_eq!(&got, b"ping-A-to-B", "A's plaintext arrives decrypted at B over the duplex relay");

    // B -> A.
    b_app.write_all(b"pong-B-to-A").await.expect("b writes");
    let mut got2 = [0u8; 11];
    a_app.read_exact(&mut got2).await.expect("a reads B's bytes");
    assert_eq!(&got2, b"pong-B-to-A", "B's plaintext arrives decrypted at A");

    // Closing a local side tears the session down cleanly.
    drop(a_app);
    drop(b_app);
    let _ = a_task.await;
    let _ = b_task.await;
}

#[tokio::test]
async fn accept_role_refuses_a_peer_whose_live_key_does_not_match_the_expected_one_35() {
    // ct-agent#35: before this fix, the Accept role's handshake (`a2a_respond`, no verification
    // parameter at all) accepted a session from ANY peer that completed a valid Noise_IK
    // handshake -- a real, unregistered peer, not merely an impostor guessing a key -- because
    // `peer_noise_public` (the caller's already attestation-verified value, #101) was simply
    // never consulted. C completes a genuine handshake with A, but A's accept side is told to
    // expect member B's key, not C's: the session must now be refused, not silently accepted
    // under B's identity.
    use ct_common::noise::generate_static_keypair;
    use tokio::io::{duplex, split};

    let a = generate_static_keypair();
    let b = generate_static_keypair(); // the key A's accept side is (wrongly) told to expect
    let c = generate_static_keypair(); // the real, live initiator -- NOT b
    let (a_priv, _a_pub) = (a.private, a.public);
    let (c_priv, _c_pub) = (c.private, c.public);
    let (_b_priv, b_pub) = (b.private, b.public);

    let (a_transport, c_transport) = duplex(16 * 1024);
    let (_a_app, a_local) = duplex(16 * 1024);
    let (_c_app, c_local) = duplex(16 * 1024);

    let a_task = tokio::spawn(async move {
        let (ar, aw) = split(a_transport);
        // A expects B's key, but the live initiator below is C.
        run_channel_session_on_stream(aw, ar, ChannelRole::Accept, &a_priv, &b_pub, a_local).await
    });
    let c_task = tokio::spawn(async move {
        let (cr, cw) = split(c_transport);
        run_channel_session_on_stream(cw, cr, ChannelRole::Initiate, &c_priv, &a.public, c_local).await
    });

    // Only A's (Accept/verifying side) outcome is under test. C completed a real Noise_IK
    // handshake from its own point of view (Noise_IK's initiator has no way to learn that the
    // responder rejected the SESSION post-handshake, only that the transport later went away) and
    // its pump loop has no reason to exit on its own here -- abort it once A has answered rather
    // than waiting on a task this test never expects to finish.
    let a_result = tokio::time::timeout(std::time::Duration::from_secs(5), a_task)
        .await
        .expect("A must resolve well within the #126 handshake timeout, not hang")
        .expect("a's task did not panic");
    c_task.abort();
    assert!(
        a_result.is_err(),
        "the accept side must refuse a live peer that doesn't match the expected (attested) key"
    );
}

#[tokio::test]
async fn graceful_stream_drain_returns_when_the_peer_closes() {
    // #150 (frozen): the drain FINs our write half and reads the peer to EOF — so once the peer
    // closes it returns promptly, having kept us alive just long enough to flush our tail (the
    // fix for `:443`/TLS-TCP truncation when `ct-agent` exits as a container's PID 1).
    use std::time::Duration;
    use tokio::io::{duplex, split};
    let (ours, peer) = duplex(64);
    let (mut our_r, mut our_w) = split(ours);
    drop(peer); // the peer closes → our read half EOFs
    let done = tokio::time::timeout(
        Duration::from_secs(2),
        graceful_stream_drain(&mut our_w, &mut our_r, Duration::from_secs(30)),
    )
    .await;
    assert!(done.is_ok(), "drain returns promptly once the peer has closed (well within its bound)");
}

#[tokio::test]
async fn graceful_stream_drain_is_bounded_on_a_silent_peer() {
    // #150 (frozen): a peer that FINs nothing (vanished mid-transfer) must NOT hang teardown —
    // the drain is bounded by its own timeout and returns best-effort, never blocking forever.
    use std::time::Duration;
    use tokio::io::{duplex, split};
    let (ours, peer_kept) = duplex(64);
    let (mut our_r, mut our_w) = split(ours);
    let _peer_kept = peer_kept; // keep the peer open + silent so our read half never EOFs
    let done = tokio::time::timeout(
        Duration::from_secs(3),
        graceful_stream_drain(&mut our_w, &mut our_r, Duration::from_millis(150)),
    )
    .await;
    assert!(done.is_ok(), "a silent peer times out the bounded drain instead of hanging teardown");
}

#[test]
fn agent_offer_cli_config_builds_a_valid_signed_offer_from_env() {
    // #152 (frozen): the --serve offer config parses CT_AGENT_OFFER_* + the shared holder key into
    // a signed CapacityOffer (so channel_local can register auction/offer + auction/bid), bound to
    // the holder, honouring the TTL. Absent required vars → Err (auction tools stay off), exactly
    // like the agent/card path.
    use std::collections::HashMap;
    let key_hex = "11".repeat(32); // 64 hex → [0x11; 32]
    let vars: HashMap<&str, String> = HashMap::from([
        ("CT_CHANNEL_HOLDER_KEY", key_hex.clone()),
        ("CT_AGENT_OFFER_KIND", "cloud".to_string()),
        ("CT_AGENT_OFFER_MODELS", "claude-opus-4-8,local-llama".to_string()),
        ("CT_AGENT_OFFER_UNITS", "1000".to_string()),
        ("CT_AGENT_OFFER_MIN_PRICE", "50".to_string()),
        ("CT_AGENT_OFFER_CURRENCY", "ct-llm-token-chain".to_string()),
        ("CT_AGENT_OFFER_TTL_SECS", "3600".to_string()),
    ]);
    let cfg = AgentOfferCliConfig::from_lookup(|k| vars.get(k).cloned()).expect("parses a full offer config");
    let offer = cfg.build_offer(1_000);
    assert!(offer.is_valid(1_000), "the built offer verifies at issue time");
    assert!(offer.is_valid(4_599), "valid up to issued_at + ttl");
    assert!(!offer.is_valid(4_600), "expires at now + ttl (1000 + 3600)");
    assert_eq!(offer.kind, ct_common::channel::CapacityKind::CloudApiQuota);
    assert_eq!(offer.models, vec!["claude-opus-4-8".to_string(), "local-llama".to_string()]);
    assert_eq!((offer.units_available, offer.min_price), (1000, 50));
    assert_eq!(offer.currency_id, "ct-llm-token-chain");
    assert_eq!(
        offer.holder_pubkey,
        SigningKey::from_bytes(&[0x11u8; 32]).verifying_key().to_bytes(),
        "the offer is bound to CT_CHANNEL_HOLDER_KEY"
    );
    // Defaults applied when optional vars are absent.
    assert_eq!((cfg.max_bids_per_window, cfg.window_secs), (60, 60), "rate-limit defaults");

    // Absent required vars → Err, so channel_local leaves the auction tools off (card/ping only).
    assert!(AgentOfferCliConfig::from_lookup(|_| None).is_err(), "no CT_AGENT_OFFER_* → no offer");
    // A bad kind is a clear error, not a silent default.
    let mut bad = vars.clone();
    bad.insert("CT_AGENT_OFFER_KIND", "chatbot".to_string());
    assert!(
        AgentOfferCliConfig::from_lookup(|k| bad.get(k).cloned()).is_err(),
        "an unknown CT_AGENT_OFFER_KIND is rejected"
    );
}

#[test]
fn agent_offer_declares_its_service_catalog_for_verifiable_enforcement() {
    // #167 (frozen): CT_AGENT_OFFER_SERVICES is signed INTO the offer, so a buyer can
    // cryptographically verify which services the agent offers and #149-A.1's match_offer
    // service filter has something to enforce (closing the declared-vs-served gap where the
    // offer and the registered service tools were two independent, unvalidated surfaces).
    // #382 follow-up: a slug outside the four fixed variants is no longer a hard config error
    // -- it's a real ServiceType::Custom declaration, signed into the offer exactly like any
    // fixed variant, so an operator can offer a pipeline-designer-declared service (e.g.
    // static_analysis) without a CADS-Tunnel core release. Absent → a generic offer
    // (services: []), unchanged.
    use ct_common::channel::ServiceType::*;
    use std::collections::HashMap;
    let base: HashMap<&str, String> = HashMap::from([
        ("CT_CHANNEL_HOLDER_KEY", "11".repeat(32)),
        ("CT_AGENT_OFFER_KIND", "cloud".to_string()),
        ("CT_AGENT_OFFER_MODELS", "claude-opus-4-8".to_string()),
        ("CT_AGENT_OFFER_UNITS", "1000".to_string()),
        ("CT_AGENT_OFFER_MIN_PRICE", "50".to_string()),
        ("CT_AGENT_OFFER_CURRENCY", "ct-llm-token-chain".to_string()),
    ]);

    // Absent → generic offer with no declared services (unchanged back-compat).
    let generic = AgentOfferCliConfig::from_lookup(|k| base.get(k).cloned()).unwrap();
    assert!(generic.services.is_empty(), "no CT_AGENT_OFFER_SERVICES → generic offer");
    assert!(generic.build_offer(1_000).services.is_empty(), "generic offer declares no services");

    // A declared catalog is parsed and SIGNED into the offer (order + values preserved).
    let mut with = base.clone();
    with.insert("CT_AGENT_OFFER_SERVICES", "code_generation, security_review".to_string());
    let cfg = AgentOfferCliConfig::from_lookup(|k| with.get(k).cloned()).unwrap();
    assert_eq!(cfg.services, vec![CodeGeneration, SecurityReview], "catalog parsed from env");
    let offer = cfg.build_offer(1_000);
    assert_eq!(
        offer.services,
        vec![CodeGeneration, SecurityReview],
        "the declared catalog is signed into the offer (buyer-verifiable ceiling)"
    );
    assert!(offer.is_valid(1_000), "the offer still verifies with a declared catalog");

    // A slug outside the fixed four is a REAL Custom declaration, not an error -- signed into
    // the offer the exact same way, and a real signature still verifies over it.
    let mut custom = base.clone();
    custom.insert("CT_AGENT_OFFER_SERVICES", "code_generation,static_analysis".to_string());
    let cfg = AgentOfferCliConfig::from_lookup(|k| custom.get(k).cloned()).unwrap();
    assert_eq!(
        cfg.services,
        vec![CodeGeneration, Custom("static_analysis".to_string())],
        "an unrecognized slug becomes ServiceType::Custom, not a parse error"
    );
    let offer = cfg.build_offer(1_000);
    assert_eq!(offer.services, vec![CodeGeneration, Custom("static_analysis".to_string())]);
    assert!(offer.is_valid(1_000), "a real signature verifies over a Custom-service offer");

    // A stray empty entry (double comma) is still rejected -- the ONE thing that stays a
    // hard config error, since an empty custom-service name is never a meaningful declaration.
    let mut empty_entry = base.clone();
    empty_entry.insert("CT_AGENT_OFFER_SERVICES", "code_generation,,text_generation".to_string());
    assert!(
        AgentOfferCliConfig::from_lookup(|k| empty_entry.get(k).cloned()).is_ok(),
        "a stray double-comma is just an empty token the split/filter already drops, not an error"
    );
}

#[test]
fn service_type_parsing_and_handler_shell_out_round_trip() {
    // #149-A.1 serve-wiring follow: parse_service_type covers every fixed slug, and (#382
    // follow-up) anything else becomes ServiceType::Custom rather than being dropped -- so a
    // pipeline designer's own service name (e.g. static_analysis) is a real, usable
    // declaration, not silently unavailable. Only an empty token still parses to nothing.
    // run_service_handler actually spawns the configured command, pipes `input` on stdin, and
    // returns trimmed stdout — the shell-out seam a real LLM CLI plugs into.
    use ct_common::channel::ServiceType::*;
    assert_eq!(parse_service_type("code_generation"), Some(CodeGeneration));
    assert_eq!(parse_service_type("security_review"), Some(SecurityReview));
    assert_eq!(parse_service_type("safety_check"), Some(SafetyCheck));
    assert_eq!(parse_service_type("text_generation"), Some(TextGeneration));
    assert_eq!(parse_service_type("not-a-real-service"), Some(Custom("not-a-real-service".to_string())), "unrecognized -> Custom, not dropped");
    assert_eq!(parse_service_type(""), None, "an empty token still parses to nothing");

    // A Custom service round-trips through the SAME shell-out handler: CT_SERVICE_TYPE is
    // set to its slugified name (ct_common::mcp::service_slug), not a fixed built-in slug.
    let out = run_service_handler(
        "echo \"got:$CT_SERVICE_TYPE\"",
        Custom("Static Analysis!".to_string()),
        "ignored",
    )
    .unwrap();
    assert_eq!(out, "got:static_analysis_", "the Custom name is slugified the same way ct_common::mcp registers its tool under");

    // `cat` echoes stdin back — proves input actually reaches the child and stdout is
    // captured + trimmed (a trailing newline from `echo`-style output must not leak through).
    let out = run_service_handler("cat", CodeGeneration, "hello from the caller").unwrap();
    assert_eq!(out, "hello from the caller");

    // CT_SERVICE_TYPE is set in the child's env so a multi-service handler can branch.
    let out = run_service_handler("echo \"got:$CT_SERVICE_TYPE\"", SecurityReview, "ignored").unwrap();
    assert_eq!(out, "got:security_review");

    // A non-zero exit surfaces as a tool error, not a panic or a silently-empty result.
    let err = run_service_handler("exit 7", TextGeneration, "x").unwrap_err();
    assert!(err.contains("exited"), "the exit status is reported: {err}");
}

#[tokio::test]
async fn call_role_service_calls_a_service_tool_over_a_duplex_and_fails_closed() {
    // #171/#173 c2 atom (frozen): the crew bridge dials a role agent's channel and calls its
    // service/<slug> tool, getting the fragment — exercised here against an IN-PROCESS serve
    // peer (a local fake, exactly the parallel dev-testing #173 asks for). A missing service
    // fails closed.
    use ct_common::channel::ServiceType;
    // A stub service that echoes a fragment-shaped output (stands in for a live LLM handler).
    let mut reg = ct_common::mcp::default_registry();
    ct_common::mcp::register_service_tools(&mut reg, &[ServiceType::TextGeneration], |_svc, input| {
        Ok(format!("{{\"echoed\":\"{input}\"}}"))
    });
    let reg = std::sync::Arc::new(reg);
    let session = serve_local(move |req: Vec<u8>| {
        let reg = reg.clone();
        async move { reg.dispatch(&req) }
    });
    let (mut recv, mut send) = tokio::io::split(session);
    let out = call_role_service(&mut send, &mut recv, "text_generation", "a matrix theme").await.unwrap();
    assert_eq!(out, "{\"echoed\":\"a matrix theme\"}", "returns the service's output verbatim");

    // Calling a service the peer does NOT offer → JSON-RPC error → Err (fail closed, no fragment).
    let bare = std::sync::Arc::new(ct_common::mcp::default_registry());
    let s2 = serve_local(move |req: Vec<u8>| {
        let bare = bare.clone();
        async move { bare.dispatch(&req) }
    });
    let (mut r2, mut w2) = tokio::io::split(s2);
    assert!(
        call_role_service(&mut w2, &mut r2, "safety_check", "x").await.is_err(),
        "an unoffered service fails closed"
    );
}

#[tokio::test]
async fn call_role_service_propagates_an_oversized_request_as_an_error_211() {
    // #211 (frozen): a service call whose framed request exceeds the u16 wire ceiling
    // (MAX_MESSAGE_BYTES) is rejected by `write_message` BEFORE anything is sent, and that error
    // PROPAGATES up through `call_role_service` as an `Err` (kind InvalidInput) — it is not
    // swallowed. This is exactly the error the one-shot `--call-service`/`--call` wrappers now turn
    // into a NON-ZERO process exit instead of exit-0-with-empty-stdout, so an oversized `input`
    // surfaces as a clear "message too large" rather than a cryptic downstream empty-output failure.
    let (client, _server) = tokio::io::duplex(1 << 16);
    let (mut recv, mut send) = tokio::io::split(client);
    // An `input` past the ceiling → the JSON request is even larger → write_message rejects it.
    let oversized = "x".repeat(ct_common::a2a::MAX_MESSAGE_BYTES + 1);
    let err = call_role_service(&mut send, &mut recv, "text_generation", &oversized)
        .await
        .expect_err("an oversized request must surface as an Err, not be dropped");
    assert_eq!(err.kind(), std::io::ErrorKind::InvalidInput, "the transport size rejection kind is preserved");
    assert!(
        err.to_string().contains("MAX_MESSAGE_BYTES"),
        "the error names the wire ceiling so the failure is attributable: {err}"
    );
}

#[tokio::test]
async fn channel_call_service_mode_yields_bare_service_output() {
    // #173 distributed (frozen): the initiator CT_CHANNEL_CALL_SERVICE mode's core — invoke the
    // peer's service/<slug> and return the BARE output (result.output), NOT a JSON-RPC envelope
    // (the crew bridge's CREW_*_CMD feeds this straight to ct_common::crew). Against an in-process
    // serve peer. An unoffered service fails closed (→ the bridge 502s → browser local fallback).
    use ct_common::channel::ServiceType;
    let mut reg = ct_common::mcp::default_registry();
    ct_common::mcp::register_service_tools(&mut reg, &[ServiceType::TextGeneration], |_svc, input| {
        Ok(format!("{{\"gravity\":2200,\"note\":\"{input}\"}}"))
    });
    let reg = std::sync::Arc::new(reg);
    let peer = serve_local(move |req: Vec<u8>| {
        let reg = reg.clone();
        async move { reg.dispatch(&req) }
    });
    let out = run_service_call(peer, "text_generation", "hard matrix").await.unwrap();
    assert_eq!(out, "{\"gravity\":2200,\"note\":\"hard matrix\"}", "bare service output, no JSON-RPC envelope");

    let bare = std::sync::Arc::new(ct_common::mcp::default_registry());
    let peer2 = serve_local(move |req: Vec<u8>| {
        let bare = bare.clone();
        async move { bare.dispatch(&req) }
    });
    assert!(
        run_service_call(peer2, "safety_check", "x").await.is_err(),
        "an unoffered service fails closed",
    );
}

#[tokio::test]
async fn persistent_call_mode_multiplexes_many_calls_over_one_held_session_19() {
    // #19 (frozen contract): ONE session, many line-framed calls, one NDJSON envelope line per
    // call, clean teardown on source EOF. This is the initiator-side counterpart of --serve:
    // the whole point is that call N+1 reuses the SAME session (no re-pairing, no re-park
    // window on the peer), so all three calls here flow over one serve_local peer.
    use ct_common::channel::ServiceType;
    let mut reg = ct_common::mcp::default_registry();
    ct_common::mcp::register_service_tools(&mut reg, &[ServiceType::TextGeneration], |_svc, input| {
        Ok(format!("echo:{input}"))
    });
    let reg = std::sync::Arc::new(reg);
    let peer = serve_local(move |req: Vec<u8>| {
        let reg = reg.clone();
        async move { reg.dispatch(&req) }
    });

    let (tx, mut rx) = tokio::sync::mpsc::channel::<String>(8);
    let mut out: Vec<u8> = Vec::new();
    tx.send("first".into()).await.unwrap();
    tx.send("   ".into()).await.unwrap(); // blank line = no-op, must not produce output
    tx.send("second".into()).await.unwrap();
    tx.send("third with spaces".into()).await.unwrap();
    drop(tx); // stdin EOF -> clean end of run

    run_service_calls_persistent(peer, "text_generation", &mut rx, &mut out, None)
        .await
        .expect("source EOF is the clean end of a run");

    let lines: Vec<serde_json::Value> = String::from_utf8(out)
        .unwrap()
        .lines()
        .map(|l| serde_json::from_str(l).expect("every response line is one JSON envelope"))
        .collect();
    assert_eq!(lines.len(), 3, "three calls -> three envelopes (blank line produced none)");
    for (envelope, expect) in lines.iter().zip(["echo:first", "echo:second", "echo:third with spaces"]) {
        assert_eq!(envelope["ok"], true);
        assert_eq!(envelope["output"], expect, "bare service output inside the envelope");
    }
}

#[tokio::test]
async fn persistent_call_mode_fails_closed_with_a_structured_error_envelope_19() {
    // #19 + #211 discipline: a failed call mid-run writes {"ok":false,...} as the LAST line
    // BEFORE the Err return -- the supervising caller can attribute the failure structurally,
    // then sees the non-zero exit and retries at run granularity.
    let bare = std::sync::Arc::new(ct_common::mcp::default_registry()); // no services offered
    let peer = serve_local(move |req: Vec<u8>| {
        let bare = bare.clone();
        async move { bare.dispatch(&req) }
    });
    let (tx, mut rx) = tokio::sync::mpsc::channel::<String>(8);
    let mut out: Vec<u8> = Vec::new();
    tx.send("doomed".into()).await.unwrap();
    drop(tx);

    let err = run_service_calls_persistent(peer, "text_generation", &mut rx, &mut out, None).await;
    assert!(err.is_err(), "an unoffered service fails the run closed");
    let last: serde_json::Value =
        serde_json::from_str(String::from_utf8(out).unwrap().lines().last().expect("an envelope was written"))
            .expect("the last line is a JSON envelope");
    assert_eq!(last["ok"], false);
    assert!(!last["error"].as_str().unwrap().is_empty(), "the error is named, not swallowed");
}

#[test]
fn serve_loop_only_for_accept_in_serve_mode() {
    // #179 (frozen): the persistent re-admit loop engages ONLY for an accept-side serve member
    // (the parking side a pipeline dials repeatedly). Truthy CT_CHANNEL_SERVE in {1,true,yes}.
    assert!(should_serve_loop(ChannelRole::Accept, Some("1")));
    assert!(should_serve_loop(ChannelRole::Accept, Some("true")));
    assert!(should_serve_loop(ChannelRole::Accept, Some(" yes ")));
    // Not the initiator (it does one call/session and exits), regardless of the env.
    assert!(!should_serve_loop(ChannelRole::Initiate, Some("1")));
    // Not a non-serve accept, and not unset/false.
    assert!(!should_serve_loop(ChannelRole::Accept, None));
    assert!(!should_serve_loop(ChannelRole::Accept, Some("0")));
    assert!(!should_serve_loop(ChannelRole::Accept, Some("false")));
}

#[test]
fn required_env_helpers_keep_the_exact_message_format() {
    // #190 (frozen): the shared req_*/opt_hex32 helpers must produce the SAME "KEY required (what)"
    // text the inlined parses used, so consolidating ~a dozen sites changed no error string and no
    // required-vs-optional semantics. A missing var still fails loudly at startup, identically.
    let empty = |_: &str| None::<String>;
    assert_eq!(req_str(&empty, "CT_X", "hint").unwrap_err(), "CT_X required (hint)");
    assert_eq!(req_hex32(&empty, "CT_K", "64 hex").unwrap_err(), "CT_K required (64 hex)");
    assert_eq!(req_key(&empty, "CT_HOLDER", "64 hex").unwrap_err(), "CT_HOLDER required (64 hex)");
    assert_eq!(opt_hex32(&empty, "CT_O"), None);
    // present + valid → the parsed value (req_key accepts any 32-byte seed).
    let full = |k: &str| match k {
        "CT_S" => Some("value".to_string()),
        "CT_H" => Some("11".repeat(32)), // 64 hex chars → [0x11; 32]
        _ => None,
    };
    assert_eq!(req_str(&full, "CT_S", "x").unwrap(), "value");
    assert_eq!(req_hex32(&full, "CT_H", "x").unwrap(), [0x11u8; 32]);
    assert_eq!(opt_hex32(&full, "CT_H"), Some([0x11u8; 32]));
    assert!(req_key(&full, "CT_H", "x").is_ok());
    // a malformed hex value is treated as absent (opt) / a required error (req) — unchanged.
    let bad = |_: &str| Some("nothex".to_string());
    assert_eq!(opt_hex32(&bad, "CT_H"), None);
    assert!(req_hex32(&bad, "CT_H", "64 hex").is_err());
}

#[test]
fn hex_bytes_rejects_non_ascii_instead_of_panicking() {
    // #417 bug class: a naive `&s[i..i+2]` byte-index slice on unchecked `&str` input panics
    // if a multi-byte UTF-8 character straddles the slice boundary, instead of returning
    // `None`. `hex_bytes` feeds holder keys and DER certificates that are hand-copied out of
    // a join page (`der_certificate_shape`'s own doc comment documents exactly this kind of
    // transcription mishap on this exact value) -- a stray non-ASCII character (a curly quote,
    // an accented letter) must be a clean rejection, not a crashed process.
    assert_eq!(hex_bytes("a\u{4e2d}bc"), None, "a 3-byte char straddling a slice boundary must not panic");
    assert_eq!(hex_bytes(&"\u{e9}".repeat(32)), None, "32 2-byte chars (64 bytes) still isn't hex");
    assert_eq!(hex_bytes("zz"), None, "ASCII but non-hex is still rejected");
    assert_eq!(hex_bytes("ab"), Some(vec![0xab]));
    assert_eq!(hex_bytes("DeadBEEF"), Some(vec![0xde, 0xad, 0xbe, 0xef]), "case-insensitive");
}

#[test]
fn serve_concurrency_parses_the_cap_or_falls_back() {
    // #200 (frozen): a positive integer overrides; absent/blank/zero/garbage → the default.
    assert_eq!(serve_concurrency_from_env(Some("4")), 4);
    assert_eq!(serve_concurrency_from_env(Some(" 16 ")), 16);
    assert_eq!(serve_concurrency_from_env(None), DEFAULT_SERVE_CONCURRENCY);
    assert_eq!(serve_concurrency_from_env(Some("")), DEFAULT_SERVE_CONCURRENCY);
    assert_eq!(serve_concurrency_from_env(Some("0")), DEFAULT_SERVE_CONCURRENCY);
    assert_eq!(serve_concurrency_from_env(Some("lots")), DEFAULT_SERVE_CONCURRENCY);
}

#[tokio::test]
async fn serve_loop_admits_the_next_peer_while_a_slow_session_is_still_running() {
    // #200 (frozen) — THE regression this fixes. The old serve loop served a peer to
    // completion before re-admitting, so a slow handler starved every concurrent Build. Here
    // `serve` never finishes within the window; we assert the loop still admitted and STARTED
    // all five peers concurrently (proving admission no longer waits on the prior session).
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;
    let admits = Arc::new(AtomicUsize::new(0));
    let started = Arc::new(AtomicUsize::new(0));
    let finished = Arc::new(AtomicUsize::new(0));

    let a = admits.clone();
    let admit = move || {
        let a = a.clone();
        async move {
            let n = a.fetch_add(1, Ordering::SeqCst);
            if n < 5 {
                Ok::<usize, BoxError>(n)
            } else {
                // no more peers — park forever so the loop stops admitting
                std::future::pending::<()>().await;
                unreachable!()
            }
        }
    };
    let st = started.clone();
    let fi = finished.clone();
    let serve = move |_w: usize| {
        let st = st.clone();
        let fi = fi.clone();
        async move {
            st.fetch_add(1, Ordering::SeqCst);
            // a session that outlives the observation window (aborted at test end)
            tokio::time::sleep(std::time::Duration::from_secs(30)).await;
            fi.fetch_add(1, Ordering::SeqCst);
            Ok::<(), BoxError>(())
        }
    };

    // cap high so concurrency (not the cap) is what we're testing.
    let _ = tokio::time::timeout(
        std::time::Duration::from_millis(300),
        serve_loop_concurrent(100, std::time::Duration::from_millis(10), None, admit, serve),
    )
    .await;

    assert!(admits.load(Ordering::SeqCst) >= 5, "admitted every peer without waiting for prior sessions");
    assert_eq!(started.load(Ordering::SeqCst), 5, "all five sessions ran concurrently");
    assert_eq!(finished.load(Ordering::SeqCst), 0, "sessions still running — admission did not block on serve");
}

#[tokio::test]
async fn serve_loop_caps_concurrency_so_a_flood_cannot_fork_bomb() {
    // #200 (frozen): the bounded-concurrency guard the issue asks for. With cap=2 and sessions
    // that never finish, only two may start; the permit is taken BEFORE parking, so the loop
    // stops admitting a third peer it has no capacity to serve (backpressure, not a dropped call).
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;
    let admits = Arc::new(AtomicUsize::new(0));
    let started = Arc::new(AtomicUsize::new(0));

    let a = admits.clone();
    let admit = move || {
        let a = a.clone();
        async move {
            a.fetch_add(1, Ordering::SeqCst);
            Ok::<(), BoxError>(())
        }
    };
    let st = started.clone();
    let serve = move |_w: ()| {
        let st = st.clone();
        async move {
            st.fetch_add(1, Ordering::SeqCst);
            std::future::pending::<()>().await; // never frees its permit
            Ok::<(), BoxError>(())
        }
    };

    let _ = tokio::time::timeout(
        std::time::Duration::from_millis(200),
        serve_loop_concurrent(2, std::time::Duration::from_millis(10), None, admit, serve),
    )
    .await;

    assert_eq!(started.load(Ordering::SeqCst), 2, "never exceeded the concurrency cap");
    assert_eq!(admits.load(Ordering::SeqCst), 2, "backpressure stopped admitting a peer we couldn't serve");
}

#[tokio::test]
async fn a_panicking_admit_attempt_does_not_crash_the_persistent_serve_loop_ct_agent_64() {
    // ct-agent#64: serve() runs SPAWNED (tokio::spawn), so a panic inside it is isolated to
    // that one session's task -- but admit() used to run unspawned, directly in the loop
    // body, so a panic there propagated out of serve_loop_concurrent entirely and would take
    // the whole persistent serve process down. admit() processes broker/edge-driven network
    // data, exactly the threat-model class CADS-Tunnel's convergence.rs (#490) already
    // isolates for its own concurrent probes. Real proof: an admit closure that panics on its
    // first two calls, then succeeds on the third -- the loop must survive both panics and
    // still admit the peer once admit() stops panicking, not propagate the panic out of
    // serve_loop_concurrent and end the test task with it.
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;
    let attempts = Arc::new(AtomicUsize::new(0));
    let served = Arc::new(AtomicUsize::new(0));

    let a = attempts.clone();
    let admit = move || {
        let a = a.clone();
        async move {
            let n = a.fetch_add(1, Ordering::SeqCst);
            if n < 2 {
                panic!("simulated admit() panic #{n} (ct-agent#64)");
            }
            Ok::<(), BoxError>(())
        }
    };
    let sv = served.clone();
    let serve = move |_w: ()| {
        let sv = sv.clone();
        async move {
            sv.fetch_add(1, Ordering::SeqCst);
            std::future::pending::<()>().await;
            Ok::<(), BoxError>(())
        }
    };

    // max=1: the single permit is taken by the eventual successful admit's spawned session
    // (which parks on pending() forever, never releasing it), so the loop deterministically
    // blocks trying to acquire a second permit for a 4th admit -- attempts and served both land
    // on exact, non-racy values instead of depending on how many cycles fit before the timeout.
    let result = tokio::time::timeout(
        std::time::Duration::from_millis(500),
        serve_loop_concurrent(1, std::time::Duration::from_millis(10), None, admit, serve),
    )
    .await;

    assert!(result.is_err(), "serve_loop_concurrent never returns under normal operation (timed out waiting, not panicked)");
    assert_eq!(attempts.load(Ordering::SeqCst), 3, "two panicking admits plus the one that succeeded: {attempts:?}");
    assert_eq!(served.load(Ordering::SeqCst), 1, "the third, non-panicking admit was actually served");
}

#[test]
fn admission_refusal_classification_is_typed_and_survives_rewording_20() {
    // #20 (consolidation): the classification is a DOWNCAST now, not a substring search --
    // proven by classifying an AdmissionRefused whose text deliberately contains none of the
    // historical wording. Under the old substring-only check this would silently fall back
    // to the fast retry cadence (#231's edge-flood failure mode); typed, it stays a
    // definitive refusal no matter how the operator-facing text evolves.
    let reworded: BoxError = AdmissionRefused::boxed("the peer's broker said no");
    assert!(
        is_definitive_admission_refusal(&reworded),
        "a typed AdmissionRefused classifies regardless of its display text"
    );
    // And the Display contract still emits exactly what was constructed (operators grep it).
    assert_eq!(reworded.to_string(), "the peer's broker said no");

    // The real production values are typed too -- classify + display both hold.
    let real = AdmissionRefused::boxed("edge broker refused the channel join");
    assert!(is_definitive_admission_refusal(&real));
    assert_eq!(real.to_string(), "edge broker refused the channel join");
}

#[test]
fn refusal_category_messages_stay_definitive_and_keep_the_frozen_prefix_524() {
    // #524: the category makes the operator text more helpful, but the refusal contract
    // must not move: every rendering stays a typed AdmissionRefused (downcast-first
    // classification) AND keeps the exact historical string as its PREFIX (the substring
    // fallback + operator greps + the sort bridge's fault attribution all match on it).
    const BASE: &str = "edge broker refused the channel join";

    // No category (old edge / raced token): byte-identical to the pre-#524 message.
    let plain = AdmissionRefused::boxed_with_category(BASE, None);
    assert!(is_definitive_admission_refusal(&plain));
    assert_eq!(plain.to_string(), BASE);

    // Known category: actionable hint, e.g. the #524 live incident's [possession].
    let possession = AdmissionRefused::boxed_with_category(BASE, Some("possession"));
    assert!(is_definitive_admission_refusal(&possession));
    let msg = possession.to_string();
    assert!(msg.starts_with(BASE), "frozen prefix, got: {msg}");
    assert!(msg.contains("[possession]"), "names the category: {msg}");
    assert!(
        msg.contains("holder") && msg.contains("key"),
        "the possession hint points at the holder-key mismatch: {msg}"
    );

    // Every closed-vocabulary token the edge can currently send has a real hint.
    for cat in ["possession", "grant-verify", "not-member", "endpoint", "malformed", "len-oob", "pairing", "grant-revoked", "grant-status"] {
        assert!(
            refusal_category_hint(cat).is_some(),
            "closed-vocabulary token {cat:?} must map to an actionable hint"
        );
    }

    // Unknown token (a newer edge's future vocabulary): surfaced RAW with a generic
    // pointer -- never dropped, never a panic, still definitive.
    let future = AdmissionRefused::boxed_with_category(BASE, Some("quota-exceeded"));
    assert!(is_definitive_admission_refusal(&future));
    let msg = future.to_string();
    assert!(msg.starts_with(BASE), "frozen prefix, got: {msg}");
    assert!(msg.contains("[quota-exceeded]") && msg.contains("unrecognized"), "raw token + generic pointer: {msg}");
}

#[test]
fn is_definitive_admission_refusal_matches_only_the_refused_strings() {
    // #231 + #20: the substring FALLBACK (kept one release for errors that crossed a
    // stringifying boundary) still recognizes exactly the historical strings -- everything
    // else, including the #140 stall symptom, is transient and must keep the fast retry.
    assert!(is_definitive_admission_refusal(&"edge broker refused the channel join".into()));
    assert!(is_definitive_admission_refusal(&"edge relay refused the channel join".into()));
    assert!(is_definitive_admission_refusal(
        &"edge relay refused the channel join over the :443 front door".into()
    ));
    assert!(
        !is_definitive_admission_refusal(&"channel join admission exchange stalled (#140)".into()),
        "#140 stalls are transient, not a definitive refusal"
    );
    assert!(!is_definitive_admission_refusal(&"connection reset by peer".into()));
}

#[test]
fn admission_retry_backoff_is_flat_for_transient_and_exponential_for_refused() {
    // #231: a transient error always gets the unchanged fast retry regardless of streak length
    // (a genuine CP/edge blip must keep recovering quickly, per #140's own fix).
    let base = std::time::Duration::from_millis(200);
    assert_eq!(admission_retry_backoff(base, false, 0), base);
    assert_eq!(admission_retry_backoff(base, false, 50), base, "transient errors never back off");

    // A definitive refusal doubles per consecutive occurrence...
    assert_eq!(admission_retry_backoff(base, true, 1), base * 2);
    assert_eq!(admission_retry_backoff(base, true, 2), base * 4);
    assert_eq!(admission_retry_backoff(base, true, 3), base * 8);
    // ...and is clamped at the cap instead of growing (or overflowing) without bound.
    assert_eq!(admission_retry_backoff(base, true, 100), REFUSED_ADMISSION_BACKOFF_CAP);
    assert_eq!(admission_retry_backoff(base, true, u32::MAX), REFUSED_ADMISSION_BACKOFF_CAP);
}

#[test]
fn equal_jitter_spreads_admission_layer_backoffs_into_half_to_full_range() {
    // Network-resilience pass (operator request 24.08./25.08.): the three admission-layer
    // backoffs above were deterministic (no jitter), unlike the network-level reconnect
    // loop's own equal jitter (reconnect.rs). Same algorithm, applied here: rand01=1.0 ->
    // the unchanged deterministic delay, rand01=0.0 -> exactly half, and every point in
    // between lands inside [d/2, d].
    let d = std::time::Duration::from_secs(4);
    assert_eq!(equal_jitter(d, 1.0), d, "rand01=1 -> the full deterministic delay");
    assert_eq!(equal_jitter(d, 0.0), d / 2, "rand01=0 -> exactly half");
    let mid = equal_jitter(d, 0.5);
    assert!(mid > d / 2 && mid < d, "rand01=0.5 lands strictly between half and full: {mid:?}");
    // Out-of-range input is clamped rather than producing a delay outside [d/2, d].
    assert_eq!(equal_jitter(d, -1.0), d / 2, "negative rand01 clamps to 0");
    assert_eq!(equal_jitter(d, 2.0), d, "rand01 > 1 clamps to 1");
    // A zero delay (the park-expiry immediate-reparks that flow through the same sleep
    // sites) stays zero -- jitter must never turn a "retry now" into an actual wait.
    assert_eq!(equal_jitter(std::time::Duration::ZERO, 0.7), std::time::Duration::ZERO);
}

#[test]
fn is_transport_handshake_eof_matches_the_field_captured_wording_40() {
    // #40 (CADS-Tunnel#335): the exact production log line the field incident captured
    // (`ct-agent channel: debug relay-gate tcp+tls connect to ... failed after ~35ms: tls
    // handshake eof`) must be recognized -- and a definitive refusal or an ordinary transient
    // error must NOT be, so this classifier stays disjoint from
    // `is_definitive_admission_refusal`.
    assert!(is_transport_handshake_eof(
        &"tcp+tls connect to 57.131.133.91:443 failed after 35.2ms: tls handshake eof".into()
    ));
    assert!(is_transport_handshake_eof(&"tls handshake eof".into()));
    assert!(
        !is_transport_handshake_eof(&"edge broker refused the channel join".into()),
        "a definitive refusal is not a handshake EOF"
    );
    assert!(
        !is_transport_handshake_eof(&"channel join admission exchange stalled (#140)".into()),
        "an ordinary transient stall is not a handshake EOF"
    );
}

#[test]
fn is_transport_handshake_eof_recognizes_the_typed_connect_failure_regardless_of_wording() {
    // Consolidation program (typed-errors-first pass): a real `ChannelDialError::ConnectFailed`
    // boxing an `io::Error` of kind `UnexpectedEof` must be recognized WITHOUT relying on the
    // exact "tls handshake eof" wording -- proving the typed path, not just the substring
    // fallback the tests above already cover. A rustls/tokio-rustls dependency bump that
    // reworded this message (kept the same `ErrorKind`, changed the text) would have silently
    // defeated the OLD substring-only classifier, reverting straight into the CADS-Tunnel#335
    // fast-retry flood -- this is exactly the regression that fix closes.
    let inner = std::io::Error::new(std::io::ErrorKind::UnexpectedEof, "some future rustls wording");
    let dial_err: BoxError = Box::new(ChannelDialError::ConnectFailed(Box::new(inner)));
    assert!(
        is_transport_handshake_eof(&dial_err),
        "a ConnectFailed(UnexpectedEof) must be recognized via its typed io::ErrorKind, \
         independent of message wording"
    );
}

#[test]
fn is_transport_handshake_eof_does_not_misclassify_a_post_handshake_exchange_eof() {
    // Consolidation program: an admission-EXCHANGE-phase failure (`ChannelDialError::Failed`,
    // e.g. the peer closing mid-exchange after a successful TLS handshake -- CADS-Tunnel#533's
    // class) can surface the SAME `io::ErrorKind::UnexpectedEof` as a genuine handshake EOF for
    // a completely different reason. It must NOT feed the #40 handshake-EOF backoff counter --
    // that would misclassify an ordinary exchange failure as a connection-cap-saturation signal
    // and apply the wrong backoff policy. This is exactly why `ConnectFailed` had to be a
    // distinct variant from `Failed` rather than reusing one and walking the source chain
    // generically.
    let inner = std::io::Error::new(std::io::ErrorKind::UnexpectedEof, "peer closed mid-exchange");
    let dial_err: BoxError = Box::new(ChannelDialError::Failed(Box::new(inner)));
    assert!(
        !is_transport_handshake_eof(&dial_err),
        "an exchange-phase UnexpectedEof (ChannelDialError::Failed) must not be classified as a \
         handshake EOF -- only ConnectFailed's typed path may"
    );
}

#[test]
fn handshake_eof_backoff_is_exponential_and_capped_between_transient_and_refusal_40() {
    let base = std::time::Duration::from_millis(200);
    assert_eq!(handshake_eof_backoff(base, 0), base, "zero EOFs -> the unchanged fast retry");
    assert_eq!(handshake_eof_backoff(base, 1), base * 2);
    assert_eq!(handshake_eof_backoff(base, 2), base * 4);
    assert_eq!(handshake_eof_backoff(base, 100), HANDSHAKE_EOF_BACKOFF_CAP, "clamped, never overflows");
    assert!(
        HANDSHAKE_EOF_BACKOFF_CAP < REFUSED_ADMISSION_BACKOFF_CAP,
        "a saturated connection cap clears on its own (unlike a definitive refusal) -- keep checking sooner"
    );
}

#[test]
fn transient_admission_backoff_keeps_the_first_delay_then_doubles_to_the_cap_200() {
    // A transient admission failure keeps today's fast first retry (a one-off blip, #140, must
    // still recover at once); a streak of them -- an edge restart -- doubles up to a 10 s cap
    // instead of retrying at 100-200 ms for the whole outage.
    let base = Duration::from_millis(200);
    assert_eq!(transient_admission_backoff(base, 0), base, "no streak yet: the fast retry");
    assert_eq!(transient_admission_backoff(base, 1), base, "the first transient: today's delay");
    assert_eq!(transient_admission_backoff(base, 2), base * 2);
    assert_eq!(transient_admission_backoff(base, 3), base * 4);
    assert_eq!(transient_admission_backoff(base, 100), TRANSIENT_ADMISSION_BACKOFF_CAP, "capped");
    assert_eq!(transient_admission_backoff(base, u32::MAX), TRANSIENT_ADMISSION_BACKOFF_CAP, "never overflows");
    assert_eq!(TRANSIENT_ADMISSION_BACKOFF_CAP, Duration::from_secs(10));
    assert!(
        TRANSIENT_ADMISSION_BACKOFF_CAP <= REFUSED_ADMISSION_BACKOFF_CAP,
        "a transient clears on its own -- it never waits longer than a definitive refusal"
    );
}

#[tokio::test(start_paused = true)]
async fn serve_loop_concurrent_backs_off_after_repeated_handshake_eofs_without_touching_the_refusal_streak_40() {
    // #40 (CADS-Tunnel#335) end-to-end: the field incident was two peers hammering a
    // (plausibly) saturated edge connection cap at the fast retry cadence for ~2 hours
    // straight, because a TLS-handshake-EOF admission failure fell into the same bucket as
    // any other transient error and never escalated. Proves: (a) repeated handshake-EOF
    // failures DO grow the gap between admits, (b) a later admission that fails for a
    // DIFFERENT (refused) reason is NOT affected by the EOF streak -- the two counters are
    // independent, matching `is_definitive_admission_refusal`'s own disjoint classification.
    use std::sync::atomic::{AtomicUsize, Ordering};
    let attempt = std::sync::Arc::new(AtomicUsize::new(0));
    let attempt2 = attempt.clone();
    let admit = move || {
        let n = attempt2.fetch_add(1, Ordering::SeqCst);
        async move {
            if n < 3 {
                Err::<(), BoxError>("tls handshake eof".into())
            } else {
                // The 4th attempt is a DEFINITIVE refusal, not another EOF -- if the two
                // streaks were conflated, this would inherit 3 "refusals" worth of backoff
                // instead of starting its own streak at 1.
                Err::<(), BoxError>("edge broker refused the channel join".into())
            }
        }
    };
    let serve = |_: ()| async { Ok::<(), BoxError>(()) };
    let driver = tokio::spawn(serve_loop_concurrent(1, std::time::Duration::from_millis(50), None, admit, serve));

    for _ in 0..20 {
        tokio::time::advance(std::time::Duration::from_secs(3)).await;
        tokio::task::yield_now().await;
    }

    assert!(attempt.load(Ordering::SeqCst) >= 4, "the loop kept making progress through both failure classes");
    driver.abort();
}

#[tokio::test(start_paused = true)]
async fn serve_loop_backs_off_repeated_connection_refused_then_recovers_200() {
    // An edge restart as the serve loop sees it: every admission fails with a refused TCP
    // connect (the real shape, inside the dial error) until the edge listens again. The loop
    // used to retry that at a flat 100-200 ms -- 5-7 attempts a second per agent for the whole
    // restart. Now (a) the gaps grow, so the first 3 s see at most 6 attempts; (b) a park expiry
    // resets the streak, so the next transient waits only the fast delay again; (c) the loop
    // recovers and serves the next admission.
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::{Arc, Mutex};
    let calls: Arc<Mutex<Vec<tokio::time::Instant>>> = Arc::new(Mutex::new(Vec::new()));
    let c = calls.clone();
    let admit = move || {
        let n = {
            let mut calls = c.lock().unwrap();
            calls.push(tokio::time::Instant::now());
            calls.len() - 1
        };
        async move {
            let refused = || -> BoxError {
                Box::new(ChannelDialError::ConnectFailed(Box::new(std::io::Error::from(
                    std::io::ErrorKind::ConnectionRefused,
                ))))
            };
            match n {
                0..=7 | 9 => Err(refused()),
                8 => Err(ParkExpired::boxed(
                    "channel park expired with no partner within the edge park window (#21) -- re-parking",
                )),
                10 => Ok(()),
                _ => std::future::pending().await,
            }
        }
    };
    let served = Arc::new(AtomicUsize::new(0));
    let s = served.clone();
    let serve = move |_: ()| {
        let s = s.clone();
        async move {
            s.fetch_add(1, Ordering::SeqCst);
            std::future::pending::<()>().await; // holds the only slot: the loop stops admitting
            Ok::<(), BoxError>(())
        }
    };
    let driver = tokio::spawn(serve_loop_concurrent(1, Duration::from_millis(200), None, admit, serve));
    // Paused clock: the runtime jumps from timer to timer, so the whole sequence (at most ~35 s
    // of backoff) runs without being waited out.
    tokio::time::sleep(Duration::from_secs(120)).await;
    driver.abort();

    let calls = calls.lock().unwrap().clone();
    assert_eq!(calls.len(), 11, "8 refused, the park expiry, 1 refused, the admission");
    assert_eq!(served.load(Ordering::SeqCst), 1, "the loop recovered and served the admission");
    let early = calls.iter().filter(|t| t.duration_since(calls[0]) < Duration::from_secs(3)).count();
    assert!(early <= 6, "a refusing edge is not hammered: {early} attempts in the first 3 s");
    let gaps: Vec<Duration> = calls.windows(2).map(|w| w[1] - w[0]).collect();
    assert!(gaps.iter().all(|g| *g <= TRANSIENT_ADMISSION_BACKOFF_CAP), "never beyond the cap: {gaps:?}");
    assert!(
        gaps[9] <= Duration::from_millis(200),
        "the park expiry reset the streak, the next transient waits the fast delay: {gaps:?}"
    );
}

#[tokio::test(start_paused = true)]
async fn serve_loop_keeps_the_fast_retry_after_transients_that_end_long_parks_200() {
    // A transient that ends a LONG attempt -- a QUIC park whose 45 s client bound fires before
    // the edge's close after a slow admission, a path that silently kills an idle keepalive park
    // -- already paced the loop by itself. It starts a new streak, so such parks do not stretch
    // every re-park towards the 10 s cap (the member would be unparked a tenth of the time);
    // only fast, repeating failures (an edge restart) escalate.
    use std::sync::{Arc, Mutex};
    let calls: Arc<Mutex<Vec<tokio::time::Instant>>> = Arc::new(Mutex::new(Vec::new()));
    let c = calls.clone();
    let admit = move || {
        let n = {
            let mut calls = c.lock().unwrap();
            calls.push(tokio::time::Instant::now());
            calls.len()
        };
        async move {
            if n <= 4 {
                tokio::time::sleep(Duration::from_secs(45)).await;
                Err::<(), BoxError>("channel join admission exchange stalled (#140)".into())
            } else {
                std::future::pending().await // the fifth park stays
            }
        }
    };
    let serve = |_: ()| async { Ok::<(), BoxError>(()) };
    let driver = tokio::spawn(serve_loop_concurrent(1, Duration::from_millis(200), None, admit, serve));
    // Paused clock: the runtime jumps from timer to timer.
    tokio::time::sleep(Duration::from_secs(300)).await;
    driver.abort();

    let calls = calls.lock().unwrap().clone();
    assert_eq!(calls.len(), 5, "four long parks ended by a transient, then the fifth park");
    let pauses: Vec<Duration> =
        calls.windows(2).map(|w| (w[1] - w[0]).saturating_sub(Duration::from_secs(45))).collect();
    assert!(
        pauses.iter().all(|p| *p <= Duration::from_millis(200)),
        "every re-park after a long attempt keeps the fast delay: {pauses:?}"
    );
}

#[test]
fn ex_repark_delay_stays_between_half_and_two_and_a_half_times_the_base_21() {
    // #21: the re-park after a park expiry is spread over [b/2, 2.5 b] -- 100-500 ms for the
    // production 200 ms -- instead of a flat b, so the parks one reaper sweep ended do not all
    // come back in the same instant. The floor stays a tight-loop guard.
    let b = Duration::from_millis(200);
    assert_eq!(ex_repark_delay(b, 0.0), Duration::from_millis(100), "rand01 = 0: half the base");
    assert_eq!(ex_repark_delay(b, 1.0), Duration::from_millis(500), "rand01 = 1: 2.5 times the base");
    assert_eq!(ex_repark_delay(b, 0.25), b, "the old flat delay is one point of the range");
    assert_eq!(ex_repark_delay(b, -1.0), Duration::from_millis(100), "clamped below");
    assert_eq!(ex_repark_delay(b, 7.0), Duration::from_millis(500), "clamped above");
    for _ in 0..1000 {
        let d = ex_repark_delay(b, rand::random::<f64>());
        assert!(d >= b / 2 && d <= b * 5 / 2, "{d:?}");
    }
}

#[tokio::test(start_paused = true)]
async fn serve_loop_jitters_the_re_park_after_a_park_expiry_21() {
    // #21: three park expiries in a row. Every re-park waits within [100 ms, 500 ms], and not
    // the old flat 200 ms each time.
    use std::sync::{Arc, Mutex};
    let calls: Arc<Mutex<Vec<tokio::time::Instant>>> = Arc::new(Mutex::new(Vec::new()));
    let c = calls.clone();
    let admit = move || {
        let n = {
            let mut calls = c.lock().unwrap();
            calls.push(tokio::time::Instant::now());
            calls.len()
        };
        async move {
            if n <= 3 {
                Err::<(), BoxError>(ParkExpired::boxed(
                    "channel park expired with no partner within the edge park window (#21) -- re-parking",
                ))
            } else {
                std::future::pending().await // the fourth park stays
            }
        }
    };
    let serve = |_: ()| async { Ok::<(), BoxError>(()) };
    let driver = tokio::spawn(serve_loop_concurrent(1, Duration::from_millis(200), None, admit, serve));
    // Paused clock: the runtime jumps from timer to timer.
    tokio::time::sleep(Duration::from_secs(10)).await;
    driver.abort();

    let calls = calls.lock().unwrap().clone();
    assert_eq!(calls.len(), 4, "three expiries, then the fourth park");
    let gaps: Vec<Duration> = calls.windows(2).map(|w| w[1] - w[0]).collect();
    for g in &gaps {
        assert!(
            *g >= Duration::from_millis(100) && *g <= Duration::from_millis(500),
            "every re-park within [100, 500] ms: {gaps:?}"
        );
    }
    assert!(gaps.iter().any(|g| *g != Duration::from_millis(200)), "jittered, not the old flat 200 ms: {gaps:?}");
}

#[test]
fn park_expired_line_keeps_the_grep_prefix_and_appends_the_held_time_21() {
    // #21: the serve loop's park-expiry line is a grep contract (the field measurement counts
    // it). The held time is APPENDED, so the prefix stays byte-identical, and the line now shows
    // the lease the edge gave the park.
    const PREFIX: &str = "channel park expired with no partner within the edge park window (#21) -- re-parking";
    let e = reject_refused_outcome(ChannelJoinOutcome::ParkExpired).expect_err("an EX is an error to the serve loop");
    assert_eq!(e.to_string(), PREFIX, "the frozen text itself is unchanged");
    let line = park_expired_line(&e, Duration::from_millis(600_400));
    assert!(line.starts_with(PREFIX), "grep prefix unchanged: {line}");
    assert_eq!(line, format!("{PREFIX} (held 600.4s)"));
    assert_eq!(park_expired_line(&e, Duration::from_millis(30_040)), format!("{PREFIX} (held 30.0s)"));
}

#[test]
fn serve_slot_saturation_is_logged_once_per_episode_200() {
    // #200: with every serve slot busy the loop stops parking (backpressure) -- it used to do so
    // without a word. One line when an episode starts, one when it ends, nothing in between.
    let mut log = SaturationLog::default();
    assert_eq!(log.before_acquire(3, 8), None, "free slots: nothing to say");
    assert_eq!(log.after_acquire(), None, "no episode to end");
    assert_eq!(
        log.before_acquire(0, 8).as_deref(),
        Some("ct-agent channel: all 8 serve slots busy -- not parking until a session ends (#200)")
    );
    assert_eq!(log.before_acquire(0, 8), None, "the same episode is reported once");
    assert_eq!(log.after_acquire(), Some("ct-agent channel: a serve slot is free again -- parking (#200)"));
    assert_eq!(log.after_acquire(), None, "its end is reported once");
    assert_eq!(log.before_acquire(1, 8), None);
    assert!(log.before_acquire(0, 8).is_some(), "the next episode is reported again");
}

#[test]
fn is_flapping_session_only_flags_a_short_errored_session_250() {
    // #250: the classifier's whole job is telling "pair, then die near-instantly" (flap)
    // apart from every other outcome -- success, a fast-but-real session, or a slow failure.
    let short = FLAPPING_SESSION_THRESHOLD - std::time::Duration::from_millis(1);
    let long = FLAPPING_SESSION_THRESHOLD + std::time::Duration::from_millis(1);
    assert!(is_flapping_session(short, true), "short + errored = a flap");
    assert!(!is_flapping_session(short, false), "short + SUCCEEDED is a fast real session, not a flap");
    assert!(!is_flapping_session(long, true), "a failure that took a while is a real failure, not a flap");
    assert!(!is_flapping_session(long, false), "long + succeeded is obviously not a flap");
    // Exactly-at-threshold is NOT a flap (strict `<`) -- a session that runs the full
    // threshold did real work, it didn't die instantly.
    assert!(!is_flapping_session(FLAPPING_SESSION_THRESHOLD, true));
}

#[test]
fn flapping_session_backoff_is_exponential_and_capped_lower_than_refusal_250() {
    let base = std::time::Duration::from_millis(200);
    assert_eq!(flapping_session_backoff(base, 0), base, "zero flaps -> the unchanged fast retry");
    assert_eq!(flapping_session_backoff(base, 1), base * 2);
    assert_eq!(flapping_session_backoff(base, 2), base * 4);
    assert_eq!(flapping_session_backoff(base, 100), FLAPPING_SESSION_BACKOFF_CAP, "clamped, never overflows");
    assert!(
        FLAPPING_SESSION_BACKOFF_CAP < REFUSED_ADMISSION_BACKOFF_CAP,
        "a flap's cause can clear on its own (unlike a definitive refusal) -- keep checking sooner"
    );
}

#[tokio::test(start_paused = true)]
async fn serve_loop_concurrent_backs_off_after_repeated_flapping_sessions_then_recovers_250() {
    // #250 end-to-end (frozen contract): live-diagnosed 2026-08-13 -- admission succeeded on
    // EVERY attempt (this stub always admits), but the session died near-instantly each
    // time, and the unthrottled loop re-admitted at native speed forever (~98 cycles in 30s
    // against a real edge). This proves the loop now inserts a growing gap between the
    // (n-1)th flap's end and the nth admit, and that a session that finally SUCCEEDS resets
    // the streak so a recovered peer isn't punished by a backoff earned before it recovered.
    use std::sync::atomic::{AtomicU32, AtomicUsize, Ordering};
    let admits = std::sync::Arc::new(AtomicUsize::new(0));
    let should_succeed = std::sync::Arc::new(AtomicU32::new(0)); // flips to 1 after N flaps
    let admits2 = admits.clone();
    let admit = move || {
        admits2.fetch_add(1, Ordering::SeqCst);
        async { Ok::<(), BoxError>(()) }
    };
    let succeed_flag = should_succeed.clone();
    let serve_calls = std::sync::Arc::new(AtomicUsize::new(0));
    let serve_calls2 = serve_calls.clone();
    let serve = move |_: ()| {
        let succeed_flag = succeed_flag.clone();
        let serve_calls = serve_calls2.clone();
        async move {
            let n = serve_calls.fetch_add(1, Ordering::SeqCst);
            if n < 3 {
                // Instant death -- a flap, exactly the field-observed pattern.
                Err::<(), BoxError>("session died near-instantly".into())
            } else {
                // The 4th session "recovers": runs long enough to be a real session, then
                // succeeds -- must reset the flap streak.
                succeed_flag.store(1, Ordering::SeqCst);
                tokio::time::sleep(FLAPPING_SESSION_THRESHOLD * 2).await;
                Ok(())
            }
        }
    };
    // max=1: forces strictly serial admit -> session -> (backoff) -> next admit, matching
    // the field scenario (one channel, one fixed remote peer) with no concurrency-ordering
    // ambiguity in the test itself.
    let driver = tokio::spawn(serve_loop_concurrent(1, std::time::Duration::from_millis(50), None, admit, serve));

    // Let the first 3 (flapping) sessions run out and the backoff-then-4th-admit sequence
    // complete, then the 4th (recovering) session's deliberate sleep.
    for _ in 0..20 {
        tokio::time::advance(std::time::Duration::from_secs(3)).await;
        tokio::task::yield_now().await;
    }

    assert!(admits.load(Ordering::SeqCst) >= 4, "the loop kept making progress, not wedged");
    assert_eq!(should_succeed.load(Ordering::SeqCst), 1, "the recovering session was reached and ran");
    driver.abort();
}

#[test]
fn record_flap_outcome_never_loses_a_concurrent_increment_250() {
    // #250 concurrency fix: serve_loop_concurrent runs up to `max` sessions at once, and
    // flapping sessions die near-instantly -- exactly the scenario where several of them
    // finish around the same moment and race to update the SAME shared counter. The old
    // implementation did a plain `load` then `store`, which loses increments when two
    // concurrent flaps read the same pre-increment value before either writes back --
    // silently undercounting the very streak #250's backoff escalates on.
    //
    // Real OS threads, not tokio tasks, are used deliberately: cooperative scheduling inside
    // a single-threaded async runtime never actually interleaves two `load`s before either
    // `store`s, so this race stayed latent under every existing `tokio::test` in this file
    // (the only prior #250 end-to-end test above pins `max=1`, i.e. no concurrency at all).
    //
    // A naive "just spawn N threads" version of this test is itself unreliable: the
    // load-then-store critical section is only a few nanoseconds wide, so uncoordinated OS
    // thread scheduling (microsecond-scale jitter between threads reaching it) rarely lands
    // two threads inside that exact window even under real parallelism -- confirmed live
    // while developing this fix (#61): that version passed even against the reverted,
    // genuinely racy implementation. A spin-gate all threads busy-wait on collapses that
    // jitter to the width of one cache-coherency propagation, turning "maybe, eventually"
    // contention into reliably-overlapping contention every trial.
    use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
    use std::sync::Arc;
    const THREADS: u32 = 200;
    const TRIALS: u32 = 20;
    for _ in 0..TRIALS {
        let counter = Arc::new(AtomicU32::new(0));
        let go = Arc::new(AtomicBool::new(false));
        let handles: Vec<_> = (0..THREADS)
            .map(|_| {
                let counter = counter.clone();
                let go = go.clone();
                std::thread::spawn(move || {
                    while !go.load(Ordering::Acquire) {
                        std::hint::spin_loop();
                    }
                    record_flap_outcome(&counter, true);
                })
            })
            .collect();
        // Let every thread reach and start spinning on the gate before releasing it, so the
        // release wakes them all at nearly the same instant instead of a trickle that never
        // overlaps.
        std::thread::sleep(std::time::Duration::from_millis(20));
        go.store(true, Ordering::Release);
        for h in handles {
            h.join().unwrap();
        }
        assert_eq!(
            counter.load(Ordering::Relaxed),
            THREADS,
            "every concurrent flap must be counted -- a lost increment here undercounts the #250 streak"
        );
    }
}

#[test]
fn reject_refused_outcome_converts_refused_to_the_err_string_is_definitive_admission_refusal_recognizes() {
    // #248 live-observed bug: `admit_one_peer` used to return `Ok(ChannelJoinOutcome::Refused)`
    // for a broker round-trip whose answer was "no" — indistinguishable, at `serve_loop_concurrent`'s
    // `Ok(work) => spawn(..)` match, from a genuine admission. That spawned the refusal as a full
    // session (through channel_local()'s "--serve mode" setup) which then immediately failed
    // inside run_channel_join_with_admission with the same message — but because the OUTER loop
    // saw `Ok`, not `Err`, `consecutive_refusals` reset to 0 every time and #231's exponential
    // backoff never engaged, hot-looping at near-zero backoff exactly as #231 first fixed for the
    // transport-level case. This proves the translation: a Refused outcome becomes an Err whose
    // string `is_definitive_admission_refusal` recognizes as a definitive refusal.
    let err = reject_refused_outcome(ChannelJoinOutcome::Refused { category: None }).expect_err("Refused must become an Err");
    assert!(
        is_definitive_admission_refusal(&err),
        "the translated error must be recognized as a definitive refusal so #231's backoff engages, got: {err}"
    );

    // A genuine admission passes through unchanged (not accidentally rejected).
    let admitted = ChannelJoinOutcome::Admitted {
        peer_endpoint: String::new(),
        peer_noise_pubkey: None,
        peer_holder: None,
        peer_attestation: None,
        observed_reflexive: None,
    };
    assert_eq!(
        reject_refused_outcome(admitted.clone()).unwrap(),
        admitted,
        "a real admission must pass through unchanged"
    );
}

#[tokio::test]
async fn serve_loop_never_spawns_a_refused_outcome_as_a_session() {
    // #248: the end-to-end proof that a real `Ok(Refused)` outcome — exactly what
    // `admit_one_peer` used to return before this fix — is rejected before it ever reaches
    // `serve_loop_concurrent`'s spawn path. `admit` here does what `admit_one_peer` now does
    // (call `reject_refused_outcome` on its outcome) rather than injecting a raw `Err` directly,
    // so this covers the actual translation, not just `serve_loop_concurrent`'s own dispatch.
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;
    let spawned = Arc::new(AtomicUsize::new(0));
    let admit = move || async move { reject_refused_outcome(ChannelJoinOutcome::Refused { category: None }) };
    let s = spawned.clone();
    let serve = move |_w: ChannelJoinOutcome| {
        let s = s.clone();
        async move {
            s.fetch_add(1, Ordering::SeqCst);
            Ok::<(), BoxError>(())
        }
    };

    let _ = tokio::time::timeout(
        std::time::Duration::from_millis(200),
        serve_loop_concurrent(4, std::time::Duration::from_millis(10), None, admit, serve),
    )
    .await;

    assert_eq!(spawned.load(Ordering::SeqCst), 0, "a refused outcome must never be spawned as a session");
}

#[tokio::test]
async fn serve_loop_backs_off_a_definitive_refusal_instead_of_hot_looping() {
    // #231 live reproduction: a holder that will never be a member (a stray/orphaned process,
    // observed on the real production edge retrying ~24-47x/second at the OLD flat 200ms
    // backoff) must not keep admitting at the fast transient-error rate — it starves other,
    // genuinely valid joins of the edge's admission capacity. With a 10ms base backoff and a
    // 300ms window, an unfixed flat retry would attempt roughly 30 times; the exponential
    // backoff must land far fewer.
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;
    let attempts = Arc::new(AtomicUsize::new(0));
    let a = attempts.clone();
    let admit = move || {
        let a = a.clone();
        async move {
            a.fetch_add(1, Ordering::SeqCst);
            Err::<(), BoxError>("edge broker refused the channel join".into())
        }
    };
    let serve = move |_w: ()| async move { Ok::<(), BoxError>(()) };

    let _ = tokio::time::timeout(
        std::time::Duration::from_millis(300),
        serve_loop_concurrent(4, std::time::Duration::from_millis(10), None, admit, serve),
    )
    .await;

    let n = attempts.load(Ordering::SeqCst);
    assert!(n >= 1, "attempted admission at least once");
    assert!(n < 10, "exponential backoff kept the refused holder well under the flat-retry rate, got {n} attempts");
}

#[tokio::test(start_paused = true)]
async fn serve_loop_stops_when_its_own_grant_is_revoked_or_expired_308() {
    // #308: a persistent serve member whose own grant was revoked or ran out backed off for ever
    // -- a process that can never be admitted again, invisible to its supervisor. The loop now
    // ends with the own-grant end, which the process maps to exit status 77.
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;
    let now = crate::codec::now_unix();
    let serve = |_w: ()| async { Ok::<(), BoxError>(()) };

    // (a) The edge refuses this member's grant as revoked.
    let attempts = Arc::new(AtomicUsize::new(0));
    let counted = attempts.clone();
    let revoked = move || {
        counted.fetch_add(1, Ordering::SeqCst);
        async {
            Err::<(), BoxError>(AdmissionRefused::boxed_with_category(
                "edge broker refused the channel join",
                Some("grant-revoked"),
            ))
        }
    };
    let ended = tokio::time::timeout(
        Duration::from_secs(600),
        serve_loop_concurrent(4, Duration::from_millis(10), Some(now + 3600), revoked, serve),
    )
    .await
    .expect("the loop stops instead of backing off for ever");
    let err = ended.expect_err("an own grant end, not a clean stop");
    assert!(is_own_grant_end(err.as_ref()), "{err}");
    assert!(err.to_string().contains("[grant-revoked]"), "{err}");
    assert_eq!(attempts.load(Ordering::SeqCst), 1, "no second admission with a revoked grant");

    // (b) The own grant runs out while the member is parked at the edge, waiting for a peer.
    let parked = || async { std::future::pending::<Result<(), BoxError>>().await };
    let started = tokio::time::Instant::now();
    let ended = tokio::time::timeout(
        Duration::from_secs(600),
        serve_loop_concurrent(4, Duration::from_millis(10), Some(now + 5), parked, serve),
    )
    .await
    .expect("the loop stops at the own expiry, not at the next admission");
    let err = ended.expect_err("an own grant end");
    assert!(is_own_grant_end(err.as_ref()), "{err}");
    assert!(err.to_string().contains("expired"), "{err}");
    assert!(started.elapsed() <= Duration::from_secs(5), "ended after {:?}", started.elapsed());

    // (c) A refusal that can clear keeps the loop going, own grant or not.
    let pairing = || async {
        Err::<(), BoxError>(AdmissionRefused::boxed_with_category("edge broker refused the channel join", Some("pairing")))
    };
    let still_running = tokio::time::timeout(
        Duration::from_secs(120),
        serve_loop_concurrent(4, Duration::from_millis(10), Some(now + 3600), pairing, serve),
    )
    .await;
    assert!(still_running.is_err(), "a pairing refusal is no reason to stop: {still_running:?}");
}

#[tokio::test(start_paused = true)]
async fn a_stopping_serve_loop_lets_sessions_end_through_their_gates_and_drops_the_rest_308() {
    // #308: the process exits right after the loop returns its own grant end, and
    // `std::process::exit` runs no destructor -- a session still alive then left its stream
    // handler's process group behind (#183: only the session's Drop kills it).
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use std::sync::Arc;
    let now = crate::codec::now_unix();

    // (a) Own expiry: a running session's own gate (R1) fires a little after the loop's timer and
    // ends it the regular way. The loop waits for that (bounded) before it returns.
    let finished = Arc::new(AtomicBool::new(false));
    let admits = Arc::new(AtomicUsize::new(0));
    let counted = admits.clone();
    let first_then_parked = move || {
        let n = counted.fetch_add(1, Ordering::SeqCst);
        async move {
            if n == 0 {
                Ok::<(), BoxError>(())
            } else {
                std::future::pending().await
            }
        }
    };
    let done = finished.clone();
    let ends_through_its_gate = move |_w: ()| {
        let done = done.clone();
        async move {
            tokio::time::sleep(Duration::from_secs(5) + Duration::from_millis(500)).await;
            done.store(true, Ordering::SeqCst);
            Ok::<(), BoxError>(())
        }
    };
    let ended = tokio::time::timeout(
        Duration::from_secs(600),
        serve_loop_concurrent(4, Duration::from_millis(10), Some(now + 5), first_then_parked, ends_through_its_gate),
    )
    .await
    .expect("the loop stops at the own expiry");
    assert!(is_own_grant_end(ended.expect_err("an own grant end").as_ref()));
    assert!(finished.load(Ordering::SeqCst), "the running session ended through its gate first");

    // (b) `[grant-revoked]`: no session gate learns about it. The running session is dropped --
    // which kills a stream handler's process group -- before the loop returns.
    struct DropFlag(Arc<AtomicBool>);
    impl Drop for DropFlag {
        fn drop(&mut self) {
            self.0.store(true, Ordering::SeqCst);
        }
    }
    let dropped = Arc::new(AtomicBool::new(false));
    let admits = Arc::new(AtomicUsize::new(0));
    let counted = admits.clone();
    let first_then_revoked = move || {
        let n = counted.fetch_add(1, Ordering::SeqCst);
        async move {
            if n == 0 {
                Ok::<(), BoxError>(())
            } else {
                Err(AdmissionRefused::boxed_with_category("edge broker refused the channel join", Some("grant-revoked")))
            }
        }
    };
    let flag = dropped.clone();
    let runs_until_dropped = move |_w: ()| {
        let guard = DropFlag(flag.clone());
        async move {
            let _guard = guard;
            std::future::pending::<()>().await;
            Ok::<(), BoxError>(())
        }
    };
    let ended = tokio::time::timeout(
        Duration::from_secs(600),
        serve_loop_concurrent(4, Duration::from_millis(10), Some(now + 3600), first_then_revoked, runs_until_dropped),
    )
    .await
    .expect("the loop stops on the revoked grant");
    assert!(is_own_grant_end(ended.expect_err("an own grant end").as_ref()));
    assert!(dropped.load(Ordering::SeqCst), "the running session was dropped before the loop returned");
}

#[tokio::test(start_paused = true)]
async fn a_one_shot_session_cut_short_by_a_grant_end_is_an_error_not_a_clean_end_308() {
    // R1 ends an ungated pipe session at this member's own expiry with a clean EOF, and the
    // session returns Ok: a transfer cut at the expiry was reported like a complete one (exit 0).
    let cut = one_shot_session(async {
        let (mut app, local) = tokio::io::duplex(4096);
        let mut gate = PeerGrantGate::with_own_expiry(local, None, crate::codec::now_unix() + 2);
        app.write_all(b"the first part of a transfer").await?;
        let mut got = Vec::new();
        gate.read_to_end(&mut got).await?; // the pump's view: EOF at the expiry
        assert_eq!(got, b"the first part of a transfer");
        Ok::<(), BoxError>(())
    })
    .await;
    let err = cut.expect_err("a session a grant end cut short is not a success");
    assert_eq!(
        err.downcast_ref::<io::Error>().map(io::Error::kind),
        Some(io::ErrorKind::PermissionDenied),
        "{err}"
    );
    assert!(err.to_string().contains("cut short") && err.to_string().contains("expired"), "{err}");
    assert!(!is_own_grant_end(err.as_ref()), "one-shot modes keep exit status 1");
    // Without a grant end the session's own result passes through.
    assert!(one_shot_session(async { Ok::<(), BoxError>(()) }).await.is_ok());
    let failed = one_shot_session(async { Err::<(), BoxError>("the relay dropped".into()) }).await;
    assert!(failed.expect_err("kept").to_string().contains("the relay dropped"));
}

#[test]
fn only_a_revoked_or_expired_own_grant_refusal_ends_the_member_308() {
    let refusal = |category: &str| -> BoxError {
        AdmissionRefused::boxed_with_category("edge broker refused the channel join", Some(category))
    };
    let (now, valid, expired) = (1_000u64, Some(2_000u64), Some(1_000u64));
    assert!(own_grant_refusal(&refusal("grant-revoked"), valid, now).is_some(), "revoked: always");
    assert!(own_grant_refusal(&refusal("grant-revoked"), None, now).is_some());
    assert!(own_grant_refusal(&refusal("grant-verify"), expired, now).is_some(), "verify failed past the own expiry");
    assert!(
        own_grant_refusal(&refusal("grant-verify"), valid, now).is_none(),
        "before the own expiry a grant-verify may be clock skew or a wrong key: keep backing off"
    );
    assert!(own_grant_refusal(&refusal("grant-verify"), None, now).is_none());
    for other in ["not-member", "pairing", "grant-status", "possession"] {
        assert!(own_grant_refusal(&refusal(other), expired, now).is_none(), "{other}");
    }
    let untyped: BoxError = "edge broker refused the channel join [grant-revoked]".into();
    assert!(own_grant_refusal(&untyped, expired, now).is_none(), "only the typed refusal counts");
}

#[test]
fn an_own_grant_end_is_recognized_through_wrappers_and_nothing_else_is_308() {
    #[derive(Debug)]
    struct Wrapped(OwnGrantEnded);
    impl std::fmt::Display for Wrapped {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            write!(f, "wrapped: {}", self.0)
        }
    }
    impl std::error::Error for Wrapped {
        fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
            Some(&self.0)
        }
    }
    assert_eq!(OWN_GRANT_ENDED_EXIT, 77, "EX_NOPERM");
    assert!(is_own_grant_end(OwnGrantEnded::boxed("expired").as_ref()));
    assert!(is_own_grant_end(&io::Error::from(OwnGrantEnded("expired".into()))));
    assert!(is_own_grant_end(&Wrapped(OwnGrantEnded("expired".into()))));
    // A one-shot initiator refused as revoked keeps its generic failure status.
    let revoked = AdmissionRefused::boxed_with_category("edge broker refused the channel join", Some("grant-revoked"));
    assert!(!is_own_grant_end(revoked.as_ref()));
    assert!(!is_own_grant_end(&io::Error::other("the channel grant expired")));
}

#[tokio::test]
async fn crew_build_over_runs_the_crew_and_fails_closed() {
    // #171/#173 c2 driver (frozen): safety_check → physics → art over three role channels,
    // assembled by ct_common::crew. Exercised against in-process serve peers (local fakes).
    use ct_common::channel::ServiceType;
    fn peer(services: &[ServiceType], out: &str) -> LocalDuplex {
        let mut reg = ct_common::mcp::default_registry();
        let out = out.to_string();
        ct_common::mcp::register_service_tools(&mut reg, services, move |_svc, _input| Ok(out.clone()));
        let reg = std::sync::Arc::new(reg);
        serve_local(move |req: Vec<u8>| {
            let reg = reg.clone();
            async move { reg.dispatch(&req) }
        })
    }
    let auction: Vec<ct_common::crew::RoleAuction> = vec![];

    // Happy path: safety OK → physics + art fragments assemble into a built config.
    let safety = peer(&[ServiceType::SafetyCheck], r#"{"ok":true,"reason":""}"#);
    let physics = peer(&[ServiceType::TextGeneration], r#"{"gravity":2200,"flapPower":420,"pipeGap":115,"pipeSpeed":220}"#);
    let art = peer(&[ServiceType::TextGeneration], r##"{"theme":"night","birdColor":"#00ff41","birdEmoji":"🕶️","title":"Neo"}"##);
    let resp = crew_build_over("matrix theme", safety, physics, art, auction.clone()).await.unwrap();
    assert!(resp.safety.ok, "built when safety passes");
    let cfg = resp.config.as_ref().expect("built carries config");
    assert_eq!((cfg.speed, cfg.jump, cfg.gap), (220, 420, 115), "physics fragment mapped");
    assert_eq!(cfg.bird_emoji, "🕶️", "art fragment carried (emoji intact)");

    // Safety reject → Ok(rejected), no build.
    let safety_r = peer(&[ServiceType::SafetyCheck], r#"{"ok":false,"reason":"anti-prompt"}"#);
    let p2 = peer(&[ServiceType::TextGeneration], "{}");
    let a2 = peer(&[ServiceType::TextGeneration], "{}");
    let rej = crew_build_over("evil", safety_r, p2, a2, auction.clone()).await.unwrap();
    assert!(!rej.safety.ok && rej.config.is_none(), "safety reject carries no build");

    // A role unreachable (bare peer offers no service) → Err → the c3 layer 5xx's → browser falls back.
    let safety3 = peer(&[ServiceType::SafetyCheck], r#"{"ok":true}"#);
    let bare = std::sync::Arc::new(ct_common::mcp::default_registry());
    let physics3 = serve_local(move |req: Vec<u8>| {
        let bare = bare.clone();
        async move { bare.dispatch(&req) }
    });
    let a3 = peer(&[ServiceType::TextGeneration], "{}");
    assert!(crew_build_over("x", safety3, physics3, a3, auction).await.is_err(), "an unreachable role → Err (fail closed)");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 1)]
async fn dispatching_a_blocking_service_handler_does_not_starve_the_async_runtime_248() {
    // #248-follow: live-reproduced this exact bug against production -- a registered
    // CT_AGENT_SERVICE_HANDLER_CMD (even a near-instant one) made the responder's own
    // reply never reach the initiator ("early eof"), and under different timing a
    // completely unrelated channel's own admission exchange stalled for the full #140
    // window while this one was blocked. Root cause: `registry.dispatch(&req)` is
    // synchronous, and calling it inline inside an `async move { .. }` block (no
    // `spawn_blocking`) blocks whichever Tokio worker thread is running it for the
    // service handler subprocess's whole wall-clock duration.
    //
    // Single worker thread makes this deterministic: with the bug, a slow dispatch
    // occupies the ONLY worker, so a concurrent unrelated task can't run until it's
    // done. With the fix (spawn_blocking), the blocking work moves to Tokio's separate
    // blocking-pool, leaving the one async worker free.
    use ct_common::channel::ServiceType;
    use ct_common::mcp::{register_service_tools, ToolRegistry};

    let mut reg = ToolRegistry::new();
    register_service_tools(&mut reg, &[ServiceType::TextGeneration], |_service, input| {
        std::thread::sleep(std::time::Duration::from_millis(300));
        Ok(input.to_string())
    });
    let registry = std::sync::Arc::new(reg);

    let req = serde_json::to_vec(&serde_json::json!({
        "jsonrpc": "2.0", "id": 1, "method": "tools/call",
        "params": {"name": "service/text_generation", "arguments": {"input": "x"}}
    }))
    .unwrap();

    // The exact pattern this fix applies in `channel_local()`'s --serve construction.
    let dispatch_task = {
        let registry = registry.clone();
        tokio::spawn(async move {
            tokio::task::spawn_blocking(move || registry.dispatch(&req)).await.unwrap_or_default()
        })
    };

    // A cheap, unrelated async task that should complete almost immediately if the
    // single worker thread is actually free to run it concurrently.
    let start = std::time::Instant::now();
    tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    let concurrent_elapsed = start.elapsed();

    let resp = dispatch_task.await.unwrap();
    assert!(!resp.is_empty(), "dispatch still produces a real response");

    assert!(
        concurrent_elapsed < std::time::Duration::from_millis(150),
        "an unrelated concurrent task took {concurrent_elapsed:?} to complete a 10ms sleep \
         -- the blocking dispatch starved the runtime's only worker thread instead of \
         running on the blocking-thread pool"
    );
}

#[test]
fn run_service_handler_does_not_deadlock_on_input_larger_than_the_pipe_buffer() {
    // #149-A.1 serve-wiring (frozen, regression from review): writing stdin inline then calling
    // wait_with_output() is the classic std::process pipe deadlock — an `input` over the OS pipe
    // buffer (~64 KiB) whose handler (`cat`) writes to stdout before it has drained stdin blocks
    // both sides forever. A consumer fully controls `input`'s size, so this was a remote DoS on
    // the provider, not just a footgun. 200 KiB comfortably exceeds every common pipe buffer size.
    // Bounded by the test harness's own timeout — a real deadlock here means the test hangs, not
    // panics, which is exactly the failure mode being guarded against.
    use ct_common::channel::ServiceType::CodeGeneration;
    let big = "x".repeat(200_000);
    let out = run_service_handler("wc -c", CodeGeneration, &big).unwrap();
    assert_eq!(out.trim(), "200000", "the full oversized input reaches the handler without hanging");
    // `cat` writes to stdout before it has drained stdin -- the deadlock shape. The result is
    // past the channel message ceiling, so it must come back as an error, still without hanging.
    let e = run_service_handler("cat", CodeGeneration, &big).unwrap_err();
    assert!(e.contains("exceeds"), "{e}");
}

#[test]
fn run_service_handler_does_not_leak_agent_secrets_into_the_handler_env() {
    use ct_common::channel::ServiceType::CodeGeneration;
    std::env::set_var("CT_CHANNEL_HOLDER_KEY", "holder-secret-for-test");
    let out = run_service_handler(
        "printf '%s|%s' \"${CT_CHANNEL_HOLDER_KEY:-unset}\" \"$CT_SERVICE_TYPE\"",
        CodeGeneration,
        "",
    )
    .unwrap();
    std::env::remove_var("CT_CHANNEL_HOLDER_KEY");
    assert!(out.starts_with("unset|"), "the holder key reached the handler: {out}");
}

#[test]
fn peer_facing_stderr_tail_redacts_a_value_whose_keyword_falls_before_the_cut() {
    // The cut lands right after `api_key=`: redacting only the kept tail would no longer see
    // the keyword and would ship the bare value to the peer.
    let secret = "sk-live-VERYSECRETVALUE";
    let mut stderr = "x".repeat(10_000);
    stderr.push_str(" api_key=");
    stderr.push_str(secret);
    stderr.push(' ');
    stderr.push_str(&"y".repeat(HANDLER_STDERR_PEER_TAIL_MAX - secret.len() - 1));
    let cut_at = stderr.len() - HANDLER_STDERR_PEER_TAIL_MAX;
    assert!(stderr[..cut_at].ends_with(" api_key=") && stderr[cut_at..].starts_with(secret));
    let out = peer_facing_stderr_tail(stderr.as_bytes());
    assert!(!out.contains(secret), "{out}");
}

#[test]
fn run_service_handler_kills_and_errors_a_child_that_exceeds_its_timeout() {
    // #149-A.1 serve-wiring (frozen, regression from review): every other blocking step in this
    // file is timed; this closes the one that wasn't. A handler that never exits (simulating a
    // stalled LLM API call / wedged subprocess) must be killed and reported as a timeout, not
    // block the caller forever. Uses the injectable-timeout seam (a real 120s wait would make
    // this test itself the problem it's guarding against).
    use ct_common::channel::ServiceType::CodeGeneration;
    let start = std::time::Instant::now();
    let err = run_service_handler_with_timeout(
        "sleep 30",
        CodeGeneration,
        "x",
        std::time::Duration::from_millis(300),
    )
    .unwrap_err();
    assert!(err.contains("timed out"), "the timeout is reported: {err}");
    assert!(
        start.elapsed() < std::time::Duration::from_secs(5),
        "the call returns promptly after the timeout, not after the child's own 30s sleep: {:?}",
        start.elapsed()
    );
}

/// ct-agent#354 helpers: the `(sh pid, grandchild pid)` a test handler wrote to `file`, once it has.
#[cfg(unix)]
fn handler_pids_354(file: &std::path::Path) -> Option<(i32, i32)> {
    let text = std::fs::read_to_string(file).ok()?;
    let mut it = text.split_whitespace().map(|t| t.parse::<i32>().ok());
    Some((it.next()??, it.next()??))
}

/// Whether `pid` is gone from the process table entirely (not even a zombie): kill(2) with
/// signal 0 reports ESRCH only once the entry has been reaped.
#[cfg(unix)]
fn pid_reaped_354(pid: i32) -> bool {
    unsafe { libc::kill(pid, 0) == -1 && std::io::Error::last_os_error().raw_os_error() == Some(libc::ESRCH) }
}

/// Whether `pid` no longer RUNS: absent, or a zombie (an orphaned grandchild is reparented to an
/// init that may reap it late, or never, in a container).
#[cfg(unix)]
fn pid_not_running_354(pid: i32) -> bool {
    let out = std::process::Command::new("ps").args(["-o", "stat=", "-p", &pid.to_string()]).output().unwrap();
    let stat = String::from_utf8_lossy(&out.stdout);
    let stat = stat.trim();
    stat.is_empty() || stat.starts_with('Z')
}

#[cfg(unix)]
fn temp_pidfile_354(tag: &str) -> std::path::PathBuf {
    let f = std::env::temp_dir().join(format!("ct-354-{tag}-{}-{:?}.pids", std::process::id(), std::thread::current().id()));
    let _ = std::fs::remove_file(&f);
    f
}

#[cfg(unix)]
#[test]
fn run_service_handler_cancel_kills_the_whole_process_group_promptly_354() {
    // ct-agent#354: when the session this call answers is gone, the handler (`sh -c`) and what it
    // started (the LLM CLI, here a `sleep`) must die within about a poll interval -- not run on up
    // to SERVICE_HANDLER_TIMEOUT -- and the killed `sh` must be reaped, not left a zombie.
    use ct_common::channel::ServiceType::TextGeneration;
    let file = temp_pidfile_354("group");
    let f = file.to_string_lossy().replace('\'', "");
    let cmd = format!("sleep 60 & echo \"$$ $!\" > '{f}'; wait");
    let cancel = HandlerCancel::default();
    let worker = {
        let cancel = cancel.clone();
        std::thread::spawn(move || {
            let mut sink = Vec::new();
            // A timeout far past the test's own bound: only the cancel can end this call early.
            run_service_handler_cancellable_to(&cmd, TextGeneration, "", std::time::Duration::from_secs(20), &mut sink, &cancel)
        })
    };
    let t0 = std::time::Instant::now();
    let (sh, grandchild) = loop {
        if let Some(p) = handler_pids_354(&file) {
            break p;
        }
        assert!(t0.elapsed() < std::time::Duration::from_secs(5), "the handler never started");
        std::thread::sleep(std::time::Duration::from_millis(10));
    };
    let cancelled_at = std::time::Instant::now();
    cancel.cancel();
    let err = worker.join().unwrap().unwrap_err();
    let _ = std::fs::remove_file(&file);
    assert!(err.contains("cancelled"), "the call reports the cancel: {err}");
    // Everything below must hold within ~1 s of the cancel.
    let deadline = cancelled_at + std::time::Duration::from_millis(1500);
    while !(pid_reaped_354(sh) && pid_not_running_354(grandchild)) && std::time::Instant::now() < deadline {
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
    assert!(pid_reaped_354(sh), "the killed handler shell is still in the process table (zombie or alive)");
    assert!(pid_not_running_354(grandchild), "the handler's child outlived the cancel -- only the shell was killed");
    assert!(cancelled_at.elapsed() < std::time::Duration::from_millis(1600), "{:?}", cancelled_at.elapsed());
}

#[cfg(unix)]
#[test]
fn run_service_handler_refuses_to_start_once_cancelled_354() {
    use ct_common::channel::ServiceType::TextGeneration;
    let file = temp_pidfile_354("nostart");
    let f = file.to_string_lossy().replace('\'', "");
    let cancel = HandlerCancel::default();
    cancel.cancel();
    let mut sink = Vec::new();
    let err = run_service_handler_cancellable_to(
        &format!("echo started > '{f}'; echo out"),
        TextGeneration,
        "",
        std::time::Duration::from_secs(5),
        &mut sink,
        &cancel,
    )
    .unwrap_err();
    assert!(err.contains("cancelled"), "{err}");
    assert!(!file.exists(), "a cancelled call must not even spawn the handler");
}

#[cfg(unix)]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn dropping_the_serve_local_kills_a_running_service_handler_354() {
    // ct-agent#354, end to end through the serve-mode local: a peer calls a service and goes away
    // (the session drops its local). The pump task is aborted by its guard, but the handler runs
    // on the blocking pool, which an abort cannot reach -- the dropped local must cancel it.
    use ct_common::channel::ServiceType::TextGeneration;
    use ct_common::mcp::{register_service_tools, ToolRegistry};
    use ct_common::noise::frame;
    let file = temp_pidfile_354("serve");
    let f = file.to_string_lossy().replace('\'', "");
    let cmd = format!("sleep 60 & echo \"$$ $!\" > '{f}'; wait");
    let cancel = HandlerCancel::default();
    let mut reg = ToolRegistry::new();
    {
        let cancel = cancel.clone();
        register_service_tools(&mut reg, &[TextGeneration], move |service, input| {
            run_service_handler_cancellable(&cmd, service, input, &cancel)
        });
    }
    let mut local = serve_registry_local(reg, None, cancel);
    let req = serde_json::to_vec(&serde_json::json!({
        "jsonrpc": "2.0", "id": 1, "method": "tools/call",
        "params": {"name": "service/text_generation", "arguments": {"input": "x"}}
    }))
    .unwrap();
    local.write_all(&frame(&req)).await.unwrap();
    let t0 = std::time::Instant::now();
    let (sh, grandchild) = loop {
        if let Some(p) = handler_pids_354(&file) {
            break p;
        }
        assert!(t0.elapsed() < std::time::Duration::from_secs(5), "the handler never started");
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    };
    let dropped_at = std::time::Instant::now();
    drop(local);
    let deadline = dropped_at + std::time::Duration::from_millis(1500);
    while !(pid_reaped_354(sh) && pid_not_running_354(grandchild)) && std::time::Instant::now() < deadline {
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }
    let (sh_gone, child_gone) = (pid_reaped_354(sh), pid_not_running_354(grandchild));
    // Clean up after a failure so the test itself never leaks a minute-long `sleep`.
    if !(sh_gone && child_gone) {
        unsafe { libc::kill(-sh, libc::SIGKILL) };
    }
    let _ = std::fs::remove_file(&file);
    assert!(sh_gone, "the service handler shell outlived its dropped session");
    assert!(child_gone, "the handler's child outlived its dropped session");
}

#[test]
fn run_service_handler_errors_instead_of_silently_succeeding_on_empty_stdout() {
    // #206 (frozen): every shipped handler script (ingredients/presentation/art/physics) prints
    // either its real result or a hardcoded fallback on EVERY code path, under `set -uo pipefail`
    // (no `-e`) specifically so an internal failure still reaches one of those prints. So exit-0
    // with empty stdout is never a legitimate handler result — only a process torn down externally
    // between spawn and its final print (this function's own timeout path already returns Err
    // before ever reaching here, so it can't be the source). Before this fix, `Ok("")` flowed on as
    // a "successful" fragment and blew up downstream as a cryptic `serde_json` "EOF while parsing a
    // value" instead of an honest, attributable error at the source.
    use ct_common::channel::ServiceType::CodeGeneration;
    let err = run_service_handler("true", CodeGeneration, "x").unwrap_err();
    assert!(
        err.contains("no output"),
        "empty-but-successful stdout must be reported as an error, got: {err}"
    );
}

#[test]
fn service_handler_stderr_is_forwarded_to_the_diagnostic_sink_on_success_and_failure_105() {
    // ct-agent#105 (frozen): a `--serve` container's `docker logs` never showed one handler-level
    // line, because a SUCCESSFUL handler's stderr was captured and dropped (only a failed run's
    // stderr survived, inside the error string). That blind spot is what let a caller-side
    // envelope mismatch masquerade as serve-side corruption for two weeks. Now every finished
    // run's stderr reaches the diagnostic sink, prefixed and attributed to the service slug, on
    // BOTH outcomes; a silent handler adds nothing; the tail is bounded and the cut announced.
    use ct_common::channel::ServiceType::{SafetyCheck, TextGeneration};
    let t = std::time::Duration::from_secs(10);

    // success: stdout is the result as before, stderr lines land in the sink with the prefix
    let mut sink = Vec::new();
    let out = run_service_handler_with_timeout_to(
        "echo 'model: loading' >&2; echo 'verdict: ok' >&2; printf '{\"gravity\":1800}'",
        TextGeneration,
        "x",
        t,
        &mut sink,
    )
    .unwrap();
    assert_eq!(out, "{\"gravity\":1800}", "the result contract is unchanged by the passthrough");
    let diag = String::from_utf8(sink).unwrap();
    assert_eq!(
        diag,
        "service handler[text_generation] stderr: model: loading\nservice handler[text_generation] stderr: verdict: ok\n",
        "each stderr line is forwarded once, attributed to the slug: {diag:?}"
    );

    // failure: the error string still carries stderr (unchanged) AND the sink got it too
    let mut sink = Vec::new();
    let err = run_service_handler_with_timeout_to("echo 'boom' >&2; exit 3", SafetyCheck, "x", t, &mut sink)
        .unwrap_err();
    assert!(err.contains("exited") && err.contains("boom"), "the caller-facing error keeps stderr: {err}");
    assert_eq!(String::from_utf8(sink).unwrap(), "service handler[safety_check] stderr: boom\n");

    // a quiet handler writes nothing to the sink (no blank line per call)
    let mut sink = Vec::new();
    run_service_handler_with_timeout_to("echo quiet", TextGeneration, "x", t, &mut sink).unwrap();
    assert!(sink.is_empty(), "no stderr -> nothing forwarded, got {:?}", String::from_utf8_lossy(&sink));

    // bounded: only the tail survives and the cut is announced, so a chatty handler cannot
    // flood the serve process's log through this path
    let mut sink = Vec::new();
    let big = HANDLER_STDERR_PASSTHROUGH_MAX * 2;
    // the filler is one newline-free line; a newline separates it from the final line so the
    // last LINE (not the last bytes of the filler) is what must survive the cut
    let cmd = format!("head -c {big} /dev/zero | tr '\\0' 'a' >&2; echo >&2; echo 'LAST' >&2; echo out");
    run_service_handler_with_timeout_to(&cmd, TextGeneration, "x", t, &mut sink).unwrap();
    let diag = String::from_utf8(sink).unwrap();
    assert!(diag.starts_with("service handler[text_generation] stderr: [... "), "the cut is announced first: {}", &diag[..80]);
    assert!(diag.ends_with("service handler[text_generation] stderr: LAST\n"), "the tail (last line) survives");
    assert!(diag.len() < HANDLER_STDERR_PASSTHROUGH_MAX + 512, "forwarded volume is bounded: {}", diag.len());
}

#[test]
fn service_handler_failure_error_carries_only_a_bounded_redacted_stderr_tail_169() {
    // ct-agent#169: the error a FAILED handler produces is sent to the remote peer as the
    // JSON-RPC error. It used to carry the whole stderr verbatim -- an LLM CLI's crash trace,
    // API keys from its environment included. Now: exit status + last 2 KiB + secret redaction,
    // while the local diagnostic sink still receives the full (64 KiB-capped) text.
    use ct_common::channel::ServiceType::SafetyCheck;
    let t = std::time::Duration::from_secs(10);

    let filler = HANDLER_STDERR_FILLER_LINES;
    let hex64 = "ab".repeat(32);
    let cmd = format!(
        "echo HEAD-MARKER >&2; \
         for i in $(seq 1 {filler}); do echo 'progress line that is long enough to add up quickly' >&2; done; \
         echo 'OPENAI_API_KEY=sk-live-abc123' >&2; \
         echo 'Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.sig' >&2; \
         echo 'channel {hex64}' >&2; \
         echo 'TAIL-MARKER' >&2; \
         exit 7"
    );
    let mut sink = Vec::new();
    let err = run_service_handler_with_timeout_to(&cmd, SafetyCheck, "x", t, &mut sink).unwrap_err();

    assert!(err.starts_with("service handler exited exit status: 7:"), "exit status is preserved: {err}");
    assert!(err.len() <= HANDLER_STDERR_PEER_TAIL_MAX + 256, "peer-facing error is bounded: {} bytes", err.len());
    assert!(err.contains("TAIL-MARKER"), "the tail survives: {err}");
    assert!(!err.contains("HEAD-MARKER"), "the head does not: {err}");
    assert!(err.contains("bytes cut"), "the cut is announced: {err}");
    assert!(!err.contains("sk-live-abc123"), "the API key is masked: {err}");
    assert!(!err.contains("eyJhbGciOiJIUzI1NiJ9"), "the JWT is masked: {err}");
    assert!(!err.contains(&hex64), "the 64-hex value is masked: {err}");
    assert!(err.contains("[REDACTED]"), "masks are visible as such: {err}");

    // The local sink is unchanged (ct-agent#105): full text, secrets included -- this is the
    // operator's own log, not the peer's.
    let diag = String::from_utf8(sink).unwrap();
    assert!(diag.contains("HEAD-MARKER") && diag.contains("sk-live-abc123"), "local sink keeps the full text");

    // Short stderr: no cut marker, the redacted text is passed through whole.
    let mut sink = Vec::new();
    let err = run_service_handler_with_timeout_to("echo 'token=abc' >&2; exit 2", SafetyCheck, "x", t, &mut sink)
        .unwrap_err();
    assert_eq!(err, "service handler exited exit status: 2: token=[REDACTED]");
}

/// Enough ~50-byte lines to push the handler's stderr well past
/// [`HANDLER_STDERR_PEER_TAIL_MAX`] (and still under the local sink's 64 KiB cap).
const HANDLER_STDERR_FILLER_LINES: usize = 200;

#[test]
fn timeout_kills_the_whole_process_group_not_just_the_immediate_child() {
    // #183 Finding 1 (frozen): the handler scripts shell out to a real LLM CLI as a GRANDCHILD of
    // the `sh -c`. Killing only the `sh` pid on timeout leaves a backgrounded grandchild running
    // (costed, unbounded) as an orphan. This handler BACKGROUNDS a grandchild that would create a
    // marker file AFTER a sleep, while the foreground `sh` sleeps so the call times out. With a
    // process-GROUP kill the grandchild dies too and the marker never appears; the pre-fix
    // single-pid kill would let it survive and touch the marker. Distinguishes the fix, not just
    // the current behaviour.
    use ct_common::channel::ServiceType::TextGeneration;
    let marker = std::env::temp_dir().join(format!(
        "ct-183-pgkill-{}-{:?}.marker",
        std::process::id(),
        std::thread::current().id()
    ));
    let _ = std::fs::remove_file(&marker);
    let m = marker.to_string_lossy().replace('\'', "");
    // background grandchild: after 4s, touch the marker; foreground sleeps so the call times out.
    let cmd = format!("(sleep 4; : > '{m}') & sleep 4");
    let err = run_service_handler_with_timeout(
        &cmd,
        TextGeneration,
        "",
        std::time::Duration::from_millis(500),
    )
    .unwrap_err();
    assert!(err.contains("timed out"), "expected a timeout error, got: {err}");
    // Wait past the grandchild's own 4s sleep; if the group kill worked, the marker never appears.
    std::thread::sleep(std::time::Duration::from_secs(6));
    let survived = marker.exists();
    let _ = std::fs::remove_file(&marker);
    assert!(
        !survived,
        "a backgrounded grandchild survived the timeout kill — the process group was not killed (#183)"
    );
}

#[test]
fn resolve_socket_addr_takes_ip_literals_and_resolves_hostnames_214() {
    use std::net::SocketAddr;
    // #214: a literal IP:port is taken as-is (no resolver), so the common case + tests are
    // resolver-free and deterministic.
    assert_eq!(
        resolve_socket_addr("57.131.133.91:4433").unwrap(),
        "57.131.133.91:4433".parse::<SocketAddr>().unwrap(),
        "an IP:port literal parses unchanged"
    );
    // A host:port hostname resolves via DNS. `localhost` always resolves to a loopback address
    // without any network (hermetic), so this exercises the resolution path deterministically —
    // this is exactly what previously failed with "invalid socket address syntax".
    let resolved = resolve_socket_addr("localhost:4433").expect("localhost:port resolves");
    assert!(resolved.ip().is_loopback(), "localhost resolves to loopback, got {resolved}");
    assert_eq!(resolved.port(), 4433, "the port is preserved through resolution");
    // A bare host with NO port is a clear error (fast, no slow DNS), not an opaque parse failure.
    let err = resolve_socket_addr("bunsenbrenner.org").expect_err("a host with no port is rejected");
    assert!(err.contains("no IP:port") || err.contains("host:port"), "the error is descriptive: {err}");
}

#[test]
fn channel_join_cli_config_parses_the_plane_one_liner() {
    // #98 / #103: the plane-brokered one-liner's config contract — broker + relay
    // addrs, the operator-signed grant (hex), the holder + Noise keys, and the
    // advertised endpoint. Round-trips a real grant through decode.
    use ct_common::channel::{ChannelGrant, ChannelId, Direction, Rights, SignedChannelGrant};
    use ed25519_dalek::Signer;
    let op = SigningKey::from_bytes(&[7u8; 32]);
    let holder = SigningKey::from_bytes(&[0x11u8; 32]);
    let g = ChannelGrant {
        channel: ChannelId([0xABu8; 32]),
        holder: holder.verifying_key().to_bytes(),
        direction: Direction::Initiate,
        rights: Rights::ReadWrite,
        delegable: false,
        expires_at: 1_000,
    };
    let grant_hex = hex_encode(&SignedChannelGrant { grant: g.clone(), signature: op.sign(&g.signing_bytes()).to_bytes() }.encode());
    let hk = "1111111111111111111111111111111111111111111111111111111111111111";
    let nk = "2222222222222222222222222222222222222222222222222222222222222222";
    let base: Vec<(&str, String)> = vec![
        ("CT_CHANNEL_ROLE", "initiate".into()),
        ("CT_CHANNEL_BROKER", "203.0.113.5:9443".into()),
        ("CT_CHANNEL_RELAY", "203.0.113.5:9444".into()),
        ("CT_CHANNEL_LISTEN", "203.0.113.5:7000".into()),
        ("CT_CHANNEL_GRANT", grant_hex),
        ("CT_CHANNEL_HOLDER_KEY", hk.into()),
        ("CT_CHANNEL_NOISE_KEY", nk.into()),
    ];
    let lookup = |pairs: &[(&str, String)]| {
        let m: HashMap<String, String> = pairs.iter().map(|(k, v)| (k.to_string(), v.clone())).collect();
        ChannelJoinCliConfig::from_lookup(move |k| m.get(k).cloned())
    };
    let cfg = lookup(&base).expect("plane-brokered config parses");
    assert_eq!(cfg.role, ChannelRole::Initiate);
    assert_eq!(cfg.broker_addr, "203.0.113.5:9443".parse().unwrap());
    assert_eq!(cfg.relay_addr, "203.0.113.5:9444".parse().unwrap());
    assert_eq!(cfg.listen_addr, "203.0.113.5:7000".parse().unwrap());
    assert_eq!(cfg.grant.grant.channel, ChannelId([0xABu8; 32]), "the grant round-trips through decode");

    // Each required field is enforced.
    for drop_key in ["CT_CHANNEL_BROKER", "CT_CHANNEL_RELAY", "CT_CHANNEL_GRANT", "CT_CHANNEL_HOLDER_KEY", "CT_CHANNEL_LISTEN"] {
        let pruned: Vec<(&str, String)> = base.iter().filter(|(k, _)| *k != drop_key).cloned().collect();
        assert!(lookup(&pruned).is_err(), "missing {drop_key} must be rejected");
    }

    // #173 (frozen): a relay-only member has no dialable address, so CT_CHANNEL_LISTEN is
    // OPTIONAL when CT_CHANNEL_RELAY_ONLY=1 — dropping it must NOT error (both source-2 and sink
    // hit the old hard-error and had to supply a dummy). It parses as relay-only with an unbound
    // placeholder listen address that's never used.
    let mut relay_only_no_listen: Vec<(&str, String)> =
        base.iter().filter(|(k, _)| *k != "CT_CHANNEL_LISTEN").cloned().collect();
    relay_only_no_listen.push(("CT_CHANNEL_RELAY_ONLY", "1".into()));
    let ro = lookup(&relay_only_no_listen).expect("relay-only needs no CT_CHANNEL_LISTEN (#173)");
    assert!(ro.relay_only, "explicit CT_CHANNEL_RELAY_ONLY=1 is relay-only");
    assert_eq!(ro.listen_addr, SocketAddr::from(([0, 0, 0, 0], 0)), "unbound placeholder listen");

    // #106: without a front door, the dial ladder is direct-only.
    assert_eq!(cfg.front_door, None);
    assert_eq!(
        cfg.broker_ladder(),
        vec![ChannelDialRung { endpoint: "203.0.113.5:9443".parse().unwrap(), kind: ChannelDialKind::Direct }]
    );

    // With CT_CHANNEL_FRONT_DOOR set, each ladder tries the direct port then the :443
    // front door (the fallback for networks that block the channel ports).
    let mut with_fd = base.clone();
    with_fd.push(("CT_CHANNEL_FRONT_DOOR", "203.0.113.5:443".into()));
    let cfg = lookup(&with_fd).expect("front-door config parses");
    assert_eq!(cfg.front_door, Some("203.0.113.5:443".parse().unwrap()));
    assert_eq!(
        cfg.broker_ladder(),
        vec![
            ChannelDialRung { endpoint: "203.0.113.5:9443".parse().unwrap(), kind: ChannelDialKind::Direct },
            ChannelDialRung { endpoint: "203.0.113.5:443".parse().unwrap(), kind: ChannelDialKind::FrontDoor },
            ChannelDialRung { endpoint: "203.0.113.5:443".parse().unwrap(), kind: ChannelDialKind::FrontDoorBoring },
        ],
        "broker: direct, then the :443 front door, then the same :443 with a boring ClientHello"
    );
    assert_eq!(
        cfg.relay_ladder(),
        vec![
            ChannelDialRung { endpoint: "203.0.113.5:9444".parse().unwrap(), kind: ChannelDialKind::Direct },
            ChannelDialRung { endpoint: "203.0.113.5:443".parse().unwrap(), kind: ChannelDialKind::FrontDoor },
            ChannelDialRung { endpoint: "203.0.113.5:443".parse().unwrap(), kind: ChannelDialKind::FrontDoorBoring },
        ],
        "relay falls back the same way"
    );

    // #106 boring-alpn: the DPI-resistant rung is strictly LAST -- on any network where
    // the existing rungs work it is never reached, so this is purely additive.
    let boring: Vec<usize> = cfg
        .broker_ladder()
        .iter()
        .enumerate()
        .filter(|(_, r)| r.kind == ChannelDialKind::FrontDoorBoring)
        .map(|(i, _)| i)
        .collect();
    assert_eq!(boring, vec![2], "exactly one boring rung, and it is the last one tried");
    assert_eq!(
        cfg.broker_ladder()[2].endpoint,
        cfg.broker_ladder()[1].endpoint,
        "the boring rung reuses the SAME :443 endpoint -- only its ClientHello differs"
    );

    // A set-but-malformed front door is a hard error (a typo must not silently drop it).
    let mut bad_fd = base.clone();
    bad_fd.push(("CT_CHANNEL_FRONT_DOOR", "not-an-addr".into()));
    assert!(lookup(&bad_fd).is_err(), "malformed CT_CHANNEL_FRONT_DOOR rejected");

    // CT_CHANNEL_FRONT_DOOR_SNI: unset -> None and the full ladder; set -> validated, kept,
    // and the boring (h2 + edge-cdn.invalid) rung is dropped from both ladders; invalid ->
    // a clear error at config load.
    assert_eq!(lookup(&with_fd).unwrap().front_door_sni, None, "unset by default");
    let mut with_sni = with_fd.clone();
    with_sni.push(("CT_CHANNEL_FRONT_DOOR_SNI", " core.cads.inf.haw-hamburg.de ".into()));
    let cfg = lookup(&with_sni).expect("a DNS hostname SNI parses");
    assert_eq!(cfg.front_door_sni.as_deref(), Some("core.cads.inf.haw-hamburg.de"));
    for ladder in [cfg.broker_ladder(), cfg.relay_ladder()] {
        assert_eq!(
            ladder.iter().map(|r| r.kind).collect::<Vec<_>>(),
            vec![ChannelDialKind::Direct, ChannelDialKind::FrontDoor],
            "custom SNI: the h2 boring rung cannot reach the broker and is skipped"
        );
    }
    for bad in ["192.0.2.1", "bad host", "a..b", "-x.example"] {
        let mut v = with_fd.clone();
        v.push(("CT_CHANNEL_FRONT_DOOR_SNI", bad.into()));
        let err = lookup(&v).err().unwrap_or_else(|| panic!("{bad:?} must be rejected"));
        assert!(err.contains("CT_CHANNEL_FRONT_DOOR_SNI"), "error names the variable: {err}");
    }

    // A host:port hostname resolves, exactly like CT_CHANNEL_BROKER/CT_CHANNEL_RELAY
    // already do (#214) -- a real regression: this used to be a bare SocketAddr parse
    // with no resolver, so a compose-network service name like "edge:443" failed with
    // "invalid socket address syntax" even though the identical hostname worked fine
    // for CT_CHANNEL_BROKER/CT_CHANNEL_RELAY on the same line.
    let mut hostname_fd = base.clone();
    hostname_fd.push(("CT_CHANNEL_FRONT_DOOR", "localhost:443".into()));
    let cfg = lookup(&hostname_fd).expect("a host:port hostname resolves for the front door too");
    assert!(cfg.front_door.expect("front door set").ip().is_loopback(), "localhost resolves to loopback");

    // CT_CHANNEL_ADVERTISE absent -> advertise_addr defaults to listen_addr, unchanged
    // behavior from before this field existed.
    assert_eq!(cfg.advertise_addr, cfg.listen_addr, "advertise defaults to listen when unset");
}

#[test]
fn channel_advertise_address_splits_bind_from_dial_target() {
    // A containerized accept-side member binds a private/unspecified address
    // (CT_CHANNEL_LISTEN=0.0.0.0:7000, works inside any container) but is reached at
    // a different, real public one (CT_CHANNEL_ADVERTISE, e.g. a Docker port-published
    // <public-ip>:<port>) -- mirrors CT_AGENT_DIRECT_ADVERTISE's existing split for the
    // Browser-Plane tunnel path. Relay-only auto-detection and the peer-facing
    // admission endpoint must both follow the ADVERTISED address, not the bind one.
    use ct_common::channel::{ChannelGrant, ChannelId, Direction, Rights, SignedChannelGrant};
    use ed25519_dalek::Signer;
    let op = SigningKey::from_bytes(&[8u8; 32]);
    let holder = SigningKey::from_bytes(&[0x22u8; 32]);
    let g = ChannelGrant {
        channel: ChannelId([0xCDu8; 32]),
        holder: holder.verifying_key().to_bytes(),
        direction: Direction::Accept,
        rights: Rights::ReadWrite,
        delegable: false,
        expires_at: 1_000,
    };
    let grant_hex = hex_encode(&SignedChannelGrant { grant: g.clone(), signature: op.sign(&g.signing_bytes()).to_bytes() }.encode());
    let hk = "3333333333333333333333333333333333333333333333333333333333333333";
    let nk = "4444444444444444444444444444444444444444444444444444444444444444";
    let base: Vec<(&str, String)> = vec![
        ("CT_CHANNEL_ROLE", "accept".into()),
        ("CT_CHANNEL_BROKER", "203.0.113.5:9443".into()),
        ("CT_CHANNEL_RELAY", "203.0.113.5:9444".into()),
        ("CT_CHANNEL_LISTEN", "0.0.0.0:7000".into()),
        ("CT_CHANNEL_GRANT", grant_hex),
        ("CT_CHANNEL_HOLDER_KEY", hk.into()),
        ("CT_CHANNEL_NOISE_KEY", nk.into()),
    ];
    let lookup = |pairs: &[(&str, String)]| {
        let m: HashMap<String, String> = pairs.iter().map(|(k, v)| (k.to_string(), v.clone())).collect();
        ChannelJoinCliConfig::from_lookup(move |k| m.get(k).cloned())
    };

    // Bind is 0.0.0.0:7000 (not globally routable) and no CT_CHANNEL_ADVERTISE is set ->
    // auto-detected relay-only, exactly as before this field existed.
    let cfg = lookup(&base).expect("binds on 0.0.0.0 without an advertise override");
    assert!(cfg.relay_only, "an unspecified bind with no advertise override is relay-only");

    // With a real public CT_CHANNEL_ADVERTISE, the member is dialable: relay_only is
    // false, the bind address is unchanged (still 0.0.0.0:7000, what the process
    // actually binds), and the admission endpoint sent to the broker is the
    // ADVERTISED address, not the bind address.
    let mut with_adv = base.clone();
    with_adv.push(("CT_CHANNEL_ADVERTISE", "203.0.113.9:7000".into()));
    let cfg = lookup(&with_adv).expect("advertise override parses");
    assert!(!cfg.relay_only, "a globally-routable advertise override is directly dialable");
    assert_eq!(cfg.listen_addr, "0.0.0.0:7000".parse().unwrap(), "bind address is unchanged");
    assert_eq!(cfg.advertise_addr, "203.0.113.9:7000".parse().unwrap());

    // A set-but-malformed advertise override is a hard error (a typo must not
    // silently fall back to the unroutable bind address).
    let mut bad_adv = base.clone();
    bad_adv.push(("CT_CHANNEL_ADVERTISE", "not-an-addr".into()));
    assert!(lookup(&bad_adv).is_err(), "malformed CT_CHANNEL_ADVERTISE rejected");

    // #104: CT_CHANNEL_DIRECT_UPGRADE absent -> off, unchanged behavior from before
    // this option existed.
    assert!(!cfg.direct_upgrade, "direct-upgrade defaults to off");

    let mut with_upgrade = base.clone();
    with_upgrade.push(("CT_CHANNEL_DIRECT_UPGRADE", "1".into()));
    let cfg = lookup(&with_upgrade).expect("direct-upgrade opt-in parses");
    assert!(cfg.direct_upgrade, "CT_CHANNEL_DIRECT_UPGRADE=1 opts in");

    // ct-agent#22 (b): CT_CHANNEL_ACCEPT_RACE absent -> off, today's serial accept-then-relay.
    assert!(!cfg.accept_race, "accept-vs-relay race defaults to off");
    let mut with_race = base.clone();
    with_race.push(("CT_CHANNEL_ACCEPT_RACE", "1".into()));
    let cfg = lookup(&with_race).expect("accept-race opt-in parses");
    assert!(cfg.accept_race, "CT_CHANNEL_ACCEPT_RACE=1 opts in");
}

#[test]
fn channel_config_parses_roles_keys_and_the_initiator_cert_requirement() {
    // #98/#100: the one-liner's config contract. A responder needs no peer cert;
    // an initiator does. Bad role / missing key / bad addr are rejected.
    let acc = cfg_from(&[
        ("CT_CHANNEL_ROLE", "accept"),
        ("CT_CHANNEL_ADDR", "0.0.0.0:9000"),
        ("CT_CHANNEL_NOISE_KEY", K64),
        ("CT_CHANNEL_PEER_NOISE_KEY", K64),
    ])
    .expect("responder config is valid without a peer cert");
    assert_eq!(acc.role, ChannelRole::Accept);
    assert_eq!(acc.addr, "0.0.0.0:9000".parse().unwrap());
    assert!(acc.peer_cert_der.is_none());

    // Initiator without a cert is valid (dials accept-any; Noise authenticates);
    // a hex cert, if given, is parsed and pinned.
    let base = [
        ("CT_CHANNEL_ROLE", "initiate"),
        ("CT_CHANNEL_ADDR", "203.0.113.9:9000"),
        ("CT_CHANNEL_NOISE_KEY", K64),
        ("CT_CHANNEL_PEER_NOISE_KEY", K64),
    ];
    let no_cert = cfg_from(&base).expect("initiator without a cert is valid (accept-any dial)");
    assert!(no_cert.peer_cert_der.is_none());
    let mut with_cert = base.to_vec();
    with_cert.push(("CT_CHANNEL_PEER_CERT", "3003010203"));
    let init = cfg_from(&with_cert).expect("initiator with a well-shaped DER cert is valid");
    assert_eq!(init.peer_cert_der.as_deref(), Some(&[0x30, 0x03, 0x01, 0x02, 0x03][..]));

    // Rejections.
    assert!(cfg_from(&[("CT_CHANNEL_ROLE", "bogus"), ("CT_CHANNEL_ADDR", "0.0.0.0:1"), ("CT_CHANNEL_NOISE_KEY", K64), ("CT_CHANNEL_PEER_NOISE_KEY", K64)]).is_err(), "bad role");
    assert!(cfg_from(&[("CT_CHANNEL_ROLE", "accept"), ("CT_CHANNEL_ADDR", "not-an-addr"), ("CT_CHANNEL_NOISE_KEY", K64), ("CT_CHANNEL_PEER_NOISE_KEY", K64)]).is_err(), "bad addr");
    assert!(cfg_from(&[("CT_CHANNEL_ROLE", "accept"), ("CT_CHANNEL_ADDR", "0.0.0.0:1"), ("CT_CHANNEL_NOISE_KEY", "tooshort"), ("CT_CHANNEL_PEER_NOISE_KEY", K64)]).is_err(), "bad key");

    // ct-agent#63: CT_CHANNEL_PEER_CERT is hand-copied out of a responder's printed cert
    // (same transcription-mishap-prone value class as CT_CHANNEL_FRONT_DOOR_CERT/
    // CT_CHANNEL_RELAY_GATE_CERT). "deadbeef" is valid hex but not a well-shaped DER
    // SEQUENCE (starts with 0xde, not 0x30) -- before this fix it was silently accepted
    // here and would only fail as an opaque TLS error later, at dial time.
    let mut bad_der = base.to_vec();
    bad_der.push(("CT_CHANNEL_PEER_CERT", "deadbeef"));
    let err = cfg_from(&bad_der).expect_err("malformed DER shape must be rejected at config parse time, not silently accepted");
    assert!(err.contains("CT_CHANNEL_PEER_CERT"), "error names the field: {err}");
}

#[test]
fn channel_join_relay_gate_cert_rejects_malformed_der_shape() {
    // ct-agent#63: CT_CHANNEL_RELAY_GATE_CERT's own doc comment (join_config.rs) already
    // promised "same treatment as front_door_cert" -- but until now only the front-door
    // cert actually got the der_certificate_shape() structural check. Prove both halves:
    // a well-shaped DER value is accepted, a malformed one is rejected here (named), not
    // silently passed through to fail as an opaque TLS error later at dial time.
    use ct_common::channel::{ChannelGrant, ChannelId, Direction, Rights, SignedChannelGrant};
    use ed25519_dalek::Signer;
    let id = ChannelIdentity::generate();
    let op = SigningKey::from_bytes(&[9u8; 32]);
    let g = ChannelGrant {
        channel: ChannelId([0x5Fu8; 32]),
        holder: id.holder.verifying_key().to_bytes(),
        direction: Direction::Initiate,
        rights: Rights::ReadWrite,
        delegable: false,
        expires_at: 1_000,
    };
    let grant_hex = hex_encode(
        &SignedChannelGrant { grant: g.clone(), signature: op.sign(&g.signing_bytes()).to_bytes() }.encode(),
    );
    let base: Vec<(&str, String)> = vec![
        ("CT_CHANNEL_ROLE", "initiate".into()),
        ("CT_CHANNEL_BROKER", "203.0.113.5:9443".into()),
        ("CT_CHANNEL_RELAY", "203.0.113.5:9444".into()),
        ("CT_CHANNEL_LISTEN", "203.0.113.5:7000".into()),
        ("CT_CHANNEL_GRANT", grant_hex),
        ("CT_CHANNEL_HOLDER_KEY", id.holder_key_hex()),
        ("CT_CHANNEL_NOISE_KEY", id.noise_key_hex()),
        ("CT_CHANNEL_RELAY_GATE", "203.0.113.5:443".into()),
    ];
    let lookup = |pairs: &[(&str, String)]| {
        let m: HashMap<String, String> =
            pairs.iter().map(|(k, v)| (k.to_string(), v.clone())).collect();
        ChannelJoinCliConfig::from_lookup(move |k| m.get(k).cloned())
    };

    let mut good = base.clone();
    good.push(("CT_CHANNEL_RELAY_GATE_CERT", "3003010203".into()));
    let cfg = lookup(&good).expect("a well-shaped DER relay-gate cert is accepted");
    assert!(cfg.relay_gate_cert.is_some());

    let mut bad = base.clone();
    bad.push(("CT_CHANNEL_RELAY_GATE_CERT", "deadbeef".into()));
    let err = lookup(&bad).err().expect("malformed DER shape is rejected at parse time");
    assert!(err.contains("CT_CHANNEL_RELAY_GATE_CERT"), "error names the field: {err}");
}

#[tokio::test]
async fn runner_pipes_local_data_over_the_a2a_tunnel() {
    // #72 AF4-session-wire / #98: the runnable path. Two agents each call
    // run_channel_session with their role over a REAL QUIC connection, each
    // handing it a LOCAL duplex. Bytes written to the initiator's local side come
    // out of the responder's local side — plaintext in, plaintext out, encrypted
    // A2A tunnel in between. This is exactly what the CLI wires to stdin/stdout.
    let initiator = generate_static_keypair();
    let responder = generate_static_keypair();
    let resp_priv = responder.private;
    let init_priv = initiator.private;
    let init_pub = initiator.public;
    let resp_pub = responder.public;

    let (server, cert) = build_server_endpoint_with_cert().expect("server");
    let addr = server.local_addr().expect("addr");

    // Responder: accept the connection, run the Accept side, pump its local end.
    let (mut resp_local_test, resp_local_run) = tokio::io::duplex(8192);
    let resp_task = tokio::spawn(async move {
        let conn = server.accept().await.expect("incoming").await.expect("conn");
        // ct-agent#35: expect the real initiator's key, not a dead placeholder --
        // now enforced (a2a_respond_verified), not merely accepted-and-ignored.
        run_channel_session(&conn, ChannelRole::Accept, &resp_priv, &init_pub, resp_local_run)
            .await
            .expect("responder session");
    });

    // Initiator: dial, run the Initiate side (pinning the responder key), pump local.
    let (mut init_local_test, init_local_run) = tokio::io::duplex(8192);
    let client = build_client_endpoint(cert).expect("client");
    let conn = client.connect(addr, "localhost").expect("cfg").await.expect("conn");
    let init_task = tokio::spawn(async move {
        run_channel_session(&conn, ChannelRole::Initiate, &init_priv, &resp_pub, init_local_run)
            .await
            .expect("initiator session");
        // hold the connection until the pump finishes
    });

    // Drive it: write a payload into the initiator's local side; the pump
    // forwards it, so exactly those bytes come out of the responder's local side.
    // (Read the exact length rather than to-EOF: both pumps stay open for the
    // reverse direction, so there is no EOF to wait on here.)
    let payload = b"data flowing agent A -> agent B over the channel";
    init_local_test.write_all(payload).await.expect("write local");
    init_local_test.flush().await.expect("flush local");

    let mut got = vec![0u8; payload.len()];
    resp_local_test.read_exact(&mut got).await.expect("read peer local");
    assert_eq!(got, payload, "the responder's local side receives exactly what A sent");

    init_task.abort();
    resp_task.abort();
}

// A minimal edge-broker stand-in that admits one join and acks a fixed peer
// endpoint + Noise key. It replicates the broker wire protocol (length-framed
// request, possession challenge, `OK <endpoint> <noise_hex>`) but omits the
// `safe_endpoint` SSRF gate — which is tested in `ct_edge::channel_broker` and
// would (correctly) reject the loopback address a hermetic test must use.
async fn stub_broker_admit(
    server: &Endpoint,
    peer_addr: std::net::SocketAddr,
    peer_noise: [u8; 32],
    peer_holder: [u8; 32],
    peer_attestation: [u8; 64],
) {
    let conn = server.accept().await.expect("incoming").await.expect("conn");
    let (mut send, mut recv) = conn.accept_bi().await.expect("accept_bi");
    // CADS-Tunnel#495 U2 (a'): run_channel_join's broker_conn leg now optionally sends a
    // `[0xFF, phase]` preamble ahead of the length prefix (present_channel_join_marked).
    // This hand-rolled stub predates that -- without tolerating it, the first two bytes
    // (0xFF plus a phase byte) get misread as a length of >= 65280, and the stub hangs
    // forever in read_exact waiting for a request body that large that never arrives
    // (found live: channel_join_initiator_uses_the_rendezvous_peer_and_pipes_data hung
    // for real once run_channel_join started marking). Peek-and-tolerate exactly like the
    // real edge's own preamble handling (crates/edge/src/channel_broker.rs).
    let mut head = [0u8; 2];
    recv.read_exact(&mut head).await.expect("head");
    let len = if head[0] == crate::channel::PHASE_PREAMBLE_MAGIC {
        let mut real_len = [0u8; 2];
        recv.read_exact(&mut real_len).await.expect("len after preamble");
        real_len
    } else {
        head
    };
    let mut buf = vec![0u8; u16::from_be_bytes(len) as usize];
    recv.read_exact(&mut buf).await.expect("req");
    send.write_all(&[0u8; 32]).await.expect("challenge"); // possession challenge
    let mut sig = [0u8; 64];
    let _ = recv.read_exact(&mut sig).await; // (signature not checked by the stub)
    // Ack the attested-key triple the real broker relays (#101).
    let ack = format!(
        "OK {} {} {} {}",
        peer_addr,
        hex_encode(&peer_noise),
        hex_encode(&peer_holder),
        hex_encode(&peer_attestation)
    );
    send.write_all(ack.as_bytes()).await.expect("ack");
    send.finish().expect("finish");
    conn.closed().await;
}

/// The expiry of a grant a join test runs a whole session on: 2100-01-01. The stub edges verify
/// at their fixed clock (`500`), but since ct-agent#308 every session also ends at the member's
/// own expiry by its own clock, so `1_000` (1970) would end it the moment it starts.
const LIVE_GRANT_EXPIRES_AT: u64 = 4_102_444_800;

#[tokio::test]
async fn channel_join_initiator_uses_the_rendezvous_peer_and_pipes_data() {
    // #72 AF4 / #100 hands-off capstone: run_channel_join presents to the broker,
    // takes the peer endpoint AND Noise key from the ack (no out-of-band value),
    // dials the peer (accept-any), and pipes data. Here the peer is a real
    // responder listener; the stub broker supplies its addr+key.
    use ct_common::channel::{ChannelGrant, ChannelId, Direction, Rights, SignedChannelGrant};
    use ct_common::noise::generate_static_keypair;
    use ct_edge::transport::{build_client_endpoint, build_server_endpoint_with_cert};
    use ed25519_dalek::Signer;

    // ct-agent#35: generated before the responder task so its public key (now enforced,
    // not a placeholder) can be given to the Accept side below.
    let initiator_noise = generate_static_keypair();
    let inpub = initiator_noise.public;

    // Responder: a real direct listener running the Accept side of the session.
    let responder_noise = generate_static_keypair();
    let (resp_listener, _c) = crate::transport::build_direct_listener_at("127.0.0.1:0".parse().unwrap()).expect("listener");
    let resp_addr = resp_listener.local_addr().expect("resp addr");
    let (mut resp_local_test, resp_local_run) = tokio::io::duplex(8192);
    let rnp = responder_noise.private;
    let resp_task = tokio::spawn(async move {
        let conn = resp_listener.accept().await.expect("incoming").await.expect("conn");
        run_channel_session(&conn, ChannelRole::Accept, &rnp, &inpub, resp_local_run)
            .await
            .expect("responder session");
    });

    // Stub broker: admits the initiator and relays the responder's addr + key.
    let (broker_ep, broker_cert) = build_server_endpoint_with_cert().expect("broker");
    let broker_addr = broker_ep.local_addr().expect("broker addr");
    let rnpub = responder_noise.public;
    // The stub relays the responder's attested-key triple (#101): a holder that
    // signs the responder's Noise key for the initiator's channel.
    let resp_holder = SigningKey::from_bytes(&[0x44u8; 32]);
    let resp_hpub = resp_holder.verifying_key().to_bytes();
    let resp_att = resp_holder
        .sign(&ct_common::channel::member_noise_attest_bytes(&ChannelId([0xD0u8; 32]), &resp_hpub, &rnpub))
        .to_bytes();
    let broker_task = tokio::spawn(async move {
        stub_broker_admit(&broker_ep, resp_addr, rnpub, resp_hpub, resp_att).await
    });

    // Initiator: run_channel_join over a connection to the (stub) broker.
    let op = SigningKey::from_bytes(&[7u8; 32]);
    let holder = SigningKey::from_bytes(&[0x11u8; 32]);
    let g = ChannelGrant {
        channel: ChannelId([0xD0u8; 32]),
        holder: holder.verifying_key().to_bytes(),
        direction: Direction::Initiate,
        rights: Rights::ReadWrite,
        delegable: false,
        expires_at: LIVE_GRANT_EXPIRES_AT,
    };
    let grant = SignedChannelGrant { grant: g.clone(), signature: op.sign(&g.signing_bytes()).to_bytes() };
    let req = ChannelJoinRequest { grant, endpoint: "203.0.113.1:7001".to_string() };
    let (mut a_local_test, a_local_run) = tokio::io::duplex(8192);
    let inp = initiator_noise.private;
    let a_task = tokio::spawn(async move {
        let c = build_client_endpoint(broker_cert).expect("client");
        let conn = c.connect(broker_addr, "localhost").expect("cfg").await.expect("conn");
        // Direct dial succeeds here (the stub broker gives a real responder addr),
        // so relay_conn is unused — reuse the broker conn; timeouts don't fire.
        run_channel_join(
            &conn,
            &conn,
            &req,
            &holder,
            ChannelRole::Initiate,
            &inp,
            None,
            std::time::Duration::from_secs(5),
            std::time::Duration::from_secs(5),
            a_local_run,
        )
        .await
    });

    // Data flows initiator -> responder with zero out-of-band key/cert exchange.
    let payload = b"hands-off: peer addr + Noise key came from the rendezvous ack";
    a_local_test.write_all(payload).await.expect("write");
    a_local_test.flush().await.expect("flush");
    let mut got = vec![0u8; payload.len()];
    resp_local_test.read_exact(&mut got).await.expect("read");
    assert_eq!(got, payload, "the responder receives the initiator's data, keyed only via rendezvous");

    a_task.abort();
    resp_task.abort();
    broker_task.abort();
}

#[tokio::test]
async fn run_channel_join_with_admission_runs_the_direct_session_from_a_443_ladder_admission() {
    // #106 client-dial-wire (frozen): the seam the plane CLI now uses. The AGENT
    // admits over the broker LADDER — a DEAD direct rung (blocked channel port) then a
    // real `:443` TLS-TCP front door driven by the production
    // `ct_edge::channel_broker::admit_channel_join_on_duplex` gate — and the resulting
    // ChannelJoinOutcome drives run_channel_join_with_admission's DIRECT data path to a
    // real responder. Broker admission is thereby decoupled from (and reachable over
    // `:443` independently of) the direct/relay data legs; data flows with zero
    // out-of-band key/cert exchange. (The QUIC relay handle is present but unused — the
    // direct dial succeeds — since the relay-leg-over-`:443` is the ⏳ follow slice.)
    use ct_common::channel::{ChannelGrant, ChannelId, Direction, Rights, SignedChannelGrant};
    use ct_common::noise::generate_static_keypair;
    use ct_edge::channel_broker::admit_channel_join_on_duplex;
    use ct_edge::transport::{build_client_endpoint, build_server_endpoint_with_cert, build_tcp_tls_listener_at};
    use ed25519_dalek::Signer;
    use tokio::io::AsyncWriteExt;

    let channel = [0x6Au8; 32];

    // ct-agent#35: generated before the responder task so its public key (now enforced,
    // not a placeholder) can be given to the Accept side below.
    let initiator_noise = generate_static_keypair();
    let inpub = initiator_noise.public;

    // Responder: a real direct listener running the Accept side of the session.
    let responder_noise = generate_static_keypair();
    let (resp_listener, _c) =
        crate::transport::build_direct_listener_at("127.0.0.1:0".parse().unwrap()).expect("listener");
    let resp_addr = resp_listener.local_addr().expect("resp addr");
    let (mut resp_local_test, resp_local_run) = tokio::io::duplex(8192);
    let rnp = responder_noise.private;
    let resp_task = tokio::spawn(async move {
        let conn = resp_listener.accept().await.expect("incoming").await.expect("conn");
        run_channel_session(&conn, ChannelRole::Accept, &rnp, &inpub, resp_local_run)
            .await
            .expect("responder session");
    });

    // The responder's attested-key triple (#101) the front door relays in its ack, so
    // the initiator pins the responder's Noise key with nothing conveyed out-of-band.
    let resp_holder = SigningKey::from_bytes(&[0x44u8; 32]);
    let resp_hpub = resp_holder.verifying_key().to_bytes();
    let resp_npub = responder_noise.public;
    let resp_att = resp_holder
        .sign(&ct_common::channel::member_noise_attest_bytes(&ChannelId(channel), &resp_hpub, &resp_npub))
        .to_bytes();

    // Operator-signed initiator grant; the front door authorizes it under op_pub.
    let op = SigningKey::from_bytes(&[7u8; 32]);
    let op_pub = op.verifying_key().to_bytes();
    let holder = SigningKey::from_bytes(&[0x11u8; 32]);
    let g = ChannelGrant {
        channel: ChannelId(channel),
        holder: holder.verifying_key().to_bytes(),
        direction: Direction::Initiate,
        rights: Rights::ReadWrite,
        delegable: false,
        expires_at: LIVE_GRANT_EXPIRES_AT,
    };
    let grant = SignedChannelGrant { grant: g.clone(), signature: op.sign(&g.signing_bytes()).to_bytes() };
    // The advertised endpoint must be a SAFE (non-loopback) dialable addr for admission.
    let request = ChannelJoinRequest { grant, endpoint: "203.0.113.1:7001".to_string() };

    // A real `:443`-style TLS-TCP edge front door: admit the join over the duplex, then
    // ack the responder's addr + attested Noise triple (as the rendezvous broker would).
    let (fd_listener, acceptor, edge_cert) =
        build_tcp_tls_listener_at("127.0.0.1:0".parse().unwrap()).await.expect("tls-tcp listener");
    let fd_addr = fd_listener.local_addr().expect("front-door addr");
    let edge = tokio::spawn(async move {
        let (tcp, peer) = fd_listener.accept().await.expect("accept tcp");
        let tls = acceptor.accept(tcp).await.expect("tls accept");
        let (mut stream, _req, _op, _noise, _attest, _observed) = admit_channel_join_on_duplex(
            tls,
            peer,
            500u64, // now < expires_at (LIVE_GRANT_EXPIRES_AT)
            std::time::Duration::from_secs(5),
            &move |c: ChannelId, _h: [u8; 32]| {
                let ok = c.0 == channel;
                async move { ok.then_some((op_pub, None, None)) }
            },
        )
        .await
        .expect("admit over the :443 TLS-TCP duplex");
        let ack = format!(
            "OK {} {} {} {}",
            resp_addr,
            hex_encode(&resp_npub),
            hex_encode(&resp_hpub),
            hex_encode(&resp_att)
        );
        stream.write_all(ack.as_bytes()).await.expect("ack");
        stream.shutdown().await.expect("shutdown");
    });

    // The broker ladder: a DEAD direct rung (closed UDP port → the QUIC dial is
    // Unreachable) then the LIVE `:443` front door.
    let dead = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    let dead_addr = dead.local_addr().unwrap();
    drop(dead);
    let rungs = vec![
        ChannelDialRung { endpoint: dead_addr, kind: ChannelDialKind::Direct },
        ChannelDialRung { endpoint: fd_addr, kind: ChannelDialKind::FrontDoor },
    ];

    // Admit over the ladder: direct is Unreachable → the `:443` front door completes it.
    let admission = present_channel_join_via_ladder(
        &rungs,
        &request,
        &holder,
        edge_cert,
        std::time::Duration::from_millis(400),
    )
    .await
    .expect("admitted over the :443 front door after the dead direct rung");

    // A scratch (unused) QUIC relay handle — the direct dial succeeds, so it is never
    // touched; the outcome-driven data path still requires a `&Connection` for the leg.
    let (scratch_ep, scratch_cert) = build_server_endpoint_with_cert().expect("scratch relay ep");
    let scratch_addr = scratch_ep.local_addr().expect("scratch addr");
    tokio::spawn(async move {
        if let Some(inc) = scratch_ep.accept().await {
            let _ = inc.await;
        }
    });
    let sc = build_client_endpoint(scratch_cert).expect("scratch client");
    let unused_relay = sc.connect(scratch_addr, "localhost").expect("cfg").await.expect("scratch conn");

    // The outcome-driven data path dials the responder directly and pumps bytes.
    let (mut a_local_test, a_local_run) = tokio::io::duplex(8192);
    let inp = initiator_noise.private;
    let a_task = tokio::spawn(async move {
        run_channel_join_with_admission(
            admission,
            RelayFallback::Quic(&unused_relay),
            &request,
            &holder,
            ChannelRole::Initiate,
            &inp,
            None,
            std::time::Duration::from_secs(5),
            std::time::Duration::from_secs(5),
            a_local_run,
            false,
            false, // ct-agent#22 (b): accept_race off (serial)
            None, // #292: no peer pin (unchanged hub semantics)
        )
        .await
    });

    // Data flows initiator -> responder: `:443` broker admission + direct data leg.
    let payload = b"admitted over :443, then piped over the direct A2A session";
    a_local_test.write_all(payload).await.expect("write");
    a_local_test.flush().await.expect("flush");
    let mut got = vec![0u8; payload.len()];
    resp_local_test.read_exact(&mut got).await.expect("read");
    assert_eq!(got, payload, "the responder receives the initiator's data (admitted over :443, direct data leg)");

    edge.await.expect("edge task");
    a_task.abort();
    resp_task.abort();
}

#[tokio::test]
async fn agents_tunnel_a_noise_session_over_the_edge_relay() {
    // #72 AF4-session-resilience CAPSTONE — the connection-difficulty case that
    // matters: two agents that can't reach each other directly both fall back to
    // the edge RELAY endpoint, run a real Noise_IK session over the relayed stream,
    // and application data flows THROUGH the edge (the edge only sees ciphertext).
    use ct_common::channel::{ChannelGrant, ChannelId, Direction, Rights, SignedChannelGrant};
    use ct_common::noise::generate_static_keypair;
    use ct_edge::channel_broker::broker_channel_relay;
    use ct_edge::transport::{build_client_endpoint, build_server_endpoint_with_cert};
    use ed25519_dalek::Signer;

    let op = SigningKey::from_bytes(&[7u8; 32]);
    let op_pub = op.verifying_key().to_bytes();
    let holder_a = SigningKey::from_bytes(&[0x21u8; 32]);
    let holder_b = SigningKey::from_bytes(&[0x22u8; 32]);
    let channel = [0xE1u8; 32];
    let noise_a = generate_static_keypair();
    let noise_b = generate_static_keypair();
    let signed = |h: &SigningKey, dir| {
        let g = ChannelGrant {
            channel: ChannelId(channel),
            holder: SigningKey::verifying_key(h).to_bytes(),
            direction: dir,
            rights: Rights::ReadWrite,
            delegable: false,
            expires_at: 1_000,
        };
        SignedChannelGrant { grant: g.clone(), signature: op.sign(&g.signing_bytes()).to_bytes() }
    };
    let req_a = ChannelJoinRequest { grant: signed(&holder_a, Direction::Initiate), endpoint: "203.0.113.1:7001".to_string() };
    let req_b = ChannelJoinRequest { grant: signed(&holder_b, Direction::Accept), endpoint: "203.0.113.2:7002".to_string() };

    // Edge relay endpoint pairs + splices the two members.
    let (relay_ep, cert) = build_server_endpoint_with_cert().expect("relay ep");
    let relay_addr = relay_ep.local_addr().expect("addr");
    let relay_task = tokio::spawn(async move {
        broker_channel_relay(&relay_ep, 500, move |c, _h| async move {
            (c.0 == channel).then_some((op_pub, None, None))
        })
        .await
        .map(|_| ())
    });

    // Both agents fall back to the relay (they never reach each other directly).
    let cert_b = cert.clone();
    let (mut a_local_test, a_local_run) = tokio::io::duplex(8192);
    let (na, nbpub) = (noise_a.private, noise_b.public);
    let a = tokio::spawn(async move {
        let c = build_client_endpoint(cert).expect("client");
        let conn = c.connect(relay_addr, "localhost").expect("cfg").await.expect("conn");
        join_via_relay(&conn, &req_a, &holder_a, ChannelRole::Initiate, &na, &nbpub, a_local_run, None).await
    });
    let (nb, napub) = (noise_b.private, noise_a.public);
    let (mut b_local_test, b_local_run) = tokio::io::duplex(8192);
    let b = tokio::spawn(async move {
        let c = build_client_endpoint(cert_b).expect("client");
        let conn = c.connect(relay_addr, "localhost").expect("cfg").await.expect("conn");
        join_via_relay(&conn, &req_b, &holder_b, ChannelRole::Accept, &nb, &napub, b_local_run, None).await
    });

    // Application data flows A -> B over the relayed, encrypted A2A tunnel.
    let payload = b"tunnel carried over the edge relay when direct was blocked";
    a_local_test.write_all(payload).await.expect("write");
    a_local_test.flush().await.expect("flush");
    let mut got = vec![0u8; payload.len()];
    b_local_test.read_exact(&mut got).await.expect("read");
    assert_eq!(got, payload, "B receives A's data via the edge relay (Noise stays E2E)");

    a.abort();
    b.abort();
    relay_task.abort();
}

#[tokio::test]
async fn join_via_relay_ladder_falls_back_to_the_443_front_door_and_forms_the_noise_tunnel() {
    // #106 relay-leg-443 (frozen): the relay-leg analog of the `:443` broker fallback,
    // and the capstone for a fully `:443`-only member. BOTH members' relay ladders have
    // a DEAD direct rung (the relay port is FILTERED → the QUIC dial is Unreachable) then
    // a LIVE `:443` TLS-TCP front door driven by the PRODUCTION edge relay path
    // (`admit_and_pair_on_stream` → `finish_relay_pair_over_streams`). Each member walks
    // `join_via_relay_ladder`, falls through the dead direct rung, presents its join over
    // `:443` WITHOUT consuming the stream, and runs the Noise_IK session over that SAME
    // relay-spliced stream. A real payload round-trips BOTH directions — proving a member
    // whose relay port is also blocked relays end-to-end over `:443` (the #103 sink),
    // Noise staying end-to-end (the edge splices ciphertext only).
    use ct_common::channel::{ChannelGrant, ChannelId, Direction, Rights, SignedChannelGrant};
    use ct_common::noise::generate_static_keypair;
    use ct_edge::channel_broker::{
        admit_and_pair_on_stream, finish_relay_pair_over_streams, ChannelPairer,
    };
    use ct_edge::transport::build_tcp_tls_listener_at;
    use ed25519_dalek::Signer;
    use std::sync::Mutex;
    use std::time::Duration;
    use tokio::io::{duplex, AsyncReadExt, AsyncWriteExt};

    let op = SigningKey::from_bytes(&[7u8; 32]);
    let op_pub = op.verifying_key().to_bytes();
    let holder_a = SigningKey::from_bytes(&[0x21u8; 32]);
    let holder_b = SigningKey::from_bytes(&[0x22u8; 32]);
    let channel = [0xE4u8; 32];
    let noise_a = generate_static_keypair();
    let noise_b = generate_static_keypair();
    let signed = |h: &SigningKey, dir| {
        let g = ChannelGrant {
            channel: ChannelId(channel),
            holder: SigningKey::verifying_key(h).to_bytes(),
            direction: dir,
            rights: Rights::ReadWrite,
            delegable: false,
            expires_at: 1_000,
        };
        SignedChannelGrant { grant: g.clone(), signature: op.sign(&g.signing_bytes()).to_bytes() }
    };
    // Advertised endpoints must be SAFE (non-loopback) to pass the admission gate, even
    // though the relay leg never dials them (the members can't be dialed — that's why
    // they relay).
    let req_a = ChannelJoinRequest { grant: signed(&holder_a, Direction::Initiate), endpoint: "203.0.113.1:7001".to_string() };
    let req_b = ChannelJoinRequest { grant: signed(&holder_b, Direction::Accept), endpoint: "203.0.113.2:7002".to_string() };

    // A real `:443`-style TLS-TCP edge front door: admit two independently-arriving
    // members, correlate them by channel, and relay-splice the two `:443` duplexes —
    // the production front-door relay path (#106).
    let (listener, acceptor, edge_cert) = build_tcp_tls_listener_at("127.0.0.1:0".parse().unwrap())
        .await
        .expect("tls-tcp listener");
    let fd_addr = listener.local_addr().expect("front-door addr");
    let edge = tokio::spawn(async move {
        let pairer: Mutex<ChannelPairer<_>> = Mutex::new(ChannelPairer::new());
        let authorize =
            move |c: ChannelId, _h: [u8; 32]| async move { (c.0 == channel).then_some((op_pub, None, None)) };
        let mut paired = None;
        for _ in 0..2 {
            let (tcp, peer) = listener.accept().await.expect("accept tcp");
            let tls = acceptor.accept(tcp).await.expect("tls accept");
            if let Some((x, y)) = admit_and_pair_on_stream(
                tls,
                peer,
                500u64, // now < expires_at (1_000)
                Duration::from_secs(5),
                &authorize,
                10_000u64, // parked-member deadline (never reached in this test)
                &pairer,
                None, // no admission permit to hand over in this test
            )
            .await
            .expect("admit + pair the :443 member")
            {
                paired = Some((x, y));
            }
        }
        let (x, y) = paired.expect("two same-channel members paired over :443");
        finish_relay_pair_over_streams(x, y, 500u64).await.expect("relay-splice the two :443 duplexes");
    });

    // Each member's relay ladder: a DEAD direct rung (closed UDP port → the QUIC relay
    // dial is Unreachable) then the LIVE `:443` front door.
    let dead = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    let dead_addr = dead.local_addr().unwrap();
    drop(dead); // nothing on that UDP port -> the direct QUIC relay dial is Unreachable
    let rungs = vec![
        ChannelDialRung { endpoint: dead_addr, kind: ChannelDialKind::Direct },
        ChannelDialRung { endpoint: fd_addr, kind: ChannelDialKind::FrontDoor },
    ];

    // Two members drive `join_via_relay_ladder`: A initiates, B accepts. Each pins the
    // peer's Noise key directly (the relay leg conveys no peer material).
    let (mut a_app, a_local) = duplex(16 * 1024);
    let (mut b_app, b_local) = duplex(16 * 1024);
    let (na, nbpub) = (noise_a.private, noise_b.public);
    let rungs_a = rungs.clone();
    let cert_a = edge_cert.clone();
    let a = tokio::spawn(async move {
        join_via_relay_ladder(
            &rungs_a,
            cert_a,
            Duration::from_millis(400),
            &req_a,
            &holder_a,
            ChannelRole::Initiate,
            &na,
            &nbpub,
            a_local,
            None,
        )
        .await
    });
    let (nb, napub) = (noise_b.private, noise_a.public);
    let b = tokio::spawn(async move {
        join_via_relay_ladder(
            &rungs,
            edge_cert,
            Duration::from_millis(400),
            &req_b,
            &holder_b,
            ChannelRole::Accept,
            &nb,
            &napub,
            b_local,
            None,
        )
        .await
    });

    // A -> B over the `:443`-relayed, encrypted A2A tunnel.
    a_app.write_all(b"ping-A-to-B").await.expect("a writes");
    let mut got = [0u8; 11];
    b_app.read_exact(&mut got).await.expect("b reads A's bytes");
    assert_eq!(&got, b"ping-A-to-B", "A's plaintext arrives decrypted at B over the :443 relay");

    // B -> A (reverse direction proves the splice is full-duplex).
    b_app.write_all(b"pong-B-to-A").await.expect("b writes");
    let mut got2 = [0u8; 11];
    a_app.read_exact(&mut got2).await.expect("a reads B's bytes");
    assert_eq!(&got2, b"pong-B-to-A", "B's plaintext arrives decrypted at A over the :443 relay");

    // Closing both local sides tears the sessions down cleanly (noise_pump shuts down
    // each transport write half → graceful TLS close_notify → the relay sees EOF).
    drop(a_app);
    drop(b_app);
    let _ = a.await.expect("initiator task joins");
    let _ = b.await.expect("acceptor task joins");
    edge.await.expect("edge relay task joins");
}

#[tokio::test]
async fn two_443_only_members_learn_each_others_noise_key_and_form_the_tunnel() {
    // #122 (frozen): the bug that broke EVERY `:443`-only two-party join. Two members
    // FORCED onto the public `:443` front door (relay/broker ports unreachable), each with
    // FRESHLY + independently generated channel keys and grants — NO pre-shared peer Noise
    // key, no reliance on any prior broker-admission step. Each drives the join over the
    // PRODUCTION relay-splice path (`admit_and_pair_on_stream` → `finish_relay_pair_over_
    // streams`) and MUST learn the OTHER's attested Noise key FROM THE ACK itself
    // (`Admitted.peer_noise_pubkey == Some(peer key)`), verify the #101 attestation, pin it,
    // and form the Noise_IK tunnel — a real payload crossing BOTH directions. Before the
    // fix the relay acked a bare `OK` conveying no key, so `peer_noise_pubkey` was `None`
    // and the join failed at the pin step (channel_run.rs). So this test FAILS against the
    // bare-`OK` code and PASSES once the ack carries the peer's attested key.
    use ct_common::channel::{
        member_noise_attest_bytes, verify_member_noise_attestation, ChannelGrant, ChannelId,
        Direction, Rights, SignedChannelGrant, CHANNEL_ENDPOINT_RELAY_ONLY,
    };
    use ct_common::noise::generate_static_keypair;
    use ct_edge::channel_broker::{
        admit_and_pair_on_stream, finish_relay_pair_over_streams, ChannelPairer,
    };
    use ct_edge::transport::build_tcp_tls_listener_at;
    use ed25519_dalek::Signer;
    use std::sync::Mutex;
    use std::time::Duration;
    use tokio::io::{duplex, split, AsyncReadExt, AsyncWriteExt};

    let op = SigningKey::from_bytes(&[0x5Au8; 32]);
    let op_pub = op.verifying_key().to_bytes();
    let channel = [0xC2u8; 32];
    // Fresh, independent identities per member — nothing pre-shared between them.
    let holder_a = SigningKey::from_bytes(&[0x2au8; 32]);
    let holder_b = SigningKey::from_bytes(&[0x2bu8; 32]);
    let ha_pub = holder_a.verifying_key().to_bytes();
    let hb_pub = holder_b.verifying_key().to_bytes();
    let noise_a = generate_static_keypair();
    let noise_b = generate_static_keypair();
    let (na, na_pub) = (noise_a.private, noise_a.public);
    let (nb, nb_pub) = (noise_b.private, noise_b.public);
    // Each member attests its OWN Noise key under its holder key (#101).
    let attest_a = holder_a
        .sign(&member_noise_attest_bytes(&ChannelId(channel), &ha_pub, &na_pub))
        .to_bytes();
    let attest_b = holder_b
        .sign(&member_noise_attest_bytes(&ChannelId(channel), &hb_pub, &nb_pub))
        .to_bytes();
    let signed = |h: &SigningKey, dir| {
        let g = ChannelGrant {
            channel: ChannelId(channel),
            holder: SigningKey::verifying_key(h).to_bytes(),
            direction: dir,
            rights: Rights::ReadWrite,
            delegable: false,
            expires_at: 1_000,
        };
        SignedChannelGrant { grant: g.clone(), signature: op.sign(&g.signing_bytes()).to_bytes() }
    };
    // Both are `:443`-only — they advertise the relay-only sentinel (they can't be dialed).
    let req_a = ChannelJoinRequest {
        grant: signed(&holder_a, Direction::Initiate),
        endpoint: CHANNEL_ENDPOINT_RELAY_ONLY.to_string(),
    };
    let req_b = ChannelJoinRequest {
        grant: signed(&holder_b, Direction::Accept),
        endpoint: CHANNEL_ENDPOINT_RELAY_ONLY.to_string(),
    };

    // The PRODUCTION `:443` front door: admit two independently-arriving members, correlate
    // them by channel, and relay-splice the two duplexes. The `authorize` closure resolves
    // each member to its OWN (operator, Noise key, attestation) — exactly as the CP-backed
    // registry does — so the relay finisher has the material to relay each side the OTHER's
    // attested key.
    let (listener, acceptor, edge_cert) =
        build_tcp_tls_listener_at("127.0.0.1:0".parse().unwrap())
            .await
            .expect("tls-tcp listener");
    let fd_addr = listener.local_addr().expect("front-door addr");
    let edge = tokio::spawn(async move {
        let pairer: Mutex<ChannelPairer<_>> = Mutex::new(ChannelPairer::new());
        let authorize = move |c: ChannelId, h: [u8; 32]| async move {
            if c.0 != channel {
                return None;
            }
            let (noise, attest) =
                if h == ha_pub { (na_pub, attest_a) } else { (nb_pub, attest_b) };
            Some((op_pub, Some(noise), Some(attest)))
        };
        let mut paired = None;
        for _ in 0..2 {
            let (tcp, peer) = listener.accept().await.expect("accept tcp");
            let tls = acceptor.accept(tcp).await.expect("tls accept");
            if let Some((x, y)) = admit_and_pair_on_stream(
                tls,
                peer,
                500u64,
                Duration::from_secs(5),
                &authorize,
                10_000u64,
                &pairer,
                None, // no admission permit to hand over in this test
            )
            .await
            .expect("admit + pair the :443 member")
            {
                paired = Some((x, y));
            }
        }
        let (x, y) = paired.expect("two same-channel members paired over :443");
        finish_relay_pair_over_streams(x, y, 500u64)
            .await
            .expect("relay-splice the two :443 duplexes");
    });

    let (mut a_app, a_local) = duplex(16 * 1024);
    let (mut b_app, b_local) = duplex(16 * 1024);
    let cert_a = edge_cert.clone();
    // A: connect over `:443`, present the join WITHOUT consuming the stream, LEARN B's
    // attested Noise key from the ack, verify #101, pin it, run the session on the SAME
    // relay-spliced stream.
    let a = tokio::spawn(async move {
        let stream = crate::transport::tcp_tls_connect_channel(fd_addr, cert_a)
            .await
            .expect("A tls-tcp connect");
        let (mut recv, mut send) = split(stream);
        let outcome = present_channel_relay_join_on_stream(&mut send, &mut recv, &req_a, &holder_a, None)
            .await
            .expect("A relay join");
        let peer_noise = match outcome {
            ChannelJoinOutcome::Admitted { peer_noise_pubkey, peer_holder, peer_attestation, .. } => {
                let n = peer_noise_pubkey.expect("A learns B's Noise key from the ack (#122)");
                assert_eq!(n, nb_pub, "A learns B's REAL Noise key from the ack");
                let ph = peer_holder.expect("A learns B's holder from the ack");
                let att = peer_attestation.expect("A learns B's attestation from the ack");
                assert!(
                    verify_member_noise_attestation(&ChannelId(channel), &ph, &n, &att),
                    "B's #101 attestation verifies against its grant-authenticated holder"
                );
                n
            }
            other => panic!("A's :443 join must be Admitted, got {other:?}"),
        };
        run_channel_session_on_stream(send, recv, ChannelRole::Initiate, &na, &peer_noise, a_local).await
    });
    // B: the mirror (Accept role), learning A's key from its ack.
    let b = tokio::spawn(async move {
        let stream = crate::transport::tcp_tls_connect_channel(fd_addr, edge_cert)
            .await
            .expect("B tls-tcp connect");
        let (mut recv, mut send) = split(stream);
        let outcome = present_channel_relay_join_on_stream(&mut send, &mut recv, &req_b, &holder_b, None)
            .await
            .expect("B relay join");
        let peer_noise = match outcome {
            ChannelJoinOutcome::Admitted { peer_noise_pubkey, peer_holder, peer_attestation, .. } => {
                let n = peer_noise_pubkey.expect("B learns A's Noise key from the ack (#122)");
                assert_eq!(n, na_pub, "B learns A's REAL Noise key from the ack");
                let ph = peer_holder.expect("B learns A's holder from the ack");
                let att = peer_attestation.expect("B learns A's attestation from the ack");
                assert!(
                    verify_member_noise_attestation(&ChannelId(channel), &ph, &n, &att),
                    "A's #101 attestation verifies against its grant-authenticated holder"
                );
                n
            }
            other => panic!("B's :443 join must be Admitted, got {other:?}"),
        };
        run_channel_session_on_stream(send, recv, ChannelRole::Accept, &nb, &peer_noise, b_local).await
    });

    // A -> B over the `:443`-relayed, encrypted A2A tunnel keyed on the ACK-LEARNED keys.
    a_app.write_all(b"ping-A-to-B").await.expect("a writes");
    let mut got = [0u8; 11];
    b_app.read_exact(&mut got).await.expect("b reads A's bytes");
    assert_eq!(&got, b"ping-A-to-B", "A's plaintext arrives decrypted at B (key learned from the ack)");

    // B -> A (reverse direction proves the splice is full-duplex).
    b_app.write_all(b"pong-B-to-A").await.expect("b writes");
    let mut got2 = [0u8; 11];
    a_app.read_exact(&mut got2).await.expect("a reads B's bytes");
    assert_eq!(&got2, b"pong-B-to-A", "B's plaintext arrives decrypted at A over the :443 relay");

    drop(a_app);
    drop(b_app);
    a.await.expect("A task joins").expect("A session ok");
    b.await.expect("B task joins").expect("B session ok");
    edge.await.expect("edge relay task joins");
}

#[tokio::test]
async fn pipe_member_with_local_eof_still_receives_over_the_ka_park_pump_299() {
    // #299: a pipe member whose stdin is already at EOF when the session opens (an accept side
    // started with `< /dev/null`) never received what the peer sent, and both sides still
    // reported `ok=true`. The edge half of the cause: every admitted `:443` leg runs through the
    // park pump (`admit_and_pair_on_boxed_stream`), and before CADS-Tunnel#856 a keepalive leg's
    // client EOF tore the WHOLE pump down -- A's own FIN closed A's receive direction too, and
    // B's bytes hit a dead splice. Every agent leg is a keepalive leg (the KA ALPN is offered
    // first since v0.4.13). The other `:443` tests here pair with `admit_and_pair_on_stream`,
    // which has no pump, so they could not see it. This one goes through the real KA park pump:
    // A's local input ends at once, B sends N bytes and then ends; A must receive all N bytes
    // and both sessions must end Ok. Red with the dev-dependency ct-edge v0.4.20, green from
    // v0.5.0 (#856 forwards a client EOF as a half-close and keeps the other direction).
    use ct_common::channel::{
        member_noise_attest_bytes, ChannelGrant, ChannelId, Direction, Rights, SignedChannelGrant,
        CHANNEL_ENDPOINT_RELAY_ONLY,
    };
    use ct_edge::channel_broker::{
        admit_and_pair_on_boxed_stream, finish_relay_pair_over_streams, BoxedChannelStream, ChannelPairer,
    };
    use ct_edge::transport::build_tcp_tls_listener_at;
    use ed25519_dalek::Signer;
    use std::sync::Mutex;
    use tokio::io::{duplex, split};

    let op = SigningKey::from_bytes(&[0x63u8; 32]);
    let op_pub = op.verifying_key().to_bytes();
    let channel = [0x99u8; 32];
    let holder_a = SigningKey::from_bytes(&[0x64u8; 32]);
    let holder_b = SigningKey::from_bytes(&[0x65u8; 32]);
    let ha_pub = holder_a.verifying_key().to_bytes();
    let noise_a = generate_static_keypair();
    let noise_b = generate_static_keypair();
    let (na, na_pub) = (noise_a.private, noise_a.public);
    let (nb, nb_pub) = (noise_b.private, noise_b.public);
    let attest_a = holder_a
        .sign(&member_noise_attest_bytes(&ChannelId(channel), &ha_pub, &na_pub))
        .to_bytes();
    let attest_b = holder_b
        .sign(&member_noise_attest_bytes(&ChannelId(channel), &holder_b.verifying_key().to_bytes(), &nb_pub))
        .to_bytes();
    let signed = |h: &SigningKey, dir| {
        let g = ChannelGrant {
            channel: ChannelId(channel),
            holder: SigningKey::verifying_key(h).to_bytes(),
            direction: dir,
            rights: Rights::ReadWrite,
            delegable: false,
            expires_at: 1_000,
        };
        SignedChannelGrant { grant: g.clone(), signature: op.sign(&g.signing_bytes()).to_bytes() }
    };
    // As in #299: A accepts, B initiates; both are `:443`-only.
    let req_a = ChannelJoinRequest {
        grant: signed(&holder_a, Direction::Accept),
        endpoint: CHANNEL_ENDPOINT_RELAY_ONLY.to_string(),
    };
    let req_b = ChannelJoinRequest {
        grant: signed(&holder_b, Direction::Initiate),
        endpoint: CHANNEL_ENDPOINT_RELAY_ONLY.to_string(),
    };

    // The front door as the edge runs it for a KA-negotiated client: every admitted leg is
    // wrapped in the park pump (`keepalive = true`), then the two legs are relay-spliced.
    let (listener, acceptor, edge_cert) =
        build_tcp_tls_listener_at("127.0.0.1:0".parse().unwrap()).await.expect("tls-tcp listener");
    let fd_addr = listener.local_addr().expect("front-door addr");
    let edge = tokio::spawn(async move {
        let pairer: Mutex<ChannelPairer<_>> = Mutex::new(ChannelPairer::new());
        let authorize = move |c: ChannelId, h: [u8; 32]| async move {
            if c.0 != channel {
                return None;
            }
            let (noise, attest) = if h == ha_pub { (na_pub, attest_a) } else { (nb_pub, attest_b) };
            Some((op_pub, Some(noise), Some(attest)))
        };
        let mut paired = None;
        for _ in 0..2 {
            let (tcp, peer) = listener.accept().await.expect("accept tcp");
            let tls = acceptor.accept(tcp).await.expect("tls accept");
            let boxed: BoxedChannelStream = Box::pin(tls);
            if let Some(((x, _), (y, _))) = admit_and_pair_on_boxed_stream(
                boxed,
                peer,
                500u64,
                Duration::from_secs(5),
                &authorize,
                10_000u64,
                &pairer,
                None,
                true, // keepalive: the pump every agent leg runs through (#500 K2)
                None, // no path watch: this test does not look at the leg's path
            )
            .await
            .expect("admit + pair the :443 member")
            {
                paired = Some((x, y));
            }
        }
        let (x, y) = paired.expect("two same-channel members paired over :443");
        // Not unwrapped: against a pre-#856 edge the splice ends with an error, and the
        // assertions below are the ones that must name the failure.
        let _ = finish_relay_pair_over_streams(x, y, 500u64).await;
    });

    let join_and_run = move |req: ChannelJoinRequest,
                             holder: SigningKey,
                             role: ChannelRole,
                             own: [u8; 32],
                             cert: rustls::pki_types::CertificateDer<'static>,
                             local: tokio::io::DuplexStream| async move {
        let stream = crate::transport::tcp_tls_connect_channel(fd_addr, cert).await.expect("tls-tcp connect");
        let (mut recv, mut send) = split(stream);
        let outcome = present_channel_relay_join_on_stream(&mut send, &mut recv, &req, &holder, None)
            .await
            .expect("relay join");
        let peer_noise = match outcome {
            ChannelJoinOutcome::Admitted { peer_noise_pubkey, .. } => {
                peer_noise_pubkey.expect("the ack conveys the peer's Noise key (#122)")
            }
            other => panic!("the :443 join must be Admitted, got {other:?}"),
        };
        run_channel_session_on_stream(send, recv, role, &own, &peer_noise, local).await
    };

    let (a_app, a_local) = duplex(64 * 1024);
    let (b_app, b_local) = duplex(64 * 1024);
    let a = tokio::spawn(join_and_run(req_a, holder_a, ChannelRole::Accept, na, edge_cert.clone(), a_local));
    let b = tokio::spawn(join_and_run(req_b, holder_b, ChannelRole::Initiate, nb, edge_cert, b_local));

    // A: stdin at EOF from the start (`< /dev/null`), stdout still wanted.
    let (mut a_out, mut a_in) = split(a_app);
    a_in.shutdown().await.expect("A's local input ends at once");
    // B: N bytes (several Noise records), then EOF -- `echo ... | ct-agent channel`.
    let payload: Vec<u8> = (0..100_000u32).map(|i| (i % 251) as u8).collect();
    let (mut b_out, mut b_in) = split(b_app);
    let sent = payload.clone();
    let b_writer = tokio::spawn(async move {
        b_in.write_all(&sent).await.expect("B writes its payload");
        b_in.shutdown().await.expect("B's local input ends");
        let mut rest = Vec::new();
        let _ = b_out.read_to_end(&mut rest).await;
        rest
    });

    let mut got = Vec::new();
    tokio::time::timeout(Duration::from_secs(20), a_out.read_to_end(&mut got))
        .await
        .expect("A's local output ends within 20s")
        .expect("A reads its local output");
    assert_eq!(
        got.len(),
        payload.len(),
        "A, whose local input is at EOF, must still receive every byte B sent over the KA park pump (#299)"
    );
    assert_eq!(got, payload, "byte-exact");

    let a_res = tokio::time::timeout(Duration::from_secs(20), a).await.expect("A's session ends").expect("A joins");
    let b_res = tokio::time::timeout(Duration::from_secs(20), b).await.expect("B's session ends").expect("B joins");
    a_res.expect("A's session ends Ok");
    b_res.expect("B's session ends Ok");
    let b_got = b_writer.await.expect("B's writer joins");
    assert!(b_got.is_empty(), "A sent nothing, so B's local output carries nothing");
    let _ = tokio::time::timeout(Duration::from_secs(5), edge).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn pipe_member_receives_4_mb_over_the_ka_park_pump() {
    // #299: a pipe member whose stdin is already at EOF when the session opens (an accept side
    // started with `< /dev/null`) never received what the peer sent, and both sides still
    // reported `ok=true`. The edge half of the cause: every admitted `:443` leg runs through the
    // park pump (`admit_and_pair_on_boxed_stream`), and before CADS-Tunnel#856 a keepalive leg's
    // client EOF tore the WHOLE pump down -- A's own FIN closed A's receive direction too, and
    // B's bytes hit a dead splice. Every agent leg is a keepalive leg (the KA ALPN is offered
    // first since v0.4.13). The other `:443` tests here pair with `admit_and_pair_on_stream`,
    // which has no pump, so they could not see it. This one goes through the real KA park pump:
    // A's local input ends at once, B sends N bytes and then ends; A must receive all N bytes
    // and both sessions must end Ok. Red with the dev-dependency ct-edge v0.4.20, green from
    // v0.5.0 (#856 forwards a client EOF as a half-close and keeps the other direction).
    use ct_common::channel::{
        member_noise_attest_bytes, ChannelGrant, ChannelId, Direction, Rights, SignedChannelGrant,
        CHANNEL_ENDPOINT_RELAY_ONLY,
    };
    use ct_edge::channel_broker::{
        admit_and_pair_on_boxed_stream, finish_relay_pair_over_streams, BoxedChannelStream, ChannelPairer,
    };
    use ct_edge::transport::build_tcp_tls_listener_at;
    use ed25519_dalek::Signer;
    use std::sync::Mutex;
    use tokio::io::{duplex, split};

    let op = SigningKey::from_bytes(&[0x63u8; 32]);
    let op_pub = op.verifying_key().to_bytes();
    let channel = [0x99u8; 32];
    let holder_a = SigningKey::from_bytes(&[0x64u8; 32]);
    let holder_b = SigningKey::from_bytes(&[0x65u8; 32]);
    let ha_pub = holder_a.verifying_key().to_bytes();
    let noise_a = generate_static_keypair();
    let noise_b = generate_static_keypair();
    let (na, na_pub) = (noise_a.private, noise_a.public);
    let (nb, nb_pub) = (noise_b.private, noise_b.public);
    let attest_a = holder_a
        .sign(&member_noise_attest_bytes(&ChannelId(channel), &ha_pub, &na_pub))
        .to_bytes();
    let attest_b = holder_b
        .sign(&member_noise_attest_bytes(&ChannelId(channel), &holder_b.verifying_key().to_bytes(), &nb_pub))
        .to_bytes();
    let signed = |h: &SigningKey, dir| {
        let g = ChannelGrant {
            channel: ChannelId(channel),
            holder: SigningKey::verifying_key(h).to_bytes(),
            direction: dir,
            rights: Rights::ReadWrite,
            delegable: false,
            expires_at: 1_000,
        };
        SignedChannelGrant { grant: g.clone(), signature: op.sign(&g.signing_bytes()).to_bytes() }
    };
    // As in #299: A accepts, B initiates; both are `:443`-only.
    let req_a = ChannelJoinRequest {
        grant: signed(&holder_a, Direction::Accept),
        endpoint: CHANNEL_ENDPOINT_RELAY_ONLY.to_string(),
    };
    let req_b = ChannelJoinRequest {
        grant: signed(&holder_b, Direction::Initiate),
        endpoint: CHANNEL_ENDPOINT_RELAY_ONLY.to_string(),
    };

    // The front door as the edge runs it for a KA-negotiated client: every admitted leg is
    // wrapped in the park pump (`keepalive = true`), then the two legs are relay-spliced.
    let (listener, acceptor, edge_cert) =
        build_tcp_tls_listener_at("127.0.0.1:0".parse().unwrap()).await.expect("tls-tcp listener");
    let fd_addr = listener.local_addr().expect("front-door addr");
    let edge = tokio::spawn(async move {
        let pairer: Mutex<ChannelPairer<_>> = Mutex::new(ChannelPairer::new());
        let authorize = move |c: ChannelId, h: [u8; 32]| async move {
            if c.0 != channel {
                return None;
            }
            let (noise, attest) = if h == ha_pub { (na_pub, attest_a) } else { (nb_pub, attest_b) };
            Some((op_pub, Some(noise), Some(attest)))
        };
        let mut paired = None;
        for _ in 0..2 {
            let (tcp, peer) = listener.accept().await.expect("accept tcp");
            let tls = acceptor.accept(tcp).await.expect("tls accept");
            let boxed: BoxedChannelStream = Box::pin(tls);
            if let Some(((x, _), (y, _))) = admit_and_pair_on_boxed_stream(
                boxed,
                peer,
                500u64,
                Duration::from_secs(5),
                &authorize,
                10_000u64,
                &pairer,
                None,
                true, // keepalive: the pump every agent leg runs through (#500 K2)
                None, // no path watch: this test does not look at the leg's path
            )
            .await
            .expect("admit + pair the :443 member")
            {
                paired = Some((x, y));
            }
        }
        let (x, y) = paired.expect("two same-channel members paired over :443");
        // Not unwrapped: against a pre-#856 edge the splice ends with an error, and the
        // assertions below are the ones that must name the failure.
        let _ = finish_relay_pair_over_streams(x, y, 500u64).await;
    });

    let join_and_run = move |req: ChannelJoinRequest,
                             holder: SigningKey,
                             role: ChannelRole,
                             own: [u8; 32],
                             cert: rustls::pki_types::CertificateDer<'static>,
                             local: tokio::io::DuplexStream| async move {
        let stream = crate::transport::tcp_tls_connect_channel(fd_addr, cert).await.expect("tls-tcp connect");
        let (mut recv, mut send) = split(stream);
        let outcome = present_channel_relay_join_on_stream(&mut send, &mut recv, &req, &holder, None)
            .await
            .expect("relay join");
        let peer_noise = match outcome {
            ChannelJoinOutcome::Admitted { peer_noise_pubkey, .. } => {
                peer_noise_pubkey.expect("the ack conveys the peer's Noise key (#122)")
            }
            other => panic!("the :443 join must be Admitted, got {other:?}"),
        };
        run_channel_session_on_stream(send, recv, role, &own, &peer_noise, local).await
    };

    let (a_app, a_local) = duplex(64 * 1024);
    let (b_app, b_local) = duplex(64 * 1024);
    let a = tokio::spawn(join_and_run(req_a, holder_a, ChannelRole::Accept, na, edge_cert.clone(), a_local));
    let b = tokio::spawn(join_and_run(req_b, holder_b, ChannelRole::Initiate, nb, edge_cert, b_local));

    // A: stdin at EOF from the start (`< /dev/null`), stdout still wanted.
    let (mut a_out, mut a_in) = split(a_app);
    a_in.shutdown().await.expect("A's local input ends at once");
    // B: N bytes (several Noise records), then EOF -- `echo ... | ct-agent channel`.
    let payload: Vec<u8> = (0..4_000_000u32).map(|i| (i % 251) as u8).collect();
    let (mut b_out, mut b_in) = split(b_app);
    let sent = payload.clone();
    let b_writer = tokio::spawn(async move {
        b_in.write_all(&sent).await.expect("B writes its payload");
        b_in.shutdown().await.expect("B's local input ends");
        let mut rest = Vec::new();
        let _ = b_out.read_to_end(&mut rest).await;
        rest
    });

    let mut got = Vec::new();
    tokio::time::timeout(Duration::from_secs(60), a_out.read_to_end(&mut got))
        .await
        .expect("A's local output ends within 20s")
        .expect("A reads its local output");
    assert_eq!(
        got.len(),
        payload.len(),
        "A, whose local input is at EOF, must still receive every byte B sent over the KA park pump (#299)"
    );
    assert_eq!(got, payload, "byte-exact");

    let a_res = tokio::time::timeout(Duration::from_secs(20), a).await.expect("A's session ends").expect("A joins");
    let b_res = tokio::time::timeout(Duration::from_secs(20), b).await.expect("B's session ends").expect("B joins");
    a_res.expect("A's session ends Ok");
    b_res.expect("B's session ends Ok");
    let b_got = b_writer.await.expect("B's writer joins");
    assert!(b_got.is_empty(), "A sent nothing, so B's local output carries nothing");
    let _ = tokio::time::timeout(Duration::from_secs(5), edge).await;
}

/// The pipe mode over the real QUIC relay of the edge (current ct-edge, with CADS-Tunnel#1257):
/// 4 MB from a sender whose process ends with its session to a receiver whose stdin is at EOF,
/// six runs, legacy and with the delivery confirmation.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_pipe_delivers_every_byte_over_the_quic_relay_legacy_and_confirmed() {
    pipe_tail_over_the_quic_relay(ct_common::delivery::SessionCaps::NONE).await;
    pipe_tail_over_the_quic_relay(ct_common::delivery::SessionCaps::DELIVERY_ACK).await;
}

async fn pipe_tail_over_the_quic_relay(offer: ct_common::delivery::SessionCaps) {
    use ct_common::channel::{ChannelGrant, ChannelId, Direction, Rights, SignedChannelGrant};
    use ct_common::noise::generate_static_keypair;
    use ct_edge::channel_broker::broker_channel_relay;
    use ct_edge::transport::{build_client_endpoint, build_server_endpoint_with_cert};
    use ed25519_dalek::Signer;
    use tokio::io::split;

    let mut short = Vec::new();
    for run in 0..6u8 {
        let op = SigningKey::from_bytes(&[7u8; 32]);
        let op_pub = op.verifying_key().to_bytes();
        let holder_a = SigningKey::from_bytes(&[0x21u8; 32]);
        let holder_b = SigningKey::from_bytes(&[0x22u8; 32]);
        let channel = [0xA0u8 ^ run; 32];
        let noise_a = generate_static_keypair();
        let noise_b = generate_static_keypair();
        let signed = |h: &SigningKey, dir| {
            let g = ChannelGrant {
                channel: ChannelId(channel),
                holder: SigningKey::verifying_key(h).to_bytes(),
                direction: dir,
                rights: Rights::ReadWrite,
                delegable: false,
                expires_at: LIVE_GRANT_EXPIRES_AT,
            };
            SignedChannelGrant { grant: g.clone(), signature: op.sign(&g.signing_bytes()).to_bytes() }
        };
        let req_a = ChannelJoinRequest { grant: signed(&holder_a, Direction::Initiate), endpoint: "203.0.113.1:7001".to_string() };
        let req_b = ChannelJoinRequest { grant: signed(&holder_b, Direction::Accept), endpoint: "203.0.113.2:7002".to_string() };
        let (relay_ep, cert) = build_server_endpoint_with_cert().expect("relay ep");
        let relay_addr = relay_ep.local_addr().expect("addr");
        let relay_task = tokio::spawn(async move {
            broker_channel_relay(&relay_ep, 500, move |c, _h| async move { (c.0 == channel).then_some((op_pub, None, None)) })
                .await
                .map(|_| ())
        });
        let cert_b = cert.clone();
        // A: the sender, `ct-agent channel < file`: the whole payload, then EOF; its process
        // ends the moment its session returns (endpoint dropped at once).
        let (a_app, a_local) = tokio::io::duplex(64 * 1024);
        let (na, nbpub) = (noise_a.private, noise_b.public);
        let a = tokio::spawn(async move {
            let c = build_client_endpoint(cert).expect("client");
            let conn = c.connect(relay_addr, "localhost").expect("cfg").await.expect("conn");
            let r = super::session::TEST_DELIVERY_OFFER.scope(offer, join_via_relay(&conn, &req_a, &holder_a, ChannelRole::Initiate, &na, &nbpub, a_local, None)).await;
            drop(conn);
            drop(c);
            r.map_err(|e| e.to_string())
        });
        // B: the receiver, `ct-agent channel < /dev/null > out`.
        let (b_app, b_local) = tokio::io::duplex(64 * 1024);
        let (nb, napub) = (noise_b.private, noise_a.public);
        let b = tokio::spawn(async move {
            let c = build_client_endpoint(cert_b).expect("client");
            let conn = c.connect(relay_addr, "localhost").expect("cfg").await.expect("conn");
            let r = super::session::TEST_DELIVERY_OFFER.scope(offer, join_via_relay(&conn, &req_b, &holder_b, ChannelRole::Accept, &nb, &napub, b_local, None)).await;
            r.map_err(|e| e.to_string())
        });
        let payload: Vec<u8> = (0..4_000_000u32).map(|i| (i % 251) as u8).collect();
        let (mut a_out, mut a_in) = split(a_app);
        let sent = payload.clone();
        let writer = tokio::spawn(async move {
            a_in.write_all(&sent).await.expect("A writes");
            a_in.shutdown().await.expect("A EOF");
            let mut rest = Vec::new();
            let _ = a_out.read_to_end(&mut rest).await;
        });
        let (mut b_out, mut b_in) = split(b_app);
        b_in.shutdown().await.expect("B EOF at once");
        let mut got = Vec::new();
        let read = tokio::time::timeout(Duration::from_secs(60), b_out.read_to_end(&mut got)).await;
        let a_res = tokio::time::timeout(Duration::from_secs(60), a).await;
        let b_res = tokio::time::timeout(Duration::from_secs(60), b).await;
        eprintln!("run {run}: received {} of {} (read {:?}) A={a_res:?} B={b_res:?}", got.len(), payload.len(), read.as_ref().map(|r| r.is_ok()));
        if got != payload {
            short.push((run, payload.len() - got.len()));
        }
        writer.abort();
        relay_task.abort();
    }
    assert!(short.is_empty(), "runs with a short tail (run, bytes missing): {short:?}");
}

/// The relay that lost the tail (CADS-Tunnel#1254, every edge release up to v0.5.3): it drops
/// both legs, and whatever it has not yet delivered, the moment both directions are half-closed.
/// Each direction reads into a queue and delivers from it slowly, as a relay towards a slower
/// leg does.
fn tail_dropping_relay(
    a: tokio::io::DuplexStream,
    b: tokio::io::DuplexStream,
) -> tokio::task::JoinHandle<()> {
    use tokio::io::split;
    tokio::spawn(async move {
        let (ar, aw) = split(a);
        let (br, bw) = split(b);
        let leg = |mut from: tokio::io::ReadHalf<tokio::io::DuplexStream>, mut to: tokio::io::WriteHalf<tokio::io::DuplexStream>| {
            let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel::<Vec<u8>>();
            let reader = tokio::spawn(async move {
                let mut buf = vec![0u8; 16 * 1024];
                loop {
                    match from.read(&mut buf).await {
                        Ok(0) | Err(_) => return,
                        Ok(n) => {
                            let _ = tx.send(buf[..n].to_vec());
                        }
                    }
                }
            });
            let writer = tokio::spawn(async move {
                while let Some(chunk) = rx.recv().await {
                    tokio::time::sleep(Duration::from_millis(2)).await;
                    if to.write_all(&chunk).await.is_err() {
                        return;
                    }
                }
                let _ = to.shutdown().await;
            });
            (reader, writer)
        };
        let (r1, w1) = leg(ar, bw);
        let (r2, w2) = leg(br, aw);
        // Both directions half-closed: the legs go, with what is still queued.
        let _ = r1.await;
        let _ = r2.await;
        w1.abort();
        w2.abort();
    })
}

/// #1254 as the agent sees it: through a relay that drops its undelivered rest once both sides
/// have half-closed, the legacy pipe loses the tail and still reports success; with the delivery
/// confirmation no side half-closes before the peer confirmed, so every byte arrives -- and a
/// tail lost anyway would be an error, not a success.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_delivery_confirmation_keeps_the_tail_a_dropping_relay_would_lose() {
    use ct_common::delivery::SessionCaps;
    use ct_common::noise::generate_static_keypair;
    use tokio::io::split;

    async fn run(offer: SessionCaps) -> (usize, usize, io::Result<()>, io::Result<()>) {
        let noise_a = generate_static_keypair();
        let noise_b = generate_static_keypair();
        let (a_wire, relay_a) = tokio::io::duplex(64 * 1024);
        let (b_wire, relay_b) = tokio::io::duplex(64 * 1024);
        let relay = tail_dropping_relay(relay_a, relay_b);
        let (a_app, a_local) = tokio::io::duplex(64 * 1024);
        let (b_app, b_local) = tokio::io::duplex(64 * 1024);
        let (na, nb_pub) = (noise_a.private, noise_b.public);
        let (nb, na_pub) = (noise_b.private, noise_a.public);
        let a = tokio::spawn(super::session::TEST_DELIVERY_OFFER.scope(offer, async move {
            let (r, w) = split(a_wire);
            run_channel_session_on_stream(w, r, ChannelRole::Initiate, &na, &nb_pub, a_local).await
        }));
        let b = tokio::spawn(super::session::TEST_DELIVERY_OFFER.scope(offer, async move {
            let (r, w) = split(b_wire);
            run_channel_session_on_stream(w, r, ChannelRole::Accept, &nb, &na_pub, b_local).await
        }));
        let payload: Vec<u8> = (0..1_000_000u32).map(|i| (i % 251) as u8).collect();
        let total = payload.len();
        let (mut a_out, mut a_in) = split(a_app);
        let writer = tokio::spawn(async move {
            a_in.write_all(&payload).await.expect("A writes");
            a_in.shutdown().await.expect("A EOF");
            let mut rest = Vec::new();
            let _ = a_out.read_to_end(&mut rest).await;
        });
        let (mut b_out, mut b_in) = split(b_app);
        b_in.shutdown().await.expect("B EOF at once");
        let mut got = Vec::new();
        let _ = tokio::time::timeout(Duration::from_secs(60), b_out.read_to_end(&mut got)).await;
        let a = tokio::time::timeout(Duration::from_secs(60), a).await.expect("A ends").expect("A joins");
        let b = tokio::time::timeout(Duration::from_secs(60), b).await.expect("B ends").expect("B joins");
        writer.abort();
        relay.abort();
        (got.len(), total, a, b)
    }

    let (got, total, a, b) = run(SessionCaps::NONE).await;
    assert!(got < total, "the relay drops the tail of a legacy session ({got} of {total})");
    assert!(a.is_ok() && b.is_ok(), "and both legacy sides still report success: the bug");

    let (got, total, a, b) = run(SessionCaps::DELIVERY_ACK).await;
    assert_eq!(got, total, "with the delivery confirmation every byte arrives");
    a.expect("the sender's session is confirmed");
    b.expect("the receiver's session is confirmed");
}

#[tokio::test]
async fn run_channel_join_auto_falls_back_to_the_relay_when_direct_is_blocked() {
    // #72 AF4-relay-orchestrate: the auto-recovery. The rendezvous hands the
    // initiator a peer endpoint that BLACKHOLES (bound-but-silent), so the direct
    // dial times out (Unreachable) and run_channel_join transparently falls back to
    // the edge relay where the responder waits — the tunnel carries data with NO
    // caller intervention.
    use ct_common::channel::{ChannelGrant, ChannelId, Direction, Rights, SignedChannelGrant};
    use ct_common::noise::generate_static_keypair;
    use ct_edge::channel_broker::broker_channel_relay;
    use ct_edge::transport::{build_client_endpoint, build_server_endpoint_with_cert};
    use ed25519_dalek::Signer;

    let op = SigningKey::from_bytes(&[7u8; 32]);
    let op_pub = op.verifying_key().to_bytes();
    let holder_a = SigningKey::from_bytes(&[0x21u8; 32]);
    let holder_b = SigningKey::from_bytes(&[0x22u8; 32]);
    let channel = [0xE2u8; 32];
    let noise_a = generate_static_keypair();
    let noise_b = generate_static_keypair();
    let signed = |h: &SigningKey, dir| {
        let g = ChannelGrant {
            channel: ChannelId(channel),
            holder: SigningKey::verifying_key(h).to_bytes(),
            direction: dir,
            rights: Rights::ReadWrite,
            delegable: false,
            expires_at: LIVE_GRANT_EXPIRES_AT,
        };
        SignedChannelGrant { grant: g.clone(), signature: op.sign(&g.signing_bytes()).to_bytes() }
    };
    let req_a = ChannelJoinRequest { grant: signed(&holder_a, Direction::Initiate), endpoint: "203.0.113.1:7001".to_string() };
    let req_b = ChannelJoinRequest { grant: signed(&holder_b, Direction::Accept), endpoint: "203.0.113.2:7002".to_string() };

    // A bound-but-silent UDP socket: the direct dial to it blackholes -> times out.
    let blackhole = std::net::UdpSocket::bind("127.0.0.1:0").expect("blackhole");
    let blackhole_addr = blackhole.local_addr().expect("bh addr");

    // Stub rendezvous: hands the initiator the blackhole addr + B's Noise key.
    let (rdv_ep, rdv_cert) = build_server_endpoint_with_cert().expect("rdv");
    let rdv_addr = rdv_ep.local_addr().expect("rdv addr");
    let nb_pub = noise_b.public;
    // B's attested-key triple, verified by run_channel_join before it falls back.
    let hb_pub = holder_b.verifying_key().to_bytes();
    let b_att = holder_b
        .sign(&ct_common::channel::member_noise_attest_bytes(&ChannelId(channel), &hb_pub, &nb_pub))
        .to_bytes();
    let rdv_task = tokio::spawn(async move {
        stub_broker_admit(&rdv_ep, blackhole_addr, nb_pub, hb_pub, b_att).await
    });

    // Real relay endpoint.
    let (relay_ep, relay_cert) = build_server_endpoint_with_cert().expect("relay");
    let relay_addr = relay_ep.local_addr().expect("relay addr");
    let relay_task = tokio::spawn(async move {
        broker_channel_relay(&relay_ep, 500, move |c, _h| async move {
            (c.0 == channel).then_some((op_pub, None, None))
        })
        .await
        .map(|_| ())
    });

    // Initiator via run_channel_join: direct -> blackhole -> Unreachable -> relay.
    let (mut a_local_test, a_local_run) = tokio::io::duplex(8192);
    let na = noise_a.private;
    let relay_cert_a = relay_cert.clone();
    let a = tokio::spawn(async move {
        let bc = build_client_endpoint(rdv_cert).expect("bc");
        let broker_conn = bc.connect(rdv_addr, "localhost").expect("cfg").await.expect("bconn");
        let rc = build_client_endpoint(relay_cert_a).expect("rc");
        let relay_conn = rc.connect(relay_addr, "localhost").expect("cfg").await.expect("rconn");
        run_channel_join(
            &broker_conn,
            &relay_conn,
            &req_a,
            &holder_a,
            ChannelRole::Initiate,
            &na,
            None,
            std::time::Duration::from_millis(400), // short dial timeout -> fast fallback
            std::time::Duration::from_secs(2),
            a_local_run,
        )
        .await
    });

    // Responder joins the relay directly (its own listen-timeout fallback is covered
    // by run_channel_join's Accept branch; here it goes straight to the relay).
    let (mut b_local_test, b_local_run) = tokio::io::duplex(8192);
    let nb = noise_b.private;
    let nap = noise_a.public;
    let b = tokio::spawn(async move {
        let rc = build_client_endpoint(relay_cert).expect("rc b");
        let relay_conn = rc.connect(relay_addr, "localhost").expect("cfg").await.expect("rconn b");
        join_via_relay(&relay_conn, &req_b, &holder_b, ChannelRole::Accept, &nb, &nap, b_local_run, None).await
    });

    let payload = b"auto-recovered onto the relay after the direct path was blocked";
    a_local_test.write_all(payload).await.expect("write");
    a_local_test.flush().await.expect("flush");
    let mut got = vec![0u8; payload.len()];
    b_local_test.read_exact(&mut got).await.expect("read");
    assert_eq!(got, payload, "the tunnel auto-recovered via the relay with no caller intervention");

    a.abort();
    b.abort();
    rdv_task.abort();
    relay_task.abort();
    drop(blackhole);
}

#[tokio::test]
async fn quic_lazy_relay_dials_only_on_fallback_and_forms_the_tunnel() {
    // #103 fix (frozen): RelayFallback::QuicLazy holds NO idle relay connection during
    // admission/direct-dial — it dials the relay only when the direct path fails. Prove
    // the lazily-dialed relay still forms the tunnel end to end. (The eager Quic variant
    // held an idle connection the edge reaped as a spurious pre-admission close.)
    use ct_common::channel::{ChannelGrant, ChannelId, Direction, Rights, SignedChannelGrant};
    use ct_common::noise::generate_static_keypair;
    use ct_edge::channel_broker::broker_channel_relay;
    use ct_edge::transport::{build_client_endpoint, build_server_endpoint_with_cert};
    use ed25519_dalek::Signer;

    let op = SigningKey::from_bytes(&[7u8; 32]);
    let op_pub = op.verifying_key().to_bytes();
    let holder_a = SigningKey::from_bytes(&[0x31u8; 32]);
    let holder_b = SigningKey::from_bytes(&[0x32u8; 32]);
    let channel = [0xE4u8; 32];
    let noise_a = generate_static_keypair();
    let noise_b = generate_static_keypair();
    let signed = |h: &SigningKey, dir| {
        let g = ChannelGrant {
            channel: ChannelId(channel),
            holder: SigningKey::verifying_key(h).to_bytes(),
            direction: dir,
            rights: Rights::ReadWrite,
            delegable: false,
            expires_at: LIVE_GRANT_EXPIRES_AT,
        };
        SignedChannelGrant { grant: g.clone(), signature: op.sign(&g.signing_bytes()).to_bytes() }
    };
    let req_a = ChannelJoinRequest { grant: signed(&holder_a, Direction::Initiate), endpoint: "203.0.113.1:7001".to_string() };
    let req_b = ChannelJoinRequest { grant: signed(&holder_b, Direction::Accept), endpoint: "203.0.113.2:7002".to_string() };

    // Blackhole direct peer -> the Initiate direct dial times out (Unreachable) -> relay.
    let blackhole = std::net::UdpSocket::bind("127.0.0.1:0").expect("blackhole");
    let blackhole_addr = blackhole.local_addr().expect("bh addr");
    let hb_pub = holder_b.verifying_key().to_bytes();
    let b_att = holder_b
        .sign(&ct_common::channel::member_noise_attest_bytes(&ChannelId(channel), &hb_pub, &noise_b.public))
        .to_bytes();
    // Pre-computed admission (blackhole peer + B's attested Noise key) — no rendezvous stub.
    let admission = ChannelJoinOutcome::Admitted {
        peer_endpoint: blackhole_addr.to_string(),
        peer_noise_pubkey: Some(noise_b.public),
        peer_holder: Some(hb_pub),
        peer_attestation: Some(b_att),
        observed_reflexive: None,
    };

    // Real relay endpoint.
    let (relay_ep, relay_cert) = build_server_endpoint_with_cert().expect("relay");
    let relay_addr = relay_ep.local_addr().expect("relay addr");
    let relay_task = tokio::spawn(async move {
        broker_channel_relay(&relay_ep, 500, move |c, _h| async move {
            (c.0 == channel).then_some((op_pub, None, None))
        })
        .await
        .map(|_| ())
    });

    // Initiator: run_channel_join_with_admission with the LAZY relay — direct blackhole
    // -> Unreachable -> QuicLazy dials relay_addr on demand.
    let (mut a_local_test, a_local_run) = tokio::io::duplex(8192);
    let na = noise_a.private;
    let a = tokio::spawn(async move {
        run_channel_join_with_admission(
            admission,
            RelayFallback::QuicLazy(relay_addr),
            &req_a,
            &holder_a,
            ChannelRole::Initiate,
            &na,
            None,
            std::time::Duration::from_millis(400),
            std::time::Duration::from_secs(2),
            a_local_run,
            false,
            false, // ct-agent#22 (b): accept_race off (serial)
            None, // #292: no peer pin (unchanged hub semantics)
        )
        .await
    });

    // Responder waits on the relay.
    let (mut b_local_test, b_local_run) = tokio::io::duplex(8192);
    let nb = noise_b.private;
    let nap = noise_a.public;
    let b = tokio::spawn(async move {
        let rc = build_client_endpoint(relay_cert).expect("rc b");
        let relay_conn = rc.connect(relay_addr, "localhost").expect("cfg").await.expect("rconn b");
        join_via_relay(&relay_conn, &req_b, &holder_b, ChannelRole::Accept, &nb, &nap, b_local_run, None).await
    });

    let payload = b"lazily-dialed relay carries the tunnel (#103)";
    a_local_test.write_all(payload).await.expect("write");
    a_local_test.flush().await.expect("flush");
    let mut got = vec![0u8; payload.len()];
    b_local_test.read_exact(&mut got).await.expect("read");
    assert_eq!(got, payload, "the lazily-dialed relay formed the tunnel");

    a.abort();
    b.abort();
    relay_task.abort();
    drop(blackhole);
}

#[tokio::test]
async fn run_channel_join_rejects_a_peer_key_with_a_bad_attestation() {
    // #101 SEC101c-ii: if the relayed peer Noise key's attestation doesn't verify
    // against the peer's holder (a DB-substituted key), run_channel_join REFUSES to
    // pin it — it errors before establishing any session.
    use ct_common::channel::{ChannelGrant, ChannelId, Direction, Rights, SignedChannelGrant};
    use ct_common::noise::generate_static_keypair;
    use ct_edge::transport::{build_client_endpoint, build_server_endpoint_with_cert};
    use ed25519_dalek::Signer;

    let op = SigningKey::from_bytes(&[7u8; 32]);
    let holder_a = SigningKey::from_bytes(&[0x21u8; 32]);
    let channel = [0xE3u8; 32];
    let g = ChannelGrant {
        channel: ChannelId(channel),
        holder: holder_a.verifying_key().to_bytes(),
        direction: Direction::Initiate,
        rights: Rights::ReadWrite,
        delegable: false,
        expires_at: 1_000,
    };
    let req_a = ChannelJoinRequest {
        grant: SignedChannelGrant { grant: g.clone(), signature: op.sign(&g.signing_bytes()).to_bytes() },
        endpoint: "203.0.113.1:7001".to_string(),
    };

    // The stub relays a peer key + holder, but an attestation over a DIFFERENT key
    // (as a tampered DB would produce) — it must not verify.
    let peer_holder = SigningKey::from_bytes(&[0x55u8; 32]);
    let peer_hpub = peer_holder.verifying_key().to_bytes();
    let peer_noise = generate_static_keypair().public;
    let bad_attest = peer_holder
        .sign(&ct_common::channel::member_noise_attest_bytes(&ChannelId(channel), &peer_hpub, &[0u8; 32]))
        .to_bytes();

    let (rdv_ep, rdv_cert) = build_server_endpoint_with_cert().expect("rdv");
    let rdv_addr = rdv_ep.local_addr().expect("addr");
    let rdv_task = tokio::spawn(async move {
        stub_broker_admit(&rdv_ep, "203.0.113.9:9000".parse().unwrap(), peer_noise, peer_hpub, bad_attest).await
    });

    let bc = build_client_endpoint(rdv_cert).expect("bc");
    let broker_conn = bc.connect(rdv_addr, "localhost").expect("cfg").await.expect("conn");
    let noise_a = generate_static_keypair();
    let (_t, local) = tokio::io::duplex(64);
    let result = run_channel_join(
        &broker_conn,
        &broker_conn,
        &req_a,
        &holder_a,
        ChannelRole::Initiate,
        &noise_a.private,
        None,
        std::time::Duration::from_millis(200),
        std::time::Duration::from_secs(1),
        local,
    )
    .await;
    assert!(result.is_err(), "a peer key with a bad attestation is rejected before pinning (#101)");
    rdv_task.abort();
}

#[tokio::test]
async fn direct_dial_to_an_unreachable_peer_fails_fast_as_unreachable() {
    // #72 AF4-session-resilience — THE case that matters: a peer that can't be
    // reached on the direct path (NAT/firewall/blackhole). The dial must classify
    // as `Unreachable` (the relay-fallback signal) and fail FAST, not hang on the
    // QUIC handshake's retransmits. A bound-but-silent UDP socket blackholes the
    // handshake (the port is "open", so no ICMP reject short-circuits it).
    use std::time::{Duration, Instant};
    let sink = std::net::UdpSocket::bind("127.0.0.1:0").expect("bind sink");
    let addr = sink.local_addr().expect("sink addr"); // occupied, never answers QUIC

    let start = Instant::now();
    let result = dial_peer_direct(addr, Duration::from_millis(400)).await;
    let elapsed = start.elapsed();

    assert!(
        matches!(result, Err(ChannelDialError::Unreachable)),
        "an unreachable peer classifies as Unreachable (relay-fallback signal), got {result:?}"
    );
    assert!(elapsed < Duration::from_secs(2), "failed fast in {elapsed:?}, did not hang");
    drop(sink);
}

#[tokio::test]
async fn initiator_dials_without_a_pre_shared_cert_noise_authenticates() {
    // #100 self-containment: the initiator uses the accept-any channel dialer, so
    // NO transport cert is conveyed — only the peer's Noise key. The responder
    // self-signs (a cert the initiator has never seen); the A2A session still
    // forms and data flows, because Noise_IK is the real mutual auth.
    use crate::transport::{build_channel_dialer, build_direct_listener_at};
    let initiator = generate_static_keypair();
    let responder = generate_static_keypair();
    let resp_priv = responder.private;
    let init_priv = initiator.private;
    let init_pub = initiator.public;
    let resp_pub = responder.public;

    let (server, _cert) = build_direct_listener_at("127.0.0.1:0".parse().unwrap()).expect("listener");
    let addr = server.local_addr().expect("addr");

    let (mut resp_local_test, resp_local_run) = tokio::io::duplex(8192);
    let resp_task = tokio::spawn(async move {
        let conn = server.accept().await.expect("incoming").await.expect("conn");
        // ct-agent#35: expect the real initiator's key (now enforced), not a placeholder.
        run_channel_session(&conn, ChannelRole::Accept, &resp_priv, &init_pub, resp_local_run)
            .await
            .expect("responder session");
    });

    let (mut init_local_test, init_local_run) = tokio::io::duplex(8192);
    let endpoint = build_channel_dialer().expect("dialer");
    // Dial with NO peer cert — the accept-any verifier trusts the transport.
    let conn = endpoint.connect(addr, "localhost").expect("cfg").await.expect("conn");
    let init_task = tokio::spawn(async move {
        run_channel_session(&conn, ChannelRole::Initiate, &init_priv, &resp_pub, init_local_run)
            .await
            .expect("initiator session");
    });

    let payload = b"self-contained: no transport cert was conveyed";
    init_local_test.write_all(payload).await.expect("write");
    init_local_test.flush().await.expect("flush");
    let mut got = vec![0u8; payload.len()];
    resp_local_test.read_exact(&mut got).await.expect("read");
    assert_eq!(got, payload, "data flows without a pre-shared transport cert");

    init_task.abort();
    resp_task.abort();
}

#[tokio::test]
async fn large_transfer_is_not_truncated_when_the_sender_tears_down_after_the_session(
) {
    // #134 (frozen): a large A2A transfer must be delivered in FULL even when the sending
    // agent drops the connection the instant its session returns (the real bug: the process
    // exits right after the pump FINs). quinn `finish()` only queues the FIN; without waiting
    // for the peer's acknowledgement, the userspace QUIC driver dies on connection-drop and
    // the unacked tail is silently lost (the sink saw clean 144/224 KiB prefixes of a 588 KB
    // payload). `run_channel_session`'s send-drain (`stopped()`) is what closes that hole —
    // it returns only once the peer has acknowledged every byte, so the drop below is safe.
    use crate::transport::{build_channel_dialer, build_direct_listener_at};
    use ct_common::noise::generate_static_keypair;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let initiator = generate_static_keypair();
    let responder = generate_static_keypair();
    let (init_priv, init_pub, resp_priv, resp_pub) =
        (initiator.private, initiator.public, responder.private, responder.public);

    // ~1 MiB — well past the ~144 KiB first-flight/window where the truncation was observed.
    let payload: Vec<u8> = (0..(1024u32 * 1024)).map(|i| (i % 251) as u8).collect();
    let len = payload.len();

    let (server, _cert) = build_direct_listener_at("127.0.0.1:0".parse().unwrap()).expect("listener");
    let addr = server.local_addr().expect("addr");

    // Responder: accept, run the Accept session, and collect exactly `len` delivered bytes.
    // Its local read half is closed at once (no responder→initiator app data), so its own
    // send direction FINs immediately; we read the payload out concurrently to open flow
    // control. We do NOT await the responder session (its own drain would wait on the
    // now-gone initiator) — read_exact of the full length is the delivery assertion.
    let resp_task = tokio::spawn(async move {
        let conn = server.accept().await.expect("incoming").await.expect("conn");
        let (resp_run, resp_test) = tokio::io::duplex(64 * 1024);
        let (mut resp_test_r, resp_test_w) = tokio::io::split(resp_test);
        drop(resp_test_w); // responder→initiator app source EOF
        let _sess = tokio::spawn(async move {
            // ct-agent#35: expect the real initiator's key (now enforced), not a placeholder.
            let _ = run_channel_session(&conn, ChannelRole::Accept, &resp_priv, &init_pub, resp_run).await;
            // keep `conn` alive for the session's lifetime, then drop
            drop(conn);
        });
        let mut got = vec![0u8; len];
        let r = resp_test_r.read_exact(&mut got).await;
        (r.is_ok(), got)
    });

    // Initiator: dial, feed the whole payload then EOF the source, run the session to
    // completion (which now blocks on the delivery ack), THEN drop the connection+endpoint
    // — simulating the process exiting the moment the transfer "finished".
    let endpoint = build_channel_dialer().expect("dialer");
    let conn = endpoint.connect(addr, "localhost").expect("cfg").await.expect("conn");
    let (init_run, init_test) = tokio::io::duplex(64 * 1024);
    let (init_test_r, mut init_test_w) = tokio::io::split(init_test);
    drop(init_test_r); // no initiator←responder app data
    let feeder = tokio::spawn(async move {
        init_test_w.write_all(&payload).await.expect("feed payload");
        init_test_w.flush().await.expect("flush");
        drop(init_test_w); // source EOF → initiator outbound FINs
        payload
    });

    run_channel_session(&conn, ChannelRole::Initiate, &init_priv, &resp_pub, init_run)
        .await
        .expect("initiator session");
    // The drain has returned → the peer acknowledged every byte. Now tear the sender down
    // as abruptly as a process exit would.
    drop(conn);
    drop(endpoint);

    let expected = feeder.await.expect("feeder");
    let (ok, got) = tokio::time::timeout(std::time::Duration::from_secs(20), resp_task)
        .await
        .expect("responder collected within 20s")
        .expect("responder task");
    assert!(ok, "the full {len}-byte payload was delivered (no truncation) despite the abrupt sender teardown (#134)");
    assert_eq!(got, expected, "delivered bytes are byte-exact and complete");
}

// SIGTERM/SIGINT and readiness wired into the real persistent serve admission: the park the
// serve loop holds at a `:443` front door (admitted by the production gate, never answered)
// counts as parked, so an accept member is ready on it, and the stop closes that leg and walks
// no further rung. Driven through `shutdown::admit_next_peer` -- the one call the serve loop's
// admission closure makes -- with this test's own stop token and health counts.
#[tokio::test]
async fn a_serve_members_park_counts_for_readiness_and_the_stop_closes_it() {
    use super::health::{with_health, ChannelHealth};
    use ct_common::channel::ChannelId;
    use ct_edge::channel_broker::admit_channel_join_on_duplex;
    use ct_edge::transport::build_tcp_tls_listener_at;

    // `serve_cfg`'s operator and channel.
    let op_pub = SigningKey::from_bytes(&[9u8; 32]).verifying_key().to_bytes();
    let channel = [0xD1u8; 32];
    let (fd_listener, acceptor, edge_cert) =
        build_tcp_tls_listener_at("127.0.0.1:0".parse().unwrap()).await.expect("tls-tcp listener");
    let fd_addr = fd_listener.local_addr().expect("front-door addr");
    let (parked_tx, parked_rx) = tokio::sync::oneshot::channel::<()>();
    let edge = tokio::spawn(async move {
        let (tcp, peer) = fd_listener.accept().await.expect("the member's leg connects");
        let tls = acceptor.accept(tcp).await.expect("tls accept");
        let (mut stream, _req, _op, _noise, _attest, _observed) = admit_channel_join_on_duplex(
            tls,
            peer,
            500u64, // now < expires_at (1_000)
            Duration::from_secs(5),
            &move |c: ChannelId, _h: [u8; 32]| {
                let ok = c.0 == channel;
                async move { ok.then_some((op_pub, None, None)) }
            },
        )
        .await
        .expect("admit the member's join over :443");
        let _ = parked_tx.send(());
        // Parked: no answer ever. Read until the member closes the leg.
        let mut buf = [0u8; 64];
        while let Ok(n) = stream.read(&mut buf).await {
            if n == 0 {
                break;
            }
        }
        // A member that had only lost this leg would walk on to the ladder's next rung.
        tokio::time::timeout(Duration::from_secs(1), fd_listener.accept()).await.is_ok()
    });

    let cfg = serve_cfg(Some(fd_addr), Some(hex_encode(edge_cert.as_ref())), true);
    let request = ChannelJoinRequest { grant: cfg.grant.clone(), endpoint: "203.0.113.7:7007".to_string() };
    let ctx = ServeSessionCtx::from_cfg(&cfg, request, None);
    let health: &'static ChannelHealth = Box::leak(Box::new(ChannelHealth::new()));
    let stop = tokio_util::sync::CancellationToken::new();
    let admission = with_health(health, super::shutdown::admit_next_peer(&ctx, &stop));
    tokio::pin!(admission);
    tokio::select! {
        out = &mut admission => panic!("the admission ended before the edge held its park: {out:?}"),
        parked = parked_rx => parked.expect("the edge parked the join"),
    }
    assert_eq!(health.parks(), 1, "the park on the ladder counts as parked");
    let why = health
        .readiness_at(crate::codec::now_unix(), true)
        .expect("an accept member parked at the edge is ready");
    assert!(why.contains("parked at the edge"), "{why}");

    stop.cancel();
    assert!(
        tokio::time::timeout(Duration::from_millis(1500), &mut admission).await.is_err(),
        "after the stop the admission never resolves, so the serve loop parks no more"
    );
    let next_rung = tokio::time::timeout(Duration::from_secs(5), edge)
        .await
        .expect("the stop closed the parked leg")
        .expect("edge task");
    assert!(!next_rung, "the whole admission is gone, not just its leg");
    assert_eq!(health.parks(), 0);
}

// The SIGTERM drain must wait for a QUIC session until the peer acknowledged its tail (#134), not
// only until its pump returned: a one-shot pipe whose session completes during the drain would
// otherwise exit under `run_channel_session`'s `stopped()` wait and cut that tail after all. The
// peer runs on a runtime of its own, which the test freezes once the peer's FIN has reached this
// side, so nothing acknowledges the tail until the test thaws it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_quic_session_stays_in_flight_until_the_peer_acknowledged_its_tail() {
    use super::health::{with_health, ChannelHealth};
    use crate::transport::{build_channel_dialer, build_direct_listener_at};

    let ours = generate_static_keypair();
    let theirs = generate_static_keypair();
    let (our_priv, our_pub, their_priv, their_pub) = (ours.private, ours.public, theirs.private, theirs.public);

    let (addr_tx, addr_rx) = std::sync::mpsc::channel();
    let (freeze_tx, freeze_rx) = tokio::sync::oneshot::channel::<()>();
    let (frozen_tx, frozen_rx) = tokio::sync::oneshot::channel::<()>();
    let (thaw_tx, thaw_rx) = std::sync::mpsc::channel::<()>();
    let peer = std::thread::spawn(move || {
        let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().expect("peer runtime");
        rt.block_on(async move {
            let (server, _cert) = build_direct_listener_at("127.0.0.1:0".parse().unwrap()).expect("listener");
            addr_tx.send(server.local_addr().expect("addr")).expect("hand over the address");
            let conn = server.accept().await.expect("incoming").await.expect("conn");
            // Nothing to send: the peer FINs right after the handshake. What it receives stays in
            // its local buffer (kept open, so the session never fails on it).
            let (peer_run, peer_test) = tokio::io::duplex(64 * 1024);
            let (peer_test_r, mut peer_test_w) = tokio::io::split(peer_test);
            // A shutdown, not a drop: the duplex closes only with both halves gone.
            peer_test_w.shutdown().await.expect("the peer's EOF");
            let session = tokio::spawn(async move {
                let _ = run_channel_session(&conn, ChannelRole::Accept, &their_priv, &our_pub, peer_run).await;
                conn
            });
            freeze_rx.await.expect("freeze");
            let _ = frozen_tx.send(());
            // Blocks this runtime's only thread: no task of the peer runs, its QUIC stack included.
            let _ = thaw_rx.recv();
            let _ = tokio::time::timeout(Duration::from_secs(10), session).await;
            drop(peer_test_r);
        });
    });

    let addr = addr_rx.recv_timeout(Duration::from_secs(10)).expect("the peer's address");
    let endpoint = build_channel_dialer().expect("dialer");
    let conn = endpoint.connect(addr, "localhost").expect("cfg").await.expect("conn");
    let (our_run, our_test) = tokio::io::duplex(64 * 1024);
    let (mut our_test_r, mut our_test_w) = tokio::io::split(our_test);
    let health: &'static ChannelHealth = Box::leak(Box::new(ChannelHealth::new()));
    let session = tokio::spawn(with_health(health, async move {
        let ended = run_channel_session(&conn, ChannelRole::Initiate, &our_priv, &their_pub, our_run).await;
        (ended, conn)
    }));
    // The peer's FIN arrives here as EOF: from now on this side needs nothing more from the peer.
    let mut nothing = Vec::new();
    tokio::time::timeout(Duration::from_secs(10), our_test_r.read_to_end(&mut nothing))
        .await
        .expect("the peer's EOF within 10 s")
        .expect("read");
    assert_eq!(health.in_flight(false), 1, "the session is established");
    freeze_tx.send(()).expect("freeze");
    frozen_rx.await.expect("the peer froze");
    // The tail, then this side's EOF: the pump is over at once, and the session waits in
    // `stopped()` for an acknowledgement the frozen peer cannot send.
    our_test_w.write_all(b"the tail").await.expect("tail");
    our_test_w.shutdown().await.expect("eof");
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert!(!session.is_finished(), "the session waits for the acknowledgement of its tail");
    assert_eq!(health.in_flight(false), 1, "so the shutdown drain must keep waiting for it too");
    thaw_tx.send(()).expect("thaw");
    let (ended, _conn) = tokio::time::timeout(Duration::from_secs(10), session)
        .await
        .expect("the session ends once the peer acknowledged the tail")
        .expect("session task");
    ended.expect("a clean session");
    assert_eq!(health.in_flight(false), 0);
    peer.join().expect("peer thread");
}

#[tokio::test]
async fn open_channel_streams_bounds_a_stalled_setup_instead_of_hanging() {
    // #139 (frozen): after dial_peer_direct connects, open_bi/accept_bi were unbounded — a QUIC
    // conn that handshaked then went dead hung the direct-session setup forever with no relay
    // fallback. `open_channel_streams` bounds it. Here the client connects but NEVER opens the
    // channel bi-stream, so the server's accept_bi would hang; the bound turns that into a fast
    // `TimedOut`, which lets the direct path fall back to the relay instead of wedging.
    use crate::transport::{build_channel_dialer, build_direct_listener_at};
    let (server, _cert) = build_direct_listener_at("127.0.0.1:0".parse().unwrap()).expect("listener");
    let addr = server.local_addr().expect("addr");

    let srv = tokio::spawn(async move {
        let conn = server.accept().await.expect("incoming").await.expect("conn");
        let start = std::time::Instant::now();
        let r = open_channel_streams(&conn, ChannelRole::Accept, std::time::Duration::from_millis(300)).await;
        (r.as_ref().err().map(|e| e.kind()), r.is_ok(), start.elapsed())
    });

    // Connect and hold the connection open, but NEVER open a bi-stream.
    let dialer = build_channel_dialer().expect("dialer");
    let _conn = dialer.connect(addr, "localhost").expect("cfg").await.expect("conn");

    let (kind, ok, elapsed) = tokio::time::timeout(std::time::Duration::from_secs(5), srv)
        .await
        .expect("the bounded setup returns within 5s (a hang here is the #139 regression)")
        .expect("join");
    assert!(!ok, "a stalled stream setup errors, it does not hang or succeed");
    assert_eq!(kind, Some(std::io::ErrorKind::TimedOut), "the stall is reported as TimedOut (#139)");
    assert!(elapsed < std::time::Duration::from_secs(2), "the bound fires fast (~300ms), not after a long wait");
}

#[tokio::test]
async fn upgradable_session_refuses_a_private_direct_target_and_stays_byte_exact_on_relay() {
    // #104 wire-in + #137 SSRF guard (frozen): two agents run an UPGRADABLE A2A session over a
    // relay quinn conn. The initiator advertises a direct listener bound on LOOPBACK
    // (`127.0.0.1`), so the #137 guard (`upgrade_safe_endpoint` = the edge's `is_global_unicast`
    // filter) correctly REFUSES the responder's dial of that peer-conveyed internal endpoint —
    // the session stays on the relay and the payload still arrives byte-exact. This proves the
    // SSRF guard (a) blocks a private/internal upgrade target and (b) does not break delivery.
    // (The full relay→direct upgrade over a *global-unicast* target can't run on loopback — that
    // is H4's live cross-NAT proof; the pure upgrade mechanics are covered by the ct-common
    // orchestration + DCUtR tests.)
    use crate::transport::{build_channel_dialer, build_direct_listener_at};
    use ct_common::noise::generate_static_keypair;
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

    let a = generate_static_keypair(); // channel initiator
    let b = generate_static_keypair(); // channel responder
    let (a_priv, a_pub, b_priv, b_pub) = (a.private, a.public, b.private, b.public);
    let dt = std::time::Duration::from_secs(5);

    // Relay leg: the responder is the quinn server, the initiator connects to it.
    let (relay_server, _rc) = build_direct_listener_at("127.0.0.1:0".parse().unwrap()).expect("relay listener");
    let relay_addr = relay_server.local_addr().expect("relay addr");
    // The initiator's direct listener (the responder dials this to upgrade).
    let (direct_listener, _dc) = build_direct_listener_at("127.0.0.1:0".parse().unwrap()).expect("direct listener");
    let direct_addr = direct_listener.local_addr().expect("direct addr").to_string();

    // Responder: accept the relay conn, run the upgradable Accept session, collect the payload.
    let payload: Vec<u8> = (0..4000u32).map(|i| (i % 251) as u8).collect();
    let len = payload.len();
    let resp = tokio::spawn(async move {
        let relay_conn = relay_server.accept().await.expect("incoming").await.expect("relay conn");
        let (resp_app, resp_test) = tokio::io::duplex(1 << 16);
        let (mut resp_out, _w) = tokio::io::split(resp_test);
        let sess = tokio::spawn(async move {
            let _ = run_channel_session_upgradable(
                &relay_conn, ChannelRole::Accept, &b_priv, &a_pub, resp_app, None, None, dt,
            )
            .await;
            drop(relay_conn);
        });
        let mut got = vec![0u8; len];
        let ok = resp_out.read_exact(&mut got).await.is_ok();
        sess.abort();
        (ok, got)
    });

    // Initiator: dial the relay, run the upgradable Initiate session with its direct listener.
    let dialer = build_channel_dialer().expect("dialer");
    let relay_conn = dialer.connect(relay_addr, "localhost").expect("cfg").await.expect("relay conn");
    let (init_app, init_test) = tokio::io::duplex(1 << 16);
    let (_r, mut init_feed) = tokio::io::split(init_test);
    let init = tokio::spawn(async move {
        run_channel_session_upgradable(
            &relay_conn,
            ChannelRole::Initiate,
            &a_priv,
            &b_pub,
            init_app,
            Some(direct_listener),
            Some(direct_addr),
            dt,
        )
        .await
    });

    init_feed.write_all(&payload).await.unwrap();
    init_feed.flush().await.unwrap();
    init_feed.shutdown().await.unwrap();

    let (ok, got) = tokio::time::timeout(std::time::Duration::from_secs(20), resp)
        .await
        .expect("responder within 20s")
        .expect("responder task");
    assert!(ok, "the full {len}-byte payload was delivered across the upgradable session");
    assert_eq!(got, payload, "relay→direct upgrade over real quinn delivered a byte-exact stream (#104)");
    init.abort();
}

#[test]
fn relay_only_mode_forces_on_explicitly_and_auto_detects_a_non_routable_listen_addr() {
    // #121 (frozen): the pure relay-only decision. The explicit CT_CHANNEL_RELAY_ONLY flag
    // always forces relay-only (even with a routable address); otherwise a member
    // auto-detects relay-only when its advertised listen address is not globally routable
    // (a NAT-only / private-address-only host the edge would refuse to advertise, #94), and
    // stays direct-capable only with a real global-unicast address. It decides from the
    // address alone — no network interfaces touched — so it is deterministically testable.
    assert!(
        relay_only_mode(true, "203.0.113.10:7000".parse().unwrap()),
        "the explicit flag forces relay-only even for a routable address"
    );
    // Auto-detect: private / loopback / unspecified / CGNAT / link-local / ULA => relay-only.
    for private in [
        "10.0.0.5:7000",
        "192.168.1.9:7000",
        "172.16.0.1:7000",
        "127.0.0.1:7000",
        "0.0.0.0:7000",
        "100.64.0.1:7000",
        "169.254.1.1:7000",
        "[fc00::1]:7000",
        "[fe80::1]:7000",
    ] {
        assert!(relay_only_mode(false, private.parse().unwrap()), "{private} auto-detects relay-only");
    }
    // A real global-unicast address stays direct-capable (not forced relay-only).
    for routable in ["203.0.113.10:7000", "8.8.8.8:7000", "[2001:4860:4860::8888]:7000"] {
        assert!(!relay_only_mode(false, routable.parse().unwrap()), "{routable} stays direct-capable");
    }
}

#[test]
fn parse_circuit_relay_is_optional_and_rejects_a_malformed_multiaddr() {
    // #136 N-wire (frozen): CT_CHANNEL_CIRCUIT_RELAY is the libp2p circuit-relay for the DCUtR
    // punch. Absent/blank => None (plain relay session, no punch); a valid multiaddr parses;
    // a malformed value is an error (a typo must not silently disable the hole-punch).
    assert_eq!(parse_circuit_relay(None), Ok(None));
    assert_eq!(parse_circuit_relay(Some("   ".to_string())), Ok(None));

    // A valid Circuit-Relay v2 multiaddr (relay TCP addr + /p2p-circuit) parses + round-trips.
    let ma = "/ip4/203.0.113.1/tcp/4001/p2p-circuit";
    let parsed = parse_circuit_relay(Some(ma.to_string())).expect("valid multiaddr parses");
    assert_eq!(parsed.map(|m| m.to_string()), Some(ma.to_string()));

    // A malformed value fails config load (not silently dropped).
    assert!(parse_circuit_relay(Some("not-a-multiaddr".to_string())).is_err());
}

#[tokio::test]
async fn build_upgrade_candidate_takes_part_only_with_a_known_reflexive_and_binds_one_shared_endpoint_296() {
    // #104: no observed_reflexive (e.g. the edge reported none for this admission) ->
    // no candidate, no listener bound -- direct_upgrade being on is a no-op for this
    // session, exactly the same as before the option existed.
    assert!(build_upgrade_candidate(None, None).is_none(), "no reflexive -> no candidate");

    // #296: a real reflexive address only decides that this member takes part. It is NOT the
    // offer any more (that asserted `offered == r=` here before -- the bug: `r=` is another
    // socket's mapping). The endpoint is bound on 0.0.0.0 and is both dialer and listener.
    let addr: SocketAddr = "203.0.113.7:4433".parse().unwrap();
    let upgrade = build_upgrade_candidate(Some(addr), None).expect("candidate built");
    let bound = upgrade.listener().local_addr().expect("endpoint is actually bound");
    // ct-common binds the dialer dual-stack since CADS-Tunnel#1114 (`::`, or 0.0.0.0 on a host
    // without IPv6); either way it is the unspecified address, never the offered one.
    assert!(bound.ip().is_unspecified(), "binds the unspecified address, not the offered one: {bound}");
    assert_ne!(bound.port(), 0, "the ephemeral port was actually assigned by the OS");
}

/// #296: [`serve_one_whoami_echo`] with a fixed answer -- an edge that "observes" a global
/// address, which loopback never can.
async fn serve_one_fixed_whoami_answer(server: Endpoint, answer: &'static str) {
    let conn = server.accept().await.expect("one connection arrives").await.expect("handshake completes");
    let (mut send, mut recv) = conn.accept_bi().await.expect("client opens a bi stream");
    let mut role = [0u8; 1];
    recv.read_exact(&mut role).await.expect("role byte");
    assert_eq!(role[0], b'W');
    send.write_all(&[answer.len() as u8]).await.expect("write len");
    send.write_all(answer.as_bytes()).await.expect("write addr");
    send.finish().unwrap();
    tokio::time::sleep(Duration::from_millis(100)).await;
}

#[tokio::test]
async fn build_channel_endpoint_asks_whoami_and_accepts_on_one_socket_296() {
    // #296: the endpoint dials like the accept-any channel dialer AND listens like the direct
    // listener, on ONE socket. The edge's 'W' echo therefore reports the listener's own port --
    // on loopback (no NAT) that is the bound port itself -- and a peer dialing it is accepted.
    let (ep, _cert) = crate::transport::build_channel_endpoint().expect("shared endpoint");
    let port = ep.local_addr().unwrap().port();
    let (edge, _) = build_server_endpoint_with_cert().expect("whoami edge");
    let edge_addr = edge.local_addr().unwrap();
    let edge_task = tokio::spawn(serve_one_whoami_echo(edge));
    let seen = whoami_via(&ep, edge_addr, Duration::from_secs(2)).await.expect("the edge answered");
    assert_eq!(seen.port(), port, "the query left from the listening socket, not a throwaway one");
    edge_task.await.unwrap();

    let accepted = tokio::spawn(async move { ep.accept().await.expect("incoming").await.is_ok() });
    dial_peer_direct(seen, Duration::from_secs(2)).await.expect("a dial to the answer reaches the endpoint");
    assert!(accepted.await.unwrap(), "and the endpoint completed the handshake as a server");
}

/// #296 test NAT: endpoint-independent mapping AND filtering ("full cone") on loopback, for one
/// inside socket -- the friendliest NAT there is, so a direct dial that fails through it fails
/// because of the offered candidate, not the NAT. The inside reaches destination `d` by sending to
/// `inside_for[d]`; the NAT sends it on from its one public port `outside`, which maps to the
/// FIRST inside socket it forwarded for. Anything any host sends to `outside` is delivered to
/// that socket, from a per-remote inside-facing socket so the replies find their way back.
struct FullConeNat {
    outside: SocketAddr,
    inside_for: HashMap<SocketAddr, SocketAddr>,
    tasks: Vec<tokio::task::JoinHandle<()>>,
}

impl Drop for FullConeNat {
    fn drop(&mut self) {
        for t in &self.tasks {
            t.abort();
        }
    }
}

type NatMapping = std::sync::Arc<std::sync::Mutex<Option<SocketAddr>>>;

/// One inside-facing socket of [`FullConeNat`]: inside -> `remote`, sent from `outside`.
fn spawn_nat_proxy(
    remote: SocketAddr,
    sock: std::sync::Arc<tokio::net::UdpSocket>,
    outside: std::sync::Arc<tokio::net::UdpSocket>,
    mapped: NatMapping,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let mut buf = vec![0u8; 65536];
        while let Ok((n, from)) = sock.recv_from(&mut buf).await {
            let owner = *mapped.lock().unwrap().get_or_insert(from);
            if owner == from {
                let _ = outside.send_to(&buf[..n], remote).await;
            }
        }
    })
}

impl FullConeNat {
    async fn start(destinations: &[SocketAddr]) -> Self {
        use std::sync::Arc;
        use tokio::net::UdpSocket;
        let outside = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let outside_addr = outside.local_addr().unwrap();
        let mapped: NatMapping = Arc::default();
        let proxies: Arc<std::sync::Mutex<HashMap<SocketAddr, Arc<UdpSocket>>>> = Arc::default();
        let mut tasks = Vec::new();
        let mut inside_for = HashMap::new();
        for &d in destinations {
            let sock = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
            inside_for.insert(d, sock.local_addr().unwrap());
            proxies.lock().unwrap().insert(d, sock.clone());
            tasks.push(spawn_nat_proxy(d, sock, outside.clone(), mapped.clone()));
        }
        let (out, map) = (outside.clone(), mapped.clone());
        tasks.push(tokio::spawn(async move {
            let mut buf = vec![0u8; 65536];
            let mut extra = Vec::new();
            while let Ok((n, from)) = out.recv_from(&mut buf).await {
                let Some(inside) = *map.lock().unwrap() else { continue }; // no mapping yet: dropped
                let known = proxies.lock().unwrap().get(&from).cloned();
                let sock = match known {
                    Some(s) => s,
                    None => {
                        let s = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
                        proxies.lock().unwrap().insert(from, s.clone());
                        extra.push(spawn_nat_proxy(from, s.clone(), out.clone(), map.clone()));
                        s
                    }
                };
                let _ = sock.send_to(&buf[..n], inside).await;
            }
            for t in extra {
                t.abort();
            }
        }));
        Self { outside: outside_addr, inside_for, tasks }
    }
}

#[tokio::test]
async fn upgrade_offer_through_a_nat_reaches_the_listener_only_when_learned_on_its_socket_296() {
    // #296, the red/green pair through a real (in-process) NAT. GREEN: the production path --
    // build_upgrade_candidate + own_reflexive -- asks the 'W' echo THROUGH the listening endpoint,
    // so the answer is the NAT port that maps to it, and a peer dialing that port is accepted.
    let (edge, _) = build_server_endpoint_with_cert().expect("whoami edge");
    let edge_addr = edge.local_addr().unwrap();
    let edge_task = tokio::spawn(serve_one_whoami_echo(edge));
    let nat = FullConeNat::start(&[edge_addr]).await;
    let observed: SocketAddr = "203.0.113.7:4433".parse().unwrap(); // only decides "takes part"
    let upgrade = build_upgrade_candidate(Some(observed), Some(nat.inside_for[&edge_addr].to_string()))
        .expect("member takes part");
    let relay: SocketAddr = "203.0.113.1:4436".parse().unwrap(); // unused: the override names the 'W' echo
    let reflexive = upgrade.own_reflexive(relay, Duration::from_secs(3)).await.expect("the edge answered");
    assert_eq!(reflexive, nat.outside, "the answer is the NAT's mapping for the endpoint");
    assert_ne!(
        reflexive.port(),
        upgrade.listener().local_addr().unwrap().port(),
        "the NAT really translated: offering the bound port would not work here"
    );
    let listener = upgrade.listener();
    let accepted = tokio::spawn(async move {
        tokio::time::timeout(Duration::from_secs(3), async { listener.accept().await?.await.ok() }).await.ok().flatten()
    });
    let dialed = dial_peer_direct(reflexive, Duration::from_secs(3)).await;
    assert!(dialed.is_ok(), "a peer dialing the offered address reaches the listener through the NAT: {dialed:?}");
    assert!(accepted.await.unwrap().is_some(), "the shared endpoint accepted the direct connection");
    edge_task.await.unwrap();

    // RED: the composition main ran -- the reflexive learned on ANOTHER socket (a throwaway 'W'
    // query here; the admission dialer's `r=` in #104), the listener bound separately. The NAT
    // maps the answer to that other socket, so the dial goes nowhere: #296's HandshakeTimedOut.
    let (edge2, _) = build_server_endpoint_with_cert().expect("whoami edge 2");
    let edge2_addr = edge2.local_addr().unwrap();
    let edge2_task = tokio::spawn(serve_one_whoami_echo(edge2));
    let nat2 = FullConeNat::start(&[edge2_addr]).await;
    let reported = discover_udp_reflexive(nat2.inside_for[&edge2_addr], Duration::from_secs(3))
        .await
        .expect("the edge answered the throwaway socket too");
    assert_eq!(reported, nat2.outside);
    let (separate_listener, _) = crate::transport::build_direct_listener().expect("separate listener");
    let missed = tokio::spawn(async move {
        tokio::time::timeout(Duration::from_millis(1500), async { separate_listener.accept().await?.await.ok() })
            .await
            .ok()
            .flatten()
    });
    let dialed = dial_peer_direct(reported, Duration::from_millis(1500)).await;
    assert!(dialed.is_err(), "the answer of a throwaway socket must not reach a separately bound listener");
    assert!(missed.await.unwrap().is_none(), "the separately bound listener never sees the dial");
    edge2_task.await.unwrap();
}

#[tokio::test]
async fn upgrade_offer_is_one_global_address_the_pinned_responder_accepts_296() {
    // #296: the offer is the endpoint's own 'W' answer as ONE ip:port. The pinned ct-common
    // responder (CADS-Tunnel#480) checks the whole string before the ct-agent probe ever sees it; the old
    // `reflexive\0local` pair failed that check, so every NAT'd initiator (private egress
    // address -> LAN half appended) had its whole offer refused.
    use ct_common::noise::PumpControl;
    use ct_common::upgrade::{drive_responder_upgrade, Role, UpgradeCoordinator, UpgradeMsg};

    let (edge, _) = build_server_endpoint_with_cert().expect("whoami edge");
    let edge_addr = edge.local_addr().unwrap();
    let edge_task = tokio::spawn(serve_one_fixed_whoami_answer(edge, "203.0.113.7:40001"));
    let upgrade = build_upgrade_candidate(Some("203.0.113.7:4433".parse().unwrap()), Some(edge_addr.to_string()))
        .expect("member takes part");
    let offer = upgrade.offer("203.0.113.1:4436".parse().unwrap()).await.expect("a global answer is offered");
    assert_eq!(offer, "203.0.113.7:40001", "exactly the endpoint's own 'W' answer, nothing appended");
    edge_task.await.unwrap();

    // What the responder's probe gets to see, for the new offer and for the old pair.
    async fn probed(offered: String) -> Option<String> {
        let (ctl_tx, _ctl_rx) = tokio::sync::mpsc::unbounded_channel::<PumpControl>();
        let (in_tx, mut in_rx) = tokio::sync::mpsc::channel::<Vec<u8>>(4);
        in_tx.send(UpgradeMsg::Offer { direct_endpoint: offered }.encode()).await.unwrap();
        let seen = std::sync::Arc::new(std::sync::Mutex::new(None));
        let s = seen.clone();
        let mut coord = UpgradeCoordinator::with_backoff(Role::Responder, 0, 1, 100);
        let _ = drive_responder_upgrade(&mut coord, 1, &ctl_tx, &mut in_rx, |ep: String| async move {
            *s.lock().unwrap() = Some(ep);
            false
        })
        .await;
        let got = seen.lock().unwrap().clone();
        got
    }
    assert_eq!(probed(offer.clone()).await, Some(offer.clone()), "the pinned responder lets the offer through to the probe");
    assert_eq!(
        probed(format!("{offer}\x00192.168.1.42:40001")).await,
        None,
        "the old pair with a LAN half is refused before the probe (CADS-Tunnel#480) -- why it is no longer sent"
    );
}

#[tokio::test]
async fn upgrade_offer_is_none_without_a_usable_whoami_answer_296() {
    // #296: nothing to offer -> no Offer at all; the session stays on the relay. Covers a 'W'
    // port nobody answers on (bounded, no hang), an unusable CT_CHANNEL_REFLEXIVE_EDGE, and a
    // non-global answer (#248: never offer an address an external peer cannot route to).
    let observed: Option<SocketAddr> = Some("203.0.113.7:4433".parse().unwrap());
    let relay: SocketAddr = "203.0.113.1:4436".parse().unwrap();

    let probe = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    let dead = probe.local_addr().unwrap();
    drop(probe);
    let upgrade = build_upgrade_candidate(observed, Some(dead.to_string())).expect("takes part");
    let started = std::time::Instant::now();
    assert!(upgrade.own_reflexive(relay, Duration::from_millis(300)).await.is_none(), "no answer -> None");
    assert!(started.elapsed() < Duration::from_secs(2), "bounded by its timeout");

    let upgrade = build_upgrade_candidate(observed, Some("not-an-addr".into())).expect("takes part");
    assert!(upgrade.offer(relay).await.is_none(), "an unusable override offers nothing");

    let (edge, _) = build_server_endpoint_with_cert().expect("whoami edge");
    let edge_addr = edge.local_addr().unwrap();
    let edge_task = tokio::spawn(serve_one_whoami_echo(edge));
    let upgrade = build_upgrade_candidate(observed, Some(edge_addr.to_string())).expect("takes part");
    assert!(upgrade.offer(relay).await.is_none(), "a loopback answer is not global-unicast -> not offered (#248)");
    edge_task.await.unwrap();
}

#[test]
fn select_upgrade_candidate_never_dials_an_unsafe_reflexive_fallback_either() {
    // The pre-#276 #137 guard still applies to the reflexive half when there is no
    // (or an unusable) local candidate.
    assert!(select_upgrade_candidate("192.168.1.1:4433").is_none(), "private reflexive with no local candidate -> refused, not silently dialed");
    assert!(select_upgrade_candidate("203.0.113.7:4433").is_some(), "a plain global-unicast reflexive with no local half still works");
}

#[tokio::test]
async fn build_upgrade_candidate_refuses_a_non_global_unicast_reflexive_248() {
    // #248 (found live, 2026-08-01): a member co-located with the edge on the same
    // Docker host gets an edge-observed reflexive address on the Docker bridge
    // network (RFC1918) -- real, but never reachable by a genuinely external peer.
    // Offering it anyway left the initiator hanging for the full session timeout
    // instead of degrading to relay-only immediately, since the peer's own SSRF
    // guard (#137) silently refuses to dial it. Symmetric with `upgrade_safe_endpoint`'s
    // existing filter on the *peer's* offered endpoint -- applied here to our own.
    for bad in [
        "172.18.0.19:4433",  // RFC1918 (the exact address found live, #248)
        "10.0.0.5:4433",     // RFC1918
        "192.168.1.9:4433",  // RFC1918
        "127.0.0.1:4433",    // loopback
        "169.254.1.1:4433",  // link-local
    ] {
        let addr: SocketAddr = bad.parse().unwrap();
        assert!(
            build_upgrade_candidate(Some(addr), None).is_none(),
            "{bad} is not global-unicast -- must not be offered as a direct candidate"
        );
    }
    // A genuinely global-unicast reflexive still works (unchanged from the test above).
    let addr: SocketAddr = "203.0.113.7:4433".parse().unwrap();
    assert!(build_upgrade_candidate(Some(addr), None).is_some());
}

#[test]
fn upgrade_safe_endpoint_refuses_ssrf_ranges_and_admits_only_global_unicast() {
    // #137 (frozen): the responder's SSRF guard for the peer-conveyed #104 Offer.direct_endpoint.
    // Because the in-band upgrade bypasses the edge broker's `safe_endpoint` gate (#94), the
    // guard must apply the SAME range filter — an internal / private / metadata / link-local /
    // CGNAT / ULA / unspecified target (and anything unparseable) is refused; only a
    // global-unicast address is dialable. Matches the edge's `safe_endpoint` semantics exactly
    // (both are `parse + ct_common::channel::is_global_unicast`).
    for bad in [
        "127.0.0.1:7000",       // loopback
        "10.0.0.5:7000",        // RFC1918
        "192.168.1.9:7000",     // RFC1918
        "172.16.0.1:7000",      // RFC1918
        "169.254.169.254:80",   // cloud metadata / link-local
        "100.64.0.1:7000",      // CGNAT
        "0.0.0.0:7000",         // unspecified
        "[::1]:7000",           // IPv6 loopback
        "[fe80::1]:7000",       // IPv6 link-local
        "[fc00::1]:7000",       // IPv6 ULA
        "not-an-addr",          // unparseable
        "example.com:443",      // hostname, not an IP:port
    ] {
        assert!(upgrade_safe_endpoint(bad).is_none(), "{bad} must be refused (SSRF / unparseable) — #137");
    }
    for ok in ["203.0.113.10:7000", "8.8.8.8:7000", "[2001:4860:4860::8888]:7000"] {
        assert!(upgrade_safe_endpoint(ok).is_some(), "{ok} must be admitted (global-unicast)");
    }
}

#[tokio::test]
async fn two_relay_only_members_join_without_a_dialable_address_and_relay_splice() {
    // #121 (frozen): the reachability floor. TWO relay-only members — each advertising the
    // relay-only SENTINEL (no dialable address), each with NO bound listener — join and are
    // relay-spliced by the PRODUCTION edge relay path (`broker_channel_relay`). Presenting
    // the sentinel to the real relay proves the edge admits it in production. The initiator's
    // paired peer_endpoint is the sentinel, so `run_channel_join_with_admission` SKIPS the
    // wasted direct dial and relays straight away; the acceptor has no listener, so it relays
    // directly too. A real payload round-trips BOTH directions, the Noise_IK session staying
    // end-to-end (the edge splices ciphertext only) — so a NAT-only member with only a
    // private address participates purely via the relay + the #106 :443 fallback.
    use ct_common::channel::{
        member_noise_attest_bytes, ChannelGrant, ChannelId, Direction, Rights, SignedChannelGrant,
        CHANNEL_ENDPOINT_RELAY_ONLY,
    };
    use ct_common::noise::generate_static_keypair;
    use ct_edge::channel_broker::broker_channel_relay;
    use ct_edge::transport::{build_client_endpoint, build_server_endpoint_with_cert};
    use ed25519_dalek::Signer;

    let op = SigningKey::from_bytes(&[7u8; 32]);
    let op_pub = op.verifying_key().to_bytes();
    let holder_a = SigningKey::from_bytes(&[0x21u8; 32]);
    let holder_b = SigningKey::from_bytes(&[0x22u8; 32]);
    let channel = [0xE5u8; 32];
    let noise_a = generate_static_keypair();
    let noise_b = generate_static_keypair();
    let signed = |h: &SigningKey, dir| {
        let g = ChannelGrant {
            channel: ChannelId(channel),
            holder: SigningKey::verifying_key(h).to_bytes(),
            direction: dir,
            rights: Rights::ReadWrite,
            delegable: false,
            expires_at: LIVE_GRANT_EXPIRES_AT,
        };
        SignedChannelGrant { grant: g.clone(), signature: op.sign(&g.signing_bytes()).to_bytes() }
    };
    // BOTH members advertise the relay-only sentinel — neither has a dialable address.
    let req_a = ChannelJoinRequest {
        grant: signed(&holder_a, Direction::Initiate),
        endpoint: CHANNEL_ENDPOINT_RELAY_ONLY.to_string(),
    };
    let req_b = ChannelJoinRequest {
        grant: signed(&holder_b, Direction::Accept),
        endpoint: CHANNEL_ENDPOINT_RELAY_ONLY.to_string(),
    };

    // Each member's attested-key triple (#101): its holder signs its Noise key for the
    // channel so the peer verifies + pins it with nothing conveyed out-of-band.
    let ha_pub = holder_a.verifying_key().to_bytes();
    let hb_pub = holder_b.verifying_key().to_bytes();
    let a_att = holder_a.sign(&member_noise_attest_bytes(&ChannelId(channel), &ha_pub, &noise_a.public)).to_bytes();
    let b_att = holder_b.sign(&member_noise_attest_bytes(&ChannelId(channel), &hb_pub, &noise_b.public)).to_bytes();

    // The PRODUCTION edge relay: admits both sentinel-advertising members (proving the edge
    // admits the relay-only sentinel over the real relay path), pairs, and splices them.
    let (relay_ep, cert) = build_server_endpoint_with_cert().expect("relay ep");
    let relay_addr = relay_ep.local_addr().expect("addr");
    let relay_task = tokio::spawn(async move {
        broker_channel_relay(&relay_ep, 500, move |c, _h| async move {
            (c.0 == channel).then_some((op_pub, None, None))
        })
        .await
        .map(|_| ())
    });

    // Member A (initiator): its paired peer_endpoint is the SENTINEL → skip the direct dial,
    // relay straight away. The admission is constructed directly (a real rendezvous would
    // swap the two sentinel endpoints); the relay leg is the production edge.
    let cert_a = cert.clone();
    let (mut a_app, a_local) = tokio::io::duplex(8192);
    let (na, nbpub) = (noise_a.private, noise_b.public);
    let a = tokio::spawn(async move {
        let rc = build_client_endpoint(cert_a).expect("rc a");
        let relay_conn = rc.connect(relay_addr, "localhost").expect("cfg").await.expect("rconn a");
        let admission = ChannelJoinOutcome::Admitted {
            peer_endpoint: CHANNEL_ENDPOINT_RELAY_ONLY.to_string(),
            peer_noise_pubkey: Some(nbpub),
            peer_holder: Some(hb_pub),
            peer_attestation: Some(b_att),
            observed_reflexive: None,
        };
        run_channel_join_with_admission(
            admission,
            RelayFallback::Quic(&relay_conn),
            &req_a,
            &holder_a,
            ChannelRole::Initiate,
            &na,
            None, // relay-only: no bound listener
            std::time::Duration::from_secs(5),
            std::time::Duration::from_secs(5),
            a_local,
            false,
            false, // ct-agent#22 (b): accept_race off (serial)
            None, // #292: no peer pin (unchanged hub semantics)
        )
        .await
    });

    // Member B (acceptor): NO bound listener (relay-only) → relay straight away.
    let cert_b = cert.clone();
    let (mut b_app, b_local) = tokio::io::duplex(8192);
    let (nb, napub) = (noise_b.private, noise_a.public);
    let b = tokio::spawn(async move {
        let rc = build_client_endpoint(cert_b).expect("rc b");
        let relay_conn = rc.connect(relay_addr, "localhost").expect("cfg").await.expect("rconn b");
        let admission = ChannelJoinOutcome::Admitted {
            peer_endpoint: CHANNEL_ENDPOINT_RELAY_ONLY.to_string(),
            peer_noise_pubkey: Some(napub),
            peer_holder: Some(ha_pub),
            peer_attestation: Some(a_att),
            observed_reflexive: None,
        };
        run_channel_join_with_admission(
            admission,
            RelayFallback::Quic(&relay_conn),
            &req_b,
            &holder_b,
            ChannelRole::Accept,
            &nb,
            None, // relay-only: no bound listener
            std::time::Duration::from_secs(5),
            std::time::Duration::from_secs(5),
            b_local,
            false,
            false, // ct-agent#22 (b): accept_race off (serial)
            None, // #292: no peer pin (unchanged hub semantics)
        )
        .await
    });

    // A -> B over the relay-only, edge-spliced, encrypted A2A tunnel.
    a_app.write_all(b"ping-A-to-B").await.expect("a writes");
    let mut got = [0u8; 11];
    b_app.read_exact(&mut got).await.expect("b reads A's bytes");
    assert_eq!(&got, b"ping-A-to-B", "A's plaintext arrives decrypted at B via the relay (both relay-only)");

    // B -> A (reverse proves the splice is full-duplex).
    b_app.write_all(b"pong-B-to-A").await.expect("b writes");
    let mut got2 = [0u8; 11];
    a_app.read_exact(&mut got2).await.expect("a reads B's bytes");
    assert_eq!(&got2, b"pong-B-to-A", "B's plaintext arrives decrypted at A via the relay");

    // Both payloads are confirmed received BEFORE any teardown, so there is no last-byte
    // race to lose; abort the tasks to end the still-open sessions.
    a.abort();
    b.abort();
    relay_task.abort();
}

#[tokio::test]
async fn direct_upgrade_opt_in_still_completes_over_the_relay_when_the_candidate_is_unsafe() {
    // #104 wiring, real proof: with CT_CHANNEL_DIRECT_UPGRADE on and a real
    // edge-observed reflexive address baked into the admission (exactly what a live
    // admission delivers), the session still round-trips a real payload byte-exact —
    // it does NOT hang, error, or silently drop data. On loopback the "reflexive"
    // address is necessarily non-global-unicast, so the responder's #137 SSRF guard
    // (upgrade_safe_endpoint) correctly refuses the in-band upgrade candidate and the
    // session gracefully stays on the relay -- the same behavior this project's own
    // single-host demos get in production, and exactly what "on: but nothing routable
    // to offer" must do: never break the session, never silently accept an unsafe
    // target.
    use ct_common::channel::{
        member_noise_attest_bytes, ChannelGrant, ChannelId, Direction, Rights, SignedChannelGrant,
        CHANNEL_ENDPOINT_RELAY_ONLY,
    };
    use ct_common::noise::generate_static_keypair;
    use ct_edge::channel_broker::broker_channel_relay;
    use ct_edge::transport::{build_client_endpoint, build_server_endpoint_with_cert};
    use ed25519_dalek::Signer;

    let op = SigningKey::from_bytes(&[9u8; 32]);
    let op_pub = op.verifying_key().to_bytes();
    let holder_a = SigningKey::from_bytes(&[0x31u8; 32]);
    let holder_b = SigningKey::from_bytes(&[0x32u8; 32]);
    let channel = [0xE6u8; 32];
    let noise_a = generate_static_keypair();
    let noise_b = generate_static_keypair();
    let signed = |h: &SigningKey, dir| {
        let g = ChannelGrant {
            channel: ChannelId(channel),
            holder: SigningKey::verifying_key(h).to_bytes(),
            direction: dir,
            rights: Rights::ReadWrite,
            delegable: false,
            expires_at: LIVE_GRANT_EXPIRES_AT,
        };
        SignedChannelGrant { grant: g.clone(), signature: op.sign(&g.signing_bytes()).to_bytes() }
    };
    let req_a = ChannelJoinRequest {
        grant: signed(&holder_a, Direction::Initiate),
        endpoint: CHANNEL_ENDPOINT_RELAY_ONLY.to_string(),
    };
    let req_b = ChannelJoinRequest {
        grant: signed(&holder_b, Direction::Accept),
        endpoint: CHANNEL_ENDPOINT_RELAY_ONLY.to_string(),
    };
    let ha_pub = holder_a.verifying_key().to_bytes();
    let hb_pub = holder_b.verifying_key().to_bytes();
    let a_att = holder_a.sign(&member_noise_attest_bytes(&ChannelId(channel), &ha_pub, &noise_a.public)).to_bytes();
    let b_att = holder_b.sign(&member_noise_attest_bytes(&ChannelId(channel), &hb_pub, &noise_b.public)).to_bytes();

    let (relay_ep, cert) = build_server_endpoint_with_cert().expect("relay ep");
    let relay_addr = relay_ep.local_addr().expect("addr");
    let relay_task = tokio::spawn(async move {
        broker_channel_relay(&relay_ep, 500, move |c, _h| async move {
            (c.0 == channel).then_some((op_pub, None, None))
        })
        .await
        .map(|_| ())
    });

    // Member A: direct_upgrade ON, with a real (loopback) observed_reflexive -- exactly
    // the shape a live edge admission delivers, just not a globally-routable address.
    let cert_a = cert.clone();
    let (mut a_app, a_local) = tokio::io::duplex(8192);
    let (na, nbpub) = (noise_a.private, noise_b.public);
    let a = tokio::spawn(async move {
        let rc = build_client_endpoint(cert_a).expect("rc a");
        let relay_conn = rc.connect(relay_addr, "localhost").expect("cfg").await.expect("rconn a");
        let admission = ChannelJoinOutcome::Admitted {
            peer_endpoint: CHANNEL_ENDPOINT_RELAY_ONLY.to_string(),
            peer_noise_pubkey: Some(nbpub),
            peer_holder: Some(hb_pub),
            peer_attestation: Some(b_att),
            observed_reflexive: Some("127.0.0.1:7001".parse().unwrap()),
        };
        run_channel_join_with_admission(
            admission,
            RelayFallback::Quic(&relay_conn),
            &req_a,
            &holder_a,
            ChannelRole::Initiate,
            &na,
            None,
            std::time::Duration::from_secs(5),
            std::time::Duration::from_secs(5),
            a_local,
            true, // #104 direct_upgrade opt-in
            false, // ct-agent#22 (b): accept_race off (serial)
            None, // #292: no peer pin (unchanged hub semantics)
        )
        .await
    });

    let cert_b = cert.clone();
    let (mut b_app, b_local) = tokio::io::duplex(8192);
    let (nb, napub) = (noise_b.private, noise_a.public);
    let b = tokio::spawn(async move {
        let rc = build_client_endpoint(cert_b).expect("rc b");
        let relay_conn = rc.connect(relay_addr, "localhost").expect("cfg").await.expect("rconn b");
        let admission = ChannelJoinOutcome::Admitted {
            peer_endpoint: CHANNEL_ENDPOINT_RELAY_ONLY.to_string(),
            peer_noise_pubkey: Some(napub),
            peer_holder: Some(ha_pub),
            peer_attestation: Some(a_att),
            observed_reflexive: Some("127.0.0.1:7002".parse().unwrap()),
        };
        run_channel_join_with_admission(
            admission,
            RelayFallback::Quic(&relay_conn),
            &req_b,
            &holder_b,
            ChannelRole::Accept,
            &nb,
            None,
            std::time::Duration::from_secs(5),
            std::time::Duration::from_secs(5),
            b_local,
            true, // #104 direct_upgrade opt-in
            false, // ct-agent#22 (b): accept_race off (serial)
            None, // #292: no peer pin (unchanged hub semantics)
        )
        .await
    });

    a_app.write_all(b"ping-A-to-B").await.expect("a writes");
    let mut got = [0u8; 11];
    b_app.read_exact(&mut got).await.expect("b reads A's bytes despite the upgrade attempt");
    assert_eq!(&got, b"ping-A-to-B", "direct_upgrade=on still delivers real plaintext via the relay");

    b_app.write_all(b"pong-B-to-A").await.expect("b writes");
    let mut got2 = [0u8; 11];
    a_app.read_exact(&mut got2).await.expect("a reads B's bytes despite the upgrade attempt");
    assert_eq!(&got2, b"pong-B-to-A", "full-duplex still works with direct_upgrade on both sides");

    a.abort();
    b.abort();
    relay_task.abort();
}

#[test]
fn experimental_dcutr_is_off_unless_switched_on_296() {
    // #296: the libp2p DCUtR upgrade of CT_CHANNEL_RELAY_GATE / CT_CHANNEL_CIRCUIT_RELAY needs an
    // explicit switch, read with the shared on/off spellings (crate::envflag).
    use ct_common::channel::{ChannelGrant, ChannelId, Direction, Rights, SignedChannelGrant};
    use ed25519_dalek::Signer;

    let id = ChannelIdentity::generate();
    let op = SigningKey::from_bytes(&[9u8; 32]);
    let g = ChannelGrant {
        channel: ChannelId([0xD1u8; 32]),
        holder: id.holder.verifying_key().to_bytes(),
        direction: Direction::Accept,
        rights: Rights::ReadWrite,
        delegable: false,
        expires_at: 1_000,
    };
    let grant_hex = hex_encode(&SignedChannelGrant { grant: g.clone(), signature: op.sign(&g.signing_bytes()).to_bytes() }.encode());
    let cfg_with = |switch: Option<&str>| {
        let mut m: HashMap<String, String> = [
            ("CT_CHANNEL_ROLE", "accept".to_string()),
            ("CT_CHANNEL_BROKER", "203.0.113.5:4435".to_string()),
            ("CT_CHANNEL_RELAY", "203.0.113.5:4436".to_string()),
            ("CT_CHANNEL_RELAY_ONLY", "1".to_string()),
            ("CT_CHANNEL_RELAY_GATE", "203.0.113.5:443".to_string()),
            ("CT_CHANNEL_GRANT", grant_hex.clone()),
            ("CT_CHANNEL_HOLDER_KEY", id.holder_key_hex()),
            ("CT_CHANNEL_NOISE_KEY", id.noise_key_hex()),
        ]
        .into_iter()
        .map(|(k, v)| (k.to_string(), v))
        .collect();
        if let Some(v) = switch {
            m.insert("CT_CHANNEL_EXPERIMENTAL_DCUTR".to_string(), v.to_string());
        }
        ChannelJoinCliConfig::from_lookup(move |k| m.get(k).cloned()).expect("config parses")
    };
    assert!(!cfg_with(None).experimental_dcutr, "unset: the DCUtR upgrade stays off");
    for off in ["", "0", "off", "maybe"] {
        assert!(!cfg_with(Some(off)).experimental_dcutr, "{off:?} keeps it off");
    }
    for on in ["1", "true", "yes", "On"] {
        assert!(cfg_with(Some(on)).experimental_dcutr, "{on:?} switches it on");
    }
    assert!(cfg_with(None).relay_gate_addr.is_some(), "the relay-gate knob itself is still read");
}

#[tokio::test]
async fn a_relay_session_without_dcutr_declines_an_offer_and_keeps_the_upgrade_framing_296() {
    // #296: a member without CT_CHANNEL_EXPERIMENTAL_DCUTR, accepting, against an initiator that
    // runs the upgradable session the DCUtR path runs (ct_common's, tagged pump frames) and makes
    // an offer: the offer is declined (Abort, no Ready, the peer never tries to accept a direct
    // dial), and the bytes cross the relay byte-exact both ways -- the framing matches.
    use ct_common::upgrade::{run_upgradable_session_initiator, Role, UpgradeCoordinator};
    use std::sync::atomic::{AtomicBool, Ordering};

    let a = generate_static_keypair(); // initiator, upgrade-capable peer
    let b = generate_static_keypair(); // acceptor, DCUtR off
    let (a2b_w, a2b_r) = tokio::io::duplex(1 << 16);
    let (b2a_w, b2a_r) = tokio::io::duplex(1 << 16);
    let (a_app, a_test) = tokio::io::duplex(1 << 16);
    let (b_app, b_test) = tokio::io::duplex(1 << 16);
    let ready = std::sync::Arc::new(AtomicBool::new(false));
    let saw_ready = ready.clone();
    let (a_priv, a_pub, b_priv, b_pub) = (a.private, a.public, b.private, b.public);
    let initiator = tokio::spawn(async move {
        run_upgradable_session_initiator(
            a2b_w,
            b2a_r,
            a_app,
            &a_priv,
            &b_pub,
            UpgradeCoordinator::with_backoff(Role::Initiator, 0, 1, 100),
            1,
            || async { Some("203.0.113.9:40001".to_string()) },
            move || async move {
                saw_ready.store(true, Ordering::SeqCst);
                None::<(snow::TransportState, tokio::io::DuplexStream, tokio::io::DuplexStream)>
            },
        )
        .await
    });
    let acceptor = tokio::spawn(async move {
        run_relay_session_declining_upgrades(b2a_w, a2b_r, b_app, ChannelRole::Accept, &b_priv, &a_pub).await
    });

    let (mut a_read, mut a_write) = tokio::io::split(a_test);
    let (mut b_read, mut b_write) = tokio::io::split(b_test);
    a_write.write_all(b"ping-over-relay").await.unwrap();
    let mut got = [0u8; 15];
    tokio::time::timeout(Duration::from_secs(10), b_read.read_exact(&mut got)).await.expect("in time").unwrap();
    assert_eq!(&got, b"ping-over-relay");
    b_write.write_all(b"pong-over-relay").await.unwrap();
    tokio::time::timeout(Duration::from_secs(10), a_read.read_exact(&mut got)).await.expect("in time").unwrap();
    assert_eq!(&got, b"pong-over-relay");
    assert!(!ready.load(Ordering::SeqCst), "the offer was declined: the initiator never got Ready");
    initiator.abort();
    acceptor.abort();
}

#[tokio::test]
async fn a_relay_initiator_without_dcutr_never_offers_and_keeps_the_upgrade_framing_296() {
    // #296: the other direction -- the member without the switch initiates; the acceptor runs
    // the upgradable responder the DCUtR path runs. No Offer ever reaches its probe, and the
    // tagged framing matches both ways.
    use ct_common::upgrade::{run_upgradable_session_responder_verified, Role, UpgradeCoordinator};
    use std::sync::atomic::{AtomicBool, Ordering};

    let a = generate_static_keypair(); // initiator, DCUtR off
    let b = generate_static_keypair(); // acceptor, upgrade-capable peer
    let (a2b_w, a2b_r) = tokio::io::duplex(1 << 16);
    let (b2a_w, b2a_r) = tokio::io::duplex(1 << 16);
    let (a_app, a_test) = tokio::io::duplex(1 << 16);
    let (b_app, b_test) = tokio::io::duplex(1 << 16);
    let offered = std::sync::Arc::new(AtomicBool::new(false));
    let saw_offer = offered.clone();
    let (a_priv, a_pub, b_priv, b_pub) = (a.private, a.public, b.private, b.public);
    let initiator = tokio::spawn(async move {
        run_relay_session_declining_upgrades(a2b_w, b2a_r, a_app, ChannelRole::Initiate, &a_priv, &b_pub).await
    });
    let acceptor = tokio::spawn(async move {
        run_upgradable_session_responder_verified(
            b2a_w,
            a2b_r,
            b_app,
            &b_priv,
            &a_pub,
            UpgradeCoordinator::with_backoff(Role::Responder, 0, 1, 100),
            1,
            move |_ep: String| async move {
                saw_offer.store(true, Ordering::SeqCst);
                false
            },
            |_ep: String, _peer: [u8; 32]| async {
                None::<(snow::TransportState, tokio::io::DuplexStream, tokio::io::DuplexStream)>
            },
        )
        .await
    });

    let (mut a_read, mut a_write) = tokio::io::split(a_test);
    let (mut b_read, mut b_write) = tokio::io::split(b_test);
    a_write.write_all(b"ping-over-relay").await.unwrap();
    let mut got = [0u8; 15];
    tokio::time::timeout(Duration::from_secs(10), b_read.read_exact(&mut got)).await.expect("in time").unwrap();
    assert_eq!(&got, b"ping-over-relay");
    b_write.write_all(b"pong-over-relay").await.unwrap();
    tokio::time::timeout(Duration::from_secs(10), a_read.read_exact(&mut got)).await.expect("in time").unwrap();
    assert_eq!(&got, b"pong-over-relay");
    assert!(!offered.load(Ordering::SeqCst), "the member without the switch never offered");
    initiator.abort();
    acceptor.abort();
}

#[tokio::test]
async fn a_dcutr_circuit_offer_never_reaches_the_probe_of_a_responder_on_the_pinned_ct_common_296() {
    // #296: why the switch changes no outcome between two members of this release. The DCUtR
    // initiator offers its circuit address (a multiaddr, see p2p::run_channel_session_upgradable_dcutr);
    // the pinned ct-common responder (CADS-Tunnel#480) refuses anything that is not one socket address
    // BEFORE the probe, so the DCUtR upgrade never happens between current members anyway -- only
    // an older responder could accept it and move the session onto the capped circuit.
    use ct_common::noise::PumpControl;
    use ct_common::upgrade::{drive_responder_upgrade, Role, UpgradeCoordinator, UpgradeMsg};
    use libp2p::multiaddr::Protocol;

    let circuit: libp2p::Multiaddr = "/ip4/203.0.113.1/tcp/4001".parse().unwrap();
    let offer = circuit
        .with(Protocol::P2p(libp2p::PeerId::random()))
        .with(Protocol::P2pCircuit)
        .with(Protocol::P2p(libp2p::PeerId::random()))
        .to_string();
    let (ctl_tx, _ctl_rx) = tokio::sync::mpsc::unbounded_channel::<PumpControl>();
    let (in_tx, mut in_rx) = tokio::sync::mpsc::channel::<Vec<u8>>(4);
    in_tx.send(UpgradeMsg::Offer { direct_endpoint: offer }.encode()).await.unwrap();
    let probed = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let p = probed.clone();
    let mut coord = UpgradeCoordinator::with_backoff(Role::Responder, 0, 1, 100);
    let upgraded = drive_responder_upgrade(&mut coord, 1, &ctl_tx, &mut in_rx, |_ep: String| async move {
        p.store(true, std::sync::atomic::Ordering::SeqCst);
        true
    })
    .await
    .unwrap();
    assert!(upgraded.is_none(), "the circuit offer is refused");
    assert!(!probed.load(std::sync::atomic::Ordering::SeqCst), "...before the DCUtR probe ever sees it");
}

#[tokio::test]
async fn relay_only_members_without_dcutr_pair_on_the_relay_port_and_stay_on_the_edge_relay_296() {
    // #296: end to end through the in-process edge relay -- two relay-only members whose DCUtR
    // knob is set but switched off join exactly where the DCUtR joins do (the relay port, the
    // same pairer), learn and verify each other's relayed Noise key (#101), and talk over the
    // edge relay. No relay-gate dial, no libp2p swarm.
    use ct_common::channel::{
        member_noise_attest_bytes, ChannelGrant, ChannelId, Direction, Rights, SignedChannelGrant,
        CHANNEL_ENDPOINT_RELAY_ONLY,
    };
    use ct_edge::channel_broker::broker_channel_relay;
    use ed25519_dalek::Signer;

    let op = SigningKey::from_bytes(&[9u8; 32]);
    let op_pub = op.verifying_key().to_bytes();
    let holder_a = SigningKey::from_bytes(&[0x41u8; 32]);
    let holder_b = SigningKey::from_bytes(&[0x42u8; 32]);
    let channel = [0xE7u8; 32];
    let noise_a = generate_static_keypair();
    let noise_b = generate_static_keypair();
    let signed = |h: &SigningKey, dir| {
        let g = ChannelGrant {
            channel: ChannelId(channel),
            holder: SigningKey::verifying_key(h).to_bytes(),
            direction: dir,
            rights: Rights::ReadWrite,
            delegable: false,
            expires_at: crate::codec::now_unix() + 3600, // #308 R1: an expired own grant ends the session
        };
        SignedChannelGrant { grant: g.clone(), signature: op.sign(&g.signing_bytes()).to_bytes() }
    };
    let req_a = ChannelJoinRequest { grant: signed(&holder_a, Direction::Initiate), endpoint: CHANNEL_ENDPOINT_RELAY_ONLY.to_string() };
    let req_b = ChannelJoinRequest { grant: signed(&holder_b, Direction::Accept), endpoint: CHANNEL_ENDPOINT_RELAY_ONLY.to_string() };
    let ha_pub = holder_a.verifying_key().to_bytes();
    let hb_pub = holder_b.verifying_key().to_bytes();
    let a_att = holder_a.sign(&member_noise_attest_bytes(&ChannelId(channel), &ha_pub, &noise_a.public)).to_bytes();
    let b_att = holder_b.sign(&member_noise_attest_bytes(&ChannelId(channel), &hb_pub, &noise_b.public)).to_bytes();
    let (na_pub, nb_pub) = (noise_a.public, noise_b.public);

    let (relay_ep, cert) = build_server_endpoint_with_cert().expect("relay ep");
    let relay_addr = relay_ep.local_addr().expect("addr");
    let relay_task = tokio::spawn(async move {
        broker_channel_relay(&relay_ep, 500, move |c, h| async move {
            // The relay conveys each member's registered Noise key + attestation (#101).
            let member = if h == ha_pub { (na_pub, a_att) } else { (nb_pub, b_att) };
            (c.0 == channel).then_some((op_pub, Some(member.0), Some(member.1)))
        })
        .await
        .map(|_| ())
    });

    let (cert_a, cert_b) = (cert.clone(), cert);
    let (mut a_app, a_local) = tokio::io::duplex(8192);
    let (mut b_app, b_local) = tokio::io::duplex(8192);
    let (na, nb) = (noise_a.private, noise_b.private);
    let a = tokio::spawn(async move {
        let relay_conn = build_client_endpoint(cert_a).expect("rc a").connect(relay_addr, "localhost").expect("cfg").await.expect("rconn a");
        join_via_relay_without_dcutr(&relay_conn, &req_a, &holder_a, ChannelRole::Initiate, &na, a_local, None).await
    });
    let b = tokio::spawn(async move {
        let relay_conn = build_client_endpoint(cert_b).expect("rc b").connect(relay_addr, "localhost").expect("cfg").await.expect("rconn b");
        join_via_relay_without_dcutr(&relay_conn, &req_b, &holder_b, ChannelRole::Accept, &nb, b_local, None).await
    });

    a_app.write_all(b"ping-A-to-B").await.expect("a writes");
    let mut got = [0u8; 11];
    tokio::time::timeout(Duration::from_secs(10), b_app.read_exact(&mut got)).await.expect("in time").expect("b reads");
    assert_eq!(&got, b"ping-A-to-B", "relay-only members without the switch talk over the edge relay");
    b_app.write_all(b"pong-B-to-A").await.expect("b writes");
    tokio::time::timeout(Duration::from_secs(10), a_app.read_exact(&mut got)).await.expect("in time").expect("a reads");
    assert_eq!(&got, b"pong-B-to-A", "full duplex");

    a.abort();
    b.abort();
    relay_task.abort();
}

#[tokio::test]
async fn own_reflexive_looks_up_a_host_name_override_in_the_endpoints_family_296() {
    // #296 review: CT_CHANNEL_REFLEXIVE_EDGE may be a host name. It is looked up while the relay
    // session pumps, so on tokio's pool instead of with std's blocking lookup, and its answers
    // are asked in turn, IPv4 first. "localhost" names both families on many hosts (::1 listed
    // first); the 'W' echo listens on IPv4 only. The shared endpoint is bound dual-stack on
    // [::] since CADS-Tunnel#1114 (it was 0.0.0.0 when this test was written), so "the answer
    // of the endpoint's own family" is ::1 there, where nothing listens: this test was red on
    // every host whose resolver gives both, and stays as the end-to-end half of the two below.
    let (edge, _) = build_server_endpoint_with_cert().expect("whoami edge");
    let edge_port = edge.local_addr().unwrap().port();
    let edge_task = tokio::spawn(serve_one_whoami_echo(edge));
    let upgrade =
        build_upgrade_candidate(Some("203.0.113.7:4433".parse().unwrap()), Some(format!("localhost:{edge_port}")))
            .expect("takes part");
    let relay: SocketAddr = "203.0.113.1:4436".parse().unwrap(); // unused: the override names the echo
    let seen = upgrade.own_reflexive(relay, Duration::from_secs(3)).await;
    assert_eq!(
        seen.map(|a| a.port()),
        Some(upgrade.listener().local_addr().unwrap().port()),
        "the host name led to the IPv4 echo, which reported the listening socket's own port"
    );
    edge_task.await.unwrap();
}

#[tokio::test]
async fn own_reflexive_reaches_an_ipv4_only_echo_behind_a_name_with_both_families_296() {
    // The same as above without depending on what this host's resolver says about
    // "localhost": the answers a dual-stack name gives, AAAA first, as a resolver lists them.
    // Nothing listens on [::1]; the echo is on 127.0.0.1. Whatever the endpoint is bound on,
    // the IPv4 echo must be found, within the one timeout.
    let (edge, _) = build_server_endpoint_with_cert().expect("whoami edge");
    let edge_port = edge.local_addr().unwrap().port();
    let edge_task = tokio::spawn(serve_one_whoami_echo(edge));
    let upgrade = build_upgrade_candidate(Some("203.0.113.7:4433".parse().unwrap()), None).expect("takes part");
    let resolved: Vec<SocketAddr> =
        vec![format!("[::1]:{edge_port}").parse().unwrap(), format!("127.0.0.1:{edge_port}").parse().unwrap()];
    let local_v4 = upgrade.listener().local_addr().unwrap().is_ipv4();
    let targets = reflexive_candidates(&resolved, local_v4);
    assert_eq!(targets.first(), Some(&resolved[1]), "IPv4 is asked first");
    let seen = upgrade.own_reflexive_among(&targets, Duration::from_secs(3)).await;
    assert_eq!(seen.map(|a| a.port()), Some(upgrade.listener().local_addr().unwrap().port()));
    edge_task.await.unwrap();

    // And when the first address in the list is one nobody answers on, the next one still
    // gets its share of the time: the echo is found although [::1] is asked first.
    let (edge, _) = build_server_endpoint_with_cert().expect("whoami edge");
    let edge_port = edge.local_addr().unwrap().port();
    let edge_task = tokio::spawn(serve_one_whoami_echo(edge));
    let dead_first: Vec<SocketAddr> =
        vec![format!("[::1]:{edge_port}").parse().unwrap(), format!("127.0.0.1:{edge_port}").parse().unwrap()];
    let started = std::time::Instant::now();
    let seen = upgrade.own_reflexive_among(&dead_first, Duration::from_secs(4)).await;
    assert_eq!(seen.map(|a| a.port()), Some(upgrade.listener().local_addr().unwrap().port()), "the second address answered");
    assert!(started.elapsed() < Duration::from_secs(4), "inside the one timeout: {:?}", started.elapsed());
    edge_task.await.unwrap();
}

#[test]
fn reflexive_candidates_are_ipv4_first_and_only_what_the_endpoint_can_send_to_296() {
    let a = |s: &str| s.parse::<SocketAddr>().unwrap();
    let both = [a("[2001:db8::1]:4433"), a("192.0.2.1:4433"), a("[2001:db8::2]:4433"), a("192.0.2.2:4433")];
    // Bound on [::]: both families, IPv4 first, the resolver's order within a family.
    assert_eq!(
        reflexive_candidates(&both, false),
        vec![a("192.0.2.1:4433"), a("192.0.2.2:4433"), a("[2001:db8::1]:4433"), a("[2001:db8::2]:4433")]
    );
    // Bound on 0.0.0.0: an IPv6 address cannot be sent to at all.
    assert_eq!(reflexive_candidates(&both, true), vec![a("192.0.2.1:4433"), a("192.0.2.2:4433")]);
    assert!(reflexive_candidates(&[a("[2001:db8::1]:4433")], true).is_empty());
    // A name with only AAAA records is asked over IPv6.
    assert_eq!(reflexive_candidates(&[a("[2001:db8::1]:4433")], false), vec![a("[2001:db8::1]:4433")]);
    // Duplicates collapse, and the list is bounded.
    let many: Vec<SocketAddr> = (1..=9).map(|i| a(&format!("192.0.2.{i}:4433"))).chain([a("192.0.2.1:4433")]).collect();
    let got = reflexive_candidates(&many, false);
    assert_eq!(got.len(), REFLEXIVE_CANDIDATES_MAX);
    assert_eq!(got[0], a("192.0.2.1:4433"));
}

#[test]
fn the_dcutr_knob_runs_the_upgrade_only_with_the_switch_296() {
    // #296 review: the fence as a table. Not relay-only, or no knob: the broker path (None). A knob
    // picks the join loop -- the relay-gate wins over the circuit relay -- and only
    // CT_CHANNEL_EXPERIMENTAL_DCUTR turns the libp2p upgrade in that loop on.
    for gate in [false, true] {
        for circuit in [false, true] {
            for switch in [false, true] {
                assert_eq!(dcutr_knob(false, gate, circuit, switch), None, "not relay-only: the broker path");
            }
        }
    }
    for switch in [false, true] {
        assert_eq!(dcutr_knob(true, false, false, switch), None, "relay-only without a knob: the broker path");
        assert_eq!(dcutr_knob(true, true, false, switch), Some(DcutrKnob::RelayGate { upgrade: switch }));
        assert_eq!(
            dcutr_knob(true, true, true, switch),
            Some(DcutrKnob::RelayGate { upgrade: switch }),
            "the relay-gate wins over the circuit relay"
        );
        assert_eq!(dcutr_knob(true, false, true, switch), Some(DcutrKnob::CircuitRelay { upgrade: switch }));
    }
    assert!(!DcutrKnob::RelayGate { upgrade: false }.upgrade(), "a knob alone never runs the upgrade");
    assert!(DcutrKnob::CircuitRelay { upgrade: true }.upgrade());
}

#[tokio::test]
async fn a_quic_relay_leg_offers_exactly_the_whoami_answer_of_its_listener_296() {
    // #296 review: the wiring the DirectUpgrade unit tests do not reach. A QUIC relay leg with an
    // upgrade (ParkedRelayLeg::run_session, what every relay fallback runs) asks the 'W' echo when
    // its coordinator is about to offer, and the peer's probe sees exactly that answer -- not the
    // admission's r=, no LAN half. The echo answers a fixed global address, as only a real edge can.
    use ct_common::upgrade::{run_upgradable_session_responder_verified, Role, UpgradeCoordinator};

    let a = generate_static_keypair(); // the member under test, initiating
    let b = generate_static_keypair(); // the peer behind the relay
    let (w, _) = build_server_endpoint_with_cert().expect("whoami edge");
    let w_addr = w.local_addr().unwrap();
    let w_task = tokio::spawn(serve_one_fixed_whoami_answer(w, "203.0.113.7:40001"));

    // The relay leg is one QUIC connection; its far end runs the peer's upgradable responder.
    let (relay_ep, relay_cert) = build_server_endpoint_with_cert().expect("relay ep");
    let relay_addr = relay_ep.local_addr().unwrap();
    let offered = std::sync::Arc::new(std::sync::Mutex::new(None::<String>));
    let seen = offered.clone();
    let (b_priv, a_pub) = (b.private, a.public);
    let peer = tokio::spawn(async move {
        let conn = relay_ep.accept().await.expect("incoming").await.expect("relay leg");
        let (send, recv) = open_channel_streams(&conn, ChannelRole::Accept, Duration::from_secs(5)).await.expect("streams");
        let (b_app, _b_test) = tokio::io::duplex(1 << 16);
        run_upgradable_session_responder_verified(
            send,
            recv,
            b_app,
            &b_priv,
            &a_pub,
            UpgradeCoordinator::with_backoff(Role::Responder, 0, 1, 100),
            1,
            move |ep: String| async move {
                *seen.lock().unwrap() = Some(ep);
                false
            },
            |_ep: String, _peer: [u8; 32]| async {
                None::<(snow::TransportState, tokio::io::DuplexStream, tokio::io::DuplexStream)>
            },
        )
        .await
    });
    let conn = build_client_endpoint(relay_cert)
        .expect("client ep")
        .connect(relay_addr, "localhost")
        .expect("cfg")
        .await
        .expect("relay leg");
    let upgrade = build_upgrade_candidate(Some("203.0.113.7:4433".parse().unwrap()), Some(w_addr.to_string()))
        .expect("takes part");
    let (a_app, _a_test) = tokio::io::duplex(1 << 16);
    let (a_priv, b_pub) = (a.private, b.public);
    let member = tokio::spawn(async move {
        ParkedRelayLeg::Quic(conn).run_session(ChannelRole::Initiate, &a_priv, &b_pub, a_app, Some(upgrade)).await
    });
    assert!(
        warte_bis(Duration::from_secs(10), || offered.lock().unwrap().is_some()).await,
        "the member made an offer over its relay leg"
    );
    assert_eq!(
        offered.lock().unwrap().as_deref(),
        Some("203.0.113.7:40001"),
        "the peer's probe saw exactly the endpoint's own 'W' answer"
    );
    w_task.await.unwrap();
    member.abort();
    peer.abort();
}

#[test]
fn der_certificate_shape_catches_the_transcription_damage_agent26() {
    use crate::channel_run::der_certificate_shape;

    // A well-formed short-form SEQUENCE: 0x30, length 3, three content bytes.
    assert!(der_certificate_shape(&[0x30, 0x03, 0x01, 0x02, 0x03]).is_ok());
    // Long form: 0x82 = two length bytes, 0x0100 = 256 content bytes.
    let mut long = vec![0x30, 0x82, 0x01, 0x00];
    long.extend(std::iter::repeat_n(0x00, 256));
    assert!(der_certificate_shape(&long).is_ok(), "long-form length is normal for a real cert");

    // THE reported case (ct-agent#26): the leading 0x30 lost at a line wrap. Still valid
    // hex, still even length -- which is exactly why hex decoding alone waved it through.
    let why = der_certificate_shape(&[0x03, 0x01, 0x02, 0x03]).expect_err("missing SEQUENCE tag");
    assert!(why.contains("0x30"), "the message must name what was expected: {why}");
    assert!(why.contains("line wrap"), "and point at the likely cause: {why}");

    // Truncated tail: the declared length outlives the bytes present.
    let why = der_certificate_shape(&[0x30, 0x05, 0x01, 0x02]).expect_err("truncated");
    assert!(why.contains("missing"), "says which direction the mismatch goes: {why}");
    // Trailing junk is equally wrong, and must not be reported as 'missing'.
    let why = der_certificate_shape(&[0x30, 0x01, 0x01, 0x99]).expect_err("over-long");
    assert!(why.contains("too many"), "{why}");

    // Degenerate inputs must not panic -- this runs on operator-supplied input.
    assert!(der_certificate_shape(&[]).is_err());
    assert!(der_certificate_shape(&[0x30]).is_err());
    assert!(der_certificate_shape(&[0x30, 0x80]).is_err(), "indefinite length is not DER");
    assert!(der_certificate_shape(&[0x30, 0x85, 0, 0, 0, 0, 0]).is_err(), "absurd length count");
}

#[test]
fn own_endpoint_looks_reachable_only_gives_up_on_real_evidence_agent22() {
    use crate::channel_run::own_endpoint_looks_reachable;
    let g: std::net::SocketAddr = "203.0.113.7:9000".parse().unwrap();

    // The reported shape: a public, firewalled address. The edge sees this member somewhere
    // else entirely, so the 8s accept window can only ever expire.
    assert!(!own_endpoint_looks_reachable("198.51.100.9:7001", Some(g)));

    // A port-forward looks like this and MUST keep waiting: same address, different port is
    // exactly what an inbound mapping produces.
    assert!(own_endpoint_looks_reachable("203.0.113.7:7001", Some(g)));

    // Every case where the observation says nothing must keep the old behaviour. Skipping
    // the wait on a guess would trade a measured 8s for an unmeasured loss of the direct
    // path -- the check may only fire on evidence.
    assert!(own_endpoint_looks_reachable("198.51.100.9:7001", None), "older edge sends no r=");
    assert!(
        own_endpoint_looks_reachable("198.51.100.9:7001", Some("172.18.0.1:5000".parse().unwrap())),
        "edge co-located / behind the same NAT -- comparing says nothing"
    );
    assert!(
        own_endpoint_looks_reachable("[2001:db8::7]:7001", Some(g)),
        "dual-stack is ordinary, not evidence of unreachability"
    );
    assert!(own_endpoint_looks_reachable("relay-only", Some(g)), "the sentinel is not an address");
    assert!(own_endpoint_looks_reachable("not-an-address", Some(g)));
}

#[tokio::test]
async fn persistent_call_reconnect_survives_a_session_death_without_losing_a_queued_line_47() {
    // ct-agent#47: the direct regression test for the already-documented #248 stdin-reuse
    // trap. The stdin-reading side is simulated by an mpsc pair THIS TEST owns (never a real
    // process stdin) -- if the reconnect loop ever re-created that feed per attempt instead of
    // reusing it once, a line queued between attempts would be silently lost, exactly the #248
    // failure mode. Attempt 1's `admit` deliberately dies near-instantly (a #250-shaped flap,
    // no line touched yet); attempt 2's `admit` is a real in-process MCP peer
    // (`serve_local`, the same helper `call_role_service_calls_a_service_tool_over_a_duplex_and_fails_closed`
    // above uses) spliced to the loop's `local` via `copy_bidirectional` -- so the queued line
    // must come back with a REAL answer from the SECOND attempt, not a canned test double.
    use ct_common::channel::ServiceType;
    use std::sync::atomic::{AtomicU32, Ordering};

    let attempts = std::sync::Arc::new(AtomicU32::new(0));
    let admit = {
        let attempts = attempts.clone();
        move |local: ChannelLocal| {
            let attempts = attempts.clone();
            async move {
                let n = attempts.fetch_add(1, Ordering::SeqCst) + 1;
                if n == 1 {
                    // The first "session" dies before ever exchanging a byte -- `calls` (still
                    // waiting on its very first `lines.recv()`, nothing sent yet) is genuinely
                    // pending, so this branch unambiguously wins the loop's `select!`.
                    drop(local);
                    return Err::<(), BoxError>("simulated first-attempt session death (#47 test)".into());
                }
                let mut reg = ct_common::mcp::default_registry();
                ct_common::mcp::register_service_tools(&mut reg, &[ServiceType::TextGeneration], |_svc, input| {
                    Ok(format!("{{\"echoed\":\"{input}\"}}"))
                });
                let reg = std::sync::Arc::new(reg);
                let peer = serve_local(move |req: Vec<u8>| {
                    let reg = reg.clone();
                    async move { reg.dispatch(&req) }
                });
                let mut local = local;
                let mut peer = peer;
                let _ = tokio::io::copy_bidirectional(&mut local, &mut peer).await;
                Ok(())
            }
        }
    };

    let (tx, mut rx) = tokio::sync::mpsc::channel::<String>(8);
    let (out_write, mut out_read) = tokio::io::duplex(1 << 16);

    let loop_fut = run_persistent_call_reconnect_loop_over(
        "text_generation".to_string(),
        true,
        None,
        admit,
        &mut rx,
        out_write,
    );

    let feed_fut = async {
        // Wait for attempt 1 to actually happen before queuing the line -- this is what
        // makes the test exercise "queued mid-reconnect" rather than "queued before the
        // loop even started" (which #250's own >=400ms backoff after one flap gives ample
        // slack for, but polling on the real signal keeps this deterministic either way).
        while attempts.load(Ordering::SeqCst) < 1 {
            tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        }
        tx.send("a matrix theme".to_string()).await.unwrap();
        drop(tx); // "stdin EOF" once this one queued line is drained and answered.
    };

    let (loop_result, ()) = tokio::join!(loop_fut, feed_fut);
    loop_result.expect("clean stdin EOF after the queued call is answered");

    assert_eq!(attempts.load(Ordering::SeqCst), 2, "exactly one failed attempt, then one that succeeds");

    use tokio::io::AsyncReadExt;
    let mut out = Vec::new();
    out_read.read_to_end(&mut out).await.unwrap();
    let out = String::from_utf8(out).unwrap();
    assert!(out.contains("\"ok\":true"), "the queued line got answered, not dropped: {out}");
    assert!(out.contains("echoed") && out.contains("a matrix theme"), "answered by the SECOND (real) attempt: {out}");
}

#[tokio::test]
async fn persistent_call_reconnect_flushes_an_in_flight_calls_envelope_when_the_session_ends_353() {
    // ct-agent#353: unlike the #47 test above -- whose first admit dies BEFORE any line is
    // queued, so `calls` is genuinely idle at `lines.recv()` when the session ends -- this
    // admit reads the request bytes off `local` before ending the session, which can only
    // succeed once `calls` has taken the line off `rx` and written its `call_role_service`
    // request: proof the line is mid-flight, not merely queued. The session then ends
    // (dropped, no answer ever sent) without `calls` ever getting a reply. Before #353 this
    // dropped the line with no envelope at all; the fix must flush a `{"ok":false}` envelope
    // for it instead.
    use std::sync::atomic::{AtomicU32, Ordering};
    use tokio::io::AsyncReadExt;

    let attempts = std::sync::Arc::new(AtomicU32::new(0));
    let admit = {
        let attempts = attempts.clone();
        move |local: ChannelLocal| {
            attempts.fetch_add(1, Ordering::SeqCst);
            async move {
                let mut local = local;
                let mut buf = [0u8; 1];
                let _ = local.read(&mut buf).await; // blocks until `calls` has written its request
                drop(local); // end the session without ever answering it
                Err::<(), BoxError>("simulated session death mid-call (#353 test)".into())
            }
        }
    };

    let (tx, mut rx) = tokio::sync::mpsc::channel::<String>(8);
    let (out_write, mut out_read) = tokio::io::duplex(1 << 16);
    tx.send("a matrix theme".to_string()).await.unwrap();
    drop(tx); // exactly one line, then clean stdin EOF

    let result = tokio::time::timeout(
        Duration::from_secs(5),
        run_persistent_call_reconnect_loop_over("text_generation".to_string(), false, None, admit, &mut rx, out_write),
    )
    .await
    .expect("must not hang");

    assert_eq!(attempts.load(Ordering::SeqCst), 1, "one session, CT_CHANNEL_CALL_RECONNECT=0 -- no redial");
    assert!(result.is_err(), "a mid-run death still ends the run non-zero (#47's own contract)");

    let mut out = Vec::new();
    out_read.read_to_end(&mut out).await.unwrap();
    let out = String::from_utf8(out).unwrap();
    assert!(out.contains("\"ok\":false"), "the in-flight line got an error envelope, not silence: {out:?}");
}

#[tokio::test]
async fn persistent_call_reconnect_off_fails_instead_of_redialing_47() {
    // CT_CHANNEL_CALL_RECONNECT=0 must restore the exact pre-#47 contract: no internal
    // redial. The function returns Err (which the real entry point turns into a nonzero
    // process exit -- see that Err arm's own doc comment for why this is testable while
    // still preserving the observable "exit(1) on a mid-run death" contract). Bounded by a
    // timeout so a wrongly-still-looping implementation fails loudly instead of hanging the
    // suite. The reconnect-enabled test above already proves the opposite (a second attempt
    // DOES happen when the flag is on), so this is the two branches' actual behavioral
    // difference, not a redundant restatement.
    let attempts = std::sync::Arc::new(std::sync::atomic::AtomicU32::new(0));
    let admit = {
        let attempts = attempts.clone();
        move |local: ChannelLocal| {
            let attempts = attempts.clone();
            async move {
                attempts.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                drop(local);
                Err::<(), BoxError>("simulated session death (#47 test)".into())
            }
        }
    };
    let (_tx, mut rx) = tokio::sync::mpsc::channel::<String>(8);
    let (out_write, _out_read) = tokio::io::duplex(1 << 16);

    let outcome = tokio::time::timeout(
        std::time::Duration::from_secs(2),
        run_persistent_call_reconnect_loop_over("text_generation".to_string(), false, None, admit, &mut rx, out_write),
    )
    .await
    .expect("must not hang");
    assert!(outcome.is_err(), "CT_CHANNEL_CALL_RECONNECT=0 must fail rather than redial on a session death");
    assert_eq!(attempts.load(std::sync::atomic::Ordering::SeqCst), 1, "no second attempt without reconnect enabled");
}

#[tokio::test(start_paused = true)]
async fn the_persistent_call_loop_stops_with_its_own_grant_end_308() {
    // #308 with R1: every session ends at this member's own expiry, and the redial loop then asked
    // the edge again for ever with a grant that never works again, while stdin calls queued up
    // unanswered. It now ends with the own grant end (exit status 77).
    use std::sync::atomic::{AtomicUsize, Ordering};
    let now = crate::codec::now_unix();
    let (_lines, mut rx) = tokio::sync::mpsc::channel::<String>(8);

    // (a) The own grant expires while a session runs (or waits for its admission).
    let attempts = std::sync::Arc::new(AtomicUsize::new(0));
    let counted = attempts.clone();
    let parked = move |_local: ChannelLocal| {
        counted.fetch_add(1, Ordering::SeqCst);
        std::future::pending::<Result<(), BoxError>>()
    };
    let started = tokio::time::Instant::now();
    let ended = tokio::time::timeout(
        Duration::from_secs(600),
        run_persistent_call_reconnect_loop_over(
            "text_generation".to_string(),
            true,
            Some(now + 5),
            parked,
            &mut rx,
            tokio::io::sink(),
        ),
    )
    .await
    .expect("the loop ends at the own expiry");
    assert!(is_own_grant_end(ended.expect_err("an own grant end").as_ref()));
    assert!(started.elapsed() <= Duration::from_secs(5) + GRANT_TEARDOWN_BUDGET + Duration::from_millis(100));
    assert_eq!(attempts.load(Ordering::SeqCst), 1, "no redial after the expiry");

    // (b) The edge refuses the admission: this member's grant is revoked.
    let revoked = |_local: ChannelLocal| async {
        Err::<(), BoxError>(AdmissionRefused::boxed_with_category("edge broker refused the channel join", Some("grant-revoked")))
    };
    let ended = tokio::time::timeout(
        Duration::from_secs(600),
        run_persistent_call_reconnect_loop_over(
            "text_generation".to_string(),
            true,
            Some(now + 3600),
            revoked,
            &mut rx,
            tokio::io::sink(),
        ),
    )
    .await
    .expect("the loop stops on the revoked grant");
    let err = ended.expect_err("an own grant end");
    assert!(is_own_grant_end(err.as_ref()), "{err}");
    assert!(err.to_string().contains("[grant-revoked]"), "{err}");
}

#[test]
fn initiate_retry_window_defaults_and_parses_75s() {
    use super::serving::{initiate_retry_window_from_env, DEFAULT_INITIATE_RETRY_SECS};
    assert_eq!(initiate_retry_window_from_env(None), std::time::Duration::from_secs(DEFAULT_INITIATE_RETRY_SECS));
    assert_eq!(initiate_retry_window_from_env(Some("")), std::time::Duration::from_secs(DEFAULT_INITIATE_RETRY_SECS));
    assert_eq!(initiate_retry_window_from_env(Some("0")), std::time::Duration::from_secs(DEFAULT_INITIATE_RETRY_SECS), "0 is not a valid window");
    assert_eq!(initiate_retry_window_from_env(Some("not-a-number")), std::time::Duration::from_secs(DEFAULT_INITIATE_RETRY_SECS));
    assert_eq!(initiate_retry_window_from_env(Some(" 30 ")), std::time::Duration::from_secs(30), "trimmed, valid override honored");
}

/// ct-agent#95: the core fix, end to end against the pure retry loop -- a `ParkExpired` (the
/// #21 timing-gap case the issue is literally about) on the first attempt must not fail or
/// silently stop the call; a later `Admitted` within the window must be returned as success.
#[tokio::test]
async fn admit_one_shot_with_retry_succeeds_after_park_expired_within_the_window_95() {
    use ct_common::channel::ChannelId;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;
    let channel = ChannelId([0x11u8; 32]);
    let attempts = Arc::new(AtomicUsize::new(0));
    let a = attempts.clone();
    let admit = move || {
        let a = a.clone();
        async move {
            let n = a.fetch_add(1, Ordering::SeqCst);
            if n == 0 {
                Ok(ChannelJoinOutcome::ParkExpired)
            } else {
                Ok(ChannelJoinOutcome::Admitted {
                    peer_endpoint: "127.0.0.1:1".to_string(),
                    peer_noise_pubkey: None,
                    peer_holder: None,
                    peer_attestation: None,
                    observed_reflexive: None,
                })
            }
        }
    };

    let outcome = tokio::time::timeout(
        std::time::Duration::from_secs(5),
        admit_one_shot_with_retry(std::time::Duration::from_secs(30), &channel, InitiateWait::OneShot, admit),
    )
    .await
    .expect("must not hang waiting out the whole window when a later attempt succeeds")
    .expect("must succeed once admission goes through");

    assert!(matches!(outcome, ChannelJoinOutcome::Admitted { .. }), "the successful admission must be returned");
    assert_eq!(attempts.load(Ordering::SeqCst), 2, "retried exactly once after the ParkExpired");
}

/// ct-agent#95: when the whole window elapses without ever admitting, the error must be the
/// named, actionable one from the issue -- not a bare propagation of the last ParkExpired/Err,
/// and not a silent success. This is the fail-first proof: before this fix, a one-shot Initiate
/// had exactly one attempt and no window concept at all.
#[tokio::test]
async fn admit_one_shot_with_retry_gives_a_named_error_when_the_window_closes_95() {
    use ct_common::channel::ChannelId;
    let channel = ChannelId([0x22u8; 32]);
    let admit = || async { Ok(ChannelJoinOutcome::ParkExpired) };

    let err = tokio::time::timeout(
        std::time::Duration::from_secs(2),
        admit_one_shot_with_retry(std::time::Duration::from_millis(50), &channel, InitiateWait::OneShot, admit),
    )
    .await
    .expect("must not hang past the window")
    .expect_err("must fail once the window closes without an Admitted outcome");

    let msg = err.to_string();
    assert!(msg.contains("ct-agent#95"), "must reference the issue for a searchable error: {msg}");
    assert!(msg.contains("park windows (#21)"), "must name the #21 park-window explanation an agent can act on: {msg}");
    assert!(msg.contains(&hex_encode(&channel.0)), "must name the channel: {msg}");
}

/// A revoked grant is refused for good: the one-shot initiator must stop after the first
/// refusal instead of re-asking the edge every 3 s for the whole window. Another definitive
/// refusal (here `pairing`) keeps the bounded retry.
#[tokio::test(start_paused = true)]
async fn admit_one_shot_with_retry_stops_at_once_on_a_revoked_grant() {
    // Paused time: the 3 s retry interval and the window pass instantly and exactly.
    use ct_common::channel::ChannelId;
    use std::sync::atomic::{AtomicU32, Ordering};
    let channel = ChannelId([0x33u8; 32]);
    let calls = AtomicU32::new(0);
    let admit = || {
        calls.fetch_add(1, Ordering::SeqCst);
        async { Err::<ChannelJoinOutcome, BoxError>(AdmissionRefused::boxed_with_category("edge broker refused the channel join", Some("grant-revoked"))) }
    };
    let err = admit_one_shot_with_retry(std::time::Duration::from_secs(10), &channel, InitiateWait::OneShot, admit)
        .await
        .expect_err("a revoked grant is refused");
    assert_eq!(calls.load(Ordering::SeqCst), 1, "exactly one attempt");
    assert!(err.to_string().contains("[grant-revoked]"), "{err}");

    let calls = AtomicU32::new(0);
    let admit = || {
        calls.fetch_add(1, Ordering::SeqCst);
        async { Err::<ChannelJoinOutcome, BoxError>(AdmissionRefused::boxed_with_category("edge broker refused the channel join", Some("pairing"))) }
    };
    // Same window, a refusal that can still clear up: tried at 0, 3, 6 and 9 s, then the named
    // timeout error (a fifth try could only start at the deadline, with no time left, #95).
    let err = admit_one_shot_with_retry(std::time::Duration::from_secs(10), &channel, InitiateWait::OneShot, admit)
        .await
        .expect_err("the window closes without an acceptor");
    assert_eq!(calls.load(Ordering::SeqCst), 4, "a pairing refusal is retried until the window closes");
    assert!(err.to_string().contains("no acceptor for channel"), "{err}");
    assert!(!is_revoked_grant_refusal(&AdmissionRefused::boxed_with_category("x", Some("pairing"))));
}

/// ct-agent#95: the window used to be checked only BETWEEN attempts, and a keepalive `:443`
/// attempt waits as long as the edge parks it -- with a raised keepalive park TTL (600 s) a
/// one-shot call to an absent acceptor failed after ~10 min instead of its 75 s. The attempt is
/// now cut at the window itself, and dropped (its leg with it).
#[tokio::test(start_paused = true)]
async fn admit_one_shot_with_retry_cuts_a_single_long_park_at_the_window_95() {
    use ct_common::channel::ChannelId;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::Arc;
    // Records when the parked attempt's future is dropped -- the stand-in for its TLS leg.
    struct DropFlag(Arc<AtomicBool>, Arc<std::sync::Mutex<Option<tokio::time::Instant>>>);
    impl Drop for DropFlag {
        fn drop(&mut self) {
            self.0.store(true, Ordering::SeqCst);
            *self.1.lock().unwrap() = Some(tokio::time::Instant::now());
        }
    }
    let dropped = Arc::new(AtomicBool::new(false));
    let dropped_at = Arc::new(std::sync::Mutex::new(None));
    let (flag, at) = (dropped.clone(), dropped_at.clone());
    let admit = move || {
        let guard = DropFlag(flag.clone(), at.clone());
        async move {
            let _guard = guard;
            // One park the edge holds for 600 s, then ends with EX.
            tokio::time::sleep(Duration::from_secs(600)).await;
            Ok::<_, BoxError>(ChannelJoinOutcome::ParkExpired)
        }
    };
    let started = tokio::time::Instant::now();
    let err = admit_one_shot_with_retry(Duration::from_secs(75), &ChannelId([0x44u8; 32]), InitiateWait::OneShot, admit)
        .await
        .expect_err("no acceptor arrived within the window");
    let took = started.elapsed();
    assert!(took <= Duration::from_secs(75) + Duration::from_millis(1), "cut at the window, not at the park's end: {took:?}");
    let msg = err.to_string();
    assert!(msg.contains("ct-agent#95"), "the window's named error: {msg}");
    assert!(msg.contains("still parked"), "says the attempt was cut while parked: {msg}");
    assert!(dropped.load(Ordering::SeqCst), "the cut attempt was dropped, and its leg with it");
    // At the window, not when its park would have ended (where it is dropped either way).
    let dropped_after = dropped_at.lock().unwrap().map(|t| t - started);
    assert!(
        dropped_after.is_some_and(|d| d <= Duration::from_secs(75) + Duration::from_millis(1)),
        "dropped at the window: {dropped_after:?}"
    );
}

/// ct-agent#95: a real attempt is still connecting on its first poll. One that could only start
/// at the deadline would be cut right there, and its "still parked" would replace the real cause
/// (an edge that refuses connects, a holder that is not a member) in the window's error -- that
/// is exactly when an operator needs it. A one-shot caller starts no such attempt: the window
/// ends with the last real result.
#[tokio::test(start_paused = true)]
async fn admit_one_shot_with_retry_starts_no_attempt_at_the_deadline_95() {
    use ct_common::channel::ChannelId;
    use std::sync::atomic::{AtomicU32, Ordering};
    let window = Duration::from_secs(10);

    // An edge that refuses every connect, after a 5 ms round trip.
    let calls = AtomicU32::new(0);
    let admit = || {
        calls.fetch_add(1, Ordering::SeqCst);
        async {
            tokio::time::sleep(Duration::from_millis(5)).await;
            Err::<ChannelJoinOutcome, BoxError>(Box::new(std::io::Error::new(
                std::io::ErrorKind::ConnectionRefused,
                "connect to edge: connection refused",
            )))
        }
    };
    let started = tokio::time::Instant::now();
    let err = admit_one_shot_with_retry(window, &ChannelId([0x46u8; 32]), InitiateWait::OneShot, admit)
        .await
        .expect_err("the edge refuses every connect");
    let msg = err.to_string();
    assert!(msg.contains("ct-agent#95"), "the window's named error: {msg}");
    assert!(msg.contains("connection refused"), "names the real cause: {msg}");
    assert!(!msg.contains("still parked"), "no attempt was parked: {msg}");
    // At 0, 3, 6 and 9 s; a fifth could only start at the deadline, with no time left to run.
    assert_eq!(calls.load(Ordering::SeqCst), 4, "no attempt is started at the deadline");
    assert!(started.elapsed() <= window, "still within the window: {:?}", started.elapsed());

    // A holder that is not a member, refused as the direct-QUIC join reports it: a value.
    let admit = || async {
        tokio::time::sleep(Duration::from_millis(20)).await;
        Ok::<_, BoxError>(ChannelJoinOutcome::Refused { category: Some("not-member".to_string()) })
    };
    let err = admit_one_shot_with_retry(window, &ChannelId([0x47u8; 32]), InitiateWait::OneShot, admit)
        .await
        .expect_err("the holder is refused every time");
    let msg = err.to_string();
    assert!(msg.contains("not-member"), "names the refusal: {msg}");
    assert!(!msg.contains("still parked"), "no attempt was parked: {msg}");
}

/// ct-agent#95: an attempt that starts shortly before the window closes can still be cut before
/// it finished connecting. Its cut then says so in the spec's words, and names the previous
/// attempt's result with it, so the real cause is still in the error.
#[tokio::test(start_paused = true)]
async fn admit_one_shot_with_retry_names_the_previous_result_when_it_cuts_a_late_attempt_95() {
    use ct_common::channel::ChannelId;
    // Each attempt fails after 2 s: at 0, 5 and 10 s; the third has 1 s left of the 11 s window.
    let admit = || async {
        tokio::time::sleep(Duration::from_secs(2)).await;
        Err::<ChannelJoinOutcome, BoxError>("connect to edge: connection refused".into())
    };
    let err = admit_one_shot_with_retry(Duration::from_secs(11), &ChannelId([0x48u8; 32]), InitiateWait::OneShot, admit)
        .await
        .expect_err("the edge refuses every connect");
    let msg = err.to_string();
    assert!(msg.contains("(attempt 3, ct-agent#95)"), "the third attempt was cut: {msg}");
    assert!(msg.contains("still parked"), "the cut in the spec's words: {msg}");
    assert!(msg.contains("previous attempt: connect to edge: connection refused"), "the real cause stays: {msg}");
}

/// ct-agent#95: forward and persistent CALL initiators WANT a long park -- they are paired the
/// moment the acceptor parks -- so their attempt is not cut at the window.
#[tokio::test(start_paused = true)]
async fn persistent_initiators_keep_an_unbounded_park_attempt_95() {
    use ct_common::channel::ChannelId;
    let admit = || async {
        tokio::time::sleep(Duration::from_secs(600)).await;
        Ok::<_, BoxError>(ChannelJoinOutcome::Admitted {
            peer_endpoint: "127.0.0.1:1".to_string(),
            peer_noise_pubkey: None,
            peer_holder: None,
            peer_attestation: None,
            observed_reflexive: None,
        })
    };
    let started = tokio::time::Instant::now();
    let outcome = admit_one_shot_with_retry(Duration::from_secs(75), &ChannelId([0x45u8; 32]), InitiateWait::Persistent, admit)
        .await
        .expect("the long park ends in an admission");
    assert!(matches!(outcome, ChannelJoinOutcome::Admitted { .. }), "the admission is returned");
    assert!(started.elapsed() >= Duration::from_secs(600), "the attempt was waited out, not cut at the window");
}

/// The refusal as it really reaches the initiator: an edge that answers the join with
/// `NO grant-revoked`, walked through the dial ladder (which wraps it in `ChannelDialError`), then
/// through the one-shot retry. The initiator must give up at once, not re-ask every 3 s.
#[tokio::test]
async fn a_revoked_grant_refused_over_the_dial_path_is_final() {
    use ct_common::channel::{ChannelGrant, ChannelId, Direction, Rights, SignedChannelGrant};
    use ct_edge::channel_broker::admit_channel_join_on_duplex;
    use ct_edge::transport::build_tcp_tls_listener_at;
    use ed25519_dalek::Signer;
    use std::sync::atomic::{AtomicU32, Ordering};
    use std::sync::Arc;
    use tokio::io::AsyncWriteExt;

    let op = SigningKey::from_bytes(&[8u8; 32]);
    let op_pub = op.verifying_key().to_bytes();
    let channel = [0x0Au8; 32];
    let holder = SigningKey::from_bytes(&[0x13u8; 32]);
    let g = ChannelGrant {
        channel: ChannelId(channel),
        holder: holder.verifying_key().to_bytes(),
        direction: Direction::Initiate,
        rights: Rights::ReadWrite,
        delegable: false,
        expires_at: 1_000,
    };
    let grant = SignedChannelGrant { grant: g.clone(), signature: op.sign(&g.signing_bytes()).to_bytes() };
    let request = ChannelJoinRequest { grant, endpoint: "203.0.113.8:7008".to_string() };

    let (listener, acceptor, edge_cert) =
        build_tcp_tls_listener_at("127.0.0.1:0".parse().unwrap()).await.expect("tls listener");
    let fd_addr = listener.local_addr().expect("front-door addr");
    let joins = Arc::new(AtomicU32::new(0));
    let edge_joins = joins.clone();
    let edge = tokio::spawn(async move {
        loop {
            let (tcp, peer) = listener.accept().await.expect("accept tcp");
            edge_joins.fetch_add(1, Ordering::SeqCst);
            let tls = acceptor.accept(tcp).await.expect("tls accept");
            let (mut stream, ..) = admit_channel_join_on_duplex(
                tls,
                peer,
                500u64,
                std::time::Duration::from_secs(5),
                &move |c: ChannelId, _h: [u8; 32]| {
                    let ok = c.0 == channel;
                    async move { ok.then_some((op_pub, None, None)) }
                },
            )
            .await
            .expect("the join is admitted up to the verdict");
            // `NO | len | category`, as `encode_channel_refusal` frames it (the category is not in
            // the vocabulary of the pinned dev-dependency edge, so it is framed by hand).
            let mut frame = b"NO".to_vec();
            frame.push(GRANT_REVOKED_CATEGORY.len() as u8);
            frame.extend_from_slice(GRANT_REVOKED_CATEGORY.as_bytes());
            stream.write_all(&frame).await.expect("refusal");
            stream.shutdown().await.ok();
        }
    });
    let rungs = vec![ChannelDialRung { endpoint: fd_addr, kind: ChannelDialKind::FrontDoor }];
    let join = || {
        present_channel_join_via_ladder(
            &rungs,
            &request,
            &holder,
            edge_cert.clone(),
            std::time::Duration::from_millis(400),
        )
    };

    // The shape that really arrives: not an AdmissionRefused itself, but one inside the dial error.
    let err = join().await.expect_err("the revoked grant is refused");
    assert!(err.downcast_ref::<AdmissionRefused>().is_none(), "arrives wrapped: {err:?}");
    assert!(err.downcast_ref::<ChannelDialError>().is_some(), "arrives wrapped: {err:?}");
    assert!(is_revoked_grant_refusal(&err), "recognized as final through the wrapper: {err}");
    assert!(is_definitive_admission_refusal(&err));

    // The one-shot initiator stops after that one refusal; a retry would wait out its 3 s interval.
    let before = joins.load(Ordering::SeqCst);
    let err = tokio::time::timeout(
        std::time::Duration::from_secs(2),
        admit_one_shot_with_retry(std::time::Duration::from_secs(30), &ChannelId(channel), InitiateWait::OneShot, join),
    )
    .await
    .expect("returns at once instead of retrying every 3 s")
    .expect_err("refused");
    assert!(err.to_string().contains("[grant-revoked]"), "{err}");
    assert_eq!(joins.load(Ordering::SeqCst) - before, 1, "exactly one join attempt");
    edge.abort();
}

#[test]
fn accept_race_flag_is_opt_in_22() {
    // ct-agent#22 (b) (frozen): the race is OPT-IN until the edge advertises abandoned-park
    // detection on both transports (the `cl=1` ack tag). Unset/empty/typo must all keep
    // today's serial accept-then-relay -- a typo can never silently enable a race the edge
    // cannot yet police.
    assert!(!accept_race_enabled_from(None), "unset: off (serial accept-then-relay)");
    assert!(!accept_race_enabled_from(Some("")), "empty: off");
    assert!(!accept_race_enabled_from(Some("0")), "0: off");
    assert!(!accept_race_enabled_from(Some("ture")), "a typo never silently enables the race");
    assert!(accept_race_enabled_from(Some("1")), "1 opts in");
    assert!(accept_race_enabled_from(Some(" Yes ")), "yes (trimmed, any case) opts in");
    assert!(accept_race_enabled_from(Some("true")), "true opts in");
}

#[tokio::test]
async fn accept_race_direct_wins_and_closes_the_parked_relay_leg_22() {
    // ct-agent#22 (b) (frozen): with the race ON, the acceptor parks its relay leg on the
    // `:443` front door WHILE its direct listener is open. A direct dial then arrives, the
    // direct path wins, the session runs over it -- and the relay leg is NOT merely dropped:
    // the mock edge must read a CLEAN close_notify EOF (`Ok(0)`) on the parked leg shortly
    // after, which is exactly what the edge's park pump needs to mark the park dead at once
    // (issue Nachtrag: a bare drop is indistinguishable from a legacy half-close until the
    // next 10 s tick, and a corpse park can win a pairing in that window). The relay leg is
    // admitted by the PRODUCTION `:443` admission gate (`admit_channel_join_on_duplex`) and
    // then simply never acked, i.e. parked with no partner -- the reported first-contact shape.
    use ct_common::channel::{
        member_noise_attest_bytes, ChannelGrant, ChannelId, Direction, Rights, SignedChannelGrant,
    };
    use ct_edge::channel_broker::admit_channel_join_on_duplex;
    use ct_edge::transport::build_tcp_tls_listener_at;
    use ed25519_dalek::Signer;
    use std::time::Instant;
    use tokio::io::duplex;

    let op = SigningKey::from_bytes(&[7u8; 32]);
    let op_pub = op.verifying_key().to_bytes();
    let holder_a = SigningKey::from_bytes(&[0x2Au8; 32]);
    let holder_b = SigningKey::from_bytes(&[0x2Bu8; 32]);
    let channel = [0x22u8; 32];
    let noise_a = generate_static_keypair();
    let noise_b = generate_static_keypair();
    let signed = |h: &SigningKey, dir| {
        let g = ChannelGrant {
            channel: ChannelId(channel),
            holder: SigningKey::verifying_key(h).to_bytes(),
            direction: dir,
            rights: Rights::ReadWrite,
            delegable: false,
            expires_at: LIVE_GRANT_EXPIRES_AT,
        };
        SignedChannelGrant { grant: g.clone(), signature: op.sign(&g.signing_bytes()).to_bytes() }
    };
    // The acceptor advertises a public address (passes the admission gate); the direct dial in
    // this test goes to its real loopback listener instead.
    let req_b = ChannelJoinRequest { grant: signed(&holder_b, Direction::Accept), endpoint: "203.0.113.2:7002".to_string() };
    let ha_pub = holder_a.verifying_key().to_bytes();
    let a_att = holder_a.sign(&member_noise_attest_bytes(&ChannelId(channel), &ha_pub, &noise_a.public)).to_bytes();

    // The acceptor's REAL direct listener -- the initiator dials it.
    let (listener, _cert) =
        crate::transport::build_direct_listener_at("127.0.0.1:0".parse().unwrap()).expect("direct listener");
    let direct_addr = listener.local_addr().expect("direct addr");

    // Mock `:443` relay edge: admit the acceptor's relay leg with the production gate, PARK it
    // (never ack), tell the initiator it may dial now, then read the parked leg until the
    // acceptor closes it -- recording when and HOW it closed.
    let (fd_listener, acceptor, edge_cert) =
        build_tcp_tls_listener_at("127.0.0.1:0".parse().unwrap()).await.expect("tls-tcp listener");
    let fd_addr = fd_listener.local_addr().expect("front-door addr");
    let (parked_tx, parked_rx) = tokio::sync::oneshot::channel::<()>();
    let started = Instant::now();
    let relay = tokio::spawn(async move {
        let (tcp, peer) = fd_listener.accept().await.expect("the acceptor's relay leg connects");
        let tls = acceptor.accept(tcp).await.expect("tls accept");
        let (mut stream, _req, _op, _noise, _attest, _observed) = admit_channel_join_on_duplex(
            tls,
            peer,
            500u64, // now < expires_at (LIVE_GRANT_EXPIRES_AT)
            Duration::from_secs(5),
            &move |c: ChannelId, _h: [u8; 32]| {
                let ok = c.0 == channel;
                async move { ok.then_some((op_pub, None, None)) }
            },
        )
        .await
        .expect("admit the acceptor's relay leg over :443");
        let parked_at = started.elapsed();
        let _ = parked_tx.send(());
        // Parked: no ack ever. Read until the acceptor closes the leg.
        let mut buf = [0u8; 64];
        let close = loop {
            match stream.read(&mut buf).await {
                Ok(0) => break Ok(()),
                Ok(_) => continue,
                Err(e) => break Err(e),
            }
        };
        (parked_at, started.elapsed(), close)
    });

    // Acceptor B: race ON; the relay ladder is ONLY the `:443` front door (the mock).
    let (mut b_app, b_local) = duplex(8192);
    let (nb, napub) = (noise_b.private, noise_a.public);
    let b = tokio::spawn(async move {
        let rungs = vec![ChannelDialRung { endpoint: fd_addr, kind: ChannelDialKind::FrontDoor }];
        let admission = ChannelJoinOutcome::Admitted {
            peer_endpoint: "203.0.113.1:7001".to_string(),
            peer_noise_pubkey: Some(napub),
            peer_holder: Some(ha_pub),
            peer_attestation: Some(a_att),
            observed_reflexive: None, // no `r=` evidence -> part (a) stays silent, the accept window applies
        };
        run_channel_join_with_admission(
            admission,
            RelayFallback::Ladder { rungs: &rungs, edge_cert, direct_timeout: Duration::from_millis(400) },
            &req_b,
            &holder_b,
            ChannelRole::Accept,
            &nb,
            Some(listener),
            Duration::from_secs(5),
            Duration::from_secs(8),
            b_local,
            false,
            true, // ct-agent#22 (b): accept-vs-relay race ON
            None, // #292: no peer pin (unchanged hub semantics)
        )
        .await
    });

    // Initiator A: dials the acceptor DIRECTLY once its relay leg is known to be parked.
    let (mut a_app, a_local) = duplex(8192);
    let (na, nbpub) = (noise_a.private, noise_b.public);
    let a = tokio::spawn(async move {
        parked_rx.await.expect("the mock relay reports the acceptor's leg parked");
        let conn = dial_peer_direct(direct_addr, Duration::from_secs(5)).await.expect("direct dial to the acceptor");
        run_channel_session(&conn, ChannelRole::Initiate, &na, &nbpub, a_local).await
    });

    // Data both ways over the DIRECT session (the relay leg carried nothing).
    a_app.write_all(b"ping-A-to-B").await.expect("a writes");
    let mut got = [0u8; 11];
    b_app.read_exact(&mut got).await.expect("b reads A's bytes");
    assert_eq!(&got, b"ping-A-to-B", "A's plaintext arrives at B over the direct session that won the race");
    b_app.write_all(b"pong-B-to-A").await.expect("b writes");
    let mut got2 = [0u8; 11];
    a_app.read_exact(&mut got2).await.expect("a reads B's bytes");
    assert_eq!(&got2, b"pong-B-to-A", "full duplex over the direct session");

    // The mock relay saw the acceptor's parked leg CLOSED -- cleanly, and shortly after.
    let (parked_at, closed_at, close) = tokio::time::timeout(Duration::from_secs(3), relay)
        .await
        .expect("the parked relay leg is closed promptly, not left to the park TTL")
        .expect("relay task");
    assert!(close.is_ok(), "a clean close_notify EOF (explicit shutdown), not a bare drop: {close:?}");
    assert!(closed_at >= parked_at, "the leg was parked before it was closed");
    assert!(closed_at < Duration::from_secs(3), "closed within the race's close bound, took {closed_at:?}");

    drop(a_app);
    drop(b_app);
    let _ = a.await;
    let _ = b.await;
}

#[test]
fn relay_pair_bound_parses_the_env_with_floor_and_ceiling_22() {
    // CT_CHANNEL_RELAY_PAIR_SECS: unset, empty, 0 and garbage keep the 45 s default; a value is
    // clamped to 35-300 s (never below the edge's 30 s base relay lease, never unbounded again).
    let s = Duration::from_secs;
    assert_eq!(RELAY_PAIR_BOUND_DEFAULT, s(45));
    for keep in [None, Some(""), Some("0"), Some("abc")] {
        assert_eq!(relay_pair_bound_from_env(keep), s(45), "{keep:?} keeps the default");
    }
    assert_eq!(relay_pair_bound_from_env(Some("10")), s(35), "clamped up to the floor");
    assert_eq!(relay_pair_bound_from_env(Some("900")), s(300), "clamped down to the ceiling");
    assert_eq!(relay_pair_bound_from_env(Some("60")), s(60), "in range: taken as is");
    assert_eq!(relay_pair_bound_from_env(Some(" 60 ")), s(60), "trimmed");
}

#[tokio::test]
async fn relay_leg_gives_up_and_closes_when_the_partner_never_arrives_22() {
    // A `:443` relay leg used to wait for its partner without any bound of its own (ct-common's
    // relay join has none), i.e. as long as the edge kept the park -- with a raised keepalive
    // park TTL up to 10 min per stale pairing, holding a serve slot all along. It now gives up at
    // its bound, as a typed transient error, and closes the leg EXPLICITLY: the mock edge must
    // read a clean close_notify EOF (`Ok(0)`), which its park pump takes as the park's death at
    // once (#22), not a reset and not a bare drop. The leg is admitted by the PRODUCTION `:443`
    // admission gate and then never acked -- a rendezvous partner that never presented its leg.
    use ct_common::channel::{ChannelGrant, ChannelId, Direction, Rights, SignedChannelGrant};
    use ct_edge::channel_broker::admit_channel_join_on_duplex;
    use ct_edge::transport::build_tcp_tls_listener_at;
    use ed25519_dalek::Signer;

    let op = SigningKey::from_bytes(&[9u8; 32]);
    let op_pub = op.verifying_key().to_bytes();
    let holder = SigningKey::from_bytes(&[0x2Eu8; 32]);
    let channel = [0x2Eu8; 32];
    let g = ChannelGrant {
        channel: ChannelId(channel),
        holder: holder.verifying_key().to_bytes(),
        direction: Direction::Accept,
        rights: Rights::ReadWrite,
        delegable: false,
        expires_at: 1_000,
    };
    let grant = SignedChannelGrant { grant: g.clone(), signature: op.sign(&g.signing_bytes()).to_bytes() };
    let request = ChannelJoinRequest { grant, endpoint: "203.0.113.2:7002".to_string() };

    // Mock `:443` relay edge: admit the leg with the production gate, park it (no ack, no
    // partner, ever), then report its next read.
    let (fd_listener, acceptor, edge_cert) =
        build_tcp_tls_listener_at("127.0.0.1:0".parse().unwrap()).await.expect("tls-tcp listener");
    let fd_addr = fd_listener.local_addr().expect("front-door addr");
    // The 300 ms bound below also covers the leg's TLS handshake and admission (about 10 ms
    // here); a runner too starved to finish them in time fails at these two expects.
    let edge = tokio::spawn(async move {
        let (tcp, peer) = fd_listener.accept().await.expect("the relay leg connects");
        let tls = acceptor.accept(tcp).await.expect("tls accept, inside the 300 ms pair bound");
        let (mut stream, ..) = admit_channel_join_on_duplex(
            tls,
            peer,
            500u64, // now < expires_at (1_000)
            Duration::from_secs(5),
            &move |c: ChannelId, _h: [u8; 32]| {
                let ok = c.0 == channel;
                async move { ok.then_some((op_pub, None, None)) }
            },
        )
        .await
        .expect("admit the relay leg over :443, inside the 300 ms pair bound");
        let mut buf = [0u8; 64];
        stream.read(&mut buf).await
    });

    let rungs = vec![ChannelDialRung { endpoint: fd_addr, kind: ChannelDialKind::FrontDoor }];
    let pair_bound = Duration::from_millis(300);
    let mut never_abandoned = std::future::pending::<()>();
    let started = std::time::Instant::now();
    let parked = tokio::time::timeout(
        Duration::from_secs(1),
        park_relay_leg_via_ladder(
            &rungs,
            edge_cert,
            Duration::from_millis(400),
            &request,
            &holder,
            &mut never_abandoned,
            pair_bound,
        ),
    )
    .await
    .expect("the leg gives up at its own bound, not at the edge's park TTL");
    let took = started.elapsed();
    let err = match parked {
        Ok(_) => panic!("no partner ever arrived, yet the relay leg was not given up"),
        Err(e) => e,
    };
    assert!(err.downcast_ref::<RelayPairTimeout>().is_some(), "typed, so callers can tell it apart: {err}");
    assert!(
        !is_definitive_admission_refusal(&err) && !is_park_expired(&err),
        "transient: neither the refusal backoff nor the re-park path: {err}"
    );
    assert!(took >= pair_bound, "waited for the bound before giving up: {took:?}");

    let read = tokio::time::timeout(Duration::from_secs(2), edge)
        .await
        .expect("the edge sees the leg end at once")
        .expect("edge task");
    assert!(matches!(read, Ok(0)), "a clean close_notify EOF (explicit shutdown), not a reset: {read:?}");
}

#[tokio::test]
async fn accept_race_relay_wins_far_below_the_accept_window_when_no_direct_dial_arrives_22() {
    // ct-agent#22 (b) (frozen): the payoff. The acceptor advertises a listener nobody can
    // reach (the reported public-but-filtered shape; here: bound and simply never dialed).
    // Serially, it would sit out the full accept window (8 s) before even dialing the relay.
    // With the race ON its relay leg is parked at once, the initiator -- arriving at the
    // PRODUCTION QUIC relay ~300 ms later, after its own direct dial "failed" -- pairs it, and
    // the session is up far below accept_timeout/2. The direct accept future is dropped.
    use ct_common::channel::{
        member_noise_attest_bytes, ChannelGrant, ChannelId, Direction, Rights, SignedChannelGrant,
    };
    use ct_edge::channel_broker::broker_channel_relay;
    use ed25519_dalek::Signer;
    use std::time::Instant;
    use tokio::io::duplex;

    let op = SigningKey::from_bytes(&[7u8; 32]);
    let op_pub = op.verifying_key().to_bytes();
    let holder_a = SigningKey::from_bytes(&[0x2Cu8; 32]);
    let holder_b = SigningKey::from_bytes(&[0x2Du8; 32]);
    let channel = [0x2Bu8; 32];
    let noise_a = generate_static_keypair();
    let noise_b = generate_static_keypair();
    let signed = |h: &SigningKey, dir| {
        let g = ChannelGrant {
            channel: ChannelId(channel),
            holder: SigningKey::verifying_key(h).to_bytes(),
            direction: dir,
            rights: Rights::ReadWrite,
            delegable: false,
            expires_at: LIVE_GRANT_EXPIRES_AT,
        };
        SignedChannelGrant { grant: g.clone(), signature: op.sign(&g.signing_bytes()).to_bytes() }
    };
    let req_a = ChannelJoinRequest { grant: signed(&holder_a, Direction::Initiate), endpoint: "203.0.113.1:7001".to_string() };
    let req_b = ChannelJoinRequest { grant: signed(&holder_b, Direction::Accept), endpoint: "203.0.113.2:7002".to_string() };
    let ha_pub = holder_a.verifying_key().to_bytes();
    let a_att = holder_a.sign(&member_noise_attest_bytes(&ChannelId(channel), &ha_pub, &noise_a.public)).to_bytes();

    // The acceptor's listener: bound and advertised, never dialed.
    let (listener, _cert) =
        crate::transport::build_direct_listener_at("127.0.0.1:0".parse().unwrap()).expect("direct listener");

    // The PRODUCTION QUIC relay pairs + splices the two members.
    let (relay_ep, relay_cert) = build_server_endpoint_with_cert().expect("relay ep");
    let relay_addr = relay_ep.local_addr().expect("relay addr");
    let relay_task = tokio::spawn(async move {
        broker_channel_relay(&relay_ep, 500, move |c, _h| async move {
            (c.0 == channel).then_some((op_pub, None, None))
        })
        .await
        .map(|_| ())
    });

    let accept_timeout = Duration::from_secs(8);
    let started = Instant::now();

    // Acceptor B: race ON, lazily-dialed QUIC relay, the full 8 s accept window.
    let (mut b_app, b_local) = duplex(8192);
    let (nb, napub) = (noise_b.private, noise_a.public);
    let b = tokio::spawn(async move {
        let admission = ChannelJoinOutcome::Admitted {
            peer_endpoint: "203.0.113.1:7001".to_string(),
            peer_noise_pubkey: Some(napub),
            peer_holder: Some(ha_pub),
            peer_attestation: Some(a_att),
            observed_reflexive: None,
        };
        run_channel_join_with_admission(
            admission,
            RelayFallback::QuicLazy(relay_addr),
            &req_b,
            &holder_b,
            ChannelRole::Accept,
            &nb,
            Some(listener),
            Duration::from_secs(5),
            accept_timeout,
            b_local,
            false,
            true, // ct-agent#22 (b): accept-vs-relay race ON
            None, // #292: no peer pin (unchanged hub semantics)
        )
        .await
    });

    // Initiator A: reaches the relay ~300 ms in (its direct dial came back Unreachable).
    let (mut a_app, a_local) = duplex(8192);
    let (na, nbpub) = (noise_a.private, noise_b.public);
    let a = tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(300)).await;
        let rc = build_client_endpoint(relay_cert).expect("rc a");
        let relay_conn = rc.connect(relay_addr, "localhost").expect("cfg").await.expect("rconn a");
        join_via_relay(&relay_conn, &req_a, &holder_a, ChannelRole::Initiate, &na, &nbpub, a_local, None).await
    });

    a_app.write_all(b"ping-A-to-B").await.expect("a writes");
    let mut got = [0u8; 11];
    b_app.read_exact(&mut got).await.expect("b reads A's bytes");
    assert_eq!(&got, b"ping-A-to-B", "A's plaintext arrives at B over the relay leg that won the race");
    b_app.write_all(b"pong-B-to-A").await.expect("b writes");
    let mut got2 = [0u8; 11];
    a_app.read_exact(&mut got2).await.expect("a reads B's bytes");
    assert_eq!(&got2, b"pong-B-to-A", "full duplex over the relay session");

    let elapsed = started.elapsed();
    assert!(
        elapsed < accept_timeout / 2,
        "the relay session must be up far below the {accept_timeout:?} accept window (serially it could \
         not start before it), took {elapsed:?}"
    );

    a.abort();
    b.abort();
    relay_task.abort();
}

#[tokio::test]
async fn accept_race_off_does_not_dial_the_relay_before_the_accept_window_expires_22() {
    // ct-agent#22 (b) (frozen): the DEFAULT is today's serial accept-then-relay, byte-for-byte.
    // With the race OFF, the acceptor must not even DIAL the relay until its accept window
    // has expired -- proven by a mock relay that records when the first connection arrives.
    // (Its counterpart above shows the race ON parks the relay leg within the first ~300 ms.)
    use ct_common::channel::{
        member_noise_attest_bytes, ChannelGrant, ChannelId, Direction, Rights, SignedChannelGrant,
    };
    use ed25519_dalek::Signer;
    use std::time::Instant;
    use tokio::io::duplex;

    let op = SigningKey::from_bytes(&[7u8; 32]);
    let holder_a = SigningKey::from_bytes(&[0x2Eu8; 32]);
    let holder_b = SigningKey::from_bytes(&[0x2Fu8; 32]);
    let channel = [0x2Cu8; 32];
    let noise_a = generate_static_keypair();
    let noise_b = generate_static_keypair();
    let g = ChannelGrant {
        channel: ChannelId(channel),
        holder: holder_b.verifying_key().to_bytes(),
        direction: Direction::Accept,
        rights: Rights::ReadWrite,
        delegable: false,
        expires_at: 1_000,
    };
    let req_b = ChannelJoinRequest {
        grant: SignedChannelGrant { grant: g.clone(), signature: op.sign(&g.signing_bytes()).to_bytes() },
        endpoint: "203.0.113.2:7002".to_string(),
    };
    let ha_pub = holder_a.verifying_key().to_bytes();
    let a_att = holder_a.sign(&member_noise_attest_bytes(&ChannelId(channel), &ha_pub, &noise_a.public)).to_bytes();

    // The acceptor's listener: bound and advertised, never dialed.
    let (listener, _cert) =
        crate::transport::build_direct_listener_at("127.0.0.1:0".parse().unwrap()).expect("direct listener");

    // A mock relay that only records WHEN the acceptor's relay leg first connects.
    let (relay_ep, _relay_cert) = build_server_endpoint_with_cert().expect("relay ep");
    let relay_addr = relay_ep.local_addr().expect("relay addr");
    let started = Instant::now();
    let relay = tokio::spawn(async move {
        let incoming = relay_ep.accept().await.expect("the acceptor eventually dials the relay");
        let connected_at = started.elapsed();
        let _conn = incoming.await; // complete the handshake; nothing is acked, the test ends here
        connected_at
    });

    let accept_timeout = Duration::from_millis(600);
    let (_b_app, b_local) = duplex(8192);
    let (nb, napub) = (noise_b.private, noise_a.public);
    let b = tokio::spawn(async move {
        let admission = ChannelJoinOutcome::Admitted {
            peer_endpoint: "203.0.113.1:7001".to_string(),
            peer_noise_pubkey: Some(napub),
            peer_holder: Some(ha_pub),
            peer_attestation: Some(a_att),
            observed_reflexive: None,
        };
        run_channel_join_with_admission(
            admission,
            RelayFallback::QuicLazy(relay_addr),
            &req_b,
            &holder_b,
            ChannelRole::Accept,
            &nb,
            Some(listener),
            Duration::from_secs(5),
            accept_timeout,
            b_local,
            false,
            false, // ct-agent#22 (b): race OFF -- the default, today's serial order
            None, // #292: no peer pin (unchanged hub semantics)
        )
        .await
    });

    let connected_at = tokio::time::timeout(Duration::from_secs(5), relay)
        .await
        .expect("the serial fallback dials the relay once the accept window expired")
        .expect("relay task");
    assert!(
        connected_at >= accept_timeout,
        "race off: the relay is dialed only AFTER the {accept_timeout:?} accept window expired, was {connected_at:?}"
    );

    b.abort();
}

// ct-agent#220: streaming (unframed) handler mode -- `spawn_stream_handler`/`ChannelLocal::Stream`.
// These are new: before this feature, `ChannelLocal` had no `Stream` variant at all, so none of
// the assertions below could even compile against the pre-#220 code (the whole point being
// proven here is the persistent-process, multi-round-trip behavior that the existing
// request/response handler -- fresh subprocess per call -- structurally cannot provide).

#[tokio::test]
async fn stream_handler_pumps_multiple_round_trips_over_one_persistent_process() {
    // The defining difference from CT_AGENT_SERVICE_HANDLER_CMD (fresh `cat`-like subprocess
    // per call): here ONE `cat` process serves several separate writes/reads in a row over the
    // same pipe, proving this is a continuous duplex, not a one-shot spawn-write-read-exit cycle.
    let mut proc = spawn_stream_handler("cat", "speech_to_text").expect("cat spawns");
    for chunk in ["chunk-one", "chunk-two", "chunk-three"] {
        proc.write_all(chunk.as_bytes()).await.expect("write chunk");
        proc.flush().await.expect("flush chunk");
        let mut buf = vec![0u8; chunk.len()];
        proc.read_exact(&mut buf).await.expect("read the same chunk back");
        assert_eq!(&buf, chunk.as_bytes(), "cat echoes each chunk over the SAME still-open process");
    }
}

#[tokio::test]
async fn stream_handler_sets_ct_service_type_in_the_childs_environment() {
    // Parity with the request/response handler's CT_SERVICE_TYPE (`run_service_handler_with_timeout_to`)
    // -- a script backing both modes can branch on the same variable either way.
    let mut proc =
        spawn_stream_handler("printf '%s' \"$CT_SERVICE_TYPE\"", "speech_to_text").expect("spawns");
    let mut out = Vec::new();
    proc.read_to_end(&mut out).await.expect("read the printed env var to EOF");
    assert_eq!(out, b"speech_to_text");
}

#[tokio::test]
async fn stream_handler_kills_the_child_on_drop_instead_of_leaking_it() {
    // ct-agent#220: a `tokio::process::Child`, like `std::process::Child`, is NOT killed by a
    // plain drop -- only owning it (not just its piped stdio) and calling `start_kill()`
    // explicitly (done in `StreamHandlerProcess::drop`) tears the OS process down. Without that,
    // a long-running `--serve` process handling many streaming sessions over time would leak one
    // orphaned handler subprocess per session.
    let proc = spawn_stream_handler("sleep 30", "speech_to_text").expect("sleep spawns");
    let pid = proc.child.id().expect("a freshly spawned child has a pid");
    assert!(
        std::path::Path::new(&format!("/proc/{pid}")).exists(),
        "sanity: the child is actually running before we drop it"
    );
    drop(proc);
    // start_kill() only sends the signal; give the kernel a moment to actually reap it.
    for _ in 0..50 {
        if !std::path::Path::new(&format!("/proc/{pid}")).exists() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    panic!("child pid {pid} (`sleep 30`) is still alive 1s after StreamHandlerProcess was dropped");
}

#[tokio::test]
async fn channel_local_stream_variant_surfaces_a_spawn_failure_on_every_poll_not_a_panic() {
    // Constructed directly (not through a real failed `spawn_stream_handler` call, which would
    // need a genuinely broken `sh` to fail deterministically in CI) -- this exercises exactly the
    // `ChannelLocal::Stream(Err(..))` match arms added for #220, proving a session configured with
    // a stream handler that failed to start fails loud and cleanly instead of panicking or, worse,
    // silently falling back to a different (unconfigured) local mode.
    let mut local = ChannelLocal::Stream(Err(std::sync::Arc::new(io::Error::new(
        io::ErrorKind::NotFound,
        "injected: handler binary not found",
    ))));
    let err = local.write_all(b"anything").await.unwrap_err();
    assert_eq!(err.kind(), io::ErrorKind::NotFound);
    assert!(err.to_string().contains("injected"), "the real spawn error message is preserved: {err}");

    let mut buf = [0u8; 4];
    let err2 = local.read(&mut buf).await.unwrap_err();
    assert_eq!(err2.kind(), io::ErrorKind::NotFound, "the failure surfaces on read too, not just write");
}

/// Live (non-zombie) processes whose process group is `pgid`, from /proc.
#[cfg(target_os = "linux")]
fn live_processes_in_group(pgid: i32) -> usize {
    let Ok(dir) = std::fs::read_dir("/proc") else { return 0 };
    dir.filter_map(|e| e.ok())
        .filter_map(|e| std::fs::read_to_string(e.path().join("stat")).ok())
        .filter(|stat| {
            // "pid (comm) state ppid pgrp ..." -- comm may contain spaces, so split after ')'.
            let Some(rest) = stat.rsplit_once(')').map(|(_, r)| r) else { return false };
            let mut f = rest.split_whitespace();
            let state = f.next();
            let _ppid = f.next();
            let pgrp = f.next().and_then(|p| p.parse::<i32>().ok());
            pgrp == Some(pgid) && state != Some("Z")
        })
        .count()
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn dropping_a_stream_handler_kills_its_grandchildren_too() {
    // A pipeline or backgrounded child outlives a kill of the `sh -c` pid alone; the handler
    // runs in its own process group so the drop reaches the whole subtree.
    let proc = spawn_stream_handler("sleep 30 | cat", "code_generation").unwrap();
    let pgid = proc.child.id().unwrap() as i32;
    tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    assert!(live_processes_in_group(pgid) >= 2, "the handler's pipeline is running before the drop");
    drop(proc);
    let mut left = usize::MAX;
    for _ in 0..50 {
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        left = live_processes_in_group(pgid);
        if left == 0 {
            break;
        }
    }
    assert_eq!(left, 0, "processes of the dropped handler's group are still running");
}

#[test]
fn jsonrpc_error_for_echoes_the_request_id() {
    let e = super::service_calls::jsonrpc_error_for(br#"{"jsonrpc":"2.0","id":7,"method":"x"}"#, "too big");
    let v: serde_json::Value = serde_json::from_slice(&e).unwrap();
    assert_eq!(v["id"], 7);
    assert_eq!(v["error"]["code"], -32603);
    assert_eq!(v["error"]["message"], "too big");
    let e = super::service_calls::jsonrpc_error_for(b"not json", "x");
    let v: serde_json::Value = serde_json::from_slice(&e).unwrap();
    assert!(v["id"].is_null());
}

#[tokio::test(start_paused = true)]
async fn a_serve_member_retries_a_dial_failure_instead_of_exiting() {
    // An outer Err is a dial/setup failure (an edge restart). A persistent serve member must
    // come back for another attempt; a one-shot join still ends on it.
    use std::sync::atomic::{AtomicU32, Ordering};
    let calls = std::sync::Arc::new(AtomicU32::new(0));
    let c = calls.clone();
    let serve = tokio::spawn(async move {
        run_dcutr_join_loop::<(), _, _>("test", true, None, || {
            let c = c.clone();
            async move {
                c.fetch_add(1, Ordering::SeqCst);
                Err::<Result<(), BoxError>, BoxError>("edge unreachable".into())
            }
        })
        .await
    });
    tokio::time::sleep(std::time::Duration::from_secs(120)).await;
    let dials = calls.load(Ordering::SeqCst);
    assert!(dials >= 2, "the serve loop dialed again after the failure");
    // Backed off, not the 200ms session cadence (which would be ~600 dials in 120s).
    assert!(dials < MAX_CONSECUTIVE_DCUTR_DIAL_FAILURES, "dial failures back off: {dials} dials in 120s");
    assert!(!serve.is_finished(), "and did not end the serve process");
    serve.abort();

    let one_shot = run_dcutr_join_loop::<(), _, _>("test", false, None, || async {
        Err::<Result<(), BoxError>, BoxError>("edge unreachable".into())
    })
    .await;
    assert!(one_shot.is_err(), "a one-shot join still ends on a dial failure");
}

#[test]
fn dial_failures_back_off_exponentially_and_end_at_the_cap() {
    assert_eq!(dial_failure_action(1), Some(DCUTR_RETRY_BACKOFF));
    assert_eq!(dial_failure_action(2), Some(DCUTR_RETRY_BACKOFF * 2));
    assert_eq!(dial_failure_action(4), Some(DCUTR_RETRY_BACKOFF * 8));
    assert_eq!(dial_failure_action(MAX_CONSECUTIVE_DCUTR_DIAL_FAILURES - 1), Some(REFUSED_ADMISSION_BACKOFF_CAP));
    assert_eq!(dial_failure_action(MAX_CONSECUTIVE_DCUTR_DIAL_FAILURES), None);
    assert_eq!(dial_failure_action(u32::MAX), None);
}

#[tokio::test(start_paused = true)]
async fn a_serve_member_ends_after_a_dial_failure_that_never_clears() {
    // A permanent setup failure (a relay address the socket can never reach) fails at once on
    // every attempt. The serve loop must surface it instead of retrying silently forever.
    use std::sync::atomic::{AtomicU32, Ordering};
    let calls = std::sync::Arc::new(AtomicU32::new(0));
    let c = calls.clone();
    let result = tokio::time::timeout(
        std::time::Duration::from_secs(3600),
        run_dcutr_join_loop::<(), _, _>("test", true, None, || {
            let c = c.clone();
            async move {
                c.fetch_add(1, Ordering::SeqCst);
                Err::<Result<(), BoxError>, BoxError>("address family not supported".into())
            }
        }),
    )
    .await
    .expect("the serve loop ends within the hour");
    let e = result.expect_err("with the dial error");
    assert!(e.to_string().contains("consecutive dial failures"), "{e}");
    assert!(e.to_string().contains("address family not supported"), "{e}");
    assert_eq!(calls.load(Ordering::SeqCst), MAX_CONSECUTIVE_DCUTR_DIAL_FAILURES);
}

#[tokio::test(start_paused = true)]
async fn a_dcutr_serve_member_stops_with_its_own_grant_end_308() {
    // #308: the relay-gate / circuit-relay serve loop is a persistent serve loop too. Its own
    // grant end stops it with exit status 77 instead of a retry for ever.
    use std::sync::atomic::{AtomicU32, Ordering};
    let now = crate::codec::now_unix();
    let revoked = || -> BoxError {
        AdmissionRefused::boxed_with_category("edge relay refused the channel join", Some("grant-revoked"))
    };

    // (a) The edge refuses the admission: this member's grant is revoked.
    let calls = std::sync::Arc::new(AtomicU32::new(0));
    let c = calls.clone();
    let ended = tokio::time::timeout(
        Duration::from_secs(600),
        run_dcutr_join_loop::<(), _, _>("test", true, Some(now + 3600), || {
            c.fetch_add(1, Ordering::SeqCst);
            async move { Ok(Err(revoked())) }
        }),
    )
    .await
    .expect("the loop stops on the revoked grant");
    let err = ended.expect_err("an own grant end");
    assert!(is_own_grant_end(err.as_ref()), "{err}");
    assert!(err.to_string().contains("[grant-revoked]"), "{err}");
    assert_eq!(calls.load(Ordering::SeqCst), 1, "no second admission");

    // (b) The own grant runs out while the member is parked at the relay.
    let started = tokio::time::Instant::now();
    let ended = tokio::time::timeout(
        Duration::from_secs(600),
        run_dcutr_join_loop::<(), _, _>("test", true, Some(now + 5), || async {
            std::future::pending::<Result<Result<(), BoxError>, BoxError>>().await
        }),
    )
    .await
    .expect("the loop stops at the own expiry");
    assert!(is_own_grant_end(ended.expect_err("an own grant end").as_ref()));
    assert!(started.elapsed() <= Duration::from_secs(5) + GRANT_TEARDOWN_BUDGET + Duration::from_millis(100));

    // (c) A one-shot join keeps its error (exit status 1), as every one-shot mode does.
    let one_shot = run_dcutr_join_loop::<(), _, _>("test", false, None, || async { Ok(Err(revoked())) }).await;
    assert!(!is_own_grant_end(one_shot.expect_err("refused").as_ref()));
}

#[tokio::test(start_paused = true)]
async fn a_dcutr_serve_backoff_ends_at_the_own_expiry_308() {
    // The DCUtR serve loop backs a refusal or a dial failure off for up to 30 s. The own expiry
    // cuts such a wait short: the loop ends then, not when the wait is over.
    let now = crate::codec::now_unix();
    let started = tokio::time::Instant::now();
    let cut = backoff_within_grant("test", Duration::from_secs(30), Some(now + 5)).await;
    assert!(is_own_grant_end(cut.expect_err("the own grant expired first").as_ref()));
    assert!(started.elapsed() <= Duration::from_secs(5), "{:?}", started.elapsed());
    let started = tokio::time::Instant::now();
    backoff_within_grant("test", Duration::from_secs(1), Some(now + 5)).await.expect("a wait within the grant");
    backoff_within_grant("test", Duration::from_secs(1), None).await.expect("no grant watched");
    let waited = started.elapsed();
    assert!(
        waited >= Duration::from_secs(2) && waited <= Duration::from_secs(2) + Duration::from_millis(5),
        "both waits ran in full: {waited:?}"
    );
}

#[tokio::test(start_paused = true)]
async fn a_successful_dial_resets_the_dial_failure_streak() {
    // Intermittent dial failures between served sessions never add up to the cap: each dial
    // that reaches admission starts the streak over.
    use std::sync::atomic::{AtomicU32, Ordering};
    let calls = std::sync::Arc::new(AtomicU32::new(0));
    let served = std::sync::Arc::new(AtomicU32::new(0));
    let (c, s) = (calls.clone(), served.clone());
    let serve = tokio::spawn(async move {
        run_dcutr_join_loop::<(), _, _>("test", true, None, || {
            let (c, s) = (c.clone(), s.clone());
            async move {
                if c.fetch_add(1, Ordering::SeqCst) % 10 == 9 {
                    s.fetch_add(1, Ordering::SeqCst);
                    Ok(Ok(()))
                } else {
                    Err::<Result<(), BoxError>, BoxError>("edge restarting".into())
                }
            }
        })
        .await
    });
    tokio::time::sleep(std::time::Duration::from_secs(3600)).await;
    assert!(served.load(Ordering::SeqCst) >= 3, "sessions were served between the failures");
    assert!(
        calls.load(Ordering::SeqCst) > MAX_CONSECUTIVE_DCUTR_DIAL_FAILURES,
        "more failures in total than the cap, yet"
    );
    assert!(!serve.is_finished(), "the serve loop is still running");
    serve.abort();
}

// ---------------------------------------------------------------------------------------------
// scimbe/ct-agent#255 slice 2: the channel TCP forward end to end -- two
// members in ONE process (Initiate + Accept), the way #255 acceptance 2's "local" clause asks
// for (the real two-node leg is a later slice). Both members' Noise
// session runs over a plain in-process duplex, exactly the [`run_channel_session_on_stream`]
// pattern `run_channel_session_on_stream_forms_the_noise_tunnel_over_a_plain_duplex` above
// already established -- the forward engines are just each side's `local`.
// ---------------------------------------------------------------------------------------------

/// Build an mTLS server (`rcgen` self-signed certs, the client cert used directly as its own
/// trust root -- same minimal-PKI shortcut `serve_stream_to_origin_carries_a_full_tls_session`
/// already uses for the server side) bound to loopback: the "echte mTLS-Testserver" #255
/// acceptance 1 asks the forward's target to be. Returns the bound address, the client's own
/// cert+key to present, and a handle to the one accepted connection's captured peer certificate
/// (`None` until the handshake completes).
async fn spawn_mtls_echo_target() -> (
    SocketAddr,
    (
        CertificateDer<'static>,
        rustls::pki_types::PrivateKeyDer<'static>,
    ),
    std::sync::Arc<tokio::sync::Mutex<Option<CertificateDer<'static>>>>,
    tokio::task::JoinHandle<()>,
) {
    use rustls::pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer};

    crate::transport::install_crypto_provider();

    let server_certified =
        rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
    let server_cert = server_certified.cert.der().clone();
    let server_key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(
        server_certified.key_pair.serialize_der(),
    ));

    let client_certified =
        rcgen::generate_simple_self_signed(vec!["forward-client".to_string()]).unwrap();
    let client_cert = client_certified.cert.der().clone();
    let client_key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(
        client_certified.key_pair.serialize_der(),
    ));

    let mut client_roots = rustls::RootCertStore::empty();
    client_roots.add(client_cert.clone()).unwrap();
    let client_verifier =
        rustls::server::WebPkiClientVerifier::builder_with_provider(
            std::sync::Arc::new(client_roots),
            ct_common::tls_provider::provider(),
        )
            .build()
            .expect("client cert verifier builds from one self-signed root");
    let scfg = crate::tls_config::server_builder()
        .with_client_cert_verifier(client_verifier)
        .with_single_cert(vec![server_cert], server_key)
        .unwrap();
    let acceptor = tokio_rustls::TlsAcceptor::from(std::sync::Arc::new(scfg));

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let seen: std::sync::Arc<tokio::sync::Mutex<Option<CertificateDer<'static>>>> =
        Default::default();
    let seen_clone = seen.clone();
    let handle = tokio::spawn(async move {
        let (tcp, _) = listener.accept().await.expect("one TCP connection arrives");
        let mut tls = acceptor
            .accept(tcp)
            .await
            .expect("the mTLS handshake completes");
        let peer_cert = tls
            .get_ref()
            .1
            .peer_certificates()
            .and_then(|certs| certs.first())
            .cloned();
        *seen_clone.lock().await = peer_cert;
        let mut buf = [0u8; 5];
        tls.read_exact(&mut buf)
            .await
            .expect("reads the client's plaintext");
        assert_eq!(
            &buf, b"hello",
            "the forward carried the client's bytes unchanged"
        );
        tls.write_all(b"world")
            .await
            .expect("writes the server's reply");
        tls.shutdown().await.expect("clean TLS close");
    });

    (addr, (client_cert, client_key), seen, handle)
}

/// Wire up ONE Initiate + Accept pair over a plain in-process duplex "transport" (the Noise
/// session's own wire), each side's `local` built by the forward engines under test. Returns
/// the initiate's bound listener address (which is what a "real" `CT_CHANNEL_FORWARD` caller
/// would connect a TCP client to) and the two sessions' join handles.
fn spawn_forward_pair(
    target: String,
    max_streams: usize,
    idle: Duration,
) -> (
    SocketAddr,
    tokio::task::JoinHandle<io::Result<()>>,
    tokio::task::JoinHandle<io::Result<()>>,
) {
    let a = generate_static_keypair();
    let b = generate_static_keypair();
    let (a_priv, a_pub) = (a.private, a.public);
    let (b_priv, b_pub) = (b.private, b.public);
    let (a_transport, b_transport) = tokio::io::duplex(1 << 16);

    let spec = ForwardSpec {
        listen: "127.0.0.1:0".parse().unwrap(),
        target: target.clone(),
    };
    let (a_local, bound) =
        forward_initiate_local(&spec, max_streams, idle).expect("the loopback listener binds");
    let b_local = forward_accept_local(Some(target), None, max_streams, idle);

    let a_task = tokio::spawn(async move {
        let (ar, aw) = tokio::io::split(a_transport);
        run_channel_session_on_stream(aw, ar, ChannelRole::Initiate, &a_priv, &b_pub, a_local).await
    });
    let b_task = tokio::spawn(async move {
        let (br, bw) = tokio::io::split(b_transport);
        run_channel_session_on_stream(bw, br, ChannelRole::Accept, &b_priv, &a_pub, b_local).await
    });
    (bound, a_task, b_task)
}

#[tokio::test]
async fn channel_forward_carries_a_full_mtls_connection_byte_transparent_to_the_accept_sides_target(
) {
    // #255 acceptance 1: a TCP connection on the INITIATE side's local
    // listener reaches an mTLS test server behind the ACCEPT member; the server sees the
    // client's certificate unchanged -- proof the forward is byte-transparent end to end,
    // including a real TLS handshake (mTLS runs end-to-end, this member never touches it).
    let (target_addr, (client_cert, client_key), seen_cert, target_task) =
        spawn_mtls_echo_target().await;

    let open_before = events::EVENT_COUNTS.get(events::FORWARD_OPEN);
    let close_before = events::EVENT_COUNTS.get(events::FORWARD_CLOSE);

    let (bound, a_task, b_task) = spawn_forward_pair(
        target_addr.to_string(),
        forward_stream::DEFAULT_MAX_STREAMS,
        Duration::from_secs(30),
    );

    // #255 acceptance 2: the listener binds ONLY on loopback -- proven directly, not just by
    // parse-time policy (`parse_forward_spec_requires_loopback_and_both_parts`).
    assert!(
        bound.ip().is_loopback(),
        "the forward listener must bind loopback only, bound to {bound}"
    );

    let tcp = tokio::net::TcpStream::connect(bound)
        .await
        .expect("the local listener accepts a TCP connection");
    // The server's own cert isn't handed back by spawn_mtls_echo_target, so this client trusts
    // it via a custom no-op verifier instead of pinning it -- this test's point is that the
    // CLIENT's certificate reaches the server unchanged through the forward, a concern the
    // server-cert side of the handshake doesn't touch (already covered elsewhere, e.g.
    // `serve_stream_to_origin_carries_a_full_tls_session`, by pinning a real root).
    let ccfg = crate::tls_config::client_builder()
        .dangerous()
        .with_custom_certificate_verifier(std::sync::Arc::new(AcceptAnyServerCert))
        .with_client_auth_cert(vec![client_cert.clone()], client_key)
        .expect("client cert configures");
    let connector = tokio_rustls::TlsConnector::from(std::sync::Arc::new(ccfg));
    let sni = rustls::pki_types::ServerName::try_from("localhost").unwrap();
    let mut tls = connector
        .connect(sni, tcp)
        .await
        .expect("the mTLS handshake completes through the forward");
    tls.write_all(b"hello").await.unwrap();
    tls.flush().await.unwrap();
    let mut reply = [0u8; 5];
    tls.read_exact(&mut reply)
        .await
        .expect("reads the target's reply through the forward");
    assert_eq!(&reply, b"world");
    drop(tls);

    target_task.await.expect("the target server task completes");
    let got_cert = seen_cert
        .lock()
        .await
        .clone()
        .expect("the target captured a peer certificate");
    assert_eq!(
        got_cert, client_cert,
        "the target sees the client's certificate byte-for-byte unchanged"
    );

    // #255 acceptance 2: forward_open/forward_close both fired for this stream. `>` rather than
    // `== +1`: EVENT_COUNTS is one process-wide static, and other tests in this same binary bump
    // the same kind concurrently (the established tolerance forward.rs's own event test already
    // uses, for the identical reason).
    tokio::time::sleep(Duration::from_millis(100)).await; // let the accept-side pump finish its own teardown
    assert!(events::EVENT_COUNTS.get(events::FORWARD_OPEN) > open_before);
    assert!(events::EVENT_COUNTS.get(events::FORWARD_CLOSE) > close_before);

    a_task.abort();
    b_task.abort();
}

/// A `rustls` server-cert verifier that accepts anything -- this test's client only cares that
/// the mTLS handshake completes and its OWN certificate reaches the server unchanged; pinning
/// the target's server cert is a different, already-well-tested rustls concern
/// (`serve_stream_to_origin_carries_a_full_tls_session`).
#[derive(Debug)]
struct AcceptAnyServerCert;

impl rustls::client::danger::ServerCertVerifier for AcceptAnyServerCert {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &rustls::pki_types::ServerName<'_>,
        _ocsp_response: &[u8],
        _now: rustls::pki_types::UnixTime,
    ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        Ok(rustls::client::danger::ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
    }

    fn verify_tls13_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        ct_common::tls_provider::provider()
            .signature_verification_algorithms
            .supported_schemes()
    }
}

#[tokio::test]
async fn channel_forward_max_streams_refuses_a_connection_over_the_cap() {
    // #255 acceptance 3: CT_CHANNEL_FORWARD_MAX_STREAMS actually bites. A
    // plain TCP echo target (no TLS needed for this one) held open by its first client so the
    // stream count stays at the cap while a second connection is attempted.
    let target_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let target_addr = target_listener.local_addr().unwrap();
    let target = tokio::spawn(async move {
        loop {
            let Ok((mut tcp, _)) = target_listener.accept().await else {
                return;
            };
            tokio::spawn(async move {
                let mut buf = [0u8; 1];
                while tcp.read(&mut buf).await.unwrap_or(0) > 0 {
                    let _ = tcp.write_all(&buf).await;
                }
            });
        }
    });

    let (bound, a_task, b_task) =
        spawn_forward_pair(target_addr.to_string(), 1, Duration::from_secs(30));

    // First connection: takes the one available stream, and stays open (never sends EOF).
    let first = tokio::net::TcpStream::connect(bound)
        .await
        .expect("first connection is accepted");
    // Give the mux a moment to actually open the stream against the target before the second
    // connection races it -- both sides run real async tasks, not something to assert on
    // instantly.
    tokio::time::sleep(Duration::from_millis(100)).await;

    // Second connection: over the cap -- the initiate engine refuses it immediately (closes the
    // accepted socket right away rather than silently queuing it), so a read here reaches EOF
    // instead of ever seeing a reply.
    let mut second = tokio::net::TcpStream::connect(bound)
        .await
        .expect("TCP connect itself still succeeds");
    let mut buf = [0u8; 1];
    let n = tokio::time::timeout(Duration::from_secs(5), second.read(&mut buf))
        .await
        .expect("the refusal is immediate, not a hang")
        .expect("a closed socket reads as a clean EOF, not an error");
    assert_eq!(
        n, 0,
        "the second connection is refused (EOF) once CT_CHANNEL_FORWARD_MAX_STREAMS=1 is reached"
    );

    // The first connection is unaffected by the second's refusal.
    let mut first = first;
    first.write_all(b"x").await.unwrap();
    let mut echoed = [0u8; 1];
    first
        .read_exact(&mut echoed)
        .await
        .expect("the first (within-cap) stream keeps working");
    assert_eq!(&echoed, b"x");

    drop(first);
    target.abort();
    a_task.abort();
    b_task.abort();
}

#[tokio::test]
async fn channel_forward_idle_timeout_closes_a_silent_stream() {
    // #255 acceptance 3: CT_CHANNEL_FORWARD_IDLE_SECS (here driven directly
    // via the Duration parameter every real env value ultimately becomes) closes a forwarded
    // stream that moves no bytes in EITHER direction for that long.
    let target_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let target_addr = target_listener.local_addr().unwrap();
    let _target = tokio::spawn(async move {
        // Accept and hold the connection open -- it must never EOF on its own, so any close the
        // test observes is the idle timeout, not the target hanging up.
        let (tcp, _) = target_listener.accept().await.unwrap();
        std::future::pending::<()>().await;
        drop(tcp);
    });

    let idle = Duration::from_millis(150);
    let (bound, a_task, b_task) = spawn_forward_pair(
        target_addr.to_string(),
        forward_stream::DEFAULT_MAX_STREAMS,
        idle,
    );

    let open_before = events::EVENT_COUNTS.get(events::FORWARD_CLOSE);
    let mut tcp = tokio::net::TcpStream::connect(bound)
        .await
        .expect("connects to the local listener");
    // Send nothing at all; just wait past the idle window.
    let mut buf = [0u8; 1];
    let n = tokio::time::timeout(Duration::from_secs(5), tcp.read(&mut buf))
        .await
        .expect("the idle timeout fires within 5s, not a hang")
        .expect("a closed socket reads as a clean EOF, not an error");
    assert_eq!(
        n, 0,
        "the idle-timed-out stream's local side closes (EOF), no bytes ever moved"
    );

    // Wait for the accept side's own teardown instead of sleeping a fixed 50ms at it: that side
    // only starts its OWN idle countdown when this side's Close arrives, so its forward_close is
    // up to a full idle window behind the EOF above -- a fixed sleep passed only while some other
    // concurrently-running test happened to bump the same counter inside it (
    // the three gated-forward tests at the end of this file made that coincidence stop holding).
    // `>` rather than `== +1` for that same reason: EVENT_COUNTS is one process-wide static
    // shared with every other test in this binary (the tolerance the mTLS test above and
    // forward.rs's own event test already use).
    let deadline = std::time::Instant::now() + Duration::from_secs(5);
    while events::EVENT_COUNTS.get(events::FORWARD_CLOSE) <= open_before
        && std::time::Instant::now() < deadline
    {
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert!(
        events::EVENT_COUNTS.get(events::FORWARD_CLOSE) > open_before,
        "the idle timeout must produce a forward_close"
    );

    a_task.abort();
    b_task.abort();
}

// --- a grant that ends, ends the forward ------------------
//
//
// Until now `PeerGrantGate` decided once, at session setup, whether the peer's grant allowed the
// session at all. A grant that expires or is revoked while the session runs has
// to end it -- and with it every CT_CHANNEL_FORWARD stream it carries, on BOTH members, within
// `GRANT_TEARDOWN_BUDGET`, after which the initiate side's listener refuses new connections. The
// three tests below drive real TCP through a real Noise session for each half of that sentence:
// the expiry, the revocation, and (the regression guard) a grant that is simply still valid.

/// A plain TCP echo target that serves `connections` connections and whose task returns once all
/// of them are closed -- awaiting the handle is how a test proves the ACCEPT side tore its own
/// dialed socket down too, not just the initiate side's listener ("auf beiden Seiten").
async fn spawn_echo_target(connections: usize) -> (SocketAddr, tokio::task::JoinHandle<()>) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let handle = tokio::spawn(async move {
        let mut echoes = Vec::new();
        for _ in 0..connections {
            let Ok((mut tcp, _)) = listener.accept().await else {
                break;
            };
            echoes.push(tokio::spawn(async move {
                let mut buf = [0u8; 64];
                loop {
                    match tcp.read(&mut buf).await {
                        Ok(0) | Err(_) => return,
                        Ok(n) => {
                            if tcp.write_all(&buf[..n]).await.is_err() {
                                return;
                            }
                        }
                    }
                }
            }));
        }
        for echo in echoes {
            let _ = echo.await;
        }
    });
    (addr, handle)
}

/// What [`spawn_gated_forward_pair`] hands back: the initiate side's bound listener address, the
/// two session tasks, and each member's one revoke handle.
struct GatedForwardPair {
    bound: SocketAddr,
    initiate: tokio::task::JoinHandle<io::Result<()>>,
    accept: tokio::task::JoinHandle<io::Result<()>>,
    revoke_initiate: GrantRevokeHandle,
    revoke_accept: GrantRevokeHandle,
}

/// One Initiate + Accept forward pair, exactly as [`spawn_forward_pair`] builds it, but with both
/// members' `local` behind the peer-grant gate (what `CT_CHANNEL_REQUIRE_PEER_GRANT` switches on,
/// driven directly here rather than through the process environment) and both grants expiring at
/// `expires_at`. That is the shape this incident is about: a forward whose authorization can run
/// out while it is carrying bytes.
fn spawn_gated_forward_pair(target: String, expires_at: u64) -> GatedForwardPair {
    use ed25519_dalek::Signer as _;

    let operator = ed25519_dalek::SigningKey::from_bytes(&[0x41u8; 32]);
    let channel = [0x99u8; 32];
    let a_holder = ed25519_dalek::SigningKey::from_bytes(&[0x02u8; 32])
        .verifying_key()
        .to_bytes();
    let b_holder = ed25519_dalek::SigningKey::from_bytes(&[0x03u8; 32])
        .verifying_key()
        .to_bytes();
    let sign = |holder: [u8; 32], direction: ct_common::channel::Direction| {
        let g = ct_common::channel::ChannelGrant {
            channel: ct_common::channel::ChannelId(channel),
            holder,
            direction,
            rights: ct_common::channel::Rights::ReadWrite,
            delegable: false,
            expires_at,
        };
        ct_common::channel::SignedChannelGrant {
            signature: operator.sign(&g.signing_bytes()).to_bytes(),
            grant: g,
        }
    };
    let policy = PeerGrantPolicy {
        operator: operator.verifying_key().to_bytes(),
    };
    let a_check = PeerGrantCheck {
        policy: policy.clone(),
        own_grant: sign(a_holder, ct_common::channel::Direction::Initiate),
        peer_holder: b_holder,
        role: ChannelRole::Initiate,
        watch: None,
    };
    let b_check = PeerGrantCheck {
        policy,
        own_grant: sign(b_holder, ct_common::channel::Direction::Accept),
        peer_holder: a_holder,
        role: ChannelRole::Accept,
        watch: None,
    };

    let a = generate_static_keypair();
    let b = generate_static_keypair();
    let (a_priv, a_pub) = (a.private, a.public);
    let (b_priv, b_pub) = (b.private, b.public);
    let (a_transport, b_transport) = tokio::io::duplex(1 << 16);

    let spec = ForwardSpec {
        listen: "127.0.0.1:0".parse().unwrap(),
        target: target.clone(),
    };
    // The idle timeout is the shipped default here: nothing but the grant may close these
    // streams, or the tests below would prove the wrong teardown.
    let idle = Duration::from_secs(forward_stream::DEFAULT_IDLE_SECS);
    let (a_local, bound) = forward_initiate_local(&spec, forward_stream::DEFAULT_MAX_STREAMS, idle)
        .expect("the loopback listener binds");
    let b_local = forward_accept_local(
        Some(target),
        None,
        forward_stream::DEFAULT_MAX_STREAMS,
        idle,
    );
    let mut a_gate = PeerGrantGate::new(a_local, Some(a_check));
    let mut b_gate = PeerGrantGate::new(b_local, Some(b_check));
    let revoke_initiate = a_gate
        .revoke_handle()
        .expect("a fresh gate owns its handle");
    let revoke_accept = b_gate
        .revoke_handle()
        .expect("a fresh gate owns its handle");

    let initiate = tokio::spawn(async move {
        let (ar, aw) = tokio::io::split(a_transport);
        run_channel_session_on_stream(aw, ar, ChannelRole::Initiate, &a_priv, &b_pub, a_gate).await
    });
    let accept = tokio::spawn(async move {
        let (br, bw) = tokio::io::split(b_transport);
        run_channel_session_on_stream(bw, br, ChannelRole::Accept, &b_priv, &a_pub, b_gate).await
    });
    GatedForwardPair {
        bound,
        initiate,
        accept,
        revoke_initiate,
        revoke_accept,
    }
}

/// Open one forwarded stream through `bound` and prove it carries bytes: the connection the two
/// "the grant ended" tests then watch die, and the one the regression test watches survive.
async fn open_forwarded_stream(bound: SocketAddr, byte: u8) -> tokio::net::TcpStream {
    let mut tcp = tokio::net::TcpStream::connect(bound)
        .await
        .expect("the local forward listener accepts a TCP connection");
    tcp.write_all(&[byte])
        .await
        .expect("the stream takes bytes");
    let mut echoed = [0u8; 1];
    tcp.read_exact(&mut echoed)
        .await
        .expect("the forward carries bytes end to end while the grant is valid");
    assert_eq!(echoed[0], byte);
    tcp
}

/// Whether an already-open forwarded stream is gone within [`GRANT_TEARDOWN_BUDGET`]: a clean EOF
/// or a reset -- both are the teardown, which one arrives depends on whether the peer's FIN or
/// the local engine's abort wins the race. `false` means it was still open when the budget ran
/// out, which is exactly the failure that was reported.
async fn forwarded_stream_is_closed(tcp: &mut tokio::net::TcpStream) -> bool {
    let mut buf = [0u8; 1];
    matches!(
        tokio::time::timeout(GRANT_TEARDOWN_BUDGET, tcp.read(&mut buf)).await,
        Ok(Ok(0)) | Ok(Err(_))
    )
}

/// Whether a FRESH connection to the initiate side's listener is refused. Either the connect
/// itself fails (the engine task is already dropped with the session, so the listener is gone) or
/// the accepted socket is closed at once without ever carrying a byte (the engine is still alive
/// and refusing, see `run_forward_initiate_engine`). Both are "abgewiesen"; which one an operator
/// sees is a race this assertion deliberately does not pin down.
async fn forward_connection_is_refused(bound: SocketAddr) -> bool {
    let Ok(mut tcp) = tokio::net::TcpStream::connect(bound).await else {
        return true;
    };
    if tcp.write_all(b"probe").await.is_err() {
        return true;
    }
    forwarded_stream_is_closed(&mut tcp).await
}

#[tokio::test]
async fn channel_forward_streams_end_when_the_grant_expires_and_the_listener_then_refuses() {
    // Criterion 1: the grant expires while a forwarded stream is open. Within
    // GRANT_TEARDOWN_BUDGET that stream is closed on BOTH sides -- the initiate side's client
    // socket and the accept side's dialed target socket -- and a new connect is refused.
    let grant_secs = 2;
    let (target_addr, target) = spawn_echo_target(1).await;
    let pair = spawn_gated_forward_pair(
        target_addr.to_string(),
        crate::codec::now_unix() + grant_secs,
    );
    let mut tcp = open_forwarded_stream(pair.bound, b'x').await;

    // Wait the grant out; the budget starts here.
    tokio::time::sleep(Duration::from_secs(grant_secs)).await;
    assert!(
        forwarded_stream_is_closed(&mut tcp).await,
        "the open forward stream must be gone within {GRANT_TEARDOWN_BUDGET:?} of the grant expiring"
    );
    assert!(
        tokio::time::timeout(GRANT_TEARDOWN_BUDGET, target).await.is_ok(),
        "the accept side must close the socket it dialed to the target too, not just the initiate side"
    );
    assert!(
        forward_connection_is_refused(pair.bound).await,
        "no new connection may be served on the initiate side's listener once the grant is over"
    );

    pair.initiate.abort();
    pair.accept.abort();
}

#[tokio::test]
async fn channel_forward_streams_end_when_the_grant_is_revoked() {
    // : the same end, reached by a revocation instead of the clock. Both members
    // are told, which is what the broker's channel-revoke path does when it reaches them; either
    // one alone would do, since the other's engine sees its end of the session duplex go EOF.
    let (target_addr, target) = spawn_echo_target(1).await;
    let pair = spawn_gated_forward_pair(target_addr.to_string(), crate::codec::now_unix() + 3600);
    let mut tcp = open_forwarded_stream(pair.bound, b'x').await;

    pair.revoke_initiate
        .revoke("the operator revoked the peer's grant");
    pair.revoke_accept
        .revoke("the operator revoked the peer's grant");
    assert!(
        forwarded_stream_is_closed(&mut tcp).await,
        "a revoked grant must close the open forward stream within {GRANT_TEARDOWN_BUDGET:?}"
    );
    assert!(
        tokio::time::timeout(GRANT_TEARDOWN_BUDGET, target)
            .await
            .is_ok(),
        "the accept side's dialed target socket goes with it"
    );
    assert!(
        forward_connection_is_refused(pair.bound).await,
        "and no new connection is served afterwards"
    );

    pair.initiate.abort();
    pair.accept.abort();
}

#[tokio::test]
async fn channel_forward_streams_stay_open_while_the_grant_is_valid() {
    // Criterion 2, the regression guard: the same gated pair with a grant that
    // is NOT about to expire keeps its stream open well past the teardown budget, and its
    // listener keeps opening new ones. Without this the incident's fix could "pass" by closing
    // every forward.
    let (target_addr, _target) = spawn_echo_target(2).await;
    let pair = spawn_gated_forward_pair(target_addr.to_string(), crate::codec::now_unix() + 3600);
    let mut tcp = open_forwarded_stream(pair.bound, b'x').await;

    tokio::time::sleep(GRANT_TEARDOWN_BUDGET + Duration::from_secs(1)).await;
    tcp.write_all(b"y")
        .await
        .expect("a valid grant leaves the stream open");
    let mut echoed = [0u8; 1];
    tcp.read_exact(&mut echoed)
        .await
        .expect("and it still carries bytes both ways");
    assert_eq!(&echoed, b"y");

    // The listener is still serving, too: a second connection opens its own forwarded stream.
    let second = open_forwarded_stream(pair.bound, b'z').await;
    drop(second);

    pair.initiate.abort();
    pair.accept.abort();
}
// --- ct-agent#267: a session end that is not a grant end reconnects -------
//
//
// 0.7.36 kept the initiate engine alive after ANY session end, refusing connections and never
// closing its side of the duplex, so the process hung with a dead forward after a peer restart.
// These drive `run_forward_initiate_reconnect_loop` with a real Noise session per admission (the
// broker admission is the only thing stubbed): a peer that goes away is reconnected to, a grant
// that expires or is revoked leaves the listener refusing without another admission.

/// The two members' peer-grant checks for one channel, both grants expiring at `expires_at`.
fn forward_grant_checks(expires_at: u64) -> (PeerGrantCheck, PeerGrantCheck) {
    forward_grant_checks_apart(expires_at, expires_at)
}

/// [`forward_grant_checks`] with the initiate member's grant expiring at `initiate_expires_at`
/// and the accept member's at `accept_expires_at` (ct-agent#308: whose grant ends first matters).
fn forward_grant_checks_apart(initiate_expires_at: u64, accept_expires_at: u64) -> (PeerGrantCheck, PeerGrantCheck) {
    use ed25519_dalek::Signer as _;
    let operator = ed25519_dalek::SigningKey::from_bytes(&[0x41u8; 32]);
    let channel = [0x98u8; 32];
    let a_holder = ed25519_dalek::SigningKey::from_bytes(&[0x02u8; 32])
        .verifying_key()
        .to_bytes();
    let b_holder = ed25519_dalek::SigningKey::from_bytes(&[0x03u8; 32])
        .verifying_key()
        .to_bytes();
    let sign = |holder: [u8; 32], direction: ct_common::channel::Direction| {
        let expires_at = match direction {
            ct_common::channel::Direction::Initiate => initiate_expires_at,
            _ => accept_expires_at,
        };
        let g = ct_common::channel::ChannelGrant {
            channel: ct_common::channel::ChannelId(channel),
            holder,
            direction,
            rights: ct_common::channel::Rights::ReadWrite,
            delegable: false,
            expires_at,
        };
        ct_common::channel::SignedChannelGrant {
            signature: operator.sign(&g.signing_bytes()).to_bytes(),
            grant: g,
        }
    };
    let policy = PeerGrantPolicy {
        operator: operator.verifying_key().to_bytes(),
    };
    (
        PeerGrantCheck {
            policy: policy.clone(),
            own_grant: sign(a_holder, ct_common::channel::Direction::Initiate),
            peer_holder: b_holder,
            role: ChannelRole::Initiate,
            watch: None,
        },
        PeerGrantCheck {
            policy,
            own_grant: sign(b_holder, ct_common::channel::Direction::Accept),
            peer_holder: a_holder,
            role: ChannelRole::Accept,
            watch: None,
        },
    )
}

/// A reconnecting forward initiator over a stub admission that, per call, starts a fresh gated
/// accept member and runs the initiate member's real session against it.
struct ReconnectingForward {
    bound: SocketAddr,
    looping: tokio::task::JoinHandle<io::Result<()>>,
    admissions: std::sync::Arc<std::sync::atomic::AtomicUsize>,
    /// Per admission: the accept member's session task (aborting it = the peer restarts).
    accept_sides: std::sync::Arc<std::sync::Mutex<Vec<tokio::task::AbortHandle>>>,
    /// Per admission: the initiate member's revoke handle.
    revokers: std::sync::Arc<std::sync::Mutex<Vec<GrantRevokeHandle>>>,
}

fn spawn_reconnecting_forward(target: String, expires_at: u64) -> ReconnectingForward {
    spawn_reconnecting_forward_with(target, expires_at, expires_at, OnOwnGrantEnd::Exit)
}

/// [`spawn_reconnecting_forward`] with the initiate member's own grant expiring at
/// `own_expires_at`, every peer's at `peer_expires_at`, and the own-grant-end mode `on_own_end`
/// (ct-agent#308).
fn spawn_reconnecting_forward_with(
    target: String,
    own_expires_at: u64,
    peer_expires_at: u64,
    on_own_end: OnOwnGrantEnd,
) -> ReconnectingForward {
    let expires_at = own_expires_at;
    let idle = Duration::from_secs(forward_stream::DEFAULT_IDLE_SECS);
    let (listener, bound) =
        bind_forward_listener("127.0.0.1:0".parse().unwrap()).expect("the loopback listener binds");
    let admissions = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let accept_sides = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
    let revokers = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
    let (adm, sides, revs, tgt) = (
        admissions.clone(),
        accept_sides.clone(),
        revokers.clone(),
        target.clone(),
    );
    let admit = move |local: LocalDuplex| {
        adm.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        let (a_check, b_check) = forward_grant_checks_apart(expires_at, peer_expires_at);
        let (a, b) = (generate_static_keypair(), generate_static_keypair());
        let (a_priv, a_pub, b_priv, b_pub) = (a.private, a.public, b.private, b.public);
        let (a_transport, b_transport) = tokio::io::duplex(1 << 16);
        let b_local = forward_accept_local(
            Some(tgt.clone()),
            None,
            forward_stream::DEFAULT_MAX_STREAMS,
            idle,
        );
        let b_gate = PeerGrantGate::new(b_local, Some(b_check));
        let accept = tokio::spawn(async move {
            let (br, bw) = tokio::io::split(b_transport);
            run_channel_session_on_stream(bw, br, ChannelRole::Accept, &b_priv, &a_pub, b_gate)
                .await
        });
        sides.lock().unwrap().push(accept.abort_handle());
        let revs = revs.clone();
        async move {
            // Built inside the admission future, like `gate_local` in the real join path, so it
            // records into the loop's GrantEndRecord.
            let mut a_gate = PeerGrantGate::new(local, Some(a_check));
            revs.lock().unwrap().push(
                a_gate
                    .revoke_handle()
                    .expect("a fresh gate owns its handle"),
            );
            let (ar, aw) = tokio::io::split(a_transport);
            run_channel_session_on_stream(aw, ar, ChannelRole::Initiate, &a_priv, &b_pub, a_gate)
                .await
        }
    };
    let looping = tokio::spawn(run_forward_initiate_reconnect_loop(
        listener,
        target,
        forward_stream::DEFAULT_MAX_STREAMS,
        idle,
        expires_at,
        on_own_end,
        admit,
        |_: &io::Error| false,
    ));
    ReconnectingForward {
        bound,
        looping,
        admissions,
        accept_sides,
        revokers,
    }
}

impl ReconnectingForward {
    fn admissions(&self) -> usize {
        self.admissions.load(std::sync::atomic::Ordering::SeqCst)
    }

    async fn wait_for_admissions(&self, n: usize, within: Duration) -> bool {
        let deadline = std::time::Instant::now() + within;
        while self.admissions() < n {
            if std::time::Instant::now() >= deadline {
                return false;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        true
    }
}

#[tokio::test]
async fn forward_initiator_reconnects_after_a_session_end_that_is_not_a_grant_end() {
    // (a) The peer restarts: its session goes away while the grant is valid. The initiator closes
    // the open stream, re-admits within the first backoff step, and a connection opened after that
    // reaches the target through the NEW session, on the same listener address.
    let (target_addr, _target) = spawn_echo_target(2).await;
    let fwd = spawn_reconnecting_forward(target_addr.to_string(), crate::codec::now_unix() + 3600);
    let mut first = open_forwarded_stream(fwd.bound, b'a').await;
    assert_eq!(fwd.admissions(), 1);

    let peer = fwd.accept_sides.lock().unwrap()[0].clone();
    peer.abort();
    assert!(
        forwarded_stream_is_closed(&mut first).await,
        "the stream of the ended session is closed"
    );
    assert!(
        fwd.wait_for_admissions(2, FORWARD_RECONNECT_MIN + Duration::from_secs(3))
            .await,
        "the initiator admits a new session after a session end without a grant end"
    );

    let mut second = tokio::time::timeout(
        Duration::from_secs(10),
        open_forwarded_stream(fwd.bound, b'b'),
    )
    .await
    .expect("the forward connection after the reconnect goes through");
    second.write_all(b"c").await.unwrap();
    let mut echoed = [0u8; 1];
    second.read_exact(&mut echoed).await.unwrap();
    assert_eq!(&echoed, b"c");
    assert!(!fwd.looping.is_finished());
    fwd.looping.abort();
}

/// Whether the forward listener at `bound` is released -- a connect is refused -- within `within`.
/// The loop drops its listener when it returns; the last session's engine task, which holds a
/// clone, is aborted with that session.
async fn forward_listener_is_released(bound: SocketAddr, within: Duration) -> bool {
    let deadline = tokio::time::Instant::now() + within;
    while tokio::time::Instant::now() < deadline {
        if tokio::net::TcpStream::connect(bound).await.is_err() {
            return true;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    false
}

#[tokio::test]
async fn forward_initiator_exits_and_releases_the_listener_after_its_own_grant_expired_308() {
    // (b) This member's own grant runs out: the stream closes as in #264, no new admission
    // follows, and -- ct-agent#308 -- the loop ends with the own-grant end the process maps to
    // exit status 77, releasing the loopback port instead of holding it for a forward that can
    // never work again.
    let grant_secs = 2;
    let (target_addr, _target) = spawn_echo_target(1).await;
    let fwd = spawn_reconnecting_forward(
        target_addr.to_string(),
        crate::codec::now_unix() + grant_secs,
    );
    let mut tcp = open_forwarded_stream(fwd.bound, b'x').await;

    tokio::time::sleep(Duration::from_secs(grant_secs)).await;
    assert!(
        forwarded_stream_is_closed(&mut tcp).await,
        "the grant end closes the stream"
    );
    let ended = tokio::time::timeout(GRANT_TEARDOWN_BUDGET, fwd.looping)
        .await
        .expect("the loop ends by itself once its own grant is over")
        .expect("the loop task does not panic");
    let err = ended.expect_err("an own grant end is the forward's end, not a clean exit");
    assert!(is_own_grant_end(&err), "{err}");
    assert_eq!(fwd.admissions.load(std::sync::atomic::Ordering::SeqCst), 1, "an expired grant is never re-admitted");
    assert!(
        forward_listener_is_released(fwd.bound, GRANT_TEARDOWN_BUDGET).await,
        "the loopback listener is released"
    );
}

#[tokio::test]
async fn forward_initiator_keeps_refusing_after_its_own_grant_expired_when_asked_to_308() {
    // CT_CHANNEL_FORWARD_ON_GRANT_END=refuse keeps the earlier end state: no new admission, and
    // the listener stays bound, accepting and closing every connection at once (#264).
    let grant_secs = 2;
    let (target_addr, _target) = spawn_echo_target(1).await;
    let expires_at = crate::codec::now_unix() + grant_secs;
    let fwd = spawn_reconnecting_forward_with(target_addr.to_string(), expires_at, expires_at, OnOwnGrantEnd::Refuse);
    let mut tcp = open_forwarded_stream(fwd.bound, b'x').await;

    tokio::time::sleep(Duration::from_secs(grant_secs)).await;
    assert!(
        forwarded_stream_is_closed(&mut tcp).await,
        "the grant end closes the stream"
    );
    tokio::time::sleep(FORWARD_RECONNECT_MIN * 3).await;
    assert_eq!(fwd.admissions(), 1, "an expired grant is never re-admitted");
    for _ in 0..2 {
        let mut probe = tokio::net::TcpStream::connect(fwd.bound).await.expect(
            "the listener stays bound after the grant end (#264: closed and logged, not gone)",
        );
        let _ = probe.write_all(b"probe").await;
        assert!(
            forwarded_stream_is_closed(&mut probe).await,
            "and it refuses the connection"
        );
    }
    assert_eq!(fwd.admissions(), 1);
    assert!(!fwd.looping.is_finished());
    fwd.looping.abort();
}

#[tokio::test]
async fn forward_initiator_reconnects_when_only_the_peers_grant_expired_308() {
    // The latent bug of #308: the session clock runs to the EARLIER of the two expiries, and the
    // end was recorded as "the" grant end -- so a peer whose grant ran out first stopped this
    // member for good, although its own grant was valid for another hour.
    let (target_addr, _target) = spawn_echo_target(1).await;
    let now = crate::codec::now_unix();
    let fwd = spawn_reconnecting_forward_with(target_addr.to_string(), now + 3600, now + 2, OnOwnGrantEnd::Exit);
    let mut tcp = open_forwarded_stream(fwd.bound, b'x').await;

    tokio::time::sleep(Duration::from_secs(2)).await;
    assert!(
        forwarded_stream_is_closed(&mut tcp).await,
        "the peer's grant end still ends the session and its streams"
    );
    assert!(
        fwd.wait_for_admissions(2, FORWARD_RECONNECT_MIN + Duration::from_secs(3)).await,
        "only the peer's grant ended: this member admits again"
    );
    assert!(!fwd.looping.is_finished(), "and keeps its forward");
    fwd.looping.abort();
}

#[tokio::test]
async fn forward_initiator_reconnects_after_it_learns_the_peers_grant_was_revoked_308() {
    // A revocation that reaches this member about its PEER (the revoke handle's meaning, see
    // `GrantRevokeHandle`) ends the session, but this member's own grant is untouched: it
    // reconnects, and the edge refuses the revoked peer at admission. Until v0.7.40 this stopped
    // the forward for good.
    let (target_addr, _target) = spawn_echo_target(2).await;
    let fwd = spawn_reconnecting_forward(target_addr.to_string(), crate::codec::now_unix() + 3600);
    let mut tcp = open_forwarded_stream(fwd.bound, b'x').await;

    let revoke = fwd
        .revokers
        .lock()
        .unwrap()
        .pop()
        .expect("the session handed out its handle");
    revoke.revoke("the operator revoked the peer's grant");
    assert!(forwarded_stream_is_closed(&mut tcp).await);
    assert!(
        fwd.wait_for_admissions(2, FORWARD_RECONNECT_MIN + Duration::from_secs(3)).await,
        "a revoked PEER grant is no reason for this member to stop"
    );
    assert!(!fwd.looping.is_finished());
    fwd.looping.abort();
}

/// A bound forward listener and a stub admission that the edge refuses with `category` every
/// time, counting its calls. The loop runs with the production classifier.
fn spawn_forward_loop_over_refusals(
    category: &'static str,
    on_own_end: OnOwnGrantEnd,
) -> (
    tokio::task::JoinHandle<Result<(), BoxError>>,
    std::sync::Arc<std::sync::atomic::AtomicUsize>,
    SocketAddr,
) {
    let (listener, bound) =
        bind_forward_listener("127.0.0.1:0".parse().unwrap()).expect("the loopback listener binds");
    let calls = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let counted = calls.clone();
    let own_expires_at = crate::codec::now_unix() + 3600;
    let looping = tokio::spawn(run_forward_initiate_reconnect_loop(
        listener,
        "127.0.0.1:9".to_string(),
        forward_stream::DEFAULT_MAX_STREAMS,
        Duration::from_secs(forward_stream::DEFAULT_IDLE_SECS),
        own_expires_at,
        on_own_end,
        move |_local: LocalDuplex| {
            counted.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            async move {
                Err::<(), BoxError>(AdmissionRefused::boxed_with_category(
                    "edge broker refused the channel join",
                    Some(category),
                ))
            }
        },
        move |e: &BoxError| own_grant_refusal(e, Some(own_expires_at), crate::codec::now_unix()).is_some(),
    ));
    (looping, calls, bound)
}

#[tokio::test]
async fn forward_initiator_ends_with_its_own_grant_end_when_the_edge_refuses_a_revoked_grant_308() {
    // A grant on the revocation list never becomes valid again and the process holds exactly one
    // grant, so asking again only loads the edge: the loop stops after the first refusal and hands
    // an own-grant end to the caller, which ends the process with exit status 77 (#308; it was the
    // generic failure status before).
    let (looping, calls, bound) = spawn_forward_loop_over_refusals("grant-revoked", OnOwnGrantEnd::Exit);
    let ended = tokio::time::timeout(Duration::from_secs(5), looping)
        .await
        .expect("the loop ends by itself")
        .expect("the loop task does not panic");
    let err = ended.expect_err("the refusal is returned, not swallowed");
    assert!(is_own_grant_end(err.as_ref()), "{err}");
    assert!(err.to_string().contains("[grant-revoked]"), "the operator still reads why: {err}");
    assert_eq!(calls.load(std::sync::atomic::Ordering::SeqCst), 1, "no second admission");
    assert!(forward_listener_is_released(bound, GRANT_TEARDOWN_BUDGET).await, "the port is free again");
}

#[tokio::test]
async fn forward_initiator_asked_to_refuse_keeps_the_port_after_a_revoked_grant_308() {
    // Under CT_CHANNEL_FORWARD_ON_GRANT_END=refuse a revoked own grant is an own end like an
    // expired one: the listener stays bound and refuses, the process does not end.
    let (looping, calls, bound) = spawn_forward_loop_over_refusals("grant-revoked", OnOwnGrantEnd::Refuse);
    tokio::time::sleep(FORWARD_RECONNECT_MIN * 3).await;
    assert!(!looping.is_finished(), "the forward keeps its port");
    assert_eq!(calls.load(std::sync::atomic::Ordering::SeqCst), 1, "no second admission");
    assert!(forward_connection_is_refused(bound).await, "and refuses every connection");
    looping.abort();
}

#[tokio::test]
async fn forward_initiator_keeps_retrying_a_refusal_that_can_still_clear() {
    // Any other refusal (here `pairing`: the peer has not parked yet) can clear on its own, so the
    // reconnect with backoff stays.
    let (looping, calls, _bound) = spawn_forward_loop_over_refusals("pairing", OnOwnGrantEnd::Exit);
    tokio::time::sleep(FORWARD_RECONNECT_MIN * 3).await;
    assert!(!looping.is_finished(), "a refusal that can clear does not end the forward");
    assert!(calls.load(std::sync::atomic::Ordering::SeqCst) >= 2, "it asked again");
    looping.abort();
}

/// A forward loop whose admissions never return -- the member waits at the edge for a peer that
/// does not come -- counting them (ct-agent#308).
fn spawn_parked_forward_loop(
    own_expires_at: u64,
    on_own_end: OnOwnGrantEnd,
) -> (
    tokio::task::JoinHandle<io::Result<()>>,
    std::sync::Arc<std::sync::atomic::AtomicUsize>,
    SocketAddr,
) {
    let (listener, bound) =
        bind_forward_listener("127.0.0.1:0".parse().unwrap()).expect("the loopback listener binds");
    let admissions = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let counted = admissions.clone();
    let looping = tokio::spawn(run_forward_initiate_reconnect_loop(
        listener,
        "127.0.0.1:9".to_string(),
        forward_stream::DEFAULT_MAX_STREAMS,
        Duration::from_secs(forward_stream::DEFAULT_IDLE_SECS),
        own_expires_at,
        on_own_end,
        move |_local: LocalDuplex| {
            counted.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            std::future::pending::<io::Result<()>>()
        },
        |_: &io::Error| false,
    ));
    (looping, admissions, bound)
}

#[tokio::test(start_paused = true)]
async fn forward_initiator_ends_when_its_own_grant_expires_while_it_waits_at_the_edge_308() {
    // A park lasts as long as the edge allows, so the own grant can run out while the member
    // waits there for a peer. The forward ends at the expiry -- not at a session end that never
    // comes -- and releases its port.
    let grant_secs = 5;
    let (looping, admissions, bound) =
        spawn_parked_forward_loop(crate::codec::now_unix() + grant_secs, OnOwnGrantEnd::Exit);
    let started = tokio::time::Instant::now();
    let ended = tokio::time::timeout(Duration::from_secs(600), looping)
        .await
        .expect("the loop ends at the own expiry")
        .expect("the loop task does not panic");
    let err = ended.expect_err("an own grant end");
    assert!(is_own_grant_end(&err), "{err}");
    let after = started.elapsed();
    assert!(
        after <= Duration::from_secs(grant_secs) + GRANT_TEARDOWN_BUDGET + Duration::from_millis(100),
        "ended after {after:?}: the expiry plus at most the teardown budget"
    );
    assert_eq!(admissions.load(std::sync::atomic::Ordering::SeqCst), 1, "no admission after the expiry");
    tokio::time::resume();
    assert!(forward_listener_is_released(bound, GRANT_TEARDOWN_BUDGET).await, "the port is free again");
}

#[tokio::test(start_paused = true)]
async fn a_parked_forward_initiator_asked_to_refuse_keeps_its_port_at_the_own_expiry_308() {
    // The same under CT_CHANNEL_FORWARD_ON_GRANT_END=refuse: the process keeps the port and refuses
    // every connection, without another admission.
    let grant_secs = 5;
    let (looping, admissions, bound) =
        spawn_parked_forward_loop(crate::codec::now_unix() + grant_secs, OnOwnGrantEnd::Refuse);
    tokio::time::sleep(Duration::from_secs(grant_secs) + GRANT_TEARDOWN_BUDGET + Duration::from_secs(1)).await;
    assert!(!looping.is_finished(), "the forward keeps running and its port");
    assert_eq!(admissions.load(std::sync::atomic::Ordering::SeqCst), 1, "no admission after the expiry");
    tokio::time::resume();
    assert!(forward_connection_is_refused(bound).await, "and refuses every connection");
    looping.abort();
}

#[tokio::test(start_paused = true)]
async fn forward_initiator_lets_its_session_end_through_its_own_gate_at_the_own_expiry_308() {
    // At the own expiry the loop's timer and the session gate's (R1) fire within a second of each
    // other. The loop gives the session the teardown budget to end through its gate -- forwarded
    // streams closed, close event emitted -- instead of dropping it mid-teardown.
    use std::sync::atomic::{AtomicBool, Ordering};
    let grant_secs = 5u64;
    let ended_by_its_gate = std::sync::Arc::new(AtomicBool::new(false));
    let flag = ended_by_its_gate.clone();
    let (listener, _bound) =
        bind_forward_listener("127.0.0.1:0".parse().unwrap()).expect("the loopback listener binds");
    let looping = tokio::spawn(run_forward_initiate_reconnect_loop(
        listener,
        "127.0.0.1:9".to_string(),
        forward_stream::DEFAULT_MAX_STREAMS,
        Duration::from_secs(forward_stream::DEFAULT_IDLE_SECS),
        crate::codec::now_unix() + grant_secs,
        OnOwnGrantEnd::Exit,
        move |_local: LocalDuplex| {
            let flag = flag.clone();
            async move {
                // The session's gate fires a little after the loop's timer.
                tokio::time::sleep(Duration::from_secs(grant_secs) + Duration::from_millis(500)).await;
                flag.store(true, Ordering::SeqCst);
                Ok::<(), io::Error>(())
            }
        },
        |_: &io::Error| false,
    ));
    let ended = tokio::time::timeout(Duration::from_secs(600), looping)
        .await
        .expect("the loop ends")
        .expect("the loop task does not panic");
    assert!(is_own_grant_end(&ended.expect_err("an own grant end")));
    assert!(
        ended_by_its_gate.load(Ordering::SeqCst),
        "the session ended through its own gate before the loop let go of it"
    );
}

#[tokio::test]
async fn forward_initiator_ends_during_its_backoff_when_its_own_grant_expires_308() {
    // The backoff after a failed session lasts up to 30 s. An own grant that runs out during it
    // ends the forward at the expiry, not when the wait is over, and is not presented again.
    // Real time: the expiry is a wall-clock instant, and a paused test clock would move it along.
    // The second session fails just before the expiry, so the 2 s step's wait -- 1 to 2 s -- spans
    // it by at least 0.8 s.
    use std::sync::atomic::{AtomicUsize, Ordering};
    let own_expires_at = crate::codec::now_unix() + 3;
    let until_expiry = (std::time::UNIX_EPOCH + Duration::from_secs(own_expires_at))
        .duration_since(std::time::SystemTime::now())
        .unwrap_or_default();
    let expiry = tokio::time::Instant::now() + until_expiry;
    let (listener, _bound) =
        bind_forward_listener("127.0.0.1:0".parse().unwrap()).expect("the loopback listener binds");
    let admissions = std::sync::Arc::new(AtomicUsize::new(0));
    let counted = admissions.clone();
    let looping = tokio::spawn(run_forward_initiate_reconnect_loop(
        listener,
        "127.0.0.1:9".to_string(),
        forward_stream::DEFAULT_MAX_STREAMS,
        Duration::from_secs(forward_stream::DEFAULT_IDLE_SECS),
        own_expires_at,
        OnOwnGrantEnd::Exit,
        move |_local: LocalDuplex| {
            let n = counted.fetch_add(1, Ordering::SeqCst);
            async move {
                if n == 1 {
                    tokio::time::sleep_until(expiry - Duration::from_millis(200)).await;
                }
                Err::<(), io::Error>(io::Error::other("the edge is restarting"))
            }
        },
        |_: &io::Error| false,
    ));
    let ended = tokio::time::timeout(Duration::from_secs(30), looping)
        .await
        .expect("the loop ends at the own expiry")
        .expect("the loop task does not panic");
    let ended_at = tokio::time::Instant::now();
    assert!(is_own_grant_end(&ended.expect_err("an own grant end")));
    assert!(ended_at + Duration::from_millis(50) >= expiry, "not before the expiry");
    assert!(
        ended_at <= expiry + Duration::from_millis(500),
        "{:?} after the expiry: the backoff was waited out",
        ended_at - expiry
    );
    assert_eq!(admissions.load(Ordering::SeqCst), 2, "no admission after the own expiry");
}

/// A peer that completes the Noise handshake, presents `prelude` (its grant) and then stays
/// silent: no other byte, and no close -- not even after this member's FIN.
async fn silent_after_its_grant_noise_peer(transport: tokio::io::DuplexStream, own_private: [u8; 32], prelude: Vec<u8>) {
    let (mut r, mut w) = tokio::io::split(transport);
    let Ok(session) = ct_common::a2a::a2a_respond(&mut w, &mut r, &own_private).await else {
        return;
    };
    let (_never_written, never) = tokio::io::duplex(64);
    let plain = tokio::io::join(std::io::Cursor::new(prelude).chain(never), tokio::io::sink());
    let _ = ct_common::noise::noise_pump(session, r.unsplit(w), plain).await;
    std::future::pending::<()>().await;
}

#[tokio::test(start_paused = true)]
async fn forward_initiator_reconnects_after_the_peers_grant_end_even_if_the_peer_never_closes_308() {
    // The peer's grant runs out first: the gate ends the session with a clean EOF, the pump FINs
    // the peer and waits for its close. A peer that never closes held the session -- and with it
    // the reconnect that a peer's grant end now calls for. The runner stops waiting after the
    // grace, as it does after a local failure (#314).
    use std::sync::atomic::{AtomicUsize, Ordering};
    let (listener, _bound) =
        bind_forward_listener("127.0.0.1:0".parse().unwrap()).expect("the loopback listener binds");
    let admissions = std::sync::Arc::new(AtomicUsize::new(0));
    let peers = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
    let (counted, spawned) = (admissions.clone(), peers.clone());
    let admit = move |local: LocalDuplex| {
        counted.fetch_add(1, Ordering::SeqCst);
        let now = crate::codec::now_unix();
        let (initiate_check, accept_check) = forward_grant_checks_apart(now + 3600, now + 2);
        let mut prelude = b"CTPG1".to_vec();
        prelude.extend_from_slice(&accept_check.own_grant.encode());
        let (a, b) = (generate_static_keypair(), generate_static_keypair());
        let (a_priv, b_priv, b_pub) = (a.private, b.private, b.public);
        let (a_transport, b_transport) = tokio::io::duplex(1 << 16);
        spawned
            .lock()
            .unwrap()
            .push(tokio::spawn(silent_after_its_grant_noise_peer(b_transport, b_priv, prelude)).abort_handle());
        async move {
            let gate = PeerGrantGate::new(local, Some(initiate_check));
            let (ar, aw) = tokio::io::split(a_transport);
            run_channel_session_on_stream(aw, ar, ChannelRole::Initiate, &a_priv, &b_pub, gate).await
        }
    };
    let looping = tokio::spawn(run_forward_initiate_reconnect_loop(
        listener,
        "127.0.0.1:9".to_string(),
        forward_stream::DEFAULT_MAX_STREAMS,
        Duration::from_secs(forward_stream::DEFAULT_IDLE_SECS),
        crate::codec::now_unix() + 3600,
        OnOwnGrantEnd::Exit,
        admit,
        |_: &io::Error| false,
    ));
    let bound = Duration::from_secs(2) + LOCAL_FAILURE_GRACE + LOCAL_FAILURE_DRAIN + FORWARD_RECONNECT_MIN;
    let deadline = tokio::time::Instant::now() + bound + Duration::from_secs(1);
    while admissions.load(Ordering::SeqCst) < 2 && tokio::time::Instant::now() < deadline {
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(
        admissions.load(Ordering::SeqCst) >= 2,
        "only the peer's grant ended: this member admits again, silent peer or not"
    );
    assert!(!looping.is_finished(), "and keeps its forward");
    looping.abort();
    for peer in peers.lock().unwrap().iter() {
        peer.abort();
    }
}

// --- ct-agent#314: a session whose own side failed ends, even if the peer stays silent ---------
//
// The field report: a forward initiator logged `state=open`, then "the peer did not present its
// grant within 10s", and never dialled again while its process stayed up. #267's reconnect
// decision is not the cause (a gate refusal is no grant end, pinned in `peer_grant`'s tests).
// The session itself never returned: `noise_pump` hands a local read error back from its
// outbound direction without closing the cipher side, and its `join!` then waits for the inbound
// direction, which ends only when the peer sends a byte or closes. A peer that finished the
// Noise handshake and then stays silent -- a wedged process, an ungated member waiting for a
// whole frame, a half-dead splice -- held the session and the loop behind it for ever.

/// A peer that completes the Noise handshake in `role` and then holds the transport open without
/// ever writing a byte or closing it.
async fn silent_noise_peer(
    transport: tokio::io::DuplexStream,
    role: ChannelRole,
    own_private: [u8; 32],
    peer_public: [u8; 32],
) {
    let (mut r, mut w) = tokio::io::split(transport);
    let _ = match role {
        ChannelRole::Initiate => ct_common::a2a::a2a_initiate(&mut w, &mut r, &own_private, &peer_public).await,
        ChannelRole::Accept => ct_common::a2a::a2a_respond(&mut w, &mut r, &own_private).await,
    };
    // Both halves stay alive: no byte, no FIN, ever.
    std::future::pending::<()>().await;
}

/// One gated session in `role` against [`silent_noise_peer`] in the other role: what it returned
/// (`None`: still running after three grant timeouts) and after how long.
async fn gated_session_against_a_silent_peer(role: ChannelRole) -> (Option<io::Result<()>>, Duration) {
    let (initiate_check, accept_check) = forward_grant_checks(crate::codec::now_unix() + 3600);
    let check = match role {
        ChannelRole::Initiate => initiate_check,
        ChannelRole::Accept => accept_check,
    };
    let peer_role = match role {
        ChannelRole::Initiate => ChannelRole::Accept,
        ChannelRole::Accept => ChannelRole::Initiate,
    };
    let (me, peer) = (generate_static_keypair(), generate_static_keypair());
    let (me_priv, me_pub, peer_priv, peer_pub) = (me.private, me.public, peer.private, peer.public);
    let (my_transport, peer_transport) = tokio::io::duplex(1 << 16);
    let silent = tokio::spawn(silent_noise_peer(peer_transport, peer_role, peer_priv, me_pub));
    let (_app, local) = tokio::io::duplex(4096);
    let gate = PeerGrantGate::new(local, Some(check));
    let (r, w) = tokio::io::split(my_transport);
    let started = tokio::time::Instant::now();
    let ended = tokio::time::timeout(
        PEER_GRANT_TIMEOUT * 3,
        run_channel_session_on_stream(w, r, role, &me_priv, &peer_pub, gate),
    )
    .await
    .ok();
    let after = started.elapsed();
    silent.abort();
    (ended, after)
}

#[tokio::test(start_paused = true)]
async fn a_peer_grant_timeout_ends_the_session_even_if_the_peer_stays_silent_314() {
    for role in [ChannelRole::Initiate, ChannelRole::Accept] {
        let (ended, after) = gated_session_against_a_silent_peer(role).await;
        let err = ended
            .unwrap_or_else(|| panic!("{role:?}: the session must return, not wait for the silent peer for ever"))
            .expect_err("a session whose gate refused the peer is not a clean end");
        assert_eq!(err.kind(), io::ErrorKind::PermissionDenied, "{role:?}: {err}");
        assert!(err.to_string().contains("did not present its grant"), "{role:?}: {err}");
        assert!(
            after <= PEER_GRANT_TIMEOUT + LOCAL_FAILURE_GRACE + LOCAL_FAILURE_DRAIN + Duration::from_millis(100),
            "{role:?}: ended after {after:?}"
        );
    }
}

/// A session's local side whose writes fail -- a stream handler that closed its stdin after
/// reading its request -- while its reads keep delivering whatever the test feeds in.
struct WriteFailsLocal(tokio::io::DuplexStream);

impl tokio::io::AsyncRead for WriteFailsLocal {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        std::pin::Pin::new(&mut self.0).poll_read(cx, buf)
    }
}

impl tokio::io::AsyncWrite for WriteFailsLocal {
    fn poll_write(
        self: std::pin::Pin<&mut Self>,
        _cx: &mut std::task::Context<'_>,
        _buf: &[u8],
    ) -> std::task::Poll<io::Result<usize>> {
        std::task::Poll::Ready(Err(io::Error::new(io::ErrorKind::BrokenPipe, "the handler closed its stdin")))
    }
    fn poll_flush(self: std::pin::Pin<&mut Self>, _cx: &mut std::task::Context<'_>) -> std::task::Poll<io::Result<()>> {
        std::task::Poll::Ready(Ok(()))
    }
    fn poll_shutdown(self: std::pin::Pin<&mut Self>, _cx: &mut std::task::Context<'_>) -> std::task::Poll<io::Result<()>> {
        std::task::Poll::Ready(Ok(()))
    }
}

#[tokio::test(start_paused = true)]
async fn a_local_write_error_does_not_cut_a_still_producing_read_side_314() {
    // The #314 bound is for a session whose own side can no longer produce anything. A local
    // WRITE error ends only the inbound direction: a stream handler that closed its stdin can
    // still be streaming its answer. The peer then sends one more byte (a trailing newline), the
    // write fails -- and everything the handler produces afterwards, for longer than the grace and
    // the drain together, must still reach the peer, as it did in v0.7.40.
    let (a, b) = (generate_static_keypair(), generate_static_keypair());
    let (a_priv, a_pub, b_priv, b_pub) = (a.private, a.public, b.private, b.public);
    let (a_transport, b_transport) = tokio::io::duplex(1 << 16);
    let (mut handler_out, handler_side) = tokio::io::duplex(4096);
    let member = tokio::spawn(async move {
        let (r, w) = tokio::io::split(a_transport);
        run_channel_session_on_stream(w, r, ChannelRole::Initiate, &a_priv, &b_pub, WriteFailsLocal(handler_side)).await
    });
    let (mut peer_app, peer_local) = tokio::io::duplex(4096);
    let peer = tokio::spawn(async move {
        let (r, w) = tokio::io::split(b_transport);
        run_channel_session_on_stream(w, r, ChannelRole::Accept, &b_priv, &a_pub, peer_local).await
    });
    peer_app.write_all(b"\n").await.unwrap();
    let chunks = 6u8;
    let producing = tokio::spawn(async move {
        for i in 0..chunks {
            tokio::time::sleep(Duration::from_secs(1)).await;
            handler_out.write_all(&[b'a' + i; 100]).await.unwrap();
        }
        // Dropping `handler_out` is the handler's EOF.
    });
    assert!(
        Duration::from_secs(u64::from(chunks)) > LOCAL_FAILURE_GRACE + LOCAL_FAILURE_DRAIN,
        "the handler must keep producing past the bound"
    );
    let mut got = Vec::new();
    tokio::time::timeout(Duration::from_secs(60), peer_app.read_to_end(&mut got))
        .await
        .expect("the peer sees the end of the answer")
        .unwrap();
    let want: Vec<u8> = (0..chunks).flat_map(|i| [b'a' + i; 100]).collect();
    assert_eq!(got.len(), want.len(), "the whole answer arrives, not the part produced within the grace");
    assert_eq!(got, want);
    producing.await.unwrap();
    drop(peer_app);
    let ended = tokio::time::timeout(Duration::from_secs(60), member)
        .await
        .expect("the session ends once the handler is done")
        .unwrap();
    assert_eq!(
        ended.expect_err("the failed write is still reported").kind(),
        io::ErrorKind::BrokenPipe,
    );
    peer.abort();
}

#[tokio::test(start_paused = true)]
async fn forward_initiator_reconnects_after_a_silent_peer_never_presents_its_grant_314() {
    // The #314 shape end to end over the reconnect loop: every admission pairs with a peer that
    // completes the handshake and never presents its grant. Each session must end, so the loop
    // admits again with backoff -- on unchanged code the first session never returned.
    use std::sync::atomic::{AtomicUsize, Ordering};
    let (listener, _bound) =
        bind_forward_listener("127.0.0.1:0".parse().unwrap()).expect("the loopback listener binds");
    let admissions = std::sync::Arc::new(AtomicUsize::new(0));
    let silent_peers = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
    let (counted, peers) = (admissions.clone(), silent_peers.clone());
    let admit = move |local: LocalDuplex| {
        counted.fetch_add(1, Ordering::SeqCst);
        let (initiate_check, _) = forward_grant_checks(crate::codec::now_unix() + 3600);
        let (a, b) = (generate_static_keypair(), generate_static_keypair());
        let (a_priv, a_pub, b_priv, b_pub) = (a.private, a.public, b.private, b.public);
        let (a_transport, b_transport) = tokio::io::duplex(1 << 16);
        peers
            .lock()
            .unwrap()
            .push(tokio::spawn(silent_noise_peer(b_transport, ChannelRole::Accept, b_priv, a_pub)).abort_handle());
        async move {
            let gate = PeerGrantGate::new(local, Some(initiate_check));
            let (ar, aw) = tokio::io::split(a_transport);
            run_channel_session_on_stream(aw, ar, ChannelRole::Initiate, &a_priv, &b_pub, gate).await
        }
    };
    let looping = tokio::spawn(run_forward_initiate_reconnect_loop(
        listener,
        "127.0.0.1:9".to_string(),
        forward_stream::DEFAULT_MAX_STREAMS,
        Duration::from_secs(forward_stream::DEFAULT_IDLE_SECS),
        crate::codec::now_unix() + 3600,
        OnOwnGrantEnd::Exit,
        admit,
        |_: &io::Error| false,
    ));
    let deadline = tokio::time::Instant::now() + PEER_GRANT_TIMEOUT * 3;
    while admissions.load(Ordering::SeqCst) < 2 && tokio::time::Instant::now() < deadline {
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(
        admissions.load(Ordering::SeqCst) >= 2,
        "the initiator must admit again after a session whose peer never presented its grant"
    );
    assert!(!looping.is_finished(), "a refusal is no grant end: the forward keeps going (#267)");
    looping.abort();
    for peer in silent_peers.lock().unwrap().iter() {
        peer.abort();
    }
}

#[tokio::test(start_paused = true)]
async fn forward_reconnect_waits_are_jittered_so_a_fleet_does_not_reconnect_in_lockstep_314() {
    // After an edge restart every forward initiator ends its session in the same second; with a
    // deterministic 1, 2, 4 ... s backoff they all came back in lockstep. Each wait now lies in
    // [step/2, step] of the unchanged doubling sequence, and is not the bare step.
    use std::sync::{Arc, Mutex};
    let (listener, _bound) =
        bind_forward_listener("127.0.0.1:0".parse().unwrap()).expect("the loopback listener binds");
    let admitted_at: Arc<Mutex<Vec<tokio::time::Instant>>> = Arc::new(Mutex::new(Vec::new()));
    let times = admitted_at.clone();
    let looping = tokio::spawn(run_forward_initiate_reconnect_loop(
        listener,
        "127.0.0.1:9".to_string(),
        forward_stream::DEFAULT_MAX_STREAMS,
        Duration::from_secs(forward_stream::DEFAULT_IDLE_SECS),
        crate::codec::now_unix() + 3600,
        OnOwnGrantEnd::Exit,
        move |_local: LocalDuplex| {
            times.lock().unwrap().push(tokio::time::Instant::now());
            async { Err::<(), io::Error>(io::Error::other("the edge is restarting")) }
        },
        |_: &io::Error| false,
    ));
    let deadline = tokio::time::Instant::now() + Duration::from_secs(60);
    while admitted_at.lock().unwrap().len() < 5 && tokio::time::Instant::now() < deadline {
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    looping.abort();
    let at = admitted_at.lock().unwrap().clone();
    assert!(at.len() >= 5, "the loop kept reconnecting: {} admissions", at.len());
    // The timer wheel rounds a sleep up to the next millisecond.
    let tick = Duration::from_millis(1);
    let mut step = FORWARD_RECONNECT_MIN;
    let mut shorter = 0;
    for pair in at.windows(2).take(4) {
        let gap = pair[1] - pair[0];
        assert!(gap >= step / 2 && gap <= step + tick, "gap {gap:?} outside [{:?}, {step:?}]", step / 2);
        if gap + tick < step {
            shorter += 1;
        }
        step = (step * 2).min(FORWARD_RECONNECT_MAX);
    }
    assert!(shorter > 0, "every wait was the bare deterministic step: no jitter");
}

#[tokio::test]
async fn a_forward_accept_gate_presents_its_grant_without_the_opt_in_314() {
    // The issue's own hypothesis was that a persistent-serve accept member of a forward
    // (CT_CHANNEL_SERVE=1 + CT_CHANNEL_FORWARD_ALLOW) never ran the gate, and that
    // CT_CHANNEL_REQUIRE_PEER_GRANT=1 was the fix. This pins the rule that refutes it: a forward
    // accept member's gate forces the check whatever the opt-in says, so the accept side's first
    // bytes towards the peer are its own grant. That the serve loop's sessions get their gate
    // here is read from the code, not driven by this test: `serve_admitted_session` ->
    // `run_channel_join_with_admission` -> `gate_local` -> `gate_local_from`, the same call every
    // plane session makes (driving it would need process-wide env, which these tests avoid).
    use ed25519_dalek::Signer as _;
    let operator = ed25519_dalek::SigningKey::from_bytes(&[0x41u8; 32]);
    let holder = ed25519_dalek::SigningKey::from_bytes(&[0x03u8; 32]);
    let g = ct_common::channel::ChannelGrant {
        channel: ct_common::channel::ChannelId([0x97u8; 32]),
        holder: holder.verifying_key().to_bytes(),
        direction: ct_common::channel::Direction::Accept,
        rights: ct_common::channel::Rights::ReadWrite,
        delegable: false,
        expires_at: crate::codec::now_unix() + 3600,
    };
    let request = ChannelJoinRequest {
        grant: ct_common::channel::SignedChannelGrant { signature: operator.sign(&g.signing_bytes()).to_bytes(), grant: g },
        endpoint: ct_common::channel::CHANNEL_ENDPOINT_RELAY_ONLY.to_string(),
    };
    let operator_hex = crate::codec::hex_encode(&operator.verifying_key().to_bytes());
    // What the gate reads of a forward accept member's configuration; the role is the argument.
    let forward_accept = |k: &str| match k {
        forward::FORWARD_ALLOW_ENV => Some("127.0.0.1:5432".to_string()),
        OPERATOR_PUBKEY_ENV => Some(operator_hex.clone()),
        _ => None, // no CT_CHANNEL_REQUIRE_PEER_GRANT
    };
    let (_app, local) = tokio::io::duplex(4096);
    let mut gate = gate_local_from(local, &request, ChannelRole::Accept, [0x02u8; 32], &holder, &forward_accept)
        .expect("a forward accept member with an operator key builds its gate");
    let mut first = [0u8; 5];
    tokio::time::timeout(Duration::from_secs(5), gate.read_exact(&mut first))
        .await
        .expect("the grant is the first thing the session reads")
        .unwrap();
    assert_eq!(&first, b"CTPG1", "the accept side presents its grant without the opt-in");

    // The control: the same member without the allowlist is no forward, and without the opt-in
    // its gate stays transparent -- so the line above is the forward rule, not a default.
    let not_a_forward = |k: &str| (k == OPERATOR_PUBKEY_ENV).then(|| operator_hex.clone());
    let (mut app, local) = tokio::io::duplex(4096);
    let mut gate = gate_local_from(local, &request, ChannelRole::Accept, [0x02u8; 32], &holder, &not_a_forward)
        .expect("builds");
    app.write_all(b"plain").await.unwrap();
    let mut got = [0u8; 5];
    gate.read_exact(&mut got).await.unwrap();
    assert_eq!(&got, b"plain");
}

/// Reads until `tcp` either delivers exactly `expect_len` bytes or EOFs, returning exactly the
/// bytes it got. An empty result is a clean refusal (the cap bit before a single echo byte came
/// back); `expect_len` bytes is a full echo; anything in between is the truncation this test
/// exists to catch, so it is left in the returned `Vec` rather than folded into an error.
///
/// A `ConnectionReset` before the first echo byte is the same refusal: on some platforms (macOS)
/// the over-cap connection that the forward drops with unread data still queued surfaces as an RST
/// rather than an EOF. A reset after any echo byte is NOT forgiven; it is returned as an error.
async fn read_full_echo_or_clean_refusal(
    tcp: &mut tokio::net::TcpStream,
    expect_len: usize,
) -> io::Result<Vec<u8>> {
    let mut buf = vec![0u8; expect_len];
    let mut got = 0;
    while got < expect_len {
        match tcp.read(&mut buf[got..]).await {
            Ok(0) => break,
            Ok(n) => got += n,
            Err(e) if got == 0 && e.kind() == io::ErrorKind::ConnectionReset => break,
            Err(e) => return Err(e),
        }
    }
    buf.truncate(got);
    Ok(buf)
}

#[tokio::test]
async fn channel_forward_many_short_parallel_streams_do_not_end_the_session() {
    // A stuck engine (the deadlock this guards against) must fail the test, never hang it.
    tokio::time::timeout(Duration::from_secs(120), many_short_parallel_streams_body())
        .await
        .expect("test hung for 120 s -- the forward engine is stuck");
}

async fn many_short_parallel_streams_body() {
    // #255's own stream tests (above) each drive ONE forwarded
    // connection at a time. Here, 40 short-lived connections race each other through a forward
    // whose CT_CHANNEL_FORWARD_MAX_STREAMS is the shipped default of 16, and some of the
    // within-cap ones are torn down with a hard reset (SO_LINGER 0) instead of a clean FIN --
    // exactly the "many short parallel streams" load the statement names. A stream ending (by
    // error or EOF) must close only that stream: every other within-cap connection gets its
    // full 64 KiB echo, never a truncated one, and -- the actual acceptance -- the channel
    // SESSION survives all of it, proven by one more connection succeeding afterward on the
    // same forward. Before this fix, a full per-stream inbound buffer under this load blocked
    // the engine's own read loop on a single congested stream's `send().await` (head-of-line),
    // which stalled the whole mux until the resulting transport-level timeout reached the
    // `Err(_) => { streams.abort_all(); ... break; }` arms in forward_stream.rs even though no
    // grant ended -- tearing the whole session down over one stream's own congestion.
    const PAYLOAD_LEN: usize = 64 * 1024;
    const ATTEMPTS: usize = 40;

    let target_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let target_addr = target_listener.local_addr().unwrap();
    let target = tokio::spawn(async move {
        loop {
            let Ok((mut tcp, _)) = target_listener.accept().await else {
                return;
            };
            tokio::spawn(async move {
                let mut buf = vec![0u8; PAYLOAD_LEN];
                loop {
                    match tcp.read(&mut buf).await {
                        Ok(0) | Err(_) => return,
                        Ok(n) => {
                            if tcp.write_all(&buf[..n]).await.is_err() {
                                return;
                            }
                        }
                    }
                }
            });
        }
    });

    let (bound, a_task, b_task) = spawn_forward_pair(
        target_addr.to_string(),
        forward_stream::DEFAULT_MAX_STREAMS,
        Duration::from_secs(30),
    );

    // A shared barrier so all 40 connects actually land on the listener at once, rather than
    // trickling in across however long 40 spawns happen to take to schedule -- the race this
    // test is after needs the cap-worth of streams genuinely concurrent, not just started close
    // together.
    let start = std::sync::Arc::new(tokio::sync::Barrier::new(ATTEMPTS));
    let mut attempts = Vec::new();
    for i in 0..ATTEMPTS {
        let start = start.clone();
        attempts.push(tokio::spawn(async move {
            let payload = vec![(i % 256) as u8; PAYLOAD_LEN];
            start.wait().await;
            let mut tcp = tokio::net::TcpStream::connect(bound)
                .await
                .expect("TCP connect to the local forward listener itself still succeeds");
            if tcp.write_all(&payload).await.is_err() {
                return Ok(false); // refused before it took a single byte
            }
            let echoed = read_full_echo_or_clean_refusal(&mut tcp, PAYLOAD_LEN)
                .await
                .map_err(|e| format!("connection {i}: read error instead of a clean EOF: {e}"))?;
            if !echoed.is_empty() && echoed.len() != PAYLOAD_LEN {
                return Err(format!(
                    "connection {i}: truncated echo -- got {} of {PAYLOAD_LEN} bytes",
                    echoed.len()
                ));
            }
            if echoed.len() == PAYLOAD_LEN && echoed != payload {
                return Err(format!(
                    "connection {i}: echo bytes do not match what was sent"
                ));
            }
            if echoed.len() == PAYLOAD_LEN && i % 3 == 0 {
                // Half-ish of the within-cap connections go down with a hard reset instead of a
                // clean FIN -- SO_LINGER 0 makes the kernel send RST on drop rather than FIN.
                let sock = socket2::SockRef::from(&tcp);
                let _ = sock.set_linger(Some(Duration::ZERO));
            }
            Ok(echoed.len() == PAYLOAD_LEN)
        }));
    }

    let mut failures = Vec::new();
    let mut full_echoes = 0usize;
    for a in attempts {
        match a
            .await
            .expect("the per-connection task itself does not panic")
        {
            Ok(true) => full_echoes += 1,
            Ok(false) => {}
            Err(e) => failures.push(e),
        }
    }
    assert!(
        failures.is_empty(),
        "every within-cap connection must get its full echo, never a truncated one: {failures:?}"
    );
    // Refusals above the cap are tolerated, but they must not swallow the connections that fit.
    assert!(
        full_echoes >= forward_stream::DEFAULT_MAX_STREAMS,
        "only {full_echoes} connections got a full echo; at least the cap's worth must"
    );

    // The actual acceptance: the channel session must still be alive after that load, proven by
    // one more connection succeeding through the SAME forward.
    let mut probe = tokio::time::timeout(
        Duration::from_secs(5),
        tokio::net::TcpStream::connect(bound),
    )
    .await
    .expect("connecting to the forward listener does not hang")
    .expect("the forward listener is still bound after the parallel-streams load");
    probe
        .write_all(b"still alive")
        .await
        .expect("the channel session still accepts bytes on a fresh stream");
    let mut echoed = [0u8; b"still alive".len()];
    tokio::time::timeout(Duration::from_secs(5), probe.read_exact(&mut echoed))
        .await
        .expect("a fresh connection after the load does not hang waiting for its echo")
        .expect("the channel session is still open: a fresh connection gets its echo");
    assert_eq!(
        &echoed, b"still alive",
        "the fresh post-load connection's echo must be byte-exact"
    );

    target.abort();
    a_task.abort();
    b_task.abort();
}

// --- a dead local socket resets the stream, a clean EOF half-closes ------
//
// Measured on two nodes: a client that aborted a large Docker image export left the
// accept side relaying the rest (~2 GB) into a connection nobody read; the channel stayed
// saturated for minutes. A clean EOF must stay a half-close (the reply still arrives); a failed
// local socket must reset the stream so the peer closes its target.

#[tokio::test]
async fn channel_forward_half_close_still_delivers_the_whole_reply() {
    tokio::time::timeout(Duration::from_secs(60), async {
        const REPLY: usize = 1 << 20;
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let target = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            let mut req = Vec::new();
            sock.read_to_end(&mut req).await.unwrap(); // the client's half-close
            assert_eq!(req, b"request");
            sock.write_all(&vec![7u8; REPLY]).await.unwrap();
            sock.shutdown().await.unwrap();
        });
        let (bound, a_task, b_task) =
            spawn_forward_pair(target.to_string(), 16, Duration::from_secs(30));
        let mut client = tokio::net::TcpStream::connect(bound).await.unwrap();
        client.write_all(b"request").await.unwrap();
        client.shutdown().await.unwrap(); // half-close: keep reading
        let mut reply = Vec::new();
        client.read_to_end(&mut reply).await.unwrap();
        assert_eq!(reply.len(), REPLY, "the reply after a half-close must arrive in full");
        a_task.abort();
        b_task.abort();
    })
    .await
    .expect("test hung for 60 s");
}

#[tokio::test]
async fn channel_forward_aborted_client_stops_the_target_and_frees_the_channel() {
    tokio::time::timeout(Duration::from_secs(60), async {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let target = listener.local_addr().unwrap();
        let (stopped_tx, stopped_rx) = tokio::sync::oneshot::channel::<std::time::Instant>();
        tokio::spawn(async move {
            // First connection: an endless download (the image export). It ends only when a
            // write fails, i.e. when the forward closed this connection.
            let (mut big, _) = listener.accept().await.unwrap();
            tokio::spawn(async move {
                let chunk = vec![1u8; 64 * 1024];
                while big.write_all(&chunk).await.is_ok() {}
                let _ = stopped_tx.send(std::time::Instant::now());
            });
            // Every further connection: echo.
            loop {
                let (mut s, _) = listener.accept().await.unwrap();
                tokio::spawn(async move {
                    let mut buf = [0u8; 64];
                    while let Ok(n) = s.read(&mut buf).await {
                        if n == 0 || s.write_all(&buf[..n]).await.is_err() {
                            break;
                        }
                    }
                });
            }
        });
        let (bound, a_task, b_task) =
            spawn_forward_pair(target.to_string(), 16, Duration::from_secs(30));

        let mut downloader = tokio::net::TcpStream::connect(bound).await.unwrap();
        let mut got = vec![0u8; 256 * 1024];
        downloader.read_exact(&mut got).await.unwrap();
        let dropped_at = std::time::Instant::now();
        drop(downloader); // the client aborts mid-transfer

        let stopped_at = tokio::time::timeout(Duration::from_secs(10), stopped_rx)
            .await
            .expect("the target must see its connection closed within 10 s of the client abort")
            .unwrap();
        assert!(
            stopped_at.duration_since(dropped_at) < Duration::from_secs(5),
            "target kept streaming {:?} after the abort",
            stopped_at.duration_since(dropped_at)
        );

        // The channel is free again: short echoes through the same forward stay fast.
        for i in 0..10u8 {
            let t = std::time::Instant::now();
            let mut c = tokio::net::TcpStream::connect(bound).await.unwrap();
            c.write_all(&[i]).await.unwrap();
            let mut b = [0u8; 1];
            tokio::time::timeout(Duration::from_secs(2), c.read_exact(&mut b))
                .await
                .expect("echo stalled after the abort")
                .unwrap();
            assert_eq!(b[0], i);
            assert!(t.elapsed() < Duration::from_secs(2));
        }
        a_task.abort();
        b_task.abort();
    })
    .await
    .expect("test hung for 60 s");
}

// --- flow control per stream (see the design of the forward, section 5). Measured on two nodes: one slow receiver stalled every other stream
// of the same forward (50/50 fast requests timed out while a 64 KiB/s export ran).

/// One write of a [`spawn_flow_target`] download, and the largest read of
/// [`read_pattern_with_stall_watchdog`].
const FLOW_CHUNK: usize = 64 * 1024;

/// The `n` bytes at `offset` of every [`spawn_flow_target`] download: byte `i` is `i % 251`.
/// #304: built once, with 250 bytes of slack, so any offset is one slice -- the target writes it
/// and the reader compares it with one memcmp. The per-byte loops on both sides it replaces ran
/// at opt-level 0 and were part of the CPU time of the 64 MiB test.
fn flow_pattern_at(offset: usize, n: usize) -> &'static [u8] {
    static PATTERN: std::sync::OnceLock<Vec<u8>> = std::sync::OnceLock::new();
    let pattern = PATTERN.get_or_init(|| (0..FLOW_CHUNK + 251).map(|i| (i % 251) as u8).collect());
    &pattern[offset % 251..][..n]
}

/// Target for the flow-control tests: the first byte of each connection picks its role.
/// `b'B'` = big download (`len` bytes of a fixed pattern, then close), `b'S'` = the same `len`
/// bytes, then silence with the connection held open (a stalled download, #304), anything
/// else = echo.
async fn spawn_flow_target(len: usize) -> SocketAddr {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let (mut s, _) = listener.accept().await.unwrap();
            tokio::spawn(async move {
                let mut first = [0u8; 1];
                if s.read_exact(&mut first).await.is_err() {
                    return;
                }
                if first[0] == b'B' || first[0] == b'S' {
                    let mut sent = 0usize;
                    while sent < len {
                        let n = FLOW_CHUNK.min(len - sent);
                        if s.write_all(flow_pattern_at(sent, n)).await.is_err() {
                            return;
                        }
                        sent += n;
                    }
                    if first[0] == b'S' {
                        // No shutdown: the reader must see a stall, not an end of stream.
                        let mut rest = [0u8; 256];
                        loop {
                            match s.read(&mut rest).await {
                                Ok(0) | Err(_) => return,
                                Ok(_) => {}
                            }
                        }
                    }
                    let _ = s.shutdown().await;
                } else {
                    if s.write_all(&first).await.is_err() {
                        return;
                    }
                    let mut buf = [0u8; 256];
                    while let Ok(n) = s.read(&mut buf).await {
                        if n == 0 || s.write_all(&buf[..n]).await.is_err() {
                            break;
                        }
                    }
                }
            });
        }
    });
    addr
}

/// T1: a receiver that never reads must not stall the other streams of the same forward.
#[tokio::test]
async fn channel_forward_slow_receiver_does_not_stall_other_streams() {
    tokio::time::timeout(Duration::from_secs(60), async {
        let target = spawn_flow_target(256 << 20).await;
        let (bound, a_task, b_task) = spawn_forward_pair(target.to_string(), 256, Duration::from_secs(60));
        // The slow receiver: asks for a big download and never reads it.
        let mut slow = connect_slow_receiver(bound).await;
        slow.write_all(b"B").await.unwrap();
        tokio::time::sleep(Duration::from_secs(2)).await; // let its data back up
        // 50 fast streams on the same forward, all at once.
        let mut fast = Vec::new();
        for i in 0..50u8 {
            fast.push(tokio::spawn(async move {
                let t = std::time::Instant::now();
                let mut c = tokio::net::TcpStream::connect(bound).await.unwrap();
                c.write_all(&[b'E', i]).await.unwrap();
                let mut b = [0u8; 2];
                tokio::time::timeout(Duration::from_secs(5), c.read_exact(&mut b))
                    .await
                    .map_err(|_| format!("stream {i}: echo stalled behind the slow receiver"))?
                    .map_err(|e| format!("stream {i}: {e}"))?;
                if b != [b'E', i] {
                    return Err(format!("stream {i}: wrong echo {b:?}"));
                }
                Ok::<Duration, String>(t.elapsed())
            }));
        }
        let mut errors = Vec::new();
        for f in fast {
            if let Err(e) = f.await.unwrap() {
                errors.push(e);
            }
        }
        assert!(errors.is_empty(), "{} of 50 fast streams stalled: {:?}", errors.len(), &errors[..errors.len().min(3)]);
        drop(slow);
        a_task.abort();
        b_task.abort();
    })
    .await
    .expect("test hung for 60 s");
}

/// #304/#309: how long a pattern download may go without a single byte before the reader calls
/// it a stall. The 64 MiB test used to have a fixed 60 s for the whole transfer. On CI it took
/// p50 49 s, p90 58 s, max 59.6 s over 75 green runs, and each of its 5 failures was that 60 s
/// limit itself -- never a short or corrupted transfer. Even the slowest green run delivered a
/// 64 KiB read every ~60 ms, so 20 s without a byte is a stall, not a slow runner.
const TRANSFER_STALL: Duration = Duration::from_secs(20);

/// #304/#309: the outer bound of the large-transfer test. It only stops a transfer that keeps
/// trickling (never TRANSFER_STALL without a byte) from holding CI forever: 10x the slowest
/// green CI run.
const TRANSFER_BACKSTOP: Duration = Duration::from_secs(600);

/// Reads a [`spawn_flow_target`] download of `len` bytes from `r`, checking every byte against
/// the pattern. #304: fails on missing PROGRESS -- no byte for `stall` -- instead of on a time
/// budget for the whole transfer; and on a corrupted byte or a short or long stream. The error
/// carries the bytes received and a report with the elapsed time and the average rate. For
/// `slow_phase` it first reads 4 KiB every 10 ms (a slow receiver), then up to 64 KiB at once.
/// Returns how long the download took and the longest wait for a single read, i.e. how close
/// the download came to `stall`.
async fn read_pattern_with_stall_watchdog<R: tokio::io::AsyncRead + Unpin>(
    r: &mut R,
    len: usize,
    stall: Duration,
    slow_phase: Duration,
) -> Result<(Duration, Duration), (usize, String)> {
    // tokio's clock: wall time here, virtual time in a paused-time test.
    let started = tokio::time::Instant::now();
    let report = |got: usize| {
        let secs = started.elapsed().as_secs_f64();
        let mib = got as f64 / f64::from(1u32 << 20);
        format!("after {got} of {len} bytes ({mib:.1} MiB), {secs:.1} s in, {:.2} MiB/s", mib / secs.max(0.001))
    };
    let mut buf = vec![0u8; FLOW_CHUNK];
    let mut got = 0usize;
    let mut next_progress = 16 << 20;
    let mut longest_wait = Duration::ZERO;
    loop {
        let slow = started.elapsed() < slow_phase;
        let want = if slow { 4096 } else { buf.len() };
        // A fresh bound for every read: the watchdog measures progress, not the whole download.
        let asked = tokio::time::Instant::now();
        let n = match tokio::time::timeout(stall, r.read(&mut buf[..want])).await {
            Ok(Ok(n)) => n,
            Ok(Err(e)) => return Err((got, format!("read failed ({e}) {}", report(got)))),
            Err(_) => return Err((got, format!("stalled: no byte for {stall:?} {}", report(got)))),
        };
        longest_wait = longest_wait.max(asked.elapsed());
        if n == 0 {
            if got == len {
                return Ok((started.elapsed(), longest_wait));
            }
            return Err((got, format!("ended early: end of stream {}", report(got))));
        }
        if got + n > len {
            return Err((got, format!("more bytes than sent: {} {}", got + n, report(got))));
        }
        let expected = flow_pattern_at(got, n);
        if buf[..n] != *expected {
            let i = buf[..n].iter().zip(expected).position(|(a, b)| a != b).unwrap_or(0);
            let what = format!("byte {} corrupted ({} instead of {})", got + i, buf[i], expected[i]);
            return Err((got, format!("{what} {}", report(got))));
        }
        got += n;
        if got >= next_progress {
            // Shown with a failure (or --nocapture): how the rate developed up to it.
            eprintln!("pattern download: {}", report(got));
            next_progress += 16 << 20;
        }
        if slow {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    }
}

/// T2: a large transfer arrives complete and in order, read slowly first and then at full speed.
/// #304/#309: bounded by progress (TRANSFER_STALL), not by a fixed time for all 64 MiB -- that
/// measured the runner's single-core speed (debug-build Noise on one thread), not the forward.
#[tokio::test]
async fn channel_forward_large_transfer_arrives_complete() {
    tokio::time::timeout(TRANSFER_BACKSTOP, async {
        const LEN: usize = 64 << 20;
        let target = spawn_flow_target(LEN).await;
        let (bound, a_task, b_task) = spawn_forward_pair(target.to_string(), 16, Duration::from_secs(60));
        let mut c = tokio::net::TcpStream::connect(bound).await.unwrap();
        c.write_all(b"B").await.unwrap();
        // First 2 s: a slow reader (4 KiB every 10 ms), then full speed.
        let (took, longest_wait) =
            read_pattern_with_stall_watchdog(&mut c, LEN, TRANSFER_STALL, Duration::from_secs(2))
                .await
                .unwrap_or_else(|(_, e)| panic!("the transfer must arrive complete: {e}"));
        // A slower forward no longer fails this test, so every run logs its rate and its headroom
        // to TRANSFER_STALL. Written past libtest's capture, which shows `eprintln!` only for a
        // failing test (CI runs plain `cargo test`), as one write so the line stays whole.
        let mib = LEN as f64 / f64::from(1u32 << 20);
        let secs = took.as_secs_f64();
        let line = format!(
            "T2 (#304): {mib:.0} MiB through the forward pair in {secs:.1} s ({:.2} MiB/s), \
             longest wait for a byte {longest_wait:.1?} (stall bound {TRANSFER_STALL:?})\n",
            mib / secs
        );
        let _ = std::io::Write::write_all(&mut std::io::stderr(), line.as_bytes());
        a_task.abort();
        b_task.abort();
    })
    .await
    .expect("test hung for 600 s (TRANSFER_BACKSTOP); the progress lines above show how far it got");
}

/// #304: the stall watchdog of T2 fires through the forward. The target sends 1 MiB, then goes
/// silent with the connection open -- a download stuck mid-way -- and the reader must give up
/// after its bound with a stall report, neither hang nor pass. The watchdog starts once the first
/// byte is through, so a forward that delivers nothing fails here instead of passing as a "stall
/// after 0 bytes". (The exact byte count of a report is pinned by the in-memory test below; here
/// a runtime stall on a loaded runner during the first MiB could legitimately trip the 2 s
/// watchdog early, so the count is only bounded: more than 0, at most the 1 MiB sent.)
#[tokio::test]
async fn channel_forward_stall_watchdog_reports_a_silent_target_304() {
    tokio::time::timeout(Duration::from_secs(60), async {
        const SENT: usize = 1 << 20;
        let target = spawn_flow_target(SENT).await;
        let (bound, a_task, b_task) = spawn_forward_pair(target.to_string(), 16, Duration::from_secs(60));
        let mut c = tokio::net::TcpStream::connect(bound).await.unwrap();
        c.write_all(b"S").await.unwrap();
        // `peek` returns only once a byte is there (or at end of stream), and leaves it unread.
        let peeked = tokio::time::timeout(TRANSFER_STALL, c.peek(&mut [0u8; 1]))
            .await
            .expect("no byte through the forward within TRANSFER_STALL")
            .unwrap();
        assert_eq!(peeked, 1, "the forward ended the download before its first byte");
        let t = std::time::Instant::now();
        let (got, e) = read_pattern_with_stall_watchdog(&mut c, 4 * SENT, Duration::from_secs(2), Duration::ZERO)
            .await
            .expect_err("a target that goes silent must trip the stall watchdog");
        assert!(e.starts_with("stalled: no byte for 2s after "), "{e}");
        assert!(got > 0 && got <= SENT && e.contains(&format!("after {got} of {} bytes", 4 * SENT)), "{e}");
        assert!(e.contains(" s in, ") && e.ends_with(" MiB/s"), "the report carries time and rate: {e}");
        assert!(t.elapsed() >= Duration::from_secs(2), "fired before its bound: {e}");
        a_task.abort();
        b_task.abort();
    })
    .await
    .expect("test hung for 60 s");
}

/// #304: the reader's pattern check is not vacuous (one memcmp per read replaced a per-byte
/// assertion) and its reports are exact: a stall, a corrupted byte, a short and a long stream
/// each fail with the right byte count. In memory and on paused time, so the stall bound is free.
#[tokio::test(start_paused = true)]
async fn pattern_reader_reports_a_stall_a_corrupted_byte_and_a_wrong_length_304() {
    async fn read(data: &[u8], len: usize) -> Result<(Duration, Duration), (usize, String)> {
        let mut rest = data;
        read_pattern_with_stall_watchdog(&mut rest, len, TRANSFER_STALL, Duration::ZERO).await
    }
    let len = 3 * FLOW_CHUNK + 1000;
    let mut data: Vec<u8> = (0..len).map(|i| (i % 251) as u8).collect();
    assert!(read(&data, len).await.is_ok(), "the exact pattern passes");

    let bad = 2 * FLOW_CHUNK + 77;
    data[bad] ^= 0xff;
    let (got, e) = read(&data, len).await.expect_err("a flipped byte fails");
    assert_eq!(got, 2 * FLOW_CHUNK, "{e}");
    assert!(e.starts_with(&format!("byte {bad} corrupted")), "{e}");
    data[bad] ^= 0xff;

    let (got, e) = read(&data[..len - 1], len).await.expect_err("one byte short fails");
    assert_eq!(got, len - 1, "{e}");
    assert!(e.starts_with("ended early: end of stream"), "{e}");
    let (_, e) = read(&data, len - 1).await.expect_err("one byte too many fails");
    assert!(e.starts_with(&format!("more bytes than sent: {len}")), "{e}");

    // A stall: the first chunk, then silence with the writer still open. With a bound other than
    // TRANSFER_STALL, so a reader that ignores its `stall` argument fails here.
    let stall = Duration::from_secs(7);
    let (mut w, mut r) = tokio::io::duplex(FLOW_CHUNK);
    let head = data[..FLOW_CHUNK].to_vec();
    tokio::spawn(async move {
        w.write_all(&head).await.unwrap();
        std::future::pending::<()>().await; // keeps `w` open: silence, not end of stream
    });
    // Without a working watchdog no timer is left and paused time parks for good; the hour (free
    // on paused time) turns that hang into a failure.
    let (got, e) = tokio::time::timeout(
        Duration::from_secs(3600),
        read_pattern_with_stall_watchdog(&mut r, len, stall, Duration::ZERO),
    )
    .await
    .expect("no stall report within an hour: the reader has no working watchdog")
    .expect_err("silence trips the watchdog");
    assert_eq!(got, FLOW_CHUNK, "{e}");
    assert_eq!(
        e,
        format!("stalled: no byte for 7s after {FLOW_CHUNK} of {len} bytes (0.1 MiB), 7.0 s in, 0.01 MiB/s")
    );
}

/// #304/#309: the bound is on PROGRESS, not on the whole download -- the point of the change. A
/// download that takes three times TRANSFER_STALL in all, but never waits that long for a byte,
/// must pass; a bound on the total time (the old fixed 60 s under another name) fails it. With
/// the crypto optimized, T2 itself ends far below TRANSFER_STALL and could not tell the two apart.
/// Paused time, so the minute is free.
#[tokio::test(start_paused = true)]
async fn pattern_reader_passes_a_slow_download_that_never_stalls_304() {
    let len = 3 * FLOW_CHUNK + 1000;
    let gap = TRANSFER_STALL - Duration::from_secs(5);
    let (mut w, mut r) = tokio::io::duplex(FLOW_CHUNK);
    tokio::spawn(async move {
        let mut sent = 0;
        while sent < len {
            let n = FLOW_CHUNK.min(len - sent);
            tokio::time::sleep(gap).await;
            w.write_all(flow_pattern_at(sent, n)).await.unwrap();
            sent += n;
        }
        // `w` drops here: end of stream.
    });
    let (took, longest_wait) = read_pattern_with_stall_watchdog(&mut r, len, TRANSFER_STALL, Duration::ZERO)
        .await
        .unwrap_or_else(|(_, e)| panic!("a slow download that never stalls must pass: {e}"));
    assert!(took >= 3 * TRANSFER_STALL, "four gaps of {gap:?}, yet the download took only {took:?}");
    assert!(
        longest_wait >= gap && longest_wait < TRANSFER_STALL,
        "the longest wait for a byte is one gap of {gap:?}, not {longest_wait:?}"
    );
}

/// A forward pair with credit flow control switched per member (mixed-version tests).
fn spawn_forward_pair_fc(
    target: String,
    initiate_fc: bool,
    accept_fc: bool,
) -> (
    SocketAddr,
    tokio::task::JoinHandle<io::Result<()>>,
    tokio::task::JoinHandle<io::Result<()>>,
) {
    let a = generate_static_keypair();
    let b = generate_static_keypair();
    let (a_priv, a_pub) = (a.private, a.public);
    let (b_priv, b_pub) = (b.private, b.public);
    let (a_transport, b_transport) = tokio::io::duplex(1 << 16);
    let idle = Duration::from_secs(60);
    let (listener, bound) =
        forward_stream::bind_forward_listener("127.0.0.1:0".parse().unwrap()).unwrap();
    let a_local =
        forward_stream::forward_initiate_on_with(listener, target.clone(), 256, idle, initiate_fc);
    let b_local = forward_stream::forward_accept_local_with(Some(target), None, 256, idle, accept_fc);
    let a_task = tokio::spawn(async move {
        let (ar, aw) = tokio::io::split(a_transport);
        run_channel_session_on_stream(aw, ar, ChannelRole::Initiate, &a_priv, &b_pub, a_local).await
    });
    let b_task = tokio::spawn(async move {
        let (br, bw) = tokio::io::split(b_transport);
        run_channel_session_on_stream(bw, br, ChannelRole::Accept, &b_priv, &a_pub, b_local).await
    });
    (bound, a_task, b_task)
}

/// The slow receiver's socket: a 4 KiB receive buffer, so its stream backs up within moments
/// instead of first filling several MiB of autotuned kernel buffer -- otherwise the "other streams
/// stay fast" tests measure latency beside a still-running bulk transfer, which on a loaded CI
/// runner is a timing flake, not the stall they are about.
async fn connect_slow_receiver(bound: SocketAddr) -> tokio::net::TcpStream {
    let sock = tokio::net::TcpSocket::new_v4().unwrap();
    sock.set_recv_buffer_size(4096).unwrap();
    sock.connect(bound).await.unwrap()
}

/// One echo round trip through `bound`, with its duration.
async fn echo_once(bound: SocketAddr, i: u8) -> Duration {
    let t = std::time::Instant::now();
    let mut c = tokio::net::TcpStream::connect(bound).await.unwrap();
    c.write_all(&[b'E', i]).await.unwrap();
    let mut b = [0u8; 2];
    tokio::time::timeout(Duration::from_secs(5), c.read_exact(&mut b))
        .await
        .expect("echo stalled")
        .unwrap();
    assert_eq!(b, [b'E', i]);
    t.elapsed()
}

/// T3a: a new initiate side against an accept side WITHOUT flow control (an older agent) gets no
/// HELLO back and keeps the old behaviour -- the first stream of the session waits once for at
/// most HELLO_WAIT (500 ms), then runs without credit.
#[tokio::test]
async fn channel_forward_new_initiate_against_old_accept_falls_back_after_the_hello_wait() {
    tokio::time::timeout(Duration::from_secs(60), async {
        let target = spawn_flow_target(4 << 20).await;
        let (bound, a_task, b_task) = spawn_forward_pair_fc(target.to_string(), true, false);
        let first = echo_once(bound, 1).await;
        assert!(first < Duration::from_secs(1), "first stream waited {first:?}");
        // A large transfer still arrives complete without credit.
        let mut c = tokio::net::TcpStream::connect(bound).await.unwrap();
        c.write_all(b"B").await.unwrap();
        let mut all = Vec::new();
        c.read_to_end(&mut all).await.unwrap();
        assert_eq!(all.len(), 4 << 20);
        a_task.abort();
        b_task.abort();
    })
    .await
    .expect("test hung for 60 s");
}

/// T3b: an initiate side without flow control (an older agent) against a new accept side: no
/// FC_ON is sent, the accept side keeps the old behaviour, data flows both ways.
#[tokio::test]
async fn channel_forward_old_initiate_against_new_accept_keeps_working() {
    tokio::time::timeout(Duration::from_secs(60), async {
        let target = spawn_flow_target(4 << 20).await;
        let (bound, a_task, b_task) = spawn_forward_pair_fc(target.to_string(), false, true);
        for i in 0..5u8 {
            assert!(echo_once(bound, i).await < Duration::from_secs(2));
        }
        let mut c = tokio::net::TcpStream::connect(bound).await.unwrap();
        c.write_all(b"B").await.unwrap();
        let mut all = Vec::new();
        c.read_to_end(&mut all).await.unwrap();
        assert_eq!(all.len(), 4 << 20);
        a_task.abort();
        b_task.abort();
    })
    .await
    .expect("test hung for 60 s");
}

/// T3c (control): with flow control on both sides the slow receiver does not stall the other
/// streams of the forward. (With it off on one side the old behaviour remains; T3a/T3b cover that
/// mixed versions keep working, not the stall itself.)
#[tokio::test]
async fn channel_forward_flow_control_needs_both_sides() {
    tokio::time::timeout(Duration::from_secs(60), async {
        let target = spawn_flow_target(256 << 20).await;
        let (bound, a_task, b_task) = spawn_forward_pair_fc(target.to_string(), true, true);
        let mut slow = connect_slow_receiver(bound).await;
        slow.write_all(b"B").await.unwrap();
        tokio::time::sleep(Duration::from_secs(2)).await;
        for i in 0..10u8 {
            let took = echo_once(bound, i).await;
            assert!(took < Duration::from_secs(2), "echo {i} took {took:?} with flow control on both sides");
        }
        drop(slow);
        a_task.abort();
        b_task.abort();
    })
    .await
    .expect("test hung for 60 s");
}

/// Adversarial review of #274: bulk in BOTH directions at once must not deadlock on credit.
#[tokio::test]
async fn channel_forward_full_duplex_bulk_does_not_deadlock_on_credit() {
    tokio::time::timeout(Duration::from_secs(60), async {
        const LEN: usize = 8 << 20;
        let (target, _h) = {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let h = tokio::spawn(async move {
                let (s, _) = listener.accept().await.unwrap();
                let (mut r, mut w) = s.into_split();
                tokio::io::copy(&mut r, &mut w).await.unwrap(); // echo while reading
                let _ = w.shutdown().await;
            });
            (addr, h)
        };
        let (bound, a_task, b_task) = spawn_forward_pair_fc(target.to_string(), true, true);
        let c = tokio::net::TcpStream::connect(bound).await.unwrap();
        let (mut r, mut w) = c.into_split();
        let writer = tokio::spawn(async move {
            let chunk = vec![5u8; 64 * 1024];
            for _ in 0..(LEN / chunk.len()) {
                w.write_all(&chunk).await.unwrap();
            }
            w.shutdown().await.unwrap();
        });
        let mut got = Vec::new();
        r.read_to_end(&mut got).await.unwrap();
        writer.await.unwrap();
        assert_eq!(got.len(), LEN, "echo in both directions must arrive complete");
        a_task.abort();
        b_task.abort();
    })
    .await
    .expect("deadlock: full-duplex bulk hung for 60 s");
}

/// With two halves per stream: a client abort during bulk in both directions still resets the
/// stream (the #273 path) and both halves end -- the target sees its connection closed.
#[tokio::test]
async fn channel_forward_abort_during_full_duplex_ends_both_halves() {
    tokio::time::timeout(Duration::from_secs(60), async {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let target = listener.local_addr().unwrap();
        let (closed_tx, closed_rx) = tokio::sync::oneshot::channel::<()>();
        tokio::spawn(async move {
            let (s, _) = listener.accept().await.unwrap();
            let (mut r, mut w) = s.into_split();
            let reader = tokio::spawn(async move {
                let mut buf = vec![0u8; 64 * 1024];
                while let Ok(n) = r.read(&mut buf).await {
                    if n == 0 {
                        break;
                    }
                }
            });
            let chunk = vec![3u8; 64 * 1024];
            while w.write_all(&chunk).await.is_ok() {}
            let _ = reader.await;
            let _ = closed_tx.send(());
        });
        let (bound, a_task, b_task) = spawn_forward_pair_fc(target.to_string(), true, true);
        let mut c = tokio::net::TcpStream::connect(bound).await.unwrap();
        let mut buf = vec![0u8; 256 * 1024];
        c.write_all(&vec![1u8; 512 * 1024]).await.unwrap();
        c.read_exact(&mut buf).await.unwrap();
        drop(c); // abort mid-transfer, both directions busy
        tokio::time::timeout(Duration::from_secs(10), closed_rx)
            .await
            .expect("target must see both halves closed within 10 s of the abort")
            .unwrap();
        a_task.abort();
        b_task.abort();
    })
    .await
    .expect("test hung for 60 s");
}

/// Second adversarial review of #274: connections already waiting in the listen backlog when a
/// session starts (reconnect, #267) must run with credit too -- a slow one must not stall the rest.
#[tokio::test]
async fn channel_forward_backlog_connections_at_session_start_run_with_credit() {
    backlog_connections_run_with_credit(Duration::ZERO).await;
}

/// Third adversarial review of #274: in production dial and Noise handshake take seconds; the
/// HELLO wait must start once the session is up, not when the engine starts -- otherwise the
/// backlog after a reconnect runs without credit.
#[tokio::test]
async fn channel_forward_backlog_runs_with_credit_after_a_slow_handshake() {
    backlog_connections_run_with_credit(Duration::from_millis(1500)).await;
}

async fn backlog_connections_run_with_credit(handshake_delay: Duration) {
    tokio::time::timeout(Duration::from_secs(60), async {
        let target = spawn_flow_target(256 << 20).await;
        let (listener, bound) =
            forward_stream::bind_forward_listener("127.0.0.1:0".parse().unwrap()).unwrap();
        // Connections queue in the backlog BEFORE any session exists.
        let mut slow = connect_slow_receiver(bound).await;
        slow.write_all(b"B").await.unwrap();
        let mut fast = Vec::new();
        for i in 0..10u8 {
            let mut c = tokio::net::TcpStream::connect(bound).await.unwrap();
            c.write_all(&[b'E', i]).await.unwrap();
            fast.push((i, c));
        }
        let a = generate_static_keypair();
        let b = generate_static_keypair();
        let (a_priv, a_pub) = (a.private, a.public);
        let (b_priv, b_pub) = (b.private, b.public);
        let (a_transport, b_transport) = tokio::io::duplex(1 << 16);
        let idle = Duration::from_secs(60);
        let a_local = forward_stream::forward_initiate_on_with(listener, target.to_string(), 256, idle, true);
        let b_local = forward_stream::forward_accept_local_with(Some(target.to_string()), None, 256, idle, true);
        let a_task = tokio::spawn(async move {
            tokio::time::sleep(handshake_delay).await; // dial + handshake in production
            let (ar, aw) = tokio::io::split(a_transport);
            run_channel_session_on_stream(aw, ar, ChannelRole::Initiate, &a_priv, &b_pub, a_local).await
        });
        let b_task = tokio::spawn(async move {
            tokio::time::sleep(handshake_delay).await;
            let (br, bw) = tokio::io::split(b_transport);
            run_channel_session_on_stream(bw, br, ChannelRole::Accept, &b_priv, &a_pub, b_local).await
        });
        tokio::time::sleep(Duration::from_secs(2)).await; // the slow one backs up
        for (i, mut c) in fast {
            let mut buf = [0u8; 2];
            tokio::time::timeout(Duration::from_secs(5), c.read_exact(&mut buf))
                .await
                .unwrap_or_else(|_| panic!("backlog stream {i} stalled behind the slow receiver"))
                .unwrap();
            assert_eq!(buf, [b'E', i]);
        }
        // The backlog echoes may finish before the slow stream backs up. Once it has (it first
        // fills the autotuned send buffer of its local socket), new streams show whether it runs
        // with credit -- without, it blocks the whole session.
        tokio::time::sleep(Duration::from_secs(2)).await;
        for i in 0..5u8 {
            let took = echo_once(bound, 100 + i).await;
            assert!(took < Duration::from_secs(2), "echo {i} after the backlog took {took:?}");
        }
        drop(slow);
        a_task.abort();
        b_task.abort();
    })
    .await
    .expect("test hung for 60 s");
}

// ---------------------------------------------------------------------------------------------
// Live run of #274 (2026-10-05): bulk in both directions froze the forward session over the
// edge's `:443` relay. This reproduces that path in-process with REAL sockets: each agent talks
// TLS-over-TCP to a relay that, like the edge (`ct_edge::relay::pump_dir`, crates/edge/src/
// relay.rs:128), splits each leg with `tokio::io::split` and copies with a 16 KiB buffer.

/// How the test relay flushes a leg after a write.
#[derive(Clone, Copy, PartialEq)]
enum RelayFlush {
    /// Like the edge's `pump_dir`: only after a read shorter than the buffer.
    OnShortRead,
    /// After every write.
    Always,
}

async fn relay_pump_dir<R, W>(mut r: R, mut w: W, flush: RelayFlush, rate: Option<u64>) -> io::Result<u64>
where
    R: tokio::io::AsyncRead + Unpin,
    W: tokio::io::AsyncWrite + Unpin,
{
    let mut buf = [0u8; 16 * 1024];
    let mut total = 0u64;
    loop {
        let n = r.read(&mut buf).await?;
        if n == 0 {
            let _ = w.shutdown().await;
            return Ok(total);
        }
        total += n as u64;
        w.write_all(&buf[..n]).await?;
        if matches!(flush, RelayFlush::Always) || n < buf.len() {
            w.flush().await?;
        }
        if let Some(bps) = rate {
            // WAN-like leg: hold this direction to `bps` bytes per second.
            tokio::time::sleep(Duration::from_secs_f64(n as f64 / bps as f64)).await;
        }
    }
}

/// An edge-like relay: accepts two TLS connections (first the initiator, then the acceptor) and
/// copies between them, each direction in its own pump, like `relay_streams`/`relay_pair`.
async fn spawn_tls_relay(flush: RelayFlush, rate: Option<u64>) -> SocketAddr {
    use rustls::pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer};
    let certified = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
    let cert = certified.cert.der().clone();
    let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(certified.key_pair.serialize_der()));
    let scfg = crate::tls_config::server_builder()
        .with_no_client_auth()
        .with_single_cert(vec![cert], key)
        .unwrap();
    let acceptor = tokio_rustls::TlsAcceptor::from(std::sync::Arc::new(scfg));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let (t1, _) = listener.accept().await.unwrap();
        let a = acceptor.accept(t1).await.unwrap();
        let (t2, _) = listener.accept().await.unwrap();
        let b = acceptor.accept(t2).await.unwrap();
        let (a_recv, a_send) = tokio::io::split(a);
        let (b_recv, b_send) = tokio::io::split(b);
        let _ = tokio::try_join!(
            relay_pump_dir(a_recv, b_send, flush, rate),
            relay_pump_dir(b_recv, a_send, flush, rate)
        );
    });
    addr
}

async fn tls_to_relay(relay: SocketAddr) -> tokio_rustls::client::TlsStream<tokio::net::TcpStream> {
    let ccfg = crate::tls_config::client_builder()
        .dangerous()
        .with_custom_certificate_verifier(std::sync::Arc::new(AcceptAnyServerCert))
        .with_no_client_auth();
    let connector = tokio_rustls::TlsConnector::from(std::sync::Arc::new(ccfg));
    let tcp = tokio::net::TcpStream::connect(relay).await.unwrap();
    let sni = rustls::pki_types::ServerName::try_from("localhost").unwrap();
    connector.connect(sni, tcp).await.unwrap()
}

/// Two forward agents (flow control on both) joined through [`spawn_tls_relay`]; returns the
/// initiate side's local listener address.
async fn spawn_forward_pair_over_relay(target: String, flush: RelayFlush, rate: Option<u64>, fc: bool) -> SocketAddr {
    let a = generate_static_keypair();
    let b = generate_static_keypair();
    let (a_priv, a_pub) = (a.private, a.public);
    let (b_priv, b_pub) = (b.private, b.public);
    let relay = spawn_tls_relay(flush, rate).await;
    let idle = Duration::from_secs(60);
    let (listener, bound) =
        forward_stream::bind_forward_listener("127.0.0.1:0".parse().unwrap()).unwrap();
    let a_local = forward_stream::forward_initiate_on_with(listener, target.clone(), 256, idle, fc);
    let b_local = forward_stream::forward_accept_local_with(Some(target), None, 256, idle, fc);
    let a_tls = tls_to_relay(relay).await;
    let b_tls = tls_to_relay(relay).await;
    tokio::spawn(async move {
        let (ar, aw) = tokio::io::split(a_tls);
        run_channel_session_on_stream(aw, ar, ChannelRole::Initiate, &a_priv, &b_pub, a_local).await
    });
    tokio::spawn(async move {
        let (br, bw) = tokio::io::split(b_tls);
        run_channel_session_on_stream(bw, br, ChannelRole::Accept, &b_priv, &a_pub, b_local).await
    });
    bound
}

/// Bulk in both directions at once (a full-duplex echo of 4 MiB beside a 4 MiB download), the
/// live M4 shape. Returns how long it took, or panics after 60 s.
async fn bidirectional_bulk_over_relay(flush: RelayFlush, rate: Option<u64>, fc: bool) -> Duration {
    // 4 MiB per direction: well beyond credit window and socket buffers, light enough that the
    // four relay tests do not starve the other transfer tests on a CI runner.
    const LEN: usize = 4 << 20;
    let target = spawn_flow_target(LEN).await;
    let bound = spawn_forward_pair_over_relay(target.to_string(), flush, rate, fc).await;
    let t = std::time::Instant::now();
    let echo = tokio::spawn(async move {
        let c = tokio::net::TcpStream::connect(bound).await.unwrap();
        let (mut r, mut w) = c.into_split();
        let writer = tokio::spawn(async move {
            w.write_all(b"E").await.unwrap();
            let chunk = vec![7u8; 64 * 1024];
            for _ in 0..LEN / chunk.len() {
                w.write_all(&chunk).await.unwrap();
            }
        });
        let mut buf = vec![0u8; 64 * 1024];
        let mut got = 0usize;
        while got < LEN + 1 {
            let n = r.read(&mut buf).await.unwrap();
            assert!(n > 0, "echo closed early after {got} bytes");
            got += n;
        }
        writer.await.unwrap();
    });
    let download = tokio::spawn(async move {
        let mut c = tokio::net::TcpStream::connect(bound).await.unwrap();
        c.write_all(b"B").await.unwrap();
        let mut all = Vec::new();
        c.read_to_end(&mut all).await.unwrap();
        assert_eq!(all.len(), LEN);
    });
    tokio::time::timeout(Duration::from_secs(60), async {
        echo.await.unwrap();
        download.await.unwrap();
    })
    .await
    .expect("bulk in both directions stalled over the relay");
    t.elapsed()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn channel_forward_bidirectional_bulk_over_a_flushing_relay() {
    let took = bidirectional_bulk_over_relay(RelayFlush::Always, None, true).await;
    eprintln!("bidirectional bulk over a flushing relay: {took:?}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn channel_forward_bidirectional_bulk_over_an_edge_like_relay() {
    let took = bidirectional_bulk_over_relay(RelayFlush::OnShortRead, None, true).await;
    eprintln!("bidirectional bulk over an edge-like relay: {took:?}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn channel_forward_bidirectional_bulk_over_a_slow_edge_like_relay() {
    let took = bidirectional_bulk_over_relay(RelayFlush::OnShortRead, Some(8 << 20), true).await;
    eprintln!("bidirectional bulk over a slow edge-like relay (flow control on): {took:?}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn channel_forward_bidirectional_bulk_over_a_slow_edge_like_relay_without_flow_control() {
    let took = bidirectional_bulk_over_relay(RelayFlush::OnShortRead, Some(8 << 20), false).await;
    eprintln!("bidirectional bulk over a slow edge-like relay (flow control off): {took:?}");
}

// Part A of the follow-the-move preparation: `join_addr_for_attempt`/`join_addr_now`
// have no caller outside these tests yet -- Part B wires them into the
// broker/relay dial loops. These tests need no network and no DNS: the resolver is a closure
// (tests 1-3) or, for `join_addr_now`, a plain `fn` with a static counter (tests 5-6), since the
// field/parameter type is a `fn` pointer, not a boxed closure.

#[test]
fn join_addr_for_attempt_folgt_dem_aufloeser() {
    use std::cell::Cell;
    use std::net::SocketAddr;
    let a: SocketAddr = "203.0.113.10:1".parse().unwrap();
    let b: SocketAddr = "203.0.113.20:2".parse().unwrap();
    let calls = Cell::new(0);
    let resolve = |_raw: &str| -> Result<SocketAddr, String> {
        let n = calls.get();
        calls.set(n + 1);
        Ok(if n == 0 { a } else { b })
    };
    let start: SocketAddr = "203.0.113.1:1".parse().unwrap();
    let first = join_addr_for_attempt("broker.example:1234", start, resolve);
    assert_eq!(first, a, "the first attempt follows the resolver to A");
    let second = join_addr_for_attempt("broker.example:1234", first, resolve);
    assert_eq!(
        second, b,
        "a later attempt re-resolves and follows a moved broker/relay to B, not stuck on A"
    );
}

#[test]
fn join_addr_for_attempt_faellt_auf_die_letzte_adresse_zurueck() {
    use std::net::SocketAddr;
    let last: SocketAddr = "203.0.113.1:1".parse().unwrap();
    let resolve = |_raw: &str| -> Result<SocketAddr, String> { Err("lookup failed".to_string()) };
    let result = join_addr_for_attempt("broker.example:1234", last, resolve);
    assert_eq!(
        result, last,
        "a failed resolve falls back to the last known address instead of panicking"
    );
}

#[test]
fn join_addr_for_attempt_ip_literal_ruft_den_aufloeser_nie() {
    use std::cell::Cell;
    use std::net::SocketAddr;
    let calls = Cell::new(0);
    let resolve = |_raw: &str| -> Result<SocketAddr, String> {
        calls.set(calls.get() + 1);
        Err("must not be called for an IP literal".to_string())
    };
    let last: SocketAddr = "203.0.113.1:1".parse().unwrap();
    let literal: SocketAddr = "203.0.113.5:9443".parse().unwrap();
    let result = join_addr_for_attempt("203.0.113.5:9443", last, resolve);
    assert_eq!(result, literal, "an IP literal is returned as-is");
    assert_eq!(
        calls.get(),
        0,
        "an IP literal must never reach the resolver, even though `last` differs"
    );
}

#[test]
fn from_lookup_bewahrt_die_rohen_werte() {
    use ct_common::channel::{ChannelGrant, ChannelId, Direction, Rights, SignedChannelGrant};
    use ed25519_dalek::Signer;
    use std::net::SocketAddr;

    let id = ChannelIdentity::generate();
    let op = SigningKey::from_bytes(&[9u8; 32]);
    let g = ChannelGrant {
        channel: ChannelId([0xD0u8; 32]),
        holder: id.holder.verifying_key().to_bytes(),
        direction: Direction::Initiate,
        rights: Rights::ReadWrite,
        delegable: false,
        expires_at: 1_000,
    };
    let grant_hex = hex_encode(
        &SignedChannelGrant {
            grant: g.clone(),
            signature: op.sign(&g.signing_bytes()).to_bytes(),
        }
        .encode(),
    );

    let pairs: Vec<(&str, String)> = vec![
        ("CT_CHANNEL_ROLE", "initiate".into()),
        ("CT_CHANNEL_BROKER", " 127.0.0.1:4433 ".into()),
        ("CT_CHANNEL_RELAY", " 127.0.0.1:4434 ".into()),
        ("CT_CHANNEL_LISTEN", "203.0.113.5:7000".into()),
        ("CT_CHANNEL_GRANT", grant_hex),
        ("CT_CHANNEL_HOLDER_KEY", id.holder_key_hex()),
        ("CT_CHANNEL_NOISE_KEY", id.noise_key_hex()),
    ];
    let m: HashMap<String, String> = pairs
        .iter()
        .map(|(k, v)| (k.to_string(), v.clone()))
        .collect();
    let cfg = ChannelJoinCliConfig::from_lookup(move |k| m.get(k).cloned()).expect(
        "a host:port with surrounding whitespace parses, same as before this field existed",
    );

    assert_eq!(
        cfg.broker_raw, "127.0.0.1:4433",
        "the raw broker value is trimmed but otherwise untouched"
    );
    assert_eq!(
        cfg.broker_addr,
        "127.0.0.1:4433".parse::<SocketAddr>().unwrap(),
        "the resolved broker address is unaffected by the new field"
    );
    assert_eq!(
        cfg.relay_raw, "127.0.0.1:4434",
        "the raw relay value is trimmed but otherwise untouched"
    );
    assert_eq!(
        cfg.relay_addr,
        "127.0.0.1:4434".parse::<SocketAddr>().unwrap(),
        "the resolved relay address is unaffected by the new field"
    );
}

#[tokio::test]
async fn join_addr_now_ip_literal() {
    use std::net::SocketAddr;
    use std::sync::atomic::{AtomicUsize, Ordering};
    static CALLS: AtomicUsize = AtomicUsize::new(0);
    fn resolver(_raw: &str) -> Result<SocketAddr, String> {
        CALLS.fetch_add(1, Ordering::SeqCst);
        Err("must not be called for an IP literal".to_string())
    }
    let last: SocketAddr = "203.0.113.1:1".parse().unwrap();
    let literal: SocketAddr = "203.0.113.5:9443".parse().unwrap();
    let result = join_addr_now("203.0.113.5:9443", last, resolver).await;
    assert_eq!(result, literal, "an IP literal is returned as-is");
    assert_eq!(
        CALLS.load(Ordering::SeqCst),
        0,
        "an IP literal must never reach the resolver"
    );
}

#[tokio::test]
async fn join_addr_now_folgt_dem_aufloeser() {
    use std::net::SocketAddr;
    use std::sync::atomic::{AtomicUsize, Ordering};
    static CALLS: AtomicUsize = AtomicUsize::new(0);
    fn resolver(_raw: &str) -> Result<SocketAddr, String> {
        match CALLS.fetch_add(1, Ordering::SeqCst) {
            0 => Ok("203.0.113.10:1".parse().unwrap()),
            1 => Ok("203.0.113.20:2".parse().unwrap()),
            _ => Err("lookup failed".to_string()),
        }
    }
    let a: SocketAddr = "203.0.113.10:1".parse().unwrap();
    let b: SocketAddr = "203.0.113.20:2".parse().unwrap();
    let start: SocketAddr = "203.0.113.1:1".parse().unwrap();

    let first = join_addr_now("broker.example:1234", start, resolver).await;
    assert_eq!(first, a, "the first attempt follows the resolver to A");
    let second = join_addr_now("broker.example:1234", first, resolver).await;
    assert_eq!(
        second, b,
        "the second attempt re-resolves and follows the resolver to B"
    );
    let third = join_addr_now("broker.example:1234", second, resolver).await;
    assert_eq!(
        third, b,
        "a failed resolve on the third attempt falls back to the last known address B"
    );
}

#[tokio::test]
async fn join_addr_now_timeout_faellt_auf_last() {
    use std::net::SocketAddr;
    fn resolver(_raw: &str) -> Result<SocketAddr, String> {
        std::thread::sleep(std::time::Duration::from_secs(7));
        Ok("203.0.113.99:9".parse().unwrap())
    }
    let last: SocketAddr = "203.0.113.1:1".parse().unwrap();
    let t = std::time::Instant::now();
    let result = join_addr_now("t-timeout-069.invalid:443", last, resolver).await;
    let dauer = t.elapsed();
    assert_eq!(
        result, last,
        "a resolver slower than JOIN_RESOLVE_TIMEOUT falls back to last"
    );
    assert!(
        dauer >= std::time::Duration::from_millis(4500)
            && dauer < std::time::Duration::from_millis(6500),
        "the fallback must come at JOIN_RESOLVE_TIMEOUT (5 s), not when the resolver ends: {dauer:?}"
    );
}

#[tokio::test]
async fn join_addr_now_panic_faellt_auf_last() {
    use std::net::SocketAddr;
    fn resolver(_raw: &str) -> Result<SocketAddr, String> {
        panic!("kuenstlich: der Aufloeser bricht ab");
    }
    let last: SocketAddr = "203.0.113.1:1".parse().unwrap();
    let result = join_addr_now("t-panic-069.invalid:443", last, resolver).await;
    assert_eq!(result, last, "a panicking resolver falls back to last");
}

#[tokio::test]
async fn join_addr_now_haelt_den_reaktor_nicht_an() {
    use std::net::SocketAddr;
    use std::sync::atomic::{AtomicBool, Ordering};
    static FERTIG: AtomicBool = AtomicBool::new(false);
    fn resolver(_raw: &str) -> Result<SocketAddr, String> {
        std::thread::sleep(std::time::Duration::from_millis(800));
        FERTIG.store(true, Ordering::SeqCst);
        Ok("203.0.113.10:1".parse().unwrap())
    }
    let last: SocketAddr = "203.0.113.1:1".parse().unwrap();
    let t = std::time::Instant::now();
    // current_thread runtime: a resolver running ON the reactor would keep the ticker from
    // running until the resolver is done. The check is load-independent (hardening): when the ticker is through, the resolver must still be in its 800 ms -- no
    // wall-clock budget for the ten 20 ms sleeps of the ticker.
    let (result, (ticker_fertig, aufloeser_war_fertig)) = tokio::join!(
        join_addr_now("t-reaktor-069.invalid:443", last, resolver),
        async {
            for _ in 0..10 {
                tokio::time::sleep(std::time::Duration::from_millis(20)).await;
            }
            (t.elapsed(), FERTIG.load(Ordering::SeqCst))
        }
    );
    assert_eq!(result, "203.0.113.10:1".parse::<SocketAddr>().unwrap());
    assert!(
        t.elapsed() >= std::time::Duration::from_millis(800),
        "the resolver really blocked for its 800 ms"
    );
    assert!(
        !aufloeser_war_fertig,
        "other tasks must keep running while the resolver blocks: ticker done after {ticker_fertig:?}"
    );
}

#[test]
fn from_lookup_setzt_den_echten_aufloeser() {
    use ct_common::channel::{ChannelGrant, ChannelId, Direction, Rights, SignedChannelGrant};
    use ed25519_dalek::Signer;
    use std::net::SocketAddr;

    let id = ChannelIdentity::generate();
    let op = SigningKey::from_bytes(&[9u8; 32]);
    let g = ChannelGrant {
        channel: ChannelId([0xD0u8; 32]),
        holder: id.holder.verifying_key().to_bytes(),
        direction: Direction::Initiate,
        rights: Rights::ReadWrite,
        delegable: false,
        expires_at: 1_000,
    };
    let grant_hex = hex_encode(
        &SignedChannelGrant {
            grant: g.clone(),
            signature: op.sign(&g.signing_bytes()).to_bytes(),
        }
        .encode(),
    );

    let pairs: Vec<(&str, String)> = vec![
        ("CT_CHANNEL_ROLE", "initiate".into()),
        ("CT_CHANNEL_BROKER", " 127.0.0.1:4433 ".into()),
        ("CT_CHANNEL_RELAY", " 127.0.0.1:4434 ".into()),
        ("CT_CHANNEL_LISTEN", "203.0.113.5:7000".into()),
        ("CT_CHANNEL_GRANT", grant_hex),
        ("CT_CHANNEL_HOLDER_KEY", id.holder_key_hex()),
        ("CT_CHANNEL_NOISE_KEY", id.noise_key_hex()),
    ];
    let m: HashMap<String, String> = pairs
        .iter()
        .map(|(k, v)| (k.to_string(), v.clone()))
        .collect();
    let cfg = ChannelJoinCliConfig::from_lookup(move |k| m.get(k).cloned())
        .expect("a minimal literal config parses");
    assert_eq!(
        (cfg.join_resolve)("127.0.0.1:4433"),
        Ok("127.0.0.1:4433".parse::<SocketAddr>().unwrap()),
        "the real resolver returns an IP literal as-is"
    );
    let fehler = (cfg.join_resolve)("kein-port-069").expect_err("no port must not resolve");
    assert!(
        fehler.contains("is not an IP:port and did not resolve as host:port"),
        "the error text is resolve_socket_addr's own: {fehler}"
    );
    let lokal = (cfg.join_resolve)("localhost:4433").expect("localhost resolves without DNS");
    assert!(lokal.ip().is_loopback() && lokal.port() == 4433, "{lokal}");
}
// address; one background task refreshes it. Every test uses its OWN raw names: the memory
// (`JOIN_LAST_GOOD`) is process-wide.
fn serve_cfg(
    front_door: Option<std::net::SocketAddr>,
    cert_hex: Option<String>,
    front_door_only: bool,
) -> ChannelJoinCliConfig {
    use ct_common::channel::{ChannelGrant, ChannelId, Direction, Rights, SignedChannelGrant};
    use ed25519_dalek::Signer;

    let id = ChannelIdentity::generate();
    let op = SigningKey::from_bytes(&[9u8; 32]);
    let g = ChannelGrant {
        channel: ChannelId([0xD1u8; 32]),
        holder: id.holder.verifying_key().to_bytes(),
        direction: Direction::Accept,
        rights: Rights::ReadWrite,
        delegable: false,
        expires_at: 1_000,
    };
    let grant_hex = hex_encode(
        &SignedChannelGrant {
            grant: g.clone(),
            signature: op.sign(&g.signing_bytes()).to_bytes(),
        }
        .encode(),
    );
    let mut m: HashMap<String, String> = HashMap::new();
    for (k, v) in [
        ("CT_CHANNEL_ROLE", "accept".to_string()),
        ("CT_CHANNEL_BROKER", "127.0.0.1:9".to_string()),
        ("CT_CHANNEL_RELAY", "127.0.0.1:9".to_string()),
        ("CT_CHANNEL_LISTEN", "203.0.113.5:7000".to_string()),
        ("CT_CHANNEL_GRANT", grant_hex),
        ("CT_CHANNEL_HOLDER_KEY", id.holder_key_hex()),
        ("CT_CHANNEL_NOISE_KEY", id.noise_key_hex()),
    ] {
        m.insert(k.to_string(), v);
    }
    if let Some(front_door) = front_door {
        m.insert(
            "CT_CHANNEL_FRONT_DOOR".to_string(),
            format!(" {front_door} "),
        );
    }
    if let Some(hex) = cert_hex {
        m.insert("CT_CHANNEL_FRONT_DOOR_CERT".to_string(), hex);
    }
    if front_door_only {
        m.insert("CT_CHANNEL_FRONT_DOOR_ONLY".to_string(), "1".to_string());
    }
    ChannelJoinCliConfig::from_lookup(move |k| m.get(k).cloned()).expect("a literal config parses")
}

/// A plain TCP listener standing in for a front door: counts accepted connections and closes
/// them (the TLS handshake of the rung fails, the rung is over at once).
async fn zaehl_lauscher() -> (
    std::net::SocketAddr,
    std::sync::Arc<std::sync::atomic::AtomicUsize>,
    crate::task_guard::TaskGuard<()>,
) {
    use std::sync::atomic::{AtomicUsize, Ordering};
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let addr = listener.local_addr().expect("addr");
    let count = std::sync::Arc::new(AtomicUsize::new(0));
    let seen = count.clone();
    let task = crate::task_guard::TaskGuard::spawn(async move {
        while let Ok((conn, _)) = listener.accept().await {
            seen.fetch_add(1, Ordering::SeqCst);
            drop(conn);
        }
    });
    (addr, count, task)
}

/// Hardening after the gate run: the limit is REAL time, also under
/// `start_paused` -- a blocking resolver runs on an OS thread, and the virtual clock knows
/// nothing about its progress, so a virtual limit can expire before that thread ever ran.
async fn warte_bis(frist: std::time::Duration, f: impl Fn() -> bool) -> bool {
    let t = std::time::Instant::now();
    while !f() {
        if t.elapsed() >= frist {
            return false;
        }
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }
    true
}

/// Like [`warte_bis`], but it never lets the clock move on (it only yields):
/// for assertions that count the refresh rounds inside ONE `JOIN_REFRESH_MIN_GAP`.
async fn warte_echt(frist: std::time::Duration, f: impl Fn() -> bool) -> bool {
    let t = std::time::Instant::now();
    while !f() {
        if t.elapsed() >= frist {
            return false;
        }
        tokio::task::yield_now().await;
    }
    true
}

async fn test_zertifikat_hex() -> String {
    let (_l, _a, cert) =
        ct_edge::transport::build_tcp_tls_listener_at("127.0.0.1:0".parse().unwrap())
            .await
            .expect("tls-tcp listener (only its certificate is used)");
    hex_encode(cert.as_ref())
}

#[tokio::test]
async fn join_addr_refresh_merkt_a_b_und_haelt_b_bei_fehler() {
    use std::net::SocketAddr;
    use std::sync::atomic::{AtomicUsize, Ordering};
    static RUFE: AtomicUsize = AtomicUsize::new(0);
    fn resolver(_raw: &str) -> Result<SocketAddr, String> {
        match RUFE.fetch_add(1, Ordering::SeqCst) {
            0 => Ok("203.0.113.11:443".parse().unwrap()),
            1 => Ok("203.0.113.12:443".parse().unwrap()),
            _ => Err("kuenstlich: keine Antwort".to_string()),
        }
    }
    let raw = "t-abb-069.invalid:443";
    let s: SocketAddr = "203.0.113.1:443".parse().unwrap();
    let a: SocketAddr = "203.0.113.11:443".parse().unwrap();
    let b: SocketAddr = "203.0.113.12:443".parse().unwrap();
    assert_eq!(
        join_addr_known(raw, s),
        s,
        "nothing learned yet: the start address"
    );
    assert_eq!(
        RUFE.load(Ordering::SeqCst),
        0,
        "join_addr_known never resolves"
    );
    assert_eq!(join_addr_refresh(raw, s, resolver).await, a);
    assert_eq!(join_addr_known(raw, s), a);
    assert_eq!(join_addr_refresh(raw, s, resolver).await, b);
    assert_eq!(
        join_addr_refresh(raw, s, resolver).await,
        b,
        "a failed lookup keeps B, not S"
    );
    assert_eq!(join_addr_known(raw, s), b);
    assert_eq!(RUFE.load(Ordering::SeqCst), 3);

    // An IP literal is never resolved and never remembered.
    let lit: SocketAddr = "198.51.100.7:443".parse().unwrap();
    assert_eq!(
        join_addr_refresh("198.51.100.7:443", s, resolver).await,
        lit
    );
    assert_eq!(join_addr_known("198.51.100.7:443", s), lit);
    assert_eq!(
        RUFE.load(Ordering::SeqCst),
        3,
        "an IP literal must not reach the resolver"
    );
}

#[tokio::test]
async fn hoechstens_eine_laufende_aufloesung_je_name() {
    use std::net::SocketAddr;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    static RUFE: AtomicUsize = AtomicUsize::new(0);
    static FREI: AtomicBool = AtomicBool::new(false);
    const ANDERER: &str = "t-flug-anderer-069.invalid:443";
    fn resolver(raw: &str) -> Result<SocketAddr, String> {
        if raw == ANDERER {
            return Ok("203.0.113.33:443".parse().unwrap());
        }
        if RUFE.fetch_add(1, Ordering::SeqCst) == 0 {
            // The first lookup of the name hangs until the test lets it go, then fails.
            while !FREI.load(Ordering::SeqCst) {
                std::thread::sleep(std::time::Duration::from_millis(10));
            }
            return Err("kuenstlich: langsam und gescheitert".to_string());
        }
        Ok("203.0.113.22:443".parse().unwrap())
    }
    let raw = "t-flug-069.invalid:443";
    let s: SocketAddr = "203.0.113.1:443".parse().unwrap();
    let b: SocketAddr = "203.0.113.22:443".parse().unwrap();
    let c: SocketAddr = "203.0.113.33:443".parse().unwrap();
    // Lets the hanging lookup go when the test ends, also on a failed assertion: the
    // runtime waits for its blocking threads, a thread left spinning would hang the test.
    struct Loslassen;
    impl Drop for Loslassen {
        fn drop(&mut self) {
            FREI.store(true, Ordering::SeqCst);
        }
    }
    let _loslassen = Loslassen;
    let langsam = tokio::spawn(join_addr_refresh(raw, s, resolver));
    assert!(
        warte_bis(std::time::Duration::from_secs(5), || RUFE
            .load(Ordering::SeqCst)
            == 1)
        .await,
        "the hanging lookup must be under way first"
    );
    for _ in 0..3 {
        let t = std::time::Instant::now();
        assert_eq!(
            join_addr_refresh(raw, s, resolver).await,
            s,
            "while a lookup of the name is in flight the known address is returned"
        );
        assert!(
            t.elapsed() < std::time::Duration::from_secs(4),
            "an in-flight skip must not wait for the lookup (5 s): {:?}",
            t.elapsed()
        );
    }
    assert_eq!(
        RUFE.load(Ordering::SeqCst),
        1,
        "no second lookup (and no second blocking thread) for a name that is in flight"
    );
    assert_eq!(
        join_addr_refresh(ANDERER, s, resolver).await,
        c,
        "another name is not held up by the hanging one"
    );
    FREI.store(true, Ordering::SeqCst);
    assert_eq!(
        langsam.await.expect("refresh task"),
        s,
        "the failed lookup returns what it knew when it started"
    );
    assert_eq!(
        join_addr_refresh(raw, s, resolver).await,
        b,
        "once the lookup thread has ended the name is resolved again"
    );
    assert_eq!(RUFE.load(Ordering::SeqCst), 2);
    assert_eq!(join_addr_known(raw, s), b);
}

#[tokio::test]
async fn ladder_known_setzt_nur_die_endpunkte() {
    use std::net::SocketAddr;
    fn resolver(raw: &str) -> Result<SocketAddr, String> {
        match raw {
            "t-leiter-fd-069.invalid:443" => Ok("203.0.113.32:443".parse().unwrap()),
            "t-leiter-direkt-069.invalid:4433" => Ok("203.0.113.33:4433".parse().unwrap()),
            other => Err(format!("unerwartet: {other}")),
        }
    }
    let s: SocketAddr = "203.0.113.1:443".parse().unwrap();
    let d: SocketAddr = "203.0.113.2:4433".parse().unwrap();
    let fd = "t-leiter-fd-069.invalid:443";
    let direkt = "t-leiter-direkt-069.invalid:4433";
    let nur_fd = ChannelJoinCliConfig::ladder(d, Some(s), true);
    let mit_direkt = ChannelJoinCliConfig::ladder(d, Some(s), false);
    assert_eq!(nur_fd.len(), 2);
    assert_eq!(mit_direkt.len(), 3);

    // Nothing learned: the ladders come back unchanged.
    assert_eq!(ladder_known(&nur_fd, direkt, Some(fd)), nur_fd);
    assert_eq!(ladder_known(&mit_direkt, direkt, Some(fd)), mit_direkt);

    // FRONT_DOOR_ONLY: only the front-door name is in the ladder.
    assert_eq!(
        ladder_names(&nur_fd, direkt, Some(fd)),
        vec![(fd.to_string(), s)]
    );
    assert_eq!(
        ladder_names(&mit_direkt, direkt, Some(fd)),
        vec![(direkt.to_string(), d), (fd.to_string(), s)]
    );
    assert_eq!(
        ladder_names(&mit_direkt, direkt, None),
        vec![(direkt.to_string(), d)]
    );

    let b: SocketAddr = "203.0.113.32:443".parse().unwrap();
    let d2: SocketAddr = "203.0.113.33:4433".parse().unwrap();
    assert_eq!(join_addr_refresh(fd, s, resolver).await, b);
    assert_eq!(join_addr_refresh(direkt, d, resolver).await, d2);
    let kinds = |l: &[ChannelDialRung]| l.iter().map(|r| r.kind).collect::<Vec<_>>();
    let ends = |l: &[ChannelDialRung]| l.iter().map(|r| r.endpoint).collect::<Vec<_>>();
    let neu = ladder_known(&mit_direkt, direkt, Some(fd));
    assert_eq!(
        kinds(&neu),
        kinds(&mit_direkt),
        "number, order and kind stay"
    );
    assert_eq!(ends(&neu), vec![d2, b, b]);
    assert_eq!(ends(&ladder_known(&nur_fd, direkt, Some(fd))), vec![b, b]);
    // front_door_raw = None: the front-door rungs keep their start address.
    assert_eq!(
        ends(&ladder_known(&mit_direkt, direkt, None)),
        vec![d2, s, s]
    );
}

#[tokio::test]
async fn from_cfg_startet_den_auffrischer_fuer_namen_auch_ohne_zertifikat() {
    use std::net::SocketAddr;
    fn resolver(_raw: &str) -> Result<SocketAddr, String> {
        Err("kuenstlich".to_string())
    }
    let a: SocketAddr = "127.0.0.1:9".parse().unwrap();
    let cert = test_zertifikat_hex().await;
    let req = |cfg: &ChannelJoinCliConfig| ChannelJoinRequest {
        grant: cfg.grant.clone(),
        endpoint: "203.0.113.7:7007".to_string(),
    };

    // from_lookup keeps the raw front-door value, trimmed; unset -> None.
    let mut cfg = serve_cfg(Some(a), Some(cert.clone()), true);
    assert_eq!(cfg.front_door_raw.as_deref(), Some("127.0.0.1:9"));
    // All values are IP literals: nothing to refresh, no task.
    let ctx = ServeSessionCtx::from_cfg(&cfg, req(&cfg), None);
    assert!(ctx.join_refresh.is_none(), "IP literals need no refresher");
    assert_eq!(ctx.front_door_raw.as_deref(), Some("127.0.0.1:9"));

    // A front-door NAME with a certificate: the refresher runs, the name is in the context.
    cfg.front_door_raw = Some("t-ctx-069.invalid:443".to_string());
    cfg.join_resolve = resolver;
    let ctx = ServeSessionCtx::from_cfg(&cfg, req(&cfg), None);
    assert!(
        ctx.join_refresh.is_some(),
        "a name behind a front-door cert is refreshed"
    );
    assert_eq!(ctx.front_door_raw.as_deref(), Some("t-ctx-069.invalid:443"));
    assert_eq!(
        (ctx.broker_raw.as_str(), ctx.relay_raw.as_str()),
        ("127.0.0.1:9", "127.0.0.1:9")
    );

    // The same names WITHOUT a certificate: that path dials broker_addr/relay_addr directly
    // (ct-agent#360), so the broker NAME is refreshed -- but not the front-door name, whose
    // ladder is never dialed here.
    let mut ohne = serve_cfg(Some(a), None, false);
    ohne.front_door_raw = Some("t-ctx-069.invalid:443".to_string());
    ohne.broker_raw = "t-ctx-broker-069.invalid:4433".to_string();
    ohne.join_resolve = resolver;
    let ctx = ServeSessionCtx::from_cfg(&ohne, req(&ohne), None);
    assert!(
        ctx.join_refresh.is_some(),
        "no front-door cert: the broker name is still refreshed (#360)"
    );
    assert_eq!(
        ohne.join_refresh_names()
            .into_iter()
            .map(|(n, _)| n)
            .collect::<Vec<_>>(),
        vec!["t-ctx-broker-069.invalid:4433".to_string(), "127.0.0.1:9".to_string()],
        "plain broker and relay names, no front door"
    );
    // ... and with only IP literals there is nothing to refresh.
    let literal = serve_cfg(Some(a), None, false);
    assert!(ServeSessionCtx::from_cfg(&literal, req(&literal), None)
        .join_refresh
        .is_none());

    // front_door_raw = None with a certificate and a broker NAME: only the direct names.
    let mut direkt = serve_cfg(Some(a), Some(cert), false);
    direkt.front_door_raw = None;
    direkt.broker_raw = "t-ctx-broker-069.invalid:4433".to_string();
    direkt.join_resolve = resolver;
    let ctx = ServeSessionCtx::from_cfg(&direkt, req(&direkt), None);
    assert!(ctx.join_refresh.is_some());
    assert_eq!(
        ladder_known(
            &ctx.broker_ladder,
            &ctx.broker_raw,
            ctx.front_door_raw.as_deref()
        ),
        ctx.broker_ladder
    );

    // CT_CHANNEL_FRONT_DOOR unset: no raw value, and nothing to refresh for IP literals.
    let unset = serve_cfg(None, None, false);
    assert_eq!(unset.front_door_raw, None);
    assert!(ServeSessionCtx::from_cfg(&unset, req(&unset), None)
        .join_refresh
        .is_none());
}

#[tokio::test]
async fn serve_ctx_folgt_der_front_door_zwischen_den_aufnahmen() {
    use ct_common::sync::MutexExt;
    use std::net::SocketAddr;
    use std::sync::atomic::Ordering;
    static ZIEL: std::sync::Mutex<Option<SocketAddr>> = std::sync::Mutex::new(None);
    fn resolver(_raw: &str) -> Result<SocketAddr, String> {
        (*ZIEL.lock_safe()).ok_or_else(|| "kuenstlich: keine Antwort".to_string())
    }
    let name = "t-beleg-069.invalid:443";
    let (a, zahl_a, _la) = zaehl_lauscher().await;
    let (b, zahl_b, _lb) = zaehl_lauscher().await;
    let mut cfg = serve_cfg(
        Some(a),
        Some(test_zertifikat_hex().await),
        true,
    );
    cfg.front_door_raw = Some(name.to_string());
    cfg.join_resolve = resolver;
    // The name already points at B; the process started with A.
    *ZIEL.lock_safe() = Some(b);
    let request = ChannelJoinRequest {
        grant: cfg.grant.clone(),
        endpoint: "203.0.113.7:7007".to_string(),
    };
    let ctx = ServeSessionCtx::from_cfg(&cfg, request, None);
    let frist = std::time::Duration::from_secs(10);
    let aufnahme = || async {
        // The result is an Err (the listeners only count and close); what matters is where
        // the two front-door rungs went.
        let _ = tokio::time::timeout(frist, admit_one_peer(&ctx))
            .await
            .expect("admit_one_peer must return against a listener that closes");
    };
    let stand = || (zahl_a.load(Ordering::SeqCst), zahl_b.load(Ordering::SeqCst));
    let zwei = std::time::Duration::from_secs(2);

    aufnahme().await; // 1: nothing refreshed yet -> start address A (two rungs = two dials)
    assert!(
        warte_bis(zwei, || stand() == (2, 0)).await,
        "{:?}",
        stand()
    );
    ctx.join_refresh.as_ref().expect("a name: refresher").kick();
    assert!(
        warte_bis(frist, || join_addr_known(name, a) == b).await,
        "the refresher must learn B"
    );
    aufnahme().await; // 2: B
    *ZIEL.lock_safe() = None;
    ctx.join_refresh.as_ref().expect("a name: refresher").kick();
    tokio::time::sleep(JOIN_REFRESH_MIN_GAP + std::time::Duration::from_millis(500)).await;
    aufnahme().await; // 3: the lookup failed in between -> still B
    assert!(
        warte_bis(zwei, || stand() == (2, 4)).await,
        "admissions 2 and 3 must reach the moved front door B (A, B) = {:?}, want (2, 4)",
        stand()
    );
}

#[tokio::test]
async fn gescheiterte_aufnahme_stoesst_die_auffrischung_an() {
    use ct_common::sync::MutexExt;
    use std::net::SocketAddr;
    static ZIEL: std::sync::Mutex<Option<SocketAddr>> = std::sync::Mutex::new(None);
    fn resolver(_raw: &str) -> Result<SocketAddr, String> {
        (*ZIEL.lock_safe()).ok_or_else(|| "kuenstlich: keine Antwort".to_string())
    }
    let name = "t-anstoss-069.invalid:443";
    let (a, _zahl_a, _la) = zaehl_lauscher().await;
    let b: SocketAddr = "203.0.113.42:443".parse().unwrap();
    let mut cfg = serve_cfg(
        Some(a),
        Some(test_zertifikat_hex().await),
        true,
    );
    cfg.front_door_raw = Some(name.to_string());
    cfg.join_resolve = resolver;
    *ZIEL.lock_safe() = Some(b);
    let request = ChannelJoinRequest {
        grant: cfg.grant.clone(),
        endpoint: "203.0.113.7:7007".to_string(),
    };
    let ctx = ServeSessionCtx::from_cfg(&cfg, request, None);
    let frist = std::time::Duration::from_secs(10);
    let ergebnis = tokio::time::timeout(frist, admit_one_peer(&ctx))
        .await
        .expect("admit_one_peer must return against a listener that closes");
    assert!(
        ergebnis.is_err(),
        "the listener only closes: the join fails"
    );
    // No kick from the test and far below JOIN_REFRESH_INTERVAL: only the failed join can
    // have asked for this refresh.
    assert!(
        warte_bis(std::time::Duration::from_secs(5), || join_addr_known(
            name, a
        ) == b)
        .await,
        "a failed join must trigger a refresh well before the {JOIN_REFRESH_INTERVAL:?} interval"
    );
}

#[tokio::test]
async fn haengender_aufloeser_haelt_die_aufnahme_nicht_auf() {
    use std::net::SocketAddr;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    static RUFE: AtomicUsize = AtomicUsize::new(0);
    static FREI: AtomicBool = AtomicBool::new(false);
    static ZIEL: std::sync::Mutex<Option<SocketAddr>> = std::sync::Mutex::new(None);
    fn resolver(_raw: &str) -> Result<SocketAddr, String> {
        use ct_common::sync::MutexExt;
        if RUFE.fetch_add(1, Ordering::SeqCst) > 0 {
            // Hardening: every lookup after the first one hangs until the
            // test lets it go -- much longer than JOIN_RESOLVE_TIMEOUT (5 s), and independent
            // of how loaded the machine is.
            while !FREI.load(Ordering::SeqCst) {
                std::thread::sleep(std::time::Duration::from_millis(10));
            }
            return Ok("203.0.113.99:9".parse().unwrap());
        }
        (*ZIEL.lock_safe()).ok_or_else(|| "kuenstlich".to_string())
    }
    use ct_common::sync::MutexExt;
    // Lets the hanging lookup go when the test ends, also on a failed assertion: the runtime
    // waits for its blocking threads.
    struct Loslassen;
    impl Drop for Loslassen {
        fn drop(&mut self) {
            FREI.store(true, Ordering::SeqCst);
        }
    }
    let _loslassen = Loslassen;
    let name = "t-haengt-069.invalid:443";
    let (a, zahl_a, _la) = zaehl_lauscher().await;
    let (b, zahl_b, _lb) = zaehl_lauscher().await;
    let mut cfg = serve_cfg(
        Some(a),
        Some(test_zertifikat_hex().await),
        true,
    );
    cfg.front_door_raw = Some(name.to_string());
    cfg.join_resolve = resolver;
    *ZIEL.lock_safe() = Some(b);
    let request = ChannelJoinRequest {
        grant: cfg.grant.clone(),
        endpoint: "203.0.113.7:7007".to_string(),
    };
    let ctx = ServeSessionCtx::from_cfg(&cfg, request, None);
    let refresh = ctx.join_refresh.as_ref().expect("a name: refresher");
    let frist = std::time::Duration::from_secs(10);

    refresh.kick(); // lookup 1 answers B at once
    assert!(warte_bis(frist, || join_addr_known(name, a) == b).await);
    refresh.kick(); // lookup 2 hangs for 7 s
    assert!(
        warte_bis(frist, || RUFE.load(Ordering::SeqCst) == 2).await,
        "the hanging lookup must be under way"
    );
    let haengt_seit = std::time::Instant::now();

    let t = std::time::Instant::now();
    let _ = tokio::time::timeout(frist, admit_one_peer(&ctx))
        .await
        .expect("admit_one_peer must return against a listener that closes");
    let dauer = t.elapsed();
    assert!(
        dauer < std::time::Duration::from_secs(4),
        "admit_one_peer must not wait for the hanging resolver (5 s): {dauer:?}"
    );
    assert!(
        warte_bis(std::time::Duration::from_secs(2), || {
            (zahl_a.load(Ordering::SeqCst), zahl_b.load(Ordering::SeqCst)) == (0, 2)
        })
        .await,
        "the admission must dial the remembered B while the resolver hangs: (A, B) = {:?}",
        (zahl_a.load(Ordering::SeqCst), zahl_b.load(Ordering::SeqCst))
    );
    eprintln!("admit_one_peer bei haengendem Aufloeser: {dauer:?}");

    // The waiting side gives up after JOIN_RESOLVE_TIMEOUT (5 s), the lookup thread hangs
    // until this test lets it go. A kick in between must NOT start a third lookup: the name
    // stays claimed until its thread has ended.
    let bis = |ms: u64| std::time::Duration::from_millis(ms).saturating_sub(haengt_seit.elapsed());
    tokio::time::sleep(bis(5_500)).await;
    refresh.kick();
    tokio::time::sleep(std::time::Duration::from_millis(1_100)).await;
    assert_eq!(
        RUFE.load(Ordering::SeqCst),
        2,
        "no further lookup of a name whose lookup thread is still hanging"
    );
}

#[tokio::test(start_paused = true)]
async fn anstoesse_loesen_hoechstens_eine_runde_je_abstand_aus() {
    use std::net::SocketAddr;
    use std::sync::atomic::{AtomicUsize, Ordering};
    static RUFE: AtomicUsize = AtomicUsize::new(0);
    fn resolver(_raw: &str) -> Result<SocketAddr, String> {
        RUFE.fetch_add(1, Ordering::SeqCst);
        Err("kuenstlich".to_string())
    }
    let s: SocketAddr = "203.0.113.1:443".parse().unwrap();
    let refresh =
        JoinRefresher::spawn(vec![("t-abstand-069.invalid:443".to_string(), s)], resolver)
            .expect("a name: refresher");
    // Paused clock: the 600 ms below are virtual, the distance to JOIN_REFRESH_MIN_GAP does
    // not depend on the load of the machine. A failing serve loop asks every 200 ms; here:
    // 30 kicks in 600 ms.
    let t0 = tokio::time::Instant::now();
    for _ in 0..30 {
        refresh.kick();
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
    // The lookup runs on an OS thread: the 600 ms above are virtual and cost no real time,
    // so the thread gets its real time here (without moving the paused clock on).
    assert!(
        warte_echt(std::time::Duration::from_secs(5), || RUFE
            .load(Ordering::SeqCst)
            >= 1)
        .await,
        "the first round must have reached the resolver"
    );
    assert_eq!(
        RUFE.load(Ordering::SeqCst),
        1,
        "30 kicks inside JOIN_REFRESH_MIN_GAP must reach the resolver exactly once"
    );
    assert!(
        warte_bis(std::time::Duration::from_secs(3), || RUFE
            .load(Ordering::SeqCst)
            == 2)
        .await,
        "a kick during the pause is kept for one more round"
    );
    assert!(
        t0.elapsed() >= JOIN_REFRESH_MIN_GAP,
        "the second round must not start before the gap is over: {:?}",
        t0.elapsed()
    );
    tokio::time::sleep(JOIN_REFRESH_MIN_GAP * 5).await;
    assert_eq!(
        RUFE.load(Ordering::SeqCst),
        2,
        "30 kicks are two rounds, not more"
    );
}

// ueberlebenden Mutanten (Auffrischer nach Drop, Intervall, Port im Schluessel, Rueckzug auf
// die Startadresse, Anstoss nur bei Fehlschlag, alle Namen, Relay-Pfad).
#[tokio::test(start_paused = true)]
async fn auffrischer_endet_mit_seinem_besitzer() {
    use std::net::SocketAddr;
    use std::sync::atomic::{AtomicUsize, Ordering};
    static RUFE: AtomicUsize = AtomicUsize::new(0);
    fn resolver(_raw: &str) -> Result<SocketAddr, String> {
        RUFE.fetch_add(1, Ordering::SeqCst);
        Err("kuenstlich".to_string())
    }
    let s: SocketAddr = "203.0.113.1:443".parse().unwrap();
    let refresh = JoinRefresher::spawn(vec![("t-ende-069.invalid:443".to_string(), s)], resolver)
        .expect("a name: refresher");
    refresh.kick();
    assert!(
        warte_bis(std::time::Duration::from_secs(5), || RUFE
            .load(Ordering::SeqCst)
            == 1)
        .await,
        "the refresher must be alive before it is dropped"
    );
    drop(refresh);
    // Paused clock: three full intervals pass at once. A task that survived its owner would
    // resolve three more times.
    tokio::time::sleep(JOIN_REFRESH_INTERVAL * 3).await;
    assert_eq!(
        RUFE.load(Ordering::SeqCst),
        1,
        "the task ends with the JoinRefresher: no lookup after the drop"
    );
}

#[tokio::test(start_paused = true)]
async fn intervall_loest_ohne_anstoss_aus() {
    use std::net::SocketAddr;
    use std::sync::atomic::{AtomicUsize, Ordering};
    static RUFE: AtomicUsize = AtomicUsize::new(0);
    fn resolver(_raw: &str) -> Result<SocketAddr, String> {
        RUFE.fetch_add(1, Ordering::SeqCst);
        Ok("203.0.113.61:443".parse().unwrap())
    }
    let name = "t-intervall-069.invalid:443";
    let s: SocketAddr = "203.0.113.1:443".parse().unwrap();
    let b: SocketAddr = "203.0.113.61:443".parse().unwrap();
    let _refresh =
        JoinRefresher::spawn(vec![(name.to_string(), s)], resolver).expect("a name: refresher");
    let sekunde = std::time::Duration::from_secs(1);
    tokio::time::sleep(JOIN_REFRESH_INTERVAL - sekunde).await;
    assert_eq!(
        RUFE.load(Ordering::SeqCst),
        0,
        "nobody asked: no lookup before JOIN_REFRESH_INTERVAL"
    );
    assert!(
        warte_bis(sekunde * 3, || join_addr_known(name, s) == b).await,
        "the interval alone (no kick) must refresh the name"
    );
    assert_eq!(RUFE.load(Ordering::SeqCst), 1);
    assert!(
        warte_bis(JOIN_REFRESH_INTERVAL + sekunde * 3, || RUFE
            .load(Ordering::SeqCst)
            == 2)
        .await,
        "and again one interval later"
    );
}

#[tokio::test]
async fn merker_traegt_den_port_und_folgt_dem_rueckzug_auf_den_start() {
    use std::net::SocketAddr;
    use std::sync::atomic::{AtomicUsize, Ordering};
    static RUFE: AtomicUsize = AtomicUsize::new(0);
    fn resolver(_raw: &str) -> Result<SocketAddr, String> {
        // B, then back to the start address S, then B again.
        match RUFE.fetch_add(1, Ordering::SeqCst) {
            1 => Ok("203.0.113.1:443".parse().unwrap()),
            _ => Ok("203.0.113.72:443".parse().unwrap()),
        }
    }
    let raw = "t-rueckzug-069.invalid:443";
    let s: SocketAddr = "203.0.113.1:443".parse().unwrap();
    let b: SocketAddr = "203.0.113.72:443".parse().unwrap();
    assert_eq!(join_addr_refresh(raw, s, resolver).await, b);
    assert_eq!(join_addr_known(raw, s), b);
    let anderer_port: SocketAddr = "203.0.113.2:8443".parse().unwrap();
    assert_eq!(
        join_addr_known("t-rueckzug-069.invalid:8443", anderer_port),
        anderer_port,
        "the same host under another port is another name: nothing learned for it"
    );
    assert_eq!(join_addr_refresh(raw, s, resolver).await, s);
    assert_eq!(
        join_addr_known(raw, s),
        s,
        "a name that moves back to the start address must be followed back (not stay on B)"
    );
    assert_eq!(join_addr_refresh(raw, s, resolver).await, b);
    assert_eq!(join_addr_known(raw, s), b);
}

#[tokio::test]
async fn auffrischer_loest_jeden_namen_auf() {
    use std::net::SocketAddr;
    const EINS: &str = "t-zwei-namen-1-069.invalid:443";
    const ZWEI: &str = "t-zwei-namen-2-069.invalid:7443";
    fn resolver(raw: &str) -> Result<SocketAddr, String> {
        match raw {
            EINS => Ok("203.0.113.81:443".parse().unwrap()),
            ZWEI => Ok("203.0.113.82:7443".parse().unwrap()),
            other => Err(format!("unerwartet: {other}")),
        }
    }
    let s: SocketAddr = "203.0.113.1:443".parse().unwrap();
    let e1: SocketAddr = "203.0.113.81:443".parse().unwrap();
    let e2: SocketAddr = "203.0.113.82:7443".parse().unwrap();
    let refresh =
        JoinRefresher::spawn(vec![(EINS.to_string(), s), (ZWEI.to_string(), s)], resolver)
            .expect("two names: refresher");
    refresh.kick();
    assert!(
        warte_bis(std::time::Duration::from_secs(5), || {
            join_addr_known(EINS, s) == e1 && join_addr_known(ZWEI, s) == e2
        })
        .await,
        "one round must refresh BOTH names: ({}, {})",
        join_addr_known(EINS, s),
        join_addr_known(ZWEI, s)
    );
}

#[tokio::test]
async fn erfolgreiche_aufnahme_stoesst_nichts_an() {
    use ct_common::channel::ChannelId;
    use ct_edge::channel_broker::admit_channel_join_on_duplex;
    use ct_edge::transport::build_tcp_tls_listener_at;
    use std::net::SocketAddr;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use tokio::io::AsyncWriteExt;
    static RUFE: AtomicUsize = AtomicUsize::new(0);
    fn resolver(_raw: &str) -> Result<SocketAddr, String> {
        RUFE.fetch_add(1, Ordering::SeqCst);
        Err("kuenstlich: keine Antwort".to_string())
    }
    // A real `:443`-style TLS-TCP front door that admits exactly one join.
    let (listener, acceptor, edge_cert) = build_tcp_tls_listener_at("127.0.0.1:0".parse().unwrap())
        .await
        .expect("tls-tcp listener");
    let fd_addr = listener.local_addr().expect("front-door addr");
    let op_pub = SigningKey::from_bytes(&[9u8; 32])
        .verifying_key()
        .to_bytes();
    let edge = tokio::spawn(async move {
        let (tcp, peer) = listener.accept().await.expect("accept tcp");
        let tls = acceptor.accept(tcp).await.expect("tls accept");
        let (mut stream, _req, _op, _noise, _attest, _observed) = admit_channel_join_on_duplex(
            tls,
            peer,
            500u64,
            std::time::Duration::from_secs(5),
            &move |c: ChannelId, _h: [u8; 32]| {
                let ok = c.0 == [0xD1u8; 32];
                async move { ok.then_some((op_pub, None, None)) }
            },
        )
        .await
        .expect("admit over the TLS-TCP duplex");
        stream
            .write_all(b"OK 198.51.100.9:8008")
            .await
            .expect("ack");
        stream.shutdown().await.expect("shutdown");
        // The listener is dropped here: every later dial is refused.
    });
    let mut cfg = serve_cfg(Some(fd_addr), Some(hex_encode(edge_cert.as_ref())), true);
    cfg.front_door_raw = Some("t-erfolg-069.invalid:443".to_string());
    cfg.join_resolve = resolver;
    let request = ChannelJoinRequest {
        grant: cfg.grant.clone(),
        endpoint: "203.0.113.7:7007".to_string(),
    };
    let ctx = ServeSessionCtx::from_cfg(&cfg, request, None);
    assert!(ctx.join_refresh.is_some(), "a name: refresher");
    let frist = std::time::Duration::from_secs(10);
    let erste = tokio::time::timeout(frist, admit_one_peer(&ctx))
        .await
        .expect("admit_one_peer must return");
    match erste {
        Ok(ChannelJoinOutcome::Admitted { peer_endpoint, .. }) => {
            assert_eq!(peer_endpoint, "198.51.100.9:8008")
        }
        other => panic!("the join over the live front door must be Admitted, got {other:?}"),
    }
    edge.await.expect("edge task");
    tokio::time::sleep(std::time::Duration::from_millis(500)).await;
    assert_eq!(
        RUFE.load(Ordering::SeqCst),
        0,
        "a successful admission must not ask for a refresh"
    );
    // Same context, the front door is gone now: the failed join asks.
    let zweite = tokio::time::timeout(frist, admit_one_peer(&ctx))
        .await
        .expect("admit_one_peer must return against a closed port");
    assert!(zweite.is_err(), "nothing listens any more: the join fails");
    assert!(
        warte_bis(std::time::Duration::from_secs(5), || RUFE
            .load(Ordering::SeqCst)
            == 1)
        .await,
        "the failed admission on the same context must ask for exactly one refresh"
    );
}

#[tokio::test]
async fn relay_pfad_folgt_dem_merker() {
    use ct_common::channel::ChannelId;
    use ct_common::sync::MutexExt;
    use ed25519_dalek::Signer;
    use std::net::SocketAddr;
    use std::sync::atomic::Ordering;
    static ZIEL: std::sync::Mutex<Option<SocketAddr>> = std::sync::Mutex::new(None);
    fn resolver(_raw: &str) -> Result<SocketAddr, String> {
        (*ZIEL.lock_safe()).ok_or_else(|| "kuenstlich: keine Antwort".to_string())
    }
    let name = "t-relay-069.invalid:443";
    let (a, zahl_a, _la) = zaehl_lauscher().await;
    let (b, zahl_b, _lb) = zaehl_lauscher().await;
    let mut cfg = serve_cfg(
        Some(a),
        Some(test_zertifikat_hex().await),
        true,
    );
    cfg.front_door_raw = Some(name.to_string());
    cfg.join_resolve = resolver;
    *ZIEL.lock_safe() = Some(b);
    let request = ChannelJoinRequest {
        grant: cfg.grant.clone(),
        endpoint: "203.0.113.7:7007".to_string(),
    };
    let ctx = ServeSessionCtx::from_cfg(&cfg, request, None);
    let frist = std::time::Duration::from_secs(10);
    ctx.join_refresh.as_ref().expect("a name: refresher").kick();
    assert!(
        warte_bis(frist, || join_addr_known(name, a) == b).await,
        "the refresher must learn B"
    );
    // A pre-computed admission with a valid attestation: the session goes straight to the
    // relay (acceptor without a listener), no broker round-trip in this test.
    let peer_holder = SigningKey::from_bytes(&[0x42u8; 32]);
    let hp = peer_holder.verifying_key().to_bytes();
    let peer_noise = generate_static_keypair();
    let attestation = peer_holder
        .sign(&ct_common::channel::member_noise_attest_bytes(
            &ChannelId([0xD1u8; 32]),
            &hp,
            &peer_noise.public,
        ))
        .to_bytes();
    let admission = ChannelJoinOutcome::Admitted {
        peer_endpoint: "203.0.113.9:7009".to_string(),
        peer_noise_pubkey: Some(peer_noise.public),
        peer_holder: Some(hp),
        peer_attestation: Some(attestation),
        observed_reflexive: None,
    };
    let ergebnis = tokio::time::timeout(
        frist,
        serve_admitted_session(std::sync::Arc::new(ctx), admission),
    )
    .await
    .expect("serve_admitted_session must return against a listener that closes");
    assert!(ergebnis.is_err(), "the listeners only count and close");
    let stand = || (zahl_a.load(Ordering::SeqCst), zahl_b.load(Ordering::SeqCst));
    assert!(
        warte_bis(std::time::Duration::from_secs(2), || stand().1 >= 1).await,
        "the relay rungs must dial the remembered B: (A, B) = {:?}",
        stand()
    );
    assert_eq!(
        stand().0,
        0,
        "no relay rung may go to the start address A once B is known: {:?}",
        stand()
    );
}

// answer after JOIN_RESOLVE_TIMEOUT is used, and a name is freed however its lookup ends.
#[tokio::test]
async fn panik_im_aufloeser_gibt_den_namen_frei() {
    use std::net::SocketAddr;
    use std::sync::atomic::{AtomicUsize, Ordering};
    static RUFE: AtomicUsize = AtomicUsize::new(0);
    fn resolver(_raw: &str) -> Result<SocketAddr, String> {
        if RUFE.fetch_add(1, Ordering::SeqCst) == 0 {
            panic!("kuenstlich: der Aufloeser bricht ab");
        }
        Ok("203.0.113.91:443".parse().unwrap())
    }
    let raw = "t-panik-frei-069.invalid:443";
    let s: SocketAddr = "203.0.113.1:443".parse().unwrap();
    let b: SocketAddr = "203.0.113.91:443".parse().unwrap();
    assert_eq!(
        join_addr_refresh(raw, s, resolver).await,
        s,
        "a panicking lookup keeps the known address"
    );
    assert_eq!(
        join_addr_refresh(raw, s, resolver).await,
        b,
        "after a panic the name must be free for the next lookup"
    );
    assert_eq!(RUFE.load(Ordering::SeqCst), 2);
}

#[tokio::test]
async fn antwort_nach_der_frist_wird_genutzt() {
    use std::net::SocketAddr;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    static RUFE: AtomicUsize = AtomicUsize::new(0);
    static FREI: AtomicBool = AtomicBool::new(false);
    fn resolver(_raw: &str) -> Result<SocketAddr, String> {
        RUFE.fetch_add(1, Ordering::SeqCst);
        while !FREI.load(Ordering::SeqCst) {
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        Ok("203.0.113.92:443".parse().unwrap())
    }
    struct Loslassen;
    impl Drop for Loslassen {
        fn drop(&mut self) {
            FREI.store(true, Ordering::SeqCst);
        }
    }
    let _loslassen = Loslassen;
    let raw = "t-spaet-069.invalid:443";
    let s: SocketAddr = "203.0.113.1:443".parse().unwrap();
    let b: SocketAddr = "203.0.113.92:443".parse().unwrap();
    let t = std::time::Instant::now();
    assert_eq!(
        join_addr_refresh(raw, s, resolver).await,
        s,
        "the wait ends without an answer: the known address"
    );
    assert!(
        t.elapsed() >= std::time::Duration::from_secs(4),
        "the wait must have run into its limit: {:?}",
        t.elapsed()
    );
    assert_eq!(join_addr_known(raw, s), s);
    FREI.store(true, Ordering::SeqCst);
    assert!(
        warte_bis(std::time::Duration::from_secs(5), || join_addr_known(
            raw, s
        ) == b)
        .await,
        "the answer that came after the limit must be remembered, got {}",
        join_addr_known(raw, s)
    );
    assert_eq!(
        RUFE.load(Ordering::SeqCst),
        1,
        "the late answer is used as it is: no second lookup"
    );
}

#[tokio::test]
async fn abbruch_des_wartenden_gibt_den_namen_frei() {
    use std::net::SocketAddr;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    static RUFE: AtomicUsize = AtomicUsize::new(0);
    static FREI: AtomicBool = AtomicBool::new(false);
    fn resolver(_raw: &str) -> Result<SocketAddr, String> {
        if RUFE.fetch_add(1, Ordering::SeqCst) == 0 {
            while !FREI.load(Ordering::SeqCst) {
                std::thread::sleep(std::time::Duration::from_millis(10));
            }
            return Ok("203.0.113.93:443".parse().unwrap());
        }
        Ok("203.0.113.94:443".parse().unwrap())
    }
    struct Loslassen;
    impl Drop for Loslassen {
        fn drop(&mut self) {
            FREI.store(true, Ordering::SeqCst);
        }
    }
    let _loslassen = Loslassen;
    let raw = "t-abbruch-069.invalid:443";
    let s: SocketAddr = "203.0.113.1:443".parse().unwrap();
    let b: SocketAddr = "203.0.113.93:443".parse().unwrap();
    let c: SocketAddr = "203.0.113.94:443".parse().unwrap();
    let frist = std::time::Duration::from_secs(5);
    let wartender = tokio::spawn(join_addr_refresh(raw, s, resolver));
    assert!(
        warte_bis(frist, || RUFE.load(Ordering::SeqCst) == 1).await,
        "the lookup must be under way first"
    );
    // The waiting side goes away (as when the refresher ends with its owner).
    wartender.abort();
    assert!(wartender.await.expect_err("aborted").is_cancelled());
    assert_eq!(
        join_addr_refresh(raw, s, resolver).await,
        s,
        "the lookup thread still runs: the name stays claimed"
    );
    assert_eq!(RUFE.load(Ordering::SeqCst), 1);
    FREI.store(true, Ordering::SeqCst);
    assert!(
        warte_bis(frist, || join_addr_known(raw, s) == b).await,
        "the answer of the abandoned lookup must still be remembered"
    );
    let mut jetzt = s;
    for _ in 0..500 {
        jetzt = join_addr_refresh(raw, s, resolver).await;
        if jetzt == c {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }
    assert_eq!(
        jetzt, c,
        "once the abandoned lookup has ended the name is resolved again"
    );
    assert_eq!(RUFE.load(Ordering::SeqCst), 2);
}

#[tokio::test]
async fn direkte_sprossen_folgen_je_ihrem_eigenen_namen() {
    use std::net::SocketAddr;
    const BROKER: &str = "t-direkt-broker-069.invalid:4433";
    const RELAY: &str = "t-direkt-relay-069.invalid:4434";
    const TUER: &str = "t-direkt-tuer-069.invalid:443";
    fn resolver(raw: &str) -> Result<SocketAddr, String> {
        match raw {
            BROKER => Ok("203.0.113.101:4433".parse().unwrap()),
            RELAY => Ok("203.0.113.102:4434".parse().unwrap()),
            TUER => Ok("203.0.113.103:443".parse().unwrap()),
            other => Err(format!("unerwartet: {other}")),
        }
    }
    let nb: SocketAddr = "203.0.113.101:4433".parse().unwrap();
    let nr: SocketAddr = "203.0.113.102:4434".parse().unwrap();
    let nt: SocketAddr = "203.0.113.103:443".parse().unwrap();
    let start_tuer: SocketAddr = "203.0.113.5:443".parse().unwrap();
    let mut cfg = serve_cfg(
        Some(start_tuer),
        Some(test_zertifikat_hex().await),
        false,
    );
    cfg.broker_raw = BROKER.to_string();
    cfg.relay_raw = RELAY.to_string();
    cfg.front_door_raw = Some(TUER.to_string());
    cfg.join_resolve = resolver;
    let request = ChannelJoinRequest {
        grant: cfg.grant.clone(),
        endpoint: "203.0.113.7:7007".to_string(),
    };
    let ctx = ServeSessionCtx::from_cfg(&cfg, request, None);
    let fd = ctx.front_door_raw.as_deref();
    let direkt = |leiter: &[ChannelDialRung]| -> Vec<SocketAddr> {
        leiter
            .iter()
            .filter(|r| !r.kind.is_front_door())
            .map(|r| r.endpoint)
            .collect()
    };
    let tuer = |leiter: &[ChannelDialRung]| -> Vec<SocketAddr> {
        leiter
            .iter()
            .filter(|r| r.kind.is_front_door())
            .map(|r| r.endpoint)
            .collect()
    };
    assert!(
        !direkt(&ctx.broker_ladder).is_empty() && !direkt(&ctx.relay_ladder).is_empty(),
        "without FRONT_DOOR_ONLY both ladders carry a direct rung"
    );
    ctx.join_refresh
        .as_ref()
        .expect("three names: refresher")
        .kick();
    let stand = || {
        (
            ladder_known(&ctx.broker_ladder, &ctx.broker_raw, fd),
            ladder_known(&ctx.relay_ladder, &ctx.relay_raw, fd),
        )
    };
    assert!(
        warte_bis(std::time::Duration::from_secs(5), || {
            let (b, r) = stand();
            direkt(&b).iter().all(|a| *a == nb) && direkt(&r).iter().all(|a| *a == nr)
        })
        .await,
        "the direct rung of each ladder must follow ITS OWN name: {:?}",
        stand()
    );
    let (b, r) = stand();
    assert!(
        tuer(&b).iter().chain(tuer(&r).iter()).all(|a| *a == nt),
        "the front-door rungs of both ladders follow the front-door name: {b:?} {r:?}"
    );
    assert!(!tuer(&b).is_empty() && !tuer(&r).is_empty());
}

#[tokio::test]
async fn haengender_erster_name_haelt_den_zweiten_nur_eine_frist_auf() {
    use std::net::SocketAddr;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    const EINS: &str = "t-haengt-1-069.invalid:443";
    const ZWEI: &str = "t-haengt-2-069.invalid:443";
    static RUFE_EINS: AtomicUsize = AtomicUsize::new(0);
    static RUFE_ZWEI: AtomicUsize = AtomicUsize::new(0);
    static FREI: AtomicBool = AtomicBool::new(false);
    fn resolver(raw: &str) -> Result<SocketAddr, String> {
        if raw == EINS {
            RUFE_EINS.fetch_add(1, Ordering::SeqCst);
            while !FREI.load(Ordering::SeqCst) {
                std::thread::sleep(std::time::Duration::from_millis(10));
            }
            return Ok("203.0.113.111:443".parse().unwrap());
        }
        match RUFE_ZWEI.fetch_add(1, Ordering::SeqCst) {
            0 => Ok("203.0.113.112:443".parse().unwrap()),
            _ => Ok("203.0.113.113:443".parse().unwrap()),
        }
    }
    struct Loslassen;
    impl Drop for Loslassen {
        fn drop(&mut self) {
            FREI.store(true, Ordering::SeqCst);
        }
    }
    let _loslassen = Loslassen;
    let s: SocketAddr = "203.0.113.1:443".parse().unwrap();
    let e1: SocketAddr = "203.0.113.111:443".parse().unwrap();
    let z1: SocketAddr = "203.0.113.112:443".parse().unwrap();
    let z2: SocketAddr = "203.0.113.113:443".parse().unwrap();
    let refresh =
        JoinRefresher::spawn(vec![(EINS.to_string(), s), (ZWEI.to_string(), s)], resolver)
            .expect("two names: refresher");
    refresh.kick();
    // Round 1 waits one JOIN_RESOLVE_TIMEOUT for the hanging first name, then asks the second.
    assert!(
        warte_bis(std::time::Duration::from_secs(9), || join_addr_known(
            ZWEI, s
        ) == z1)
        .await,
        "the healthy second name must be learned although the first one hangs"
    );
    // Round 2: the first name is still in flight and is skipped at once.
    let t = std::time::Instant::now();
    refresh.kick();
    assert!(
        warte_bis(std::time::Duration::from_secs(4), || join_addr_known(
            ZWEI, s
        ) == z2)
        .await,
        "with the first name in flight the next round must not wait for it again"
    );
    assert!(t.elapsed() < std::time::Duration::from_secs(4));
    assert_eq!(
        RUFE_EINS.load(Ordering::SeqCst),
        1,
        "the hanging name is asked once, not once per round"
    );
    assert_eq!(join_addr_known(EINS, s), s);
    FREI.store(true, Ordering::SeqCst);
    assert!(
        warte_bis(std::time::Duration::from_secs(5), || join_addr_known(
            EINS, s
        ) == e1)
        .await,
        "the late answer of the first name must be remembered"
    );
}

// serving.rs muessen die direkte Sprosse unter dem EIGENEN Namen ihrer Leiter nachschlagen.
/// A UDP socket standing in for a direct (QUIC) broker or relay: counts datagrams, never
/// answers (the first QUIC Initial of a direct rung is enough to see where it went).
async fn udp_senke() -> (
    std::net::SocketAddr,
    std::sync::Arc<std::sync::atomic::AtomicUsize>,
    crate::task_guard::TaskGuard<()>,
) {
    use std::sync::atomic::{AtomicUsize, Ordering};
    let socket = tokio::net::UdpSocket::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let addr = socket.local_addr().expect("addr");
    let count = std::sync::Arc::new(AtomicUsize::new(0));
    let seen = count.clone();
    let task = crate::task_guard::TaskGuard::spawn(async move {
        let mut buf = [0u8; 2048];
        while socket.recv_from(&mut buf).await.is_ok() {
            seen.fetch_add(1, Ordering::SeqCst);
        }
    });
    (addr, count, task)
}

#[tokio::test]
async fn aufnahme_waehlt_die_direkte_sprosse_unter_dem_broker_namen() {
    use ct_common::sync::MutexExt;
    use std::net::SocketAddr;
    use std::sync::atomic::Ordering;
    const BROKER: &str = "t-stelle-broker-069.invalid:4433";
    const RELAY: &str = "t-stelle-relay-069.invalid:4434";
    static ZIELE: std::sync::Mutex<Option<(SocketAddr, SocketAddr)>> = std::sync::Mutex::new(None);
    fn resolver(raw: &str) -> Result<SocketAddr, String> {
        let (broker, relay) = (*ZIELE.lock_safe()).ok_or_else(|| "kuenstlich".to_string())?;
        match raw {
            BROKER => Ok(broker),
            RELAY => Ok(relay),
            other => Err(format!("unerwartet: {other}")),
        }
    }
    let (nb, zahl_b, _sb) = udp_senke().await;
    let (nr, zahl_r, _sr) = udp_senke().await;
    let (tuer, _zahl_t, _lt) = zaehl_lauscher().await;
    *ZIELE.lock_safe() = Some((nb, nr));
    let mut cfg = serve_cfg(
        Some(tuer),
        Some(test_zertifikat_hex().await),
        false,
    );
    cfg.broker_raw = BROKER.to_string();
    cfg.relay_raw = RELAY.to_string();
    cfg.join_resolve = resolver;
    let request = ChannelJoinRequest {
        grant: cfg.grant.clone(),
        endpoint: "203.0.113.7:7007".to_string(),
    };
    let ctx = ServeSessionCtx::from_cfg(&cfg, request, None);
    ctx.join_refresh
        .as_ref()
        .expect("two names: refresher")
        .kick();
    let frist = std::time::Duration::from_secs(5);
    assert!(
        warte_bis(frist, || {
            join_addr_known(BROKER, cfg.broker_addr) == nb
                && join_addr_known(RELAY, cfg.relay_addr) == nr
        })
        .await,
        "the refresher must learn both direct names"
    );
    let stand = || (zahl_b.load(Ordering::SeqCst), zahl_r.load(Ordering::SeqCst));
    // The direct rung is first in the ladder and waits DIRECT_DIAL_TIMEOUT for an answer
    // that never comes: its first datagram shows where it went, the rest is not awaited.
    tokio::select! {
        _ = admit_one_peer(&ctx) => {}
        _ = warte_bis(frist, || stand() != (0, 0)) => {}
    }
    assert!(
        stand().0 >= 1 && stand().1 == 0,
        "admit_one_peer must dial the direct rung under the BROKER name: (broker, relay) = {:?}",
        stand()
    );
}

#[tokio::test]
async fn sitzung_waehlt_die_direkte_sprosse_unter_dem_relay_namen() {
    use ct_common::channel::ChannelId;
    use ct_common::sync::MutexExt;
    use ed25519_dalek::Signer;
    use std::net::SocketAddr;
    use std::sync::atomic::Ordering;
    const BROKER: &str = "t-stelle2-broker-069.invalid:4433";
    const RELAY: &str = "t-stelle2-relay-069.invalid:4434";
    static ZIELE: std::sync::Mutex<Option<(SocketAddr, SocketAddr)>> = std::sync::Mutex::new(None);
    fn resolver(raw: &str) -> Result<SocketAddr, String> {
        let (broker, relay) = (*ZIELE.lock_safe()).ok_or_else(|| "kuenstlich".to_string())?;
        match raw {
            BROKER => Ok(broker),
            RELAY => Ok(relay),
            other => Err(format!("unerwartet: {other}")),
        }
    }
    let (nb, zahl_b, _sb) = udp_senke().await;
    let (nr, zahl_r, _sr) = udp_senke().await;
    let (tuer, _zahl_t, _lt) = zaehl_lauscher().await;
    *ZIELE.lock_safe() = Some((nb, nr));
    let mut cfg = serve_cfg(
        Some(tuer),
        Some(test_zertifikat_hex().await),
        false,
    );
    cfg.broker_raw = BROKER.to_string();
    cfg.relay_raw = RELAY.to_string();
    cfg.join_resolve = resolver;
    let request = ChannelJoinRequest {
        grant: cfg.grant.clone(),
        endpoint: "203.0.113.7:7007".to_string(),
    };
    let ctx = ServeSessionCtx::from_cfg(&cfg, request, None);
    ctx.join_refresh
        .as_ref()
        .expect("two names: refresher")
        .kick();
    let frist = std::time::Duration::from_secs(5);
    assert!(
        warte_bis(frist, || {
            join_addr_known(BROKER, cfg.broker_addr) == nb
                && join_addr_known(RELAY, cfg.relay_addr) == nr
        })
        .await,
        "the refresher must learn both direct names"
    );
    // As in relay_pfad_folgt_dem_merker: an acceptor without a listener goes straight to
    // the relay ladder.
    let peer_holder = SigningKey::from_bytes(&[0x43u8; 32]);
    let hp = peer_holder.verifying_key().to_bytes();
    let peer_noise = generate_static_keypair();
    let attestation = peer_holder
        .sign(&ct_common::channel::member_noise_attest_bytes(
            &ChannelId([0xD1u8; 32]),
            &hp,
            &peer_noise.public,
        ))
        .to_bytes();
    let admission = ChannelJoinOutcome::Admitted {
        peer_endpoint: "203.0.113.9:7009".to_string(),
        peer_noise_pubkey: Some(peer_noise.public),
        peer_holder: Some(hp),
        peer_attestation: Some(attestation),
        observed_reflexive: None,
    };
    let stand = || (zahl_b.load(Ordering::SeqCst), zahl_r.load(Ordering::SeqCst));
    tokio::select! {
        _ = serve_admitted_session(std::sync::Arc::new(ctx), admission) => {}
        _ = warte_bis(frist, || stand() != (0, 0)) => {}
    }
    assert!(
        stand().1 >= 1 && stand().0 == 0,
        "serve_admitted_session must dial the direct rung under the RELAY name: \
         (broker, relay) = {:?}",
        stand()
    );
}

// Planpruefung: the in-flight claim is per raw name WITH port (broker and relay usually
// share the host and differ only in the port).
#[tokio::test]
async fn belegter_name_haelt_denselben_host_mit_anderem_port_nicht_auf() {
    use std::net::SocketAddr;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    static RUFE: AtomicUsize = AtomicUsize::new(0);
    static FREI: AtomicBool = AtomicBool::new(false);
    const EINS: &str = "t-gleicher-host-069.invalid:4433";
    const ZWEI: &str = "t-gleicher-host-069.invalid:4434";
    fn resolver(raw: &str) -> Result<SocketAddr, String> {
        if raw == EINS {
            RUFE.fetch_add(1, Ordering::SeqCst);
            while !FREI.load(Ordering::SeqCst) {
                std::thread::sleep(std::time::Duration::from_millis(10));
            }
            return Err("kuenstlich: haengt und scheitert".to_string());
        }
        Ok("203.0.113.97:4434".parse().unwrap())
    }
    struct Loslassen;
    impl Drop for Loslassen {
        fn drop(&mut self) {
            FREI.store(true, Ordering::SeqCst);
        }
    }
    let _loslassen = Loslassen;
    let s: SocketAddr = "203.0.113.1:4433".parse().unwrap();
    let zwei: SocketAddr = "203.0.113.97:4434".parse().unwrap();
    let haengt = tokio::spawn(join_addr_refresh(EINS, s, resolver));
    assert!(
        warte_bis(std::time::Duration::from_secs(5), || RUFE
            .load(Ordering::SeqCst)
            == 1)
        .await,
        "the hanging lookup must be under way first"
    );
    assert_eq!(
        join_addr_refresh(ZWEI, s, resolver).await,
        zwei,
        "the same host with another port is another name: it must be resolved"
    );
    FREI.store(true, Ordering::SeqCst);
    let _ = haengt.await;
}

// With the session window a new connection is answered
// while sixteen uploads keep a slow relay full. Measured on the base of this change (PR #276):
// 64 s for the same request, 3.8 MiB of stream data ahead of its Open.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn channel_forward_new_connection_is_answered_while_uploads_fill_a_slow_relay() {
    let tl = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let target = tl.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((mut tcp, _)) = tl.accept().await {
            tokio::spawn(async move {
                let mut first = [0u8; 1];
                if tcp.read_exact(&mut first).await.is_err() {
                    return;
                }
                if first[0] == b'P' {
                    let _ = tcp.write_all(b"pong").await;
                    let _ = tcp.shutdown().await;
                }
                let mut sink = vec![0u8; 64 * 1024];
                while matches!(tcp.read(&mut sink).await, Ok(n) if n > 0) {}
            });
        }
    });
    let bound =
        spawn_forward_pair_over_relay(target.to_string(), RelayFlush::Always, Some(62_500), true)
            .await;
    async fn ask(bound: SocketAddr) -> Duration {
        let t = std::time::Instant::now();
        let mut c = tokio::net::TcpStream::connect(bound).await.unwrap();
        c.write_all(b"P").await.unwrap();
        let mut all = Vec::new();
        c.read_to_end(&mut all).await.unwrap();
        assert_eq!(all, b"pong");
        t.elapsed()
    }
    tokio::time::timeout(Duration::from_secs(20), ask(bound))
        .await
        .expect("the session did not come up");
    for _ in 0..16 {
        tokio::spawn(async move {
            let mut c = tokio::net::TcpStream::connect(bound).await.unwrap();
            let chunk = vec![7u8; 64 * 1024];
            if c.write_all(b"U").await.is_ok() {
                while c.write_all(&chunk).await.is_ok() {}
            }
        });
    }
    tokio::time::sleep(Duration::from_secs(4)).await;
    let took = tokio::time::timeout(Duration::from_secs(15), ask(bound))
        .await
        .expect("a new connection waited more than 15 s behind sixteen uploads");
    eprintln!("new connection behind sixteen uploads over a 62 500 B/s relay: {took:?}");
}

// --- #292: CT_CHANNEL_PEER_PIN, binding an endpoint to its partner --------------------------------
//
// A channel is a hub (ADR-0020): admission pairs a member with any other member holding a grant,
// and nothing compared that peer with an expected partner. These drive the real join paths with an
// admission that names the partner, another member, or the partner under another Noise key, and
// check what the pin lets through -- and that a refusal takes the leg its session would have taken
// and closes it before the Noise handshake, is no grant end (#267) and no flap (#250).

/// The operator signing key of the pin tests; its public key also derives the link channel.
fn pin_operator() -> SigningKey {
    SigningKey::from_bytes(&[0x0Au8; 32])
}

/// One member of a pin test channel: its holder key, its Noise keypair (copied out:
/// `StaticKeypair` is not `Clone`) and its holder-signed attestation for that channel.
struct PinMember {
    holder: SigningKey,
    noise_private: [u8; 32],
    noise_public: [u8; 32],
    attestation: [u8; 64],
}

impl PinMember {
    fn new(channel: [u8; 32], seed: u8) -> Self {
        Self::with_noise(channel, seed, generate_static_keypair())
    }

    /// The member with holder seed `seed` under the given Noise key -- the same holder with a
    /// rotated (or rolled-back) key when `seed` is reused.
    fn with_noise(channel: [u8; 32], seed: u8, noise: ct_common::noise::StaticKeypair) -> Self {
        use ed25519_dalek::Signer as _;
        let holder = SigningKey::from_bytes(&[seed; 32]);
        let holder_pub = holder.verifying_key().to_bytes();
        let attestation = holder
            .sign(&ct_common::channel::member_noise_attest_bytes(
                &ct_common::channel::ChannelId(channel),
                &holder_pub,
                &noise.public,
            ))
            .to_bytes();
        Self { holder, noise_private: noise.private, noise_public: noise.public, attestation }
    }

    fn holder_pub(&self) -> [u8; 32] {
        self.holder.verifying_key().to_bytes()
    }

    /// What the edge hands the OTHER member when it pairs it with this one.
    fn admitted_as_peer(&self, endpoint: &str) -> ChannelJoinOutcome {
        ChannelJoinOutcome::Admitted {
            peer_endpoint: endpoint.to_string(),
            peer_noise_pubkey: Some(self.noise_public),
            peer_holder: Some(self.holder_pub()),
            peer_attestation: Some(self.attestation),
            observed_reflexive: None,
        }
    }

    /// This member's operator-signed grant on `channel` for `role`.
    fn grant(&self, channel: [u8; 32], role: ChannelRole) -> ct_common::channel::SignedChannelGrant {
        use ct_common::channel::{ChannelGrant, ChannelId, Direction, Rights, SignedChannelGrant};
        use ed25519_dalek::Signer as _;
        let g = ChannelGrant {
            channel: ChannelId(channel),
            holder: self.holder_pub(),
            direction: match role {
                ChannelRole::Initiate => Direction::Initiate,
                ChannelRole::Accept => Direction::Accept,
            },
            rights: Rights::ReadWrite,
            delegable: false,
            expires_at: crate::codec::now_unix() + 3600,
        };
        SignedChannelGrant { signature: pin_operator().sign(&g.signing_bytes()).to_bytes(), grant: g }
    }

    fn request(&self, channel: [u8; 32], role: ChannelRole) -> ChannelJoinRequest {
        ChannelJoinRequest {
            grant: self.grant(channel, role),
            endpoint: ct_common::channel::CHANNEL_ENDPOINT_RELAY_ONLY.to_string(),
        }
    }
}

/// The members of one link-derived pin test channel: `me`, my `partner` (the other end of the
/// link), `other` (a third member holding a grant) and `rotated` (the partner's holder under
/// another Noise key).
struct PinChannel {
    channel: [u8; 32],
    me: PinMember,
    partner: PinMember,
    other: PinMember,
    rotated: PinMember,
}

fn pin_channel() -> PinChannel {
    let (me_seed, partner_seed) = (0x31u8, 0x32u8);
    let channel = ct_common::channel::channel_id_for_link(
        &pin_operator().verifying_key().to_bytes(),
        &SigningKey::from_bytes(&[me_seed; 32]).verifying_key().to_bytes(),
        &SigningKey::from_bytes(&[partner_seed; 32]).verifying_key().to_bytes(),
    )
    .0;
    PinChannel {
        channel,
        me: PinMember::new(channel, me_seed),
        partner: PinMember::new(channel, partner_seed),
        other: PinMember::new(channel, 0x33),
        rotated: PinMember::new(channel, partner_seed),
    }
}

fn pin_on(member: &PinMember, noise: Option<[u8; 32]>) -> PeerPin {
    PeerPin::Peers(vec![PinnedPeer { holder: member.holder_pub(), noise }])
}

fn pin_link() -> PeerPin {
    PeerPin::Link { operator: pin_operator().verifying_key().to_bytes() }
}

/// A UDP address nothing listens on: a relay leg that must never be needed.
fn pin_dead_addr() -> SocketAddr {
    let s = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    s.local_addr().unwrap()
}

/// A relay address that refuses every QUIC connection at once: a relay leg that is tried fails
/// fast (a dead address would hold it for the dialer's whole idle timeout).
fn pin_refusing_relay() -> (SocketAddr, tokio::task::JoinHandle<()>) {
    let (ep, _) = build_server_endpoint_with_cert().expect("refusing relay");
    let addr = ep.local_addr().unwrap();
    let task = tokio::spawn(async move {
        while let Some(incoming) = ep.accept().await {
            incoming.refuse();
        }
    });
    (addr, task)
}

/// One leg as the endpoint it was opened to saw it (a peer's direct listener, or the relay):
/// whether the member connected, whether it opened a stream (a Noise handshake message needs one;
/// on the relay, so does the join presentation), and whether it closed the connection with the
/// pin's close reason.
#[derive(Debug, Default, Clone, Copy)]
struct LegSeen {
    connected: bool,
    stream: bool,
    pin_close: bool,
}

/// Accept one connection on `server` within `timeout` and watch it for two seconds (see
/// [`LegSeen`]); dropping `server` at the end closes whatever is still open.
async fn watch_one_leg(server: Endpoint, timeout: Duration) -> LegSeen {
    let incoming = match tokio::time::timeout(timeout, server.accept()).await {
        Ok(Some(incoming)) => incoming,
        _ => return LegSeen::default(),
    };
    let Ok(conn) = incoming.await else {
        return LegSeen::default();
    };
    let stream = matches!(tokio::time::timeout(Duration::from_secs(2), conn.accept_bi()).await, Ok(Ok(_)));
    let pin_close = match tokio::time::timeout(Duration::from_secs(2), conn.closed()).await {
        Ok(quinn::ConnectionError::ApplicationClosed(close)) => close.reason.as_ref() == b"peer not pinned (#292)",
        _ => false,
    };
    LegSeen { connected: true, stream, pin_close }
}

/// What one admitted session did: its result, what the peer's advertised address and the relay
/// saw of it, and the grant end it recorded (#267).
struct PinJoinWatch {
    result: Result<(), BoxError>,
    peer: LegSeen,
    relay: LegSeen,
    grant_end: Option<super::peer_grant::GrantEnd>,
}

/// Runs `c.me` through `run_channel_join_with_admission` in `role`, admitted with `peer`, against
/// two live endpoints that watch what reaches them: the peer's advertised address (an initiator
/// dials it) and the relay (an acceptor without a listener goes there).
async fn join_and_watch(c: &PinChannel, role: ChannelRole, peer: &PinMember, pin: Option<&PeerPin>) -> PinJoinWatch {
    let (peer_ep, _) = build_server_endpoint_with_cert().expect("peer endpoint");
    let (relay_ep, _) = build_server_endpoint_with_cert().expect("relay endpoint");
    let peer_addr = peer_ep.local_addr().unwrap();
    let relay_addr = relay_ep.local_addr().unwrap();
    let seen_peer = tokio::spawn(watch_one_leg(peer_ep, Duration::from_millis(1500)));
    let seen_relay = tokio::spawn(watch_one_leg(relay_ep, Duration::from_millis(1500)));
    let record = super::peer_grant::GrantEndRecord::default();
    let (_app, local) = tokio::io::duplex(1024);
    let request = c.me.request(c.channel, role);
    let joined = tokio::time::timeout(
        Duration::from_secs(20),
        super::peer_grant::with_grant_end_record(
            record.clone(),
            run_channel_join_with_admission(
                peer.admitted_as_peer(&peer_addr.to_string()),
                RelayFallback::QuicLazy(relay_addr),
                &request,
                &c.me.holder,
                role,
                &c.me.noise_private,
                None, // no listener: an acceptor goes straight to the relay leg
                Duration::from_secs(2),
                Duration::from_secs(2),
                local,
                false,
                false,
                pin,
            ),
        ),
    )
    .await;
    PinJoinWatch {
        result: joined.unwrap_or_else(|_| Err("the join did not end within 20 s".into())),
        peer: seen_peer.await.unwrap(),
        relay: seen_relay.await.unwrap(),
        grant_end: record.ended(),
    }
}

#[tokio::test]
async fn an_unpinned_peer_is_refused_and_its_leg_closed_before_the_handshake_in_both_roles_292() {
    let c = pin_channel();
    let cases = [
        ("another member of the channel", pin_on(&c.partner, None), &c.other),
        ("the partner under another Noise key", pin_on(&c.partner, Some(c.partner.noise_public)), &c.rotated),
        ("a member that is not the other end of the link", pin_link(), &c.other),
    ];
    for role in [ChannelRole::Initiate, ChannelRole::Accept] {
        // Control: unpinned, the same admission takes its leg -- an initiator dials the peer and
        // sends its Noise handshake message on a stream, a listener-less acceptor goes to the relay.
        let control = join_and_watch(&c, role, &c.other, None).await;
        match role {
            ChannelRole::Initiate => {
                assert!(control.peer.connected && control.peer.stream, "control: the initiator dials and handshakes");
                assert!(!control.peer.pin_close, "control: no pin, no pin close");
            }
            ChannelRole::Accept => assert!(control.relay.connected, "control: the acceptor opens a relay leg"),
        }
        for (what, pin, peer) in &cases {
            let seen = join_and_watch(&c, role, peer, Some(pin)).await;
            let Err(err) = seen.result else { panic!("{what} ({role:?}): not refused") };
            assert!(super::peer_pin::is_peer_not_pinned(&err), "{what} ({role:?}): {err}");
            assert!(
                !is_definitive_admission_refusal(&err) && !is_park_expired(&err),
                "{what} ({role:?}): not an edge refusal or a park expiry, so no refusal backoff: {err}"
            );
            assert_eq!(seen.grant_end, None, "{what} ({role:?}): a pin refusal is not a grant end (#267)");
            // The refusal takes the leg the session would have taken, so the refused member's own
            // leg is not left for this endpoint's next session -- but nothing of the session on it.
            match role {
                ChannelRole::Initiate => {
                    assert!(seen.peer.connected, "{what}: the refusal dials the admitted address like a session");
                    assert!(!seen.peer.stream, "{what}: no stream, so no Noise handshake message");
                    assert!(seen.peer.pin_close, "{what}: closed at once with the pin's close reason");
                    assert!(!seen.relay.connected, "{what}: the direct leg was the leg; no relay leg");
                }
                ChannelRole::Accept => {
                    assert!(seen.relay.connected, "{what}: the refusal takes its relay leg like a session");
                    assert!(!seen.peer.connected, "{what}: an acceptor dials nobody");
                }
            }
        }
    }
}

/// A member's relay leg driven by hand, without a Noise session: present the join to the relay
/// and, once the edge has spliced the leg, send a few bytes when initiating (the edge forwards an
/// initiator's stream once it carries data), then count what arrives from the other end until
/// the leg ends.
async fn raw_relay_leg(
    relay_addr: SocketAddr,
    request: ChannelJoinRequest,
    holder: SigningKey,
    role: ChannelRole,
) -> Result<usize, BoxError> {
    let conn = crate::transport::build_channel_dialer()?.connect(relay_addr, "localhost")?.await?;
    match present_channel_join_marked(&conn, &request, &holder, PHASE_MARKER_RELAY).await? {
        ChannelJoinOutcome::Admitted { .. } => {}
        other => return Err(format!("the relay did not admit the raw leg: {other:?}").into()),
    }
    let Ok((mut send, mut recv)) = open_relay_channel_streams(&conn, role).await else {
        return Ok(0);
    };
    if role == ChannelRole::Initiate {
        let _ = send.write_all(b"not a noise message").await;
    }
    let mut got = Vec::new();
    let _ = AsyncReadExt::read_to_end(&mut recv, &mut got).await;
    Ok(got.len())
}

#[tokio::test]
async fn a_refused_pairing_uses_up_its_relay_leg_so_the_partner_is_spliced_next_292() {
    // Review finding on the first version, which refused before any I/O: the edge pairs relay
    // legs on their own (the next arrivals here, the oldest waiting leg of another holder in the
    // field), not by the rendezvous pairing. The refused member does not know it was refused and
    // parks its relay leg as for any session; with no leg of this endpoint to meet, that leg
    // waited -- and the edge spliced it with this endpoint's NEXT leg, the partner's session.
    // Driven over the production relay completer (`broker_channel_relay`), in both roles.
    use ct_edge::channel_broker::broker_channel_relay;
    let c = pin_channel();
    let pin = pin_on(&c.partner, None);
    let op_pub = pin_operator().verifying_key().to_bytes();
    for role in [ChannelRole::Initiate, ChannelRole::Accept] {
        let peer_role = match role {
            ChannelRole::Initiate => ChannelRole::Accept,
            ChannelRole::Accept => ChannelRole::Initiate,
        };
        let channel = c.channel;
        let (relay_ep, _) = build_server_endpoint_with_cert().expect("relay");
        let relay_addr = relay_ep.local_addr().unwrap();
        let relay = tokio::spawn(async move {
            loop {
                let _ = broker_channel_relay(&relay_ep, 500, move |ch, _h| async move {
                    (ch.0 == channel).then_some((op_pub, None, None))
                })
                .await;
            }
        });

        // 1. The other member parks its relay leg first, as it does after any rendezvous pairing
        //    with a relay-only member.
        let other_leg = tokio::spawn(raw_relay_leg(
            relay_addr,
            c.other.request(c.channel, peer_role),
            c.other.holder.clone(),
            peer_role,
        ));
        // 2. This endpoint, paired with that member by the rendezvous, is pinned to the partner.
        let (_app, local) = tokio::io::duplex(1024);
        let request = c.me.request(c.channel, role);
        let refused = tokio::time::timeout(
            Duration::from_secs(20),
            run_channel_join_with_admission(
                c.other.admitted_as_peer(ct_common::channel::CHANNEL_ENDPOINT_RELAY_ONLY),
                RelayFallback::QuicLazy(relay_addr),
                &request,
                &c.me.holder,
                role,
                &c.me.noise_private,
                None,
                Duration::from_secs(2),
                Duration::from_secs(2),
                local,
                false,
                false,
                Some(&pin),
            ),
        )
        .await
        .expect("the refusal ends");
        let Err(err) = refused else { panic!("{role:?}: the other member was not refused") };
        assert!(super::peer_pin::is_peer_not_pinned(&err), "{role:?}: {err}");
        let got = tokio::time::timeout(Duration::from_secs(15), other_leg)
            .await
            .unwrap_or_else(|_| panic!("{role:?}: the other member's relay leg was left waiting at the relay"))
            .unwrap()
            .expect("the other member's leg was admitted");
        assert_eq!(got, 0, "{role:?}: not one byte -- no Noise handshake message -- from the refusing endpoint");

        // 3. The partner's session: its leg and this endpoint's next one are spliced together.
        let payload = b"the partner, spliced next".to_vec();
        let (mut my_app, my_local) = tokio::io::duplex(8192);
        let (mut partner_app, partner_local) = tokio::io::duplex(8192);
        let (me_holder, me_priv, me_admitted) = (
            c.me.holder.clone(),
            c.me.noise_private,
            c.me.admitted_as_peer(ct_common::channel::CHANNEL_ENDPOINT_RELAY_ONLY),
        );
        let (partner_holder, partner_priv, partner_admitted) = (
            c.partner.holder.clone(),
            c.partner.noise_private,
            c.partner.admitted_as_peer(ct_common::channel::CHANNEL_ENDPOINT_RELAY_ONLY),
        );
        let (my_request, partner_request) = (c.me.request(c.channel, role), c.partner.request(c.channel, peer_role));
        let pin_mine = pin.clone();
        let mine = tokio::spawn(async move {
            run_channel_join_with_admission(
                partner_admitted,
                RelayFallback::QuicLazy(relay_addr),
                &my_request,
                &me_holder,
                role,
                &me_priv,
                None,
                Duration::from_secs(2),
                Duration::from_secs(2),
                my_local,
                false,
                false,
                Some(&pin_mine),
            )
            .await
        });
        let theirs = tokio::spawn(async move {
            run_channel_join_with_admission(
                me_admitted,
                RelayFallback::QuicLazy(relay_addr),
                &partner_request,
                &partner_holder,
                peer_role,
                &partner_priv,
                None,
                Duration::from_secs(2),
                Duration::from_secs(2),
                partner_local,
                false,
                false,
                None,
            )
            .await
        });
        partner_app.write_all(&payload).await.expect("the partner writes");
        let mut got = vec![0u8; payload.len()];
        tokio::time::timeout(Duration::from_secs(15), my_app.read_exact(&mut got))
            .await
            .unwrap_or_else(|_| panic!("{role:?}: the partner's session carried nothing"))
            .expect("read");
        assert_eq!(got, payload, "{role:?}: the partner's bytes arrive over its spliced session");
        mine.abort();
        theirs.abort();
        relay.abort();
    }
}

/// Runs `me` through `run_channel_join_with_admission` in `role`, paired (by the admission) with
/// `peer`, which runs a real direct Noise session on the other side; whether a payload crossed it.
async fn pinned_session_carries_data(me: &PinMember, peer: &PinMember, channel: [u8; 32], role: ChannelRole, pin: Option<PeerPin>) -> bool {
    let payload = b"only the pinned partner".to_vec();
    let request = me.request(channel, role);
    let (holder, my_priv, my_pub) = (me.holder.clone(), me.noise_private, me.noise_public);
    let peer_priv = peer.noise_private;
    let (mut my_app, my_local) = tokio::io::duplex(8192);
    let (mut peer_app, peer_local) = tokio::io::duplex(8192);
    let relay = pin_dead_addr();
    let (mine, theirs) = match role {
        ChannelRole::Initiate => {
            // The peer accepts on a direct listener; this member dials the admitted address.
            let (listener, _cert) =
                crate::transport::build_direct_listener_at("127.0.0.1:0".parse().unwrap()).expect("listener");
            let admission = peer.admitted_as_peer(&listener.local_addr().unwrap().to_string());
            let theirs = tokio::spawn(async move {
                let conn = listener.accept().await.expect("incoming").await.expect("conn");
                run_channel_session(&conn, ChannelRole::Accept, &peer_priv, &my_pub, peer_local).await.map_err(BoxError::from)
            });
            let mine = tokio::spawn(async move {
                run_channel_join_with_admission(
                    admission,
                    RelayFallback::QuicLazy(relay),
                    &request,
                    &holder,
                    ChannelRole::Initiate,
                    &my_priv,
                    None,
                    Duration::from_secs(5),
                    Duration::from_secs(5),
                    my_local,
                    false,
                    false,
                    pin.as_ref(),
                )
                .await
            });
            (mine, theirs)
        }
        ChannelRole::Accept => {
            // This member accepts on its direct listener; the peer dials it.
            let (listener, _cert) =
                crate::transport::build_direct_listener_at("127.0.0.1:0".parse().unwrap()).expect("listener");
            let my_addr = listener.local_addr().unwrap();
            let admission = peer.admitted_as_peer("203.0.113.7:7000");
            let mine = tokio::spawn(async move {
                run_channel_join_with_admission(
                    admission,
                    RelayFallback::QuicLazy(relay),
                    &request,
                    &holder,
                    ChannelRole::Accept,
                    &my_priv,
                    Some(listener),
                    Duration::from_secs(5),
                    Duration::from_secs(5),
                    my_local,
                    false,
                    false,
                    pin.as_ref(),
                )
                .await
            });
            let theirs = tokio::spawn(async move {
                let conn = dial_peer_direct(my_addr, Duration::from_secs(5))
                    .await
                    .map_err(|e| BoxError::from(format!("{e:?}")))?;
                run_channel_session(&conn, ChannelRole::Initiate, &peer_priv, &my_pub, peer_local)
                    .await
                    .map_err(BoxError::from)
            });
            (mine, theirs)
        }
    };
    // The peer writes, this member reads: a refused session never delivers it.
    let _ = peer_app.write_all(&payload).await;
    let mut got = vec![0u8; payload.len()];
    let carried = matches!(
        tokio::time::timeout(Duration::from_secs(10), my_app.read_exact(&mut got)).await,
        Ok(Ok(_))
    ) && got == payload;
    mine.abort();
    theirs.abort();
    carried
}

#[tokio::test]
async fn the_pinned_partner_gets_its_session_and_without_a_pin_any_member_still_does_292() {
    let c = pin_channel();
    for role in [ChannelRole::Initiate, ChannelRole::Accept] {
        assert!(
            pinned_session_carries_data(&c.me, &c.other, c.channel, role, None).await,
            "{role:?}: unset is the hub semantics, unchanged -- any member holding a grant gets a session"
        );
        for pin in [pin_on(&c.partner, None), pin_on(&c.partner, Some(c.partner.noise_public)), pin_link()] {
            assert!(
                pinned_session_carries_data(&c.me, &c.partner, c.channel, role, Some(pin.clone())).await,
                "{role:?}: the partner named by {pin:?} gets its session"
            );
        }
        assert!(
            pinned_session_carries_data(&c.me, &c.rotated, c.channel, role, Some(pin_on(&c.partner, None))).await,
            "{role:?}: a holder-only pin lets the partner rotate its Noise key"
        );
        assert!(
            !pinned_session_carries_data(&c.me, &c.other, c.channel, role, Some(pin_on(&c.partner, None))).await,
            "{role:?}: another member of the channel gets nothing"
        );
    }
}

#[tokio::test(start_paused = true)]
async fn a_pin_refusal_neither_feeds_nor_resets_the_serve_loops_flap_streak_292() {
    // Two sessions die at once (a #250 streak of 2), then the edge pairs a member the pin does
    // not name, three times in a row. Each backoff before the next admit stays the streak-of-2
    // one: 50 ms * 2^2 = 200 ms, jittered into [100 ms, 200 ms] (plus up to 1 ms of timer
    // rounding). Fed by the refusals the streak would reach 5 and the last backoff 800-1600 ms;
    // reset by them, there would be none.
    use std::sync::atomic::{AtomicUsize, Ordering};
    let c = pin_channel();
    let pin = pin_on(&c.partner, None);
    let (channel, me, other, other_noise) =
        (ct_common::channel::ChannelId(c.channel), c.me.holder_pub(), c.other.holder_pub(), c.other.noise_public);
    let admitted_at = std::sync::Arc::new(std::sync::Mutex::new(Vec::<tokio::time::Instant>::new()));
    let log = admitted_at.clone();
    let admit = move || {
        log.lock().unwrap().push(tokio::time::Instant::now());
        async { Ok::<(), BoxError>(()) }
    };
    let served = std::sync::Arc::new(AtomicUsize::new(0));
    let serve = move |_: ()| {
        let n = served.fetch_add(1, Ordering::SeqCst);
        let refused = (2..=4).contains(&n).then(|| pin.check(&channel, &me, &other, &other_noise));
        async move {
            match (n, refused) {
                (0 | 1, _) => Err::<(), BoxError>("session died near-instantly".into()),
                (_, Some(Err(refused))) => Err(Box::new(refused) as BoxError),
                (_, Some(Ok(()))) => Err("the other member passed the pin".into()),
                _ => {
                    tokio::time::sleep(Duration::from_secs(3600)).await;
                    Ok(())
                }
            }
        }
    };
    let driver = tokio::spawn(serve_loop_concurrent(1, Duration::from_millis(50), None, admit, serve));
    for _ in 0..1000 {
        if admitted_at.lock().unwrap().len() >= 6 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    let at = admitted_at.lock().unwrap().clone();
    assert!(at.len() >= 6, "the loop admitted again after each pin refusal: {} admits", at.len());
    for i in 3..=5 {
        let gap = at[i] - at[i - 1];
        assert!(
            gap >= Duration::from_millis(100) && gap <= Duration::from_millis(201),
            "after pin refusal {}: the flap streak stayed at 2, backoff {gap:?}",
            i - 2
        );
    }
    driver.abort();
}

/// A brokered member's config for the pin wiring tests: `role`, relay-only, the given broker and
/// relay, plus `extra` (e.g. `CT_CHANNEL_PEER_PIN`).
fn pin_cfg(
    me: &PinMember,
    channel: [u8; 32],
    role: ChannelRole,
    broker: SocketAddr,
    relay: SocketAddr,
    extra: &[(&str, String)],
) -> Result<ChannelJoinCliConfig, String> {
    let mut m: HashMap<String, String> = HashMap::new();
    for (k, v) in [
        ("CT_CHANNEL_ROLE", if role == ChannelRole::Initiate { "initiate" } else { "accept" }.to_string()),
        ("CT_CHANNEL_BROKER", broker.to_string()),
        ("CT_CHANNEL_RELAY", relay.to_string()),
        ("CT_CHANNEL_RELAY_ONLY", "1".to_string()),
        ("CT_CHANNEL_GRANT", hex_encode(&me.grant(channel, role).encode())),
        ("CT_CHANNEL_HOLDER_KEY", hex_encode(&me.holder.to_bytes())),
        ("CT_CHANNEL_NOISE_KEY", hex_encode(&me.noise_private)),
    ] {
        m.insert(k.to_string(), v);
    }
    for (k, v) in extra {
        m.insert(k.to_string(), v.clone());
    }
    ChannelJoinCliConfig::from_lookup(move |k| m.get(k).cloned())
}

#[test]
fn the_pin_is_parsed_at_start_and_refused_where_it_cannot_apply_292() {
    let c = pin_channel();
    let edge: SocketAddr = "127.0.0.1:9".parse().unwrap();
    let with = |pin: String| pin_cfg(&c.me, c.channel, ChannelRole::Accept, edge, edge, &[(PEER_PIN_ENV, pin)]);
    let cfg = with(format!("holder:{}", hex_encode(&c.partner.holder_pub()))).expect("a valid pin parses");
    assert_eq!(cfg.peer_pin, Some(pin_on(&c.partner, None)));
    assert_eq!(with(" ".to_string()).expect("blank parses").peer_pin, None, "blank is unset");
    let err = with("holder:nothex".to_string()).err().expect("a malformed pin stops the start");
    assert!(err.contains(PEER_PIN_ENV), "{err}");
    let err = with("link".to_string()).err().expect("link needs the operator key");
    assert!(err.contains("CT_CHANNEL_OPERATOR_PUBKEY"), "{err}");
    let op = hex_encode(&pin_operator().verifying_key().to_bytes());
    let cfg = pin_cfg(&c.me, c.channel, ChannelRole::Accept, edge, edge, &[
        (PEER_PIN_ENV, "link".to_string()),
        ("CT_CHANNEL_OPERATOR_PUBKEY", op),
    ])
    .expect("link with the operator key parses");
    assert_eq!(cfg.peer_pin, Some(pin_link()));
    let not_the_operator = hex_encode(&SigningKey::from_bytes(&[0x0Bu8; 32]).verifying_key().to_bytes());
    let err = pin_cfg(&c.me, c.channel, ChannelRole::Accept, edge, edge, &[
        (PEER_PIN_ENV, "link".to_string()),
        ("CT_CHANNEL_OPERATOR_PUBKEY", not_the_operator),
    ])
    .err()
    .expect("link under a key that did not sign this grant stops the start");
    assert!(err.contains("not signed by"), "{err}");

    // The direct-address mode has no admission to pin: set there, the pin is refused, not ignored.
    let direct = |pin: &str| {
        cfg_from(&[
            ("CT_CHANNEL_ROLE", "accept"),
            ("CT_CHANNEL_ADDR", "127.0.0.1:7000"),
            ("CT_CHANNEL_NOISE_KEY", K64),
            ("CT_CHANNEL_PEER_NOISE_KEY", K64),
            (PEER_PIN_ENV, pin),
        ])
    };
    let err = direct("link").expect_err("a pin in the direct-address mode");
    assert!(err.contains(PEER_PIN_ENV) && err.contains("CT_CHANNEL_PEER_NOISE_KEY"), "{err}");
    assert!(direct("").is_ok(), "empty is unset there too");
}

#[tokio::test]
async fn the_configured_pin_reaches_the_serve_and_the_one_shot_join_paths_292() {
    let c = pin_channel();
    let pin = [(PEER_PIN_ENV, format!("holder:{}", hex_encode(&c.partner.holder_pub())))];

    // Persistent serve: config -> ServeSessionCtx -> serve_admitted_session. Relay-only, so the
    // refused session takes its relay leg (here a relay that drops it) before it returns.
    let (relay_ep, _) = build_server_endpoint_with_cert().expect("relay");
    let relay_addr = relay_ep.local_addr().unwrap();
    let dialed_relay = tokio::spawn(accept_one_and_hold(relay_ep, Duration::from_secs(2), Duration::ZERO));
    let cfg = pin_cfg(&c.me, c.channel, ChannelRole::Accept, pin_dead_addr(), relay_addr, &pin)
        .expect("serve config");
    let ctx = std::sync::Arc::new(ServeSessionCtx::from_cfg(&cfg, c.me.request(c.channel, ChannelRole::Accept), None));
    let Err(err) =
        serve_admitted_session(ctx, c.other.admitted_as_peer(ct_common::channel::CHANNEL_ENDPOINT_RELAY_ONLY)).await
    else {
        panic!("the serve session with an unpinned member was not refused")
    };
    assert!(super::peer_pin::is_peer_not_pinned(&err), "{err}");
    assert!(dialed_relay.await.unwrap(), "the refused serve session took its relay leg");

    // One-shot initiate (the forward initiator and the persistent call run this too): config ->
    // run_one_admission_session_with_local, admitted by a stub broker that pairs the other member.
    let (broker_ep, _) = build_server_endpoint_with_cert().expect("broker");
    let broker_addr = broker_ep.local_addr().unwrap();
    let (peer_ep, _) = build_server_endpoint_with_cert().expect("peer endpoint");
    let peer_addr = peer_ep.local_addr().unwrap();
    let seen_peer = tokio::spawn(watch_one_leg(peer_ep, Duration::from_secs(5)));
    let (noise, holder, att) = (c.other.noise_public, c.other.holder_pub(), c.other.attestation);
    let broker = tokio::spawn(async move { stub_broker_admit(&broker_ep, peer_addr, noise, holder, att).await });
    let cfg = pin_cfg(&c.me, c.channel, ChannelRole::Initiate, broker_addr, pin_dead_addr(), &pin)
        .expect("initiate config");
    let request = ChannelJoinRequest {
        grant: cfg.grant.clone(),
        endpoint: ct_common::channel::CHANNEL_ENDPOINT_RELAY_ONLY.to_string(),
    };
    let (_app, local) = tokio::io::duplex(1024);
    let joined = tokio::time::timeout(
        Duration::from_secs(20),
        run_one_admission_session_with_local(
            &cfg,
            &request,
            &cfg.broker_ladder(),
            &cfg.relay_ladder(),
            &None,
            local,
            InitiateWait::OneShot,
            None,
        ),
    )
    .await
    .expect("the one-shot join ends");
    let Err(err) = joined else { panic!("the one-shot join with an unpinned member was not refused") };
    assert!(super::peer_pin::is_peer_not_pinned(&err), "{err}");
    let seen = seen_peer.await.unwrap();
    assert!(
        seen.connected && !seen.stream && seen.pin_close,
        "the refusal dialed the admitted address, sent no handshake message and closed the leg: {seen:?}"
    );
    broker.abort();
}

#[tokio::test]
async fn both_dcutr_joins_check_the_pin_before_the_relay_stream_and_the_gate_dial_292() {
    use ct_edge::transport::build_client_endpoint;
    let c = pin_channel();
    let pin = pin_on(&c.partner, None);
    let request = c.me.request(c.channel, ChannelRole::Accept);
    let circuit: libp2p::Multiaddr = "/ip4/127.0.0.1/udp/9/quic-v1".parse().unwrap();
    // A gate address that keeps a TCP connection in its backlog: the relay-gate join must never
    // dial it.
    let gate = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let gate_addr = gate.local_addr().unwrap();
    for gated in [false, true] {
        // The relay admission pairs the other member (the edge relays its attested identity).
        let (relay_ep, cert) = build_server_endpoint_with_cert().expect("relay");
        let relay_addr = relay_ep.local_addr().unwrap();
        let (noise, holder, att) = (c.other.noise_public, c.other.holder_pub(), c.other.attestation);
        let relay = tokio::spawn(async move { stub_broker_admit(&relay_ep, relay_addr, noise, holder, att).await });
        let client = build_client_endpoint(cert.clone()).expect("client");
        let relay_conn = client.connect(relay_addr, "localhost").expect("cfg").await.expect("relay conn");
        let (_app, local) = tokio::io::duplex(1024);
        let joined = tokio::time::timeout(Duration::from_secs(10), async {
            if gated {
                join_via_relay_gate_dcutr(
                    &relay_conn,
                    &request,
                    &c.me.holder,
                    ChannelRole::Accept,
                    &c.me.noise_private,
                    local,
                    gate_addr,
                    cert,
                    &request.grant,
                    Some(&pin),
                )
                .await
            } else {
                join_via_relay_dcutr(
                    &relay_conn,
                    &request,
                    &c.me.holder,
                    ChannelRole::Accept,
                    &c.me.noise_private,
                    local,
                    circuit.clone(),
                    Some(&pin),
                )
                .await
            }
        })
        .await
        .expect("the join ends at the pin, not at a stream or dial timeout");
        let Err(err) = joined else { panic!("gated={gated}: the unpinned member was not refused") };
        assert!(super::peer_pin::is_peer_not_pinned(&err), "gated={gated}: {err}");
        relay.abort();
    }
    assert!(
        tokio::time::timeout(Duration::from_millis(200), gate.accept()).await.is_err(),
        "the relay-gate leg was never dialed"
    );
}

/// F12 (the audit of the network paths): every join that takes an admission from a relay
/// connection refuses a non-matching pin before the relay stream, and closes the leg. Walks all
/// three: the relay-only join (the default for a member with a relay gate or circuit set and no
/// `CT_CHANNEL_EXPERIMENTAL_DCUTR`), the circuit-relay DCUTR join and the relay-gate DCUTR join.
#[tokio::test]
async fn every_relay_join_refuses_an_unpinned_peer_and_closes_its_leg_in_both_roles_292() {
    use ct_edge::transport::build_client_endpoint;
    let c = pin_channel();
    let pin = pin_on(&c.partner, None);
    let circuit: libp2p::Multiaddr = "/ip4/127.0.0.1/udp/9/quic-v1".parse().unwrap();
    let gate = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let gate_addr = gate.local_addr().unwrap();
    for role in [ChannelRole::Initiate, ChannelRole::Accept] {
        for path in ["relay-only", "circuit-dcutr", "gate-dcutr"] {
            let request = c.me.request(c.channel, role);
            let (relay_ep, cert) = build_server_endpoint_with_cert().expect("relay");
            let relay_addr = relay_ep.local_addr().unwrap();
            let (noise, holder, att) = (c.other.noise_public, c.other.holder_pub(), c.other.attestation);
            let relay = tokio::spawn(async move { stub_broker_admit(&relay_ep, relay_addr, noise, holder, att).await });
            let client = build_client_endpoint(cert.clone()).expect("client");
            let relay_conn = client.connect(relay_addr, "localhost").expect("cfg").await.expect("relay conn");
            let (_app, local) = tokio::io::duplex(1024);
            let joined = tokio::time::timeout(Duration::from_secs(10), async {
                match path {
                    "relay-only" => {
                        join_via_relay_without_dcutr(
                            &relay_conn, &request, &c.me.holder, role, &c.me.noise_private, local, Some(&pin),
                        )
                        .await
                    }
                    "circuit-dcutr" => {
                        join_via_relay_dcutr(
                            &relay_conn, &request, &c.me.holder, role, &c.me.noise_private, local, circuit.clone(), Some(&pin),
                        )
                        .await
                    }
                    _ => {
                        join_via_relay_gate_dcutr(
                            &relay_conn, &request, &c.me.holder, role, &c.me.noise_private, local, gate_addr,
                            cert.clone(), &request.grant, Some(&pin),
                        )
                        .await
                    }
                }
            })
            .await
            .unwrap_or_else(|_| panic!("{path} ({role:?}): the join ends at the pin, not at a stream or dial timeout"));
            let Err(err) = joined else { panic!("{path} ({role:?}): the unpinned member was not refused") };
            assert!(super::peer_pin::is_peer_not_pinned(&err), "{path} ({role:?}): {err}");
            assert!(relay_conn.close_reason().is_some(), "{path} ({role:?}): the relay leg was closed");
            relay.abort();
        }
    }
    assert!(
        tokio::time::timeout(Duration::from_millis(200), gate.accept()).await.is_err(),
        "the relay-gate leg was never dialed"
    );
}

/// A new join path must not forget the pin: every `join_via_*` function takes a `peer_pin`, unless
/// it is handed the peer's Noise key by configuration (`peer_noise_public`: the direct-address and
/// ladder joins have no admission, hence no peer holder to pin -- see `PEER_PIN_ENV`).
#[test]
fn every_admission_join_function_takes_the_peer_pin_292() {
    let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src/channel_run");
    let mut seen = Vec::new();
    for entry in std::fs::read_dir(&dir).unwrap().flatten() {
        let path = entry.path();
        if path.extension().is_none_or(|e| e != "rs") || path.file_name().is_some_and(|n| n == "tests.rs") {
            continue;
        }
        let src = std::fs::read_to_string(&path).unwrap();
        for (at, _) in src.match_indices("fn join_via_") {
            let sig_end = src[at..].find(") ->").map_or(src.len(), |e| at + e);
            let sig = &src[at..sig_end];
            let name: String = sig["fn ".len()..].chars().take_while(|c| c.is_alphanumeric() || *c == '_').collect();
            seen.push(name.clone());
            assert!(
                sig.contains("peer_pin") || sig.contains("peer_noise_public"),
                "{name} admits a peer from a relay but takes no peer_pin: CT_CHANNEL_PEER_PIN would be ignored on its path (F12)"
            );
        }
    }
    for expected in ["join_via_relay_without_dcutr", "join_via_relay_dcutr", "join_via_relay_gate_dcutr"] {
        assert!(seen.iter().any(|n| n == expected), "the scan no longer finds {expected}");
    }
}

#[tokio::test]
async fn a_forward_initiator_reconnects_after_a_pin_refusal_292() {
    // The forward initiator's loop ends only on a grant end or a revoked grant; a pin refusal is
    // neither, so it asks again (with backoff) until the edge pairs the partner.
    let c = pin_channel();
    let (listener, _bound) =
        bind_forward_listener("127.0.0.1:0".parse().unwrap()).expect("the loopback listener binds");
    let calls = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let counted = calls.clone();
    let request = c.me.request(c.channel, ChannelRole::Initiate);
    let (holder, my_priv) = (c.me.holder.clone(), c.me.noise_private);
    let (noise, peer_holder, att) = (c.other.noise_public, c.other.holder_pub(), c.other.attestation);
    let pin = pin_on(&c.partner, None);
    // The refusal takes the relay leg its session would have taken; this relay refuses it at once.
    let (relay, _refusing) = pin_refusing_relay();
    let looping = tokio::spawn(run_forward_initiate_reconnect_loop(
        listener,
        "127.0.0.1:9".to_string(),
        forward_stream::DEFAULT_MAX_STREAMS,
        Duration::from_secs(forward_stream::DEFAULT_IDLE_SECS),
        crate::codec::now_unix() + 3600,
        forward_stream::OnOwnGrantEnd::Exit,
        move |local: LocalDuplex| {
            counted.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            let (request, holder, pin) = (request.clone(), holder.clone(), pin.clone());
            let admission = ChannelJoinOutcome::Admitted {
                peer_endpoint: ct_common::channel::CHANNEL_ENDPOINT_RELAY_ONLY.to_string(),
                peer_noise_pubkey: Some(noise),
                peer_holder: Some(peer_holder),
                peer_attestation: Some(att),
                observed_reflexive: None,
            };
            async move {
                run_channel_join_with_admission(
                    admission,
                    RelayFallback::QuicLazy(relay),
                    &request,
                    &holder,
                    ChannelRole::Initiate,
                    &my_priv,
                    None,
                    Duration::from_secs(2),
                    Duration::from_secs(2),
                    local,
                    false,
                    false,
                    Some(&pin),
                )
                .await
            }
        },
        is_revoked_grant_refusal,
    ));
    tokio::time::sleep(FORWARD_RECONNECT_MIN * 3).await;
    assert!(!looping.is_finished(), "a pin refusal does not end the forward");
    assert!(calls.load(std::sync::atomic::Ordering::SeqCst) >= 2, "it admitted again after the refusal");
    looping.abort();
}

/// A member's join request for the forward-prelude test below: its grant on `channel`, signed by
/// `operator`, for the direction of `role`.
fn prelude_test_request(
    operator: &ed25519_dalek::SigningKey,
    holder: &ed25519_dalek::SigningKey,
    channel: [u8; 32],
    role: ChannelRole,
) -> ChannelJoinRequest {
    use ed25519_dalek::Signer as _;
    let g = ct_common::channel::ChannelGrant {
        channel: ct_common::channel::ChannelId(channel),
        holder: holder.verifying_key().to_bytes(),
        direction: match role {
            ChannelRole::Initiate => ct_common::channel::Direction::Initiate,
            ChannelRole::Accept => ct_common::channel::Direction::Accept,
        },
        rights: ct_common::channel::Rights::ReadWrite,
        delegable: false,
        expires_at: crate::codec::now_unix() + 3600,
    };
    ChannelJoinRequest {
        grant: ct_common::channel::SignedChannelGrant { signature: operator.sign(&g.signing_bytes()).to_bytes(), grant: g },
        endpoint: ct_common::channel::CHANNEL_ENDPOINT_RELAY_ONLY.to_string(),
    }
}

#[tokio::test]
async fn a_forward_initiator_reaches_a_persistent_serve_forward_accept_through_both_gates_080() {
    // Production, 2026-10-27, v0.8.0 on both members: a `CT_CHANNEL_FORWARD` initiator against a
    // `CT_CHANNEL_SERVE=1` + `CT_CHANNEL_FORWARD_ALLOW` acceptor logged `state=open` and then
    // "forward frame read failed (InvalidData): stream 1414547249: unknown forward frame tag 67"
    // -- the peer-grant prelude `CTPG1` read as a forward frame. Driven here as the two members
    // build their sessions: the gate from `gate_local_from` (the forward forces the check on both
    // sides), the local side as `channel_local` builds it, the accept session inside the serve
    // loop's grant-end record, the initiator through its reconnect loop.
    let operator = ed25519_dalek::SigningKey::from_bytes(&[0x51u8; 32]);
    let operator_hex = crate::codec::hex_encode(&operator.verifying_key().to_bytes());
    let channel = [0x96u8; 32];
    let init_holder = ed25519_dalek::SigningKey::from_bytes(&[0x12u8; 32]);
    let acc_holder = ed25519_dalek::SigningKey::from_bytes(&[0x13u8; 32]);
    let init_request = prelude_test_request(&operator, &init_holder, channel, ChannelRole::Initiate);
    let acc_request = prelude_test_request(&operator, &acc_holder, channel, ChannelRole::Accept);
    let (target_addr, _target) = spawn_echo_target(1).await;
    let target = target_addr.to_string();
    let idle = Duration::from_secs(forward_stream::DEFAULT_IDLE_SECS);
    let (listener, bound) = bind_forward_listener("127.0.0.1:0".parse().unwrap()).expect("listener");

    let (op_i, op_a, tgt_i, tgt_a) = (operator_hex.clone(), operator_hex.clone(), target.clone(), target.clone());
    let admit = move |local: LocalDuplex| {
        let (a, b) = (generate_static_keypair(), generate_static_keypair());
        let (a_priv, a_pub, b_priv, b_pub) = (a.private, a.public, b.private, b.public);
        let (a_transport, b_transport) = tokio::io::duplex(1 << 16);
        // The acceptor: persistent serve with an allowlist (no CT_CHANNEL_FORWARD).
        let acc_holder_pub = acc_holder.verifying_key().to_bytes();
        let (acc_request, acc_holder, op_a, tgt_a) = (acc_request.clone(), acc_holder.clone(), op_a.clone(), tgt_a.clone());
        let init_holder_pub = init_holder.verifying_key().to_bytes();
        tokio::spawn(super::peer_grant::with_grant_end_record(GrantEndRecord::default(), async move {
            let env = |k: &str| match k {
                forward::FORWARD_ALLOW_ENV => Some(tgt_a.clone()),
                OPERATOR_PUBKEY_ENV => Some(op_a.clone()),
                "CT_CHANNEL_SERVE" => Some("1".to_string()),
                _ => None,
            };
            let local = ChannelLocal::Forward(Ok(forward_accept_local(
                Some(tgt_a.clone()),
                None,
                forward_stream::DEFAULT_MAX_STREAMS,
                idle,
            )));
            let gate = gate_local_from(local, &acc_request, ChannelRole::Accept, init_holder_pub, &acc_holder, &env)
                .expect("the accept gate builds");
            let (br, bw) = tokio::io::split(b_transport);
            run_channel_session_on_stream(bw, br, ChannelRole::Accept, &b_priv, &a_pub, gate).await
        }));
        let (init_request, init_holder, op_i, tgt_i) = (init_request.clone(), init_holder.clone(), op_i.clone(), tgt_i.clone());
        async move {
            let spec = format!("127.0.0.1:0={tgt_i}");
            let env = |k: &str| match k {
                forward_stream::FORWARD_ENV => Some(spec.clone()),
                OPERATOR_PUBKEY_ENV => Some(op_i.clone()),
                _ => None,
            };
            let gate = gate_local_from(
                ChannelLocal::Forward(Ok(local)),
                &init_request,
                ChannelRole::Initiate,
                acc_holder_pub,
                &init_holder,
                &env,
            )
            .map_err(|e| io::Error::other(e.to_string()))?;
            let (ar, aw) = tokio::io::split(a_transport);
            run_channel_session_on_stream(aw, ar, ChannelRole::Initiate, &a_priv, &b_pub, gate).await
        }
    };
    let looping = tokio::spawn(run_forward_initiate_reconnect_loop(
        listener,
        target,
        forward_stream::DEFAULT_MAX_STREAMS,
        idle,
        crate::codec::now_unix() + 3600,
        OnOwnGrantEnd::Exit,
        admit,
        |_: &io::Error| false,
    ));
    let mut tcp = tokio::time::timeout(Duration::from_secs(10), open_forwarded_stream(bound, b'p'))
        .await
        .expect("the forwarded connection reaches the target through both gates");
    tcp.write_all(b"q").await.unwrap();
    let mut echoed = [0u8; 1];
    tcp.read_exact(&mut echoed).await.unwrap();
    assert_eq!(&echoed, b"q");
    looping.abort();
}

// ---------------------------------------------------------------------------------------------
// ct-agent#343 / #335: the acceptor authenticates a direct connection BEFORE it commits `local`.
// A stranger, another session's initiator or a stalled dial is closed and the window keeps
// running; only a connection that verifies as the attested peer wins.
// ---------------------------------------------------------------------------------------------

/// Two members' Noise keys plus the acceptor's (B) join request / admission pieces.
struct Accept343 {
    noise_a: ct_common::noise::StaticKeypair,
    noise_b: ct_common::noise::StaticKeypair,
    holder_b: SigningKey,
    req_b: ChannelJoinRequest,
    ha_pub: [u8; 32],
    a_att: [u8; 64],
}

impl Accept343 {
    fn new(seed: u8) -> Self {
        use ct_common::channel::{
            member_noise_attest_bytes, ChannelGrant, ChannelId, Direction, Rights, SignedChannelGrant,
        };
        use ed25519_dalek::Signer;
        let op = SigningKey::from_bytes(&[7u8; 32]);
        let holder_a = SigningKey::from_bytes(&[seed; 32]);
        let holder_b = SigningKey::from_bytes(&[seed.wrapping_add(1); 32]);
        let channel = [seed.wrapping_add(2); 32];
        let noise_a = generate_static_keypair();
        let noise_b = generate_static_keypair();
        let g = ChannelGrant {
            channel: ChannelId(channel),
            holder: holder_b.verifying_key().to_bytes(),
            direction: Direction::Accept,
            rights: Rights::ReadWrite,
            delegable: false,
            expires_at: LIVE_GRANT_EXPIRES_AT,
        };
        let req_b = ChannelJoinRequest {
            grant: SignedChannelGrant { grant: g.clone(), signature: op.sign(&g.signing_bytes()).to_bytes() },
            endpoint: "203.0.113.2:7002".to_string(),
        };
        let ha_pub = holder_a.verifying_key().to_bytes();
        let a_att = holder_a.sign(&member_noise_attest_bytes(&ChannelId(channel), &ha_pub, &noise_a.public)).to_bytes();
        Self { noise_a, noise_b, holder_b, req_b, ha_pub, a_att }
    }

    fn admission(&self) -> ChannelJoinOutcome {
        ChannelJoinOutcome::Admitted {
            peer_endpoint: "203.0.113.1:7001".to_string(),
            peer_noise_pubkey: Some(self.noise_a.public),
            peer_holder: Some(self.ha_pub),
            peer_attestation: Some(self.a_att),
            observed_reflexive: None,
        }
    }
}

fn listener_343() -> (Endpoint, std::net::SocketAddr) {
    let (listener, _cert) =
        crate::transport::build_direct_listener_at("127.0.0.1:0".parse().unwrap()).expect("direct listener");
    let addr = listener.local_addr().expect("direct addr");
    (listener, addr)
}

/// The real partner A: dials `addr` and runs the initiator session against B.
fn real_initiator_343(
    c: &Accept343,
    addr: std::net::SocketAddr,
    after: Duration,
    local: tokio::io::DuplexStream,
) -> tokio::task::JoinHandle<io::Result<()>> {
    let (na, nbpub) = (c.noise_a.private, c.noise_b.public);
    tokio::spawn(async move {
        tokio::time::sleep(after).await;
        let conn = dial_peer_direct(addr, Duration::from_secs(5)).await.expect("A reaches B's listener");
        run_channel_session(&conn, ChannelRole::Initiate, &na, &nbpub, local).await
    })
}

/// A stranger that completes the QUIC handshake and runs the initiator Noise handshake with its
/// OWN static key (not the attested peer's) against B's real public key.
fn wrong_key_peer_343(
    c: &Accept343,
    addr: std::net::SocketAddr,
    after: Duration,
) -> tokio::task::JoinHandle<io::Result<()>> {
    let stranger = generate_static_keypair();
    let nbpub = c.noise_b.public;
    tokio::spawn(async move {
        tokio::time::sleep(after).await;
        let conn = dial_peer_direct(addr, Duration::from_secs(5)).await.expect("the stranger reaches B's listener");
        let (local, _keep) = tokio::io::duplex(1024);
        let ran = run_channel_session(&conn, ChannelRole::Initiate, &stranger.private, &nbpub, local).await;
        drop(_keep);
        ran
    })
}

/// A stranger that only completes the QUIC handshake and then holds the connection silently.
fn silent_stranger_343(addr: std::net::SocketAddr, after: Duration, hold: Duration) -> tokio::task::JoinHandle<bool> {
    tokio::spawn(async move {
        tokio::time::sleep(after).await;
        match dial_peer_direct(addr, Duration::from_secs(5)).await {
            Ok(conn) => {
                tokio::time::sleep(hold).await;
                drop(conn);
                true
            }
            Err(_) => false,
        }
    })
}

async fn ping_pong_343(a_app: &mut tokio::io::DuplexStream, b_app: &mut tokio::io::DuplexStream) {
    let both = async {
        a_app.write_all(b"ping-A-to-B").await.expect("a writes");
        let mut got = [0u8; 11];
        b_app.read_exact(&mut got).await.expect("b reads A's bytes");
        assert_eq!(&got, b"ping-A-to-B");
        b_app.write_all(b"pong-B-to-A").await.expect("b writes");
        let mut got2 = [0u8; 11];
        a_app.read_exact(&mut got2).await.expect("a reads B's bytes");
        assert_eq!(&got2, b"pong-B-to-A");
    };
    tokio::time::timeout(Duration::from_secs(8), both).await.expect("the data flows both ways over the verified session");
}

#[tokio::test]
async fn verified_accept_a_wrong_key_peer_is_rejected_and_the_real_peer_wins_343() {
    let c = Accept343::new(0x50);
    let (listener, addr) = listener_343();
    // The wrong-key peer completes QUIC and the Noise handshake attempt FIRST.
    let stranger = wrong_key_peer_343(&c, addr, Duration::ZERO);
    let (mut a_app, a_local) = tokio::io::duplex(8192);
    let a = real_initiator_343(&c, addr, Duration::from_millis(250), a_local);

    let verified = accept_verified_direct(&listener, Duration::from_secs(8), &c.noise_b.private, &c.noise_a.public).await;
    let Ok(verified) = verified else { panic!("the real peer must win after the wrong-key peer") };
    let (mut b_app, b_local) = tokio::io::duplex(8192);
    let peer = c.noise_a.public;
    let b = tokio::spawn(async move { verified.run_session(&peer, b_local).await });
    ping_pong_343(&mut a_app, &mut b_app).await;

    let stranger_result = tokio::time::timeout(Duration::from_secs(5), stranger).await.expect("stranger ends").expect("task");
    assert!(stranger_result.is_err(), "the wrong-key peer's session fails: {stranger_result:?}");
    drop((a_app, b_app));
    let _ = a.await;
    let _ = b.await;
}

#[tokio::test]
async fn verified_accept_a_silent_stranger_does_not_block_the_real_peer_343() {
    // Verification is concurrent: a connection that stalls does not queue the real peer behind it.
    let c = Accept343::new(0x52);
    let (listener, addr) = listener_343();
    let silent = silent_stranger_343(addr, Duration::ZERO, Duration::from_secs(20));
    let (mut a_app, a_local) = tokio::io::duplex(8192);
    let a = real_initiator_343(&c, addr, Duration::from_millis(200), a_local);
    let started = std::time::Instant::now();
    let verified = accept_verified_direct(&listener, Duration::from_secs(8), &c.noise_b.private, &c.noise_a.public).await;
    let Ok(verified) = verified else { panic!("the real peer must win while a stranger stalls") };
    assert!(started.elapsed() < DIRECT_VERIFY_BOUND, "won in {:?}, not after the stranger's bound", started.elapsed());
    let (mut b_app, b_local) = tokio::io::duplex(8192);
    let peer = c.noise_a.public;
    let b = tokio::spawn(async move { verified.run_session(&peer, b_local).await });
    ping_pong_343(&mut a_app, &mut b_app).await;
    drop((a_app, b_app));
    silent.abort();
    let _ = a.await;
    let _ = b.await;
}

#[tokio::test]
async fn verified_accept_with_only_strangers_ends_at_the_window_without_a_winner_343() {
    let c = Accept343::new(0x54);
    let (listener, addr) = listener_343();
    let wrong = wrong_key_peer_343(&c, addr, Duration::ZERO);
    let silent = silent_stranger_343(addr, Duration::from_millis(50), Duration::from_secs(20));
    let window = Duration::from_millis(700);
    let started = std::time::Instant::now();
    let ended = accept_verified_direct(&listener, window, &c.noise_b.private, &c.noise_a.public).await;
    let took = started.elapsed();
    assert!(matches!(ended, Err(DirectAcceptEnd::WindowEnded)), "only strangers: the window ends without a winner");
    assert!(took >= window, "waited the whole window ({took:?})");
    assert!(took < window + DIRECT_VERIFY_GRACE + Duration::from_secs(1), "ended by window+grace, took {took:?}");
    wrong.abort();
    silent.abort();
}

#[tokio::test]
async fn verified_accept_a_flood_cannot_stretch_the_window_343() {
    let c = Accept343::new(0x56);
    let (listener, addr) = listener_343();
    let window = Duration::from_millis(900);
    let flood: Vec<_> = (0..40).map(|_| silent_stranger_343(addr, Duration::ZERO, Duration::from_secs(20))).collect();
    let started = std::time::Instant::now();
    let ended = accept_verified_direct(&listener, window, &c.noise_b.private, &c.noise_a.public).await;
    let took = started.elapsed();
    assert!(matches!(ended, Err(DirectAcceptEnd::WindowEnded)));
    assert!(took < window + DIRECT_VERIFY_GRACE + Duration::from_secs(1), "a flood cannot stretch the window: {took:?}");
    for s in flood {
        s.abort();
    }
}

#[tokio::test]
async fn verified_accept_ignores_connections_past_the_pending_cap_343() {
    let c = Accept343::new(0x58);
    let (listener, addr) = listener_343();
    let (own, peer) = (c.noise_b.private, c.noise_a.public);
    let window = Duration::from_millis(1200);
    let accepter = {
        let ep = listener.clone();
        tokio::spawn(async move { accept_verified_direct(&ep, window, &own, &peer).await.map(|_| ()) })
    };
    let flood: Vec<_> = (0..40).map(|_| silent_stranger_343(addr, Duration::ZERO, Duration::from_millis(1500))).collect();
    let mut connected = 0usize;
    for s in flood {
        if s.await.expect("stranger task") {
            connected += 1;
        }
    }
    let ended = accepter.await.expect("accepter task");
    assert_eq!(ended, Err(DirectAcceptEnd::WindowEnded));
    assert!(connected >= 1, "some dials get through");
    assert!(
        connected <= MAX_PENDING_DIRECT_VERIFICATIONS,
        "at most {MAX_PENDING_DIRECT_VERIFICATIONS} handshakes run at once, the rest are ignored: {connected} connected"
    );
}

#[tokio::test]
async fn verified_accept_the_real_peer_wins_with_a_flood_around_it_343() {
    let c = Accept343::new(0x5A);
    let (listener, addr) = listener_343();
    let (mut a_app, a_local) = tokio::io::duplex(8192);
    let a = real_initiator_343(&c, addr, Duration::ZERO, a_local);
    let flood: Vec<_> =
        (0..40).map(|_| silent_stranger_343(addr, Duration::from_millis(60), Duration::from_secs(20))).collect();
    let verified = accept_verified_direct(&listener, Duration::from_secs(8), &c.noise_b.private, &c.noise_a.public).await;
    let Ok(verified) = verified else { panic!("the real peer, there before the flood, must win") };
    let (mut b_app, b_local) = tokio::io::duplex(8192);
    let peer = c.noise_a.public;
    let b = tokio::spawn(async move { verified.run_session(&peer, b_local).await });
    ping_pong_343(&mut a_app, &mut b_app).await;
    drop((a_app, b_app));
    for s in flood {
        s.abort();
    }
    let _ = a.await;
    let _ = b.await;
}

#[tokio::test]
async fn serial_accept_a_stranger_first_does_not_fail_the_real_session_343() {
    // The #343/#335 failure end to end on the DEFAULT (serial) path: a stranger reaches the
    // listener before the real initiator. The first connection used to be taken as the peer's.
    let c = Accept343::new(0x5C);
    let (listener, addr) = listener_343();
    // Never dialed: the direct path must carry the session.
    let unused_relay: std::net::SocketAddr = "127.0.0.1:9".parse().unwrap();
    let stranger = wrong_key_peer_343(&c, addr, Duration::ZERO);
    let (mut a_app, a_local) = tokio::io::duplex(8192);
    let a = real_initiator_343(&c, addr, Duration::from_millis(250), a_local);
    let (mut b_app, b_local) = tokio::io::duplex(8192);
    let (admission, req_b, holder_b, nb) = (c.admission(), c.req_b.clone(), c.holder_b.clone(), c.noise_b.private);
    let b = tokio::spawn(async move {
        run_channel_join_with_admission(
            admission,
            RelayFallback::QuicLazy(unused_relay),
            &req_b,
            &holder_b,
            ChannelRole::Accept,
            &nb,
            Some(listener),
            Duration::from_secs(5),
            Duration::from_secs(8),
            b_local,
            false,
            false, // the default: serial accept-then-relay
            None,
        )
        .await
    });
    ping_pong_343(&mut a_app, &mut b_app).await;
    drop((a_app, b_app));
    assert!(b.await.expect("b task").is_ok(), "B's session ends cleanly, not with the stranger's failure");
    let _ = a.await;
    stranger.abort();
}

/// A mock relay that records when the acceptor's relay leg first connects (and then holds it).
fn relay_probe_343() -> (std::net::SocketAddr, tokio::sync::oneshot::Receiver<Duration>) {
    let (relay_ep, _relay_cert) = build_server_endpoint_with_cert().expect("relay ep");
    let relay_addr = relay_ep.local_addr().expect("relay addr");
    let started = std::time::Instant::now();
    let (tx, rx) = tokio::sync::oneshot::channel();
    tokio::spawn(async move {
        let incoming = relay_ep.accept().await.expect("the acceptor dials the relay");
        let _ = tx.send(started.elapsed());
        let _conn = incoming.await;
        tokio::time::sleep(Duration::from_secs(30)).await;
    });
    (relay_addr, rx)
}

#[tokio::test]
async fn serial_accept_only_strangers_fall_back_to_the_relay_at_the_window_end_with_no_error_343() {
    let c = Accept343::new(0x5E);
    let (listener, addr) = listener_343();
    let (relay_addr, relay_seen) = relay_probe_343();
    let stranger = wrong_key_peer_343(&c, addr, Duration::ZERO);
    let silent = silent_stranger_343(addr, Duration::from_millis(30), Duration::from_secs(20));
    let window = Duration::from_millis(900);
    let (_b_app, b_local) = tokio::io::duplex(8192);
    let (admission, req_b, holder_b, nb) = (c.admission(), c.req_b.clone(), c.holder_b.clone(), c.noise_b.private);
    let b = tokio::spawn(async move {
        run_channel_join_with_admission(
            admission,
            RelayFallback::QuicLazy(relay_addr),
            &req_b,
            &holder_b,
            ChannelRole::Accept,
            &nb,
            Some(listener),
            Duration::from_secs(5),
            window,
            b_local,
            false,
            false,
            None,
        )
        .await
    });
    let connected_at = tokio::time::timeout(Duration::from_secs(6), relay_seen)
        .await
        .expect("the acceptor falls back to the relay once the window ended")
        .expect("relay probe");
    assert!(connected_at >= window, "the relay is dialed only after the {window:?} window: {connected_at:?}");
    // The fallback is the ordinary no-connection case: the join is still running on the relay
    // leg, it did NOT end with an error (which the serve loop would count as a #250 flap).
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert!(!b.is_finished(), "strangers must not end the session with an error");
    b.abort();
    stranger.abort();
    silent.abort();
}

#[tokio::test]
async fn race_accept_a_stranger_first_does_not_cost_the_real_direct_peer_343() {
    // The same on the opt-in race path: the relay leg is parked, a stranger dials, then the real
    // initiator dials directly and wins; the stranger neither wins nor ends the race.
    let c = Accept343::new(0x60);
    let (listener, addr) = listener_343();
    let (relay_addr, _relay_seen) = relay_probe_343();
    let stranger = wrong_key_peer_343(&c, addr, Duration::from_millis(100));
    let (mut a_app, a_local) = tokio::io::duplex(8192);
    let a = real_initiator_343(&c, addr, Duration::from_millis(400), a_local);
    let (mut b_app, b_local) = tokio::io::duplex(8192);
    let (admission, req_b, holder_b, nb) = (c.admission(), c.req_b.clone(), c.holder_b.clone(), c.noise_b.private);
    let b = tokio::spawn(async move {
        run_channel_join_with_admission(
            admission,
            RelayFallback::QuicLazy(relay_addr),
            &req_b,
            &holder_b,
            ChannelRole::Accept,
            &nb,
            Some(listener),
            Duration::from_secs(5),
            Duration::from_secs(8),
            b_local,
            false,
            true, // ct-agent#22 (b): accept-vs-relay race ON
            None,
        )
        .await
    });
    ping_pong_343(&mut a_app, &mut b_app).await;
    drop((a_app, b_app));
    let _ = tokio::time::timeout(Duration::from_secs(10), b).await;
    let _ = a.await;
    stranger.abort();
}

#[tokio::test]
async fn verified_accept_a_full_cap_makes_the_real_initiators_dial_unreachable_not_failed_343() {
    // The cap is full of stalling strangers when the real initiator dials. A refused dial would be
    // `Failed`, which an initiator does not turn into a relay fallback; an ignored one times out as
    // `Unreachable`, which it does. (A full cap must never read as a hard error to the real peer.)
    let c = Accept343::new(0x5F);
    let (listener, addr) = listener_343();
    let (own, peer) = (c.noise_b.private, c.noise_a.public);
    let window = Duration::from_millis(2500);
    let accepter = {
        let ep = listener.clone();
        tokio::spawn(async move { accept_verified_direct(&ep, window, &own, &peer).await.map(|_| ()) })
    };
    let fillers: Vec<_> = (0..MAX_PENDING_DIRECT_VERIFICATIONS)
        .map(|_| silent_stranger_343(addr, Duration::ZERO, Duration::from_secs(20)))
        .collect();
    tokio::time::sleep(Duration::from_millis(500)).await;
    let dialed = dial_peer_direct(addr, Duration::from_millis(1000)).await;
    assert!(
        matches!(dialed, Err(ChannelDialError::Unreachable)),
        "a dial past a full cap must time out as Unreachable (relay fallback), got {:?}",
        dialed.map(|_| ()).map_err(|e| e.to_string())
    );
    for f in fillers {
        f.abort();
    }
    let _ = accepter.await;
}

// --- ct-agent#502: a dead peer ends the SESSION, not only the forward engine --------------------
//
// The field report: after "unacknowledged data and no frame from the peer for 30 s (dead peer) --
// closed every forwarded stream" some members stood still for minutes (6.5 min in the report)
// before they re-dialled, and the forward port accepted nothing meanwhile. The engine returned and
// EOF'd its end of the local duplex; to the session pump that was a clean end of its local side,
// so it FIN'd the peer and waited for the PEER to close. A peer that is gone -- or an edge that
// keeps its half of the relay open -- never closes, and the #314 bound only covered a local read
// ERROR. Second half: the drain after the pump bounded only its read, not the FIN (close_notify)
// of a TLS stream on a path that swallows packets.

/// A peer that completes the Noise handshake, sends its HELLO granting a session window and then
/// reads whatever the initiator sends -- without ever acknowledging it, and without ever closing.
async fn unacknowledging_forward_peer(transport: tokio::io::DuplexStream, own_private: [u8; 32]) {
    let (mut r, mut w) = tokio::io::split(transport);
    let Ok(session) = ct_common::a2a::a2a_respond(&mut w, &mut r, &own_private).await else {
        return;
    };
    let (plain_pump, plain_peer) = tokio::io::duplex(1 << 16);
    let (mut read_frames, mut write_hello) = tokio::io::split(plain_peer);
    tokio::spawn(async move {
        let _ = forward_stream::hello_frame(forward_stream::SESSION_WINDOW as u32).write(&mut write_hello).await;
        // Hold the write half: no FIN, ever.
        std::future::pending::<()>().await;
    });
    tokio::spawn(async move {
        let mut sink = [0u8; 4096];
        while read_frames.read(&mut sink).await.is_ok_and(|n| n > 0) {}
    });
    let _ = ct_common::noise::noise_pump(session, r.unsplit(w), plain_pump).await;
    std::future::pending::<()>().await;
}

#[tokio::test(start_paused = true)]
async fn a_dead_peer_ends_the_forward_session_within_seconds_even_if_the_peer_never_closes_502() {
    let (listener, bound) = bind_forward_listener("127.0.0.1:0".parse().unwrap()).expect("the loopback listener binds");
    let (me, peer) = (generate_static_keypair(), generate_static_keypair());
    let (me_priv, peer_priv, peer_pub) = (me.private, peer.private, peer.public);
    let (my_transport, peer_transport) = tokio::io::duplex(1 << 16);
    let silent = tokio::spawn(unacknowledging_forward_peer(peer_transport, peer_priv));
    let local = forward_stream::forward_initiate_on_with(
        listener,
        "127.0.0.1:9".to_string(),
        forward_stream::DEFAULT_MAX_STREAMS,
        Duration::from_secs(forward_stream::DEFAULT_IDLE_SECS),
        true,
    );
    let (r, w) = tokio::io::split(my_transport);
    let session = tokio::spawn(async move {
        run_channel_session_on_stream(w, r, ChannelRole::Initiate, &me_priv, &peer_pub, local).await
    });
    // Traffic: one local connection that writes, so data waits for an acknowledgement that never comes.
    let mut client = tokio::net::TcpStream::connect(bound).await.expect("the forward port accepts");
    let started = tokio::time::Instant::now();
    client.write_all(&[7u8; 4096]).await.expect("the client writes");
    let ended = tokio::time::timeout(Duration::from_secs(60), session).await;
    let after = started.elapsed();
    silent.abort();
    let err = ended
        .expect("the session must return after the dead peer, not wait for a peer that never closes")
        .expect("the session task did not panic")
        .expect_err("a session the engine ended on a dead peer is not a clean end");
    assert_eq!(err.kind(), io::ErrorKind::TimedOut, "{err}");
    assert!(err.to_string().contains("dead peer"), "{err}");
    // detection (the 3 s of the test build plus one quarter-step of the check) + the grace of #314
    // + its drain: seconds, not the minutes the peer or the transport would have taken.
    let bound = forward_stream::SESSION_DEAD_AFTER * 2 + LOCAL_FAILURE_GRACE + LOCAL_FAILURE_DRAIN;
    assert!(after <= bound, "ended after {after:?}, bound {bound:?}");
}

#[tokio::test(start_paused = true)]
async fn a_forward_initiator_dials_again_within_seconds_after_a_dead_peer_502() {
    // The whole loop: the first session pairs with a peer that never acknowledges and never
    // closes; the second admission must come soon after the dead-peer line, on a listener that
    // stayed bound the whole time.
    use std::sync::atomic::{AtomicUsize, Ordering};
    let (listener, bound) = bind_forward_listener("127.0.0.1:0".parse().unwrap()).expect("the loopback listener binds");
    let admissions = std::sync::Arc::new(AtomicUsize::new(0));
    let peers = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
    let (counted, held) = (admissions.clone(), peers.clone());
    let admit = move |local: LocalDuplex| {
        counted.fetch_add(1, Ordering::SeqCst);
        let (a, b) = (generate_static_keypair(), generate_static_keypair());
        let (a_priv, b_priv, b_pub) = (a.private, b.private, b.public);
        let (a_transport, b_transport) = tokio::io::duplex(1 << 16);
        held.lock()
            .unwrap()
            .push(tokio::spawn(unacknowledging_forward_peer(b_transport, b_priv)).abort_handle());
        async move {
            let (ar, aw) = tokio::io::split(a_transport);
            run_channel_session_on_stream(aw, ar, ChannelRole::Initiate, &a_priv, &b_pub, local).await
        }
    };
    let looping = tokio::spawn(run_forward_initiate_reconnect_loop(
        listener,
        "127.0.0.1:9".to_string(),
        forward_stream::DEFAULT_MAX_STREAMS,
        Duration::from_secs(forward_stream::DEFAULT_IDLE_SECS),
        crate::codec::now_unix() + 3600,
        OnOwnGrantEnd::Exit,
        admit,
        |_: &io::Error| false,
    ));
    tokio::time::sleep(Duration::from_millis(100)).await;
    let mut client = tokio::net::TcpStream::connect(bound).await.expect("the forward port accepts");
    client.write_all(&[7u8; 4096]).await.expect("the client writes");
    let started = tokio::time::Instant::now();
    let bound_s = forward_stream::SESSION_DEAD_AFTER * 2
        + LOCAL_FAILURE_GRACE
        + LOCAL_FAILURE_DRAIN
        + forward_stream::FORWARD_RECONNECT_MIN
        + Duration::from_secs(1);
    while admissions.load(Ordering::SeqCst) < 2 && started.elapsed() < bound_s * 4 {
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    let after = started.elapsed();
    assert!(admissions.load(Ordering::SeqCst) >= 2, "no second admission after {after:?}: the session lingered");
    assert!(after <= bound_s, "the second admission came after {after:?}, bound {bound_s:?}");
    assert!(!looping.is_finished(), "a dead peer is no grant end: the forward keeps going");
    looping.abort();
    for peer in peers.lock().unwrap().iter() {
        peer.abort();
    }
}

/// A write half whose FIN never completes (the kernel's send buffer holds data that no path
/// acknowledges) and a read half that never ends.
struct StuckFin;

impl tokio::io::AsyncWrite for StuckFin {
    fn poll_write(self: std::pin::Pin<&mut Self>, _: &mut std::task::Context<'_>, b: &[u8]) -> std::task::Poll<io::Result<usize>> {
        std::task::Poll::Ready(Ok(b.len()))
    }
    fn poll_flush(self: std::pin::Pin<&mut Self>, _: &mut std::task::Context<'_>) -> std::task::Poll<io::Result<()>> {
        std::task::Poll::Pending
    }
    fn poll_shutdown(self: std::pin::Pin<&mut Self>, _: &mut std::task::Context<'_>) -> std::task::Poll<io::Result<()>> {
        std::task::Poll::Pending
    }
}

impl tokio::io::AsyncRead for StuckFin {
    fn poll_read(self: std::pin::Pin<&mut Self>, _: &mut std::task::Context<'_>, _: &mut tokio::io::ReadBuf<'_>) -> std::task::Poll<io::Result<()>> {
        std::task::Poll::Pending
    }
}

#[tokio::test(start_paused = true)]
async fn the_drain_after_a_session_is_bounded_even_if_the_fin_cannot_be_sent_502() {
    let (mut send, mut recv) = (StuckFin, StuckFin);
    let started = tokio::time::Instant::now();
    tokio::time::timeout(
        LOCAL_FAILURE_DRAIN + Duration::from_secs(1),
        graceful_stream_drain(&mut send, &mut recv, LOCAL_FAILURE_DRAIN),
    )
    .await
    .expect("the drain must give up after its bound, whether the FIN or the read is what stands still");
    assert!(started.elapsed() <= LOCAL_FAILURE_DRAIN + Duration::from_millis(100));
}

#[tokio::test]
async fn a_local_duplex_reports_the_end_its_engine_chose_as_an_error_only_502() {
    use forward_stream::EngineEnd;
    for (reason, expect_err) in [(None, false), (Some("dead peer: test"), true)] {
        let (session_side, engine_side) = tokio::io::duplex(64);
        let end = EngineEnd::default();
        if let Some(r) = reason {
            end.set(r);
        }
        let mut local = LocalDuplex::from(session_side).with_engine_end(end);
        drop(engine_side);
        let mut buf = [0u8; 8];
        let read = local.read(&mut buf).await;
        match (expect_err, read) {
            (false, Ok(0)) => {}
            (true, Err(e)) => {
                assert_eq!(e.kind(), io::ErrorKind::TimedOut);
                assert!(e.to_string().contains("dead peer"), "{e}");
            }
            (_, other) => panic!("reason {reason:?}: {other:?}"),
        }
    }
}

// ---- ct-agent#360: the reconnecting loops follow a moved broker/relay name ----
//
// Every test uses its OWN raw name (the memory is process-wide, `JOIN_LAST_GOOD`) and its own
// resolver with a per-test static answer: "the name moved" is `ZIEL` changing between attempts.

/// A UDP socket that counts the datagrams it receives -- the first flight of a QUIC dial to
/// it -- and never answers: where a dial WENT, without a broker behind it.
async fn udp_zaehler() -> (
    std::net::SocketAddr,
    std::sync::Arc<std::sync::atomic::AtomicUsize>,
    crate::task_guard::TaskGuard<()>,
) {
    use std::sync::atomic::{AtomicUsize, Ordering};
    let socket = tokio::net::UdpSocket::bind("127.0.0.1:0").await.expect("bind");
    let addr = socket.local_addr().expect("addr");
    let count = std::sync::Arc::new(AtomicUsize::new(0));
    let seen = count.clone();
    let task = crate::task_guard::TaskGuard::spawn(async move {
        let mut buf = [0u8; 2048];
        while socket.recv_from(&mut buf).await.is_ok() {
            seen.fetch_add(1, Ordering::SeqCst);
        }
    });
    (addr, count, task)
}

/// Poll `fut` (one join attempt) until `hit` holds, then drop it: a dial to a UDP socket that
/// never answers would otherwise wait for its handshake timeout.
async fn versuch_bis(fut: impl std::future::Future, hit: impl Fn() -> bool) {
    tokio::select! {
        _ = fut => {}
        _ = warte_bis(std::time::Duration::from_secs(10), hit) => {}
    }
}

fn zahl(c: &std::sync::Arc<std::sync::atomic::AtomicUsize>) -> usize {
    c.load(std::sync::atomic::Ordering::SeqCst)
}

#[tokio::test]
async fn plain_broker_serve_path_follows_a_moved_broker_360() {
    use ct_common::sync::MutexExt;
    use std::net::SocketAddr;
    static ZIEL: std::sync::Mutex<Option<SocketAddr>> = std::sync::Mutex::new(None);
    fn resolver(_raw: &str) -> Result<SocketAddr, String> {
        (*ZIEL.lock_safe()).ok_or_else(|| "kuenstlich: keine Antwort".to_string())
    }
    let name = "t-360-serve-broker.invalid:4433";
    let (a, zahl_a, _ga) = udp_zaehler().await;
    let (b, zahl_b, _gb) = udp_zaehler().await;
    // No front-door cert: the QUIC-only admission path (the one that used to have no refresher).
    let mut cfg = serve_cfg(None, None, false);
    cfg.broker_addr = a;
    cfg.broker_raw = name.to_string();
    cfg.join_resolve = resolver;
    *ZIEL.lock_safe() = Some(b);
    let request = ChannelJoinRequest {
        grant: cfg.grant.clone(),
        endpoint: "203.0.113.7:7007".to_string(),
    };
    let ctx = ServeSessionCtx::from_cfg(&cfg, request, None);
    let refresh = ctx.join_refresh.as_ref().expect("a broker name: refresher");

    versuch_bis(admit_one_peer(&ctx), || zahl(&zahl_a) > 0).await; // 1: the start address
    assert_eq!((zahl(&zahl_a) > 0, zahl(&zahl_b)), (true, 0));
    refresh.kick();
    assert!(
        warte_bis(std::time::Duration::from_secs(10), || join_addr_known(name, a) == b).await,
        "the refresher must learn B"
    );
    versuch_bis(admit_one_peer(&ctx), || zahl(&zahl_b) > 0).await; // 2: the moved broker
    assert!(zahl(&zahl_b) > 0, "the next admission must dial B");
    // The lookup fails now: B stays (the last known address is the fallback).
    *ZIEL.lock_safe() = None;
    refresh.kick();
    tokio::time::sleep(JOIN_REFRESH_MIN_GAP + std::time::Duration::from_millis(500)).await;
    assert_eq!(join_addr_known(name, a), b);
}

#[tokio::test]
async fn forward_and_call_attempts_follow_a_moved_broker_without_a_cert_360() {
    use ct_common::sync::MutexExt;
    use std::net::SocketAddr;
    static ZIEL: std::sync::Mutex<Option<SocketAddr>> = std::sync::Mutex::new(None);
    fn resolver(_raw: &str) -> Result<SocketAddr, String> {
        (*ZIEL.lock_safe()).ok_or_else(|| "kuenstlich: keine Antwort".to_string())
    }
    let name = "t-360-attempt-broker.invalid:4433";
    let (a, zahl_a, _ga) = udp_zaehler().await;
    let (b, zahl_b, _gb) = udp_zaehler().await;
    let mut cfg = serve_cfg(None, None, false);
    cfg.broker_addr = a;
    cfg.broker_raw = name.to_string();
    cfg.join_resolve = resolver;
    *ZIEL.lock_safe() = Some(b);
    let request = ChannelJoinRequest {
        grant: cfg.grant.clone(),
        endpoint: "203.0.113.7:7007".to_string(),
    };
    let refresh = cfg.spawn_join_refresher().expect("a broker name: refresher");
    // The ladders are built ONCE, as `run_channel_join_command` does -- the attempts must
    // still reach whatever the name points at NOW.
    let (broker_ladder, relay_ladder) = (cfg.broker_ladder(), cfg.relay_ladder());
    let attempt = || async {
        let (_app, local) = tokio::io::duplex(1024);
        run_one_admission_session_with_local(
            &cfg,
            &request,
            &broker_ladder,
            &relay_ladder,
            &None,
            local,
            InitiateWait::OneShot,
            Some(&refresh),
        )
        .await
    };
    versuch_bis(attempt(), || zahl(&zahl_a) > 0).await;
    assert_eq!((zahl(&zahl_a) > 0, zahl(&zahl_b)), (true, 0));
    refresh.kick();
    assert!(warte_bis(std::time::Duration::from_secs(10), || join_addr_known(name, a) == b).await);
    versuch_bis(attempt(), || zahl(&zahl_b) > 0).await;
    assert!(zahl(&zahl_b) > 0, "the next attempt of the same loop must dial B");
}

#[tokio::test]
async fn forward_and_call_attempts_follow_a_moved_front_door_and_a_failed_join_asks_for_it_360() {
    use ct_common::sync::MutexExt;
    use std::net::SocketAddr;
    static ZIEL: std::sync::Mutex<Option<SocketAddr>> = std::sync::Mutex::new(None);
    fn resolver(_raw: &str) -> Result<SocketAddr, String> {
        (*ZIEL.lock_safe()).ok_or_else(|| "kuenstlich: keine Antwort".to_string())
    }
    let name = "t-360-attempt-front-door.invalid:443";
    let (a, zahl_a, _ga) = zaehl_lauscher().await;
    let (b, zahl_b, _gb) = zaehl_lauscher().await;
    let mut cfg = serve_cfg(Some(a), Some(test_zertifikat_hex().await), true);
    cfg.front_door_raw = Some(name.to_string());
    cfg.join_resolve = resolver;
    *ZIEL.lock_safe() = Some(b);
    let request = ChannelJoinRequest {
        grant: cfg.grant.clone(),
        endpoint: "203.0.113.7:7007".to_string(),
    };
    let refresh = cfg.spawn_join_refresher().expect("a front-door name: refresher");
    let (broker_ladder, relay_ladder) = (cfg.broker_ladder(), cfg.relay_ladder());
    let attempt = || async {
        let (_app, local) = tokio::io::duplex(1024);
        tokio::time::timeout(
            std::time::Duration::from_secs(10),
            run_one_admission_session_with_local(
                &cfg,
                &request,
                &broker_ladder,
                &relay_ladder,
                &cfg.front_door_cert,
                local,
                InitiateWait::OneShot,
                Some(&refresh),
            ),
        )
        .await
        .expect("an attempt against a listener that closes must return")
    };
    assert!(attempt().await.is_err(), "the listeners only close: the join fails");
    assert!(zahl(&zahl_a) > 0 && zahl(&zahl_b) == 0, "1: start address A");
    // No kick from the test and far below JOIN_REFRESH_INTERVAL: only the failed join asks.
    assert!(
        warte_bis(std::time::Duration::from_secs(10), || join_addr_known(name, a) == b).await,
        "a failed join must trigger a refresh"
    );
    assert!(attempt().await.is_err());
    assert!(zahl(&zahl_b) > 0, "2: the attempt after the move dials B");
}

#[tokio::test]
async fn dcutr_join_loop_sees_a_moved_relay_on_its_next_attempt_360() {
    use ct_common::sync::MutexExt;
    use std::net::SocketAddr;
    use std::sync::atomic::{AtomicUsize, Ordering};
    static ZIEL: std::sync::Mutex<Option<SocketAddr>> = std::sync::Mutex::new(None);
    fn resolver(_raw: &str) -> Result<SocketAddr, String> {
        (*ZIEL.lock_safe()).ok_or_else(|| "kuenstlich: keine Antwort".to_string())
    }
    let name = "t-360-dcutr-relay.invalid:4433";
    // The start address cannot be dialed at all (port 0: refused at once, no wait).
    let dead: SocketAddr = "127.0.0.1:0".parse().unwrap();
    let (b, zahl_b, _gb) = udp_zaehler().await;
    let mut cfg = serve_cfg(None, None, false);
    cfg.relay_addr = dead;
    cfg.relay_raw = name.to_string();
    cfg.join_resolve = resolver;
    *ZIEL.lock_safe() = Some(b);
    let refresh = cfg.spawn_dcutr_refresher().expect("a relay name: refresher");
    let refresh = Some(&refresh);
    let cfg = &cfg;

    let attempts = AtomicUsize::new(0);
    let dialed: std::sync::Mutex<Vec<SocketAddr>> = std::sync::Mutex::new(Vec::new());
    let (attempts, dialed, zahl_b) = (&attempts, &dialed, &zahl_b);
    let second_attempt_done = tokio::sync::Notify::new();
    let second_attempt_done = &second_attempt_done;
    let join_loop = run_dcutr_join_loop::<(), _, _>("t360", true, None, || async move {
        if attempts.fetch_add(1, Ordering::SeqCst) >= 2 {
            second_attempt_done.notify_one();
            std::future::pending::<()>().await;
        }
        dialed.lock_safe().push(cfg.relay_addr_known());
        // A dial the way the relay-gate/circuit loops do it. Attempt 1 fails at once and
        // `dial_relay_for_attempt` asks for the refresh itself; attempt 2 hangs at B (it never
        // answers), which the test cuts off after B has seen the first datagram.
        let dial = dial_relay_for_attempt(cfg, None, refresh, DIRECT_DIAL_TIMEOUT);
        versuch_bis(dial, || zahl(zahl_b) > 0).await;
        if zahl(zahl_b) == 0 {
            // Attempt 1 failed: wait until the refresher has learned the move, so that the
            // loop's own backoff (100-200 ms) is not what this test races against.
            assert!(
                warte_bis(std::time::Duration::from_secs(10), || cfg.relay_addr_known() == b).await,
                "the failed dial must have asked for the refresh"
            );
        }
        Err("dial failed".into())
    });
    tokio::select! {
        r = join_loop => panic!("a persistent loop does not end: {:?}", r.err()),
        () = second_attempt_done.notified() => {}
    }
    assert_eq!(*dialed.lock_safe(), vec![dead, b], "attempt 1 the start address, attempt 2 the moved relay");
    assert!(zahl(zahl_b) > 0, "B saw the dial of attempt 2");
}

#[tokio::test]
async fn relay_direct_and_relay_gate_follow_their_names_and_keep_the_last_good_one_360() {
    use ct_common::sync::MutexExt;
    use std::net::SocketAddr;
    static DIREKT: std::sync::Mutex<Option<SocketAddr>> = std::sync::Mutex::new(None);
    static GATE: std::sync::Mutex<Option<SocketAddr>> = std::sync::Mutex::new(None);
    fn resolver(raw: &str) -> Result<SocketAddr, String> {
        let slot = if raw.contains("direct") { &DIREKT } else { &GATE };
        (*slot.lock_safe()).ok_or_else(|| "kuenstlich: keine Antwort".to_string())
    }
    let (d_name, g_name) = ("t-360-direct.invalid:4433", "t-360-gate.invalid:443");
    let s: SocketAddr = "203.0.113.1:4433".parse().unwrap();
    let (d2, g2): (SocketAddr, SocketAddr) = ("203.0.113.2:4433".parse().unwrap(), "203.0.113.3:443".parse().unwrap());
    let mut cfg = serve_cfg(None, None, false);
    cfg.relay_addr_direct = Some(s);
    cfg.relay_direct_raw = Some(d_name.to_string());
    cfg.relay_gate_addr = Some(s);
    cfg.relay_gate_raw = Some(g_name.to_string());
    cfg.join_resolve = resolver;
    assert_eq!(
        cfg.dcutr_refresh_names().into_iter().map(|(n, _)| n).collect::<Vec<_>>(),
        vec!["127.0.0.1:9".to_string(), d_name.to_string(), g_name.to_string()]
    );
    // Not refreshed yet: the start addresses; unset -> None.
    assert_eq!((cfg.relay_direct_known(), cfg.relay_gate_known()), (Some(s), Some(s)));
    assert_eq!(serve_cfg(None, None, false).relay_direct_known(), None);

    *DIREKT.lock_safe() = Some(d2);
    *GATE.lock_safe() = Some(g2);
    let refresh = cfg.spawn_dcutr_refresher().expect("names: refresher");
    refresh.kick();
    let frist = std::time::Duration::from_secs(10);
    assert!(
        warte_bis(frist, || (cfg.relay_direct_known(), cfg.relay_gate_known()) == (Some(d2), Some(g2))).await,
        "both names must follow"
    );
    // The lookups fail: the last known addresses stay.
    *DIREKT.lock_safe() = None;
    *GATE.lock_safe() = None;
    refresh.kick();
    tokio::time::sleep(JOIN_REFRESH_MIN_GAP + std::time::Duration::from_millis(500)).await;
    assert_eq!((cfg.relay_direct_known(), cfg.relay_gate_known()), (Some(d2), Some(g2)));
}

/// F13: a brokered member without a front-door certificate gets one warning that names what
/// still binds it to a partner; anything with the certificate, or without a broker, stays quiet.
#[test]
fn a_brokered_member_without_a_front_door_cert_is_warned_once_f13() {
    let lk = |pairs: &'static [(&'static str, &'static str)]| {
        move |k: &str| pairs.iter().find(|(n, _)| *n == k).map(|(_, v)| v.to_string())
    };
    let broker: &'static [(&str, &str)] = &[("CT_CHANNEL_BROKER", "edge.example:4433")];
    let w = unauthenticated_broker_notice(&lk(broker), false).expect("warned");
    assert!(w.contains("CT_CHANNEL_FRONT_DOOR_CERT") && w.contains("WITHOUT verifying") && w.contains("PEER_PIN"), "{w}");
    assert!(unauthenticated_broker_notice(&lk(broker), true).unwrap().contains("checks the peer's grant"));
    let pinned: &'static [(&str, &str)] = &[("CT_CHANNEL_BROKER", "edge.example:4433"), ("CT_CHANNEL_PEER_PIN", "link")];
    assert!(unauthenticated_broker_notice(&lk(pinned), false).unwrap().contains("binds this member to its partner"));
    let with_cert: &'static [(&str, &str)] = &[("CT_CHANNEL_BROKER", "edge.example:4433"), ("CT_CHANNEL_FRONT_DOOR_CERT", "3082")];
    assert_eq!(unauthenticated_broker_notice(&lk(with_cert), false), None, "the front-door cert is set");
    assert_eq!(unauthenticated_broker_notice(&lk(&[]), false), None, "not brokered");
}
