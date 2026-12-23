//! The agent's key proof over the TLS-TCP fallback (role `'P'`) against a real `ct-edge`
//! (scimbe/ct-agent#524).
//!
//! The edge side is the daemon's own admission (`serve_tcp_tls_connection`, which takes the TLS
//! session's exporter value) on a real TLS-over-TCP listener on loopback; an edge that predates the
//! proof is `serve_tcp_connection`, which cannot export a channel value and so treats `'P'` as an
//! unknown role byte, as every released edge does. The agent side is `register_tunnel_stream_proven`
//! and `ProofGate`.
//!
//! What this holds in place:
//!
//! - an agent with a key registers over the fallback with the proof (`'K'` and `'L'`), and the edge
//!   does not count it as unproven; on an enforced tunnel the proof gets in where the token alone
//!   is refused;
//! - a proof made on another connection (a relayed challenge) does not verify;
//! - an edge that does not know `'P'` drops the connection, the gate remembers it for a while, and
//!   a new binding lets the next attempt prove again;
//! - registering with the proof costs about what registering without it costs (`--ignored`
//!   `registration_time_and_parked_connections`, prints the numbers).

use std::collections::HashSet;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use ct_agent::agent_key::{
    register_tunnel_stream_proven, tcp_channel_binding, AgentKeyFiles, EdgeLacksKeyProof, KeyProofRefused, ProofGate,
};
use ct_agent::identity::AgentIdentity;
use ct_agent::transport::{register_tunnel_stream_browser_ping_capable, register_tunnel_stream_ping_capable, tcp_tls_connect};
use ct_common::agent_binding::{AgentBinding, SignedAgentBinding};
use ct_common::pow::Challenge;
use ct_common::RoutingToken;
use ct_edge::state::{agent_key_token_hash, AgentKeyMode, AgentKeyReason, EdgeState};
use quinn::Connection;
use rustls::pki_types::CertificateDer;
use sha2::{Digest, Sha256};
use tokio::task::JoinHandle;

type State = EdgeState<Connection>;

fn now() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs()
}

fn issuer() -> ed25519_dalek::SigningKey {
    ed25519_dalek::SigningKey::from_bytes(&[0x52; 32])
}

fn token(n: u8) -> RoutingToken {
    RoutingToken([n; 32])
}

fn fresh_state(mode: AgentKeyMode) -> Arc<State> {
    let state = Arc::new(State::new());
    let evicted = state.set_agent_key_policy(mode, HashSet::new(), None, vec![issuer().verifying_key().to_bytes()]);
    assert!(evicted.is_empty());
    state
}

/// A TLS-over-TCP fallback listener. `knows_proof`: the daemon's admission; otherwise the admission of
/// an edge that predates role `'P'`.
struct TcpEdge {
    addr: SocketAddr,
    cert: CertificateDer<'static>,
    state: Arc<State>,
    task: JoinHandle<()>,
}

impl TcpEdge {
    async fn start(mode: AgentKeyMode, knows_proof: bool) -> TcpEdge {
        let (listener, acceptor, cert) = ct_edge::transport::build_tcp_tls_listener_at("127.0.0.1:0".parse().unwrap()).await.unwrap();
        let addr = listener.local_addr().unwrap();
        let state = fresh_state(mode);
        let st = Arc::clone(&state);
        let task = tokio::spawn(async move {
            loop {
                let Ok((tcp, peer)) = listener.accept().await else { return };
                let (acceptor, st) = (acceptor.clone(), Arc::clone(&st));
                tokio::spawn(async move {
                    let Ok(tls) = acceptor.accept(tcp).await else { return };
                    let challenge = Challenge { nonce: [0u8; 16], difficulty: 0 };
                    let _ = if knows_proof {
                        ct_edge::serve::serve_tcp_tls_connection(tls, &st, &challenge, None, peer.ip()).await
                    } else {
                        ct_edge::serve::serve_tcp_connection(tls, &st, &challenge, None, peer.ip()).await
                    };
                });
            }
        });
        TcpEdge { addr, cert, state, task }
    }

    async fn dial(&self) -> tokio_rustls::client::TlsStream<tokio::net::TcpStream> {
        tcp_tls_connect(self.addr, self.cert.clone()).await.expect("dial the edge")
    }
}

impl Drop for TcpEdge {
    fn drop(&mut self) {
        self.task.abort();
    }
}

struct KeyDir {
    dir: tempfile::TempDir,
    identity: AgentIdentity,
}

impl KeyDir {
    fn new(token: &RoutingToken, issued_at: u64, lifetime: u64) -> KeyDir {
        let dir = tempfile::tempdir().unwrap();
        let identity = AgentIdentity::generate();
        identity.save_secret_to(&dir.path().join("agent-key.key")).unwrap();
        let k = KeyDir { dir, identity };
        k.write_binding(token, issued_at, lifetime);
        k
    }

    fn write_binding(&self, token: &RoutingToken, issued_at: u64, lifetime: u64) {
        let binding = AgentBinding {
            tunnel_id: "tunnel-524-tcp".to_string(),
            token_hash: Sha256::digest(token.0).into(),
            agent_pubkey: self.identity.public_key_bytes(),
            issued_at,
            expires_at: issued_at + lifetime,
        };
        std::fs::write(self.dir.path().join("agent-key.binding"), SignedAgentBinding::mint(&issuer(), binding).encode()).unwrap();
    }

    fn gate(&self) -> ProofGate {
        let files = AgentKeyFiles::from_env_with(&|k| (k == "CT_AGENT_STATE_DIR").then(|| self.dir.path().display().to_string()))
            .unwrap()
            .unwrap();
        ProofGate::new(Some(files))
    }
}

async fn parked(edge: &TcpEdge, t: &RoutingToken) -> bool {
    for _ in 0..100 {
        if edge.state.has_tcp_agent(t) {
            return true;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    false
}

#[tokio::test]
async fn a_key_registers_over_the_tcp_fallback_with_the_proof_and_is_not_counted_unproven() {
    for (mode, n) in [(AgentKeyMode::Log, 0x21u8), (AgentKeyMode::Enforce, 0x22)] {
        let edge = TcpEdge::start(mode, true).await;
        let t = token(n);
        let keys = KeyDir::new(&t, now() - 60, 3600);
        let gate = keys.gate();
        let key = gate.tcp_key(&t).expect("a usable key");
        let mut stream = edge.dial().await;
        let channel = tcp_channel_binding(&stream).unwrap();
        register_tunnel_stream_proven(&mut stream, &t, b'K', None, &key, &channel).await.expect("registered with the proof");
        assert!(parked(&edge, &t).await, "mode {mode:?}: parked");
        let hash = agent_key_token_hash(&t);
        assert_eq!(edge.state.agent_key_violations_for(&hash, AgentKeyReason::UnprovenTcp), 0, "mode {mode:?}");
        assert_eq!(edge.state.agent_key_violations_for(&hash, AgentKeyReason::Unproven), 0, "mode {mode:?}");
    }
}

#[tokio::test]
async fn enforce_refuses_the_token_alone_over_tcp_and_admits_the_proof_with_its_hostname() {
    let edge = TcpEdge::start(AgentKeyMode::Enforce, true).await;
    let t = token(0x23);
    // The token alone: refused (unchanged behaviour).
    let mut plain = edge.dial().await;
    let err = register_tunnel_stream_ping_capable(&mut plain, &t).await.expect_err("refused");
    assert!(ct_agent::transport::is_registration_refusal(&err), "{err}");
    assert!(!edge.state.has_tcp_agent(&t));
    // With the key, as the browser role: in, and the hostname is bound.
    let keys = KeyDir::new(&t, now() - 60, 3600);
    let key = keys.gate().tcp_key(&t).unwrap();
    let mut stream = edge.dial().await;
    let channel = tcp_channel_binding(&stream).unwrap();
    register_tunnel_stream_proven(&mut stream, &t, b'L', Some("tcp-proof.example"), &key, &channel).await.expect("registered with the proof");
    assert_eq!(edge.state.route_host("tcp-proof.example"), Some(t.clone()));
    assert!(parked(&edge, &t).await);
    // And the thief with the token alone is still out, hostname included.
    let mut thief = edge.dial().await;
    register_tunnel_stream_browser_ping_capable(&mut thief, &t, "tcp-thief.example").await.expect_err("refused");
    assert_eq!(edge.state.route_host("tcp-thief.example"), None);
}

#[tokio::test]
async fn a_proof_made_on_another_connection_does_not_verify() {
    let edge = TcpEdge::start(AgentKeyMode::Enforce, true).await;
    let t = token(0x24);
    let keys = KeyDir::new(&t, now() - 60, 3600);
    let key = keys.gate().tcp_key(&t).unwrap();
    let elsewhere = edge.dial().await; // a hostile edge's session the agent also talks to
    let relayed = tcp_channel_binding(&elsewhere).unwrap();
    let mut stream = edge.dial().await;
    let err = register_tunnel_stream_proven(&mut stream, &t, b'K', None, &key, &relayed).await.expect_err("refused");
    assert!(err.downcast_ref::<KeyProofRefused>().is_some(), "{err}");
    assert!(!edge.state.has_tcp_agent(&t), "nothing parked");
}

#[tokio::test]
async fn an_edge_without_the_tcp_proof_drops_the_connection_and_the_gate_remembers_it() {
    let edge = TcpEdge::start(AgentKeyMode::Log, false).await;
    let t = token(0x25);
    let keys = KeyDir::new(&t, now() - 60, 3600);
    let gate = keys.gate();
    let key = gate.tcp_key(&t).unwrap();
    let mut stream = edge.dial().await;
    let channel = tcp_channel_binding(&stream).unwrap();
    let err = register_tunnel_stream_proven(&mut stream, &t, b'K', None, &key, &channel).await.expect_err("an old edge");
    assert!(err.downcast_ref::<EdgeLacksKeyProof>().is_some(), "{err}");
    assert!(!ct_agent::transport::is_registration_refusal(&err), "not a revocation signal");
    gate.note_tcp_proof_failed(&err);
    assert!(gate.tcp_key(&t).is_none(), "no second attempt for a while");
    // As before, on a fresh connection.
    let mut again = edge.dial().await;
    register_tunnel_stream_ping_capable(&mut again, &t).await.expect("the old registration");
    assert!(parked(&edge, &t).await);
    assert_eq!(edge.state.agent_key_violations_for(&agent_key_token_hash(&t), AgentKeyReason::UnprovenTcp), 1);
    // A new binding is the reason to try again at once.
    gate.note_binding_installed();
    assert!(gate.tcp_key(&t).is_some());
}

/// Registration time and parked connections, with the proof and without. Run with
/// `cargo test -p ct-agent --test agent_key_tcp_proof -- --ignored --nocapture`.
#[tokio::test]
#[ignore = "a measurement, prints numbers"]
async fn registration_time_and_parked_connections() {
    const N: usize = 200;
    let edge = TcpEdge::start(AgentKeyMode::Log, true).await;
    let t_plain = token(0x31);
    let t_proof = token(0x32);
    let keys = KeyDir::new(&t_proof, now() - 60, 3600);
    let key = keys.gate().tcp_key(&t_proof).unwrap();
    let mut held = Vec::new();
    let mut plain_times: Vec<Duration> = Vec::new();
    let mut proof_times: Vec<Duration> = Vec::new();
    for _ in 0..N {
        // dial time is not part of the registration: measure from the first byte to the ack
        let mut s = edge.dial().await;
        let started = Instant::now();
        register_tunnel_stream_ping_capable(&mut s, &t_plain).await.unwrap();
        plain_times.push(started.elapsed());
        held.push(s);
        let mut s = edge.dial().await;
        let channel = tcp_channel_binding(&s).unwrap();
        let started = Instant::now();
        register_tunnel_stream_proven(&mut s, &t_proof, b'K', None, &key, &channel).await.unwrap();
        proof_times.push(started.elapsed());
        held.push(s);
    }
    let stats = |v: &mut Vec<Duration>| {
        v.sort();
        (v[v.len() / 2], v[v.len() * 95 / 100], v.iter().sum::<Duration>() / v.len() as u32)
    };
    let (p50, p95, mean) = stats(&mut plain_times);
    println!("plain 'K':   n={N} median={p50:?} p95={p95:?} mean={mean:?}");
    let (p50, p95, mean) = stats(&mut proof_times);
    println!("proven 'K':  n={N} median={p50:?} p95={p95:?} mean={mean:?}");
    println!("parked: plain={} proven={}", edge.state.tcp_parked_for(&t_plain), edge.state.tcp_parked_for(&t_proof));
    assert_eq!(edge.state.tcp_parked_for(&t_plain), N);
    assert_eq!(edge.state.tcp_parked_for(&t_proof), N);
}
