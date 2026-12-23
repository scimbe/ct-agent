//! The agent's key proof against a real `ct-edge` (scimbe/ct-agent#524).
//!
//! The edge side is `ct_edge::serve::serve_agent_connection` with the policy the operator
//! sets (`set_agent_key_policy`), in this process on loopback -- the same admission code the
//! daemon runs. The agent side is `ct_agent::agent_key::ProofGate` (one registration attempt)
//! and, where the reconnect behaviour is the point, `ct_agent::serve::run_agent` itself.
//!
//! What this holds in place:
//!
//! - an agent with a key registers with `'V'` and the edge pins it; an agent without one
//!   registers as before (`'A'`) on a tunnel that is not enforced;
//! - on an enforced tunnel an agent that only knows the token is refused, and a proven agent
//!   is not displaced by it;
//! - an edge that does not know `'V'`, and an edge that does not trust the binding's issuer,
//!   cost one failed attempt, then the agent registers as before; neither is a revocation;
//! - a proof the agent makes on its connection to a hostile edge cannot be replayed to the
//!   real one (finding 6 of the edge audit);
//! - a renewed binding is picked up at the next registration, an expired one is not used.

use std::collections::HashSet;
use std::net::SocketAddr;
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use ct_agent::agent_key::{AgentKeyFiles, EdgeLacksKeyProof, KeyProofRefused, ProofGate, RegisteredAs};
use ct_agent::config::AgentConfig;
use ct_agent::identity::AgentIdentity;
use ct_agent::transport::{dial_quic, is_registration_refusal};
use ct_common::agent_binding::{AgentBinding, SignedAgentBinding};
use ct_common::pow::Challenge;
use ct_common::RoutingToken;
use ct_edge::state::{agent_key_token_hash, AgentKeyMode, AgentKeyReason, EdgeState};
use quinn::{Connection, Endpoint};
use rustls::pki_types::CertificateDer;
use sha2::{Digest, Sha256};
use tokio::task::JoinHandle;

type EdgeStateQuic = EdgeState<Connection>;

fn now() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs()
}

fn issuer() -> ed25519_dalek::SigningKey {
    ed25519_dalek::SigningKey::from_bytes(&[0x51; 32])
}

/// An edge with `mode` for every tunnel, trusting `issuer`, serving each connection with
/// `serve_agent_connection` -- the admission the daemon's accept loop runs.
struct TestEdge {
    addr: SocketAddr,
    cert: CertificateDer<'static>,
    /// What the accept loop serves with; [`TestEdge::restart`] swaps it.
    state: Arc<Mutex<Arc<EdgeStateQuic>>>,
    /// The agents' source addresses in the order the edge accepted them.
    accepted: Arc<Mutex<Vec<SocketAddr>>>,
    live: Arc<Mutex<Vec<Connection>>>,
    task: JoinHandle<()>,
}

fn fresh_state(mode: AgentKeyMode) -> Arc<EdgeStateQuic> {
    let state = Arc::new(EdgeStateQuic::new());
    let evicted = state.set_agent_key_policy(mode, HashSet::new(), None, vec![issuer().verifying_key().to_bytes()]);
    assert!(evicted.is_empty());
    state
}

impl TestEdge {
    fn start(mode: AgentKeyMode) -> TestEdge {
        let (server, cert) = ct_edge::transport::build_server_endpoint_with_cert().expect("edge");
        TestEdge::on(server, cert, fresh_state(mode))
    }

    fn on(server: Endpoint, cert: CertificateDer<'static>, state: Arc<EdgeStateQuic>) -> TestEdge {
        let addr = server.local_addr().unwrap();
        let state = Arc::new(Mutex::new(state));
        let (accepted, live) = (Arc::new(Mutex::new(Vec::new())), Arc::new(Mutex::new(Vec::new())));
        let task = tokio::spawn(accept_loop(server, Arc::clone(&state), Arc::clone(&accepted), Arc::clone(&live)));
        TestEdge { addr, cert, state, accepted, live, task }
    }

    fn state(&self) -> Arc<EdgeStateQuic> {
        Arc::clone(&self.state.lock().unwrap())
    }

    /// What an agent sees when the edge process is restarted: every connection closed, the
    /// registrations gone, the policy read again. Same address, same certificate.
    fn restart(&self, mode: AgentKeyMode) {
        *self.state.lock().unwrap() = fresh_state(mode);
        for conn in self.live.lock().unwrap().drain(..) {
            conn.close(0u32.into(), b"restart");
        }
    }

    async fn dial(&self) -> Connection {
        dial_quic(self.addr, self.cert.clone()).await.expect("dial the edge")
    }
}

impl Drop for TestEdge {
    fn drop(&mut self) {
        self.task.abort();
    }
}

async fn accept_loop(
    server: Endpoint,
    state: Arc<Mutex<Arc<EdgeStateQuic>>>,
    accepted: Arc<Mutex<Vec<SocketAddr>>>,
    live: Arc<Mutex<Vec<Connection>>>,
) {
    while let Some(incoming) = server.accept().await {
        let (state, accepted, live) = (Arc::clone(&state), Arc::clone(&accepted), Arc::clone(&live));
        tokio::spawn(async move {
            let Ok(conn) = incoming.await else { return };
            accepted.lock().unwrap().push(conn.remote_address());
            live.lock().unwrap().push(conn.clone());
            let state = Arc::clone(&state.lock().unwrap());
            let challenge = Challenge { nonce: [0u8; 16], difficulty: 0 };
            let _ = ct_edge::serve::serve_agent_connection(&conn, &state, &challenge).await;
            conn.closed().await;
        });
    }
}

fn token(n: u8) -> RoutingToken {
    RoutingToken([n; 32])
}

/// A state directory with a key and a binding for `token` valid from `issued_at` for `lifetime`.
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
            tunnel_id: "tunnel-524".to_string(),
            token_hash: Sha256::digest(token.0).into(),
            agent_pubkey: self.identity.public_key_bytes(),
            issued_at,
            expires_at: issued_at + lifetime,
        };
        let signed = SignedAgentBinding::mint(&issuer(), binding);
        std::fs::write(self.dir.path().join("agent-key.binding"), signed.encode()).unwrap();
    }

    fn files(&self) -> AgentKeyFiles {
        AgentKeyFiles::from_env_with(&|k| (k == "CT_AGENT_STATE_DIR").then(|| self.dir.path().display().to_string()))
            .unwrap()
            .unwrap()
    }

    fn gate(&self) -> ProofGate {
        ProofGate::new(Some(self.files()))
    }
}

async fn register(gate: &ProofGate, edge: &TestEdge, token: &RoutingToken) -> Result<RegisteredAs, Box<dyn std::error::Error + Send + Sync>> {
    let conn = edge.dial().await;
    let r = gate.register(&conn, token).await;
    std::mem::forget(conn); // the registration lives as long as the connection: keep it open
    r
}

// ---------------------------------------------------------------------------------------------
// New agent, new edge
// ---------------------------------------------------------------------------------------------

#[tokio::test]
async fn an_agent_with_a_key_registers_with_the_proof_and_the_edge_pins_it() {
    let edge = TestEdge::start(AgentKeyMode::Log);
    let t = token(0x11);
    let keys = KeyDir::new(&t, now() - 60, 3600);
    let how = register(&keys.gate(), &edge, &t).await.expect("registers");
    assert_eq!(how, RegisteredAs::Proven);
    assert!(edge.state().is_known(&t));
    let hash = agent_key_token_hash(&t);
    assert!(edge.state().agent_key_ready_for_enforce(&hash), "the edge counted a proven admission and nothing else");
    assert_eq!(edge.state().agent_key_violations_for(&hash, AgentKeyReason::Unproven), 0);
}

#[tokio::test]
async fn an_agent_without_a_key_registers_as_before_and_is_counted_unproven() {
    let edge = TestEdge::start(AgentKeyMode::Log);
    let t = token(0x12);
    let how = register(&ProofGate::new(None), &edge, &t).await.expect("registers");
    assert_eq!(how, RegisteredAs::Plain);
    assert!(edge.state().is_known(&t));
    assert_eq!(edge.state().agent_key_violations_for(&agent_key_token_hash(&t), AgentKeyReason::Unproven), 1);
}

#[tokio::test]
async fn enforce_refuses_an_agent_that_only_knows_the_token() {
    let edge = TestEdge::start(AgentKeyMode::Enforce);
    let t = token(0x13);
    let err = register(&ProofGate::new(None), &edge, &t).await.expect_err("refused");
    assert!(is_registration_refusal(&err), "the edge's wire NO to an 'A': {err}");
    assert!(!edge.state().is_known(&t));
    // The same tunnel, with the key: in.
    let keys = KeyDir::new(&t, now() - 60, 3600);
    assert_eq!(register(&keys.gate(), &edge, &t).await.unwrap(), RegisteredAs::Proven);
    assert!(edge.state().is_known(&t));
}

#[tokio::test]
async fn a_proven_agent_is_not_displaced_by_an_unproven_one() {
    let edge = TestEdge::start(AgentKeyMode::Enforce);
    let t = token(0x14);
    let keys = KeyDir::new(&t, now() - 60, 3600);
    register(&keys.gate(), &edge, &t).await.expect("the proven agent");
    let proven_from = edge.accepted.lock().unwrap()[0];

    let err = register(&ProofGate::new(None), &edge, &t).await.expect_err("the impostor");
    assert!(is_registration_refusal(&err));
    let routes = edge.state().routes(&t);
    assert_eq!(routes.len(), 1, "no second registration");
    assert_eq!(routes[0].remote_address(), proven_from, "the traffic still goes to the proven agent");
}

#[tokio::test]
async fn a_second_key_with_an_older_binding_does_not_take_over_a_pinned_tunnel() {
    let edge = TestEdge::start(AgentKeyMode::Enforce);
    let t = token(0x15);
    let rightful = KeyDir::new(&t, now() - 60, 3600);
    register(&rightful.gate(), &edge, &t).await.expect("the rightful agent");
    // Another key whose binding the issuer signed EARLIER: not newer than the pin.
    let other = KeyDir::new(&t, now() - 600, 3600);
    let err = register(&other.gate(), &edge, &t).await.expect_err("stale binding");
    assert!(err.downcast_ref::<KeyProofRefused>().is_some(), "{err}");
    assert_eq!(edge.state().routes(&t).len(), 1);
    assert_eq!(edge.state().agent_key_violations_for(&agent_key_token_hash(&t), AgentKeyReason::StaleBinding), 1);
}

/// scimbe/ct-agent#524: a refused proof is what tells the enrolment worker that the binding may
/// be stale (an owner's reset); a new binding clears the flag and the cooldown, so the very next
/// registration proves again instead of waiting out the plain-registration cooldown.
#[tokio::test]
async fn a_refused_proof_flags_the_gate_and_a_new_binding_lets_the_next_registration_prove_again() {
    let edge = TestEdge::start(AgentKeyMode::Enforce);
    let t = token(0x1f);
    register(&KeyDir::new(&t, now() - 60, 3600).gate(), &edge, &t).await.expect("the pinned agent");
    let other = KeyDir::new(&t, now() - 600, 3600);
    let gate = other.gate();
    assert!(!gate.proof_refused_pending());
    register(&gate, &edge, &t).await.expect_err("older than the pin");
    assert!(gate.proof_refused_pending(), "the worker is told");
    assert!(gate.proof_refused_pending(), "it stays until a binding is installed");
    // The enrolment worker's work: a binding issued after the pin, and the note.
    other.write_binding(&t, now(), 3600);
    gate.note_binding_installed();
    assert_eq!(register(&gate, &edge, &t).await.expect("proves at once, no cooldown"), RegisteredAs::Proven);
}

/// Key rotation is the issuer's act: a binding for a new key, issued after the pinned one,
/// takes the tunnel over, and the old key's agent is closed and cannot come back.
#[tokio::test]
async fn a_newer_binding_for_a_new_key_rotates_the_tunnel_and_the_old_key_is_out() {
    let edge = TestEdge::start(AgentKeyMode::Enforce);
    let t = token(0x1e);
    let old = KeyDir::new(&t, now() - 600, 3600);
    let old_conn = edge.dial().await;
    assert_eq!(old.gate().register(&old_conn, &t).await.unwrap(), RegisteredAs::Proven);

    let new = KeyDir::new(&t, now() - 60, 3600);
    assert_eq!(register(&new.gate(), &edge, &t).await.unwrap(), RegisteredAs::Proven);
    let closed = tokio::time::timeout(Duration::from_secs(5), old_conn.closed()).await.expect("the old agent is closed");
    assert!(matches!(closed, quinn::ConnectionError::ApplicationClosed(_)), "{closed:?}");
    assert_eq!(edge.state().routes(&t).len(), 1);

    let err = register(&old.gate(), &edge, &t).await.expect_err("the old key cannot come back");
    assert!(err.downcast_ref::<KeyProofRefused>().is_some(), "{err}");
}

// ---------------------------------------------------------------------------------------------
// Failed proofs: the next registration is the old one
// ---------------------------------------------------------------------------------------------

/// An edge in `Log` mode that does not trust the issuer admits the registration anyway (a failed
/// proof never costs one there) and counts it; the agent has no reason to fall back.
#[tokio::test]
async fn an_edge_in_log_mode_that_does_not_trust_the_issuer_admits_the_registration_and_counts_it() {
    let (server, cert) = ct_edge::transport::build_server_endpoint_with_cert().unwrap();
    let state = Arc::new(EdgeStateQuic::new());
    let stranger = ed25519_dalek::SigningKey::from_bytes(&[0x52; 32]);
    state.set_agent_key_policy(AgentKeyMode::Log, HashSet::new(), None, vec![stranger.verifying_key().to_bytes()]);
    let edge = TestEdge::on(server, cert, Arc::clone(&state));
    let t = token(0x16);
    let keys = KeyDir::new(&t, now() - 60, 3600);
    let gate = keys.gate();

    let first = edge.dial().await;
    assert_eq!(gate.register(&first, &t).await.expect("admitted at once, no gap"), RegisteredAs::Proven);
    assert!(state.is_known(&t));
    assert_eq!(state.agent_key_violations_for(&agent_key_token_hash(&t), AgentKeyReason::BadBinding), 1);
}

/// Enforcing, the same edge refuses: one attempt costs the proof, not the next registration's route.
#[tokio::test]
async fn an_enforcing_edge_that_does_not_trust_the_issuer_refuses_the_proof() {
    let (server, cert) = ct_edge::transport::build_server_endpoint_with_cert().unwrap();
    let state = Arc::new(EdgeStateQuic::new());
    let stranger = ed25519_dalek::SigningKey::from_bytes(&[0x52; 32]);
    state.set_agent_key_policy(AgentKeyMode::Enforce, HashSet::new(), None, vec![stranger.verifying_key().to_bytes()]);
    let edge = TestEdge::on(server, cert, Arc::clone(&state));
    let t = token(0x17);
    let keys = KeyDir::new(&t, now() - 60, 3600);
    let first = edge.dial().await;
    let err = keys.gate().register(&first, &t).await.expect_err("the proof is refused");
    assert!(err.downcast_ref::<KeyProofRefused>().is_some(), "{err}");
    assert!(!is_registration_refusal(&err), "a refused proof is not a revocation signal");
    assert!(!state.is_known(&t));
}

/// An edge that predates role `'V'`: it knows `'A'` and drops anything else, the way the
/// daemon's accept loop does (a failed admission closes the connection with this reason).
fn old_edge() -> (SocketAddr, CertificateDer<'static>, Arc<Mutex<Vec<u8>>>, JoinHandle<()>) {
    let (server, cert) = ct_edge::transport::build_server_endpoint_with_cert().unwrap();
    let addr = server.local_addr().unwrap();
    let roles = Arc::new(Mutex::new(Vec::new()));
    let seen = Arc::clone(&roles);
    let task = tokio::spawn(async move {
        while let Some(incoming) = server.accept().await {
            let seen = Arc::clone(&seen);
            tokio::spawn(async move {
                let Ok(conn) = incoming.await else { return };
                let Ok((mut send, mut recv)) = conn.accept_bi().await else { return };
                let mut role = [0u8; 1];
                if recv.read_exact(&mut role).await.is_err() {
                    return;
                }
                seen.lock().unwrap().push(role[0]);
                if role[0] == b'A' {
                    let mut token = [0u8; 32];
                    let _ = recv.read_exact(&mut token).await;
                    let _ = send.write_all(b"OK").await;
                    let _ = send.finish();
                    conn.closed().await;
                } else {
                    drop((send, recv));
                    if tokio::time::timeout(Duration::from_secs(3), conn.closed()).await.is_err() {
                        conn.close(0u32.into(), b"admission failed");
                    }
                }
            });
        }
    });
    (addr, cert, roles, task)
}

#[tokio::test]
async fn an_edge_without_the_proof_costs_one_attempt_then_the_old_registration() {
    let (addr, cert, roles, task) = old_edge();
    let t = token(0x17);
    let keys = KeyDir::new(&t, now() - 60, 3600);
    let gate = keys.gate();

    let first = dial_quic(addr, cert.clone()).await.unwrap();
    let err = gate.register(&first, &t).await.expect_err("an old edge cannot take the proof");
    assert!(err.downcast_ref::<EdgeLacksKeyProof>().is_some(), "{err}");
    assert!(!is_registration_refusal(&err), "not a revocation signal");

    let second = dial_quic(addr, cert.clone()).await.unwrap();
    assert_eq!(gate.register(&second, &t).await.expect("registers as before"), RegisteredAs::Plain);
    assert_eq!(*roles.lock().unwrap(), vec![b'V', b'A'], "one 'V', then exactly what an agent without a key sends");
    task.abort();
}

#[tokio::test]
async fn run_agent_against_an_edge_without_the_proof_ends_up_registered_with_a() {
    let (addr, cert, roles, task) = old_edge();
    let t = token(0x18);
    let keys = KeyDir::new(&t, now() - 60, 3600);
    let mut cfg = AgentConfig::parse(&addr.to_string(), "127.0.0.1:9").unwrap();
    cfg.agent_key = Some(keys.files());
    let agent = tokio::spawn(async move {
        let (gate, _) = ct_agent::local_auth::LocalAuthGate::from_env(None, |_| None).unwrap();
        let _ = ct_agent::serve::run_agent(&cfg, cert, t, Arc::new(vec![[0u8; 32]]), Arc::new(gate), None).await;
    });
    let ok = wait_until(Duration::from_secs(30), || roles.lock().unwrap().contains(&b'A')).await;
    agent.abort();
    task.abort();
    assert!(ok, "the agent never fell back to 'A': {:?}", roles.lock().unwrap());
    assert_eq!(roles.lock().unwrap()[0], b'V', "the proof was tried first");
}

#[tokio::test]
async fn run_agent_registers_with_the_proof_and_reconnects_with_it_after_an_edge_restart() {
    let t = token(0x19);
    let keys = KeyDir::new(&t, now() - 60, 3600);
    let edge = TestEdge::start(AgentKeyMode::Enforce);
    let mut cfg = AgentConfig::parse(&edge.addr.to_string(), "127.0.0.1:9").unwrap();
    cfg.agent_key = Some(keys.files());
    let (cert, t2) = (edge.cert.clone(), t.clone());
    let agent = tokio::spawn(async move {
        let (gate, _) = ct_agent::local_auth::LocalAuthGate::from_env(None, |_| None).unwrap();
        let _ = ct_agent::serve::run_agent(&cfg, cert, t2, Arc::new(vec![[0u8; 32]]), Arc::new(gate), None).await;
    });
    assert!(wait_until(Duration::from_secs(20), || edge.state().is_known(&t)).await, "registered with the proof on an enforced edge");
    let before = edge.state();
    assert!(before.agent_key_ready_for_enforce(&agent_key_token_hash(&t)));

    edge.restart(AgentKeyMode::Enforce);
    assert!(
        wait_until(Duration::from_secs(60), || edge.state().is_known(&t)).await,
        "the agent registers again, with the proof, on the restarted enforced edge"
    );
    let after = edge.state();
    assert!(!Arc::ptr_eq(&before, &after));
    assert!(after.agent_key_ready_for_enforce(&agent_key_token_hash(&t)), "a proven admission, not an 'A'");
    assert_eq!(after.agent_key_violations_for(&agent_key_token_hash(&t), AgentKeyReason::Unproven), 0);
    agent.abort();
}

async fn wait_until(limit: Duration, mut cond: impl FnMut() -> bool) -> bool {
    let end = tokio::time::Instant::now() + limit;
    while tokio::time::Instant::now() < end {
        if cond() {
            return true;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    cond()
}

// ---------------------------------------------------------------------------------------------
// Finding 6: a hostile edge cannot relay the challenge
// ---------------------------------------------------------------------------------------------

#[tokio::test]
async fn an_edge_the_agent_talks_to_cannot_replay_its_proof_to_the_real_edge() {
    replay_to_the_real_edge(AgentKeyMode::Enforce, 0x1a).await;
}

/// In `Log` the real edge admits the relayed registration like any unproven one -- and counts the
/// proof as bad.
#[tokio::test]
async fn a_replayed_proof_is_counted_and_admitted_only_in_log_mode() {
    replay_to_the_real_edge(AgentKeyMode::Log, 0x1b).await;
}

async fn replay_to_the_real_edge(mode: AgentKeyMode, tok: u8) {
    let real = TestEdge::start(mode);
    let t = token(tok);
    let keys = KeyDir::new(&t, now() - 60, 3600);

    // The hostile edge: it terminates the agent's connection, opens its own to the real edge,
    // and passes the real edge's nonce to the agent and the agent's answer back.
    let (hostile, hostile_cert) = ct_edge::transport::build_server_endpoint_with_cert().unwrap();
    let hostile_addr = hostile.local_addr().unwrap();
    let (real_addr, real_cert) = (real.addr, real.cert.clone());
    let relayed_ack = Arc::new(Mutex::new(None::<Vec<u8>>));
    let sink = Arc::clone(&relayed_ack);
    let hostile_task = tokio::spawn(async move {
        let conn = hostile.accept().await.unwrap().await.unwrap();
        let (mut to_agent, mut from_agent) = conn.accept_bi().await.unwrap();
        let mut hello = [0u8; 33];
        from_agent.read_exact(&mut hello).await.unwrap();
        assert_eq!(hello[0], b'V');
        // Toward the real edge, as the agent.
        let upstream = dial_quic(real_addr, real_cert).await.unwrap();
        let (mut up_send, mut up_recv) = upstream.open_bi().await.unwrap();
        up_send.write_all(&hello).await.unwrap();
        let mut nonce = [0u8; 32];
        up_recv.read_exact(&mut nonce).await.unwrap();
        to_agent.write_all(&nonce).await.unwrap();
        // The agent's answer: u16 length, binding, signature.
        let mut len = [0u8; 2];
        from_agent.read_exact(&mut len).await.unwrap();
        let mut rest = vec![0u8; u16::from_be_bytes(len) as usize + 64];
        from_agent.read_exact(&mut rest).await.unwrap();
        up_send.write_all(&len).await.unwrap();
        up_send.write_all(&rest).await.unwrap();
        up_send.finish().unwrap();
        let ack = up_recv.read_to_end(8).await.unwrap();
        *sink.lock().unwrap() = Some(ack.clone());
        let _ = to_agent.write_all(&ack).await;
        let _ = to_agent.finish();
        conn.closed().await;
    });

    let conn = dial_quic(hostile_addr, hostile_cert).await.unwrap();
    let _ = keys.gate().register(&conn, &t).await;
    let ack = relayed_ack.lock().unwrap().clone().expect("the hostile edge reached the real one");
    let enforcing = mode == AgentKeyMode::Enforce;
    assert_eq!(ack, if enforcing { b"NO".to_vec() } else { b"OK".to_vec() }, "{mode:?}: a proof made on another connection");
    assert_eq!(real.state().is_known(&t), !enforcing, "{mode:?}");
    assert_eq!(real.state().agent_key_violations_for(&agent_key_token_hash(&t), AgentKeyReason::BadProof), 1);
    hostile_task.abort();
}

// ---------------------------------------------------------------------------------------------
// Files: what is used, what is not, what is picked up
// ---------------------------------------------------------------------------------------------

#[tokio::test]
async fn an_expired_binding_is_not_used_and_a_renewed_one_is_picked_up_without_a_restart() {
    let edge = TestEdge::start(AgentKeyMode::Log);
    let t = token(0x1b);
    let keys = KeyDir::new(&t, now() - 7200, 3600); // expired an hour ago
    let gate = keys.gate();
    assert_eq!(register(&gate, &edge, &t).await.unwrap(), RegisteredAs::Plain, "no 'V' with an expired binding");
    assert_eq!(edge.state().agent_key_violations_for(&agent_key_token_hash(&t), AgentKeyReason::Expired), 0, "the edge was never asked");

    keys.write_binding(&t, now() - 60, 3600); // the issuer renews: the same key, later
    let edge2 = TestEdge::start(AgentKeyMode::Log);
    assert_eq!(register(&gate, &edge2, &t).await.unwrap(), RegisteredAs::Proven, "the same gate, the next registration");
}

#[tokio::test]
async fn a_binding_for_another_token_or_another_key_is_not_used() {
    let edge = TestEdge::start(AgentKeyMode::Log);
    let t = token(0x1c);
    let keys = KeyDir::new(&token(0x1d), now() - 60, 3600);
    assert_eq!(register(&keys.gate(), &edge, &t).await.unwrap(), RegisteredAs::Plain, "binding names another token");

    let keys = KeyDir::new(&t, now() - 60, 3600);
    AgentIdentity::generate().save_secret_to(&keys.dir.path().join("agent-key.key")).unwrap();
    let edge2 = TestEdge::start(AgentKeyMode::Log);
    assert_eq!(register(&keys.gate(), &edge2, &t).await.unwrap(), RegisteredAs::Plain, "binding names another key");
}

#[test]
fn nothing_configured_means_no_key_and_a_state_dir_means_its_default_files() {
    let get = |vars: &'static [(&'static str, &'static str)]| {
        move |k: &str| vars.iter().find(|(n, _)| *n == k).map(|(_, v)| v.to_string())
    };
    assert_eq!(AgentKeyFiles::from_env_with(&get(&[])).unwrap(), None);
    let f = AgentKeyFiles::from_env_with(&get(&[("CT_AGENT_STATE_DIR", "/var/lib/ct-agent")])).unwrap().unwrap();
    assert_eq!(f.key, Path::new("/var/lib/ct-agent/agent-key.key"));
    assert_eq!(f.binding, Path::new("/var/lib/ct-agent/agent-key.binding"));
    assert!(!f.explicit, "a default location that holds no key is silent");
    let f = AgentKeyFiles::from_env_with(&get(&[("CT_AGENT_KEY_FILE", "/k"), ("CT_AGENT_KEY_BINDING_FILE", "/b")])).unwrap().unwrap();
    assert!(f.explicit);
    assert!(AgentKeyFiles::from_env_with(&get(&[("CT_AGENT_KEY_FILE", "/k")])).is_err(), "no default for the binding without a state dir");
    // A config built the usual way has no key until the environment names one.
    assert_eq!(AgentConfig::parse("127.0.0.1:4433", "127.0.0.1:8080").unwrap().agent_key, None);
}
