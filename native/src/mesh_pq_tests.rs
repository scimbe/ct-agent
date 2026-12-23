//! Tests of profile `mesh-pq` at the agent's real entry points. Each side of a session runs
//! under its own settings ([`super::with_settings`]), so one test process holds a mesh in
//! mixed operation. Every wait is bounded: a wrong byte makes a test fail, never hang.

use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;

use ct_common::ctwrap::mesh::{self, MeshE2eMode, MeshPqPeer, TunnelClientKey};
use ct_common::noise::{generate_static_keypair, noise_pump};
use tokio::io::{duplex, split, AsyncReadExt, AsyncWriteExt, DuplexStream};

use super::*;
use crate::channel_run::{run_channel_session_on_stream, run_relay_session_declining_upgrades, ChannelRole};

const STEP: Duration = Duration::from_secs(20);

async fn within<T>(what: &str, fut: impl std::future::Future<Output = T>) -> T {
    tokio::time::timeout(STEP, fut).await.unwrap_or_else(|_| panic!("{what}: not within {STEP:?}"))
}

/// One mesh node: its Noise key, its ML-KEM key file and a directory for its configuration.
struct Node {
    noise_private: [u8; 32],
    noise_public: [u8; 32],
    dir: tempfile::TempDir,
}

impl Node {
    fn new() -> Self {
        let kp = generate_static_keypair();
        let dir = tempfile::tempdir().unwrap();
        keygen(dir.path().join("pq.key").to_str().unwrap()).unwrap();
        Self { noise_private: kp.private, noise_public: kp.public, dir }
    }

    fn key_path(&self) -> String {
        self.dir.path().join("pq.key").to_str().unwrap().to_string()
    }

    fn descriptor(&self) -> MeshPqPeer {
        descriptor(&self.key_path(), self.noise_public).unwrap()
    }

    /// The settings of this node with `mesh` / `tunnel` modes and the given pinned peers.
    /// `None` for both modes classic, as for a process without configuration.
    fn settings(&self, mesh: &str, tunnel: &str, peers: &[&Node]) -> Option<&'static MeshPqSettings> {
        self.settings_with(mesh, tunnel, peers, &[])
    }

    fn settings_with(
        &self,
        mesh: &str,
        tunnel: &str,
        peers: &[&Node],
        extra: &[(&str, String)],
    ) -> Option<&'static MeshPqSettings> {
        let peers_path = self.dir.path().join(format!("peers-{}", peers.len()));
        let text: String = peers.iter().map(|p| format!("{}\n", p.descriptor().encode())).collect();
        std::fs::write(&peers_path, text).unwrap();
        let mut env: HashMap<String, String> = HashMap::new();
        env.insert("CT_MESH_E2E".into(), mesh.into());
        env.insert("CT_TUNNEL_E2E".into(), tunnel.into());
        // A transition needs its end: these nodes are in the middle of one that ends tomorrow.
        for (mode, until) in [(mesh, "CT_MESH_E2E_UNTIL"), (tunnel, "CT_TUNNEL_E2E_UNTIL")] {
            if mode == "pq-accept" || mode == "pq-prefer" {
                env.insert(until.into(), tomorrow());
            }
        }
        env.insert("CT_MESH_PQ_KEY".into(), self.key_path());
        env.insert("CT_MESH_PQ_PEERS".into(), peers_path.to_str().unwrap().into());
        for (k, v) in extra {
            env.insert((*k).into(), v.clone());
        }
        let settings = MeshPqSettings::from_lookup(|k| env.get(k).cloned()).expect("valid settings");
        // Leaked on purpose: the settings of a process live as long as the process.
        settings.map(|s| &*Box::leak(Box::new(s)))
    }
}

/// Unix seconds one day from now, as a deadline value.
fn tomorrow() -> String {
    (std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs() + 86_400).to_string()
}

/// The lookup of a test environment. A transition mode gets the deadline it needs (tomorrow)
/// unless the pairs say one themselves.
fn lookup(pairs: &[(&str, &str)]) -> impl Fn(&str) -> Option<String> {
    let mut map: HashMap<String, String> = pairs.iter().map(|(k, v)| (k.to_string(), v.to_string())).collect();
    for (mode, until) in [("CT_MESH_E2E", "CT_MESH_E2E_UNTIL"), ("CT_TUNNEL_E2E", "CT_TUNNEL_E2E_UNTIL")] {
        if matches!(map.get(mode).map(String::as_str), Some("pq-accept" | "pq-prefer")) && !map.contains_key(until) {
            map.insert(until.to_string(), tomorrow());
        }
    }
    move |k| map.get(k).cloned()
}

fn bare_lookup(pairs: &[(&str, &str)]) -> impl Fn(&str) -> Option<String> {
    let map: HashMap<String, String> = pairs.iter().map(|(k, v)| (k.to_string(), v.to_string())).collect();
    move |k| map.get(k).cloned()
}

/// Decision 30a: where the profile is configured for a plane, pq-required is what an unset
/// mode means; the two modes in between need the day they end, and end on it.
#[test]
fn pq_required_is_the_default_of_a_configured_plane_and_a_transition_has_an_end() {
    let (node, peer) = (Node::new(), Node::new());
    let key = node.key_path();
    let peers_path = node.dir.path().join("peers-default");
    std::fs::write(&peers_path, format!("{}\n", peer.descriptor().encode())).unwrap();
    let peers = peers_path.to_str().unwrap();

    // Peers pinned, no mode: channel sessions are pq-required; tunnels, with no client pinned
    // and no mode, stay classic.
    let s = MeshPqSettings::from_lookup(bare_lookup(&[("CT_MESH_PQ_KEY", &key), ("CT_MESH_PQ_PEERS", peers)])).unwrap().unwrap();
    assert_eq!((s.mesh_mode(), s.tunnel_mode()), (MeshE2eMode::PqRequired, MeshE2eMode::Classic));
    assert!(s.mesh.is_default());
    assert_eq!(s.status()["channel_sessions"]["text"], "pq-required (default)");
    assert_eq!(s.status()["channel_sessions"]["answers_classic"], false);
    assert!(s.warnings().is_empty());
    // A peer that is not pinned gets no session, and no classic one instead.
    assert_eq!(s.channel_pq(&node.noise_public).unwrap_err().kind(), std::io::ErrorKind::PermissionDenied);
    assert_eq!(s.channel_pq(&peer.noise_public).unwrap().unwrap().mode, MeshE2eMode::PqRequired);
    // Clients pinned, no mode: tunnels are pq-required.
    let s = MeshPqSettings::from_lookup(bare_lookup(&[("CT_MESH_PQ_KEY", &key), ("CT_TUNNEL_PQ_CLIENTS", peers)])).unwrap().unwrap();
    assert_eq!((s.mesh_mode(), s.tunnel_mode()), (MeshE2eMode::Classic, MeshE2eMode::PqRequired));
    // Classic on a configured plane only by name.
    assert!(MeshPqSettings::from_lookup(bare_lookup(&[("CT_MESH_E2E", "classic"), ("CT_MESH_PQ_KEY", &key), ("CT_MESH_PQ_PEERS", peers)]))
        .unwrap()
        .is_none());

    // A transition without its end does not start, on either plane.
    for (mode_var, until_var) in [("CT_MESH_E2E", "CT_MESH_E2E_UNTIL"), ("CT_TUNNEL_E2E", "CT_TUNNEL_E2E_UNTIL")] {
        for mode in ["pq-accept", "pq-prefer"] {
            let base = [(mode_var, mode), ("CT_MESH_PQ_KEY", key.as_str()), ("CT_MESH_PQ_PEERS", peers)];
            let err = MeshPqSettings::from_lookup(bare_lookup(&base)).unwrap_err();
            assert!(err.contains(&format!("{until_var}=YYYY-MM-DD")), "{err}");
            let mut far = base.to_vec();
            far.push((until_var, "2999-01-01"));
            assert!(MeshPqSettings::from_lookup(bare_lookup(&far)).unwrap_err().contains("at most 90 days"));
        }
        let fixed = [(mode_var, "pq-required"), (until_var, "2999-01-01"), ("CT_MESH_PQ_KEY", key.as_str()), ("CT_MESH_PQ_PEERS", peers)];
        assert!(MeshPqSettings::from_lookup(bare_lookup(&fixed)).unwrap_err().contains("only the transitions"));
    }

    // In the transition: the configured mode, a warning at start and in the status.
    const START: u64 = 1_800_000_000;
    const END: &str = "1800086400"; // one day later
    let env = [
        ("CT_MESH_E2E", "pq-accept"),
        ("CT_MESH_E2E_UNTIL", END),
        ("CT_TUNNEL_E2E", "pq-prefer"),
        ("CT_TUNNEL_E2E_UNTIL", END),
        ("CT_MESH_PQ_KEY", key.as_str()),
        ("CT_MESH_PQ_PEERS", peers),
    ];
    let during = MeshPqSettings::from_lookup_at(bare_lookup(&env), || START).unwrap().unwrap();
    assert_eq!((during.mesh_mode(), during.tunnel_mode()), (MeshE2eMode::PqAccept, MeshE2eMode::PqPrefer));
    let warnings = during.warnings();
    assert_eq!(warnings.len(), 2);
    assert!(warnings[0].contains("WARNING: channel sessions: pq-accept (TRANSITION until 2027-01-16, 1 days left"), "{warnings:?}");
    let status = during.status();
    assert_eq!(status["channel_sessions"]["transition"], true);
    assert_eq!(status["channel_sessions"]["until"], 1_800_086_400u64);
    assert_eq!(status["channel_sessions"]["remaining_secs"], 86_400);
    assert_eq!(status["channel_sessions"]["answers_classic"], true);
    assert!(during.channel_pq(&node.noise_public).unwrap().is_none(), "pq-accept: an unpinned peer stays classic");

    // From the end on: pq-required, with the configuration unchanged.
    let after = MeshPqSettings::from_lookup_at(bare_lookup(&env), || START + 86_400).unwrap().unwrap();
    assert_eq!((after.mesh_mode(), after.tunnel_mode()), (MeshE2eMode::PqRequired, MeshE2eMode::PqRequired));
    assert_eq!(after.status()["channel_sessions"]["answers_classic"], false);
    assert_eq!(after.status()["tunnels"]["effective"], "pq-required");
    assert!(after.status()["channel_sessions"]["text"].as_str().unwrap().contains("transition ended 2027-01-16"));
    assert_eq!(after.channel_pq(&node.noise_public).unwrap_err().kind(), std::io::ErrorKind::PermissionDenied, "and no classic session for an unpinned peer");
    assert_eq!(after.channel_pq(&peer.noise_public).unwrap().unwrap().mode, MeshE2eMode::PqRequired);
}

#[test]
fn without_configuration_both_planes_are_classic() {
    assert!(MeshPqSettings::from_lookup(|_| None).unwrap().is_none());
    assert!(MeshPqSettings::from_lookup(lookup(&[("CT_MESH_E2E", "classic"), ("CT_TUNNEL_E2E", "classic")]))
        .unwrap()
        .is_none());
    // The key file is not even looked at then.
    assert!(MeshPqSettings::from_lookup(lookup(&[("CT_MESH_PQ_KEY", "/nonexistent")])).unwrap().is_none());
}

#[test]
fn a_value_that_cannot_be_honoured_is_an_error_and_never_classic() {
    let node = Node::new();
    let key = node.key_path();
    for (pairs, needle) in [
        (vec![("CT_MESH_E2E", "pq")], "CT_MESH_E2E"),
        (vec![("CT_MESH_E2E", "")], "CT_MESH_E2E"),
        (vec![("CT_MESH_E2E", "PQ-REQUIRED")], "CT_MESH_E2E"),
        (vec![("CT_TUNNEL_E2E", "on")], "CT_TUNNEL_E2E"),
        (vec![("CT_MESH_E2E", "pq-required")], "CT_MESH_PQ_KEY is required"),
        (vec![("CT_TUNNEL_E2E", "pq-accept")], "CT_MESH_PQ_KEY is required"),
        (vec![("CT_MESH_E2E", "pq-accept"), ("CT_MESH_PQ_KEY", "/nonexistent/key")], "CT_MESH_PQ_KEY /nonexistent"),
        (vec![("CT_MESH_E2E", "pq-accept"), ("CT_MESH_PQ_KEY", key.as_str())], "CT_MESH_PQ_PEERS is required"),
        (
            vec![("CT_TUNNEL_E2E", "pq-accept"), ("CT_MESH_PQ_KEY", key.as_str()), ("CT_MESH_PQ_REKEY_SECS", "1h")],
            "CT_MESH_PQ_REKEY_SECS",
        ),
        (
            vec![
                ("CT_TUNNEL_E2E", "pq-accept"),
                ("CT_MESH_PQ_KEY", key.as_str()),
                ("CT_TUNNEL_PQ_HANDSHAKES_PER_10S", "0"),
            ],
            "CT_TUNNEL_PQ_HANDSHAKES_PER_10S",
        ),
        (
            vec![("CT_TUNNEL_E2E", "pq-accept"), ("CT_MESH_PQ_KEY", key.as_str()), ("CT_TUNNEL_PQ_CLIENTS", "/nope")],
            "CT_TUNNEL_PQ_CLIENTS",
        ),
    ] {
        let err = MeshPqSettings::from_lookup(lookup(&pairs)).expect_err(&format!("{pairs:?} must not load"));
        assert!(err.contains(needle), "{pairs:?}: {err}");
    }
}

#[test]
fn rekey_limits_default_to_one_gib_and_one_hour_and_can_be_switched_off() {
    let node = Node::new();
    let s = node.settings("classic", "pq-accept", &[]).unwrap();
    assert_eq!(s.rekey(), Some(RekeyLimits { max_bytes: Some(1 << 30), max_age: Some(Duration::from_secs(3600)) }));
    let s = node
        .settings_with("classic", "pq-accept", &[], &[("CT_MESH_PQ_REKEY_BYTES", "0".into())])
        .unwrap();
    assert_eq!(s.rekey(), Some(RekeyLimits { max_bytes: None, max_age: Some(Duration::from_secs(3600)) }));
    let s = node
        .settings_with(
            "classic",
            "pq-accept",
            &[],
            &[("CT_MESH_PQ_REKEY_BYTES", "0".into()), ("CT_MESH_PQ_REKEY_SECS", "0".into())],
        )
        .unwrap();
    assert_eq!(s.rekey(), None);
}

#[test]
fn a_peer_that_is_not_pinned_stays_classic_only_in_pq_accept() {
    let (a, b, stranger) = (Node::new(), Node::new(), Node::new());
    for mode in ["pq-accept", "pq-prefer", "pq-required"] {
        let s = a.settings(mode, "classic", &[&b]).unwrap();
        let pinned = s.channel_pq(&b.noise_public).unwrap().expect("the pinned peer runs the profile");
        assert_eq!(pinned.mode, MeshE2eMode::parse(mode).unwrap());
        let unpinned = s.channel_pq(&stranger.noise_public);
        if mode == "pq-accept" {
            assert!(unpinned.unwrap().is_none(), "pq-accept: classic with a peer it has no key for");
        } else {
            let err = unpinned.expect_err("no session with an unpinned peer");
            assert_eq!(err.kind(), std::io::ErrorKind::PermissionDenied);
            assert!(err.to_string().contains("no classic one instead"), "{err}");
        }
    }
    // A tunnel-only configuration leaves channel sessions classic.
    let s = a.settings("classic", "pq-required", &[]).unwrap();
    assert!(s.channel_pq(&b.noise_public).unwrap().is_none());
}

/// A relay stream between two members and each member's local side.
struct Wire {
    a_transport: DuplexStream,
    b_transport: DuplexStream,
    a_app: DuplexStream,
    a_local: DuplexStream,
    b_app: DuplexStream,
    b_local: DuplexStream,
}

fn wire() -> Wire {
    let (a_transport, b_transport) = duplex(64 * 1024);
    let (a_app, a_local) = duplex(64 * 1024);
    let (b_app, b_local) = duplex(64 * 1024);
    Wire { a_transport, b_transport, a_app, a_local, b_app, b_local }
}

/// Run one channel session `a` (initiator) -> `b` (acceptor) through the agent's real entry
/// point, each side under its own settings. Returns whether both directions carried data,
/// and the two session results once the local sides were closed.
async fn channel_session(
    a: &Node,
    a_settings: Option<&'static MeshPqSettings>,
    b: &Node,
    b_settings: Option<&'static MeshPqSettings>,
) -> (bool, std::io::Result<()>, std::io::Result<()>) {
    let w = wire();
    let (a_priv, b_pub) = (a.noise_private, b.noise_public);
    let (b_priv, a_pub) = (b.noise_private, a.noise_public);
    let (a_transport, a_local) = (w.a_transport, w.a_local);
    let (b_transport, b_local) = (w.b_transport, w.b_local);
    let a_task = tokio::spawn(with_settings(a_settings, async move {
        let (r, s) = split(a_transport);
        run_channel_session_on_stream(s, r, ChannelRole::Initiate, &a_priv, &b_pub, a_local).await
    }));
    let b_task = tokio::spawn(with_settings(b_settings, async move {
        let (r, s) = split(b_transport);
        run_channel_session_on_stream(s, r, ChannelRole::Accept, &b_priv, &a_pub, b_local).await
    }));
    let (mut a_app, mut b_app) = (w.a_app, w.b_app);
    let carried = async {
        a_app.write_all(b"ping-A-to-B").await.ok()?;
        let mut got = [0u8; 11];
        b_app.read_exact(&mut got).await.ok()?;
        if &got != b"ping-A-to-B" {
            return None;
        }
        b_app.write_all(b"pong-B-to-A").await.ok()?;
        a_app.read_exact(&mut got).await.ok()?;
        (&got == b"pong-B-to-A").then_some(())
    };
    let carried = tokio::time::timeout(Duration::from_secs(8), carried).await.ok().flatten().is_some();
    drop(a_app);
    drop(b_app);
    let a_result = within("initiator session ends", a_task).await.unwrap();
    let b_result = within("acceptor session ends", b_task).await.unwrap();
    (carried, a_result, b_result)
}

/// The rollout table of the module doc, at the agent's entry point: every pair of modes at
/// most one step apart carries data; two steps apart with a `ct-e2e/1` initiator fails
/// closed on both sides, and no classic session comes up in its place.
#[tokio::test]
async fn channel_sessions_follow_the_rollout_table() {
    let (a, b) = (Node::new(), Node::new());
    let modes = ["classic", "pq-accept", "pq-prefer", "pq-required"];
    for ini in modes {
        for resp in modes {
            let a_settings = a.settings(ini, "classic", &[&b]);
            let b_settings = b.settings(resp, "classic", &[&a]);
            let (carried, a_result, b_result) = channel_session(&a, a_settings, &b, b_settings).await;
            let initiates_pq = matches!(ini, "pq-prefer" | "pq-required");
            let expected = if initiates_pq { resp != "classic" } else { resp != "pq-required" };
            assert_eq!(carried, expected, "{ini} -> {resp}");
            if !expected {
                assert!(a_result.is_err() && b_result.is_err(), "{ini} -> {resp}: {a_result:?} / {b_result:?}");
            }
        }
    }
}

/// Mixed operation during a rollout: a node that has no mesh-pq configuration at all (the
/// state of every node before the rollout, and of a v0.8.1 binary) against a node already in
/// `pq-accept` or `pq-prefer`, in both directions that the table allows.
#[tokio::test]
async fn an_unconfigured_node_keeps_its_sessions_with_nodes_one_step_ahead() {
    let (old, new) = (Node::new(), Node::new());
    let accept = new.settings("pq-accept", "classic", &[&old]);
    let prefer = new.settings("pq-prefer", "classic", &[&old]);
    assert!(channel_session(&old, None, &new, accept).await.0, "old initiates, pq-accept answers");
    assert!(channel_session(&new, accept, &old, None).await.0, "pq-accept initiates classically");
    assert!(channel_session(&old, None, &new, prefer).await.0, "old initiates, pq-prefer answers");
    let (carried, a_result, _) = channel_session(&new, prefer, &old, None).await;
    assert!(!carried && a_result.is_err(), "pq-prefer never falls back to classic against an old node");
}

/// A `pq-required` node refuses a member whose descriptor it does not hold before it sends
/// a byte, and a member holding the wrong ML-KEM key for it gets no session.
#[tokio::test]
async fn unpinned_and_mispinned_members_get_no_session() {
    let (a, b, other) = (Node::new(), Node::new(), Node::new());
    // a does not hold b's descriptor.
    let (carried, a_result, _) =
        channel_session(&a, a.settings("pq-required", "classic", &[]), &b, b.settings("pq-required", "classic", &[&a]))
            .await;
    assert!(!carried);
    assert_eq!(a_result.unwrap_err().kind(), std::io::ErrorKind::PermissionDenied);
    // a holds a descriptor for b's Noise key with another node's ML-KEM key.
    let forged = MeshPqPeer { noise: b.noise_public, mlkem: other.descriptor().mlkem };
    let peers_path = a.dir.path().join("forged");
    std::fs::write(&peers_path, format!("{}\n", forged.encode())).unwrap();
    let key = a.key_path();
    let forged_settings = MeshPqSettings::from_lookup(lookup(&[
        ("CT_MESH_E2E", "pq-required"),
        ("CT_MESH_PQ_KEY", key.as_str()),
        ("CT_MESH_PQ_PEERS", peers_path.to_str().unwrap()),
    ]))
    .unwrap()
    .map(|s| &*Box::leak(Box::new(s)));
    let (carried, a_result, b_result) =
        channel_session(&a, forged_settings, &b, b.settings("pq-required", "classic", &[&a])).await;
    assert!(!carried && a_result.is_err() && b_result.is_err());
}

/// The byte limit of a `ct-e2e/1` session: the session ends with the rekey reason on the
/// side that reached it, in bounded time, and the next session (a fresh handshake) works.
#[tokio::test]
async fn a_session_ends_at_its_rekey_byte_limit_and_the_next_one_comes_up() {
    let (a, b) = (Node::new(), Node::new());
    let limit = [("CT_MESH_PQ_REKEY_BYTES", "4096".to_string())];
    let a_settings = a.settings_with("pq-required", "classic", &[&b], &limit);
    let b_settings = b.settings_with("pq-required", "classic", &[&a], &limit);

    let w = wire();
    let (a_priv, b_pub) = (a.noise_private, b.noise_public);
    let (b_priv, a_pub) = (b.noise_private, a.noise_public);
    let (a_transport, a_local, b_transport, b_local) = (w.a_transport, w.a_local, w.b_transport, w.b_local);
    let a_task = tokio::spawn(with_settings(a_settings, async move {
        let (r, s) = split(a_transport);
        run_channel_session_on_stream(s, r, ChannelRole::Initiate, &a_priv, &b_pub, a_local).await
    }));
    let b_task = tokio::spawn(with_settings(b_settings, async move {
        let (r, s) = split(b_transport);
        run_channel_session_on_stream(s, r, ChannelRole::Accept, &b_priv, &a_pub, b_local).await
    }));
    let (mut a_app, mut b_app) = (w.a_app, w.b_app);
    // 4096 bytes arrive; the limit is reached with them.
    a_app.write_all(&[7u8; 4096]).await.unwrap();
    let mut got = vec![0u8; 4096];
    within("the bytes below the limit arrive", b_app.read_exact(&mut got)).await.unwrap();
    assert_eq!(got, vec![7u8; 4096]);
    let a_result = within("the initiator's session ends at the limit", a_task).await.unwrap();
    let b_result = within("the acceptor's session ends at the limit", b_task).await.unwrap();
    let reasons = format!("{a_result:?} {b_result:?}");
    assert!(reasons.contains("rekey limit"), "{reasons}");
    drop((a_app, b_app));

    // The rebuilt session: same nodes, fresh handshake.
    assert!(channel_session(&a, a_settings, &b, b_settings).await.0);
}

/// The age limit, and that a classic session of the same process is not touched by it.
#[tokio::test]
async fn a_session_ends_at_its_rekey_age_limit_but_a_classic_one_does_not() {
    let (a, b) = (Node::new(), Node::new());
    let limit = [("CT_MESH_PQ_REKEY_SECS", "1".to_string())];
    for (mode, ends) in [("pq-required", true), ("pq-accept", false)] {
        let a_settings = a.settings_with(mode, "classic", &[&b], &limit);
        let b_settings = b.settings_with(mode, "classic", &[&a], &limit);
        let w = wire();
        let (a_priv, b_pub) = (a.noise_private, b.noise_public);
        let (b_priv, a_pub) = (b.noise_private, a.noise_public);
        let (a_transport, a_local, b_transport, b_local) = (w.a_transport, w.a_local, w.b_transport, w.b_local);
        let mut a_task = tokio::spawn(with_settings(a_settings, async move {
            let (r, s) = split(a_transport);
            run_channel_session_on_stream(s, r, ChannelRole::Initiate, &a_priv, &b_pub, a_local).await
        }));
        let b_task = tokio::spawn(with_settings(b_settings, async move {
            let (r, s) = split(b_transport);
            run_channel_session_on_stream(s, r, ChannelRole::Accept, &b_priv, &a_pub, b_local).await
        }));
        let (mut a_app, mut b_app) = (w.a_app, w.b_app);
        a_app.write_all(b"x").await.unwrap();
        let mut one = [0u8; 1];
        within("first byte", b_app.read_exact(&mut one)).await.unwrap();
        let ended = tokio::time::timeout(Duration::from_secs(4), &mut a_task).await;
        if ends {
            let result = ended.expect("the ct-e2e/1 session ends after its age limit").unwrap();
            assert!(format!("{result:?}").contains("rekey limit"), "{result:?}");
        } else {
            assert!(ended.is_err(), "pq-accept initiates classically: no rekey limit on that session");
            // Still alive and carrying data.
            a_app.write_all(b"y").await.unwrap();
            within("second byte", b_app.read_exact(&mut one)).await.unwrap();
            assert_eq!(&one, b"y");
        }
        drop((a_app, b_app));
        if !ends {
            let _ = within("the classic initiator ends", a_task).await;
        }
        let _ = within("the acceptor ends", b_task).await;
    }
}

/// The relay session that declines upgrades (the default relay path of `ct-agent channel`)
/// under the profile: data flows under `ct-e2e/1`, and against an unconfigured node it
/// follows the same table.
#[tokio::test]
async fn the_upgrade_declining_relay_session_runs_the_profile() {
    let (a, b) = (Node::new(), Node::new());
    for (ini, resp, expected) in [
        ("pq-required", "pq-required", true),
        ("pq-prefer", "pq-accept", true),
        ("classic", "pq-prefer", true),
        ("pq-required", "classic", false),
    ] {
        let a_settings = a.settings(ini, "classic", &[&b]);
        let b_settings = b.settings(resp, "classic", &[&a]);
        let w = wire();
        let (a_priv, b_pub) = (a.noise_private, b.noise_public);
        let (b_priv, a_pub) = (b.noise_private, a.noise_public);
        let (a_transport, a_local, b_transport, b_local) = (w.a_transport, w.a_local, w.b_transport, w.b_local);
        let a_task = tokio::spawn(with_settings(a_settings, async move {
            let (r, s) = split(a_transport);
            run_relay_session_declining_upgrades(s, r, a_local, ChannelRole::Initiate, &a_priv, &b_pub).await
        }));
        let b_task = tokio::spawn(with_settings(b_settings, async move {
            let (r, s) = split(b_transport);
            run_relay_session_declining_upgrades(s, r, b_local, ChannelRole::Accept, &b_priv, &a_pub).await
        }));
        let (mut a_app, mut b_app) = (w.a_app, w.b_app);
        let carried = async {
            a_app.write_all(b"ping-over-relay").await.ok()?;
            let mut got = [0u8; 15];
            b_app.read_exact(&mut got).await.ok()?;
            b_app.write_all(b"pong-over-relay").await.ok()?;
            a_app.read_exact(&mut got).await.ok()?;
            (&got == b"pong-over-relay").then_some(())
        };
        let carried = tokio::time::timeout(Duration::from_secs(8), carried).await.ok().flatten().is_some();
        assert_eq!(carried, expected, "{ini} -> {resp}");
        a_task.abort();
        b_task.abort();
    }
}

/// The upgradable relay session with a direct leg: relay handshake and direct handshake both
/// run `ct-e2e/1`, and the stream survives the cutover.
#[tokio::test]
async fn an_upgrade_to_a_direct_leg_stays_under_ct_e2e1() {
    use ct_common::upgrade::{Role, UpgradeCoordinator};
    let (a, b) = (Node::new(), Node::new());
    let a_settings = a.settings("pq-required", "classic", &[&b]).unwrap();
    let b_settings = b.settings("pq-required", "classic", &[&a]).unwrap();
    let a_pq = a_settings.channel_pq(&b.noise_public).unwrap();
    let b_pq = b_settings.channel_pq(&a.noise_public).unwrap();
    assert!(a_pq.is_some() && b_pq.is_some());

    let w = wire();
    // The direct link the upgrade cuts over to.
    let (a_direct, b_direct) = duplex(64 * 1024);
    let (a_priv, b_pub) = (a.noise_private, b.noise_public);
    let (b_priv, a_pub) = (b.noise_private, a.noise_public);
    let (a_transport, a_local, b_transport, b_local) = (w.a_transport, w.a_local, w.b_transport, w.b_local);
    let a_task = tokio::spawn(async move {
        let (r, s) = split(a_transport);
        upgradable_initiator(
            s,
            r,
            a_local,
            &a_priv,
            &b_pub,
            UpgradeCoordinator::with_backoff(Role::Initiator, 0, 1, 100),
            1,
            a_pq,
            || async { Some("192.0.2.1:4433".to_string()) },
            move || async move { direct_over_duplex(a_direct, false, &a_priv, &b_pub, a_pq).await.ok() },
        )
        .await
    });
    let cut_over = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let cut = cut_over.clone();
    let b_task = tokio::spawn(async move {
        let (r, s) = split(b_transport);
        upgradable_responder_verified(
            s,
            r,
            b_local,
            &b_priv,
            &a_pub,
            UpgradeCoordinator::with_backoff(Role::Responder, 0, 1, 100),
            1,
            b_pq,
            |_endpoint: String| async { true },
            move |_endpoint: String, expected: [u8; 32]| async move {
                let session = direct_over_duplex(b_direct, true, &b_priv, &expected, b_pq).await.ok();
                cut.store(session.is_some(), std::sync::atomic::Ordering::SeqCst);
                session
            },
        )
        .await
    });
    let (mut a_app, mut b_app) = (w.a_app, w.b_app);
    // Keep data flowing across the cutover and compare every byte.
    let total = 200_000usize;
    let payload: Vec<u8> = (0..total).map(|i| (i % 251) as u8).collect();
    let expected = payload.clone();
    let writer = tokio::spawn(async move {
        for chunk in payload.chunks(1000) {
            a_app.write_all(chunk).await.unwrap();
            tokio::time::sleep(Duration::from_millis(2)).await;
        }
        a_app
    });
    let mut got = vec![0u8; total];
    within("200 kB across the cutover", b_app.read_exact(&mut got)).await.unwrap();
    assert_eq!(got, expected, "every byte across the relay-to-direct cutover");
    assert!(cut_over.load(std::sync::atomic::Ordering::SeqCst), "the direct ct-e2e/1 session was established");
    drop(within("writer", writer).await.unwrap());
    a_task.abort();
    b_task.abort();
}

/// Serve one tunnel through the agent's real `serve_noise_stream` under `origin_settings`
/// and try the given client against it. Returns the echoed bytes, or `None` when no tunnel
/// came up, and the agent's result.
async fn tunnel(
    origin: &Node,
    origin_settings: Option<&'static MeshPqSettings>,
    client: Client<'_>,
) -> (Option<Vec<u8>>, Result<(), BoxError>) {
    use tokio::net::TcpListener;
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin_addr = listener.local_addr().unwrap();
    let echo = tokio::spawn(async move {
        if let Ok((mut sock, _)) = listener.accept().await {
            let (mut r, mut w) = sock.split();
            let _ = tokio::io::copy(&mut r, &mut w).await;
            let _ = w.shutdown().await;
        }
    });
    let (client_cipher, agent_cipher) = duplex(256 * 1024);
    let origin_private = origin.noise_private;
    let metrics = Arc::new(ct_common::metrics::TunnelMetrics::new());
    let agent = tokio::spawn(with_settings(origin_settings, async move {
        let (r, s) = split(agent_cipher);
        let (gate, _) = crate::local_auth::LocalAuthGate::from_env(None, |_| None).unwrap();
        crate::serve::serve_noise_stream(s, r, origin_addr, &[origin_private], metrics, &gate).await
    }));

    let (mut c_read, mut c_write) = split(client_cipher);
    let transport = match client {
        Client::Pq { key, origin: pinned } => within(
            "ct-e2e/1 client handshake",
            mesh::tunnel_initiate(&mut c_write, &mut c_read, &key.noise_private, &key.mlkem, pinned, &[]),
        )
        .await
        .ok()
        .map(|established| established.transport),
        Client::Classic => {
            use ct_common::noise::{client_handshake, frame, read_frame};
            let kp = generate_static_keypair();
            let mut hs = client_handshake(&kp.private, &origin.noise_public).unwrap();
            let mut buf = vec![0u8; 65535];
            let n = hs.write_message(&[], &mut buf).unwrap();
            c_write.write_all(&frame(&buf[..n])).await.unwrap();
            match within("classic message 2 or a refusal", read_frame(&mut c_read)).await {
                Ok(m2) if hs.read_message(&m2, &mut buf).is_ok() => hs.into_transport_mode().ok(),
                _ => None,
            }
        }
    };
    let echoed = match transport {
        None => {
            drop((c_read, c_write));
            None
        }
        Some(transport) => {
            let (app_local, app_remote) = duplex(1024 * 1024);
            let pump = tokio::spawn(noise_pump(transport, tokio::io::join(c_read, c_write), app_local));
            let expected: Vec<u8> = (0..100_000u32).map(|i| (i % 251) as u8).collect();
            let (mut app_r, mut app_w) = split(app_remote);
            let payload = expected.clone();
            let writer = tokio::spawn(async move {
                app_w.write_all(&payload).await.unwrap();
                app_w.shutdown().await.unwrap();
            });
            let mut got = Vec::new();
            within("100 kB echoed", app_r.read_to_end(&mut got)).await.unwrap();
            writer.await.unwrap();
            let _ = within("client pump ends", pump).await;
            assert_eq!(got, expected);
            Some(got)
        }
    };
    let result = within("the agent's tunnel task ends", agent).await.unwrap();
    echo.abort();
    (echoed, result)
}

enum Client<'a> {
    Classic,
    Pq { key: &'a TunnelClientKey, origin: &'a MeshPqPeer },
}

/// The tunnel plane at the agent's real serve entry point: which client gets a tunnel under
/// which `CT_TUNNEL_E2E`.
#[tokio::test]
async fn tunnels_follow_the_rollout_table() {
    let origin = Node::new();
    let descriptor = origin.descriptor();
    let key = TunnelClientKey::generate();
    for (mode, classic_ok, pq_ok) in [
        ("classic", true, false),
        ("pq-accept", true, true),
        ("pq-prefer", true, true),
        ("pq-required", false, true),
    ] {
        let settings = origin.settings("classic", mode, &[]);
        let (echoed, result) = tunnel(&origin, settings, Client::Classic).await;
        assert_eq!(echoed.is_some(), classic_ok, "classic client against CT_TUNNEL_E2E={mode}");
        assert_eq!(result.is_ok(), classic_ok, "classic client against CT_TUNNEL_E2E={mode}: {result:?}");
        let (echoed, result) = tunnel(&origin, settings, Client::Pq { key: &key, origin: &descriptor }).await;
        assert_eq!(echoed.is_some(), pq_ok, "ct-e2e/1 client against CT_TUNNEL_E2E={mode}");
        assert_eq!(result.is_ok(), pq_ok, "ct-e2e/1 client against CT_TUNNEL_E2E={mode}: {result:?}");
    }
}

/// An Origin that pins its clients answers only those under `ct-e2e/1`; a client pinning the
/// wrong Origin key gets no tunnel either.
#[tokio::test]
async fn a_pinning_origin_answers_only_its_pinned_clients() {
    let origin = Node::new();
    let descriptor = origin.descriptor();
    let (pinned, stranger) = (TunnelClientKey::generate(), TunnelClientKey::generate());
    let clients_path = origin.dir.path().join("clients");
    std::fs::write(&clients_path, format!("{}\n", pinned.descriptor().encode())).unwrap();
    let settings = origin.settings_with(
        "classic",
        "pq-required",
        &[],
        &[("CT_TUNNEL_PQ_CLIENTS", clients_path.to_str().unwrap().to_string())],
    );
    assert!(tunnel(&origin, settings, Client::Pq { key: &pinned, origin: &descriptor }).await.0.is_some());
    let (echoed, result) = tunnel(&origin, settings, Client::Pq { key: &stranger, origin: &descriptor }).await;
    assert!(echoed.is_none() && result.is_err(), "a client that is not pinned gets no tunnel");

    let other = Node::new();
    let wrong = MeshPqPeer { noise: origin.noise_public, mlkem: other.descriptor().mlkem };
    let (echoed, result) = tunnel(&origin, settings, Client::Pq { key: &pinned, origin: &wrong }).await;
    assert!(echoed.is_none() && result.is_err(), "a client with the wrong Origin ML-KEM key gets no tunnel");
}

/// The handshake ceiling of the tunnel plane: beyond it the Origin refuses before any KEM
/// operation, and the classic suite next to it is not affected.
#[tokio::test]
async fn the_tunnel_handshake_ceiling_refuses_without_touching_classic_clients() {
    let origin = Node::new();
    let descriptor = origin.descriptor();
    let key = TunnelClientKey::generate();
    let settings = origin.settings_with(
        "classic",
        "pq-accept",
        &[],
        &[("CT_TUNNEL_PQ_HANDSHAKES_PER_10S", "2".to_string())],
    );
    let mut served = 0;
    for _ in 0..6 {
        if tunnel(&origin, settings, Client::Pq { key: &key, origin: &descriptor }).await.0.is_some() {
            served += 1;
        }
    }
    // Two per 10 s window; the loop may straddle one window boundary.
    assert!((2..=4).contains(&served), "served {served} of 6 with a ceiling of 2 per window");
    assert!(tunnel(&origin, settings, Client::Classic).await.0.is_some(), "classic clients are not counted");
}

#[test]
fn a_rekey_end_is_told_from_every_other_end_of_a_channel_command() {
    let rekey: Box<dyn std::error::Error + Send + Sync> = std::io::Error::other(REKEY_REASON).into();
    assert!(is_rekey_end(rekey.as_ref()));
    let lost: Box<dyn std::error::Error + Send + Sync> =
        std::io::Error::new(std::io::ErrorKind::InvalidData, "connection lost").into();
    assert!(!is_rekey_end(lost.as_ref()));
    let text: Box<dyn std::error::Error + Send + Sync> = REKEY_REASON.into();
    assert!(!is_rekey_end(text.as_ref()), "only the session's own io error counts");
    assert_eq!(REKEY_EXIT, 75);
}

/// F1: the PQ handshake budget of the direct listener is per client address, with the total as a
/// second bound, and a flood at the direct port cannot use up the relayed streams' budget.
#[test]
fn one_direct_client_cannot_drain_the_pq_handshake_budget() {
    use ct_common::ctwrap::e2e::KemGate;
    let (node, peer) = (Node::new(), Node::new());
    let key = node.key_path();
    let peers_path = node.dir.path().join("peers-gate");
    std::fs::write(&peers_path, format!("{}\n", peer.descriptor().encode())).unwrap();
    let peers = peers_path.to_str().unwrap();
    let s = MeshPqSettings::from_lookup(bare_lookup(&[
        ("CT_MESH_PQ_KEY", &key),
        ("CT_TUNNEL_PQ_CLIENTS", peers),
        ("CT_TUNNEL_PQ_HANDSHAKES_PER_10S", "16"),
    ]))
    .unwrap()
    .unwrap();
    let ip = |s: &str| TunnelSource::Direct(s.parse().unwrap());
    let drain = |from: TunnelSource, gate: &WindowKemGate<fn() -> u64>| (0..64).filter(|_| gate.admit(&from.gate_key())).count();

    // One anonymous address gets its share (16 / 8) and no more ...
    assert_eq!(drain(ip("203.0.113.7"), &s.direct_gate), 2);
    // ... and everybody else is still served: two more addresses take their shares ...
    assert_eq!(drain(ip("203.0.113.8"), &s.direct_gate), 2);
    assert_eq!(drain(ip("2001:db8:1:2::1"), &s.direct_gate), 2);
    // ... an IPv6 client is one source per /64, however its low bits vary ...
    assert_eq!(drain(ip("2001:db8:1:2:ffff::9"), &s.direct_gate), 0);
    assert_eq!(drain(ip("2001:db8:1:3::1"), &s.direct_gate), 2);
    // ... an IPv4-mapped address is the IPv4 address ...
    assert_eq!(drain(ip("::ffff:203.0.113.7"), &s.direct_gate), 0);
    // ... the global bound still holds (16 in all, 4 sources of 2 used so far; 4 more fit) ...
    let many: usize = (0..64u8).map(|n| drain(ip(&format!("198.51.100.{n}")), &s.direct_gate)).sum();
    assert_eq!(many, 16 - 8, "the total is the second bound");
    // ... and the relayed streams' bucket was never touched by any of it.
    assert_eq!(drain(TunnelSource::Relayed, &s.tunnel_gate), 16);
}
