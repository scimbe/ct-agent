//! The settings of a channel process: which are fixed, which come from signed state, which
//! from the machine.
//!
//! **Fixed** (PLAN 4.5, and nothing signed or configured can change them): the peer pin and
//! pair of grant checks, `pq-required`, revocation required, the grace of the grant re-check
//! equal to the freshness period, the concurrency of an accepting star, the channel id the
//! `mesh-pq` handshake is bound to (the key change in a running session, AP-17, reads it).
//! **From signed state**: the peers' keys, the grant, the grant key.
//! **From the machine** ([`MACHINE_SETTINGS`]): where the edge is. Only these names, from the
//! node's own configuration, reach a process; a name outside the list is dropped.

use std::path::Path;

use ct_common::ctwrap::mesh::{encode_key_file, MeshPqPeer};
use ct_common::ctwrap::mlkem::{MlKemKeypair, MlKemPublicKey};
use ct_topology::compile::{child_settings, Role};

use super::reconcile::{ChannelSpec, Side};

/// Settings the node's own configuration may pass to every channel process.
pub const MACHINE_SETTINGS: &[&str] = &[
    "CT_CHANNEL_BROKER",
    "CT_CHANNEL_RELAY",
    "CT_CHANNEL_LISTEN",
    "CT_CHANNEL_ADVERTISE",
    "CT_CHANNEL_FRONT_DOOR",
    "CT_CHANNEL_FRONT_DOOR_CERT",
    "CT_CHANNEL_FRONT_DOOR_SNI",
    "CT_CHANNEL_FRONT_DOOR_ONLY",
    "CT_CHANNEL_RELAY_GATE",
    "CT_CHANNEL_RELAY_GATE_CERT",
    "CT_CHANNEL_RELAY_DIRECT",
    "CT_CHANNEL_RELAY_ONLY",
    "CT_CHANNEL_HEALTH_LISTEN",
];

/// Settings the signed slice may add (a subset of what the machine may set, for what the
/// topology itself decides).
pub const SLICE_SETTINGS: &[&str] = &["CT_CHANNEL_RELAY_ONLY", "CT_CHANNEL_FORWARD_ALLOW", "CT_CHANNEL_FORWARD_ALLOW_NON_LOOPBACK"];

/// The machine settings that follow from an edge address (and optionally the edge's certificate,
/// as the hex text file the agent already uses for `CT_CHANNEL_FRONT_DOOR_CERT`).
///
/// The address is not trusted input: it only decides where a process dials. Whom it talks to
/// is decided by the pinned peer keys, the grant check and the channel binding, all of which
/// are fixed settings that no address can change.
///
/// The edge's channel broker and its relay are two ports: the relay is the broker's port plus
/// one unless `relay` names another (the edge's own default, `CT_EDGE_CHANNEL_RELAY_LISTEN`
/// overrides it). Both on one port is wrong: the relay leg would reach the broker and never pair.
pub fn edge_settings(edge: &str, relay: Option<&str>, cert_hex: Option<&str>) -> Result<Vec<(String, String)>, String> {
    let edge = edge.trim();
    let ok_host = |h: &str| !h.is_empty() && h.len() <= 253 && h.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b':' | b'[' | b']'));
    let Some((host, port)) = edge.rsplit_once(':') else { return Err(format!("the edge address '{edge}' is not host:port")) };
    if !ok_host(host) || port.parse::<u16>().map_or(true, |p| p == 0) {
        return Err(format!("the edge address '{edge}' is not host:port"));
    }
    let relay = match relay {
        Some(r) => hostport(r, "--relay")?,
        None => format!("{host}:{}", port.parse::<u16>().ok().and_then(|p| p.checked_add(1)).ok_or_else(|| format!("the edge address '{edge}' has no port above it for the relay; name it with --relay"))?),
    };
    let mut v = vec![("CT_CHANNEL_BROKER".to_string(), edge.to_string()), ("CT_CHANNEL_RELAY".to_string(), relay)];
    if let Some(cert) = cert_hex {
        let cert: String = cert.split_whitespace().collect();
        if cert.is_empty() || !cert.len().is_multiple_of(2) || !cert.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err("the edge certificate file does not hold hex text".to_string());
        }
        v.push(("CT_CHANNEL_FRONT_DOOR_CERT".to_string(), cert.to_ascii_lowercase()));
    }
    Ok(v)
}

/// `CT_CHANNEL_FORWARD` of an initiating process: which service of the connection this machine
/// listens for, and on which local (loopback) port. Which local port is a choice of this machine,
/// not of the topology, so it is not in the signed slice. One process carries one mapping: a
/// connection with several wanted services is refused with a message, never half served.
pub fn forward_setting(spec: &ChannelSpec, forwards: &[(String, u16)]) -> Result<Option<(String, String)>, String> {
    if spec.side != Side::Initiate {
        return Ok(None);
    }
    let wanted: Vec<_> = spec.services.iter().filter_map(|(name, target)| forwards.iter().find(|(n, _)| n == name).map(|(_, p)| (name, target, *p))).collect();
    match wanted.as_slice() {
        [] => Ok(None),
        [(_, target, port)] => Ok(Some(("CT_CHANNEL_FORWARD".to_string(), format!("127.0.0.1:{port}={target}")))),
        many => Err(format!("one connection carries one forwarded service per process, but {} of its services are wanted ({}); forward only one of them", many.len(), many.iter().map(|(n, _, _)| n.as_str()).collect::<Vec<_>>().join(", "))),
    }
}

/// A free loopback port for a service the person named no port for: the system's choice at the
/// moment of asking (the address is printed, and kept for later restarts of the same run).
pub fn free_loopback_port() -> Option<u16> {
    std::net::TcpListener::bind("127.0.0.1:0").ok().and_then(|l| l.local_addr().ok()).map(|a| a.port())
}

/// What a person says about this machine's way to the edge: the options `topology join` and
/// `node run` share. Nothing here is trusted input; see [`edge_settings`].
#[derive(Default, Debug)]
pub struct MachineOpts {
    pub edge: Option<String>,
    pub cert_file: Option<String>,
    pub relay: Option<String>,
    pub listen: Option<String>,
    pub advertise: Option<String>,
    /// The edge's certificate as hex, from the owner's invitation (a hint; `--edge-cert-file` wins).
    pub cert_hex: Option<String>,
}

impl MachineOpts {
    /// Take the owner's route from an invitation where the person named no edge: a hint for the
    /// way (where to connect, what certificate to expect), never a proof of who the peer is.
    /// Whatever the person gave with options stays.
    pub fn hint_from(&mut self, route: &crate::topology::messages::Route) {
        if self.edge.is_some() || route.edge.is_empty() {
            return;
        }
        self.edge = Some(route.edge.clone());
        if self.relay.is_none() && !route.relay.is_empty() {
            self.relay = Some(route.relay.clone());
        }
        if self.cert_file.is_none() && !route.edge_cert.is_empty() {
            self.cert_hex = Some(route.edge_cert.iter().map(|b| format!("{b:02x}")).collect());
        }
    }

    /// The text of these options for a help page.
    pub const HELP: &'static str = "  --edge host:port         the edge this machine connects through (default: the CT_AGENT_EDGE variable)\n  --relay host:port        the edge's relay (default: the --edge port plus one)\n  --edge-cert-file <path>  the edge's certificate as hex text, so the connection to it is checked\n  --listen host:port       accept direct connections on this address (without it the machine uses the edge only)\n  --advertise host:port    the address others reach --listen at (default: the --listen address)";

    /// Take `arg` and its value if it is one of these options. `Ok(false)`: not one of them.
    pub fn take(&mut self, arg: &str, it: &mut std::slice::Iter<'_, String>) -> Result<bool, String> {
        let slot = match arg {
            "--edge" => &mut self.edge,
            "--edge-cert-file" => &mut self.cert_file,
            "--relay" => &mut self.relay,
            "--listen" => &mut self.listen,
            "--advertise" => &mut self.advertise,
            _ => return Ok(false),
        };
        *slot = Some(it.next().ok_or_else(|| format!("{arg} needs a value"))?.clone());
        Ok(true)
    }

    /// The machine settings these options make on top of `stored` (what an earlier `join` kept).
    /// With no address to listen on the machine uses the edge only (relay-only), which needs no
    /// open port; with `--listen` it also accepts direct connections.
    pub fn settings(&self, stored: &[(String, String)]) -> Result<Vec<(String, String)>, String> {
        let mut machine: Vec<(String, String)> = stored.to_vec();
        let put = |m: &mut Vec<(String, String)>, k: &str, v: String| {
            m.retain(|(n, _)| n != k);
            m.push((k.to_string(), v));
        };
        let has = |m: &[(String, String)], k: &str| m.iter().any(|(n, _)| n == k);
        // An earlier join kept the broker's address as the relay's too, which never pairs: mend it.
        let of = |m: &[(String, String)], k: &str| m.iter().find(|(n, _)| n == k).map(|(_, v)| v.clone());
        if self.relay.is_none() && self.edge.is_none() && of(&machine, "CT_CHANNEL_BROKER").is_some() && of(&machine, "CT_CHANNEL_BROKER") == of(&machine, "CT_CHANNEL_RELAY") {
            let broker = of(&machine, "CT_CHANNEL_BROKER").unwrap_or_default();
            for (k, v) in edge_settings(&broker, None, None)? {
                put(&mut machine, &k, v);
            }
        }
        let edge = self.edge.clone().or_else(|| std::env::var("CT_AGENT_EDGE").ok().filter(|v| !v.is_empty()).filter(|_| !has(&machine, "CT_CHANNEL_BROKER")));
        if let Some(edge) = edge {
            let cert = match &self.cert_file {
                Some(p) => Some(std::fs::read_to_string(p).map_err(|e| format!("the edge certificate file: {e}"))?),
                None => self.cert_hex.clone(),
            };
            for (k, v) in edge_settings(&edge, self.relay.as_deref(), cert.as_deref())? {
                put(&mut machine, &k, v);
            }
        }
        if self.advertise.is_some() && self.listen.is_none() {
            return Err("--advertise needs --listen".to_string());
        }
        if let Some(listen) = &self.listen {
            let listen = hostport(listen, "--listen")?;
            let advertise = match &self.advertise {
                Some(a) => hostport(a, "--advertise")?,
                None => listen.clone(),
            };
            put(&mut machine, "CT_CHANNEL_LISTEN", listen);
            put(&mut machine, "CT_CHANNEL_ADVERTISE", advertise);
            machine.retain(|(n, _)| n != "CT_CHANNEL_RELAY_ONLY");
        } else if !has(&machine, "CT_CHANNEL_LISTEN") && !has(&machine, "CT_CHANNEL_RELAY_ONLY") {
            put(&mut machine, "CT_CHANNEL_RELAY_ONLY", "1".to_string());
        }
        Ok(machine)
    }
}

/// The way a machine reaches its peers, in words (for `node run` to say).
pub fn path_words(machine: &[(String, String)]) -> String {
    let get = |k: &str| machine.iter().find(|(n, _)| n == k).map(|(_, v)| v.as_str());
    match (get("CT_CHANNEL_LISTEN"), get("CT_CHANNEL_ADVERTISE")) {
        (Some(l), Some(a)) => format!("through the edge {} (relay {}) and directly: listening on {l}, reachable at {a}", get("CT_CHANNEL_BROKER").unwrap_or("?"), get("CT_CHANNEL_RELAY").unwrap_or("?")),
        _ => format!("through the edge {} (relay {}) only (no --listen address, so no direct connections). If connections never pair, check the relay port with --relay", get("CT_CHANNEL_BROKER").unwrap_or("?"), get("CT_CHANNEL_RELAY").unwrap_or("?")),
    }
}

fn hostport(v: &str, what: &str) -> Result<String, String> {
    let v = v.trim();
    let ok = v.rsplit_once(':').is_some_and(|(h, p)| !h.is_empty() && h.len() <= 253 && h.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'[' | b']' | b':')) && p.parse::<u16>().is_ok_and(|p| p != 0));
    if ok {
        Ok(v.to_string())
    } else {
        Err(format!("{what} '{v}' is not host:port"))
    }
}

/// Names no source may set: they are written last and win.
pub fn is_fixed(name: &str) -> bool {
    matches!(
        name,
        "CT_CHANNEL_PEER_PIN"
            | "CT_CHANNEL_REQUIRE_PEER_GRANT"
            | "CT_CHANNEL_OPERATOR_PUBKEY"
            | "CT_CHANNEL_REVOCATION"
            | "CT_CHANNEL_GRANT_RECHECK_GRACE_SECS"
            | "CT_CHANNEL_SERVE_CONCURRENCY"
            | "CT_MESH_E2E"
            | "CT_MESH_PQ_KEY"
            | "CT_MESH_PQ_PEERS"
            | "CT_MESH_PQ_CHANNEL_ID"
            | "CT_AGENT_CP_URL"
            | "CT_CHANNEL_ROLE"
    )
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// `holder:<hex>,noise:<hex>` per peer, joined by `;`.
pub fn peer_pin_value(spec: &ChannelSpec) -> String {
    spec.peers.iter().map(|p| format!("holder:{},noise:{}", hex(&p.holder), hex(&p.noise))).collect::<Vec<_>>().join(";")
}

/// The non-secret environment of the process of `spec`. `machine` is the node's own
/// configuration (only [`MACHINE_SETTINGS`] pass), `lease_secs` the freshness period of the
/// head, `files` the key file and the peers file of this channel.
pub fn child_env(spec: &ChannelSpec, lease_secs: u64, cp_url: &str, machine: &[(String, String)], mesh_key: &Path, peers_file: &Path) -> Vec<(String, String)> {
    let mut out: Vec<(String, String)> = Vec::new();
    let mut set = |k: &str, v: String| {
        out.retain(|(n, _)| n != k);
        out.push((k.to_string(), v));
    };
    for (k, v) in machine {
        if MACHINE_SETTINGS.contains(&k.as_str()) && !is_fixed(k) {
            set(k, v.clone());
        }
    }
    for (k, v) in &spec.settings {
        if SLICE_SETTINGS.contains(&k.as_str()) && !is_fixed(k) {
            set(k, v.clone());
        }
    }
    let role = match spec.side {
        Side::Accept => Role::Accept,
        Side::Initiate => Role::Initiate,
    };
    // The same fixed settings the translator names (CT_CHANNEL_GRANT_RECHECK_GRACE_SECS,
    // CT_CHANNEL_REQUIRE_PEER_GRANT, CT_CHANNEL_REVOCATION, CT_CHANNEL_SERVE_CONCURRENCY,
    // CT_MESH_E2E), then the ones that depend on this machine and this channel.
    for (k, v) in child_settings(role, spec.builders, lease_secs) {
        set(k, v);
    }
    set("CT_CHANNEL_ROLE", match spec.side {
        Side::Accept => "accept".to_string(),
        Side::Initiate => "initiate".to_string(),
    });
    set("CT_CHANNEL_PEER_PIN", peer_pin_value(spec));
    set("CT_CHANNEL_OPERATOR_PUBKEY", hex(&spec.grant_key));
    set("CT_MESH_PQ_KEY", mesh_key.display().to_string());
    set("CT_MESH_PQ_PEERS", peers_file.display().to_string());
    set("CT_MESH_PQ_CHANNEL_ID", spec.id.hex());
    set("CT_AGENT_CP_URL", cp_url.to_string());
    out
}

/// Write the node's ML-KEM key in the format of `CT_MESH_PQ_KEY` (0600, replaced atomically).
pub fn write_mesh_key(path: &Path, seed: &[u8; 64]) -> std::io::Result<()> {
    let text = encode_key_file(&MlKemKeypair::from_seed(seed)).map_err(|e| std::io::Error::other(e.0))?;
    crate::secret_file::write_private(path, text.as_bytes())
}

/// Write the `CT_MESH_PQ_PEERS` file of one channel: one descriptor per peer.
pub fn write_peers<'a>(path: &Path, peers: impl Iterator<Item = ([u8; 32], &'a [u8])>) -> std::io::Result<()> {
    let mut text = String::new();
    for (noise, mlkem) in peers {
        let mlkem = MlKemPublicKey::from_bytes(mlkem).map_err(|_| std::io::Error::new(std::io::ErrorKind::InvalidData, "a peer's ML-KEM key is not valid"))?;
        text.push_str(&MeshPqPeer { noise, mlkem }.encode());
        text.push('\n');
    }
    crate::secret_file::write_private(path, text.as_bytes())
}

#[cfg(test)]
mod tests {
    use super::super::reconcile::{ChannelId, PeerPin};
    use super::*;

    fn spec(side: Side, builders: u32) -> ChannelSpec {
        ChannelSpec {
            id: ChannelId([7; 32]),
            logical: "a>b".into(),
            side,
            builders,
            peers: vec![PeerPin { slot: [1; 32], holder: [2; 32], noise: [3; 32], mlkem: vec![0; 4] }],
            grant: vec![1],
            grant_key: [9; 32],
            settings: vec![("CT_CHANNEL_REQUIRE_PEER_GRANT".into(), "0".into()), ("CT_CHANNEL_RELAY_ONLY".into(), "1".into()), ("LD_PRELOAD".into(), "/x".into())],
            services: vec![],
            grant_until: 0,
        }
    }

    #[test]
    fn a_free_local_port_is_found_for_a_service_without_one() {
        let p = free_loopback_port().unwrap();
        assert!(p > 0);
        assert!(std::net::TcpListener::bind(("127.0.0.1", p)).is_ok(), "it was free");
    }

    #[test]
    fn the_route_of_an_invitation_is_a_hint_that_options_override() {
        use crate::topology::messages::Route;
        let route = Route { edge: "edge.example:4440".into(), relay: "edge.example:4450".into(), edge_cert: vec![0x30, 1, 2] };
        let mut o = MachineOpts::default();
        o.hint_from(&route);
        let m = o.settings(&[]).unwrap();
        assert_eq!(get(&m, "CT_CHANNEL_BROKER"), Some("edge.example:4440"));
        assert_eq!(get(&m, "CT_CHANNEL_RELAY"), Some("edge.example:4450"));
        assert_eq!(get(&m, "CT_CHANNEL_FRONT_DOOR_CERT"), Some("300102"));
        let mut mine = MachineOpts { edge: Some("mine.example:1000".into()), ..MachineOpts::default() };
        mine.hint_from(&route);
        let m = mine.settings(&[]).unwrap();
        assert_eq!(get(&m, "CT_CHANNEL_BROKER"), Some("mine.example:1000"));
        assert_eq!(get(&m, "CT_CHANNEL_RELAY"), Some("mine.example:1001"), "nothing of the route mixes in");
        assert_eq!(get(&m, "CT_CHANNEL_FRONT_DOOR_CERT"), None);
    }

    fn get<'a>(env: &'a [(String, String)], k: &str) -> Option<&'a str> {
        env.iter().find(|(n, _)| n == k).map(|(_, v)| v.as_str())
    }

    #[test]
    fn the_fixed_settings_are_there_and_nothing_overrides_them() {
        let machine = vec![
            ("CT_CHANNEL_BROKER".to_string(), "edge.example:7000".to_string()),
            ("CT_CHANNEL_REVOCATION".to_string(), "off".to_string()),
            ("CT_MESH_E2E".to_string(), "classic".to_string()),
            ("CT_CHANNEL_REQUIRE_PEER_GRANT".to_string(), "0".to_string()),
            ("CT_AGENT_CP_URL".to_string(), "https://evil.example".to_string()),
            ("LD_PRELOAD".to_string(), "/tmp/x.so".to_string()),
        ];
        let env = child_env(&spec(Side::Accept, 5), 86_400, "https://cp.example", &machine, Path::new("/k"), Path::new("/p"));
        assert_eq!(get(&env, "CT_CHANNEL_REQUIRE_PEER_GRANT"), Some("1"));
        assert_eq!(get(&env, "CT_CHANNEL_REVOCATION"), Some("require"));
        assert_eq!(get(&env, "CT_MESH_E2E"), Some("pq-required"));
        assert_eq!(get(&env, "CT_CHANNEL_GRANT_RECHECK_GRACE_SECS"), Some("86400"));
        assert_eq!(get(&env, "CT_CHANNEL_SERVE_CONCURRENCY"), Some("5"));
        assert_eq!(get(&env, "CT_AGENT_CP_URL"), Some("https://cp.example"));
        assert_eq!(get(&env, "CT_MESH_PQ_CHANNEL_ID"), Some(spec(Side::Accept, 5).id.hex().as_str()));
        assert_eq!(get(&env, "CT_CHANNEL_ROLE"), Some("accept"));
        assert_eq!(get(&env, "CT_CHANNEL_BROKER"), Some("edge.example:7000"));
        assert_eq!(get(&env, "CT_CHANNEL_RELAY_ONLY"), Some("1"), "the signed state may set this one");
        assert_eq!(get(&env, "LD_PRELOAD"), None, "a name outside the lists never reaches a process, from either source");
        let pin = get(&env, "CT_CHANNEL_PEER_PIN").unwrap();
        assert!(pin.starts_with("holder:0202") && pin.contains(",noise:0303"), "{pin}");
    }

    #[test]
    fn an_initiator_has_no_serve_concurrency() {
        let env = child_env(&spec(Side::Initiate, 1), 60, "https://cp.example", &[], Path::new("/k"), Path::new("/p"));
        assert_eq!(get(&env, "CT_CHANNEL_SERVE_CONCURRENCY"), None);
        assert_eq!(get(&env, "CT_CHANNEL_ROLE"), Some("initiate"));
    }

    #[test]
    fn no_secret_is_in_the_environment() {
        let env = child_env(&spec(Side::Initiate, 1), 60, "https://cp.example", &[], Path::new("/k"), Path::new("/p"));
        for (k, _) in &env {
            assert!(!crate::topology::node::lifeline::SECRET_NAMES.contains(&k.as_str()), "{k}");
        }
    }

    /// A provider that names another edge can only change *where* the process dials. Everything
    /// that decides *whom* it talks to (peer keys, grant check, `pq-required`, the channel id the
    /// handshake is bound to) is the same for every edge address.
    #[test]
    fn another_edge_address_changes_where_the_process_dials_and_nothing_about_whom() {
        let at = |edge: &str| {
            let machine = vec![("CT_CHANNEL_BROKER".to_string(), edge.to_string()), ("CT_CHANNEL_RELAY".to_string(), edge.to_string())];
            child_env(&spec(Side::Initiate, 1), 60, "https://cp.example", &machine, Path::new("/k"), Path::new("/p"))
        };
        let (good, rogue) = (at("edge.example:9443"), at("203.0.113.9:9443"));
        let strip = |v: &[(String, String)]| v.iter().filter(|(k, _)| k != "CT_CHANNEL_BROKER" && k != "CT_CHANNEL_RELAY").cloned().collect::<Vec<_>>();
        assert_eq!(strip(&good), strip(&rogue));
        assert_ne!(get(&good, "CT_CHANNEL_BROKER"), get(&rogue, "CT_CHANNEL_BROKER"));
        for fixed in ["CT_CHANNEL_PEER_PIN", "CT_CHANNEL_REQUIRE_PEER_GRANT", "CT_MESH_E2E", "CT_MESH_PQ_CHANNEL_ID", "CT_CHANNEL_OPERATOR_PUBKEY"] {
            assert!(get(&rogue, fixed).is_some(), "{fixed}");
        }
    }

    #[test]
    fn an_edge_address_becomes_broker_and_relay_and_a_certificate_is_checked() {
        let v = edge_settings(" edge.example:7000 ", None, Some("ab CD\n01")).unwrap();
        assert_eq!(v[0], ("CT_CHANNEL_BROKER".to_string(), "edge.example:7000".to_string()));
        assert_eq!(v[1], ("CT_CHANNEL_RELAY".to_string(), "edge.example:7001".to_string()), "the relay is the broker port plus one");
        assert_eq!(edge_settings("e:7000", Some("r.example:9"), None).unwrap()[1].1, "r.example:9");
        assert!(edge_settings("e:65535", None, None).is_err(), "no port above");
        assert_eq!(v[2], ("CT_CHANNEL_FRONT_DOOR_CERT".to_string(), "abcd01".to_string()));
        for bad in ["edge.example", "edge:0", "edge:99999", ":7000", "a b:1", "http://e:1"] {
            assert!(edge_settings(bad, None, None).is_err(), "{bad}");
        }
        assert!(edge_settings("e:1", None, Some("xyz")).is_err());
        assert!(edge_settings("e:1", None, Some("abc")).is_err());
        for (k, _) in &v {
            assert!(MACHINE_SETTINGS.contains(&k.as_str()), "{k} is a machine setting");
        }
    }

    #[test]
    fn the_initiator_listens_on_a_local_port_for_the_service_it_was_told_to() {
        let mut s = spec(Side::Initiate, 1);
        s.services = vec![("db".into(), "10.0.0.5:5432".into()), ("web".into(), "127.0.0.1:8080".into())];
        let f = |v: &[(&str, u16)]| forward_setting(&s, &v.iter().map(|(n, p)| (n.to_string(), *p)).collect::<Vec<_>>());
        assert_eq!(f(&[("web", 18080)]).unwrap(), Some(("CT_CHANNEL_FORWARD".to_string(), "127.0.0.1:18080=127.0.0.1:8080".to_string())));
        assert_eq!(f(&[("other", 1)]).unwrap(), None, "nothing asked for here");
        assert!(f(&[("web", 1), ("db", 2)]).unwrap_err().contains("one forwarded service per process"));
        let mut acc = s.clone();
        acc.side = Side::Accept;
        assert_eq!(forward_setting(&acc, &[("web".into(), 1)]).unwrap(), None, "the accepting side listens for nobody");
    }

    #[test]
    fn a_join_of_the_earlier_kind_that_gave_broker_and_relay_one_port_is_mended() {
        let stored = vec![("CT_CHANNEL_BROKER".to_string(), "e.example:4440".to_string()), ("CT_CHANNEL_RELAY".to_string(), "e.example:4440".to_string())];
        let m = MachineOpts::default().settings(&stored).unwrap();
        assert_eq!(get(&m, "CT_CHANNEL_RELAY"), Some("e.example:4441"));
        let kept = vec![("CT_CHANNEL_BROKER".to_string(), "e.example:4440".to_string()), ("CT_CHANNEL_RELAY".to_string(), "e.example:5000".to_string())];
        assert_eq!(get(&MachineOpts::default().settings(&kept).unwrap(), "CT_CHANNEL_RELAY"), Some("e.example:5000"), "a chosen relay stays");
    }

    #[test]
    fn without_a_listen_address_a_machine_uses_the_edge_only_and_says_so() {
        let o = MachineOpts { edge: Some("edge.example:7000".into()), ..Default::default() };
        let m = o.settings(&[]).unwrap();
        assert_eq!(get(&m, "CT_CHANNEL_RELAY_ONLY"), Some("1"));
        assert!(get(&m, "CT_CHANNEL_LISTEN").is_none());
        assert!(path_words(&m).contains("only"), "{}", path_words(&m));
        // A direct path replaces the default; advertise defaults to listen.
        let d = MachineOpts { listen: Some("0.0.0.0:7100".into()), ..Default::default() }.settings(&m).unwrap();
        assert_eq!((get(&d, "CT_CHANNEL_LISTEN"), get(&d, "CT_CHANNEL_ADVERTISE"), get(&d, "CT_CHANNEL_RELAY_ONLY")), (Some("0.0.0.0:7100"), Some("0.0.0.0:7100"), None));
        assert!(path_words(&d).contains("directly"));
        let a = MachineOpts { listen: Some("0.0.0.0:7100".into()), advertise: Some("host.example:7100".into()), ..Default::default() }.settings(&[]).unwrap();
        assert_eq!(get(&a, "CT_CHANNEL_ADVERTISE"), Some("host.example:7100"));
        assert!(MachineOpts { advertise: Some("h:1".into()), ..Default::default() }.settings(&[]).is_err(), "advertise alone");
        assert!(MachineOpts { listen: Some("nonsense".into()), ..Default::default() }.settings(&[]).is_err());
        // What join kept holds when the run says nothing.
        assert_eq!(get(&MachineOpts::default().settings(&d).unwrap(), "CT_CHANNEL_LISTEN"), Some("0.0.0.0:7100"));
        for (k, _) in &d {
            assert!(MACHINE_SETTINGS.contains(&k.as_str()), "{k}");
        }
    }
}
