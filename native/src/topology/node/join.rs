//! `ct-agent topology join`: turn an invitation into a claim the keeper can approve.
//!
//! The invitation (text, read from standard input, never from the command line) carries the
//! topology id, a one-time ticket, a code secret, the control plane's address and the keeper's
//! claim key. The node makes its keys, **checks the genesis the control plane serves against
//! the id in the invitation** (that is what pins the chain for good), signs nothing the provider
//! can read, and sends one sealed claim. The code secret never leaves this machine: only its
//! MAC on the claim and the key it derives for the seal do.
//!
//! The person compares the fingerprint printed here with the one the keeper shows for the
//! claim. Approval, the slice and the grants then arrive through `node run`.

use ct_common::ctwrap::hybrid_sig::HybridSigningKey;
use ct_common::ctwrap::mlkem::{MlKemKeypair, MlKemPublicKey};
use ct_topology::genesis::TopologyId;
use ct_topology::revision::ChainState;
use ct_topology::seal::{self, Context, Kind, RecipientPublic};
use sha2::{Digest, Sha256};

use super::engine::{decode_hex, decode32};
use super::state::{Dir, Pinned};
use crate::topology::client::{Client, Method, Request};
use crate::topology::keys::{NodeBundle, Role, Store};
use crate::topology::messages::{claim_mac, claim_seal_secret, ticket_tag, Claim, Invitation, Via};
use ct_topology::codec::Meta;

/// The hybrid key this node signs sealed objects with. Derived from the node's Ed25519 seed under
/// its own domain, so no further key file exists to keep or lose.
pub fn author_key(bundle: &NodeBundle) -> HybridSigningKey {
    let mut seed = [0u8; 64];
    for (i, half) in seed.chunks_mut(32).enumerate() {
        half.copy_from_slice(&Sha256::digest([&b"ct-agent node author key"[..], &[i as u8], &bundle.ed25519.expose()[..]].concat()));
    }
    HybridSigningKey::from_secret_bytes(&seed)
}

/// The claim for `inv`, with its MAC, and the sealed bytes to send.
pub fn build_claim(inv: &Invitation, bundle: &NodeBundle, label: &str, via: Via, now: u64) -> Result<(Claim, Vec<u8>), String> {
    let holder = ed25519_dalek::SigningKey::from_bytes(bundle.ed25519.expose()).verifying_key().to_bytes();
    let kp = MlKemKeypair::from_seed(bundle.mlkem.expose());
    let recipient = ct_topology::seal::RecipientSecret::new(zeroize::Zeroizing::new(*bundle.x25519.expose()), MlKemKeypair::from_seed(bundle.mlkem.expose()));
    let mut claim = Claim {
        meta: Meta::current(),
        topology: inv.topology,
        mac: [0; 32],
        via,
        label: label.to_string(),
        holder,
        noise: recipient.public().x25519,
        mlkem: kp.public().as_bytes().to_vec(),
        author: author_key(bundle).public().encode(),
        agent_version: env!("CARGO_PKG_VERSION").to_string(),
        created_at: now,
        consent: Vec::new(),
    };
    claim.mac = claim_mac(&inv.code_secret, &claim);
    let keeper = RecipientPublic { x25519: inv.keeper_x25519, mlkem: MlKemPublicKey::from_bytes(&inv.keeper_mlkem).map_err(|_| "the keeper's key in the invitation is not valid".to_string())? };
    let ctx = Context { topology: inv.topology, kind: Kind::Claim, object: ticket_tag(&inv.topology, &inv.ticket), epoch: 0, serial: 0 };
    let author = HybridSigningKey::from_secret_bytes(&claim_seal_secret(&inv.code_secret));
    let sealed = seal::seal(&author, &[keeper], &ctx, &claim.encode(), &mut rand::rngs::OsRng).map_err(|e| format!("sealing the claim: {e}"))?;
    Ok((claim, sealed))
}

/// The name of this machine, as the system gives it (empty if it does not).
#[cfg(windows)]
fn host_name() -> String {
    std::env::var("COMPUTERNAME").unwrap_or_default()
}

/// The name of this machine, as the system gives it (empty if it does not).
#[cfg(unix)]
fn host_name() -> String {
    let mut buf = [0u8; 256];
    // SAFETY: `buf` is a writable buffer of the length passed; gethostname writes at most that many bytes.
    let rc = unsafe { libc::gethostname(buf.as_mut_ptr().cast(), buf.len()) };
    if rc != 0 {
        return String::new();
    }
    let end = buf.iter().position(|b| *b == 0).unwrap_or(buf.len());
    String::from_utf8_lossy(&buf[..end]).into_owned()
}

fn help() -> String {
    format!("usage: ct-agent topology join [options] < invitation   (preview)\n\nReads the invitation from standard input (never from the command line) and sends the owner a claim to approve. The machine is named after its host name unless --label is given; the owner may rename it when confirming. The edge is only where connections are made, never whom they are made with.\n\noptions:\n  --scope <name>           a name for this machine's keys and state (default: the start of the topology id)\n  --label <name>           the name shown at approval\n  --expect <fingerprint>   the owner key fingerprint you were told (for a script); without it you are asked\n{}", super::config::MachineOpts::HELP)
}

fn usage() -> i32 {
    eprintln!("{}", help());
    crate::topology::EXIT_USAGE
}

fn normalized(s: &str) -> String {
    s.chars().filter(|c| c.is_ascii_hexdigit()).map(|c| c.to_ascii_lowercase()).collect()
}

/// What joining means, who the owner is, and the person's yes. `expect` is the fingerprint given
/// for a script; otherwise `ask` shows the question and returns the answer (None: no terminal).
fn consent(inv: &Invitation, topology_hex: &str, expect: Option<&str>, ask: impl FnOnce(&str) -> Option<String>) -> Result<(), String> {
    let fp = inv.fingerprint();
    let said = format!(
        "This invitation is for topology {topology_hex}\nwith the fingerprint {fp} (it covers the topology id, the owner's keys, the control plane address and the route)\nJoining means: the owner of this topology decides which services this machine offers and which connections it makes, from now on and without asking again here. By default the owner can name every loopback port of this machine (any service listening on 127.0.0.1 or localhost here), not only this program; any other host needs your --allow-target at `node run`. Only join if the owner told you this fingerprint."
    );
    if let Some(e) = expect {
        eprintln!("{said}");
        return if normalized(e) == normalized(&fp) { Ok(()) } else { Err("the fingerprint you gave is not the one of this invitation. Nothing was created or sent.".to_string()) };
    }
    match ask(&said) {
        Some(a) if matches!(a.trim().to_ascii_lowercase().as_str(), "y" | "yes" | "j" | "ja") => Ok(()),
        Some(_) => Err("not confirmed. Nothing was created or sent.".to_string()),
        None => Err("there is no terminal to ask on. Pass --expect <fingerprint> with the fingerprint the owner told you. Nothing was created or sent.".to_string()),
    }
}

fn ask_on_terminal(said: &str) -> Option<String> {
    use std::io::{BufRead, Write};
    let tty = std::fs::OpenOptions::new().read(true).write(true).open("/dev/tty").ok()?;
    let mut out = &tty;
    writeln!(out, "{said}\nJoin? Type yes to continue: ").ok()?;
    let mut line = String::new();
    std::io::BufReader::new(&tty).read_line(&mut line).ok()?;
    Some(line)
}

/// Run the command.
pub async fn run(args: &[String]) -> i32 {
    let (mut scope, mut label, mut expect) = (None, None::<String>, None::<String>);
    let mut opts = super::config::MachineOpts::default();
    let mut it = args.iter();
    while let Some(a) = it.next() {
        match opts.take(a, &mut it) {
            Ok(true) => continue,
            Ok(false) => {}
            Err(e) => {
                eprintln!("ct-agent topology join: {e}");
                return usage();
            }
        }
        match a.as_str() {
            "--help" | "-h" => {
                println!("{}", help());
                return 0;
            }
            "--scope" => scope = it.next().cloned(),
            "--expect" => match it.next() {
                Some(f) => expect = Some(f.clone()),
                None => return usage(),
            },
            "--label" => match it.next() {
                Some(l) => label = Some(l.clone()),
                None => return usage(),
            },
            _ => return usage(),
        }
    }
    let label = label.unwrap_or_else(|| crate::topology::messages::label_from_host(&host_name()));
    let mut text = String::new();
    {
        use std::io::Read;
        if std::io::stdin().take(8192).read_to_string(&mut text).is_err() {
            eprintln!("ct-agent topology join: the invitation could not be read from standard input");
            return 1;
        }
    }
    let inv = match Invitation::from_text(&text) {
        Ok(i) => i,
        Err(e) => {
            eprintln!("ct-agent topology join: that is not an invitation: {e}");
            return 1;
        }
    };
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0);
    if inv.valid_until <= now {
        eprintln!("ct-agent topology join: the invitation has run out; ask for a new one");
        return 1;
    }
    let topology_hex: String = inv.topology.iter().map(|b| format!("{b:02x}")).collect();
    if let Err(e) = consent(&inv, &topology_hex, expect.as_deref(), ask_on_terminal) {
        eprintln!("ct-agent topology join: {e}");
        return 1;
    }
    opts.hint_from(&inv.route);
    let channel_settings = match opts.settings(&[]) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("ct-agent topology join: {e}");
            return crate::topology::EXIT_USAGE;
        }
    };
    let scope = scope.unwrap_or_else(|| topology_hex[..16].to_string());
    if !crate::topology::keys::valid_scope(&scope) {
        eprintln!("ct-agent topology join: the scope is a name of at most 64 characters: a-z, 0-9, -");
        return crate::topology::EXIT_USAGE;
    }
    let store = match Store::default_location() {
        Ok(s) => s,
        Err(e) => {
            eprintln!("ct-agent topology join: {e}");
            return 1;
        }
    };
    let dir = Dir::new(store.root().join(&scope).join("node"));
    let client = match Client::new(&inv.cp_url) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("ct-agent topology join: the control plane address in the invitation is refused: {e}");
            return 1;
        }
    };
    // Pin the chain: the genesis counts only if it hashes to the id of the invitation.
    #[derive(serde::Deserialize)]
    struct Head {
        genesis: String,
    }
    let head: Head = match client.get_json(&format!("/topology/v2/{topology_hex}/head")).await {
        Ok(h) => h,
        Err(e) => {
            eprintln!("ct-agent topology join: {e}");
            return 1;
        }
    };
    let Some(genesis) = decode_hex(&head.genesis) else {
        eprintln!("ct-agent topology join: the genesis the control plane sent is not hex");
        return 1;
    };
    if ChainState::start(TopologyId(inv.topology), &genesis).is_err() {
        eprintln!("ct-agent topology join: the genesis the control plane sent does not belong to the topology of the invitation. Nothing was created or sent.");
        return 1;
    }
    // Keys: reuse those of an interrupted join of the same topology, never replace any.
    let bundle = match (store.exists(&scope, Role::Node), dir.load_pinned()) {
        (Ok(true), Ok(p)) if decode32(&p.topology) == Some(inv.topology) => store.load_node(&scope),
        (Ok(true), _) => {
            eprintln!("ct-agent topology join: the scope '{scope}' already holds keys of another topology; use --scope with another name");
            return 1;
        }
        _ => store.create_node(&scope),
    };
    let bundle = match bundle {
        Ok(b) => b,
        Err(e) => {
            eprintln!("ct-agent topology join: {e}");
            return 1;
        }
    };
    if let Err(e) = dir.ensure().and_then(|()| dir.save_pinned(&Pinned { topology: topology_hex.clone(), genesis: head.genesis.clone(), cp_url: inv.cp_url.clone(), channel_settings: channel_settings.clone() })) {
        eprintln!("ct-agent topology join: {e}");
        return 1;
    }
    let (claim, sealed) = match build_claim(&inv, &bundle, &label, Via::Provider, now) {
        Ok(x) => x,
        Err(e) => {
            eprintln!("ct-agent topology join: {e}");
            return 1;
        }
    };
    eprintln!("Fingerprint of this machine: {}\nThe keeper shows the same one for your claim; compare them before approving.", claim.fingerprint());
    #[derive(serde::Serialize)]
    struct Body {
        claim: String,
        ticket: String,
    }
    let hex = |b: &[u8]| b.iter().map(|x| format!("{x:02x}")).collect::<String>();
    let req = match Request::json(Method::Post, format!("/topology/v2/{topology_hex}/claims"), &Body { claim: hex(&sealed), ticket: hex(&inv.ticket) }) {
        Ok(r) => r,
        Err(e) => {
            eprintln!("ct-agent topology join: {e}");
            return 1;
        }
    };
    match client.send(req).await {
        Ok(_) => {
            eprintln!("The owner's `topology codes list` and `topology codes confirm` fetch the claim themselves.");
            eprintln!("Claim sent. After the keeper approves it, run: ct-agent node run --scope {scope}{}   (preview)", if !channel_settings.iter().any(|(k, _)| k == "CT_CHANNEL_BROKER") { " --edge host:port" } else { "" });
            0
        }
        Err(e) => {
            eprintln!("ct-agent topology join: {e}\nThe keys stay; run the same command again to send the claim again (a ticket works once: if the first claim did arrive, ask for a new invitation).");
            1
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::topology::keys::Store;

    fn invitation(keeper: &super::super::fixture::Machine) -> Invitation {
        Invitation {
            meta: Meta::current(),
            topology: [5; 32],
            ticket: [6; 32],
            code_secret: [7; 32],
            cp_url: "https://cp.example".into(),
            keeper_x25519: keeper.noise_public(),
            keeper_mlkem: keeper.mlkem_public(),
            valid_until: u64::MAX,
            route: Default::default(),
        }
    }

    #[test]
    fn joining_needs_a_yes_or_the_expected_fingerprint_and_says_what_it_means() {
        let keeper = super::super::fixture::Machine::new(40);
        let inv = invitation(&keeper);
        let fp = inv.fingerprint();
        let mut shown = String::new();
        assert!(consent(&inv, "ab", None, |s| { shown = s.to_string(); Some("yes\n".into()) }).is_ok());
        assert!(shown.contains(&fp) && shown.contains("ab") && shown.contains("decides which services this machine offers") && shown.contains("every loopback port of this machine"), "{shown}");
        assert!(consent(&inv, "ab", None, |_| Some("no".into())).is_err());
        assert!(consent(&inv, "ab", None, |_| None).unwrap_err().contains("--expect"));
        assert!(consent(&inv, "ab", Some(&fp.to_uppercase()), |_| panic!("no question when the fingerprint is given")).is_ok());
        assert!(consent(&inv, "ab", Some("0000-0000"), |_| None).is_err());
        // The value the owner is told is the one the text of the invitation gives back.
        let back = Invitation::from_text(&inv.to_text()).unwrap();
        assert_eq!(back.fingerprint(), fp);
        let other = invitation(&super::super::fixture::Machine::new(41));
        assert_ne!(fp, other.fingerprint());
    }

    /// An invitation with any one field swapped does not pass the fingerprint the owner read out.
    #[test]
    fn a_swapped_field_fails_the_expected_fingerprint() {
        let keeper = super::super::fixture::Machine::new(40);
        let mut base = invitation(&keeper);
        base.route = crate::topology::messages::Route { edge: "edge.example:4440".into(), relay: "edge.example:4441".into(), edge_cert: vec![0x30, 1] };
        let fp = base.fingerprint();
        assert!(consent(&base, "ab", Some(&fp), |_| None).is_ok());
        type Swap = Box<dyn Fn(&mut Invitation)>;
        let swaps: Vec<(&str, Swap)> = vec![
            ("cp_url", Box::new(|i| i.cp_url = "https://other.example".into())),
            ("edge", Box::new(|i| i.route.edge = "other.example:4440".into())),
            ("relay", Box::new(|i| i.route.relay = "edge.example:9".into())),
            ("edge certificate", Box::new(|i| i.route.edge_cert = vec![0x30, 2])),
            ("topology", Box::new(|i| i.topology = [9; 32])),
            ("keeper key", Box::new(|i| i.keeper_x25519 = [1; 32])),
        ];
        for (what, swap) in swaps {
            let mut other = base.clone();
            swap(&mut other);
            assert!(consent(&other, "ab", Some(&fp), |_| None).is_err(), "a swapped {what} passed");
        }
    }

    #[test]
    fn the_claim_is_macd_with_the_code_and_opens_for_the_keeper_only() {
        let t = tempfile::tempdir().unwrap();
        let store = Store::at(t.path().join("topology"));
        let bundle = store.create_node("a").unwrap();
        let keeper = super::super::fixture::Machine::new(40);
        let inv = invitation(&keeper);
        let (claim, sealed) = build_claim(&inv, &bundle, "box", Via::Provider, 1_000).unwrap();
        // The MAC is the one the keeper recomputes from the code secret.
        let mut zeroed = claim.clone();
        zeroed.mac = [0; 32];
        assert_eq!(claim.mac, claim_mac(&inv.code_secret, &zeroed));
        assert_ne!(claim.mac, claim_mac(&[8; 32], &zeroed), "another code gives another MAC");
        // Sealed to the keeper, authored by the key the code secret derives.
        let ctx = Context { topology: inv.topology, kind: Kind::Claim, object: ticket_tag(&inv.topology, &inv.ticket), epoch: 0, serial: 0 };
        let author = HybridSigningKey::from_secret_bytes(&claim_seal_secret(&inv.code_secret)).public().clone();
        let plain = seal::open(&sealed, &keeper.recipient(), &ctx, &author).expect("the keeper opens it");
        assert_eq!(Claim::decode(&plain).unwrap(), claim);
        // Nobody else does, and not for another ticket.
        assert!(seal::open(&sealed, &super::super::fixture::Machine::new(41).recipient(), &ctx, &author).is_err());
        let other = Context { object: ticket_tag(&inv.topology, &[9; 32]), ..ctx };
        assert!(seal::open(&sealed, &keeper.recipient(), &other, &author).is_err());
        // The secrets of the machine and the code secret are not in what is sent.
        assert!(!sealed.windows(32).any(|w| w == inv.code_secret || w == bundle.ed25519.expose()));
        assert_eq!(claim.holder, ed25519_dalek::SigningKey::from_bytes(bundle.ed25519.expose()).verifying_key().to_bytes());
    }

    #[test]
    fn the_author_key_is_stable_and_belongs_to_this_machine() {
        let t = tempfile::tempdir().unwrap();
        let store = Store::at(t.path().join("topology"));
        let a = store.create_node("a").unwrap();
        let b = store.create_node("b").unwrap();
        assert_eq!(author_key(&a).public().encode(), author_key(&a).public().encode());
        assert_ne!(author_key(&a).public().encode(), author_key(&b).public().encode());
    }

    #[test]
    fn an_invitation_of_a_wrong_keeper_key_is_refused_before_anything_is_sealed() {
        let t = tempfile::tempdir().unwrap();
        let store = Store::at(t.path().join("topology"));
        let bundle = store.create_node("a").unwrap();
        let mut inv = invitation(&super::super::fixture::Machine::new(40));
        inv.keeper_mlkem = vec![0; 10];
        assert!(build_claim(&inv, &bundle, "x", Via::Direct, 1).is_err());
    }
}
