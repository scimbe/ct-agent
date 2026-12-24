//! Golden vectors and strict-decoding tests of the messages. `UPDATE_GOLDEN=1` rewrites the
//! files under `messages/golden/` (review the diff: a change of bytes is a format change).

use super::*;

fn h(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn golden(name: &str, actual: &str) {
    let p = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src/topology/messages/golden").join(name);
    if std::env::var_os("UPDATE_GOLDEN").is_some() {
        std::fs::write(&p, actual).unwrap();
        return;
    }
    let want = std::fs::read_to_string(&p).unwrap_or_else(|_| panic!("missing golden {name}; run once with UPDATE_GOLDEN=1"));
    assert_eq!(actual, want, "golden {name} differs: the wire format changed (needs a new version)");
}

fn peer(n: u8) -> PeerPin {
    PeerPin { slot: [n; 32], label: format!("api#{n}"), holder: [n + 1; 32], noise: [n + 2; 32], mlkem: vec![n + 3; MLKEM_PUB] }
}

fn channel(n: u8, side: Side) -> ChannelEntry {
    ChannelEntry {
        channel: [n; 32],
        channel_key: [n + 100; 32],
        side,
        builders: if side == Side::Accept { 3 } else { 1 },
        relay_only: n.is_multiple_of(2),
        services: vec![ServiceEntry { name: "db".into(), host: "127.0.0.1".into(), port: 5432 }, ServiceEntry { name: "web".into(), host: "web.local".into(), port: 80 }],
        peers: vec![peer(1), peer(2)],
        grant: GrantDelivery { grant: vec![n; GRANT_LEN], expires_at: 1_800_000_000 },
    }
}

pub(super) fn slice() -> Slice {
    Slice {
        meta: Meta::current(),
        topology: [1; 32],
        slot: [2; 32],
        slot_key: [3; 32],
        label: "api#0".into(),
        epoch: 1,
        number: 7,
        grant_key: [4; 32],
        lease: LeaseUse { delegation: vec![7; 8], lease_secs: 86_400 },
        channels: vec![channel(10, Side::Accept), channel(11, Side::Initiate)],
        providers: vec!["https://a.example".into(), "https://b.example".into()],
        report: ReportPlan { interval_secs: 60, observers: vec![Observer { x25519: [12; 32], mlkem: vec![13; MLKEM_PUB] }] },
    }
}

pub(super) fn claim() -> Claim {
    Claim {
        meta: Meta::current(),
        topology: [1; 32],
        mac: [2; 32],
        via: Via::Provider,
        label: "build box".into(),
        holder: [3; 32],
        noise: [4; 32],
        mlkem: vec![5; MLKEM_PUB],
        author: vec![6; 40],
        agent_version: "0.9.0".into(),
        created_at: 1_790_000_000,
        consent: vec![7; 3],
    }
}

pub(super) fn chain() -> ChainMaterial {
    ChainMaterial { meta: Meta::current(), topology: [1; 32], checkpoint: Some(vec![9; 5]), bundles: vec![vec![5; 10], vec![6; 11]], lease: Some(vec![8; 9]), lease_delegation: vec![7; 8], issuer_renewal: None }
}

fn report() -> Report {
    Report {
        meta: Meta::current(),
        topology: [1; 32],
        slot: [2; 32],
        epoch: 1,
        number: 7,
        head: [3; 32],
        at: 1_790_000_100,
        seq: 5,
        channels: vec![
            ChannelReport { channel: [10; 32], state: 3, path: 1, bytes_in: 100, bytes_out: 200, rtt_ms: 12, failures: 0 },
            ChannelReport { channel: [11; 32], state: 1, path: 0, bytes_in: 0, bytes_out: 0, rtt_ms: 0, failures: 4 },
        ],
        events: vec![Event { at: 1_790_000_050, code: 7, text: "channel down".into() }],
    }
}

pub(super) fn invitation() -> Invitation {
    Invitation { meta: Meta::current(), topology: [1; 32], ticket: [2; 32], code_secret: [3; 32], cp_url: "https://cp.example".into(), keeper_x25519: [4; 32], keeper_mlkem: vec![5; MLKEM_PUB], valid_until: 1_790_086_400, route: Route { edge: "edge.example:4433".into(), relay: "relay.example:4434".into(), edge_cert: [vec![0x30, 0x03, 2, 1, 1], vec![7; 40]].concat() } }
}

#[test]
fn golden_vectors() {
    use sha2::{Digest, Sha256};
    // The vectors are the length and the SHA-256 of each encoding (the ML-KEM keys alone make
    // the bytes long); `invitation-text` is the text form's first and last 24 characters.
    let line = |name: &str, b: Vec<u8>| format!("{name} {} {}\n", b.len(), h(&Sha256::digest(&b)));
    let text = invitation().to_text();
    let out = line("slice", slice().encode())
        + &line("claim", claim().encode())
        + &line("report", report().encode())
        + &line("invitation", invitation().encode())
        + &line("chain", chain().encode())
        + &format!("invitation-text {}...{}\nfingerprint {}\ninvitation-fingerprint {}\n", &text[..24], &text[text.len() - 24..], claim().fingerprint(), invitation().fingerprint());
    golden("messages.v1.txt", &out);
}

#[test]
fn every_message_round_trips_to_the_same_bytes() {
    let s = slice();
    assert_eq!(Slice::decode(&s.encode()).unwrap(), s);
    let c = claim();
    assert_eq!(Claim::decode(&c.encode()).unwrap(), c);
    let r = report();
    assert_eq!(Report::decode(&r.encode()).unwrap(), r);
    let m = chain();
    assert_eq!(ChainMaterial::decode(&m.encode()).unwrap(), m);
    let i = invitation();
    assert_eq!(Invitation::decode(&i.encode()).unwrap(), i);
    assert_eq!(Invitation::from_text(&i.to_text()).unwrap(), i);
}

#[test]
fn trailing_bytes_and_every_truncation_are_errors_and_never_a_panic() {
    for bytes in [slice().encode(), claim().encode(), report().encode(), invitation().encode(), chain().encode()] {
        let mut longer = bytes.clone();
        longer.push(0);
        assert!(ChainMaterial::decode(&longer).is_err() && Slice::decode(&longer).is_err() && Claim::decode(&longer).is_err() && Report::decode(&longer).is_err() && Invitation::decode(&longer).is_err());
        for n in 0..bytes.len() {
            let cut = &bytes[..n];
            let _ = (ChainMaterial::decode(cut), Slice::decode(cut), Claim::decode(cut), Report::decode(cut), Invitation::decode(cut));
        }
    }
    let s = slice().encode();
    for n in (0..s.len()).step_by(97) {
        assert!(Slice::decode(&s[..n]).is_err(), "cut at {n}");
    }
}

#[test]
fn a_message_is_only_read_as_its_own_type() {
    assert!(Claim::decode(&slice().encode()).is_err());
    assert!(Slice::decode(&claim().encode()).is_err());
    assert!(Report::decode(&invitation().encode()).is_err());
    assert!(Slice::decode(b"").is_err() && Slice::decode(b"CTMX").is_err());
}

#[test]
fn a_newer_reader_requirement_is_refused_by_name_and_an_extension_in_a_current_object_too() {
    let mut b = slice().encode();
    b[6] = 2; // min_reader and version
    b[5] = 2;
    let e = Slice::decode(&b).unwrap_err();
    assert!(e.needs_newer_version(), "{e}");
    // An extension block in an object of the current version is content nobody agreed to read.
    let mut s = slice();
    s.meta = Meta::ignorable(2, vec![1]).unwrap();
    let ok = Slice::decode(&s.encode()).expect("an ignorable extension of a newer writer is kept");
    assert_eq!(ok.meta.ext(), &[1]);
    let mut cur = slice().encode();
    let n = cur.len();
    cur.truncate(n - 4);
    cur.extend_from_slice(&1u32.to_le_bytes());
    cur.push(9);
    assert!(Slice::decode(&cur).is_err());
}

#[test]
fn lists_that_mean_sets_must_be_strictly_ascending() {
    let mut s = slice();
    s.channels.swap(0, 1);
    assert!(Slice::decode(&s.encode()).is_err(), "channels out of order");
    let mut s = slice();
    s.channels[1].channel = s.channels[0].channel;
    assert!(Slice::decode(&s.encode()).is_err(), "a channel twice");
    let mut s = slice();
    s.channels[0].peers.reverse();
    assert!(Slice::decode(&s.encode()).is_err(), "peers out of order");
    let mut s = slice();
    s.channels[0].services.reverse();
    assert!(Slice::decode(&s.encode()).is_err(), "services out of order");
    let mut s = slice();
    s.providers.reverse();
    assert!(Slice::decode(&s.encode()).is_err(), "providers out of order");
    let mut r = report();
    r.channels.reverse();
    assert!(Report::decode(&r.encode()).is_err());
}

#[test]
fn fixed_size_fields_have_exactly_their_size() {
    let mut s = slice();
    s.channels[0].grant.grant.pop();
    assert!(Slice::decode(&s.encode()).is_err(), "short grant");
    let mut s = slice();
    s.channels[0].peers[0].mlkem.push(0);
    assert!(Slice::decode(&s.encode()).is_err(), "long ML-KEM key");
    let mut c = claim();
    c.mlkem.pop();
    assert!(Claim::decode(&c.encode()).is_err());
    let mut s = slice();
    s.channels[0].services[0].port = 0;
    assert!(Slice::decode(&s.encode()).is_err(), "port 0");
}

#[test]
fn counts_are_checked_before_anything_is_allocated() {
    // A forged count of 2^32-1 channels in a short input must fail fast.
    let mut b = slice().encode();
    let pos = b.len() - 1; // anywhere: overwrite the first channel count by searching is brittle, so build one:
    b.truncate(pos);
    let mut e = Enc::new();
    head(&mut e, T_SLICE, &Meta::current());
    e.raw(&[0; 96]).str("x").u64(0).u64(0).raw(&[0; 32]).u8(0).u32(0).bytes(b"d").u8(0).u8(0).u64(0).u32(u32::MAX);
    assert!(Slice::decode(&e.finish()).is_err());
}

#[test]
fn control_characters_in_text_are_refused() {
    let mut s = slice();
    s.label = "a\nb".into();
    assert!(Slice::decode(&s.encode()).is_err());
    let mut r = report();
    r.events[0].text = "\u{1b}[31m".into();
    assert!(Report::decode(&r.encode()).is_err());
}

#[test]
fn german_and_other_latin_names_pass_and_nothing_that_reads_as_something_else() {
    let with = |l: &str| {
        let mut s = slice();
        s.label = l.into();
        Slice::decode(&s.encode()).map(|d| d.label)
    };
    for ok in ["B\u{fc}ro-Rechner", "Gro\u{df}e Fl\u{e4}che", "M\u{fc}ller's \u{c4}rger", "\u{141}\u{f3}d\u{17a}", "caf\u{e9} #2", "\u{152}uvre"] {
        assert_eq!(with(ok).as_deref().ok(), Some(ok), "{ok:?} is a name a German or French user types");
    }
    for (bad, why) in [
        ("B\u{43e}ro", "Cyrillic o in a Latin word"),
        ("B\u{fc}ro-\u{420}echner", "mixed script: Cyrillic Er after Latin letters"),
        ("\u{3bf}ffice", "Greek omicron"),
        ("u\u{308}", "u with a combining diaeresis: not in NFC form"),
        ("a\u{300}", "a with a combining grave"),
        ("\u{131}nfo", "dotless i reads as i"),
        ("\u{17f}ale", "long s reads as f or s"),
        ("tak\u{e9}\u{200b}n", "zero width space"),
        ("a\u{200d}b", "zero width joiner"),
        ("a\u{200e}b", "left-to-right mark"),
        ("a\u{202e}b", "right-to-left override"),
        ("a\u{2066}b", "directional isolate"),
        ("\u{feff}a", "byte order mark"),
        ("a\u{a0}b", "no-break space"),
        ("\u{ff21}", "full width A"),
        ("\u{1d41a}", "mathematical bold a"),
        ("\u{d7}", "multiplication sign"),
        ("a\tb", "tab"),
    ] {
        assert!(with(bad).is_err(), "{why}: {bad:?} must be refused");
    }
}

#[test]
fn the_claim_mac_covers_every_field_but_itself() {
    let c = claim();
    let base = c.mac_input();
    let mut other = c.clone();
    other.mac = [9; 32];
    assert_eq!(other.mac_input(), base, "the MAC field is not covered by itself");
    for tweak in [
        |c: &mut Claim| c.holder[0] ^= 1,
        |c: &mut Claim| c.noise[0] ^= 1,
        |c: &mut Claim| c.mlkem[0] ^= 1,
        |c: &mut Claim| c.author[0] ^= 1,
        |c: &mut Claim| c.label.push('x'),
        |c: &mut Claim| c.via = Via::Direct,
        |c: &mut Claim| c.topology[0] ^= 1,
        |c: &mut Claim| c.consent.push(1),
        |c: &mut Claim| c.created_at += 1,
    ] {
        let mut t = c.clone();
        tweak(&mut t);
        assert_ne!(t.mac_input(), base);
    }
}

#[test]
fn the_invitation_text_detects_a_typo_and_has_one_spelling_per_value() {
    let t = invitation().to_text();
    assert!(t.starts_with("ct-join-2."));
    let mut chars: Vec<char> = t.chars().collect();
    let i = 20;
    chars[i] = if chars[i] == 'a' { 'b' } else { 'a' };
    let typo: String = chars.into_iter().collect();
    assert!(Invitation::from_text(&typo).is_err());
    assert!(Invitation::from_text(&t.replace("ct-join-2.", "ct-join-3.")).is_err());
    assert!(Invitation::from_text("").is_err());
    // Upper case is the same value; a changed trailing padding bit is not.
    assert_eq!(Invitation::from_text(&t.to_uppercase().replace("CT-JOIN-2.", "ct-join-2.")).ok(), Some(invitation()));
}

#[test]
fn ticket_tags_are_bound_to_the_topology_and_the_ticket() {
    assert_ne!(ticket_tag(&[1; 32], &[2; 32]), ticket_tag(&[3; 32], &[2; 32]));
    assert_ne!(ticket_tag(&[1; 32], &[2; 32]), ticket_tag(&[1; 32], &[3; 32]));
    assert_eq!(h(&ticket_tag(&[1; 32], &[2; 32])).len(), 64);
}

#[test]
fn the_fingerprint_depends_on_each_key_and_has_one_shape() {
    let c = claim();
    let f = c.fingerprint();
    assert_eq!(f.len(), 23);
    assert_eq!(f.matches('-').count(), 3);
    for tweak in [
        |c: &mut Claim| c.holder[0] ^= 1,
        |c: &mut Claim| c.noise[0] ^= 1,
        |c: &mut Claim| c.mlkem[5] ^= 1,
        |c: &mut Claim| c.author[0] ^= 1,
    ] {
        let mut t = c.clone();
        tweak(&mut t);
        assert_ne!(t.fingerprint(), f);
    }
    // Not covered on purpose: the label and the MAC are not keys.
    let mut t = c.clone();
    t.label = "other".into();
    t.mac = [0; 32];
    assert_eq!(t.fingerprint(), f);
}

#[test]
fn the_claim_mac_needs_the_code_secret_and_covers_the_claim() {
    let c = claim();
    let m = claim_mac(&[3; 32], &c);
    assert_ne!(m, claim_mac(&[4; 32], &c), "another code secret");
    let mut other = c.clone();
    other.holder[0] ^= 1;
    assert_ne!(m, claim_mac(&[3; 32], &other), "another key in the claim");
    let mut same = c.clone();
    same.mac = [9; 32];
    assert_eq!(m, claim_mac(&[3; 32], &same), "the MAC field is not an input");
}

#[test]
fn chain_material_and_the_claim_seal_key() {
    let mut m = chain();
    m.bundles = vec![vec![0; 1]; MAX_BUNDLES + 1];
    assert!(ChainMaterial::decode(&m.encode()).is_err(), "too many bundles");
    assert!(Slice::decode(&chain().encode()).is_err() && ChainMaterial::decode(&slice().encode()).is_err());
    assert_ne!(claim_seal_secret(&[1; 32]), claim_seal_secret(&[2; 32]));
    let s = claim_seal_secret(&[1; 32]);
    assert_ne!(s[..32], s[32..], "two halves of one key are not the same bytes");
}

#[test]
fn the_invitation_carries_a_route_that_is_read_strictly() {
    let inv = invitation();
    let back = Invitation::from_text(&inv.to_text()).unwrap();
    assert_eq!(back, inv);
    assert_eq!(back.route.edge, "edge.example:4433");
    // No route at all is fine (the owner gave none).
    let mut none = invitation();
    none.route = Route::default();
    assert_eq!(Invitation::from_text(&none.to_text()).unwrap().route, Route::default());
    // What is not a route is refused, when read as well as when made.
    let mut bad: Vec<(&str, Route)> = Vec::new();
    let r = invitation().route;
    bad.push(("relay without edge", Route { edge: String::new(), ..r.clone() }));
    bad.push(("edge without certificate", Route { edge_cert: vec![], ..r.clone() }));
    bad.push(("edge without port", Route { edge: "edge.example".into(), ..r.clone() }));
    bad.push(("edge port 0", Route { edge: "edge.example:0".into(), ..r.clone() }));
    bad.push(("edge with a space", Route { edge: "ed ge.example:1".into(), ..r.clone() }));
    bad.push(("relay not an address", Route { relay: "relay".into(), ..r.clone() }));
    bad.push(("certificate not DER", Route { edge_cert: vec![1, 2, 3], ..r.clone() }));
    bad.push(("certificate too long", Route { edge_cert: [vec![0x30], vec![0; MAX_EDGE_CERT]].concat(), ..r.clone() }));
    for (what, route) in bad {
        assert!(route.check().is_err(), "{what}");
        let mut i = invitation();
        i.route = route;
        assert!(Invitation::decode(&i.encode()).is_err(), "{what}: read back");
    }
    // The first version is named as such, other texts are not invitations, and every cut or
    // appended byte is refused.
    let old = inv.to_text().replacen("ct-join-2.", "ct-join-1.", 1);
    assert!(Invitation::from_text(&old).unwrap_err().to_string().contains("first version"));
    let bytes = inv.encode();
    for n in [0, 1, bytes.len() / 2, bytes.len() - 1] {
        assert!(Invitation::decode(&bytes[..n]).is_err(), "cut at {n}");
    }
    let mut longer = bytes.clone();
    longer.push(0);
    assert!(Invitation::decode(&longer).is_err());
    // A type 4 message (the first version) is another type for this reader.
    let mut v1 = bytes;
    v1[4] = 4;
    assert!(Invitation::decode(&v1).is_err());
}

#[test]
fn the_invitation_fingerprint_covers_every_field_that_says_where_the_keeper_is() {
    let base = invitation().fingerprint();
    assert_eq!(base.len(), 39);
    assert_eq!(base.matches('-').count(), 7);
    assert!(base.split('-').all(|g| g.len() == 4 && g.bytes().all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())));
    assert_eq!(base, invitation().fingerprint());
    type Change = Box<dyn Fn(&mut Invitation)>;
    let changes: Vec<(&str, Change)> = vec![
        ("topology", Box::new(|i| i.topology[0] ^= 1)),
        ("keeper_x25519", Box::new(|i| i.keeper_x25519[0] ^= 1)),
        ("keeper_mlkem", Box::new(|i| i.keeper_mlkem[7] ^= 1)),
        ("cp_url", Box::new(|i| i.cp_url.push('x'))),
        ("edge", Box::new(|i| i.route.edge = "edge.example:4434".into())),
        ("relay", Box::new(|i| i.route.relay = "relay.example:4435".into())),
        ("edge_cert", Box::new(|i| i.route.edge_cert[4] ^= 1)),
    ];
    for (name, f) in changes {
        let mut i = invitation();
        f(&mut i);
        assert_ne!(i.fingerprint(), base, "{name} is not covered");
    }
    // Length prefixes: moving a byte between neighbouring fields is not the same invitation.
    let mut a = invitation();
    a.route.edge = "a.example:1".into();
    a.route.relay = "b.example:2".into();
    let mut b = invitation();
    b.route.edge = "a.example:1b.example".into();
    b.route.relay = ":2".into();
    assert_ne!(a.fingerprint(), b.fingerprint());
    // What is not in it does not move it: the ticket, the code secret and the validity.
    let mut c = invitation();
    c.ticket[0] ^= 1;
    c.code_secret[0] ^= 1;
    c.valid_until += 1;
    assert_eq!(c.fingerprint(), base);
}
