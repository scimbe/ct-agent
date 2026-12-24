//! The payloads the keeper (AP-15) and the node (AP-16) exchange *inside* sealed objects and
//! claims. Owned by AP-15; the node side asks for changes instead of editing this file.
//!
//! **Preview.** Nothing here is a promise about a provider; see `docs/security/topology-claims.md`
//! of CADS-Tunnel.
//!
//! | message | sealed as (`ct_topology::seal`) | from -> to |
//! |---|---|---|
//! | [`Slice`] | kind `Slice`, object = the place's opaque name ([`Slice::slot`]), epoch and serial = epoch and number of the revision it belongs to; author = the issuer key of the delegation that signed that revision | keeper -> one node |
//! | [`Claim`] | kind `Claim`, object = [`ticket_tag`], epoch 0, serial 0; author = the key of [`claim_seal_secret`] (the code secret's) | node -> keeper |
//! | [`Report`] | kind `Report`, object = [`Report::slot`], epoch and serial = epoch and number applied | node -> observers |
//! | [`ChainMaterial`] | not sealed; signed objects that verify by themselves | keeper -> node, through a route the control plane does not have yet |
//! | [`Invitation`] | not sealed; travels as text ([`Invitation::to_text`]) by any path | keeper -> node, by hand |
//!
//! [`GrantDelivery`] (the channel grant of one connection) and [`LeaseUse`] (what the node needs
//! to check a freshness proof) are parts of a [`Slice`], not objects of their own. The edge
//! endpoints a channel process dials are node configuration, not part of the signed state.
//!
//! ## How a node advances its chain
//!
//! A slice cannot carry the chain: revision `N` commits to its slices (`slices_root`), so slice
//! `N` cannot hold the bundle, the head or a freshness proof of `N`. They travel beside it as
//! [`ChainMaterial`], which is **not sealed** (everything in it is signed and checks by itself).
//! The control plane of CADS-Tunnel 5fa41324 has **no route that returns it** (open item,
//! reported to the lead): until it has, the node's chain source is a trait the node codes
//! against. A node must not act on a head without a valid freshness proof.
//!
//! ## Format rules
//!
//! Every message is `"CTMS" ‖ type(1) ‖ version(1) ‖ min_reader(1) ‖ fields ‖ ext`, the version
//! header and the extension block of `ct_topology::codec::Meta`. A reader refuses a `min_reader`
//! above [`VERSION`] as "newer version needed" and never reads part of it; the extension block
//! must be empty in an object of a version this build defines. Counts and lengths are checked
//! against the limits below before anything is read; lists are strictly ascending where a
//! "set" is meant (one encoding per value); trailing bytes are an error. Every error names the
//! element.

use ct_topology::codec::{Dec, DecodeError, Enc, Meta, FORMAT_VERSION};

/// The version of these messages (the same number as the signed objects of the crate).
pub const VERSION: u8 = FORMAT_VERSION;

const MAGIC: &[u8; 4] = b"CTMS";
const T_SLICE: u8 = 1;
const T_CLAIM: u8 = 2;
const T_REPORT: u8 = 3;
const T_CHAIN: u8 = 5;
/// The invitation, with a route (edge, relay, edge certificate). The first invitation (type 4, text
/// `ct-join-1.`, no route) is not read any more.
const T_INVITE2: u8 = 6;
/// Longest chain material (bundles are bounded by [`MAX_BUNDLES`] and [`MAX_BUNDLE`] each; this caps the sum).
pub const MAX_CHAIN: usize = 8 * 1024 * 1024;

/// Longest slice plaintext (the largest sealed bucket minus the length prefix).
pub const MAX_SLICE: usize = 1024 * 1024 - 4;
pub const MAX_CHANNELS: usize = 64;
pub const MAX_PEERS: usize = 64;
pub const MAX_SERVICES: usize = 16;
pub const MAX_PROVIDERS: usize = 16;
pub const MAX_OBSERVERS: usize = 8;
pub const MAX_BUNDLES: usize = 256;
pub const MAX_BUNDLE: usize = 512 * 1024;
pub const MAX_LABEL: usize = 64;
pub const MAX_HOST: usize = 253;
pub const MAX_NAME: usize = 32;
pub const MAX_CONSENT: usize = 4096;
pub const MAX_AUTHOR_KEY: usize = 4096;
pub const MAX_EVENTS: usize = 64;
pub const MAX_EVENT_TEXT: usize = 128;
pub const MAX_URL: usize = 256;
/// Longest edge or relay address (`host:port`).
pub const MAX_ADDR: usize = 256;
/// Longest edge trust-root certificate (DER), as the agent's own fetch allows.
pub const MAX_EDGE_CERT: usize = 16 * 1024;
/// Bytes of an ML-KEM-768 public key.
pub const MLKEM_PUB: usize = 1184;
/// Bytes of an encoded `SignedChannelGrant` (fixed).
pub const GRANT_LEN: usize = 139;

fn head(e: &mut Enc, ty: u8, meta: &Meta) {
    e.raw(MAGIC).u8(ty);
    meta.put_head(e);
}

fn read_head(d: &mut Dec, ty: u8) -> Result<(u8, u8), DecodeError> {
    let magic = d.exact(4).ok().map(|m| m == MAGIC);
    if magic != Some(true) {
        return Err(d.err("not a topology message"));
    }
    if d.u8()? != ty {
        return Err(d.err("a message of another type"));
    }
    Meta::read_head(d)
}

fn fixed_bytes(d: &mut Dec, n: usize, what: &'static str) -> Result<Vec<u8>, DecodeError> {
    let b = d.bytes(n)?;
    if b.len() != n {
        return Err(d.err(what));
    }
    Ok(b.to_vec())
}

/// Letters a label may hold besides ASCII: the precomposed Latin letters with diacritics of
/// Latin-1 and Latin Extended-A (Ä, ß, é, ł, ...), which are in NFC form as single code points.
/// Combining marks, other scripts (Cyrillic and Greek look-alikes), invisible characters and
/// direction marks are not in this set, so a label is one script and reads as it is signed.
pub fn is_label_letter(c: char) -> bool {
    matches!(c, '\u{c0}'..='\u{17e}') && c.is_alphabetic() && !matches!(c, '\u{d7}' | '\u{f7}' | '\u{131}' | '\u{138}' | '\u{149}')
}

/// Whether `s` is a name that may be signed and shown: non-empty after trimming, short enough,
/// and made of the characters a label may hold.
pub fn label_ok(s: &str) -> bool {
    !s.trim().is_empty() && s.len() <= MAX_LABEL && s.chars().all(|c| c.is_ascii_alphanumeric() || " -_.'()#@+:,".contains(c) || is_label_letter(c))
}

/// A label made of a host name: the characters a label may hold are kept, everything else
/// becomes a hyphen, the ends are trimmed; `machine` when nothing is left.
pub fn label_from_host(host: &str) -> String {
    let mapped: String = host.trim().chars().map(|c| if c.is_ascii_alphanumeric() || is_label_letter(c) || "-_.".contains(c) { c } else { '-' }).collect();
    let mut out = mapped.trim_matches(|c| c == '-' || c == '.' || c == '_').to_string();
    while out.len() > MAX_LABEL {
        out.pop();
    }
    if out.is_empty() {
        "machine".into()
    } else {
        out
    }
}

fn label(d: &mut Dec, max: usize) -> Result<String, DecodeError> {
    let s = d.str(max)?;
    // Shown to a person who approves by reading it: ASCII and precomposed Latin letters only, so
    // that no control character, direction mark, zero-width character, combining mark or letter
    // of another script (Cyrillic and Greek look-alikes) can make the text read differently from
    // the bytes that are signed. One script and one form (NFC) follow from the set itself.
    if !s.chars().all(|c| c.is_ascii_alphanumeric() || " -_.'()#@+:,".contains(c) || is_label_letter(c)) {
        return Err(d.err("text outside the plain characters a person can read safely"));
    }
    Ok(s.to_string())
}

/// Text that is not shown for approval (an address, a service target, a report line): plain
/// printable ASCII, no control character and nothing that is not ASCII.
fn ascii_text(d: &mut Dec, max: usize) -> Result<String, DecodeError> {
    let s = d.str(max)?;
    if !s.chars().all(|c| c.is_ascii_graphic() || c == ' ') {
        return Err(d.err("text outside plain printable ASCII"));
    }
    Ok(s.to_string())
}

/// Which side of a channel a place is on.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Side {
    Initiate,
    Accept,
}

impl Side {
    fn byte(self) -> u8 {
        match self {
            Side::Initiate => 1,
            Side::Accept => 2,
        }
    }
    fn from(d: &Dec, b: u8) -> Result<Self, DecodeError> {
        match b {
            1 => Ok(Side::Initiate),
            2 => Ok(Side::Accept),
            _ => Err(d.err("unknown side")),
        }
    }
}

/// The keys of the machine on the other end of a channel, as the signed state names them
/// (never as a broker says them).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PeerPin {
    /// The opaque name of the peer's place.
    pub slot: [u8; 32],
    /// Shown to the person only (`api#0`); not an identity.
    pub label: String,
    /// Ed25519 key the peer's grant is bound to.
    pub holder: [u8; 32],
    /// X25519 static key of the peer's Noise handshake.
    pub noise: [u8; 32],
    /// ML-KEM-768 public key of the peer (always [`MLKEM_PUB`] bytes).
    pub mlkem: Vec<u8>,
}

/// One service the accepting side serves on a channel.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ServiceEntry {
    pub name: String,
    pub host: String,
    pub port: u16,
}

/// The channel grant of one connection for this node's holder key (`SignedChannelGrant::encode`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GrantDelivery {
    pub grant: Vec<u8>,
    /// Same as the expiry inside the grant and the admission line; the node renews before it.
    pub expires_at: u64,
}

/// One connection of this node: a channel process of its own.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ChannelEntry {
    /// The channel id (the opaque name the admission list and the edge use).
    pub channel: [u8; 32],
    /// The name key the id is made from (`ref_of(channel_key) == channel`); the control plane
    /// asks for it as a proof when a channel is new.
    pub channel_key: [u8; 32],
    pub side: Side,
    /// `CT_CHANNEL_SERVE_CONCURRENCY` of an accepting process; 1 otherwise.
    pub builders: u32,
    pub relay_only: bool,
    pub services: Vec<ServiceEntry>,
    pub peers: Vec<PeerPin>,
    pub grant: GrantDelivery,
}

/// What a node needs to check freshness proofs; known before the revision is signed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LeaseUse {
    /// The signed delegation of the lease key (`SignedDelegation::encode`, role lease).
    pub delegation: Vec<u8>,
    /// The signed `lease_secs` of the revision (also the grace of `CT_CHANNEL_GRANT_RECHECK_GRACE_SECS`).
    pub lease_secs: u64,
}

/// What a node reads from the chain beside its slice. Unsealed and self-verifying: a reader
/// feeds it to `ct_topology::revision::{apply_checkpoint, accept}` and
/// `ct_topology::lease::verify_lease`; nothing in it is taken on the provider's word.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ChainMaterial {
    pub meta: Meta,
    pub topology: [u8; 32],
    /// `CheckpointBundle::encode` of the newest owner checkpoint the keeper started after.
    pub checkpoint: Option<Vec<u8>>,
    /// `Bundle::encode`, oldest first, strictly consecutive in number; ends with the head.
    pub bundles: Vec<Vec<u8>>,
    /// `SignedLease::encode` for the head, if one was issued.
    pub lease: Option<Vec<u8>>,
    /// `SignedDelegation::encode` of the lease key.
    pub lease_delegation: Vec<u8>,
    /// The issuer's renewal delegation a proof may be presented with.
    pub issuer_renewal: Option<Vec<u8>>,
}

impl ChainMaterial {
    pub fn encode(&self) -> Vec<u8> {
        let mut e = Enc::new();
        head(&mut e, T_CHAIN, &self.meta);
        e.raw(&self.topology);
        enc_opt(&mut e, &self.checkpoint);
        e.u32(self.bundles.len() as u32);
        for b in &self.bundles {
            e.bytes(b);
        }
        enc_opt(&mut e, &self.lease);
        e.bytes(&self.lease_delegation);
        enc_opt(&mut e, &self.issuer_renewal);
        self.meta.put_tail(&mut e);
        e.finish()
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, DecodeError> {
        let mut d = Dec::new(bytes);
        if bytes.len() > MAX_CHAIN {
            return Err(d.err("chain material is longer than allowed"));
        }
        let hd = read_head(&mut d, T_CHAIN)?;
        let topology = d.array::<32>()?;
        let checkpoint = dec_opt(&mut d, MAX_BUNDLE)?;
        let n = d.count(MAX_BUNDLES, 4)?;
        let mut bundles = Vec::with_capacity(n);
        for i in 0..n {
            bundles.push(d.within(format!("bundle {i}"), |d| Ok(d.bytes(MAX_BUNDLE)?.to_vec()))?);
        }
        let lease = dec_opt(&mut d, MAX_BUNDLE)?;
        let lease_delegation = d.bytes(MAX_BUNDLE)?.to_vec();
        let issuer_renewal = dec_opt(&mut d, MAX_BUNDLE)?;
        let meta = Meta::read_tail(&mut d, hd)?;
        d.finish()?;
        Ok(ChainMaterial { meta, topology, checkpoint, bundles, lease, lease_delegation, issuer_renewal })
    }
}

/// One observer a report is sealed to.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Observer {
    pub x25519: [u8; 32],
    pub mlkem: Vec<u8>,
}

/// When and to whom the node reports.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReportPlan {
    /// 0: never.
    pub interval_secs: u32,
    pub observers: Vec<Observer>,
}

/// The part of a revision that concerns one node.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Slice {
    pub meta: Meta,
    pub topology: [u8; 32],
    /// The opaque name of this node's place.
    pub slot: [u8; 32],
    /// Key of the place (`slot_ref == ref_of(slot_key)`), for the node's own names.
    pub slot_key: [u8; 32],
    /// `api#0`, shown to the person only.
    pub label: String,
    pub epoch: u64,
    /// Number of the revision this slice belongs to. Not its head: the head hashes the body, and
    /// the body commits to this slice.
    pub number: u64,
    /// The Ed25519 key that signs the topology's channel grants (`CT_CHANNEL_OPERATOR_PUBKEY`).
    /// It comes from signed state, never from the control plane.
    pub grant_key: [u8; 32],
    pub lease: LeaseUse,
    /// Strictly ascending by channel id.
    pub channels: Vec<ChannelEntry>,
    /// The providers this machine may use (ADR-0029 D18), strictly ascending; the revision
    /// commits to them by `providers_hash` (SHA-256 of [`providers_bytes`]).
    pub providers: Vec<String>,
    pub report: ReportPlan,
}

/// The bytes `providers_hash` of a revision covers: count and each name, length-prefixed.
pub fn providers_bytes(list: &[String]) -> Vec<u8> {
    let mut e = Enc::new();
    e.u32(list.len() as u32);
    for p in list {
        e.str(p);
    }
    e.finish()
}

fn enc_opt(e: &mut Enc, b: &Option<Vec<u8>>) {
    match b {
        Some(v) => {
            e.u8(1).bytes(v);
        }
        None => {
            e.u8(0);
        }
    }
}

fn dec_opt(d: &mut Dec, max: usize) -> Result<Option<Vec<u8>>, DecodeError> {
    Ok(if d.flag()? { Some(d.bytes(max)?.to_vec()) } else { None })
}

impl Slice {
    pub fn encode(&self) -> Vec<u8> {
        let mut e = Enc::new();
        head(&mut e, T_SLICE, &self.meta);
        e.raw(&self.topology).raw(&self.slot).raw(&self.slot_key).str(&self.label).u64(self.epoch).u64(self.number).raw(&self.grant_key);
        e.bytes(&self.lease.delegation);
        e.u64(self.lease.lease_secs);
        e.u32(self.channels.len() as u32);
        for c in &self.channels {
            e.raw(&c.channel).raw(&c.channel_key).u8(c.side.byte()).u32(c.builders).u8(c.relay_only as u8);
            e.u32(c.services.len() as u32);
            for s in &c.services {
                e.str(&s.name).str(&s.host).u16(s.port);
            }
            e.u32(c.peers.len() as u32);
            for p in &c.peers {
                e.raw(&p.slot).str(&p.label).raw(&p.holder).raw(&p.noise).bytes(&p.mlkem);
            }
            e.bytes(&c.grant.grant).u64(c.grant.expires_at);
        }
        e.u32(self.providers.len() as u32);
        for p in &self.providers {
            e.str(p);
        }
        e.u32(self.report.interval_secs);
        e.u32(self.report.observers.len() as u32);
        for o in &self.report.observers {
            e.raw(&o.x25519).bytes(&o.mlkem);
        }
        self.meta.put_tail(&mut e);
        e.finish()
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, DecodeError> {
        let mut d = Dec::new(bytes);
        if bytes.len() > MAX_SLICE {
            return Err(d.err("slice longer than a sealed object holds"));
        }
        let hd = read_head(&mut d, T_SLICE)?;
        let topology = d.array::<32>()?;
        let slot = d.array::<32>()?;
        let slot_key = d.array::<32>()?;
        let lbl = label(&mut d, MAX_LABEL)?;
        let (epoch, number) = (d.u64()?, d.u64()?);
        let grant_key = d.array::<32>()?;
        let delegation = d.bytes(MAX_BUNDLE)?.to_vec();
        let lease_secs = d.u64()?;
        let nc = d.count(MAX_CHANNELS, 100)?;
        let mut channels: Vec<ChannelEntry> = Vec::with_capacity(nc);
        for i in 0..nc {
            let c = d.within(format!("channel {i}"), |d| {
                let channel = d.array::<32>()?;
                let channel_key = d.array::<32>()?;
                let b = d.u8()?;
                let side = Side::from(d, b)?;
                let builders = d.u32()?;
                let relay_only = d.flag()?;
                let ns = d.count(MAX_SERVICES, 8)?;
                let mut services: Vec<ServiceEntry> = Vec::with_capacity(ns);
                for _ in 0..ns {
                    let name = ascii_text(d, MAX_NAME)?;
                    let host = ascii_text(d, MAX_HOST)?;
                    let port = d.u16()?;
                    if port == 0 {
                        return Err(d.err("service port is 0"));
                    }
                    if services.last().is_some_and(|p| p.name >= name) {
                        return Err(d.err("services not strictly ascending"));
                    }
                    services.push(ServiceEntry { name, host, port });
                }
                let np = d.count(MAX_PEERS, 100)?;
                let mut peers: Vec<PeerPin> = Vec::with_capacity(np);
                for _ in 0..np {
                    let slot = d.array::<32>()?;
                    let lb = label(d, MAX_LABEL)?;
                    let holder = d.array::<32>()?;
                    let noise = d.array::<32>()?;
                    let mlkem = fixed_bytes(d, MLKEM_PUB, "ML-KEM public key has the wrong length")?;
                    if peers.last().is_some_and(|p| p.slot >= slot) {
                        return Err(d.err("peers not strictly ascending"));
                    }
                    peers.push(PeerPin { slot, label: lb, holder, noise, mlkem });
                }
                let grant = fixed_bytes(d, GRANT_LEN, "grant has the wrong length")?;
                let expires_at = d.u64()?;
                Ok(ChannelEntry { channel, channel_key, side, builders, relay_only, services, peers, grant: GrantDelivery { grant, expires_at } })
            })?;
            if channels.last().is_some_and(|p| p.channel >= c.channel) {
                return Err(d.err("channels not strictly ascending"));
            }
            channels.push(c);
        }
        let np = d.count(MAX_PROVIDERS, 4)?;
        let mut providers: Vec<String> = Vec::with_capacity(np);
        for _ in 0..np {
            let p = ascii_text(&mut d, MAX_URL)?;
            if providers.last().is_some_and(|q| *q >= p) {
                return Err(d.err("providers not strictly ascending"));
            }
            providers.push(p);
        }
        let interval_secs = d.u32()?;
        let no = d.count(MAX_OBSERVERS, 36)?;
        let mut observers = Vec::with_capacity(no);
        for _ in 0..no {
            let x25519 = d.array::<32>()?;
            let mlkem = fixed_bytes(&mut d, MLKEM_PUB, "ML-KEM public key has the wrong length")?;
            observers.push(Observer { x25519, mlkem });
        }
        let meta = Meta::read_tail(&mut d, hd)?;
        d.finish()?;
        Ok(Slice {
            meta,
            topology,
            slot,
            slot_key,
            label: lbl,
            epoch,
            number,
            grant_key,
            lease: LeaseUse { delegation, lease_secs },
            channels,
            providers,
            report: ReportPlan { interval_secs, observers },
        })
    }
}

// ---------------------------------------------------------------------------------- claim

/// How the code reached the agent, as the agent says. The keeper treats anything but
/// [`Via::Direct`] like [`Via::Provider`], and only ever raises the bar with it: what the keeper
/// recorded when it issued the code decides, the agent's word can add a requirement, never
/// remove one.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Via {
    Unknown,
    Direct,
    Provider,
}

/// A request to join, sealed to the keeper's claim key.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Claim {
    pub meta: Meta,
    pub topology: [u8; 32],
    /// HMAC-SHA-256 over [`Claim::mac_input`] under the key derived from the one-time code. The
    /// code never reaches the provider; the ticket does and is not the code.
    pub mac: [u8; 32],
    pub via: Via,
    /// Name the person gave the machine; shown at approval, never an identity.
    pub label: String,
    pub holder: [u8; 32],
    /// X25519 static key: the Noise key and the recipient key of sealed slices.
    pub noise: [u8; 32],
    pub mlkem: Vec<u8>,
    /// Hybrid public key (`HybridPublicKey::encode`) the agent signs sealed objects with.
    pub author: Vec<u8>,
    pub agent_version: String,
    pub created_at: u64,
    /// Opaque; the agent's own consent (AP-19).
    pub consent: Vec<u8>,
}

impl Claim {
    fn put(&self, e: &mut Enc, mac: &[u8; 32]) {
        head(e, T_CLAIM, &self.meta);
        e.raw(&self.topology).raw(mac).u8(match self.via {
            Via::Unknown => 0,
            Via::Direct => 1,
            Via::Provider => 2,
        });
        e.str(&self.label).raw(&self.holder).raw(&self.noise).bytes(&self.mlkem).bytes(&self.author).str(&self.agent_version).u64(self.created_at).bytes(&self.consent);
        self.meta.put_tail(e);
    }

    /// The bytes the MAC covers: the encoding with the MAC field zero.
    pub fn mac_input(&self) -> Vec<u8> {
        let mut e = Enc::new();
        self.put(&mut e, &[0u8; 32]);
        e.finish()
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut e = Enc::new();
        self.put(&mut e, &self.mac);
        e.finish()
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, DecodeError> {
        let mut d = Dec::new(bytes);
        let hd = read_head(&mut d, T_CLAIM)?;
        let topology = d.array::<32>()?;
        let mac = d.array::<32>()?;
        let via = match d.u8()? {
            0 => Via::Unknown,
            1 => Via::Direct,
            2 => Via::Provider,
            _ => return Err(d.err("unknown route of the code")),
        };
        let lbl = label(&mut d, MAX_LABEL)?;
        let holder = d.array::<32>()?;
        let noise = d.array::<32>()?;
        let mlkem = fixed_bytes(&mut d, MLKEM_PUB, "ML-KEM public key has the wrong length")?;
        let author = d.bytes(MAX_AUTHOR_KEY)?.to_vec();
        let agent_version = label(&mut d, MAX_LABEL)?;
        let created_at = d.u64()?;
        let consent = d.bytes(MAX_CONSENT)?.to_vec();
        let meta = Meta::read_tail(&mut d, hd)?;
        d.finish()?;
        Ok(Claim { meta, topology, mac, via, label: lbl, holder, noise, mlkem, author, agent_version, created_at, consent })
    }
}

/// What a person compares on two screens: the agent shows it when it joins, the keeper shows it
/// for the claim it received. SHA-256 over the four public keys of the machine (domain
/// separated, each part length-prefixed), 100 bits as four groups of five base32 characters.
pub fn key_fingerprint(holder: &[u8; 32], noise: &[u8; 32], mlkem: &[u8], author: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    let mut h = Sha256::new();
    for part in [&b"ct-join-1 key fingerprint"[..], &holder[..], &noise[..], mlkem, author] {
        h.update((part.len() as u32).to_le_bytes());
        h.update(part);
    }
    let d = h.finalize();
    let s = base32(&d[..13]);
    format!("{}-{}-{}-{}", &s[0..5], &s[5..10], &s[10..15], &s[15..20])
}

impl Claim {
    /// [`key_fingerprint`] of the keys in this claim.
    pub fn fingerprint(&self) -> String {
        key_fingerprint(&self.holder, &self.noise, &self.mlkem, &self.author)
    }
}

/// The MAC of a claim: HMAC-SHA-256 over [`Claim::mac_input`], keyed with
/// `SHA-256("ct-join-1 claim mac" ‖ code secret)`. The keeper checks it against the code
/// secret of the invitation it issued; the node sets [`Claim::mac`] to it. The provider never
/// has the code secret, so it cannot make a claim the keeper takes for an invited one.
pub fn claim_mac(code_secret: &[u8; 32], claim: &Claim) -> [u8; 32] {
    use sha2::{Digest, Sha256};
    let key_bytes = Sha256::digest([&b"ct-join-1 claim mac"[..], &code_secret[..]].concat());
    let key = ring::hmac::Key::new(ring::hmac::HMAC_SHA256, &key_bytes);
    let tag = ring::hmac::sign(&key, &claim.mac_input());
    let mut out = [0u8; 32];
    out.copy_from_slice(tag.as_ref());
    out
}

/// The 64 secret bytes of the hybrid key a claim is sealed (signed) with, derived from the code
/// secret. `seal::open` needs the author's *public key*, and the envelope carries only its
/// fingerprint; a claim comes from a machine nobody knows yet, so the author key is one the
/// keeper can re-derive from the invitation it issued (found by the ticket tag in the header).
/// The machine's own keys travel inside the claim. Use as
/// `HybridSigningKey::from_secret_bytes(&claim_seal_secret(&code_secret))`.
pub fn claim_seal_secret(code_secret: &[u8; 32]) -> [u8; 64] {
    use sha2::{Digest, Sha256};
    let mut out = [0u8; 64];
    for (i, half) in out.chunks_mut(32).enumerate() {
        half.copy_from_slice(&Sha256::digest([&b"ct-join-1 claim seal"[..], &[i as u8], &code_secret[..]].concat()));
    }
    out
}

/// The one-way tag the control plane stores for a ticket (the same function as the control
/// plane's own `ticket_tag`), and the object field of a sealed claim.
pub fn ticket_tag(topology: &[u8; 32], ticket: &[u8; 32]) -> [u8; 32] {
    use sha2::{Digest, Sha256};
    let mut h = Sha256::new();
    for part in [&b"ct-topology/2 claim ticket"[..], &topology[..], &ticket[..]] {
        h.update((part.len() as u32).to_le_bytes());
        h.update(part);
    }
    h.finalize().into()
}

// --------------------------------------------------------------------------------- report

/// State of one channel at the time of a report.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ChannelReport {
    pub channel: [u8; 32],
    /// 0 unknown, 1 down, 2 connecting, 3 up.
    pub state: u8,
    /// 0 unknown, 1 direct, 2 relay.
    pub path: u8,
    pub bytes_in: u64,
    pub bytes_out: u64,
    /// 0: not measured.
    pub rtt_ms: u32,
    pub failures: u32,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Event {
    pub at: u64,
    pub code: u16,
    pub text: String,
}

/// A status report of one node, sealed to the observers of its [`ReportPlan`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Report {
    pub meta: Meta,
    pub topology: [u8; 32],
    pub slot: [u8; 32],
    /// The revision the node applies (`0`/zeros: none yet).
    pub epoch: u64,
    pub number: u64,
    pub head: [u8; 32],
    pub at: u64,
    /// Per-sender counter; a gap is visible, a repeat is a replay.
    pub seq: u64,
    /// Strictly ascending by channel id.
    pub channels: Vec<ChannelReport>,
    pub events: Vec<Event>,
}

impl Report {
    pub fn encode(&self) -> Vec<u8> {
        let mut e = Enc::new();
        head(&mut e, T_REPORT, &self.meta);
        e.raw(&self.topology).raw(&self.slot).u64(self.epoch).u64(self.number).raw(&self.head).u64(self.at).u64(self.seq);
        e.u32(self.channels.len() as u32);
        for c in &self.channels {
            e.raw(&c.channel).u8(c.state).u8(c.path).u64(c.bytes_in).u64(c.bytes_out).u32(c.rtt_ms).u32(c.failures);
        }
        e.u32(self.events.len() as u32);
        for v in &self.events {
            e.u64(v.at).u16(v.code).str(&v.text);
        }
        self.meta.put_tail(&mut e);
        e.finish()
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, DecodeError> {
        let mut d = Dec::new(bytes);
        let hd = read_head(&mut d, T_REPORT)?;
        let topology = d.array::<32>()?;
        let slot = d.array::<32>()?;
        let (epoch, number) = (d.u64()?, d.u64()?);
        let head_hash = d.array::<32>()?;
        let (at, seq) = (d.u64()?, d.u64()?);
        let n = d.count(MAX_CHANNELS, 62)?;
        let mut channels: Vec<ChannelReport> = Vec::with_capacity(n);
        for _ in 0..n {
            let c = ChannelReport { channel: d.array::<32>()?, state: d.u8()?, path: d.u8()?, bytes_in: d.u64()?, bytes_out: d.u64()?, rtt_ms: d.u32()?, failures: d.u32()? };
            if c.state > 3 || c.path > 2 {
                return Err(d.err("unknown state or path"));
            }
            if channels.last().is_some_and(|p| p.channel >= c.channel) {
                return Err(d.err("channels not strictly ascending"));
            }
            channels.push(c);
        }
        let n = d.count(MAX_EVENTS, 14)?;
        let mut events = Vec::with_capacity(n);
        for _ in 0..n {
            events.push(Event { at: d.u64()?, code: d.u16()?, text: ascii_text(&mut d, MAX_EVENT_TEXT)? });
        }
        let meta = Meta::read_tail(&mut d, hd)?;
        d.finish()?;
        Ok(Report { meta, topology, slot, epoch, number, head: head_hash, at, seq, channels, events })
    }
}

// ----------------------------------------------------------------------------- invitation

/// What `topology codes` hands to a person and `topology join` reads. Not sealed: the secret
/// parts are the ticket (the provider learns it when the claim arrives) and the code secret
/// (which the provider must never learn: it keys the MAC of the claim). The topology id is the
/// anchor: the node takes the genesis from anywhere and accepts it only if it hashes to this id.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Invitation {
    pub meta: Meta,
    pub topology: [u8; 32],
    /// 32 random bytes from the system generator; never derived from the code secret.
    pub ticket: [u8; 32],
    /// 32 random bytes; the MAC key of the claim is derived from it. Never sent to a server.
    pub code_secret: [u8; 32],
    pub cp_url: String,
    /// X25519 half of the keeper's claim recipient key.
    pub keeper_x25519: [u8; 32],
    pub keeper_mlkem: Vec<u8>,
    /// The ticket is no use after this time.
    pub valid_until: u64,
    /// Where the machine finds the way: the owner's own edge and relay and the edge's trust root.
    pub route: Route,
}

/// What a joining machine needs besides the keeper's address: taken from the owner's own settings
/// when the code is made. All empty means the owner gave none (the machine needs it another way).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Route {
    /// `host:port` of the edge.
    pub edge: String,
    /// `host:port` of the relay, or empty.
    pub relay: String,
    /// DER of the certificate the edge is trusted by, or empty when `edge` is.
    pub edge_cert: Vec<u8>,
}

fn addr_ok(a: &str) -> bool {
    let Some((host, port)) = a.rsplit_once(':') else { return false };
    let host = host.trim_start_matches('[').trim_end_matches(']');
    !host.is_empty() && host.len() <= MAX_HOST && host.bytes().all(|b| b.is_ascii_alphanumeric() || b"-._:".contains(&b)) && port.parse::<u16>().is_ok_and(|p| p > 0) && port.len() <= 5
}

impl Route {
    /// The rules a route is held to when made and when read.
    pub fn check(&self) -> Result<(), &'static str> {
        if self.edge.is_empty() {
            return if self.relay.is_empty() && self.edge_cert.is_empty() { Ok(()) } else { Err("a relay or certificate without an edge") };
        }
        if !addr_ok(&self.edge) {
            return Err("the edge is not host:port");
        }
        if !self.relay.is_empty() && !addr_ok(&self.relay) {
            return Err("the relay is not host:port");
        }
        if self.edge_cert.is_empty() {
            return Err("an edge needs its certificate");
        }
        if self.edge_cert.len() > MAX_EDGE_CERT || self.edge_cert[0] != 0x30 {
            return Err("the certificate is not DER");
        }
        Ok(())
    }
}

const TEXT_PREFIX: &str = "ct-join-2.";
const OLD_TEXT_PREFIX: &str = "ct-join-1.";

impl Invitation {
    /// What the person who made the code reads out and the person who joins compares: 8 groups of
    /// 4 hex characters over everything the invitation says about where the keeper is and how to
    /// reach it (topology id, keeper keys, control plane address, edge, relay, edge certificate),
    /// length-prefixed under a domain string. The ticket and the code secret are not in it.
    pub fn fingerprint(&self) -> String {
        use sha2::{Digest, Sha256};
        let mut h = Sha256::new();
        h.update(b"ct-join-2 invitation fingerprint");
        for f in [&self.topology[..], &self.keeper_x25519[..], &self.keeper_mlkem[..], self.cp_url.as_bytes(), self.route.edge.as_bytes(), self.route.relay.as_bytes(), &self.route.edge_cert[..]] {
            h.update((f.len() as u32).to_be_bytes());
            h.update(f);
        }
        let d = h.finalize();
        let hex: String = d[..16].iter().map(|b| format!("{b:02x}")).collect();
        hex.as_bytes().chunks(4).map(|c| std::str::from_utf8(c).unwrap_or("")).collect::<Vec<_>>().join("-")
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut e = Enc::new();
        head(&mut e, T_INVITE2, &self.meta);
        e.raw(&self.topology).raw(&self.ticket).raw(&self.code_secret).str(&self.cp_url).raw(&self.keeper_x25519).bytes(&self.keeper_mlkem).u64(self.valid_until).str(&self.route.edge).str(&self.route.relay).bytes(&self.route.edge_cert);
        self.meta.put_tail(&mut e);
        e.finish()
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, DecodeError> {
        let mut d = Dec::new(bytes);
        let hd = read_head(&mut d, T_INVITE2)?;
        let topology = d.array::<32>()?;
        let ticket = d.array::<32>()?;
        let code_secret = d.array::<32>()?;
        let cp_url = ascii_text(&mut d, MAX_URL)?;
        let keeper_x25519 = d.array::<32>()?;
        let keeper_mlkem = fixed_bytes(&mut d, MLKEM_PUB, "ML-KEM public key has the wrong length")?;
        let valid_until = d.u64()?;
        let edge = ascii_text(&mut d, MAX_ADDR)?;
        let relay = ascii_text(&mut d, MAX_ADDR)?;
        let edge_cert = d.bytes(MAX_EDGE_CERT)?.to_vec();
        let route = Route { edge, relay, edge_cert };
        route.check().map_err(|reason| d.err(reason))?;
        let meta = Meta::read_tail(&mut d, hd)?;
        d.finish()?;
        Ok(Invitation { meta, topology, ticket, code_secret, cp_url, keeper_x25519, keeper_mlkem, valid_until, route })
    }

    /// `ct-join-2.<base32>.<check>`: RFC 4648 base32 without padding, lower case, and four
    /// characters of check (SHA-256) so a mistyped code is told from a wrong one.
    pub fn to_text(&self) -> String {
        let body = self.encode();
        format!("{TEXT_PREFIX}{}.{}", base32(&body), check4(&body))
    }

    pub fn from_text(text: &str) -> Result<Self, DecodeError> {
        let bad = |reason: &'static str| DecodeError { at: "invitation".into(), reason };
        let t = text.trim().to_ascii_lowercase();
        if t.starts_with(OLD_TEXT_PREFIX) {
            return Err(bad("an invitation of the first version: ask the owner for a new one"));
        }
        let rest = t.strip_prefix(TEXT_PREFIX).ok_or_else(|| bad("not an invitation (wrong start)"))?;
        let (b32, check) = rest.rsplit_once('.').ok_or_else(|| bad("the check is missing"))?;
        let body = unbase32(b32).ok_or_else(|| bad("not base32"))?;
        if check4(&body) != check {
            return Err(bad("the check does not match: a character was mistyped or lost"));
        }
        Invitation::decode(&body)
    }
}

fn check4(body: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    let h = Sha256::digest([&b"ct-join-2 check"[..], body].concat());
    base32(&h[..3]).chars().take(4).collect()
}

const B32: &[u8; 32] = b"abcdefghijklmnopqrstuvwxyz234567";

fn base32(b: &[u8]) -> String {
    let mut out = String::new();
    let (mut acc, mut bits) = (0u32, 0u32);
    for &x in b {
        acc = (acc << 8) | x as u32;
        bits += 8;
        while bits >= 5 {
            out.push(B32[((acc >> (bits - 5)) & 31) as usize] as char);
            bits -= 5;
        }
    }
    if bits > 0 {
        out.push(B32[((acc << (5 - bits)) & 31) as usize] as char);
    }
    out
}

fn unbase32(s: &str) -> Option<Vec<u8>> {
    let (mut acc, mut bits) = (0u32, 0u32);
    let mut out = Vec::new();
    for c in s.bytes() {
        let v = B32.iter().position(|&x| x == c.to_ascii_lowercase())? as u32;
        acc = (acc << 5) | v;
        bits += 5;
        if bits >= 8 {
            out.push((acc >> (bits - 8)) as u8);
            bits -= 8;
        }
    }
    // Leftover bits must be zero: one text per value.
    if bits > 0 && (acc & ((1 << bits) - 1)) != 0 {
        return None;
    }
    Some(out)
}

#[cfg(test)]
mod tests;
