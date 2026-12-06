//! The session state machine against the native responder of `ct_common::ctwrap::e2e`.
//!
//! The accept side here is the production responder code driven step by step, with the
//! authorization `expose` performs ([`authorize_handshake_peer`]). What the tests pin is the
//! behaviour of the browser side: which bytes it sends when, what it refuses before sending
//! anything, and that no stream opens before the session is confirmed and ready.

use ct_common::channel::{ChannelGrant, ChannelId, Direction, Rights};
use ct_common::ctwrap::channel_id::{PolicyFlags, WrapChannelDescriptor};
use ct_common::ctwrap::e2e::{
    refusal_frame, Established, PqRefusal, Responder, CONFIRMATION_LEN, PREAMBLE, SUITE_ID_E2E1,
};
use ct_common::ctwrap::grant::{authorize_handshake_peer, ChannelGrantV2, SignedChannelGrantV2};
use ct_common::ctwrap::hybrid_sig::HybridSigningKey;
use ct_common::ctwrap::mlkem::MlKemKeypair;
use ct_common::noise::{frame, take_frame};
use ed25519_dalek::{Signature, Verifier};
use rand::SeedableRng;
use rand_chacha::ChaCha20Rng;

use super::identity::Identity;
use super::mux::{Frame, MuxEvent};
use super::session::{Admission, Session, SessionConfig, SessionError};

const NOW: u64 = 1_800_000_000;

/// A ct-wrap channel as `expose` would create it, and one member.
struct World {
    operator: HybridSigningKey,
    descriptor: WrapChannelDescriptor,
    channel: ChannelId,
    expose_noise_private: [u8; 32],
    expose_mlkem: MlKemKeypair,
    expose_holder: ed25519_dalek::SigningKey,
    member: Identity,
    rng: ChaCha20Rng,
}

fn world() -> World {
    let mut rng = ChaCha20Rng::from_seed([9; 32]);
    let operator = HybridSigningKey::generate(&mut rng);
    let expose = Identity::generate(&mut rng);
    let descriptor = WrapChannelDescriptor {
        operator: operator.public().clone(),
        suite: SUITE_ID_E2E1,
        policy: PolicyFlags::legacy_forward(false),
        holder: expose.holder_public(),
        noise: *expose.noise_public(),
        mlkem: expose.mlkem_public().clone(),
        edge_ca_hash: [3; 32],
        salt: [4; 32],
    };
    let channel = descriptor.channel_id();
    World {
        operator,
        channel,
        expose_noise_private: *expose.noise_private(),
        expose_mlkem: expose.mlkem_copy(),
        expose_holder: expose.holder().clone(),
        descriptor,
        member: Identity::generate(&mut rng),
        rng,
    }
}

impl World {
    fn grant_for(&mut self, id_holder: [u8; 32], noise: [u8; 32], mlkem: &MlKemKeypair, direction: Direction, expires_at: u64) -> Vec<u8> {
        let claims = ChannelGrantV2 {
            base: ChannelGrant {
                channel: self.channel,
                holder: id_holder,
                direction,
                rights: Rights::ReadWrite,
                delegable: false,
                expires_at,
            },
            noise_pubkey: noise,
            holder_mlkem: mlkem.public().clone(),
        };
        SignedChannelGrantV2::sign(claims, &self.operator, &mut self.rng).unwrap().encode()
    }

    fn member_grant(&mut self, expires_at: u64) -> Vec<u8> {
        let (h, n, k) = (self.member.holder_public(), *self.member.noise_public(), self.member.mlkem_copy());
        self.grant_for(h, n, &k, Direction::Initiate, expires_at)
    }

    fn accept_grant(&mut self) -> Vec<u8> {
        let h = self.expose_holder.verifying_key().to_bytes();
        let (n, k) = (self.descriptor.noise, MlKemKeypair::from_expanded(self.expose_mlkem.expanded_secret()).unwrap());
        self.grant_for(h, n, &k, Direction::Accept, NOW + 86_400 * 365)
    }

    fn config(&mut self) -> SessionConfig {
        let grant = self.member_grant(NOW + 3600);
        SessionConfig::new(self.channel, self.descriptor.encode(), grant, NOW)
    }
}

fn frames_of(mut bytes: &[u8]) -> Vec<Vec<u8>> {
    let mut out = Vec::new();
    while let Some((body, used)) = take_frame(bytes) {
        out.push(body.to_vec());
        bytes = &bytes[used..];
    }
    assert!(bytes.is_empty(), "trailing bytes that are not a frame");
    out
}

/// The accept side: answer message 1 the way `expose` does. Returns message 2 and the
/// pending responder.
fn answer(w: &mut World, message1: &[u8], answer: &[u8]) -> (Vec<u8>, ct_common::ctwrap::e2e::PendingResponder) {
    let (responder, offer) =
        Responder::read_message1(&w.channel, &w.expose_noise_private, &w.expose_mlkem, message1, &mut w.rng).unwrap();
    let grant = authorize_handshake_peer(&w.descriptor, &offer, responder.peer_static(), NOW)
        .expect("the member's grant authorizes its Noise key");
    responder.write_message2(&grant.grant.holder_mlkem, answer, &mut w.rng).unwrap()
}

/// Drive a session to the established state; returns it with the accept side's session.
fn establish(w: &mut World, config: SessionConfig) -> (Session, Established) {
    let mut s = Session::start(&w.member, config, &mut ChaCha20Rng::from_seed([1; 32]), 0).unwrap();
    let first = frames_of(&s.take_outgoing());
    assert_eq!(first.len(), 2, "preamble and message 1, nothing else");
    assert_eq!(first[0], PREAMBLE);
    let accept_grant = w.accept_grant();
    let (msg2, pending) = answer(w, &first[1], &accept_grant);
    assert!(!s.is_established());
    s.on_bytes(&frame(&msg2), 10).unwrap();
    assert!(s.is_established());
    let after = frames_of(&s.take_outgoing());
    assert_eq!(after[0].len(), CONFIRMATION_LEN, "the confirmation is the first frame after message 2");
    let mut accept = pending.confirm(&after[0]).expect("the confirmation verifies");
    assert_eq!(Some(accept.handshake_hash), s.handshake_hash(), "both ends hold the same handshake hash");
    // The forward HELLO follows as the first application record.
    let mut pt = vec![0u8; 65535];
    let n = accept.transport.read_message(&after[1], &mut pt).unwrap();
    assert_eq!(
        Frame::parse(&pt[..n]).unwrap().unwrap().0,
        Frame::Data { id: 0, payload: vec![1, b'C', b'F', b'C', 2, 0, 4, 0, 0] }
    );
    (s, accept)
}

fn seal(accept: &mut Established, plain: &[u8]) -> Vec<u8> {
    let mut ct = vec![0u8; plain.len() + 16];
    let n = accept.transport.write_message(plain, &mut ct).unwrap();
    frame(&ct[..n])
}

fn open_all(accept: &mut Established, wire: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut pt = vec![0u8; 65535];
    for record in frames_of(wire) {
        let n = accept.transport.read_message(&record, &mut pt).unwrap();
        out.extend_from_slice(&pt[..n]);
    }
    out
}

fn hello(window: u32) -> Vec<u8> {
    let mut p = vec![1, b'C', b'F', b'C', 2];
    p.extend_from_slice(&window.to_be_bytes());
    Frame::Data { id: 0, payload: p }.encode()
}

#[test]
fn a_session_carries_a_forward_stream_end_to_end() {
    let mut w = world();
    let config = w.config();
    let (mut s, mut accept) = establish(&mut w, config);

    // No stream before the accept side's HELLO.
    assert!(s.mux().unwrap().open("web").is_err());
    s.on_bytes(&seal(&mut accept, &hello(262_144)), 20).unwrap();
    let id = s.mux().unwrap().open("web").unwrap();
    s.mux().unwrap().write(id, b"GET / HTTP/1.1\r\nHost: app\r\n\r\n").unwrap();
    let plain = open_all(&mut accept, &s.take_outgoing());
    let mut rest = &plain[..];
    let mut seen = Vec::new();
    while let Some((f, n)) = Frame::parse(rest).unwrap() {
        seen.push(f);
        rest = &rest[n..];
    }
    assert_eq!(
        seen,
        vec![
            Frame::Data { id: 0, payload: vec![3, 0, 0, 0, 1] },
            Frame::Open { id: 1, target: "web".into() },
            Frame::Data { id: 1, payload: b"GET / HTTP/1.1\r\nHost: app\r\n\r\n".to_vec() },
        ]
    );

    // The answer, split across two socket reads in the middle of a record.
    let mut wire = seal(&mut accept, &Frame::Data { id, payload: b"HTTP/1.1 200 OK\r\n\r\nhi".to_vec() }.encode());
    wire.extend(seal(&mut accept, &Frame::Close { id, reason: None }.encode()));
    let cut = wire.len() / 2;
    s.on_bytes(&wire[..cut], 30).unwrap();
    s.on_bytes(&wire[cut..], 31).unwrap();
    assert_eq!(
        s.mux().unwrap().take_events(),
        vec![MuxEvent::Data { id, payload: b"HTTP/1.1 200 OK\r\n\r\nhi".to_vec() }, MuxEvent::End { id }]
    );
}

#[test]
fn large_writes_are_cut_into_records_the_native_pump_accepts() {
    let mut w = world();
    let config = w.config();
    let (mut s, mut accept) = establish(&mut w, config);
    s.on_bytes(&seal(&mut accept, &hello(0)), 20).unwrap();
    let id = s.mux().unwrap().open("web").unwrap();
    let body: Vec<u8> = (0..200_000u32).map(|i| (i % 251) as u8).collect();
    s.mux().unwrap().write(id, &body).unwrap();
    let wire = s.take_outgoing();
    for record in frames_of(&wire) {
        assert!(record.len() <= 16 * 1024 + 16, "a record carries at most 16 KiB of plaintext");
    }
    let plain = open_all(&mut accept, &wire);
    let mut rest = &plain[..];
    let mut got = Vec::new();
    while let Some((f, n)) = Frame::parse(rest).unwrap() {
        if let Frame::Data { id: 1, payload } = f {
            got.extend(payload);
        }
        rest = &rest[n..];
    }
    assert_eq!(got, body);
}

#[test]
fn a_descriptor_that_does_not_hash_to_the_expected_channel_is_refused_before_any_byte() {
    let mut w = world();
    let mut config = w.config();
    // The portal swapped the accept side's keys: another descriptor, same claimed channel.
    let mut forged = w.descriptor.clone();
    forged.noise = [0x42; 32];
    config.descriptor = forged.encode();
    let err = Session::start(&w.member, config, &mut ChaCha20Rng::from_seed([1; 32]), 0).err().unwrap();
    assert_eq!(err.code(), "channel_id_mismatch", "{err}");

    // A descriptor with the post-quantum requirement cleared is too weak, whatever its id.
    let mut weak = w.descriptor.clone();
    weak.policy = PolicyFlags::from_bits(PolicyFlags::REVOCATION_REQUIRED | PolicyFlags::EDGE_CA_PIN_REQUIRED);
    let mut config = w.config();
    config.channel = weak.channel_id();
    config.descriptor = weak.encode();
    let err = Session::start(&w.member, config, &mut ChaCha20Rng::from_seed([1; 32]), 0).err().unwrap();
    assert_eq!(err.code(), "descriptor_invalid", "{err}");
}

#[test]
fn only_a_short_lived_grant_for_exactly_these_keys_starts_a_session() {
    let mut w = world();
    let start = |w: &World, config: SessionConfig| {
        Session::start(&w.member, config, &mut ChaCha20Rng::from_seed([1; 32]), 0).err().map(|e| e.code())
    };

    // Valid for a year: a native member's grant, not a browser's.
    let mut config = w.config();
    config.grant = w.member_grant(NOW + 86_400 * 365);
    assert_eq!(start(&w, config), Some("grant_too_long_lived"));

    // Expired.
    let mut config = w.config();
    config.grant = w.member_grant(NOW - 1);
    assert_eq!(start(&w, config), Some("grant_expired"));

    // Another member's grant (its keys are not this identity's).
    let other = Identity::generate(&mut ChaCha20Rng::from_seed([77; 32]));
    let mut config = w.config();
    config.grant = w.grant_for(other.holder_public(), *other.noise_public(), &other.mlkem_copy(), Direction::Initiate, NOW + 60);
    assert_eq!(start(&w, config), Some("grant_invalid"));

    // The right holder and Noise key, but another ML-KEM key.
    let mut config = w.config();
    let (h, n) = (w.member.holder_public(), *w.member.noise_public());
    config.grant = w.grant_for(h, n, &other.mlkem_copy(), Direction::Initiate, NOW + 60);
    assert_eq!(start(&w, config), Some("grant_invalid"));

    // An accept-only grant does not initiate.
    let mut config = w.config();
    let k = w.member.mlkem_copy();
    config.grant = w.grant_for(h, n, &k, Direction::Accept, NOW + 60);
    assert_eq!(start(&w, config), Some("grant_not_initiate"));

    // A grant signed by someone else than the channel's operator.
    let mut config = w.config();
    let rogue = HybridSigningKey::generate(&mut ChaCha20Rng::from_seed([66; 32]));
    let claims = SignedChannelGrantV2::decode(&config.grant).unwrap().grant;
    config.grant = SignedChannelGrantV2::sign(claims, &rogue, &mut ChaCha20Rng::from_seed([5; 32])).unwrap().encode();
    assert_eq!(start(&w, config), Some("grant_invalid"));

    // A classical v1 grant is not a grant of a ct-wrap channel.
    let mut config = w.config();
    config.grant = vec![0u8; 139];
    assert_eq!(start(&w, config), Some("grant_invalid"));

    let config = w.config();
    assert_eq!(start(&w, config), None, "the control: the profile grant starts");
}

#[test]
fn the_accept_side_must_present_a_valid_grant_of_its_own() {
    let mut w = world();
    let config = w.config();
    let mut s = Session::start(&w.member, config, &mut ChaCha20Rng::from_seed([1; 32]), 0).unwrap();
    let first = frames_of(&s.take_outgoing());
    // No grant in message 2.
    let (msg2, _pending) = answer(&mut w, &first[1], b"");
    let err = s.on_bytes(&frame(&msg2), 10).unwrap_err();
    assert_eq!(err.code(), "peer_grant_missing");
    assert!(s.take_outgoing().is_empty(), "no confirmation: the accept side never gets a session");
    assert!(s.mux().is_none());

    // The member's own grant replayed as the accept side's.
    let config = w.config();
    let replay = config.grant.clone();
    let mut s = Session::start(&w.member, config, &mut ChaCha20Rng::from_seed([1; 32]), 0).unwrap();
    let first = frames_of(&s.take_outgoing());
    let (msg2, _pending) = answer(&mut w, &first[1], &replay);
    assert_eq!(s.on_bytes(&frame(&msg2), 10).unwrap_err().code(), "peer_grant_invalid");

    // With the requirement switched off an empty answer is accepted.
    let mut config = w.config();
    config.require_peer_grant = false;
    let mut s = Session::start(&w.member, config, &mut ChaCha20Rng::from_seed([1; 32]), 0).unwrap();
    let first = frames_of(&s.take_outgoing());
    let (msg2, _pending) = answer(&mut w, &first[1], b"");
    s.on_bytes(&frame(&msg2), 10).unwrap();
    assert!(s.is_established());
}

#[test]
fn refusal_tampering_and_a_classical_peer_end_the_handshake() {
    let mut w = world();
    // pq_refused is reported with its reason.
    let config = w.config();
    let mut s = Session::start(&w.member, config, &mut ChaCha20Rng::from_seed([1; 32]), 0).unwrap();
    s.take_outgoing();
    let err = s.on_bytes(&frame(&refusal_frame(PqRefusal::Busy)), 5).unwrap_err();
    assert_eq!(err.code(), "pq_refused");
    assert!(matches!(err, SessionError::PqRefused(Some(PqRefusal::Busy))));
    assert_eq!(s.on_bytes(b"x", 6).unwrap_err().code(), "closed", "an ended session stays ended");

    // One flipped bit in message 2: no session, no confirmation.
    let config = w.config();
    let mut s = Session::start(&w.member, config, &mut ChaCha20Rng::from_seed([1; 32]), 0).unwrap();
    let first = frames_of(&s.take_outgoing());
    let accept_grant = w.accept_grant();
    let (mut msg2, _pending) = answer(&mut w, &first[1], &accept_grant);
    msg2[100] ^= 1;
    assert_eq!(s.on_bytes(&frame(&msg2), 10).unwrap_err().code(), "handshake_failed");
    assert!(s.take_outgoing().is_empty());

    // A classical accept side cannot parse the preamble and closes.
    let config = w.config();
    let mut s = Session::start(&w.member, config, &mut ChaCha20Rng::from_seed([1; 32]), 0).unwrap();
    s.take_outgoing();
    assert_eq!(s.on_close().code(), "handshake_failed");
}

#[test]
fn a_tampered_transport_record_ends_the_session() {
    let mut w = world();
    let config = w.config();
    let (mut s, mut accept) = establish(&mut w, config);
    let mut wire = seal(&mut accept, &hello(0));
    let last = wire.len() - 1;
    wire[last] ^= 1;
    assert_eq!(s.on_bytes(&wire, 20).unwrap_err().code(), "decrypt_failed");
    assert!(s.mux().is_none());
}

#[test]
fn the_session_ends_when_the_grant_expires() {
    let mut w = world();
    let mut config = w.config();
    config.grant = w.member_grant(NOW + 60);
    let (mut s, mut accept) = establish(&mut w, config);
    s.on_bytes(&seal(&mut accept, &hello(0)), 20).unwrap();
    assert_eq!(s.grant_expires_at(), NOW + 60);
    s.on_tick(59_000).unwrap();
    assert_eq!(s.on_tick(60_000).unwrap_err().code(), "grant_expired");
    assert!(s.mux().is_none(), "no stream outlives the grant");
}

#[test]
fn the_rekey_policy_asks_for_a_new_session() {
    let mut w = world();
    let mut config = w.config();
    config.rekey = ct_common::ctwrap::e2e::RekeyPolicy { max_bytes: 1000, max_age: std::time::Duration::from_secs(600) };
    let (mut s, mut accept) = establish(&mut w, config);
    assert!(!s.must_rebuild(100));
    assert!(s.must_rebuild(10 + 600_000), "after the maximum age");
    s.on_bytes(&seal(&mut accept, &hello(0)), 20).unwrap();
    let id = s.mux().unwrap().open("web").unwrap();
    s.mux().unwrap().write(id, &[0u8; 2000]).unwrap();
    s.take_outgoing();
    assert!(s.must_rebuild(100), "after the maximum number of bytes");
}

#[test]
fn edge_admission_joins_first_and_handshakes_after_the_pairing_line() {
    let mut w = world();
    let mut config = w.config();
    config.admission = Admission::Edge { endpoint: "relay-only".into() };
    let grant = config.grant.clone();
    let mut s = Session::start(&w.member, config, &mut ChaCha20Rng::from_seed([1; 32]), 0).unwrap();

    // 1. The join request: the grant, then the endpoint. Nothing of the handshake yet.
    let join = frames_of(&s.take_outgoing());
    assert_eq!(join.len(), 1);
    assert_eq!(&join[0][..grant.len()], &grant[..]);
    assert_eq!(&join[0][grant.len()..], b"relay-only");

    // 2. The edge's challenge is signed with the holder key, raw.
    let challenge = [0xC7u8; 32];
    s.on_bytes(&challenge[..10], 1).unwrap();
    assert!(s.take_outgoing().is_empty(), "an incomplete challenge is not answered");
    s.on_bytes(&challenge[10..], 2).unwrap();
    let signature = s.take_outgoing();
    assert_eq!(signature.len(), 64);
    let holder = ed25519_dalek::VerifyingKey::from_bytes(&w.member.holder_public()).unwrap();
    holder.verify(&challenge, &Signature::from_slice(&signature).unwrap()).expect("possession proof");

    // 3. Parked until the pairing line; then the handshake starts.
    assert!(s.take_outgoing().is_empty());
    s.on_bytes(b"OK peer=", 3).unwrap();
    assert!(s.take_outgoing().is_empty());
    s.on_bytes(b"relay\n", 4).unwrap();
    let first = frames_of(&s.take_outgoing());
    assert_eq!(first[0], PREAMBLE);
    let accept_grant = w.accept_grant();
    let (msg2, pending) = answer(&mut w, &first[1], &accept_grant);
    s.on_bytes(&frame(&msg2), 5).unwrap();
    let after = frames_of(&s.take_outgoing());
    pending.confirm(&after[0]).unwrap();
}

#[test]
fn an_edge_refusal_is_reported_with_its_reason() {
    let mut w = world();
    let mut config = w.config();
    config.admission = Admission::Edge { endpoint: "relay-only".into() };
    let mut s = Session::start(&w.member, config, &mut ChaCha20Rng::from_seed([1; 32]), 0).unwrap();
    s.take_outgoing();
    s.on_bytes(b"NO\x0dgrant-revoked", 1).unwrap();
    match s.on_close() {
        SessionError::EdgeRefused(reason) => assert_eq!(reason, "grant-revoked"),
        other => panic!("unexpected {other:?}"),
    }
    // Garbage instead of the pairing line is a protocol error.
    let mut config = w.config();
    config.admission = Admission::Edge { endpoint: "relay-only".into() };
    let mut s = Session::start(&w.member, config, &mut ChaCha20Rng::from_seed([1; 32]), 0).unwrap();
    s.take_outgoing();
    s.on_bytes(&[0u8; 32], 1).unwrap();
    s.take_outgoing();
    assert_eq!(s.on_bytes(b"HELLO\n", 2).unwrap_err().code(), "protocol_error");
}

#[test]
fn two_sessions_never_send_the_same_message_1() {
    let mut w = world();
    let (c1, c2) = (w.config(), w.config());
    let mut a = Session::start(&w.member, c1, &mut rand::rngs::OsRng, 0).unwrap();
    let mut b = Session::start(&w.member, c2, &mut rand::rngs::OsRng, 0).unwrap();
    assert_ne!(a.take_outgoing(), b.take_outgoing());
}

#[test]
fn an_accept_side_that_never_sends_its_hello_ends_the_session() {
    let mut w = world();
    let config = w.config();
    let (mut s, _accept) = establish(&mut w, config);
    s.on_tick(9_000).unwrap();
    assert_eq!(s.on_tick(10_010 + 10).unwrap_err().code(), "forward_error");
}

/// The pending initiator borrows the ML-KEM key copy it is stored with (#1186). JavaScript
/// owns the session through wasm-bindgen, which moves it between allocations; the borrow
/// must survive that, and an abandoned handshake must drop cleanly in either phase.
#[test]
fn a_pending_handshake_survives_moves_and_drops_cleanly() {
    let mut w = world();
    let config = w.config();
    let s = Session::start(&w.member, config, &mut ChaCha20Rng::from_seed([1; 32]), 0).unwrap();
    // Move the session while message 2 is outstanding: into a box, a vector, and out again.
    let boxed = Box::new(s);
    let mut moved = vec![*boxed];
    moved.reserve(64);
    let mut s = moved.pop().unwrap();
    let first = frames_of(&s.take_outgoing());
    let accept_grant = w.accept_grant();
    let (msg2, pending) = answer(&mut w, &first[1], &accept_grant);
    s.on_bytes(&frame(&msg2), 10).unwrap();
    assert!(s.is_established(), "the moved pending handshake finishes");
    let after = frames_of(&s.take_outgoing());
    pending.confirm(&after[0]).expect("the confirmation verifies");

    // Abandoned while waiting for message 2.
    let config = w.config();
    drop(Session::start(&w.member, config, &mut ChaCha20Rng::from_seed([2; 32]), 0).unwrap());
    // Abandoned while parked behind the edge admission.
    let mut config = w.config();
    config.admission = Admission::Edge { endpoint: "relay-only".into() };
    let s = Session::start(&w.member, config, &mut ChaCha20Rng::from_seed([3; 32]), 0).unwrap();
    drop(Box::new(s));
}
