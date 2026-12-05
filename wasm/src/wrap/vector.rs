//! Known-answer run of `ct-e2e/1` with fixed randomness.
//!
//! [`run`] plays both ends of the handshake inside this build and returns every byte that
//! would travel. With the inputs of the first interoperability vector
//! (`crates/common/tests/fixtures/ct_e2e1_vectors.txt` in CADS-Tunnel, recorded natively) the
//! result must be the pinned transcript; [`self_test`] checks exactly that. The browser
//! shell runs it before it opens a channel: a wasm build that computes anything else than
//! the native code does not get to handle a key.
//!
//! The function returns transcripts, never a session object, and takes its randomness as an
//! argument; it cannot be used to run a real session with fixed randomness.

use ct_common::channel::ChannelId;
use ct_common::ctwrap::e2e::{E2eError, Initiator, Responder};
use ct_common::ctwrap::mlkem::MlKemKeypair;
use rand::SeedableRng;
use rand_chacha::ChaCha20Rng;
use sha2::{Digest, Sha256};

/// Inputs of one run.
pub struct VectorInput<'a> {
    /// The channel id.
    pub channel: [u8; 32],
    /// Seed of the initiator's ChaCha20 stream.
    pub initiator_rng_seed: [u8; 32],
    /// Seed of the responder's ChaCha20 stream.
    pub responder_rng_seed: [u8; 32],
    /// The initiator's X25519 private key.
    pub initiator_noise_private: [u8; 32],
    /// Seed of the initiator's static ML-KEM key.
    pub initiator_mlkem_seed: [u8; 64],
    /// The responder's X25519 private key.
    pub responder_noise_private: [u8; 32],
    /// Seed of the responder's static ML-KEM key.
    pub responder_mlkem_seed: [u8; 64],
    /// Payload of message 1.
    pub payload1: &'a [u8],
    /// Payload of message 2.
    pub payload2: &'a [u8],
}

/// Every byte of one run.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VectorOutput {
    /// Message 1.
    pub msg1: Vec<u8>,
    /// Message 2.
    pub msg2: Vec<u8>,
    /// The initiator's confirmation record.
    pub confirmation: Vec<u8>,
    /// The handshake hash, equal on both ends.
    pub handshake_hash: [u8; 32],
    /// The initiator's next transport record, plaintext `vector i2r`.
    pub transport_i2r: Vec<u8>,
    /// The responder's first transport record, plaintext `vector r2i`.
    pub transport_r2i: Vec<u8>,
    /// `SHA-256(msg1 ‖ msg2 ‖ confirmation ‖ handshake_hash)`.
    pub transcript_sha256: [u8; 32],
}

/// Run both ends with fixed randomness.
pub fn run(input: &VectorInput<'_>) -> Result<VectorOutput, E2eError> {
    let channel = ChannelId(input.channel);
    let i_kem = MlKemKeypair::from_seed(&input.initiator_mlkem_seed);
    let r_kem = MlKemKeypair::from_seed(&input.responder_mlkem_seed);
    let r_noise_public =
        x25519_dalek::PublicKey::from(&x25519_dalek::StaticSecret::from(input.responder_noise_private)).to_bytes();
    let mut i_rng = ChaCha20Rng::from_seed(input.initiator_rng_seed);
    let mut r_rng = ChaCha20Rng::from_seed(input.responder_rng_seed);

    let (initiator, msg1) = Initiator::start(
        &channel,
        &input.initiator_noise_private,
        &i_kem,
        &r_noise_public,
        r_kem.public(),
        input.payload1,
        &mut i_rng,
    )?;
    let (responder, _offer) =
        Responder::read_message1(&channel, &input.responder_noise_private, &r_kem, &msg1, &mut r_rng)?;
    let (msg2, pending) = responder.write_message2(i_kem.public(), input.payload2, &mut r_rng)?;
    let (mut i_session, confirmation) = initiator.finish(&msg2)?;
    let mut r_session = pending.confirm(&confirmation)?;
    if i_session.handshake_hash != r_session.handshake_hash {
        return Err(E2eError::Format("the two ends disagree on the handshake hash"));
    }

    let mut ct = vec![0u8; 64];
    let n = i_session.transport.write_message(b"vector i2r", &mut ct)?;
    let transport_i2r = ct[..n].to_vec();
    let n = r_session.transport.write_message(b"vector r2i", &mut ct)?;
    let transport_r2i = ct[..n].to_vec();
    // Each end must open what the other sealed.
    let mut pt = vec![0u8; 64];
    let n = r_session.transport.read_message(&transport_i2r, &mut pt)?;
    if &pt[..n] != b"vector i2r" {
        return Err(E2eError::Format("the responder read something else than was sent"));
    }
    let n = i_session.transport.read_message(&transport_r2i, &mut pt)?;
    if &pt[..n] != b"vector r2i" {
        return Err(E2eError::Format("the initiator read something else than was sent"));
    }

    let mut t = Sha256::new();
    t.update(&msg1);
    t.update(&msg2);
    t.update(&confirmation);
    t.update(i_session.handshake_hash);
    Ok(VectorOutput {
        msg1,
        msg2,
        confirmation,
        handshake_hash: i_session.handshake_hash,
        transport_i2r,
        transport_r2i,
        transcript_sha256: t.finalize().into(),
    })
}

/// `v1.out.transcript_sha256` of the pinned vectors.
pub const V1_TRANSCRIPT_SHA256: [u8; 32] = [
    0x87, 0xc0, 0xec, 0xe6, 0x66, 0x51, 0xc0, 0x90, 0x99, 0x1e, 0x8f, 0x75, 0x8e, 0x12, 0x53, 0x47, 0xa9, 0x97, 0x7d,
    0x50, 0x1b, 0x3b, 0xb9, 0xde, 0xec, 0xe4, 0xb3, 0xb4, 0x93, 0x26, 0xea, 0xab,
];
/// `v1.out.handshake_hash` of the pinned vectors.
pub const V1_HANDSHAKE_HASH: [u8; 32] = [
    0x09, 0xbb, 0xb0, 0xdd, 0x83, 0x7a, 0x9f, 0x3c, 0x02, 0xab, 0x15, 0x50, 0x2c, 0x71, 0x20, 0x90, 0x59, 0xb7, 0xcf,
    0xbd, 0x8e, 0x25, 0xb9, 0xef, 0x5b, 0x04, 0xcd, 0x48, 0xd2, 0x72, 0x99, 0x98,
];
/// `v1.out.transport_i2r` of the pinned vectors.
pub const V1_TRANSPORT_I2R: [u8; 26] = [
    0x62, 0x1b, 0x40, 0x94, 0xc1, 0x3c, 0x86, 0x8f, 0x41, 0xdb, 0x82, 0xdd, 0x8d, 0x8c, 0xe0, 0xb5, 0xab, 0x00, 0x43,
    0x8d, 0xb8, 0xed, 0x8c, 0x4f, 0x83, 0xa4,
];

/// The inputs of vector 1.
pub fn v1_input() -> VectorInput<'static> {
    VectorInput {
        channel: [0x77; 32],
        initiator_rng_seed: [0xA1; 32],
        responder_rng_seed: [0xB1; 32],
        initiator_noise_private: [0x11; 32],
        initiator_mlkem_seed: [0x66; 64],
        responder_noise_private: [0x22; 32],
        responder_mlkem_seed: [0x55; 64],
        payload1: b"",
        payload2: b"",
    }
}

/// Run vector 1 and compare with the pinned native transcript. `Err` names what differs.
pub fn self_test() -> Result<(), &'static str> {
    let out = run(&v1_input()).map_err(|_| "the known-answer handshake failed")?;
    if out.handshake_hash != V1_HANDSHAKE_HASH {
        return Err("the handshake hash differs from the pinned vector");
    }
    if out.transcript_sha256 != V1_TRANSCRIPT_SHA256 {
        return Err("the transcript differs from the pinned vector");
    }
    if out.transport_i2r != V1_TRANSPORT_I2R {
        return Err("the first transport record differs from the pinned vector");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_self_test_matches_the_pinned_native_vector() {
        assert_eq!(self_test(), Ok(()));
    }

    #[test]
    fn a_different_seed_is_a_different_transcript() {
        let mut input = v1_input();
        input.initiator_rng_seed = [0xA2; 32];
        let out = run(&input).unwrap();
        assert_ne!(out.transcript_sha256, V1_TRANSCRIPT_SHA256);
        assert_eq!(out.msg1.len(), 2368);
        assert_eq!(out.msg2.len(), 2224);
        assert_eq!(out.confirmation.len(), 32);
    }
}
