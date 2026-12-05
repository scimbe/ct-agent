//! The key material of a browser member of a ct-wrap channel.
//!
//! Three static keys, the ones a grant v2 names: the holder key (Ed25519), the Noise key
//! (X25519) and the ML-KEM-768 key. They live in the wasm memory of the worker. For storage
//! the worker gets them as 128 raw bytes ([`Identity::secret_bytes`]) and encrypts them with a
//! WebCrypto key that cannot be exported; this module never formats a private key as text.

use ct_common::ctwrap::mlkem::{MlKemKeypair, MlKemPublicKey, MLKEM768_SEED_LEN};
use ed25519_dalek::SigningKey;
use rand::{CryptoRng, RngCore};
use zeroize::Zeroizing;

/// Length of [`Identity::secret_bytes`]: holder seed (32), Noise private key (32), ML-KEM
/// seed (64).
pub const IDENTITY_SECRET_LEN: usize = 32 + 32 + MLKEM768_SEED_LEN;

/// The three static keys of a member.
pub struct Identity {
    holder: SigningKey,
    noise_private: Zeroizing<[u8; 32]>,
    noise_public: [u8; 32],
    mlkem_seed: Zeroizing<[u8; MLKEM768_SEED_LEN]>,
    mlkem: MlKemKeypair,
}

impl Identity {
    /// Fresh keys from `rng`.
    pub fn generate<R: RngCore + CryptoRng>(rng: &mut R) -> Self {
        let mut secret = Zeroizing::new([0u8; IDENTITY_SECRET_LEN]);
        rng.fill_bytes(&mut *secret);
        Self::from_secret_bytes(&secret)
    }

    /// Rebuild the keys from [`Identity::secret_bytes`].
    pub fn from_secret_bytes(secret: &[u8; IDENTITY_SECRET_LEN]) -> Self {
        let holder_seed: Zeroizing<[u8; 32]> = Zeroizing::new(secret[..32].try_into().expect("32 bytes"));
        let noise_private: Zeroizing<[u8; 32]> = Zeroizing::new(secret[32..64].try_into().expect("32 bytes"));
        let mlkem_seed: Zeroizing<[u8; MLKEM768_SEED_LEN]> = Zeroizing::new(secret[64..].try_into().expect("64 bytes"));
        let noise_public =
            x25519_dalek::PublicKey::from(&x25519_dalek::StaticSecret::from(*noise_private)).to_bytes();
        Self {
            holder: SigningKey::from_bytes(&holder_seed),
            noise_private,
            noise_public,
            mlkem: MlKemKeypair::from_seed(&mlkem_seed),
            mlkem_seed,
        }
    }

    /// The secret as raw bytes, for encrypted storage only.
    pub fn secret_bytes(&self) -> Zeroizing<[u8; IDENTITY_SECRET_LEN]> {
        let mut out = Zeroizing::new([0u8; IDENTITY_SECRET_LEN]);
        out[..32].copy_from_slice(&self.holder.to_bytes());
        out[32..64].copy_from_slice(&self.noise_private[..]);
        out[64..].copy_from_slice(&self.mlkem_seed[..]);
        out
    }

    /// The holder signing key.
    pub fn holder(&self) -> &SigningKey {
        &self.holder
    }

    /// The holder public key.
    pub fn holder_public(&self) -> [u8; 32] {
        self.holder.verifying_key().to_bytes()
    }

    /// The X25519 private key.
    pub fn noise_private(&self) -> &[u8; 32] {
        &self.noise_private
    }

    /// The X25519 public key.
    pub fn noise_public(&self) -> &[u8; 32] {
        &self.noise_public
    }

    /// The ML-KEM-768 key pair.
    pub fn mlkem(&self) -> &MlKemKeypair {
        &self.mlkem
    }

    /// The ML-KEM-768 public key.
    pub fn mlkem_public(&self) -> &MlKemPublicKey {
        self.mlkem.public()
    }

    /// A second, independent copy of the ML-KEM key pair (the handshake state borrows one for
    /// its lifetime).
    pub(crate) fn mlkem_copy(&self) -> MlKemKeypair {
        MlKemKeypair::from_seed(&self.mlkem_seed)
    }
}

impl std::fmt::Debug for Identity {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Identity {{ holder: {}.., secrets: .. }}", ct_common::hex::encode(&self.holder_public()[..8]))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rand::SeedableRng;

    #[test]
    fn secret_bytes_round_trip_to_the_same_public_keys() {
        let mut rng = rand_chacha::ChaCha20Rng::from_seed([7; 32]);
        let a = Identity::generate(&mut rng);
        let b = Identity::from_secret_bytes(&a.secret_bytes());
        assert_eq!(a.holder_public(), b.holder_public());
        assert_eq!(a.noise_public(), b.noise_public());
        assert_eq!(a.mlkem_public(), b.mlkem_public());
        assert_eq!(a.mlkem_copy().public(), a.mlkem_public());
        let c = Identity::generate(&mut rng);
        assert_ne!(a.holder_public(), c.holder_public());
        assert_ne!(a.noise_public(), c.noise_public());
        assert_ne!(a.mlkem_public(), c.mlkem_public());
    }

    #[test]
    fn debug_output_shows_no_secret() {
        let id = Identity::from_secret_bytes(&[0x42; IDENTITY_SECRET_LEN]);
        let text = format!("{id:?}");
        assert!(!text.contains("4242424242424242"), "{text}");
    }
}
