//! Where the node gets signed inputs from: a trait, so that the engine is tested against a
//! scripted source and the real one is only a transport.
//!
//! A source delivers bytes. It decides nothing: every byte goes through [`super::lease::Follower`],
//! and a failure of the source only makes the node wait (it never stops a running process).
//! The answers of the control plane about freshness (`fresh`, `lease_until`) are not in this
//! interface at all.

use std::fmt;

/// Why a fetch gave nothing. Never a reason to stop anything.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SourceError {
    /// The control plane could not be reached or answered with an error.
    Unreachable(String),
    /// The control plane refused this node (not admitted, removed, not found). To the node
    /// this is withholding, not a verdict: only a verified revision removes it.
    Refused(String),
    /// The control plane has no route for this yet.
    NoRoute,
}

impl fmt::Display for SourceError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            SourceError::Unreachable(w) => write!(f, "control plane not reachable: {w}"),
            SourceError::Refused(w) => write!(f, "control plane refused: {w}"),
            SourceError::NoRoute => f.write_str("the control plane has no such route"),
        }
    }
}

impl std::error::Error for SourceError {}

/// The revisions after the one the node holds.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ChainBatch {
    /// `CheckpointBundle::encode`, if the owner stated one the node does not hold.
    pub checkpoint: Option<Vec<u8>>,
    /// `Bundle::encode`, oldest first.
    pub bundles: Vec<Vec<u8>>,
    /// The newest freshness proof the provider holds, for the head of `bundles`. A node never
    /// takes the provider's word that a head is fresh, only this proof, checked.
    pub lease: Option<LeaseProof>,
    /// The source has more revisions after the last one given; ask again at once.
    pub more: bool,
}

/// A freshness proof with the delegation of its key.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LeaseProof {
    /// `SignedLease::encode`.
    pub lease: Vec<u8>,
    /// `SignedDelegation::encode` of the lease key.
    pub delegation: Vec<u8>,
    /// The issuer's renewal, if there is one.
    pub renewal: Option<Vec<u8>>,
}

/// One connection the node asks the control plane to list among the members of a channel
/// (ADR-0029: enrolment). The Noise attestation is made by the transport, which holds the key.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Enrolment {
    pub channel: [u8; 32],
    /// The encoded `SignedChannelGrant` of this node for the channel.
    pub grant: Vec<u8>,
}

/// The inputs of one topology, for one node.
#[allow(async_fn_in_trait)]
pub trait ChainSource {
    /// Revisions after `after` and the newest proof (`ChainMaterial` of the keeper's messages).
    async fn chain_after(&self, after: u64, epoch: u64) -> Result<ChainBatch, SourceError>;
    /// The sealed slice of `slot`, if one is newer than revision `after`.
    async fn slice(&self, slot: [u8; 32], after: u64) -> Result<Option<Vec<u8>>, SourceError>;
    /// List this node as a member of these channels (`POST …/enroll`), holder-signed. Repeating
    /// it with the same entries is harmless. The default does nothing: a test source has no such route.
    async fn enroll(&self, _entries: &[Enrolment]) -> Result<(), SourceError> {
        Ok(())
    }
    /// Take this node's entries back (`POST …/withdraw`). Best effort.
    async fn withdraw(&self) -> Result<(), SourceError> {
        Ok(())
    }
}
