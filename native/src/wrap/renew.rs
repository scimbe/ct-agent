//! What a session needs to renew its keys in-band, apart from the handshake and the move
//! themselves (`ct_common::ctwrap::e2e`, `ct_common::ctwrap::rekey`) and the frames that carry
//! the messages (`super::fwd_wire`): the member's keys in a form a session task can hold, the
//! measure of how much the current keys have been used, and when a renewal is due.
//!
//! The rules, for both sides:
//!
//! - Only the initiating side starts a renewal, and only with a peer that announced the
//!   capability. It starts at three quarters of a key bound ([`renew_due`]), so the move is
//!   done before the bound itself in all but pathological cases.
//! - A renewal has [`RENEWAL_TIMEOUT`] to get its answer and as long again to be completed.
//!   One that is refused or gets no answer changes nothing; after [`RENEWAL_ATTEMPTS`] in a
//!   row the session stops trying and, at its key bound, moves on the way every session did
//!   before in-band renewal existed: a successor session is built and this one drains
//!   within its drain limit.
//! - Key use (bytes and age, [`KeyUse`]) counts from the last completed renewal, on both
//!   sides, and so do the key bound and the accepting side's backstop at twice the bound.

use std::time::Duration;

use ct_common::ctwrap::e2e::RekeyPolicy;
use ct_common::ctwrap::mlkem::MlKemKeypair;
use ct_common::channel::ChannelId;
use tokio::time::Instant;
use zeroize::Zeroizing;

use super::fwd::{RenewalIn, RenewalPort};
use super::state::JoinState;

/// How long a renewal waits for the peer's answer, and how long for the peer's move to the
/// new keys once the answer is in.
pub(super) const RENEWAL_TIMEOUT: Duration = Duration::from_secs(20);
/// Failed renewals in a row after which a session no longer tries.
pub(super) const RENEWAL_ATTEMPTS: u32 = 3;
/// How often a session looks whether a renewal is due. Much shorter than a second: the byte
/// bound is reached by traffic, not by the clock.
pub(super) const RENEWAL_CHECK: Duration = Duration::from_millis(50);

/// The keys and the grant a member's session renews with: what the session's first
/// handshake was made with.
pub(super) struct MemberKeys {
    pub channel: ChannelId,
    pub noise_private: Zeroizing<[u8; 32]>,
    pub mlkem: MlKemKeypair,
    pub grant: Vec<u8>,
}

impl MemberKeys {
    /// A second holder of the member's keys, for the session tasks.
    pub(super) fn of(join: &JoinState, grant: &[u8]) -> Result<Self, String> {
        let mlkem = match join.mlkem.seed() {
            Some(seed) => MlKemKeypair::from_seed(seed),
            None => MlKemKeypair::from_expanded(join.mlkem.expanded_secret()).map_err(|e| format!("ML-KEM key: {e}"))?,
        };
        Ok(Self { channel: join.channel, noise_private: join.noise_private.clone(), mlkem, grant: grant.to_vec() })
    }
}

/// How much the keys in use have carried, and since when.
pub(super) struct KeyUse {
    since: Instant,
    base: u64,
}

impl KeyUse {
    /// Keys that are new now, on a session that has carried `total` bytes so far.
    pub(super) fn begin(total: u64) -> Self {
        Self { since: Instant::now(), base: total }
    }

    /// Bytes under the current keys, of `total` carried by the session.
    pub(super) fn bytes(&self, total: u64) -> u64 {
        total.saturating_sub(self.base)
    }

    /// Age of the current keys.
    pub(super) fn age(&self) -> Duration {
        self.since.elapsed()
    }
}

/// Whether the keys should be renewed in-band now: at three quarters of a bound, whether or
/// not a stream is open. A renewal disturbs nothing, so there is no reason to wait for a
/// quiet moment, and the quarter that is left is the time the renewal has.
pub(super) fn renew_due(policy: &RekeyPolicy, bytes: u64, age: Duration) -> bool {
    RekeyPolicy { max_bytes: policy.max_bytes / 4 * 3, max_age: policy.max_age / 4 * 3 }.must_rebuild(bytes, age)
}

/// The next message of the engine about renewal; never, for a session that has no port (it
/// does not renew in-band) or whose engine is gone.
pub(super) async fn next(port: &mut Option<RenewalPort>) -> RenewalIn {
    loop {
        match port {
            Some(p) => match p.from_peer.recv().await {
                Some(message) => return message,
                None => *port = None,
            },
            None => std::future::pending::<()>().await,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_renewal_is_due_at_three_quarters_of_a_bound_and_use_counts_from_the_last_one() {
        let p = RekeyPolicy::DEFAULT;
        let (gib, hour) = (1u64 << 30, Duration::from_secs(3600));
        assert!(!renew_due(&p, gib / 4 * 3 - 1, hour / 4 * 3 - Duration::from_secs(1)));
        assert!(renew_due(&p, gib / 4 * 3, Duration::ZERO));
        assert!(renew_due(&p, 0, hour / 4 * 3));
        let used = KeyUse::begin(5 << 30);
        assert_eq!(used.bytes(5 << 30), 0);
        assert_eq!(used.bytes((5 << 30) + 7), 7);
        assert_eq!(used.bytes(1), 0, "a counter that went backwards is not a negative use");
    }
}
