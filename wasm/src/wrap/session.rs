//! One ct-wrap session of a browser member, as a state machine without I/O.
//!
//! JavaScript owns the WebSocket; this module owns everything between the socket's bytes and
//! the forward streams:
//!
//! 1. **Checks before the first byte.** The channel descriptor must hash to the channel id
//!    the caller expects (the id from the invite code), the grant must be a grant v2 of that
//!    channel for exactly this member's three keys, it must permit initiating, and it must be
//!    short-lived ([`SessionConfig::max_grant_lifetime`]).
//! 2. **Admission at an edge** (optional, [`Admission::Edge`]): the channel join the edge's
//!    browser listener expects, then its pairing line.
//! 3. **The handshake `ct-e2e/1`** through `ct_common::ctwrap::e2e` -- the same code a native
//!    member runs: preamble, message 1 with the grant as payload, message 2, confirmation.
//!    If required ([`SessionConfig::require_peer_grant`]), the grant the accept side sends in
//!    message 2 is verified against the descriptor as well.
//! 4. **Transport.** Noise records in the framing of `ct_common::noise::noise_pump`
//!    (2-byte length, at most 16 KiB of plaintext per record), carrying the forward
//!    multiplexer ([`super::mux`]).
//!
//! There is no classical path and no negotiation: a peer that does not speak `ct-e2e/1`
//! cannot produce message 2, and a refusal frame is reported as such.

use ct_common::channel::{ChannelId, Direction, UnixSeconds};
use ct_common::ctwrap::channel_id::{ManifestError, WrapChannelDescriptor};
use ct_common::ctwrap::e2e::{parse_refusal, E2eError, Established, Initiator, PqRefusal, RekeyPolicy, PREAMBLE};
use ct_common::ctwrap::grant::{verify_grant_for_wrap_channel, GrantV2Error};
use ct_common::ctwrap::mlkem::MlKemKeypair;
use ct_common::noise::{frame, take_frame};
use ed25519_dalek::Signer;
use rand::{CryptoRng, RngCore};

use super::identity::Identity;
use super::mux::{Mux, MuxError, DATA_CHUNK_LEN, SESSION_WINDOW};

/// Longest lifetime a grant may still have for a browser member, by default: 24 hours.
pub const DEFAULT_MAX_GRANT_LIFETIME: u64 = 24 * 3600;
/// Streams a browser session opens at the same time, by default. Below the accept side's
/// default limit of 16 (`CT_CHANNEL_FORWARD_MAX_STREAMS`).
pub const DEFAULT_MAX_STREAMS: usize = 12;
/// Longest pairing line an edge may send.
const MAX_ACK_LINE: usize = 1024;
/// Most bytes buffered while waiting for a complete frame: one Noise record and its length.
const MAX_INBUF: usize = 2 * (u16::MAX as usize + 2);

/// How the WebSocket reaches the accept side.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Admission {
    /// The socket ends at the accept side itself (the provider agent's own listener): the
    /// handshake starts with the first byte.
    Direct,
    /// The socket ends at an edge's browser channel listener: join the channel first
    /// (grant, endpoint, possession challenge), wait for the pairing line, then handshake.
    /// `endpoint` is what the member advertises; a browser has no address: `relay-only`.
    Edge {
        /// The advertised endpoint.
        endpoint: String,
    },
}

/// What a session is started with.
#[derive(Debug, Clone)]
pub struct SessionConfig {
    /// The channel id the caller trusts: the one from the invite code or a pin.
    pub channel: ChannelId,
    /// The descriptor of that channel, from anywhere; it is verified against `channel`.
    pub descriptor: Vec<u8>,
    /// This member's grant v2.
    pub grant: Vec<u8>,
    /// Wall clock, unix seconds.
    pub now: UnixSeconds,
    /// Refuse a grant that is valid for longer than this from `now` (seconds).
    pub max_grant_lifetime: u64,
    /// Verify the accept side's grant from message 2 and fail without one.
    pub require_peer_grant: bool,
    /// How the socket reaches the accept side.
    pub admission: Admission,
    /// Session window this side grants the peer, in bytes.
    pub window: usize,
    /// Streams this side opens at the same time.
    pub max_streams: usize,
    /// When the session must be replaced by a new one.
    pub rekey: RekeyPolicy,
}

impl SessionConfig {
    /// The profile defaults for `channel`, `descriptor` and `grant` at time `now`, straight
    /// to the accept side.
    pub fn new(channel: ChannelId, descriptor: Vec<u8>, grant: Vec<u8>, now: UnixSeconds) -> Self {
        Self {
            channel,
            descriptor,
            grant,
            now,
            max_grant_lifetime: DEFAULT_MAX_GRANT_LIFETIME,
            require_peer_grant: true,
            admission: Admission::Direct,
            window: SESSION_WINDOW,
            max_streams: DEFAULT_MAX_STREAMS,
            rekey: RekeyPolicy::DEFAULT,
        }
    }
}

/// Why a session did not start or ended.
#[derive(Debug)]
pub enum SessionError {
    /// The descriptor is malformed, too weak, or does not hash to the expected channel id.
    Descriptor(ManifestError),
    /// The grant is not a valid grant v2 of this channel for this member.
    Grant(GrantV2Error),
    /// The grant does not permit initiating.
    GrantNotInitiate,
    /// The grant is valid for longer than a browser member accepts.
    GrantTooLongLived {
        /// Seconds the grant is still valid.
        remaining: u64,
        /// Seconds allowed.
        allowed: u64,
    },
    /// The grant expired while the session ran.
    GrantExpired,
    /// The handshake failed.
    Handshake(E2eError),
    /// The accept side refused the hybrid handshake (`pq_refused`).
    PqRefused(Option<PqRefusal>),
    /// The accept side sent no grant in message 2, and one is required.
    PeerGrantMissing,
    /// The accept side's grant does not verify against the descriptor.
    PeerGrant(GrantV2Error),
    /// The edge refused the channel join; the text is its reason token, if it sent one.
    EdgeRefused(String),
    /// The peer's bytes are not what the protocol allows at this point.
    Protocol(&'static str),
    /// A transport record did not decrypt.
    Decrypt,
    /// The forward multiplexer ended the session.
    Mux(MuxError),
    /// The socket closed. `during` names the phase.
    Closed {
        /// The phase in which it closed.
        during: &'static str,
    },
}

impl SessionError {
    /// A stable short code for programs and tests.
    pub fn code(&self) -> &'static str {
        match self {
            SessionError::Descriptor(ManifestError::ChannelIdMismatch) => "channel_id_mismatch",
            SessionError::Descriptor(_) => "descriptor_invalid",
            SessionError::Grant(GrantV2Error::Expired) => "grant_expired",
            SessionError::Grant(_) => "grant_invalid",
            SessionError::GrantNotInitiate => "grant_not_initiate",
            SessionError::GrantTooLongLived { .. } => "grant_too_long_lived",
            SessionError::GrantExpired => "grant_expired",
            SessionError::Handshake(_) => "handshake_failed",
            SessionError::PqRefused(_) => "pq_refused",
            SessionError::PeerGrantMissing => "peer_grant_missing",
            SessionError::PeerGrant(_) => "peer_grant_invalid",
            SessionError::EdgeRefused(_) => "edge_refused",
            SessionError::Protocol(_) => "protocol_error",
            SessionError::Decrypt => "decrypt_failed",
            SessionError::Mux(_) => "forward_error",
            SessionError::Closed { .. } => "closed",
        }
    }
}

impl std::fmt::Display for SessionError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            SessionError::Descriptor(e) => write!(f, "channel descriptor rejected: {e}"),
            SessionError::Grant(e) => write!(f, "grant rejected: {e}"),
            SessionError::GrantNotInitiate => f.write_str("the grant does not permit initiating"),
            SessionError::GrantTooLongLived { remaining, allowed } => write!(
                f,
                "the grant is valid for another {remaining} s; a browser member accepts at most {allowed} s"
            ),
            SessionError::GrantExpired => f.write_str("the grant has expired"),
            SessionError::Handshake(e) => write!(f, "ct-e2e/1 handshake failed: {e}"),
            SessionError::PqRefused(Some(r)) => write!(f, "the accept side refused the hybrid handshake: {}", r.label()),
            SessionError::PqRefused(None) => f.write_str("the accept side refused the hybrid handshake"),
            SessionError::PeerGrantMissing => f.write_str("the accept side presented no grant"),
            SessionError::PeerGrant(e) => write!(f, "the accept side's grant was rejected: {e}"),
            SessionError::EdgeRefused(r) if r.is_empty() => f.write_str("the edge refused the channel join"),
            SessionError::EdgeRefused(r) => write!(f, "the edge refused the channel join: {r}"),
            SessionError::Protocol(w) => write!(f, "protocol error: {w}"),
            SessionError::Decrypt => f.write_str("a transport record did not decrypt"),
            SessionError::Mux(e) => write!(f, "{e}"),
            SessionError::Closed { during } => write!(f, "the connection closed during {during}"),
        }
    }
}

impl std::error::Error for SessionError {}

/// The initiator state between message 1 and message 2, together with the copy of the ML-KEM
/// key it borrows.
///
/// `Initiator<'a>` borrows the member's static ML-KEM key until `finish`. A session object
/// that JavaScript holds cannot carry a lifetime, so the key copy lives on the heap behind a
/// raw pointer owned by this struct, and the borrow is tied to that allocation.
struct PendingHandshake {
    initiator: Option<Initiator<'static>>,
    key: *mut MlKemKeypair,
}

impl PendingHandshake {
    fn start<R: RngCore + CryptoRng>(
        channel: &ChannelId,
        identity: &Identity,
        descriptor: &WrapChannelDescriptor,
        payload: &[u8],
        rng: &mut R,
    ) -> Result<(Self, Vec<u8>), E2eError> {
        let key = Box::into_raw(Box::new(identity.mlkem_copy()));
        // SAFETY: `key` points to a live heap allocation that this struct owns exclusively. It
        // is freed in `Drop`, and `Drop` (like `finish`) drops the `Initiator` holding this
        // reference first. The allocation never moves and nothing else accesses it.
        let key_ref: &'static MlKemKeypair = unsafe { &*key };
        let mut pending = Self { initiator: None, key };
        let (initiator, message1) = Initiator::start(
            channel,
            identity.noise_private(),
            key_ref,
            &descriptor.noise,
            &descriptor.mlkem,
            payload,
            rng,
        )?;
        pending.initiator = Some(initiator);
        Ok((pending, message1))
    }

    fn finish(mut self, message2: &[u8]) -> Result<(Established, Vec<u8>), E2eError> {
        let initiator = self.initiator.take().expect("finish is called once");
        // `initiator` is consumed here; `self` (and with it the key) is dropped afterwards.
        initiator.finish(message2)
    }
}

impl Drop for PendingHandshake {
    fn drop(&mut self) {
        self.initiator = None;
        // SAFETY: allocated by `Box::into_raw` in `start`, freed exactly once, after the only
        // reference into it is gone.
        unsafe { drop(Box::from_raw(self.key)) };
    }
}

enum Phase {
    /// Waiting for the edge's 32-byte possession challenge.
    EdgeChallenge { hello: Vec<u8> },
    /// Waiting for the edge's pairing line.
    EdgeAck { hello: Vec<u8> },
    /// Waiting for message 2.
    Handshake(Box<PendingHandshake>),
    /// The session is up.
    Established(Box<Up>),
    /// Over.
    Ended,
}

struct Up {
    transport: snow::TransportState,
    mux: Mux,
    handshake_hash: [u8; 32],
    peer_static: [u8; 32],
    established_ms: u64,
    bytes: u64,
}

/// A browser member's session on a ct-wrap channel.
pub struct Session {
    phase: Phase,
    pending: Option<PendingHandshake>,
    descriptor: WrapChannelDescriptor,
    holder: ed25519_dalek::SigningKey,
    inbuf: Vec<u8>,
    out: Vec<u8>,
    grant_expires_at: UnixSeconds,
    require_peer_grant: bool,
    started_at: UnixSeconds,
    started_ms: u64,
    window: usize,
    max_streams: usize,
    rekey: RekeyPolicy,
}

impl Session {
    /// Verify descriptor and grant, build message 1 and queue the first bytes for the socket.
    /// `now_ms` is a monotonic clock in milliseconds; every later call uses the same clock.
    pub fn start<R: RngCore + CryptoRng>(
        identity: &Identity,
        config: SessionConfig,
        rng: &mut R,
        now_ms: u64,
    ) -> Result<Self, SessionError> {
        let descriptor = WrapChannelDescriptor::decode(&config.descriptor).map_err(SessionError::Descriptor)?;
        descriptor.verify_against(&config.channel).map_err(SessionError::Descriptor)?;
        let signed = verify_grant_for_wrap_channel(
            &descriptor,
            &config.grant,
            &identity.holder_public(),
            identity.noise_public(),
            identity.mlkem_public(),
            config.now,
        )
        .map_err(SessionError::Grant)?;
        if !signed.grant.base.direction.permits(Direction::Initiate) {
            return Err(SessionError::GrantNotInitiate);
        }
        let remaining = signed.grant.base.expires_at.saturating_sub(config.now);
        if remaining > config.max_grant_lifetime {
            return Err(SessionError::GrantTooLongLived { remaining, allowed: config.max_grant_lifetime });
        }

        let (pending, message1) = PendingHandshake::start(&config.channel, identity, &descriptor, &config.grant, rng)
            .map_err(SessionError::Handshake)?;
        let mut hello = frame(&PREAMBLE);
        hello.extend_from_slice(&frame(&message1));

        let mut session = Self {
            phase: Phase::Ended,
            pending: None,
            descriptor,
            holder: identity.holder().clone(),
            inbuf: Vec::new(),
            out: Vec::new(),
            grant_expires_at: signed.grant.base.expires_at,
            require_peer_grant: config.require_peer_grant,
            started_at: config.now,
            started_ms: now_ms,
            window: config.window,
            max_streams: config.max_streams,
            rekey: config.rekey,
        };
        match config.admission {
            Admission::Direct => {
                session.out = hello;
                session.phase = Phase::Handshake(Box::new(pending));
            }
            Admission::Edge { endpoint } => {
                if endpoint.is_empty() || endpoint.len() > 255 || !endpoint.bytes().all(|b| (0x21..=0x7e).contains(&b)) {
                    return Err(SessionError::Protocol("the advertised endpoint is not printable ASCII"));
                }
                // The join request: the grant, then the advertised endpoint as the tail
                // (`ChannelJoinRequest::encode` for a v1 grant; a v2 grant has its own fixed
                // length and magic, so the same layout stays unambiguous).
                let mut join = config.grant.clone();
                join.extend_from_slice(endpoint.as_bytes());
                if join.len() > u16::MAX as usize {
                    return Err(SessionError::Protocol("join request too large"));
                }
                session.out = frame(&join);
                session.pending = Some(pending);
                session.phase = Phase::EdgeChallenge { hello };
            }
        }
        Ok(session)
    }

    /// Bytes to send on the socket, in order. Call after every other call.
    pub fn take_outgoing(&mut self) -> Vec<u8> {
        if let Phase::Established(up) = &mut self.phase {
            let plain = up.mux.take_outgoing();
            for chunk in plain.chunks(DATA_CHUNK_LEN) {
                let at = self.out.len();
                self.out.resize(at + 2 + chunk.len() + 16, 0);
                match up.transport.write_message(chunk, &mut self.out[at + 2..]) {
                    Ok(n) => {
                        self.out[at..at + 2].copy_from_slice(&(n as u16).to_be_bytes());
                        self.out.truncate(at + 2 + n);
                        up.bytes += chunk.len() as u64;
                    }
                    Err(_) => {
                        // Only a used-up nonce counter can fail here; the session is over.
                        self.out.truncate(at);
                        self.phase = Phase::Ended;
                        break;
                    }
                }
            }
        }
        std::mem::take(&mut self.out)
    }

    /// True once the handshake is complete and streams can be opened (after the peer's
    /// forward `HELLO`, see [`Mux::is_ready`]).
    pub fn is_established(&self) -> bool {
        matches!(self.phase, Phase::Established(_))
    }

    /// The forward multiplexer of an established session.
    pub fn mux(&mut self) -> Option<&mut Mux> {
        match &mut self.phase {
            Phase::Established(up) => Some(&mut up.mux),
            _ => None,
        }
    }

    /// The Noise handshake hash of an established session: the same 32 bytes on both ends.
    pub fn handshake_hash(&self) -> Option<[u8; 32]> {
        match &self.phase {
            Phase::Established(up) => Some(up.handshake_hash),
            _ => None,
        }
    }

    /// The accept side's X25519 key as proved in the handshake.
    pub fn peer_static(&self) -> Option<[u8; 32]> {
        match &self.phase {
            Phase::Established(up) => Some(up.peer_static),
            _ => None,
        }
    }

    /// When this member's grant expires (unix seconds). The session must not outlive it.
    pub fn grant_expires_at(&self) -> UnixSeconds {
        self.grant_expires_at
    }

    /// True if the session should be replaced by a fresh one: it carried as many bytes or
    /// lasted as long as the rekey policy allows.
    pub fn must_rebuild(&self, now_ms: u64) -> bool {
        match &self.phase {
            Phase::Established(up) => self
                .rekey
                .must_rebuild(up.bytes, std::time::Duration::from_millis(now_ms.saturating_sub(up.established_ms))),
            _ => false,
        }
    }

    /// Run the timers of the session. Fails once the grant has expired.
    pub fn on_tick(&mut self, now_ms: u64) -> Result<(), SessionError> {
        let now = self.started_at + now_ms.saturating_sub(self.started_ms) / 1000;
        if now >= self.grant_expires_at {
            self.phase = Phase::Ended;
            return Err(SessionError::GrantExpired);
        }
        if let Phase::Established(up) = &mut self.phase {
            if let Err(e) = up.mux.on_tick(now_ms) {
                return Err(SessionError::Mux(e));
            }
        }
        Ok(())
    }

    /// The socket closed. Returns what that means in the current phase.
    pub fn on_close(&mut self) -> SessionError {
        let phase = std::mem::replace(&mut self.phase, Phase::Ended);
        match phase {
            Phase::EdgeChallenge { .. } | Phase::EdgeAck { .. } => {
                // A refusal is `NO`, optionally followed by a length byte and a short reason.
                if self.inbuf.starts_with(b"NO") {
                    let reason = match self.inbuf.get(2) {
                        Some(n) => self.inbuf.get(3..3 + *n as usize).unwrap_or(&[]),
                        None => &[],
                    };
                    return SessionError::EdgeRefused(String::from_utf8_lossy(reason).into_owned());
                }
                SessionError::Closed { during: "the channel join" }
            }
            // A classical accept side cannot parse the preamble and closes.
            Phase::Handshake(_) => SessionError::Handshake(E2eError::PeerClosed),
            Phase::Established(_) => SessionError::Closed { during: "the session" },
            Phase::Ended => SessionError::Closed { during: "shutdown" },
        }
    }

    /// Feed bytes from the socket. An error ends the session.
    pub fn on_bytes(&mut self, bytes: &[u8], now_ms: u64) -> Result<(), SessionError> {
        if matches!(self.phase, Phase::Ended) {
            return Err(SessionError::Closed { during: "shutdown" });
        }
        if self.inbuf.len() + bytes.len() > MAX_INBUF.max(bytes.len() + u16::MAX as usize + 2) {
            self.phase = Phase::Ended;
            return Err(SessionError::Protocol("receive buffer overflow"));
        }
        self.inbuf.extend_from_slice(bytes);
        let result = self.process(now_ms);
        if result.is_err() {
            self.phase = Phase::Ended;
            self.inbuf.clear();
        }
        result
    }

    fn process(&mut self, now_ms: u64) -> Result<(), SessionError> {
        loop {
            match std::mem::replace(&mut self.phase, Phase::Ended) {
                Phase::Ended => return Err(SessionError::Closed { during: "shutdown" }),
                Phase::EdgeChallenge { hello } => {
                    if self.inbuf.len() < 32 {
                        self.phase = Phase::EdgeChallenge { hello };
                        return Ok(());
                    }
                    // Exactly 32 bytes are the challenge; a refusal is shorter and followed by
                    // the close (see `on_close`).
                    let challenge: Vec<u8> = self.inbuf.drain(..32).collect();
                    self.out.extend_from_slice(&self.holder.sign(&challenge).to_bytes());
                    self.phase = Phase::EdgeAck { hello };
                }
                Phase::EdgeAck { hello } => {
                    let Some(end) = self.inbuf.iter().position(|b| *b == b'\n') else {
                        if self.inbuf.len() > MAX_ACK_LINE {
                            return Err(SessionError::Protocol("pairing line too long"));
                        }
                        if self.inbuf.len() >= 2 && !self.inbuf.starts_with(b"OK") {
                            // Not a pairing line; a refusal is completed by the close.
                            if self.inbuf.starts_with(b"NO") {
                                self.phase = Phase::EdgeAck { hello };
                                return Ok(());
                            }
                            return Err(SessionError::Protocol("unexpected bytes instead of the pairing line"));
                        }
                        self.phase = Phase::EdgeAck { hello };
                        return Ok(());
                    };
                    if !self.inbuf.starts_with(b"OK") {
                        return Err(SessionError::Protocol("unexpected bytes instead of the pairing line"));
                    }
                    self.inbuf.drain(..=end);
                    self.out.extend_from_slice(&hello);
                    let pending = self.pending.take().ok_or(SessionError::Protocol("no handshake state"))?;
                    self.phase = Phase::Handshake(Box::new(pending));
                }
                Phase::Handshake(pending) => {
                    let Some((body, used)) = take_frame(&self.inbuf).map(|(b, n)| (b.to_vec(), n)) else {
                        self.phase = Phase::Handshake(pending);
                        return Ok(());
                    };
                    self.inbuf.drain(..used);
                    if let Some(reason) = parse_refusal(&body) {
                        return Err(SessionError::PqRefused(reason));
                    }
                    let (established, confirmation) = pending.finish(&body).map_err(SessionError::Handshake)?;
                    if established.peer_static != self.descriptor.noise {
                        // Noise IK already guarantees this; checked again because everything
                        // after this line trusts it.
                        return Err(SessionError::Protocol("the accept side's key is not the channel's"));
                    }
                    if self.require_peer_grant {
                        if established.payload.is_empty() {
                            return Err(SessionError::PeerGrantMissing);
                        }
                        let now = self.started_at + now_ms.saturating_sub(self.started_ms) / 1000;
                        let peer = verify_grant_for_wrap_channel(
                            &self.descriptor,
                            &established.payload,
                            &self.descriptor.holder,
                            &self.descriptor.noise,
                            &self.descriptor.mlkem,
                            now,
                        )
                        .map_err(SessionError::PeerGrant)?;
                        if !peer.grant.base.direction.permits(Direction::Accept) {
                            return Err(SessionError::PeerGrant(GrantV2Error::WrongDirection));
                        }
                    }
                    // The confirmation is the next frame on the wire, before anything else.
                    self.out.extend_from_slice(&frame(&confirmation));
                    self.phase = Phase::Established(Box::new(Up {
                        transport: established.transport,
                        mux: Mux::new(self.window, self.max_streams, now_ms),
                        handshake_hash: established.handshake_hash,
                        peer_static: established.peer_static,
                        established_ms: now_ms,
                        bytes: 0,
                    }));
                }
                Phase::Established(mut up) => {
                    let mut plain = vec![0u8; u16::MAX as usize];
                    let mut at = 0;
                    let mut result = Ok(());
                    while let Some((record, used)) = take_frame(&self.inbuf[at..]) {
                        at += used;
                        let n = match up.transport.read_message(record, &mut plain) {
                            Ok(n) => n,
                            Err(_) => {
                                result = Err(SessionError::Decrypt);
                                break;
                            }
                        };
                        up.bytes += n as u64;
                        if let Err(e) = up.mux.on_plaintext(&plain[..n], now_ms) {
                            result = Err(SessionError::Mux(e));
                            break;
                        }
                    }
                    self.inbuf.drain(..at);
                    result?;
                    self.phase = Phase::Established(up);
                    return Ok(());
                }
            }
        }
    }
}
