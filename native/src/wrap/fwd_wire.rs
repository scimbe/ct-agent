//! Frames of the forward multiplexer of the `legacy-forward` profile (`ct-fwd/3`).
//!
//! The multiplexer runs inside one established `ct-e2e/1` session, on the plaintext side of the
//! Noise pump. It is a format of its own next to [`crate::channel_run`]'s forward framing, which
//! every existing channel keeps byte for byte: a ct-wrap session never speaks the old framing
//! and an existing channel never speaks this one.
//!
//! What it adds over the old framing:
//!
//! - a stream names a **service** (`pg-prod`), never a `host:port`; the accepting side resolves
//!   the name against its own exact list,
//! - **half-close** ([`Frame::Fin`] ends one direction, the other keeps running),
//! - **UDP flows** ([`Frame::Datagram`]; one frame is one datagram, the stream id is the flow id),
//! - credit flow control per stream ([`Frame::Window`]) from the first byte,
//! - a keepalive ([`Frame::Ping`] / [`Frame::Pong`]),
//! - **in-band key renewal** ([`Frame::Renewal`]): the two messages of a fresh `ct-e2e/1`
//!   handshake travel as session frames, and the session moves to the new keys while its
//!   streams keep running (`ct_common::ctwrap::rekey`). Only between two sides that both
//!   announced it; see [`capability_ping`].
//!
//! ## Wire
//!
//! ```text
//! frame  = len(u32 BE) ‖ tag(u8) ‖ stream(u32 BE) ‖ payload        len = 5 + |payload|
//! ```
//!
//! | tag | frame | payload |
//! |---|---|---|
//! | 1 | HELLO (stream 0) | `version(u8) ‖ window(u32) ‖ max_streams(u32) ‖ keepalive_secs(u16)` |
//! | 2 | OPEN | `proto(u8) ‖ name_len(u8) ‖ name` |
//! | 3 | ACCEPT | empty |
//! | 4 | DATA | bytes (counted against the stream's window) |
//! | 5 | FIN | empty |
//! | 6 | RESET | `code(u8) ‖ detail (UTF-8, at most 200 bytes)` |
//! | 7 | WINDOW | `credit(u32)` |
//! | 8 | DGRAM | one datagram |
//! | 9 | PING (stream 0) | `nonce(u64)` |
//! | 10 | PONG (stream 0) | `nonce(u64)` |
//! | 11 | RENEWAL (stream 0) | `kind(u8) ‖ seq(u32) ‖ body` -- kind 1: message 1, 2: message 2, 3: refusal (`body` is one reason byte) |
//!
//! A length above [`MAX_FRAME_BODY`] is refused before anything is allocated; an unknown tag
//! is an error, never skipped.
//!
//! ## Capabilities
//!
//! HELLO has a fixed length and an exact version, and an unknown tag ends the session, so
//! `ct-fwd/3` has no field a newer side could use to say what else it speaks. What every
//! side does is answer a PING. A side that can do more than the frames above says so with
//! one PING right behind its HELLO whose nonce is [`CAPABILITY_PREFIX`] plus its capability
//! bits ([`capability_ping`]). A side that does not know this answers PONG like to any PING
//! and is otherwise untouched; a side that does reads the bits ([`capabilities_of`]). A
//! frame beyond the table above is sent only to a peer that announced the capability for it.
//! The announcement is inside the session: nobody but the peer can add or remove it.

use std::io;

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

/// The version byte of [`Frame::Hello`].
pub const FWD_VERSION: u8 = 3;
/// Largest payload of one frame. A UDP datagram (at most 65507 bytes) fits into one frame.
pub const MAX_PAYLOAD: usize = 65_535;
/// Largest value of the length field: tag, stream id and payload.
pub const MAX_FRAME_BODY: usize = 5 + MAX_PAYLOAD;
/// Largest service name on the wire (the manifest allows 63).
pub const MAX_SERVICE_NAME: usize = 63;
/// Largest detail text of a [`Frame::Reset`].
pub const MAX_RESET_DETAIL: usize = 200;

const TAG_HELLO: u8 = 1;
const TAG_OPEN: u8 = 2;
const TAG_ACCEPT: u8 = 3;
const TAG_DATA: u8 = 4;
const TAG_FIN: u8 = 5;
const TAG_RESET: u8 = 6;
const TAG_WINDOW: u8 = 7;
const TAG_DGRAM: u8 = 8;
const TAG_PING: u8 = 9;
const TAG_PONG: u8 = 10;
const TAG_RENEWAL: u8 = 11;

/// The upper five bytes of the nonce of a capability announcement: `"CTCAP"`. The keepalive
/// counts its nonces up from 1 and never gets here.
pub const CAPABILITY_PREFIX: u64 = 0x4354_4341_5000_0000;
const CAPABILITY_MASK: u64 = 0xFFFF_FFFF_FF00_0000;
/// Capability bit: in-band key renewal ([`Frame::Renewal`]).
pub const CAP_RENEWAL: u32 = 1;

/// The PING that announces `capabilities` (the lower 24 bits).
pub fn capability_ping(capabilities: u32) -> Frame {
    Frame::Ping { nonce: CAPABILITY_PREFIX | u64::from(capabilities & 0x00FF_FFFF) }
}

/// The capability bits a PING with this nonce announces, or `None` for a keepalive.
pub fn capabilities_of(nonce: u64) -> Option<u32> {
    (nonce & CAPABILITY_MASK == CAPABILITY_PREFIX).then_some((nonce & 0x00FF_FFFF) as u32)
}

/// What a [`Frame::Renewal`] carries.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RenewalKind {
    /// Message 1 of the handshake, from the initiating side.
    Offer,
    /// Message 2, from the accepting side.
    Answer,
    /// The accepting side does not renew now; the body is one [`RenewalRefusal`] byte.
    Refuse,
}

impl RenewalKind {
    fn as_byte(self) -> u8 {
        match self {
            RenewalKind::Offer => 1,
            RenewalKind::Answer => 2,
            RenewalKind::Refuse => 3,
        }
    }

    fn from_byte(b: u8) -> Option<Self> {
        match b {
            1 => Some(RenewalKind::Offer),
            2 => Some(RenewalKind::Answer),
            3 => Some(RenewalKind::Refuse),
            _ => None,
        }
    }
}

/// Why the accepting side refused a key renewal. The session goes on under its keys; the
/// initiating side tries again later or builds a new session.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RenewalRefusal {
    /// Too soon after the last renewal.
    TooSoon,
    /// Message 1 did not verify for this session.
    Invalid,
    /// The grant in message 1 does not authorize this member for the renewal.
    Grant,
    /// Any other reason, including one a later version knows.
    Other,
}

impl RenewalRefusal {
    /// Wire value.
    pub fn as_byte(self) -> u8 {
        match self {
            RenewalRefusal::TooSoon => 1,
            RenewalRefusal::Invalid => 2,
            RenewalRefusal::Grant => 3,
            RenewalRefusal::Other => 255,
        }
    }

    /// Parse the wire value.
    pub fn from_byte(b: u8) -> Self {
        match b {
            1 => RenewalRefusal::TooSoon,
            2 => RenewalRefusal::Invalid,
            3 => RenewalRefusal::Grant,
            _ => RenewalRefusal::Other,
        }
    }

    /// A short name for logs.
    pub fn label(self) -> &'static str {
        match self {
            RenewalRefusal::TooSoon => "too-soon",
            RenewalRefusal::Invalid => "invalid",
            RenewalRefusal::Grant => "grant",
            RenewalRefusal::Other => "other",
        }
    }
}

/// Transport protocol of a service.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Proto {
    /// A byte stream.
    Tcp,
    /// Datagrams; boundaries are preserved.
    Udp,
}

impl Proto {
    /// Wire value.
    pub fn as_byte(self) -> u8 {
        match self {
            Proto::Tcp => 1,
            Proto::Udp => 2,
        }
    }

    /// Parse the wire value.
    pub fn from_byte(b: u8) -> Option<Self> {
        match b {
            1 => Some(Proto::Tcp),
            2 => Some(Proto::Udp),
            _ => None,
        }
    }

    /// `tcp` or `udp`.
    pub fn label(self) -> &'static str {
        match self {
            Proto::Tcp => "tcp",
            Proto::Udp => "udp",
        }
    }
}

/// Why a stream was reset.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ResetCode {
    /// The target policy refused the request.
    Refused,
    /// No such service on the accepting side (or the wrong protocol for it).
    UnknownService,
    /// The accepting side could not reach the service.
    DialFailed,
    /// A limit of the accepting side (streams, flows).
    Limit,
    /// No traffic within the idle limit.
    Idle,
    /// The peer broke the protocol on this stream.
    Protocol,
    /// The local end of the stream failed.
    Abort,
    /// The accepting side runs in observe mode: it would have accepted, and did not connect.
    Observe,
    /// The side that sent it is shutting down.
    Shutdown,
    /// The session's keys are past their bound and the time or the bytes it had left to
    /// finish its streams are used up (the rekey drain limit). The stream was working; a new
    /// connection runs under fresh keys.
    RekeyDrain,
}

impl ResetCode {
    /// Wire value.
    pub fn as_byte(self) -> u8 {
        match self {
            ResetCode::Refused => 1,
            ResetCode::UnknownService => 2,
            ResetCode::DialFailed => 3,
            ResetCode::Limit => 4,
            ResetCode::Idle => 5,
            ResetCode::Protocol => 6,
            ResetCode::Abort => 7,
            ResetCode::Observe => 8,
            ResetCode::Shutdown => 9,
            ResetCode::RekeyDrain => 10,
        }
    }

    /// Parse the wire value. An unknown code is kept as [`ResetCode::Abort`]: a reset is a
    /// reset, whatever a later version says about why.
    pub fn from_byte(b: u8) -> Self {
        match b {
            1 => ResetCode::Refused,
            2 => ResetCode::UnknownService,
            3 => ResetCode::DialFailed,
            4 => ResetCode::Limit,
            5 => ResetCode::Idle,
            6 => ResetCode::Protocol,
            8 => ResetCode::Observe,
            9 => ResetCode::Shutdown,
            10 => ResetCode::RekeyDrain,
            _ => ResetCode::Abort,
        }
    }

    /// A short name for logs and events.
    pub fn label(self) -> &'static str {
        match self {
            ResetCode::Refused => "refused",
            ResetCode::UnknownService => "unknown-service",
            ResetCode::DialFailed => "dial-failed",
            ResetCode::Limit => "limit",
            ResetCode::Idle => "idle",
            ResetCode::Protocol => "protocol",
            ResetCode::Abort => "abort",
            ResetCode::Observe => "observe",
            ResetCode::Shutdown => "shutdown",
            ResetCode::RekeyDrain => "rekey-drain",
        }
    }
}

/// One frame.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Frame {
    /// First frame of each side.
    Hello {
        /// [`FWD_VERSION`].
        version: u8,
        /// Receive window this side grants every stream at its start, in bytes.
        window: u32,
        /// How many streams and flows this side serves at once.
        max_streams: u32,
        /// This side's keepalive interval in seconds (0: none).
        keepalive_secs: u16,
    },
    /// The initiating side asks for a stream to `service`.
    Open {
        /// Stream id, chosen by the initiating side, strictly increasing.
        id: u32,
        /// Protocol asked for.
        proto: Proto,
        /// Service name.
        service: String,
    },
    /// The accepting side reached the service; data may flow.
    Accept {
        /// Stream id.
        id: u32,
    },
    /// Bytes of a TCP stream.
    Data {
        /// Stream id.
        id: u32,
        /// The bytes.
        bytes: Vec<u8>,
    },
    /// The sender will send no more data on this stream; it still receives.
    Fin {
        /// Stream id.
        id: u32,
    },
    /// The stream is over in both directions.
    Reset {
        /// Stream id.
        id: u32,
        /// Why.
        code: ResetCode,
        /// Human-readable detail (may be empty).
        detail: String,
    },
    /// The sender grants `credit` more bytes on this stream.
    Window {
        /// Stream id.
        id: u32,
        /// Bytes.
        credit: u32,
    },
    /// One datagram of a UDP flow.
    Datagram {
        /// Flow id.
        id: u32,
        /// The datagram.
        bytes: Vec<u8>,
    },
    /// Keepalive probe.
    Ping {
        /// Echoed in the [`Frame::Pong`].
        nonce: u64,
    },
    /// Answer to a [`Frame::Ping`].
    Pong {
        /// The probe's nonce.
        nonce: u64,
    },
    /// One message of an in-band key renewal. Sent only to a peer that announced
    /// [`CAP_RENEWAL`].
    Renewal {
        /// Which message.
        kind: RenewalKind,
        /// The attempt this belongs to, chosen by the initiating side and echoed by the
        /// accepting side, so that a late answer to an abandoned attempt is told apart.
        seq: u32,
        /// The handshake message, or the reason byte of a refusal.
        body: Vec<u8>,
    },
}

fn bad(msg: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, msg)
}

/// Cut `s` to at most `max` bytes on a character boundary.
pub fn truncate_utf8(s: &str, max: usize) -> &str {
    if s.len() <= max {
        return s;
    }
    let mut end = max;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    &s[..end]
}

/// Whether `name` is a service name the wire carries: 1 to 63 characters of `a-z`, `0-9`, `-`.
/// The same rule the manifest applies.
pub fn valid_service_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= MAX_SERVICE_NAME
        && name.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

impl Frame {
    /// The stream this frame belongs to (0 for session frames).
    pub fn stream(&self) -> u32 {
        match self {
            Frame::Hello { .. } | Frame::Ping { .. } | Frame::Pong { .. } | Frame::Renewal { .. } => 0,
            Frame::Open { id, .. }
            | Frame::Accept { id }
            | Frame::Data { id, .. }
            | Frame::Fin { id }
            | Frame::Reset { id, .. }
            | Frame::Window { id, .. }
            | Frame::Datagram { id, .. } => *id,
        }
    }

    /// Encode with the length prefix. Fails for a payload above [`MAX_PAYLOAD`] or an invalid
    /// service name; nothing oversized is ever put on the wire.
    pub fn encode(&self) -> io::Result<Vec<u8>> {
        let (tag, id, payload): (u8, u32, Vec<u8>) = match self {
            Frame::Hello { version, window, max_streams, keepalive_secs } => {
                let mut p = Vec::with_capacity(11);
                p.push(*version);
                p.extend_from_slice(&window.to_be_bytes());
                p.extend_from_slice(&max_streams.to_be_bytes());
                p.extend_from_slice(&keepalive_secs.to_be_bytes());
                (TAG_HELLO, 0, p)
            }
            Frame::Open { id, proto, service } => {
                if !valid_service_name(service) {
                    return Err(bad("invalid service name"));
                }
                let mut p = Vec::with_capacity(2 + service.len());
                p.push(proto.as_byte());
                p.push(service.len() as u8);
                p.extend_from_slice(service.as_bytes());
                (TAG_OPEN, *id, p)
            }
            Frame::Accept { id } => (TAG_ACCEPT, *id, Vec::new()),
            Frame::Data { id, bytes } => (TAG_DATA, *id, bytes.clone()),
            Frame::Fin { id } => (TAG_FIN, *id, Vec::new()),
            Frame::Reset { id, code, detail } => {
                let detail = truncate_utf8(detail, MAX_RESET_DETAIL);
                let mut p = Vec::with_capacity(1 + detail.len());
                p.push(code.as_byte());
                p.extend_from_slice(detail.as_bytes());
                (TAG_RESET, *id, p)
            }
            Frame::Window { id, credit } => (TAG_WINDOW, *id, credit.to_be_bytes().to_vec()),
            Frame::Datagram { id, bytes } => (TAG_DGRAM, *id, bytes.clone()),
            Frame::Ping { nonce } => (TAG_PING, 0, nonce.to_be_bytes().to_vec()),
            Frame::Pong { nonce } => (TAG_PONG, 0, nonce.to_be_bytes().to_vec()),
            Frame::Renewal { kind, seq, body } => {
                let mut p = Vec::with_capacity(5 + body.len());
                p.push(kind.as_byte());
                p.extend_from_slice(&seq.to_be_bytes());
                p.extend_from_slice(body);
                (TAG_RENEWAL, 0, p)
            }
        };
        if payload.len() > MAX_PAYLOAD {
            return Err(bad("frame payload above the limit"));
        }
        let mut out = Vec::with_capacity(4 + 5 + payload.len());
        out.extend_from_slice(&((5 + payload.len()) as u32).to_be_bytes());
        out.push(tag);
        out.extend_from_slice(&id.to_be_bytes());
        out.extend_from_slice(&payload);
        Ok(out)
    }

    /// Decode a frame body (everything behind the length prefix).
    pub fn decode_body(body: &[u8]) -> io::Result<Frame> {
        if body.len() < 5 || body.len() > MAX_FRAME_BODY {
            return Err(bad("frame length out of range"));
        }
        let tag = body[0];
        let id = u32::from_be_bytes([body[1], body[2], body[3], body[4]]);
        let p = &body[5..];
        let session_frame = |frame: Frame| if id == 0 { Ok(frame) } else { Err(bad("session frame on a stream")) };
        let stream_frame = |frame: Frame| if id != 0 { Ok(frame) } else { Err(bad("stream frame on stream 0")) };
        match tag {
            TAG_HELLO => {
                if p.len() != 11 {
                    return Err(bad("malformed HELLO"));
                }
                session_frame(Frame::Hello {
                    version: p[0],
                    window: u32::from_be_bytes([p[1], p[2], p[3], p[4]]),
                    max_streams: u32::from_be_bytes([p[5], p[6], p[7], p[8]]),
                    keepalive_secs: u16::from_be_bytes([p[9], p[10]]),
                })
            }
            TAG_OPEN => {
                if p.len() < 2 || p.len() != 2 + p[1] as usize {
                    return Err(bad("malformed OPEN"));
                }
                let proto = Proto::from_byte(p[0]).ok_or_else(|| bad("unknown protocol in OPEN"))?;
                let service = std::str::from_utf8(&p[2..]).map_err(|_| bad("service name is not UTF-8"))?;
                if !valid_service_name(service) {
                    return Err(bad("invalid service name"));
                }
                stream_frame(Frame::Open { id, proto, service: service.to_string() })
            }
            TAG_ACCEPT if p.is_empty() => stream_frame(Frame::Accept { id }),
            TAG_DATA => stream_frame(Frame::Data { id, bytes: p.to_vec() }),
            TAG_FIN if p.is_empty() => stream_frame(Frame::Fin { id }),
            TAG_RESET => {
                if p.is_empty() || p.len() > 1 + MAX_RESET_DETAIL {
                    return Err(bad("malformed RESET"));
                }
                let detail = String::from_utf8_lossy(&p[1..]).into_owned();
                stream_frame(Frame::Reset { id, code: ResetCode::from_byte(p[0]), detail })
            }
            TAG_WINDOW if p.len() == 4 => {
                stream_frame(Frame::Window { id, credit: u32::from_be_bytes([p[0], p[1], p[2], p[3]]) })
            }
            TAG_DGRAM => stream_frame(Frame::Datagram { id, bytes: p.to_vec() }),
            TAG_PING if p.len() == 8 => {
                session_frame(Frame::Ping { nonce: u64::from_be_bytes(p.try_into().map_err(|_| bad("PING"))?) })
            }
            TAG_PONG if p.len() == 8 => {
                session_frame(Frame::Pong { nonce: u64::from_be_bytes(p.try_into().map_err(|_| bad("PONG"))?) })
            }
            TAG_RENEWAL => {
                if p.len() < 5 {
                    return Err(bad("malformed RENEWAL"));
                }
                let kind = RenewalKind::from_byte(p[0]).ok_or_else(|| bad("unknown kind of RENEWAL"))?;
                if kind == RenewalKind::Refuse && p.len() != 6 {
                    return Err(bad("malformed RENEWAL refusal"));
                }
                session_frame(Frame::Renewal { kind, seq: u32::from_be_bytes([p[1], p[2], p[3], p[4]]), body: p[5..].to_vec() })
            }
            TAG_ACCEPT | TAG_FIN | TAG_WINDOW | TAG_PING | TAG_PONG => Err(bad("malformed frame")),
            _ => Err(bad("unknown frame tag")),
        }
    }

    /// Write the frame.
    pub async fn write<W: AsyncWrite + Unpin>(&self, w: &mut W) -> io::Result<()> {
        w.write_all(&self.encode()?).await
    }

    /// Read one frame. `Ok(None)` when the stream ended cleanly before the first byte of a
    /// frame; an end inside a frame is an error. Not cancel safe: run it in a task of its own.
    pub async fn read<R: AsyncRead + Unpin>(r: &mut R) -> io::Result<Option<Frame>> {
        let mut len = [0u8; 4];
        let mut got = 0;
        while got < len.len() {
            let n = r.read(&mut len[got..]).await?;
            if n == 0 {
                if got == 0 {
                    return Ok(None);
                }
                return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "stream ended inside a frame length"));
            }
            got += n;
        }
        let n = u32::from_be_bytes(len) as usize;
        if !(5..=MAX_FRAME_BODY).contains(&n) {
            return Err(bad("frame length out of range"));
        }
        let mut body = vec![0u8; n];
        r.read_exact(&mut body).await?;
        Frame::decode_body(&body).map(Some)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rand::{Rng, RngCore, SeedableRng};

    async fn round_trip(frame: &Frame) -> Frame {
        let bytes = frame.encode().unwrap();
        let mut r = &bytes[..];
        let back = Frame::read(&mut r).await.unwrap().unwrap();
        assert!(r.is_empty(), "the frame consumes exactly its own bytes");
        back
    }

    fn sample_frames() -> Vec<Frame> {
        vec![
            Frame::Hello { version: FWD_VERSION, window: 262_144, max_streams: 256, keepalive_secs: 15 },
            Frame::Open { id: 1, proto: Proto::Tcp, service: "pg-prod".into() },
            Frame::Open { id: 3, proto: Proto::Udp, service: "a".repeat(63) },
            Frame::Accept { id: 1 },
            Frame::Data { id: 1, bytes: vec![] },
            Frame::Data { id: 1, bytes: vec![7; MAX_PAYLOAD] },
            Frame::Fin { id: 1 },
            Frame::Reset { id: 1, code: ResetCode::UnknownService, detail: "no such service".into() },
            Frame::Reset { id: 9, code: ResetCode::Observe, detail: String::new() },
            Frame::Window { id: 1, credit: u32::MAX },
            Frame::Datagram { id: 5, bytes: vec![1, 2, 3] },
            Frame::Datagram { id: 5, bytes: vec![] },
            Frame::Ping { nonce: 0x0102_0304_0506_0708 },
            Frame::Pong { nonce: u64::MAX },
            Frame::Renewal { kind: RenewalKind::Offer, seq: 1, body: vec![9; 9000] },
            Frame::Renewal { kind: RenewalKind::Answer, seq: u32::MAX, body: vec![8; MAX_PAYLOAD - 5] },
            Frame::Renewal { kind: RenewalKind::Refuse, seq: 7, body: vec![RenewalRefusal::TooSoon.as_byte()] },
        ]
    }

    #[tokio::test]
    async fn every_frame_kind_round_trips_byte_exact() {
        for frame in sample_frames() {
            assert_eq!(round_trip(&frame).await, frame);
        }
    }

    #[tokio::test]
    async fn frames_back_to_back_parse_one_by_one_and_a_clean_end_is_none() {
        let mut bytes = Vec::new();
        for f in sample_frames() {
            bytes.extend_from_slice(&f.encode().unwrap());
        }
        let mut r = &bytes[..];
        for f in sample_frames() {
            assert_eq!(Frame::read(&mut r).await.unwrap().unwrap(), f);
        }
        assert!(Frame::read(&mut r).await.unwrap().is_none());
    }

    #[tokio::test]
    async fn an_oversized_length_is_refused_before_the_body_is_read() {
        let mut bytes = ((MAX_FRAME_BODY + 1) as u32).to_be_bytes().to_vec();
        bytes.extend_from_slice(&[TAG_DATA, 0, 0, 0, 1]);
        let mut r = &bytes[..];
        let err = Frame::read(&mut r).await.unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
        assert_eq!(r.len(), 5, "nothing behind the length was consumed");
        // And nothing oversized is produced either.
        assert!(Frame::Data { id: 1, bytes: vec![0; MAX_PAYLOAD + 1] }.encode().is_err());
        assert!(Frame::Datagram { id: 1, bytes: vec![0; MAX_PAYLOAD + 1] }.encode().is_err());
    }

    #[tokio::test]
    async fn a_stream_that_ends_inside_a_frame_is_an_error_not_a_clean_end() {
        let bytes = Frame::Data { id: 1, bytes: vec![1; 100] }.encode().unwrap();
        for cut in [1, 3, 4, 8, bytes.len() - 1] {
            let mut r = &bytes[..cut];
            let err = Frame::read(&mut r).await.unwrap_err();
            assert_eq!(err.kind(), io::ErrorKind::UnexpectedEof, "cut at {cut}");
        }
    }

    #[test]
    fn malformed_bodies_are_refused() {
        let body = |tag: u8, id: u32, p: &[u8]| {
            let mut b = vec![tag];
            b.extend_from_slice(&id.to_be_bytes());
            b.extend_from_slice(p);
            b
        };
        // Unknown tag, tag 0.
        assert!(Frame::decode_body(&body(0, 1, &[])).is_err());
        assert!(Frame::decode_body(&body(12, 1, &[])).is_err());
        assert!(Frame::decode_body(&body(12, 0, &[1, 0, 0, 0, 1])).is_err());
        // Session frames only on stream 0, stream frames never on it.
        assert!(Frame::decode_body(&body(TAG_PING, 1, &[0; 8])).is_err());
        assert!(Frame::decode_body(&body(TAG_DATA, 0, b"x")).is_err());
        assert!(Frame::decode_body(&body(TAG_OPEN, 0, &[1, 1, b'a'])).is_err());
        // Wrong payload sizes.
        assert!(Frame::decode_body(&body(TAG_HELLO, 0, &[3; 10])).is_err());
        assert!(Frame::decode_body(&body(TAG_ACCEPT, 1, &[0])).is_err());
        assert!(Frame::decode_body(&body(TAG_FIN, 1, &[0])).is_err());
        assert!(Frame::decode_body(&body(TAG_WINDOW, 1, &[0; 3])).is_err());
        assert!(Frame::decode_body(&body(TAG_RESET, 1, &[])).is_err());
        assert!(Frame::decode_body(&body(TAG_RESET, 1, &[1; 202])).is_err());
        // OPEN: unknown protocol, a length byte that lies, names outside the alphabet.
        assert!(Frame::decode_body(&body(TAG_OPEN, 1, &[3, 1, b'a'])).is_err());
        assert!(Frame::decode_body(&body(TAG_OPEN, 1, &[1, 2, b'a'])).is_err());
        assert!(Frame::decode_body(&body(TAG_OPEN, 1, &[1, 0])).is_err());
        for name in ["A", "a b", "a.b", "127.0.0.1:22", "a/b", "ä"] {
            let mut p = vec![1, name.len() as u8];
            p.extend_from_slice(name.as_bytes());
            assert!(Frame::decode_body(&body(TAG_OPEN, 1, &p)).is_err(), "{name}");
            assert!(Frame::Open { id: 1, proto: Proto::Tcp, service: name.into() }.encode().is_err(), "{name}");
        }
        // Too short for a header at all.
        assert!(Frame::decode_body(&[TAG_DATA, 0, 0]).is_err());
    }

    #[test]
    fn a_long_reset_detail_is_cut_on_a_character_boundary() {
        let detail = "ä".repeat(150); // 300 bytes
        let bytes = Frame::Reset { id: 1, code: ResetCode::Abort, detail }.encode().unwrap();
        let Frame::Reset { detail, .. } = Frame::decode_body(&bytes[4..]).unwrap() else { panic!("not a reset") };
        assert_eq!(detail.len(), 200);
        assert!(detail.chars().all(|c| c == 'ä'));
    }

    #[test]
    fn unknown_reset_codes_stay_a_reset() {
        for b in [0u8, 7, 11, 200] {
            assert_eq!(ResetCode::from_byte(b), ResetCode::Abort);
        }
        for code in [
            ResetCode::Refused,
            ResetCode::UnknownService,
            ResetCode::DialFailed,
            ResetCode::Limit,
            ResetCode::Idle,
            ResetCode::Protocol,
            ResetCode::Abort,
            ResetCode::Observe,
            ResetCode::Shutdown,
            ResetCode::RekeyDrain,
        ] {
            assert_eq!(ResetCode::from_byte(code.as_byte()), code);
        }
        // The drain limit has a code and a name of its own: a stream it ended is told apart
        // from one that failed.
        assert_eq!((ResetCode::RekeyDrain.as_byte(), ResetCode::RekeyDrain.label()), (10, "rekey-drain"));
    }

    // Property: any sequence of random valid frames survives encoding, concatenation and
    // reading back; and random bytes never make the decoder panic or allocate past the limit.
    #[tokio::test]
    async fn random_frame_sequences_round_trip_and_random_bytes_never_panic() {
        let mut rng = rand::rngs::StdRng::seed_from_u64(0xC7F3);
        for _ in 0..200 {
            let mut frames = Vec::new();
            let mut bytes = Vec::new();
            for _ in 0..rng.gen_range(1..20) {
                let id = rng.gen_range(1..u32::MAX);
                let mut payload = vec![0u8; rng.gen_range(0..2048)];
                rng.fill_bytes(&mut payload);
                let frame = match rng.gen_range(0..8) {
                    0 => Frame::Data { id, bytes: payload },
                    1 => Frame::Datagram { id, bytes: payload },
                    2 => Frame::Fin { id },
                    3 => Frame::Accept { id },
                    4 => Frame::Window { id, credit: rng.gen() },
                    5 => Frame::Ping { nonce: rng.gen() },
                    6 => Frame::Reset { id, code: ResetCode::Idle, detail: "x".repeat(rng.gen_range(0..200)) },
                    _ => Frame::Open {
                        id,
                        proto: if rng.gen() { Proto::Tcp } else { Proto::Udp },
                        service: "s".repeat(rng.gen_range(1..=63)),
                    },
                };
                bytes.extend_from_slice(&frame.encode().unwrap());
                frames.push(frame);
            }
            let mut r = &bytes[..];
            for f in &frames {
                assert_eq!(&Frame::read(&mut r).await.unwrap().unwrap(), f);
            }
            assert!(Frame::read(&mut r).await.unwrap().is_none());
        }
        for _ in 0..2000 {
            let mut junk = vec![0u8; rng.gen_range(0..64)];
            rng.fill_bytes(&mut junk);
            let _ = Frame::decode_body(&junk);
            let mut r = &junk[..];
            let _ = Frame::read(&mut r).await;
        }
    }

    /// The capability announcement is a PING like any other on the wire, and its nonce is
    /// out of reach of the keepalive's counter.
    #[tokio::test]
    async fn a_capability_announcement_is_a_ping_an_older_side_answers() {
        let ping = capability_ping(CAP_RENEWAL);
        let Frame::Ping { nonce } = ping else { panic!("not a PING") };
        assert_eq!(nonce, 0x4354_4341_5000_0001);
        assert_eq!(&nonce.to_be_bytes()[..5], b"CTCAP");
        assert_eq!(capabilities_of(nonce), Some(CAP_RENEWAL));
        assert_eq!(capabilities_of(CAPABILITY_PREFIX), Some(0), "a side that announces nothing");
        assert_eq!(capabilities_of(capability_nonce(0x00FF_FFFF)), Some(0x00FF_FFFF));
        assert_eq!(capabilities_of(capability_nonce(0xFFFF_FFFF)), Some(0x00FF_FFFF), "24 bits");
        for keepalive in [0u64, 1, 2, 1 << 20, 1 << 32, u64::from(u32::MAX), (1 << 56) - 1] {
            assert_eq!(capabilities_of(keepalive), None, "{keepalive:#x}");
        }
        assert_eq!(round_trip(&ping).await, ping);
        // The bytes are those of a PING of ct-fwd/3: length 13, tag 9, stream 0, the nonce.
        assert_eq!(ping.encode().unwrap(), [&[0, 0, 0, 13, 9, 0, 0, 0, 0][..], &nonce.to_be_bytes()[..]].concat());
    }

    fn capability_nonce(bits: u32) -> u64 {
        match capability_ping(bits) {
            Frame::Ping { nonce } => nonce,
            _ => unreachable!(),
        }
    }

    #[test]
    fn a_renewal_frame_is_a_session_frame_with_a_kind_and_a_sequence_number() {
        let body = |kind: u8, rest: &[u8]| [&[11u8, 0, 0, 0, 0, kind, 0, 0, 0, 5][..], rest].concat();
        assert_eq!(
            Frame::decode_body(&body(1, b"m1")).unwrap(),
            Frame::Renewal { kind: RenewalKind::Offer, seq: 5, body: b"m1".to_vec() }
        );
        assert_eq!(Frame::decode_body(&body(2, b"")).unwrap(), Frame::Renewal { kind: RenewalKind::Answer, seq: 5, body: vec![] });
        assert_eq!(
            Frame::decode_body(&body(3, &[1])).unwrap(),
            Frame::Renewal { kind: RenewalKind::Refuse, seq: 5, body: vec![1] }
        );
        assert!(Frame::decode_body(&body(3, b"")).is_err(), "a refusal has exactly one reason byte");
        assert!(Frame::decode_body(&body(3, &[1, 2])).is_err());
        assert!(Frame::decode_body(&body(0, b"x")).is_err(), "unknown kind");
        assert!(Frame::decode_body(&body(4, b"x")).is_err(), "unknown kind");
        assert!(Frame::decode_body(&[11, 0, 0, 0, 0, 1, 0, 0]).is_err(), "too short for kind and sequence number");
        assert!(Frame::decode_body(&[11, 0, 0, 0, 1, 1, 0, 0, 0, 5]).is_err(), "not on a stream");
        for (code, label) in [(RenewalRefusal::TooSoon, "too-soon"), (RenewalRefusal::Invalid, "invalid"), (RenewalRefusal::Grant, "grant"), (RenewalRefusal::Other, "other")] {
            assert_eq!(RenewalRefusal::from_byte(code.as_byte()), code);
            assert_eq!(code.label(), label);
        }
        assert_eq!(RenewalRefusal::from_byte(77), RenewalRefusal::Other, "a reason of a later version is still a refusal");
    }
}
