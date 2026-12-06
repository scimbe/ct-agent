//! The initiate side of the channel forward multiplexer, as a state machine without I/O.
//!
//! Wire-compatible with `native/src/channel_run/forward_wire.rs` and the credit flow control
//! of `forward_stream.rs` (ct-agent#255, #274): three frames (`Open`, `Data`, `Close`), control
//! messages as `Data` on stream 0 (`HELLO`, `FC_ON`, `WINDOW`, `SWINDOW`), 256 KiB credit per
//! stream and direction, and a session window per direction. The native engines are
//! task-and-socket based; a browser has neither, so this module keeps the same protocol state
//! in one struct that is fed bytes and asked for bytes:
//!
//! - [`Mux::on_plaintext`] takes what the Noise session decrypted;
//! - [`Mux::take_outgoing`] returns the bytes to encrypt and send;
//! - [`Mux::take_events`] returns what happened to the streams;
//! - [`Mux::on_tick`] runs the two timers (delayed acknowledgement, dead peer).
//!
//! Differences to the native initiate engine, all on this side of the wire:
//!
//! - **Flow control is mandatory.** Without credit a browser cannot bound what a peer sends
//!   it (a WebSocket has no receive back-pressure), so a peer that sends no `HELLO` is an
//!   error here ([`MuxError::PeerWithoutFlowControl`]) instead of a fallback to the old mode.
//! - **Stream ids are never reused** within a session. The accept engine ends the session on
//!   an `Open` for an id it still knows; counting up avoids the question.
//! - The session window is one pool, not split into a reserve for first chunks.

use std::collections::{HashMap, VecDeque};

const TAG_OPEN: u8 = 1;
const TAG_DATA: u8 = 2;
const TAG_CLOSE: u8 = 3;

/// Longest `target`/`reason` string on the wire (as in `forward_wire.rs`).
pub const MAX_TARGET_WIRE_LEN: usize = 2048;
/// Largest `Data` payload the parser accepts (as in `forward_wire.rs`).
pub const MAX_DATA_FRAME_LEN: usize = 1 << 20;
/// The `Close` reason that resets a stream.
pub const CLOSE_REASON_ABORT: &str = "abort";
/// Largest `Data` payload this side sends.
pub const DATA_CHUNK_LEN: usize = 16 * 1024;
/// Credit per stream and direction. Fixed by the protocol: the sender assumes it.
pub const FC_WINDOW: usize = 256 * 1024;
/// The session window this side grants by default.
pub const SESSION_WINDOW: usize = 256 * 1024;
/// Smallest session window a peer may grant, other than none.
pub const SESSION_WINDOW_MIN: usize = 4 * DATA_CHUNK_LEN;
/// Largest session window this side uses, whatever the peer grants.
pub const SESSION_WINDOW_MAX: usize = 16 * 1024 * 1024;
/// A received byte is acknowledged at the latest this long after it arrived.
pub const SESSION_ACK_DELAY_MS: u64 = 100;
/// Unacknowledged data and no frame from the peer for this long: the session is dead.
pub const SESSION_DEAD_AFTER_MS: u64 = 30_000;
/// How long [`Mux::open`] may be refused with [`MuxError::NotReady`] before the missing
/// `HELLO` is an error. The native engine waits 500 ms and then falls back; this side has no
/// fallback, so it waits longer.
pub const HELLO_TIMEOUT_MS: u64 = 10_000;

const CONTROL_ID: u32 = 0;
const CTL_HELLO: u8 = 1;
const CTL_WINDOW: u8 = 2;
const CTL_FC_ON: u8 = 3;
const CTL_SWINDOW: u8 = 4;
const HELLO_V2: u8 = 2;

/// One multiplexed frame.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Frame {
    /// "Forward my new stream `id` to `target`."
    Open { id: u32, target: String },
    /// `payload` belongs to stream `id`; id 0 carries control messages.
    Data { id: u32, payload: Vec<u8> },
    /// Without a reason a half-close, with one a reset.
    Close { id: u32, reason: Option<String> },
}

impl Frame {
    /// Append the wire bytes of this frame to `out`.
    pub fn encode_into(&self, out: &mut Vec<u8>) {
        match self {
            Frame::Open { id, target } => {
                let t = truncate(target, MAX_TARGET_WIRE_LEN).as_bytes();
                out.push(TAG_OPEN);
                out.extend_from_slice(&id.to_be_bytes());
                out.extend_from_slice(&(t.len() as u16).to_be_bytes());
                out.extend_from_slice(t);
            }
            Frame::Data { id, payload } => {
                out.push(TAG_DATA);
                out.extend_from_slice(&id.to_be_bytes());
                out.extend_from_slice(&(payload.len() as u32).to_be_bytes());
                out.extend_from_slice(payload);
            }
            Frame::Close { id, reason } => {
                let r = truncate(reason.as_deref().unwrap_or(""), MAX_TARGET_WIRE_LEN).as_bytes();
                out.push(TAG_CLOSE);
                out.extend_from_slice(&id.to_be_bytes());
                out.push(u8::from(reason.is_some()));
                out.extend_from_slice(&(r.len() as u16).to_be_bytes());
                out.extend_from_slice(r);
            }
        }
    }

    /// The wire bytes of this frame.
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::new();
        self.encode_into(&mut out);
        out
    }

    /// Parse one frame from the front of `buf`. `Ok(None)`: more bytes are needed. Every
    /// length is checked against its cap before anything is allocated.
    pub fn parse(buf: &[u8]) -> Result<Option<(Frame, usize)>, MuxError> {
        if buf.len() < 5 {
            return Ok(None);
        }
        let id = u32::from_be_bytes([buf[1], buf[2], buf[3], buf[4]]);
        let rest = &buf[5..];
        let string = |b: &[u8]| -> Result<Option<(String, usize)>, MuxError> {
            if b.len() < 2 {
                return Ok(None);
            }
            let n = u16::from_be_bytes([b[0], b[1]]) as usize;
            if n > MAX_TARGET_WIRE_LEN {
                return Err(MuxError::Malformed("frame string over its cap"));
            }
            if b.len() < 2 + n {
                return Ok(None);
            }
            let s = String::from_utf8(b[2..2 + n].to_vec()).map_err(|_| MuxError::Malformed("frame string is not utf8"))?;
            Ok(Some((s, 2 + n)))
        };
        match buf[0] {
            TAG_OPEN => Ok(string(rest)?.map(|(target, n)| (Frame::Open { id, target }, 5 + n))),
            TAG_DATA => {
                if rest.len() < 4 {
                    return Ok(None);
                }
                let n = u32::from_be_bytes([rest[0], rest[1], rest[2], rest[3]]) as usize;
                if n > MAX_DATA_FRAME_LEN {
                    return Err(MuxError::Malformed("data frame over its cap"));
                }
                if rest.len() < 4 + n {
                    return Ok(None);
                }
                Ok(Some((Frame::Data { id, payload: rest[4..4 + n].to_vec() }, 5 + 4 + n)))
            }
            TAG_CLOSE => {
                if rest.is_empty() {
                    return Ok(None);
                }
                let has_reason = rest[0] != 0;
                Ok(string(&rest[1..])?.map(|(text, n)| (Frame::Close { id, reason: has_reason.then_some(text) }, 5 + 1 + n)))
            }
            _ => Err(MuxError::Malformed("unknown frame tag")),
        }
    }
}

fn truncate(s: &str, max: usize) -> &str {
    if s.len() <= max {
        return s;
    }
    let mut end = max;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    &s[..end]
}

/// Why the multiplexer ended the session or refused a call.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MuxError {
    /// The peer's bytes are not a frame.
    Malformed(&'static str),
    /// The peer broke a rule of the flow control; the session cannot go on.
    Violation(&'static str),
    /// No `HELLO` from the peer: it runs without flow control, which this side requires.
    PeerWithoutFlowControl,
    /// Unacknowledged data and silence from the peer for [`SESSION_DEAD_AFTER_MS`].
    DeadPeer,
    /// The peer's `HELLO` has not arrived yet; ask again after the next bytes.
    NotReady,
    /// As many streams are open as this side allows.
    TooManyStreams,
    /// No such stream, or it is already closed in that direction.
    NoSuchStream,
    /// The target does not fit into an `Open` frame.
    TargetTooLong,
    /// The session ended earlier; nothing can be done on it.
    Ended,
    /// All stream ids of this session are used up; open a new session.
    IdsExhausted,
}

impl std::fmt::Display for MuxError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            MuxError::Malformed(w) => write!(f, "malformed forward frame: {w}"),
            MuxError::Violation(w) => write!(f, "forward protocol violation: {w}"),
            MuxError::PeerWithoutFlowControl => {
                f.write_str("the peer runs the forward without flow control, which the browser side requires")
            }
            MuxError::DeadPeer => f.write_str("unacknowledged data and no frame from the peer: the session is dead"),
            MuxError::NotReady => f.write_str("the forward session is not ready yet (no HELLO from the peer)"),
            MuxError::TooManyStreams => f.write_str("too many open streams"),
            MuxError::NoSuchStream => f.write_str("no such stream"),
            MuxError::TargetTooLong => f.write_str("forward target too long"),
            MuxError::Ended => f.write_str("the forward session has ended"),
            MuxError::IdsExhausted => f.write_str("stream ids used up; a new session is needed"),
        }
    }
}

impl std::error::Error for MuxError {}

/// What happened to a stream. Returned in order by [`Mux::take_events`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MuxEvent {
    /// Bytes from the peer. Report them with [`Mux::consumed`] once the application took them.
    Data { id: u32, payload: Vec<u8> },
    /// The peer finished sending on this stream (half-close). No more `Data` follows.
    End { id: u32 },
    /// The stream is gone in both directions. `reason` is the peer's (a refusal, a dial
    /// failure, an idle timeout) or this side's (a violation).
    Reset { id: u32, reason: String },
    /// The send queue of this stream fell below the low-water mark; more can be written.
    Writable { id: u32 },
}

struct Stream {
    /// Bytes this side may still send before a `WINDOW` from the peer.
    send_credit: usize,
    /// Written by the application, not yet framed.
    send_queue: VecDeque<Vec<u8>>,
    queued: usize,
    /// Half-close once the queue is empty.
    finish_when_drained: bool,
    /// This side sent its `Close`.
    local_closed: bool,
    /// The peer sent its `Close` without a reason.
    remote_closed: bool,
    /// Delivered to the application and not yet reported with [`Mux::consumed`].
    recv_pending: usize,
    /// Consumed and not yet reported to the peer in a `WINDOW`.
    recv_unreported: usize,
    /// The application was told the queue is full; tell it when it is not.
    wants_writable: bool,
}

/// Above this many queued bytes [`Mux::write`] reports the stream as congested.
pub const SEND_HIGH_WATER: usize = 256 * 1024;
const SEND_LOW_WATER: usize = 64 * 1024;

/// The initiate side of one forward session.
pub struct Mux {
    out: Vec<u8>,
    inbuf: Vec<u8>,
    events: VecDeque<MuxEvent>,
    streams: HashMap<u32, Stream>,
    /// Round-robin order of the streams with queued data.
    send_order: VecDeque<u32>,
    next_id: u32,
    max_streams: usize,
    started_ms: u64,
    /// `Some(v2)` once the peer's `HELLO` arrived.
    peer_hello: Option<bool>,
    /// The peer's session window and how much of it is unacknowledged. `None`: no window.
    send_window: Option<(usize, usize)>,
    /// Stream data received and not acknowledged with `SWINDOW`, and when the oldest arrived.
    recv_window: usize,
    recv_unacked: usize,
    recv_flush_at: Option<u64>,
    /// Since when data has been unacknowledged without any frame from the peer.
    unacked_since: Option<u64>,
    opened_any: bool,
    ended: Option<MuxError>,
}

impl Mux {
    /// A new session at time `now_ms` (any monotonic clock). `window` is the session window
    /// this side grants; `max_streams` the number of streams it opens at the same time. The
    /// `HELLO` is queued immediately.
    pub fn new(window: usize, max_streams: usize, now_ms: u64) -> Self {
        let window = window.clamp(SESSION_WINDOW_MIN, SESSION_WINDOW_MAX);
        let mut m = Self {
            out: Vec::new(),
            inbuf: Vec::new(),
            events: VecDeque::new(),
            streams: HashMap::new(),
            send_order: VecDeque::new(),
            next_id: 1,
            max_streams: max_streams.max(1),
            started_ms: now_ms,
            peer_hello: None,
            send_window: None,
            recv_window: window,
            recv_unacked: 0,
            recv_flush_at: None,
            unacked_since: None,
            opened_any: false,
            ended: None,
        };
        let mut p = vec![CTL_HELLO, b'C', b'F', b'C', HELLO_V2];
        p.extend_from_slice(&(window as u32).to_be_bytes());
        m.control(p);
        m
    }

    fn control(&mut self, payload: Vec<u8>) {
        Frame::Data { id: CONTROL_ID, payload }.encode_into(&mut self.out);
    }

    fn fail(&mut self, e: MuxError) -> MuxError {
        if self.ended.is_none() {
            self.ended = Some(e.clone());
            let ids: Vec<u32> = self.streams.keys().copied().collect();
            for id in ids {
                self.events.push_back(MuxEvent::Reset { id, reason: e.to_string() });
            }
            self.streams.clear();
            self.send_order.clear();
        }
        e
    }

    /// The error that ended the session, if it has ended.
    pub fn ended(&self) -> Option<&MuxError> {
        self.ended.as_ref()
    }

    /// True once the peer's `HELLO` arrived and streams can be opened.
    pub fn is_ready(&self) -> bool {
        self.peer_hello.is_some() && self.ended.is_none()
    }

    /// Number of streams that are not finished.
    pub fn open_streams(&self) -> usize {
        self.streams.len()
    }

    /// Bytes to encrypt and send, in order. Empty if there is nothing.
    pub fn take_outgoing(&mut self) -> Vec<u8> {
        std::mem::take(&mut self.out)
    }

    /// True if [`Mux::take_outgoing`] would return something.
    pub fn has_outgoing(&self) -> bool {
        !self.out.is_empty()
    }

    /// What happened since the last call.
    pub fn take_events(&mut self) -> Vec<MuxEvent> {
        self.events.drain(..).collect()
    }

    /// Open a stream to `target`. The peer answers with data or with a reset that carries the
    /// reason (not allowed, dial failed).
    pub fn open(&mut self, target: &str) -> Result<u32, MuxError> {
        if let Some(e) = &self.ended {
            return Err(e.clone());
        }
        if self.peer_hello.is_none() {
            return Err(MuxError::NotReady);
        }
        if target.len() > MAX_TARGET_WIRE_LEN {
            return Err(MuxError::TargetTooLong);
        }
        if self.streams.len() >= self.max_streams {
            return Err(MuxError::TooManyStreams);
        }
        if self.next_id == u32::MAX {
            return Err(MuxError::IdsExhausted);
        }
        let id = self.next_id;
        self.next_id += 1;
        self.opened_any = true;
        let mut p = vec![CTL_FC_ON];
        p.extend_from_slice(&id.to_be_bytes());
        self.control(p);
        Frame::Open { id, target: target.to_string() }.encode_into(&mut self.out);
        self.streams.insert(
            id,
            Stream {
                send_credit: FC_WINDOW,
                send_queue: VecDeque::new(),
                queued: 0,
                finish_when_drained: false,
                local_closed: false,
                remote_closed: false,
                recv_pending: 0,
                recv_unreported: 0,
                wants_writable: false,
            },
        );
        Ok(id)
    }

    /// Queue `data` on stream `id`. Returns `true` if the stream is congested: the caller
    /// should wait for [`MuxEvent::Writable`] before writing more (it may write anyway; the
    /// queue is the caller's memory).
    pub fn write(&mut self, id: u32, data: &[u8]) -> Result<bool, MuxError> {
        if let Some(e) = &self.ended {
            return Err(e.clone());
        }
        let s = self.streams.get_mut(&id).ok_or(MuxError::NoSuchStream)?;
        if s.local_closed || s.finish_when_drained {
            return Err(MuxError::NoSuchStream);
        }
        if !data.is_empty() {
            if s.send_queue.is_empty() {
                self.send_order.push_back(id);
            }
            s.send_queue.push_back(data.to_vec());
            s.queued += data.len();
        }
        self.pump();
        let s = match self.streams.get_mut(&id) {
            Some(s) => s,
            None => return Ok(false),
        };
        let congested = s.queued > SEND_HIGH_WATER;
        if congested {
            s.wants_writable = true;
        }
        Ok(congested)
    }

    /// Half-close stream `id`: everything queued is still sent, then the peer is told that
    /// this side is done. The peer's data keeps arriving until its own end.
    pub fn finish(&mut self, id: u32) -> Result<(), MuxError> {
        let s = self.streams.get_mut(&id).ok_or(MuxError::NoSuchStream)?;
        if !s.local_closed {
            s.finish_when_drained = true;
        }
        self.pump();
        Ok(())
    }

    /// Reset stream `id`: drop what is queued and tell the peer to drop the stream. No event
    /// is emitted for it; unknown ids are ignored.
    pub fn reset(&mut self, id: u32) {
        if self.streams.remove(&id).is_some() {
            self.send_order.retain(|x| *x != id);
            Frame::Close { id, reason: Some(CLOSE_REASON_ABORT.to_string()) }.encode_into(&mut self.out);
        }
    }

    /// The application took `bytes` of the data delivered for stream `id`. This is what
    /// returns credit to the peer; a stream whose data is not consumed stops after
    /// [`FC_WINDOW`] bytes, without holding up the others.
    pub fn consumed(&mut self, id: u32, bytes: usize) {
        let Some(s) = self.streams.get_mut(&id) else { return };
        let bytes = bytes.min(s.recv_pending);
        s.recv_pending -= bytes;
        s.recv_unreported += bytes;
        // After the peer's half-close it sends nothing more, so it needs no credit.
        if s.recv_unreported >= FC_WINDOW / 2 && !s.remote_closed {
            let n = std::mem::take(&mut s.recv_unreported) as u32;
            let mut p = vec![CTL_WINDOW];
            p.extend_from_slice(&id.to_be_bytes());
            p.extend_from_slice(&n.to_be_bytes());
            self.control(p);
        }
        self.reap(id);
    }

    /// Remove a stream that is finished in both directions and fully consumed.
    fn reap(&mut self, id: u32) {
        if let Some(s) = self.streams.get(&id) {
            if s.local_closed && s.remote_closed && s.recv_pending == 0 {
                self.streams.remove(&id);
            }
        }
    }

    /// Move queued data into frames, as far as the credit of each stream and the peer's
    /// session window allow. One chunk per stream and round, so no stream starves another.
    fn pump(&mut self) {
        if self.ended.is_some() {
            return;
        }
        let mut blocked = 0usize;
        while blocked < self.send_order.len() {
            let Some(id) = self.send_order.pop_front() else { break };
            let Some(s) = self.streams.get_mut(&id) else { continue };
            let Some(front) = s.send_queue.front_mut() else { continue };
            let mut n = front.len().min(DATA_CHUNK_LEN).min(s.send_credit);
            if let Some((cap, unacked)) = self.send_window {
                n = n.min(cap.saturating_sub(unacked));
            }
            if n == 0 {
                self.send_order.push_back(id);
                blocked += 1;
                continue;
            }
            blocked = 0;
            let payload: Vec<u8> = if n == front.len() {
                s.send_queue.pop_front().expect("front exists")
            } else {
                front.drain(..n).collect()
            };
            s.send_credit -= n;
            s.queued -= n;
            if let Some((_, unacked)) = &mut self.send_window {
                *unacked += n;
            }
            if s.wants_writable && s.queued <= SEND_LOW_WATER {
                s.wants_writable = false;
                self.events.push_back(MuxEvent::Writable { id });
            }
            if !s.send_queue.is_empty() {
                self.send_order.push_back(id);
            }
            Frame::Data { id, payload }.encode_into(&mut self.out);
        }
        // Half-closes whose queue has drained.
        let done: Vec<u32> = self
            .streams
            .iter()
            .filter(|(_, s)| s.finish_when_drained && !s.local_closed && s.send_queue.is_empty())
            .map(|(id, _)| *id)
            .collect();
        for id in done {
            if let Some(s) = self.streams.get_mut(&id) {
                s.local_closed = true;
                s.finish_when_drained = false;
            }
            Frame::Close { id, reason: None }.encode_into(&mut self.out);
            self.reap(id);
        }
    }

    /// Feed bytes the Noise session decrypted. An error ends the session: every stream gets a
    /// [`MuxEvent::Reset`] and every later call fails with the same error.
    pub fn on_plaintext(&mut self, bytes: &[u8], now_ms: u64) -> Result<(), MuxError> {
        if let Some(e) = &self.ended {
            return Err(e.clone());
        }
        self.inbuf.extend_from_slice(bytes);
        let mut at = 0;
        loop {
            match Frame::parse(&self.inbuf[at..]) {
                Ok(Some((frame, used))) => {
                    at += used;
                    // Any frame shows the peer is alive.
                    self.unacked_since = None;
                    if let Err(e) = self.on_frame(frame, now_ms) {
                        self.inbuf.clear();
                        return Err(self.fail(e));
                    }
                }
                Ok(None) => break,
                Err(e) => {
                    self.inbuf.clear();
                    return Err(self.fail(e));
                }
            }
        }
        self.inbuf.drain(..at);
        self.pump();
        Ok(())
    }

    fn on_frame(&mut self, frame: Frame, now_ms: u64) -> Result<(), MuxError> {
        match frame {
            Frame::Data { id: CONTROL_ID, payload } => self.on_control(&payload),
            Frame::Data { id, payload } => {
                // Acknowledged when read, also if the stream is gone: one slow or reset
                // stream must not hold the session's window.
                if self.peer_hello == Some(true) && !payload.is_empty() {
                    self.recv_unacked += payload.len();
                    if self.recv_unacked >= self.recv_window / 4 {
                        self.flush_ack();
                    } else if self.recv_flush_at.is_none() {
                        self.recv_flush_at = Some(now_ms + SESSION_ACK_DELAY_MS);
                    }
                }
                let Some(s) = self.streams.get_mut(&id) else { return Ok(()) };
                if s.remote_closed {
                    return Ok(());
                }
                if s.recv_pending + s.recv_unreported + payload.len() > FC_WINDOW {
                    // The peer sent more than its credit: reset this stream, keep the session.
                    self.streams.remove(&id);
                    self.send_order.retain(|x| *x != id);
                    Frame::Close { id, reason: Some(CLOSE_REASON_ABORT.to_string()) }.encode_into(&mut self.out);
                    self.events.push_back(MuxEvent::Reset { id, reason: "the peer exceeded its credit".into() });
                    return Ok(());
                }
                s.recv_pending += payload.len();
                self.events.push_back(MuxEvent::Data { id, payload });
                Ok(())
            }
            Frame::Close { id, reason: Some(reason) } => {
                if self.streams.remove(&id).is_some() {
                    self.send_order.retain(|x| *x != id);
                    self.events.push_back(MuxEvent::Reset { id, reason });
                }
                Ok(())
            }
            Frame::Close { id, reason: None } => {
                if let Some(s) = self.streams.get_mut(&id) {
                    if !s.remote_closed {
                        s.remote_closed = true;
                        self.events.push_back(MuxEvent::End { id });
                    }
                    self.reap(id);
                }
                Ok(())
            }
            // Only the initiate side opens streams.
            Frame::Open { .. } => Ok(()),
        }
    }

    fn on_control(&mut self, p: &[u8]) -> Result<(), MuxError> {
        let be = |b: &[u8]| u32::from_be_bytes([b[0], b[1], b[2], b[3]]);
        match p {
            [CTL_HELLO, b'C', b'F', b'C', v, rest @ ..] => {
                let window = (*v >= HELLO_V2 && rest.len() >= 4).then(|| be(&rest[..4]));
                // The window counts from the first stream byte on, so only a HELLO before the
                // first Open sets it (both ends then count the same bytes).
                if self.peer_hello.is_none() && !self.opened_any {
                    let w = (window.unwrap_or(0) as usize).min(SESSION_WINDOW_MAX);
                    if w != 0 && w < SESSION_WINDOW_MIN {
                        return Err(MuxError::Violation("session window below its minimum"));
                    }
                    self.send_window = (w != 0).then_some((w, 0));
                }
                if self.peer_hello.is_none() {
                    self.peer_hello = Some(window.is_some());
                }
                Ok(())
            }
            [CTL_WINDOW, rest @ ..] if rest.len() >= 8 => {
                let (id, bytes) = (be(&rest[..4]), be(&rest[4..8]) as usize);
                if let Some(s) = self.streams.get_mut(&id) {
                    if bytes > FC_WINDOW - s.send_credit {
                        // Credit beyond the window: reset the stream, keep the session.
                        self.streams.remove(&id);
                        self.send_order.retain(|x| *x != id);
                        Frame::Close { id, reason: Some(CLOSE_REASON_ABORT.to_string()) }.encode_into(&mut self.out);
                        self.events
                            .push_back(MuxEvent::Reset { id, reason: "the peer granted credit beyond the window".into() });
                    } else {
                        s.send_credit += bytes;
                    }
                }
                Ok(())
            }
            [CTL_SWINDOW, rest @ ..] if rest.len() >= 4 => {
                let bytes = be(&rest[..4]) as usize;
                if let Some((_, unacked)) = &mut self.send_window {
                    if bytes > *unacked {
                        return Err(MuxError::Violation("acknowledged more than was sent"));
                    }
                    *unacked -= bytes;
                }
                Ok(())
            }
            // FC_ON is the initiate side's message; unknown control messages are ignored.
            _ => Ok(()),
        }
    }

    fn flush_ack(&mut self) {
        self.recv_flush_at = None;
        let n = std::mem::take(&mut self.recv_unacked);
        if n > 0 {
            let mut p = vec![CTL_SWINDOW];
            p.extend_from_slice(&(n as u32).to_be_bytes());
            self.control(p);
        }
    }

    /// Run the timers. Call it at [`Mux::next_tick_ms`], or simply every 50 ms.
    pub fn on_tick(&mut self, now_ms: u64) -> Result<(), MuxError> {
        if let Some(e) = &self.ended {
            return Err(e.clone());
        }
        if self.peer_hello.is_none() && now_ms.saturating_sub(self.started_ms) >= HELLO_TIMEOUT_MS {
            return Err(self.fail(MuxError::PeerWithoutFlowControl));
        }
        if self.recv_flush_at.is_some_and(|at| now_ms >= at) {
            self.flush_ack();
        }
        match self.send_window {
            Some((_, unacked)) if unacked > 0 => {
                let since = *self.unacked_since.get_or_insert(now_ms);
                if now_ms.saturating_sub(since) >= SESSION_DEAD_AFTER_MS {
                    return Err(self.fail(MuxError::DeadPeer));
                }
            }
            _ => self.unacked_since = None,
        }
        Ok(())
    }

    /// When [`Mux::on_tick`] has something to do next, if a delayed acknowledgement is due.
    pub fn next_tick_ms(&self) -> Option<u64> {
        self.recv_flush_at
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hello(window: u32) -> Vec<u8> {
        let mut p = vec![CTL_HELLO, b'C', b'F', b'C', HELLO_V2];
        p.extend_from_slice(&window.to_be_bytes());
        Frame::Data { id: 0, payload: p }.encode()
    }

    fn frames(mut bytes: &[u8]) -> Vec<Frame> {
        let mut out = Vec::new();
        while let Some((f, n)) = Frame::parse(bytes).unwrap() {
            out.push(f);
            bytes = &bytes[n..];
        }
        assert!(bytes.is_empty(), "trailing bytes");
        out
    }

    /// The frames without the session-level acknowledgements of received data.
    fn without_session_acks(bytes: &[u8]) -> Vec<Frame> {
        frames(bytes)
            .into_iter()
            .filter(|f| !matches!(f, Frame::Data { id: 0, payload } if payload.first() == Some(&CTL_SWINDOW)))
            .collect()
    }

    fn ready(window: u32) -> Mux {
        let mut m = Mux::new(SESSION_WINDOW, 16, 0);
        let first = frames(&m.take_outgoing());
        assert_eq!(
            first,
            vec![Frame::Data { id: 0, payload: vec![1, b'C', b'F', b'C', 2, 0, 4, 0, 0] }],
            "the HELLO is the first frame and grants 256 KiB"
        );
        m.on_plaintext(&hello(window), 1).unwrap();
        m
    }

    #[test]
    fn frames_have_the_native_wire_form() {
        // The bytes native/src/channel_run/forward_wire.rs writes for the same frames.
        assert_eq!(Frame::Open { id: 7, target: "ab".into() }.encode(), [1, 0, 0, 0, 7, 0, 2, b'a', b'b']);
        assert_eq!(Frame::Data { id: 258, payload: vec![9, 8] }.encode(), [2, 0, 0, 1, 2, 0, 0, 0, 2, 9, 8]);
        assert_eq!(Frame::Close { id: 1, reason: None }.encode(), [3, 0, 0, 0, 1, 0, 0, 0]);
        assert_eq!(Frame::Close { id: 1, reason: Some("x".into()) }.encode(), [3, 0, 0, 0, 1, 1, 0, 1, b'x']);
        // An empty reason is still a reason (a reset), told apart by the flag byte.
        assert_eq!(
            Frame::parse(&[3, 0, 0, 0, 1, 1, 0, 0]).unwrap().unwrap().0,
            Frame::Close { id: 1, reason: Some(String::new()) }
        );
    }

    #[test]
    fn parser_waits_for_complete_frames_and_rejects_hostile_lengths() {
        let f = Frame::Data { id: 3, payload: vec![5; 100] }.encode();
        for cut in 0..f.len() {
            assert_eq!(Frame::parse(&f[..cut]).unwrap(), None, "cut at {cut}");
        }
        assert_eq!(Frame::parse(&f).unwrap().unwrap().1, f.len());
        assert!(matches!(Frame::parse(&[9, 0, 0, 0, 1]), Err(MuxError::Malformed(_))), "unknown tag");
        assert!(matches!(Frame::parse(&[2, 0, 0, 0, 1, 0, 0x10, 0, 1]), Err(MuxError::Malformed(_))), "data over 1 MiB");
        assert!(matches!(Frame::parse(&[1, 0, 0, 0, 1, 0xff, 0xff]), Err(MuxError::Malformed(_))), "target over cap");
        assert!(matches!(Frame::parse(&[1, 0, 0, 0, 1, 0, 1, 0xff]), Err(MuxError::Malformed(_))), "not utf8");
    }

    #[test]
    fn open_waits_for_the_hello_and_announces_credit_first() {
        let mut m = Mux::new(SESSION_WINDOW, 16, 0);
        m.take_outgoing();
        assert_eq!(m.open("web"), Err(MuxError::NotReady));
        m.on_plaintext(&hello(262144), 1).unwrap();
        let id = m.open("web").unwrap();
        assert_eq!(id, 1);
        assert_eq!(
            frames(&m.take_outgoing()),
            vec![
                Frame::Data { id: 0, payload: vec![CTL_FC_ON, 0, 0, 0, 1] },
                Frame::Open { id: 1, target: "web".into() }
            ]
        );
        assert_eq!(m.open("web").unwrap(), 2, "ids count up and are never reused");
    }

    #[test]
    fn a_peer_without_hello_is_an_error_not_a_fallback() {
        let mut m = Mux::new(SESSION_WINDOW, 16, 0);
        assert!(m.on_tick(HELLO_TIMEOUT_MS - 1).is_ok());
        assert_eq!(m.on_tick(HELLO_TIMEOUT_MS), Err(MuxError::PeerWithoutFlowControl));
        assert_eq!(m.open("web"), Err(MuxError::PeerWithoutFlowControl));
    }

    #[test]
    fn sending_respects_stream_credit_and_returns_with_window() {
        let mut m = ready(0); // no session window, only the credit per stream
        let id = m.open("web").unwrap();
        m.take_outgoing();
        let congested = m.write(id, &vec![7u8; FC_WINDOW + 1000]).unwrap();
        assert!(!congested, "1000 bytes queued is below the high-water mark");
        let sent: usize = frames(&m.take_outgoing())
            .iter()
            .map(|f| match f {
                Frame::Data { id: 1, payload } => {
                    assert!(payload.len() <= DATA_CHUNK_LEN);
                    payload.len()
                }
                other => panic!("unexpected {other:?}"),
            })
            .sum();
        assert_eq!(sent, FC_WINDOW, "exactly the credit, not a byte more");
        // The peer consumed half a window and says so.
        let mut p = vec![CTL_WINDOW];
        p.extend_from_slice(&1u32.to_be_bytes());
        p.extend_from_slice(&(FC_WINDOW as u32 / 2).to_be_bytes());
        m.on_plaintext(&Frame::Data { id: 0, payload: p }.encode(), 2).unwrap();
        let more: usize = frames(&m.take_outgoing())
            .iter()
            .map(|f| match f {
                Frame::Data { payload, .. } => payload.len(),
                _ => 0,
            })
            .sum();
        assert_eq!(more, 1000);
    }

    #[test]
    fn credit_beyond_the_window_resets_the_stream_only() {
        let mut m = ready(0);
        let a = m.open("web").unwrap();
        let b = m.open("web").unwrap();
        m.take_outgoing();
        let mut p = vec![CTL_WINDOW];
        p.extend_from_slice(&a.to_be_bytes());
        p.extend_from_slice(&1u32.to_be_bytes());
        m.on_plaintext(&Frame::Data { id: 0, payload: p }.encode(), 2).unwrap();
        assert_eq!(
            m.take_events(),
            vec![MuxEvent::Reset { id: a, reason: "the peer granted credit beyond the window".into() }]
        );
        assert_eq!(frames(&m.take_outgoing()), vec![Frame::Close { id: a, reason: Some("abort".into()) }]);
        assert!(m.write(b, b"x").is_ok(), "the other stream lives on");
    }

    #[test]
    fn sending_respects_the_session_window_across_streams() {
        let mut m = ready(SESSION_WINDOW_MIN as u32); // 64 KiB for all streams together
        let a = m.open("web").unwrap();
        let b = m.open("web").unwrap();
        m.take_outgoing();
        m.write(a, &vec![1u8; 60_000]).unwrap();
        m.write(b, &vec![2u8; 60_000]).unwrap();
        let mut per = HashMap::new();
        for f in frames(&m.take_outgoing()) {
            if let Frame::Data { id, payload } = f {
                *per.entry(id).or_insert(0usize) += payload.len();
            }
        }
        assert_eq!(per.values().sum::<usize>(), SESSION_WINDOW_MIN, "never more unacknowledged than the window");
        assert!(per[&b] > 0, "the second stream is not starved by the first: {per:?}");
        // Acknowledging more than was sent is a violation of the session.
        let mut p = vec![CTL_SWINDOW];
        p.extend_from_slice(&(SESSION_WINDOW_MIN as u32 + 1).to_be_bytes());
        let err = m.on_plaintext(&Frame::Data { id: 0, payload: p }.encode(), 3).unwrap_err();
        assert_eq!(err, MuxError::Violation("acknowledged more than was sent"));
        assert_eq!(m.take_events().len(), 2, "both streams are reset when the session ends");
    }

    #[test]
    fn an_acknowledgement_releases_the_session_window() {
        let mut m = ready(SESSION_WINDOW_MIN as u32);
        let a = m.open("web").unwrap();
        m.take_outgoing();
        m.write(a, &vec![1u8; SESSION_WINDOW_MIN + 5000]).unwrap();
        assert_eq!(m.take_outgoing().len(), SESSION_WINDOW_MIN + 4 * 9);
        let mut p = vec![CTL_SWINDOW];
        p.extend_from_slice(&5000u32.to_be_bytes());
        m.on_plaintext(&Frame::Data { id: 0, payload: p }.encode(), 3).unwrap();
        assert_eq!(m.take_outgoing().len(), 5000 + 9);
    }

    #[test]
    fn received_data_is_acknowledged_at_a_quarter_window_or_after_the_delay() {
        let mut m = ready(262144);
        let id = m.open("web").unwrap();
        m.take_outgoing();
        m.on_plaintext(&Frame::Data { id, payload: vec![0; 1000] }.encode(), 10).unwrap();
        assert!(!m.has_outgoing(), "below a quarter of the window nothing is sent at once");
        assert_eq!(m.next_tick_ms(), Some(10 + SESSION_ACK_DELAY_MS));
        m.on_tick(10 + SESSION_ACK_DELAY_MS).unwrap();
        assert_eq!(frames(&m.take_outgoing()), vec![Frame::Data { id: 0, payload: vec![CTL_SWINDOW, 0, 0, 3, 232] }]);
        // A quarter of the window (64 KiB) at once is acknowledged immediately.
        for _ in 0..4 {
            m.on_plaintext(&Frame::Data { id, payload: vec![0; 16384] }.encode(), 200).unwrap();
        }
        assert_eq!(frames(&m.take_outgoing()), vec![Frame::Data { id: 0, payload: vec![CTL_SWINDOW, 0, 1, 0, 0] }]);
        // Data for a stream that is gone is acknowledged too.
        m.on_plaintext(&Frame::Data { id: 99, payload: vec![0; 10] }.encode(), 300).unwrap();
        m.on_tick(300 + SESSION_ACK_DELAY_MS).unwrap();
        assert_eq!(frames(&m.take_outgoing()), vec![Frame::Data { id: 0, payload: vec![CTL_SWINDOW, 0, 0, 0, 10] }]);
    }

    #[test]
    fn consumed_data_returns_credit_at_half_a_window() {
        let mut m = ready(0);
        let id = m.open("web").unwrap();
        m.take_outgoing();
        for _ in 0..8 {
            m.on_plaintext(&Frame::Data { id, payload: vec![0; 16384] }.encode(), 10).unwrap();
        }
        assert_eq!(m.take_events().len(), 8);
        // The session acknowledgements (receipt) are not the stream credit (consumption).
        assert_eq!(without_session_acks(&m.take_outgoing()), vec![]);
        m.consumed(id, 8 * 16384 - 1);
        assert!(!m.has_outgoing(), "one byte short of half a window");
        m.consumed(id, 1);
        assert_eq!(
            frames(&m.take_outgoing()),
            vec![Frame::Data { id: 0, payload: vec![CTL_WINDOW, 0, 0, 0, 1, 0, 2, 0, 0] }]
        );
    }

    #[test]
    fn a_peer_that_exceeds_its_credit_loses_the_stream() {
        let mut m = ready(0);
        let id = m.open("web").unwrap();
        m.take_outgoing();
        for _ in 0..16 {
            m.on_plaintext(&Frame::Data { id, payload: vec![0; 16384] }.encode(), 10).unwrap();
        }
        m.take_events();
        // Nothing consumed: the 256 KiB are used up, one more byte is a violation.
        m.on_plaintext(&Frame::Data { id, payload: vec![0; 1] }.encode(), 11).unwrap();
        assert_eq!(m.take_events(), vec![MuxEvent::Reset { id, reason: "the peer exceeded its credit".into() }]);
        assert_eq!(without_session_acks(&m.take_outgoing()), vec![Frame::Close { id, reason: Some("abort".into()) }]);
    }

    #[test]
    fn half_close_and_reset_follow_the_native_meaning() {
        let mut m = ready(0);
        let id = m.open("web").unwrap();
        m.take_outgoing();
        m.write(id, b"GET / HTTP/1.1\r\n\r\n").unwrap();
        m.finish(id).unwrap();
        let out = frames(&m.take_outgoing());
        assert_eq!(out.last(), Some(&Frame::Close { id, reason: None }), "a half-close carries no reason");
        assert_eq!(m.write(id, b"more"), Err(MuxError::NoSuchStream));
        m.on_plaintext(&Frame::Data { id, payload: b"ok".to_vec() }.encode(), 5).unwrap();
        m.on_plaintext(&Frame::Close { id, reason: None }.encode(), 6).unwrap();
        assert_eq!(m.take_events(), vec![MuxEvent::Data { id, payload: b"ok".to_vec() }, MuxEvent::End { id }]);
        assert_eq!(m.open_streams(), 1, "kept until the application consumed the data");
        m.consumed(id, 2);
        assert_eq!(m.open_streams(), 0);

        // A Close with a reason is a reset and reports the reason (a refusal, a dial failure).
        let id = m.open("nope").unwrap();
        m.take_outgoing();
        m.on_plaintext(&Frame::Close { id, reason: Some("target not allowed".into()) }.encode(), 7).unwrap();
        assert_eq!(m.take_events(), vec![MuxEvent::Reset { id, reason: "target not allowed".into() }]);
        assert_eq!(m.open_streams(), 0);

        // A local reset tells the peer and emits nothing.
        let id = m.open("web").unwrap();
        m.take_outgoing();
        m.reset(id);
        assert_eq!(frames(&m.take_outgoing()), vec![Frame::Close { id, reason: Some("abort".into()) }]);
        assert!(m.take_events().is_empty());
    }

    #[test]
    fn stream_limit_and_writable_event() {
        let mut m = Mux::new(SESSION_WINDOW, 2, 0);
        m.on_plaintext(&hello(0), 1).unwrap();
        let a = m.open("web").unwrap();
        m.open("web").unwrap();
        assert_eq!(m.open("web"), Err(MuxError::TooManyStreams));
        m.take_outgoing();
        // More than credit + high-water mark: the stream reports congestion.
        assert!(m.write(a, &vec![0u8; FC_WINDOW + SEND_HIGH_WATER + 1]).unwrap());
        m.take_outgoing();
        let mut p = vec![CTL_WINDOW];
        p.extend_from_slice(&a.to_be_bytes());
        p.extend_from_slice(&(FC_WINDOW as u32).to_be_bytes());
        m.on_plaintext(&Frame::Data { id: 0, payload: p }.encode(), 2).unwrap();
        assert_eq!(m.take_events(), vec![MuxEvent::Writable { id: a }]);
    }

    #[test]
    fn a_silent_peer_with_unacknowledged_data_ends_the_session() {
        let mut m = ready(262144);
        let id = m.open("web").unwrap();
        m.write(id, b"hello").unwrap();
        m.take_outgoing();
        m.on_tick(1000).unwrap();
        m.on_tick(1000 + SESSION_DEAD_AFTER_MS - 1).unwrap();
        assert_eq!(m.on_tick(1000 + SESSION_DEAD_AFTER_MS), Err(MuxError::DeadPeer));
        assert_eq!(m.take_events(), vec![MuxEvent::Reset { id, reason: MuxError::DeadPeer.to_string() }]);
    }

    #[test]
    fn a_late_hello_does_not_change_the_window() {
        let mut m = ready(0);
        m.open("web").unwrap();
        m.on_plaintext(&hello(SESSION_WINDOW_MIN as u32), 5).unwrap();
        let id = m.open("web").unwrap();
        m.take_outgoing();
        m.write(id, &vec![0u8; 100_000]).unwrap();
        assert_eq!(m.take_outgoing().len(), 100_000 + 7 * 9, "no session window: only the credit limits");
    }

    #[test]
    fn frames_split_across_reads_are_reassembled() {
        let mut m = ready(0);
        let id = m.open("web").unwrap();
        let mut wire = Frame::Data { id, payload: b"abc".to_vec() }.encode();
        wire.extend(Frame::Data { id, payload: b"def".to_vec() }.encode());
        for b in &wire {
            m.on_plaintext(&[*b], 9).unwrap();
        }
        assert_eq!(
            m.take_events(),
            vec![MuxEvent::Data { id, payload: b"abc".to_vec() }, MuxEvent::Data { id, payload: b"def".to_vec() }]
        );
    }
}
