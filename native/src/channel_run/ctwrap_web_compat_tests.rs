//! The browser's forward mux (`ct_agent_wasm::wrap::mux`, the code the ct-wrap service worker
//! runs) against this crate's forward accept engine -- the real one, not a model of it.
//!
//! The browser side is a separate implementation of the wire in `forward_wire.rs` (it cannot
//! link tokio). These tests are what keeps the two from drifting: the HELLO exchange, stream
//! credit and session window in both directions, half-close, reset, refusal, and that the
//! browser never reuses a stream id. The Noise layer is left out on purpose; the mux bytes are
//! what both sides exchange inside it.

use std::net::SocketAddr;
use std::time::{Duration, Instant};

use ct_agent_wasm::wrap::mux::{Mux, MuxEvent, SESSION_WINDOW};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

use super::forward_stream;
use super::service_calls::LocalDuplex;

/// A TCP service that echoes every connection until the client's EOF and then closes.
async fn echo_service() -> SocketAddr {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            tokio::spawn(async move {
                let (mut rd, mut wr) = stream.split();
                let _ = tokio::io::copy(&mut rd, &mut wr).await;
                let _ = wr.shutdown().await;
            });
        }
    });
    addr
}

struct Browser {
    mux: Mux,
    engine: LocalDuplex,
    start: Instant,
    events: Vec<MuxEvent>,
}

impl Browser {
    fn new(target: &SocketAddr) -> Browser {
        let engine =
            forward_stream::forward_accept_local_with(Some(target.to_string()), None, 256, Duration::from_secs(60), true);
        Browser { mux: Mux::new(SESSION_WINDOW, 64, 0), engine, start: Instant::now(), events: Vec::new() }
    }

    fn now(&self) -> u64 {
        self.start.elapsed().as_millis() as u64
    }

    /// Exchange bytes with the engine until `done`, as the service worker's event loop does.
    /// Received data is reported as consumed at once.
    async fn drive(&mut self, what: &str, mut done: impl FnMut(&mut Browser) -> bool) {
        let deadline = Instant::now() + Duration::from_secs(20);
        let mut buf = vec![0u8; 64 * 1024];
        loop {
            let out = self.mux.take_outgoing();
            if !out.is_empty() {
                self.engine.write_all(&out).await.unwrap();
            }
            for event in self.mux.take_events() {
                if let MuxEvent::Data { id, payload } = &event {
                    self.mux.consumed(*id, payload.len());
                }
                self.events.push(event);
            }
            if self.mux.has_outgoing() {
                continue;
            }
            if done(self) {
                return;
            }
            assert!(Instant::now() < deadline, "timed out waiting for: {what}");
            match tokio::time::timeout(Duration::from_millis(20), self.engine.read(&mut buf)).await {
                Ok(Ok(0)) => panic!("the accept engine ended the session while waiting for: {what}"),
                Ok(Ok(n)) => {
                    let now = self.now();
                    self.mux.on_plaintext(&buf[..n], now).unwrap_or_else(|e| panic!("{what}: {e}"));
                }
                Ok(Err(e)) => panic!("{what}: {e}"),
                Err(_elapsed) => {}
            }
            let now = self.now();
            self.mux.on_tick(now).unwrap_or_else(|e| panic!("{what}: {e}"));
        }
    }

    fn data_of(&self, stream: u32) -> Vec<u8> {
        let mut out = Vec::new();
        for event in &self.events {
            if let MuxEvent::Data { id, payload } = event {
                if *id == stream {
                    out.extend_from_slice(payload);
                }
            }
        }
        out
    }

    fn ended(&self, stream: u32) -> bool {
        self.events.iter().any(|e| matches!(e, MuxEvent::End { id } if *id == stream))
    }

    fn reset_reason(&self, stream: u32) -> Option<&str> {
        self.events.iter().find_map(|e| match e {
            MuxEvent::Reset { id, reason } if *id == stream => Some(reason.as_str()),
            _ => None,
        })
    }
}

#[tokio::test]
async fn the_browser_mux_and_the_accept_engine_agree_on_hello_credit_and_half_close() {
    let service = echo_service().await;
    let mut b = Browser::new(&service);
    b.drive("the engine's HELLO", |b| b.mux.is_ready()).await;

    // 3 MiB there and back on one stream: twelve stream windows and twelve session windows
    // in each direction, so every kind of credit has to flow for this to finish.
    let id = b.mux.open(&service.to_string()).unwrap();
    let body: Vec<u8> = (0..3 * 1024 * 1024u32).map(|i| (i % 251) as u8).collect();
    b.mux.write(id, &body).unwrap();
    b.mux.finish(id).unwrap();
    b.drive("the echo of 3 MiB and the engine's half-close", |b| b.ended(id)).await;
    assert_eq!(b.data_of(id).len(), body.len());
    assert!(b.data_of(id) == body, "the echo is the bytes that were sent, in order");
    assert_eq!(b.reset_reason(id), None);
    b.drive("the stream is forgotten", |b| b.mux.open_streams() == 0).await;
}

#[tokio::test]
async fn streams_in_parallel_do_not_mix_and_ids_are_never_reused() {
    let service = echo_service().await;
    let mut b = Browser::new(&service);
    b.drive("the engine's HELLO", |b| b.mux.is_ready()).await;
    let mut ids = Vec::new();
    for n in 0..24u8 {
        let id = b.mux.open(&service.to_string()).unwrap();
        b.mux.write(id, &vec![n; 40_000]).unwrap();
        b.mux.finish(id).unwrap();
        ids.push(id);
    }
    let all = ids.clone();
    b.drive("24 echoes", move |b| all.iter().all(|id| b.ended(*id))).await;
    for (n, id) in ids.iter().enumerate() {
        assert!(b.data_of(*id) == vec![n as u8; 40_000], "stream {id} carries its own bytes");
    }
    // The engine ends the session on an Open for an id it has seen; the browser never sends one.
    let next = b.mux.open(&service.to_string()).unwrap();
    assert!(ids.iter().all(|id| *id < next), "a new stream gets a new id: {next} after {ids:?}");
    b.mux.write(next, b"again").unwrap();
    b.mux.finish(next).unwrap();
    b.drive("one more echo on the same session", |b| b.ended(next)).await;
    assert_eq!(b.data_of(next), b"again");
}

#[tokio::test]
async fn a_reset_and_a_refused_target_end_the_stream_and_leave_the_session_alone() {
    let service = echo_service().await;
    let mut b = Browser::new(&service);
    b.drive("the engine's HELLO", |b| b.mux.is_ready()).await;

    // A target the accept side does not expose.
    let refused = b.mux.open("127.0.0.1:9").unwrap();
    b.drive("the refusal", |b| b.reset_reason(refused).is_some()).await;
    assert!(b.data_of(refused).is_empty());

    // A stream the browser resets in the middle (the page navigated away).
    let aborted = b.mux.open(&service.to_string()).unwrap();
    b.mux.write(aborted, b"partial").unwrap();
    b.drive("the first echo", |b| b.data_of(aborted) == b"partial").await;
    b.mux.reset(aborted);

    // The session carries on.
    let id = b.mux.open(&service.to_string()).unwrap();
    b.mux.write(id, b"still here").unwrap();
    b.mux.finish(id).unwrap();
    b.drive("an echo after refusal and reset", |b| b.ended(id)).await;
    assert_eq!(b.data_of(id), b"still here");
    assert!(b.mux.ended().is_none());
}
