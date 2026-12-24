//! The frame bridge of the browser entrance against the real forward accept engine and the
//! browser's own mux (`ct_agent_wasm::wrap::mux`, what the service worker runs), and the two
//! rules a request is judged by before there is a session. The Noise layer is left out: the
//! bridge works on the plaintext both sides exchange inside it. The whole path, with a
//! browser, is `wasm/tests/` against the built binary.

use std::net::SocketAddr;
use std::sync::atomic::AtomicUsize;
use std::time::Instant as StdInstant;

use ct_agent_wasm::wrap::mux::{Mux, MuxEvent, SESSION_WINDOW};
use ct_common::channel::{Direction, Rights};
use ct_common::ctwrap::grant::verify_grant_for_wrap_channel;
use ct_common::ctwrap::invite::{create_invitation, RedeemRequest, RedemptionJournal};
use tokio::io::{AsyncReadExt, DuplexStream};

use super::*;
use crate::wrap::state::{ExposeConfig, ExposeState, JoinState, Journal};

/// A TCP service that echoes every connection until the client's EOF; counts connections.
async fn echo_service(hits: Arc<AtomicUsize>) -> SocketAddr {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            hits.fetch_add(1, Ordering::SeqCst);
            tokio::spawn(async move {
                let (mut rd, mut wr) = stream.split();
                let _ = tokio::io::copy(&mut rd, &mut wr).await;
                let _ = wr.shutdown().await;
            });
        }
    });
    addr
}

struct Rig {
    _tmp: tempfile::TempDir,
    shared: Arc<Shared>,
    /// The member's long grant, as redemption issued it.
    grant: SignedChannelGrantV2,
    join: JoinState,
    service: SocketAddr,
    hits: Arc<AtomicUsize>,
}

async fn rig() -> Rig {
    let hits = Arc::new(AtomicUsize::new(0));
    let service = echo_service(hits.clone()).await;
    let tmp = tempfile::tempdir().unwrap();
    let config = ExposeConfig::from_toml(&format!(
        "listen = \"127.0.0.1:0\"\n[web]\nlisten = \"127.0.0.1:0\"\n[[service]]\nname = \"web\"\ntarget = \"{service}\"\n"
    ))
    .unwrap();
    config.validate().unwrap();
    let state = ExposeState::create(&tmp.path().join("x"), config).unwrap();
    let shared = Shared::new(state, false).unwrap();
    let now = now_unix();
    let inv =
        create_invitation(&shared.state.operator, &shared.descriptor, Direction::Initiate, Rights::ReadWrite, now + 600, now + 3600, "http://127.0.0.1:1", &mut OsRng)
            .unwrap();
    shared.journal.lock().unwrap().record_issued(&inv.signed.invitation.seed_commit, &inv.redeem_key).unwrap();
    let join = JoinState::create(&tmp.path().join("m"), shared.channel, "http://127.0.0.1:1").unwrap();
    let request = RedeemRequest::build(&inv.code, &inv.signed, &shared.descriptor, &join.holder, &join.noise_public, join.mlkem.public(), now).unwrap().encode();
    let (status, grant) = shared.redeem(&request);
    assert_eq!(status, StatusCode::OK, "{}", String::from_utf8_lossy(&grant));
    let grant = SignedChannelGrantV2::decode(&grant).unwrap();
    Rig { _tmp: tmp, shared, grant, join, service, hits }
}

impl Rig {
    fn ctx(&self, lifetime: u64) -> BridgeCtx {
        BridgeCtx {
            shared: self.shared.clone(),
            member: Arc::new(self.grant.clone()),
            holder: hex_encode(&self.grant.grant.base.holder),
            lifetime,
            dial: Some(self.service.to_string()),
        }
    }

    /// The bridge in front of the real accept engine, as a session sets it up.
    fn bridged(&self, lifetime: u64) -> DuplexStream {
        let engine = forward_accept_local_with(Some(self.service.to_string()), None, 256, Duration::from_secs(60), true);
        let (plain, bridged) = tokio::io::duplex(1 << 16);
        tokio::spawn(bridge(bridged, engine, self.ctx(lifetime)));
        plain
    }

    fn verified(&self, grant: &[u8]) -> SignedChannelGrantV2 {
        let holder = self.join.holder.verifying_key().to_bytes();
        verify_grant_for_wrap_channel(&self.shared.descriptor, grant, &holder, &self.join.noise_public, self.join.mlkem.public(), now_unix()).unwrap();
        SignedChannelGrantV2::decode(grant).unwrap()
    }
}

/// The browser's side: its mux, driven the way the service worker's event loop drives it.
struct Browser {
    mux: Mux,
    plain: DuplexStream,
    start: StdInstant,
    events: Vec<MuxEvent>,
}

impl Browser {
    fn new(plain: DuplexStream) -> Browser {
        Browser { mux: Mux::new(SESSION_WINDOW, 64, 0), plain, start: StdInstant::now(), events: Vec::new() }
    }

    async fn drive(&mut self, what: &str, mut done: impl FnMut(&mut Browser) -> bool) {
        let deadline = StdInstant::now() + Duration::from_secs(20);
        let mut buf = vec![0u8; 64 * 1024];
        loop {
            let out = self.mux.take_outgoing();
            if !out.is_empty() {
                self.plain.write_all(&out).await.unwrap();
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
            assert!(self.mux.ended().is_none(), "{what}: the browser's mux ended the session: {:?}", self.mux.ended());
            if done(self) {
                return;
            }
            assert!(StdInstant::now() < deadline, "timed out waiting for: {what}");
            match tokio::time::timeout(Duration::from_millis(20), self.plain.read(&mut buf)).await {
                Ok(Ok(0)) => panic!("the provider ended the session while waiting for: {what}"),
                Ok(Ok(n)) => {
                    let now = self.start.elapsed().as_millis() as u64;
                    self.mux.on_plaintext(&buf[..n], now).unwrap_or_else(|e| panic!("{what}: {e}"));
                }
                Ok(Err(e)) => panic!("{what}: {e}"),
                Err(_elapsed) => {}
            }
            let now = self.start.elapsed().as_millis() as u64;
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
async fn the_target_web_reaches_the_application_and_no_other_target_reaches_anything() {
    let rig = rig().await;
    let mut b = Browser::new(rig.bridged(3600));
    b.drive("the engine's HELLO", |b| b.mux.is_ready()).await;

    // 3 MiB there and back: every kind of credit flows through the bridge in both directions.
    let id = b.mux.open(WEB_SERVICE).unwrap();
    let body: Vec<u8> = (0..3 * 1024 * 1024u32).map(|i| (i % 251) as u8).collect();
    b.mux.write(id, &body).unwrap();
    b.mux.finish(id).unwrap();
    b.drive("the echo of 3 MiB", |b| b.ended(id)).await;
    assert!(b.data_of(id) == body, "the echo is the bytes that were sent, in order");
    assert_eq!(rig.hits.load(Ordering::SeqCst), 1);

    // The address the service stands for is the provider's business: a member that names it
    // (or anything else) is refused here, and no connection is made for it.
    let refused_before = rig.shared.stats.streams_refused.load(Ordering::Relaxed);
    for target in [rig.service.to_string(), "127.0.0.1:22".to_string(), "db".to_string(), "ct-wrap:other".to_string()] {
        let refused = b.mux.open(&target).unwrap();
        b.mux.write(refused, b"GET / HTTP/1.1\r\n\r\n").unwrap();
        b.drive("the refusal", |b| b.reset_reason(refused).is_some()).await;
        assert_eq!(b.reset_reason(refused), Some("unknown service"), "{target}");
        assert!(b.data_of(refused).is_empty());
    }
    assert_eq!(rig.shared.stats.streams_refused.load(Ordering::Relaxed), refused_before + 4);
    assert_eq!(rig.hits.load(Ordering::SeqCst), 1, "a refused target opened nothing");

    // The session carries on.
    let id = b.mux.open(WEB_SERVICE).unwrap();
    b.mux.write(id, b"still here").unwrap();
    b.mux.finish(id).unwrap();
    b.drive("an echo after the refusals", |b| b.ended(id)).await;
    assert_eq!(b.data_of(id), b"still here");
    assert_eq!(rig.hits.load(Ordering::SeqCst), 2);
}

#[tokio::test]
async fn a_member_gets_a_fresh_grant_over_its_session_while_data_flows_and_none_once_revoked() {
    let rig = rig().await;
    let mut b = Browser::new(rig.bridged(40));
    b.drive("the engine's HELLO", |b| b.mux.is_ready()).await;

    // A grant asked for in the middle of a transfer that fills the session window in both
    // directions: the answer is written between the engine's frames and must not put more on
    // the wire than the browser allowed (its mux ends the session if it does).
    let data = b.mux.open(WEB_SERVICE).unwrap();
    let body: Vec<u8> = (0..2 * 1024 * 1024u32).map(|i| (i % 241) as u8).collect();
    b.mux.write(data, &body).unwrap();
    b.mux.finish(data).unwrap();
    let mut asked = Vec::new();
    for _ in 0..3 {
        let id = b.mux.open(GRANT_TARGET).unwrap();
        b.mux.finish(id).unwrap();
        asked.push(id);
    }
    let all = asked.clone();
    b.drive("the echo and three grants", move |b| b.ended(data) && all.iter().all(|id| b.ended(*id) || b.reset_reason(*id).is_some())).await;
    assert!(b.data_of(data) == body);
    for id in &asked {
        assert_eq!(b.reset_reason(*id), None);
        let fresh = rig.verified(&b.data_of(*id));
        assert!(fresh.grant.base.expires_at <= now_unix() + 40, "a grant for a browser is short");
        assert_ne!(fresh.digest(), rig.grant.digest());
        let journal = rig.shared.journal.lock().unwrap();
        assert_eq!(journal.member_of(&fresh.digest()), journal.member_of(&rig.grant.digest()));
        assert!(journal.member_of(&fresh.digest()).is_some());
    }
    assert_eq!(rig.hits.load(Ordering::SeqCst), 1, "a grant stream never reaches the application");

    // More grants than the reserved part of the window holds at once: each is answered or
    // refused as busy, the session lives, and data still flows afterwards.
    let mut burst = Vec::new();
    for _ in 0..40 {
        let id = b.mux.open(GRANT_TARGET).unwrap();
        b.mux.finish(id).unwrap();
        burst.push(id);
    }
    let all = burst.clone();
    b.drive("forty answers", move |b| all.iter().all(|id| b.ended(*id) || b.reset_reason(*id).is_some())).await;
    let answered = burst.iter().filter(|id| b.reset_reason(**id).is_none()).count();
    assert!(answered >= 1, "at least the first of a burst is answered");
    for id in &burst {
        match b.reset_reason(*id) {
            None => drop(rig.verified(&b.data_of(*id))),
            Some(reason) => assert_eq!(reason, "busy"),
        }
    }
    let id = b.mux.open(WEB_SERVICE).unwrap();
    let again: Vec<u8> = (0..1024 * 1024u32).map(|i| (i % 239) as u8).collect();
    b.mux.write(id, &again).unwrap();
    b.mux.finish(id).unwrap();
    b.drive("an echo after the burst", |b| b.ended(id)).await;
    assert!(b.data_of(id) == again);

    // Revoked by another process, the way `expose revoke` does it: no further grant, whichever
    // grant the session was opened with.
    Journal::open(&rig.shared.state.dir).unwrap().revoke_grant(&rig.grant.digest()).unwrap();
    let id = b.mux.open(GRANT_TARGET).unwrap();
    b.mux.finish(id).unwrap();
    b.drive("the refusal of a revoked member", |b| b.reset_reason(id).is_some()).await;
    assert_eq!(b.reset_reason(id), Some("membership ended"));
    assert!(b.data_of(id).is_empty());
}

/// Read frames from `from` until one that is not the engine's own HELLO.
async fn next_frame(from: &mut DuplexStream) -> Frame {
    tokio::time::timeout(Duration::from_secs(10), Frame::read(from)).await.expect("a frame in time").expect("a frame")
}

#[tokio::test]
async fn the_engine_is_told_a_smaller_window_and_never_credited_for_bytes_it_did_not_send() {
    let rig = rig().await;
    // A stand-in for the engine: what the bridge writes to it is read here, frame by frame.
    let (mut member, bridged) = tokio::io::duplex(1 << 16);
    let (mut engine, engine_side) = tokio::io::duplex(1 << 16);
    tokio::spawn(bridge(bridged, engine_side, rig.ctx(3600)));
    let hello = |window: u32| control([&[1u8][..], b"CFC", &[2u8], &window.to_be_bytes()].concat());
    let swindow = |n: u32| control([&[4u8][..], &n.to_be_bytes()].concat());

    hello(SESSION_WINDOW as u32).write(&mut member).await.unwrap();
    assert_eq!(next_frame(&mut engine).await, hello(SESSION_WINDOW as u32 - WINDOW_RESERVE));

    // A grant: answered by the bridge, and the engine sees nothing of the stream.
    Frame::Open { id: 1, target: GRANT_TARGET.to_string() }.write(&mut member).await.unwrap();
    Frame::Close { id: 1, reason: None }.write(&mut member).await.unwrap();
    let Frame::Data { id: 1, payload } = next_frame(&mut member).await else { panic!("no grant") };
    assert_eq!(payload.len(), SignedChannelGrantV2::WIRE_LEN);
    rig.verified(&payload);
    assert_eq!(next_frame(&mut member).await, Frame::Close { id: 1, reason: None });

    // The browser acknowledges what it received: the grant's bytes and 100 of the engine's.
    // Only the engine's part reaches the engine.
    let grant_len = SignedChannelGrantV2::WIRE_LEN as u32;
    swindow(grant_len + 100).write(&mut member).await.unwrap();
    assert_eq!(next_frame(&mut engine).await, swindow(100));
    // Nothing is owed any more: the next acknowledgement passes whole.
    swindow(7).write(&mut member).await.unwrap();
    assert_eq!(next_frame(&mut engine).await, swindow(7));
    // An acknowledgement that covers only part of a grant passes nothing on.
    Frame::Open { id: 3, target: GRANT_TARGET.to_string() }.write(&mut member).await.unwrap();
    let Frame::Data { id: 3, .. } = next_frame(&mut member).await else { panic!("no grant") };
    assert_eq!(next_frame(&mut member).await, Frame::Close { id: 3, reason: None });
    swindow(grant_len - 1).write(&mut member).await.unwrap();
    swindow(2).write(&mut member).await.unwrap();
    assert_eq!(next_frame(&mut engine).await, swindow(1));

    // `web` goes to the engine under the address the service resolved to, with its FC_ON.
    let fc_on = control([&[3u8][..], &5u32.to_be_bytes()].concat());
    fc_on.write(&mut member).await.unwrap();
    Frame::Open { id: 5, target: WEB_SERVICE.to_string() }.write(&mut member).await.unwrap();
    assert_eq!(next_frame(&mut engine).await, fc_on);
    assert_eq!(next_frame(&mut engine).await, Frame::Open { id: 5, target: rig.service.to_string() });

    // A browser whose window leaves no room for the reserve keeps all of it for the engine,
    // and gets no grant over the session (it redeems or reconnects instead).
    let (mut member, bridged) = tokio::io::duplex(1 << 16);
    let (mut engine, engine_side) = tokio::io::duplex(1 << 16);
    tokio::spawn(bridge(bridged, engine_side, rig.ctx(3600)));
    hello(ENGINE_WINDOW_MIN).write(&mut member).await.unwrap();
    assert_eq!(next_frame(&mut engine).await, hello(ENGINE_WINDOW_MIN));
    Frame::Open { id: 1, target: GRANT_TARGET.to_string() }.write(&mut member).await.unwrap();
    assert_eq!(next_frame(&mut member).await, Frame::Close { id: 1, reason: Some("busy".into()) });
}

#[tokio::test]
async fn an_invitation_made_or_withdrawn_by_another_process_counts_at_once() {
    let rig = rig().await;
    // `expose invite`, another process: journal line and file, while this one is running.
    let now = now_unix();
    let inv =
        create_invitation(&rig.shared.state.operator, &rig.shared.descriptor, Direction::Initiate, Rights::ReadWrite, now + 600, now + 3600, "http://127.0.0.1:1", &mut OsRng)
            .unwrap();
    let commit = inv.signed.invitation.seed_commit;
    assert_eq!(rig.shared.invitation(&commit), None);
    let mut other = Journal::open(&rig.shared.state.dir).unwrap();
    other.record_issued(&commit, &inv.redeem_key).unwrap();
    let dir = rig.shared.state.dir.join("invitations");
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join(hex_encode(&commit)), inv.signed.encode()).unwrap();
    assert_eq!(rig.shared.invitation(&commit), Some(inv.signed.encode()), "no wait for the next look at the journal");
    // A file without a journal line is nobody's invitation.
    std::fs::write(dir.join(hex_encode(&[7u8; 32])), inv.signed.encode()).unwrap();
    assert_eq!(rig.shared.invitation(&[7u8; 32]), None);
    // `expose revoke` of an invitation nobody redeemed.
    other.record_revoked(&commit).unwrap();
    assert_eq!(rig.shared.invitation(&commit), None, "a withdrawn invitation is as unknown as one that never existed");
}

fn web_config(more: &str) -> WebConfig {
    ExposeConfig::from_toml(&format!("listen = \"127.0.0.1:0\"\n[web]\nlisten = \"127.0.0.1:8443\"\n{more}\n[[service]]\nname = \"web\"\ntarget = \"127.0.0.1:8080\"\n"))
        .unwrap()
        .web
        .unwrap()
}

#[test]
fn a_tunnel_socket_is_opened_only_from_the_key_origin_of_the_host_it_asked() {
    use ct_wrap_shell::keyhost::{PlaceError, Role};
    // Without a configured origin the host of the request decides, and a host with a key origin
    // is needed: the socket belongs to the key origin, framed by its own application's pages.
    let plain = web_config("");
    let keys = place_of(&plain.names(), Some("app-keys.example.org")).unwrap();
    assert_eq!(keys.role, Role::Keys);
    assert!(origin_allowed(&keys, Some("https://app-keys.example.org")));
    assert!(origin_allowed(&keys, Some("http://app-keys.example.org")), "without a configured origin the scheme is not known");
    assert!(!origin_allowed(&keys, Some("https://app.example.org")), "the application's own host has no socket: it holds no key");
    assert!(!origin_allowed(&keys, Some("https://evil-keys.example.org")), "a sibling of the key origin is not the key origin");
    assert!(!origin_allowed(&keys, Some("https://app-keys.example.org.evil.example")));
    assert!(!origin_allowed(&keys, Some("null")));
    assert!(!origin_allowed(&keys, None), "a client that names no origin is no browser of this shell");
    assert_eq!(place_of(&plain.names(), Some("127.0.0.1:8443")), Err(PlaceError::NoKeyOrigin));
    // With one: that host's key origin and no other, whatever Host said before.
    let fixed = web_config("origin = \"https://app.example.org\"");
    let keys = place_of(&fixed.names(), Some("app-keys.example.org")).unwrap();
    assert!(origin_allowed(&keys, Some("https://APP-keys.example.org")));
    assert!(!origin_allowed(&keys, Some("http://app-keys.example.org")), "the scheme is configured");
    assert_eq!(place_of(&fixed.names(), Some("elsewhere.example.org")), Err(PlaceError::NotServed));
    // A key host that is not the derived one.
    let given = web_config("origin = \"https://127.0.0.1:8443\"\nkeys_host = \"keys.example.org\"");
    let keys = place_of(&given.names(), Some("keys.example.org")).unwrap();
    assert!(origin_allowed(&keys, Some("https://keys.example.org")) && !origin_allowed(&keys, Some("https://127.0.0.1:8443")));
}

#[test]
fn the_names_of_a_configuration_are_checked_when_it_is_read() {
    let bad = |more: &str| {
        ExposeConfig::from_toml(&format!("listen = \"127.0.0.1:0\"\n[web]\nlisten = \"127.0.0.1:8443\"\n{more}\n[[service]]\nname = \"web\"\ntarget = \"127.0.0.1:8080\"\n"))
            .and_then(|c| c.validate().map(|_| c))
            .is_err()
    };
    assert!(!bad("origin = \"https://app.example.org\""));
    assert!(bad("origin = \"https://127.0.0.1:8443\""), "no key origin can be named for an address");
    assert!(!bad("origin = \"https://127.0.0.1:8443\"\nkeys_host = \"keys.example.org\""));
    assert!(bad("keys_host = \"keys.example.org\""), "a key host without the origin that frames it");
}

#[test]
fn the_rate_limit_counts_the_address_of_the_connection_unless_a_local_terminator_is_configured() {
    let config = |more: &str| {
        ExposeConfig::from_toml(&format!("listen = \"127.0.0.1:0\"\n[web]\nlisten = \"127.0.0.1:8443\"\n{more}\n[[service]]\nname = \"web\"\ntarget = \"127.0.0.1:8080\"\n"))
            .unwrap()
            .web
            .unwrap()
    };
    let mut headers = HeaderMap::new();
    headers.insert("x-forwarded-for", "203.0.113.9, 198.51.100.7".parse().unwrap());
    let local: SocketAddr = "127.0.0.1:50000".parse().unwrap();
    let remote: SocketAddr = "192.0.2.1:50000".parse().unwrap();
    // By default the header is somebody's claim and nothing more.
    assert_eq!(socket_source(&config(""), local, &headers), local.ip());
    assert_eq!(socket_source(&config(""), remote, &headers), remote.ip());
    // Behind a terminator on this host: the entry it wrote (the last one), and only from it.
    let behind = config("forwarded_for = true");
    assert_eq!(socket_source(&behind, local, &headers), "198.51.100.7".parse::<IpAddr>().unwrap());
    assert_eq!(socket_source(&behind, remote, &headers), remote.ip(), "a remote peer cannot name its own address");
    assert_eq!(socket_source(&behind, local, &HeaderMap::new()), local.ip());
    headers.insert("x-forwarded-for", "not an address".parse().unwrap());
    assert_eq!(socket_source(&behind, local, &headers), local.ip());
}
