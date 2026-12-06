use super::*;
use crate::wrap::policy::service_target;
use tokio::net::{TcpListener, UdpSocket};

struct Map(HashMap<String, ServiceTarget>, TargetPolicy);

impl Resolver for Map {
    fn resolve(&self, service: &str, proto: Proto) -> Result<ServiceTarget, (ResetCode, String)> {
        self.0
            .get(service)
            .filter(|t| t.proto == proto)
            .cloned()
            .ok_or((ResetCode::UnknownService, "unknown service".to_string()))
    }
    fn policy(&self) -> TargetPolicy {
        self.1
    }
}

struct Rig {
    tx: mpsc::Sender<OpenRequest>,
    wrap: Arc<FwdStats>,
    expose: Arc<FwdStats>,
    stop: watch::Sender<bool>,
    /// Ends every open stream of the initiating engine at once (the rekey drain limit).
    cut_wrap: watch::Sender<bool>,
    /// The same for the accepting engine.
    cut_expose: watch::Sender<bool>,
    _guards: (TaskGuard<()>, TaskGuard<()>, TaskGuard<()>),
}

fn rig(targets: Vec<ServiceTarget>, limits: Limits) -> Rig {
    let (tx, rx) = mpsc::channel(64);
    let (stop, stop_rx) = watch::channel(false);
    let (wrap, expose) = (Arc::new(FwdStats::default()), Arc::new(FwdStats::default()));
    let map = Map(targets.into_iter().map(|t| (t.name.clone(), t)).collect(), TargetPolicy::default());
    let (cut_wrap, cut_wrap_rx) = watch::channel(false);
    let (cut_expose, cut_expose_rx) = watch::channel(false);
    let (mut a, g1, _closed_to_new) = spawn_initiator_handing_over(
        Arc::new(tokio::sync::Mutex::new(rx)),
        limits.clone(),
        wrap.clone(),
        stop_rx.clone(),
        cut_wrap_rx,
        None,
    );
    let (mut b, g2) = spawn_acceptor(Arc::new(map), "member-under-test", limits, expose.clone(), stop_rx, cut_expose_rx, None);
    let g3 = TaskGuard::spawn(async move {
        let _ = tokio::io::copy_bidirectional(&mut a, &mut b).await;
    });
    Rig { tx, wrap, expose, stop, cut_wrap, cut_expose, _guards: (g1, g2, g3) }
}

/// A connected local pair: what the entrance accepted, and the client's end.
async fn pair() -> (TcpStream, TcpStream) {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let client = TcpStream::connect(l.local_addr().unwrap()).await.unwrap();
    let (accepted, _) = l.accept().await.unwrap();
    (accepted, client)
}

/// A service that reads until its client half-closes and then answers with everything it got,
/// reversed. Only a forward that carries the half-close gets an answer from it.
async fn reverse_after_eof() -> ServiceTarget {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = l.local_addr().unwrap().port();
    tokio::spawn(async move {
        loop {
            let Ok((mut s, _)) = l.accept().await else { return };
            tokio::spawn(async move {
                let mut all = Vec::new();
                s.read_to_end(&mut all).await.unwrap();
                all.reverse();
                s.write_all(&all).await.unwrap();
                s.shutdown().await.unwrap();
            });
        }
    });
    service_target("rev", Proto::Tcp, &format!("127.0.0.1:{port}"), TargetPolicy::default()).unwrap()
}

async fn open(rig: &Rig, service: &str) -> TcpStream {
    let (socket, client) = pair().await;
    rig.tx
        .send(OpenRequest::Tcp {
            service: service.to_string(),
            socket,
            on_accept: Vec::new(),
            on_refuse: b"REFUSED".to_vec(),
        })
        .await
        .ok()
        .unwrap();
    client
}

fn pattern(n: usize, salt: u8) -> Vec<u8> {
    (0..n).map(|i| (i as u8).wrapping_mul(31).wrapping_add(salt)).collect()
}

async fn eventually(what: &str, f: impl Fn() -> bool) {
    for _ in 0..400 {
        if f() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    panic!("never happened: {what}");
}

#[tokio::test]
async fn a_tcp_stream_is_byte_transparent_and_carries_the_half_close() {
    let rig = rig(vec![reverse_after_eof().await], Limits::default());
    let mut c = open(&rig, "rev").await;
    // More than one window and more than one frame.
    let sent = pattern(1_000_000, 7);
    let writer = {
        let sent = sent.clone();
        let (mut r, mut w) = c.split();
        w.write_all(&sent).await.unwrap();
        w.shutdown().await.unwrap();
        let mut got = Vec::new();
        r.read_to_end(&mut got).await.unwrap();
        got
    };
    let mut want = sent;
    want.reverse();
    assert_eq!(writer.len(), want.len());
    assert!(writer == want, "the answer differs from the reversed request");
    eventually("stream closed on both sides", || {
        rig.wrap.streams_open.load(Ordering::SeqCst) == 0 && rig.expose.streams_open.load(Ordering::SeqCst) == 0
    })
    .await;
    assert_eq!(rig.expose.streams_total.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn parallel_streams_do_not_mix() {
    let rig = Arc::new(rig(vec![reverse_after_eof().await], Limits::default()));
    let mut tasks = Vec::new();
    for i in 0..24u8 {
        let rig = rig.clone();
        tasks.push(tokio::spawn(async move {
            let mut c = open(&rig, "rev").await;
            let sent = pattern(40_000 + 1000 * i as usize, i);
            c.write_all(&sent).await.unwrap();
            c.shutdown().await.unwrap();
            let mut got = Vec::new();
            c.read_to_end(&mut got).await.unwrap();
            got.reverse();
            assert!(got == sent, "stream {i} got another stream's bytes");
        }));
    }
    for t in tasks {
        t.await.unwrap();
    }
    assert_eq!(rig.expose.streams_total.load(Ordering::SeqCst), 24);
}

#[tokio::test]
async fn an_unknown_service_is_refused_and_nothing_is_dialled() {
    let rig = rig(vec![reverse_after_eof().await], Limits::default());
    let mut c = open(&rig, "nope").await;
    let mut got = Vec::new();
    c.read_to_end(&mut got).await.unwrap();
    assert_eq!(got, b"REFUSED");
    assert_eq!(rig.expose.streams_refused.load(Ordering::SeqCst), 1);
    assert_eq!(rig.wrap.bytes_out.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn a_service_of_the_other_protocol_is_refused() {
    let rig = rig(vec![reverse_after_eof().await], Limits::default());
    let sock = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
    let (_tx, from_client) = mpsc::channel(4);
    let peer = sock.local_addr().unwrap();
    rig.tx
        .send(OpenRequest::Udp { service: "rev".into(), from_client, reply: UdpReply { socket: sock, peer } })
        .await
        .ok()
        .unwrap();
    eventually("refusal counted", || rig.expose.streams_refused.load(Ordering::SeqCst) == 1).await;
}

#[tokio::test]
async fn the_metadata_address_is_never_dialled_even_if_a_resolver_names_it() {
    // A resolver bug must not be enough: the dial itself checks the address.
    let bad = ServiceTarget { name: "meta".into(), proto: Proto::Tcp, host: "169.254.169.254".into(), port: 80 };
    let rig = rig(vec![bad], Limits::default());
    let mut c = open(&rig, "meta").await;
    let mut got = Vec::new();
    c.read_to_end(&mut got).await.unwrap();
    assert_eq!(got, b"REFUSED");
    assert_eq!(rig.expose.streams_refused.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn udp_datagrams_keep_their_boundaries_per_flow() {
    let target = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let port = target.local_addr().unwrap().port();
    tokio::spawn(async move {
        let mut buf = vec![0u8; 70_000];
        loop {
            let Ok((n, from)) = target.recv_from(&mut buf).await else { return };
            let mut answer = (n as u32).to_be_bytes().to_vec();
            answer.extend_from_slice(&buf[..n]);
            let _ = target.send_to(&answer, from).await;
        }
    });
    let t = service_target("dns", Proto::Udp, &format!("127.0.0.1:{port}"), TargetPolicy::default()).unwrap();
    let rig = rig(vec![t], Limits::default());
    // The entrance socket answers to `client`.
    let entrance = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
    let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let (tx, from_client) = mpsc::channel(16);
    rig.tx
        .send(OpenRequest::Udp {
            service: "dns".into(),
            from_client,
            reply: UdpReply { socket: entrance, peer: client.local_addr().unwrap() },
        })
        .await
        .ok()
        .unwrap();
    for size in [1usize, 512, 1400, 9000] {
        tx.send(pattern(size, size as u8)).await.unwrap();
        let mut buf = vec![0u8; 70_000];
        let n = tokio::time::timeout(Duration::from_secs(5), client.recv(&mut buf)).await.unwrap().unwrap();
        assert_eq!(n, size + 4, "one datagram in, one datagram out");
        assert_eq!(&buf[..4], &(size as u32).to_be_bytes());
        assert!(buf[4..n] == pattern(size, size as u8)[..]);
    }
    assert_eq!(rig.expose.streams_total.load(Ordering::SeqCst), 1, "one flow, not one per datagram");
}

#[tokio::test]
async fn the_stream_limit_holds_and_a_waiting_request_is_served_when_a_stream_ends() {
    let limits = Limits { max_streams: 2, ..Limits::default() };
    let rig = rig(vec![reverse_after_eof().await], limits);
    let mut a = open(&rig, "rev").await;
    let _b = open(&rig, "rev").await;
    eventually("two streams open", || rig.expose.streams_open.load(Ordering::SeqCst) == 2).await;
    // The third request waits in the entrance queue, like a connection in a listen backlog.
    let mut c = open(&rig, "rev").await;
    c.write_all(b"abc").await.unwrap();
    c.shutdown().await.unwrap();
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(rig.expose.streams_total.load(Ordering::SeqCst), 2, "never more than the limit");
    assert_eq!(rig.expose.streams_open.load(Ordering::SeqCst), 2);
    a.shutdown().await.unwrap();
    let mut rest = Vec::new();
    a.read_to_end(&mut rest).await.unwrap();
    let mut got = Vec::new();
    tokio::time::timeout(Duration::from_secs(10), c.read_to_end(&mut got)).await.expect("served after a slot freed").unwrap();
    assert_eq!(got, b"cba");
    assert_eq!(rig.expose.streams_total.load(Ordering::SeqCst), 3);
}

#[tokio::test]
async fn a_stop_drains_the_open_stream_and_takes_no_new_one() {
    let rig = rig(vec![reverse_after_eof().await], Limits::default());
    let mut c = open(&rig, "rev").await;
    c.write_all(b"abc").await.unwrap();
    eventually("stream open", || rig.expose.streams_open.load(Ordering::SeqCst) == 1).await;
    rig.stop.send(true).unwrap();
    // A request made after the stop stays in the queue for the next session.
    let _late = open(&rig, "rev").await;
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert_eq!(rig.wrap.streams_total.load(Ordering::SeqCst), 1, "no new stream on a stopping session");
    // The open stream still finishes.
    c.write_all(b"def").await.unwrap();
    c.shutdown().await.unwrap();
    let mut got = Vec::new();
    c.read_to_end(&mut got).await.unwrap();
    assert_eq!(got, b"fedcba");
}

/// A service that keeps every connection open, counts what it reads, and reports how each
/// connection ended: `Ok(bytes)` for a clean end, the error kind otherwise.
async fn holding_service() -> (ServiceTarget, mpsc::UnboundedReceiver<Result<usize, io::ErrorKind>>) {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = l.local_addr().unwrap().port();
    let (ended_tx, ended) = mpsc::unbounded_channel();
    tokio::spawn(async move {
        loop {
            let Ok((mut s, _)) = l.accept().await else { return };
            let ended_tx = ended_tx.clone();
            tokio::spawn(async move {
                let mut all = Vec::new();
                let _ = ended_tx.send(s.read_to_end(&mut all).await.map_err(|e| e.kind()));
            });
        }
    });
    (service_target("hold", Proto::Tcp, &format!("127.0.0.1:{port}"), TargetPolicy::default()).unwrap(), ended)
}

/// How a local connection ended for the application that holds it: `Ok(bytes read)` for a
/// clean end, the error kind for an abnormal one.
async fn end_of(mut c: TcpStream) -> Result<usize, io::ErrorKind> {
    let mut rest = Vec::new();
    tokio::time::timeout(Duration::from_secs(10), c.read_to_end(&mut rest)).await.expect("the connection ended").map_err(|e| e.kind())
}

/// The rekey drain limit, at the engine: a cut ends every stream that is still open, and none
/// of them silently. The peer gets one reset per stream with the code of its own, the
/// application on either end sees its connection reset (not closed as if the transfer were
/// complete), both sides count the streams, and the engine ends by itself.
#[tokio::test]
async fn a_cut_ends_every_open_stream_with_a_reset_of_its_own_code_on_both_sides() {
    let (hold, mut ended) = holding_service().await;
    let rig = rig(vec![hold], Limits::default());
    let mut a = open(&rig, "hold").await;
    let mut b = open(&rig, "hold").await;
    a.write_all(b"first half of a transfer").await.unwrap();
    b.write_all(b"another one").await.unwrap();
    eventually("two streams open", || rig.expose.streams_open.load(Ordering::SeqCst) == 2 && rig.expose.bytes_in.load(Ordering::SeqCst) == 35).await;
    assert_eq!(rig.wrap.streams_cut.load(Ordering::SeqCst) + rig.expose.streams_cut.load(Ordering::SeqCst), 0, "nothing is cut before the cut");
    assert!(ended.try_recv().is_err(), "both connections to the service are open");

    rig.cut_wrap.send(true).unwrap();

    // The member's application: an abnormal end, on both connections.
    assert_eq!(end_of(a).await, Err(io::ErrorKind::ConnectionReset));
    assert_eq!(end_of(b).await, Err(io::ErrorKind::ConnectionReset));
    // The service: the same, for both. The reset frames were written out before the engine went.
    for _ in 0..2 {
        let end = tokio::time::timeout(Duration::from_secs(10), ended.recv()).await.expect("the service saw the end").unwrap();
        assert_eq!(end, Err(io::ErrorKind::ConnectionReset));
    }
    eventually("no stream is left on either side", || {
        rig.wrap.streams_open.load(Ordering::SeqCst) == 0 && rig.expose.streams_open.load(Ordering::SeqCst) == 0
    })
    .await;
    assert_eq!(rig.wrap.streams_cut.load(Ordering::SeqCst), 2, "the side that cut counts what it cut");
    assert_eq!(rig.expose.streams_cut.load(Ordering::SeqCst), 2, "the peer counts the resets with the code rekey-drain");
    // A cut is a stop: the engine ended by itself, after its last frames.
    eventually("the cut engine is gone", || rig._guards.0.is_finished()).await;
    assert_eq!(rig.wrap.streams_total.load(Ordering::SeqCst), 2);
}

/// The accepting side enforces its own limit the same way (a member that did not move on).
#[tokio::test]
async fn a_cut_on_the_accepting_side_resets_the_stream_for_the_member_too() {
    let (hold, mut ended) = holding_service().await;
    let rig = rig(vec![hold], Limits::default());
    let mut a = open(&rig, "hold").await;
    a.write_all(b"abc").await.unwrap();
    eventually("stream open", || rig.expose.bytes_in.load(Ordering::SeqCst) == 3).await;
    rig.cut_expose.send(true).unwrap();
    assert_eq!(end_of(a).await, Err(io::ErrorKind::ConnectionReset));
    let end = tokio::time::timeout(Duration::from_secs(10), ended.recv()).await.expect("the service saw the end").unwrap();
    assert_eq!(end, Err(io::ErrorKind::ConnectionReset));
    eventually("counted on both sides", || {
        rig.expose.streams_cut.load(Ordering::SeqCst) == 1 && rig.wrap.streams_cut.load(Ordering::SeqCst) == 1
    })
    .await;
    assert_eq!(rig.wrap.streams_open.load(Ordering::SeqCst), 0);
}

/// A drain that ends by itself is not a cut: the stream finishes, nothing is counted, and a
/// cut signal whose sender is gone changes nothing.
#[tokio::test]
async fn a_stream_that_finishes_within_the_drain_is_not_cut() {
    let Rig { tx, wrap, expose, stop, cut_wrap, cut_expose, _guards } = rig(vec![reverse_after_eof().await], Limits::default());
    drop((cut_wrap, cut_expose));
    let (socket, mut c) = pair().await;
    tx.send(OpenRequest::Tcp { service: "rev".to_string(), socket, on_accept: Vec::new(), on_refuse: Vec::new() }).await.ok().unwrap();
    c.write_all(b"abc").await.unwrap();
    eventually("stream open", || expose.streams_open.load(Ordering::SeqCst) == 1).await;
    stop.send(true).unwrap();
    c.write_all(b"def").await.unwrap();
    c.shutdown().await.unwrap();
    let mut got = Vec::new();
    c.read_to_end(&mut got).await.unwrap();
    assert_eq!(got, b"fedcba", "a clean end, with every byte");
    eventually("the drained engine is gone", || _guards.0.is_finished()).await;
    assert_eq!(wrap.streams_cut.load(Ordering::SeqCst) + expose.streams_cut.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn dropping_the_engine_ends_every_stream_at_once() {
    let rig = rig(vec![reverse_after_eof().await], Limits::default());
    let mut c = open(&rig, "rev").await;
    c.write_all(b"half a request").await.unwrap();
    eventually("stream open", || rig.expose.streams_open.load(Ordering::SeqCst) == 1).await;
    let Rig { _guards, .. } = rig;
    drop(_guards);
    let mut got = Vec::new();
    // A clean end or a reset: what matters is that it ends, and soon.
    let _ = tokio::time::timeout(Duration::from_secs(5), c.read_to_end(&mut got)).await.expect("stream ended");
    assert!(got.is_empty());
}

#[tokio::test(start_paused = true)]
async fn a_silent_peer_is_dropped_by_the_keepalive() {
    let limits = Limits { keepalive: Duration::from_secs(2), ..Limits::default() };
    let (_tx, rx) = mpsc::channel::<OpenRequest>(1);
    let (_stop, stop_rx) = watch::channel(false);
    let stats = Arc::new(FwdStats::default());
    let (mut session, guard) = spawn_initiator(Arc::new(tokio::sync::Mutex::new(rx)), limits, stats.clone(), stop_rx);
    // The peer says hello and then never says anything again.
    let hello = Frame::Hello { version: FWD_VERSION, window: 262_144, max_streams: 16, keepalive_secs: 2 };
    session.write_all(&hello.encode().unwrap()).await.unwrap();
    let sink = tokio::spawn(async move {
        let mut buf = [0u8; 4096];
        while let Ok(n) = session.read(&mut buf).await {
            if n == 0 {
                break;
            }
        }
    });
    tokio::time::timeout(Duration::from_secs(60), sink).await.expect("the engine gave up").unwrap();
    assert_eq!(stats.keepalive_timeouts.load(Ordering::SeqCst), 1);
    drop(guard);
}

/// Two engines back to back, each with or without the path for in-band key renewal.
fn renewal_pair(wrap_renews: bool, expose_renews: bool) -> (Option<RenewalPort>, Option<RenewalPort>, watch::Sender<bool>, impl Sized) {
    let (_tx, rx) = mpsc::channel::<OpenRequest>(1);
    let (stop, stop_rx) = watch::channel(false);
    let (cut_a, cut_a_rx) = watch::channel(false);
    let (cut_b, cut_b_rx) = watch::channel(false);
    let (link_a, port_a) = if wrap_renews { Some(renewal_link()).unzip() } else { (None, None) };
    let (link_b, port_b) = if expose_renews { Some(renewal_link()).unzip() } else { (None, None) };
    let (mut a, g1, closed) = spawn_initiator_handing_over(
        Arc::new(tokio::sync::Mutex::new(rx)),
        Limits::default(),
        Arc::new(FwdStats::default()),
        stop_rx.clone(),
        cut_a_rx,
        link_a,
    );
    let map = Map(HashMap::new(), TargetPolicy::default());
    let (mut b, g2) = spawn_acceptor(Arc::new(map), "member-under-test", Limits::default(), Arc::new(FwdStats::default()), stop_rx, cut_b_rx, link_b);
    let g3 = TaskGuard::spawn(async move {
        let _ = tokio::io::copy_bidirectional(&mut a, &mut b).await;
    });
    (port_a, port_b, stop, (g1, g2, g3, _tx, cut_a, cut_b, closed))
}

async fn renewal_in(port: &mut RenewalPort) -> RenewalIn {
    tokio::time::timeout(Duration::from_secs(5), port.from_peer.recv()).await.expect("a renewal message").expect("the engine is up")
}

/// Decision 29: the capability is announced by both sides, and only then do renewal frames
/// travel, in the order they were given, in both directions.
#[tokio::test]
async fn two_engines_that_renew_in_band_announce_it_and_carry_the_messages() {
    let (a, b, _stop, _keep) = renewal_pair(true, true);
    let (mut a, mut b) = (a.unwrap(), b.unwrap());
    assert!(matches!(renewal_in(&mut a).await, RenewalIn::PeerCapable));
    assert!(matches!(renewal_in(&mut b).await, RenewalIn::PeerCapable));
    for seq in 1..=3u32 {
        a.to_peer.send(Frame::Renewal { kind: RenewalKind::Offer, seq, body: vec![seq as u8; 2000] }).unwrap();
    }
    for seq in 1..=3u32 {
        match renewal_in(&mut b).await {
            RenewalIn::Message { kind: RenewalKind::Offer, seq: got, body } => {
                assert_eq!(got, seq);
                assert!(body == vec![seq as u8; 2000]);
            }
            other => panic!("not the offer {seq}: {other:?}"),
        }
        b.to_peer.send(Frame::Renewal { kind: RenewalKind::Answer, seq, body: vec![0xA5; 1200] }).unwrap();
        assert!(matches!(renewal_in(&mut a).await, RenewalIn::Message { kind: RenewalKind::Answer, seq: got, .. } if got == seq));
    }
    b.to_peer.send(Frame::Renewal { kind: RenewalKind::Refuse, seq: 9, body: vec![1] }).unwrap();
    assert!(matches!(renewal_in(&mut a).await, RenewalIn::Message { kind: RenewalKind::Refuse, seq: 9, .. }));
}

/// A peer that does not know the capability (an engine without the path stands for every
/// older `ct-agent`): it answers the announcement like a keepalive, announces nothing, and
/// no renewal frame is ever sent to it, whatever the session asks for. The engines stay up.
#[tokio::test]
async fn a_peer_that_does_not_renew_in_band_never_sees_a_renewal_frame() {
    for (wrap_renews, expose_renews) in [(true, false), (false, true)] {
        let (a, b, _stop, _keep) = renewal_pair(wrap_renews, expose_renews);
        let mut capable = a.or(b).unwrap();
        // Given to the engine, and dropped by it: the peer never announced the capability.
        capable.to_peer.send(Frame::Renewal { kind: RenewalKind::Offer, seq: 1, body: vec![7; 64] }).unwrap();
        let heard = tokio::time::timeout(Duration::from_millis(700), capable.from_peer.recv()).await;
        assert!(heard.is_err(), "no announcement and no end of the engine, got {heard:?} (wrap renews: {wrap_renews})");
        assert!(!capable.to_peer.is_closed(), "the engine is still up");
    }
}

/// A renewal frame on a session that did not agree on in-band renewal is a protocol error,
/// like an unknown tag was before: the engine ends.
#[tokio::test]
async fn a_renewal_frame_nobody_agreed_on_ends_the_engine() {
    for with_link in [false, true] {
        let (_tx, rx) = mpsc::channel::<OpenRequest>(1);
        let (_stop, stop_rx) = watch::channel(false);
        let (_cut, cut_rx) = watch::channel(false);
        let (link, port) = if with_link { Some(renewal_link()).unzip() } else { (None, None) };
        let (mut session, guard, _closed) = spawn_initiator_handing_over(
            Arc::new(tokio::sync::Mutex::new(rx)),
            Limits::default(),
            Arc::new(FwdStats::default()),
            stop_rx,
            cut_rx,
            link,
        );
        let hello = Frame::Hello { version: FWD_VERSION, window: 262_144, max_streams: 16, keepalive_secs: 15 };
        session.write_all(&hello.encode().unwrap()).await.unwrap();
        // No announcement from this "peer", and yet an offer.
        let offer = Frame::Renewal { kind: RenewalKind::Offer, seq: 1, body: vec![1; 32] };
        session.write_all(&offer.encode().unwrap()).await.unwrap();
        let ended = tokio::time::timeout(Duration::from_secs(5), async {
            let mut buf = [0u8; 4096];
            while let Ok(n) = session.read(&mut buf).await {
                if n == 0 {
                    break;
                }
            }
        })
        .await;
        assert!(ended.is_ok(), "the engine ended (with a renewal path: {with_link})");
        drop((guard, port));
    }
}

/// The announcement is what an older peer takes for a keepalive: it is answered with a PONG
/// of the same nonce, and an engine without the path does exactly that.
#[tokio::test]
async fn the_capability_announcement_is_answered_like_a_keepalive() {
    let (_tx, rx) = mpsc::channel::<OpenRequest>(1);
    let (_stop, stop_rx) = watch::channel(false);
    let (mut session, _guard) = spawn_initiator(Arc::new(tokio::sync::Mutex::new(rx)), Limits::default(), Arc::new(FwdStats::default()), stop_rx);
    let hello = Frame::Hello { version: FWD_VERSION, window: 262_144, max_streams: 16, keepalive_secs: 15 };
    session.write_all(&hello.encode().unwrap()).await.unwrap();
    let announce = capability_ping(CAP_RENEWAL);
    let Frame::Ping { nonce } = announce else { panic!("the announcement is a PING") };
    session.write_all(&announce.encode().unwrap()).await.unwrap();
    // An engine without the path sends its HELLO and nothing else of its own.
    let first = tokio::time::timeout(Duration::from_secs(5), Frame::read(&mut session)).await.unwrap().unwrap().unwrap();
    assert!(matches!(first, Frame::Hello { version: FWD_VERSION, .. }), "{first:?}");
    let second = tokio::time::timeout(Duration::from_secs(5), Frame::read(&mut session)).await.unwrap().unwrap().unwrap();
    assert!(matches!(second, Frame::Pong { nonce: n } if n == nonce), "{second:?}");
}

#[test]
fn limits_outside_their_range_are_refused() {
    assert!(Limits::default().validate().is_ok());
    assert!(Limits { max_streams: 0, ..Limits::default() }.validate().is_err());
    assert!(Limits { window: 1024, ..Limits::default() }.validate().is_err());
    assert!(Limits { keepalive: Duration::ZERO, ..Limits::default() }.validate().is_ok(), "0 switches the keepalive off");
    assert!(Limits { keepalive: Duration::from_secs(7200), ..Limits::default() }.validate().is_err());
}
