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
    _guards: (TaskGuard<()>, TaskGuard<()>, TaskGuard<()>),
}

fn rig(targets: Vec<ServiceTarget>, limits: Limits) -> Rig {
    let (tx, rx) = mpsc::channel(64);
    let (stop, stop_rx) = watch::channel(false);
    let (wrap, expose) = (Arc::new(FwdStats::default()), Arc::new(FwdStats::default()));
    let map = Map(targets.into_iter().map(|t| (t.name.clone(), t)).collect(), TargetPolicy::default());
    let (mut a, g1) =
        spawn_initiator(Arc::new(tokio::sync::Mutex::new(rx)), limits.clone(), wrap.clone(), stop_rx.clone());
    let (mut b, g2) = spawn_acceptor(Arc::new(map), "member-under-test", limits, expose.clone(), stop_rx);
    let g3 = TaskGuard::spawn(async move {
        let _ = tokio::io::copy_bidirectional(&mut a, &mut b).await;
    });
    Rig { tx, wrap, expose, stop, _guards: (g1, g2, g3) }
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

#[test]
fn limits_outside_their_range_are_refused() {
    assert!(Limits::default().validate().is_ok());
    assert!(Limits { max_streams: 0, ..Limits::default() }.validate().is_err());
    assert!(Limits { window: 1024, ..Limits::default() }.validate().is_err());
    assert!(Limits { keepalive: Duration::ZERO, ..Limits::default() }.validate().is_ok(), "0 switches the keepalive off");
    assert!(Limits { keepalive: Duration::from_secs(7200), ..Limits::default() }.validate().is_err());
}
