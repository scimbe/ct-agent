//! `expose` and `wrap` against each other, in one process, over real sockets: QUIC to the
//! pinned certificate, the `ct-e2e/1` handshake, the forward engine, the byte store.

use std::net::SocketAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use ct_common::channel::{Direction, Rights};
use ct_common::ctwrap::drain::DrainPolicy;
use ct_common::ctwrap::e2e::{e2e_initiate, RekeyPolicy};
use ct_common::ctwrap::grant::{ChannelGrantV2, SignedChannelGrantV2};
use ct_common::ctwrap::hybrid_sig::HybridSigningKey;
use ct_common::ctwrap::invite::{create_invitation, RedemptionJournal};
use rand::rngs::OsRng;
use rustls::pki_types::CertificateDer;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::{mpsc, watch};

use super::fwd::{FwdStats, Limits};
use super::plane::{Counters, PlaneClient, Shared};
use super::session::{start_expose, Client, Link, Running, Tuning};
use super::state::{ExposeConfig, ExposeState, JoinState, Journal};
use super::{cli, ingress, EXIT_REFUSED};
use crate::codec::{hex_encode, now_unix};

struct Rig {
    tmp: tempfile::TempDir,
    shared: Arc<Shared>,
    running: Option<Running>,
    _stop: watch::Sender<bool>,
    /// Connections the TCP service behind the channel has accepted.
    hits: Arc<AtomicUsize>,
    /// Of those: connections that ended abnormally for the service (a reset).
    aborted: Arc<AtomicUsize>,
    plane_url: String,
}

fn free_ports() -> (u16, u16) {
    let udp = std::net::UdpSocket::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port();
    let tcp = std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port();
    (udp, tcp)
}

/// A TCP echo service that counts its connections and how many of them ended with an error
/// instead of a clean end, and a UDP echo service.
async fn services(hits: Arc<AtomicUsize>, aborted: Arc<AtomicUsize>) -> (u16, u16) {
    let tcp = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let tcp_port = tcp.local_addr().unwrap().port();
    tokio::spawn(async move {
        loop {
            let Ok((mut s, _)) = tcp.accept().await else { return };
            hits.fetch_add(1, Ordering::SeqCst);
            let aborted = aborted.clone();
            tokio::spawn(async move {
                let (mut r, mut w) = s.split();
                if tokio::io::copy(&mut r, &mut w).await.is_err() {
                    aborted.fetch_add(1, Ordering::SeqCst);
                }
                let _ = w.shutdown().await;
            });
        }
    });
    let udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let udp_port = udp.local_addr().unwrap().port();
    tokio::spawn(async move {
        let mut buf = vec![0u8; 65_536];
        loop {
            let Ok((n, from)) = udp.recv_from(&mut buf).await else { return };
            let _ = udp.send_to(&buf[..n], from).await;
        }
    });
    (tcp_port, udp_port)
}

async fn rig_with(tuning: Tuning, observe: bool) -> Rig {
    let tmp = tempfile::tempdir().unwrap();
    let (hits, aborted) = (Arc::new(AtomicUsize::new(0)), Arc::new(AtomicUsize::new(0)));
    let (tcp_port, udp_port) = services(hits.clone(), aborted.clone()).await;
    // A port that was free when it was looked up can be another test's a moment later (the
    // channel's addresses are part of its signed manifest, so they are chosen before the
    // listeners exist). That is a property of this rig, not of `expose`: choose again.
    for attempt in 1..=8 {
        let (quic, http) = free_ports();
        let config = ExposeConfig::from_toml(&format!(
            "listen = \"127.0.0.1:{quic}\"\nadvertise = [\"127.0.0.1:{quic}\"]\nplane_listen = \"127.0.0.1:{http}\"\n\
             plane_url = \"http://127.0.0.1:{http}\"\n[[service]]\nname = \"echo\"\ntarget = \"127.0.0.1:{tcp_port}\"\nport = 0\n\
             [[service]]\nname = \"uecho\"\nproto = \"udp\"\ntarget = \"127.0.0.1:{udp_port}\"\nport = 0\n"
        ))
        .unwrap();
        let state = ExposeState::create(&tmp.path().join(format!("expose-{attempt}")), config).unwrap();
        let shared = Shared::new(state, observe).unwrap();
        let (stop, stop_rx) = watch::channel(false);
        match start_expose(shared.clone(), tuning, stop_rx).await {
            Ok(running) => {
                return Rig { tmp, shared, running: Some(running), _stop: stop, hits, aborted, plane_url: format!("http://127.0.0.1:{http}") }
            }
            Err(e) if e.kind() == std::io::ErrorKind::AddrInUse => eprintln!("rig: {e}; choosing other ports (attempt {attempt})"),
            Err(e) => panic!("expose does not start: {e}"),
        }
    }
    panic!("no free port pair in eight attempts");
}

async fn rig() -> Rig {
    rig_with(Tuning::default(), false).await
}

impl Rig {
    /// What `expose invite` does, with a chosen lifetime of the grant.
    fn invite(&self, grant_valid: u64) -> String {
        let now = now_unix();
        let inv = create_invitation(
            &self.shared.state.operator,
            &self.shared.descriptor,
            Direction::Initiate,
            Rights::ReadWrite,
            now + 600,
            now + grant_valid,
            &self.plane_url,
            &mut OsRng,
        )
        .unwrap();
        let commit = inv.signed.invitation.seed_commit;
        let dir = &self.shared.state.dir;
        let _lock = super::state::lock(dir).unwrap();
        let mut journal = Journal::open(dir).unwrap();
        journal.record_issued(&commit, &inv.redeem_key).unwrap();
        std::fs::create_dir_all(dir.join("invitations")).unwrap();
        std::fs::write(dir.join("invitations").join(hex_encode(&commit)), inv.signed.encode()).unwrap();
        inv.code.to_code_string().to_string()
    }

    /// A member that joined with a fresh invitation: what `wrap join` does.
    async fn member(&self, name: &str, grant_valid: u64) -> JoinState {
        let code = self.invite(grant_valid);
        let mut join = JoinState::create(&self.tmp.path().join(name), self.shared.channel, &self.plane_url).unwrap();
        join.store_code(&code).unwrap();
        let plane = PlaneClient::new(&self.plane_url, &self.shared.channel).unwrap();
        assert!(cli::redeem(&mut join, &plane).await.unwrap());
        join
    }

    /// `expose revoke`, from "another process": only the journal on disk is touched.
    fn revoke(&self, join: &JoinState) {
        let grant = SignedChannelGrantV2::decode(&join.grant().unwrap()).unwrap();
        let _lock = super::state::lock(&self.shared.state.dir).unwrap();
        Journal::open(&self.shared.state.dir).unwrap().revoke_grant(&grant.digest()).unwrap();
    }

    fn cert(&self) -> CertificateDer<'static> {
        CertificateDer::from(self.shared.state.tls_cert.clone())
    }

    fn quic(&self) -> SocketAddr {
        self.running.as_ref().unwrap().quic
    }
}

struct Wrapped {
    echo: SocketAddr,
    uecho: SocketAddr,
    run: tokio::task::JoinHandle<(i32, String)>,
    stop: watch::Sender<bool>,
    counters: Arc<Counters>,
    stats: Arc<FwdStats>,
    link: Arc<Mutex<Link>>,
    _guards: Vec<crate::task_guard::TaskGuard<()>>,
}

/// What `wrap run` does: entrances on free loopback ports and a client that keeps a session.
async fn wrap_with(join: JoinState, plane_url: &str, tuning: Tuning) -> Wrapped {
    let (tx, rx) = mpsc::channel(ingress::QUEUE);
    let (echo, g1) = ingress::tcp("127.0.0.1:0".parse().unwrap(), "echo".into(), tx.clone()).await.unwrap();
    let (uecho, g2) = ingress::udp("127.0.0.1:0".parse().unwrap(), "uecho".into(), tx).await.unwrap();
    let counters = Arc::new(Counters::default());
    let stats = Arc::new(FwdStats::default());
    let link = Arc::new(Mutex::new(Link::default()));
    let (stop, stop_rx) = watch::channel(false);
    let client = Client {
        plane: PlaneClient::new(plane_url, &join.channel).unwrap(),
        grant: join.grant().unwrap(),
        join,
        queue: Arc::new(tokio::sync::Mutex::new(rx)),
        limits: Limits::default(),
        stats: stats.clone(),
        counters: counters.clone(),
        tuning,
        link: link.clone(),
    };
    Wrapped { echo, uecho, run: tokio::spawn(client.run(stop_rx)), stop, counters, stats, link, _guards: vec![g1, g2] }
}

async fn eventually(what: &str, secs: u64, f: impl Fn() -> bool) {
    let deadline = Instant::now() + Duration::from_secs(secs);
    while Instant::now() < deadline {
        if f() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    panic!("never happened within {secs} s: {what}");
}

async fn echo_once(addr: SocketAddr, payload: &[u8]) -> std::io::Result<Vec<u8>> {
    let mut c = TcpStream::connect(addr).await?;
    c.write_all(payload).await?;
    c.shutdown().await?;
    let mut got = Vec::new();
    c.read_to_end(&mut got).await?;
    Ok(got)
}

/// Send `payload` on an open connection and read as many bytes back, both at once.
async fn echo_on(conn: &mut TcpStream, payload: &[u8], got: &mut [u8]) {
    let (mut r, mut w) = conn.split();
    let (sent, read) = tokio::join!(w.write_all(payload), r.read_exact(got));
    sent.unwrap();
    read.unwrap();
}

/// [`echo_on`] for a connection that may be ended under it: the error instead of a panic.
async fn try_echo_on(conn: &mut TcpStream, payload: &[u8], got: &mut [u8]) -> std::io::Result<()> {
    let (mut r, mut w) = conn.split();
    let both = async {
        let (sent, read) = tokio::join!(w.write_all(payload), r.read_exact(got));
        sent.and(read.map(|_| ()))
    };
    tokio::time::timeout(Duration::from_secs(15), both).await.unwrap_or_else(|_| Err(std::io::ErrorKind::TimedOut.into()))
}

/// How an idle connection ends for the application that holds it: `Ok(0)` is a clean end,
/// an error an abnormal one.
async fn end_of(conn: &mut TcpStream, within: u64) -> Result<usize, std::io::ErrorKind> {
    let mut buf = [0u8; 64];
    tokio::time::timeout(Duration::from_secs(within), conn.read(&mut buf)).await.expect("the connection ended").map_err(|e| e.kind())
}

fn pattern(n: usize) -> Vec<u8> {
    (0..n).map(|i| (i % 251) as u8).collect()
}

/// A handshake as a member's `wrap` does it, with nothing checked beforehand: what the
/// accepting side says to this grant and these keys.
async fn raw_handshake(rig: &Rig, join: &JoinState, grant: &[u8]) -> Result<(), String> {
    let conn = crate::transport::dial_quic(rig.quic(), rig.cert()).await.map_err(|e| e.to_string())?;
    let (mut send, mut recv) = conn.open_bi().await.map_err(|e| e.to_string())?;
    let d = &rig.shared.descriptor;
    let done = e2e_initiate(&mut send, &mut recv, &rig.shared.channel, &join.noise_private, &join.mlkem, &d.noise, &d.mlkem, grant, &mut OsRng)
        .await
        .map(|_| ())
        .map_err(|e| e.to_string());
    if done.is_ok() {
        // The confirmation is the last thing the initiator sends; give it time to arrive
        // before this connection is closed under it.
        tokio::time::sleep(Duration::from_millis(400)).await;
    }
    conn.close(0u32.into(), b"");
    done
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn tcp_and_udp_services_work_through_the_channel() {
    let rig = rig().await;
    let join = rig.member("alice", 3600).await;
    let w = wrap_with(join, &rig.plane_url, Tuning::default()).await;
    let big = pattern(3_000_000);
    assert!(echo_once(w.echo, &big).await.unwrap() == big, "3 MB through the channel and back, unchanged");
    assert_eq!(echo_once(w.echo, b"").await.unwrap(), b"", "an empty exchange is an exchange");
    let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    for size in [1usize, 700, 1350] {
        client.send_to(&pattern(size), w.uecho).await.unwrap();
        let mut buf = vec![0u8; 4000];
        let (n, _) = tokio::time::timeout(Duration::from_secs(5), client.recv_from(&mut buf)).await.unwrap().unwrap();
        assert!(buf[..n] == pattern(size)[..], "datagram of {size} bytes");
    }
    assert_eq!(rig.shared.counters.established.load(Ordering::SeqCst), 1);
    assert_eq!(w.counters.established.load(Ordering::SeqCst), 1);
    assert_eq!(rig.hits.load(Ordering::SeqCst), 2);
    assert_eq!(w.link.lock().unwrap().state, "connected");
    w.stop.send(true).unwrap();
    assert_eq!(tokio::time::timeout(Duration::from_secs(10), w.run).await.unwrap().unwrap().0, 0);
    eventually("session gone on the accepting side", 5, || rig.shared.counters.sessions.load(Ordering::SeqCst) == 0).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_revocation_ends_the_session_within_the_deadline_and_no_new_one_starts() {
    let rig = rig().await;
    let join = rig.member("alice", 3600).await;
    let bob = rig.member("bob", 3600).await;
    let grant = join.grant().unwrap();
    let again = JoinState::load(&join.dir).unwrap();
    let w = wrap_with(join, &rig.plane_url, Tuning::default()).await;
    let wb = wrap_with(bob, &rig.plane_url, Tuning::default()).await;
    // A stream that is open across the revocation.
    let mut open = TcpStream::connect(w.echo).await.unwrap();
    open.write_all(b"before").await.unwrap();
    let mut six = [0u8; 6];
    open.read_exact(&mut six).await.unwrap();
    assert_eq!(echo_once(wb.echo, b"bob").await.unwrap(), b"bob");
    let hits = rig.hits.load(Ordering::SeqCst);

    let revoked_at = Instant::now();
    rig.revoke(&again);
    let (code, message) = tokio::time::timeout(Duration::from_secs(10), w.run).await.expect("the revoked wrap ends within 10 s").unwrap();
    let took = revoked_at.elapsed();
    assert_eq!(code, EXIT_REFUSED, "{message}");
    assert!(message.contains("revoked"), "{message}");
    assert!(took < Duration::from_secs(10), "took {took:?}");
    eprintln!("revocation to end of the member's process: {took:?}");
    // The open stream is dead, not half alive.
    let _ = open.write_all(b"after").await;
    let mut rest = Vec::new();
    let _ = tokio::time::timeout(Duration::from_secs(5), open.read_to_end(&mut rest)).await.expect("the stream ended");
    assert!(rest.is_empty(), "no byte after the revocation");
    // The accepting side refuses the same grant from now on, whoever asks and however.
    let refused_before = rig.shared.counters.refused.load(Ordering::SeqCst);
    raw_handshake(&rig, &again, &grant).await.expect_err("the revoked grant opens no session");
    eventually("the attempt is counted as refused", 10, || rig.shared.counters.refused.load(Ordering::SeqCst) == refused_before + 1).await;
    assert_eq!(rig.hits.load(Ordering::SeqCst), hits, "no connection to the service after the revocation");
    // And a restarted wrap ends at once, before it dials.
    let w2 = wrap_with(again, &rig.plane_url, Tuning::default()).await;
    assert_eq!(tokio::time::timeout(Duration::from_secs(10), w2.run).await.unwrap().unwrap().0, EXIT_REFUSED);
    // The other member never noticed.
    assert_eq!(echo_once(wb.echo, b"still here").await.unwrap(), b"still here");
    assert_eq!(wb.counters.established.load(Ordering::SeqCst), 1);
    assert!(rig.shared.counters.revoked.load(Ordering::SeqCst) >= 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_peer_without_the_suite_is_refused_and_no_byte_reaches_the_service() {
    let rig = rig().await;
    // A classical Noise_IK first message: 32 bytes of ephemeral key, an encrypted static key
    // and a payload -- anything that is not the ct-e2e/1 preamble.
    for first in [vec![0x42u8; 96], b"\x00\x60".iter().copied().chain([7u8; 96]).collect::<Vec<u8>>(), b"GET / HTTP/1.1\r\n\r\n".to_vec()] {
        let conn = crate::transport::dial_quic(rig.quic(), rig.cert()).await.unwrap();
        let (mut send, mut recv) = conn.open_bi().await.unwrap();
        send.write_all(&first).await.unwrap();
        let _ = send.finish();
        let answer = tokio::time::timeout(Duration::from_secs(15), recv.read_to_end(4096))
            .await
            .expect("the listener answers or closes")
            .unwrap_or_default();
        // The refusal frame ("CTN", version, reason) in a length prefix, and nothing else:
        // the peer is told why, in a form it cannot mistake for a handshake message.
        assert!(answer.len() <= 16, "{} bytes back", answer.len());
        assert!(answer.windows(3).any(|w| w == b"CTN"), "{answer:?}");
    }
    eventually("three refusals counted", 20, || rig.shared.counters.refused.load(Ordering::SeqCst) == 3).await;
    assert_eq!(rig.shared.counters.established.load(Ordering::SeqCst), 0);
    assert_eq!(rig.hits.load(Ordering::SeqCst), 0, "the service saw nothing");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn only_the_grant_of_this_channel_for_exactly_these_keys_opens_a_session() {
    let rig = rig().await;
    let alice = rig.member("alice", 3600).await;
    let mallory = JoinState::create(&rig.tmp.path().join("mallory"), rig.shared.channel, &rig.plane_url).unwrap();
    let alice_grant = alice.grant().unwrap();
    // The control: alice's own grant with alice's keys works.
    raw_handshake(&rig, &alice, &alice_grant).await.unwrap();
    // A stolen grant: mallory presents alice's grant with her own keys.
    assert!(raw_handshake(&rig, &mallory, &alice_grant).await.is_err());
    // A grant mallory signed herself, with all the right fields.
    let stolen = SignedChannelGrantV2::decode(&alice_grant).unwrap();
    let mut claims = stolen.grant.base.clone();
    claims.holder = mallory.holder.verifying_key().to_bytes();
    let forged = SignedChannelGrantV2::sign(
        ChannelGrantV2 { base: claims, noise_pubkey: mallory.noise_public, holder_mlkem: mallory.mlkem.public().clone() },
        &HybridSigningKey::generate(&mut OsRng),
        &mut OsRng,
    )
    .unwrap();
    assert!(raw_handshake(&rig, &mallory, &forged.encode()).await.is_err());
    // No grant, and garbage.
    assert!(raw_handshake(&rig, &mallory, b"").await.is_err());
    assert!(raw_handshake(&rig, &mallory, &[0x43u8; 4672]).await.is_err());
    // A grant for accepting does not permit initiating: the provider's own grant.
    assert!(raw_handshake(&rig, &mallory, &rig.shared.own_grant()).await.is_err());
    // A grant that has expired.
    let brief = rig.member("brief", 2).await;
    let brief_grant = brief.grant().unwrap();
    tokio::time::sleep(Duration::from_secs(3)).await;
    assert!(raw_handshake(&rig, &brief, &brief_grant).await.is_err());
    assert_eq!(rig.shared.counters.established.load(Ordering::SeqCst), 1, "only the control");
    eventually("six refusals counted", 20, || rig.shared.counters.refused.load(Ordering::SeqCst) == 6).await;
    assert_eq!(rig.hits.load(Ordering::SeqCst), 0, "the service saw nothing");
}

/// Passes writes through and keeps a copy.
struct Tee<W>(W, Arc<Mutex<Vec<Vec<u8>>>>);

impl<W: tokio::io::AsyncWrite + Unpin> tokio::io::AsyncWrite for Tee<W> {
    fn poll_write(mut self: std::pin::Pin<&mut Self>, cx: &mut std::task::Context<'_>, buf: &[u8]) -> std::task::Poll<std::io::Result<usize>> {
        let this = &mut *self;
        let r = std::pin::Pin::new(&mut this.0).poll_write(cx, buf);
        if let std::task::Poll::Ready(Ok(n)) = &r {
            this.1.lock().unwrap().push(buf[..*n].to_vec());
        }
        r
    }
    fn poll_flush(mut self: std::pin::Pin<&mut Self>, cx: &mut std::task::Context<'_>) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.0).poll_flush(cx)
    }
    fn poll_shutdown(mut self: std::pin::Pin<&mut Self>, cx: &mut std::task::Context<'_>) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.0).poll_shutdown(cx)
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_replayed_first_message_never_becomes_a_session() {
    let rig = rig().await;
    let alice = rig.member("alice", 3600).await;
    let grant = alice.grant().unwrap();
    let d = &rig.shared.descriptor;
    // Record everything a legitimate initiator sends.
    let sent = Arc::new(Mutex::new(Vec::new()));
    let conn = crate::transport::dial_quic(rig.quic(), rig.cert()).await.unwrap();
    let (send, mut recv) = conn.open_bi().await.unwrap();
    let mut tee = Tee(send, sent.clone());
    e2e_initiate(&mut tee, &mut recv, &rig.shared.channel, &alice.noise_private, &alice.mlkem, &d.noise, &d.mlkem, &grant, &mut OsRng)
        .await
        .unwrap();
    tokio::time::sleep(Duration::from_millis(400)).await;
    conn.close(0u32.into(), b"");
    eventually("the recorded session is counted", 5, || rig.shared.counters.established.load(Ordering::SeqCst) == 1).await;
    let recorded: Vec<u8> = sent.lock().unwrap().concat();
    // Replay all of it, confirmation included, on a new connection.
    let conn = crate::transport::dial_quic(rig.quic(), rig.cert()).await.unwrap();
    let (mut send, mut recv) = conn.open_bi().await.unwrap();
    send.write_all(&recorded).await.unwrap();
    let _ = send.finish();
    let _ = tokio::time::timeout(Duration::from_secs(20), recv.read_to_end(65_536)).await.expect("the listener ends the attempt");
    eventually("the replay is counted as refused", 20, || rig.shared.counters.refused.load(Ordering::SeqCst) == 1).await;
    assert_eq!(rig.shared.counters.established.load(Ordering::SeqCst), 1, "the replay is not a session");
    assert_eq!(rig.hits.load(Ordering::SeqCst), 0, "the service saw nothing");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_listener_with_another_certificate_is_not_dialled_into() {
    let other = rig().await;
    let rig = rig().await;
    let join = rig.member("alice", 3600).await;
    let w = wrap_with(join, &rig.plane_url, Tuning::default()).await;
    eventually("connected", 10, || w.counters.established.load(Ordering::SeqCst) == 1).await;
    // The pinned certificate at another listener's address: the TLS handshake fails.
    assert!(crate::transport::dial_quic(other.quic(), rig.cert()).await.is_err(), "a foreign listener is refused");
    // And the right listener with the wrong certificate.
    assert!(crate::transport::dial_quic(rig.quic(), other.cert()).await.is_err());
    assert_eq!(other.shared.counters.established.load(Ordering::SeqCst), 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_session_is_rebuilt_with_fresh_keys_and_the_next_stream_just_works() {
    let tuning = Tuning { rekey: RekeyPolicy { max_bytes: 200 * 1024, max_age: Duration::from_secs(3600) }, ..Tuning::default() };
    let rig = rig_with(tuning, false).await;
    let join = rig.member("alice", 3600).await;
    let w = wrap_with(join, &rig.plane_url, tuning).await;
    let payload = pattern(120 * 1024);
    for round in 1..=3u64 {
        // 240 KiB in both directions together: over the bound, with no stream open afterwards.
        assert!(echo_once(w.echo, &payload).await.unwrap() == payload, "round {round}");
        eventually("the session is rebuilt", 10, || w.counters.established.load(Ordering::SeqCst) == round + 1).await;
    }
    assert!(w.counters.rekeys.load(Ordering::SeqCst) + rig.shared.counters.rekeys.load(Ordering::SeqCst) >= 3);
    eventually("four sessions on the accepting side", 5, || rig.shared.counters.established.load(Ordering::SeqCst) == 4).await;
    assert_eq!(w.counters.refused.load(Ordering::SeqCst), 0);
}

/// G7/G16: a stream that is open when the session reaches its key bound is not cut. The
/// member builds a session with fresh keys for every new stream; the old one carries its
/// stream to that stream's own end. Before, the bound ended the session with every stream.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_stream_open_at_the_key_bound_is_not_cut_and_new_streams_get_fresh_keys() {
    let tuning = Tuning { rekey: RekeyPolicy { max_bytes: 200 * 1024, max_age: Duration::from_secs(3600) }, ..Tuning::default() };
    let rig = rig_with(tuning, false).await;
    let join = rig.member("alice", 3600).await;
    let w = wrap_with(join, &rig.plane_url, tuning).await;
    let chunk = pattern(160 * 1024);
    let mut long = TcpStream::connect(w.echo).await.unwrap();
    let mut got = vec![0u8; chunk.len()];
    // 320 KiB in both directions together over one stream: past the bound, the stream open.
    echo_on(&mut long, &chunk, &mut got).await;
    assert!(got == chunk);
    eventually("a second session exists while the first still carries the stream", 10, || {
        w.counters.established.load(Ordering::SeqCst) == 2 && w.counters.sessions.load(Ordering::SeqCst) == 2
    })
    .await;
    eventually("status shows the draining session", 5, || w.link.lock().unwrap().draining == 1).await;
    assert_eq!(w.counters.rekeys.load(Ordering::SeqCst), 0, "the old session has not ended");
    // The old stream keeps working, far past the bound, in both directions ...
    for round in 0..4 {
        echo_on(&mut long, &chunk, &mut got).await;
        assert!(got == chunk, "round {round} on the stream that was open at the bound");
    }
    // ... while a new stream runs over the new session.
    let small = pattern(4096);
    assert!(echo_once(w.echo, &small).await.unwrap() == small);
    assert_eq!(w.counters.sessions.load(Ordering::SeqCst), 2);
    assert_eq!(rig.shared.counters.sessions.load(Ordering::SeqCst), 2);
    // The stream ends when its user ends it; then, and only then, the old session goes.
    long.shutdown().await.unwrap();
    let mut rest = Vec::new();
    long.read_to_end(&mut rest).await.unwrap();
    assert!(rest.is_empty());
    eventually("the drained session is gone on both sides", 10, || {
        w.counters.sessions.load(Ordering::SeqCst) == 1
            && rig.shared.counters.sessions.load(Ordering::SeqCst) == 1
            && w.counters.rekeys.load(Ordering::SeqCst) == 1
            && rig.shared.counters.rekeys.load(Ordering::SeqCst) == 1
    })
    .await;
    assert_eq!(w.link.lock().unwrap().draining, 0);
    assert_eq!(w.counters.refused.load(Ordering::SeqCst), 0);
    assert_eq!(rig.hits.load(Ordering::SeqCst), 2, "two connections reached the service: the long one and the small one");
    // A drain that ends within its limit (the default: 10 min or 256 MiB) is not a forced
    // end: nothing was reset, nothing is counted as such, on either side.
    assert_eq!(w.counters.drain_forced.load(Ordering::SeqCst) + rig.shared.counters.drain_forced.load(Ordering::SeqCst), 0);
    assert_eq!(w.stats.streams_cut.load(Ordering::SeqCst) + rig.shared.stats.streams_cut.load(Ordering::SeqCst), 0);
    assert_eq!(rig.aborted.load(Ordering::SeqCst), 0, "the service saw both connections end cleanly");
}

/// Decision 28, the time bound: a drain is never unbounded. A stream that is still open when
/// the drain time of its session is used up is ended in order and not silently: the
/// application sees a reset (never a clean end that would pass for a complete transfer), the
/// path is closed with the code of the drain limit, both sides count the forced end and the
/// stream -- and until the limit the stream works as before.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn at_the_drain_time_limit_the_old_stream_is_reset_in_order_and_not_a_moment_before() {
    let tuning = Tuning {
        rekey: RekeyPolicy { max_bytes: 200 * 1024, max_age: Duration::from_secs(3600) },
        drain_max: DrainPolicy::for_tests(Duration::from_secs(3), u64::MAX),
        ..Tuning::default()
    };
    let rig = rig_with(tuning, false).await;
    let join = rig.member("alice", 3600).await;
    let w = wrap_with(join, &rig.plane_url, tuning).await;
    let chunk = pattern(160 * 1024);
    let mut long = TcpStream::connect(w.echo).await.unwrap();
    let mut got = vec![0u8; chunk.len()];
    echo_on(&mut long, &chunk, &mut got).await;
    eventually("the session past its key bound drains", 10, || w.link.lock().unwrap().draining == 1).await;
    let seen_draining = Instant::now();
    // Before the limit: the old stream carries data in both directions, nothing is cut.
    let small = pattern(2048);
    let mut back = vec![0u8; small.len()];
    for round in 0..3 {
        echo_on(&mut long, &small, &mut back).await;
        assert!(back == small, "round {round} within the drain time");
        tokio::time::sleep(Duration::from_millis(400)).await;
    }
    assert!(seen_draining.elapsed() < Duration::from_millis(2500), "the checks above ran before the limit");
    assert_eq!(w.counters.drain_forced.load(Ordering::SeqCst) + rig.shared.counters.drain_forced.load(Ordering::SeqCst), 0);
    assert_eq!(w.stats.streams_cut.load(Ordering::SeqCst) + rig.shared.stats.streams_cut.load(Ordering::SeqCst), 0);
    assert_eq!(rig.aborted.load(Ordering::SeqCst), 0);
    assert_eq!(w.counters.sessions.load(Ordering::SeqCst), 2, "the old session is still there");
    // At the limit: a reset, for the application too.
    assert_eq!(end_of(&mut long, 10).await, Err(std::io::ErrorKind::ConnectionReset), "an abnormal end, not a clean one");
    let lasted = seen_draining.elapsed();
    assert!(lasted >= Duration::from_millis(2700), "the stream was ended {lasted:?} into a drain of 3 s: too early");
    assert!(lasted < Duration::from_secs(8), "the stream was ended {lasted:?} into a drain of 3 s: too late");
    eventually("both sides count one forced end and one stream, and the old session is gone", 10, || {
        w.counters.drain_forced.load(Ordering::SeqCst) == 1
            && rig.shared.counters.drain_forced.load(Ordering::SeqCst) == 1
            && w.stats.streams_cut.load(Ordering::SeqCst) == 1
            && rig.shared.stats.streams_cut.load(Ordering::SeqCst) == 1
            && w.counters.sessions.load(Ordering::SeqCst) == 1
            && rig.shared.counters.sessions.load(Ordering::SeqCst) == 1
    })
    .await;
    // The service behind the channel is not left with a transfer that looks complete either.
    eventually("the service saw its connection reset", 5, || rig.aborted.load(Ordering::SeqCst) == 1).await;
    // A forced end is still an end for fresh keys, and the only one here.
    assert_eq!(w.counters.rekeys.load(Ordering::SeqCst), 1);
    assert_eq!(rig.shared.counters.rekeys.load(Ordering::SeqCst), 1);
    assert_eq!(w.link.lock().unwrap().draining, 0);
    assert_eq!(w.counters.refused.load(Ordering::SeqCst), 0);
    let fresh = pattern(4096);
    assert!(echo_once(w.echo, &fresh).await.unwrap() == fresh, "the session with fresh keys serves");
    assert_eq!(w.counters.sessions.load(Ordering::SeqCst), 1);
}

/// Decision 28, the byte bound: with the time bound far away, the bytes a draining session
/// carries end the drain. Below the bound the stream is not touched.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn at_the_drain_byte_limit_the_old_stream_is_reset_and_below_it_it_is_not() {
    let tuning = Tuning {
        rekey: RekeyPolicy { max_bytes: 200 * 1024, max_age: Duration::from_secs(3600) },
        drain_max: DrainPolicy::for_tests(Duration::from_secs(3600), 600 * 1024),
        ..Tuning::default()
    };
    let rig = rig_with(tuning, false).await;
    let join = rig.member("alice", 3600).await;
    let w = wrap_with(join, &rig.plane_url, tuning).await;
    let chunk = pattern(160 * 1024);
    let mut long = TcpStream::connect(w.echo).await.unwrap();
    let mut got = vec![0u8; chunk.len()];
    // 320 KiB before the drain: what a session carried before it began to drain does not count.
    echo_on(&mut long, &chunk, &mut got).await;
    eventually("the session past its key bound drains", 10, || w.link.lock().unwrap().draining == 1).await;
    // 100 KiB out and back is 200 KiB of the 600 KiB: two rounds stay below the bound.
    let piece = pattern(100 * 1024);
    let mut back = vec![0u8; piece.len()];
    for round in 0..2 {
        echo_on(&mut long, &piece, &mut back).await;
        assert!(back == piece, "round {round} below the byte bound");
        // Longer than the interval the bound is checked at.
        tokio::time::sleep(Duration::from_millis(500)).await;
        assert_eq!(w.counters.drain_forced.load(Ordering::SeqCst), 0, "{} KiB of 600 KiB: not cut", 200 * (round + 1));
        assert_eq!(w.stats.streams_cut.load(Ordering::SeqCst), 0);
    }
    // The third round reaches 600 KiB. It may still complete (the bound is looked at five
    // times a second); the stream is reset then or in the round after.
    let mut ended = None;
    for _ in 0..4 {
        match try_echo_on(&mut long, &piece, &mut back).await {
            Ok(()) => tokio::time::sleep(Duration::from_millis(500)).await,
            Err(e) => {
                ended = Some(e.kind());
                break;
            }
        }
    }
    let ended = ended.expect("the stream was ended at the byte bound");
    assert!(
        matches!(ended, std::io::ErrorKind::ConnectionReset | std::io::ErrorKind::BrokenPipe),
        "an abnormal end for the application, not {ended:?}"
    );
    eventually("both sides count one forced end and one stream", 10, || {
        w.counters.drain_forced.load(Ordering::SeqCst) == 1
            && rig.shared.counters.drain_forced.load(Ordering::SeqCst) == 1
            && w.stats.streams_cut.load(Ordering::SeqCst) == 1
            && rig.shared.stats.streams_cut.load(Ordering::SeqCst) == 1
            && w.counters.sessions.load(Ordering::SeqCst) == 1
    })
    .await;
    eventually("the service saw its connection reset", 5, || rig.aborted.load(Ordering::SeqCst) == 1).await;
    let fresh = pattern(4096);
    assert!(echo_once(w.echo, &fresh).await.unwrap() == fresh, "the session with fresh keys serves");
}

/// Decision 28 on the accepting side: a member that does not move on at the key bound cannot
/// keep one set of keys in use either. At twice the bound `expose` takes no new stream on the
/// session, and its own drain limit runs from there; at the limit it resets what is left, and
/// the member builds a session with fresh keys.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_accepting_side_enforces_the_drain_limit_on_a_member_that_does_not_move_on() {
    let provider = Tuning {
        rekey: RekeyPolicy { max_bytes: 100 * 1024, max_age: Duration::from_secs(3600) },
        drain_max: DrainPolicy::for_tests(Duration::from_secs(2), u64::MAX),
        ..Tuning::default()
    };
    let rig = rig_with(provider, false).await;
    let join = rig.member("alice", 3600).await;
    // This member's key bound is the default, 1 GiB: it never asks for a new session here.
    let w = wrap_with(join, &rig.plane_url, Tuning::default()).await;
    let chunk = pattern(160 * 1024);
    let mut long = TcpStream::connect(w.echo).await.unwrap();
    let mut got = vec![0u8; chunk.len()];
    // 320 KiB: past twice the provider's bound of 100 KiB.
    echo_on(&mut long, &chunk, &mut got).await;
    let small = pattern(1024);
    let mut back = vec![0u8; small.len()];
    echo_on(&mut long, &small, &mut back).await;
    assert_eq!(rig.shared.counters.drain_forced.load(Ordering::SeqCst), 0);
    assert_eq!(end_of(&mut long, 15).await, Err(std::io::ErrorKind::ConnectionReset), "reset by the provider at its drain limit");
    eventually("both sides count the forced end; the member has a new session", 15, || {
        rig.shared.counters.drain_forced.load(Ordering::SeqCst) == 1
            && rig.shared.stats.streams_cut.load(Ordering::SeqCst) == 1
            && w.counters.drain_forced.load(Ordering::SeqCst) == 1
            && w.stats.streams_cut.load(Ordering::SeqCst) == 1
            && w.counters.established.load(Ordering::SeqCst) == 2
    })
    .await;
    eventually("the service saw its connection reset", 5, || rig.aborted.load(Ordering::SeqCst) == 1).await;
    assert_eq!(w.counters.refused.load(Ordering::SeqCst), 0);
    let fresh = pattern(4096);
    assert!(echo_once(w.echo, &fresh).await.unwrap() == fresh, "the session with fresh keys serves");
}

/// G5: the hop is hybrid because the profile says so, not because the process was started
/// with CT_TLS_PQ_ONLY. A client that offers only classical groups gets no handshake from
/// `expose`; the status of a connected `wrap` names the group.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_hop_is_hybrid_or_there_is_none_and_status_names_it() {
    assert!(!ct_common::tls_provider::pq_only(), "this test is about the default environment");
    let rig = rig().await;
    let dial = |provider: rustls::crypto::CryptoProvider| {
        let (addr, cert) = (rig.quic(), rig.cert());
        async move {
            let mut roots = rustls::RootCertStore::empty();
            roots.add(cert).unwrap();
            let tls = rustls::ClientConfig::builder_with_provider(Arc::new(provider))
                .with_protocol_versions(&[&rustls::version::TLS13])
                .unwrap()
                .with_root_certificates(roots)
                .with_no_client_auth();
            let config = quinn::ClientConfig::new(Arc::new(quinn::crypto::rustls::QuicClientConfig::try_from(tls).unwrap()));
            let mut endpoint = quinn::Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
            endpoint.set_default_client_config(config);
            endpoint.connect(addr, "localhost").unwrap().await.map(|c| c.close(0u32.into(), b"")).map_err(|e| e.to_string())
        }
    };
    use rustls::crypto::aws_lc_rs::{default_provider, kx_group};
    let classical = rustls::crypto::CryptoProvider { kx_groups: vec![kx_group::X25519, kx_group::SECP256R1, kx_group::SECP384R1], ..default_provider() };
    let hybrid = rustls::crypto::CryptoProvider { kx_groups: vec![kx_group::X25519MLKEM768], ..default_provider() };
    let refused = dial(classical).await.expect_err("a classical-only client must not complete the hop handshake");
    assert!(refused.contains("handshake") || refused.contains("crypto") || refused.contains("peer"), "{refused}");
    dial(hybrid).await.expect("the hybrid client completes the hop handshake");

    let join = rig.member("alice", 3600).await;
    let w = wrap_with(join, &rig.plane_url, Tuning::default()).await;
    eventually("connected", 10, || w.link.lock().unwrap().state == "connected").await;
    let link = w.link.lock().unwrap().clone();
    assert_eq!(link.hop_key_exchange, "X25519MLKEM768");
    assert_eq!(link.path, "direct");
    let shown = serde_json::to_value(&link).unwrap();
    assert_eq!(shown["hop_key_exchange"], "X25519MLKEM768");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn in_observe_mode_a_request_is_recorded_and_no_service_is_opened() {
    let rig = rig_with(Tuning::default(), true).await;
    let join = rig.member("alice", 3600).await;
    let w = wrap_with(join, &rig.plane_url, Tuning::default()).await;
    let got = echo_once(w.echo, b"hello").await;
    assert!(got.map(|g| g.is_empty()).unwrap_or(true), "nothing comes back");
    eventually("the refusal is counted", 5, || rig.shared.stats.streams_refused.load(Ordering::SeqCst) == 1).await;
    assert_eq!(rig.shared.counters.established.load(Ordering::SeqCst), 1, "the session itself is real");
    assert_eq!(rig.hits.load(Ordering::SeqCst), 0, "the service saw nothing");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn without_a_fresh_revocation_list_the_member_ends_its_session() {
    let rig = rig().await;
    let join = rig.member("alice", 3600).await;
    // The member reaches the byte store through a relay this test can cut.
    let relay = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let relay_url = format!("http://{}", relay.local_addr().unwrap());
    let upstream = rig.plane_url.trim_start_matches("http://").to_string();
    let relay_task = tokio::spawn(async move {
        // Owned by this task: cutting the relay cuts every connection through it.
        let mut connections = tokio::task::JoinSet::new();
        loop {
            let Ok((mut c, _)) = relay.accept().await else { return };
            let upstream = upstream.clone();
            connections.spawn(async move {
                if let Ok(mut u) = TcpStream::connect(upstream).await {
                    let _ = tokio::io::copy_bidirectional(&mut c, &mut u).await;
                }
            });
        }
    });
    let tuning = Tuning { recheck: Duration::from_secs(1), revocation_max_age: Duration::from_secs(3), ..Tuning::default() };
    let w = wrap_with(join, &relay_url, tuning).await;
    assert_eq!(echo_once(w.echo, b"up").await.unwrap(), b"up");
    relay_task.abort();
    let _ = relay_task.await;
    eventually("the session is given up", 15, || {
        let link = w.link.lock().unwrap();
        link.state == "connecting" && link.detail.contains("revocation state unavailable")
    })
    .await;
    eventually("gone on the accepting side too", 10, || rig.shared.counters.sessions.load(Ordering::SeqCst) == 0).await;
    // No list, no session: it stays down.
    tokio::time::sleep(Duration::from_secs(2)).await;
    assert_eq!(w.counters.established.load(Ordering::SeqCst), 1);
    assert_eq!(w.counters.sessions.load(Ordering::SeqCst), 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_rate_limit_stands_in_front_of_the_kem() {
    let rig = Arc::new(rig().await);
    let stranger = Arc::new(JoinState::create(&rig.tmp.path().join("s"), rig.shared.channel, &rig.plane_url).unwrap());
    // Three times the budget of one source, all at once: however the attempts fall around
    // the boundary between two ten-second windows, one window gets more than its budget.
    let mut attempts = tokio::task::JoinSet::new();
    for _ in 0..(super::plane::HANDSHAKES_PER_SOURCE * 3) {
        let (rig, stranger) = (rig.clone(), stranger.clone());
        attempts.spawn(async move { raw_handshake(&rig, &stranger, b"not a grant").await });
    }
    let mut busy = 0;
    while let Some(result) = attempts.join_next().await {
        if result.unwrap().expect_err("no attempt becomes a session").contains("busy") {
            busy += 1;
        }
    }
    assert!(busy >= super::plane::HANDSHAKES_PER_SOURCE / 2, "only {busy} attempts were answered busy");
    assert_eq!(rig.shared.counters.established.load(Ordering::SeqCst), 0);
    assert_eq!(rig.hits.load(Ordering::SeqCst), 0);
}
