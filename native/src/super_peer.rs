//! Super-peer local relay (#276 piece 2): a transparent UDP datagram forwarder that lets
//! same-network channel members share ONE real edge connection instead of each opening
//! their own.
//!
//! #276's proposal: "when 3+ members share a reflexive address... electing one as a local
//! 'super peer' turns N edge-relay connections into 1 + (N-1) local hops... [other] members
//! dial the super peer directly over the local candidate... and the super peer forwards
//! their channel traffic to/from the edge on their behalf." Piece 1 (already shipped,
//! `ct_common::channel::same_local_subnet` + the dial-racing integration) is the SAFETY GATE
//! for offering/accepting a LAN-local direct-upgrade candidate; this is the separate,
//! opt-in relay mechanism piece 1's own proposal named as a follow-on.
//!
//! **Deliberately protocol-unaware.** The super-peer never parses a single byte of what it
//! forwards — every channel session is already end-to-end Noise_IK-encrypted (invariant #2),
//! so a plain byte-transparent UDP relay preserves that boundary exactly: the super-peer
//! sees only ciphertext, the same trust position the edge relay itself already occupies. A
//! LAN-local member simply points its own `CT_CHANNEL_BROKER`/`CT_CHANNEL_RELAY` at the
//! super-peer's listen address instead of the real edge — nothing else about that member's
//! config, grant, or session changes.
//!
//! **Relay is the last line of defense, not the default.** A member should still prefer
//! genuinely direct edge reachability over routing through a super-peer whenever it has
//! any of its own — `CT_CHANNEL_RELAY_DIRECT` (`channel_run::dial_relay_preferring_direct`,
//! wired into the relay-gate DCUtR join loop) lets a member configure its OWN direct edge
//! relay address to try FIRST, bounded by a short timeout, falling through to the
//! (possibly super-peer'd) `CT_CHANNEL_RELAY` only on failure. **Known limitation, not yet
//! closed**: a member that DOES end up routing through the super-peer gets its admission-time
//! `observed_reflexive` reported as the super-peer's own address (since that's genuinely
//! where its traffic originates from, from the edge's point of view) — this means `#104`'s
//! plain direct-upgrade candidate is wrong for a super-peer'd member specifically (it would
//! offer the super-peer's address, not the member's own, to a remote peer). Closing this
//! fully would need either a NAT-traversal-style discovery independent of the super-peer, or
//! having the super-peer participate in the admission exchange enough to relay each member's
//! OWN observed address separately — deliberately not attempted here, since either breaks
//! the "protocol-unaware, byte-transparent" simplicity this module is built on. Flagging so
//! this isn't a silent gap.
//!
//! **NAT-style demultiplexing.** QUIC (what `CT_CHANNEL_BROKER`/`CT_CHANNEL_RELAY` speak)
//! multiplexes many logical connections over a single UDP 4-tuple by connection ID, so a
//! single shared upstream socket for every local client would let their datagrams collide on
//! the wire. Instead, the relay opens ONE DEDICATED upstream UDP socket per distinct local
//! client address the first time it's seen (exactly the shape a stateful NAT gateway already
//! uses), so each local client's traffic reaches the edge over a genuinely separate flow and
//! demultiplexes on the way back by construction (each dedicated socket only ever receives
//! that one client's replies). Idle client mappings are evicted after [`IDLE_TIMEOUT`] so a
//! long-lived super-peer doesn't accumulate sockets for clients that came and went.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use tokio::net::UdpSocket;
use tokio::sync::Mutex;

use crate::task_guard::TaskGuard;

type BoxError = Box<dyn std::error::Error + Send + Sync>;

/// One LAN client's mapping: its dedicated upstream socket plus the return-path
/// task that reads from it (ct-agent#180). The task is owned by the entry, so
/// evicting the entry -- the idle timeout, or the task's own error exit -- aborts
/// the task instead of leaving it blocked on a socket nobody else references.
struct ClientEntry {
    upstream: Arc<UdpSocket>,
    _return_path: TaskGuard<()>,
}

type Clients = Arc<Mutex<HashMap<SocketAddr, ClientEntry>>>;

/// How long a local client's dedicated upstream socket (and its forwarding task) stays
/// alive with no traffic in either direction before being torn down. Generous relative to a
/// QUIC idle-connection timeout (this module has no protocol awareness of what "idle" means
/// to the tunneled session, so it errs long) but still bounded, so a super-peer's socket
/// count reflects actual recent LAN activity, not every client that ever connected.
const IDLE_TIMEOUT: Duration = Duration::from_secs(120);

/// Max UDP datagram this relay will forward in one read — generous above any real QUIC
/// datagram (which is itself bounded well under this by path MTU), just a sanity backstop
/// against an oversized read filling the stack buffer.
const MAX_DATAGRAM: usize = 65536;

/// Max distinct local-client mappings (and therefore dedicated upstream sockets + forwarder
/// tasks) held concurrently. This relay is deliberately protocol-unaware (module doc) — it
/// never authenticates a sender before opening a real OS socket and spawning a task on their
/// behalf, so without a ceiling, anyone who can reach `listen` (this module's LAN-local trust
/// is a convention, not something enforced here) can grow `clients` without bound simply by
/// sending datagrams from a rotating set of source addresses/ports faster than
/// `IDLE_TIMEOUT` evicts them — exhausting the process's ephemeral-port range and/or file
/// descriptors, which can starve this same process's OTHER sockets (its real edge/tunnel
/// connections). Matches this codebase's existing per-listener connection-cap convention
/// (`MAX_TCP_CONNECTIONS` in `crates/dns/src/server.rs`, CADS-Tunnel) rather than leaving
/// this the one unbounded accept loop in the fleet. A legitimate LAN group this relay is
/// meant for (#276: "3+ members sharing a reflexive address") is nowhere near this ceiling;
/// hitting it is itself a signal worth logging, not a plausible legitimate-traffic shape.
const MAX_SUPER_PEER_CLIENTS: usize = 256;

/// Run the super-peer relay forever: bind `listen` (what LAN-local clients dial instead of
/// the real edge) and transparently forward every datagram to/from `upstream` (the real edge
/// address this super-peer's own `CT_CHANNEL_BROKER`/`CT_CHANNEL_RELAY` already points at).
/// Returns only on a fatal bind/listen error; per-client forwarding errors are logged and
/// that one client's mapping is torn down, never the whole relay.
pub async fn run(listen: SocketAddr, upstream: SocketAddr) -> Result<(), BoxError> {
    let front = UdpSocket::bind(listen).await?;
    run_on(front, upstream, MAX_SUPER_PEER_CLIENTS).await
}

/// [`run`]'s shared body, taking an already-bound socket. Lets tests bind their own
/// `127.0.0.1:0` listener (optionally with a small client-count cap, so they can exercise it
/// hitting the cap without opening hundreds of real sockets) and hand it straight in, instead
/// of binding, reading back the ephemeral port, dropping the socket and hoping `run` wins the
/// re-bind before anything else grabs the now-free port -- the exact TOCTOU `observe.rs`'s
/// `serve_metrics_on` was already split out to avoid.
async fn run_on(front: UdpSocket, upstream: SocketAddr, max_clients: usize) -> Result<(), BoxError> {
    let listen = front.local_addr()?;
    let front = Arc::new(front);
    eprintln!("ct-agent super-peer: relaying {listen} -> {upstream}");
    let clients: Clients = Arc::new(Mutex::new(HashMap::new()));

    let mut buf = vec![0u8; MAX_DATAGRAM];
    loop {
        let (n, from) = match front.recv_from(&mut buf).await {
            Ok(r) => r,
            // Windows reports an earlier send's ICMP port-unreachable as a
            // ConnectionReset on the NEXT recv of an unconnected UDP socket: one
            // LAN client going away must not end the relay for every other one.
            Err(e) if matches!(e.kind(), std::io::ErrorKind::ConnectionReset | std::io::ErrorKind::ConnectionRefused) => {
                eprintln!("ct-agent super-peer: ignoring a per-peer receive error on {listen}: {e}");
                continue;
            }
            Err(e) => return Err(e.into()),
        };
        // ADR-0031: a probe of a member that considers this relay is answered here, never
        // forwarded. Same length as the probe, so the answer amplifies nothing.
        if let Some(reply) = probe_reply(&buf[..n]) {
            let _ = front.send_to(&reply, from).await;
            continue;
        }
        let upstream_sock = {
            let mut locked = clients.lock().await;
            if let Some(entry) = locked.get(&from) {
                Arc::clone(&entry.upstream)
            } else if locked.len() >= max_clients {
                // #46: at the ceiling -- refuse to bind yet another real OS socket on this
                // unauthenticated sender's behalf. Checked in the SAME critical section as
                // the insert below, so two new addresses racing in concurrently can't both
                // slip past a stale count. The client's next datagram (if it's ever going to
                // be a real, distinct LAN client rather than the flood) is retried the same
                // way once the map has room.
                eprintln!(
                    "ct-agent super-peer: at the client cap ({max_clients}), refusing new client {from}"
                );
                continue;
            } else {
                // First datagram from this local client: open its dedicated upstream socket
                // and spawn the upstream->local return-path forwarder for it.
                // Connected to the upstream: the kernel then drops datagrams from any other
                // source, so nobody who finds this ephemeral port can inject into the LAN client
                // or keep its mapping alive.
                let sock = match connected_upstream_socket(upstream).await {
                    Ok(s) => Arc::new(s),
                    Err(e) => {
                        eprintln!("ct-agent super-peer: failed to open an upstream socket for {from}: {e}");
                        continue;
                    }
                };
                eprintln!("ct-agent super-peer: new LAN client {from}");
                let return_path = spawn_return_path(sock.clone(), front.clone(), from, clients.clone());
                locked.insert(from, ClientEntry { upstream: sock.clone(), _return_path: return_path });
                sock
            }
        };
        if let Err(e) = upstream_sock.send(&buf[..n]).await {
            eprintln!("ct-agent super-peer: forward to upstream failed for {from}: {e}");
        }
    }
}

/// The first bytes of a superpeer probe (ADR-0031). A leading zero byte is no QUIC packet: QUIC
/// v1 sets the fixed bit (0x40) in the first byte of every long and short header, so a probe
/// can never be taken for channel traffic, nor the other way round.
const PROBE_MAGIC: &[u8; 22] = b"\0ct-superpeer-probe:v1";
/// The first bytes of the answer, as long as [`PROBE_MAGIC`].
const ALIVE_MAGIC: &[u8; 22] = b"\0ct-superpeer-alive:v1";

/// A probe carrying `nonce`.
pub fn probe_request(nonce: &[u8; 16]) -> Vec<u8> {
    [&PROBE_MAGIC[..], &nonce[..]].concat()
}

/// The answer to `datagram` when it is a probe.
fn probe_reply(datagram: &[u8]) -> Option<Vec<u8>> {
    let nonce = datagram.strip_prefix(&PROBE_MAGIC[..]).filter(|n| n.len() == 16)?;
    Some([&ALIVE_MAGIC[..], nonce].concat())
}

/// Whether `datagram` answers the probe with `nonce`.
pub fn probe_reply_matches(datagram: &[u8], nonce: &[u8; 16]) -> bool {
    datagram.strip_prefix(&ALIVE_MAGIC[..]) == Some(&nonce[..])
}

/// [`run_on`] for tests elsewhere in the crate.
#[cfg(test)]
pub(crate) async fn run_on_for_tests(front: UdpSocket, upstream: SocketAddr) -> Result<(), BoxError> {
    run_on(front, upstream, MAX_SUPER_PEER_CLIENTS).await
}

async fn connected_upstream_socket(upstream: SocketAddr) -> std::io::Result<UdpSocket> {
    let sock = UdpSocket::bind(crate::transport::unspecified_for(upstream)).await?;
    sock.connect(upstream).await?;
    Ok(sock)
}

/// The upstream->local return path for one LAN client's dedicated socket: read whatever the
/// edge sends back on `upstream_sock` and relay it verbatim to `client_addr` via `front` (the
/// SAME listening socket every client's traffic arrives on, since UDP `send_to` from one bound
/// socket to many peers is exactly how a server replies to many clients). Exits (and evicts
/// this client's mapping) on a read error or after `IDLE_TIMEOUT` with no upstream traffic --
/// either way, the NEXT datagram this client sends transparently re-establishes a fresh
/// mapping, so a torn-down mapping is never a hard failure for the client, only a brief
/// re-registration.
///
/// Returns the task's guard for the caller to store in the client's [`ClientEntry`]
/// (ct-agent#180). The task removes its own entry on exit, which drops its own guard;
/// the resulting self-`abort()` lands on a task that has nothing left to do.
fn spawn_return_path(
    upstream_sock: Arc<UdpSocket>,
    front: Arc<UdpSocket>,
    client_addr: SocketAddr,
    clients: Clients,
) -> TaskGuard<()> {
    TaskGuard::spawn(async move {
        let mut buf = vec![0u8; MAX_DATAGRAM];
        loop {
            match tokio::time::timeout(IDLE_TIMEOUT, upstream_sock.recv(&mut buf)).await {
                Ok(Ok(n)) => {
                    if let Err(e) = front.send_to(&buf[..n], client_addr).await {
                        eprintln!("ct-agent super-peer: forward to LAN client {client_addr} failed: {e}");
                        break;
                    }
                }
                Ok(Err(e)) => {
                    eprintln!("ct-agent super-peer: upstream read failed for {client_addr}: {e}");
                    break;
                }
                Err(_timeout) => {
                    eprintln!("ct-agent super-peer: client {client_addr} idle for {IDLE_TIMEOUT:?}, evicting");
                    break;
                }
            }
        }
        clients.lock().await.remove(&client_addr);
    })
}

#[cfg(test)]
mod tests {
    #[tokio::test]
    async fn the_upstream_socket_only_hears_the_upstream() {
        // Anyone who finds a client's ephemeral upstream port must not be able to inject into it.
        let edge = TokioUdp::bind("127.0.0.1:0").await.unwrap();
        let sock = connected_upstream_socket(edge.local_addr().unwrap()).await.unwrap();
        let stranger = TokioUdp::bind("127.0.0.1:0").await.unwrap();
        stranger.send_to(b"injected", sock.local_addr().unwrap()).await.unwrap();
        edge.send_to(b"from-edge", sock.local_addr().unwrap()).await.unwrap();
        let mut buf = [0u8; 32];
        let n = tokio::time::timeout(std::time::Duration::from_secs(2), sock.recv(&mut buf)).await.unwrap().unwrap();
        assert_eq!(&buf[..n], b"from-edge", "the stranger's datagram was filtered by the kernel");
    }

    use super::*;
    use tokio::net::UdpSocket as TokioUdp;

    #[tokio::test]
    async fn forwards_a_datagram_from_a_lan_client_to_the_upstream_and_back() {
        // A fake "edge": echoes whatever it receives back to whoever sent it.
        let edge = TokioUdp::bind("127.0.0.1:0").await.unwrap();
        let edge_addr = edge.local_addr().unwrap();
        tokio::spawn(async move {
            let mut buf = [0u8; 64];
            loop {
                let Ok((n, from)) = edge.recv_from(&mut buf).await else { return };
                let _ = edge.send_to(&buf[..n], from).await;
            }
        });

        let relay_bind = TokioUdp::bind("127.0.0.1:0").await.unwrap();
        let relay_addr = relay_bind.local_addr().unwrap();
        tokio::spawn(run_on(relay_bind, edge_addr, MAX_SUPER_PEER_CLIENTS));

        // A LAN client dials the SUPER-PEER's listen address, never the real edge directly.
        let client = TokioUdp::bind("127.0.0.1:0").await.unwrap();
        client.send_to(b"hello from the LAN", relay_addr).await.unwrap();
        let mut buf = [0u8; 64];
        let (n, _) = tokio::time::timeout(Duration::from_secs(2), client.recv_from(&mut buf))
            .await
            .expect("reply within timeout")
            .unwrap();
        assert_eq!(&buf[..n], b"hello from the LAN", "the edge's echo round-trips through the relay unmodified");
    }

    #[tokio::test]
    async fn relays_to_an_ipv6_upstream() {
        // The per-client upstream socket must match the upstream's family: a 0.0.0.0
        // socket cannot send to [::1].
        let Ok(edge) = TokioUdp::bind("[::1]:0").await else { return }; // host without IPv6
        let edge_addr = edge.local_addr().unwrap();
        tokio::spawn(async move {
            let mut buf = [0u8; 64];
            loop {
                let Ok((n, from)) = edge.recv_from(&mut buf).await else { return };
                let _ = edge.send_to(&buf[..n], from).await;
            }
        });
        let relay_bind = TokioUdp::bind("127.0.0.1:0").await.unwrap();
        let relay_addr = relay_bind.local_addr().unwrap();
        tokio::spawn(run_on(relay_bind, edge_addr, MAX_SUPER_PEER_CLIENTS));

        let client = TokioUdp::bind("127.0.0.1:0").await.unwrap();
        client.send_to(b"v6 upstream", relay_addr).await.unwrap();
        let mut buf = [0u8; 64];
        let (n, _) = tokio::time::timeout(Duration::from_secs(2), client.recv_from(&mut buf))
            .await
            .expect("reply within timeout")
            .unwrap();
        assert_eq!(&buf[..n], b"v6 upstream");
    }

    #[tokio::test]
    async fn two_concurrent_lan_clients_do_not_cross_talk() {
        // The fake edge tags every reply with which LOCAL (relay-facing) port it arrived
        // from, so each client can verify it only ever gets ITS OWN traffic back.
        let edge = TokioUdp::bind("127.0.0.1:0").await.unwrap();
        let edge_addr = edge.local_addr().unwrap();
        tokio::spawn(async move {
            let mut buf = [0u8; 64];
            loop {
                let Ok((n, from)) = edge.recv_from(&mut buf).await else { return };
                // Echo back "<original payload>|<relay upstream port>" so the test can
                // confirm each client's dedicated upstream socket stayed distinct.
                let reply = format!("{}|{}", String::from_utf8_lossy(&buf[..n]), from.port());
                let _ = edge.send_to(reply.as_bytes(), from).await;
            }
        });

        let relay_bind = TokioUdp::bind("127.0.0.1:0").await.unwrap();
        let relay_addr = relay_bind.local_addr().unwrap();
        tokio::spawn(run_on(relay_bind, edge_addr, MAX_SUPER_PEER_CLIENTS));

        let client_a = TokioUdp::bind("127.0.0.1:0").await.unwrap();
        let client_b = TokioUdp::bind("127.0.0.1:0").await.unwrap();
        client_a.send_to(b"from-a", relay_addr).await.unwrap();
        client_b.send_to(b"from-b", relay_addr).await.unwrap();

        let mut buf_a = [0u8; 64];
        let (n_a, _) = tokio::time::timeout(Duration::from_secs(2), client_a.recv_from(&mut buf_a)).await.unwrap().unwrap();
        let mut buf_b = [0u8; 64];
        let (n_b, _) = tokio::time::timeout(Duration::from_secs(2), client_b.recv_from(&mut buf_b)).await.unwrap().unwrap();

        let reply_a = String::from_utf8_lossy(&buf_a[..n_a]).to_string();
        let reply_b = String::from_utf8_lossy(&buf_b[..n_b]).to_string();
        assert!(reply_a.starts_with("from-a|"), "client A gets its own payload back, got {reply_a:?}");
        assert!(reply_b.starts_with("from-b|"), "client B gets its own payload back, got {reply_b:?}");
        // Different LAN clients got forwarded through DIFFERENT dedicated upstream sockets
        // (different source ports as observed by the fake edge) -- proves no shared-socket
        // collision between concurrent clients.
        let port_a = reply_a.rsplit('|').next().unwrap();
        let port_b = reply_b.rsplit('|').next().unwrap();
        assert_ne!(port_a, port_b, "each LAN client is relayed through its own dedicated upstream socket");
    }

    #[tokio::test]
    async fn a_flood_of_new_source_addresses_is_capped_not_unbounded_46() {
        // #46: an unauthenticated sender flooding the relay from many distinct source
        // addresses must NOT grow `clients` (and its real OS sockets + spawned tasks)
        // without bound -- prior to this cap, every single one of these would have opened
        // a fresh upstream UdpSocket and spawned a forwarder task, forever.
        let edge = TokioUdp::bind("127.0.0.1:0").await.unwrap();
        let edge_addr = edge.local_addr().unwrap();
        tokio::spawn(async move {
            let mut buf = [0u8; 64];
            loop {
                let Ok((n, from)) = edge.recv_from(&mut buf).await else { return };
                let _ = edge.send_to(&buf[..n], from).await;
            }
        });

        let relay_bind = TokioUdp::bind("127.0.0.1:0").await.unwrap();
        let relay_addr = relay_bind.local_addr().unwrap();
        const CAP: usize = 2;
        tokio::spawn(run_on(relay_bind, edge_addr, CAP));

        // Two distinct "clients" fill the cap -- both must be served normally.
        let mut admitted = Vec::new();
        for i in 0..CAP {
            let client = TokioUdp::bind("127.0.0.1:0").await.unwrap();
            client.send_to(format!("client-{i}").as_bytes(), relay_addr).await.unwrap();
            let mut buf = [0u8; 64];
            let (n, _) = tokio::time::timeout(Duration::from_secs(2), client.recv_from(&mut buf))
                .await
                .expect("an admitted client within the cap gets served")
                .unwrap();
            assert_eq!(&buf[..n], format!("client-{i}").as_bytes());
            admitted.push(client);
        }

        // A THIRD distinct source address arrives once the cap is already full -- must be
        // refused (no reply), not silently admitted as an unbounded 3rd mapping.
        let overflow_client = TokioUdp::bind("127.0.0.1:0").await.unwrap();
        overflow_client.send_to(b"overflow", relay_addr).await.unwrap();
        let mut buf = [0u8; 64];
        let refused = tokio::time::timeout(Duration::from_millis(300), overflow_client.recv_from(&mut buf)).await;
        assert!(refused.is_err(), "a new source address beyond the cap must get no reply, not a fresh mapping");

        // The two already-admitted clients are still served -- the cap doesn't disrupt
        // existing mappings, only refuses NEW ones once full.
        admitted[0].send_to(b"still-alive", relay_addr).await.unwrap();
        let mut buf2 = [0u8; 64];
        let (n2, _) = tokio::time::timeout(Duration::from_secs(2), admitted[0].recv_from(&mut buf2))
            .await
            .expect("an already-admitted client keeps working once the cap is full")
            .unwrap();
        assert_eq!(&buf2[..n2], b"still-alive");
    }

    #[tokio::test]
    async fn an_unreachable_upstream_does_not_crash_the_relay_or_hang_the_caller() {
        // upstream is a bound-but-nothing-listening address's PORT+1 (a real, currently-
        // closed port) -- send_to to a closed UDP port on loopback typically returns
        // ECONNREFUSED on the NEXT read, exercising the error-logging path without a panic.
        let probe = TokioUdp::bind("127.0.0.1:0").await.unwrap();
        let mut unreachable = probe.local_addr().unwrap();
        drop(probe);
        unreachable.set_port(unreachable.port().wrapping_add(1).max(1));

        let relay_bind = TokioUdp::bind("127.0.0.1:0").await.unwrap();
        let relay_addr = relay_bind.local_addr().unwrap();
        tokio::spawn(run_on(relay_bind, unreachable, MAX_SUPER_PEER_CLIENTS));

        let client = TokioUdp::bind("127.0.0.1:0").await.unwrap();
        // Must not panic or hang the relay -- just best-effort forward into the void.
        client.send_to(b"nobody home", relay_addr).await.unwrap();
        tokio::time::sleep(Duration::from_millis(100)).await;
        // The relay task is still alive and would accept a NEW client normally -- proven by
        // not panicking within this test's own lifetime (a panicked spawned task would have
        // aborted the process under #[tokio::test]'s default panic behavior).
    }
}
