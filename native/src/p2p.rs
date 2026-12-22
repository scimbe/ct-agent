//! Agent Fabric — the **libp2p connectivity seam** (#121 B2-libp2p-seam).
//!
//! This module introduces **libp2p** as the connectivity *substrate* underneath the
//! A2A channel. It is deliberately thin: libp2p supplies a raw, bidirectional byte
//! stream between two peers — over an in-process `MemoryTransport`
//! ([`connected_memory_stream_pair`], #121 B2-libp2p-seam), a real loopback TCP
//! socket ([`connected_tcp_stream_pair`], #121 B2-libp2p-tcp), or a **Circuit-Relay v2**
//! circuit through a third relay node ([`connected_relayed_stream_pair`], #121
//! C-circuit-relay-transport) — and our existing transport-agnostic session
//! ([`crate::channel_run::run_channel_session_on_stream`]) runs the `Noise_IK`
//! handshake + encrypted pump *inside* that stream.
//!
//! ## Trust boundary (the whole point of the seam)
//!
//! - **Invariant #1 — authorization stays our grant, never the libp2p `PeerId`.**
//!   The libp2p transport, its own connection-security (its Noise handshake), and the
//!   `PeerId` it authenticates are **untrusted plumbing**. Admission to a channel is
//!   decided *solely* by the operator-signed grant + the members' channel-attested
//!   Noise static keys, exactly as on every other transport. Nothing in this module
//!   consults the `PeerId` for authorization — it only names the dial target.
//! - **Invariant #2 — confidentiality/integrity are our `Noise_IK`, over the libp2p
//!   stream.** The bytes libp2p carries are already our end-to-end ciphertext; a
//!   compromised or malicious libp2p layer sees only that ciphertext.
//!
//! The Circuit-Relay v2 path ([`connected_relayed_stream_pair`]) proves the relay
//! *mechanism*: two peers reach each other through a third relay node and form the Noise
//! tunnel. The relay stood up here is deliberately **unguarded** — it relays any circuit —
//! which is safe **only** because it is test-only and in-process. Enforcing invariant #3
//! (a superpeer relays a circuit only for a channel it is a grant-member of) is the next
//! slice, `C-membership-gate`. **⚠️ This unguarded relay MUST NOT be wired to a
//! live/public relay node before the membership gate lands.**
//!
//! The DCUtR path ([`connected_dcutr_stream_pair`], #121 B2-dcutr) layers libp2p's
//! **Direct Connection Upgrade through Relay** ([`dcutr::Behaviour`]) onto the relay-client
//! swarms: once two peers are connected *through* the relay, DCUtR coordinates a **direct**
//! connection upgrade (the hole-punch), leaving the relay needed only for setup. This
//! module wires that machinery and proves — on **loopback**, where both peers are already
//! directly reachable, so the upgrade completes trivially or is a no-op — that enabling
//! DCUtR does **not** break the relayed `Noise_IK` session (invariants #1/#2 still hold).
//! The actual *cross-NAT* hole-punch (real NAT'd hosts, no direct reachability) cannot be
//! exercised on loopback and is verified by a **live** real-NAT test, not the cargo gate.
//!
//! The **Kademlia discovery** slice ([`kademlia_publish_and_resolve`], #121 D-kademlia) layers
//! a libp2p `kad` DHT onto the same tokio/TCP transport so a peer can *find* another peer's
//! reachability coordinates by [`ChannelId`] instead of being handed a multiaddr out of band.
//! The DHT record is a `ChannelId → coordinates` mapping whose **value is holder-signed**
//! ([`SignedCoordinateRecord`], **invariant #4**): the channel member signs
//! `domain || channel_id || holder || coordinates` with its ed25519 **holder** key, and a
//! reader **verifies that signature against the record's holder pubkey before trusting the
//! coordinates** ([`SignedCoordinateRecord::verified_coordinates`]). A poisoned record —
//! tampered coordinates or a substituted holder — fails verification and is rejected, so the
//! DHT (like the libp2p `PeerId`, invariant #1) is untrusted plumbing: trust flows only from
//! the holder signature, never from the DHT itself. Only the in-process, loopback-only
//! two-node put/get is exercised by the cargo gate; the real cross-host DHT bootstrap (a
//! central node seeded as the bootstrap peer) is a **live** step, not the cargo gate.

use std::sync::Arc;
use std::time::Duration;

use crate::task_guard::{LiveGauge, TaskGuard, TASKS_LIVE};

#[cfg(test)]
use ct_common::channel::{
    verify_holder_possession, verify_stateless, ChannelId, GrantError, SignedChannelGrant,
    UnixSeconds,
};
#[cfg(test)]
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
#[cfg(test)]
use libp2p::core::transport::MemoryTransport;
use libp2p::core::upgrade::Version;
use libp2p::futures::StreamExt;
#[cfg(test)]
use libp2p::kad::{self, store::MemoryStore, Quorum, Record, RecordKey};
use libp2p::multiaddr::Protocol;
use libp2p::swarm::{NetworkBehaviour, SwarmEvent};
use libp2p::{dcutr, identify, noise, relay, yamux, Multiaddr, StreamProtocol, Swarm, SwarmBuilder, Transport};
use libp2p_stream as stream;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio_util::compat::{Compat, FuturesAsyncReadCompatExt};

type BoxError = Box<dyn std::error::Error + Send + Sync>;

/// The libp2p application-protocol name our channel stream negotiates. This names the
/// *substream protocol*, not an identity — it carries no authorization meaning.
const CT_CHANNEL_PROTOCOL: StreamProtocol = StreamProtocol::new("/ct/channel/1.0.0");

/// A libp2p [`libp2p::Stream`] adapted from `futures`' async-IO traits to Tokio's, so
/// it satisfies the `AsyncRead + AsyncWrite + Unpin` bound of
/// [`crate::channel_run::run_channel_session_on_stream`]. This is the raw, *untrusted*
/// duplex; our `Noise_IK` session runs on top of it.
pub type P2pDuplex = Compat<libp2p::Stream>;

#[cfg(test)]
/// Build a minimal libp2p swarm for the in-memory seam: `MemoryTransport`, upgraded
/// with libp2p-noise (connection security) + yamux (stream multiplexing), driving a
/// single [`stream::Behaviour`] so we can open/accept raw substreams. Every peer gets a
/// fresh libp2p identity; that identity is plumbing — it never gates channel admission
/// (invariant #1).
fn build_memory_swarm() -> Result<Swarm<stream::Behaviour>, BoxError> {
    let swarm = SwarmBuilder::with_new_identity()
        .with_tokio()
        .with_other_transport(|keypair| {
            Ok::<_, BoxError>(
                MemoryTransport::default()
                    .upgrade(Version::V1)
                    .authenticate(noise::Config::new(keypair)?)
                    .multiplex(yamux::Config::default()),
            )
        })?
        .with_behaviour(|_| stream::Behaviour::new())?
        .build();
    Ok(swarm)
}

#[cfg(test)]
/// Connect two in-process libp2p peers over `MemoryTransport` and open a single raw
/// stream between them, returning each side as an `AsyncRead + AsyncWrite + Unpin`
/// duplex (the `(dialer, listener)` pair). The two swarms are then driven forever on
/// detached tasks so the underlying yamux connection keeps flowing for the lifetime of
/// the returned streams; dropping both streams (and the returned duplexes) lets the
/// test runtime reap those tasks on shutdown.
///
/// The libp2p `PeerId` here is used *only* to name the dial target — it is not, and
/// must not become, an authorization input (invariant #1). Callers layer
/// [`crate::channel_run::run_channel_session_on_stream`] on top for auth + encryption.
pub async fn connected_memory_stream_pair() -> Result<(P2pDuplex, P2pDuplex), BoxError> {
    let mut dialer = build_memory_swarm()?;
    let mut listener = build_memory_swarm()?;

    let listener_peer = *listener.local_peer_id();

    // Control handles drive substreams; the swarms themselves must be polled for the
    // controls to make progress (done in the detached drivers below).
    let mut dialer_control = dialer.behaviour().new_control();
    let mut incoming = listener
        .behaviour()
        .new_control()
        .accept(CT_CHANNEL_PROTOCOL)?;

    // A private in-process memory port; random so concurrent tests never collide.
    let port: u64 = rand::random();
    let listen_addr: Multiaddr = format!("/memory/{port}").parse()?;
    listener.listen_on(listen_addr.clone())?;

    // Listener side: pump the swarm and hand back the first inbound stream.
    let (inbound_tx, inbound_rx) = tokio::sync::oneshot::channel();
    tokio::spawn(async move {
        let mut inbound_tx = Some(inbound_tx);
        loop {
            tokio::select! {
                _ = listener.next() => {}
                Some((_peer, stream)) = incoming.next() => {
                    if let Some(tx) = inbound_tx.take() {
                        let _ = tx.send(stream);
                    }
                }
            }
        }
    });

    // Dialer side: dial the listener, wait until the connection is established, then
    // open the substream while continuing to pump the swarm.
    let (outbound_tx, outbound_rx) = tokio::sync::oneshot::channel();
    tokio::spawn(async move {
        if dialer.dial(listen_addr).is_err() {
            return;
        }
        // Open only once connected: open_stream requires a live connection to the peer.
        loop {
            match dialer.next().await {
                Some(SwarmEvent::ConnectionEstablished { .. }) => break,
                Some(_) => {}
                None => return,
            }
        }
        let open = dialer_control.open_stream(listener_peer, CT_CHANNEL_PROTOCOL);
        tokio::pin!(open);
        let mut outbound_tx = Some(outbound_tx);
        loop {
            tokio::select! {
                _ = dialer.next() => {}
                res = &mut open, if outbound_tx.is_some() => {
                    if let (Ok(stream), Some(tx)) = (res, outbound_tx.take()) {
                        let _ = tx.send(stream);
                    }
                }
            }
        }
    });

    let dialer_stream = outbound_rx.await?;
    let listener_stream = inbound_rx.await?;
    Ok((dialer_stream.compat(), listener_stream.compat()))
}

#[cfg(test)]
/// Build a libp2p swarm for the real-TCP seam: a Tokio TCP transport upgraded with
/// libp2p-noise (connection security) + yamux (muxer), driving a single
/// [`stream::Behaviour`]. Structurally identical to [`build_memory_swarm`] except the
/// transport is real loopback TCP instead of `MemoryTransport`. As on every transport,
/// the fresh libp2p identity is plumbing — it never gates channel admission (invariant #1).
fn build_tcp_swarm() -> Result<Swarm<stream::Behaviour>, BoxError> {
    let swarm = SwarmBuilder::with_new_identity()
        .with_tokio()
        .with_tcp(
            Default::default(),
            noise::Config::new,
            yamux::Config::default,
        )?
        .with_behaviour(|_| stream::Behaviour::new())?
        .build();
    Ok(swarm)
}

#[cfg(test)]
/// Connect two libp2p peers over a **real loopback TCP transport** and open a single raw
/// stream between them, returning each side as an `AsyncRead + AsyncWrite + Unpin` duplex
/// (the `(dialer, listener)` pair). This is the real-network counterpart of
/// [`connected_memory_stream_pair`]: peer A (the listener) binds `127.0.0.1:0`, and once
/// the OS assigns a port we learn the concrete listen [`Multiaddr`] from
/// `NewListenAddr`; peer B then **dials that multiaddr** and opens the substream. Both
/// swarms are driven forever on detached tasks so the yamux connection keeps flowing for
/// the lifetime of the returned streams.
///
/// Real sockets add connection-setup timing the in-memory path doesn't: we await the
/// listen address before dialing and await `ConnectionEstablished` before `open_stream`
/// (which requires a live connection), so nothing races. As on the memory path, the
/// libp2p `PeerId` only names the dial target — it is never an authorization input
/// (invariant #1); callers layer
/// [`crate::channel_run::run_channel_session_on_stream`] on top for auth + encryption.
pub async fn connected_tcp_stream_pair() -> Result<(P2pDuplex, P2pDuplex), BoxError> {
    let mut dialer = build_tcp_swarm()?;
    let mut listener = build_tcp_swarm()?;

    let listener_peer = *listener.local_peer_id();

    // Control handles drive substreams; the swarms themselves must be polled for the
    // controls to make progress (done in the detached drivers below).
    let mut dialer_control = dialer.behaviour().new_control();
    let mut incoming = listener
        .behaviour()
        .new_control()
        .accept(CT_CHANNEL_PROTOCOL)?;

    // Bind loopback with an OS-assigned port; the concrete address isn't known until the
    // transport reports `NewListenAddr`.
    listener.listen_on("/ip4/127.0.0.1/tcp/0".parse()?)?;
    let listen_addr: Multiaddr = loop {
        match listener.next().await {
            Some(SwarmEvent::NewListenAddr { address, .. }) => break address,
            Some(_) => {}
            None => return Err("listener swarm closed before reporting a listen address".into()),
        }
    };
    // The multiaddr B dials, with A's peer id appended (`…/tcp/<port>/p2p/<peer>`). The
    // `PeerId` here only names/verifies the dial target — never an authz input.
    let dial_addr = listen_addr
        .with_p2p(listener_peer)
        .map_err(|_| "append /p2p/<peer> to the listen multiaddr")?;

    // Listener side: pump the swarm and hand back the first inbound stream.
    let (inbound_tx, inbound_rx) = tokio::sync::oneshot::channel();
    tokio::spawn(async move {
        let mut inbound_tx = Some(inbound_tx);
        loop {
            tokio::select! {
                _ = listener.next() => {}
                Some((_peer, stream)) = incoming.next() => {
                    if let Some(tx) = inbound_tx.take() {
                        let _ = tx.send(stream);
                    }
                }
            }
        }
    });

    // Dialer side: dial the listener's multiaddr, wait until the connection is
    // established, then open the substream while continuing to pump the swarm.
    let (outbound_tx, outbound_rx) = tokio::sync::oneshot::channel();
    tokio::spawn(async move {
        if dialer.dial(dial_addr).is_err() {
            return;
        }
        loop {
            match dialer.next().await {
                Some(SwarmEvent::ConnectionEstablished { .. }) => break,
                Some(_) => {}
                None => return,
            }
        }
        let open = dialer_control.open_stream(listener_peer, CT_CHANNEL_PROTOCOL);
        tokio::pin!(open);
        let mut outbound_tx = Some(outbound_tx);
        loop {
            tokio::select! {
                _ = dialer.next() => {}
                res = &mut open, if outbound_tx.is_some() => {
                    if let (Ok(stream), Some(tx)) = (res, outbound_tx.take()) {
                        let _ = tx.send(stream);
                    }
                }
            }
        }
    });

    let dialer_stream = outbound_rx.await?;
    let listener_stream = inbound_rx.await?;
    Ok((dialer_stream.compat(), listener_stream.compat()))
}

#[cfg(test)]
/// The behaviour a **relay client** peer runs: the libp2p Circuit-Relay v2 client
/// (installed by `SwarmBuilder::with_relay_client`, which also splices its relayed
/// transport in alongside TCP) composed with the raw-substream [`stream::Behaviour`] we
/// open our channel stream over. Neither the relay client nor its `PeerId` is an
/// authorization input (invariant #1) — they only route bytes.
#[derive(NetworkBehaviour)]
struct RelayClientBehaviour {
    relay_client: relay::client::Behaviour,
    stream: stream::Behaviour,
}

/// The **relay node**'s behaviour: the Circuit-Relay v2 *server* plus an `identify` server. The
/// identify server is essential for the cross-NAT punch (#136) — when a client connects to the
/// relay over QUIC, identify reports back the client's **observed reflexive** (public NAT-mapped)
/// address, which the client then advertises as its DCUtR punch candidate. Without it a client
/// knows only its private listen addr and the direct upgrade fails `NoAddresses`.
#[derive(NetworkBehaviour)]
struct RelayServerBehaviour {
    relay: relay::Behaviour,
    identify: identify::Behaviour,
}

/// Decode a 64-hex `CT_RELAY_NODE_KEY` into a 32-byte ed25519 seed. `None` on anything but
/// exactly 64 valid hex characters — no panics on malformed input.
fn relay_node_key_seed(hex: &str) -> Option<[u8; 32]> {
    crate::codec::hex_decode::<32>(hex.trim())
}

/// ct-agent#173: env var that lets an operator deliberately bind `ct-agent relay-node` to a
/// public address (`1`/`true`/`yes`), overriding [`relay_bind_policy`]'s refusal.
pub const RELAY_ALLOW_PUBLIC_BIND_ENV: &str = "CT_RELAY_ALLOW_PUBLIC_BIND";

/// ct-agent#173: whether `ip` is one this unguarded relay may listen on without an explicit
/// override -- loopback, RFC 1918 private (10/8, 172.16/12, 192.168/16), IPv4 link-local
/// (169.254/16), IPv6 unique-local (fc00::/7) or link-local (fe80::/10), and the IPv4-mapped
/// IPv6 forms of the IPv4 ranges. The unspecified addresses (`0.0.0.0`, `::`) bind EVERY
/// interface, public ones included, and are therefore never internal.
fn is_internal_bind_ip(ip: std::net::IpAddr) -> bool {
    use std::net::IpAddr;
    match ip {
        IpAddr::V4(v4) => v4.is_loopback() || v4.is_private() || v4.is_link_local(),
        IpAddr::V6(v6) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                return is_internal_bind_ip(IpAddr::V4(v4));
            }
            let s0 = v6.segments()[0];
            v6.is_loopback() || (s0 & 0xfe00) == 0xfc00 || (s0 & 0xffc0) == 0xfe80
        }
    }
}

/// ct-agent#173: the bind policy for `ct-agent relay-node`. This relay accepts a reservation
/// or circuit from ANY peer ([`build_relay_swarm`] is deliberately unguarded); its only gate
/// is network isolation behind the edge's `:443` relay-gate. So a listen address that is not
/// loopback/private (see [`is_internal_bind_ip`]) is refused with the reason named, unless
/// `allow_public` (`CT_RELAY_ALLOW_PUBLIC_BIND=1`) says the operator meant it. Pure: the
/// caller logs the decision.
pub fn relay_bind_policy(addr: &std::net::SocketAddr, allow_public: bool) -> Result<(), String> {
    if is_internal_bind_ip(addr.ip()) || allow_public {
        return Ok(());
    }
    Err(format!(
        "relay-node: refusing to bind {addr}: not a loopback/private address (RFC 1918, unique-local \
         fc00::/7, link-local) -- this relay is unguarded and must only be reachable through the \
         edge's :443 relay-gate; set {RELAY_ALLOW_PUBLIC_BIND_ENV}=1 to bind a public address \
         deliberately (ct-agent#173)"
    ))
}

/// ct-agent#173: the first `/ip4/..` or `/ip6/..` component of a listen multiaddr as a
/// `SocketAddr` (the port, if any `/tcp/`/`/udp/` component follows, else 0) -- `None` when the
/// string is not a multiaddr or names no IP at all (`/dns4/..`, `/memory/..`).
pub fn relay_listen_socket_addr(listen: &str) -> Option<std::net::SocketAddr> {
    let ma: Multiaddr = listen.parse().ok()?;
    let ip = ma.iter().find_map(|p| match p {
        Protocol::Ip4(ip) => Some(std::net::IpAddr::V4(ip)),
        Protocol::Ip6(ip) => Some(std::net::IpAddr::V6(ip)),
        _ => None,
    })?;
    let port = ma
        .iter()
        .find_map(|p| match p {
            Protocol::Tcp(port) | Protocol::Udp(port) => Some(port),
            _ => None,
        })
        .unwrap_or(0);
    Some(std::net::SocketAddr::new(ip, port))
}

/// ct-agent#173: [`relay_bind_policy`] applied to the raw `CT_RELAY_LISTEN` multiaddr. A listen
/// address without an IP component cannot be classified and is refused unless `allow_public`.
/// `Ok(true)` means the address is internal, `Ok(false)` that only the override admitted it.
pub fn relay_listen_policy(listen: &str, allow_public: bool) -> Result<bool, String> {
    match relay_listen_socket_addr(listen) {
        Some(addr) => relay_bind_policy(&addr, allow_public).map(|()| is_internal_bind_ip(addr.ip())),
        None if allow_public => Ok(false),
        None => Err(format!(
            "relay-node: refusing to bind {listen}: CT_RELAY_LISTEN must name an /ip4/ or /ip6/ \
             address so its reachability can be classified (set {RELAY_ALLOW_PUBLIC_BIND_ENV}=1 to \
             skip the check deliberately) (ct-agent#173)"
        )),
    }
}

/// #388: the one identify protocol string the relay and every DCUtR client swarm must agree on
/// -- [`build_relay_swarm`], [`build_dcutr_relay_client_swarm`] and
/// [`build_dcutr_relay_client_swarm_over_stream`] all construct an `identify::Behaviour` with
/// this exact string, which is how a client's `identify::Event::Received` ever fires for the
/// relay's reports at all.
const DCUTR_IDENTIFY_PROTOCOL: &str = "/ct-dcutr-id/1.0.0";

/// Build the **relay node**'s swarm: a Tokio TCP transport upgraded with libp2p-noise +
/// yamux, driving the Circuit-Relay v2 **server** [`relay::Behaviour`]. This node forwards
/// circuits between clients; it terminates none of our channel traffic and never sees
/// anything but our end-to-end ciphertext (invariant #2).
///
/// ⚠️ This relay is **unguarded** — `relay::Config::default()` accepts a reservation/circuit
/// from any peer. That is safe **only** because this helper is test-only and in-process; a
/// live/public relay MUST first gain the invariant-#3 membership gate (`C-membership-gate`).
///
/// Identity: `CT_RELAY_NODE_KEY` (64-hex ed25519 seed), when set, gives this swarm a STABLE
/// libp2p identity instead of a fresh one every run. Production needs this: the edge's
/// `:443` relay-gate tells a connecting client which `PeerId` to expect (so its relay-client
/// transport can dial `<relay>/p2p/<id>/p2p-circuit`) — a fresh id per restart would break
/// every already-configured `CT_EDGE_RELAY_NODE_PEER`. The nat-lab harness leaves it unset
/// (a fresh identity per lab run is exactly what it wants).
fn build_relay_swarm() -> Result<Swarm<RelayServerBehaviour>, BoxError> {
    build_relay_swarm_with(relay::Config::default())
}

/// [`build_relay_swarm`] with an explicit Circuit-Relay v2 server [`relay::Config`] (ct-agent#342
/// tests run a relay with a deliberately small per-circuit byte limit). Production passes
/// `relay::Config::default()`: 128 KiB and 2 minutes per circuit (libp2p-relay 0.21.1).
fn build_relay_swarm_with(relay_config: relay::Config) -> Result<Swarm<RelayServerBehaviour>, BoxError> {
    let identity = match std::env::var("CT_RELAY_NODE_KEY").ok().filter(|s| !s.trim().is_empty()) {
        Some(hex) => {
            let seed = relay_node_key_seed(&hex)
                .ok_or_else(|| -> BoxError { "CT_RELAY_NODE_KEY: expected 64 hex chars (32 bytes)".into() })?;
            SwarmBuilder::with_existing_identity(libp2p::identity::Keypair::ed25519_from_bytes(seed)?)
        }
        None => SwarmBuilder::with_new_identity(),
    };
    let swarm = identity
        .with_tokio()
        .with_tcp(Default::default(), noise::Config::new, yamux::Config::default)?
        // #136: also relay over QUIC. If clients reach the relay over QUIC, `identify` observes
        // (and shares) their QUIC reflexive address — the candidate DCUtR punches toward. Over a
        // TCP-only relay leg, identify only surfaces TCP addresses and the QUIC punch has none
        // (`dcutr NoAddresses`).
        .with_quic()
        // #136: the relay MUST run an identify SERVER. That is what tells a connecting client its
        // own **observed reflexive** (public NAT-mapped) QUIC address — the only address DCUtR can
        // punch toward. Without identify on the relay the client learns only its private listen
        // addr and the upgrade dies `NoAddresses` (confirmed in the netns lab). Same protocol
        // string as the client so the exchange is symmetric.
        .with_behaviour(|key| RelayServerBehaviour {
            relay: relay::Behaviour::new(key.public().to_peer_id(), relay_config),
            identify: identify::Behaviour::new(identify::Config::new(
                DCUTR_IDENTIFY_PROTOCOL.to_string(),
                key.public(),
            )),
        })?
        // Keep an otherwise-idle connection (a held reservation carries no app substream)
        // alive long enough for the relayed dial + substream to complete.
        .with_swarm_config(|c| c.with_idle_connection_timeout(Duration::from_secs(30)))
        .build();
    Ok(swarm)
}

/// #136 N-rig-2b: run the Circuit-Relay v2 relay node as a standalone process. It listens on
/// `listen`, prints each bound multiaddr as `<addr>/p2p/<peerid>` on its own stdout line (so a
/// caller can learn its dialable address), then drives the swarm forever. Named for its
/// original nat-lab-only use; also the production `ct-agent relay-node` subcommand's core loop
/// (kept as one function, not duplicated, so both paths run identically-tested code).
///
/// This relay's own protocol-level acceptance is unguarded ([`build_relay_swarm`] uses
/// `relay::Config::default()`; invariant #3's `C-membership-gate`, `authorize_relay_circuit*`,
/// is deliberately NOT wired at this layer). That is safe in **exactly one** production
/// topology: bound to an internal-only address that is never reachable except through the
/// edge's `:443` relay-gate leg (`crates/edge/src/relay_gate.rs` in CADS-Tunnel), which performs
/// the grant + possession pre-auth *before* ever splicing a byte here — network isolation is
/// this relay's gate, not anything it checks itself. **Never bind this to a publicly reachable
/// address directly** (no CT_CHANNEL_CIRCUIT_RELAY documentation should ever point a client
/// straight at a `relay-node` port — only at the edge's `:443` relay-gate ALPN); doing so would
/// ship an open relay.
pub async fn nat_lab_relay(listen: &str) -> Result<(), BoxError> {
    let mut swarm = build_relay_swarm()?;
    let peer = *swarm.local_peer_id();
    swarm.listen_on(listen.parse::<Multiaddr>()?)?;
    eprintln!("nat-lab relay: peer {peer}, requested listen {listen}");
    loop {
        // #248: this loop used to match ONLY `NewListenAddr` and silently drop every other
        // swarm event -- connections, reservations, circuits, dial errors, all invisible.
        // Live-reproduced: a real DCUtR round through this exact relay-node failed with a
        // downstream "early eof", and this process's own log had nothing at all for the
        // whole window -- no way to tell whether a reservation was ever made, a circuit was
        // ever opened, or the relay refused/dropped something silently. Logging every event
        // this behaviour actually produces is the only way to find out.
        match swarm.select_next_some().await {
            SwarmEvent::NewListenAddr { address, .. } => {
                // The Circuit-Relay v2 server MUST advertise its own external address or a
                // client's reservation is refused (`NoAddressesInReservation`) — confirm the
                // bound address explicitly (as the in-process harness does). Without this the
                // punch clients never reserve. (The relay now ALSO runs an identify server —
                // see `RelayServerBehaviour` — so a connecting client learns its own
                // reflexive address for the DCUtR punch.)
                swarm.add_external_address(address.clone());
                println!("{address}/p2p/{peer}");
            }
            SwarmEvent::ConnectionEstablished { peer_id, endpoint, .. } => {
                eprintln!("nat-lab relay: connection established with {peer_id} via {:?}", endpoint.get_remote_address());
            }
            SwarmEvent::ConnectionClosed { peer_id, cause, .. } => {
                eprintln!("nat-lab relay: connection closed with {peer_id}: {cause:?}");
            }
            SwarmEvent::IncomingConnectionError { error, send_back_addr, .. } => {
                eprintln!("nat-lab relay: incoming connection from {send_back_addr} failed: {error}");
            }
            SwarmEvent::OutgoingConnectionError { peer_id, error, .. } => {
                eprintln!("nat-lab relay: outgoing connection to {peer_id:?} failed: {error}");
            }
            SwarmEvent::Behaviour(RelayServerBehaviourEvent::Relay(ev)) => {
                eprintln!("nat-lab relay: relay event: {ev:?}");
            }
            SwarmEvent::Behaviour(RelayServerBehaviourEvent::Identify(identify::Event::Error { peer_id, error, .. })) => {
                eprintln!("nat-lab relay: identify error with {peer_id}: {error}");
            }
            _ => {}
        }
    }
}

/// #248 (found live by the `#248` intern while chasing a bob-1<->bob-2 DCUtR mismatch,
/// matches the same bug class `#137`/`883e20f` already closed for the `#104` in-band-upgrade
/// path): whether a `Multiaddr` carries a global-unicast IP -- the SSRF guard this module's
/// three `identify::Event::Received` handlers were missing. An `identify`-reported
/// `observed_addr` is **not** trustworthy by construction; over a proxied hop (e.g. the edge
/// splicing a relay-gate connection to relay-node) it can be the PROXY's own
/// internal/Docker-range address, not the real peer's -- registering it via
/// `add_external_address` would poison the DCUtR candidate pool with a bogus, non-routable
/// target. Extracts the first `Ip4`/`Ip6` component and defers to
/// [`ct_common::channel::is_global_unicast`] (the port is irrelevant to that classification,
/// so `0` is used as a placeholder). A `Multiaddr` with no IP component at all (e.g. a bare
/// `/memory/...` address) is never global-unicast.
#[cfg(any(test, feature = "nat-lab"))]
fn multiaddr_is_global_unicast(ma: &Multiaddr) -> bool {
    ma.iter()
        .find_map(|p| match p {
            Protocol::Ip4(ip) => Some(std::net::IpAddr::V4(ip)),
            Protocol::Ip6(ip) => Some(std::net::IpAddr::V6(ip)),
            _ => None,
        })
        .is_some_and(|ip| ct_common::channel::is_global_unicast(std::net::SocketAddr::new(ip, 0)))
}

/// #136 DCUtR **sequencing**: connect to the relay and pump events until identify reports our
/// **reflexive** (public NAT-mapped) external address, confirming it as an external address
/// BEFORE we become dialable / dial the peer. This is the standard libp2p DCUtR ordering: the
/// hole-punch auto-fires the moment the relayed peer connection forms, and DCUtR's `Connect`
/// carries only the external addresses confirmed *at that instant*. If identify hasn't yet run,
/// the Connect goes out address-less and the upgrade dies `NoAddresses` — exactly what the lab
/// showed. Waiting here guarantees the address is in hand first.
#[cfg(any(test, feature = "nat-lab"))]
async fn await_reflexive_via_relay(
    swarm: &mut Swarm<DcutrRelayClientBehaviour>,
    relay: Multiaddr,
) -> Result<(), BoxError> {
    swarm.dial(relay)?;
    let deadline = tokio::time::sleep(Duration::from_secs(20));
    tokio::pin!(deadline);
    loop {
        tokio::select! {
            _ = &mut deadline => return Err("nat-lab: no reflexive address from the relay within 20s".into()),
            ev = swarm.select_next_some() => {
                if let SwarmEvent::Behaviour(DcutrRelayClientBehaviourEvent::Identify(
                    identify::Event::Received { info, .. },
                )) = ev
                {
                    if !info.observed_addr.iter().any(|p| matches!(p, Protocol::P2pCircuit))
                        && multiaddr_is_global_unicast(&info.observed_addr)
                    {
                        eprintln!("reflexive confirmed via relay: {}", info.observed_addr);
                        swarm.add_external_address(info.observed_addr);
                        return Ok(());
                    }
                }
            }
        }
    }
}

/// #136 N-rig-2b part 2 (**test-only**, `nat-lab` feature): the **listen** punch client — the
/// relay-only peer that *accepts* a punch. Builds a DCUtR client, listens on QUIC (a punchable
/// UDP reflexive address), reserves a slot on `relay` (`<relay>/p2p/<relay-id>`), prints its
/// dialable via-relay address (`LISTEN-ADDR <relay-circuit>/p2p/<self>`) once reserved, then
/// waits for DCUtR to upgrade the relayed connection to **direct** — printing `PUNCH-OK` and
/// exiting on `dcutr::Event { result: Ok(_) }`. Times out (non-zero) if no upgrade occurs.
#[cfg(any(test, feature = "nat-lab"))]
pub async fn nat_lab_listen(relay: Multiaddr) -> Result<(), BoxError> {
    let mut swarm = build_dcutr_relay_client_swarm()?;
    let me = *swarm.local_peer_id();
    swarm.listen_on("/ip4/0.0.0.0/udp/0/quic-v1".parse()?)?; // punchable QUIC reflexive address
    // #136 Fix B: also offer a direct TCP candidate so DCUtR can attempt "TCP Simultaneous
    // Connect" — the only punch transport that survives the host's UDP/QUIC DPI block (source-2
    // confirmed 0/4 UDP ports punchable externally on the live plane; TCP the sole survivor).
    // The client already carries a TCP transport; this listen makes its reflexive TCP addr — the
    // one identify observes over the (TCP) relay leg — a usable punch candidate, not QUIC-only.
    swarm.listen_on("/ip4/0.0.0.0/tcp/0".parse()?)?; // punchable TCP reflexive address (Fix B)
    // #136 sequencing: learn+confirm our reflexive addr from the relay BEFORE reserving (becoming
    // dialable), so the punch that follows has a confirmed external addr to advertise.
    await_reflexive_via_relay(&mut swarm, relay.clone()).await?;
    let relay_circuit = relay.with(Protocol::P2pCircuit);
    swarm.listen_on(relay_circuit.clone())?; // reserve on the relay
    let deadline = tokio::time::sleep(Duration::from_secs(40));
    tokio::pin!(deadline);
    loop {
        tokio::select! {
            _ = &mut deadline => return Err("nat-lab listen: no direct upgrade within 40s".into()),
            ev = swarm.select_next_some() => match ev {
                // Advertise our DIRECT (non-relayed) QUIC listen addresses as external candidates
                // so DCUtR has something to punch toward — without this the inbound side reports
                // NoAddresses and the upgrade fails.
                SwarmEvent::NewListenAddr { address, .. }
                    if !address.iter().any(|p| matches!(p, Protocol::P2pCircuit)) =>
                {
                    swarm.add_external_address(address);
                }
                // The relay observed our PUBLIC reflexive QUIC endpoint over the port-reused QUIC
                // socket (libp2p's quinn Endpoint listens + dials on the same UDP port, so the
                // observed source == our listener's NAT mapping). Feeding it as an external
                // candidate gives DCUtR a *punchable* address to offer — without it the swarm only
                // knows its private `10.0.x.2` listen addr and the upgrade dies with `NoAddresses`.
                SwarmEvent::Behaviour(DcutrRelayClientBehaviourEvent::Identify(
                    identify::Event::Received { info, .. },
                )) if !info.observed_addr.iter().any(|p| matches!(p, Protocol::P2pCircuit))
                    && multiaddr_is_global_unicast(&info.observed_addr) =>
                {
                    eprintln!("listen: relay-observed reflexive {}", info.observed_addr);
                    swarm.add_external_address(info.observed_addr);
                }
                SwarmEvent::Behaviour(DcutrRelayClientBehaviourEvent::RelayClient(
                    relay::client::Event::ReservationReqAccepted { .. },
                )) => println!("LISTEN-ADDR {}/p2p/{}", relay_circuit, me),
                SwarmEvent::Behaviour(DcutrRelayClientBehaviourEvent::Dcutr(e)) => {
                    eprintln!("listen: dcutr event: {e:?}");
                    if matches!(e, dcutr::Event { result: Ok(_), .. }) {
                        println!("PUNCH-OK");
                        return Ok(());
                    }
                }
                _ => {}
            }
        }
    }
}

/// #136 N-rig-2b part 2 (**test-only**, `nat-lab` feature): the **dial** punch client — dials
/// the listener through the relay (`peer_via_relay` = `<relay>/p2p-circuit/p2p/<listener>`),
/// listening on QUIC so it too has a punchable reflexive address, then waits for DCUtR to
/// upgrade the relayed connection to **direct** — printing `PUNCH-OK` and exiting on
/// `dcutr::Event { result: Ok(_) }`. Times out (non-zero) if no upgrade occurs.
#[cfg(any(test, feature = "nat-lab"))]
pub async fn nat_lab_dial(peer_via_relay: Multiaddr) -> Result<(), BoxError> {
    let mut swarm = build_dcutr_relay_client_swarm()?;
    swarm.listen_on("/ip4/0.0.0.0/udp/0/quic-v1".parse()?)?; // punchable QUIC reflexive address
    // #136 Fix B: also offer a direct TCP candidate so DCUtR can attempt "TCP Simultaneous
    // Connect" — the only punch transport that survives the host's UDP/QUIC DPI block (source-2
    // confirmed 0/4 UDP ports punchable externally on the live plane; TCP the sole survivor).
    // The client already carries a TCP transport; this listen makes its reflexive TCP addr — the
    // one identify observes over the (TCP) relay leg — a usable punch candidate, not QUIC-only.
    swarm.listen_on("/ip4/0.0.0.0/tcp/0".parse()?)?; // punchable TCP reflexive address (Fix B)
    // #136 sequencing: confirm our reflexive addr from the relay BEFORE dialing the peer. The
    // relay addr is the prefix of `peer_via_relay` up to the `/p2p-circuit` hop.
    let relay_addr: Multiaddr = peer_via_relay
        .iter()
        .take_while(|p| !matches!(p, Protocol::P2pCircuit))
        .collect();
    await_reflexive_via_relay(&mut swarm, relay_addr).await?;
    swarm.dial(peer_via_relay)?; // dial the listener through the relay
    let deadline = tokio::time::sleep(Duration::from_secs(40));
    tokio::pin!(deadline);
    loop {
        tokio::select! {
            _ = &mut deadline => return Err("nat-lab dial: no direct upgrade within 40s".into()),
            ev = swarm.select_next_some() => {
                // Advertise our direct QUIC listen addresses as external candidates (as the
                // listener does) so DCUtR can punch in both directions.
                if let SwarmEvent::NewListenAddr { address, .. } = &ev {
                    if !address.iter().any(|p| matches!(p, Protocol::P2pCircuit)) {
                        swarm.add_external_address(address.clone());
                    }
                }
                // Feed the relay-observed PUBLIC reflexive QUIC endpoint as an external candidate
                // (see the listener) so DCUtR punches toward our NAT mapping, not our private addr.
                if let SwarmEvent::Behaviour(DcutrRelayClientBehaviourEvent::Identify(
                    identify::Event::Received { info, .. },
                )) = &ev
                {
                    if !info.observed_addr.iter().any(|p| matches!(p, Protocol::P2pCircuit))
                        && multiaddr_is_global_unicast(&info.observed_addr)
                    {
                        eprintln!("dial: relay-observed reflexive {}", info.observed_addr);
                        swarm.add_external_address(info.observed_addr.clone());
                    }
                }
                if let SwarmEvent::Behaviour(DcutrRelayClientBehaviourEvent::Dcutr(e)) = &ev {
                    eprintln!("dial: dcutr event: {e:?}");
                }
                if let SwarmEvent::Behaviour(DcutrRelayClientBehaviourEvent::Dcutr(
                    dcutr::Event { result: Ok(_), .. },
                )) = ev
                {
                    println!("PUNCH-OK");
                    return Ok(());
                }
            }
        }
    }
}

#[cfg(test)]
/// Build a **relay client**'s swarm: TCP + noise + yamux, plus the Circuit-Relay v2 client
/// transport (`with_relay_client`) so this peer can make a reservation on / dial through a
/// relay, driving the composite [`RelayClientBehaviour`]. As on every transport, the fresh
/// libp2p identity is plumbing — it never gates channel admission (invariant #1).
fn build_relay_client_swarm() -> Result<Swarm<RelayClientBehaviour>, BoxError> {
    let swarm = SwarmBuilder::with_new_identity()
        .with_tokio()
        .with_tcp(Default::default(), noise::Config::new, yamux::Config::default)?
        .with_relay_client(noise::Config::new, yamux::Config::default)?
        .with_behaviour(|_key, relay_client| RelayClientBehaviour {
            relay_client,
            stream: stream::Behaviour::new(),
        })?
        .with_swarm_config(|c| c.with_idle_connection_timeout(Duration::from_secs(30)))
        .build();
    Ok(swarm)
}

/// The behaviour a **DCUtR-enabled relay client** peer runs: the same Circuit-Relay v2
/// client + raw-substream [`stream::Behaviour`] as [`RelayClientBehaviour`], plus libp2p's
/// [`dcutr::Behaviour`] (Direct Connection Upgrade through Relay — the hole-punch). DCUtR
/// observes the relayed connection and coordinates a **direct** connection upgrade so the
/// relay is only needed for setup. Neither the relay client, DCUtR, nor any `PeerId` is an
/// authorization input (invariant #1) — they only route/upgrade bytes; our `Noise_IK` still
/// runs end-to-end inside the `/ct/channel/1.0.0` substream (invariant #2).
#[derive(NetworkBehaviour)]
pub(crate) struct DcutrRelayClientBehaviour {
    relay_client: relay::client::Behaviour,
    dcutr: dcutr::Behaviour,
    // #136: `identify` is what lets each peer learn its own **reflexive** (observed public)
    // address — the address DCUtR advertises + punches toward. On loopback it is redundant (the
    // local address is already reachable), but a real cross-NAT hole-punch cannot start without
    // it: with no observed address there is nothing for the peer to tell the other to punch to.
    identify: identify::Behaviour,
    stream: stream::Behaviour,
    // #248: seeds `dcutr::Behaviour`'s own candidate pool with a genuinely trustworthy address
    // (see `SeedExternalAddr`'s own doc comment for why `Swarm::add_external_address` alone does
    // NOT reach it).
    seed_reflexive: SeedExternalAddr,
}

/// #248: a `NetworkBehaviour` whose only job is to seed the swarm's OTHER behaviours with one
/// caller-supplied external-address candidate, once, via `ToSwarm::NewExternalAddrCandidate`.
///
/// `Swarm::add_external_address` looks like the right API for this (it IS the public,
/// documented way to register a confirmed external address) — but it isn't: it only broadcasts
/// `FromSwarm::ExternalAddrConfirmed`, and `dcutr::Behaviour::on_swarm_event` (confirmed via
/// direct crate-source inspection, `libp2p-dcutr-0.14.1`'s `behaviour.rs`) does not handle that
/// variant at all — its `match` only has arms for `ConnectionClosed`, `DialFailure`, and
/// `NewExternalAddrCandidate` (which feeds its own internal `Candidates` LRU cache, the actual
/// pool DCUtR's hole-punch attempts draw from). `identify::Behaviour` reaches that pool by
/// emitting `ToSwarm::NewExternalAddrCandidate` from its own `poll()` for every peer-reported
/// `observed_addr` it sees — unfiltered, which is the root of the ORIGINAL bug this whole thread
/// chases: a proxied hop's bogus, non-global-unicast "observed" address reaches DCUtR's pool the
/// same way a real one would, and there is no way to evict it once added (the `Candidates`
/// LRU has no removal hook, and `dcutr` never listens for `ExternalAddrExpired` either).
///
/// There is no public `Swarm`-level API to inject a `NewExternalAddrCandidate` directly — it is
/// only ever synthesized by the swarm dispatch loop when a COMPOSED behaviour's own `poll()`
/// returns that `ToSwarm` variant. This behaviour does exactly that, once, for the one address
/// this member's own admission-time edge-observed reflexive supplies (already filtered through
/// `#137`'s `is_global_unicast` guard by the caller) — modeled on `libp2p_swarm::dummy` for
/// everything connection-related, since this behaviour never itself participates in a
/// connection.
pub(crate) struct SeedExternalAddr {
    pending: Vec<Multiaddr>,
}

impl SeedExternalAddr {
    /// Seed more than one external-address candidate at once — e.g. a TCP-
    /// observed AND a QUIC-observed reflexive address for the same member
    /// (#248/#238): each is only useful to DCUtR's direct-dial attempt on the
    /// transport it was actually observed over, since a NAT maps a TCP flow and
    /// a UDP flow from the same host to different external ports.
    fn new_many(addrs: Vec<Multiaddr>) -> Self {
        Self { pending: addrs }
    }
}

impl NetworkBehaviour for SeedExternalAddr {
    type ConnectionHandler = libp2p::swarm::dummy::ConnectionHandler;
    type ToSwarm = std::convert::Infallible;

    fn handle_established_inbound_connection(
        &mut self,
        _: libp2p::swarm::ConnectionId,
        _: libp2p::PeerId,
        _: &Multiaddr,
        _: &Multiaddr,
    ) -> Result<libp2p::swarm::THandler<Self>, libp2p::swarm::ConnectionDenied> {
        Ok(libp2p::swarm::dummy::ConnectionHandler)
    }

    fn handle_established_outbound_connection(
        &mut self,
        _: libp2p::swarm::ConnectionId,
        _: libp2p::PeerId,
        _: &Multiaddr,
        _: libp2p::core::Endpoint,
        _: libp2p::core::transport::PortUse,
    ) -> Result<libp2p::swarm::THandler<Self>, libp2p::swarm::ConnectionDenied> {
        Ok(libp2p::swarm::dummy::ConnectionHandler)
    }

    fn on_connection_handler_event(
        &mut self,
        _: libp2p::PeerId,
        _: libp2p::swarm::ConnectionId,
        event: libp2p::swarm::THandlerOutEvent<Self>,
    ) {
        libp2p::core::util::unreachable(event)
    }

    fn poll(
        &mut self,
        _: &mut std::task::Context<'_>,
    ) -> std::task::Poll<libp2p::swarm::ToSwarm<Self::ToSwarm, libp2p::swarm::THandlerInEvent<Self>>> {
        if let Some(addr) = self.pending.pop() {
            return std::task::Poll::Ready(libp2p::swarm::ToSwarm::NewExternalAddrCandidate(addr));
        }
        std::task::Poll::Pending
    }

    fn on_swarm_event(&mut self, _event: libp2p::swarm::FromSwarm) {}
}

/// #388: the one place [`DcutrRelayClientBehaviour`] is actually assembled, used by both
/// [`build_dcutr_relay_client_swarm`] and [`build_dcutr_relay_client_swarm_over_stream`] --
/// they differed only in how many `seeds` they already have in hand (none vs. the caller's
/// own reflexive addresses), never in the wiring itself.
fn dcutr_client_behaviour(
    key: &libp2p::identity::Keypair,
    relay_client: relay::client::Behaviour,
    seeds: Vec<Multiaddr>,
) -> DcutrRelayClientBehaviour {
    DcutrRelayClientBehaviour {
        relay_client,
        dcutr: dcutr::Behaviour::new(key.public().to_peer_id()),
        // Advertise/observe addresses so DCUtR can discover the reflexive address to punch.
        identify: identify::Behaviour::new(identify::Config::new(DCUTR_IDENTIFY_PROTOCOL.to_string(), key.public())),
        stream: stream::Behaviour::new(),
        // #248: reaches dcutr::Behaviour's own candidate pool, which Swarm::add_external_address
        // (broadcasting only ExternalAddrConfirmed, a variant dcutr never listens for) does not.
        // See SeedExternalAddr's doc comment.
        seed_reflexive: SeedExternalAddr::new_many(seeds),
    }
}

/// Build a **DCUtR-enabled relay client**'s swarm: identical to [`build_relay_client_swarm`]
/// (TCP + noise + yamux + the Circuit-Relay v2 client transport) except its behaviour also
/// carries [`dcutr::Behaviour`], constructed with this peer's own id, so a relayed connection
/// can be upgraded toward a direct one. The DCUtR machinery is wired here; the *cross-NAT*
/// hole-punch it enables is only exercised by a live real-NAT test, never on loopback (where
/// both peers are already directly reachable, so the upgrade is a trivial no-op). As on every
/// transport, the fresh libp2p identity is plumbing — it never gates channel admission
/// (invariant #1).
pub(crate) fn build_dcutr_relay_client_swarm() -> Result<Swarm<DcutrRelayClientBehaviour>, BoxError> {
    let swarm = SwarmBuilder::with_new_identity()
        .with_tokio()
        .with_tcp(Default::default(), noise::Config::new, yamux::Config::default)?
        // #136: also carry the QUIC/UDP transport. TCP hole-punching through stateful NAT is
        // unreliable/often infeasible; DCUtR's direct upgrade prefers QUIC (UDP), where the
        // hole-punch actually works — the client must therefore have a QUIC transport + listen
        // address to punch toward. The relay coordination leg can remain TCP.
        .with_quic()
        .with_relay_client(noise::Config::new, yamux::Config::default)?
        .with_behaviour(|key, relay_client| dcutr_client_behaviour(key, relay_client, Vec::new()))?
        .with_swarm_config(|c| c.with_idle_connection_timeout(Duration::from_secs(30)))
        .build();
    Ok(swarm)
}

/// A [`libp2p::core::Transport`] with exactly one already-established outbound connection to
/// hand out — the multiplexed-`:443` counterpart of [`MemoryTransport`]'s role in
/// [`build_memory_swarm`]. `dial` ignores the `Multiaddr` entirely (any address "claims" the
/// one stream) and returns the pre-connected `S` immediately; a second `dial` fails, since
/// there is only ever one connection to give out. Never listens (this client only ever dials
/// the relay it already reached via the edge's `:443` relay-gate pre-auth handshake, never
/// accepts on this transport). Modeled directly on `libp2p_core::transport::dummy`'s minimal
/// shape — the smallest correct `Transport` impl, with `dial` doing real work instead of
/// always erroring.
///
/// `S` is bound to `futures`' `AsyncRead`/`AsyncWrite` (`libp2p::futures`), not tokio's —
/// libp2p's own transport-upgrade chain (`.upgrade().authenticate().multiplex()`, applied at
/// the [`build_dcutr_relay_client_swarm_over_stream`] call site) requires it. The caller wraps
/// a tokio stream (e.g. the `:443` `TlsStream`) with `tokio_util::compat`'s
/// `TokioAsyncReadCompatExt`/`TokioAsyncWriteCompatExt` before constructing this — the
/// opposite direction from [`P2pDuplex`]'s own `Compat`, which goes futures → tokio.
struct PreConnectedTransport<S> {
    stream: Option<S>,
    listen: PreConnectedListenState,
}

/// [`PreConnectedTransport`]'s `listen_on` needs to hand out its ONE stream as an
/// **incoming** connection (the DCUtR-`Initiate` role reserves on the relay via
/// `client.listen_on(circuit_relay)`, not `dial` — discovered live E2E-testing the
/// relay-gate: the stream was there, `listen_on` just unconditionally refused it).
/// `poll` can only return one [`libp2p::core::transport::TransportEvent`] per call, so this
/// tracks the two-step handoff: announce the listen address first (`NewAddress`, which the
/// relay-client behaviour/Swarm need before treating a connection on it as legitimate), then
/// on the next poll hand out the stream as `Incoming`. Only one `listen_on` is ever
/// serviced — matching the "one connection to give out" design `dial` already has.
enum PreConnectedListenState {
    Idle,
    Requested(libp2p::core::transport::ListenerId, Multiaddr),
    AddressSent(libp2p::core::transport::ListenerId, Multiaddr),
    Done,
}

impl<S> PreConnectedTransport<S> {
    fn new(stream: S) -> Self {
        Self { stream: Some(stream), listen: PreConnectedListenState::Idle }
    }
}

impl<S> Transport for PreConnectedTransport<S>
where
    S: libp2p::futures::AsyncRead + libp2p::futures::AsyncWrite + Unpin + Send + 'static,
{
    type Output = S;
    type Error = std::io::Error;
    type ListenerUpgrade = std::future::Ready<Result<S, std::io::Error>>;
    type Dial = std::future::Ready<Result<S, std::io::Error>>;

    fn listen_on(
        &mut self,
        id: libp2p::core::transport::ListenerId,
        addr: Multiaddr,
    ) -> Result<(), libp2p::core::transport::TransportError<Self::Error>> {
        if self.stream.is_none() || !matches!(self.listen, PreConnectedListenState::Idle) {
            return Err(libp2p::core::transport::TransportError::MultiaddrNotSupported(addr));
        }
        self.listen = PreConnectedListenState::Requested(id, addr);
        Ok(())
    }

    fn remove_listener(&mut self, id: libp2p::core::transport::ListenerId) -> bool {
        let active = matches!(
            &self.listen,
            PreConnectedListenState::Requested(lid, _) | PreConnectedListenState::AddressSent(lid, _)
            if *lid == id
        );
        if active {
            self.listen = PreConnectedListenState::Done;
        }
        active
    }

    fn dial(
        &mut self,
        addr: Multiaddr,
        _opts: libp2p::core::transport::DialOpts,
    ) -> Result<Self::Dial, libp2p::core::transport::TransportError<Self::Error>> {
        match self.stream.take() {
            Some(s) => Ok(std::future::ready(Ok(s))),
            None => Err(libp2p::core::transport::TransportError::MultiaddrNotSupported(addr)),
        }
    }

    fn poll(
        mut self: std::pin::Pin<&mut Self>,
        _cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<libp2p::core::transport::TransportEvent<Self::ListenerUpgrade, Self::Error>> {
        match std::mem::replace(&mut self.listen, PreConnectedListenState::Done) {
            PreConnectedListenState::Requested(listener_id, addr) => {
                self.listen = PreConnectedListenState::AddressSent(listener_id, addr.clone());
                std::task::Poll::Ready(libp2p::core::transport::TransportEvent::NewAddress { listener_id, listen_addr: addr })
            }
            PreConnectedListenState::AddressSent(listener_id, addr) => {
                match self.stream.take() {
                    Some(stream) => std::task::Poll::Ready(libp2p::core::transport::TransportEvent::Incoming {
                        listener_id,
                        upgrade: std::future::ready(Ok(stream)),
                        local_addr: addr.clone(),
                        send_back_addr: addr,
                    }),
                    None => std::task::Poll::Pending,
                }
            }
            other @ (PreConnectedListenState::Idle | PreConnectedListenState::Done) => {
                self.listen = other;
                std::task::Poll::Pending
            }
        }
    }
}

/// The placeholder `Multiaddr` a [`PreConnectedTransport`]-backed relay circuit is reached at.
/// Meaningless as an actual address (the transport ignores whatever it's given — see
/// [`PreConnectedTransport::dial`]) but must be in a scheme no OTHER registered transport
/// (real TCP/QUIC, carrying the DCUtR punch candidates) would also claim, so libp2p's
/// transport selection routes to this one unambiguously. `/memory/…` is exactly that: the
/// same address family [`MemoryTransport`] uses elsewhere in this module, for the same reason.
fn pre_connected_relay_addr() -> Multiaddr {
    // Built structurally rather than parsed from a literal, so there is no `expect`
    // to justify (ct-agent#176): `Protocol::Memory(1)` IS `/memory/1`.
    Multiaddr::from(Protocol::Memory(1))
}

/// Build a **DCUtR-enabled relay client** swarm whose relay-coordination leg rides an
/// ALREADY-ESTABLISHED duplex `S` (the post-pre-auth-handshake tail of a `:443` connection to
/// the edge's relay-gate — see `channel_run::dial_relay_gate_over_443`) instead of a real TCP
/// dial to the relay. Structurally identical to [`build_dcutr_relay_client_swarm`] — same
/// behaviour, same real TCP+QUIC transports for the DCUtR punch candidates — except
/// [`PreConnectedTransport`] replaces `.with_tcp(...)` as the transport `.with_relay_client(...)`
/// extends, so dialing [`pre_connected_relay_addr`] hands out `stream` instead of opening a new
/// socket. This is how a real relay deployment stays reachable only through the edge's :443
/// front door (no new public port) while every downstream primitive
/// (`dcutr_reserve_and_accept`/`dcutr_dial_via_relay`/`run_channel_session_upgradable_dcutr`)
/// runs completely unchanged.
fn build_dcutr_relay_client_swarm_over_stream<S>(
    stream: S,
    own_reflexive: Vec<Multiaddr>,
) -> Result<Swarm<DcutrRelayClientBehaviour>, BoxError>
where
    S: libp2p::futures::AsyncRead + libp2p::futures::AsyncWrite + Unpin + Send + 'static,
{
    let swarm = SwarmBuilder::with_new_identity()
        .with_tokio()
        // #134-follow (found live E2E-testing the relay-gate): a DCUtR client swarm needs a
        // REAL TCP transport too, not just QUIC + the pre-connected relay-gate stream --
        // `add_direct_punch_listeners` binds a `/ip4/0.0.0.0/tcp/0` candidate (TCP hole-punch,
        // per #136's lab finding that this network's egress only lets TCP Simultaneous Connect
        // through, not UDP), and with no TCP transport registered that `listen_on` failed
        // `MultiaddrNotSupported` -- exactly mirroring `build_dcutr_relay_client_swarm`'s TCP
        // registration below, just alongside the pre-connected transport instead of a bare dial.
        .with_tcp(Default::default(), noise::Config::new, yamux::Config::default)?
        .with_quic()
        // The pre-connected duplex must itself already be authenticated + multiplexed
        // (`AuthenticatedMultiplexedTransport`) before `.with_other_transport` will accept
        // it -- the identical upgrade chain `build_memory_swarm` applies to
        // `MemoryTransport` for the same reason. This is where the raw `:443`
        // relay-gate stream actually gets its own inner Noise handshake + yamux
        // multiplexing (a SEPARATE Noise session from our own Noise_IK channel
        // encryption -- this is libp2p's transport-security layer, invariant #2 is
        // our own end-to-end Noise_IK running INSIDE whatever substream this yields).
        .with_other_transport(|keypair| {
            Ok::<_, BoxError>(
                PreConnectedTransport::new(stream)
                    .upgrade(Version::V1)
                    .authenticate(noise::Config::new(keypair)?)
                    .multiplex(yamux::Config::default()),
            )
        })?
        .with_relay_client(noise::Config::new, yamux::Config::default)?
        .with_behaviour(|key, relay_client| dcutr_client_behaviour(key, relay_client, own_reflexive))?
        .with_swarm_config(|c| c.with_idle_connection_timeout(Duration::from_secs(30)))
        .build();
    Ok(swarm)
}

/// #136: give a DCUtR client swarm a DIRECT punch candidate on BOTH transports — a **TCP**
/// listener (Fix B, the DPI-surviving leg: source-2 confirmed 0/4 UDP ports punchable externally on
/// the live plane host, TCP the sole survivor) AND a **QUIC** listener (for UDP-friendly networks).
/// libp2p DCUtR punches toward the swarm's *external* addresses; with no direct listener the only
/// address `identify` observes is the relay leg's ephemeral outbound port (nothing to punch INTO),
/// so a relay-only client would never upgrade. The live NAT-to-NAT join primitives call this so a
/// real `ct-agent channel` — not just the natlab proof roles — actually has a candidate to punch.
fn add_direct_punch_listeners(swarm: &mut Swarm<DcutrRelayClientBehaviour>) -> Result<(), BoxError> {
    swarm.listen_on("/ip4/0.0.0.0/udp/0/quic-v1".parse()?)?; // punchable QUIC reflexive
    swarm.listen_on("/ip4/0.0.0.0/tcp/0".parse()?)?; // punchable TCP reflexive (Fix B, DPI-surviving)
    Ok(())
}

#[cfg(test)]
/// Connect two libp2p peers **through a third Circuit-Relay v2 relay node** and open a
/// single raw stream between them, returning each side as an `AsyncRead + AsyncWrite +
/// Unpin` duplex (the `(dialer, listener)` pair). Three in-process nodes run over TCP
/// loopback: a **relay** ([`build_relay_swarm`]) and two **clients** A and B
/// ([`build_relay_client_swarm`]). Client A (the listener/destination) makes a
/// **reservation** on the relay — `listen_on(<relay>/p2p-circuit)`, awaiting
/// `relay::client::Event::ReservationReqAccepted` before anything dials — and listens on its
/// relayed address; client B (the dialer/source) **dials A via the relay**
/// (`<relay>/p2p-circuit/p2p/<A-peerid>`) and, once the relayed connection to A is
/// established, opens the `/ct/channel/1.0.0` substream. The multi-step reservation → dial →
/// substream timing is awaited event-by-event so nothing races. All three swarms are then
/// driven forever on detached tasks so the circuit keeps flowing for the lifetime of the
/// returned streams.
///
/// The relay is **unguarded** (relays any circuit) — safe only because it is test-only and
/// in-process; see [`build_relay_swarm`] and the module-level guardrail. As on the direct
/// paths, the libp2p `PeerId` only names/routes the dial target — never an authorization
/// input (invariant #1); callers layer
/// [`crate::channel_run::run_channel_session_on_stream`] on top for auth + encryption.
pub async fn connected_relayed_stream_pair() -> Result<(P2pDuplex, P2pDuplex), BoxError> {
    connected_relayed_stream_pair_via(build_relay_swarm()?).await
}

#[cfg(test)]
/// [`connected_relayed_stream_pair`] over a caller-built relay (ct-agent#342: a small circuit limit).
async fn connected_relayed_stream_pair_via(
    mut relay: Swarm<RelayServerBehaviour>,
) -> Result<(P2pDuplex, P2pDuplex), BoxError> {
    // --- Relay node: bind loopback, learn its concrete listen address, then drive it
    // forever so it can route circuits for the lifetime of the returned streams. ---
    let relay_peer = *relay.local_peer_id();
    relay.listen_on("/ip4/127.0.0.1/tcp/0".parse()?)?;
    let relay_addr: Multiaddr = loop {
        match relay.next().await {
            Some(SwarmEvent::NewListenAddr { address, .. }) => break address,
            Some(_) => {}
            None => return Err("relay swarm closed before reporting a listen address".into()),
        }
    };
    // The Circuit-Relay v2 server advertises *its own external addresses* in the reservation
    // it grants; with none registered it returns an empty set and the client rejects the
    // reservation (`NoAddressesInReservation`). On loopback there is no identify/AutoNAT to
    // discover it, so confirm the bound address explicitly.
    relay.add_external_address(relay_addr.clone());
    tokio::spawn(async move {
        loop {
            relay.next().await;
        }
    });

    // The circuit addresses. `relay_circuit` = `<relay-addr>/p2p/<relay>/p2p-circuit` is what
    // A reserves + listens on; `a_via_relay` appends `/p2p/<A>` — the address B dials to reach
    // A through the relay. The `PeerId`s here only name/route the hop, never authorize.
    let mut client_a = build_relay_client_swarm()?;
    let a_peer = *client_a.local_peer_id();
    let relay_circuit = relay_addr
        .with(Protocol::P2p(relay_peer))
        .with(Protocol::P2pCircuit);
    let a_via_relay = relay_circuit.clone().with(Protocol::P2p(a_peer));

    // Client A accepts inbound `/ct/channel/1.0.0` substreams and makes its reservation.
    let mut a_incoming = client_a.behaviour().stream.new_control().accept(CT_CHANNEL_PROTOCOL)?;
    client_a.listen_on(relay_circuit)?;

    // A driver: signal once the reservation is accepted (so B doesn't dial before the relay
    // knows how to reach A), then keep pumping the swarm and hand back the first inbound
    // stream once B's circuit opens one.
    let (reserved_tx, reserved_rx) = tokio::sync::oneshot::channel();
    let (inbound_tx, inbound_rx) = tokio::sync::oneshot::channel();
    tokio::spawn(async move {
        let mut reserved_tx = Some(reserved_tx);
        let mut inbound_tx = Some(inbound_tx);
        loop {
            tokio::select! {
                ev = client_a.next() => {
                    if let Some(SwarmEvent::Behaviour(RelayClientBehaviourEvent::RelayClient(
                        relay::client::Event::ReservationReqAccepted { .. },
                    ))) = ev
                    {
                        if let Some(tx) = reserved_tx.take() {
                            let _ = tx.send(());
                        }
                    }
                }
                Some((_peer, stream)) = a_incoming.next() => {
                    if let Some(tx) = inbound_tx.take() {
                        let _ = tx.send(stream);
                    }
                }
            }
        }
    });

    // Gate B's dial on A's reservation being live end to end (reservation → dial → substream).
    reserved_rx
        .await
        .map_err(|_| "client A driver ended before its relay reservation was accepted")?;

    // Client B dials A **through the relay**, waits for the relayed connection to A (not the
    // hop to the relay), then opens the substream while continuing to pump the swarm.
    let mut client_b = build_relay_client_swarm()?;
    let mut b_control = client_b.behaviour().stream.new_control();
    let (outbound_tx, outbound_rx) = tokio::sync::oneshot::channel();
    tokio::spawn(async move {
        if client_b.dial(a_via_relay).is_err() {
            return;
        }
        loop {
            match client_b.next().await {
                Some(SwarmEvent::ConnectionEstablished { peer_id, .. }) if peer_id == a_peer => break,
                Some(_) => {}
                None => return,
            }
        }
        let open = b_control.open_stream(a_peer, CT_CHANNEL_PROTOCOL);
        tokio::pin!(open);
        let mut outbound_tx = Some(outbound_tx);
        loop {
            tokio::select! {
                _ = client_b.next() => {}
                res = &mut open, if outbound_tx.is_some() => {
                    if let (Ok(stream), Some(tx)) = (res, outbound_tx.take()) {
                        let _ = tx.send(stream);
                    }
                }
            }
        }
    });

    let dialer_stream = outbound_rx.await?;
    let listener_stream = inbound_rx.await?;
    Ok((dialer_stream.compat(), listener_stream.compat()))
}

#[cfg(test)]
/// ct-agent#342: a DCUtR client whose hole-punch can succeed on loopback. A client's candidates come
/// from identify's *observed* address, which on loopback is an ephemeral outbound port nobody
/// listens on (so the punch is refused, exactly the "punch impossible" case the gate must
/// handle). This one first binds a loopback TCP listener and seeds that address into DCUtR's own
/// candidate pool ([`SeedExternalAddr`]), so the peer's direct dial reaches a real listener.
pub(crate) async fn build_loopback_punchable_client() -> Result<Swarm<DcutrRelayClientBehaviour>, BoxError> {
    let mut swarm = build_dcutr_relay_client_swarm()?;
    swarm.listen_on("/ip4/127.0.0.1/tcp/0".parse()?)?;
    let addr = loop {
        match swarm.next().await {
            Some(SwarmEvent::NewListenAddr { address, .. }) => break address,
            Some(_) => {}
            None => return Err("client swarm closed before reporting a listen address".into()),
        }
    };
    swarm.behaviour_mut().seed_reflexive.pending.push(addr);
    Ok(swarm)
}

#[cfg(test)]
/// Connect two **DCUtR-enabled** libp2p peers through a Circuit-Relay v2 relay node and open
/// a single raw stream between them, returning each side as an `AsyncRead + AsyncWrite +
/// Unpin` duplex (the `(dialer, listener)` pair). Structurally identical to
/// [`connected_relayed_stream_pair`] — a **relay** ([`build_relay_swarm`]) plus clients A and
/// B — except the two clients run [`build_dcutr_relay_client_swarm`], so their behaviour also
/// carries [`dcutr::Behaviour`]. A reserves a slot on the relay
/// (`relay::client::Event::ReservationReqAccepted`), B dials A through the relay
/// (`<relay>/p2p-circuit/p2p/<A>`), and once the relayed connection is established B opens the
/// `/ct/channel/1.0.0` substream.
///
/// With DCUtR in the behaviour, once the relayed connection forms the peers may attempt a
/// **direct** connection upgrade (the hole-punch). On loopback both peers are already directly
/// reachable, so that upgrade completes trivially or is a no-op — it never disturbs the
/// relayed substream this helper yields. All swarms are driven forever on detached tasks so
/// the circuit (and any direct upgrade) keeps flowing for the lifetime of the returned
/// streams. As on the plain relay path, the relay is **unguarded** (test-only, in-process),
/// and no `PeerId` is ever an authorization input (invariant #1); callers layer
/// [`crate::channel_run::run_channel_session_on_stream`] on top for auth + encryption
/// (invariant #2).
pub async fn connected_dcutr_stream_pair() -> Result<(P2pDuplex, P2pDuplex), BoxError> {
    // --- Relay node: bind loopback, learn its concrete listen address, then drive it forever
    // so it can route the circuit (and DCUtR's coordination) for the lifetime of the streams. ---
    let mut relay = build_relay_swarm()?;
    let relay_peer = *relay.local_peer_id();
    relay.listen_on("/ip4/127.0.0.1/tcp/0".parse()?)?;
    let relay_addr: Multiaddr = loop {
        match relay.next().await {
            Some(SwarmEvent::NewListenAddr { address, .. }) => break address,
            Some(_) => {}
            None => return Err("relay swarm closed before reporting a listen address".into()),
        }
    };
    // As on the plain relay path, the Circuit-Relay v2 server must advertise its own external
    // address or the client rejects the reservation (`NoAddressesInReservation`); on loopback
    // there is no identify/AutoNAT to discover it, so confirm the bound address explicitly.
    relay.add_external_address(relay_addr.clone());
    tokio::spawn(async move {
        loop {
            relay.next().await;
        }
    });

    // The circuit addresses (identical shape to `connected_relayed_stream_pair`): `relay_circuit`
    // is what A reserves + listens on; `a_via_relay` appends `/p2p/<A>` — the address B dials to
    // reach A through the relay. The `PeerId`s only name/route the hop, never authorize.
    let client_a = build_loopback_punchable_client().await?;
    let a_peer = *client_a.local_peer_id();
    let relay_circuit = relay_addr
        .with(Protocol::P2p(relay_peer))
        .with(Protocol::P2pCircuit);
    let a_via_relay = relay_circuit.clone().with(Protocol::P2p(a_peer));

    // Client A reserves + accepts inbound substreams — via the production reserve/accept primitive
    // (#136 N136.1), extracted so the LIVE relay-only agent can call the identical logic against a
    // REAL relay. Awaiting it gates B's dial on A's reservation being live end to end.
    let (a_driver, inbound_rx) = dcutr_reserve_and_accept(client_a, relay_circuit).await?;
    // The fixture's streams outlive this function; its swarms run for the test's lifetime.
    a_driver.detach();

    // Client B dials A **through the relay** and opens the substream — via the production dialer
    // primitive (#136 N136.1), extracted so the LIVE agent path can call the identical logic
    // against a REAL relay instead of this in-process one.
    let client_b = build_loopback_punchable_client().await?;
    let (b_driver, dialer_stream) = dcutr_dial_via_relay(client_b, a_via_relay, a_peer, DCUTR_PUNCH_TIMEOUT).await?;
    b_driver.detach();
    let mut inbound_rx = inbound_rx;
    let listener_stream = inbound_rx.recv().await.ok_or("inbound DCUtR stream channel closed before any stream arrived")?;
    Ok((dialer_stream, listener_stream))
}

/// Reserve a slot on a **Circuit-Relay v2 relay** and accept the first inbound `/ct/channel/1.0.0`
/// substream a peer opens through it (#136 N136.1 — the reserve/accept side of NAT-to-NAT, the
/// relay-only peer's half). `relay_circuit` is `<relay>/p2p-circuit`; the caller advertises its own
/// via-relay address (`relay_circuit.with(P2p(own_peer))`) so a peer can dial it. Awaits the
/// reservation being accepted (so a dial can't race ahead of it), then drives the swarm forever on a
/// detached task — routing DCUtR's upgrade coordination — and delivers the first inbound stream on
/// the returned channel. Extracted from [`connected_dcutr_stream_pair`] so the live relay-only agent
/// uses the identical logic against the real edge relay. Callers layer
/// [`crate::a2a::establish_direct_over_duplex`] on top for auth + encryption (invariant #2); the
/// `PeerId` only names/routes the hop, never authorizes (invariant #1).
///
/// Returns the swarm driver's [`TaskGuard`] with the receiver: the swarm must keep running
/// while the delivered stream is in use (it carries the circuit and the DCUtR upgrade), and
/// must stop once the caller is done with it. Hold the guard for the session's lifetime.
/// The reservation wait is bounded by [`DCUTR_SETUP_TIMEOUT`]; on any error the driver is
/// aborted with the dropped guard.
pub(crate) async fn dcutr_reserve_and_accept(
    client: Swarm<DcutrRelayClientBehaviour>,
    relay_circuit: Multiaddr,
) -> Result<(TaskGuard<()>, tokio::sync::mpsc::Receiver<P2pDuplex>), BoxError> {
    dcutr_reserve_and_accept_on(&TASKS_LIVE, client, relay_circuit, DCUTR_SETUP_TIMEOUT).await
}

/// ct-agent#370: how many unauthenticated inbound `/ct/channel/1.0.0` substreams
/// [`dcutr_reserve_and_accept_on`] queues while waiting for the one from the attested peer.
/// Small and bounded: a flood from a network-adjacent third party should cost it nothing more
/// than filling this queue (then its streams are simply dropped, `try_send`), never block the
/// swarm's own event loop and never grow without bound.
const INBOUND_UPGRADE_QUEUE: usize = 8;

/// ct-agent#370: how long ONE inbound candidate gets to finish its Noise handshake in
/// [`accept_first_authenticated`]. Without a per-stream bound, a third party that opens the
/// substream and then goes silent holds the loop until the overall deadline, starving the
/// legitimate peer queued behind it.
const DCUTR_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(5);

/// Take inbound candidate streams from `rx` one at a time until `establish` authenticates one,
/// `rx` closes, or `deadline` elapses. A candidate that fails -- or stalls past `per_handshake` --
/// costs only its own slot.
async fn accept_first_authenticated<S, T, E, F, Fut>(
    mut rx: tokio::sync::mpsc::Receiver<S>,
    deadline: Duration,
    per_handshake: Duration,
    mut establish: F,
) -> Option<T>
where
    F: FnMut(S) -> Fut,
    Fut: std::future::Future<Output = Result<T, E>>,
{
    let deadline = tokio::time::Instant::now() + deadline;
    loop {
        let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
        if remaining.is_zero() {
            return None;
        }
        let stream = match tokio::time::timeout(remaining, rx.recv()).await {
            Ok(Some(stream)) => stream,
            Ok(None) | Err(_) => return None,
        };
        let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
        if let Ok(Ok(result)) = tokio::time::timeout(per_handshake.min(remaining), establish(stream)).await {
            return Some(result);
        }
    }
}

/// How long [`dcutr_reserve_and_accept`] waits for the relay to accept the reservation and
/// [`dcutr_dial_via_relay`] for the channel stream to open. Both used to wait forever: a
/// refused reservation or a dial that never reaches the target surfaces in this libp2p
/// version only as a generic connection error, which the driver just logs.
pub(crate) const DCUTR_SETUP_TIMEOUT: Duration = Duration::from_secs(30);

/// [`dcutr_reserve_and_accept`] counted on `gauge`, with the setup bound as a parameter (tests).
async fn dcutr_reserve_and_accept_on(
    gauge: &'static LiveGauge,
    mut client: Swarm<DcutrRelayClientBehaviour>,
    relay_circuit: Multiaddr,
    setup_timeout: Duration,
) -> Result<(TaskGuard<()>, tokio::sync::mpsc::Receiver<P2pDuplex>), BoxError> {
    let mut incoming = client.behaviour().stream.new_control().accept(CT_CHANNEL_PROTOCOL)?;
    // #136: offer direct TCP+QUIC candidates so DCUtR can punch (else only the relay leg exists).
    add_direct_punch_listeners(&mut client)?;
    client.listen_on(relay_circuit)?;
    let (reserved_tx, reserved_rx) = tokio::sync::oneshot::channel();
    // ct-agent#370: was a oneshot that delivered exactly the FIRST inbound substream from ANY
    // peer and silently dropped every one after -- the listeners are bound on 0.0.0.0, so a
    // third party that reaches them (or the circuit) before the real attested peer's dial
    // permanently consumed the one slot. The caller's Noise_IK handshake still refuses an
    // unauthenticated stream, but by then the legitimate one is already gone. An mpsc queue
    // lets the caller try each candidate in turn until one actually authenticates.
    let (inbound_tx, inbound_rx) = tokio::sync::mpsc::channel(INBOUND_UPGRADE_QUEUE);
    let dbg = crate::channel_run::debug_timing_enabled();
    let driver = gauge.spawn(async move {
        let mut reserved_tx = Some(reserved_tx);
        loop {
            tokio::select! {
                ev = client.next() => {
                    match ev {
                        Some(SwarmEvent::Behaviour(DcutrRelayClientBehaviourEvent::RelayClient(
                            relay::client::Event::ReservationReqAccepted { .. },
                        ))) => {
                            if let Some(tx) = reserved_tx.take() {
                                let _ = tx.send(());
                            }
                        }
                        // #248: this loop used to silently drop every event except the one
                        // success case above -- a reservation *failure*, a dial error, or the
                        // swarm just ending produced no signal at all; the caller's
                        // `reserved_rx.await` either hung or eventually got only a generic
                        // "client driver ended" with no reason. Live-reproduced needing this
                        // while debugging bob1/bob2's real relay-gate DCUtR failures. Same
                        // "log what actually happened" fix as `nat_lab_relay`'s own event loop.
                        None => {
                            eprintln!("ct-agent channel: relay-gate client swarm ended (no more events)");
                            return;
                        }
                        Some(other) => {
                            if dbg {
                                eprintln!("ct-agent channel: debug relay-gate client swarm event: {other:?}");
                            } else if matches!(
                                &other,
                                SwarmEvent::OutgoingConnectionError { .. } | SwarmEvent::IncomingConnectionError { .. }
                            ) {
                                // relay::client::Event (this libp2p version) has no distinct
                                // "reservation failed" variant -- a failure only ever surfaces
                                // as a generic swarm-level connection error, so that's what's
                                // worth logging even without CT_DEBUG_A2A_TIMING.
                                eprintln!("ct-agent channel: relay-gate client swarm event: {other:?}");
                            }
                        }
                    }
                }
                Some((_peer, stream)) = incoming.next() => {
                    // ct-agent#370: best-effort -- a full queue (flood, or the caller already
                    // found its peer and stopped polling) just drops the newest candidate rather
                    // than blocking this event loop or growing without bound.
                    let _ = inbound_tx.try_send(stream.compat());
                }
            }
        }
    });
    match tokio::time::timeout(setup_timeout, reserved_rx).await {
        Ok(Ok(())) => Ok((driver, inbound_rx)),
        Ok(Err(_)) => Err("client driver ended before its relay reservation was accepted".into()),
        Err(_) => Err(format!("relay reservation not accepted within {setup_timeout:?}").into()),
    }
}

/// Dial a DCUtR-enabled peer **through a Circuit-Relay v2 relay** and open the `/ct/channel/1.0.0`
/// substream, returning it as an `AsyncRead + AsyncWrite` duplex (#136 N136.1 — the dialer side of
/// NAT-to-NAT). `client` is a DCUtR relay-client swarm ([`build_dcutr_relay_client_swarm`]);
/// `peer_via_relay` is the target's circuit address (`<relay>/p2p-circuit/p2p/<target>`);
/// `target_peer` names the relayed connection to wait for. The swarm is driven forever on a detached
/// task so the circuit — and any DCUtR **direct upgrade** (the hole-punch) — keeps flowing for the
/// returned stream's lifetime.
///
/// Extracted from the in-process test harness ([`connected_dcutr_stream_pair`]) so the **live** agent
/// path can dial a relay-only peer through the edge's Circuit-Relay v2 leg (#136, coordination-only,
/// per central's decision) instead of only in tests. Callers layer
/// [`crate::a2a::establish_direct_over_duplex`] on top for auth + encryption (invariant #2); no
/// `PeerId` is ever an authorization input (invariant #1) — it only names the dial/route target.
///
/// Returns the swarm driver's [`TaskGuard`] with the stream (see [`dcutr_reserve_and_accept`]:
/// hold it for as long as the stream is used). The whole call is bounded by
/// [`DCUTR_SETUP_TIMEOUT`].
///
/// **ct-agent#342:** the stream is opened ONLY on a real direct connection. After the relayed
/// connection to `target_peer` exists this waits up to `punch_timeout` for a non-circuit
/// `ConnectionEstablished` to it (the hole-punch's result), closes the circuit and waits for its
/// `ConnectionClosed` -- `libp2p-stream`'s `open_stream` picks a random connection of the peer,
/// so the circuit must be gone -- and only then opens the substream. Without a direct connection
/// in time it returns `Err` and opens nothing: the caller stays on its relay leg.
pub(crate) async fn dcutr_dial_via_relay(
    client: Swarm<DcutrRelayClientBehaviour>,
    peer_via_relay: Multiaddr,
    target_peer: libp2p::PeerId,
    punch_timeout: Duration,
) -> Result<(TaskGuard<()>, P2pDuplex), BoxError> {
    dcutr_dial_via_relay_on(&TASKS_LIVE, client, peer_via_relay, target_peer, DCUTR_SETUP_TIMEOUT, punch_timeout).await
}

/// ct-agent#342: how long [`dcutr_dial_via_relay`] waits, after the RELAYED connection to the
/// target exists, for the hole-punch to yield a real direct (non-circuit) connection. Shorter than
/// [`DCUTR_SETUP_TIMEOUT`] (which bounds the whole call) and shorter than the initiator's own
/// accept window ([`DCUTR_SETUP_TIMEOUT`] from its advertisement), so a failed punch is reported by
/// this bound and not by the outer one.
pub(crate) const DCUTR_PUNCH_TIMEOUT: Duration = Duration::from_secs(15);

/// ct-agent#342: how long to wait for the relayed (circuit) connection to be gone once the direct
/// one exists and the circuit was asked to close. Past this the upgrade is reported as failed.
const DCUTR_CIRCUIT_CLOSE_TIMEOUT: Duration = Duration::from_secs(5);

/// ct-agent#342: the gate of the DCUtR cutover. Called with the relayed connection(s) to `target`
/// that already exist (`relayed`); returns `Ok(())` only once
///
/// 1. a **direct** (non-circuit, `!endpoint.is_relayed()`) connection to `target` is established --
///    the observable result of a successful hole-punch (`dcutr::Event { result: Ok(_) }` is only
///    emitted on the side that dialed the punch, a simultaneous-open can leave the direct
///    connection as an INBOUND one without that event, so the connection itself is the criterion;
///    the peer id is authenticated by the transport's Noise, it is never an authorization input), and
/// 2. every relayed connection to `target` is closed again.
///
/// Step 2 is what makes "open the channel substream on the direct connection" true: libp2p-stream's
/// `Control::open_stream(peer)` picks a RANDOM established connection to `peer`
/// (`libp2p-stream-0.4.0-alpha`, `shared.rs::Shared::sender`), it has no per-connection selection,
/// so the circuit must be gone before the stream is requested. If no direct connection forms
/// within `punch_timeout` (or the circuit does not close within
/// [`DCUTR_CIRCUIT_CLOSE_TIMEOUT`]) this returns `Err` and the caller must NOT open anything: the
/// session stays on the edge relay leg.
async fn await_direct_and_drop_circuit(
    client: &mut Swarm<DcutrRelayClientBehaviour>,
    target: libp2p::PeerId,
    mut relayed: std::collections::HashSet<libp2p::swarm::ConnectionId>,
    punch_timeout: Duration,
    dbg: bool,
) -> Result<(), String> {
    fn log(dbg: bool, ev: &SwarmEvent<DcutrRelayClientBehaviourEvent>) {
        if dbg {
            eprintln!("ct-agent channel: debug dcutr_dial_via_relay swarm event: {ev:?}");
        } else if matches!(
            ev,
            SwarmEvent::OutgoingConnectionError { .. } | SwarmEvent::IncomingConnectionError { .. }
        ) || matches!(ev, SwarmEvent::Behaviour(DcutrRelayClientBehaviourEvent::Dcutr(_)))
        {
            eprintln!("ct-agent channel: dcutr_dial_via_relay swarm event: {ev:?}");
        }
    }
    let punch = async {
        loop {
            let Some(ev) = client.next().await else {
                return Err(format!("swarm ended before a direct connection to {target} formed"));
            };
            log(dbg, &ev);
            match &ev {
                SwarmEvent::ConnectionEstablished { peer_id, connection_id, endpoint, .. } if *peer_id == target => {
                    if endpoint.is_relayed() {
                        relayed.insert(*connection_id);
                    } else {
                        return Ok(());
                    }
                }
                SwarmEvent::ConnectionClosed { connection_id, .. } => {
                    relayed.remove(connection_id);
                }
                _ => {}
            }
        }
    };
    match tokio::time::timeout(punch_timeout, punch).await {
        Ok(Ok(())) => {}
        Ok(Err(e)) => return Err(e),
        Err(_) => {
            return Err(format!(
                "no direct connection to {target} within {punch_timeout:?} (hole-punch did not succeed)"
            ))
        }
    }
    for id in relayed.iter().copied().collect::<Vec<_>>() {
        client.close_connection(id);
    }
    let closed = async {
        while !relayed.is_empty() {
            let Some(ev) = client.next().await else {
                return Err(format!("swarm ended while closing the circuit to {target}"));
            };
            log(dbg, &ev);
            match &ev {
                SwarmEvent::ConnectionClosed { connection_id, .. } => {
                    relayed.remove(connection_id);
                }
                // A late relayed connection (a DCUtR retry's) would be a circuit again: close it too.
                SwarmEvent::ConnectionEstablished { peer_id, connection_id, endpoint, .. }
                    if *peer_id == target && endpoint.is_relayed() =>
                {
                    relayed.insert(*connection_id);
                    client.close_connection(*connection_id);
                }
                _ => {}
            }
        }
        Ok(())
    };
    match tokio::time::timeout(DCUTR_CIRCUIT_CLOSE_TIMEOUT, closed).await {
        Ok(r) => r,
        Err(_) => Err(format!("the relayed connection to {target} did not close within {DCUTR_CIRCUIT_CLOSE_TIMEOUT:?}")),
    }
}

/// [`dcutr_dial_via_relay`] counted on `gauge`, with the setup bound as a parameter (tests).
async fn dcutr_dial_via_relay_on(
    gauge: &'static LiveGauge,
    mut client: Swarm<DcutrRelayClientBehaviour>,
    peer_via_relay: Multiaddr,
    target_peer: libp2p::PeerId,
    setup_timeout: Duration,
    punch_timeout: Duration,
) -> Result<(TaskGuard<()>, P2pDuplex), BoxError> {
    let mut control = client.behaviour().stream.new_control();
    // #136: offer direct TCP+QUIC candidates so DCUtR can punch (else only the relay leg exists).
    add_direct_punch_listeners(&mut client)?;
    let (outbound_tx, outbound_rx) = tokio::sync::oneshot::channel::<Result<_, String>>();
    // #248 (found live: bob-2's accept-role process genuinely emits NOTHING between its own
    // reflexive line and the A2A handshake -- this loop, unlike dcutr_reserve_and_accept's
    // (the Initiate-role event loop), had no logging at all, even under CT_DEBUG_A2A_TIMING).
    let dbg = crate::channel_run::debug_timing_enabled();
    if dbg {
        eprintln!("ct-agent channel: debug dcutr_dial_via_relay dialing {peer_via_relay} toward target {target_peer}");
    }
    let driver = gauge.spawn(async move {
        if let Err(e) = client.dial(peer_via_relay) {
            eprintln!("ct-agent channel: dcutr_dial_via_relay dial failed to even start: {e}");
            return;
        }
        // Wait for the RELAYED connection to the target (not the hop to the relay): DCUtR needs it
        // to coordinate the punch. It is NOT where the channel substream goes (ct-agent#342).
        let mut relayed = std::collections::HashSet::new();
        loop {
            match client.next().await {
                Some(SwarmEvent::ConnectionEstablished { peer_id, connection_id, endpoint, .. })
                    if peer_id == target_peer =>
                {
                    if dbg {
                        eprintln!("ct-agent channel: debug dcutr_dial_via_relay relayed connection to {target_peer} established");
                    }
                    if endpoint.is_relayed() {
                        relayed.insert(connection_id);
                    }
                    break;
                }
                Some(other) => {
                    if dbg {
                        eprintln!("ct-agent channel: debug dcutr_dial_via_relay swarm event: {other:?}");
                    } else if matches!(
                        &other,
                        SwarmEvent::OutgoingConnectionError { .. } | SwarmEvent::IncomingConnectionError { .. }
                    ) {
                        eprintln!("ct-agent channel: dcutr_dial_via_relay swarm event: {other:?}");
                    }
                }
                None => {
                    eprintln!("ct-agent channel: dcutr_dial_via_relay swarm ended before the relayed connection to {target_peer} formed");
                    return;
                }
            }
        }
        // ct-agent#342: cut over only onto a REAL direct connection. Opening here used to put the
        // substream on the circuit (Circuit-Relay v2 default limits apply) while the flag claimed
        // "direct". No direct connection in time -> report failure; the caller stays on the relay leg.
        if let Err(e) = await_direct_and_drop_circuit(&mut client, target_peer, relayed, punch_timeout, dbg).await {
            eprintln!("ct-agent channel: dcutr_dial_via_relay upgrade failed, staying on the relay leg: {e}");
            let _ = outbound_tx.send(Err(e));
            return;
        }
        let open = control.open_stream(target_peer, CT_CHANNEL_PROTOCOL);
        tokio::pin!(open);
        let mut outbound_tx = Some(outbound_tx);
        loop {
            tokio::select! {
                ev = client.next() => {
                    match ev {
                        Some(other) => {
                            if dbg {
                                eprintln!("ct-agent channel: debug dcutr_dial_via_relay swarm event: {other:?}");
                            } else if matches!(
                                &other,
                                SwarmEvent::OutgoingConnectionError { .. } | SwarmEvent::IncomingConnectionError { .. }
                            ) {
                                eprintln!("ct-agent channel: dcutr_dial_via_relay swarm event: {other:?}");
                            }
                        }
                        None => {
                            eprintln!("ct-agent channel: dcutr_dial_via_relay swarm ended while opening the channel stream");
                            return;
                        }
                    }
                }
                res = &mut open, if outbound_tx.is_some() => {
                    match (res, outbound_tx.take()) {
                        (Ok(stream), Some(tx)) => {
                            if dbg {
                                eprintln!("ct-agent channel: debug dcutr_dial_via_relay channel stream opened to {target_peer}");
                            }
                            let _ = tx.send(Ok(stream));
                        }
                        (Err(e), Some(tx)) => {
                            eprintln!("ct-agent channel: dcutr_dial_via_relay open_stream to {target_peer} failed: {e}");
                            let _ = tx.send(Err(format!("open_stream to {target_peer} failed: {e}")));
                        }
                        _ => {}
                    }
                }
            }
        }
    });
    match tokio::time::timeout(setup_timeout, outbound_rx).await {
        Ok(Ok(Ok(stream))) => Ok((driver, stream.compat())),
        Ok(Ok(Err(e))) => Err(e.into()),
        Ok(Err(_)) => Err(format!("channel stream to {target_peer} did not open (swarm driver ended)").into()),
        Err(_) => Err(format!("channel stream to {target_peer} not open within {setup_timeout:?}").into()),
    }
}

/// **#136 N136.3 relay-pinning guard** — validate the peer-conveyed DCUtR upgrade address before the
/// responder dials it. In the NAT-to-NAT upgrade the initiator advertises its via-relay circuit
/// address (`<relay>/p2p-circuit/p2p/<initiator>`) in-band over the relay pump, exactly as the
/// plain-QUIC path advertises a `SocketAddr` — so it is untrusted, and the SSRF concern of #137
/// recurs in a new shape: a malicious initiator could advertise a circuit routed through an
/// **attacker-controlled relay**. Pin it: the `offered` address must be EXACTLY the responder's own
/// `trusted_circuit` (its configured edge Circuit-Relay v2 leg) followed by a single `/p2p/<target>`.
/// Returns the target [`libp2p::PeerId`] to dial ONLY if the relay prefix matches; `None`
/// (unparseable, wrong/extra relay, or no trailing target peer) refuses the upgrade → stay on relay.
// Live via the N-wire DCUtR join (run_channel_session_upgradable_dcutr's responder relay-pin).
pub(crate) fn dcutr_upgrade_target(offered: &str, trusted_circuit: &Multiaddr) -> Option<libp2p::PeerId> {
    let addr: Multiaddr = offered.parse().ok()?;
    let mut protos: Vec<Protocol> = addr.iter().collect();
    // The trailing component must name the target peer; everything before it must be our relay.
    let target = match protos.pop()? {
        Protocol::P2p(peer) => peer,
        _ => return None,
    };
    let prefix: Multiaddr = protos.into_iter().collect();
    (&prefix == trusted_circuit).then_some(target)
}

/// **#136 N136.3 — the NAT-to-NAT upgradable session.** Run one side of an A2A channel over the base
/// relay stream (`relay_send`/`relay_recv`, the edge Noise pump halves) as an UPGRADABLE session that
/// opportunistically hole-punches to a **direct** link via DCUtR and cuts the byte stream over — for
/// two peers that are *both* NAT'd (neither has a dialable `SocketAddr`, so the #104 plain-QUIC path
/// can't help them). Composes [`ct_common::upgrade::run_upgradable_session_initiator`]/`_responder`
/// (transport-agnostic orchestration) with the DCUtR primitives: the **initiator** reserves a slot on
/// `circuit_relay` (its configured edge Circuit-Relay v2 leg) via [`dcutr_reserve_and_accept`],
/// advertises its `<relay>/p2p-circuit/p2p/<self>` address in-band (the Offer), and on `Ready` accepts
/// the incoming DCUtR stream + [`ct_common::a2a::establish_direct_over_duplex`] as the direct-Noise
/// RESPONDER; the **responder** validates the offered address against its own `circuit_relay`
/// ([`dcutr_upgrade_target`], the #137-analog relay pin), dials it via [`dcutr_dial_via_relay`], and
/// establishes as the direct-Noise INITIATOR. Hole-punch failure stays on the relay; the relay leg is
/// end-to-end throughout. This test runs over an in-process relay on loopback, where the punch is
/// trivial.
///
/// **The live cross-NAT punch is NOT proven.** This comment used to say it was ("proven on the
/// deploy, #136 N136.4"), and two independent records say otherwise: ct-agent#6 (open) reports that
/// every DCUtR direct-dial against a real cross-NAT peer fails — QUIC `HandshakeTimedOut`, TCP
/// `Timeout` — cross-confirmed by two testers in both directions; and CADS-Tunnel's own
/// `docs/product/comparison.md` states "NAT-to-NAT direct punch is emulation-proven, not
/// live-confirmed". What carries traffic between two NAT'd agents today is the relay fallback.
///
/// The direction of that error is why it is worth this paragraph: a comment claiming a capability
/// the field says fails invites someone to build on it, or to stop investigating #6.
///
/// What IS proven, and by what: the loopback composition here (every gate run), and the two-NAT
/// emulation in CADS-Tunnel's `scripts/nat-lab.sh` (netns + iptables MASQUERADE, run by hand — it
/// needs NET_ADMIN). Note what that lab does not cover: MASQUERADE keeps the source port where it
/// can, so it does not exhibit the per-destination remapping that defines symmetric NAT, and CGNAT
/// is not modelled at all — precisely the classes a hole-punch fails on.
/// Build the **initiator's/responder's** `:443`-relay-gate `Swarm<DcutrRelayClientBehaviour>`
/// plus its circuit `Multiaddr` from an already-pre-authed relay-gate `stream` and the
/// relay-node's `relay_peer` id (learned from the gate's own ack — see
/// `channel_run::dial_relay_gate_over_443`). Thin wrapper pairing
/// [`build_dcutr_relay_client_swarm_over_stream`] with [`pre_connected_relay_addr`] so
/// callers get the exact `(client, circuit_relay)` shape
/// [`run_channel_session_upgradable_dcutr`] expects, matching what a direct
/// `CT_CHANNEL_CIRCUIT_RELAY` caller builds by hand
/// (`build_dcutr_relay_client_swarm()` + its own multiaddr).
pub(crate) fn build_relay_gate_client<S>(
    stream: S,
    relay_peer: libp2p::PeerId,
    // #248/#238-follow: NOT the observed-over-relay-gate-TCP-admission value the name might
    // suggest -- see the doc comment at this fn's `reflexive_candidates` construction below for
    // why there is currently no such thing. Only ever QUIC-observed.
    own_reflexive_udp: Option<std::net::SocketAddr>,
) -> Result<(Swarm<DcutrRelayClientBehaviour>, Multiaddr), BoxError>
where
    S: libp2p::futures::AsyncRead + libp2p::futures::AsyncWrite + Unpin + Send + 'static,
{
    // #248: seed DCUtR's own candidate pool with this member's real reflexive address, when
    // the edge observed one (relayed back via the admission ack -- see
    // channel_run::join_via_relay_gate_dcutr's caller, which already applies the #137
    // global-unicast filter before this ever sees it). identify running OVER the relay
    // circuit can't supply this itself: relay-node only ever sees the EDGE's own address for
    // every relay-gate connection (the edge proxies them), never the real client's -- so
    // without this, DCUtR had no real external address to advertise the peer at all.
    //
    // Passed into swarm CONSTRUCTION (via SeedExternalAddr, not a post-hoc
    // `swarm.add_external_address` call) -- that was this fix's original (6af1b10) approach
    // and looked right, but `add_external_address` only broadcasts `ExternalAddrConfirmed`,
    // which `dcutr::Behaviour` never listens for at all; only `NewExternalAddrCandidate`
    // (what `SeedExternalAddr` emits from its own `poll()`) reaches dcutr's actual candidate
    // pool. Confirmed live: bob-1's #248 trace showed DCUtR dialing exclusively a bogus
    // Docker-internal address `identify` had auto-registered via that same
    // `NewExternalAddrCandidate` path, never the real seeded reflexive -- proof the old
    // `add_external_address` call was a no-op for DCUtR's purposes.
    //
    // #248/#238 follow-up, CORRECTING an earlier (wrong) version of this comment: `own_reflexive`
    // was never actually TCP-observed at all, despite its name and the "(tcp)" debug label this
    // whole thread's traces carried. Traced the caller (`channel_run::join_via_relay_gate_dcutr`)
    // down to the type: it comes from `present_channel_join(relay_conn, ...)`, and `relay_conn`
    // (`channel_run::dial_relay_preferring_direct` -> `transport::build_channel_dialer` ->
    // `quinn::Endpoint::connect`) is unconditionally a QUIC/UDP connection to the relay/broker
    // port -- there is no TCP connection anywhere upstream of this value. So `own_reflexive`'s
    // port is a real, genuinely-observed external port -- just for an unrelated ephemeral QUIC
    // socket (the relay/broker dial), not any TCP socket, and not the swarm's own QUIC punch
    // listener either. There is currently no code path anywhere that discovers a genuine
    // TCP-observed reflexive (that would need the edge to report back the client's observed
    // remote address for the actual `:443` relay-gate TCP+TLS admission connection specifically
    // -- a new edge-side wire-protocol addition, mirroring the QUIC 'W' echo op below, not yet
    // built). Constructing a `Protocol::Tcp(...)` candidate from this value was therefore
    // guaranteed-wrong -- not merely suboptimal -- and fed a doomed dial attempt into every
    // single DCUtR round this whole thread ran. Not seeding a candidate at all until a real
    // TCP-reflexive mechanism exists, rather than seeding one we already know cannot work.
    let swarm = build_dcutr_relay_client_swarm_over_stream(stream, relay_gate_reflexive_candidates(own_reflexive_udp))?;
    Ok((
        swarm,
        // #134-follow (found live E2E-testing the relay-gate): a bare `<relay>/p2p/<id>`
        // address is just "the relay peer" -- it carries no marker telling libp2p's
        // relay-client `Behaviour` this is a CIRCUIT relay to reserve/dial through, so
        // `client.listen_on(circuit_relay)` (the Initiate role's reservation) never actually
        // sent a RESERVE request and `reserved_rx` hung forever. Every other `circuit_relay`
        // construction in this module appends `Protocol::P2pCircuit` (see e.g.
        // `nat_lab_relay`'s callers, `dcutr_reserve_and_accept`'s own doc comment); this one
        // just never did.
        pre_connected_relay_addr().with(Protocol::P2p(relay_peer)).with(Protocol::P2pCircuit),
    ))
}

/// The `SeedExternalAddr` candidate list [`build_relay_gate_client`] seeds DCUtR with -- pulled
/// out as its own pure fn (mirroring `dcutr_loop_action`'s extraction, same reasoning: a decision
/// this easy to get subtly wrong deserves a real unit test, not just live-trace inspection).
/// **Only ever a QUIC/UDP candidate, never a TCP one** -- see `build_relay_gate_client`'s doc
/// comment for why: nothing in this codebase currently discovers a genuinely TCP-observed
/// reflexive, so seeding a `Protocol::Tcp(...)` candidate here would (and, before this fix, did)
/// always be wrong, not just unverified.
fn relay_gate_reflexive_candidates(own_reflexive_udp: Option<std::net::SocketAddr>) -> Vec<Multiaddr> {
    own_reflexive_udp
        .into_iter()
        .map(|addr| match addr {
            std::net::SocketAddr::V4(a) => Multiaddr::empty()
                .with(Protocol::Ip4(*a.ip()))
                .with(Protocol::Udp(a.port()))
                .with(Protocol::QuicV1),
            std::net::SocketAddr::V6(a) => Multiaddr::empty()
                .with(Protocol::Ip6(*a.ip()))
                .with(Protocol::Udp(a.port()))
                .with(Protocol::QuicV1),
        })
        .collect()
}

#[allow(clippy::too_many_arguments)]
// #136 N-wire: live via `channel_run::join_via_relay_dcutr` (a direct `CT_CHANNEL_CIRCUIT_RELAY`
// multiaddr, `build_dcutr_relay_client_swarm()`) or `join_via_relay_gate_dcutr` (the `:443`
// relay-gate, `build_relay_gate_client`) -- either way the caller has already built `client`
// (some `Swarm<DcutrRelayClientBehaviour>`) and its `circuit_relay` before calling this. The
// cross-NAT punch is proven in the Docker 2-NAT lab.
pub(crate) async fn run_channel_session_upgradable_dcutr<RW, RR, P>(
    relay_send: RW,
    relay_recv: RR,
    local: P,
    role: crate::channel_run::ChannelRole,
    own_noise_private: &[u8; 32],
    peer_noise_public: &[u8; 32],
    client: Swarm<DcutrRelayClientBehaviour>,
    circuit_relay: Multiaddr,
) -> Result<(), BoxError>
where
    RW: AsyncWrite + Unpin,
    RR: AsyncRead + Unpin,
    P: AsyncRead + AsyncWrite + Unpin,
{
    run_channel_session_upgradable_dcutr_on(
        relay_send,
        relay_recv,
        local,
        role,
        own_noise_private,
        peer_noise_public,
        client,
        circuit_relay,
        DCUTR_PUNCH_TIMEOUT,
    )
    .await
}

/// [`run_channel_session_upgradable_dcutr`] with the hole-punch bound as a parameter (ct-agent#342,
/// tests). The session cuts over to the direct leg ONLY if a real direct connection forms within
/// `punch_timeout` ([`dcutr_dial_via_relay_on`]); otherwise it stays on the relay leg.
#[allow(clippy::too_many_arguments)]
async fn run_channel_session_upgradable_dcutr_on<RW, RR, P>(
    relay_send: RW,
    relay_recv: RR,
    local: P,
    role: crate::channel_run::ChannelRole,
    own_noise_private: &[u8; 32],
    peer_noise_public: &[u8; 32],
    client: Swarm<DcutrRelayClientBehaviour>,
    circuit_relay: Multiaddr,
    punch_timeout: Duration,
) -> Result<(), BoxError>
where
    RW: AsyncWrite + Unpin,
    RR: AsyncRead + Unpin,
    P: AsyncRead + AsyncWrite + Unpin,
{
    use crate::mesh_pq::{
        upgradable_initiator as run_upgradable_session_initiator,
        upgradable_responder_verified as run_upgradable_session_responder_verified,
    };
    use ct_common::upgrade::{Role, UpgradeCoordinator};
    // Profile mesh-pq: `None` (the classic session, on the relay and on the hole-punched leg)
    // unless CT_MESH_E2E names this peer.
    let pq = crate::mesh_pq::channel_pq(peer_noise_public)?;
    // The relay handshake borrows these; the direct-establishment closures need owned copies.
    let (relay_priv, relay_peer) = (*own_noise_private, *peer_noise_public);
    let (direct_priv, direct_peer) = (*own_noise_private, *peer_noise_public);

    match role {
        crate::channel_run::ChannelRole::Initiate => {
            // ct-agent#352: the relay session comes FIRST and never waits on DCUtR. The circuit-relay
            // reservation is only needed for the optional upgrade, so it runs inside the offer
            // closure -- which `run_upgradable_session_initiator` drives concurrently with the
            // already-running relay session. A reservation that fails or hangs (a down or slow
            // relay-node costs up to DCUTR_SETUP_TIMEOUT) therefore only means "no offer, no
            // upgrade": the base session carries the data either way. The circuit address we
            // advertise is known without the reservation.
            let own_peer = *client.local_peer_id();
            let advertise = circuit_relay.clone().with(Protocol::P2p(own_peer)).to_string();
            // What the reservation produces, parked here -- outside both closures, which are
            // `FnOnce` -- so the swarm (relay reservation, circuit, DCUtR) keeps running until the
            // WHOLE session ends: dropping the driver early silently kills the DCUtR coordination.
            let driver_slot: Arc<std::sync::Mutex<Option<TaskGuard<()>>>> = Arc::default();
            let inbound_slot: Arc<std::sync::Mutex<Option<tokio::sync::mpsc::Receiver<P2pDuplex>>>> = Arc::default();
            let (reserve_driver, reserve_inbound) = (Arc::clone(&driver_slot), Arc::clone(&inbound_slot));
            let accept_inbound = Arc::clone(&inbound_slot);
            let coord = UpgradeCoordinator::with_backoff(Role::Initiator, 0, 1, 100);
            run_upgradable_session_initiator(
                relay_send,
                relay_recv,
                local,
                &relay_priv,
                &relay_peer,
                coord,
                1,
                pq,
                move || async move {
                    match dcutr_reserve_and_accept(client, circuit_relay).await {
                        Ok((driver, inbound_rx)) => {
                            use ct_common::sync::MutexExt;
                            *reserve_driver.lock_safe() = Some(driver);
                            *reserve_inbound.lock_safe() = Some(inbound_rx);
                            Some(advertise)
                        }
                        Err(e) => {
                            eprintln!(
                                "ct-agent channel: DCUtR relay reservation failed ({e}); \
                                 the session stays on the relay, no direct upgrade is offered"
                            );
                            None
                        }
                    }
                },
                // ct-agent#370: inbound_rx can now carry more than one candidate stream (any
                // network-adjacent peer that reaches the listener before the real one does adds
                // itself to the queue) -- try each in turn, bounded by DCUTR_SETUP_TIMEOUT
                // overall, until one actually authenticates via Noise_IK or the queue/deadline
                // runs out. A third party's stream fails the handshake and costs one iteration,
                // never the whole upgrade slot.
                move || async move {
                    let inbound_rx = {
                        use ct_common::sync::MutexExt;
                        accept_inbound.lock_safe().take()?
                    };
                    accept_first_authenticated(inbound_rx, DCUTR_SETUP_TIMEOUT, DCUTR_HANDSHAKE_TIMEOUT, |stream| {
                        crate::mesh_pq::direct_over_duplex(stream, false, &direct_priv, &direct_peer, pq)
                    })
                    .await
                },
            )
            .await
            .map_err(Into::into)
        }
        crate::channel_run::ChannelRole::Accept => {
            let coord = UpgradeCoordinator::with_backoff(Role::Responder, 0, 1, 100);
            // The dial happens inside the upgrade closure, but its swarm must outlive the
            // closure (it carries the direct stream the session goes on to use) and stop with
            // the session: the closure parks the driver here.
            let dial_driver: Arc<std::sync::Mutex<Option<TaskGuard<()>>>> = Arc::default();
            let driver_slot = Arc::clone(&dial_driver);
            // ct-agent#11 (follow-up to CADS-Tunnel#416): the VERIFIED responder. The
            // unverified one accepts a session from any peer that completes a valid
            // Noise_IK handshake -- a real, unregistered peer, not merely an impostor
            // guessing a key. The initiator half a few lines up has always passed the
            // attested peer key; the responder was the asymmetric half. `relay_peer` is
            // the key the edge attested for this member, so the session is now bound to
            // the peer we were paired with rather than to whoever answers.
            run_upgradable_session_responder_verified(
                relay_send,
                relay_recv,
                local,
                &relay_priv,
                &relay_peer,
                coord,
                1,
                pq,
                {
                    let trusted = circuit_relay.clone();
                    move |ep: String| async move { dcutr_upgrade_target(&ep, &trusted).is_some() }
                },
                // ct-agent#11: the verified responder hands the ATTESTED key down to the
                // direct leg as well, so the upgraded path is pinned to the same peer as
                // the relay leg. Using it (rather than the captured `direct_peer`) keeps
                // one source of truth: if the two ever diverged, the direct session would
                // silently be bound to a different identity than the verified relay one.
                move |ep: String, expected_peer: [u8; 32]| async move {
                    // Relay-pin the peer-conveyed circuit address, then dial the target through it.
                    let target = dcutr_upgrade_target(&ep, &circuit_relay)?;
                    let addr: Multiaddr = ep.parse().ok()?;
                    let (driver, stream) = dcutr_dial_via_relay(client, addr, target, punch_timeout).await.ok()?;
                    {
                        use ct_common::sync::MutexExt;
                        *driver_slot.lock_safe() = Some(driver);
                    }
                    crate::mesh_pq::direct_over_duplex(stream, true, &direct_priv, &expected_peer, pq)
                        .await
                        .ok()
                },
            )
            .await
            .map_err(Into::into)
        }
    }
}

#[cfg(test)]
/// The domain-separation tag for a DHT coordinate record's signing preimage. A distinct,
/// versioned prefix keeps this signature from ever being confused with a grant, an
/// invitation, or the member-Noise attestation (`ct-a2a-noise-attest-v1`) — exactly as the
/// rest of `ct_common::channel` domain-separates every signed message.
const COORDINATE_RECORD_DOMAIN: &[u8] = b"ct-a2a-dht-coordinate-v1";

#[cfg(test)]
/// A **holder-signed** Kademlia DHT record mapping a [`ChannelId`] to a channel member's
/// reachability `coordinates` (#121 D-kademlia, **invariant #4**).
///
/// Discovery answers "where do I reach the peer for this channel?" — but the DHT that answers
/// it is untrusted plumbing (any node can inject a record for any key), so the *answer* must
/// authenticate itself. The channel member signs `domain || channel_id || holder ||
/// coordinates` with its ed25519 **holder** key (the same key that authorizes its channel
/// membership and attests its Noise static key, `ct_common::channel::member_noise_attest_bytes`);
/// a reader **must** call [`verified_coordinates`](Self::verified_coordinates) and trust the
/// coordinates **only if** the signature verifies against the record's `holder` pubkey. A
/// poisoned record — tampered `coordinates`, or a `holder` swapped for someone else's key —
/// fails that check and is rejected, so a DHT node cannot forge a peer's location. Trust flows
/// from the holder signature, never from the DHT or the libp2p `PeerId` (invariant #1).
///
/// The record travels as the *value* of a libp2p [`Record`] keyed by the raw [`ChannelId`]
/// bytes; [`encode`](Self::encode)/[`decode`](Self::decode) are the wire form:
/// `holder(32) || signature(64) || coordinates(rest)`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignedCoordinateRecord {
    /// The channel member's ed25519 **holder** public key — the identity the signature is
    /// checked against. NOT a libp2p `PeerId`.
    pub holder: [u8; 32],
    /// The reachability coordinates the holder is publishing for the channel (e.g. an
    /// advertised multiaddr). Opaque bytes here — only their authenticity matters at this seam.
    pub coordinates: Vec<u8>,
    /// The holder's ed25519 signature over [`signing_bytes`](Self::signing_bytes).
    pub signature: [u8; 64],
}

#[cfg(test)]
impl SignedCoordinateRecord {
    /// The canonical, domain-separated preimage the holder signs: `domain || channel_id ||
    /// holder || coordinates`. Binding `channel` and `holder` into the preimage (not just the
    /// coordinates) means a record can't be replayed onto a different channel and a substituted
    /// `holder` can't validate — the signature only verifies for the exact `(channel, holder,
    /// coordinates)` triple.
    fn signing_bytes(channel: &ChannelId, holder: &[u8; 32], coordinates: &[u8]) -> Vec<u8> {
        let mut m = Vec::with_capacity(COORDINATE_RECORD_DOMAIN.len() + 32 + 32 + coordinates.len());
        m.extend_from_slice(COORDINATE_RECORD_DOMAIN);
        m.extend_from_slice(&channel.0);
        m.extend_from_slice(holder);
        m.extend_from_slice(coordinates);
        m
    }

    /// Sign `coordinates` for `channel` with the member's ed25519 **holder** `SigningKey`,
    /// producing a record a reader can authenticate without trusting the DHT (invariant #4).
    pub fn sign(channel: &ChannelId, coordinates: &[u8], holder_key: &SigningKey) -> Self {
        let holder = holder_key.verifying_key().to_bytes();
        let signature = holder_key
            .sign(&Self::signing_bytes(channel, &holder, coordinates))
            .to_bytes();
        Self {
            holder,
            coordinates: coordinates.to_vec(),
            signature,
        }
    }

    /// The wire form stored as the libp2p [`Record`] value:
    /// `holder(32) || signature(64) || coordinates(rest)`.
    pub fn encode(&self) -> Vec<u8> {
        let mut v = Vec::with_capacity(32 + 64 + self.coordinates.len());
        v.extend_from_slice(&self.holder);
        v.extend_from_slice(&self.signature);
        v.extend_from_slice(&self.coordinates);
        v
    }

    /// Parse a record from its wire form. Returns `None` on a truncated buffer (fewer than the
    /// fixed `32 + 64` header bytes). Decoding does **not** authenticate — the caller must still
    /// call [`verified_coordinates`](Self::verified_coordinates); a decodable record can still be
    /// a poisoned one.
    pub fn decode(bytes: &[u8]) -> Option<Self> {
        if bytes.len() < 96 {
            return None;
        }
        let mut holder = [0u8; 32];
        holder.copy_from_slice(&bytes[..32]);
        let mut signature = [0u8; 64];
        signature.copy_from_slice(&bytes[32..96]);
        Some(Self {
            holder,
            coordinates: bytes[96..].to_vec(),
            signature,
        })
    }

    /// Whether the holder signature verifies for `channel` — i.e. the record is authentic
    /// (invariant #4). `false` on a malformed `holder` key, a wrong `(channel, holder,
    /// coordinates)` binding, or a bad signature.
    pub fn verify(&self, channel: &ChannelId) -> bool {
        match VerifyingKey::from_bytes(&self.holder) {
            Ok(vk) => vk
                .verify(
                    &Self::signing_bytes(channel, &self.holder, &self.coordinates),
                    &Signature::from_bytes(&self.signature),
                )
                .is_ok(),
            Err(_) => false,
        }
    }

    /// The trusted coordinates — `Some` **only if** the holder signature verifies for `channel`
    /// (invariant #4), `None` for a poisoned/unauthentic record. This is the single gate a
    /// reader uses before acting on a discovered location: never read `coordinates` directly.
    pub fn verified_coordinates(&self, channel: &ChannelId) -> Option<&[u8]> {
        if self.verify(channel) {
            Some(&self.coordinates)
        } else {
            None
        }
    }
}

#[cfg(test)]
/// Build a minimal libp2p **Kademlia** swarm over loopback TCP (noise + yamux), driving a
/// single `kad::Behaviour` backed by an in-memory record store. Structurally identical to
/// [`build_tcp_swarm`] except the behaviour is the DHT. The node is put into
/// [`kad::Mode::Server`] so it actually stores and serves records on our controlled two-node
/// loopback net (a node otherwise stays a client until it confirms an external address, which
/// never happens without identify/AutoNAT here). As on every transport, the fresh libp2p
/// identity is plumbing — it never gates channel admission (invariant #1); the record's holder
/// signature is the only trust input (invariant #4).
fn build_kad_swarm() -> Result<Swarm<kad::Behaviour<MemoryStore>>, BoxError> {
    let swarm = SwarmBuilder::with_new_identity()
        .with_tokio()
        .with_tcp(Default::default(), noise::Config::new, yamux::Config::default)?
        .with_behaviour(|key| {
            let peer_id = key.public().to_peer_id();
            let mut kad = kad::Behaviour::new(peer_id, MemoryStore::new(peer_id));
            kad.set_mode(Some(kad::Mode::Server));
            kad
        })?
        .with_swarm_config(|c| c.with_idle_connection_timeout(Duration::from_secs(30)))
        .build();
    Ok(swarm)
}

#[cfg(test)]
/// Publish a coordinate record on an in-process Kademlia DHT from node A and **resolve it by
/// [`ChannelId`] from a second node B** — the discovery counterpart of the connectivity seams
/// above (#121 D-kademlia). Two in-process nodes run over TCP loopback: node A
/// ([`build_kad_swarm`]) `put_record`s `record_value` under the key `channel`; node B is
/// bootstrapped to A (A's listen address added to B's routing table) and issues a
/// `get_record` for the same `channel`, returning the **raw record bytes** it retrieved from
/// the DHT. Both swarms are polled together to completion — a common bug is polling only the
/// querying swarm so A never answers and the query stalls.
///
/// This returns *untrusted* plumbing output, exactly like [`connected_tcp_stream_pair`]
/// returns an untrusted duplex: the caller MUST [`decode`](SignedCoordinateRecord::decode) +
/// [`verified_coordinates`](SignedCoordinateRecord::verified_coordinates) the bytes and reject
/// a record whose holder signature does not verify (invariant #4). The libp2p `PeerId`s only
/// route the queries; none authorizes anything (invariant #1). Loopback-only — the real
/// cross-host bootstrap (a central node seeded as the bootstrap peer) is a live step.
pub async fn kademlia_publish_and_resolve(
    channel: &ChannelId,
    record_value: Vec<u8>,
) -> Result<Vec<u8>, BoxError> {
    let key = RecordKey::new(&channel.0);

    // --- Node A (publisher): bind loopback, learn its concrete listen address, then store the
    // record locally under `key`. `put_record` inserts into A's own store synchronously, so the
    // record is resolvable as soon as B can reach A — no put/get race. ---
    let mut node_a = build_kad_swarm()?;
    let a_peer = *node_a.local_peer_id();
    node_a.listen_on("/ip4/127.0.0.1/tcp/0".parse()?)?;
    let a_addr: Multiaddr = loop {
        match node_a.next().await {
            Some(SwarmEvent::NewListenAddr { address, .. }) => break address,
            Some(_) => {}
            None => return Err("kad node A closed before reporting a listen address".into()),
        }
    };
    node_a.behaviour_mut().put_record(
        Record {
            key: key.clone(),
            value: record_value,
            publisher: Some(a_peer),
            expires: None,
        },
        Quorum::One,
    )?;

    // --- Node B (resolver): learn A as a peer (bootstrap seed), then query the ChannelId. ---
    let mut node_b = build_kad_swarm()?;
    node_b.behaviour_mut().add_address(&a_peer, a_addr);
    // Bootstrap populates B's routing table from the seed; ignore `NoKnownPeers` — `add_address`
    // already gave B the one peer it needs, and `get_record` dials A on its own.
    let _ = node_b.behaviour_mut().bootstrap();
    node_b.behaviour_mut().get_record(key);

    // Drive BOTH swarms so A answers B's query. Return the first record B resolves; surface a
    // lookup failure rather than hanging (the test's outer timeout is the last-resort guard).
    loop {
        tokio::select! {
            _ = node_a.next() => {}
            ev = node_b.next() => {
                match ev {
                    Some(SwarmEvent::Behaviour(kad::Event::OutboundQueryProgressed {
                        result: kad::QueryResult::GetRecord(Ok(kad::GetRecordOk::FoundRecord(peer_record))),
                        ..
                    })) => {
                        return Ok(peer_record.record.value);
                    }
                    Some(SwarmEvent::Behaviour(kad::Event::OutboundQueryProgressed {
                        result: kad::QueryResult::GetRecord(Err(err)),
                        ..
                    })) => {
                        return Err(format!("kad get_record failed: {err:?}").into());
                    }
                    None => return Err("kad node B swarm closed before resolving the record".into()),
                    _ => {}
                }
            }
        }
    }
}

#[cfg(test)]
/// Why a peer may **not** use a superpeer's Circuit-Relay for a given channel
/// ([`authorize_relay_circuit`], invariant #3). Distinct variants so a relay can log
/// *which* containment rule refused a circuit without leaking grant contents.
#[derive(Debug, PartialEq, Eq)]
pub enum RelayCircuitError {
    /// The **relay's own** grant is invalid (bad operator signature, expired, …): a node
    /// with no authentic membership must never relay at all.
    RelayGrantInvalid(GrantError),
    /// The relay's grant is authentic but for a **different channel** than the circuit —
    /// invariant #3: a superpeer relays ONLY channels it is itself a grant-member of, so
    /// it can learn nothing beyond membership it already holds.
    RelayNotMember,
    /// The **requester's** grant is invalid — a peer with no authentic membership can't
    /// use the relay.
    RequesterGrantInvalid(GrantError),
    /// The requester's grant is authentic but for a **different channel** than the circuit
    /// it is asking to open — it has not proven co-membership on this channel.
    RequesterChannelMismatch,
    /// The requester's grant is authentic and co-member, but it failed to prove **possession**
    /// of the grant's `holder` key over the relay's fresh challenge: a valid grant presented by
    /// someone who does not hold its private key (a copied / stolen grant). Closes
    /// "grant = bearer token" for relay *use* (the #81-gap-1 possession check, relay path).
    RequesterPossessionFailed,
}

#[cfg(test)]
impl std::fmt::Display for RelayCircuitError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            RelayCircuitError::RelayGrantInvalid(e) => write!(f, "relay's own grant invalid: {e}"),
            RelayCircuitError::RelayNotMember => {
                write!(f, "relay is not a grant-member of the circuit's channel")
            }
            RelayCircuitError::RequesterGrantInvalid(e) => {
                write!(f, "requester grant invalid: {e}")
            }
            RelayCircuitError::RequesterChannelMismatch => {
                write!(f, "requester grant is for a different channel than the circuit")
            }
            RelayCircuitError::RequesterPossessionFailed => {
                write!(f, "requester did not prove possession of its grant's holder key")
            }
        }
    }
}

#[cfg(test)]
impl std::error::Error for RelayCircuitError {}

#[cfg(test)]
/// **Invariant #3 admission gate for a superpeer's Circuit-Relay.** A superpeer (any
/// member the operator lets relay) must forward a circuit **only** for a channel it is
/// itself a grant-member of, and only to a peer that proves co-membership on that same
/// channel — so the relay learns nothing beyond membership it already holds, and an
/// unguarded open relay can't be abused to forward arbitrary peers' circuits.
///
/// The `C-circuit-relay-transport` slice's libp2p relay is deliberately UNGUARDED
/// (it relays any circuit) and is therefore test-only; this predicate is the check that
/// makes a live/public relay safe to run. It is the exact analog of the broker's
/// [`ct_edge`-side `authorize_channel_pair`], applied to relay *use* instead of a direct
/// pairing.
///
/// Enforced, in order:
/// 1. the **relay's** grant `relay_grant` verifies against `operator_pubkey` at `now`
///    (authentic + unexpired) — else [`RelayCircuitError::RelayGrantInvalid`];
/// 2. that grant is for **this** `circuit_channel` — else
///    [`RelayCircuitError::RelayNotMember`] (invariant #3: relay only your own channels);
/// 3. the **requester's** grant `requester_grant` verifies — else
///    [`RelayCircuitError::RequesterGrantInvalid`];
/// 4. it too is for `circuit_channel` — else [`RelayCircuitError::RequesterChannelMismatch`].
///
/// The libp2p `PeerId` is **never** consulted (invariant #1): authorization is purely the
/// operator-signed grants, exactly as everywhere else. Like [`verify`], this does NOT
/// check holder *possession* — that is a connect-time challenge (as in the broker's
/// `admit_channel_join_on_duplex`) layered on when this predicate is wired to the live
/// relayed substream; here it establishes both grants are authentic and co-membership on
/// the circuit's channel.
pub fn authorize_relay_circuit(
    operator_pubkey: &[u8; 32],
    relay_grant: &SignedChannelGrant,
    requester_grant: &SignedChannelGrant,
    circuit_channel: &ChannelId,
    now: UnixSeconds,
) -> Result<(), RelayCircuitError> {
    // 1–2. The relay must itself hold an authentic grant FOR THIS channel (invariant #3).
    verify_stateless(operator_pubkey, relay_grant, now)
        .map_err(RelayCircuitError::RelayGrantInvalid)?;
    if relay_grant.grant.channel != *circuit_channel {
        return Err(RelayCircuitError::RelayNotMember);
    }
    // 3–4. The requester must prove co-membership on the same channel.
    verify_stateless(operator_pubkey, requester_grant, now)
        .map_err(RelayCircuitError::RequesterGrantInvalid)?;
    if requester_grant.grant.channel != *circuit_channel {
        return Err(RelayCircuitError::RequesterChannelMismatch);
    }
    Ok(())
}

#[cfg(test)]
/// [`authorize_relay_circuit`] **plus a connect-time proof of possession** — the full
/// admission a *live* superpeer relay applies, and the last unit-gatable layer before the
/// `C-circuit-relay-transport` relay is safe to run publicly. On top of the two grant +
/// co-membership checks, the requester must prove it holds the private key for its grant's
/// `holder` by signing the relay's fresh, single-use `challenge` (`requester_possession`).
///
/// This closes "a valid grant is a bearer token" for relay *use*: a peer that merely
/// **copied** an authentic `SignedChannelGrant` (without the holder key) can reproduce the
/// grant bytes but cannot sign the challenge, so [`authorize_relay_circuit`] alone would let
/// it reserve/relay — this layer refuses it with [`RelayCircuitError::RequesterPossessionFailed`].
/// It is the relay-path analog of the broker's connect-time possession check (#81 gap 1); the
/// caller issues one fresh challenge per reservation/circuit attempt and feeds the requester's
/// signature here. The relay's own key possession is implicit (it runs this gate locally); the
/// trust boundary is the remote requester. The libp2p `PeerId` is still never an authorization
/// input (invariant #1) — possession is proven against the grant's `holder`, not the PeerId.
///
/// Ordering is additive: the grant/co-membership checks run **first** (an unauthorized or
/// wrong-channel grant is refused before possession is even considered), so enabling this
/// stricter gate can never *weaken* [`authorize_relay_circuit`] — it can only add the
/// possession requirement.
#[allow(clippy::too_many_arguments)]
pub fn authorize_relay_circuit_with_possession(
    operator_pubkey: &[u8; 32],
    relay_grant: &SignedChannelGrant,
    requester_grant: &SignedChannelGrant,
    circuit_channel: &ChannelId,
    challenge: &[u8],
    requester_possession: &[u8; 64],
    now: UnixSeconds,
) -> Result<(), RelayCircuitError> {
    authorize_relay_circuit(operator_pubkey, relay_grant, requester_grant, circuit_channel, now)?;
    if !verify_holder_possession(&requester_grant.grant.holder, challenge, requester_possession) {
        return Err(RelayCircuitError::RequesterPossessionFailed);
    }
    Ok(())
}

#[cfg(test)]
/// Mints and single-use-verifies the fresh challenges [`authorize_relay_circuit_with_possession`]
/// is checked against — the **freshness half** of the relay possession gate.
///
/// The possession predicate only verifies a signature *over* a `challenge` it is handed; it cannot,
/// by itself, guarantee that challenge was fresh, unpredictable, and used once. Without that, a
/// captured `(challenge, signature)` pair replays against a later reservation and the possession
/// proof is defeated. `RelayChallenger` closes it: the relay accept-loop [`issue`](Self::issue)s a
/// **CSPRNG** challenge per reservation attempt (so an attacker cannot pick a challenge it already
/// holds a signature for) and [`consume`](Self::consume)s it **exactly once** (so the same pair
/// cannot be replayed). The intended call order in the live loop is:
/// `let c = challenger.issue(now, ttl);` → send `c` → receive the requester's grant + signature →
/// `if !challenger.consume(&c, now) { reject }` → [`authorize_relay_circuit_with_possession`].
/// Consuming enforces both "we issued it" and "only once"; the predicate enforces the cryptographic
/// binding to the grant `holder`.
///
/// Each issued challenge carries a TTL: a reservation that is abandoned (challenge never consumed)
/// would otherwise leak its entry forever, so under sustained load the outstanding set could grow
/// unboundedly. Every [`issue`](Self::issue)/[`consume`](Self::consume) first **evicts expired
/// challenges** (caller-supplied `now`, exactly as [`crate`]'s `ReplayCache` does), bounding the set
/// to only currently-valid challenges — and an expired challenge is refused even before eviction, so
/// a slow-replayed `(challenge, signature)` past its TTL can't be used. A challenge is dead once
/// `now >= expires_at`.
#[derive(Debug, Default)]
pub struct RelayChallenger {
    /// Challenges we have issued and not yet consumed, each mapped to its `expires_at`. A `consume`
    /// removes its entry (so a replay finds nothing) and expiry evicts abandoned ones.
    outstanding: std::collections::HashMap<[u8; 32], u64>,
}

#[cfg(test)]
impl RelayChallenger {
    pub fn new() -> Self {
        Self::default()
    }

    /// Mint a fresh, unpredictable 32-byte challenge valid until `now + ttl` and record it. The relay
    /// sends this to the requester, which must sign it with its grant's holder key (proof of
    /// possession). Evicts already-expired challenges first, so abandoned attempts don't accumulate.
    pub fn issue(&mut self, now: u64, ttl: u64) -> [u8; 32] {
        use rand::RngCore;
        self.evict_expired(now);
        let mut challenge = [0u8; 32];
        rand::rngs::OsRng.fill_bytes(&mut challenge);
        self.outstanding.insert(challenge, now.saturating_add(ttl));
        challenge
    }

    /// Accept a challenge for a possession check **exactly once**, at time `now`: `true` iff it is one
    /// we [`issue`](Self::issue)d, have not consumed, and that has not expired — the entry is then
    /// removed, so replaying the same `(challenge, signature)` fails on the next call. `false` for a
    /// challenge we never issued (an attacker-chosen value), one already consumed, or one past its TTL.
    pub fn consume(&mut self, challenge: &[u8; 32], now: u64) -> bool {
        self.evict_expired(now);
        self.outstanding.remove(challenge).is_some()
    }

    /// Drop every outstanding challenge whose TTL has elapsed by `now` (`expires_at <= now`), so the
    /// set only ever retains currently-valid challenges.
    fn evict_expired(&mut self, now: u64) {
        self.outstanding.retain(|_, &mut expires_at| expires_at > now);
    }

    /// Count of outstanding (issued, unexpired-as-of-last-access, not-yet-consumed) challenges — for
    /// tests/observability; not part of any trust decision.
    pub fn outstanding(&self) -> usize {
        self.outstanding.len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::channel_run::{run_channel_session_on_stream, ChannelRole};
    use ct_common::noise::generate_static_keypair;
    use tokio::io::{split, AsyncReadExt, AsyncWriteExt};

    #[test]
    fn relay_node_key_seed_accepts_exactly_64_hex_chars_and_rejects_everything_else() {
        let hex = "aa".repeat(32);
        assert_eq!(relay_node_key_seed(&hex), Some([0xaau8; 32]));
        // Whitespace-tolerant (env vars get pasted with stray newlines/spaces sometimes).
        assert_eq!(relay_node_key_seed(&format!("  {hex}\n")), Some([0xaau8; 32]));
        assert_eq!(relay_node_key_seed(""), None, "empty");
        assert_eq!(relay_node_key_seed(&"aa".repeat(31)), None, "too short");
        assert_eq!(relay_node_key_seed(&"aa".repeat(33)), None, "too long");
        assert_eq!(relay_node_key_seed(&"zz".repeat(32)), None, "not hex");
    }

    #[test]
    fn relay_bind_policy_refuses_public_and_unspecified_binds_unless_overridden_173() {
        // ct-agent#173: the relay is unguarded, so only an internal bind is acceptable by
        // default -- 0.0.0.0/[::] bind every interface and are refused like a public address.
        let sa = |s: &str| s.parse::<std::net::SocketAddr>().unwrap();
        for refused in ["0.0.0.0:4437", "[::]:4437", "203.0.113.9:4437", "[2001:db8::1]:4437", "[::ffff:203.0.113.9]:4437"] {
            let err = relay_bind_policy(&sa(refused), false).unwrap_err();
            assert!(err.contains("refusing to bind") && err.contains("CT_RELAY_ALLOW_PUBLIC_BIND"), "{refused}: {err}");
            assert!(relay_bind_policy(&sa(refused), true).is_ok(), "{refused}: the override admits it");
        }
        for accepted in [
            "127.0.0.1:4437",
            "[::1]:4437",
            "10.1.2.3:4437",
            "172.16.0.9:4437",
            "192.168.1.1:4437",
            "169.254.10.10:4437",
            "[fd00::1]:4437",
            "[fe80::1]:4437",
            "[::ffff:10.1.2.3]:4437",
        ] {
            assert!(relay_bind_policy(&sa(accepted), false).is_ok(), "{accepted} is internal");
        }
    }

    #[test]
    fn relay_listen_policy_classifies_the_multiaddrs_ip_component_173() {
        assert_eq!(relay_listen_policy("/ip4/127.0.0.1/tcp/4437", false), Ok(true));
        assert_eq!(relay_listen_policy("/ip4/10.0.0.5/udp/4437/quic-v1", false), Ok(true));
        assert!(relay_listen_policy("/ip4/0.0.0.0/tcp/4437", false).is_err(), "bind-all is refused");
        assert!(relay_listen_policy("/ip6/::/udp/4437/quic-v1", false).is_err(), "IPv6 bind-all is refused");
        assert!(relay_listen_policy("/ip4/203.0.113.9/tcp/4437", false).is_err());
        assert_eq!(relay_listen_policy("/ip4/0.0.0.0/tcp/4437", true), Ok(false), "override: allowed, flagged public");
        assert!(relay_listen_policy("/dns4/relay.internal/tcp/4437", false).is_err(), "unclassifiable without an IP");
        assert_eq!(relay_listen_policy("/dns4/relay.internal/tcp/4437", true), Ok(false));
        assert!(relay_listen_policy("not a multiaddr", false).is_err());
        assert_eq!(
            relay_listen_socket_addr("/ip4/10.0.0.5/tcp/4437"),
            Some("10.0.0.5:4437".parse().unwrap())
        );
    }

    #[test]
    fn multiaddr_is_global_unicast_matches_the_137_ssrf_filter() {
        // #248 (found live by the bob-1<->bob-2 diagnostic thread): the nat-lab
        // identify::Event::Received handlers must refuse a non-global-unicast observed_addr --
        // e.g. a Docker-internal address a proxying hop (the edge, splicing relay-gate traffic
        // to relay-node) reports as the "observed" remote, which is the PROXY's address, not
        // the real peer's.
        let global: Multiaddr = "/ip4/203.0.113.10/tcp/4433".parse().unwrap();
        assert!(multiaddr_is_global_unicast(&global), "a real public address is accepted");

        let docker_internal: Multiaddr = "/ip4/172.30.0.2/tcp/46336".parse().unwrap();
        assert!(!multiaddr_is_global_unicast(&docker_internal), "a Docker-internal address is refused");

        let loopback: Multiaddr = "/ip4/127.0.0.1/tcp/4433".parse().unwrap();
        assert!(!multiaddr_is_global_unicast(&loopback), "loopback is refused");

        let link_local: Multiaddr = "/ip4/169.254.169.254/tcp/80".parse().unwrap();
        assert!(!multiaddr_is_global_unicast(&link_local), "cloud-metadata-adjacent link-local is refused");

        let no_ip: Multiaddr = "/memory/1".parse().unwrap();
        assert!(!multiaddr_is_global_unicast(&no_ip), "an address with no IP component is never global-unicast");

        let global_v6: Multiaddr = "/ip6/2001:db8::1/tcp/4433".parse().unwrap();
        assert!(multiaddr_is_global_unicast(&global_v6), "a real public IPv6 address is accepted");

        let ula_v6: Multiaddr = "/ip6/fd00::1/tcp/4433".parse().unwrap();
        assert!(!multiaddr_is_global_unicast(&ula_v6), "IPv6 unique-local is refused");
    }

    #[test]
    fn seed_external_addr_emits_the_candidate_once_then_pends() {
        // #248: this IS the mechanism dcutr::Behaviour actually listens for (confirmed via
        // direct crate-source inspection of libp2p-dcutr-0.14.1 -- its on_swarm_event only
        // handles ConnectionClosed/DialFailure/NewExternalAddrCandidate, NOT
        // ExternalAddrConfirmed, so Swarm::add_external_address alone never reaches it).
        use libp2p::futures::task::noop_waker;
        use libp2p::swarm::ToSwarm;
        use std::task::{Context, Poll};

        let addr: Multiaddr = "/ip4/203.0.113.10/tcp/4433".parse().unwrap();
        let mut behaviour = SeedExternalAddr::new_many(vec![addr.clone()]);
        let waker = noop_waker();
        let mut cx = Context::from_waker(&waker);

        match behaviour.poll(&mut cx) {
            Poll::Ready(ToSwarm::NewExternalAddrCandidate(got)) => assert_eq!(got, addr),
            other => panic!("expected Poll::Ready(ToSwarm::NewExternalAddrCandidate), got {other:?}"),
        }
        // Exactly once: a second poll must not re-emit (and must not panic on the now-empty
        // `pending`).
        assert!(matches!(behaviour.poll(&mut cx), Poll::Pending), "must not re-emit on a second poll");

        // No reflexive known ("None") never emits anything at all.
        let mut empty = SeedExternalAddr::new_many(vec![]);
        assert!(matches!(empty.poll(&mut cx), Poll::Pending), "no address -> always Pending");
    }

    #[test]
    fn seed_external_addr_new_many_emits_every_candidate_then_pends() {
        // #248/#238: the underlying mechanism supports seeding more than one candidate at once
        // (e.g. one per transport DCUtR tries) -- generic test of `SeedExternalAddr` itself, not
        // tied to which candidates the relay-gate path actually constructs (see
        // `relay_gate_reflexive_candidates_never_seeds_a_tcp_candidate` below for that -- as of
        // #248/#238-follow it's UDP-only, since nothing discovers a genuine TCP reflexive yet).
        use libp2p::futures::task::noop_waker;
        use libp2p::swarm::ToSwarm;
        use std::task::{Context, Poll};

        let tcp: Multiaddr = "/ip4/203.0.113.10/tcp/4433".parse().unwrap();
        let udp: Multiaddr = "/ip4/203.0.113.10/udp/51234/quic-v1".parse().unwrap();
        let mut behaviour = SeedExternalAddr::new_many(vec![tcp.clone(), udp.clone()]);
        let waker = noop_waker();
        let mut cx = Context::from_waker(&waker);

        let mut seen = Vec::new();
        for _ in 0..2 {
            match behaviour.poll(&mut cx) {
                Poll::Ready(ToSwarm::NewExternalAddrCandidate(got)) => seen.push(got),
                other => panic!("expected Poll::Ready(ToSwarm::NewExternalAddrCandidate), got {other:?}"),
            }
        }
        assert_eq!(seen.len(), 2, "both candidates emitted");
        assert!(seen.contains(&tcp) && seen.contains(&udp), "both the tcp and udp candidates were seeded");
        assert!(matches!(behaviour.poll(&mut cx), Poll::Pending), "no third candidate to emit");

        // An empty Vec (e.g. the edge observed neither a TCP nor a genuine UDP reflexive)
        // never emits anything, exactly like `new(None)`.
        let mut empty = SeedExternalAddr::new_many(vec![]);
        assert!(matches!(empty.poll(&mut cx), Poll::Pending), "no candidates -> always Pending");
    }

    #[test]
    fn relay_gate_reflexive_candidates_never_seeds_a_tcp_candidate() {
        // #248/#238-follow regression test: the relay-gate path's own_observed_reflexive was
        // never actually TCP-observed (it's the relay/broker QUIC connection's own reflexive --
        // see this fn's doc comment and build_relay_gate_client's), so constructing a
        // Protocol::Tcp(...) candidate from it was guaranteed-wrong, not just unverified. This
        // asserts the fixed behavior directly: given a real (QUIC-observed) UDP reflexive, the
        // ONLY candidate produced is a `/udp/.../quic-v1` one -- never a `/tcp/...` one, and there
        // is no code path here that could accidentally reintroduce one.
        let udp_reflexive: std::net::SocketAddr = "203.0.113.10:51234".parse().unwrap();
        let candidates = relay_gate_reflexive_candidates(Some(udp_reflexive));

        assert_eq!(candidates.len(), 1, "exactly one candidate for one observed reflexive");
        let expected: Multiaddr = "/ip4/203.0.113.10/udp/51234/quic-v1".parse().unwrap();
        assert_eq!(candidates[0], expected);
        assert!(
            !candidates[0].iter().any(|p| matches!(p, Protocol::Tcp(_))),
            "must never contain a TCP protocol component"
        );

        // No reflexive discovered (e.g. the edge's 'W' echo query failed/timed out) -> no
        // candidates at all, not a fallback to some other (wrong) address.
        assert!(relay_gate_reflexive_candidates(None).is_empty());
    }

    /// Wait (bounded) for `gauge` to fall to `want`: an aborted task drops its live ticket
    /// only once the runtime has processed the abort.
    async fn gauge_settles_at(gauge: &'static LiveGauge, want: u64) -> bool {
        for _ in 0..100 {
            if gauge.get() == want {
                return true;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        gauge.get() == want
    }

    /// An in-process Circuit-Relay v2 node on loopback, driven for the test's lifetime.
    async fn loopback_relay() -> (Multiaddr, libp2p::PeerId) {
        loopback_relay_with(relay::Config::default()).await
    }

    async fn loopback_relay_with(config: relay::Config) -> (Multiaddr, libp2p::PeerId) {
        let mut relay = build_relay_swarm_with(config).unwrap();
        let relay_peer = *relay.local_peer_id();
        relay.listen_on("/ip4/127.0.0.1/tcp/0".parse().unwrap()).unwrap();
        let relay_addr: Multiaddr = loop {
            if let Some(SwarmEvent::NewListenAddr { address, .. }) = relay.next().await {
                break address;
            }
        };
        relay.add_external_address(relay_addr.clone());
        tokio::spawn(async move {
            loop {
                relay.next().await;
            }
        });
        (relay_addr, relay_peer)
    }

    #[tokio::test]
    async fn dcutr_swarm_drivers_live_exactly_as_long_as_their_guards() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        static GAUGE: LiveGauge = LiveGauge::new();
        let (relay_addr, relay_peer) = loopback_relay().await;
        let relay_circuit = relay_addr.with(Protocol::P2p(relay_peer)).with(Protocol::P2pCircuit);

        let client_a = build_loopback_punchable_client().await.unwrap();
        let a_peer = *client_a.local_peer_id();
        let a_via_relay = relay_circuit.clone().with(Protocol::P2p(a_peer));
        let (a_driver, inbound_rx) =
            dcutr_reserve_and_accept_on(&GAUGE, client_a, relay_circuit, Duration::from_secs(10)).await.unwrap();
        let client_b = build_loopback_punchable_client().await.unwrap();
        let (b_driver, mut dialer) =
            dcutr_dial_via_relay_on(&GAUGE, client_b, a_via_relay, a_peer, Duration::from_secs(10), Duration::from_secs(5)).await.unwrap();
        let mut inbound_rx = inbound_rx;
        let mut listener = tokio::time::timeout(Duration::from_secs(10), inbound_rx.recv()).await.unwrap().unwrap();
        assert_eq!(GAUGE.get(), 2, "both swarms are driven while the session holds their guards");

        // The streams work while the guards are held.
        dialer.write_all(b"ping").await.unwrap();
        dialer.flush().await.unwrap();
        let mut buf = [0u8; 4];
        tokio::time::timeout(Duration::from_secs(5), listener.read_exact(&mut buf)).await.unwrap().unwrap();
        assert_eq!(&buf, b"ping");

        // Session over: before the fix both drivers ran forever (plus their listeners and the
        // relay connection); now they end with their guards.
        drop(a_driver);
        drop(b_driver);
        assert!(gauge_settles_at(&GAUGE, 0).await, "a swarm driver outlived its session: {}", GAUGE.get());
    }

    /// #310: the wall-clock limit of the two setup-bound tests below, now only a hang backstop.
    /// They asserted that the call returned within 5 s, but their 500 ms bound is a tokio timer on
    /// the test's single runtime thread, which also drives the relay and the swarms. On a loaded
    /// CI runner that thread was unavailable for seconds (the one failure, on main: no output at
    /// all, at least 5 s for a call that takes ~0.5 s, and a 2.3 s window in which no test of the
    /// process finished), so the 5 s measured the runner, not the bound. The tests now assert that
    /// the call ended BY ITS OWN BOUND -- only the timeout branch produces that error text -- and
    /// log the time of each step, so a slow step shows in the log instead of failing the run.
    const SETUP_HANG_BACKSTOP: Duration = Duration::from_secs(30);

    /// #310: the step times of a PASSING run belong in the CI log too, but libtest shows
    /// `eprintln!` output only for a failing test, and CI runs plain `cargo test`. This writes
    /// past that capture, as one write so a parallel test cannot split the line.
    fn log_step_times(line: &str) {
        let _ = std::io::Write::write_all(&mut std::io::stderr(), format!("{line}\n").as_bytes());
    }

    #[tokio::test]
    async fn a_relay_reservation_that_is_never_accepted_times_out_and_leaves_no_task() {
        static GAUGE: LiveGauge = LiveGauge::new();
        // A relay nobody listens on: the reservation can never be accepted.
        let closed = std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap();
        let nobody = libp2p::identity::Keypair::generate_ed25519().public().to_peer_id();
        let relay_circuit: Multiaddr = format!("/ip4/127.0.0.1/tcp/{}", closed.port())
            .parse::<Multiaddr>()
            .unwrap()
            .with(Protocol::P2p(nobody))
            .with(Protocol::P2pCircuit);
        let t = std::time::Instant::now();
        let client = build_dcutr_relay_client_swarm().unwrap();
        let built = t.elapsed();
        let t = std::time::Instant::now();
        let e = tokio::time::timeout(
            SETUP_HANG_BACKSTOP,
            dcutr_reserve_and_accept_on(&GAUGE, client, relay_circuit, Duration::from_millis(500)),
        )
        .await
        .unwrap_or_else(|_| panic!("hang: the reservation wait did not return within 30 s (swarm build {built:?})"))
        .expect_err("no relay, no reservation");
        let took = t.elapsed();
        log_step_times(&format!("#310 relay reservation: swarm build {built:?}, reservation wait {took:?}: {e}"));
        assert!(
            e.to_string().contains("relay reservation not accepted within 500ms"),
            "the wait must end by its own 500 ms bound, got: {e} (after {took:?})"
        );
        assert!(gauge_settles_at(&GAUGE, 0).await, "the driver of a failed reservation is gone");
    }

    #[tokio::test]
    async fn a_relayed_dial_that_never_reaches_its_target_times_out_and_leaves_no_task() {
        static GAUGE: LiveGauge = LiveGauge::new();
        // A real relay, but the target never reserved on it: the circuit can't form.
        let t = std::time::Instant::now();
        let (relay_addr, relay_peer) = loopback_relay().await;
        let relay_up = t.elapsed();
        let nobody = libp2p::identity::Keypair::generate_ed25519().public().to_peer_id();
        let via = relay_addr.with(Protocol::P2p(relay_peer)).with(Protocol::P2pCircuit).with(Protocol::P2p(nobody));
        let t = std::time::Instant::now();
        let client = build_dcutr_relay_client_swarm().unwrap();
        let built = t.elapsed();
        let t = std::time::Instant::now();
        let r = tokio::time::timeout(
            SETUP_HANG_BACKSTOP,
            dcutr_dial_via_relay_on(&GAUGE, client, via, nobody, Duration::from_millis(500), Duration::from_millis(200)),
        )
        .await
        .unwrap_or_else(|_| {
            panic!("hang: the relayed dial did not return within 30 s (relay up {relay_up:?}, swarm build {built:?})")
        });
        let took = t.elapsed();
        let Err(e) = r else { panic!("no target, no stream") };
        log_step_times(&format!("#310 relayed dial: relay up {relay_up:?}, swarm build {built:?}, dial {took:?}: {e}"));
        assert!(
            e.to_string().contains("not open within 500ms"),
            "the dial must end by its own 500 ms bound, got: {e} (after {took:?})"
        );
        assert!(gauge_settles_at(&GAUGE, 0).await, "the driver of a failed dial is gone");
    }

    /// ct-agent#342: a target that can never punch -- a plain Circuit-Relay v2 client with the
    /// channel stream behaviour but NO DCUtR -- reserved on `relay_circuit`. Returns its peer id,
    /// its via-relay address and the queue of inbound channel substreams. Unlike a DCUtR client on
    /// loopback (whether its observed address is reachable depends on listener timing) the punch
    /// toward this one is impossible by construction.
    async fn punch_incapable_target(
        relay_circuit: Multiaddr,
    ) -> (libp2p::PeerId, Multiaddr, tokio::sync::mpsc::Receiver<libp2p::Stream>) {
        let mut client = build_relay_client_swarm().unwrap();
        let peer = *client.local_peer_id();
        let mut incoming = client.behaviour().stream.new_control().accept(CT_CHANNEL_PROTOCOL).unwrap();
        client.listen_on(relay_circuit.clone()).unwrap();
        let (reserved_tx, reserved_rx) = tokio::sync::oneshot::channel();
        let (inbound_tx, inbound_rx) = tokio::sync::mpsc::channel(8);
        tokio::spawn(async move {
            let mut reserved_tx = Some(reserved_tx);
            loop {
                tokio::select! {
                    ev = client.next() => {
                        if let Some(SwarmEvent::Behaviour(RelayClientBehaviourEvent::RelayClient(
                            relay::client::Event::ReservationReqAccepted { .. },
                        ))) = ev {
                            if let Some(tx) = reserved_tx.take() {
                                let _ = tx.send(());
                            }
                        }
                    }
                    Some((_peer, stream)) = incoming.next() => {
                        let _ = inbound_tx.try_send(stream);
                    }
                }
            }
        });
        tokio::time::timeout(Duration::from_secs(10), reserved_rx).await.unwrap().unwrap();
        (peer, relay_circuit.with(Protocol::P2p(peer)), inbound_rx)
    }

    #[tokio::test]
    async fn dcutr_dial_never_cuts_over_to_the_circuit_when_no_punch_is_possible() {
        // ct-agent#342: the relayed connection exists, the punch cannot happen. The dial used to
        // open the channel substream on the circuit right away (and report "direct"); it must now
        // report the upgrade as failed and open NOTHING.
        static GAUGE: LiveGauge = LiveGauge::new();
        let (relay_addr, relay_peer) = loopback_relay().await;
        let relay_circuit = relay_addr.with(Protocol::P2p(relay_peer)).with(Protocol::P2pCircuit);
        let (target, via, mut inbound) = punch_incapable_target(relay_circuit).await;

        let client = build_loopback_punchable_client().await.unwrap();
        let t = std::time::Instant::now();
        let r = dcutr_dial_via_relay_on(&GAUGE, client, via, target, Duration::from_secs(20), Duration::from_millis(1500)).await;
        let Err(e) = r else { panic!("no punch is possible, so there must be no stream") };
        assert!(
            e.to_string().contains("no direct connection to") && e.to_string().contains("within 1.5s"),
            "the dial must end by the punch bound, got: {e} (after {:?})",
            t.elapsed()
        );
        // The target never saw a channel substream: nothing rode the circuit.
        assert!(
            tokio::time::timeout(Duration::from_millis(500), inbound.recv()).await.is_err(),
            "a channel substream reached the target over the circuit"
        );
        assert!(gauge_settles_at(&GAUGE, 0).await, "the driver of the failed upgrade is gone");
    }

    #[tokio::test]
    async fn upgradable_dcutr_session_stays_on_the_relay_leg_when_the_upgrade_fails() {
        // ct-agent#342: the full NAT-to-NAT composition with a punch that does not succeed in
        // time (bound = 0: the direct connection can never be there yet). The responder's dial
        // reports failure -> no upgrade -> the session goes on over the (in-memory) relay leg,
        // byte-exact, both BEFORE and AFTER the failed upgrade attempt has finished.
        use crate::channel_run::ChannelRole;
        use ct_common::noise::generate_static_keypair;
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

        tokio::time::timeout(Duration::from_secs(30), async move {
            let (relay_addr, relay_peer) = loopback_relay().await;
            let circuit: Multiaddr = relay_addr.with(Protocol::P2p(relay_peer)).with(Protocol::P2pCircuit);
            let a = generate_static_keypair();
            let b = generate_static_keypair();
            let (a_priv, a_pub, b_priv, b_pub) = (a.private, a.public, b.private, b.public);
            let (a2b_w, a2b_r) = tokio::io::duplex(1 << 16);
            let (b2a_w, b2a_r) = tokio::io::duplex(1 << 16);
            let (ini_app, ini_test) = tokio::io::duplex(1 << 16);
            let (_ini_r, mut ini_feed) = tokio::io::split(ini_test);
            let (resp_app, resp_test) = tokio::io::duplex(1 << 16);
            let (mut resp_out, _resp_w) = tokio::io::split(resp_test);

            let circ_i = circuit.clone();
            let client_i = build_loopback_punchable_client().await.unwrap();
            let init = tokio::spawn(async move {
                run_channel_session_upgradable_dcutr_on(
                    a2b_w, b2a_r, ini_app, ChannelRole::Initiate, &a_priv, &b_pub, client_i, circ_i, Duration::ZERO,
                )
                .await
            });
            let client_r = build_loopback_punchable_client().await.unwrap();
            let resp = tokio::spawn(async move {
                run_channel_session_upgradable_dcutr_on(
                    b2a_w, a2b_r, resp_app, ChannelRole::Accept, &b_priv, &a_pub, client_r, circuit, Duration::ZERO,
                )
                .await
            });

            let first: Vec<u8> = (0..3000u32).map(|i| (i % 251) as u8).collect();
            ini_feed.write_all(&first).await.unwrap();
            ini_feed.flush().await.unwrap();
            let mut got = vec![0u8; first.len()];
            resp_out.read_exact(&mut got).await.expect("first payload arrives");
            assert_eq!(got, first);

            // Let the failed upgrade attempt run its course, then keep using the session.
            tokio::time::sleep(Duration::from_secs(3)).await;
            assert!(!init.is_finished() && !resp.is_finished(), "the session must survive the failed upgrade");
            let second: Vec<u8> = (0..5000u32).map(|i| (i % 241) as u8).collect();
            ini_feed.write_all(&second).await.unwrap();
            ini_feed.flush().await.unwrap();
            let mut got = vec![0u8; second.len()];
            resp_out.read_exact(&mut got).await.expect("second payload arrives on the relay leg");
            assert_eq!(got, second, "the session keeps working on the relay leg after a failed upgrade (#342)");

            init.abort();
            resp.abort();
        })
        .await
        .expect("the session on the relay leg delivers within 30s");
    }

    /// ct-agent#352: run both sides of an upgradable DCUtR session where the INITIATOR's relay
    /// reservation cannot succeed (`initiator_circuit`), and check the base relay session carries
    /// data both ways, promptly, without either side ending early.
    async fn session_survives_a_failing_reservation(initiator_circuit: Multiaddr) {
        use crate::channel_run::ChannelRole;
        use ct_common::noise::generate_static_keypair;
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

        let (relay_addr, relay_peer) = loopback_relay().await;
        let circuit: Multiaddr = relay_addr.with(Protocol::P2p(relay_peer)).with(Protocol::P2pCircuit);
        let a = generate_static_keypair();
        let b = generate_static_keypair();
        let (a_priv, a_pub, b_priv, b_pub) = (a.private, a.public, b.private, b.public);
        let (a2b_w, a2b_r) = tokio::io::duplex(1 << 16);
        let (b2a_w, b2a_r) = tokio::io::duplex(1 << 16);
        let (ini_app, ini_test) = tokio::io::duplex(1 << 16);
        let (mut ini_out, mut ini_feed) = tokio::io::split(ini_test);
        let (resp_app, resp_test) = tokio::io::duplex(1 << 16);
        let (mut resp_out, mut resp_feed) = tokio::io::split(resp_test);

        let client_i = build_loopback_punchable_client().await.unwrap();
        let init = tokio::spawn(async move {
            run_channel_session_upgradable_dcutr_on(
                a2b_w, b2a_r, ini_app, ChannelRole::Initiate, &a_priv, &b_pub, client_i, initiator_circuit, Duration::ZERO,
            )
            .await
        });
        let client_r = build_loopback_punchable_client().await.unwrap();
        let resp = tokio::spawn(async move {
            run_channel_session_upgradable_dcutr_on(
                b2a_w, a2b_r, resp_app, ChannelRole::Accept, &b_priv, &a_pub, client_r, circuit, Duration::ZERO,
            )
            .await
        });

        // Far below DCUTR_SETUP_TIMEOUT (30 s): the session must not wait for the reservation.
        tokio::time::timeout(Duration::from_secs(8), async {
            let up: Vec<u8> = (0..3000u32).map(|i| (i % 251) as u8).collect();
            ini_feed.write_all(&up).await.unwrap();
            ini_feed.flush().await.unwrap();
            let mut got = vec![0u8; up.len()];
            resp_out.read_exact(&mut got).await.expect("initiator -> responder payload arrives");
            assert_eq!(got, up);
            let down: Vec<u8> = (0..4000u32).map(|i| (i % 241) as u8).collect();
            resp_feed.write_all(&down).await.unwrap();
            resp_feed.flush().await.unwrap();
            let mut got = vec![0u8; down.len()];
            ini_out.read_exact(&mut got).await.expect("responder -> initiator payload arrives");
            assert_eq!(got, down);
        })
        .await
        .expect("a failed or stalled relay reservation must not hold up the base relay session (#352)");
        assert!(!init.is_finished() && !resp.is_finished(), "the session must go on over the relay leg");
        init.abort();
        resp.abort();
    }

    #[tokio::test]
    async fn upgradable_dcutr_initiator_session_runs_when_the_reservation_is_refused_at_once_352() {
        // The reservation fails immediately (the circuit address cannot even be listened on):
        // that used to end the initiator's whole session with the error.
        session_survives_a_failing_reservation(Multiaddr::empty()).await;
    }

    #[tokio::test]
    async fn upgradable_dcutr_initiator_session_runs_while_the_reservation_hangs_352() {
        // The relay-node is unreachable (nothing listens there), so the reservation is never
        // accepted and the setup wait would run its full 30 s: that used to delay the relay
        // session's start by the same amount.
        let (_relay_addr, relay_peer) = loopback_relay().await;
        let dead: Multiaddr = Multiaddr::empty()
            .with(Protocol::Ip4(std::net::Ipv4Addr::LOCALHOST))
            .with(Protocol::Tcp(1))
            .with(Protocol::P2p(relay_peer))
            .with(Protocol::P2pCircuit);
        session_survives_a_failing_reservation(dead).await;
    }

    /// ct-agent#342: push `n` bytes each way through the two stream ends and read `n` back each way;
    /// returns how many bytes (n or 0) each side received completely within 10 s.
    async fn pump_both_ways(mut a: P2pDuplex, mut b: P2pDuplex, n: usize) -> (usize, usize) {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let data: Vec<u8> = (0..n).map(|i| (i % 251) as u8).collect();
        let (d1, d2) = (data.clone(), data);
        let wa = tokio::spawn(async move {
            let (mut r, mut w) = tokio::io::split(&mut a);
            let write = async { let _ = w.write_all(&d1).await; let _ = w.flush().await; };
            let mut buf = vec![0u8; n];
            let read = tokio::time::timeout(Duration::from_secs(10), r.read_exact(&mut buf));
            let (_, got) = tokio::join!(write, read);
            matches!(got, Ok(Ok(_))) && buf == d1
        });
        let wb = tokio::spawn(async move {
            let (mut r, mut w) = tokio::io::split(&mut b);
            let write = async { let _ = w.write_all(&d2).await; let _ = w.flush().await; };
            let mut buf = vec![0u8; n];
            let read = tokio::time::timeout(Duration::from_secs(10), r.read_exact(&mut buf));
            let (_, got) = tokio::join!(write, read);
            matches!(got, Ok(Ok(_))) && buf == d2
        });
        let (a_ok, b_ok) = (wa.await.unwrap(), wb.await.unwrap());
        (if a_ok { n } else { 0 }, if b_ok { n } else { 0 })
    }

    #[tokio::test]
    async fn a_direct_connection_cuts_over_and_outlives_the_relay_circuit_limit() {
        // ct-agent#342: a relay whose per-circuit limit is 4 KiB. 256 KiB each way over the
        // cut-over stream arrive complete: it rides the DIRECT connection, not the circuit.
        const LIMIT: u64 = 4096;
        const N: usize = 256 * 1024;
        static GAUGE: LiveGauge = LiveGauge::new();
        let small = relay::Config { max_circuit_bytes: LIMIT, ..relay::Config::default() };
        let (relay_addr, relay_peer) = loopback_relay_with(small).await;
        let relay_circuit = relay_addr.with(Protocol::P2p(relay_peer)).with(Protocol::P2pCircuit);

        let client_a = build_loopback_punchable_client().await.unwrap();
        let a_peer = *client_a.local_peer_id();
        let a_via_relay = relay_circuit.clone().with(Protocol::P2p(a_peer));
        let (a_driver, mut inbound_rx) =
            dcutr_reserve_and_accept_on(&GAUGE, client_a, relay_circuit, Duration::from_secs(10)).await.unwrap();
        let client_b = build_loopback_punchable_client().await.unwrap();
        let (b_driver, dialer) =
            dcutr_dial_via_relay_on(&GAUGE, client_b, a_via_relay, a_peer, Duration::from_secs(20), Duration::from_secs(10))
                .await
                .expect("the loopback punch succeeds, so the upgrade reports a stream");
        let listener = tokio::time::timeout(Duration::from_secs(10), inbound_rx.recv()).await.unwrap().unwrap();

        let (a_got, b_got) = pump_both_ways(dialer, listener, N).await;
        assert_eq!((a_got, b_got), (N, N), "all {N} bytes each way arrive over the direct connection (> {LIMIT} B limit)");
        drop((a_driver, b_driver));
    }

    #[tokio::test]
    async fn the_same_relay_limit_does_break_a_stream_on_the_circuit() {
        // The control of the test above: on this libp2p version the small per-circuit limit
        // really does end a stream that rides the circuit, so "all bytes arrived" above is
        // evidence of the direct connection and not of a lenient relay.
        const LIMIT: u64 = 4096;
        const N: usize = 256 * 1024;
        let small = relay::Config { max_circuit_bytes: LIMIT, ..relay::Config::default() };
        let (dialer, listener) = connected_relayed_stream_pair_via(build_relay_swarm_with(small).unwrap()).await.unwrap();
        let (a_got, b_got) = pump_both_ways(dialer, listener, N).await;
        assert!(a_got < N || b_got < N, "a {LIMIT} B circuit limit must cut a {N} B transfer (got {a_got}/{b_got})");
    }

    #[tokio::test]
    async fn dcutr_client_offers_both_a_tcp_and_a_quic_direct_punch_candidate() {
        // #136 Fix B (frozen): the punch client must bring up a direct **TCP** listener in
        // addition to QUIC, so DCUtR can attempt "TCP Simultaneous Connect" — the only punch
        // transport that survives the real host's UDP/QUIC DPI block (source-2 confirmed 0/4 UDP
        // ports punchable externally, TCP the sole survivor). A QUIC-only client can never punch
        // there; this asserts both direct candidates come up so the TCP path exists.
        let mut swarm = build_dcutr_relay_client_swarm().expect("dcutr client swarm builds");
        swarm
            .listen_on("/ip4/127.0.0.1/tcp/0".parse().unwrap())
            .expect("TCP listen accepted (the client carries a TCP transport)");
        swarm
            .listen_on("/ip4/127.0.0.1/udp/0/quic-v1".parse().unwrap())
            .expect("QUIC listen accepted");

        let mut saw_tcp = false;
        let mut saw_quic = false;
        let both = tokio::time::timeout(Duration::from_secs(5), async {
            while !(saw_tcp && saw_quic) {
                if let SwarmEvent::NewListenAddr { address, .. } = swarm.select_next_some().await {
                    let s = address.to_string();
                    if s.contains("quic-v1") {
                        saw_quic = true;
                    } else if s.contains("/tcp/") {
                        saw_tcp = true;
                    }
                }
            }
        })
        .await;

        assert!(both.is_ok(), "both direct listeners should bind within 5s");
        assert!(saw_tcp, "client offers a direct TCP punch candidate (TCP Simultaneous Connect)");
        assert!(saw_quic, "client still offers a QUIC punch candidate");
    }

    #[tokio::test]
    async fn add_direct_punch_listeners_gives_the_live_join_a_tcp_and_quic_candidate() {
        // #136 (frozen): the PRODUCTION NAT-to-NAT join primitives (dcutr_reserve_and_accept /
        // dcutr_dial_via_relay, driven by run_channel_session_upgradable_dcutr) call
        // add_direct_punch_listeners, so a real `ct-agent channel` — not just the natlab proof
        // roles — brings up a direct TCP (DPI-surviving) + QUIC listener. Without a direct listener
        // a relay-only agent has no punchable candidate and would relay forever.
        let mut swarm = build_dcutr_relay_client_swarm().expect("dcutr client swarm builds");
        add_direct_punch_listeners(&mut swarm).expect("direct punch listeners bind");
        let mut saw_tcp = false;
        let mut saw_quic = false;
        let both = tokio::time::timeout(Duration::from_secs(5), async {
            while !(saw_tcp && saw_quic) {
                if let SwarmEvent::NewListenAddr { address, .. } = swarm.select_next_some().await {
                    let s = address.to_string();
                    if s.contains("quic-v1") {
                        saw_quic = true;
                    } else if s.contains("/tcp/") {
                        saw_tcp = true;
                    }
                }
            }
        })
        .await;
        assert!(both.is_ok(), "both direct listeners should bind within 5s");
        assert!(saw_tcp, "the live join offers a direct TCP punch candidate (DPI-surviving)");
        assert!(saw_quic, "the live join offers a direct QUIC punch candidate");
    }

    #[tokio::test]
    async fn channel_noise_session_runs_over_a_libp2p_memory_stream() {
        // #121 B2-libp2p-seam (frozen): our channel `Noise_IK` session runs *inside* a
        // libp2p stream. Two in-process libp2p peers connect over `MemoryTransport`,
        // open a raw substream, and each side runs the EXISTING transport-agnostic
        // `run_channel_session_on_stream` over its half.
        //
        // Invariant #1 (authz = the grant, NOT the libp2p PeerId): admission here is
        // purely key-based — each side is keyed *only* by the members' channel-attested
        // Noise static keys (`a_priv`/`b_pub`, `b_priv`/`a_pub`). The libp2p PeerId is
        // never consulted for authorization; it is untrusted plumbing that only routed
        // the bytes. Invariant #2: the Noise tunnel is formed over the libp2p stream —
        // a real payload round-trips in BOTH directions, proving our end-to-end
        // encryption sits on top of libp2p, not libp2p's own transport security.

        // Channel-attested member Noise keys — the ONLY admission input.
        let a = generate_static_keypair();
        let b = generate_static_keypair();
        let (a_priv, a_pub) = (a.private, a.public);
        let (b_priv, b_pub) = (b.private, b.public);

        // The libp2p in-memory stream: untrusted plumbing carrying our ciphertext.
        let (dialer_stream, listener_stream) = connected_memory_stream_pair()
            .await
            .expect("two in-process libp2p peers connect over MemoryTransport");

        // Each member's local plaintext side (the CLI's stdio stand-in).
        let (mut a_app, a_local) = tokio::io::duplex(16 * 1024);
        let (mut b_app, b_local) = tokio::io::duplex(16 * 1024);

        let a_task = tokio::spawn(async move {
            let (ar, aw) = split(dialer_stream);
            // Initiator: keyed only by its own Noise key + the peer's pinned Noise key.
            run_channel_session_on_stream(aw, ar, ChannelRole::Initiate, &a_priv, &b_pub, a_local).await
        });
        let b_task = tokio::spawn(async move {
            let (br, bw) = split(listener_stream);
            // Responder: keyed only by its own Noise key. No PeerId is consulted.
            run_channel_session_on_stream(bw, br, ChannelRole::Accept, &b_priv, &a_pub, b_local).await
        });

        // A -> B over the Noise tunnel formed inside the libp2p stream.
        a_app.write_all(b"ping-A-to-B").await.expect("a writes");
        let mut got = [0u8; 11];
        b_app.read_exact(&mut got).await.expect("b reads A's bytes");
        assert_eq!(&got, b"ping-A-to-B", "A's plaintext arrives decrypted at B over the libp2p stream");

        // B -> A: prove the tunnel round-trips both directions.
        b_app.write_all(b"pong-B-to-A").await.expect("b writes");
        let mut got2 = [0u8; 11];
        a_app.read_exact(&mut got2).await.expect("a reads B's bytes");
        assert_eq!(&got2, b"pong-B-to-A", "B's plaintext arrives decrypted at A");

        // Flush + close cleanly before drop so the last frame isn't dropped, then let
        // both session tasks unwind.
        a_app.shutdown().await.ok();
        b_app.shutdown().await.ok();
        drop(a_app);
        drop(b_app);
        let _ = a_task.await;
        let _ = b_task.await;
    }

    #[tokio::test]
    async fn channel_noise_session_runs_over_a_libp2p_tcp_stream() {
        // #121 B2-libp2p-tcp (frozen): the SAME proof as the memory seam, but over a
        // **real loopback TCP transport with dial-by-multiaddr**. Peer B dials peer A's
        // OS-assigned listen `Multiaddr`, opens a raw substream, and each side runs the
        // EXISTING transport-agnostic `run_channel_session_on_stream` over its half. This
        // real-socket path is the prerequisite for the later DCUtR hole-punch / Circuit-
        // Relay slices, which need real network addresses.
        //
        // Invariant #1 (authz = the grant, NOT the libp2p PeerId): admission here is
        // purely key-based — each side is keyed *only* by the members' channel-attested
        // Noise static keys (`a_priv`/`b_pub`, `b_priv`/`a_pub`). The libp2p PeerId only
        // named the TCP dial target; it is never consulted for authorization. Invariant
        // #2: the Noise tunnel is formed over the real TCP stream — a real payload round-
        // trips in BOTH directions, proving our end-to-end encryption sits on top of the
        // TCP transport, not on libp2p's own connection security.

        // Channel-attested member Noise keys — the ONLY admission input.
        let a = generate_static_keypair();
        let b = generate_static_keypair();
        let (a_priv, a_pub) = (a.private, a.public);
        let (b_priv, b_pub) = (b.private, b.public);

        // The libp2p real-TCP stream: untrusted plumbing carrying our ciphertext.
        let (dialer_stream, listener_stream) = connected_tcp_stream_pair()
            .await
            .expect("two libp2p peers connect over real loopback TCP (B dials A's multiaddr)");

        // Each member's local plaintext side (the CLI's stdio stand-in).
        let (mut a_app, a_local) = tokio::io::duplex(16 * 1024);
        let (mut b_app, b_local) = tokio::io::duplex(16 * 1024);

        let a_task = tokio::spawn(async move {
            let (ar, aw) = split(dialer_stream);
            // Initiator: keyed only by its own Noise key + the peer's pinned Noise key.
            run_channel_session_on_stream(aw, ar, ChannelRole::Initiate, &a_priv, &b_pub, a_local).await
        });
        let b_task = tokio::spawn(async move {
            let (br, bw) = split(listener_stream);
            // Responder: keyed only by its own Noise key. No PeerId is consulted.
            run_channel_session_on_stream(bw, br, ChannelRole::Accept, &b_priv, &a_pub, b_local).await
        });

        // A -> B over the Noise tunnel formed inside the real TCP stream.
        a_app.write_all(b"ping-A-to-B").await.expect("a writes");
        let mut got = [0u8; 11];
        b_app.read_exact(&mut got).await.expect("b reads A's bytes");
        assert_eq!(&got, b"ping-A-to-B", "A's plaintext arrives decrypted at B over the TCP stream");

        // B -> A: prove the tunnel round-trips both directions over real sockets.
        b_app.write_all(b"pong-B-to-A").await.expect("b writes");
        let mut got2 = [0u8; 11];
        a_app.read_exact(&mut got2).await.expect("a reads B's bytes");
        assert_eq!(&got2, b"pong-B-to-A", "B's plaintext arrives decrypted at A");

        // Flush + close cleanly before drop so the last frame isn't dropped on a real
        // socket, then let both session tasks unwind.
        a_app.shutdown().await.ok();
        b_app.shutdown().await.ok();
        drop(a_app);
        drop(b_app);
        let _ = a_task.await;
        let _ = b_task.await;
    }

    #[tokio::test]
    async fn channel_noise_session_runs_over_a_libp2p_circuit_relay() {
        // #121 C-circuit-relay-transport (frozen): the SAME proof as the direct seams, but
        // the two peers reach each other **through a third libp2p Circuit-Relay v2 relay
        // node** instead of dialing one another directly. Relay + A + B run in-process on
        // TCP loopback; A reserves a slot on the relay and B dials A *via the relay*
        // (`…/p2p-circuit/p2p/<A>`), opens a raw substream, and each side runs the EXISTING
        // transport-agnostic `run_channel_session_on_stream` over its half. A working relayed
        // circuit is the prerequisite for the DCUtR hole-punch slice (B2-dcutr), which
        // upgrades a relayed connection to a direct one.
        //
        // Invariant #1 (authz = the grant, NOT the libp2p PeerId): admission here is purely
        // key-based — each side is keyed *only* by the members' channel-attested Noise static
        // keys (`a_priv`/`b_pub`, `b_priv`/`a_pub`). The relay's PeerId and the clients'
        // PeerIds only named/routed the circuit hop; none is ever consulted for authorization.
        // (The relay itself is deliberately UNGUARDED here — it relays any circuit — which is
        // safe only because it is test-only and in-process; the invariant-#3 membership gate
        // is the next slice, `C-membership-gate`.) Invariant #2: the Noise tunnel is formed
        // over the relayed stream — a real payload round-trips in BOTH directions, proving our
        // end-to-end encryption sits on top of the relay, which sees only ciphertext.

        // Channel-attested member Noise keys — the ONLY admission input.
        let a = generate_static_keypair();
        let b = generate_static_keypair();
        let (a_priv, a_pub) = (a.private, a.public);
        let (b_priv, b_pub) = (b.private, b.public);

        // The multi-step relayed setup (reservation → relayed dial → substream) is fully
        // event-driven, but a regression that stalled any of those steps would otherwise hang
        // forever (`cargo test` has no per-test timeout). Bound the whole path so a deadlock
        // FAILS FAST instead of wedging the gate. 15s is ~100x the in-process happy path.
        tokio::time::timeout(Duration::from_secs(15), async move {
            // The libp2p relayed stream: untrusted plumbing (relay + two clients) carrying our
            // ciphertext. B reached A through the relay.
            let (dialer_stream, listener_stream) = connected_relayed_stream_pair()
                .await
                .expect("two libp2p peers connect THROUGH a Circuit-Relay v2 relay (B dials A via the relay)");

            // Each member's local plaintext side (the CLI's stdio stand-in).
            let (mut a_app, a_local) = tokio::io::duplex(16 * 1024);
            let (mut b_app, b_local) = tokio::io::duplex(16 * 1024);

            let a_task = tokio::spawn(async move {
                let (ar, aw) = split(listener_stream);
                // Responder: keyed only by its own Noise key. No PeerId is consulted.
                run_channel_session_on_stream(aw, ar, ChannelRole::Accept, &a_priv, &b_pub, a_local).await
            });
            let b_task = tokio::spawn(async move {
                let (br, bw) = split(dialer_stream);
                // Initiator: keyed only by its own Noise key + the peer's pinned Noise key.
                run_channel_session_on_stream(bw, br, ChannelRole::Initiate, &b_priv, &a_pub, b_local).await
            });

            // B -> A over the Noise tunnel formed inside the relayed stream.
            b_app.write_all(b"ping-B-to-A").await.expect("b writes");
            let mut got = [0u8; 11];
            a_app.read_exact(&mut got).await.expect("a reads B's bytes");
            assert_eq!(&got, b"ping-B-to-A", "B's plaintext arrives decrypted at A through the relay");

            // A -> B: prove the tunnel round-trips both directions through the relay.
            a_app.write_all(b"pong-A-to-B").await.expect("a writes");
            let mut got2 = [0u8; 11];
            b_app.read_exact(&mut got2).await.expect("b reads A's bytes");
            assert_eq!(&got2, b"pong-A-to-B", "A's plaintext arrives decrypted at B");

            // Flush + close cleanly before drop so the last frame isn't dropped on the relayed
            // path, then let both session tasks unwind.
            a_app.shutdown().await.ok();
            b_app.shutdown().await.ok();
            drop(a_app);
            drop(b_app);
            let _ = a_task.await;
            let _ = b_task.await;
        })
        .await
        .expect("the relayed Noise round-trip completes within 15s (a hang here is a deadlock)");
    }

    #[tokio::test]
    async fn channel_noise_session_runs_with_dcutr_enabled_over_the_relay() {
        // #121 B2-dcutr (frozen): the SAME relayed proof as
        // `channel_noise_session_runs_over_a_libp2p_circuit_relay`, but both clients now carry
        // libp2p's **DCUtR** (Direct Connection Upgrade through Relay — the hole-punch) in
        // their behaviour. Relay + A + B run in-process on TCP loopback; A reserves a slot on
        // the relay, B dials A *via the relay*, opens a raw substream, and each side runs the
        // EXISTING transport-agnostic `run_channel_session_on_stream` over its half. With DCUtR
        // wired, once the relayed connection forms the peers may attempt a **direct** upgrade;
        // on loopback both are already directly reachable, so that upgrade completes trivially
        // or is a no-op. The POINT of this test is that **enabling DCUtR does not break the
        // relayed session** — the machinery is wired end to end.
        //
        // We do NOT assert a DCUtR upgrade event: on loopback (no NAT, no identify-observed
        // addresses) whether/when DCUtR fires is timing-dependent, so asserting it would be
        // flaky. The real *cross-NAT* hole-punch — DCUtR's actual value — needs real NAT'd
        // hosts and is verified by a LIVE test, not this cargo gate.
        //
        // Invariant #1 (authz = the grant, NOT any libp2p PeerId): admission is purely
        // key-based — each side is keyed *only* by the members' channel-attested Noise static
        // keys (`a_priv`/`b_pub`, `b_priv`/`a_pub`). The relay's, the clients', and DCUtR's
        // PeerIds only named/routed/upgraded the hop; none is ever consulted for authorization.
        // Invariant #2: the Noise tunnel is formed over the relayed stream — a real payload
        // round-trips in BOTH directions, proving our end-to-end encryption sits on top of the
        // relay + DCUtR plumbing, which sees only ciphertext.

        // Channel-attested member Noise keys — the ONLY admission input.
        let a = generate_static_keypair();
        let b = generate_static_keypair();
        let (a_priv, a_pub) = (a.private, a.public);
        let (b_priv, b_pub) = (b.private, b.public);

        // The multi-step relayed setup (reservation → relayed dial → substream) plus DCUtR's
        // upgrade coordination is fully event-driven, but a regression that stalled any step —
        // including a DCUtR stall — would otherwise hang forever (`cargo test` has no per-test
        // timeout). Bound the whole path so a deadlock FAILS FAST instead of wedging the gate.
        // 15s is ~100x the in-process happy path.
        tokio::time::timeout(Duration::from_secs(15), async move {
            // The libp2p relayed stream with DCUtR-enabled clients: untrusted plumbing carrying
            // our ciphertext. B reached A through the relay.
            let (dialer_stream, listener_stream) = connected_dcutr_stream_pair()
                .await
                .expect("two DCUtR-enabled libp2p peers connect THROUGH a Circuit-Relay v2 relay");

            // Each member's local plaintext side (the CLI's stdio stand-in).
            let (mut a_app, a_local) = tokio::io::duplex(16 * 1024);
            let (mut b_app, b_local) = tokio::io::duplex(16 * 1024);

            let a_task = tokio::spawn(async move {
                let (ar, aw) = split(listener_stream);
                // Responder: keyed only by its own Noise key. No PeerId is consulted.
                run_channel_session_on_stream(aw, ar, ChannelRole::Accept, &a_priv, &b_pub, a_local).await
            });
            let b_task = tokio::spawn(async move {
                let (br, bw) = split(dialer_stream);
                // Initiator: keyed only by its own Noise key + the peer's pinned Noise key.
                run_channel_session_on_stream(bw, br, ChannelRole::Initiate, &b_priv, &a_pub, b_local).await
            });

            // B -> A over the Noise tunnel formed inside the relayed stream (DCUtR enabled).
            b_app.write_all(b"ping-B-to-A").await.expect("b writes");
            let mut got = [0u8; 11];
            a_app.read_exact(&mut got).await.expect("a reads B's bytes");
            assert_eq!(&got, b"ping-B-to-A", "B's plaintext arrives decrypted at A with DCUtR wired");

            // A -> B: prove the tunnel round-trips both directions with DCUtR enabled.
            a_app.write_all(b"pong-A-to-B").await.expect("a writes");
            let mut got2 = [0u8; 11];
            b_app.read_exact(&mut got2).await.expect("b reads A's bytes");
            assert_eq!(&got2, b"pong-A-to-B", "A's plaintext arrives decrypted at B");

            // Flush + close cleanly before drop so the last frame isn't dropped, then let both
            // session tasks unwind.
            a_app.shutdown().await.ok();
            b_app.shutdown().await.ok();
            drop(a_app);
            drop(b_app);
            let _ = a_task.await;
            let _ = b_task.await;
        })
        .await
        .expect("the DCUtR-enabled relayed Noise round-trip completes within 15s (a hang here is a deadlock)");
    }

    #[tokio::test]
    async fn a_stalled_inbound_stream_does_not_block_the_next_candidate() {
        // ct-agent#370: candidate 1 never finishes its handshake (attacker), 2 is the real peer.
        let (tx, rx) = tokio::sync::mpsc::channel(4);
        tx.send(1u8).await.unwrap();
        tx.send(2u8).await.unwrap();
        let got = accept_first_authenticated(rx, Duration::from_secs(5), Duration::from_millis(100), |s| async move {
            if s == 1 {
                std::future::pending::<Result<u8, ()>>().await
            } else {
                Ok(s)
            }
        })
        .await;
        assert_eq!(got, Some(2));
    }

    #[tokio::test]
    async fn a_failing_inbound_stream_is_skipped_and_an_empty_queue_times_out() {
        let (tx, rx) = tokio::sync::mpsc::channel(4);
        tx.send(1u8).await.unwrap();
        let got = accept_first_authenticated(rx, Duration::from_millis(200), Duration::from_millis(100), |s| async move {
            Err::<u8, _>(s)
        })
        .await;
        assert_eq!(got, None);
    }

    #[tokio::test]
    async fn direct_establishment_adapter_completes_over_a_dcutr_stream() {
        // #136 N136.2 (frozen): the #104 upgrade's *direct-establishment adapter*
        // (`establish_direct_over_duplex` → `establish_direct_session`) completes over a real
        // DCUtR-hole-punched stream and yields the pump-ready `(TransportState, read, write)` — the
        // EXACT op the NAT-to-NAT wire-in (N136.3) injects in place of the plain-QUIC
        // `dial_peer_direct`. Distinct from the full-session test above: this exercises the handshake
        // adapter that feeds the multiplexed pump's late-bind one-shot. Loopback (punch trivial);
        // the live cross-NAT punch is NOT proven — see the note on `run_upgradable_dcutr_session`
        // and ct-agent#6. Bounded so a stall fails fast instead of wedging the gate.
        use ct_common::a2a::{a2a_recv, a2a_send, establish_direct_over_duplex};
        use ct_common::noise::generate_static_keypair;
        tokio::time::timeout(Duration::from_secs(15), async move {
            let (dialer_stream, listener_stream) = connected_dcutr_stream_pair()
                .await
                .expect("two DCUtR-enabled peers connect through the relay");
            let a = generate_static_keypair();
            let b = generate_static_keypair();
            // #416: BOTH roles pin their peer now -- the responder's `peer_noise_public`
            // used to be discarded, so this test handed it a `[0u8; 32]` placeholder. It is
            // enforced today (a2a_respond_verified), and the placeholder is exactly the
            // "genuine handshake from an unexpected peer" the pin exists to reject. The
            // production callers (p2p.rs's DCUtR closures, channel_run's upgrade closures)
            // always passed the real peer key, so only this test's placeholder was stale.
            let (a_priv, a_pub, b_priv, b_pub) = (a.private, a.public, b.private, b.public);

            // The dialer opened the substream (writes first), so it is the direct-Noise INITIATOR.
            let dialer_task = tokio::spawn(async move {
                establish_direct_over_duplex(dialer_stream, true, &a_priv, &b_pub).await
            });
            let (mut lts, mut lr, mut lw) =
                establish_direct_over_duplex(listener_stream, false, &b_priv, &a_pub)
                    .await
                    .expect("listener establishes the direct session over DCUtR");
            let (mut dts, mut dr, mut dw) = dialer_task
                .await
                .expect("join")
                .expect("dialer establishes the direct session over DCUtR");

            // The returned transports + halves form a working encrypted tunnel in both directions.
            a2a_send(&mut dw, &mut dts, b"ping-dcutr").await.expect("dialer sends");
            assert_eq!(a2a_recv(&mut lr, &mut lts).await.expect("listener recv"), b"ping-dcutr");
            a2a_send(&mut lw, &mut lts, b"pong-dcutr").await.expect("listener sends");
            assert_eq!(a2a_recv(&mut dr, &mut dts).await.expect("dialer recv"), b"pong-dcutr");
        })
        .await
        .expect("the DCUtR direct-establishment adapter round-trips within 15s (a hang here is a deadlock)");
    }

    #[tokio::test]
    async fn kademlia_resolves_a_holder_signed_coordinate_record() {
        // #121 D-kademlia (frozen): DISCOVERY, not connectivity. Node A publishes a holder-signed
        // `ChannelId → coordinates` record on an in-process libp2p Kademlia DHT; node B, bootstrapped
        // to A, resolves the ChannelId, GETS the record, and VERIFIES the holder signature before
        // trusting the coordinates. Then the SECURITY property (invariant #4): a poisoned record —
        // tampered coordinates or a substituted holder — is REJECTED by the verify gate, so a DHT
        // node cannot forge a peer's location.
        //
        // Invariant #1 (authz/trust is NOT the libp2p PeerId): the DHT and its PeerIds are untrusted
        // plumbing that only route the put/get queries. Invariant #4 (records are holder-signed):
        // trust flows solely from the channel member's ed25519 holder signature over
        // `domain || channel_id || holder || coordinates` — never from the DHT itself.

        // A deterministic holder key (no rng in tests) — the channel member's ed25519 holder
        // identity, exactly the key that authorizes its membership elsewhere in ct_common.
        let holder_key = SigningKey::from_bytes(&[9u8; 32]);
        let channel = ChannelId([0x11u8; 32]);
        let coordinates = b"/ip4/198.51.100.7/tcp/4242".to_vec();

        // The authentic, holder-signed record A will publish.
        let record = SignedCoordinateRecord::sign(&channel, &coordinates, &holder_key);

        // The multi-step DHT setup (listen → put → bootstrap → get) is fully event-driven, but a
        // regression that stalled any step — classically polling only the querying swarm so A never
        // answers — would otherwise hang forever (`cargo test` has no per-test timeout). Bound the
        // whole path so a deadlock FAILS FAST instead of wedging the gate. 15s is ~orders of
        // magnitude over the in-process happy path.
        tokio::time::timeout(Duration::from_secs(15), async {
            // Node A publishes; node B (bootstrapped to A) resolves the ChannelId and gets the raw
            // record bytes back out of the DHT — untrusted plumbing output until verified.
            let fetched = kademlia_publish_and_resolve(&channel, record.encode())
                .await
                .expect("node B resolves the ChannelId and gets A's published record from the DHT");

            let decoded = SignedCoordinateRecord::decode(&fetched)
                .expect("the retrieved DHT record decodes to a coordinate record");

            // The coordinates round-tripped through the DHT unchanged...
            assert_eq!(
                decoded.coordinates, coordinates,
                "the resolved coordinates match what A published"
            );
            // ...AND — the whole point (invariant #4) — the holder signature verifies, so B may trust
            // them: `verified_coordinates` returns exactly the published bytes.
            assert_eq!(
                decoded.verified_coordinates(&channel),
                Some(coordinates.as_slice()),
                "the resolved record's holder signature verifies, so its coordinates are trusted (#4)"
            );
        })
        .await
        .expect("the Kademlia publish→resolve completes within 15s (a hang here is a deadlock)");

        // --- Security property (invariant #4): a poisoned record is REJECTED by the verify gate. ---

        // (a) TAMPERED COORDINATES: keep A's valid signature but flip the coordinates the reader
        // sees. The signature no longer matches the `(channel, holder, coordinates)` preimage, so
        // `verified_coordinates` returns None — the forged location cannot be trusted.
        let mut poisoned = record.clone();
        poisoned.coordinates = b"/ip4/203.0.113.66/tcp/9999".to_vec(); // attacker's endpoint
        assert!(
            !poisoned.verify(&channel),
            "a record with tampered coordinates must fail holder-signature verification (#4)"
        );
        assert_eq!(
            poisoned.verified_coordinates(&channel),
            None,
            "a poisoned (tampered-coordinates) record is rejected, not trusted (#4)"
        );

        // (b) SUBSTITUTED HOLDER: an attacker signs coordinates with its OWN key but stamps the
        // victim's holder pubkey on the record. The signature can't validate against the claimed
        // holder, so it is rejected — a DHT operator can't impersonate a member's coordinate record.
        let attacker_key = SigningKey::from_bytes(&[13u8; 32]);
        let mut wrong_holder = SignedCoordinateRecord::sign(&channel, &coordinates, &attacker_key);
        wrong_holder.holder = holder_key.verifying_key().to_bytes(); // claim to be the victim
        assert!(
            !wrong_holder.verify(&channel),
            "a record whose holder pubkey was swapped for the victim's must fail verification (#4)"
        );
        assert_eq!(
            wrong_holder.verified_coordinates(&channel),
            None,
            "a poisoned (substituted-holder) record is rejected, not trusted (#4)"
        );
    }

    // ---- C-membership-gate: invariant #3 relay authorization ------------------------------

    /// Sign a grant for `channel`/`holder` under the deterministic operator key `op` (byte
    /// fill), returning the operator pubkey and the signed grant. Pure — no rng in tests.
    fn grant_for(op: u8, channel: [u8; 32], holder: [u8; 32]) -> ([u8; 32], SignedChannelGrant) {
        use ct_common::channel::{ChannelGrant, Direction, Rights};
        let sk = SigningKey::from_bytes(&[op; 32]);
        let grant = ChannelGrant {
            channel: ChannelId(channel),
            holder,
            direction: Direction::Both,
            rights: Rights::ReadWrite,
            delegable: false,
            expires_at: 10_000,
        };
        let signature = sk.sign(&grant.signing_bytes()).to_bytes();
        (sk.verifying_key().to_bytes(), SignedChannelGrant { grant, signature })
    }

    #[test]
    fn relay_circuit_authz_enforces_invariant_3_membership_containment() {
        // #121 C-membership-gate (frozen): a superpeer's Circuit-Relay admits a circuit ONLY
        // for a channel it is itself a grant-member of, and only for a requester that proves
        // co-membership on that same channel (invariant #3 — the relay learns nothing beyond
        // membership it already holds, and an open relay can't be abused). Authorization is
        // purely the operator-signed grants; the libp2p PeerId is never an input (invariant
        // #1 — structurally, `authorize_relay_circuit` has no PeerId parameter).
        let now = 1_000;
        let ch_a = [0x11u8; 32]; // the circuit's channel
        let ch_b = [0x22u8; 32]; // a DIFFERENT channel
        let relay_holder = [0xa1u8; 32];
        let requester_holder = [0xb2u8; 32];

        // Operator `op=7` runs channel A; both the relay and the requester hold grants for A.
        let (operator, relay_grant) = grant_for(7, ch_a, relay_holder);
        let (_op2, requester_grant) = grant_for(7, ch_a, requester_holder);

        // (1) HAPPY PATH: relay is an A-member, requester proves A-co-membership → admitted.
        assert_eq!(
            authorize_relay_circuit(&operator, &relay_grant, &requester_grant, &ChannelId(ch_a), now),
            Ok(()),
            "an A-member relay admits an A-co-member's circuit for channel A"
        );

        // (2) RELAY NOT A MEMBER (invariant #3 core): the relay's authentic grant is for
        // channel B, but the circuit is for A → refuse. A superpeer must not relay a channel
        // it doesn't itself belong to (it would learn membership metadata it has no claim to).
        let (op_b, relay_grant_b) = grant_for(7, ch_b, relay_holder);
        assert_eq!(op_b, operator, "same operator key across channels in this test");
        assert_eq!(
            authorize_relay_circuit(&operator, &relay_grant_b, &requester_grant, &ChannelId(ch_a), now),
            Err(RelayCircuitError::RelayNotMember),
            "a relay holding only a channel-B grant must not relay a channel-A circuit (#3)"
        );

        // (3) REQUESTER NOT A CO-MEMBER: the requester's authentic grant is for channel B, not
        // the circuit's channel A → refuse. Proving membership of *some* channel is not enough.
        let (_opb, requester_grant_b) = grant_for(7, ch_b, requester_holder);
        assert_eq!(
            authorize_relay_circuit(&operator, &relay_grant, &requester_grant_b, &ChannelId(ch_a), now),
            Err(RelayCircuitError::RequesterChannelMismatch),
            "a requester with only a channel-B grant can't open a channel-A circuit"
        );

        // (4) FORGED RELAY GRANT: the relay presents a grant signed by a DIFFERENT operator key
        // (op=8) — it doesn't verify against channel A's operator → refuse before anything else.
        let (_wrong_op, forged_relay) = grant_for(8, ch_a, relay_holder);
        assert_eq!(
            authorize_relay_circuit(&operator, &forged_relay, &requester_grant, &ChannelId(ch_a), now),
            Err(RelayCircuitError::RelayGrantInvalid(GrantError::BadSignature)),
            "a relay grant not signed by the channel operator is rejected"
        );

        // (5) FORGED REQUESTER GRANT: relay is a valid A-member, but the requester's grant is
        // signed by a foreign operator → refuse. A stranger can't use an honest relay.
        let (_wrong_op2, forged_requester) = grant_for(9, ch_a, requester_holder);
        assert_eq!(
            authorize_relay_circuit(&operator, &relay_grant, &forged_requester, &ChannelId(ch_a), now),
            Err(RelayCircuitError::RequesterGrantInvalid(GrantError::BadSignature)),
            "a requester grant not signed by the channel operator is rejected"
        );

        // (6) EXPIRED RELAY GRANT: authentic but past `expires_at` (10_000) → refuse. Fail-static
        // is bounded by grant/staple TTL (invariant #7); an expired membership can't relay.
        assert_eq!(
            authorize_relay_circuit(&operator, &relay_grant, &requester_grant, &ChannelId(ch_a), 10_000),
            Err(RelayCircuitError::RelayGrantInvalid(GrantError::Expired)),
            "an expired relay grant may not relay (TTL-bounded, invariant #7)"
        );
    }

    #[test]
    fn relay_circuit_authz_with_possession_requires_the_requester_to_hold_its_grant_key() {
        // #146 C-membership-gate possession layer (frozen): beyond authentic grants + co-membership,
        // a LIVE relay requires the requester to PROVE possession of its grant's holder key over the
        // relay's fresh challenge — so a copied/stolen grant (valid bytes, no private key) can't be
        // replayed to abuse the relay. Closes "grant = bearer token" for relay use (#81 gap 1, relay
        // path). Possession is proven against the grant's holder, never the libp2p PeerId (invariant #1).
        use ct_common::channel::{ChannelGrant, Direction, Rights};
        let now = 1_000;
        let ch_a = [0x11u8; 32];
        let op_sk = SigningKey::from_bytes(&[7u8; 32]);
        let operator = op_sk.verifying_key().to_bytes();

        // The requester holds a REAL keypair; its grant's holder is that public key.
        let requester_sk = SigningKey::from_bytes(&[0xb2u8; 32]);
        let requester_holder = requester_sk.verifying_key().to_bytes();

        let mk_grant = |channel: [u8; 32], holder: [u8; 32]| {
            let grant = ChannelGrant {
                channel: ChannelId(channel),
                holder,
                direction: Direction::Both,
                rights: Rights::ReadWrite,
                delegable: false,
                expires_at: 10_000,
            };
            let signature = op_sk.sign(&grant.signing_bytes()).to_bytes();
            SignedChannelGrant { grant, signature }
        };
        let relay_grant = mk_grant(ch_a, [0xa1u8; 32]);
        let requester_grant = mk_grant(ch_a, requester_holder);
        let challenge = b"relay-fresh-single-use-challenge";

        // (1) HAPPY PATH: the requester signs the relay's challenge with its holder key → admitted.
        let good_sig = requester_sk.sign(challenge).to_bytes();
        assert_eq!(
            authorize_relay_circuit_with_possession(
                &operator, &relay_grant, &requester_grant, &ChannelId(ch_a), challenge, &good_sig, now
            ),
            Ok(()),
            "a requester that proves possession over the fresh challenge is admitted"
        );

        // (2) STOLEN GRANT: an attacker presents the authentic requester_grant but signs the
        // challenge with a DIFFERENT key (it never held requester_holder's private key) → refused.
        let thief_sk = SigningKey::from_bytes(&[0xccu8; 32]);
        let thief_sig = thief_sk.sign(challenge).to_bytes();
        assert_eq!(
            authorize_relay_circuit_with_possession(
                &operator, &relay_grant, &requester_grant, &ChannelId(ch_a), challenge, &thief_sig, now
            ),
            Err(RelayCircuitError::RequesterPossessionFailed),
            "a copied grant without the holder key can't prove possession — no relay for a stolen grant"
        );

        // (3) REPLAYED PROOF: a valid possession signature but over a DIFFERENT (old) challenge does
        // not satisfy the relay's fresh challenge → refused (single-use freshness, anti-replay).
        let stale_sig = requester_sk.sign(b"a-different-earlier-challenge").to_bytes();
        assert_eq!(
            authorize_relay_circuit_with_possession(
                &operator, &relay_grant, &requester_grant, &ChannelId(ch_a), challenge, &stale_sig, now
            ),
            Err(RelayCircuitError::RequesterPossessionFailed),
            "a possession proof over a different challenge is rejected (anti-replay)"
        );

        // (4) ADDITIVE, NEVER A BYPASS: grant/co-membership checks still gate FIRST. A requester grant
        // for another channel is refused with the same error as before, even with a valid possession
        // signature — the possession layer is stacked on top, it can't weaken authorize_relay_circuit.
        let wrong_channel_grant = mk_grant([0x22u8; 32], requester_holder);
        assert_eq!(
            authorize_relay_circuit_with_possession(
                &operator, &relay_grant, &wrong_channel_grant, &ChannelId(ch_a), challenge, &good_sig, now
            ),
            Err(RelayCircuitError::RequesterChannelMismatch),
            "grant/co-membership checks still gate first — possession is layered on, never a bypass"
        );
    }

    #[test]
    fn relay_challenger_mints_unpredictable_single_use_challenges() {
        // #146 freshness half (frozen, central's integration caveat): the possession predicate only
        // verifies a signature over a challenge — RelayChallenger supplies the fresh, single-use
        // challenge that makes it replay-resistant. Each issue() is a distinct CSPRNG value; a
        // challenge is consumable exactly once (defeats a captured (challenge,sig) replay); a
        // challenge we never issued (attacker-chosen) is refused; and abandoned challenges expire.
        let ttl = 30;
        let mut ch = RelayChallenger::new();
        let a = ch.issue(1_000, ttl);
        let b = ch.issue(1_000, ttl);
        assert_ne!(a, b, "each issued challenge is a distinct CSPRNG value");
        assert_ne!(a, [0u8; 32], "not the trivial all-zero challenge");
        assert_eq!(ch.outstanding(), 2, "two issued, none consumed");

        // A challenge we issued is accepted exactly ONCE (within its TTL).
        assert!(ch.consume(&a, 1_010), "an issued challenge is accepted while fresh");
        assert!(!ch.consume(&a, 1_010), "the same challenge can't be consumed twice (single-use, anti-replay)");
        assert_eq!(ch.outstanding(), 1, "consuming removed a; b remains outstanding");

        // A challenge we NEVER issued (an attacker-chosen value) is refused — so the requester can't
        // present a challenge it already holds a signature for.
        assert!(!ch.consume(&[0x42u8; 32], 1_010), "a challenge we never minted is refused");

        // b is still independently consumable exactly once.
        assert!(ch.consume(&b, 1_010), "the other issued challenge is still good once");
        assert!(!ch.consume(&b, 1_010), "and only once");
        assert_eq!(ch.outstanding(), 0, "all issued challenges now consumed");

        // Expiry / GC (central's flagged nit): an abandoned challenge (never consumed) is refused once
        // past its TTL and doesn't accumulate — a later issue() evicts it, bounding the set.
        let stale = ch.issue(1_000, ttl); // expires at 1_030
        assert_eq!(ch.outstanding(), 1, "one abandoned challenge outstanding");
        assert!(!ch.consume(&stale, 1_030), "a challenge at/after its expiry is refused (slow-replay defeated)");
        assert_eq!(ch.outstanding(), 0, "the expired challenge was evicted on access, not retained");
        // A fresh issue after time has moved on evicts any leftover abandoned entries too.
        let _ = ch.issue(2_000, ttl);
        ch.issue(5_000, ttl); // now=5_000 evicts the 2_000-issued one (expired at 2_030)
        assert_eq!(ch.outstanding(), 1, "issue() GCs abandoned challenges so the set stays bounded");
    }

    #[test]
    fn dcutr_upgrade_target_pins_the_trusted_relay_and_extracts_the_peer() {
        // #136 N136.3 (frozen): the relay-pinning guard for the peer-conveyed DCUtR upgrade address
        // (the #137 SSRF analog for NAT-to-NAT). Only an address that is EXACTLY the responder's own
        // trusted edge circuit + a target peer is accepted; a circuit routed through a different
        // (attacker-controlled) relay, one with no target peer, or a malformed string is refused.
        use libp2p::PeerId;
        let relay = PeerId::random();
        let target = PeerId::random();
        let trusted: Multiaddr = "/ip4/127.0.0.1/tcp/4001"
            .parse::<Multiaddr>()
            .unwrap()
            .with(Protocol::P2p(relay))
            .with(Protocol::P2pCircuit);

        // Valid: our trusted circuit + the target peer → returns the target to dial.
        let offered = trusted.clone().with(Protocol::P2p(target));
        assert_eq!(dcutr_upgrade_target(&offered.to_string(), &trusted), Some(target));

        // Attacker relay: a DIFFERENT relay circuit + the same target → refused (relay not pinned).
        let evil_relay = PeerId::random();
        let evil = "/ip4/10.0.0.9/tcp/4001"
            .parse::<Multiaddr>()
            .unwrap()
            .with(Protocol::P2p(evil_relay))
            .with(Protocol::P2pCircuit)
            .with(Protocol::P2p(target));
        assert_eq!(dcutr_upgrade_target(&evil.to_string(), &trusted), None, "a foreign relay must be refused");

        // No trailing target peer (just the bare circuit) → refused.
        assert_eq!(dcutr_upgrade_target(&trusted.to_string(), &trusted), None, "a circuit with no target peer is refused");

        // Malformed → refused.
        assert_eq!(dcutr_upgrade_target("not-a-multiaddr", &trusted), None, "an unparseable address is refused");
    }

    #[tokio::test]
    async fn upgradable_dcutr_session_delivers_byte_exact_across_the_nat_to_nat_composition() {
        // #136 N136.3 (frozen, loopback analog of N136.4): two relay-only agents run the NAT-to-NAT
        // upgradable session over an in-memory base relay leg, hole-punching to a direct link THROUGH
        // an in-process Circuit-Relay v2 relay (DCUtR) — exercising the whole composition (initiator
        // reserve/accept + advertise, responder relay-pinned dial, establish over the DCUtR stream,
        // cutover) — and a payload arrives byte-exact. Loopback punch is trivial; the live cross-NAT
        // punch is N136.4. Bounded so a stall fails fast instead of wedging the gate.
        use crate::channel_run::ChannelRole;
        use ct_common::noise::generate_static_keypair;
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

        tokio::time::timeout(Duration::from_secs(20), async move {
            // In-process Circuit-Relay v2 relay — the DCUtR coordination leg both agents use.
            let mut relay = build_relay_swarm().unwrap();
            let relay_peer = *relay.local_peer_id();
            relay.listen_on("/ip4/127.0.0.1/tcp/0".parse().unwrap()).unwrap();
            let relay_addr: Multiaddr = loop {
                match relay.next().await {
                    Some(SwarmEvent::NewListenAddr { address, .. }) => break address,
                    Some(_) => {}
                    None => panic!("relay swarm closed before a listen address"),
                }
            };
            relay.add_external_address(relay_addr.clone());
            tokio::spawn(async move {
                loop {
                    relay.next().await;
                }
            });
            let circuit: Multiaddr = relay_addr.with(Protocol::P2p(relay_peer)).with(Protocol::P2pCircuit);

            let a = generate_static_keypair(); // channel initiator
            let b = generate_static_keypair(); // channel responder
            let (a_priv, a_pub, b_priv, b_pub) = (a.private, a.public, b.private, b.public);

            // Base relay leg (in-memory): a→b and b→a.
            let (a2b_w, a2b_r) = tokio::io::duplex(1 << 16);
            let (b2a_w, b2a_r) = tokio::io::duplex(1 << 16);

            // App endpoints: test → initiator source; responder sink → test.
            let (ini_app, ini_test) = tokio::io::duplex(1 << 16);
            let (_ini_r, mut ini_feed) = tokio::io::split(ini_test);
            let (resp_app, resp_test) = tokio::io::duplex(1 << 16);
            let (mut resp_out, _resp_w) = tokio::io::split(resp_test);

            let circ_i = circuit.clone();
            let client_i = build_loopback_punchable_client().await.unwrap();
            let init = tokio::spawn(async move {
                run_channel_session_upgradable_dcutr(a2b_w, b2a_r, ini_app, ChannelRole::Initiate, &a_priv, &b_pub, client_i, circ_i).await
            });
            let client_r = build_loopback_punchable_client().await.unwrap();
            let resp = tokio::spawn(async move {
                run_channel_session_upgradable_dcutr(b2a_w, a2b_r, resp_app, ChannelRole::Accept, &b_priv, &a_pub, client_r, circuit).await
            });

            let payload: Vec<u8> = (0..3000u32).map(|i| (i % 251) as u8).collect();
            ini_feed.write_all(&payload).await.unwrap();
            ini_feed.flush().await.unwrap();
            ini_feed.shutdown().await.unwrap();

            let mut got = vec![0u8; payload.len()];
            resp_out.read_exact(&mut got).await.expect("responder receives the full payload");
            assert_eq!(got, payload, "NAT-to-NAT relay→direct(DCUtR) upgradable session delivered byte-exact (#136)");

            init.abort();
            resp.abort();
        })
        .await
        .expect("the DCUtR upgradable session delivers within 20s (a hang here is a deadlock)");
    }
}
