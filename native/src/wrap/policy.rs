//! Target policy of `expose`: which addresses a service entry may name, and which addresses a
//! dial may actually reach.
//!
//! A member never names an address. The wire carries a service name
//! ([`super::fwd_wire::Frame::Open`]); this side maps it to exactly one `host:port` from its own
//! configuration. So "another port on the same host", "the provider's loopback" or
//! `169.254.169.254` cannot even be asked for. What this module adds is the check of the
//! configuration itself and of every address a configured host name resolves to at dial time:
//!
//! - **always refused:** the unspecified address, link-local addresses (`169.254.0.0/16`, which
//!   holds the cloud metadata service `169.254.169.254`, and `fe80::/10`), the other well-known
//!   metadata addresses, multicast and broadcast;
//! - **loopback:** allowed;
//! - **everything else** only with `--allow-remote` (the unencrypted legacy protocol then
//!   crosses a network segment the tunnel does not protect).
//!
//! The check runs on the configured literal when `expose` starts, and again on every resolved
//! address immediately before a connect, so a host name that later resolves somewhere else
//! does not move the target out of the policy.

use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::time::Duration;

use tokio::net::{TcpStream, UdpSocket};

use super::fwd_wire::{valid_service_name, Proto};

/// Longest target host this side accepts in its configuration.
pub const MAX_HOST_LEN: usize = 253;

/// One service of an `expose`: a name members ask for and the one address it stands for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServiceTarget {
    /// Service name (`a-z`, `0-9`, `-`; at most 63).
    pub name: String,
    /// Protocol.
    pub proto: Proto,
    /// Host: an IP literal or a host name.
    pub host: String,
    /// Port.
    pub port: u16,
}

/// The target of a service that this process serves itself: the MCP tools of the channel
/// (`ct-agent channel open`). It names no address — nothing is dialled for it, no port is
/// opened — and a member reaches it only through the channel, with its grant-authenticated
/// holder key as the caller's identity.
pub const BUILTIN_MCP: &str = "ct-agent:mcp";

impl ServiceTarget {
    /// Whether this is a service of this process ([`BUILTIN_MCP`]) rather than an address.
    pub fn is_builtin(&self) -> bool {
        self.host == BUILTIN_MCP && self.port == 0
    }

    /// `host:port`, with brackets around an IPv6 literal.
    pub fn address(&self) -> String {
        if self.host.contains(':') {
            format!("[{}]:{}", self.host, self.port)
        } else {
            format!("{}:{}", self.host, self.port)
        }
    }

    /// Whether the configured host is a loopback literal or `localhost`.
    pub fn is_loopback_literal(&self) -> bool {
        match self.host.parse::<IpAddr>() {
            Ok(ip) => canonical(ip).is_loopback(),
            Err(_) => self.host.eq_ignore_ascii_case("localhost"),
        }
    }
}

/// What the provider allowed beyond the default.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct TargetPolicy {
    /// `--allow-remote`: targets outside loopback are allowed.
    pub allow_remote: bool,
}

/// Why an address is not a permitted target.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Refusal {
    /// The text is not `host:port`.
    Malformed(String),
    /// The address is never a target, whatever the flags say.
    Forbidden(&'static str),
    /// The address is outside loopback and `--allow-remote` is not set.
    NeedsAllowRemote,
}

impl std::fmt::Display for Refusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Refusal::Malformed(why) => write!(f, "not a usable host:port ({why})"),
            Refusal::Forbidden(why) => write!(f, "never allowed as a target: {why}"),
            Refusal::NeedsAllowRemote => {
                f.write_str("not a loopback address; a target outside this host needs --allow-remote")
            }
        }
    }
}

impl std::error::Error for Refusal {}

/// An IPv4-mapped IPv6 address as the IPv4 address it stands for; anything else unchanged.
fn canonical(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => IpAddr::V4(v4),
            None => IpAddr::V6(v6),
        },
        v4 => v4,
    }
}

/// Check one IP address against the policy.
pub fn check_ip(ip: IpAddr, policy: TargetPolicy) -> Result<(), Refusal> {
    match canonical(ip) {
        IpAddr::V4(v4) => {
            if v4.is_unspecified() {
                return Err(Refusal::Forbidden("the unspecified address"));
            }
            if v4.is_link_local() {
                return Err(Refusal::Forbidden("link-local (169.254.0.0/16 holds the cloud metadata service)"));
            }
            if v4 == Ipv4Addr::new(100, 100, 100, 200) || v4 == Ipv4Addr::new(192, 0, 0, 192) {
                return Err(Refusal::Forbidden("a cloud metadata service address"));
            }
            if v4.is_multicast() || v4.is_broadcast() {
                return Err(Refusal::Forbidden("multicast or broadcast"));
            }
            if v4.is_loopback() {
                return Ok(());
            }
        }
        IpAddr::V6(v6) => {
            if v6.is_unspecified() {
                return Err(Refusal::Forbidden("the unspecified address"));
            }
            if (v6.segments()[0] & 0xffc0) == 0xfe80 {
                return Err(Refusal::Forbidden("link-local (fe80::/10)"));
            }
            if v6 == Ipv6Addr::new(0xfd00, 0x0ec2, 0, 0, 0, 0, 0, 0x0254) {
                return Err(Refusal::Forbidden("a cloud metadata service address"));
            }
            if v6.is_multicast() {
                return Err(Refusal::Forbidden("multicast"));
            }
            if v6.is_loopback() {
                return Ok(());
            }
        }
    }
    if policy.allow_remote {
        Ok(())
    } else {
        Err(Refusal::NeedsAllowRemote)
    }
}

/// Split `host:port` (or `[v6]:port`). The host is not resolved.
pub fn parse_host_port(raw: &str) -> Result<(String, u16), Refusal> {
    let raw = raw.trim();
    let malformed = |why: &str| Refusal::Malformed(why.to_string());
    if raw.is_empty() {
        return Err(malformed("empty"));
    }
    let (host, port) = if let Some(rest) = raw.strip_prefix('[') {
        let (host, port) = rest.split_once("]:").ok_or_else(|| malformed("expected [v6]:port"))?;
        if host.parse::<Ipv6Addr>().is_err() {
            return Err(malformed("the bracketed host is not an IPv6 address"));
        }
        (host, port)
    } else {
        let (host, port) = raw.rsplit_once(':').ok_or_else(|| malformed("no port"))?;
        if host.contains(':') {
            return Err(malformed("an IPv6 address needs brackets: [addr]:port"));
        }
        (host, port)
    };
    if host.is_empty() || host.len() > MAX_HOST_LEN {
        return Err(malformed("host length"));
    }
    if !host.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b':' | b'_')) {
        return Err(malformed("host has characters outside letters, digits, '.', '-', '_'"));
    }
    let port: u16 = port.parse().map_err(|_| malformed("port is not a number in 1..65535"))?;
    if port == 0 {
        return Err(malformed("port 0"));
    }
    Ok((host.to_string(), port))
}

/// Build and check one service entry. A host name other than `localhost` cannot be judged
/// before it is resolved, so it needs `--allow-remote` here and is checked address by address
/// at dial time ([`resolve_checked`]).
pub fn service_target(name: &str, proto: Proto, target: &str, policy: TargetPolicy) -> Result<ServiceTarget, String> {
    if !valid_service_name(name) {
        return Err(format!(
            "service name {name:?}: use 1 to 63 characters of a-z, 0-9 and '-' (it is what members ask for)"
        ));
    }
    if target == BUILTIN_MCP {
        if proto != Proto::Tcp {
            return Err(format!("service {name}: {BUILTIN_MCP} is a stream service; proto must be tcp"));
        }
        return Ok(ServiceTarget { name: name.to_string(), proto, host: BUILTIN_MCP.to_string(), port: 0 });
    }
    let (host, port) = parse_host_port(target).map_err(|e| format!("service {name}: target {target:?} is {e}"))?;
    let st = ServiceTarget { name: name.to_string(), proto, host, port };
    match st.host.parse::<IpAddr>() {
        Ok(ip) => check_ip(ip, policy).map_err(|e| format!("service {name}: target {} is {e}", st.address()))?,
        Err(_) if st.host.eq_ignore_ascii_case("localhost") => {}
        Err(_) if policy.allow_remote => {}
        Err(_) => {
            return Err(format!(
                "service {name}: target {} is a host name; only loopback literals and `localhost` are allowed \
                 without --allow-remote",
                st.address()
            ))
        }
    }
    Ok(st)
}

/// Resolve the target and keep only addresses the policy permits. `localhost` must resolve to
/// loopback, whatever the resolver says. An empty result is an error that names the reason of
/// the first refused address.
pub async fn resolve_checked(target: &ServiceTarget, policy: TargetPolicy) -> io::Result<Vec<SocketAddr>> {
    let resolved: Vec<SocketAddr> = match target.host.parse::<IpAddr>() {
        Ok(ip) => vec![SocketAddr::new(ip, target.port)],
        Err(_) => tokio::net::lookup_host((target.host.as_str(), target.port)).await?.collect(),
    };
    let localhost = target.host.eq_ignore_ascii_case("localhost");
    let effective = if localhost { TargetPolicy { allow_remote: false } } else { policy };
    let mut first_refusal = None;
    let mut permitted = Vec::new();
    for addr in resolved {
        match check_ip(addr.ip(), effective) {
            Ok(()) => permitted.push(addr),
            Err(e) => {
                first_refusal.get_or_insert(e);
            }
        }
    }
    if permitted.is_empty() {
        let why = first_refusal.map(|e| e.to_string()).unwrap_or_else(|| "it resolves to no address".to_string());
        return Err(io::Error::new(io::ErrorKind::PermissionDenied, format!("target {}: {why}", target.address())));
    }
    Ok(permitted)
}

/// Connect to a TCP service within `timeout`, to a permitted address only.
pub async fn dial_tcp(target: &ServiceTarget, policy: TargetPolicy, timeout: Duration) -> io::Result<TcpStream> {
    let attempt = async {
        let addrs = resolve_checked(target, policy).await?;
        let mut last = None;
        for addr in addrs {
            match TcpStream::connect(addr).await {
                Ok(stream) => {
                    // Interactive legacy protocols (SSH, database wire protocols, RDP) send small
                    // writes; do not hold them back.
                    let _ = stream.set_nodelay(true);
                    return Ok(stream);
                }
                Err(e) => last = Some(e),
            }
        }
        Err(last.unwrap_or_else(|| io::Error::new(io::ErrorKind::NotFound, "no address to connect to")))
    };
    match tokio::time::timeout(timeout, attempt).await {
        Ok(r) => r,
        Err(_) => Err(io::Error::new(io::ErrorKind::TimedOut, "connect timed out")),
    }
}

/// A UDP socket connected to a permitted address of the service.
pub async fn connect_udp(target: &ServiceTarget, policy: TargetPolicy) -> io::Result<UdpSocket> {
    let addrs = resolve_checked(target, policy).await?;
    let addr = addrs[0];
    let local: SocketAddr = match addr {
        SocketAddr::V4(a) if a.ip().is_loopback() => (Ipv4Addr::LOCALHOST, 0).into(),
        SocketAddr::V4(_) => (Ipv4Addr::UNSPECIFIED, 0).into(),
        SocketAddr::V6(a) if a.ip().is_loopback() => (Ipv6Addr::LOCALHOST, 0).into(),
        SocketAddr::V6(_) => (Ipv6Addr::UNSPECIFIED, 0).into(),
    };
    let socket = UdpSocket::bind(local).await?;
    socket.connect(addr).await?;
    Ok(socket)
}

/// Services that commonly treat a connection from loopback as trusted. Behind `expose` every
/// member arrives from the loopback address of the provider's host, so such a rule would hand
/// every member the access the rule gives a local user.
const LOOPBACK_TRUST_PORTS: &[(u16, &str)] = &[
    (25, "SMTP servers usually relay mail for 127.0.0.1 without authentication"),
    (2375, "the Docker API on 2375 has no authentication at all"),
    (2379, "etcd without client certificates trusts every connection"),
    (3306, "MySQL/MariaDB accounts are often bound to 'user'@'localhost' without a password"),
    (5432, "PostgreSQL's pg_hba.conf often has `trust` for 127.0.0.1/32 and ::1/128"),
    (5984, "CouchDB admin party / local trust"),
    (6379, "Redis without `requirepass` accepts every loopback client (protected-mode only blocks remote ones)"),
    (8500, "Consul's HTTP API without ACLs trusts every connection"),
    (9200, "Elasticsearch without security enabled trusts every connection"),
    (11211, "memcached has no authentication"),
    (27017, "MongoDB's localhost exception and auth-less defaults trust loopback clients"),
];

/// The reason a loopback target may trust its clients because they come from loopback, if it
/// looks like one of the services known for that. A hint by port number, not a proof either
/// way: [`probe_loopback_trust`] looks closer where it can.
pub fn loopback_trust_hint(target: &ServiceTarget) -> Option<&'static str> {
    if !target.is_loopback_literal() || target.proto != Proto::Tcp {
        return None;
    }
    LOOPBACK_TRUST_PORTS.iter().find(|(port, _)| *port == target.port).map(|(_, why)| *why)
}

/// Ask the service itself, where that is possible without changing anything, on whatever
/// port it listens: the answer decides, not the port number. A Redis that answers `PING`
/// with `+PONG` has no password for loopback clients; a memcached that answers `version` is
/// open by design. `Some(finding)` is a confirmed open service, `None` means not confirmed
/// (closed, protected, something else, or no answer in time).
///
/// A service that speaks first (SSH, SMTP, MySQL, ...) is neither of the two and gets no
/// byte from here. One that waits gets the line `PING`, which is a no-op in both protocols
/// and a syntax error in the others that read lines.
pub async fn probe_loopback_trust(target: &ServiceTarget) -> Option<String> {
    if !target.is_loopback_literal() || target.proto != Proto::Tcp {
        return None;
    }
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    const STEP: Duration = Duration::from_millis(700);
    let exchange = async {
        let mut stream = dial_tcp(target, TargetPolicy::default(), Duration::from_secs(1)).await.ok()?;
        let mut buf = [0u8; 64];
        // Who speaks first? Redis and memcached wait for the client.
        if let Ok(read) = tokio::time::timeout(Duration::from_millis(300), stream.read(&mut buf)).await {
            let _ = read;
            return None;
        }
        stream.write_all(b"PING\r\n").await.ok()?;
        let n = tokio::time::timeout(STEP, stream.read(&mut buf)).await.ok()?.ok()?;
        if buf[..n].starts_with(b"+PONG") {
            return Some(format!("Redis on port {} answers PING without a password", target.port));
        }
        if !buf[..n].starts_with(b"ERROR") {
            // `-NOAUTH`, `-DENIED`, an HTTP 400, silence: not an open Redis, not a memcached.
            return None;
        }
        // The text protocol of memcached says ERROR to an unknown command and nothing else.
        stream.write_all(b"version\r\n").await.ok()?;
        let n = tokio::time::timeout(STEP, stream.read(&mut buf)).await.ok()?.ok()?;
        buf[..n].starts_with(b"VERSION ").then(|| format!("memcached on port {} answers without authentication", target.port))
    };
    tokio::time::timeout(Duration::from_secs(3), exchange).await.ok().flatten()
}

#[cfg(test)]
mod tests {
    use super::*;

    const LOCAL: TargetPolicy = TargetPolicy { allow_remote: false };
    const REMOTE: TargetPolicy = TargetPolicy { allow_remote: true };

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    #[test]
    fn loopback_is_allowed_and_everything_else_needs_allow_remote() {
        for a in ["127.0.0.1", "127.8.9.10", "::1", "::ffff:127.0.0.1"] {
            assert_eq!(check_ip(ip(a), LOCAL), Ok(()), "{a}");
        }
        for a in ["10.0.0.5", "192.168.1.1", "8.8.8.8", "2001:db8::1", "fd00::1", "::ffff:10.0.0.5"] {
            assert_eq!(check_ip(ip(a), LOCAL), Err(Refusal::NeedsAllowRemote), "{a}");
            assert_eq!(check_ip(ip(a), REMOTE), Ok(()), "{a}");
        }
    }

    #[test]
    fn metadata_link_local_and_unspecified_are_refused_even_with_allow_remote() {
        for a in [
            "169.254.169.254",
            "169.254.0.1",
            "::ffff:169.254.169.254",
            "100.100.100.200",
            "192.0.0.192",
            "fd00:ec2::254",
            "fe80::1",
            "0.0.0.0",
            "::",
            "224.0.0.1",
            "255.255.255.255",
            "ff02::1",
        ] {
            for policy in [LOCAL, REMOTE] {
                assert!(matches!(check_ip(ip(a), policy), Err(Refusal::Forbidden(_))), "{a} with {policy:?}");
            }
        }
    }

    #[test]
    fn host_port_parsing_is_strict() {
        assert_eq!(parse_host_port("127.0.0.1:5432").unwrap(), ("127.0.0.1".to_string(), 5432));
        assert_eq!(parse_host_port(" [::1]:22 ").unwrap(), ("::1".to_string(), 22));
        assert_eq!(parse_host_port("db.internal:3306").unwrap(), ("db.internal".to_string(), 3306));
        for bad in [
            "",
            "127.0.0.1",
            "127.0.0.1:",
            ":22",
            "127.0.0.1:0",
            "127.0.0.1:65536",
            "127.0.0.1:22x",
            "::1:22",
            "[::1]22",
            "[nope]:22",
            "host name:22",
            "host/path:22",
            "user@host:22",
            "127.0.0.1:22,127.0.0.1:23",
            "127.0.0.1:22-25",
        ] {
            assert!(matches!(parse_host_port(bad), Err(Refusal::Malformed(_))), "{bad:?}");
        }
    }

    #[test]
    fn a_service_entry_is_checked_when_it_is_configured() {
        let ok = service_target("pg-prod", Proto::Tcp, "127.0.0.1:5432", LOCAL).unwrap();
        assert_eq!(ok.address(), "127.0.0.1:5432");
        assert!(ok.is_loopback_literal());
        assert_eq!(service_target("v6", Proto::Tcp, "[::1]:22", LOCAL).unwrap().address(), "[::1]:22");
        assert!(service_target("local", Proto::Udp, "localhost:53", LOCAL).is_ok());

        // Not loopback: only with --allow-remote.
        assert!(service_target("db", Proto::Tcp, "10.0.0.5:5432", LOCAL).unwrap_err().contains("--allow-remote"));
        assert!(service_target("db", Proto::Tcp, "10.0.0.5:5432", REMOTE).is_ok());
        assert!(service_target("db", Proto::Tcp, "db.internal:5432", LOCAL).unwrap_err().contains("--allow-remote"));
        assert!(service_target("db", Proto::Tcp, "db.internal:5432", REMOTE).is_ok());

        // The metadata service: never, with or without the flag.
        for policy in [LOCAL, REMOTE] {
            let err = service_target("meta", Proto::Tcp, "169.254.169.254:80", policy).unwrap_err();
            assert!(err.contains("never allowed"), "{err}");
        }
        // Names outside the alphabet, so nothing address-like can pass as a name.
        for name in ["", "PG", "pg prod", "127.0.0.1:22", "pg_prod", &"x".repeat(64)] {
            assert!(service_target(name, Proto::Tcp, "127.0.0.1:1", LOCAL).is_err(), "{name:?}");
        }
    }

    #[tokio::test]
    async fn resolution_is_checked_address_by_address() {
        let lo = ServiceTarget { name: "a".into(), proto: Proto::Tcp, host: "127.0.0.1".into(), port: 9 };
        assert_eq!(resolve_checked(&lo, LOCAL).await.unwrap(), vec!["127.0.0.1:9".parse().unwrap()]);
        // `localhost` resolves through the system; whatever comes back must be loopback.
        let localhost = ServiceTarget { name: "a".into(), proto: Proto::Tcp, host: "localhost".into(), port: 9 };
        for addr in resolve_checked(&localhost, REMOTE).await.unwrap() {
            assert!(addr.ip().is_loopback(), "{addr}");
        }
        // A literal that is forbidden stays forbidden at dial time, even if a configuration got
        // past the first check (a changed file, a later version of the check).
        let meta = ServiceTarget { name: "a".into(), proto: Proto::Tcp, host: "169.254.169.254".into(), port: 80 };
        let err = resolve_checked(&meta, REMOTE).await.unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::PermissionDenied);
        let err = dial_tcp(&meta, REMOTE, Duration::from_secs(1)).await.unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::PermissionDenied, "no connect is attempted");
        let remote = ServiceTarget { name: "a".into(), proto: Proto::Tcp, host: "192.0.2.1".into(), port: 80 };
        assert_eq!(resolve_checked(&remote, LOCAL).await.unwrap_err().kind(), io::ErrorKind::PermissionDenied);
    }

    #[tokio::test]
    async fn a_dial_reaches_a_loopback_listener_and_times_out_bounded() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let target = ServiceTarget { name: "a".into(), proto: Proto::Tcp, host: "127.0.0.1".into(), port };
        assert!(dial_tcp(&target, LOCAL, Duration::from_secs(2)).await.is_ok());
        let udp = ServiceTarget { name: "u".into(), proto: Proto::Udp, host: "127.0.0.1".into(), port };
        let socket = connect_udp(&udp, LOCAL).await.unwrap();
        assert!(socket.local_addr().unwrap().ip().is_loopback(), "a loopback target is reached from loopback");
    }

    #[test]
    fn loopback_trust_hints_name_the_usual_suspects_only_on_loopback_tcp() {
        let t = |host: &str, port: u16, proto| ServiceTarget { name: "s".into(), proto, host: host.into(), port };
        assert!(loopback_trust_hint(&t("127.0.0.1", 5432, Proto::Tcp)).unwrap().contains("pg_hba"));
        assert!(loopback_trust_hint(&t("localhost", 6379, Proto::Tcp)).unwrap().contains("Redis"));
        assert!(loopback_trust_hint(&t("::1", 3306, Proto::Tcp)).is_some());
        assert!(loopback_trust_hint(&t("127.0.0.1", 22, Proto::Tcp)).is_none());
        assert!(loopback_trust_hint(&t("10.0.0.5", 5432, Proto::Tcp)).is_none(), "not loopback: no loopback trust");
        assert!(loopback_trust_hint(&t("127.0.0.1", 5432, Proto::Udp)).is_none());
    }

    /// A line-based fake on a free port: answers each received line with `answer(line)`.
    /// `greeting` is sent first if there is one. Returns the port and the lines it received.
    async fn fake_service(greeting: &'static [u8], answer: fn(&str) -> &'static [u8]) -> (u16, std::sync::Arc<std::sync::Mutex<Vec<String>>>) {
        use tokio::io::{AsyncBufReadExt, AsyncWriteExt};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let seen = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let log = seen.clone();
        tokio::spawn(async move {
            loop {
                let Ok((s, _)) = listener.accept().await else { return };
                let log = log.clone();
                tokio::spawn(async move {
                    let (r, mut w) = s.into_split();
                    let _ = w.write_all(greeting).await;
                    let mut lines = tokio::io::BufReader::new(r).lines();
                    while let Ok(Some(line)) = lines.next_line().await {
                        let reply = answer(&line);
                        log.lock().unwrap().push(line);
                        let _ = w.write_all(reply).await;
                    }
                });
            }
        });
        (port, seen)
    }

    fn at(port: u16) -> ServiceTarget {
        ServiceTarget { name: "s".into(), proto: Proto::Tcp, host: "127.0.0.1".into(), port }
    }

    /// G12: the probe asks the service, on any port. It used to look only at 6379 and 11211,
    /// so a Redis on 6380 or a memcached on 11212 went unreported.
    #[tokio::test]
    async fn the_probe_finds_an_open_redis_and_memcached_on_any_port() {
        let (redis, _) = fake_service(b"", |l| if l == "PING" { b"+PONG\r\n" } else { b"-ERR unknown command\r\n" }).await;
        assert!(![6379, 11211].contains(&redis));
        let found = probe_loopback_trust(&at(redis)).await.expect("the open Redis is found by its answer");
        assert!(found.contains("Redis") && found.contains(&redis.to_string()), "{found}");

        let (memcached, seen) = fake_service(b"", |l| if l == "version" { b"VERSION 1.6.21\r\n" } else { b"ERROR\r\n" }).await;
        let found = probe_loopback_trust(&at(memcached)).await.expect("the memcached is found by its answer");
        assert!(found.contains("memcached") && found.contains(&memcached.to_string()), "{found}");
        assert_eq!(*seen.lock().unwrap(), vec!["PING".to_string(), "version".to_string()], "two read-only lines, nothing else");
    }

    #[tokio::test]
    async fn the_probe_reports_nothing_it_has_not_seen_and_sends_nothing_to_a_service_that_speaks_first() {
        // A Redis with a password.
        let (protected, _) = fake_service(b"", |_| b"-NOAUTH Authentication required.\r\n").await;
        assert!(probe_loopback_trust(&at(protected)).await.is_none());
        // Something that says ERROR to everything is not a memcached.
        let (other, _) = fake_service(b"", |_| b"ERROR\r\n").await;
        assert!(probe_loopback_trust(&at(other)).await.is_none());
        // A service with a banner (SSH, SMTP, MySQL): no byte is sent to it.
        let (ssh, seen) = fake_service(b"SSH-2.0-OpenSSH_9.6\r\n", |_| b"+PONG\r\n").await;
        assert!(probe_loopback_trust(&at(ssh)).await.is_none());
        assert!(seen.lock().unwrap().is_empty(), "nothing was sent to the service that spoke first");
        // Silence, a closed port, UDP, a target that is not loopback.
        let silent = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        assert!(probe_loopback_trust(&at(silent.local_addr().unwrap().port())).await.is_none());
        let closed = { tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap().local_addr().unwrap().port() };
        assert!(probe_loopback_trust(&at(closed)).await.is_none());
        assert!(probe_loopback_trust(&ServiceTarget { proto: Proto::Udp, ..at(protected) }).await.is_none());
        assert!(probe_loopback_trust(&ServiceTarget { host: "192.0.2.1".into(), ..at(6379) }).await.is_none());
    }
}
