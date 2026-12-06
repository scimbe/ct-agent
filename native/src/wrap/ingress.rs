//! The local entrances of `wrap`: where the unchanged client connects.
//!
//! * a loopback TCP port per TCP service,
//! * a loopback UDP port per UDP service (one flow per local sender),
//! * optionally one SOCKS5 port that takes the service name as the host name
//!   (`db.<name>.wrap.internal` or just `db`), with a PAC file for clients that take one,
//! * optionally names in the hosts file, so `db.<name>.wrap.internal:5432` works in a client
//!   that knows neither SOCKS nor a different host name. The block is removed when `wrap`
//!   stops and by `wrap remove`.
//!
//! Every entrance binds a loopback address and nothing else: the session's end on this host
//! is reachable by processes of this host only.

use std::collections::{HashMap, HashSet};
use std::io;
use std::net::SocketAddr;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::mpsc;

use super::fwd::{OpenRequest, UdpReply};
use super::fwd_wire::MAX_PAYLOAD;
use crate::task_guard::TaskGuard;

/// Requests waiting for a session; beyond this an entrance refuses new connections.
pub const QUEUE: usize = 256;
const UDP_FLOWS: usize = 1024;
const UDP_FLOW_QUEUE: usize = 64;
const SOCKS_HANDSHAKE: Duration = Duration::from_secs(10);

fn loopback_only(addr: SocketAddr) -> io::Result<()> {
    if addr.ip().is_loopback() {
        Ok(())
    } else {
        Err(io::Error::new(io::ErrorKind::InvalidInput, format!("{addr}: an entrance binds a loopback address only")))
    }
}

/// A loopback TCP port for `service`.
pub async fn tcp(bind: SocketAddr, service: String, tx: mpsc::Sender<OpenRequest>) -> io::Result<(SocketAddr, TaskGuard<()>)> {
    loopback_only(bind)?;
    let listener = TcpListener::bind(bind).await.map_err(|e| io::Error::new(e.kind(), format!("{service}: {bind}: {e}")))?;
    let addr = listener.local_addr()?;
    let task = TaskGuard::spawn(async move {
        loop {
            let socket = match listener.accept().await {
                Ok((s, _)) => s,
                Err(_) => {
                    // Out of descriptors, most likely: do not spin.
                    tokio::time::sleep(Duration::from_millis(100)).await;
                    continue;
                }
            };
            let _ = socket.set_nodelay(true);
            let request = OpenRequest::Tcp { service: service.clone(), socket, on_accept: Vec::new(), on_refuse: Vec::new() };
            // A full queue closes the connection at once: the client sees a refusal, not a hang.
            if tx.try_send(request).is_err() && tx.is_closed() {
                return;
            }
        }
    });
    Ok((addr, task))
}

/// A loopback UDP port for `service`. Every local sender address is one flow.
pub async fn udp(bind: SocketAddr, service: String, tx: mpsc::Sender<OpenRequest>) -> io::Result<(SocketAddr, TaskGuard<()>)> {
    loopback_only(bind)?;
    let socket = Arc::new(UdpSocket::bind(bind).await.map_err(|e| io::Error::new(e.kind(), format!("{service}: {bind}: {e}")))?);
    let addr = socket.local_addr()?;
    let task = TaskGuard::spawn(async move {
        let mut flows: HashMap<SocketAddr, mpsc::Sender<Vec<u8>>> = HashMap::new();
        let mut buf = vec![0u8; MAX_PAYLOAD + 1];
        loop {
            let (n, peer) = match socket.recv_from(&mut buf).await {
                Ok(r) => r,
                Err(_) => {
                    tokio::time::sleep(Duration::from_millis(50)).await;
                    continue;
                }
            };
            if n > MAX_PAYLOAD {
                continue;
            }
            let datagram = buf[..n].to_vec();
            let datagram = match flows.get(&peer) {
                Some(flow) => match flow.try_send(datagram) {
                    Ok(()) => continue,
                    // The flow's queue is full: UDP drops.
                    Err(mpsc::error::TrySendError::Full(_)) => continue,
                    // The flow ended (idle, or its session did): this datagram starts a new one.
                    Err(mpsc::error::TrySendError::Closed(d)) => d,
                },
                None => datagram,
            };
            flows.retain(|_, f| !f.is_closed());
            if flows.len() >= UDP_FLOWS {
                continue;
            }
            let (flow_tx, from_client) = mpsc::channel(UDP_FLOW_QUEUE);
            let _ = flow_tx.try_send(datagram);
            let request =
                OpenRequest::Udp { service: service.clone(), from_client, reply: UdpReply { socket: socket.clone(), peer } };
            match tx.try_send(request) {
                Ok(()) => {
                    flows.insert(peer, flow_tx);
                }
                Err(mpsc::error::TrySendError::Closed(_)) => return,
                Err(mpsc::error::TrySendError::Full(_)) => {}
            }
        }
    });
    Ok((addr, task))
}

// ---- SOCKS5 ---------------------------------------------------------------------------

/// The host-name suffix of the channel named `name`: `db.<name>.wrap.internal`.
pub fn suffix(name: &str) -> String {
    format!("{name}.wrap.internal")
}

/// The service a host name stands for: the name itself or `<service>.<suffix>`.
pub fn service_of_host(host: &str, suffix: &str, services: &HashSet<String>) -> Option<String> {
    let host = host.trim_end_matches('.').to_ascii_lowercase();
    let service = match host.strip_suffix(suffix) {
        Some(rest) => rest.strip_suffix('.')?,
        None => host.as_str(),
    };
    services.contains(service).then(|| service.to_string())
}

fn socks_reply(code: u8) -> Vec<u8> {
    vec![5, code, 0, 1, 0, 0, 0, 0, 0, 0]
}

/// Read a SOCKS5 greeting and CONNECT request. Returns the requested host name, or the reply
/// code to refuse with.
async fn socks_request(socket: &mut TcpStream) -> io::Result<Result<String, u8>> {
    let mut head = [0u8; 2];
    socket.read_exact(&mut head).await?;
    if head[0] != 5 {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "not SOCKS5"));
    }
    let mut methods = vec![0u8; head[1] as usize];
    socket.read_exact(&mut methods).await?;
    if !methods.contains(&0) {
        socket.write_all(&[5, 0xff]).await?;
        return Err(io::Error::new(io::ErrorKind::InvalidData, "no acceptable SOCKS method"));
    }
    socket.write_all(&[5, 0]).await?;
    let mut request = [0u8; 4];
    socket.read_exact(&mut request).await?;
    if request[0] != 5 {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "not SOCKS5"));
    }
    let host = match request[3] {
        3 => {
            let mut len = [0u8; 1];
            socket.read_exact(&mut len).await?;
            let mut name = vec![0u8; len[0] as usize];
            socket.read_exact(&mut name).await?;
            Some(String::from_utf8_lossy(&name).into_owned())
        }
        // An address instead of a name: read it off the wire, then refuse. A service is asked
        // for by name; an address would be a request to reach something the provider did not
        // offer.
        1 => {
            socket.read_exact(&mut [0u8; 4]).await?;
            None
        }
        4 => {
            socket.read_exact(&mut [0u8; 16]).await?;
            None
        }
        _ => return Ok(Err(8)),
    };
    socket.read_exact(&mut [0u8; 2]).await?;
    if request[1] != 1 {
        return Ok(Err(7)); // only CONNECT
    }
    Ok(host.ok_or(8))
}

/// One SOCKS5 port for every TCP service in `services`.
pub async fn socks(
    bind: SocketAddr,
    suffix: String,
    services: HashSet<String>,
    tx: mpsc::Sender<OpenRequest>,
) -> io::Result<(SocketAddr, TaskGuard<()>)> {
    loopback_only(bind)?;
    let listener = TcpListener::bind(bind).await.map_err(|e| io::Error::new(e.kind(), format!("socks: {bind}: {e}")))?;
    let addr = listener.local_addr()?;
    let services = Arc::new(services);
    let suffix: Arc<str> = Arc::from(suffix);
    let slots = Arc::new(tokio::sync::Semaphore::new(QUEUE));
    let task = TaskGuard::spawn(async move {
        loop {
            let mut socket = match listener.accept().await {
                Ok((s, _)) => s,
                Err(_) => {
                    tokio::time::sleep(Duration::from_millis(100)).await;
                    continue;
                }
            };
            let Ok(slot) = slots.clone().try_acquire_owned() else { continue };
            let (services, suffix, tx) = (services.clone(), suffix.clone(), tx.clone());
            tokio::spawn(crate::task_guard::tracked(async move {
                let _slot = slot;
                let host = match tokio::time::timeout(SOCKS_HANDSHAKE, socks_request(&mut socket)).await {
                    Ok(Ok(Ok(host))) => host,
                    Ok(Ok(Err(code))) => {
                        let _ = socket.write_all(&socks_reply(code)).await;
                        return;
                    }
                    _ => return,
                };
                let Some(service) = service_of_host(&host, &suffix, &services) else {
                    let _ = socket.write_all(&socks_reply(4)).await; // host unreachable
                    return;
                };
                let _ = socket.set_nodelay(true);
                let request = OpenRequest::Tcp { service, socket, on_accept: socks_reply(0), on_refuse: socks_reply(5) };
                let _ = tx.try_send(request);
            }));
        }
    });
    Ok((addr, task))
}

/// A proxy auto-config file that sends the channel's names to the SOCKS port and everything
/// else directly.
pub fn pac(socks: SocketAddr, suffix: &str) -> String {
    format!(
        "function FindProxyForURL(url, host) {{\n  if (dnsDomainIs(host, \".{suffix}\")) {{\n    return \"SOCKS5 {socks}\";\n  }}\n  return \"DIRECT\";\n}}\n"
    )
}

// ---- the hosts file -------------------------------------------------------------------

/// The hosts file of this system, or the one `CT_WRAP_HOSTS_FILE` names.
pub fn hosts_path() -> std::path::PathBuf {
    match std::env::var_os("CT_WRAP_HOSTS_FILE") {
        Some(p) if !p.is_empty() => p.into(),
        _ if cfg!(windows) => r"C:\Windows\System32\drivers\etc\hosts".into(),
        _ => "/etc/hosts".into(),
    }
}

fn markers(name: &str) -> (String, String) {
    (format!("# ct-wrap begin {name}"), format!("# ct-wrap end {name}"))
}

/// `text` without the block of the channel `name`.
pub fn without_block(text: &str, name: &str) -> String {
    let (begin, end) = markers(name);
    let mut out = String::with_capacity(text.len());
    let mut inside = false;
    for line in text.split_inclusive('\n') {
        let bare = line.trim_end_matches(['\n', '\r']);
        if bare == begin {
            inside = true;
        } else if inside && bare == end {
            inside = false;
        } else if !inside {
            out.push_str(line);
        }
    }
    out
}

/// `text` with the block of the channel `name` replaced by one that names `hosts` on
/// 127.0.0.1.
pub fn with_block(text: &str, name: &str, hosts: &[String]) -> String {
    let (begin, end) = markers(name);
    let mut out = without_block(text, name);
    if !out.is_empty() && !out.ends_with('\n') {
        out.push('\n');
    }
    out.push_str(&begin);
    out.push('\n');
    for host in hosts {
        out.push_str(&format!("127.0.0.1 {host}\n"));
    }
    out.push_str(&end);
    out.push('\n');
    out
}

fn rewrite(path: &Path, backup: &Path, change: impl Fn(&str) -> String) -> io::Result<bool> {
    let original = std::fs::read_to_string(path).map_err(|e| io::Error::new(e.kind(), format!("{}: {e}", path.display())))?;
    let wanted = change(&original);
    if wanted == original {
        return Ok(false);
    }
    std::fs::write(backup, &original)?;
    // In place, not by rename: the hosts file is often a bind mount, and a rename would
    // replace the mount point's name instead of the file's content.
    let written = std::fs::write(path, &wanted).and_then(|()| std::fs::read_to_string(path));
    match written {
        Ok(now) if now == wanted => Ok(true),
        other => {
            // Whatever is there now is neither state: put the original back.
            let restored = std::fs::write(path, &original);
            let why = match other {
                Err(e) => e.to_string(),
                Ok(_) => "the file does not read back as written".to_string(),
            };
            Err(io::Error::other(match restored {
                Ok(()) => format!("{}: {why}; the previous content was restored", path.display()),
                Err(e) => format!("{}: {why}; restoring failed too ({e}), the previous content is in {}", path.display(), backup.display()),
            }))
        }
    }
}

/// Add (or replace) the block of the channel `name` in the hosts file at `path`. `backup`
/// receives the previous content first. On any failure the previous content is put back.
pub fn hosts_add(path: &Path, backup: &Path, name: &str, hosts: &[String]) -> io::Result<bool> {
    rewrite(path, backup, |text| with_block(text, name, hosts))
}

/// Remove the block of the channel `name` from the hosts file at `path`.
pub fn hosts_remove(path: &Path, backup: &Path, name: &str) -> io::Result<bool> {
    rewrite(path, backup, |text| without_block(text, name))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn services() -> HashSet<String> {
        ["db".to_string(), "web".to_string()].into_iter().collect()
    }

    #[test]
    fn a_host_name_maps_to_a_service_only_if_it_names_one() {
        let s = services();
        let sfx = suffix("lab");
        assert_eq!(service_of_host("db", &sfx, &s).as_deref(), Some("db"));
        assert_eq!(service_of_host("DB.lab.wrap.internal.", &sfx, &s).as_deref(), Some("db"));
        assert_eq!(service_of_host("x.lab.wrap.internal", &sfx, &s), None);
        assert_eq!(service_of_host("db.other.wrap.internal", &sfx, &s), None);
        assert_eq!(service_of_host("dblab.wrap.internal", &sfx, &s), None, "the dot before the suffix is required");
        assert_eq!(service_of_host("example.org", &sfx, &s), None);
    }

    #[test]
    fn the_pac_file_sends_only_the_channels_names_to_socks() {
        let text = pac("127.0.0.1:1080".parse().unwrap(), &suffix("lab"));
        assert!(text.contains("dnsDomainIs(host, \".lab.wrap.internal\")"));
        assert!(text.contains("SOCKS5 127.0.0.1:1080"));
        assert!(text.contains("return \"DIRECT\""));
    }

    #[test]
    fn the_hosts_block_is_added_replaced_and_removed_without_touching_anything_else() {
        let original = "127.0.0.1 localhost\n# a comment\n10.0.0.1 nas";
        let once = with_block(original, "lab", &["db.lab.wrap.internal".into()]);
        assert_eq!(
            once,
            "127.0.0.1 localhost\n# a comment\n10.0.0.1 nas\n# ct-wrap begin lab\n127.0.0.1 db.lab.wrap.internal\n# ct-wrap end lab\n"
        );
        let twice = with_block(&once, "lab", &["db.lab.wrap.internal".into(), "web.lab.wrap.internal".into()]);
        assert_eq!(twice.matches("ct-wrap begin lab").count(), 1);
        assert!(twice.contains("web.lab.wrap.internal"));
        let other = with_block(&twice, "prod", &["db.prod.wrap.internal".into()]);
        let removed = without_block(&other, "lab");
        assert!(!removed.contains("lab.wrap.internal") && removed.contains("db.prod.wrap.internal"));
        assert_eq!(without_block(&without_block(&other, "lab"), "prod"), "127.0.0.1 localhost\n# a comment\n10.0.0.1 nas\n");
        assert_eq!(without_block(original, "lab"), original, "nothing to remove: nothing changes");
    }

    #[test]
    fn a_hosts_file_that_cannot_be_written_is_left_as_it_was() {
        let tmp = tempfile::tempdir().unwrap();
        let (path, backup) = (tmp.path().join("hosts"), tmp.path().join("hosts.backup"));
        std::fs::write(&path, "127.0.0.1 localhost\n").unwrap();
        assert!(hosts_add(&path, &backup, "lab", &["db.lab.wrap.internal".into()]).unwrap());
        assert!(!hosts_add(&path, &backup, "lab", &["db.lab.wrap.internal".into()]).unwrap(), "already there");
        assert_eq!(std::fs::read_to_string(&backup).unwrap(), "127.0.0.1 localhost\n");
        assert!(hosts_remove(&path, &backup, "lab").unwrap());
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "127.0.0.1 localhost\n");
        // No hosts file at all: an error that names it, and nothing created.
        let missing = tmp.path().join("nope");
        assert!(hosts_add(&missing, &backup, "lab", &[]).unwrap_err().to_string().contains("nope"));
        assert!(!missing.exists());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            // Not writable (and not root): refused, content unchanged.
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o444)).unwrap();
            if std::fs::OpenOptions::new().write(true).open(&path).is_err() {
                assert!(hosts_add(&path, &backup, "lab", &["db.lab.wrap.internal".into()]).is_err());
                assert_eq!(std::fs::read_to_string(&path).unwrap(), "127.0.0.1 localhost\n");
            }
        }
    }

    #[tokio::test]
    async fn an_entrance_refuses_a_non_loopback_address() {
        let (tx, _rx) = mpsc::channel(1);
        let err = tcp("0.0.0.0:0".parse().unwrap(), "db".into(), tx.clone()).await.err().unwrap();
        assert!(err.to_string().contains("loopback"));
        assert!(udp("0.0.0.0:0".parse().unwrap(), "db".into(), tx.clone()).await.is_err());
        assert!(socks("0.0.0.0:0".parse().unwrap(), suffix("lab"), services(), tx).await.is_err());
    }

    #[tokio::test]
    async fn socks_hands_over_a_named_service_and_refuses_addresses_and_strangers() {
        let (tx, mut rx) = mpsc::channel(8);
        let (addr, _task) = socks("127.0.0.1:0".parse().unwrap(), suffix("lab"), services(), tx).await.unwrap();
        // A known name.
        let mut c = TcpStream::connect(addr).await.unwrap();
        c.write_all(&[5, 1, 0]).await.unwrap();
        let mut method = [0u8; 2];
        c.read_exact(&mut method).await.unwrap();
        assert_eq!(method, [5, 0]);
        let name = b"db.lab.wrap.internal";
        let mut req = vec![5, 1, 0, 3, name.len() as u8];
        req.extend_from_slice(name);
        req.extend_from_slice(&5432u16.to_be_bytes());
        c.write_all(&req).await.unwrap();
        match tokio::time::timeout(Duration::from_secs(5), rx.recv()).await.unwrap().unwrap() {
            OpenRequest::Tcp { service, on_accept, on_refuse, .. } => {
                assert_eq!(service, "db");
                assert_eq!(on_accept[1], 0);
                assert_eq!(on_refuse[1], 5);
            }
            _ => panic!("not a TCP request"),
        }
        // An unknown name, and an address.
        for (req, code) in [
            ([&[5u8, 1, 0, 3, 11][..], b"example.org", &[0, 80]].concat(), 4u8),
            (vec![5, 1, 0, 1, 10, 0, 0, 1, 0, 80], 8),
        ] {
            let mut c = TcpStream::connect(addr).await.unwrap();
            c.write_all(&[5, 1, 0]).await.unwrap();
            c.read_exact(&mut method).await.unwrap();
            c.write_all(&req).await.unwrap();
            let mut reply = [0u8; 10];
            c.read_exact(&mut reply).await.unwrap();
            assert_eq!(reply[1], code);
        }
        assert!(rx.try_recv().is_err(), "nothing else was handed over");
    }
}
