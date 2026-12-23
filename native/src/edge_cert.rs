//! Fetching the edge's trust root from `CT_AGENT_EDGE_CERT_URL` (`GET <url>/pki/ca`) -- F22.
//!
//! The certificate this returns is the ONLY trust anchor the agent dials the edge with, so the
//! fetch is held to more than "got some bytes": the URL must be `https`. Excepted are a host on the
//! same machine or local network (loopback; a container name such as `control-plane`; a private
//! address), which is how an agent next to a self-hosted control plane is set up and which gets a
//! warning unless it is loopback, and the explicit opt-out [`INSECURE_ENV`]. A redirect may not leave the origin or leave
//! https (the shared client's policy, see `http.rs`), the body is capped, and it must parse as an
//! X.509 certificate. `CT_AGENT_EDGE_CERT_SHA256` additionally pins the DER's SHA-256 for setups
//! that can distribute a fingerprint out of band.

use sha2::{Digest as _, Sha256};

/// `1`/`true`: allow a plain-http `CT_AGENT_EDGE_CERT_URL` to a non-loopback host (a lab).
pub const INSECURE_ENV: &str = "CT_AGENT_EDGE_CERT_INSECURE";
/// 64 hex: the SHA-256 the fetched certificate's DER must have.
pub const PIN_ENV: &str = "CT_AGENT_EDGE_CERT_SHA256";
/// A CA certificate is a few hundred bytes to a few KiB; anything bigger is not one.
pub const MAX_CERT_BYTES: usize = 16 * 1024;

/// How a plain-http host is treated: loopback never leaves the machine; a name without a dot (a
/// container or compose service name) or a private address stays on the local network.
#[derive(Debug, PartialEq, Eq)]
enum Reach {
    Loopback,
    Local,
    Public,
}

fn reach(host: &str) -> Reach {
    use std::net::IpAddr;
    if host.eq_ignore_ascii_case("localhost") {
        return Reach::Loopback;
    }
    match host.parse::<IpAddr>() {
        Ok(ip) if ip.is_loopback() => Reach::Loopback,
        Ok(IpAddr::V4(v4)) if v4.is_private() || v4.is_link_local() => Reach::Local,
        // fc00::/7 and fe80::/10
        Ok(IpAddr::V6(v6)) if (v6.segments()[0] & 0xfe00) == 0xfc00 || (v6.segments()[0] & 0xffc0) == 0xfe80 => Reach::Local,
        Ok(_) => Reach::Public,
        Err(_) if !host.is_empty() && !host.contains('.') => Reach::Local,
        Err(_) => Reach::Public,
    }
}

/// The URL a certificate may be fetched from; `Ok(Some(_))` carries a warning to print. Pure.
pub fn check_url(url: &str, allow_insecure: bool) -> Result<Option<String>, String> {
    let bad = |why: &str| {
        format!(
            "CT_AGENT_EDGE_CERT_URL {url:?} {why}: the edge trust root must come over https (set {INSECURE_ENV}=1 \
             only for a lab, or put the certificate on the shared volume instead)"
        )
    };
    let parsed = reqwest::Url::parse(url.trim()).map_err(|_| bad("is not a URL"))?;
    match parsed.scheme() {
        "https" => Ok(None),
        "http" => match reach(parsed.host_str().unwrap_or("").trim_matches(['[', ']'])) {
            Reach::Loopback => Ok(None),
            Reach::Local => Ok(Some(format!(
                "WARNING: the edge trust root is fetched over plain http from {url:?}; whoever controls that local \
                 network can replace it. Use https, or pin it with {PIN_ENV}"
            ))),
            Reach::Public if allow_insecure => Ok(Some(format!(
                "WARNING: {INSECURE_ENV} is on, the edge trust root is fetched over plain http from {url:?}"
            ))),
            Reach::Public => Err(bad("is plain http to a public host")),
        },
        _ => Err(bad("is not an http(s) URL")),
    }
}

/// A fetched body is accepted as the edge certificate only if it is a DER certificate (and, with a
/// pin, the pinned one). Pure.
pub fn check_body(der: &[u8], pin: Option<&[u8; 32]>) -> Result<(), String> {
    if der.is_empty() || der.len() > MAX_CERT_BYTES {
        return Err(format!("the edge certificate is {} bytes (expected 1..={MAX_CERT_BYTES})", der.len()));
    }
    if der[0] != 0x30 || x509_parser::parse_x509_certificate(der).map(|(rest, _)| !rest.is_empty()).unwrap_or(true) {
        return Err("the answer is not a DER X.509 certificate".to_string());
    }
    if let Some(pin) = pin {
        let got: [u8; 32] = Sha256::digest(der).into();
        if &got != pin {
            return Err(format!("the edge certificate's SHA-256 is {}, not the pinned {PIN_ENV}", crate::codec::hex_encode(&got)));
        }
    }
    Ok(())
}

/// `CT_AGENT_EDGE_CERT_SHA256`, parsed; a set but malformed value is an error (never "no pin").
pub fn pin_from(value: Option<&str>) -> Result<Option<[u8; 32]>, String> {
    match value.map(str::trim).filter(|v| !v.is_empty()) {
        None => Ok(None),
        Some(v) => crate::codec::hex_decode::<32>(v)
            .map(Some)
            .ok_or_else(|| format!("{PIN_ENV} must be 64 hex characters (the SHA-256 of the DER certificate)")),
    }
}

/// Fetch and check the edge certificate from the control plane at `base`.
pub async fn fetch(base: &str) -> Result<Vec<u8>, String> {
    let allow = crate::envflag::env_flag(INSECURE_ENV, false);
    let warning = check_url(base, allow)?;
    let pin = pin_from(std::env::var(PIN_ENV).ok().as_deref())?;
    // A pinned certificate cannot be replaced on the way, however it is fetched.
    if let Some(w) = warning.filter(|_| pin.is_none()) {
        eprintln!("ct-agent: {w}");
    }
    let url = format!("{}/pki/ca", base.trim().trim_end_matches('/'));
    // The shared client follows only same-origin redirects that never leave https (http.rs).
    let mut resp = crate::http::shared().get(&url).send().await.map_err(|e| format!("GET {url}: {e}"))?;
    if !resp.status().is_success() {
        return Err(format!("GET {url}: HTTP {}", resp.status()));
    }
    let mut body = Vec::new();
    while let Some(chunk) = resp.chunk().await.map_err(|e| format!("GET {url}: reading the body: {e}"))? {
        if body.len() + chunk.len() > MAX_CERT_BYTES {
            return Err(format!("GET {url}: the answer is larger than {MAX_CERT_BYTES} bytes -- not a certificate"));
        }
        body.extend_from_slice(&chunk);
    }
    check_body(&body, pin.as_ref())?;
    Ok(body)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_public_host_needs_https_or_the_opt_out() {
        assert_eq!(check_url("https://cp.example", false), Ok(None));
        for u in ["http://cp.example", "http://203.0.113.7:8090", "http://[2001:db8::1]:8090", "http://10.example.org"] {
            let err = check_url(u, false).unwrap_err();
            assert!(err.contains(INSECURE_ENV) && err.contains("https"), "{u}: {err}");
            assert!(matches!(check_url(u, true), Ok(Some(_))), "{u}: the opt-out warns");
        }
        assert!(check_url("ftp://cp.example", true).is_err() && check_url("not a url", true).is_err());
    }

    /// Agents next to a self-hosted control plane fetch from `http://control-plane:8090` over the
    /// container network. An update must not stop them.
    #[test]
    fn the_local_network_keeps_working_over_http_with_a_warning() {
        for u in ["http://127.0.0.1:8080", "http://localhost:8080/", "http://[::1]:8080"] {
            assert_eq!(check_url(u, false), Ok(None), "{u}: never leaves the machine");
        }
        for u in ["http://control-plane:8090", "http://192.168.1.5:8090", "http://10.0.0.2", "http://[fd00::1]:8090"] {
            assert!(matches!(check_url(u, false), Ok(Some(w)) if w.contains(PIN_ENV)), "{u}");
        }
    }

    #[test]
    fn the_body_must_be_a_der_certificate_of_sane_size_and_match_the_pin() {
        let cert = rcgen::generate_simple_self_signed(vec!["edge.example".to_string()]).unwrap();
        let der = cert.cert.der().to_vec();
        assert!(check_body(&der, None).is_ok());
        let pin: [u8; 32] = Sha256::digest(&der).into();
        assert!(check_body(&der, Some(&pin)).is_ok());
        assert!(check_body(&der, Some(&[0u8; 32])).unwrap_err().contains(PIN_ENV));
        assert!(check_body(b"", None).is_err());
        assert!(check_body(b"-----BEGIN CERTIFICATE-----", None).is_err(), "PEM text is not DER");
        assert!(check_body(&[0x30, 0x03, 0x02, 0x01, 0x01], None).is_err(), "valid DER, not a certificate");
        assert!(check_body(&vec![0x30; MAX_CERT_BYTES + 1], None).is_err(), "oversized");
        let mut trailing = der.clone();
        trailing.push(0);
        assert!(check_body(&trailing, None).is_err(), "trailing bytes");
    }

    #[test]
    fn a_malformed_pin_is_an_error_never_no_pin() {
        assert_eq!(pin_from(None), Ok(None));
        assert_eq!(pin_from(Some("  ")), Ok(None));
        assert!(pin_from(Some("abcd")).is_err());
        assert_eq!(pin_from(Some(&"ab".repeat(32))), Ok(Some([0xab; 32])));
    }

    /// The fetch itself against a loopback server: an oversized answer is cut off, a certificate
    /// is returned, a non-certificate refused.
    #[tokio::test]
    async fn fetch_reads_a_certificate_and_refuses_oversize_and_junk() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let cert = rcgen::generate_simple_self_signed(vec!["edge.example".to_string()]).unwrap();
        let good = cert.cert.der().to_vec();
        for (body, ok) in [(good.clone(), true), (vec![0x30; MAX_CERT_BYTES * 2], false), (b"<html>no</html>".to_vec(), false)] {
            let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = l.local_addr().unwrap();
            let served = body.clone();
            tokio::spawn(async move {
                let (mut s, _) = l.accept().await.unwrap();
                let mut buf = [0u8; 2048];
                let _ = s.read(&mut buf).await;
                let head = format!("HTTP/1.1 200 OK\r\ncontent-length: {}\r\nconnection: close\r\n\r\n", served.len());
                let _ = s.write_all(head.as_bytes()).await;
                let _ = s.write_all(&served).await;
            });
            let got = fetch(&format!("http://{addr}")).await;
            assert_eq!(got.is_ok(), ok, "{got:?}");
            if ok {
                assert_eq!(got.unwrap(), good);
            }
        }
    }
}
