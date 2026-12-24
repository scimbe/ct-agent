//! The thin client the topology commands use to talk to a control plane.
//!
//! It knows how to *send* and how to *distrust the answer*; it knows no route. What a route
//! means, which signature a request needs and what the answer must contain belong to the
//! packages that call it (AP-15, AP-16), against the message types of `ct_topology` and the
//! routes as they are when those packages are built.
//!
//! * **HTTPS only.** `http://` is accepted for a loopback host and nowhere else
//!   ([`check_base_url`]: the same exception `edge_cert` makes, without its "local network"
//!   middle step). No user name, query or fragment in the base.
//! * **A limit on everything.** Every request has a deadline that covers connecting, sending
//!   and reading the *whole* body (a server that answers its headers and then stalls ends at
//!   the deadline); every answer has a size limit, checked against `Content-Length` and again
//!   while reading, so that a server that lies about it is stopped too. Errors are read up to
//!   [`MAX_ERROR_BODY`] only.
//! * **The answer is untrusted.** A redirect is an error (nothing is followed and no request
//!   body is re-sent). Text the server sends is never shown raw: control characters are
//!   removed and it is cut short, and it is labelled as the server's when printed.
//!   [`Reply::json`] fails closed on anything that does not decode.
//! * **No retries.** One call is one request. What a failure means for the next attempt is
//!   [`ClientError::class`]; how long to wait is [`Backoff`], which grows to five minutes,
//!   spreads callers out, and honours `Retry-After` up to that same limit.
//!
//! One process-wide TLS policy: like the other control-plane clients of this agent, it refuses to open a connection if
//! the process default provider is not the one of this build.

use std::fmt;
use std::time::Duration;

use rand::RngCore;
use serde::de::DeserializeOwned;

/// Default deadline of a request.
pub const DEFAULT_TIMEOUT: Duration = Duration::from_secs(15);
/// The longest deadline a caller can ask for (a long poll of 25 s fits with room).
pub const MAX_TIMEOUT: Duration = Duration::from_secs(60);
/// Bound on connecting (TCP and TLS).
pub const CONNECT_TIMEOUT: Duration = Duration::from_secs(8);
/// Default size limit of an answer.
pub const DEFAULT_MAX_BODY: usize = 1 << 20;
/// The largest limit a caller can ask for.
pub const MAX_BODY_CEILING: usize = 8 << 20;
/// How much of an error answer is read; the rest is dropped unread.
pub const MAX_ERROR_BODY: usize = 4 << 10;
/// Longest wait [`Backoff`] ever returns, and the most of a `Retry-After` it honours.
pub const MAX_BACKOFF: Duration = Duration::from_secs(300);
/// Longest base URL accepted.
const MAX_URL_LEN: usize = 2048;
/// Longest piece of server text kept for display.
const MAX_SERVER_TEXT: usize = 120;

// ---- the address ------------------------------------------------------------------------

/// Why a base URL or a path is refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UrlError {
    /// Not a URL, too long, or without a host.
    Invalid,
    /// `http://` to a host that is not this machine.
    NotHttps,
    /// A scheme other than `https` (or `http` on loopback).
    Scheme,
    /// A user name or password in the URL.
    Credentials,
    /// A query or fragment in a base URL.
    Extras,
    /// A request path with a character, a `..` or an empty segment it may not have.
    Path,
}

impl fmt::Display for UrlError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            UrlError::Invalid => "the control plane address is not a usable URL",
            UrlError::NotHttps => "the control plane address must be https:// (plain http is accepted for this machine only)",
            UrlError::Scheme => "the control plane address must be an https:// URL",
            UrlError::Credentials => "the control plane address must not carry a user name or password",
            UrlError::Extras => "the control plane address must not have a query or a fragment",
            UrlError::Path => "the request path is not one this client sends",
        })
    }
}

impl std::error::Error for UrlError {}

/// Whether a URL host (as the URL parser normalises it: `127.1` is already `127.0.0.1`, an IPv6
/// address still has its brackets) is this machine. A name is trusted only if it is `localhost`;
/// `127.0.0.1.example.com` is a domain and is not.
fn is_loopback(host: &str) -> bool {
    host.eq_ignore_ascii_case("localhost") || host.trim_matches(['[', ']']).parse::<std::net::IpAddr>().is_ok_and(|ip| ip.is_loopback())
}

/// The policy for the address of a control plane. Pure: no name is resolved, nothing is sent.
///
/// `https://host[:port][/prefix]` is accepted. `http://` only where the host is `localhost` or
/// a loopback address (a test, a control plane on this machine). The returned URL has no
/// trailing slash in its path.
pub fn check_base_url(input: &str) -> Result<reqwest::Url, UrlError> {
    let input = input.trim();
    if input.is_empty() || input.len() > MAX_URL_LEN || input.chars().any(|c| c.is_control()) {
        return Err(UrlError::Invalid);
    }
    let mut url = reqwest::Url::parse(input).map_err(|_| UrlError::Invalid)?;
    let host = url.host_str().ok_or(UrlError::Invalid)?;
    match url.scheme() {
        "https" => {}
        "http" if is_loopback(host) => {}
        "http" => return Err(UrlError::NotHttps),
        _ => return Err(UrlError::Scheme),
    }
    if !url.username().is_empty() || url.password().is_some() {
        return Err(UrlError::Credentials);
    }
    if url.query().is_some() || url.fragment().is_some() {
        return Err(UrlError::Extras);
    }
    let path = url.path().trim_end_matches('/').to_string();
    url.set_path(&path);
    Ok(url)
}

/// A request path (and optional query) this client sends: starts with `/`, only the characters
/// of the ids and keywords the routes use, no empty or `..` segment, no fragment.
pub fn check_path(path: &str) -> Result<(), UrlError> {
    let (route, query) = match path.split_once('?') {
        Some((r, q)) => (r, Some(q)),
        None => (path, None),
    };
    let route_ok = route.starts_with('/')
        && route.len() <= 512
        && route.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'/' | b'-' | b'_' | b'.'))
        && route[1..].split('/').all(|seg| !seg.is_empty() && seg != "." && seg != "..");
    let query_ok = query.is_none_or(|q| q.len() <= 256 && q.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'=' | b'&')));
    if route_ok && query_ok {
        Ok(())
    } else {
        Err(UrlError::Path)
    }
}

// ---- errors -----------------------------------------------------------------------------

/// What the caller should do about a failure.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Class {
    /// The server or the network may be fine in a moment: try again, after [`Backoff`].
    Transient,
    /// The server understood and said no (a 4xx). The same request gets the same answer; do not
    /// repeat it unchanged.
    Refused,
    /// The server answered in a way no honest one does (wrong size, redirect, not decodable).
    /// Treat it as an event worth reporting; retry slowly if at all.
    Misbehaved,
}

/// What a server said about a refusal, cleaned for display.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ServerSaid {
    /// Its `code`, if it is a short token of `a-z`, `0-9`, `_`, `-`.
    pub code: Option<String>,
    /// Its `message`, with control characters removed and cut to a short line.
    pub message: Option<String>,
}

/// A failed call.
#[derive(Debug)]
pub enum ClientError {
    /// The address or path is refused before anything is sent.
    Url(UrlError),
    /// No (complete) answer: connect, TLS, deadline, reset. The text is the transport's own, with
    /// the URL removed.
    Transport(String),
    /// A redirect (or other 3xx) came back. It was not followed.
    Redirected(u16),
    /// The answer was larger than the limit of the call.
    TooLarge { limit: usize },
    /// A non-2xx status.
    Status { status: u16, said: ServerSaid, retry_after: Option<Duration> },
    /// A 2xx answer that does not decode as what the call expects.
    BadAnswer(&'static str),
    /// The process-wide TLS provider is not the one of this build.
    TlsPolicy,
}

impl ClientError {
    /// What to do next. See [`Class`].
    pub fn class(&self) -> Class {
        match self {
            ClientError::Transport(_) | ClientError::TlsPolicy => Class::Transient,
            ClientError::Status { status, .. } => match status {
                408 | 425 | 429 | 500 | 502 | 503 | 504 => Class::Transient,
                _ => Class::Refused,
            },
            ClientError::Url(_) => Class::Refused,
            ClientError::Redirected(_) | ClientError::TooLarge { .. } | ClientError::BadAnswer(_) => Class::Misbehaved,
        }
    }

    /// The `Retry-After` the server sent, if it sent one (already limited to [`MAX_BACKOFF`]).
    pub fn retry_after(&self) -> Option<Duration> {
        match self {
            ClientError::Status { retry_after, .. } => *retry_after,
            _ => None,
        }
    }
}

impl fmt::Display for ClientError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ClientError::Url(e) => write!(f, "{e}"),
            ClientError::Transport(e) => write!(f, "no answer from the control plane: {e}"),
            ClientError::Redirected(s) => write!(f, "the control plane answered with a redirect ({s}); not followed"),
            ClientError::TooLarge { limit } => write!(f, "the control plane's answer is larger than the {limit}-byte limit; dropped"),
            ClientError::Status { status, said, .. } => {
                write!(f, "the control plane answered {status}")?;
                if let Some(code) = &said.code {
                    write!(f, ", code {code}")?;
                }
                if let Some(message) = &said.message {
                    write!(f, "; it says: \"{message}\"")?;
                }
                Ok(())
            }
            ClientError::BadAnswer(what) => write!(f, "the control plane's answer is not usable: {what}"),
            ClientError::TlsPolicy => f.write_str("the process-wide TLS provider is not the one of this build; refusing to open a connection"),
        }
    }
}

impl std::error::Error for ClientError {}

/// Server text made safe to print: only printable characters, at most [`MAX_SERVER_TEXT`] of them.
pub fn clean_server_text(text: &str) -> String {
    text.chars().filter(|c| !c.is_control() && !matches!(c, '\u{200b}'..='\u{200f}' | '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}' | '\u{feff}')).take(MAX_SERVER_TEXT).collect()
}

fn said_by(body: &[u8]) -> ServerSaid {
    let Ok(value) = serde_json::from_slice::<serde_json::Value>(body) else { return ServerSaid::default() };
    let code = value
        .get("code")
        .and_then(|v| v.as_str())
        .filter(|c| !c.is_empty() && c.len() <= 48 && c.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_' || b == b'-'))
        .map(str::to_string);
    let message = value.get("message").and_then(|v| v.as_str()).map(clean_server_text).filter(|m| !m.is_empty());
    ServerSaid { code, message }
}

fn retry_after_of(value: Option<&reqwest::header::HeaderValue>) -> Option<Duration> {
    let secs: u64 = value?.to_str().ok()?.trim().parse().ok()?;
    Some(Duration::from_secs(secs).min(MAX_BACKOFF))
}

// ---- request and answer -----------------------------------------------------------------

/// The methods the routes use.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Method {
    Get,
    Post,
    Put,
    Delete,
}

impl Method {
    fn to_reqwest(self) -> reqwest::Method {
        match self {
            Method::Get => reqwest::Method::GET,
            Method::Post => reqwest::Method::POST,
            Method::Put => reqwest::Method::PUT,
            Method::Delete => reqwest::Method::DELETE,
        }
    }
}

/// One request. Its `Debug` shows the method, the path, the *names* of the headers and the size
/// of the body: the values may be a signature or a token, the body a sealed object.
#[derive(Clone)]
pub struct Request {
    pub method: Method,
    /// `/…` with an optional query; see [`check_path`].
    pub path: String,
    /// Extra headers (a signature, a nonce). Names and values are checked by the HTTP layer.
    pub headers: Vec<(String, String)>,
    pub body: Option<Vec<u8>>,
    /// Deadline for the whole call, at most [`MAX_TIMEOUT`].
    pub timeout: Duration,
    /// Size limit of the answer, at most [`MAX_BODY_CEILING`].
    pub max_body: usize,
}

impl fmt::Debug for Request {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Request")
            .field("method", &self.method)
            .field("path", &self.path)
            .field("headers", &self.headers.iter().map(|(name, _)| name.as_str()).collect::<Vec<_>>())
            .field("body_bytes", &self.body.as_ref().map(Vec::len))
            .field("timeout", &self.timeout)
            .field("max_body", &self.max_body)
            .finish()
    }
}

impl Request {
    /// A `GET` with the default limits.
    pub fn get(path: impl Into<String>) -> Self {
        Self { method: Method::Get, path: path.into(), headers: Vec::new(), body: None, timeout: DEFAULT_TIMEOUT, max_body: DEFAULT_MAX_BODY }
    }

    /// A request with a body (sent as `application/json` when it is JSON, see [`Self::json`]).
    pub fn with_body(method: Method, path: impl Into<String>, body: Vec<u8>) -> Self {
        Self { method, path: path.into(), headers: Vec::new(), body: Some(body), timeout: DEFAULT_TIMEOUT, max_body: DEFAULT_MAX_BODY }
    }

    /// A request with a JSON body.
    pub fn json<T: serde::Serialize>(method: Method, path: impl Into<String>, body: &T) -> Result<Self, serde_json::Error> {
        let bytes = serde_json::to_vec(body)?;
        let mut req = Self::with_body(method, path, bytes);
        req.headers.push(("content-type".to_string(), "application/json".to_string()));
        Ok(req)
    }

    /// Set the deadline (clamped to [`MAX_TIMEOUT`]).
    pub fn timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self
    }

    /// Set the answer size limit (clamped to [`MAX_BODY_CEILING`]).
    pub fn max_body(mut self, max_body: usize) -> Self {
        self.max_body = max_body;
        self
    }

    /// Add a header.
    pub fn header(mut self, name: &str, value: &str) -> Self {
        self.headers.push((name.to_string(), value.to_string()));
        self
    }
}

/// A 2xx answer. The bytes are what an untrusted server sent, within the limit. Its `Debug`
/// shows the size, not the bytes.
#[derive(Clone)]
pub struct Reply {
    pub status: u16,
    pub body: Vec<u8>,
}

impl fmt::Debug for Reply {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Reply").field("status", &self.status).field("body_bytes", &self.body.len()).finish()
    }
}

impl Reply {
    /// Decode the body as JSON of type `T`. Anything else is [`ClientError::BadAnswer`].
    pub fn json<T: DeserializeOwned>(&self) -> Result<T, ClientError> {
        serde_json::from_slice(&self.body).map_err(|_| ClientError::BadAnswer("the body is not the JSON this call expects"))
    }
}

/// A control plane to talk to.
#[derive(Debug, Clone)]
pub struct Client {
    base: reqwest::Url,
    http: reqwest::Client,
}

impl Client {
    /// A client for `base_url`, checked by [`check_base_url`].
    pub fn new(base_url: &str) -> Result<Self, ClientError> {
        let base = check_base_url(base_url).map_err(ClientError::Url)?;
        // The process default must be the provider with this build's key-exchange policy; if
        // another one got there first a client built here would silently use it.
        if !ct_common::tls_provider::install_default() {
            return Err(ClientError::TlsPolicy);
        }
        let http = reqwest::Client::builder()
            .connect_timeout(CONNECT_TIMEOUT)
            .timeout(DEFAULT_TIMEOUT)
            .redirect(reqwest::redirect::Policy::none())
            .user_agent(format!("ct-agent/{}", env!("CARGO_PKG_VERSION")))
            .build()
            .map_err(|e| ClientError::Transport(e.without_url().to_string()))?;
        Ok(Self { base, http })
    }

    /// The base URL (no path secrets belong in it; see [`check_base_url`]).
    pub fn base(&self) -> &reqwest::Url {
        &self.base
    }

    /// Send `request` once. Never retries, never follows a redirect.
    pub async fn send(&self, request: Request) -> Result<Reply, ClientError> {
        self.send_dated(request).await.map(|(r, _)| r)
    }

    /// As [`Client::send`], with the time the server says it is (its `Date` header, unix seconds).
    /// That time is a hint to compare the local clock with, never something to rely on.
    pub async fn send_dated(&self, request: Request) -> Result<(Reply, Option<u64>), ClientError> {
        check_path(&request.path).map_err(ClientError::Url)?;
        let timeout = request.timeout.clamp(Duration::from_millis(100), MAX_TIMEOUT);
        let max_body = request.max_body.min(MAX_BODY_CEILING);
        let url = format!("{}{}", self.base.as_str().trim_end_matches('/'), request.path);
        let url = reqwest::Url::parse(&url).map_err(|_| ClientError::Url(UrlError::Path))?;
        // The path cannot move the request to another place; this says so instead of hoping.
        if url.scheme() != self.base.scheme() || url.host_str() != self.base.host_str() || url.port_or_known_default() != self.base.port_or_known_default() {
            return Err(ClientError::Url(UrlError::Path));
        }
        let mut builder = self.http.request(request.method.to_reqwest(), url).timeout(timeout);
        for (name, value) in &request.headers {
            builder = builder.header(name.as_str(), value.as_str());
        }
        if let Some(body) = request.body {
            builder = builder.body(body);
        }
        let mut response = builder.send().await.map_err(|e| ClientError::Transport(e.without_url().to_string()))?;
        let status = response.status().as_u16();
        if (300..400).contains(&status) {
            return Err(ClientError::Redirected(status));
        }
        if !(200..300).contains(&status) {
            let retry_after = retry_after_of(response.headers().get(reqwest::header::RETRY_AFTER));
            // An error answer is read up to a small limit and then dropped: what it says is for
            // display only.
            let body = read_capped(&mut response, MAX_ERROR_BODY).await.unwrap_or_default();
            return Err(ClientError::Status { status, said: said_by(&body), retry_after });
        }
        let dated = response.headers().get(reqwest::header::DATE).and_then(|v| v.to_str().ok()).and_then(parse_http_date);
        let body = read_capped(&mut response, max_body).await?;
        Ok((Reply { status, body }, dated))
    }

    /// `GET path` and decode the answer as JSON.
    pub async fn get_json<T: DeserializeOwned>(&self, path: &str) -> Result<T, ClientError> {
        self.send(Request::get(path)).await?.json()
    }
}

/// `Sun, 06 Nov 1994 08:49:37 GMT` (the only form servers send in `Date`) as unix seconds.
pub fn parse_http_date(s: &str) -> Option<u64> {
    let p: Vec<&str> = s.split_whitespace().collect();
    if p.len() != 6 || p[5] != "GMT" {
        return None;
    }
    let day: i64 = p[1].parse().ok()?;
    let month = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"].iter().position(|m| *m == p[2])? as i64 + 1;
    let year: i64 = p[3].parse().ok()?;
    let t: Vec<i64> = p[4].split(':').map(|x| x.parse().ok()).collect::<Option<Vec<_>>>()?;
    if t.len() != 3 || !(1..=31).contains(&day) || year < 1970 {
        return None;
    }
    // Days from the civil date (Howard Hinnant's algorithm).
    let y = if month <= 2 { year - 1 } else { year };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let doy = (153 * (if month > 2 { month - 3 } else { month + 9 }) + 2) / 5 + day - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146_097 + doe - 719_468;
    u64::try_from(days * 86_400 + t[0] * 3600 + t[1] * 60 + t[2]).ok()
}

/// Read the body, refusing as soon as it is over `limit`: by `Content-Length` before reading,
/// and again while reading, because a header is only a claim.
async fn read_capped(response: &mut reqwest::Response, limit: usize) -> Result<Vec<u8>, ClientError> {
    if response.content_length().is_some_and(|n| n > limit as u64) {
        return Err(ClientError::TooLarge { limit });
    }
    let mut body = Vec::new();
    while let Some(chunk) = response.chunk().await.map_err(|e| ClientError::Transport(e.without_url().to_string()))? {
        if body.len() + chunk.len() > limit {
            return Err(ClientError::TooLarge { limit });
        }
        body.extend_from_slice(&chunk);
    }
    Ok(body)
}

// ---- waiting between attempts -----------------------------------------------------------

/// How long to wait before the next attempt: 1 s, doubling to [`MAX_BACKOFF`], with half of
/// each step random so that many agents that failed together do not return together.
#[derive(Debug, Clone, Default)]
pub struct Backoff {
    attempt: u32,
}

impl Backoff {
    /// A fresh backoff (the next wait is the first step).
    pub fn new() -> Self {
        Self::default()
    }

    /// Call after a success.
    pub fn reset(&mut self) {
        self.attempt = 0;
    }

    /// The wait after one more failure: a value in `[step/2, step]` where `step` is 1 s, 2 s,
    /// 4 s … up to [`MAX_BACKOFF`]. Never shorter than a `Retry-After` of the server (itself
    /// limited to [`MAX_BACKOFF`]).
    pub fn next_delay<R: RngCore>(&mut self, rng: &mut R, retry_after: Option<Duration>) -> Duration {
        let step = Duration::from_secs(1u64 << self.attempt.min(20)).min(MAX_BACKOFF);
        self.attempt = self.attempt.saturating_add(1);
        let half_ms = (step.as_millis() / 2) as u64;
        let jitter = if half_ms == 0 { 0 } else { rng.next_u64() % (half_ms + 1) };
        let own = Duration::from_millis(half_ms + jitter);
        own.max(retry_after.unwrap_or_default().min(MAX_BACKOFF))
    }
}

#[cfg(test)]
mod tests;
