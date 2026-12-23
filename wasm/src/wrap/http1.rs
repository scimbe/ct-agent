//! A minimal HTTP/1.1 client codec without I/O: what the service worker needs to turn a
//! `fetch` of the unchanged web application into bytes on a forward stream and the bytes that
//! come back into a `Response`.
//!
//! One request per stream (`Connection: close`). That keeps the codec small and the failure
//! modes few: no pipelining, no reuse of a connection whose state is unknown, and the end of
//! a response without a length is simply the end of the stream.
//!
//! Everything the peer sends is untrusted: the head is capped ([`MAX_HEAD_LEN`],
//! [`MAX_HEADERS`]), lengths are parsed strictly, and a response that contradicts itself (two
//! different `Content-Length` values) is an error rather than a guess. Everything the page
//! sends is checked before it reaches the wire: a header name or value that could start a new
//! line never does ([`HttpError::BadHeader`]).

/// Largest response head (status line and headers).
pub const MAX_HEAD_LEN: usize = 64 * 1024;
/// Most header lines in a response.
pub const MAX_HEADERS: usize = 256;
/// Longest chunk-size line (hex digits and extensions).
const MAX_CHUNK_LINE: usize = 256;
/// Most bytes of trailers after the last chunk.
const MAX_TRAILER_LEN: usize = 16 * 1024;

/// What is wrong with a request or a response.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HttpError {
    /// The method is not a token.
    BadMethod,
    /// The request target contains a space or a control character, or does not start with `/`.
    BadTarget,
    /// A header name is not a token, or a value contains CR, LF or NUL.
    BadHeader,
    /// The response head is larger than [`MAX_HEAD_LEN`] or has more than [`MAX_HEADERS`] lines.
    HeadTooLarge,
    /// The status line or a header line cannot be parsed.
    BadResponse(&'static str),
    /// `Content-Length` is not a number, or two values disagree.
    BadLength,
    /// The chunked body is malformed.
    BadChunk,
    /// The stream ended before the response was complete.
    Truncated,
    /// The server switched protocols (101); a forward stream carries plain HTTP/1.1 only.
    Upgrade,
}

impl std::fmt::Display for HttpError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            HttpError::BadMethod => f.write_str("request method is not a token"),
            HttpError::BadTarget => f.write_str("request target is not a valid origin-form path"),
            HttpError::BadHeader => f.write_str("request header name or value is not allowed on the wire"),
            HttpError::HeadTooLarge => f.write_str("response head too large"),
            HttpError::BadResponse(w) => write!(f, "malformed response: {w}"),
            HttpError::BadLength => f.write_str("malformed or contradictory Content-Length"),
            HttpError::BadChunk => f.write_str("malformed chunked body"),
            HttpError::Truncated => f.write_str("the stream ended before the response was complete"),
            HttpError::Upgrade => f.write_str("protocol upgrade (101) is not supported on a forward stream"),
        }
    }
}

impl std::error::Error for HttpError {}

fn is_token(s: &str) -> bool {
    !s.is_empty()
        && s.bytes().all(|b| matches!(b, b'!' | b'#'..=b'\'' | b'*' | b'+' | b'-' | b'.' | b'^' | b'_' | b'`' | b'|' | b'~' | b'0'..=b'9' | b'a'..=b'z' | b'A'..=b'Z'))
}

fn is_field_value(s: &str) -> bool {
    s.bytes().all(|b| b == b'\t' || (b >= 0x20 && b != 0x7f))
}

/// Headers the codec sets itself or that describe the connection, not the request. They are
/// dropped from what the page supplied.
fn is_managed_request_header(name: &str) -> bool {
    const MANAGED: [&str; 11] = [
        "host",
        "connection",
        "keep-alive",
        "proxy-connection",
        "proxy-authorization",
        "te",
        "trailer",
        "transfer-encoding",
        "upgrade",
        "content-length",
        "accept-encoding",
    ];
    MANAGED.iter().any(|m| name.eq_ignore_ascii_case(m))
}

/// Serialize a request head. `target` is the origin-form path with query (`/a?b=c`), `host`
/// the value of the `Host` header the application expects, `body_len` the exact length of the
/// body that follows (`None`: no body).
///
/// Set by the codec, whatever `headers` says: `Host`, `Connection: close`,
/// `Accept-Encoding: identity` (a synthetic `Response` is not decoded by the browser, so the
/// application must not compress), and `Content-Length`.
pub fn encode_request_head(
    method: &str,
    target: &str,
    host: &str,
    headers: &[(String, String)],
    body_len: Option<u64>,
) -> Result<Vec<u8>, HttpError> {
    if !is_token(method) {
        return Err(HttpError::BadMethod);
    }
    if !target.starts_with('/') || target.bytes().any(|b| b <= 0x20 || b == 0x7f) {
        return Err(HttpError::BadTarget);
    }
    if host.is_empty() || !is_field_value(host) || host.bytes().any(|b| b == b' ' || b == b'\t') {
        return Err(HttpError::BadHeader);
    }
    let mut out = Vec::with_capacity(256 + headers.iter().map(|(n, v)| n.len() + v.len() + 4).sum::<usize>());
    out.extend_from_slice(method.as_bytes());
    out.push(b' ');
    out.extend_from_slice(target.as_bytes());
    out.extend_from_slice(b" HTTP/1.1\r\nHost: ");
    out.extend_from_slice(host.as_bytes());
    out.extend_from_slice(b"\r\n");
    for (name, value) in headers {
        if !is_token(name) || !is_field_value(value) {
            return Err(HttpError::BadHeader);
        }
        if is_managed_request_header(name) {
            continue;
        }
        out.extend_from_slice(name.as_bytes());
        out.extend_from_slice(b": ");
        // A header value reaches us as a JS string of bytes (fetch headers are byte strings):
        // a character up to U+00FF is that one byte, not its two-byte UTF-8 form. Anything
        // above U+00FF cannot have come from a byte string.
        for c in value.trim_matches(|c| c == ' ' || c == '\t').chars() {
            out.push(u8::try_from(u32::from(c)).map_err(|_| HttpError::BadHeader)?);
        }
        out.extend_from_slice(b"\r\n");
    }
    out.extend_from_slice(b"Accept-Encoding: identity\r\nConnection: close\r\n");
    match body_len {
        Some(n) => out.extend_from_slice(format!("Content-Length: {n}\r\n").as_bytes()),
        // A request that can have a body says explicitly that it has none.
        None if matches!(method, "POST" | "PUT" | "PATCH") => out.extend_from_slice(b"Content-Length: 0\r\n"),
        None => {}
    }
    out.extend_from_slice(b"\r\n");
    Ok(out)
}

/// The head of a response.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResponseHead {
    /// Status code, 200..=599 (1xx responses are skipped by the parser).
    pub status: u16,
    /// Reason phrase, possibly empty.
    pub reason: String,
    /// Header lines in order, names as sent.
    pub headers: Vec<(String, String)>,
    /// True if a body can follow (not for HEAD, 204, 304).
    pub has_body: bool,
}

impl ResponseHead {
    /// All values of header `name` (case-insensitive), in order.
    pub fn all<'a>(&'a self, name: &'a str) -> impl Iterator<Item = &'a str> + 'a {
        self.headers.iter().filter(move |(n, _)| n.eq_ignore_ascii_case(name)).map(|(_, v)| v.as_str())
    }

    /// The first value of header `name`.
    pub fn get(&self, name: &str) -> Option<&str> {
        self.headers.iter().find(|(n, _)| n.eq_ignore_ascii_case(name)).map(|(_, v)| v.as_str())
    }
}

/// What the parser found in the bytes it was fed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HttpEvent {
    /// The head is complete.
    Head(ResponseHead),
    /// Decoded body bytes (chunk framing removed).
    Body(Vec<u8>),
    /// The response is complete. Bytes after it are ignored.
    End,
}

enum Body {
    None,
    Length(u64),
    Chunked(Chunk),
    UntilClose,
}

enum Chunk {
    Size,
    Data(u64),
    DataEnd,
    Trailers(usize),
}

enum State {
    Head,
    Body(Body),
    Done,
}

/// Incremental response parser. Feed it what arrives on the stream; it returns the events in
/// order. After the stream ended, call [`ResponseParser::on_eof`].
pub struct ResponseParser {
    state: State,
    buf: Vec<u8>,
    head_request: bool,
    /// Where the next search for the end of the head starts: what was searched before cannot
    /// hold it (minus the last three bytes, which may be the start of it). Without this a head
    /// that arrives in tiny pieces is rescanned from the start each time.
    scan_from: usize,
}

impl ResponseParser {
    /// `head_request`: the request was a HEAD, so the response has no body whatever its
    /// headers say.
    pub fn new(head_request: bool) -> Self {
        Self { state: State::Head, buf: Vec::new(), head_request, scan_from: 0 }
    }

    /// True once [`HttpEvent::End`] was returned.
    pub fn is_done(&self) -> bool {
        matches!(self.state, State::Done)
    }

    /// Feed bytes from the stream.
    pub fn feed(&mut self, data: &[u8]) -> Result<Vec<HttpEvent>, HttpError> {
        let mut events = Vec::new();
        if matches!(self.state, State::Done) {
            return Ok(events);
        }
        self.buf.extend_from_slice(data);
        loop {
            match &mut self.state {
                State::Done => {
                    self.buf.clear();
                    return Ok(events);
                }
                State::Head => {
                    let from = self.scan_from.min(self.buf.len());
                    let Some(end) = find(&self.buf[from..], b"\r\n\r\n").map(|at| at + from) else {
                        self.scan_from = self.buf.len().saturating_sub(3);
                        if self.buf.len() > MAX_HEAD_LEN {
                            return Err(HttpError::HeadTooLarge);
                        }
                        return Ok(events);
                    };
                    if end + 4 > MAX_HEAD_LEN {
                        return Err(HttpError::HeadTooLarge);
                    }
                    self.scan_from = 0;
                    let head_bytes: Vec<u8> = self.buf.drain(..end + 4).collect();
                    let (head, body) = parse_head(&head_bytes[..end], self.head_request)?;
                    match head {
                        // An interim response: the real one follows.
                        None => continue,
                        Some(head) => {
                            let done = matches!(body, Body::None);
                            events.push(HttpEvent::Head(head));
                            if done {
                                events.push(HttpEvent::End);
                                self.state = State::Done;
                            } else {
                                self.state = State::Body(body);
                            }
                        }
                    }
                }
                State::Body(Body::None) => {
                    events.push(HttpEvent::End);
                    self.state = State::Done;
                }
                State::Body(Body::UntilClose) => {
                    if !self.buf.is_empty() {
                        events.push(HttpEvent::Body(std::mem::take(&mut self.buf)));
                    }
                    return Ok(events);
                }
                State::Body(Body::Length(left)) => {
                    if *left == 0 {
                        events.push(HttpEvent::End);
                        self.state = State::Done;
                        continue;
                    }
                    if self.buf.is_empty() {
                        return Ok(events);
                    }
                    let n = (*left).min(self.buf.len() as u64) as usize;
                    *left -= n as u64;
                    events.push(HttpEvent::Body(self.buf.drain(..n).collect()));
                }
                State::Body(Body::Chunked(chunk)) => match chunk {
                    Chunk::Size => {
                        let Some(end) = find(&self.buf, b"\r\n") else {
                            if self.buf.len() > MAX_CHUNK_LINE {
                                return Err(HttpError::BadChunk);
                            }
                            return Ok(events);
                        };
                        if end > MAX_CHUNK_LINE {
                            return Err(HttpError::BadChunk);
                        }
                        let line = &self.buf[..end];
                        let hex_end = line.iter().position(|b| *b == b';').unwrap_or(line.len());
                        let hex = std::str::from_utf8(&line[..hex_end]).map_err(|_| HttpError::BadChunk)?.trim();
                        if hex.is_empty() || hex.len() > 16 || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
                            return Err(HttpError::BadChunk);
                        }
                        let size = u64::from_str_radix(hex, 16).map_err(|_| HttpError::BadChunk)?;
                        self.buf.drain(..end + 2);
                        *chunk = if size == 0 { Chunk::Trailers(0) } else { Chunk::Data(size) };
                    }
                    Chunk::Data(left) => {
                        if self.buf.is_empty() {
                            return Ok(events);
                        }
                        let n = (*left).min(self.buf.len() as u64) as usize;
                        *left -= n as u64;
                        let done = *left == 0;
                        events.push(HttpEvent::Body(self.buf.drain(..n).collect()));
                        if done {
                            *chunk = Chunk::DataEnd;
                        }
                    }
                    Chunk::DataEnd => {
                        if self.buf.len() < 2 {
                            return Ok(events);
                        }
                        if &self.buf[..2] != b"\r\n" {
                            return Err(HttpError::BadChunk);
                        }
                        self.buf.drain(..2);
                        *chunk = Chunk::Size;
                    }
                    Chunk::Trailers(seen) => {
                        // Trailer lines until an empty line; their content is dropped.
                        let Some(end) = find(&self.buf, b"\r\n") else {
                            if *seen + self.buf.len() > MAX_TRAILER_LEN {
                                return Err(HttpError::BadChunk);
                            }
                            return Ok(events);
                        };
                        *seen += end + 2;
                        if *seen > MAX_TRAILER_LEN {
                            return Err(HttpError::BadChunk);
                        }
                        self.buf.drain(..end + 2);
                        if end == 0 {
                            events.push(HttpEvent::End);
                            self.state = State::Done;
                        }
                    }
                },
            }
        }
    }

    /// The stream ended. Completes a response whose body runs until the close; anything else
    /// that is unfinished is [`HttpError::Truncated`].
    pub fn on_eof(&mut self) -> Result<Vec<HttpEvent>, HttpError> {
        match self.state {
            State::Done => Ok(Vec::new()),
            State::Body(Body::UntilClose) => {
                self.state = State::Done;
                Ok(vec![HttpEvent::End])
            }
            _ => Err(HttpError::Truncated),
        }
    }
}

fn find(hay: &[u8], needle: &[u8]) -> Option<usize> {
    hay.windows(needle.len()).position(|w| w == needle)
}

/// Parse a head (without the final empty line). `Ok((None, _))`: an interim 1xx response.
fn parse_head(bytes: &[u8], head_request: bool) -> Result<(Option<ResponseHead>, Body), HttpError> {
    let text = std::str::from_utf8(bytes).map_err(|_| HttpError::BadResponse("head is not utf8"))?;
    let mut lines = text.split("\r\n");
    let status_line = lines.next().ok_or(HttpError::BadResponse("empty head"))?;
    let rest = status_line
        .strip_prefix("HTTP/1.1 ")
        .or_else(|| status_line.strip_prefix("HTTP/1.0 "))
        .ok_or(HttpError::BadResponse("not an HTTP/1.x status line"))?;
    let (code, reason) = match rest.split_once(' ') {
        Some((c, r)) => (c, r),
        None => (rest, ""),
    };
    if code.len() != 3 || !code.bytes().all(|b| b.is_ascii_digit()) {
        return Err(HttpError::BadResponse("status code is not three digits"));
    }
    let status: u16 = code.parse().map_err(|_| HttpError::BadResponse("status code"))?;
    if status == 101 {
        return Err(HttpError::Upgrade);
    }
    if !(100..=599).contains(&status) {
        return Err(HttpError::BadResponse("status code out of range"));
    }
    let mut headers = Vec::new();
    for line in lines {
        if headers.len() >= MAX_HEADERS {
            return Err(HttpError::HeadTooLarge);
        }
        // Obsolete line folding is not accepted: a line that starts with whitespace would
        // otherwise let a value smuggle a second header past a reader of the first.
        if line.starts_with(' ') || line.starts_with('\t') {
            return Err(HttpError::BadResponse("folded header line"));
        }
        let (name, value) = line.split_once(':').ok_or(HttpError::BadResponse("header line without a colon"))?;
        if !is_token(name) {
            return Err(HttpError::BadResponse("header name is not a token"));
        }
        let value = value.trim_matches(|c| c == ' ' || c == '\t');
        if !is_field_value(value) {
            return Err(HttpError::BadResponse("header value has control characters"));
        }
        headers.push((name.to_string(), value.to_string()));
    }
    if status < 200 {
        return Ok((None, Body::None));
    }
    let head = |has_body| ResponseHead { status, reason: reason.to_string(), headers: headers.clone(), has_body };
    if head_request || status == 204 || status == 304 {
        return Ok((Some(head(false)), Body::None));
    }
    let te: Vec<String> = headers
        .iter()
        .filter(|(n, _)| n.eq_ignore_ascii_case("transfer-encoding"))
        .flat_map(|(_, v)| v.split(','))
        .map(|c| c.trim().to_ascii_lowercase())
        .filter(|c| !c.is_empty())
        .collect();
    if !te.is_empty() {
        // Transfer-Encoding overrides Content-Length (RFC 9112 6.3). Only `chunked` as the
        // final coding delimits the body; anything else runs until the close.
        let body = if te.last().map(String::as_str) == Some("chunked") { Body::Chunked(Chunk::Size) } else { Body::UntilClose };
        return Ok((Some(head(true)), body));
    }
    let mut length: Option<u64> = None;
    for (n, v) in &headers {
        if !n.eq_ignore_ascii_case("content-length") {
            continue;
        }
        for part in v.split(',') {
            let part = part.trim();
            if part.is_empty() || part.len() > 19 || !part.bytes().all(|b| b.is_ascii_digit()) {
                return Err(HttpError::BadLength);
            }
            let n: u64 = part.parse().map_err(|_| HttpError::BadLength)?;
            if length.is_some_and(|l| l != n) {
                return Err(HttpError::BadLength);
            }
            length = Some(n);
        }
    }
    Ok(match length {
        Some(0) => (Some(head(false)), Body::None),
        Some(n) => (Some(head(true)), Body::Length(n)),
        None => (Some(head(true)), Body::UntilClose),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn h(pairs: &[(&str, &str)]) -> Vec<(String, String)> {
        pairs.iter().map(|(a, b)| (a.to_string(), b.to_string())).collect()
    }

    fn run(wire: &[u8], head_request: bool, step: usize) -> Result<(Vec<HttpEvent>, bool), HttpError> {
        let mut p = ResponseParser::new(head_request);
        let mut events = Vec::new();
        for part in wire.chunks(step.max(1)) {
            events.extend(p.feed(part)?);
        }
        if !p.is_done() {
            events.extend(p.on_eof()?);
        }
        Ok((events, p.is_done()))
    }

    fn body_of(events: &[HttpEvent]) -> Vec<u8> {
        events
            .iter()
            .flat_map(|e| match e {
                HttpEvent::Body(b) => b.clone(),
                _ => Vec::new(),
            })
            .collect()
    }

    #[test]
    fn request_head_is_what_an_http11_server_expects() {
        let out = encode_request_head(
            "POST",
            "/login?next=%2F",
            "app.example",
            &h(&[
                ("Content-Type", "application/x-www-form-urlencoded"),
                ("Cookie", "sid=1"),
                // Set by the codec, dropped here:
                ("Host", "evil.example"),
                ("Connection", "keep-alive"),
                ("Accept-Encoding", "gzip, br"),
                ("Content-Length", "999"),
                ("Transfer-Encoding", "chunked"),
            ]),
            Some(11),
        )
        .unwrap();
        assert_eq!(
            String::from_utf8(out).unwrap(),
            "POST /login?next=%2F HTTP/1.1\r\nHost: app.example\r\nContent-Type: application/x-www-form-urlencoded\r\n\
             Cookie: sid=1\r\nAccept-Encoding: identity\r\nConnection: close\r\nContent-Length: 11\r\n\r\n"
        );
        let get = encode_request_head("GET", "/", "h", &[], None).unwrap();
        assert!(!String::from_utf8(get).unwrap().contains("Content-Length"));
        let post = encode_request_head("POST", "/", "h", &[], None).unwrap();
        assert!(String::from_utf8(post).unwrap().contains("Content-Length: 0\r\n"));
    }

    #[test]
    fn header_values_are_bytes_not_utf8() {
        // U+00E9 from a JS byte string is the single byte 0xE9.
        let out = encode_request_head("GET", "/", "h", &h(&[("X-Name", "caf\u{e9}")]), None).unwrap();
        assert!(out.windows(8).any(|w| w == b"X-Name: " ) && out.windows(4).any(|w| w == b"caf\xe9"), "{out:?}");
        assert!(!out.windows(2).any(|w| w == [0xc3, 0xa9]), "no UTF-8 form of e-acute");
        // A character a byte string cannot hold.
        assert_eq!(encode_request_head("GET", "/", "h", &h(&[("X", "\u{20ac}")]), None), Err(HttpError::BadHeader));
    }

    #[test]
    fn a_head_in_tiny_pieces_is_found_and_the_limit_still_holds() {
        let wire = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nhi";
        let (events, done) = run(wire, false, 1).unwrap();
        assert!(done);
        assert_eq!(body_of(&events), b"hi");
        // A head with no end, one byte at a time, is refused at the limit.
        let mut parser = ResponseParser::new(false);
        let mut refused = false;
        for _ in 0..(MAX_HEAD_LEN + 8) {
            if matches!(parser.feed(b"a"), Err(HttpError::HeadTooLarge)) {
                refused = true;
                break;
            }
        }
        assert!(refused);
        // The end marker split across feeds, at every position.
        for cut in 1..4 {
            let mut p = ResponseParser::new(false);
            let marker = b"HTTP/1.1 204 No Content\r\n\r\n";
            let at = marker.len() - 4 + cut;
            assert!(p.feed(&marker[..at]).unwrap().is_empty());
            let events = p.feed(&marker[at..]).unwrap();
            assert!(matches!(events.first(), Some(HttpEvent::Head(_))), "{events:?}");
        }
    }

    #[test]
    fn request_head_cannot_be_split_by_the_page() {
        assert_eq!(encode_request_head("GET", "/a b", "h", &[], None), Err(HttpError::BadTarget));
        assert_eq!(encode_request_head("GET", "/a\r\nX: y", "h", &[], None), Err(HttpError::BadTarget));
        assert_eq!(encode_request_head("GET", "http://other/", "h", &[], None), Err(HttpError::BadTarget));
        assert_eq!(encode_request_head("GE T", "/", "h", &[], None), Err(HttpError::BadMethod));
        assert_eq!(encode_request_head("GET", "/", "h\r\nX: y", &[], None), Err(HttpError::BadHeader));
        assert_eq!(encode_request_head("GET", "/", "h", &h(&[("X", "a\r\nY: b")]), None), Err(HttpError::BadHeader));
        assert_eq!(encode_request_head("GET", "/", "h", &h(&[("X Y", "a")]), None), Err(HttpError::BadHeader));
        assert_eq!(encode_request_head("GET", "/", "h", &h(&[("X", "a\0b")]), None), Err(HttpError::BadHeader));
    }

    #[test]
    fn content_length_body_at_every_split() {
        let wire = b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 5\r\nSet-Cookie: a=1\r\nSet-Cookie: b=2\r\n\r\nhelloEXTRA";
        for step in 1..wire.len() {
            let (events, done) = run(wire, false, step).unwrap();
            assert!(done);
            let HttpEvent::Head(head) = &events[0] else { panic!("no head") };
            assert_eq!((head.status, head.reason.as_str(), head.has_body), (200, "OK", true));
            assert_eq!(head.all("set-cookie").collect::<Vec<_>>(), ["a=1", "b=2"]);
            assert_eq!(body_of(&events), b"hello", "step {step}: bytes after the body are not part of it");
            assert_eq!(events.last(), Some(&HttpEvent::End));
        }
    }

    #[test]
    fn chunked_body_with_extensions_and_trailers_at_every_split() {
        let wire = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nContent-Length: 999\r\n\r\n\
                     5;ext=1\r\nhello\r\nA\r\n, world!!!\r\n0\r\nX-Trailer: 1\r\n\r\n";
        for step in 1..wire.len() {
            let (events, done) = run(wire, false, step).unwrap();
            assert!(done, "step {step}");
            assert_eq!(body_of(&events), b"hello, world!!!", "step {step}");
        }
    }

    #[test]
    fn body_until_close_ends_with_the_stream() {
        let wire = b"HTTP/1.0 200 OK\r\nContent-Type: text/event-stream\r\n\r\ndata: 1\n\ndata: 2\n\n";
        let mut p = ResponseParser::new(false);
        let events = p.feed(wire).unwrap();
        assert_eq!(body_of(&events), b"data: 1\n\ndata: 2\n\n");
        assert!(!p.is_done(), "more may come until the stream ends");
        assert_eq!(p.on_eof().unwrap(), vec![HttpEvent::End]);
    }

    #[test]
    fn responses_without_a_body() {
        for (wire, head_request) in [
            (&b"HTTP/1.1 204 No Content\r\n\r\n"[..], false),
            (&b"HTTP/1.1 304 Not Modified\r\nContent-Length: 10\r\n\r\n"[..], false),
            (&b"HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\n"[..], true),
            (&b"HTTP/1.1 302 Found\r\nLocation: /next\r\nContent-Length: 0\r\n\r\n"[..], false),
        ] {
            let mut p = ResponseParser::new(head_request);
            let events = p.feed(wire).unwrap();
            assert_eq!(events.len(), 2);
            assert!(matches!(&events[0], HttpEvent::Head(h) if !h.has_body));
            assert_eq!(events[1], HttpEvent::End);
        }
    }

    #[test]
    fn interim_responses_are_skipped_and_upgrade_is_refused() {
        let wire = b"HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 103 Early Hints\r\nLink: </a>\r\n\r\nHTTP/1.1 201 Created\r\nContent-Length: 2\r\n\r\nok";
        let (events, _) = run(wire, false, 7).unwrap();
        assert!(matches!(&events[0], HttpEvent::Head(h) if h.status == 201));
        assert_eq!(body_of(&events), b"ok");
        assert_eq!(run(b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\n\r\n", false, 100), Err(HttpError::Upgrade));
    }

    #[test]
    fn hostile_or_broken_responses_are_errors() {
        let bad = |wire: &[u8]| run(wire, false, 1000).unwrap_err();
        assert_eq!(bad(b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\nContent-Length: 6\r\n\r\nhello"), HttpError::BadLength);
        assert_eq!(bad(b"HTTP/1.1 200 OK\r\nContent-Length: -1\r\n\r\n"), HttpError::BadLength);
        assert_eq!(bad(b"HTTP/1.1 200 OK\r\nContent-Length: 0x10\r\n\r\n"), HttpError::BadLength);
        assert!(matches!(bad(b"HTTP/2 200\r\n\r\n"), HttpError::BadResponse(_)));
        assert!(matches!(bad(b"HTTP/1.1 20 OK\r\n\r\n"), HttpError::BadResponse(_)));
        assert!(matches!(bad(b"HTTP/1.1 200 OK\r\nX: a\r\n folded\r\n\r\n"), HttpError::BadResponse(_)));
        assert!(matches!(bad(b"HTTP/1.1 200 OK\r\nno colon\r\n\r\n"), HttpError::BadResponse(_)));
        assert_eq!(bad(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\nZZ\r\n"), HttpError::BadChunk);
        assert_eq!(bad(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n2\r\nabXX"), HttpError::BadChunk);
        assert_eq!(bad(b"HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\nshort"), HttpError::Truncated);
        assert_eq!(bad(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhel"), HttpError::Truncated);
        assert_eq!(bad(b"HTTP/1.1 200 OK\r\nContent-Le"), HttpError::Truncated);
        let mut huge = b"HTTP/1.1 200 OK\r\n".to_vec();
        huge.extend(std::iter::repeat_n(b'a', MAX_HEAD_LEN + 1));
        assert_eq!(bad(&huge), HttpError::HeadTooLarge);
        let mut many = b"HTTP/1.1 200 OK\r\n".to_vec();
        for i in 0..=MAX_HEADERS {
            many.extend(format!("X-{i}: 1\r\n").as_bytes());
        }
        many.extend(b"\r\n");
        assert_eq!(bad(&many), HttpError::HeadTooLarge);
    }

    #[test]
    fn two_content_lengths_that_agree_are_accepted() {
        let (events, _) = run(b"HTTP/1.1 200 OK\r\nContent-Length: 2, 2\r\nContent-Length: 2\r\n\r\nok", false, 3).unwrap();
        assert_eq!(body_of(&events), b"ok");
    }
}
