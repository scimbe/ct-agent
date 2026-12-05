//! The cookie jar of the service worker.
//!
//! A service worker can neither read the `Cookie` header of a request it intercepts nor set
//! `Set-Cookie` on a response it builds; both are handled below the worker. A web application
//! behind the tunnel still logs users in with cookies, so the worker keeps them itself: it
//! takes `Set-Cookie` out of every tunnelled response into this jar and adds the matching
//! `Cookie` header to every tunnelled request. The jar follows RFC 6265 where it matters for
//! one application on one origin:
//!
//! - host-only and `Domain` cookies, `Path` matching, `Max-Age` before `Expires`, deletion by
//!   an expiry in the past;
//! - `Secure` cookies only on a secure origin; the `__Secure-` and `__Host-` prefixes;
//! - `SameSite`: a request is classified by the worker ([`Site`]); `Strict` and `Lax`
//!   cookies are withheld on cross-site requests the way a browser withholds them. A cookie
//!   without the attribute counts as `Lax`.
//!
//! `HttpOnly` cookies never leave the jar towards the page; the others are listed by
//! [`CookieJar::script_visible`] so the worker can mirror them to `document.cookie`.
//!
//! Not covered: the public suffix list (the jar belongs to one origin, and a `Domain` is
//! accepted only if the origin's host is inside it), partitioning, and cookies the page
//! writes through `document.cookie` (the worker cannot observe those without the Cookie Store
//! API; where it exists the worker forwards the change with [`CookieJar::set_from_script`]).

/// Most cookies the jar keeps; the oldest are dropped first.
pub const MAX_COOKIES: usize = 300;
/// Longest `name=value` pair accepted.
pub const MAX_PAIR_LEN: usize = 4096;

/// `SameSite` of a cookie.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SameSite {
    /// Sent with every request.
    None,
    /// Withheld on cross-site requests other than top-level navigations with a safe method.
    Lax,
    /// Withheld on every cross-site request.
    Strict,
}

/// How a request relates to the application's origin, as far as the worker can tell.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Site {
    /// Started by a page of the application itself.
    Same,
    /// A top-level navigation with GET or HEAD from elsewhere (a link, the address bar).
    CrossSafeNavigation,
    /// Anything else from elsewhere (a cross-site form POST).
    Cross,
}

/// One cookie.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Cookie {
    /// Name.
    pub name: String,
    /// Value.
    pub value: String,
    /// Host the cookie belongs to (lower case), without a leading dot.
    pub domain: String,
    /// True if only the exact host matches (no `Domain` attribute).
    pub host_only: bool,
    /// Path.
    pub path: String,
    /// Expiry in unix seconds; `None` for a session cookie.
    pub expires: Option<u64>,
    /// `Secure`.
    pub secure: bool,
    /// `HttpOnly`.
    pub http_only: bool,
    /// `SameSite`.
    pub same_site: SameSite,
    /// Creation order, for the ordering of the `Cookie` header.
    pub created: u64,
}

/// The jar of one origin.
pub struct CookieJar {
    host: String,
    secure_origin: bool,
    cookies: Vec<Cookie>,
    counter: u64,
}

fn default_path(request_path: &str) -> String {
    let path = request_path.split(['?', '#']).next().unwrap_or("");
    if !path.starts_with('/') {
        return "/".into();
    }
    match path.rfind('/') {
        Some(0) | None => "/".into(),
        Some(i) => path[..i].to_string(),
    }
}

fn path_matches(request_path: &str, cookie_path: &str) -> bool {
    let path = request_path.split(['?', '#']).next().unwrap_or("/");
    path == cookie_path
        || (path.starts_with(cookie_path)
            && (cookie_path.ends_with('/') || path.as_bytes().get(cookie_path.len()) == Some(&b'/')))
}

fn domain_matches(host: &str, domain: &str) -> bool {
    host == domain
        || (host.len() > domain.len()
            && host.ends_with(domain)
            && host.as_bytes()[host.len() - domain.len() - 1] == b'.'
            && host.parse::<std::net::IpAddr>().is_err())
}

/// Days since 1970-01-01 of a civil date (proleptic Gregorian).
fn days_from_civil(y: i64, m: u32, d: u32) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = (y - era * 400) as u64;
    let mp = (m as u64 + 9) % 12;
    let doy = (153 * mp + 2) / 5 + d as u64 - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe as i64 - 719_468
}

/// The cookie date algorithm of RFC 6265 section 5.1.1. `None` if the date does not parse.
pub fn parse_cookie_date(s: &str) -> Option<u64> {
    let (mut time, mut day, mut month, mut year) = (None, None, None, None);
    let is_delim = |c: char| matches!(c, '\t' | ' '..='/' | ';'..='@' | '['..='`' | '{'..='~');
    for token in s.split(is_delim).filter(|t| !t.is_empty()) {
        if time.is_none() {
            let parts: Vec<&str> = token.split(':').collect();
            if parts.len() == 3 {
                let num = |p: &str| -> Option<u32> {
                    let digits: String = p.chars().take_while(|c| c.is_ascii_digit()).collect();
                    (!digits.is_empty() && digits.len() <= 2).then(|| digits.parse().ok()).flatten()
                };
                if let (Some(h), Some(m), Some(sec)) = (num(parts[0]), num(parts[1]), num(parts[2])) {
                    time = Some((h, m, sec));
                    continue;
                }
            }
        }
        let digits: String = token.chars().take_while(|c| c.is_ascii_digit()).collect();
        if day.is_none() && (1..=2).contains(&digits.len()) {
            day = digits.parse::<u32>().ok();
            continue;
        }
        if month.is_none() && token.len() >= 3 {
            const MONTHS: [&str; 12] = ["jan", "feb", "mar", "apr", "may", "jun", "jul", "aug", "sep", "oct", "nov", "dec"];
            if let Some(i) = token.get(..3).and_then(|t| MONTHS.iter().position(|m| t.eq_ignore_ascii_case(m))) {
                month = Some(i as u32 + 1);
                continue;
            }
        }
        if year.is_none() && (2..=4).contains(&digits.len()) {
            year = digits.parse::<i64>().ok();
        }
    }
    let ((h, m, sec), day, month, mut year) = (time?, day?, month?, year?);
    if (70..=99).contains(&year) {
        year += 1900;
    } else if (0..=69).contains(&year) {
        year += 2000;
    }
    if !(1..=31).contains(&day) || year < 1601 || h > 23 || m > 59 || sec > 59 {
        return None;
    }
    let days = days_from_civil(year, month, day);
    let secs = days * 86_400 + (h * 3600 + m * 60 + sec) as i64;
    Some(secs.max(0) as u64)
}

impl CookieJar {
    /// The jar of the origin with host `host` (no port). `secure_origin`: the origin is
    /// `https` (or otherwise a secure context); only then are `Secure` cookies accepted and
    /// sent.
    pub fn new(host: &str, secure_origin: bool) -> Self {
        Self { host: host.to_ascii_lowercase(), secure_origin, cookies: Vec::new(), counter: 0 }
    }

    /// Number of cookies.
    pub fn len(&self) -> usize {
        self.cookies.len()
    }

    /// True if the jar is empty.
    pub fn is_empty(&self) -> bool {
        self.cookies.is_empty()
    }

    fn parse(&self, header: &str, request_path: &str, now: u64, from_script: bool) -> Option<Cookie> {
        let mut parts = header.split(';');
        let pair = parts.next()?;
        if pair.len() > MAX_PAIR_LEN {
            return None;
        }
        let (name, value) = match pair.split_once('=') {
            Some((n, v)) => (n.trim(), v.trim()),
            None => ("", pair.trim()),
        };
        if name.is_empty() && value.is_empty() {
            return None;
        }
        if name.bytes().chain(value.bytes()).any(|b| b < 0x20 && b != b'\t' || b == 0x7f) {
            return None;
        }
        let mut c = Cookie {
            name: name.to_string(),
            value: value.to_string(),
            domain: self.host.clone(),
            host_only: true,
            path: default_path(request_path),
            expires: None,
            secure: false,
            http_only: false,
            same_site: SameSite::Lax,
            created: 0,
        };
        let (mut max_age, mut expires, mut domain_attr) = (None, None, None);
        let mut path_attr = false;
        for attr in parts {
            let (key, val) = match attr.split_once('=') {
                Some((k, v)) => (k.trim(), v.trim()),
                None => (attr.trim(), ""),
            };
            match key.to_ascii_lowercase().as_str() {
                "expires" => {
                    if let Some(t) = parse_cookie_date(val) {
                        expires = Some(t);
                    }
                }
                "max-age" => {
                    let digits = val.strip_prefix('-').unwrap_or(val);
                    if !digits.is_empty() && digits.bytes().all(|b| b.is_ascii_digit()) {
                        max_age = Some(if val.starts_with('-') { 0 } else { now.saturating_add(digits.parse().unwrap_or(u64::MAX / 4)) });
                    }
                }
                "domain" => {
                    let d = val.strip_prefix('.').unwrap_or(val).to_ascii_lowercase();
                    if !d.is_empty() {
                        domain_attr = Some(d);
                    }
                }
                "path" => {
                    if val.starts_with('/') {
                        c.path = val.to_string();
                        path_attr = true;
                    }
                }
                "secure" => c.secure = true,
                "httponly" => c.http_only = true,
                "samesite" => {
                    c.same_site = match val.to_ascii_lowercase().as_str() {
                        "none" => SameSite::None,
                        "strict" => SameSite::Strict,
                        _ => SameSite::Lax,
                    }
                }
                _ => {}
            }
        }
        if let Some(d) = domain_attr {
            // Only a domain the origin's host is inside; anything else is another site's cookie.
            if !domain_matches(&self.host, &d) {
                return None;
            }
            // An IP address has no subdomains: such a cookie stays host-only.
            if self.host.parse::<std::net::IpAddr>().is_err() {
                c.host_only = false;
                c.domain = d;
            }
        }
        c.expires = max_age.or(expires);
        if c.secure && !self.secure_origin {
            return None;
        }
        if c.same_site == SameSite::None && !c.secure && self.secure_origin {
            // Browsers reject SameSite=None without Secure.
            return None;
        }
        if c.name.starts_with("__Secure-") && !c.secure {
            return None;
        }
        if c.name.starts_with("__Host-") && !(c.secure && c.host_only && path_attr && c.path == "/") {
            return None;
        }
        if from_script && c.http_only {
            return None;
        }
        Some(c)
    }

    fn store(&mut self, mut c: Cookie, now: u64, from_script: bool) {
        let same = |o: &Cookie| o.name == c.name && o.domain == c.domain && o.host_only == c.host_only && o.path == c.path;
        if let Some(i) = self.cookies.iter().position(same) {
            if from_script && self.cookies[i].http_only {
                // A script cannot overwrite or delete an HttpOnly cookie.
                return;
            }
            c.created = self.cookies[i].created;
            self.cookies.remove(i);
        } else {
            self.counter += 1;
            c.created = self.counter;
        }
        if c.expires.is_some_and(|t| t <= now) {
            return;
        }
        self.cookies.push(c);
        if self.cookies.len() > MAX_COOKIES {
            let oldest = self.cookies.iter().enumerate().min_by_key(|(_, c)| c.created).map(|(i, _)| i).expect("not empty");
            self.cookies.remove(oldest);
        }
    }

    /// Take one `Set-Cookie` header value of a response to a request for `request_path`.
    /// Returns `false` if the cookie was rejected.
    pub fn set(&mut self, header: &str, request_path: &str, now: u64) -> bool {
        match self.parse(header, request_path, now, false) {
            Some(c) => {
                self.store(c, now, false);
                true
            }
            None => false,
        }
    }

    /// Take a cookie string a page assigned to `document.cookie` at `page_path`. `HttpOnly`
    /// cannot be set this way and an existing `HttpOnly` cookie is not touched.
    pub fn set_from_script(&mut self, cookie: &str, page_path: &str, now: u64) -> bool {
        match self.parse(cookie, page_path, now, true) {
            Some(c) => {
                self.store(c, now, true);
                true
            }
            None => false,
        }
    }

    /// Drop expired cookies.
    pub fn sweep(&mut self, now: u64) {
        self.cookies.retain(|c| !c.expires.is_some_and(|t| t <= now));
    }

    fn matching<'a>(&'a self, request_path: &'a str, site: Site, now: u64) -> Vec<&'a Cookie> {
        let mut out: Vec<&Cookie> = self
            .cookies
            .iter()
            .filter(|c| !c.expires.is_some_and(|t| t <= now))
            .filter(|c| if c.host_only { c.domain == self.host } else { domain_matches(&self.host, &c.domain) })
            .filter(|c| path_matches(request_path, &c.path))
            .filter(|c| !c.secure || self.secure_origin)
            .filter(|c| {
                matches!(
                    (site, c.same_site),
                    (Site::Same, _) | (_, SameSite::None) | (Site::CrossSafeNavigation, SameSite::Lax)
                )
            })
            .collect();
        // Longer paths first, then older cookies first (RFC 6265 5.4).
        out.sort_by(|a, b| b.path.len().cmp(&a.path.len()).then(a.created.cmp(&b.created)));
        out
    }

    /// The value of the `Cookie` header for a request to `request_path`, or `None` if no
    /// cookie applies.
    pub fn header(&self, request_path: &str, site: Site, now: u64) -> Option<String> {
        let list = self.matching(request_path, site, now);
        if list.is_empty() {
            return None;
        }
        Some(
            list.iter()
                .map(|c| if c.name.is_empty() { c.value.clone() } else { format!("{}={}", c.name, c.value) })
                .collect::<Vec<_>>()
                .join("; "),
        )
    }

    /// The cookies a script on the page may see (everything except `HttpOnly`), so the worker
    /// can mirror them.
    pub fn script_visible(&self, now: u64) -> Vec<&Cookie> {
        self.cookies.iter().filter(|c| !c.http_only && !c.expires.is_some_and(|t| t <= now)).collect()
    }

    /// Serialize the persistent cookies (those with an expiry) for storage. Session cookies
    /// are included too if `with_session` is set: the worker is restarted by the browser at
    /// will, and a login must survive that.
    pub fn export(&self, with_session: bool, now: u64) -> Vec<u8> {
        let mut out = vec![b'C', b'J', 1];
        let put = |out: &mut Vec<u8>, s: &str| {
            out.extend_from_slice(&(s.len() as u32).to_le_bytes());
            out.extend_from_slice(s.as_bytes());
        };
        for c in &self.cookies {
            if c.expires.is_some_and(|t| t <= now) || (c.expires.is_none() && !with_session) {
                continue;
            }
            put(&mut out, &c.name);
            put(&mut out, &c.value);
            put(&mut out, &c.domain);
            put(&mut out, &c.path);
            out.extend_from_slice(&c.expires.unwrap_or(0).to_le_bytes());
            out.push(
                u8::from(c.expires.is_some())
                    | u8::from(c.host_only) << 1
                    | u8::from(c.secure) << 2
                    | u8::from(c.http_only) << 3
                    | match c.same_site {
                        SameSite::None => 0,
                        SameSite::Lax => 1,
                        SameSite::Strict => 2,
                    } << 4,
            );
        }
        out
    }

    /// Load what [`CookieJar::export`] wrote, replacing the jar's content. Returns `false`
    /// (and leaves the jar empty) if the bytes are not an export.
    pub fn import(&mut self, bytes: &[u8], now: u64) -> bool {
        self.cookies.clear();
        self.counter = 0;
        if bytes.len() < 3 || &bytes[..3] != b"CJ\x01" {
            return false;
        }
        let mut r = &bytes[3..];
        fn take<'a>(r: &mut &'a [u8], n: usize) -> Option<&'a [u8]> {
            if r.len() < n {
                return None;
            }
            let (a, b) = r.split_at(n);
            *r = b;
            Some(a)
        }
        fn string(r: &mut &[u8]) -> Option<String> {
            let n = u32::from_le_bytes(take(r, 4)?.try_into().ok()?) as usize;
            if n > MAX_PAIR_LEN {
                return None;
            }
            String::from_utf8(take(r, n)?.to_vec()).ok()
        }
        let mut loaded = Vec::new();
        while !r.is_empty() {
            let parsed = (|| {
                let (name, value, domain, path) = (string(&mut r)?, string(&mut r)?, string(&mut r)?, string(&mut r)?);
                let expires = u64::from_le_bytes(take(&mut r, 8)?.try_into().ok()?);
                let flags = take(&mut r, 1)?[0];
                Some(Cookie {
                    name,
                    value,
                    domain,
                    path,
                    expires: (flags & 1 != 0).then_some(expires),
                    host_only: flags & 2 != 0,
                    secure: flags & 4 != 0,
                    http_only: flags & 8 != 0,
                    same_site: match flags >> 4 {
                        0 => SameSite::None,
                        2 => SameSite::Strict,
                        _ => SameSite::Lax,
                    },
                    created: 0,
                })
            })();
            match parsed {
                Some(c) => loaded.push(c),
                None => return false,
            }
            if loaded.len() > MAX_COOKIES {
                return false;
            }
        }
        for mut c in loaded {
            if c.expires.is_some_and(|t| t <= now) {
                continue;
            }
            self.counter += 1;
            c.created = self.counter;
            self.cookies.push(c);
        }
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const NOW: u64 = 1_800_000_000;

    fn jar() -> CookieJar {
        CookieJar::new("app.example.org", true)
    }

    #[test]
    fn cookie_dates() {
        // RFC 1123, RFC 850 and asctime forms name the same instant.
        let t = 784_111_777;
        assert_eq!(parse_cookie_date("Sun, 06 Nov 1994 08:49:37 GMT"), Some(t));
        assert_eq!(parse_cookie_date("Sunday, 06-Nov-94 08:49:37 GMT"), Some(t));
        assert_eq!(parse_cookie_date("Sun Nov  6 08:49:37 1994"), Some(t));
        assert_eq!(parse_cookie_date("Thu, 01 Jan 1970 00:00:00 GMT"), Some(0));
        assert_eq!(parse_cookie_date("Wed, 09 Jun 2021 10:18:14 GMT"), Some(1_623_233_894));
        assert_eq!(parse_cookie_date("Tue, 29 Feb 2000 12:00:00 GMT"), Some(951_825_600));
        assert_eq!(parse_cookie_date("garbage"), None);
        assert_eq!(parse_cookie_date("Sun, 06 Nov 1994 25:49:37 GMT"), None);
    }

    #[test]
    fn a_login_cookie_comes_back_on_the_next_request() {
        let mut j = jar();
        assert!(j.set("sid=abc123; Path=/; HttpOnly; Secure; SameSite=Lax", "/login", NOW));
        assert!(j.set("theme=dark; Max-Age=3600", "/app/settings", NOW));
        assert_eq!(j.header("/app/page", Site::Same, NOW).as_deref(), Some("theme=dark; sid=abc123"), "longer path first");
        assert_eq!(j.header("/other", Site::Same, NOW).as_deref(), Some("sid=abc123"));
        // HttpOnly stays inside the jar.
        let visible: Vec<&str> = j.script_visible(NOW).iter().map(|c| c.name.as_str()).collect();
        assert_eq!(visible, ["theme"]);
    }

    #[test]
    fn expiry_and_deletion() {
        let mut j = jar();
        j.set("a=1; Max-Age=10", "/", NOW);
        j.set("b=2; Expires=Wed, 09 Jun 2021 10:18:14 GMT", "/", NOW);
        j.set("c=3", "/", NOW);
        assert_eq!(j.header("/", Site::Same, NOW).as_deref(), Some("a=1; c=3"), "b expired in 2021");
        assert_eq!(j.header("/", Site::Same, NOW + 10).as_deref(), Some("c=3"), "a expired");
        // Logout: the server deletes the cookie with an expiry in the past.
        j.set("c=; Max-Age=0", "/", NOW);
        assert_eq!(j.header("/", Site::Same, NOW + 11), None);
        // Max-Age wins over Expires.
        j.set("d=4; Expires=Wed, 09 Jun 2021 10:18:14 GMT; Max-Age=100", "/", NOW);
        assert_eq!(j.header("/", Site::Same, NOW + 50).as_deref(), Some("d=4"));
    }

    #[test]
    fn path_and_domain_rules() {
        let mut j = jar();
        j.set("p=1; Path=/admin", "/", NOW);
        assert_eq!(j.header("/admin", Site::Same, NOW).as_deref(), Some("p=1"));
        assert_eq!(j.header("/admin/users?x=1", Site::Same, NOW).as_deref(), Some("p=1"));
        assert_eq!(j.header("/administrator", Site::Same, NOW), None, "a path prefix is not a path match");
        // The default path is the directory of the request.
        j.set("q=2", "/shop/cart/add", NOW);
        assert_eq!(j.header("/shop/cart/view", Site::Same, NOW).as_deref(), Some("q=2"));
        assert_eq!(j.header("/shop", Site::Same, NOW), None);
        // A parent domain is accepted, a foreign one is not.
        assert!(j.set("d=1; Domain=example.org; Path=/", "/", NOW));
        assert!(j.set("e=1; Domain=.app.example.org; Path=/", "/", NOW));
        assert!(!j.set("x=1; Domain=evil.example; Path=/", "/", NOW));
        assert!(!j.set("y=1; Domain=ample.org; Path=/", "/", NOW), "a suffix of the name is not a parent domain");
    }

    #[test]
    fn secure_and_prefix_rules() {
        let mut plain = CookieJar::new("localhost", false);
        assert!(!plain.set("s=1; Secure", "/", NOW), "no Secure cookie on an insecure origin");
        assert!(plain.set("s=1", "/", NOW));
        let mut j = jar();
        assert!(!j.set("__Secure-a=1", "/", NOW));
        assert!(j.set("__Secure-a=1; Secure", "/", NOW));
        assert!(!j.set("__Host-b=1; Secure", "/", NOW), "__Host- needs Path=/");
        assert!(!j.set("__Host-b=1; Secure; Path=/; Domain=app.example.org", "/", NOW), "__Host- must be host-only");
        assert!(j.set("__Host-b=1; Secure; Path=/", "/", NOW));
        assert!(!j.set("n=1; SameSite=None", "/", NOW), "SameSite=None needs Secure");
    }

    #[test]
    fn same_site_withholds_cookies_on_cross_site_requests() {
        let mut j = jar();
        j.set("strict=1; SameSite=Strict; Path=/", "/", NOW);
        j.set("lax=1; SameSite=Lax; Path=/", "/", NOW);
        j.set("unset=1; Path=/", "/", NOW);
        j.set("none=1; SameSite=None; Secure; Path=/", "/", NOW);
        assert_eq!(j.header("/", Site::Same, NOW).as_deref(), Some("strict=1; lax=1; unset=1; none=1"));
        assert_eq!(j.header("/", Site::CrossSafeNavigation, NOW).as_deref(), Some("lax=1; unset=1; none=1"));
        // A cross-site form POST gets neither the Lax nor the default cookies: the session
        // cookie of a login is not sent along with a forged request.
        assert_eq!(j.header("/", Site::Cross, NOW).as_deref(), Some("none=1"));
    }

    #[test]
    fn scripts_cannot_touch_http_only_cookies() {
        let mut j = jar();
        j.set("sid=secret; HttpOnly; Path=/", "/", NOW);
        assert!(!j.set_from_script("x=1; HttpOnly", "/", NOW));
        j.set_from_script("sid=forged; Path=/", "/", NOW);
        assert_eq!(j.header("/", Site::Same, NOW).as_deref(), Some("sid=secret"));
        assert!(j.set_from_script("pref=1; Path=/", "/", NOW));
        assert_eq!(j.header("/", Site::Same, NOW).as_deref(), Some("sid=secret; pref=1"));
    }

    #[test]
    fn export_and_import_round_trip() {
        let mut j = jar();
        j.set("sid=abc; HttpOnly; Secure; SameSite=Strict; Path=/", "/", NOW);
        j.set("keep=1; Max-Age=1000; Domain=example.org; Path=/x", "/", NOW);
        j.set("gone=1; Max-Age=5", "/", NOW);
        let bytes = j.export(true, NOW);
        let mut k = jar();
        assert!(k.import(&bytes, NOW + 6));
        assert_eq!(k.len(), 2, "the expired cookie is not loaded");
        assert_eq!(k.header("/x", Site::Same, NOW + 6).as_deref(), Some("keep=1; sid=abc"));
        assert_eq!(k.header("/x", Site::Cross, NOW + 6), None, "attributes survive: Strict and the default Lax");
        let persistent_only = j.export(false, NOW);
        let mut p = jar();
        assert!(p.import(&persistent_only, NOW));
        assert_eq!(p.header("/x", Site::Same, NOW + 6).as_deref(), Some("keep=1"));
        // Garbage is refused, not half-loaded.
        assert!(!p.import(b"nope", NOW));
        assert!(!p.import(&bytes[..bytes.len() - 1], NOW));
        assert!(p.is_empty());
    }

    #[test]
    fn the_jar_is_bounded() {
        let mut j = jar();
        for i in 0..MAX_COOKIES + 50 {
            j.set(&format!("c{i}=1; Path=/"), "/", NOW);
        }
        assert_eq!(j.len(), MAX_COOKIES);
        let big = format!("big={}", "x".repeat(MAX_PAIR_LEN));
        assert!(!j.set(&big, "/", NOW));
    }
}
