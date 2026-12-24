//! Names of the key origin (docs/wrap-key-origin.md).
//!
//! The application's host `app.example.org` has the key origin `app-keys.example.org`: the first
//! label with `-keys` appended, the rest unchanged (so it is a sibling, same site, and a
//! wildcard certificate that covers the application covers it). The mapping is a function in
//! both directions; the provider, the worker's relay and the control plane all use it, so
//! nobody has to create or configure a second name by hand.

/// Suffix that marks a key origin's first label.
pub const KEYS_SUFFIX: &str = "-keys";
const MAX_LABEL: usize = 63;

fn split_port(host: &str) -> (&str, &str) {
    match host.rfind(':') {
        Some(at) if host[at + 1..].bytes().all(|b| b.is_ascii_digit()) && at + 1 < host.len() => (&host[..at], &host[at..]),
        _ => (host, ""),
    }
}

fn valid_label(label: &str) -> bool {
    !label.is_empty()
        && label.len() <= MAX_LABEL
        && !label.starts_with('-')
        && !label.ends_with('-')
        && label.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

/// The key origin's host for an application host (`name[:port]`), lower case. `None` if the
/// host cannot have one: no parent domain (a single label, an address), an invalid label, a first
/// label that already ends in `-keys` (it would be ambiguous with a key origin), or a label that
/// would be longer than 63 bytes.
pub fn key_host(app_host: &str) -> Option<String> {
    let app_host = app_host.to_ascii_lowercase();
    let (name, port) = split_port(&app_host);
    if name.split('.').all(|l| !l.is_empty() && l.bytes().all(|b| b.is_ascii_digit())) {
        return None; // an IPv4 address has no sibling to name
    }
    let (label, rest) = name.split_once('.')?;
    if !valid_label(label) || label.ends_with(KEYS_SUFFIX) || label.len() + KEYS_SUFFIX.len() > MAX_LABEL {
        return None;
    }
    if rest.is_empty() || rest.split('.').any(|l| !valid_label(l)) {
        return None;
    }
    Some(format!("{label}{KEYS_SUFFIX}.{rest}{port}"))
}

/// The application host a key origin's host belongs to: the inverse of [`key_host`]. `None` if
/// `host` is not a key origin's host.
pub fn app_host(key_host_name: &str) -> Option<String> {
    let host = key_host_name.to_ascii_lowercase();
    let (name, port) = split_port(&host);
    let (label, rest) = name.split_once('.')?;
    let base = label.strip_suffix(KEYS_SUFFIX)?;
    let app = format!("{base}.{rest}{port}");
    (key_host(&app).as_deref() == Some(host.as_str())).then_some(app)
}

/// Whether two application hosts would claim the same pair of names: `a` is the key origin of
/// `b` or the other way round. The control plane refuses a claim that collides with a host that
/// belongs to somebody else, in both directions.
pub fn collides(a: &str, b: &str) -> bool {
    let (a, b) = (a.to_ascii_lowercase(), b.to_ascii_lowercase());
    a == b
        || key_host(&a).is_some_and(|k| k == b)
        || key_host(&b).is_some_and(|k| k == a)
        || app_host(&a).is_some_and(|x| x == b)
        || app_host(&b).is_some_and(|x| x == a)
}

/// A host that may be claimed as an application host: it has a key origin of its own.
pub fn claimable_as_app_host(host: &str) -> bool {
    key_host(host).is_some()
}

/// Which of the two names of an application a request arrived at.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Role {
    /// The application's host: page, worker, relay. No keys.
    App,
    /// The key origin: identity, seal key, cookie jar, engine, tunnel socket.
    Keys,
}

/// Where a request arrived: its role and both names, so that every answer can name the other
/// side (`frame-ancestors`, the origin a tunnel socket may come from, `frame-src`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Place {
    pub role: Role,
    pub app_host: String,
    pub keys_host: String,
    /// The schemes browsers use for these hosts: one if the provider knows (a configured
    /// origin, or a listener that speaks TLS itself), both if it cannot tell (a plain listener
    /// behind a terminator, without `--web-origin`).
    pub schemes: Vec<&'static str>,
}

impl Place {
    /// The origins of the application's host, one per possible scheme.
    pub fn app_origins(&self) -> Vec<String> {
        self.schemes.iter().map(|s| format!("{s}://{}", self.app_host)).collect()
    }

    /// The origins of the key origin.
    pub fn keys_origins(&self) -> Vec<String> {
        self.schemes.iter().map(|s| format!("{s}://{}", self.keys_host)).collect()
    }

    /// Whether `origin` is one of the application's own origins.
    pub fn is_app_origin(&self, origin: &str) -> bool {
        self.app_origins().iter().any(|o| o.eq_ignore_ascii_case(origin))
    }

    /// Whether `origin` is one of the key origin's.
    pub fn is_keys_origin(&self, origin: &str) -> bool {
        self.keys_origins().iter().any(|o| o.eq_ignore_ascii_case(origin))
    }
}

/// What the provider is configured with.
#[derive(Debug, Clone, Default)]
pub struct Names<'a> {
    /// `--web-origin`: `https://app.example.org[:port]`.
    pub origin: Option<&'a str>,
    /// `--web-keys-host`: the key origin's host when it is not the derived one.
    pub keys_host: Option<&'a str>,
    /// The listener speaks TLS itself.
    pub tls: bool,
}

/// Why a request has no place.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PlaceError {
    /// No `Host` header.
    NoHost,
    /// Not one of the two names this provider serves.
    NotServed,
    /// The host has no key origin (a single label, an address, a `-keys` label) and none is
    /// configured: the shell is not delivered at all.
    NoKeyOrigin,
}

fn scheme_host(origin: &str) -> Option<(&'static str, String)> {
    let origin = origin.trim_end_matches('/');
    let (scheme, host) = match origin.strip_prefix("https://") {
        Some(h) => ("https", h),
        None => ("http", origin.strip_prefix("http://")?),
    };
    (!host.is_empty() && !host.contains(['/', '@', '?', '#'])).then(|| (scheme, host.to_ascii_lowercase()))
}

/// The hosts configured, checked at start: `origin` names a host that has a key origin (derived
/// or given), and a given key host is another host.
pub fn check_names(names: &Names) -> Result<(), String> {
    let Some(origin) = names.origin else {
        return match names.keys_host {
            Some(_) => Err("--web-keys-host needs --web-origin: the key origin is framed by that application origin".to_string()),
            None => Ok(()),
        };
    };
    let (_, app) = scheme_host(origin).ok_or_else(|| format!("web origin {origin:?}: expected http(s)://host[:port]"))?;
    match names.keys_host {
        Some(keys) => {
            let keys = keys.to_ascii_lowercase();
            let (name, _) = split_port(&keys);
            if name.is_empty() || name.split('.').any(|l| !valid_label(l)) {
                return Err(format!("web keys host {keys:?}: not a host name"));
            }
            if keys == app {
                return Err("the key origin must be another host than the application".to_string());
            }
            Ok(())
        }
        None if key_host(&app).is_some() => Ok(()),
        None => Err(format!(
            "web origin {origin:?} has no key origin: the host needs a first label and a parent domain (not an address, not a label ending in {KEYS_SUFFIX}); or give --web-keys-host"
        )),
    }
}

/// The place of a request with this `Host`. With a configured origin only its two names are
/// served; without one the request's own `Host` decides, as long as it is a host that has a
/// key origin or is one.
pub fn place_of(names: &Names, host: Option<&str>) -> Result<Place, PlaceError> {
    let host = host.ok_or(PlaceError::NoHost)?.to_ascii_lowercase();
    if let Some(origin) = names.origin {
        let (scheme, app) = scheme_host(origin).ok_or(PlaceError::NotServed)?;
        let keys = match names.keys_host {
            Some(k) => k.to_ascii_lowercase(),
            None => key_host(&app).ok_or(PlaceError::NoKeyOrigin)?,
        };
        let role = if host == app {
            Role::App
        } else if host == keys {
            Role::Keys
        } else {
            return Err(PlaceError::NotServed);
        };
        return Ok(Place { role, app_host: app, keys_host: keys, schemes: vec![scheme] });
    }
    let schemes = if names.tls { vec!["https"] } else { vec!["https", "http"] };
    if let Some(app) = app_host(&host) {
        return Ok(Place { role: Role::Keys, app_host: app, keys_host: host, schemes });
    }
    match key_host(&host) {
        Some(keys) => Ok(Place { role: Role::App, app_host: host, keys_host: keys, schemes }),
        None => Err(PlaceError::NoKeyOrigin),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_key_origin_is_the_first_label_with_a_suffix() {
        assert_eq!(key_host("app.example.org").as_deref(), Some("app-keys.example.org"));
        assert_eq!(key_host("App.Example.org:8443").as_deref(), Some("app-keys.example.org:8443"));
        assert_eq!(key_host("a.b.c.example.org").as_deref(), Some("a-keys.b.c.example.org"));
    }

    #[test]
    fn what_has_no_key_origin_is_refused() {
        for host in ["localhost", "127.0.0.1", "", ".example.org", "app-keys.example.org", "-a.example.org", "a_b.example.org", "app..example.org"] {
            assert_eq!(key_host(host), None, "{host:?}");
        }
        let long = format!("{}.example.org", "a".repeat(59));
        assert_eq!(key_host(&long), None, "the longer label would exceed 63 bytes");
        assert!(key_host(&format!("{}.example.org", "a".repeat(58))).is_some());
    }

    #[test]
    fn the_mapping_is_its_own_inverse() {
        for app in ["app.example.org", "x.y.example.org:8080", "a1.test.localhost"] {
            let k = key_host(app).unwrap();
            assert_eq!(app_host(&k).as_deref(), Some(app));
        }
        assert_eq!(app_host("app.example.org"), None, "an application host is not a key origin");
        assert_eq!(app_host("-keys.example.org"), None);
    }

    #[test]
    fn collisions_are_found_in_both_directions() {
        assert!(collides("app.example.org", "app-keys.example.org"), "claiming <x>-keys when <x> exists");
        assert!(collides("app-keys.example.org", "app.example.org"), "claiming <x> when <x>-keys exists");
        assert!(collides("app.example.org", "APP.example.org"));
        assert!(!collides("app.example.org", "other.example.org"));
        assert!(!collides("app.example.org", "app.example.net"));
    }

    #[test]
    fn a_configured_origin_serves_its_two_names_and_nothing_else() {
        let names = Names { origin: Some("https://app.example.org"), keys_host: None, tls: false };
        let app = place_of(&names, Some("APP.example.org")).unwrap();
        assert_eq!((app.role, app.app_host.as_str(), app.keys_host.as_str()), (Role::App, "app.example.org", "app-keys.example.org"));
        assert_eq!(app.keys_origins(), ["https://app-keys.example.org"]);
        let keys = place_of(&names, Some("app-keys.example.org")).unwrap();
        assert_eq!((keys.role, keys.app_origins()), (Role::Keys, vec!["https://app.example.org".to_string()]));
        // A sibling is neither: it gets nothing, and so cannot be framed by or frame anything here.
        assert_eq!(place_of(&names, Some("other-keys.example.org")), Err(PlaceError::NotServed));
        assert_eq!(place_of(&names, Some("other.example.org")), Err(PlaceError::NotServed));
        assert_eq!(place_of(&names, None), Err(PlaceError::NoHost));
    }

    #[test]
    fn without_a_configured_origin_the_host_decides_and_both_schemes_are_possible() {
        let plain = Names::default();
        let app = place_of(&plain, Some("app.t.localhost:8443")).unwrap();
        assert_eq!(app.role, Role::App);
        assert_eq!(app.keys_origins(), ["https://app-keys.t.localhost:8443", "http://app-keys.t.localhost:8443"]);
        let keys = place_of(&plain, Some("app-keys.t.localhost:8443")).unwrap();
        assert_eq!((keys.role, keys.app_host.as_str()), (Role::Keys, "app.t.localhost:8443"));
        assert!(keys.is_app_origin("http://app.t.localhost:8443") && !keys.is_app_origin("http://evil.t.localhost:8443"));
        assert_eq!(place_of(&Names { tls: true, ..Names::default() }, Some("app.example.org")).unwrap().schemes, ["https"]);
        // A host that cannot have a key origin gets no shell at all: no fallback with keys in the application's origin.
        for host in ["127.0.0.1:8443", "localhost", "app"] {
            assert_eq!(place_of(&plain, Some(host)), Err(PlaceError::NoKeyOrigin), "{host}");
        }
    }

    #[test]
    fn the_names_are_checked_at_start() {
        let ok = |origin, keys_host| check_names(&Names { origin, keys_host, tls: false });
        assert!(ok(None, None).is_ok());
        assert!(ok(Some("https://app.example.org"), None).is_ok());
        assert!(ok(Some("https://app.example.org"), Some("keys.example.org")).is_ok());
        assert!(ok(Some("https://127.0.0.1:8443"), None).is_err(), "no key origin can be derived");
        assert!(ok(Some("https://127.0.0.1:8443"), Some("keys.example.org")).is_ok(), "unless one is given");
        assert!(ok(Some("https://app.example.org"), Some("app.example.org")).is_err());
        assert!(ok(None, Some("keys.example.org")).is_err(), "a key host without the origin that frames it");
        assert!(ok(Some("ftp://app.example.org"), None).is_err());
        let given = Names { origin: Some("https://127.0.0.1:8443"), keys_host: Some("Keys.example.org"), tls: true };
        let p = place_of(&given, Some("keys.example.org")).unwrap();
        assert_eq!((p.role, p.app_host.as_str()), (Role::Keys, "127.0.0.1:8443"));
    }
}
