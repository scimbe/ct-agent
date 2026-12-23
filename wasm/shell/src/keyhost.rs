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
}
