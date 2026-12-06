//! Release versions with a pre-release part (`0.9.0-ctwrap.rc.1`), ordered as SemVer 2.0 orders
//! them: `0.8.1 < 0.9.0-ctwrap.rc.1 < 0.9.0-ctwrap.rc2 < 0.9.0`.
//!
//! A release tag is `v` + such a version. The tag comes from an unauthenticated API response
//! or from the operator's command line and becomes a URL path segment, so [`Version::parse`]
//! accepts nothing but digits, ASCII letters, `.` and `-` in the fixed shape below.

use std::cmp::Ordering;

/// One dot-separated part of the pre-release: numeric parts order numerically and below
/// alphanumeric ones (SemVer 2.0, item 11).
#[derive(Debug, Clone, PartialEq, Eq)]
enum Ident {
    Num(u64),
    Text(String),
}

impl Ord for Ident {
    fn cmp(&self, other: &Self) -> Ordering {
        match (self, other) {
            (Ident::Num(a), Ident::Num(b)) => a.cmp(b),
            (Ident::Num(_), Ident::Text(_)) => Ordering::Less,
            (Ident::Text(_), Ident::Num(_)) => Ordering::Greater,
            (Ident::Text(a), Ident::Text(b)) => a.cmp(b),
        }
    }
}

impl PartialOrd for Ident {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

/// `MAJOR.MINOR.PATCH[-PRE]`. Build metadata (`+...`) is not accepted: no release carries it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Version {
    core: [u64; 3],
    pre: Vec<Ident>,
}

impl Version {
    /// Parse `0.9.0`, `v0.9.0`, `0.9.0-ctwrap.rc.1`. `None` for anything else.
    pub(crate) fn parse(text: &str) -> Option<Version> {
        let text = text.strip_prefix('v').unwrap_or(text);
        let (core, pre) = match text.split_once('-') {
            Some((core, pre)) => (core, Some(pre)),
            None => (text, None),
        };
        let mut numbers = core.split('.').map(numeric);
        let core = [numbers.next()??, numbers.next()??, numbers.next()??];
        if numbers.next().is_some() {
            return None;
        }
        let pre = match pre {
            None => Vec::new(),
            Some(pre) => pre.split('.').map(ident).collect::<Option<Vec<_>>>()?,
        };
        Some(Version { core, pre })
    }

    /// A release proper, not a candidate.
    pub(crate) fn is_stable(&self) -> bool {
        self.pre.is_empty()
    }

    /// The first part of the pre-release (the word before `.rc.1` in `0.9.0-ctwrap.rc.1`): the line of
    /// candidates this version belongs to.
    pub(crate) fn pre_line(&self) -> Option<&str> {
        match self.pre.first() {
            Some(Ident::Text(t)) => Some(t),
            _ => None,
        }
    }
}

fn numeric(part: &str) -> Option<u64> {
    if part.is_empty() || part.len() > 9 || !part.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    part.parse().ok()
}

fn ident(part: &str) -> Option<Ident> {
    if part.is_empty() || part.len() > 32 || !part.bytes().all(|b| b.is_ascii_alphanumeric()) {
        return None;
    }
    Some(match numeric(part) {
        Some(n) if part.bytes().all(|b| b.is_ascii_digit()) => Ident::Num(n),
        _ => Ident::Text(part.to_string()),
    })
}

impl Ord for Version {
    fn cmp(&self, other: &Self) -> Ordering {
        self.core.cmp(&other.core).then_with(|| match (self.pre.is_empty(), other.pre.is_empty()) {
            (true, true) => Ordering::Equal,
            (true, false) => Ordering::Greater, // a release is newer than its own candidates
            (false, true) => Ordering::Less,
            (false, false) => self.pre.cmp(&other.pre),
        })
    }
}

impl PartialOrd for Version {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

/// The release tag of a version given as `0.9.0` or `v0.9.0`: `v0.9.0`. `Err` names what was
/// wrong, for a value the operator typed.
pub(crate) fn tag_for(version: &str) -> Result<String, String> {
    let version = version.trim();
    if Version::parse(version).is_none() {
        return Err(format!(
            "{version:?} is not a release version (expected MAJOR.MINOR.PATCH, optionally with a \
             pre-release part such as 0.9.0-ctwrap.rc.1)"
        ));
    }
    Ok(format!("v{}", version.strip_prefix('v').unwrap_or(version)))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn v(s: &str) -> Version {
        Version::parse(s).unwrap_or_else(|| panic!("{s} must parse"))
    }

    #[test]
    fn candidates_order_between_the_releases_around_them() {
        let ordered = ["0.8.1", "0.9.0-ctwrap.rc.1", "0.9.0-ctwrap.rc.2", "0.9.0-ctwrap.rc.10", "0.9.0-ctwrap.rc1", "0.9.0-rc.1", "0.9.0-rc.2", "0.9.0-rc.10", "0.9.0", "0.9.1", "0.10.0", "1.0.0"];
        for pair in ordered.windows(2) {
            assert!(v(pair[0]) < v(pair[1]), "{} < {}", pair[0], pair[1]);
            assert!(v(pair[1]) > v(pair[0]));
        }
        assert_eq!(v("v0.9.0-ctwrap.rc.1"), v("0.9.0-ctwrap.rc.1"));
        // Parts compare one by one: a number inside a part is text ("rc10" < "rc2"), which is
        // why the candidates are numbered in a part of their own (rc.1, rc.2, ... rc.10).
        assert!(v("0.9.0-ctwrap.rc10") < v("0.9.0-ctwrap.rc2"));
        // A numeric part orders below a text part, and numerically among themselves.
        assert!(v("1.0.0-2") < v("1.0.0-10") && v("1.0.0-10") < v("1.0.0-a"));
    }

    #[test]
    fn only_the_fixed_shape_parses() {
        for bad in ["", "v", "1", "1.2", "1.2.3.4", "1.2.x", "1..3", "1.2.3-", "1.2.3-a..b", "1.2.3-a/b", "1.2.3+build", "1.2.3-ä", "v1.2.3/../x", "1.2.3?x", "latest", "99999999999.1.1"] {
            assert!(Version::parse(bad).is_none(), "{bad:?} must not parse");
            assert!(tag_for(bad).is_err(), "{bad:?}");
        }
        assert!(Version::parse(" 1.2.3").is_none() && Version::parse("1.2.3 ").is_none());
        assert!(v("0.9.0").is_stable() && !v("0.9.0-ctwrap.rc.1").is_stable());
        assert_eq!(v("0.9.0-ctwrap.rc.1").pre_line(), Some(crate::wrap::release::CANDIDATE_LINE));
        assert_eq!(v("0.9.0-1.x").pre_line(), None);
        assert_eq!(tag_for("0.9.0-ctwrap.rc.1").unwrap(), "v0.9.0-ctwrap.rc.1");
        assert_eq!(tag_for(" v0.8.1 ").unwrap(), "v0.8.1");
    }
}
