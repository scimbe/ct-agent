//! What ct-wrap keeps on disk.
//!
//! `expose` (`<state>/wrap/expose/<name>/`): the operator key and the three handshake keys,
//! the certificate of its listener, the configuration, the signed manifest and the redemption
//! journal. `wrap` (`<state>/wrap/join/<name>/`): the member's keys, the channel it joined,
//! the pinned manifest and the grant. Every secret is a file of mode 0600 in a directory of
//! mode 0700; nothing here is ever sent anywhere.
//!
//! The journal is the one file two processes write: the running `expose` (a redemption) and a
//! command beside it (`invite`, `revoke`, `confirm`). Both take the directory's lock, read
//! what the other appended, and append one line that is on disk before the call returns. The
//! one-time property of an invitation is exactly that write.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::time::Duration;

use ct_common::channel::ChannelId;
use ct_common::ctwrap::channel_id::{
    edge_ca_list_hash, ManifestBody, ManifestPin, PolicyFlags, ServiceProto, WrapChannelDescriptor, WrapManifest,
    WrapService,
};
use ct_common::ctwrap::drain::{self, DrainError, DrainFault, DrainParam, DrainSource};
use ct_common::ctwrap::e2e::SUITE_ID_E2E1;
use ct_common::ctwrap::grant::{GrantAny, SignedChannelGrantV2};
use ct_common::ctwrap::hybrid_sig::HybridSigningKey;
use ct_common::ctwrap::invite::{JournalEntry, JournalError, RedeemKey, RedemptionJournal};
use ct_common::ctwrap::mlkem::{MlKemKeypair, MlKemPublicKey, MLKEM768_SEED_LEN};
use ed25519_dalek::SigningKey;
use rand::rngs::OsRng;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use super::fwd::Limits;
use super::fwd_wire::{valid_service_name, Proto};
use super::policy::{service_target, ServiceTarget, TargetPolicy};
use crate::codec::{hex_decode, hex_encode, now_unix};
use crate::secret_file::{create_private_dir_all, sync_parent_dir, write_durable, write_private};

fn invalid(msg: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, msg.into())
}

/// Decode hex of any length.
pub fn unhex(s: &str) -> Option<Vec<u8>> {
    if !s.len().is_multiple_of(2) {
        return None;
    }
    let digit = |b: u8| match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        _ => None,
    };
    s.as_bytes().chunks(2).map(|p| Some(digit(p[0])? << 4 | digit(p[1])?)).collect()
}

/// `<state dir>/wrap`.
pub fn root() -> io::Result<PathBuf> {
    root_from(|k| std::env::var(k).ok(), cfg!(windows))
        .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "no state directory: set CT_AGENT_STATE_DIR or HOME"))
}

/// [`root`] with its environment made explicit. The state directory is `CT_AGENT_STATE_DIR`,
/// else `$HOME/.ct-agent` -- and on Windows, where a plain shell sets no `HOME`, the
/// directory `.ct-agent` in `%USERPROFILE%`: `expose` and `wrap` are one command each on a
/// machine nobody prepared, and that must not start with setting a variable by hand.
fn root_from(f: impl Fn(&str) -> Option<String>, windows: bool) -> Option<PathBuf> {
    crate::events::state_dir_from(&f)
        .or_else(|| {
            let profile = f("USERPROFILE").filter(|p| windows && !p.trim().is_empty())?;
            Some(PathBuf::from(profile.trim()).join(".ct-agent"))
        })
        .map(|d| d.join("wrap"))
}

#[cfg(test)]
mod root_tests {
    use super::root_from;
    use std::path::PathBuf;

    fn env(pairs: &'static [(&'static str, &'static str)]) -> impl Fn(&str) -> Option<String> {
        move |k| pairs.iter().find(|(n, _)| *n == k).map(|(_, v)| v.to_string())
    }

    #[test]
    fn the_state_directory_needs_no_variable_set_by_hand() {
        assert_eq!(root_from(env(&[("CT_AGENT_STATE_DIR", "/s"), ("HOME", "/h")]), false), Some(PathBuf::from("/s/wrap")));
        assert_eq!(root_from(env(&[("HOME", "/h")]), false), Some(PathBuf::from("/h/.ct-agent/wrap")));
        // A plain Windows shell: no HOME, the profile directory is what there is.
        let profile = PathBuf::from("profile-of-u");
        assert_eq!(root_from(env(&[("USERPROFILE", "profile-of-u")]), true), Some(profile.join(".ct-agent").join("wrap")));
        assert_eq!(root_from(env(&[("USERPROFILE", "profile-of-u"), ("HOME", "/h")]), true), Some(PathBuf::from("/h/.ct-agent/wrap")), "HOME wins where it is set");
        // Elsewhere USERPROFILE means nothing, and nothing set is still an error.
        assert_eq!(root_from(env(&[("USERPROFILE", "/x")]), false), None);
        assert_eq!(root_from(env(&[]), true), None);
    }
}

/// The directory of the `expose` named `name`.
pub fn expose_dir(name: &str) -> io::Result<PathBuf> {
    named(name, "expose")
}

/// The operator key of the `expose` named `name`: what endorses another service's first
/// registration ([`ExposeConfig::endorse_with`]).
pub fn operator_key_of(name: &str) -> io::Result<HybridSigningKey> {
    let dir = expose_dir(name)?;
    Ok(HybridSigningKey::from_secret_bytes(&*read_exact_file::<64>(&dir.join("operator.key"))?))
}

/// The directory of the joined channel named `name`.
pub fn join_dir(name: &str) -> io::Result<PathBuf> {
    named(name, "join")
}

fn named(name: &str, kind: &str) -> io::Result<PathBuf> {
    if !valid_service_name(name) {
        return Err(invalid(format!("{name:?} is not a valid name (a-z, 0-9, '-', at most 63 characters)")));
    }
    Ok(root()?.join(kind).join(name))
}

/// The names under `<state>/wrap/<kind>`, sorted.
pub fn list(kind: &str) -> Vec<String> {
    let Ok(root) = root() else { return Vec::new() };
    let mut names: Vec<String> = fs::read_dir(root.join(kind))
        .into_iter()
        .flatten()
        .flatten()
        .filter(|e| e.path().is_dir())
        .filter_map(|e| e.file_name().into_string().ok())
        .filter(|n| valid_service_name(n))
        .collect();
    names.sort();
    names
}

fn read_exact_file<const N: usize>(path: &Path) -> io::Result<Zeroizing<[u8; N]>> {
    let bytes = Zeroizing::new(fs::read(path).map_err(|e| io::Error::new(e.kind(), format!("{}: {e}", path.display())))?);
    let mut out = Zeroizing::new([0u8; N]);
    if bytes.len() != N {
        return Err(invalid(format!("{}: {} bytes, expected {N}", path.display(), bytes.len())));
    }
    out.copy_from_slice(&bytes);
    Ok(out)
}

// ---- the directory lock ---------------------------------------------------------------

/// Exclusive lock on a state directory, held while a process reads and extends the journal.
pub struct DirLock {
    #[allow(dead_code)]
    file: File,
    /// Where no advisory lock exists, the lock is a file that exists while it is held.
    #[allow(dead_code)]
    held: Option<PathBuf>,
}

/// Take the lock of `dir`, waiting for another holder.
#[cfg(unix)]
pub fn lock(dir: &Path) -> io::Result<DirLock> {
    use std::os::unix::io::AsRawFd;
    let file = OpenOptions::new().create(true).truncate(false).write(true).open(dir.join("lock"))?;
    // SAFETY: `flock` on a descriptor this function owns; no memory is involved. The kernel
    // releases the lock when the descriptor is closed, also when the holder dies.
    let rc = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX) };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(DirLock { file, held: None })
}

/// Take the lock of `dir`, waiting for another holder. Without `flock` the lock is a file
/// created exclusively and removed on release; one left behind by a holder that died is
/// taken over after a minute (a holder keeps it for milliseconds).
#[cfg(not(unix))]
pub fn lock(dir: &Path) -> io::Result<DirLock> {
    let path = dir.join("lock.held");
    let deadline = std::time::Instant::now() + Duration::from_secs(20);
    loop {
        match OpenOptions::new().create_new(true).write(true).open(&path) {
            Ok(file) => return Ok(DirLock { file, held: Some(path) }),
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {
                let stale = fs::metadata(&path)
                    .and_then(|m| m.modified())
                    .ok()
                    .and_then(|t| t.elapsed().ok())
                    .is_some_and(|age| age > Duration::from_secs(60));
                if stale {
                    let _ = fs::remove_file(&path);
                } else if std::time::Instant::now() > deadline {
                    return Err(io::Error::new(io::ErrorKind::TimedOut, format!("{} is held by another process", path.display())));
                } else {
                    std::thread::sleep(Duration::from_millis(20));
                }
            }
            Err(e) => return Err(e),
        }
    }
}

impl Drop for DirLock {
    fn drop(&mut self) {
        if let Some(path) = self.held.take() {
            let _ = fs::remove_file(path);
        }
    }
}

// ---- configuration --------------------------------------------------------------------

/// One service of a `wrap.toml`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ServiceConfig {
    /// Name members ask for.
    pub name: String,
    /// `tcp` (default) or `udp`.
    #[serde(default = "default_proto")]
    pub proto: String,
    /// `host:port` of the service.
    pub target: String,
    /// The local port `wrap` offers by default; the target's port if absent.
    #[serde(default)]
    pub port: Option<u16>,
}

fn default_proto() -> String {
    "tcp".to_string()
}

/// The `[limits]` table of a `wrap.toml`. Absent values are the defaults of [`Limits`].
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct LimitsConfig {
    /// Streams and flows of one member at a time.
    #[serde(default)]
    pub max_streams: Option<usize>,
    /// Receive window per stream, KiB.
    #[serde(default)]
    pub window_kib: Option<u32>,
    /// Seconds to wait for the service to accept a connection.
    #[serde(default)]
    pub dial_timeout_secs: Option<u64>,
    /// Seconds without a byte after which a TCP stream is closed; 0 or absent: never.
    #[serde(default)]
    pub stream_idle_secs: Option<u64>,
    /// Seconds without a datagram after which a UDP flow is forgotten.
    #[serde(default)]
    pub udp_idle_secs: Option<u64>,
    /// Keepalive interval of a session, seconds; 0 switches it off.
    #[serde(default)]
    pub keepalive_secs: Option<u64>,
}

impl LimitsConfig {
    /// The limits this table describes.
    pub fn limits(&self) -> Result<Limits, String> {
        let d = Limits::default();
        let limits = Limits {
            max_streams: self.max_streams.unwrap_or(d.max_streams),
            window: match self.window_kib {
                Some(k) => k.checked_mul(1024).ok_or("window_kib is too large")?,
                None => d.window,
            },
            dial_timeout: self.dial_timeout_secs.map(Duration::from_secs).unwrap_or(d.dial_timeout),
            stream_idle: match self.stream_idle_secs {
                Some(0) | None => None,
                Some(s) => Some(Duration::from_secs(s)),
            },
            udp_idle: self.udp_idle_secs.map(Duration::from_secs).unwrap_or(d.udp_idle),
            keepalive: self.keepalive_secs.map(Duration::from_secs).unwrap_or(d.keepalive),
        };
        limits.validate()?;
        Ok(limits)
    }
}

/// The `[rekey]` table of a `wrap.toml`: how long a session past its key bound may go on
/// finishing the streams it carries (the rekey drain limit). Absent values are the defaults
/// of `ct_common::ctwrap::drain`; the environment and the command line override this table.
///
/// `expose` reads it from the `wrap.toml` it was initialized with. `wrap` reads the same
/// table from a file `wrap.toml` in the member's state directory ([`MemberConfig`]).
#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct RekeyConfig {
    /// Seconds a drain may last: 30 to 7200. Never 0, never unbounded.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub drain_max_secs: Option<i64>,
    /// Bytes a draining session may carry, both directions together: 1 MiB to 2 GiB.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub drain_max_bytes: Option<i64>,
}

impl RekeyConfig {
    /// Whether the table says nothing (and is left out when the configuration is stored).
    pub fn is_unset(&self) -> bool {
        self.drain_max_secs.is_none() && self.drain_max_bytes.is_none()
    }

    /// The two values as the file layer of `ct_common::ctwrap::drain::resolve`. A negative
    /// number is refused here, with the text of an unbounded drain: that is what it means.
    pub fn file_values(&self) -> Result<(Option<u64>, Option<u64>), DrainError> {
        let one = |param: DrainParam, value: Option<i64>| match value {
            None => Ok(None),
            Some(v) => u64::try_from(v)
                .map(Some)
                .map_err(|_| DrainError { param, source: DrainSource::File, given: v.to_string(), fault: DrainFault::Unbounded }),
        };
        Ok((one(DrainParam::Secs, self.drain_max_secs)?, one(DrainParam::Bytes, self.drain_max_bytes)?))
    }

    /// Check the table on its own.
    pub fn validate(&self) -> Result<(), String> {
        let (secs, bytes) = self.file_values().map_err(|e| e.to_string())?;
        drain::check_file(secs, bytes).map_err(|e| e.to_string())
    }
}

/// Name of the optional configuration file in a member's state directory.
pub const MEMBER_CONFIG_FILE: &str = "wrap.toml";

/// The optional `wrap.toml` of a member (`<state>/wrap/join/<name>/wrap.toml`): what `wrap run`
/// reads besides its options and the environment. It has one table, `[rekey]`.
#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct MemberConfig {
    /// The rekey drain limit.
    #[serde(default)]
    pub rekey: RekeyConfig,
}

impl MemberConfig {
    /// Parse a member's `wrap.toml`.
    pub fn from_toml(text: &str) -> Result<Self, String> {
        let config: Self = toml::from_str(text).map_err(|e| format!("{MEMBER_CONFIG_FILE}: {e}"))?;
        config.rekey.validate()?;
        Ok(config)
    }

    /// The file in `dir`, or the empty configuration when there is none.
    pub fn load(dir: &Path) -> io::Result<Self> {
        let path = dir.join(MEMBER_CONFIG_FILE);
        match fs::read_to_string(&path) {
            Ok(text) => Self::from_toml(&text).map_err(|e| invalid(format!("{}: {e}", path.display()))),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(Self::default()),
            Err(e) => Err(io::Error::new(e.kind(), format!("{}: {e}", path.display()))),
        }
    }
}

/// Name of the one service of a channel with a browser entrance.
pub const WEB_SERVICE: &str = "web";
/// Lifetime of a grant a browser holds, unless `[web] grant_secs` says otherwise.
pub const WEB_GRANT_SECS: u64 = 3600;

/// The `[web]` table of a `wrap.toml` (`expose --web`): the browser entrance of a channel.
/// The agent delivers the shell (page, service worker, wasm module) on this listener, answers
/// the shell's requests below `/.ct-wrap/` and is the far end of the tunnel socket. The
/// application itself is the channel's service `web`, reached through the tunnel only.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct WebConfig {
    /// Address the browser entrance binds (TCP, HTTP), `ip:port`.
    pub listen: String,
    /// The origin browsers use, `https://app.example` (no path): the application's host. The
    /// key origin (`https://app-keys.example`, see `keys_host`) is its sibling; the tunnel
    /// socket is given to pages of the key origin only, and the key origin is framed by pages
    /// of this one only. Absent: the host a request names itself (`Host`) decides, which is
    /// right for a listener browsers reach directly and wrong behind anything that rewrites
    /// `Host`; a host that has no key origin (an address, a single label) is refused then.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub origin: Option<String>,
    /// The key origin's host (`keys.example:8443`) if it is not the one derived from `origin`
    /// (first label plus `-keys`). Needs `origin`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub keys_host: Option<String>,
    /// Directory of the shell bundle (the output of `wasm/web/build.sh`, or the bundle of a
    /// release). `CT_WRAP_WEB_BUNDLE`, then `ct-wrap-web` next to the binary, if absent.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bundle: Option<String>,
    /// File with the hybrid public key the bundle's `manifest.sig` must verify with. With it
    /// a bundle that is not signed by that key is delivered to nobody.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signed_by: Option<String>,
    /// TLS certificate chain (PEM) of the listener. With `tls_key`: the listener speaks TLS
    /// 1.3 with the hybrid key exchange X25519MLKEM768 and nothing else. Without: plain HTTP,
    /// for a loopback listener behind something that terminates TLS on this host.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tls_cert: Option<String>,
    /// Private key (PEM, PKCS#8) to `tls_cert`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tls_key: Option<String>,
    /// Lifetime of a grant a browser holds, seconds ([`WEB_GRANT_SECS`] if absent). The
    /// browser renews it over its session at half of that; membership itself lasts as long
    /// as the invitation said (`expose invite --grant-valid`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub grant_secs: Option<u64>,
    /// Make cookies that are not `HttpOnly` visible to the application's page scripts.
    #[serde(default)]
    pub script_cookies: bool,
    /// The `Host` the application expects, if it is not the public host name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host: Option<String>,
    /// Upper bound of a request body in bytes (the worker holds a body in memory).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_body_bytes: Option<u64>,
    /// Count handshakes against the address in `X-Forwarded-For` when the connection comes
    /// from this host. For a listener behind a local TLS terminator that sets the header;
    /// never for a listener browsers reach directly (they could name any address).
    #[serde(default)]
    pub forwarded_for: bool,
}

impl WebConfig {
    /// Lifetime of a browser's grant.
    pub fn grant_secs(&self) -> u64 {
        self.grant_secs.unwrap_or(WEB_GRANT_SECS)
    }

    /// The bundle directory: configured, else `CT_WRAP_WEB_BUNDLE`, else `ct-wrap-web` next
    /// to the running binary.
    pub fn bundle_dir(&self) -> Result<PathBuf, String> {
        if let Some(dir) = &self.bundle {
            return Ok(PathBuf::from(dir));
        }
        if let Some(dir) = std::env::var("CT_WRAP_WEB_BUNDLE").ok().filter(|d| !d.trim().is_empty()) {
            return Ok(PathBuf::from(dir));
        }
        let beside = std::env::current_exe().ok().and_then(|exe| exe.parent().map(|d| d.join("ct-wrap-web")));
        match beside {
            Some(dir) if dir.join("manifest.json").is_file() => Ok(dir),
            _ => Err("web: no shell bundle: say --web-bundle DIR (bundle = \"DIR\" under [web]) or set CT_WRAP_WEB_BUNDLE".to_string()),
        }
    }

    fn validate(&self) -> Result<(), String> {
        self.listen.parse::<std::net::SocketAddr>().map_err(|e| format!("web listen {:?}: {e}", self.listen))?;
        if let Some(origin) = &self.origin {
            let rest = origin.strip_prefix("https://").or_else(|| origin.strip_prefix("http://"));
            if !rest.is_some_and(|r| !r.is_empty() && !r.contains(['/', '?', '#', ' '])) {
                return Err(format!("web origin {origin:?}: an origin looks like https://app.example or https://app.example:8443"));
            }
        }
        if self.tls_cert.is_some() != self.tls_key.is_some() {
            return Err("web: tls_cert and tls_key belong together".to_string());
        }
        ct_wrap_shell::keyhost::check_names(&self.names()).map_err(|e| format!("web: {e}"))?;
        match self.grant_secs {
            Some(s) if !(10..=90 * 86_400).contains(&s) => Err("web grant_secs: between 10 seconds and 90 days".to_string()),
            _ => Ok(()),
        }
    }

    /// The names the entrance is configured with, for the choice of role by `Host`.
    pub fn names(&self) -> ct_wrap_shell::keyhost::Names<'_> {
        ct_wrap_shell::keyhost::Names { origin: self.origin.as_deref(), keys_host: self.keys_host.as_deref(), tls: self.tls_cert.is_some() }
    }

    /// The origin browsers use: configured, else derived from the listener.
    pub fn public_origin(&self) -> String {
        match &self.origin {
            Some(o) => o.clone(),
            None => format!("{}://{}", if self.tls_cert.is_some() { "https" } else { "http" }, self.listen),
        }
    }
}

/// A `wrap.toml`: everything an `expose` is configured with.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ExposeConfig {
    /// Address the session listener binds (UDP, QUIC), `ip:port`.
    pub listen: String,
    /// Addresses members reach that listener at, `host:port`. They go into the manifest.
    /// May be empty when the channel has an edge relay ([`ExposeConfig::edges`]): a provider
    /// behind NAT has no address a member could dial.
    #[serde(default)]
    pub advertise: Vec<String>,
    /// Address the byte store binds (TCP, HTTP); the listener's address if absent.
    #[serde(default)]
    pub plane_listen: Option<String>,
    /// URL members reach the byte store at; `http://<first advertise>` if absent.
    #[serde(default)]
    pub plane_url: Option<String>,
    /// URL of a control plane that stores and serves the channel's public bytes (manifest,
    /// invitations, redemption requests, grants, the revocation list). With it this `expose`
    /// runs no byte store of its own: it publishes there and answers the requests members
    /// leave there. The operator key and the journal stay on this host either way.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub control_plane: Option<String>,
    /// Name of another `expose` service on this host whose operator key endorses this one's
    /// first registration at the control plane. An account that already has a service takes
    /// a service with a new operator key only with such an endorsement: the account's login
    /// alone (an RS256 token) does not add one. Not needed for the first service of an
    /// account, and not part of the manifest or the channel id.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub endorse_with: Option<String>,
    /// Edge relays, `host:port` of an edge's channel relay listener: where this `expose` and a
    /// member meet when the member cannot dial an `advertise` address. The session through
    /// a relay is the same end-to-end session; the edge forwards its ciphertext.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub edges: Vec<String>,
    /// The CA certificates (DER, hex) the edge relays' certificates are issued under. Part of
    /// the channel id: fixed when the channel is created.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub edge_cas: Vec<String>,
    /// Whether a redemption waits for `expose confirm`. Part of the channel id.
    #[serde(default)]
    pub confirm: bool,
    /// Whether a service may be on another host than this one.
    #[serde(default)]
    pub allow_remote: bool,
    /// Whether the warning about loopback-trusting services was accepted.
    #[serde(default)]
    pub accept_loopback_trust: bool,
    /// Limits.
    #[serde(default)]
    pub limits: LimitsConfig,
    /// The rekey drain limit (`[rekey]`). Not part of the manifest or the channel id: it is
    /// this side's own rule and can be changed with `expose reconfigure`.
    #[serde(default, skip_serializing_if = "RekeyConfig::is_unset")]
    pub rekey: RekeyConfig,
    /// Services.
    #[serde(default, rename = "service")]
    pub services: Vec<ServiceConfig>,
    /// The browser entrance (`expose --web`). A channel with one has exactly one service,
    /// `web` (TCP): a grant held by a browser reaches the web application and nothing else.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub web: Option<WebConfig>,
}

impl ExposeConfig {
    /// Parse a `wrap.toml`.
    pub fn from_toml(text: &str) -> Result<Self, String> {
        toml::from_str(text).map_err(|e| format!("wrap.toml: {e}"))
    }

    /// The target policy.
    pub fn policy(&self) -> TargetPolicy {
        TargetPolicy { allow_remote: self.allow_remote }
    }

    /// The services, checked against the policy.
    pub fn targets(&self) -> Result<Vec<ServiceTarget>, String> {
        if self.services.is_empty() {
            return Err("no service configured".to_string());
        }
        let mut seen = BTreeSet::new();
        let mut out = Vec::new();
        for s in &self.services {
            let proto = match s.proto.as_str() {
                "tcp" => Proto::Tcp,
                "udp" => Proto::Udp,
                other => return Err(format!("service {}: proto must be tcp or udp, not {other:?}", s.name)),
            };
            if !seen.insert(s.name.clone()) {
                return Err(format!("service {}: named twice", s.name));
            }
            out.push(service_target(&s.name, proto, &s.target, self.policy())?);
        }
        Ok(out)
    }

    /// Check everything that can be checked without touching the network.
    pub fn validate(&self) -> Result<(), String> {
        self.listen.parse::<std::net::SocketAddr>().map_err(|e| format!("listen {:?}: {e}", self.listen))?;
        if let Some(p) = &self.plane_listen {
            p.parse::<std::net::SocketAddr>().map_err(|e| format!("plane_listen {p:?}: {e}"))?;
        }
        if let Some(web) = &self.web {
            web.validate()?;
            if self.confirm {
                // The shell has no state for "wait until the provider confirmed".
                return Err("web: a channel with a browser entrance cannot have confirm = true".to_string());
            }
            let only_web = matches!(self.services.as_slice(), [s] if s.name == WEB_SERVICE && s.proto == "tcp");
            if !only_web {
                return Err(format!(
                    "web: a channel with a browser entrance has exactly one service, {WEB_SERVICE:?} (tcp): what a browser's grant reaches is that application and nothing else"
                ));
            }
        }
        // A channel with a browser entrance needs no address for `wrap`: browsers come in
        // through the entrance.
        if self.advertise.is_empty() && self.edges.is_empty() && self.web.is_none() {
            return Err("advertise: at least one host:port members can reach, or an edge relay (edges)".to_string());
        }
        for a in &self.advertise {
            super::policy::parse_host_port(a).map_err(|e| format!("advertise {a:?}: {e}"))?;
        }
        for e in &self.edges {
            super::policy::parse_host_port(e).map_err(|err| format!("edges {e:?}: {err}"))?;
        }
        if !self.edges.is_empty() {
            // An edge admits a member of this profile only if its control plane has the
            // channel and the member's grant: without publishing there, no relay.
            if self.control_plane.is_none() {
                return Err("edges: an edge relay needs control_plane, the control plane that edge asks about the channel".to_string());
            }
            if self.edge_cas.is_empty() {
                return Err("edges: an edge relay needs edge_cas, the CA its certificate is pinned to".to_string());
            }
        }
        self.edge_ca_ders()?;
        if let Some(cp) = &self.control_plane {
            if !(cp.starts_with("http://") || cp.starts_with("https://")) {
                return Err(format!("control_plane {cp:?}: must start with http:// or https://"));
            }
            if self.plane_url.is_some() || self.plane_listen.is_some() {
                return Err("control_plane replaces the byte store of this expose: plane_url and plane_listen cannot be set with it".to_string());
            }
        }
        let url = self.plane_url();
        if !(url.starts_with("http://") || url.starts_with("https://")) || url.len() <= "https://".len() {
            return Err(format!("plane_url {url:?}: must be an http:// or https:// URL"));
        }
        self.limits.limits()?;
        self.rekey.validate()?;
        self.targets().map(|_| ())
    }

    /// The URL of the byte store: the control plane if one is configured, else this
    /// `expose` itself.
    pub fn plane_url(&self) -> String {
        match (&self.control_plane, &self.plane_url) {
            (Some(cp), _) => cp.trim_end_matches('/').to_string(),
            (None, Some(u)) => u.trim_end_matches('/').to_string(),
            (None, None) => match (self.advertise.first(), &self.web) {
                (Some(first), _) => format!("http://{first}"),
                // Browsers only: what an invitation names is the entrance itself.
                (None, Some(web)) => web.public_origin(),
                (None, None) => "http://".to_string(),
            },
        }
    }

    /// The edge CA certificates, decoded.
    pub fn edge_ca_ders(&self) -> Result<Vec<Vec<u8>>, String> {
        self.edge_cas
            .iter()
            .map(|c| unhex(c).filter(|d| !d.is_empty()).ok_or_else(|| "edge_cas: every entry is a DER certificate in hex".to_string()))
            .collect()
    }

    /// The manifest's edge list: the directly reachable addresses first, then the relays.
    fn manifest_edges(&self) -> Vec<String> {
        let relays = self.edges.iter().map(|e| format!("{}{e}", ct_common::ctwrap::channel_id::EDGE_RELAY_SCHEME));
        self.advertise.iter().cloned().chain(relays).collect()
    }

    /// The manifest's service list.
    fn manifest_services(&self) -> Result<Vec<WrapService>, String> {
        let targets = self.targets()?;
        Ok(self
            .services
            .iter()
            .zip(targets)
            .map(|(s, t)| WrapService {
                name: s.name.clone(),
                proto: if t.proto == Proto::Udp { ServiceProto::Udp } else { ServiceProto::Tcp },
                port: s.port.unwrap_or(t.port),
            })
            .collect())
    }
}

// ---- expose ---------------------------------------------------------------------------

/// The keys and files of one `expose`.
pub struct ExposeState {
    /// Its directory.
    pub dir: PathBuf,
    /// Configuration.
    pub config: ExposeConfig,
    /// Operator key (hybrid): signs grants, invitations and the manifest.
    pub operator: HybridSigningKey,
    /// Holder key (Ed25519).
    pub holder: SigningKey,
    /// Noise static key (X25519), private half.
    pub noise_private: Zeroizing<[u8; 32]>,
    /// Noise static key, public half.
    pub noise_public: [u8; 32],
    /// Static ML-KEM-768 key.
    pub mlkem: MlKemKeypair,
    /// The channel's salt.
    pub salt: [u8; 32],
    /// Whether the channel id commits to member confirmation.
    pub confirm: bool,
    /// The listener's certificate (DER): the one "edge CA" of a directly reached channel.
    pub tls_cert: Vec<u8>,
    /// The listener's private key (PKCS#8 DER).
    pub tls_key: Zeroizing<Vec<u8>>,
    /// The CA certificates (DER) of the channel's edge relays, as fixed at creation. With
    /// the listener's certificate they are the CA list the channel id commits to.
    pub edge_cas: Vec<Vec<u8>>,
}

impl ExposeState {
    /// Create the keys of a new `expose` in `dir`. Refuses a directory that already has some.
    pub fn create(dir: &Path, config: ExposeConfig) -> io::Result<Self> {
        config.validate().map_err(invalid)?;
        if dir.join("operator.key").exists() {
            return Err(io::Error::new(io::ErrorKind::AlreadyExists, format!("{} already holds a channel", dir.display())));
        }
        create_private_dir_all(dir)?;
        let operator = HybridSigningKey::generate(&mut OsRng);
        write_private(&dir.join("operator.key"), &operator.to_secret_bytes()[..])?;
        let mut holder = Zeroizing::new([0u8; 32]);
        OsRng.fill_bytes(&mut *holder);
        write_private(&dir.join("holder.key"), &holder[..])?;
        let state = Self::fresh_handshake_keys(dir, config, operator, SigningKey::from_bytes(&holder))?;
        state.publish(1)?;
        Ok(state)
    }

    /// New Noise, ML-KEM and listener keys and a new salt: a new channel id under the same
    /// operator. Used by `create` and by `rotate`.
    fn fresh_handshake_keys(dir: &Path, config: ExposeConfig, operator: HybridSigningKey, holder: SigningKey) -> io::Result<Self> {
        let noise = ct_common::noise::generate_static_keypair();
        write_private(&dir.join("noise.key"), &noise.private)?;
        let mut seed = Zeroizing::new([0u8; MLKEM768_SEED_LEN]);
        OsRng.fill_bytes(&mut *seed);
        write_private(&dir.join("mlkem.seed"), &seed[..])?;
        let mut salt = [0u8; 32];
        OsRng.fill_bytes(&mut salt);
        write_durable(&dir.join("salt"), &salt)?;
        let certified = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).map_err(io::Error::other)?;
        let tls_cert = certified.cert.der().to_vec();
        let tls_key = Zeroizing::new(certified.key_pair.serialize_der());
        write_durable(&dir.join("listener.cert"), &tls_cert)?;
        write_private(&dir.join("listener.key"), &tls_key)?;
        write_durable(&dir.join("confirm"), if config.confirm { b"1" } else { b"0" })?;
        let edge_cas = config.edge_ca_ders().map_err(invalid)?;
        // Written only for a channel that has some: a channel without an edge keeps exactly
        // the files it had before relays existed.
        if edge_cas.is_empty() {
            let _ = fs::remove_file(dir.join("edge-cas"));
        } else {
            write_durable(&dir.join("edge-cas"), config.edge_cas.join("\n").as_bytes())?;
        }
        Ok(Self {
            dir: dir.to_path_buf(),
            confirm: config.confirm,
            config,
            operator,
            holder,
            noise_private: Zeroizing::new(noise.private),
            noise_public: noise.public,
            mlkem: MlKemKeypair::from_seed(&seed),
            salt,
            tls_cert,
            tls_key,
            edge_cas,
        })
    }

    /// Load an `expose` from `dir`.
    pub fn load(dir: &Path) -> io::Result<Self> {
        let config: ExposeConfig = serde_json::from_slice(
            &fs::read(dir.join("config.json")).map_err(|e| io::Error::new(e.kind(), format!("{}: {e}", dir.display())))?,
        )
        .map_err(|e| invalid(format!("config.json: {e}")))?;
        let operator = HybridSigningKey::from_secret_bytes(&*read_exact_file::<64>(&dir.join("operator.key"))?);
        let holder = SigningKey::from_bytes(&*read_exact_file::<32>(&dir.join("holder.key"))?);
        let noise_private = read_exact_file::<32>(&dir.join("noise.key"))?;
        let noise_public = x25519_public(&noise_private);
        let mlkem = MlKemKeypair::from_seed(&*read_exact_file::<MLKEM768_SEED_LEN>(&dir.join("mlkem.seed"))?);
        let salt = *read_exact_file::<32>(&dir.join("salt"))?;
        let confirm = fs::read(dir.join("confirm"))? == b"1";
        let edge_cas = match fs::read_to_string(dir.join("edge-cas")) {
            Ok(text) => text
                .lines()
                .map(|l| unhex(l.trim()).filter(|d| !d.is_empty()).ok_or_else(|| invalid("edge-cas: not hex")))
                .collect::<io::Result<Vec<_>>>()?,
            Err(e) if e.kind() == io::ErrorKind::NotFound => Vec::new(),
            Err(e) => return Err(e),
        };
        Ok(Self {
            dir: dir.to_path_buf(),
            config,
            operator,
            holder,
            noise_private,
            noise_public,
            mlkem,
            salt,
            confirm,
            tls_cert: fs::read(dir.join("listener.cert"))?,
            tls_key: Zeroizing::new(fs::read(dir.join("listener.key"))?),
            edge_cas,
        })
    }

    /// What the channel id commits to.
    pub fn descriptor(&self) -> WrapChannelDescriptor {
        WrapChannelDescriptor {
            operator: self.operator.public().clone(),
            suite: SUITE_ID_E2E1,
            policy: PolicyFlags::legacy_forward(self.confirm),
            holder: self.holder.verifying_key().to_bytes(),
            noise: self.noise_public,
            mlkem: self.mlkem.public().clone(),
            edge_ca_hash: edge_ca_list_hash(&self.ca_list()),
            salt: self.salt,
        }
    }

    /// The CA list the channel id commits to: the certificate of this side's own listener
    /// (what a member pins on the direct path), then the CAs of the edge relays.
    pub fn ca_list(&self) -> Vec<Vec<u8>> {
        std::iter::once(self.tls_cert.clone()).chain(self.edge_cas.iter().cloned()).collect()
    }

    /// The channel id.
    pub fn channel(&self) -> ChannelId {
        self.descriptor().channel_id()
    }

    /// Sign and store the manifest with `serial`, and store the configuration it describes.
    fn publish(&self, serial: u64) -> io::Result<()> {
        let body = ManifestBody {
            serial,
            issued_at: now_unix(),
            cp_url: self.config.plane_url(),
            edges: self.config.manifest_edges(),
            edge_cas: self.ca_list(),
            services: self.config.manifest_services().map_err(invalid)?,
        };
        let manifest = WrapManifest::sign(self.descriptor(), body, &self.operator, &mut OsRng)
            .map_err(|e| invalid(format!("manifest: {e}")))?;
        write_durable(&self.dir.join("config.json"), &serde_json::to_vec_pretty(&self.config).map_err(io::Error::other)?)?;
        write_durable(&self.dir.join("manifest.bin"), &manifest.encode())
    }

    /// The signed manifest as stored.
    pub fn manifest_bytes(&self) -> io::Result<Vec<u8>> {
        fs::read(self.dir.join("manifest.bin"))
    }

    /// Replace the configuration (services, addresses, limits) and publish a manifest with the
    /// next serial. The channel id does not change; `confirm` cannot.
    pub fn reconfigure(&mut self, config: ExposeConfig) -> io::Result<u64> {
        config.validate().map_err(invalid)?;
        if config.confirm != self.confirm {
            return Err(invalid("confirm is part of the channel id and cannot change; use `expose rotate`"));
        }
        if config.edge_ca_ders().map_err(invalid)? != self.edge_cas {
            return Err(invalid(
                "the edge CA list is part of the channel id and cannot change; create a new channel for another edge CA",
            ));
        }
        let current = WrapManifest::decode(&self.manifest_bytes()?).map_err(|e| invalid(format!("manifest.bin: {e}")))?;
        let serial = current.body.serial.checked_add(1).ok_or_else(|| invalid("manifest serial exhausted"))?;
        self.config = config;
        self.publish(serial)?;
        Ok(serial)
    }

    /// Replace the handshake keys: a new channel id. The journal moves aside, so every grant
    /// and every open invitation of the old channel is gone with it. Returns the old id.
    pub fn rotate(self) -> io::Result<(ChannelId, Self)> {
        let old = self.channel();
        let dir = self.dir.clone();
        let _lock = lock(&dir)?;
        let retired = dir.join(format!("retired-{}", hex_encode(&old.0[..8])));
        create_private_dir_all(&retired)?;
        for f in ["journal.jsonl", "manifest.bin"] {
            if dir.join(f).exists() {
                fs::rename(dir.join(f), retired.join(f))?;
            }
        }
        let _ = fs::remove_dir_all(dir.join("invitations"));
        let mut config = self.config.clone();
        config.confirm = self.confirm;
        let new = Self::fresh_handshake_keys(&dir, config, self.operator, self.holder)?;
        new.publish(1)?;
        Ok((old, new))
    }

    /// This side's own grant: what the initiator checks the accepting side against.
    pub fn own_grant(&self, expires_at: u64) -> io::Result<SignedChannelGrantV2> {
        use ct_common::channel::{ChannelGrant, Direction, Rights};
        use ct_common::ctwrap::grant::ChannelGrantV2;
        let grant = ChannelGrantV2 {
            base: ChannelGrant {
                channel: self.channel(),
                holder: self.holder.verifying_key().to_bytes(),
                direction: Direction::Accept,
                rights: Rights::ReadWrite,
                delegable: false,
                expires_at,
            },
            noise_pubkey: self.noise_public,
            holder_mlkem: self.mlkem.public().clone(),
        };
        SignedChannelGrantV2::sign(grant, &self.operator, &mut OsRng).map_err(|e| invalid(format!("own grant: {e}")))
    }
}

/// The X25519 public key of a private key.
pub fn x25519_public(private: &[u8; 32]) -> [u8; 32] {
    x25519_dalek::PublicKey::from(&x25519_dalek::StaticSecret::from(*private)).to_bytes()
}

// ---- the journal ----------------------------------------------------------------------

#[derive(Serialize, Deserialize)]
#[serde(tag = "t", rename_all = "snake_case")]
enum Record {
    Issued { commit: String, key: String, at: u64 },
    Label { commit: String, label: String },
    Pending { commit: String, request: String, at: u64 },
    Redeemed { commit: String, holder: String, noise: String, mlkem: String, grant: String, at: u64 },
    InviteRevoked { commit: String, at: u64 },
    GrantRevoked { digest: String, at: u64 },
    /// A further grant for the member of `commit`: the same claims with another expiry (the
    /// short-lived grants of the browser entrance). Only its digest and expiry are kept.
    Renewed { commit: String, digest: String, expires_at: u64, at: u64 },
}

/// One member, as `expose members` shows it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Member {
    /// Seed commitment of the invitation: the member's id on this host.
    pub commit: [u8; 32],
    /// The provider's label.
    pub label: String,
    /// `invited`, `pending`, `member`, `revoked` or `withdrawn`.
    pub state: &'static str,
    /// Holder key, once redeemed or pending.
    pub holder: Option<[u8; 32]>,
    /// Digest of the grant, once issued.
    pub digest: Option<[u8; 32]>,
    /// Expiry of the grant, once issued.
    pub expires_at: Option<u64>,
}

/// The durable journal of invitations, redemptions and revocations.
pub struct Journal {
    path: PathBuf,
    /// Length of the file up to the last complete line that was read.
    good_len: u64,
    entries: HashMap<[u8; 32], JournalEntry>,
    labels: HashMap<[u8; 32], String>,
    pending: BTreeMap<[u8; 32], Vec<u8>>,
    revoked: BTreeSet<[u8; 32]>,
    order: Vec<[u8; 32]>,
    /// Every grant issued to a member, by digest: the member it belongs to, its expiry, and
    /// whether it is a renewal (not the grant of the redemption).
    lineage: HashMap<[u8; 32], ([u8; 32], u64, bool)>,
    /// Members with a revoked grant. Revocation is of the member: it covers every grant in
    /// the member's lineage, the ones issued before and any that could be issued after.
    revoked_members: BTreeSet<[u8; 32]>,
}

impl Journal {
    /// Open (and read) the journal in `dir`. A missing file is an empty journal.
    pub fn open(dir: &Path) -> io::Result<Self> {
        let mut j = Self {
            path: dir.join("journal.jsonl"),
            good_len: 0,
            entries: HashMap::new(),
            labels: HashMap::new(),
            pending: BTreeMap::new(),
            revoked: BTreeSet::new(),
            order: Vec::new(),
            lineage: HashMap::new(),
            revoked_members: BTreeSet::new(),
        };
        j.reload()?;
        Ok(j)
    }

    /// Read what was appended since the last read. Returns whether anything was.
    pub fn reload(&mut self) -> io::Result<bool> {
        let mut file = match File::open(&self.path) {
            Ok(f) => f,
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                // Moved aside by a rotation: start over.
                let had = self.good_len > 0;
                if had {
                    *self = Self { path: self.path.clone(), good_len: 0, entries: HashMap::new(), labels: HashMap::new(), pending: BTreeMap::new(), revoked: BTreeSet::new(), order: Vec::new(), lineage: HashMap::new(), revoked_members: BTreeSet::new() };
                }
                return Ok(had);
            }
            Err(e) => return Err(e),
        };
        let len = file.metadata()?.len();
        if len < self.good_len {
            // Replaced by a shorter file (rotation and a new first record): read it afresh.
            *self = Self { path: self.path.clone(), good_len: 0, entries: HashMap::new(), labels: HashMap::new(), pending: BTreeMap::new(), revoked: BTreeSet::new(), order: Vec::new(), lineage: HashMap::new(), revoked_members: BTreeSet::new() };
        }
        if len == self.good_len {
            return Ok(false);
        }
        file.seek(SeekFrom::Start(self.good_len))?;
        let mut tail = Vec::new();
        file.read_to_end(&mut tail)?;
        let mut consumed = 0usize;
        let mut changed = false;
        // Only complete lines count: a line without its newline is a write that a crash cut
        // short, and the grant it would have recorded was never handed out.
        while let Some(nl) = tail[consumed..].iter().position(|b| *b == b'\n') {
            let line = &tail[consumed..consumed + nl];
            consumed += nl + 1;
            if line.iter().all(u8::is_ascii_whitespace) {
                continue;
            }
            let record: Record = serde_json::from_slice(line).map_err(|e| invalid(format!("{}: {e}", self.path.display())))?;
            self.apply(record)?;
            changed = true;
        }
        self.good_len += consumed as u64;
        Ok(changed)
    }

    fn apply(&mut self, record: Record) -> io::Result<()> {
        let id = |s: &str| hex_decode::<32>(s).ok_or_else(|| invalid("journal: malformed id"));
        match record {
            Record::Issued { commit, key, .. } => {
                let c = id(&commit)?;
                if !self.entries.contains_key(&c) {
                    self.order.push(c);
                }
                self.entries.insert(c, JournalEntry::Issued { redeem_key: RedeemKey::from_bytes(id(&key)?) });
            }
            Record::Label { commit, label } => {
                self.labels.insert(id(&commit)?, label);
            }
            Record::Pending { commit, request, .. } => {
                self.pending.insert(id(&commit)?, unhex(&request).ok_or_else(|| invalid("journal: malformed request"))?);
            }
            Record::Redeemed { commit, holder, noise, mlkem, grant, .. } => {
                let c = id(&commit)?;
                let Some(entry) = self.entries.get(&c) else { return Err(invalid("journal: redemption of an unknown invitation")) };
                let holder_mlkem = MlKemPublicKey::from_bytes(&unhex(&mlkem).ok_or_else(|| invalid("journal: malformed key"))?)
                    .map_err(|e| invalid(format!("journal: {e}")))?;
                self.pending.remove(&c);
                let grant = unhex(&grant).ok_or_else(|| invalid("journal: malformed grant"))?;
                if let Ok(any) = GrantAny::decode(&grant) {
                    self.lineage.insert(any.digest(), (c, any.claims().expires_at, false));
                }
                self.entries.insert(
                    c,
                    JournalEntry::Redeemed {
                        redeem_key: entry.redeem_key().clone(),
                        holder: id(&holder)?,
                        noise_pubkey: id(&noise)?,
                        holder_mlkem,
                        grant,
                    },
                );
            }
            Record::InviteRevoked { commit, .. } => {
                let c = id(&commit)?;
                if let Some(entry) = self.entries.get(&c) {
                    let redeem_key = entry.redeem_key().clone();
                    self.pending.remove(&c);
                    self.entries.insert(c, JournalEntry::Revoked { redeem_key });
                }
            }
            Record::GrantRevoked { digest, .. } => {
                let d = id(&digest)?;
                self.revoked.insert(d);
                // One revoked grant revokes the member: every grant of its lineage.
                if let Some((member, ..)) = self.lineage.get(&d).copied() {
                    self.revoked_members.insert(member);
                    let all: Vec<[u8; 32]> = self.lineage.iter().filter(|(_, (m, ..))| *m == member).map(|(d, _)| *d).collect();
                    self.revoked.extend(all);
                }
            }
            Record::Renewed { commit, digest, expires_at, .. } => {
                let (c, d) = (id(&commit)?, id(&digest)?);
                if !matches!(self.entries.get(&c), Some(JournalEntry::Redeemed { .. })) {
                    return Err(invalid("journal: renewal for an invitation that was not redeemed"));
                }
                self.lineage.insert(d, (c, expires_at, true));
                // The lock discipline keeps a renewal from following a revocation; a journal
                // that says otherwise does not get a valid grant out of it.
                if self.revoked_members.contains(&c) {
                    self.revoked.insert(d);
                }
            }
        }
        Ok(())
    }

    /// Append one record: on disk before this returns.
    fn append(&mut self, record: Record) -> io::Result<()> {
        let mut line = serde_json::to_vec(&record).map_err(io::Error::other)?;
        line.push(b'\n');
        let created = !self.path.exists();
        let mut options = OpenOptions::new();
        options.create(true).read(true).write(true).truncate(false);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let mut file = options.open(&self.path)?;
        // Cut off a line a crash left unfinished, then write behind the last complete one.
        if file.metadata()?.len() != self.good_len {
            file.set_len(self.good_len)?;
        }
        file.seek(SeekFrom::Start(self.good_len))?;
        file.write_all(&line)?;
        file.sync_all()?;
        if created {
            sync_parent_dir(&self.path)?;
        }
        self.good_len += line.len() as u64;
        self.apply(record)
    }

    /// Attach the provider's label to an invitation.
    pub fn set_label(&mut self, commit: &[u8; 32], label: &str) -> io::Result<()> {
        self.append(Record::Label { commit: hex_encode(commit), label: label.to_string() })
    }

    /// Keep a redemption request that waits for the provider's confirmation.
    pub fn record_pending(&mut self, commit: &[u8; 32], request: &[u8]) -> io::Result<()> {
        if self.pending.get(commit).is_some_and(|r| r == request) {
            return Ok(());
        }
        self.append(Record::Pending { commit: hex_encode(commit), request: hex_encode(request), at: now_unix() })
    }

    /// The request waiting for confirmation under `commit`.
    pub fn pending(&self, commit: &[u8; 32]) -> Option<&[u8]> {
        self.pending.get(commit).map(Vec::as_slice)
    }

    /// Revoke a grant by its digest.
    pub fn revoke_grant(&mut self, digest: &[u8; 32]) -> io::Result<()> {
        if self.revoked.contains(digest) {
            return Ok(());
        }
        self.append(Record::GrantRevoked { digest: hex_encode(digest), at: now_unix() })
    }

    /// Whether the grant with `digest` is revoked.
    pub fn is_revoked(&self, digest: &[u8; 32]) -> bool {
        self.revoked.contains(digest)
    }

    /// The member (seed commitment of its invitation) the grant with `digest` was issued to.
    pub fn member_of(&self, digest: &[u8; 32]) -> Option<[u8; 32]> {
        self.lineage.get(digest).map(|(member, ..)| *member)
    }

    /// Whether the member `commit` has a revoked grant, which revokes all of them.
    pub fn member_revoked(&self, commit: &[u8; 32]) -> bool {
        self.revoked_members.contains(commit)
    }

    /// Record a further grant for the member `commit` (see [`Record::Renewed`]). Refused for
    /// anything but a member in good standing: the caller holds the directory lock and has
    /// reloaded, so "not revoked" is true at the moment the grant comes into existence.
    pub fn record_renewed(&mut self, commit: &[u8; 32], digest: &[u8; 32], expires_at: u64) -> io::Result<()> {
        if !matches!(self.entries.get(commit), Some(JournalEntry::Redeemed { .. })) || self.revoked_members.contains(commit) {
            return Err(invalid("renewal for someone who is not a member"));
        }
        if self.lineage.contains_key(digest) {
            return Ok(());
        }
        self.append(Record::Renewed { commit: hex_encode(commit), digest: hex_encode(digest), expires_at, at: now_unix() })
    }

    /// Every revoked digest, sorted: what the signed revocation list carries. A renewal that
    /// expired more than ten minutes ago is left out -- no clock accepts it any more, and a
    /// member that renewed for months would otherwise make the list grow without bound.
    pub fn revoked(&self) -> Vec<[u8; 32]> {
        let now = now_unix();
        self.revoked
            .iter()
            .filter(|d| !matches!(self.lineage.get(*d), Some((_, expires_at, true)) if expires_at + 600 < now))
            .copied()
            .collect()
    }

    /// The stored grant of the invitation `commit`, if it was redeemed.
    pub fn grant(&self, commit: &[u8; 32]) -> Option<&[u8]> {
        match self.entries.get(commit) {
            Some(JournalEntry::Redeemed { grant, .. }) => Some(grant),
            _ => None,
        }
    }

    /// Every invitation and member, in the order they were issued.
    pub fn members(&self) -> Vec<Member> {
        self.order
            .iter()
            .filter_map(|c| {
                let entry = self.entries.get(c)?;
                let label = self.labels.get(c).cloned().unwrap_or_default();
                Some(match entry {
                    JournalEntry::Issued { .. } => match self.pending.get(c) {
                        Some(request) => Member {
                            commit: *c,
                            label,
                            state: "pending",
                            holder: ct_common::ctwrap::invite::RedeemRequest::decode(request).ok().map(|r| r.holder),
                            digest: None,
                            expires_at: None,
                        },
                        None => Member { commit: *c, label, state: "invited", holder: None, digest: None, expires_at: None },
                    },
                    JournalEntry::Revoked { .. } => {
                        Member { commit: *c, label, state: "withdrawn", holder: None, digest: None, expires_at: None }
                    }
                    JournalEntry::Redeemed { holder, grant, .. } => {
                        let any = GrantAny::decode(grant).ok();
                        let digest = any.as_ref().map(GrantAny::digest);
                        Member {
                            commit: *c,
                            label,
                            state: if digest.is_some_and(|d| self.revoked.contains(&d)) { "revoked" } else { "member" },
                            holder: Some(*holder),
                            digest,
                            expires_at: any.as_ref().map(|g| g.claims().expires_at),
                        }
                    }
                })
            })
            .collect()
    }

    /// The one entry whose id (hex of the commitment) starts with `prefix`.
    pub fn find(&self, prefix: &str) -> Result<Member, String> {
        let prefix = prefix.to_ascii_lowercase();
        let mut hits: Vec<Member> = self
            .members()
            .into_iter()
            .filter(|m| hex_encode(&m.commit).starts_with(&prefix) || (!m.label.is_empty() && m.label == prefix))
            .collect();
        match hits.len() {
            0 => Err(format!("no invitation or member matches {prefix:?}")),
            1 => Ok(hits.remove(0)),
            n => Err(format!("{prefix:?} matches {n} entries; give more of the id")),
        }
    }
}

impl RedemptionJournal for Journal {
    fn lookup(&self, seed_commit: &[u8; 32]) -> Option<JournalEntry> {
        self.entries.get(seed_commit).cloned()
    }

    fn record_issued(&mut self, seed_commit: &[u8; 32], redeem_key: &RedeemKey) -> Result<(), JournalError> {
        if self.entries.contains_key(seed_commit) {
            return Err(JournalError);
        }
        self.append(Record::Issued { commit: hex_encode(seed_commit), key: hex_encode(redeem_key.as_bytes()), at: now_unix() })
            .map_err(|_| JournalError)
    }

    fn record_redeemed(
        &mut self,
        seed_commit: &[u8; 32],
        holder: &[u8; 32],
        noise_pubkey: &[u8; 32],
        holder_mlkem: &MlKemPublicKey,
        grant: &[u8],
    ) -> Result<(), JournalError> {
        if !matches!(self.entries.get(seed_commit), Some(JournalEntry::Issued { .. })) {
            return Err(JournalError);
        }
        self.append(Record::Redeemed {
            commit: hex_encode(seed_commit),
            holder: hex_encode(holder),
            noise: hex_encode(noise_pubkey),
            mlkem: hex_encode(holder_mlkem.as_bytes()),
            grant: hex_encode(grant),
            at: now_unix(),
        })
        .map_err(|_| JournalError)
    }

    fn record_revoked(&mut self, seed_commit: &[u8; 32]) -> Result<(), JournalError> {
        if !matches!(self.entries.get(seed_commit), Some(JournalEntry::Issued { .. })) {
            return Err(JournalError);
        }
        self.append(Record::InviteRevoked { commit: hex_encode(seed_commit), at: now_unix() }).map_err(|_| JournalError)
    }
}

// ---- wrap -----------------------------------------------------------------------------

#[derive(Serialize, Deserialize)]
struct JoinFile {
    channel: String,
    cp_url: String,
    #[serde(default)]
    pin_serial: Option<u64>,
    #[serde(default)]
    pin_digest: Option<String>,
}

/// The keys and files of one joined channel.
pub struct JoinState {
    /// Its directory.
    pub dir: PathBuf,
    /// The channel.
    pub channel: ChannelId,
    /// The byte store's URL, from the invite code.
    pub cp_url: String,
    /// Holder key (Ed25519).
    pub holder: SigningKey,
    /// Noise static key, private half.
    pub noise_private: Zeroizing<[u8; 32]>,
    /// Noise static key, public half.
    pub noise_public: [u8; 32],
    /// Static ML-KEM-768 key.
    pub mlkem: MlKemKeypair,
    /// The pinned manifest: its serial never goes backwards.
    pub pin: Option<ManifestPin>,
}

impl JoinState {
    /// Create the member's keys for `channel` in `dir`.
    pub fn create(dir: &Path, channel: ChannelId, cp_url: &str) -> io::Result<Self> {
        if dir.join("join.json").exists() {
            return Err(io::Error::new(io::ErrorKind::AlreadyExists, format!("{} already holds a joined channel", dir.display())));
        }
        create_private_dir_all(dir)?;
        let mut holder = Zeroizing::new([0u8; 32]);
        OsRng.fill_bytes(&mut *holder);
        write_private(&dir.join("holder.key"), &holder[..])?;
        let noise = ct_common::noise::generate_static_keypair();
        write_private(&dir.join("noise.key"), &noise.private)?;
        let mut seed = Zeroizing::new([0u8; MLKEM768_SEED_LEN]);
        OsRng.fill_bytes(&mut *seed);
        write_private(&dir.join("mlkem.seed"), &seed[..])?;
        let state = Self {
            dir: dir.to_path_buf(),
            channel,
            cp_url: cp_url.trim_end_matches('/').to_string(),
            holder: SigningKey::from_bytes(&holder),
            noise_private: Zeroizing::new(noise.private),
            noise_public: noise.public,
            mlkem: MlKemKeypair::from_seed(&seed),
            pin: None,
        };
        state.save()?;
        Ok(state)
    }

    fn save(&self) -> io::Result<()> {
        let file = JoinFile {
            channel: hex_encode(&self.channel.0),
            cp_url: self.cp_url.clone(),
            pin_serial: self.pin.map(|p| p.serial),
            pin_digest: self.pin.map(|p| hex_encode(&p.digest)),
        };
        write_durable(&self.dir.join("join.json"), &serde_json::to_vec_pretty(&file).map_err(io::Error::other)?)
    }

    /// Load a joined channel from `dir`.
    pub fn load(dir: &Path) -> io::Result<Self> {
        let file: JoinFile = serde_json::from_slice(
            &fs::read(dir.join("join.json")).map_err(|e| io::Error::new(e.kind(), format!("{}: {e}", dir.display())))?,
        )
        .map_err(|e| invalid(format!("join.json: {e}")))?;
        let channel = ChannelId(hex_decode::<32>(&file.channel).ok_or_else(|| invalid("join.json: channel"))?);
        let pin = match (file.pin_serial, file.pin_digest.as_deref().and_then(hex_decode::<32>)) {
            (Some(serial), Some(digest)) => Some(ManifestPin { channel, serial, digest }),
            _ => None,
        };
        let noise_private = read_exact_file::<32>(&dir.join("noise.key"))?;
        Ok(Self {
            dir: dir.to_path_buf(),
            channel,
            cp_url: file.cp_url,
            holder: SigningKey::from_bytes(&*read_exact_file::<32>(&dir.join("holder.key"))?),
            noise_public: x25519_public(&noise_private),
            noise_private,
            mlkem: MlKemKeypair::from_seed(&*read_exact_file::<MLKEM768_SEED_LEN>(&dir.join("mlkem.seed"))?),
            pin,
        })
    }

    /// Verify `bytes` as this channel's manifest against the pin, and move the pin forward.
    pub fn accept_manifest(&mut self, bytes: &[u8]) -> Result<WrapManifest, String> {
        let manifest = WrapManifest::decode(bytes).map_err(|e| format!("manifest: {e}"))?;
        let pin = manifest.verify(&self.channel, self.pin.as_ref()).map_err(|e| format!("manifest: {e}"))?;
        if self.pin != Some(pin) {
            self.pin = Some(pin);
            write_durable(&self.dir.join("manifest.bin"), bytes).map_err(|e| format!("manifest.bin: {e}"))?;
            self.save().map_err(|e| format!("join.json: {e}"))?;
        }
        Ok(manifest)
    }

    /// The manifest as last accepted.
    pub fn stored_manifest(&self) -> Option<WrapManifest> {
        WrapManifest::decode(&fs::read(self.dir.join("manifest.bin")).ok()?).ok()
    }

    /// Keep the invite code until the grant is here (it is the right to redeem).
    pub fn store_code(&self, code: &str) -> io::Result<()> {
        write_private(&self.dir.join("invite.code"), code.as_bytes())
    }

    /// The invite code, while the redemption is not finished.
    pub fn code(&self) -> Option<Zeroizing<String>> {
        fs::read_to_string(self.dir.join("invite.code")).ok().map(Zeroizing::new)
    }

    /// Store the grant and forget the invite code.
    pub fn store_grant(&self, grant: &[u8]) -> io::Result<()> {
        write_private(&self.dir.join("grant.bin"), grant)?;
        match fs::remove_file(self.dir.join("invite.code")) {
            Err(e) if e.kind() != io::ErrorKind::NotFound => Err(e),
            _ => Ok(()),
        }
    }

    /// The grant, once redeemed.
    pub fn grant(&self) -> Option<Vec<u8>> {
        fs::read(self.dir.join("grant.bin")).ok()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ct_common::channel::{Direction, Rights};
    use ct_common::ctwrap::invite::{create_invitation, issue_grant, InviteError, RedeemRequest};

    fn config() -> ExposeConfig {
        ExposeConfig::from_toml(
            r#"
            listen = "127.0.0.1:7443"
            advertise = ["127.0.0.1:7443"]
            [limits]
            max_streams = 32
            keepalive_secs = 5
            [[service]]
            name = "db"
            target = "127.0.0.1:5432"
            [[service]]
            name = "dns"
            proto = "udp"
            target = "127.0.0.1:5353"
            port = 53
            "#,
        )
        .unwrap()
    }

    #[test]
    fn a_wrap_toml_is_parsed_strictly() {
        let c = config();
        assert_eq!(c.services.len(), 2);
        assert_eq!(c.limits.limits().unwrap().max_streams, 32);
        assert_eq!(c.plane_url(), "http://127.0.0.1:7443");
        c.validate().unwrap();
        assert!(ExposeConfig::from_toml("listen = \"x\"\nadvertise=[]\nsurprise = 1").is_err(), "unknown key");
        let mut remote = config();
        remote.services[0].target = "10.0.0.5:5432".into();
        assert!(remote.validate().unwrap_err().contains("allow"), "another host needs allow_remote");
        remote.allow_remote = true;
        remote.validate().unwrap();
        let mut meta = config();
        meta.allow_remote = true;
        meta.services[0].target = "169.254.169.254:80".into();
        assert!(meta.validate().is_err(), "the metadata address is refused even with allow_remote");
        let mut twice = config();
        twice.services[1].name = "db".into();
        assert!(twice.validate().unwrap_err().contains("twice"));
    }

    /// Decision 28, the file layer: `[rekey]` in a `wrap.toml`. Inside the range it is kept,
    /// outside it the configuration is refused with the text of `ct_common::ctwrap::drain`,
    /// and a channel without the table is stored exactly as before the table existed.
    #[test]
    fn the_rekey_table_of_a_wrap_toml_is_checked_and_an_absent_one_changes_nothing() {
        let base = "listen = \"127.0.0.1:7443\"\nadvertise = [\"127.0.0.1:7443\"]\n";
        let service = "[[service]]\nname = \"db\"\ntarget = \"127.0.0.1:5432\"\n";
        let with = |table: &str| ExposeConfig::from_toml(&format!("{base}[rekey]\n{table}\n{service}"));
        let ok = with("drain_max_secs = 120\ndrain_max_bytes = 1048576").unwrap();
        ok.validate().unwrap();
        assert_eq!(ok.rekey, RekeyConfig { drain_max_secs: Some(120), drain_max_bytes: Some(1 << 20) });
        assert_eq!(ok.rekey.file_values(), Ok((Some(120), Some(1 << 20))));
        // The edges of the range.
        for table in ["drain_max_secs = 30", "drain_max_secs = 7200", "drain_max_bytes = 1048576", "drain_max_bytes = 2147483648"] {
            with(table).unwrap().validate().unwrap();
        }
        for (table, says) in [
            ("drain_max_secs = 0", "wrap.toml [rekey] drain_max_secs = \"0\": a rekey drain is never unbounded"),
            ("drain_max_bytes = 0", "wrap.toml [rekey] drain_max_bytes = \"0\": a rekey drain is never unbounded"),
            ("drain_max_secs = -1", "wrap.toml [rekey] drain_max_secs = \"-1\": a rekey drain is never unbounded"),
            ("drain_max_bytes = -5", "wrap.toml [rekey] drain_max_bytes = \"-5\": a rekey drain is never unbounded"),
            ("drain_max_secs = 29", "below the minimum of 30 seconds"),
            ("drain_max_secs = 7201", "above the maximum of 7200 seconds"),
            ("drain_max_bytes = 1048575", "below the minimum of 1048576 bytes"),
            ("drain_max_bytes = 2147483649", "above the maximum of 2147483648 bytes"),
        ] {
            let e = with(table).unwrap().validate().unwrap_err();
            assert!(e.contains(says), "{table}: {e}");
            assert!(e.contains("allowed are"), "{table}: the message says what is allowed: {e}");
        }
        // Not a number, a word for "no limit", an unknown key: the file does not parse.
        for table in ["drain_max_secs = \"unlimited\"", "drain_max_secs = 12.5", "drain_max_bytes = \"256MiB\"", "drain_forever = true"] {
            assert!(with(table).is_err(), "{table}");
        }
        // Without the table: the stored configuration (config.json) is byte for byte what it
        // was, and a configuration stored before the table existed is read as one without.
        let plain = serde_json::to_string(&config()).unwrap();
        assert!(!plain.contains("rekey"), "{plain}");
        assert_eq!(serde_json::from_str::<ExposeConfig>(&plain).unwrap(), config());
        assert!(config().rekey.is_unset());
        // With it: it survives the store.
        assert_eq!(serde_json::from_value::<ExposeConfig>(serde_json::to_value(&ok).unwrap()).unwrap(), ok);
    }

    /// The rekey table is this side's own rule: it is not in the manifest and not in the
    /// channel id, so setting it on an existing channel changes neither.
    #[test]
    fn the_rekey_table_is_not_part_of_the_channel_id_or_the_manifest() {
        let tmp = tempfile::tempdir().unwrap();
        let plain = ExposeState::create(&tmp.path().join("a"), config()).unwrap();
        let before = plain.manifest_bytes().unwrap();
        let mut with = config();
        with.rekey = RekeyConfig { drain_max_secs: Some(60), drain_max_bytes: Some(4 << 20) };
        let mut state = ExposeState::load(&tmp.path().join("a")).unwrap();
        let id = state.channel();
        state.reconfigure(with.clone()).unwrap();
        let reloaded = ExposeState::load(&tmp.path().join("a")).unwrap();
        assert_eq!(reloaded.channel(), id, "the channel id does not move");
        assert_eq!(reloaded.config.rekey, with.rekey, "the table is stored");
        let (a, b) = (WrapManifest::decode(&before).unwrap(), WrapManifest::decode(&reloaded.manifest_bytes().unwrap()).unwrap());
        assert_eq!(a.descriptor, b.descriptor);
        assert_eq!((&a.body.services, &a.body.edges), (&b.body.services, &b.body.edges), "nothing of it reaches the manifest");
    }

    #[test]
    fn a_member_has_an_optional_wrap_toml_with_the_same_rekey_table() {
        let tmp = tempfile::tempdir().unwrap();
        assert_eq!(MemberConfig::load(tmp.path()).unwrap(), MemberConfig::default(), "no file: nothing set");
        let file = tmp.path().join(MEMBER_CONFIG_FILE);
        fs::write(&file, "[rekey]\ndrain_max_secs = 45\n").unwrap();
        let config = MemberConfig::load(tmp.path()).unwrap();
        assert_eq!(config.rekey.file_values(), Ok((Some(45), None)));
        fs::write(&file, "").unwrap();
        assert!(MemberConfig::load(tmp.path()).unwrap().rekey.is_unset(), "an empty file sets nothing");
        for (text, says) in [
            ("[rekey]\ndrain_max_secs = 0\n", "never unbounded"),
            ("[rekey]\ndrain_max_bytes = 9999999999\n", "above the maximum"),
            ("[rekey]\ndrain_max = 5\n", "unknown field"),
            ("[limits]\nmax_streams = 4\n", "unknown field"),
            ("[rekey\n", "wrap.toml"),
        ] {
            fs::write(&file, text).unwrap();
            let e = MemberConfig::load(tmp.path()).unwrap_err();
            assert_eq!(e.kind(), io::ErrorKind::InvalidData, "{text:?}: a configuration error (exit 64), not a state error");
            assert!(e.to_string().contains(says), "{text:?}: {e}");
            assert!(e.to_string().contains(&file.display().to_string()), "the message names the file: {e}");
        }
    }

    #[test]
    fn an_expose_survives_a_reload_with_the_same_channel_id_and_a_rotation_changes_it() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().join("x");
        let created = ExposeState::create(&dir, config()).unwrap();
        let id = created.channel();
        let loaded = ExposeState::load(&dir).unwrap();
        assert_eq!(loaded.channel(), id);
        let manifest = WrapManifest::decode(&loaded.manifest_bytes().unwrap()).unwrap();
        let pin = manifest.verify(&id, None).unwrap();
        assert_eq!(pin.serial, 1);
        assert_eq!(manifest.body.services[1].port, 53);
        assert!(ExposeState::create(&dir, config()).is_err(), "never overwrite keys");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            for f in ["operator.key", "holder.key", "noise.key", "mlkem.seed", "listener.key"] {
                assert_eq!(fs::metadata(dir.join(f)).unwrap().permissions().mode() & 0o777, 0o600, "{f}");
            }
        }
        // A new configuration: next serial, same id; the old pin refuses nothing newer.
        let mut loaded = loaded;
        let mut c2 = config();
        c2.services.pop();
        assert_eq!(loaded.reconfigure(c2).unwrap(), 2);
        let m2 = WrapManifest::decode(&loaded.manifest_bytes().unwrap()).unwrap();
        assert_eq!(m2.verify(&id, Some(&pin)).unwrap().serial, 2);
        assert!(manifest.verify(&id, Some(&m2.verify(&id, None).unwrap())).is_err(), "no way back to serial 1");
        let mut c3 = config();
        c3.confirm = true;
        assert!(loaded.reconfigure(c3).is_err());
        let (old, new) = loaded.rotate().unwrap();
        assert_eq!(old, id);
        assert_ne!(new.channel(), id);
        assert_eq!(ExposeState::load(&dir).unwrap().channel(), new.channel());
    }

    fn invite(state: &ExposeState, journal: &mut Journal) -> ct_common::ctwrap::invite::IssuedInvitation {
        let now = now_unix();
        let inv = create_invitation(
            &state.operator,
            &state.descriptor(),
            Direction::Initiate,
            Rights::ReadWrite,
            now + 600,
            now + 86_400,
            "http://127.0.0.1:7443",
            &mut OsRng,
        )
        .unwrap();
        journal.record_issued(&inv.signed.invitation.seed_commit, &inv.redeem_key).unwrap();
        inv
    }

    #[test]
    fn a_web_table_makes_a_channel_for_browsers_and_only_for_the_one_web_application() {
        let web = |more: &str, services: &str| {
            ExposeConfig::from_toml(&format!("listen = \"127.0.0.1:0\"\n{more}\n[web]\nlisten = \"127.0.0.1:8443\"\n{services}"))
        };
        let only = "[[service]]\nname = \"web\"\ntarget = \"127.0.0.1:8080\"\n";
        // No address for `wrap` is needed: browsers come in through the entrance, and that is
        // what an invitation names.
        let c = web("", only).unwrap();
        c.validate().unwrap();
        assert_eq!(c.plane_url(), "http://127.0.0.1:8443");
        assert_eq!(c.web.as_ref().unwrap().grant_secs(), WEB_GRANT_SECS);
        let said = web("", &format!("origin = \"https://app.example\"\ngrant_secs = 600\n{only}")).unwrap();
        said.validate().unwrap();
        assert_eq!(said.plane_url(), "https://app.example");
        assert_eq!(said.web.as_ref().unwrap().grant_secs(), 600);
        // What a browser's grant reaches is the web application and nothing else.
        let two = format!("{only}[[service]]\nname = \"db\"\ntarget = \"127.0.0.1:5432\"\n");
        assert!(web("", &two).unwrap().validate().unwrap_err().contains("exactly one service"));
        let other = "[[service]]\nname = \"db\"\ntarget = \"127.0.0.1:5432\"\n";
        assert!(web("", other).unwrap().validate().unwrap_err().contains("exactly one service"));
        let udp = "[[service]]\nname = \"web\"\nproto = \"udp\"\ntarget = \"127.0.0.1:8080\"\n";
        assert!(web("", udp).unwrap().validate().unwrap_err().contains("exactly one service"));
        assert!(web("confirm = true", only).unwrap().validate().unwrap_err().contains("confirm"));
        for bad in ["origin = \"app.example\"", "origin = \"https://app.example/x\"", "tls_cert = \"c.pem\"", "grant_secs = 5"] {
            assert!(web("", &format!("{bad}\n{only}")).unwrap().validate().is_err(), "{bad}");
        }
        assert!(web("", &format!("no_such_key = 1\n{only}")).is_err(), "the table is parsed strictly");
        // A channel without the table is stored (config.json) as it was before the table
        // existed, and a stored configuration from before it is read as one without.
        let plain = serde_json::to_string(&config()).unwrap();
        assert!(!plain.contains("web"), "{plain}");
        assert_eq!(serde_json::from_str::<ExposeConfig>(&plain).unwrap(), config());
        assert_eq!(serde_json::from_value::<ExposeConfig>(serde_json::to_value(&said).unwrap()).unwrap(), said);
    }


    #[test]
    fn a_renewal_belongs_to_its_member_and_revoking_one_grant_revokes_every_grant_of_the_member() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().join("x");
        let state = ExposeState::create(&dir, config()).unwrap();
        let d = state.descriptor();
        let mut j = Journal::open(&dir).unwrap();
        let member = |j: &mut Journal, n: &str| {
            let inv = invite(&state, j);
            let m = JoinState::create(&tmp.path().join(n), d.channel_id(), "http://127.0.0.1:7443").unwrap();
            let request =
                RedeemRequest::build(&inv.code, &inv.signed, &d, &m.holder, &m.noise_public, m.mlkem.public(), now_unix()).unwrap();
            let issued = issue_grant(&state.operator, &d, &request, j, now_unix(), &mut OsRng).unwrap();
            (inv.signed.invitation.seed_commit, issued.grant.digest())
        };
        let (alice, alice_first) = member(&mut j, "a");
        let (bob, bob_first) = member(&mut j, "b");
        let now = now_unix();
        // Renewals: one current, one long expired.
        let (current, expired, bobs) = ([1u8; 32], [2u8; 32], [3u8; 32]);
        j.record_renewed(&alice, &current, now + 60).unwrap();
        j.record_renewed(&alice, &expired, now - 3600).unwrap();
        j.record_renewed(&bob, &bobs, now + 60).unwrap();
        assert_eq!(j.member_of(&current), Some(alice));
        assert_eq!(j.member_of(&alice_first), Some(alice));
        assert_eq!(j.member_of(&[9u8; 32]), None);
        // Not for someone who is not a member: an open invitation, an unknown id.
        let open = invite(&state, &mut j).signed.invitation.seed_commit;
        assert!(j.record_renewed(&open, &[4u8; 32], now + 60).is_err());
        assert!(j.record_renewed(&[7u8; 32], &[4u8; 32], now + 60).is_err());
        assert!(!j.is_revoked(&current) && !j.member_revoked(&alice));

        // What `expose revoke` does: the grant of the redemption, by digest.
        j.revoke_grant(&alice_first).unwrap();
        for digest in [alice_first, current, expired] {
            assert!(j.is_revoked(&digest), "every grant of the member is revoked");
        }
        assert!(j.member_revoked(&alice));
        assert!(!j.is_revoked(&bob_first) && !j.is_revoked(&bobs) && !j.member_revoked(&bob));
        // No further grant for a revoked member, and nothing was written for the attempt.
        assert!(j.record_renewed(&alice, &[5u8; 32], now + 60).is_err());
        assert_eq!(j.member_of(&[5u8; 32]), None);
        // The signed list carries the grants a clock could still accept, not the expired renewal.
        let list = j.revoked();
        assert!(list.contains(&alice_first) && list.contains(&current) && !list.contains(&expired), "{}", list.len());
        assert_eq!(j.members().iter().find(|m| m.commit == alice).unwrap().state, "revoked");
        assert_eq!(j.members().iter().find(|m| m.commit == bob).unwrap().state, "member");

        // All of it is what the file says: another process and a restart see the same.
        let k = Journal::open(&dir).unwrap();
        for digest in [alice_first, current, expired] {
            assert!(k.is_revoked(&digest));
        }
        assert!(k.member_revoked(&alice) && !k.member_revoked(&bob) && !k.is_revoked(&bobs));

        // Revoking through a renewal reaches the first grant too.
        let mut k = k;
        k.revoke_grant(&bobs).unwrap();
        assert!(k.is_revoked(&bob_first) && k.member_revoked(&bob));
        assert!(j.reload().unwrap());
        assert!(j.is_revoked(&bob_first));

        // A journal in which a renewal follows the revocation (the lock keeps that from
        // happening) does not make that grant valid.
        let line = format!(
            "{{\"t\":\"renewed\",\"commit\":\"{}\",\"digest\":\"{}\",\"expires_at\":{},\"at\":{}}}\n",
            hex_encode(&alice), hex_encode(&[6u8; 32]), now + 60, now
        );
        let mut file = OpenOptions::new().append(true).open(dir.join("journal.jsonl")).unwrap();
        file.write_all(line.as_bytes()).unwrap();
        let late = Journal::open(&dir).unwrap();
        assert!(late.is_revoked(&[6u8; 32]));
    }

    #[test]
    fn the_journal_makes_a_redemption_one_time_across_processes_and_restarts() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().join("x");
        let state = ExposeState::create(&dir, config()).unwrap();
        let d = state.descriptor();
        let mut a = Journal::open(&dir).unwrap();
        let inv = invite(&state, &mut a);
        let commit = inv.signed.invitation.seed_commit;
        a.set_label(&commit, "alice").unwrap();
        // A second process sees the invitation after a reload.
        let mut b = Journal::open(&dir).unwrap();
        assert!(matches!(b.lookup(&commit), Some(JournalEntry::Issued { .. })));
        assert_eq!(b.members()[0].state, "invited");
        let member = JoinState::create(&tmp.path().join("m1"), d.channel_id(), "http://127.0.0.1:7443").unwrap();
        let request =
            RedeemRequest::build(&inv.code, &inv.signed, &d, &member.holder, &member.noise_public, member.mlkem.public(), now_unix())
                .unwrap();
        let issued = issue_grant(&state.operator, &d, &request, &mut b, now_unix(), &mut OsRng).unwrap();
        assert!(!issued.replayed);
        // The first process learns of it, and a restart does too.
        assert!(a.reload().unwrap());
        assert_eq!(a.grant(&commit).unwrap(), issued.grant.encode());
        let mut c = Journal::open(&dir).unwrap();
        assert_eq!(c.members()[0].state, "member");
        assert_eq!(c.members()[0].label, "alice");
        // The same request again: the same grant, marked as a replay.
        let again = issue_grant(&state.operator, &d, &request, &mut c, now_unix(), &mut OsRng).unwrap();
        assert!(again.replayed);
        assert_eq!(again.grant.encode(), issued.grant.encode());
        // Another member with the same code: refused.
        let thief = JoinState::create(&tmp.path().join("m2"), d.channel_id(), "http://127.0.0.1:7443").unwrap();
        let stolen =
            RedeemRequest::build(&inv.code, &inv.signed, &d, &thief.holder, &thief.noise_public, thief.mlkem.public(), now_unix())
                .unwrap();
        assert_eq!(issue_grant(&state.operator, &d, &stolen, &mut c, now_unix(), &mut OsRng), Err(InviteError::AlreadyRedeemed));
        // Revocation is durable and visible to the other process.
        let digest = issued.grant.digest();
        c.revoke_grant(&digest).unwrap();
        assert!(a.reload().unwrap());
        assert!(a.is_revoked(&digest));
        assert_eq!(a.members()[0].state, "revoked");
        assert_eq!(a.find("alice").unwrap().commit, commit);
    }

    #[test]
    fn a_line_cut_short_by_a_crash_is_ignored_and_overwritten() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().join("x");
        let state = ExposeState::create(&dir, config()).unwrap();
        let mut j = Journal::open(&dir).unwrap();
        let first = invite(&state, &mut j);
        let path = dir.join("journal.jsonl");
        let intact = fs::read(&path).unwrap();
        // A crash in the middle of the next append.
        let mut torn = intact.clone();
        torn.extend_from_slice(b"{\"t\":\"redeemed\",\"commit\":\"ab");
        fs::write(&path, &torn).unwrap();
        let mut j = Journal::open(&dir).unwrap();
        assert!(matches!(j.lookup(&first.signed.invitation.seed_commit), Some(JournalEntry::Issued { .. })));
        let second = invite(&state, &mut j);
        let reread = Journal::open(&dir).unwrap();
        assert_eq!(reread.members().len(), 2);
        assert!(reread.lookup(&second.signed.invitation.seed_commit).is_some());
        assert!(fs::read(&path).unwrap().starts_with(&intact));
        assert!(!String::from_utf8(fs::read(&path).unwrap()).unwrap().contains("\"ab{"));
    }

    #[test]
    fn a_member_pins_the_manifest_and_refuses_an_older_one() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().join("x");
        let mut state = ExposeState::create(&dir, config()).unwrap();
        let m1 = state.manifest_bytes().unwrap();
        let mut member = JoinState::create(&tmp.path().join("m"), state.channel(), "http://127.0.0.1:7443/").unwrap();
        assert_eq!(member.cp_url, "http://127.0.0.1:7443");
        member.accept_manifest(&m1).unwrap();
        state.reconfigure(config()).unwrap();
        let m2 = state.manifest_bytes().unwrap();
        let mut reloaded = JoinState::load(&member.dir).unwrap();
        assert_eq!(reloaded.pin.unwrap().serial, 1);
        reloaded.accept_manifest(&m2).unwrap();
        let mut again = JoinState::load(&member.dir).unwrap();
        assert!(again.accept_manifest(&m1).is_err(), "the pinned serial never goes backwards");
        // Another channel's manifest is not this channel's.
        let other = ExposeState::create(&tmp.path().join("y"), config()).unwrap();
        assert!(again.accept_manifest(&other.manifest_bytes().unwrap()).is_err());
        again.store_code("ctw1-secret").unwrap();
        assert!(again.code().is_some());
        again.store_grant(b"grant").unwrap();
        assert!(again.code().is_none(), "the code is forgotten once the grant is here");
        assert_eq!(again.grant().unwrap(), b"grant");
    }
}
