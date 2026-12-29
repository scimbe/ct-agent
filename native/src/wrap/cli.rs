//! The commands `ct-agent expose` and `ct-agent wrap`.

use std::collections::{HashMap, HashSet};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use ct_common::channel::{Direction, Rights};
use ct_common::ctwrap::channel_id::{short_fingerprint, ServiceProto, WrapManifest};
use ct_common::ctwrap::e2e::RekeyPolicy;
use ct_common::ctwrap::drain::{self, DrainInputs, DrainSettings, CLI_DRAIN_MAX_BYTES, CLI_DRAIN_MAX_SECS, ENV_DRAIN_MAX_BYTES, ENV_DRAIN_MAX_SECS};
use ct_common::ctwrap::grant::verify_grant_for_wrap_channel;
use ct_common::ctwrap::invite::{create_invitation, InviteCode, RedeemRequest, RedemptionJournal, SignedWrapInvitation};
use rand::rngs::OsRng;
use tokio::sync::{mpsc, watch};

use super::fwd::FwdStats;
use super::fwd_wire::Proto;
use super::plane::{self, Counters, PlaneClient, PlaneError, Redeemed, RevocationList, Shared};
use super::policy::{loopback_trust_hint, probe_loopback_trust};
use super::session::{self, Client, Link, Tuning};
use super::state::{
    self, ExposeConfig, ExposeState, JoinState, Journal, LimitsConfig, MemberConfig, RekeyConfig, ServiceConfig, WebConfig, WEB_SERVICE,
};
use super::{ingress, web, EXIT_REFUSED, EXIT_STATE, EXIT_UNAVAILABLE, EXIT_USAGE, EXIT_VERIFY};
use crate::codec::{hex_encode, now_unix};
use crate::secret_file::write_durable;

/// The licence notice shown by `--help` and when `expose` or `wrap` starts.
pub const LICENCE_NOTICE: &str = "\
ct-wrap is part of ct-agent: source-available under the PolyForm Noncommercial License 1.0.0
(file LICENSE). Any other use needs a commercial licence (file LICENSE-COMMERCIAL.md).";

/// `ct-agent expose --help`.
pub const EXPOSE_USAGE: &str = "\
ct-agent expose -- offer local TCP/UDP services over an end-to-end encrypted channel
                   (suite ct-e2e/1: X25519 and ML-KEM-768; grants signed with Ed25519 and ML-DSA-65)

USAGE:
    ct-agent expose <HOST:PORT | PORT> [--name NAME] [the options of init] [--label TEXT] [--observe]
                                [the rekey drain options]
    ct-agent expose --web <HOST:PORT | PORT> --web-listen IP:PORT [--name NAME] [the web options] [--label TEXT]
    ct-agent expose init <name> --config wrap.toml
    ct-agent expose init <name> --listen IP:PORT --advertise HOST:PORT --service NAME=[udp:]HOST:PORT[@PORT]...
                                [--plane-listen IP:PORT] [--plane-url URL] [--confirm]
                                [--control-plane URL [--endorse-with NAME]] [--edge HOST:PORT]... [--edge-ca FILE]...
                                [--allow-remote] [--accept-loopback-trust]
    ct-agent expose reconfigure <name> (--config wrap.toml | the options of init)
    ct-agent expose run <name> [--observe] [--rekey-drain-max-secs N] [--rekey-drain-max-bytes N]
    ct-agent expose show <name>
    ct-agent expose status [<name>] [--json]
    ct-agent expose invite <name> [--label TEXT] [--valid 24h] [--grant-valid 90d]
    ct-agent expose portal-pass <name>
    ct-agent expose members <name> [--json]
    ct-agent expose confirm <name> <id>
    ct-agent expose revoke <name> <id|label>
    ct-agent expose web <name> [off | on]
    ct-agent expose rotate <name> --yes
    ct-agent expose remove <name> --yes

    <HOST:PORT>  One command for the provider: create the channel for this one service if it
                 does not exist yet (name: --name, else s<port>), serve it, and print the
                 first invite code on standard output. The other side runs
                 `ct-agent wrap <code>`. Later starts with the same name serve the same
                 channel. Where members find the channel comes from the options of init or,
                 if none is given, from CT_WRAP_CONTROL_PLANE, CT_WRAP_EDGE and
                 CT_WRAP_EDGE_CA (comma separated).
    init         Create the keys of a channel and sign its manifest. The channel id commits
                 to every key, to --confirm and to the edge CAs; it never changes until `rotate`.
    run          Serve: the session listener (UDP) and the byte store (TCP) members fetch
                 the manifest, redeem invitations and read the revocation list from.
                 --observe records which services members ask for and opens none.
    status       What a running `expose` reports: sessions, streams, bytes, and the rekey
                 drain limit in effect with the source of each value.
    --rekey-drain-max-secs N, --rekey-drain-max-bytes N
                 The rekey drain limit. Keys are renewed inside the running session (after
                 1 GiB or 1 h per key); every stream keeps running and this limit applies
                 to nothing. Only with a member that cannot do that (an older ct-agent, or
                 CT_REKEY_INBAND=off on either side) are keys renewed by building a new
                 session; a stream that is open at that moment stays on the old session.
                 It may do so for at most N seconds or N bytes, whichever comes first
                 (default 7200 seconds and 2147483648 bytes = 2 GiB; allowed 30 to 7200
                 seconds and 1048576 to 2147483648 bytes; never unlimited). At 80 %
                 the log warns; at the limit the streams that are left are reset (code
                 rekey-drain) and counted, and new connections use the fresh keys.
                 Precedence: these options, then CT_REKEY_DRAIN_MAX_SECS and
                 CT_REKEY_DRAIN_MAX_BYTES, then `[rekey] drain_max_secs` and
                 `drain_max_bytes` in wrap.toml, then the default. A value outside the
                 range ends the command with exit code 64. `status --json` shows the
                 values in effect and where each came from.

    --control-plane URL   A control plane stores and serves the channel's public bytes; this
                 expose runs no byte store of its own, publishes there and signs every grant
                 itself when a member's request arrives there. The operator key and the
                 journal stay on this host. Every request to the control plane is signed
                 with the operator key (Ed25519 and ML-DSA-65). The provider's login
                 (`ct-agent login`, or CT_OIDC_TOKEN_FILE) is needed once, when the service
                 is registered, and opens nothing by itself.
    --endorse-with NAME   Another service of this host that is registered under the same
                 account. An account that has a service takes one with a new operator key
                 only with the endorsement of an existing one; the first service of an
                 account needs none.
    portal-pass <name>    Prints a link that opens this service's page in the browser that is
                 signed in to the portal. A sign-in alone shows no service there.
    --edge HOST:PORT      An edge relay (the channel relay listener of an edge of that control
                 plane). Members that cannot dial --advertise meet this expose there; the
                 session stays end-to-end, the edge forwards ciphertext. With --edge,
                 --listen and --advertise are optional: a provider behind NAT has neither.
    --edge-ca FILE        The CA certificate (PEM or DER) the relay's certificate is issued
                 under. Pinned, and part of the channel id.
    --web HOST:PORT       A web application for browsers, without any installation on their
                 side: this expose delivers the page, service worker and wasm module that
                 make a browser a member of the channel (hybrid handshake in the browser,
                 the application through the tunnel only), on --web-listen. The channel has
                 this one service, `web`. A member opens `<origin>/.ct-wrap/invite#<invite code>`
                 once (links of the form `<origin>/#<invite code>` still work).
                 The web options:
                 --web-listen IP:PORT    the browser entrance (TCP)
                 --web-tls-cert FILE --web-tls-key FILE   PEM; the entrance then speaks TLS 1.3
                          with X25519MLKEM768 only. Without them it speaks plain HTTP: for
                          a loopback entrance behind a TLS terminator on this host. Browsers
                          run a service worker on https:// (and on localhost) only.
                 --web-origin URL        the origin browsers use (https://app.example) when
                          it is not the entrance's own address. A browser keeps its keys in a
                          second origin of its own, a sibling host (https://app-keys.example:
                          first label plus -keys), delivered by this same entrance; both names
                          need DNS and a certificate (a wildcard covers both). Without it the
                          Host of a request decides, and a host with no such sibling (an
                          address, a single label) is refused.
                 --web-keys-host HOST    the key origin's host when it is not the derived one
                          (needs --web-origin)
                 --web-bundle DIR        the shell bundle (else CT_WRAP_WEB_BUNDLE, else
                          ct-wrap-web next to this binary)
                 --web-signed-by FILE    deliver the bundle only if its manifest is signed
                          by this hybrid public key
                 --web-grant-valid 1h    lifetime of the grant a browser holds; it is renewed
                          over the session, membership lasts as `invite --grant-valid` says
                 --web-script-cookies    show cookies that are not HttpOnly to page scripts
                 --web-host HOST         the Host header the application expects
                 --web-max-body BYTES    largest request body
                 --web-forwarded-for     behind a local TLS terminator: rate-limit by the
                          address in X-Forwarded-For
    web          Show the browser entrance, or switch it `off` (every browser deletes its
                 keys and unregisters the worker; running browser sessions end) and `on`.
    invite       Print a one-time invite code. Hand it over out of band together with the
                 fingerprint `show` prints. The grant is signed here, when the code is redeemed.
    confirm      With --confirm at init: issue the grant of a redemption that is waiting.
    revoke       Revoke a member's grant or withdraw an open invitation. A running `expose`
                 ends the member's session within two seconds.
    rotate       New handshake keys and a new channel id. Every member needs a new invitation.
    remove       Delete the channel and its keys.

    A service on another host needs --allow-remote; 169.254.0.0/16 (cloud metadata) is never
    a target. A service that trusts every local client (a database or cache without a
    password, the Docker API) is refused unless --accept-loopback-trust: through the channel,
    every member is such a local client.

EXIT CODES:
    0 ok, 64 usage or configuration, 65 verification failed, 69 unreachable, 74 state
    directory, 77 refused by the channel (grant revoked or expired)
";

/// `ct-agent wrap --help`.
pub const WRAP_USAGE: &str = "\
ct-agent wrap -- reach the services of a channel on local ports

USAGE:
    ct-agent wrap <invite-code> [--name NAME] [--fingerprint XXXXX-XXXXX-XXXXX-XXXXX] [the options of run]
    ct-agent wrap join <invite-code> [--name NAME] [--fingerprint XXXXX-XXXXX-XXXXX-XXXXX]
    ct-agent wrap run <name> [--map SERVICE=PORT]... [--socks PORT] [--hostname [--alias HOST=SERVICE]...]
                             [--rekey-drain-max-secs N] [--rekey-drain-max-bytes N]
    ct-agent wrap install <name> [the options of run] [--no-start]
    ct-agent wrap uninstall <name>
    ct-agent wrap status [<name>] [--json]
    ct-agent wrap doctor <name>
    ct-agent wrap remove <name> --yes

    <code>       One command for the member: `join` with the code, then `run`. Started again
                 with the same code it runs the channel it joined before.
    join         Redeem an invite code: fetch and pin the channel's manifest, create this
                 member's keys, and get the grant. --fingerprint is compared with the
                 channel id in the code before anything is fetched.
    run          Offer every service of the channel on 127.0.0.1 at the port the provider
                 suggests; --map changes a port (0 switches a service off).
                 The session goes to the address the channel's manifest names; where
                 that cannot be dialled (or the provider has none) it runs through the
                 edge relay of the manifest. Either way it is end-to-end encrypted, and
                 `wrap status` shows which path is in use.
                 --socks adds a SOCKS5 port that takes `<service>.<name>.wrap.internal`
                 (a PAC file is written next to the state). --hostname adds these names to
                 the hosts file for the time `run` is up.
                 --alias HOST=SERVICE adds the name a legacy client already uses (the
                 one its server's certificate is issued for) to the same block.
                 --rekey-drain-max-secs N, --rekey-drain-max-bytes N: the rekey drain
                 limit. Keys are renewed inside the running session (after 1 GiB or 1 h per
                 key); every connection keeps running and this limit applies to nothing.
                 Only with a provider that cannot do that (an older ct-agent, or
                 CT_REKEY_INBAND=off on either side) are keys renewed by building a new
                 session; a connection that is open at that moment stays on the old
                 session for at most N seconds or N bytes, whichever comes first (default 7200 seconds and 2147483648 bytes;
                 allowed 30 to 7200 seconds and 1048576 to 2147483648 bytes; never
                 unlimited). At 80 % the log warns; at the limit the connections that
                 are left are reset and counted, and new ones use the fresh keys.
                 Precedence: these options, then CT_REKEY_DRAIN_MAX_SECS and
                 CT_REKEY_DRAIN_MAX_BYTES, then `[rekey] drain_max_secs` and
                 `drain_max_bytes` in the file wrap.toml of the member's state directory,
                 then the default. A value outside the range: exit code 64.
    install      Run `wrap run` as a systemd user service.
    doctor       Check state, grant, manifest pin, revocation list and a full handshake.

EXIT CODES:
    0 ok, 64 usage or configuration, 65 verification failed, 69 unreachable, 74 state
    directory, 77 refused by the channel (grant revoked or expired)
";

type Outcome = Result<(), (i32, String)>;

/// `ct-agent channel open|join|call|tools` and `ct-agent mcp`: the first channel, with one
/// command per side, on this plane.
mod first;
pub use first::command as first_channel_command;

fn usage(msg: impl Into<String>) -> (i32, String) {
    (EXIT_USAGE, msg.into())
}

fn state_err(e: std::io::Error) -> (i32, String) {
    match e.kind() {
        std::io::ErrorKind::InvalidData | std::io::ErrorKind::InvalidInput => (EXIT_USAGE, e.to_string()),
        _ => (EXIT_STATE, e.to_string()),
    }
}

/// Simple option scanner: positionals, `--flag`, `--key value` (repeatable).
struct Args {
    positional: Vec<String>,
    flags: HashSet<String>,
    values: HashMap<String, Vec<String>>,
}

impl Args {
    fn parse(args: &[String], flags: &[&str], values: &[&str]) -> Result<Self, (i32, String)> {
        let mut out = Self { positional: Vec::new(), flags: HashSet::new(), values: HashMap::new() };
        let mut it = args.iter();
        while let Some(arg) = it.next() {
            if let Some(key) = arg.strip_prefix("--") {
                if flags.contains(&key) {
                    out.flags.insert(key.to_string());
                } else if values.contains(&key) {
                    let value = it.next().ok_or_else(|| usage(format!("--{key} needs a value")))?;
                    out.values.entry(key.to_string()).or_default().push(value.clone());
                } else {
                    return Err(usage(format!("unknown option --{key}")));
                }
            } else {
                out.positional.push(arg.clone());
            }
        }
        Ok(out)
    }

    fn flag(&self, key: &str) -> bool {
        self.flags.contains(key)
    }

    fn one(&self, key: &str) -> Result<Option<&str>, (i32, String)> {
        match self.values.get(key).map(Vec::as_slice) {
            None => Ok(None),
            Some([v]) => Ok(Some(v.as_str())),
            Some(_) => Err(usage(format!("--{key} given more than once"))),
        }
    }

    fn all(&self, key: &str) -> &[String] {
        self.values.get(key).map(Vec::as_slice).unwrap_or(&[])
    }

    fn name(&self, what: &str) -> Result<&str, (i32, String)> {
        self.positional.first().map(String::as_str).ok_or_else(|| usage(format!("{what}: a name is required")))
    }
}

/// `90d`, `24h`, `30m`, `45s`.
pub fn parse_span(text: &str) -> Result<u64, String> {
    // The last CHARACTER, not the last byte: `5д` ends in a two-byte character.
    let (digits, unit) = match text.char_indices().next_back() {
        Some((at, _)) => text.split_at(at),
        None => ("", ""),
    };
    let factor = match unit {
        "s" => 1,
        "m" => 60,
        "h" => 3600,
        "d" => 86_400,
        _ => return Err(format!("{text:?}: a time span looks like 45s, 30m, 24h or 90d")),
    };
    digits
        .parse::<u64>()
        .ok()
        .and_then(|n| n.checked_mul(factor))
        .filter(|n| *n > 0)
        .ok_or_else(|| format!("{text:?}: a time span looks like 45s, 30m, 24h or 90d"))
}

/// `NAME=[udp:]HOST:PORT[@LOCALPORT]`.
fn parse_service(text: &str) -> Result<ServiceConfig, String> {
    let (name, rest) = text.split_once('=').ok_or_else(|| format!("--service {text:?}: expected NAME=HOST:PORT"))?;
    let (proto, rest) = match rest.strip_prefix("udp:") {
        Some(r) => ("udp", r),
        None => ("tcp", rest.strip_prefix("tcp:").unwrap_or(rest)),
    };
    let (target, port) = match rest.rsplit_once('@') {
        Some((t, p)) => (t, Some(p.parse::<u16>().map_err(|_| format!("--service {text:?}: {p:?} is not a port"))?)),
        None => (rest, None),
    };
    Ok(ServiceConfig { name: name.to_string(), proto: proto.to_string(), target: target.to_string(), port })
}

const CONFIG_FLAGS: [&str; 5] = ["confirm", "allow-remote", "accept-loopback-trust", "web-script-cookies", "web-forwarded-for"];
const CONFIG_VALUES: [&str; 21] = [
    "config", "listen", "advertise", "service", "plane-listen", "plane-url", "control-plane", "edge", "edge-ca", "endorse-with",
    "web", "web-listen", "web-origin", "web-bundle", "web-signed-by", "web-tls-cert", "web-tls-key", "web-grant-valid",
    "web-host", "web-max-body", "web-keys-host",
];
/// The value options of the browser entrance other than `--web` itself.
const WEB_VALUES: [&str; 10] = [
    "web-listen", "web-origin", "web-bundle", "web-signed-by", "web-tls-cert", "web-tls-key", "web-grant-valid", "web-host",
    "web-max-body", "web-keys-host",
];

/// A CA certificate file, PEM (the first certificate in it) or DER, as lowercase hex DER.
fn read_ca(path: &str) -> Result<String, (i32, String)> {
    let bytes = std::fs::read(path).map_err(|e| usage(format!("--edge-ca {path}: {e}")))?;
    let der = match std::str::from_utf8(&bytes).ok().and_then(|t| t.split_once("-----BEGIN CERTIFICATE-----")) {
        Some((_, rest)) => {
            use base64::Engine;
            let body: String = rest.split("-----END CERTIFICATE-----").next().unwrap_or("").chars().filter(|c| !c.is_whitespace()).collect();
            base64::engine::general_purpose::STANDARD
                .decode(body)
                .map_err(|_| usage(format!("--edge-ca {path}: the certificate in this PEM file is not base64")))?
        }
        None => bytes,
    };
    // A DER certificate is a SEQUENCE; anything else here is not one.
    if der.first() != Some(&0x30) || der.len() < 64 {
        return Err(usage(format!("--edge-ca {path}: neither a PEM nor a DER certificate")));
    }
    Ok(hex_encode(&der))
}

fn env_list(key: &str) -> Vec<String> {
    std::env::var(key).ok().map(|v| v.split(',').map(str::trim).filter(|s| !s.is_empty()).map(str::to_string).collect()).unwrap_or_default()
}

/// The two options of the rekey drain limit, for every command that runs sessions.
const DRAIN_VALUES: [&str; 2] = [CLI_DRAIN_MAX_SECS, CLI_DRAIN_MAX_BYTES];

/// What the command line says about the rekey drain limit.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
struct DrainOptions {
    secs: Option<String>,
    bytes: Option<String>,
}

impl DrainOptions {
    fn from(args: &Args) -> Result<Self, (i32, String)> {
        Ok(Self { secs: args.one(CLI_DRAIN_MAX_SECS)?.map(str::to_string), bytes: args.one(CLI_DRAIN_MAX_BYTES)?.map(str::to_string) })
    }
}

/// The rekey drain limit in effect: command line over environment (`env`) over the `[rekey]`
/// table of the configuration file over the default. Anything that is set and not accepted
/// is a configuration error (exit code 64) before anything is bound or dialled.
fn drain_settings(options: &DrainOptions, file: &RekeyConfig, env: impl Fn(&str) -> Option<String>) -> Result<DrainSettings, (i32, String)> {
    let (file_secs, file_bytes) = file.file_values().map_err(|e| usage(e.to_string()))?;
    let (env_secs, env_bytes) = (env(ENV_DRAIN_MAX_SECS), env(ENV_DRAIN_MAX_BYTES));
    drain::resolve(&DrainInputs {
        cli_secs: options.secs.as_deref(),
        cli_bytes: options.bytes.as_deref(),
        env_secs: env_secs.as_deref(),
        env_bytes: env_bytes.as_deref(),
        file_secs,
        file_bytes,
    })
    .map_err(|e| usage(e.to_string()))
}

/// Environment: `off` switches in-band key renewal off on this side (default `on`). The
/// keys of a session are then renewed the way they were before in-band renewal existed.
const ENV_REKEY_INBAND: &str = "CT_REKEY_INBAND";
/// Environment: a key bound in seconds below the built-in one.
const ENV_REKEY_MAX_SECS: &str = "CT_REKEY_MAX_SECS";
/// Environment: a key bound in bytes below the built-in one.
const ENV_REKEY_MAX_BYTES: &str = "CT_REKEY_MAX_BYTES";
/// The shortest key bound that can be set, in seconds.
const REKEY_MIN_SECS: u64 = 10;
/// The smallest key bound that can be set, in bytes.
const REKEY_MIN_BYTES: u64 = 1 << 20;

/// When and how a session's keys are renewed: the bound, and whether in-band.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct RekeySettings {
    policy: RekeyPolicy,
    inband: bool,
}

impl RekeySettings {
    fn describe(&self) -> String {
        format!(
            "{} s or {} bytes per key; {}",
            self.policy.max_age.as_secs(),
            self.policy.max_bytes,
            if self.inband {
                "renewed in-band with a peer that can (running streams continue), by a new session otherwise"
            } else {
                "in-band renewal off: renewed by a new session"
            }
        )
    }

    fn json(&self, counters: &Counters) -> serde_json::Value {
        serde_json::json!({
            "max_secs": self.policy.max_age.as_secs(),
            "max_bytes": self.policy.max_bytes,
            "inband": self.inband,
            "renewed_inband": counters.renewed_inband.load(Ordering::Relaxed),
        })
    }

    fn tuning(&self, drain: &DrainSettings) -> Tuning {
        Tuning { rekey: self.policy, inband: self.inband, drain_max: drain.policy, ..Tuning::default() }
    }
}

/// The key bound and the way keys are renewed, from the environment (`env`) over the
/// built-in values. The bound can be lowered, never raised: the built-in one (1 GiB or 1 h)
/// is the most one set of keys is used for. Anything that is set and not accepted is a
/// configuration error (exit code 64) before anything is bound or dialled.
fn rekey_settings(env: impl Fn(&str) -> Option<String>) -> Result<RekeySettings, (i32, String)> {
    let default = RekeyPolicy::DEFAULT;
    let bound = |key: &str, least: u64, most: u64, unit: &str| -> Result<u64, (i32, String)> {
        match env(key) {
            None => Ok(most),
            Some(raw) => match raw.trim().parse::<u64>() {
                Ok(n) if (least..=most).contains(&n) => Ok(n),
                _ => Err(usage(format!("{key} = {raw:?}: a key bound is {least} to {most} {unit} (default {most}); it can be lowered, not raised or switched off"))),
            },
        }
    };
    let max_age = Duration::from_secs(bound(ENV_REKEY_MAX_SECS, REKEY_MIN_SECS, default.max_age.as_secs(), "seconds")?);
    let max_bytes = bound(ENV_REKEY_MAX_BYTES, REKEY_MIN_BYTES, default.max_bytes, "bytes")?;
    let inband = match env(ENV_REKEY_INBAND).as_deref().map(str::trim) {
        None | Some("on") => true,
        Some("off") => false,
        Some(other) => return Err(usage(format!("{ENV_REKEY_INBAND} = {other:?}: `on` (default) or `off`"))),
    };
    Ok(RekeySettings { policy: RekeyPolicy { max_bytes, max_age }, inband })
}

/// The process environment, as [`drain_settings`] reads it. A value that is not UTF-8 is
/// passed on as it can be shown, and is then not a number.
fn process_env(key: &str) -> Option<String> {
    std::env::var_os(key).map(|v| v.to_string_lossy().into_owned())
}

/// `rekey_drain` in `status.json`: the limit in effect, where each value came from, and what
/// it has ended so far.
fn drain_json(settings: &DrainSettings, stats: &FwdStats, counters: &Counters) -> serde_json::Value {
    serde_json::json!({
        "max_secs": settings.policy.max_age().as_secs(),
        "max_secs_source": settings.secs_source.label(),
        "max_bytes": settings.policy.max_bytes(),
        "max_bytes_source": settings.bytes_source.label(),
        "warn_percent": drain::DRAIN_WARN_PERCENT,
        "forced_ends": counters.drain_forced.load(Ordering::Relaxed),
        "streams_reset": stats.streams_cut.load(Ordering::Relaxed),
    })
}

/// The line of `status` (text form) about key renewal.
fn rekey_line(status: &serde_json::Value) -> Option<String> {
    let r = status.get("rekey")?;
    let n = |k: &str| r.get(k).and_then(serde_json::Value::as_u64).unwrap_or(0);
    Some(format!(
        "key bound {} s or {} bytes; keys renewed in-band {} (in-band renewal {})",
        n("max_secs"),
        n("max_bytes"),
        n("renewed_inband"),
        if r.get("inband").and_then(serde_json::Value::as_bool).unwrap_or(false) { "on" } else { "off" }
    ))
}

/// The line of `status` (text form) about the rekey drain limit.
fn drain_line(status: &serde_json::Value) -> Option<String> {
    let d = status.get("rekey_drain")?;
    let n = |k: &str| d.get(k).and_then(serde_json::Value::as_u64).unwrap_or(0);
    let t = |k: &str| d.get(k).and_then(serde_json::Value::as_str).unwrap_or("?");
    Some(format!(
        "rekey drain limit {} s ({}) or {} bytes ({}); sessions ended at the limit {}, streams reset {}",
        n("max_secs"),
        t("max_secs_source"),
        n("max_bytes"),
        t("max_bytes_source"),
        n("forced_ends"),
        n("streams_reset")
    ))
}

fn config_from(args: &Args) -> Result<ExposeConfig, (i32, String)> {
    let mut config = match args.one("config")? {
        Some(path) => {
            let text = std::fs::read_to_string(path).map_err(|e| usage(format!("{path}: {e}")))?;
            ExposeConfig::from_toml(&text).map_err(usage)?
        }
        None => ExposeConfig {
            // A channel that is reached through an edge relay only needs no reachable
            // listener: it gets one on loopback, on a port nobody is told.
            listen: match args.one("listen")? {
                Some(l) => l.to_string(),
                None if !args.all("edge").is_empty() || args.one("web")?.is_some() => "127.0.0.1:0".to_string(),
                None => return Err(usage("--listen IP:PORT (or --edge HOST:PORT, or --web HOST:PORT, or --config wrap.toml) is required")),
            },
            advertise: Vec::new(),
            plane_listen: None,
            plane_url: None,
            control_plane: None,
            endorse_with: None,
            edges: Vec::new(),
            edge_cas: Vec::new(),
            confirm: false,
            allow_remote: false,
            accept_loopback_trust: false,
            limits: LimitsConfig::default(),
            rekey: RekeyConfig::default(),
            services: Vec::new(),
            web: None,
        },
    };
    if args.one("config")?.is_some() {
        if let Some(l) = args.one("listen")? {
            config.listen = l.to_string();
        }
    }
    config.advertise.extend(args.all("advertise").iter().cloned());
    for s in args.all("service") {
        config.services.push(parse_service(s).map_err(usage)?);
    }
    if let Some(p) = args.one("plane-listen")? {
        config.plane_listen = Some(p.to_string());
    }
    if let Some(u) = args.one("plane-url")? {
        config.plane_url = Some(u.to_string());
    }
    if let Some(u) = args.one("control-plane")? {
        config.control_plane = Some(u.trim_end_matches('/').to_string());
    }
    if let Some(name) = args.one("endorse-with")? {
        config.endorse_with = Some(name.to_string());
    }
    if config.endorse_with.is_some() && config.control_plane.is_none() {
        return Err(usage("--endorse-with is about the registration at a control plane; it needs --control-plane URL"));
    }
    config.edges.extend(args.all("edge").iter().cloned());
    for path in args.all("edge-ca") {
        let ca = read_ca(path)?;
        if !config.edge_cas.contains(&ca) {
            config.edge_cas.push(ca);
        }
    }
    config.confirm |= args.flag("confirm");
    config.allow_remote |= args.flag("allow-remote");
    config.accept_loopback_trust |= args.flag("accept-loopback-trust");
    web_from(args, &mut config)?;
    config.validate().map_err(usage)?;
    loopback_trust_by_port(&config)?;
    Ok(config)
}

/// The browser entrance: `--web HOST:PORT` adds the service `web` and the `[web]` table; the
/// other web options set fields of that table, from the command line over a `wrap.toml`.
fn web_from(args: &Args, config: &mut ExposeConfig) -> Outcome {
    if let Some(target) = args.one("web")? {
        let (target, _) = quick_target(target).ok_or_else(|| usage(format!("--web {target:?}: expected HOST:PORT or PORT")))?;
        if !config.services.iter().any(|s| s.name == WEB_SERVICE) {
            config.services.push(ServiceConfig { name: WEB_SERVICE.to_string(), proto: "tcp".to_string(), target, port: None });
        }
        if config.web.is_none() {
            config.web = Some(WebConfig::default());
        }
    }
    let given = WEB_VALUES.iter().any(|k| !args.all(k).is_empty()) || args.flag("web-script-cookies") || args.flag("web-forwarded-for");
    let Some(web) = config.web.as_mut() else {
        return if given { Err(usage("the web options need --web HOST:PORT (or a [web] table in wrap.toml)")) } else { Ok(()) };
    };
    let text = |key: &str| -> Result<Option<String>, (i32, String)> { Ok(args.one(key)?.map(str::to_string)) };
    if let Some(v) = text("web-listen")? {
        web.listen = v;
    }
    if web.listen.is_empty() {
        return Err(usage("--web needs --web-listen IP:PORT, the address of the browser entrance"));
    }
    if let Some(v) = text("web-origin")? {
        web.origin = Some(v.trim_end_matches('/').to_string());
    }
    for (key, field) in [
        ("web-bundle", &mut web.bundle),
        ("web-signed-by", &mut web.signed_by),
        ("web-tls-cert", &mut web.tls_cert),
        ("web-tls-key", &mut web.tls_key),
        ("web-host", &mut web.host),
        ("web-keys-host", &mut web.keys_host),
    ] {
        if let Some(v) = text(key)? {
            *field = Some(v);
        }
    }
    if let Some(v) = args.one("web-grant-valid")? {
        web.grant_secs = Some(parse_span(v).map_err(usage)?);
    }
    if let Some(v) = args.one("web-max-body")? {
        web.max_body_bytes = Some(v.parse().map_err(|_| usage(format!("--web-max-body {v:?}: a number of bytes")))?);
    }
    web.script_cookies |= args.flag("web-script-cookies");
    web.forwarded_for |= args.flag("web-forwarded-for");
    Ok(())
}

/// Refuse a configuration whose services are known to trust every local client, unless the
/// provider accepted that.
fn loopback_trust_by_port(config: &ExposeConfig) -> Outcome {
    if config.accept_loopback_trust {
        return Ok(());
    }
    let hints: Vec<String> = config
        .targets()
        .map_err(usage)?
        .iter()
        .filter_map(|t| loopback_trust_hint(t).map(|h| format!("  {} ({}): {h}", t.name, t.address())))
        .collect();
    if hints.is_empty() {
        return Ok(());
    }
    Err(usage(format!(
        "these services usually trust every client that connects from this host:\n{}\n\
         Through the channel every member is such a client. Give the service a password or\n\
         say --accept-loopback-trust (accept_loopback_trust = true in wrap.toml).",
        hints.join("\n")
    )))
}

fn pid_alive(pid: u32) -> bool {
    #[cfg(unix)]
    {
        // SAFETY: signal 0 only asks whether the process exists; nothing is sent.
        let rc = unsafe { libc::kill(pid as libc::pid_t, 0) };
        rc == 0 || std::io::Error::last_os_error().raw_os_error() == Some(libc::EPERM)
    }
    #[cfg(not(unix))]
    {
        let _ = pid;
        false
    }
}

fn read_status(dir: &Path) -> Option<serde_json::Value> {
    serde_json::from_slice(&std::fs::read(dir.join("status.json")).ok()?).ok()
}

fn running_pid(dir: &Path) -> Option<u32> {
    let pid = read_status(dir)?.get("pid")?.as_u64()? as u32;
    pid_alive(pid).then_some(pid)
}

fn write_status(dir: &Path, value: &serde_json::Value) {
    let tmp = dir.join("status.json.tmp");
    if std::fs::write(&tmp, value.to_string()).is_ok() {
        let _ = std::fs::rename(&tmp, dir.join("status.json"));
    }
}

async fn until_signal() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{signal, SignalKind};
        match (signal(SignalKind::terminate()), signal(SignalKind::interrupt())) {
            (Ok(mut term), Ok(mut int)) => {
                tokio::select! {
                    _ = term.recv() => {}
                    _ = int.recv() => {}
                }
            }
            _ => {
                let _ = tokio::signal::ctrl_c().await;
            }
        }
    }
    #[cfg(not(unix))]
    {
        let _ = tokio::signal::ctrl_c().await;
    }
}

fn stats_json(stats: &FwdStats, counters: &Counters) -> serde_json::Value {
    serde_json::json!({
        "sessions": counters.sessions.load(Ordering::Relaxed),
        "established": counters.established.load(Ordering::Relaxed),
        "refused": counters.refused.load(Ordering::Relaxed),
        "revoked": counters.revoked.load(Ordering::Relaxed),
        "rekeys": counters.rekeys.load(Ordering::Relaxed),
        "rekeys_inband": counters.renewed_inband.load(Ordering::Relaxed),
        "redemptions": counters.redemptions.load(Ordering::Relaxed),
        "streams_total": stats.streams_total.load(Ordering::Relaxed),
        "streams_refused": stats.streams_refused.load(Ordering::Relaxed),
        "bytes_in": stats.bytes_in.load(Ordering::Relaxed),
        "bytes_out": stats.bytes_out.load(Ordering::Relaxed),
        "datagrams_in": stats.datagrams_in.load(Ordering::Relaxed),
        "datagrams_out": stats.datagrams_out.load(Ordering::Relaxed),
    })
}

// ---- expose ---------------------------------------------------------------------------

/// Run `ct-agent expose <args>`. Returns the process exit code.
pub async fn expose_command(args: &[String]) -> i32 {
    let Some((sub, rest)) = args.split_first() else {
        eprint!("{EXPOSE_USAGE}\n{LICENCE_NOTICE}\n");
        return EXIT_USAGE;
    };
    // `--help` anywhere is a request for the help text, never an unknown option of a subcommand.
    let help = args.iter().any(|a| a == "--help" || a == "-h");
    let result = match sub.as_str() {
        _ if help => {
            print!("{EXPOSE_USAGE}\n{LICENCE_NOTICE}\n");
            Ok(())
        }
        "help" => {
            print!("{EXPOSE_USAGE}\n{LICENCE_NOTICE}\n");
            Ok(())
        }
        "init" => expose_init(rest, false),
        "reconfigure" => expose_init(rest, true),
        "run" => expose_run(rest).await,
        "show" => expose_show(rest),
        "status" => expose_status(rest),
        "invite" => expose_invite(rest).await,
        "portal-pass" => expose_portal_pass(rest).await,
        target if quick_target(target).is_some() => expose_quick(args).await,
        // `expose --web HOST:PORT ...`: the one-command form for a web application.
        option if option.starts_with("--") && args.iter().any(|a| a == "--web") => expose_quick(args).await,
        "web" => expose_web(rest),
        "members" => expose_members(rest),
        "confirm" => expose_confirm(rest),
        "revoke" => expose_revoke(rest),
        "rotate" => expose_rotate(rest),
        "remove" => expose_remove(rest),
        other => Err(usage(format!("unknown subcommand {other:?}; see `ct-agent expose --help`"))),
    };
    finish("expose", result)
}

fn finish(command: &str, result: Outcome) -> i32 {
    match result {
        Ok(()) => 0,
        Err((code, message)) => {
            if !message.is_empty() {
                eprintln!("ct-agent {command}: {message}");
            }
            code
        }
    }
}

fn describe(state: &ExposeState) -> String {
    let channel = state.channel();
    let reach = if state.config.advertise.is_empty() {
        "no address is advertised (members come through the relay)".to_string()
    } else {
        format!("members reach it at {}", state.config.advertise.join(", "))
    };
    let mut text = format!(
        "channel      {}\nfingerprint  {}\nsuite        ct-e2e/1 (X25519 + ML-KEM-768), grants Ed25519 + ML-DSA-65\nconfirm      {}\nlisten       {} (UDP), {reach}\n{}   {}",
        hex_encode(&channel.0),
        short_fingerprint(&channel),
        if state.confirm { "members wait for `expose confirm`" } else { "off" },
        state.config.listen,
        if state.config.control_plane.is_some() { "ctl plane " } else { "byte store" },
        state.config.plane_url(),
    );
    if !state.config.edges.is_empty() {
        text.push_str(&format!("\nrelay        {} ({} pinned CA)", state.config.edges.join(", "), state.edge_cas.len()));
    }
    if let Some(web) = &state.config.web {
        text.push_str(&format!(
            "\nbrowsers     {} ({}), origin {}, grants of {} s{}",
            web.listen,
            if web.tls_cert.is_some() { "TLS 1.3, X25519MLKEM768" } else { "plain HTTP: put TLS in front" },
            web.public_origin(),
            web.grant_secs(),
            if web::killed(&state.dir) { ", SWITCHED OFF" } else { "" },
        ));
    }
    text
}

/// What a bundle that does not verify, or an unusable web configuration, ends a command with.
fn web_err(e: web::WebError) -> (i32, String) {
    match e {
        web::WebError::Bundle(_) => (EXIT_VERIFY, e.to_string()),
        web::WebError::Config(_) => (EXIT_USAGE, e.to_string()),
    }
}

/// `ct-agent expose web <name> [off | on]`.
fn expose_web(args: &[String]) -> Outcome {
    let args = Args::parse(args, &[], &[])?;
    let name = args.name("expose web")?;
    let dir = state::expose_dir(name).map_err(state_err)?;
    let state = ExposeState::load(&dir).map_err(state_err)?;
    let Some(web) = &state.config.web else {
        return Err(usage(format!("{name} has no browser entrance (expose init ... --web HOST:PORT)")));
    };
    let flag = dir.join(web::KILL_FILE);
    match args.positional.get(1).map(String::as_str) {
        None => {
            println!("browser entrance  {}", web.listen);
            println!("origin            {}", web.public_origin());
            println!("state             {}", if web::killed(&dir) { "off" } else { "on" });
            match web::load_bundle(web) {
                Ok(bundle) => println!("bundle            build {}", bundle.build_id()),
                Err(e) => println!("bundle            {e}"),
            }
        }
        Some("off") => {
            write_durable(&flag, b"off\n").map_err(state_err)?;
            println!("browser entrance of {name} switched off: every browser that asks deletes its keys and its worker; running browser sessions end within two seconds");
        }
        Some("on") => {
            match std::fs::remove_file(&flag) {
                Ok(()) => {}
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(e) => return Err(state_err(e)),
            }
            println!("browser entrance of {name} switched on; a browser that was switched off needs a new invitation");
        }
        Some(other) => return Err(usage(format!("expose web {name} {other:?}: off or on"))),
    }
    Ok(())
}

fn expose_init(args: &[String], reconfigure: bool) -> Outcome {
    println!("{}", init_channel(args, reconfigure)?);
    Ok(())
}

/// Create or reconfigure a channel; what there is to say about it afterwards.
fn init_channel(args: &[String], reconfigure: bool) -> Result<String, (i32, String)> {
    let args = Args::parse(args, &CONFIG_FLAGS, &CONFIG_VALUES)?;
    let name = args.name("expose init")?;
    let dir = state::expose_dir(name).map_err(state_err)?;
    let config = config_from(&args)?;
    if let Some(web) = &config.web {
        // Before any key is created: a bundle that does not verify is delivered to nobody.
        web::load_bundle(web).map_err(web_err)?;
    }
    let mut text = String::new();
    let state = if reconfigure {
        let mut state = ExposeState::load(&dir).map_err(state_err)?;
        let serial = state.reconfigure(config).map_err(state_err)?;
        text.push_str(&format!("manifest serial {serial} signed; restart `ct-agent expose run {name}` to serve it\n"));
        state
    } else {
        ExposeState::create(&dir, config).map_err(state_err)?
    };
    text.push_str(&describe(&state));
    for s in &state.config.services {
        text.push_str(&format!("\nservice      {} ({}) -> {}", s.name, s.proto, s.target));
    }
    Ok(text)
}

fn expose_show(args: &[String]) -> Outcome {
    let args = Args::parse(args, &[], &[])?;
    let state = ExposeState::load(&state::expose_dir(args.name("expose show")?).map_err(state_err)?).map_err(state_err)?;
    println!("{}", describe(&state));
    match running_pid(&state.dir) {
        Some(pid) => println!("running      pid {pid}"),
        None => println!("running      no"),
    }
    Ok(())
}

async fn expose_run(args: &[String]) -> Outcome {
    let args = Args::parse(args, &["observe"], &DRAIN_VALUES)?;
    let name = args.name("expose run")?.to_string();
    serve_expose(&name, args.flag("observe"), None, &DrainOptions::from(&args)?).await
}

/// `ct-agent expose status [<name>] [--json]`: what a running `expose` wrote to its status
/// file, for one channel or all of them.
fn expose_status(args: &[String]) -> Outcome {
    let args = Args::parse(args, &["json"], &[])?;
    let names = match args.positional.first() {
        Some(n) => vec![n.clone()],
        None => state::list("expose"),
    };
    if names.is_empty() {
        println!("no channel; see `ct-agent expose init`");
        return Ok(());
    }
    let mut all = Vec::new();
    for name in names {
        let dir = state::expose_dir(&name).map_err(state_err)?;
        let state = ExposeState::load(&dir).map_err(state_err)?;
        let status = read_status(&dir).filter(|s| s.get("pid").and_then(serde_json::Value::as_u64).is_some_and(|p| pid_alive(p as u32)));
        if args.flag("json") {
            all.push(serde_json::json!({ "name": name, "channel": hex_encode(&state.channel().0), "running": status }));
            continue;
        }
        println!("{name}: channel {}", short_fingerprint(&state.channel()));
        match status {
            None => println!("  not running"),
            Some(s) => {
                let n = |k: &str| s.get(k).and_then(serde_json::Value::as_u64).unwrap_or(0);
                println!(
                    "  running (pid {}), session listener {}{}",
                    n("pid"),
                    s.get("listen").and_then(serde_json::Value::as_str).unwrap_or("?"),
                    if s.get("observe").and_then(serde_json::Value::as_bool).unwrap_or(false) { ", observe mode" } else { "" }
                );
                println!(
                    "  sessions now {}, established {}, refused {}, revoked {}, key renewals {}; streams {}, bytes in {} out {}",
                    n("sessions"), n("established"), n("refused"), n("revoked"), n("rekeys"), n("streams_total"), n("bytes_in"), n("bytes_out")
                );
                if let Some(line) = rekey_line(&s) {
                    println!("  {line}");
                }
                if let Some(line) = drain_line(&s) {
                    println!("  {line}");
                }
            }
        }
    }
    if args.flag("json") {
        println!("{}", serde_json::Value::from(all));
    }
    Ok(())
}

/// What `expose run` does. `first_invite`: once the channel is being served, make sure a
/// first invitation exists and print its code (the one-command form); the label is its label.
async fn serve_expose(name: &str, observe: bool, first_invite: Option<&str>, drain_options: &DrainOptions) -> Outcome {
    let dir = state::expose_dir(name).map_err(state_err)?;
    let state = ExposeState::load(&dir).map_err(state_err)?;
    // Before anything is probed, bound or published: a rekey drain limit that is not accepted
    // ends the command here, with exit code 64.
    let drain = drain_settings(drain_options, &state.config.rekey, process_env)?;
    let rekey = rekey_settings(process_env)?;
    if let Some(pid) = running_pid(&dir) {
        return Err(usage(format!("{name} is already running (pid {pid})")));
    }
    loopback_trust_by_port(&state.config)?;
    if !state.config.accept_loopback_trust {
        for target in state.config.targets().map_err(usage)? {
            if let Some(found) = probe_loopback_trust(&target).await {
                return Err(usage(format!(
                    "service {} ({}): {found}\nThrough the channel every member is a local client of it. Give it a password or say\naccept_loopback_trust = true (`expose reconfigure {name} ... --accept-loopback-trust`).",
                    target.name,
                    target.address()
                )));
            }
        }
    }
    // The shell bundle is verified before anything is bound.
    let bundle = match &state.config.web {
        Some(web) => Some(web::load_bundle(web).map_err(web_err)?),
        None => None,
    };
    let shared = Shared::new(state, observe).map_err(state_err)?;
    let (stop, stop_rx) = watch::channel(false);
    let tuning = rekey.tuning(&drain);
    let running = session::start_expose(shared.clone(), tuning, stop_rx.clone())
        .await
        .map_err(|e| (EXIT_UNAVAILABLE, e.to_string()))?;
    let entrance = match bundle {
        Some(bundle) => match web::start(shared.clone(), bundle, stop_rx).await {
            Ok(entrance) => Some(entrance),
            Err(e) => {
                let _ = stop.send(true);
                let _ = tokio::time::timeout(Duration::from_secs(5), running.stop()).await;
                return Err(match e {
                    web::WebError::Bundle(_) => web_err(e),
                    web::WebError::Config(why) => (EXIT_UNAVAILABLE, why),
                });
            }
        },
        None => None,
    };
    eprintln!("{LICENCE_NOTICE}");
    eprintln!("ct-agent expose: serving {name}\n{}", describe(&shared.state));
    if let Some(entrance) = &entrance {
        eprintln!(
            "ct-agent expose: browser entrance {} ({}), shell build {}",
            entrance.addr,
            if entrance.tls { "TLS 1.3, X25519MLKEM768" } else { "plain HTTP" },
            entrance.build
        );
    }
    let store = match running.plane {
        Some(addr) => format!("byte store {addr} (TCP)"),
        None => format!("published at {}", shared.state.config.plane_url()),
    };
    eprintln!("ct-agent expose: session listener {} (UDP), {store}{}", running.quic, if observe { ", OBSERVE MODE: no service is opened" } else { "" });
    eprintln!("ct-agent expose: key renewal: {}", rekey.describe());
    eprintln!("ct-agent expose: rekey drain limit: {}", drain.describe());
    let status_dir = dir.clone();
    let status_shared = shared.clone();
    let (quic, plane_addr) = (running.quic, running.plane);
    let web_addr = entrance.as_ref().map(|e| e.addr);
    let status = crate::task_guard::TaskGuard::spawn(async move {
        let mut tick = tokio::time::interval(Duration::from_secs(2));
        loop {
            tick.tick().await;
            let mut value = stats_json(&status_shared.stats, &status_shared.counters);
            if let Some(map) = value.as_object_mut() {
                map.insert("pid".into(), std::process::id().into());
                map.insert("channel".into(), hex_encode(&status_shared.channel.0).into());
                map.insert("listen".into(), quic.to_string().into());
                match plane_addr {
                    Some(addr) => {
                        map.insert("byte_store".into(), addr.to_string().into());
                    }
                    None => {
                        map.insert("control_plane".into(), status_shared.state.config.plane_url().into());
                        map.insert("published_at".into(), status_shared.published_at.load(Ordering::Relaxed).into());
                    }
                }
                if !status_shared.state.config.edges.is_empty() {
                    map.insert("relays".into(), status_shared.state.config.edges.clone().into());
                    map.insert("relay_parked_at".into(), status_shared.relay_parked_at.load(Ordering::Relaxed).into());
                }
                if let Some(addr) = web_addr {
                    map.insert("web".into(), addr.to_string().into());
                    map.insert("web_off".into(), web::killed(&status_dir).into());
                }
                map.insert("observe".into(), status_shared.observe.into());
                map.insert("rekey".into(), rekey.json(&status_shared.counters));
                map.insert("rekey_drain".into(), drain_json(&drain, &status_shared.stats, &status_shared.counters));
                map.insert("updated".into(), now_unix().into());
            }
            write_status(&status_dir, &value);
        }
    });
    let first = async {
        let Some(label) = first_invite else { return Ok(()) };
        if Journal::open(&dir).map_err(state_err)?.members().is_empty() {
            let code = new_invitation(&shared.state, label, 24 * 3600, 90 * 86_400).await?;
            match &shared.state.config.web {
                Some(web) => eprintln!(
                    "ct-agent expose: the member opens once, in a browser:  {}/.ct-wrap/invite#<code>   (fingerprint {})",
                    web.public_origin(),
                    short_fingerprint(&shared.channel)
                ),
                None => eprintln!("ct-agent expose: on the other side run:  ct-agent wrap <code>   (fingerprint {})", short_fingerprint(&shared.channel)),
            }
            println!("{code}");
        } else {
            eprintln!("ct-agent expose: this channel has members or open invitations already; `ct-agent expose invite {name}` prints a new code");
        }
        Ok::<(), (i32, String)>(())
    };
    let outcome = tokio::select! {
        r = first => match r {
            Ok(()) => {
                until_signal().await;
                Ok(())
            }
            Err(e) => Err(e),
        },
        _ = until_signal() => Ok(()),
    };
    eprintln!("ct-agent expose: stopping");
    let _ = stop.send(true);
    drop(status);
    drop(entrance);
    let _ = tokio::time::timeout(Duration::from_secs(5), running.stop()).await;
    let _ = std::fs::remove_file(dir.join("status.json"));
    outcome
}

/// The service a one-command `expose` names: `PORT` (on this host) or `HOST:PORT`.
fn quick_target(arg: &str) -> Option<(String, u16)> {
    if arg == super::policy::BUILTIN_MCP {
        return Some((arg.to_string(), 0));
    }
    if let Ok(port) = arg.parse::<u16>() {
        return (port != 0).then(|| (format!("127.0.0.1:{port}"), port));
    }
    let (_, port) = super::policy::parse_host_port(arg).ok()?;
    Some((arg.to_string(), port))
}

/// `ct-agent expose <HOST:PORT>`: create the channel if need be, serve it, print the first
/// invite code.
async fn expose_quick(args: &[String]) -> Outcome {
    let mut values: Vec<&str> = CONFIG_VALUES.to_vec();
    values.extend(["name", "label"]);
    values.extend(DRAIN_VALUES);
    let mut flags: Vec<&str> = CONFIG_FLAGS.to_vec();
    flags.push("observe");
    let parsed = Args::parse(args, &flags, &values)?;
    let drain_options = DrainOptions::from(&parsed)?;
    // Checked before a channel is created for it: with what the command line and the
    // environment say alone here, with the stored configuration again when it is served.
    drain_settings(&drain_options, &RekeyConfig::default(), process_env)?;
    rekey_settings(process_env)?;
    // The service is the one positional, or, for a web application, the value of --web.
    let for_browsers = parsed.one("web")?.is_some();
    let named = match parsed.one("web")? {
        Some(t) => Some(t),
        None => parsed.positional.first().map(String::as_str),
    };
    let (target, port) = named.and_then(quick_target).ok_or_else(|| usage("expose <HOST:PORT>, or expose --web <HOST:PORT>"))?;
    if parsed.positional.len() > usize::from(!for_browsers) {
        return Err(usage(format!("expose {target}: one service per command; unexpected {:?}", parsed.positional[usize::from(!for_browsers)])));
    }
    let default_name = if for_browsers { format!("web{port}") } else { format!("s{port}") };
    let name = parsed.one("name")?.unwrap_or(&default_name).to_string();
    let dir = state::expose_dir(&name).map_err(state_err)?;
    if dir.join("operator.key").exists() {
        let state = ExposeState::load(&dir).map_err(state_err)?;
        if !state.config.services.iter().any(|s| s.target == target) {
            return Err(usage(format!(
                "a channel named {name} exists and does not offer {target}; choose another --name, or `ct-agent expose reconfigure {name}`"
            )));
        }
    } else {
        // The options of init, with the environment standing in for the three that say
        // where members find the channel.
        let mut init: Vec<String> = vec![name.clone()];
        if for_browsers {
            init.extend(["--web".into(), target.clone()]);
            for key in WEB_VALUES {
                for v in parsed.all(key) {
                    init.extend([format!("--{key}"), v.clone()]);
                }
            }
        } else if target == super::policy::BUILTIN_MCP {
            // Members ask for the tools by the service's fixed name, whatever the channel's.
            init.extend(["--service".into(), format!("{}={target}", super::mcp::SERVICE)]);
        } else {
            init.extend(["--service".into(), format!("{name}={target}")]);
        }
        let given = |key: &str| !parsed.all(key).is_empty();
        for (key, env) in [("control-plane", "CT_WRAP_CONTROL_PLANE"), ("edge", "CT_WRAP_EDGE"), ("edge-ca", "CT_WRAP_EDGE_CA")] {
            let from: Vec<String> = if given(key) { parsed.all(key).to_vec() } else { env_list(env) };
            for v in from {
                init.extend([format!("--{key}"), v]);
            }
        }
        for key in ["config", "listen", "advertise", "plane-listen", "plane-url"] {
            for v in parsed.all(key) {
                init.extend([format!("--{key}"), v.clone()]);
            }
        }
        for flag in CONFIG_FLAGS {
            if parsed.flag(flag) {
                init.push(format!("--{flag}"));
            }
        }
        if !for_browsers && !init.iter().any(|a| a == "--listen" || a == "--edge" || a == "--config") {
            return Err(usage(format!(
                "expose {target}: say where members find this channel:\n  --control-plane URL --edge HOST:PORT --edge-ca FILE   through a control plane and its edge relay (works behind NAT)\n  --listen IP:PORT --advertise HOST:PORT                 directly, at an address members can dial\n(or set CT_WRAP_CONTROL_PLANE, CT_WRAP_EDGE and CT_WRAP_EDGE_CA once)"
            )));
        }
        // Standard output of this command carries one thing, the invite code.
        eprintln!("{}", init_channel(&init, false)?);
    }
    serve_expose(&name, parsed.flag("observe"), Some(parsed.one("label")?.unwrap_or("")), &drain_options).await
}

/// How often, and how far apart, the upload of a new invitation is tried again when the
/// control plane does not answer or answers with a server error.
const UPLOAD_RETRIES: u32 = 8;
const UPLOAD_RETRY_PAUSE: Duration = Duration::from_millis(500);

/// Create an invitation, record it in the journal, store it for the byte store, and (when a
/// control plane serves the channel) upload it there before the code is handed to anyone.
async fn new_invitation(state: &ExposeState, label: &str, valid: u64, grant_valid: u64) -> Result<String, (i32, String)> {
    if label.len() > 64 || label.chars().any(char::is_control) {
        return Err(usage("--label: at most 64 printable characters"));
    }
    let dir = &state.dir;
    let now = now_unix();
    let invitation = create_invitation(
        &state.operator,
        &state.descriptor(),
        Direction::Initiate,
        Rights::ReadWrite,
        now + valid,
        now + grant_valid,
        &state.config.plane_url(),
        &mut OsRng,
    )
    .map_err(|e| usage(format!("cannot create the invitation: {e}")))?;
    let commit = invitation.signed.invitation.seed_commit;
    {
        // The journal first: a code that was handed out is one the journal knows.
        let _lock = state::lock(dir).map_err(state_err)?;
        let mut journal = Journal::open(dir).map_err(state_err)?;
        journal.record_issued(&commit, &invitation.redeem_key).map_err(|_| (EXIT_STATE, "cannot write the journal".to_string()))?;
        if !label.is_empty() {
            journal.set_label(&commit, label).map_err(state_err)?;
        }
        let invitations = dir.join("invitations");
        crate::secret_file::create_private_dir_all(&invitations).map_err(state_err)?;
        write_durable(&invitations.join(hex_encode(&commit)), &invitation.signed.encode()).map_err(state_err)?;
    }
    if let Some(cp) = &state.config.control_plane {
        // The control plane must have the channel and the invitation before the code is of
        // any use. Both requests are idempotent; a running `expose` sends the same ones.
        let owner = plane::OwnerClient::new(cp, state).map_err(usage)?;
        let manifest = state.manifest_bytes().map_err(state_err)?;
        let signed = invitation.signed.encode();
        // A control plane that is restarting or momentarily busy answers within seconds: the
        // code is printed after the upload, so the upload gets those seconds. A refusal is
        // final at once.
        let mut attempt = 0;
        let uploaded = loop {
            let upload = async {
                owner.register(&manifest).await?;
                owner.put_invitation(&signed, Some(label)).await
            };
            match upload.await {
                Err(PlaneError::Unreachable(_)) if attempt < UPLOAD_RETRIES => {
                    attempt += 1;
                    tokio::time::sleep(UPLOAD_RETRY_PAUSE).await;
                }
                other => break other,
            }
        };
        if let Err(e) = uploaded {
            eprintln!(
                "ct-agent expose: the invitation is not at {cp} yet ({e}); a running `expose` uploads it, the code works from then on"
            );
        }
    }
    eprintln!("invitation {} for channel {}", &hex_encode(&commit)[..12], short_fingerprint(&state.channel()));
    eprintln!("redeem within {} s; the grant is then valid for {} days", valid, grant_valid / 86_400);
    match &state.config.web {
        Some(web) => eprintln!("hand this code over out of band; it works once, in a browser at {}/.ct-wrap/invite#<code>:", web.public_origin()),
        None => eprintln!("hand this code over out of band; it works once:"),
    }
    Ok(invitation.code.to_code_string().as_str().to_string())
}

async fn expose_invite(args: &[String]) -> Outcome {
    let args = Args::parse(args, &[], &["label", "valid", "grant-valid"])?;
    let dir = state::expose_dir(args.name("expose invite")?).map_err(state_err)?;
    let state = ExposeState::load(&dir).map_err(state_err)?;
    let valid = parse_span(args.one("valid")?.unwrap_or("24h")).map_err(usage)?;
    let grant_valid = parse_span(args.one("grant-valid")?.unwrap_or("90d")).map_err(usage)?;
    let code = new_invitation(&state, args.one("label")?.unwrap_or(""), valid, grant_valid).await?;
    println!("{code}");
    Ok(())
}

/// `expose portal-pass`: a link that opens this service's page in the provider's signed-in
/// browser. The control plane hands the pass out for a request signed with the operator key;
/// a sign-in to the portal alone shows no service.
async fn expose_portal_pass(args: &[String]) -> Outcome {
    let args = Args::parse(args, &[], &[])?;
    let dir = state::expose_dir(args.name("expose portal-pass")?).map_err(state_err)?;
    let state = ExposeState::load(&dir).map_err(state_err)?;
    let Some(cp) = &state.config.control_plane else {
        return Err(usage("this service has no control plane (it serves its channel itself), so there is no portal page for it"));
    };
    let owner = plane::OwnerClient::new(cp, &state).map_err(usage)?;
    let (link, expires_at) = owner.portal_pass().await.map_err(plane_err)?;
    println!("{link}");
    eprintln!(
        "Open this link in the browser that is signed in to the portal, within {} minutes. It opens this one service's page there for 8 hours.",
        expires_at.saturating_sub(now_unix()).div_ceil(60)
    );
    Ok(())
}

fn expose_members(args: &[String]) -> Outcome {
    let args = Args::parse(args, &["json"], &[])?;
    let dir = state::expose_dir(args.name("expose members")?).map_err(state_err)?;
    let journal = Journal::open(&dir).map_err(state_err)?;
    let members = journal.members();
    if args.flag("json") {
        let list: Vec<_> = members
            .iter()
            .map(|m| {
                serde_json::json!({
                    "id": hex_encode(&m.commit), "label": m.label, "state": m.state,
                    "holder": m.holder.map(|h| hex_encode(&h)), "grant": m.digest.map(|d| hex_encode(&d)),
                    "expires_at": m.expires_at,
                })
            })
            .collect();
        println!("{}", serde_json::Value::from(list));
        return Ok(());
    }
    println!("{:<14}{:<11}{:<18}{:<12}LABEL", "ID", "STATE", "HOLDER", "EXPIRES");
    for m in members {
        println!(
            "{:<14}{:<11}{:<18}{:<12}{}",
            &hex_encode(&m.commit)[..12],
            m.state,
            m.holder.map(|h| hex_encode(&h[..8])).unwrap_or_else(|| "-".into()),
            m.expires_at.map(|e| format!("{}d", e.saturating_sub(now_unix()) / 86_400)).unwrap_or_else(|| "-".into()),
            m.label
        );
    }
    Ok(())
}

fn expose_confirm(args: &[String]) -> Outcome {
    let args = Args::parse(args, &[], &[])?;
    let dir = state::expose_dir(args.name("expose confirm")?).map_err(state_err)?;
    let id = args.positional.get(1).ok_or_else(|| usage("expose confirm <name> <id>"))?;
    let state = ExposeState::load(&dir).map_err(state_err)?;
    let _lock = state::lock(&dir).map_err(state_err)?;
    let mut journal = Journal::open(&dir).map_err(state_err)?;
    let member = journal.find(id).map_err(usage)?;
    if member.state != "pending" {
        return Err(usage(format!("{} is {}, not pending", &hex_encode(&member.commit)[..12], member.state)));
    }
    plane::confirm_pending(&state, &mut journal, &member.commit).map_err(usage)?;
    println!("grant issued for holder {}", member.holder.map(|h| hex_encode(&h[..8])).unwrap_or_default());
    Ok(())
}

fn expose_revoke(args: &[String]) -> Outcome {
    let args = Args::parse(args, &[], &[])?;
    let dir = state::expose_dir(args.name("expose revoke")?).map_err(state_err)?;
    let id = args.positional.get(1).ok_or_else(|| usage("expose revoke <name> <id|label>"))?;
    let _lock = state::lock(&dir).map_err(state_err)?;
    let mut journal = Journal::open(&dir).map_err(state_err)?;
    let member = journal.find(id).map_err(usage)?;
    match (member.state, member.digest) {
        ("member", Some(digest)) => {
            journal.revoke_grant(&digest).map_err(state_err)?;
            println!("grant of {} revoked; a running expose ends the session within two seconds", &hex_encode(&member.commit)[..12]);
        }
        ("invited", _) | ("pending", _) => {
            journal.record_revoked(&member.commit).map_err(|_| (EXIT_STATE, "cannot write the journal".to_string()))?;
            println!("invitation {} withdrawn", &hex_encode(&member.commit)[..12]);
        }
        (other, _) => println!("{} is already {other}", &hex_encode(&member.commit)[..12]),
    }
    Ok(())
}

fn expose_rotate(args: &[String]) -> Outcome {
    let args = Args::parse(args, &["yes"], &[])?;
    let name = args.name("expose rotate")?;
    let dir = state::expose_dir(name).map_err(state_err)?;
    let state = ExposeState::load(&dir).map_err(state_err)?;
    if !args.flag("yes") {
        return Err(usage("rotate gives the channel a new id: every member needs a new invitation. Say --yes."));
    }
    if let Some(pid) = running_pid(&dir) {
        return Err(usage(format!("{name} is running (pid {pid}); stop it first")));
    }
    let (old, new) = state.rotate().map_err(state_err)?;
    println!("channel {} retired", short_fingerprint(&old));
    println!("{}", describe(&new));
    Ok(())
}

fn expose_remove(args: &[String]) -> Outcome {
    let args = Args::parse(args, &["yes"], &[])?;
    let name = args.name("expose remove")?;
    let dir = state::expose_dir(name).map_err(state_err)?;
    if !dir.join("operator.key").exists() {
        return Err(usage(format!("no channel named {name}")));
    }
    if !args.flag("yes") {
        return Err(usage("remove deletes the channel's keys; no member can connect again. Say --yes."));
    }
    if let Some(pid) = running_pid(&dir) {
        return Err(usage(format!("{name} is running (pid {pid}); stop it first")));
    }
    std::fs::remove_dir_all(&dir).map_err(state_err)?;
    println!("channel {name} removed");
    leave_no_residue(&dir);
    Ok(())
}

/// After the directory `removed` of a channel is gone: take away what only existed to hold
/// it. The directories above it, as far as they are empty; and, if ct-wrap was the only
/// thing this state directory was ever used for (nothing is left in it but the event log),
/// the event log and a default state directory too. Anything else in there is not ct-wrap's
/// and stays, and so does the event log then. Nothing may log an event after this.
fn leave_no_residue(removed: &Path) {
    let Ok(root) = state::root() else { return };
    let Some(state_dir) = root.parent().map(Path::to_path_buf) else { return };
    // `remove_dir` only removes an empty directory: that is the check.
    if let Some(kind) = removed.parent().filter(|k| k.starts_with(&root)) {
        let _ = std::fs::remove_dir(kind);
    }
    if std::fs::remove_dir(&root).is_err() && root.exists() {
        return;
    }
    let ring = [crate::events::EVENTS_RING_FILE.to_string(), format!("{}.1", crate::events::EVENTS_RING_FILE)];
    let Ok(entries) = std::fs::read_dir(&state_dir) else { return };
    let names: Vec<String> = entries.flatten().map(|e| e.file_name().to_string_lossy().into_owned()).collect();
    if names.is_empty() || names.iter().any(|n| !ring.contains(n)) {
        return;
    }
    for name in &names {
        let _ = std::fs::remove_file(state_dir.join(name));
    }
    println!("this was the last ct-wrap channel in {}: its event log is removed with it", state_dir.display());
    if crate::events::configured_state_dir().is_none() {
        let _ = std::fs::remove_dir(&state_dir);
    }
}

// ---- wrap -----------------------------------------------------------------------------

/// Run `ct-agent wrap <args>`. Returns the process exit code.
pub async fn wrap_command(args: &[String]) -> i32 {
    let Some((sub, rest)) = args.split_first() else {
        eprint!("{WRAP_USAGE}\n{LICENCE_NOTICE}\n");
        return EXIT_USAGE;
    };
    let help = args.iter().any(|a| a == "--help" || a == "-h");
    let result = match sub.as_str() {
        _ if help => {
            print!("{WRAP_USAGE}\n{LICENCE_NOTICE}\n");
            Ok(())
        }
        "help" => {
            print!("{WRAP_USAGE}\n{LICENCE_NOTICE}\n");
            Ok(())
        }
        code if InviteCode::parse(code.trim()).is_ok() => wrap_quick(args).await,
        "join" => wrap_join(rest).await,
        "run" => wrap_run(rest).await,
        "install" | "--install" => wrap_install(rest),
        "uninstall" => wrap_uninstall(rest),
        "status" => wrap_status(rest),
        "doctor" => wrap_doctor(rest).await,
        "remove" => wrap_remove(rest),
        other => Err(usage(format!("unknown subcommand {other:?}; see `ct-agent wrap --help`"))),
    };
    finish("wrap", result)
}

fn plane_err(e: PlaneError) -> (i32, String) {
    match e {
        PlaneError::Unreachable(_) => (EXIT_UNAVAILABLE, e.to_string()),
        PlaneError::Refused(410, _) => (EXIT_REFUSED, "the invitation was withdrawn or has expired".to_string()),
        PlaneError::Refused(409, _) => (EXIT_REFUSED, "the invitation was already redeemed by another member".to_string()),
        PlaneError::Refused(..) => (EXIT_REFUSED, e.to_string()),
    }
}

/// How long `redeem` waits for the provider's `expose` to answer a request left at a control
/// plane before it reports that the answer is still open.
const ANSWER_WAIT: Duration = Duration::from_secs(12);

/// Fetch and pin the manifest, redeem the stored invite code, verify and store the grant.
/// `Ok(false)` means the answer is still open: the provider has to confirm first, or its
/// `expose` is not running.
pub(crate) async fn redeem(join: &mut JoinState, plane: &PlaneClient) -> Result<bool, (i32, String)> {
    let manifest = join.accept_manifest(&plane.manifest().await.map_err(plane_err)?).map_err(|e| (EXIT_VERIFY, e))?;
    let descriptor = manifest.descriptor;
    let Some(code_text) = join.code() else {
        return Err((EXIT_STATE, "neither a grant nor an invite code is stored; join again".to_string()));
    };
    let code = InviteCode::parse(&code_text).map_err(|e| usage(format!("invite code: {e}")))?;
    let commit = code.seed_commit();
    let holder = join.holder.verifying_key().to_bytes();
    let valid = |grant: &[u8]| {
        verify_grant_for_wrap_channel(&descriptor, grant, &holder, &join.noise_public, join.mlkem.public(), now_unix())
    };
    // A grant already issued to this member (an answer that got lost): take it. The store
    // hands a grant to whoever asks by commitment, so one issued to another member's keys can
    // come back here; it is of no use to this member and is not this member's answer.
    let answer = match plane.grant(&commit, &holder).await {
        Ok(Redeemed::Grant(g)) if valid(&g).is_ok() => Redeemed::Grant(g),
        _ => {
            let invitation = SignedWrapInvitation::decode(&plane.invitation(&commit).await.map_err(plane_err)?)
                .map_err(|e| (EXIT_VERIFY, format!("invitation: {e}")))?;
            let request = RedeemRequest::build(
                &code,
                &invitation,
                &descriptor,
                &join.holder,
                &join.noise_public,
                join.mlkem.public(),
                now_unix(),
            )
            .map_err(|e| (EXIT_VERIFY, format!("invitation: {e}")))?;
            plane.redeem(request.encode()).await.map_err(plane_err)?
        }
    };
    // At a control plane a request waits until the provider's `expose` has collected and
    // answered it: about a second when it is running. Only a channel whose provider confirms
    // every member by hand is expected to stay pending.
    let confirm = descriptor.policy.bits() & ct_common::ctwrap::channel_id::PolicyFlags::CONFIRM_MEMBERS != 0;
    let mut answer = answer;
    let deadline = tokio::time::Instant::now() + if confirm { Duration::ZERO } else { ANSWER_WAIT };
    while answer == Redeemed::Pending && tokio::time::Instant::now() < deadline {
        tokio::time::sleep(Duration::from_millis(400)).await;
        answer = match plane.grant(&commit, &holder).await {
            Ok(a) => a,
            Err(PlaneError::Unreachable(_)) => Redeemed::Pending,
            Err(e) => return Err(plane_err(e)),
        };
    }
    let Redeemed::Grant(grant) = answer else { return Ok(false) };
    valid(&grant).map_err(|e| (EXIT_VERIFY, format!("the grant that came back is not valid for this member: {e}")))?;
    join.store_grant(&grant).map_err(state_err)?;
    Ok(true)
}

async fn wrap_join(args: &[String]) -> Outcome {
    join_with_code(args, |name| format!("start with: ct-agent wrap run {name}")).await
}

/// Join with an invite code; `next` says what to run once the channel is joined.
async fn join_with_code(args: &[String], next: impl Fn(&str) -> String) -> Outcome {
    let args = Args::parse(args, &[], &["name", "fingerprint"])?;
    let code_text = args.positional.first().ok_or_else(|| usage("wrap join <invite-code>"))?;
    let code = InviteCode::parse(code_text.trim()).map_err(|e| usage(format!("invite code: {e}")))?;
    let fingerprint = short_fingerprint(&code.channel);
    if let Some(expected) = args.one("fingerprint")? {
        if !expected.trim().eq_ignore_ascii_case(&fingerprint) {
            return Err((EXIT_VERIFY, format!("the code is for channel {fingerprint}, not {expected}: do not use it")));
        }
    }
    let default_name = format!("c{}", &hex_encode(&code.channel.0)[..8]);
    let name = args.one("name")?.unwrap_or(&default_name).to_string();
    let dir = state::join_dir(&name).map_err(state_err)?;
    let plane = PlaneClient::new(&code.cp_url, &code.channel).map_err(usage)?;
    let mut join = JoinState::create(&dir, code.channel, &code.cp_url).map_err(state_err)?;
    join.store_code(code_text.trim()).map_err(state_err)?;
    match redeem(&mut join, &plane).await {
        Ok(true) => {
            println!("joined channel {fingerprint} as {name}");
            if args.one("fingerprint")?.is_none() {
                println!("compare this fingerprint with the one the provider shows (`ct-agent expose show`): {fingerprint}");
            }
            list_services(&join);
            println!("{}", next(&name));
            Ok(())
        }
        Ok(false) => {
            println!("the request is with the provider (fingerprint {fingerprint}): it confirms members by hand, or its `expose` is not running right now; `ct-agent wrap run {name}` waits for the answer");
            Ok(())
        }
        Err((code, message)) => {
            // Unreachable: the code is still good, keep the keys and let `run` finish the
            // redemption. Anything else: this state is of no use.
            if code != EXIT_UNAVAILABLE {
                let _ = std::fs::remove_dir_all(&dir);
                Err((code, message))
            } else {
                Err((code, format!("{message}\nthe invite code is stored; `ct-agent wrap run {name}` tries again")))
            }
        }
    }
}

/// `ct-agent wrap <code>`: join with the code unless this code was joined before, then run.
async fn wrap_quick(args: &[String]) -> Outcome {
    let mut values: Vec<&str> = RUN_VALUES.to_vec();
    values.extend(["name", "fingerprint"]);
    let parsed = Args::parse(args, &RUN_FLAGS, &values)?;
    let code_text = parsed.positional.first().map(|c| c.trim().to_string()).ok_or_else(|| usage("wrap <invite-code>"))?;
    let code = InviteCode::parse(&code_text).map_err(|e| usage(format!("invite code: {e}")))?;
    let default_name = format!("c{}", &hex_encode(&code.channel.0)[..8]);
    let name = parsed.one("name")?.unwrap_or(&default_name).to_string();
    let dir = state::join_dir(&name).map_err(state_err)?;
    match JoinState::load(&dir) {
        // Joined before: the same channel under this name runs again; another channel under
        // this name is a mistake the user has to resolve.
        Ok(existing) if existing.channel == code.channel => {}
        Ok(_) => return Err(usage(format!("{name} is joined to another channel; choose another --name"))),
        Err(_) => {
            let mut join: Vec<String> = vec![code_text.clone(), "--name".into(), name.clone()];
            if let Some(f) = parsed.one("fingerprint")? {
                join.extend(["--fingerprint".to_string(), f.to_string()]);
            }
            wrap_join(&join).await?;
        }
    }
    let mut run: Vec<String> = vec![name];
    for key in RUN_VALUES {
        for v in parsed.all(key) {
            run.extend([format!("--{key}"), v.clone()]);
        }
    }
    for flag in RUN_FLAGS {
        if parsed.flag(flag) {
            run.push(format!("--{flag}"));
        }
    }
    wrap_run(&run).await
}

fn list_services(join: &JoinState) {
    if let Some(manifest) = join.stored_manifest() {
        for s in &manifest.body.services {
            if s.name == super::mcp::SERVICE && s.port == 0 && s.proto == ServiceProto::Tcp {
                // The built-in tools: reached from inside `ct-agent mcp`, never on a port.
                println!("service      {} (the channel's MCP tools, no local port)", s.name);
                continue;
            }
            println!("service      {} ({}) at 127.0.0.1:{}", s.name, if s.proto == ServiceProto::Udp { "udp" } else { "tcp" }, s.port);
        }
    }
}

/// The local port of every service: the manifest's suggestion unless `--map` says otherwise.
fn entrances(manifest: &WrapManifest, maps: &[String]) -> Result<Vec<(String, Proto, SocketAddr)>, String> {
    let mut wanted: HashMap<String, u16> = HashMap::new();
    for m in maps {
        let (service, port) = m.split_once('=').ok_or_else(|| format!("--map {m:?}: expected SERVICE=PORT"))?;
        let port = port.parse::<u16>().map_err(|_| format!("--map {m:?}: {port:?} is not a port"))?;
        if !manifest.body.services.iter().any(|s| s.name == service) {
            return Err(format!("--map {m:?}: the channel has no service {service:?}"));
        }
        wanted.insert(service.to_string(), port);
    }
    Ok(manifest
        .body
        .services
        .iter()
        .filter_map(|s| {
            let port = wanted.get(&s.name).copied().unwrap_or(s.port);
            let proto = if s.proto == ServiceProto::Udp { Proto::Udp } else { Proto::Tcp };
            (port != 0).then(|| (s.name.clone(), proto, SocketAddr::from(([127, 0, 0, 1], port))))
        })
        .collect())
}

const RUN_FLAGS: [&str; 2] = ["hostname", "no-start"];
const RUN_VALUES: [&str; 5] = ["map", "socks", "alias", CLI_DRAIN_MAX_SECS, CLI_DRAIN_MAX_BYTES];

/// `--alias HOST=SERVICE`: the name a legacy client already uses for a service (the one in
/// its configuration, the one the server's certificate is issued for). With `--hostname` it
/// is pointed at 127.0.0.1 next to `<service>.<channel>.wrap.internal`, so the unchanged
/// client reaches the entrance under the name it verifies the certificate against.
///
/// A host name only: letters, digits, '-' and '.', no empty label, at most 253 characters.
/// `localhost` and names under it are refused -- the system resolves those itself, and a
/// hosts line for them changes what every other program on this machine means by them.
fn aliases(manifest: &WrapManifest, given: &[String]) -> Result<Vec<String>, String> {
    let mut hosts: Vec<String> = Vec::new();
    for a in given {
        let (host, service) = a.split_once('=').ok_or_else(|| format!("--alias {a:?}: expected HOSTNAME=SERVICE"))?;
        let host = host.trim_end_matches('.').to_ascii_lowercase();
        let label_ok = |l: &str| !l.is_empty() && l.len() <= 63 && !l.starts_with('-') && !l.ends_with('-') && l.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-');
        if host.is_empty() || host.len() > 253 || !host.split('.').all(label_ok) || host.parse::<std::net::IpAddr>().is_ok() {
            return Err(format!("--alias {a:?}: {host:?} is not a host name"));
        }
        if host == "localhost" || host.ends_with(".localhost") {
            return Err(format!("--alias {a:?}: {host:?} is this machine's own name and stays what it is"));
        }
        if !manifest.body.services.iter().any(|s| s.name == service) {
            return Err(format!("--alias {a:?}: the channel has no service {service:?}"));
        }
        if !hosts.contains(&host) {
            hosts.push(host);
        }
    }
    Ok(hosts)
}

/// Removes the hosts block when `wrap run` ends, however it ends.
struct HostsBlock {
    path: PathBuf,
    backup: PathBuf,
    name: String,
}

impl Drop for HostsBlock {
    fn drop(&mut self) {
        if let Err(e) = ingress::hosts_remove(&self.path, &self.backup, &self.name) {
            eprintln!("ct-agent wrap: cannot remove the hosts entries: {e}");
        }
    }
}

async fn wrap_run(args: &[String]) -> Outcome {
    let args = Args::parse(args, &RUN_FLAGS, &RUN_VALUES)?;
    let name = args.name("wrap run")?.to_string();
    let dir = state::join_dir(&name).map_err(state_err)?;
    let mut join = JoinState::load(&dir).map_err(state_err)?;
    // Before anything is redeemed, bound or dialled: a rekey drain limit that is not accepted
    // ends the command here, with exit code 64.
    let drain = drain_settings(&DrainOptions::from(&args)?, &MemberConfig::load(&dir).map_err(state_err)?.rekey, process_env)?;
    let rekey = rekey_settings(process_env)?;
    if let Some(pid) = running_pid(&dir) {
        return Err(usage(format!("{name} is already running (pid {pid})")));
    }
    let plane = PlaneClient::new(&join.cp_url, &join.channel).map_err(usage)?;
    eprintln!("{LICENCE_NOTICE}");
    eprintln!("ct-agent wrap: key renewal: {}", rekey.describe());
    eprintln!("ct-agent wrap: rekey drain limit: {}", drain.describe());
    let (stop, stop_rx) = watch::channel(false);
    let signal_task = crate::task_guard::TaskGuard::spawn(async move {
        until_signal().await;
        eprintln!("ct-agent wrap: stopping");
        let _ = stop.send(true);
        std::future::pending::<()>().await;
    });
    // A redemption that is not finished: finish it, waiting for the provider if need be.
    let mut waiting = stop_rx.clone();
    while join.grant().is_none() {
        match redeem(&mut join, &plane).await {
            Ok(true) => break,
            Ok(false) => eprintln!("ct-agent wrap: waiting for the provider's confirmation"),
            Err((code, message)) if code == EXIT_UNAVAILABLE => eprintln!("ct-agent wrap: {message}"),
            Err(e) => return Err(e),
        }
        tokio::select! {
            _ = tokio::time::sleep(Duration::from_secs(5)) => {}
            _ = session::stopped(&mut waiting) => return Ok(()),
        }
    }
    let grant = join.grant().ok_or_else(|| (EXIT_STATE, "the grant is not readable".to_string()))?;
    let manifest = match plane.manifest().await {
        Ok(bytes) => join.accept_manifest(&bytes).map_err(|e| (EXIT_VERIFY, e))?,
        Err(e) => match join.stored_manifest() {
            Some(m) => {
                eprintln!("ct-agent wrap: {e}; using the pinned manifest for the local ports");
                m
            }
            None => return Err(plane_err(e)),
        },
    };
    let (tx, rx) = mpsc::channel(ingress::QUEUE);
    let mut guards = Vec::new();
    let mut bound = Vec::new();
    for (service, proto, addr) in entrances(&manifest, args.all("map")).map_err(usage)? {
        let opened = match proto {
            Proto::Tcp => ingress::tcp(addr, service.clone(), tx.clone()).await,
            Proto::Udp => ingress::udp(addr, service.clone(), tx.clone()).await,
        };
        let (addr, guard) = opened.map_err(|e| {
            (EXIT_UNAVAILABLE, format!("cannot offer {service} on {addr}: {e}\nchoose another port with --map {service}=PORT"))
        })?;
        eprintln!("ct-agent wrap: {service} ({}) on {addr}", proto.label());
        bound.push(serde_json::json!({ "service": service, "proto": proto.label(), "addr": addr.to_string() }));
        guards.push(guard);
    }
    let suffix = ingress::suffix(&name);
    if let Some(port) = args.one("socks")? {
        let port = port.parse::<u16>().map_err(|_| usage(format!("--socks {port:?}: not a port")))?;
        let services: HashSet<String> =
            manifest.body.services.iter().filter(|s| s.proto == ServiceProto::Tcp).map(|s| s.name.clone()).collect();
        let (addr, guard) = ingress::socks(SocketAddr::from(([127, 0, 0, 1], port)), suffix.clone(), services, tx.clone())
            .await
            .map_err(|e| (EXIT_UNAVAILABLE, e.to_string()))?;
        let pac = dir.join("wrap.pac");
        std::fs::write(&pac, ingress::pac(addr, &suffix)).map_err(state_err)?;
        eprintln!("ct-agent wrap: SOCKS5 on {addr} for <service>.{suffix}; PAC file {}", pac.display());
        bound.push(serde_json::json!({ "service": "*", "proto": "socks5", "addr": addr.to_string() }));
        guards.push(guard);
    }
    let aliased = aliases(&manifest, args.all("alias")).map_err(usage)?;
    if !aliased.is_empty() && !args.flag("hostname") {
        return Err(usage("--alias names a host in the hosts file and needs --hostname"));
    }
    let _hosts = if args.flag("hostname") {
        let mut hosts: Vec<String> = manifest.body.services.iter().map(|s| format!("{}.{suffix}", s.name)).collect();
        hosts.extend(aliased);
        let block = HostsBlock { path: ingress::hosts_path(), backup: dir.join("hosts.backup"), name: name.clone() };
        ingress::hosts_add(&block.path, &block.backup, &name, &hosts)
            .map_err(|e| (EXIT_STATE, format!("--hostname: {e} (the hosts file needs root; SOCKS with --socks needs none)")))?;
        eprintln!("ct-agent wrap: {} now name 127.0.0.1 in {}", hosts.join(", "), block.path.display());
        Some(block)
    } else {
        None
    };
    drop(tx);
    let stats = Arc::new(FwdStats::default());
    let counters = Arc::new(Counters::default());
    let link = Arc::new(Mutex::new(Link::default()));
    let limits = super::fwd::Limits::default();
    let channel = join.channel;
    let client = Client {
        join,
        plane,
        grant,
        queue: Arc::new(tokio::sync::Mutex::new(rx)),
        limits,
        stats: stats.clone(),
        counters: counters.clone(),
        tuning: rekey.tuning(&drain),
        link: link.clone(),
    };
    let status_dir = dir.clone();
    let status = crate::task_guard::TaskGuard::spawn(async move {
        let mut tick = tokio::time::interval(Duration::from_secs(2));
        loop {
            tick.tick().await;
            let mut value = stats_json(&stats, &counters);
            if let Some(map) = value.as_object_mut() {
                let link = link.lock().unwrap_or_else(std::sync::PoisonError::into_inner).clone();
                map.insert("pid".into(), std::process::id().into());
                map.insert("channel".into(), hex_encode(&channel.0).into());
                map.insert("link".into(), serde_json::to_value(link).unwrap_or_default());
                map.insert("entrances".into(), bound.clone().into());
                map.insert("rekey".into(), rekey.json(&counters));
                map.insert("rekey_drain".into(), drain_json(&drain, &stats, &counters));
                map.insert("updated".into(), now_unix().into());
            }
            write_status(&status_dir, &value);
        }
    });
    let (code, message) = client.run(stop_rx).await;
    drop(status);
    drop(guards);
    drop(signal_task);
    let _ = std::fs::remove_file(dir.join("status.json"));
    if code == 0 {
        Ok(())
    } else {
        Err((code, message))
    }
}

fn wrap_status(args: &[String]) -> Outcome {
    let args = Args::parse(args, &["json"], &[])?;
    let names = match args.positional.first() {
        Some(n) => vec![n.clone()],
        None => state::list("join"),
    };
    if names.is_empty() {
        println!("no joined channel; see `ct-agent wrap join`");
        return Ok(());
    }
    let mut all = Vec::new();
    for name in names {
        let dir = state::join_dir(&name).map_err(state_err)?;
        let join = JoinState::load(&dir).map_err(state_err)?;
        let status = read_status(&dir).filter(|s| s.get("pid").and_then(serde_json::Value::as_u64).is_some_and(|p| pid_alive(p as u32)));
        if args.flag("json") {
            all.push(serde_json::json!({ "name": name, "channel": hex_encode(&join.channel.0), "joined": join.grant().is_some(), "running": status }));
            continue;
        }
        println!("{name}: channel {}", short_fingerprint(&join.channel));
        if join.grant().is_none() {
            println!("  redemption not finished (waiting for the provider or the byte store)");
        }
        match status {
            None => println!("  not running"),
            Some(s) => {
                let link = s.get("link").cloned().unwrap_or_default();
                println!(
                    "  running (pid {}), {} {}",
                    s.get("pid").and_then(serde_json::Value::as_u64).unwrap_or(0),
                    link.get("state").and_then(serde_json::Value::as_str).unwrap_or("?"),
                    link.get("detail").and_then(serde_json::Value::as_str).unwrap_or("")
                );
                let text = |key: &str| link.get(key).and_then(serde_json::Value::as_str).unwrap_or("").to_string();
                if !text("hop_key_exchange").is_empty() {
                    println!(
                        "  hop: {} (required), path {}; end to end: {}; sessions finishing old streams: {}",
                        text("hop_key_exchange"),
                        text("path"),
                        ct_common::ctwrap::e2e::SUITE_NAME,
                        link.get("draining").and_then(serde_json::Value::as_u64).unwrap_or(0)
                    );
                }
                for e in s.get("entrances").and_then(serde_json::Value::as_array).into_iter().flatten() {
                    println!(
                        "  {} ({}) on {}",
                        e.get("service").and_then(serde_json::Value::as_str).unwrap_or("?"),
                        e.get("proto").and_then(serde_json::Value::as_str).unwrap_or("?"),
                        e.get("addr").and_then(serde_json::Value::as_str).unwrap_or("?")
                    );
                }
                let n = |k: &str| s.get(k).and_then(serde_json::Value::as_u64).unwrap_or(0);
                println!(
                    "  sessions established {}, refused {}, key renewals {}; streams {}, bytes in {} out {}",
                    n("established"), n("refused"), n("rekeys"), n("streams_total"), n("bytes_in"), n("bytes_out")
                );
                if let Some(line) = rekey_line(&s) {
                    println!("  {line}");
                }
                if let Some(line) = drain_line(&s) {
                    println!("  {line}");
                }
            }
        }
    }
    if args.flag("json") {
        println!("{}", serde_json::Value::from(all));
    }
    Ok(())
}

async fn wrap_doctor(args: &[String]) -> Outcome {
    let args = Args::parse(args, &[], &[])?;
    let name = args.name("wrap doctor")?;
    let dir = state::join_dir(name).map_err(state_err)?;
    let mut failed = 0u32;
    let mut line = |ok: bool, what: &str, detail: String| {
        println!("{} {what}{}{detail}", if ok { "ok  " } else { "FAIL" }, if detail.is_empty() { "" } else { ": " });
        if !ok {
            failed += 1;
        }
    };
    let mut join = match JoinState::load(&dir) {
        Ok(j) => {
            line(true, "state directory", dir.display().to_string());
            j
        }
        Err(e) => {
            line(false, "state directory", e.to_string());
            return Err((EXIT_STATE, String::new()));
        }
    };
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let loose: Vec<&str> = ["holder.key", "noise.key", "mlkem.seed", "grant.bin"]
            .into_iter()
            .filter(|f| std::fs::metadata(dir.join(f)).is_ok_and(|m| m.permissions().mode() & 0o077 != 0))
            .collect();
        line(loose.is_empty(), "key files are private", loose.join(", "));
    }
    let grant = join.grant();
    line(grant.is_some(), "grant stored", if grant.is_some() { String::new() } else { "run `ct-agent wrap run` to finish the redemption".into() });
    let plane = match PlaneClient::new(&join.cp_url, &join.channel) {
        Ok(p) => p,
        Err(e) => {
            line(false, "byte store URL", e);
            return Err((1, String::new()));
        }
    };
    let manifest = match plane.manifest().await {
        Ok(bytes) => match join.accept_manifest(&bytes) {
            Ok(m) => {
                line(true, "manifest verifies against the pinned channel id", format!("serial {}", m.body.serial));
                Some(m)
            }
            Err(e) => {
                line(false, "manifest", e);
                None
            }
        },
        Err(e) => {
            line(false, "byte store reachable", format!("{} ({e})", join.cp_url));
            None
        }
    };
    let (Some(manifest), Some(grant)) = (manifest, grant) else {
        return Err((1, String::new()));
    };
    let descriptor = manifest.descriptor.clone();
    let own = verify_grant_for_wrap_channel(
        &descriptor,
        &grant,
        &join.holder.verifying_key().to_bytes(),
        &join.noise_public,
        join.mlkem.public(),
        now_unix(),
    );
    match &own {
        Ok(g) => line(true, "grant valid", format!("{} days left", g.grant.base.expires_at.saturating_sub(now_unix()) / 86_400)),
        Err(e) => line(false, "grant valid", e.to_string()),
    }
    match plane.revocations().await.map_err(|e| e.to_string()).and_then(|b| RevocationList::verify(&descriptor, &b, now_unix(), plane::REVOCATION_MAX_AGE.as_secs()).map_err(|e| e.to_string())) {
        Ok(list) => {
            let revoked = own.as_ref().is_ok_and(|g| list.contains(&g.digest()));
            line(!revoked, "grant not revoked", format!("list signed {} s ago, {} entries", now_unix().saturating_sub(list.issued_at), list.digests.len()));
        }
        Err(e) => line(false, "revocation list", e),
    }
    // A whole session, without entrances: reaches the provider at a pinned certificate and
    // completes the handshake.
    let (_tx, rx) = mpsc::channel(1);
    let (stop, stop_rx) = watch::channel(false);
    let link = Arc::new(Mutex::new(Link::default()));
    let counters = Arc::new(Counters::default());
    let client = Client {
        join,
        plane,
        grant,
        queue: Arc::new(tokio::sync::Mutex::new(rx)),
        limits: super::fwd::Limits::default(),
        stats: Arc::new(FwdStats::default()),
        counters: counters.clone(),
        tuning: Tuning::default(),
        link: link.clone(),
    };
    let run = tokio::spawn(client.run(stop_rx));
    let deadline = tokio::time::Instant::now() + Duration::from_secs(20);
    let mut handshake = false;
    while tokio::time::Instant::now() < deadline && !run.is_finished() {
        if counters.established.load(Ordering::Relaxed) > 0 {
            handshake = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    let detail = link.lock().unwrap_or_else(std::sync::PoisonError::into_inner).detail.clone();
    let _ = stop.send(true);
    let _ = tokio::time::timeout(Duration::from_secs(5), run).await;
    line(handshake, "handshake ct-e2e/1 with the provider", detail);
    if failed == 0 {
        Ok(())
    } else {
        Err((1, String::new()))
    }
}

fn wrap_remove(args: &[String]) -> Outcome {
    let args = Args::parse(args, &["yes"], &[])?;
    let name = args.name("wrap remove")?;
    let dir = state::join_dir(name).map_err(state_err)?;
    if !dir.join("join.json").exists() {
        return Err(usage(format!("no joined channel named {name}")));
    }
    if !args.flag("yes") {
        return Err(usage("remove deletes this member's keys and grant; joining again needs a new invitation. Say --yes."));
    }
    if let Some(pid) = running_pid(&dir) {
        return Err(usage(format!("{name} is running (pid {pid}); stop it first")));
    }
    // What a killed `run` may have left behind.
    let hosts = ingress::hosts_path();
    if hosts.exists() {
        if let Err(e) = ingress::hosts_remove(&hosts, &dir.join("hosts.backup"), name) {
            return Err((EXIT_STATE, format!("the hosts file still has this channel's entries: {e}")));
        }
    }
    let _ = remove_unit(name, &dir);
    std::fs::remove_dir_all(&dir).map_err(state_err)?;
    println!("{name} removed");
    leave_no_residue(&dir);
    Ok(())
}

// ---- the systemd user service ---------------------------------------------------------

fn unit_name(name: &str) -> String {
    format!("ct-wrap-{name}.service")
}

fn unit_dir() -> Result<PathBuf, (i32, String)> {
    if !cfg!(target_os = "linux") {
        return Err(usage("install writes a systemd user unit and is available on Linux only; run `ct-agent wrap run` under your own supervisor"));
    }
    let base = match std::env::var_os("XDG_CONFIG_HOME").filter(|v| !v.is_empty()) {
        Some(x) => PathBuf::from(x),
        None => PathBuf::from(std::env::var_os("HOME").ok_or_else(|| usage("HOME is not set"))?).join(".config"),
    };
    Ok(base.join("systemd").join("user"))
}

fn quote(arg: &str) -> String {
    if !arg.is_empty() && arg.chars().all(|c| c.is_ascii_alphanumeric() || "-_=./:@".contains(c)) {
        arg.to_string()
    } else {
        format!("\"{}\"", arg.replace('\\', "\\\\").replace('"', "\\\"").replace('%', "%%").replace('$', "$$"))
    }
}

/// The unit that runs `wrap run <name> <options>`.
pub fn unit_text(exe: &str, name: &str, options: &[String], state_dir: Option<&str>) -> String {
    let mut command = vec![quote(exe), "wrap".into(), "run".into(), quote(name)];
    command.extend(options.iter().map(|o| quote(o)));
    let environment = state_dir.map(|d| format!("Environment=CT_AGENT_STATE_DIR={}\n", quote(d))).unwrap_or_default();
    format!(
        "[Unit]\nDescription=ct-wrap {name}\nAfter=network-online.target\nWants=network-online.target\n\n\
         [Service]\nType=simple\n{environment}ExecStart={}\nRestart=on-failure\nRestartSec=5\n\
         # 64 usage, 65 verification, 77 refused by the channel: a restart would change nothing.\n\
         RestartPreventExitStatus=64 65 77\nNoNewPrivileges=yes\n\n[Install]\nWantedBy=default.target\n",
        command.join(" ")
    )
}

fn systemctl(args: &[&str]) -> Result<(), String> {
    let out = std::process::Command::new("systemctl").arg("--user").args(args).output().map_err(|e| format!("systemctl: {e}"))?;
    if out.status.success() {
        Ok(())
    } else {
        Err(format!("systemctl --user {}: {}", args.join(" "), String::from_utf8_lossy(&out.stderr).trim()))
    }
}

/// In the directory of a joined channel: the directories `install` had to create for the
/// unit, one per line, outermost first. `uninstall` removes exactly these again, if empty.
const UNIT_DIRS_CREATED: &str = "unit-dirs-created";

/// The ancestors of `dir` (and `dir`) that do not exist, outermost first.
fn missing_dirs(dir: &Path) -> Vec<PathBuf> {
    let mut missing: Vec<PathBuf> = dir.ancestors().take_while(|a| !a.as_os_str().is_empty() && !a.exists()).map(Path::to_path_buf).collect();
    missing.reverse();
    missing
}

fn remove_unit(name: &str, join_dir: &Path) -> Outcome {
    let path = unit_dir()?.join(unit_name(name));
    if path.exists() {
        let _ = systemctl(&["disable", "--now", &unit_name(name)]);
        std::fs::remove_file(&path).map_err(state_err)?;
        let _ = systemctl(&["daemon-reload"]);
    }
    let record = join_dir.join(UNIT_DIRS_CREATED);
    if let Ok(created) = std::fs::read_to_string(&record) {
        // Innermost first; a directory somebody else uses by now is not empty and stays.
        for dir in created.lines().rev().filter(|l| !l.is_empty()) {
            let _ = std::fs::remove_dir(dir);
        }
        let _ = std::fs::remove_file(&record);
    }
    Ok(())
}

fn wrap_install(args: &[String]) -> Outcome {
    let parsed = Args::parse(args, &RUN_FLAGS, &RUN_VALUES)?;
    let name = parsed.name("wrap install")?.to_string();
    let dir = state::join_dir(&name).map_err(state_err)?;
    JoinState::load(&dir).map_err(state_err)?;
    if parsed.flag("hostname") {
        return Err(usage("--hostname needs root and a user service has none; use --socks or the plain ports"));
    }
    // A unit that could not start is not written: the options that go into it are checked
    // now, together with the member's wrap.toml. (The unit's own environment is checked when
    // it starts.)
    drain_settings(&DrainOptions::from(&parsed)?, &MemberConfig::load(&dir).map_err(state_err)?.rekey, |_| None)?;
    let options: Vec<String> = args.iter().filter(|a| **a != name && a.as_str() != "--no-start").cloned().collect();
    let exe = std::env::current_exe().map_err(state_err)?;
    let units = unit_dir()?;
    let created = missing_dirs(&units);
    if !created.is_empty() && !dir.join(UNIT_DIRS_CREATED).exists() {
        let lines: Vec<String> = created.iter().map(|d| d.to_string_lossy().into_owned()).collect();
        write_durable(&dir.join(UNIT_DIRS_CREATED), lines.join("\n").as_bytes()).map_err(state_err)?;
    }
    std::fs::create_dir_all(&units).map_err(state_err)?;
    let path = units.join(unit_name(&name));
    let state_dir = std::env::var("CT_AGENT_STATE_DIR").ok().filter(|v| !v.is_empty());
    write_durable(&path, unit_text(&exe.to_string_lossy(), &name, &options, state_dir.as_deref()).as_bytes()).map_err(state_err)?;
    println!("wrote {}", path.display());
    if parsed.flag("no-start") {
        println!("start it with: systemctl --user daemon-reload && systemctl --user enable --now {}", unit_name(&name));
        return Ok(());
    }
    let started = systemctl(&["daemon-reload"]).and_then(|()| systemctl(&["enable", "--now", &unit_name(&name)]));
    if let Err(e) = started {
        // Leave nothing half installed.
        let _ = std::fs::remove_file(&path);
        let _ = systemctl(&["daemon-reload"]);
        return Err((EXIT_UNAVAILABLE, format!("{e}\nthe unit was removed again; `ct-agent wrap install {name} --no-start` only writes it")));
    }
    println!("{} is enabled and started; logs: journalctl --user -u {}", unit_name(&name), unit_name(&name));
    Ok(())
}

fn wrap_uninstall(args: &[String]) -> Outcome {
    let args = Args::parse(args, &[], &[])?;
    let name = args.name("wrap uninstall")?;
    let dir = state::join_dir(name).map_err(state_err)?;
    remove_unit(name, &dir)?;
    println!("{} removed", unit_name(name));
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn strings(v: &[&str]) -> Vec<String> {
        v.iter().map(|s| s.to_string()).collect()
    }

    /// G8: the name a legacy client already uses can be pointed at the entrance. Before,
    /// `--hostname` wrote `<service>.<channel>.wrap.internal` only, a name no certificate
    /// of an unchanged server is issued for.
    #[test]
    fn the_key_bound_can_be_lowered_and_in_band_renewal_switched_off_and_nothing_else() {
        let d = rekey_settings(env_of(&[])).unwrap();
        assert_eq!(d, RekeySettings { policy: RekeyPolicy::DEFAULT, inband: true });
        assert_eq!(d.policy.max_bytes, 1 << 30);
        assert_eq!(d.policy.max_age, Duration::from_secs(3600));
        let d = rekey_settings(env_of(&[("CT_REKEY_MAX_SECS", "10"), ("CT_REKEY_MAX_BYTES", "1048576"), ("CT_REKEY_INBAND", "off")])).unwrap();
        assert_eq!(d, RekeySettings { policy: RekeyPolicy { max_bytes: 1 << 20, max_age: Duration::from_secs(10) }, inband: false });
        assert!(rekey_settings(env_of(&[("CT_REKEY_INBAND", "on")])).unwrap().inband);
        for (key, value) in [
            ("CT_REKEY_MAX_SECS", "9"),
            ("CT_REKEY_MAX_SECS", "3601"),
            ("CT_REKEY_MAX_SECS", "0"),
            ("CT_REKEY_MAX_SECS", ""),
            ("CT_REKEY_MAX_SECS", "1h"),
            ("CT_REKEY_MAX_BYTES", "1048575"),
            ("CT_REKEY_MAX_BYTES", "1073741825"),
            ("CT_REKEY_MAX_BYTES", "-1"),
            ("CT_REKEY_INBAND", "0"),
            ("CT_REKEY_INBAND", ""),
            ("CT_REKEY_INBAND", "no"),
        ] {
            let (code, message) = rekey_settings(|k: &str| (k == key).then(|| value.to_string())).unwrap_err();
            assert_eq!(code, EXIT_USAGE, "{key}={value}");
            assert!(message.contains(key), "{message}");
        }
        let tuning = d.tuning(&drain_settings(&DrainOptions::default(), &RekeyConfig::default(), env_of(&[])).unwrap());
        assert!(!tuning.inband);
        assert_eq!(tuning.rekey.max_age, Duration::from_secs(10));
        let counters = Counters::default();
        counters.renewed_inband.store(3, Ordering::SeqCst);
        let line = rekey_line(&serde_json::json!({ "rekey": RekeySettings { policy: RekeyPolicy::DEFAULT, inband: true }.json(&counters) })).unwrap();
        assert_eq!(line, "key bound 3600 s or 1073741824 bytes; keys renewed in-band 3 (in-band renewal on)");
        assert_eq!(rekey_line(&serde_json::json!({})), None, "the status file of an older agent has no such entry");
    }

    #[test]
    fn an_alias_is_a_host_name_for_a_service_of_the_channel_and_nothing_else() {
        let tmp = tempfile::tempdir().unwrap();
        let config = ExposeConfig::from_toml("listen = \"127.0.0.1:0\"\nadvertise = [\"127.0.0.1:1\"]\n[[service]]\nname = \"web\"\ntarget = \"127.0.0.1:8443\"\n").unwrap();
        let state = ExposeState::create(tmp.path(), config).unwrap();
        let manifest = WrapManifest::decode(&state.manifest_bytes().unwrap()).unwrap();
        assert_eq!(manifest.body.services.len(), 1);
        let ok = aliases(&manifest, &strings(&["Legacy-Web.Example.TEST.=web", "intranet=web", "legacy-web.example.test=web"])).unwrap();
        assert_eq!(ok, strings(&["legacy-web.example.test", "intranet"]), "lower case, no trailing dot, once");
        for bad in [
            "web", "=web", "legacy.example.test=db", "localhost=web", "x.localhost=web", "127.0.0.1=web", "::1=web",
            "a b=web", "a\tb=web", "evil\n10.0.0.1 bank.example=web", "-a.test=web", "a-.test=web", "a..test=web", "a_b.test=web", "#x=web",
        ] {
            assert!(aliases(&manifest, &strings(&[bad])).is_err(), "{bad:?} must be refused");
        }
        assert!(aliases(&manifest, &[format!("{}.test=web", "a".repeat(64))]).is_err());
        // What reaches the hosts file is a block of plain `127.0.0.1 name` lines.
        let text = ingress::with_block("127.0.0.1 localhost\n", "lab", &ok);
        assert_eq!(text, "127.0.0.1 localhost\n# ct-wrap begin lab\n127.0.0.1 legacy-web.example.test\n127.0.0.1 intranet\n# ct-wrap end lab\n");
    }

    #[test]
    fn options_are_parsed_strictly() {
        let a = Args::parse(&strings(&["lab", "--map", "db=1", "--map", "web=2", "--hostname"]), &RUN_FLAGS, &RUN_VALUES).unwrap();
        assert_eq!(a.name("x").unwrap(), "lab");
        assert_eq!(a.all("map"), strings(&["db=1", "web=2"]));
        assert!(a.flag("hostname") && !a.flag("no-start"));
        assert!(a.one("map").is_err(), "twice where once is expected");
        assert!(Args::parse(&strings(&["--surprise"]), &RUN_FLAGS, &RUN_VALUES).is_err());
        assert!(Args::parse(&strings(&["--socks"]), &RUN_FLAGS, &RUN_VALUES).is_err(), "a value is missing");
        assert_eq!(parse_span("24h").unwrap(), 86_400);
        assert_eq!(parse_span("90d").unwrap(), 7_776_000);
        assert!(parse_span("0h").is_err() && parse_span("h").is_err() && parse_span("12").is_err() && parse_span("").is_err());
        // F24: a multi-byte last character is a usage error, not a panic at a non-boundary split.
        for bad in ["5д", "д", "12日", "5h日", "🙂"] {
            assert!(parse_span(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn a_service_option_names_protocol_target_and_local_port() {
        let s = parse_service("db=127.0.0.1:5432").unwrap();
        assert_eq!((s.name.as_str(), s.proto.as_str(), s.target.as_str(), s.port), ("db", "tcp", "127.0.0.1:5432", None));
        let s = parse_service("dns=udp:127.0.0.1:5353@53").unwrap();
        assert_eq!((s.proto.as_str(), s.target.as_str(), s.port), ("udp", "127.0.0.1:5353", Some(53)));
        let s = parse_service("v6=[::1]:80@8080").unwrap();
        assert_eq!((s.target.as_str(), s.port), ("[::1]:80", Some(8080)));
        assert!(parse_service("nothing").is_err());
        assert!(parse_service("db=127.0.0.1:5432@x").is_err());
    }

    fn drain_args(v: &[&str]) -> DrainOptions {
        let mut all = strings(&["lab"]);
        all.extend(strings(v));
        DrainOptions::from(&Args::parse(&all, &RUN_FLAGS, &RUN_VALUES).unwrap()).unwrap()
    }

    fn env_of(pairs: &'static [(&'static str, &'static str)]) -> impl Fn(&str) -> Option<String> {
        move |key| pairs.iter().find(|(k, _)| *k == key).map(|(_, v)| v.to_string())
    }

    /// Decision 28: the rekey drain limit of a command. Command line over environment over
    /// the `[rekey]` table over the default, each value on its own, and `status` says where
    /// each came from.
    #[test]
    fn the_drain_limit_comes_from_the_command_line_then_the_environment_then_the_file_then_the_default() {
        let file = RekeyConfig { drain_max_secs: Some(120), drain_max_bytes: Some(4 << 20) };
        let none = RekeyConfig::default();
        let env: &[(&str, &str)] = &[("CT_REKEY_DRAIN_MAX_SECS", "60"), ("CT_REKEY_DRAIN_MAX_BYTES", "2097152")];
        let cli = drain_args(&["--rekey-drain-max-secs", "45", "--rekey-drain-max-bytes", "1048576"]);
        let shown = |s: &DrainSettings| {
            let j = drain_json(s, &FwdStats::default(), &Counters::default());
            let t = |k: &str| j[k].as_str().unwrap().to_string();
            (j["max_secs"].as_u64().unwrap(), t("max_secs_source"), j["max_bytes"].as_u64().unwrap(), t("max_bytes_source"))
        };
        let src = |a: &str, b: &str| (a.to_string(), b.to_string());
        let d = drain_settings(&DrainOptions::default(), &none, env_of(&[])).unwrap();
        assert_eq!(shown(&d), (7200, "default".into(), 2_147_483_648, "default".into()));
        assert_eq!(d, DrainSettings::DEFAULT);
        let d = drain_settings(&DrainOptions::default(), &file, env_of(&[])).unwrap();
        assert_eq!(shown(&d), (120, "file".into(), 4 << 20, "file".into()));
        let d = drain_settings(&DrainOptions::default(), &file, env_of(env)).unwrap();
        assert_eq!(shown(&d), (60, "env".into(), 2 << 20, "env".into()));
        let d = drain_settings(&cli, &file, env_of(env)).unwrap();
        assert_eq!(shown(&d), (45, "cli".into(), 1 << 20, "cli".into()));
        // Each value on its own.
        let d = drain_settings(&drain_args(&["--rekey-drain-max-bytes", "1048576"]), &file, env_of(&[("CT_REKEY_DRAIN_MAX_SECS", "60")])).unwrap();
        assert_eq!((shown(&d).0, shown(&d).2, src(&shown(&d).1, &shown(&d).3)), (60, 1 << 20, src("env", "cli")));
        let d = drain_settings(&drain_args(&["--rekey-drain-max-secs", "7200"]), &RekeyConfig { drain_max_secs: None, drain_max_bytes: Some(2 << 30) }, env_of(&[])).unwrap();
        assert_eq!(shown(&d), (7200, "cli".into(), 2 << 30, "file".into()));
        // The session runs under exactly these values.
        assert_eq!((d.policy.max_age(), d.policy.max_bytes()), (Duration::from_secs(7200), 2 << 30));
    }

    #[test]
    fn a_drain_limit_that_is_not_accepted_is_a_configuration_error_with_exit_code_64() {
        let none = RekeyConfig::default();
        /// Options, file, environment, and what the message must contain.
        type Case = (DrainOptions, RekeyConfig, &'static [(&'static str, &'static str)], &'static str);
        let cases: Vec<Case> = vec![
            (drain_args(&["--rekey-drain-max-secs", "0"]), none, &[], "--rekey-drain-max-secs = \"0\": a rekey drain is never unbounded"),
            (drain_args(&["--rekey-drain-max-bytes", "unlimited"]), none, &[], "--rekey-drain-max-bytes = \"unlimited\": a rekey drain is never unbounded"),
            (drain_args(&["--rekey-drain-max-secs", "29"]), none, &[], "below the minimum of 30 seconds"),
            (drain_args(&["--rekey-drain-max-secs", "7201"]), none, &[], "above the maximum of 7200 seconds"),
            (drain_args(&["--rekey-drain-max-bytes", "1048575"]), none, &[], "below the minimum of 1048576 bytes"),
            (drain_args(&["--rekey-drain-max-bytes", "2147483649"]), none, &[], "above the maximum of 2147483648 bytes"),
            (drain_args(&["--rekey-drain-max-secs", "10m"]), none, &[], "not a whole number of seconds"),
            (DrainOptions::default(), none, &[("CT_REKEY_DRAIN_MAX_SECS", "0")], "CT_REKEY_DRAIN_MAX_SECS = \"0\": a rekey drain is never unbounded"),
            (DrainOptions::default(), none, &[("CT_REKEY_DRAIN_MAX_BYTES", "-1")], "CT_REKEY_DRAIN_MAX_BYTES = \"-1\": a rekey drain is never unbounded"),
            (DrainOptions::default(), none, &[("CT_REKEY_DRAIN_MAX_BYTES", "")], "CT_REKEY_DRAIN_MAX_BYTES = \"\": a rekey drain is never unbounded"),
            (DrainOptions::default(), none, &[("CT_REKEY_DRAIN_MAX_SECS", "1h")], "not a whole number of seconds"),
            (DrainOptions::default(), RekeyConfig { drain_max_secs: Some(0), drain_max_bytes: None }, &[], "wrap.toml [rekey] drain_max_secs = \"0\": a rekey drain is never unbounded"),
            (DrainOptions::default(), RekeyConfig { drain_max_secs: None, drain_max_bytes: Some(-1) }, &[], "wrap.toml [rekey] drain_max_bytes = \"-1\": a rekey drain is never unbounded"),
            // A higher layer does not hide a broken lower one.
            (drain_args(&["--rekey-drain-max-secs", "60"]), none, &[("CT_REKEY_DRAIN_MAX_SECS", "0")], "CT_REKEY_DRAIN_MAX_SECS"),
            (drain_args(&["--rekey-drain-max-secs", "60"]), RekeyConfig { drain_max_secs: Some(5), drain_max_bytes: None }, &[], "wrap.toml [rekey] drain_max_secs"),
        ];
        for (options, file, env, says) in cases {
            let (code, message) = drain_settings(&options, &file, env_of(env)).unwrap_err();
            assert_eq!(code, EXIT_USAGE, "{message}");
            assert_eq!(code, 64);
            assert!(message.contains(says), "{message}");
            assert!(message.contains("allowed are") && message.contains("default"), "the message says what is allowed: {message}");
        }
        // An option given twice is refused like any other.
        let twice = Args::parse(&strings(&["lab", "--rekey-drain-max-secs", "60", "--rekey-drain-max-secs", "90"]), &RUN_FLAGS, &RUN_VALUES).unwrap();
        assert_eq!(DrainOptions::from(&twice).unwrap_err().0, EXIT_USAGE);
        // `expose run` and the one-command forms take the two options; `init` does not (the
        // file layer of an expose is its wrap.toml).
        assert!(Args::parse(&strings(&["lab", "--rekey-drain-max-secs", "60"]), &["observe"], &DRAIN_VALUES).is_ok());
        assert!(Args::parse(&strings(&["lab", "--rekey-drain-max-secs", "60"]), &CONFIG_FLAGS, &CONFIG_VALUES).is_err());
    }

    #[test]
    fn status_shows_the_drain_limit_its_sources_and_what_it_ended() {
        let (stats, counters) = (FwdStats::default(), Counters::default());
        counters.drain_forced.store(2, Ordering::SeqCst);
        stats.streams_cut.store(5, Ordering::SeqCst);
        let d = drain_settings(&drain_args(&["--rekey-drain-max-secs", "90"]), &RekeyConfig::default(), env_of(&[])).unwrap();
        let j = drain_json(&d, &stats, &counters);
        assert_eq!(
            j,
            serde_json::json!({
                "max_secs": 90, "max_secs_source": "cli", "max_bytes": 2_147_483_648u64, "max_bytes_source": "default",
                "warn_percent": 80, "forced_ends": 2, "streams_reset": 5,
            })
        );
        let line = drain_line(&serde_json::json!({ "rekey_drain": j })).unwrap();
        assert_eq!(line, "rekey drain limit 90 s (cli) or 2147483648 bytes (default); sessions ended at the limit 2, streams reset 5");
        assert_eq!(drain_line(&serde_json::json!({})), None, "the status file of an older agent has no such entry");
        for text in [EXPOSE_USAGE, WRAP_USAGE] {
            for word in ["--rekey-drain-max-secs", "--rekey-drain-max-bytes", "CT_REKEY_DRAIN_MAX_SECS", "CT_REKEY_DRAIN_MAX_BYTES", "wrap.toml", "exit code 64"] {
                assert!(text.contains(word), "the help names {word}");
            }
        }
        assert!(EXPOSE_USAGE.contains("expose status [<name>] [--json]"));
    }

    fn init_args(extra: &[&str]) -> Args {
        let mut v = strings(&["lab", "--listen", "127.0.0.1:7443", "--advertise", "127.0.0.1:7443"]);
        v.extend(strings(extra));
        Args::parse(&v, &CONFIG_FLAGS, &CONFIG_VALUES).unwrap()
    }

    #[test]
    fn a_loopback_trusting_service_is_refused_until_the_provider_accepts_it() {
        let err = config_from(&init_args(&["--service", "cache=127.0.0.1:6379"])).unwrap_err();
        assert_eq!(err.0, EXIT_USAGE);
        assert!(err.1.contains("cache") && err.1.contains("--accept-loopback-trust"), "{}", err.1);
        let ok = config_from(&init_args(&["--service", "cache=127.0.0.1:6379", "--accept-loopback-trust"])).unwrap();
        assert!(ok.accept_loopback_trust);
        // A web server on 8080 trusts nobody by its port.
        config_from(&init_args(&["--service", "web=127.0.0.1:8080"])).unwrap();
        // Another host needs --allow-remote; the metadata address is refused with it too.
        assert!(config_from(&init_args(&["--service", "web=10.0.0.9:8080"])).is_err());
        config_from(&init_args(&["--service", "web=10.0.0.9:8080", "--allow-remote"])).unwrap();
        assert!(config_from(&init_args(&["--service", "meta=169.254.169.254:80", "--allow-remote"])).is_err());
        assert!(config_from(&init_args(&[])).is_err(), "no service");
    }

    #[test]
    fn the_unit_runs_wrap_run_and_does_not_restart_after_a_refusal() {
        let unit = unit_text("/usr/local/bin/ct-agent", "lab", &strings(&["--map", "db=15432", "--socks", "1080"]), Some("/var/lib/ct wrap"));
        assert!(unit.contains("ExecStart=/usr/local/bin/ct-agent wrap run lab --map db=15432 --socks 1080\n"));
        assert!(unit.contains("Environment=CT_AGENT_STATE_DIR=\"/var/lib/ct wrap\"\n"));
        assert!(unit.contains("RestartPreventExitStatus=64 65 77"));
        assert!(unit.contains("WantedBy=default.target"));
        assert_eq!(quote("a b$c%d\"e"), "\"a b$$c%%d\\\"e\"");
    }

    #[test]
    fn the_help_texts_carry_the_licence_notice_and_the_exit_codes() {
        assert!(LICENCE_NOTICE.contains("PolyForm Noncommercial") && LICENCE_NOTICE.contains("LICENSE-COMMERCIAL.md"));
        for text in [EXPOSE_USAGE, WRAP_USAGE] {
            assert!(text.contains("77 refused by the channel"));
        }
        assert!(EXPOSE_USAGE.contains("--accept-loopback-trust") && EXPOSE_USAGE.contains("--observe"));
    }
}
