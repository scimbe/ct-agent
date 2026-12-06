//! The commands `ct-agent expose` and `ct-agent wrap`.

use std::collections::{HashMap, HashSet};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use ct_common::channel::{Direction, Rights};
use ct_common::ctwrap::channel_id::{short_fingerprint, ServiceProto, WrapManifest};
use ct_common::ctwrap::grant::verify_grant_for_wrap_channel;
use ct_common::ctwrap::invite::{create_invitation, InviteCode, RedeemRequest, RedemptionJournal, SignedWrapInvitation};
use rand::rngs::OsRng;
use tokio::sync::{mpsc, watch};

use super::fwd::FwdStats;
use super::fwd_wire::Proto;
use super::plane::{self, Counters, PlaneClient, PlaneError, Redeemed, RevocationList, Shared};
use super::policy::{loopback_trust_hint, probe_loopback_trust};
use super::session::{self, Client, Link, Tuning};
use super::state::{self, ExposeConfig, ExposeState, JoinState, Journal, LimitsConfig, ServiceConfig};
use super::{ingress, EXIT_REFUSED, EXIT_STATE, EXIT_UNAVAILABLE, EXIT_USAGE, EXIT_VERIFY};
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
    ct-agent expose init <name> --config wrap.toml
    ct-agent expose init <name> --listen IP:PORT --advertise HOST:PORT --service NAME=[udp:]HOST:PORT[@PORT]...
                                [--plane-listen IP:PORT] [--plane-url URL] [--confirm]
                                [--allow-remote] [--accept-loopback-trust]
    ct-agent expose reconfigure <name> (--config wrap.toml | the options of init)
    ct-agent expose run <name> [--observe]
    ct-agent expose show <name>
    ct-agent expose invite <name> [--label TEXT] [--valid 24h] [--grant-valid 90d]
    ct-agent expose members <name> [--json]
    ct-agent expose confirm <name> <id>
    ct-agent expose revoke <name> <id|label>
    ct-agent expose rotate <name> --yes
    ct-agent expose remove <name> --yes

    init         Create the keys of a channel and sign its manifest. The channel id commits
                 to every key and to --confirm; it never changes until `rotate`.
    run          Serve: the session listener (UDP) and the byte store (TCP) members fetch
                 the manifest, redeem invitations and read the revocation list from.
                 --observe records which services members ask for and opens none.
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
    ct-agent wrap join <invite-code> [--name NAME] [--fingerprint XXXXX-XXXXX-XXXXX-XXXXX]
    ct-agent wrap run <name> [--map SERVICE=PORT]... [--socks PORT] [--hostname [--alias HOST=SERVICE]...]
    ct-agent wrap install <name> [the options of run] [--no-start]
    ct-agent wrap uninstall <name>
    ct-agent wrap status [<name>] [--json]
    ct-agent wrap doctor <name>
    ct-agent wrap remove <name> --yes

    join         Redeem an invite code: fetch and pin the channel's manifest, create this
                 member's keys, and get the grant. --fingerprint is compared with the
                 channel id in the code before anything is fetched.
    run          Offer every service of the channel on 127.0.0.1 at the port the provider
                 suggests; --map changes a port (0 switches a service off).
                 --socks adds a SOCKS5 port that takes `<service>.<name>.wrap.internal`
                 (a PAC file is written next to the state). --hostname adds these names to
                 the hosts file for the time `run` is up.
                 --alias HOST=SERVICE adds the name a legacy client already uses (the
                 one its server's certificate is issued for) to the same block.
    install      Run `wrap run` as a systemd user service.
    doctor       Check state, grant, manifest pin, revocation list and a full handshake.

EXIT CODES:
    0 ok, 64 usage or configuration, 65 verification failed, 69 unreachable, 74 state
    directory, 77 refused by the channel (grant revoked or expired)
";

type Outcome = Result<(), (i32, String)>;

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
    let (digits, unit) = text.split_at(text.len().saturating_sub(1));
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

const CONFIG_FLAGS: [&str; 3] = ["confirm", "allow-remote", "accept-loopback-trust"];
const CONFIG_VALUES: [&str; 6] = ["config", "listen", "advertise", "service", "plane-listen", "plane-url"];

fn config_from(args: &Args) -> Result<ExposeConfig, (i32, String)> {
    let mut config = match args.one("config")? {
        Some(path) => {
            let text = std::fs::read_to_string(path).map_err(|e| usage(format!("{path}: {e}")))?;
            ExposeConfig::from_toml(&text).map_err(usage)?
        }
        None => ExposeConfig {
            listen: args.one("listen")?.ok_or_else(|| usage("--listen IP:PORT (or --config wrap.toml) is required"))?.to_string(),
            advertise: Vec::new(),
            plane_listen: None,
            plane_url: None,
            confirm: false,
            allow_remote: false,
            accept_loopback_trust: false,
            limits: LimitsConfig::default(),
            services: Vec::new(),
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
    config.confirm |= args.flag("confirm");
    config.allow_remote |= args.flag("allow-remote");
    config.accept_loopback_trust |= args.flag("accept-loopback-trust");
    config.validate().map_err(usage)?;
    loopback_trust_by_port(&config)?;
    Ok(config)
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
    let result = match sub.as_str() {
        "-h" | "--help" | "help" => {
            print!("{EXPOSE_USAGE}\n{LICENCE_NOTICE}\n");
            Ok(())
        }
        "init" => expose_init(rest, false),
        "reconfigure" => expose_init(rest, true),
        "run" => expose_run(rest).await,
        "show" => expose_show(rest),
        "invite" => expose_invite(rest),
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
    format!(
        "channel      {}\nfingerprint  {}\nsuite        ct-e2e/1 (X25519 + ML-KEM-768), grants Ed25519 + ML-DSA-65\nconfirm      {}\nlisten       {} (UDP), members reach it at {}\nbyte store   {}",
        hex_encode(&channel.0),
        short_fingerprint(&channel),
        if state.confirm { "members wait for `expose confirm`" } else { "off" },
        state.config.listen,
        state.config.advertise.join(", "),
        state.config.plane_url(),
    )
}

fn expose_init(args: &[String], reconfigure: bool) -> Outcome {
    let args = Args::parse(args, &CONFIG_FLAGS, &CONFIG_VALUES)?;
    let name = args.name("expose init")?;
    let dir = state::expose_dir(name).map_err(state_err)?;
    let config = config_from(&args)?;
    let state = if reconfigure {
        let mut state = ExposeState::load(&dir).map_err(state_err)?;
        let serial = state.reconfigure(config).map_err(state_err)?;
        println!("manifest serial {serial} signed; restart `ct-agent expose run {name}` to serve it");
        state
    } else {
        ExposeState::create(&dir, config).map_err(state_err)?
    };
    println!("{}", describe(&state));
    for s in &state.config.services {
        println!("service      {} ({}) -> {}", s.name, s.proto, s.target);
    }
    Ok(())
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
    let args = Args::parse(args, &["observe"], &[])?;
    let name = args.name("expose run")?.to_string();
    let dir = state::expose_dir(&name).map_err(state_err)?;
    let state = ExposeState::load(&dir).map_err(state_err)?;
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
    let observe = args.flag("observe");
    let shared = Shared::new(state, observe).map_err(state_err)?;
    let (stop, stop_rx) = watch::channel(false);
    let running = session::start_expose(shared.clone(), Tuning::default(), stop_rx)
        .await
        .map_err(|e| (EXIT_UNAVAILABLE, e.to_string()))?;
    eprintln!("{LICENCE_NOTICE}");
    eprintln!("ct-agent expose: serving {name}\n{}", describe(&shared.state));
    eprintln!("ct-agent expose: session listener {} (UDP), byte store {} (TCP){}", running.quic, running.plane, if observe { ", OBSERVE MODE: no service is opened" } else { "" });
    let status_dir = dir.clone();
    let status_shared = shared.clone();
    let (quic, plane_addr) = (running.quic, running.plane);
    let status = crate::task_guard::TaskGuard::spawn(async move {
        let mut tick = tokio::time::interval(Duration::from_secs(2));
        loop {
            tick.tick().await;
            let mut value = stats_json(&status_shared.stats, &status_shared.counters);
            if let Some(map) = value.as_object_mut() {
                map.insert("pid".into(), std::process::id().into());
                map.insert("channel".into(), hex_encode(&status_shared.channel.0).into());
                map.insert("listen".into(), quic.to_string().into());
                map.insert("byte_store".into(), plane_addr.to_string().into());
                map.insert("observe".into(), status_shared.observe.into());
                map.insert("updated".into(), now_unix().into());
            }
            write_status(&status_dir, &value);
        }
    });
    until_signal().await;
    eprintln!("ct-agent expose: stopping");
    let _ = stop.send(true);
    drop(status);
    let _ = tokio::time::timeout(Duration::from_secs(5), running.stop()).await;
    let _ = std::fs::remove_file(dir.join("status.json"));
    Ok(())
}

fn expose_invite(args: &[String]) -> Outcome {
    let args = Args::parse(args, &[], &["label", "valid", "grant-valid"])?;
    let dir = state::expose_dir(args.name("expose invite")?).map_err(state_err)?;
    let state = ExposeState::load(&dir).map_err(state_err)?;
    let valid = parse_span(args.one("valid")?.unwrap_or("24h")).map_err(usage)?;
    let grant_valid = parse_span(args.one("grant-valid")?.unwrap_or("90d")).map_err(usage)?;
    let label = args.one("label")?.unwrap_or("");
    if label.len() > 64 || label.chars().any(char::is_control) {
        return Err(usage("--label: at most 64 printable characters"));
    }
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
        let _lock = state::lock(&dir).map_err(state_err)?;
        let mut journal = Journal::open(&dir).map_err(state_err)?;
        journal.record_issued(&commit, &invitation.redeem_key).map_err(|_| (EXIT_STATE, "cannot write the journal".to_string()))?;
        if !label.is_empty() {
            journal.set_label(&commit, label).map_err(state_err)?;
        }
        let invitations = dir.join("invitations");
        crate::secret_file::create_private_dir_all(&invitations).map_err(state_err)?;
        write_durable(&invitations.join(hex_encode(&commit)), &invitation.signed.encode()).map_err(state_err)?;
    }
    eprintln!("invitation {} for channel {}", &hex_encode(&commit)[..12], short_fingerprint(&state.channel()));
    eprintln!("redeem within {} s; the grant is then valid for {} days", valid, grant_valid / 86_400);
    eprintln!("hand this code over out of band; it works once:");
    println!("{}", invitation.code.to_code_string().as_str());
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
    let result = match sub.as_str() {
        "-h" | "--help" | "help" => {
            print!("{WRAP_USAGE}\n{LICENCE_NOTICE}\n");
            Ok(())
        }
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

/// Fetch and pin the manifest, redeem the stored invite code, verify and store the grant.
/// `Ok(false)` means the provider has to confirm first.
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
    let answer = match plane.grant(&commit).await {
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
    let Redeemed::Grant(grant) = answer else { return Ok(false) };
    valid(&grant).map_err(|e| (EXIT_VERIFY, format!("the grant that came back is not valid for this member: {e}")))?;
    join.store_grant(&grant).map_err(state_err)?;
    Ok(true)
}

async fn wrap_join(args: &[String]) -> Outcome {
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
            println!("start with: ct-agent wrap run {name}");
            Ok(())
        }
        Ok(false) => {
            println!("the provider has to confirm this member (fingerprint {fingerprint}); `ct-agent wrap run {name}` waits for it");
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

fn list_services(join: &JoinState) {
    if let Some(manifest) = join.stored_manifest() {
        for s in &manifest.body.services {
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
const RUN_VALUES: [&str; 3] = ["map", "socks", "alias"];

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
    if let Some(pid) = running_pid(&dir) {
        return Err(usage(format!("{name} is already running (pid {pid})")));
    }
    let plane = PlaneClient::new(&join.cp_url, &join.channel).map_err(usage)?;
    eprintln!("{LICENCE_NOTICE}");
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
        tuning: Tuning::default(),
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
                    "  sessions established {}, refused {}, rebuilt for fresh keys {}; streams {}, bytes in {} out {}",
                    n("established"), n("refused"), n("rekeys"), n("streams_total"), n("bytes_in"), n("bytes_out")
                );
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
    match plane.revocations().await.map_err(|e| e.to_string()).and_then(|b| RevocationList::verify(&descriptor, &b, now_unix(), plane::REVOCATION_MAX_AGE)) {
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
