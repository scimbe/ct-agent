//! The command line of the keeper: `topology init|keeper|plan|rebind|rollback|retire|approve|codes|backup`.
//!
//! Secrets never come in as arguments (they would show in the process list): the login is read
//! from `CT_TOPOLOGY_LOGIN`, the backup passphrase from `CT_TOPOLOGY_BACKUP_PASSPHRASE`, and
//! when a variable is not set, from one line of standard input.

use std::io::{BufRead, IsTerminal};
use std::path::PathBuf;

use super::backup;
use super::core::*;
use super::provider::Http;
use super::state::State;
use crate::topology::keys::Store;
use crate::topology::{EXIT_USAGE, Group};

const FAILED: i32 = 1;

struct Opts {
    scope: String,
    url: Option<String>,
    file: Option<PathBuf>,
    keys: Option<PathBuf>,
    confirm: Option<String>,
    label: Option<String>,
    edge: Option<String>,
    relay: Option<String>,
    edge_cert: Option<PathBuf>,
    lease_secs: Option<u64>,
    grant_secs: Option<u64>,
    lost: Vec<String>,
    no_longer_needed: Vec<String>,
    to: Option<PathBuf>,
    owner_keys: Option<PathBuf>,
    flags: Vec<String>,
    rest: Vec<String>,
}

fn parse(args: &[String]) -> Result<Opts, String> {
    let mut o = Opts { scope: "default".into(), url: None, file: None, keys: None, confirm: None, label: None, edge: None, relay: None, edge_cert: None, lease_secs: None, grant_secs: None, lost: vec![], no_longer_needed: vec![], to: None, owner_keys: std::env::var_os("CT_TOPOLOGY_OWNER_KEYS_DIR").filter(|v| !v.is_empty()).map(PathBuf::from), flags: vec![], rest: vec![] };
    let mut it = args.iter();
    while let Some(a) = it.next() {
        match a.as_str() {
            "--scope" => o.scope = it.next().ok_or("--scope needs a value")?.clone(),
            "--url" => o.url = Some(it.next().ok_or("--url needs a value")?.clone()),
            "--file" => o.file = Some(it.next().ok_or("--file needs a value")?.into()),
            "--lease-secs" => o.lease_secs = Some(it.next().and_then(|v| v.parse().ok()).ok_or("--lease-secs needs a number of seconds")?),
            "--grant-secs" => o.grant_secs = Some(it.next().and_then(|v| v.parse().ok()).ok_or("--grant-secs needs a number of seconds")?),
            "--lost" => o.lost.extend(it.next().ok_or("--lost needs place names, separated by commas")?.split(',').filter(|x| !x.is_empty()).map(str::to_string)),
            "--no-longer-needed" => o.no_longer_needed.extend(it.next().ok_or("--no-longer-needed needs place names, separated by commas")?.split(',').filter(|x| !x.is_empty()).map(str::to_string)),
            "--to" => o.to = Some(it.next().ok_or("--to needs a value")?.into()),
            "--owner-keys-dir" => o.owner_keys = Some(it.next().ok_or("--owner-keys-dir needs a value")?.into()),
            "--edge" => o.edge = Some(it.next().ok_or("--edge needs host:port")?.clone()),
            "--relay" => o.relay = Some(it.next().ok_or("--relay needs host:port")?.clone()),
            "--edge-cert" => o.edge_cert = Some(it.next().ok_or("--edge-cert needs a file")?.into()),
            "--label" => o.label = Some(it.next().ok_or("--label needs a value")?.clone()),
            "--confirm" => o.confirm = Some(it.next().ok_or("--confirm needs a value")?.clone()),
            "--keys-dir" => o.keys = Some(it.next().ok_or("--keys-dir needs a value")?.into()),
            f if f.starts_with("--") => o.flags.push(f.to_string()),
            _ => o.rest.push(a.clone()),
        }
    }
    Ok(o)
}

const NO_OWNER_IN_BACKUP: &str = "This backup does NOT contain the owner key (it is kept apart). Recovery needs it from the place you put it (--owner-keys-dir); without it this backup cannot raise the epoch or repair anything.";

fn secret(var: &str, what: &str) -> Result<String, String> {
    if let Ok(v) = std::env::var(var) {
        if !v.is_empty() {
            return Ok(v);
        }
    }
    eprintln!("{what} (one line, from standard input; or set {var}):");
    let line = read_line_no_echo().map_err(|e| e.to_string())?;
    let line = line.trim_end_matches(['\n', '\r']).to_string();
    if line.is_empty() {
        return Err(format!("no {what}"));
    }
    Ok(line)
}

/// One line from standard input; on a terminal what is typed is not shown.
fn read_line_no_echo() -> std::io::Result<String> {
    let mut line = String::new();
    #[cfg(unix)]
    {
        use std::os::unix::io::AsRawFd;
        let fd = std::io::stdin().as_raw_fd();
        // SAFETY: termios calls on the process's own standard input; the struct is plain data.
        let mut saved: libc::termios = unsafe { std::mem::zeroed() };
        let tty = std::io::stdin().is_terminal() && unsafe { libc::tcgetattr(fd, &mut saved) } == 0;
        if tty {
            let mut quiet = saved;
            quiet.c_lflag &= !libc::ECHO;
            unsafe { libc::tcsetattr(fd, libc::TCSANOW, &quiet) };
        }
        let r = std::io::stdin().lock().read_line(&mut line);
        if tty {
            unsafe { libc::tcsetattr(fd, libc::TCSANOW, &saved) };
            eprintln!();
        }
        r?;
        Ok(line)
    }
    #[cfg(not(unix))]
    {
        std::io::stdin().lock().read_line(&mut line)?;
        Ok(line)
    }
}

/// While keys are in memory the process leaves no core file and cannot be read by a debugger of
/// the same user, where the system allows it.
pub fn no_core_dumps() {
    #[cfg(unix)]
    {
        let zero = libc::rlimit { rlim_cur: 0, rlim_max: 0 };
        // SAFETY: plain system calls with values we own.
        unsafe {
            libc::setrlimit(libc::RLIMIT_CORE, &zero);
            #[cfg(target_os = "linux")]
            libc::prctl(libc::PR_SET_DUMPABLE, 0, 0, 0, 0);
        }
    }
}

/// The certificate in a file, PEM or DER, as DER bytes.
fn cert_der(path: &std::path::Path) -> Result<Vec<u8>, String> {
    let raw = std::fs::read(path).map_err(|e| format!("{}: {e}", path.display()))?;
    if raw.starts_with(b"-----BEGIN") {
        let (_, pem) = x509_parser::pem::parse_x509_pem(&raw).map_err(|e| format!("{}: not a PEM certificate ({e})", path.display()))?;
        return Ok(pem.contents);
    }
    Ok(raw)
}

/// Set the route the invitations carry when it is given (flags, with the owner's own settings
/// `CT_AGENT_EDGE`, `CT_CHANNEL_RELAY` and `CT_TOPOLOGY_EDGE_CERT_FILE` filling what is missing);
/// with no flag at all, the settings are used only while the keeper holds no route yet.
async fn apply_route(ctx: &Ctx<'_, Http>, o: &Opts) -> Result<(), Fail> {
    let env = |n: &str| std::env::var(n).ok().filter(|v| !v.is_empty());
    let explicit = o.edge.is_some() || o.relay.is_some() || o.edge_cert.is_some();
    let held = State::load(&ctx.dir()).map(|s| !s.route_edge.is_empty()).unwrap_or(false);
    if !explicit && held {
        return Ok(());
    }
    let edge = o.edge.clone().or_else(|| env("CT_AGENT_EDGE"));
    let relay = o.relay.clone().or_else(|| env("CT_CHANNEL_RELAY")).unwrap_or_default();
    let cert = o.edge_cert.clone().or_else(|| env("CT_TOPOLOGY_EDGE_CERT_FILE").map(PathBuf::from));
    match (edge, cert) {
        (Some(e), Some(c)) => set_route(ctx, &e, &relay, &cert_der(&c).map_err(Fail::Other)?).await.map_err(Fail::from),
        _ if explicit => Err(Fail::Usage("--edge <host:port> and --edge-cert <file> belong together (the relay is optional)".into())),
        _ => Ok(()),
    }
}

/// Tell the person to read this fingerprint out to whoever joins, who compares it.
fn print_fingerprint(text: &str) {
    if let Ok(i) = crate::topology::messages::Invitation::from_text(text) {
        println!("Tell the person this fingerprint (they compare it on the new machine): {}", i.fingerprint());
    }
}

/// The login the person has: the token `ct-agent login` (device grant) stored and refreshes, or
/// `CT_OIDC_TOKEN` / `CT_OIDC_TOKEN_FILE`, exactly as the other commands that talk to the control
/// plane take it. It is used for registering and erasing a topology, nothing else.
async fn login_token() -> Result<String, Fail> {
    crate::login::resolve_oidc_token().await.map_err(|e| Fail::Other(format!("{e}\nThere is no login under `topology`: sign in with `ct-agent login` (or set CT_OIDC_TOKEN / CT_OIDC_TOKEN_FILE), then run this again.")))
}

fn store(o: &Opts) -> Result<Store, String> {
    match &o.keys {
        Some(p) => Ok(Store::at(p.clone())),
        None => Store::default_location().map_err(|e| format!("no place for the keys: {e}")),
    }
}

pub async fn run(_group: Group, command: &str, args: &[String]) -> i32 {
    let o = match parse(args) {
        Ok(o) => o,
        Err(e) => {
            eprintln!("ct-agent topology {command}: {e}");
            return EXIT_USAGE;
        }
    };
    match go(command, &o).await {
        Ok(()) => 0,
        Err(Fail::Usage(m)) => {
            eprintln!("ct-agent topology {command}: {m}");
            EXIT_USAGE
        }
        Err(Fail::Other(m)) => {
            eprintln!("ct-agent topology {command}: {m}");
            FAILED
        }
    }
}

enum Fail {
    Usage(String),
    Other(String),
}

impl<E: std::fmt::Display> From<E> for Fail {
    fn from(e: E) -> Self {
        Fail::Other(e.to_string())
    }
}

fn usage<T>(m: &str) -> Result<T, Fail> {
    Err(Fail::Usage(m.to_string()))
}

async fn go(command: &str, o: &Opts) -> Result<(), Fail> {
    no_core_dumps();
    let keys = store(o).map_err(Fail::Other)?;
    let dir = keys.root().join(&o.scope);
    // The directory and the files of the keeper are held to the rules of the key files before the
    // login or anything else is read.
    crate::topology::keeper::state::check_state_dirs(&dir)?;
    let owner_store = o.owner_keys.clone().map(Store::at);
    // Everything but `init` and a restore talks to the control plane named in the state.
    let url = match (command, &o.url) {
        ("init", Some(u)) => u.clone(),
        ("init", None) => return usage("--url <control plane address> is needed"),
        _ if o.flags.iter().any(|f| f == "--restore") || (command == "backup" && o.rest.first().map(String::as_str) == Some("check")) => o.url.clone().unwrap_or_else(|| "http://127.0.0.1:1".into()),
        _ => State::load(&dir)?.cp_url,
    };
    let http = Http::new(&url)?;
    let mut ctx = Ctx::new(&keys, &o.scope, &http);
    if let Some(os) = &owner_store {
        ctx = ctx.with_owner_keys(os);
    }
    let word = o.rest.first().map(String::as_str);
    match command {
        "init" => {
            let file = o.file.clone().ok_or_else(|| Fail::Usage("--file <topology file> is needed".into()))?;
            let text = std::fs::read_to_string(&file).map_err(|e| format!("{}: {e}", file.display()))?;
            let login = login_token().await?;
            let id = init_full(&ctx, &url, &text, &login, o.lease_secs, o.grant_secs).await?;
            println!("topology {} created (nothing is signed yet).", ct_common::hex::encode(&id));
            println!("Next: `topology backup --file <path>` makes the backup and tries it; then `topology approve` signs the first plan.");
            println!("{}", owner_key_where(&keys, &o.scope));
            if let Ok(s) = State::load(&dir) {
                if let Some(p) = s.plans.first() {
                    println!("first plan: {}", p.digest);
                }
            }
        }
        "plan" => {
            let file = o.file.clone().ok_or_else(|| Fail::Usage("--file <topology file> is needed".into()))?;
            let text = std::fs::read_to_string(&file).map_err(|e| format!("{}: {e}", file.display()))?;
            let mut said = Removals { lost: o.lost.clone(), no_longer_needed: o.no_longer_needed.clone() };
            // A removed place needs the owner's word. On a terminal it is asked; without one the
            // options are required and nothing is assumed.
            if std::io::stdin().is_terminal() {
                for (place, label) in removed_places(&ctx.dir(), &text, &said)? {
                    println!("The plan removes the place \"{place}\", held by the machine \"{label}\".");
                    println!("  1) no longer needed: its key stays usable, it can be admitted again");
                    println!("  2) lost, stolen or not trusted: its key is revoked for good");
                    print!("Which case? [1/2] ");
                    use std::io::Write;
                    std::io::stdout().flush().ok();
                    let mut a = String::new();
                    std::io::stdin().lock().read_line(&mut a).map_err(|e| e.to_string())?;
                    match a.trim() {
                        "1" => said.no_longer_needed.push(place),
                        "2" => said.lost.push(place),
                        _ => return Err(Fail::Usage("answer 1 or 2: nothing was planned".into())),
                    }
                }
            }
            let (digest, shown) = plan_topology_removing(&ctx, &text, o.lease_secs, o.grant_secs, &said).await?;
            print!("{shown}");
            println!("Approve with: topology approve {digest}");
        }
        "rollback" => {
            let n: u64 = word.and_then(|w| w.parse().ok()).ok_or_else(|| Fail::Usage("rollback <revision number>".into()))?;
            let (digest, shown) = plan_rollback(&ctx, n).await?;
            print!("{shown}");
            println!("Approve with: topology approve {digest}");
        }
        "retire" => {
            if word == Some("erase") {
                let login = login_token().await?;
                erase(&ctx, &login).await?;
                println!("erased at the control plane.");
            } else {
                let (digest, shown) = plan_retire(&ctx).await?;
                print!("{shown}");
                println!("Approve with: topology approve {digest}");
                println!("Afterwards, `topology retire erase` removes it at the control plane (owner key).");
            }
        }
        "approve" => {
            let digest = match word {
                Some(d) => d.to_string(),
                None => return usage("approve <digest of a plan>"),
            };
            let (full, screen) = approval_screen(&ctx, &digest)?;
            if !screen.starts_with("This plan was signed already") {
                print!("{screen}");
                match &o.confirm {
                    Some(c) if *c == full => {}
                    Some(_) => return Err(Fail::Other("--confirm is not the digest of this plan: nothing was signed".into())),
                    None if std::io::stdin().is_terminal() => {
                        eprint!("To sign this, type the first 8 characters of the plan digest: ");
                        let mut line = String::new();
                        std::io::stdin().lock().read_line(&mut line).map_err(|e| Fail::Other(e.to_string()))?;
                        if line.trim() != &full[..8] {
                            return Err(Fail::Other("not confirmed. Nothing was signed.".into()));
                        }
                    }
                    None => return Err(Fail::Other("there is no terminal to confirm on. Read the plan above; to sign from a script pass --confirm <the full plan digest>. Nothing was signed.".into())),
                }
            }
            let n = approve(&ctx, &full).await?;
            println!("revision {n} signed and published.");
        }
        "rebind" => {
            let (node, index) = place(&o.rest)?;
            apply_route(&ctx, o).await?;
            let text = issue_code(&ctx, &node, index, o.flags.iter().any(|f| f == "--direct"), true).await?;
            println!("{text}");
            print_fingerprint(&text);
            println!("Give this to the new machine. When it has claimed it, `topology codes confirm` with the fingerprint it shows moves the place (owner key).");
        }
        "codes" => match word {
            Some("confirm") => {
                let id: i64 = o.rest.get(1).and_then(|w| w.parse().ok()).ok_or_else(|| Fail::Usage("codes confirm <claim id> <fingerprint> [--label <name>]".into()))?;
                let fp = o.rest.get(2).cloned().ok_or_else(|| Fail::Usage("codes confirm <claim id> <fingerprint> [--label <name>]".into()))?;
                fetch_claims(&keys, o, &http).await;
                match confirm_as(&ctx, id, &fp, o.label.as_deref()).await? {
                    ConfirmOutcome::Admitted(n) => println!("admitted; revision {n} signed and published."),
                    ConfirmOutcome::PlanStored { digest, text } => {
                        print!("{text}");
                        println!("Approve with: topology approve {digest}");
                    }
                }
            }
            Some("list") => {
                fetch_claims(&keys, o, &http).await;
                let s = State::load(&dir)?;
                for a in &s.awaiting {
                    println!("claim {}: {} for {}#{} \"{}\" fingerprint {}", a.claim_id, if a.rebind { "moves" } else { "joins" }, a.node, a.index, crate::topology::keeper::diff::safe(&a.label), a.fingerprint);
                    if let Some(h) = &a.hold {
                        println!("    waits for you: {}", crate::topology::keeper::diff::safe(h));
                        println!("    to admit it under another name: topology codes confirm {} <fingerprint> --label \"<name>\"", a.claim_id);
                    }
                }
                for r in &s.refused {
                    println!("claim {} refused: {}", r.claim_id, crate::topology::keeper::diff::safe(&r.reason));
                }
                if s.awaiting.is_empty() && s.refused.is_empty() {
                    println!("no claim is waiting.");
                } else if !s.refused.is_empty() {
                    println!("A refused claim leaves its place open: issue a new code with `topology codes <node> [index]`.");
                }
            }
            _ => {
                let (node, index) = place(&o.rest)?;
                let direct = o.flags.iter().any(|f| f == "--direct");
                apply_route(&ctx, o).await?;
                let text = issue_code(&ctx, &node, index, direct, false).await?;
                println!("{text}");
                print_fingerprint(&text);
                if direct {
                    println!("Direct code: an admission needs no typed fingerprint, so carry it to the machine yourself.");
                } else {
                    println!("This code may travel anywhere; the machine shows a fingerprint that you type back to admit it.");
                }
            }
        },
        "backup" => match word {
            Some("check") => {
                let file = o.file.clone().ok_or_else(|| Fail::Usage("--file <backup>".into()))?;
                let pass = secret("CT_TOPOLOGY_BACKUP_PASSPHRASE", "recovery code or passphrase").map_err(Fail::Other)?;
                let sum = backup::check(&std::fs::read(&file).map_err(|e| e.to_string())?, &pass, crate::topology::keeper::state::now_secs()).map_err(Fail::Other)?;
                println!("the backup restores: epoch {}, revision {}, {} machine(s), owner key {}.", sum.epoch, sum.number, sum.machines, if sum.has_owner { "in it" } else { "NOT in it" });
                if !sum.has_owner {
                    println!("{NO_OWNER_IN_BACKUP}");
                }
            }
            _ if o.flags.iter().any(|f| f == "--restore") => {
                let file = o.file.clone().ok_or_else(|| Fail::Usage("--file <backup>".into()))?;
                let pass = secret("CT_TOPOLOGY_BACKUP_PASSPHRASE", "recovery code or passphrase").map_err(Fail::Other)?;
                let sum = backup::restore(&keys, &o.scope, &std::fs::read(&file).map_err(|e| e.to_string())?, &pass, crate::topology::keeper::state::now_secs())?;
                println!("restored epoch {} revision {} ({} machines). Nothing is signed yet: run `topology keeper recover` with the owner key to raise the epoch.", sum.epoch, sum.number, sum.machines);
                if !sum.has_owner {
                    println!("{NO_OWNER_IN_BACKUP}");
                }
            }
            _ => {
                let file = o.file.clone().ok_or_else(|| Fail::Usage("--file <where to write the backup>".into()))?;
                let secret = if o.flags.iter().any(|f| f == "--own-passphrase") {
                    eprintln!("WARNING: an own passphrase is only as strong as it is hard to guess; whoever gets the file can try guesses for as long as they like. The recovery code made by the program is the better choice.");
                    backup::Secret::Own(secret("CT_TOPOLOGY_BACKUP_PASSPHRASE", "own backup passphrase (at least 20 characters)").map_err(Fail::Other)?)
                } else {
                    if !std::io::stdout().is_terminal() && !o.flags.iter().any(|f| f == "--show-code") {
                        return Err(Fail::Other("the recovery code is shown once, on a terminal, and this is not one (the output may end up in a log). Run it in a terminal, or pass --show-code to print it here anyway. Nothing was written.".into()));
                    }
                    let code = backup::generate_code();
                    println!("RECOVERY CODE (shown once, write it down now, keep it away from the backup file):\n\n    {code}\n");
                    backup::Secret::Generated(code)
                };
                let sum = backup::make(&ctx, &file, &secret).await?;
                println!("backup written to {} and tried: it restores revision {} at epoch {}.", file.display(), sum.number, sum.epoch);
                if !sum.has_owner {
                    println!("{NO_OWNER_IN_BACKUP}");
                }
                if sum.same_disk {
                    println!("WARNING: the backup is on the same disk as the keys. A lost disk takes both: copy the file somewhere else.");
                }
                println!("{}", backup::LOST_WITHOUT_BACKUP);
            }
        },
        "keeper" => match word {
            Some("recover") => {
                let n = finish_recovery_opts(&ctx, o.flags.iter().any(|f| f == "--accept-loss"), o.flags.iter().any(|f| f == "--ignore-head-epoch")).await?;
                println!("epoch raised; revision {n} signed and published.");
            }
            Some("keep") => {
                keep(&ctx).await?;
                println!("a waiting deletion is called off.");
            }
            Some("status") => {
                println!("{}", status_line(&dir)?);
                println!("{}", match &owner_store {
                    Some(_) => "owner key: read from the place given with --owner-keys-dir".to_string(),
                    None => owner_key_where(&keys, &o.scope),
                });
            }
            Some("owner-key") => match o.rest.get(1).map(String::as_str) {
                Some("export") => {
                    let to = o.to.clone().ok_or_else(|| Fail::Usage("--to <directory of the other place> is needed".into()))?;
                    println!("{}", export_owner_key(&keys, &o.scope, &Store::at(to), o.flags.iter().any(|f| f == "--remove-local"))?);
                }
                _ => println!("{}", owner_key_where(&keys, &o.scope)),
            },
            Some("publish") => println!("revision {} is the head.", publish(&ctx).await?),
            _ => {
                let once = o.flags.iter().any(|f| f == "--once");
                let anchor = (std::time::Instant::now(), crate::topology::keeper::state::now_secs());
                loop {
                    let mut c = Ctx::new(&keys, &o.scope, &http);
                    c.now = crate::topology::keeper::state::now_secs();
                    c.anchor = Some(anchor);
                    match run_once(&c).await {
                        Ok(r) => {
                            for a in &r.alerts {
                                eprintln!("ALERT: {a}");
                            }
                            print_claims(&r.claims);
                            for e in &r.errors {
                                eprintln!("keeper: {e}");
                            }
                        }
                        Err(e) => eprintln!("keeper: {e}"),
                    }
                    if once {
                        break;
                    }
                    // The proof is renewed when half of its lease is left; a short lease is looked at
                    // often enough for that (a quarter of the lease or a sixth of the grant lifetime, at most a minute).
                    let (lease, grant) = State::load(&dir).map(|s| (s.lease_secs, s.admission_secs)).unwrap_or((0, 0));
                    let wake = if lease == 0 { 60 } else { (lease / 4).min(grant / 6).clamp(1, 60) };
                    tokio::time::sleep(std::time::Duration::from_secs(wake)).await;
                }
            }
        },
        _ => return usage("unknown command"),
    }
    Ok(())
}

/// What a pass over the claims did, said in full: nothing is dropped without a line here.
fn print_claims(c: &ClaimReport) {
    for n in &c.admitted {
        println!("a machine was admitted; revision {n} signed and published.");
    }
    if c.waiting > 0 {
        println!("{} claim(s) wait for you: `topology codes list`.", c.waiting);
    }
    for (id, why) in &c.ignored {
        println!("claim {id} refused: {}", crate::topology::keeper::diff::safe(why));
    }
}

/// Fetch the waiting claims now, so that `codes list` and `codes confirm` need no keeper run
/// before them. A failure is said and does not stop the command: what is stored is still shown.
async fn fetch_claims(keys: &Store, o: &Opts, http: &Http) {
    let mut c = Ctx::new(keys, &o.scope, http);
    c.now = crate::topology::keeper::state::now_secs();
    match process_claims(&c).await {
        Ok(r) => print_claims(&r),
        Err(e) => eprintln!("could not fetch new claims ({e}); showing what is stored."),
    }
}

fn place(rest: &[String]) -> Result<(String, u16), Fail> {
    let node = rest.first().cloned().ok_or_else(|| Fail::Usage("name the place: <node> [index]".into()))?;
    let index = match rest.get(1) {
        Some(i) => i.parse().map_err(|_| Fail::Usage("the index is a number".into()))?,
        None => 0,
    };
    Ok((node, index))
}

const COMMON: &str = "  --scope <name>      which topology of this machine (default: default)\n  --keys-dir <dir>    where the keeper keeps its files (default: the agent's own place)\n  --owner-keys-dir <dir>\n                      where the owner key is kept when it is kept apart (or CT_TOPOLOGY_OWNER_KEYS_DIR)\n";

/// Options and an example for each command this module answers for; the one-line summary comes
/// from the table. Nothing in it says what any other party can or cannot see.
pub fn help_text(group: Group, name: &str) -> Option<String> {
    if group != Group::Topology {
        return None;
    }
    let (opts, example): (&str, &str) = match name {
        "init" => (
            "  --url <address>     the control plane to register the topology at (required)\n  --file <file>       the topology to start with (required)\nThe login comes from `ct-agent login`, or CT_OIDC_TOKEN / CT_OIDC_TOKEN_FILE.\n",
            "ct-agent topology init --url https://cp.example.org --file lab.json",
        ),
        "plan" => ("  --file <file>       the changed topology to look at (required)\n  --lease-secs <n>    change the freshness lease from this revision on (1 to 604800)\n  --grant-secs <n>    change the grant lifetime from this revision on (60 to 31536000)\n  --lost <place,...>  the machines of these places are lost, stolen or not trusted: every key of the machine is revoked for good\n                      (also for a place that stays in the file: its machine is out and the place is empty)\n  --no-longer-needed <place,...>\n                      the machines of removed places are not needed any more: their keys stay usable, they can be admitted again\n                      A removed place that is in neither list stops the plan (on a terminal you are asked).\nNothing is signed; the screen shows who gains and who loses access.\n", "ct-agent topology plan --file lab.json"),
        "approve" => (
            "  <digest>            the plan to sign, as `plan` printed it\n  --confirm <digest>  the full digest, when there is no terminal to type the first 8 characters on\n",
            "ct-agent topology approve 3fa9c1d2...",
        ),
        "codes" => (
            "  <node> [index]      issue a one-time join code for that place\n  --edge <host:port>  the edge the machine connects to; with --edge-cert <file> (PEM or DER, the edge's trust root)\n                      and optionally --relay <host:port> it goes into the code, so joining needs only the code.\n                      Taken from CT_AGENT_EDGE, CT_CHANNEL_RELAY and CT_TOPOLOGY_EDGE_CERT_FILE when not given, and kept\n  --direct            the machine needs no typed fingerprint (carry the code there yourself)\n  list                show the waiting claims and the refused ones; fetches new claims first\n  confirm <id> <fingerprint>\n                      admit a waiting claim with the fingerprint the machine shows\n  --label <name>      with confirm: the name this machine gets in the topology. Needed when another\n                      machine has that name; the label a machine joins with is its host name unless\n                      it is given another, and it is the owner's to change.\n",
            "ct-agent topology codes web 0\nct-agent topology codes confirm 4 abcde-fghij-klmno-pqrst --label \"server 2\"",
        ),
        "rebind" => ("  <node> [index]      the place to move to another machine\n  --direct            no typed fingerprint\n  --edge/--relay/--edge-cert  as for `codes`: the route the code carries\n", "ct-agent topology rebind web 0"),
        "rollback" => ("  <revision>          the earlier revision whose content becomes a new revision\n", "ct-agent topology rollback 3"),
        "retire" => ("  erase               after the retirement was approved: remove the topology at the control plane (needs the login of `ct-agent login`)\n", "ct-agent topology retire\nct-agent topology retire erase"),
        "backup" => (
            "  --file <file>       where to write the backup (required)\n  --show-code         print the recovery code even where there is no terminal\n  --own-passphrase    use a passphrase of your own instead of a generated recovery code\n  check --file <f>    try a backup without restoring it\n  --restore --file <f> restore it on an empty machine\n",
            "ct-agent topology backup --file /media/usb/keeper.ctbk",
        ),
        "keeper" => (
            "  --once              one pass, then stop (default: repeat, every minute or a quarter of the freshness lease if that is shorter)\n                      The freshness proof is renewed when half of the lease is left (a 120 second lease: about every 60 seconds).\n                      The grants of all machines are renewed together when a third of the grant lifetime is left for the soonest one (120 seconds: about every 40 seconds).\n  status              one line about the state\n  recover             finish a restore: raise the epoch with the owner key\n                      --accept-loss: give up revisions made after the backup\n                      --ignore-head-epoch: do not stop for an epoch named without proof (the control plane still decides; a refused checkpoint is not kept)\n  keep                call off a scheduled deletion\n  owner-key           say where the owner key is\n  owner-key export --to <dir> [--remove-local]\n                      write the owner key to another place, read it back, and remove it here\n",
            "ct-agent topology keeper --once",
        ),
        _ => return None,
    };
    Some(format!("\nOPTIONS:\n{opts}{COMMON}\nEXAMPLE:\n{}\n", example.lines().map(|l| format!("  {l}")).collect::<Vec<_>>().join("\n")))
}
