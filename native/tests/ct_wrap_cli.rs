//! `ct-agent expose` and `ct-agent wrap` as a user runs them: two processes with a state
//! directory each, the real binary, real sockets. From `expose init` to the exit code of a
//! revoked `wrap run`.

#![cfg(unix)]

use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::Path;
use std::process::{Child, Command, Output, Stdio};
use std::time::{Duration, Instant};

const BIN: &str = env!("CARGO_BIN_EXE_ct-agent");

struct Kill(Child);

impl Drop for Kill {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn agent(state: &Path, args: &[&str]) -> Command {
    let mut c = Command::new(BIN);
    c.args(args).env("CT_AGENT_STATE_DIR", state).env_remove("RUST_LOG").stdin(Stdio::null());
    c
}

fn run(state: &Path, args: &[&str]) -> Output {
    agent(state, args).output().expect("ct-agent runs")
}

fn ok(state: &Path, args: &[&str]) -> String {
    let out = run(state, args);
    assert!(out.status.success(), "ct-agent {args:?}: {}\n{}", out.status, String::from_utf8_lossy(&out.stderr));
    String::from_utf8(out.stdout).unwrap()
}

fn free_tcp() -> u16 {
    TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port()
}

fn free_udp() -> u16 {
    std::net::UdpSocket::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port()
}

fn wait_for_port(port: u16, what: &str) {
    let deadline = Instant::now() + Duration::from_secs(30);
    while Instant::now() < deadline {
        if TcpStream::connect(("127.0.0.1", port)).is_ok() {
            return;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    panic!("{what} never listened on {port}");
}

/// A service that answers every connection with what it received, upper-cased.
fn shouting_service() -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut s) = stream else { return };
            std::thread::spawn(move || {
                let mut all = Vec::new();
                let _ = s.read_to_end(&mut all);
                let _ = s.write_all(&all.to_ascii_uppercase());
            });
        }
    });
    port
}

fn exchange(mut c: TcpStream, payload: &[u8]) -> Vec<u8> {
    c.set_read_timeout(Some(Duration::from_secs(20))).unwrap();
    c.write_all(payload).unwrap();
    c.shutdown(std::net::Shutdown::Write).unwrap();
    let mut got = Vec::new();
    c.read_to_end(&mut got).unwrap();
    got
}

fn wait_exit(child: &mut Child, within: Duration) -> Option<i32> {
    let deadline = Instant::now() + within;
    while Instant::now() < deadline {
        if let Some(status) = child.try_wait().unwrap() {
            return status.code();
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    None
}

#[test]
fn from_init_to_the_exit_code_of_a_revoked_member() {
    let tmp = tempfile::tempdir().unwrap();
    let (provider, member) = (tmp.path().join("provider"), tmp.path().join("member"));
    let service = shouting_service();
    let (quic, http, local, socks) = (free_udp(), free_tcp(), free_tcp(), free_tcp());

    // --- the provider -----------------------------------------------------------------
    let refused = run(&provider, &["expose", "init", "bad", "--listen", "127.0.0.1:1", "--advertise", "127.0.0.1:1", "--service", "meta=169.254.169.254:80", "--allow-remote"]);
    assert_eq!(refused.status.code(), Some(64), "the metadata address is not a target");
    assert!(!provider.join("wrap/expose/bad/operator.key").exists(), "a refused init leaves no keys");
    let trusting = run(&provider, &["expose", "init", "bad", "--listen", "127.0.0.1:1", "--advertise", "127.0.0.1:1", "--service", "cache=127.0.0.1:6379"]);
    assert_eq!(trusting.status.code(), Some(64));
    assert!(String::from_utf8_lossy(&trusting.stderr).contains("--accept-loopback-trust"));

    let described = ok(
        &provider,
        &[
            "expose", "init", "lab",
            "--listen", &format!("127.0.0.1:{quic}"),
            "--advertise", &format!("127.0.0.1:{quic}"),
            "--plane-listen", &format!("127.0.0.1:{http}"),
            "--plane-url", &format!("http://127.0.0.1:{http}"),
            "--service", &format!("shout=127.0.0.1:{service}@{}", free_tcp()),
        ],
    );
    let fingerprint = described.lines().find_map(|l| l.strip_prefix("fingerprint")).unwrap().trim().to_string();
    assert_eq!(fingerprint.len(), 23, "{fingerprint}");
    let mut expose = Kill(agent(&provider, &["expose", "run", "lab"]).stderr(Stdio::piped()).spawn().unwrap());
    wait_for_port(http, "the byte store");
    let code = ok(&provider, &["expose", "invite", "lab", "--label", "alice"]).trim().to_string();
    assert!(code.starts_with("ctw1-"));
    assert!(ok(&provider, &["expose", "members", "lab"]).contains("invited"));

    // --- the member -------------------------------------------------------------------
    let wrong = run(&member, &["wrap", "join", &code, "--name", "lab", "--fingerprint", "AAAAA-AAAAA-AAAAA-AAAAA"]);
    assert_eq!(wrong.status.code(), Some(65), "a code for another channel than the one expected is not used");
    assert!(!member.join("wrap/join/lab").exists());
    let joined = ok(&member, &["wrap", "join", &code, "--name", "lab", "--fingerprint", &fingerprint]);
    assert!(joined.contains("joined channel") && joined.contains("shout"), "{joined}");
    assert!(ok(&provider, &["expose", "members", "lab"]).contains("member"));
    // The code works once.
    let again = run(&tmp.path().join("thief"), &["wrap", "join", &code, "--name", "lab"]);
    assert_eq!(again.status.code(), Some(77), "{}", String::from_utf8_lossy(&again.stderr));

    let mut wrap = Kill(
        agent(&member, &["wrap", "run", "lab", "--map", &format!("shout={local}"), "--socks", &socks.to_string()]).stderr(Stdio::piped()).spawn().unwrap(),
    );
    wait_for_port(local, "the entrance");
    assert_eq!(exchange(TcpStream::connect(("127.0.0.1", local)).unwrap(), b"hello through the channel"), b"HELLO THROUGH THE CHANNEL");
    // The same service by name through SOCKS5.
    let mut s = TcpStream::connect(("127.0.0.1", socks)).unwrap();
    s.write_all(&[5, 1, 0]).unwrap();
    let mut two = [0u8; 2];
    s.read_exact(&mut two).unwrap();
    let name = b"shout.lab.wrap.internal";
    let mut request = vec![5, 1, 0, 3, name.len() as u8];
    request.extend_from_slice(name);
    request.extend_from_slice(&[0, 80]);
    s.write_all(&request).unwrap();
    let mut reply = [0u8; 10];
    s.read_exact(&mut reply).unwrap();
    assert_eq!(reply[1], 0, "SOCKS says connected");
    assert_eq!(exchange(s, b"by name"), b"BY NAME");
    assert!(std::fs::read_to_string(member.join("wrap/join/lab/wrap.pac")).unwrap().contains(".lab.wrap.internal"));

    std::thread::sleep(Duration::from_millis(2500)); // one status interval
    let status = ok(&member, &["wrap", "status", "lab"]);
    assert!(status.contains("connected") && status.contains(&format!("127.0.0.1:{local}")), "{status}");
    let doctor = run(&member, &["wrap", "doctor", "lab"]);
    let doctor_out = String::from_utf8_lossy(&doctor.stdout).to_string();
    assert!(doctor.status.success() && !doctor_out.contains("FAIL") && doctor_out.contains("handshake ct-e2e/1"), "{doctor_out}");
    assert_eq!(run(&member, &["wrap", "run", "lab"]).status.code(), Some(64), "a second run of the same name is refused");

    // --- revocation -------------------------------------------------------------------
    let revoked_at = Instant::now();
    ok(&provider, &["expose", "revoke", "lab", "alice"]);
    let code = wait_exit(&mut wrap.0, Duration::from_secs(10));
    let took = revoked_at.elapsed();
    assert_eq!(code, Some(77), "the revoked `wrap run` exits with 77 within 10 s");
    eprintln!("expose revoke -> exit 77 of wrap run: {took:?}");
    assert!(TcpStream::connect(("127.0.0.1", local)).is_err(), "the entrance is gone with the process");
    let restarted = run(&member, &["wrap", "run", "lab", "--map", &format!("shout={local}")]);
    assert_eq!(restarted.status.code(), Some(77));
    assert!(String::from_utf8_lossy(&restarted.stderr).contains("revoked"));
    assert!(ok(&provider, &["expose", "members", "lab"]).contains("revoked"));
    let doctor = run(&member, &["wrap", "doctor", "lab"]);
    assert_eq!(doctor.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&doctor.stdout).contains("FAIL grant not revoked"));

    // --- the end ----------------------------------------------------------------------
    assert_eq!(run(&provider, &["expose", "remove", "lab", "--yes"]).status.code(), Some(64), "not while it runs");
    unsafe { libc::kill(expose.0.id() as libc::pid_t, libc::SIGTERM) };
    assert_eq!(wait_exit(&mut expose.0, Duration::from_secs(10)), Some(0), "SIGTERM ends `expose run` cleanly");
    assert!(!provider.join("wrap/expose/lab/status.json").exists());
    assert_eq!(run(&provider, &["expose", "remove", "lab"]).status.code(), Some(64), "not without --yes");
    ok(&provider, &["expose", "remove", "lab", "--yes"]);
    ok(&member, &["wrap", "remove", "lab", "--yes"]);
    assert!(!provider.join("wrap/expose/lab").exists() && !member.join("wrap/join/lab").exists());
    // G14: nothing is left of either side. (Before: events.jsonl and the empty directories
    // wrap/expose and wrap/join.)
    assert_eq!(left_in(&provider), Vec::<String>::new(), "the provider's state directory");
    assert_eq!(left_in(&member), Vec::<String>::new(), "the member's state directory");
}

/// Every path under `dir`, relative to it.
fn left_in(dir: &Path) -> Vec<String> {
    fn walk(base: &Path, dir: &Path, out: &mut Vec<String>) {
        for entry in std::fs::read_dir(dir).into_iter().flatten().flatten() {
            out.push(entry.path().strip_prefix(base).unwrap().to_string_lossy().into_owned());
            if entry.path().is_dir() {
                walk(base, &entry.path(), out);
            }
        }
    }
    let mut out = Vec::new();
    walk(dir, dir, &mut out);
    out.sort();
    out
}

/// G14: what does not belong to ct-wrap is not removed with it, and the event log stays as
/// long as anything else lives in the state directory.
#[test]
fn removing_the_last_channel_takes_only_what_ct_wrap_put_there() {
    let tmp = tempfile::tempdir().unwrap();
    let state = tmp.path().join("state");
    let init = |name: &str| {
        ok(&state, &["expose", "init", name, "--listen", "127.0.0.1:1", "--advertise", "127.0.0.1:1", "--service", "s=127.0.0.1:9"]);
    };
    init("one");
    init("two");
    std::fs::write(state.join("events.jsonl"), b"{}\n").unwrap();
    ok(&state, &["expose", "remove", "one", "--yes"]);
    assert!(state.join("wrap/expose/two/operator.key").exists(), "the other channel is untouched");
    assert!(state.join("events.jsonl").exists(), "the event log stays while a channel exists");
    std::fs::write(state.join("identity.key"), b"not ct-wrap's").unwrap();
    ok(&state, &["expose", "remove", "two", "--yes"]);
    assert_eq!(left_in(&state), vec!["events.jsonl".to_string(), "identity.key".to_string()], "foreign state and its event log stay");
    std::fs::remove_file(state.join("identity.key")).unwrap();
    init("three");
    ok(&state, &["expose", "remove", "three", "--yes"]);
    assert_eq!(left_in(&state), Vec::<String>::new());
    assert!(state.exists(), "a state directory the operator configured is not removed");
}

/// G14: `wrap install` records the directories it had to create for the unit, and
/// `wrap uninstall` removes them again. (Before: systemd/ and systemd/user/ stayed.)
#[cfg(target_os = "linux")]
#[test]
fn uninstall_removes_the_unit_directories_install_created_and_no_others() {
    let tmp = tempfile::tempdir().unwrap();
    let (provider, member) = (tmp.path().join("provider"), tmp.path().join("member"));
    let (quic, http) = (free_udp(), free_tcp());
    ok(
        &provider,
        &[
            "expose", "init", "lab",
            "--listen", &format!("127.0.0.1:{quic}"),
            "--advertise", &format!("127.0.0.1:{quic}"),
            "--plane-listen", &format!("127.0.0.1:{http}"),
            "--plane-url", &format!("http://127.0.0.1:{http}"),
            "--service", "s=127.0.0.1:9",
        ],
    );
    let _expose = Kill(agent(&provider, &["expose", "run", "lab"]).stderr(Stdio::null()).spawn().unwrap());
    wait_for_port(http, "the byte store");
    let code = ok(&provider, &["expose", "invite", "lab", "--label", "alice"]).trim().to_string();
    ok(&member, &["wrap", "join", &code, "--name", "lab"]);

    let with_config = |config: &Path, args: &[&str]| {
        let out = agent(&member, args).env("XDG_CONFIG_HOME", config).output().unwrap();
        assert!(out.status.success(), "ct-agent {args:?}: {}", String::from_utf8_lossy(&out.stderr));
    };
    // Nothing existed: everything goes again.
    let fresh = tmp.path().join("config-fresh");
    std::fs::create_dir(&fresh).unwrap();
    with_config(&fresh, &["wrap", "install", "lab", "--no-start"]);
    assert_eq!(left_in(&fresh), vec!["systemd", "systemd/user", "systemd/user/ct-wrap-lab.service"]);
    with_config(&fresh, &["wrap", "uninstall", "lab"]);
    assert_eq!(left_in(&fresh), Vec::<String>::new());
    assert!(!member.join("wrap/join/lab/unit-dirs-created").exists());
    // The directories were there before: they stay.
    let used = tmp.path().join("config-used");
    std::fs::create_dir_all(used.join("systemd/user")).unwrap();
    with_config(&used, &["wrap", "install", "lab", "--no-start"]);
    with_config(&used, &["wrap", "uninstall", "lab"]);
    assert_eq!(left_in(&used), vec!["systemd", "systemd/user"]);
    // Created by install, used by somebody else since: only the unit goes.
    let shared = tmp.path().join("config-shared");
    std::fs::create_dir(&shared).unwrap();
    with_config(&shared, &["wrap", "install", "lab", "--no-start"]);
    std::fs::write(shared.join("systemd/user/other.service"), b"[Unit]\n").unwrap();
    with_config(&shared, &["wrap", "remove", "lab", "--yes"]);
    assert_eq!(left_in(&shared), vec!["systemd", "systemd/user", "systemd/user/other.service"]);
}

#[test]
fn help_names_the_licence_and_unknown_input_is_a_usage_error() {
    let tmp = tempfile::tempdir().unwrap();
    for command in ["expose", "wrap"] {
        let help = ok(tmp.path(), &[command, "--help"]);
        assert!(help.contains("PolyForm Noncommercial") && help.contains("LICENSE-COMMERCIAL.md"), "{help}");
        assert_eq!(run(tmp.path(), &[command, "frobnicate"]).status.code(), Some(64));
        assert_eq!(run(tmp.path(), &[command]).status.code(), Some(64));
    }
    assert_eq!(run(tmp.path(), &["wrap", "join", "not-a-code"]).status.code(), Some(64));
    assert_eq!(run(tmp.path(), &["wrap", "run", "nobody"]).status.code(), Some(74));
    assert_eq!(run(tmp.path(), &["expose", "run", "../etc"]).status.code(), Some(64));
    // A unit file without starting anything, where systemd units exist.
    if cfg!(target_os = "linux") {
        let out = run(tmp.path(), &["wrap", "install", "nobody", "--no-start"]);
        assert_eq!(out.status.code(), Some(74), "nothing is installed for a channel that was never joined");
    }
}
