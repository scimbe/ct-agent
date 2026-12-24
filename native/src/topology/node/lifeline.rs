//! Two inherited descriptors between the node and each channel process.
//!
//! * **Lifeline** (fd 3): one pipe for all children. The node keeps the write end and never
//!   writes; every child keeps the read end open and a thread blocks on it. End of file means
//!   the node is gone, however it went (a kill with `SIGKILL` included, which no signal
//!   handler and no `PR_SET_PDEATHSIG` that follows the spawning thread can promise), and the
//!   child exits at once. This works the same on Linux and macOS.
//! * **Secrets** (fd 4): a pipe the node fills with the few secret settings of one child, and
//!   closes. They never appear on a command line, in the environment the child starts with,
//!   or in a file.
//!
//! Unix only. On Windows `ct-agent node run` does not start children (see `node::run`).

#[cfg(unix)]
mod imp {
    use std::fs::File;
    use std::io::{self, Read, Write};
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};

    use zeroize::Zeroizing;

    /// The descriptor numbers a child sees.
    pub const LIFELINE_FD: RawFd = 3;
    /// See module documentation.
    pub const SECRETS_FD: RawFd = 4;
    /// Environment variable that tells a child where its lifeline is.
    pub const ENV_LIFELINE: &str = "CT_NODE_LIFELINE_FD";
    /// Environment variable that tells a child where its secrets are.
    pub const ENV_SECRETS: &str = "CT_NODE_SECRETS_FD";
    /// A child whose node is gone ends with this status (sysexits `EX_OSERR`).
    pub const EXIT_PARENT_GONE: i32 = 71;
    /// The names a secrets pipe may carry. Anything else is refused on both ends.
    pub const SECRET_NAMES: &[&str] = &["CT_CHANNEL_HOLDER_KEY", "CT_CHANNEL_NOISE_KEY", "CT_CHANNEL_GRANT"];
    /// Most bytes a secrets pipe carries: one pipe buffer, so that writing never blocks.
    pub const MAX_SECRETS: usize = 4096;

    fn cvt(r: libc::c_int) -> io::Result<libc::c_int> {
        if r < 0 {
            Err(io::Error::last_os_error())
        } else {
            Ok(r)
        }
    }

    /// A pipe with both ends close-on-exec.
    pub fn pipe() -> io::Result<(OwnedFd, OwnedFd)> {
        let mut fds = [0 as libc::c_int; 2];
        // Where there is `pipe2` both ends are close-on-exec from the first instant: no process
        // forked at the same moment can inherit one. Elsewhere `pipe` and `fcntl` are two steps,
        // so creating takes the turn that forking takes too (`supervise::FD_TURN`).
        #[cfg(any(target_os = "linux", target_os = "android", target_os = "freebsd", target_os = "netbsd", target_os = "openbsd", target_os = "dragonfly"))]
        {
            // SAFETY: `fds` is a valid array of two ints, which is what pipe2(2) writes.
            cvt(unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_CLOEXEC) })?;
            // SAFETY: both numbers were just returned by pipe2(2) and nobody else owns them.
            Ok(unsafe { (OwnedFd::from_raw_fd(fds[0]), OwnedFd::from_raw_fd(fds[1])) })
        }
        #[cfg(not(any(target_os = "linux", target_os = "android", target_os = "freebsd", target_os = "netbsd", target_os = "openbsd", target_os = "dragonfly")))]
        {
            let _turn = crate::supervise::FD_TURN.lock().unwrap_or_else(|e| e.into_inner());
            // SAFETY: `fds` is a valid array of two ints, which is what pipe(2) writes.
            cvt(unsafe { libc::pipe(fds.as_mut_ptr()) })?;
            // SAFETY: both numbers were just returned by pipe(2) and nobody else owns them.
            let (r, w) = unsafe { (OwnedFd::from_raw_fd(fds[0]), OwnedFd::from_raw_fd(fds[1])) };
            for fd in [&r, &w] {
                // SAFETY: fcntl on a descriptor we own.
                cvt(unsafe { libc::fcntl(fd.as_raw_fd(), libc::F_SETFD, libc::FD_CLOEXEC) })?;
            }
            Ok((r, w))
        }
    }

    /// A copy of `fd` at a number of 10 or more, so that placing it at 3 or 4 in the child can
    /// never overwrite another source.
    fn high(fd: &OwnedFd) -> io::Result<OwnedFd> {
        // SAFETY: fcntl on a descriptor we own; the result is a new descriptor we then own.
        let n = cvt(unsafe { libc::fcntl(fd.as_raw_fd(), libc::F_DUPFD_CLOEXEC, 10) })?;
        // SAFETY: `n` is a fresh descriptor from fcntl.
        Ok(unsafe { OwnedFd::from_raw_fd(n) })
    }

    /// The node's half of the lifeline.
    pub struct Lifeline {
        read: OwnedFd,
        _write: OwnedFd,
    }

    impl Lifeline {
        /// Make the pipe. Keep the value alive as long as the children should live.
        pub fn new() -> io::Result<Self> {
            let (read, write) = pipe()?;
            Ok(Self { read: high(&read)?, _write: write })
        }

        /// The read end, for a spawn.
        pub fn reader(&self) -> &OwnedFd {
            &self.read
        }
    }

    /// Fill a secrets pipe and return its read end. `items` are `(name, value)`; a name outside
    /// [`SECRET_NAMES`] or more than [`MAX_SECRETS`] bytes is an error.
    pub fn secrets_pipe(items: &[(&str, &Zeroizing<String>)]) -> io::Result<OwnedFd> {
        let mut payload = Zeroizing::new(Vec::<u8>::new());
        for (name, value) in items {
            if !SECRET_NAMES.contains(name) || value.contains(['\n', '\0']) {
                return Err(io::Error::new(io::ErrorKind::InvalidInput, "a secret with a name or value the pipe does not carry"));
            }
            payload.extend_from_slice(name.as_bytes());
            payload.push(b'=');
            payload.extend_from_slice(value.as_bytes());
            payload.push(b'\n');
        }
        if payload.len() > MAX_SECRETS {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, "the secrets do not fit one pipe buffer"));
        }
        let (r, w) = pipe()?;
        let mut w = File::from(w);
        w.write_all(&payload)?;
        drop(w);
        high(&r)
    }

    /// Place the two descriptors at 3 and 4 in a command's child, and name them.
    ///
    /// # Safety of the hook
    /// The closure runs between fork and exec and only calls `dup2`, which is async-signal-safe.
    pub fn attach(command: &mut tokio::process::Command, lifeline: &OwnedFd, secrets: &OwnedFd) {
        let (l, s) = (lifeline.as_raw_fd(), secrets.as_raw_fd());
        command.env(ENV_LIFELINE, LIFELINE_FD.to_string()).env(ENV_SECRETS, SECRETS_FD.to_string());
        // SAFETY: see above; both numbers are open descriptors of this process (the caller keeps
        // the `OwnedFd`s alive until the spawn returned) and dup2 clears close-on-exec on the copy.
        unsafe {
            command.pre_exec(move || {
                if libc::dup2(l, LIFELINE_FD) < 0 || libc::dup2(s, SECRETS_FD) < 0 {
                    return Err(io::Error::last_os_error());
                }
                // The child holds keys too: no core file, and (where the system allows) not
                // readable by a debugger of the same user. The dump flag does not survive an exec.
                let zero = libc::rlimit { rlim_cur: 0, rlim_max: 0 };
                libc::setrlimit(libc::RLIMIT_CORE, &zero);
                #[cfg(target_os = "linux")]
                libc::prctl(libc::PR_SET_DUMPABLE, 0, 0, 0, 0);
                Ok(())
            });
        }
    }

    /// The child's half: end this process when the node's end of the lifeline closes. Returns
    /// `false` when the descriptor is not there (the child was not started by a node).
    pub fn watch(fd: RawFd) -> bool {
        // SAFETY: fcntl(F_GETFD) only reads the descriptor's flags.
        if unsafe { libc::fcntl(fd, libc::F_GETFD) } < 0 {
            return false;
        }
        // SAFETY: the node handed this descriptor to us for this purpose and nothing else uses it.
        let mut f = unsafe { File::from_raw_fd(fd) };
        let started = std::thread::Builder::new().name("node-lifeline".into()).spawn(move || {
            let mut b = [0u8; 1];
            loop {
                match f.read(&mut b) {
                    Ok(0) => break,
                    Ok(_) => continue,
                    Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                    Err(_) => break,
                }
            }
            eprintln!("ct-agent node: the node process is gone; this channel process ends");
            std::process::exit(EXIT_PARENT_GONE);
        });
        started.is_ok()
    }

    /// Read the secrets the node put on `fd`. Strict: only [`SECRET_NAMES`], one per line,
    /// at most [`MAX_SECRETS`] bytes.
    pub fn read_secrets(fd: RawFd) -> io::Result<Vec<(String, Zeroizing<String>)>> {
        // SAFETY: as in `watch`.
        let f = unsafe { File::from_raw_fd(fd) };
        let mut buf = Zeroizing::new(Vec::<u8>::new());
        f.take(MAX_SECRETS as u64 + 1).read_to_end(&mut buf)?;
        parse_secrets(&buf)
    }

    /// The parser behind [`read_secrets`].
    pub fn parse_secrets(buf: &[u8]) -> io::Result<Vec<(String, Zeroizing<String>)>> {
        let bad = |m: &'static str| io::Error::new(io::ErrorKind::InvalidData, m);
        if buf.len() > MAX_SECRETS {
            return Err(bad("secrets longer than the pipe carries"));
        }
        let text = std::str::from_utf8(buf).map_err(|_| bad("secrets are not text"))?;
        let mut out: Vec<(String, Zeroizing<String>)> = Vec::new();
        for line in text.split_terminator('\n') {
            let (name, value) = line.split_once('=').ok_or_else(|| bad("a secrets line without ="))?;
            if !SECRET_NAMES.contains(&name) || out.iter().any(|(n, _)| n == name) {
                return Err(bad("a secret name that is not allowed or appears twice"));
            }
            out.push((name.to_string(), Zeroizing::new(value.to_string())));
        }
        Ok(out)
    }
}

#[cfg(unix)]
pub use imp::*;

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use zeroize::Zeroizing;

    #[test]
    fn the_secrets_parser_is_strict() {
        assert!(parse_secrets(b"CT_CHANNEL_GRANT=ab\nCT_CHANNEL_NOISE_KEY=cd\n").is_ok());
        assert!(parse_secrets(b"PATH=/bin\n").is_err(), "a name outside the list");
        assert!(parse_secrets(b"CT_CHANNEL_GRANT=a\nCT_CHANNEL_GRANT=b\n").is_err(), "twice");
        assert!(parse_secrets(b"CT_CHANNEL_GRANT\n").is_err(), "no =");
        assert!(parse_secrets(&vec![b'a'; MAX_SECRETS + 1]).is_err(), "too long");
        assert!(parse_secrets(&[0xff, 0xfe]).is_err(), "not text");
    }

    #[test]
    fn the_pipe_refuses_what_it_does_not_carry() {
        let v = Zeroizing::new("x".to_string());
        assert!(secrets_pipe(&[("LD_PRELOAD", &v)]).is_err());
        let nl = Zeroizing::new("a\nb".to_string());
        assert!(secrets_pipe(&[("CT_CHANNEL_GRANT", &nl)]).is_err());
        let big = Zeroizing::new("a".repeat(MAX_SECRETS));
        assert!(secrets_pipe(&[("CT_CHANNEL_GRANT", &big)]).is_err());
    }

    /// The test binary, started again as a channel process stand-in. Only does anything when
    /// the variable is set; as an ordinary test it passes at once.
    #[test]
    fn helper_a_process_that_watches_its_lifeline() {
        if std::env::var_os("CT_TEST_LIFELINE_HELPER").is_none() {
            return;
        }
        let fd: i32 = std::env::var(ENV_LIFELINE).unwrap().parse().unwrap();
        assert!(watch(fd));
        std::thread::sleep(std::time::Duration::from_secs(60));
    }

    /// Acceptance: the children end with the parent, also when the parent is killed (here: the
    /// parent's end of the lifeline is closed, which is all a kill does to it).
    #[tokio::test]
    async fn a_child_ends_with_exit_71_when_the_node_end_of_the_lifeline_closes() {
        let life = crate::topology::node::lifeline::Lifeline::new().unwrap();
        let empty = Zeroizing::new(String::new());
        let secrets = secrets_pipe(&[("CT_CHANNEL_GRANT", &empty)]).unwrap();
        let exe = std::env::current_exe().unwrap();
        let mut cmd = tokio::process::Command::new(exe);
        cmd.args(["--exact", "topology::node::lifeline::tests::helper_a_process_that_watches_its_lifeline", "--nocapture", "--test-threads=1"]).env("CT_TEST_LIFELINE_HELPER", "1").kill_on_drop(true);
        attach(&mut cmd, life.reader(), &secrets);
        let mut child = cmd.spawn().unwrap();
        tokio::time::sleep(std::time::Duration::from_millis(700)).await;
        assert!(child.try_wait().unwrap().is_none(), "the child lives while the node does");
        drop(life);
        let status = tokio::time::timeout(std::time::Duration::from_secs(5), child.wait()).await.expect("the child ended with the node").unwrap();
        assert_eq!(status.code(), Some(EXIT_PARENT_GONE));
    }

    /// 29 of 3200 secrets pipes had their write end in a process forked at the same moment, which
    /// then never let the reader see the end. Every pipe must end for its reader at once.
    #[test]
    fn a_secrets_pipe_is_not_inherited_by_a_process_forked_at_the_same_moment() {
        use std::io::Read;
        use std::os::fd::AsRawFd;
        let stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let forker = {
            let stop = stop.clone();
            std::thread::spawn(move || {
                let mut kept = Vec::new();
                while !stop.load(std::sync::atomic::Ordering::Relaxed) {
                    std::thread::sleep(std::time::Duration::from_millis(1));
                    if kept.len() < 200 {
                        let spawned = {
                            let _turn = crate::supervise::FD_TURN.lock().unwrap_or_else(|e| e.into_inner());
                            std::process::Command::new("/bin/sh").args(["-c", "exec sleep 5"]).spawn()
                        };
                        if let Ok(c) = spawned {
                            kept.push(c);
                        }
                    }
                    kept.retain_mut(|c| c.try_wait().map(|s| s.is_none()).unwrap_or(false));
                }
                for mut c in kept {
                    let _ = c.kill();
                    let _ = c.wait();
                }
            })
        };
        let v = zeroize::Zeroizing::new("x".to_string());
        let mut leaked = 0;
        for _ in 0..1500 {
            let r = secrets_pipe(&[("CT_CHANNEL_GRANT", &v)]).unwrap();
            // SAFETY: fcntl on a descriptor we own: make reading not wait.
            unsafe { libc::fcntl(r.as_raw_fd(), libc::F_SETFL, libc::O_NONBLOCK) };
            let mut f = std::fs::File::from(r);
            let mut buf = Vec::new();
            let mut chunk = [0u8; 256];
            // A sibling that is between fork and exec holds a copy for a moment: wait that out.
            // One that never lets go (an inherited end) is still there a second later.
            let t0 = std::time::Instant::now();
            let end = loop {
                match f.read(&mut chunk) {
                    Ok(0) => break true,
                    Ok(n) => buf.extend_from_slice(&chunk[..n]),
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        if t0.elapsed() > std::time::Duration::from_secs(1) {
                            break false;
                        }
                        std::thread::sleep(std::time::Duration::from_millis(2));
                    }
                    Err(_) => break true,
                }
            };
            if !end {
                leaked += 1;
            }
        }
        stop.store(true, std::sync::atomic::Ordering::Relaxed);
        forker.join().unwrap();
        assert_eq!(leaked, 0, "the end of the pipe was held open by a sibling in {leaked} of 1500 pipes");
    }

    /// A channel process holds keys: its core file limit is zero whatever the node's was.
    #[test]
    fn a_channel_process_is_started_without_core_files() {
        // SAFETY: plain system calls on this test process's own limit.
        let mut r = libc::rlimit { rlim_cur: 0, rlim_max: 0 };
        unsafe { libc::getrlimit(libc::RLIMIT_CORE, &mut r) };
        if r.rlim_max == 0 {
            return; // nothing to show: the system allows no core files here
        }
        let raised = libc::rlimit { rlim_cur: r.rlim_max.min(1 << 20), rlim_max: r.rlim_max };
        // SAFETY: as above.
        unsafe { libc::setrlimit(libc::RLIMIT_CORE, &raised) };
        let (lr, _lw) = pipe().unwrap();
        let v = zeroize::Zeroizing::new("x".to_string());
        let s = secrets_pipe(&[("CT_CHANNEL_GRANT", &v)]).unwrap();
        let mut tc = tokio::process::Command::new("/bin/sh");
        tc.args(["-c", "ulimit -c"]).stdout(std::process::Stdio::piped());
        attach(&mut tc, &lr, &s);
        let out = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap().block_on(async { tc.output().await.unwrap() });
        // SAFETY: put this process's limit back.
        unsafe { libc::setrlimit(libc::RLIMIT_CORE, &r) };
        assert_eq!(String::from_utf8_lossy(&out.stdout).trim(), "0");
    }
}
