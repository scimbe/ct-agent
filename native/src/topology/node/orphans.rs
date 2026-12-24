//! Processes an earlier run of the node left behind.
//!
//! With the lifeline a channel process ends when its node does, so this should find nothing;
//! it is the second line for a process that did not (a build without the lifeline, a stuck
//! process). **The locks are the truth**: a lock file whose lock is held has a living holder;
//! the pid in the file names it. The window for a wrong pid is the time between a child taking
//! its lock and writing its pid, and a pid of an unrelated process reused at exactly that time.

use std::fs::File;
use std::io::Read;
use std::time::Duration;

use super::state::Dir;

/// Take the lock of a channel, if nobody holds it.
pub fn try_lock_file(path: &std::path::Path) -> std::io::Result<Option<File>> {
    let f = std::fs::OpenOptions::new().read(true).write(true).create(true).truncate(false).open(path)?;
    match f.try_lock() {
        Ok(()) => Ok(Some(f)),
        Err(std::fs::TryLockError::WouldBlock) => Ok(None),
        Err(std::fs::TryLockError::Error(e)) => Err(e),
    }
}

/// What is known of a process, from the system: how long ago it started and the full path of
/// its program. `None` where the system does not tell.
#[cfg(unix)]
fn facts_of(pid: i32) -> (Option<f64>, Option<String>) {
    #[cfg(target_os = "linux")]
    {
        let stat = std::fs::read_to_string(format!("/proc/{pid}/stat")).ok();
        // Fields after the command name (which may hold spaces and brackets): starttime is the 20th after ")".
        let start_ticks = stat.as_deref().and_then(|s| s.rsplit_once(')')).and_then(|(_, rest)| rest.split_whitespace().nth(19).map(str::to_string)).and_then(|t| t.parse::<u64>().ok());
        // SAFETY: sysconf only reads a system constant.
        let ticks_per_s = unsafe { libc::sysconf(libc::_SC_CLK_TCK) }.max(1) as f64;
        let up = std::fs::read_to_string("/proc/uptime").ok().and_then(|u| u.split_whitespace().next().and_then(|s| s.parse::<f64>().ok()));
        let ago = start_ticks.zip(up).map(|(t, up)| up - t as f64 / ticks_per_s);
        let exe = std::fs::read_link(format!("/proc/{pid}/exe")).ok().map(|p| p.to_string_lossy().into_owned());
        (ago, exe)
    }
    #[cfg(not(target_os = "linux"))]
    {
        let ps = |what: &str| std::process::Command::new("ps").args(["-o", what, "-p", &pid.to_string()]).output().ok().map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string()).filter(|s| !s.is_empty());
        let ago = ps("etime=").and_then(|e| parse_etime(&e));
        (ago, ps("comm="))
    }
}

/// `[[dd-]hh:]mm:ss` of `ps -o etime` in seconds.
#[cfg(any(test, not(target_os = "linux")))]
fn parse_etime(s: &str) -> Option<f64> {
    let (days, rest) = match s.split_once('-') {
        Some((d, r)) => (d.parse::<u64>().ok()?, r),
        None => (0, s),
    };
    let mut secs = 0u64;
    let parts: Vec<&str> = rest.split(':').collect();
    if parts.len() > 3 || parts.is_empty() {
        return None;
    }
    for p in parts {
        secs = secs * 60 + p.parse::<u64>().ok()?;
    }
    Some((days * 86_400 + secs) as f64)
}

/// What the checks say about the pid in a lock file.
#[derive(Debug, PartialEq, Eq)]
pub enum Verdict {
    /// A process of this program that started before the lock file was written.
    Ours,
    /// Something else (another program, or started after the file was written: a reused pid).
    NotOurs,
    /// It cannot be told; nothing is killed, the person is told.
    Unverified(String),
}

/// The judgement, pure so that a test gives it the facts. `written_ago` is how long ago the lock
/// file was written (`None`: it is dated in the future, which no honest file is).
pub fn judge(started_ago: Option<f64>, exe: Option<&str>, me: &std::path::Path, written_ago: Option<f64>) -> Verdict {
    let Some(written_ago) = written_ago else { return Verdict::Unverified("the lock file is dated in the future".into()) };
    let (Some(started_ago), Some(exe)) = (started_ago, exe) else { return Verdict::Unverified("the system does not say when the process started or what it runs".into()) };
    // A program replaced on disk since it started reads "... (deleted)" on Linux.
    if std::path::Path::new(exe.trim_end_matches(" (deleted)")) != me {
        return Verdict::NotOurs;
    }
    // It started before the file was written (some slack for the clock's grain).
    if started_ago + 2.0 < written_ago {
        return Verdict::NotOurs;
    }
    Verdict::Ours
}

#[cfg(unix)]
fn verdict_for(pid: i32, lock_written: std::time::SystemTime) -> Verdict {
    let written_ago = std::time::SystemTime::now().duration_since(lock_written).ok().map(|d| d.as_secs_f64());
    let (ago, exe) = facts_of(pid);
    match std::env::current_exe() {
        Ok(me) => judge(ago, exe.as_deref(), &me, written_ago),
        Err(_) => Verdict::Unverified("this program's own path is unknown".into()),
    }
}

fn pid_in(path: &std::path::Path) -> Option<i32> {
    let mut s = String::new();
    File::open(path).ok()?.take(32).read_to_string(&mut s).ok()?;
    s.trim().parse::<i32>().ok().filter(|p| *p > 1)
}

async fn wait_free(path: &std::path::Path, total: Duration) -> bool {
    let step = Duration::from_millis(50);
    let mut waited = Duration::ZERO;
    while waited < total {
        if matches!(try_lock_file(path), Ok(Some(_))) {
            return true;
        }
        tokio::time::sleep(step).await;
        waited += step;
    }
    false
}

/// End every holder of a channel lock under `dir`. Returns how many were ended.
pub async fn reap(dir: &Dir) -> usize {
    let Ok(rd) = std::fs::read_dir(dir.root().join("locks")) else { return 0 };
    let mut ended = 0;
    for entry in rd.flatten() {
        let path = entry.path();
        if path.extension().and_then(|e| e.to_str()) != Some("lock") {
            continue;
        }
        match try_lock_file(&path) {
            Ok(Some(_)) => continue, // nobody holds it
            Ok(None) => {}
            Err(_) => continue,
        }
        #[cfg(unix)]
        if let Some(pid) = pid_in(&path) {
            // The pid in the file is only a claim: kill nothing that is not this node's own child.
            let written = std::fs::metadata(&path).and_then(|m| m.modified()).unwrap_or_else(|_| std::time::SystemTime::now());
            match verdict_for(pid, written) {
                Verdict::Ours => {}
                Verdict::NotOurs => continue,
                Verdict::Unverified(why) => {
                    eprintln!("ct-agent node: process {pid} holds a channel lock but is not ended: {why}; end it yourself if it is a leftover of this node");
                    continue;
                }
            }
            // SAFETY: kill(2) with a pid read from our own lock file and a plain signal.
            unsafe { libc::kill(pid, libc::SIGTERM) };
            if !wait_free(&path, Duration::from_secs(3)).await {
                // SAFETY: as above.
                unsafe { libc::kill(pid, libc::SIGKILL) };
                wait_free(&path, Duration::from_secs(3)).await;
            }
            ended += 1;
        }
    }
    ended
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;

    #[test]
    fn a_held_lock_cannot_be_taken_twice() {
        let t = tempfile::tempdir().unwrap();
        let p = t.path().join("a.lock");
        let first = try_lock_file(&p).unwrap().expect("free");
        assert!(try_lock_file(&p).unwrap().is_none(), "one process per channel id");
        drop(first);
        assert!(try_lock_file(&p).unwrap().is_some(), "free again when the holder is gone");
    }

    /// The test binary as a stand-in for a channel process that outlived its node: it takes
    /// the lock, writes its pid and waits.
    #[test]
    fn helper_a_process_that_holds_a_channel_lock() {
        let Some(path) = std::env::var_os("CT_TEST_LOCK_HELPER") else { return };
        use std::io::Write;
        let f = try_lock_file(std::path::Path::new(&path)).unwrap().expect("free");
        let mut w = &f;
        write!(w, "{}", std::process::id()).unwrap();
        w.flush().unwrap();
        std::thread::sleep(std::time::Duration::from_secs(60));
    }

    /// The pid in a lock file is a claim. A process that holds the lock but is not this program
    /// (the pid was reused, or the file was written by someone else) is left alone.
    #[test]
    fn the_judgement_of_a_pid_in_a_lock_file() {
        let me = std::path::Path::new("/opt/ct-agent");
        assert_eq!(judge(Some(100.0), Some("/opt/ct-agent"), me, Some(50.0)), Verdict::Ours);
        assert_eq!(judge(Some(100.0), Some("/opt/ct-agent (deleted)"), me, Some(50.0)), Verdict::Ours);
        assert_eq!(judge(Some(100.0), Some("/usr/bin/other"), me, Some(50.0)), Verdict::NotOurs, "another program");
        assert_eq!(judge(Some(100.0), Some("/elsewhere/ct-agent"), me, Some(50.0)), Verdict::NotOurs, "the full path counts, not the name");
        assert_eq!(judge(Some(10.0), Some("/opt/ct-agent"), me, Some(50.0)), Verdict::NotOurs, "started after the file was written");
        assert!(matches!(judge(Some(100.0), Some("/opt/ct-agent"), me, None), Verdict::Unverified(_)), "a file from the future");
        assert!(matches!(judge(None, Some("/opt/ct-agent"), me, Some(5.0)), Verdict::Unverified(_)));
        assert!(matches!(judge(Some(1.0), None, me, Some(5.0)), Verdict::Unverified(_)));
    }

    #[test]
    fn the_elapsed_time_of_ps_is_read() {
        assert_eq!(parse_etime("05:07"), Some(307.0));
        assert_eq!(parse_etime("01:02:03"), Some(3723.0));
        assert_eq!(parse_etime("2-00:00:01"), Some(172_801.0));
        assert_eq!(parse_etime("x"), None);
    }

    /// A lock file dated in the future is invalid: its pid is not trusted, nothing is ended.
    #[tokio::test]
    async fn reap_does_not_trust_a_lock_file_from_the_future() {
        let t = tempfile::tempdir().unwrap();
        let dir = Dir::new(t.path().join("node"));
        dir.ensure().unwrap();
        let lock = dir.channel_lock_path("dd");
        let mut child = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", "topology::node::orphans::tests::helper_a_process_that_holds_a_channel_lock", "--nocapture", "--test-threads=1"])
            .env("CT_TEST_LOCK_HELPER", &lock)
            .spawn()
            .unwrap();
        for _ in 0..200 {
            if try_lock_file(&lock).map(|l| l.is_none()).unwrap_or(false) && pid_in(&lock) == Some(child.id() as i32) {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        }
        let f = std::fs::OpenOptions::new().write(true).open(&lock).unwrap();
        f.set_modified(std::time::SystemTime::now() + std::time::Duration::from_secs(3600)).unwrap();
        assert_eq!(reap(&dir).await, 0, "not ended on the word of a file from the future");
        assert!(child.try_wait().unwrap().is_none());
        child.kill().unwrap();
        child.wait().unwrap();
    }

    #[tokio::test]
    async fn reap_leaves_alone_a_process_that_is_not_our_child() {
        let t = tempfile::tempdir().unwrap();
        let dir = Dir::new(t.path().join("node"));
        dir.ensure().unwrap();
        let lock = dir.channel_lock_path("cc");
        // A shell holds the lock (through its own descriptor) and its pid is in the file.
        let mut other = std::process::Command::new("/bin/sh")
            .args(["-c", "exec 9<>\"$1\"; echo $$ > \"$1\"; exec sleep 30", "sh"])
            .arg(&lock)
            .spawn()
            .unwrap();
        // The lock is taken by flock below on behalf of that pid: use our own handle to hold it.
        let held = try_lock_file(&lock).unwrap().expect("free");
        for _ in 0..100 {
            if pid_in(&lock) == Some(other.id() as i32) {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }
        assert_eq!(pid_in(&lock), Some(other.id() as i32));
        let n = reap(&dir).await;
        assert_eq!(n, 0, "nothing of ours was found");
        assert!(other.try_wait().unwrap().is_none(), "the stranger is still alive");
        drop(held);
        other.kill().unwrap();
        other.wait().unwrap();
    }

    #[tokio::test]
    async fn reap_ends_a_process_that_holds_a_lock_and_only_that() {
        let t = tempfile::tempdir().unwrap();
        let dir = Dir::new(t.path().join("node"));
        dir.ensure().unwrap();
        let lock = dir.channel_lock_path("aa");
        let mut child = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", "topology::node::orphans::tests::helper_a_process_that_holds_a_channel_lock", "--nocapture", "--test-threads=1"])
            .env("CT_TEST_LOCK_HELPER", &lock)
            .spawn()
            .unwrap();
        // It has the lock and its pid is in the file.
        for _ in 0..100 {
            if try_lock_file(&lock).map(|l| l.is_none()).unwrap_or(false) && pid_in(&lock).is_some() {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        }
        assert_eq!(pid_in(&lock), Some(child.id() as i32));
        // A free lock file next to it is not touched.
        std::fs::write(dir.channel_lock_path("bb"), b"1").unwrap();
        let n = reap(&dir).await;
        assert_eq!(n, 1);
        let status = child.wait().unwrap();
        assert!(!status.success(), "it was ended by a signal");
        assert!(try_lock_file(&lock).unwrap().is_some());
    }
}
