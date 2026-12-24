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

/// When the process started and the program it runs, as the system tells (Linux: `/proc`;
/// elsewhere `ps`). `None` if the process is gone or unreadable.
#[cfg(unix)]
pub fn identity_of(pid: i32) -> Option<(String, String)> {
    #[cfg(target_os = "linux")]
    {
        let stat = std::fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
        // Fields after the command name (which may hold spaces and brackets): starttime is the 20th after ")".
        let rest = stat.rsplit_once(')')?.1;
        let start = rest.split_whitespace().nth(19)?.to_string();
        let exe = std::fs::read_link(format!("/proc/{pid}/exe")).ok()?.to_string_lossy().into_owned();
        Some((start, exe))
    }
    #[cfg(not(target_os = "linux"))]
    {
        let out = std::process::Command::new("ps").args(["-o", "lstart=,comm=", "-p", &pid.to_string()]).output().ok()?;
        let text = String::from_utf8_lossy(&out.stdout).trim().to_string();
        if text.is_empty() {
            return None;
        }
        Some((text.clone(), text))
    }
}

/// Is the process behind `pid` really a channel process of this node? It runs the very program
/// this node runs and started no later than the lock file was last written (a pid that was
/// reused afterwards started later than that).
#[cfg(unix)]
fn is_our_child(pid: i32, lock_written: std::time::SystemTime) -> bool {
    #[cfg(target_os = "linux")]
    {
        let Some((start_ticks, exe)) = identity_of(pid) else { return false };
        let Ok(mine) = std::env::current_exe() else { return false };
        // The program may have been replaced since (an upgrade): compare the file names.
        let same_program = std::path::Path::new(&exe).file_name() == mine.file_name() || exe.trim_end_matches(" (deleted)") == mine.to_string_lossy();
        // Start time in clock ticks since boot, against the lock file's time since boot.
        let ticks_per_s = unsafe { libc::sysconf(libc::_SC_CLK_TCK) }.max(1) as u64;
        let boot = std::fs::read_to_string("/proc/uptime").ok().and_then(|u| u.split_whitespace().next().and_then(|s| s.parse::<f64>().ok()));
        let (Some(up), Ok(start)) = (boot, start_ticks.parse::<u64>()) else { return same_program };
        let started_s_ago = up - start as f64 / ticks_per_s as f64;
        let written_s_ago = std::time::SystemTime::now().duration_since(lock_written).map(|d| d.as_secs_f64()).unwrap_or(0.0);
        // It started before the lock was written (with some slack for the clock's grain).
        same_program && started_s_ago + 2.0 >= written_s_ago
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = lock_written;
        identity_of(pid).is_some_and(|(_, comm)| {
            let me = std::env::current_exe().ok().and_then(|p| p.file_name().map(|n| n.to_string_lossy().into_owned())).unwrap_or_default();
            comm.contains(&me)
        })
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
            if !is_our_child(pid, written) {
                continue;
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
