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
