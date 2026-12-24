//! Process supervision shared by `ct-agent-supervisor` (#331) and `ct-agent node`: run one child,
//! tee its stderr, classify why it ended, and the backoff constants of a restart loop.
//!
//! Moved out of the supervisor binary without a change of behaviour: the binary calls these
//! functions and prints the same lines as before. Policy that only the node needs (what exit
//! 75 or 1 mean, lease deadlines) lives in `topology::node`, not here.

use std::collections::VecDeque;
use std::process::Stdio;
use std::time::Duration;

use crate::channel_run::OWN_GRANT_ENDED_EXIT;
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader};
use tokio::process::Command;

/// The turn creating a close-on-exec descriptor and forking a child take (see `lifeline::pipe`).
pub static FD_TURN: std::sync::Mutex<()> = std::sync::Mutex::new(());

/// Why a supervised child exited -- the whole point of this binary: turn "it died" into
/// "here is why," using only externally observable signals (exit status, captured stderr).
#[derive(Debug, Clone, serde::Serialize)]
#[serde(tag = "kind", content = "detail")]
pub enum CrashReason {
    /// Killed by a signal (OOM killer, `docker stop`, `kill -9`, a native crash like SIGSEGV).
    Signal(i32),
    /// A Rust panic — the ring buffer contained a `panicked at` line from the default panic
    /// hook. Carries that line (truncated) as the detail.
    Panic(String),
    /// Exited on its own with a non-zero code and no panic line captured (e.g. one of
    /// `main.rs`/`channel_run.rs`'s `std::process::exit(1)` call sites).
    CleanExit(i32),
    /// Exited 0 — not a crash, but still recorded so "why did it stop" has an answer even for
    /// a deliberate clean shutdown (e.g. a one-shot `--call-service` invocation finishing).
    CleanExitOk,
    /// ct-agent#308: exited with `OWN_GRANT_ENDED_EXIT` (77) -- the child's own channel grant
    /// expired or was revoked. The grant is read once per process, so a restart cannot help.
    GrantEnded,
}

impl std::fmt::Display for CrashReason {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            CrashReason::Signal(n) => write!(f, "killed by signal {n}"),
            CrashReason::Panic(msg) => write!(f, "panic: {msg}"),
            CrashReason::CleanExit(code) => write!(f, "clean exit code {code}"),
            CrashReason::CleanExitOk => write!(f, "exited 0"),
            CrashReason::GrantEnded => write!(f, "own channel grant ended (exit code {OWN_GRANT_ENDED_EXIT})"),
        }
    }
}

/// The status the supervisor itself ends with instead of restarting the child, if any
/// (ct-agent#308): a child whose own channel grant ended would only be refused again, every
/// restart, so the supervisor stops and passes the status on to whatever supervises it.
pub fn final_status(reason: &CrashReason) -> Option<i32> {
    matches!(reason, CrashReason::GrantEnded).then_some(OWN_GRANT_ENDED_EXIT)
}

/// How many trailing stderr lines to keep in the ring buffer used to detect a panic line —
/// generous enough to catch a multi-line panic message (location + payload) even if other
/// diagnostic output interleaves, without buffering the child's entire (potentially unbounded)
/// stderr history.
pub const STDERR_RING_LINES: usize = 50;
/// A child that ran at least this long before exiting is treated as "was healthy, then died"
/// rather than "part of a crash loop" — its exit resets the backoff to `BASE_DELAY` so a
/// single isolated crash after hours of healthy operation doesn't inherit whatever backoff a
/// PRIOR crash loop had built up.
pub const HEALTHY_UPTIME_THRESHOLD: Duration = Duration::from_secs(60);
pub const BASE_DELAY: Duration = Duration::from_secs(1);
pub const MAX_DELAY: Duration = Duration::from_secs(60);
/// A stderr "line" longer than this is forwarded and kept in pieces; nothing buffers
/// an unterminated line without bound.
pub const STDERR_MAX_LINE: usize = 16 * 1024;
/// How long the child gets to exit on its own after a forwarded SIGTERM/SIGINT.
pub const SHUTDOWN_GRACE: Duration = Duration::from_secs(10);

/// How one supervised run ended.
pub enum RunEnd {
    Exited(CrashReason),
    /// The supervisor itself was asked to stop; the child was stopped with it.
    Stopped,
}

/// Spawn `bin args...` once, stream its stderr through to our own stderr while also keeping a
/// bounded ring buffer of the trailing lines (to detect a panic line), pass its stdout through
/// unchanged (existing log pipelines that read a supervised `ct-agent`'s stdout keep working
/// unmodified), and classify why it exited once it does.
pub async fn run_once<W>(
    bin: &str,
    args: &[String],
    stderr_out: W,
    stop: impl std::future::Future<Output = ()>,
) -> std::io::Result<RunEnd>
where
    W: AsyncWrite + Unpin + Send + 'static,
{
    run_once_with(bin, args, |_| {}, stderr_out, stop).await
}

/// [`run_once`] with a hook that may adjust the command (environment, descriptors, working
/// directory) before it is spawned. The hook runs after the fixed settings below, so it cannot
/// undo the piped stderr or `kill_on_drop`; the node uses it, the supervisor binary does not.
pub async fn run_once_with<W>(
    bin: &str,
    args: &[String],
    configure: impl FnOnce(&mut Command),
    stderr_out: W,
    stop: impl std::future::Future<Output = ()>,
) -> std::io::Result<RunEnd>
where
    W: AsyncWrite + Unpin + Send + 'static,
{
    let mut command = Command::new(bin);
    command
        .args(args)
        .stdout(Stdio::inherit())
        .stderr(Stdio::piped())
        // If the supervisor ever unwinds out of here, the child must not live on as an
        // orphan that a restarted supervisor would then run a second copy next to.
        .kill_on_drop(true);
    configure(&mut command);
    // A descriptor created by `pipe` + `fcntl` (where there is no `pipe2`) must not be inherited by
    // a process forked in between: creating and forking take turns.
    let mut child = {
        let _turn = FD_TURN.lock().unwrap_or_else(|e| e.into_inner());
        command.spawn()?
    };

    // `.stderr(Stdio::piped())` above guarantees the handle; an absent one is
    // reported as a spawn error rather than panicking the supervisor (ct-agent#176).
    let stderr = child.stderr.take().ok_or_else(|| std::io::Error::other("child stderr was not piped"))?;
    let pump = tokio::spawn(pump_stderr(stderr, stderr_out));

    tokio::pin!(stop);
    let status = tokio::select! {
        status = child.wait() => status?,
        _ = &mut stop => {
            #[cfg(unix)]
            if let Some(pid) = child.id() {
                // Forward the stop as a graceful SIGTERM; the agent gets SHUTDOWN_GRACE.
                unsafe {
                    libc::kill(pid as libc::pid_t, libc::SIGTERM);
                }
            }
            if tokio::time::timeout(SHUTDOWN_GRACE, child.wait()).await.is_err() {
                let _ = child.kill().await;
            }
            pump.abort();
            return Ok(RunEnd::Stopped);
        }
    };
    // The pump ends at EOF, i.e. once every writer of the pipe is gone; a grandchild that
    // inherited it must not keep the supervisor from restarting.
    let ring = match tokio::time::timeout(Duration::from_secs(2), pump).await {
        Ok(Ok(ring)) => ring,
        _ => VecDeque::new(),
    };
    #[cfg(unix)]
    let signal = {
        use std::os::unix::process::ExitStatusExt;
        status.signal()
    };
    #[cfg(not(unix))]
    let signal: Option<i32> = None;
    Ok(RunEnd::Exited(classify_exit(signal, status.code(), &ring)))
}

/// Tee the child's stderr: forward every byte unchanged to `out` (so a caller tailing the
/// supervisor's stderr sees exactly what the child printed) while keeping the trailing
/// [`STDERR_RING_LINES`] lines for post-mortem classification. Reads raw bytes, so non-UTF-8
/// output cannot end the drain -- a stopped drain lets the pipe fill and blocks the child on
/// its next write to stderr, forever.
pub async fn pump_stderr<R, W>(stderr: R, mut out: W) -> VecDeque<String>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let mut ring: VecDeque<String> = VecDeque::with_capacity(STDERR_RING_LINES);
    let mut reader = BufReader::new(stderr);
    let mut line = Vec::with_capacity(256);
    loop {
        line.clear();
        match (&mut reader).take(STDERR_MAX_LINE as u64).read_until(b'\n', &mut line).await {
            Ok(0) => break,
            Ok(_) => {}
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(_) => {
                // Keep the pipe drained even if line framing fails.
                let _ = tokio::io::copy(&mut reader, &mut out).await;
                break;
            }
        }
        let _ = out.write_all(&line).await;
        if ring.len() >= STDERR_RING_LINES {
            ring.pop_front();
        }
        let text = line.strip_suffix(b"\n").unwrap_or(&line);
        ring.push_back(String::from_utf8_lossy(text).into_owned());
    }
    let _ = out.flush().await;
    ring
}

/// Pure classification core (no process I/O), so the exit-status logic is unit-testable
/// without actually spawning a child. `signal`/`code` mirror
/// `std::process::ExitStatus::signal()`/`code()`'s Unix semantics (exactly one of them is
/// meaningfully `Some` for a real exit status; a signal takes priority when both could be read,
/// matching the OS's own "this process did not choose its exit" semantics).
pub fn classify_exit(signal: Option<i32>, code: Option<i32>, stderr_ring: &VecDeque<String>) -> CrashReason {
    if let Some(sig) = signal {
        return CrashReason::Signal(sig);
    }
    let code = code.unwrap_or(-1);
    if code == 0 {
        return CrashReason::CleanExitOk;
    }
    // Before the panic scan: the child chose this status itself (a panic exits 101), whatever
    // an earlier stderr line may have quoted.
    if code == OWN_GRANT_ENDED_EXIT {
        return CrashReason::GrantEnded;
    }
    if let Some(panic_line) = stderr_ring.iter().rev().find(|l| l.contains("panicked at")) {
        const MAX_LEN: usize = 300;
        // A byte-index slice on a &str panics unless the index falls on a UTF-8
        // character boundary -- and a panic payload is arbitrary program output
        // (a path, a Display impl, anything), so it can easily contain a
        // multi-byte character straddling MAX_LEN. Walking back to the nearest
        // valid boundary avoids the supervisor itself panicking while trying to
        // report a panic -- exactly the failure mode this binary exists to survive.
        let mut end = MAX_LEN.min(panic_line.len());
        while end > 0 && !panic_line.is_char_boundary(end) {
            end -= 1;
        }
        let truncated = &panic_line[..end];
        return CrashReason::Panic(truncated.to_string());
    }
    CrashReason::CleanExit(code)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Instant;

    #[tokio::test]
    async fn non_utf8_stderr_does_not_stop_the_drain_or_wedge_the_child() {
        // An invalid byte, then far more than a pipe buffer: a drain that stops at the first
        // invalid line leaves the child blocked on its stderr write forever.
        let args = vec![
            "-c".to_string(),
            "printf '\\377\\n' >&2; head -c 300000 /dev/zero | tr '\\0' e >&2; echo >&2; echo 'panicked at x' >&2; exit 3"
                .to_string(),
        ];
        let end = tokio::time::timeout(
            Duration::from_secs(10),
            run_once("sh", &args, tokio::io::sink(), std::future::pending()),
        )
        .await
        .expect("the child finished: its stderr was drained to the end")
        .unwrap();
        match end {
            RunEnd::Exited(CrashReason::Panic(p)) => assert!(p.contains("panicked at x"), "{p}"),
            RunEnd::Exited(other) => panic!("expected the trailing panic line to classify, got {other}"),
            RunEnd::Stopped => panic!("not stopped"),
        }
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn a_stop_is_forwarded_to_the_child_and_ends_the_run() {
        let args = vec!["-c".to_string(), "trap 'exit 7' TERM; sleep 30 & wait".to_string()];
        let stop = tokio::time::sleep(Duration::from_millis(200));
        let start = Instant::now();
        let end = run_once("sh", &args, tokio::io::sink(), stop).await.unwrap();
        assert!(matches!(end, RunEnd::Stopped));
        assert!(start.elapsed() < SHUTDOWN_GRACE, "the child exited on the forwarded SIGTERM");
    }

    fn ring(lines: &[&str]) -> VecDeque<String> {
        lines.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn a_signal_takes_priority_and_is_classified_regardless_of_stderr_content() {
        let r = classify_exit(Some(9), None, &ring(&["some unrelated log line"]));
        assert!(matches!(r, CrashReason::Signal(9)));
        assert_eq!(r.to_string(), "killed by signal 9");
    }

    #[test]
    fn exit_zero_is_a_clean_exit_ok_even_with_no_stderr() {
        let r = classify_exit(None, Some(0), &ring(&[]));
        assert!(matches!(r, CrashReason::CleanExitOk));
    }

    #[test]
    fn a_nonzero_exit_with_a_panic_line_is_classified_as_a_panic() {
        let r = classify_exit(
            None,
            Some(101), // Rust's standard panic exit code
            &ring(&[
                "ct-agent channel: normal log line",
                "thread 'main' panicked at src/channel_run.rs:123:45:\nindex out of bounds",
            ]),
        );
        match r {
            CrashReason::Panic(msg) => assert!(msg.contains("panicked at"), "got {msg:?}"),
            other => panic!("expected Panic, got {other:?}"),
        }
    }

    #[test]
    fn the_most_recent_panic_line_wins_when_multiple_are_in_the_ring() {
        // A crash-looping process's ring could plausibly contain more than one panic line
        // (from a PRIOR run's tail, if the ring wasn't fully cleared) -- the most recent one
        // is the one that actually explains THIS exit.
        let r = classify_exit(
            None,
            Some(101),
            &ring(&["thread 'main' panicked at old.rs:1:1: stale", "thread 'main' panicked at new.rs:2:2: current"]),
        );
        match r {
            CrashReason::Panic(msg) => assert!(msg.contains("new.rs"), "expected the most recent panic, got {msg:?}"),
            other => panic!("expected Panic, got {other:?}"),
        }
    }

    #[test]
    fn a_nonzero_exit_with_no_panic_line_is_a_clean_exit_code() {
        let r = classify_exit(None, Some(1), &ring(&["ct-agent: some other error, not a panic"]));
        assert!(matches!(r, CrashReason::CleanExit(1)));
    }

    #[test]
    fn a_long_panic_line_is_truncated_not_unbounded() {
        let long_line = format!("thread 'main' panicked at {}", "x".repeat(1000));
        let r = classify_exit(None, Some(101), &ring(&[&long_line]));
        match r {
            CrashReason::Panic(msg) => assert!(msg.len() <= 300, "expected truncation, got len {}", msg.len()),
            other => panic!("expected Panic, got {other:?}"),
        }
    }

    /// A panic payload is arbitrary program output -- a path, a Display impl, anything
    /// -- and can contain multi-byte UTF-8 characters. `MAX_LEN` (300) must never land
    /// mid-character: a byte-index slice on a &str panics unless the index falls on a
    /// character boundary. Constructs a line where byte offset 300 falls INSIDE a 3-byte
    /// '中' character (299 ASCII bytes, then '中' spans bytes 299..302) -- the classifier
    /// itself must not panic while classifying a crash.
    #[test]
    fn truncation_never_lands_mid_character_even_when_max_len_would_split_one() {
        let head = "thread 'main' panicked at ".to_string();
        // Pad so '中' (a 3-byte character) starts exactly one byte before MAX_LEN
        // (300) -- its middle byte then sits AT byte 300, which is provably not a
        // char boundary, regardless of how long the fixed head text is.
        let pad_len = 299 - head.len();
        let long_line = format!("{head}{}中{}", "x".repeat(pad_len), "y".repeat(50));
        assert!(!long_line.is_char_boundary(300), "test setup: byte 300 must NOT be a char boundary");
        let r = classify_exit(None, Some(101), &ring(&[&long_line]));
        match r {
            CrashReason::Panic(msg) => {
                assert!(msg.len() <= 300, "expected truncation at or before 300 bytes, got len {}", msg.len());
            }
            other => panic!("expected Panic, got {other:?}"),
        }
    }

    #[test]
    fn exit_77_is_final_and_wins_over_a_quoted_panic_line_308() {
        // The child chose 77 itself: an earlier stderr line that merely quotes a panic must not
        // turn it into a restartable crash.
        let r = classify_exit(None, Some(77), &ring(&["log: a peer reported 'panicked at x.rs:1:1'"]));
        assert!(matches!(r, CrashReason::GrantEnded), "{r}");
        assert_eq!(final_status(&r), Some(77));
        assert!(r.to_string().contains("grant ended"), "{r}");
        for restarted in [
            classify_exit(None, Some(1), &ring(&[])),
            classify_exit(None, Some(0), &ring(&[])),
            classify_exit(Some(9), None, &ring(&[])),
            classify_exit(None, Some(101), &ring(&["thread 'main' panicked at x.rs:1:1"])),
        ] {
            assert_eq!(final_status(&restarted), None, "{restarted} is restarted as before");
        }
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn a_child_that_exits_77_ends_the_supervision_308() {
        let args = vec![
            "-c".to_string(),
            "echo 'ct-agent channel: the channel grant expired' >&2; exit 77".to_string(),
        ];
        let end = tokio::time::timeout(
            Duration::from_secs(10),
            run_once("sh", &args, tokio::io::sink(), std::future::pending()),
        )
        .await
        .expect("the child exits")
        .unwrap();
        match end {
            RunEnd::Exited(reason) => assert_eq!(final_status(&reason), Some(77), "{reason}"),
            RunEnd::Stopped => panic!("not stopped"),
        }
    }

    #[test]
    fn no_code_and_no_signal_degrades_to_clean_exit_negative_one_not_a_panic() {
        // Defensive: on a platform/edge-case where neither is populated, this must not panic
        // the SUPERVISOR itself -- degrade to a sentinel rather than unwrap.
        let r = classify_exit(None, None, &ring(&[]));
        assert!(matches!(r, CrashReason::CleanExit(-1)));
    }

}
