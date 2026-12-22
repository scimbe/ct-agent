//! Reconnect backoff (issue #5 / P1.2b).
//!
//! When the Agent's Edge connection drops, it re-dials and re-registers rather
//! than dying. [`Backoff`] paces those attempts: delays grow exponentially from
//! `base`, cap at `max`, and `next_delay` yields `None` once `max_attempts` is
//! reached — so the caller gives up cleanly with a clear error instead of
//! busy-looping forever. Pure and deterministic (no clock), so it is fully
//! unit-testable; the serve loop supplies the actual sleeping.

use std::time::Duration;

use tokio::time::Instant;

/// The QUIC application close code the edge sends to every agent connection when it shuts down
/// on purpose (SIGTERM): "this edge is restarting and will be back shortly -- reconnect now".
///
/// scimbe/CADS-Tunnel#1192. The ct-common revision this crate pins does not export the
/// constant (the edge side lives in `ct_edge::shutdown`, which is only a dev-dependency here),
/// so it is defined locally; the value is part of the edge's documented contract. The edge
/// closes only its agent-tunnel endpoint with it -- the channel broker and relay endpoints keep
/// their existing close codes -- so the tunnel reconnect loop is the only consumer.
pub const EDGE_RESTARTING_CLOSE_CODE: u32 = 4001;

/// How long after an announced edge restart [`ReconnectPolicy`] retries at the short fixed
/// interval [`EDGE_RESTART_RETRY`] before it falls back to the exponential backoff. The new
/// edge needs a few seconds to start (CA load, PoW setup, hostname rehydration), so early
/// attempts fail; they must not escalate the backoff.
pub const EDGE_RESTART_WINDOW: Duration = Duration::from_secs(120);

/// The retry interval inside the restart window, before jitter.
pub const EDGE_RESTART_RETRY: Duration = Duration::from_secs(1);

/// The restart window's jitter: the interval is spread uniformly over +-30 %, so the agents the
/// edge closed in the same instant do not come back in lockstep.
pub const EDGE_RESTART_JITTER: f64 = 0.3;

/// Whether a QUIC connection was closed by an edge that announced its restart
/// ([`EDGE_RESTARTING_CLOSE_CODE`]). Keys on the application close code only; the reason bytes
/// are informational. Every other close (code 0: admission failed, key repinned, key policy)
/// and every idle timeout or transport error is `false` and keeps its meaning.
pub fn is_edge_restart_close(reason: &quinn::ConnectionError) -> bool {
    matches!(
        reason,
        quinn::ConnectionError::ApplicationClosed(close)
            if u64::from(close.error_code) == u64::from(EDGE_RESTARTING_CLOSE_CODE)
    )
}

/// The wait inside the restart window: [`EDGE_RESTART_RETRY`] spread symmetrically over
/// +-[`EDGE_RESTART_JITTER`] (0.7 s .. 1.3 s). `rand01` in `[0, 1]` is supplied by the caller.
pub fn edge_restart_delay(rand01: f64) -> Duration {
    EDGE_RESTART_RETRY.mul_f64(1.0 - EDGE_RESTART_JITTER + 2.0 * EDGE_RESTART_JITTER * rand01.clamp(0.0, 1.0))
}

/// "Equal jitter": a delay in `[d/2, d]`, `rand01` in `[0, 1]` supplied by the caller so
/// the backoffs stay pure. Keeps the exponential growth and never exceeds `d`.
pub fn equal_jitter(d: Duration, rand01: f64) -> Duration {
    let half = d / 2;
    // span == d - half (half for even nanos, +1ns otherwise); result lands in [half, d].
    let span = d - half;
    half + span.mul_f64(rand01.clamp(0.0, 1.0))
}

/// Bounded exponential backoff for reconnect attempts.
pub struct Backoff {
    base: Duration,
    max: Duration,
    max_attempts: u32,
    attempt: u32,
}

impl Backoff {
    /// `base` is the first delay; each subsequent delay doubles, capped at `max`;
    /// after `max_attempts` delays, [`Backoff::next_delay`] returns `None`.
    pub fn new(base: Duration, max: Duration, max_attempts: u32) -> Self {
        Self {
            base,
            max,
            max_attempts,
            attempt: 0,
        }
    }

    /// The delay to wait before the next reconnect attempt, or `None` once
    /// `max_attempts` have been handed out (the caller should then give up).
    pub fn next_delay(&mut self) -> Option<Duration> {
        if self.attempt >= self.max_attempts {
            return None;
        }
        let shift = self.attempt.min(31);
        let delay = self
            .base
            .checked_mul(1u32 << shift)
            .unwrap_or(self.max)
            .min(self.max);
        self.attempt += 1;
        Some(delay)
    }

    /// The next delay with **equal jitter** applied, given a uniform random sample
    /// `rand01` in `[0, 1)`: the result is `d/2 + rand01 * d/2`, i.e. uniformly in
    /// `[d/2, d]` where `d` is the deterministic exponential delay from
    /// [`Backoff::next_delay`]. This desynchronizes a fleet's reconnect attempts after
    /// a shared-edge outage/restart, so agents don't all re-dial in lockstep and
    /// re-overload the edge exactly as it recovers (#114 #3). It preserves the
    /// exponential growth, the `max` cap (the jitter never exceeds `d ≤ max`), and the
    /// give-up after `max_attempts`. The caller supplies the randomness, so `Backoff`
    /// stays pure and deterministically unit-testable.
    pub fn next_delay_jittered(&mut self, rand01: f64) -> Option<Duration> {
        self.next_delay().map(|d| equal_jitter(d, rand01))
    }

    /// Reset the counter after a successful (re)connection, so the next drop
    /// starts backing off from `base` again.
    pub fn reset(&mut self) {
        self.attempt = 0;
    }

    /// How many delays have been handed out since the last reset.
    pub fn attempts_made(&self) -> u32 {
        self.attempt
    }
}

/// What a reconnect loop does after one failed attempt (ct-agent#179).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Retry {
    /// Sleep this long -- the jittered exponential delay, never above the cap --
    /// then try again.
    After(Duration),
    /// The configured attempt budget is spent: the loop returns its own error.
    GiveUp,
}

/// The QUIC reconnect loop's retry policy (ct-agent#179): a [`Backoff`] plus the
/// two events `serve::run_agent` feeds it -- an attempt failed (the dial, the
/// registration, a dropped connection, the fallback pool giving up) or a
/// (re)connection succeeded. Pure and clock-free like `Backoff`, so the soak
/// harness walks simulated hours of failures through exactly the policy the
/// serve loop runs, without a socket.
pub struct ReconnectPolicy {
    backoff: Backoff,
    /// End of the restart window an announced edge restart opened (see
    /// [`ReconnectPolicy::after_close`]); `None` outside one.
    restart_until: Option<Instant>,
}

impl ReconnectPolicy {
    /// `base`/`max`/`max_attempts` as for [`Backoff::new`]; `u32::MAX` attempts
    /// (the production default) never gives up.
    pub fn new(base: Duration, max: Duration, max_attempts: u32) -> Self {
        Self {
            backoff: Backoff::new(base, max, max_attempts),
            restart_until: None,
        }
    }

    /// An edge connection was closed with `reason` (`Connection::close_reason`). When the edge
    /// announced its restart ([`is_edge_restart_close`]) the exponential backoff is reset and a
    /// restart window of [`EDGE_RESTART_WINDOW`] opens at `now`: until it ends,
    /// [`ReconnectPolicy::after_failure_at`] answers [`EDGE_RESTART_RETRY`] +-30 % every time
    /// and counts neither the attempts nor the budget. Returns whether the close was such an
    /// announcement; any other close changes nothing.
    pub fn after_close(&mut self, reason: Option<&quinn::ConnectionError>, now: Instant) -> bool {
        if !reason.is_some_and(is_edge_restart_close) {
            return false;
        }
        self.backoff.reset();
        self.restart_until = Some(now + EDGE_RESTART_WINDOW);
        true
    }

    /// Whether `now` lies inside a restart window opened by [`ReconnectPolicy::after_close`].
    pub fn in_restart_window(&self, now: Instant) -> bool {
        self.restart_until.is_some_and(|until| now < until)
    }

    /// One attempt failed. `rand01` is the jitter sample, as for
    /// [`Backoff::next_delay_jittered`].
    pub fn after_failure(&mut self, rand01: f64) -> Retry {
        self.after_failure_at(Instant::now(), rand01)
    }

    /// [`ReconnectPolicy::after_failure`] at an explicit `now`. Inside a restart window the
    /// answer is the short fixed interval ([`edge_restart_delay`]) and nothing escalates; once
    /// the window is over the exponential backoff starts from `base`, as after a success.
    pub fn after_failure_at(&mut self, now: Instant, rand01: f64) -> Retry {
        if self.in_restart_window(now) {
            return Retry::After(edge_restart_delay(rand01));
        }
        self.restart_until = None;
        match self.backoff.next_delay_jittered(rand01) {
            Some(d) => Retry::After(d),
            None => Retry::GiveUp,
        }
    }

    /// A (re)connection succeeded: the next failure backs off from `base` again,
    /// with the full attempt budget, and a restart window ends.
    pub fn after_success(&mut self) {
        self.backoff.reset();
        self.restart_until = None;
    }

    /// Failures since the last success.
    pub fn failures_since_success(&self) -> u32 {
        self.backoff.attempts_made()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn delays_grow_exponentially_and_cap_at_max() {
        let mut b = Backoff::new(Duration::from_millis(100), Duration::from_secs(1), 10);
        assert_eq!(b.next_delay(), Some(Duration::from_millis(100)));
        assert_eq!(b.next_delay(), Some(Duration::from_millis(200)));
        assert_eq!(b.next_delay(), Some(Duration::from_millis(400)));
        assert_eq!(b.next_delay(), Some(Duration::from_millis(800)));
        assert_eq!(b.next_delay(), Some(Duration::from_secs(1)), "capped at max");
        assert_eq!(b.next_delay(), Some(Duration::from_secs(1)), "stays capped");
    }

    #[test]
    fn gives_up_after_max_attempts() {
        let mut b = Backoff::new(Duration::from_millis(1), Duration::from_millis(10), 3);
        assert!(b.next_delay().is_some());
        assert!(b.next_delay().is_some());
        assert!(b.next_delay().is_some());
        assert_eq!(b.next_delay(), None, "gives up cleanly after max_attempts");
        assert_eq!(b.attempts_made(), 3);
    }

    #[test]
    fn jitter_within_half_to_full_delay_and_still_gives_up() {
        // #114 #3 (frozen): equal jitter spreads each delay uniformly in [d/2, d] so a
        // fleet doesn't reconnect in lockstep, while never exceeding the exponential
        // delay (hence never exceeding max), and the give-up semantics are unchanged.
        let base = Duration::from_millis(100);
        let max = Duration::from_secs(1);
        assert_eq!(
            Backoff::new(base, max, 10).next_delay_jittered(1.0),
            Some(base),
            "rand01=1 -> the full deterministic delay"
        );
        assert_eq!(
            Backoff::new(base, max, 10).next_delay_jittered(0.0),
            Some(base / 2),
            "rand01=0 -> half the delay (the floor, still a real wait)"
        );

        // Across the exponential growth + cap, every jittered delay lands in [d/2, d]
        // and never exceeds max — compared against a lockstep deterministic backoff.
        for attempt in 0..6u32 {
            let mut det = Backoff::new(base, max, 10);
            for _ in 0..attempt {
                det.next_delay();
            }
            let d = det.next_delay().unwrap();
            for &r in &[0.0f64, 0.33, 0.66, 0.999] {
                let mut jit = Backoff::new(base, max, 10);
                for _ in 0..attempt {
                    jit.next_delay();
                }
                let j = jit.next_delay_jittered(r).unwrap();
                assert!(j >= d / 2 && j <= d, "attempt {attempt} r={r}: {j:?} not in [{:?}, {d:?}]", d / 2);
                assert!(j <= max, "jitter never exceeds the max cap");
            }
        }

        let mut b = Backoff::new(base, max, 2);
        assert!(b.next_delay_jittered(0.5).is_some());
        assert!(b.next_delay_jittered(0.5).is_some());
        assert_eq!(b.next_delay_jittered(0.5), None, "gives up after max_attempts, jitter or not");
    }

    #[test]
    fn reconnect_policy_maps_the_backoff_to_retry_or_give_up_and_success_rearms_it() {
        // ct-agent#179: the policy is `Backoff` with the serve loop's two events
        // named -- same delays, same jitter, same give-up, same reset.
        let base = Duration::from_millis(100);
        let max = Duration::from_secs(1);
        let mut p = ReconnectPolicy::new(base, max, 2);
        assert_eq!(p.after_failure(1.0), Retry::After(base));
        assert_eq!(p.after_failure(1.0), Retry::After(base * 2));
        assert_eq!(p.failures_since_success(), 2);
        assert_eq!(p.after_failure(0.5), Retry::GiveUp);
        assert_eq!(p.after_failure(0.5), Retry::GiveUp, "stays given up");
        p.after_success();
        assert_eq!(p.failures_since_success(), 0);
        assert_eq!(p.after_failure(1.0), Retry::After(base), "a success re-arms the full budget");
    }

    #[test]
    fn reset_restarts_from_base() {
        let mut b = Backoff::new(Duration::from_millis(100), Duration::from_secs(1), 10);
        b.next_delay();
        b.next_delay();
        b.reset();
        assert_eq!(b.attempts_made(), 0);
        assert_eq!(b.next_delay(), Some(Duration::from_millis(100)), "back to base");
    }

    // ---- ct-agent#504: the edge announces its restart (QUIC application close code 4001) ----

    fn app_close(code: u32) -> quinn::ConnectionError {
        quinn::ConnectionError::ApplicationClosed(quinn::ApplicationClose {
            error_code: quinn::VarInt::from_u32(code),
            reason: (&b"edge restarting"[..]).into(),
        })
    }

    /// The first delay of every case below is read with `rand01 = 1.0`: the exponential backoff
    /// then answers its full step (`equal_jitter` at 1.0 is `d`), and the restart window its
    /// upper end (1.3 s).
    fn delay_of(retry: Retry) -> Duration {
        match retry {
            Retry::After(d) => d,
            Retry::GiveUp => panic!("a policy with an unbounded budget gave up"),
        }
    }

    #[test]
    fn only_the_application_close_code_4001_is_an_edge_restart() {
        assert!(is_edge_restart_close(&app_close(4001)));
        for other in [0u32, 1, 4000, 4002] {
            assert!(!is_edge_restart_close(&app_close(other)), "close code {other}");
        }
        assert!(!is_edge_restart_close(&quinn::ConnectionError::TimedOut), "an idle timeout");
        assert!(!is_edge_restart_close(&quinn::ConnectionError::LocallyClosed), "our own close");
        assert!(!is_edge_restart_close(&quinn::ConnectionError::Reset), "a stateless reset");
    }

    /// The code as quinn really delivers it: a server closing a live connection with 4001 (and
    /// with the codes the edge already used) is read back by the client as the
    /// `ApplicationClosed` the helper keys on -- not a hand-built value.
    #[tokio::test]
    async fn a_real_quinn_close_is_recognised_by_its_code_only() {
        use ct_edge::transport::{build_client_endpoint, build_server_endpoint_with_cert};
        for (code, restart) in [(4001u32, true), (0, false), (4002, false)] {
            let (server, cert) = build_server_endpoint_with_cert().expect("server endpoint");
            let addr = server.local_addr().expect("addr");
            let edge = tokio::spawn(async move {
                let conn = server.accept().await.expect("incoming").await.expect("accept");
                conn.close(code.into(), b"edge restarting");
                conn.closed().await;
            });
            let client = build_client_endpoint(cert).expect("client endpoint");
            let conn = client.connect(addr, "localhost").expect("connect").await.expect("handshake");
            let closed = tokio::time::timeout(Duration::from_secs(5), conn.closed()).await.expect("closed");
            assert_eq!(is_edge_restart_close(&closed), restart, "code {code}: {closed:?}");
            assert_eq!(conn.close_reason().as_ref().is_some_and(is_edge_restart_close), restart);
            edge.abort();
        }
    }

    #[test]
    fn the_restart_delay_is_one_second_spread_over_plus_minus_thirty_percent() {
        assert_eq!(edge_restart_delay(0.0), Duration::from_millis(700));
        assert_eq!(edge_restart_delay(0.5), Duration::from_secs(1));
        assert_eq!(edge_restart_delay(1.0), Duration::from_millis(1300));
        assert_eq!(edge_restart_delay(-3.0), Duration::from_millis(700), "clamped");
        assert_eq!(edge_restart_delay(9.0), Duration::from_millis(1300), "clamped");
    }

    /// The whole sequence under paused time: an edge that announced its restart is retried at
    /// 1 s +-30 % for two minutes -- no matter how many attempts fail meanwhile and how
    /// far the backoff had escalated before -- and then the normal 0.5 s .. 30 s backoff starts
    /// from its base.
    #[tokio::test(start_paused = true)]
    async fn code_4001_retries_at_one_second_for_two_minutes_then_backs_off_normally() {
        let (base, max) = (Duration::from_millis(500), Duration::from_secs(30));
        let mut policy = ReconnectPolicy::new(base, max, u32::MAX);
        // Escalated before: six failures, the next step would be the 30 s cap.
        for _ in 0..6 {
            policy.after_failure(1.0);
        }
        assert_eq!(policy.failures_since_success(), 6);

        let closed_at = Instant::now();
        assert!(policy.after_close(Some(&app_close(4001)), closed_at), "4001 opens the window");
        assert_eq!(policy.failures_since_success(), 0, "and resets the backoff");
        assert!(policy.in_restart_window(closed_at));

        // Early attempts fail (the new edge is still starting); none of them escalates.
        let samples = [0.0, 0.5, 1.0];
        let mut attempts = 0usize;
        while closed_at.elapsed() < EDGE_RESTART_WINDOW {
            let r = samples[attempts % samples.len()];
            let d = delay_of(policy.after_failure(r));
            assert_eq!(d, edge_restart_delay(r), "attempt {attempts} at {:?}", closed_at.elapsed());
            assert!((Duration::from_millis(700)..=Duration::from_millis(1300)).contains(&d));
            assert_eq!(policy.failures_since_success(), 0, "attempt {attempts} escalated the backoff");
            tokio::time::sleep(d).await;
            attempts += 1;
        }
        // ~120 s at a mean of 1 s: bounded on both sides by the jitter range.
        assert!((92..=172).contains(&attempts), "{attempts} attempts in the window");
        assert!(closed_at.elapsed() < EDGE_RESTART_WINDOW + Duration::from_millis(1300));

        // The window is over: the normal backoff, from its base (0.5 s, 1, 2, ... 30 s cap).
        assert!(!policy.in_restart_window(Instant::now()));
        let secs = |ms: u64| Duration::from_millis(ms);
        let expected = [500, 1000, 2000, 4000, 8000, 16_000, 30_000, 30_000];
        for (i, ms) in expected.iter().enumerate() {
            assert_eq!(delay_of(policy.after_failure(1.0)), secs(*ms), "step {i} after the window");
        }
    }

    /// Any other close keeps today's behaviour: no window, the backoff goes on where it was.
    #[tokio::test(start_paused = true)]
    async fn other_closes_keep_the_exponential_backoff() {
        let (base, max) = (Duration::from_millis(500), Duration::from_secs(30));
        let mut policy = ReconnectPolicy::new(base, max, u32::MAX);
        for other in [Some(app_close(0)), Some(quinn::ConnectionError::TimedOut), None] {
            assert!(!policy.after_close(other.as_ref(), Instant::now()), "{other:?}");
            assert!(!policy.in_restart_window(Instant::now()));
        }
        let steps = [500u64, 1000, 2000, 4000, 8000, 16_000, 30_000];
        for (i, ms) in steps.iter().enumerate() {
            assert_eq!(delay_of(policy.after_failure(1.0)), Duration::from_millis(*ms), "step {i}");
        }
        assert_eq!(policy.failures_since_success(), steps.len() as u32);
    }

    /// A success ends the window; a second announcement inside it opens a fresh one; and the
    /// window spends none of a finite attempt budget.
    #[tokio::test(start_paused = true)]
    async fn the_window_ends_on_success_is_renewed_by_a_new_close_and_spends_no_budget() {
        let (base, max) = (Duration::from_millis(500), Duration::from_secs(30));
        let mut policy = ReconnectPolicy::new(base, max, 2);

        assert!(policy.after_close(Some(&app_close(4001)), Instant::now()));
        for _ in 0..500 {
            assert!(matches!(policy.after_failure(0.5), Retry::After(d) if d == Duration::from_secs(1)));
        }
        assert_eq!(policy.failures_since_success(), 0, "no attempt counted");

        // The edge is back, then restarts again 100 s later: the window opens anew from there.
        policy.after_success();
        assert!(!policy.in_restart_window(Instant::now()), "a success ends the window");
        assert!(policy.after_close(Some(&app_close(4001)), Instant::now()));
        tokio::time::sleep(Duration::from_secs(100)).await;
        assert!(policy.after_close(Some(&app_close(4001)), Instant::now()), "announced again");
        tokio::time::sleep(Duration::from_secs(100)).await;
        assert!(policy.in_restart_window(Instant::now()), "200 s after the first, 100 s after the second");
        tokio::time::sleep(Duration::from_secs(21)).await;
        assert!(!policy.in_restart_window(Instant::now()));

        // The budget of two attempts is untouched by everything above.
        assert_eq!(delay_of(policy.after_failure(1.0)), base);
        assert_eq!(delay_of(policy.after_failure(1.0)), base * 2);
        assert_eq!(policy.after_failure(1.0), Retry::GiveUp);
    }
}
