//! Phase 4: exponential-backoff / quarantine circuit breaker for crashed
//! drivers (roadmap §6 fail-stop containment).
//!
//! Policy core only — the supervisor supplies the monotonic clock
//! (`now_ms`) and acts on the decision: delay the relaunch by the backoff
//! amount, or park the device node until the quarantine expires (and let
//! [`crate::driver_index`] fall back to the next driver via its
//! availability predicate — typically the native host). Defaults follow
//! the roadmap example: max 3 crashes within 60 s → quarantine.
//!
//! The tracker is deliberately time-source agnostic and allocation-light
//! (a small rolling window of crash timestamps) so it can be unit tested
//! with fake clocks and later wired into the supervisor without changes.

#![allow(dead_code)] // supervisor wiring consumes these APIs in a follow-up

use alloc::vec::Vec;

/// Restart/backoff tuning for one supervised driver node.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RestartPolicy {
    /// Delay before the first restart; doubles per consecutive crash.
    pub base_delay_ms: u64,
    /// Hard cap for the exponential delay.
    pub max_delay_ms: u64,
    /// Crashes inside `window_ms` that trip the quarantine breaker.
    pub max_crashes: u32,
    /// Sliding window (ms) over which crashes are counted.
    pub window_ms: u64,
    /// How long (ms) the node stays quarantined once tripped.
    pub quarantine_ms: u64,
}

impl Default for RestartPolicy {
    fn default() -> Self {
        Self {
            base_delay_ms: 200,
            max_delay_ms: 30_000,
            max_crashes: 3,
            window_ms: 60_000,
            quarantine_ms: 600_000,
        }
    }
}

impl RestartPolicy {
    pub const fn new(
        base_delay_ms: u64,
        max_delay_ms: u64,
        max_crashes: u32,
        window_ms: u64,
        quarantine_ms: u64,
    ) -> Self {
        Self {
            base_delay_ms,
            max_delay_ms,
            max_crashes,
            window_ms,
            quarantine_ms,
        }
    }

    /// Delay before restart attempt number `attempt` (1 = first crash):
    /// `base * 2^(attempt-1)` saturating, capped at `max_delay_ms`.
    pub fn delay_for_attempt(&self, attempt: u32) -> u64 {
        if attempt <= 1 {
            return self.base_delay_ms.min(self.max_delay_ms);
        }
        let shift = (attempt - 1).min(63);
        let multiplier = 1u64 << shift;
        self.base_delay_ms
            .saturating_mul(multiplier)
            .min(self.max_delay_ms)
    }

    fn crash_threshold(&self) -> u32 {
        self.max_crashes.max(1)
    }
}

/// What the supervisor should do after a crash.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RestartDecision {
    /// Relaunch the clean image after `delay_ms`.
    Restart { delay_ms: u64 },
    /// Park the node (and let driver-index fall back) until `until_ms`.
    Quarantine { until_ms: u64 },
}

/// Per-node crash history + breaker state.
#[derive(Debug, Clone)]
pub struct CrashTracker {
    policy: RestartPolicy,
    /// Crash timestamps (ms) still inside the sliding window, oldest first.
    crash_times_ms: Vec<u64>,
    quarantine_until_ms: u64,
    total_crashes: u64,
}

impl CrashTracker {
    pub fn new(policy: RestartPolicy) -> Self {
        Self {
            policy,
            crash_times_ms: Vec::new(),
            quarantine_until_ms: 0,
            total_crashes: 0,
        }
    }

    pub fn policy(&self) -> RestartPolicy {
        self.policy
    }

    /// Lifetime crash count (never reset by successes; see `reset`).
    pub fn total_crashes(&self) -> u64 {
        self.total_crashes
    }

    /// Crashes currently counted inside the sliding window (as of the last
    /// `record_crash` pruning).
    pub fn crashes_in_window(&self) -> u32 {
        self.crash_times_ms.len() as u32
    }

    /// Quarantine deadline (0 = not quarantined).
    pub fn quarantine_until_ms(&self) -> u64 {
        if self.quarantine_until_ms == 0 {
            0
        } else {
            self.quarantine_until_ms
        }
    }

    pub fn is_quarantined(&self, now_ms: u64) -> bool {
        self.quarantine_until_ms != 0 && now_ms < self.quarantine_until_ms
    }

    /// Availability predicate shaped for `DriverIndex::select_with`: the
    /// node is selectable iff it is not currently quarantined.
    pub fn is_available(&self, now_ms: u64) -> bool {
        !self.is_quarantined(now_ms)
    }

    fn prune_window(&mut self, now_ms: u64) {
        let cutoff = now_ms.saturating_sub(self.policy.window_ms);
        self.crash_times_ms.retain(|&t| t >= cutoff);
    }

    /// Record a crash at `now_ms` and decide the supervisor's next step.
    ///
    /// Crashes recorded *during* an active quarantine are counted in
    /// `total_crashes` but neither extend the quarantine nor restart the
    /// node: repeated probing must not turn a timed park into a lockout.
    pub fn record_crash(&mut self, now_ms: u64) -> RestartDecision {
        self.total_crashes = self.total_crashes.saturating_add(1);
        if self.is_quarantined(now_ms) {
            return RestartDecision::Quarantine {
                until_ms: self.quarantine_until_ms,
            };
        }
        self.prune_window(now_ms);
        self.crash_times_ms.push(now_ms);
        if self.crash_times_ms.len() as u32 >= self.policy.crash_threshold() {
            self.quarantine_until_ms = now_ms.saturating_add(self.policy.quarantine_ms);
            return RestartDecision::Quarantine {
                until_ms: self.quarantine_until_ms,
            };
        }
        let failures = self.crash_times_ms.len() as u32;
        RestartDecision::Restart {
            delay_ms: self.policy.delay_for_attempt(failures),
        }
    }

    /// The driver proved healthy (stable run / heartbeat threshold):
    /// forgive the in-window crash history so the next failure starts the
    /// backoff ladder from the base delay again. An active quarantine is
    /// *not* cleared by this — only expiry or `reset` lifts it.
    pub fn record_success(&mut self) {
        self.crash_times_ms.clear();
    }

    /// Seed the in-boot crash window from persistent history (boot
    /// reload): cross-boot crashes are mapped to `now_ms` by the
    /// caller, so threshold accounting continues seamlessly.
    pub fn seed_crash_window(&mut self, times_ms: &[u64]) {
        self.crash_times_ms.extend_from_slice(times_ms);
    }

    /// Seed an active quarantine deadline from persistent state
    /// (re-armed park after a reboot; see `driver_quarantine`).
    pub fn seed_quarantine_until(&mut self, until_ms: u64) {
        if until_ms > 0 {
            self.quarantine_until_ms = until_ms;
        }
    }

    /// Crash timestamps currently in the window (oldest first).
    pub fn crash_times_ms(&self) -> &[u64] {
        &self.crash_times_ms
    }

    /// Manual/admin reset: clear quarantine and crash history.
    pub fn reset(&mut self) {
        self.crash_times_ms.clear();
        self.quarantine_until_ms = 0;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_policy() -> RestartPolicy {
        RestartPolicy::new(100, 5_000, 3, 60_000, 600_000)
    }

    #[test]
    fn backoff_doubles_and_caps() {
        let p = RestartPolicy::new(100, 1_000, 3, 60_000, 600_000);
        assert_eq!(p.delay_for_attempt(0), 100);
        assert_eq!(p.delay_for_attempt(1), 100);
        assert_eq!(p.delay_for_attempt(2), 200);
        assert_eq!(p.delay_for_attempt(3), 400);
        assert_eq!(p.delay_for_attempt(4), 800);
        assert_eq!(p.delay_for_attempt(5), 1_000);
        assert_eq!(p.delay_for_attempt(40), 1_000);
        // Zero base stays zero (no accidental minimum).
        let z = RestartPolicy::new(0, 1_000, 3, 60_000, 600_000);
        assert_eq!(z.delay_for_attempt(10), 0);
    }

    #[test]
    fn third_crash_in_window_quarantines() {
        let mut tracker = CrashTracker::new(test_policy());
        assert_eq!(
            tracker.record_crash(0),
            RestartDecision::Restart { delay_ms: 100 }
        );
        assert_eq!(
            tracker.record_crash(1_000),
            RestartDecision::Restart { delay_ms: 200 }
        );
        assert_eq!(
            tracker.record_crash(2_000),
            RestartDecision::Quarantine { until_ms: 602_000 }
        );
        assert!(tracker.is_quarantined(601_999));
        assert!(!tracker.is_quarantined(602_000));
        assert!(!tracker.is_available(300_000));
        assert!(tracker.is_available(602_000));
        assert_eq!(tracker.total_crashes(), 3);
        assert_eq!(tracker.quarantine_until_ms(), 602_000);
    }

    #[test]
    fn crashes_spaced_beyond_window_do_not_quarantine() {
        let mut tracker = CrashTracker::new(test_policy());
        assert_eq!(
            tracker.record_crash(0),
            RestartDecision::Restart { delay_ms: 100 }
        );
        // First crash aged out of the 60 s window: ladder restarts.
        assert_eq!(
            tracker.record_crash(61_000),
            RestartDecision::Restart { delay_ms: 100 }
        );
        assert_eq!(
            tracker.record_crash(62_000),
            RestartDecision::Restart { delay_ms: 200 }
        );
        assert!(!tracker.is_quarantined(62_000));
        assert_eq!(tracker.crashes_in_window(), 2);
    }

    #[test]
    fn crash_during_quarantine_does_not_extend_it() {
        let mut tracker = CrashTracker::new(test_policy());
        let _ = tracker.record_crash(0);
        let _ = tracker.record_crash(100);
        assert_eq!(
            tracker.record_crash(200),
            RestartDecision::Quarantine { until_ms: 600_200 }
        );
        assert_eq!(
            tracker.record_crash(300_000),
            RestartDecision::Quarantine { until_ms: 600_200 }
        );
        assert_eq!(tracker.quarantine_until_ms(), 600_200);
        assert_eq!(tracker.total_crashes(), 4);
    }

    #[test]
    fn success_forgives_window_but_not_quarantine() {
        let mut tracker = CrashTracker::new(test_policy());
        let _ = tracker.record_crash(0);
        let _ = tracker.record_crash(100);
        tracker.record_success();
        assert_eq!(tracker.crashes_in_window(), 0);
        assert_eq!(
            tracker.record_crash(200),
            RestartDecision::Restart { delay_ms: 100 }
        );
        // Lifetime counter is untouched by successes.
        assert_eq!(tracker.total_crashes(), 3);

        let mut parked = CrashTracker::new(test_policy());
        let _ = parked.record_crash(0);
        let _ = parked.record_crash(100);
        let _ = parked.record_crash(200);
        parked.record_success();
        assert!(parked.is_quarantined(300));
    }

    #[test]
    fn expired_quarantine_restarts_backoff_from_base() {
        let mut tracker = CrashTracker::new(test_policy());
        let _ = tracker.record_crash(0);
        let _ = tracker.record_crash(100);
        let _ = tracker.record_crash(200); // quarantined until 600_200
        assert_eq!(
            tracker.record_crash(700_000),
            RestartDecision::Restart { delay_ms: 100 }
        );
        assert!(!tracker.is_quarantined(700_000));
    }

    #[test]
    fn manual_reset_clears_quarantine() {
        let mut tracker = CrashTracker::new(test_policy());
        let _ = tracker.record_crash(0);
        let _ = tracker.record_crash(100);
        let _ = tracker.record_crash(200);
        assert!(tracker.is_quarantined(300));
        tracker.reset();
        assert!(!tracker.is_quarantined(300));
        assert_eq!(tracker.quarantine_until_ms(), 0);
        assert_eq!(
            tracker.record_crash(400),
            RestartDecision::Restart { delay_ms: 100 }
        );
        assert_eq!(tracker.total_crashes(), 4);
    }

    #[test]
    fn default_policy_matches_roadmap_example() {
        let p = RestartPolicy::default();
        assert_eq!(p.max_crashes, 3);
        assert_eq!(p.window_ms, 60_000);
        assert!(p.quarantine_ms > 0);
        assert!(p.base_delay_ms > 0 && p.max_delay_ms >= p.base_delay_ms);
    }
}
