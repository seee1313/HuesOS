//! Crash-quarantine circuit breaker extracted from
//! `supervisor/mod.rs` (mega-stage structural track): per-host
//! `CrashTracker` bookkeeping (`record_crash` backoff/quarantine,
//! healthy-history forgiveness) and the availability predicate the
//! host spawn gates consult before (re)launching a driver host.

use super::*;

impl DriverManager {
    /// Monotonic clock in milliseconds for quarantine decisions.
    pub(super) fn quarantine_now_ms(&self) -> u64 {
        match libcanvas::system::monotonic_ns() {
            Ok(ns) => ns / 1_000_000,
            Err(_) => 0,
        }
    }

    pub(super) fn crash_tracker_mut(&mut self, host: &str) -> &mut CrashTracker {
        if let Some(pos) = self
            .crash_trackers
            .iter()
            .position(|(name, _)| name == host)
        {
            return &mut self.crash_trackers[pos].1;
        }
        self.crash_trackers.push((
            String::from(host),
            CrashTracker::new(RestartPolicy::default()),
        ));
        let last = self.crash_trackers.len() - 1;
        &mut self.crash_trackers[last].1
    }

    /// Phase 4 wiring: record a driver-host crash (launch failure or
    /// service failure) and act on the quarantine circuit breaker — log
    /// the restart backoff, or the quarantine park (driver-index
    /// selection then falls back via `driver_host_available`). Driver
    /// hosts only; acpi/pci managers keep their bespoke RestartBackoff.
    pub fn on_driver_host_crash(&mut self, host: &str) -> RestartDecision {
        let now_ms = self.quarantine_now_ms();
        let decision = self.crash_tracker_mut(host).record_crash(now_ms);
        match decision {
            RestartDecision::Restart { delay_ms } => {
                println!("[driver-manager] {host} crashed; restart backoff {delay_ms}ms");
            }
            RestartDecision::Quarantine { until_ms } => {
                println!(
                    "[driver-manager] {host} quarantined until {until_ms}ms (crash circuit breaker open)"
                );
            }
        }
        decision
    }

    /// A driver host proved healthy (heartbeats flowing): forgive its
    /// in-window crash history so the backoff ladder restarts at base.
    pub fn on_driver_host_healthy(&mut self, host: &str) {
        if let Some((_name, tracker)) = self
            .crash_trackers
            .iter_mut()
            .find(|(name, _)| name == host)
        {
            tracker.record_success();
        }
    }

    /// Quarantine-aware availability, consumed by the host spawn
    /// gates (`try_start_win64_host`, `start_nvme_host`,
    /// `start_input_host`): a quarantined host parks until its
    /// backoff expires, then the next `try_start_pending_hosts`
    /// tick retries. Also the predicate driver-index selection
    /// consults via `ServiceRegistry::select_host_when`.
    pub fn driver_host_available(&self, host: &str, now_ms: u64) -> bool {
        match self.crash_trackers.iter().find(|(name, _)| name == host) {
            Some((_name, tracker)) => tracker.is_available(now_ms),
            None => true,
        }
    }
}
