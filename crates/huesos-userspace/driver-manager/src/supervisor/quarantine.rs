//! Crash-quarantine circuit breaker extracted from
//! `supervisor/mod.rs` (mega-stage structural track): per-host
//! `CrashTracker` bookkeeping (`record_crash` backoff/quarantine,
//! healthy-history forgiveness), the availability predicate the
//! host spawn gates consult before (re)launching a driver host,
//! and the persistent per-driver store (ESP `/driver-quarantine`)
//! consumed by win64 bundle selection and the native-host gates.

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

    // ---- Persistent per-driver quarantine (ESP `/driver-quarantine`) ----

    fn driver_tracker_mut(&mut self, key: &str) -> &mut CrashTracker {
        if let Some(pos) = self
            .driver_crash_trackers
            .iter()
            .position(|(k, _)| k == key)
        {
            return &mut self.driver_crash_trackers[pos].1;
        }
        self.driver_crash_trackers.push((
            String::from(key),
            CrashTracker::new(RestartPolicy::default()),
        ));
        let last = self.driver_crash_trackers.len() - 1;
        &mut self.driver_crash_trackers[last].1
    }

    /// Load the persistent quarantine store from the ESP (called once
    /// the boot-marker pass has produced a boot counter) and seed the
    /// per-driver trackers: cross-boot crash strikes are mapped into
    /// this boot's monotonic domain, and a still-parked record
    /// re-arms one `quarantine_ms` park for this boot.
    pub(super) fn load_driver_quarantine(&mut self) {
        let boot = self
            .esp_attempt_record
            .as_deref()
            .and_then(|r| r.split_whitespace().nth(1))
            .and_then(|n| n.parse::<u32>().ok())
            .unwrap_or(0);
        self.boot_counter = boot;
        let Some(dev) = self.esp_block.as_ref() else {
            println!("[driver-manager] driver quarantine: ESP unavailable; in-memory only");
            return;
        };
        let now_ms = self.quarantine_now_ms();
        match esp_state::read_small_file(dev, "/driver-quarantine", 16 * 1024) {
            Some(bytes) => {
                let text = String::from_utf8_lossy(&bytes);
                self.driver_quarantine =
                    crate::driver_quarantine::DriverQuarantineStore::parse(&text, boot);
            }
            None => {
                self.driver_quarantine = crate::driver_quarantine::DriverQuarantineStore::new();
            }
        }
        let policy = RestartPolicy::default();
        let mut seeded = 0usize;
        for record in self.driver_quarantine.records().to_vec() {
            let tracker = self.driver_tracker_mut(&record.key);
            tracker.seed_crash_window(&record.recent_crashes(boot, now_ms));
            if record.quarantine_until_boot >= boot && boot != 0 {
                // Re-arm one park period for this boot; the boot
                // budget in the record bounds how many boots re-arm.
                tracker.seed_quarantine_until(now_ms.saturating_add(policy.quarantine_ms));
            }
            seeded += 1;
        }
        if seeded > 0 {
            println!(
                "[driver-manager] driver quarantine: loaded {seeded} record(s) at boot {boot}"
            );
        }
    }

    /// Mirror the store to the ESP. Best-effort: a failed write logs
    /// loudly but never wedges the supervisor loop (the in-memory
    /// breaker still applies for this boot).
    fn persist_driver_quarantine(&mut self) {
        let Some(dev) = self.esp_block.as_ref() else {
            return;
        };
        let text = self.driver_quarantine.serialize();
        if let Err(error) = esp_state::write_small_file(dev, "/driver-quarantine", text.as_bytes())
        {
            println!("[driver-manager] driver quarantine persist failed: {error:?}");
        }
    }

    /// Record a crash attributed to one driver (`driver_id@device_key`;
    /// built-in native hosts use `host@builtin`, see
    /// `native_host_quarantine_key`): feeds both the in-memory breaker
    /// and the persistent store, then mirrors the store to the ESP.
    /// The host-level breaker remains the backstop for the host
    /// process itself.
    pub fn on_driver_crash_persistent(&mut self, key: &str, now_ms: u64) -> RestartDecision {
        let policy = RestartPolicy::default();
        let decision = self.driver_tracker_mut(key).record_crash(now_ms);
        let (tripped, store_until) =
            self.driver_quarantine
                .record_crash(key, self.boot_counter, now_ms, policy);
        if tripped {
            // Converge the in-memory deadline with the persistent one
            // (cross-boot seeding can make the trackers disagree).
            let tracker = self.driver_tracker_mut(key);
            if store_until > tracker.quarantine_until_ms() {
                tracker.seed_quarantine_until(store_until);
            }
            println!(
                "[driver-manager] driver {key} quarantined persistently until {store_until}ms \
                 (boot {} budget {} boot(s))",
                self.boot_counter,
                crate::driver_quarantine::QUARANTINE_BOOTS
            );
            self.persist_driver_quarantine();
            return RestartDecision::Quarantine {
                until_ms: store_until,
            };
        }
        match decision {
            RestartDecision::Quarantine { until_ms } => RestartDecision::Quarantine { until_ms },
            restart => restart,
        }
    }

    /// A driver generation proved healthy: forgive its in-boot crash
    /// window in both the tracker and the persistent store.
    pub fn on_driver_healthy_persistent(&mut self, key: &str) {
        if let Some(pos) = self
            .driver_crash_trackers
            .iter()
            .position(|(k, _)| k == key)
        {
            self.driver_crash_trackers[pos].1.record_success();
        }
        self.driver_quarantine.record_success(key);
        self.persist_driver_quarantine();
    }

    /// Selection predicate for bundle choice: true when this driver
    /// must be skipped right now (in-memory breaker or a persistent
    /// park still in budget for this boot).
    pub fn driver_quarantined_now(&self, key: &str, now_ms: u64) -> bool {
        if let Some((_, tracker)) = self.driver_crash_trackers.iter().find(|(k, _)| k == key) {
            if tracker.is_quarantined(now_ms) {
                return true;
            }
        }
        self.driver_quarantine
            .get(key)
            .is_some_and(|r| r.is_parked(self.boot_counter, now_ms))
    }

    /// Quarantine-aware availability (in-boot breaker only),
    /// consumed by the win64 host spawn gate
    /// (`try_start_win64_host`): a quarantined host parks until its
    /// backoff expires, then the next `try_start_pending_hosts`
    /// tick retries. Also the predicate driver-index selection
    /// consults via `ServiceRegistry::select_host_when`.
    pub fn driver_host_available(&self, host: &str, now_ms: u64) -> bool {
        match self.crash_trackers.iter().find(|(name, _)| name == host) {
            Some((_name, tracker)) => tracker.is_available(now_ms),
            None => true,
        }
    }

    /// Persistent-quarantine key for a built-in native host.
    /// Native hosts are not importer bundles, so there is no
    /// `driver_id@device` pair to key on: the host name plus a
    /// `@builtin` device suffix is the stable key (win64 bundles
    /// use `driver_id@vvvv:dddd`, or `@any` when bindless).
    pub(super) fn native_host_quarantine_key(host: &str) -> String {
        alloc::format!("{host}@builtin")
    }

    /// Spawn gate for built-in native hosts (input, NVMe, snd,
    /// eth): available only when neither the in-boot host breaker
    /// nor the persistent ESP park for the host's own key is
    /// tripped. A parked host is retried by the next supervisor
    /// tick after expiry.
    pub(super) fn native_host_available(&self, host: &str, now_ms: u64) -> bool {
        self.driver_host_available(host, now_ms)
            && !self.driver_quarantined_now(&Self::native_host_quarantine_key(host), now_ms)
    }
}
