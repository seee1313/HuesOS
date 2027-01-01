//! Persistent per-driver crash quarantine (Phase 4 hardening).
//!
//! The in-memory `CrashTracker` (see `quarantine.rs`) parks a crashing
//! *host* for a monotonic-ms quarantine. That is not enough for a
//! crash-looping imported `.sys`: after the park expires — or after a
//! reboot — host-level selection happily picks the same driver again.
//!
//! This module is the persistent mirror, keyed by `(driver_id,
//! device_key)`; built-in native hosts use a `host@builtin` key
//! (see the supervisor's `native_host_quarantine_key`). Records
//! are serialized to the ESP boot partition
//! (`/driver-quarantine`, see `esp_state`) so the quarantine survives
//! reboots. Because the monotonic clock resets every boot, cross-boot
//! time is expressed in *boot counters* (the ESP `/boot-attempt`
//! counter): a tripped breaker parks the driver for
//! [`QUARANTINE_BOOTS`] boots, re-arming one in-boot `quarantine_ms`
//! park per boot until the boot budget is spent. Crash history is
//! retained over a [`CRASH_WINDOW_BOOTS`]-boot window for threshold
//! accounting across reboots.

use alloc::string::String;
use alloc::vec::Vec;

use crate::quarantine::RestartPolicy;

/// Boots a tripped breaker stays parked (current boot included).
pub const QUARANTINE_BOOTS: u32 = 3;
/// Boots over which crash timestamps still count toward the threshold.
pub const CRASH_WINDOW_BOOTS: u32 = 3;

/// One driver's persistent crash/quarantine record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DriverQuarantineRecord {
    /// `driver_id@device_key` (e.g. `e1000e-test@8086:10d3`).
    pub key: String,
    /// Lifetime crashes (never reset by successes; decays with the record).
    pub total_crashes: u64,
    /// `(boot_counter, monotonic_ms_in_boot)` per recent crash.
    pub crashes: Vec<(u32, u64)>,
    /// Boot counter through which the driver is parked (0 = not parked).
    pub quarantine_until_boot: u32,
    /// In-boot monotonic deadline of the current park (0 = none).
    pub quarantine_until_ms: u64,
}

impl DriverQuarantineRecord {
    fn new(key: String) -> Self {
        Self {
            key,
            total_crashes: 0,
            crashes: Vec::new(),
            quarantine_until_boot: 0,
            quarantine_until_ms: 0,
        }
    }

    /// Crashes inside the cross-boot retention window as of `boot`,
    /// mapped into this boot's monotonic domain (older boots'
    /// timestamps are shifted to `now_ms` — they are "recent" for
    /// threshold purposes but their original boot-relative times are
    /// meaningless now, so they count as a fresh-ish strike each).
    pub fn recent_crashes(&self, boot: u32, now_ms: u64) -> Vec<u64> {
        let floor = boot.saturating_sub(CRASH_WINDOW_BOOTS - 1);
        self.crashes
            .iter()
            .filter(|(b, _)| *b >= floor)
            .map(|(b, ms)| if *b == boot { *ms } else { now_ms })
            .collect()
    }

    /// Whether the record parks selection at `boot`/`now_ms`.
    pub fn is_parked(&self, boot: u32, now_ms: u64) -> bool {
        self.quarantine_until_boot >= boot && boot != 0 && self.quarantine_until_ms > now_ms
    }
}

/// The whole quarantine store (usually a handful of records).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DriverQuarantineStore {
    records: Vec<DriverQuarantineRecord>,
}

impl DriverQuarantineStore {
    pub fn new() -> Self {
        Self::default()
    }

    /// Parse the ESP text form written by [`DriverQuarantineStore::serialize`].
    /// Malformed lines are skipped (a torn write must never wedge boot);
    /// records decayed past all windows are dropped entirely.
    pub fn parse(text: &str, current_boot: u32) -> Self {
        let mut store = Self::new();
        for line in text.lines() {
            let Some(record) = parse_line(line) else {
                continue;
            };
            store.decay(record, current_boot);
        }
        store
    }

    /// Serialize all live records to the ESP text form.
    pub fn serialize(&self) -> String {
        let mut out = String::new();
        for r in &self.records {
            let crashes: Vec<String> = r
                .crashes
                .iter()
                .map(|(b, ms)| alloc::format!("{b}:{ms}"))
                .collect();
            out.push_str(&alloc::format!(
                "v1\t{}\t{}\t{}\t{}\t{}\n",
                r.total_crashes,
                r.quarantine_until_boot,
                r.quarantine_until_ms,
                crashes.join(","),
                r.key
            ));
        }
        out
    }

    /// All live records (boot-time tracker seeding).
    pub fn records(&self) -> &[DriverQuarantineRecord] {
        &self.records
    }

    pub fn get(&self, key: &str) -> Option<&DriverQuarantineRecord> {
        self.records.iter().find(|r| r.key == key)
    }

    #[allow(dead_code)] // test/audit surface
    pub fn len(&self) -> usize {
        self.records.len()
    }

    #[allow(dead_code)] // test/audit surface
    pub fn is_empty(&self) -> bool {
        self.records.is_empty()
    }

    /// Record a crash for `key` at `(boot, now_ms)`; returns the
    /// record's park state after the crash. `tripped` is true when
    /// this crash opened (or extended within this boot) the breaker —
    /// the caller mirrors that into the in-memory `CrashTracker`.
    pub fn record_crash(
        &mut self,
        key: &str,
        boot: u32,
        now_ms: u64,
        policy: RestartPolicy,
    ) -> (bool, u64) {
        let record = self.record_mut(key);
        record.total_crashes = record.total_crashes.saturating_add(1);
        record.crashes.push((boot, now_ms));
        let floor = boot.saturating_sub(CRASH_WINDOW_BOOTS - 1);
        record.crashes.retain(|(b, _)| *b >= floor);
        if record.recent_crashes(boot, now_ms).len() as u32 >= policy.max_crashes.max(1)
            && !record.is_parked(boot, now_ms)
        {
            record.quarantine_until_ms = now_ms.saturating_add(policy.quarantine_ms);
            record.quarantine_until_boot = boot.saturating_add(QUARANTINE_BOOTS - 1);
            (true, record.quarantine_until_ms)
        } else {
            (false, record.quarantine_until_ms)
        }
    }

    /// A proven-healthy run forgives the crash window (lifetime total
    /// and an active park are kept, mirroring `CrashTracker`).
    pub fn record_success(&mut self, key: &str) {
        if let Some(record) = self.records.iter_mut().find(|r| r.key == key) {
            record.crashes.clear();
        }
    }

    /// Apply cross-boot decay to a freshly parsed record and keep it
    /// only if it still carries signal (park or recent crashes).
    fn decay(&mut self, mut record: DriverQuarantineRecord, current_boot: u32) {
        let floor = current_boot.saturating_sub(CRASH_WINDOW_BOOTS - 1);
        record.crashes.retain(|(b, _)| *b >= floor);
        if record.quarantine_until_boot < current_boot {
            record.quarantine_until_boot = 0;
            record.quarantine_until_ms = 0;
        }
        let parked = record.quarantine_until_boot >= current_boot && current_boot != 0;
        if parked || !record.crashes.is_empty() {
            self.records.push(record);
        }
    }

    fn record_mut(&mut self, key: &str) -> &mut DriverQuarantineRecord {
        if let Some(pos) = self.records.iter().position(|r| r.key == key) {
            return &mut self.records[pos];
        }
        self.records
            .push(DriverQuarantineRecord::new(String::from(key)));
        let last = self.records.len() - 1;
        &mut self.records[last]
    }
}

/// Parse one `v1` record line; `None` on any malformation.
fn parse_line(line: &str) -> Option<DriverQuarantineRecord> {
    let mut fields = line.split('\t');
    if fields.next()? != "v1" {
        return None;
    }
    let total_crashes: u64 = fields.next()?.parse().ok()?;
    let quarantine_until_boot: u32 = fields.next()?.parse().ok()?;
    let quarantine_until_ms: u64 = fields.next()?.parse().ok()?;
    let crash_field = fields.next()?;
    let key = fields.next()?;
    if key.is_empty() || key.contains('\t') || key.contains('\n') {
        return None;
    }
    let mut crashes = Vec::new();
    if !crash_field.is_empty() {
        for item in crash_field.split(',') {
            let (boot, ms) = item.split_once(':')?;
            crashes.push((boot.parse().ok()?, ms.parse().ok()?));
        }
    }
    Some(DriverQuarantineRecord {
        key: String::from(key),
        total_crashes,
        crashes,
        quarantine_until_boot,
        quarantine_until_ms,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn policy() -> RestartPolicy {
        RestartPolicy::new(100, 5_000, 3, 60_000, 600_000)
    }

    #[test]
    fn third_crash_trips_and_parks_for_quarantine_boots() {
        let mut store = DriverQuarantineStore::new();
        let key = "drv@8086:10d3";
        let (tripped, _) = store.record_crash(key, 5, 1_000, policy());
        assert!(!tripped);
        let (tripped, _) = store.record_crash(key, 5, 2_000, policy());
        assert!(!tripped);
        let (tripped, until) = store.record_crash(key, 5, 3_000, policy());
        assert!(tripped);
        assert_eq!(until, 603_000);
        let Some(record) = store.get(key) else {
            assert!(false, "record present");
            return;
        };
        assert_eq!(record.quarantine_until_boot, 7); // boots 5,6,7
        assert!(record.is_parked(5, 4_000));
        assert!(!record.is_parked(5, 603_000));
        assert_eq!(record.total_crashes, 3);
    }

    #[test]
    fn serialize_parse_round_trip() {
        let mut store = DriverQuarantineStore::new();
        for ms in [100u64, 200, 300] {
            store.record_crash("a@dev", 4, ms, policy());
        }
        store.record_crash("b@dev", 4, 50, policy());
        let text = store.serialize();
        let parsed = DriverQuarantineStore::parse(&text, 4);
        assert_eq!(parsed.len(), 2);
        let Some(a) = parsed.get("a@dev") else {
            assert!(false, "record a present");
            return;
        };
        assert_eq!(a.total_crashes, 3);
        assert_eq!(a.quarantine_until_boot, 6);
        assert_eq!(a.recent_crashes(4, 999).len(), 3);
        let Some(b) = parsed.get("b@dev") else {
            assert!(false, "record b present");
            return;
        };
        assert_eq!(b.total_crashes, 1);
    }

    #[test]
    fn quarantine_decays_after_boot_budget() {
        let mut store = DriverQuarantineStore::new();
        for ms in [100u64, 200, 300] {
            store.record_crash("a@dev", 4, ms, policy());
        }
        let text = store.serialize();
        // Boot 7 is past the parked window (4..=6): park fields clear,
        // crash history (window 3) has also aged out → record dropped.
        let later = DriverQuarantineStore::parse(&text, 7);
        assert!(later.get("a@dev").is_none());
        // Boot 6 is still inside the park.
        let during = DriverQuarantineStore::parse(&text, 6);
        let Some(record) = during.get("a@dev") else {
            assert!(false, "still parked at boot 6");
            return;
        };
        assert_eq!(record.quarantine_until_boot, 6);
    }

    #[test]
    fn malformed_lines_are_skipped() {
        let parsed = DriverQuarantineStore::parse(
            "garbage\nv1\tNaN\t0\t0\t\tk\nv1\t1\t0\t0\t5:notanumber\tk2\nv1\t2\t9\t100\t9:10\tgood@dev\n",
            9,
        );
        assert_eq!(parsed.len(), 1);
        assert!(parsed.get("good@dev").is_some());
    }

    #[test]
    fn success_forgives_window_but_keeps_total_and_park() {
        let mut store = DriverQuarantineStore::new();
        for ms in [100u64, 200, 300] {
            store.record_crash("a@dev", 4, ms, policy());
        }
        store.record_success("a@dev");
        let Some(record) = store.get("a@dev") else {
            assert!(false, "record present after success");
            return;
        };
        assert!(record.crashes.is_empty());
        assert_eq!(record.total_crashes, 3);
        assert!(record.is_parked(4, 400));
    }

    #[test]
    fn crashes_across_boots_accumulate_toward_threshold() {
        let mut store = DriverQuarantineStore::new();
        store.record_crash("a@dev", 4, 100, policy());
        let text = store.serialize();
        let mut store = DriverQuarantineStore::parse(&text, 5);
        store.record_crash("a@dev", 5, 100, policy());
        let (tripped, _) = store.record_crash("a@dev", 5, 200, policy());
        assert!(tripped);
        assert_eq!(store.get("a@dev").map(|r| r.total_crashes), Some(3));
    }
}
