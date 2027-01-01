//! TDR (Timeout Detection and Recovery) and the shadow journal (ADR-003).
//!
//! Source: Windows WDDM TDR (two-stage: engine reset, then driver
//! restart) implemented over the project's existing `shadow_arena` /
//! `supervisor/escrow` journal-replay machinery.
//!
//! The shadow journal holds **declarative control-plane state only**:
//! `Allocation`, `MapGpu`, `DisplayConfig`, `PlaneStack`. It never logs
//! `Present`/`Flip` or PM4 contents, so replay is bounded and idempotent.
//!
//! This module is the pure decision core: given the tracked submission
//! progress and the watchdog, it decides TDR stages; given a journal, it
//! replays it against a fresh driver generation. Host-testable.

#![forbid(unsafe_code)]

use alloc::vec::Vec;

use huesos_abi::gfx::GfxStatus;

/// A single declarative journal record (control-plane only). The journal
/// is a list of these; replay applies them in order.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum JournalEntry {
    /// A VMO allocation (id, len).
    Alloc {
        /// VMO object id.
        id: u64,
        /// Backing length in bytes.
        len: u64,
    },
    /// A GPUVM mapping (id, gpuva, len).
    MapGpu {
        /// VMO object id being mapped.
        id: u64,
        /// GPUVA base.
        gpuva: u64,
        /// Mapping length in bytes.
        len: u64,
    },
    /// A display config application (stamp).
    DisplayConfig {
        /// Applied config stamp.
        stamp: u64,
    },
    /// A plane-stack commit (stamp).
    PlaneStack {
        /// Committed plane-stack stamp.
        stamp: u64,
    },
}

/// The shadow journal: an ordered list of declarative entries plus the
/// generation it was written under. On driver restart, the supervisor
/// re-binds a fresh driver and replays this against generation+1.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ShadowJournal {
    /// Generation this journal belongs to.
    pub generation: u64,
    /// Entries in replay order.
    pub entries: Vec<JournalEntry>,
}

impl ShadowJournal {
    /// A fresh journal for `generation`.
    pub const fn new(generation: u64) -> Self {
        Self {
            generation,
            entries: Vec::new(),
        }
    }

    /// Append a declarative entry (idempotent replay target).
    pub fn push(&mut self, entry: JournalEntry) {
        self.entries.push(entry);
    }

    /// Replay the journal against a fresh driver generation. Returns the
    /// new generation after replay (generation + 1), or an error if the
    /// journal is from a stale generation (stale `GpuVaMap` rejection).
    ///
    /// Replay applies entries in order; a `MapGpu` for a `Alloc` that
    /// was not logged is rejected (the journal is the source of truth for
    /// what the driver may program).
    pub fn replay(&self, expected_generation: u64) -> Result<u64, GfxStatus> {
        if self.generation != expected_generation {
            // Stale journal from a previous generation: reject rather
            // than replay an unknown mapping set.
            return Err(GfxStatus::DeviceLost);
        }
        // Validate referential integrity: every MapGpu must reference an
        // earlier Alloc in the journal.
        let mut allocated: Vec<u64> = Vec::new();
        for entry in &self.entries {
            match entry {
                JournalEntry::Alloc { id, .. } => allocated.push(*id),
                JournalEntry::MapGpu { id, .. } => {
                    if !allocated.contains(id) {
                        return Err(GfxStatus::NotBound);
                    }
                }
                JournalEntry::DisplayConfig { .. } | JournalEntry::PlaneStack { .. } => {}
            }
        }
        Ok(expected_generation + 1)
    }
}

/// The state of a single context's submission progress, used by the
/// watchdog to decide TDR.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ContextProgress {
    /// Sequence the context last submitted (submitted_seq).
    pub submitted_seq: u64,
    /// Sequence the context last completed (completed_seq in the Fence
    /// VMO). If `completed_seq < submitted_seq`, work is in flight.
    pub completed_seq: u64,
}

impl ContextProgress {
    /// No work in flight.
    pub const fn idle() -> Self {
        Self {
            submitted_seq: 0,
            completed_seq: 0,
        }
    }

    /// Whether work has been submitted but not yet completed.
    pub fn has_inflight(&self) -> bool {
        self.submitted_seq > self.completed_seq
    }
}

/// TDR stage.
#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TdrStage {
    /// None — no TDR in progress.
    None = 0,
    /// Stage 1: soft engine reset (reset the hung ring, mark the guilty
    /// context DeviceLost; compositor keeps running).
    SoftReset = 1,
    /// Stage 2: hard reset (kill driver-host, FLR, switch to GOP, start
    /// a new driver generation).
    HardReset = 2,
}

impl TdrStage {
    /// Decode from the `TdrAckMsg::stage` field.
    pub const fn from_raw(raw: u8) -> Option<Self> {
        Some(match raw {
            0 => Self::None,
            1 => Self::SoftReset,
            2 => Self::HardReset,
            _ => return None,
        })
    }
}

/// The TDR watchdog state machine for one context.
///
/// Given the watchdog timeout, the current progress, and the time
/// since the last completed submission, it returns the TDR stage to
/// enter (or `None` if no TDR is needed).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TdrWatchdog {
    /// Watchdog timeout in microseconds (2000 ms default, §9).
    pub timeout_us: u64,
    /// Soft-reset acknowledgement timeout in microseconds (500 ms).
    pub soft_ack_timeout_us: u64,
    /// Whether a TDR is already in progress.
    pub in_progress: bool,
    /// The current stage (if in progress).
    pub stage: TdrStage,
    /// Microseconds since the in-flight submission was submitted.
    pub inflight_age_us: u64,
}

impl TdrWatchdog {
    /// The default watchdog (2000 ms timeout, 500 ms soft-ack).
    pub const fn default_timeouts() -> Self {
        Self {
            timeout_us: 2_000_000,
            soft_ack_timeout_us: 500_000,
            in_progress: false,
            stage: TdrStage::None,
            inflight_age_us: 0,
        }
    }

    /// Advance the watchdog: given the context's progress and how long
    /// the in-flight work has been running, decide the TDR stage.
    ///
    /// - No in-flight work → no TDR.
    /// - In-flight work younger than the timeout → no TDR.
    /// - In-flight work older than the timeout → Stage 1 (soft reset),
    ///   unless a TDR is already in progress, in which case we escalate
    ///   to Stage 2 if the soft-reset ack has not arrived in time.
    pub fn tick(&mut self, progress: &ContextProgress) -> TdrStage {
        if progress.completed_seq >= progress.submitted_seq {
            // Work drained; reset any in-progress TDR.
            self.in_progress = false;
            self.stage = TdrStage::None;
            self.inflight_age_us = 0;
            return TdrStage::None;
        }

        if !self.in_progress {
            if self.inflight_age_us >= self.timeout_us {
                self.in_progress = true;
                self.stage = TdrStage::SoftReset;
            }
        } else {
            // A TDR is in progress (soft reset issued). If the soft-reset
            // ack has not arrived within the soft-ack timeout, escalate to
            // hard reset.
            if self.stage == TdrStage::SoftReset
                && self.inflight_age_us >= self.timeout_us + self.soft_ack_timeout_us
            {
                self.stage = TdrStage::HardReset;
            }
        }

        // Advance the inflight age for the next tick.
        self.inflight_age_us = self.inflight_age_us.saturating_add(1);
        self.stage
    }

    /// Called when a TDR stage completes (the driver acked). Resets the
    /// watchdog so the next hang is measured fresh.
    pub fn ack(&mut self, stage: TdrStage) {
        self.in_progress = false;
        self.stage = TdrStage::None;
        self.inflight_age_us = 0;
        let _ = stage;
    }
}

/// Count how many times a context has TDR'd within a window, to decide
/// quarantine (persistent on ESP) after rapid repeated failures.
///
/// The service keeps a rolling count; this helper answers whether the
/// count has exceeded the quarantine threshold.
pub fn should_quarantine(tdr_count: u32, window: u32, threshold: u32) -> bool {
    tdr_count >= threshold && window > 0
}

#[cfg(test)]
extern crate std;

#[cfg(test)]
mod tests {
    use super::*;
    use huesos_abi::gfx::GfxStatus;

    #[test]
    fn progress_idle_vs_inflight() {
        let idle = ContextProgress::idle();
        assert!(!idle.has_inflight());
        let busy = ContextProgress {
            submitted_seq: 5,
            completed_seq: 3,
        };
        assert!(busy.has_inflight());
    }

    #[test]
    fn watchdog_no_tdr_when_idle() {
        let mut w = TdrWatchdog::default_timeouts();
        let stage = w.tick(&ContextProgress::idle());
        assert_eq!(stage, TdrStage::None);
        assert!(!w.in_progress);
    }

    #[test]
    fn watchdog_no_tdr_before_timeout() {
        let mut w = TdrWatchdog::default_timeouts();
        w.inflight_age_us = 1_000_000; // 1s, under the 2s timeout
        let progress = ContextProgress {
            submitted_seq: 5,
            completed_seq: 3,
        };
        assert_eq!(w.tick(&progress), TdrStage::None);
    }

    #[test]
    fn watchdog_enters_soft_reset_at_timeout() {
        let mut w = TdrWatchdog::default_timeouts();
        w.inflight_age_us = w.timeout_us; // exactly at timeout
        let progress = ContextProgress {
            submitted_seq: 5,
            completed_seq: 3,
        };
        assert_eq!(w.tick(&progress), TdrStage::SoftReset);
        assert!(w.in_progress);
    }

    #[test]
    fn watchdog_escalates_to_hard_reset() {
        let mut w = TdrWatchdog::default_timeouts();
        w.inflight_age_us = w.timeout_us + w.soft_ack_timeout_us + 1;
        w.in_progress = true;
        w.stage = TdrStage::SoftReset;
        let progress = ContextProgress {
            submitted_seq: 5,
            completed_seq: 3,
        };
        assert_eq!(w.tick(&progress), TdrStage::HardReset);
    }

    #[test]
    fn watchdog_resets_when_work_drains() {
        let mut w = TdrWatchdog::default_timeouts();
        w.in_progress = true;
        w.stage = TdrStage::SoftReset;
        w.inflight_age_us = 1_000_000;
        // Work completed: no in-flight.
        assert_eq!(w.tick(&ContextProgress::idle()), TdrStage::None);
        assert!(!w.in_progress);
    }

    #[test]
    fn watchdog_ack_clears_state() {
        let mut w = TdrWatchdog::default_timeouts();
        w.in_progress = true;
        w.stage = TdrStage::HardReset;
        w.inflight_age_us = 1_000_000;
        w.ack(TdrStage::HardReset);
        assert!(!w.in_progress);
        assert_eq!(w.stage, TdrStage::None);
    }

    #[test]
    fn journal_replay_ok_on_matching_generation() {
        let mut j = ShadowJournal::new(3);
        j.push(JournalEntry::Alloc { id: 1, len: 4096 });
        j.push(JournalEntry::MapGpu {
            id: 1,
            gpuva: 0x1000,
            len: 4096,
        });
        assert_eq!(j.replay(3), Ok(4));
    }

    #[test]
    fn journal_replay_rejects_stale_generation() {
        let mut j = ShadowJournal::new(3);
        j.push(JournalEntry::Alloc { id: 1, len: 4096 });
        assert_eq!(j.replay(2), Err(GfxStatus::DeviceLost));
    }

    #[test]
    fn journal_replay_rejects_map_without_alloc() {
        let mut j = ShadowJournal::new(1);
        j.push(JournalEntry::MapGpu {
            id: 1,
            gpuva: 0x1000,
            len: 4096,
        });
        assert_eq!(j.replay(1), Err(GfxStatus::NotBound));
    }

    #[test]
    fn journal_replay_allows_control_only_entries() {
        let mut j = ShadowJournal::new(1);
        j.push(JournalEntry::DisplayConfig { stamp: 5 });
        j.push(JournalEntry::PlaneStack { stamp: 5 });
        assert_eq!(j.replay(1), Ok(2));
    }

    #[test]
    fn quarantine_threshold() {
        assert!(should_quarantine(3, 10, 3));
        assert!(!should_quarantine(2, 10, 3));
    }

    #[test]
    fn tdr_stage_decode() {
        assert_eq!(TdrStage::from_raw(0), Some(TdrStage::None));
        assert_eq!(TdrStage::from_raw(1), Some(TdrStage::SoftReset));
        assert_eq!(TdrStage::from_raw(2), Some(TdrStage::HardReset));
        assert_eq!(TdrStage::from_raw(9), None);
    }
}
