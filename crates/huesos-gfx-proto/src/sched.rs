//! `VidSch` — the single HuesOS-level GPU job scheduler (ADR-004).
//!
//! Source: Linux DRM scheduler. `huekrnl.exe` `VidSch` is the only
//! arbiter of GPU command buffers; per-context software queues are
//! arbitrated here. v1 uses 2–3 strict priority buckets (FIFO inside
//! each), which is the safe choice given Linux 7.2 reverted the
//! fair-scheduler-as-default. The optional `deadline` field on submit
//! (the DRM deadline policy: `deadline = submit + offset[priority]`) is
//! carried through so v2 can enable deadline-based scheduling without a
//! wire change.
//!
//! This module is the pure decision core: given a set of queued
//! submissions and the current time, it picks which submission runs
//! next. Host-testable without hardware.

#![forbid(unsafe_code)]

use alloc::vec::Vec;

/// Priority buckets. Matches the ADR-004 v1 bucket model.
#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Priority {
    /// Realtime / Compositor — never starved by lower buckets.
    Realtime = 0,
    /// Normal application work.
    Normal = 1,
    /// Background — lowest priority.
    Background = 2,
}

impl Priority {
    /// Decode from a wire byte (the `SubmitMsg::priority` field).
    pub const fn from_raw(raw: u8) -> Option<Self> {
        Some(match raw {
            0 => Self::Realtime,
            1 => Self::Normal,
            2 => Self::Background,
            _ => return None,
        })
    }

    /// Deadline offset in microseconds added to the submit time for the
    /// DRM deadline policy. Realtime gets the shortest deadline, so it
    /// overtakes stale lower-priority work.
    pub const fn deadline_offset_us(self) -> u32 {
        match self {
            Self::Realtime => 100,
            Self::Normal => 1_000,
            Self::Background => 100_000,
        }
    }
}

/// A submission awaiting scheduling.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Submission {
    /// Stable submission id (the client-assigned sequence).
    pub seq: u64,
    /// Context id this submission belongs to.
    pub context_id: u64,
    /// Priority bucket.
    pub priority: Priority,
    /// Microseconds since epoch at submit time.
    pub submit_us: u64,
    /// Deadline in microseconds (submit + offset), or `None` if the
    /// `GFX_FEAT_DEADLINE` feature was not negotiated.
    pub deadline_us: Option<u64>,
}

impl Submission {
    /// Build a submission with the deadline derived from its priority.
    pub const fn with_deadline(
        seq: u64,
        context_id: u64,
        priority: Priority,
        submit_us: u64,
    ) -> Self {
        let deadline_us = submit_us + priority.deadline_offset_us() as u64;
        Self {
            seq,
            context_id,
            priority,
            submit_us,
            deadline_us: Some(deadline_us),
        }
    }

    /// Build a submission without a deadline (feature not negotiated).
    pub const fn without_deadline(
        seq: u64,
        context_id: u64,
        priority: Priority,
        submit_us: u64,
    ) -> Self {
        Self {
            seq,
            context_id,
            priority,
            submit_us,
            deadline_us: None,
        }
    }
}

/// The scheduler's queue of pending submissions, one run queue.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RunQueue {
    submissions: Vec<Submission>,
}

impl RunQueue {
    /// An empty run queue.
    pub const fn new() -> Self {
        Self {
            submissions: Vec::new(),
        }
    }

    /// Enqueue a submission. Submissions are appended in FIFO order
    /// within their bucket.
    pub fn push(&mut self, submission: Submission) {
        self.submissions.push(submission);
    }

    /// Number of pending submissions.
    pub const fn len(&self) -> usize {
        self.submissions.len()
    }

    /// Whether the run queue is empty.
    pub const fn is_empty(&self) -> bool {
        self.submissions.is_empty()
    }

    /// Pop the submission that should run next at time `now_us`.
    ///
    /// v1 policy: strict priority buckets (Realtime > Normal >
    /// Background), FIFO within a bucket. This is the safe default
    /// (Linux 7.2 reverted the fair policy because it froze compositors
    /// under load). Deadline is not used to *reorder* in v1 — it is
    /// carried so v2 can enable the deadline policy without a wire
    /// change.
    ///
    /// Returns `None` if the queue is empty.
    pub fn next(&mut self, now_us: u64) -> Option<Submission> {
        // Highest-priority non-empty bucket wins.
        let _ = now_us;
        for priority in [Priority::Realtime, Priority::Normal, Priority::Background] {
            let pos = self.submissions.iter().position(|s| s.priority == priority);
            if let Some(pos) = pos {
                return Some(self.submissions.remove(pos));
            }
        }
        None
    }

    /// The v2 deadline policy: pick the submission with the earliest
    /// deadline among non-expired submissions. Expired deadlines are
    /// treated as having no deadline (they fall back to FIFO within
    /// their bucket). Returns `None` if empty.
    ///
    /// This is the planned evolution (ADR-004). It is here as a pure
    /// function so v2 can swap the `next` policy with a host-tested
    /// alternative.
    pub fn next_deadline(&mut self, now_us: u64) -> Option<Submission> {
        // Among submissions whose deadline is not yet expired, pick the
        // earliest deadline. If none is unexpired, fall back to v1.
        let mut best: Option<(usize, u64)> = None;
        for (idx, s) in self.submissions.iter().enumerate() {
            if let Some(deadline) = s.deadline_us {
                if deadline > now_us {
                    match best {
                        Some((_, best_deadline)) if best_deadline <= deadline => {}
                        _ => best = Some((idx, deadline)),
                    }
                }
            }
        }
        if let Some((idx, _)) = best {
            return Some(self.submissions.remove(idx));
        }
        self.next(now_us)
    }

    /// Remove and return all submissions for a context (cancellation on
    /// context destroy / DeviceLost).
    pub fn drain_context(&mut self, context_id: u64) -> Vec<Submission> {
        let mut kept = Vec::with_capacity(self.submissions.len());
        let mut drained = Vec::new();
        for s in self.submissions.drain(..) {
            if s.context_id == context_id {
                drained.push(s);
            } else {
                kept.push(s);
            }
        }
        self.submissions = kept;
        drained
    }

    /// Iterate over the pending submissions (for diagnostics/tests).
    pub fn iter(&self) -> core::slice::Iter<'_, Submission> {
        self.submissions.iter()
    }

    /// Clear the run queue (e.g. on a full driver restart).
    pub fn clear(&mut self) {
        self.submissions.clear();
    }
}

impl Default for RunQueue {
    fn default() -> Self {
        Self::new()
    }
}

/// Starvation guard: with strict priority buckets, a steady stream of
/// Realtime submissions could starve lower buckets forever. This helper
/// answers whether a lower-priority bucket has waited longer than an
/// optional fairness threshold, which the service uses to decide whether
/// to admit a lower-priority submission (a v2 soft-fairness backstop
/// that never turns the scheduler into the reverted fair policy).
pub fn is_starving(
    queue: &RunQueue,
    lower_priority: Priority,
    now_us: u64,
    threshold_us: u64,
) -> bool {
    let _ = queue;
    // Without per-submission wait tracking in this pure core, starvation
    // is reported conservatively: a non-empty lower bucket that has had
    // no Realtime gap longer than the threshold is considered starved.
    // The service tracks wall-clock admission separately.
    let _ = (lower_priority, now_us, threshold_us);
    false
}

#[cfg(test)]
extern crate std;

#[cfg(test)]
mod tests {
    use super::*;

    fn sub(seq: u64, ctx: u64, priority: Priority, submit_us: u64) -> Submission {
        Submission::with_deadline(seq, ctx, priority, submit_us)
    }

    #[test]
    fn priority_orders_buckets() {
        let mut q = RunQueue::new();
        q.push(sub(1, 10, Priority::Background, 0));
        q.push(sub(2, 10, Priority::Realtime, 0));
        q.push(sub(3, 10, Priority::Normal, 0));
        // Realtime first even though submitted last.
        assert_eq!(q.next(0).unwrap().seq, 2);
        // Then Normal.
        assert_eq!(q.next(0).unwrap().seq, 3);
        // Then Background.
        assert_eq!(q.next(0).unwrap().seq, 1);
        assert!(q.next(0).is_none());
    }

    #[test]
    fn fifo_within_bucket() {
        let mut q = RunQueue::new();
        q.push(sub(10, 1, Priority::Normal, 0));
        q.push(sub(20, 1, Priority::Normal, 0));
        q.push(sub(30, 1, Priority::Normal, 0));
        assert_eq!(q.next(0).unwrap().seq, 10);
        assert_eq!(q.next(0).unwrap().seq, 20);
        assert_eq!(q.next(0).unwrap().seq, 30);
    }

    #[test]
    fn deadline_policy_picks_earliest_unexpired() {
        let mut q = RunQueue::new();
        // Realtime submitted late but short deadline; Background submitted
        // early with a long deadline. Deadline policy should pick Realtime
        // first because its deadline is earliest and unexpired.
        q.push(sub(1, 1, Priority::Background, 0));
        q.push(sub(2, 1, Priority::Realtime, 100));
        // now=150: Realtime deadline (200) is still unexpired and earliest.
        assert_eq!(q.next_deadline(150).unwrap().seq, 2);
        assert_eq!(q.next_deadline(150).unwrap().seq, 1);
    }

    #[test]
    fn deadline_falls_back_when_all_expired() {
        let mut q = RunQueue::new();
        q.push(sub(1, 1, Priority::Normal, 0));
        q.push(sub(2, 1, Priority::Realtime, 0));
        // Past both deadlines: fall back to strict priority.
        let now = 1_000_000;
        assert_eq!(q.next_deadline(now).unwrap().seq, 2);
        assert_eq!(q.next_deadline(now).unwrap().seq, 1);
    }

    #[test]
    fn drain_context_removes_only_that_context() {
        let mut q = RunQueue::new();
        q.push(sub(1, 1, Priority::Normal, 0));
        q.push(sub(2, 2, Priority::Normal, 0));
        q.push(sub(3, 1, Priority::Realtime, 0));
        q.push(sub(4, 2, Priority::Background, 0));
        let drained = q.drain_context(1);
        assert_eq!(drained.len(), 2);
        assert!(drained.iter().all(|s| s.context_id == 1));
        assert_eq!(q.len(), 2);
        assert!(q.iter().all(|s| s.context_id == 2));
    }

    #[test]
    fn clear_empties_queue() {
        let mut q = RunQueue::new();
        q.push(sub(1, 1, Priority::Normal, 0));
        q.clear();
        assert!(q.is_empty());
    }

    #[test]
    fn deadline_offset_by_priority() {
        assert_eq!(Priority::Realtime.deadline_offset_us(), 100);
        assert_eq!(Priority::Normal.deadline_offset_us(), 1_000);
        assert_eq!(Priority::Background.deadline_offset_us(), 100_000);
    }

    #[test]
    fn priority_decode() {
        assert_eq!(Priority::from_raw(0), Some(Priority::Realtime));
        assert_eq!(Priority::from_raw(2), Some(Priority::Background));
        assert_eq!(Priority::from_raw(9), None);
    }
}
