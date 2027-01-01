//! Timeline fences and the VSync VMO state (§7).
//!
//! A fence is a monotonic counter in a shared VMO (`AtomicU64`);
//! `Event`/`Channel` is used only to sleep/wake a waiter, not to carry
//! the value. This module is the pure decision core for fence signaling,
//! waiting, and the VSync (vblank + applied config stamp) bookkeeping —
//! host-testable without hardware.
//!
//! Synchronization is **explicit only** (the dma-buf split: sync ≠
//! exclusion). The fence value tells a waiter how far the producer has
//! progressed; whether the waiter actually waited is the caller's job.

#![forbid(unsafe_code)]

use alloc::vec::Vec;

/// A timeline fence: a monotonically increasing sequence counter with a
/// name for diagnostics. The backing storage is a shared VMO; this is
/// the in-memory view the service manipulates.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Fence {
    /// Current timeline value.
    pub current: u64,
    /// Monotonically increasing generation (bumps on reset so stale
    /// waiters reject old values).
    pub generation: u64,
}

impl Fence {
    /// A fresh fence starting at `initial`.
    pub const fn new(initial: u64) -> Self {
        Self {
            current: initial,
            generation: 0,
        }
    }

    /// Signal the fence to a new sequence value. Returns the new value.
    pub fn signal(&mut self, seq: u64) -> u64 {
        // Never regress the timeline.
        if seq > self.current {
            self.current = seq;
        }
        self.current
    }

    /// Advance the fence by one step (common for completion rings).
    pub fn advance(&mut self) -> u64 {
        self.current += 1;
        self.current
    }

    /// Whether the fence has reached (or passed) `target`.
    pub fn reached(&self, target: u64) -> bool {
        self.current >= target
    }

    /// Wait result: the sequence the fence had reached when checked.
    ///
    /// Returns the reached value if `target` is satisfied, otherwise
    /// `None` (the waiter should sleep and re-check).
    pub fn check(&self, target: u64) -> Option<u64> {
        if self.reached(target) {
            Some(self.current)
        } else {
            None
        }
    }
}

/// The VSync VMO state: vblank sequence plus the config stamp of the
/// layout physically on the panel (§7). Clients read this without a
/// syscall to know which frame/layout is live.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct VSyncState {
    /// Monotonically increasing vblank sequence counter.
    pub vblank_seq: u64,
    /// Monotonic config stamp of the currently applied display config.
    pub config_stamp: u64,
}

impl VSyncState {
    /// A VSync state starting at zero.
    pub const fn new() -> Self {
        Self {
            vblank_seq: 0,
            config_stamp: 0,
        }
    }

    /// Record a vblank: advance the sequence, optionally updating the
    /// applied config stamp.
    pub fn record_vblank(&mut self, config_stamp: Option<u64>) -> u64 {
        self.vblank_seq += 1;
        if let Some(stamp) = config_stamp {
            if stamp > self.config_stamp {
                self.config_stamp = stamp;
            }
        }
        self.vblank_seq
    }

    /// The current snapshot (for a `VSync` op response).
    pub const fn snapshot(&self) -> huesos_abi::gfx::VSyncMsg {
        huesos_abi::gfx::VSyncMsg {
            vblank_seq: self.vblank_seq,
            config_stamp: self.config_stamp,
        }
    }
}

impl Default for VSyncState {
    fn default() -> Self {
        Self::new()
    }
}

/// A fence wait that has been requested but not yet satisfied. Used by
/// the service to track which waiters are sleeping on a fence so it can
/// wake them when the fence is signaled.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FenceWait {
    /// Fence id the waiter is waiting on.
    pub fence_id: u64,
    /// The sequence value the waiter is waiting to reach.
    pub target: u64,
}

/// Determine which pending waiters are now satisfied by a fence that
/// reached `seq`. Returns the ids of waiters whose target is reached.
///
/// The returned waiters should be woken; their fences are satisfied.
pub fn satisfied_waiters(waiters: &[FenceWait], seq: u64) -> Vec<u64> {
    waiters
        .iter()
        .filter(|w| w.target <= seq)
        .map(|w| w.fence_id)
        .collect()
}

/// Validate that a fence wait target is well-formed: not below the
/// fence's current value (a wait for an already-passed sequence is
/// satisfied immediately, but a target of zero on a fresh fence is a
/// no-op wait the caller should not have issued).
pub fn validate_wait_target(current: u64, target: u64) -> Result<(), huesos_abi::gfx::GfxStatus> {
    if target == 0 {
        return Err(huesos_abi::gfx::GfxStatus::InvalidArg);
    }
    if target <= current {
        // Already reached — the wait is trivially satisfied. Allowed.
        Ok(())
    } else {
        Ok(())
    }
}

#[cfg(test)]
extern crate std;

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;
    use huesos_abi::gfx::GfxStatus;

    #[test]
    fn fence_signal_advances() {
        let mut f = Fence::new(0);
        assert!(f.reached(0));
        f.signal(5);
        assert_eq!(f.current, 5);
        assert!(f.reached(5));
        assert!(!f.reached(6));
    }

    #[test]
    fn fence_never_regresses() {
        let mut f = Fence::new(10);
        f.signal(3);
        assert_eq!(f.current, 10);
    }

    #[test]
    fn fence_check_returns_reached_or_none() {
        let mut f = Fence::new(0);
        f.signal(4);
        assert_eq!(f.check(4), Some(4));
        assert_eq!(f.check(5), None);
    }

    #[test]
    fn fence_advance_increments() {
        let mut f = Fence::new(0);
        assert_eq!(f.advance(), 1);
        assert_eq!(f.advance(), 2);
    }

    #[test]
    fn vsync_records_vblank_and_stamp() {
        let mut v = VSyncState::new();
        v.record_vblank(Some(1));
        v.record_vblank(Some(1));
        v.record_vblank(Some(2));
        assert_eq!(v.vblank_seq, 3);
        assert_eq!(v.config_stamp, 2);
        let snap = v.snapshot();
        assert_eq!(snap.vblank_seq, 3);
        assert_eq!(snap.config_stamp, 2);
    }

    #[test]
    fn vsync_stamp_does_not_regress() {
        let mut v = VSyncState::new();
        v.record_vblank(Some(5));
        v.record_vblank(Some(3));
        assert_eq!(v.config_stamp, 5);
    }

    #[test]
    fn satisfied_waiters_filtered() {
        let waiters = [
            FenceWait {
                fence_id: 1,
                target: 5,
            },
            FenceWait {
                fence_id: 2,
                target: 10,
            },
            FenceWait {
                fence_id: 3,
                target: 5,
            },
        ];
        let got = satisfied_waiters(&waiters, 5);
        assert_eq!(got, vec![1, 3]);
    }

    #[test]
    fn validate_wait_target_rejects_zero() {
        let f = Fence::new(0);
        assert_eq!(
            validate_wait_target(f.current, 0),
            Err(GfxStatus::InvalidArg)
        );
    }

    #[test]
    fn validate_wait_target_allows_reached() {
        let mut f = Fence::new(0);
        f.signal(4);
        assert_eq!(validate_wait_target(f.current, 4), Ok(()));
        assert_eq!(validate_wait_target(f.current, 5), Ok(()));
    }
}
