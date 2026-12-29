//! Phase 3: IOVA magazine allocator with `Strict` / `LazyFq` TLB modes.
//!
//! A deterministic, fixed-capacity model of the Linux IOVA magazine design:
//! per-size-class LIFO caches ("magazines") absorb the common alloc/free
//! churn, while a bump region carves fresh blocks on refill. Freed blocks go
//! back to their class magazine; overflow blocks are retired (counted, never
//! silently reused) until a future global-pool reclaim pass exists.
//!
//! TLB invalidation policy is explicit (roadmap §7 decision):
//! - [`TlbMode::Strict`] (default): every free invalidates immediately — no
//!   stale-IOTLB window, suitable for untrusted `.sys` DMA.
//! - [`TlbMode::LazyFq`]: frees enqueue a pending invalidation that the host
//!   flushes in batches; faster, but the freed IOVA must not be rehanded to a
//!   device until flushed. The pending queue is observable for tests/audits.

use super::PAGE_SIZE_4K;

/// Magazine capacity per size class.
pub const MAGAZINE_CAP: usize = 8;
/// Pending-invalidation queue capacity (`LazyFq` mode).
pub const MAX_PENDING_INVALIDATIONS: usize = 16;
/// Size classes in pages (powers of two, 4 KiB each).
pub const SIZE_CLASSES_PAGES: [u64; 6] = [1, 2, 4, 8, 16, 32];

/// TLB invalidation mode for freed IOVA blocks.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum TlbMode {
    /// Invalidate synchronously on every free. Default; no stale window.
    #[default]
    Strict,
    /// Defer invalidations into a bounded pending queue flushed in batches.
    LazyFq,
}

/// Allocator errors.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MagazineError {
    /// Requested page count is zero or above the largest size class.
    InvalidSize,
    /// Requested pages are not a power of two (callers must round up first
    /// via [`IovaMagazine::alloc_pages`] rounding, or use exact classes).
    NotPowerOfTwo,
    /// Bump region exhausted below `limit_exclusive`.
    Exhausted,
    /// Base is unaligned or outside `[base, limit)`.
    InvalidFree,
    /// Allocator range itself is invalid (unaligned or empty).
    InvalidRange,
}

/// Cumulative allocator counters (host-visible observability).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct MagazineStats {
    pub allocs: u64,
    pub frees: u64,
    pub magazine_hits: u64,
    pub refills: u64,
    pub retired_blocks: u64,
    pub immediate_invalidations: u64,
    pub lazy_flush_events: u64,
    pub forced_flushes: u64,
}

#[derive(Debug, Clone, Copy)]
struct Magazine {
    slots: [u64; MAGAZINE_CAP],
    len: usize,
}

impl Magazine {
    const fn new() -> Self {
        Self {
            slots: [0; MAGAZINE_CAP],
            len: 0,
        }
    }

    fn pop(&mut self) -> Option<u64> {
        if self.len == 0 {
            return None;
        }
        self.len -= 1;
        Some(self.slots[self.len])
    }

    fn push(&mut self, base: u64) -> bool {
        if self.len >= MAGAZINE_CAP {
            return false;
        }
        self.slots[self.len] = base;
        self.len += 1;
        true
    }
}

#[derive(Debug, Clone, Copy)]
struct PendingInvalidation {
    base: u64,
    pages: u64,
}

/// Fixed-capacity IOVA magazine allocator over `[base, limit_exclusive)`.
#[derive(Debug, Clone)]
pub struct IovaMagazine {
    base: u64,
    limit_exclusive: u64,
    mode: TlbMode,
    bump_next: u64,
    magazines: [Magazine; SIZE_CLASSES_PAGES.len()],
    pending: [PendingInvalidation; MAX_PENDING_INVALIDATIONS],
    pending_len: usize,
    stats: MagazineStats,
}

fn class_index(pages: u64) -> Result<usize, MagazineError> {
    if pages == 0 || pages > *SIZE_CLASSES_PAGES.last().unwrap_or(&0) {
        return Err(MagazineError::InvalidSize);
    }
    if !pages.is_power_of_two() {
        return Err(MagazineError::NotPowerOfTwo);
    }
    match SIZE_CLASSES_PAGES.iter().position(|&c| c == pages) {
        Some(i) => Ok(i),
        None => Err(MagazineError::InvalidSize),
    }
}

/// Smallest size-class page count `>= pages` (rounds the request up).
pub fn round_up_to_class(pages: u64) -> Result<u64, MagazineError> {
    if pages == 0 {
        return Err(MagazineError::InvalidSize);
    }
    for &c in &SIZE_CLASSES_PAGES {
        if pages <= c {
            return Ok(c);
        }
    }
    Err(MagazineError::InvalidSize)
}

impl IovaMagazine {
    /// Create an allocator over `[base, limit_exclusive)` (4 KiB-aligned).
    pub fn new(base: u64, limit_exclusive: u64, mode: TlbMode) -> Result<Self, MagazineError> {
        if !base.is_multiple_of(PAGE_SIZE_4K)
            || !limit_exclusive.is_multiple_of(PAGE_SIZE_4K)
            || limit_exclusive <= base
        {
            return Err(MagazineError::InvalidRange);
        }
        Ok(Self {
            base,
            limit_exclusive,
            mode,
            bump_next: base,
            magazines: [Magazine::new(); SIZE_CLASSES_PAGES.len()],
            pending: [PendingInvalidation { base: 0, pages: 0 }; MAX_PENDING_INVALIDATIONS],
            pending_len: 0,
            stats: MagazineStats::default(),
        })
    }

    pub fn mode(&self) -> TlbMode {
        self.mode
    }

    pub fn stats(&self) -> MagazineStats {
        self.stats
    }

    /// Number of queued (not yet applied) LazyFq invalidations.
    pub fn pending_invalidations(&self) -> usize {
        self.pending_len
    }

    /// Queued invalidation at `index` as `(base, pages)`, if still pending.
    pub fn pending_invalidation_at(&self, index: usize) -> Option<(u64, u64)> {
        if index >= self.pending_len {
            return None;
        }
        self.pending.get(index).map(|p| (p.base, p.pages))
    }

    /// Page-aligned check used by `free`: is `base` inside the range?
    fn in_range(&self, base: u64) -> bool {
        base >= self.base && base < self.limit_exclusive && base.is_multiple_of(PAGE_SIZE_4K)
    }

    /// Carve `count` fresh blocks of `class_pages` from the bump region into
    /// the class magazine; returns the first block for immediate use.
    fn refill(&mut self, class: usize) -> Result<u64, MagazineError> {
        let class_pages = SIZE_CLASSES_PAGES[class];
        let class_bytes = class_pages * PAGE_SIZE_4K;
        let first = self.bump_next;
        if first
            .checked_add(class_bytes)
            .is_none_or(|end| end > self.limit_exclusive)
        {
            return Err(MagazineError::Exhausted);
        }
        let mut blocks = 0usize;
        while blocks < MAGAZINE_CAP {
            let at = self.bump_next + (blocks as u64) * class_bytes;
            match at.checked_add(class_bytes) {
                Some(end) if end <= self.limit_exclusive => {
                    self.magazines[class].slots[blocks] = at;
                    blocks += 1;
                }
                _ => break,
            }
        }
        if blocks == 0 {
            return Err(MagazineError::Exhausted);
        }
        self.bump_next += (blocks as u64) * class_bytes;
        self.magazines[class].len = blocks;
        self.stats.refills = self.stats.refills.saturating_add(1);
        // Pop the last carved block for the caller (LIFO).
        match self.magazines[class].pop() {
            Some(b) => Ok(b),
            None => Err(MagazineError::Exhausted),
        }
    }

    /// Allocate `pages` (exact size class: 1,2,4,8,16,32) or fail cleanly.
    pub fn alloc(&mut self, pages: u64) -> Result<u64, MagazineError> {
        let class = class_index(pages)?;
        self.stats.allocs = self.stats.allocs.saturating_add(1);
        if let Some(base) = self.magazines[class].pop() {
            self.stats.magazine_hits = self.stats.magazine_hits.saturating_add(1);
            return Ok(base);
        }
        self.refill(class)
    }

    /// Allocate rounding `pages` up to the next size class.
    pub fn alloc_pages(&mut self, pages: u64) -> Result<u64, MagazineError> {
        let rounded = round_up_to_class(pages)?;
        self.alloc(rounded)
    }

    /// Free a block previously returned by `alloc`/`alloc_pages` for the
    /// same (rounded) page count. Applies the TLB policy for the mode.
    pub fn free(&mut self, base: u64, pages: u64) -> Result<(), MagazineError> {
        let class = class_index(pages)?;
        if !self.in_range(base) {
            return Err(MagazineError::InvalidFree);
        }
        self.stats.frees = self.stats.frees.saturating_add(1);
        if !self.magazines[class].push(base) {
            // Magazine full: retire the block (counted; reclaimed only by a
            // future global-pool pass). Safety first: never lose track.
            self.stats.retired_blocks = self.stats.retired_blocks.saturating_add(1);
        }
        match self.mode {
            TlbMode::Strict => {
                self.stats.immediate_invalidations =
                    self.stats.immediate_invalidations.saturating_add(1);
            }
            TlbMode::LazyFq => {
                if self.pending_len >= MAX_PENDING_INVALIDATIONS {
                    // Queue full: force-apply everything queued so far.
                    let flushed = self.flush_pending_inner();
                    self.stats.forced_flushes = self.stats.forced_flushes.saturating_add(flushed);
                }
                if self.pending_len < MAX_PENDING_INVALIDATIONS {
                    self.pending[self.pending_len] = PendingInvalidation { base, pages };
                    self.pending_len += 1;
                }
            }
        }
        Ok(())
    }

    fn flush_pending_inner(&mut self) -> u64 {
        let n = self.pending_len as u64;
        self.pending_len = 0;
        n
    }

    /// Apply all queued LazyFq invalidations; returns how many were applied.
    pub fn flush_pending(&mut self) -> usize {
        let n = self.flush_pending_inner();
        if n > 0 {
            self.stats.lazy_flush_events = self.stats.lazy_flush_events.saturating_add(1);
        }
        n as usize
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const BASE: u64 = 0x0000_4000_0000;

    fn alloc_or_none(a: &mut IovaMagazine, pages: u64) -> Option<u64> {
        a.alloc(pages).ok()
    }

    #[test]
    fn magazine_rejects_bad_ranges_and_sizes() {
        assert_eq!(
            IovaMagazine::new(BASE + 1, BASE + 0x10000, TlbMode::Strict).err(),
            Some(MagazineError::InvalidRange)
        );
        assert_eq!(
            IovaMagazine::new(BASE, BASE, TlbMode::Strict).err(),
            Some(MagazineError::InvalidRange)
        );
        let Ok(mut a) = IovaMagazine::new(BASE, BASE + 0x100_0000, TlbMode::Strict) else {
            return;
        };
        assert_eq!(a.alloc(0), Err(MagazineError::InvalidSize));
        assert_eq!(a.alloc(3), Err(MagazineError::NotPowerOfTwo));
        assert_eq!(a.alloc(64), Err(MagazineError::InvalidSize));
        assert_eq!(round_up_to_class(3), Ok(4));
        assert_eq!(round_up_to_class(33), Err(MagazineError::InvalidSize));
        assert_eq!(a.alloc_pages(3).map(|b| b % PAGE_SIZE_4K), Ok(0));
    }

    #[test]
    fn magazine_refill_lifo_reuse_and_exhaustion() {
        let Ok(mut a) = IovaMagazine::new(BASE, BASE + 0x100_0000, TlbMode::Strict) else {
            return;
        };
        let Some(first) = alloc_or_none(&mut a, 1) else {
            return;
        };
        assert_eq!(first % PAGE_SIZE_4K, 0);
        assert_eq!(a.stats().refills, 1);
        assert_eq!(a.free(first, 1), Ok(()));
        // LIFO magazine hit: exactly the same block comes back.
        assert_eq!(alloc_or_none(&mut a, 1), Some(first));
        assert!(a.stats().magazine_hits >= 1);

        // Tiny range: one 2-page block fits, the next allocation exhausts.
        let Ok(mut tiny) = IovaMagazine::new(BASE, BASE + 2 * PAGE_SIZE_4K, TlbMode::Strict) else {
            return;
        };
        assert!(alloc_or_none(&mut tiny, 2).is_some());
        assert_eq!(tiny.alloc(2), Err(MagazineError::Exhausted));
    }

    #[test]
    fn magazine_strict_invalidates_immediately_lazy_queues() {
        let Ok(mut strict) = IovaMagazine::new(BASE, BASE + 0x100_0000, TlbMode::Strict) else {
            return;
        };
        let Some(b) = alloc_or_none(&mut strict, 4) else {
            return;
        };
        assert_eq!(strict.free(b, 4), Ok(()));
        assert_eq!(strict.pending_invalidations(), 0);
        assert_eq!(strict.stats().immediate_invalidations, 1);
        assert_eq!(
            strict.free(BASE - PAGE_SIZE_4K, 4),
            Err(MagazineError::InvalidFree)
        );
        assert_eq!(strict.free(BASE + 1, 4), Err(MagazineError::InvalidFree));

        let Ok(mut lazy) = IovaMagazine::new(BASE, BASE + 0x100_0000, TlbMode::LazyFq) else {
            return;
        };
        let Some(b) = alloc_or_none(&mut lazy, 4) else {
            return;
        };
        assert_eq!(lazy.free(b, 4), Ok(()));
        assert_eq!(lazy.pending_invalidations(), 1);
        assert_eq!(lazy.pending_invalidation_at(0), Some((b, 4)));
        assert_eq!(lazy.pending_invalidation_at(1), None);
        assert_eq!(lazy.stats().immediate_invalidations, 0);
        assert_eq!(lazy.flush_pending(), 1);
        assert_eq!(lazy.pending_invalidations(), 0);
        assert_eq!(lazy.stats().lazy_flush_events, 1);
        assert_eq!(lazy.flush_pending(), 0);
        assert_eq!(lazy.stats().lazy_flush_events, 1);
    }

    #[test]
    fn magazine_overflow_retires_blocks() {
        let Ok(mut a) = IovaMagazine::new(BASE, BASE + 0x100_0000, TlbMode::Strict) else {
            return;
        };
        let mut blocks: [u64; 17] = [0; 17];
        for slot in blocks.iter_mut() {
            match a.alloc(1) {
                Ok(b) => *slot = b,
                Err(_) => return,
            }
        }
        for &b in blocks.iter() {
            assert_eq!(a.free(b, 1), Ok(()));
        }
        // After 17 allocs the magazine still caches 7 blocks from the last
        // refill, so 1 free fits (cap 8) and the remaining 16 retire.
        assert_eq!(a.stats().retired_blocks, 16);
    }
}
