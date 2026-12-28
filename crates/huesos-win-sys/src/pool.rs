//! Quota-capped tagged pool allocator and lookaside lists (`ExAllocatePool*`,
//! `ExAllocatePool2`, `Ex*LookasideList`) for `driver-host-win64`.
//!
//! All allocations live logically inside `PKRU_KEY_DRIVER` (`key = 0`) while
//! allocation metadata lives inside `PKRU_KEY_SHIM` (`key = 1`). Every free
//! validates bounds, double-free state, and pool tag matching.

use huesos_pe::sys_abi::{
    PoolType, POOL_FLAG_NON_PAGED, POOL_FLAG_PAGED, POOL_FLAG_UNINITIALIZED, POOL_FLAG_USE_QUOTA,
    STATUS_INSUFFICIENT_RESOURCES, STATUS_INVALID_PARAMETER, STATUS_SUCCESS,
};

/// Default pool arena size for a Phase 1 sandbox (`256 KiB`).
pub const DEFAULT_POOL_CAPACITY: usize = 256 * 1024;
/// Maximum concurrent live allocations tracked in the Phase 1 metadata table.
pub const MAX_POOL_SLOTS: usize = 128;
/// Maximum concurrent lookaside lists tracked inside one sandbox.
pub const MAX_LOOKASIDE_LISTS: usize = 16;

/// Opaque handle / offset token returned to `.sys` code (`0` = `NULL`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PoolPtr(pub usize);

impl PoolPtr {
    pub const NULL: Self = Self(0);
    pub const fn is_null(self) -> bool {
        self.0 == 0
    }
}

/// Errors produced by tagged pool and lookaside operations.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PoolError {
    ZeroSize,
    InvalidFlags,
    OutOfMemory,
    QuotaExceeded,
    TableFull,
    InvalidPointer,
    DoubleFree,
    TagMismatch { expected: u32, actual: u32 },
    InvalidLookaside,
}

impl PoolError {
    pub const fn to_ntstatus(self) -> i32 {
        match self {
            Self::ZeroSize | Self::InvalidFlags | Self::InvalidPointer | Self::InvalidLookaside => {
                STATUS_INVALID_PARAMETER
            }
            Self::OutOfMemory | Self::QuotaExceeded | Self::TableFull => {
                STATUS_INSUFFICIENT_RESOURCES
            }
            Self::DoubleFree | Self::TagMismatch { .. } => STATUS_INVALID_PARAMETER,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct PoolSlot {
    active: bool,
    offset: usize,
    size: usize,
    tag: u32,
    quota_charged: bool,
    /// Allocation flags / pool kind retained for audit and leak reporting.
    paged: bool,
}

impl PoolSlot {
    const EMPTY: Self = Self {
        active: false,
        offset: 0,
        size: 0,
        tag: 0,
        quota_charged: false,
        paged: false,
    };
}

/// Fixed-size, quota-enforced tagged pool backed by a caller-supplied arena.
///
/// The backing byte slice resides in the `PKRU_KEY_DRIVER` domain while slot
/// metadata stays isolated inside `PKRU_KEY_SHIM`.
pub struct TaggedPool {
    arena_len: usize,
    quota_limit: usize,
    bytes_used: usize,
    live_count: usize,
    peak_bytes: usize,
    alloc_calls: u64,
    free_calls: u64,
    slots: [PoolSlot; MAX_POOL_SLOTS],
    /// Monotonic arena bump cursor for deterministic Phase 1 placement;
    /// freed blocks are reclaimed by exact first-fit scan.
    freed_spans: [(usize, usize); MAX_POOL_SLOTS],
    freed_count: usize,
    bump_cursor: usize,
    /// Inline backing store (keeps the Phase 1 core zero-heap & `no_std`).
    storage: [u8; DEFAULT_POOL_CAPACITY],
}

impl TaggedPool {
    /// Construct a new empty pool with a byte quota (`<= DEFAULT_POOL_CAPACITY`).
    pub const fn new(quota_limit: usize) -> Self {
        let cap = if quota_limit > DEFAULT_POOL_CAPACITY {
            DEFAULT_POOL_CAPACITY
        } else {
            quota_limit
        };
        Self {
            arena_len: DEFAULT_POOL_CAPACITY,
            quota_limit: cap,
            bytes_used: 0,
            live_count: 0,
            peak_bytes: 0,
            alloc_calls: 0,
            free_calls: 0,
            slots: [PoolSlot::EMPTY; MAX_POOL_SLOTS],
            freed_spans: [(0, 0); MAX_POOL_SLOTS],
            freed_count: 0,
            bump_cursor: 16, // reserve offset 0 as NULL sentinel
            storage: [0u8; DEFAULT_POOL_CAPACITY],
        }
    }

    pub const fn bytes_used(&self) -> usize {
        self.bytes_used
    }

    pub const fn live_allocations(&self) -> usize {
        self.live_count
    }

    pub const fn peak_bytes(&self) -> usize {
        self.peak_bytes
    }

    pub const fn quota_limit(&self) -> usize {
        self.quota_limit
    }

    /// `ExAllocatePool` / `ExAllocatePoolWithTag` / `ExAllocatePoolWithQuotaTag`.
    pub fn ex_allocate_pool_with_tag(
        &mut self,
        pool_type: PoolType,
        size: usize,
        tag: u32,
        charge_quota: bool,
    ) -> Result<PoolPtr, PoolError> {
        let mut flags = match pool_type {
            PoolType::PagedPool => POOL_FLAG_PAGED,
            PoolType::NonPagedPool | PoolType::NonPagedPoolNx => POOL_FLAG_NON_PAGED,
        };
        if charge_quota {
            flags |= POOL_FLAG_USE_QUOTA;
        }
        self.ex_allocate_pool2(flags, size, tag)
    }

    /// `ExAllocatePool2` (zero-initializes unless `POOL_FLAG_UNINITIALIZED`).
    pub fn ex_allocate_pool2(
        &mut self,
        flags: u64,
        size: usize,
        tag: u32,
    ) -> Result<PoolPtr, PoolError> {
        if size == 0 {
            return Err(PoolError::ZeroSize);
        }
        let is_non_paged = (flags & POOL_FLAG_NON_PAGED) != 0;
        let is_paged = (flags & POOL_FLAG_PAGED) != 0;
        if !is_non_paged && !is_paged {
            return Err(PoolError::InvalidFlags);
        }
        let aligned = align_up_16(size).ok_or(PoolError::OutOfMemory)?;
        let next_used = self
            .bytes_used
            .checked_add(aligned)
            .ok_or(PoolError::OutOfMemory)?;
        if next_used > self.quota_limit {
            return Err(PoolError::QuotaExceeded);
        }
        let slot_idx = self
            .slots
            .iter()
            .position(|s| !s.active)
            .ok_or(PoolError::TableFull)?;
        let offset = self.carve(aligned).ok_or(PoolError::OutOfMemory)?;
        let end = offset.checked_add(aligned).ok_or(PoolError::OutOfMemory)?;
        if end > self.storage.len() {
            return Err(PoolError::OutOfMemory);
        }
        if (flags & POOL_FLAG_UNINITIALIZED) == 0 {
            self.storage[offset..end].fill(0);
        }
        self.slots[slot_idx] = PoolSlot {
            active: true,
            offset,
            size: aligned,
            tag,
            quota_charged: (flags & POOL_FLAG_USE_QUOTA) != 0,
            paged: is_paged,
        };
        self.bytes_used = next_used;
        self.live_count = self.live_count.saturating_add(1);
        if self.bytes_used > self.peak_bytes {
            self.peak_bytes = self.bytes_used;
        }
        self.alloc_calls = self.alloc_calls.saturating_add(1);
        Ok(PoolPtr(offset))
    }

    /// `ExFreePool` (skips tag match check).
    pub fn ex_free_pool(&mut self, ptr: PoolPtr) -> Result<(), PoolError> {
        self.free_inner(ptr, None)
    }

    /// `ExFreePoolWithTag` (enforces exact 4-byte tag equality when `tag != 0`).
    pub fn ex_free_pool_with_tag(&mut self, ptr: PoolPtr, tag: u32) -> Result<(), PoolError> {
        self.free_inner(ptr, if tag == 0 { None } else { Some(tag) })
    }

    /// Read-only view of an active allocation's bytes.
    pub fn slice(&self, ptr: PoolPtr) -> Option<&[u8]> {
        let slot = self.find_active(ptr)?;
        self.storage.get(slot.offset..slot.offset + slot.size)
    }

    /// Mutable view of an active allocation's bytes.
    pub fn slice_mut(&mut self, ptr: PoolPtr) -> Option<&mut [u8]> {
        let (offset, size) = {
            let slot = self.find_active(ptr)?;
            (slot.offset, slot.size)
        };
        self.storage.get_mut(offset..offset + size)
    }

    /// Reclaim all remaining live allocations on sandbox teardown, returning
    /// the number of leaked allocations caught.
    pub fn audit_and_reclaim_all(&mut self) -> usize {
        let leaked = self.live_count;
        for slot in &mut self.slots {
            if slot.active {
                if let Some(buf) = self.storage.get_mut(slot.offset..slot.offset + slot.size) {
                    buf.fill(0);
                }
                *slot = PoolSlot::EMPTY;
            }
        }
        self.bytes_used = 0;
        self.live_count = 0;
        self.freed_count = 0;
        self.bump_cursor = 16;
        leaked
    }

    fn find_active(&self, ptr: PoolPtr) -> Option<PoolSlot> {
        if ptr.is_null() {
            return None;
        }
        self.slots
            .iter()
            .copied()
            .find(|s| s.active && s.offset == ptr.0)
    }

    fn free_inner(&mut self, ptr: PoolPtr, expected_tag: Option<u32>) -> Result<(), PoolError> {
        if ptr.is_null() {
            return Err(PoolError::InvalidPointer);
        }
        let Some(idx) = self.slots.iter().position(|s| s.offset == ptr.0) else {
            return Err(PoolError::InvalidPointer);
        };
        let slot = self.slots[idx];
        if !slot.active {
            return Err(PoolError::DoubleFree);
        }
        if let Some(expected) = expected_tag {
            if slot.tag != expected {
                return Err(PoolError::TagMismatch {
                    expected,
                    actual: slot.tag,
                });
            }
        }
        if let Some(buf) = self.storage.get_mut(slot.offset..slot.offset + slot.size) {
            buf.fill(0);
        }
        self.bytes_used = self.bytes_used.saturating_sub(slot.size);
        self.live_count = self.live_count.saturating_sub(1);
        self.free_calls = self.free_calls.saturating_add(1);
        self.slots[idx].active = false;
        if self.freed_count < MAX_LOOKASIDE_LISTS * 8 {
            self.freed_spans[self.freed_count] = (slot.offset, slot.size);
            self.freed_count += 1;
        }
        Ok(())
    }

    fn carve(&mut self, aligned: usize) -> Option<usize> {
        // Prefer an exact/best-fit freed span first to reduce fragmentation.
        let mut best_idx: Option<usize> = None;
        let mut best_size: usize = usize::MAX;
        for i in 0..self.freed_count {
            let (_, sz) = self.freed_spans[i];
            if sz >= aligned && sz < best_size {
                best_size = sz;
                best_idx = Some(i);
            }
        }
        if let Some(idx) = best_idx {
            let (off, sz) = self.freed_spans[idx];
            if sz == aligned {
                self.freed_count -= 1;
                self.freed_spans[idx] = self.freed_spans[self.freed_count];
            } else {
                self.freed_spans[idx] = (off + aligned, sz - aligned);
            }
            return Some(off);
        }
        let end = self.bump_cursor.checked_add(aligned)?;
        if end > self.arena_len {
            return None;
        }
        let off = self.bump_cursor;
        self.bump_cursor = end;
        Some(off)
    }
}

/// Lookaside list descriptor (`NPAGED_LOOKASIDE_LIST` / `PAGED_LOOKASIDE_LIST`).
#[derive(Debug, Clone, Copy)]
pub struct LookasideList {
    pub active: bool,
    pub paged: bool,
    pub block_size: usize,
    pub tag: u32,
    pub max_depth: usize,
    cached: [PoolPtr; 16],
    cached_len: usize,
    pub total_allocs: u64,
    pub alloc_hits: u64,
    pub total_frees: u64,
}

impl LookasideList {
    pub const EMPTY: Self = Self {
        active: false,
        paged: false,
        block_size: 0,
        tag: 0,
        max_depth: 0,
        cached: [PoolPtr::NULL; 16],
        cached_len: 0,
        total_allocs: 0,
        alloc_hits: 0,
        total_frees: 0,
    };
}

/// Table owning lookaside lists inside `PKRU_KEY_SHIM`.
pub struct LookasideTable {
    lists: [LookasideList; MAX_LOOKASIDE_LISTS],
}

impl LookasideTable {
    pub const fn new() -> Self {
        Self {
            lists: [LookasideList::EMPTY; MAX_LOOKASIDE_LISTS],
        }
    }

    pub fn init(
        &mut self,
        paged: bool,
        size: usize,
        tag: u32,
        depth: usize,
    ) -> Result<usize, PoolError> {
        if size == 0 {
            return Err(PoolError::ZeroSize);
        }
        let idx = self
            .lists
            .iter()
            .position(|l| !l.active)
            .ok_or(PoolError::TableFull)?;
        let cap = if depth == 0 || depth > 16 { 16 } else { depth };
        self.lists[idx] = LookasideList {
            active: true,
            paged,
            block_size: size,
            tag,
            max_depth: cap,
            cached: [PoolPtr::NULL; 16],
            cached_len: 0,
            total_allocs: 0,
            alloc_hits: 0,
            total_frees: 0,
        };
        Ok(idx)
    }

    pub fn delete(&mut self, pool: &mut TaggedPool, id: usize) -> Result<i32, PoolError> {
        let list = self.lists.get_mut(id).ok_or(PoolError::InvalidLookaside)?;
        if !list.active {
            return Err(PoolError::InvalidLookaside);
        }
        for i in 0..list.cached_len {
            let ptr = list.cached[i];
            if !ptr.is_null() {
                let _ = pool.ex_free_pool_with_tag(ptr, list.tag);
            }
        }
        *list = LookasideList::EMPTY;
        Ok(STATUS_SUCCESS)
    }

    pub fn alloc(&mut self, pool: &mut TaggedPool, id: usize) -> Result<PoolPtr, PoolError> {
        let list = self.lists.get_mut(id).ok_or(PoolError::InvalidLookaside)?;
        if !list.active {
            return Err(PoolError::InvalidLookaside);
        }
        list.total_allocs = list.total_allocs.saturating_add(1);
        if list.cached_len > 0 {
            list.cached_len -= 1;
            list.alloc_hits = list.alloc_hits.saturating_add(1);
            return Ok(list.cached[list.cached_len]);
        }
        let pool_type = if list.paged {
            PoolType::PagedPool
        } else {
            PoolType::NonPagedPoolNx
        };
        pool.ex_allocate_pool_with_tag(pool_type, list.block_size, list.tag, false)
    }

    pub fn free(
        &mut self,
        pool: &mut TaggedPool,
        id: usize,
        ptr: PoolPtr,
    ) -> Result<(), PoolError> {
        let list = self.lists.get_mut(id).ok_or(PoolError::InvalidLookaside)?;
        if !list.active {
            return Err(PoolError::InvalidLookaside);
        }
        list.total_frees = list.total_frees.saturating_add(1);
        if list.cached_len < list.max_depth {
            list.cached[list.cached_len] = ptr;
            list.cached_len += 1;
            return Ok(());
        }
        pool.ex_free_pool_with_tag(ptr, list.tag)
    }
}

impl Default for LookasideTable {
    fn default() -> Self {
        Self::new()
    }
}

const fn align_up_16(n: usize) -> Option<usize> {
    match n.checked_add(15) {
        Some(v) => Some(v & !15),
        None => None,
    }
}
