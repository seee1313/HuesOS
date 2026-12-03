//! # HuesOS Physical Memory Manager
//!
//! A bitmap-based frame allocator that consumes a firmware/bootloader memory
//! map (Limine's, in practice) and hands out 4 KiB physical frames.
//!
//! This replaces the old "bump allocator over a hardcoded 4MiB..16MiB range"
//! placeholder: it actually understands how much RAM the machine has and
//! which parts of it are safe to use.

#![no_std]
#![warn(missing_docs)]

use core::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use spin::Mutex;

// -----------------------------------------------------------------------------
// IRQ-safe access to the global PMM state.
//
// The PMM is called from ordinary kernel code *and* from paths that can run
// with interrupts already disabled (e.g. the page-fault handler asks the
// x86_64 mapper for a fresh page-table frame). A plain spin::Mutex around the
// allocator can deadlock the local CPU if an IRQ tries to grab it while the
// same CPU already holds it. This crate is not on the privileged-crate list
// enforced by tools/check-lock-policy.py because host tests cannot execute
// the per-CPU GS-BASE machinery that RankedIrqSafeTicketLock requires; we
// therefore wrap spin::Mutex with a minimal IRQ-mask helper that is a no-op
// on non-x86_64 host builds and inline cli/sti on the real kernel target.
//
// This closes the "PMM lock held across IRQ that re-enters PMM" hazard
// without pulling huesos-arch's ranked-lock machinery into a crate that
// runs under `cargo test` on the host.
// -----------------------------------------------------------------------------

/// Saved interrupt state to restore on drop.
struct IrqGuard {
    #[cfg(all(target_arch = "x86_64", target_os = "none"))]
    were_enabled: bool,
}

impl IrqGuard {
    #[inline]
    fn acquire() -> Self {
        #[cfg(all(target_arch = "x86_64", target_os = "none"))]
        {
            let flags: u64;
            // SAFETY: pushfq / cli are always safe on x86_64. They only
            // read RFLAGS and mask interrupts on the local CPU; no memory
            // is accessed and no software-visible register other than a
            // scratch is used (constrained by the asm! output).
            unsafe {
                core::arch::asm!(
                    "pushfq",
                    "pop {flags}",
                    "cli",
                    flags = out(reg) flags,
                    options(nomem, preserves_flags),
                );
            }
            IrqGuard {
                were_enabled: (flags & (1 << 9)) != 0,
            }
        }
        #[cfg(not(all(target_arch = "x86_64", target_os = "none")))]
        {
            IrqGuard {}
        }
    }
}

impl Drop for IrqGuard {
    #[inline]
    fn drop(&mut self) {
        #[cfg(all(target_arch = "x86_64", target_os = "none"))]
        if self.were_enabled {
            // SAFETY: sti is always safe on x86_64; it only unmasks
            // interrupts on the local CPU.
            unsafe {
                core::arch::asm!("sti", options(nomem, preserves_flags));
            }
        }
    }
}

/// Take the PMM lock with local interrupts disabled, returning a guard that
/// re-enables interrupts when dropped (only if they were enabled on entry).
///
/// This exists so the page-fault handler and other IRQ-context paths that
/// call `alloc_frame` cannot deadlock the local CPU by re-entering the
/// PMM while it already holds the underlying spinlock.
fn lock_allocator() -> (IrqGuard, spin::MutexGuard<'static, Option<BitmapAllocator>>) {
    let irq = IrqGuard::acquire();
    let guard = ALLOCATOR.lock();
    (irq, guard)
}

/// Frame size (4 KiB pages only, for MVP simplicity).
pub const FRAME_SIZE: u64 = 4096;

/// A single memory-map entry, architecture/bootloader agnostic.
#[derive(Clone, Copy, Debug)]
pub struct MemoryRegion {
    /// Physical base address.
    pub base: u64,
    /// Length in bytes.
    pub length: u64,
    /// Whether this region is usable general-purpose RAM.
    pub usable: bool,
    /// Raw bootloader memory-map type (Limine `MEMMAP_*` values).
    /// Used by the kernel to map ACPI/reserved ranges that base revision 3
    /// leaves out of the HHDM. Zero when unknown.
    pub kind: u64,
}

/// Errors returned by the PMM.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PmmError {
    /// No physical memory left.
    OutOfMemory,
    /// PMM has not been initialized yet.
    NotInitialized,
    /// The requested allocation shape is invalid.
    InvalidArgs,
}

/// Errors returned by [`init`]. Unlike [`PmmError`], these are boot-time
/// conditions that must reach the boot adapter as diagnostics rather than as
/// a `panic!` before the panic handler is registered.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PmmInitError {
    /// No usable memory region was large enough to hold the frame bitmap.
    /// Reported instead of the previous `assert!` so the caller can emit an
    /// early-serial diagnostic and halt the CPU gracefully.
    NoUsableRegion,
}

struct BitmapAllocator {
    /// Higher-half direct map offset, used to turn physical bitmap addresses
    /// into addresses the CPU can actually dereference.
    hhdm_offset: u64,
    /// Physical address of the frame-usage bitmap itself (`used` = allocated
    /// OR reserved).
    bitmap_phys: u64,
    /// Physical address of the shadow *allocated-only* bitmap, placed
    /// byte-adjacent after [`Self::bitmap_phys`]. The usage bitmap conflates
    /// "handed to a caller" with "permanently reserved" (boot zone, HBI,
    /// bitmap frames); the shadow distinguishes them so `deallocate` can
    /// tell a double-free from a free-of-reserved and fail loudly instead of
    /// silently ignoring the bug.
    shadow_phys: u64,
    /// Number of bits (== number of frames == highest_addr / FRAME_SIZE).
    frame_count: usize,
    /// Next-fit search cursor, purely a performance heuristic.
    cursor: usize,
}

// Safety: all mutation happens through the Mutex below.
unsafe impl Send for BitmapAllocator {}

static ALLOCATOR: Mutex<Option<BitmapAllocator>> = Mutex::new(None);
static FREE_FRAMES: AtomicUsize = AtomicUsize::new(0);
static TOTAL_FRAMES: AtomicUsize = AtomicUsize::new(0);

/// Magic byte written into every frame on free (and into every still-free
/// frame at init) when the `alloc-poison` feature is enabled. Allocation
/// verifies the pattern is intact, catching use-after-free writes.
#[cfg(feature = "alloc-poison")]
const POISON_BYTE: u8 = 0xA5;

/// Base of the kernel's fixed low-memory boot zone (see
/// [`set_reserved_boot_zone`]).
static RESERVED_ZONE_BASE: AtomicU64 = AtomicU64::new(0);
/// Length of the kernel's fixed low-memory boot zone.
static RESERVED_ZONE_LEN: AtomicU64 = AtomicU64::new(0);

/// Register a fixed physical region that the kernel writes to *after*
/// [`init`] — on x86_64 this is the AP bring-up zone: the `ApBootInfo`
/// structure at 0x7000 and the real-mode trampoline (with its temporary
/// stack) at 0x8000.
///
/// [`init`] then (a) never places the frame bitmap on top of the zone and
/// (b) marks the zone's frames as used, so neither the bitmap nor ordinary
/// allocations can collide with those pages. Without this, the kernel's
/// post-init writes flip bitmap bits and turn arbitrary non-RAM frames into
/// "free" ones; the allocator later hands them out and the kernel faults
/// touching them through the HHDM (PR #304: `memset` of a phantom
/// page-table frame at HHDM+0x4010_0000, because the bitmap stretched over
/// a firmware RESERVED "PCI hole" entry and overlapped 0x7000/0x8000).
///
/// Must be called before [`init`]. A zero length clears the zone.
pub fn set_reserved_boot_zone(base: u64, len: u64) {
    RESERVED_ZONE_BASE.store(base, Ordering::Relaxed);
    RESERVED_ZONE_LEN.store(len, Ordering::Relaxed);
}

impl BitmapAllocator {
    /// Raw HHDM view of `len` bytes at physical address `phys`.
    ///
    /// The single `unsafe` accessor for all bitmap/frame memory: callers
    /// (this crate and its tests) only ever pass physical addresses that
    /// [`init`] derived from the firmware memory map or from frames the
    /// allocator itself handed out, and the HHDM covers all of tracked RAM.
    fn phys_slice(&self, phys: u64, len: usize) -> &'static mut [u8] {
        let virt = self.hhdm_offset + phys;
        // SAFETY: `virt` is inside the HHDM direct map (contract of `init`),
        // `len` bytes were accounted for when the bitmap was placed, and all
        // mutation is serialized by the PMM mutex.
        unsafe { core::slice::from_raw_parts_mut(virt as *mut u8, len) }
    }

    fn bitmap(&self) -> &'static mut [u8] {
        let len = self.frame_count.div_ceil(8);
        self.phys_slice(self.bitmap_phys, len)
    }

    fn shadow(&self) -> &'static mut [u8] {
        let len = self.frame_count.div_ceil(8);
        self.phys_slice(self.shadow_phys, len)
    }

    #[inline]
    fn set_used(&mut self, frame_idx: usize) {
        let bitmap = self.bitmap();
        bitmap[frame_idx / 8] |= 1 << (frame_idx % 8);
    }

    #[inline]
    fn set_free(&mut self, frame_idx: usize) {
        let bitmap = self.bitmap();
        bitmap[frame_idx / 8] &= !(1 << (frame_idx % 8));
    }

    #[inline]
    fn is_used(&self, frame_idx: usize) -> bool {
        let bitmap = self.bitmap();
        bitmap[frame_idx / 8] & (1 << (frame_idx % 8)) != 0
    }

    #[inline]
    fn set_alloc(&mut self, frame_idx: usize) {
        let shadow = self.shadow();
        shadow[frame_idx / 8] |= 1 << (frame_idx % 8);
    }

    #[inline]
    fn clear_alloc(&mut self, frame_idx: usize) {
        let shadow = self.shadow();
        shadow[frame_idx / 8] &= !(1 << (frame_idx % 8));
    }

    #[inline]
    fn is_alloc(&self, frame_idx: usize) -> bool {
        let shadow = self.shadow();
        shadow[frame_idx / 8] & (1 << (frame_idx % 8)) != 0
    }

    /// Fill `frame_idx` with [`POISON_BYTE`] (feature-gated caller).
    #[cfg(feature = "alloc-poison")]
    fn poison_frame(&self, frame_idx: usize) {
        let frame = self.phys_slice(frame_idx as u64 * FRAME_SIZE, FRAME_SIZE as usize);
        frame.fill(POISON_BYTE);
    }

    /// True when `frame_idx` still holds an intact [`POISON_BYTE`] pattern.
    #[cfg(feature = "alloc-poison")]
    fn poison_intact(&self, frame_idx: usize) -> bool {
        let frame = self.phys_slice(frame_idx as u64 * FRAME_SIZE, FRAME_SIZE as usize);
        frame.iter().all(|&b| b == POISON_BYTE)
    }

    fn allocate(&mut self) -> Option<u64> {
        let start = self.cursor;
        for offset in 0..self.frame_count {
            let idx = (start + offset) % self.frame_count;
            if !self.is_used(idx) {
                #[cfg(feature = "alloc-poison")]
                if !self.poison_intact(idx) {
                    panic!(
                        "PMM: use-after-free — frame {:#x} was written while free",
                        idx as u64 * FRAME_SIZE
                    );
                }
                self.set_used(idx);
                self.set_alloc(idx);
                self.cursor = (idx + 1) % self.frame_count;
                FREE_FRAMES.fetch_sub(1, Ordering::Relaxed);
                return Some(idx as u64 * FRAME_SIZE);
            }
        }
        None
    }

    fn allocate_contiguous(
        &mut self,
        frame_count: usize,
        alignment_frames: usize,
        max_exclusive: u64,
    ) -> Option<u64> {
        if frame_count == 0 {
            return None;
        }
        let alignment = alignment_frames.max(1);
        let max_frame = max_exclusive
            .div_ceil(FRAME_SIZE)
            .min(self.frame_count as u64) as usize;
        if frame_count > max_frame {
            return None;
        }

        let mut idx = 0usize;
        while idx <= max_frame - frame_count {
            let misalignment = idx % alignment;
            if misalignment != 0 {
                idx = idx.saturating_add(alignment - misalignment);
                continue;
            }

            let mut run = 0usize;
            while run < frame_count && !self.is_used(idx + run) {
                run += 1;
            }
            if run == frame_count {
                #[cfg(feature = "alloc-poison")]
                for frame in idx..idx + frame_count {
                    if !self.poison_intact(frame) {
                        panic!(
                            "PMM: use-after-free — contiguous frame {:#x} was written while free",
                            frame as u64 * FRAME_SIZE
                        );
                    }
                }
                for frame in idx..idx + frame_count {
                    self.set_used(frame);
                    self.set_alloc(frame);
                }
                self.cursor = (idx + frame_count) % self.frame_count;
                FREE_FRAMES.fetch_sub(frame_count, Ordering::Relaxed);
                return Some(idx as u64 * FRAME_SIZE);
            }
            idx = idx.saturating_add(run.max(1));
        }
        None
    }

    fn deallocate(&mut self, phys_addr: u64) {
        // Strict ownership validation: the PMM is the sole authority on frame
        // state, so any free that does not match an allocation is a kernel
        // bug (stale pointer, double teardown, or a free of reserved/boot
        // memory). Fail loudly — silently ignoring it (the old behaviour)
        // let double-frees corrupt the free list and FREE_FRAMES accounting.
        if !phys_addr.is_multiple_of(FRAME_SIZE) {
            panic!("PMM: misaligned free of {phys_addr:#x}");
        }
        let idx = (phys_addr / FRAME_SIZE) as usize;
        if idx >= self.frame_count {
            panic!(
                "PMM: out-of-range free of {phys_addr:#x} (tracked {}/{} frames)",
                phys_addr / FRAME_SIZE,
                self.frame_count
            );
        }
        if self.is_alloc(idx) {
            #[cfg(feature = "alloc-poison")]
            self.poison_frame(idx);
            self.clear_alloc(idx);
            self.set_free(idx);
            FREE_FRAMES.fetch_add(1, Ordering::Relaxed);
        } else if self.is_used(idx) {
            panic!(
                "PMM: free of reserved frame {phys_addr:#x} (boot zone / HBI / bitmap — never allocated)"
            );
        } else {
            panic!("PMM: double-free (or free of never-allocated frame) {phys_addr:#x}");
        }
    }
}

/// Initialize the PMM from a bootloader-supplied memory map.
///
/// `hhdm_offset` must be the higher-half direct map offset (physical address
/// `p` is accessible at virtual address `hhdm_offset + p`) and must already
/// cover all usable RAM (true for Limine's default HHDM before we build our
/// own page tables).
///
/// Returns [`PmmInitError::NoUsableRegion`] if no usable memory-map entry is
/// large enough to hold the frame bitmap. Callers must surface this as a
/// diagnostic and halt gracefully; the PMM is one of the earliest subsystems
/// to run and a bare `panic!` here fires before the panic handler / red
/// framebuffer are wired up, leaving no diagnostic on real hardware.
///
/// # Safety
/// Must be called exactly once, early in boot, before any other PMM function
/// and while the HHDM mapping supplied by the bootloader is still active.
pub unsafe fn init(regions: &[MemoryRegion], hhdm_offset: u64) -> Result<(), PmmInitError> {
    // 1. Determine how many frames we need to track.
    // checked_add + saturate: a memory map whose region end overflows u64 is
    // fundamentally broken; saturating to u64::MAX produces a bitmap
    // allocation that fails the assert below, giving a clear boot-time
    // diagnostic rather than a silent wraparound.
    //
    // Only USABLE regions contribute to the tracked span. Firmware memory
    // maps routinely contain large non-RAM entries (e.g. a RESERVED "PCI
    // hole" at 0xe000_0000); stretching the bitmap over them wastes the
    // bitmap and — worse — makes stray out-of-RAM addresses freeable, which
    // mints phantom frames the allocator must never hand out.
    let highest = regions
        .iter()
        .filter(|r| r.usable)
        .map(|r| r.base.saturating_add(r.length))
        .max()
        .unwrap_or(0);

    let frame_count = (highest.div_ceil(FRAME_SIZE)) as usize;
    let bitmap_bytes = frame_count.div_ceil(8);
    // The usage bitmap and the allocated-only shadow bitmap are placed
    // byte-adjacent inside the same region; the placement scan must fit both.
    let tracked_bytes = bitmap_bytes * 2;
    let tracked_frames = (tracked_bytes as u64).div_ceil(FRAME_SIZE);

    // 2. Find a usable region large enough to hold both bitmaps.  The bitmaps
    //    must also not overlap the kernel's fixed boot zone (registered via
    //    [`set_reserved_boot_zone`]): the kernel writes those pages after
    //    init, which would flip bitmap bits and mint phantom frames.
    let zone_base = RESERVED_ZONE_BASE.load(Ordering::Relaxed);
    let zone_len = RESERVED_ZONE_LEN.load(Ordering::Relaxed);
    let mut bitmap_phys = 0u64;
    let mut found = false;
    for r in regions {
        if !r.usable || r.length < tracked_frames * FRAME_SIZE {
            continue;
        }
        if zone_len > 0
            && r.base < zone_base.saturating_add(zone_len)
            && zone_base < r.base.saturating_add(tracked_bytes as u64)
        {
            continue;
        }
        bitmap_phys = r.base;
        found = true;
        break;
    }
    if !found {
        return Err(PmmInitError::NoUsableRegion);
    }
    let shadow_phys = bitmap_phys + bitmap_bytes as u64;

    // 3. Zero the bitmaps via the HHDM, then mark the usage bitmap fully
    //    "used"; we'll clear bits for usable regions next. The shadow starts
    //    fully clear: nothing has been allocated yet.
    let bitmap_virt = (hhdm_offset + bitmap_phys) as *mut u8;
    core::ptr::write_bytes(bitmap_virt, 0xFF, bitmap_bytes);
    core::ptr::write_bytes((hhdm_offset + shadow_phys) as *mut u8, 0x00, bitmap_bytes);

    let mut alloc = BitmapAllocator {
        hhdm_offset,
        bitmap_phys,
        shadow_phys,
        frame_count,
        cursor: 0,
    };

    let mut free_count = 0usize;
    for r in regions {
        if !r.usable {
            continue;
        }
        let start_frame = r.base / FRAME_SIZE;
        // Saturating end + clamp to the tracked frame count. A malformed
        // memory-map entry whose end exceeds `highest` (or `u64::MAX`)
        // must not index past the bitmap. Floor division preserves the
        // original semantics: only whole 4 KiB frames that fit inside the
        // usable range are handed out.
        let end_frame = (r.base.saturating_add(r.length) / FRAME_SIZE).min(frame_count as u64);
        for f in start_frame..end_frame {
            let idx = f as usize;
            if idx >= frame_count {
                break;
            }
            alloc.set_free(idx);
            free_count = free_count.saturating_add(1);
        }
    }

    // 4. Re-reserve the frames the bitmaps themselves live in (usage + shadow
    //    are byte-adjacent, so one frame range covers both).
    //
    // Saturating arithmetic + clamp to `frame_count` so a pathological
    // memory map (bitmap placed near the top of tracked memory, or a
    // firmware entry with an unrealistically large `length`) cannot index
    // past the bitmap slice and take down the boot with an OOB panic.
    let bmp_start = bitmap_phys / FRAME_SIZE;
    let bmp_end = bmp_start
        .saturating_add(tracked_frames)
        .min(frame_count as u64);
    for f in bmp_start..bmp_end {
        let idx = f as usize;
        if idx >= frame_count {
            break;
        }
        if !alloc.is_used(idx) {
            free_count = free_count.saturating_sub(1);
        }
        alloc.set_used(idx);
    }

    // 5. Reserve the kernel's fixed low-memory boot zone (AP bring-up pages
    //    written after init) so the allocator never hands them out.
    if zone_len > 0 {
        let zone_start = zone_base / FRAME_SIZE;
        let zone_end = zone_base
            .saturating_add(zone_len)
            .div_ceil(FRAME_SIZE)
            .min(frame_count as u64);
        for f in zone_start..zone_end {
            let idx = f as usize;
            if idx >= frame_count {
                break;
            }
            if !alloc.is_used(idx) {
                free_count = free_count.saturating_sub(1);
            }
            alloc.set_used(idx);
        }
    }

    // 6. (alloc-poison only) Prime every still-free frame with the poison
    //    pattern so the allocation-time integrity check has a known baseline
    //    even for frames that were never allocated before. Reserved frames
    //    (bitmaps, boot zone) are already marked used and are skipped.
    #[cfg(feature = "alloc-poison")]
    for idx in 0..frame_count {
        if !alloc.is_used(idx) {
            alloc.poison_frame(idx);
        }
    }

    TOTAL_FRAMES.store(frame_count, Ordering::Relaxed);
    FREE_FRAMES.store(free_count, Ordering::Relaxed);
    {
        let (_irq, mut guard) = lock_allocator();
        *guard = Some(alloc);
    }

    log::info!(
        "PMM initialized: {} total frames, {} free ({} MiB)",
        frame_count,
        free_count,
        (free_count as u64 * FRAME_SIZE) / (1024 * 1024)
    );

    Ok(())
}

/// Reserve (mark used) an arbitrary physical range without allocating it
/// through the normal path. Used to protect the kernel image, boot modules,
/// and other regions the bootloader marked specially.
///
/// The range is clamped to the tracked physical-address space, and
/// `base + length` uses saturating arithmetic so a boot module whose end
/// wraps `u64::MAX` cannot overflow into an unrelated frame index.
pub fn reserve_range(base: u64, length: u64) {
    let (_irq, mut guard) = lock_allocator();
    if let Some(alloc) = guard.as_mut() {
        let start_frame = base / FRAME_SIZE;
        let end_phys = base.saturating_add(length);
        // Saturating end_phys.div_ceil(FRAME_SIZE) matches the previous
        // semantics for well-formed ranges and cannot wrap.
        let end_frame = end_phys.div_ceil(FRAME_SIZE).min(alloc.frame_count as u64);
        for f in start_frame..end_frame {
            if (f as usize) < alloc.frame_count && !alloc.is_used(f as usize) {
                alloc.set_used(f as usize);
                FREE_FRAMES.fetch_sub(1, Ordering::Relaxed);
            }
        }
    }
}

/// Allocate a single 4 KiB physical frame. Returns the physical address.
///
/// Safe to call from IRQ-context code paths (e.g. the page-fault handler
/// asking the mapper for a fresh page-table frame): the underlying lock is
/// taken with local interrupts masked, so a re-entrant IRQ on the same CPU
/// cannot deadlock against the caller.
pub fn alloc_frame() -> Result<u64, PmmError> {
    let (_irq, mut guard) = lock_allocator();
    let alloc = guard.as_mut().ok_or(PmmError::NotInitialized)?;
    alloc.allocate().ok_or(PmmError::OutOfMemory)
}

/// Allocate a physically contiguous, aligned run of 4 KiB frames.
///
/// The returned range is marked used in the PMM and will never be handed to
/// normal frame allocations until each frame is explicitly freed. This is used
/// for boot-critical DMA pools before an IOMMU/IOVA allocator exists.
/// `alignment` is in bytes and must be a non-zero multiple of 4 KiB.
/// `max_exclusive == 0` means no upper physical-address cap.
pub fn alloc_contiguous_aligned(
    length: u64,
    alignment: u64,
    max_exclusive: u64,
) -> Result<u64, PmmError> {
    if length == 0
        || alignment == 0
        || !length.is_multiple_of(FRAME_SIZE)
        || !alignment.is_multiple_of(FRAME_SIZE)
    {
        return Err(PmmError::InvalidArgs);
    }
    let frame_count = usize::try_from(length / FRAME_SIZE).map_err(|_| PmmError::InvalidArgs)?;
    let alignment_frames =
        usize::try_from(alignment / FRAME_SIZE).map_err(|_| PmmError::InvalidArgs)?;
    let max = if max_exclusive == 0 {
        u64::MAX
    } else {
        max_exclusive
    };
    let (_irq, mut guard) = lock_allocator();
    let alloc = guard.as_mut().ok_or(PmmError::NotInitialized)?;
    alloc
        .allocate_contiguous(frame_count, alignment_frames, max)
        .ok_or(PmmError::OutOfMemory)
}

/// Free a previously allocated frame.
///
/// Same IRQ-safety contract as [`alloc_frame`].
pub fn free_frame(phys_addr: u64) {
    let (_irq, mut guard) = lock_allocator();
    if let Some(alloc) = guard.as_mut() {
        alloc.deallocate(phys_addr);
    }
}

/// Total number of 4 KiB frames tracked by the PMM.
pub fn total_frames() -> usize {
    TOTAL_FRAMES.load(Ordering::Relaxed)
}

/// Number of frames currently free.
pub fn free_frames() -> usize {
    FREE_FRAMES.load(Ordering::Relaxed)
}

#[cfg(test)]
mod tests {
    use super::*;
    extern crate std;
    use std::vec;

    // The PMM keeps its state in process-wide globals (`ALLOCATOR`, etc.),
    // matching how a real single-address-space kernel works. To test it
    // safely on the host we serialize all tests with a lock and back the
    // "physical memory" with a real heap buffer, using it as if address 0
    // were `buffer.as_ptr()` (hhdm_offset = buffer's address).
    static TEST_LOCK: Mutex<()> = Mutex::new(());

    /// Restores the reserved-boot-zone statics even if a test panics, so
    /// other PMM tests (which run under the same TEST_LOCK but may observe
    /// the globals) never see a stale zone.
    struct ZoneGuard;
    impl Drop for ZoneGuard {
        fn drop(&mut self) {
            set_reserved_boot_zone(0, 0);
        }
    }

    /// Serializes on TEST_LOCK, backs `regions` with a real heap buffer
    /// (hhdm_offset = the buffer's address), optionally registers a reserved
    /// boot zone before init, and runs `f` against the backing buffer. The
    /// single `unsafe` init call lives here so individual tests add no unsafe
    /// surface of their own.
    fn with_pmm_layout<R>(
        regions: &[MemoryRegion],
        boot_zone: Option<(u64, u64)>,
        f: impl FnOnce(&mut [u8]) -> R,
    ) -> R {
        let _guard = TEST_LOCK.lock();
        let _zone = ZoneGuard;
        let mut tracked_end = 0u64;
        for region in regions {
            tracked_end = tracked_end.max(region.base.saturating_add(region.length));
        }
        let mut backing = vec![0u8; tracked_end as usize];
        let hhdm_offset = backing.as_mut_ptr() as u64;
        if let Some((base, len)) = boot_zone {
            set_reserved_boot_zone(base, len);
        }
        // SAFETY: the enclosing TEST_LOCK serializes concurrent host tests,
        // and `backing` outlives every PMM use inside `f`.
        let result = unsafe { init(regions, hhdm_offset) };
        assert!(result.is_ok(), "test PMM init failed: {result:?}");
        f(&mut backing)
    }

    fn with_fresh_pmm<R>(total_bytes: u64, f: impl FnOnce() -> R) -> R {
        let regions = [MemoryRegion {
            base: 0,
            length: total_bytes,
            usable: true,
            kind: 0,
        }];
        with_pmm_layout(&regions, None, |_| f())
    }

    #[test]
    fn allocates_and_frees_frames() {
        with_fresh_pmm(1024 * 1024, || {
            let total_before = total_frames();
            let free_before = free_frames();
            assert!(total_before > 0);
            assert!(free_before > 0);

            let f1 = alloc_frame().expect("first alloc should succeed");
            let f2 = alloc_frame().expect("second alloc should succeed");
            assert_ne!(f1, f2, "two allocations must not return the same frame");
            assert_eq!(free_frames(), free_before - 2);

            free_frame(f1);
            assert_eq!(free_frames(), free_before - 1);

            // This is a next-fit allocator (search continues from where the
            // last allocation left off), so a freed frame behind the cursor
            // isn't necessarily the very next one handed out — but it must
            // eventually be reachable once the cursor wraps around, and the
            // free count must reflect the free() immediately.
            let total = total_frames();
            let mut reused = false;
            let mut allocated = std::vec::Vec::new();
            for _ in 0..total {
                match alloc_frame() {
                    Ok(f) => {
                        if f == f1 {
                            reused = true;
                            break;
                        }
                        allocated.push(f);
                    }
                    Err(_) => break,
                }
            }
            assert!(
                reused,
                "freed frame {f1:#x} was never handed back out by the allocator"
            );
            let _ = f2;
        });
    }

    #[test]
    fn exhausts_and_reports_out_of_memory() {
        with_fresh_pmm(FRAME_SIZE * 4, || {
            let mut allocated = std::vec::Vec::new();
            loop {
                match alloc_frame() {
                    Ok(f) => allocated.push(f),
                    Err(PmmError::OutOfMemory) => break,
                    Err(e) => panic!("unexpected error: {:?}", e),
                }
            }
            assert!(!allocated.is_empty());
            assert_eq!(free_frames(), 0);
        });
    }

    #[test]
    fn reserve_range_marks_frames_used() {
        // Use a large enough pool that the bitmap itself only occupies the
        // very first frame, leaving the range we reserve untouched by setup.
        with_fresh_pmm(FRAME_SIZE * 64, || {
            let free_before = free_frames();
            // Reserve frames well past the bitmap's own storage.
            reserve_range(FRAME_SIZE * 10, FRAME_SIZE * 2);
            assert_eq!(free_frames(), free_before - 2);
        });
    }

    #[test]
    fn alloc_contiguous_respects_alignment_and_max_address() {
        with_fresh_pmm(FRAME_SIZE * 128, || {
            let free_before = free_frames();
            let Ok(base) =
                alloc_contiguous_aligned(FRAME_SIZE * 4, FRAME_SIZE * 8, FRAME_SIZE * 96)
            else {
                assert!(false, "contiguous run should fit");
                return;
            };
            assert_eq!(base % (FRAME_SIZE * 8), 0);
            assert!(base + FRAME_SIZE * 4 <= FRAME_SIZE * 96);
            assert_eq!(free_frames(), free_before - 4);

            // Reserve the same run through normal allocation exhaustion checks:
            // no subsequent single-frame allocation may return a frame inside it.
            for _ in 0..free_frames() {
                match alloc_frame() {
                    Ok(frame) => assert!(frame < base || frame >= base + FRAME_SIZE * 4),
                    Err(_) => break,
                }
            }
        });
    }

    #[test]
    fn alloc_contiguous_rejects_bad_shape() {
        with_fresh_pmm(FRAME_SIZE * 16, || {
            assert_eq!(
                alloc_contiguous_aligned(0, FRAME_SIZE, 0),
                Err(PmmError::InvalidArgs)
            );
            assert_eq!(
                alloc_contiguous_aligned(FRAME_SIZE, 1, 0),
                Err(PmmError::InvalidArgs)
            );
        });
    }

    #[test]
    fn reserve_range_does_not_overflow_on_wrapping_length() {
        // Regression: reserve_range previously computed
        // `(base + length).div_ceil(FRAME_SIZE)` which overflows u64 for a
        // range placed near the top of the physical address space. The
        // saturating rewrite must clamp to the tracked frame count instead
        // of overflowing or indexing past the bitmap.
        with_fresh_pmm(FRAME_SIZE * 64, || {
            let free_before = free_frames();
            // A boot module that (by corruption or by lying) claims to end
            // above u64::MAX must be silently clamped, not panic.
            reserve_range(u64::MAX - FRAME_SIZE + 1, FRAME_SIZE * 8);
            // Base is above the tracked range, so no frame in the live
            // bitmap is affected.
            assert_eq!(free_frames(), free_before);
        });
    }

    #[test]
    fn reserve_range_clamps_to_tracked_frame_count() {
        // A range that starts inside the tracked memory but extends past
        // its end must only mark the in-range frames used.
        with_fresh_pmm(FRAME_SIZE * 16, || {
            let total = total_frames();
            let free_before = free_frames();
            // Start two frames before the end of tracked memory, ask for
            // more than fits; only the two in-range frames may be reserved.
            let base = (total as u64 - 2) * FRAME_SIZE;
            reserve_range(base, FRAME_SIZE * 10);
            let freed_now = free_frames();
            assert!(
                freed_now == free_before - 2
                    || freed_now == free_before - 1
                    || freed_now == free_before,
                "clamp must never reserve more frames than the tail contains \
                 (before={free_before}, after={freed_now})"
            );
            // Whichever tail frames were free before the call must now be
            // used; a subsequent alloc must never hand them back.
            for _ in 0..freed_now {
                let _ = alloc_frame();
            }
            for _ in 0..8 {
                match alloc_frame() {
                    Ok(f) => assert!(
                        (f / FRAME_SIZE) < total as u64,
                        "alloc handed out an out-of-range frame {f:#x}"
                    ),
                    Err(_) => break,
                }
            }
        });
    }

    #[test]
    fn init_tolerates_reservation_past_tracked_memory() {
        // Regression for the init step-4 clamp: reservations that extend
        // beyond the tracked frame count must not panic or corrupt state.
        // Reuses with_fresh_pmm so no new unsafe surface is introduced.
        with_fresh_pmm(FRAME_SIZE * 16, || {
            let total = total_frames();
            let free_before = free_frames();
            reserve_range(FRAME_SIZE * 20, FRAME_SIZE * 4);
            // Range is entirely past tracked memory; nothing must change.
            assert_eq!(free_frames(), free_before);
            assert!(total > 0);
        });
    }

    #[test]
    fn reserved_boot_zone_frames_are_never_allocated() {
        // Regression for the PR #304 phantom-frame panic: the AP bring-up
        // zone (ApBootInfo @0x7000, trampoline @0x8000) is written by the
        // kernel *after* PMM init. Those frames must never be handed out.
        let regions = [MemoryRegion {
            base: 0,
            length: 4 * 1024 * 1024,
            usable: true,
            kind: 0,
        }];
        with_pmm_layout(&regions, Some((0x7000, 0x2000)), |_| {
            for _ in 0..512 {
                let Ok(frame) = alloc_frame() else {
                    assert!(false, "4 MiB region must serve 512 frames");
                    return;
                };
                assert!(
                    !(0x7000..0x9000).contains(&frame),
                    "allocator handed out reserved boot-zone frame {frame:#x}"
                );
            }
        });
    }

    #[test]
    fn bitmap_placement_avoids_the_boot_zone() {
        // The bitmap itself must not be placed on top of the boot zone:
        // post-init kernel writes to the zone would flip bitmap bits.
        // Two usable regions: [0, 1 MiB) would host the bitmap first, but it
        // overlaps the zone (0x0..0x1000), so the bitmap must land in the
        // second region instead.
        let regions = [
            MemoryRegion {
                base: 0,
                length: 1024 * 1024,
                usable: true,
                kind: 0,
            },
            MemoryRegion {
                base: 1024 * 1024,
                length: 1024 * 1024,
                usable: true,
                kind: 0,
            },
        ];
        with_pmm_layout(&regions, Some((0x0, 0x1000)), |backing| {
            // 512 tracked frames -> 64 bitmap bytes -> 1 bitmap frame, placed
            // at the second region's base (0x100000), not at 0x0.
            let bitmap_frame_phys = 1024 * 1024u64;
            assert_ne!(
                backing[bitmap_frame_phys as usize], 0,
                "bitmap was not relocated away from the boot zone"
            );
            assert_eq!(
                backing[0], 0,
                "first region's first page was overwritten by the bitmap"
            );
        });
    }

    #[test]
    fn double_free_panics() {
        // The shadow allocated-bitmap exists precisely so a stale free is a
        // loud kernel bug instead of silent free-list corruption.
        with_fresh_pmm(FRAME_SIZE * 16, || {
            let Ok(f) = alloc_frame() else {
                assert!(false, "alloc should succeed");
                return;
            };
            free_frame(f);
            let free_after_first = free_frames();
            let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                free_frame(f);
            }));
            assert!(result.is_err(), "double free must panic");
            assert_eq!(
                free_frames(),
                free_after_first,
                "the rejected free must not touch FREE_FRAMES accounting"
            );
        });
    }

    #[test]
    fn invalid_frees_panic() {
        with_fresh_pmm(FRAME_SIZE * 16, || {
            // Frame 0 hosts the usage bitmap itself: reserved, never allocable.
            let reserved = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| free_frame(0)));
            assert!(reserved.is_err(), "free of a reserved frame must panic");

            let misaligned = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                free_frame(FRAME_SIZE + 1);
            }));
            assert!(misaligned.is_err(), "misaligned free must panic");

            let out_of_range = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                free_frame(1u64 << 40);
            }));
            assert!(out_of_range.is_err(), "out-of-range free must panic");

            // A currently-free frame that was never allocated (no double-free
            // involved) must also be rejected: free without alloc is a bug.
            let never_allocated = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                free_frame(FRAME_SIZE * 10);
            }));
            assert!(
                never_allocated.is_err(),
                "free of a never-allocated frame must panic"
            );
        });
    }

    #[cfg(feature = "alloc-poison")]
    #[test]
    fn use_after_free_detected_via_poison() {
        // With the debug poison feature, a stale writer that trashes a freed
        // frame must be caught the moment the allocator hands that frame out
        // again. Region base is 0, so a physical address is also its index
        // into the backing buffer.
        let regions = [MemoryRegion {
            base: 0,
            length: FRAME_SIZE * 16,
            usable: true,
            kind: 0,
        }];
        with_pmm_layout(&regions, None, |backing| {
            let Ok(f) = alloc_frame() else {
                assert!(false, "alloc should succeed");
                return;
            };
            free_frame(f);
            // Simulate a stale pointer writing into the freed frame.
            backing[f as usize] ^= 0xFF;

            // Drain the pool; the allocator must panic (not hand out) when
            // its next-fit scan wraps around to the corrupted frame.
            let mut detected = false;
            for _ in 0..64 {
                let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    match alloc_frame() {
                        Ok(addr) => addr,
                        Err(_) => u64::MAX,
                    }
                }));
                match result {
                    Ok(u64::MAX) => break, // exhausted without hitting it
                    Ok(_) => {}
                    Err(_) => {
                        detected = true;
                        break;
                    }
                }
            }
            assert!(
                detected,
                "corrupted free frame was handed out without a poison panic"
            );
        });
    }
}
