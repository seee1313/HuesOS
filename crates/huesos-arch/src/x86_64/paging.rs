//! Paging: kernel address space + per-process page table management.
//!
//! Frame allocation is backed by `huesos-pmm`'s bitmap allocator (a real
//! physical memory manager fed from the Limine memory map), not a hardcoded
//! bump range.

use crate::{LockRank, RankedIrqSafeTicketLock};
use core::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use x86_64::registers::control::Cr3;
use x86_64::structures::paging::{
    FrameAllocator, FrameDeallocator, Mapper, OffsetPageTable, Page, PageTable, PageTableFlags,
    PhysFrame, Size4KiB,
};
use x86_64::{PhysAddr, VirtAddr};

const TLB_SHOOTDOWN_VECTOR: u8 = 0xF3;
/// FIFO ticket dispensers serializing the global shootdown mailbox while
/// permitting contended waiters to keep interrupts enabled (under a
/// preemption guard) so they can service incoming `TLB_SHOOTDOWN_VECTOR` IPIs.
static TLB_MAILBOX_NEXT: AtomicU64 = AtomicU64::new(0);
static TLB_MAILBOX_SERVING: AtomicU64 = AtomicU64::new(0);
/// Sequence number of the shootdown request whose acknowledgements are
/// currently being counted; 0 = no request in flight.
static TLB_REQ_SEQ: AtomicU64 = AtomicU64::new(0);
/// Monotonic sequence source for shootdown requests.
static TLB_SEQ: AtomicU64 = AtomicU64::new(0);
static TLB_START: AtomicU64 = AtomicU64::new(0);
static TLB_END: AtomicU64 = AtomicU64::new(0);
static TLB_ALL_PCIDS: AtomicU64 = AtomicU64::new(0);
static TLB_TARGET_PCID: AtomicU64 = AtomicU64::new(0);
static TLB_ACKS: AtomicUsize = AtomicUsize::new(0);
static TLB_TARGET_MASK: [AtomicU64; 4] = [const { AtomicU64::new(u64::MAX) }; 4];
static ACTIVE_CPU_CR3: [AtomicU64; huesos_sched::MAX_CPUS] =
    [const { AtomicU64::new(0) }; huesos_sched::MAX_CPUS];

const HW_PCID_SLOTS: usize = 4096;
const CPU_PCID_CACHE_SLOTS: usize = 256;
const EPOCH_MASK_52: u64 = (1u64 << 52) - 1;

static KERNEL_CR3_PHYS: AtomicU64 = AtomicU64::new(0);
static PCID_TABLE: RankedIrqSafeTicketLock<huesos_sched::PcidTable<HW_PCID_SLOTS>> =
    RankedIrqSafeTicketLock::new(huesos_sched::PcidTable::new(), LockRank::ALLOCATOR);
static NEXT_TLB_EPOCH: AtomicU64 = AtomicU64::new(2);
static PCID_CURRENT_EPOCH: [AtomicU64; HW_PCID_SLOTS] =
    [const { AtomicU64::new(1) }; HW_PCID_SLOTS];
static CPU_PCID_CACHE: [[AtomicU64; CPU_PCID_CACHE_SLOTS]; huesos_sched::MAX_CPUS] =
    [const { [const { AtomicU64::new(0) }; CPU_PCID_CACHE_SLOTS] }; huesos_sched::MAX_CPUS];

const KERNEL_STACK_ARENA_PML4_INDEX: usize = 509;
const KERNEL_STACK_ARENA_START: u64 = 0xffff_fe80_0000_0000;
const KERNEL_STACK_ARENA_END: u64 = 0xffff_ff00_0000_0000;
const GUARDED_STACK_POOL_CAP: usize = 64;
const STANDARD_GUARDED_STACK_BYTES: usize = 64 * 1024;
static KERNEL_STACK_ARENA_NEXT: AtomicU64 = AtomicU64::new(KERNEL_STACK_ARENA_START);
static GUARDED_STACK_POOL_64K: [AtomicU64; GUARDED_STACK_POOL_CAP] =
    [const { AtomicU64::new(0) }; GUARDED_STACK_POOL_CAP];

#[inline]
fn local_cpu_index() -> Option<usize> {
    if crate::cpu_local::has_cpu_locals() {
        Some(unsafe { crate::cpu_local::current_cpu_index() })
    } else {
        None
    }
}

#[inline]
fn alloc_tlb_epoch() -> u64 {
    let raw = NEXT_TLB_EPOCH.fetch_add(1, Ordering::Relaxed) & EPOCH_MASK_52;
    if raw == 0 {
        NEXT_TLB_EPOCH.fetch_add(1, Ordering::Relaxed) & EPOCH_MASK_52
    } else {
        raw
    }
}

#[inline]
const fn pack_pcid_epoch(pcid: u16, epoch: u64) -> u64 {
    ((pcid as u64 & 0xfff) << 52) | (epoch & EPOCH_MASK_52)
}

#[inline]
fn lookup_cpu_pcid_epoch(cpu: usize, pcid: u16) -> u64 {
    if cpu >= huesos_sched::MAX_CPUS || pcid == 0 {
        return 0;
    }
    let packed =
        CPU_PCID_CACHE[cpu][(pcid as usize) & (CPU_PCID_CACHE_SLOTS - 1)].load(Ordering::Acquire);
    let cached_pcid = ((packed >> 52) & 0xfff) as u16;
    if cached_pcid == (pcid & 0xfff) {
        packed & EPOCH_MASK_52
    } else {
        0
    }
}

#[inline]
fn record_cpu_pcid_epoch(cpu: usize, pcid: u16, epoch: u64) {
    if cpu < huesos_sched::MAX_CPUS && pcid != 0 {
        CPU_PCID_CACHE[cpu][(pcid as usize) & (CPU_PCID_CACHE_SLOTS - 1)]
            .store(pack_pcid_epoch(pcid, epoch), Ordering::Release);
    }
}

#[inline]
fn cas_cpu_pcid_epoch(cpu: usize, pcid: u16, expected_epoch: u64, next_epoch: u64) {
    if cpu < huesos_sched::MAX_CPUS && pcid != 0 && expected_epoch != 0 {
        let _ = CPU_PCID_CACHE[cpu][(pcid as usize) & (CPU_PCID_CACHE_SLOTS - 1)].compare_exchange(
            pack_pcid_epoch(pcid, expected_epoch),
            pack_pcid_epoch(pcid, next_epoch),
            Ordering::AcqRel,
            Ordering::Relaxed,
        );
    }
}

/// Return the raw hardware `CR3` register value (`pml4_phys | pcid`, bit 63 = 0).
#[inline]
pub fn read_cr3_raw() -> u64 {
    let val: u64;
    // SAFETY: reading `CR3` in Ring 0 has no side effects.
    unsafe {
        core::arch::asm!("mov {}, cr3", out(reg) val, options(nomem, nostack, preserves_flags));
    }
    val
}

#[inline]
fn write_cr3_raw(val: u64) {
    // SAFETY: callers only pass a validated PML4 physical base with optional
    // 12-bit PCID and `CR3_NOFLUSH_BIT` when `CR4.PCIDE` is active.
    unsafe {
        core::arch::asm!("mov cr3, {}", in(reg) val, options(nostack, preserves_flags));
    }
}

/// Physical base address of the shared boot kernel PML4 (`PCID = 0`).
#[inline]
pub fn kernel_cr3_phys() -> u64 {
    KERNEL_CR3_PHYS.load(Ordering::Acquire)
}

/// Record the active PML4 physical address on `cpu` so user-address-space TLB
/// shootdowns only IPI CPUs that actually hold active translations for that CR3.
#[inline]
pub fn note_cpu_active_cr3(cpu: usize, cr3_phys: u64) {
    if cpu < huesos_sched::MAX_CPUS {
        let masked = cr3_phys & !0xfff & !huesos_sched::CR3_NOFLUSH_BIT;
        if ACTIVE_CPU_CR3[cpu].load(Ordering::Relaxed) != masked {
            ACTIVE_CPU_CR3[cpu].store(masked, Ordering::SeqCst);
        }
    }
}

/// Prepare a context-switch `CR3` command on `cpu` for incoming `target_cr3`.
///
/// Updates per-CPU `ACTIVE_CPU_CR3` and the local PCID epoch cache, returning
/// `0` when the active hardware `CR3` already matches `target_cr3` or the exact
/// 64-bit operand (with `CR3_NOFLUSH_BIT` when safe) to load into `CR3`.
#[inline]
pub fn prepare_cr3_switch(cpu: usize, target_cr3: u64) -> u64 {
    let target_pml4 = target_cr3 & !0xfff & !huesos_sched::CR3_NOFLUSH_BIT;
    if target_pml4 == 0 {
        return 0;
    }
    note_cpu_active_cr3(cpu, target_pml4);

    let hw_cr3 = read_cr3_raw();
    let pcid_on = crate::x86_64::cpu::pcid_enabled();
    let target_pcid = if pcid_on {
        (target_cr3 & 0xfff) as u16
    } else {
        0
    };

    // Kernel/idle tasks carry `target_pcid == 0` with `target_pml4 == kernel_cr3_phys()`.
    // Because the shared kernel PML4 maps no lower-half user pages, switching to
    // it with `CR3_NOFLUSH_BIT` preserves both `PCID 0` kernel entries and warm
    // user `PCID 1..4095` entries across `User -> Idle -> User`.
    if pcid_on && target_pcid == 0 && target_pml4 == kernel_cr3_phys() {
        if (hw_cr3 & !huesos_sched::CR3_NOFLUSH_BIT) == target_pml4 {
            return 0;
        }
        return target_pml4 | huesos_sched::CR3_NOFLUSH_BIT;
    }

    let (req_epoch, cached_epoch) = if pcid_on && target_pcid != 0 {
        let req = PCID_CURRENT_EPOCH[target_pcid as usize].load(Ordering::SeqCst);
        let cached = lookup_cpu_pcid_epoch(cpu, target_pcid);
        (req, cached)
    } else {
        (0, 0)
    };

    let decision = huesos_sched::decide_cr3_switch(
        pcid_on,
        hw_cr3,
        target_pml4 | u64::from(target_pcid),
        req_epoch,
        cached_epoch,
    );
    match decision.cr3_write {
        None => 0,
        Some(cmd) => {
            if pcid_on && target_pcid != 0 && !decision.noflush {
                record_cpu_pcid_epoch(cpu, target_pcid, decision.new_cpu_epoch);
            }
            cmd
        }
    }
}

/// Invalidate the requested range on the local CPU as part of an active
/// cross-CPU TLB shootdown request.
pub fn handle_tlb_shootdown() {
    let seq = TLB_REQ_SEQ.load(Ordering::Acquire);
    if seq == 0 {
        return;
    }
    if let Some(cpu) = local_cpu_index() {
        if cpu < huesos_sched::MAX_CPUS {
            let word = TLB_TARGET_MASK[cpu / 64].load(Ordering::Acquire);
            if (word & (1u64 << (cpu % 64))) == 0 {
                return;
            }
        }
    }
    let start = TLB_START.load(Ordering::Acquire);
    let end = TLB_END.load(Ordering::Acquire);
    let all_pcids = TLB_ALL_PCIDS.load(Ordering::Acquire) != 0;
    let target_pcid = TLB_TARGET_PCID.load(Ordering::Acquire) as u16;
    if all_pcids {
        crate::x86_64::cpu::invalidate_all_pcids_local(start, end);
    } else {
        let mut page = start;
        while page < end {
            crate::x86_64::cpu::invalidate_pcid_page(target_pcid, page);
            page = page.saturating_add(4096);
        }
    }
    if TLB_REQ_SEQ.load(Ordering::Acquire) == seq {
        TLB_ACKS.fetch_add(1, Ordering::Release);
    }
}

/// Invalidate a virtual-address range across all PCIDs on every online CPU.
///
/// The caller supplies the number of remote online CPUs expected to
/// acknowledge the IPI and must hold **no** ranked IRQ-disabling locks.
/// Contended callers wait for the FIFO shootdown mailbox with local
/// preemption disabled and interrupts enabled so they remain responsive to
/// incoming `TLB_SHOOTDOWN_VECTOR` IPIs from the current mailbox owner.
pub fn shootdown_range(start: u64, end: u64, expected_remote: usize) {
    let start = start & !0xfff;
    let end = end.saturating_add(0xfff) & !0xfff;
    if start >= end {
        return;
    }

    if expected_remote == 0 {
        crate::x86_64::cpu::invalidate_all_pcids_local(start, end);
        return;
    }

    crate::sync::assert_no_ranked_locks_held();
    let _preempt_guard = crate::x86_64::preemption::disable_preemption();
    let interrupts_were_enabled = x86_64::instructions::interrupts::are_enabled();

    let ticket = TLB_MAILBOX_NEXT.fetch_add(1, Ordering::Relaxed);
    if TLB_MAILBOX_SERVING.load(Ordering::Acquire) != ticket {
        x86_64::instructions::interrupts::enable();
        while TLB_MAILBOX_SERVING.load(Ordering::Acquire) != ticket {
            core::hint::spin_loop();
        }
    }
    x86_64::instructions::interrupts::disable();

    // Tag this request with a fresh sequence number. 0 is reserved for
    // "idle"; the counter is 64-bit, so wraparound is not a practical
    // concern for this workload.
    let mut seq = TLB_SEQ.fetch_add(1, Ordering::Relaxed).wrapping_add(1);
    if seq == 0 {
        seq = 1;
    }

    for mask_word in &TLB_TARGET_MASK {
        mask_word.store(u64::MAX, Ordering::Relaxed);
    }
    TLB_START.store(start, Ordering::Relaxed);
    TLB_END.store(end, Ordering::Relaxed);
    TLB_ALL_PCIDS.store(1, Ordering::Relaxed);
    TLB_TARGET_PCID.store(0, Ordering::Relaxed);
    TLB_ACKS.store(0, Ordering::Relaxed);
    TLB_REQ_SEQ.store(seq, Ordering::Release);

    crate::x86_64::lapic::broadcast_excluding_self(TLB_SHOOTDOWN_VECTOR);
    crate::x86_64::cpu::invalidate_all_pcids_local(start, end);
    // Wait for every remote CPU to acknowledge THIS request. If the
    // in-flight seq changes underneath us, a concurrent shootdown broke
    // the serialization contract: stop waiting on a foreign ack counter
    // rather than spinning on it with interrupts disabled. Our own range
    // is already invalidated locally; the violation is reported below.
    while TLB_REQ_SEQ.load(Ordering::Acquire) == seq
        && TLB_ACKS.load(Ordering::Acquire) < expected_remote
    {
        core::hint::spin_loop();
    }
    // Clear the in-flight marker only if we are still the request in
    // flight; a successor has already replaced the mailbox and owns it.
    let superseded = TLB_REQ_SEQ
        .compare_exchange(seq, 0, Ordering::AcqRel, Ordering::Acquire)
        .is_err();
    TLB_MAILBOX_SERVING.fetch_add(1, Ordering::Release);

    if interrupts_were_enabled {
        x86_64::instructions::interrupts::enable();
    } else {
        x86_64::instructions::interrupts::disable();
    }
    drop(_preempt_guard);

    if superseded {
        use core::fmt::Write;
        let mut w = crate::x86_64::serial::ErrorSerialWriter;
        let _ = writeln!(
            &mut w,
            "[tlb-shootdown] ERROR: concurrent shootdown detected; request {seq} completed without verified remote invalidation"
        );
    }
}

/// Invalidate `[start, end)` for user address space `cr3_val` (`pml4_phys | pcid`).
///
/// Advances `PCID_CURRENT_EPOCH[pcid]` (`SeqCst`) so CPUs not currently running
/// `cr3_val` lazily flush `pcid` upon next context switch, while sending unicast
/// shootdown IPIs solely to sibling CPUs actively executing in `pml4_phys`.
pub fn shootdown_range_for_cr3(cr3_val: u64, start: u64, end: u64) {
    let start = start & !0xfff;
    let end = end.saturating_add(0xfff) & !0xfff;
    if start >= end {
        return;
    }
    let target_cr3 = cr3_val & !0xfff & !huesos_sched::CR3_NOFLUSH_BIT;
    let target_pcid = if crate::x86_64::cpu::pcid_enabled() {
        (cr3_val & 0xfff) as u16
    } else {
        0
    };
    let (prev_ep, next_ep) = if target_pcid != 0 {
        let next = alloc_tlb_epoch();
        let prev = PCID_CURRENT_EPOCH[target_pcid as usize].swap(next, Ordering::SeqCst);
        (prev, next)
    } else {
        (0, 0)
    };
    core::sync::atomic::fence(Ordering::SeqCst);

    let self_cpu = local_cpu_index();
    let mut target_words = [0u64; 4];
    let mut remote_apics = [0u32; huesos_sched::MAX_CPUS];
    let mut remote_count = 0usize;

    for (cpu, slot) in ACTIVE_CPU_CR3.iter().enumerate() {
        if Some(cpu) == self_cpu {
            continue;
        }
        if slot.load(Ordering::Acquire) == target_cr3 {
            if let Some(apic_id) = crate::cpu_local::lapic_id_for_index(cpu) {
                target_words[cpu / 64] |= 1u64 << (cpu % 64);
                remote_apics[remote_count] = apic_id;
                remote_count += 1;
            }
        }
    }

    if remote_count == 0 {
        let active_local = Cr3::read_raw().0.start_address().as_u64() & !0xfff;
        if active_local == target_cr3 || (target_pcid != 0 && crate::x86_64::cpu::invpcid_enabled())
        {
            let mut page = start;
            while page < end {
                crate::x86_64::cpu::invalidate_pcid_page(target_pcid, page);
                page = page.saturating_add(4096);
            }
            if active_local == target_cr3 {
                if let Some(cpu) = self_cpu {
                    cas_cpu_pcid_epoch(cpu, target_pcid, prev_ep, next_ep);
                }
            }
        }
        return;
    }

    crate::sync::assert_no_ranked_locks_held();
    let _preempt_guard = crate::x86_64::preemption::disable_preemption();
    let interrupts_were_enabled = x86_64::instructions::interrupts::are_enabled();

    let ticket = TLB_MAILBOX_NEXT.fetch_add(1, Ordering::Relaxed);
    if TLB_MAILBOX_SERVING.load(Ordering::Acquire) != ticket {
        x86_64::instructions::interrupts::enable();
        while TLB_MAILBOX_SERVING.load(Ordering::Acquire) != ticket {
            core::hint::spin_loop();
        }
    }
    x86_64::instructions::interrupts::disable();

    let mut seq = TLB_SEQ.fetch_add(1, Ordering::Relaxed).wrapping_add(1);
    if seq == 0 {
        seq = 1;
    }

    for (dst, &src) in TLB_TARGET_MASK.iter().zip(target_words.iter()) {
        dst.store(src, Ordering::Relaxed);
    }
    TLB_START.store(start, Ordering::Relaxed);
    TLB_END.store(end, Ordering::Relaxed);
    TLB_ALL_PCIDS.store(0, Ordering::Relaxed);
    TLB_TARGET_PCID.store(u64::from(target_pcid), Ordering::Relaxed);
    TLB_ACKS.store(0, Ordering::Relaxed);
    TLB_REQ_SEQ.store(seq, Ordering::Release);

    for &apic_id in &remote_apics[..remote_count] {
        crate::x86_64::lapic::ipi_vector(apic_id, TLB_SHOOTDOWN_VECTOR);
    }

    let mut page = start;
    while page < end {
        crate::x86_64::cpu::invalidate_pcid_page(target_pcid, page);
        page = page.saturating_add(4096);
    }
    let active_local = Cr3::read_raw().0.start_address().as_u64() & !0xfff;
    if active_local == target_cr3 {
        if let Some(cpu) = self_cpu {
            cas_cpu_pcid_epoch(cpu, target_pcid, prev_ep, next_ep);
        }
    }

    while TLB_REQ_SEQ.load(Ordering::Acquire) == seq
        && TLB_ACKS.load(Ordering::Acquire) < remote_count
    {
        core::hint::spin_loop();
    }

    let _ = TLB_REQ_SEQ.compare_exchange(seq, 0, Ordering::AcqRel, Ordering::Acquire);
    TLB_MAILBOX_SERVING.fetch_add(1, Ordering::Release);

    if interrupts_were_enabled {
        x86_64::instructions::interrupts::enable();
    } else {
        x86_64::instructions::interrupts::disable();
    }
    drop(_preempt_guard);
}

/// Higher-half direct map offset, fixed once at boot before AP release.
static HHDM_OFFSET: AtomicU64 = AtomicU64::new(0);

#[inline]
fn hhdm_offset() -> u64 {
    HHDM_OFFSET.load(Ordering::Acquire)
}

/// Kernel's own mapper over the bootloader-provided top-level table.
static KERNEL_PAGE_TABLE: RankedIrqSafeTicketLock<Option<OffsetPageTable<'static>>> =
    RankedIrqSafeTicketLock::new(None, LockRank::ARCHITECTURE);

/// Frame allocator adapter over `huesos-pmm`.
pub struct PmmFrameAllocator;

unsafe impl FrameAllocator<Size4KiB> for PmmFrameAllocator {
    fn allocate_frame(&mut self) -> Option<PhysFrame<Size4KiB>> {
        huesos_pmm::alloc_frame()
            .ok()
            .map(|addr| PhysFrame::containing_address(PhysAddr::new(addr)))
    }
}

impl FrameDeallocator<Size4KiB> for PmmFrameAllocator {
    unsafe fn deallocate_frame(&mut self, frame: PhysFrame<Size4KiB>) {
        huesos_pmm::free_frame(frame.start_address().as_u64());
    }
}

/// Initialize paging with `phys_offset` from Limine HHDM.
///
/// # Safety
/// `phys_offset` must be a valid higher-half direct map covering all
/// physical memory, and the PMM must already be initialized.
pub unsafe fn init(phys_offset: VirtAddr) {
    HHDM_OFFSET.store(phys_offset.as_u64(), Ordering::Release);
    let (level_4_frame, _) = Cr3::read_raw();
    let boot_cr3 = level_4_frame.start_address().as_u64();
    KERNEL_CR3_PHYS.store(boot_cr3, Ordering::Release);
    note_cpu_active_cr3(0, boot_cr3);
    let level_4_table = unsafe {
        let phys = level_4_frame.start_address();
        let virt = phys_offset + phys.as_u64();
        let pml4: &mut PageTable = &mut *virt.as_mut_ptr();
        if pml4[KERNEL_STACK_ARENA_PML4_INDEX].is_unused() {
            if let Ok(pdpt_phys) = huesos_pmm::alloc_frame() {
                let pdpt_virt = phys_offset + pdpt_phys;
                let pdpt: &mut PageTable = &mut *pdpt_virt.as_mut_ptr();
                pdpt.zero();
                pml4[KERNEL_STACK_ARENA_PML4_INDEX].set_addr(
                    PhysAddr::new(pdpt_phys),
                    PageTableFlags::PRESENT | PageTableFlags::WRITABLE | PageTableFlags::NO_EXECUTE,
                );
            }
        }
        pml4
    };
    *KERNEL_PAGE_TABLE.lock() = Some(OffsetPageTable::new(level_4_table, phys_offset));
}

/// Translate a physical address to a kernel-accessible virtual address via
/// the HHDM.
pub fn phys_to_virt(phys: u64) -> VirtAddr {
    VirtAddr::new(hhdm_offset() + phys)
}

/// Failure while mutating the shared kernel page table.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum KernelPageError {
    /// Paging initialization has not installed the kernel mapper.
    NotInitialized,
    /// The PMM could not allocate a data or intermediate table frame.
    OutOfMemory,
    /// The virtual page already has a mapping.
    AlreadyMapped,
    /// A huge parent mapping prevents insertion of a 4 KiB page.
    ParentHugePage,
    /// The requested physical range overflows the address space.
    Overflow,
}

/// Map `page` to `frame` with `flags` in the *kernel* address space.
pub fn map_page(
    page: Page<Size4KiB>,
    frame: PhysFrame<Size4KiB>,
    flags: PageTableFlags,
) -> Result<(), KernelPageError> {
    use x86_64::structures::paging::mapper::MapToError;

    let mut guard = KERNEL_PAGE_TABLE.lock();
    let mapper = guard.as_mut().ok_or(KernelPageError::NotInitialized)?;
    let flush =
        unsafe { mapper.map_to(page, frame, flags, &mut PmmFrameAllocator) }.map_err(|error| {
            match error {
                MapToError::FrameAllocationFailed => KernelPageError::OutOfMemory,
                MapToError::PageAlreadyMapped(_) => KernelPageError::AlreadyMapped,
                MapToError::ParentEntryHugePage => KernelPageError::ParentHugePage,
            }
        })?;
    flush.flush();
    Ok(())
}

/// Ensure that `[phys_base, phys_base + length)` is reachable via the HHDM.
///
/// Limine base revision 3 only maps a subset of the memory map into the HHDM
/// (usable / bootloader-reclaimable / executable+modules / framebuffer).
/// ACPI tables, ACPI NVS and other reserved regions are *not* mapped, so
/// reading the RSDP/XSDT/MADT through `hhdm + phys` page-faults. This helper
/// installs HHDM mappings (`virt = hhdm + phys -> phys`) for the requested
/// range with the given 4 KiB policy. Pages that are already present (as
/// 4 KiB leaves or inside Limine's 2 MiB HHDM huge pages) have their flags
/// forced to the requested set — huge-page leaves are split into 4 KiB pages
/// first so e.g. `NO_CACHE` MMIO windows are never left write-back.
///
/// # Safety / requirements
/// - [`init`] must have been called (kernel mapper live).
/// - The PMM must be initialized so intermediate page-table frames can be
///   allocated if a new PT/PD is needed.
pub fn map_hhdm_range(phys_base: u64, length: u64) -> Result<(), KernelPageError> {
    // W^X for HHDM data windows: ACPI/RSDP/MMIO ranges never need to be
    // executed from, and marking them NX blocks a write-what-where in the
    // higher half from being reused as a code-execution gadget. Callers
    // that genuinely need executable HHDM pages must use
    // `map_hhdm_range_flags` with an explicit flag set (there are none in
    // the current kernel).
    map_hhdm_range_flags(
        phys_base,
        length,
        PageTableFlags::PRESENT | PageTableFlags::WRITABLE | PageTableFlags::NO_EXECUTE,
    )
}

/// Like [`map_hhdm_range`], but with explicit page flags (e.g. `NO_CACHE` for MMIO).
pub fn map_hhdm_range_flags(
    phys_base: u64,
    length: u64,
    flags: PageTableFlags,
) -> Result<(), KernelPageError> {
    map_phys_range(phys_base, length, flags, phys_to_virt)
}

/// Identity-map `[phys_base, phys_base + length)` so `virt == phys`.
///
/// Required for the AP trampoline: after it enables paging with the kernel
/// CR3 it still loads RSP/entry from absolute addresses `0x7008` / `0x7010`.
/// Base revision 3 dropped the unconditional low 4 GiB identity map, so we
/// must reinstall the few pages the trampoline needs.
///
/// Deliberately **not** `NO_EXECUTE`: the trampoline itself executes from
/// this range (it jumps to `AP_TRAMPOLINE_PHYS` in long mode before hopping
/// into the higher-half kernel), so setting NX here would #GP the AP on
/// its first instruction. Callers that only need a data identity mapping
/// should compose `map_phys_range` with their own flag set.
pub fn map_identity_range(phys_base: u64, length: u64) -> Result<(), KernelPageError> {
    map_phys_range(
        phys_base,
        length,
        PageTableFlags::PRESENT | PageTableFlags::WRITABLE,
        VirtAddr::new,
    )
}

/// Stamp `NO_EXECUTE` on every 4 KiB page in the higher-half virtual
/// range `[start, end)`. Pages that are unmapped or already NX are
/// silently skipped; huge-page parent entries are skipped as well
/// because HuesOS's linker script page-aligns each load segment, so
/// no huge page ever covers one of the ranges we stamp here.
///
/// This is intended for kernel-image data ranges (`.rodata`, `.data`,
/// `.bss`, `.limine_requests`) — never for `.text`, which must remain
/// executable. See [`apply_kernel_wx`].
///
/// # Errors
/// Returns [`KernelPageError::NotInitialized`] if paging has not been
/// initialized yet. Individual per-page failures do not surface as
/// errors: this hardening pass is opportunistic and never worth
/// halting the boot for.
///
/// # Safety
/// Must run after [`init`] and after EFER.NXE is set on the current
/// CPU (established by [`crate::cpu::enable_memory_protection`]).
pub fn stamp_nx_range(start: u64, end: u64) -> Result<(), KernelPageError> {
    use x86_64::structures::paging::mapper::{FlagUpdateError, Translate, TranslateResult};

    if start >= end {
        return Ok(());
    }
    let mut guard = KERNEL_PAGE_TABLE.lock();
    let mapper = guard.as_mut().ok_or(KernelPageError::NotInitialized)?;

    let mut virt = start & !0xfff;
    let last = (end - 1) & !0xfff;
    loop {
        let page = Page::<Size4KiB>::containing_address(VirtAddr::new(virt));
        // Peek the current flags so we can OR in NO_EXECUTE without
        // clobbering PRESENT / WRITABLE / other bits Limine set at load
        // time. TranslateResult::Mapped exposes the leaf-entry flags.
        if let TranslateResult::Mapped { flags: current, .. } =
            mapper.translate(page.start_address())
        {
            let target = current | PageTableFlags::NO_EXECUTE;
            if target != current {
                // SAFETY: mapper is the kernel PML4; the page is
                // mapped (per the Translate check above); we only OR
                // NX in and preserve every other bit. `update_flags`
                // still enforces its own preconditions internally and
                // returns Err for a huge-page parent entry, which we
                // treat as a benign skip rather than an error.
                match unsafe { mapper.update_flags(page, target) } {
                    Ok(flush) => flush.flush(),
                    Err(FlagUpdateError::PageNotMapped)
                    | Err(FlagUpdateError::ParentEntryHugePage) => {}
                }
            }
        }
        if virt == last {
            break;
        }
        // Saturating on overflow guards against a caller passing
        // `end == u64::MAX`; higher-half kernel ranges never
        // approach that value.
        let next = virt.saturating_add(4096);
        if next <= virt {
            break;
        }
        virt = next;
    }
    Ok(())
}

/// Post-init W^X sweep for the kernel image.
///
/// Walks the non-`.text` load segments (`.limine_requests`, `.rodata`,
/// `.data`, `.bss`) exported by `scripts/linker.ld` and stamps
/// `NO_EXECUTE` on every 4 KiB page they cover. `.text` is the only
/// higher-half range that must remain executable and is intentionally
/// not touched.
///
/// This turns a hypothetical write-what-where in kernel data into a
/// `#PF` NX-violation instead of a code-execution primitive. It is a
/// hardening layer on top of [`flags::KERNEL_RW`] (which already sets
/// `NO_EXECUTE` on every mapping installed *by us* through
/// [`init::heap_init`] etc.); this sweep additionally covers the
/// pages *Limine* installed at load time before we owned the mapper.
///
/// The kernel boots successfully whether or not this succeeds; a
/// failure only removes the extra hardening layer.
///
/// # Safety
/// Same contract as [`stamp_nx_range`].
pub fn apply_kernel_wx() -> Result<(), KernelPageError> {
    extern "C" {
        static __huesos_limine_requests_start: u8;
        static __huesos_limine_requests_end: u8;
        static __huesos_rodata_start: u8;
        static __huesos_rodata_end: u8;
        static __huesos_data_start: u8;
        static __huesos_data_end: u8;
    }
    // Taking the address of an extern static via `addr_of!` is safe
    // (no dereference); we cast to u64 for the byte-range API.
    let (rq_start, rq_end, ro_start, ro_end, da_start, da_end) = (
        core::ptr::addr_of!(__huesos_limine_requests_start) as u64,
        core::ptr::addr_of!(__huesos_limine_requests_end) as u64,
        core::ptr::addr_of!(__huesos_rodata_start) as u64,
        core::ptr::addr_of!(__huesos_rodata_end) as u64,
        core::ptr::addr_of!(__huesos_data_start) as u64,
        core::ptr::addr_of!(__huesos_data_end) as u64,
    );
    stamp_nx_range(rq_start, rq_end)?;
    stamp_nx_range(ro_start, ro_end)?;
    stamp_nx_range(da_start, da_end)?;
    Ok(())
}

/// Split the 2 MiB huge-page leaf covering `page` into 512 present 4 KiB
/// leaves, preserving the original leaf's permissions (minus the huge-page
/// bit) on every leaf.
///
/// Limine maps usable RAM into the HHDM as 2 MiB pages, so an MMIO/ACPI
/// window falling inside one of those leaves would otherwise stay
/// write-back/cacheable no matter which flags a caller requests — the old
/// code silently skipped `ParentEntryHugePage` and the requested
/// `NO_CACHE`/`NO_EXECUTE` policy never landed. Splitting trades 2 MiB of
/// TLB coverage for per-4 KiB caching/execute control.
///
/// Callers derive the virtual address from the physical one 1:1
/// (`phys_to_virt` / identity), and the HHDM leaves map the same physical
/// range 1:1, so after the split the requested frame is already backed by
/// the matching leaf — no remap is needed, only the flag enforcement that
/// the caller performs afterwards.
///
/// Only 2 MiB leaves are split. A 1 GiB leaf would need 513 additional
/// table frames and never occurs in HuesOS's boot mappings (Limine uses
/// 2 MiB HHDM leaves), so it is reported as [`KernelPageError::ParentHugePage`]
/// instead of being silently ignored.
///
/// Note: splitting affects only this page-table hierarchy. If the same
/// physical memory is reachable through another mapping (e.g. a second
/// alias), that alias keeps its old attributes until it is split too.
///
/// # Safety
/// The caller must hold the kernel page-table lock, and `page` must be
/// covered by a present mapping in the *kernel* page table behind this
/// mapper (as reported by `map_to`/`update_flags` on the same mapper).
fn split_huge_page_2mib(
    mapper: &mut OffsetPageTable<'static>,
    page: Page<Size4KiB>,
) -> Result<(), KernelPageError> {
    let virt = page.start_address();
    // SAFETY: every table pointer below is read from a *present* entry of
    // the kernel page table itself (or from a frame the PMM just handed
    // out), and all of it is reachable through the HHDM established by
    // `init`. The caller holds the kernel page-table lock; the new leaf
    // table is a private PMM frame fully populated before it is published
    // through the directory entry.
    unsafe {
        let root = mapper.level_4_table_mut();
        let p4e = &mut root[virt.p4_index()];
        if !p4e.flags().contains(PageTableFlags::PRESENT) {
            return Err(KernelPageError::ParentHugePage);
        }
        let pdpt: &mut PageTable =
            &mut *(phys_to_virt(p4e.addr().as_u64()).as_mut_ptr::<PageTable>());
        let p3e = &mut pdpt[virt.p3_index()];
        if !p3e.flags().contains(PageTableFlags::PRESENT) {
            return Err(KernelPageError::ParentHugePage);
        }
        if p3e.flags().contains(PageTableFlags::HUGE_PAGE) {
            // 1 GiB leaf: out of scope for splitting (see doc comment).
            return Err(KernelPageError::ParentHugePage);
        }
        let pd: &mut PageTable =
            &mut *(phys_to_virt(p3e.addr().as_u64()).as_mut_ptr::<PageTable>());
        let pde = &mut pd[virt.p2_index()];
        if !pde.flags().contains(PageTableFlags::HUGE_PAGE) {
            // Not a huge leaf after all — nothing to split; the caller's
            // follow-up `update_flags` decides how to proceed.
            return Ok(());
        }

        let huge_base = pde.addr().as_u64();
        let leaf_flags = PageTableFlags::from_bits_retain(
            pde.flags().bits() & !PageTableFlags::HUGE_PAGE.bits(),
        );

        let table_frame = PmmFrameAllocator
            .allocate_frame()
            .ok_or(KernelPageError::OutOfMemory)?;
        let table_phys = table_frame.start_address().as_u64();
        let leaves: &mut PageTable = &mut *(phys_to_virt(table_phys).as_mut_ptr::<PageTable>());
        for i in 0..512usize {
            // 2 MiB leaves are 2 MiB-aligned, so every derived leaf
            // address is 4 KiB-aligned (`set_addr` asserts this).
            leaves[i].set_addr(
                PhysAddr::new(huge_base + (i as u64) * 4096),
                leaf_flags | PageTableFlags::PRESENT,
            );
        }
        // Publish the new leaf table only after it is fully populated, so a
        // concurrent walker (pre-flush) never sees a half-built table. The
        // physical backing is unchanged, so stale huge-leaf TLB entries
        // still point at the same memory until the caller's flush lands.
        pde.set_addr(
            PhysAddr::new(table_phys),
            PageTableFlags::PRESENT | PageTableFlags::WRITABLE,
        );
        Ok(())
    }
}

fn map_phys_range(
    phys_base: u64,
    length: u64,
    flags: PageTableFlags,
    virt_of: impl Fn(u64) -> VirtAddr,
) -> Result<(), KernelPageError> {
    if length == 0 {
        return Ok(());
    }
    let start = phys_base & !0xfff;
    let raw_end = phys_base
        .checked_add(length)
        .ok_or(KernelPageError::Overflow)?;
    let end = raw_end
        .checked_add(0xfff)
        .ok_or(KernelPageError::Overflow)?
        & !0xfff;

    let mut guard = KERNEL_PAGE_TABLE.lock();
    let mapper = guard.as_mut().ok_or(KernelPageError::NotInitialized)?;

    let mut phys = start;
    while phys < end {
        let page = Page::<Size4KiB>::containing_address(virt_of(phys));
        let frame = PhysFrame::containing_address(PhysAddr::new(phys));
        unsafe {
            match mapper.map_to(page, frame, flags, &mut PmmFrameAllocator) {
                Ok(flush) => flush.flush(),
                Err(x86_64::structures::paging::mapper::MapToError::PageAlreadyMapped(_)) => {
                    // Page present (e.g. Limine left it WB). Force the flags
                    // we want — critical for LAPIC/IOAPIC NO_CACHE + NX.
                    use x86_64::structures::paging::mapper::FlagUpdateError;
                    match mapper.update_flags(page, flags) {
                        Ok(flush) => flush.flush(),
                        Err(FlagUpdateError::ParentEntryHugePage) => {
                            // Covered by a huge leaf (Limine maps HHDM RAM
                            // as 2 MiB pages): split it into 4 KiB leaves so
                            // the requested policy can be enforced, then
                            // apply the flags to this page.
                            split_huge_page_2mib(mapper, page)?;
                            match mapper.update_flags(page, flags) {
                                Ok(flush) => flush.flush(),
                                Err(_) => return Err(KernelPageError::AlreadyMapped),
                            }
                        }
                        Err(FlagUpdateError::PageNotMapped) => {
                            return Err(KernelPageError::AlreadyMapped);
                        }
                    }
                }
                Err(x86_64::structures::paging::mapper::MapToError::ParentEntryHugePage) => {
                    // The address is covered by a huge-page leaf. The
                    // caller's virtual address is derived from the physical
                    // one 1:1, and the leaf backs the same physical range,
                    // so split the leaf into 4 KiB pages and enforce the
                    // requested flags on this page (previously this was a
                    // silent no-op that could leave MMIO write-back).
                    split_huge_page_2mib(mapper, page)?;
                    match mapper.update_flags(page, flags) {
                        Ok(flush) => flush.flush(),
                        Err(_) => return Err(KernelPageError::AlreadyMapped),
                    }
                }
                Err(x86_64::structures::paging::mapper::MapToError::FrameAllocationFailed) => {
                    return Err(KernelPageError::OutOfMemory);
                }
            }
        }
        phys = phys.saturating_add(4096);
        if phys == 0 {
            break;
        }
    }
    Ok(())
}

/// Check whether a 4 KiB page in the currently active address space is
/// accessible from ring 3 with the requested access.
///
/// The walk checks the effective permissions at every page-table level, not
/// only the leaf PTE: x86 requires `PRESENT` and `USER_ACCESSIBLE` throughout
/// the walk, and a write is permitted only when every traversed entry is
/// `WRITABLE`. 1 GiB and 2 MiB huge-page leaves are supported even though
/// HuesOS currently maps ordinary userspace with 4 KiB pages.
///
/// This function deliberately validates only page-table permissions. ABI
/// policy such as the null guard and the upper userspace bound belongs to the
/// syscall user-copy layer.
pub fn active_user_page_accessible(addr: VirtAddr, write: bool) -> bool {
    fn permits(flags: PageTableFlags, write: bool) -> bool {
        flags.contains(PageTableFlags::PRESENT | PageTableFlags::USER_ACCESSIBLE)
            && (!write || flags.contains(PageTableFlags::WRITABLE))
    }

    fn table_at(phys: PhysAddr) -> &'static PageTable {
        // Page-table frames are ordinary RAM and are therefore reachable
        // through the HHDM established during early paging initialization.
        unsafe { &*phys_to_virt(phys.as_u64()).as_ptr::<PageTable>() }
    }

    let (p4_frame, _) = Cr3::read_raw();
    let p4 = table_at(p4_frame.start_address());
    let p4e = &p4[addr.p4_index()];
    if !permits(p4e.flags(), write) || p4e.flags().contains(PageTableFlags::HUGE_PAGE) {
        return false;
    }

    let p3 = table_at(p4e.addr());
    let p3e = &p3[addr.p3_index()];
    if !permits(p3e.flags(), write) {
        return false;
    }
    if p3e.flags().contains(PageTableFlags::HUGE_PAGE) {
        return true;
    }

    let p2 = table_at(p3e.addr());
    let p2e = &p2[addr.p2_index()];
    if !permits(p2e.flags(), write) {
        return false;
    }
    if p2e.flags().contains(PageTableFlags::HUGE_PAGE) {
        return true;
    }

    let p1 = table_at(p2e.addr());
    permits(p1[addr.p1_index()].flags(), write)
}

/// Allocate a fresh physical frame and map it at `page` in the kernel
/// address space. Returns the physical frame allocated.
pub fn map_new_page(
    page: Page<Size4KiB>,
    flags: PageTableFlags,
) -> Result<PhysFrame<Size4KiB>, KernelPageError> {
    let frame = PmmFrameAllocator
        .allocate_frame()
        .ok_or(KernelPageError::OutOfMemory)?;
    if let Err(error) = map_page(page, frame, flags) {
        huesos_pmm::free_frame(frame.start_address().as_u64());
        return Err(error);
    }
    Ok(frame)
}

/// Allocate a kernel stack of `usable_bytes` (page-rounded) inside the private
/// kernel stack arena (`0xffff_fe80_0000_0000..`), flanked by unmapped 4 KiB
/// lower and upper guard pages and mapped `PRESENT | WRITABLE | NO_EXECUTE`.
pub fn alloc_guarded_kernel_stack(usable_bytes: usize) -> Option<(u64, usize)> {
    if hhdm_offset() == 0 || usable_bytes == 0 {
        return None;
    }
    let aligned_bytes = usable_bytes.checked_add(0xfff)? & !0xfff;
    if aligned_bytes == STANDARD_GUARDED_STACK_BYTES {
        for slot in &GUARDED_STACK_POOL_64K {
            let cached = slot.swap(0, Ordering::AcqRel);
            if cached != 0 {
                return Some((cached, aligned_bytes));
            }
        }
    }

    // Layout: [4 KiB lower guard (unmapped)] [aligned_bytes RW+NX] [4 KiB upper guard (unmapped)]
    let span = (aligned_bytes as u64).checked_add(8192)?;
    let slot_start = KERNEL_STACK_ARENA_NEXT.fetch_add(span, Ordering::AcqRel);
    let slot_end = slot_start.checked_add(span)?;
    if slot_end > KERNEL_STACK_ARENA_END {
        return None;
    }
    let usable_base = slot_start + 4096;
    let pages = aligned_bytes / 4096;
    for idx in 0..pages {
        let va = VirtAddr::new(usable_base + (idx as u64) * 4096);
        let page = Page::<Size4KiB>::containing_address(va);
        if map_new_page(page, flags::KERNEL_RW).is_err() {
            // Roll back already-mapped pages in this fresh slot; no other CPU
            // has observed `usable_base` yet.
            let mut guard = KERNEL_PAGE_TABLE.lock();
            if let Some(mapper) = guard.as_mut() {
                for undo in 0..idx {
                    let undo_va = VirtAddr::new(usable_base + (undo as u64) * 4096);
                    let undo_page = Page::<Size4KiB>::containing_address(undo_va);
                    if let Ok((frame, flush)) = mapper.unmap(undo_page) {
                        flush.flush();
                        huesos_pmm::free_frame(frame.start_address().as_u64());
                    }
                }
            }
            return None;
        }
    }
    Some((usable_base, aligned_bytes))
}

/// Return a guarded kernel stack allocated by [`alloc_guarded_kernel_stack`]
/// to the bounded reuse pool (or unmap and release its backing frames when the
/// pool is full). Must only be called after the owning task/CPU has completely
/// switched off the stack (`TaskState::Reaped`).
pub fn free_guarded_kernel_stack(usable_base: u64, usable_bytes: usize) {
    if !(KERNEL_STACK_ARENA_START..KERNEL_STACK_ARENA_END).contains(&usable_base)
        || usable_bytes == 0
        || (usable_bytes & 0xfff) != 0
    {
        return;
    }
    if usable_bytes == STANDARD_GUARDED_STACK_BYTES {
        for slot in &GUARDED_STACK_POOL_64K {
            if slot
                .compare_exchange(0, usable_base, Ordering::AcqRel, Ordering::Relaxed)
                .is_ok()
            {
                return;
            }
        }
    }

    let pages = usable_bytes / 4096;
    let mut frames_to_free = [0u64; 32];
    let mut freed_count = 0usize;
    {
        let mut guard = KERNEL_PAGE_TABLE.lock();
        let Some(mapper) = guard.as_mut() else {
            return;
        };
        for idx in 0..pages {
            let va = VirtAddr::new(usable_base + (idx as u64) * 4096);
            let page = Page::<Size4KiB>::containing_address(va);
            if let Ok((frame, flush)) = mapper.unmap(page) {
                flush.flush();
                if freed_count < frames_to_free.len() {
                    frames_to_free[freed_count] = frame.start_address().as_u64();
                    freed_count += 1;
                } else {
                    huesos_pmm::free_frame(frame.start_address().as_u64());
                }
            }
        }
    }
    for &phys in &frames_to_free[..freed_count] {
        huesos_pmm::free_frame(phys);
    }
}

/// Failure while mutating a userspace page table.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum UserPageError {
    /// The PMM could not allocate a data or intermediate page-table frame.
    OutOfMemory,
    /// Paging initialization has not installed the required mapper.
    NotInitialized,
    /// The virtual page already has a mapping.
    AlreadyMapped,
    /// A huge parent entry prevents a 4 KiB mapping/unmapping operation.
    ParentHugePage,
    /// The requested page was not mapped during rollback.
    NotMapped,
    /// A page-table entry contained an invalid physical frame address.
    InvalidFrameAddress,
}

/// A process's private top-level page table (PML4), sharing the kernel's
/// higher-half mappings but with an independent lower half for userspace.
pub struct AddressSpace {
    pml4_frame: PhysFrame<Size4KiB>,
    pcid: u16,
    pcid_generation: u64,
    /// User pages allocated via [`Self::map_new_user_page`] (e.g. stacks).
    /// Freed on [`Self::destroy`]. Frames mapped from VMOs are *not* listed
    /// here — the VMO owns those and frees them on Drop.
    owned_frames: alloc::vec::Vec<u64>,
}

impl AddressSpace {
    /// Create a new address space that inherits kernel mappings (so that
    /// syscalls/interrupts keep working after a `CR3` switch) but starts
    /// with an empty user half.
    pub fn new() -> Result<Self, UserPageError> {
        let pml4_frame = PmmFrameAllocator
            .allocate_frame()
            .ok_or(UserPageError::OutOfMemory)?;
        let virt = phys_to_virt(pml4_frame.start_address().as_u64());
        let boot_cr3 = kernel_cr3_phys();
        let src_phys = if boot_cr3 != 0 {
            boot_cr3
        } else {
            Cr3::read_raw().0.start_address().as_u64()
        };
        let current_virt = phys_to_virt(src_phys);
        let new_table: &mut PageTable = unsafe {
            let dst = &mut *virt.as_mut_ptr::<PageTable>();
            dst.zero();
            let src = &*current_virt.as_ptr::<PageTable>();
            for i in 256..512 {
                dst[i] = src[i].clone();
            }
            dst
        };
        let _ = new_table;

        let (pcid, pcid_generation) = if crate::x86_64::cpu::pcid_enabled() {
            let owner_cpu = local_cpu_index().unwrap_or(0);
            let mut table = PCID_TABLE.lock();
            if let Ok((slot, gen)) = table.allocate() {
                let fresh_ep = alloc_tlb_epoch();
                PCID_CURRENT_EPOCH[slot].store(fresh_ep, Ordering::SeqCst);
                let _ = table.activate(slot, gen, owner_cpu);
                (slot as u16, gen)
            } else {
                (0, 0)
            }
        } else {
            (0, 0)
        };

        Ok(Self {
            pml4_frame,
            pcid,
            pcid_generation,
            owned_frames: alloc::vec::Vec::new(),
        })
    }

    /// Fallibly map a non-owned frame into this inactive address space.
    pub fn try_map_user_page(
        &mut self,
        page: Page<Size4KiB>,
        frame: PhysFrame<Size4KiB>,
        flags: PageTableFlags,
    ) -> Result<(), UserPageError> {
        use x86_64::structures::paging::mapper::MapToError;

        let virt = phys_to_virt(self.pml4_frame.start_address().as_u64());
        let phys_offset = VirtAddr::new(hhdm_offset());
        // SAFETY: pml4_frame is uniquely owned behind &mut self and HHDM maps
        // every page-table frame for its full lifetime.
        let flush = unsafe {
            let table: &mut PageTable = &mut *virt.as_mut_ptr();
            let mut mapper = OffsetPageTable::new(table, phys_offset);
            mapper.map_to(page, frame, flags, &mut PmmFrameAllocator)
        }
        .map_err(|error| match error {
            MapToError::FrameAllocationFailed => UserPageError::OutOfMemory,
            MapToError::PageAlreadyMapped(_) => UserPageError::AlreadyMapped,
            MapToError::ParentEntryHugePage => UserPageError::ParentHugePage,
        })?;
        // The child CR3 is inactive, so it cannot contain a stale TLB entry.
        flush.ignore();
        Ok(())
    }

    /// Remove one 4 KiB mapping from this inactive address space.
    ///
    /// Data-frame ownership is unchanged; rollback callers only remove VMO
    /// mappings. Empty intermediate page tables remain allocated until normal
    /// address-space destruction.
    pub fn unmap_user_page(&mut self, page: Page<Size4KiB>) -> Result<(), UserPageError> {
        use x86_64::structures::paging::mapper::UnmapError;

        let virt = phys_to_virt(self.pml4_frame.start_address().as_u64());
        let phys_offset = VirtAddr::new(hhdm_offset());
        // SAFETY: identical unique-PML4 invariant to try_map_user_page.
        let mut mapper = unsafe {
            let table: &mut PageTable = &mut *virt.as_mut_ptr();
            OffsetPageTable::new(table, phys_offset)
        };
        let (_, flush) = mapper.unmap(page).map_err(|error| match error {
            UnmapError::PageNotMapped => UserPageError::NotMapped,
            UnmapError::ParentEntryHugePage => UserPageError::ParentHugePage,
            UnmapError::InvalidFrameAddress(_) => UserPageError::InvalidFrameAddress,
        })?;
        flush.ignore();
        Ok(())
    }

    /// Unmap one 4 KiB user page and return its frame to the PMM **iff**
    /// this address space owns that frame.
    ///
    /// This is the decommit half of the userspace heap-window syscall
    /// (`VmarHeapExtend`). It differs from [`Self::unmap_user_page`] in
    /// that it also releases the physical frame, which is only correct
    /// for frames this address space allocated itself via
    /// [`Self::map_new_user_page`].
    ///
    /// Ownership is checked against `owned_frames` before freeing, and
    /// the entry is removed in the same step. Skipping that bookkeeping
    /// would leave the frame queued for a second release in
    /// [`Self::destroy`] — a double free. Frames backing a VMO mapping
    /// are not owned here and are only unmapped.
    pub fn unmap_and_release_user_page(
        &mut self,
        page: Page<Size4KiB>,
    ) -> Result<(), UserPageError> {
        use x86_64::structures::paging::mapper::UnmapError;

        let virt = phys_to_virt(self.pml4_frame.start_address().as_u64());
        let phys_offset = VirtAddr::new(hhdm_offset());
        // SAFETY: identical unique-PML4 invariant to try_map_user_page.
        let mut mapper = unsafe {
            let table: &mut PageTable = &mut *virt.as_mut_ptr();
            OffsetPageTable::new(table, phys_offset)
        };
        let (frame, flush) = mapper.unmap(page).map_err(|error| match error {
            UnmapError::PageNotMapped => UserPageError::NotMapped,
            UnmapError::ParentEntryHugePage => UserPageError::ParentHugePage,
            UnmapError::InvalidFrameAddress(_) => UserPageError::InvalidFrameAddress,
        })?;
        flush.ignore();

        let frame_addr = frame.start_address().as_u64();
        if let Some(index) = self
            .owned_frames
            .iter()
            .position(|owned| *owned == frame_addr)
        {
            self.owned_frames.swap_remove(index);
            // SAFETY: the frame was allocated by map_new_user_page for
            // this address space, was just removed from the page tables
            // above, and has now been removed from owned_frames, so no
            // mapping and no later destroy() pass can reach it again.
            unsafe { PmmFrameAllocator.deallocate_frame(frame) };
        }
        Ok(())
    }

    /// Whether a user page is currently mapped in this address space.
    pub fn is_user_page_mapped(&self, page: Page<Size4KiB>) -> bool {
        use x86_64::structures::paging::mapper::TranslateResult;
        use x86_64::structures::paging::Translate;

        let virt = phys_to_virt(self.pml4_frame.start_address().as_u64());
        let phys_offset = VirtAddr::new(hhdm_offset());
        // SAFETY: pml4_frame is owned by this AddressSpace and HHDM maps
        // every page-table frame for its full lifetime. The mapper is
        // used read-only here.
        let mapper = unsafe {
            let table: &mut PageTable = &mut *virt.as_mut_ptr();
            OffsetPageTable::new(table, phys_offset)
        };
        !matches!(
            mapper.translate(page.start_address()),
            TranslateResult::NotMapped
        )
    }

    /// Update permissions on one mapped 4 KiB user page in this address space.
    pub fn protect_user_page(
        &mut self,
        page: Page<Size4KiB>,
        flags: PageTableFlags,
    ) -> Result<(), UserPageError> {
        let virt = phys_to_virt(self.pml4_frame.start_address().as_u64());
        let phys_offset = VirtAddr::new(hhdm_offset());
        // SAFETY: table is the unique mutable PML4 owned behind &mut self;
        // update_flags changes only the validated page in that table.
        let flush = unsafe {
            let table: &mut PageTable = &mut *virt.as_mut_ptr();
            let mut mapper = OffsetPageTable::new(table, phys_offset);
            mapper.update_flags(page, flags)
        }
        .map_err(|_| UserPageError::NotMapped)?;
        // The caller performs one range TLB shootdown after the transaction.
        flush.ignore();
        Ok(())
    }

    /// Allocate a fresh frame and map it into this address space.
    /// The frame is owned by this address space and freed in [`Self::destroy`].
    /// If page-table insertion fails, the newly allocated frame is returned
    /// immediately and is never published in `owned_frames`.
    pub fn map_new_user_page(
        &mut self,
        page: Page<Size4KiB>,
        flags: PageTableFlags,
    ) -> Result<PhysFrame<Size4KiB>, UserPageError> {
        let frame = PmmFrameAllocator
            .allocate_frame()
            .ok_or(UserPageError::OutOfMemory)?;
        if let Err(error) = self.try_map_user_page(page, frame, flags) {
            // SAFETY: this frame was allocated immediately above and no
            // mapping or owner retained it after try_map_user_page failed.
            unsafe { PmmFrameAllocator.deallocate_frame(frame) };
            return Err(error);
        }
        self.owned_frames.push(frame.start_address().as_u64());
        Ok(frame)
    }

    /// Physical address of this address space's PML4 (`bits 51:12`, zero PCID).
    pub fn phys_addr(&self) -> PhysAddr {
        self.pml4_frame.start_address()
    }

    /// Hardware PCID assigned to this address space (`0` when `CR4.PCIDE` is off).
    #[inline]
    pub fn pcid(&self) -> u16 {
        self.pcid
    }

    /// Composite `CR3` scheduling value (`pml4_phys | pcid`, with `NOFLUSH = 0`).
    #[inline]
    pub fn cr3_value(&self) -> u64 {
        self.pml4_frame.start_address().as_u64() | u64::from(self.pcid & 0xfff)
    }

    /// Switch the CPU to this address space.
    ///
    /// # Safety
    /// The address space must contain valid kernel mappings (so interrupts
    /// keep working) and must outlive the switch.
    pub unsafe fn activate(&self) {
        let cpu_idx = local_cpu_index().unwrap_or(0);
        let cmd = prepare_cr3_switch(cpu_idx, self.cr3_value());
        if cmd != 0 {
            write_cr3_raw(cmd);
        }
    }

    /// Tear down the user half of this address space and free owned frames
    /// plus intermediate page-table frames. Kernel upper-half entries are
    /// shared clones and are not freed.
    ///
    /// # Safety
    /// No CPU may still have this PML4 loaded in CR3 (switch away first).
    pub unsafe fn destroy(mut self) {
        if self.pcid != 0 {
            let fresh_ep = alloc_tlb_epoch();
            PCID_CURRENT_EPOCH[self.pcid as usize].store(fresh_ep, Ordering::SeqCst);
            crate::x86_64::cpu::invalidate_pcid_context(self.pcid);
            let _ = PCID_TABLE
                .lock()
                .release(self.pcid as usize, self.pcid_generation);
        }

        let pml4_phys = self.pml4_frame.start_address().as_u64();
        let pml4: &mut PageTable =
            unsafe { &mut *phys_to_virt(pml4_phys).as_mut_ptr::<PageTable>() };

        // Only the lower half is private to this process.
        for i in 0..256 {
            let entry = &pml4[i];
            if entry.is_unused() {
                continue;
            }
            let flags = entry.flags();
            if flags.contains(PageTableFlags::HUGE_PAGE) {
                // Unexpected in our mapper path; free if we own it.
                let addr = entry.addr().as_u64();
                if let Some(pos) = self.owned_frames.iter().position(|&f| f == addr) {
                    self.owned_frames.swap_remove(pos);
                    huesos_pmm::free_frame(addr);
                }
            } else {
                unsafe {
                    free_page_table_recursive(entry.addr().as_u64(), 3, &mut self.owned_frames);
                }
            }
            pml4[i].set_unused();
        }

        for f in core::mem::take(&mut self.owned_frames) {
            huesos_pmm::free_frame(f);
        }
        huesos_pmm::free_frame(pml4_phys);
        // Forget self fields so Drop doesn't double-free (we consumed frames).
        core::mem::forget(self);
    }
}

/// Recursively free a PDPT (level=3), PD (2), or PT (1).
/// User data frames are only freed if present in `owned`.
/// Intermediate page-table frames are always freed (they were allocated by
/// `map_to` via the PMM and are private to this address space).
unsafe fn free_page_table_recursive(table_phys: u64, level: u8, owned: &mut alloc::vec::Vec<u64>) {
    let table: &mut PageTable = unsafe { &mut *phys_to_virt(table_phys).as_mut_ptr::<PageTable>() };
    for i in 0..512 {
        if table[i].is_unused() {
            continue;
        }
        let flags = table[i].flags();
        let addr = table[i].addr().as_u64();
        if level == 1 || flags.contains(PageTableFlags::HUGE_PAGE) {
            // Leaf data frame: free only if we own it (stack pages, etc.).
            if let Some(pos) = owned.iter().position(|&f| f == addr) {
                owned.swap_remove(pos);
                huesos_pmm::free_frame(addr);
            }
        } else {
            // Intermediate table: recurse (frees `addr` itself at the end).
            unsafe {
                free_page_table_recursive(addr, level - 1, owned);
            }
        }
        table[i].set_unused();
    }
    huesos_pmm::free_frame(table_phys);
}

/// Common page flag combinations.
///
/// Kernel-side data mappings default to W^X: every `KERNEL_RW`-flagged page
/// is `NO_EXECUTE`. The kernel's own `.text` is mapped by Limine with its
/// own flags and is unaffected. New kernel data mappings created through
/// this module (heap pages via `init::heap_init`, ACPI/RSDP windows via
/// `map_hhdm_range`, and future kernel stacks) therefore cannot be reached
/// as a code-execution gadget even if a write-what-where primitive lands in
/// heap memory. EFER.NXE is enabled by `cpu::enable_memory_protection` on
/// every CPU before any of these mappings are installed.
pub mod flags {
    use x86_64::structures::paging::PageTableFlags as F;

    /// Kernel read/write, not user accessible, not executable (W^X).
    pub const KERNEL_RW: F =
        F::from_bits_truncate(F::PRESENT.bits() | F::WRITABLE.bits() | F::NO_EXECUTE.bits());
    /// User read/write.
    pub const USER_RW: F =
        F::from_bits_truncate(F::PRESENT.bits() | F::WRITABLE.bits() | F::USER_ACCESSIBLE.bits());
    /// User read/execute (no write) — for code pages.
    pub const USER_RX: F = F::from_bits_truncate(F::PRESENT.bits() | F::USER_ACCESSIBLE.bits());
}
