//! CPU primitives.

use core::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};

static SMEP_ENABLED: AtomicBool = AtomicBool::new(false);
static SMAP_ENABLED: AtomicBool = AtomicBool::new(false);
static PCID_ENABLED: AtomicBool = AtomicBool::new(false);
static INVPCID_ENABLED: AtomicBool = AtomicBool::new(false);
static XSAVE_ENABLED: AtomicBool = AtomicBool::new(false);
/// PKU (protection keys) enabled on_boot CPUs: CPUID.7.0:EDX.PKE plus
/// OSXSAVE were present, so `enable_sse` set `XCR0.PKE` + `CR4.PKE`.
/// When false, `rdpkru`/`wrpkru` are no-ops returning 0 and the kernel
/// never installs PTE key bits (Phase 3b fallback).
///
/// Caveat (verified 2026-12-27): QEMU TCG `-cpu max` (QEMU 10.0)
/// advertises PKU and readback shows CR4.PKE+XCR0.PKE correctly
/// programmed, yet `RDPKRU` raises #UD — TCG PKU decode is absent in
/// that build. The flag is CPUID-truthful for real hardware and KVM;
/// the boot log prints the CR4/XCR0 readback so the distinction is
/// visible. CI smoke keeps `-cpu qemu64` (no PKU bit → gate off).
static PKE_ENABLED: AtomicBool = AtomicBool::new(false);
/// PKU candidate: BSP `enable_sse` found CPUID PKU and programmed
/// CR4.PKE/XCR0.PKE, but RDPKRU/WRPKRU execution is not yet proven
/// (some emulators advertise PKU in CPUID yet `#UD` on the
/// instructions). `probe_pku_execution` promotes the candidate to
/// `PKE_ENABLED` only after a live round-trip succeeds.
static PKE_CANDIDATE: AtomicBool = AtomicBool::new(false);
/// PKU execution-probe recovery window: while the probe sequence
/// runs, a ring-0 #UD/#GP with RIP inside [PKU_PROBE_RIP0,
/// PKU_PROBE_END) redirects to PKU_PROBE_LAND, which reports
/// failure instead of panicking the boot. The three addresses are
/// published by the probe asm itself (in-asm stores) before the
/// first faultable instruction executes.
static PKU_PROBE_ACTIVE: AtomicBool = AtomicBool::new(false);
static PKU_PROBE_RIP0: AtomicU64 = AtomicU64::new(0);
static PKU_PROBE_END: AtomicU64 = AtomicU64::new(0);
static PKU_PROBE_LAND: AtomicU64 = AtomicU64::new(0);
static XSAVEOPT_ENABLED: AtomicBool = AtomicBool::new(false);
static SIMD_SAVE_BYTES: AtomicUsize = AtomicUsize::new(512);
static SIMD_XCR0: AtomicU64 = AtomicU64::new(0x3);
static BSP_IA32_PAT: AtomicU64 = AtomicU64::new(0);
static BSP_IA32_PAT_LATCHED: AtomicBool = AtomicBool::new(false);

const IA32_PAT_MSR: u32 = 0x277;

/// Per-CPU architectural supervisor-memory hardening state.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct MemoryProtectionStatus {
    /// Supervisor execution prevention is active.
    pub smep: bool,
    /// Supervisor access prevention is active.
    pub smap: bool,
}

/// Read the initial xAPIC identifier from CPUID leaf 1.
pub fn apic_id() -> u32 {
    let leaf = core::arch::x86_64::__cpuid(1);
    (leaf.ebx >> 24) & 0xff
}

/// Get current CPU id.
pub fn current_id() -> u32 {
    apic_id()
}

/// Active per-task userspace SIMD save-area size in bytes (`512` for `FXSAVE64`,
/// or `576..=4096` when `XSAVE` is active).
pub fn simd_save_bytes() -> usize {
    SIMD_SAVE_BYTES.load(Ordering::Acquire)
}

/// True when `CR4.OSXSAVE` and `XCR0` have been enabled on online CPUs.
pub fn xsave_enabled() -> bool {
    XSAVE_ENABLED.load(Ordering::Acquire)
}

/// True when `XSAVEOPT64` is supported alongside `XSAVE`.
pub fn xsaveopt_enabled() -> bool {
    XSAVEOPT_ENABLED.load(Ordering::Acquire)
}

/// Debug readback: `(CR4, XCR0)` as currently programmed on this
/// CPU (XCR0 = 0 when OSXSAVE is off). Boot-log diagnostics for the
/// PKU enablement path.
pub fn pke_debug_regs() -> (u64, u64) {
    let cr4: u64;
    // SAFETY: plain control-register read. XGETBV itself is NOT
    // unconditional: it raises #UD whenever CR4.OSXSAVE is clear,
    // and `enable_sse` only sets that bit on the XSAVE-present
    // layout path. On a CPU with SMEP/SMAP but no XSAVE (e.g. QEMU
    // `-cpu qemu64,+smep,+smap`) this debug read runs -- from the
    // BSP security print, before the fault handler can recover --
    // with OSXSAVE clear and used to kill the boot with a fatal
    // #UD. Report xcr0=0 there instead.
    unsafe {
        core::arch::asm!(
            "mov {cr4}, cr4",
            cr4 = out(reg) cr4,
            options(nostack)
        );
    }
    if cr4 & (1 << 18) == 0 {
        return (cr4, 0);
    }
    let xcr0: u64;
    unsafe {
        core::arch::asm!(
            "xor ecx, ecx",
            "xgetbv",
            out("eax") xcr0,
            out("rcx") _,
            out("rdx") _,
            options(nostack)
        );
    }
    (cr4, xcr0)
}

/// True when PKU was enabled by `enable_sse` (see [`PKE_ENABLED`]).
pub fn pke_enabled() -> bool {
    PKE_ENABLED.load(Ordering::Acquire)
}

/// Read the current `PKRU` register. Returns 0 when PKU is disabled
/// (the instruction would `#UD`; the fallback contract keeps callers
/// branch-free). `ECX` must be 0 for `RDPKRU`.
pub fn read_pkru() -> u32 {
    if !pke_enabled() {
        return 0;
    }
    let value: u32;
    // SAFETY: ECX=0 selects the PKRU register; with CR4.PKE set by
    // enable_sse the instruction cannot fault on this CPU.
    unsafe {
        core::arch::asm!(
            "rdpkru",
            in("ecx") 0u32,
            out("eax") value,
            options(nomem, nostack, preserves_flags)
        );
    }
    value
}

/// Write the current `PKRU` register (no-op when PKU is disabled).
/// `ECX`/`EDX` must be 0 for `WRPKRU`.
pub fn write_pkru(value: u32) {
    if !pke_enabled() {
        return;
    }
    // SAFETY: ECX=EDX=0 per the WRPKRU contract; CR4.PKE + XCR0.PKE
    // were set by enable_sse whenever pke_enabled() holds.
    unsafe {
        core::arch::asm!(
            "wrpkru",
            in("eax") value,
            in("ecx") 0u32,
            in("edx") 0u32,
            options(nomem, nostack, preserves_flags)
        );
    }
}

/// Recoverable landing for a fault inside the PKU execution probe.
/// Returns the landing-pad RIP when `rip` is inside the armed probe
/// window; execution resuming there makes the probe report failure.
/// Pure atomic reads — safe to consult from the #UD/#GP handlers.
pub fn pku_probe_recover(rip: u64) -> Option<u64> {
    if !PKU_PROBE_ACTIVE.load(Ordering::Acquire) {
        return None;
    }
    let start = PKU_PROBE_RIP0.load(Ordering::Acquire);
    let end = PKU_PROBE_END.load(Ordering::Acquire);
    if rip >= start && rip < end {
        let land = PKU_PROBE_LAND.load(Ordering::Acquire);
        if land != 0 {
            return Some(land);
        }
    }
    None
}

/// Prove that RDPKRU/WRPKRU actually execute on this CPU and, only
/// then, promote the PKU candidate to `PKE_ENABLED`.
///
/// CPUID advertising PKU is not sufficient evidence: QEMU TCG
/// (`-cpu max`, verified on 10.0.13 and the downloadable 11.1.4)
/// programs CR4.PKE/XCR0.PKE happily but raises #UD on RDPKRU. The
/// probe runs one round-trip — read PKRU, write a test pattern,
/// read back, restore — inside a recovery window armed for the
/// #UD/#GP handlers ([`pku_probe_recover`]): any fault lands on the
/// in-template failure pad, CR4.PKE is cleared on this CPU, and
/// PKU stays disabled, so context switching never touches the
/// instructions. On hardware/KVM the round-trip succeeds and PKU
/// journaling proceeds unchanged. Must run on the BSP after the
/// IDT is loaded and before AP bring-up (see `init_early`).
// `saved`/`status` are written and consumed entirely inside the asm
// template; the compiler sees only dead assignments at the Rust level.
#[allow(unused_assignments, unused_variables)]
pub fn probe_pku_execution() -> bool {
    if PKE_ENABLED.load(Ordering::Acquire) {
        return true;
    }
    if !PKE_CANDIDATE.load(Ordering::Acquire) {
        return false;
    }
    let mut status: u64 = 0;
    let mut saved: u64 = 0;
    PKU_PROBE_ACTIVE.store(true, Ordering::Release);
    // SAFETY: ECX=EDX=0 per the RDPKRU/WRPKRU contract, with CR4.PKE
    // and XCR0.PKE already programmed by enable_sse. The only fault
    // left is an emulator that decodes PKU in CPUID but not in
    // execution; the recovery window (addresses published by the
    // first three stores, before the first RDPKRU) routes that #UD
    // to the in-template landing pad, which sets status=0 and exits
    // the block. A successful probe restores the original PKRU
    // before returning, so no caller-visible state changes.
    unsafe {
        core::arch::asm!(
            "lea rax, [rip + 2f]",
            "mov [{p0}], rax",
            "lea rax, [rip + 5f]",
            "mov [{pe}], rax",
            "lea rax, [rip + 3f]",
            "mov [{pl}], rax",
            "2:",
            "rdpkru",
            "mov {saved}, rax",
            "mov eax, 3",
            "wrpkru",
            "rdpkru",
            "cmp eax, 3",
            "je 4f",
            "3:",
            "mov {status}, 0",
            "jmp 5f",
            "4:",
            "mov eax, {saved:e}",
            "wrpkru",
            "mov {status}, 1",
            "5:",
            p0 = in(reg) PKU_PROBE_RIP0.as_ptr() as u64,
            pe = in(reg) PKU_PROBE_END.as_ptr() as u64,
            pl = in(reg) PKU_PROBE_LAND.as_ptr() as u64,
            status = out(reg) status,
            saved = out(reg) saved,
            in("ecx") 0u32,
            in("edx") 0u32,
            out("rax") _,
            options(nomem, nostack)
        );
    }
    PKU_PROBE_ACTIVE.store(false, Ordering::Release);
    if status == 1 {
        PKE_ENABLED.store(true, Ordering::Release);
        true
    } else {
        PKE_CANDIDATE.store(false, Ordering::Release);
        // SAFETY: clearing CR4.PKE makes any stale PKRU value inert
        // on this CPU; APs never set the bit because PKE_ENABLED
        // stayed false. Same CR4 read-modify-write shape as the
        // enable paths above.
        unsafe {
            core::arch::asm!(
                "mov rax, cr4",
                "and rax, {mask}",
                "mov cr4, rax",
                mask = const !(1u64 << 24),
                out("rax") _,
                options(nostack, preserves_flags)
            );
        }
        false
    }
}

/// Active `XCR0` feature mask (`0x3` x87+SSE baseline when `FXSAVE64` is used).
pub fn simd_xcr0() -> u64 {
    SIMD_XCR0.load(Ordering::Acquire)
}

/// Parse hardware SMT / core / package geometry from CPUID `0x1F` or `0x0B`,
/// falling back conservatively when neither extended topology leaf is present.
pub fn detect_topology() -> huesos_sched::CpuTopology {
    let max_basic = core::arch::x86_64::__cpuid(0).eax;
    for &leaf_num in &[0x1fu32, 0x0bu32] {
        if max_basic < leaf_num {
            continue;
        }
        let mut leaves = [(0u32, 0u32, 0u32, 0u32); 8];
        let mut count = 0usize;
        for subleaf in 0..8u32 {
            let cpuid = core::arch::x86_64::__cpuid_count(leaf_num, subleaf);
            let level_type = (cpuid.ecx >> 8) & 0xff;
            if level_type == 0 || (cpuid.ebx & 0xffff) == 0 {
                break;
            }
            leaves[count] = (cpuid.eax, cpuid.ebx, cpuid.ecx, cpuid.edx);
            count += 1;
        }
        if count > 0 {
            if let Ok(topo) = huesos_sched::CpuTopology::from_sdm_leaves(&leaves[..count]) {
                return topo;
            }
        }
    }
    huesos_sched::CpuTopology::conservative()
}

/// Enable x87/SSE (and CPUID-advertised `XSAVE`/`AVX`) for userspace tasks.
///
/// Kernel Rust code is built with soft-float (`-sse,-avx`), while userspace
/// tasks get isolated 64-byte-aligned SIMD save areas switched in
/// `context_switch`. When `XSAVE` is absent (for example QEMU `-cpu qemu64`),
/// this cleanly stays on 512-byte `FXSAVE64`/`FXRSTOR64` without touching
/// `CR4.OSXSAVE` or `XCR0`.
pub fn enable_sse(enable_xsave: bool) {
    let max_basic = core::arch::x86_64::__cpuid(0).eax;
    let leaf1 = core::arch::x86_64::__cpuid(1);
    // PKU prerequisites: CPUID.7.0:EDX.PKE (bit 4) for the feature
    // and leaf1 ECX XSAVE (bit 26) for XCR0 access — the same XSAVE
    // gate the layout path below uses. (OSPKE/EDX.3 is an *output*
    // of OS enablement, not a boot gate; CPUID.1:ECX.OSXSAVE bit 27
    // is likewise not required: enablement sets CR4.OSXSAVE itself,
    // and QEMU TCG does not expose bit 27 even on `-cpu max` while
    // supporting XSAVE/XSETBV/WRPKRU with the CR4 bit guest-set.)
    let pke_hw = max_basic >= 7
        && (core::arch::x86_64::__cpuid_count(7, 0).edx & (1 << 4)) != 0
        && (leaf1.ecx & (1 << 26)) != 0;
    let has_xsave_hw = enable_xsave && max_basic >= 0xD && (leaf1.ecx & (1 << 26)) != 0;
    let xsave_layout = if has_xsave_hw {
        let d0 = core::arch::x86_64::__cpuid_count(0xD, 0);
        let supported_xcr0 = ((d0.edx as u64) << 32) | (d0.eax as u64);
        if (supported_xcr0 & 0x3) == 0x3 {
            let desired_xcr0 = supported_xcr0 & 0x7;
            let d2 = core::arch::x86_64::__cpuid_count(0xD, 2);
            let subleaves = [(0u32, 0u32, 0u32), (0, 0, 0), (d2.eax, d2.ebx, d2.ecx)];
            huesos_sched::XsaveModel::from_cpuid(&subleaves, desired_xcr0)
                .ok()
                .map(|m| m.layout())
        } else {
            None
        }
    } else {
        None
    };

    unsafe {
        core::arch::asm!(
            "mov rax, cr0",
            "and rax, -13",      // clear EM (bit 2) and TS (bit 3)
            "or rax, 2",         // set MP (bit 1)
            "mov cr0, rax",
            "mov rax, cr4",
            "or rax, 0x600",     // OSFXSR | OSXMMEXCPT
            "mov cr4, rax",
            out("rax") _,
            options(nostack)
        );

        if let Some(layout) = xsave_layout {
            core::arch::asm!(
                "mov rax, cr4",
                "or rax, {osxsave}",
                "mov cr4, rax",
                osxsave = const 1u64 << 18,
                out("rax") _,
                options(nostack)
            );
            let xcr0_lo = layout.xcr0 as u32;
            let xcr0_hi = (layout.xcr0 >> 32) as u32;
            core::arch::asm!(
                "xsetbv",
                in("ecx") 0u32,
                in("eax") xcr0_lo,
                in("edx") xcr0_hi,
                options(nomem, nostack)
            );
            let d0_after = core::arch::x86_64::__cpuid_count(0xD, 0);
            let d1 = core::arch::x86_64::__cpuid_count(0xD, 1);
            let active_bytes = (d0_after.ebx as usize).max(layout.size).clamp(576, 4096);
            let aligned_bytes = (active_bytes + 63) & !63;
            SIMD_SAVE_BYTES.store(aligned_bytes, Ordering::Release);
            SIMD_XCR0.store(layout.xcr0, Ordering::Release);
            XSAVEOPT_ENABLED.store((d1.eax & 1) != 0, Ordering::Release);
            XSAVE_ENABLED.store(true, Ordering::Release);
        } else {
            SIMD_SAVE_BYTES.store(512, Ordering::Release);
            SIMD_XCR0.store(0x3, Ordering::Release);
            XSAVEOPT_ENABLED.store(false, Ordering::Release);
            XSAVE_ENABLED.store(false, Ordering::Release);
        }

        // PKU enablement (Phase 3b): CR4.OSXSAVE (may already be set
        // above) + XCR0.PKE (bit 9, read-modify-write preserving the
        // SIMD mask chosen above) + CR4.PKE (bit 24). The XSAVE
        // operand mask (SIMD_XCR0) deliberately excludes PKRU, so
        // save areas never carry the PKRU component; per-task PKRU
        // rides Context.pkru via rdpkru/wrpkru in context_switch.
        // BSP (enable_xsave) arms the candidate and programs the
        // bits; APs program CR4.PKE/XCR0.PKE only once the BSP
        // execution probe promoted the candidate (PKE_ENABLED), so
        // no AP ever executes RDPKRU on an emulator whose PKU is
        // CPUID-only. The probe runs in init_early before SMP
        // bring-up, so the final value is settled by then.
        let pke_on = pke_hw && (enable_xsave || PKE_ENABLED.load(Ordering::Acquire));
        if pke_on {
            core::arch::asm!(
                "mov rax, cr4",
                "or rax, {osxsaved_pke}",
                "mov cr4, rax",
                "xor ecx, ecx",
                "xgetbv",
                "or eax, {pkru_bit}",
                "xsetbv",
                osxsaved_pke = const (1u64 << 18) | (1u64 << 24),
                pkru_bit = const 1u32 << 9,
                out("rax") _,
                out("rcx") _,
                out("rdx") _,
                options(nostack)
            );
        }
        if enable_xsave {
            PKE_CANDIDATE.store(pke_on, Ordering::Release);
        }
    }
}

/// Enable architectural supervisor-memory protections supported by this CPU
/// (`SMEP`, `SMAP`, `CR0.WP`, `EFER.NXE`, `CR4.PCIDE` when advertised) and
/// synchronize `IA32_PAT` from the BSP to every AP so Write-Combining (`WC`)
/// framebuffer mappings work identically across all cores.
pub fn enable_memory_protection() -> MemoryProtectionStatus {
    let leaf1 = core::arch::x86_64::__cpuid(1);
    let features = core::arch::x86_64::__cpuid_count(7, 0).ebx;
    let smep = features & (1 << 7) != 0;
    let smap = features & (1 << 20) != 0;
    let hw_pcid = (leaf1.ecx & (1 << 17)) != 0;
    let hw_invpcid = hw_pcid && (features & (1 << 10)) != 0;
    let is_first_cpu = !BSP_IA32_PAT_LATCHED.swap(true, Ordering::AcqRel);
    let enable_pcid = if is_first_cpu {
        PCID_ENABLED.store(hw_pcid, Ordering::Release);
        INVPCID_ENABLED.store(hw_invpcid, Ordering::Release);
        hw_pcid
    } else {
        let bsp_pcid = PCID_ENABLED.load(Ordering::Acquire);
        if bsp_pcid && !hw_pcid {
            PCID_ENABLED.store(false, Ordering::Release);
            INVPCID_ENABLED.store(false, Ordering::Release);
            false
        } else {
            if !hw_invpcid {
                INVPCID_ENABLED.store(false, Ordering::Release);
            }
            bsp_pcid && hw_pcid
        }
    };
    // SAFETY: this runs in ring0 once per CPU. EFER.NXE is OR-ed in via the
    // typed x86_64 crate, which preserves SCE/LMA/LME. CR0.WP and CPUID-
    // supported CR4 features are OR-ed via inline asm; existing control-
    // register bits are preserved. IA32_PAT is captured on the BSP and
    // programmed identically onto every AP before tasks can run on that AP.
    unsafe {
        use x86_64::registers::control::{Cr3, Efer, EferFlags};
        use x86_64::registers::model_specific::Msr;
        Efer::update(|flags| *flags |= EferFlags::NO_EXECUTE_ENABLE);

        let mut pat_msr = Msr::new(IA32_PAT_MSR);
        if is_first_cpu {
            let bsp_pat = pat_msr.read();
            BSP_IA32_PAT.store(bsp_pat, Ordering::Release);
        } else {
            let bsp_pat = BSP_IA32_PAT.load(Ordering::Acquire);
            if bsp_pat != 0 {
                pat_msr.write(bsp_pat);
                let (frame, raw_flags) = Cr3::read_raw();
                Cr3::write_raw(frame, raw_flags);
            }
        }

        if enable_pcid {
            let (frame, raw_flags) = Cr3::read_raw();
            if raw_flags != 0 {
                Cr3::write_raw(frame, 0);
            }
        }

        core::arch::asm!(
            "mov rax, cr0",
            "or rax, 0x10000",
            "mov cr0, rax",
            out("rax") _,
            options(nostack, preserves_flags),
        );
        if smep || smap || enable_pcid {
            let mut add = 0u64;
            if smep {
                add |= 1 << 20;
            }
            if smap {
                add |= 1 << 21;
            }
            if enable_pcid {
                add |= (1 << 7) | (1 << 17); // CR4.PGE | CR4.PCIDE
            }
            core::arch::asm!(
                "mov rax, cr4",
                "or rax, {add}",
                "mov cr4, rax",
                add = in(reg) add,
                out("rax") _,
                options(nostack, preserves_flags),
            );
        }
    }
    SMEP_ENABLED.store(smep, Ordering::Release);
    SMAP_ENABLED.store(smap, Ordering::Release);
    MemoryProtectionStatus { smep, smap }
}

/// True when `CR4.PCIDE` has been enabled across all online CPUs.
#[inline]
pub fn pcid_enabled() -> bool {
    PCID_ENABLED.load(Ordering::Acquire)
}

/// True when `INVPCID` is supported and `CR4.PCIDE` is active across all online CPUs.
#[inline]
pub fn invpcid_enabled() -> bool {
    INVPCID_ENABLED.load(Ordering::Acquire)
}

/// Read the status published by [`enable_memory_protection`] on this CPU.
pub fn memory_protection_status() -> MemoryProtectionStatus {
    MemoryProtectionStatus {
        smep: SMEP_ENABLED.load(Ordering::Acquire),
        smap: SMAP_ENABLED.load(Ordering::Acquire),
    }
}

/// Scoped permission for audited supervisor access to validated user pages.
///
/// Interrupts are masked for the guard lifetime so an unrelated IRQ handler
/// cannot inherit EFLAGS.AC. Keep guarded copies bounded and non-blocking.
#[must_use]
pub struct UserAccessGuard {
    smap: bool,
    interrupts_were_enabled: bool,
}

impl UserAccessGuard {
    /// Open a temporary SMAP access window on the current CPU.
    pub fn new() -> Self {
        let interrupts_were_enabled = x86_64::instructions::interrupts::are_enabled();
        x86_64::instructions::interrupts::disable();
        let smap = SMAP_ENABLED.load(Ordering::Acquire);
        if smap {
            // SAFETY: SMAP support was checked before CR4.SMAP was enabled.
            unsafe { core::arch::asm!("stac", options(nostack, preserves_flags)) };
        }
        Self {
            smap,
            interrupts_were_enabled,
        }
    }
}

/// Clear inherited EFLAGS.AC on interrupt/exception entry.
///
/// User mode may set AC before entering the kernel. Every IDT path calls this
/// before touching supervisor data so SMAP cannot be bypassed asynchronously.
pub(crate) fn clear_user_access() {
    if SMAP_ENABLED.load(Ordering::Acquire) {
        // SAFETY: executed only on CPUs that advertised the SMAP instruction.
        unsafe { core::arch::asm!("clac", options(nostack, preserves_flags)) };
    }
}

impl Default for UserAccessGuard {
    fn default() -> Self {
        Self::new()
    }
}

impl Drop for UserAccessGuard {
    fn drop(&mut self) {
        if self.smap {
            // SAFETY: paired with this guard's STAC on the same non-preemptible
            // CPU execution path.
            unsafe { core::arch::asm!("clac", options(nostack, preserves_flags)) };
        }
        if self.interrupts_were_enabled {
            x86_64::instructions::interrupts::enable();
        }
    }
}

#[repr(C, align(16))]
struct InvpcidDescriptor {
    pcid: u64,
    addr: u64,
}

#[inline]
fn is_canonical_addr(addr: u64) -> bool {
    let sign = ((addr as i64) >> 47) as u64;
    sign == 0 || sign == u64::MAX
}

#[inline]
fn tlb_hw_op(op: u32, pcid: u16, addr: u64) {
    let desc = InvpcidDescriptor {
        pcid: u64::from(pcid & 0xfff),
        addr,
    };
    let kind = u64::from(op.wrapping_sub(1));
    // SAFETY: `op == 0` executes `invlpg`; `op == 1..=3` executes `invpcid`
    // only after `INVPCID_ENABLED` verified `CPUID.(EAX=07H,ECX=0H):EBX[10]`
    // and `CR4.PCIDE`, with a 12-bit PCID and canonical linear address;
    // `op == 4` toggles `CR4.PGE` twice in Ring 0 to invalidate all PCIDs.
    unsafe {
        match op {
            0 => {
                core::arch::asm!("invlpg [{}]", in(reg) addr, options(nostack, preserves_flags));
            }
            1..=3 => {
                core::arch::asm!(
                    "invpcid {kind:r}, [{desc}]",
                    kind = in(reg) kind,
                    desc = in(reg) &desc,
                    options(nostack, preserves_flags),
                );
            }
            4 => {
                core::arch::asm!(
                    "mov {tmp}, cr4",
                    "xor {tmp}, 0x80",
                    "mov cr4, {tmp}",
                    "xor {tmp}, 0x80",
                    "mov cr4, {tmp}",
                    tmp = out(reg) _,
                    options(nostack, preserves_flags),
                );
            }
            _ => {}
        }
    }
}

/// Invalidate TLB entry for `addr` in the currently active address space.
#[inline]
pub fn invlpg(addr: u64) {
    tlb_hw_op(0, 0, addr);
}

/// Invalidate one 4 KiB linear `addr` for `pcid` using `INVPCID` Type 0 when
/// supported, falling back to `invlpg` on the currently active `CR3`.
#[inline]
pub fn invalidate_pcid_page(pcid: u16, addr: u64) {
    if !is_canonical_addr(addr) {
        return;
    }
    if invpcid_enabled() && pcid != 0 {
        tlb_hw_op(1, pcid & 0xfff, addr);
    } else {
        tlb_hw_op(0, 0, addr);
    }
}

/// Invalidate all non-global TLB translations cached for `pcid` on the local CPU
/// using `INVPCID` Type 1 when supported.
#[inline]
pub fn invalidate_pcid_context(pcid: u16) {
    if invpcid_enabled() && pcid != 0 {
        tlb_hw_op(2, pcid & 0xfff, 0);
    }
}

/// Invalidate TLB translations across all 4096 PCIDs on the local CPU (`INVPCID`
/// Type 2 when available, or architectural `CR4.PGE` toggle when `CR4.PCIDE = 1`).
#[inline]
pub fn invalidate_all_pcids_local(start: u64, end: u64) {
    if invpcid_enabled() {
        tlb_hw_op(3, 0, 0);
    } else if pcid_enabled() {
        tlb_hw_op(4, 0, 0);
    } else {
        let mut page = start;
        while page < end {
            tlb_hw_op(0, 0, page);
            page = page.saturating_add(4096);
        }
    }
}

/// Return `true` when `CPUID.01H:ECX[31]` advertises a hypervisor environment.
pub fn is_hypervisor() -> bool {
    (core::arch::x86_64::__cpuid(1).ecx & (1 << 31)) != 0
}

/// Sample bare-metal CPU Digital Thermal Sensor (`IA32_PACKAGE_THERM_STATUS` /
/// `IA32_THERM_STATUS`) when advertised by `CPUID.06H` on non-hypervisor hardware.
///
/// Under hypervisors (`CPUID.01H:ECX[31] == 1`, e.g. QEMU/KVM) or on AMD CPUs
/// (whose Zen `THM_TCON_CUR_TMP` sensor resides in PCI `00:00.0` SMN space owned
/// by Ring-3 `pci-manager`), this returns `valid = 0` without executing `RDMSR`.
pub fn sample_cpu_thermal() -> huesos_abi::power::CpuThermalInfo {
    let leaf0 = core::arch::x86_64::__cpuid(0);
    let leaf1 = core::arch::x86_64::__cpuid(1);
    let hypervisor = (leaf1.ecx & (1 << 31)) != 0;

    let base_family = ((leaf1.eax >> 8) & 0x0f) as u8;
    let ext_family = ((leaf1.eax >> 20) & 0xff) as u8;
    let cpu_family = if base_family == 0x0f {
        base_family.saturating_add(ext_family)
    } else {
        base_family
    };

    let mut info = huesos_abi::power::CpuThermalInfo {
        valid: 0,
        source: 0,
        cpu_family,
        hypervisor: u8::from(hypervisor),
        temp_mc: 0,
        tjmax_mc: 0,
        reserved: 0,
    };

    // GenuineIntel = ebx:"Genu", edx:"ineI", ecx:"ntel"
    let is_intel = leaf0.ebx == 0x756e_6547 && leaf0.edx == 0x4965_6e69 && leaf0.ecx == 0x6c65_746e;
    if hypervisor || !is_intel || leaf0.eax < 6 {
        return info;
    }

    let leaf6 = core::arch::x86_64::__cpuid(6);
    let has_dts = (leaf6.eax & (1 << 0)) != 0;
    let has_ptm = (leaf6.eax & (1 << 6)) != 0;
    if !has_dts && !has_ptm {
        return info;
    }

    // IA32_TEMPERATURE_TARGET (0x1A2) bits [23:16] hold TjMax in degrees C;
    // IA32_PACKAGE_THERM_STATUS (0x1B1) or IA32_THERM_STATUS (0x19C) holds DTS.
    let therm_msr = if has_ptm { 0x1b1u32 } else { 0x19cu32 };
    // SAFETY: CPUID.01H confirmed non-hypervisor GenuineIntel and CPUID.06H
    // advertised DTS/PTM architectural thermal MSRs.
    let (target_raw, status_raw) = unsafe {
        let target = x86_64::registers::model_specific::Msr::new(0x1a2).read();
        let status = x86_64::registers::model_specific::Msr::new(therm_msr).read();
        (target, status)
    };
    let tjmax_raw = ((target_raw >> 16) & 0xff) as i32;
    let tjmax_c = if (60..=125).contains(&tjmax_raw) {
        tjmax_raw
    } else {
        100
    };
    if (status_raw & (1 << 31)) == 0 {
        return info;
    }
    let readout = ((status_raw >> 16) & 0x7f) as i32;
    info.valid = 1;
    info.source = huesos_abi::power::ThermalSource::CpuIntelDts as u8;
    info.tjmax_mc = tjmax_c * 1000;
    info.temp_mc = (tjmax_c - readout).max(0) * 1000;
    info
}

/// Trigger an immediate architectural triple fault by loading a zero-limit IDTR
/// and raising an exception. Used only as the final fallback of hardware reboot.
pub fn trigger_triple_fault_reset() -> ! {
    #[repr(C, packed)]
    struct NullIdtr {
        limit: u16,
        base: u64,
    }
    let null_idtr = NullIdtr { limit: 0, base: 0 };
    // SAFETY: Caller holds PowerControl and already disabled interrupts and
    // halted peer CPUs for a deliberate platform reset.
    unsafe {
        core::arch::asm!(
            "lidt [{idtr}]",
            "int3",
            idtr = in(reg) &null_idtr,
            options(nostack)
        );
    }
    loop {
        crate::hlt();
    }
}
