//! x86 protection-key (`PKRU`) user wrappers (Phase 3b WRPKRU track).
//!
//! The kernel enables PKU at boot when the CPU advertises it
//! (CR4.PKE + XCR0.PKE in `huesos_arch::cpu::enable_sse`) and saves /
//! restores each task's PKRU across context switches, so a userspace
//! thread may switch its own rights with plain `WRPKRU` — no syscall
//! needed. When the CPU (or the QEMU model in use) lacks PKU, every
//! wrapper here degrades to a documented no-op / 0: enforcement is
//! dormant, never a fault.
//!
//! Domain keys mirror the sandbox memory layout
//! (`huesos_win_sys::SandboxMemoryLayout`): 0 = guest driver image +
//! its pool, 1 = shim/info/object pages, 2 = KPCR page, 3 = private
//! HIVE. PKRU does not gate instruction fetch, only data access:
//! driver code (running with keys 1–3 denied) keeps executing its
//! own key-0 text while being fenced out of shim bookkeeping pages.

use core::sync::atomic::{AtomicBool, Ordering};

/// Guest driver domain (image sections + pool window).
pub const DOMAIN_DRIVER: u32 = 0;
/// Shim bookkeeping domain (info page, object page).
pub const DOMAIN_SHIM: u32 = 1;
/// KPCR domain.
pub const DOMAIN_KPCR: u32 = 2;
/// Private HIVE domain.
pub const DOMAIN_HIVE: u32 = 3;

static PKU_PROBED: AtomicBool = AtomicBool::new(false);
static PKU_SUPPORTED: AtomicBool = AtomicBool::new(false);

/// True when userspace `WRPKRU` is expected to work: the CPU
/// advertises PKU (CPUID.7.0:EDX.PKE bit 4) *and* XSAVE (leaf 1
/// ECX bit 26) — the exact gate the kernel's boot-time enablement
/// uses (`huesos_arch::cpu::enable_sse`, which sets CR4.OSXSAVE
/// itself; CPUID bit 27 is not part of the gate), so a "supported"
/// answer here implies the kernel set CR4.PKE + XCR0.PKE. Probed
/// once and cached.
pub fn pke_supported() -> bool {
    if !PKU_PROBED.load(Ordering::Acquire) {
        let max_basic = core::arch::x86_64::__cpuid(0).eax;
        let leaf1 = core::arch::x86_64::__cpuid(1);
        let supported = max_basic >= 7
            && (core::arch::x86_64::__cpuid_count(7, 0).edx & (1 << 4)) != 0
            && (leaf1.ecx & (1 << 26)) != 0;
        PKU_SUPPORTED.store(supported, Ordering::Release);
        PKU_PROBED.store(true, Ordering::Release);
    }
    PKU_SUPPORTED.load(Ordering::Acquire)
}

/// Raw CPUID evidence for the support gate: `(leaf1.ecx, leaf7.0.edx)`
/// (leaf7 zero when the max basic leaf is below 7). Diagnostics.
pub fn probe_debug() -> (u32, u32) {
    let leaf1 = core::arch::x86_64::__cpuid(1);
    let max_basic = core::arch::x86_64::__cpuid(0).eax;
    let leaf7_edx = if max_basic >= 7 {
        core::arch::x86_64::__cpuid_count(7, 0).edx
    } else {
        0
    };
    (leaf1.ecx, leaf7_edx)
}

/// Read the current thread's PKRU (0 when PKU is unsupported).
pub fn rdpkru() -> u32 {
    if !pke_supported() {
        return 0;
    }
    let value: u32;
    // SAFETY: ECX=0 selects PKRU; the pke_supported() gate mirrors
    // the kernel's enablement facts (feature present), and WRPKRU
    // at ring 3 is legal once the kernel set CR4.PKE/XCR0.PKE. On a
    // kernel without PKU enabled this would #UD — the jail only
    // runs under this kernel, whose boot path is the enablement
    // authority documented above.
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

/// Write the current thread's PKRU (no-op when unsupported).
pub fn wrpkru(value: u32) {
    if !pke_supported() {
        return;
    }
    // SAFETY: ECX=EDX=0 per the WRPKRU contract; see rdpkru.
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

/// Build a PKRU value denying (access-disabled + write-disabled) the
/// keys named by `key_mask` (bit k = domain key k). Key 0 is the
/// caller's own domain in every jail use and is left allowed.
pub const fn pkru_denying(key_mask: u32) -> u32 {
    let mut value = 0u32;
    let mut key = 0u32;
    while key < 16 {
        if key_mask & (1 << key) != 0 {
            value |= 0b11 << (key * 2);
        }
        key += 1;
    }
    value
}

/// PKRU for guest driver code: its own domain (key 0) usable, shim,
/// KPCR and HIVE domains fully denied.
pub const fn driver_pkru() -> u32 {
    pkru_denying((1 << DOMAIN_SHIM) | (1 << DOMAIN_KPCR) | (1 << DOMAIN_HIVE))
}

/// Run `f` under protection-key rights `value`, restoring the
/// caller's rights afterwards (even the value is restored verbatim,
/// so nested thunk/driver switches compose). Returns f's result.
pub fn with_pkru<R>(value: u32, f: impl FnOnce() -> R) -> R {
    let saved = rdpkru();
    wrpkru(value);
    let result = f();
    wrpkru(saved);
    result
}
