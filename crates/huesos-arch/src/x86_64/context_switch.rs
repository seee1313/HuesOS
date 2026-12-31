//! x86_64 context switch via raw assembly, plus the ring3 entry trampoline.
//!
//! ## A note on the switching scheme (and a bug that used to live here)
//!
//! This uses the classic, fully symmetric stack-based "swtch" pattern (the
//! same one used by xv6, early Linux `switch_to`, etc): callee-saved
//! registers and the return address are *pushed onto the current stack* on
//! save, `rsp` is the only thing recorded in the `Context` struct besides
//! `cr3`, and resuming a task is just: load its saved `rsp`, then `pop`
//! everything back in reverse order, then a plain `ret` — which naturally
//! jumps to whatever return address was sitting on that stack.
//!
//! An earlier version of this code recorded `rip`/`r15..rbx` as separate
//! fields in `Context` and had the *save* half `push` them onto the stack
//! while the *restore* half read them back via `mov` from the `Context`
//! struct fields instead of `pop`-ing them from the stack. Those struct
//! fields were only ever written once, at task creation — never updated by
//! a save — so this "worked" only for a task's very first activation
//! (where `Context::new` had populated them by hand) and silently broke on
//! any *second* resume of the same task, jumping to a stale/zeroed `rip`
//! instead of wherever the task actually was. This is exactly the kind of
//! bug that hides for a while: a single ring3 process that runs to
//! completion within one scheduling quantum never triggers it, but the
//! very next task switch — e.g. resuming the idle task after that process
//! exits — does, and it looked like a `RIP=0` page fault / triple fault at
//! runtime with no compile-time symptom at all.

use core::arch::global_asm;

/// Saved CPU context for a task.
///
/// Only the stack pointer and CR3 are stored here; every other register
/// (callee-saved regs, RFLAGS, the resume address) lives on the task's own
/// stack, exactly where `context_switch`'s save half pushed it — see the
/// module-level docs above for why that matters.
#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct Context {
    /// Stack pointer, pointing at the top of a saved register frame
    /// produced by `context_switch` (or synthesized by [`Context::new`]).
    pub rsp: u64,
    /// CR3 (page table root) for this task's address space.
    pub cr3: u64,
    /// Per-thread x86-64 `MSR_FS_BASE` (userspace ELF TLS base).
    pub fs_base: u64,
    /// Per-thread Ring-3 `GS_BASE` (`IA32_KERNEL_GS_BASE` while in Ring 0; Win64 TEB).
    pub gs_base: u64,
    /// Optional 64-byte-aligned kernel virtual address of this task's SIMD
    /// (`XSAVE64` / `FXSAVE64`) save area, or `0` for pure kernel/idle tasks.
    pub simd_addr: u64,
    /// Per-thread x86 `PKRU` (protection-key rights, Phase 3b task
    /// context). Saved/restored around the switch in the wrapper
    /// below; the XSAVE operand mask excludes the PKRU component, so
    /// this field is the single source of truth. 0 = all keys allowed
    /// (every kernel task and every non-jail user thread).
    pub pkru: u32,
}

impl Context {
    /// Create a zeroed/invalid context. Not safe to switch into directly —
    /// only useful as a placeholder `old` destination when you don't care
    /// about the previously-running context (there isn't one).
    pub const fn zero() -> Self {
        Self {
            rsp: 0,
            cr3: 0,
            fs_base: 0,
            gs_base: 0,
            simd_addr: 0,
            pkru: 0,
        }
    }

    /// Create a zeroed context with a specific `cr3`. Still not safe to
    /// switch into as `new` (rsp is 0) — see [`Context::zero`].
    pub const fn zero_with_cr3(cr3: u64) -> Self {
        Self {
            rsp: 0,
            cr3,
            fs_base: 0,
            gs_base: 0,
            simd_addr: 0,
            pkru: 0,
        }
    }

    /// Create a new context that will start executing `entry` with
    /// `stack_top`, in the given address space (`cr3`), the first time it
    /// is switched into.
    ///
    /// # Safety
    ///
    /// `stack_top` must be aligned for `u64`, point just past a live writable
    /// stack allocation, and leave at least `FRAME_SIZE` bytes below it. The
    /// allocation must outlive every switch into this context and must not be
    /// concurrently accessed while the task is suspended.
    pub unsafe fn new(entry: extern "C" fn() -> !, stack_top: *mut u8, cr3: u64) -> Self {
        // Layout, from `stack_top` growing down (must match the push order
        // in `context_switch`'s save half, and be unwound in the exact
        // reverse order by its restore half):
        //   [stack_top - 8]  = return address (entry point)
        //   [stack_top - 16] = rbp
        //   [stack_top - 24] = rbx
        //   [stack_top - 32] = r12
        //   [stack_top - 40] = r13
        //   [stack_top - 48] = r14
        //   [stack_top - 56] = r15
        //   [stack_top - 64] = rflags
        // rsp after "restore" finishes popping everything will point at
        // the return address, and `ret` will jump to `entry`.
        const FRAME_SIZE: usize = 64;
        unsafe {
            let frame = stack_top.sub(FRAME_SIZE) as *mut u64;
            frame.add(7).write(entry as *const () as u64); // return addr
            frame.add(6).write(0); // rbp
            frame.add(5).write(0); // rbx
            frame.add(4).write(0); // r12
            frame.add(3).write(0); // r13
            frame.add(2).write(0); // r14
            frame.add(1).write(0); // r15
            frame.add(0).write(0x202); // rflags, IF = 1
        }
        Self {
            rsp: stack_top as u64 - FRAME_SIZE as u64,
            cr3,
            fs_base: 0,
            gs_base: 0,
            simd_addr: 0,
            pkru: 0,
        }
    }
}

/// Initialize a 64-byte-aligned userspace SIMD save buffer (`>= 512` bytes)
/// with architectural reset values (`FCW = 0x037F`, `MXCSR = 0x1F80`, and a
/// zeroed `XSAVE` header when `buf.len() >= 576`).
pub fn init_simd_save_area(buf: &mut [u8]) {
    buf.fill(0);
    if buf.len() >= 32 {
        buf[0..2].copy_from_slice(&0x037fu16.to_le_bytes());
        buf[24..28].copy_from_slice(&0x1f80u32.to_le_bytes());
    }
}

global_asm!(
    ".global context_switch",
    "context_switch:",
    // ---- Save the outgoing task's state onto its own current stack. ----
    "pushfq",
    "push rbp",
    "push rbx",
    "push r12",
    "push r13",
    "push r14",
    "push r15",
    // Persist where that frame now lives (Context.rsp, offset 0).
    // `Context.cr3` (offset 8) is healed in `context_switch` when zero and
    // `rdx` carries the exact `CR3` write operand (`0` = skip, or
    // `pml4_phys | pcid | optional CR3_NOFLUSH_BIT`) computed by
    // `paging::prepare_cr3_switch`.
    "mov [rdi + 0], rsp",
    "test rdx, rdx",
    "jz 1f",
    "mov cr3, rdx",
    "1:",
    // ---- Restore the incoming task's state from its own saved stack. ----
    "mov rsp, [rsi + 0]",
    "pop r15",
    "pop r14",
    "pop r13",
    "pop r12",
    "pop rbx",
    "pop rbp",
    "popfq",
    // Whatever is left on the stack now is the return address that was
    // saved (or synthesized by `Context::new`) — jump to it.
    "ret",
);

unsafe extern "C" {
    #[link_name = "context_switch"]
    fn context_switch_asm(old: *mut Context, new: *const Context, cr3_cmd: u64);
}

/// Write `MSR_FS_BASE` on the current CPU after verifying that `fs_base` is a
/// canonical userspace virtual address (`< 0x0000_8000_0000_0000`).
pub fn write_fs_base(fs_base: u64) {
    if fs_base >= 0x0000_8000_0000_0000 {
        return;
    }
    // SAFETY: `fs_base` was just checked to be a canonical lower-half virtual
    // address, so `wrmsr(IA32_FS_BASE)` cannot raise `#GP(0)` and only affects
    // ring3 `%fs` base addressing.
    unsafe {
        x86_64::registers::model_specific::FsBase::write(x86_64::VirtAddr::new_unsafe(fs_base));
    }
}

/// Write `IA32_KERNEL_GS_BASE` (the Ring-3 `GS_BASE` that `swapgs` installs on
/// return to userspace) on the current CPU after verifying that `gs_base` is a
/// canonical lower-half virtual address (`< 0x0000_8000_0000_0000`).
pub fn write_user_gs_base(gs_base: u64) {
    if gs_base >= 0x0000_8000_0000_0000 {
        return;
    }
    // SAFETY: called in Ring 0 after `init_gs_base`, so `gs:[0]` names this
    // CPU's `CpuLocal` and `gs_base` is canonical lower-half.
    unsafe {
        let local = crate::cpu_local::cpu_local_ptr();
        if (*local).shadow_user_gs_base != gs_base {
            (*local).shadow_user_gs_base = gs_base;
            x86_64::registers::model_specific::KernelGsBase::write(x86_64::VirtAddr::new_unsafe(
                gs_base,
            ));
        }
    }
}

/// Switch CPU context from `old` to `new` after enforcing that no ranked lock
/// guard can leak across the switch.
///
/// # Safety
/// Must be called with interrupts disabled. Both pointers must be valid for
/// the lifetime of the call and refer to distinct, live task contexts.
pub unsafe fn context_switch(old: *mut Context, new: *const Context) {
    crate::assert_no_ranked_locks_held();
    // SAFETY: the caller provides the context pointer and interrupt contracts;
    // the wrapper has additionally verified the lock-rank invariant.
    unsafe {
        // PKRU (Phase 3b): snapshot the outgoing thread's rights
        // before any XSAVE, restore the incoming thread's after
        // XRSTOR (order matters only if the operand mask ever grows
        // the PKRU component — today it excludes it, and this field
        // wins deterministically). Both are gated no-ops without PKU.
        if super::cpu::pke_enabled() {
            (*old).pkru = super::cpu::read_pkru();
        }
        let old_simd = (*old).simd_addr;
        if old_simd != 0 && (old_simd & 63) == 0 {
            if super::cpu::xsave_enabled() {
                let mask = super::cpu::simd_xcr0();
                let mask_lo = mask as u32;
                let mask_hi = (mask >> 32) as u32;
                if super::cpu::xsaveopt_enabled() {
                    core::arch::asm!(
                        "xsaveopt64 [{ptr}]",
                        ptr = in(reg) old_simd,
                        in("eax") mask_lo,
                        in("edx") mask_hi,
                        options(nostack, preserves_flags)
                    );
                } else {
                    core::arch::asm!(
                        "xsave64 [{ptr}]",
                        ptr = in(reg) old_simd,
                        in("eax") mask_lo,
                        in("edx") mask_hi,
                        options(nostack, preserves_flags)
                    );
                }
            } else {
                core::arch::asm!(
                    "fxsave64 [{ptr}]",
                    ptr = in(reg) old_simd,
                    options(nostack, preserves_flags)
                );
            }
        }

        let new_simd = (*new).simd_addr;
        if new_simd != 0 && (new_simd & 63) == 0 {
            if super::cpu::xsave_enabled() {
                let mask = super::cpu::simd_xcr0();
                let mask_lo = mask as u32;
                let mask_hi = (mask >> 32) as u32;
                core::arch::asm!(
                    "xrstor64 [{ptr}]",
                    ptr = in(reg) new_simd,
                    in("eax") mask_lo,
                    in("edx") mask_hi,
                    options(nostack, preserves_flags)
                );
            } else {
                core::arch::asm!(
                    "fxrstor64 [{ptr}]",
                    ptr = in(reg) new_simd,
                    options(nostack, preserves_flags)
                );
            }
        }

        if super::cpu::pke_enabled() {
            super::cpu::write_pkru((*new).pkru);
        }
        let cpu_idx = if crate::cpu_local::has_cpu_locals() {
            crate::cpu_local::current_cpu_index()
        } else {
            0
        };
        if (*old).cr3 == 0 {
            (*old).cr3 = super::paging::read_cr3_raw();
        }
        let cr3_cmd = super::paging::prepare_cr3_switch(cpu_idx, (*new).cr3);

        let old_fs = (*old).fs_base;
        let new_fs = (*new).fs_base;
        if new_fs != old_fs || (*old).rsp == 0 {
            write_fs_base(new_fs);
        }
        write_user_gs_base((*new).gs_base);
        context_switch_asm(old, new, cr3_cmd);
    }
}

global_asm!(
    ".global enter_userspace",
    "enter_userspace:",
    // Args (SysV): rdi = user_rip, rsi = user_rsp, rdx = user_cs, rcx = user_ss, r8 = user_rflags, r9 = user_rdi
    "push rcx", // SS
    "push rsi", // RSP
    "push r8",  // RFLAGS
    "push rdx", // CS
    "push rdi", // RIP
    "xor rax, rax",
    "xor rbx, rbx",
    "xor rcx, rcx",
    "xor rdx, rdx",
    "xor rsi, rsi",
    "mov rdi, r9",
    "xor rbp, rbp",
    "xor r8, r8",
    "xor r9, r9",
    "xor r10, r10",
    "xor r11, r11",
    "xor r12, r12",
    "xor r13, r13",
    "xor r14, r14",
    "xor r15, r15",
    "swapgs",
    "iretq",
);

unsafe extern "C" {
    #[link_name = "enter_userspace"]
    fn enter_userspace_asm(
        user_rip: u64,
        user_rsp: u64,
        user_cs: u64,
        user_ss: u64,
        user_rflags: u64,
        user_rdi: u64,
    ) -> !;
}

/// Perform the initial ring0 → ring3 transition via `iretq` after verifying
/// that the kernel retains no ranked lock guard.
///
/// # Safety
/// `user_rip`/`user_rsp` must point into valid, mapped user memory in the
/// current address space, and `user_cs`/`user_ss` must be ring3 selectors.
pub unsafe fn enter_userspace(
    user_rip: u64,
    user_rsp: u64,
    user_cs: u64,
    user_ss: u64,
    user_rflags: u64,
) -> ! {
    // SAFETY: delegates to `enter_userspace_with_arg` with `user_rdi = 0`.
    unsafe { enter_userspace_with_arg(user_rip, user_rsp, user_cs, user_ss, user_rflags, 0) }
}

/// Perform the initial ring0 → ring3 transition via `iretq` with an explicit
/// initial `rdi` argument (`arg0`) after verifying that the kernel retains no
/// ranked lock guard.
///
/// # Safety
/// `user_rip`/`user_rsp` must point into valid, mapped user memory in the
/// current address space, and `user_cs`/`user_ss` must be ring3 selectors.
pub unsafe fn enter_userspace_with_arg(
    user_rip: u64,
    user_rsp: u64,
    user_cs: u64,
    user_ss: u64,
    user_rflags: u64,
    user_rdi: u64,
) -> ! {
    crate::assert_no_ranked_locks_held();
    // SAFETY: caller owns the architectural transition contract; this wrapper
    // checks the additional synchronization invariant before entering ring3.
    unsafe { enter_userspace_asm(user_rip, user_rsp, user_cs, user_ss, user_rflags, user_rdi) }
}
