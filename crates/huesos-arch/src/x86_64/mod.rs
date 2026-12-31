//! x86_64-specific implementation.

pub mod acpi;
pub mod amd_vi;
pub mod ap_boot;
pub mod context_switch;
pub mod cpu;
pub mod cpu_local;
pub mod fault;
pub mod gdt;
pub mod idt;
pub mod interrupts;
pub mod ioapic;
mod ioapic_vectors;
pub mod iommu;
pub mod irq_callback;
pub mod lapic;
pub mod paging;
pub mod pit;
pub mod preemption;
pub mod serial;
pub mod syscall;
pub mod timer_callback;
pub mod vtd;

/// Early architecture initialization (before paging/heap are set up).
///
/// # Safety
/// Must be called exactly once per CPU before entering Rust code.
pub unsafe fn init_early() {
    serial::init();
    cpu::enable_sse(true);
    gdt::init();
    idt::init();
    // Prove RDPKRU/WRPKRU execute before anything may use PKU.
    // Emulators that advertise PKU in CPUID only (e.g. QEMU TCG
    // `-cpu max`) fault on the instructions here and are demoted
    // to the non-PKU path instead of panicking at first use.
    cpu::probe_pku_execution();

    // Set up per-CPU locals for the BSP. Use CPUID's initial APIC ID as the
    // early value; SMP bring-up overwrites it with the LAPIC MMIO ID once the
    // controller is mapped. The dense slot index, not this firmware APIC ID, is
    // used for per-CPU arrays.
    let cpu_local = unsafe { cpu_local::alloc_cpu_local(cpu::apic_id()) };
    unsafe { cpu_local::init_gs_base(cpu_local) };
    // enable_memory_protection now also sets EFER.NXE, so every CPU that
    // reaches this point picks up W^X support uniformly — the AP entry path
    // already calls the same function.
    cpu::enable_memory_protection();
}

/// Second-stage architecture init: paging must have the PMM ready.
///
/// # Safety
/// `phys_offset` must be a valid HHDM covering physical memory, and the PMM
/// must already be initialized.
pub unsafe fn init_paging(phys_offset: crate::VirtAddr) {
    unsafe {
        paging::init(phys_offset);
    }
}

/// Final stage: enable interrupts, start the LAPIC timer, ready for scheduling.
///
/// Uses the shared timer initial-count if the BSP already calibrated during
/// SMP bring-up; otherwise calibrates now. APs never call this — they start
/// their own timers from the shared count inside `ap_entry`.
pub fn init_late() {
    let initial_count = {
        let shared = lapic::timer_initial_count();
        if shared != 0 {
            shared
        } else {
            let c = lapic::calibrate_timer();
            lapic::set_timer_initial_count(c);
            c
        }
    };
    interrupts::init();
    if lapic::tsc_deadline_supported() && lapic::tsc_invariant() {
        return;
    }
    if lapic::timer_arm_oneshot_ns(10_000_000, 0x20) {
        return;
    }
    unsafe {
        lapic::timer_init(
            lapic::TimerDivide::Div16,
            lapic::TimerMode::Periodic,
            initial_count,
            0x20,
        );
    }
}
