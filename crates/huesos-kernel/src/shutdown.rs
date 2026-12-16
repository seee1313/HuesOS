//! Privileged, non-ACPI orderly software shutdown.

use core::fmt::Write;
use huesos_abi::ErrorCode;
use huesos_object::KernelObject;

/// Validate the root supervisor and halt every CPU (legacy KOID-gated
/// path used by [`huesos_abi::Syscall::SystemShutdown`]). Retained as
/// a fallback for `init` when the userspace `shutdown-broker` failed
/// to come up; the happy path is capability-gated
/// [`hard_halt`] via `Syscall::HardHalt` (see
/// `docs/ARCHITECTURE_ROADMAP.md` §3).
///
/// Since PR-E the kernel no longer performs 8042 quiesce on this
/// path — the 8042 driver has moved to userspace along with every
/// other PS/2 concern (see PR #119 / PR #123 for the two migration
/// steps). `interrupts::disable()` already masks all IRQ delivery
/// before the LAPIC halt sequence, so the machine cannot observe a
/// spurious PS/2 IRQ after we return from this function's `hlt`
/// loop even without the historical `out 0x64, 0xAD/0xA7`.
pub fn request() -> Result<(), ErrorCode> {
    let caller = huesos_object::current_process().ok_or(ErrorCode::AccessDenied)?;
    if caller.koid().0 != crate::init_process_koid() {
        return Err(ErrorCode::AccessDenied);
    }

    let mut serial = huesos_arch::serial::SerialWriter;
    let _ = writeln!(
        serial,
        "[shutdown] orderly non-ACPI shutdown requested by init (legacy path)"
    );

    huesos_fb::shutdown_render();
    huesos_arch::interrupts::disable();
    huesos_arch::lapic::timer_stop();
    huesos_arch::lapic::broadcast_excluding_self(huesos_arch::idt::SHUTDOWN_STOP_VECTOR);

    let _ = writeln!(serial, "[shutdown] all CPUs halted; power remains on");
    loop {
        huesos_arch::hlt();
    }
}

/// Atomic capability-gated halt used by [`huesos_abi::Syscall::HardHalt`]
/// and by the kernel-side critical-process fallback (see
/// [`note_critical_exit`]). Diverges. Does **not** touch the PS/2
/// controller: any device-specific quiesce is the responsibility of the
/// userspace capability holder (typically `shutdown-broker`) that
/// invoked this path via its `PowerControl` resource handle.
///
/// Fuchsia-inspired inversion of control: this function is what the
/// userspace shutdown flow reduces to once it has done everything it
/// wanted to do; the kernel just stops CPUs and halts. See
/// `docs/ARCHITECTURE_ROADMAP.md` §3.
pub fn hard_halt() -> ! {
    let mut serial = huesos_arch::serial::SerialWriter;
    let _ = writeln!(
        serial,
        "[shutdown] hard_halt: capability-gated atomic halt requested"
    );

    huesos_fb::shutdown_render();
    huesos_arch::interrupts::disable();
    huesos_arch::lapic::timer_stop();
    huesos_arch::lapic::broadcast_excluding_self(huesos_arch::idt::SHUTDOWN_STOP_VECTOR);

    let _ = writeln!(serial, "[shutdown] all CPUs halted; power remains on");
    loop {
        huesos_arch::hlt();
    }
}

/// Capability-gated power transition invoked via [`huesos_abi::Syscall::PowerTransition`].
pub fn power_transition(
    action: huesos_abi::power::PowerTransitionAction,
    s5_valid: bool,
    slp_typa: u8,
    slp_typb: u8,
) -> ! {
    use crate::boot::acpi_policy::fadt_power_regs;
    use huesos_abi::power::PowerTransitionAction;

    if action == PowerTransitionAction::Halt {
        hard_halt();
    }

    let mut serial = huesos_arch::serial::SerialWriter;
    let regs = fadt_power_regs();

    if action == PowerTransitionAction::PowerOffS5 {
        let can_acpi_s5 = s5_valid && (regs.pm1a_cnt.is_some() || regs.sleep_ctrl_reg.is_some());
        let hypervisor = huesos_arch::cpu::is_hypervisor();
        let _ = writeln!(
            serial,
            "[shutdown] power_transition: capability-gated power-off (s5_ready={}, hypervisor={}, typ={}/{})",
            can_acpi_s5,
            hypervisor,
            slp_typa & 0x7,
            slp_typb & 0x7
        );
        huesos_fb::shutdown_render();
        huesos_arch::interrupts::disable();
        huesos_arch::lapic::timer_stop();
        huesos_arch::lapic::broadcast_excluding_self(huesos_arch::idt::SHUTDOWN_STOP_VECTOR);
        if can_acpi_s5 || hypervisor {
            let _ = writeln!(
                serial,
                "[shutdown] all CPUs halted; entering ACPI S5 power-off"
            );
            execute_hw_transition(true, regs, s5_valid, slp_typa, slp_typb, hypervisor);
        } else {
            let _ = writeln!(serial, "[shutdown] all CPUs halted; power remains on");
        }
        loop {
            huesos_arch::hlt();
        }
    }

    let _ = writeln!(
        serial,
        "[shutdown] power_transition: capability-gated hardware reboot requested"
    );
    huesos_arch::interrupts::disable();
    huesos_arch::lapic::timer_stop();
    huesos_arch::lapic::broadcast_excluding_self(huesos_arch::idt::SHUTDOWN_STOP_VECTOR);
    let _ = writeln!(
        serial,
        "[shutdown] all CPUs halted; triggering hardware reset"
    );
    execute_hw_transition(false, regs, false, 0, 0, false);
    huesos_arch::cpu::trigger_triple_fault_reset();
}

fn execute_hw_transition(
    is_s5_poweroff: bool,
    regs: crate::boot::acpi_policy::FadtPowerRegs,
    s5_valid: bool,
    slp_typa: u8,
    slp_typb: u8,
    hypervisor: bool,
) {
    use crate::boot::acpi_policy::FadtRegTarget;
    const SLP_MASK: u16 = (0x7 << 10) | (1 << 13);
    const SLP_EN: u16 = 1 << 13;
    const SCI_EN: u16 = 1 << 0;

    // SAFETY: Caller proved possession of `PowerControl`, masked interrupts, and
    // halted peer CPUs. `regs` was latched from the boot-validated FADT before
    // Ring-3 started and any MMIO target was mapped NO_CACHE in HHDM.
    unsafe {
        if is_s5_poweroff {
            if s5_valid {
                // Disable and clear pending GPE wake sources so an EC, USB, or
                // PME event cannot immediately abort the S5 transition.
                for gpe_opt in [regs.gpe0_blk, regs.gpe1_blk] {
                    if let Some((gpe_base, gpe_len)) = gpe_opt {
                        let half = u16::from(gpe_len / 2);
                        match gpe_base {
                            FadtRegTarget::Io(port) => {
                                // Write 0 to enable registers first, then RW1C status.
                                for i in 0..half {
                                    x86_64::instructions::port::Port::<u8>::new(
                                        port.wrapping_add(half + i),
                                    )
                                    .write(0x00);
                                }
                                for i in 0..half {
                                    x86_64::instructions::port::Port::<u8>::new(
                                        port.wrapping_add(i),
                                    )
                                    .write(0xFF);
                                }
                            }
                            FadtRegTarget::Mmio(phys) => {
                                let virt = huesos_arch::paging::phys_to_virt(phys).as_u64();
                                for i in 0..half {
                                    core::ptr::write_volatile(
                                        (virt + u64::from(half + i)) as *mut u8,
                                        0x00,
                                    );
                                }
                                for i in 0..half {
                                    core::ptr::write_volatile(
                                        (virt + u64::from(i)) as *mut u8,
                                        0xFF,
                                    );
                                }
                            }
                        }
                    }
                }

                // Clear WAK_STS (bit 7, RW1C) on HW-reduced platforms before
                // writing SLEEP_CONTROL_REG.
                if let Some(sts_target) = regs.sleep_sts_reg {
                    match sts_target {
                        FadtRegTarget::Io(port) => {
                            x86_64::instructions::port::Port::<u8>::new(port).write(1 << 7);
                        }
                        FadtRegTarget::Mmio(phys) => {
                            let virt = huesos_arch::paging::phys_to_virt(phys).as_u64();
                            core::ptr::write_volatile(virt as *mut u8, 1 << 7);
                        }
                    }
                }

                if let Some(ctrl_target) = regs.sleep_ctrl_reg {
                    let val = ((slp_typa & 0x7) << 2) | (1 << 5);
                    match ctrl_target {
                        FadtRegTarget::Io(port) => {
                            x86_64::instructions::port::Port::<u8>::new(port).write(val);
                        }
                        FadtRegTarget::Mmio(phys) => {
                            let virt = huesos_arch::paging::phys_to_virt(phys).as_u64();
                            core::ptr::write_volatile(virt as *mut u8, val);
                        }
                    }
                    io_spin_delay(200_000);
                }

                // Clear WAK_STS (bit 15, RW1C) in legacy PM1a_STS / PM1b_STS
                // before asserting SLP_EN (ACPI spec §16.1.6).
                for evt_opt in [regs.pm1a_evt, regs.pm1b_evt] {
                    if let Some(evt_target) = evt_opt {
                        match evt_target {
                            FadtRegTarget::Io(port) => {
                                x86_64::instructions::port::Port::<u16>::new(port).write(1 << 15);
                            }
                            FadtRegTarget::Mmio(phys) => {
                                let virt = huesos_arch::paging::phys_to_virt(phys).as_u64();
                                core::ptr::write_volatile(virt as *mut u16, 1 << 15);
                            }
                        }
                    }
                }

                // Ring-3 uACPI initializes with UACPI_FLAG_NO_ACPI_MODE (`SMI_CMD`
                // is withheld from userspace). If firmware left PM1a_CNT.SCI_EN == 0,
                // transition into ACPI mode now so PM1_CNT honors SLP_TYP | SLP_EN.
                if let (Some(pm1a), Some((smi_port, acpi_en))) =
                    (regs.pm1a_cnt, regs.smi_acpi_enable)
                {
                    let cur = match pm1a {
                        FadtRegTarget::Io(port) => {
                            x86_64::instructions::port::Port::<u16>::new(port).read()
                        }
                        FadtRegTarget::Mmio(phys) => {
                            let virt = huesos_arch::paging::phys_to_virt(phys).as_u64();
                            core::ptr::read_volatile(virt as *const u16)
                        }
                    };
                    if (cur & SCI_EN) == 0 {
                        x86_64::instructions::port::Port::<u8>::new(smi_port).write(acpi_en);
                        for _ in 0..2_000_000u32 {
                            let now_val = match pm1a {
                                FadtRegTarget::Io(port) => {
                                    x86_64::instructions::port::Port::<u16>::new(port).read()
                                }
                                FadtRegTarget::Mmio(phys) => {
                                    let virt = huesos_arch::paging::phys_to_virt(phys).as_u64();
                                    core::ptr::read_volatile(virt as *const u16)
                                }
                            };
                            if (now_val & SCI_EN) != 0 {
                                break;
                            }
                            core::hint::spin_loop();
                        }
                    }
                }

                for (target_opt, typ) in [
                    (regs.pm1a_cnt, (u16::from(slp_typa) & 0x7) << 10),
                    (regs.pm1b_cnt, (u16::from(slp_typb) & 0x7) << 10),
                ] {
                    if let Some(target) = target_opt {
                        let base = match target {
                            FadtRegTarget::Io(port) => {
                                x86_64::instructions::port::Port::<u16>::new(port).read()
                            }
                            FadtRegTarget::Mmio(phys) => {
                                let virt = huesos_arch::paging::phys_to_virt(phys).as_u64();
                                core::ptr::read_volatile(virt as *const u16)
                            }
                        } & !SLP_MASK;
                        let step1 = base | typ;
                        let step2 = step1 | SLP_EN;
                        match target {
                            FadtRegTarget::Io(port) => {
                                let mut p = x86_64::instructions::port::Port::<u16>::new(port);
                                p.write(step1);
                                p.write(step2);
                            }
                            FadtRegTarget::Mmio(phys) => {
                                let virt = huesos_arch::paging::phys_to_virt(phys).as_u64();
                                core::ptr::write_volatile(virt as *mut u16, step1);
                                core::ptr::write_volatile(virt as *mut u16, step2);
                            }
                        }
                    }
                }
                io_spin_delay(200_000);
            }

            // Under virtual machines (CPUID.01H:ECX[31]), fall back to standard
            // QEMU/ICH9/PIIX4 (0x604), Bochs (0xB004), and VirtualBox (0x4004)
            // soft-off ports if S5 was unavailable (e.g. `init.storage=off`) or
            // firmware tables omitted `_S5`. Never touched on bare metal.
            if hypervisor {
                x86_64::instructions::port::Port::<u16>::new(0x0604).write(0x2000);
                io_spin_delay(50_000);
                x86_64::instructions::port::Port::<u16>::new(0xb004).write(0x2000);
                io_spin_delay(50_000);
                x86_64::instructions::port::Port::<u16>::new(0x4004).write(0x3400);
                io_spin_delay(50_000);
            }
            return;
        }

        // 1. ACPI FADT RESET_REG when advertised by firmware (`RESET_REG_SUP`).
        if let Some((target, reset_val)) = regs.reset_reg {
            match target {
                FadtRegTarget::Io(port) => {
                    x86_64::instructions::port::Port::<u8>::new(port).write(reset_val);
                }
                FadtRegTarget::Mmio(phys) => {
                    let virt = huesos_arch::paging::phys_to_virt(phys).as_u64();
                    if virt != 0 {
                        core::ptr::write_volatile(virt as *mut u8, reset_val);
                    }
                }
            }
            io_spin_delay(200_000);
        }

        // 2. Standard x86 PCH / ICH9 / AMD FCH Reset Control Register (port 0xCF9).
        let mut cf9 = x86_64::instructions::port::Port::<u8>::new(0x0cf9);
        cf9.write(0x02);
        io_spin_delay(50_000);
        cf9.write(0x06);
        io_spin_delay(200_000);
        cf9.write(0x0e);
        io_spin_delay(200_000);

        // 3. Legacy i8042 keyboard controller CPU reset pulse (0x64 <- 0xFE).
        x86_64::instructions::port::Port::<u8>::new(0x64).write(0xfe);
        io_spin_delay(200_000);
    }
}

#[inline(never)]
fn io_spin_delay(iters: u32) {
    for _ in 0..iters {
        core::hint::spin_loop();
    }
}

/// Critical-process fallback: called from the scheduler exit path when
/// a process marked `Process::is_critical()` exits. Enters the same
/// atomic halt as [`hard_halt`] so a dead broker cannot leave the
/// system in a half-shutdown state. See
/// `docs/ARCHITECTURE_ROADMAP.md` §3 for the "critical to root job"
/// analogue borrowed from Fuchsia.
pub fn note_critical_exit(process_name: &str, exit_code: i64) -> ! {
    let mut serial = huesos_arch::serial::ErrorSerialWriter;
    let _ = writeln!(
        serial,
        "[shutdown] critical process {} exited with code {}; forcing hard_halt",
        process_name, exit_code
    );
    hard_halt();
}
