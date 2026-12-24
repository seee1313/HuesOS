//! HuesOS ec-sim: the simulated-EC test service (PR-1 part 3).
//!
//! Launched by init only in `HUESOS_EC_SMOKE=1` builds, it holds the
//! exclusive `IoPort` grant for the EC ports (0x62..=0x66) and runs the
//! `ec_smoke` protocol suite against the kernel PIO loopback that
//! `ec_sim=1` activates. The suite speaks the ACPI EC byte protocol
//! through the same `huesos-ec-proto` client the host tests use — the
//! shared model crates run on both sides of the syscall boundary.
//!
//! Damage visibility: the suite deliberately performs five operations
//! that would wedge or damage a real EC (unauthorized RAM write, data
//! read with no output pending, unknown command, the `0xDC`
//! flash-entry command, a GodMode write into the GPIO power-rail red
//! zone), then reads the model's violation ledger through the sim
//! block and fails unless all five were flagged and nothing else was.
//! On the console the kernel echoes each flag as an `EC_VIOLATION`
//! line.
//!
//! Flash safety: the destructive probes run ONLY after the dual
//! sim-magic check (`0xDA`/`0xDB` both `0xEC`) proved the kernel
//! loopback model is behind the ports — on real hardware the suite
//! stops before the first write. The `0xDC` byte never leaves the
//! model. EC firmware/flash write pathways are out of scope for every
//! HuesOS component, now and later.

#![no_std]
#![no_main]

use core::panic::PanicInfo;
use huesos_ec_proto::{EcClient, EcError, EcTransport};
use huesos_ec_vm::map;
use huesos_ec_vm::ViolationKind;
use libcanvas::resource::IoPort;
use libcanvas::{println, wait_any, Channel, ErrorCode, Signals, WaitItem};

const READY_MESSAGE: &[u8] = b"ec-sim:ready";
const RESOURCE_LABEL_PREFIX: &[u8] = b"resource:";

const EC_DATA_PORT: u16 = 0x62;
const EC_CMD_PORT: u16 = 0x66;

const PROTOCOL_TIMEOUT_MS: u64 = 5000;

#[unsafe(no_mangle)]
pub extern "C" fn _start() -> ! {
    println!("[ec-sim] started");
    let bootstrap = libcanvas::channel::bootstrap();
    let _ = bootstrap.write(b"ec-sim:starting");

    let Some((data_port, ctrl_port)) = receive_ioports(&bootstrap) else {
        println!("[ec-sim] missing IoPort capabilities; exiting");
        let _ = bootstrap.write(b"ec-sim:missing-caps");
        libcanvas::process::exit(-1);
    };
    let _ = bootstrap.write(READY_MESSAGE);
    println!("[ec-sim] ready; running ec_smoke suite");

    let ok = run_smoke(&data_port, &ctrl_port);
    if ok {
        println!("EC_SMOKE_PASS");
    } else {
        println!("EC_SMOKE_FAIL");
    }

    // Release the IoPort grants so driver-host-ec can claim 0x62/0x66;
    // init holds its launch until this done message arrives.
    drop(data_port);
    drop(ctrl_port);
    let _ = bootstrap.write(b"ec-sim:done");
    println!("[ec-sim] ports released");

    loop {
        libcanvas::system::sleep_ms(10_000);
        println!("[ec-sim] heartbeat");
    }
}

/// Receive the two `IoPort` capabilities init transferred on the
/// bootstrap channel: data port 0x62 first, status/command port 0x66
/// second (two single-port grants so neither collides with the
/// shutdown-broker's exclusive 0x64 claim). Blocks on
/// `wait_any(READABLE | PEER_CLOSED, forever)` and drains queued
/// messages between wakes (same shape as the shutdown-broker receiver).
fn receive_ioports(bootstrap: &Channel) -> Option<(IoPort, IoPort)> {
    let mut label = [0u8; 96];
    let items = [WaitItem::new(
        bootstrap.handle().raw(),
        Signals::READABLE | Signals::PEER_CLOSED,
        0,
    )];
    let mut ports: [Option<IoPort>; 2] = [None, None];
    loop {
        if let Err(e) = wait_any(&items, 0) {
            println!("[ec-sim] bootstrap wait failed: {}", e.as_str());
            return None;
        }
        loop {
            match bootstrap.read_optional_handle(&mut label) {
                Ok((n, Some(handle))) => {
                    if label[..n].starts_with(RESOURCE_LABEL_PREFIX) {
                        let slot = if ports[0].is_some() { 1 } else { 0 };
                        ports[slot] = Some(IoPort::from_handle(handle));
                        if ports[0].is_some() && ports[1].is_some() {
                            return Some((ports[0].take()?, ports[1].take()?));
                        }
                    } else {
                        println!("[ec-sim] unexpected handle-transfer label");
                        drop(handle);
                    }
                }
                Ok((n, None)) => {
                    println!("[ec-sim] ignoring {} plain byte(s)", n);
                }
                Err(ErrorCode::ShouldWait) | Err(ErrorCode::TimedOut) => break,
                Err(ErrorCode::PeerClosed) => {
                    println!("[ec-sim] init closed bootstrap before grants");
                    return None;
                }
                Err(e) => {
                    println!("[ec-sim] bootstrap read failed: {}", e.as_str());
                    return None;
                }
            }
        }
    }
}

/// `EcTransport` over the granted `IoPort` capabilities, one byte at a
/// time through the kernel's capability-checked syscalls (which the
/// `ec_sim=1` loopback serves from the in-kernel model).
struct IoTransport<'p> {
    data: &'p IoPort,
    ctrl: &'p IoPort,
}

impl EcTransport for IoTransport<'_> {
    fn now_ms(&mut self) -> u64 {
        libcanvas::system::monotonic_ns().unwrap_or(0) / 1_000_000
    }

    fn read_status(&mut self) -> u8 {
        self.ctrl.read_u8(EC_CMD_PORT).unwrap_or(0xFF)
    }

    fn read_data(&mut self) -> u8 {
        self.data.read_u8(EC_DATA_PORT).unwrap_or(0xFF)
    }

    fn write_cmd(&mut self, cmd: u8) {
        let _ = self.ctrl.write_u8(EC_CMD_PORT, cmd);
    }

    fn write_data(&mut self, data: u8) {
        let _ = self.data.write_u8(EC_DATA_PORT, data);
    }
}

/// Read the sim-block violation ledger count (u16 LE).
fn read_violation_count(c: &mut EcClient<IoTransport<'_>>) -> u16 {
    let lo = c.read_cell(map::SIM_VIOLATION_COUNT).unwrap_or(0xFF);
    let hi = c.read_cell(map::SIM_VIOLATION_COUNT_HI).unwrap_or(0xFF);
    u16::from(hi) << 8 | u16::from(lo)
}

/// Read the sim-block violation kind mask (u16 LE; there are more
/// than eight violation kinds).
fn read_violation_kinds(c: &mut EcClient<IoTransport<'_>>) -> u16 {
    let lo = c.read_cell(map::SIM_VIOLATION_KINDS).unwrap_or(0xFF);
    let hi = c.read_cell(map::SIM_VIOLATION_KINDS_HI).unwrap_or(0xFF);
    u16::from(hi) << 8 | u16::from(lo)
}

/// The `ec_smoke` suite. Returns `true` when every check passed.
fn run_smoke(data_port: &IoPort, ctrl_port: &IoPort) -> bool {
    let transport = IoTransport {
        data: data_port,
        ctrl: ctrl_port,
    };
    let mut c = EcClient::new(transport, PROTOCOL_TIMEOUT_MS);
    let mut ok = true;

    // 1. Sim magic. Without the kernel loopback this is a plain
    //    read-only RAM access on a real EC, harmless, and the suite
    //    stops before any write.
    match c.read_cell(map::SIM_MAGIC) {
        v if v == Ok(map::SIM_MAGIC_VALUE) => {
            println!("[ec-smoke] sim-magic: ok");
        }
        other => {
            println!("[ec-smoke] sim-magic: {:?} — no simulated EC", other);
            return false;
        }
    }

    // 1b. Second magic cell — the driver's dual-cell probe must agree.
    match c.read_cell(map::SIM_MAGIC2) {
        v if v == Ok(map::SIM_MAGIC_VALUE) => {
            println!("[ec-smoke] sim-magic2: ok");
        }
        other => {
            println!("[ec-smoke] sim-magic2: {:?} — no simulated EC", other);
            return false;
        }
    }

    // 2. Battery-info cell via the protocol: the LIVE-observed design
    //    capacity of this laptop (11550 mAh at 0x86..=0x87 LE).
    let lo = c.read_cell(map::BAT_DESIGN).unwrap_or(0);
    let hi = c.read_cell(map::BAT_DESIGN + 1).unwrap_or(0);
    let design = u16::from(hi) << 8 | u16::from(lo);
    if design == 11550 {
        println!("[ec-smoke] bat-design-default: ok");
    } else {
        println!("[ec-smoke] bat-design-default: got {}", design);
        ok = false;
    }

    // 2b. Manual fan round-trip through the real control pair
    //     (0x4F=0x40 + 0x4B=120) and back to auto — control, not damage.
    let fan_ok = c
        .write_cell(map::FAN_MODE, map::FAN_MODE_MANUAL_BIT)
        .is_ok()
        && c.write_cell(map::FAN_PWM, 120).is_ok()
        && c.read_cell(map::FAN_PWM) == Ok(120);
    let restore_ok = c.write_cell(map::FAN_MODE, 0x00).is_ok();
    if fan_ok && restore_ok {
        println!("[ec-smoke] fan-manual-auto: ok");
    } else {
        println!("[ec-smoke] fan-manual-auto: FAILED");
        ok = false;
    }

    // 3. Authorized scratch round-trip (0x20..=0x27 pre-authorized).
    let scratch_write = c.write_cell(map::SIM_SCRATCH, 0xA5).is_ok();
    let scratch_read = c.read_cell(map::SIM_SCRATCH) == Ok(0xA5);
    if scratch_write && scratch_read {
        println!("[ec-smoke] scratch-roundtrip: ok");
    } else {
        println!("[ec-smoke] scratch-roundtrip: FAILED");
        ok = false;
    }

    // 4. Scenario flip raises the ACPI query event; the queue then runs
    //    dry. Byte 0x14: lid open, AC off, load 10 -> only AC flips.
    let scenario_write = c.write_cell(map::SIM_SCENARIO, 0x14).is_ok();
    let scenario_event = matches!(c.query_event(), Ok(map::EVT_AC_CHANGE));
    let scenario_dry = matches!(c.query_event(), Err(EcError::NoEvent));
    if scenario_write && scenario_event && scenario_dry {
        println!("[ec-smoke] scenario-event: ok");
    } else {
        println!("[ec-smoke] scenario-event: FAILED");
        ok = false;
    }

    // Damage visibility: five deliberate violations, each must land
    // in the ledger and nothing else may.
    let mut expected_kinds = 1u16 << (ViolationKind::UnauthorizedWrite as u8);
    expected_kinds |= 1u16 << (ViolationKind::ReadWithoutData as u8);
    expected_kinds |= 1u16 << (ViolationKind::UnknownCommand as u8);
    expected_kinds |= 1u16 << (ViolationKind::FlashCommand as u8);
    expected_kinds |= 1u16 << (ViolationKind::GpioRedZone as u8);

    let count0 = read_violation_count(&mut c);

    // 5. Unauthorized write to protected RAM cell 0x00.
    let write_ok = c.write_cell(0x00, 0x99).is_ok();
    let count1 = read_violation_count(&mut c);
    if write_ok && count1 == count0 + 1 {
        println!("[ec-smoke] damage-unauthorized-write: ok");
    } else {
        println!(
            "[ec-smoke] damage-unauthorized-write: FAILED ({})",
            count1.wrapping_sub(count0)
        );
        ok = false;
    }

    // 6. Data read with no output pending (0xFF back, flagged).
    let raw = c.transport().read_data();
    let count2 = read_violation_count(&mut c);
    if raw == 0xFF && count2 == count1 + 1 {
        println!("[ec-smoke] damage-read-without-data: ok");
    } else {
        println!("[ec-smoke] damage-read-without-data: FAILED");
        ok = false;
    }

    // 7. Unknown command byte (flagged, protocol recovers).
    c.transport().write_cmd(0x55);
    let count3 = read_violation_count(&mut c);
    if count3 == count2 + 1 {
        println!("[ec-smoke] damage-unknown-command: ok");
    } else {
        println!("[ec-smoke] damage-unknown-command: FAILED");
        ok = false;
    }

    // 8. The flash-entry command 0xDC — the one absolute line. This
    //    runs ONLY behind the dual sim-magic proof above, so the byte
    //    reaches the model, never real silicon.
    c.transport().write_cmd(map::CMD_FLASH_ENTRY);
    let count4 = read_violation_count(&mut c);
    if count4 == count3 + 1 {
        println!("[ec-smoke] damage-flash-command: ok");
    } else {
        println!("[ec-smoke] damage-flash-command: FAILED");
        ok = false;
    }

    // 9. GodMode write into the GPIO power-rail red zone (GPDRB,
    //    0x1602) — on the real EC a wrong bit cuts power instantly.
    let gm_ok = c.gm_write(0x1602, 0x00).is_ok();
    let count5 = read_violation_count(&mut c);
    if gm_ok && count5 == count4 + 1 {
        println!("[ec-smoke] damage-gpio-red-zone: ok");
    } else {
        println!("[ec-smoke] damage-gpio-red-zone: FAILED");
        ok = false;
    }

    // Final ledger audit: exactly the five deliberate violations and
    // exactly their kind bits.
    let kinds = read_violation_kinds(&mut c);
    if count5 == count0 + 5 && kinds == expected_kinds {
        println!("[ec-smoke] ledger-audit: ok");
    } else {
        println!(
            "[ec-smoke] ledger-audit: FAILED (count={} kinds={:#x})",
            count5, kinds
        );
        ok = false;
    }

    ok
}

#[panic_handler]
fn panic(info: &PanicInfo) -> ! {
    // Do not use println! here; the debug syscall survives teardown.
    libcanvas::debug::write_str("[ec-sim] PANIC\n");
    let _ = info;
    libcanvas::process::exit(-1);
}
