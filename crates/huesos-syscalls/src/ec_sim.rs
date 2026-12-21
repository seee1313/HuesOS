//! `ec_sim=1` kernel PIO loopback for the ACPI EC ports.
//!
//! While enabled at boot (the HBI command line carries `ec_sim=1`, the
//! same test-boot family as `irq_test=1`), every byte access to the EC
//! data port `0x62`, the EC command/status port `0x66`, and the config
//! index/data ports `0x2E`/`0x2F` is looped back into the in-kernel
//! `huesos-ec-vm` behavioral model instead of executing hardware I/O.
//! Userspace then exercises the real ACPI EC byte protocol end to end —
//! through both the `IoPort*` syscalls and the ACPI broker `SystemIo*`
//! path — with no EC silicon involved.
//!
//! The model is pure safe Rust and its timestamps come from the kernel
//! monotonic clock through a plain `fn() -> u64` registered at enable
//! time, so this module adds no `unsafe` and touches no hardware. Each
//! violation the model flags is echoed to the kernel log as an
//! `EC_VIOLATION` line, so "damage" a client would do to a real EC is
//! immediately visible on the console.

use huesos_ec_vm::EcVm;
use spin::Mutex;

/// EC data port (ACPI EC byte protocol).
pub const EC_DATA_PORT: u16 = 0x62;
/// EC command/status port (ACPI EC byte protocol).
pub const EC_CMD_PORT: u16 = 0x66;
/// Config index port (read-only identification procedure, PR-3).
pub const EC_INDEX_PORT: u16 = 0x2E;
/// Config data port (chip-ID registers; writes are violations).
pub const EC_INDEX_DATA_PORT: u16 = 0x2F;

static TIME_FN: Mutex<Option<fn() -> u64>> = Mutex::new(None);
static VM: Mutex<Option<EcVm>> = Mutex::new(None);
static LOGGED: Mutex<u16> = Mutex::new(0);

/// Enable the loopback exactly once, with `time_fn` returning monotonic
/// milliseconds. Called from kernel boot when the HBI command line
/// carries `ec_sim=1`.
pub fn enable(time_fn: fn() -> u64) {
    let now = time_fn();
    *TIME_FN.lock() = Some(time_fn);
    *LOGGED.lock() = 0;
    *VM.lock() = Some(EcVm::new(now));
    emit(format_args!(
        "kernel PIO loopback active on 0x62/0x66/0x2E/0x2F"
    ));
}

/// Write one `[ec-sim]` line to the serial console. The `log` facade
/// has no kernel logger behind it here, so diagnostics go straight to
/// `SerialWriter` (same channel the smoke greps).
fn emit(args: core::fmt::Arguments<'_>) {
    use core::fmt::Write;
    let mut w = huesos_arch::serial::SerialWriter;
    let _ = w.write_str("[ec-sim] ");
    let _ = w.write_fmt(args);
    let _ = w.write_str("\n");
}

/// `true` while the loopback serves the EC ports.
pub fn active() -> bool {
    VM.lock().is_some()
}

/// Route one EC-port read; `None` means "not routed, do hardware I/O".
pub fn route_read(port: u16, width: u64) -> Option<u64> {
    if width != 1
        || (port != EC_DATA_PORT
            && port != EC_CMD_PORT
            && port != EC_INDEX_PORT
            && port != EC_INDEX_DATA_PORT)
    {
        return None;
    }
    let now = now_ms();
    with_vm(|vm| match port {
        EC_CMD_PORT => u64::from(vm.on_read_status(now)),
        EC_DATA_PORT => u64::from(vm.on_read_data(now)),
        EC_INDEX_PORT => u64::from(vm.on_read_config_index()),
        _ => u64::from(vm.on_read_config_data()),
    })
}

/// Route one EC-port write; `true` means "consumed, skip hardware I/O".
pub fn route_write(port: u16, width: u64, value: u64) -> bool {
    if width != 1
        || (port != EC_DATA_PORT
            && port != EC_CMD_PORT
            && port != EC_INDEX_PORT
            && port != EC_INDEX_DATA_PORT)
    {
        return false;
    }
    let now = now_ms();
    with_vm(|vm| {
        let byte = value as u8;
        match port {
            EC_CMD_PORT => vm.on_write_cmd(now, byte),
            EC_DATA_PORT => vm.on_write_data(now, byte),
            EC_INDEX_PORT => vm.on_write_config_index(byte),
            _ => vm.on_write_config_data(now, byte),
        }
    })
    .is_some()
}

fn now_ms() -> u64 {
    let guard = TIME_FN.lock();
    match *guard {
        Some(f) => f(),
        None => 0,
    }
}

fn with_vm<T>(op: impl FnOnce(&mut EcVm) -> T) -> Option<T> {
    let mut guard = VM.lock();
    let vm = guard.as_mut()?;
    let out = op(vm);
    log_new_violations(vm);
    Some(out)
}

fn log_new_violations(vm: &EcVm) {
    let count = vm.violation_count();
    let mut logged = LOGGED.lock();
    while *logged < count {
        let idx = usize::from(*logged);
        *logged += 1;
        let Some(violation) = vm.violations().get(idx) else {
            continue;
        };
        let (k, d, t) = (violation.kind, violation.detail, violation.at_ms);
        emit(format_args!(
            "EC_VIOLATION kind={:?} detail={} at={}ms",
            k, d, t
        ));
    }
}
