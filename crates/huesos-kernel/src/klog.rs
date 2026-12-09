//! Kernel text log ring (`dmesg`), wired to the syscall surface.
//!
//! # Why
//!
//! HuesOS has two diagnostic channels and both fail on a laptop. The serial
//! console needs a UART, and most machines have none; the structured
//! observation ring carries 32-byte codes, not the sentences that explain them.
//! Worse, `DebugWrite` from ring 3 is gated on "verbose enabled" in release
//! builds, so on real hardware every `[pci-manager] obs ...` line is written to
//! a port nobody is listening to.
//!
//! This module is the third channel: a bounded, allocation-free ring that keeps
//! the text of the whole boot in `.bss`, readable from ring 3 through
//! [`huesos_abi::Syscall::SystemLogRead`] and dumpable by a `dmesg` tool.
//!
//! # Import path
//!
//! Everything here comes from the *root* of `huesos_syscalls`. The callbacks
//! live in a private `callbacks` module that re-exports nothing outward on its
//! own: reaching in as `huesos_syscalls::callbacks::...` compiles inside that
//! crate and fails with `E0603` in the only crate that matters, the kernel.
//! `tools/check-kernel-syscalls-surface.py` exists to catch that before a push.
//!
//! # Ordering and locking
//!
//! The ring lives behind an IRQ-safe ticket lock. It is written from normal
//! kernel paths, from the `DebugWrite` syscall (ring 3), and from the panic and
//! fault paths. The panic paths use [`record_panic`], which is *best effort*:
//! it never blocks on the lock (a CPU that panicked while holding it must not
//! deadlock the only post-mortem channel) and it skips the serial mirror, which
//! the panic handler already writes under its own emergency writer.

use core::fmt;

use huesos_klog::LogRing;
pub use huesos_klog::{LogLevel, LogSource};
use huesos_syscalls::{set_debug_on_error_only, set_kernel_log_read_fn};

/// Bytes of `.bss` the ring occupies.
///
/// 64 KiB holds roughly 1400 average records (or a full boot with a PCI trace
/// plus a failed NVMe bring-up), which is the window an operator reads after a
/// machine stops updating its screen. Sized deliberately larger than the
/// structured ring: prose is what is missing when there is no UART, and the
/// cost is static, zeroed memory that is never touched on a healthy boot beyond
/// the records actually written.
const LOG_RING_BYTES: usize = 64 * 1024;

static LOG_RING: huesos_arch::IrqSafeTicketLock<LogRing<LOG_RING_BYTES>> =
    huesos_arch::IrqSafeTicketLock::new(LogRing::new());
static LOG_STORAGE: huesos_arch::IrqSafeTicketLock<[u8; LOG_RING_BYTES]> =
    huesos_arch::IrqSafeTicketLock::new([0u8; LOG_RING_BYTES]);

/// `SerialWriter`-compatible wrapper that mirrors one formatted line into the
/// ring. Kept private: callers use the `klog!` macros in `lib.rs`.
struct RingWriter {
    level: LogLevel,
    source: LogSource,
}

impl fmt::Write for RingWriter {
    fn write_str(&mut self, text: &str) -> fmt::Result {
        record(self.level, self.source, text.as_bytes());
        Ok(())
    }
}

/// Append one line to the ring, splitting it across records if needed.
///
/// Never fails, never allocates, and never changes the behaviour of the caller:
/// a full ring drops its oldest record and counts the loss.
pub fn record(level: LogLevel, source: LogSource, text: &[u8]) {
    let mut ring = LOG_RING.lock();
    let mut storage = LOG_STORAGE.lock();
    ring.write(&mut storage, level, source, text);
}

/// Append one formatted line. Public only for macro expansion.
#[doc(hidden)]
pub fn record_fmt(level: LogLevel, source: LogSource, args: fmt::Arguments<'_>) {
    let mut writer = RingWriter { level, source };
    let _ = fmt::write(&mut writer, args);
}

/// Best-effort record from a panic or fault path.
///
/// Uses `try_lock` for both the ring and its storage: a CPU that panicked while
/// holding either lock must not deadlock the machine's only post-mortem
/// channel. A record that cannot be taken is dropped -- a panic report that
/// loses a line is still better than a panic that hangs before printing.
pub fn record_panic(level: LogLevel, text: &str) {
    let (Some(mut ring), Some(mut storage)) = (LOG_RING.try_lock(), LOG_STORAGE.try_lock()) else {
        return;
    };
    let _ = ring.write(&mut storage, level, LogSource::Kernel, text.as_bytes());
}

/// Copy whole records newer than `after_sequence` into `out`.
///
/// `after_sequence == 0` means "from the oldest record still stored". Returns
/// the bytes written, stopping before a record that would not fit, so a reader
/// that arrives with a short buffer never receives half a record.
pub fn read_into(after_sequence: u64, out: &mut [u8]) -> usize {
    let ring = LOG_RING.lock();
    let storage = LOG_STORAGE.lock();
    // The wire format lives in `huesos-klog` next to the ring, where it is
    // host-tested; the kernel only supplies the locks.
    ring.serialize_into(&storage, after_sequence, out)
}

/// Install the syscall surface and make ring-3 output land in the ring.
///
/// Two effects, both deliberate:
///
/// * `SystemLogRead` gets a reader, so `dmesg` works.
/// * `DebugWrite` stops being gated on the verbose flag. The gate exists to
///   stop non-emergency output from scrolling a serial capture, which only
///   makes sense when there *is* a serial capture. Every line a ring-3 service
///   writes now goes to the ring, which costs a memcpy into `.bss`; error lines
///   still reach `COM1` through the kernel's own writer.
pub fn init() {
    set_kernel_log_read_fn(read_into);
    set_debug_on_error_only(false);
}

/// Number of records currently stored (for the boot banner).
pub fn len() -> usize {
    LOG_RING.lock().len()
}

/// Records dropped because the ring was full.
pub fn dropped() -> u64 {
    LOG_RING.lock().dropped()
}
