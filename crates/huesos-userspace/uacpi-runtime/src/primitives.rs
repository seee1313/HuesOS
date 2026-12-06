//! Process-local uACPI allocation, time, synchronization, and dispatch hooks.
//!
//! Hardware authority remains in the C fail-closed stubs. These callbacks use
//! only the process heap, the monotonic syscall, cooperative yield, atomics,
//! and bounded fixed-capacity synchronization registries.

use alloc::alloc::{alloc, alloc_zeroed, dealloc};
use alloc::vec::Vec;
use core::alloc::Layout;
use core::ffi::c_void;
use core::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use spin::Mutex;

const UACPI_STATUS_OK: i32 = 0;
const UACPI_STATUS_TIMEOUT: i32 = 18;
const UACPI_STATUS_DENIED: i32 = 20;
const ALLOCATION_ALIGNMENT: usize = 16;
const SYNC_SLOT_COUNT: usize = 4096;
const TICK_NANOSECONDS: u64 = 10_000_000;
const TICK_MILLISECONDS: u64 = 10;
const THREAD_ID: usize = 1;

static DISPATCH_DEPTH: AtomicUsize = AtomicUsize::new(0);
static FALLBACK_TICKS: AtomicU64 = AtomicU64::new(0);

#[derive(Clone, Copy)]
struct SemaphoreSlot {
    allocated: bool,
    units: u32,
}

impl SemaphoreSlot {
    const EMPTY: Self = Self {
        allocated: false,
        units: 0,
    };
}

#[derive(Clone, Copy)]
struct SpinSlot {
    allocated: bool,
    locked: bool,
}

impl SpinSlot {
    const EMPTY: Self = Self {
        allocated: false,
        locked: false,
    };
}

static SEMAPHORES: Mutex<Vec<SemaphoreSlot>> = Mutex::new(Vec::new());
static SPINLOCKS: Mutex<Vec<SpinSlot>> = Mutex::new(Vec::new());

fn allocation_layout(size: usize) -> Option<Layout> {
    Layout::from_size_align(size.max(1), ALLOCATION_ALIGNMENT).ok()
}

/// Whether ACPI interrupt/event dispatch is suppressed in this process.
pub fn dispatch_suppressed() -> bool {
    DISPATCH_DEPTH.load(Ordering::Acquire) != 0
}

/// Store one scalar into caller-validated output storage. All host
/// callbacks that write `out_*` results funnel through this single site
/// so the crate's unsafe surface stays minimal and auditable.
pub(crate) fn store_scalar<T>(slot: *mut T, value: T) {
    // SAFETY: callers validate the output pointer non-null before
    // calling and the pointee outlives the call (uACPI stack frame);
    // each call writes exactly one `T`.
    unsafe {
        *slot = value;
    }
}

/// Shared allocator front-end. `zeroed` selects zero-filled frames;
/// the allocation contract (max-align, handed to uACPI, returned through
/// the matching sized-free callback) is identical either way.
fn alloc_impl(size: usize, zeroed: bool) -> *mut c_void {
    let Some(layout) = allocation_layout(size) else {
        #[cfg(not(test))]
        libcanvas::println!("[uacpi-rt] bad alloc layout size={}", size);
        return core::ptr::null_mut();
    };
    // SAFETY: layout is valid and the returned pointer is handed to uACPI,
    // which returns it through the matching sized-free callback. On the
    // zeroed path every byte is additionally initialized.
    let ptr: *mut c_void = unsafe {
        match zeroed {
            true => alloc_zeroed(layout).cast(),
            false => alloc(layout).cast(),
        }
    };
    #[cfg(not(test))]
    if ptr.is_null() {
        libcanvas::println!("[uacpi-rt] alloc OOM size={} zeroed={}", size, zeroed);
    }
    ptr
}

/// Allocate one max-align-compatible uACPI object from the process allocator.
#[unsafe(no_mangle)]
pub extern "C" fn uacpi_kernel_alloc(size: usize) -> *mut c_void {
    alloc_impl(size, false)
}

/// Allocate one zero-filled max-align-compatible uACPI object.
#[unsafe(no_mangle)]
pub extern "C" fn uacpi_kernel_alloc_zeroed(size: usize) -> *mut c_void {
    alloc_impl(size, true)
}

/// Release an allocation using uACPI's exact size hint.
#[unsafe(no_mangle)]
pub extern "C" fn uacpi_kernel_free(memory: *mut c_void, size_hint: usize) {
    if memory.is_null() {
        return;
    }
    let Some(layout) = allocation_layout(size_hint) else {
        return;
    };
    // SAFETY: UACPI_SIZED_FREES makes uACPI return the original allocation
    // size. The pointer came from one of the two callbacks above.
    unsafe { dealloc(memory.cast(), layout) };
}

/// Return monotonic time in nanoseconds using the 100 Hz kernel clock.
#[unsafe(no_mangle)]
pub extern "C" fn uacpi_kernel_get_nanoseconds_since_boot() -> u64 {
    now_ticks().saturating_mul(TICK_NANOSECONDS)
}

/// Perform a bounded sub-millisecond cooperative CPU stall.
#[unsafe(no_mangle)]
pub extern "C" fn uacpi_kernel_stall(microseconds: u8) {
    let iterations = usize::from(microseconds).saturating_mul(50).max(1);
    for _ in 0..iterations {
        core::hint::spin_loop();
    }
}

/// Sleep for at least the requested milliseconds, rounded to scheduler ticks.
#[unsafe(no_mangle)]
pub extern "C" fn uacpi_kernel_sleep(milliseconds: u64) {
    if milliseconds == 0 {
        return;
    }
    let ticks = milliseconds.div_ceil(TICK_MILLISECONDS).max(1);
    let deadline = now_ticks().saturating_add(ticks);
    while now_ticks() < deadline {
        cooperative_yield();
    }
}

/// Allocate one counting-semaphore handle from the bounded registry.
#[unsafe(no_mangle)]
pub extern "C" fn uacpi_kernel_create_semaphore(initial_units: u32) -> *mut c_void {
    let mut slots = SEMAPHORES.lock();
    for (index, slot) in slots.iter_mut().enumerate() {
        if !slot.allocated {
            *slot = SemaphoreSlot {
                allocated: true,
                units: initial_units,
            };
            return handle_from_index(index);
        }
    }
    if slots.len() >= SYNC_SLOT_COUNT || slots.try_reserve(1).is_err() {
        return core::ptr::null_mut();
    }
    let index = slots.len();
    slots.push(SemaphoreSlot {
        allocated: true,
        units: initial_units,
    });
    handle_from_index(index)
}

/// Free a semaphore handle; any pending units are discarded with the slot.
#[unsafe(no_mangle)]
pub extern "C" fn uacpi_kernel_free_semaphore(handle: *mut c_void) {
    let Some(index) = index_from_handle(handle) else {
        return;
    };
    let mut slots = SEMAPHORES.lock();
    if let Some(slot) = slots.get_mut(index) {
        if slot.allocated {
            *slot = SemaphoreSlot::EMPTY;
        }
    }
}

/// Take one unit using uACPI millisecond timeout semantics: 0 attempts once,
/// u16::MAX waits indefinitely, anything else bounds the wait in milliseconds.
#[unsafe(no_mangle)]
pub extern "C" fn uacpi_kernel_wait_for_semaphore(handle: *mut c_void, timeout: u16) -> i32 {
    let Some(index) = index_from_handle(handle) else {
        return UACPI_STATUS_DENIED;
    };
    let deadline = finite_deadline(timeout);
    loop {
        {
            let mut slots = SEMAPHORES.lock();
            let Some(slot) = slots.get_mut(index) else {
                return UACPI_STATUS_DENIED;
            };
            if !slot.allocated {
                return UACPI_STATUS_DENIED;
            }
            if slot.units != 0 {
                slot.units -= 1;
                return UACPI_STATUS_OK;
            }
        }
        if timeout == 0 || deadline.is_some_and(|limit| now_ticks() >= limit) {
            return UACPI_STATUS_TIMEOUT;
        }
        cooperative_yield();
    }
}

/// Give one unit to the semaphore; the count saturates instead of wrapping.
#[unsafe(no_mangle)]
pub extern "C" fn uacpi_kernel_signal_semaphore(handle: *mut c_void) {
    let Some(index) = index_from_handle(handle) else {
        return;
    };
    let mut slots = SEMAPHORES.lock();
    if let Some(slot) = slots.get_mut(index) {
        if slot.allocated {
            slot.units = slot.units.saturating_add(1);
        }
    }
}

/// Return the sole AP-4 userspace thread identity.
#[unsafe(no_mangle)]
pub extern "C" fn uacpi_kernel_get_thread_id() -> *mut c_void {
    THREAD_ID as *mut c_void
}

/// Suppress ACPI event dispatch and return the previous nesting depth.
#[unsafe(no_mangle)]
pub extern "C" fn uacpi_kernel_disable_interrupts() -> usize {
    DISPATCH_DEPTH.fetch_add(1, Ordering::AcqRel)
}

/// Restore a nesting depth returned by `uacpi_kernel_disable_interrupts`.
#[unsafe(no_mangle)]
pub extern "C" fn uacpi_kernel_restore_interrupts(state: usize) {
    DISPATCH_DEPTH.store(state, Ordering::Release);
}

/// Allocate one process-local spin/dispatch lock.
#[unsafe(no_mangle)]
pub extern "C" fn uacpi_kernel_create_spinlock() -> *mut c_void {
    let mut slots = SPINLOCKS.lock();
    for (index, slot) in slots.iter_mut().enumerate() {
        if !slot.allocated {
            *slot = SpinSlot {
                allocated: true,
                locked: false,
            };
            return handle_from_index(index);
        }
    }
    if slots.len() >= SYNC_SLOT_COUNT || slots.try_reserve(1).is_err() {
        return core::ptr::null_mut();
    }
    let index = slots.len();
    slots.push(SpinSlot {
        allocated: true,
        locked: false,
    });
    handle_from_index(index)
}

/// Free one unlocked process-local spin/dispatch lock.
#[unsafe(no_mangle)]
pub extern "C" fn uacpi_kernel_free_spinlock(handle: *mut c_void) {
    let Some(index) = index_from_handle(handle) else {
        return;
    };
    let mut slots = SPINLOCKS.lock();
    if let Some(slot) = slots.get_mut(index) {
        if slot.allocated && !slot.locked {
            *slot = SpinSlot::EMPTY;
        }
    }
}

/// Lock one process-local spinlock and suppress ACPI event dispatch.
#[unsafe(no_mangle)]
pub extern "C" fn uacpi_kernel_lock_spinlock(handle: *mut c_void) -> usize {
    let previous_dispatch = uacpi_kernel_disable_interrupts();
    let Some(index) = index_from_handle(handle) else {
        return previous_dispatch;
    };
    loop {
        {
            let mut slots = SPINLOCKS.lock();
            let Some(slot) = slots.get_mut(index) else {
                return previous_dispatch;
            };
            if !slot.allocated {
                return previous_dispatch;
            }
            if !slot.locked {
                slot.locked = true;
                return previous_dispatch;
            }
        }
        core::hint::spin_loop();
    }
}

/// Unlock one process-local spinlock and restore dispatch state.
#[unsafe(no_mangle)]
pub extern "C" fn uacpi_kernel_unlock_spinlock(handle: *mut c_void, flags: usize) {
    if let Some(index) = index_from_handle(handle) {
        let mut slots = SPINLOCKS.lock();
        if let Some(slot) = slots.get_mut(index) {
            if slot.allocated {
                slot.locked = false;
            }
        }
    }
    uacpi_kernel_restore_interrupts(flags);
}

fn finite_deadline(timeout: u16) -> Option<u64> {
    match timeout {
        0 | u16::MAX => None,
        value => {
            Some(now_ticks().saturating_add(u64::from(value).div_ceil(TICK_MILLISECONDS).max(1)))
        }
    }
}

fn handle_from_index(index: usize) -> *mut c_void {
    (index + 1) as *mut c_void
}

fn index_from_handle(handle: *mut c_void) -> Option<usize> {
    let raw = handle as usize;
    if (1..=SYNC_SLOT_COUNT).contains(&raw) {
        Some(raw - 1)
    } else {
        None
    }
}

#[cfg(not(test))]
fn now_ticks() -> u64 {
    match libcanvas::system::monotonic_ticks() {
        Ok(ticks) => ticks,
        Err(_) => FALLBACK_TICKS.load(Ordering::Acquire),
    }
}

#[cfg(test)]
fn now_ticks() -> u64 {
    FALLBACK_TICKS.load(Ordering::Acquire)
}

fn cooperative_yield() {
    #[cfg(not(test))]
    libcanvas::process::yield_now();
    FALLBACK_TICKS.fetch_add(1, Ordering::AcqRel);
}

#[cfg(test)]
mod tests {
    extern crate std;

    use super::*;

    // The callbacks and the fixtures operate on process-global registries.
    // Serialize the suite so one test cannot reset another test's slots
    // mid-flight (which is exactly what the 5 ms foreign-release window hits).
    static SERIAL: std::sync::Mutex<()> = std::sync::Mutex::new(());

    fn reset() {
        SEMAPHORES.lock().clear();
        SPINLOCKS.lock().clear();
        DISPATCH_DEPTH.store(0, Ordering::Release);
        FALLBACK_TICKS.store(0, Ordering::Release);
    }

    #[test]
    fn allocation_time_semaphore_and_dispatch_contracts() {
        let _serial_guard = SERIAL.lock().unwrap_or_else(|error| error.into_inner());
        reset();

        let allocation = uacpi_kernel_alloc(37);
        assert!(!allocation.is_null());
        uacpi_kernel_free(allocation, 37);
        let zeroed = uacpi_kernel_alloc_zeroed(64);
        assert!(!zeroed.is_null());
        uacpi_kernel_free(zeroed, 64);

        assert_eq!(uacpi_kernel_get_nanoseconds_since_boot(), 0);
        uacpi_kernel_sleep(11);
        assert!(uacpi_kernel_get_nanoseconds_since_boot() >= 20_000_000);

        let semaphore = uacpi_kernel_create_semaphore(1);
        assert!(!semaphore.is_null());
        assert_eq!(
            uacpi_kernel_wait_for_semaphore(semaphore, 0),
            UACPI_STATUS_OK
        );
        assert_eq!(
            uacpi_kernel_wait_for_semaphore(semaphore, 0),
            UACPI_STATUS_TIMEOUT
        );
        uacpi_kernel_signal_semaphore(semaphore);
        assert_eq!(
            uacpi_kernel_wait_for_semaphore(semaphore, 0),
            UACPI_STATUS_OK
        );
        uacpi_kernel_free_semaphore(semaphore);

        // An empty semaphore mirrors the old event contract: waits fail
        // until units are signaled in.
        let signaled = uacpi_kernel_create_semaphore(0);
        assert!(!signaled.is_null());
        assert_eq!(
            uacpi_kernel_wait_for_semaphore(signaled, 0),
            UACPI_STATUS_TIMEOUT
        );
        uacpi_kernel_signal_semaphore(signaled);
        uacpi_kernel_signal_semaphore(signaled);
        assert_eq!(
            uacpi_kernel_wait_for_semaphore(signaled, 0),
            UACPI_STATUS_OK
        );
        assert_eq!(
            uacpi_kernel_wait_for_semaphore(signaled, 0),
            UACPI_STATUS_OK
        );
        assert_eq!(
            uacpi_kernel_wait_for_semaphore(signaled, 0),
            UACPI_STATUS_TIMEOUT
        );
        uacpi_kernel_free_semaphore(signaled);

        let spin = uacpi_kernel_create_spinlock();
        assert!(!spin.is_null());
        let flags = uacpi_kernel_lock_spinlock(spin);
        assert!(dispatch_suppressed());
        uacpi_kernel_unlock_spinlock(spin, flags);
        assert!(!dispatch_suppressed());
        uacpi_kernel_free_spinlock(spin);
    }

    #[test]
    fn fixed_registries_exhaust_without_aliasing() {
        let _serial_guard = SERIAL.lock().unwrap_or_else(|error| error.into_inner());
        reset();
        let mut handles = [core::ptr::null_mut(); SYNC_SLOT_COUNT];
        for slot in &mut handles {
            *slot = uacpi_kernel_create_semaphore(0);
            assert!(!slot.is_null());
        }
        assert!(uacpi_kernel_create_semaphore(0).is_null());
        for handle in handles {
            uacpi_kernel_free_semaphore(handle);
        }
    }

    #[test]
    fn invalid_handles_fail_closed() {
        let _serial_guard = SERIAL.lock().unwrap_or_else(|error| error.into_inner());
        reset();
        let invalid = (SYNC_SLOT_COUNT + 1) as *mut c_void;
        assert_eq!(
            uacpi_kernel_wait_for_semaphore(invalid, 0),
            UACPI_STATUS_DENIED
        );
        uacpi_kernel_signal_semaphore(invalid);
    }

    #[test]
    fn allocation_layout_is_bounded_and_max_aligned() {
        let _serial_guard = SERIAL.lock().unwrap_or_else(|error| error.into_inner());
        assert!(allocation_layout(0).is_some_and(|layout| {
            layout.size() == 1 && layout.align() == ALLOCATION_ALIGNMENT
        }));
        assert!(allocation_layout(usize::MAX).is_none());
    }

    #[test]
    fn timeout_trio_zero_finite_and_infinite() {
        let _serial_guard = SERIAL.lock().unwrap_or_else(|error| error.into_inner());
        reset();
        // An empty semaphore exercises the wait paths without owning a unit.
        let semaphore = uacpi_kernel_create_semaphore(0);
        assert!(!semaphore.is_null());

        // Zero timeout: exactly one attempt, then TIMEOUT.
        let ticks_before = FALLBACK_TICKS.load(Ordering::Acquire);
        assert_eq!(
            uacpi_kernel_wait_for_semaphore(semaphore, 0),
            UACPI_STATUS_TIMEOUT
        );
        assert_eq!(FALLBACK_TICKS.load(Ordering::Acquire), ticks_before);

        // Finite timeout (30 ms at 10 ms/tick): waits for three ticks, then TIMEOUT.
        assert_eq!(
            uacpi_kernel_wait_for_semaphore(semaphore, 30),
            UACPI_STATUS_TIMEOUT
        );
        let elapsed = FALLBACK_TICKS.load(Ordering::Acquire) - ticks_before;
        assert!(
            elapsed >= 3,
            "finite timeout did not consume ticks: {elapsed}"
        );

        // Infinite timeout (u16::MAX): the pre-satisfied case answers immediately.
        uacpi_kernel_signal_semaphore(semaphore);
        assert_eq!(
            uacpi_kernel_wait_for_semaphore(semaphore, u16::MAX),
            UACPI_STATUS_OK
        );
        // The indefinite branch is encoded as "no deadline".
        assert!(finite_deadline(u16::MAX).is_none());
        assert!(finite_deadline(0).is_none());
        uacpi_kernel_free_semaphore(semaphore);
    }

    #[test]
    fn finite_deadline_rounds_ms_up_to_ticks() {
        let _serial_guard = SERIAL.lock().unwrap_or_else(|error| error.into_inner());
        reset();
        let base = now_ticks();
        assert_eq!(finite_deadline(1), Some(base + 1));
        assert_eq!(finite_deadline(10), Some(base + 1));
        assert_eq!(finite_deadline(11), Some(base + 2));
        assert_eq!(finite_deadline(100), Some(base + 10));
    }

    #[test]
    fn infinite_timeout_waits_for_foreign_release() {
        let _serial_guard = SERIAL.lock().unwrap_or_else(|error| error.into_inner());
        reset();
        let semaphore = uacpi_kernel_create_semaphore(0);
        assert!(!semaphore.is_null());
        let releaser = std::thread::spawn(|| {
            std::thread::sleep(std::time::Duration::from_millis(5));
            let mut slots = SEMAPHORES.lock();
            slots[0].units = 1;
        });
        // An unbounded wait must not time out while the semaphore is empty;
        // it completes only after the foreign thread signals it.
        assert_eq!(
            uacpi_kernel_wait_for_semaphore(semaphore, u16::MAX),
            UACPI_STATUS_OK
        );
        assert!(releaser.join().is_ok(), "releaser thread panicked");
        uacpi_kernel_free_semaphore(semaphore);
    }

    #[test]
    fn exhaustion_times_out_instead_of_deadlocking() {
        let _serial_guard = SERIAL.lock().unwrap_or_else(|error| error.into_inner());
        reset();
        let semaphore = uacpi_kernel_create_semaphore(1);
        assert_eq!(
            uacpi_kernel_wait_for_semaphore(semaphore, 0),
            UACPI_STATUS_OK
        );
        // With no units left the non-blocking take reports TIMEOUT instead of
        // blocking the cooperative thread forever.
        assert_eq!(
            uacpi_kernel_wait_for_semaphore(semaphore, 0),
            UACPI_STATUS_TIMEOUT
        );
        uacpi_kernel_signal_semaphore(semaphore);
        assert_eq!(
            uacpi_kernel_wait_for_semaphore(semaphore, 0),
            UACPI_STATUS_OK
        );
        uacpi_kernel_free_semaphore(semaphore);
    }

    #[test]
    fn event_signal_before_wait_and_multiple_signals() {
        let _serial_guard = SERIAL.lock().unwrap_or_else(|error| error.into_inner());
        reset();
        let semaphore = uacpi_kernel_create_semaphore(0);
        assert!(!semaphore.is_null());
        // Signals raised before the first wait are preserved and consumable.
        uacpi_kernel_signal_semaphore(semaphore);
        uacpi_kernel_signal_semaphore(semaphore);
        uacpi_kernel_signal_semaphore(semaphore);
        assert_eq!(
            uacpi_kernel_wait_for_semaphore(semaphore, 0),
            UACPI_STATUS_OK
        );
        assert_eq!(
            uacpi_kernel_wait_for_semaphore(semaphore, 0),
            UACPI_STATUS_OK
        );
        assert_eq!(
            uacpi_kernel_wait_for_semaphore(semaphore, 0),
            UACPI_STATUS_OK
        );
        // All pending units consumed; the next wait times out immediately.
        assert_eq!(
            uacpi_kernel_wait_for_semaphore(semaphore, 0),
            UACPI_STATUS_TIMEOUT
        );
        uacpi_kernel_free_semaphore(semaphore);
    }

    #[test]
    fn event_signal_saturation_does_not_wrap() {
        let _serial_guard = SERIAL.lock().unwrap_or_else(|error| error.into_inner());
        reset();
        let semaphore = uacpi_kernel_create_semaphore(0);
        assert!(!semaphore.is_null());
        SEMAPHORES.lock()[0].units = u32::MAX;
        uacpi_kernel_signal_semaphore(semaphore);
        assert_eq!(SEMAPHORES.lock()[0].units, u32::MAX);
        // All saturated units remain consumable.
        assert_eq!(
            uacpi_kernel_wait_for_semaphore(semaphore, 0),
            UACPI_STATUS_OK
        );
        assert_eq!(SEMAPHORES.lock()[0].units, u32::MAX - 1);
        uacpi_kernel_free_semaphore(semaphore);
    }

    #[test]
    fn event_teardown_discards_counts_and_slot_reuse_is_clean() {
        let _serial_guard = SERIAL.lock().unwrap_or_else(|error| error.into_inner());
        reset();
        let semaphore = uacpi_kernel_create_semaphore(1);
        uacpi_kernel_signal_semaphore(semaphore);
        uacpi_kernel_free_semaphore(semaphore);
        // Stale handle is inert after teardown.
        assert_eq!(
            uacpi_kernel_wait_for_semaphore(semaphore, 0),
            UACPI_STATUS_DENIED
        );
        uacpi_kernel_signal_semaphore(semaphore);
        // Slot reuse starts from the requested unit count, not discarded residue.
        let reused = uacpi_kernel_create_semaphore(0);
        assert_eq!(reused, semaphore);
        assert_eq!(
            uacpi_kernel_wait_for_semaphore(reused, 0),
            UACPI_STATUS_TIMEOUT
        );
        uacpi_kernel_free_semaphore(reused);
    }

    #[test]
    fn allocation_failure_points_fail_closed() {
        let _serial_guard = SERIAL.lock().unwrap_or_else(|error| error.into_inner());
        reset();
        // usize::MAX layouts cannot be constructed; both alloc callbacks report failure.
        assert!(uacpi_kernel_alloc(usize::MAX).is_null());
        assert!(uacpi_kernel_alloc_zeroed(usize::MAX).is_null());
        assert_eq!(
            uacpi_kernel_wait_for_semaphore(core::ptr::null_mut(), 0),
            UACPI_STATUS_DENIED
        );
        // Fixed registries report exhaustion instead of reusing a live slot.
        let mut semaphores = [core::ptr::null_mut(); SYNC_SLOT_COUNT];
        for handle in &mut semaphores {
            *handle = uacpi_kernel_create_semaphore(1);
            assert!(!handle.is_null());
        }
        assert!(uacpi_kernel_create_semaphore(1).is_null());
        let mut spinlocks = [core::ptr::null_mut(); SYNC_SLOT_COUNT];
        for handle in &mut spinlocks {
            *handle = uacpi_kernel_create_spinlock();
            assert!(!handle.is_null());
        }
        assert!(uacpi_kernel_create_spinlock().is_null());
        for handle in spinlocks {
            uacpi_kernel_free_spinlock(handle);
        }
        for handle in semaphores {
            uacpi_kernel_free_semaphore(handle);
        }
    }

    #[test]
    fn monotonicity_and_overflow_boundaries() {
        let _serial_guard = SERIAL.lock().unwrap_or_else(|error| error.into_inner());
        reset();
        assert_eq!(uacpi_kernel_get_nanoseconds_since_boot(), 0);
        FALLBACK_TICKS.store(2, Ordering::Release);
        assert_eq!(uacpi_kernel_get_nanoseconds_since_boot(), 20_000_000);
        // Tick-to-nanosecond conversion saturates instead of wrapping.
        FALLBACK_TICKS.store(u64::MAX, Ordering::Release);
        assert_eq!(uacpi_kernel_get_nanoseconds_since_boot(), u64::MAX);
        // Deadline arithmetic saturates at u64::MAX.
        FALLBACK_TICKS.store(u64::MAX - 1, Ordering::Release);
        assert_eq!(finite_deadline(100), Some(u64::MAX));
        reset();
        assert_eq!(uacpi_kernel_get_nanoseconds_since_boot(), 0);
    }

    #[test]
    fn stable_thread_id_and_dispatch_nesting() {
        let _serial_guard = SERIAL.lock().unwrap_or_else(|error| error.into_inner());
        reset();
        let first = uacpi_kernel_get_thread_id();
        assert!(!first.is_null());
        assert_eq!(first as usize, uacpi_kernel_get_thread_id() as usize);
        let base = uacpi_kernel_disable_interrupts();
        let nested = uacpi_kernel_disable_interrupts();
        assert_eq!(nested, base + 1);
        assert!(dispatch_suppressed());
        uacpi_kernel_restore_interrupts(nested);
        assert!(dispatch_suppressed());
        uacpi_kernel_restore_interrupts(base);
        assert!(!dispatch_suppressed());
    }

    // The suite intentionally does not exercise a host-allocator OOM: the host
    // global allocator cannot be forced to fail deterministically. Every
    // uACPI-visible allocation *point* instead fails through the two
    // deterministic paths above (layout construction and registry exhaustion).
    // Callbacks never block while holding the allocator-internal lock (they
    // call the process heap directly) and hold only the process-local spin
    // slot mutexes, which are leaf locks; no IRQ-delivery path runs in this
    // crate, so no IRQ lock can be held across any callback.
}
