//! `GlobalAlloc` adapter binding real C++ LLVM Scudo Standalone to the ring-3 heap.
//!
//! - In `local-heap` mode (static services and `libcanvas.so`), `build.rs`
//!   compiles upstream LLVM Scudo Standalone (`third_party/scudo/`) together
//!   with `c/huesos_scudo_platform.cpp`. This module exports the minimal OS
//!   callbacks (`VmarHeapExtend`, futex wait/wake, kernel entropy, monotonic
//!   clock, debug log, abort) and wraps the allocator behind [`ScudoHeap`].
//! - In `dyn-client` mode, [`ScudoHeap`] is a thin zero-sized proxy
//!   forwarding allocations to `libcanvas.so` (`canvas_alloc` / `canvas_free`),
//!   where `libcanvas.so`'s `.init_array` constructor initialises the single
//!   process-wide Scudo instance once before `_start`.

use core::alloc::{GlobalAlloc, Layout};

#[cfg(feature = "local-heap")]
use core::sync::atomic::{AtomicU32, Ordering};

/// Allocator runtime counters mirroring `CanvasHeapStats`.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct ScudoStats {
    /// Successful allocations served since init.
    pub allocations: u64,
    /// Allocations released since init.
    pub deallocations: u64,
    /// Allocation requests that returned null due to OOM.
    pub oom_failures: u64,
    /// Detected metadata/header corruptions.
    pub corruption_failures: u64,
    /// Currently live usable bytes.
    pub live_bytes: usize,
}

#[cfg(feature = "local-heap")]
#[repr(C)]
#[derive(Clone, Copy, Default)]
struct RawScudoStats {
    allocations: u64,
    deallocations: u64,
    oom_failures: u64,
    corruption_failures: u64,
    live_bytes: u64,
}

#[cfg(feature = "local-heap")]
unsafe extern "C" {
    fn hues_scudo_init(base: u64, size: u64) -> i32;
    safe fn hues_scudo_is_initialized() -> u8;
    fn hues_scudo_alloc(size: usize, align: usize) -> *mut u8;
    fn hues_scudo_dealloc(ptr: *mut u8);
    fn hues_scudo_usable_size(ptr: *mut u8) -> usize;
    fn hues_scudo_stats(out: *mut RawScudoStats);
}

#[cfg(feature = "local-heap")]
#[unsafe(no_mangle)]
extern "C" fn __huesos_scudo_heap_extend(offset: u64, len: u64, op: u32) -> i32 {
    let off = offset as usize;
    let size = len as usize;
    let res = match op {
        huesos_abi::heap_op::COMMIT => crate::memory::heap_commit(off, size),
        huesos_abi::heap_op::DECOMMIT => crate::memory::heap_decommit(off, size),
        _ => return -1,
    };
    if res.is_ok() {
        0
    } else {
        -1
    }
}

#[cfg(feature = "local-heap")]
#[unsafe(no_mangle)]
extern "C" fn __huesos_scudo_futex_wait(word: *const u32, expected: u32) {
    if word.is_null() {
        return;
    }
    let _ = crate::raw::syscall3(
        huesos_abi::Syscall::FutexWait,
        word as u64,
        expected as u64,
        0,
    );
}

#[cfg(feature = "local-heap")]
#[unsafe(no_mangle)]
extern "C" fn __huesos_scudo_futex_wake(word: *const u32, max_wake: u32) {
    if word.is_null() {
        return;
    }
    let _ = crate::raw::syscall2(
        huesos_abi::Syscall::FutexWake,
        word as u64,
        max_wake as u64,
    );
}

#[cfg(feature = "local-heap")]
#[unsafe(no_mangle)]
extern "C" fn __huesos_scudo_random(buf: *mut u8, len: usize) -> i32 {
    if buf.is_null() || len == 0 {
        return -1;
    }
    let mut offset = 0usize;
    while offset < len {
        let chunk = (len - offset).min(huesos_abi::MAX_ENTROPY_BYTES);
        let res = crate::raw::decode(crate::raw::syscall2(
            huesos_abi::Syscall::SystemGetEntropy,
            buf.wrapping_add(offset) as u64,
            chunk as u64,
        ));
        match res {
            Ok(n) if n > 0 => offset += n as usize,
            _ => return -1,
        }
    }
    0
}

#[cfg(feature = "local-heap")]
#[unsafe(no_mangle)]
extern "C" fn __huesos_scudo_monotonic_ns() -> u64 {
    crate::system::monotonic_ns().unwrap_or(0)
}

#[cfg(feature = "local-heap")]
#[unsafe(no_mangle)]
extern "C" fn __huesos_scudo_log(msg: *const u8, len: usize) {
    if msg.is_null() || len == 0 {
        return;
    }
    let _ = crate::raw::syscall2(
        huesos_abi::Syscall::DebugWrite,
        msg as u64,
        len.min(4096) as u64,
    );
}

#[cfg(feature = "local-heap")]
#[unsafe(no_mangle)]
extern "C" fn __huesos_scudo_abort() -> ! {
    crate::debug::write_str("[scudo] fatal allocator abort\n");
    crate::process::exit(-1);
}

/// Process-wide handle to the C++ LLVM Scudo Standalone allocator.
///
/// The underlying allocator instance lives in static storage managed by
/// `c/huesos_scudo_platform.cpp` so zero-sized statics work cleanly in both
/// static services and `libcanvas.so`.
#[cfg(feature = "local-heap")]
pub struct ScudoHeap;

#[cfg(feature = "local-heap")]
impl ScudoHeap {
    /// Create a handle to the process-wide Scudo allocator.
    pub const fn new() -> Self {
        Self
    }

    fn init_once() -> bool {
        // 0 = uninitialised, 1 = initialising, 2 = ready, 3 = failed.
        static INIT_STATE: AtomicU32 = AtomicU32::new(0);
        loop {
            match INIT_STATE.load(Ordering::Acquire) {
                2 => return true,
                3 => return false,
                1 => {
                    let _ = crate::futex::wait(&INIT_STATE, 1, 0);
                }
                _ => {
                    if INIT_STATE
                        .compare_exchange(0, 1, Ordering::AcqRel, Ordering::Acquire)
                        .is_err()
                    {
                        continue;
                    }
                    // SAFETY: `INIT_STATE == 1` guarantees exclusive
                    // one-shot initialisation over `[HEAP_BASE, +HEAP_SIZE)`.
                    let ok = unsafe {
                        hues_scudo_init(
                            crate::memory::HEAP_BASE as u64,
                            crate::memory::HEAP_SIZE as u64,
                        )
                    } == 0;
                    INIT_STATE.store(if ok { 2 } else { 3 }, Ordering::Release);
                    let _ = crate::futex::wake_all(&INIT_STATE);
                    return ok;
                }
            }
        }
    }

    /// Initialise the process-wide LLVM Scudo Standalone allocator.
    /// Idempotent and safe to call multiple times.
    ///
    /// # Safety
    /// Retained for API compatibility with existing callers; internal
    /// synchronisation guarantees single-shot initialisation.
    pub unsafe fn init(&self) -> bool {
        Self::init_once()
    }

    /// Safely initialise the single process-wide [`ScudoHeap`] instance.
    pub fn init_process_heap(&'static self) -> bool {
        Self::init_once()
    }

    /// Whether [`Self::init`] has completed successfully.
    pub fn is_initialised(&self) -> bool {
        hues_scudo_is_initialized() != 0
    }

    /// Query usable bytes for a live allocation returned by this heap.
    ///
    /// # Safety
    /// `ptr` must be a live non-null pointer previously returned by this heap.
    #[cfg(feature = "c-abi")]
    pub(crate) unsafe fn usable_size(&self, ptr: *mut u8) -> Option<usize> {
        if !self.is_initialised() || ptr.is_null() {
            return None;
        }
        // SAFETY: caller upholds that `ptr` is a live allocation from Scudo.
        Some(unsafe { hues_scudo_usable_size(ptr) })
    }

    /// Runtime counters, or `None` before initialisation.
    pub fn stats(&self) -> Option<ScudoStats> {
        if !self.is_initialised() {
            return None;
        }
        let mut raw = RawScudoStats::default();
        // SAFETY: `raw` is valid writable storage for `RawScudoStats`.
        unsafe { hues_scudo_stats(&mut raw) };
        Some(ScudoStats {
            allocations: raw.allocations,
            deallocations: raw.deallocations,
            oom_failures: raw.oom_failures,
            corruption_failures: raw.corruption_failures,
            live_bytes: raw.live_bytes as usize,
        })
    }
}

#[cfg(feature = "local-heap")]
impl Default for ScudoHeap {
    fn default() -> Self {
        Self::new()
    }
}

// SAFETY: `hues_scudo_alloc` / `hues_scudo_dealloc` uphold the `GlobalAlloc`
// contract using upstream LLVM Scudo Standalone with futex locking.
#[cfg(feature = "local-heap")]
unsafe impl GlobalAlloc for ScudoHeap {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        if !self.is_initialised() {
            return core::ptr::null_mut();
        }
        // SAFETY: `layout` is valid and `hues_scudo_alloc` returns either null
        // or a pointer aligned to `layout.align()` spanning `layout.size()` bytes.
        unsafe { hues_scudo_alloc(layout.size(), layout.align()) }
    }

    unsafe fn dealloc(&self, ptr: *mut u8, _layout: Layout) {
        if ptr.is_null() {
            return;
        }
        // SAFETY: caller passes a live pointer previously returned by `alloc`.
        unsafe { hues_scudo_dealloc(ptr) };
    }
}

#[cfg(not(feature = "local-heap"))]
#[link(name = "canvas", kind = "dylib")]
unsafe extern "C" {
    safe fn canvas_heap_init() -> i64;
    safe fn canvas_heap_is_initialised() -> u8;
    fn canvas_alloc(size: usize, align: usize) -> *mut u8;
    fn canvas_free(ptr: *mut u8);
}

/// Thin proxy to `libcanvas.so`'s single process-wide Scudo heap.
#[cfg(not(feature = "local-heap"))]
pub struct ScudoHeap;

#[cfg(not(feature = "local-heap"))]
impl ScudoHeap {
    /// Return a handle to `libcanvas.so`'s process-wide allocator.
    pub const fn new() -> Self {
        Self
    }

    /// Ensure `libcanvas.so`'s allocator is initialised.
    ///
    /// # Safety
    /// Retained for API compatibility with static builds; `libcanvas.so`
    /// already initialises the heap via `.init_array` before `_start`.
    pub unsafe fn init(&self) -> bool {
        canvas_heap_init() >= 0
    }

    /// Safely ensure `libcanvas.so`'s allocator is initialised.
    pub fn init_process_heap(&'static self) -> bool {
        canvas_heap_init() >= 0
    }

    /// Whether `libcanvas.so`'s heap is ready.
    pub fn is_initialised(&self) -> bool {
        canvas_heap_is_initialised() != 0
    }
}

#[cfg(not(feature = "local-heap"))]
impl Default for ScudoHeap {
    fn default() -> Self {
        Self::new()
    }
}

// SAFETY: `canvas_alloc`/`canvas_free` delegate directly to `libcanvas.so`'s
// `ScudoHeap` `GlobalAlloc`.
#[cfg(not(feature = "local-heap"))]
unsafe impl GlobalAlloc for ScudoHeap {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        // SAFETY: forwards validated `Layout` to `libcanvas.so`.
        unsafe { canvas_alloc(layout.size(), layout.align()) }
    }

    unsafe fn dealloc(&self, ptr: *mut u8, _layout: Layout) {
        // SAFETY: forwards pointer ownership release to `libcanvas.so`.
        unsafe { canvas_free(ptr) };
    }
}
