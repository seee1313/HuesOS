//! Safe, `#![no_std]`, `#![forbid(unsafe_code)]` implementation of Windows
//! `RTL_SRWLOCK` wait/wake state transitions shared by `ntdll.dll` and host
//! concurrency stress tests.
//!
//! State word encoding:
//! - `0`: unlocked
//! - `1..=SRW_MAX_READERS`: number of active shared readers
//! - `SRW_EXCLUSIVE_LOCKED` (`u32::MAX`): held exclusively by one writer
//!
//! **Deadlock-freedom invariant:** `wait(word, expected)` is only ever called
//! when `expected` genuinely represents contention held by another thread
//! (`expected != 0` for exclusive acquisition, `expected >= SRW_MAX_READERS`
//! for shared acquisition). A failed `compare_exchange` always retries
//! immediately instead of falling through to `futex_wait` with a stale `0`
//! or reader count, which previously caused lost-wakeup hangs in
//! `win-threads.exe` on `smp=2` TCG runners.

use core::sync::atomic::{AtomicU32, Ordering};

/// Sentinel value stored in the SRWLOCK state word while held exclusively.
pub const SRW_EXCLUSIVE_LOCKED: u32 = u32::MAX;

/// Maximum concurrent shared reader count (`SRW_EXCLUSIVE_LOCKED - 1`).
pub const SRW_MAX_READERS: u32 = SRW_EXCLUSIVE_LOCKED - 1;

/// Non-blocking exclusive acquire. Returns `true` if the lock was acquired.
#[inline]
pub fn try_acquire_exclusive(word: &AtomicU32) -> bool {
    word.compare_exchange(
        0,
        SRW_EXCLUSIVE_LOCKED,
        Ordering::Acquire,
        Ordering::Relaxed,
    )
    .is_ok()
}

/// Blocking exclusive acquire using caller-supplied `wait(word, expected)`.
///
/// `wait` must behave like a futex wait: return promptly if `word != expected`,
/// otherwise park until woken by a matching release.
#[inline]
pub fn acquire_exclusive(word: &AtomicU32, mut wait: impl FnMut(&AtomicU32, u32)) {
    loop {
        let cur = word.load(Ordering::Relaxed);
        if cur == 0 {
            if word
                .compare_exchange(
                    0,
                    SRW_EXCLUSIVE_LOCKED,
                    Ordering::Acquire,
                    Ordering::Relaxed,
                )
                .is_ok()
            {
                return;
            }
            // Retry immediately: sleeping on `cur == 0` after a lost CAS or
            // release+wake would park forever with nobody left to wake us.
            continue;
        }
        wait(word, cur);
    }
}

/// Release an exclusively held lock and wake all waiters.
#[inline]
pub fn release_exclusive(word: &AtomicU32, wake_all: impl FnOnce(&AtomicU32)) {
    word.store(0, Ordering::Release);
    wake_all(word);
}

/// Non-blocking shared acquire. Returns `true` if the lock was acquired.
#[inline]
pub fn try_acquire_shared(word: &AtomicU32) -> bool {
    let mut cur = word.load(Ordering::Relaxed);
    while cur < SRW_MAX_READERS {
        match word.compare_exchange_weak(cur, cur + 1, Ordering::Acquire, Ordering::Relaxed) {
            Ok(_) => return true,
            Err(actual) => cur = actual,
        }
    }
    false
}

/// Blocking shared acquire using caller-supplied `wait(word, expected)`.
#[inline]
pub fn acquire_shared(word: &AtomicU32, mut wait: impl FnMut(&AtomicU32, u32)) {
    loop {
        let cur = word.load(Ordering::Relaxed);
        if cur < SRW_MAX_READERS {
            if word
                .compare_exchange(cur, cur + 1, Ordering::Acquire, Ordering::Relaxed)
                .is_ok()
            {
                return;
            }
            // Retry immediately instead of sleeping on a stale reader count or 0.
            continue;
        }
        wait(word, cur);
    }
}

/// Release a shared hold, waking waiters when the last reader exits.
#[inline]
pub fn release_shared(word: &AtomicU32, wake_all: impl FnOnce(&AtomicU32)) {
    if word.fetch_sub(1, Ordering::Release) == 1 {
        wake_all(word);
    }
}

#[cfg(test)]
mod tests {
    extern crate std;

    use super::*;
    use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize};
    use std::sync::{Arc, Condvar, Mutex};
    use std::thread;
    use std::vec::Vec;

    /// Minimal std-based futex stand-in for portable CI stress tests
    /// (works identically on Linux/macOS/Windows without `unsafe`).
    struct StdFutex {
        word: AtomicU32,
        mu: Mutex<()>,
        cv: Condvar,
    }

    impl StdFutex {
        fn new() -> Self {
            Self {
                word: AtomicU32::new(0),
                mu: Mutex::new(()),
                cv: Condvar::new(),
            }
        }

        fn wait(&self, w: &AtomicU32, expected: u32) {
            let guard = match self.mu.lock() {
                Ok(g) => g,
                Err(p) => p.into_inner(),
            };
            if w.load(Ordering::Acquire) == expected {
                drop(self.cv.wait(guard));
            }
        }

        fn wake_all(&self) {
            let _guard = match self.mu.lock() {
                Ok(g) => g,
                Err(p) => p.into_inner(),
            };
            self.cv.notify_all();
        }
    }

    #[test]
    fn acquire_exclusive_never_waits_on_zero() {
        let word = AtomicU32::new(0);
        let waits = AtomicUsize::new(0);
        acquire_exclusive(&word, |_w, expected| {
            assert_ne!(expected, 0, "must never futex_wait on unlocked word (0)");
            waits.fetch_add(1, Ordering::SeqCst);
        });
        assert_eq!(waits.load(Ordering::SeqCst), 0);
        assert_eq!(word.load(Ordering::Acquire), SRW_EXCLUSIVE_LOCKED);
        let woken = AtomicBool::new(false);
        release_exclusive(&word, |_w| woken.store(true, Ordering::SeqCst));
        assert!(woken.load(Ordering::SeqCst));
        assert_eq!(word.load(Ordering::Acquire), 0);
    }

    #[test]
    fn acquire_shared_never_waits_below_max_readers() {
        let word = AtomicU32::new(1);
        acquire_shared(&word, |_w, expected| {
            assert!(
                expected >= SRW_MAX_READERS,
                "must never futex_wait on reader count {expected}"
            );
        });
        assert_eq!(word.load(Ordering::Acquire), 2);
        let woken = AtomicUsize::new(0);
        release_shared(&word, |_w| {
            woken.fetch_add(1, Ordering::SeqCst);
        });
        assert_eq!(woken.load(Ordering::SeqCst), 0);
        release_shared(&word, |_w| {
            woken.fetch_add(1, Ordering::SeqCst);
        });
        assert_eq!(woken.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn try_acquire_exclusive_and_shared_contract() {
        let word = AtomicU32::new(0);
        assert!(try_acquire_shared(&word));
        assert!(try_acquire_shared(&word));
        assert!(!try_acquire_exclusive(&word));
        release_shared(&word, |_| {});
        assert!(!try_acquire_exclusive(&word));
        release_shared(&word, |_| {});
        assert!(try_acquire_exclusive(&word));
        assert!(!try_acquire_shared(&word));
        assert!(!try_acquire_exclusive(&word));
        release_exclusive(&word, |_| {});
        assert_eq!(word.load(Ordering::Acquire), 0);
    }

    #[test]
    fn stress_exclusive_contended_no_deadlock_no_lost_updates() {
        const THREADS: usize = 8;
        const ITERS: u64 = 10_000;
        let fut = Arc::new(StdFutex::new());
        let counter = Arc::new(AtomicU64::new(0));
        let waiters = Arc::new(AtomicUsize::new(0));
        let bad_waits = Arc::new(AtomicUsize::new(0));
        let mut handles = Vec::new();
        for _ in 0..THREADS {
            let fut = Arc::clone(&fut);
            let counter = Arc::clone(&counter);
            let waiters = Arc::clone(&waiters);
            let bad_waits = Arc::clone(&bad_waits);
            handles.push(thread::spawn(move || {
                for _ in 0..ITERS {
                    acquire_exclusive(&fut.word, |w, exp| {
                        if exp == 0 {
                            bad_waits.fetch_add(1, Ordering::Relaxed);
                        }
                        waiters.fetch_add(1, Ordering::Relaxed);
                        fut.wait(w, exp);
                    });
                    // Non-atomic read-modify-write via load+store verifies mutual exclusion.
                    let v = counter.load(Ordering::Relaxed);
                    counter.store(v + 1, Ordering::Relaxed);
                    release_exclusive(&fut.word, |_w| fut.wake_all());
                }
            }));
        }
        for h in handles {
            assert!(h.join().is_ok());
        }
        assert_eq!(bad_waits.load(Ordering::SeqCst), 0);
        assert_eq!(counter.load(Ordering::SeqCst), (THREADS as u64) * ITERS);
    }

    #[test]
    fn stress_mixed_shared_and_exclusive_no_deadlock() {
        const THREADS: usize = 8;
        const ITERS: u64 = 10_000;
        let fut = Arc::new(StdFutex::new());
        let writers = Arc::new(AtomicUsize::new(0));
        let readers = Arc::new(AtomicUsize::new(0));
        let counter = Arc::new(AtomicU64::new(0));
        let mut handles = Vec::new();
        for tid in 0..THREADS {
            let fut = Arc::clone(&fut);
            let writers = Arc::clone(&writers);
            let readers = Arc::clone(&readers);
            let counter = Arc::clone(&counter);
            handles.push(thread::spawn(move || {
                for i in 0..ITERS {
                    if ((i as usize) + tid) % 4 == 0 {
                        acquire_exclusive(&fut.word, |w, exp| {
                            assert_ne!(exp, 0);
                            fut.wait(w, exp);
                        });
                        let prev_w = writers.fetch_add(1, Ordering::SeqCst);
                        assert_eq!(prev_w, 0, "two concurrent writers");
                        assert_eq!(
                            readers.load(Ordering::SeqCst),
                            0,
                            "writer entered with active reader"
                        );
                        let v = counter.load(Ordering::Relaxed);
                        counter.store(v + 1, Ordering::Relaxed);
                        writers.fetch_sub(1, Ordering::SeqCst);
                        release_exclusive(&fut.word, |_w| fut.wake_all());
                    } else {
                        acquire_shared(&fut.word, |w, exp| {
                            assert!(exp >= SRW_MAX_READERS);
                            fut.wait(w, exp);
                        });
                        readers.fetch_add(1, Ordering::SeqCst);
                        assert_eq!(
                            writers.load(Ordering::SeqCst),
                            0,
                            "reader entered with active writer"
                        );
                        let _ = counter.load(Ordering::Relaxed);
                        readers.fetch_sub(1, Ordering::SeqCst);
                        release_shared(&fut.word, |_w| fut.wake_all());
                    }
                }
            }));
        }
        for h in handles {
            assert!(h.join().is_ok());
        }
        let mut expected = 0u64;
        for tid in 0..THREADS {
            for i in 0..ITERS {
                if ((i as usize) + tid) % 4 == 0 {
                    expected += 1;
                }
            }
        }
        assert_eq!(counter.load(Ordering::SeqCst), expected);
    }
}
