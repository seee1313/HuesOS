//! Zero-heap, `#![no_std]`, `#![forbid(unsafe_code)]` runtime SDK for
//! **Backend 2** native HuesOS PE32+ executables (`IMAGE_SUBSYSTEM_HUESOS = 17`).
//!
//! Invokes HuesOS kernel syscalls directly through the audited
//! [`HuesosPeBootInfo::syscall_fn`] trampoline supplied by `/lib/ld-pe.so`
//! without linking `ntdll.dll`, `kernel32.dll`, or Win64 `PEB`/`TEB`.

#![no_std]
#![forbid(unsafe_code)]

pub use huesos_abi::Syscall;
pub use huesos_pe::{
    HuesosNativePeEntryFn, HuesosPeArgSlice, HuesosPeBootInfo, HuesosPeSyscallFn, PeError,
    HUESOS_PE_ABI_MAGIC, HUESOS_PE_ABI_VERSION, IMAGE_SUBSYSTEM_HUESOS,
};

/// Safe, zero-heap syscall facade over a validated [`HuesosPeBootInfo`].
#[derive(Clone, Copy)]
pub struct HuesosPeContext<'a> {
    info: &'a HuesosPeBootInfo,
    syscall_fn: HuesosPeSyscallFn,
}

impl<'a> HuesosPeContext<'a> {
    /// Validate `info` and bind its audited HuesOS syscall dispatcher.
    pub fn from_boot_info(info: &'a HuesosPeBootInfo) -> Result<Self, PeError> {
        info.validate()?;
        let syscall_fn = info.syscall_fn.ok_or(PeError::InvalidNativeBootInfo)?;
        Ok(Self { info, syscall_fn })
    }

    /// Underlying validated boot descriptor.
    pub const fn boot_info(&self) -> &'a HuesosPeBootInfo {
        self.info
    }

    /// Relocated image base virtual address.
    pub const fn image_base(&self) -> u64 {
        self.info.image_base
    }

    /// Mapped image virtual span (`SizeOfImage`).
    pub const fn image_size(&self) -> u64 {
        self.info.image_size
    }

    /// Number of command-line argument slices passed by `/lib/ld-pe.so`.
    pub const fn argc(&self) -> usize {
        self.info.argc
    }

    /// Invoke any HuesOS syscall using the canonical 5-argument register order.
    #[inline]
    pub fn syscall5(&self, syscall: Syscall, a1: u64, a2: u64, a3: u64, a4: u64, a5: u64) -> i64 {
        (self.syscall_fn)(syscall as u64, a1, a2, a3, a4, a5)
    }

    /// `Syscall::Nop` — liveness/latency check.
    #[inline]
    pub fn nop(&self) -> i64 {
        self.syscall5(Syscall::Nop, 0, 0, 0, 0, 0)
    }

    /// `Syscall::Yield` — cooperatively yield the current time slice.
    #[inline]
    pub fn yield_now(&self) -> i64 {
        self.syscall5(Syscall::Yield, 0, 0, 0, 0, 0)
    }

    /// `Syscall::DebugWrite` — write raw UTF-8 bytes to the kernel serial log.
    #[inline]
    pub fn debug_write(&self, bytes: &[u8]) -> i64 {
        if bytes.is_empty() {
            return 0;
        }
        self.syscall5(
            Syscall::DebugWrite,
            bytes.as_ptr() as u64,
            bytes.len() as u64,
            0,
            0,
            0,
        )
    }

    /// Write a UTF-8 line followed by `'\n'` to the kernel serial log.
    #[inline]
    pub fn debug_writeln(&self, text: &str) -> i64 {
        let rc = self.debug_write(text.as_bytes());
        if rc < 0 {
            return rc;
        }
        self.debug_write(b"\n")
    }

    /// `Syscall::ProcessExit` — terminate the process immediately.
    pub fn exit(&self, status: i32) -> ! {
        let _ = self.syscall5(Syscall::ProcessExit, status as i64 as u64, 0, 0, 0, 0);
        loop {
            let _ = self.yield_now();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use core::sync::atomic::{AtomicU64, Ordering};

    static LAST_CALL: AtomicU64 = AtomicU64::new(u64::MAX);
    static LAST_LEN: AtomicU64 = AtomicU64::new(0);

    extern "sysv64" fn mock_syscall(
        num: u64,
        _a1: u64,
        a2: u64,
        _a3: u64,
        _a4: u64,
        _a5: u64,
    ) -> i64 {
        LAST_CALL.store(num, Ordering::SeqCst);
        LAST_LEN.store(a2, Ordering::SeqCst);
        a2 as i64
    }

    #[test]
    fn context_dispatches_huesos_syscalls_without_win64_env() {
        let info = HuesosPeBootInfo::new(
            0x0040_0000,
            0x4000,
            0,
            core::ptr::null(),
            0,
            Some(mock_syscall),
        );
        let ctx = HuesosPeContext::from_boot_info(&info);
        assert!(ctx.is_ok());
        if let Ok(c) = ctx {
            assert_eq!(c.image_base(), 0x0040_0000);
            assert_eq!(c.nop(), 0);
            assert_eq!(LAST_CALL.load(Ordering::SeqCst), Syscall::Nop as u64);

            assert_eq!(c.yield_now(), 0);
            assert_eq!(LAST_CALL.load(Ordering::SeqCst), Syscall::Yield as u64);

            let msg = "hello native pe";
            assert_eq!(c.debug_write(msg.as_bytes()), msg.len() as i64);
            assert_eq!(LAST_CALL.load(Ordering::SeqCst), Syscall::DebugWrite as u64);
            assert_eq!(LAST_LEN.load(Ordering::SeqCst), msg.len() as u64);
        }

        let missing_fn = HuesosPeBootInfo::new(0x0040_0000, 0x4000, 0, core::ptr::null(), 0, None);
        assert_eq!(
            HuesosPeContext::from_boot_info(&missing_fn).err(),
            Some(PeError::InvalidNativeBootInfo)
        );
    }
}
