//! Native HuesOS PE32+ backend ABI contract (`IMAGE_SUBSYSTEM_HUESOS = 17`).
//!
//! Defines the **Backend 2** executable contract shared between `/lib/ld-pe.so`
//! and native HuesOS PE32+ `.exe` binaries that speak **HuesOS syscalls**
//! directly rather than emulating Win32/NT (`ntdll.dll`/`kernel32.dll`/`PEB`/`TEB`).
//!
//! This module is strictly `#![no_std]`, zero-heap, and `#![forbid(unsafe_code)]`.

use crate::{eq_dll_name_ignore_ascii_case, PeError};

/// Little-endian magic stored in [`HuesosPeBootInfo::magic`] (`"HUESOSPE"`).
pub const HUESOS_PE_ABI_MAGIC: u64 = 0x4550_534F_5345_5548;
/// Current stable ABI version of [`HuesosPeBootInfo`].
pub const HUESOS_PE_ABI_VERSION: u32 = 1;

/// Boot-info flag: `syscall_fn` is populated and backed by the loader's
/// audited HuesOS syscall trampoline (`libcanvas`).
pub const HUESOS_PE_FLAG_SYSCALL_FN: u32 = 1 << 0;
/// Boot-info flag: Win64 `PEB`/`TEB`/`GS_BASE` are intentionally absent.
pub const HUESOS_PE_FLAG_NO_WIN64_ENV: u32 = 1 << 1;

/// Maximum `argv` entries passed in the loader's fixed stack-allocated array.
pub const HUESOS_PE_MAX_ARGV: usize = 64;

/// SysV AMD64 syscall trampoline handed to Backend 2 native PE32+ binaries.
///
/// Mirrors the HuesOS kernel register order: `(num, a1, a2, a3, a4, a5) -> i64`.
/// Passing this pointer lets native PE32+ binaries stay free of inline
/// `syscall` instructions while still invoking HuesOS syscalls directly with
/// zero Win32 DLL overhead.
pub type HuesosPeSyscallFn = extern "sysv64" fn(u64, u64, u64, u64, u64, u64) -> i64;

/// Entry-point signature for `IMAGE_SUBSYSTEM_HUESOS` PE32+ executables.
///
/// Receives a stack-allocated, loader-validated [`HuesosPeBootInfo`] in `rdi`
/// (`extern "sysv64"`) and returns the process exit status.
pub type HuesosNativePeEntryFn = extern "sysv64" fn(boot_info: *const HuesosPeBootInfo) -> i32;

/// Zero-heap argument slice descriptor (`#[repr(C)]`, UTF-8 bytes, no NUL required).
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct HuesosPeArgSlice {
    /// Pointer to UTF-8 argument bytes (may be null only when `len == 0`).
    pub ptr: *const u8,
    /// Length of the argument in bytes.
    pub len: usize,
}

impl HuesosPeArgSlice {
    /// Empty argument slice sentinel.
    pub const EMPTY: Self = Self {
        ptr: core::ptr::null(),
        len: 0,
    };
}

/// Boot metadata handed to a native HuesOS PE32+ executable (`Backend 2`).
///
/// All pointers borrow loader-owned stack or static storage that remains valid
/// for the lifetime of the entry-point call. No heap allocations are required
/// to construct or read this structure.
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct HuesosPeBootInfo {
    /// Must equal [`HUESOS_PE_ABI_MAGIC`].
    pub magic: u64,
    /// Must equal [`HUESOS_PE_ABI_VERSION`].
    pub version: u32,
    /// Exact byte size of this structure (`core::mem::size_of::<HuesosPeBootInfo>()`).
    pub struct_bytes: u32,
    /// Capability and environment flags (`HUESOS_PE_FLAG_*`).
    pub flags: u32,
    /// Reserved (must be `0`).
    pub reserved0: u32,
    /// Relocated virtual base address of the loaded `.exe`.
    pub image_base: u64,
    /// Mapped virtual span of the loaded `.exe` (`SizeOfImage`).
    pub image_size: u64,
    /// Number of entries referenced by `argv_ptr`.
    pub argc: usize,
    /// Pointer to `argc` [`HuesosPeArgSlice`] entries.
    pub argv_ptr: *const HuesosPeArgSlice,
    /// Optional raw bootstrap channel handle (`0` when absent).
    pub bootstrap_handle: u64,
    /// Audited HuesOS syscall dispatcher (`(num, a1..a5) -> i64`).
    pub syscall_fn: Option<HuesosPeSyscallFn>,
    /// Reserved for future ABI extensions (must be `0`).
    pub reserved1: u64,
}

impl HuesosPeBootInfo {
    /// Construct a fresh, validated Backend 2 boot descriptor.
    #[allow(clippy::too_many_arguments)]
    pub const fn new(
        image_base: u64,
        image_size: u64,
        argc: usize,
        argv_ptr: *const HuesosPeArgSlice,
        bootstrap_handle: u64,
        syscall_fn: Option<HuesosPeSyscallFn>,
    ) -> Self {
        let mut flags = HUESOS_PE_FLAG_NO_WIN64_ENV;
        if syscall_fn.is_some() {
            flags |= HUESOS_PE_FLAG_SYSCALL_FN;
        }
        Self {
            magic: HUESOS_PE_ABI_MAGIC,
            version: HUESOS_PE_ABI_VERSION,
            struct_bytes: core::mem::size_of::<Self>() as u32,
            flags,
            reserved0: 0,
            image_base,
            image_size,
            argc,
            argv_ptr,
            bootstrap_handle,
            syscall_fn,
            reserved1: 0,
        }
    }

    /// Validate structural invariants of this boot descriptor (fail-closed).
    pub fn validate(&self) -> Result<(), PeError> {
        if self.magic != HUESOS_PE_ABI_MAGIC
            || self.version != HUESOS_PE_ABI_VERSION
            || (self.struct_bytes as usize) < core::mem::size_of::<Self>()
            || self.reserved0 != 0
            || self.reserved1 != 0
        {
            return Err(PeError::InvalidNativeBootInfo);
        }
        if self.image_base == 0 || self.image_size == 0 {
            return Err(PeError::InvalidNativeBootInfo);
        }
        if self.argc > HUESOS_PE_MAX_ARGV || (self.argc > 0 && self.argv_ptr.is_null()) {
            return Err(PeError::InvalidNativeBootInfo);
        }
        if (self.flags & HUESOS_PE_FLAG_NO_WIN64_ENV) == 0 {
            return Err(PeError::InvalidNativeBootInfo);
        }
        if (self.flags & HUESOS_PE_FLAG_SYSCALL_FN) != 0 && self.syscall_fn.is_none() {
            return Err(PeError::InvalidNativeBootInfo);
        }
        Ok(())
    }
}

/// Names of Win32/NT system DLLs that are strictly forbidden as imports of a
/// Backend 2 (`IMAGE_SUBSYSTEM_HUESOS`) executable.
const FORBIDDEN_WIN64_DLLS: &[&str] = &[
    "ntdll.dll",
    "kernel32.dll",
    "kernelbase.dll",
    "ucrtbase.dll",
    "msvcrt.dll",
    "ws2_32.dll",
    "bcrypt.dll",
    "bcryptprimitives.dll",
    "advapi32.dll",
    "user32.dll",
    "gdi32.dll",
    "shell32.dll",
    "ole32.dll",
    "combase.dll",
    "sechost.dll",
];

/// Return `true` when `dll_name` refers to a Windows/NT compatibility DLL or
/// ApiSet contract that must never be mixed into a native HuesOS PE binary.
pub fn is_forbidden_win64_dll_in_native(dll_name: &str) -> bool {
    let lower_prefix_matches = |prefix: &str| {
        dll_name.len() >= prefix.len()
            && dll_name.as_bytes()[..prefix.len()]
                .iter()
                .zip(prefix.as_bytes())
                .all(|(a, b)| a.to_ascii_lowercase() == *b)
    };
    if lower_prefix_matches("api-ms-win-") || lower_prefix_matches("ext-ms-win-") {
        return true;
    }
    FORBIDDEN_WIN64_DLLS
        .iter()
        .any(|forbidden| eq_dll_name_ignore_ascii_case(dll_name, forbidden))
}

#[cfg(test)]
mod tests {
    use super::*;

    extern "sysv64" fn dummy_syscall(
        num: u64,
        a1: u64,
        _a2: u64,
        _a3: u64,
        _a4: u64,
        _a5: u64,
    ) -> i64 {
        if num == 0 {
            0
        } else {
            a1 as i64
        }
    }

    #[test]
    fn boot_info_validates_invariants_and_rejects_corruption() {
        let argv = [HuesosPeArgSlice::EMPTY; 1];
        let info = HuesosPeBootInfo::new(
            0x0040_0000,
            0x4000,
            1,
            argv.as_ptr(),
            7,
            Some(dummy_syscall),
        );
        assert_eq!(info.validate(), Ok(()));
        assert_eq!(info.syscall_fn.map(|f| f(0, 0, 0, 0, 0, 0)), Some(0));

        let mut bad = info;
        bad.magic ^= 1;
        assert_eq!(bad.validate(), Err(PeError::InvalidNativeBootInfo));

        let mut bad = info;
        bad.version = 99;
        assert_eq!(bad.validate(), Err(PeError::InvalidNativeBootInfo));

        let mut bad = info;
        bad.flags &= !HUESOS_PE_FLAG_NO_WIN64_ENV;
        assert_eq!(bad.validate(), Err(PeError::InvalidNativeBootInfo));

        let mut bad = info;
        bad.syscall_fn = None;
        assert_eq!(bad.validate(), Err(PeError::InvalidNativeBootInfo));

        let mut bad = info;
        bad.argv_ptr = core::ptr::null();
        assert_eq!(bad.validate(), Err(PeError::InvalidNativeBootInfo));

        let mut bad = info;
        bad.argc = HUESOS_PE_MAX_ARGV + 1;
        assert_eq!(bad.validate(), Err(PeError::InvalidNativeBootInfo));
    }

    #[test]
    fn native_mode_rejects_windows_system_dlls_and_apisets() {
        for name in [
            "ntdll.dll",
            "KERNEL32.DLL",
            "UcrtBase.dll",
            "ws2_32.dll",
            "API-MS-WIN-CRT-HEAP-L1-1-0.DLL",
            "ext-ms-win-core-fibers-l1-1-0.dll",
        ] {
            assert!(
                is_forbidden_win64_dll_in_native(name),
                "expected reject: {name}"
            );
        }
        assert!(!is_forbidden_win64_dll_in_native("my-huesos-plugin.dll"));
        assert!(!is_forbidden_win64_dll_in_native("huesos-codec.dll"));
    }
}
