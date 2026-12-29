//! Windows x64 kernel driver (`.sys`, `IMAGE_SUBSYSTEM_NATIVE = 1`) ABI
//! contracts for the HuesOS Genode-style Ring-3 `driver-host-win64` sandbox.
//!
//! Written clean-room from official Microsoft Learn WDK/DDI documentation:
//! - Synthetic `KPCR64` / `KPRCB64` / `KTHREAD64` descriptors (`GS_BASE` target).
//! - Day-1 Intel MPK / `PKRU` page-aligned protection-key domain layout
//!   separating shim tables (`PKRU_KEY_SHIM = 1`) from untrusted `.sys` code
//!   and pool memory (`PKRU_KEY_DRIVER = 0`).
//! - Strictly `HAL-only` I/O port policy (`in`/`out` faults kill only the
//!   offending sandbox; hardware I/O happens exclusively through `hal.sys` ->
//!   `DeviceLease` RPC).
//! - Core WDM `NTSTATUS`, `IRQL`, `UNICODE_STRING`, `ANSI_STRING`, pool flags,
//!   and minimal `wdfldr.sys` (KMDF) version-bind stub layout.

use crate::PeError;

/// Standard 4 KiB page size used to align `PKRU` protection domains.
pub const SYS_PAGE_SIZE: u64 = 4096;

/// Little-endian magic identifying a sandbox descriptor (`"HUESWDRV"`).
pub const HUESOS_SYS_MAGIC: u64 = 0x5652_4457_5345_5548;

/// ABI version of the `driver-host-win64` sandbox contract.
pub const HUESOS_SYS_ABI_VERSION: u32 = 1;

/// Protection key for untrusted `.sys` code, data, stack, and pool allocations.
pub const PKRU_KEY_DRIVER: u8 = 0;
/// Protection key for trusted `ntoskrnl.sys` / `hal.sys` / `wdfldr.sys` shim state.
pub const PKRU_KEY_SHIM: u8 = 1;
/// Protection key for the synthetic `KPCR64` / `KPRCB64` / `KTHREAD64` block.
pub const PKRU_KEY_KPCR: u8 = 2;
/// Protection key for the read-only private per-driver HIVE image mapping.
pub const PKRU_KEY_PRIVATE_HIVE: u8 = 3;

/// Maximum valid x86_64 Intel MPK/PKU protection key index (`0..=15`).
pub const PKRU_MAX_KEY: u8 = 15;

/// `NTSTATUS` success and common WDM failure codes (Microsoft `ntstatus.h`).
pub const STATUS_SUCCESS: i32 = 0x0000_0000;
pub const STATUS_PENDING: i32 = 0x0000_0103;
pub const STATUS_BUFFER_OVERFLOW: i32 = 0x8000_0005u32 as i32;
pub const STATUS_NO_MORE_ENTRIES: i32 = 0x8000_001Au32 as i32;
pub const STATUS_UNSUCCESSFUL: i32 = 0xC000_0001u32 as i32;
pub const STATUS_NOT_IMPLEMENTED: i32 = 0xC000_0002u32 as i32;
pub const STATUS_INVALID_PARAMETER: i32 = 0xC000_000Du32 as i32;
pub const STATUS_NO_MEMORY: i32 = 0xC000_0017u32 as i32;
pub const STATUS_ACCESS_DENIED: i32 = 0xC000_0022u32 as i32;
pub const STATUS_BUFFER_TOO_SMALL: i32 = 0xC000_0023u32 as i32;
pub const STATUS_OBJECT_NAME_NOT_FOUND: i32 = 0xC000_0034u32 as i32;
pub const STATUS_OBJECT_NAME_COLLISION: i32 = 0xC000_0035u32 as i32;
pub const STATUS_INSUFFICIENT_RESOURCES: i32 = 0xC000_009Au32 as i32;
pub const STATUS_NOT_SUPPORTED: i32 = 0xC000_00BBu32 as i32;
pub const STATUS_DEVICE_REMOVED: i32 = 0xC000_02B6u32 as i32;
pub const STATUS_CANCELLED: i32 = 0xC000_0120u32 as i32;
pub const STATUS_TIMEOUT: i32 = 0x0000_0102;
pub const STATUS_INVALID_HANDLE: i32 = 0xC000_0008u32 as i32;
pub const STATUS_KEY_DELETED: i32 = 0xC000_0039u32 as i32;

/// PCI configuration-space constants used by the Phase 3 `hal.sys` shim
/// (`BUS_INTERFACE_STANDARD` config access, Bus Master lifecycle).
pub const PCI_CONFIGURATION_SPACE_SIZE: u16 = 256;
pub const PCI_COMMAND_REGISTER_OFFSET: u16 = 0x04;
pub const PCI_COMMAND_BUS_MASTER: u16 = 0x0004;
pub const PCI_COMMAND_MEMORY_SPACE: u16 = 0x0002;

/// HuesOS `BUS_INTERFACE_STANDARD` model version returned by the hal shim.
pub const BUS_INTERFACE_VERSION: u16 = 1;

/// Registry value types (`REG_*`, Microsoft `winnt.h`) used by the Phase 2
/// private-HIVE `Zw*Key` / `Rtl*Registry*` jail in `huesos-win-sys`.
pub const REG_NONE: u32 = 0;
pub const REG_SZ: u32 = 1;
pub const REG_EXPAND_SZ: u32 = 2;
pub const REG_BINARY: u32 = 3;
pub const REG_DWORD: u32 = 4;
pub const REG_MULTI_SZ: u32 = 7;
pub const REG_QWORD: u32 = 11;

/// Registry key access masks (`KEY_*`, Microsoft `winreg.h`).
pub const KEY_QUERY_VALUE: u32 = 0x0001;
pub const KEY_SET_VALUE: u32 = 0x0002;
pub const KEY_CREATE_SUB_KEY: u32 = 0x0004;
pub const KEY_ENUMERATE_SUB_KEYS: u32 = 0x0008;
pub const KEY_NOTIFY: u32 = 0x0010;
pub const KEY_CREATE_LINK: u32 = 0x0020;
pub const KEY_WOW64_32KEY: u32 = 0x0200;
pub const KEY_WOW64_64KEY: u32 = 0x0100;
pub const KEY_ALL_ACCESS: u32 = 0x000F_003F;

/// `ZwCreateKey` dispositions (`REG_CREATED_NEW_KEY` / `REG_OPENED_EXISTING_KEY`).
pub const REG_CREATED_NEW_KEY: u32 = 1;
pub const REG_OPENED_EXISTING_KEY: u32 = 2;

/// Virtual Interrupt Request Level (`KIRQL`) values modeled inside Ring-3.
pub const PASSIVE_LEVEL: u8 = 0;
pub const APC_LEVEL: u8 = 1;
pub const DISPATCH_LEVEL: u8 = 2;
pub const DIRQL_MIN: u8 = 3;
pub const PROFILE_LEVEL: u8 = 15;
pub const HIGH_LEVEL: u8 = 15;

/// `POOL_FLAGS` bits for `ExAllocatePool2` (Windows 10 2004+ WDK).
pub const POOL_FLAG_NON_PAGED: u64 = 0x0000_0000_0000_0040;
pub const POOL_FLAG_NON_PAGED_EXECUTE: u64 = 0x0000_0000_0000_0080;
pub const POOL_FLAG_PAGED: u64 = 0x0000_0000_0000_0100;
pub const POOL_FLAG_USE_QUOTA: u64 = 0x0000_0000_0000_0001;
pub const POOL_FLAG_UNINITIALIZED: u64 = 0x0000_0000_0000_0002;
pub const POOL_FLAG_RAISE_ON_FAILURE: u64 = 0x0000_0000_0000_0020;

/// Legacy `POOL_TYPE` subset for `ExAllocatePool*` compatibility.
#[repr(u32)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PoolType {
    NonPagedPool = 0,
    PagedPool = 1,
    NonPagedPoolNx = 512,
}

/// I/O port execution policy locked for `driver-host-win64`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IoPortPolicy {
    /// Strict HAL-only mode: direct `in`/`out` instructions from `.sys` trap as
    /// `#GP` and terminate only that driver sandbox. Port I/O must go through
    /// `hal.sys` -> `DeviceLease` RPC.
    HalOnly,
}

impl IoPortPolicy {
    /// Whether a direct CPU `in`/`out` fault may be emulated.
    ///
    /// Always `false` under [`IoPortPolicy::HalOnly`].
    pub const fn allow_trap_emulate(self) -> bool {
        match self {
            Self::HalOnly => false,
        }
    }
}

/// One page-aligned virtual address region tagged with an Intel MPK/PKU key.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PkruDomainRegion {
    /// Base virtual address (must be 4 KiB-aligned).
    pub base: u64,
    /// Size in bytes (must be non-zero and a multiple of 4 KiB).
    pub len: u64,
    /// Protection key index (`PKRU_KEY_*`, `0..=15`).
    pub key: u8,
    /// Reserved for future page-attribute flags (e.g. NX / RO).
    pub flags: u8,
    /// Padding for C layout alignment.
    pub reserved: [u8; 6],
}

impl PkruDomainRegion {
    pub const EMPTY: Self = Self {
        base: 0,
        len: 0,
        key: 0,
        flags: 0,
        reserved: [0; 6],
    };

    /// Validate alignment, non-emptiness, overflow safety, and key range.
    pub const fn validate(&self) -> Result<u64, SysLayoutError> {
        if self.key > PKRU_MAX_KEY {
            return Err(SysLayoutError::InvalidPkruKey(self.key));
        }
        if self.len == 0 {
            return Err(SysLayoutError::EmptyRegion);
        }
        if (self.base & (SYS_PAGE_SIZE - 1)) != 0 || (self.len & (SYS_PAGE_SIZE - 1)) != 0 {
            return Err(SysLayoutError::UnalignedRegion);
        }
        match self.base.checked_add(self.len) {
            Some(end) => Ok(end),
            None => Err(SysLayoutError::AddressOverflow),
        }
    }

    /// Return `true` if `self` and `other` overlap in virtual address space.
    pub const fn overlaps(&self, other: &Self) -> bool {
        let a_end = self.base.saturating_add(self.len);
        let b_end = other.base.saturating_add(other.len);
        self.base < b_end && other.base < a_end
    }
}

/// Day-1 PKRU-ready memory partition for a single `driver-host-win64` sandbox.
///
/// Even on CPUs without hardware PKU enabled, keeping shim tables, `KPCR64`,
/// the private HIVE, and untrusted `.sys` memory in distinct, non-overlapping,
/// page-aligned ranges guarantees zero layout churn when Phase 3b enables
/// hardware `WRPKRU` enforcement.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SandboxMemoryLayout {
    pub magic: u64,
    pub version: u32,
    pub flags: u32,
    /// `PKRU_KEY_DRIVER` (0): untrusted `.sys` image + stack + pool.
    pub driver: PkruDomainRegion,
    /// `PKRU_KEY_SHIM` (1): `ntoskrnl.sys` / `hal.sys` / `wdfldr.sys` state.
    pub shim: PkruDomainRegion,
    /// `PKRU_KEY_KPCR` (2): synthetic `KPCR64` / `KPRCB64` / `KTHREAD64`.
    pub kpcr: PkruDomainRegion,
    /// `PKRU_KEY_PRIVATE_HIVE` (3): driver's private `.hcr` registry overlay.
    pub private_hive: PkruDomainRegion,
}

/// Validation failures for [`SandboxMemoryLayout`] and [`PkruDomainRegion`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SysLayoutError {
    BadMagic,
    BadVersion,
    EmptyRegion,
    UnalignedRegion,
    AddressOverflow,
    InvalidPkruKey(u8),
    UnexpectedPkruKey { expected: u8, actual: u8 },
    OverlappingDomains,
    DuplicatePkruKeys,
}

impl SandboxMemoryLayout {
    /// Validate magic, version, 4 KiB alignment, canonical key assignment,
    /// key uniqueness, and pairwise non-overlap across all 4 sandbox domains.
    pub const fn validate(&self) -> Result<(), SysLayoutError> {
        if self.magic != HUESOS_SYS_MAGIC {
            return Err(SysLayoutError::BadMagic);
        }
        if self.version != HUESOS_SYS_ABI_VERSION {
            return Err(SysLayoutError::BadVersion);
        }
        let regions = [self.driver, self.shim, self.kpcr, self.private_hive];
        let expected_keys = [
            PKRU_KEY_DRIVER,
            PKRU_KEY_SHIM,
            PKRU_KEY_KPCR,
            PKRU_KEY_PRIVATE_HIVE,
        ];
        let mut i = 0usize;
        while i < regions.len() {
            if let Err(e) = regions[i].validate() {
                return Err(e);
            }
            if regions[i].key != expected_keys[i] {
                return Err(SysLayoutError::UnexpectedPkruKey {
                    expected: expected_keys[i],
                    actual: regions[i].key,
                });
            }
            i += 1;
        }
        let mut i = 0usize;
        while i < regions.len() {
            let mut j = i + 1;
            while j < regions.len() {
                if regions[i].overlaps(&regions[j]) {
                    return Err(SysLayoutError::OverlappingDomains);
                }
                if regions[i].key == regions[j].key {
                    return Err(SysLayoutError::DuplicatePkruKeys);
                }
                j += 1;
            }
            i += 1;
        }
        Ok(())
    }

    /// Encode a 32-bit `PKRU` register value for the given access mode:
    /// - `driver_mode = true`: driver code has RW to key `0`, RO (`WD=1`) to
    ///   `KPCR` and `private_hive`, and **no access** (`AD=1, WD=1`) to `shim`.
    /// - `driver_mode = false`: shim code has full RW to `shim`, `KPCR`,
    ///   `driver`, and RO to `private_hive`.
    pub const fn pkru_value(driver_mode: bool) -> u32 {
        // Each key occupies 2 bits in PKRU: bit 2*k = AD (access disable),
        // bit 2*k+1 = WD (write disable).
        let mut pkru: u32 = 0;
        // Private HIVE is always write-disabled from runtime code.
        pkru |= 1u32 << (PKRU_KEY_PRIVATE_HIVE as u32 * 2 + 1);
        if driver_mode {
            // Deny read+write to shim tables while executing untrusted `.sys`.
            pkru |= 0b11u32 << (PKRU_KEY_SHIM as u32 * 2);
            // Make KPCR read-only to untrusted `.sys` (IRQL updates go via shim).
            pkru |= 1u32 << (PKRU_KEY_KPCR as u32 * 2 + 1);
        }
        pkru
    }
}

/// Synthetic x64 `KPCR` prefix (`gs:[0x00..]`) matching Microsoft x64 kernel
/// offsets relied on by WDM/KMDF drivers (clean-room minimal layout).
///
/// Exact well-known offsets:
/// - `0x18`: `self_ptr` (`NtTib.Self` / `KPCR.Self`)
/// - `0x20`: `current_prcb` (`KPCR.CurrentPrcb`)
/// - `0x52`: `irql` (`KPCR.Irql`)
#[repr(C, align(4096))]
#[derive(Debug, Clone, Copy)]
pub struct SyntheticKpcr64 {
    /// `0x00..0x18`: reserved `NT_TIB` slots.
    pub nt_tib_prefix: [u8; 0x18],
    /// `0x18`: linear address of this `SyntheticKpcr64` page.
    pub self_ptr: u64,
    /// `0x20`: linear address of the embedded [`SyntheticKprcb64`].
    pub current_prcb: u64,
    /// `0x28..0x52`: reserved `KPCR` fields.
    pub reserved0: [u8; 0x2A],
    /// `0x52`: current virtual `KIRQL` (`PASSIVE_LEVEL..=HIGH_LEVEL`).
    pub irql: u8,
    /// `0x53`: padding before embedded PRCB.
    pub reserved1: [u8; 0x2D],
    /// `0x80`: logical processor index reported by `KeGetCurrentProcessorNumber`.
    pub processor_number: u32,
    /// `0x84`: `KdDebuggerEnabled` mirror (`0` inside sandbox).
    pub kd_debugger_enabled: u8,
    /// `0x85`: `KdDebuggerNotPresent` mirror (`1` inside sandbox).
    pub kd_debugger_not_present: u8,
    /// `0x86`: `InitSafeBootMode` mirror (`0`).
    pub init_safe_boot_mode: u8,
    /// `0x87`: reserved alignment byte.
    pub reserved2: u8,
    /// `0x88`: synthetic Windows build number exposed via `NtBuildNumber`.
    pub nt_build_number: u32,
    /// `0x8C`: padding.
    pub reserved3: u32,
    /// `0x90`: embedded minimal `KPRCB`.
    pub prcb: SyntheticKprcb64,
}

/// Minimal synthetic `KPRCB` embedded inside [`SyntheticKpcr64`].
#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct SyntheticKprcb64 {
    /// `prcb + 0x00`: minor/major PRCB version tag.
    pub minor_version: u16,
    pub major_version: u16,
    pub build_type: u32,
    /// `prcb + 0x08`: opaque pointer / handle to current `KTHREAD64`.
    pub current_thread: u64,
    /// `prcb + 0x10`: next thread hint (`0` when unused).
    pub next_thread: u64,
    /// `prcb + 0x18`: idle thread sentinel.
    pub idle_thread: u64,
    /// `prcb + 0x20`: logical processor index.
    pub number: u32,
    /// `prcb + 0x24`: active DPC count inside this sandbox.
    pub dpc_queue_depth: u32,
}

impl SyntheticKpcr64 {
    /// Build a zero-privileged synthetic `KPCR64` for `processor_number`.
    pub const fn new(base_va: u64, processor_number: u32, current_thread: u64) -> Self {
        Self {
            nt_tib_prefix: [0; 0x18],
            self_ptr: base_va,
            current_prcb: base_va.wrapping_add(0x90),
            reserved0: [0; 0x2A],
            irql: PASSIVE_LEVEL,
            reserved1: [0; 0x2D],
            processor_number,
            kd_debugger_enabled: 0,
            kd_debugger_not_present: 1,
            init_safe_boot_mode: 0,
            reserved2: 0,
            // Report Windows 10 22H2 / Build 19045 style baseline by default.
            nt_build_number: 19045,
            reserved3: 0,
            prcb: SyntheticKprcb64 {
                minor_version: 1,
                major_version: 1,
                build_type: 0,
                current_thread,
                next_thread: 0,
                idle_thread: 0,
                number: processor_number,
                dpc_queue_depth: 0,
            },
        }
    }
}

/// Well-known byte offsets in [`SyntheticKpcr64`] validated at test time.
pub mod kpcr_offsets {
    pub const SELF_PTR: usize = 0x18;
    pub const CURRENT_PRCB: usize = 0x20;
    pub const IRQL: usize = 0x52;
    pub const PRCB: usize = 0x90;
    pub const PRCB_CURRENT_THREAD: usize = 0x08;
}

/// `UNICODE_STRING` header (length/max_length in bytes, UTF-16 code units).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UnicodeStringHeader {
    pub length: u16,
    pub maximum_length: u16,
    pub buffer_va: u64,
}

/// `ANSI_STRING` header (length/max_length in bytes).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AnsiStringHeader {
    pub length: u16,
    pub maximum_length: u16,
    pub buffer_va: u64,
}

/// Intrusive doubly linked list node (`LIST_ENTRY`).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ListEntry64 {
    pub flink: u64,
    pub blink: u64,
}

/// `WDFLDR.SYS` version tuple passed to `WdfVersionBind`.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WdfVersion {
    pub major: u32,
    pub minor: u32,
    pub build: u32,
}

/// Minimal `WDF_BIND_INFO` ABI skeleton for Phase 1 `wdfldr.sys` stub table.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WdfBindInfoStub {
    pub size: u32,
    pub reserved: u32,
    pub component_va: u64,
    pub version: WdfVersion,
    pub func_count: u32,
    pub func_table_va: u64,
    pub module_va: u64,
}

/// Minimal `WDFLDR.SYS` exports tracked from Phase 1 onward.
///
/// In Phase 1 these resolve cleanly through `MmGetSystemRoutineAddress` / IAT
/// and return `STATUS_NOT_SUPPORTED` until Phase 5 wires full KMDF bindings.
pub const WDFLDR_STUB_API_NAMES: &[&str] = &[
    "WdfVersionBind",
    "WdfVersionUnbind",
    "WdfVersionBindClass",
    "WdfVersionUnbindClass",
    "WdfLdrQueryInterface",
];

/// Windows system DLL names recognized as kernel-mode imports for `.sys`.
pub const WIN_SYS_ALLOWED_IMPORT_DLLS: &[&str] = &[
    "ntoskrnl.exe",
    "hal.dll",
    "wdfldr.sys",
    "ndis.sys",
    "portcls.sys",
    "ks.sys",
    "drmk.sys",
    "dxgkrnl.sys",
    "displib.sys",
];

/// Validate a `WdfBindInfoStub` header before handing back `STATUS_NOT_SUPPORTED`.
pub const fn validate_wdf_bind_info(info: &WdfBindInfoStub) -> Result<(), PeError> {
    if info.size < core::mem::size_of::<WdfBindInfoStub>() as u32 {
        return Err(PeError::InvalidNativeBootInfo);
    }
    if info.version.major == 0 || info.version.major > 10 {
        return Err(PeError::InvalidNativeBootInfo);
    }
    Ok(())
}

/// Case-insensitive check whether `dll_name` is a known Windows kernel import module.
pub fn is_kernel_import_dll(dll_name: &str) -> bool {
    let mut i = 0usize;
    while i < WIN_SYS_ALLOWED_IMPORT_DLLS.len() {
        if eq_ascii_icase(dll_name, WIN_SYS_ALLOWED_IMPORT_DLLS[i]) {
            return true;
        }
        i += 1;
    }
    false
}

fn eq_ascii_icase(a: &str, b: &str) -> bool {
    let ab = a.as_bytes();
    let bb = b.as_bytes();
    if ab.len() != bb.len() {
        return false;
    }
    let mut i = 0usize;
    while i < ab.len() {
        if !ab[i].eq_ignore_ascii_case(&bb[i]) {
            return false;
        }
        i += 1;
    }
    true
}

#[cfg(test)]
mod tests {
    use super::*;
    use core::mem::offset_of;

    fn sample_layout() -> SandboxMemoryLayout {
        SandboxMemoryLayout {
            magic: HUESOS_SYS_MAGIC,
            version: HUESOS_SYS_ABI_VERSION,
            flags: 0,
            driver: PkruDomainRegion {
                base: 0x0001_0000_0000,
                len: 0x0020_0000,
                key: PKRU_KEY_DRIVER,
                flags: 0,
                reserved: [0; 6],
            },
            shim: PkruDomainRegion {
                base: 0x0002_0000_0000,
                len: 0x0010_0000,
                key: PKRU_KEY_SHIM,
                flags: 0,
                reserved: [0; 6],
            },
            kpcr: PkruDomainRegion {
                base: 0x0003_0000_0000,
                len: SYS_PAGE_SIZE,
                key: PKRU_KEY_KPCR,
                flags: 0,
                reserved: [0; 6],
            },
            private_hive: PkruDomainRegion {
                base: 0x0004_0000_0000,
                len: 0x0001_0000,
                key: PKRU_KEY_PRIVATE_HIVE,
                flags: 0,
                reserved: [0; 6],
            },
        }
    }

    #[test]
    fn kpcr_offsets_match_x64_contract() {
        assert_eq!(
            offset_of!(SyntheticKpcr64, self_ptr),
            kpcr_offsets::SELF_PTR
        );
        assert_eq!(
            offset_of!(SyntheticKpcr64, current_prcb),
            kpcr_offsets::CURRENT_PRCB
        );
        assert_eq!(offset_of!(SyntheticKpcr64, irql), kpcr_offsets::IRQL);
        assert_eq!(offset_of!(SyntheticKpcr64, prcb), kpcr_offsets::PRCB);
        assert_eq!(
            offset_of!(SyntheticKprcb64, current_thread),
            kpcr_offsets::PRCB_CURRENT_THREAD
        );

        let kpcr = SyntheticKpcr64::new(0x0003_0000_0000, 2, 0xDEAD_BEEF);
        assert_eq!(kpcr.irql, PASSIVE_LEVEL);
        assert_eq!(kpcr.current_prcb, 0x0003_0000_0090);
        assert_eq!(kpcr.kd_debugger_enabled, 0);
        assert_eq!(kpcr.kd_debugger_not_present, 1);
        assert_eq!(kpcr.prcb.current_thread, 0xDEAD_BEEF);
        assert_eq!(kpcr.prcb.number, 2);
    }

    #[test]
    fn pkru_layout_validates_alignment_keys_and_non_overlap() {
        let ok = sample_layout();
        assert_eq!(ok.validate(), Ok(()));

        let mut unaligned = ok;
        unaligned.shim.base += 16;
        assert_eq!(unaligned.validate(), Err(SysLayoutError::UnalignedRegion));

        let mut overlap = ok;
        overlap.shim.base = overlap.driver.base + 0x1000;
        assert_eq!(overlap.validate(), Err(SysLayoutError::OverlappingDomains));

        let mut swapped = ok;
        swapped.shim.key = PKRU_KEY_DRIVER;
        assert_eq!(
            swapped.validate(),
            Err(SysLayoutError::UnexpectedPkruKey {
                expected: PKRU_KEY_SHIM,
                actual: PKRU_KEY_DRIVER,
            })
        );

        // In driver mode, shim key (1) has AD=1, WD=1 (bits 3:2 = 0b11),
        // KPCR key (2) is WD=1 (bit 5), private HIVE key (3) is WD=1 (bit 7).
        let drv_pkru = SandboxMemoryLayout::pkru_value(true);
        assert_eq!((drv_pkru >> 2) & 0b11, 0b11);
        assert_eq!((drv_pkru >> 4) & 0b11, 0b10);
        assert_eq!((drv_pkru >> 6) & 0b11, 0b10);
        assert_eq!(drv_pkru & 0b11, 0b00);

        // In shim mode, shim key (1) and driver key (0) are fully RW.
        let shim_pkru = SandboxMemoryLayout::pkru_value(false);
        assert_eq!((shim_pkru >> 2) & 0b11, 0b00);
        assert_eq!(shim_pkru & 0b11, 0b00);
        assert_eq!((shim_pkru >> 6) & 0b11, 0b10);
    }

    #[test]
    fn io_port_policy_is_strict_hal_only() {
        assert!(!IoPortPolicy::HalOnly.allow_trap_emulate());
    }

    #[test]
    fn wdf_bind_stub_and_kernel_import_allowlist() {
        let good = WdfBindInfoStub {
            size: core::mem::size_of::<WdfBindInfoStub>() as u32,
            reserved: 0,
            component_va: 0x1000,
            version: WdfVersion {
                major: 1,
                minor: 33,
                build: 0,
            },
            func_count: 0,
            func_table_va: 0,
            module_va: 0,
        };
        assert_eq!(validate_wdf_bind_info(&good), Ok(()));

        let mut bad = good;
        bad.version.major = 0;
        assert_eq!(
            validate_wdf_bind_info(&bad),
            Err(PeError::InvalidNativeBootInfo)
        );

        assert!(is_kernel_import_dll("NTOSKRNL.EXE"));
        assert!(is_kernel_import_dll("HAL.dll"));
        assert!(is_kernel_import_dll("WDFLDR.SYS"));
        assert!(is_kernel_import_dll("dxgkrnl.sys"));
        assert!(!is_kernel_import_dll("kernel32.dll"));
        assert!(!is_kernel_import_dll("ntdll.dll"));
    }
}
