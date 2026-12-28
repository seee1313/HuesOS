//! Clean-room, `#![no_std]`, `#![forbid(unsafe_code)]` Phase 1 Windows `.sys`
//! sandbox core for HuesOS `driver-host-win64`.
//!
//! Design choices locked in `docs/WINDOWS_DRIVER_SANDBOX_ROADMAP.md`:
//! - **I/O ports:** strict [`IoPortPolicy::HalOnly`] — direct `in`/`out` traps
//!   terminate only the offending sandbox; hardware ports go through `hal.sys`
//!   backed by a `DeviceLease` (wired in Phase 3).
//! - **Memory domains:** day-1 Intel MPK / `PKRU` page-aligned separation via
//!   [`SandboxMemoryLayout`] (`driver = 0`, `shim = 1`, `kpcr = 2`,
//!   `private_hive = 3`).
//! - **KMDF (`wdfldr.sys`):** ABI stub table registered in Phase 1 returning
//!   `STATUS_NOT_SUPPORTED` until Phase 5 wires full KMDF bindings.
//! - **Fail-stop:** `KeBugCheck` / `KeBugCheckEx` record a [`CrashReport`],
//!   reclaim pool allocations, and never panic the host OS.

#![no_std]
#![forbid(unsafe_code)]

pub mod io;
pub mod pool;
pub mod rtl;
pub mod sync_ke;

#[cfg(test)]
mod tests;

use huesos_pe::sys_abi::{
    validate_wdf_bind_info, IoPortPolicy, SandboxMemoryLayout, SyntheticKpcr64, SysLayoutError,
    WdfBindInfoStub, STATUS_ACCESS_DENIED, STATUS_NOT_SUPPORTED, STATUS_SUCCESS,
    WDFLDR_STUB_API_NAMES,
};
use huesos_pe::{PeBackend, PeError, PeImage};

use crate::io::IoState;
use crate::pool::{LookasideTable, TaggedPool, DEFAULT_POOL_CAPACITY};
use crate::rtl::OsVersionInfoW;
use crate::sync_ke::KeState;

/// Origin module for an export resolved by `MmGetSystemRoutineAddress`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExportModule {
    Ntoskrnl,
    Hal,
    Wdfldr,
}

/// Kind of kernel export entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExportKind {
    Function,
    Data,
    Stub,
}

/// One entry in the Phase 1 `MmGetSystemRoutineAddress` registry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KernelExportEntry {
    pub name: &'static str,
    pub module: ExportModule,
    pub kind: ExportKind,
    /// Stable non-zero synthetic slot identifier for Phase 1 resolution.
    pub slot_id: u32,
}

/// Canonical Phase 1 export catalog (core `ntoskrnl.exe`, `hal.dll`, `wdfldr.sys`).
pub const PHASE1_KERNEL_EXPORTS: &[KernelExportEntry] = &[
    // Dynamic resolver & data symbols
    KernelExportEntry {
        name: "MmGetSystemRoutineAddress",
        module: ExportModule::Ntoskrnl,
        kind: ExportKind::Function,
        slot_id: 1,
    },
    KernelExportEntry {
        name: "KdDebuggerEnabled",
        module: ExportModule::Ntoskrnl,
        kind: ExportKind::Data,
        slot_id: 2,
    },
    KernelExportEntry {
        name: "KdDebuggerNotPresent",
        module: ExportModule::Ntoskrnl,
        kind: ExportKind::Data,
        slot_id: 3,
    },
    KernelExportEntry {
        name: "InitSafeBootMode",
        module: ExportModule::Ntoskrnl,
        kind: ExportKind::Data,
        slot_id: 4,
    },
    KernelExportEntry {
        name: "NtBuildNumber",
        module: ExportModule::Ntoskrnl,
        kind: ExportKind::Data,
        slot_id: 5,
    },
    // Pool & lookaside
    KernelExportEntry {
        name: "ExAllocatePool",
        module: ExportModule::Ntoskrnl,
        kind: ExportKind::Function,
        slot_id: 10,
    },
    KernelExportEntry {
        name: "ExAllocatePoolWithTag",
        module: ExportModule::Ntoskrnl,
        kind: ExportKind::Function,
        slot_id: 11,
    },
    KernelExportEntry {
        name: "ExAllocatePoolWithQuotaTag",
        module: ExportModule::Ntoskrnl,
        kind: ExportKind::Function,
        slot_id: 12,
    },
    KernelExportEntry {
        name: "ExAllocatePool2",
        module: ExportModule::Ntoskrnl,
        kind: ExportKind::Function,
        slot_id: 13,
    },
    KernelExportEntry {
        name: "ExFreePool",
        module: ExportModule::Ntoskrnl,
        kind: ExportKind::Function,
        slot_id: 14,
    },
    KernelExportEntry {
        name: "ExFreePoolWithTag",
        module: ExportModule::Ntoskrnl,
        kind: ExportKind::Function,
        slot_id: 15,
    },
    KernelExportEntry {
        name: "ExInitializeNPagedLookasideList",
        module: ExportModule::Ntoskrnl,
        kind: ExportKind::Function,
        slot_id: 16,
    },
    KernelExportEntry {
        name: "ExDeleteNPagedLookasideList",
        module: ExportModule::Ntoskrnl,
        kind: ExportKind::Function,
        slot_id: 17,
    },
    KernelExportEntry {
        name: "ExInitializePagedLookasideList",
        module: ExportModule::Ntoskrnl,
        kind: ExportKind::Function,
        slot_id: 18,
    },
    KernelExportEntry {
        name: "ExDeletePagedLookasideList",
        module: ExportModule::Ntoskrnl,
        kind: ExportKind::Function,
        slot_id: 19,
    },
    // Sync, IRQL, DPC, timer, stall
    KernelExportEntry {
        name: "KeGetCurrentIrql",
        module: ExportModule::Ntoskrnl,
        kind: ExportKind::Function,
        slot_id: 30,
    },
    KernelExportEntry {
        name: "KeRaiseIrql",
        module: ExportModule::Ntoskrnl,
        kind: ExportKind::Function,
        slot_id: 31,
    },
    KernelExportEntry {
        name: "KfRaiseIrql",
        module: ExportModule::Ntoskrnl,
        kind: ExportKind::Function,
        slot_id: 32,
    },
    KernelExportEntry {
        name: "KeLowerIrql",
        module: ExportModule::Ntoskrnl,
        kind: ExportKind::Function,
        slot_id: 33,
    },
    KernelExportEntry {
        name: "KeRaiseIrqlToDpcLevel",
        module: ExportModule::Ntoskrnl,
        kind: ExportKind::Function,
        slot_id: 34,
    },
    KernelExportEntry {
        name: "KeAcquireSpinLock",
        module: ExportModule::Ntoskrnl,
        kind: ExportKind::Function,
        slot_id: 35,
    },
    KernelExportEntry {
        name: "KeReleaseSpinLock",
        module: ExportModule::Ntoskrnl,
        kind: ExportKind::Function,
        slot_id: 36,
    },
    KernelExportEntry {
        name: "KeAcquireSpinLockRaiseToDpc",
        module: ExportModule::Ntoskrnl,
        kind: ExportKind::Function,
        slot_id: 37,
    },
    KernelExportEntry {
        name: "KeInitializeEvent",
        module: ExportModule::Ntoskrnl,
        kind: ExportKind::Function,
        slot_id: 38,
    },
    KernelExportEntry {
        name: "KeSetEvent",
        module: ExportModule::Ntoskrnl,
        kind: ExportKind::Function,
        slot_id: 39,
    },
    KernelExportEntry {
        name: "KeResetEvent",
        module: ExportModule::Ntoskrnl,
        kind: ExportKind::Function,
        slot_id: 40,
    },
    KernelExportEntry {
        name: "KeWaitForSingleObject",
        module: ExportModule::Ntoskrnl,
        kind: ExportKind::Function,
        slot_id: 41,
    },
    KernelExportEntry {
        name: "KeInitializeDpc",
        module: ExportModule::Ntoskrnl,
        kind: ExportKind::Function,
        slot_id: 42,
    },
    KernelExportEntry {
        name: "KeInsertQueueDpc",
        module: ExportModule::Ntoskrnl,
        kind: ExportKind::Function,
        slot_id: 43,
    },
    KernelExportEntry {
        name: "KeRemoveQueueDpc",
        module: ExportModule::Ntoskrnl,
        kind: ExportKind::Function,
        slot_id: 44,
    },
    KernelExportEntry {
        name: "KeFlushQueuedDpcs",
        module: ExportModule::Ntoskrnl,
        kind: ExportKind::Function,
        slot_id: 45,
    },
    KernelExportEntry {
        name: "KeInitializeTimer",
        module: ExportModule::Ntoskrnl,
        kind: ExportKind::Function,
        slot_id: 46,
    },
    KernelExportEntry {
        name: "KeSetTimerEx",
        module: ExportModule::Ntoskrnl,
        kind: ExportKind::Function,
        slot_id: 47,
    },
    KernelExportEntry {
        name: "KeCancelTimer",
        module: ExportModule::Ntoskrnl,
        kind: ExportKind::Function,
        slot_id: 48,
    },
    KernelExportEntry {
        name: "KeStallExecutionProcessor",
        module: ExportModule::Ntoskrnl,
        kind: ExportKind::Function,
        slot_id: 49,
    },
    KernelExportEntry {
        name: "KeEnterCriticalRegion",
        module: ExportModule::Ntoskrnl,
        kind: ExportKind::Function,
        slot_id: 50,
    },
    KernelExportEntry {
        name: "KeLeaveCriticalRegion",
        module: ExportModule::Ntoskrnl,
        kind: ExportKind::Function,
        slot_id: 51,
    },
    KernelExportEntry {
        name: "KeBugCheck",
        module: ExportModule::Ntoskrnl,
        kind: ExportKind::Function,
        slot_id: 52,
    },
    KernelExportEntry {
        name: "KeBugCheckEx",
        module: ExportModule::Ntoskrnl,
        kind: ExportKind::Function,
        slot_id: 53,
    },
    KernelExportEntry {
        name: "ExAcquirePushLockExclusive",
        module: ExportModule::Ntoskrnl,
        kind: ExportKind::Function,
        slot_id: 54,
    },
    KernelExportEntry {
        name: "ExReleasePushLockExclusive",
        module: ExportModule::Ntoskrnl,
        kind: ExportKind::Function,
        slot_id: 55,
    },
    KernelExportEntry {
        name: "ExAcquirePushLockShared",
        module: ExportModule::Ntoskrnl,
        kind: ExportKind::Function,
        slot_id: 56,
    },
    KernelExportEntry {
        name: "ExReleasePushLockShared",
        module: ExportModule::Ntoskrnl,
        kind: ExportKind::Function,
        slot_id: 57,
    },
    // Io / IRP / MDL / Work Items / Registry hook
    KernelExportEntry {
        name: "IoCreateDevice",
        module: ExportModule::Ntoskrnl,
        kind: ExportKind::Function,
        slot_id: 70,
    },
    KernelExportEntry {
        name: "IoDeleteDevice",
        module: ExportModule::Ntoskrnl,
        kind: ExportKind::Function,
        slot_id: 71,
    },
    KernelExportEntry {
        name: "IoAttachDeviceToDeviceStack",
        module: ExportModule::Ntoskrnl,
        kind: ExportKind::Function,
        slot_id: 72,
    },
    KernelExportEntry {
        name: "IoDetachDevice",
        module: ExportModule::Ntoskrnl,
        kind: ExportKind::Function,
        slot_id: 73,
    },
    KernelExportEntry {
        name: "IoAllocateIrp",
        module: ExportModule::Ntoskrnl,
        kind: ExportKind::Function,
        slot_id: 74,
    },
    KernelExportEntry {
        name: "IoFreeIrp",
        module: ExportModule::Ntoskrnl,
        kind: ExportKind::Function,
        slot_id: 75,
    },
    KernelExportEntry {
        name: "IofCallDriver",
        module: ExportModule::Ntoskrnl,
        kind: ExportKind::Function,
        slot_id: 76,
    },
    KernelExportEntry {
        name: "IofCompleteRequest",
        module: ExportModule::Ntoskrnl,
        kind: ExportKind::Function,
        slot_id: 77,
    },
    KernelExportEntry {
        name: "IoMarkIrpPending",
        module: ExportModule::Ntoskrnl,
        kind: ExportKind::Function,
        slot_id: 78,
    },
    KernelExportEntry {
        name: "IoAllocateMdl",
        module: ExportModule::Ntoskrnl,
        kind: ExportKind::Function,
        slot_id: 79,
    },
    KernelExportEntry {
        name: "IoFreeMdl",
        module: ExportModule::Ntoskrnl,
        kind: ExportKind::Function,
        slot_id: 80,
    },
    KernelExportEntry {
        name: "MmBuildMdlForNonPagedPool",
        module: ExportModule::Ntoskrnl,
        kind: ExportKind::Function,
        slot_id: 81,
    },
    KernelExportEntry {
        name: "IoCreateSymbolicLink",
        module: ExportModule::Ntoskrnl,
        kind: ExportKind::Function,
        slot_id: 82,
    },
    KernelExportEntry {
        name: "IoDeleteSymbolicLink",
        module: ExportModule::Ntoskrnl,
        kind: ExportKind::Function,
        slot_id: 83,
    },
    KernelExportEntry {
        name: "IoAllocateWorkItem",
        module: ExportModule::Ntoskrnl,
        kind: ExportKind::Function,
        slot_id: 84,
    },
    KernelExportEntry {
        name: "IoQueueWorkItem",
        module: ExportModule::Ntoskrnl,
        kind: ExportKind::Function,
        slot_id: 85,
    },
    KernelExportEntry {
        name: "IoFreeWorkItem",
        module: ExportModule::Ntoskrnl,
        kind: ExportKind::Function,
        slot_id: 86,
    },
    KernelExportEntry {
        name: "IoOpenDeviceRegistryKey",
        module: ExportModule::Ntoskrnl,
        kind: ExportKind::Stub,
        slot_id: 87,
    },
    // Rtl & CRT / SEH / stack cookie symbols
    KernelExportEntry {
        name: "RtlGetVersion",
        module: ExportModule::Ntoskrnl,
        kind: ExportKind::Function,
        slot_id: 100,
    },
    KernelExportEntry {
        name: "RtlCompareUnicodeString",
        module: ExportModule::Ntoskrnl,
        kind: ExportKind::Function,
        slot_id: 101,
    },
    KernelExportEntry {
        name: "RtlEqualUnicodeString",
        module: ExportModule::Ntoskrnl,
        kind: ExportKind::Function,
        slot_id: 102,
    },
    KernelExportEntry {
        name: "RtlHashUnicodeString",
        module: ExportModule::Ntoskrnl,
        kind: ExportKind::Function,
        slot_id: 103,
    },
    KernelExportEntry {
        name: "RtlSecureZeroMemory",
        module: ExportModule::Ntoskrnl,
        kind: ExportKind::Function,
        slot_id: 104,
    },
    KernelExportEntry {
        name: "__C_specific_handler",
        module: ExportModule::Ntoskrnl,
        kind: ExportKind::Stub,
        slot_id: 105,
    },
    KernelExportEntry {
        name: "__chkstk",
        module: ExportModule::Ntoskrnl,
        kind: ExportKind::Stub,
        slot_id: 106,
    },
    KernelExportEntry {
        name: "__security_cookie",
        module: ExportModule::Ntoskrnl,
        kind: ExportKind::Data,
        slot_id: 107,
    },
    KernelExportEntry {
        name: "__security_check_cookie",
        module: ExportModule::Ntoskrnl,
        kind: ExportKind::Stub,
        slot_id: 108,
    },
    // Safe no-op telemetry stubs (ETW / WMI)
    KernelExportEntry {
        name: "EtwRegister",
        module: ExportModule::Ntoskrnl,
        kind: ExportKind::Stub,
        slot_id: 120,
    },
    KernelExportEntry {
        name: "EtwWrite",
        module: ExportModule::Ntoskrnl,
        kind: ExportKind::Stub,
        slot_id: 121,
    },
    KernelExportEntry {
        name: "WmiTraceMessage",
        module: ExportModule::Ntoskrnl,
        kind: ExportKind::Stub,
        slot_id: 122,
    },
    // HAL (HAL-only gate; no DeviceLease backing in Phase 1)
    KernelExportEntry {
        name: "READ_PORT_UCHAR",
        module: ExportModule::Hal,
        kind: ExportKind::Function,
        slot_id: 200,
    },
    KernelExportEntry {
        name: "WRITE_PORT_UCHAR",
        module: ExportModule::Hal,
        kind: ExportKind::Function,
        slot_id: 201,
    },
    KernelExportEntry {
        name: "READ_PORT_ULONG",
        module: ExportModule::Hal,
        kind: ExportKind::Function,
        slot_id: 202,
    },
    KernelExportEntry {
        name: "WRITE_PORT_ULONG",
        module: ExportModule::Hal,
        kind: ExportKind::Function,
        slot_id: 203,
    },
    // WDFLDR.SYS (KMDF stub table locked for Phase 5)
    KernelExportEntry {
        name: "WdfVersionBind",
        module: ExportModule::Wdfldr,
        kind: ExportKind::Stub,
        slot_id: 300,
    },
    KernelExportEntry {
        name: "WdfVersionUnbind",
        module: ExportModule::Wdfldr,
        kind: ExportKind::Stub,
        slot_id: 301,
    },
    KernelExportEntry {
        name: "WdfVersionBindClass",
        module: ExportModule::Wdfldr,
        kind: ExportKind::Stub,
        slot_id: 302,
    },
    KernelExportEntry {
        name: "WdfVersionUnbindClass",
        module: ExportModule::Wdfldr,
        kind: ExportKind::Stub,
        slot_id: 303,
    },
    KernelExportEntry {
        name: "WdfLdrQueryInterface",
        module: ExportModule::Wdfldr,
        kind: ExportKind::Stub,
        slot_id: 304,
    },
];

/// Termination reason recorded when a sandbox exits or faults cleanly.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SandboxTermination {
    /// Driver invoked `KeBugCheck` / `KeBugCheckEx`.
    BugCheck,
    /// Driver executed a privileged instruction (`in`/`out`, `cli`/`sti`, `rdmsr`, `mov cr*`).
    IllegalPrivilegedInstruction,
    /// Driver attempted to touch shim/foreign `PKRU` protection domain.
    PkruDomainViolation,
    /// Clean driver unload (`DriverUnload`).
    Unloaded,
}

/// Structured fail-stop report emitted to `DriverManager` instead of panicking.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CrashReport {
    pub reason: SandboxTermination,
    pub code: u32,
    pub params: [u64; 4],
    pub last_irql: u8,
    pub leaked_pool_allocs: usize,
    pub remaining_devices: usize,
}

/// Sandbox lifecycle state.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SandboxState {
    Ready,
    Running,
    Terminated(CrashReport),
}

/// Errors when validating a `.sys` image before loading it into the sandbox.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SandboxInitError {
    Layout(SysLayoutError),
    Pe(PeError),
    NotKernelDriver(PeBackend),
}

/// Isolated Phase 1 `driver-host-win64` runtime container.
pub struct SandboxRuntime {
    pub layout: SandboxMemoryLayout,
    pub io_port_policy: IoPortPolicy,
    pub kpcr: SyntheticKpcr64,
    pub pool: TaggedPool,
    pub lookasides: LookasideTable,
    pub ke: KeState,
    pub io: IoState,
    pub state: SandboxState,
    pub os_version: OsVersionInfoW,
    /// Set once Phase 3 attaches a kernel `DeviceLease` backing `hal.sys`.
    pub has_device_lease: bool,
    /// Count of denied direct `in`/`out` or unleased HAL port attempts.
    pub denied_port_ops: u64,
}

impl SandboxRuntime {
    /// Validate `layout` (day-1 PKRU domains) and build a fresh sandbox in
    /// strict `HAL-only` mode with zero privileged capabilities.
    pub fn new(layout: SandboxMemoryLayout, pool_quota: usize) -> Result<Self, SandboxInitError> {
        layout.validate().map_err(SandboxInitError::Layout)?;
        let cap = if pool_quota == 0 {
            DEFAULT_POOL_CAPACITY
        } else {
            pool_quota
        };
        let kpcr = SyntheticKpcr64::new(layout.kpcr.base, 0, 0xCAFE_0001);
        Ok(Self {
            layout,
            io_port_policy: IoPortPolicy::HalOnly,
            kpcr,
            pool: TaggedPool::new(cap),
            lookasides: LookasideTable::new(),
            ke: KeState::new(),
            io: IoState::new(),
            state: SandboxState::Ready,
            os_version: OsVersionInfoW::WIN10_22H2,
            has_device_lease: false,
            denied_port_ops: 0,
        })
    }

    /// Validate that `raw_pe` is a valid PE32+ image targeting
    /// `IMAGE_SUBSYSTEM_NATIVE` (`PeBackend::WinKernelDriver`).
    pub fn validate_driver_image<'a>(
        &self,
        raw_pe: &'a [u8],
    ) -> Result<PeImage<'a>, SandboxInitError> {
        let img = PeImage::parse(raw_pe).map_err(SandboxInitError::Pe)?;
        let backend = img.backend().map_err(SandboxInitError::Pe)?;
        if backend != PeBackend::WinKernelDriver {
            return Err(SandboxInitError::NotKernelDriver(backend));
        }
        Ok(img)
    }

    /// Return the `PKRU` register value for switching between driver and shim code.
    pub const fn pkru_for_mode(&self, driver_mode: bool) -> u32 {
        let _ = self;
        SandboxMemoryLayout::pkru_value(driver_mode)
    }

    /// Sync the synthetic `KPCR64.irql` byte with the virtual scheduler state.
    pub fn sync_kpcr(&mut self) {
        self.kpcr.irql = self.ke.irql;
        self.kpcr.prcb.dpc_queue_depth = self.ke.dpc_queue_depth() as u32;
    }

    /// `MmGetSystemRoutineAddress` lookup (ASCII or UTF-16).
    pub fn mm_get_system_routine_address(&self, name: &str) -> Option<&'static KernelExportEntry> {
        PHASE1_KERNEL_EXPORTS
            .iter()
            .find(|e| e.name.eq_ignore_ascii_case(name))
    }

    /// Lookup export using UTF-16 code units (`UNICODE_STRING`).
    pub fn mm_get_system_routine_address_utf16(
        &self,
        name_utf16: &[u16],
    ) -> Option<&'static KernelExportEntry> {
        PHASE1_KERNEL_EXPORTS.iter().find(|e| {
            let eb = e.name.as_bytes();
            if eb.len() != name_utf16.len() {
                return false;
            }
            for (i, &b) in eb.iter().enumerate() {
                let u = name_utf16[i];
                if u > 0x7F || !(u as u8).eq_ignore_ascii_case(&b) {
                    return false;
                }
            }
            true
        })
    }

    /// Verify all `WDFLDR_STUB_API_NAMES` are registered in the resolver.
    pub fn wdfldr_stub_table_complete(&self) -> bool {
        WDFLDR_STUB_API_NAMES
            .iter()
            .all(|name| self.mm_get_system_routine_address(name).is_some())
    }

    /// `wdfldr.sys` `WdfVersionBind` stub (validates header, returns `STATUS_NOT_SUPPORTED`).
    pub fn wdf_version_bind_stub(&self, info: &WdfBindInfoStub) -> i32 {
        if validate_wdf_bind_info(info).is_err() {
            return huesos_pe::sys_abi::STATUS_INVALID_PARAMETER;
        }
        STATUS_NOT_SUPPORTED
    }

    /// `hal.sys` `READ_PORT_*` gate: denied cleanly unless a `DeviceLease` is attached.
    pub fn hal_read_port_denied(&mut self) -> i32 {
        if !self.has_device_lease {
            self.denied_port_ops = self.denied_port_ops.saturating_add(1);
            return STATUS_ACCESS_DENIED;
        }
        STATUS_SUCCESS
    }

    /// Handle a direct `#GP` from `in`/`out`, `cli`/`sti`, `rdmsr`, or `mov cr*`.
    /// Under [`IoPortPolicy::HalOnly`], this always terminates **only** this sandbox.
    pub fn handle_privileged_instruction_fault(&mut self, trap_code: u32) -> CrashReport {
        debug_assert!(!self.io_port_policy.allow_trap_emulate());
        self.terminate(
            SandboxTermination::IllegalPrivilegedInstruction,
            trap_code,
            [0; 4],
        )
    }

    /// `KeBugCheck` / `KeBugCheckEx` fail-stop containment.
    pub fn ke_bug_check_ex(
        &mut self,
        code: u32,
        p1: u64,
        p2: u64,
        p3: u64,
        p4: u64,
    ) -> CrashReport {
        self.terminate(SandboxTermination::BugCheck, code, [p1, p2, p3, p4])
    }

    /// Cleanly reclaim sandbox resources and freeze state to [`SandboxState::Terminated`].
    pub fn terminate(
        &mut self,
        reason: SandboxTermination,
        code: u32,
        params: [u64; 4],
    ) -> CrashReport {
        let leaked = self.pool.audit_and_reclaim_all();
        let remaining_devices = self.io.active_device_count();
        let report = CrashReport {
            reason,
            code,
            params,
            last_irql: self.ke.irql,
            leaked_pool_allocs: leaked,
            remaining_devices,
        };
        self.state = SandboxState::Terminated(report);
        report
    }
}
