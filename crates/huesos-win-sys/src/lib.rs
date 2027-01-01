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
//! - **Private HIVE (Phase 2):** per-driver jailed `Zw*Key` /
//!   `Rtl*Registry*` store ([`registry::PrivateHive`]) over a `hive-core`
//!   tree; Windows paths are rebased under the driver's own jail subtree.

#![no_std]
#![forbid(unsafe_code)]

extern crate alloc;

pub mod dxgk;
pub mod hal;
pub mod io;
pub mod ndis;
pub mod pool;
pub mod portcls;
pub mod registry;
pub mod rtl;
pub mod shadow_arena;
pub mod sync_ke;

#[cfg(test)]
mod tests;

use huesos_pe::sys_abi::{
    validate_wdf_bind_info, IoPortPolicy, SandboxMemoryLayout, SyntheticKpcr64, SysLayoutError,
    WdfBindInfoStub, STATUS_ACCESS_DENIED, STATUS_NOT_SUPPORTED, STATUS_SUCCESS,
    WDFLDR_STUB_API_NAMES,
};
use huesos_pe::{PeBackend, PeError, PeImage};

pub use crate::dxgk::{
    DeviceState, DisplayConfig, DisplaySink, DxgkState, KmdodInitData, LoopbackDxgk,
    NullSink as DxgkNullSink, PresentSurface, DXGKDDI_INTERFACE_VERSION,
    DXGK_ESCAPE_QUERY_ADAPTER_INFO, DXGK_ESCAPE_QUERY_DRIVER_INFO, KMDOD_INIT_DATA_SIZE,
    STATUS_DXGK_DEVICE_HUNG, STATUS_DXGK_INVALID_STATE, STATUS_DXGK_NO_OWNERSHIP,
};
pub use crate::hal::{
    BarGrant, BusInterfaceInfo, HalGrant, HalState, HalTransport, JournaledOp, PortGrant,
    ReplayReport, ShadowJournal, ShadowOp, SHADOW_JOURNAL_CAPACITY,
};
use crate::io::IoState;
pub use crate::ndis::{
    FrameRing, NdisAdapterConfig, NdisState, NdisStats, NetStackBridge, PACKET_FILTER_BROADCAST,
    PACKET_FILTER_DIRECTED, PACKET_FILTER_MULTICAST, PACKET_FILTER_PROMISCUOUS,
};
use crate::pool::{LookasideTable, TaggedPool, DEFAULT_POOL_CAPACITY};
pub use crate::portcls::{
    AudioFrameSink, LoopbackPortCls, NullSink as PortClsNullSink, PortClsState, SubdeviceDesc,
    WaveFormat as PortClsWaveFormat, KSSTATE_ACQUIRE, KSSTATE_PAUSE, KSSTATE_RUN, KSSTATE_STOP,
};
pub use crate::registry::{DriverHiveSpec, KeyInfo, PrivateHive, SeedValue};
use crate::rtl::OsVersionInfoW;
pub use crate::shadow_arena::{
    decode_shadow_arena, shadow_arena_len, ShadowArena, ShadowArenaSnapshot,
    SHADOW_ARENA_HEADER_BYTES, SHADOW_ARENA_MAGIC, SHADOW_ARENA_SLOT_BYTES, SHADOW_ARENA_VERSION,
};
use crate::sync_ke::KeState;

/// Origin module for an export resolved by `MmGetSystemRoutineAddress`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExportModule {
    Ntoskrnl,
    Hal,
    Wdfldr,
    Ndis,
    Dxgk,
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
        kind: ExportKind::Function,
        slot_id: 87,
    },
    // Private-HIVE registry jail (Phase 2)
    KernelExportEntry {
        name: "ZwCreateKey",
        module: ExportModule::Ntoskrnl,
        kind: ExportKind::Function,
        slot_id: 88,
    },
    KernelExportEntry {
        name: "ZwOpenKey",
        module: ExportModule::Ntoskrnl,
        kind: ExportKind::Function,
        slot_id: 89,
    },
    KernelExportEntry {
        name: "ZwClose",
        module: ExportModule::Ntoskrnl,
        kind: ExportKind::Function,
        slot_id: 90,
    },
    KernelExportEntry {
        name: "ZwSetValueKey",
        module: ExportModule::Ntoskrnl,
        kind: ExportKind::Function,
        slot_id: 91,
    },
    KernelExportEntry {
        name: "ZwQueryValueKey",
        module: ExportModule::Ntoskrnl,
        kind: ExportKind::Function,
        slot_id: 92,
    },
    KernelExportEntry {
        name: "ZwQueryKey",
        module: ExportModule::Ntoskrnl,
        kind: ExportKind::Function,
        slot_id: 93,
    },
    KernelExportEntry {
        name: "ZwEnumerateKey",
        module: ExportModule::Ntoskrnl,
        kind: ExportKind::Function,
        slot_id: 94,
    },
    KernelExportEntry {
        name: "ZwEnumerateValueKey",
        module: ExportModule::Ntoskrnl,
        kind: ExportKind::Function,
        slot_id: 95,
    },
    KernelExportEntry {
        name: "ZwDeleteKey",
        module: ExportModule::Ntoskrnl,
        kind: ExportKind::Function,
        slot_id: 96,
    },
    KernelExportEntry {
        name: "ZwDeleteValueKey",
        module: ExportModule::Ntoskrnl,
        kind: ExportKind::Function,
        slot_id: 97,
    },
    KernelExportEntry {
        name: "ZwFlushKey",
        module: ExportModule::Ntoskrnl,
        kind: ExportKind::Function,
        slot_id: 98,
    },
    KernelExportEntry {
        name: "ZwLoadKey",
        module: ExportModule::Ntoskrnl,
        kind: ExportKind::Function,
        slot_id: 112,
    },
    KernelExportEntry {
        name: "ZwUnloadKey",
        module: ExportModule::Ntoskrnl,
        kind: ExportKind::Function,
        slot_id: 113,
    },
    KernelExportEntry {
        name: "RtlCreateRegistryKey",
        module: ExportModule::Ntoskrnl,
        kind: ExportKind::Function,
        slot_id: 114,
    },
    KernelExportEntry {
        name: "RtlWriteRegistryValue",
        module: ExportModule::Ntoskrnl,
        kind: ExportKind::Function,
        slot_id: 115,
    },
    KernelExportEntry {
        name: "RtlQueryRegistryValues",
        module: ExportModule::Ntoskrnl,
        kind: ExportKind::Function,
        slot_id: 116,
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
    KernelExportEntry {
        name: "HalGetBusDataByOffset",
        module: ExportModule::Hal,
        kind: ExportKind::Function,
        slot_id: 204,
    },
    KernelExportEntry {
        name: "HalSetBusDataByOffset",
        module: ExportModule::Hal,
        kind: ExportKind::Function,
        slot_id: 205,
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
    // NDIS.SYS (Phase 5 miniport-shim surface; state machine lives in
    // crate::ndis, slot dispatch lands with driver-host-win64)
    KernelExportEntry {
        name: "NdisRegisterMiniportDriver",
        module: ExportModule::Ndis,
        kind: ExportKind::Stub,
        slot_id: 400,
    },
    KernelExportEntry {
        name: "NdisMSetMiniportAttributes",
        module: ExportModule::Ndis,
        kind: ExportKind::Stub,
        slot_id: 401,
    },
    KernelExportEntry {
        name: "NdisMIndicateReceiveNetBufferLists",
        module: ExportModule::Ndis,
        kind: ExportKind::Stub,
        slot_id: 402,
    },
    KernelExportEntry {
        name: "NdisMSendNetBufferListsComplete",
        module: ExportModule::Ndis,
        kind: ExportKind::Stub,
        slot_id: 403,
    },
    KernelExportEntry {
        name: "NdisAllocateNetBufferListPool",
        module: ExportModule::Ndis,
        kind: ExportKind::Stub,
        slot_id: 404,
    },
    KernelExportEntry {
        name: "NdisFreeNetBufferListPool",
        module: ExportModule::Ndis,
        kind: ExportKind::Stub,
        slot_id: 405,
    },
    // DXGK.SYS (Phase 6 GPU display class-stack shim surface; state
    // machine lives in crate::dxgk, slot dispatch lands with
    // driver-host-win64). The clean-room test miniport imports these
    // through dxgkrnl.sys and the shim drives the device lifecycle.
    KernelExportEntry {
        name: "DxgkInitializeDisplayOnlyDriver",
        module: ExportModule::Dxgk,
        kind: ExportKind::Stub,
        slot_id: 500,
    },
    KernelExportEntry {
        name: "DxgkCbAcquirePostDisplayOwnership",
        module: ExportModule::Dxgk,
        kind: ExportKind::Stub,
        slot_id: 501,
    },
    KernelExportEntry {
        name: "DxgkCbPresentDisplayOnly",
        module: ExportModule::Dxgk,
        kind: ExportKind::Stub,
        slot_id: 502,
    },
    KernelExportEntry {
        name: "DxgkDdiPresentDisplayOnly",
        module: ExportModule::Dxgk,
        kind: ExportKind::Stub,
        slot_id: 503,
    },
    KernelExportEntry {
        name: "DxgkDdiEscape",
        module: ExportModule::Dxgk,
        kind: ExportKind::Stub,
        slot_id: 504,
    },
    KernelExportEntry {
        name: "DxgkDdiCheckConfig",
        module: ExportModule::Dxgk,
        kind: ExportKind::Stub,
        slot_id: 505,
    },
    KernelExportEntry {
        name: "DxgkDdiApplyConfig",
        module: ExportModule::Dxgk,
        kind: ExportKind::Stub,
        slot_id: 506,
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
    /// Registry key handles still open in the private HIVE at teardown (Phase 2).
    pub open_registry_handles: usize,
    /// MSI vectors still allocated in the hal shim at teardown (Phase 3).
    pub open_msi_vectors: usize,
    /// ShadowProxy journal ops retained at teardown, still extractable via
    /// `hal_take_shadow_journal` for crash recovery replay (Phase 4).
    pub shadow_journal_ops: usize,
    /// Frames still queued in the NDIS TX ring at teardown (Phase 5).
    pub pending_tx_frames: usize,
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
    /// Per-driver private HIVE jail (`Zw*Key`/`Rtl*Registry*` backing store).
    /// `None` until the host generates/attaches it in Phase 2.
    pub private_hive: Option<PrivateHive>,
    /// `hal.sys` lease-grant policy state (Phase 3). Empty until the host
    /// attaches a `DeviceLease`-backed [`HalGrant`].
    pub hal: HalState,
    /// `ndis.sys` miniport adapter state (Phase 5). Defaults to a synthetic
    /// 1 Gbps Ethernet adapter until the host attaches real config.
    pub ndis: NdisState,
    /// `dxgkrnl.sys` display miniport shim state (Phase 6 GPU). Defaults
    /// to a loopback display-only device until the host attaches the
    /// present-queue bridge.
    pub dxgk: LoopbackDxgk,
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
            private_hive: None,
            hal: HalState::new(),
            ndis: NdisState::default(),
            dxgk: LoopbackDxgk::new(DxgkNullSink::default()),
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
        if !self.hal.has_active_grant() && !self.has_device_lease {
            self.denied_port_ops = self.denied_port_ops.saturating_add(1);
            return STATUS_ACCESS_DENIED;
        }
        STATUS_SUCCESS
    }

    // ---- Phase 3: hal.sys shim on DeviceLease grants ----

    /// Attach the host's `DeviceLease`-backed grant (also marks `has_device_lease`).
    pub fn attach_hal_grant(&mut self, grant: HalGrant) -> Result<(), i32> {
        self.hal.attach_grant(grant)?;
        self.has_device_lease = true;
        Ok(())
    }

    pub fn hal_read_port_u8(&mut self, port: u16, t: &mut impl HalTransport) -> Result<u8, i32> {
        let out = self.hal.read_port_u8(port, t);
        if out.is_err() {
            self.denied_port_ops = self.denied_port_ops.saturating_add(1);
        }
        out
    }

    pub fn hal_write_port_u8(
        &mut self,
        port: u16,
        value: u8,
        t: &mut impl HalTransport,
    ) -> Result<(), i32> {
        let out = self.hal.write_port_u8(port, value, t);
        if out.is_err() {
            self.denied_port_ops = self.denied_port_ops.saturating_add(1);
        }
        out
    }

    pub fn hal_read_bar(
        &mut self,
        bar_index: u8,
        offset: u64,
        size: u8,
        t: &mut impl HalTransport,
    ) -> Result<u32, i32> {
        self.hal.read_bar(bar_index, offset, size, t)
    }

    pub fn hal_write_bar(
        &mut self,
        bar_index: u8,
        offset: u64,
        size: u8,
        value: u32,
        t: &mut impl HalTransport,
    ) -> Result<(), i32> {
        self.hal.write_bar(bar_index, offset, size, value, t)
    }

    pub fn hal_config_read(
        &mut self,
        offset: u16,
        size: u8,
        t: &mut impl HalTransport,
    ) -> Result<u32, i32> {
        self.hal.config_read(offset, size, t)
    }

    pub fn hal_config_write(
        &mut self,
        offset: u16,
        size: u8,
        value: u32,
        t: &mut impl HalTransport,
    ) -> Result<(), i32> {
        self.hal.config_write(offset, size, value, t)
    }

    pub fn hal_query_bus_interface(&self) -> Option<BusInterfaceInfo> {
        self.hal.query_bus_interface()
    }

    pub fn hal_alloc_msi(&mut self, count: u16) -> Result<u16, i32> {
        self.hal.alloc_msi(count)
    }

    pub fn hal_program_msi(
        &mut self,
        vector_index: u16,
        address: u64,
        data: u32,
        t: &mut impl HalTransport,
    ) -> Result<(), i32> {
        self.hal.program_msi(vector_index, address, data, t)
    }

    /// Revoke the lease through the hal shim (clears Bus Master in config
    /// space). Called on sandbox teardown so a crashed driver stops DMA.
    pub fn hal_revoke(&mut self, t: &mut impl HalTransport) -> i32 {
        let code = self.hal.revoke(t);
        if code == STATUS_SUCCESS {
            self.has_device_lease = false;
        }
        code
    }

    /// Enable the ShadowProxy configuration-op journal (Phase 4). While
    /// enabled, every grant-checked hal write is journaled for crash
    /// recovery replay; denied accesses never enter the log.
    pub fn hal_enable_shadow(&mut self, capacity: usize) {
        self.hal.enable_shadow(capacity);
    }

    /// Live the journal in a caller-owned arena instead (guest: the
    /// VMO mapped at the journal VA, zero-copy). Returns `false` when
    /// the slice is too small.
    pub fn hal_enable_shadow_arena(&mut self, arena: &'static mut [u8]) -> bool {
        self.hal.enable_shadow_arena(arena)
    }

    /// `(total, bar_writes, net_ops)` committed-entry counts for the
    /// bugcheck report, computed in place on either backend.
    pub fn hal_shadow_stats(&self) -> (usize, usize, usize) {
        self.hal.shadow_stats()
    }

    /// Number of ops retained in the shadow journal (0 when disabled).
    pub fn hal_shadow_len(&self) -> usize {
        self.hal.shadow_ops_len()
    }

    /// Extract the shadow journal so the host can replay it onto a fresh
    /// instance after this sandbox crashes (Nooks-style recovery). The
    /// journal also remains extractable after `terminate()`.
    pub fn hal_take_shadow_journal(&mut self) -> Option<ShadowJournal> {
        self.hal.take_shadow_journal()
    }

    /// NDIS OID query against the adapter state (Phase 5). Queries are
    /// never journaled.
    pub fn ndis_oid_query(&mut self, oid: u32, out: &mut [u8]) -> Result<usize, i32> {
        self.ndis.oid_query(oid, out)
    }

    /// NDIS OID set. Accepted configuration changes (packet filter,
    /// multicast list, current MAC, maximum frame size) are journaled
    /// into the ShadowProxy log for crash replay; rejected sets are not.
    pub fn ndis_oid_set(&mut self, oid: u32, data: &[u8]) -> Result<(), i32> {
        let result = self.ndis.oid_set(oid, data);
        if result.is_ok() {
            match oid {
                crate::ndis::OID_GEN_CURRENT_PACKET_FILTER => {
                    let filter = self.ndis.packet_filter();
                    self.hal
                        .record_class_op(ShadowOp::NetSetPacketFilter { filter });
                }
                crate::ndis::OID_GEN_MAXIMUM_FRAME_SIZE => {
                    let max_frame_size = self.ndis.config().max_frame_size;
                    self.hal
                        .record_class_op(ShadowOp::NetSetMtu { max_frame_size });
                }
                crate::ndis::OID_802_3_CURRENT_ADDRESS => {
                    let mac = self.ndis.current_mac();
                    self.hal.record_class_op(ShadowOp::NetSetMac { mac });
                }
                crate::ndis::OID_802_3_MULTICAST_LIST => {
                    let op = self.ndis.multicast_op();
                    self.hal.record_class_op(op);
                }
                crate::ndis::OID_802_11_SSID => {
                    let (ssid_len, ssid) = self.ndis.wifi_ssid();
                    self.hal
                        .record_class_op(ShadowOp::WifiSetSsid { ssid_len, ssid });
                }
                _ => {}
            }
        }
        result
    }

    /// Record a completed KMDF function-table bind (wdfldr fixture
    /// path) into the ShadowProxy journal for audit.
    pub fn record_wdf_bound(&mut self, func_count: u32) {
        self.hal.record_class_op(ShadowOp::WdfBound { func_count });
    }

    /// Record a link-state change and journal it for crash replay.
    pub fn ndis_set_link(&mut self, up: bool) {
        self.ndis.set_link(up);
        self.hal.record_class_op(ShadowOp::NetSetLink { up });
    }

    /// Halt the NDIS adapter (miniport unload/teardown path).
    pub fn ndis_halt(&mut self) {
        self.ndis.halt();
    }

    /// Queue one Ethernet frame from the miniport into the TX ring.
    pub fn ndis_send_frame(&mut self, frame: &[u8]) -> Result<(), i32> {
        self.ndis.send_frame(frame)
    }

    /// Indicate one received frame from the host side; `Ok(true)` when the
    /// packet filter accepted it into the RX ring.
    pub fn ndis_receive_frame(&mut self, frame: &[u8]) -> Result<bool, i32> {
        self.ndis.receive_frame(frame)
    }

    /// Dequeue one received frame for the miniport.
    pub fn ndis_poll_rx(&mut self, out: &mut alloc::vec::Vec<u8>) -> Option<usize> {
        self.ndis.poll_rx(out)
    }

    /// Move frames between the shim rings and the host stack bridge.
    pub fn ndis_pump(&mut self, bridge: &mut impl NetStackBridge) {
        self.ndis.pump(bridge);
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

    // ---- Phase 2: private-HIVE registry jail (delegates to `PrivateHive`) ----

    /// Generate and attach this sandbox's private HIVE (one per sandbox).
    pub fn attach_private_hive(&mut self, spec: DriverHiveSpec) -> Result<(), i32> {
        if self.private_hive.is_some() {
            self.denied_port_ops = self.denied_port_ops.saturating_add(1);
            return Err(STATUS_ACCESS_DENIED);
        }
        self.private_hive = Some(PrivateHive::generate(spec)?);
        Ok(())
    }

    /// Attach a private HIVE previously serialized with `to_hcr_bytes`.
    pub fn attach_private_hive_hcr(&mut self, bytes: &[u8]) -> Result<(), i32> {
        if self.private_hive.is_some() {
            return Err(STATUS_ACCESS_DENIED);
        }
        self.private_hive = Some(PrivateHive::from_hcr_bytes(bytes)?);
        Ok(())
    }

    fn hive_mut(&mut self) -> Result<&mut PrivateHive, i32> {
        self.private_hive.as_mut().ok_or(STATUS_NOT_SUPPORTED)
    }

    pub fn zw_open_key(
        &mut self,
        root_handle: Option<u64>,
        path: &str,
        desired_access: u32,
    ) -> Result<u64, i32> {
        self.hive_mut()?
            .zw_open_key(root_handle, path, desired_access)
    }

    pub fn zw_create_key(
        &mut self,
        root_handle: Option<u64>,
        path: &str,
        desired_access: u32,
    ) -> Result<(u64, u32), i32> {
        self.hive_mut()?
            .zw_create_key(root_handle, path, desired_access)
    }

    pub fn zw_close_key(&mut self, handle: u64) -> i32 {
        match self.hive_mut() {
            Ok(h) => h.zw_close_key(handle),
            Err(code) => code,
        }
    }

    pub fn zw_set_value_key(&mut self, handle: u64, name: &str, reg_type: u32, data: &[u8]) -> i32 {
        match self.hive_mut() {
            Ok(h) => h.zw_set_value_key(handle, name, reg_type, data),
            Err(code) => code,
        }
    }

    pub fn zw_query_value_key(
        &mut self,
        handle: u64,
        name: &str,
    ) -> Result<(u32, alloc::vec::Vec<u8>), i32> {
        self.hive_mut()?.zw_query_value_key(handle, name)
    }

    pub fn zw_query_key(&mut self, handle: u64) -> Result<KeyInfo, i32> {
        self.hive_mut()?.zw_query_key(handle)
    }

    pub fn zw_enumerate_key(
        &mut self,
        handle: u64,
        index: usize,
    ) -> Result<alloc::string::String, i32> {
        self.hive_mut()?.zw_enumerate_key(handle, index)
    }

    pub fn zw_enumerate_value_key(
        &mut self,
        handle: u64,
        index: usize,
    ) -> Result<(alloc::string::String, u32, alloc::vec::Vec<u8>), i32> {
        self.hive_mut()?.zw_enumerate_value_key(handle, index)
    }

    pub fn zw_delete_value_key(&mut self, handle: u64, name: &str) -> i32 {
        match self.hive_mut() {
            Ok(h) => h.zw_delete_value_key(handle, name),
            Err(code) => code,
        }
    }

    pub fn zw_delete_key(&mut self, handle: u64) -> i32 {
        match self.hive_mut() {
            Ok(h) => h.zw_delete_key(handle),
            Err(code) => code,
        }
    }

    pub fn zw_flush_key(&mut self, handle: u64) -> i32 {
        match self.hive_mut() {
            Ok(h) => h.zw_flush_key(handle),
            Err(code) => code,
        }
    }

    pub fn zw_load_key(&mut self, target_path: &str, hive_bytes: &[u8]) -> i32 {
        match self.hive_mut() {
            Ok(h) => h.zw_load_key(target_path, hive_bytes),
            Err(code) => code,
        }
    }

    pub fn zw_unload_key(&mut self, target_path: &str) -> i32 {
        match self.hive_mut() {
            Ok(h) => h.zw_unload_key(target_path),
            Err(code) => code,
        }
    }

    pub fn io_open_device_registry_key(&mut self, desired_access: u32) -> Result<u64, i32> {
        self.hive_mut()?.io_open_device_registry_key(desired_access)
    }

    pub fn rtl_create_registry_key(&mut self, handle: u64, subkey_path: &str) -> i32 {
        match self.hive_mut() {
            Ok(h) => h.rtl_create_registry_key(handle, subkey_path),
            Err(code) => code,
        }
    }

    pub fn rtl_write_registry_value(
        &mut self,
        handle: u64,
        subkey_path: &str,
        name: &str,
        reg_type: u32,
        data: &[u8],
    ) -> i32 {
        match self.hive_mut() {
            Ok(h) => h.rtl_write_registry_value(handle, subkey_path, name, reg_type, data),
            Err(code) => code,
        }
    }

    pub fn rtl_query_registry_value(
        &mut self,
        handle: u64,
        subkey_path: &str,
        name: &str,
    ) -> Result<(u32, alloc::vec::Vec<u8>), i32> {
        self.hive_mut()?
            .rtl_query_registry_value(handle, subkey_path, name)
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
        let open_registry_handles = self
            .private_hive
            .as_mut()
            .map(|h| h.close_all_handles())
            .unwrap_or(0);
        let open_msi_vectors = self.hal.force_revoke_local();
        // The shadow journal intentionally survives teardown: the host
        // extracts it after recording the crash and replays it onto the
        // fresh instance's transport (Phase 4 recovery path).
        let shadow_journal_ops = self.hal.shadow_ops_len();
        let pending_tx_frames = self.ndis.tx_len();
        self.has_device_lease = false;
        let report = CrashReport {
            reason,
            code,
            params,
            last_irql: self.ke.irql,
            leaked_pool_allocs: leaked,
            remaining_devices,
            open_registry_handles,
            open_msi_vectors,
            shadow_journal_ops,
            pending_tx_frames,
        };
        self.state = SandboxState::Terminated(report);
        report
    }
}
