//! Pure (host-testable) core of `driver-host-win64`: sandbox memory layout
//! constants, the shim thunk-slot contract, and the hand-assembled synthetic
//! PE32+ kernel driver used to prove the loader end to end.
//!
//! The synthetic driver is emitted byte by byte by [`build_synthetic_pe`]:
//! a minimal `Subsystem = 1` (native/kernel-driver) image whose `DriverEntry`
//! calls seven shim imports through a real IAT — pool allocation, a HAL BAR
//! write/read round-trip (loopback fake, or the real e1000e BAR0 when the
//! host runs bridged), and an NDIS ARP-probe send/receive (loopback echo,
//! or a genuine ARP reply from net-service over the real uplink) — and
//! finishes with a graceful `KeBugCheckEx` so the
//! guest shim can extract the ShadowProxy journal before the guest process
//! exits. The [`SyntheticScenario::HardFault`] variant instead dereferences
//! an unmapped address on entry, proving a hard fault kills only the guest.
//!
//! Layout mirrors `huesos-win-sys`'s day-1 PKRU domain plan: driver image at
//! `0x0040_0000_0000`, shim region above it, KPCR and private-HIVE regions
//! after that. The base sits above the guest ELF ASLR window
//! (`MAIN_ASLR_BASE` 0x1_0000_0000 + up to 4 GiB): the original
//! 0x10_0000_0000 base collided with the guest's own image, so SPECIFIC
//! maps failed with Busy. The host maps the image, a pool scratch window, the shared
//! guest-info page, and a driver-object page inside those regions in the
//! guest VMAR. WRPKRU marking is reserved (Phase 3b); v1 relies on the
//! per-process VMAR isolation itself.

#![no_std]

extern crate alloc;

use alloc::vec;
use alloc::vec::Vec;

/// Preferred (and actual) load base of the synthetic driver image.
pub const DRIVER_BASE: u64 = 0x0040_0000_0000;
/// Length of the driver PKRU domain region.
pub const DRIVER_REGION_LEN: u64 = 0x0010_0000;
/// Base of the shim PKRU domain region (shared pages live here).
pub const SHIM_BASE: u64 = 0x0040_0100_0000;
/// Length of the shim PKRU domain region.
pub const SHIM_REGION_LEN: u64 = 0x0080_0000;
/// Base of the synthetic KPCR region.
pub const KPCR_BASE: u64 = 0x0040_0200_0000;
/// Base of the private-HIVE region.
pub const PRIVATE_HIVE_BASE: u64 = 0x0040_0300_0000;

/// Shared guest-info page VA (guest writes its thunk table here).
pub const INFO_VA: u64 = SHIM_BASE + 0x1_0000;
/// Driver-object / registry-path scratch page VA.
pub const OBJ_VA: u64 = SHIM_BASE + 0x2_0000;
/// Zero-copy ShadowProxy journal arena VA (guest-mapped VMO, shim
/// PKRU domain): the journal's only home in the guest, so committed
/// entries survive a hard `#PF` for the parent to replay.
pub const JOURNAL_VA: u64 = SHIM_BASE + 0x3_0000;
/// Pool scratch window VA: `PoolPtr` offsets map to `POOL_VA + offset`.
pub const POOL_VA: u64 = DRIVER_BASE + 0x8_0000;
/// Length of the pool scratch window mapped in the guest.
pub const POOL_WINDOW_LEN: u64 = 0x1_0000;

/// Magic written by the guest at `INFO_VA` once its thunk table is ready.
pub const GUEST_INFO_MAGIC: u64 = 0x4745_5354_5749_4E36;
/// Offset of the ready flag (u32) inside the guest-info page.
pub const INFO_READY_OFFSET: usize = 8;
/// Offset of thunk slot 0 (u64 array) inside the guest-info page.
pub const INFO_THUNKS_OFFSET: usize = 16;

/// Number of shim thunk slots every guest must publish (v1 slots
/// `0..=6` are the synthetic driver's surface; `7..=12` were added with
/// the bundle-host mode for miniport-shaped drivers; `14..=17` are
/// the Phase 6 portcls audio surface; `18..=22` are the Phase 6 GPU
/// DXGK display-only surface).
pub const THUNK_COUNT: usize = 23;
/// Thunk slot: `ExAllocatePool2(flags, size, tag) -> VA`.
pub const SLOT_EX_ALLOCATE_POOL2: usize = 0;
/// Thunk slot: `ExFreePool(ptr)`.
pub const SLOT_EX_FREE_POOL: usize = 1;
/// Thunk slot: `KeBugCheckEx(code, p1, p2, p3, p4)` (never returns).
pub const SLOT_KE_BUGCHECK_EX: usize = 2;
/// Thunk slot: `HalWriteBarU8(bar_index, offset, value) -> NTSTATUS`.
pub const SLOT_HAL_WRITE_BAR_U8: usize = 3;
/// Thunk slot: `HalReadBarU8(bar_index, offset) -> u32`.
pub const SLOT_HAL_READ_BAR_U8: usize = 4;
/// Thunk slot: `NdisSendFrame(ptr, len) -> NTSTATUS` (whole-frame shim API).
pub const SLOT_NDIS_SEND_FRAME: usize = 5;
/// Thunk slot: `NdisReceiveFrame(ptr, cap) -> len` (whole-frame shim API).
pub const SLOT_NDIS_RECEIVE_FRAME: usize = 6;
/// Thunk slot: `NdisMRegisterMiniportDriver(obj, reg_path, traits)` —
/// records the traits and synchronously calls back `initialize_ex`.
pub const SLOT_NDIS_REGISTER_MINIPORT: usize = 7;
/// Thunk slot: `NdisOidRequest(adapter, oid, out_ptr, out_cap) -> len|status`.
pub const SLOT_NDIS_OID_REQUEST: usize = 8;
/// Thunk slot: `NdisOidSet(adapter, oid, ptr, len) -> NTSTATUS`.
pub const SLOT_NDIS_OID_SET: usize = 9;
/// Thunk slot: `MmMapIoSpace(phys, len) -> VA` — returns the guest's
/// real BAR window VA (physical argument ignored by the shim, v1).
pub const SLOT_MM_MAP_IO_SPACE: usize = 10;
/// Thunk slot: `KeStallExecutionProcessor(microseconds)`.
pub const SLOT_KE_STALL_EXECUTION_PROCESSOR: usize = 11;
/// Thunk slot: `RtlQueryRegistryValue(path, name, out_ptr, out_cap) -> NTSTATUS`
/// (ASCIIZ shim strings; reads the guest private HIVE).
pub const SLOT_RTL_QUERY_REGISTRY_VALUE: usize = 12;

/// `WdfVersionBind(bind_info_ptr) -> NTSTATUS` (wdfldr.sys): fills the
/// guest-supplied KMDF-shaped function table with jail-local stub
/// entry points and journals the bind (ShadowProxy audit op).
pub const SLOT_WDF_VERSION_BIND: usize = 13;
/// `PcRegisterSubdevice(desc_ptr) -> NTSTATUS` (portcls.sys, Phase 6):
/// commits the pin format from a [`PcSubdeviceDesc`] in guest memory.
pub const SLOT_PC_REGISTER_SUBDEVICE: usize = 14;
/// `PcPinSetState(state) -> NTSTATUS` (portcls.sys): KS pin state
/// transition (STOP=0, PAUSE=1, RUN=2, ACQUIRE=3).
pub const SLOT_PC_SET_STATE: usize = 15;
/// `PcWriteFrames(ptr, frames) -> frames_consumed | NTSTATUS`
/// (portcls.sys): streams interleaved s16 PCM frames into the
/// audio-service HARB ring the guest maps at [`AUDIO_RING_VA`].
pub const SLOT_PC_WRITE_FRAMES: usize = 16;
/// `PcSetVolume(pct_x10, mute) -> NTSTATUS` (portcls.sys).
pub const SLOT_PC_SET_VOLUME: usize = 17;

/// `DxgkInitializeDisplayOnlyDriver(obj, reg_path, init_data) -> NTSTATUS`
/// (dxgkrnl.sys, Phase 6 GPU / HUEKRNL 6a). Reads the `KmdodInitData`
/// function-pointer table from guest memory, validates it, then drives
/// the device lifecycle: invokes the miniport's `AddDevice` then
/// `StartDevice` callbacks synchronously (mirrors
/// `NdisMRegisterMiniportDriver` → `initialize_ex`).
pub const SLOT_DXGK_INITIALIZE_DISPLAY_ONLY: usize = 18;
/// `DxgkCbAcquirePostDisplayOwnership(device, surface_desc) -> NTSTATUS`
/// (dxgkrnl.sys): the shim grants the miniport the GOP framebuffer.
/// Journals `DisplayAcquireOwnership`.
pub const SLOT_DXGK_ACQUIRE_POST_DISPLAY_OWNERSHIP: usize = 19;
/// `DxgkDdiPresentDisplayOnly(device, surface_desc) -> NTSTATUS`
/// (dxgkrnl.sys): the shim invokes the miniport's present callback
/// (the MMIO flip), then accepts + journals the present through the
/// display sink.
pub const SLOT_DXGK_PRESENT_DISPLAY_ONLY: usize = 20;
/// `DxgkDdiEscape(device, code, data) -> NTSTATUS` (dxgkrnl.sys):
/// allowlist-filtered escape; the miniport callback is invoked only
/// for accepted codes.
pub const SLOT_DXGK_ESCAPE: usize = 21;
/// `DxgkDdiApplyConfig(device, config_desc) -> NTSTATUS`
/// (dxgkrnl.sys): commits a display config snapshot. Journals
/// `DisplayCommitConfig`.
pub const SLOT_DXGK_APPLY_CONFIG: usize = 22;

/// Guest-mapped display present-queue VA (the huekrnl present-queue
/// VMO ring; loopback-parent-created in tests without the bridge).
pub const DISPLAY_PRESENT_RING_VA: u64 = SHIM_BASE + 0x50_0000;

/// Shim-layout `KmdodInitData` for `DxgkInitializeDisplayOnlyDriver`,
/// read by the thunk from guest memory. Mirrors the `dxgk.rs` struct
/// layout exactly (the guest fills it; the shim validates the version
/// and records the callback VAs).
#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct KmdodInitDataHost {
    pub version: u32,
    pub _pad: u32,
    pub add_device: usize,
    pub start_device: usize,
    pub stop_device: usize,
    pub remove_device: usize,
    pub present_display_only: usize,
    pub escape: usize,
    pub query_interface: usize,
    pub query_adapter_info: usize,
    pub unload: usize,
    pub is_supported_vidpn: usize,
    pub commit_vidpn: usize,
    pub set_vidpn_source_address: usize,
}

/// Shim-layout `PresentSurface` for `DxgkDdiPresentDisplayOnly`,
/// read by the thunk from guest memory.
#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct PresentSurfaceHost {
    pub surface_id: u64,
    pub width: u32,
    pub height: u32,
    pub stride: u32,
    pub _pad: u32,
    pub config_stamp: u64,
}

/// Shim-layout `DisplayConfig` for `DxgkDdiApplyConfig`, read by the
/// thunk from guest memory.
#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct DisplayConfigHost {
    pub width: u32,
    pub height: u32,
    pub refresh_hz: u32,
    pub config_stamp: u64,
    pub plane_count: u8,
    pub _pad: [u8; 7],
}

/// Guest-mapped audio ring VA (HARB VMO shared with audio-service;
/// loopback-parent-created in tests without the bridge).
pub const AUDIO_RING_VA: u64 = SHIM_BASE + 0x40_0000;

/// Shim-layout subdevice descriptor for `PcRegisterSubdevice`,
/// read by the thunk from guest memory (24 bytes).
#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct PcSubdeviceDesc {
    /// `sizeof(PcSubdeviceDesc)` as built by the driver (sanity field).
    pub size: u32,
    pub pin_id: u32,
    pub sample_rate_hz: u32,
    pub channels: u8,
    pub bits_per_sample: u8,
    pub valid_bits: u8,
    pub reserved: [u8; 5],
}

/// Bugcheck code the bundle test miniport raises on its happy path.
pub const TEST_DRV_HAPPY_CODE: u32 = 0xE100_0010;
/// Bugcheck code for any failed mid-driver check in the test miniport.
pub const TEST_DRV_FAIL_CODE: u32 = 0xE100_0011;

/// Clean-room KMDF-shaped Wi-Fi fixture happy bugcheck
/// (`0xE200_0010`, p1=0xAB) / fail (`0xE200_0011`, p1=stage).
pub const WIFI_TEST_DRV_HAPPY_CODE: u32 = 0xE200_0010;
pub const WIFI_TEST_DRV_FAIL_CODE: u32 = 0xE200_0011;

/// Miniport registration traits block (shim layout, read by the
/// `NdisMRegisterMiniportDriver` thunk from guest memory). Function
/// fields are guest VAs of `extern "system"` callbacks with the shim
/// signatures documented on the thunk slots.
#[repr(C)]
pub struct MiniportTraits {
    /// `sizeof(MiniportTraits)` as the driver built it (sanity field).
    pub size: u32,
    pub driver_context: usize,
    /// `fn(adapter_handle: usize, driver_context: usize, registry_path: usize) -> i32`
    pub initialize_ex: usize,
    /// `fn(adapter_handle: usize) -> ()` (recorded; not invoked in v1).
    pub halt: usize,
}

/// Bugcheck code the synthetic driver raises on the happy path.
pub const HAPPY_BUGCHECK_CODE: u32 = 0xE100_0001;
/// Bugcheck code for any failed mid-driver check.
pub const FAIL_BUGCHECK_CODE: u32 = 0xE100_0002;
/// Pool tag used by the synthetic driver (`"winT"` little-endian).
pub const SYNTHETIC_POOL_TAG: u32 = 0x546E_6977;
/// Marker byte the synthetic driver writes/reads through pool and BAR.
pub const SYNTHETIC_MARKER: u8 = 0xAB;
/// BAR offset the synthetic driver exercises: e1000e `RAL0` (receive
/// address low register 0), a plain read/write register whose byte 0
/// round-trips a written marker without side effects. (The original
/// `0x10` was the loopback fake's scratch; on real e1000e hardware that
/// offset is `EERD`, an EEPROM command register that must not be poked.)
pub const SYNTHETIC_BAR_OFFSET: usize = 0x5400;
/// Ethernet frame length used by the synthetic driver (ARP probe/reply).
pub const SYNTHETIC_FRAME_LEN: usize = 42;
/// Receive buffer capacity in the synthetic driver's `.data`.
pub const SYNTHETIC_RX_CAPACITY: usize = 256;
/// RVA of the `PcSubdeviceDesc` in the synthetic driver's `.data`
/// (RX buffer occupies the first 256 B; desc lives right after).
pub const PC_DESC_RVA: u32 = DATA_RVA + 0x100;

/// Which synthetic driver image to emit.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SyntheticScenario {
    /// Full happy path ending in a graceful `KeBugCheckEx`.
    Bugcheck,
    /// Dereferences an unmapped VA immediately (hard `#PF` containment).
    HardFault,
}

/// A generated synthetic `.sys`-shaped PE32+ image.
#[derive(Debug, Clone)]
pub struct SyntheticPe {
    /// Complete PE32+ file bytes.
    pub bytes: Vec<u8>,
    /// `AddressOfEntryPoint` (`DriverEntry` RVA inside `.text`).
    pub entry_rva: u32,
}

const NTOS_DLL: &str = "ntoskrnl.exe";
const HAL_DLL: &str = "hal.dll";
const NDIS_DLL: &str = "ndis.sys";
const PORTCLS_DLL: &str = "portcls.sys";
// DLL name for the clean-room display-only test miniport (see
// `DXGK_SYMBOLS` above); the synthetic NDIS PE builder does not import it.
#[allow(dead_code)]
const DXGK_DLL: &str = "dxgkrnl.sys";

const NTOS_SYMBOLS: [&str; 3] = ["ExAllocatePool2", "ExFreePool", "KeBugCheckEx"];
const HAL_SYMBOLS: [&str; 2] = ["HalWriteBarU8", "HalReadBarU8"];
const NDIS_SYMBOLS: [&str; 2] = ["NdisSendFrame", "NdisReceiveFrame"];
const PORTCLS_SYMBOLS: [&str; 4] = [
    "PcRegisterSubdevice",
    "PcPinSetState",
    "PcWriteFrames",
    "PcSetVolume",
];
// DXGK symbols for the clean-room display-only test miniport
// (`tools/test-drivers/huesos-test-drv-dxgk/`), which imports these
// via its own `.def` file built through `build_win64_test_bundle`.
// The synthetic NDIS PE builder does not import from dxgkrnl.
#[allow(dead_code)]
const DXGK_SYMBOLS: [&str; 5] = [
    "DxgkInitializeDisplayOnlyDriver",
    "DxgkCbAcquirePostDisplayOwnership",
    "DxgkDdiPresentDisplayOnly",
    "DxgkDdiEscape",
    "DxgkDdiApplyConfig",
];

/// Shim DLL match by base name (extension-insensitive, case-insensitive):
/// kernel images appear as `ntoskrnl.exe`/`ntoskrnl.dll`, miniport
/// stacks as `ndis.sys`/`ndis.dll` depending on the linker that built
/// the bundle; the shim resolves both spellings.
fn dll_is(dll: &str, base: &str) -> bool {
    let stem = dll.rsplit('.').next().unwrap_or(dll);
    let stem = if dll.contains('.') {
        &dll[..dll.len() - stem.len() - 1]
    } else {
        dll
    };
    stem.eq_ignore_ascii_case(base)
}

/// Resolve one `(dll, symbol)` import to its guest thunk slot, if the
/// shim surface implements it. Case-insensitive like the real loader.
pub fn thunk_slot_for(dll: &str, symbol: &str) -> Option<usize> {
    if dll_is(dll, "ntoskrnl") {
        match symbol {
            s if s.eq_ignore_ascii_case("ExAllocatePool2") => Some(SLOT_EX_ALLOCATE_POOL2),
            s if s.eq_ignore_ascii_case("ExFreePool") => Some(SLOT_EX_FREE_POOL),
            s if s.eq_ignore_ascii_case("KeBugCheckEx") => Some(SLOT_KE_BUGCHECK_EX),
            s if s.eq_ignore_ascii_case("KeStallExecutionProcessor") => {
                Some(SLOT_KE_STALL_EXECUTION_PROCESSOR)
            }
            s if s.eq_ignore_ascii_case("RtlQueryRegistryValue") => {
                Some(SLOT_RTL_QUERY_REGISTRY_VALUE)
            }
            s if s.eq_ignore_ascii_case("MmMapIoSpace") => Some(SLOT_MM_MAP_IO_SPACE),
            _ => None,
        }
    } else if dll_is(dll, "hal") {
        match symbol {
            s if s.eq_ignore_ascii_case("HalWriteBarU8") => Some(SLOT_HAL_WRITE_BAR_U8),
            s if s.eq_ignore_ascii_case("HalReadBarU8") => Some(SLOT_HAL_READ_BAR_U8),
            _ => None,
        }
    } else if dll_is(dll, "ndis") {
        match symbol {
            s if s.eq_ignore_ascii_case("NdisSendFrame") => Some(SLOT_NDIS_SEND_FRAME),
            s if s.eq_ignore_ascii_case("NdisReceiveFrame") => Some(SLOT_NDIS_RECEIVE_FRAME),
            s if s.eq_ignore_ascii_case("NdisMRegisterMiniportDriver") => {
                Some(SLOT_NDIS_REGISTER_MINIPORT)
            }
            s if s.eq_ignore_ascii_case("NdisOidRequest") => Some(SLOT_NDIS_OID_REQUEST),
            s if s.eq_ignore_ascii_case("NdisOidSet") => Some(SLOT_NDIS_OID_SET),
            _ => None,
        }
    } else if dll_is(dll, "portcls") {
        match symbol {
            s if s.eq_ignore_ascii_case("PcRegisterSubdevice") => Some(SLOT_PC_REGISTER_SUBDEVICE),
            s if s.eq_ignore_ascii_case("PcPinSetState") => Some(SLOT_PC_SET_STATE),
            s if s.eq_ignore_ascii_case("PcWriteFrames") => Some(SLOT_PC_WRITE_FRAMES),
            s if s.eq_ignore_ascii_case("PcSetVolume") => Some(SLOT_PC_SET_VOLUME),
            _ => None,
        }
    } else if dll_is(dll, "wdfldr") {
        match symbol {
            s if s.eq_ignore_ascii_case("WdfVersionBind") => Some(SLOT_WDF_VERSION_BIND),
            _ => None,
        }
    } else if dll_is(dll, "dxgkrnl") {
        match symbol {
            s if s.eq_ignore_ascii_case("DxgkInitializeDisplayOnlyDriver") => {
                Some(SLOT_DXGK_INITIALIZE_DISPLAY_ONLY)
            }
            s if s.eq_ignore_ascii_case("DxgkCbAcquirePostDisplayOwnership") => {
                Some(SLOT_DXGK_ACQUIRE_POST_DISPLAY_OWNERSHIP)
            }
            s if s.eq_ignore_ascii_case("DxgkDdiPresentDisplayOnly") => {
                Some(SLOT_DXGK_PRESENT_DISPLAY_ONLY)
            }
            s if s.eq_ignore_ascii_case("DxgkDdiEscape") => Some(SLOT_DXGK_ESCAPE),
            s if s.eq_ignore_ascii_case("DxgkDdiApplyConfig") => Some(SLOT_DXGK_APPLY_CONFIG),
            _ => None,
        }
    } else {
        None
    }
}

const TEXT_RVA: u32 = 0x1000;
/// `DriverEntry` RVA inside `.text` (same for both synthetic scenarios).
pub const SYNTHETIC_ENTRY_RVA: u32 = TEXT_RVA;
const TEXT_RAW: usize = 0x400;
const RDATA_RVA: u32 = 0x2000;
const RDATA_RAW: usize = 0x800;
const DATA_RVA: u32 = 0x3000;
const DATA_RAW: usize = 0x200;
const SIZE_OF_IMAGE: u32 = 0x4000;
const SIZE_OF_HEADERS: u32 = 0x200;
const FILE_TEXT_OFF: usize = 0x200;
const FILE_RDATA_OFF: usize = 0x600;
const FILE_DATA_OFF: usize = 0xE00;

/// IAT slot RVAs recorded while laying out `.rdata`.
struct IatSlots {
    alloc: u32,
    free: u32,
    bugcheck: u32,
    hal_write: u32,
    hal_read: u32,
    ndis_send: u32,
    ndis_receive: u32,
    pc_register: u32,
    pc_set_state: u32,
    pc_write: u32,
    pc_volume: u32,
}

/// Build the `.rdata` section: import descriptors, ILT/IAT arrays, DLL and
/// symbol names, and the synthetic Ethernet frame. Returns the section
/// bytes plus the recorded IAT slot RVAs, frame RVA, and import dir span.
struct RdataLayout {
    bytes: Vec<u8>,
    slots: IatSlots,
    frame_rva: u32,
    import_dir: (u32, u32),
    iat_dir: (u32, u32),
}

fn build_rdata() -> RdataLayout {
    let mut data = vec![0u8; RDATA_RAW];
    let rva_of = |off: usize| RDATA_RVA + off as u32;

    // Layout: 5 descriptors (4 DLLs + zero terminator, 100 B), then
    // per-DLL ILT+IAT, then strings.
    let desc_off = 0usize;
    let mut cursor = desc_off + 5 * 20;
    // Global thunk-slot index of each DLL's first symbol (matches
    // `thunk_slot_for`): ntoskrnl = 0, hal = 3, ndis = 5, portcls = 14.
    let slot_bases = [0usize, 3, 5, 14];
    let mut slot_rvas = [0u32; THUNK_COUNT];
    let mut dll_meta: [(usize, usize, usize); 4] = [(0, 0, 0); 4]; // (ilt, iat, name)
    let tables: [(&str, &[&str]); 4] = [
        (NTOS_DLL, &NTOS_SYMBOLS),
        (HAL_DLL, &HAL_SYMBOLS),
        (NDIS_DLL, &NDIS_SYMBOLS),
        (PORTCLS_DLL, &PORTCLS_SYMBOLS),
    ];
    for (idx, (dll, symbols)) in tables.iter().enumerate() {
        let ilt_off = cursor;
        cursor += (symbols.len() + 1) * 8;
        let iat_off = cursor;
        cursor += (symbols.len() + 1) * 8;
        let name_off = cursor;
        cursor += dll.len() + 1;
        if !cursor.is_multiple_of(2) {
            cursor += 1;
        }
        dll_meta[idx] = (ilt_off, iat_off, name_off);
        // Hint/name entries follow all tables; reserve them now (computed
        // after every table), fill names here, patch thunks afterwards.
        data[name_off..name_off + dll.len()].copy_from_slice(dll.as_bytes());
        for sym_idx in 0..symbols.len() {
            slot_rvas[slot_bases[idx] + sym_idx] = rva_of(iat_off + sym_idx * 8);
        }
    }
    let slots = IatSlots {
        alloc: slot_rvas[SLOT_EX_ALLOCATE_POOL2],
        free: slot_rvas[SLOT_EX_FREE_POOL],
        bugcheck: slot_rvas[SLOT_KE_BUGCHECK_EX],
        hal_write: slot_rvas[SLOT_HAL_WRITE_BAR_U8],
        hal_read: slot_rvas[SLOT_HAL_READ_BAR_U8],
        ndis_send: slot_rvas[SLOT_NDIS_SEND_FRAME],
        ndis_receive: slot_rvas[SLOT_NDIS_RECEIVE_FRAME],
        pc_register: slot_rvas[SLOT_PC_REGISTER_SUBDEVICE],
        pc_set_state: slot_rvas[SLOT_PC_SET_STATE],
        pc_write: slot_rvas[SLOT_PC_WRITE_FRAMES],
        pc_volume: slot_rvas[SLOT_PC_SET_VOLUME],
    };
    // Hint/name strings + ILT/IAT contents.
    for (idx, (_dll, symbols)) in tables.iter().enumerate() {
        let (ilt_off, iat_off, _name_off) = dll_meta[idx];
        for (sym_idx, symbol) in symbols.iter().enumerate() {
            if !cursor.is_multiple_of(2) {
                cursor += 1;
            }
            let ibn_off = cursor;
            data[ibn_off + 2..ibn_off + 2 + symbol.len()].copy_from_slice(symbol.as_bytes());
            cursor += 2 + symbol.len() + 1;
            put_u64(&mut data, ilt_off + sym_idx * 8, u64::from(rva_of(ibn_off)));
            put_u64(&mut data, iat_off + sym_idx * 8, u64::from(rva_of(ibn_off)));
        }
    }
    // Frame (42 B): broadcast ARP request "who has 10.0.5.2, tell
    // 10.0.5.15" from the adapter MAC 02:00:00:00:00:01 (the sandbox
    // permanent MAC, so net-service's directed reply passes the packet
    // filter). The loopback bridge echoes it verbatim; the real uplink
    // delivers net-service's 42-byte ARP reply instead — both satisfy
    // the synthetic receive-length check.
    if !cursor.is_multiple_of(2) {
        cursor += 1;
    }
    let frame_off = cursor;
    let frame_rva = rva_of(frame_off);
    let mut frame = [0u8; SYNTHETIC_FRAME_LEN];
    frame[0..6].copy_from_slice(&[0xFF; 6]);
    frame[6..12].copy_from_slice(&[0x02, 0x00, 0x00, 0x00, 0x00, 0x01]);
    frame[12] = 0x08;
    frame[13] = 0x06; // EtherType ARP
    frame[14..16].copy_from_slice(&1u16.to_be_bytes()); // htype: Ethernet
    frame[16..18].copy_from_slice(&0x0800u16.to_be_bytes()); // ptype: IPv4
    frame[18] = 6; // hlen
    frame[19] = 4; // plen
    frame[20..22].copy_from_slice(&1u16.to_be_bytes()); // oper: request
    frame[22..28].copy_from_slice(&[0x02, 0x00, 0x00, 0x00, 0x00, 0x01]); // sha
    frame[28..32].copy_from_slice(&[10, 0, 5, 15]); // spa
                                                    // tha stays zeroed (unknown target hardware address).
    frame[38..42].copy_from_slice(&[10, 0, 5, 2]); // tpa
    data[frame_off..frame_off + frame.len()].copy_from_slice(&frame);

    // Descriptors (4th stays zeroed as terminator).
    for (idx, _table) in tables.iter().enumerate() {
        let (ilt_off, iat_off, name_off) = dll_meta[idx];
        let base = desc_off + idx * 20;
        put_u32(&mut data, base, rva_of(ilt_off));
        put_u32(&mut data, base + 12, rva_of(name_off));
        put_u32(&mut data, base + 16, rva_of(iat_off));
    }
    let import_dir = (RDATA_RVA, 5 * 20);
    let iat_dir = (slots.alloc, 3 * 8);
    RdataLayout {
        bytes: data,
        slots,
        frame_rva,
        import_dir,
        iat_dir,
    }
}

fn put_u16(buf: &mut [u8], off: usize, v: u16) {
    buf[off..off + 2].copy_from_slice(&v.to_le_bytes());
}

fn put_u32(buf: &mut [u8], off: usize, v: u32) {
    buf[off..off + 4].copy_from_slice(&v.to_le_bytes());
}

fn put_u64(buf: &mut [u8], off: usize, v: u64) {
    buf[off..off + 8].copy_from_slice(&v.to_le_bytes());
}

/// Minimal two-pass x86-64 emitter for the synthetic `DriverEntry` bodies.
/// Supports the handful of instruction forms the synthetic driver needs —
/// no general assembler, every byte is reviewable in `emit_text`.
struct CodeBuf {
    bytes: Vec<u8>,
    base_rva: u32,
    rip_fixups: Vec<(usize, u32)>,        // (disp32 offset, target RVA)
    labels: Vec<(u32, u32)>,              // (label id, RVA)
    label_fixups: Vec<(usize, u32, u32)>, // (disp32 offset, instr-end RVA, label id)
}

const LABEL_FAIL: u32 = 1;
const LABEL_DONE: u32 = 2;

impl CodeBuf {
    fn new() -> Self {
        Self {
            bytes: Vec::new(),
            base_rva: TEXT_RVA,
            rip_fixups: Vec::new(),
            labels: Vec::new(),
            label_fixups: Vec::new(),
        }
    }

    fn here(&self) -> u32 {
        self.base_rva + self.bytes.len() as u32
    }

    fn emit(&mut self, bytes: &[u8]) {
        self.bytes.extend_from_slice(bytes);
    }

    fn label(&mut self, id: u32) {
        self.labels.push((id, self.here()));
    }

    /// `call qword [rip+slot]` — indirect through an IAT slot.
    fn call_iat(&mut self, slot_rva: u32) {
        self.emit(&[0xFF, 0x15]);
        let disp_pos = self.bytes.len();
        self.emit(&[0, 0, 0, 0]);
        self.rip_fixups.push((disp_pos, slot_rva));
    }

    /// `lea rcx, [rip+target]`.
    fn lea_rcx(&mut self, target_rva: u32) {
        self.emit(&[0x48, 0x8D, 0x0D]);
        let disp_pos = self.bytes.len();
        self.emit(&[0, 0, 0, 0]);
        self.rip_fixups.push((disp_pos, target_rva));
    }

    fn jump_if(&mut self, cond: u8, label: u32) {
        // cond: 0x84 = je, 0x85 = jne (0F 8x rel32 forms).
        self.emit(&[0x0F, cond]);
        let disp_pos = self.bytes.len();
        self.emit(&[0, 0, 0, 0]);
        self.label_fixups.push((disp_pos, self.here(), label));
    }

    fn jmp(&mut self, label: u32) {
        self.emit(&[0xE9]);
        let disp_pos = self.bytes.len();
        self.emit(&[0, 0, 0, 0]);
        self.label_fixups.push((disp_pos, self.here(), label));
    }

    fn finish(mut self) -> Vec<u8> {
        for (pos, target) in self.rip_fixups {
            let disp = target as i64 - (self.base_rva as i64 + (pos + 4) as i64);
            put_u32(&mut self.bytes, pos, disp as i32 as u32);
        }
        for (pos, instr_end, label) in self.label_fixups {
            let target = self
                .labels
                .iter()
                .find(|(id, _)| *id == label)
                .map(|(_, rva)| *rva)
                .unwrap_or(0);
            let disp = target as i64 - instr_end as i64;
            put_u32(&mut self.bytes, pos, disp as i32 as u32);
        }
        self.bytes
    }
}

fn mov_ecx(buf: &mut CodeBuf, imm: u32) {
    buf.emit(&[0xB9]);
    buf.emit(&imm.to_le_bytes());
}

fn mov_edx(buf: &mut CodeBuf, imm: u32) {
    buf.emit(&[0xBA]);
    buf.emit(&imm.to_le_bytes());
}

fn mov_r8d(buf: &mut CodeBuf, imm: u32) {
    buf.emit(&[0x41, 0xB8]);
    buf.emit(&imm.to_le_bytes());
}

fn bugcheck_call(buf: &mut CodeBuf, slots: &IatSlots, code: u32, param1: u32) {
    mov_ecx(buf, code);
    if param1 != 0 {
        mov_edx(buf, param1);
    } else {
        buf.emit(&[0x31, 0xD2]); // xor edx, edx
    }
    buf.emit(&[0x45, 0x31, 0xC0]); // xor r8d, r8d
    buf.emit(&[0x45, 0x31, 0xC9]); // xor r9d, r9d
    buf.call_iat(slots.bugcheck);
}

/// Emit the happy-path `DriverEntry` body (see module docs for the script).
fn emit_text(scenario: SyntheticScenario, slots: &IatSlots, frame_rva: u32) -> Vec<u8> {
    let mut buf = CodeBuf::new();
    match scenario {
        SyntheticScenario::HardFault => {
            buf.emit(&[0x48, 0x83, 0xEC, 0x28]); // sub rsp, 0x28
                                                 // HalWriteBarU8(0, SYNTHETIC_BAR_OFFSET, 0xAB):
                                                 // one committed journal entry BEFORE the fault,
                                                 // proving the parent recovers it from the arena.
            buf.emit(&[0x31, 0xC9]); // xor ecx, ecx
            mov_edx(&mut buf, SYNTHETIC_BAR_OFFSET as u32);
            mov_r8d(&mut buf, u32::from(SYNTHETIC_MARKER));
            buf.call_iat(slots.hal_write);
            // mov rax, [0x0000_DEAD_0000] — unmapped, hard #PF in the guest.
            buf.emit(&[0xA1]);
            buf.emit(&0x0000_DEAD_0000u64.to_le_bytes());
            buf.emit(&[0x48, 0x83, 0xC4, 0x28]); // add rsp, 0x28 (unreached)
            buf.emit(&[0x31, 0xC0, 0xC3]); // xor eax, eax; ret (unreached)
        }
        SyntheticScenario::Bugcheck => {
            buf.emit(&[0x48, 0x83, 0xEC, 0x20]); // sub rsp, 0x20
            buf.emit(&[0x53]); // push rbx (rsp now 16-aligned for calls)
                               // ExAllocatePool2(POOL_FLAG_NON_PAGED=0x40, 64, SYNTHETIC_POOL_TAG)
            mov_ecx(&mut buf, 0x40);
            mov_edx(&mut buf, 64);
            mov_r8d(&mut buf, SYNTHETIC_POOL_TAG);
            buf.call_iat(slots.alloc);
            buf.emit(&[0x48, 0x85, 0xC0]); // test rax, rax
            buf.jump_if(0x84, LABEL_FAIL); // je fail
            buf.emit(&[0x48, 0x89, 0xC3]); // mov rbx, rax
            buf.emit(&[0xC6, 0x03, SYNTHETIC_MARKER]); // mov byte [rbx], 0xAB
            buf.emit(&[0x8A, 0x03]); // mov al, [rbx]
            buf.emit(&[0x3C, SYNTHETIC_MARKER]); // cmp al, 0xAB
            buf.jump_if(0x85, LABEL_FAIL); // jne fail
                                           // HalWriteBarU8(0, SYNTHETIC_BAR_OFFSET, 0xAB)
            buf.emit(&[0x31, 0xC9]); // xor ecx, ecx
            mov_edx(&mut buf, SYNTHETIC_BAR_OFFSET as u32);
            mov_r8d(&mut buf, u32::from(SYNTHETIC_MARKER));
            buf.call_iat(slots.hal_write);
            buf.emit(&[0x85, 0xC0]); // test eax, eax
            buf.jump_if(0x85, LABEL_FAIL);
            // HalReadBarU8(0, SYNTHETIC_BAR_OFFSET) == 0xAB
            buf.emit(&[0x31, 0xC9]); // xor ecx, ecx
            mov_edx(&mut buf, SYNTHETIC_BAR_OFFSET as u32);
            buf.call_iat(slots.hal_read);
            buf.emit(&[0x3D]); // cmp eax, 0xAB
            buf.emit(&u32::from(SYNTHETIC_MARKER).to_le_bytes());
            buf.jump_if(0x85, LABEL_FAIL);
            // NdisSendFrame(frame, 42), then receive the echo (loopback)
            // or the net-service ARP reply (real uplink); both are 42 B.
            buf.lea_rcx(frame_rva);
            mov_edx(&mut buf, SYNTHETIC_FRAME_LEN as u32);
            buf.call_iat(slots.ndis_send);
            buf.emit(&[0x85, 0xC0]); // test eax, eax
            buf.jump_if(0x85, LABEL_FAIL);
            buf.lea_rcx(DATA_RVA);
            mov_edx(&mut buf, SYNTHETIC_RX_CAPACITY as u32);
            buf.call_iat(slots.ndis_receive);
            buf.emit(&[0x3D]); // cmp eax, SYNTHETIC_FRAME_LEN (42)
            buf.emit(&(SYNTHETIC_FRAME_LEN as u32).to_le_bytes());
            buf.jump_if(0x85, LABEL_FAIL);
            // portcls (Phase 6): register subdevice, PAUSE->RUN,
            // stream 4 frames from the ARP frame buffer, volume 80%.
            buf.lea_rcx(PC_DESC_RVA);
            buf.call_iat(slots.pc_register);
            buf.emit(&[0x85, 0xC0]); // test eax, eax
            buf.jump_if(0x85, LABEL_FAIL);
            mov_ecx(&mut buf, 1); // KSSTATE_PAUSE
            buf.call_iat(slots.pc_set_state);
            buf.emit(&[0x85, 0xC0]);
            buf.jump_if(0x85, LABEL_FAIL);
            mov_ecx(&mut buf, 2); // KSSTATE_RUN
            buf.call_iat(slots.pc_set_state);
            buf.emit(&[0x85, 0xC0]);
            buf.jump_if(0x85, LABEL_FAIL);
            buf.lea_rcx(frame_rva);
            mov_edx(&mut buf, 4); // 4 stereo frames of PCM
            buf.call_iat(slots.pc_write);
            buf.emit(&[0x3D]); // cmp eax, 4 (all frames consumed)
            buf.emit(&4u32.to_le_bytes());
            buf.jump_if(0x85, LABEL_FAIL);
            mov_ecx(&mut buf, 800); // 80.0% volume, mute=0
            buf.emit(&[0x31, 0xD2]); // xor edx, edx
            buf.call_iat(slots.pc_volume);
            buf.emit(&[0x85, 0xC0]);
            buf.jump_if(0x85, LABEL_FAIL);
            // ExFreePool(pool_ptr)
            buf.emit(&[0x48, 0x89, 0xD9]); // mov rcx, rbx
            buf.call_iat(slots.free);
            // Graceful bugcheck (the guest thunk extracts the journal and
            // exits the guest; control only returns here if it ever didn't).
            bugcheck_call(
                &mut buf,
                slots,
                HAPPY_BUGCHECK_CODE,
                u32::from(SYNTHETIC_MARKER),
            );
            buf.emit(&[0xB8]); // mov eax, 1
            buf.emit(&1u32.to_le_bytes());
            buf.jmp(LABEL_DONE);
            buf.label(LABEL_FAIL);
            bugcheck_call(&mut buf, slots, FAIL_BUGCHECK_CODE, 0);
            buf.emit(&[0xB8]); // mov eax, 2
            buf.emit(&2u32.to_le_bytes());
            buf.label(LABEL_DONE);
            buf.emit(&[0x5B]); // pop rbx
            buf.emit(&[0x48, 0x83, 0xC4, 0x20]); // add rsp, 0x20
            buf.emit(&[0xC3]); // ret
        }
    }
    buf.finish()
}

struct SectionSpec {
    name: [u8; 8],
    virtual_size: u32,
    virtual_address: u32,
    raw_size: u32,
    raw_ptr: u32,
    characteristics: u32,
}

fn put_section_header(buf: &mut [u8], off: usize, spec: &SectionSpec) {
    buf[off..off + 8].copy_from_slice(&spec.name);
    put_u32(buf, off + 8, spec.virtual_size);
    put_u32(buf, off + 12, spec.virtual_address);
    put_u32(buf, off + 16, spec.raw_size);
    put_u32(buf, off + 20, spec.raw_ptr);
    put_u32(buf, off + 36, spec.characteristics);
}

/// Generate the synthetic kernel-driver PE32+ image for `scenario`.
pub fn build_synthetic_pe(scenario: SyntheticScenario) -> SyntheticPe {
    let layout = build_rdata();
    let RdataLayout {
        bytes: rdata,
        slots,
        frame_rva,
        import_dir,
        iat_dir,
    } = layout;
    let text = emit_text(scenario, &slots, frame_rva);
    let mut file = vec![0u8; FILE_DATA_OFF + DATA_RAW];
    // DOS header.
    file[0..2].copy_from_slice(&0x5A4Du16.to_le_bytes());
    put_u32(&mut file, 0x3C, 0x80);
    // NT signature + COFF header at 0x80.
    file[0x80..0x84].copy_from_slice(&0x0000_4550u32.to_le_bytes());
    let coff = 0x84;
    put_u16(&mut file, coff, 0x8664); // Machine = AMD64
    put_u16(&mut file, coff + 2, 3); // NumberOfSections
    put_u16(&mut file, coff + 16, 240); // SizeOfOptionalHeader
    put_u16(&mut file, coff + 18, 0x0002 | 0x0020); // EXECUTABLE | LARGE_ADDRESS_AWARE
                                                    // PE32+ optional header at 0x98.
    let opt = 0x98;
    put_u16(&mut file, opt, 0x020B);
    put_u32(&mut file, opt + 4, TEXT_RAW as u32); // SizeOfCode
    put_u32(&mut file, opt + 8, (RDATA_RAW + DATA_RAW) as u32); // SizeOfInitializedData
    put_u32(&mut file, opt + 16, TEXT_RVA); // AddressOfEntryPoint
    put_u32(&mut file, opt + 20, TEXT_RVA); // BaseOfCode
    put_u64(&mut file, opt + 24, DRIVER_BASE); // ImageBase (preferred == actual)
    put_u32(&mut file, opt + 32, 0x1000); // SectionAlignment
    put_u32(&mut file, opt + 36, 0x200); // FileAlignment
    put_u16(&mut file, opt + 40, 10); // OperatingSystemVersion major
    put_u16(&mut file, opt + 48, 10); // SubsystemVersion major
    put_u32(&mut file, opt + 56, SIZE_OF_IMAGE);
    put_u32(&mut file, opt + 60, SIZE_OF_HEADERS);
    put_u16(&mut file, opt + 68, 1); // Subsystem = NATIVE (kernel driver)
    put_u64(&mut file, opt + 72, 0x10_0000); // SizeOfStackReserve
    put_u64(&mut file, opt + 80, 0x1000); // SizeOfStackCommit
    put_u32(&mut file, opt + 108, 16); // NumberOfRvaAndSizes
                                       // Data directories: IMPORT (1) at +112+8, IAT (12) at +112+96.
    put_u32(&mut file, opt + 120, import_dir.0);
    put_u32(&mut file, opt + 124, import_dir.1);
    put_u32(&mut file, opt + 208, iat_dir.0);
    put_u32(&mut file, opt + 212, iat_dir.1);
    // Section headers.
    let sec = opt + 240;
    put_section_header(
        &mut file,
        sec,
        &SectionSpec {
            name: *b".text\0\0\0",
            virtual_size: TEXT_RAW as u32,
            virtual_address: TEXT_RVA,
            raw_size: TEXT_RAW as u32,
            raw_ptr: FILE_TEXT_OFF as u32,
            characteristics: 0x6000_0020, // CODE | EXECUTE | READ
        },
    );
    put_section_header(
        &mut file,
        sec + 40,
        &SectionSpec {
            name: *b".rdata\0\0",
            virtual_size: RDATA_RAW as u32,
            virtual_address: RDATA_RVA,
            raw_size: RDATA_RAW as u32,
            raw_ptr: FILE_RDATA_OFF as u32,
            characteristics: 0x4000_0040, // INITIALIZED_DATA | READ
        },
    );
    put_section_header(
        &mut file,
        sec + 80,
        &SectionSpec {
            name: *b".data\0\0\0",
            virtual_size: DATA_RAW as u32,
            virtual_address: DATA_RVA,
            raw_size: DATA_RAW as u32,
            raw_ptr: FILE_DATA_OFF as u32,
            characteristics: 0xC000_0040, // INITIALIZED_DATA | READ | WRITE
        },
    );
    // Section payloads.
    file[FILE_TEXT_OFF..FILE_TEXT_OFF + text.len()].copy_from_slice(&text);
    file[FILE_RDATA_OFF..FILE_RDATA_OFF + RDATA_RAW].copy_from_slice(&rdata);
    // `.data` stays zeroed (receive buffer) except the portcls
    // subdevice descriptor at PC_DESC_RVA (48 kHz stereo s16).
    {
        let base = FILE_DATA_OFF + 0x100;
        put_u32(&mut file, base, 24); // size
        put_u32(&mut file, base + 4, 0); // pin_id
        put_u32(&mut file, base + 8, 48_000); // sample_rate_hz
        file[base + 12] = 2; // channels
        file[base + 13] = 16; // bits_per_sample
        file[base + 14] = 16; // valid_bits
    }
    SyntheticPe {
        bytes: file,
        entry_rva: TEXT_RVA,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use huesos_pe::{
        parse_import_binding, parse_import_descriptor, ImportSymbol, PeBackend, PeImage,
        IMAGE_DIRECTORY_ENTRY_IMPORT,
    };

    fn collect_imports(
        pe: &SyntheticPe,
    ) -> alloc::vec::Vec<(alloc::string::String, alloc::string::String)> {
        let parsed = PeImage::parse(&pe.bytes).expect("synthetic PE must parse");
        assert_eq!(parsed.backend(), Ok(PeBackend::WinKernelDriver));
        assert_eq!(parsed.optional().address_of_entry_point, pe.entry_rva);
        let mut staging = vec![0u8; parsed.optional().size_of_image as usize];
        parsed.materialize_into(&mut staging).expect("materialize");
        let dir = parsed.data_directory(IMAGE_DIRECTORY_ENTRY_IMPORT);
        let mut out = alloc::vec::Vec::new();
        let mut desc_idx = 0usize;
        while let Some(desc) = parse_import_descriptor(&staging, dir, desc_idx).expect("desc") {
            let mut thunk_idx = 0usize;
            while let Some(binding) =
                parse_import_binding(&staging, &desc, thunk_idx).expect("binding")
            {
                match binding.symbol {
                    ImportSymbol::ByName { name, .. } => {
                        out.push((
                            alloc::string::ToString::to_string(desc.dll_name),
                            alloc::string::ToString::to_string(name),
                        ));
                    }
                    ImportSymbol::ByOrdinal(_) => panic!("ordinal import unexpected"),
                }
                thunk_idx += 1;
            }
            desc_idx += 1;
        }
        out
    }

    #[test]
    fn synthetic_bugcheck_pe_parses_with_expected_imports() {
        let pe = build_synthetic_pe(SyntheticScenario::Bugcheck);
        let imports = collect_imports(&pe);
        let expected: [(&str, &str); 7] = [
            ("ntoskrnl.exe", "ExAllocatePool2"),
            ("ntoskrnl.exe", "ExFreePool"),
            ("ntoskrnl.exe", "KeBugCheckEx"),
            ("hal.dll", "HalWriteBarU8"),
            ("hal.dll", "HalReadBarU8"),
            ("ndis.sys", "NdisSendFrame"),
            ("ndis.sys", "NdisReceiveFrame"),
        ];
        assert_eq!(imports.len(), expected.len());
        for ((dll, sym), (edll, esym)) in imports.iter().zip(expected.iter()) {
            assert_eq!((dll.as_str(), sym.as_str()), (*edll, *esym));
            assert!(thunk_slot_for(dll, sym).is_some(), "unresolved {dll}!{sym}");
        }
        // W^X: no section is both executable and writable.
        let parsed = PeImage::parse(&pe.bytes).expect("parse");
        for sec in parsed.sections() {
            assert!(
                !(sec.is_executable() && sec.is_writable()),
                "W^X violation in {}",
                sec.name_str()
            );
        }
        // First instruction of happy path: sub rsp, 0x20.
        let entry_off = pe.entry_rva as usize;
        let mut staging = vec![0u8; parsed.optional().size_of_image as usize];
        parsed.materialize_into(&mut staging).expect("materialize");
        assert_eq!(
            &staging[entry_off..entry_off + 4],
            &[0x48, 0x83, 0xEC, 0x20]
        );
    }

    #[test]
    fn synthetic_hardfault_pe_parses_and_differs() {
        let pe = build_synthetic_pe(SyntheticScenario::HardFault);
        let imports = collect_imports(&pe);
        assert_eq!(imports.len(), 7);
        let parsed = PeImage::parse(&pe.bytes).expect("parse");
        let mut staging = vec![0u8; parsed.optional().size_of_image as usize];
        parsed.materialize_into(&mut staging).expect("materialize");
        let entry_off = pe.entry_rva as usize;
        // mov rax, [0x0000_DEAD_0000]
        assert_eq!(staging[entry_off + 4], 0xA1);
        let addr = u64::from_le_bytes(staging[entry_off + 5..entry_off + 13].try_into().unwrap());
        assert_eq!(addr, 0x0000_DEAD_0000);
        let happy = build_synthetic_pe(SyntheticScenario::Bugcheck);
        assert_ne!(happy.bytes, pe.bytes);
    }

    #[test]
    fn thunk_resolution_covers_v2_and_dll_spellings() {
        assert_eq!(
            thunk_slot_for("ndis.dll", "NdisMRegisterMiniportDriver"),
            Some(SLOT_NDIS_REGISTER_MINIPORT)
        );
        assert_eq!(
            thunk_slot_for("NDIS.SYS", "ndisoidrequest"),
            Some(SLOT_NDIS_OID_REQUEST)
        );
        assert_eq!(
            thunk_slot_for("ntoskrnl.dll", "KeStallExecutionProcessor"),
            Some(SLOT_KE_STALL_EXECUTION_PROCESSOR)
        );
        assert_eq!(
            thunk_slot_for("ntoskrnl.exe", "MmMapIoSpace"),
            Some(SLOT_MM_MAP_IO_SPACE)
        );
        assert_eq!(
            thunk_slot_for("hal.sys", "HalWriteBarU8"),
            Some(SLOT_HAL_WRITE_BAR_U8)
        );
        assert_eq!(
            thunk_slot_for("ntoskrnl.exe", "RtlQueryRegistryValue"),
            Some(SLOT_RTL_QUERY_REGISTRY_VALUE)
        );
        assert_eq!(thunk_slot_for("ndis.sys", "NdisMSetAttributes"), None);
        assert_eq!(core::mem::size_of::<MiniportTraits>(), 32);
    }

    #[test]
    fn thunk_slot_resolution_is_case_insensitive() {
        assert_eq!(
            thunk_slot_for("NTOSKRNL.EXE", "exallocatepool2"),
            Some(SLOT_EX_ALLOCATE_POOL2)
        );
        assert_eq!(
            thunk_slot_for("hal.dll", "HalWriteBarU8"),
            Some(SLOT_HAL_WRITE_BAR_U8)
        );
        assert_eq!(
            thunk_slot_for("ndis.sys", "NdisReceiveFrame"),
            Some(SLOT_NDIS_RECEIVE_FRAME)
        );
        assert_eq!(thunk_slot_for("kernel32.dll", "ExAllocatePool2"), None);
        assert_eq!(thunk_slot_for("ntoskrnl.exe", "NoSuchApi"), None);
    }
}
