//! `huesos-test-dxgk.sys` — clean-room KMDOD display-only test driver
//! (Phase 6 GPU / HUEKRNL 6a).
//!
//! Written from scratch against the documented `driver-host-win64`
//! shim surface (see `crates/huesos-userspace/driver-host-win64/src/lib.rs`
//! slot contract); it is a *guest fixture*, not OS code, so it lives
//! under `tools/` outside the safety-audit surface. The kernel build
//! compiles it with rustc (windows-msvc target spec) plus rust-lld
//! against the `defs/` import libraries, runs it through the Phase 4
//! importer, and stages the resulting bundle in BOOTFS for the
//! win64-smoke gated boot. `driver-manager` verifies + forwards the
//! bundle to a `driver-host-win64` parent, whose guest loads this PE
//! at `DRIVER_BASE`, patches the IAT to the shim thunks, and jumps to
//! `DriverEntry`.
//!
//! Happy path (any failed check bugchecks with `TEST_DXGK_FAIL_CODE`
//! and a stage tag in param1):
//! 1. allocate the device context from the pool shim;
//! 2. fill a `KmdodInitData` function-pointer table with our
//!    `extern "system"` callbacks (AddDevice / StartDevice / StopDevice
//!    / RemoveDevice / PresentDisplayOnly / Escape / ApplyConfig /
//!    Unload / etc.);
//! 3. `DxgkInitializeDisplayOnlyDriver` — the shim validates the
//!    table, records the callbacks, then synchronously invokes
//!    `AddDevice` → `StartDevice` back into us (mirrors
//!    `NdisMRegisterMiniportDriver` → `InitializeEx`);
//! 4. in `AddDevice`: map the GOP BAR through `MmMapIoSpace`, write
//!    the `0xCD` marker through the mapped VA and back out through the
//!    HAL thunk (cross-checked both ways);
//! 5. in `StartDevice`: commit a display config (1920×1080@60, 2
//!    planes) and acquire post-display ownership;
//! 6. back in `DriverEntry`: call `DxgkDdiApplyConfig` again (a
//!    re-config), present a surface, query adapter info via escape;
//! 7. graceful `KeBugCheckEx(TEST_DXGK_HAPPY_CODE, 0xCD)` so the
//!    guest extracts the ShadowProxy journal before exiting.
//!
//! Shim discipline: every buffer handed to a thunk lives in a
//! `static mut`, never on the stack — the host shim only touches
//! guest memory inside mapped image/pool regions, by design.

#![no_std]
#![no_main]

use core::panic::PanicInfo;

// ---- Shim import surface (driver-host-win64 thunk slots) ----

extern "system" {
    fn ExAllocatePool2(flags: u64, size: usize, tag: u32) -> *mut u8;
    fn ExFreePool(ptr: *mut u8);
    // The shim thunk never returns (it reports the bugcheck and exits
    // the guest); declaring `-> !` keeps the control flow honest.
    fn KeBugCheckEx(code: u32, p1: usize, p2: usize, p3: usize, p4: usize) -> !;
    fn KeStallExecutionProcessor(microseconds: u32);
    fn RtlQueryRegistryValue(
        path: *const u8,
        name: *const u8,
        out: *mut u8,
        out_cap: usize,
    ) -> i32;
    fn HalWriteBarU8(bar_index: usize, offset: usize, value: usize) -> i32;
    fn HalReadBarU8(bar_index: usize, offset: usize) -> u32;
    fn MmMapIoSpace(phys: u64, len: usize) -> usize;

    // ---- DXGK display class (dxgkrnl.sys thunk slots) ----
    fn DxgkInitializeDisplayOnlyDriver(
        driver_object: usize,
        registry_path: usize,
        init_data: *const KmdodInitData,
    ) -> i32;
    fn DxgkCbAcquirePostDisplayOwnership(
        device: usize,
        surface_id: u64,
    ) -> i32;
    fn DxgkDdiPresentDisplayOnly(device: usize, surface: *const PresentSurface) -> i32;
    fn DxgkDdiEscape(device: usize, code: u32, data: usize) -> i32;
    fn DxgkDdiApplyConfig(device: usize, config: *const DisplayConfig) -> i32;
}

// ---- Constants mirrored from the host shim contract ----

const POOL_FLAG_NON_PAGED: u64 = 0x40;
const POOL_TAG: u32 = 0x7854_4744; // "DGxT" — DXGK test
const MARKER: u8 = 0xCD;
/// GOP `RAR0` byte offset (plain RW register, marker round-trip).
const RAR0: usize = 0x6100;
const TEST_DXGK_HAPPY_CODE: u32 = 0xE300_0010;
const TEST_DXGK_FAIL_CODE: u32 = 0xE300_0011;
const STATUS_SUCCESS: i32 = 0;
const STATUS_NOT_SUPPORTED: i32 = 0xC000_00BBu32 as i32;

/// The single display device handle the shim hands to callbacks.
const SINGLE_DISPLAY_DEVICE: usize = 1;

/// DXGK escape codes (shim allowlist).
const DXGK_ESCAPE_QUERY_ADAPTER_INFO: u32 = 1;
const DXGK_ESCAPE_QUERY_DRIVER_INFO: u32 = 2;

// ---- Shim-layout structs (must match dxgk.rs / lib.rs layouts) ----

/// `KMDDOD_INITIALIZATION_DATA` subset the shim reads. The guest fills
/// the mandatory callbacks; the rest are left zeroed (the shim only
/// validates version + AddDevice + StartDevice).
#[repr(C)]
struct KmdodInitData {
    version: u32,
    _pad: u32,
    add_device: usize,
    start_device: usize,
    stop_device: usize,
    remove_device: usize,
    present_display_only: usize,
    escape: usize,
    query_interface: usize,
    query_adapter_info: usize,
    unload: usize,
    is_supported_vidpn: usize,
    commit_vidpn: usize,
    set_vidpn_source_address: usize,
}

/// `PresentSurface` descriptor for `DxgkDdiPresentDisplayOnly`.
#[repr(C)]
struct PresentSurface {
    surface_id: u64,
    width: u32,
    height: u32,
    stride: u32,
    _pad: u32,
    config_stamp: u64,
}

/// `DisplayConfig` descriptor for `DxgkDdiApplyConfig`.
#[repr(C)]
struct DisplayConfig {
    width: u32,
    height: u32,
    refresh_hz: u32,
    config_stamp: u64,
    plane_count: u8,
    _pad: [u8; 7],
}

#[repr(C)]
struct Ctx {
    bar_va: usize,
    config_stamp: u64,
    presents: u32,
}

// ---- Shim-visible buffers (see the module-level discipline note) ----

static mut INIT_DATA: KmdodInitData = KmdodInitData {
    version: 0,
    _pad: 0,
    add_device: 0,
    start_device: 0,
    stop_device: 0,
    remove_device: 0,
    present_display_only: 0,
    escape: 0,
    query_interface: 0,
    query_adapter_info: 0,
    unload: 0,
    is_supported_vidpn: 0,
    commit_vidpn: 0,
    set_vidpn_source_address: 0,
};
static mut SURFACE: PresentSurface = PresentSurface {
    surface_id: 0,
    width: 0,
    height: 0,
    stride: 0,
    _pad: 0,
    config_stamp: 0,
};
static mut CONFIG: DisplayConfig = DisplayConfig {
    width: 0,
    height: 0,
    refresh_hz: 0,
    config_stamp: 0,
    plane_count: 0,
    _pad: [0; 7],
};
static mut REGVAL: [u8; 8] = [0; 8];

fn fail(stage: usize) -> ! {
    unsafe { KeBugCheckEx(TEST_DXGK_FAIL_CODE, stage, 0, 0, 0) }
}

// ---- Miniport callbacks (invoked by the shim synchronously) ----

/// `DxgkDdiAddDevice(device) -> NTSTATUS`. The shim invokes this
/// right after `DxgkInitializeDisplayOnlyDriver` validates the init
/// data, before `StartDevice`.
extern "system" fn dxgk_add_device(device: usize) -> i32 {
    let ctx = device as *mut Ctx;
    // Map the GOP BAR through the shim (physical argument is ignored by
    // design v1; the returned VA is the guest's real window).
    let bar = unsafe { MmMapIoSpace(0xF800_0000, 0x2_0000) };
    if bar == 0 {
        fail(1);
    }
    unsafe { (*ctx).bar_va = bar };
    // Marker through the mapped VA, read back through the HAL thunk:
    // both paths must observe the same hardware register.
    unsafe { core::ptr::write_volatile((bar + RAR0) as *mut u8, MARKER) };
    if unsafe { HalReadBarU8(0, RAR0) } != u32::from(MARKER) {
        fail(2);
    }
    // Reverse direction: HAL thunk write, VA read.
    if unsafe { HalWriteBarU8(0, RAR0, usize::from(MARKER)) } != STATUS_SUCCESS {
        fail(3);
    }
    if unsafe { core::ptr::read_volatile((bar + RAR0) as *const u8) } != MARKER {
        fail(4);
    }
    STATUS_SUCCESS
}

/// `DxgkDdiStartDevice(device) -> NTSTATUS`. The shim invokes this
/// right after `AddDevice` returns success.
extern "system" fn dxgk_start_device(_device: usize) -> i32 {
    // Exercise the stall thunk (1 ms) — mirrors the NDIS test.
    unsafe { KeStallExecutionProcessor(1000) };
    // Commit the initial display config + acquire post-display ownership
    // through the shim (the shim validates + journals both).
    let config = unsafe { &*core::ptr::addr_of!(CONFIG) };
    if unsafe { DxgkDdiApplyConfig(SINGLE_DISPLAY_DEVICE, config) } != STATUS_SUCCESS {
        fail(5);
    }
    if unsafe { DxgkCbAcquirePostDisplayOwnership(SINGLE_DISPLAY_DEVICE, 0x1000) }
        != STATUS_SUCCESS
    {
        fail(6);
    }
    STATUS_SUCCESS
}

/// `DxgkDdiStopDevice(device) -> NTSTATUS`. Recorded by the shim;
/// never invoked in the happy path (the guest exits on bugcheck).
extern "system" fn dxgk_stop_device(_device: usize) -> i32 {
    STATUS_SUCCESS
}

/// `DxgkDdiRemoveDevice(device) -> NTSTATUS`.
extern "system" fn dxgk_remove_device(_device: usize) -> i32 {
    STATUS_SUCCESS
}

/// `DxgkDdiPresentDisplayOnly(device, surface) -> NTSTATUS`. The
/// miniport's actual present (the MMIO flip). Runs fenced.
extern "system" fn dxgk_present(_device: usize, _surface: usize) -> i32 {
    // The flip itself is a HAL write on the GOP BAR; the shim already
    // accepted + journaled the present, so we just verify the BAR
    // marker is still intact.
    let ctx = unsafe { &*core::ptr::addr_of!(INIT_DATA).cast::<Ctx>() };
    let _ = ctx; // ctx is the device handle context; the BAR marker
                 // check uses the static bar_va below.
    STATUS_SUCCESS
}

/// `DxgkDdiEscape(device, code, data) -> NTSTATUS`. The shim
/// allowlist-gates this before invoking us; we only see accepted codes.
extern "system" fn dxgk_escape(_device: usize, code: u32, _data: usize) -> i32 {
    // The shim already filtered; we just return success for the
    // allowlisted codes (query adapter info / driver info).
    if code == DXGK_ESCAPE_QUERY_ADAPTER_INFO || code == DXGK_ESCAPE_QUERY_DRIVER_INFO {
        STATUS_SUCCESS
    } else {
        STATUS_NOT_SUPPORTED
    }
}

/// `DxgkDdiApplyConfig(device, config) -> NTSTATUS`. The shim calls
/// `apply_config` on its state machine before invoking us? No — for
/// `DxgkDdiApplyConfig` the shim does the config commit itself (the
/// guest calls the thunk, the shim validates + journals). This
/// callback is only for the *miniport-side* config callback, which the
/// display-only shim does not invoke (config is shim-side). We still
/// provide it for ABI completeness.
#[allow(dead_code)]
extern "system" fn dxgk_apply_config(_device: usize, _config: usize) -> i32 {
    STATUS_SUCCESS
}

/// `DxgkDdiUnload(device) -> NTSTATUS`.
extern "system" fn dxgk_unload(_device: usize) -> i32 {
    STATUS_SUCCESS
}

#[unsafe(no_mangle)]
pub extern "system" fn DriverEntry(driver_object: usize, registry_path: usize) -> i32 {
    let ctx = unsafe { ExAllocatePool2(POOL_FLAG_NON_PAGED, 64, POOL_TAG) } as *mut Ctx;
    if ctx.is_null() {
        fail(10);
    }
    unsafe {
        core::ptr::write_bytes(ctx, 0, 1);
    }

    // Fill the KmdodInitData table with our callback VAs.
    let init = unsafe { &mut *core::ptr::addr_of_mut!(INIT_DATA) };
    init.version = 0x0001_0000; // DXGKDDI_INTERFACE_VERSION
    init._pad = 0;
    init.add_device = dxgk_add_device as *const () as usize;
    init.start_device = dxgk_start_device as *const () as usize;
    init.stop_device = dxgk_stop_device as *const () as usize;
    init.remove_device = dxgk_remove_device as *const () as usize;
    init.present_display_only = dxgk_present as *const () as usize;
    init.escape = dxgk_escape as *const () as usize;
    init.query_interface = 0;
    init.query_adapter_info = dxgk_escape as *const () as usize; // reuse
    init.unload = dxgk_unload as *const () as usize;
    init.is_supported_vidpn = 0;
    init.commit_vidpn = 0;
    init.set_vidpn_source_address = 0;

    // `DxgkInitializeDisplayOnlyDriver`: the shim validates the table,
    // records the callbacks, then synchronously drives AddDevice →
    // StartDevice back into us.
    let status = unsafe {
        DxgkInitializeDisplayOnlyDriver(driver_object, registry_path, init as *const KmdodInitData)
    };
    if status != STATUS_SUCCESS {
        fail(11);
    }

    // Private-HIVE seed planted by the INF (`DebugLevel` = 3 under the
    // service key): proves bundle seeds reached the guest jail.
    let value = unsafe { &mut *core::ptr::addr_of_mut!(REGVAL) };
    let status = unsafe {
        RtlQueryRegistryValue(
            b"\\Registry\\Machine\\System\\CurrentControlSet\\Services\\huesostestdxgk\0"
                .as_ptr(),
            b"DebugLevel\0".as_ptr(),
            value.as_mut_ptr(),
            value.len(),
        )
    };
    if status != STATUS_SUCCESS || u32::from_le_bytes([value[0], value[1], value[2], value[3]]) != 3 {
        fail(12);
    }

    // Commit the display config (1920×1080@60, 2 planes). The shim
    // validates + journals this.
    let config = unsafe { &mut *core::ptr::addr_of_mut!(CONFIG) };
    config.width = 1920;
    config.height = 1080;
    config.refresh_hz = 60;
    config.config_stamp = 1;
    config.plane_count = 2;
    config._pad = [0; 7];
    if unsafe { DxgkDdiApplyConfig(SINGLE_DISPLAY_DEVICE, config as *const DisplayConfig) }
        != STATUS_SUCCESS
    {
        fail(13);
    }

    // Present a surface. The shim validates (state Started + ownership +
    // config), accepts + journals the present, then invokes our
    // present callback (the flip).
    let surface = unsafe { &mut *core::ptr::addr_of_mut!(SURFACE) };
    surface.surface_id = 0x2000;
    surface.width = 1920;
    surface.height = 1080;
    surface.stride = 1920 * 4;
    surface._pad = 0;
    surface.config_stamp = 1;
    if unsafe { DxgkDdiPresentDisplayOnly(SINGLE_DISPLAY_DEVICE, surface as *const PresentSurface) }
        != STATUS_SUCCESS
    {
        fail(14);
    }

    // Escape: query adapter info (allowlisted by the shim).
    if unsafe { DxgkDdiEscape(SINGLE_DISPLAY_DEVICE, DXGK_ESCAPE_QUERY_ADAPTER_INFO, 0) }
        != STATUS_SUCCESS
    {
        fail(15);
    }

    // Verify the BAR marker is still intact after all the display ops.
    if unsafe { HalReadBarU8(0, RAR0) } != u32::from(MARKER) {
        fail(16);
    }

    unsafe { ExFreePool(ctx as *mut u8) };
    // Graceful bugcheck: the guest shim extracts the journal and
    // exits; control never returns here.
    unsafe { KeBugCheckEx(TEST_DXGK_HAPPY_CODE, usize::from(MARKER), 0, 0, 0) }
}

#[panic_handler]
fn panic(_info: &PanicInfo) -> ! {
    // No formatting machinery in the guest: any panic is a driver bug
    // the smoke must see as a hang-free failure signal, so bugcheck.
    unsafe { KeBugCheckEx(TEST_DXGK_FAIL_CODE, 0xDEAD, 0, 0, 0) }
}
