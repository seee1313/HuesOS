//! `huesos-test-wifi.sys` — clean-room KMDF-shaped Wi-Fi test driver.
//!
//! Written from scratch against the documented `driver-host-win64`
//! shim surface (see `crates/huesos-userspace/driver-host-win64/src/lib.rs`
//! slot contract); a *guest fixture*, not OS code, so it lives under
//! `tools/` outside the safety-audit surface. The kernel build
//! compiles it with the same recipe as `huesos-test-drv`, imports it
//! into a bundle, and stages that bundle in BOOTFS when
//! `HUESOS_WIN64_WIFI_SMOKE=1` selects it. `driver-manager` matches
//! it to the smoke device by PCI bind (the ethernet fixture is not
//! staged in that mode) and forwards it to a `driver-host-win64`
//! parent, whose guest loads this PE at `DRIVER_BASE`, patches the
//! IAT to the shim thunks, and jumps to `DriverEntry`.
//!
//! Happy path (any failed check bugchecks with `WIFI_FAIL_CODE` and
//! a stage tag in param1):
//! 1. `WdfVersionBind` — present a 48-byte `WdfBindInfoStub`-layout
//!    header (KMDF 1.33) naming a 4-slot function table; the jail
//!    fills it with stub entry points (driver/device/queue create
//!    shapes + a no-op) and journals the bind;
//! 2. call table[0..3] `WdfDriverCreate` / `WdfDeviceCreate` /
//!    `WdfIoQueueCreate` shapes — each must publish a handle and
//!    return `STATUS_SUCCESS`;
//! 3. OID_802_11 bring-up through the NDIS shim: set desired SSID
//!    ("HuesOS", journaled `WifiSetSsid`), query
//!    `OID_802_11_NETWORK_TYPE_IN_USE` (expect 6 = OFDM), set
//!    `OID_802_11_PRIVACY_FILTER` = 1, query `OID_802_11_SSID_LIST`
//!    (expect an empty list — the jail has no radio);
//! 4. read the `DebugLevel` seed (3) the INF planted in the private
//!    HIVE (proves bundle seeds reach this fixture too), stall 1 ms;
//! 5. graceful `KeBugCheckEx(WIFI_HAPPY_CODE, 0xAB)` so the guest
//!    extracts the ShadowProxy journal before exiting.
//!
//! Shim discipline: every buffer handed to a thunk lives in a
//! `static mut`, never on the stack — the host shim only touches
//! guest memory inside mapped image/pool regions, by design. The
//! adapter argument to the OID thunks is a synthetic handle: the
//! jail models exactly one adapter and ignores it (documented
//! shim deviation, same as the ethernet fixture's register path).

#![no_std]
#![no_main]

use core::panic::PanicInfo;

// ---- Shim import surface (driver-host-win64 thunk slots) ----

extern "system" {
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
    // Returns copied byte count (>= 0) or a negative NTSTATUS.
    fn NdisOidRequest(adapter: usize, oid: u32, out: *mut u8, out_cap: usize) -> i32;
    fn NdisOidSet(adapter: usize, oid: u32, ptr: *const u8, len: usize) -> i32;
    fn WdfVersionBind(bind_info: *const WdfBindInfo) -> i32;
}

// ---- Constants mirrored from the host shim / win-sys contract ----

const WIFI_HAPPY_CODE: u32 = 0xE200_0010;
const WIFI_FAIL_CODE: u32 = 0xE200_0011;
const STATUS_SUCCESS: i32 = 0;
const MARKER: u8 = 0xAB;
/// Synthetic adapter handle (ignored by the shim; one jail adapter).
const ADAPTER: usize = 0xA0;

const OID_802_11_SSID: u32 = 0x0601_0102;
const OID_802_11_PRIVACY_FILTER: u32 = 0x0601_010E;
const OID_802_11_SSID_LIST: u32 = 0x0601_010A;
const OID_802_11_NETWORK_TYPE_IN_USE: u32 = 0x0601_0114;
/// `NDIS_802_11_NETWORK_TYPE_OFDM` (802.11g).
const EXPECTED_NETWORK_TYPE: u32 = 6;

/// KMDF function-table entry shapes (clean-room minimal surface:
/// exactly the create calls this fixture makes).
type WdfDriverCreateFn =
    unsafe extern "system" fn(usize, usize, usize, usize, *mut usize) -> i32;
type WdfDeviceCreateFn = unsafe extern "system" fn(usize, usize, *mut usize) -> i32;
type WdfIoQueueCreateFn =
    unsafe extern "system" fn(usize, usize, usize, *mut usize) -> i32;

/// `WDF_BIND_INFO` header layout (48B, matches the host shim contract:
/// size, reserved, component, version{major,minor,build}, func_count,
/// func_table, module — version 1.33 advertised).
#[repr(C)]
struct WdfBindInfo {
    size: u32,
    reserved: u32,
    component_va: usize,
    version_major: u32,
    version_minor: u32,
    version_build: u32,
    func_count: u32,
    func_table_va: usize,
    module_va: usize,
}

/// Shim-visible buffers (see the module-level discipline note).
static mut FTABLE: [usize; 4] = [0; 4];
static mut BIND: WdfBindInfo = WdfBindInfo {
    size: 0,
    reserved: 0,
    component_va: 0,
    version_major: 1,
    version_minor: 33,
    version_build: 0,
    func_count: 4,
    func_table_va: 0,
    module_va: 0,
};
static mut SSID_SET: [u8; 36] = {
    let mut b = [0u8; 36];
    b[0] = 6;
    b[4] = b'H';
    b[5] = b'u';
    b[6] = b'e';
    b[7] = b's';
    b[8] = b'O';
    b[9] = b'S';
    b
};
static mut PRIVACY: [u8; 4] = [1, 0, 0, 0];
static mut OUT4: [u8; 4] = [0; 4];
static mut REGVAL: [u8; 8] = [0; 8];
static mut DRV_HANDLE: usize = 0;
static mut DEV_HANDLE: usize = 0;
static mut QUEUE_HANDLE: usize = 0;

fn fail(stage: usize) -> ! {
    unsafe { KeBugCheckEx(WIFI_FAIL_CODE, stage, 0, 0, 0) }
}

/// KMDF-shaped entry: bind the framework table, create
/// driver/device/queue objects, then bring the adapter up over the
/// OID_802_11 base. Any failed check bugchecks with a stage tag.
#[unsafe(no_mangle)]
pub extern "system" fn DriverEntry(driver_object: usize, registry_path: usize) -> i32 {
    if core::mem::size_of::<WdfBindInfo>() != 48 {
        fail(0);
    }
    let bind = unsafe { &mut *core::ptr::addr_of_mut!(BIND) };
    bind.size = core::mem::size_of::<WdfBindInfo>() as u32;
    bind.component_va = driver_object;
    let ftable = unsafe { &mut *core::ptr::addr_of_mut!(FTABLE) };
    bind.func_table_va = ftable.as_ptr() as usize;

    // (1) Framework bind: jail validates the header and fills the
    // table (driver_create, device_create, queue_create, no-op).
    let status = unsafe { WdfVersionBind(bind) };
    if status != STATUS_SUCCESS {
        fail(1);
    }
    if ftable[0] == 0 || ftable[1] == 0 || ftable[2] == 0 {
        fail(2);
    }

    // (2) Create-shaped calls through the bound table.
    let driver_create: WdfDriverCreateFn =
        unsafe { core::mem::transmute(ftable[0]) };
    let drv_out = unsafe { &mut *core::ptr::addr_of_mut!(DRV_HANDLE) };
    if unsafe { driver_create(driver_object, registry_path, 0, 0, drv_out) }
        != STATUS_SUCCESS
        || *drv_out == 0
    {
        fail(3);
    }
    let device_create: WdfDeviceCreateFn =
        unsafe { core::mem::transmute(ftable[1]) };
    let dev_out = unsafe { &mut *core::ptr::addr_of_mut!(DEV_HANDLE) };
    if unsafe { device_create(0, 0, dev_out) } != STATUS_SUCCESS || *dev_out == 0 {
        fail(4);
    }
    let queue_create: WdfIoQueueCreateFn =
        unsafe { core::mem::transmute(ftable[2]) };
    let queue_out = unsafe { &mut *core::ptr::addr_of_mut!(QUEUE_HANDLE) };
    if unsafe { queue_create(*dev_out, 0, 0, queue_out) } != STATUS_SUCCESS
        || *queue_out == 0
    {
        fail(5);
    }

    // (3) OID_802_11 bring-up over the NDIS shim (adapter handle is
    // synthetic — the jail models one adapter and ignores it).
    let ssid = unsafe { &*core::ptr::addr_of!(SSID_SET) };
    if unsafe { NdisOidSet(ADAPTER, OID_802_11_SSID, ssid.as_ptr(), ssid.len()) }
        != STATUS_SUCCESS
    {
        fail(6);
    }
    let out4 = unsafe { &mut *core::ptr::addr_of_mut!(OUT4) };
    let n = unsafe {
        NdisOidRequest(ADAPTER, OID_802_11_NETWORK_TYPE_IN_USE, out4.as_mut_ptr(), 4)
    };
    if n != 4 || u32::from_le_bytes(*out4) != EXPECTED_NETWORK_TYPE {
        fail(7);
    }
    let privacy = unsafe { &*core::ptr::addr_of!(PRIVACY) };
    if unsafe { NdisOidSet(ADAPTER, OID_802_11_PRIVACY_FILTER, privacy.as_ptr(), 4) }
        != STATUS_SUCCESS
    {
        fail(8);
    }
    let n = unsafe { NdisOidRequest(ADAPTER, OID_802_11_SSID_LIST, out4.as_mut_ptr(), 4) };
    if n != 4 || u32::from_le_bytes(*out4) != 0 {
        fail(9);
    }

    // (4) Private-HIVE seed planted by the INF (`DebugLevel` = 3
    // under the service key) + a brief stall through the shim.
    let value = unsafe { &mut *core::ptr::addr_of_mut!(REGVAL) };
    let status = unsafe {
        RtlQueryRegistryValue(
            b"\\Registry\\Machine\\System\\CurrentControlSet\\Services\\huesostestwifi\0".as_ptr(),
            b"DebugLevel\0".as_ptr(),
            value.as_mut_ptr(),
            value.len(),
        )
    };
    if status != STATUS_SUCCESS
        || u32::from_le_bytes([value[0], value[1], value[2], value[3]]) != 3
    {
        fail(10);
    }
    unsafe { KeStallExecutionProcessor(1000) };

    // (5) Graceful bugcheck: the guest shim extracts the journal and
    // exits; control never returns here.
    unsafe { KeBugCheckEx(WIFI_HAPPY_CODE, usize::from(MARKER), 0, 0, 0) }
}

#[panic_handler]
fn panic(_info: &PanicInfo) -> ! {
    // No formatting machinery in the guest: any panic is a driver bug
    // the smoke must see as a hang-free failure signal, so bugcheck.
    unsafe { KeBugCheckEx(WIFI_FAIL_CODE, 0xDEAD, 0, 0, 0) }
}
