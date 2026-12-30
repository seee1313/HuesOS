//! `huesos-test-drv.sys` — clean-room miniport-shaped test driver.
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
//! `DriverEntry` over the *real* bridges (e1000e BAR MMIO + the
//! net-service uplink).
//!
//! Happy path (any failed check bugchecks with `TEST_DRV_FAIL_CODE`
//! and a stage tag in param1):
//! 1. allocate the adapter context from the pool shim;
//! 2. `NdisMRegisterMiniportDriver` — the shim records our traits and
//!    calls `InitializeEx` back synchronously;
//! 3. in `InitializeEx`: map the BAR through `MmMapIoSpace`, write the
//!     `0xAB` marker through the mapped VA and back out through the HAL
//!     thunk (`RAL0` byte at `0x5400`, cross-checked both ways), query
//!     link speed + permanent MAC via OID, set current MAC + packet
//!     filter via OID (journaled class ops), stall briefly;
//! 4. back in `DriverEntry`: read the `DebugLevel` seed (3) the INF
//!     planted in the private HIVE, send an ARP probe for `10.0.5.2`
//!     over the real uplink, verify net-service's reply byte-for-byte;
//! 5. graceful `KeBugCheckEx(TEST_DRV_HAPPY_CODE, 0xAB)` so the guest
//!     extracts the ShadowProxy journal before exiting.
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
    fn NdisMRegisterMiniportDriver(
        driver_object: usize,
        registry_path: usize,
        traits: *const MiniportTraits,
    ) -> i32;
    // Returns copied byte count (>= 0) or a negative NTSTATUS.
    fn NdisOidRequest(adapter: usize, oid: u32, out: *mut u8, out_cap: usize) -> i32;
    fn NdisOidSet(adapter: usize, oid: u32, ptr: *const u8, len: usize) -> i32;
    fn NdisSendFrame(ptr: *const u8, len: usize) -> i32;
    fn NdisReceiveFrame(ptr: *mut u8, cap: usize) -> usize;
}

// ---- Constants mirrored from the host shim contract ----

const POOL_FLAG_NON_PAGED: u64 = 0x40;
const POOL_TAG: u32 = 0x546E_6977; // "winT"
const MARKER: u8 = 0xAB;
/// e1000e `RAL0` byte offset (plain RW register, marker round-trip).
const RAL0: usize = 0x5400;
const TEST_DRV_HAPPY_CODE: u32 = 0xE100_0010;
const TEST_DRV_FAIL_CODE: u32 = 0xE100_0011;
const STATUS_SUCCESS: i32 = 0;

const OID_GEN_LINK_SPEED: u32 = 0x0001_0107;
const OID_GEN_CURRENT_PACKET_FILTER: u32 = 0x0001_010F;
const OID_802_3_PERMANENT_ADDRESS: u32 = 0x0101_0101;
const OID_802_3_CURRENT_ADDRESS: u32 = 0x0101_0102;
/// win-sys packet-filter bits: BROADCAST | MULTICAST | DIRECTED.
const PACKET_FILTER_DEFAULT: [u8; 4] = [0x0E, 0x00, 0x00, 0x00];
/// 1 Gbps in 100 bps units (sandbox `ethernet_default`).
const EXPECTED_LINK_SPEED_100BPS: u32 = 10_000_000;

const PEER_MAC: [u8; 6] = [0x02, 0x00, 0x00, 0x00, 0x00, 0x02];
const ADAPTER_IP: [u8; 4] = [10, 0, 5, 15];
const GATEWAY_IP: [u8; 4] = [10, 0, 5, 2];

#[repr(C)]
struct MiniportTraits {
    size: u32,
    driver_context: usize,
    initialize_ex: usize,
    halt: usize,
}

#[repr(C)]
struct Ctx {
    bar_va: usize,
    mac: [u8; 6],
}

/// Shim-visible buffers (see the module-level discipline note).
static mut TRAITS: MiniportTraits = MiniportTraits {
    size: 0,
    driver_context: 0,
    initialize_ex: 0,
    halt: 0,
};
static mut SPEED: [u8; 4] = [0; 4];
static mut MACBUF: [u8; 6] = [0; 6];
static mut FILTERBUF: [u8; 4] = PACKET_FILTER_DEFAULT;
static mut REGVAL: [u8; 8] = [0; 8];
static mut FRAME: [u8; 42] = [0; 42];
static mut RX: [u8; 256] = [0; 256];

fn fail(stage: usize) -> ! {
    unsafe { KeBugCheckEx(TEST_DRV_FAIL_CODE, stage, 0, 0, 0) }
}

/// MiniportInitializeEx-shaped callback the shim invokes synchronously
/// from `NdisMRegisterMiniportDriver`. Returns NTSTATUS (0 = success);
/// internal check failures bugcheck directly (stage tag in param1).
extern "system" fn miniport_initialize_ex(
    adapter: usize,
    context: usize,
    _registry_path: usize,
) -> i32 {
    let ctx = context as *mut Ctx;
    // Map the BAR through the shim (physical argument is ignored by
    // design v1; the returned VA is the guest's real window).
    let bar = unsafe { MmMapIoSpace(0xF800_0000, 0x2_0000) };
    if bar == 0 {
        fail(1);
    }
    unsafe { (*ctx).bar_va = bar };
    // Marker through the mapped VA, read back through the HAL thunk:
    // both paths must observe the same hardware register.
    unsafe { core::ptr::write_volatile((bar + RAL0) as *mut u8, MARKER) };
    if unsafe { HalReadBarU8(0, RAL0) } != u32::from(MARKER) {
        fail(2);
    }
    // And the reverse direction: HAL thunk write, VA read.
    if unsafe { HalWriteBarU8(0, RAL0, usize::from(MARKER)) } != STATUS_SUCCESS {
        fail(3);
    }
    if unsafe { core::ptr::read_volatile((bar + RAL0) as *const u8) } != MARKER {
        fail(4);
    }
    // OID query: link speed sanity.
    let speed_buf = unsafe { &mut *core::ptr::addr_of_mut!(SPEED) };
    let n = unsafe {
        NdisOidRequest(
            adapter,
            OID_GEN_LINK_SPEED,
            speed_buf.as_mut_ptr(),
            speed_buf.len(),
        )
    };
    if n != 4 || u32::from_le_bytes(*speed_buf) != EXPECTED_LINK_SPEED_100BPS {
        fail(5);
    }
    // OID query: permanent MAC into the context.
    let mac_buf = unsafe { &mut *core::ptr::addr_of_mut!(MACBUF) };
    let n = unsafe {
        NdisOidRequest(
            adapter,
            OID_802_3_PERMANENT_ADDRESS,
            mac_buf.as_mut_ptr(),
            mac_buf.len(),
        )
    };
    if n != 6 {
        fail(6);
    }
    unsafe { (*ctx).mac = *mac_buf };
    // OID set: current address (= permanent) and the packet filter.
    // Both are journaled as ShadowProxy class ops by the runtime.
    if unsafe { NdisOidSet(adapter, OID_802_3_CURRENT_ADDRESS, mac_buf.as_ptr(), mac_buf.len()) }
        != STATUS_SUCCESS
    {
        fail(7);
    }
    let filter_buf = unsafe { &mut *core::ptr::addr_of_mut!(FILTERBUF) };
    if unsafe { NdisOidSet(adapter, OID_GEN_CURRENT_PACKET_FILTER, filter_buf.as_ptr(), 4) }
        != STATUS_SUCCESS
    {
        fail(8);
    }
    // Exercise the stall thunk (1 ms).
    unsafe { KeStallExecutionProcessor(1000) };
    STATUS_SUCCESS
}

extern "system" fn miniport_halt(_adapter: usize) {
    // Recorded by the shim at registration; never invoked in v1
    // (the host exits the guest process on bugcheck instead).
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
    let traits = unsafe { &mut *core::ptr::addr_of_mut!(TRAITS) };
    traits.size = core::mem::size_of::<MiniportTraits>() as u32;
    traits.driver_context = ctx as usize;
    traits.initialize_ex = miniport_initialize_ex as *const () as usize;
    traits.halt = miniport_halt as *const () as usize;
    let status = unsafe { NdisMRegisterMiniportDriver(driver_object, registry_path, traits) };
    if status != STATUS_SUCCESS {
        fail(11);
    }
    // Private-HIVE seed planted by the INF (`DebugLevel` = 3 under the
    // service key): proves bundle seeds reached the guest jail.
    let value = unsafe { &mut *core::ptr::addr_of_mut!(REGVAL) };
    let status = unsafe {
        RtlQueryRegistryValue(
            b"\\Registry\\Machine\\System\\CurrentControlSet\\Services\\huesostestdrv\0".as_ptr(),
            b"DebugLevel\0".as_ptr(),
            value.as_mut_ptr(),
            value.len(),
        )
    };
    if status != STATUS_SUCCESS || u32::from_le_bytes([value[0], value[1], value[2], value[3]]) != 3 {
        fail(12);
    }
    // ARP probe for the gateway over the real uplink; the sender
    // addresses come from the OID-learned permanent MAC.
    let mac = unsafe { (*ctx).mac };
    let frame = unsafe { &mut *core::ptr::addr_of_mut!(FRAME) };
    frame[0..6].copy_from_slice(&[0xFF; 6]);
    frame[6..12].copy_from_slice(&mac);
    frame[12] = 0x08;
    frame[13] = 0x06; // EtherType ARP
    frame[14..16].copy_from_slice(&1u16.to_be_bytes());
    frame[16..18].copy_from_slice(&0x0800u16.to_be_bytes());
    frame[18] = 6;
    frame[19] = 4;
    frame[20..22].copy_from_slice(&1u16.to_be_bytes()); // oper: request
    frame[22..28].copy_from_slice(&mac);
    frame[28..32].copy_from_slice(&ADAPTER_IP);
    // frame[32..38] (target MAC) stays zeroed filler in a broadcast probe.
    frame[38..42].copy_from_slice(&GATEWAY_IP);
    if unsafe { NdisSendFrame(frame.as_ptr(), frame.len()) } != STATUS_SUCCESS {
        fail(13);
    }
    let rx = unsafe { &mut *core::ptr::addr_of_mut!(RX) };
    let len = unsafe { NdisReceiveFrame(rx.as_mut_ptr(), rx.len()) };
    if len != 42 {
        fail(14);
    }
    // Verify the reply is net-service's ARP answer, not an echo.
    let reply_ok = rx[12] == 0x08
        && rx[13] == 0x06
        && u16::from_be_bytes([rx[20], rx[21]]) == 2
        && rx[6..12] == PEER_MAC
        && rx[22..28] == PEER_MAC
        && rx[28..32] == GATEWAY_IP
        && rx[32..38] == mac
        && rx[38..42] == ADAPTER_IP;
    if !reply_ok {
        fail(15);
    }
    if unsafe { HalReadBarU8(0, RAL0) } != u32::from(MARKER) {
        fail(16);
    }
    unsafe { ExFreePool(ctx as *mut u8) };
    // Graceful bugcheck: the guest shim extracts the journal and
    // exits; control never returns here.
    unsafe { KeBugCheckEx(TEST_DRV_HAPPY_CODE, usize::from(MARKER), 0, 0, 0) }
}

#[panic_handler]
fn panic(_info: &PanicInfo) -> ! {
    // No formatting machinery in the guest: any panic is a driver bug
    // the smoke must see as a hang-free failure signal, so bugcheck.
    unsafe { KeBugCheckEx(TEST_DRV_FAIL_CODE, 0xDEAD, 0, 0, 0) }
}
