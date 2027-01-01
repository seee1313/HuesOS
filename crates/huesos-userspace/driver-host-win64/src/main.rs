//! `driver-host-win64`: minimal real Ring-3 host for Windows `.sys` drivers
//! (Genode model — one driver per host process).
//!
//! Two roles, one binary, selected by the first bootstrap message:
//!
//! * **Parent** (spawned by `init`'s boot self-test or `driver-manager`):
//!   receives the BOOTFS VMO handle, spawns a *guest* copy of itself via
//!   `spawn_elf_from_vmo_with_vmar`, retains the guest root VMAR, materializes
//!   a PE32+ driver image with `huesos-pe`, patches its IAT to the guest's
//!   published shim thunk addresses, maps it W^X into the guest VMAR inside
//!   the day-1 layout regions, and collects the bugcheck report. A graceful
//!   `KeBugCheckEx` lets the guest shim extract the ShadowProxy journal
//!   before exiting; a hard fault (`#PF`) kills only the guest process.
//! * **Guest**: publishes its `extern "win64"` shim thunk table into a shared
//!   info page, waits for `go`, jumps into the driver's `DriverEntry`, and
//!   serves the thunks (`ExAllocatePool2`, HAL BAR access, whole-frame NDIS
//!   send/receive, miniport registration, OID query/set, `MmMapIoSpace`,
//!   registry seed queries) backed by a real `huesos-win-sys`
//!   `SandboxRuntime`.
//!   Transports are selected by the parent's mode line: loopback fakes for
//!   init's boot self-test, or the real bridges — HAL over the
//!   `pci-manager`-minted MMIO `Resource` mapped at `MMIO_BAR_VA`, NDIS
//!   over the `uplink:win64` channel to `net-service` — when
//!   `driver-manager` spawns the parent (win64-smoke builds).
//!
//! v1 scope locks (roadmap §9.5): drivers under test are the hand-assembled
//! synthetic image from the crate lib and, when driver-manager forwards a
//! verified Phase-4 bundle, the clean-room `huesos-test-drv.sys` built from
//! `tools/test-drivers/` (arbitrary PE: parent materializes + IAT-patches
//! it); WRPKRU marking is reserved for Phase 3b — isolation here is the
//! per-process VMAR boundary itself.

#![no_std]
#![no_main]

extern crate alloc;

use alloc::boxed::Box;
use alloc::collections::VecDeque;
use alloc::string::String;
use alloc::vec::Vec;
use core::panic::PanicInfo;

use huesos_abi::audio::{check_header, write_header, AudioOp, AudioStatus};
use huesos_abi::{fault_exit, vmar_flags, vmo_create_flags};
use huesos_audio::ring::{
    init_ring, ring_push_stereo_i16, RingBacking, DEFAULT_RING_FRAMES, DEFAULT_RING_VMO_BYTES,
};
use huesos_driver_host_win64::{
    build_synthetic_pe, thunk_slot_for, SyntheticScenario, AUDIO_RING_VA, DRIVER_BASE,
    GUEST_INFO_MAGIC, HAPPY_BUGCHECK_CODE, INFO_READY_OFFSET, INFO_THUNKS_OFFSET, INFO_VA,
    JOURNAL_VA, OBJ_VA, POOL_VA, POOL_WINDOW_LEN, SHIM_BASE,
    SLOT_DXGK_ACQUIRE_POST_DISPLAY_OWNERSHIP, SLOT_DXGK_APPLY_CONFIG, SLOT_DXGK_ESCAPE,
    SLOT_DXGK_INITIALIZE_DISPLAY_ONLY, SLOT_DXGK_PRESENT_DISPLAY_ONLY, SLOT_EX_ALLOCATE_POOL2,
    SLOT_EX_FREE_POOL, SLOT_HAL_READ_BAR_U8, SLOT_HAL_WRITE_BAR_U8, SLOT_KE_BUGCHECK_EX,
    SLOT_KE_STALL_EXECUTION_PROCESSOR, SLOT_MM_MAP_IO_SPACE, SLOT_NDIS_OID_REQUEST,
    SLOT_NDIS_OID_SET, SLOT_NDIS_RECEIVE_FRAME, SLOT_NDIS_REGISTER_MINIPORT, SLOT_NDIS_SEND_FRAME,
    SLOT_PC_REGISTER_SUBDEVICE, SLOT_PC_SET_STATE, SLOT_PC_SET_VOLUME, SLOT_PC_WRITE_FRAMES,
    SLOT_RTL_QUERY_REGISTRY_VALUE, SLOT_WDF_VERSION_BIND, SYNTHETIC_ENTRY_RVA, TEST_DRV_HAPPY_CODE,
    THUNK_COUNT, WIFI_TEST_DRV_HAPPY_CODE,
};
use huesos_pe::sys_abi::{
    SandboxMemoryLayout, HUESOS_SYS_ABI_VERSION, HUESOS_SYS_MAGIC, KEY_ALL_ACCESS, PKRU_KEY_DRIVER,
    PKRU_KEY_KPCR, PKRU_KEY_PRIVATE_HIVE, PKRU_KEY_SHIM, STATUS_BUFFER_TOO_SMALL, SYS_PAGE_SIZE,
};
use huesos_pe::{
    apply_base_relocations, parse_import_binding, parse_import_descriptor, write_iat_slot,
    ImportSymbol, PeBackend, PeImage, IMAGE_DIRECTORY_ENTRY_BASERELOC,
    IMAGE_DIRECTORY_ENTRY_IMPORT,
};
use huesos_win_sys::pool::PoolPtr;
use huesos_win_sys::{
    decode_shadow_arena, shadow_arena_len, AudioFrameSink, BarGrant, DxgkNullSink, DxgkState,
    HalGrant, HalTransport, NetStackBridge, PortClsNullSink, PortClsState, PortClsWaveFormat,
    SandboxRuntime, ShadowOp, SubdeviceDesc, SHADOW_ARENA_MAGIC, SHADOW_JOURNAL_CAPACITY,
};
use libcanvas::process::Vmar;
use libcanvas::resource::MappedWindow;
use libcanvas::{channel::Channel, println, system, ErrorCode, Vmo};

#[global_allocator]
static HEAP: libcanvas::heap::ScudoHeap = libcanvas::heap::ScudoHeap::new();

const PAGE_SIZE: u64 = 4096;
/// Page-rounded VMO length for the zero-copy journal arena
/// (`shadow_arena_len(1024)` = 266240 B, mapped as 66 pages).
const JOURNAL_VMO_LEN: u64 =
    (shadow_arena_len(SHADOW_JOURNAL_CAPACITY) as u64).div_ceil(PAGE_SIZE) * PAGE_SIZE;
const SELF_ELF_PATH: &str = "/drivers/driver-host-win64.elf";
const KPCR_REGION_LEN: u64 = SYS_PAGE_SIZE;
const PRIVATE_HIVE_REGION_LEN: u64 = 0x1_0000;

/// Guest exit code after a graceful bugcheck report was delivered.
const GUEST_EXIT_BUGCHECK: i64 = 77;
/// Guest exit code when `DriverEntry` returned instead of bugchecking.
const GUEST_EXIT_RETURNED: i64 = 78;

/// VA the guest maps the real e1000e BAR0 window at (own VMAR, clear of
/// the driver/shim day-1 regions and the ELF ASLR window).
const MMIO_BAR_VA: u64 = 0x7520_0000_0000;
/// Capacity of the loopback fake BARs (grow-on-write up to this size).
const LOOPBACK_BAR_CAP: usize = 0x1_0000;
/// `net-service` uplink opcodes (mirror of driver-host-eth/net-service).
const UPLINK_OP_STATE: u8 = 0x01;
const UPLINK_OP_ETH_FRAME: u8 = 0x02;

/// `driver-manager` protocol: parent is bridged and ready to spawn guests.
const DM_READY: &[u8] = b"driver-host:win64:ready";
/// `driver-manager` protocol: parent could not obtain real bridges.
const DM_DEGRADED: &[u8] = b"driver-host:win64:degraded";

fn parse_hex_u64(s: &str) -> Option<u64> {
    let trimmed = s
        .strip_prefix("0x")
        .or_else(|| s.strip_prefix("0X"))
        .unwrap_or(s);
    u64::from_str_radix(trimmed, 16).ok()
}

// ---------------------------------------------------------------------------
// Guest side: loopback transports, SandboxRuntime, win64 thunks
// ---------------------------------------------------------------------------

/// In-memory `HalTransport`: port space, config space, and six BAR windows
/// backed by grow-on-write byte vectors (zero-filled past the written
/// high-water mark, reads beyond it return 0). This is the loopback fake
/// used by init's boot self-test; the real bridge is [`LeaseHalTransport`].
struct LoopbackHal {
    ports: [u8; 0x400],
    config: [u8; 256],
    bars: [Vec<u8>; 6],
    msi_log: Vec<(u64, u32)>,
}

impl LoopbackHal {
    fn new() -> Self {
        Self {
            ports: [0; 0x400],
            config: [0; 256],
            bars: [const { Vec::new() }; 6],
            msi_log: Vec::new(),
        }
    }

    fn put_le_vec(bytes: &mut Vec<u8>, off: usize, size: u8, value: u32) {
        let end = off.saturating_add(size as usize);
        if end > LOOPBACK_BAR_CAP {
            return; // beyond the fake BAR: dropped, like the old fixed array
        }
        if end > bytes.len() {
            bytes.resize(end, 0);
        }
        for i in 0..size as usize {
            bytes[off + i] = (value >> (8 * i)) as u8;
        }
    }

    fn get_le(bytes: &[u8], off: usize, size: u8) -> u32 {
        let mut value = 0u32;
        for i in 0..size as usize {
            if let Some(byte) = bytes.get(off + i) {
                value |= u32::from(*byte) << (8 * i);
            }
        }
        value
    }

    fn put_le(bytes: &mut [u8], off: usize, size: u8, value: u32) {
        for i in 0..size as usize {
            if let Some(slot) = bytes.get_mut(off + i) {
                *slot = (value >> (8 * i)) as u8;
            }
        }
    }
}

impl HalTransport for LoopbackHal {
    fn port_read(&mut self, size: u8, port: u16) -> u32 {
        Self::get_le(&self.ports, port as usize, size)
    }
    fn port_write(&mut self, size: u8, port: u16, value: u32) {
        Self::put_le(&mut self.ports, port as usize, size, value);
    }
    fn config_read(&mut self, offset: u16, size: u8) -> u32 {
        Self::get_le(&self.config, offset as usize, size)
    }
    fn config_write(&mut self, offset: u16, size: u8, value: u32) {
        Self::put_le(&mut self.config, offset as usize, size, value);
    }
    fn bar_read(&mut self, bar_index: u8, offset: u64, size: u8) -> u32 {
        match self.bars.get(bar_index as usize) {
            Some(bar) => Self::get_le(bar, offset as usize, size),
            None => 0,
        }
    }
    fn bar_write(&mut self, bar_index: u8, offset: u64, size: u8, value: u32) {
        if let Some(bar) = self.bars.get_mut(bar_index as usize) {
            Self::put_le_vec(bar, offset as usize, size, value);
        }
    }
    fn msi_write(&mut self, address: u64, data: u32) {
        self.msi_log.push((address, data));
    }
}

/// Loopback `NetStackBridge`: every transmitted frame is echoed straight
/// back as receiveable, so the synthetic miniport's send/receive round-trip
/// completes without a real net-service. v1 fake per roadmap lock.
struct LoopbackBridge {
    pending: VecDeque<Vec<u8>>,
    echoed: u32,
    drained: u32,
    rx_frames: u32,
}

impl LoopbackBridge {
    fn new() -> Self {
        Self {
            pending: VecDeque::new(),
            echoed: 0,
            drained: 0,
            rx_frames: 0,
        }
    }
}

impl NetStackBridge for LoopbackBridge {
    fn drain_tx(&mut self, frame: &[u8]) {
        self.drained = self.drained.saturating_add(1);
        self.echoed = self.echoed.saturating_add(1);
        self.pending.push_back(frame.to_vec());
    }

    fn next_rx(&mut self, out: &mut Vec<u8>) -> bool {
        match self.pending.pop_front() {
            Some(frame) => {
                self.rx_frames = self.rx_frames.saturating_add(1);
                *out = frame;
                true
            }
            None => false,
        }
    }
}

/// Real HAL transport: BAR accesses go to the `pci-manager`-minted MMIO
/// `Resource` window mapped in this guest (the e1000e BAR0). Port/config
/// space has no grant in real mode (reads return 0, writes are dropped)
/// and MSI is unused by the synthetic driver.
struct LeaseHalTransport {
    window: MappedWindow,
}

impl HalTransport for LeaseHalTransport {
    fn port_read(&mut self, _size: u8, _port: u16) -> u32 {
        0
    }
    fn port_write(&mut self, _size: u8, _port: u16, _value: u32) {}
    fn config_read(&mut self, _offset: u16, _size: u8) -> u32 {
        0
    }
    fn config_write(&mut self, _offset: u16, _size: u8, _value: u32) {}
    fn bar_read(&mut self, bar_index: u8, offset: u64, size: u8) -> u32 {
        if bar_index != 0 {
            return 0;
        }
        let off = offset as usize;
        match size {
            1 => u32::from(self.window.read_u8(off)),
            2 => u32::from(self.window.read_u16(off)),
            4 => self.window.read_u32(off),
            _ => 0,
        }
    }
    fn bar_write(&mut self, bar_index: u8, offset: u64, size: u8, value: u32) {
        if bar_index != 0 {
            return;
        }
        let off = offset as usize;
        match size {
            1 => {
                let _ = self.window.write_u8(off, value as u8);
            }
            2 => {
                let _ = self.window.write_u16(off, value as u16);
            }
            4 => {
                let _ = self.window.write_u32(off, value);
            }
            _ => {}
        }
    }
    fn msi_write(&mut self, _address: u64, _data: u32) {}
}

/// Real NDIS bridge: whole Ethernet frames ride the `uplink:win64`
/// channel to `net-service` (eth-host wire format: `UPLINK_OP_ETH_FRAME`
/// prefix on TX, stripped on RX; STATE messages are parent-owned).
struct UplinkNetBridge {
    ch: Channel,
    tx_frames: u32,
    rx_frames: u32,
}

impl UplinkNetBridge {
    fn new(ch: Channel) -> Self {
        Self {
            ch,
            tx_frames: 0,
            rx_frames: 0,
        }
    }
}

impl NetStackBridge for UplinkNetBridge {
    fn drain_tx(&mut self, frame: &[u8]) {
        let mut pkt = alloc::vec![0u8; 1 + frame.len()];
        pkt[0] = UPLINK_OP_ETH_FRAME;
        pkt[1..].copy_from_slice(frame);
        if self.ch.write(&pkt).is_ok() {
            self.tx_frames = self.tx_frames.saturating_add(1);
        }
    }

    fn next_rx(&mut self, out: &mut Vec<u8>) -> bool {
        let mut buf = [0u8; 2048];
        match self.ch.read_into(&mut buf) {
            Ok(n) if n > 1 && buf[0] == UPLINK_OP_ETH_FRAME => {
                out.clear();
                out.extend_from_slice(&buf[1..n]);
                self.rx_frames = self.rx_frames.saturating_add(1);
                true
            }
            _ => false,
        }
    }
}

/// HAL transport selected at guest finalize time (loopback placeholder
/// until the parent's mode line arrives, then swapped for the lease
/// window in real mode — before `DriverEntry` ever runs).
enum HalKind {
    Loopback(Box<LoopbackHal>),
    Lease(LeaseHalTransport),
}

impl HalTransport for HalKind {
    fn port_read(&mut self, size: u8, port: u16) -> u32 {
        match self {
            HalKind::Loopback(hal) => hal.port_read(size, port),
            HalKind::Lease(hal) => hal.port_read(size, port),
        }
    }
    fn port_write(&mut self, size: u8, port: u16, value: u32) {
        match self {
            HalKind::Loopback(hal) => hal.port_write(size, port, value),
            HalKind::Lease(hal) => hal.port_write(size, port, value),
        }
    }
    fn config_read(&mut self, offset: u16, size: u8) -> u32 {
        match self {
            HalKind::Loopback(hal) => hal.config_read(offset, size),
            HalKind::Lease(hal) => hal.config_read(offset, size),
        }
    }
    fn config_write(&mut self, offset: u16, size: u8, value: u32) {
        match self {
            HalKind::Loopback(hal) => hal.config_write(offset, size, value),
            HalKind::Lease(hal) => hal.config_write(offset, size, value),
        }
    }
    fn bar_read(&mut self, bar_index: u8, offset: u64, size: u8) -> u32 {
        match self {
            HalKind::Loopback(hal) => hal.bar_read(bar_index, offset, size),
            HalKind::Lease(hal) => hal.bar_read(bar_index, offset, size),
        }
    }
    fn bar_write(&mut self, bar_index: u8, offset: u64, size: u8, value: u32) {
        match self {
            HalKind::Loopback(hal) => hal.bar_write(bar_index, offset, size, value),
            HalKind::Lease(hal) => hal.bar_write(bar_index, offset, size, value),
        }
    }
    fn msi_write(&mut self, address: u64, data: u32) {
        match self {
            HalKind::Loopback(hal) => hal.msi_write(address, data),
            HalKind::Lease(hal) => hal.msi_write(address, data),
        }
    }
}

/// Net bridge selected at guest finalize time (see [`HalKind`]).
enum BridgeKind {
    Loopback(LoopbackBridge),
    Uplink(UplinkNetBridge),
}

impl BridgeKind {
    /// Frames echoed by the loopback fake (0 in real mode).
    fn echoed(&self) -> u32 {
        match self {
            BridgeKind::Loopback(bridge) => bridge.echoed,
            BridgeKind::Uplink(_) => 0,
        }
    }

    /// Frames delivered to the shim RX path through `next_rx`.
    fn rx_frames(&self) -> u32 {
        match self {
            BridgeKind::Loopback(bridge) => bridge.rx_frames,
            BridgeKind::Uplink(bridge) => bridge.rx_frames,
        }
    }

    fn mode_str(&self) -> &'static str {
        match self {
            BridgeKind::Loopback(_) => "loopback",
            BridgeKind::Uplink(_) => "real",
        }
    }
}

impl NetStackBridge for BridgeKind {
    fn drain_tx(&mut self, frame: &[u8]) {
        match self {
            BridgeKind::Loopback(bridge) => bridge.drain_tx(frame),
            BridgeKind::Uplink(bridge) => bridge.drain_tx(frame),
        }
    }

    fn next_rx(&mut self, out: &mut Vec<u8>) -> bool {
        match self {
            BridgeKind::Loopback(bridge) => bridge.next_rx(out),
            BridgeKind::Uplink(bridge) => bridge.next_rx(out),
        }
    }
}

/// `RingBacking` over the guest-mapped HARB ring VMO: the portcls
/// sink reads/writes the shared ring in place (zero-copy, like the
/// journal arena). Bounds-checked against the ring VMO length.
struct MappedRingStore {
    base: usize,
}

impl RingBacking for MappedRingStore {
    fn read_at(&self, offset: u64, dst: &mut [u8]) -> bool {
        let off = offset as usize;
        let Some(end) = off.checked_add(dst.len()) else {
            return false;
        };
        if end > DEFAULT_RING_VMO_BYTES as usize {
            return false;
        }
        // Bounds re-checked against the guest regions inside
        // `guest_slice_mut`; the slice is used transiently per call.
        match guest_slice_mut(self.base + off, dst.len()) {
            Some(bytes) => {
                dst.copy_from_slice(bytes);
                true
            }
            None => false,
        }
    }
    fn write_at(&mut self, offset: u64, src: &[u8]) -> bool {
        let off = offset as usize;
        let Some(end) = off.checked_add(src.len()) else {
            return false;
        };
        if end > DEFAULT_RING_VMO_BYTES as usize {
            return false;
        }
        match guest_slice_mut(self.base + off, src.len()) {
            Some(bytes) => {
                bytes.copy_from_slice(src);
                true
            }
            None => false,
        }
    }
}

/// Guest portcls frame sink: counting null sink until the ring VMO
/// is mapped, then the shared HARB ring (audio-service data plane).
enum GuestAudioSink {
    Null(PortClsNullSink),
    Ring(MappedRingStore),
}

impl AudioFrameSink for GuestAudioSink {
    fn push_stereo(&mut self, samples: &[i16]) -> usize {
        match self {
            GuestAudioSink::Null(null) => null.push_stereo(samples),
            GuestAudioSink::Ring(store) => ring_push_stereo_i16(store, samples),
        }
    }
    fn flush(&mut self) {
        if let GuestAudioSink::Null(null) = self {
            null.flush();
        }
        // The HARB ring drains via the mixer; a pin STOP needs no
        // ring-side action (unplayed frames age out / EOS on close).
    }
}

/// Guest DXGK display present sink: counting null sink until the
/// present-queue ring VMO is mapped, then the huekrnl present queue
/// (the data plane — presents never touch GOP directly).
enum GuestDisplaySink {
    Null(DxgkNullSink),
    /// Future: present-queue ring VMO (huekrnl present queue data
    /// plane). Not wired up in v1 — the sink is always Null until the
    /// ring VMO is mapped at runtime.
    #[allow(dead_code)]
    Ring(MappedRingStore),
}

impl huesos_win_sys::DisplaySink for GuestDisplaySink {
    fn present(&mut self, surface: &huesos_win_sys::PresentSurface) -> Result<(), i32> {
        match self {
            GuestDisplaySink::Null(null) => null.present(surface),
            GuestDisplaySink::Ring(store) => ring_present_surface(store, surface),
        }
    }
    fn flush(&mut self) {
        if let GuestDisplaySink::Null(null) = self {
            null.flush();
        }
    }
}

/// Push a present surface into the mapped present-queue ring VMO.
fn ring_present_surface(
    store: &mut MappedRingStore,
    surface: &huesos_win_sys::PresentSurface,
) -> Result<(), i32> {
    let bytes = core::mem::size_of::<huesos_win_sys::PresentSurface>();
    let raw = unsafe { core::slice::from_raw_parts(surface as *const _ as *const u8, bytes) };
    if !store.write_at(0, raw) {
        return Err(huesos_pe::sys_abi::STATUS_BUFFER_TOO_SMALL);
    }
    Ok(())
}

struct GuestState {
    runtime: Box<SandboxRuntime>,
    hal: HalKind,
    bridge: BridgeKind,
    boot: Channel,
    /// `MiniportTraits::initialize_ex` VA recorded at registration.
    miniport_init: usize,
    /// `MiniportTraits::driver_context` recorded at registration.
    miniport_ctx: usize,
    /// `MiniportTraits::halt` VA recorded at registration (informational).
    miniport_halt: usize,
    /// Mapped length of the real BAR window (0 in loopback mode);
    /// backs the `MmMapIoSpace` thunk's range answer.
    mmio_mapped_len: u64,
    /// portcls audio pin (Phase 6): format/state/volume journaled,
    /// PCM streamed into the HARB ring sink.
    portcls: PortClsState<GuestAudioSink>,
    /// DXGK display miniport (Phase 6 GPU / HUEKRNL 6a): device
    /// lifecycle, post-display ownership, present queue, config.
    /// The miniport's callback VAs are recorded from the
    /// `KmdodInitData` table.
    dxgk: DxgkState<GuestDisplaySink>,
    /// `DxgkDdiAddDevice` callback VA (from the init-data table).
    dxgk_add_device: usize,
    /// `DxgkDdiStartDevice` callback VA.
    dxgk_start_device: usize,
    /// `DxgkDdiPresentDisplayOnly` callback VA.
    dxgk_present: usize,
    /// `DxgkDdiEscape` callback VA.
    dxgk_escape: usize,
}

/// The single adapter handle the v1 shim hands to miniport callbacks.
const SINGLE_ADAPTER_HANDLE: usize = 1;

static GUEST_STATE: spin::Once<spin::Mutex<GuestState>> = spin::Once::new();

fn guest_state() -> &'static spin::Mutex<GuestState> {
    match GUEST_STATE.get() {
        Some(state) => state,
        None => libcanvas::process::exit(-41),
    }
}

/// The guest layout: same day-1 regions the parent maps into, validated by
/// `SandboxRuntime::new`.
fn guest_layout() -> SandboxMemoryLayout {
    use huesos_pe::sys_abi::PkruDomainRegion;
    SandboxMemoryLayout {
        magic: HUESOS_SYS_MAGIC,
        version: HUESOS_SYS_ABI_VERSION,
        flags: 0,
        driver: PkruDomainRegion {
            base: DRIVER_BASE,
            len: huesos_driver_host_win64::DRIVER_REGION_LEN,
            key: PKRU_KEY_DRIVER,
            flags: 0,
            reserved: [0; 6],
        },
        shim: PkruDomainRegion {
            base: SHIM_BASE,
            len: huesos_driver_host_win64::SHIM_REGION_LEN,
            key: PKRU_KEY_SHIM,
            flags: 0,
            reserved: [0; 6],
        },
        kpcr: PkruDomainRegion {
            base: huesos_driver_host_win64::KPCR_BASE,
            len: KPCR_REGION_LEN,
            key: PKRU_KEY_KPCR,
            flags: 0,
            reserved: [0; 6],
        },
        private_hive: PkruDomainRegion {
            base: huesos_driver_host_win64::PRIVATE_HIVE_BASE,
            len: PRIVATE_HIVE_REGION_LEN,
            key: PKRU_KEY_PRIVATE_HIVE,
            flags: 0,
            reserved: [0; 6],
        },
    }
}

fn init_guest_state(boot: Channel) {
    let runtime = match SandboxRuntime::new(guest_layout(), 0) {
        Ok(runtime) => runtime,
        Err(_) => libcanvas::process::exit(-42),
    };
    // The journal goes live later, in guest_main, directly on the
    // mapped VMO arena (zero-copy); enabling the in-memory backend
    // here would make that arena a secondary copy.
    // Transports start as loopback placeholders and the HAL grant is
    // attached later by `finalize_guest_transports` once the parent's
    // mode line says which bridges this guest runs over (the shim
    // allows exactly one grant attach, and no thunk runs before then).
    GUEST_STATE.call_once(|| {
        spin::Mutex::new(GuestState {
            runtime: Box::new(runtime),
            hal: HalKind::Loopback(Box::new(LoopbackHal::new())),
            bridge: BridgeKind::Loopback(LoopbackBridge::new()),
            boot,
            miniport_init: 0,
            miniport_ctx: 0,
            miniport_halt: 0,
            mmio_mapped_len: 0,
            portcls: PortClsState::new(GuestAudioSink::Null(PortClsNullSink::default())),
            dxgk: DxgkState::new(GuestDisplaySink::Null(DxgkNullSink::default())),
            dxgk_add_device: 0,
            dxgk_start_device: 0,
            dxgk_present: 0,
            dxgk_escape: 0,
        })
    });
}

/// Bridge mode selected by the parent's mode line.
enum GuestMode {
    /// `mode=loopback`: init boot self-test over in-memory fakes.
    Loopback,
    /// `mode=real <base> <len>`: dm parent, synthetic driver over the
    /// real MMIO window + net-service uplink.
    Real(u64, u64),
    /// `mode=bundle <base> <len>`: dm parent forwarding a verified
    /// Phase-4 bundle (arbitrary PE + private HIVE) over the same real
    /// bridges as `Real`.
    Bundle(u64, u64),
}

fn parse_mode_pair(rest: &[u8]) -> Option<(u64, u64)> {
    let text = core::str::from_utf8(rest).ok()?;
    let mut parts = text.split_whitespace();
    Some((parse_hex_u64(parts.next()?)?, parse_hex_u64(parts.next()?)?))
}

/// Parse the parent's bridge-mode line. `None` is malformed.
fn parse_guest_mode(text: &[u8]) -> Option<GuestMode> {
    if text == b"mode=loopback" {
        return Some(GuestMode::Loopback);
    }
    if let Some(rest) = text.strip_prefix(b"mode=real ") {
        let (base, len) = parse_mode_pair(rest)?;
        return Some(GuestMode::Real(base, len));
    }
    if let Some(rest) = text.strip_prefix(b"mode=bundle ") {
        let (base, len) = parse_mode_pair(rest)?;
        return Some(GuestMode::Bundle(base, len));
    }
    None
}

/// Attach the HAL grant and swap in the mode's transports. Runs during
/// the guest handshake, before thunk publication — no driver code can
/// observe the placeholder loopback transports.
fn finalize_guest_transports(
    mmio: Option<libcanvas::Handle>,
    uplink: Option<Channel>,
    mmio_base: u64,
    mmio_len: u64,
) {
    let mut guard = guest_state().lock();
    let mut grant = HalGrant::new(1);
    grant.add_port(0x300, 8);
    match (mmio, uplink) {
        (Some(mmio_handle), Some(uplink_ch)) => {
            let map_len = mmio_len & !0xFFF;
            if map_len == 0 {
                println!("[driver-host-win64] guest: real MMIO len {mmio_len:#x} unusable");
                libcanvas::process::exit(-49);
            }
            // Device window is driver-domain (key 0): fixture code
            // dereferences the mapped VA directly under driver PKRU.
            let flags = vmar_flags::READ
                | vmar_flags::WRITE
                | vmar_flags::USER
                | vmar_flags::SPECIFIC
                | vmar_flags::protection_key(libcanvas::pkru::DOMAIN_DRIVER);
            match MappedWindow::map(mmio_handle, 0, MMIO_BAR_VA, map_len, flags) {
                Ok(window) => {
                    grant.add_bar(BarGrant {
                        bar_index: 0,
                        phys_base: mmio_base,
                        len: mmio_len,
                        io_space: false,
                    });
                    guard.mmio_mapped_len = map_len;
                    guard.hal = HalKind::Lease(LeaseHalTransport { window });
                    guard.bridge = BridgeKind::Uplink(UplinkNetBridge::new(uplink_ch));
                    println!(
                        "[driver-host-win64] guest: real bridges attached                          mmio=0x{mmio_base:x}+0x{mmio_len:x} va=0x{MMIO_BAR_VA:x}"
                    );
                }
                Err(e) => {
                    println!("[driver-host-win64] guest: MMIO map failed: {}", e.as_str());
                    libcanvas::process::exit(-49);
                }
            }
        }
        _ => {
            grant.add_bar(BarGrant {
                bar_index: 0,
                phys_base: 0xF800_0000,
                len: LOOPBACK_BAR_CAP as u64,
                io_space: false,
            });
        }
    }
    grant.msi_vector_total = 4;
    grant.msi_address_base = 0xFEE0_0000;
    if guard.runtime.attach_hal_grant(grant).is_err() {
        libcanvas::process::exit(-43);
    }
}

/// True when `[ptr, ptr+len)` lies inside a mapped guest region the shim is
/// allowed to touch on the driver's behalf (driver image or shim pages).
fn guest_range_ok(ptr: usize, len: usize) -> bool {
    let end = match ptr.checked_add(len) {
        Some(end) => end as u64,
        None => return false,
    };
    let start = ptr as u64;
    let in_region = |base: u64, region_len: u64| start >= base && end <= base + region_len;
    in_region(DRIVER_BASE, huesos_driver_host_win64::DRIVER_REGION_LEN)
        || in_region(SHIM_BASE, huesos_driver_host_win64::SHIM_REGION_LEN)
}

fn guest_read(ptr: usize, len: usize) -> Option<Vec<u8>> {
    if !guest_range_ok(ptr, len) {
        return None;
    }
    // SAFETY: range checked against the guest regions the parent mapped RW/R
    // into this VMAR at fixed VAs; the pointer came from driver code that
    // only received VAs inside those same regions from the thunks.
    let bytes = unsafe { core::slice::from_raw_parts(ptr as *const u8, len) };
    Some(bytes.to_vec())
}

/// Mutable slice over a range-checked guest region. The slice
/// aliases the pages the parent mapped RW into this VMAR at fixed
/// VAs; callers must keep uses transient and never hold two slices
/// over overlapping ranges at once. The one long-lived exception is
/// the journal arena slice, whose region is touched only through
/// the hal arena backend under the guest-state lock.
fn guest_slice_mut(ptr: usize, len: usize) -> Option<&'static mut [u8]> {
    if !guest_range_ok(ptr, len) {
        return None;
    }
    // SAFETY: range checked against the guest regions (driver/shim)
    // mapped RW for exactly this purpose.
    Some(unsafe { core::slice::from_raw_parts_mut(ptr as *mut u8, len) })
}

fn guest_write(ptr: usize, data: &[u8]) -> bool {
    match guest_slice_mut(ptr, data.len()) {
        Some(bytes) => {
            bytes.copy_from_slice(data);
            true
        }
        None => false,
    }
}

/// Read a NUL-terminated string out of guest memory. Byte-wise through
/// the range-checked `guest_read`, so the scan never overreads a page
/// boundary; bounded at 512 bytes.
fn guest_read_cstr(ptr: usize) -> Option<alloc::string::String> {
    const MAX_CSTR: usize = 512;
    let mut bytes: Vec<u8> = Vec::new();
    for i in 0..MAX_CSTR {
        let byte = guest_read(ptr.checked_add(i)?, 1)?[0];
        if byte == 0 {
            return Some(alloc::string::String::from_utf8_lossy(&bytes).into_owned());
        }
        bytes.push(byte);
    }
    None
}

/// Normalize a driver-supplied registry path to the jail's absolute
/// NT form (`\\Registry\\Machine\\System\\CurrentControlSet\\...`)
/// that `zw_open_key(None, ...)` resolves: the full form passes
/// through; the `/Services/<id>/...` shorthand gains the prefix;
/// anything else is joined verbatim and left for the win-sys jail
/// parser to accept or reject (relative paths need an open handle,
/// which this thunk does not fabricate in v1).
fn registry_jail_path(path: &str) -> alloc::string::String {
    let mut segments: Vec<&str> = Vec::new();
    for seg in path.split(['/', '\\']) {
        if !seg.is_empty() && seg != "." {
            segments.push(seg);
        }
    }
    let rooted = segments
        .first()
        .is_some_and(|s| s.eq_ignore_ascii_case("Registry"));
    let services = segments.len() >= 2 && segments[0].eq_ignore_ascii_case("Services");
    if rooted {
        segments.join("\\")
    } else if services {
        let mut out = alloc::string::String::from("Registry\\Machine\\System\\CurrentControlSet");
        for seg in &segments {
            out.push('\\');
            out.push_str(seg);
        }
        out
    } else {
        segments.join("\\")
    }
}

fn le_usize(bytes: &[u8]) -> usize {
    let mut value = 0usize;
    for (i, byte) in bytes.iter().enumerate() {
        value |= (*byte as usize) << (8 * i);
    }
    value
}

fn le_u64(bytes: &[u8]) -> u64 {
    let mut value = 0u64;
    for (i, byte) in bytes.iter().enumerate() {
        value |= (*byte as u64) << (8 * i);
    }
    value
}

/// RAII PKRU widener for shim thunks (Phase 3b): driver code runs
/// with shim/KPCR/HIVE domains denied (`driver_pkru()`), but a thunk
/// is trusted host code that must touch those pages (info/HIVE
/// reads, journal state), so entry drops rights to allow-all and
/// every return path — including early returns — restores the
/// caller's value via Drop. Without PKU both calls are no-ops.
/// `KeBugCheckEx` deliberately skips the guard (it never returns).
struct PkruAllowAll(u32);

impl PkruAllowAll {
    fn new() -> Self {
        let saved = libcanvas::pkru::rdpkru();
        libcanvas::pkru::wrpkru(0);
        Self(saved)
    }
}

impl Drop for PkruAllowAll {
    fn drop(&mut self) {
        libcanvas::pkru::wrpkru(self.0);
    }
}

/// `ExAllocatePool2(flags, size, tag) -> PVOID`. The returned VA points into
/// the mapped pool scratch window (`POOL_VA + PoolPtr offset`) so driver
/// code can really dereference it; metadata lives in the win-sys pool.
extern "win64" fn thunk_ex_allocate_pool2(flags: u64, size: usize, tag: u32) -> usize {
    let _pkru_allow = PkruAllowAll::new();
    let mut guard = guest_state().lock();
    match guard.runtime.pool.ex_allocate_pool2(flags, size, tag) {
        Ok(ptr) => {
            let va = (POOL_VA + ptr.0 as u64) as usize;
            let fits_window = ptr
                .0
                .checked_add(size)
                .is_some_and(|end| end as u64 <= POOL_WINDOW_LEN);
            if size > 0 && fits_window {
                let _ = guest_write(va, &[huesos_driver_host_win64::SYNTHETIC_MARKER]);
            }
            va
        }
        Err(_) => 0,
    }
}

/// `ExFreePool(ptr)`: validates against pool metadata, then zeroes the
/// scratch bytes.
extern "win64" fn thunk_ex_free_pool(ptr: usize) {
    let _pkru_allow = PkruAllowAll::new();
    if (ptr as u64) < POOL_VA || (ptr as u64) >= POOL_VA + POOL_WINDOW_LEN {
        return;
    }
    let offset = ptr - POOL_VA as usize;
    let mut guard = guest_state().lock();
    let size = guard
        .runtime
        .pool
        .slice(PoolPtr(offset))
        .map(|bytes| bytes.len())
        .unwrap_or(0);
    if guard.runtime.pool.ex_free_pool(PoolPtr(offset)).is_ok() && size > 0 {
        let zeros = alloc::vec![0u8; size];
        let _ = guest_write(ptr, &zeros);
    }
}

/// `KeBugCheckEx(code, p1..p4)`: records the crash in the sandbox runtime,
/// extracts the shadow journal, reports it to the parent, and exits the
/// guest process. Never returns (by design — that is the point of a
/// bugcheck).
extern "win64" fn thunk_ke_bug_check_ex(code: u32, p1: u64, p2: u64, p3: u64, p4: u64) -> usize {
    let message = {
        let mut guard = guest_state().lock();
        let report = guard.runtime.ke_bug_check_ex(code, p1, p2, p3, p4);
        // Counts come straight from the arena (in-place scan): the
        // journal is never copied out of the VMO, and the parent
        // re-derives the same numbers from the VMO after we exit.
        let (journal_ops, bar_ops, net_ops) = guard.runtime.hal_shadow_stats();
        alloc::format!(
            "WIN64BUGCHECK code={} journal_ops={} bar_ops={} net_ops={} echoed={} rx_frames={} mode={} pending_tx={} leaked_pool={} p1={:#x} p2={:#x} audio_frames={} audio_state={}",
            report.code,
            journal_ops,
            bar_ops,
            net_ops,
            guard.bridge.echoed(),
            guard.bridge.rx_frames(),
            guard.bridge.mode_str(),
            report.pending_tx_frames,
            report.leaked_pool_allocs,
            report.params[0],
            report.params[1],
            guard.portcls.frames_pushed(),
            guard.portcls.state(),
        )
    };
    {
        let guard = guest_state().lock();
        let _ = guard.boot.write(message.as_bytes());
    }
    libcanvas::process::exit(GUEST_EXIT_BUGCHECK);
}

/// `HalWriteBarU8(bar_index, offset, value) -> NTSTATUS` through the hal
/// shim policy into the loopback transport (journaled).
extern "win64" fn thunk_hal_write_bar_u8(bar_index: usize, offset: usize, value: usize) -> i32 {
    let _pkru_allow = PkruAllowAll::new();
    let mut guard = guest_state().lock();
    let GuestState { runtime, hal, .. } = &mut *guard;
    match runtime.hal_write_bar(bar_index as u8, offset as u64, 1, value as u32, hal) {
        Ok(()) => 0,
        Err(status) => status,
    }
}

/// `HalReadBarU8(bar_index, offset) -> u32` through the hal shim.
extern "win64" fn thunk_hal_read_bar_u8(bar_index: usize, offset: usize) -> u32 {
    let _pkru_allow = PkruAllowAll::new();
    let mut guard = guest_state().lock();
    let GuestState { runtime, hal, .. } = &mut *guard;
    runtime
        .hal_read_bar(bar_index as u8, offset as u64, 1, hal)
        .unwrap_or(0)
}

/// `NdisSendFrame(ptr, len) -> NTSTATUS`: copies the whole frame out of
/// guest memory, queues it in the shim TX ring, and pumps it through the
/// bridge (loopback echo, or out the real uplink to net-service).
extern "win64" fn thunk_ndis_send_frame(ptr: usize, len: usize) -> i32 {
    let _pkru_allow = PkruAllowAll::new();
    let Some(frame) = guest_read(ptr, len) else {
        return huesos_pe::sys_abi::STATUS_INVALID_PARAMETER;
    };
    let mut guard = guest_state().lock();
    match guard.runtime.ndis_send_frame(&frame) {
        Ok(()) => {
            let GuestState {
                runtime, bridge, ..
            } = &mut *guard;
            runtime.ndis_pump(bridge);
            0
        }
        Err(status) => status,
    }
}

/// `NdisReceiveFrame(ptr, cap) -> len`: drives the bridge until a frame
/// lands in the shim RX ring, then copies it into guest memory. The
/// loopback echo is already queued by the send pump; the real uplink
/// needs a round trip through net-service, so poll briefly (bounded).
/// Returns 0 when nothing arrives within the budget.
extern "win64" fn thunk_ndis_receive_frame(ptr: usize, cap: usize) -> usize {
    let _pkru_allow = PkruAllowAll::new();
    const RX_BUDGET_NS: u64 = 2_000_000_000;
    let deadline = system::monotonic_ns()
        .unwrap_or(0)
        .saturating_add(RX_BUDGET_NS);
    loop {
        {
            let mut guard = guest_state().lock();
            let GuestState {
                runtime, bridge, ..
            } = &mut *guard;
            runtime.ndis_pump(bridge);
            let mut frame: Vec<u8> = Vec::new();
            if let Some(len) = runtime.ndis_poll_rx(&mut frame) {
                let copied = len.min(cap);
                if copied > 0 && !guest_write(ptr, &frame[..copied]) {
                    return 0;
                }
                return copied;
            }
        }
        if system::monotonic_ns().unwrap_or(0) >= deadline {
            return 0;
        }
        libcanvas::system::sleep_ms(1);
    }
}

/// `NdisMRegisterMiniportDriver(driver_object, registry_path, traits)`:
/// records the traits, then calls `InitializeEx(adapter, context,
/// registry_path)` synchronously (real NDIS registers asynchronously;
/// v1 keeps the single-adapter smoke deterministic). The callback runs
/// *without* the state lock held — it re-enters other thunks.
extern "win64" fn thunk_ndis_register_miniport(
    _driver_object: usize,
    registry_path: usize,
    traits_ptr: usize,
) -> i32 {
    let _pkru_allow = PkruAllowAll::new();
    let invalid = huesos_pe::sys_abi::STATUS_INVALID_PARAMETER;
    let Some(traits) = guest_read(traits_ptr, 32) else {
        return invalid;
    };
    let size = u32::from_le_bytes([traits[0], traits[1], traits[2], traits[3]]);
    let context = le_usize(&traits[8..16]);
    let init = le_usize(&traits[16..24]);
    let halt = le_usize(&traits[24..32]);
    if size < 32 || init == 0 {
        return invalid;
    }
    {
        let mut guard = guest_state().lock();
        guard.miniport_init = init;
        guard.miniport_ctx = context;
        guard.miniport_halt = halt;
    }
    // SAFETY: `init` came from the driver's own traits table, which the
    // shim just range-checked inside the mapped image; the win64 call
    // (single adapter handle, driver context, registry path) matches
    // the MiniportInitializeEx contract the thunk table documents. The
    // callback runs in the guest jail and may re-enter thunks (which
    // take the now-unlocked state mutex).
    // The InitializeEx callback is driver code: run it fenced
    // (shim/KPCR/HIVE denied); it may re-enter thunks, whose
    // PkruAllowAll guards widen and restore correctly when nested.
    libcanvas::pkru::with_pkru(libcanvas::pkru::driver_pkru(), || unsafe {
        let callback: unsafe extern "win64" fn(usize, usize, usize) -> i32 =
            core::mem::transmute(init);
        callback(SINGLE_ADAPTER_HANDLE, context, registry_path)
    })
}

/// `NdisOidRequest(adapter, oid, out, out_cap) -> byte count | NTSTATUS`:
/// served synchronously from the sandbox NDIS engine (the same engine
/// whose accepted sets journal ShadowProxy class ops).
extern "win64" fn thunk_ndis_oid_request(
    _adapter: usize,
    oid: u32,
    out_ptr: usize,
    out_cap: usize,
) -> i32 {
    let _pkru_allow = PkruAllowAll::new();
    const MAX_OID_BUFFER: usize = 65_536;
    if out_cap == 0 {
        return huesos_pe::sys_abi::STATUS_INVALID_PARAMETER;
    }
    let mut buf = alloc::vec![0u8; out_cap.min(MAX_OID_BUFFER)];
    let n = {
        let mut guard = guest_state().lock();
        match guard.runtime.ndis_oid_query(oid, &mut buf) {
            Ok(n) => n,
            Err(status) => return status,
        }
    };
    if n > 0 && !guest_write(out_ptr, &buf[..n]) {
        return huesos_pe::sys_abi::STATUS_INVALID_PARAMETER;
    }
    n as i32
}

/// `NdisOidSet(adapter, oid, ptr, len) -> NTSTATUS`.
extern "win64" fn thunk_ndis_oid_set(_adapter: usize, oid: u32, ptr: usize, len: usize) -> i32 {
    let _pkru_allow = PkruAllowAll::new();
    let Some(data) = guest_read(ptr, len) else {
        return huesos_pe::sys_abi::STATUS_INVALID_PARAMETER;
    };
    let mut guard = guest_state().lock();
    match guard.runtime.ndis_oid_set(oid, &data) {
        Ok(()) => 0,
        Err(status) => status,
    }
}

/// `MmMapIoSpace(phys, len) -> VA`: v1 returns the guest's single real
/// BAR window (`MMIO_BAR_VA`, mapped by `finalize_guest_transports`);
/// the physical argument is advisory (one device per jail). Returns 0
/// when no real window is attached (loopback) or `len` exceeds it.
extern "win64" fn thunk_mm_map_io_space(_phys: u64, len: usize) -> usize {
    let _pkru_allow = PkruAllowAll::new();
    let mapped = guest_state().lock().mmio_mapped_len;
    if len == 0 || mapped == 0 || len as u64 > mapped {
        return 0;
    }
    MMIO_BAR_VA as usize
}

/// `KeStallExecutionProcessor(microseconds)`: bounded busy-wait (capped
/// at 1 s so a bogus argument cannot wedge the guest forever).
extern "win64" fn thunk_ke_stall_execution_processor(microseconds: u32) {
    let _pkru_allow = PkruAllowAll::new();
    const MAX_STALL_US: u64 = 1_000_000;
    let budget_ns = u64::from(microseconds).min(MAX_STALL_US) * 1_000;
    let start = system::monotonic_ns().unwrap_or(0);
    while system::monotonic_ns().unwrap_or(0).saturating_sub(start) < budget_ns {
        core::hint::spin_loop();
    }
}

/// `RtlQueryRegistryValue(path, name, out, out_cap) -> NTSTATUS`:
/// resolves against the attached private HIVE (bundle seeds land here).
/// `STATUS_BUFFER_TOO_SMALL` still copies the `out_cap` prefix.
extern "win64" fn thunk_rtl_query_registry_value(
    path_ptr: usize,
    name_ptr: usize,
    out_ptr: usize,
    out_cap: usize,
) -> i32 {
    let _pkru_allow = PkruAllowAll::new();
    let invalid = huesos_pe::sys_abi::STATUS_INVALID_PARAMETER;
    let (Some(path), Some(name)) = (guest_read_cstr(path_ptr), guest_read_cstr(name_ptr)) else {
        return invalid;
    };
    let key_path = registry_jail_path(&path);
    let mut guard = guest_state().lock();
    let key = match guard.runtime.zw_open_key(None, &key_path, KEY_ALL_ACCESS) {
        Ok(key) => key,
        Err(status) => return status,
    };
    let queried = guard.runtime.zw_query_value_key(key, &name);
    let _ = guard.runtime.zw_close_key(key);
    let (_reg_type, data) = match queried {
        Ok(value) => value,
        Err(status) => return status,
    };
    let copied = data.len().min(out_cap);
    if copied > 0 && !guest_write(out_ptr, &data[..copied]) {
        return invalid;
    }
    if data.len() > out_cap {
        return STATUS_BUFFER_TOO_SMALL;
    }
    0
}

/// KMDF-shaped stub entry points handed to the guest through the
/// `WdfVersionBind` function table (fixture track). They run in the
/// guest jail process as plain `extern "win64"` functions: create
/// calls only publish a synthetic handle through the out-pointer and
/// return success — the jail has no framework objects to model, and
/// the driver's real configuration path afterwards is NDIS OIDs.
extern "win64" fn wdf_stub_driver_create(
    _driver_object: usize,
    _registry_path: usize,
    _attrs: usize,
    _config: usize,
    out_handle: usize,
) -> i32 {
    wdf_write_handle(out_handle, 0x0000_1000_0001)
}

extern "win64" fn wdf_stub_device_create(
    _device_init: usize,
    _attrs: usize,
    out_handle: usize,
) -> i32 {
    wdf_write_handle(out_handle, 0x0000_2000_0001)
}

extern "win64" fn wdf_stub_queue_create(
    _device: usize,
    _config: usize,
    _attrs: usize,
    out_handle: usize,
) -> i32 {
    wdf_write_handle(out_handle, 0x0000_3000_0001)
}

extern "win64" fn wdf_stub_noop() -> i32 {
    0
}

fn wdf_write_handle(out_ptr: usize, handle: u64) -> i32 {
    if out_ptr == 0 {
        return huesos_pe::sys_abi::STATUS_INVALID_PARAMETER;
    }
    if guest_write(out_ptr, &handle.to_le_bytes()) {
        0
    } else {
        huesos_pe::sys_abi::STATUS_INVALID_PARAMETER
    }
}

/// `WdfVersionBind(bind_info_ptr) -> NTSTATUS` (wdfldr.sys). The guest
/// passes a `WdfBindInfoStub`-layout struct (48B) naming its function
/// table and version; the jail validates the header, fills the table
/// with the stub entry points above (extra slots get the no-op), and
/// journals the bind. This is the fixture-first minimal WDF surface:
/// exactly the create-shaped calls the clean-room fixture makes.
extern "win64" fn thunk_wdf_version_bind(bind_info_ptr: usize) -> i32 {
    let _pkru_allow = PkruAllowAll::new();
    const BIND_INFO_LEN: usize = 48;
    // func_count@28 (u32), func_table_va@32 (u64) in the repr(C) layout.
    let Some(raw) = guest_read(bind_info_ptr, BIND_INFO_LEN) else {
        return huesos_pe::sys_abi::STATUS_INVALID_PARAMETER;
    };
    let u32_at =
        |off: usize| u32::from_le_bytes([raw[off], raw[off + 1], raw[off + 2], raw[off + 3]]);
    let u64_at = |off: usize| {
        u64::from_le_bytes([
            raw[off],
            raw[off + 1],
            raw[off + 2],
            raw[off + 3],
            raw[off + 4],
            raw[off + 5],
            raw[off + 6],
            raw[off + 7],
        ])
    };
    let info = huesos_pe::sys_abi::WdfBindInfoStub {
        size: u32_at(0),
        reserved: u32_at(4),
        component_va: u64_at(8),
        version: huesos_pe::sys_abi::WdfVersion {
            major: u32_at(16),
            minor: u32_at(20),
            build: u32_at(24),
        },
        func_count: u32_at(28),
        func_table_va: u64_at(32),
        module_va: u64_at(40),
    };
    if huesos_pe::sys_abi::validate_wdf_bind_info(&info).is_err()
        || info.func_count == 0
        || info.func_count > 4096
        || info.func_table_va == 0
    {
        return huesos_pe::sys_abi::STATUS_INVALID_PARAMETER;
    }
    let stubs: [u64; 4] = [
        wdf_stub_driver_create as *const () as usize as u64,
        wdf_stub_device_create as *const () as usize as u64,
        wdf_stub_queue_create as *const () as usize as u64,
        wdf_stub_noop as *const () as usize as u64,
    ];
    let mut table = alloc::vec![0u8; info.func_count as usize * 8];
    for (i, slot) in table.chunks_exact_mut(8).enumerate() {
        let addr = stubs[i.min(stubs.len() - 1)];
        slot.copy_from_slice(&addr.to_le_bytes());
    }
    if !guest_write(info.func_table_va as usize, &table) {
        return huesos_pe::sys_abi::STATUS_INVALID_PARAMETER;
    }
    guest_state()
        .lock()
        .runtime
        .record_wdf_bound(info.func_count);
    0
}

/// `PcRegisterSubdevice(desc_ptr) -> NTSTATUS` (portcls.sys, Phase 6):
/// reads the 24-byte shim descriptor from guest memory, commits the
/// pin format, and journals it for ShadowProxy replay.
extern "win64" fn thunk_pc_register_subdevice(desc_ptr: usize) -> i32 {
    let _pkru_allow = PkruAllowAll::new();
    let Some(raw) = guest_read(desc_ptr, 24) else {
        return huesos_pe::sys_abi::STATUS_INVALID_PARAMETER;
    };
    let size = u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]);
    if size < 24 {
        return huesos_pe::sys_abi::STATUS_INVALID_PARAMETER;
    }
    let desc = SubdeviceDesc {
        pin_id: u32::from_le_bytes([raw[4], raw[5], raw[6], raw[7]]),
        format: PortClsWaveFormat {
            sample_rate_hz: u32::from_le_bytes([raw[8], raw[9], raw[10], raw[11]]),
            channels: raw[12],
            bits_per_sample: raw[13],
            valid_bits: raw[14],
        },
    };
    let mut guard = guest_state().lock();
    match guard.portcls.register_subdevice(desc) {
        Ok(()) => {
            guard
                .runtime
                .hal
                .record_class_op(ShadowOp::AudioCommitFormat {
                    sample_rate_hz: desc.format.sample_rate_hz,
                    channels: desc.format.channels,
                    bits_per_sample: desc.format.bits_per_sample,
                });
            huesos_pe::sys_abi::STATUS_SUCCESS
        }
        Err(status) => status,
    }
}

/// `PcPinSetState(state) -> NTSTATUS` (portcls.sys KS pin machine).
extern "win64" fn thunk_pc_set_state(state: u32) -> i32 {
    let _pkru_allow = PkruAllowAll::new();
    let mut guard = guest_state().lock();
    match guard.portcls.set_state(state) {
        Ok(()) => huesos_pe::sys_abi::STATUS_SUCCESS,
        Err(status) => status,
    }
}

/// `PcWriteFrames(ptr, frames) -> frames_consumed | NTSTATUS`
/// (portcls.sys): interleaved s16 stereo PCM from guest memory into
/// the HARB ring (or the counting null sink in loopback).
extern "win64" fn thunk_pc_write_frames(ptr: usize, frames: usize) -> i32 {
    let _pkru_allow = PkruAllowAll::new();
    let byte_len = frames.saturating_mul(4);
    let Some(raw) = guest_read(ptr, byte_len) else {
        return huesos_pe::sys_abi::STATUS_INVALID_PARAMETER;
    };
    let mut samples = alloc::vec![0i16; frames * 2];
    for (i, pair) in raw.chunks_exact(2).enumerate() {
        samples[i] = i16::from_le_bytes([pair[0], pair[1]]);
    }
    let mut guard = guest_state().lock();
    match guard.portcls.write_pcm(&samples) {
        Ok(consumed) => consumed as i32,
        Err(status) => status,
    }
}

/// `PcSetVolume(pct_x10, mute) -> NTSTATUS` (portcls.sys), journaled.
extern "win64" fn thunk_pc_set_volume(pct_x10: u32, mute: u32) -> i32 {
    let _pkru_allow = PkruAllowAll::new();
    let mut guard = guest_state().lock();
    match guard.portcls.set_volume(pct_x10, mute != 0) {
        Ok(()) => {
            guard.runtime.hal.record_class_op(ShadowOp::AudioSetVolume {
                volume_pct_x10: pct_x10,
                mute: mute != 0,
            });
            huesos_pe::sys_abi::STATUS_SUCCESS
        }
        Err(status) => status,
    }
}

/// The single display device handle the v1 DXGK shim hands to miniport
/// callbacks (mirrors `SINGLE_ADAPTER_HANDLE` for NDIS).
const SINGLE_DISPLAY_DEVICE: usize = 1;

/// `DxgkInitializeDisplayOnlyDriver(obj, reg_path, init_data) -> NTSTATUS`
/// (dxgkrnl.sys, Phase 6 GPU / HUEKRNL 6a): reads the `KmdodInitData`
/// function-pointer table from guest memory, validates the version via
/// the shim state machine, records the callback VAs, then synchronously
/// drives the device lifecycle — invoking the miniport's `AddDevice`
/// then `StartDevice` callbacks (mirrors
/// `NdisMRegisterMiniportDriver` → `initialize_ex`). The callbacks run
/// fenced (driver code) and may re-enter thunks.
extern "win64" fn thunk_dxgk_initialize_display_only(
    _driver_object: usize,
    _registry_path: usize,
    init_data_ptr: usize,
) -> i32 {
    use huesos_driver_host_win64::KmdodInitDataHost;
    let invalid = huesos_pe::sys_abi::STATUS_INVALID_PARAMETER;
    let Some(raw) = guest_read(init_data_ptr, core::mem::size_of::<KmdodInitDataHost>()) else {
        return invalid;
    };
    let init = KmdodInitDataHost {
        version: u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]),
        _pad: u32::from_le_bytes([raw[4], raw[5], raw[6], raw[7]]),
        add_device: le_usize(&raw[8..16]),
        start_device: le_usize(&raw[16..24]),
        stop_device: le_usize(&raw[24..32]),
        remove_device: le_usize(&raw[32..40]),
        present_display_only: le_usize(&raw[40..48]),
        escape: le_usize(&raw[48..56]),
        query_interface: le_usize(&raw[56..64]),
        query_adapter_info: le_usize(&raw[64..72]),
        unload: le_usize(&raw[72..80]),
        is_supported_vidpn: le_usize(&raw[80..88]),
        commit_vidpn: le_usize(&raw[88..96]),
        set_vidpn_source_address: le_usize(&raw[96..104]),
    };
    let init_data = huesos_win_sys::KmdodInitData {
        version: init.version,
        _pad: init._pad,
        add_device: init.add_device,
        start_device: init.start_device,
        stop_device: init.stop_device,
        remove_device: init.remove_device,
        present_display_only: init.present_display_only,
        escape: init.escape,
        query_interface: init.query_interface,
        query_adapter_info: init.query_adapter_info,
        unload: init.unload,
        is_supported_vidpn: init.is_supported_vidpn,
        commit_vidpn: init.commit_vidpn,
        set_vidpn_source_address: init.set_vidpn_source_address,
    };
    // Validate + record the table (state stays Uninitialized).
    {
        let mut guard = guest_state().lock();
        if let Err(status) = guard.dxgk.initialize_display_only(&init_data) {
            return status;
        }
        guard.dxgk_add_device = init.add_device;
        guard.dxgk_start_device = init.start_device;
        guard.dxgk_present = init.present_display_only;
        guard.dxgk_escape = init.escape;
    }
    // Drive AddDevice (callback runs fenced, may re-enter thunks).
    let add_va = init.add_device;
    let add_status = libcanvas::pkru::with_pkru(libcanvas::pkru::driver_pkru(), || unsafe {
        let cb: unsafe extern "win64" fn(usize) -> i32 = core::mem::transmute(add_va);
        cb(SINGLE_DISPLAY_DEVICE)
    });
    if add_status != huesos_pe::sys_abi::STATUS_SUCCESS {
        return add_status;
    }
    {
        let mut guard = guest_state().lock();
        if let Err(status) = guard.dxgk.mark_added() {
            return status;
        }
    }
    // Drive StartDevice.
    let start_va = init.start_device;
    let start_status = libcanvas::pkru::with_pkru(libcanvas::pkru::driver_pkru(), || unsafe {
        let cb: unsafe extern "win64" fn(usize) -> i32 = core::mem::transmute(start_va);
        cb(SINGLE_DISPLAY_DEVICE)
    });
    if start_status != huesos_pe::sys_abi::STATUS_SUCCESS {
        return start_status;
    }
    let mut guard = guest_state().lock();
    match guard.dxgk.mark_started() {
        Ok(()) => huesos_pe::sys_abi::STATUS_SUCCESS,
        Err(status) => status,
    }
}

/// `DxgkCbAcquirePostDisplayOwnership(device, surface_desc) -> NTSTATUS`
/// (dxgkrnl.sys): the shim grants the miniport the GOP framebuffer.
/// Journals `DisplayAcquireOwnership` for ShadowProxy replay.
extern "win64" fn thunk_dxgk_acquire_post_display_ownership(
    _device: usize,
    surface_id: u64,
) -> i32 {
    let _pkru_allow = PkruAllowAll::new();
    let mut guard = guest_state().lock();
    match guard.dxgk.acquire_post_display_ownership() {
        Ok(()) => {
            guard
                .runtime
                .hal
                .record_class_op(ShadowOp::DisplayAcquireOwnership { surface_id });
            huesos_pe::sys_abi::STATUS_SUCCESS
        }
        Err(status) => status,
    }
}

/// `DxgkDdiPresentDisplayOnly(device, surface_desc) -> NTSTATUS`
/// (dxgkrnl.sys): the shim invokes the miniport's present callback (the
/// MMIO flip) first, then accepts + journals the present through the
/// display sink. The callback runs fenced and may re-enter thunks.
extern "win64" fn thunk_dxgk_present_display_only(_device: usize, surface_ptr: usize) -> i32 {
    use huesos_driver_host_win64::PresentSurfaceHost;
    let invalid = huesos_pe::sys_abi::STATUS_INVALID_PARAMETER;
    let Some(raw) = guest_read(surface_ptr, core::mem::size_of::<PresentSurfaceHost>()) else {
        return invalid;
    };
    let surface = huesos_win_sys::PresentSurface {
        surface_id: le_u64(&raw[0..8]),
        width: u32::from_le_bytes([raw[8], raw[9], raw[10], raw[11]]),
        height: u32::from_le_bytes([raw[12], raw[13], raw[14], raw[15]]),
        stride: u32::from_le_bytes([raw[16], raw[17], raw[18], raw[19]]),
        config_stamp: le_u64(&raw[24..32]),
    };
    // Validate + accept through the shim state machine (gates state +
    // ownership + surface validity, pushes to the sink).
    let accept_status = {
        let mut guard = guest_state().lock();
        guard.dxgk.accept_present(&surface)
    };
    if let Err(status) = accept_status {
        return status;
    }
    // Journal the accepted present.
    {
        let mut guard = guest_state().lock();
        guard.runtime.hal.record_class_op(ShadowOp::DisplayPresent {
            surface_id: surface.surface_id,
            config_stamp: surface.config_stamp,
        });
    }
    // Invoke the miniport's present callback (the actual flip). Runs
    // fenced; its status is returned to the caller.
    let present_va = {
        let guard = guest_state().lock();
        guard.dxgk_present
    };
    if present_va == 0 {
        return huesos_pe::sys_abi::STATUS_NOT_SUPPORTED;
    }
    libcanvas::pkru::with_pkru(libcanvas::pkru::driver_pkru(), || unsafe {
        let cb: unsafe extern "win64" fn(usize, usize) -> i32 = core::mem::transmute(present_va);
        cb(SINGLE_DISPLAY_DEVICE, surface_ptr)
    })
}

/// `DxgkDdiEscape(device, code, data) -> NTSTATUS` (dxgkrnl.sys):
/// allowlist-filtered escape. The miniport callback is invoked only for
/// accepted codes; rejected codes return `STATUS_NOT_SUPPORTED`.
extern "win64" fn thunk_dxgk_escape(_device: usize, code: u32, data_ptr: usize) -> i32 {
    let _pkru_allow = PkruAllowAll::new();
    // Allowlist gate first.
    let allowed = {
        let mut guard = guest_state().lock();
        guard.dxgk.escape_allowed(code)
    };
    if let Err(status) = allowed {
        return status;
    }
    // Invoke the miniport's escape callback (fenced).
    let escape_va = {
        let guard = guest_state().lock();
        guard.dxgk_escape
    };
    if escape_va == 0 {
        return huesos_pe::sys_abi::STATUS_NOT_SUPPORTED;
    }
    libcanvas::pkru::with_pkru(libcanvas::pkru::driver_pkru(), || unsafe {
        let cb: unsafe extern "win64" fn(usize, u32, usize) -> i32 =
            core::mem::transmute(escape_va);
        cb(SINGLE_DISPLAY_DEVICE, code, data_ptr)
    })
}

/// `DxgkDdiApplyConfig(device, config_desc) -> NTSTATUS` (dxgkrnl.sys):
/// commits a display config snapshot. Journals `DisplayCommitConfig`.
extern "win64" fn thunk_dxgk_apply_config(_device: usize, config_ptr: usize) -> i32 {
    use huesos_driver_host_win64::DisplayConfigHost;
    let invalid = huesos_pe::sys_abi::STATUS_INVALID_PARAMETER;
    let Some(raw) = guest_read(config_ptr, core::mem::size_of::<DisplayConfigHost>()) else {
        return invalid;
    };
    let config = huesos_win_sys::DisplayConfig {
        width: u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]),
        height: u32::from_le_bytes([raw[4], raw[5], raw[6], raw[7]]),
        refresh_hz: u32::from_le_bytes([raw[8], raw[9], raw[10], raw[11]]),
        config_stamp: le_u64(&raw[16..24]),
        plane_count: raw[24],
    };
    let mut guard = guest_state().lock();
    match guard.dxgk.apply_config(&config) {
        Ok(_prior) => {
            guard
                .runtime
                .hal
                .record_class_op(ShadowOp::DisplayCommitConfig {
                    width: config.width,
                    height: config.height,
                    refresh_hz: config.refresh_hz,
                    config_stamp: config.config_stamp,
                    plane_count: config.plane_count,
                });
            huesos_pe::sys_abi::STATUS_SUCCESS
        }
        Err(status) => status,
    }
}

fn thunk_table() -> [u64; THUNK_COUNT] {
    let mut table = [0u64; THUNK_COUNT];
    table[SLOT_EX_ALLOCATE_POOL2] = thunk_ex_allocate_pool2 as *const () as usize as u64;
    table[SLOT_EX_FREE_POOL] = thunk_ex_free_pool as *const () as usize as u64;
    table[SLOT_KE_BUGCHECK_EX] = thunk_ke_bug_check_ex as *const () as usize as u64;
    table[SLOT_HAL_WRITE_BAR_U8] = thunk_hal_write_bar_u8 as *const () as usize as u64;
    table[SLOT_HAL_READ_BAR_U8] = thunk_hal_read_bar_u8 as *const () as usize as u64;
    table[SLOT_NDIS_SEND_FRAME] = thunk_ndis_send_frame as *const () as usize as u64;
    table[SLOT_NDIS_RECEIVE_FRAME] = thunk_ndis_receive_frame as *const () as usize as u64;
    table[SLOT_NDIS_REGISTER_MINIPORT] = thunk_ndis_register_miniport as *const () as usize as u64;
    table[SLOT_NDIS_OID_REQUEST] = thunk_ndis_oid_request as *const () as usize as u64;
    table[SLOT_NDIS_OID_SET] = thunk_ndis_oid_set as *const () as usize as u64;
    table[SLOT_MM_MAP_IO_SPACE] = thunk_mm_map_io_space as *const () as usize as u64;
    table[SLOT_KE_STALL_EXECUTION_PROCESSOR] =
        thunk_ke_stall_execution_processor as *const () as usize as u64;
    table[SLOT_RTL_QUERY_REGISTRY_VALUE] =
        thunk_rtl_query_registry_value as *const () as usize as u64;
    table[SLOT_WDF_VERSION_BIND] = thunk_wdf_version_bind as *const () as usize as u64;
    table[SLOT_PC_REGISTER_SUBDEVICE] = thunk_pc_register_subdevice as *const () as usize as u64;
    table[SLOT_PC_SET_STATE] = thunk_pc_set_state as *const () as usize as u64;
    table[SLOT_PC_WRITE_FRAMES] = thunk_pc_write_frames as *const () as usize as u64;
    table[SLOT_PC_SET_VOLUME] = thunk_pc_set_volume as *const () as usize as u64;
    table[SLOT_DXGK_INITIALIZE_DISPLAY_ONLY] =
        thunk_dxgk_initialize_display_only as *const () as usize as u64;
    table[SLOT_DXGK_ACQUIRE_POST_DISPLAY_OWNERSHIP] =
        thunk_dxgk_acquire_post_display_ownership as *const () as usize as u64;
    table[SLOT_DXGK_PRESENT_DISPLAY_ONLY] =
        thunk_dxgk_present_display_only as *const () as usize as u64;
    table[SLOT_DXGK_ESCAPE] = thunk_dxgk_escape as *const () as usize as u64;
    table[SLOT_DXGK_APPLY_CONFIG] = thunk_dxgk_apply_config as *const () as usize as u64;
    table
}

type DriverEntryFn = unsafe extern "win64" fn(usize, usize) -> i32;

/// Map the synthetic image sections from `backing` into the caller's own
/// VMAR at `DRIVER_BASE` (header page + per-section W^X flags). The guest
/// runs this itself: the kernel only lets a process map into its own VMAR
/// once it has started (launch-window rule), so the parent cannot do it.
fn guest_map_image(
    self_vmar: &Vmar,
    backing: &Vmo,
    scenario: SyntheticScenario,
) -> ParentResult<()> {
    let pe_bytes = build_synthetic_pe(scenario);
    let pe = PeImage::parse(&pe_bytes.bytes).map_err(|_| "guest pe parse")?;
    let hdr_len = align_up(u64::from(pe.optional().size_of_headers), PAGE_SIZE);
    if hdr_len > 0 {
        map_page(
            self_vmar,
            backing,
            0,
            DRIVER_BASE,
            hdr_len,
            vmar_flags::READ
                | vmar_flags::USER
                | vmar_flags::SPECIFIC
                | vmar_flags::protection_key(libcanvas::pkru::DOMAIN_DRIVER),
        )?;
    }
    for sec in pe.sections() {
        let span = u64::from(sec.mapped_len());
        if span == 0 {
            continue;
        }
        let sec_start = align_down(u64::from(sec.virtual_address), PAGE_SIZE);
        let sec_end = align_up(u64::from(sec.virtual_address) + span, PAGE_SIZE);
        let sec_len = sec_end.saturating_sub(sec_start);
        if sec_len == 0 {
            continue;
        }
        let flags = if sec.is_executable() {
            vmar_flags::READ
                | vmar_flags::EXECUTE
                | vmar_flags::USER
                | vmar_flags::SPECIFIC
                | vmar_flags::protection_key(libcanvas::pkru::DOMAIN_DRIVER)
        } else if sec.is_writable() {
            vmar_flags::READ
                | vmar_flags::WRITE
                | vmar_flags::USER
                | vmar_flags::SPECIFIC
                | vmar_flags::protection_key(libcanvas::pkru::DOMAIN_DRIVER)
        } else {
            vmar_flags::READ
                | vmar_flags::USER
                | vmar_flags::SPECIFIC
                | vmar_flags::protection_key(libcanvas::pkru::DOMAIN_DRIVER)
        };
        map_page(
            self_vmar,
            backing,
            sec_start,
            DRIVER_BASE + sec_start,
            sec_len,
            flags,
        )?;
    }
    Ok(())
}

/// Map an arbitrary *materialized* PE (the parent's backing VMO holds
/// headers at offset 0 and sections at their RVAs) into the caller's own
/// VMAR at `DRIVER_BASE`, returning the entry-point RVA. Only the
/// headers are parsed (one 64 KiB window read) — the parent already
/// validated and materialized the whole image.
fn guest_map_bundle_image(self_vmar: &Vmar, backing: &Vmo) -> ParentResult<u32> {
    let mut window = alloc::vec![0u8; 64 * 1024];
    let read = backing
        .read(0, &mut window)
        .map_err(|_| "bundle header read")?;
    let pe = PeImage::parse_headers(&window[..read]).map_err(|_| "bundle pe parse")?;
    let hdr_len = align_up(u64::from(pe.optional().size_of_headers), PAGE_SIZE);
    if hdr_len > 0 {
        map_page(
            self_vmar,
            backing,
            0,
            DRIVER_BASE,
            hdr_len,
            vmar_flags::READ
                | vmar_flags::USER
                | vmar_flags::SPECIFIC
                | vmar_flags::protection_key(libcanvas::pkru::DOMAIN_DRIVER),
        )?;
    }
    for sec in pe.sections() {
        let span = u64::from(sec.mapped_len());
        if span == 0 {
            continue;
        }
        let sec_start = align_down(u64::from(sec.virtual_address), PAGE_SIZE);
        let sec_end = align_up(u64::from(sec.virtual_address) + span, PAGE_SIZE);
        let sec_len = sec_end.saturating_sub(sec_start);
        if sec_len == 0 {
            continue;
        }
        let flags = if sec.is_executable() {
            vmar_flags::READ
                | vmar_flags::EXECUTE
                | vmar_flags::USER
                | vmar_flags::SPECIFIC
                | vmar_flags::protection_key(libcanvas::pkru::DOMAIN_DRIVER)
        } else if sec.is_writable() {
            vmar_flags::READ
                | vmar_flags::WRITE
                | vmar_flags::USER
                | vmar_flags::SPECIFIC
                | vmar_flags::protection_key(libcanvas::pkru::DOMAIN_DRIVER)
        } else {
            vmar_flags::READ
                | vmar_flags::USER
                | vmar_flags::SPECIFIC
                | vmar_flags::protection_key(libcanvas::pkru::DOMAIN_DRIVER)
        };
        map_page(
            self_vmar,
            backing,
            sec_start,
            DRIVER_BASE + sec_start,
            sec_len,
            flags,
        )?;
    }
    Ok(pe.optional().address_of_entry_point)
}

/// Blocking receive of the next handle message, expecting `want` as its
/// label. `read_handle` is non-blocking (ChannelReadEtc without wait), so
/// poll with `read_optional_handle_timeout` until the parent delivers.
fn guest_recv_handle(want: &[u8], code: i64) -> libcanvas::Handle {
    let deadline = libcanvas::system::monotonic_ns()
        .unwrap_or(0)
        .saturating_add(10_000_000_000);
    loop {
        let guard = guest_state().lock();
        let mut label = [0u8; 32];
        match guard.boot.read_optional_handle_timeout(&mut label, 50) {
            Ok((n, Some(handle))) if &label[..n] == want => return handle,
            Ok((n, Some(handle))) => {
                println!(
                    "[driver-host-win64] guest: unexpected handle label {}",
                    String::from_utf8_lossy(&label[..n])
                );
                drop(handle);
                libcanvas::process::exit(code);
            }
            Ok(_) => libcanvas::process::exit(code),
            Err(_) => {
                drop(guard);
                if libcanvas::system::monotonic_ns().unwrap_or(0) >= deadline {
                    println!("[driver-host-win64] guest: timeout waiting for handle");
                    libcanvas::process::exit(code);
                }
            }
        }
    }
}

fn guest_main(boot: Channel) -> ! {
    init_guest_state(boot);
    // Self-mapping handshake (acpi-manager pattern): the parent hands us
    // our own root VMAR plus the shared VMOs, then the scenario; we map
    // everything into our own address space, publish the thunk table,
    // and only then report ready.
    let (self_vmar, info_vmo, pool_vmo, obj_vmo, journal_vmo, hive_vmo, scenario, mode_bridges) = {
        // Bridge-mode line first: loopback (init smoke), real
        // (dm-spawned parent forwards the MMIO window + uplink handles
        // right after `self-vmar`, before the shared pages), or bundle
        // (real bridges plus a `hive-vmo` after the shared pages).
        let mode = {
            let guard = guest_state().lock();
            let mut text = [0u8; 64];
            match guard.boot.read_into_blocking(&mut text) {
                Ok(n) => match parse_guest_mode(&text[..n]) {
                    Some(mode) => mode,
                    None => {
                        println!("[driver-host-win64] guest: malformed mode line");
                        libcanvas::process::exit(-39)
                    }
                },
                Err(_) => {
                    println!("[driver-host-win64] guest: mode recv failed");
                    libcanvas::process::exit(-39)
                }
            }
        };
        let bundle = matches!(mode, GuestMode::Bundle(..));
        let self_vmar = Vmar::from_handle(guest_recv_handle(b"self-vmar", -40));
        let mode_bridges = match mode {
            GuestMode::Real(mmio_base, mmio_len) | GuestMode::Bundle(mmio_base, mmio_len) => {
                let mmio_handle = guest_recv_handle(b"mmio-vmo", -49);
                let uplink_handle = guest_recv_handle(b"uplink-net", -49);
                // Phase 6: the parent always supplies an audio ring
                // VMO in real modes (audio-service stream ring when
                // bridged, parent loopback ring otherwise).
                let ring_vmo = Vmo::from_handle(guest_recv_handle(b"audio-ring", -49));
                (
                    Some(mmio_handle),
                    Some(Channel::from_handle(uplink_handle)),
                    mmio_base,
                    mmio_len,
                    Some(ring_vmo),
                )
            }
            GuestMode::Loopback => (None, None, 0, 0, None),
        };
        let info_vmo = Vmo::from_handle(guest_recv_handle(b"info-vmo", -41));
        let pool_vmo = Vmo::from_handle(guest_recv_handle(b"pool-vmo", -42));
        let obj_vmo = Vmo::from_handle(guest_recv_handle(b"obj-vmo", -43));
        let journal_vmo = Vmo::from_handle(guest_recv_handle(b"journal-vmo", -43));
        let hive_vmo = if bundle {
            Some(Vmo::from_handle(guest_recv_handle(b"hive-vmo", -44)))
        } else {
            None
        };
        let guard = guest_state().lock();
        let mut text = [0u8; 64];
        // `None` scenario = bundle mode (arbitrary PE from the backing
        // VMO, entry RVA read from its own headers).
        let scenario = match guard.boot.read_into_blocking(&mut text) {
            Ok(n) if &text[..n] == b"scenario=bugcheck" && !bundle => {
                Some(SyntheticScenario::Bugcheck)
            }
            Ok(n) if &text[..n] == b"scenario=hardfault" && !bundle => {
                Some(SyntheticScenario::HardFault)
            }
            Ok(n) if &text[..n] == b"scenario=bundle" && bundle => None,
            _ => {
                println!("[driver-host-win64] guest: scenario recv failed");
                libcanvas::process::exit(-44)
            }
        };
        (
            self_vmar,
            info_vmo,
            pool_vmo,
            obj_vmo,
            journal_vmo,
            hive_vmo,
            scenario,
            mode_bridges,
        )
    };
    let (mmio_handle, uplink_ch, mmio_base, mmio_len, ring_vmo) = mode_bridges;
    // Bundle mode: attach the parent-forwarded private HIVE (HCR bytes
    // driver-manager generated from the verified bundle) so the
    // driver's registry seed queries resolve inside the jail.
    if let Some(hive_vmo) = &hive_vmo {
        let mut hive = alloc::vec![0u8; PRIVATE_HIVE_REGION_LEN as usize];
        let read = match hive_vmo.read(0, &mut hive) {
            Ok(n) => n,
            Err(_) => libcanvas::process::exit(-52),
        };
        hive.truncate(read);
        let mut guard = guest_state().lock();
        if guard.runtime.attach_private_hive_hcr(&hive).is_err() {
            println!("[driver-host-win64] guest: private HIVE attach failed");
            libcanvas::process::exit(-52);
        }
        println!(
            "[driver-host-win64] guest: private HIVE attached ({}B)",
            hive.len()
        );
    }
    finalize_guest_transports(mmio_handle, uplink_ch, mmio_base, mmio_len);
    // Protection-key domains (Phase 3b): info/object pages are shim
    // bookkeeping (key 1, fenced from driver code), the pool window
    // is driver scratch (key 0). KPCR/HIVE stay runtime-internal in
    // v1 (no backing pages are mapped for them), so their layout
    // keys 2/3 are reserved, not yet installed anywhere.
    let shared_base =
        vmar_flags::READ | vmar_flags::WRITE | vmar_flags::USER | vmar_flags::SPECIFIC;
    for (vmo, addr, len, key) in [
        (&info_vmo, INFO_VA, PAGE_SIZE, libcanvas::pkru::DOMAIN_SHIM),
        (
            &pool_vmo,
            POOL_VA,
            POOL_WINDOW_LEN,
            libcanvas::pkru::DOMAIN_DRIVER,
        ),
        (&obj_vmo, OBJ_VA, PAGE_SIZE, libcanvas::pkru::DOMAIN_SHIM),
        (
            &journal_vmo,
            JOURNAL_VA,
            JOURNAL_VMO_LEN,
            libcanvas::pkru::DOMAIN_SHIM,
        ),
    ] {
        let flags = shared_base | vmar_flags::protection_key(key);
        if let Err(e) = map_page(&self_vmar, vmo, 0, addr, len, flags) {
            println!("[driver-host-win64] guest: shared map failed addr=0x{addr:x}: {e}");
            libcanvas::process::exit(-45);
        }
    }
    drop(info_vmo);
    drop(pool_vmo);
    drop(obj_vmo);
    drop(journal_vmo);
    // The journal now lives in the mapped arena: every shim-recorded
    // op writes its commit slot directly in the shared VMO, so a hard
    // fault in the driver still leaves committed entries readable by
    // the parent (zero-copy; no guest-private VecDeque anywhere).
    {
        let arena_len = shadow_arena_len(SHADOW_JOURNAL_CAPACITY);
        // JOURNAL_VMO_LEN bytes were just mapped RW at JOURNAL_VA;
        // the slice never escapes the shim domain and is only
        // touched under the guest-state lock (see `guest_slice_mut`).
        match guest_slice_mut(JOURNAL_VA as usize, arena_len) {
            Some(arena) => {
                let mut guard = guest_state().lock();
                if !guard.runtime.hal_enable_shadow_arena(arena) {
                    println!("[driver-host-win64] guest: journal arena init failed");
                    libcanvas::process::exit(-53);
                }
            }
            None => {
                println!("[driver-host-win64] guest: journal arena out of range");
                libcanvas::process::exit(-53);
            }
        }
    }
    // Phase 6 audio ring: map the HARB VMO (shim domain — driver
    // code never sees it) and bind it as the portcls sink.
    if let Some(ring_vmo) = &ring_vmo {
        let flags = shared_base | vmar_flags::protection_key(libcanvas::pkru::DOMAIN_SHIM);
        if let Err(e) = map_page(
            &self_vmar,
            ring_vmo,
            0,
            AUDIO_RING_VA,
            DEFAULT_RING_VMO_BYTES,
            flags,
        ) {
            println!(
                "[driver-host-win64] guest: audio ring map failed addr=0x{AUDIO_RING_VA:x}: {e}"
            );
            libcanvas::process::exit(-54);
        }
        let mut guard = guest_state().lock();
        guard
            .portcls
            .replace_sink(GuestAudioSink::Ring(MappedRingStore {
                base: AUDIO_RING_VA as usize,
            }));
    }
    drop(ring_vmo);
    // Publish the thunk table into the shared info page at INFO_VA.
    // Ready flag goes last.
    let mut table_bytes = [0u8; THUNK_COUNT * 8];
    for (i, va) in thunk_table().iter().enumerate() {
        table_bytes[i * 8..i * 8 + 8].copy_from_slice(&va.to_le_bytes());
    }
    if !guest_write(INFO_VA as usize, &GUEST_INFO_MAGIC.to_le_bytes())
        || !guest_write(INFO_VA as usize + INFO_THUNKS_OFFSET, &table_bytes)
    {
        libcanvas::process::exit(-44);
    }
    core::sync::atomic::compiler_fence(core::sync::atomic::Ordering::SeqCst);
    if !guest_write(INFO_VA as usize + INFO_READY_OFFSET, &1u32.to_le_bytes()) {
        libcanvas::process::exit(-45);
    }
    {
        let guard = guest_state().lock();
        if guard.boot.write(b"guest-ready").is_err() {
            libcanvas::process::exit(-46);
        }
    }
    // Image backing arrives after the parent patches the IAT; map it
    // W^X into our own VMAR, then wait for "go".
    let backing = Vmo::from_handle(guest_recv_handle(b"image-vmo", -47));
    println!("[driver-host-win64] guest: image-vmo received, mapping");
    let entry_rva = match scenario {
        Some(scenario) => {
            if let Err(e) = guest_map_image(&self_vmar, &backing, scenario) {
                println!("[driver-host-win64] guest: image map failed: {e}");
                libcanvas::process::exit(-48);
            }
            SYNTHETIC_ENTRY_RVA
        }
        None => match guest_map_bundle_image(&self_vmar, &backing) {
            Ok(rva) => rva,
            Err(e) => {
                println!("[driver-host-win64] guest: bundle map failed: {e}");
                libcanvas::process::exit(-48);
            }
        },
    };
    println!("[driver-host-win64] guest: image mapped");
    drop(backing);
    let mut command = [0u8; 32];
    let length = {
        let guard = guest_state().lock();
        match guard.boot.read_into_blocking(&mut command) {
            Ok(length) => length,
            Err(_) => libcanvas::process::exit(-47),
        }
    };
    if &command[..length] != b"go" {
        libcanvas::process::exit(-48);
    }
    let (leaf1_ecx, leaf7_edx) = libcanvas::pkru::probe_debug();
    println!(
        "[driver-host-win64] guest jumping to DriverEntry (pkru supported={} driver_pkru=0x{:x} leaf1_ecx=0x{leaf1_ecx:x} leaf7_edx=0x{leaf7_edx:x})",
        libcanvas::pkru::pke_supported(),
        libcanvas::pkru::driver_pkru()
    );
    let entry_va = DRIVER_BASE + u64::from(entry_rva);
    // DriverEntry is driver code: run fenced (shim/KPCR/HIVE denied)
    // when PKU is live; thunks re-widen via PkruAllowAll. PKRU does
    // not gate instruction fetch, so the key-0 RX text still runs.
    let status = libcanvas::pkru::with_pkru(libcanvas::pkru::driver_pkru(), || {
        // SAFETY: the guest mapped the synthetic image RX at DRIVER_BASE
        // itself and the parent completed the IAT patch before sending
        // the backing VMO; entry follows the win64 ABI
        // (RCX = driver object, RDX = registry path scratch).
        unsafe {
            let entry: DriverEntryFn = core::mem::transmute(entry_va as usize);
            entry(OBJ_VA as usize, (OBJ_VA + 0x800) as usize)
        }
    });
    {
        let guard = guest_state().lock();
        let _ = guard
            .boot
            .write(alloc::format!("WIN64RETURNED status={status}").as_bytes());
    }
    libcanvas::process::exit(GUEST_EXIT_RETURNED);
}
// ---------------------------------------------------------------------------
// Parent side: spawn guest, map PE, patch IAT, collect report
// ---------------------------------------------------------------------------

fn align_up(value: u64, align: u64) -> u64 {
    value.saturating_add(align - 1) & !(align - 1)
}

fn align_down(value: u64, align: u64) -> u64 {
    value & !(align - 1)
}

type ParentResult<T> = Result<T, &'static str>;

/// Parse the BOOTFS directory (`HBOOTFS1` header + 216-byte entries) and
/// return `(offset, len)` of `path`.
fn bootfs_find_entry(bootfs: &Vmo, path: &str) -> ParentResult<(u64, u64)> {
    let mut header = [0u8; 16];
    if bootfs
        .read(0, &mut header)
        .map_err(|_| "bootfs header read")?
        != 16
        || &header[..8] != b"HBOOTFS1"
    {
        return Err("bad bootfs header");
    }
    let count = u32::from_le_bytes(header[8..12].try_into().map_err(|_| "bootfs count")?) as u64;
    let mut entry = [0u8; 216];
    for index in 0..count {
        let off = 16 + index * 216;
        if bootfs
            .read(off, &mut entry)
            .map_err(|_| "bootfs entry read")?
            != 216
        {
            return Err("bootfs entry short read");
        }
        let name_end = entry[..192].iter().position(|b| *b == 0).unwrap_or(192);
        if core::str::from_utf8(&entry[..name_end]).unwrap_or("") == path {
            let offset = u64::from_le_bytes(entry[192..200].try_into().map_err(|_| "offset")?);
            let len = u64::from_le_bytes(entry[200..208].try_into().map_err(|_| "len")?);
            return Ok((offset, len));
        }
    }
    Err("guest ELF not in bootfs")
}

fn map_page(
    root_vmar: &Vmar,
    vmo: &Vmo,
    vmo_offset: u64,
    addr: u64,
    len: u64,
    flags: u32,
) -> ParentResult<()> {
    root_vmar
        .map(vmo, vmo_offset, addr, len, flags)
        .map(|_| ())
        .map_err(|e| {
            println!(
                "[driver-host-win64] vmar map failed addr=0x{addr:x} len=0x{len:x} \
             vmo_off=0x{vmo_offset:x} flags=0x{flags:x}: {}",
                e.as_str()
            );
            "guest vmar map"
        })
}

fn create_vmo(len: u64, flags: u32) -> ParentResult<Vmo> {
    Vmo::create_with_flags(len, flags).map_err(|_| "guest vmo create")
}

/// Materialize a PE (synthetic or bundle) into a fresh backing VMO
/// with its IAT patched to the guest thunk VAs, rebased to `base`.
/// The guest maps the sections into its own VMAR (see
/// `guest_map_image`/`guest_map_bundle_image`); the parent must not.
fn build_image_vmo(
    pe_bytes: &[u8],
    thunk_vas: &[u64; THUNK_COUNT],
    base: u64,
) -> ParentResult<Vmo> {
    let pe = PeImage::parse(pe_bytes).map_err(|_| "PE parse")?;
    if pe.backend().map_err(|_| "PE backend")? != PeBackend::WinKernelDriver {
        return Err("PE is not a kernel driver");
    }
    // Day-1 layout limit: the pool window sits at a fixed offset
    // inside the driver region; images must fit below it.
    if u64::from(pe.optional().size_of_image) > POOL_VA - DRIVER_BASE {
        return Err("PE image exceeds day-1 driver region");
    }
    let aligned_len = align_up(u64::from(pe.optional().size_of_image), PAGE_SIZE);
    let mut staging = alloc::vec![0u8; aligned_len as usize];
    pe.materialize_into(&mut staging)
        .map_err(|_| "PE materialize")?;
    let reloc_dir = pe.data_directory(IMAGE_DIRECTORY_ENTRY_BASERELOC);
    apply_base_relocations(&mut staging, reloc_dir, pe.optional().image_base, base)
        .map_err(|_| "PE relocations")?;

    // Resolve imports against the guest thunk table (staging patch first,
    // so the mapped pages never need write access on code paths).
    let import_dir = pe.data_directory(IMAGE_DIRECTORY_ENTRY_IMPORT);
    let mut unresolved: Option<String> = None;
    let mut patches: Vec<(u32, u64)> = Vec::new();
    let mut desc_idx = 0usize;
    while let Some(desc) =
        parse_import_descriptor(&staging, import_dir, desc_idx).map_err(|_| "import desc")?
    {
        let mut thunk_idx = 0usize;
        while let Some(binding) =
            parse_import_binding(&staging, &desc, thunk_idx).map_err(|_| "import binding")?
        {
            match binding.symbol {
                ImportSymbol::ByName { name, .. } => match thunk_slot_for(desc.dll_name, name) {
                    Some(slot) if thunk_vas[slot] != 0 => {
                        patches.push((binding.iat_slot_rva, thunk_vas[slot]));
                    }
                    _ => {
                        unresolved = Some(alloc::format!("{}!{}", desc.dll_name, name));
                    }
                },
                ImportSymbol::ByOrdinal(_) => {
                    unresolved = Some(alloc::format!("{}!#ordinal", desc.dll_name));
                }
            }
            thunk_idx += 1;
        }
        desc_idx += 1;
    }
    if let Some(name) = unresolved {
        println!("[driver-host-win64] unsupported import: {name}");
        return Err("unsupported driver import");
    }
    for (slot_rva, va) in patches {
        write_iat_slot(&mut staging, slot_rva, va).map_err(|_| "iat patch")?;
    }

    let backing = create_vmo(aligned_len, vmo_create_flags::EXECUTABLE)?;
    backing.write(0, &staging).map_err(|_| "image vmo write")?;
    Ok(backing)
}
fn parse_kv(message: &str, key: &str) -> Option<i64> {
    let needle = alloc::format!("{key}=");
    let start = message.find(&needle)? + needle.len();
    let digits: String = message[start..]
        .chars()
        .take_while(|c| c.is_ascii_digit() || *c == '-')
        .collect();
    digits.parse().ok()
}

fn wait_message(
    channel: &Channel,
    process: &libcanvas::process::Process,
    timeout_ns: u64,
) -> Option<String> {
    let deadline = system::monotonic_ns()
        .unwrap_or(0)
        .saturating_add(timeout_ns);
    while system::monotonic_ns().unwrap_or(0) < deadline {
        let mut buf = [0u8; 256];
        if let Ok(len) = channel.read_into_timeout(&mut buf, 20) {
            return Some(String::from_utf8_lossy(&buf[..len]).into_owned());
        }
        if let Ok(Some(_)) = process.poll_exit() {
            // One last non-blocking drain before declaring silence.
            let mut buf = [0u8; 256];
            if let Ok(len) = channel.read_into(&mut buf) {
                if len > 0 {
                    return Some(String::from_utf8_lossy(&buf[..len]).into_owned());
                }
            }
            return None;
        }
    }
    None
}

/// A verified importer bundle forwarded by driver-manager: the `.sys`
/// image bytes and the generated private-HIVE (HCR) bytes, each in its
/// own VMO (lengths ride the bootstrap labels).
struct BundlePayload {
    sys: Vmo,
    sys_len: u64,
    hive: Vmo,
    hive_len: u64,
}

/// Real-bridge handles collected from the bootstrap channel (dm spawn
/// only). Consumed by the first scenario that runs in real mode.
struct ScenarioBridges {
    mmio: Option<(libcanvas::Handle, u64, u64)>,
    uplink: Option<Channel>,
    bundle: Option<BundlePayload>,
    /// audio-service client channel (Phase 6), when driver-manager
    /// bridged it; consumed by the first real scenario.
    audio: Option<Channel>,
}

/// Which driver image a scenario run loads into the guest.
enum RunKind {
    Synthetic(SyntheticScenario),
    /// Arbitrary PE from the driver-manager-forwarded bundle.
    Bundle,
}

/// Recover `(journal_ops, bar_ops, net_ops, dropped)` from the shared
/// arena VMO after the guest exited — the hard-fault path (and, as a
/// cross-check, the graceful one). Returns `None` when the arena
/// header does not validate.
fn journal_counts_from_vmo(vmo: &Vmo) -> Option<(usize, usize, usize, u64)> {
    let mut bytes = alloc::vec![0u8; JOURNAL_VMO_LEN as usize];
    if vmo.read(0, &mut bytes).ok()? != bytes.len() {
        return None;
    }
    let snapshot = decode_shadow_arena(&bytes)?;
    let mut bar = 0usize;
    let mut net = 0usize;
    for entry in &snapshot.entries {
        match entry.op {
            ShadowOp::BarWrite { .. } => bar += 1,
            ShadowOp::NetSetMac { .. }
            | ShadowOp::NetSetMtu { .. }
            | ShadowOp::NetSetMulticast { .. }
            | ShadowOp::NetSetLink { .. }
            | ShadowOp::NetSetPacketFilter { .. } => net += 1,
            _ => {}
        }
    }
    Some((snapshot.entries.len(), bar, net, snapshot.dropped_ops))
}

fn run_scenario(
    bootfs: &Vmo,
    elf_offset: u64,
    elf_len: u64,
    kind: RunKind,
    bridges: &mut ScenarioBridges,
) -> ParentResult<()> {
    let synthetic = matches!(kind, RunKind::Synthetic(_));
    let want_real = !synthetic || matches!(kind, RunKind::Synthetic(SyntheticScenario::Bugcheck));
    let name = match kind {
        RunKind::Synthetic(SyntheticScenario::Bugcheck) => "bugcheck",
        RunKind::Synthetic(SyntheticScenario::HardFault) => "hardfault",
        RunKind::Bundle => "bundle",
    };
    let bundle_payload = if synthetic {
        None
    } else {
        bridges.bundle.take()
    };
    if !synthetic && bundle_payload.is_none() {
        return Err("bundle scenario without bundle payload");
    }
    // The guest materializes a by-value SandboxRuntime (~0.9 MiB frame)
    // in init_guest_state; the default 512 KiB stack overflows there.
    let (process, root_vmar, guest_boot) =
        libcanvas::process::spawn_elf_from_vmo_with_vmar_and_stack(
            "win64-guest",
            bootfs,
            elf_offset,
            elf_len,
            1024 * 1024, // 1 MiB: guest SandboxRuntime frame is ~0.9 MiB; default 512 KiB overflows
        )
        .map_err(|_| "spawn guest")?;
    let fail = |stage: &'static str, process: &libcanvas::process::Process| -> ParentResult<()> {
        let _ = process.terminate(1);
        Err(stage)
    };

    let info_vmo = match create_vmo(PAGE_SIZE, 0) {
        Ok(vmo) => vmo,
        Err(e) => return fail(e, &process),
    };
    let pool_vmo = match create_vmo(POOL_WINDOW_LEN, 0) {
        Ok(vmo) => vmo,
        Err(e) => return fail(e, &process),
    };
    let obj_vmo = match create_vmo(PAGE_SIZE, 0) {
        Ok(vmo) => vmo,
        Err(e) => return fail(e, &process),
    };
    let journal_vmo = match create_vmo(JOURNAL_VMO_LEN, 0) {
        Ok(vmo) => vmo,
        Err(e) => return fail(e, &process),
    };
    // Self-mapping handshake: we cannot map into a started guest's VMAR
    // (kernel launch-window rule), so hand the guest its own root VMAR
    // plus duplicates of the shared VMOs and let it map them itself.
    // Duplicates carry the rights the guest needs (MAP|READ|WRITE on the
    // shared pages); our originals stay alive here for the table read.
    let shared_rights = libcanvas::rights::READ
        | libcanvas::rights::WRITE
        | libcanvas::rights::MAP
        | libcanvas::rights::DUPLICATE
        | libcanvas::rights::TRANSFER;
    let send = |label: &[u8], handle: libcanvas::Handle, process: &libcanvas::process::Process| {
        match guest_boot.write_handle(label, handle) {
            Ok(()) => Ok(()),
            Err((error, _)) => {
                println!(
                    "[driver-host-win64] send {} failed: {}",
                    String::from_utf8_lossy(label),
                    error.as_str()
                );
                fail("guest handle send", process)
            }
        }
    };
    // Real bridges are consumed by the first real scenario (bundle if
    // present, else the synthetic bugcheck); the hard-fault scenario
    // dereferences an unmapped address before any transport access and
    // always runs loopback.
    let use_real = want_real && bridges.mmio.is_some() && bridges.uplink.is_some();
    if !synthetic && !use_real {
        return fail("bundle scenario needs real bridges", &process);
    }
    // Phase 6 audio ring for real modes: audio-service stream ring
    // when bridged (OpenStream over the client channel), else a
    // parent-owned loopback ring — the guest maps either at
    // AUDIO_RING_VA and the portcls sink writes HARB frames in place.
    let ring_vmo: Option<Vmo> = if use_real {
        match bridges.audio.take().as_ref().and_then(open_audio_ring) {
            Some(vmo) => {
                println!("[driver-host-win64] {name}: audio ring from audio-service stream");
                Some(vmo)
            }
            None => loopback_audio_ring(),
        }
    } else {
        None
    };
    if use_real && ring_vmo.is_none() {
        return fail("audio ring unavailable", &process);
    }
    let (mmio_handle, mmio_base, mmio_len, uplink_ch) = if use_real {
        match (bridges.mmio.take(), bridges.uplink.take()) {
            (Some((handle, base, len)), Some(channel)) => (Some(handle), base, len, Some(channel)),
            _ => return fail("bridges vanished between check and take", &process),
        }
    } else {
        (None, 0, 0, None)
    };
    if guest_boot.write(b"guest").is_err() {
        return fail("guest handshake write", &process);
    }
    let mode_text = if mmio_handle.is_some() {
        if synthetic {
            alloc::format!("mode=real {mmio_base:#x} {mmio_len:#x}")
        } else {
            alloc::format!("mode=bundle {mmio_base:#x} {mmio_len:#x}")
        }
    } else {
        alloc::string::String::from("mode=loopback")
    };
    if guest_boot.write(mode_text.as_bytes()).is_err() {
        return fail("guest mode write", &process);
    }
    send(b"self-vmar", root_vmar.into_handle(), &process)?;
    if let (Some(handle), Some(channel)) = (mmio_handle, uplink_ch) {
        send(b"mmio-vmo", handle, &process)?;
        send(b"uplink-net", channel.into_handle(), &process)?;
        if let Some(ring) = &ring_vmo {
            let dup = match ring.duplicate(shared_rights) {
                Ok(vmo) => vmo,
                // Duplication may only preserve/reduce rights: a
                // bridged stream ring granted without every right the
                // guest mapping needs (e.g. MAP) cannot be amplified.
                // Fall back to a parent loopback ring (full rights)
                // instead of failing the whole scenario.
                Err(_) => {
                    match loopback_audio_ring().and_then(|vmo| vmo.duplicate(shared_rights).ok()) {
                        Some(vmo) => vmo,
                        None => return fail("audio ring duplicate", &process),
                    }
                }
            };
            send(b"audio-ring", dup.into_handle(), &process)?;
        }
    }
    for (label, source) in [
        (b"info-vmo".as_slice(), &info_vmo),
        (b"pool-vmo".as_slice(), &pool_vmo),
        (b"obj-vmo".as_slice(), &obj_vmo),
        (b"journal-vmo".as_slice(), &journal_vmo),
    ] {
        let dup = match source.duplicate(shared_rights) {
            Ok(vmo) => vmo,
            Err(_) => return fail("shared vmo duplicate", &process),
        };
        send(label, dup.into_handle(), &process)?;
    }
    if let Some(payload) = &bundle_payload {
        let dup = match payload.hive.duplicate(shared_rights) {
            Ok(vmo) => vmo,
            Err(_) => return fail("hive vmo duplicate", &process),
        };
        send(b"hive-vmo", dup.into_handle(), &process)?;
        let _ = payload.hive_len; // length rides the guest-side read, not the handshake
    }
    let scenario_text: &[u8] = match name {
        "bugcheck" => b"scenario=bugcheck",
        "hardfault" => b"scenario=hardfault",
        _ => b"scenario=bundle",
    };
    if guest_boot.write(scenario_text).is_err() {
        return fail("guest scenario write", &process);
    }
    match wait_message(&guest_boot, &process, 10_000_000_000) {
        Some(msg) if msg == "guest-ready" => {}
        _ => return fail("guest never became ready", &process),
    }
    // Read back magic + thunk table from the shared page.
    let mut magic = [0u8; 8];
    if info_vmo
        .read(0, &mut magic)
        .map_err(|_| "info magic read")?
        != 8
        || u64::from_le_bytes(magic) != GUEST_INFO_MAGIC
    {
        return fail("bad guest info magic", &process);
    }
    let mut table_bytes = [0u8; THUNK_COUNT * 8];
    if info_vmo
        .read(INFO_THUNKS_OFFSET as u64, &mut table_bytes)
        .map_err(|_| "thunk table read")?
        != table_bytes.len()
    {
        return fail("short thunk table read", &process);
    }
    let mut thunk_vas = [0u64; THUNK_COUNT];
    for (i, slot) in thunk_vas.iter_mut().enumerate() {
        *slot = u64::from_le_bytes(
            table_bytes[i * 8..i * 8 + 8]
                .try_into()
                .map_err(|_| "thunk slot decode")?,
        );
    }

    // The guest must have initialized the journal arena header before
    // reporting ready (it enables the arena backend during mapping).
    {
        let mut jmagic = [0u8; 4];
        if journal_vmo
            .read(0, &mut jmagic)
            .map_err(|_| "journal magic read")?
            != 4
            || u32::from_le_bytes(jmagic) != SHADOW_ARENA_MAGIC
        {
            return fail("bad journal arena magic", &process);
        }
    }

    let backing = if synthetic {
        let scenario = match name {
            "hardfault" => SyntheticScenario::HardFault,
            _ => SyntheticScenario::Bugcheck,
        };
        let pe = build_synthetic_pe(scenario);
        match build_image_vmo(&pe.bytes, &thunk_vas, DRIVER_BASE) {
            Ok(vmo) => vmo,
            Err(e) => return fail(e, &process),
        }
    } else {
        let payload = match &bundle_payload {
            Some(payload) => payload,
            None => return fail("bundle payload vanished", &process),
        };
        let mut sys_bytes = alloc::vec![0u8; payload.sys_len as usize];
        match payload.sys.read(0, &mut sys_bytes) {
            Ok(n) if n == sys_bytes.len() => {}
            _ => return fail("bundle sys short read", &process),
        }
        match build_image_vmo(&sys_bytes, &thunk_vas, DRIVER_BASE) {
            Ok(vmo) => vmo,
            Err(e) => return fail(e, &process),
        }
    };
    send(b"image-vmo", backing.into_handle(), &process)?;
    if guest_boot.write(b"go").is_err() {
        return fail("guest go write", &process);
    }
    let report = wait_message(&guest_boot, &process, 10_000_000_000);
    let exit_code = match process.wait_exit() {
        Ok(code) => code,
        Err(_) => return fail("guest wait_exit", &process),
    };
    drop(guest_boot);

    // The guest is dead (graceful bugcheck or hard fault alike): the
    // committed journal prefix is recoverable from the shared arena.
    let recovered = journal_counts_from_vmo(&journal_vmo);
    if let Some((ops, _, _, dropped)) = recovered {
        println!(
            "[driver-host-win64] {name}: journal recovered from arena ops={ops} dropped={dropped}"
        );
    }

    if !synthetic {
        let Some(msg) = report.as_deref().filter(|m| m.starts_with("WIN64BUGCHECK")) else {
            println!("[driver-host-win64] {name}: no bugcheck report (exit {exit_code})");
            return Err("missing bundle bugcheck report");
        };
        let code = parse_kv(msg, "code").unwrap_or(-1);
        // Arena-recovered counts are authoritative (they are what a
        // hard fault would leave us); the guest's message is the
        // fallback when the arena header failed to validate.
        let journal_ops = recovered
            .map(|(n, _, _, _)| n as i64)
            .unwrap_or_else(|| parse_kv(msg, "journal_ops").unwrap_or(-1));
        let bar_ops = recovered
            .map(|(_, b, _, _)| b as i64)
            .unwrap_or_else(|| parse_kv(msg, "bar_ops").unwrap_or(-1));
        let net_ops = recovered
            .map(|(_, _, n, _)| n as i64)
            .unwrap_or_else(|| parse_kv(msg, "net_ops").unwrap_or(-1));
        let rx_frames = parse_kv(msg, "rx_frames").unwrap_or(-1);
        println!("[driver-host-win64] {name}: {msg} guest_exit={exit_code}");
        // Wi-Fi/WDF fixture happy path: WDF bind + desired-SSID set
        // journaled (no BAR/RX in that fixture by design).
        if code == i64::from(WIFI_TEST_DRV_HAPPY_CODE) {
            if journal_ops < 2
                || !msg.contains("mode=real")
                || !msg.contains("p1=0xab")
                || exit_code != GUEST_EXIT_BUGCHECK
            {
                return Err("wifi bundle bugcheck report assertions failed");
            }
            return Ok(());
        }
        // The ethernet bundle happy path journals at least: HAL marker write
        // (bar op) + OID current-MAC and packet-filter sets (net ops).
        if code != i64::from(TEST_DRV_HAPPY_CODE)
            || journal_ops < 3
            || bar_ops < 1
            || net_ops < 2
            || rx_frames != 1
            || !msg.contains("mode=real")
            || exit_code != GUEST_EXIT_BUGCHECK
        {
            return Err("bundle bugcheck report assertions failed");
        }
        return Ok(());
    }
    match name {
        "bugcheck" => {
            let Some(msg) = report.as_deref().filter(|m| m.starts_with("WIN64BUGCHECK")) else {
                println!("[driver-host-win64] {name}: no bugcheck report (exit {exit_code})");
                return Err("missing bugcheck report");
            };
            let code = parse_kv(msg, "code").unwrap_or(-1);
            let journal_ops = recovered
                .map(|(n, _, _, _)| n as i64)
                .unwrap_or_else(|| parse_kv(msg, "journal_ops").unwrap_or(-1));
            let bar_ops = recovered
                .map(|(_, b, _, _)| b as i64)
                .unwrap_or_else(|| parse_kv(msg, "bar_ops").unwrap_or(-1));
            let rx_frames = parse_kv(msg, "rx_frames").unwrap_or(-1);
            let mode_ok = if use_real {
                msg.contains("mode=real")
            } else {
                msg.contains("mode=loopback")
            };
            println!("[driver-host-win64] {name}: {msg} guest_exit={exit_code}");
            if code != i64::from(HAPPY_BUGCHECK_CODE)
                || journal_ops < 1
                || bar_ops < 1
                || rx_frames != 1
                || !mode_ok
                || exit_code != GUEST_EXIT_BUGCHECK
            {
                return Err("bugcheck report assertions failed");
            }
            Ok(())
        }
        _ => {
            // Zero-copy arena payoff: the entry the synthetic driver
            // committed BEFORE dereferencing the dead VA is recovered
            // from the shared VMO even though the guest never ran
            // again. A missing entry means the reserve/commit or the
            // parent decode regressed.
            let recovered_ops = recovered.map(|(n, _, _, _)| n).unwrap_or(0);
            println!(
                "[driver-host-win64] {name}: guest contained, exit={exit_code} (expected {}) journal_ops_recovered={recovered_ops}",
                fault_exit::PAGE_FAULT
            );
            if exit_code != fault_exit::PAGE_FAULT {
                return Err("hard fault was not contained as #PF");
            }
            if recovered_ops < 1 {
                return Err("no journal entry recovered from arena after #PF");
            }
            Ok(())
        }
    }
}

/// Drain the bootstrap channel after the bootfs VMO: driver-manager
/// forwards the RO lease dup, an optional verified bundle
/// (`bundle:sys:<len>` + `bundle:hive:<len>` VMOs), the minted
/// `resource:driver-host-win64:*` handles (MMIO window, pciid VMO),
/// then `resource:transfer-complete`. Init's smoke sends nothing more
/// (its end closes, which terminates the drain). Returns `(mmio
/// grant, saw transfer-complete, bundle)`; anything that is not the
/// MMIO window or a bundle half is dropped (the lease was only a spawn
/// gate for dm; the guest maps the window itself).
fn drain_bootstrap(
    boot: &Channel,
) -> (
    Option<(libcanvas::Handle, u64, u64)>,
    bool,
    Option<BundlePayload>,
) {
    let mut mmio = None;
    let mut bundle_sys: Option<(Vmo, u64)> = None;
    let mut bundle_hive: Option<(Vmo, u64)> = None;
    let mut transfer_complete = false;
    let mut label = [0u8; 128];
    for _ in 0..256 {
        match boot.read_optional_handle_timeout(&mut label, 100) {
            Ok((n, Some(handle))) => {
                let text = core::str::from_utf8(&label[..n]).unwrap_or("");
                if mmio.is_none() {
                    if let Some(rest) = text.strip_prefix("resource:driver-host-win64:mmio:") {
                        // New format carries vendor:device first
                        // (`mmio:<ven>:<dev>:<base>:<len>:excl`);
                        // the host needs only base/len (driver-manager
                        // does bundle matching from ven/dev). Legacy
                        // labels without ven/dev still parse.
                        let segs: Vec<&str> = rest.split(':').collect();
                        let (base_s, len_s) = if segs.len() >= 4 {
                            (segs[2], segs[3])
                        } else if segs.len() >= 2 {
                            (segs[0], segs[1])
                        } else {
                            ("", "")
                        };
                        let base = parse_hex_u64(base_s).unwrap_or(0);
                        let len = parse_hex_u64(len_s).unwrap_or(0);
                        if len > 0 {
                            mmio = Some((handle, base, len));
                            continue;
                        }
                    }
                }
                if bundle_sys.is_none() {
                    if let Some(rest) = text.strip_prefix("bundle:sys:") {
                        let len = parse_hex_u64(rest).unwrap_or(0);
                        if len > 0 {
                            bundle_sys = Some((Vmo::from_handle(handle), len));
                            continue;
                        }
                    }
                }
                if bundle_hive.is_none() {
                    if let Some(rest) = text.strip_prefix("bundle:hive:") {
                        let len = parse_hex_u64(rest).unwrap_or(0);
                        if len > 0 {
                            bundle_hive = Some((Vmo::from_handle(handle), len));
                            continue;
                        }
                    }
                }
                drop(handle);
            }
            Ok((n, None)) => {
                if &label[..n] == b"resource:transfer-complete" {
                    transfer_complete = true;
                    break;
                }
            }
            Err(ErrorCode::ShouldWait) | Err(ErrorCode::TimedOut) => {}
            Err(_) => break,
        }
    }
    // A bundle is only usable whole: half a bundle (sys without its
    // HIVE or vice versa) is dropped loudly, never run half-loaded.
    let bundle = match (bundle_sys, bundle_hive) {
        (Some((sys, sys_len)), Some((hive, hive_len))) => Some(BundlePayload {
            sys,
            sys_len,
            hive,
            hive_len,
        }),
        (Some(_), None) | (None, Some(_)) => {
            println!("[driver-host-win64] incomplete bundle from driver-manager; ignoring");
            None
        }
        (None, None) => None,
    };
    (mmio, transfer_complete, bundle)
}

/// Wait for driver-manager to bridge the net-service uplink end onto
/// our bootstrap channel (it does so after we signal `DM_READY`).
/// Bounded (~60 s): net-service may still be spawning.
fn wait_for_uplink(boot: &Channel) -> Option<Channel> {
    let mut label = [0u8; 64];
    for _ in 0..600 {
        match boot.read_optional_handle_timeout(&mut label, 100) {
            Ok((n, Some(handle))) if &label[..n] == b"uplink:win64" => {
                return Some(Channel::from_handle(handle));
            }
            Ok((_, Some(handle))) => drop(handle),
            Ok(_) => {}
            Err(ErrorCode::ShouldWait) | Err(ErrorCode::TimedOut) => {}
            Err(_) => return None,
        }
    }
    None
}

/// Bounded wait for driver-manager's audio-service client bridge
/// (`audio-client:win64`, Phase 6). Absence is not fatal — the
/// scenarios fall back to a parent-owned loopback ring.
fn wait_for_audio_client(boot: &Channel) -> Option<Channel> {
    let mut label = [0u8; 64];
    for _ in 0..200 {
        match boot.read_optional_handle_timeout(&mut label, 100) {
            Ok((n, Some(handle))) if &label[..n] == b"audio-client:win64" => {
                return Some(Channel::from_handle(handle));
            }
            Ok((_, Some(handle))) => drop(handle),
            Ok(_) => {}
            Err(ErrorCode::ShouldWait) | Err(ErrorCode::TimedOut) => {}
            Err(_) => return None,
        }
    }
    None
}

/// Parent-side `RingBacking` over a VMO handle (loopback ring setup).
struct ParentRingStore {
    vmo: Vmo,
}

impl RingBacking for ParentRingStore {
    fn read_at(&self, offset: u64, dst: &mut [u8]) -> bool {
        self.vmo.read(offset, dst) == Ok(dst.len())
    }
    fn write_at(&mut self, offset: u64, src: &[u8]) -> bool {
        self.vmo.write(offset, src) == Ok(src.len())
    }
}

/// Fresh parent-owned HARB ring (48 kHz stereo) for unbridged runs.
fn loopback_audio_ring() -> Option<Vmo> {
    let vmo = Vmo::create(DEFAULT_RING_VMO_BYTES).ok()?;
    let mut store = ParentRingStore { vmo };
    if init_ring(&mut store, 48_000, DEFAULT_RING_FRAMES) {
        Some(store.vmo)
    } else {
        None
    }
}

/// Open a 48 kHz stereo stream on the audio-service client channel
/// and return the shared ring VMO (Phase 6 data plane).
fn open_audio_ring(ch: &Channel) -> Option<Vmo> {
    let mut req = [0u8; 16];
    write_header(&mut req, AudioOp::OpenStream, AudioStatus::Ok);
    req[8..12].copy_from_slice(&48_000u32.to_le_bytes());
    req[12] = 2; // channels
    ch.write(&req[..13]).ok()?;
    let mut rep = [0u8; 32];
    for _ in 0..50 {
        match ch.read_optional_handle_timeout(&mut rep, 100) {
            Ok((n, Some(handle))) => {
                if check_header(&rep[..n], AudioOp::OpenStream) == Ok(AudioStatus::Ok) {
                    return Some(Vmo::from_handle(handle));
                }
                drop(handle);
                return None;
            }
            Ok(_) => {}
            Err(ErrorCode::ShouldWait) | Err(ErrorCode::TimedOut) => {}
            Err(_) => return None,
        }
    }
    None
}

/// Announce the peer identity to net-service's win64 stack: MAC
/// `02:00:00:00:00:02`, static `10.0.5.2/24` (the synthetic probe's ARP
/// target), gateway `10.0.5.15` (the guest adapter's own address).
fn send_uplink_state(ch: &Channel) {
    let mut msg = [0u8; 19];
    msg[0] = UPLINK_OP_STATE;
    msg[1] = 1; // present
    msg[2] = 1; // link up
    msg[3..9].copy_from_slice(&[0x02, 0x00, 0x00, 0x00, 0x00, 0x02]);
    msg[9] = 0; // static configuration, no DHCP
    msg[10..14].copy_from_slice(&[10, 0, 5, 2]);
    msg[14] = 24;
    msg[15..19].copy_from_slice(&[10, 0, 5, 15]);
    let _ = ch.write(&msg);
}

fn receive_bootfs(boot: &Channel) -> ParentResult<Vmo> {
    let mut buf = [0u8; 64];
    if let Ok((_len, handle)) = boot.read_handle(&mut buf) {
        return Ok(Vmo::from_handle(handle));
    }
    // Fallback: standalone launch with a BootfsRo capability (dynamic mode).
    match libcanvas::stdio::take_cap_handle(libcanvas::stdio::CapKind::BootfsRo) {
        Some(handle) => Ok(Vmo::from_handle(handle)),
        None => Err("no bootfs VMO received"),
    }
}

fn parent_main(boot: Channel, pending_bootfs: Option<libcanvas::Handle>) -> ! {
    println!("[driver-host-win64] parent starting");
    let bootfs = match pending_bootfs {
        Some(handle) => Vmo::from_handle(handle),
        None => match receive_bootfs(&boot) {
            Ok(vmo) => vmo,
            Err(e) => {
                println!("[driver-host-win64] parent: {e}");
                libcanvas::process::exit(-50);
            }
        },
    };
    let (elf_offset, elf_len) = match bootfs_find_entry(&bootfs, SELF_ELF_PATH) {
        Ok(span) => span,
        Err(e) => {
            println!("[driver-host-win64] parent: {e}");
            libcanvas::process::exit(-51);
        }
    };
    println!("[driver-host-win64] guest ELF at bootfs+{elf_offset:#x} len={elf_len:#x}");

    // Bridge acquisition. An MMIO grant means driver-manager spawned
    // us: signal ready so it bridges the net-service uplink, then wait
    // for that channel end before spawning any guest (the guest cannot
    // adopt handles once `DriverEntry` blocks it). Transfer-complete
    // without a grant means dm spawned us but pci-manager never handed
    // off the e1000e — degrade loudly rather than pass vacuously on
    // loopback inside a dm boot. Neither (init smoke) = loopback.
    let (mmio_grant, transfer_complete, boot_bundle) = drain_bootstrap(&boot);
    let mut bridges = ScenarioBridges {
        mmio: None,
        uplink: None,
        bundle: boot_bundle,
        audio: None,
    };
    if let Some((mmio_handle, mmio_base, mmio_len)) = mmio_grant {
        let _ = boot.write(DM_READY);
        match wait_for_uplink(&boot) {
            Some(uplink_ch) => {
                send_uplink_state(&uplink_ch);
                println!(
                    "[driver-host-win64] real bridges ready: mmio=0x{mmio_base:x}+0x{mmio_len:x} uplink=bridged"
                );
                bridges.mmio = Some((mmio_handle, mmio_base, mmio_len));
                bridges.uplink = Some(uplink_ch);
                // Phase 6: bounded wait for the audio-service client
                // bridge (non-fatal: loopback ring when absent).
                bridges.audio = wait_for_audio_client(&boot);
                if bridges.audio.is_some() {
                    println!("[driver-host-win64] audio-service client bridged");
                }
            }
            None => {
                println!("[driver-host-win64] no uplink bridge from driver-manager (timeout)");
                let _ = boot.write(DM_DEGRADED);
                libcanvas::process::exit(-62);
            }
        }
    } else if transfer_complete {
        println!("[driver-host-win64] spawned by driver-manager without MMIO grant; degraded");
        let _ = boot.write(DM_DEGRADED);
        libcanvas::process::exit(-62);
    }

    let mut failures = 0i64;
    // Bundle first: it is the only scenario that needs the real
    // bridges. The synthetic bugcheck scenario then runs over the
    // loopback fakes (and the hard-fault scenario always does).
    if bridges.bundle.is_some() {
        match run_scenario(&bootfs, elf_offset, elf_len, RunKind::Bundle, &mut bridges) {
            Ok(()) => {}
            Err(e) => {
                println!("[driver-host-win64] bundle scenario failed: {e}");
                failures += 1;
            }
        }
    }
    for scenario in [SyntheticScenario::Bugcheck, SyntheticScenario::HardFault] {
        match run_scenario(
            &bootfs,
            elf_offset,
            elf_len,
            RunKind::Synthetic(scenario),
            &mut bridges,
        ) {
            Ok(()) => {}
            Err(e) => {
                println!("[driver-host-win64] scenario failed: {e}");
                failures += 1;
            }
        }
    }
    if failures == 0 {
        println!("WIN64_HOST_PASS");
        libcanvas::process::exit(0);
    }
    println!("[driver-host-win64] FAILURES={failures}");
    libcanvas::process::exit(-60 - failures);
}

#[cfg(not(test))]
#[unsafe(no_mangle)]
pub extern "C" fn _start() -> ! {
    // SAFETY: called once at process startup before any allocation or
    // additional thread exists (pci-manager pattern).
    if unsafe { !HEAP.init() } {
        libcanvas::debug::write_str("[driver-host-win64] heap init failed\n");
        libcanvas::process::exit(-10);
    }
    let boot = libcanvas::channel::bootstrap();
    // The first message selects the role, in three shapes:
    //  * parent -> guest: text `guest` (no handle);
    //  * init -> parent: text `win64-parent`, then the bootfs handle;
    //  * driver-manager -> parent: the bootfs-vmo HANDLE first (then
    //    lease/resources). Peek with handle support — a plain text read
    //    would silently drop dm's bootfs handle.
    let mut first = [0u8; 64];
    let mut pending_bootfs: Option<libcanvas::Handle> = None;
    let mut is_guest = false;
    for _ in 0..300 {
        match boot.read_optional_handle_timeout(&mut first, 100) {
            Ok((_n, Some(handle))) => {
                pending_bootfs = Some(handle);
                break;
            }
            Ok((n, None)) => {
                is_guest = &first[..n] == b"guest";
                break;
            }
            Err(ErrorCode::ShouldWait) | Err(ErrorCode::TimedOut) => {}
            Err(_) => break,
        }
    }
    if is_guest {
        guest_main(boot)
    } else {
        parent_main(boot, pending_bootfs)
    }
}

#[cfg(not(test))]
#[panic_handler]
fn panic(info: &PanicInfo) -> ! {
    let _ = info;
    libcanvas::debug::write_str("[driver-host-win64] PANIC\n");
    libcanvas::process::exit(-97);
}
