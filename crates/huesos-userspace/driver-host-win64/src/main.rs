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
//!   serves the thunks (`ExAllocatePool2`, HAL BAR access over a loopback
//!   transport, whole-frame NDIS send/receive over a loopback bridge) backed
//!   by a real `huesos-win-sys` `SandboxRuntime`.
//!
//! v1 scope locks (roadmap §9.5): the driver under test is the hand-assembled
//! synthetic image from the crate lib (a live proprietary `.sys` run is the
//! next increment); bridges are loopback fakes (real `pci-manager` /
//! `net-service` IPC comes later); WRPKRU marking is reserved for Phase 3b —
//! isolation here is the per-process VMAR boundary itself.

#![no_std]
#![no_main]

extern crate alloc;

use alloc::boxed::Box;
use alloc::collections::VecDeque;
use alloc::string::String;
use alloc::vec::Vec;
use core::panic::PanicInfo;

use huesos_abi::{fault_exit, vmar_flags, vmo_create_flags};
use huesos_driver_host_win64::{
    build_synthetic_pe, thunk_slot_for, SyntheticScenario, DRIVER_BASE, GUEST_INFO_MAGIC,
    HAPPY_BUGCHECK_CODE, INFO_READY_OFFSET, INFO_THUNKS_OFFSET, INFO_VA, OBJ_VA, POOL_VA,
    POOL_WINDOW_LEN, SHIM_BASE, SLOT_EX_ALLOCATE_POOL2, SLOT_EX_FREE_POOL, SLOT_HAL_READ_BAR_U8,
    SLOT_HAL_WRITE_BAR_U8, SLOT_KE_BUGCHECK_EX, SLOT_NDIS_RECEIVE_FRAME, SLOT_NDIS_SEND_FRAME,
    SYNTHETIC_ENTRY_RVA, THUNK_COUNT,
};
use huesos_pe::sys_abi::{
    SandboxMemoryLayout, HUESOS_SYS_ABI_VERSION, HUESOS_SYS_MAGIC, PKRU_KEY_DRIVER, PKRU_KEY_KPCR,
    PKRU_KEY_PRIVATE_HIVE, PKRU_KEY_SHIM, SYS_PAGE_SIZE,
};
use huesos_pe::{
    apply_base_relocations, parse_import_binding, parse_import_descriptor, write_iat_slot,
    ImportSymbol, PeBackend, PeImage, IMAGE_DIRECTORY_ENTRY_BASERELOC,
    IMAGE_DIRECTORY_ENTRY_IMPORT,
};
use huesos_win_sys::pool::PoolPtr;
use huesos_win_sys::{
    BarGrant, HalGrant, HalTransport, NetStackBridge, SandboxRuntime, ShadowOp,
    SHADOW_JOURNAL_CAPACITY,
};
use libcanvas::process::Vmar;
use libcanvas::{channel::Channel, println, system, Vmo};

#[global_allocator]
static HEAP: libcanvas::heap::ScudoHeap = libcanvas::heap::ScudoHeap::new();

const PAGE_SIZE: u64 = 4096;
const SELF_ELF_PATH: &str = "/drivers/driver-host-win64.elf";
const KPCR_REGION_LEN: u64 = SYS_PAGE_SIZE;
const PRIVATE_HIVE_REGION_LEN: u64 = 0x1_0000;

/// Guest exit code after a graceful bugcheck report was delivered.
const GUEST_EXIT_BUGCHECK: i64 = 77;
/// Guest exit code when `DriverEntry` returned instead of bugchecking.
const GUEST_EXIT_RETURNED: i64 = 78;

// ---------------------------------------------------------------------------
// Guest side: loopback transports, SandboxRuntime, win64 thunks
// ---------------------------------------------------------------------------

/// In-memory `HalTransport`: port space, config space, and six BAR windows
/// backed by byte arrays. This is the v1 loopback fake — the real bridge
/// forwards to `pci-manager` over a DeviceLease RPC later.
struct LoopbackHal {
    ports: [u8; 0x400],
    config: [u8; 256],
    bars: [[u8; 64]; 6],
    msi_log: Vec<(u64, u32)>,
}

impl LoopbackHal {
    fn new() -> Self {
        Self {
            ports: [0; 0x400],
            config: [0; 256],
            bars: [[0; 64]; 6],
            msi_log: Vec::new(),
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
            Self::put_le(bar, offset as usize, size, value);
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
}

impl LoopbackBridge {
    fn new() -> Self {
        Self {
            pending: VecDeque::new(),
            echoed: 0,
            drained: 0,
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
                *out = frame;
                true
            }
            None => false,
        }
    }
}

struct GuestState {
    runtime: Box<SandboxRuntime>,
    hal: LoopbackHal,
    bridge: LoopbackBridge,
    boot: Channel,
}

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
    let mut runtime = match SandboxRuntime::new(guest_layout(), 0) {
        Ok(runtime) => runtime,
        Err(_) => libcanvas::process::exit(-42),
    };
    let mut grant = HalGrant::new(1);
    grant.add_port(0x300, 8);
    grant.add_bar(BarGrant {
        bar_index: 0,
        phys_base: 0xF800_0000,
        len: 64,
        io_space: false,
    });
    grant.msi_vector_total = 4;
    grant.msi_address_base = 0xFEE0_0000;
    if runtime.attach_hal_grant(grant).is_err() {
        libcanvas::process::exit(-43);
    }
    runtime.hal_enable_shadow(SHADOW_JOURNAL_CAPACITY);
    GUEST_STATE.call_once(|| {
        spin::Mutex::new(GuestState {
            runtime: Box::new(runtime),
            hal: LoopbackHal::new(),
            bridge: LoopbackBridge::new(),
            boot,
        })
    });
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

fn guest_write(ptr: usize, data: &[u8]) -> bool {
    if !guest_range_ok(ptr, data.len()) {
        return false;
    }
    // SAFETY: range checked as in `guest_read`; writes stay inside the
    // driver/shim pages mapped for exactly this purpose.
    let bytes = unsafe { core::slice::from_raw_parts_mut(ptr as *mut u8, data.len()) };
    bytes.copy_from_slice(data);
    true
}

/// `ExAllocatePool2(flags, size, tag) -> PVOID`. The returned VA points into
/// the mapped pool scratch window (`POOL_VA + PoolPtr offset`) so driver
/// code can really dereference it; metadata lives in the win-sys pool.
extern "win64" fn thunk_ex_allocate_pool2(flags: u64, size: usize, tag: u32) -> usize {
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
        let (journal_ops, bar_ops, net_ops) = match guard.runtime.hal_take_shadow_journal() {
            Some(journal) => {
                let mut bar = 0usize;
                let mut net = 0usize;
                for entry in journal.iter() {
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
                (journal.len(), bar, net)
            }
            None => (guard.runtime.hal_shadow_len(), 0, 0),
        };
        alloc::format!(
            "WIN64BUGCHECK code={} journal_ops={} bar_ops={} net_ops={} echoed={} pending_tx={} leaked_pool={}",
            report.code,
            journal_ops,
            bar_ops,
            net_ops,
            guard.bridge.echoed,
            report.pending_tx_frames,
            report.leaked_pool_allocs,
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
    let mut guard = guest_state().lock();
    let GuestState { runtime, hal, .. } = &mut *guard;
    match runtime.hal_write_bar(bar_index as u8, offset as u64, 1, value as u32, hal) {
        Ok(()) => 0,
        Err(status) => status,
    }
}

/// `HalReadBarU8(bar_index, offset) -> u32` through the hal shim.
extern "win64" fn thunk_hal_read_bar_u8(bar_index: usize, offset: usize) -> u32 {
    let mut guard = guest_state().lock();
    let GuestState { runtime, hal, .. } = &mut *guard;
    runtime
        .hal_read_bar(bar_index as u8, offset as u64, 1, hal)
        .unwrap_or(0)
}

/// `NdisSendFrame(ptr, len) -> NTSTATUS`: copies the whole frame out of
/// guest memory, queues it in the shim TX ring, and pumps it through the
/// loopback bridge (which echoes it back to RX).
extern "win64" fn thunk_ndis_send_frame(ptr: usize, len: usize) -> i32 {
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

/// `NdisReceiveFrame(ptr, cap) -> len`: copies the next echoed frame into
/// guest memory; 0 when the RX ring is empty.
extern "win64" fn thunk_ndis_receive_frame(ptr: usize, cap: usize) -> usize {
    let mut guard = guest_state().lock();
    let mut frame: Vec<u8> = Vec::new();
    match guard.runtime.ndis_poll_rx(&mut frame) {
        Some(len) => {
            let copied = len.min(cap);
            if copied > 0 && !guest_write(ptr, &frame[..copied]) {
                return 0;
            }
            copied
        }
        None => 0,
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
            vmar_flags::READ | vmar_flags::USER | vmar_flags::SPECIFIC,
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
            vmar_flags::READ | vmar_flags::EXECUTE | vmar_flags::USER | vmar_flags::SPECIFIC
        } else if sec.is_writable() {
            vmar_flags::READ | vmar_flags::WRITE | vmar_flags::USER | vmar_flags::SPECIFIC
        } else {
            vmar_flags::READ | vmar_flags::USER | vmar_flags::SPECIFIC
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
    let (self_vmar, info_vmo, pool_vmo, obj_vmo, scenario) = {
        let self_vmar = Vmar::from_handle(guest_recv_handle(b"self-vmar", -40));
        let info_vmo = Vmo::from_handle(guest_recv_handle(b"info-vmo", -41));
        let pool_vmo = Vmo::from_handle(guest_recv_handle(b"pool-vmo", -42));
        let obj_vmo = Vmo::from_handle(guest_recv_handle(b"obj-vmo", -43));
        let guard = guest_state().lock();
        let mut text = [0u8; 64];
        let scenario = match guard.boot.read_into_blocking(&mut text) {
            Ok(n) if &text[..n] == b"scenario=bugcheck" => SyntheticScenario::Bugcheck,
            Ok(n) if &text[..n] == b"scenario=hardfault" => SyntheticScenario::HardFault,
            _ => {
                println!("[driver-host-win64] guest: scenario recv failed");
                libcanvas::process::exit(-44)
            }
        };
        (self_vmar, info_vmo, pool_vmo, obj_vmo, scenario)
    };
    let shared_flags =
        vmar_flags::READ | vmar_flags::WRITE | vmar_flags::USER | vmar_flags::SPECIFIC;
    for (vmo, addr, len) in [
        (&info_vmo, INFO_VA, PAGE_SIZE),
        (&pool_vmo, POOL_VA, POOL_WINDOW_LEN),
        (&obj_vmo, OBJ_VA, PAGE_SIZE),
    ] {
        if let Err(e) = map_page(&self_vmar, vmo, 0, addr, len, shared_flags) {
            println!("[driver-host-win64] guest: shared map failed addr=0x{addr:x}: {e}");
            libcanvas::process::exit(-45);
        }
    }
    drop(info_vmo);
    drop(pool_vmo);
    drop(obj_vmo);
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
    if let Err(e) = guest_map_image(&self_vmar, &backing, scenario) {
        println!("[driver-host-win64] guest: image map failed: {e}");
        libcanvas::process::exit(-48);
    }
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
    println!("[driver-host-win64] guest jumping to DriverEntry");
    let entry_va = DRIVER_BASE + u64::from(SYNTHETIC_ENTRY_RVA);
    let status = {
        // SAFETY: the guest mapped the synthetic image RX at DRIVER_BASE
        // itself and the parent completed the IAT patch before sending
        // the backing VMO; entry follows the win64 ABI
        // (RCX = driver object, RDX = registry path scratch).
        unsafe {
            let entry: DriverEntryFn = core::mem::transmute(entry_va as usize);
            entry(OBJ_VA as usize, (OBJ_VA + 0x800) as usize)
        }
    };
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

/// Materialize the synthetic PE into a fresh backing VMO with its IAT
/// patched to the guest thunk VAs. The guest maps the sections into its
/// own VMAR (see `guest_map_image`); the parent must not.
fn build_image_vmo(pe_bytes: &[u8], thunk_vas: &[u64; THUNK_COUNT]) -> ParentResult<Vmo> {
    let pe = PeImage::parse(pe_bytes).map_err(|_| "synthetic PE parse")?;
    if pe.backend().map_err(|_| "synthetic PE backend")? != PeBackend::WinKernelDriver {
        return Err("synthetic PE is not a kernel driver");
    }
    let aligned_len = align_up(u64::from(pe.optional().size_of_image), PAGE_SIZE);
    let mut staging = alloc::vec![0u8; aligned_len as usize];
    pe.materialize_into(&mut staging)
        .map_err(|_| "synthetic PE materialize")?;
    let reloc_dir = pe.data_directory(IMAGE_DIRECTORY_ENTRY_BASERELOC);
    apply_base_relocations(&mut staging, reloc_dir, DRIVER_BASE, DRIVER_BASE)
        .map_err(|_| "synthetic PE relocations")?;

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
        return Err("unsupported synthetic import");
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

fn run_scenario(
    bootfs: &Vmo,
    elf_offset: u64,
    elf_len: u64,
    scenario: SyntheticScenario,
) -> ParentResult<()> {
    let name = match scenario {
        SyntheticScenario::Bugcheck => "bugcheck",
        SyntheticScenario::HardFault => "hardfault",
    };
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
    if guest_boot.write(b"guest").is_err() {
        return fail("guest handshake write", &process);
    }
    send(b"self-vmar", root_vmar.into_handle(), &process)?;
    for (label, source) in [
        (b"info-vmo".as_slice(), &info_vmo),
        (b"pool-vmo".as_slice(), &pool_vmo),
        (b"obj-vmo".as_slice(), &obj_vmo),
    ] {
        let dup = match source.duplicate(shared_rights) {
            Ok(vmo) => vmo,
            Err(_) => return fail("shared vmo duplicate", &process),
        };
        send(label, dup.into_handle(), &process)?;
    }
    let scenario_text = match scenario {
        SyntheticScenario::Bugcheck => b"scenario=bugcheck".as_slice(),
        SyntheticScenario::HardFault => b"scenario=hardfault".as_slice(),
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

    let pe = build_synthetic_pe(scenario);
    let backing = match build_image_vmo(&pe.bytes, &thunk_vas) {
        Ok(vmo) => vmo,
        Err(e) => return fail(e, &process),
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

    match scenario {
        SyntheticScenario::Bugcheck => {
            let Some(msg) = report.as_deref().filter(|m| m.starts_with("WIN64BUGCHECK")) else {
                println!("[driver-host-win64] {name}: no bugcheck report (exit {exit_code})");
                return Err("missing bugcheck report");
            };
            let code = parse_kv(msg, "code").unwrap_or(-1);
            let journal_ops = parse_kv(msg, "journal_ops").unwrap_or(-1);
            let bar_ops = parse_kv(msg, "bar_ops").unwrap_or(-1);
            let echoed = parse_kv(msg, "echoed").unwrap_or(-1);
            println!("[driver-host-win64] {name}: {msg} guest_exit={exit_code}");
            if code != i64::from(HAPPY_BUGCHECK_CODE)
                || journal_ops < 1
                || bar_ops < 1
                || echoed != 1
                || exit_code != GUEST_EXIT_BUGCHECK
            {
                return Err("bugcheck report assertions failed");
            }
            Ok(())
        }
        SyntheticScenario::HardFault => {
            println!(
                "[driver-host-win64] {name}: guest contained, exit={exit_code} (expected {})",
                fault_exit::PAGE_FAULT
            );
            if exit_code != fault_exit::PAGE_FAULT {
                return Err("hard fault was not contained as #PF");
            }
            Ok(())
        }
    }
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

fn parent_main(boot: Channel) -> ! {
    println!("[driver-host-win64] parent starting");
    let bootfs = match receive_bootfs(&boot) {
        Ok(vmo) => vmo,
        Err(e) => {
            println!("[driver-host-win64] parent: {e}");
            libcanvas::process::exit(-50);
        }
    };
    let (elf_offset, elf_len) = match bootfs_find_entry(&bootfs, SELF_ELF_PATH) {
        Ok(span) => span,
        Err(e) => {
            println!("[driver-host-win64] parent: {e}");
            libcanvas::process::exit(-51);
        }
    };
    println!("[driver-host-win64] guest ELF at bootfs+{elf_offset:#x} len={elf_len:#x}");
    let mut failures = 0i64;
    for scenario in [SyntheticScenario::Bugcheck, SyntheticScenario::HardFault] {
        match run_scenario(&bootfs, elf_offset, elf_len, scenario) {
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
    let mut first = [0u8; 64];
    match boot.read_into_blocking(&mut first) {
        Ok(len) if &first[..len] == b"guest" => guest_main(boot),
        Ok(_) => parent_main(boot),
        Err(_) => parent_main(boot),
    }
}

#[cfg(not(test))]
#[panic_handler]
fn panic(info: &PanicInfo) -> ! {
    let _ = info;
    libcanvas::debug::write_str("[driver-host-win64] PANIC\n");
    libcanvas::process::exit(-97);
}
