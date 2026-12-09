//! NVMe DriverHost skeleton.
//!
//! Production design constraints agreed for this driver:
//! - userspace DriverHost, not a kernel storage driver;
//! - resources come from the HBI image / DriverManager bootstrap path;
//! - DMA is a preallocated 64 MiB pool capability;
//! - no heap allocation after initialization;
//! - interrupt-first I/O with MSI-X -> MSI -> polling fallback;
//! - per-CPU queues and async BlockDevice completions in later slices.

#![no_std]
#![no_main]

use core::alloc::{GlobalAlloc, Layout};
use core::panic::PanicInfo;
use core::ptr::null_mut;
use huesos_abi::block::{
    completion_data, AsyncBlockInfo, AsyncBlockOp, AsyncBlockRequest, AsyncBlockStatus,
};
use huesos_abi::pci_manager::DEVICE_LEASE_RO_LABEL;
use huesos_nvme::controller::{Controller, ControllerConfig, NvmeError};
use huesos_nvme::device::{BarRegion, DeviceResources, DmaRegion};
use huesos_nvme::pci_transport::PciMmioTransport;
use huesos_nvme::reliability::{NvmeTelemetry, ResetController, ResetState};
use libcanvas::{
    println, wait_any, Channel, ErrorCode, Handle, Interrupt, Port, Signals, Vmo, WaitItem,
};

const REQUIRED_RESOURCES: usize = 3;
const RESOURCE_LABEL_PREFIX: &[u8] = b"resource:";
const RESOURCE_TRANSFER_COMPLETE: &[u8] = b"resource:transfer-complete";
/// Ticks a controller reset may take before the device is declared
/// permanently failed. Ticks advance once per served request, so this
/// is a bound on attempts, not on wall-clock time.
const MAX_RESET_TICKS: u64 = 16;
/// Emit the reliability snapshot every this many controller
/// operations.
const TELEMETRY_REPORT_INTERVAL: u64 = 512;
const LABEL_CAP: usize = 96;
const MMIO_MAP_ADDR: u64 = 0x0000_7000_0000_0000;
const DMA_MAP_ADDR: u64 = 0x0000_7100_0000_0000;
/// Base of the MSI/MSI-X vector window. Single source of truth is the ABI
/// (`huesos_abi::msi_vectors`), which the IDT installer and `pci-manager`
/// also read; a local copy is how the driver ended up binding vectors
/// outside the window (0xE8+) and failing with `irq-create`.
const MSI_VECTOR_BASE: u64 = huesos_abi::msi_vectors::PCI_MSI_VECTOR_BASE as u64;
/// One slot per vector the ABI window can ever hand this device. It used to be
/// 16, which silently truncated a 24-vector device and left the driver
/// waiting on vectors it had never bound.
const MAX_BOUND_INTERRUPTS: usize =
    huesos_abi::msi_vectors::PCI_MSI_MAX_VECTORS_PER_DEVICE as usize;
const MAX_BLOCK_CLIENTS: usize = 16;
const MAX_CLIENT_BUFFERS: usize = 8;
const TRANSFER_CHUNK_BYTES: usize = 4096;

struct NoHeapAllocator;

// SAFETY: this DriverHost intentionally has no heap. Returning null for every
// allocation request makes accidental heap use fail immediately instead of
// silently violating the no-heap-after-init NVMe policy. `dealloc` is a no-op
// because this allocator never hands out memory.
unsafe impl GlobalAlloc for NoHeapAllocator {
    unsafe fn alloc(&self, _layout: Layout) -> *mut u8 {
        null_mut()
    }

    unsafe fn dealloc(&self, _ptr: *mut u8, _layout: Layout) {}
}

#[global_allocator]
static ALLOCATOR: NoHeapAllocator = NoHeapAllocator;

struct InterruptSlot {
    handle: Option<Interrupt>,
}

impl InterruptSlot {
    const fn empty() -> Self {
        Self { handle: None }
    }
}

struct InterruptState {
    port: Port,
    slots: [InterruptSlot; MAX_BOUND_INTERRUPTS],
    count: usize,
}

impl InterruptState {
    fn keepalive_marker(&self) -> usize {
        let mut live = usize::from(self.port.handle().raw() != 0);
        for slot in &self.slots {
            if slot.handle.is_some() {
                live += 1;
            }
        }
        live
    }
}

struct ClientBuffer {
    id: u32,
    vmo: Vmo,
}

struct BlockClient {
    channel: Channel,
    completion_port: Option<Port>,
    buffers: [Option<ClientBuffer>; MAX_CLIENT_BUFFERS],
}

impl BlockClient {
    fn new(channel: Channel) -> Self {
        Self {
            channel,
            completion_port: None,
            buffers: [const { None }; MAX_CLIENT_BUFFERS],
        }
    }

    fn upsert_buffer(&mut self, id: u32, vmo: Vmo) -> Result<(), ()> {
        for slot in &mut self.buffers {
            if slot.as_ref().is_some_and(|buffer| buffer.id == id) {
                *slot = Some(ClientBuffer { id, vmo });
                return Ok(());
            }
        }
        let Some(slot) = self.buffers.iter_mut().find(|slot| slot.is_none()) else {
            return Err(());
        };
        *slot = Some(ClientBuffer { id, vmo });
        Ok(())
    }

    fn buffer(&self, id: u32) -> Option<&Vmo> {
        self.buffers
            .iter()
            .flatten()
            .find(|buffer| buffer.id == id)
            .map(|buffer| &buffer.vmo)
    }
}

struct DriverRuntime {
    controller: Controller<PciMmioTransport>,
    interrupt_state: InterruptState,
    clients: [Option<BlockClient>; MAX_BLOCK_CLIENTS],
    /// Controller recovery state machine. A command that never
    /// completes leaves the device in a state the host cannot reason
    /// about, so the timeout path escalates to a controller reset
    /// instead of retrying into the void.
    reset_controller: ResetController,
    /// Reliability counters surfaced in the soak log.
    telemetry: NvmeTelemetry,
    /// Monotonic tick, bumped per served request. The driver has no
    /// clock of its own; this only has to order events for the reset
    /// state machine, not measure real time.
    tick: u64,
}

#[derive(Clone, Copy, Eq, PartialEq)]
enum ResourceSlotKind {
    Mmio,
    Irq,
    DmaPool,
}

impl ResourceSlotKind {
    const fn as_str(&self) -> &'static str {
        match self {
            ResourceSlotKind::Mmio => "mmio",
            ResourceSlotKind::Irq => "irq",
            ResourceSlotKind::DmaPool => "dma",
        }
    }
}

#[derive(Clone, Copy)]
struct ParsedResourceLabel {
    kind: ResourceSlotKind,
    base: u64,
    len: u64,
    exclusive: bool,
}

struct ResourceSlot {
    kind: ResourceSlotKind,
    label: [u8; LABEL_CAP],
    label_len: usize,
    base: u64,
    len: u64,
    exclusive: bool,
    handle: Option<Handle>,
}

impl ResourceSlot {
    const fn empty(kind: ResourceSlotKind) -> Self {
        Self {
            kind,
            label: [0; LABEL_CAP],
            label_len: 0,
            base: 0,
            len: 0,
            exclusive: false,
            handle: None,
        }
    }

    fn is_present(&self) -> bool {
        self.handle.is_some()
    }

    fn handle(&self) -> Option<&Handle> {
        self.handle.as_ref()
    }

    fn fill(&mut self, label: &[u8], parsed: ParsedResourceLabel, handle: Handle) {
        self.label_len = label.len().min(self.label.len());
        self.label[..self.label_len].copy_from_slice(&label[..self.label_len]);
        self.base = parsed.base;
        self.len = parsed.len;
        self.exclusive = parsed.exclusive;
        self.handle = Some(handle);
    }
}

struct NvmeBootstrap {
    slots: [ResourceSlot; REQUIRED_RESOURCES],
    lease: Option<Handle>,
    gone_port: Option<Port>,
}

impl NvmeBootstrap {
    const fn new() -> Self {
        Self {
            slots: [
                ResourceSlot::empty(ResourceSlotKind::Mmio),
                ResourceSlot::empty(ResourceSlotKind::Irq),
                ResourceSlot::empty(ResourceSlotKind::DmaPool),
            ],
            lease: None,
            gone_port: None,
        }
    }

    fn record_lease(&mut self, handle: Handle) {
        if self.lease.is_some() || libcanvas::device_lease::query(&handle).is_err() {
            drop(handle);
            return;
        }
        if let Ok(port) = Port::create() {
            if libcanvas::device_lease::bind_gone_port(&handle, &port, 0x4E56).is_ok() {
                self.gone_port = Some(port);
            }
        }
        self.lease = Some(handle);
        println!("[driver-host:nvme] read-only DeviceLease bound");
    }

    fn record(&mut self, label: &[u8], handle: Handle) {
        let Some(parsed) = parse_resource_label(label) else {
            println!("[driver-host:nvme] dropped malformed resource label");
            drop(handle);
            return;
        };
        let mut fallback = Some(handle);
        for slot in &mut self.slots {
            if slot.kind == parsed.kind && !slot.is_present() {
                if let Some(handle) = fallback.take() {
                    slot.fill(label, parsed, handle);
                }
                break;
            }
        }
        if let Some(duplicate) = fallback {
            println!(
                "[driver-host:nvme] dropped duplicate {} resource",
                parsed.kind.as_str()
            );
            drop(duplicate);
        }
    }

    fn ready(&self) -> bool {
        self.slots.iter().all(ResourceSlot::is_present)
    }

    fn slot(&self, kind: ResourceSlotKind) -> Option<&ResourceSlot> {
        self.slots.iter().find(|slot| slot.kind == kind)
    }

    fn log_summary(&self) {
        for slot in &self.slots {
            if slot.is_present() {
                println!(
                    "[driver-host:nvme] resource {} OK base={:#x} len={:#x}",
                    slot.kind.as_str(),
                    slot.base,
                    slot.len
                );
            } else {
                println!("[driver-host:nvme] resource {} MISSING", slot.kind.as_str());
            }
        }
    }
}

fn parse_resource_label(label: &[u8]) -> Option<ParsedResourceLabel> {
    // Expected label format from init:
    // resource:<driver>:<kind>:0x<base>:0x<len>:<mode>
    let mut parts = label.split(|&byte| byte == b':');
    if parts.next()? != b"resource" {
        return None;
    }
    let driver = parts.next()?;
    if driver.is_empty() {
        return None;
    }
    let kind = match parts.next()? {
        b"mmio" => ResourceSlotKind::Mmio,
        b"irq" => ResourceSlotKind::Irq,
        b"dma" => ResourceSlotKind::DmaPool,
        _ => return None,
    };
    let base = parse_hex_u64(parts.next()?)?;
    let len = parse_hex_u64(parts.next()?)?;
    if len == 0 {
        return None;
    }
    let exclusive = match parts.next()? {
        b"excl" => true,
        b"shared" => false,
        _ => return None,
    };
    if parts.next().is_some() {
        return None;
    }
    Some(ParsedResourceLabel {
        kind,
        base,
        len,
        exclusive,
    })
}

fn parse_hex_u64(bytes: &[u8]) -> Option<u64> {
    let digits = bytes.strip_prefix(b"0x")?;
    if digits.is_empty() {
        return None;
    }
    let mut value = 0u64;
    for &digit in digits {
        let nibble = match digit {
            b'0'..=b'9' => digit - b'0',
            b'a'..=b'f' => digit - b'a' + 10,
            b'A'..=b'F' => digit - b'A' + 10,
            _ => return None,
        };
        value = value.checked_mul(16)?.checked_add(u64::from(nibble))?;
    }
    Some(value)
}

#[unsafe(no_mangle)]
pub extern "C" fn _start() -> ! {
    println!("[driver-host:nvme] started");
    let bootstrap = libcanvas::channel::bootstrap();
    let _ = bootstrap.write(b"driver-host:nvme:starting");

    let mut state = NvmeBootstrap::new();
    let transfer_timed_out = drain_bootstrap_resources(&bootstrap, &mut state);
    state.log_summary();

    let mut runtime: Option<DriverRuntime> = None;
    if state.ready() {
        println!("[driver-host:nvme] resources: mmio OK, irq OK, dma OK");
        let _ = bootstrap.write(b"driver-host:nvme:resources-ready");
        match bring_up_controller(&state) {
            Ok(driver_runtime) => {
                runtime = Some(driver_runtime);
                let _ = bootstrap.write(b"service:block:nvme:identified");
                let _ = bootstrap.write(b"driver-host:nvme:ready");
            }
            Err((error, detail)) => {
                match detail {
                    Some(reason) => {
                        println!(
                            "[driver-host:nvme] controller bring-up failed: {} ({})",
                            error, reason
                        );
                    }
                    None => {
                        println!("[driver-host:nvme] controller bring-up failed: {}", error);
                    }
                }
                let mut fail_msg = [0u8; 128];
                let mut fail_len = 0usize;
                push_bytes(
                    &mut fail_msg,
                    &mut fail_len,
                    b"service:block:nvme:bringup-failed:",
                );
                push_bytes(&mut fail_msg, &mut fail_len, error.as_bytes());
                if let Some(reason) = detail {
                    push_bytes(&mut fail_msg, &mut fail_len, b":");
                    push_bytes(&mut fail_msg, &mut fail_len, reason.as_bytes());
                }
                let _ = bootstrap.write(&fail_msg[..fail_len]);
            }
        }
    } else {
        let mut miss_msg = [0u8; 128];
        let mut miss_len = 0usize;
        push_bytes(
            &mut miss_msg,
            &mut miss_len,
            b"service:block:nvme:missing-resources:",
        );
        if transfer_timed_out {
            push_bytes(&mut miss_msg, &mut miss_len, b"transfer-timeout");
        }
        let mut wrote_any = transfer_timed_out;
        for slot in state.slots.iter() {
            if !slot.is_present() {
                push_bytes(
                    &mut miss_msg,
                    &mut miss_len,
                    if wrote_any { b"," } else { b"" },
                );
                push_bytes(&mut miss_msg, &mut miss_len, slot.kind.as_str().as_bytes());
                wrote_any = true;
            }
        }
        let _ = bootstrap.write(&miss_msg[..miss_len]);
    }

    loop {
        if let Some(port) = state.gone_port.as_ref() {
            if let Ok(pkt) = port.read() {
                if pkt.packet_type == libcanvas::PORT_PACKET_DEVICE_GONE {
                    println!("[driver-host:nvme] DeviceGone received; quiescing controller");
                    runtime = None;
                    let _ = bootstrap.write(b"service:block:nvme:device-gone");
                }
            }
        }
        if let Some(runtime) = runtime.as_mut() {
            runtime.poll(&bootstrap);
            runtime.wait_until_active(&bootstrap, state.gone_port.as_ref(), 2);
        } else {
            let items = [WaitItem::new(
                bootstrap.handle().raw(),
                Signals::READABLE | Signals::PEER_CLOSED,
                0,
            )];
            let _ = wait_any(&items, 10);
        }
    }
}

fn bring_up_controller(
    state: &NvmeBootstrap,
) -> Result<DriverRuntime, (&'static str, Option<&'static str>)> {
    let mmio = state
        .slot(ResourceSlotKind::Mmio)
        .ok_or(("mmio-slot", None))?;
    let irq = state
        .slot(ResourceSlotKind::Irq)
        .ok_or(("irq-slot", None))?;
    let dma = state
        .slot(ResourceSlotKind::DmaPool)
        .ok_or(("dma-slot", None))?;
    // A BAR that the manager could not assign arrives with `base == 0` (and
    // often `len == 0`). Publishing it produced a mapping over the zero page
    // and a controller that read all-ones from "BAR0" and reported NotReady
    // forever. The NVMe register block also needs at least one 4 KiB page.
    if mmio.base == 0 || mmio.len < 0x1000 {
        return Err(("mmio-unassigned", None));
    }
    let Some(mmio_handle) = mmio.handle() else {
        return Err(("mmio-handle", None));
    };
    let Some(dma_handle) = dma.handle() else {
        return Err(("dma-handle", None));
    };
    let flags = libcanvas::vmar_flags::USER
        | libcanvas::vmar_flags::SPECIFIC
        | libcanvas::vmar_flags::READ
        | libcanvas::vmar_flags::WRITE;
    libcanvas::resource::map_self(mmio_handle, 0, MMIO_MAP_ADDR, mmio.len, flags)
        .map_err(|_| ("map-mmio", None))?;
    libcanvas::resource::map_self(dma_handle, 0, DMA_MAP_ADDR, dma.len, flags)
        .map_err(|_| ("map-dma", None))?;

    let resources = DeviceResources {
        reg_bar: BarRegion {
            index: 0,
            phys: mmio.base,
            virt: MMIO_MAP_ADDR,
            size: mmio.len,
            is_memory: true,
            prefetchable: false,
        },
        dma: DmaRegion {
            phys: dma.base,
            virt: DMA_MAP_ADDR,
            size: dma.len,
        },
    };
    let interrupt_state = bind_interrupts(irq).map_err(|label| (label, None))?;
    let interrupt_first = interrupt_state.count != 0;
    let transport = PciMmioTransport::new(resources);
    let mut controller = Controller::new(transport, dma.base, dma.len);
    // Bound every controller wait on the monotonic clock instead of on an
    // iteration counter: a laptop SSD that needs 200 ms to enable is slow,
    // not broken, and the counter tuned for QEMU declared it dead.
    controller.set_clock(system_clock_ns);
    let cpu_count = match libcanvas::system::cpu_count() {
        Ok(count) => count.max(1),
        Err(_) => 1,
    };
    // Stage E.1: an operator who has found that this controller
    // misbehaves at full depth caps it with
    // `init.knob.nvme.max_queue_depth=N` and reboots, without a
    // rebuild. Reading the knob cannot fail meaningfully — a kernel
    // that does not know the syscall simply has no opinion to offer —
    // so an error is treated as "uncapped".
    let max_queue_depth = libcanvas::system::knob_get(libcanvas::system::KnobId::NvmeMaxQueueDepth)
        .map(|value| u16::try_from(value).unwrap_or(u16::MAX))
        .unwrap_or(0);
    let config = ControllerConfig {
        cpu_count,
        msix_available: interrupt_first && irq.len > 1,
        msi_available: interrupt_first && irq.len == 1,
        max_queue_depth,
    };
    let info = controller.init_with_config(config).map_err(|error| {
        let detail = match error {
            NvmeError::InvalidIdentifyController | NvmeError::InvalidIdentifyNamespace => {
                Some(controller.last_identify_error().unwrap_or("unknown"))
            }
            _ => None,
        };
        (nvme_error_label(error), detail)
    })?;
    println!(
        "[driver-host:nvme] identified nsid={} block_size={} block_count={} max_request={} queues={} irq={:#x}+{:#x} bound_irqs={}",
        info.namespace.nsid,
        info.namespace.block_size,
        info.namespace.block_count,
        info.controller.max_request_bytes,
        info.io_queue_count,
        irq.base,
        irq.len,
        interrupt_state.count
    );
    // Stage E.1 exit criterion: the knob's effect has to be visible in
    // the on-target trace, not merely stored. Print the depth actually
    // planned alongside the cap that was asked for, so an operator can
    // confirm the setting took and see when the hardware limit, rather
    // than the knob, is what bound it.
    println!(
        "[driver-host:nvme] queue depth={} (knob cap={})",
        info.queue_plan.io_depth, max_queue_depth
    );
    // A drive whose FLBAS does not name a usable format is served with
    // LBAF0's geometry. That is the right policy, but it means the host and
    // the drive disagree about the format, so it must be visible rather than
    // silently assumed away.
    if let Some((nsid, block_size)) = controller.transport_mut().take_lba_format_fallback() {
        println!(
            "[driver-host:nvme] obs lba-format nsid={} block_size={} status=lbaf0-fallback",
            nsid, block_size
        );
    }
    Ok(DriverRuntime {
        controller,
        interrupt_state,
        clients: [const { None }; MAX_BLOCK_CLIENTS],
        // Reset must finish within this many ticks (one tick per
        // served request) before the controller is declared dead.
        reset_controller: ResetController::new(MAX_RESET_TICKS),
        telemetry: NvmeTelemetry::default(),
        tick: 0,
    })
}

/// Monotonic nanoseconds for the controller's wait deadlines.
///
/// Returns `None` if the syscall is unavailable, in which case the controller
/// falls back to its loop guards: a missing clock must not turn a slow SSD
/// into a failed one, and must not hang either.
fn system_clock_ns() -> Option<u64> {
    libcanvas::system::monotonic_ns().ok()
}

fn bind_interrupts(irq: &ResourceSlot) -> Result<InterruptState, &'static str> {
    let Some(irq_handle) = irq.handle() else {
        return Err("irq-handle");
    };
    let port = Port::create().map_err(|_| "irq-port")?;
    let mut state = InterruptState {
        port,
        slots: [const { InterruptSlot::empty() }; MAX_BOUND_INTERRUPTS],
        count: 0,
    };
    if irq.base < MSI_VECTOR_BASE {
        println!(
            "[driver-host:nvme] no MSI/MSI-X vectors programmed; polling fallback irq={:#x}+{:#x}",
            irq.base, irq.len
        );
        return Ok(state);
    }
    let bind_count = (irq.len as usize).min(MAX_BOUND_INTERRUPTS);
    let mut idx = 0usize;
    while idx < bind_count {
        let vector = irq.base + idx as u64;
        let interrupt =
            Interrupt::create_from_resource(irq_handle, vector as u32).map_err(|_| "irq-create")?;
        interrupt
            .bind_port(&state.port, vector)
            .map_err(|_| "irq-bind")?;
        state.slots[idx].handle = Some(interrupt);
        state.count += 1;
        idx += 1;
    }
    println!(
        "[driver-host:nvme] bound {} MSI/MSI-X vector(s) at {:#x}",
        state.count, irq.base
    );
    Ok(state)
}

impl DriverRuntime {
    /// Run one controller operation, escalating a timeout to a full
    /// controller reset.
    ///
    /// The old behaviour was to re-issue the command once and give
    /// up. That absorbs a slow CQE under TCG, but it is the wrong
    /// response to a genuinely wedged controller: the device may
    /// still complete the original command later and write into a
    /// queue slot the host has since reused. NVMe has exactly one
    /// remedy for that, CC.EN=0 followed by re-initialization, and
    /// until it runs no further I/O may be submitted.
    ///
    /// So: retry once for the transient case, and if the retry also
    /// times out, reset the controller and try once more on the
    /// rebuilt queues. A controller that cannot be reset is marked
    /// `Failed` and every later request is refused rather than
    /// silently hanging.
    fn controller_op<F>(&mut self, op: &str, lba: u64, mut run: F) -> Result<(), NvmeError>
    where
        F: FnMut(&mut Controller<PciMmioTransport>) -> Result<(), NvmeError>,
    {
        self.tick = self.tick.saturating_add(1);
        // Re-report periodically. A single boot-time snapshot always
        // reads submitted=0, which would let the soak assert on a
        // marker that proves nothing about the run.
        if self.tick.is_multiple_of(TELEMETRY_REPORT_INTERVAL) {
            self.report_telemetry();
        }
        if matches!(self.reset_controller.state(), ResetState::Failed) {
            return Err(NvmeError::NotReady);
        }
        self.telemetry.record_submit();
        match run(&mut self.controller) {
            Ok(()) => {
                self.telemetry.record_complete();
                return Ok(());
            }
            Err(NvmeError::Timeout) => {}
            Err(error) => return Err(error),
        }

        // First timeout: the transient case. QEMU's NVMe emulation
        // under TCG on a contended runner can post a CQE later than
        // the poll budget allows. The request is idempotent (same
        // LBA, same buffer), so one re-issue is safe.
        self.telemetry.record_timeout();
        println!("[driver-host:nvme] {op} lba={lba} timed out; retrying once");
        match run(&mut self.controller) {
            Ok(()) => {
                self.telemetry.record_complete();
                return Ok(());
            }
            Err(NvmeError::Timeout) => {}
            Err(error) => return Err(error),
        }

        // Second timeout: treat the controller as wedged.
        self.telemetry.record_timeout();
        self.reset_controller.command_timed_out(self.tick);
        println!("[driver-host:nvme] {op} lba={lba} timed out twice; resetting controller");
        if self.reset_controller.begin_reset(self.tick).is_err() {
            return Err(NvmeError::Timeout);
        }
        match self.controller.reset() {
            Ok(info) => {
                self.telemetry.record_reset();
                // The hardware is back; drive the state machine
                // through re-identify to Online.
                self.tick = self.tick.saturating_add(1);
                self.reset_controller.poll_reset(self.tick, true);
                self.reset_controller.reidentify_complete();
                println!(
                    "[driver-host:nvme] controller-reset-ok queues={} resets={}",
                    info.io_queue_count, self.telemetry.resets
                );
            }
            Err(error) => {
                // Let the state machine time the reset out so the
                // controller ends up Failed rather than wedged in
                // Resetting forever.
                self.tick = self.tick.saturating_add(MAX_RESET_TICKS + 1);
                let state = self.reset_controller.poll_reset(self.tick, false);
                println!(
                    "[driver-host:nvme] controller-reset-failed err={} state={state:?}",
                    nvme_error_label(error)
                );
                return Err(error);
            }
        }

        // One attempt on the rebuilt queues. A failure here is a real
        // I/O error for the client.
        self.telemetry.record_submit();
        let outcome = run(&mut self.controller);
        if outcome.is_ok() {
            self.telemetry.record_complete();
        } else {
            self.telemetry.record_timeout();
        }
        outcome
    }

    fn poll(&mut self, bootstrap: &Channel) {
        let _keep_irq_handles_alive = self.interrupt_state.keepalive_marker();
        self.poll_bootstrap(bootstrap);
        self.drain_interrupt_port();
        let mut index = 0usize;
        while index < self.clients.len() {
            self.poll_client(index);
            index += 1;
        }
    }

    fn wait_until_active(&self, bootstrap: &Channel, gone_port: Option<&Port>, timeout_ticks: u64) {
        let mut items = [WaitItem::new(0, Signals::NONE, 0); 16];
        let signals = Signals::READABLE | Signals::PEER_CLOSED;
        items[0] = WaitItem::new(bootstrap.handle().raw(), signals, 0);
        items[1] = WaitItem::new(
            self.interrupt_state.port.handle().raw(),
            Signals::READABLE,
            1,
        );
        let mut count = 2usize;
        if let Some(port) = gone_port {
            items[count] = WaitItem::new(port.handle().raw(), Signals::READABLE, 2);
            count += 1;
        }
        for client in self.clients.iter().flatten() {
            if count >= items.len() {
                break;
            }
            items[count] = WaitItem::new(client.channel.handle().raw(), signals, count as u64);
            count += 1;
        }
        let _ = wait_any(&items[..count], timeout_ticks);
    }

    fn poll_bootstrap(&mut self, bootstrap: &Channel) {
        let mut buf = [0u8; 64];
        loop {
            match bootstrap.read_optional_handle(&mut buf) {
                Ok((n, Some(handle))) if &buf[..n] == b"block:nvme-client" => {
                    self.attach_client(Channel::from_handle(handle));
                }
                Ok((_n, Some(handle))) => drop(handle),
                Ok((_n, None)) => {}
                Err(ErrorCode::ShouldWait) | Err(ErrorCode::TimedOut) => return,
                Err(_) => return,
            }
        }
    }

    fn attach_client(&mut self, channel: Channel) {
        let Some(slot) = self.clients.iter_mut().find(|slot| slot.is_none()) else {
            println!("[driver-host:nvme] block client table full");
            drop(channel);
            return;
        };
        *slot = Some(BlockClient::new(channel));
        println!("[driver-host:nvme] attached block client");
    }

    fn drain_interrupt_port(&self) {
        loop {
            match self.interrupt_state.port.read() {
                Ok(_packet) => {}
                Err(ErrorCode::ShouldWait) => return,
                Err(_) => return,
            }
        }
    }

    fn poll_client(&mut self, index: usize) {
        let mut buf = [0u8; 96];
        loop {
            let Some(client) = self.clients[index].as_mut() else {
                return;
            };
            match client.channel.read_optional_handle(&mut buf) {
                Ok((n, Some(handle))) if &buf[..n] == b"block:completion-port" => {
                    client.completion_port = Some(Port::from_handle(handle));
                }
                Ok((n, Some(handle))) if buf[..n].starts_with(b"block:buffer:0x") => {
                    let id = parse_hex_u32(&buf[b"block:buffer:0x".len()..n]);
                    if let Some(id) = id {
                        if client.upsert_buffer(id, Vmo::from_handle(handle)).is_err() {
                            println!("[driver-host:nvme] client buffer table full");
                        }
                    } else {
                        drop(handle);
                    }
                }
                Ok((_n, Some(handle))) => drop(handle),
                Ok((n, None)) => self.handle_block_request(index, &buf[..n]),
                Err(ErrorCode::ShouldWait) | Err(ErrorCode::TimedOut) => return,
                Err(ErrorCode::PeerClosed) => {
                    self.clients[index] = None;
                    return;
                }
                Err(error) => {
                    println!(
                        "[driver-host:nvme] block client read failed: {}",
                        error.as_str()
                    );
                    return;
                }
            }
        }
    }

    fn handle_block_request(&mut self, index: usize, bytes: &[u8]) {
        let Some(request) = AsyncBlockRequest::decode(bytes) else {
            return;
        };
        let status = self.execute_block_request(index, request);
        let bytes = transferred_bytes(&self.controller, status, request);
        self.complete(index, request.request_id, status, bytes, 0);
    }

    fn execute_block_request(
        &mut self,
        index: usize,
        request: AsyncBlockRequest,
    ) -> AsyncBlockStatus {
        if request.namespace_id != 1 {
            return AsyncBlockStatus::InvalidArgs;
        }
        match request.op {
            AsyncBlockOp::Info => self.send_info(index),
            AsyncBlockOp::Flush => {
                match self.controller_op("flush", 0, |controller| controller.flush()) {
                    Ok(()) => AsyncBlockStatus::Ok,
                    Err(_) => AsyncBlockStatus::IoError,
                }
            }
            AsyncBlockOp::Read => self.read_request(index, request),
            AsyncBlockOp::Write => self.write_request(index, request),
        }
    }

    /// Emit reliability counters so a soak run can assert on them
    /// rather than on the absence of a crash.
    fn report_telemetry(&self) {
        println!(
            "[driver-host:nvme] telemetry submitted={} completed={} timeouts={} resets={} queue-full={} state={:?}",
            self.telemetry.submitted,
            self.telemetry.completed,
            self.telemetry.timeouts,
            self.telemetry.resets,
            self.telemetry.queue_full,
            self.reset_controller.state()
        );
    }

    fn send_info(&mut self, index: usize) -> AsyncBlockStatus {
        // The Hxfs service asks for geometry once at mount; piggyback
        // the reliability snapshot on that initial probe (`submitted == 0`)
        // so every boot logs a baseline without spamming on every `df`/`fdisk`.
        if self.telemetry.submitted == 0 {
            self.report_telemetry();
        }
        let info = AsyncBlockInfo {
            namespace_id: 1,
            block_size: self.controller.lba_size(),
            block_count: self.controller.namespace_size(),
            max_request_bytes: self.controller.mdts(),
            serial: self.controller.serial(),
            model: self.controller.model(),
        };
        let Some(client) = self.clients[index].as_ref() else {
            return AsyncBlockStatus::NoResources;
        };
        if client.channel.write(&info.encode()).is_err() {
            return AsyncBlockStatus::IoError;
        }
        AsyncBlockStatus::Ok
    }

    fn read_request(&mut self, index: usize, request: AsyncBlockRequest) -> AsyncBlockStatus {
        let Some(block_size) = block_size_usize(&self.controller) else {
            return AsyncBlockStatus::InvalidArgs;
        };
        let total_bytes = request.block_count as usize * block_size;
        if total_bytes as u64 > self.controller.mdts() as u64 {
            return AsyncBlockStatus::InvalidArgs;
        }
        let mut scratch = [0u8; TRANSFER_CHUNK_BYTES];
        let mut done_blocks = 0u32;
        while done_blocks < request.block_count {
            let chunk_blocks = ((TRANSFER_CHUNK_BYTES / block_size) as u32)
                .max(1)
                .min(request.block_count - done_blocks);
            let chunk_bytes = chunk_blocks as usize * block_size;
            if self
                .controller_op("read", request.lba + u64::from(done_blocks), |controller| {
                    controller.read(
                        request.lba + u64::from(done_blocks),
                        chunk_blocks as u16,
                        &mut scratch[..chunk_bytes],
                    )
                })
                .is_err()
            {
                return AsyncBlockStatus::IoError;
            }
            let Some(client) = self.clients[index].as_ref() else {
                return AsyncBlockStatus::NoResources;
            };
            let Some(vmo) = client.buffer(request.buffer_id) else {
                return AsyncBlockStatus::InvalidArgs;
            };
            let offset = u64::from(done_blocks) * block_size as u64;
            match vmo.write(offset, &scratch[..chunk_bytes]) {
                Ok(written) if written == chunk_bytes => {}
                _ => return AsyncBlockStatus::IoError,
            }
            done_blocks += chunk_blocks;
        }
        AsyncBlockStatus::Ok
    }

    fn write_request(&mut self, index: usize, request: AsyncBlockRequest) -> AsyncBlockStatus {
        let Some(block_size) = block_size_usize(&self.controller) else {
            return AsyncBlockStatus::InvalidArgs;
        };
        let total_bytes = request.block_count as usize * block_size;
        if total_bytes as u64 > self.controller.mdts() as u64 {
            return AsyncBlockStatus::InvalidArgs;
        }
        let mut scratch = [0u8; TRANSFER_CHUNK_BYTES];
        let mut done_blocks = 0u32;
        while done_blocks < request.block_count {
            let chunk_blocks = ((TRANSFER_CHUNK_BYTES / block_size) as u32)
                .max(1)
                .min(request.block_count - done_blocks);
            let chunk_bytes = chunk_blocks as usize * block_size;
            let Some(client) = self.clients[index].as_ref() else {
                return AsyncBlockStatus::NoResources;
            };
            let Some(vmo) = client.buffer(request.buffer_id) else {
                return AsyncBlockStatus::InvalidArgs;
            };
            let offset = u64::from(done_blocks) * block_size as u64;
            match vmo.read(offset, &mut scratch[..chunk_bytes]) {
                Ok(read) if read == chunk_bytes => {}
                _ => return AsyncBlockStatus::IoError,
            }
            if self
                .controller_op(
                    "write",
                    request.lba + u64::from(done_blocks),
                    |controller| {
                        controller.write(
                            request.lba + u64::from(done_blocks),
                            chunk_blocks as u16,
                            &scratch[..chunk_bytes],
                        )
                    },
                )
                .is_err()
            {
                return AsyncBlockStatus::IoError;
            }
            done_blocks += chunk_blocks;
        }
        AsyncBlockStatus::Ok
    }

    fn complete(
        &self,
        index: usize,
        request_id: u64,
        status: AsyncBlockStatus,
        bytes: u64,
        nvme_status: u16,
    ) {
        let Some(client) = self.clients[index].as_ref() else {
            return;
        };
        let Some(port) = client.completion_port.as_ref() else {
            return;
        };
        let packet = libcanvas::PortPacket {
            key: request_id,
            packet_type: libcanvas::PORT_PACKET_BLOCK_COMPLETION,
            status: 0,
            data: completion_data(request_id, status, bytes, nvme_status),
        };
        let _ = port.queue(&packet);
    }
}

fn block_size_usize(controller: &Controller<PciMmioTransport>) -> Option<usize> {
    let block_size = controller.lba_size() as usize;
    if block_size == 0 || block_size > TRANSFER_CHUNK_BYTES {
        None
    } else {
        Some(block_size)
    }
}

fn transferred_bytes(
    controller: &Controller<PciMmioTransport>,
    status: AsyncBlockStatus,
    request: AsyncBlockRequest,
) -> u64 {
    if status != AsyncBlockStatus::Ok {
        return 0;
    }
    match request.op {
        AsyncBlockOp::Read | AsyncBlockOp::Write => {
            u64::from(request.block_count).saturating_mul(u64::from(controller.lba_size()))
        }
        AsyncBlockOp::Flush => 0,
        AsyncBlockOp::Info => huesos_abi::block::ASYNC_INFO_RESPONSE_BYTES as u64,
    }
}

fn parse_hex_u32(bytes: &[u8]) -> Option<u32> {
    u32::try_from(parse_hex_u64_raw(bytes)?).ok()
}

fn parse_hex_u64_raw(bytes: &[u8]) -> Option<u64> {
    if bytes.is_empty() {
        return None;
    }
    let mut value = 0u64;
    for &digit in bytes {
        let nibble = match digit {
            b'0'..=b'9' => digit - b'0',
            b'a'..=b'f' => digit - b'a' + 10,
            b'A'..=b'F' => digit - b'A' + 10,
            _ => return None,
        };
        value = value.checked_mul(16)?.checked_add(u64::from(nibble))?;
    }
    Some(value)
}

fn nvme_error_label(error: NvmeError) -> &'static str {
    match error {
        NvmeError::OutOfDma => "out-of-dma",
        NvmeError::NotReady => "not-ready",
        NvmeError::CommandFailed { .. } => "command-failed",
        NvmeError::Timeout => "timeout",
        NvmeError::InvalidArgs => "invalid-args",
        NvmeError::InvalidQueuePlan => "invalid-queue-plan",
        NvmeError::InvalidIdentifyController => "invalid-identify-controller",
        NvmeError::InvalidIdentifyNamespace => "invalid-identify-namespace",
        NvmeError::InvalidPrp => "invalid-prp",
        NvmeError::OutOfRange => "out-of-range",
        NvmeError::BufferTooSmall => "buffer-too-small",
    }
}

/// Append `bytes` to `out` at `*len`, truncating silently.
fn push_bytes(out: &mut [u8], len: &mut usize, bytes: &[u8]) {
    for byte in bytes {
        if *len < out.len() {
            out[*len] = *byte;
            *len += 1;
        }
    }
}

/// Drain manifest resources from the bootstrap channel until the
/// transfer-complete sentinel arrives.
///
/// Returns `true` when the wait timed out. The supervisor writes the
/// sentinel before this process is even scheduled, so a healthy boot
/// never sees the timeout; without a bound, a lost sentinel would park
/// the driver in `starting` forever with nothing on screen to say why.
fn drain_bootstrap_resources(bootstrap: &Channel, state: &mut NvmeBootstrap) -> bool {
    const TRANSFER_TIMEOUT_TICKS: u64 = 500; // 5s at 100Hz
    const SPIN_BUDGET: u32 = 10_000_000; // clockless fallback
    let started = libcanvas::system::monotonic_ticks().ok();
    let mut spins = 0u32;
    let mut buf = [0u8; 96];
    loop {
        match bootstrap.read_optional_handle(&mut buf) {
            Ok((n, Some(handle))) if buf[..n].starts_with(RESOURCE_LABEL_PREFIX) => {
                state.record(&buf[..n], handle);
            }
            Ok((n, Some(handle))) if &buf[..n] == DEVICE_LEASE_RO_LABEL => {
                state.record_lease(handle);
            }
            Ok((_n, Some(handle))) => drop(handle),
            Ok((n, None)) if &buf[..n] == RESOURCE_TRANSFER_COMPLETE => return false,
            Ok((_n, None)) => {}
            Err(ErrorCode::ShouldWait) | Err(ErrorCode::TimedOut) => {
                spins = spins.wrapping_add(1);
                if let (Some(started), Some(now)) =
                    (started, libcanvas::system::monotonic_ticks().ok())
                {
                    if now.saturating_sub(started) >= TRANSFER_TIMEOUT_TICKS {
                        return true;
                    }
                } else if spins >= SPIN_BUDGET {
                    return true;
                }
                libcanvas::process::yield_now();
            }
            Err(ErrorCode::PeerClosed) => return false,
            Err(_) => return false,
        }
    }
}

#[panic_handler]
fn panic(_info: &PanicInfo) -> ! {
    libcanvas::debug::write_str("[driver-host:nvme] PANIC\n");
    libcanvas::process::exit(-1);
}
