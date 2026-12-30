//! Fail-closed userspace PCI Manager.
//!
//! PCI-9 establishes process isolation, typed bootstrap, readiness,
//! heartbeat, and supervisor restart behavior.
//!
//! AP-9 adds generation-bound delivery of read-only configuration
//! authority: DriverManager may later attach an immutable `HMCF`
//! snapshot and one read-only ECAM capability per HMCF record
//! (canonical order), terminated by an `AuthorityComplete` sentinel.
//! The manager independently decodes and validates the image and maps
//! every window read-only before upgrading its readiness report. No
//! PCI configuration space byte is ever read and no topology is
//! exposed; AML-mediated access lands with AP-10.
//!
//! AP-10 additionally:
//!
//! * accepts one private mediation channel end (label
//!   [`huesos_abi::pci_mediation::MEDIATION_CHANNEL_LABEL`]) once the
//!   configuration authority is granted, and serves fixed-size
//!   [`huesos_abi::pci_mediation::Request`]s on it;
//! * performs the physical configuration access itself — read-only
//!   ECAM mappings for the normal backend, or the legacy CF8/CFC
//!   common subset under the conformance-only `force-legacy` feature;
//! * answers every write attempt with [`huesos_abi::pci_mediation::Status::AccessDenied`]
//!   before any hardware access;
//! * binds requests to both manager generations plus the retained
//!   `HMCF` snapshot identity (stale requests are answered, never
//!   executed);
//! * logs one structured observation line per request (op, status,
//!   latency, backend) with stable `obs key=value` keys for CI.
//!
//! Readiness is two-phase: an immediate fail-closed `Ready` at
//! startup (unchanged contract), then — only after a valid authority
//! burst decodes, validates and maps — a `Ready` with
//! [`Status::ConfigAuthorityReady`].

#![no_std]
#![no_main]

extern crate alloc;

use alloc::vec::Vec;
use core::fmt::Write as _;
use core::panic::PanicInfo;
use huesos_abi::hmcf;
use huesos_abi::pci::{self as abi_pci, ApertureKind, RootBridgeTable};
use huesos_abi::pci_hotplug;
use huesos_abi::pci_inventory;
use huesos_abi::pci_iommu;
use huesos_abi::pci_lease::{pack_pci_address, unpack_pci_address};
use huesos_abi::pci_manager::{self, Message, Opcode, Status, MESSAGE_BYTES};
use huesos_abi::pci_mediation::{
    self, Opcode as MediationOpcode, Request, Response, Status as MediationStatus, ValidRequest,
    ValidationError,
};
use huesos_abi::{rights, vmar_flags, ResourceKindAbi};
use huesos_pci::bar_sizing::{self, NoActiveLeases};
use huesos_pci::capability;
use huesos_pci::driver_binding::{
    self, BindingDecision, ClassMatch, DeviceMatchRule, DmaPoolGrant, DriverManifestSpec,
    FunctionIdentity, InterruptAllocatorContext, InterruptMode, IrqPreference, MsiCapabilityInfo,
    MsixCapabilityInfo, PrtRouteInfo,
};
use huesos_pci::inventory::{
    ConfigReader, DiagnosticInventory, FirmwareResourceAvailability, InventoryManager,
};
use huesos_pci::lease::{
    DeviceId, DeviceLeasePolicy, DmaIsolation, LeaseEvent, LeaseGeneration, RelocationClass,
};
use huesos_pci::resource_planner::{self, ResourcePlan};
use huesos_pci::resource_validation::{
    FirmwareResource, ResourceClass, ResourceRegister, ResourceStatus, RootAperture,
    ValidationReport,
};
use huesos_pci::topology::{FunctionKind, Parent, RootBus, TopologySnapshot};
use huesos_pci::write_policy::{
    self, ConfigReadWriteTransport, HeaderKind, WriteClass, WritePolicyError, WriteRequest,
    COMMAND_WRITABLE_MASK, OFFSET_COMMAND,
};
use huesos_pci::{
    hotplug, rebalance, ClassCode, ConfigWidth, PciAddress, CONVENTIONAL_CONFIG_BYTES,
    ENHANCED_CONFIG_BYTES,
};
use libcanvas::{println, wait_any, Channel, ErrorCode, Handle, Port, Signals, Vmo, WaitItem};

#[cfg(feature = "force-legacy")]
use libcanvas::resource::IoPort;

#[global_allocator]
static HEAP: libcanvas::heap::ScudoHeap = libcanvas::heap::ScudoHeap::new();

/// Private, per-manager mapping base for the read-only ECAM windows.
/// Each window is mapped at the next page boundary after the previous
/// one; the region is far from the heap and stack reservations.
#[cfg(not(feature = "force-legacy"))]
const CONFIG_WINDOW_VA_BASE: u64 = 0x0000_0001_0000_0000;
/// Temporary VA used solely while pci-manager programs an endpoint's MSI-X table.
const MSIX_TEMP_VA_BASE: u64 = 0x0000_0002_0000_0000;
/// The first fixed portion of the boot pool is reserved for NVMe, network,
/// WLAN, and xHCI grants. The kernel reserves the ABI-defined slices for
/// bounded live NVMe hotplug; this bitmap is only a scheduling hint.
const HOTPLUG_DMA_OFFSET: u64 = huesos_abi::storage_boot::HOTPLUG_DMA_OFFSET;
const HOTPLUG_DMA_SLOT_LEN: u64 = huesos_abi::storage_boot::HOTPLUG_DMA_SLOT_LEN;
const HOTPLUG_DMA_SLOTS: u8 = huesos_abi::storage_boot::HOTPLUG_DMA_SLOT_COUNT as u8;

#[unsafe(no_mangle)]
pub extern "C" fn _start() -> ! {
    // SAFETY: called once at process startup before any allocation or
    // additional thread exists.
    if unsafe { !HEAP.init() } {
        libcanvas::debug::write_str("[pci-manager] hardened heap init failed\n");
        libcanvas::process::exit(-10);
    }
    println!("[pci-manager] userspace service started (configuration disabled)");
    let bootstrap = libcanvas::channel::bootstrap();
    let Some(hello) = receive_hello(&bootstrap) else {
        libcanvas::process::exit(-1);
    };

    // Phase 1 readiness (unchanged contract): alive and fail-closed.
    let ready = Message::ready_without_roots(hello.manager_generation);
    if !send(&bootstrap, ready) {
        libcanvas::process::exit(-2);
    }
    println!("[pci-manager] ready without root descriptors; fail-closed");

    let mut authority = ConfigAuthority {
        storage_off: (hello.detail & pci_manager::HELLO_FLAG_STORAGE_OFF) != 0,
        ..ConfigAuthority::default()
    };
    let mut last_heartbeat = libcanvas::system::monotonic_ticks().unwrap_or(0);
    loop {
        let mut did_work = false;
        let mut bytes = [0u8; 96];
        match bootstrap.read_optional_handle(&mut bytes) {
            Ok((length, handle)) => {
                did_work = true;
                if !handle_authority_message(
                    &bootstrap,
                    &bytes[..length],
                    handle,
                    &mut authority,
                    hello.manager_generation,
                ) {
                    libcanvas::process::exit(0);
                }
            }
            Err(ErrorCode::ShouldWait) | Err(ErrorCode::TimedOut) => {}
            Err(_) => libcanvas::process::exit(0),
        }
        if authority.authorized {
            if poll_hotplug_events(&bootstrap, &mut authority, hello.manager_generation) {
                did_work = true;
            }
            serve_mediation(&mut authority, hello.manager_generation);
        }

        let now = libcanvas::system::monotonic_ticks().unwrap_or(last_heartbeat.wrapping_add(1));
        if now.saturating_sub(last_heartbeat) >= 100 {
            let _ = send(
                &bootstrap,
                Message {
                    opcode: Opcode::Heartbeat,
                    manager_generation: hello.manager_generation,
                    status: Status::NoRootsFailClosed,
                    detail: 0,
                },
            );
            emit_amd_zen_thermal_if_available(&bootstrap, &authority, hello.manager_generation);
            last_heartbeat = now;
        }
        if did_work {
            continue;
        }
        let awaited = libcanvas::Signals::READABLE | libcanvas::Signals::PEER_CLOSED;
        let mut items = [libcanvas::WaitItem::new(bootstrap.handle().raw(), awaited, 0); 3];
        let mut count = 1usize;
        if let Some(mediation) = authority.mediation.as_ref() {
            items[count] = libcanvas::WaitItem::new(mediation.handle().raw(), awaited, 1);
            count += 1;
        }
        if let Some(events) = authority.hotplug_events.as_ref() {
            items[count] = libcanvas::WaitItem::new(events.handle().raw(), awaited, 2);
            count += 1;
        }
        let elapsed = now.saturating_sub(last_heartbeat);
        let timeout_ticks = 100u64.saturating_sub(elapsed).clamp(1, 100);
        if let Err(err) = libcanvas::wait_any(&items[..count], timeout_ticks) {
            if err != ErrorCode::TimedOut {
                libcanvas::system::sleep_ms(10);
            }
        }
    }
}

/// Accumulated state of one authority burst.
struct ConfigAuthority {
    hmcf: Option<Vmo>,
    ecam: [Option<Handle>; hmcf::MAX_RECORDS as usize],
    ecam_count: usize,
    /// Retained decoded window table, filled in canonical record order
    /// by `finish_authority`. Never re-decoded; the mapping bases below
    /// are the only valid targets for configuration reads.
    windows: [Option<WindowMapping>; hmcf::MAX_RECORDS as usize],
    windows_len: usize,
    firmware_snapshot_id: u64,
    producer_generation: u64,
    /// Validated `HPCI` root-bridge table forwarded after ACPI init (AP-15).
    roots: Option<RootBridgeTable>,
    /// Validated `HIOM` IOMMU discovery snapshot forwarded after ACPI init (Stage N.1/N.3).
    iommu: Option<pci_iommu::IommuSnapshot>,
    /// Diagnostic read-only inventory state (AP-16).
    inventory: InventoryManager,
    /// Per-function capability, relocation, lease, and IRQ metadata for `HPIN` (Stage D.3).
    runtime_meta: Vec<FunctionRuntimeMeta>,
    /// Live BAR sizing validation report (Stage E.1 / AP-19).
    live_validation: Option<ValidationReport>,
    /// Firmware-preserving resource plan (Stage F.2 / AP-19).
    resource_plan: Option<ResourcePlan>,
    /// Kernel `DeviceLeaseAuthority` capability (AP-20).
    device_lease_authority: Option<Handle>,
    /// Active kernel `DeviceLease` handles per discovered PCI function (AP-20).
    leases: Vec<ActiveDeviceLease>,
    /// Whether the Stage G.3 `DeviceGone` self-check ran for this generation.
    gone_probe_done: bool,
    /// Whether Stage H.3 driver binding and Stage I resource handoff ran.
    binding_published: bool,
    /// Whether `init.storage=off` disabled NVMe binding/programming (AP-22).
    storage_off: bool,
    /// Last live-probe/planner stage code (0 = never ran, 1 = `e1-bar` error,
    /// 2 = `f2` validation skip, 3 = plan error, 4 = commit build error,
    /// 5 = commit write error, 6 = ok, 10/11 = early bailouts).
    obs_stage: u8,
    /// Detail code for `obs_stage` (e.g. `BarSizingError` variant).
    obs_detail: u8,
    /// NVMe bind/handoff outcome (0 = not reached, 1 = no match, 2 = IRQ plan
    /// failed, 3 = missing BAR0, 4 = MMIO mint failed, 5 = IRQ mint failed,
    /// 6 = RO lease handed off, 7 = storage disabled).
    bind_code: u8,
    #[cfg_attr(feature = "force-legacy", allow(dead_code))]
    rw_ecam: [Option<Handle>; hmcf::MAX_RECORDS as usize],
    #[cfg_attr(feature = "force-legacy", allow(dead_code))]
    rw_ecam_count: usize,
    writable: bool,
    write_upgrading: bool,
    #[cfg(feature = "force-legacy")]
    legacy_ioport: Option<IoPort>,
    mediation: Option<Channel>,
    /// Private ACPI Notify event endpoint. Events are decoded and queued;
    /// enumeration runs only from the bounded manager loop.
    hotplug_events: Option<Channel>,
    /// Storm-coalescing queue for ACPI/native PCIe hotplug notifications.
    hotplug_queue: hotplug::HotplugEventQueue,
    /// Optional runtime coordinator seeded from the firmware-preserving plan.
    hotplug_coordinator: Option<hotplug::HotplugCoordinator>,
    /// Boot DMA geometry supplied by DriverManager for dynamic endpoint
    /// allocation. The descriptor is metadata only; every range is still
    /// minted through the inserted endpoint's DeviceLease.
    storage_boot: Option<huesos_abi::storage_boot::StorageBootInfo>,
    /// Userspace scheduling hint for the four dynamic NVMe slices. The kernel
    /// repeats the exact range check and owns the authoritative claim table.
    hotplug_dma_slots: u8,
    /// One bounded event retained until write authority and the live planner
    /// are ready. A rescan observed during read-only bootstrap must not be
    /// silently lost.
    deferred_hotplug: Option<hotplug::HotplugEvent>,
    /// A fail-closed verdict was already reported; further bursts are
    /// ignored rather than double-reported.
    verdict_sent: bool,
    authorized: bool,
}

/// Per-function runtime metadata cached in memory for zero-bus-traffic `HPIN` publication.
#[derive(Clone, Copy)]
struct FunctionRuntimeMeta {
    address: PciAddress,
    revision_id: u8,
    header_type: u8,
    cap_flags: u16,
    lease_state: pci_inventory::InventoryLeaseState,
    irq_mode: pci_inventory::InventoryIrqMode,
    irq_vector_or_gsi: u16,
    relocation_class: pci_inventory::InventoryRelocationClass,
}

/// Retained kernel `DeviceLease` for one discovered PCI function (AP-20).
#[allow(dead_code)]
struct ActiveDeviceLease {
    address: PciAddress,
    device_id: u64,
    generation: u64,
    handle: Handle,
    /// Reserved dynamic DMA slice, if this lease owns one. Boot-time static
    /// leases never consume the live-hotplug pool.
    hotplug_dma_slot: Option<u8>,
}

/// One retained, mapped configuration window.
struct WindowMapping {
    segment: u16,
    bus_start: u8,
    bus_end: u8,
    /// First byte addressable in the mapped region.
    #[cfg_attr(feature = "force-legacy", allow(dead_code))]
    va_base: u64,
    /// Total mapped span in bytes.
    #[cfg_attr(feature = "force-legacy", allow(dead_code))]
    span_bytes: u64,
    /// Granularity of the recorded kernel mappings backing this window:
    /// the full span for a normally mapped window, or one bus page when
    /// only the RAM-safe prefix of the declared span was minted (oversized
    /// MCFG allocations whose upper buses lie in above-4 GiB RAM). The
    /// RO→RW upgrade unmaps exactly this granularity.
    #[cfg_attr(feature = "force-legacy", allow(dead_code))]
    mapping_granularity: u64,
    /// Retained Mmio capability handle so RO->RW upgrade can unmap and
    /// release the read-only resource cleanly (AP-17).
    #[cfg(not(feature = "force-legacy"))]
    resource: Option<Handle>,
}

impl Default for ConfigAuthority {
    fn default() -> Self {
        Self {
            hmcf: None,
            ecam: [const { None }; hmcf::MAX_RECORDS as usize],
            ecam_count: 0,
            windows: [const { None }; hmcf::MAX_RECORDS as usize],
            windows_len: 0,
            firmware_snapshot_id: 0,
            producer_generation: 0,
            roots: None,
            iommu: None,
            inventory: InventoryManager::new(),
            runtime_meta: Vec::new(),
            live_validation: None,
            resource_plan: None,
            device_lease_authority: None,
            leases: Vec::new(),
            gone_probe_done: false,
            binding_published: false,
            storage_off: false,
            obs_stage: 0,
            obs_detail: 0,
            bind_code: 0,
            rw_ecam: [const { None }; hmcf::MAX_RECORDS as usize],
            rw_ecam_count: 0,
            writable: false,
            write_upgrading: false,
            #[cfg(feature = "force-legacy")]
            legacy_ioport: None,
            mediation: None,
            hotplug_events: None,
            hotplug_queue: hotplug::HotplugEventQueue::new(),
            hotplug_coordinator: None,
            storage_boot: None,
            hotplug_dma_slots: 0,
            deferred_hotplug: None,
            verdict_sent: false,
            authorized: false,
        }
    }
}

/// Drain a bounded number of private ACPI hotplug messages and process one
/// queued event. Channel bytes are untrusted input; no hardware access occurs
/// until the event has passed wire, Notify, generation, and target checks.
fn poll_hotplug_events(
    bootstrap: &Channel,
    authority: &mut ConfigAuthority,
    manager_generation: u64,
) -> bool {
    let mut did_work = false;
    let mut bytes = [0u8; pci_hotplug::MESSAGE_BYTES];
    let mut budget = 8usize;
    loop {
        if budget == 0 {
            break;
        }
        budget -= 1;
        let Some(events) = authority.hotplug_events.as_ref() else {
            break;
        };
        match events.read_into(&mut bytes) {
            Ok(length) => {
                did_work = true;
                let Some(wire) = pci_hotplug::HotplugWireEvent::decode(&bytes[..length]) else {
                    println!("[pci-manager] hotplug event rejected: malformed wire");
                    continue;
                };
                if pci_hotplug::acpi_notify_kind(wire.notify_value) != Some(wire.kind) {
                    println!("[pci-manager] hotplug event rejected: Notify mismatch");
                    continue;
                }
                let target = match wire.target {
                    pci_hotplug::HotplugTargetKind::Root => {
                        let root_id = if wire.root_id != 0 {
                            wire.root_id
                        } else if authority
                            .roots
                            .as_ref()
                            .is_some_and(|table| table.root_count == 1)
                        {
                            authority
                                .roots
                                .as_ref()
                                .map_or(0, |table| table.roots[0].root_id)
                        } else {
                            0
                        };
                        if root_id == 0 {
                            println!("[pci-manager] hotplug root event rejected: ambiguous root");
                            continue;
                        }
                        hotplug::HotplugTarget::Root(root_id)
                    }
                    pci_hotplug::HotplugTargetKind::BridgePort => {
                        let Ok(address) =
                            PciAddress::try_new(wire.segment, wire.bus, wire.device, wire.function)
                        else {
                            println!("[pci-manager] hotplug bridge target rejected: invalid BDF");
                            continue;
                        };
                        hotplug::HotplugTarget::BridgePort(address)
                    }
                    pci_hotplug::HotplugTargetKind::Function => {
                        let Ok(address) =
                            PciAddress::try_new(wire.segment, wire.bus, wire.device, wire.function)
                        else {
                            println!("[pci-manager] hotplug function target rejected: invalid BDF");
                            continue;
                        };
                        hotplug::HotplugTarget::Function(address)
                    }
                };
                if !hotplug_target_is_currently_accepted(authority, target) {
                    println!(
                        "[pci-manager] hotplug event rejected: target is outside accepted roots"
                    );
                    continue;
                }
                let event = hotplug::HotplugEvent {
                    target,
                    kind: hotplug_event_kind(wire.kind),
                    manager_generation,
                };
                if !authority.writable {
                    if authority.deferred_hotplug.is_some() {
                        println!("[pci-manager] hotplug event dropped: bootstrap slot occupied");
                    } else {
                        authority.deferred_hotplug = Some(event);
                        println!("[pci-manager] hotplug event deferred until write authority");
                    }
                } else if !authority.hotplug_queue.push(event) {
                    println!("[pci-manager] hotplug event dropped: queue full");
                }
            }
            Err(ErrorCode::ShouldWait) | Err(ErrorCode::TimedOut) => break,
            Err(error) => {
                println!(
                    "[pci-manager] hotplug event channel closed: {}",
                    error.as_str()
                );
                // The endpoint is generation-scoped. Exiting lets
                // DriverManager rebuild both supervised managers rather than
                // silently running without firmware hotplug delivery.
                libcanvas::process::exit(0);
            }
        }
    }
    if let Some(event) = authority.hotplug_queue.pop() {
        process_hotplug_event(bootstrap, authority, event);
        did_work = true;
    }
    did_work
}

fn hotplug_event_kind(kind: pci_hotplug::HotplugNotifyKind) -> hotplug::HotplugEventKind {
    match kind {
        pci_hotplug::HotplugNotifyKind::RescanSubtree => hotplug::HotplugEventKind::RescanSubtree,
        pci_hotplug::HotplugNotifyKind::OrderlyEject => hotplug::HotplugEventKind::OrderlyEject,
        pci_hotplug::HotplugNotifyKind::SurpriseLinkDown => {
            hotplug::HotplugEventKind::SurpriseLinkDown
        }
    }
}

fn hotplug_target_is_currently_accepted(
    authority: &ConfigAuthority,
    target: hotplug::HotplugTarget,
) -> bool {
    let Some(table) = authority.roots.as_ref() else {
        return false;
    };
    match target {
        hotplug::HotplugTarget::Root(root_id) => table.roots[..table.root_count]
            .iter()
            .any(|root| root.root_id == root_id),
        hotplug::HotplugTarget::BridgePort(address) | hotplug::HotplugTarget::Function(address) => {
            table.roots[..table.root_count].iter().any(|root| {
                root.segment == address.segment()
                    && address.bus() >= root.start_bus
                    && address.bus() <= root.end_bus
            })
        }
    }
}

fn process_hotplug_event(
    bootstrap: &Channel,
    authority: &mut ConfigAuthority,
    event: hotplug::HotplugEvent,
) {
    println!(
        "[pci-manager] hotplug event queued kind={:?} target={:?} generation={}",
        event.kind, event.target, event.manager_generation
    );
    match (event.kind, event.target) {
        (hotplug::HotplugEventKind::RescanSubtree, target) => {
            rescan_hotplug_subtree(bootstrap, authority, target, event.manager_generation);
        }
        (hotplug::HotplugEventKind::OrderlyEject, target) => {
            let removed = remove_hotplug_scope(
                bootstrap,
                authority,
                target,
                false,
                event.manager_generation,
            );
            if let Some(table) = authority.roots {
                publish_inventory_from_hpci(bootstrap, authority, &table, event.manager_generation);
            }
            println!(
                "[pci-manager] hotplug orderly eject target={:?} removed={}",
                target, removed
            );
        }
        (hotplug::HotplugEventKind::SurpriseLinkDown, target) => {
            let removed =
                remove_hotplug_scope(bootstrap, authority, target, true, event.manager_generation);
            if let Some(table) = authority.roots {
                publish_inventory_from_hpci(bootstrap, authority, &table, event.manager_generation);
            }
            println!(
                "[pci-manager] hotplug surprise removal target={:?} removed={}",
                target, removed
            );
        }
    }
}

fn node_is_in_hotplug_target(
    snapshot: &TopologySnapshot,
    address: PciAddress,
    target: hotplug::HotplugTarget,
) -> bool {
    match target {
        hotplug::HotplugTarget::Function(expected) => address == expected,
        hotplug::HotplugTarget::Root(root_id) => {
            bar_sizing::root_id_of(snapshot, address) == Some(root_id)
        }
        hotplug::HotplugTarget::BridgePort(bridge) => {
            if address == bridge {
                return true;
            }
            let mut parent = snapshot.find(address).map(|node| node.parent);
            let mut remaining = huesos_pci::topology::MAX_TOPOLOGY_DEPTH + 1;
            while remaining != 0 {
                remaining -= 1;
                match parent {
                    Some(Parent::Bridge(parent_address)) if parent_address == bridge => {
                        return true
                    }
                    Some(Parent::Bridge(parent_address)) => {
                        parent = snapshot.find(parent_address).map(|node| node.parent);
                    }
                    Some(Parent::Root(_)) | None => return false,
                }
            }
            false
        }
    }
}

fn root_and_apertures_from_hpci(
    table: &huesos_abi::pci::RootBridgeTable,
) -> Option<(Vec<RootBus>, Vec<RootAperture>)> {
    let mut roots = Vec::new();
    roots.try_reserve_exact(table.root_count).ok()?;
    for root in &table.roots[..table.root_count] {
        roots.push(RootBus {
            root_id: root.root_id,
            segment: root.segment,
            start_bus: root.start_bus,
            end_bus: root.end_bus,
        });
    }

    let mut apertures = Vec::new();
    apertures.try_reserve_exact(table.aperture_count).ok()?;
    for aperture in &table.apertures[..table.aperture_count] {
        let owner = table.roots.get(usize::from(aperture.root_index))?;
        apertures.push(RootAperture {
            root_id: owner.root_id,
            class: aperture_class(aperture.kind),
            pci_base: aperture.pci_base,
            cpu_base: aperture.cpu_base,
            len: aperture.len,
        });
    }
    Some((roots, apertures))
}

/// Rescan one accepted root/bridge/function target and, when write authority
/// is live, run the complete bounded insertion transaction for newly visible
/// endpoints. The first scan is always read-only; BAR sizing is attempted only
/// after the endpoint is proven absent from the previous immutable snapshot.
fn rescan_hotplug_subtree(
    bootstrap: &Channel,
    authority: &mut ConfigAuthority,
    target: hotplug::HotplugTarget,
    manager_generation: u64,
) {
    let Some(table) = authority.roots else {
        println!("[pci-manager] hotplug rescan withheld: no accepted HPCI roots");
        return;
    };
    let Some((roots, apertures)) = root_and_apertures_from_hpci(&table) else {
        println!("[pci-manager] hotplug rescan rejected: HPCI geometry allocation");
        return;
    };
    let previous = authority
        .inventory
        .last_good()
        .map(|inventory| inventory.snapshot.clone());
    let scanned = {
        let mut transport = ReadOnlyTransport {
            windows: &authority.windows,
            windows_len: authority.windows_len,
            #[cfg(feature = "force-legacy")]
            legacy_ioport: authority.legacy_ioport.as_ref(),
        };
        authority
            .inventory
            .publish_from_roots(&mut transport, &roots, &apertures)
            .ok()
            .map(|inventory| inventory.snapshot.clone())
    };
    let Some(snapshot) = scanned else {
        println!("[pci-manager] hotplug rescan failed: read-only topology scan");
        return;
    };

    let inserted = if authority.writable {
        insert_new_hotplug_endpoints(
            bootstrap,
            authority,
            &snapshot,
            previous.as_ref(),
            target,
            &apertures,
            manager_generation,
        )
    } else {
        println!(
            "[pci-manager] hotplug rescan observed without write authority; insertion withheld"
        );
        0
    };

    // Publish the post-transaction immutable inventory. A second read-only
    // scan makes the HPIN generation include BARs and functions committed by
    // the insertion path, while never making HPIN itself a source of truth.
    publish_inventory_from_hpci(bootstrap, authority, &table, manager_generation);
    println!(
        "[pci-manager] hotplug rescan published diagnostic inventory target={:?} inserted={}",
        target, inserted
    );
}

fn insert_new_hotplug_endpoints(
    bootstrap: &Channel,
    authority: &mut ConfigAuthority,
    snapshot: &TopologySnapshot,
    previous: Option<&TopologySnapshot>,
    target: hotplug::HotplugTarget,
    apertures: &[RootAperture],
    manager_generation: u64,
) -> usize {
    let Some(lease_authority) = authority.device_lease_authority.as_ref() else {
        println!("[pci-manager] hotplug insertion withheld: DeviceLeaseAuthority absent");
        return 0;
    };
    let Ok(lease_authority) = lease_authority.duplicate(huesos_abi::rights::SAME_RIGHTS) else {
        println!("[pci-manager] hotplug insertion withheld: lease authority duplicate failed");
        return 0;
    };
    if authority.hotplug_coordinator.is_none() {
        println!("[pci-manager] hotplug insertion withheld: coordinator absent");
        return 0;
    }
    let mut pending_leases: Vec<ActiveDeviceLease> = Vec::new();
    if pending_leases.try_reserve(snapshot.nodes().len()).is_err()
        || authority
            .leases
            .try_reserve(snapshot.nodes().len())
            .is_err()
    {
        println!("[pci-manager] hotplug insertion withheld: bounded lease allocation");
        return 0;
    }
    let iommu_isolated = authority
        .iommu
        .is_some_and(|snapshot| snapshot.active_mode == pci_iommu::IommuMode::Isolated);
    let windows = &authority.windows;
    let windows_len = authority.windows_len;
    let writable = authority.writable;
    let storage_boot = authority.storage_boot;
    let storage_off = authority.storage_off;
    let mut hotplug_dma_slots = authority.hotplug_dma_slots;
    #[cfg(feature = "force-legacy")]
    let legacy_ioport = authority.legacy_ioport.as_ref();
    let mut transport = ReadWriteTransport {
        windows,
        windows_len,
        writable,
        #[cfg(feature = "force-legacy")]
        legacy_ioport,
    };
    let Some(coordinator) = authority.hotplug_coordinator.as_mut() else {
        return 0;
    };

    let mut inserted = 0usize;
    for node in snapshot.nodes() {
        let address = node.function.address;
        if previous.is_some_and(|old| old.find(address).is_some())
            || !node_is_in_hotplug_target(snapshot, address, target)
            || !matches!(node.function.kind, FunctionKind::Endpoint)
        {
            continue;
        }
        let driver = if storage_off {
            None
        } else {
            hotplug_driver_kind(node.function.class_code)
        };
        let Parent::Bridge(parent_bridge) = node.parent else {
            println!(
                "[pci-manager] hotplug endpoint {:?} has no reserved parent bridge",
                address
            );
            continue;
        };
        let Some(root_id) = bar_sizing::root_id_of(snapshot, address) else {
            println!("[pci-manager] hotplug endpoint {:?} has no root", address);
            continue;
        };

        let mut resources: Vec<FirmwareResource> = Vec::new();
        let mut rom_bars = Vec::new();
        if bar_sizing::size_function_bars(
            &mut transport,
            address,
            HeaderKind::Type0Endpoint,
            root_id,
            apertures,
            &mut resources,
            &mut rom_bars,
        )
        .is_err()
        {
            println!(
                "[pci-manager] hotplug endpoint {:?} BAR sizing failed; no writes committed",
                address
            );
            continue;
        }

        let mut bars = Vec::new();
        if bars.try_reserve(resources.len()).is_err() {
            println!(
                "[pci-manager] hotplug endpoint {:?} BAR requirement allocation failed",
                address
            );
            continue;
        }
        let mut malformed_bar = false;
        for resource in resources {
            let ResourceRegister::Bar(bar_index) = resource.register else {
                continue;
            };
            if resource.len == 0 || !resource.len.is_power_of_two() {
                println!(
                    "[pci-manager] hotplug endpoint {:?} rejected malformed BAR length",
                    address
                );
                malformed_bar = true;
                break;
            }
            let raw = transport
                .read_width(
                    address,
                    0x10u16.saturating_add(u16::from(bar_index) * 4),
                    ConfigWidth::Dword,
                )
                .unwrap_or(0);
            // A 64-bit memory BAR occupies two dwords: the low half carries
            // the type bits and the size, the high half is address bits
            // 63:32 and holds no type. Live sizing emits both halves as
            // `Bar(n)` / `Bar(n+1)`, so without this skip the planner sees a
            // second, phantom requirement for the same 64-bit window. That
            // never shows up on QEMU (NVMe's BAR0 there is 32-bit) but every
            // real laptop NVMe exposes a 64-bit BAR0.
            let is_64bit = (raw & 0x6) == 0x4;
            let is_high_half = bar_index > 0 && {
                let prev = transport
                    .read_width(
                        address,
                        0x10u16.saturating_add(u16::from(bar_index - 1) * 4),
                        ConfigWidth::Dword,
                    )
                    .unwrap_or(0);
                (prev & 0x1) == 0 && (prev & 0x6) == 0x4
            };
            if is_high_half {
                continue;
            }
            bars.push(hotplug::HotplugBarRequirement {
                bar_index,
                class: resource.class,
                len: resource.len,
                is_64bit,
            });
        }
        if malformed_bar {
            continue;
        }

        let packed = match pack_pci_address(
            address.segment(),
            address.bus(),
            address.device(),
            address.function(),
        ) {
            Some(value) => value,
            None => continue,
        };
        let dma_isolation = if iommu_isolated {
            DmaIsolation::IommuDomain(packed.saturating_add(1))
        } else {
            DmaIsolation::Trusted
        };
        let candidate = hotplug::HotplugInsertionCandidate {
            parent_bridge,
            address,
            relocation: rebalance::effective_relocation_class(node.function.class_code, None),
            dma_isolation,
            driver_process_koid: None,
            bars,
        };
        let Ok((policy, planned_resources)) =
            coordinator.insert_endpoint(&candidate, &mut transport)
        else {
            println!(
                "[pci-manager] hotplug endpoint {:?} insertion rejected; firmware preserved",
                address
            );
            continue;
        };

        let bar0 = planned_resources.iter().find(|resource| {
            resource.register == ResourceRegister::Bar(0)
                && resource.len >= 0x1000
                && matches!(
                    resource.class,
                    ResourceClass::Mmio32
                        | ResourceClass::Mmio64
                        | ResourceClass::PrefetchableMemory
                )
        });
        let dma_slot = if driver == Some(pci_hotplug::HotplugDriverKind::Nvme) {
            let Some(slot) = reserve_hotplug_dma_slot(storage_boot, &mut hotplug_dma_slots) else {
                let _ = coordinator.remove_orderly(address, &mut transport);
                println!(
                    "[pci-manager] hotplug NVMe {:?} withheld: no dynamic DMA slice",
                    address
                );
                continue;
            };
            Some(slot)
        } else {
            None
        };

        // Bind the kernel lease only after BAR/Command commit succeeded. If
        // kernel authority creation or any live-driver capability mint fails,
        // immediately execute the checked Command-disable rollback and return
        // the reserved DMA slice. No configured silicon is left without a
        // lease authority or a driver handoff decision.
        let device_id = (1u64 << 63) | policy.device_id().get();
        let Ok(handle) = libcanvas::device_lease::create_with_setup_mapping(
            &lease_authority,
            device_id,
            authority.firmware_snapshot_id,
            packed,
        ) else {
            release_hotplug_dma_slot(dma_slot, &mut hotplug_dma_slots);
            let _ = coordinator.remove_orderly(address, &mut transport);
            println!(
                "[pci-manager] hotplug endpoint {:?} lease creation failed",
                address
            );
            continue;
        };
        let Ok(info) = libcanvas::device_lease::query(&handle) else {
            release_hotplug_dma_slot(dma_slot, &mut hotplug_dma_slots);
            let _ = libcanvas::device_lease::revoke(&handle, 1, 0);
            let _ = coordinator.remove_orderly(address, &mut transport);
            println!(
                "[pci-manager] hotplug endpoint {:?} lease query failed",
                address
            );
            continue;
        };

        let mut handoff_pending = false;
        if let Some(pci_hotplug::HotplugDriverKind::Nvme) = driver {
            let Some(bar0) = bar0 else {
                release_hotplug_dma_slot(dma_slot, &mut hotplug_dma_slots);
                let _ = libcanvas::device_lease::revoke(&handle, info.generation, 0);
                let _ = coordinator.remove_orderly(address, &mut transport);
                println!(
                    "[pci-manager] hotplug NVMe {:?} rejected: BAR0 is not usable MMIO",
                    address
                );
                continue;
            };
            let Some((dma_slot_index, dma_base, dma_len)) = dma_slot.and_then(|slot| {
                hotplug_dma_range(storage_boot, slot).map(|(base, len)| (slot, base, len))
            }) else {
                release_hotplug_dma_slot(dma_slot, &mut hotplug_dma_slots);
                let _ = libcanvas::device_lease::revoke(&handle, info.generation, 0);
                let _ = coordinator.remove_orderly(address, &mut transport);
                println!(
                    "[pci-manager] hotplug NVMe {:?} rejected: DMA geometry disappeared",
                    address
                );
                continue;
            };
            let Ok(mmio_handle) = libcanvas::device_lease::mint_resource(
                &handle,
                ResourceKindAbi::Mmio,
                info.generation,
                bar0.cpu_base,
                bar0.len,
                true,
            ) else {
                release_hotplug_dma_slot(Some(dma_slot_index), &mut hotplug_dma_slots);
                let _ = libcanvas::device_lease::revoke(&handle, info.generation, 0);
                let _ = coordinator.remove_orderly(address, &mut transport);
                println!("[pci-manager] hotplug NVMe {:?} MMIO mint failed", address);
                continue;
            };
            // No interrupt transaction is attempted until the live host has
            // accepted the endpoint. A valid lease-bound polling descriptor is
            // explicit and lets the NVMe host remain interrupt-capable later
            // without inventing an IRQ identity during rollback.
            let Ok(irq_handle) = libcanvas::device_lease::mint_resource(
                &handle,
                ResourceKindAbi::Irq,
                info.generation,
                0xFF,
                1,
                false,
            ) else {
                release_hotplug_dma_slot(Some(dma_slot_index), &mut hotplug_dma_slots);
                let _ = libcanvas::device_lease::revoke(&handle, info.generation, 0);
                let _ = coordinator.remove_orderly(address, &mut transport);
                println!(
                    "[pci-manager] hotplug NVMe {:?} polling IRQ mint failed",
                    address
                );
                continue;
            };
            let Ok(dma_handle) = libcanvas::device_lease::mint_resource(
                &handle,
                ResourceKindAbi::DmaPool,
                info.generation,
                dma_base,
                dma_len,
                true,
            ) else {
                release_hotplug_dma_slot(Some(dma_slot_index), &mut hotplug_dma_slots);
                let _ = libcanvas::device_lease::revoke(&handle, info.generation, 0);
                let _ = coordinator.remove_orderly(address, &mut transport);
                println!("[pci-manager] hotplug NVMe {:?} DMA mint failed", address);
                continue;
            };
            // Install the hardware IOMMU domain before anyone can map this
            // lease's MMIO (the kernel gate is evaluated at map time). The
            // later attach from DriverManager reuses the same domain.
            if let Err(error) =
                libcanvas::device_lease::attach_dma(&handle, &dma_handle, info.generation)
            {
                println!(
                    "[pci-manager] hotplug NVMe {:?} IOMMU attach failed: {}",
                    address,
                    error.as_str()
                );
            }
            let Ok(lease_for_manager) =
                handle.duplicate(rights::READ | rights::WRITE | rights::TRANSFER)
            else {
                release_hotplug_dma_slot(Some(dma_slot_index), &mut hotplug_dma_slots);
                let _ = libcanvas::device_lease::revoke(&handle, info.generation, 0);
                let _ = coordinator.remove_orderly(address, &mut transport);
                println!(
                    "[pci-manager] hotplug NVMe {:?} lease duplicate failed",
                    address
                );
                continue;
            };
            let request = pci_hotplug::HotplugHandoff::bind_request(
                manager_generation,
                info.device_id,
                info.generation,
                packed,
                pci_hotplug::HotplugDriverKind::Nvme,
            );
            if !send_hotplug_bind(
                bootstrap,
                request,
                lease_for_manager,
                mmio_handle,
                bar0.cpu_base,
                bar0.len,
                irq_handle,
                0xFF,
                1,
                false,
                dma_handle,
                dma_base,
                dma_len,
            ) {
                // DriverManager may already own the lease and one or more
                // resources because the handoff is a bounded FIFO sequence.
                // Send a matching removal control message before revoking the
                // PCI-side lease so that a partial pending bind cannot retain
                // stale capabilities indefinitely.
                let cleanup_sent = send_hotplug_remove_for_request(bootstrap, request, address);
                release_hotplug_dma_slot(Some(dma_slot_index), &mut hotplug_dma_slots);
                let _ = libcanvas::device_lease::revoke(&handle, info.generation, 0);
                let _ = coordinator.remove_orderly(address, &mut transport);
                if !cleanup_sent {
                    // The receiver may still own a partial FIFO handoff. A
                    // closed PCI-manager endpoint makes DriverManager drop
                    // that generation-scoped pending binding and restart
                    // rather than launching a host against a revoked lease.
                    libcanvas::process::exit(0);
                }
                println!(
                    "[pci-manager] hotplug NVMe {:?} handoff transfer failed",
                    address
                );
                continue;
            }
            handoff_pending = true;
        }
        pending_leases.push(ActiveDeviceLease {
            address,
            device_id: info.device_id,
            generation: info.generation,
            handle,
            hotplug_dma_slot: dma_slot,
        });
        inserted += 1;
        println!(
            "[pci-manager] hotplug endpoint {:?} configured lease=0x{:x} generation={} driver={} handoff={}",
            address,
            info.device_id,
            info.generation,
            driver.map_or("unbound", |kind| match kind {
                pci_hotplug::HotplugDriverKind::Nvme => "nvme",
                pci_hotplug::HotplugDriverKind::Net => "net",
                pci_hotplug::HotplugDriverKind::Wlan => "wlan",
                pci_hotplug::HotplugDriverKind::Xhci => "xhci",
                pci_hotplug::HotplugDriverKind::Unknown => "unbound",
            }),
            handoff_pending
        );
    }

    for lease in pending_leases {
        authority.leases.push(lease);
    }
    authority.hotplug_dma_slots = hotplug_dma_slots;
    inserted
}

fn hotplug_driver_kind(class: ClassCode) -> Option<pci_hotplug::HotplugDriverKind> {
    if class.class == 0x01 && class.subclass == 0x08 && class.prog_if == 0x02 {
        Some(pci_hotplug::HotplugDriverKind::Nvme)
    } else {
        None
    }
}

fn hotplug_dma_range(
    storage_boot: Option<huesos_abi::storage_boot::StorageBootInfo>,
    slot: u8,
) -> Option<(u64, u64)> {
    if slot >= HOTPLUG_DMA_SLOTS {
        return None;
    }
    let info = storage_boot?;
    let offset =
        HOTPLUG_DMA_OFFSET.checked_add(u64::from(slot).checked_mul(HOTPLUG_DMA_SLOT_LEN)?)?;
    let base = info.dma_pool.base.checked_add(offset)?;
    let end = base.checked_add(HOTPLUG_DMA_SLOT_LEN)?;
    let pool_end = info.dma_pool.base.checked_add(info.dma_pool.len)?;
    (end <= pool_end).then_some((base, HOTPLUG_DMA_SLOT_LEN))
}

fn reserve_hotplug_dma_slot(
    storage_boot: Option<huesos_abi::storage_boot::StorageBootInfo>,
    used: &mut u8,
) -> Option<u8> {
    for slot in 0..HOTPLUG_DMA_SLOTS {
        if *used & (1u8 << slot) == 0 && hotplug_dma_range(storage_boot, slot).is_some() {
            *used |= 1u8 << slot;
            return Some(slot);
        }
    }
    None
}

fn release_hotplug_dma_slot(slot: Option<u8>, used: &mut u8) {
    if let Some(slot) = slot.filter(|slot| *slot < HOTPLUG_DMA_SLOTS) {
        *used &= !(1u8 << slot);
    }
}

#[allow(clippy::too_many_arguments)]
fn send_hotplug_bind(
    bootstrap: &Channel,
    request: pci_hotplug::HotplugHandoff,
    lease: Handle,
    mmio: Handle,
    mmio_base: u64,
    mmio_len: u64,
    irq: Handle,
    irq_base: u64,
    irq_len: u64,
    irq_exclusive: bool,
    dma: Handle,
    dma_base: u64,
    dma_len: u64,
) -> bool {
    let write = |message: pci_hotplug::HotplugHandoff, handle: Option<Handle>| {
        let bytes = message.encode();
        match handle {
            Some(handle) => match bootstrap.write_handle(&bytes, handle) {
                Ok(()) => true,
                Err((error, _returned)) => {
                    println!(
                        "[pci-manager] hotplug handoff write failed: {}",
                        error.as_str()
                    );
                    false
                }
            },
            None => match bootstrap.write(&bytes) {
                Ok(()) => true,
                Err(error) => {
                    println!(
                        "[pci-manager] hotplug handoff control write failed: {}",
                        error.as_str()
                    );
                    false
                }
            },
        }
    };
    write(request, Some(lease))
        && write(
            pci_hotplug::HotplugHandoff::bind_resource(
                request,
                pci_hotplug::HotplugResourceKind::Mmio,
                mmio_base,
                mmio_len,
                true,
            ),
            Some(mmio),
        )
        && write(
            pci_hotplug::HotplugHandoff::bind_resource(
                request,
                pci_hotplug::HotplugResourceKind::Irq,
                irq_base,
                irq_len,
                irq_exclusive,
            ),
            Some(irq),
        )
        && write(
            pci_hotplug::HotplugHandoff::bind_resource(
                request,
                pci_hotplug::HotplugResourceKind::DmaPool,
                dma_base,
                dma_len,
                true,
            ),
            Some(dma),
        )
        && write(pci_hotplug::HotplugHandoff::bind_complete(request), None)
}

fn send_hotplug_remove_request(
    bootstrap: &Channel,
    authority: &ConfigAuthority,
    address: PciAddress,
    manager_generation: u64,
) -> bool {
    let Some(lease) = authority
        .leases
        .iter()
        .find(|lease| lease.address == address)
    else {
        // No DriverManager-side binding exists for a lease without the
        // dynamic NVMe slice, so there is no FIFO cleanup record to send.
        return true;
    };
    if lease.hotplug_dma_slot.is_none() {
        return true;
    }
    let request = pci_hotplug::HotplugHandoff::bind_request(
        manager_generation,
        lease.device_id,
        lease.generation,
        pack_pci_address(
            address.segment(),
            address.bus(),
            address.device(),
            address.function(),
        )
        .unwrap_or(0),
        pci_hotplug::HotplugDriverKind::Nvme,
    );
    send_hotplug_remove_for_request(bootstrap, request, address)
}

/// Clean up a DriverManager-side pending bind after a multi-message resource
/// transfer failed or a live host is being removed. The request is FIFO-ordered
/// after any handles already delivered, so the receiver can drop its partial
/// capability set and revoke its duplicate lease before the PCI manager retires
/// its own lease. A failed write is not silently ignored: callers finish their
/// local revoke/disable work and then close the PCI-manager endpoint so
/// DriverManager's peer-closed path drops the orphaned generation.
fn send_hotplug_remove_for_request(
    bootstrap: &Channel,
    request: pci_hotplug::HotplugHandoff,
    address: PciAddress,
) -> bool {
    let bytes = pci_hotplug::HotplugHandoff::remove_request(request).encode();
    match bootstrap.write(&bytes) {
        Ok(()) => true,
        Err(error) => {
            println!(
                "[pci-manager] hotplug remove request for {:?} failed: {}",
                address,
                error.as_str()
            );
            false
        }
    }
}

fn remove_hotplug_scope(
    bootstrap: &Channel,
    authority: &mut ConfigAuthority,
    target: hotplug::HotplugTarget,
    surprise: bool,
    manager_generation: u64,
) -> usize {
    let Some(snapshot) = authority
        .inventory
        .last_good()
        .map(|inventory| inventory.snapshot.clone())
    else {
        return 0;
    };
    let mut addresses: Vec<(u8, PciAddress)> = Vec::new();
    for node in snapshot.nodes() {
        let address = node.function.address;
        if node_is_in_hotplug_target(&snapshot, address, target)
            && (authority
                .leases
                .iter()
                .any(|lease| lease.address == address)
                || authority
                    .hotplug_coordinator
                    .as_ref()
                    .is_some_and(|coordinator| coordinator.lease_at(address).is_some()))
        {
            if addresses.try_reserve(1).is_err() {
                println!("[pci-manager] hotplug removal scope allocation failed");
                return 0;
            }
            addresses.push((node.depth, address));
        }
    }
    // Disable/revoke children before their parent bridge. This is required
    // for orderly bridge/root removal and also keeps surprise removal's
    // service withdrawal deterministic.
    addresses.sort_by_key(|&(depth, _)| core::cmp::Reverse(depth));
    let mut removed = 0usize;
    for (_, address) in addresses {
        if remove_hotplug_device(
            bootstrap,
            authority,
            address,
            surprise,
            true,
            manager_generation,
        ) {
            removed += 1;
        }
    }
    removed
}

fn remove_hotplug_device(
    bootstrap: &Channel,
    authority: &mut ConfigAuthority,
    address: PciAddress,
    surprise: bool,
    notify_driver: bool,
    manager_generation: u64,
) -> bool {
    let cleanup_sent = if notify_driver {
        send_hotplug_remove_request(bootstrap, authority, address, manager_generation)
    } else {
        true
    };
    let mut coordinator_result = false;
    if let Some(coordinator) = authority.hotplug_coordinator.as_mut() {
        if surprise {
            coordinator_result = coordinator.remove_surprise(address).is_ok();
        } else {
            let mut transport = ReadWriteTransport {
                windows: &authority.windows,
                windows_len: authority.windows_len,
                writable: authority.writable,
                #[cfg(feature = "force-legacy")]
                legacy_ioport: authority.legacy_ioport.as_ref(),
            };
            coordinator_result = coordinator.remove_orderly(address, &mut transport).is_ok();
        }
    }
    if !surprise && authority.hotplug_coordinator.is_some() && !coordinator_result {
        // The coordinator has already withdrawn its service and entered a
        // fail-closed removal state. Do not leave the kernel lease/DMA domain
        // alive merely because the checked Command-disable transaction
        // failed; revoke the capability below and keep the BDF reserved in
        // the coordinator until a later surprise-removal/restart path.
        println!(
            "[pci-manager] orderly removal {:?} command-disable failed; revoking lease fail-closed",
            address
        );
    }
    let Some(index) = authority
        .leases
        .iter()
        .position(|lease| lease.address == address)
    else {
        if !cleanup_sent {
            libcanvas::process::exit(0);
        }
        return coordinator_result;
    };
    let hotplug_dma_slot = authority.leases[index].hotplug_dma_slot;
    let revoked = {
        let lease = &authority.leases[index];
        libcanvas::device_lease::query(&lease.handle)
            .ok()
            .is_some_and(|info| {
                info.revoked != 0
                    || libcanvas::device_lease::revoke(
                        &lease.handle,
                        info.generation,
                        if surprise {
                            huesos_abi::pci_lease::revoke_flags::FAILED
                        } else {
                            0
                        },
                    )
                    .is_ok()
            })
    };
    if revoked {
        authority.leases.remove(index);
        release_hotplug_dma_slot(hotplug_dma_slot, &mut authority.hotplug_dma_slots);
    }
    if !cleanup_sent {
        // Complete PCI-side revoke/slot cleanup before using process exit as
        // the peer-closed recovery signal for an orphaned DriverManager bind.
        libcanvas::process::exit(0);
    }
    coordinator_result || revoked
}

fn handle_hotplug_handoff_response(
    bootstrap: &Channel,
    authority: &mut ConfigAuthority,
    message: pci_hotplug::HotplugHandoff,
    manager_generation: u64,
) {
    if message.manager_generation != manager_generation {
        println!("[pci-manager] stale hotplug handoff response ignored");
        return;
    }
    let Some(address) = unpack_hotplug_address(message.bdf) else {
        println!("[pci-manager] malformed hotplug handoff response BDF");
        return;
    };
    match message.op {
        pci_hotplug::HotplugHandoffOp::BindResponse => {
            let Some(index) = authority.leases.iter().position(|lease| {
                lease.address == address
                    && lease.device_id == message.device_id
                    && lease.generation == message.lease_generation
                    && lease.hotplug_dma_slot.is_some()
                    && message.driver == pci_hotplug::HotplugDriverKind::Nvme
            }) else {
                println!("[pci-manager] stale or mismatched hotplug bind response dropped");
                return;
            };
            if message.status == pci_hotplug::HotplugHandoffStatus::Ok {
                let attached = authority
                    .hotplug_coordinator
                    .as_mut()
                    .is_some_and(|coordinator| {
                        coordinator
                            .attach_driver(address, message.process_koid)
                            .is_ok()
                            && coordinator.driver_ready(address).is_ok()
                    });
                if attached {
                    println!(
                        "[pci-manager] hotplug DriverHost online bdf={:02x}:{:02x}.{} koid={}",
                        address.bus(),
                        address.device(),
                        address.function(),
                        message.process_koid
                    );
                    return;
                }
                println!(
                    "[pci-manager] hotplug bind response could not advance lease bdf={:02x}:{:02x}.{}",
                    address.bus(),
                    address.device(),
                    address.function()
                );
            } else {
                println!(
                    "[pci-manager] hotplug DriverHost bind failed bdf={:02x}:{:02x}.{} status={:?}",
                    address.bus(),
                    address.device(),
                    address.function(),
                    message.status
                );
            }
            let _ = remove_hotplug_device(
                bootstrap,
                authority,
                address,
                false,
                message.status == pci_hotplug::HotplugHandoffStatus::Ok,
                manager_generation,
            );
            let _ = index;
        }
        pci_hotplug::HotplugHandoffOp::RemoveResponse => {
            println!(
                "[pci-manager] hotplug DriverHost removal acknowledged bdf={:02x}:{:02x}.{} status={:?}",
                address.bus(),
                address.device(),
                address.function(),
                message.status
            );
        }
        _ => println!("[pci-manager] unexpected hotplug handoff response ignored"),
    }
}

fn unpack_hotplug_address(packed: u64) -> Option<PciAddress> {
    let (segment, bus, device, function) = unpack_pci_address(packed)?;
    PciAddress::try_new(segment, bus, device, function).ok()
}

/// Consume one message of the authority burst (or a stray control
/// message). Returns `false` when the process should exit fail-closed.
fn handle_authority_message(
    bootstrap: &Channel,
    bytes: &[u8],
    handle: Option<Handle>,
    authority: &mut ConfigAuthority,
    manager_generation: u64,
) -> bool {
    if handle.is_none()
        && bytes.len()
            == pci_manager::STORAGE_BOOT_INFO_LABEL.len() + pci_manager::STORAGE_BOOT_INFO_BYTES
        && bytes.starts_with(pci_manager::STORAGE_BOOT_INFO_LABEL)
    {
        let payload = &bytes[pci_manager::STORAGE_BOOT_INFO_LABEL.len()..];
        if authority.storage_boot.is_some() {
            println!("[pci-manager] duplicate storage DMA metadata rejected");
        } else if let Some(info) = huesos_abi::storage_boot::decode(payload) {
            if info.dma_pool.base & 0xFFF != 0
                || info.dma_pool.len == 0
                || info.dma_pool.len > 512 * 1024 * 1024
            {
                println!("[pci-manager] storage DMA metadata rejected: invalid range");
            } else {
                authority.storage_boot = Some(info);
                println!(
                    "[pci-manager] storage DMA metadata accepted base={:#x} len={:#x}",
                    info.dma_pool.base, info.dma_pool.len
                );
            }
        } else {
            println!("[pci-manager] storage DMA metadata rejected: malformed payload");
        }
        return true;
    }
    if handle.is_none() {
        if let Some(message) = pci_hotplug::HotplugHandoff::decode(bytes) {
            handle_hotplug_handoff_response(bootstrap, authority, message, manager_generation);
            return true;
        }
    }
    if authority.authorized {
        // Post-authority messages: the private mediation channel end,
        // the validated `HPCI` root table, or ACPI crash-freeze signals.
        if let Some(handle) = handle {
            if bytes == huesos_abi::pci_mediation::MEDIATION_CHANNEL_LABEL
                && authority.mediation.is_none()
            {
                authority.mediation = Some(Channel::from_handle(handle));
                println!(
                    "[pci-manager] mediation channel established generation {}",
                    manager_generation
                );
            } else if bytes == pci_hotplug::HOTPLUG_EVENTS_LABEL {
                // ACPI Manager restarts create a fresh private channel pair.
                // Replace the old endpoint in-place so this PCI Manager can
                // continue serving the same authority generation without ever
                // consuming events from the dead ACPI generation.
                if authority.hotplug_events.is_some() {
                    authority.hotplug_queue = hotplug::HotplugEventQueue::new();
                    authority.deferred_hotplug = None;
                    println!(
                        "[pci-manager] ACPI hotplug event channel replaced generation {}",
                        manager_generation
                    );
                } else {
                    println!(
                        "[pci-manager] ACPI hotplug event channel established generation {}",
                        manager_generation
                    );
                }
                authority.hotplug_events = Some(Channel::from_handle(handle));
            } else if bytes == pci_manager::IOMMU_VMO_LABEL {
                accept_iommu_vmo(bootstrap, handle, authority, manager_generation);
            } else if bytes == pci_manager::ROOT_TABLE_VMO_LABEL {
                accept_root_table(bootstrap, handle, authority, manager_generation);
            } else if bytes == pci_manager::CONFIG_ECAM_RW_LABEL {
                if !authority.writable && authority.rw_ecam_count < authority.rw_ecam.len() {
                    authority.rw_ecam[authority.rw_ecam_count] = Some(handle);
                    authority.rw_ecam_count += 1;
                } else {
                    drop(handle);
                }
            } else if bytes == pci_manager::DEVICE_LEASE_AUTHORITY_LABEL {
                if authority.device_lease_authority.is_none() {
                    authority.device_lease_authority = Some(handle);
                    println!("[pci-manager] received DeviceLeaseAuthority");
                    if authority.resource_plan.is_some() && authority.leases.is_empty() {
                        establish_device_leases(bootstrap, authority, manager_generation);
                    }
                } else {
                    drop(handle);
                }
            } else {
                drop(handle);
            }
        } else if let Some(message) = pci_manager::decode(bytes) {
            if message.manager_generation == manager_generation {
                match message.opcode {
                    Opcode::AcpiGenerationFrozen => {
                        handle_acpi_frozen(
                            bootstrap,
                            authority,
                            manager_generation,
                            message.detail != 0,
                        );
                    }
                    Opcode::PrepareWriteUpgrade => {
                        prepare_write_upgrade(bootstrap, authority, manager_generation);
                    }
                    Opcode::WriteAuthorityComplete => {
                        finish_write_authority(
                            bootstrap,
                            authority,
                            manager_generation,
                            message.detail,
                        );
                    }
                    _ => {}
                }
            }
        }
        return true;
    }
    match handle {
        Some(handle) => {
            #[cfg(feature = "force-legacy")]
            if bytes == pci_manager::LEGACY_IOPORT_LABEL {
                if authority.legacy_ioport.is_some() {
                    println!("[pci-manager] legacy backend rejected: duplicate capability");
                    return reject_authority(bootstrap, authority, manager_generation);
                }
                authority.legacy_ioport = Some(IoPort::from_handle(handle));
                return true;
            }
            if bytes == pci_hotplug::HOTPLUG_EVENTS_LABEL {
                if authority.hotplug_events.is_some() {
                    // The bootstrap sender is DriverManager, so a second
                    // endpoint means the ACPI side was rebuilt. Drop all
                    // queued events from the old endpoint before accepting the
                    // replacement; otherwise a stale Notify could be applied
                    // after the new ACPI generation is live.
                    authority.hotplug_queue = hotplug::HotplugEventQueue::new();
                    authority.deferred_hotplug = None;
                    println!(
                        "[pci-manager] ACPI hotplug event channel replaced generation {}",
                        manager_generation
                    );
                } else {
                    println!(
                        "[pci-manager] ACPI hotplug event channel retained generation {}",
                        manager_generation
                    );
                }
                authority.hotplug_events = Some(Channel::from_handle(handle));
                return true;
            }
            if bytes == pci_manager::HMCF_VMO_LABEL {
                if authority.hmcf.is_some() {
                    println!("[pci-manager] HMCF rejected: duplicate snapshot");
                    return reject_authority(bootstrap, authority, manager_generation);
                }
                authority.hmcf = Some(Vmo::from_handle(handle));
                return true;
            }
            if bytes == pci_manager::CONFIG_ECAM_LABEL {
                if authority.ecam_count >= authority.ecam.len() {
                    println!("[pci-manager] HMCF rejected: too many capabilities");
                    return reject_authority(bootstrap, authority, manager_generation);
                }
                authority.ecam[authority.ecam_count] = Some(handle);
                authority.ecam_count += 1;
                return true;
            }
            println!("[pci-manager] HMCF rejected: unexpected capability");
            reject_authority(bootstrap, authority, manager_generation)
        }
        None => {
            let Some(message) = pci_manager::decode(bytes) else {
                println!("[pci-manager] HMCF rejected: unreadable control message");
                return reject_authority(bootstrap, authority, manager_generation);
            };
            if message.manager_generation != manager_generation {
                // Same generation discipline as the heartbeat loop;
                // stale control bytes carry no authority.
                println!("[pci-manager] stale control message ignored");
                return true;
            }
            match message.opcode {
                Opcode::AuthorityComplete => {
                    finish_authority(bootstrap, authority, manager_generation, message.detail)
                }
                Opcode::Heartbeat => true,
                _ => {
                    println!("[pci-manager] HMCF rejected: unexpected control message");
                    reject_authority(bootstrap, authority, manager_generation)
                }
            }
        }
    }
}

fn accept_iommu_vmo(
    bootstrap: &Channel,
    handle: Handle,
    authority: &mut ConfigAuthority,
    manager_generation: u64,
) {
    let vmo = Vmo::from_handle(handle);
    if authority.iommu.is_some() {
        return;
    }
    let mut hdr = [0u8; pci_iommu::HEADER_BYTES];
    if !read_vmo_exact(&vmo, 0, &mut hdr) {
        println!("[pci-manager] HIOM rejected: short header read");
        return;
    }
    let Ok(declared) = pci_iommu::declared_size(&hdr) else {
        println!("[pci-manager] HIOM rejected: malformed header");
        return;
    };
    let mut buf = [0u8; pci_iommu::MAX_BYTES];
    if !read_vmo_exact(&vmo, 0, &mut buf[..declared]) {
        println!("[pci-manager] HIOM rejected: short body read");
        return;
    }
    let Ok(snap) = pci_iommu::decode(&buf[..declared]) else {
        println!("[pci-manager] HIOM rejected: decode failed");
        return;
    };
    if authority.firmware_snapshot_id != 0
        && snap.firmware_snapshot_id != authority.firmware_snapshot_id
    {
        println!("[pci-manager] HIOM rejected: firmware snapshot mismatch");
        return;
    }
    println!(
        "[pci-manager] obs n1-iommu hw={} status={} active_isolation={} intr_remap_hw={} intr_remap_active={} units={} regions={}",
        snap.hardware_kind.label(),
        snap.discovery_status.label(),
        snap.active_mode.label(),
        snap.interrupt_remapping_supported(),
        snap.interrupt_remapping_active(),
        snap.unit_count,
        snap.region_count
    );
    authority.iommu = Some(snap);
    if authority.inventory.last_good().is_some() {
        publish_hpin_vmo(bootstrap, authority, manager_generation);
    }
}

fn run_hotplug_and_rebalance_self_check() {
    let mut queue = hotplug::HotplugEventQueue::new();
    let Ok(bridge) = PciAddress::try_new(0, 0, 1, 0) else {
        return;
    };
    let target = hotplug::HotplugTarget::BridgePort(bridge);
    let _ = queue.push(hotplug::HotplugEvent {
        target,
        kind: hotplug::HotplugEventKind::RescanSubtree,
        manager_generation: 1,
    });
    let _ = queue.push(hotplug::HotplugEvent {
        target,
        kind: hotplug::HotplugEventKind::RescanSubtree,
        manager_generation: 1,
    });
    let queue_ok = queue.len() == 1 && queue.coalesced_count() == 1 && queue.pop().is_some();
    let nvme_class = ClassCode {
        class: 0x01,
        subclass: 0x08,
        prog_if: 0x02,
    };
    let nvme_fixed =
        rebalance::effective_relocation_class(nvme_class, Some(RelocationClass::QuiesceRemap))
            == RelocationClass::Fixed;
    println!(
        "[pci-manager] obs k1-l1 hotplug_queue={} nvme_reloc_fixed={}",
        queue_ok, nvme_fixed
    );
}

fn reject_root_table(bootstrap: &Channel, manager_generation: u64, reason: &str) {
    println!("[pci-manager] rejected HPCI root table: {}", reason);
    let _ = send(
        bootstrap,
        Message {
            opcode: Opcode::RootTableRejected,
            manager_generation,
            status: Status::InvalidRootTable,
            detail: 0,
        },
    );
}

fn accept_root_table(
    bootstrap: &Channel,
    handle: Handle,
    authority: &mut ConfigAuthority,
    manager_generation: u64,
) {
    let vmo = Vmo::from_handle(handle);
    if authority.inventory.is_frozen() {
        reject_root_table(
            bootstrap,
            manager_generation,
            "inventory frozen after ACPI failure",
        );
        return;
    }
    if authority.roots.is_some() {
        reject_root_table(bootstrap, manager_generation, "duplicate root table");
        return;
    }
    let Some(hmcf_vmo) = authority.hmcf.as_ref() else {
        reject_root_table(bootstrap, manager_generation, "retained HMCF absent");
        return;
    };
    let mut hmcf_hdr = [0u8; hmcf::HEADER_BYTES];
    if !read_vmo_exact(hmcf_vmo, 0, &mut hmcf_hdr) {
        reject_root_table(bootstrap, manager_generation, "HMCF header unreadable");
        return;
    }
    let Ok(hmcf_declared) = hmcf::declared_size(&hmcf_hdr) else {
        reject_root_table(bootstrap, manager_generation, "HMCF header invalid");
        return;
    };
    let mut hmcf_buf = [0u8; hmcf::MAX_BYTES];
    if !read_vmo_exact(hmcf_vmo, 0, &mut hmcf_buf[..hmcf_declared]) {
        reject_root_table(bootstrap, manager_generation, "HMCF body unreadable");
        return;
    }
    let Ok(hmcf_view) = hmcf::decode(&hmcf_buf[..hmcf_declared]) else {
        reject_root_table(bootstrap, manager_generation, "HMCF decode failed");
        return;
    };

    let mut hpci_hdr = [0u8; abi_pci::HEADER_BYTES];
    if !read_vmo_exact(&vmo, 0, &mut hpci_hdr) {
        reject_root_table(bootstrap, manager_generation, "short HPCI header read");
        return;
    }
    let Ok(declared) = abi_pci::declared_size(&hpci_hdr) else {
        reject_root_table(bootstrap, manager_generation, "malformed HPCI header");
        return;
    };
    let mut hpci_buf = [0u8; abi_pci::MAX_ENCODED_BYTES];
    if !read_vmo_exact(&vmo, 0, &mut hpci_buf[..declared]) {
        reject_root_table(bootstrap, manager_generation, "short HPCI body read");
        return;
    }
    let Ok(table) = abi_pci::decode(&hpci_buf[..declared]) else {
        reject_root_table(bootstrap, manager_generation, "HPCI decode failed");
        return;
    };
    if abi_pci::validate_roots_and_hmcf(&table, &hmcf_view).is_err() {
        reject_root_table(
            bootstrap,
            manager_generation,
            "HPCI failed HMCF consistency validation",
        );
        return;
    }
    for root in &table.roots[..table.root_count] {
        // The root's *declared* bus range was already cross-checked
        // against the declared HMCF records by `validate_roots_and_hmcf`
        // above. The mapped windows may cover only the RAM-safe prefix
        // of a declared range (oversized MCFG allocations whose upper
        // buses lie in above-4 GiB RAM), so require the root's first
        // bus — where the host bridge and every reachable device live —
        // to be backed by a mapped window.
        let covered_by_window = authority.windows[..authority.windows_len]
            .iter()
            .flatten()
            .any(|w| {
                w.segment == root.segment
                    && root.start_bus >= w.bus_start
                    && root.start_bus <= w.bus_end
            });
        if !covered_by_window {
            reject_root_table(
                bootstrap,
                manager_generation,
                "HPCI root start bus outside mapped config windows",
            );
            return;
        }
    }

    let root_count = table.root_count;
    let aperture_count = table.aperture_count;
    let prt_count = table.prt_count;
    println!(
        "[pci-manager] accepted HPCI root table: {} root(s), {} aperture(s), {} prt(s)",
        root_count, aperture_count, prt_count
    );
    for idx in 0..root_count {
        let root = table.roots[idx];
        let mut direct_prt = 0usize;
        let mut link_prt = 0usize;
        let mut unresolved_prt = 0usize;
        for entry in table.root_prt(idx) {
            match entry.source_kind {
                abi_pci::PrtSourceKind::DirectGsi => direct_prt += 1,
                abi_pci::PrtSourceKind::PciLinkDevice => link_prt += 1,
                abi_pci::PrtSourceKind::UnresolvedLink => unresolved_prt += 1,
            }
        }
        println!(
            "[pci-manager] root[{}] seg={} bus={}..={} prt(direct={}, link={}, unresolved={}) osc={:?} granted=0x{:x} err=0x{:x}",
            idx,
            root.segment,
            root.start_bus,
            root.end_bus,
            direct_prt,
            link_prt,
            unresolved_prt,
            root.osc_status,
            root.osc_granted_control,
            root.osc_error_flags
        );
    }
    let _ = send(
        bootstrap,
        Message {
            opcode: Opcode::RootTableAccepted,
            manager_generation,
            status: Status::Ok,
            detail: root_count as u32,
        },
    );
    run_hotplug_and_rebalance_self_check();
    publish_inventory_from_hpci(bootstrap, authority, &table, manager_generation);
    authority.roots = Some(table);
}

struct ReadOnlyTransport<'a> {
    windows: &'a [Option<WindowMapping>],
    windows_len: usize,
    #[cfg(feature = "force-legacy")]
    legacy_ioport: Option<&'a IoPort>,
}

impl<'a> ConfigReader for ReadOnlyTransport<'a> {
    fn read_u32(
        &mut self,
        segment: u16,
        bus: u8,
        device: u8,
        function: u8,
        offset: u16,
    ) -> Option<u32> {
        read_raw_u32(
            self.windows,
            self.windows_len,
            #[cfg(feature = "force-legacy")]
            self.legacy_ioport,
            segment,
            bus,
            device,
            function,
            offset,
        )
    }
}

fn aperture_class(kind: ApertureKind) -> ResourceClass {
    match kind {
        ApertureKind::Io => ResourceClass::Io,
        ApertureKind::Mmio32 => ResourceClass::Mmio32,
        ApertureKind::Mmio64 => ResourceClass::Mmio64,
        ApertureKind::PrefetchableMemory => ResourceClass::PrefetchableMemory,
    }
}

fn publish_inventory_from_hpci(
    bootstrap: &Channel,
    authority: &mut ConfigAuthority,
    table: &RootBridgeTable,
    manager_generation: u64,
) {
    let mut roots = Vec::new();
    for root in &table.roots[..table.root_count] {
        roots.push(RootBus {
            root_id: root.root_id,
            segment: root.segment,
            start_bus: root.start_bus,
            end_bus: root.end_bus,
        });
    }
    let mut apertures = Vec::new();
    for ap in &table.apertures[..table.aperture_count] {
        let Some(owner) = table.roots.get(usize::from(ap.root_index)) else {
            continue;
        };
        apertures.push(RootAperture {
            root_id: owner.root_id,
            class: aperture_class(ap.kind),
            pci_base: ap.pci_base,
            cpu_base: ap.cpu_base,
            len: ap.len,
        });
    }

    let publish_res = {
        let mut transport = ReadOnlyTransport {
            windows: &authority.windows,
            windows_len: authority.windows_len,
            #[cfg(feature = "force-legacy")]
            legacy_ioport: authority.legacy_ioport.as_ref(),
        };
        authority
            .inventory
            .publish_from_roots(&mut transport, &roots, &apertures)
            .map(|inv| {
                let fn_count = inv.snapshot.nodes().len() as u32;
                let avail = inv.availability == FirmwareResourceAvailability::Available;
                log_diagnostic_inventory(inv);
                (fn_count, avail)
            })
    };
    match publish_res {
        Ok((fn_count, avail)) => {
            refresh_runtime_meta_from_readonly(authority);
            publish_hpin_vmo(bootstrap, authority, manager_generation);
            let _ = send(
                bootstrap,
                Message::inventory_published(manager_generation, fn_count, avail),
            );
        }
        Err(err) => {
            println!(
                "[pci-manager] diagnostic PCI inventory build skipped: {:?}",
                err
            );
        }
    }
}

fn handle_acpi_frozen(
    bootstrap: &Channel,
    authority: &mut ConfigAuthority,
    manager_generation: u64,
    no_hpci: bool,
) {
    if let Some(preserved) = authority.inventory.last_good() {
        let gen = preserved.generation;
        let nodes = preserved.snapshot.nodes().len();
        authority.inventory.freeze();
        println!(
            "[pci-manager] ACPI frozen; preserved diagnostic PCI inventory gen={} functions={} config-writes=0",
            gen, nodes
        );
        return;
    }

    if no_hpci && !authority.inventory.is_frozen() {
        let mut fallback_roots = Vec::new();
        for (idx, window) in authority.windows[..authority.windows_len]
            .iter()
            .flatten()
            .enumerate()
        {
            fallback_roots.push(RootBus {
                root_id: (idx as u64) + 1,
                segment: window.segment,
                start_bus: window.bus_start,
                end_bus: window.bus_end,
            });
        }
        let unavail_fn_count = {
            let mut transport = ReadOnlyTransport {
                windows: &authority.windows,
                windows_len: authority.windows_len,
                #[cfg(feature = "force-legacy")]
                legacy_ioport: authority.legacy_ioport.as_ref(),
            };
            authority
                .inventory
                .publish_unavailable(&mut transport, &fallback_roots)
                .ok()
                .map(|inv| {
                    let fn_count = inv.snapshot.nodes().len() as u32;
                    log_diagnostic_inventory(inv);
                    fn_count
                })
        };
        if let Some(fn_count) = unavail_fn_count {
            refresh_runtime_meta_from_readonly(authority);
            publish_hpin_vmo(bootstrap, authority, manager_generation);
            let _ = send(
                bootstrap,
                Message::inventory_published(manager_generation, fn_count, false),
            );
        }
        authority.inventory.freeze();
    }
}

fn log_diagnostic_inventory(inv: &DiagnosticInventory) {
    let mut res_valid = 0usize;
    let mut res_unrouteable = 0usize;
    let mut res_conflict = 0usize;
    if let Some(report) = inv.validation.as_ref() {
        for entry in report.resources() {
            match entry.status {
                huesos_pci::resource_validation::ResourceStatus::Valid
                | huesos_pci::resource_validation::ResourceStatus::Fixed => res_valid += 1,
                huesos_pci::resource_validation::ResourceStatus::Unrouteable => {
                    res_unrouteable += 1
                }
                huesos_pci::resource_validation::ResourceStatus::Conflicting => res_conflict += 1,
                _ => {}
            }
        }
    }
    for node in inv.snapshot.nodes() {
        let addr = node.function.address;
        println!(
            "[pci-manager] obs inv-dev gen={} seg={} bdf={:02x}:{:02x}.{} vendor=0x{:04x} dev=0x{:04x} class={:02x}:{:02x}:{:02x} depth={} resources={}",
            inv.generation,
            addr.segment(),
            addr.bus(),
            addr.device(),
            addr.function(),
            node.function.vendor_id,
            node.function.device_id,
            node.function.class_code.class,
            node.function.class_code.subclass,
            node.function.class_code.prog_if,
            node.depth,
            inv.availability.as_str()
        );
    }
    println!(
        "[pci-manager] published diagnostic PCI inventory: gen={} roots={} functions={} resources={} valid-res={} unrouteable-res={} conflict-res={} config-writes={}",
        inv.generation,
        inv.snapshot.roots().len(),
        inv.snapshot.nodes().len(),
        inv.availability.as_str(),
        res_valid,
        res_unrouteable,
        res_conflict,
        inv.config_writes
    );
}

fn refresh_runtime_meta_from_readonly(authority: &mut ConfigAuthority) {
    let Some(inv) = authority.inventory.last_good() else {
        return;
    };
    let nodes: Vec<huesos_pci::topology::TopologyNode> = inv.snapshot.nodes().to_vec();
    authority.runtime_meta.clear();
    authority.runtime_meta.reserve(nodes.len());

    for node in &nodes {
        let addr = node.function.address;
        let mut cfg = [0u8; 256];
        for dword_idx in 0..64usize {
            let off = (dword_idx * 4) as u16;
            let val = read_raw_u32(
                &authority.windows,
                authority.windows_len,
                #[cfg(feature = "force-legacy")]
                authority.legacy_ioport.as_ref(),
                addr.segment(),
                addr.bus(),
                addr.device(),
                addr.function(),
                off,
            )
            .unwrap_or(0xFFFF_FFFF);
            cfg[dword_idx * 4..dword_idx * 4 + 4].copy_from_slice(&val.to_le_bytes());
        }
        let revision_id = cfg[0x08];
        let raw_hdr = cfg[0x0E];
        let header_type = (raw_hdr & 0x7F).min(1);
        let mut cap_flags = 0u16;
        if let Ok(caps) = capability::parse_conventional(&cfg) {
            for cap in caps {
                match cap.id {
                    0x01 => cap_flags |= pci_inventory::CAP_FLAG_PM,
                    0x05 => cap_flags |= pci_inventory::CAP_FLAG_MSI,
                    0x09 => cap_flags |= pci_inventory::CAP_FLAG_VENDOR,
                    0x10 => cap_flags |= pci_inventory::CAP_FLAG_PCIE,
                    0x11 => cap_flags |= pci_inventory::CAP_FLAG_MSIX,
                    _ => {}
                }
            }
        }
        authority.runtime_meta.push(FunctionRuntimeMeta {
            address: addr,
            revision_id,
            header_type,
            cap_flags,
            lease_state: pci_inventory::InventoryLeaseState::Unbound,
            irq_mode: pci_inventory::InventoryIrqMode::None,
            irq_vector_or_gsi: 0,
            relocation_class: pci_inventory::InventoryRelocationClass::Fixed,
        });
    }
}

fn map_resource_class(class: ResourceClass) -> pci_inventory::InventoryBarClass {
    match class {
        ResourceClass::Io => pci_inventory::InventoryBarClass::Io,
        ResourceClass::Mmio32 => pci_inventory::InventoryBarClass::Mmio32,
        ResourceClass::Mmio64 => pci_inventory::InventoryBarClass::Mmio64,
        ResourceClass::PrefetchableMemory => pci_inventory::InventoryBarClass::Prefetchable,
    }
}

fn map_bar_record(
    res: &huesos_pci::resource_validation::ValidatedResource,
) -> pci_inventory::PciInventoryBar {
    let status = match res.status {
        ResourceStatus::Valid => pci_inventory::InventoryBarStatus::Valid,
        ResourceStatus::Fixed => pci_inventory::InventoryBarStatus::Fixed,
        ResourceStatus::Unassigned => pci_inventory::InventoryBarStatus::Unassigned,
        ResourceStatus::Conflicting => pci_inventory::InventoryBarStatus::Conflicting,
        ResourceStatus::Unrouteable => pci_inventory::InventoryBarStatus::Unrouteable,
        ResourceStatus::Unsupported => pci_inventory::InventoryBarStatus::Unsupported,
    };
    pci_inventory::PciInventoryBar {
        base: res.cpu_base.unwrap_or(res.resource.pci_base),
        len: res.resource.len,
        class: map_resource_class(res.resource.class),
        status,
    }
}

fn map_planned_bar_record(
    planned: &resource_planner::PlannedResource,
) -> pci_inventory::PciInventoryBar {
    let status = if planned.fixed {
        pci_inventory::InventoryBarStatus::Fixed
    } else {
        pci_inventory::InventoryBarStatus::Valid
    };
    pci_inventory::PciInventoryBar {
        base: planned.cpu_base,
        len: planned.len,
        class: map_resource_class(planned.class),
        status,
    }
}

fn publish_hpin_vmo(bootstrap: &Channel, authority: &ConfigAuthority, manager_generation: u64) {
    let Some(inv) = authority.inventory.last_good() else {
        return;
    };
    if authority.firmware_snapshot_id == 0 || manager_generation == 0 || inv.generation == 0 {
        return;
    }
    let nodes = inv.snapshot.nodes();
    let count = nodes.len().min(pci_inventory::MAX_FUNCTIONS);
    let mut records = Vec::with_capacity(count);
    let firmware_available = inv.availability == FirmwareResourceAvailability::Available;
    let iommu = authority.iommu;
    let active_dma = iommu.map_or(pci_iommu::IommuMode::Trusted, |s| s.active_mode);

    for node in nodes.iter().take(count) {
        let addr = node.function.address;
        let default_lease_state = if authority.leases.iter().any(|l| l.address == addr) {
            pci_inventory::InventoryLeaseState::Leased
        } else {
            pci_inventory::InventoryLeaseState::Unbound
        };
        let mut meta = authority
            .runtime_meta
            .iter()
            .find(|m| m.address == addr)
            .copied()
            .unwrap_or(FunctionRuntimeMeta {
                address: addr,
                revision_id: 0,
                header_type: match node.function.kind {
                    huesos_pci::topology::FunctionKind::Endpoint => 0,
                    huesos_pci::topology::FunctionKind::PciBridge { .. } => 1,
                },
                cap_flags: 0,
                lease_state: default_lease_state,
                irq_mode: pci_inventory::InventoryIrqMode::None,
                irq_vector_or_gsi: 0,
                relocation_class: pci_inventory::InventoryRelocationClass::Fixed,
            });
        if meta.lease_state == pci_inventory::InventoryLeaseState::Unbound
            && default_lease_state == pci_inventory::InventoryLeaseState::Leased
        {
            meta.lease_state = pci_inventory::InventoryLeaseState::Leased;
        }

        let (parent_kind, parent_bus, parent_device, parent_function, root_id) = match node.parent {
            huesos_pci::topology::Parent::Root(rid) => {
                (pci_inventory::InventoryParentKind::Root, 0, 0, 0, rid)
            }
            huesos_pci::topology::Parent::Bridge(b) => {
                let rid = inv
                    .snapshot
                    .roots()
                    .iter()
                    .find(|r| {
                        r.segment == addr.segment()
                            && addr.bus() >= r.start_bus
                            && addr.bus() <= r.end_bus
                    })
                    .map_or(1, |r| r.root_id);
                (
                    pci_inventory::InventoryParentKind::Bridge,
                    b.bus(),
                    b.device(),
                    b.function(),
                    rid,
                )
            }
        };
        let (secondary_bus, subordinate_bus) = match node.function.kind {
            huesos_pci::topology::FunctionKind::Endpoint => (0, 0),
            huesos_pci::topology::FunctionKind::PciBridge {
                secondary_bus,
                subordinate_bus,
            } => (secondary_bus, subordinate_bus),
        };

        let mut bars =
            [pci_inventory::PciInventoryBar::EMPTY; pci_inventory::BAR_SLOTS_PER_FUNCTION];
        let mut bar_count = 0usize;
        if let Some(plan) = authority.resource_plan.as_ref() {
            for planned in plan.resources() {
                if planned.owner == addr && bar_count < pci_inventory::BAR_SLOTS_PER_FUNCTION {
                    bars[bar_count] = map_planned_bar_record(planned);
                    bar_count += 1;
                }
            }
        } else if let Some(live) = authority.live_validation.as_ref() {
            for res in live.resources() {
                if res.resource.owner == addr && bar_count < pci_inventory::BAR_SLOTS_PER_FUNCTION {
                    bars[bar_count] = map_bar_record(res);
                    bar_count += 1;
                }
            }
        } else if let Some(diag) = inv.validation.as_ref() {
            for res in diag.resources() {
                if res.resource.owner == addr && bar_count < pci_inventory::BAR_SLOTS_PER_FUNCTION {
                    bars[bar_count] = map_bar_record(res);
                    bar_count += 1;
                }
            }
        }

        records.push(pci_inventory::PciInventoryRecord {
            segment: addr.segment(),
            bus: addr.bus(),
            device: addr.device(),
            function: addr.function(),
            depth: node.depth,
            parent_kind,
            parent_bus,
            parent_device,
            parent_function,
            vendor_id: node.function.vendor_id,
            device_id: node.function.device_id,
            class_code: node.function.class_code.class,
            subclass: node.function.class_code.subclass,
            prog_if: node.function.class_code.prog_if,
            revision_id: meta.revision_id,
            header_type: meta.header_type,
            secondary_bus,
            subordinate_bus,
            firmware_available,
            irq_mode: meta.irq_mode,
            dma_isolation: active_dma,
            irq_vector_or_gsi: meta.irq_vector_or_gsi,
            lease_state: meta.lease_state,
            relocation_class: meta.relocation_class,
            cap_flags: meta.cap_flags,
            root_id,
            bars,
        });
    }

    let backend = if cfg!(feature = "force-legacy") {
        abi_pci::ConfigBackend::LegacyIo
    } else {
        abi_pci::ConfigBackend::Ecam
    };
    let mut inv_flags = 0u32;
    if authority.live_validation.is_some() {
        inv_flags |= pci_inventory::INVENTORY_FLAG_LIVE_SIZED;
    }
    if authority.binding_published {
        inv_flags |= pci_inventory::INVENTORY_FLAG_BINDING_COMPLETE;
    }
    if authority.inventory.is_frozen() {
        inv_flags |= pci_inventory::INVENTORY_FLAG_FROZEN;
    }
    inv_flags |= u32::from(authority.bind_code) << 8;
    inv_flags |= u32::from(authority.obs_stage) << 16;
    inv_flags |= u32::from(authority.obs_detail) << 24;

    let hdr = pci_inventory::PciInventoryHeader {
        firmware_snapshot_id: authority.firmware_snapshot_id,
        manager_generation,
        topology_generation: inv.generation,
        backend,
        iommu_hw: iommu.map_or(pci_iommu::IommuHardwareKind::None, |s| s.hardware_kind),
        iommu_status: iommu.map_or(pci_iommu::IommuDiscoveryStatus::Absent, |s| {
            s.discovery_status
        }),
        active_dma_isolation: active_dma,
        iommu_unit_count: iommu.map_or(0, |s| s.unit_count.min(u8::MAX as usize) as u8),
        iommu_flags: iommu.map_or(0, |s| s.flags),
        function_count: records.len() as u16,
        flags: inv_flags,
    };

    let needed = pci_inventory::HEADER_BYTES + records.len() * pci_inventory::RECORD_BYTES;
    let mut encoded = alloc::vec![0u8; needed];
    let Ok(written) = pci_inventory::encode(&hdr, &records, &mut encoded) else {
        println!("[pci-manager] HPIN encode failed");
        return;
    };
    let Ok(vmo) = Vmo::create(written as u64) else {
        println!("[pci-manager] HPIN VMO create failed");
        return;
    };
    if vmo.write(0, &encoded[..written]) != Ok(written) {
        println!("[pci-manager] HPIN VMO short write");
        return;
    }
    let ro_rights = rights::READ | rights::DUPLICATE | rights::TRANSFER;
    let Ok(ro_vmo) = vmo.duplicate(ro_rights) else {
        println!("[pci-manager] HPIN VMO duplicate failed");
        return;
    };
    drop(vmo);
    if bootstrap
        .write_handle(pci_manager::INVENTORY_VMO_LABEL, ro_vmo.into_handle())
        .is_ok()
    {
        println!(
            "[pci-manager] obs d3-inventory functions={} bytes={} topo_gen={} iommu_hw={}",
            records.len(),
            written,
            inv.generation,
            hdr.iommu_hw.label()
        );
    }
}

/// Report the fail-closed verdict once per generation.
fn reject_authority(
    bootstrap: &Channel,
    authority: &mut ConfigAuthority,
    manager_generation: u64,
) -> bool {
    if !authority.verdict_sent {
        authority.verdict_sent = true;
        let _ = send(bootstrap, Message::ready_without_roots(manager_generation));
    }
    true
}

/// Validate the completed burst and map every window read-only.
fn finish_authority(
    bootstrap: &Channel,
    authority: &mut ConfigAuthority,
    manager_generation: u64,
    declared_count: u32,
) -> bool {
    let Some(hmcf_view) = authority.hmcf.as_ref() else {
        if authority.ecam_count == 0 && declared_count == 0 {
            println!("[pci-manager] no firmware snapshot");
        } else {
            println!("[pci-manager] HMCF rejected: sentinel without snapshot");
        }
        return reject_authority(bootstrap, authority, manager_generation);
    };

    // Independent decode; the image is tiny and fully validated here.
    let mut header = [0u8; hmcf::HEADER_BYTES];
    if !read_vmo_exact(hmcf_view, 0, &mut header) {
        println!("[pci-manager] HMCF rejected: short header read");
        return reject_authority(bootstrap, authority, manager_generation);
    }
    let declared = match hmcf::declared_size(&header) {
        Ok(total) => total,
        Err(error) => {
            println!("[pci-manager] HMCF rejected: {}", hmcf_error_name(error));
            return reject_authority(bootstrap, authority, manager_generation);
        }
    };
    let mut image = [0u8; hmcf::MAX_BYTES];
    if !read_vmo_exact(hmcf_view, 0, &mut image[..declared]) {
        println!("[pci-manager] HMCF rejected: short image read");
        return reject_authority(bootstrap, authority, manager_generation);
    }
    let view = match hmcf::decode(&image[..declared]) {
        Ok(view) => view,
        Err(error) => {
            println!("[pci-manager] HMCF rejected: {}", hmcf_error_name(error));
            return reject_authority(bootstrap, authority, manager_generation);
        }
    };
    #[cfg_attr(feature = "force-legacy", allow(unused_variables))]
    let record_count = view.record_count();
    #[cfg(feature = "force-legacy")]
    {
        // Forced legacy backend: exactly one IoPort capability
        // (CF8/CFC) is expected, no ECAM windows. The HMCF image is
        // still required: requests are bound to its generations and
        // snapshot identity, and its bus maps bound the common subset.
        if authority.legacy_ioport.is_none() {
            println!("[pci-manager] legacy backend requires the CF8/CFC capability");
            return reject_authority(bootstrap, authority, manager_generation);
        }
        if declared_count != 1 {
            println!(
                "[pci-manager] legacy backend rejected: {} declared capability(ies), expected 1",
                declared_count
            );
            return reject_authority(bootstrap, authority, manager_generation);
        }
        if authority.ecam_count != 0 {
            println!("[pci-manager] legacy backend rejected: ECAM capability in legacy burst");
            return reject_authority(bootstrap, authority, manager_generation);
        }
        // Retain the window table (bus maps and segment ids) without
        // mapping anything; reads go through CF8/CFC.
        let mut windows_len = 0usize;
        for record in view.records() {
            if windows_len >= authority.windows.len() {
                break;
            }
            authority.windows[windows_len] = Some(WindowMapping {
                segment: record.segment,
                bus_start: record.start_bus,
                bus_end: record.end_bus,
                va_base: 0,
                span_bytes: record.span_bytes,
                mapping_granularity: record.span_bytes,
            });
            windows_len += 1;
        }
        authority.windows_len = windows_len;
        authority.firmware_snapshot_id = view.firmware_snapshot_id();
        authority.producer_generation = view.producer_generation();
        authority.authorized = true;
        println!(
            "[pci-manager] legacy CF8/CFC config reads ready: snapshot {}, producer generation {}",
            authority.firmware_snapshot_id, authority.producer_generation
        );
        println!(
            "[pci-manager] obs backend=legacy-cf8-cfc windows={} snapshot={}",
            windows_len, authority.firmware_snapshot_id
        );
        let _ = send(
            bootstrap,
            Message::ready_config_authority(manager_generation, 1),
        );
        true
    }
    #[cfg(not(feature = "force-legacy"))]
    {
        if authority.ecam_count != record_count || declared_count as usize != record_count {
            println!(
                "[pci-manager] HMCF rejected: {} capability(ies) for {} record(s)",
                authority.ecam_count, record_count
            );
            return reject_authority(bootstrap, authority, manager_generation);
        }
    }

    #[cfg(not(feature = "force-legacy"))]
    {
        // Map every window read-only at private virtual addresses. The
        // kernel enforces READ-only (the capability carries no WRITE
        // right), `NO_CACHE` for Mmio resources and no executable mapping;
        // validation here is the cheap userspace half of the contract.
        let mut next_va = CONFIG_WINDOW_VA_BASE;
        let mut mapped = 0usize;
        for (index, record) in view.records().enumerate() {
            if record.ecam_base & 0xF_FFFF != 0 || record.span_bytes & 0xF_FFFF != 0 {
                println!("[pci-manager] HMCF rejected: misaligned window geometry");
                return reject_authority(bootstrap, authority, manager_generation);
            }
            let Some(handle) = authority.ecam[index].take() else {
                println!("[pci-manager] HMCF rejected: capability {} missing", index);
                return reject_authority(bootstrap, authority, manager_generation);
            };
            let window_va = next_va;
            let ro_flags = vmar_flags::READ | vmar_flags::USER | vmar_flags::SPECIFIC;
            let mut span_bytes = record.span_bytes;
            let mut bus_end = record.end_bus;
            let mut granularity = record.span_bytes;
            match libcanvas::resource::map_self(&handle, 0, window_va, record.span_bytes, ro_flags)
            {
                Ok(_mapped_addr) => {}
                Err(ErrorCode::AccessDenied) => {
                    // The kernel minted only the RAM-safe prefix of the
                    // declared span: firmware that publishes an oversized
                    // MCFG bus range (e.g. AMD base 0xF800_0000, buses
                    // 0..=255) places the upper half of the aperture in
                    // above-4 GiB system memory, where it is not
                    // decodable. Map one bus page at a time until the
                    // minted extent ends; the tail buses are unreachable
                    // on this platform either way.
                    let mut reachable_buses = 0u64;
                    while reachable_buses.saturating_mul(hmcf::BUS_BYTES) < record.span_bytes {
                        let offset = reachable_buses * hmcf::BUS_BYTES;
                        match libcanvas::resource::map_self(
                            &handle,
                            offset,
                            window_va + offset,
                            hmcf::BUS_BYTES,
                            ro_flags,
                        ) {
                            Ok(_mapped_addr) => reachable_buses += 1,
                            Err(_) => break,
                        }
                    }
                    if reachable_buses == 0 {
                        drop(handle);
                        println!(
                            "[pci-manager] read-only config authority map rejected: zero reachable bus pages"
                        );
                        return reject_authority(bootstrap, authority, manager_generation);
                    }
                    span_bytes = reachable_buses * hmcf::BUS_BYTES;
                    bus_end = record
                        .start_bus
                        .saturating_add(u8::try_from(reachable_buses - 1).unwrap_or(u8::MAX));
                    granularity = hmcf::BUS_BYTES;
                    println!(
                        "[pci-manager] obs window-clamped seg={} base={:#x} declared={}MiB reachable={}MiB",
                        record.segment,
                        record.ecam_base,
                        record.span_bytes >> 20,
                        span_bytes >> 20
                    );
                }
                Err(error) => {
                    drop(handle);
                    println!(
                        "[pci-manager] read-only config authority map rejected: {}",
                        error.as_str()
                    );
                    return reject_authority(bootstrap, authority, manager_generation);
                }
            }
            if mapped < authority.windows.len() {
                authority.windows[mapped] = Some(WindowMapping {
                    segment: record.segment,
                    bus_start: record.start_bus,
                    bus_end,
                    va_base: window_va,
                    span_bytes,
                    mapping_granularity: granularity,
                    resource: Some(handle),
                });
            } else {
                drop(handle);
            }
            mapped += 1;
            next_va = next_va.saturating_add(span_bytes);
        }
        authority.windows_len = mapped;
        authority.firmware_snapshot_id = view.firmware_snapshot_id();
        authority.producer_generation = view.producer_generation();

        authority.authorized = true;
        println!(
        "[pci-manager] read-only config authority ready: {} window(s), snapshot {}, producer generation {}",
        mapped,
        view.firmware_snapshot_id(),
        view.producer_generation()
    );
        println!(
            "[pci-manager] obs backend=ecam windows={} snapshot={}",
            mapped,
            view.firmware_snapshot_id()
        );
        let _ = send(
            bootstrap,
            Message::ready_config_authority(manager_generation, mapped as u32),
        );
        true
    }
}

fn prepare_write_upgrade(
    bootstrap: &Channel,
    authority: &mut ConfigAuthority,
    manager_generation: u64,
) {
    if authority.writable || authority.write_upgrading {
        return;
    }
    #[cfg(feature = "force-legacy")]
    {
        let _ = (bootstrap, manager_generation);
    }
    #[cfg(not(feature = "force-legacy"))]
    {
        let mut unmapped = 0usize;
        for window in authority.windows[..authority.windows_len]
            .iter_mut()
            .flatten()
        {
            let Some(handle) = window.resource.take() else {
                println!("[pci-manager] write upgrade rejected: missing RO capability");
                return;
            };
            // A window mapped bus-page-by-bus (RAM-safe prefix of an
            // oversized declared span) holds one recorded kernel mapping
            // per bus page; unmap exactly what was recorded, in the
            // recorded granularity, so the RO→RW upgrade stays possible
            // on clamped platforms too.
            let granularity = window.mapping_granularity.max(1);
            let mut offset = 0u64;
            let mut unmap_error: Option<ErrorCode> = None;
            while offset < window.span_bytes {
                let step = granularity.min(window.span_bytes - offset);
                if let Err(error) =
                    libcanvas::resource::unmap_self(&handle, window.va_base + offset, step)
                {
                    unmap_error = Some(error);
                    break;
                }
                offset += step;
            }
            if let Some(error) = unmap_error {
                println!(
                    "[pci-manager] write upgrade unmap failed: {}",
                    error.as_str()
                );
                window.resource = Some(handle);
                return;
            }
            drop(handle);
            window.va_base = 0;
            unmapped += 1;
        }
        authority.write_upgrading = true;
        authority.rw_ecam_count = 0;
        let _ = send(
            bootstrap,
            Message::write_upgrade_prepared(manager_generation, unmapped as u32),
        );
    }
}

fn finish_write_authority(
    bootstrap: &Channel,
    authority: &mut ConfigAuthority,
    manager_generation: u64,
    declared_count: u32,
) {
    fn drain_deferred_hotplug(
        bootstrap: &Channel,
        authority: &mut ConfigAuthority,
        manager_generation: u64,
    ) {
        let Some(event) = authority.deferred_hotplug.take() else {
            return;
        };
        if !authority.hotplug_queue.push(event) {
            println!("[pci-manager] deferred hotplug event dropped: queue full");
            return;
        }
        let _ = poll_hotplug_events(bootstrap, authority, manager_generation);
    }
    if authority.writable {
        return;
    }
    #[cfg(feature = "force-legacy")]
    {
        if authority.legacy_ioport.is_none() || declared_count != 1 {
            println!("[pci-manager] legacy write authority rejected");
            return;
        }
        authority.writable = true;
        authority.write_upgrading = false;
        if verify_b4_write_policy(authority, 1) {
            run_live_bar_inventory_and_planner(bootstrap, authority, manager_generation);
            let _ = send(
                bootstrap,
                Message::write_authority_ready(manager_generation, 1),
            );
            emit_amd_zen_thermal_if_available(bootstrap, authority, manager_generation);
            drain_deferred_hotplug(bootstrap, authority, manager_generation);
        } else {
            authority.writable = false;
        }
    }
    #[cfg(not(feature = "force-legacy"))]
    {
        if !authority.write_upgrading
            || authority.rw_ecam_count != authority.windows_len
            || declared_count as usize != authority.windows_len
        {
            println!(
                "[pci-manager] write authority rejected: {} capability(ies) for {} window(s)",
                authority.rw_ecam_count, authority.windows_len
            );
            return;
        }
        let mut next_va = CONFIG_WINDOW_VA_BASE;
        let mut mapped = 0usize;
        for index in 0..authority.windows_len {
            let Some(window) = authority.windows[index].as_mut() else {
                return;
            };
            let Some(handle) = authority.rw_ecam[index].take() else {
                println!(
                    "[pci-manager] write authority rejected: missing RW handle {}",
                    index
                );
                return;
            };
            let window_va = next_va;
            if let Err(error) = libcanvas::resource::map_self(
                &handle,
                0,
                window_va,
                window.span_bytes,
                vmar_flags::READ | vmar_flags::WRITE | vmar_flags::USER | vmar_flags::SPECIFIC,
            ) {
                drop(handle);
                println!(
                    "[pci-manager] write-capable config authority map rejected: {}",
                    error.as_str()
                );
                return;
            }
            window.va_base = window_va;
            // The RW remap is a single full-extent mapping again.
            window.mapping_granularity = window.span_bytes;
            window.resource = Some(handle);
            next_va = next_va.saturating_add(window.span_bytes);
            mapped += 1;
        }
        authority.writable = true;
        authority.write_upgrading = false;
        if verify_b4_write_policy(authority, mapped) {
            run_live_bar_inventory_and_planner(bootstrap, authority, manager_generation);
            let _ = send(
                bootstrap,
                Message::write_authority_ready(manager_generation, mapped as u32),
            );
            emit_amd_zen_thermal_if_available(bootstrap, authority, manager_generation);
            drain_deferred_hotplug(bootstrap, authority, manager_generation);
        } else {
            authority.writable = false;
        }
    }
}

struct ReadWriteTransport<'a> {
    windows: &'a [Option<WindowMapping>],
    windows_len: usize,
    writable: bool,
    #[cfg(feature = "force-legacy")]
    legacy_ioport: Option<&'a IoPort>,
}

impl<'a> ConfigReadWriteTransport for ReadWriteTransport<'a> {
    fn read_width(&mut self, address: PciAddress, offset: u16, width: ConfigWidth) -> Option<u32> {
        read_raw_width(
            self.windows,
            self.windows_len,
            #[cfg(feature = "force-legacy")]
            self.legacy_ioport,
            address.segment(),
            address.bus(),
            address.device(),
            address.function(),
            offset,
            width,
        )
    }

    fn write_width(
        &mut self,
        address: PciAddress,
        offset: u16,
        width: ConfigWidth,
        value: u32,
    ) -> bool {
        if !self.writable {
            return false;
        }
        write_raw_width(
            self.windows,
            self.windows_len,
            #[cfg(feature = "force-legacy")]
            self.legacy_ioport,
            address.segment(),
            address.bus(),
            address.device(),
            address.function(),
            offset,
            width,
            value,
        )
    }
}

fn verify_b4_write_policy(authority: &ConfigAuthority, window_count: usize) -> bool {
    let max_config_bytes = if cfg!(feature = "force-legacy") {
        CONVENTIONAL_CONFIG_BYTES
    } else {
        ENHANCED_CONFIG_BYTES
    };
    let mut transport = ReadWriteTransport {
        windows: &authority.windows,
        windows_len: authority.windows_len,
        writable: authority.writable,
        #[cfg(feature = "force-legacy")]
        legacy_ioport: authority.legacy_ioport.as_ref(),
    };

    // 1. Negative B.4 gates: Forbidden, ReadOnlyIdentity, MissingReadbackMask.
    let forbidden = WriteRequest {
        address: PciAddress::ZERO,
        header_kind: HeaderKind::Type0Endpoint,
        class: WriteClass::Forbidden,
        offset: OFFSET_COMMAND,
        width: ConfigWidth::Word,
        max_config_bytes,
        value: 0,
        write_mask: 0x0001,
        expected_readback_mask: 0x0001,
        allowlist_entry: None,
    };
    if write_policy::execute_checked_write(&mut transport, &forbidden)
        != Err(WritePolicyError::ForbiddenClass)
    {
        println!("[pci-manager] b4-policy negative check failed: Forbidden");
        return false;
    }

    let read_only = WriteRequest {
        class: WriteClass::ReadOnlyIdentity,
        offset: 0x00,
        ..forbidden
    };
    if write_policy::execute_checked_write(&mut transport, &read_only)
        != Err(WritePolicyError::ReadOnlyClass)
    {
        println!("[pci-manager] b4-policy negative check failed: ReadOnlyIdentity");
        return false;
    }

    let missing_mask = WriteRequest {
        class: WriteClass::CommandControl,
        expected_readback_mask: 0,
        ..forbidden
    };
    if write_policy::execute_checked_write(&mut transport, &missing_mask)
        != Err(WritePolicyError::MissingReadbackMask)
    {
        println!("[pci-manager] b4-policy negative check failed: MissingReadbackMask");
        return false;
    }

    // 2. Idempotent CommandControl write + readback check on 00:00.0 (preserves existing bits).
    let Some(current_cmd) =
        transport.read_width(PciAddress::ZERO, OFFSET_COMMAND, ConfigWidth::Word)
    else {
        println!("[pci-manager] b4-policy command read failed");
        return false;
    };
    let idempotent = WriteRequest {
        address: PciAddress::ZERO,
        header_kind: HeaderKind::Type0Endpoint,
        class: WriteClass::CommandControl,
        offset: OFFSET_COMMAND,
        width: ConfigWidth::Word,
        max_config_bytes,
        value: current_cmd & COMMAND_WRITABLE_MASK,
        write_mask: COMMAND_WRITABLE_MASK,
        expected_readback_mask: COMMAND_WRITABLE_MASK,
        allowlist_entry: None,
    };
    match write_policy::execute_checked_write(&mut transport, &idempotent) {
        Ok(record) => {
            println!(
                "[pci-manager] obs b4-write class={} bdf=00:00.0 offset=0x{:02x} width={} before=0x{:04x} written=0x{:04x} readback=0x{:04x} mask=0x{:04x} status=ok",
                record.class.as_str(),
                record.offset,
                record.width.bytes(),
                record.before_value,
                record.written_value,
                record.readback_value,
                record.expected_readback_mask
            );
            println!(
                "[pci-manager] write-capable config authority ready: {} window(s), b4-policy=verified",
                window_count
            );
            true
        }
        Err(error) => {
            println!(
                "[pci-manager] b4-policy idempotent write failed: {}",
                error.as_str()
            );
            false
        }
    }
}

fn resource_class_label(class: ResourceClass) -> &'static str {
    match class {
        ResourceClass::Io => "io",
        ResourceClass::Mmio32 => "mmio32",
        ResourceClass::Mmio64 => "mmio64",
        ResourceClass::PrefetchableMemory => "prefetch",
    }
}

fn resource_status_label(status: ResourceStatus) -> &'static str {
    match status {
        ResourceStatus::Valid => "Valid",
        ResourceStatus::Fixed => "Fixed",
        ResourceStatus::Unassigned => "Unassigned",
        ResourceStatus::Conflicting => "Conflicting",
        ResourceStatus::Unrouteable => "Unrouteable",
        ResourceStatus::Unsupported => "Unsupported",
    }
}

/// Compact `BarSizingError` code for the HPIN `obs_detail` field.
/// APIC ID of the CPU this manager runs on.
///
/// Programmed as the `MSI` destination address. It used to be a literal `0`,
/// which is only correct when the BSP happens to have APIC ID 0 -- true in
/// QEMU, frequently false on a laptop, where the resulting message went to an
/// APIC ID that no CPU owns and the interrupt was dropped.
///
/// The value comes from `SchedCpuRecord::apic_id`, which the kernel fills from
/// the MADT/lapic table. Falls back to `0` (the previous behaviour) when the
/// record cannot be read.
fn local_apic_id() -> u32 {
    let current = match libcanvas::system::current_cpu() {
        Ok(cpu) => cpu as u32,
        Err(_) => return 0,
    };
    let mut selected = 0u32;
    let mut matched = false;
    let _ = libcanvas::system::sched_cpus(|record| {
        if !matched && record.cpu == current {
            selected = record.apic_id & huesos_abi::SchedCpuRecord::APIC_ID_MASK;
            matched = true;
        }
    });
    selected
}

fn sizing_error_code(err: &bar_sizing::BarSizingError) -> u8 {
    use bar_sizing::BarSizingError;
    match err {
        BarSizingError::DeviceOnlineLeased(_) => 1,
        BarSizingError::TransportReadFailed(_, _) => 2,
        BarSizingError::WriteFailed(_, _, _) => 3,
        BarSizingError::MalformedBarMask { .. } => 4,
        BarSizingError::CapacityExceeded => 5,
        BarSizingError::ValidationFailed => 6,
    }
}

fn run_live_bar_inventory_and_planner(
    bootstrap: &Channel,
    authority: &mut ConfigAuthority,
    manager_generation: u64,
) {
    let Some(table) = authority.roots.as_ref() else {
        authority.obs_stage = 10;
        return;
    };
    let Some(inv) = authority.inventory.last_good() else {
        authority.obs_stage = 11;
        return;
    };
    let snapshot = inv.snapshot.clone();
    let firmware_validation = inv.validation.clone();
    let mut apertures = Vec::new();
    for ap in &table.apertures[..table.aperture_count] {
        let Some(owner) = table.roots.get(usize::from(ap.root_index)) else {
            continue;
        };
        apertures.push(RootAperture {
            root_id: owner.root_id,
            class: aperture_class(ap.kind),
            pci_base: ap.pci_base,
            cpu_base: ap.cpu_base,
            len: ap.len,
        });
    }

    let mut transport = ReadWriteTransport {
        windows: &authority.windows,
        windows_len: authority.windows_len,
        writable: authority.writable,
        #[cfg(feature = "force-legacy")]
        legacy_ioport: authority.legacy_ioport.as_ref(),
    };

    let mut partial = false;
    let collect = bar_sizing::collect_with_firmware_fallback(
        &mut transport,
        &snapshot,
        &apertures,
        &NoActiveLeases,
        firmware_validation.as_ref(),
        |error| {
            partial = true;
            authority.obs_stage = 1;
            authority.obs_detail = sizing_error_code(&error);
            println!("[pci-manager] obs e1-bar status=function-fallback detail={error:?}");
        },
    );
    let live_probe_ok = collect.is_ok() && !partial;
    let live = match collect {
        Ok(live) => live,
        Err(err) => {
            println!("[pci-manager] obs e1-bar status=error detail={:?}", err);
            authority.obs_stage = 1;
            authority.obs_detail = sizing_error_code(&err);
            let Some(fw_validation) = firmware_validation else {
                publish_zero_bindings_if_needed(bootstrap, authority, manager_generation);
                return;
            };
            // Fall back to the firmware validation report: the planner, lease
            // and bind pipeline can proceed from it even when live probing
            // fails. The commit step is skipped below (`live_probe_ok` is
            // false) because firmware already programmed the resources.
            bar_sizing::LiveBarInventory {
                resources: Vec::new(),
                rom_bars: Vec::new(),
                validation: fw_validation,
            }
        }
    };

    for entry in live.validation.resources() {
        let r = entry.resource;
        let reg_kind = match r.register {
            ResourceRegister::Bar(i) => ("bar", i),
            ResourceRegister::BridgeWindow(i) => ("win", i),
        };
        println!(
            "[pci-manager] obs e1-bar bdf={:02x}:{:02x}.{} reg={}{} class={} pci=0x{:x} len=0x{:x} assigned={} status={}",
            r.owner.bus(),
            r.owner.device(),
            r.owner.function(),
            reg_kind.0,
            reg_kind.1,
            resource_class_label(r.class),
            r.pci_base,
            r.len,
            r.assigned,
            resource_status_label(entry.status)
        );
    }

    let effective_validation = if live.validation.is_conflict_free() {
        live.validation
    } else {
        // Real x86/AMD firmware occasionally leaves chipset-internal BARs (e.g.
        // SMBus/PSP/IOMMU) in motherboard-reserved space outside PCI _CRS.
        // Isolate only the offending resources so conflict-free endpoints
        // (NVMe, VirtIO, Wi-Fi) still plan, bind, and settle boot cleanly.
        let mut clean_resources = Vec::new();
        for entry in live.validation.resources() {
            if matches!(
                entry.status,
                ResourceStatus::Valid | ResourceStatus::Fixed | ResourceStatus::Unassigned
            ) {
                clean_resources.push(entry.resource);
            } else {
                println!(
                    "[pci-manager] obs f2-isolate bdf={:02x}:{:02x}.{} reg={:?} status={}",
                    entry.resource.owner.bus(),
                    entry.resource.owner.device(),
                    entry.resource.owner.function(),
                    entry.resource.register,
                    resource_status_label(entry.status)
                );
            }
        }
        match huesos_pci::resource_validation::validate_firmware_resources(
            &snapshot,
            &apertures,
            &clean_resources,
        ) {
            Ok(revalidated) if revalidated.is_conflict_free() => revalidated,
            _ => {
                println!(
                    "[pci-manager] obs f2-plan status=skipped reason=validation-not-conflict-free roms={}",
                    live.rom_bars.len()
                );
                authority.obs_stage = 2;
                authority.live_validation = Some(live.validation);
                publish_zero_bindings_if_needed(bootstrap, authority, manager_generation);
                return;
            }
        }
    };

    let mut hotplug_ports = Vec::new();
    for node in snapshot.nodes() {
        if matches!(node.function.kind, FunctionKind::PciBridge { .. }) {
            hotplug_ports.push(node.function.address);
        }
    }
    let plan = match resource_planner::plan_with_hotplug_reserves(
        &snapshot,
        &apertures,
        &effective_validation,
        &hotplug_ports,
        resource_planner::HotplugReservePolicy::STANDARD_PCIE_SLOT,
    ) {
        Ok(plan) => plan,
        Err(err) => {
            println!(
                "[pci-manager] obs f2-plan status=plan-error detail={:?}",
                err
            );
            authority.obs_stage = 3;
            authority.live_validation = Some(effective_validation);
            publish_zero_bindings_if_needed(bootstrap, authority, manager_generation);
            return;
        }
    };

    let commit_plan = match resource_planner::build_commit_plan(&snapshot, &plan, &mut transport) {
        Ok(cp) => cp,
        Err(err) => {
            println!(
                "[pci-manager] obs f2-plan status=commit-build-error detail={:?}",
                err
            );
            authority.obs_stage = 4;
            authority.live_validation = Some(effective_validation);
            authority.resource_plan = Some(plan);
            publish_zero_bindings_if_needed(bootstrap, authority, manager_generation);
            return;
        }
    };

    let writes_len = commit_plan.writes().len();
    if live_probe_ok && writes_len > 0 {
        if let Err(err) = resource_planner::execute_commit_plan(&commit_plan, &mut transport) {
            // Firmware already programmed these resources; a failed commit
            // write must not block leases/binding (the stage code records it).
            println!(
                "[pci-manager] obs f2-plan status=commit-error detail={:?} writes={}",
                err, writes_len
            );
            authority.obs_stage = 5;
        }
    }

    println!(
        "[pci-manager] obs f2-plan status=ok planned={} writes={} roms={}",
        plan.resources().len(),
        writes_len,
        live.rom_bars.len()
    );
    if live_probe_ok && authority.obs_stage != 5 {
        authority.obs_stage = 6;
        authority.obs_detail = 0;
    }
    authority.live_validation = Some(effective_validation);
    authority.resource_plan = Some(plan);
    establish_device_leases(bootstrap, authority, manager_generation);
}

fn publish_zero_bindings_if_needed(
    bootstrap: &Channel,
    authority: &mut ConfigAuthority,
    manager_generation: u64,
) {
    if !authority.binding_published {
        authority.binding_published = true;
        publish_hpin_vmo(bootstrap, authority, manager_generation);
        let _ = send(
            bootstrap,
            Message::driver_binding_published(manager_generation, 0),
        );
    }
}

fn enable_ancestor_bridges(
    topology: &huesos_pci::topology::TopologySnapshot,
    endpoint: PciAddress,
    transport: &mut ReadWriteTransport<'_>,
    max_config_bytes: u16,
) {
    let mut parent = topology.find(endpoint).map(|n| n.parent);
    let mut hops = 0usize;
    while let Some(huesos_pci::topology::Parent::Bridge(bridge_addr)) = parent {
        if hops >= 16 {
            break;
        }
        hops += 1;
        if let Some(cur_cmd) = transport.read_width(bridge_addr, OFFSET_COMMAND, ConfigWidth::Word)
        {
            let want_bits = 0x0007u32;
            if (cur_cmd & want_bits) != want_bits {
                let req = WriteRequest {
                    address: bridge_addr,
                    header_kind: HeaderKind::Type1Bridge,
                    class: WriteClass::CommandControl,
                    offset: OFFSET_COMMAND,
                    width: ConfigWidth::Word,
                    max_config_bytes,
                    value: cur_cmd | want_bits,
                    write_mask: want_bits,
                    expected_readback_mask: 0x0006,
                    allowlist_entry: None,
                };
                let _ = write_policy::execute_checked_write(transport, &req);
            }
        }
        parent = topology.find(bridge_addr).map(|n| n.parent);
    }
}

fn establish_device_leases(
    bootstrap: &Channel,
    authority: &mut ConfigAuthority,
    manager_generation: u64,
) {
    let Some(lease_auth) = authority.device_lease_authority.as_ref() else {
        return;
    };
    let Some(inv) = authority.inventory.last_good() else {
        return;
    };
    let snapshot_id = authority.firmware_snapshot_id;
    if snapshot_id == 0 {
        return;
    }

    if !authority.gone_probe_done {
        authority.gone_probe_done = true;
        run_device_gone_self_check(lease_auth, snapshot_id);
    }

    if authority.leases.is_empty() {
        for node in inv.snapshot.nodes() {
            let addr = node.function.address;
            let Some(packed) =
                pack_pci_address(addr.segment(), addr.bus(), addr.device(), addr.function())
            else {
                continue;
            };
            let device_id = packed | (1u64 << 32);
            let Ok(handle) = libcanvas::device_lease::create_with_setup_mapping(
                lease_auth,
                device_id,
                snapshot_id,
                packed,
            ) else {
                println!(
                    "[pci-manager] obs g2-lease bdf={:02x}:{:02x}.{} status=create-failed",
                    addr.bus(),
                    addr.device(),
                    addr.function()
                );
                continue;
            };
            let Ok(info) = libcanvas::device_lease::query(&handle) else {
                println!(
                    "[pci-manager] obs g2-lease bdf={:02x}:{:02x}.{} status=query-failed",
                    addr.bus(),
                    addr.device(),
                    addr.function()
                );
                continue;
            };
            println!(
                "[pci-manager] obs g2-lease bdf={:02x}:{:02x}.{} device_id=0x{:x} gen={} snapshot=0x{:016x} status=ok",
                addr.bus(),
                addr.device(),
                addr.function(),
                info.device_id,
                info.generation,
                info.firmware_snapshot_id
            );
            authority.leases.push(ActiveDeviceLease {
                address: addr,
                device_id: info.device_id,
                generation: info.generation,
                handle,
                hotplug_dma_slot: None,
            });
        }
    }

    if authority.hotplug_coordinator.is_none() {
        seed_hotplug_coordinator(authority);
    }

    if !authority.binding_published {
        if !authority.leases.is_empty() {
            authority.binding_published = true;
            run_driver_binding_and_handoff(bootstrap, authority, manager_generation);
        } else {
            publish_zero_bindings_if_needed(bootstrap, authority, manager_generation);
        }
    }
}

fn seed_hotplug_coordinator(authority: &mut ConfigAuthority) {
    let Some(plan) = authority.resource_plan.as_ref() else {
        return;
    };
    let mut bridge_ranges = Vec::new();
    for reserve in plan.bus_reserves() {
        bridge_ranges.push((
            reserve.bridge,
            reserve.secondary_bus,
            reserve.reserved_subordinate_bus,
        ));
    }
    let mut initial_leases = Vec::new();
    for lease in &authority.leases {
        initial_leases.push((
            lease.address,
            RelocationClass::Fixed,
            DmaIsolation::Trusted,
            None,
        ));
    }
    match hotplug::HotplugCoordinator::from_boot_plan(&bridge_ranges, plan, &initial_leases) {
        Ok(coordinator) => {
            println!(
                "[pci-manager] hotplug coordinator ready bridges={} active_leases={} reserved_bars={}",
                bridge_ranges.len(),
                coordinator.active_lease_count(),
                coordinator.active_resource_count()
            );
            authority.hotplug_coordinator = Some(coordinator);
        }
        Err(error) => println!(
            "[pci-manager] hotplug coordinator unavailable; insertion fail-closed: {:?}",
            error
        ),
    }
}

struct StackLabel {
    buf: [u8; 96],
    len: usize,
}

impl StackLabel {
    const fn new() -> Self {
        Self {
            buf: [0u8; 96],
            len: 0,
        }
    }

    fn as_bytes(&self) -> &[u8] {
        &self.buf[..self.len]
    }
}

impl core::fmt::Write for StackLabel {
    fn write_str(&mut self, s: &str) -> core::fmt::Result {
        let bytes = s.as_bytes();
        let avail = self.buf.len().saturating_sub(self.len);
        if bytes.len() > avail {
            return Err(core::fmt::Error);
        }
        self.buf[self.len..self.len + bytes.len()].copy_from_slice(bytes);
        self.len += bytes.len();
        Ok(())
    }
}

fn mint_ro_metadata_vmo(payload: &[u8]) -> Option<Handle> {
    let vmo = Vmo::create(payload.len() as u64).ok()?;
    if vmo.write(0, payload) != Ok(payload.len()) {
        return None;
    }
    let ro = vmo
        .duplicate(rights::READ | rights::DUPLICATE | rights::TRANSFER)
        .ok()?;
    Some(ro.into_handle())
}

#[derive(Clone, Copy, Default)]
struct VirtioPciCapRegion {
    present: bool,
    bar: u8,
    offset: u32,
    length: u32,
    notify_multiplier: u32,
}

/// Bring `address` to D0 if firmware left it in a low-power state.
///
/// A device left in D3hot answers all-ones on its BAR, which looks exactly
/// like a dead controller: BAR sizing reports a malformed mask and every
/// register reads `0xFFFF_FFFF`. QEMU always hands devices over in D0, so this
/// only ever bites on real hardware. Returns `true` when a transition was
/// attempted and verified.
fn ensure_device_in_d0(
    address: PciAddress,
    capabilities: &[huesos_pci::capability::ConventionalCapability],
    transport: &mut ReadWriteTransport<'_>,
    max_config_bytes: u16,
    current_command: u16,
) -> bool {
    let Some(cap) = capabilities
        .iter()
        .find(|c| c.id == driver_binding::PCI_CAP_ID_PM)
    else {
        return false;
    };
    let csr_offset = u16::from(cap.offset) + 4;
    let Some(pmcsr) = transport.read_width(address, csr_offset, ConfigWidth::Word) else {
        return false;
    };
    if !driver_binding::pmcsr_needs_d0(pmcsr) {
        return false;
    }
    println!(
        "[pci-manager] obs i0-pm bdf={:02x}:{:02x}.{} pmcsr=0x{:04x} state={} status=d3hot-to-d0",
        address.bus(),
        address.device(),
        address.function(),
        pmcsr,
        pmcsr & driver_binding::PMCSR_POWER_STATE_MASK
    );
    let writes = driver_binding::plan_power_state_transition(
        address,
        capabilities,
        current_command,
        Some(pmcsr),
    );
    for write in &writes {
        let mut w = *write;
        w.max_config_bytes = max_config_bytes;
        let _ = write_policy::execute_checked_write(transport, &w);
    }
    // Give the device the time a real one needs to come out of D3hot before
    // the first BAR access; without this the very next read still returns
    // all-ones on slower parts.
    libcanvas::system::sleep_ms(10);
    true
}

fn parse_virtio_modern_caps(
    cfg: &[u8; 256],
    caps: &[huesos_pci::capability::ConventionalCapability],
) -> Option<(
    VirtioPciCapRegion,
    VirtioPciCapRegion,
    VirtioPciCapRegion,
    VirtioPciCapRegion,
)> {
    let mut common = VirtioPciCapRegion::default();
    let mut notify = VirtioPciCapRegion::default();
    let mut isr = VirtioPciCapRegion::default();
    let mut device = VirtioPciCapRegion::default();

    for cap in caps {
        if cap.id != 0x09 {
            continue;
        }
        let off = usize::from(cap.offset);
        if off + 16 > cfg.len() {
            continue;
        }
        let cap_len = usize::from(cfg[off + 2]);
        if cap_len < 16 || off + cap_len > cfg.len() {
            continue;
        }
        let cfg_type = cfg[off + 3];
        let bar = cfg[off + 4];
        if bar >= 6 {
            continue;
        }
        let region_off =
            u32::from_le_bytes([cfg[off + 8], cfg[off + 9], cfg[off + 10], cfg[off + 11]]);
        let region_len =
            u32::from_le_bytes([cfg[off + 12], cfg[off + 13], cfg[off + 14], cfg[off + 15]]);
        if region_len == 0 {
            continue;
        }
        match cfg_type {
            1 if !common.present => {
                common = VirtioPciCapRegion {
                    present: true,
                    bar,
                    offset: region_off,
                    length: region_len,
                    notify_multiplier: 0,
                };
            }
            2 if !notify.present && cap_len >= 20 => {
                let Some(mult_bytes) = cfg.get(off + 16..off + 20) else {
                    continue;
                };
                let mult = u32::from_le_bytes([
                    mult_bytes[0],
                    mult_bytes[1],
                    mult_bytes[2],
                    mult_bytes[3],
                ]);
                notify = VirtioPciCapRegion {
                    present: true,
                    bar,
                    offset: region_off,
                    length: region_len,
                    notify_multiplier: mult,
                };
            }
            3 if !isr.present => {
                isr = VirtioPciCapRegion {
                    present: true,
                    bar,
                    offset: region_off,
                    length: region_len,
                    notify_multiplier: 0,
                };
            }
            4 if !device.present => {
                device = VirtioPciCapRegion {
                    present: true,
                    bar,
                    offset: region_off,
                    length: region_len,
                    notify_multiplier: 0,
                };
            }
            _ => {}
        }
    }

    if common.present && notify.present && isr.present && device.present {
        Some((common, notify, isr, device))
    } else {
        None
    }
}

/// Send `handle` to DriverManager, retrying while the peer's bounded
/// inbox is full (`ShouldWait`). A dropped lease handoff strands the
/// whole driver chain with no error on either side — `bind=6` here,
/// no lease there — so the critical writes must not ignore the result.
fn write_handle_reliable(
    bootstrap: &Channel,
    label: &[u8],
    mut handle: Handle,
) -> Result<(), (ErrorCode, Handle)> {
    let mut attempts = 0u32;
    loop {
        match bootstrap.write_handle(label, handle) {
            Ok(()) => return Ok(()),
            Err((ErrorCode::ShouldWait, returned)) if attempts < 10_000 => {
                attempts += 1;
                handle = returned;
                libcanvas::process::yield_now();
            }
            Err(error) => return Err(error),
        }
    }
}

fn run_driver_binding_and_handoff(
    bootstrap: &Channel,
    authority: &mut ConfigAuthority,
    manager_generation: u64,
) {
    let Some(inv) = authority.inventory.last_good() else {
        return;
    };
    let Some(plan) = authority.resource_plan.as_ref() else {
        return;
    };
    let Some(validation) = authority.live_validation.as_ref() else {
        return;
    };
    let Some(roots) = authority.roots.as_ref() else {
        return;
    };

    #[allow(unused_mut)] // mutated only by the win64-smoke push below
    let mut manifests: Vec<DriverManifestSpec> = alloc::vec![
        DriverManifestSpec {
            driver_name: "nvme-host",
            match_rule: DeviceMatchRule {
                vendor_id: None,
                device_id: None,
                subsystem_vendor_id: None,
                subsystem_id: None,
                revision_id: None,
                class: Some(ClassMatch {
                    base: 0x01,
                    sub: 0x08,
                    prog_if: Some(0x02),
                }),
                required_capability_id: None,
            },
            relocation: RelocationClass::Fixed,
            irq_preference: IrqPreference::MsixThenMsiThenIntx,
            max_vectors: 16,
            allow_polling_fallback: true,
        },
        DriverManifestSpec {
            driver_name: "ahci-host",
            match_rule: DeviceMatchRule {
                vendor_id: None,
                device_id: None,
                subsystem_vendor_id: None,
                subsystem_id: None,
                revision_id: None,
                class: Some(ClassMatch {
                    base: 0x01,
                    sub: 0x06,
                    prog_if: Some(0x01),
                }),
                required_capability_id: None,
            },
            relocation: RelocationClass::Fixed,
            irq_preference: IrqPreference::MsiThenIntx,
            max_vectors: 1,
            allow_polling_fallback: false,
        },
        DriverManifestSpec {
            driver_name: "net-service",
            match_rule: DeviceMatchRule {
                vendor_id: Some(0x1AF4),
                device_id: Some(0x1000),
                subsystem_vendor_id: None,
                subsystem_id: None,
                revision_id: None,
                class: None,
                required_capability_id: None,
            },
            relocation: RelocationClass::Fixed,
            irq_preference: IrqPreference::IntxOnly,
            max_vectors: 1,
            allow_polling_fallback: true,
        },
        DriverManifestSpec {
            driver_name: "net-service",
            match_rule: DeviceMatchRule {
                vendor_id: Some(0x1AF4),
                device_id: Some(0x1041),
                subsystem_vendor_id: None,
                subsystem_id: None,
                revision_id: None,
                class: None,
                required_capability_id: None,
            },
            relocation: RelocationClass::Fixed,
            irq_preference: IrqPreference::IntxOnly,
            max_vectors: 1,
            allow_polling_fallback: true,
        },
        DriverManifestSpec {
            driver_name: "driver-host-eth",
            match_rule: DeviceMatchRule {
                vendor_id: None,
                device_id: None,
                subsystem_vendor_id: None,
                subsystem_id: None,
                revision_id: None,
                class: Some(ClassMatch {
                    base: 0x02,
                    sub: 0x00,
                    prog_if: None,
                }),
                required_capability_id: None,
            },
            relocation: RelocationClass::Fixed,
            irq_preference: IrqPreference::MsiThenIntx,
            max_vectors: 1,
            allow_polling_fallback: true,
        },
        DriverManifestSpec {
            driver_name: "wlan-service",
            match_rule: DeviceMatchRule {
                vendor_id: Some(0x10EC),
                device_id: Some(0xC821),
                subsystem_vendor_id: None,
                subsystem_id: None,
                revision_id: None,
                class: None,
                required_capability_id: None,
            },
            relocation: RelocationClass::Fixed,
            irq_preference: IrqPreference::MsiThenIntx,
            max_vectors: 1,
            allow_polling_fallback: true,
        },
        DriverManifestSpec {
            driver_name: "wlan-service",
            match_rule: DeviceMatchRule {
                vendor_id: None,
                device_id: None,
                subsystem_vendor_id: None,
                subsystem_id: None,
                revision_id: None,
                class: Some(ClassMatch {
                    base: 0x02,
                    sub: 0x80,
                    prog_if: None,
                }),
                required_capability_id: None,
            },
            relocation: RelocationClass::Fixed,
            irq_preference: IrqPreference::MsiThenIntx,
            max_vectors: 1,
            allow_polling_fallback: true,
        },
        DriverManifestSpec {
            driver_name: "driver-host-xhci",
            match_rule: DeviceMatchRule {
                vendor_id: None,
                device_id: None,
                subsystem_vendor_id: None,
                subsystem_id: None,
                revision_id: None,
                class: Some(ClassMatch {
                    base: 0x0C,
                    sub: 0x03,
                    prog_if: Some(0x30),
                }),
                required_capability_id: None,
            },
            relocation: RelocationClass::Fixed,
            irq_preference: IrqPreference::MsixThenMsiThenIntx,
            max_vectors: 1,
            allow_polling_fallback: true,
        },
        DriverManifestSpec {
            driver_name: "driver-host-snd",
            match_rule: DeviceMatchRule {
                vendor_id: Some(0x1AF4),
                device_id: Some(0x1059),
                subsystem_vendor_id: None,
                subsystem_id: None,
                revision_id: None,
                class: None,
                required_capability_id: None,
            },
            relocation: RelocationClass::Fixed,
            irq_preference: IrqPreference::IntxOnly,
            max_vectors: 1,
            allow_polling_fallback: true,
        },
        DriverManifestSpec {
            driver_name: "driver-host-snd",
            match_rule: DeviceMatchRule {
                vendor_id: Some(0x1AF4),
                device_id: Some(0x1018),
                subsystem_vendor_id: None,
                subsystem_id: None,
                revision_id: None,
                class: None,
                required_capability_id: None,
            },
            relocation: RelocationClass::Fixed,
            irq_preference: IrqPreference::IntxOnly,
            max_vectors: 1,
            allow_polling_fallback: true,
        },
    ];
    // Dedicated win64-host smoke device (QEMU adds an e1000e only under
    // HUESOS_WIN64_SMOKE=1): exact vendor/device match (score 200)
    // outscores the eth class-only match (score 20) for this NIC, but
    // only in win64-smoke builds — generic boots keep eth's claim.
    #[cfg(feature = "win64-smoke")]
    manifests.push(DriverManifestSpec {
        driver_name: "driver-host-win64",
        match_rule: DeviceMatchRule {
            vendor_id: Some(0x8086),
            device_id: Some(0x10D3),
            subsystem_vendor_id: None,
            subsystem_id: None,
            revision_id: None,
            class: None,
            required_capability_id: None,
        },
        relocation: RelocationClass::Fixed,
        irq_preference: IrqPreference::IntxOnly,
        max_vectors: 1,
        allow_polling_fallback: true,
    });

    let mut transport = ReadWriteTransport {
        windows: &authority.windows,
        windows_len: authority.windows_len,
        writable: authority.writable,
        #[cfg(feature = "force-legacy")]
        legacy_ioport: authority.legacy_ioport.as_ref(),
    };
    let mut bound_count = 0u32;
    let mut xhci_handed_off_count = 0usize;
    let mut eth_handed_off = false;
    let mut win64_handed_off = false;
    let mut meta_updates: Vec<(
        PciAddress,
        pci_inventory::InventoryIrqMode,
        u16,
        pci_inventory::InventoryRelocationClass,
    )> = Vec::new();

    for lease in &authority.leases {
        let Some(node) = inv
            .snapshot
            .nodes()
            .iter()
            .find(|n| n.function.address == lease.address)
        else {
            continue;
        };

        let mut cfg = [0u8; 256];
        for dword_idx in 0..64usize {
            let off = (dword_idx * 4) as u16;
            let val = transport
                .read_width(lease.address, off, ConfigWidth::Dword)
                .unwrap_or(0xFFFF_FFFF);
            let bytes = val.to_le_bytes();
            cfg[dword_idx * 4..dword_idx * 4 + 4].copy_from_slice(&bytes);
        }

        let revision_id = cfg[0x08];
        let header_type = cfg[0x0E] & 0x7F;
        let (subsystem_vendor_id, subsystem_id) = if header_type == 0 {
            (
                u16::from_le_bytes([cfg[0x2C], cfg[0x2D]]),
                u16::from_le_bytes([cfg[0x2E], cfg[0x2F]]),
            )
        } else {
            (0, 0)
        };
        let interrupt_pin = cfg[0x3D];
        let current_command = u16::from_le_bytes([cfg[0x04], cfg[0x05]]);
        let caps = capability::parse_conventional(&cfg).unwrap_or_default();

        // Firmware should leave a boot device in D0, and QEMU always does.
        // Laptops sometimes do not: a function left in D3hot answers all-ones
        // on its BAR, which the rest of this path can only describe as a dead
        // controller. Move it back to D0 before anything reads a BAR.
        let max_config_bytes = if cfg!(feature = "force-legacy") {
            CONVENTIONAL_CONFIG_BYTES
        } else {
            ENHANCED_CONFIG_BYTES
        };
        let _ = ensure_device_in_d0(
            lease.address,
            &caps,
            &mut transport,
            max_config_bytes,
            current_command,
        );

        let ident = FunctionIdentity {
            function: node.function,
            revision_id,
            subsystem_vendor_id,
            subsystem_id,
            interrupt_pin,
            capabilities: &caps,
        };

        let Ok(dev_id) = DeviceId::try_new(lease.device_id) else {
            continue;
        };
        let Ok(gen_id) = LeaseGeneration::try_new(lease.generation) else {
            continue;
        };
        let active_dma_isolation = match authority.iommu.as_ref().map(|s| s.active_mode) {
            Some(pci_iommu::IommuMode::Isolated) => {
                DmaIsolation::IommuDomain(lease.device_id.max(1))
            }
            _ => DmaIsolation::Trusted,
        };
        let effective_reloc = rebalance::effective_relocation_class(
            node.function.class_code,
            Some(RelocationClass::Fixed),
        );
        let Ok(mut policy) = DeviceLeasePolicy::try_new(
            dev_id,
            gen_id,
            lease.address,
            effective_reloc,
            active_dma_isolation,
        ) else {
            continue;
        };
        let _ = policy.apply(gen_id, LeaseEvent::Configure);

        let decision = match driver_binding::match_driver(&ident, &policy, gen_id, &manifests) {
            Ok(d) => d,
            Err(_) => continue,
        };

        let fc = node.function.class_code;
        match decision {
            BindingDecision::Unbound => {
                println!(
                    "[pci-manager] obs h3-bind bdf={:02x}:{:02x}.{} vendor=0x{:04x} device=0x{:04x} class={:02x}:{:02x}:{:02x} decision=unbound",
                    lease.address.bus(),
                    lease.address.device(),
                    lease.address.function(),
                    node.function.vendor_id,
                    node.function.device_id,
                    fc.class,
                    fc.subclass,
                    fc.prog_if
                );
                if fc.class == 0x01 && fc.subclass == 0x08 {
                    authority.bind_code = 1;
                }
            }
            BindingDecision::Matched {
                manifest_index,
                score,
            } => {
                let manifest = &manifests[manifest_index];
                if manifest.driver_name == "nvme-host" && authority.storage_off {
                    println!(
                        "[pci-manager] obs h3-bind bdf={:02x}:{:02x}.{} vendor=0x{:04x} device=0x{:04x} class={:02x}:{:02x}:{:02x} decision=unbound reason=storage-off",
                        lease.address.bus(),
                        lease.address.device(),
                        lease.address.function(),
                        node.function.vendor_id,
                        node.function.device_id,
                        fc.class,
                        fc.subclass,
                        fc.prog_if
                    );
                    authority.bind_code = 7;
                    continue;
                }
                bound_count = bound_count.saturating_add(1);
                println!(
                    "[pci-manager] obs h3-bind bdf={:02x}:{:02x}.{} vendor=0x{:04x} device=0x{:04x} class={:02x}:{:02x}:{:02x} decision=matched driver={} score={}",
                    lease.address.bus(),
                    lease.address.device(),
                    lease.address.function(),
                    node.function.vendor_id,
                    node.function.device_id,
                    fc.class,
                    fc.subclass,
                    fc.prog_if,
                    manifest.driver_name,
                    score
                );

                let mut msix_info: Option<MsixCapabilityInfo> = None;
                let mut msi_info: Option<MsiCapabilityInfo> = None;
                for &cap in &caps {
                    if cap.id == driver_binding::PCI_CAP_ID_MSIX && msix_info.is_none() {
                        msix_info = driver_binding::decode_msix_capability(
                            &mut transport,
                            lease.address,
                            cap,
                        );
                    } else if cap.id == driver_binding::PCI_CAP_ID_MSI && msi_info.is_none() {
                        msi_info = driver_binding::decode_msi_capability(
                            &mut transport,
                            lease.address,
                            cap,
                        );
                    }
                }

                let prt_info = if interrupt_pin > 0 {
                    bar_sizing::root_id_of(&inv.snapshot, lease.address).and_then(|root_id| {
                        let root_idx = roots.roots[..roots.root_count]
                            .iter()
                            .position(|r| r.root_id == root_id)?;
                        roots
                            .root_prt(root_idx)
                            .iter()
                            .find(|e| {
                                e.device == lease.address.device() && e.pin == interrupt_pin - 1
                            })
                            .map(|e| PrtRouteInfo {
                                gsi: e.gsi,
                                triggering: e.triggering,
                                polarity: e.polarity,
                            })
                    })
                } else {
                    None
                };

                // Vector windows come from the ABI allocator, which is the
                // only place that knows the window the IDT really installs
                // (0xD0..=0xE7, `huesos_abi::msi_vectors`). The old code here
                // was an unconditional `fetch_add` over a `0xD0` atomic with
                // an `available_vectors` of 8/16 per device: the second
                // device was handed 0xE8.. and died in
                // `Interrupt::create_from_resource` on real hardware, before
                // it ever reached the polling fallback. Whether that hits
                // NVMe, xHCI or the NIC depended purely on BDF order.
                let want_vectors: u32 =
                    if matches!(manifest.irq_preference, IrqPreference::IntxOnly) {
                        0
                    } else {
                        u32::from(manifest.max_vectors)
                            .min(huesos_abi::msi_vectors::PCI_MSI_MAX_VECTORS_PER_DEVICE)
                    };
                let (next_base_vector, available_vectors) = if want_vectors == 0 {
                    (huesos_abi::msi_vectors::PCI_MSI_VECTOR_BASE, 0)
                } else {
                    match IRQ_VECTOR_WINDOW.allocate(want_vectors) {
                        Some((base, count)) => (base, count as u16),
                        None => {
                            // Exhausted: plan with zero vectors so the planner
                            // lands on INTx/polling instead of minting a vector
                            // the kernel cannot deliver.
                            println!(
                                "[pci-manager] obs i1-irq bdf={:02x}:{:02x}.{} status=vector-window-exhausted fallback=polling",
                                lease.address.bus(),
                                lease.address.device(),
                                lease.address.function()
                            );
                            (huesos_abi::msi_vectors::PCI_MSI_VECTOR_BASE, 0)
                        }
                    }
                };
                let first_ctx = InterruptAllocatorContext {
                    destination_apic_id: local_apic_id(),
                    // Interrupt remapping is reported as inactive until the
                    // IR unit is actually initialised; the destination above
                    // is a physical APIC ID, which is what an unremapped MSI
                    // data field carries.
                    interrupt_remapping_active: matches!(
                        authority.iommu.as_ref().map(|s| s.active_mode),
                        Some(pci_iommu::IommuMode::Isolated)
                    ),
                    available_vectors,
                    next_base_vector,
                    remap_handle: None,
                };
                let mut irq_plan = match driver_binding::plan_interrupt_transaction(
                    lease.address,
                    &policy,
                    gen_id,
                    manifest,
                    plan,
                    msix_info,
                    msi_info,
                    prt_info,
                    first_ctx,
                    current_command,
                ) {
                    Ok(planned) => planned,
                    Err(err) => {
                        println!(
                            "[pci-manager] obs i1-irq bdf={:02x}:{:02x}.{} status=plan-failed err={err:?}",
                            lease.address.bus(),
                            lease.address.device(),
                            lease.address.function()
                        );
                        if manifest.driver_name == "nvme-host" {
                            authority.bind_code = 2;
                        }
                        continue;
                    }
                };
                // N.3: if IR is active and we landed on MSI/MSIX, try to allocate contiguous IR handle(s)
                // and re-plan in Remapped Format (Addr bit4=1, Data=subhandle).
                if first_ctx.interrupt_remapping_active {
                    let wants_remap = matches!(
                        irq_plan.mode,
                        driver_binding::InterruptMode::Msi { .. }
                            | driver_binding::InterruptMode::Msix { .. }
                    );
                    if wants_remap {
                        let (base_vec, vec_cnt) = match irq_plan.mode {
                            driver_binding::InterruptMode::Msi {
                                base_vector,
                                vector_count,
                                ..
                            } => (base_vector, vector_count),
                            driver_binding::InterruptMode::Msix {
                                base_vector,
                                vector_count,
                                ..
                            } => (base_vector, vector_count),
                            _ => (0, 0),
                        };
                        if vec_cnt > 0 {
                            if let Some(packed) = pack_pci_address(
                                lease.address.segment(),
                                lease.address.bus(),
                                lease.address.device(),
                                lease.address.function(),
                            ) {
                                match libcanvas::device_lease::system_iommu_alloc_ir(
                                    &lease.handle,
                                    packed,
                                    lease.generation,
                                    base_vec,
                                    vec_cnt,
                                    local_apic_id(),
                                ) {
                                    Ok(handle) => {
                                        let second_ctx = InterruptAllocatorContext {
                                            remap_handle: Some(handle),
                                            ..first_ctx
                                        };
                                        if let Ok(second_plan) =
                                            driver_binding::plan_interrupt_transaction(
                                                lease.address,
                                                &policy,
                                                gen_id,
                                                manifest,
                                                plan,
                                                msix_info,
                                                msi_info,
                                                prt_info,
                                                second_ctx,
                                                current_command,
                                            )
                                        {
                                            println!(
                                                "[pci-manager] obs i1-ir bdf={:02x}:{:02x}.{} vectors={} base_vec=0x{:x} handle={} status=remapped",
                                                lease.address.bus(),
                                                lease.address.device(),
                                                lease.address.function(),
                                                vec_cnt,
                                                base_vec,
                                                handle
                                            );
                                            irq_plan = second_plan;
                                        }
                                    }
                                    Err(e) => {
                                        println!(
                                            "[pci-manager] obs i1-ir bdf={:02x}:{:02x}.{} status=alloc-failed err={:?} fallback=compat",
                                            lease.address.bus(),
                                            lease.address.device(),
                                            lease.address.function(),
                                            e
                                        );
                                    }
                                }
                            }
                        }
                    }
                }

                let all_writes_valid = irq_plan
                    .writes
                    .iter()
                    .all(|w| write_policy::validate_write_request(w).is_ok());
                let isolation_str = match policy.dma_isolation() {
                    DmaIsolation::Trusted => "Trusted",
                    DmaIsolation::IommuDomain(_) => "IommuDomain",
                };

                if manifest.driver_name == "nvme-host" {
                    let bar0 = plan
                        .find(lease.address, ResourceRegister::Bar(0))
                        .filter(|r| r.class != ResourceClass::Io && r.len >= 0x2000);
                    let Some(bar0) = bar0 else {
                        println!(
                            "[pci-manager] obs j2-nvme bdf={:02x}:{:02x}.{} status=missing-bar0",
                            lease.address.bus(),
                            lease.address.device(),
                            lease.address.function()
                        );
                        authority.bind_code = 3;
                        continue;
                    };
                    let bar0_base = bar0.cpu_base;
                    let bar0_len = bar0.len;
                    let mmio_result = libcanvas::device_lease::mint_resource(
                        &lease.handle,
                        ResourceKindAbi::Mmio,
                        lease.generation,
                        bar0_base,
                        bar0_len,
                        true,
                    );
                    let mmio_handle = match mmio_result {
                        Ok(handle) => handle,
                        Err(error) => {
                            println!(
                            "[pci-manager] obs j2-nvme bdf={:02x}:{:02x}.{} status=mmio-mint-failed bar0={bar0_base:#x}+{bar0_len:#x} error={}",
                            lease.address.bus(),
                            lease.address.device(),
                            lease.address.function(),
                            error.as_str()
                        );
                            authority.bind_code = 4;
                            continue;
                        }
                    };

                    let max_config_bytes = if cfg!(feature = "force-legacy") {
                        CONVENTIONAL_CONFIG_BYTES
                    } else {
                        ENHANCED_CONFIG_BYTES
                    };
                    enable_ancestor_bridges(
                        &inv.snapshot,
                        lease.address,
                        &mut transport,
                        max_config_bytes,
                    );
                    let mut nvme_programmed = true;
                    let (irq_base, irq_len, irq_excl, mode_str) = match irq_plan.mode {
                        InterruptMode::Msix {
                            vector_count,
                            base_vector,
                            table_bir: 0,
                            table_offset,
                        } => {
                            let cmd_req = WriteRequest {
                                address: lease.address,
                                header_kind: HeaderKind::Type0Endpoint,
                                class: WriteClass::CommandControl,
                                offset: OFFSET_COMMAND,
                                width: ConfigWidth::Word,
                                max_config_bytes,
                                // Bus master + memory/IO decode must be
                                // live; INTx_DISABLE must be *clear* so the
                                // MSI/MSI-X transaction below (or the INTx
                                // fallback) can actually deliver. The old
                                // `| 0x0406` set INTx_DISABLE on every handoff,
                                // so real devices completed commands into the
                                // CQ but never raised an interrupt.
                                value: (u32::from(current_command)
                                    | u32::from(pci_inventory::COMMAND_DECODE_BITS))
                                    & !u32::from(pci_inventory::COMMAND_INTX_DISABLE),
                                write_mask: u32::from(pci_inventory::COMMAND_DECODE_BITS)
                                    | u32::from(pci_inventory::COMMAND_INTX_DISABLE),
                                expected_readback_mask: u32::from(
                                    pci_inventory::COMMAND_DECODE_BITS,
                                ),
                                allowlist_entry: None,
                            };
                            let _ = write_policy::execute_checked_write(&mut transport, &cmd_req);
                            if let Some(msix) = msix_info {
                                let cap_off = u16::from(msix.cap_offset) + 2;
                                let mask_req = WriteRequest {
                                    address: lease.address,
                                    header_kind: HeaderKind::Type0Endpoint,
                                    class: WriteClass::CapabilityControl,
                                    offset: cap_off,
                                    width: ConfigWidth::Word,
                                    max_config_bytes,
                                    value: 0xC000,
                                    write_mask: 0xC000,
                                    expected_readback_mask: 0xC000,
                                    allowlist_entry: None,
                                };
                                let _ =
                                    write_policy::execute_checked_write(&mut transport, &mask_req);

                                let page_off = u64::from(table_offset) & !0xFFF;
                                let in_page = u64::from(table_offset) - page_off;
                                let table_end =
                                    u64::from(table_offset) + u64::from(vector_count) * 16;
                                let map_len = ((table_end - page_off) + 0xFFF) & !0xFFF;
                                if libcanvas::resource::map_self(
                                    &mmio_handle,
                                    page_off,
                                    MSIX_TEMP_VA_BASE,
                                    map_len,
                                    vmar_flags::READ
                                        | vmar_flags::WRITE
                                        | vmar_flags::USER
                                        | vmar_flags::SPECIFIC,
                                )
                                .is_ok()
                                {
                                    for idx in 0..u64::from(vector_count) {
                                        let entry = MSIX_TEMP_VA_BASE + in_page + idx * 16;
                                        libcanvas::channel::mmio_store::<u32>(entry + 12, 1);
                                        libcanvas::channel::mmio_store::<u32>(entry, 0xFEE0_0000);
                                        libcanvas::channel::mmio_store::<u32>(entry + 4, 0);
                                        libcanvas::channel::mmio_store::<u32>(
                                            entry + 8,
                                            base_vector + idx as u32,
                                        );
                                        libcanvas::channel::mmio_store::<u32>(entry + 12, 0);
                                    }
                                    let _ = libcanvas::resource::unmap_self(
                                        &mmio_handle,
                                        MSIX_TEMP_VA_BASE,
                                        map_len,
                                    );
                                    let unmask_req = WriteRequest {
                                        value: 0x8000,
                                        ..mask_req
                                    };
                                    let _ = write_policy::execute_checked_write(
                                        &mut transport,
                                        &unmask_req,
                                    );
                                } else {
                                    nvme_programmed = false;
                                }
                            }
                            (
                                u64::from(base_vector),
                                u64::from(vector_count),
                                true,
                                "msix",
                            )
                        }
                        InterruptMode::Msi {
                            vector_count,
                            base_vector,
                            ..
                        } => {
                            for req in &irq_plan.writes {
                                let mut w = *req;
                                w.max_config_bytes = max_config_bytes;
                                if write_policy::execute_checked_write(&mut transport, &w).is_err()
                                {
                                    nvme_programmed = false;
                                }
                            }
                            let cmd_req = WriteRequest {
                                address: lease.address,
                                header_kind: HeaderKind::Type0Endpoint,
                                class: WriteClass::CommandControl,
                                offset: OFFSET_COMMAND,
                                width: ConfigWidth::Word,
                                max_config_bytes,
                                // Bus master + memory/IO decode must be
                                // live; INTx_DISABLE must be *clear* so the
                                // MSI/MSI-X transaction below (or the INTx
                                // fallback) can actually deliver. The old
                                // `| 0x0406` set INTx_DISABLE on every handoff,
                                // so real devices completed commands into the
                                // CQ but never raised an interrupt.
                                value: (u32::from(current_command)
                                    | u32::from(pci_inventory::COMMAND_DECODE_BITS))
                                    & !u32::from(pci_inventory::COMMAND_INTX_DISABLE),
                                write_mask: u32::from(pci_inventory::COMMAND_DECODE_BITS)
                                    | u32::from(pci_inventory::COMMAND_INTX_DISABLE),
                                expected_readback_mask: u32::from(
                                    pci_inventory::COMMAND_DECODE_BITS,
                                ),
                                allowlist_entry: None,
                            };
                            let _ = write_policy::execute_checked_write(&mut transport, &cmd_req);
                            (u64::from(base_vector), u64::from(vector_count), true, "msi")
                        }
                        InterruptMode::Intx { gsi, .. } => {
                            let cmd_req = WriteRequest {
                                address: lease.address,
                                header_kind: HeaderKind::Type0Endpoint,
                                class: WriteClass::CommandControl,
                                offset: OFFSET_COMMAND,
                                width: ConfigWidth::Word,
                                max_config_bytes,
                                // INTx delivery needs decode live and
                                // INTx_DISABLE cleared; the readback mask must
                                // not include bit 10 or the transaction rolls
                                // itself back (it used to).
                                value: (u32::from(current_command)
                                    | u32::from(pci_inventory::COMMAND_DECODE_BITS))
                                    & !u32::from(pci_inventory::COMMAND_INTX_DISABLE),
                                write_mask: u32::from(pci_inventory::COMMAND_DECODE_BITS)
                                    | u32::from(pci_inventory::COMMAND_INTX_DISABLE),
                                expected_readback_mask: u32::from(
                                    pci_inventory::COMMAND_DECODE_BITS,
                                ),
                                allowlist_entry: None,
                            };
                            let _ = write_policy::execute_checked_write(&mut transport, &cmd_req);
                            (u64::from(gsi), 1, false, "intx")
                        }
                        InterruptMode::Polling | InterruptMode::Msix { .. } => {
                            let cmd_req = WriteRequest {
                                address: lease.address,
                                header_kind: HeaderKind::Type0Endpoint,
                                class: WriteClass::CommandControl,
                                offset: OFFSET_COMMAND,
                                width: ConfigWidth::Word,
                                max_config_bytes,
                                // Bus master + memory/IO decode must be
                                // live; INTx_DISABLE must be *clear* so the
                                // MSI/MSI-X transaction below (or the INTx
                                // fallback) can actually deliver. The old
                                // `| 0x0406` set INTx_DISABLE on every handoff,
                                // so real devices completed commands into the
                                // CQ but never raised an interrupt.
                                value: (u32::from(current_command)
                                    | u32::from(pci_inventory::COMMAND_DECODE_BITS))
                                    & !u32::from(pci_inventory::COMMAND_INTX_DISABLE),
                                write_mask: u32::from(pci_inventory::COMMAND_DECODE_BITS)
                                    | u32::from(pci_inventory::COMMAND_INTX_DISABLE),
                                expected_readback_mask: u32::from(
                                    pci_inventory::COMMAND_DECODE_BITS,
                                ),
                                allowlist_entry: None,
                            };
                            let _ = write_policy::execute_checked_write(&mut transport, &cmd_req);
                            (0xFF, 1, false, "polling")
                        }
                    };

                    let Ok(irq_handle) = libcanvas::device_lease::mint_resource(
                        &lease.handle,
                        ResourceKindAbi::Irq,
                        lease.generation,
                        irq_base,
                        irq_len,
                        irq_excl,
                    ) else {
                        println!(
                            "[pci-manager] obs j2-nvme bdf={:02x}:{:02x}.{} status=irq-mint-failed",
                            lease.address.bus(),
                            lease.address.device(),
                            lease.address.function()
                        );
                        authority.bind_code = 5;
                        continue;
                    };

                    let mut ro_lease_mint_denied = false;
                    let mut handoff_ok = true;
                    if let Ok(ro_lease) = lease.handle.duplicate(rights::READ | rights::TRANSFER) {
                        ro_lease_mint_denied = matches!(
                            libcanvas::device_lease::mint_resource(
                                &ro_lease,
                                ResourceKindAbi::Mmio,
                                lease.generation,
                                0xFEE0_0000,
                                0x1000,
                                true,
                            ),
                            Err(ErrorCode::AccessDenied)
                        );
                        if let Err((error, _)) = write_handle_reliable(
                            bootstrap,
                            pci_manager::DEVICE_LEASE_NVME_RO_LABEL,
                            ro_lease,
                        ) {
                            handoff_ok = false;
                            println!(
                                "[pci-manager] obs j2-nvme bdf={:02x}:{:02x}.{} status=lease-ro-write-failed err={}",
                                lease.address.bus(),
                                lease.address.device(),
                                lease.address.function(),
                                error.as_str()
                            );
                        }
                    } else {
                        handoff_ok = false;
                        println!(
                            "[pci-manager] obs j2-nvme bdf={:02x}:{:02x}.{} status=lease-dup-failed",
                            lease.address.bus(),
                            lease.address.device(),
                            lease.address.function()
                        );
                    }
                    if let Ok(rw_lease) = lease
                        .handle
                        .duplicate(rights::READ | rights::WRITE | rights::TRANSFER)
                    {
                        if let Err((error, _)) = write_handle_reliable(
                            bootstrap,
                            pci_manager::DEVICE_LEASE_NVME_RW_LABEL,
                            rw_lease,
                        ) {
                            handoff_ok = false;
                            println!(
                                "[pci-manager] obs j2-nvme bdf={:02x}:{:02x}.{} status=lease-rw-write-failed err={}",
                                lease.address.bus(),
                                lease.address.device(),
                                lease.address.function(),
                                error.as_str()
                            );
                        }
                    }
                    let mut mmio_label = StackLabel::new();
                    let _ = write!(
                        mmio_label,
                        "resource:driver-host-nvme:mmio:{:#x}:{:#x}:excl",
                        bar0_base, bar0_len
                    );
                    let mut irq_label = StackLabel::new();
                    let _ = write!(
                        irq_label,
                        "resource:driver-host-nvme:irq:{:#x}:{:#x}:{}",
                        irq_base,
                        irq_len,
                        if irq_excl { "excl" } else { "shared" }
                    );
                    if let Err((error, _)) =
                        write_handle_reliable(bootstrap, mmio_label.as_bytes(), mmio_handle)
                    {
                        handoff_ok = false;
                        println!(
                            "[pci-manager] obs j2-nvme bdf={:02x}:{:02x}.{} status=mmio-label-write-failed err={}",
                            lease.address.bus(),
                            lease.address.device(),
                            lease.address.function(),
                            error.as_str()
                        );
                    }
                    if let Err((error, _)) =
                        write_handle_reliable(bootstrap, irq_label.as_bytes(), irq_handle)
                    {
                        handoff_ok = false;
                        println!(
                            "[pci-manager] obs j2-nvme bdf={:02x}:{:02x}.{} status=irq-label-write-failed err={}",
                            lease.address.bus(),
                            lease.address.device(),
                            lease.address.function(),
                            error.as_str()
                        );
                    }
                    // bind=6 means "the supervisor holds every capability
                    // this handoff promised"; a lost write reports bind=8
                    // instead of claiming success the other side cannot
                    // see.
                    if handoff_ok {
                        authority.bind_code = 6;
                    } else {
                        authority.bind_code = 8;
                    }

                    println!(
                        "[pci-manager] obs i1-irq bdf={:02x}:{:02x}.{} mode={} irq={} writes={} valid_b4={} minted=2 ro_lease_mint_denied={}",
                        lease.address.bus(),
                        lease.address.device(),
                        lease.address.function(),
                        mode_str,
                        irq_base,
                        irq_plan.writes.len(),
                        all_writes_valid && nvme_programmed,
                        ro_lease_mint_denied
                    );
                    println!(
                        "[pci-manager] obs i2-dma bdf={:02x}:{:02x}.{} isolation={}",
                        lease.address.bus(),
                        lease.address.device(),
                        lease.address.function(),
                        isolation_str
                    );
                    println!(
                        "[pci-manager] obs j2-nvme bdf={:02x}:{:02x}.{} bar0=0x{:x}+0x{:x} irq=0x{:x}+{} mode={} status=handed-off",
                        lease.address.bus(),
                        lease.address.device(),
                        lease.address.function(),
                        bar0_base,
                        bar0_len,
                        irq_base,
                        irq_len,
                        mode_str
                    );
                    if handoff_ok {
                        let inv_irq_mode = match irq_plan.mode {
                            InterruptMode::Msix { .. } => pci_inventory::InventoryIrqMode::Msix,
                            InterruptMode::Msi { .. } => pci_inventory::InventoryIrqMode::Msi,
                            InterruptMode::Intx { .. } => pci_inventory::InventoryIrqMode::Intx,
                            InterruptMode::Polling => pci_inventory::InventoryIrqMode::Polling,
                        };
                        meta_updates.push((
                            lease.address,
                            inv_irq_mode,
                            irq_base as u16,
                            pci_inventory::InventoryRelocationClass::Fixed,
                        ));
                        bound_count += 1;
                    }
                    continue;
                }

                if manifest.driver_name == "net-service" {
                    let max_config_bytes = if cfg!(feature = "force-legacy") {
                        CONVENTIONAL_CONFIG_BYTES
                    } else {
                        ENHANCED_CONFIG_BYTES
                    };
                    enable_ancestor_bridges(
                        &inv.snapshot,
                        lease.address,
                        &mut transport,
                        max_config_bytes,
                    );
                    let modern_caps = parse_virtio_modern_caps(&cfg, &caps);
                    let bar0_io = plan
                        .find(lease.address, ResourceRegister::Bar(0))
                        .filter(|r| r.class == ResourceClass::Io && r.len >= 0x20);

                    if modern_caps.is_some() || bar0_io.is_some() {
                        let cmd_bits: u32 = if bar0_io.is_some() {
                            u32::from(pci_inventory::COMMAND_DECODE_BITS) | 0x1
                        } else {
                            u32::from(pci_inventory::COMMAND_DECODE_BITS)
                        };
                        let cmd_req = WriteRequest {
                            address: lease.address,
                            header_kind: HeaderKind::Type0Endpoint,
                            class: WriteClass::CommandControl,
                            offset: OFFSET_COMMAND,
                            width: ConfigWidth::Word,
                            max_config_bytes,
                            // Decode live, INTx_DISABLE clear: VirtIO modern
                            // devices deliver their ISR over INTx/MSI, and the
                            // previous `| 0x0406` masked every interrupt.
                            value: (u32::from(current_command) | cmd_bits)
                                & !u32::from(pci_inventory::COMMAND_INTX_DISABLE),
                            write_mask: cmd_bits | u32::from(pci_inventory::COMMAND_INTX_DISABLE),
                            expected_readback_mask: cmd_bits,
                            allowlist_entry: None,
                        };
                        let cmd_ok =
                            write_policy::execute_checked_write(&mut transport, &cmd_req).is_ok();
                        let mut minted_any = false;

                        if let Some((common, notify, isr, dev_cfg)) = modern_caps {
                            let needed_bars = [common.bar, notify.bar, isr.bar, dev_cfg.bar];
                            let mut minted_bar_mask = 0u8;
                            let mut all_modern_bars_ok = true;
                            for &b_idx in &needed_bars {
                                if (minted_bar_mask & (1 << b_idx)) != 0 {
                                    continue;
                                }
                                let Some(bar_res) =
                                    plan.find(lease.address, ResourceRegister::Bar(b_idx))
                                else {
                                    all_modern_bars_ok = false;
                                    break;
                                };
                                if bar_res.class == ResourceClass::Io || bar_res.len == 0 {
                                    all_modern_bars_ok = false;
                                    break;
                                }
                                match libcanvas::device_lease::mint_resource(
                                    &lease.handle,
                                    ResourceKindAbi::Mmio,
                                    lease.generation,
                                    bar_res.cpu_base,
                                    bar_res.len,
                                    true,
                                ) {
                                    Ok(mmio_h) => {
                                        let mut label = StackLabel::new();
                                        let _ = write!(
                                            label,
                                            "resource:net-service:mmio:{:#x}:{:#x}:bar{}",
                                            bar_res.cpu_base, bar_res.len, b_idx
                                        );
                                        let _ = bootstrap.write_handle(label.as_bytes(), mmio_h);
                                        minted_bar_mask |= 1 << b_idx;
                                        minted_any = true;
                                    }
                                    Err(_) => {
                                        all_modern_bars_ok = false;
                                        break;
                                    }
                                }
                            }
                            if all_modern_bars_ok {
                                let mut meta = [0u8; 48];
                                meta[0..4].copy_from_slice(b"VT10");
                                meta[4] = common.bar;
                                meta[5] = notify.bar;
                                meta[6] = isr.bar;
                                meta[7] = dev_cfg.bar;
                                meta[8..12].copy_from_slice(&common.offset.to_le_bytes());
                                meta[12..16].copy_from_slice(&common.length.to_le_bytes());
                                meta[16..20].copy_from_slice(&notify.offset.to_le_bytes());
                                meta[20..24].copy_from_slice(&notify.length.to_le_bytes());
                                meta[24..28]
                                    .copy_from_slice(&notify.notify_multiplier.to_le_bytes());
                                meta[28..32].copy_from_slice(&isr.offset.to_le_bytes());
                                meta[32..36].copy_from_slice(&isr.length.to_le_bytes());
                                meta[36..40].copy_from_slice(&dev_cfg.offset.to_le_bytes());
                                meta[40..44].copy_from_slice(&dev_cfg.length.to_le_bytes());
                                let bdf_packed = pack_pci_address(
                                    lease.address.segment(),
                                    lease.address.bus(),
                                    lease.address.device(),
                                    lease.address.function(),
                                )
                                .unwrap_or(0)
                                    as u32;
                                meta[44..48].copy_from_slice(&bdf_packed.to_le_bytes());
                                if let Some(vmo_h) = mint_ro_metadata_vmo(&meta) {
                                    let mut label = StackLabel::new();
                                    let _ = write!(
                                        label,
                                        "resource:net-service:virtio1:{:#x}:48:ro",
                                        bdf_packed
                                    );
                                    let _ = bootstrap.write_handle(label.as_bytes(), vmo_h);
                                }
                            }
                        }

                        if let Some(bar0) = bar0_io {
                            let bar0_base = bar0.cpu_base;
                            let bar0_len = bar0.len;
                            if let Ok(io_handle) = libcanvas::device_lease::mint_resource(
                                &lease.handle,
                                ResourceKindAbi::IoPort,
                                lease.generation,
                                bar0_base,
                                bar0_len,
                                true,
                            ) {
                                let mut io_label = StackLabel::new();
                                let _ = write!(
                                    io_label,
                                    "resource:net-service:ioport:{:#x}:{:#x}:excl",
                                    bar0_base, bar0_len
                                );
                                let _ = bootstrap.write_handle(io_label.as_bytes(), io_handle);
                                minted_any = true;
                            }
                        }

                        if minted_any {
                            let mut ro_lease_mint_denied = false;
                            if let Ok(ro_lease) =
                                lease.handle.duplicate(rights::READ | rights::TRANSFER)
                            {
                                ro_lease_mint_denied = matches!(
                                    libcanvas::device_lease::mint_resource(
                                        &ro_lease,
                                        ResourceKindAbi::Mmio,
                                        lease.generation,
                                        0xFEE0_0000,
                                        0x1000,
                                        true,
                                    ),
                                    Err(ErrorCode::AccessDenied)
                                );
                                let _ = bootstrap
                                    .write_handle(pci_manager::DEVICE_LEASE_RO_LABEL, ro_lease);
                            }
                            if let Ok(rw_lease) = lease
                                .handle
                                .duplicate(rights::READ | rights::WRITE | rights::TRANSFER)
                            {
                                let _ = bootstrap
                                    .write_handle(pci_manager::DEVICE_LEASE_NET_RW_LABEL, rw_lease);
                            }
                            println!(
                                "[pci-manager] obs i1-irq bdf={:02x}:{:02x}.{} mode=polling irq=0 writes=1 valid_b4={} minted=1 ro_lease_mint_denied={}",
                                lease.address.bus(),
                                lease.address.device(),
                                lease.address.function(),
                                cmd_ok,
                                ro_lease_mint_denied
                            );
                            println!(
                                "[pci-manager] obs i2-dma bdf={:02x}:{:02x}.{} isolation={}",
                                lease.address.bus(),
                                lease.address.device(),
                                lease.address.function(),
                                isolation_str
                            );
                            println!(
                                "[pci-manager] obs virtio-net bdf={:02x}:{:02x}.{} modern={} legacy_io={} status=handed-off",
                                lease.address.bus(),
                                lease.address.device(),
                                lease.address.function(),
                                modern_caps.is_some(),
                                bar0_io.is_some()
                            );
                        }
                    }
                    continue;
                }

                if manifest.driver_name == "driver-host-snd" {
                    let max_config_bytes = if cfg!(feature = "force-legacy") {
                        CONVENTIONAL_CONFIG_BYTES
                    } else {
                        ENHANCED_CONFIG_BYTES
                    };
                    enable_ancestor_bridges(
                        &inv.snapshot,
                        lease.address,
                        &mut transport,
                        max_config_bytes,
                    );
                    let modern_caps = parse_virtio_modern_caps(&cfg, &caps);
                    if let Some((common, notify, isr, dev_cfg)) = modern_caps {
                        let cmd_bits: u32 = u32::from(pci_inventory::COMMAND_DECODE_BITS);
                        let cmd_req = WriteRequest {
                            address: lease.address,
                            header_kind: HeaderKind::Type0Endpoint,
                            class: WriteClass::CommandControl,
                            offset: OFFSET_COMMAND,
                            width: ConfigWidth::Word,
                            max_config_bytes,
                            value: (u32::from(current_command) | cmd_bits)
                                & !u32::from(pci_inventory::COMMAND_INTX_DISABLE),
                            write_mask: cmd_bits | u32::from(pci_inventory::COMMAND_INTX_DISABLE),
                            expected_readback_mask: cmd_bits,
                            allowlist_entry: None,
                        };
                        let cmd_ok =
                            write_policy::execute_checked_write(&mut transport, &cmd_req).is_ok();
                        let needed_bars = [common.bar, notify.bar, isr.bar, dev_cfg.bar];
                        let mut minted_bar_mask = 0u8;
                        let mut all_modern_bars_ok = true;
                        let mut minted_any = false;
                        for &b_idx in &needed_bars {
                            if b_idx == 0xFF || (minted_bar_mask & (1 << b_idx)) != 0 {
                                continue;
                            }
                            let Some(bar_res) =
                                plan.find(lease.address, ResourceRegister::Bar(b_idx))
                            else {
                                all_modern_bars_ok = false;
                                break;
                            };
                            if bar_res.class == ResourceClass::Io || bar_res.len == 0 {
                                all_modern_bars_ok = false;
                                break;
                            }
                            match libcanvas::device_lease::mint_resource(
                                &lease.handle,
                                ResourceKindAbi::Mmio,
                                lease.generation,
                                bar_res.cpu_base,
                                bar_res.len,
                                true,
                            ) {
                                Ok(mmio_h) => {
                                    let mut label = StackLabel::new();
                                    let _ = write!(
                                        label,
                                        "resource:driver-host-snd:mmio:{:#x}:{:#x}:bar{}",
                                        bar_res.cpu_base, bar_res.len, b_idx
                                    );
                                    let _ = bootstrap.write_handle(label.as_bytes(), mmio_h);
                                    minted_bar_mask |= 1 << b_idx;
                                    minted_any = true;
                                }
                                Err(_) => {
                                    all_modern_bars_ok = false;
                                    break;
                                }
                            }
                        }
                        if all_modern_bars_ok && minted_any {
                            let mut meta = [0u8; 48];
                            meta[0..4].copy_from_slice(b"VT10");
                            meta[4] = common.bar;
                            meta[5] = notify.bar;
                            meta[6] = isr.bar;
                            meta[7] = dev_cfg.bar;
                            meta[8..12].copy_from_slice(&common.offset.to_le_bytes());
                            meta[12..16].copy_from_slice(&common.length.to_le_bytes());
                            meta[16..20].copy_from_slice(&notify.offset.to_le_bytes());
                            meta[20..24].copy_from_slice(&notify.length.to_le_bytes());
                            meta[24..28].copy_from_slice(&notify.notify_multiplier.to_le_bytes());
                            meta[28..32].copy_from_slice(&isr.offset.to_le_bytes());
                            meta[32..36].copy_from_slice(&isr.length.to_le_bytes());
                            meta[36..40].copy_from_slice(&dev_cfg.offset.to_le_bytes());
                            meta[40..44].copy_from_slice(&dev_cfg.length.to_le_bytes());
                            let bdf_packed = pack_pci_address(
                                lease.address.segment(),
                                lease.address.bus(),
                                lease.address.device(),
                                lease.address.function(),
                            )
                            .unwrap_or(0) as u32;
                            meta[44..48].copy_from_slice(&bdf_packed.to_le_bytes());
                            if let Some(vmo_h) = mint_ro_metadata_vmo(&meta) {
                                let mut label = StackLabel::new();
                                let _ = write!(
                                    label,
                                    "resource:driver-host-snd:virtio1:{:#x}:48:ro",
                                    bdf_packed
                                );
                                let _ = bootstrap.write_handle(label.as_bytes(), vmo_h);
                            }
                            if let Ok(ro_lease) =
                                lease.handle.duplicate(rights::READ | rights::TRANSFER)
                            {
                                let _ = bootstrap
                                    .write_handle(pci_manager::DEVICE_LEASE_SND_RO_LABEL, ro_lease);
                            }
                            if let Ok(rw_lease) = lease
                                .handle
                                .duplicate(rights::READ | rights::WRITE | rights::TRANSFER)
                            {
                                let _ = bootstrap
                                    .write_handle(pci_manager::DEVICE_LEASE_SND_RW_LABEL, rw_lease);
                            }
                            println!(
                                "[pci-manager] obs virtio-snd bdf={:02x}:{:02x}.{} cmd_ok={} isolation={} status=handed-off",
                                lease.address.bus(),
                                lease.address.device(),
                                lease.address.function(),
                                cmd_ok,
                                isolation_str
                            );
                        }
                    }
                    continue;
                }

                if manifest.driver_name == "wlan-service" {
                    let max_config_bytes = if cfg!(feature = "force-legacy") {
                        CONVENTIONAL_CONFIG_BYTES
                    } else {
                        ENHANCED_CONFIG_BYTES
                    };
                    enable_ancestor_bridges(
                        &inv.snapshot,
                        lease.address,
                        &mut transport,
                        max_config_bytes,
                    );
                    let mmio_bar = plan
                        .find(lease.address, ResourceRegister::Bar(2))
                        .filter(|r| r.class != ResourceClass::Io && r.len >= 0x1000)
                        .or_else(|| {
                            plan.resources()
                                .iter()
                                .filter(|r| {
                                    r.owner == lease.address
                                        && matches!(r.register, ResourceRegister::Bar(_))
                                        && r.class != ResourceClass::Io
                                        && r.len >= 0x1000
                                })
                                .max_by_key(|r| r.len)
                        });
                    if let Some(mmio) = mmio_bar {
                        let cmd_req = WriteRequest {
                            address: lease.address,
                            header_kind: HeaderKind::Type0Endpoint,
                            class: WriteClass::CommandControl,
                            offset: OFFSET_COMMAND,
                            width: ConfigWidth::Word,
                            max_config_bytes,
                            value: (u32::from(current_command)
                                | u32::from(pci_inventory::COMMAND_DECODE_BITS))
                                & !u32::from(pci_inventory::COMMAND_INTX_DISABLE),
                            write_mask: u32::from(pci_inventory::COMMAND_DECODE_BITS)
                                | u32::from(pci_inventory::COMMAND_INTX_DISABLE),
                            expected_readback_mask: u32::from(pci_inventory::COMMAND_DECODE_BITS),
                            allowlist_entry: None,
                        };
                        let cmd_ok =
                            write_policy::execute_checked_write(&mut transport, &cmd_req).is_ok();
                        let mmio_base = mmio.cpu_base;
                        let mmio_len = mmio.len;
                        if let Ok(mmio_handle) = libcanvas::device_lease::mint_resource(
                            &lease.handle,
                            ResourceKindAbi::Mmio,
                            lease.generation,
                            mmio_base,
                            mmio_len,
                            true,
                        ) {
                            let mut mmio_label = StackLabel::new();
                            let _ = write!(
                                mmio_label,
                                "resource:wlan-service:mmio:{:#x}:{:#x}:excl",
                                mmio_base, mmio_len
                            );
                            let _ = bootstrap.write_handle(mmio_label.as_bytes(), mmio_handle);
                            let vd = (u64::from(node.function.vendor_id) << 16)
                                | u64::from(node.function.device_id);
                            let bdf_packed = pack_pci_address(
                                lease.address.segment(),
                                lease.address.bus(),
                                lease.address.device(),
                                lease.address.function(),
                            )
                            .unwrap_or(0);
                            let mut id_bytes = [0u8; 16];
                            id_bytes[0..8].copy_from_slice(&vd.to_le_bytes());
                            id_bytes[8..16].copy_from_slice(&bdf_packed.to_le_bytes());
                            if let Some(id_vmo) = mint_ro_metadata_vmo(&id_bytes) {
                                let mut id_label = StackLabel::new();
                                let _ = write!(
                                    id_label,
                                    "resource:wlan-service:pciid:{:#x}:{:#x}:ro",
                                    vd, bdf_packed
                                );
                                let _ = bootstrap.write_handle(id_label.as_bytes(), id_vmo);
                            }
                            if let Ok(ro_lease) =
                                lease.handle.duplicate(rights::READ | rights::TRANSFER)
                            {
                                let _ = bootstrap
                                    .write_handle(pci_manager::DEVICE_LEASE_RO_LABEL, ro_lease);
                            }
                            if let Ok(rw_lease) = lease
                                .handle
                                .duplicate(rights::READ | rights::WRITE | rights::TRANSFER)
                            {
                                let _ = bootstrap.write_handle(
                                    pci_manager::DEVICE_LEASE_WLAN_RW_LABEL,
                                    rw_lease,
                                );
                            }
                            println!(
                                "[pci-manager] obs i2-dma bdf={:02x}:{:02x}.{} isolation={}",
                                lease.address.bus(),
                                lease.address.device(),
                                lease.address.function(),
                                isolation_str
                            );
                            println!(
                                "[pci-manager] obs wlan bdf={:02x}:{:02x}.{} vendor=0x{:04x} device=0x{:04x} mmio=0x{:x}+0x{:x} cmd_ok={} status=handed-off",
                                lease.address.bus(),
                                lease.address.device(),
                                lease.address.function(),
                                node.function.vendor_id,
                                node.function.device_id,
                                mmio_base,
                                mmio_len,
                                cmd_ok
                            );
                        }
                    }
                    continue;
                }

                if cfg!(feature = "win64-smoke") && manifest.driver_name == "driver-host-win64" {
                    // Real HAL bridge for the win64 host smoke: mint the
                    // e1000e MMIO BAR window + pciid + leases exactly like
                    // eth, minus DMA (the synthetic .sys only pokes BAR
                    // registers). Labels route into dm's per-driver bucket
                    // and forward to the win64 parent at spawn.
                    if win64_handed_off {
                        continue;
                    }
                    let max_config_bytes = if cfg!(feature = "force-legacy") {
                        CONVENTIONAL_CONFIG_BYTES
                    } else {
                        ENHANCED_CONFIG_BYTES
                    };
                    enable_ancestor_bridges(
                        &inv.snapshot,
                        lease.address,
                        &mut transport,
                        max_config_bytes,
                    );
                    let mmio_bar = (0..6u8).find_map(|bidx| {
                        plan.find(lease.address, ResourceRegister::Bar(bidx))
                            .filter(|r| r.class != ResourceClass::Io && r.len >= 0x1000)
                    });
                    if let Some(mmio) = mmio_bar {
                        let cmd_req = WriteRequest {
                            address: lease.address,
                            header_kind: HeaderKind::Type0Endpoint,
                            class: WriteClass::CommandControl,
                            offset: OFFSET_COMMAND,
                            width: ConfigWidth::Word,
                            max_config_bytes,
                            value: (u32::from(current_command)
                                | u32::from(pci_inventory::COMMAND_DECODE_BITS))
                                & !u32::from(pci_inventory::COMMAND_INTX_DISABLE),
                            write_mask: u32::from(pci_inventory::COMMAND_DECODE_BITS)
                                | u32::from(pci_inventory::COMMAND_INTX_DISABLE),
                            expected_readback_mask: u32::from(pci_inventory::COMMAND_DECODE_BITS),
                            allowlist_entry: None,
                        };
                        let cmd_ok =
                            write_policy::execute_checked_write(&mut transport, &cmd_req).is_ok();
                        let mmio_base = mmio.cpu_base;
                        let mmio_len = mmio.len;
                        if let Ok(mmio_handle) = libcanvas::device_lease::mint_resource(
                            &lease.handle,
                            ResourceKindAbi::Mmio,
                            lease.generation,
                            mmio_base,
                            mmio_len,
                            true,
                        ) {
                            let mut mmio_label = StackLabel::new();
                            // Vendor/device ride the label so
                            // driver-manager can match an importer
                            // bundle to this device at host spawn.
                            let _ = write!(
                                mmio_label,
                                "resource:driver-host-win64:mmio:{:04x}:{:04x}:{:#x}:{:#x}:excl",
                                node.function.vendor_id,
                                node.function.device_id,
                                mmio_base,
                                mmio_len
                            );
                            let _ = bootstrap.write_handle(mmio_label.as_bytes(), mmio_handle);
                            let vd = (u64::from(node.function.vendor_id) << 16)
                                | u64::from(node.function.device_id);
                            let bdf_packed = pack_pci_address(
                                lease.address.segment(),
                                lease.address.bus(),
                                lease.address.device(),
                                lease.address.function(),
                            )
                            .unwrap_or(0);
                            let mut id_bytes = [0u8; 16];
                            id_bytes[0..8].copy_from_slice(&vd.to_le_bytes());
                            id_bytes[8..16].copy_from_slice(&bdf_packed.to_le_bytes());
                            if let Some(id_vmo) = mint_ro_metadata_vmo(&id_bytes) {
                                let mut id_label = StackLabel::new();
                                let _ = write!(
                                    id_label,
                                    "resource:driver-host-win64:pciid:{:#x}:{:#x}:ro",
                                    vd, bdf_packed
                                );
                                let _ = bootstrap.write_handle(id_label.as_bytes(), id_vmo);
                            }
                            if let Ok(ro_lease) =
                                lease.handle.duplicate(rights::READ | rights::TRANSFER)
                            {
                                let _ = bootstrap.write_handle(
                                    pci_manager::DEVICE_LEASE_WIN64_RO_LABEL,
                                    ro_lease,
                                );
                            }
                            if let Ok(rw_lease) = lease
                                .handle
                                .duplicate(rights::READ | rights::WRITE | rights::TRANSFER)
                            {
                                let _ = bootstrap.write_handle(
                                    pci_manager::DEVICE_LEASE_WIN64_RW_LABEL,
                                    rw_lease,
                                );
                            }
                            win64_handed_off = true;
                            println!(
                                "[pci-manager] obs win64 bdf={:02x}:{:02x}.{} vendor=0x{:04x} device=0x{:04x} mmio=0x{:x}+0x{:x} cmd_ok={} status=handed-off",
                                lease.address.bus(),
                                lease.address.device(),
                                lease.address.function(),
                                node.function.vendor_id,
                                node.function.device_id,
                                mmio_base,
                                mmio_len,
                                cmd_ok
                            );
                        }
                    }
                    continue;
                }

                if manifest.driver_name == "driver-host-eth" {
                    if eth_handed_off {
                        continue;
                    }
                    let max_config_bytes = if cfg!(feature = "force-legacy") {
                        CONVENTIONAL_CONFIG_BYTES
                    } else {
                        ENHANCED_CONFIG_BYTES
                    };
                    enable_ancestor_bridges(
                        &inv.snapshot,
                        lease.address,
                        &mut transport,
                        max_config_bytes,
                    );
                    // BAR0 on Intel `e1000e`/`I219` (CSR 128 KiB), BAR2 on Realtek `r8169` (BAR0 is I/O).
                    let mmio_bar = (0..6u8).find_map(|bidx| {
                        plan.find(lease.address, ResourceRegister::Bar(bidx))
                            .filter(|r| r.class != ResourceClass::Io && r.len >= 0x1000)
                    });
                    if let Some(mmio) = mmio_bar {
                        let cmd_req = WriteRequest {
                            address: lease.address,
                            header_kind: HeaderKind::Type0Endpoint,
                            class: WriteClass::CommandControl,
                            offset: OFFSET_COMMAND,
                            width: ConfigWidth::Word,
                            max_config_bytes,
                            value: (u32::from(current_command)
                                | u32::from(pci_inventory::COMMAND_DECODE_BITS))
                                & !u32::from(pci_inventory::COMMAND_INTX_DISABLE),
                            write_mask: u32::from(pci_inventory::COMMAND_DECODE_BITS)
                                | u32::from(pci_inventory::COMMAND_INTX_DISABLE),
                            expected_readback_mask: u32::from(pci_inventory::COMMAND_DECODE_BITS),
                            allowlist_entry: None,
                        };
                        let cmd_ok =
                            write_policy::execute_checked_write(&mut transport, &cmd_req).is_ok();
                        let mmio_base = mmio.cpu_base;
                        let mmio_len = mmio.len;
                        if let Ok(mmio_handle) = libcanvas::device_lease::mint_resource(
                            &lease.handle,
                            ResourceKindAbi::Mmio,
                            lease.generation,
                            mmio_base,
                            mmio_len,
                            true,
                        ) {
                            let mut mmio_label = StackLabel::new();
                            let _ = write!(
                                mmio_label,
                                "resource:driver-host-eth:mmio:{:#x}:{:#x}:excl",
                                mmio_base, mmio_len
                            );
                            let _ = bootstrap.write_handle(mmio_label.as_bytes(), mmio_handle);
                            let vd = (u64::from(node.function.vendor_id) << 16)
                                | u64::from(node.function.device_id);
                            let bdf_packed = pack_pci_address(
                                lease.address.segment(),
                                lease.address.bus(),
                                lease.address.device(),
                                lease.address.function(),
                            )
                            .unwrap_or(0);
                            let mut id_bytes = [0u8; 16];
                            id_bytes[0..8].copy_from_slice(&vd.to_le_bytes());
                            id_bytes[8..16].copy_from_slice(&bdf_packed.to_le_bytes());
                            if let Some(id_vmo) = mint_ro_metadata_vmo(&id_bytes) {
                                let mut id_label = StackLabel::new();
                                let _ = write!(
                                    id_label,
                                    "resource:driver-host-eth:pciid:{:#x}:{:#x}:ro",
                                    vd, bdf_packed
                                );
                                let _ = bootstrap.write_handle(id_label.as_bytes(), id_vmo);
                            }
                            if let Ok(ro_lease) =
                                lease.handle.duplicate(rights::READ | rights::TRANSFER)
                            {
                                let _ = bootstrap
                                    .write_handle(pci_manager::DEVICE_LEASE_ETH_RO_LABEL, ro_lease);
                            }
                            if let Ok(rw_lease) = lease
                                .handle
                                .duplicate(rights::READ | rights::WRITE | rights::TRANSFER)
                            {
                                let _ = bootstrap
                                    .write_handle(pci_manager::DEVICE_LEASE_ETH_RW_LABEL, rw_lease);
                            }
                            eth_handed_off = true;
                            println!(
                                "[pci-manager] obs i2-dma bdf={:02x}:{:02x}.{} isolation={}",
                                lease.address.bus(),
                                lease.address.device(),
                                lease.address.function(),
                                isolation_str
                            );
                            println!(
                                "[pci-manager] obs eth bdf={:02x}:{:02x}.{} vendor=0x{:04x} device=0x{:04x} mmio=0x{:x}+0x{:x} cmd_ok={} status=handed-off",
                                lease.address.bus(),
                                lease.address.device(),
                                lease.address.function(),
                                node.function.vendor_id,
                                node.function.device_id,
                                mmio_base,
                                mmio_len,
                                cmd_ok
                            );
                        }
                    }
                    continue;
                }

                if manifest.driver_name == "driver-host-xhci" {
                    if xhci_handed_off_count >= huesos_abi::storage_boot::MAX_XHCI_CONTROLLERS {
                        println!(
                            "[pci-manager] obs xhci bdf={:02x}:{:02x}.{} status=slot-cap-reached",
                            lease.address.bus(),
                            lease.address.device(),
                            lease.address.function()
                        );
                        continue;
                    }
                    let xhci_slot_name = match xhci_handed_off_count {
                        0 => "driver-host-xhci",
                        1 => "driver-host-xhci-1",
                        2 => "driver-host-xhci-2",
                        _ => "driver-host-xhci-3",
                    };
                    let bar0 = plan
                        .find(lease.address, ResourceRegister::Bar(0))
                        .filter(|r| r.class != ResourceClass::Io && r.len >= 0x1000);
                    let Some(bar0) = bar0 else {
                        println!(
                            "[pci-manager] obs xhci bdf={:02x}:{:02x}.{} status=missing-bar0",
                            lease.address.bus(),
                            lease.address.device(),
                            lease.address.function()
                        );
                        continue;
                    };
                    let bar0_base = bar0.cpu_base;
                    let bar0_len = bar0.len;
                    let Ok(mmio_handle) = libcanvas::device_lease::mint_resource(
                        &lease.handle,
                        ResourceKindAbi::Mmio,
                        lease.generation,
                        bar0_base,
                        bar0_len,
                        true,
                    ) else {
                        println!(
                            "[pci-manager] obs xhci bdf={:02x}:{:02x}.{} status=mmio-mint-failed",
                            lease.address.bus(),
                            lease.address.device(),
                            lease.address.function()
                        );
                        continue;
                    };

                    let max_config_bytes = if cfg!(feature = "force-legacy") {
                        CONVENTIONAL_CONFIG_BYTES
                    } else {
                        ENHANCED_CONFIG_BYTES
                    };
                    enable_ancestor_bridges(
                        &inv.snapshot,
                        lease.address,
                        &mut transport,
                        max_config_bytes,
                    );
                    let mut xhci_programmed = true;
                    let (irq_base, irq_len, irq_excl, mode_str, inv_irq_mode) = match irq_plan.mode
                    {
                        InterruptMode::Msix {
                            vector_count,
                            base_vector,
                            table_bir: 0,
                            table_offset,
                        } => {
                            let cmd_req = WriteRequest {
                                address: lease.address,
                                header_kind: HeaderKind::Type0Endpoint,
                                class: WriteClass::CommandControl,
                                offset: OFFSET_COMMAND,
                                width: ConfigWidth::Word,
                                max_config_bytes,
                                // Bus master + memory/IO decode must be
                                // live; INTx_DISABLE must be *clear* so the
                                // MSI/MSI-X transaction below (or the INTx
                                // fallback) can actually deliver. The old
                                // `| 0x0406` set INTx_DISABLE on every handoff,
                                // so real devices completed commands into the
                                // CQ but never raised an interrupt.
                                value: (u32::from(current_command)
                                    | u32::from(pci_inventory::COMMAND_DECODE_BITS))
                                    & !u32::from(pci_inventory::COMMAND_INTX_DISABLE),
                                write_mask: u32::from(pci_inventory::COMMAND_DECODE_BITS)
                                    | u32::from(pci_inventory::COMMAND_INTX_DISABLE),
                                expected_readback_mask: u32::from(
                                    pci_inventory::COMMAND_DECODE_BITS,
                                ),
                                allowlist_entry: None,
                            };
                            let _ = write_policy::execute_checked_write(&mut transport, &cmd_req);
                            if let Some(msix) = msix_info {
                                let cap_off = u16::from(msix.cap_offset) + 2;
                                let mask_req = WriteRequest {
                                    address: lease.address,
                                    header_kind: HeaderKind::Type0Endpoint,
                                    class: WriteClass::CapabilityControl,
                                    offset: cap_off,
                                    width: ConfigWidth::Word,
                                    max_config_bytes,
                                    value: 0xC000,
                                    write_mask: 0xC000,
                                    expected_readback_mask: 0xC000,
                                    allowlist_entry: None,
                                };
                                let _ =
                                    write_policy::execute_checked_write(&mut transport, &mask_req);

                                let page_off = u64::from(table_offset) & !0xFFF;
                                let in_page = u64::from(table_offset) - page_off;
                                let table_end =
                                    u64::from(table_offset) + u64::from(vector_count) * 16;
                                let map_len = ((table_end - page_off) + 0xFFF) & !0xFFF;
                                if libcanvas::resource::map_self(
                                    &mmio_handle,
                                    page_off,
                                    MSIX_TEMP_VA_BASE,
                                    map_len,
                                    vmar_flags::READ
                                        | vmar_flags::WRITE
                                        | vmar_flags::USER
                                        | vmar_flags::SPECIFIC,
                                )
                                .is_ok()
                                {
                                    for idx in 0..u64::from(vector_count) {
                                        let entry = MSIX_TEMP_VA_BASE + in_page + idx * 16;
                                        libcanvas::channel::mmio_store::<u32>(entry + 12, 1);
                                        libcanvas::channel::mmio_store::<u32>(entry, 0xFEE0_0000);
                                        libcanvas::channel::mmio_store::<u32>(entry + 4, 0);
                                        libcanvas::channel::mmio_store::<u32>(
                                            entry + 8,
                                            base_vector + idx as u32,
                                        );
                                        libcanvas::channel::mmio_store::<u32>(entry + 12, 0);
                                    }
                                    let _ = libcanvas::resource::unmap_self(
                                        &mmio_handle,
                                        MSIX_TEMP_VA_BASE,
                                        map_len,
                                    );
                                    let unmask_req = WriteRequest {
                                        value: 0x8000,
                                        ..mask_req
                                    };
                                    let _ = write_policy::execute_checked_write(
                                        &mut transport,
                                        &unmask_req,
                                    );
                                } else {
                                    xhci_programmed = false;
                                }
                            }
                            (
                                u64::from(base_vector),
                                u64::from(vector_count),
                                true,
                                "msix",
                                pci_inventory::InventoryIrqMode::Msix,
                            )
                        }
                        InterruptMode::Msi {
                            vector_count,
                            base_vector,
                            ..
                        } => {
                            for req in &irq_plan.writes {
                                let mut w = *req;
                                w.max_config_bytes = max_config_bytes;
                                if write_policy::execute_checked_write(&mut transport, &w).is_err()
                                {
                                    xhci_programmed = false;
                                }
                            }
                            let cmd_req = WriteRequest {
                                address: lease.address,
                                header_kind: HeaderKind::Type0Endpoint,
                                class: WriteClass::CommandControl,
                                offset: OFFSET_COMMAND,
                                width: ConfigWidth::Word,
                                max_config_bytes,
                                // Bus master + memory/IO decode must be
                                // live; INTx_DISABLE must be *clear* so the
                                // MSI/MSI-X transaction below (or the INTx
                                // fallback) can actually deliver. The old
                                // `| 0x0406` set INTx_DISABLE on every handoff,
                                // so real devices completed commands into the
                                // CQ but never raised an interrupt.
                                value: (u32::from(current_command)
                                    | u32::from(pci_inventory::COMMAND_DECODE_BITS))
                                    & !u32::from(pci_inventory::COMMAND_INTX_DISABLE),
                                write_mask: u32::from(pci_inventory::COMMAND_DECODE_BITS)
                                    | u32::from(pci_inventory::COMMAND_INTX_DISABLE),
                                expected_readback_mask: u32::from(
                                    pci_inventory::COMMAND_DECODE_BITS,
                                ),
                                allowlist_entry: None,
                            };
                            let _ = write_policy::execute_checked_write(&mut transport, &cmd_req);
                            (
                                u64::from(base_vector),
                                u64::from(vector_count),
                                true,
                                "msi",
                                pci_inventory::InventoryIrqMode::Msi,
                            )
                        }
                        InterruptMode::Intx { gsi, .. } => {
                            let cmd_req = WriteRequest {
                                address: lease.address,
                                header_kind: HeaderKind::Type0Endpoint,
                                class: WriteClass::CommandControl,
                                offset: OFFSET_COMMAND,
                                width: ConfigWidth::Word,
                                max_config_bytes,
                                // INTx delivery needs decode live and
                                // INTx_DISABLE cleared; the readback mask must
                                // not include bit 10 or the transaction rolls
                                // itself back (it used to).
                                value: (u32::from(current_command)
                                    | u32::from(pci_inventory::COMMAND_DECODE_BITS))
                                    & !u32::from(pci_inventory::COMMAND_INTX_DISABLE),
                                write_mask: u32::from(pci_inventory::COMMAND_DECODE_BITS)
                                    | u32::from(pci_inventory::COMMAND_INTX_DISABLE),
                                expected_readback_mask: u32::from(
                                    pci_inventory::COMMAND_DECODE_BITS,
                                ),
                                allowlist_entry: None,
                            };
                            let _ = write_policy::execute_checked_write(&mut transport, &cmd_req);
                            (
                                u64::from(gsi),
                                1,
                                false,
                                "intx",
                                pci_inventory::InventoryIrqMode::Intx,
                            )
                        }
                        InterruptMode::Polling | InterruptMode::Msix { .. } => {
                            let cmd_req = WriteRequest {
                                address: lease.address,
                                header_kind: HeaderKind::Type0Endpoint,
                                class: WriteClass::CommandControl,
                                offset: OFFSET_COMMAND,
                                width: ConfigWidth::Word,
                                max_config_bytes,
                                // Bus master + memory/IO decode must be
                                // live; INTx_DISABLE must be *clear* so the
                                // MSI/MSI-X transaction below (or the INTx
                                // fallback) can actually deliver. The old
                                // `| 0x0406` set INTx_DISABLE on every handoff,
                                // so real devices completed commands into the
                                // CQ but never raised an interrupt.
                                value: (u32::from(current_command)
                                    | u32::from(pci_inventory::COMMAND_DECODE_BITS))
                                    & !u32::from(pci_inventory::COMMAND_INTX_DISABLE),
                                write_mask: u32::from(pci_inventory::COMMAND_DECODE_BITS)
                                    | u32::from(pci_inventory::COMMAND_INTX_DISABLE),
                                expected_readback_mask: u32::from(
                                    pci_inventory::COMMAND_DECODE_BITS,
                                ),
                                allowlist_entry: None,
                            };
                            let _ = write_policy::execute_checked_write(&mut transport, &cmd_req);
                            (
                                0xFE,
                                1,
                                false,
                                "polling",
                                pci_inventory::InventoryIrqMode::Polling,
                            )
                        }
                    };

                    let Ok(irq_handle) = libcanvas::device_lease::mint_resource(
                        &lease.handle,
                        ResourceKindAbi::Irq,
                        lease.generation,
                        irq_base,
                        irq_len,
                        irq_excl,
                    ) else {
                        println!(
                            "[pci-manager] obs xhci bdf={:02x}:{:02x}.{} status=irq-mint-failed",
                            lease.address.bus(),
                            lease.address.device(),
                            lease.address.function()
                        );
                        continue;
                    };

                    let mut ro_lease_mint_denied = false;
                    if let Ok(ro_lease) = lease.handle.duplicate(rights::READ | rights::TRANSFER) {
                        ro_lease_mint_denied = matches!(
                            libcanvas::device_lease::mint_resource(
                                &ro_lease,
                                ResourceKindAbi::Mmio,
                                lease.generation,
                                0xFEE0_0000,
                                0x1000,
                                true,
                            ),
                            Err(ErrorCode::AccessDenied)
                        );
                        let _ = bootstrap
                            .write_handle(pci_manager::DEVICE_LEASE_XHCI_RO_LABEL, ro_lease);
                    }
                    if let Ok(rw_lease) = lease
                        .handle
                        .duplicate(rights::READ | rights::WRITE | rights::TRANSFER)
                    {
                        let _ = bootstrap
                            .write_handle(pci_manager::DEVICE_LEASE_XHCI_RW_LABEL, rw_lease);
                    }
                    let mut mmio_label = StackLabel::new();
                    let _ = write!(
                        mmio_label,
                        "resource:{}:mmio:{:#x}:{:#x}:excl",
                        xhci_slot_name, bar0_base, bar0_len
                    );
                    let mut irq_label = StackLabel::new();
                    let _ = write!(
                        irq_label,
                        "resource:{}:irq:{:#x}:{:#x}:{}",
                        xhci_slot_name,
                        irq_base,
                        irq_len,
                        if irq_excl { "excl" } else { "shared" }
                    );
                    let _ = bootstrap.write_handle(mmio_label.as_bytes(), mmio_handle);
                    let _ = bootstrap.write_handle(irq_label.as_bytes(), irq_handle);

                    meta_updates.push((
                        lease.address,
                        inv_irq_mode,
                        irq_base as u16,
                        pci_inventory::InventoryRelocationClass::Fixed,
                    ));
                    bound_count += 1;
                    xhci_handed_off_count += 1;

                    println!(
                        "[pci-manager] obs i1-irq bdf={:02x}:{:02x}.{} mode={} irq={} writes={} valid_b4={} minted=2 ro_lease_mint_denied={}",
                        lease.address.bus(),
                        lease.address.device(),
                        lease.address.function(),
                        mode_str,
                        irq_base,
                        irq_plan.writes.len(),
                        all_writes_valid && xhci_programmed,
                        ro_lease_mint_denied
                    );
                    println!(
                        "[pci-manager] obs i2-dma bdf={:02x}:{:02x}.{} isolation={}",
                        lease.address.bus(),
                        lease.address.device(),
                        lease.address.function(),
                        isolation_str
                    );
                    println!(
                        "[pci-manager] obs xhci bdf={:02x}:{:02x}.{} bar0=0x{:x}+0x{:x} irq=0x{:x}+{} mode={} status=handed-off",
                        lease.address.bus(),
                        lease.address.device(),
                        lease.address.function(),
                        bar0_base,
                        bar0_len,
                        irq_base,
                        irq_len,
                        mode_str
                    );
                    continue;
                }

                let mut minted_handles: Vec<Handle> = Vec::new();
                for res in validation.resources() {
                    if res.resource.owner != lease.address {
                        continue;
                    }
                    let Some(cpu_base) = res.cpu_base else {
                        continue;
                    };
                    if res.resource.len == 0 {
                        continue;
                    }
                    let kind = match res.resource.class {
                        ResourceClass::Io => ResourceKindAbi::IoPort,
                        ResourceClass::Mmio32
                        | ResourceClass::Mmio64
                        | ResourceClass::PrefetchableMemory => ResourceKindAbi::Mmio,
                    };
                    if let Ok(h) = libcanvas::device_lease::mint_resource(
                        &lease.handle,
                        kind,
                        lease.generation,
                        cpu_base,
                        res.resource.len,
                        true,
                    ) {
                        minted_handles.push(h);
                    }
                }

                let (mode_str, irq_num) = match irq_plan.mode {
                    InterruptMode::Msix { base_vector, .. } => ("msix", base_vector),
                    InterruptMode::Msi { base_vector, .. } => ("msi", base_vector),
                    InterruptMode::Intx { gsi, .. } => ("intx", gsi),
                    InterruptMode::Polling => ("polling", 0),
                };
                if let InterruptMode::Intx { gsi, .. } = irq_plan.mode {
                    if let Ok(irq_h) = libcanvas::device_lease::mint_resource(
                        &lease.handle,
                        ResourceKindAbi::Irq,
                        lease.generation,
                        u64::from(gsi),
                        1,
                        false,
                    ) {
                        minted_handles.push(irq_h);
                    }
                } else if let InterruptMode::Msi {
                    base_vector,
                    vector_count,
                    ..
                }
                | InterruptMode::Msix {
                    base_vector,
                    vector_count,
                    ..
                } = irq_plan.mode
                {
                    if let Ok(irq_h) = libcanvas::device_lease::mint_resource(
                        &lease.handle,
                        ResourceKindAbi::Irq,
                        lease.generation,
                        u64::from(base_vector),
                        u64::from(vector_count),
                        true,
                    ) {
                        minted_handles.push(irq_h);
                    }
                }

                let mut ro_lease_mint_denied = false;
                if let Ok(ro_lease) = lease.handle.duplicate(rights::READ | rights::TRANSFER) {
                    ro_lease_mint_denied = matches!(
                        libcanvas::device_lease::mint_resource(
                            &ro_lease,
                            ResourceKindAbi::Mmio,
                            lease.generation,
                            0xFEE0_0000,
                            0x1000,
                            true,
                        ),
                        Err(ErrorCode::AccessDenied)
                    );
                    let _ = bootstrap.write_handle(pci_manager::DEVICE_LEASE_RO_LABEL, ro_lease);
                }
                let minted_count = minted_handles.len();
                for res_handle in minted_handles {
                    let _ = bootstrap.write_handle(pci_manager::LEASE_RESOURCE_LABEL, res_handle);
                }

                let dma_desc = DmaPoolGrant::try_new(&policy, gen_id, 0x0, 0x0, 0x1000).ok();
                let isolation_str = dma_desc.map_or("Trusted", |d| d.isolation_label());

                println!(
                    "[pci-manager] obs i1-irq bdf={:02x}:{:02x}.{} mode={} irq={} writes={} valid_b4={} minted={} ro_lease_mint_denied={}",
                    lease.address.bus(),
                    lease.address.device(),
                    lease.address.function(),
                    mode_str,
                    irq_num,
                    irq_plan.writes.len(),
                    all_writes_valid,
                    minted_count,
                    ro_lease_mint_denied
                );
                println!(
                    "[pci-manager] obs i2-dma bdf={:02x}:{:02x}.{} isolation={}",
                    lease.address.bus(),
                    lease.address.device(),
                    lease.address.function(),
                    isolation_str
                );

                let inv_irq_mode = match irq_plan.mode {
                    InterruptMode::Msix { .. } => pci_inventory::InventoryIrqMode::Msix,
                    InterruptMode::Msi { .. } => pci_inventory::InventoryIrqMode::Msi,
                    InterruptMode::Intx { .. } => pci_inventory::InventoryIrqMode::Intx,
                    InterruptMode::Polling => pci_inventory::InventoryIrqMode::Polling,
                };
                let inv_reloc = match rebalance::effective_relocation_class(
                    node.function.class_code,
                    Some(manifest.relocation),
                ) {
                    RelocationClass::Fixed => pci_inventory::InventoryRelocationClass::Fixed,
                    RelocationClass::Restart => pci_inventory::InventoryRelocationClass::Restart,
                    RelocationClass::QuiesceRemap => {
                        pci_inventory::InventoryRelocationClass::QuiesceRemap
                    }
                };
                meta_updates.push((
                    lease.address,
                    inv_irq_mode,
                    u16::try_from(irq_num).unwrap_or(0),
                    inv_reloc,
                ));
            }
        }
    }

    for (addr, inv_irq_mode, irq_vec, inv_reloc) in meta_updates {
        if let Some(meta) = authority
            .runtime_meta
            .iter_mut()
            .find(|m| m.address == addr)
        {
            meta.lease_state = pci_inventory::InventoryLeaseState::BoundOnline;
            meta.irq_mode = inv_irq_mode;
            meta.irq_vector_or_gsi = irq_vec;
            meta.relocation_class = inv_reloc;
        }
    }

    publish_hpin_vmo(bootstrap, authority, manager_generation);
    let _ = send(
        bootstrap,
        Message::driver_binding_published(manager_generation, bound_count),
    );
}

fn run_device_gone_self_check(lease_auth: &Handle, snapshot_id: u64) {
    let probe_device_id = u64::MAX;
    let Some(packed) = pack_pci_address(0, 0xff, 0x1f, 0x07) else {
        return;
    };
    let Ok(probe_lease) =
        libcanvas::device_lease::create(lease_auth, probe_device_id, snapshot_id, packed)
    else {
        println!("[pci-manager] obs g3-gone probe=create-failed");
        return;
    };
    let Ok(port) = Port::create() else {
        println!("[pci-manager] obs g3-gone probe=port-failed");
        return;
    };
    if libcanvas::device_lease::bind_gone_port(&probe_lease, &port, 0xA920).is_err() {
        println!("[pci-manager] obs g3-gone probe=bind-failed");
        return;
    }
    if libcanvas::device_lease::revoke(&probe_lease, 1, 0).is_err() {
        println!("[pci-manager] obs g3-gone probe=revoke-failed");
        return;
    }
    let Ok(packet) = port.read() else {
        println!("[pci-manager] obs g3-gone probe=missing-packet");
        return;
    };
    let post_revoke = libcanvas::device_lease::mint_resource(
        &probe_lease,
        huesos_abi::ResourceKindAbi::Mmio,
        1,
        0xFEE0_0000,
        0x1000,
        true,
    );
    let post_revoke_ok = matches!(post_revoke, Err(ErrorCode::AccessDenied));
    let packet_ok = packet.key == 0xA920
        && packet.packet_type == libcanvas::PORT_PACKET_DEVICE_GONE
        && packet.data[0] == probe_device_id
        && packet.data[1] == 1
        && packet.data[2] == snapshot_id;
    println!(
        "[pci-manager] obs g3-gone probe={} pkt_type={} dev_id=0x{:x} post_revoke_denied={}",
        if packet_ok && post_revoke_ok {
            "ok"
        } else {
            "failed"
        },
        packet.packet_type,
        packet.data[0],
        post_revoke_ok
    );
}

fn read_vmo_exact(vmo: &Vmo, offset: u64, buf: &mut [u8]) -> bool {
    let mut filled = 0usize;
    while filled < buf.len() {
        let Some(cursor) = offset.checked_add(filled as u64) else {
            return false;
        };
        match vmo.read(cursor, &mut buf[filled..]) {
            Ok(0) => return false,
            Ok(read_bytes) => filled += read_bytes,
            Err(_) => return false,
        }
    }
    true
}

fn receive_hello(bootstrap: &Channel) -> Option<Message> {
    let items = [WaitItem::new(
        bootstrap.handle().raw(),
        Signals::READABLE | Signals::PEER_CLOSED,
        0,
    )];
    let mut bytes = [0u8; MESSAGE_BYTES];
    loop {
        wait_any(&items, 0).ok()?;
        match bootstrap.read_into(&mut bytes) {
            Ok(length) => {
                let message = pci_manager::decode(&bytes[..length])?;
                if message.opcode == Opcode::Hello && message.status == Status::Ok {
                    return Some(message);
                }
                return None;
            }
            Err(ErrorCode::ShouldWait) | Err(ErrorCode::TimedOut) => {}
            Err(_) => return None,
        }
    }
}

fn send(bootstrap: &Channel, message: Message) -> bool {
    let mut bytes = [0u8; MESSAGE_BYTES];
    let Some(length) = pci_manager::encode(message, &mut bytes) else {
        return false;
    };
    bootstrap.write(&bytes[..length]).is_ok()
}

#[panic_handler]
fn panic(info: &PanicInfo) -> ! {
    println!("[pci-manager] PANIC: {info}");
    libcanvas::process::exit(-127);
}

const fn hmcf_error_name(error: hmcf::HmcfError) -> &'static str {
    match error {
        hmcf::HmcfError::Truncated => "truncated image",
        hmcf::HmcfError::Format => "malformed envelope",
        hmcf::HmcfError::Reserved => "reserved field non-zero",
        hmcf::HmcfError::Count => "invalid record count",
        hmcf::HmcfError::Checksum => "checksum mismatch",
        hmcf::HmcfError::BusRange => "invalid bus range",
        hmcf::HmcfError::MisalignedBase => "misaligned ECAM base",
        hmcf::HmcfError::Span => "window span mismatch",
        hmcf::HmcfError::AddressOverflow => "physical span overflow",
        hmcf::HmcfError::NotCanonical => "non-canonical record order",
        hmcf::HmcfError::Overlap => "overlapping windows",
        hmcf::HmcfError::StaleGeneration => "stale producer generation",
        hmcf::HmcfError::SnapshotMismatch => "snapshot mismatch",
    }
}

// ---------------------------------------------------------------------------
// AP-10 mediation serving

const MEDIATION_DRAIN_BUDGET: u32 = 8;
#[cfg(not(feature = "force-legacy"))]
const SPAN_PER_BUS: u64 = 1024 * 1024;

/// Process-wide pre-routed MSI/MSI-X vector window (AP-25).
///
/// One cursor for the whole manager, bounded by the window the kernel's IDT
/// actually installs (`huesos_abi::msi_vectors`). Devices are bound in
/// topology order, so without a shared, bounded allocator the second device
/// used to be handed vectors above the IDT window and died in
/// `Interrupt::create_from_resource` instead of falling back to polling.
static IRQ_VECTOR_WINDOW: huesos_abi::msi_vectors::PciMsiVectorWindow =
    huesos_abi::msi_vectors::PciMsiVectorWindow::new();

/// Drain a bounded number of queued mediation requests.
fn serve_mediation(authority: &mut ConfigAuthority, manager_generation: u64) {
    if authority.mediation.is_none() || authority.write_upgrading {
        return;
    }
    for _ in 0..MEDIATION_DRAIN_BUDGET {
        let next = {
            let Some(channel) = authority.mediation.as_ref() else {
                break;
            };
            let mut bytes = [0u8; pci_mediation::REQUEST_BYTES];
            channel.read_into(&mut bytes).map(|length| (bytes, length))
        };
        match next {
            Ok((bytes, length)) => {
                let Some(channel) = authority.mediation.as_ref() else {
                    break;
                };
                handle_mediation_request(channel, &bytes[..length], authority, manager_generation);
            }
            Err(ErrorCode::ShouldWait) | Err(ErrorCode::TimedOut) => break,
            Err(_) => {
                println!("[pci-manager] obs mediation peer-closed");
                authority.mediation = None;
                break;
            }
        }
    }
}

fn respond(channel: &Channel, request: &Request, status: MediationStatus, value: u64) {
    let mut bytes = [0u8; pci_mediation::RESPONSE_BYTES];
    let response = Response::for_request(request, status, value);
    let Some(length) = pci_mediation::encode_response(&response, &mut bytes) else {
        return;
    };
    let _ = channel.write(&bytes[..length]);
}

fn handle_mediation_request(
    channel: &Channel,
    bytes: &[u8],
    authority: &ConfigAuthority,
    manager_generation: u64,
) {
    let start = libcanvas::system::monotonic_ticks().unwrap_or(0);
    let Some(request) = pci_mediation::decode_request(bytes) else {
        let response = Response {
            version: pci_mediation::VERSION,
            reserved: 0,
            status: MediationStatus::InvalidRequest as i32,
            correlation_id: 0,
            pci_generation: manager_generation,
            acpi_generation: 0,
            value: 0,
        };
        let mut out = [0u8; pci_mediation::RESPONSE_BYTES];
        if let Some(length) = pci_mediation::encode_response(&response, &mut out) {
            let _ = channel.write(&out[..length]);
        }
        println!("[pci-manager] obs mediation op=unknown status=invalid-request correlation=0");
        return;
    };
    let valid = match request.validate() {
        Ok(valid) => valid,
        Err(error) => {
            respond(channel, &request, MediationStatus::InvalidRequest, 0);
            println!(
                "[pci-manager] obs mediation op=unknown status=invalid-request correlation={} error={}",
                request.correlation_id,
                validation_error_name(error)
            );
            return;
        }
    };
    // Every write variant is denied before any hardware access.
    if valid.opcode == MediationOpcode::Write {
        respond(channel, &request, MediationStatus::AccessDenied, 0);
        println!(
            "[pci-manager] obs mediation op=write status=denied reason=policy correlation={}",
            valid.correlation_id
        );
        return;
    }
    if valid.pci_generation != manager_generation
        || valid.acpi_generation != authority.producer_generation
    {
        respond(channel, &request, MediationStatus::StaleGeneration, 0);
        println!(
            "[pci-manager] obs mediation op=read status=stale-generation correlation={}",
            valid.correlation_id
        );
        return;
    }
    if valid.firmware_snapshot_id != authority.firmware_snapshot_id {
        respond(channel, &request, MediationStatus::SnapshotMismatch, 0);
        println!(
            "[pci-manager] obs mediation op=read status=snapshot-mismatch correlation={}",
            valid.correlation_id
        );
        return;
    }
    match perform_read(authority, &valid) {
        Ok(value) => {
            respond(channel, &request, MediationStatus::Ok, value);
            let latency = libcanvas::system::monotonic_ticks()
                .unwrap_or(0)
                .saturating_sub(start);
            let absent: u64 = if value == all_ones(valid.width) { 1 } else { 0 };
            println!(
                "[pci-manager] obs mediation op=read status=ok seg={} bus={} dev={} fn={} off=0x{:x} width={} correlation={} absent={} latency-ticks={}",
                valid.segment,
                valid.bus,
                valid.device,
                valid.function,
                valid.offset,
                valid.width,
                valid.correlation_id,
                absent,
                latency
            );
        }
        Err(ReadFailure::NoWindow) => {
            respond(channel, &request, MediationStatus::NotFound, 0);
            println!(
                "[pci-manager] obs mediation op=read status=not-found correlation={}",
                valid.correlation_id
            );
        }
        #[cfg(feature = "force-legacy")]
        Err(ReadFailure::LegacyOutOfSubset) => {
            respond(channel, &request, MediationStatus::NotFound, 0);
            println!(
                "[pci-manager] obs mediation op=read status=not-found reason=common-subset correlation={}",
                valid.correlation_id
            );
        }
        #[cfg(feature = "force-legacy")]
        Err(ReadFailure::BackendUnavailable) => {
            respond(channel, &request, MediationStatus::NotReady, 0);
            println!(
                "[pci-manager] obs mediation op=read status=not-ready correlation={}",
                valid.correlation_id
            );
        }
    }
}

#[derive(Clone, Copy)]
enum ReadFailure {
    NoWindow,
    #[cfg(feature = "force-legacy")]
    LegacyOutOfSubset,
    #[cfg(feature = "force-legacy")]
    BackendUnavailable,
}

/// Whether any retained HMCF record covers `(segment, bus)`.
#[cfg(feature = "force-legacy")]
fn bus_covered(authority: &ConfigAuthority, segment: u16, bus: u8) -> bool {
    authority.windows[..authority.windows_len]
        .iter()
        .flatten()
        .any(|window| window.segment == segment && bus >= window.bus_start && bus <= window.bus_end)
}

fn all_ones(width: u8) -> u64 {
    match width {
        1 => 0xFF,
        2 => 0xFFFF,
        _ => 0xFFFF_FFFF,
    }
}

const fn validation_error_name(error: ValidationError) -> &'static str {
    match error {
        ValidationError::Version => "version",
        ValidationError::Opcode => "opcode",
        ValidationError::Reserved => "reserved",
        ValidationError::Width => "width",
        ValidationError::Alignment => "alignment",
        ValidationError::DeviceFunction => "device-function",
        ValidationError::Generation => "generation",
        ValidationError::Snapshot => "snapshot",
    }
}

#[cfg(feature = "force-legacy")]
#[allow(clippy::too_many_arguments)]
fn read_raw_u32(
    windows: &[Option<WindowMapping>],
    windows_len: usize,
    legacy_ioport: Option<&IoPort>,
    segment: u16,
    bus: u8,
    device: u8,
    function: u8,
    offset: u16,
) -> Option<u32> {
    let legacy = legacy_ioport?;
    let covered = windows[..windows_len].iter().flatten().any(|window| {
        window.segment == segment && bus >= window.bus_start && bus <= window.bus_end
    });
    if !covered || offset >= 256 || (offset & 3) != 0 || device >= 32 || function >= 8 {
        return None;
    }
    let address = 0x8000_0000u32
        | (u32::from(bus) << 16)
        | (u32::from(device) << 11)
        | (u32::from(function) << 8)
        | u32::from(offset);
    legacy.write_u32(0x0CF8, address).ok()?;
    legacy.read_u32(0x0CFC).ok()
}

#[cfg(not(feature = "force-legacy"))]
fn read_raw_u32(
    windows: &[Option<WindowMapping>],
    windows_len: usize,
    segment: u16,
    bus: u8,
    device: u8,
    function: u8,
    offset: u16,
) -> Option<u32> {
    if (offset & 3) != 0 || device >= 32 || function >= 8 {
        return None;
    }
    let window = windows[..windows_len].iter().flatten().find(|window| {
        window.segment == segment && bus >= window.bus_start && bus <= window.bus_end
    })?;
    let function_offset = (bus - window.bus_start) as u64 * SPAN_PER_BUS
        + (u64::from(device) << 15)
        + (u64::from(function) << 12)
        + u64::from(offset);
    if function_offset + 4 > window.span_bytes {
        return None;
    }
    Some(libcanvas::channel::mmio_load::<u32>(
        window.va_base + function_offset,
    ))
}

#[cfg(feature = "force-legacy")]
fn perform_read(authority: &ConfigAuthority, request: &ValidRequest) -> Result<u64, ReadFailure> {
    let Some(legacy) = authority.legacy_ioport.as_ref() else {
        return Err(ReadFailure::BackendUnavailable);
    };
    if !bus_covered(authority, request.segment, request.bus) {
        return Err(ReadFailure::NoWindow);
    }
    // The legacy mechanism cannot address the extended configuration
    // space; only the 256-byte common subset is served.
    if u64::from(request.offset) + u64::from(request.width) > 256 {
        return Err(ReadFailure::LegacyOutOfSubset);
    }
    let address = 0x8000_0000u32
        | (u32::from(request.bus) << 16)
        | (u32::from(request.device) << 11)
        | (u32::from(request.function) << 8)
        | (u32::from(request.offset) & 0xFC);
    legacy
        .write_u32(0x0CF8, address)
        .map_err(|_| ReadFailure::BackendUnavailable)?;
    let port = 0x0CFC + (request.offset & 0x3);
    match request.width {
        1 => legacy.read_u8(port).map(u64::from),
        2 => legacy.read_u16(port).map(u64::from),
        _ => legacy.read_u32(port).map(u64::from),
    }
    .map_err(|_| ReadFailure::BackendUnavailable)
}

#[cfg(not(feature = "force-legacy"))]
fn perform_read(authority: &ConfigAuthority, request: &ValidRequest) -> Result<u64, ReadFailure> {
    let Some(window) = authority.windows[..authority.windows_len]
        .iter()
        .flatten()
        .find(|window| {
            window.segment == request.segment
                && request.bus >= window.bus_start
                && request.bus <= window.bus_end
        })
    else {
        return Err(ReadFailure::NoWindow);
    };
    let function_offset = (request.bus - window.bus_start) as u64 * SPAN_PER_BUS
        + (u64::from(request.device) << 15)
        + (u64::from(request.function) << 12)
        + u64::from(request.offset);
    if function_offset + u64::from(request.width) > window.span_bytes {
        return Err(ReadFailure::NoWindow);
    }
    let address = window.va_base + function_offset;
    // The mapped window is read-only and NO_CACHE; `function_offset +
    // width` was validated against the window span right above and
    // `offset` is aligned to `width` by the request validator. The load
    // is exactly as wide as the validated request.
    let value = match request.width {
        1 => u64::from(libcanvas::channel::mmio_load::<u8>(address)),
        2 => u64::from(libcanvas::channel::mmio_load::<u16>(address)),
        _ => u64::from(libcanvas::channel::mmio_load::<u32>(address)),
    };
    Ok(value)
}

#[cfg(feature = "force-legacy")]
#[allow(clippy::too_many_arguments)]
fn read_raw_width(
    windows: &[Option<WindowMapping>],
    windows_len: usize,
    legacy_ioport: Option<&IoPort>,
    segment: u16,
    bus: u8,
    device: u8,
    function: u8,
    offset: u16,
    width: ConfigWidth,
) -> Option<u32> {
    let legacy = legacy_ioport?;
    let covered = windows[..windows_len].iter().flatten().any(|window| {
        window.segment == segment && bus >= window.bus_start && bus <= window.bus_end
    });
    let width_bytes = width.bytes();
    if !covered
        || device >= 32
        || function >= 8
        || (offset & (width_bytes - 1)) != 0
        || u32::from(offset) + u32::from(width_bytes) > 256
    {
        return None;
    }
    let address = 0x8000_0000u32
        | (u32::from(bus) << 16)
        | (u32::from(device) << 11)
        | (u32::from(function) << 8)
        | (u32::from(offset) & 0xFC);
    legacy.write_u32(0x0CF8, address).ok()?;
    let port = 0x0CFC + (offset & 0x3);
    match width {
        ConfigWidth::Byte => legacy.read_u8(port).ok().map(u32::from),
        ConfigWidth::Word => legacy.read_u16(port).ok().map(u32::from),
        ConfigWidth::Dword => legacy.read_u32(port).ok(),
    }
}

#[cfg(not(feature = "force-legacy"))]
#[allow(clippy::too_many_arguments)]
fn read_raw_width(
    windows: &[Option<WindowMapping>],
    windows_len: usize,
    segment: u16,
    bus: u8,
    device: u8,
    function: u8,
    offset: u16,
    width: ConfigWidth,
) -> Option<u32> {
    let width_bytes = width.bytes();
    if device >= 32
        || function >= 8
        || (offset & (width_bytes - 1)) != 0
        || u32::from(offset) + u32::from(width_bytes) > 4096
    {
        return None;
    }
    let window = windows[..windows_len].iter().flatten().find(|window| {
        window.segment == segment && bus >= window.bus_start && bus <= window.bus_end
    })?;
    if window.va_base == 0 {
        return None;
    }
    let function_offset = (bus - window.bus_start) as u64 * SPAN_PER_BUS
        + (u64::from(device) << 15)
        + (u64::from(function) << 12)
        + u64::from(offset);
    if function_offset + u64::from(width_bytes) > window.span_bytes {
        return None;
    }
    let address = window.va_base + function_offset;
    Some(match width {
        ConfigWidth::Byte => u32::from(libcanvas::channel::mmio_load::<u8>(address)),
        ConfigWidth::Word => u32::from(libcanvas::channel::mmio_load::<u16>(address)),
        ConfigWidth::Dword => libcanvas::channel::mmio_load::<u32>(address),
    })
}

#[cfg(feature = "force-legacy")]
#[allow(clippy::too_many_arguments)]
fn write_raw_width(
    windows: &[Option<WindowMapping>],
    windows_len: usize,
    legacy_ioport: Option<&IoPort>,
    segment: u16,
    bus: u8,
    device: u8,
    function: u8,
    offset: u16,
    width: ConfigWidth,
    value: u32,
) -> bool {
    let Some(legacy) = legacy_ioport else {
        return false;
    };
    let covered = windows[..windows_len].iter().flatten().any(|window| {
        window.segment == segment && bus >= window.bus_start && bus <= window.bus_end
    });
    let width_bytes = width.bytes();
    if !covered
        || device >= 32
        || function >= 8
        || (offset & (width_bytes - 1)) != 0
        || u32::from(offset) + u32::from(width_bytes) > 256
    {
        return false;
    }
    let address = 0x8000_0000u32
        | (u32::from(bus) << 16)
        | (u32::from(device) << 11)
        | (u32::from(function) << 8)
        | (u32::from(offset) & 0xFC);
    if legacy.write_u32(0x0CF8, address).is_err() {
        return false;
    }
    let port = 0x0CFC + (offset & 0x3);
    match width {
        ConfigWidth::Byte => legacy.write_u8(port, value as u8).is_ok(),
        ConfigWidth::Word => legacy.write_u16(port, value as u16).is_ok(),
        ConfigWidth::Dword => legacy.write_u32(port, value).is_ok(),
    }
}

#[cfg(not(feature = "force-legacy"))]
#[allow(clippy::too_many_arguments)]
fn write_raw_width(
    windows: &[Option<WindowMapping>],
    windows_len: usize,
    segment: u16,
    bus: u8,
    device: u8,
    function: u8,
    offset: u16,
    width: ConfigWidth,
    value: u32,
) -> bool {
    let width_bytes = width.bytes();
    if device >= 32
        || function >= 8
        || (offset & (width_bytes - 1)) != 0
        || u32::from(offset) + u32::from(width_bytes) > 4096
    {
        return false;
    }
    let Some(window) = windows[..windows_len].iter().flatten().find(|window| {
        window.segment == segment && bus >= window.bus_start && bus <= window.bus_end
    }) else {
        return false;
    };
    if window.va_base == 0 {
        return false;
    }
    let function_offset = (bus - window.bus_start) as u64 * SPAN_PER_BUS
        + (u64::from(device) << 15)
        + (u64::from(function) << 12)
        + u64::from(offset);
    if function_offset + u64::from(width_bytes) > window.span_bytes {
        return false;
    }
    let address = window.va_base + function_offset;
    match width {
        ConfigWidth::Byte => libcanvas::channel::mmio_store::<u8>(address, value as u8),
        ConfigWidth::Word => libcanvas::channel::mmio_store::<u16>(address, value as u16),
        ConfigWidth::Dword => libcanvas::channel::mmio_store::<u32>(address, value),
    }
    true
}

fn emit_amd_zen_thermal_if_available(
    bootstrap: &Channel,
    authority: &ConfigAuthority,
    manager_generation: u64,
) {
    if let Some(mc) = sample_amd_zen_temp_mc(authority) {
        let _ = send(
            bootstrap,
            Message {
                opcode: Opcode::ThermalSample,
                manager_generation,
                status: Status::Ok,
                detail: mc as u32,
            },
        );
    }
}

fn sample_amd_zen_temp_mc(authority: &ConfigAuthority) -> Option<i32> {
    if !authority.authorized || !authority.writable || authority.write_upgrading {
        return None;
    }
    let id = read_raw_u32(
        &authority.windows,
        authority.windows_len,
        #[cfg(feature = "force-legacy")]
        authority.legacy_ioport.as_ref(),
        0,
        0,
        0,
        0,
        0x00,
    )?;
    let vendor = (id & 0xFFFF) as u16;
    let device = ((id >> 16) & 0xFFFF) as u16;
    if vendor != 0x1022 {
        return None;
    }
    let class_rev = read_raw_u32(
        &authority.windows,
        authority.windows_len,
        #[cfg(feature = "force-legacy")]
        authority.legacy_ioport.as_ref(),
        0,
        0,
        0,
        0,
        0x08,
    )?;
    if ((class_rev >> 16) & 0xFFFF) != 0x0600 {
        return None;
    }
    // AMD Zen Family 17h / 19h (including Ryzen 5 7430U Barcelo-R 0x1630) / 1Ah Root Complexes.
    let is_zen_root = matches!(
        device,
        0x1450 | 0x15d0 | 0x1480 | 0x1630 | 0x14b5 | 0x14d8 | 0x14e8 | 0x14a4 | 0x1122
    );
    if !is_zen_root {
        return None;
    }

    // Program SMN_INDEX (0x60) = ZEN_REPORTED_TEMP_CTRL_BASE (0x00059800) and read SMN_DATA (0x64).
    if !write_raw_width(
        &authority.windows,
        authority.windows_len,
        #[cfg(feature = "force-legacy")]
        authority.legacy_ioport.as_ref(),
        0,
        0,
        0,
        0,
        0x60,
        ConfigWidth::Dword,
        0x0005_9800,
    ) {
        return None;
    }
    let regval = read_raw_u32(
        &authority.windows,
        authority.windows_len,
        #[cfg(feature = "force-legacy")]
        authority.legacy_ioport.as_ref(),
        0,
        0,
        0,
        0,
        0x64,
    )?;
    if regval == 0 || regval == 0xFFFF_FFFF {
        return None;
    }
    let mut temp_mc = ((regval >> 21) as i32) * 125;
    if (regval & (1 << 19)) != 0 || (regval & 0x0003_0000) == 0x0003_0000 {
        temp_mc -= 49_000;
    }
    if !(1_000..=150_000).contains(&temp_mc) {
        return None;
    }
    Some(temp_mc)
}
