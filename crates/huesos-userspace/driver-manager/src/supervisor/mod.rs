//! DriverHost launch/supervision loop.

use crate::blobfs_service::BlobFsService;
use crate::devfs_service::DevFsService;
use crate::esp_state;
use crate::fs_service::FileSystemService;
use crate::manifest::INPUT_HOST;
use crate::protocol;
use crate::protocol::MANIFEST_GRANTS_COMPLETE_PREFIX;
use crate::quarantine::{CrashTracker, RestartDecision, RestartPolicy};
use crate::registry::{ServiceRegistry, ServiceState};
use crate::volume_service::VolumeManagerService;
use alloc::string::String;
use alloc::vec::Vec;
use core::fmt::Write as _;
use huesos_abi::{
    acpi_archive, acpi_manager, hmcf, key_broker, pci as abi_pci, pci_config, pci_hotplug,
    pci_inventory, pci_iommu, pci_lease, pci_manager, pci_mediation, usb,
};
use libcanvas::block::BlockDevice;
use libcanvas::{hbi_boot, println, storage_boot, Channel, ErrorCode, Handle, Process, Vmo};

/// Fallback embedded DriverHost image (same binary packaged into BOOTFS).
/// Prefer this over spawn_elf_from_vmo until VMO-backed launch is fully solid.
static INPUT_HOST_ELF: &[u8] = include_bytes!(env!("HUESOS_INPUT_DRIVER_HOST_PATH"));

/// Wire label prefix init prepends when transferring a
/// manifest-driven resource handle for `<driver_name>`. See
/// `docs/ARCHITECTURE_ROADMAP.md` §4.
const RESOURCE_LABEL_PREFIX: &[u8] = b"resource:";
const CRITICAL_INTENT_LABEL_PREFIX: &[u8] = b"resource:mark-critical:";
const NVME_DRIVER_NAME: &[u8] = b"driver-host-nvme";

/// A Phase-4 importer bundle staged in BOOTFS (`/drivers/bundles/`):
/// manifest-verified `.sys` bytes plus the private-HIVE HCR generated
/// from its seeds. Held pending until the win64 host spawn consumes
/// it (win64-smoke builds only; generic boots never stage bundles).
#[cfg(feature = "win64-smoke")]
struct PendingBundle {
    driver_id: String,
    sys_bytes: Vec<u8>,
    hive_hcr: Vec<u8>,
    /// PCI binds from the manifest (`(vendor, device)` pairs);
    /// matched against the handed-off device at host spawn.
    pci_binds: Vec<(u16, u16)>,
}

/// Parse a <=4-digit hex label segment (pci-manager embeds plain
/// `{:04x}` vendor/device in resource labels; no `0x` prefix).
#[cfg(feature = "win64-smoke")]
fn parse_hex_u16_bytes(bytes: &[u8]) -> Option<u16> {
    if bytes.is_empty() || bytes.len() > 4 {
        return None;
    }
    let mut value: u16 = 0;
    for &b in bytes {
        let digit = match b {
            b'0'..=b'9' => u16::from(b - b'0'),
            b'a'..=b'f' => u16::from(b - b'a' + 10),
            b'A'..=b'F' => u16::from(b - b'A' + 10),
            _ => return None,
        };
        value = (value << 4) | digit;
    }
    Some(value)
}

struct QuiesceState {
    hxfs_done: bool,
    hxfs_channel: Option<Channel>,
    acpi_done: bool,
    s5_valid: bool,
    typa: u8,
    typb: u8,
    deadline_ticks: u64,
}

#[derive(Clone, Copy)]
struct BootDriverSpec {
    elf_path: [u8; hbi_boot::PATH_BYTES],
    elf_path_len: usize,
    manifest_path: [u8; hbi_boot::PATH_BYTES],
    manifest_path_len: usize,
}

impl BootDriverSpec {
    const fn empty() -> Self {
        Self {
            elf_path: [0; hbi_boot::PATH_BYTES],
            elf_path_len: 0,
            manifest_path: [0; hbi_boot::PATH_BYTES],
            manifest_path_len: 0,
        }
    }

    fn elf_path(&self) -> &str {
        core::str::from_utf8(&self.elf_path[..self.elf_path_len]).unwrap_or("")
    }

    fn manifest_path(&self) -> &str {
        core::str::from_utf8(&self.manifest_path[..self.manifest_path_len]).unwrap_or("")
    }
}

/// Maximum resource handles a single DriverHost manifest may request.
/// Mirrors the manifest parser's `MAX_RESOURCE_GRANTS` bound; kept as
/// a private constant so the accumulator array size is a compile-time
/// literal.
const MAX_PENDING_RESOURCES_PER_DRIVER: usize = 12;
/// Bounded number of live dynamically inserted NVMe DriverHosts.
const MAX_HOTPLUG_HOSTS: usize = 4;
/// PCI Manager transfers exactly BAR0, IRQ/polling, and DMA for an NVMe host.
const HOTPLUG_RESOURCE_COUNT: usize = 3;
const HOTPLUG_LABEL_CAP: usize = 96;

/// Buffered resource handles + labels for one driver, waiting to be
/// forwarded to that driver's bootstrap channel once its host process
/// spawns. This is the DriverManager forward layer that closes the
/// PR-C limitation: init mints handles here, DriverManager holds them,
/// forwards them at spawn time so the driver actually receives them.
struct PendingResources {
    /// Driver name the handles are destined for
    /// (e.g. `"input-host"`), extracted from each label.
    driver: [u8; 32],
    driver_len: usize,
    /// The transferred handles + their original wire labels. Labels
    /// carry `<kind>:<base>:<len>:<mode>` so the driver knows what it
    /// is receiving.
    entries: [PendingResource; MAX_PENDING_RESOURCES_PER_DRIVER],
    count: usize,
    /// Whether init has signalled that this driver's process should
    /// be marked critical after spawn.
    critical_requested: bool,
}

struct PendingResource {
    handle: Option<Handle>,
    label: [u8; 96],
    label_len: usize,
}

impl PendingResources {
    const fn empty() -> Self {
        Self {
            driver: [0; 32],
            driver_len: 0,
            entries: [const {
                PendingResource {
                    handle: None,
                    label: [0; 96],
                    label_len: 0,
                }
            }; MAX_PENDING_RESOURCES_PER_DRIVER],
            count: 0,
            critical_requested: false,
        }
    }

    fn driver_name(&self) -> &str {
        core::str::from_utf8(&self.driver[..self.driver_len]).unwrap_or("")
    }
}

/// How the last acpi-manager generation died (for the `ps -s` post-mortem).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum AcpiDeathCause {
    /// A `Failed` message arrived; `status`/`detail` name the site.
    Message,
    /// The bootstrap channel closed (or returned garbage) with no `Failed`.
    NoMessage,
    /// The pre-Ready watchdog expired.
    Watchdog,
}

/// Post-mortem record for the last acpi-manager generation that failed to
/// reach (or stay at) Ready. Cleared when a generation reaches Ready.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct AcpiFailure {
    status: i32,
    detail: u32,
    phase: u32,
    generation: u64,
    cause: AcpiDeathCause,
}

/// Maximum concurrent xHCI controllers managed by `driver-manager`.
const MAX_XHCI_SLOTS: usize = huesos_abi::storage_boot::MAX_XHCI_CONTROLLERS;

/// Driver resource-bucket and process names for each xHCI controller slot.
const XHCI_DRIVER_NAMES: [&str; MAX_XHCI_SLOTS] = [
    "driver-host-xhci",
    "driver-host-xhci-1",
    "driver-host-xhci-2",
    "driver-host-xhci-3",
];

struct XhciSlot {
    host: Option<ManagedHost>,
    generation: u64,
    failed: bool,
    ready: bool,
    hid_online: bool,
    block_online: bool,
    bt_online: bool,
    btl_bridged: bool,
    lease_ro: Option<Handle>,
    lease_rw: Option<Handle>,
    inventory_vmo: Option<Vmo>,
    kbd_rx: Option<Channel>,
    mouse_rx: Option<Channel>,
}

impl XhciSlot {
    const fn empty() -> Self {
        Self {
            host: None,
            generation: 0,
            failed: false,
            ready: false,
            hid_online: false,
            block_online: false,
            bt_online: false,
            btl_bridged: false,
            lease_ro: None,
            lease_rw: None,
            inventory_vmo: None,
            kbd_rx: None,
            mouse_rx: None,
        }
    }
}

/// DriverManager runtime.
pub struct DriverManager {
    registry: ServiceRegistry,
    input_host: Option<ManagedHost>,
    nvme_host: Option<ManagedHost>,
    hxfs_service: Option<ManagedHost>,
    net_service: Option<ManagedHost>,
    net_generation: u64,
    net_failed: bool,
    net_ready: bool,
    wlan_service: Option<ManagedHost>,
    wlan_generation: u64,
    wlan_failed: bool,
    wlan_ready: bool,
    xhci_slots: [XhciSlot; MAX_XHCI_SLOTS],
    snd_host: Option<ManagedHost>,
    snd_generation: u64,
    snd_failed: bool,
    snd_ready: bool,
    eth_host: Option<ManagedHost>,
    eth_generation: u64,
    eth_failed: bool,
    eth_ready: bool,
    #[allow(dead_code)]
    win64_host: Option<ManagedHost>,
    #[allow(dead_code)]
    win64_generation: u64,
    #[allow(dead_code)]
    win64_failed: bool,
    #[allow(dead_code)]
    win64_ready: bool,
    #[allow(dead_code)]
    net_win64_bridged: bool,
    #[allow(dead_code)]
    win64_lease_ro: Option<Handle>,
    #[allow(dead_code)]
    win64_lease_rw: Option<Handle>,
    #[cfg(feature = "win64-smoke")]
    win64_bundles: Vec<PendingBundle>,
    /// Vendor/device parsed from the win64 MMIO resource label
    /// (pci-manager mints it there); importer-bundle matching key.
    #[cfg(feature = "win64-smoke")]
    win64_device: Option<(u16, u16)>,
    /// Set when the win64 host exited cleanly (single-shot scenarios
    /// completed); blocks respawn loops. Crash exits take the
    /// quarantine circuit-breaker path instead.
    #[cfg(feature = "win64-smoke")]
    win64_done: bool,
    btl_service: Option<ManagedHost>,
    btl_generation: u64,
    btl_failed: bool,
    btl_ready: bool,
    audio_service: Option<ManagedHost>,
    audio_generation: u64,
    audio_failed: bool,
    audio_ready: bool,
    net_relaunches: u8,
    wlan_relaunches: u8,
    btl_relaunches: u8,
    audio_relaunches: u8,
    usb_inventory_vmo: Option<Vmo>,
    usb_inventory_generation: u64,
    active_keyboard_tx: Option<Channel>,
    ps2_kbd_rx: Option<Channel>,
    active_mouse_tx: Option<Channel>,
    /// A client asked for the keyboard service; keep (re)attaching
    /// sources as they appear instead of dropping the one-shot
    /// request when no source is online yet. Terminal sends
    /// `open:keyboard` exactly once at startup and gives up after a
    /// bounded timeout, so a dropped request here is unrecoverable
    /// for that boot — reply first, attach as sources come online.
    keyboard_requested: bool,
    /// Same latch for the mouse service (`open:mouse`).
    mouse_requested: bool,
    /// I2C-HID touchpad packet stream from init (`'m'` frames).
    touchpad_rx: Option<Channel>,
    net_wlan_bridged: bool,
    net_eth_bridged: bool,
    wlan_hxfs_attached: bool,
    btl_wlan_coex_bridged: bool,
    btl_hxfs_attached: bool,
    snd_audio_bridged: bool,
    audio_btl_bridged: bool,
    pci_bindings_settled: bool,
    /// Unique generation-grant authority delegated by init.
    key_broker: Option<Channel>,
    hxfs_generation: u64,
    hxfs_failed: bool,
    hxfs_ready: bool,
    /// ROADMAP Part I.1: set when hxfs-service reports the disk is
    /// deterministically unprovisioned (`service:hxfs:no-root`) or when its
    /// bring-up fails permanently. Flushed to init as `storage:degraded`
    /// exactly once so the splash settles immediately instead of waiting out
    /// its 30-second timeout on a drive that will never mount this boot.
    storage_degraded_pending: bool,
    /// Highest storage-stage percentage already flushed to init.
    storage_progress_sent: u8,
    /// Highest storage-stage percentage already reported to init.
    ///
    /// The boot splash requires monotonic progress, and these
    /// milestones can be observed more than once (a re-registration,
    /// a repeated ready message). Tracking the high-water mark here
    /// keeps DriverManager from ever asking the bar to move backwards.
    storage_progress: u8,
    /// Hxfs client channel DriverManager uses for its own package
    /// resolving, separate from the channels it hands to clients.
    hxfs_client: Option<Channel>,
    /// Whether the Hxblob package-resolve probe has already run.
    package_probe_done: bool,
    /// Whether the probe has logged that it started.
    package_probe_announced: bool,
    /// Whether the probe has logged that it is waiting for a channel.
    package_probe_waiting_logged: bool,
    /// Deadline (kernel monotonic 100 Hz ticks) for the probe.
    ///
    /// A retry COUNT is the wrong unit here: the main loop spins as
    /// fast as the scheduler allows, so a budget of N iterations
    /// expires in milliseconds while the service is legitimately busy
    /// behind the NVMe load. The probe waits on wall time instead.
    package_probe_deadline: Option<u64>,
    /// Id of the store request already sent, if any.
    package_probe_request: Option<u64>,
    /// Id of the resolve (open) request already sent, if any.
    package_probe_resolve_request: Option<u64>,
    /// Hash of the probe blob, once stored.
    ///
    /// The store step hands back a live view handle and the service
    /// keeps a small fixed table of them, so the probe must store
    /// exactly once and resume at the resolve step on later ticks.
    package_probe_hash: Option<[u8; 32]>,
    /// Streaming state for reading the resolved view across ticks.
    package_probe_stream: Option<crate::package_resolver::PackageStream>,
    /// Id of the negative-case (absent hash) open request, if sent.
    package_probe_absent_request: Option<u64>,
    acpi_manager: Option<ManagedHost>,
    acpi_manager_generation: u64,
    acpi_manager_restart: acpi_manager::RestartBackoff,
    acpi_manager_ready: bool,
    acpi_availability: acpi_manager::AvailabilityPolicy,
    acpi_init_watchdog: acpi_manager::WatchdogDeadline,
    acpi_namespace_initialized: bool,
    acpi_hpci_eligible: bool,
    /// Last `NamespaceInitialized` status/detail, exposed on the `pci`
    /// state line so a stalled boot chain is diagnosable without serial.
    acpi_init_status: i32,
    acpi_init_detail: u32,
    /// Set once the no-HPCI frozen path notified `pci-manager`.
    acpi_frozen_notified: bool,
    /// HPCI retain outcome: 0 never arrived, 1 retained, 2 no HMCF,
    /// 3 HMCF unreadable, 4 HPCI unreadable, 5 validation rejected.
    hpci_recv: u8,
    /// Last `PHASE_*` announced by the current acpi-manager generation.
    acpi_phase: u32,
    /// Post-mortem of the last generation that died before/at Ready.
    acpi_last_failure: Option<AcpiFailure>,
    /// KOID of the last acpi-manager process, kept after death so `ps -s`
    /// can still show a row once the restart budget is exhausted.
    acpi_last_koid: u64,
    /// Privileged userspace PCI Manager. PCI-9 starts it without physical
    /// config authority; no-root readiness is explicitly fail-closed.
    pci_manager: Option<ManagedHost>,
    /// Boot-selftest-only ring-3 client that invokes syscall 98 through a
    /// duplicate of the private ACPI-to-PCI write endpoint.
    #[allow(dead_code)]
    pci_hotplug_test: Option<ManagedHost>,
    /// Pending and active live DriverHost handoffs keyed by DeviceLease
    /// identity. These arrays are bounded so an event storm cannot turn
    /// driver launch into an allocation path.
    hotplug_pending: [Option<PendingHotplug>; MAX_HOTPLUG_HOSTS],
    hotplug_hosts: [Option<HotplugHost>; MAX_HOTPLUG_HOSTS],
    pci_manager_generation: u64,
    pci_manager_restart: pci_manager::RestartBackoff,
    pci_manager_ready: bool,
    acpi_tables: Option<Vmo>,
    acpi_broker: Option<Handle>,
    /// Duplicateable FADT SCI resource retained across ACPI manager restarts.
    acpi_sci_irq: Option<Handle>,
    /// Client end of the `driver-host-ec` service channel, duplicated
    /// into every acpi-manager generation.
    acpi_ec_host: Option<Handle>,
    /// Console control channel to `driver-host-ec` (PR-3 discovery:
    /// chip-ID probe + read-only RAM sweep), handed to tools through
    /// the registry (`open:ec-ctl`).
    ec_ctl: Option<Handle>,
    /// Whether init has sent either the SCI resource or the explicit
    /// no-SCI marker, so ACPI startup cannot race bootstrap delivery.
    acpi_sci_settled: bool,
    /// Peer of the private ACPI-to-PCI hotplug channel waiting for the
    /// current PCI manager generation.
    pci_hotplug_events: Option<Channel>,
    /// Immutable validated `HMCF` config-window snapshot retained for
    /// the current ACPI manager generation. Absent until one arrives;
    /// dropped on every manager restart so a stale generation can
    /// never be mistaken for the current one.
    hmcf: Option<Vmo>,
    /// Validated `HPCI` root-bridge table received from the current
    /// ACPI manager generation after bounded namespace initialization.
    hpci: Option<Vmo>,
    /// Validated `HIOM` IOMMU discovery snapshot received from the current
    /// ACPI manager generation (Stages N.1 & N.3).
    hiom: Option<Vmo>,
    /// Live `HPWR` v1 power, battery, AC, and thermal snapshot VMO published
    /// by the current ACPI manager generation.
    hpwr: Option<Vmo>,
    /// Latest AMD Zen SMN `THM_TCON_CUR_TMP` temperature in millidegrees C
    /// reported by PCI Manager (`Opcode::ThermalSample`).
    amd_zen_temp_mc: Option<i32>,
    /// Asynchronous poweroff/reboot quiesce state (`HxFS` checkpoint + `_PTS(5)`)
    /// driven cooperatively so `self.volume` keeps servicing NVMe flushes.
    pending_quiesce: Option<QuiesceState>,
    /// Validated `HPIN` read-only PCI inventory VMO published by PCI Manager
    /// for zero-bus-traffic `pci` CLI inspection (Stage D.3).
    pci_inventory_vmo: Option<Vmo>,
    /// Unique `PciConfigMint` authority delegated by `init` (AP-8/9).
    /// DriverManager is the only process besides `init` that holds it.
    /// Never duplicated, never re-transferred; used only to mint
    /// generation-bound read-only ECAM capabilities for the PCI Manager.
    config_mint: Option<Handle>,
    /// Unique `DeviceLeaseAuthority` capability delegated by `init` (AP-20).
    device_lease_authority: Option<Handle>,
    /// Whether the current PCI Manager generation received its config
    /// authority burst (or the explicit authority-settled sentinel).
    config_authority_handed_off: bool,
    /// Number of read-only config capabilities the kernel minted for the
    /// current generation (`None` until a mint succeeds). Reported in the
    /// `query:pci:vmo` failure reply so bare-metal bring-up can tell
    /// "no HMCF" from "mint rejected" from "mapped but no HPCI" without
    /// a serial log.
    config_minted: Option<usize>,
    /// Whether the current PCI Manager generation received `DeviceLeaseAuthority`.
    pci_device_lease_handed_off: bool,
    /// Whether boot DMA geometry was sent to the current PCI Manager generation.
    pci_storage_boot_handed_off: bool,
    /// Whether the current PCI Manager generation reported
    /// [`pci_manager::Status::ConfigAuthorityReady`].
    pci_config_authority_ready: bool,
    /// Whether the current PCI Manager generation already received the
    /// `HPCI` root-bridge table for this boot/generation pair.
    pci_roots_handed_off: bool,
    /// Whether the current PCI Manager generation already received the
    /// `HIOM` IOMMU discovery VMO for this boot/generation pair.
    pci_iommu_handed_off: bool,
    /// Whether DriverManager initiated the B.4 write-authority upgrade
    /// after `HPCI` acceptance (AP-17).
    pci_write_upgrade_requested: bool,
    /// Write-upgrade progress stage for the boot-chain state line:
    /// 0=idle, 1=prepare sent, 2=`WriteUpgradePrepared` received,
    /// 3=`WriteAuthorityComplete` sent, 4=`WriteAuthorityReady` received.
    pci_write_upgrade_stage: u8,
    /// First failure observed while handing off the write authority
    /// (0=none): 1=HMCF unreadable, 2=authority missing, 3=mint count
    /// mismatch, 4=capability missing, 5=RW handle transfer failed,
    /// 6=sentinel delivery failed, 7=mint rejected.
    pci_write_upgrade_error: u8,
    /// Whether the current PCI Manager generation reported
    /// [`pci_manager::Status::WriteAuthorityReady`] (AP-17).
    pci_write_authority_ready: bool,
    /// Read-only `DeviceLease` handles received from PCI Manager (AP-21).
    pci_bound_leases: [Option<Handle>; 16],
    pci_bound_leases_len: usize,
    /// Narrow lease-minted `Resource` handles received from PCI Manager (AP-21).
    pci_bound_resources: [Option<Handle>; 32],
    pci_bound_resources_len: usize,
    /// Whether the private ACPI ↔ PCI mediation channel pair was
    /// established for the current (PCI, ACPI) generation combination.
    config_mediation_established: bool,
    /// ACPI config authority decision reached its final state for the
    /// current ACPI generation (ready processed or restart budget
    /// exhausted). Gates the settle-with-zero sentinel so a PCI Manager
    /// started before ACPI settles is not told "no snapshot" prematurely.
    acpi_authority_settled: bool,
    registry_channel: Option<Channel>,
    query_channels: [Option<Channel>; 8],
    /// Ticks each pool slot has been held without a single request on it.
    query_idle: [u32; 8],
    fs: FileSystemService,
    volume: VolumeManagerService,
    devfs: DevFsService,
    blobfs: BlobFsService,
    heartbeat_count: u64,
    /// Per-driver-host crash trackers (Phase 4 quarantine wiring), keyed
    /// by host name and created lazily on first recorded crash. Driver
    /// hosts only — acpi/pci managers keep their bespoke RestartBackoff.
    crash_trackers: Vec<(String, CrashTracker)>,
    acpi_heartbeat_count: u64,
    nvme_heartbeat_count: u64,
    bootfs_loaded: bool,
    storage_boot: Option<storage_boot::StorageBootInfo>,
    storage_off: bool,
    storage_skipped_pending: bool,
    storage_skipped_sent: bool,
    nvme_lease_ro: Option<Handle>,
    /// First failure tail the NVMe host reported (`:reason...`), kept
    /// for the `ps -s` row (`failed:reason`).
    nvme_failure: [u8; 64],
    /// Valid length of `nvme_failure`.
    nvme_failure_len: u8,
    nvme_lease_rw: Option<Handle>,
    net_lease_rw: Option<Handle>,
    wlan_lease_rw: Option<Handle>,
    snd_lease_ro: Option<Handle>,
    snd_lease_rw: Option<Handle>,
    eth_lease_ro: Option<Handle>,
    eth_lease_rw: Option<Handle>,
    nvme_boot_driver: Option<BootDriverSpec>,
    /// Resource handles received from init but not yet forwarded to
    /// their target drivers. Indexed implicitly by driver name via a
    /// linear scan; the number of drivers is small in the MVP so no
    /// hash-map is warranted.
    pending_resources: [PendingResources; 24],
    pending_resource_count: usize,
    /// Driver names for which init has signalled that every
    /// declared resource grant has been transferred. Populated by
    /// `manifest:grants-complete:<driver>` control messages from
    /// init; consulted by [`try_start_pending_hosts`] before it
    /// spawns any host. A driver never spawns until its name
    /// appears here (or the driver declares zero grants in its
    /// manifest, in which case init still sends the signal so the
    /// two paths converge).
    grants_ready: [[u8; 32]; MAX_TRACKED_HOSTS],
    grants_ready_len: [usize; MAX_TRACKED_HOSTS],
    grants_ready_count: usize,
    /// ROADMAP Part I.1: the standalone UEFI/NVMe installer (`/bin/install.elf`).
    ///
    /// `installer_hbi` is the complete verified HBI image init forwarded over
    /// the bootstrap channel; DriverManager duplicates it into the installer so
    /// the installer can extract the embedded kernel and write the byte-exact
    /// image to the ESP. `installer` is the live supervised process.
    /// `installer_started`/`installer_done`/`installer_failed` track the
    /// one-shot lifecycle so the installer is never spawned twice and the
    /// outcome is reported to init exactly once.
    installer_hbi: Option<Vmo>,
    installer_auto: bool,
    /// Set when hxfs-service reported the disk deterministically
    /// unprovisioned (`service:hxfs:no-root`). `install.auto=1` only fires
    /// on an unprovisioned disk — reinstalling over a provisioned volume is
    /// destructive and stays an explicit `install:run` operation.
    storage_unprovisioned: bool,
    /// ROADMAP Part I.1 A/B boot markers: one-shot latch for the ESP
    /// boot-marker pass (see `esp_state`). Set on the first pass once the
    /// NVMe namespace is online, successful or not — a failed pass stays
    /// failed for this boot rather than retrying every tick.
    esp_markers_done: bool,
    /// Direct NVMe-host block device kept alive for the deferred
    /// `/boot-confirm` write once the boot proves healthy.
    esp_block: Option<esp_state::EspDevice>,
    /// The `/boot-attempt` record (`"<slot> <counter>"`) written for this
    /// boot; copied to `/boot-confirm` at the health point.
    esp_attempt_record: Option<String>,
    /// Run-loop iterations the HxFS root has stayed up; at
    /// `esp_state::STORAGE_HEALTH_TICKS` the boot is confirmed healthy.
    storage_health_ticks: u32,
    /// One-shot latch for the `/boot-confirm` write; re-armed whenever an
    /// hxfs-service generation reports ready (including the live post-install
    /// restart, which must re-prove health).
    esp_confirm_done: bool,
    installer: Option<ManagedHost>,
    installer_started: bool,
    installer_done: bool,
    installer_failed: bool,
}

const MAX_TRACKED_HOSTS: usize = 24;

/// Messages one channel may be served per main-loop tick.
///
/// DriverManager owns the boot main loop: every host, the registry
/// and the Hxblob package probe are driven from the same pass. A
/// peer that keeps talking must therefore never hold the loop inside
/// a single `poll_*`. Draining "until empty" is only safe against a
/// peer that eventually goes quiet, which the NVMe host under the
/// high queue-depth soak is not.
const POLL_BUDGET_PER_TICK: u32 = 64;
/// Bounded relaunches for late userspace services after their bootstrap
/// channel closes (crash). Launch-time failures stay permanent.
const SERVICE_RELAUNCH_LIMIT: u8 = 3;

/// How many supervision ticks an unused query channel may sit in the pool
/// before it is reclaimed. A client that never sends a request on the channel
/// it was handed is either gone or failed its handshake and left the queued
/// capability unread; without eviction those slots leak and every later
/// `open:query` is refused with `err:query:full`.
const QUERY_IDLE_EVICT_TICKS: u32 = 3000;
const ACPI_MANAGER_MAX_RESTARTS: u8 = 3;
const ACPI_MANAGER_RESTART_BASE_TICKS: u64 = 10;
const ACPI_MANAGER_INIT_WATCHDOG_TICKS: u64 = 1000;
const PCI_MANAGER_MAX_RESTARTS: u8 = 3;
const PCI_MANAGER_RESTART_BASE_TICKS: u64 = 100;

struct ManagedHost {
    process: Process,
    bootstrap: Channel,
}

struct HotplugLabel {
    buf: [u8; HOTPLUG_LABEL_CAP],
    len: usize,
}

impl HotplugLabel {
    const fn new() -> Self {
        Self {
            buf: [0; HOTPLUG_LABEL_CAP],
            len: 0,
        }
    }

    fn as_bytes(&self) -> &[u8] {
        &self.buf[..self.len]
    }
}

impl core::fmt::Write for HotplugLabel {
    fn write_str(&mut self, value: &str) -> core::fmt::Result {
        let available = self.buf.len().saturating_sub(self.len);
        if value.len() > available {
            return Err(core::fmt::Error);
        }
        self.buf[self.len..self.len + value.len()].copy_from_slice(value.as_bytes());
        self.len += value.len();
        Ok(())
    }
}

struct HotplugResourceSlot {
    kind: pci_hotplug::HotplugResourceKind,
    base: u64,
    len: u64,
    exclusive: bool,
    handle: Option<Handle>,
}

impl HotplugResourceSlot {
    const fn empty() -> Self {
        Self {
            kind: pci_hotplug::HotplugResourceKind::None,
            base: 0,
            len: 0,
            exclusive: false,
            handle: None,
        }
    }
}

struct PendingHotplug {
    request: pci_hotplug::HotplugHandoff,
    lease: Option<Handle>,
    resources: [HotplugResourceSlot; HOTPLUG_RESOURCE_COUNT],
}

impl PendingHotplug {
    fn new(request: pci_hotplug::HotplugHandoff, lease: Handle) -> Self {
        Self {
            request,
            lease: Some(lease),
            resources: [const { HotplugResourceSlot::empty() }; HOTPLUG_RESOURCE_COUNT],
        }
    }

    fn resource_index(kind: pci_hotplug::HotplugResourceKind) -> Option<usize> {
        match kind {
            pci_hotplug::HotplugResourceKind::Mmio => Some(0),
            pci_hotplug::HotplugResourceKind::Irq => Some(1),
            pci_hotplug::HotplugResourceKind::DmaPool => Some(2),
            pci_hotplug::HotplugResourceKind::None | pci_hotplug::HotplugResourceKind::Lease => {
                None
            }
        }
    }

    fn complete(&self) -> bool {
        self.lease.is_some() && self.resources.iter().all(|slot| slot.handle.is_some())
    }
}

struct HotplugHost {
    request: pci_hotplug::HotplugHandoff,
    process: Process,
    bootstrap: Channel,
    lease: Handle,
    ready_reported: bool,
}

fn parse_nvme_boot_driver_spec(bytes: &[u8]) -> Option<BootDriverSpec> {
    let header_len = 8usize;
    let entry_len = hbi_boot::PATH_BYTES * 2 + 4;
    if bytes.len() < header_len {
        return None;
    }
    let header = hbi_boot::BootDriverManifestHeader {
        magic: read_u32(bytes, 0)?,
        version: read_u16(bytes, 4)?,
        entry_count: read_u16(bytes, 6)?,
    };
    if !hbi_boot::validate_header(header) {
        return None;
    }
    let count = header.entry_count as usize;
    let total = header_len.checked_add(count.checked_mul(entry_len)?)?;
    if bytes.len() < total {
        return None;
    }
    let mut idx = 0usize;
    while idx < count {
        let base = header_len + idx * entry_len;
        let flags = read_u32(bytes, base + hbi_boot::PATH_BYTES * 2)?;
        if flags == 0 {
            let mut spec = BootDriverSpec::empty();
            let elf = bytes.get(base..base + hbi_boot::PATH_BYTES)?;
            let manifest =
                bytes.get(base + hbi_boot::PATH_BYTES..base + hbi_boot::PATH_BYTES * 2)?;
            spec.elf_path_len = copy_nul_terminated(elf, &mut spec.elf_path);
            spec.manifest_path_len = copy_nul_terminated(manifest, &mut spec.manifest_path);
            if spec.manifest_path() == "/manifests/drivers.hcr" {
                return Some(spec);
            }
        }
        idx += 1;
    }
    None
}

fn copy_nul_terminated(src: &[u8], dst: &mut [u8]) -> usize {
    let mut len = 0usize;
    while len < src.len() && len < dst.len() && src[len] != 0 {
        dst[len] = src[len];
        len += 1;
    }
    len
}

fn read_u16(bytes: &[u8], offset: usize) -> Option<u16> {
    Some(u16::from_le_bytes([
        *bytes.get(offset)?,
        *bytes.get(offset + 1)?,
    ]))
}

fn read_u32(bytes: &[u8], offset: usize) -> Option<u32> {
    Some(u32::from_le_bytes([
        *bytes.get(offset)?,
        *bytes.get(offset + 1)?,
        *bytes.get(offset + 2)?,
        *bytes.get(offset + 3)?,
    ]))
}

impl DriverManager {
    /// Create DriverManager state from static manifests.
    pub fn new() -> Self {
        let mut registry = ServiceRegistry::new();
        registry.populate_from_manifests();
        Self {
            registry,
            input_host: None,
            nvme_host: None,
            hxfs_service: None,
            net_service: None,
            net_generation: 0,
            net_failed: false,
            net_ready: false,
            wlan_service: None,
            wlan_generation: 0,
            wlan_failed: false,
            wlan_ready: false,
            xhci_slots: [const { XhciSlot::empty() }; MAX_XHCI_SLOTS],
            snd_host: None,
            snd_generation: 0,
            snd_failed: false,
            snd_ready: false,
            eth_host: None,
            eth_generation: 0,
            eth_failed: false,
            eth_ready: false,
            win64_host: None,
            win64_generation: 0,
            win64_failed: false,
            win64_ready: false,
            net_win64_bridged: false,
            win64_lease_ro: None,
            win64_lease_rw: None,
            #[cfg(feature = "win64-smoke")]
            win64_bundles: Vec::new(),
            #[cfg(feature = "win64-smoke")]
            win64_device: None,
            #[cfg(feature = "win64-smoke")]
            win64_done: false,
            btl_service: None,
            btl_generation: 0,
            btl_failed: false,
            btl_ready: false,
            audio_service: None,
            audio_generation: 0,
            audio_failed: false,
            audio_ready: false,
            net_relaunches: 0,
            wlan_relaunches: 0,
            btl_relaunches: 0,
            audio_relaunches: 0,
            usb_inventory_vmo: None,
            usb_inventory_generation: 0,
            active_keyboard_tx: None,
            ps2_kbd_rx: None,
            active_mouse_tx: None,
            keyboard_requested: false,
            mouse_requested: false,
            touchpad_rx: None,
            net_wlan_bridged: false,
            net_eth_bridged: false,
            wlan_hxfs_attached: false,
            btl_wlan_coex_bridged: false,
            btl_hxfs_attached: false,
            snd_audio_bridged: false,
            audio_btl_bridged: false,
            pci_bindings_settled: false,
            key_broker: None,
            hxfs_generation: 0,
            hxfs_failed: false,
            storage_degraded_pending: false,
            hxfs_ready: false,
            storage_progress: 0,
            storage_progress_sent: 0,
            hxfs_client: None,
            package_probe_done: false,
            package_probe_announced: false,
            package_probe_waiting_logged: false,
            package_probe_deadline: None,
            package_probe_request: None,
            package_probe_resolve_request: None,
            package_probe_hash: None,
            package_probe_stream: None,
            package_probe_absent_request: None,
            acpi_manager: None,
            acpi_manager_generation: 0,
            acpi_manager_restart: acpi_manager::RestartBackoff::new(),
            acpi_manager_ready: false,
            acpi_availability: acpi_manager::AvailabilityPolicy::new(),
            acpi_init_watchdog: acpi_manager::WatchdogDeadline::new(),
            acpi_namespace_initialized: false,
            acpi_hpci_eligible: false,
            acpi_init_status: 0,
            acpi_init_detail: 0,
            acpi_frozen_notified: false,
            hpci_recv: 0,
            acpi_phase: 0,
            acpi_last_failure: None,
            acpi_last_koid: 0,
            pci_manager: None,
            pci_hotplug_test: None,
            hotplug_pending: [const { None }; MAX_HOTPLUG_HOSTS],
            hotplug_hosts: [const { None }; MAX_HOTPLUG_HOSTS],
            pci_manager_generation: 0,
            pci_manager_restart: pci_manager::RestartBackoff::new(),
            pci_manager_ready: false,
            acpi_tables: None,
            acpi_broker: None,
            acpi_sci_irq: None,
            acpi_ec_host: None,
            ec_ctl: None,
            acpi_sci_settled: false,
            pci_hotplug_events: None,
            hmcf: None,
            hpci: None,
            hiom: None,
            hpwr: None,
            amd_zen_temp_mc: None,
            pending_quiesce: None,
            pci_inventory_vmo: None,
            config_mint: None,
            device_lease_authority: None,
            config_authority_handed_off: false,
            config_minted: None,
            pci_device_lease_handed_off: false,
            pci_storage_boot_handed_off: false,
            pci_config_authority_ready: false,
            pci_roots_handed_off: false,
            pci_iommu_handed_off: false,
            pci_write_upgrade_requested: false,
            pci_write_upgrade_stage: 0,
            pci_write_upgrade_error: 0,
            pci_write_authority_ready: false,
            pci_bound_leases: [const { None }; 16],
            pci_bound_leases_len: 0,
            pci_bound_resources: [const { None }; 32],
            pci_bound_resources_len: 0,
            config_mediation_established: false,
            acpi_authority_settled: false,
            registry_channel: None,
            query_channels: [const { None }; 8],
            query_idle: [0; 8],
            fs: FileSystemService::new(),
            volume: VolumeManagerService::new(),
            devfs: DevFsService::new(),
            blobfs: BlobFsService::new(),
            heartbeat_count: 0,
            crash_trackers: Vec::new(),
            acpi_heartbeat_count: 0,
            nvme_heartbeat_count: 0,
            bootfs_loaded: false,
            storage_boot: None,
            storage_off: false,
            storage_skipped_pending: false,
            storage_skipped_sent: false,
            nvme_lease_ro: None,
            nvme_failure: [0; 64],
            nvme_failure_len: 0,
            nvme_lease_rw: None,
            net_lease_rw: None,
            wlan_lease_rw: None,
            snd_lease_ro: None,
            snd_lease_rw: None,
            eth_lease_ro: None,
            eth_lease_rw: None,
            nvme_boot_driver: None,
            pending_resources: [const { PendingResources::empty() }; 24],
            pending_resource_count: 0,
            grants_ready: [[0; 32]; MAX_TRACKED_HOSTS],
            grants_ready_len: [0; MAX_TRACKED_HOSTS],
            grants_ready_count: 0,
            installer_hbi: None,
            installer_auto: false,
            storage_unprovisioned: false,
            esp_markers_done: false,
            esp_block: None,
            esp_attempt_record: None,
            storage_health_ticks: 0,
            esp_confirm_done: false,
            installer: None,
            installer_started: false,
            installer_done: false,
            installer_failed: false,
        }
    }

    fn mark_driver_grants_ready(&mut self, driver: &[u8]) {
        if self.grants_ready_count >= self.grants_ready.len() {
            println!("[driver-manager] grants-ready table full, ignoring");
            return;
        }
        // De-dup: init may retransmit if a message races. Silently
        // ignore duplicates rather than blowing the small table.
        for i in 0..self.grants_ready_count {
            if &self.grants_ready[i][..self.grants_ready_len[i]] == driver {
                return;
            }
        }
        let idx = self.grants_ready_count;
        let take = driver.len().min(self.grants_ready[idx].len());
        self.grants_ready[idx][..take].copy_from_slice(&driver[..take]);
        self.grants_ready_len[idx] = take;
        self.grants_ready_count += 1;
        println!(
            "[driver-manager] grants-complete for {}",
            core::str::from_utf8(driver).unwrap_or("?")
        );
    }

    fn driver_grants_ready(&self, driver: &[u8]) -> bool {
        for i in 0..self.grants_ready_count {
            if &self.grants_ready[i][..self.grants_ready_len[i]] == driver {
                return true;
            }
        }
        false
    }

    /// Called every time either the BOOTFS VMO or a
    /// `manifest:grants-complete` message lands. Attempts to spawn
    /// each declared host whose prerequisites have all arrived;
    /// hosts whose grants are still in flight are silently skipped
    /// and will be picked up on the next tick.
    fn try_start_pending_hosts(&mut self) {
        if self.bootfs_loaded
            && self.input_host.is_none()
            && self.driver_grants_ready(b"input-host")
        {
            self.start_input_host();
        }
        if self.bootfs_loaded
            && self.nvme_host.is_none()
            && !self.storage_off
            && self.nvme_lease_ro.is_some()
            && self.driver_grants_ready(NVME_DRIVER_NAME)
            && self.nvme_boot_driver.is_some()
        {
            self.start_nvme_host();
        }
        self.try_start_net_service();
        self.try_start_wlan_service();
        self.try_start_xhci_host();
        self.try_start_snd_host();
        self.try_start_eth_host();
        #[cfg(feature = "win64-smoke")]
        self.try_start_win64_host();
        self.try_start_btl_service();
        self.try_start_audio_service();
    }

    fn record_resource_handle(&mut self, label: &[u8], handle: Handle) {
        // win64-smoke: capture the vendor/device pci-manager embeds
        // in the win64 MMIO label (`...:mmio:<ven>:<dev>:...`) for
        // importer-bundle matching at host spawn time.
        #[cfg(feature = "win64-smoke")]
        {
            if let Some(rest) = label.strip_prefix(b"resource:driver-host-win64:mmio:") {
                let mut parts = rest.split(|&b| b == b':');
                let ven = parts.next().and_then(parse_hex_u16_bytes);
                let dev = parts.next().and_then(parse_hex_u16_bytes);
                if let (Some(ven), Some(dev)) = (ven, dev) {
                    self.win64_device = Some((ven, dev));
                }
            }
        }
        // Label format is `resource:<driver>:<kind>:<base>:<len>:<mode>`.
        let tail = &label[RESOURCE_LABEL_PREFIX.len()..];
        let Some(colon) = tail.iter().position(|&b| b == b':') else {
            println!("[driver-manager] malformed resource label, dropping handle");
            drop(handle);
            return;
        };
        let driver = &tail[..colon];
        let bucket = self.find_or_create_bucket(driver);
        let Some(bucket) = bucket else {
            println!(
                "[driver-manager] no bucket for driver {:?}; dropping handle",
                core::str::from_utf8(driver).unwrap_or("?")
            );
            drop(handle);
            return;
        };
        if bucket.count >= MAX_PENDING_RESOURCES_PER_DRIVER {
            println!(
                "[driver-manager] resource bucket full for {}; dropping handle",
                bucket.driver_name()
            );
            drop(handle);
            return;
        }
        let slot = &mut bucket.entries[bucket.count];
        let take = label.len().min(slot.label.len());
        slot.label[..take].copy_from_slice(&label[..take]);
        slot.label_len = take;
        slot.handle = Some(handle);
        bucket.count += 1;
    }

    fn record_critical_intent(&mut self, driver_name: &[u8]) {
        let bucket = self.find_or_create_bucket(driver_name);
        let Some(bucket) = bucket else {
            println!(
                "[driver-manager] no bucket for critical intent {:?}",
                core::str::from_utf8(driver_name).unwrap_or("?")
            );
            return;
        };
        bucket.critical_requested = true;
    }

    fn find_or_create_bucket(&mut self, driver: &[u8]) -> Option<&mut PendingResources> {
        // Linear search first (tiny N; simpler than a map and avoids
        // an alloc).
        for i in 0..self.pending_resource_count {
            if &self.pending_resources[i].driver[..self.pending_resources[i].driver_len] == driver {
                return Some(&mut self.pending_resources[i]);
            }
        }
        if self.pending_resource_count >= self.pending_resources.len() {
            return None;
        }
        let idx = self.pending_resource_count;
        let bucket = &mut self.pending_resources[idx];
        let take = driver.len().min(bucket.driver.len());
        bucket.driver[..take].copy_from_slice(&driver[..take]);
        bucket.driver_len = take;
        self.pending_resource_count += 1;
        Some(&mut self.pending_resources[idx])
    }

    /// Take (removing) the pending resource bucket for `driver`, if any.
    fn take_pending_bucket(&mut self, driver: &[u8]) -> Option<PendingResources> {
        for i in 0..self.pending_resource_count {
            if &self.pending_resources[i].driver[..self.pending_resources[i].driver_len] == driver {
                // Swap the last-used slot into place to keep the
                // occupied range compact without an alloc.
                self.pending_resource_count -= 1;
                let last = self.pending_resource_count;
                let taken =
                    core::mem::replace(&mut self.pending_resources[i], PendingResources::empty());
                if i != last {
                    let moved = core::mem::replace(
                        &mut self.pending_resources[last],
                        PendingResources::empty(),
                    );
                    self.pending_resources[i] = moved;
                }
                return Some(taken);
            }
        }
        None
    }

    /// Launch the input DriverHost and wait until mandatory services are ready.
    pub fn start_input_host(&mut self) {
        // Quarantine circuit breaker: KEYBOARD_SERVICE_FAILED records
        // crashes; a failing input host parks here until backoff
        // expires instead of respawn-looping.
        if !self.driver_host_available("input-host", self.quarantine_now_ms()) {
            return;
        }
        self.describe_manifest();
        let bootfs = match self.fs.bootfs() {
            Some(b) => b,
            None => {
                println!("[driver-manager] cannot start drivers: BOOTFS not loaded");
                return;
            }
        };

        let vmo = match self.fs.vmo() {
            Some(v) => v,
            None => return,
        };

        // 1. Read the manifest for input-host from HIVE
        // (/manifests/drivers.hcr) — the only manifest source since
        // the hard cutover; there is no .hdriver fallback.
        let manifest = match crate::hive_manifest::load_manifest(bootfs, "input-host") {
            Some(m) => {
                println!(
                    "[driver-manager] manifest from HIVE drivers.hcr: host={} elf={}",
                    m.name_as_str(),
                    m.elf_path_as_str()
                );
                m
            }
            None => {
                println!(
                    "[driver-manager] HIVE manifest missing for input-host (/manifests/drivers.hcr); not launching"
                );
                return;
            }
        };

        println!(
            "[driver-manager] manifest loaded: host={} elf={}",
            manifest.name_as_str(),
            manifest.elf_path_as_str()
        );

        // 2. Find the ELF in BOOTFS.
        let elf_path = manifest.elf_path_as_str();
        let entry = match bootfs.get_entry(elf_path) {
            Ok(Some(e)) => e,
            _ => {
                println!("[driver-manager] ELF not found in BOOTFS: {}", elf_path);
                return;
            }
        };

        // 3. Launch DriverHost.
        // Prefer the build-time embedded ELF (reliable). Fall back to BOOTFS VMO
        // launch if embedding is unavailable for some reason.
        let launched = libcanvas::process::spawn_elf(manifest.name_as_str(), INPUT_HOST_ELF)
            .or_else(|e| {
                println!(
                    "[driver-manager] embedded launch failed ({}), trying BOOTFS VMO",
                    e.as_str()
                );
                let _ = entry; // used only for VMO path
                let _ = vmo;
                libcanvas::process::spawn_elf_from_vmo(
                    manifest.name_as_str(),
                    vmo,
                    entry.offset,
                    entry.len,
                )
            });
        match launched {
            Ok((process, bootstrap)) => {
                println!(
                    "[driver-manager] launched DriverHost {}",
                    manifest.name_as_str()
                );
                // Forward every manifest-driven Resource handle init
                // buffered for this driver. This closes the PR-C
                // limitation (handles were minted but never delivered
                // to the driver process) end-to-end.
                self.forward_pending_resources(manifest.name_as_str(), &bootstrap, &process);
                self.input_host = Some(ManagedHost { process, bootstrap });
                self.wait_for_input_host_ready();
            }
            Err(e) => {
                println!(
                    "[driver-manager] failed to launch DriverHost {}: {}",
                    manifest.name_as_str(),
                    e.as_str()
                );
                self.registry.mark_failed("keyboard");
                self.on_driver_host_crash(manifest.name_as_str());
            }
        }
    }

    fn install_storage_boot_info(&mut self, vmo: Vmo) {
        let mut bytes = [0u8; storage_boot::MAX_ENCODED_BYTES];
        let read = match vmo.read(0, &mut bytes) {
            Ok(n) => n,
            Err(error) => {
                println!(
                    "[driver-manager] storage boot-info read failed: {}",
                    error.as_str()
                );
                return;
            }
        };
        let Some(info) = storage_boot::decode(&bytes[..read]) else {
            println!("[driver-manager] storage boot-info parse failed");
            return;
        };
        if info.storage_off() {
            self.storage_off = true;
        }
        println!(
            "[driver-manager] storage boot-info: dma={:#x}+{:#x} storage_off={}",
            info.dma_pool.base,
            info.dma_pool.len,
            info.storage_off()
        );
        self.storage_boot = Some(info);
        self.maybe_handoff_storage_boot_info();
        self.try_start_pending_hosts();
    }

    fn load_boot_driver_manifest(&mut self) {
        if self.nvme_boot_driver.is_some() {
            return;
        }
        let Some(bootfs) = self.fs.bootfs() else {
            return;
        };
        let mut bytes = [0u8; 1024];
        let Ok(n) = bootfs.read_file("/storage/boot-drivers.manifest", &mut bytes) else {
            println!("[driver-manager] no storage boot-driver manifest in BOOTFS");
            return;
        };
        let Some(spec) = parse_nvme_boot_driver_spec(&bytes[..n]) else {
            println!("[driver-manager] storage boot-driver manifest has no NVMe entry");
            return;
        };
        println!(
            "[driver-manager] boot driver manifest: nvme elf={} manifest={}",
            spec.elf_path(),
            spec.manifest_path()
        );
        self.nvme_boot_driver = Some(spec);
        self.try_start_pending_hosts();
    }

    fn start_nvme_host(&mut self) {
        // Quarantine circuit breaker: a crash-looping NVMe host
        // parks here until its backoff expires (launch failures
        // record crashes via on_driver_host_crash); the pending-hosts
        // tick retries after expiry.
        if !self.driver_host_available("driver-host-nvme", self.quarantine_now_ms()) {
            return;
        }
        let Some(spec) = self.nvme_boot_driver else {
            return;
        };
        let Some(bootfs) = self.fs.bootfs() else {
            return;
        };
        let Some(vmo) = self.fs.vmo() else {
            return;
        };
        // HIVE only (see start_input_host): manifest comes from
        // /manifests/drivers.hcr; the boot-driver spec supplies the
        // ELF path inside BOOTFS.
        let manifest = match crate::hive_manifest::load_manifest(bootfs, "driver-host-nvme") {
            Some(m) => {
                println!(
                    "[driver-manager] NVMe manifest from HIVE drivers.hcr: host={} elf={}",
                    m.name_as_str(),
                    m.elf_path_as_str()
                );
                m
            }
            None => {
                println!(
                    "[driver-manager] HIVE manifest missing for driver-host-nvme (/manifests/drivers.hcr); not launching"
                );
                return;
            }
        };
        if manifest.name_as_str().as_bytes() != NVME_DRIVER_NAME {
            println!("[driver-manager] NVMe manifest name mismatch");
            return;
        }
        let elf_path = spec.elf_path();
        let entry = match bootfs.get_entry(elf_path) {
            Ok(Some(entry)) => entry,
            _ => {
                println!("[driver-manager] NVMe DriverHost ELF missing: {}", elf_path);
                return;
            }
        };
        let launched = libcanvas::process::spawn_elf_from_vmo(
            manifest.name_as_str(),
            vmo,
            entry.offset,
            entry.len,
        );
        match launched {
            Ok((process, bootstrap)) => {
                println!("[driver-manager] launched NVMe DriverHost from HBI BOOTFS");
                if let Some(ro_lease) = self.nvme_lease_ro.take() {
                    let _ = bootstrap.write_handle(pci_manager::DEVICE_LEASE_RO_LABEL, ro_lease);
                }
                self.forward_pending_resources(manifest.name_as_str(), &bootstrap, &process);
                self.nvme_host = Some(ManagedHost { process, bootstrap });
                self.wait_for_nvme_host_ready();
            }
            Err(error) => {
                println!(
                    "[driver-manager] failed to launch NVMe DriverHost: {}",
                    error.as_str()
                );
                self.registry.mark_failed("block:nvme");
                self.on_driver_host_crash(manifest.name_as_str());
            }
        }
    }

    /// Main supervision loop.
    pub fn run(&mut self, init_bootstrap: Channel) -> ! {
        loop {
            self.poll_init_bootstrap(&init_bootstrap);
            self.poll_registry_requests();
            self.poll_query_channels();
            self.fs.poll();
            let nvme_online = self.registry.state("block:nvme") == Some(ServiceState::Online);
            self.volume.poll(
                self.nvme_host.as_ref().map(|host| &host.bootstrap),
                nvme_online,
            );
            self.try_start_hxfs_service(nvme_online);
            // ROADMAP Part I.1 A/B boot markers: one-shot ESP pass on the
            // first tick with the NVMe namespace online. The pass does
            // blocking FAT I/O over a *direct* host channel (never the
            // volume-service proxy, which DriverManager's own loop serves),
            // so blocking here cannot deadlock the loop.
            if nvme_online && !self.esp_markers_done {
                self.esp_markers_done = true;
                self.init_esp_state();
            }
            self.try_start_net_service();
            self.try_start_wlan_service();
            self.try_start_xhci_host();
            self.try_start_snd_host();
            self.try_start_eth_host();
            self.try_start_btl_service();
            self.try_start_audio_service();
            self.blobfs.poll(
                &mut self.volume,
                self.nvme_host.as_ref().map(|host| &host.bootstrap),
                nvme_online,
            );
            let usb_block_online = self.registry.state("block:usb") == Some(ServiceState::Online);
            let usb_block_bootstrap = self
                .xhci_slots
                .iter()
                .find(|s| s.block_online && !s.failed)
                .and_then(|s| s.host.as_ref())
                .or_else(|| self.xhci_slots.iter().find_map(|s| s.host.as_ref()))
                .map(|host| &host.bootstrap);
            self.devfs.poll(
                &mut self.volume,
                self.nvme_host.as_ref().map(|host| &host.bootstrap),
                nvme_online,
                usb_block_bootstrap,
                usb_block_online,
            );
            self.poll_input_host();
            self.poll_xhci_host();
            self.poll_snd_host();
            self.poll_eth_host();
            #[cfg(feature = "win64-smoke")]
            self.poll_win64_host();
            self.poll_keyboard_mux();
            self.poll_mouse_mux();
            // Attach keyboard/mouse sources that came online after
            // the client's one-shot open request (see
            // `keyboard_requested`). Steady state is a few presence
            // checks per tick: every source is already attached.
            if self.keyboard_requested {
                self.attach_available_keyboard_sources();
            }
            if self.mouse_requested {
                self.attach_available_mouse_sources();
            }
            self.poll_nvme_host();
            self.poll_hxfs_service();
            // Health window: count the iterations the HxFS root stays up;
            // past the threshold write `/boot-confirm` so the next boot can
            // tell "healthy" from "previous boot died before the health
            // point" (see esp_state).
            if self.hxfs_ready && !self.esp_confirm_done {
                self.storage_health_ticks = self.storage_health_ticks.saturating_add(1);
                if self.storage_health_ticks >= esp_state::STORAGE_HEALTH_TICKS {
                    self.esp_confirm_done = true;
                    self.confirm_boot_health();
                }
            }
            self.poll_installer();
            self.poll_net_service();
            self.poll_wlan_service();
            self.poll_btl_service();
            self.poll_audio_service();
            self.try_start_net_service();
            self.try_start_wlan_service();
            self.try_start_btl_service();
            self.try_start_audio_service();
            self.probe_package_resolving();
            self.poll_acpi_manager();
            self.try_start_acpi_manager();
            self.poll_pci_manager();
            self.poll_hotplug_hosts();
            self.try_start_pci_manager();
            #[cfg(feature = "hotplug-test")]
            self.poll_pci_hotplug_test();
            self.poll_quiesce(&init_bootstrap);
            self.flush_storage_progress(&init_bootstrap);
            self.flush_installer_result(&init_bootstrap);
            self.wait_until_active(&init_bootstrap);
        }
    }

    fn wait_until_active(&self, init_bootstrap: &Channel) {
        let awaited = libcanvas::Signals::READABLE | libcanvas::Signals::PEER_CLOSED;
        let mut items = [libcanvas::WaitItem::new(init_bootstrap.handle().raw(), awaited, 0);
            libcanvas::waitset::MAX_ITEMS];
        let mut count = 1usize;
        let mut push_raw = |raw: huesos_abi::HandleValue, sig: libcanvas::Signals| {
            if count < items.len() {
                items[count] = libcanvas::WaitItem::new(raw, sig, count as u64);
                count += 1;
            }
        };
        self.volume.push_wait_items(&mut push_raw);
        self.fs.push_wait_items(&mut push_raw);
        self.blobfs.push_wait_items(&mut push_raw);
        self.devfs.push_wait_items(&mut push_raw);
        let mut push_ch = |ch: Option<&Channel>| {
            if let Some(c) = ch {
                push_raw(c.handle().raw(), awaited);
            }
        };
        push_ch(self.registry_channel.as_ref());
        push_ch(self.acpi_manager.as_ref().map(|h| &h.bootstrap));
        push_ch(self.pci_manager.as_ref().map(|h| &h.bootstrap));
        push_ch(self.pci_hotplug_test.as_ref().map(|h| &h.bootstrap));
        push_ch(self.nvme_host.as_ref().map(|h| &h.bootstrap));
        push_ch(self.input_host.as_ref().map(|h| &h.bootstrap));
        for slot in &self.xhci_slots {
            push_ch(slot.host.as_ref().map(|h| &h.bootstrap));
            push_ch(slot.kbd_rx.as_ref());
            push_ch(slot.mouse_rx.as_ref());
        }
        push_ch(self.snd_host.as_ref().map(|h| &h.bootstrap));
        push_ch(self.eth_host.as_ref().map(|h| &h.bootstrap));
        #[cfg(feature = "win64-smoke")]
        push_ch(self.win64_host.as_ref().map(|h| &h.bootstrap));
        push_ch(self.ps2_kbd_rx.as_ref());
        push_ch(self.hxfs_service.as_ref().map(|h| &h.bootstrap));
        push_ch(self.installer.as_ref().map(|h| &h.bootstrap));
        push_ch(self.net_service.as_ref().map(|h| &h.bootstrap));
        push_ch(self.wlan_service.as_ref().map(|h| &h.bootstrap));
        push_ch(self.btl_service.as_ref().map(|h| &h.bootstrap));
        push_ch(self.audio_service.as_ref().map(|h| &h.bootstrap));
        push_ch(self.hxfs_client.as_ref());
        push_ch(
            self.pending_quiesce
                .as_ref()
                .and_then(|q| q.hxfs_channel.as_ref()),
        );
        for slot in &self.query_channels {
            push_ch(slot.as_ref());
        }
        let fast_tick = self.pending_quiesce.is_some()
            || (self.hxfs_ready && !self.esp_confirm_done)
            || !self.acpi_namespace_initialized
            || !self.pci_roots_handed_off;
        let timeout_ticks = if fast_tick { 1 } else { 10 };
        if let Err(err) = libcanvas::wait_any(&items[..count], timeout_ticks) {
            if err != ErrorCode::TimedOut {
                libcanvas::system::sleep_ms(10);
            }
        }
    }

    /// Mark the HxFS bring-up as permanently failed for this boot and queue
    /// the deterministic `storage:degraded` report for init.
    ///
    /// Every terminal HxFS failure (launch errors, no-root, unavailable,
    /// closed channel) lands here: `hxfs_failed` blocks further launch
    /// attempts, and init would otherwise sit through the full splash timeout
    /// to reach the same conclusion. Reporting degraded immediately lets the
    /// boot proceed; a successful installer run clears `hxfs_failed` and the
    /// main loop live-mounts the new volume without a reboot.
    fn mark_hxfs_failed(&mut self) {
        self.hxfs_failed = true;
        self.storage_degraded_pending = true;
    }

    /// Record a storage-stage milestone for the boot splash.
    ///
    /// Milestones are named after observable events rather than
    /// elapsed time, because DriverManager cannot predict how long a
    /// controller takes to enumerate. Reporting position in a known
    /// sequence is honest; reporting a guessed fraction of a duration
    /// is not.
    fn storage_milestone(&mut self, percent: u8) {
        if percent > self.storage_progress {
            self.storage_progress = percent;
        }
    }

    /// Push any unreported storage progress to init.
    ///
    /// Sent from the main loop rather than from the message handlers so
    /// the bootstrap channel does not have to be threaded through every
    /// one of them. A failed write is dropped on purpose: the splash is
    /// cosmetic, and a full or closed channel must never stall the
    /// boot it is describing.
    fn flush_storage_progress(&mut self, init_bootstrap: &Channel) {
        if self.storage_skipped_pending && !self.storage_skipped_sent {
            let _ = init_bootstrap.write(b"storage:skipped");
            self.storage_skipped_sent = true;
        }
        // ROADMAP Part I.1: the deterministic unprovisioned/failed-storage
        // report. Sent exactly once; it settles init's storage stage as
        // Degraded so boot proceeds immediately. A later live mount (after a
        // successful installer run) still reports `storage:progress:100` +
        // `storage:ready`, which init treats as informational once the stage
        // has settled.
        if self.storage_degraded_pending {
            self.storage_degraded_pending = false;
            let _ = init_bootstrap.write(b"storage:degraded");
        }
        if self.storage_progress <= self.storage_progress_sent {
            return;
        }
        let percent = self.storage_progress;
        let mut message = [0u8; 24];
        let body = b"storage:progress:";
        message[..body.len()].copy_from_slice(body);
        let mut len = body.len();
        if percent >= 100 {
            message[len..len + 3].copy_from_slice(b"100");
            len += 3;
        } else {
            if percent >= 10 {
                message[len] = b'0' + percent / 10;
                len += 1;
            }
            message[len] = b'0' + percent % 10;
            len += 1;
        }
        let _ = init_bootstrap.write(&message[..len]);
        self.storage_progress_sent = percent;
        if percent >= 100 {
            let _ = init_bootstrap.write(b"storage:ready");
        }
    }

    /// Return whether any keyboard service (PS/2 or USB HID) is online.
    pub fn keyboard_ready(&self) -> bool {
        self.registry.state("keyboard") == Some(ServiceState::Online)
            || self.registry.state("usb:hid") == Some(ServiceState::Online)
    }

    fn try_start_hxfs_service(&mut self, nvme_online: bool) {
        if self.hxfs_service.is_some() || self.hxfs_failed || !nvme_online || !self.bootfs_loaded {
            return;
        }
        let block_channel = match (&self.nvme_host, &mut self.volume) {
            (Some(nvme_host), volume) => {
                volume.open_fs_candidate_channel(&nvme_host.bootstrap, nvme_online)
            }
            (None, _) => return,
        };
        let block_channel = match block_channel {
            Ok(channel) => channel,
            Err(_) => return,
        };
        let Some(bootfs) = self.fs.bootfs() else {
            return;
        };
        let Ok(Some(entry)) = bootfs.get_entry("/services/hxfs.elf") else {
            println!("[driver-manager] Hxfs service ELF missing from BOOTFS");
            self.mark_hxfs_failed();
            return;
        };
        let Some(bootfs_vmo) = self.fs.vmo() else {
            return;
        };
        let launched = libcanvas::process::spawn_elf_from_vmo_with_stack(
            "hxfs-service",
            bootfs_vmo,
            entry.offset,
            entry.len,
            huesos_abi::USER_STACK_HXFS_SIZE,
        );
        let Ok((process, bootstrap)) = launched else {
            println!("[driver-manager] failed to launch Hxfs service");
            self.mark_hxfs_failed();
            return;
        };
        let Some(next_generation) = self.hxfs_generation.checked_add(1) else {
            println!("[driver-manager] Hxfs generation exhausted; fail-closed");
            self.mark_hxfs_failed();
            return;
        };
        let Some(broker) = self.key_broker.as_ref() else {
            println!("[driver-manager] no KeyBroker authority; Hxfs launch denied");
            self.mark_hxfs_failed();
            return;
        };
        let Ok((service_grant, broker_grant)) = Channel::pair() else {
            println!("[driver-manager] key grant channel creation failed");
            self.mark_hxfs_failed();
            return;
        };
        let Ok(service_grant) =
            service_grant.restrict(huesos_abi::rights::READ | huesos_abi::rights::TRANSFER)
        else {
            println!("[driver-manager] Hxfs grant right reduction failed");
            self.mark_hxfs_failed();
            return;
        };
        let Ok(broker_grant) =
            broker_grant.restrict(huesos_abi::rights::WRITE | huesos_abi::rights::TRANSFER)
        else {
            println!("[driver-manager] broker grant right reduction failed");
            self.mark_hxfs_failed();
            return;
        };
        let request = key_broker::GrantRequest::new(next_generation);
        let request_bytes = request.encode();
        if let Err((error, _handle)) =
            broker.write_handle(&request_bytes, broker_grant.into_handle())
        {
            println!(
                "[driver-manager] KeyBroker grant request failed: {}",
                error.as_str()
            );
            self.mark_hxfs_failed();
            return;
        }
        if let Err((error, _handle)) =
            bootstrap.write_handle(&request_bytes, service_grant.into_handle())
        {
            println!(
                "[driver-manager] Hxfs key grant transfer failed: {}",
                error.as_str()
            );
            self.mark_hxfs_failed();
            return;
        }
        self.hxfs_generation = next_generation;
        println!(
            "[driver-manager] issued one-shot Hxfs key grant generation {}",
            self.hxfs_generation
        );
        if let Err((error, _handle)) = bootstrap.write_handle(
            protocol::HXFS_BLOCK_DEVICE.as_bytes(),
            block_channel.into_handle(),
        ) {
            println!(
                "[driver-manager] failed to transfer Hxfs block device: {}",
                error.as_str()
            );
            self.mark_hxfs_failed();
            return;
        }
        println!(
            "[driver-manager] launched Hxfs service stack_bytes={}",
            huesos_abi::USER_STACK_HXFS_SIZE
        );
        self.hxfs_service = Some(ManagedHost { process, bootstrap });
    }

    // ----------------------------------------------------------------------
    // ROADMAP Part I.1: standalone UEFI/NVMe installer (`/bin/install.elf`).
    //
    // The installer is a one-shot, statically-linked `ET_EXEC` program — the
    // same launch model as `hxfs-service` (bootstrap-channel handoff, no
    // `ld-huesos.so`, no `stdio` capability slots). It is launched only once
    // the verified HBI VMO, the writable block channel and the key-broker
    // authority are all present, and never twice per boot.
    // ----------------------------------------------------------------------

    /// A registry client asked DriverManager to start the installer.
    ///
    /// Reports `installer:started` or `installer:err` back on the requesting
    /// registry channel, then delegates to [`try_start_installer_gated`] so the
    /// actual launch is gated on the same preconditions as the automatic path.
    fn request_installer(&mut self) {
        let launched = if self.installer_started || self.installer.is_some() {
            true
        } else {
            self.try_start_installer_gated(true)
        };
        // Read the registry channel fresh here: `try_start_installer_gated`
        // took `&mut self`, so any borrow held across that call is dead.
        if let Some(registry) = self.registry_channel.as_ref() {
            if launched {
                let _ = registry.write(protocol::INSTALLER_STARTED.as_bytes());
            } else {
                let _ = registry.write(protocol::INSTALLER_START_FAILED.as_bytes());
            }
        }
    }

    /// Start the installer when every precondition holds.
    ///
    /// `report_missing` is set on the human (`install:run`) path so a caller
    /// that asked for the installer learns promptly when the verified HBI has
    /// not arrived yet; the automatic path stays silent and simply retries on
    /// the next tick once the HBI VMO lands.
    fn try_start_installer(&mut self) {
        let _ = self.try_start_installer_gated(false);
    }

    fn try_start_installer_gated(&mut self, _report_missing: bool) -> bool {
        if self.installer_started || self.installer.is_some() {
            return true;
        }
        if !self.bootfs_loaded {
            return false;
        }
        let Some(bootfs) = self.fs.bootfs() else {
            return false;
        };
        let Ok(Some(entry)) = bootfs.get_entry("/bin/install.elf") else {
            println!("[driver-manager] installer ELF missing from BOOTFS");
            self.installer_failed = true;
            return false;
        };
        // Copy the entry out so the `self.fs` borrow ends before the `&mut self`
        // calls below (volume/broker/spawn). `Entry` is `Copy`.
        let install_offset = entry.offset;
        let install_len = entry.len;
        // The verified HBI has not arrived yet; retry once init forwards it.
        let hbi_ready = self.installer_hbi.is_some();
        if !hbi_ready {
            return false;
        }
        let nvme_online = self.registry.state("block:nvme") == Some(ServiceState::Online);
        if !nvme_online {
            return false;
        }
        // Open the writable whole-namespace block channel before spawning, so a
        // failure here does not leave a half-handed-off process alive.
        let block_channel = match (&self.nvme_host, &mut self.volume) {
            (Some(nvme_host), volume) => {
                volume.open_fs_candidate_channel(&nvme_host.bootstrap, nvme_online)
            }
            (None, _) => return false,
        };
        let Ok(block_channel) = block_channel else {
            return false;
        };

        let Some(bootfs_vmo) = self.fs.vmo() else {
            return false;
        };
        let launched = libcanvas::process::spawn_elf_from_vmo_with_stack(
            "install",
            bootfs_vmo,
            install_offset,
            install_len,
            huesos_abi::USER_STACK_HXFS_SIZE,
        );
        let Ok((process, bootstrap)) = launched else {
            println!("[driver-manager] failed to launch installer");
            self.installer_failed = true;
            return false;
        };

        // Hand the verified HBI to the installer (it extracts the embedded
        // kernel and writes the byte-exact image to the ESP). The `is_some`
        // check above already returned early when absent, so this binding is
        // infallible.
        let Some(hbi) = self.installer_hbi.as_ref() else {
            return false;
        };
        let hbi_rights = huesos_abi::rights::READ | huesos_abi::rights::TRANSFER;
        let Ok(hbi_dup) = hbi.duplicate(hbi_rights) else {
            println!("[driver-manager] failed to duplicate HBI for installer");
            self.installer_failed = true;
            return false;
        };
        if let Err((error, _handle)) = bootstrap.write_handle(
            protocol::INSTALLER_HBI_VMO.as_bytes(),
            hbi_dup.into_handle(),
        ) {
            println!(
                "[driver-manager] failed to transfer HBI to installer: {}",
                error.as_str()
            );
            self.installer_failed = true;
            return false;
        }
        // Hand the writable whole-namespace block channel.
        if let Err((error, _handle)) = bootstrap.write_handle(
            protocol::INSTALLER_BLOCK_DEVICE.as_bytes(),
            block_channel.into_handle(),
        ) {
            println!(
                "[driver-manager] failed to transfer block device to installer: {}",
                error.as_str()
            );
            self.installer_failed = true;
            return false;
        }

        // Optional key grant: request a one-shot generation from the broker and
        // forward the reply channel. No broker (or any grant failure) simply
        // means the installer formats a plain volume, which hxfs-service mounts
        // with `key = None` too, so format and mount still agree.
        let has_broker = self.key_broker.is_some();
        let granted = has_broker && self.try_installer_key_grant(&bootstrap);
        if granted {
            self.hxfs_generation = self.hxfs_generation.saturating_add(1);
        }
        if !granted {
            // No KeyBroker authority (or the grant attempt failed): tell the
            // installer explicitly to format a plain volume instead of making
            // it wait out its handoff budget for a grant that never comes.
            let _ = bootstrap.write(protocol::INSTALLER_NO_KEY.as_bytes());
        }

        self.installer_started = true;
        self.installer = Some(ManagedHost { process, bootstrap });
        println!(
            "[driver-manager] launched installer (stack_bytes={})",
            huesos_abi::USER_STACK_HXFS_SIZE
        );
        true
    }

    /// Request a one-shot key-broker grant and forward the reply channel to the
    /// installer. Returns whether a grant reply channel was successfully handed
    /// over; on any failure the installer is left to format a plain volume.
    fn try_installer_key_grant(&mut self, bootstrap: &Channel) -> bool {
        // Read the broker channel fresh here so no borrow is held across the
        // `self.hxfs_generation` write below.
        let Some(broker) = self.key_broker.as_ref() else {
            return false;
        };
        let Some(next_generation) = self.hxfs_generation.checked_add(1) else {
            println!("[driver-manager] installer grant generation exhausted; plain volume");
            return false;
        };
        let Ok((service_grant, broker_grant)) = Channel::pair() else {
            println!("[driver-manager] installer grant channel creation failed; plain volume");
            return false;
        };
        let Ok(service_grant) =
            service_grant.restrict(huesos_abi::rights::READ | huesos_abi::rights::TRANSFER)
        else {
            println!("[driver-manager] installer grant right reduction failed; plain volume");
            return false;
        };
        let Ok(broker_grant) =
            broker_grant.restrict(huesos_abi::rights::WRITE | huesos_abi::rights::TRANSFER)
        else {
            println!(
                "[driver-manager] installer broker grant right reduction failed; plain volume"
            );
            return false;
        };
        let request = key_broker::GrantRequest::new(next_generation);
        let request_bytes = request.encode();
        if let Err((error, _handle)) =
            broker.write_handle(&request_bytes, broker_grant.into_handle())
        {
            println!(
                "[driver-manager] installer KeyBroker grant request failed: {}; plain volume",
                error.as_str()
            );
            return false;
        }
        if let Err((error, _handle)) =
            bootstrap.write_handle(&request_bytes, service_grant.into_handle())
        {
            println!(
                "[driver-manager] installer key grant transfer failed: {}; plain volume",
                error.as_str()
            );
            return false;
        }
        println!(
            "[driver-manager] issued one-shot installer key grant generation {next_generation}"
        );
        true
    }

    /// Poll the installer's bootstrap channel for its one-shot result.
    ///
    /// Mirrors [`poll_hxfs_service`]: take the host by value, drain a bounded
    /// number of messages per tick, restore on a benign `ShouldWait` yield and
    /// drop permanently on `PeerClosed`/error. The installer reports
    /// `installer:result:ok` or `installer:result:err:<reason>`; DriverManager
    /// forwards a terminal marker to init exactly once.
    fn poll_installer(&mut self) {
        let mut buf = [0u8; 128];
        let Some(host) = self.installer.take() else {
            return;
        };
        let _keep_process_alive = &host.process;
        let mut budget = POLL_BUDGET_PER_TICK;
        loop {
            budget = match budget.checked_sub(1) {
                Some(remaining) => remaining,
                None => {
                    self.installer = Some(host);
                    return;
                }
            };
            match host.bootstrap.read_into(&mut buf) {
                Ok(n) if buf[..n].starts_with(protocol::INSTALLER_RESULT_PREFIX.as_bytes()) => {
                    let status = &buf[protocol::INSTALLER_RESULT_PREFIX.len()..n];
                    if status == b"ok" {
                        self.installer_done = true;
                        self.installer_failed = false;
                        // Live post-mkfs mount: the disk now carries a GPT
                        // and a root volume. Clear the terminal-failure latch
                        // so the main loop restarts hxfs-service on the next
                        // tick — no reboot required.
                        self.hxfs_failed = false;
                        // The disk was unprovisioned when the installer was
                        // launched; it is provisioned now, so a retry must
                        // not fire again.
                        self.storage_unprovisioned = false;
                        println!("[driver-manager] installer finished successfully");
                    } else {
                        self.installer_failed = true;
                        // Log the installer's reason (truncated at the 128-byte
                        // wire buffer); the serial log is the only place a
                        // headless install failure can be diagnosed.
                        let reason = match status.strip_prefix(b"err:") {
                            Some(r) => core::str::from_utf8(r).unwrap_or("<invalid utf8>"),
                            None => "<malformed result>",
                        };
                        println!("[driver-manager] installer reported failure: {reason}");
                    }
                    // host dropped here: the installer exits after writing its
                    // result, so the channel closes; do not re-poll it.
                    return;
                }
                Ok(_) => {}
                Err(ErrorCode::ShouldWait) => {
                    self.installer = Some(host);
                    return;
                }
                Err(error) => {
                    println!(
                        "[driver-manager] installer channel closed: {} (host dropped)",
                        error.as_str()
                    );
                    // The installer exited without a parsable result marker
                    // (crash, or the channel closed mid-write). Treat as
                    // failure unless it already reported success.
                    if !self.installer_done {
                        self.installer_failed = true;
                    }
                    return;
                }
            }
        }
    }

    /// ROADMAP Part I.1: one-shot ESP boot-marker pass.
    ///
    /// Attaches a *direct* NVMe-host block client (the same handshake the
    /// registry's `block:nvme` service uses — never the volume-service range
    /// proxy, whose completions DriverManager's own loop must drive), then
    /// runs [`esp_state::boot_marker_pass`]: roll the limine.conf back to
    /// the fallback slot when the previous boot of the active slot never
    /// confirmed, and record this boot's attempt marker for the slot this
    /// boot is actually running. Any failure (bare disk, foreign ESP,
    /// corrupt markers) leaves the markers inactive for this boot.
    fn init_esp_state(&mut self) {
        let Some(nvme_host) = self.nvme_host.as_ref() else {
            return;
        };
        let Ok((client_end, driver_end)) = Channel::pair() else {
            println!("[driver-manager] ESP state: channel pair failed");
            return;
        };
        if let Err((error, _handle)) = nvme_host.bootstrap.write_handle(
            protocol::ATTACH_BLOCK_NVME_CLIENT.as_bytes(),
            driver_end.into_handle(),
        ) {
            println!(
                "[driver-manager] ESP state: NVMe attach failed: {}",
                error.as_str()
            );
            return;
        }
        let Ok(device) = BlockDevice::from_channel(client_end) else {
            println!("[driver-manager] ESP state: block device adopt failed");
            return;
        };
        let Some(dev) = esp_state::EspDevice::new(device) else {
            println!("[driver-manager] ESP state: unsupported block geometry");
            return;
        };
        match esp_state::boot_marker_pass(&dev) {
            Ok(state) => {
                if let Some(other) = state.rolled_back_to {
                    println!(
                        "[driver-manager] boot markers: slot {} never confirmed; rolled back to {other}",
                        state.active_slot
                    );
                }
                println!(
                    "[driver-manager] ESP boot state active (slot {} attempt {})",
                    state.active_slot, state.attempt_record
                );
                self.esp_attempt_record = Some(state.attempt_record);
                self.esp_block = Some(dev);
            }
            Err(error) => {
                println!("[driver-manager] ESP boot markers inactive: {error:?}");
            }
        }
    }

    /// Write this boot's `/boot-confirm` marker once the HxFS root has
    /// stayed up past the health window. The attempt record is consumed:
    /// confirmation happens at most once per hxfs-service generation.
    fn confirm_boot_health(&mut self) {
        let Some(record) = self.esp_attempt_record.clone() else {
            return;
        };
        let Some(dev) = self.esp_block.as_ref() else {
            return;
        };
        match esp_state::write_confirm(dev, &record) {
            Ok(()) => println!("[driver-manager] boot health confirmed (marker {record})"),
            Err(error) => println!("[driver-manager] boot-confirm write failed: {error:?}"),
        }
    }

    /// Report the installer's terminal outcome to init exactly once.
    ///
    /// Called from the main loop after [`poll_installer`]; a no-op until the
    /// installer has reached a terminal state.
    fn flush_installer_result(&mut self, init_bootstrap: &Channel) {
        if self.installer_done {
            // Only fire once: clear the flag after reporting.
            self.installer_done = false;
            let _ = init_bootstrap.write(protocol::INSTALLER_DONE.as_bytes());
        } else if self.installer_failed {
            self.installer_failed = false;
            let _ = init_bootstrap.write(protocol::INSTALLER_FAILED.as_bytes());
        }
    }

    fn try_start_net_service(&mut self) {
        if self.net_service.is_some()
            || self.net_failed
            || !self.bootfs_loaded
            || !self.pci_bindings_settled
            || !self.driver_grants_ready(b"net-service")
        {
            return;
        }
        let Some(bootfs) = self.fs.bootfs() else {
            return;
        };
        let Ok(Some(entry)) = bootfs.get_entry("/services/net.elf") else {
            println!("[driver-manager] net-service ELF missing from BOOTFS");
            self.net_failed = true;
            return;
        };
        let Some(bootfs_vmo) = self.fs.vmo() else {
            return;
        };
        let Ok((process, bootstrap)) = libcanvas::process::spawn_elf_from_vmo_with_stack(
            "net-service",
            bootfs_vmo,
            entry.offset,
            entry.len,
            huesos_abi::USER_STACK_HXFS_SIZE,
        ) else {
            println!("[driver-manager] failed to launch net-service");
            self.net_failed = true;
            return;
        };
        self.net_generation = self.net_generation.saturating_add(1);
        self.forward_pending_resources("net-service", &bootstrap, &process);
        println!(
            "[driver-manager] launched net-service gen={}",
            self.net_generation
        );
        self.net_service = Some(ManagedHost { process, bootstrap });
        self.maybe_bridge_net_and_wlan();
        self.maybe_bridge_net_and_eth();
        #[cfg(feature = "win64-smoke")]
        self.maybe_bridge_net_and_win64();
    }

    fn try_start_wlan_service(&mut self) {
        if self.wlan_service.is_some()
            || self.wlan_failed
            || !self.bootfs_loaded
            || !self.pci_bindings_settled
            || !self.driver_grants_ready(b"wlan-service")
        {
            return;
        }
        let Some(bootfs) = self.fs.bootfs() else {
            return;
        };
        let Ok(Some(entry)) = bootfs.get_entry("/services/wlan.elf") else {
            println!("[driver-manager] wlan-service ELF missing from BOOTFS");
            self.wlan_failed = true;
            return;
        };
        let Some(bootfs_vmo) = self.fs.vmo() else {
            return;
        };
        let Ok((process, bootstrap)) = libcanvas::process::spawn_elf_from_vmo_with_stack(
            "wlan-service",
            bootfs_vmo,
            entry.offset,
            entry.len,
            huesos_abi::USER_STACK_HXFS_SIZE,
        ) else {
            println!("[driver-manager] failed to launch wlan-service");
            self.wlan_failed = true;
            return;
        };
        if let Ok(ro_bootfs) = bootfs_vmo.duplicate(
            huesos_abi::rights::READ | huesos_abi::rights::DUPLICATE | huesos_abi::rights::TRANSFER,
        ) {
            let _ =
                bootstrap.write_handle(protocol::BOOTFS_VMO.as_bytes(), ro_bootfs.into_handle());
        }
        self.wlan_generation = self.wlan_generation.saturating_add(1);
        self.forward_pending_resources("wlan-service", &bootstrap, &process);
        println!(
            "[driver-manager] launched wlan-service gen={}",
            self.wlan_generation
        );
        self.wlan_service = Some(ManagedHost { process, bootstrap });
        self.maybe_bridge_net_and_wlan();
        self.maybe_attach_wlan_hxfs();
        self.maybe_bridge_btl_and_wlan_coex();
    }

    fn try_start_xhci_host(&mut self) {
        if !self.bootfs_loaded || !self.pci_bindings_settled {
            return;
        }
        let entry_span = {
            let Some(bootfs) = self.fs.bootfs() else {
                return;
            };
            match bootfs.get_entry("/drivers/driver-host-xhci.elf") {
                Ok(Some(entry)) => Some((entry.offset, entry.len)),
                _ => None,
            }
        };
        let Some((entry_offset, entry_len)) = entry_span else {
            for slot in &mut self.xhci_slots {
                if slot.lease_ro.is_some() && !slot.failed {
                    println!("[driver-manager] driver-host-xhci ELF missing from BOOTFS");
                    slot.failed = true;
                }
            }
            return;
        };
        for (idx, &drv_name) in XHCI_DRIVER_NAMES.iter().enumerate() {
            if self.xhci_slots[idx].host.is_some()
                || self.xhci_slots[idx].failed
                || self.xhci_slots[idx].lease_ro.is_none()
                || !self.driver_grants_ready(drv_name.as_bytes())
            {
                continue;
            }
            let spawn_res = {
                let Some(bootfs_vmo) = self.fs.vmo() else {
                    return;
                };
                libcanvas::process::spawn_elf_from_vmo_with_stack(
                    drv_name,
                    bootfs_vmo,
                    entry_offset,
                    entry_len,
                    huesos_abi::USER_STACK_HXFS_SIZE,
                )
            };
            let Ok((process, bootstrap)) = spawn_res else {
                println!("[driver-manager] failed to launch {}", drv_name);
                self.xhci_slots[idx].failed = true;
                continue;
            };
            self.xhci_slots[idx].generation = self.xhci_slots[idx].generation.saturating_add(1);
            if let Some(ro_lease) = self.xhci_slots[idx].lease_ro.take() {
                let _ = bootstrap.write_handle(pci_manager::DEVICE_LEASE_XHCI_RO_LABEL, ro_lease);
            }
            self.forward_pending_resources(drv_name, &bootstrap, &process);
            println!(
                "[driver-manager] launched {} gen={}",
                drv_name, self.xhci_slots[idx].generation
            );
            self.xhci_slots[idx].host = Some(ManagedHost { process, bootstrap });
            if self.active_keyboard_tx.is_some() {
                self.attach_usb_keyboard_stream(idx);
            }
            if self.active_mouse_tx.is_some() {
                self.attach_usb_mouse_stream(idx);
            }
        }
        self.maybe_bridge_xhci_and_btl();
    }

    fn try_start_snd_host(&mut self) {
        if self.snd_host.is_some()
            || self.snd_failed
            || !self.bootfs_loaded
            || !self.pci_bindings_settled
            || self.snd_lease_ro.is_none()
            || !self.driver_grants_ready(b"driver-host-snd")
        {
            return;
        }
        let Some(bootfs) = self.fs.bootfs() else {
            return;
        };
        let Ok(Some(entry)) = bootfs.get_entry("/drivers/driver-host-snd.elf") else {
            println!("[driver-manager] driver-host-snd ELF missing from BOOTFS");
            self.snd_failed = true;
            return;
        };
        let Some(bootfs_vmo) = self.fs.vmo() else {
            return;
        };
        let Ok((process, bootstrap)) = libcanvas::process::spawn_elf_from_vmo_with_stack(
            "driver-host-snd",
            bootfs_vmo,
            entry.offset,
            entry.len,
            huesos_abi::USER_STACK_HXFS_SIZE,
        ) else {
            println!("[driver-manager] failed to launch driver-host-snd");
            self.snd_failed = true;
            return;
        };
        self.snd_generation = self.snd_generation.saturating_add(1);
        if let Some(ro_lease) = self.snd_lease_ro.take() {
            let _ = bootstrap.write_handle(pci_manager::DEVICE_LEASE_SND_RO_LABEL, ro_lease);
        }
        self.forward_pending_resources("driver-host-snd", &bootstrap, &process);
        println!(
            "[driver-manager] launched driver-host-snd gen={}",
            self.snd_generation
        );
        self.snd_host = Some(ManagedHost { process, bootstrap });
        self.maybe_bridge_snd_and_audio();
    }

    fn try_start_eth_host(&mut self) {
        if self.eth_host.is_some()
            || self.eth_failed
            || !self.bootfs_loaded
            || !self.pci_bindings_settled
            || self.eth_lease_ro.is_none()
            || !self.driver_grants_ready(b"driver-host-eth")
        {
            return;
        }
        let Some(bootfs) = self.fs.bootfs() else {
            return;
        };
        let Ok(Some(entry)) = bootfs.get_entry("/drivers/driver-host-eth.elf") else {
            println!("[driver-manager] driver-host-eth ELF missing from BOOTFS");
            self.eth_failed = true;
            return;
        };
        let Some(bootfs_vmo) = self.fs.vmo() else {
            return;
        };
        let Ok((process, bootstrap)) = libcanvas::process::spawn_elf_from_vmo_with_stack(
            "driver-host-eth",
            bootfs_vmo,
            entry.offset,
            entry.len,
            huesos_abi::USER_STACK_HXFS_SIZE,
        ) else {
            println!("[driver-manager] failed to launch driver-host-eth");
            self.eth_failed = true;
            return;
        };
        self.eth_generation = self.eth_generation.saturating_add(1);
        if let Some(ro_lease) = self.eth_lease_ro.take() {
            let _ = bootstrap.write_handle(pci_manager::DEVICE_LEASE_ETH_RO_LABEL, ro_lease);
        }
        self.forward_pending_resources("driver-host-eth", &bootstrap, &process);
        println!(
            "[driver-manager] launched driver-host-eth gen={}",
            self.eth_generation
        );
        self.eth_host = Some(ManagedHost { process, bootstrap });
        self.maybe_bridge_net_and_eth();
    }

    /// Load Phase-4 importer bundles staged in BOOTFS
    /// (`/drivers/bundles/<dir>/manifest.json`): parse each manifest,
    /// verify the staged `.sys` against its SHA-256 pin, generate the
    /// private HIVE from its seeds, and hold the result pending the
    /// win64 host spawn. Per-bundle failures are logged and skipped —
    /// one corrupt bundle must not block boot. Runs at BOOTFS install,
    /// before any host spawn.
    #[cfg(feature = "win64-smoke")]
    fn load_boot_bundles(&mut self) {
        // Phase A (immutable borrows only): discover bundle dirs and
        // read every manifest text.
        let mut manifests: Vec<(String, String)> = Vec::new();
        {
            let Some(bootfs) = self.fs.bootfs() else {
                return;
            };
            let mut listing = alloc::vec![0u8; 64 * 1024];
            let Ok(n) = bootfs.list_text("/drivers/bundles", &mut listing) else {
                return;
            };
            let Ok(listing) = core::str::from_utf8(&listing[..n]) else {
                return;
            };
            let mut paths: Vec<String> = Vec::new();
            for path in listing.lines() {
                if path.ends_with("/manifest.json") {
                    paths.push(String::from(path));
                }
            }
            if paths.is_empty() {
                return;
            }
            let Some(vmo) = self.fs.vmo() else {
                return;
            };
            for path in paths {
                let Ok(Some(entry)) = bootfs.get_entry(&path) else {
                    continue;
                };
                if entry.len == 0 || entry.len > 1024 * 1024 {
                    println!(
                        "[driver-manager] bundle manifest {path}: size {} out of range; skipped",
                        entry.len
                    );
                    continue;
                }
                let mut buf = alloc::vec![0u8; entry.len as usize];
                if vmo.read(entry.offset, &mut buf).ok() != Some(buf.len()) {
                    println!("[driver-manager] bundle manifest {path}: short read; skipped");
                    continue;
                }
                match String::from_utf8(buf) {
                    Ok(text) => manifests.push((path, text)),
                    Err(_) => {
                        println!("[driver-manager] bundle manifest {path}: not UTF-8; skipped")
                    }
                }
            }
        }
        // Phase B: parse, verify, generate HIVE, queue pending.
        for (path, text) in &manifests {
            let driver = match crate::bundle_loader::parse_manifest(text) {
                Ok(driver) => driver,
                Err(error) => {
                    println!("[driver-manager] bundle {path}: rejected: {error}");
                    continue;
                }
            };
            let Some(dir) = path.strip_suffix("/manifest.json") else {
                continue;
            };
            let sys_path = alloc::format!("{dir}/{}", driver.sys_file);
            let sys_bytes = {
                let Some(bootfs) = self.fs.bootfs() else {
                    return;
                };
                let Some(vmo) = self.fs.vmo() else {
                    return;
                };
                let Ok(Some(entry)) = bootfs.get_entry(&sys_path) else {
                    println!(
                        "[driver-manager] bundle {}: sys {} missing from BOOTFS; skipped",
                        driver.driver_id, driver.sys_file
                    );
                    continue;
                };
                const MAX_SYS_BYTES: u64 = 16 * 1024 * 1024;
                if entry.len == 0 || entry.len > MAX_SYS_BYTES {
                    println!(
                        "[driver-manager] bundle {}: sys size {} out of range; skipped",
                        driver.driver_id, entry.len
                    );
                    continue;
                }
                let mut bytes = alloc::vec![0u8; entry.len as usize];
                if vmo.read(entry.offset, &mut bytes).ok() != Some(bytes.len()) {
                    println!(
                        "[driver-manager] bundle {}: sys short read; skipped",
                        driver.driver_id
                    );
                    continue;
                }
                bytes
            };
            // SHA-256 pin: refuse a bundle whose staged bytes do not
            // match the manifest (corrupt BOOTFS entry or a tampered
            // manifest both land here).
            let expected = driver.sha256_hex.to_ascii_lowercase();
            let verified = huesos_blobfs::parse_hash_hex(expected.as_bytes())
                .is_some_and(|pin| pin == huesos_blobfs::sha256(&sys_bytes));
            if !verified {
                println!(
                    "[driver-manager] bundle {}: SHA-256 mismatch (manifest {}); refused",
                    driver.driver_id, driver.sha256_hex
                );
                continue;
            }
            crate::bundle_loader::register_imported_drivers(
                &mut self.registry,
                core::slice::from_ref(&driver),
            );
            let seed_values: Vec<huesos_win_sys::SeedValue> = driver
                .seeds
                .iter()
                .filter(|seed| !seed.unsupported_in_jail)
                .map(|seed| huesos_win_sys::SeedValue {
                    subkey: seed.subkey.clone(),
                    name: seed.name.clone(),
                    reg_type: seed.reg_type,
                    data: seed.data.clone(),
                })
                .collect();
            let spec = huesos_win_sys::DriverHiveSpec {
                driver_id: driver.driver_id.clone(),
                sha256_hex: driver.sha256_hex.clone(),
                driver_class: driver.driver_class.clone(),
                bind_pci: driver.pci_binds.first().copied(),
                bind_acpi: driver.acpi_ids.first().cloned(),
                enum_instance: None,
                seed_values,
            };
            let hive = match huesos_win_sys::PrivateHive::generate(spec) {
                Ok(hive) => hive,
                Err(status) => {
                    println!(
                        "[driver-manager] bundle {}: HIVE generate failed ({status:#x}); skipped",
                        driver.driver_id
                    );
                    continue;
                }
            };
            let hive_hcr = hive.to_hcr_bytes(libcanvas::system::monotonic_ns().unwrap_or(0));
            println!(
                "[driver-manager] win64 bundle {} verified: sys {}B sha256=ok hive {}B binds={:?} seeds={}",
                driver.driver_id,
                sys_bytes.len(),
                hive_hcr.len(),
                driver.pci_binds,
                driver.seeds.len()
            );
            self.win64_bundles.push(PendingBundle {
                driver_id: driver.driver_id.clone(),
                sys_bytes,
                hive_hcr,
                pci_binds: driver.pci_binds.clone(),
            });
        }
    }

    #[cfg(feature = "win64-smoke")]
    fn try_start_win64_host(&mut self) {
        if self.win64_host.is_some()
            || self.win64_failed
            || self.win64_done
            || !self.bootfs_loaded
            || !self.pci_bindings_settled
            || self.win64_lease_ro.is_none()
            || !self.driver_grants_ready(b"driver-host-win64")
        {
            return;
        }
        // Quarantine circuit breaker: a crash-looping win64 host
        // parks here until its backoff expires; the pending-hosts
        // tick re-invokes us, so expiry retries the spawn.
        if !self.driver_host_available("driver-host-win64", self.quarantine_now_ms()) {
            return;
        }
        let Some(bootfs) = self.fs.bootfs() else {
            return;
        };
        let Ok(Some(entry)) = bootfs.get_entry("/drivers/driver-host-win64.elf") else {
            println!("[driver-manager] driver-host-win64 ELF missing from BOOTFS");
            self.win64_failed = true;
            return;
        };
        let Some(bootfs_vmo) = self.fs.vmo() else {
            return;
        };
        let Ok((process, bootstrap)) = libcanvas::process::spawn_elf_from_vmo_with_stack(
            "driver-host-win64",
            bootfs_vmo,
            entry.offset,
            entry.len,
            huesos_abi::USER_STACK_HXFS_SIZE,
        ) else {
            println!("[driver-manager] failed to launch driver-host-win64");
            // Launch failure counts as a crash for the circuit
            // breaker (input/nvme pattern); quarantine gates the
            // retry — no permanent-failed latch for spawn errors.
            let _ = self.on_driver_host_crash("driver-host-win64");
            return;
        };
        self.win64_generation = self.win64_generation.saturating_add(1);
        // The parent spawns its guest from the same BOOTFS ELF, so it
        // needs its own duplicate of the archive VMO (same rights init
        // hands driver-manager at boot).
        if let Ok(dup) = bootfs_vmo.duplicate(
            libcanvas::rights::READ | libcanvas::rights::DUPLICATE | libcanvas::rights::TRANSFER,
        ) {
            let _ = bootstrap.write_handle(b"bootfs-vmo", dup.into_handle());
        }
        if let Some(ro_lease) = self.win64_lease_ro.take() {
            let _ = bootstrap.write_handle(pci_manager::DEVICE_LEASE_WIN64_RO_LABEL, ro_lease);
        }
        // Verified bundle whose PCI bind matches the handed-off
        // device (vendor/device parsed from the MMIO label into
        // `win64_device`); a bindless (service-only) bundle is the
        // fallback for any device. sys + HIVE VMOs ride
        // `bundle:sys:<len>` / `bundle:hive:<len>` labels so the
        // host's bootstrap drain captures them before the
        // transfer-complete sentinel. The bundle stays queued: a
        // crash/quarantine relaunch re-attaches it (bounded by the
        // circuit breaker above).
        let chosen = self
            .win64_bundles
            .iter()
            .position(|b| match self.win64_device {
                Some(vd) => b.pci_binds.contains(&vd),
                None => b.pci_binds.is_empty(),
            })
            .or_else(|| {
                self.win64_bundles
                    .iter()
                    .position(|b| b.pci_binds.is_empty())
            });
        if let Some(idx) = chosen {
            let bundle = &self.win64_bundles[idx];
            let mut attached = true;
            match Vmo::create_with_flags(bundle.sys_bytes.len() as u64, 0) {
                Ok(sys_vmo) => {
                    let _ = sys_vmo.write(0, &bundle.sys_bytes);
                    let label = alloc::format!("bundle:sys:{:x}", bundle.sys_bytes.len());
                    if bootstrap
                        .write_handle(label.as_bytes(), sys_vmo.into_handle())
                        .is_err()
                    {
                        attached = false;
                    }
                }
                Err(_) => attached = false,
            }
            match Vmo::create_with_flags(bundle.hive_hcr.len() as u64, 0) {
                Ok(hive_vmo) => {
                    let _ = hive_vmo.write(0, &bundle.hive_hcr);
                    let label = alloc::format!("bundle:hive:{:x}", bundle.hive_hcr.len());
                    if bootstrap
                        .write_handle(label.as_bytes(), hive_vmo.into_handle())
                        .is_err()
                    {
                        attached = false;
                    }
                }
                Err(_) => attached = false,
            }
            if attached {
                println!(
                    "[driver-manager] win64 bundle {} forwarded to driver-host-win64 for device {} (sys {}B, hive {}B)",
                    bundle.driver_id,
                    self.win64_device.map_or_else(
                        || String::from("unknown"),
                        |(v, d)| alloc::format!("{v:04x}:{d:04x}")
                    ),
                    bundle.sys_bytes.len(),
                    bundle.hive_hcr.len()
                );
            } else {
                println!(
                    "[driver-manager] win64 bundle {} forward to driver-host-win64 FAILED",
                    bundle.driver_id
                );
            }
        } else if !self.win64_bundles.is_empty() {
            println!(
                "[driver-manager] no win64 bundle matches device {}; pending: {}",
                self.win64_device.map_or_else(
                    || String::from("unknown"),
                    |(v, d)| alloc::format!("{v:04x}:{d:04x}")
                ),
                self.win64_bundles
                    .iter()
                    .map(|b| b.driver_id.as_str())
                    .collect::<Vec<_>>()
                    .join(", ")
            );
        }
        self.forward_pending_resources("driver-host-win64", &bootstrap, &process);
        println!(
            "[driver-manager] launched driver-host-win64 gen={}",
            self.win64_generation
        );
        self.win64_host = Some(ManagedHost { process, bootstrap });
        self.maybe_bridge_net_and_win64();
    }

    fn try_start_btl_service(&mut self) {
        if self.btl_service.is_some()
            || self.btl_failed
            || !self.bootfs_loaded
            || !self.pci_bindings_settled
        {
            return;
        }
        let Some(bootfs) = self.fs.bootfs() else {
            return;
        };
        let Ok(Some(entry)) = bootfs.get_entry("/services/btl.elf") else {
            println!("[driver-manager] btl-service ELF missing from BOOTFS");
            self.btl_failed = true;
            return;
        };
        let Some(bootfs_vmo) = self.fs.vmo() else {
            return;
        };
        let Ok((process, bootstrap)) = libcanvas::process::spawn_elf_from_vmo_with_stack(
            "btl-service",
            bootfs_vmo,
            entry.offset,
            entry.len,
            huesos_abi::USER_STACK_HXFS_SIZE,
        ) else {
            println!("[driver-manager] failed to launch btl-service");
            self.btl_failed = true;
            return;
        };
        if let Ok(ro_bootfs) = bootfs_vmo.duplicate(
            huesos_abi::rights::READ | huesos_abi::rights::DUPLICATE | huesos_abi::rights::TRANSFER,
        ) {
            let _ =
                bootstrap.write_handle(protocol::BOOTFS_VMO.as_bytes(), ro_bootfs.into_handle());
        }
        self.btl_generation = self.btl_generation.saturating_add(1);
        println!(
            "[driver-manager] launched btl-service gen={}",
            self.btl_generation
        );
        self.btl_service = Some(ManagedHost { process, bootstrap });
        self.maybe_bridge_xhci_and_btl();
        self.maybe_bridge_btl_and_wlan_coex();
        self.maybe_attach_btl_hxfs();
        self.maybe_bridge_audio_and_btl();
    }

    fn try_start_audio_service(&mut self) {
        if self.audio_service.is_some()
            || self.audio_failed
            || !self.bootfs_loaded
            || !self.pci_bindings_settled
        {
            return;
        }
        if self.btl_service.is_none() && !self.btl_failed {
            return;
        }
        let Some(bootfs) = self.fs.bootfs() else {
            return;
        };
        let Ok(Some(entry)) = bootfs.get_entry("/services/audio.elf") else {
            println!("[driver-manager] audio-service ELF missing from BOOTFS");
            self.audio_failed = true;
            return;
        };
        let Some(bootfs_vmo) = self.fs.vmo() else {
            return;
        };
        let Ok((process, bootstrap)) = libcanvas::process::spawn_elf_from_vmo_with_stack(
            "audio-service",
            bootfs_vmo,
            entry.offset,
            entry.len,
            huesos_abi::USER_STACK_HXFS_SIZE,
        ) else {
            println!("[driver-manager] failed to launch audio-service");
            self.audio_failed = true;
            return;
        };
        self.audio_generation = self.audio_generation.saturating_add(1);
        println!(
            "[driver-manager] launched audio-service gen={}",
            self.audio_generation
        );
        self.audio_service = Some(ManagedHost { process, bootstrap });
        self.maybe_bridge_snd_and_audio();
        self.maybe_bridge_audio_and_btl();
    }

    fn maybe_bridge_xhci_and_btl(&mut self) {
        if self.xhci_slots.iter().any(|s| s.btl_bridged) {
            return;
        }
        let Some(btl) = self.btl_service.as_ref() else {
            return;
        };
        let Some(idx) = self
            .xhci_slots
            .iter()
            .position(|s| s.host.is_some() && s.ready && s.bt_online && !s.failed)
        else {
            return;
        };
        let Some(xhci) = self.xhci_slots[idx].host.as_ref() else {
            return;
        };
        let Ok((xhci_end, btl_end)) = Channel::pair() else {
            return;
        };
        if xhci
            .bootstrap
            .write_handle(
                protocol::ATTACH_USB_BT_CLIENT.as_bytes(),
                xhci_end.into_handle(),
            )
            .is_ok()
            && btl
                .bootstrap
                .write_handle(b"usb-bt-hci", btl_end.into_handle())
                .is_ok()
        {
            self.xhci_slots[idx].btl_bridged = true;
            println!(
                "[driver-manager] bridged {} <-> btl-service USB-HCI",
                XHCI_DRIVER_NAMES[idx]
            );
        }
    }

    fn maybe_bridge_btl_and_wlan_coex(&mut self) {
        if self.btl_wlan_coex_bridged {
            return;
        }
        let (Some(wlan), Some(btl)) = (self.wlan_service.as_ref(), self.btl_service.as_ref())
        else {
            return;
        };
        let Ok((wlan_end, btl_end)) = Channel::pair() else {
            return;
        };
        if wlan
            .bootstrap
            .write_handle(b"coex:btl", wlan_end.into_handle())
            .is_ok()
            && btl
                .bootstrap
                .write_handle(b"coex:wlan", btl_end.into_handle())
                .is_ok()
        {
            self.btl_wlan_coex_bridged = true;
            println!("[driver-manager] bridged btl-service <-> wlan-service 2.4 GHz PTA coex");
        }
    }

    fn maybe_attach_btl_hxfs(&mut self) {
        if self.btl_hxfs_attached || !self.hxfs_ready {
            return;
        }
        let (Some(hxfs), Some(btl)) = (self.hxfs_service.as_ref(), self.btl_service.as_ref())
        else {
            return;
        };
        let Ok((client_end, server_end)) = Channel::pair() else {
            return;
        };
        if hxfs
            .bootstrap
            .write_handle(
                protocol::ATTACH_HXFS_CLIENT.as_bytes(),
                server_end.into_handle(),
            )
            .is_ok()
            && btl
                .bootstrap
                .write_handle(b"hxfs:client", client_end.into_handle())
                .is_ok()
        {
            self.btl_hxfs_attached = true;
            println!("[driver-manager] attached HxFS persistence channel to btl-service");
        }
    }

    fn maybe_bridge_snd_and_audio(&mut self) {
        if self.snd_audio_bridged || !self.snd_ready {
            return;
        }
        let (Some(snd), Some(audio)) = (self.snd_host.as_ref(), self.audio_service.as_ref()) else {
            return;
        };
        let Ok((snd_end, audio_end)) = Channel::pair() else {
            return;
        };
        if snd
            .bootstrap
            .write_handle(
                protocol::ATTACH_SND_CLIENT.as_bytes(),
                snd_end.into_handle(),
            )
            .is_ok()
            && audio
                .bootstrap
                .write_handle(b"snd-driver", audio_end.into_handle())
                .is_ok()
        {
            self.snd_audio_bridged = true;
            println!("[driver-manager] bridged driver-host-snd <-> audio-service HSND");
        }
    }

    fn maybe_bridge_audio_and_btl(&mut self) {
        if self.audio_btl_bridged {
            return;
        }
        let (Some(btl), Some(audio)) = (self.btl_service.as_ref(), self.audio_service.as_ref())
        else {
            return;
        };
        let Ok((btl_end, audio_end)) = Channel::pair() else {
            return;
        };
        if btl
            .bootstrap
            .write_handle(
                protocol::ATTACH_BTL_CLIENT.as_bytes(),
                btl_end.into_handle(),
            )
            .is_ok()
            && audio
                .bootstrap
                .write_handle(b"btl-transport", audio_end.into_handle())
                .is_ok()
        {
            self.audio_btl_bridged = true;
            println!("[driver-manager] bridged audio-service <-> btl-service /net/btl L2CAP");
        }
    }

    fn attach_usb_keyboard_stream(&mut self, idx: usize) {
        let Some(xhci) = self.xhci_slots[idx].host.as_ref() else {
            return;
        };
        let Ok((usb_rx, usb_tx)) = Channel::pair() else {
            return;
        };
        if xhci
            .bootstrap
            .write_handle(
                protocol::ATTACH_KEYBOARD_CLIENT.as_bytes(),
                usb_tx.into_handle(),
            )
            .is_ok()
        {
            self.xhci_slots[idx].kbd_rx = Some(usb_rx);
            println!(
                "[driver-manager] attached USB HID keyboard stream from {} to mux",
                XHCI_DRIVER_NAMES[idx]
            );
        }
    }

    fn attach_usb_mouse_stream(&mut self, idx: usize) {
        let Some(xhci) = self.xhci_slots[idx].host.as_ref() else {
            return;
        };
        let Ok((usb_rx, usb_tx)) = Channel::pair() else {
            return;
        };
        if xhci
            .bootstrap
            .write_handle(
                protocol::ATTACH_MOUSE_CLIENT.as_bytes(),
                usb_tx.into_handle(),
            )
            .is_ok()
        {
            self.xhci_slots[idx].mouse_rx = Some(usb_rx);
            println!(
                "[driver-manager] attached USB HID mouse stream from {} to mux",
                XHCI_DRIVER_NAMES[idx]
            );
        }
    }

    fn maybe_bridge_net_and_wlan(&mut self) {
        if self.net_wlan_bridged {
            return;
        }
        let (Some(net), Some(wlan)) = (self.net_service.as_ref(), self.wlan_service.as_ref())
        else {
            return;
        };
        let Ok((net_end, wlan_end)) = Channel::pair() else {
            return;
        };
        if net
            .bootstrap
            .write_handle(b"uplink:wlan0", net_end.into_handle())
            .is_ok()
            && wlan
                .bootstrap
                .write_handle(b"uplink:net", wlan_end.into_handle())
                .is_ok()
        {
            self.net_wlan_bridged = true;
            println!("[driver-manager] bridged net-service <-> wlan-service L2 uplink");
        }
    }

    fn maybe_bridge_net_and_eth(&mut self) {
        if self.net_eth_bridged || !self.eth_ready {
            return;
        }
        let (Some(net), Some(eth)) = (self.net_service.as_ref(), self.eth_host.as_ref()) else {
            return;
        };
        let Ok((net_end, eth_end)) = Channel::pair() else {
            return;
        };
        if net
            .bootstrap
            .write_handle(b"uplink:eth0", net_end.into_handle())
            .is_ok()
            && eth
                .bootstrap
                .write_handle(b"uplink:net", eth_end.into_handle())
                .is_ok()
        {
            self.net_eth_bridged = true;
            println!("[driver-manager] bridged net-service <-> driver-host-eth L2 uplink");
        }
    }

    #[cfg(feature = "win64-smoke")]
    fn maybe_bridge_net_and_win64(&mut self) {
        if self.net_win64_bridged || !self.win64_ready {
            return;
        }
        let (Some(net), Some(win64)) = (self.net_service.as_ref(), self.win64_host.as_ref()) else {
            return;
        };
        let Ok((net_end, host_end)) = Channel::pair() else {
            return;
        };
        if net
            .bootstrap
            .write_handle(b"uplink:win64", net_end.into_handle())
            .is_ok()
            && win64
                .bootstrap
                .write_handle(b"uplink:win64", host_end.into_handle())
                .is_ok()
        {
            self.net_win64_bridged = true;
            println!("[driver-manager] bridged net-service <-> driver-host-win64 L2 uplink");
        }
    }

    fn maybe_attach_wlan_hxfs(&mut self) {
        if self.wlan_hxfs_attached || !self.hxfs_ready {
            return;
        }
        let (Some(hxfs), Some(wlan)) = (self.hxfs_service.as_ref(), self.wlan_service.as_ref())
        else {
            return;
        };
        let Ok((client_end, server_end)) = Channel::pair() else {
            return;
        };
        if hxfs
            .bootstrap
            .write_handle(
                protocol::ATTACH_HXFS_CLIENT.as_bytes(),
                server_end.into_handle(),
            )
            .is_ok()
            && wlan
                .bootstrap
                .write_handle(b"hxfs:client", client_end.into_handle())
                .is_ok()
        {
            self.wlan_hxfs_attached = true;
            println!("[driver-manager] attached HxFS persistence channel to wlan-service");
        }
    }

    /// Adversarial lifecycle probe used only by the KeyBroker crash smoke.
    ///
    /// Generation one has already mounted and completed its on-target checks.
    /// The injected broker exits immediately after that grant. Submit the next
    /// monotonically increasing generation on the same unique authority and
    /// require the channel to be closed: no replacement broker and no ambient
    /// key source may make a new encrypted HxFS generation launchable.
    #[cfg(feature = "key-broker-fail-smoke")]
    fn probe_key_broker_fail_closed(&self) {
        let Some(next_generation) = self.hxfs_generation.checked_add(1) else {
            println!("[driver-manager] KeyBroker crash probe FAILED: generation exhausted");
            return;
        };
        let Some(broker) = self.key_broker.as_ref() else {
            println!("[driver-manager] KeyBroker crash probe FAILED: authority missing");
            return;
        };
        let Ok((_unused_service_end, broker_reply_end)) = Channel::pair() else {
            println!("[driver-manager] KeyBroker crash probe FAILED: channel creation");
            return;
        };
        let request = key_broker::GrantRequest::new(next_generation).encode();
        match broker.write_handle(&request, broker_reply_end.into_handle()) {
            Err((ErrorCode::PeerClosed, _returned)) => println!(
                "[driver-manager] new encrypted Hxfs generation {} denied after KeyBroker exit",
                next_generation
            ),
            Err((error, _returned)) => println!(
                "[driver-manager] KeyBroker crash probe FAILED: {}",
                error.as_str()
            ),
            Ok(()) => println!(
                "[driver-manager] KeyBroker crash probe FAILED: generation {} request accepted",
                next_generation
            ),
        }
    }

    fn handoff_pci_hotplug_events(&mut self) {
        let transfer = {
            let Some(channel) = self.pci_hotplug_events.as_ref() else {
                return;
            };
            match channel.duplicate() {
                Ok(channel) => channel,
                Err(_) => {
                    println!("[driver-manager] PCI hotplug event channel duplicate failed");
                    self.schedule_pci_manager_restart();
                    return;
                }
            }
        };
        let result = {
            let Some(pci) = self.pci_manager.as_ref() else {
                return;
            };
            pci.bootstrap.write_handle(
                protocol::ACPI_MANAGER_HOTPLUG_EVENTS.as_bytes(),
                transfer.into_handle(),
            )
        };
        match result {
            Ok(()) => println!("[driver-manager] forwarded private ACPI hotplug event channel"),
            Err((error, _returned)) => {
                println!(
                    "[driver-manager] PCI hotplug event channel transfer failed: {}",
                    error.as_str()
                );
                self.schedule_pci_manager_restart();
            }
        }
    }

    #[cfg(feature = "hotplug-test")]
    fn start_pci_hotplug_test(&mut self, test_endpoint: Channel) {
        let Some(bootfs) = self.fs.bootfs() else {
            return;
        };
        let Ok(Some(entry)) = bootfs.get_entry("/services/pci-hotplug-test.elf") else {
            println!("[driver-manager] PCI hotplug syscall-98 test ELF missing");
            return;
        };
        let Some(bootfs_vmo) = self.fs.vmo() else {
            return;
        };
        let Ok((process, bootstrap)) = libcanvas::process::spawn_elf_from_vmo(
            "pci-hotplug-test",
            bootfs_vmo,
            entry.offset,
            entry.len,
        ) else {
            println!("[driver-manager] failed to launch PCI hotplug syscall-98 test");
            return;
        };
        if let Err((error, _returned)) = bootstrap.write_handle(
            pci_hotplug::HOTPLUG_TEST_CHANNEL_LABEL,
            test_endpoint.into_handle(),
        ) {
            println!(
                "[driver-manager] failed to transfer syscall-98 test endpoint: {}",
                error.as_str()
            );
            // The probe has no useful work without the private endpoint. Do
            // not leave an untracked process running across an ACPI/PCI
            // generation restart; its bootstrap handle would otherwise keep
            // the old endpoint alive and mask peer-close recovery.
            let _ = process.terminate(-1);
            return;
        }
        self.pci_hotplug_test = Some(ManagedHost { process, bootstrap });
        println!("[driver-manager] launched ring-3 PCI hotplug syscall-98 test");
    }

    #[cfg(feature = "hotplug-test")]
    fn poll_pci_hotplug_test(&mut self) {
        let Some(host) = self.pci_hotplug_test.as_mut() else {
            return;
        };
        let mut bytes = [0u8; 96];
        let mut budget = POLL_BUDGET_PER_TICK;
        loop {
            budget = match budget.checked_sub(1) {
                Some(remaining) => remaining,
                None => return,
            };
            match host.bootstrap.read_into(&mut bytes) {
                Ok(length) => {
                    let result = match core::str::from_utf8(&bytes[..length]) {
                        Ok(text) => text,
                        Err(_) => "malformed result",
                    };
                    println!("[driver-manager] pci-hotplug-test: {}", result);
                }
                Err(ErrorCode::ShouldWait) | Err(ErrorCode::TimedOut) => return,
                Err(error) => {
                    println!(
                        "[driver-manager] pci-hotplug-test finished: {}",
                        error.as_str()
                    );
                    self.pci_hotplug_test = None;
                    return;
                }
            }
        }
    }

    fn try_start_pci_manager(&mut self) {
        if self.pci_manager.is_some() || !self.bootfs_loaded {
            return;
        }
        let now = libcanvas::system::monotonic_ticks().unwrap_or(0);
        if !self
            .pci_manager_restart
            .can_attempt(now, PCI_MANAGER_MAX_RESTARTS)
        {
            return;
        }
        let Some(bootfs) = self.fs.bootfs() else {
            return;
        };
        let Ok(Some(entry)) = bootfs.get_entry("/services/pci-manager.elf") else {
            println!("[driver-manager] PCI manager ELF missing from BOOTFS");
            self.schedule_pci_manager_restart();
            return;
        };
        let Some(bootfs_vmo) = self.fs.vmo() else {
            return;
        };
        let launched = libcanvas::process::spawn_elf_from_vmo(
            "pci-manager",
            bootfs_vmo,
            entry.offset,
            entry.len,
        );
        let Ok((process, bootstrap)) = launched else {
            println!("[driver-manager] failed to launch PCI manager");
            self.schedule_pci_manager_restart();
            return;
        };
        let Some(generation) = self.pci_manager_generation.checked_add(1) else {
            println!("[driver-manager] PCI manager generation exhausted; fail-closed");
            self.pci_manager_restart.exhaust();
            return;
        };
        self.pci_manager_generation = generation.max(1);
        let mut hello_flags = 0u32;
        if cfg!(feature = "pci-force-legacy") {
            hello_flags |= pci_manager::HELLO_FLAG_FORCE_LEGACY;
        }
        if self.storage_off {
            hello_flags |= pci_manager::HELLO_FLAG_STORAGE_OFF;
        }
        let hello =
            pci_manager::Message::hello_with_flags(self.pci_manager_generation, hello_flags);
        let mut message = [0u8; pci_manager::MESSAGE_BYTES];
        let Some(length) = pci_manager::encode(hello, &mut message) else {
            println!("[driver-manager] PCI manager hello encode failed");
            self.schedule_pci_manager_restart();
            return;
        };
        if bootstrap.write(&message[..length]).is_err() {
            println!("[driver-manager] PCI manager hello delivery failed");
            self.schedule_pci_manager_restart();
            return;
        }
        self.pci_storage_boot_handed_off = false;
        self.pci_manager_ready = false;
        self.pci_config_authority_ready = false;
        self.config_authority_handed_off = false;
        self.pci_device_lease_handed_off = false;
        self.pci_iommu_handed_off = false;
        self.pci_write_upgrade_requested = false;
        self.pci_write_upgrade_stage = 0;
        self.pci_write_upgrade_error = 0;
        self.pci_write_authority_ready = false;
        for slot in &mut self.pci_bound_leases {
            *slot = None;
        }
        self.pci_bound_leases_len = 0;
        for slot in &mut self.pci_bound_resources {
            *slot = None;
        }
        self.pci_bound_resources_len = 0;
        self.pci_manager = Some(ManagedHost { process, bootstrap });
        self.maybe_handoff_storage_boot_info();
        self.handoff_pci_hotplug_events();
        println!(
            "[driver-manager] launched restartable PCI manager generation {}",
            self.pci_manager_generation
        );
        // If the ACPI authority already settled (e.g. a restart after
        // readiness), mint and hand off right away; otherwise the
        // handoff is attempted when the retained HMCF appears.
        self.handoff_config_authority();
    }

    /// Monotonic clock in milliseconds for quarantine decisions.
    fn quarantine_now_ms(&self) -> u64 {
        match libcanvas::system::monotonic_ns() {
            Ok(ns) => ns / 1_000_000,
            Err(_) => 0,
        }
    }

    fn crash_tracker_mut(&mut self, host: &str) -> &mut CrashTracker {
        if let Some(pos) = self
            .crash_trackers
            .iter()
            .position(|(name, _)| name == host)
        {
            return &mut self.crash_trackers[pos].1;
        }
        self.crash_trackers.push((
            String::from(host),
            CrashTracker::new(RestartPolicy::default()),
        ));
        let last = self.crash_trackers.len() - 1;
        &mut self.crash_trackers[last].1
    }

    /// Phase 4 wiring: record a driver-host crash (launch failure or
    /// service failure) and act on the quarantine circuit breaker — log
    /// the restart backoff, or the quarantine park (driver-index
    /// selection then falls back via `driver_host_available`). Driver
    /// hosts only; acpi/pci managers keep their bespoke RestartBackoff.
    pub fn on_driver_host_crash(&mut self, host: &str) -> RestartDecision {
        let now_ms = self.quarantine_now_ms();
        let decision = self.crash_tracker_mut(host).record_crash(now_ms);
        match decision {
            RestartDecision::Restart { delay_ms } => {
                println!("[driver-manager] {host} crashed; restart backoff {delay_ms}ms");
            }
            RestartDecision::Quarantine { until_ms } => {
                println!(
                    "[driver-manager] {host} quarantined until {until_ms}ms (crash circuit breaker open)"
                );
            }
        }
        decision
    }

    /// A driver host proved healthy (heartbeats flowing): forgive its
    /// in-window crash history so the backoff ladder restarts at base.
    pub fn on_driver_host_healthy(&mut self, host: &str) {
        if let Some((_name, tracker)) = self
            .crash_trackers
            .iter_mut()
            .find(|(name, _)| name == host)
        {
            tracker.record_success();
        }
    }

    /// Quarantine-aware availability, consumed by the host spawn
    /// gates (`try_start_win64_host`, `start_nvme_host`,
    /// `start_input_host`): a quarantined host parks until its
    /// backoff expires, then the next `try_start_pending_hosts`
    /// tick retries. Also the predicate driver-index selection
    /// consults via `ServiceRegistry::select_host_when`.
    pub fn driver_host_available(&self, host: &str, now_ms: u64) -> bool {
        match self.crash_trackers.iter().find(|(name, _)| name == host) {
            Some((_name, tracker)) => tracker.is_available(now_ms),
            None => true,
        }
    }

    fn schedule_pci_manager_restart(&mut self) {
        self.drop_hotplug_bindings();
        self.pci_manager = None;
        self.pci_manager_ready = false;
        self.pci_config_authority_ready = false;
        self.config_authority_handed_off = false;
        self.pci_device_lease_handed_off = false;
        self.pci_storage_boot_handed_off = false;
        self.pci_roots_handed_off = false;
        self.pci_iommu_handed_off = false;
        self.pci_write_upgrade_requested = false;
        self.pci_write_upgrade_stage = 0;
        self.pci_write_upgrade_error = 0;
        self.pci_write_authority_ready = false;
        for slot in &mut self.pci_bound_leases {
            *slot = None;
        }
        self.pci_bound_leases_len = 0;
        for slot in &mut self.pci_bound_resources {
            *slot = None;
        }
        self.pci_bound_resources_len = 0;
        self.config_mediation_established = false;
        let now = libcanvas::system::monotonic_ticks().unwrap_or(0);
        if !self.pci_manager_restart.record_failure(
            now,
            PCI_MANAGER_MAX_RESTARTS,
            PCI_MANAGER_RESTART_BASE_TICKS,
        ) {
            println!(
                "[driver-manager] PCI manager restart budget exhausted; new PCI operations disabled"
            );
            self.pci_bindings_settled = true;
            self.try_start_net_service();
            self.try_start_wlan_service();
            self.try_start_snd_host();
            self.try_start_eth_host();
            self.try_start_btl_service();
            self.try_start_audio_service();
            return;
        }
        println!(
            "[driver-manager] PCI manager unavailable; fail-closed restart {}/{} scheduled",
            self.pci_manager_restart.failures(),
            PCI_MANAGER_MAX_RESTARTS - 1
        );
    }

    fn handoff_acpi_sci(&mut self) {
        // The SCI is included in the next isolated manager bootstrap. A
        // running generation owns its transferred duplicate already; a
        // restart path calls this again after the old host is dropped.
        self.try_start_acpi_manager();
    }

    fn try_start_acpi_manager(&mut self) {
        if self.acpi_manager.is_some()
            || !self.bootfs_loaded
            || !self.acpi_sci_settled
            || self.acpi_tables.is_none()
            || self.acpi_broker.is_none()
        {
            return;
        }
        let now = libcanvas::system::monotonic_ticks().unwrap_or(0);
        if !self
            .acpi_manager_restart
            .can_attempt(now, ACPI_MANAGER_MAX_RESTARTS)
        {
            return;
        }
        let Some(bootfs) = self.fs.bootfs() else {
            return;
        };
        let Ok(Some(entry)) = bootfs.get_entry("/services/acpi-manager.elf") else {
            println!("[driver-manager] ACPI manager ELF missing from BOOTFS");
            self.schedule_acpi_manager_restart();
            return;
        };
        let Some(bootfs_vmo) = self.fs.vmo() else {
            return;
        };
        let launched = libcanvas::process::spawn_elf_from_vmo_with_vmar(
            "acpi-manager",
            bootfs_vmo,
            entry.offset,
            entry.len,
        );
        let Ok((process, root_vmar, bootstrap)) = launched else {
            println!("[driver-manager] failed to launch isolated ACPI manager");
            self.schedule_acpi_manager_restart();
            return;
        };
        let Some(generation) = self.acpi_manager_generation.checked_add(1) else {
            println!("[driver-manager] ACPI manager generation exhausted; degraded mode");
            self.acpi_manager_restart.exhaust();
            self.acpi_availability.record_runtime_failure();
            return;
        };
        self.acpi_manager_generation = generation.max(1);
        let hello_flags = if cfg!(feature = "acpi-restart-smoke") {
            // Full crash cascade: generation 1 exits before readiness,
            // generation 2 exits right after readiness, generation 3+ emit a
            // foreign-generation heartbeat that must be ignored.
            acpi_manager::HELLO_FLAG_INJECT_PRE_READY_EXIT
                | acpi_manager::HELLO_FLAG_INJECT_POST_READY_EXIT
                | acpi_manager::HELLO_FLAG_INJECT_STALE_HEARTBEAT
        } else if cfg!(feature = "acpi-restart-budget-smoke") {
            // Every generation exits before readiness, exhausting the bounded
            // restart budget and forcing the explicit degraded state.
            acpi_manager::HELLO_FLAG_INJECT_PRE_READY_ALWAYS
        } else {
            0
        };
        let mut message = [0u8; acpi_manager::MESSAGE_BYTES];
        let Some(length) = acpi_manager::encode(
            acpi_manager::Message::hello(self.acpi_manager_generation, hello_flags),
            &mut message,
        ) else {
            self.schedule_acpi_manager_restart();
            return;
        };
        if bootstrap.write(&message[..length]).is_err() {
            println!("[driver-manager] ACPI manager hello delivery failed");
            self.schedule_acpi_manager_restart();
            return;
        }

        let Some(archive_source) = self.acpi_tables.as_ref() else {
            self.schedule_acpi_manager_restart();
            return;
        };
        let archive_rights =
            huesos_abi::rights::READ | huesos_abi::rights::MAP | huesos_abi::rights::TRANSFER;
        let Ok(archive) = archive_source.duplicate(archive_rights) else {
            println!("[driver-manager] failed to duplicate ACPI archive");
            self.schedule_acpi_manager_restart();
            return;
        };
        if let Err((error, _archive)) = bootstrap.write_handle(
            protocol::ACPI_MANAGER_TABLES.as_bytes(),
            archive.into_handle(),
        ) {
            println!(
                "[driver-manager] failed to transfer ACPI table archive: {}",
                error.as_str()
            );
            self.schedule_acpi_manager_restart();
            return;
        }

        let Some(broker_source) = self.acpi_broker.as_ref() else {
            self.schedule_acpi_manager_restart();
            return;
        };
        let broker_rights =
            huesos_abi::rights::READ | huesos_abi::rights::WRITE | huesos_abi::rights::TRANSFER;
        let Ok(broker) = broker_source.duplicate(broker_rights) else {
            println!("[driver-manager] failed to duplicate ACPI broker capability");
            self.schedule_acpi_manager_restart();
            return;
        };
        if let Err((error, _broker)) =
            bootstrap.write_handle(protocol::ACPI_MANAGER_BROKER.as_bytes(), broker)
        {
            println!(
                "[driver-manager] failed to transfer ACPI broker capability: {}",
                error.as_str()
            );
            self.schedule_acpi_manager_restart();
            return;
        }
        if let Err((error, _vmar)) = bootstrap.write_handle(
            protocol::ACPI_MANAGER_SELF_VMAR.as_bytes(),
            root_vmar.into_handle(),
        ) {
            println!(
                "[driver-manager] failed to transfer ACPI self VMAR: {}",
                error.as_str()
            );
            self.schedule_acpi_manager_restart();
            return;
        }

        // The EC driver channel is optional: without it the uACPI
        // runtime falls back to mediated SystemIO for EC regions.
        if let Some(ec_source) = self.acpi_ec_host.as_ref() {
            let ec_rights =
                huesos_abi::rights::READ | huesos_abi::rights::WRITE | huesos_abi::rights::TRANSFER;
            match ec_source.duplicate(ec_rights) {
                Ok(ec) => {
                    if let Err((error, _ec)) =
                        bootstrap.write_handle(protocol::ACPI_MANAGER_EC_HOST.as_bytes(), ec)
                    {
                        println!(
                            "[driver-manager] failed to transfer EC host channel: {}",
                            error.as_str()
                        );
                    }
                }
                Err(e) => {
                    println!(
                        "[driver-manager] failed to duplicate EC host channel: {}",
                        e.as_str()
                    );
                }
            }
        }

        if let Some(sci_source) = self.acpi_sci_irq.as_ref() {
            let Ok(sci) = sci_source.duplicate(huesos_abi::rights::SAME_RIGHTS) else {
                println!("[driver-manager] failed to duplicate FADT SCI resource");
                self.schedule_acpi_manager_restart();
                return;
            };
            if let Err((error, _sci)) =
                bootstrap.write_handle(protocol::ACPI_MANAGER_SCI_IRQ.as_bytes(), sci)
            {
                println!(
                    "[driver-manager] failed to transfer FADT SCI resource: {}",
                    error.as_str()
                );
                self.schedule_acpi_manager_restart();
                return;
            }
        } else if bootstrap
            .write(protocol::ACPI_SCI_UNAVAILABLE.as_bytes())
            .is_err()
        {
            println!("[driver-manager] failed to announce unavailable FADT SCI");
            self.schedule_acpi_manager_restart();
            return;
        }

        let Ok((pci_hotplug_end, acpi_hotplug_end)) = Channel::pair() else {
            println!("[driver-manager] failed to create ACPI/PCI hotplug channel pair");
            self.schedule_acpi_manager_restart();
            return;
        };
        #[cfg(feature = "hotplug-test")]
        if self.pci_hotplug_test.is_none() {
            if let Ok(test_endpoint) = acpi_hotplug_end.duplicate() {
                self.start_pci_hotplug_test(test_endpoint);
            }
        }
        if let Err((error, _channel)) = bootstrap.write_handle(
            protocol::ACPI_MANAGER_HOTPLUG_EVENTS.as_bytes(),
            acpi_hotplug_end.into_handle(),
        ) {
            println!(
                "[driver-manager] failed to transfer ACPI hotplug event channel: {}",
                error.as_str()
            );
            self.schedule_acpi_manager_restart();
            return;
        }
        self.pci_hotplug_events = Some(pci_hotplug_end);
        self.handoff_pci_hotplug_events();

        self.acpi_manager_ready = false;
        self.acpi_namespace_initialized = false;
        self.acpi_hpci_eligible = false;
        self.acpi_init_status = 0;
        self.acpi_init_detail = 0;
        self.acpi_frozen_notified = false;
        self.hpci_recv = 0;
        self.acpi_init_watchdog.arm(
            self.acpi_manager_generation,
            now,
            ACPI_MANAGER_INIT_WATCHDOG_TICKS,
        );
        println!(
            "[driver-manager] launched restartable ACPI manager generation {}",
            self.acpi_manager_generation
        );
        self.acpi_manager = Some(ManagedHost { process, bootstrap });
    }

    fn record_acpi_failure(&mut self, status: i32, detail: u32, cause: AcpiDeathCause) {
        self.acpi_last_failure = Some(AcpiFailure {
            status,
            detail,
            phase: self.acpi_phase,
            generation: self.acpi_manager_generation,
            cause,
        });
    }

    fn schedule_acpi_manager_restart(&mut self) {
        if let Some(host) = self.acpi_manager.as_ref() {
            // Capture before the handle drops: the process is already dead
            // on every path that reaches this function.
            self.acpi_last_koid = host.process.koid().unwrap_or(self.acpi_last_koid);
        }
        self.acpi_manager = None;
        self.acpi_phase = 0;
        #[cfg(feature = "hotplug-test")]
        if let Some(test) = self.pci_hotplug_test.take() {
            // The probe owns a duplicate of the old ACPI endpoint. Close it
            // with that generation so the next ACPI launch can receive a fresh
            // duplicate instead of retaining a dead-channel test process.
            let _ = test.process.terminate(-1);
            drop(test);
        }
        self.acpi_manager_ready = false;
        self.acpi_init_watchdog.disarm();
        self.acpi_namespace_initialized = false;
        self.acpi_hpci_eligible = false;
        self.acpi_init_status = 0;
        self.acpi_init_detail = 0;
        self.acpi_frozen_notified = false;
        self.hpci_recv = 0;
        self.config_mediation_established = false;
        // The retained endpoint is paired with the old ACPI generation and
        // must never be offered to a replacement PCI manager.
        self.pci_hotplug_events = None;
        // A snapshot from the previous generation can never bind to the
        // next one; drop it so only a fresh validated HMCF remains. The
        // authority decision is undecided again until the next ACPI
        // manager becomes ready (or its restart budget is exhausted).
        if self.hmcf.take().is_some() {
            println!(
                "[driver-manager] dropped stale HMCF from generation {}",
                self.acpi_manager_generation
            );
        }
        if self.hpci.take().is_some() {
            println!(
                "[driver-manager] dropped stale HPCI from generation {}",
                self.acpi_manager_generation
            );
        }
        if self.hiom.take().is_some() {
            println!(
                "[driver-manager] dropped stale HIOM from generation {}",
                self.acpi_manager_generation
            );
        }
        let _ = self.hpwr.take();
        self.notify_pci_acpi_frozen(false);
        self.acpi_authority_settled = false;
        self.acpi_availability.record_runtime_failure();
        let now = libcanvas::system::monotonic_ticks().unwrap_or(0);
        if !self.acpi_manager_restart.record_failure(
            now,
            ACPI_MANAGER_MAX_RESTARTS,
            ACPI_MANAGER_RESTART_BASE_TICKS,
        ) {
            println!(
                "[driver-manager] ACPI manager restart budget exhausted; runtime ACPI degraded"
            );
            self.acpi_authority_settled = true;
            self.handoff_config_authority();
            self.notify_pci_acpi_frozen(true);
            return;
        }
        println!(
            "[driver-manager] ACPI manager unavailable; frozen restart {}/{} scheduled",
            self.acpi_manager_restart.failures(),
            ACPI_MANAGER_MAX_RESTARTS - 1
        );
    }

    fn describe_manifest(&self) {
        println!(
            "[driver-manager] manifest: host={} services={} irqs={} io_ports={}",
            INPUT_HOST.name,
            INPUT_HOST.services.len(),
            INPUT_HOST.irqs.len(),
            INPUT_HOST.io_ports.len()
        );
        for service in INPUT_HOST.services {
            println!(
                "[driver-manager] capability: service={} required={}",
                service.name, service.required as u8
            );
        }
        for irq in INPUT_HOST.irqs {
            println!("[driver-manager] capability: irq={}", irq);
        }
        for range in INPUT_HOST.io_ports {
            println!(
                "[driver-manager] capability: io={:#x}+{}",
                range.base, range.len
            );
        }
    }

    fn wait_for_input_host_ready(&mut self) {
        // Cooperative poll only — do not timed-park (can eat ready messages
        // or hang if park/wake races). Host sends ready then stays alive.
        for attempt in 0..20_000u32 {
            self.poll_input_host();
            if self.keyboard_ready() {
                return;
            }
            if attempt >= 256 && (attempt & 63) == 0 {
                libcanvas::system::sleep_ms(10);
            } else {
                libcanvas::process::yield_now();
            }
        }
        println!("[driver-manager] input DriverHost did not become ready in time");
    }

    fn wait_for_nvme_host_ready(&mut self) {
        for attempt in 0..20_000u32 {
            self.poll_nvme_host();
            if self.registry.state("block:nvme") == Some(ServiceState::Online) {
                return;
            }
            if attempt >= 256 && (attempt & 63) == 0 {
                libcanvas::system::sleep_ms(10);
            } else {
                libcanvas::process::yield_now();
            }
        }
        println!("[driver-manager] NVMe DriverHost did not report resources in time");
    }

    /// Forward every manifest-driven Resource handle init has buffered
    /// for `driver` to that driver's bootstrap channel, using the
    /// original wire label. If init also requested criticality, invoke
    /// `mark_process_critical` on the freshly-spawned process. This
    /// closes the PR-C limitation where handles were minted but never
    /// consumed. See `docs/ARCHITECTURE_ROADMAP.md` §4.
    fn forward_pending_resources(
        &mut self,
        driver: &str,
        child_bootstrap: &Channel,
        child_process: &Process,
    ) {
        // Optionally consume the pending bucket first so we can still
        // send the transfer-complete sentinel even when the driver
        // declared zero grants — child's `consume_manifest_resources`
        // needs the sentinel to exit its blocking drain either way.
        let bucket = self.take_pending_bucket(driver.as_bytes());
        let mut sent = 0usize;
        let mut total = 0usize;
        if let Some(mut bucket) = bucket {
            total = bucket.count;
            for entry_idx in 0..total {
                // `handle.take()` on the &mut we already own moves the
                // Handle out without triggering its Drop; write_handle
                // then becomes the sole owner. This is the safe form of
                // the more general "move-out-of-array" pattern.
                let Some(handle) = bucket.entries[entry_idx].handle.take() else {
                    continue;
                };
                let entry = &bucket.entries[entry_idx];
                let label = &entry.label[..entry.label_len];
                if label.windows(5).any(|w| w == b":dma:") {
                    self.bind_dma_handle_to_driver_lease(driver, &handle);
                }
                match child_bootstrap.write_handle(label, handle) {
                    Ok(()) => sent += 1,
                    Err((e, _handle)) => println!(
                        "[driver-manager] forward to {} failed for {}: {}",
                        driver,
                        core::str::from_utf8(label).unwrap_or("?"),
                        e.as_str()
                    ),
                }
            }
            println!(
                "[driver-manager] forwarded {}/{} resource handle(s) to {}",
                sent, total, driver
            );
            if bucket.critical_requested {
                match libcanvas::resource::mark_process_critical(child_process.handle().raw()) {
                    Ok(()) => println!("[driver-manager] marked {} critical", driver),
                    Err(e) => println!(
                        "[driver-manager] mark_critical({}) failed: {}",
                        driver,
                        e.as_str()
                    ),
                }
            }
        } else {
            println!(
                "[driver-manager] no pending resources for {} (manifest declared none, or already forwarded)",
                driver
            );
        }

        // Sentinel: tell the child that manifest resource delivery
        // is done so it can exit its blocking drain loop. Sent even
        // on the zero-grant path so the child never has to know
        // whether its manifest happened to declare any grants —
        // one deterministic exit condition either way.
        if let Err(e) = child_bootstrap.write(protocol::RESOURCE_TRANSFER_COMPLETE.as_bytes()) {
            println!(
                "[driver-manager] resource:transfer-complete send to {} failed: {}",
                driver,
                e.as_str()
            );
        }
        let _ = (sent, total); // keep local totals visible above the sentinel emit.
    }

    fn bind_dma_handle_to_driver_lease(&self, driver: &str, dma_handle: &Handle) {
        let lease_slot = match driver {
            "driver-host-nvme" => self.nvme_lease_rw.as_ref(),
            "net-service" => self.net_lease_rw.as_ref(),
            "wlan-service" => self.wlan_lease_rw.as_ref(),
            "driver-host-xhci" => self.xhci_slots[0].lease_rw.as_ref(),
            "driver-host-xhci-1" => self.xhci_slots[1].lease_rw.as_ref(),
            "driver-host-xhci-2" => self.xhci_slots[2].lease_rw.as_ref(),
            "driver-host-xhci-3" => self.xhci_slots[3].lease_rw.as_ref(),
            "driver-host-snd" => self.snd_lease_rw.as_ref(),
            "driver-host-eth" => self.eth_lease_rw.as_ref(),
            _ => None,
        };
        let Some(lease_rw) = lease_slot else {
            return;
        };
        let Ok(info) = libcanvas::device_lease::query(lease_rw) else {
            return;
        };
        if info.revoked != 0 {
            return;
        }
        match libcanvas::device_lease::attach_dma(lease_rw, dma_handle, info.generation) {
            Ok(()) => println!(
                "[driver-manager] attached DmaPool to DeviceLease for {} (gen={})",
                driver, info.generation
            ),
            Err(err) => println!(
                "[driver-manager] attach_dma failed for {}: {}",
                driver,
                err.as_str()
            ),
        }
    }

    fn revoke_driver_lease(&mut self, driver: &str) {
        let lease_opt = match driver {
            "driver-host-nvme" => self.nvme_lease_rw.take(),
            "net-service" => self.net_lease_rw.take(),
            "wlan-service" => self.wlan_lease_rw.take(),
            "driver-host-xhci" => self.xhci_slots[0].lease_rw.take(),
            "driver-host-xhci-1" => self.xhci_slots[1].lease_rw.take(),
            "driver-host-xhci-2" => self.xhci_slots[2].lease_rw.take(),
            "driver-host-xhci-3" => self.xhci_slots[3].lease_rw.take(),
            "driver-host-snd" => self.snd_lease_rw.take(),
            "driver-host-eth" => self.eth_lease_rw.take(),
            "driver-host-win64" => self.win64_lease_rw.take(),
            _ => None,
        };
        let Some(lease_rw) = lease_opt else {
            return;
        };
        if let Ok(info) = libcanvas::device_lease::query(&lease_rw) {
            if info.revoked == 0 {
                let _ = libcanvas::device_lease::revoke(
                    &lease_rw,
                    info.generation,
                    pci_lease::revoke_flags::FAILED,
                );
                println!(
                    "[driver-manager] revoked DeviceLease + IOMMU domain for {} (gen={})",
                    driver, info.generation
                );
            }
        }
    }

    fn poll_init_bootstrap(&mut self, init_bootstrap: &Channel) {
        let mut buf = [0u8; 96];
        // Bounded per tick, as in `poll_nvme_host`: a peer that keeps
        // talking must never hold the boot main loop inside one
        // stage. Draining "until empty" is only safe against a peer
        // that eventually goes quiet.
        let mut budget = POLL_BUDGET_PER_TICK;
        loop {
            budget = match budget.checked_sub(1) {
                Some(remaining) => remaining,
                None => return,
            };

            // Use `read_optional_handle` so we consume every message
            // exactly once regardless of whether it carries a
            // transferred handle. The old `read_handle` path would
            // silently drop plain (no-handle) control messages —
            // `read_optional_handle` returns `Ok(bytes, None)` for
            // them so we can dispatch on the payload string. This is
            // what the `manifest:grants-complete:<driver>` barrier
            // depends on: it flows through init's bootstrap channel
            // interleaved with handle transfers and must not be lost
            // just because it happens to have no handle attached.
            match init_bootstrap.read_optional_handle(&mut buf) {
                Ok((n, Some(handle))) if &buf[..n] == protocol::REGISTRY_CHANNEL.as_bytes() => {
                    println!("[driver-manager] received service registry channel from init");
                    self.registry_channel = Some(Channel::from_handle(handle));
                }
                Ok((n, Some(handle))) if &buf[..n] == protocol::BOOTFS_VMO.as_bytes() => {
                    println!("[driver-manager] received BOOTFS VMO from init");
                    self.fs.install_bootfs(Vmo::from_handle(handle));
                    self.bootfs_loaded = true;
                    self.load_boot_driver_manifest();
                    #[cfg(feature = "win64-smoke")]
                    self.load_boot_bundles();
                    // NOTE: spawn is deferred to the explicit
                    // `manifest:grants-complete:<driver>` control
                    // message so init has time to mint and
                    // transfer the Resource handles this driver
                    // needs before we hand it off. See
                    // `docs/ARCHITECTURE_ROADMAP.md` §4.
                    self.try_start_pending_hosts();
                    self.try_start_acpi_manager();
                    self.try_start_pci_manager();
                }
                Ok((n, Some(handle))) if &buf[..n] == protocol::ACPI_EC_HOST.as_bytes() => {
                    println!("[driver-manager] received EC host channel from init");
                    // A live acpi-manager generation that launched before
                    // this channel arrived gets it immediately; later
                    // generations pick it up from their launch batch.
                    if let Some(host) = self.acpi_manager.as_ref() {
                        let ec_rights = huesos_abi::rights::READ
                            | huesos_abi::rights::WRITE
                            | huesos_abi::rights::TRANSFER;
                        match handle.duplicate(ec_rights) {
                            Ok(ec) => {
                                if let Err((error, _ec)) = host
                                    .bootstrap
                                    .write_handle(protocol::ACPI_MANAGER_EC_HOST.as_bytes(), ec)
                                {
                                    println!(
                                        "[driver-manager] late EC host forward failed: {}",
                                        error.as_str()
                                    );
                                }
                            }
                            Err(error) => {
                                println!(
                                    "[driver-manager] late EC host duplicate failed: {}",
                                    error.as_str()
                                );
                            }
                        }
                    }
                    self.acpi_ec_host = Some(handle);
                }
                Ok((n, Some(handle))) if &buf[..n] == protocol::TOUCHPAD_HOST.as_bytes() => {
                    println!("[driver-manager] received I2C-HID touchpad stream from init");
                    self.touchpad_rx = Some(Channel::from_handle(handle));
                }
                Ok((n, Some(handle))) if &buf[..n] == protocol::EC_CTL.as_bytes() => {
                    println!("[driver-manager] received EC ctl channel from init");
                    self.ec_ctl = Some(handle);
                }
                Ok((n, Some(handle))) if &buf[..n] == protocol::ACPI_TABLES_VMO.as_bytes() => {
                    println!("[driver-manager] received immutable ACPI table archive");
                    self.acpi_tables = Some(Vmo::from_handle(handle));
                    self.try_start_acpi_manager();
                }
                Ok((n, Some(handle))) if &buf[..n] == protocol::STORAGE_BOOT_VMO.as_bytes() => {
                    println!("[driver-manager] received storage boot-info VMO");
                    self.install_storage_boot_info(Vmo::from_handle(handle));
                }
                Ok((n, Some(handle))) if &buf[..n] == protocol::HBI_VMO.as_bytes() => {
                    println!("[driver-manager] received verified HBI VMO from init");
                    self.installer_hbi = Some(Vmo::from_handle(handle));
                    // The automatic path only fires on a disk hxfs-service
                    // has already reported unprovisioned. Formatting is
                    // destructive; a provisioned volume is never reinstalled
                    // automatically. The explicit `install:run` registry path
                    // is not gated this way.
                    if self.installer_auto && self.storage_unprovisioned {
                        self.try_start_installer();
                    }
                }
                Ok((n, None)) if &buf[..n] == protocol::INSTALL_AUTO.as_bytes() => {
                    println!("[driver-manager] init requested automatic install");
                    self.installer_auto = true;
                    // `install:auto` can arrive before the storage probe
                    // resolves; the HXFS_NO_ROOT report is the other half of
                    // the trigger. Start only once both are known.
                    if self.storage_unprovisioned {
                        self.try_start_installer();
                    }
                }
                Ok((n, None)) if &buf[..n] == b"storage:off" => {
                    self.storage_off = true;
                }
                Ok((n, Some(handle))) if &buf[..n] == protocol::ACPI_BROKER.as_bytes() => {
                    println!("[driver-manager] received unique ACPI broker capability");
                    self.acpi_broker = Some(handle);
                    self.try_start_acpi_manager();
                }
                Ok((n, Some(handle))) if &buf[..n] == protocol::ACPI_SCI_IRQ.as_bytes() => {
                    if self.acpi_sci_settled || self.acpi_sci_irq.is_some() {
                        println!("[driver-manager] duplicate ACPI SCI resource rejected");
                        drop(handle);
                    } else {
                        println!("[driver-manager] received FADT SCI resource");
                        self.acpi_sci_irq = Some(handle);
                        self.acpi_sci_settled = true;
                        self.handoff_acpi_sci();
                    }
                }
                Ok((n, None)) if &buf[..n] == protocol::ACPI_SCI_UNAVAILABLE.as_bytes() => {
                    if !self.acpi_sci_settled {
                        self.acpi_sci_settled = true;
                        println!("[driver-manager] FADT SCI unavailable; ACPI hotplug disabled");
                        self.handoff_acpi_sci();
                    }
                }
                Ok((n, Some(handle))) if &buf[..n] == protocol::KEY_BROKER_MANAGER.as_bytes() => {
                    if self.key_broker.is_some() {
                        println!("[driver-manager] duplicate KeyBroker authority rejected");
                        drop(handle);
                    } else {
                        println!("[driver-manager] received unique KeyBroker generation authority");
                        self.key_broker = Some(Channel::from_handle(handle));
                    }
                }
                Ok((n, Some(handle)))
                    if &buf[..n] == protocol::CONFIG_MINT_AUTHORITY.as_bytes() =>
                {
                    if self.config_mint.is_some() {
                        println!("[driver-manager] duplicate PciConfigMint authority rejected");
                        drop(handle);
                    } else {
                        println!("[driver-manager] received unique PciConfigMint authority");
                        self.config_mint = Some(handle);
                        self.handoff_config_authority();
                    }
                }
                Ok((n, Some(handle)))
                    if &buf[..n] == protocol::DEVICE_LEASE_AUTHORITY.as_bytes() =>
                {
                    if self.device_lease_authority.is_some() {
                        println!("[driver-manager] duplicate DeviceLeaseAuthority rejected");
                        drop(handle);
                    } else {
                        println!("[driver-manager] received DeviceLeaseAuthority");
                        self.device_lease_authority = Some(handle);
                        self.maybe_handoff_device_lease_authority();
                    }
                }
                Ok((n, Some(handle))) if buf[..n].starts_with(RESOURCE_LABEL_PREFIX) => {
                    // Manifest-driven resource grant from init
                    // (PR-C/PR-D). Buffer here; forward at spawn.
                    self.record_resource_handle(&buf[..n], handle);
                }
                Ok((_n, Some(_handle))) => {
                    println!("[driver-manager] unknown bootstrap handle message")
                }
                Ok((n, None)) if buf[..n].starts_with(CRITICAL_INTENT_LABEL_PREFIX) => {
                    let driver = &buf[CRITICAL_INTENT_LABEL_PREFIX.len()..n];
                    self.record_critical_intent(driver);
                }
                Ok((n, None))
                    if buf[..n].starts_with(MANIFEST_GRANTS_COMPLETE_PREFIX.as_bytes()) =>
                {
                    let driver = &buf[MANIFEST_GRANTS_COMPLETE_PREFIX.len()..n];
                    self.mark_driver_grants_ready(driver);
                    self.try_start_pending_hosts();
                }
                Ok((n, None)) if &buf[..n] == protocol::SYSTEM_QUIESCE_POWEROFF.as_bytes() => {
                    self.start_quiesce(true);
                }
                Ok((n, None)) if &buf[..n] == protocol::SYSTEM_QUIESCE_REBOOT.as_bytes() => {
                    self.start_quiesce(false);
                }
                Ok((n, None)) => println!(
                    "[driver-manager] unrecognised init control message ({} B)",
                    n
                ),
                Err(ErrorCode::ShouldWait) => return,
                Err(e) => {
                    println!("[driver-manager] bootstrap read failed: {}", e.as_str());
                    return;
                }
            }
        }
    }

    fn poll_registry_requests(&mut self) {
        let mut buf = [0u8; 64];
        // Bounded per tick like every other `poll_*`. Each request
        // here spawns or hands out a service, so a client looping on
        // OPEN_* would otherwise pin the boot loop in this function
        // while the hosts it just asked for never get polled.
        let mut budget = POLL_BUDGET_PER_TICK;
        loop {
            budget = match budget.checked_sub(1) {
                Some(remaining) => remaining,
                None => return,
            };
            let Some(registry) = self.registry_channel.as_ref() else {
                return;
            };
            match registry.read_into(&mut buf) {
                Ok(n) if &buf[..n] == protocol::OPEN_KEYBOARD.as_bytes() => {
                    self.open_keyboard_service()
                }
                Ok(n) if &buf[..n] == protocol::OPEN_MOUSE.as_bytes() => self.open_mouse_service(),
                Ok(n) if &buf[..n] == protocol::OPEN_FILESYSTEM.as_bytes() => {
                    self.open_filesystem_service()
                }
                Ok(n) if &buf[..n] == protocol::OPEN_DEVFS.as_bytes() => self.open_devfs_service(),
                Ok(n) if &buf[..n] == protocol::OPEN_BLOBFS.as_bytes() => {
                    self.open_blobfs_service()
                }
                Ok(n) if &buf[..n] == protocol::OPEN_HXFS.as_bytes() => self.open_hxfs_service(),
                Ok(n) if &buf[..n] == protocol::OPEN_BLOCK_NVME.as_bytes() => {
                    self.open_nvme_block_service()
                }
                Ok(n) if &buf[..n] == protocol::OPEN_BLOCK_USB.as_bytes() => {
                    self.open_usb_block_service()
                }
                Ok(n) if &buf[..n] == protocol::OPEN_VOLUME_SYSTEM.as_bytes() => {
                    self.open_system_volume()
                }
                Ok(n) if &buf[..n] == protocol::OPEN_NET.as_bytes() => {
                    self.open_net_service(false);
                }
                Ok(n) if &buf[..n] == protocol::OPEN_NET_RO.as_bytes() => {
                    self.open_net_service(true);
                }
                Ok(n) if &buf[..n] == protocol::OPEN_WLAN.as_bytes() => {
                    self.open_wlan_service(false);
                }
                Ok(n) if &buf[..n] == protocol::OPEN_WLAN_RO.as_bytes() => {
                    self.open_wlan_service(true);
                }
                Ok(n) if &buf[..n] == protocol::OPEN_BTL.as_bytes() => {
                    self.open_btl_service(protocol::ATTACH_BTL_CLIENT.as_bytes());
                }
                Ok(n) if &buf[..n] == protocol::OPEN_BTL_RW.as_bytes() => {
                    self.open_btl_service(protocol::ATTACH_BTL_CLIENT_RW.as_bytes());
                }
                Ok(n) if &buf[..n] == protocol::OPEN_BTL_RO.as_bytes() => {
                    self.open_btl_service(protocol::ATTACH_BTL_CLIENT_RO.as_bytes());
                }
                Ok(n) if &buf[..n] == protocol::OPEN_AUDIO.as_bytes() => {
                    self.open_audio_service(protocol::ATTACH_AUDIO_CLIENT.as_bytes());
                }
                Ok(n) if &buf[..n] == protocol::OPEN_AUDIO_RW.as_bytes() => {
                    self.open_audio_service(protocol::ATTACH_AUDIO_CLIENT_RW.as_bytes());
                }
                Ok(n) if &buf[..n] == protocol::OPEN_AUDIO_RO.as_bytes() => {
                    self.open_audio_service(protocol::ATTACH_AUDIO_CLIENT_RO.as_bytes());
                }
                Ok(n) if &buf[..n] == protocol::OPEN_EC_CTL.as_bytes() => {
                    self.open_ec_ctl_service()
                }
                Ok(n) if &buf[..n] == protocol::QUERY_PCI.as_bytes() => {
                    if let Some(reg) = self.registry_channel.as_ref() {
                        self.reply_query_pci_on(reg);
                    }
                }
                Ok(n) if &buf[..n] == protocol::QUERY_PCI_VMO.as_bytes() => {
                    if let Some(reg) = self.registry_channel.as_ref() {
                        self.reply_query_pci_vmo_on(reg);
                    }
                }
                Ok(n) if &buf[..n] == protocol::QUERY_USB.as_bytes() => {
                    if let Some(reg) = self.registry_channel.as_ref() {
                        self.reply_query_usb_on(reg);
                    }
                }
                Ok(n) if &buf[..n] == protocol::QUERY_USB_VMO.as_bytes() => {
                    if let Some(reg) = self.registry_channel.as_ref() {
                        self.reply_query_usb_vmo_on(reg);
                    }
                }
                Ok(n) if &buf[..n] == protocol::QUERY_ACPI.as_bytes() => {
                    if let Some(reg) = self.registry_channel.as_ref() {
                        self.reply_query_acpi_on(reg);
                    }
                }
                Ok(n) if &buf[..n] == protocol::QUERY_POWER.as_bytes() => {
                    if let Some(reg) = self.registry_channel.as_ref() {
                        self.reply_query_power_on(reg);
                    }
                }
                Ok(n) if &buf[..n] == protocol::QUERY_PS.as_bytes() => {
                    if let Some(reg) = self.registry_channel.as_ref() {
                        self.reply_query_ps_on(reg);
                    }
                }
                Ok(n) if &buf[..n] == protocol::OPEN_QUERY.as_bytes() => {
                    self.open_query_channel();
                }
                Ok(n) if &buf[..n] == protocol::INSTALL_RUN.as_bytes() => {
                    self.request_installer();
                }
                Ok(_) => println!("[driver-manager] unknown registry request"),
                Err(ErrorCode::ShouldWait) => return,
                Err(e) => {
                    println!("[driver-manager] registry read failed: {}", e.as_str());
                    return;
                }
            }
        }
    }

    fn open_filesystem_service(&mut self) {
        let Some(registry) = self.registry_channel.as_ref() else {
            return;
        };
        self.fs.open_for_registry(registry);
    }

    fn open_devfs_service(&mut self) {
        let Some(registry) = self.registry_channel.as_ref() else {
            return;
        };
        self.devfs.open_for_registry(registry);
    }

    fn open_blobfs_service(&mut self) {
        let Some(registry) = self.registry_channel.as_ref() else {
            return;
        };
        let nvme_online = self.registry.state("block:nvme") == Some(ServiceState::Online);
        let nvme_bootstrap = self.nvme_host.as_ref().map(|host| &host.bootstrap);
        self.blobfs
            .open_for_registry(registry, &mut self.volume, nvme_bootstrap, nvme_online);
    }

    /// Attach a DriverManager-owned client channel to the Hxfs
    /// service.
    ///
    /// Package resolving must not borrow a client's channel: replies
    /// would interleave with that client's traffic. DriverManager gets
    /// its own attachment, using exactly the same `hxfs-client`
    /// mechanism any other process uses, so resolving carries no
    /// special privilege.
    fn attach_own_hxfs_client(&mut self) {
        if self.hxfs_client.is_some() {
            return;
        }
        let Some(hxfs) = self.hxfs_service.as_ref() else {
            println!("[driver-manager] package probe: no hxfs service handle");
            return;
        };
        let Ok((client_end, server_end)) = Channel::pair() else {
            println!("[driver-manager] package probe: channel pair failed");
            return;
        };
        if hxfs
            .bootstrap
            .write_handle(
                protocol::ATTACH_HXFS_CLIENT.as_bytes(),
                server_end.into_handle(),
            )
            .is_err()
        {
            println!("[driver-manager] could not attach package-resolver client");
            return;
        }
        self.hxfs_client = Some(client_end);
    }

    /// Prove the Hxblob resolve path end to end.
    ///
    /// Stores a small package image as a content-addressed blob, then
    /// resolves it back by hash into a VMO -- the same call a launch
    /// would make before handing the VMO to `spawn_elf_from_vmo`. Also
    /// checks that an unknown hash fails cleanly rather than
    /// resolving to something else.
    ///
    /// This runs against the live service on the boot path because a
    /// resolver that only works in a host unit test is exactly the
    /// kind of "wired up" this gate is meant to reject.
    /// Whether the probe has run out of wall-clock budget.
    ///
    /// The deadline is armed on the first call and measured against
    /// the kernel's 100 Hz monotonic clock, so a busy service is
    /// waited on for a fixed number of SECONDS rather than a fixed
    /// number of main-loop iterations.
    fn package_probe_expired(&mut self) -> bool {
        const PROBE_BUDGET_TICKS: u64 = 100 * 60;
        let Ok(now) = libcanvas::system::monotonic_ticks() else {
            // No clock: fail open rather than ending the probe on a
            // condition that has nothing to do with storage.
            return false;
        };
        match self.package_probe_deadline {
            Some(deadline) => now >= deadline,
            None => {
                self.package_probe_deadline = Some(now.saturating_add(PROBE_BUDGET_TICKS));
                false
            }
        }
    }

    fn probe_package_resolving(&mut self) {
        if self.package_probe_done {
            return;
        }
        let Some(channel) = self.hxfs_client.as_ref() else {
            if !self.package_probe_waiting_logged {
                self.package_probe_waiting_logged = true;
                println!("[driver-manager] package probe: waiting for a client channel");
            }
            return;
        };
        if !self.package_probe_announced {
            self.package_probe_announced = true;
            println!("[driver-manager] package probe: starting");
        }

        // A package index as it would be read off the volume.
        let payload = b"\x7fELF-huesos-package-resolve-probe-payload-0123456789";
        // Store exactly once. Each create hands back a live view
        // handle and the service keeps a small fixed table of them,
        // so re-storing on every retry would exhaust the table and
        // report NoSpace -- a self-inflicted failure that looks like
        // a storage bug.
        //
        // The request is also SENT exactly once. DriverManager owns
        // the boot main loop, so it must not block in a spin waiting
        // for the service; it sends, then polls on later ticks. An
        // earlier version blocked instead, and sizing that spin was
        // hopeless: too short and the probe reported a timeout
        // against a service that was merely busy behind the NVMe
        // load, too long and the boot loop stalled.
        let hash = match self.package_probe_hash {
            Some(hash) => hash,
            None => {
                let request_id = match self.package_probe_request {
                    Some(id) => id,
                    None => match libcanvas::hxfs::begin_create_blob_on(channel, payload) {
                        Ok(id) => {
                            self.package_probe_request = Some(id);
                            id
                        }
                        Err(error) => {
                            self.package_probe_done = true;
                            println!(
                                "[driver-manager] package probe: store request failed ({})",
                                error.as_str()
                            );
                            return;
                        }
                    },
                };
                match libcanvas::hxfs::poll_blob_view_on(channel, [0u8; 32], request_id) {
                    Ok(Some(view)) => {
                        let hash = *view.hash();
                        // Release the endpoint before resolving: the
                        // resolve opens its own view, and the table is
                        // small enough that holding both is wasteful.
                        drop(view);
                        self.package_probe_hash = Some(hash);
                        self.package_probe_request = None;
                        hash
                    }
                    Ok(None) => {
                        // Not answered yet. Come back next tick
                        // WITHOUT re-sending: a second CreateBlob
                        // would store the blob again and consume
                        // another endpoint from the service's fixed
                        // table.
                        if self.package_probe_expired() {
                            self.package_probe_done = true;
                            println!("[driver-manager] package probe: service never answered");
                        }
                        return;
                    }
                    Err(error) => {
                        self.package_probe_done = true;
                        println!(
                            "[driver-manager] package probe: store failed ({})",
                            error.as_str()
                        );
                        return;
                    }
                }
            }
        };

        // Round-trip the hash through the index format, the way a
        // real launch resolves a package: a launcher is given a NAME,
        // reads the on-volume index, and only then has a hash. Going
        // straight from a hash it already held would skip the half of
        // the path that turns a name into one.
        let hex = hash_to_hex(&hash);
        let mut index_line = [0u8; 80];
        let name = b"probe-package ";
        index_line[..name.len()].copy_from_slice(name);
        index_line[name.len()..name.len() + 64].copy_from_slice(&hex);
        let index_len = name.len() + 64;

        let mut entries: [Option<crate::package_resolver::PackageEntry>; 4] = [None; 4];
        let found =
            crate::package_resolver::parse_package_index(&index_line[..index_len], &mut entries);
        if found != 1 {
            println!("[driver-manager] package probe: index parsed {found} entries, expected 1");
            return;
        }
        let Some(Some(entry)) = entries.first() else {
            println!("[driver-manager] package probe: index entry missing");
            return;
        };
        if entry.name() != "probe-package" {
            println!("[driver-manager] package probe: index name differs");
            return;
        }
        let parsed = entry.hash;
        if parsed != hash {
            println!("[driver-manager] package probe: index hash round-trip mismatch");
            return;
        }

        // Once the view has been handed over, the open phase is DONE:
        // its answer was dequeued by the poll that produced the
        // stream, so re-polling for it on the next tick would wait
        // forever for a message that has already been consumed.
        if self.package_probe_stream.is_some() {
            self.drive_package_stream(parsed, payload);
            return;
        }
        // Same reasoning for the negative case: its request has been
        // sent, so the open phase must not be re-entered.
        if self.package_probe_absent_request.is_some() {
            self.check_absent_hash(parsed, payload);
            return;
        }

        // Open the view the same non-blocking way as the store: send
        // once, poll on later ticks.
        let resolve_id = match self.package_probe_resolve_request {
            Some(id) => id,
            None => match libcanvas::hxfs::begin_open_blob_on(channel, &parsed) {
                Ok(id) => {
                    self.package_probe_resolve_request = Some(id);
                    id
                }
                Err(error) => {
                    self.package_probe_done = true;
                    println!(
                        "[driver-manager] package probe: resolve request failed ({})",
                        error.as_str()
                    );
                    return;
                }
            },
        };
        let view = match libcanvas::hxfs::poll_blob_view_on(channel, parsed, resolve_id) {
            Ok(Some(view)) => view,
            Ok(None) => {
                if self.package_probe_expired() {
                    self.package_probe_done = true;
                    println!("[driver-manager] package probe: resolve never answered");
                }
                return;
            }
            Err(error) => {
                self.package_probe_done = true;
                let classified = crate::package_resolver::map_open_error(error);
                println!("[driver-manager] package probe: resolve failed ({classified:?})");
                return;
            }
        };

        // Streaming the view is ALSO non-blocking. The blob bytes are
        // served by Hxfs, which reaches the device through the block
        // client this very loop pumps; waiting inline for a chunk
        // deadlocks the boot path against itself.
        match crate::package_resolver::PackageStream::new(view, parsed) {
            Ok(stream) => {
                self.package_probe_stream = Some(stream);
            }
            Err(error) => {
                self.package_probe_done = true;
                println!("[driver-manager] package probe: resolve failed ({error:?})");
                return;
            }
        }
        self.drive_package_stream(parsed, payload);
    }

    /// Advance the package stream, then run the negative case.
    ///
    /// Split out of the probe body so the tick that receives the view
    /// and every later tick take the same path: the open phase is
    /// finished, only streaming and the absent-hash check remain.
    fn drive_package_stream(&mut self, parsed: [u8; 32], payload: &[u8]) {
        let Some(stream) = self.package_probe_stream.as_mut() else {
            return;
        };
        let package = match stream.poll() {
            Ok(Some(package)) => package,
            Ok(None) => {
                if self.package_probe_expired() {
                    self.package_probe_done = true;
                    println!("[driver-manager] package probe: view read never completed");
                }
                return;
            }
            Err(error) => {
                self.package_probe_done = true;
                println!("[driver-manager] package probe: resolve failed ({error:?})");
                return;
            }
        };
        self.package_probe_stream = None;
        if package.len != payload.len() as u64 {
            self.package_probe_done = true;
            println!(
                "[driver-manager] package probe: length {} != {}",
                package.len,
                payload.len()
            );
            return;
        }
        let mut check = [0u8; 64];
        let read = package.vmo.read(0, &mut check[..payload.len()]);
        if read != Ok(payload.len()) || &check[..payload.len()] != payload {
            self.package_probe_done = true;
            println!("[driver-manager] package probe: VMO contents differ");
            return;
        }
        // The resolved package must carry the identity it was asked
        // for. A launcher trusts this field to decide what it is
        // about to execute.
        if package.hash != parsed {
            self.package_probe_done = true;
            println!("[driver-manager] package probe: resolved hash differs");
            return;
        }
        self.check_absent_hash(parsed, payload);
    }

    /// Negative case: an unknown hash must fail, not resolve.
    fn check_absent_hash(&mut self, hash: [u8; 32], payload: &[u8]) {
        // Move the channel out for the duration of the call: the
        // handlers below need `&mut self`, and the channel lives in
        // `self`. It is put back on every exit path.
        let Some(channel) = self.hxfs_client.take() else {
            return;
        };
        self.check_absent_hash_on(&channel, hash, payload);
        self.hxfs_client = Some(channel);
    }

    fn check_absent_hash_on(&mut self, channel: &Channel, hash: [u8; 32], payload: &[u8]) {
        // An unknown hash must fail, not resolve to the nearest thing.
        // Same non-blocking discipline: send once, poll across ticks.
        let absent = [0x5Au8; 32];
        let absent_id = match self.package_probe_absent_request {
            Some(id) => id,
            None => match libcanvas::hxfs::begin_open_blob_on(channel, &absent) {
                Ok(id) => {
                    self.package_probe_absent_request = Some(id);
                    id
                }
                Err(error) => {
                    self.package_probe_done = true;
                    println!(
                        "[driver-manager] package probe: absent request failed ({})",
                        error.as_str()
                    );
                    return;
                }
            },
        };
        match libcanvas::hxfs::poll_blob_view_on(channel, absent, absent_id) {
            Ok(Some(_view)) => {
                self.package_probe_done = true;
                println!("[driver-manager] package probe: absent hash resolved to an object");
                return;
            }
            Ok(None) => {
                if self.package_probe_expired() {
                    self.package_probe_done = true;
                    println!("[driver-manager] package probe: absent hash never answered");
                }
                return;
            }
            Err(error) => {
                // Past this point the outcome is a verdict, not a
                // reason to come back next tick.
                self.package_probe_done = true;
                match crate::package_resolver::map_open_error(error) {
                    crate::package_resolver::ResolveError::NotFound => {}
                    other => {
                        println!("[driver-manager] package probe: absent hash gave {other:?}");
                        return;
                    }
                }
            }
        }

        let hex = hash_to_hex(&hash);
        println!(
            "[driver-manager] package-resolve-ok bytes={} hash={}",
            payload.len(),
            core::str::from_utf8(&hex[..16]).unwrap_or("?")
        );
    }

    /// Hand a console tool a duplicated handle on the single `ec-ctl`
    /// channel served by `driver-host-ec`. The channel is a plain
    /// message stream, so one diagnostic command at a time is the
    /// supported shape (the shell runs foreground commands serially).
    fn open_ec_ctl_service(&mut self) {
        if let Some(registry) = self.registry_channel.as_ref() {
            Self::open_ec_ctl_service_on(self.ec_ctl.as_ref(), registry);
        }
    }

    fn open_ec_ctl_service_on(ec_ctl: Option<&Handle>, reply: &Channel) {
        let Some(source) = ec_ctl else {
            let _ = reply.write(protocol::EC_CTL_UNAVAILABLE.as_bytes());
            return;
        };
        let rights =
            huesos_abi::rights::READ | huesos_abi::rights::WRITE | huesos_abi::rights::TRANSFER;
        match source.duplicate(rights) {
            Ok(dup) => {
                if let Err((error, _handle)) =
                    reply.write_handle(protocol::EC_CTL_CHANNEL.as_bytes(), dup)
                {
                    println!(
                        "[driver-manager] failed to return EC ctl channel: {}",
                        error.as_str()
                    );
                }
            }
            Err(error) => {
                println!(
                    "[driver-manager] EC ctl duplicate failed: {}",
                    error.as_str()
                );
                let _ = reply.write(protocol::EC_CTL_UNAVAILABLE.as_bytes());
            }
        }
    }

    fn open_hxfs_service(&mut self) {
        let Some(registry) = self.registry_channel.as_ref() else {
            return;
        };
        if !self.hxfs_ready {
            let _ = registry.write(protocol::HXFS_UNAVAILABLE.as_bytes());
            return;
        }
        let Some(hxfs) = self.hxfs_service.as_ref() else {
            let _ = registry.write(protocol::HXFS_UNAVAILABLE.as_bytes());
            return;
        };
        match Channel::pair() {
            Ok((client_end, server_end)) => {
                if let Err((error, _handle)) = hxfs.bootstrap.write_handle(
                    protocol::ATTACH_HXFS_CLIENT.as_bytes(),
                    server_end.into_handle(),
                ) {
                    println!(
                        "[driver-manager] failed to attach Hxfs client: {}",
                        error.as_str()
                    );
                    let _ = registry.write(protocol::HXFS_UNAVAILABLE.as_bytes());
                    return;
                }
                if let Err((error, _handle)) = registry
                    .write_handle(protocol::HXFS_CHANNEL.as_bytes(), client_end.into_handle())
                {
                    println!(
                        "[driver-manager] failed to return Hxfs channel: {}",
                        error.as_str()
                    );
                }
            }
            Err(_) => {
                let _ = registry.write(protocol::HXFS_UNAVAILABLE.as_bytes());
            }
        }
    }

    fn open_nvme_block_service(&mut self) {
        let Some(registry) = self.registry_channel.as_ref() else {
            return;
        };
        if self.registry.state("block:nvme") != Some(ServiceState::Online) {
            let _ = registry.write(protocol::BLOCK_NVME_UNAVAILABLE.as_bytes());
            println!("[driver-manager] NVMe BlockDevice requested before online");
            return;
        }
        let Some(nvme_host) = self.nvme_host.as_ref() else {
            let _ = registry.write(protocol::BLOCK_NVME_UNAVAILABLE.as_bytes());
            return;
        };
        match Channel::pair() {
            Ok((client_end, driver_end)) => {
                if let Err((error, _handle)) = nvme_host.bootstrap.write_handle(
                    protocol::ATTACH_BLOCK_NVME_CLIENT.as_bytes(),
                    driver_end.into_handle(),
                ) {
                    println!(
                        "[driver-manager] failed to attach NVMe block client: {}",
                        error.as_str()
                    );
                    let _ = registry.write(protocol::BLOCK_NVME_UNAVAILABLE.as_bytes());
                    return;
                }
                if let Err((error, _handle)) = registry.write_handle(
                    protocol::BLOCK_NVME_CHANNEL.as_bytes(),
                    client_end.into_handle(),
                ) {
                    println!(
                        "[driver-manager] failed to return NVMe block channel: {}",
                        error.as_str()
                    );
                    return;
                }
                println!("[driver-manager] opened NVMe BlockDevice service channel");
            }
            Err(error) => {
                println!(
                    "[driver-manager] failed to create NVMe block channel: {}",
                    error.as_str()
                );
                let _ = registry.write(protocol::BLOCK_NVME_UNAVAILABLE.as_bytes());
            }
        }
    }

    fn open_system_volume(&mut self) {
        let Some(registry) = self.registry_channel.as_ref() else {
            return;
        };
        let nvme_online = self.registry.state("block:nvme") == Some(ServiceState::Online);
        let nvme_bootstrap = self.nvme_host.as_ref().map(|host| &host.bootstrap);
        self.volume
            .open_system_volume(registry, nvme_bootstrap, nvme_online);
    }

    fn open_net_service_on(
        net_service: Option<&ManagedHost>,
        net_failed: bool,
        reply_ch: &Channel,
        read_only: bool,
    ) {
        if net_failed || net_service.is_none() {
            println!("[driver-manager] open:net refused: service down");
            let _ = reply_ch.write(protocol::NET_UNAVAILABLE.as_bytes());
            return;
        }
        let Some(net) = net_service else {
            let _ = reply_ch.write(protocol::NET_UNAVAILABLE.as_bytes());
            return;
        };
        let attach_lbl = if read_only {
            protocol::ATTACH_NET_CLIENT_RO.as_bytes()
        } else {
            protocol::ATTACH_NET_CLIENT.as_bytes()
        };
        match Channel::pair() {
            Ok((client_end, server_end)) => {
                if net
                    .bootstrap
                    .write_handle(attach_lbl, server_end.into_handle())
                    .is_err()
                {
                    let _ = reply_ch.write(protocol::NET_UNAVAILABLE.as_bytes());
                    return;
                }
                let _ = reply_ch
                    .write_handle(protocol::NET_CHANNEL.as_bytes(), client_end.into_handle());
            }
            Err(_) => {
                let _ = reply_ch.write(protocol::NET_UNAVAILABLE.as_bytes());
            }
        }
    }

    fn open_net_service(&mut self, read_only: bool) {
        let Some(registry) = self.registry_channel.as_ref() else {
            return;
        };
        Self::open_net_service_on(
            self.net_service.as_ref(),
            self.net_failed,
            registry,
            read_only,
        );
    }

    fn open_wlan_service_on(
        wlan_service: Option<&ManagedHost>,
        wlan_failed: bool,
        reply_ch: &Channel,
        read_only: bool,
    ) {
        if wlan_failed {
            let _ = reply_ch.write(protocol::WLAN_UNAVAILABLE.as_bytes());
            return;
        }
        let Some(wlan) = wlan_service else {
            let _ = reply_ch.write(protocol::WLAN_UNAVAILABLE.as_bytes());
            return;
        };
        let attach_lbl = if read_only {
            protocol::ATTACH_WLAN_CLIENT_RO.as_bytes()
        } else {
            protocol::ATTACH_WLAN_CLIENT.as_bytes()
        };
        match Channel::pair() {
            Ok((client_end, server_end)) => {
                if wlan
                    .bootstrap
                    .write_handle(attach_lbl, server_end.into_handle())
                    .is_err()
                {
                    let _ = reply_ch.write(protocol::WLAN_UNAVAILABLE.as_bytes());
                    return;
                }
                let _ = reply_ch
                    .write_handle(protocol::WLAN_CHANNEL.as_bytes(), client_end.into_handle());
            }
            Err(_) => {
                let _ = reply_ch.write(protocol::WLAN_UNAVAILABLE.as_bytes());
            }
        }
    }

    fn open_wlan_service(&mut self, read_only: bool) {
        let Some(registry) = self.registry_channel.as_ref() else {
            return;
        };
        Self::open_wlan_service_on(
            self.wlan_service.as_ref(),
            self.wlan_failed,
            registry,
            read_only,
        );
    }

    fn open_btl_service_on(
        btl_service: Option<&ManagedHost>,
        btl_failed: bool,
        reply_ch: &Channel,
        attach_lbl: &[u8],
    ) {
        if btl_failed {
            let _ = reply_ch.write(protocol::BTL_UNAVAILABLE.as_bytes());
            return;
        }
        let Some(btl) = btl_service else {
            let _ = reply_ch.write(protocol::BTL_UNAVAILABLE.as_bytes());
            return;
        };
        match Channel::pair() {
            Ok((client_end, server_end)) => {
                if btl
                    .bootstrap
                    .write_handle(attach_lbl, server_end.into_handle())
                    .is_err()
                {
                    let _ = reply_ch.write(protocol::BTL_UNAVAILABLE.as_bytes());
                    return;
                }
                let _ = reply_ch
                    .write_handle(protocol::BTL_CHANNEL.as_bytes(), client_end.into_handle());
            }
            Err(_) => {
                let _ = reply_ch.write(protocol::BTL_UNAVAILABLE.as_bytes());
            }
        }
    }

    fn open_btl_service(&mut self, attach_lbl: &[u8]) {
        let Some(registry) = self.registry_channel.as_ref() else {
            return;
        };
        Self::open_btl_service_on(
            self.btl_service.as_ref(),
            self.btl_failed,
            registry,
            attach_lbl,
        );
    }

    fn open_audio_service_on(
        audio_service: Option<&ManagedHost>,
        audio_failed: bool,
        reply_ch: &Channel,
        attach_lbl: &[u8],
    ) {
        if audio_failed {
            let _ = reply_ch.write(protocol::AUDIO_UNAVAILABLE.as_bytes());
            return;
        }
        let Some(audio) = audio_service else {
            let _ = reply_ch.write(protocol::AUDIO_UNAVAILABLE.as_bytes());
            return;
        };
        match Channel::pair() {
            Ok((client_end, server_end)) => {
                if audio
                    .bootstrap
                    .write_handle(attach_lbl, server_end.into_handle())
                    .is_err()
                {
                    let _ = reply_ch.write(protocol::AUDIO_UNAVAILABLE.as_bytes());
                    return;
                }
                let _ = reply_ch
                    .write_handle(protocol::AUDIO_CHANNEL.as_bytes(), client_end.into_handle());
            }
            Err(_) => {
                let _ = reply_ch.write(protocol::AUDIO_UNAVAILABLE.as_bytes());
            }
        }
    }

    fn open_audio_service(&mut self, attach_lbl: &[u8]) {
        let Some(registry) = self.registry_channel.as_ref() else {
            return;
        };
        Self::open_audio_service_on(
            self.audio_service.as_ref(),
            self.audio_failed,
            registry,
            attach_lbl,
        );
    }

    fn open_query_channel(&mut self) {
        if !self.query_channels.iter().any(|c| c.is_none()) {
            self.poll_query_channels();
        }
        let Some(registry) = self.registry_channel.as_ref() else {
            return;
        };
        let Some(slot) = self.query_channels.iter().position(|c| c.is_none()) else {
            println!("[driver-manager] query channel pool exhausted; refusing request");
            let _ = registry.write(b"err:query:full");
            return;
        };
        let Ok((server_ch, client_ch)) = Channel::pair() else {
            let _ = registry.write(b"err:query:pair");
            return;
        };
        match registry.write_handle(protocol::QUERY_CHANNEL.as_bytes(), client_ch.into_handle()) {
            Ok(()) => {
                self.query_channels[slot] = Some(server_ch);
                self.query_idle[slot] = 0;
            }
            Err((error, _handle)) => println!(
                "[driver-manager] query grant write failed: {}",
                error.as_str()
            ),
        }
    }

    fn poll_query_channels(&mut self) {
        let mut buf = [0u8; 64];
        for idx in 0..self.query_channels.len() {
            let mut close = false;
            let mut served = false;
            if let Some(ch) = self.query_channels[idx].as_ref() {
                let mut budget = POLL_BUDGET_PER_TICK;
                while budget > 0 {
                    budget -= 1;
                    match ch.read_into(&mut buf) {
                        Ok(n) if &buf[..n] == protocol::QUERY_PCI.as_bytes() => {
                            self.reply_query_pci_on(ch);
                            served = true;
                        }
                        Ok(n) if &buf[..n] == protocol::QUERY_PCI_VMO.as_bytes() => {
                            self.reply_query_pci_vmo_on(ch);
                            served = true;
                        }
                        Ok(n) if &buf[..n] == protocol::QUERY_USB.as_bytes() => {
                            self.reply_query_usb_on(ch);
                            served = true;
                        }
                        Ok(n) if &buf[..n] == protocol::QUERY_USB_VMO.as_bytes() => {
                            self.reply_query_usb_vmo_on(ch);
                            served = true;
                        }
                        Ok(n) if &buf[..n] == protocol::OPEN_BLOCK_USB.as_bytes() => {
                            let usb_online =
                                self.registry.state("block:usb") == Some(ServiceState::Online);
                            let block_host = self
                                .xhci_slots
                                .iter()
                                .find(|s| s.block_online && !s.failed)
                                .and_then(|s| s.host.as_ref())
                                .or_else(|| self.xhci_slots.iter().find_map(|s| s.host.as_ref()));
                            Self::open_usb_block_service_on(block_host, usb_online, ch);
                            served = true;
                        }
                        Ok(n) if &buf[..n] == protocol::QUERY_ACPI.as_bytes() => {
                            self.reply_query_acpi_on(ch);
                            served = true;
                        }
                        Ok(n) if &buf[..n] == protocol::QUERY_POWER.as_bytes() => {
                            self.reply_query_power_on(ch);
                            served = true;
                        }
                        Ok(n) if &buf[..n] == protocol::QUERY_PS.as_bytes() => {
                            self.reply_query_ps_on(ch);
                            served = true;
                        }
                        Ok(n) if &buf[..n] == protocol::OPEN_NET.as_bytes() => {
                            Self::open_net_service_on(
                                self.net_service.as_ref(),
                                self.net_failed,
                                ch,
                                false,
                            );
                            served = true;
                        }
                        Ok(n) if &buf[..n] == protocol::OPEN_NET_RO.as_bytes() => {
                            Self::open_net_service_on(
                                self.net_service.as_ref(),
                                self.net_failed,
                                ch,
                                true,
                            );
                            served = true;
                        }
                        Ok(n) if &buf[..n] == protocol::OPEN_WLAN.as_bytes() => {
                            Self::open_wlan_service_on(
                                self.wlan_service.as_ref(),
                                self.wlan_failed,
                                ch,
                                false,
                            );
                            served = true;
                        }
                        Ok(n) if &buf[..n] == protocol::OPEN_WLAN_RO.as_bytes() => {
                            Self::open_wlan_service_on(
                                self.wlan_service.as_ref(),
                                self.wlan_failed,
                                ch,
                                true,
                            );
                            served = true;
                        }
                        Ok(n) if &buf[..n] == protocol::OPEN_BTL.as_bytes() => {
                            Self::open_btl_service_on(
                                self.btl_service.as_ref(),
                                self.btl_failed,
                                ch,
                                protocol::ATTACH_BTL_CLIENT.as_bytes(),
                            );
                            served = true;
                        }
                        Ok(n) if &buf[..n] == protocol::OPEN_BTL_RW.as_bytes() => {
                            Self::open_btl_service_on(
                                self.btl_service.as_ref(),
                                self.btl_failed,
                                ch,
                                protocol::ATTACH_BTL_CLIENT_RW.as_bytes(),
                            );
                            served = true;
                        }
                        Ok(n) if &buf[..n] == protocol::OPEN_BTL_RO.as_bytes() => {
                            Self::open_btl_service_on(
                                self.btl_service.as_ref(),
                                self.btl_failed,
                                ch,
                                protocol::ATTACH_BTL_CLIENT_RO.as_bytes(),
                            );
                            served = true;
                        }
                        Ok(n) if &buf[..n] == protocol::OPEN_AUDIO.as_bytes() => {
                            Self::open_audio_service_on(
                                self.audio_service.as_ref(),
                                self.audio_failed,
                                ch,
                                protocol::ATTACH_AUDIO_CLIENT.as_bytes(),
                            );
                            served = true;
                        }
                        Ok(n) if &buf[..n] == protocol::OPEN_AUDIO_RW.as_bytes() => {
                            Self::open_audio_service_on(
                                self.audio_service.as_ref(),
                                self.audio_failed,
                                ch,
                                protocol::ATTACH_AUDIO_CLIENT_RW.as_bytes(),
                            );
                            served = true;
                        }
                        Ok(n) if &buf[..n] == protocol::OPEN_AUDIO_RO.as_bytes() => {
                            Self::open_audio_service_on(
                                self.audio_service.as_ref(),
                                self.audio_failed,
                                ch,
                                protocol::ATTACH_AUDIO_CLIENT_RO.as_bytes(),
                            );
                            served = true;
                        }
                        Ok(n) if &buf[..n] == protocol::OPEN_EC_CTL.as_bytes() => {
                            Self::open_ec_ctl_service_on(self.ec_ctl.as_ref(), ch);
                            served = true;
                        }
                        Ok(_) => {
                            let _ = ch.write(b"err:query:unsupported");
                            served = true;
                        }
                        Err(ErrorCode::ShouldWait) => break,
                        Err(ErrorCode::PeerClosed) | Err(_) => {
                            close = true;
                            break;
                        }
                    }
                }
            }
            if close || self.query_channels[idx].is_none() {
                self.query_channels[idx] = None;
                self.query_idle[idx] = 0;
                continue;
            }
            if served {
                self.query_idle[idx] = 0;
                continue;
            }
            self.query_idle[idx] = self.query_idle[idx].saturating_add(1);
            if self.query_idle[idx] >= QUERY_IDLE_EVICT_TICKS {
                println!("[driver-manager] reclaiming unused query channel slot {idx}");
                self.query_channels[idx] = None;
                self.query_idle[idx] = 0;
            }
        }
    }

    fn reply_query_pci_vmo_on(&self, registry: &Channel) {
        if let Some(inv_vmo) = self.pci_inventory_vmo.as_ref() {
            if let Ok(dup) =
                inv_vmo.duplicate(huesos_abi::rights::READ | huesos_abi::rights::TRANSFER)
            {
                let _ = registry.write_handle(
                    protocol::PCI_INVENTORY_VMO_REPLY.as_bytes(),
                    dup.into_handle(),
                );
                return;
            }
        }
        // No published inventory: append the boot-chain state so a
        // bare-metal operator (and `/bin/pci.elf`) can see which gate
        // closed — missing HMCF, rejected mint, or ACPI not ready —
        // without a serial console.
        let hmcf = if self.hmcf.is_some() {
            "retained"
        } else {
            "absent"
        };
        let mint = if self.config_minted.is_some() {
            "ok"
        } else {
            "none"
        };
        let acpi = if self.acpi_namespace_initialized {
            "aml"
        } else if self.acpi_manager_ready {
            "ready"
        } else {
            "none"
        };
        let reply = alloc::format!(
            "{} hmcf={} mint={} acpi={}",
            protocol::PCI_INVENTORY_UNAVAILABLE,
            hmcf,
            mint,
            acpi
        );
        let _ = registry.write(reply.as_bytes());
    }

    fn reply_query_usb_vmo_on(&self, registry: &Channel) {
        if let Some(usb_vmo) = self.usb_inventory_vmo.as_ref() {
            if let Ok(dup) =
                usb_vmo.duplicate(huesos_abi::rights::READ | huesos_abi::rights::TRANSFER)
            {
                let _ = registry.write_handle(
                    protocol::USB_INVENTORY_VMO_REPLY.as_bytes(),
                    dup.into_handle(),
                );
                return;
            }
        }
        let _ = registry.write(protocol::USB_INVENTORY_UNAVAILABLE.as_bytes());
    }

    fn reply_query_usb_on(&self, registry: &Channel) {
        use core::fmt::Write;
        let mut out = QueryBuf::<3840>::new();
        let _ = writeln!(
            out,
            "slot\tport\tparent\tspeed\tvid_pid\tclass\tdriver\tblocks\tiommu"
        );
        if let Some(usb_vmo) = self.usb_inventory_vmo.as_ref() {
            let mut raw = [0u8; usb::MAX_BYTES];
            if let Ok(n) = usb_vmo.read(0, &mut raw) {
                if let Ok(hdr) = usb::validate_and_decode_header(&raw[..n]) {
                    let iommu = if (hdr.flags & usb::USB_FLAG_IOMMU_ISOLATED) != 0 {
                        "isolated"
                    } else {
                        "trusted"
                    };
                    for idx in 0..usize::from(hdr.device_count) {
                        let Ok(rec) = usb::decode_device(&raw[..n], idx) else {
                            continue;
                        };
                        let _ = writeln!(
                            out,
                            "{}\t{}\t{}:{}\t{}\t{:04x}:{:04x}\t{:02x}:{:02x}:{:02x}\t{}\t{}\t{}",
                            rec.slot_id,
                            rec.root_port,
                            rec.parent_slot_id,
                            rec.parent_port,
                            rec.speed.rate_label(),
                            rec.vendor_id,
                            rec.product_id,
                            rec.interface_class,
                            rec.interface_subclass,
                            rec.interface_protocol,
                            rec.role.label(),
                            rec.bot_total_blocks,
                            iommu
                        );
                    }
                }
            }
        }
        let _ = registry.write(out.as_bytes());
    }

    fn reply_query_pci_on(&self, registry: &Channel) {
        use core::fmt::Write;
        let mut out = QueryBuf::<3840>::new();
        let _ = writeln!(out, "kind\tseg\tbus\tbackend\tbase_or_bdf\tstatus");

        if let Some(hpci_vmo) = self.hpci.as_ref() {
            let mut raw = [0u8; 4096];
            if let Ok(n) = hpci_vmo.read(0, &mut raw) {
                if let Ok(table) = abi_pci::decode(&raw[..n]) {
                    for root in &table.roots[..table.root_count] {
                        let backend = match root.backend {
                            abi_pci::ConfigBackend::Ecam => "ecam",
                            abi_pci::ConfigBackend::LegacyIo => "legacy-io",
                        };
                        let status = if self.pci_config_authority_ready {
                            "ready"
                        } else {
                            "pending"
                        };
                        let _ = writeln!(
                            out,
                            "root\t{}\t{}-{}\t{}\t0x{:x}\t{}",
                            root.segment,
                            root.start_bus,
                            root.end_bus,
                            backend,
                            root.ecam_base,
                            status
                        );
                    }
                }
            }
        }
        if let Some(hmcf_vmo) = self.hmcf.as_ref() {
            let mut raw = [0u8; 1024];
            if let Ok(n) = hmcf_vmo.read(0, &mut raw) {
                if let Ok(view) = hmcf::decode(&raw[..n]) {
                    for rec in view.records() {
                        let _ = writeln!(
                            out,
                            "ecam\t{}\t{}-{}\tecam\t0x{:x}\tspan={:#x}",
                            rec.segment, rec.start_bus, rec.end_bus, rec.ecam_base, rec.span_bytes
                        );
                    }
                }
            }
        }
        if let Some(hiom_vmo) = self.hiom.as_ref() {
            let mut raw = [0u8; pci_iommu::MAX_BYTES];
            if let Ok(n) = hiom_vmo.read(0, &mut raw) {
                if let Ok(snap) = pci_iommu::decode(&raw[..n]) {
                    let mode = match snap.active_mode {
                        pci_iommu::IommuMode::Trusted => "trusted",
                        pci_iommu::IommuMode::Isolated => "isolated",
                    };
                    let _ = writeln!(
                        out,
                        "iommu\t0\t*\t{}\tunits={}\tmode={},ir_hw={},ir_active={}",
                        snap.hardware_kind.label(),
                        snap.unit_count,
                        mode,
                        snap.interrupt_remapping_supported(),
                        snap.interrupt_remapping_active()
                    );
                }
            }
        }
        if let Ok(k_iommu) = libcanvas::device_lease::system_iommu_status() {
            let _ = writeln!(
                out,
                "iommu-kernel\t0\t*\t{}\tunits={}\tmode={},domains={},pages={},teardowns={},faults={}",
                k_iommu.kind().label(),
                k_iommu.active_unit_count,
                k_iommu.mode().label(),
                k_iommu.active_domains,
                k_iommu.mapped_pages,
                k_iommu.teardown_count,
                k_iommu.fault_count
            );
        }
        if let Some(inv_vmo) = self.pci_inventory_vmo.as_ref() {
            append_hpin_func_rows(inv_vmo, &mut out);
        }
        for slot in self.pci_bound_leases[..self.pci_bound_leases_len]
            .iter()
            .flatten()
        {
            if let Ok(info) = libcanvas::device_lease::query(slot) {
                let (seg, bus, dev, func) =
                    pci_lease::unpack_pci_address(info.pci_address_packed).unwrap_or((0, 0, 0, 0));
                let status = if info.revoked != 0 {
                    "revoked"
                } else {
                    "leased"
                };
                let _ = writeln!(
                    out,
                    "lease\t{}\t{:02x}\tdevice-id:{:#x}\t{:02x}:{:02x}.{}\t{}",
                    seg, bus, info.device_id, bus, dev, func, status
                );
            }
        }
        if let Some(nvme_lease) = self.nvme_lease_ro.as_ref() {
            if let Ok(info) = libcanvas::device_lease::query(nvme_lease) {
                let (seg, bus, dev, func) =
                    pci_lease::unpack_pci_address(info.pci_address_packed).unwrap_or((0, 0, 0, 0));
                let _ = writeln!(
                    out,
                    "nvme\t{}\t{:02x}\tpci-lease\t{:02x}:{:02x}.{}\tonline={}",
                    seg,
                    bus,
                    bus,
                    dev,
                    func,
                    self.registry.state("block:nvme") == Some(ServiceState::Online)
                );
            }
        }
        // Boot-chain gate state: shows exactly which step stalled
        // (namespace detail, HPCI eligibility, write upgrade, storage).
        let _ = writeln!(
            out,
            "state\tns={}\tstatus={}\tdetail=0x{:x}\thpci_eligible={}\thpci_vmo={}\thpci_recv={}\thmcf={}\tfrozen={}\thiom={}\troots_off={}\twr_upg={}\twr_stage={}\twr_err={}\twr_ready={}\tstorage_off={}",
            self.acpi_namespace_initialized,
            self.acpi_init_status,
            self.acpi_init_detail,
            self.acpi_hpci_eligible,
            self.hpci.is_some(),
            self.hpci_recv,
            self.hmcf.is_some(),
            self.acpi_frozen_notified,
            self.hiom.is_some(),
            self.pci_roots_handed_off,
            self.pci_write_upgrade_requested,
            self.pci_write_upgrade_stage,
            self.pci_write_upgrade_error,
            self.pci_write_authority_ready,
            self.storage_off
        );
        if let Err(error) = registry.write(out.as_bytes()) {
            println!(
                "[driver-manager] pci reply write failed: {}",
                error.as_str()
            );
        }
    }

    fn reply_query_acpi_on(&self, registry: &Channel) {
        use core::fmt::Write;
        let mut out = QueryBuf::<2048>::new();
        let _ = writeln!(out, "sig\trev\tphys_addr\tlength\tgen\tstatus");
        if let Some(vmo) = self.acpi_tables.as_ref() {
            let mut hdr_bytes = [0u8; acpi_archive::HEADER_BYTES];
            if vmo.read(0, &mut hdr_bytes) == Ok(acpi_archive::HEADER_BYTES) {
                if let Ok(hdr) = acpi_archive::decode_v2_header(&hdr_bytes) {
                    let count = (hdr.table_count as usize).min(24);
                    let entry_size = acpi_archive::TABLE_ENTRY_BYTES;
                    let mut entry_buf = [0u8; acpi_archive::TABLE_ENTRY_BYTES];
                    for idx in 0..count {
                        let off = hdr.table_entries_offset as usize + idx * entry_size;
                        if vmo.read(off as u64, &mut entry_buf) == Ok(entry_size) {
                            if let Ok(ent) = acpi_archive::decode_v2_table_entry(&entry_buf) {
                                let sig = core::str::from_utf8(&ent.signature).unwrap_or("????");
                                let status = if self.acpi_namespace_initialized {
                                    "aml-ready"
                                } else if self.acpi_manager_ready {
                                    "ready"
                                } else {
                                    "archived"
                                };
                                let _ = writeln!(
                                    out,
                                    "{}\t{}\t0x{:x}\t{}\t{}\t{}",
                                    sig,
                                    ent.revision,
                                    ent.physical_address,
                                    ent.length,
                                    self.acpi_manager_generation,
                                    status
                                );
                            }
                        }
                    }
                }
            }
        }
        let _ = registry.write(out.as_bytes());
    }

    fn retain_hpwr(&mut self, handle: Handle) {
        let vmo = Vmo::from_handle(handle);
        let mut buf = [0u8; huesos_abi::power::PAYLOAD_BYTES];
        if vmo.read(0, &mut buf) == Ok(huesos_abi::power::PAYLOAD_BYTES) {
            if let Some(snap) = huesos_abi::power::decode_snapshot(&buf) {
                println!(
                    "[driver-manager] retained HPWR: batteries={}, thermals={}, s5={}, ec={}, gen {}",
                    snap.battery_count,
                    snap.thermal_count,
                    snap.s5_available(),
                    snap.ec_active(),
                    self.acpi_manager_generation
                );
            }
        }
        self.hpwr = Some(vmo);
    }

    fn read_hpwr_snapshot(&self) -> huesos_abi::power::PowerSnapshot {
        if let Some(vmo) = self.hpwr.as_ref() {
            let mut buf = [0u8; huesos_abi::power::PAYLOAD_BYTES];
            for _ in 0..4 {
                if vmo.read(0, &mut buf) == Ok(huesos_abi::power::PAYLOAD_BYTES) {
                    if let Some(snap) = huesos_abi::power::decode_snapshot(&buf) {
                        return snap;
                    }
                }
                libcanvas::process::yield_now();
            }
        }
        let mut fallback = huesos_abi::power::PowerSnapshot::default();
        if !self.acpi_namespace_initialized {
            fallback.flags |= huesos_abi::power::FLAG_S5_NS_INIT_PENDING;
            fallback.set_s5_diag(huesos_abi::power::S5DiagReason::NsInitPending, 0);
        } else {
            fallback.set_s5_diag(huesos_abi::power::S5DiagReason::NotPublished, 0);
        }
        fallback
    }

    fn reply_query_power_on(&self, channel: &Channel) {
        use huesos_abi::power::{
            encode_snapshot, ThermalRecord, ThermalSource, MAX_THERMAL_ZONES, PAYLOAD_BYTES,
            THERMAL_FLAG_TEMP_VALID,
        };
        let mut snap = self.read_hpwr_snapshot();
        let mut merged = [ThermalRecord::default(); MAX_THERMAL_ZONES];
        let mut count = 0usize;

        if let Some(amd_mc) = self.amd_zen_temp_mc {
            if count < MAX_THERMAL_ZONES {
                let mut label = [0u8; 12];
                label[..8].copy_from_slice(b"CPU Tctl");
                merged[count] = ThermalRecord {
                    source: ThermalSource::CpuAmdZenSmn,
                    flags: THERMAL_FLAG_TEMP_VALID,
                    temp_mc: amd_mc,
                    crit_mc: 100_000,
                    hot_mc: 95_000,
                    psv_mc: 0,
                    label,
                };
                count += 1;
            }
        }

        if let Ok(dts) = libcanvas::system::cpu_thermal() {
            if dts.valid != 0 && dts.temp_mc > 0 && count < MAX_THERMAL_ZONES {
                let mut label = [0u8; 12];
                label[..7].copy_from_slice(b"CPU Pkg");
                merged[count] = ThermalRecord {
                    source: ThermalSource::CpuIntelDts,
                    flags: THERMAL_FLAG_TEMP_VALID,
                    temp_mc: dts.temp_mc,
                    crit_mc: dts.tjmax_mc,
                    hot_mc: 0,
                    psv_mc: 0,
                    label,
                };
                count += 1;
            }
        }

        let acpi_count = usize::from(snap.thermal_count).min(MAX_THERMAL_ZONES);
        for rec in snap.thermals.iter().take(acpi_count) {
            if count >= MAX_THERMAL_ZONES {
                break;
            }
            merged[count] = *rec;
            count += 1;
        }
        snap.thermals = merged;
        snap.thermal_count = count as u8;

        let seq = snap.seq.max(2) & !1;
        let mut out = [0u8; PAYLOAD_BYTES];
        if encode_snapshot(&snap, seq, &mut out).is_some() {
            let _ = channel.write(&out);
        }
    }

    fn start_quiesce(&mut self, is_poweroff: bool) {
        let mut hxfs_done = true;
        let mut hxfs_channel = None;
        if self.hxfs_ready {
            if let Some(hxfs) = self.hxfs_service.as_ref() {
                if let Ok((client_end, server_end)) = Channel::pair() {
                    if hxfs
                        .bootstrap
                        .write_handle(
                            protocol::ATTACH_HXFS_CLIENT.as_bytes(),
                            server_end.into_handle(),
                        )
                        .is_ok()
                    {
                        let req = huesos_abi::hxfs::HxfsRequest {
                            version: huesos_abi::hxfs::HXFS_PROTOCOL_VERSION,
                            reserved0: 0,
                            op: huesos_abi::hxfs::HxfsOp::Checkpoint,
                            flags: 0,
                            request_id: 0x5155_4945,
                            handle_id: 0,
                            handle_kind: huesos_abi::hxfs::HxfsHandleKind::Volume,
                            rights: huesos_abi::hxfs::rights::ALL,
                            arg0: 0,
                            arg1: 0,
                            payload_len: 0,
                            reserved1: 0,
                        }
                        .encode();
                        if client_end.write(&req).is_ok() {
                            hxfs_done = false;
                            hxfs_channel = Some(client_end);
                        }
                    }
                }
            }
        }

        let cached = self.read_hpwr_snapshot();
        let s5_valid = cached.s5_available();
        let typa = cached.s5_slp_typa & 0x7;
        let typb = cached.s5_slp_typb & 0x7;

        let mut acpi_done = true;
        if is_poweroff && self.acpi_namespace_initialized {
            if let Some(acpi) = self.acpi_manager.as_ref() {
                let msg = acpi_manager::Message {
                    opcode: acpi_manager::Opcode::PreparePowerOff,
                    manager_generation: self.acpi_manager_generation,
                    status: acpi_manager::Status::Ok,
                    detail: 0,
                };
                let mut msg_bytes = [0u8; acpi_manager::MESSAGE_BYTES];
                if acpi_manager::encode(msg, &mut msg_bytes).is_some()
                    && acpi.bootstrap.write(&msg_bytes).is_ok()
                {
                    acpi_done = false;
                }
            }
        }

        let now = libcanvas::system::monotonic_ticks().unwrap_or(0);
        self.pending_quiesce = Some(QuiesceState {
            hxfs_done,
            hxfs_channel,
            acpi_done,
            s5_valid,
            typa,
            typb,
            deadline_ticks: now.saturating_add(300),
        });
    }

    fn poll_quiesce(&mut self, init_bootstrap: &Channel) {
        let Some(q) = self.pending_quiesce.as_mut() else {
            return;
        };

        if !q.hxfs_done {
            if let Some(ch) = q.hxfs_channel.as_ref() {
                let mut resp = [0u8; huesos_abi::hxfs::HXFS_RESPONSE_BYTES];
                match ch.read_into(&mut resp) {
                    Ok(_) => {
                        println!(
                            "[driver-manager] HxFS checkpoint flushed before power transition"
                        );
                        q.hxfs_channel = None;
                        q.hxfs_done = true;
                    }
                    Err(ErrorCode::ShouldWait) | Err(ErrorCode::TimedOut) => {}
                    Err(_) => {
                        q.hxfs_channel = None;
                        q.hxfs_done = true;
                    }
                }
            } else {
                q.hxfs_done = true;
            }
        }

        let now = libcanvas::system::monotonic_ticks().unwrap_or(q.deadline_ticks);
        if (q.hxfs_done && q.acpi_done) || now >= q.deadline_ticks {
            let s5_valid = q.s5_valid;
            let typa = q.typa & 0x7;
            let typb = q.typb & 0x7;
            self.pending_quiesce = None;
            let mut reply = [0u8; 14];
            reply[..11].copy_from_slice(protocol::QUIESCE_OK_PREFIX);
            reply[11] = u8::from(s5_valid);
            reply[12] = typa;
            reply[13] = typb;
            let _ = init_bootstrap.write(&reply);
        }
    }

    fn reply_query_ps_on(&self, registry: &Channel) {
        use core::fmt::Write;
        let mut out = QueryBuf::<2048>::new();
        let _ = writeln!(out, "koid\tname\tstate\tgen\trestarts");
        let self_koid = Process::current()
            .and_then(|process| process.koid())
            .unwrap_or(0);
        let _ = writeln!(out, "{:#x}\tdriver-manager\tonline\t1\t0", self_koid);
        if let Some(h) = self.input_host.as_ref() {
            let _ = writeln!(
                out,
                "{:#x}\tdriver-host-input\t{}\t1\t0",
                h.process.koid().unwrap_or(0),
                if self.keyboard_ready() {
                    "online"
                } else {
                    "starting"
                }
            );
        }
        if let Some(h) = self.nvme_host.as_ref() {
            let mut state_buf = [0u8; 96];
            let state_str = match self.registry.state("block:nvme") {
                Some(ServiceState::Online) => "online",
                Some(ServiceState::Failed) => {
                    let mut n = 0usize;
                    for byte in b"failed" {
                        state_buf[n] = *byte;
                        n += 1;
                    }
                    for byte in &self.nvme_failure[..usize::from(self.nvme_failure_len)] {
                        if n < state_buf.len() {
                            state_buf[n] = *byte;
                            n += 1;
                        }
                    }
                    core::str::from_utf8(&state_buf[..n]).unwrap_or("failed")
                }
                _ => "starting",
            };
            let _ = writeln!(
                out,
                "{:#x}\tdriver-host-nvme\t{}\t1\t0",
                h.process.koid().unwrap_or(0),
                state_str
            );
        }
        if let Some(h) = self.hxfs_service.as_ref() {
            let _ = writeln!(
                out,
                "{:#x}\thxfs-service\t{}\t{}\t0",
                h.process.koid().unwrap_or(0),
                if self.hxfs_ready {
                    "online"
                } else if self.hxfs_failed {
                    "failed"
                } else {
                    "starting"
                },
                self.hxfs_generation
            );
        }
        if let Some(h) = self.acpi_manager.as_ref() {
            let koid = h.process.koid().unwrap_or(0);
            let generation = self.acpi_manager_generation;
            let restarts = self.acpi_manager_restart.failures();
            let _ = if self.acpi_manager_ready {
                writeln!(
                    out,
                    "{:#x}\tacpi-manager\tonline\t{}\t{}",
                    koid, generation, restarts
                )
            } else if self.acpi_phase != 0 {
                writeln!(
                    out,
                    "{:#x}\tacpi-manager\tstarting@{}\t{}\t{}",
                    koid, self.acpi_phase, generation, restarts
                )
            } else {
                writeln!(
                    out,
                    "{:#x}\tacpi-manager\tstarting\t{}\t{}",
                    koid, generation, restarts
                )
            };
        } else if let Some(failure) = self.acpi_last_failure.as_ref() {
            // Post-mortem row: survives budget exhaustion, so the last
            // death stays visible instead of the row simply vanishing.
            if self.acpi_last_koid != 0 {
                let cause = match failure.cause {
                    AcpiDeathCause::Message => "msg",
                    AcpiDeathCause::NoMessage => "exit",
                    AcpiDeathCause::Watchdog => "hang",
                };
                let generation = failure.generation;
                let restarts = self.acpi_manager_restart.failures();
                let _ = if failure.cause == AcpiDeathCause::Message {
                    writeln!(
                        out,
                        "{:#x}\tacpi-manager\tdead p{} dt{} {}\t{}\t{}",
                        self.acpi_last_koid,
                        failure.phase,
                        failure.detail,
                        cause,
                        generation,
                        restarts
                    )
                } else {
                    writeln!(
                        out,
                        "{:#x}\tacpi-manager\tdead p{} {}\t{}\t{}",
                        self.acpi_last_koid, failure.phase, cause, generation, restarts
                    )
                };
            }
        }
        if let Some(h) = self.pci_manager.as_ref() {
            let _ = writeln!(
                out,
                "{:#x}\tpci-manager\t{}\t{}\t{}",
                h.process.koid().unwrap_or(0),
                if self.pci_manager_ready {
                    "online"
                } else {
                    "starting"
                },
                self.pci_manager_generation,
                self.pci_manager_restart.failures()
            );
        }
        if let Some(h) = self.net_service.as_ref() {
            let _ = writeln!(
                out,
                "{:#x}\tnet-service\t{}\t{}\t0",
                h.process.koid().unwrap_or(0),
                if self.net_ready {
                    "online"
                } else if self.net_failed {
                    "failed"
                } else {
                    "starting"
                },
                self.net_generation
            );
        }
        if let Some(h) = self.wlan_service.as_ref() {
            let _ = writeln!(
                out,
                "{:#x}\twlan-service\t{}\t{}\t0",
                h.process.koid().unwrap_or(0),
                if self.wlan_ready {
                    "online"
                } else if self.wlan_failed {
                    "failed"
                } else {
                    "starting"
                },
                self.wlan_generation
            );
        }
        for (idx, &drv_name) in XHCI_DRIVER_NAMES.iter().enumerate() {
            let slot = &self.xhci_slots[idx];
            if let Some(h) = slot.host.as_ref() {
                let _ = writeln!(
                    out,
                    "{:#x}\t{}\t{}\t{}\t0",
                    h.process.koid().unwrap_or(0),
                    drv_name,
                    if slot.ready {
                        "online"
                    } else if slot.failed {
                        "failed"
                    } else {
                        "starting"
                    },
                    slot.generation
                );
            }
        }
        if let Some(h) = self.snd_host.as_ref() {
            let _ = writeln!(
                out,
                "{:#x}\tdriver-host-snd\t{}\t{}\t0",
                h.process.koid().unwrap_or(0),
                if self.snd_ready {
                    "online"
                } else if self.snd_failed {
                    "failed"
                } else {
                    "starting"
                },
                self.snd_generation
            );
        }
        if let Some(h) = self.eth_host.as_ref() {
            let _ = writeln!(
                out,
                "{:#x}\tdriver-host-eth\t{}\t{}\t0",
                h.process.koid().unwrap_or(0),
                if self.eth_ready {
                    "online"
                } else if self.eth_failed {
                    "failed"
                } else {
                    "starting"
                },
                self.eth_generation
            );
        }
        if let Some(h) = self.btl_service.as_ref() {
            let _ = writeln!(
                out,
                "{:#x}\tbtl-service\t{}\t{}\t0",
                h.process.koid().unwrap_or(0),
                if self.btl_ready {
                    "online"
                } else if self.btl_failed {
                    "failed"
                } else {
                    "starting"
                },
                self.btl_generation
            );
        }
        if let Some(h) = self.audio_service.as_ref() {
            let _ = writeln!(
                out,
                "{:#x}\taudio-service\t{}\t{}\t0",
                h.process.koid().unwrap_or(0),
                if self.audio_ready {
                    "online"
                } else if self.audio_failed {
                    "failed"
                } else {
                    "starting"
                },
                self.audio_generation
            );
        }
        let _ = registry.write(out.as_bytes());
    }

    fn open_keyboard_service(&mut self) {
        if self.registry_channel.is_none() {
            return;
        }
        if !self.keyboard_ready() {
            // Not fatal any more: the request is latched below and
            // sources attach as they come online. (Previously this
            // dropped the request outright; terminal sends it once
            // and times out, so on machines where USB enumeration
            // finished after terminal's request the keyboard — and
            // with it the session — was lost for the whole boot.)
            println!(
                "[driver-manager] keyboard requested before any source online; attaching as sources appear"
            );
        }
        let Ok((client_end, app_tx)) = Channel::pair() else {
            return;
        };
        self.keyboard_requested = true;
        self.attach_available_keyboard_sources();
        let Some(registry) = self.registry_channel.as_ref() else {
            return;
        };
        if let Err((e, _handle)) = registry.write_handle(
            protocol::KEYBOARD_CHANNEL.as_bytes(),
            client_end.into_handle(),
        ) {
            println!(
                "[driver-manager] failed to return keyboard channel: {}",
                e.as_str()
            );
            return;
        }
        self.active_keyboard_tx = Some(app_tx);
        println!("[driver-manager] opened multiplexed PS/2 + USB HID keyboard channel");
    }

    /// Attach every keyboard source that exists but is not attached
    /// yet: the PS/2 input host and each xHCI host's HID stream.
    /// Called on open and then every tick while a keyboard client
    /// is registered, so sources that appear (or finish launching)
    /// after the client's one-shot request still get attached.
    fn attach_available_keyboard_sources(&mut self) {
        if self.ps2_kbd_rx.is_none() {
            if let Some(input_host) = self.input_host.as_ref() {
                if let Ok((ps2_rx, ps2_tx)) = Channel::pair() {
                    if input_host
                        .bootstrap
                        .write_handle(
                            protocol::ATTACH_KEYBOARD_CLIENT.as_bytes(),
                            ps2_tx.into_handle(),
                        )
                        .is_ok()
                    {
                        self.ps2_kbd_rx = Some(ps2_rx);
                    }
                }
            }
        }
        for idx in 0..MAX_XHCI_SLOTS {
            if self.xhci_slots[idx].host.is_some() && self.xhci_slots[idx].kbd_rx.is_none() {
                self.attach_usb_keyboard_stream(idx);
            }
        }
    }

    /// Mouse counterpart of [`Self::attach_available_keyboard_sources`].
    fn attach_available_mouse_sources(&mut self) {
        for idx in 0..MAX_XHCI_SLOTS {
            if self.xhci_slots[idx].host.is_some() && self.xhci_slots[idx].mouse_rx.is_none() {
                self.attach_usb_mouse_stream(idx);
            }
        }
    }

    fn poll_keyboard_mux(&mut self) {
        let mut buf = [0u8; 32];
        let mut budget = POLL_BUDGET_PER_TICK;
        loop {
            budget = match budget.checked_sub(1) {
                Some(rem) => rem,
                None => break,
            };
            let Some(rx) = self.ps2_kbd_rx.as_ref() else {
                break;
            };
            match rx.read_into(&mut buf) {
                Ok(n) if n >= 3 && buf[0] == b'k' => self.forward_kbd_packet(&buf[..3]),
                Ok(_) => {}
                Err(ErrorCode::ShouldWait) => break,
                Err(_) => {
                    self.ps2_kbd_rx = None;
                    break;
                }
            }
        }
        for idx in 0..MAX_XHCI_SLOTS {
            let mut usb_budget = POLL_BUDGET_PER_TICK;
            loop {
                usb_budget = match usb_budget.checked_sub(1) {
                    Some(rem) => rem,
                    None => break,
                };
                let Some(rx) = self.xhci_slots[idx].kbd_rx.as_ref() else {
                    break;
                };
                match rx.read_into(&mut buf) {
                    Ok(n) if n >= 3 && buf[0] == b'k' => self.forward_kbd_packet(&buf[..3]),
                    Ok(_) => {}
                    Err(ErrorCode::ShouldWait) => break,
                    Err(_) => {
                        self.xhci_slots[idx].kbd_rx = None;
                        break;
                    }
                }
            }
        }
    }

    fn forward_kbd_packet(&mut self, pkt: &[u8]) {
        if let Some(tx) = self.active_keyboard_tx.as_ref() {
            if tx.write(pkt) == Err(ErrorCode::PeerClosed) {
                self.active_keyboard_tx = None;
            }
        }
    }

    fn open_mouse_service(&mut self) {
        let Some(registry) = self.registry_channel.as_ref() else {
            return;
        };
        let Ok((app_tx, client_end)) = Channel::pair() else {
            let _ = registry.write(protocol::MOUSE_UNAVAILABLE.as_bytes());
            return;
        };
        self.mouse_requested = true;
        self.attach_available_mouse_sources();
        let Some(registry) = self.registry_channel.as_ref() else {
            return;
        };
        if registry
            .write_handle(protocol::MOUSE_CHANNEL.as_bytes(), client_end.into_handle())
            .is_ok()
        {
            self.active_mouse_tx = Some(app_tx);
            println!("[driver-manager] opened multiplexed USB HID mouse channel");
        }
    }

    fn poll_mouse_mux(&mut self) {
        let mut buf = [0u8; 32];
        // The I2C-HID touchpad is not an xHCI slot: drain its channel first
        // and merge the packets into the same pointer stream.
        let mut budget = POLL_BUDGET_PER_TICK;
        loop {
            budget = match budget.checked_sub(1) {
                Some(rem) => rem,
                None => break,
            };
            let read = match self.touchpad_rx.as_ref() {
                Some(rx) => rx.read_into(&mut buf),
                None => break,
            };
            match read {
                Ok(n) if n >= 5 && buf[0] == b'm' => {
                    if let Some(tx) = self.active_mouse_tx.as_ref() {
                        if tx.write(&buf[..5]) == Err(ErrorCode::PeerClosed) {
                            self.active_mouse_tx = None;
                        }
                    }
                }
                Ok(_) => {}
                Err(ErrorCode::ShouldWait) => break,
                Err(_) => {
                    self.touchpad_rx = None;
                    break;
                }
            }
        }
        for idx in 0..MAX_XHCI_SLOTS {
            let mut budget = POLL_BUDGET_PER_TICK;
            loop {
                budget = match budget.checked_sub(1) {
                    Some(rem) => rem,
                    None => break,
                };
                let Some(rx) = self.xhci_slots[idx].mouse_rx.as_ref() else {
                    break;
                };
                match rx.read_into(&mut buf) {
                    Ok(n) if n >= 5 && buf[0] == b'm' => {
                        if let Some(tx) = self.active_mouse_tx.as_ref() {
                            if tx.write(&buf[..5]) == Err(ErrorCode::PeerClosed) {
                                self.active_mouse_tx = None;
                            }
                        }
                    }
                    Ok(_) => {}
                    Err(ErrorCode::ShouldWait) => break,
                    Err(_) => {
                        self.xhci_slots[idx].mouse_rx = None;
                        break;
                    }
                }
            }
        }
    }

    fn open_usb_block_service_on(
        xhci_host: Option<&ManagedHost>,
        usb_online: bool,
        reply_ch: &Channel,
    ) {
        if !usb_online {
            let _ = reply_ch.write(protocol::BLOCK_USB_UNAVAILABLE.as_bytes());
            return;
        }
        let Some(xhci) = xhci_host else {
            let _ = reply_ch.write(protocol::BLOCK_USB_UNAVAILABLE.as_bytes());
            return;
        };
        match Channel::pair() {
            Ok((client_end, driver_end)) => {
                if xhci
                    .bootstrap
                    .write_handle(
                        protocol::ATTACH_BLOCK_USB_CLIENT.as_bytes(),
                        driver_end.into_handle(),
                    )
                    .is_err()
                {
                    let _ = reply_ch.write(protocol::BLOCK_USB_UNAVAILABLE.as_bytes());
                    return;
                }
                let _ = reply_ch.write_handle(
                    protocol::BLOCK_USB_CHANNEL.as_bytes(),
                    client_end.into_handle(),
                );
            }
            Err(_) => {
                let _ = reply_ch.write(protocol::BLOCK_USB_UNAVAILABLE.as_bytes());
            }
        }
    }

    fn open_usb_block_service(&mut self) {
        let Some(registry) = self.registry_channel.as_ref() else {
            return;
        };
        let usb_online = self.registry.state("block:usb") == Some(ServiceState::Online);
        let block_host = self
            .xhci_slots
            .iter()
            .find(|s| s.block_online && !s.failed)
            .and_then(|s| s.host.as_ref())
            .or_else(|| self.xhci_slots.iter().find_map(|s| s.host.as_ref()));
        Self::open_usb_block_service_on(block_host, usb_online, registry);
    }

    fn rebuild_aggregated_usb_inventory(&mut self) {
        let mut merged_devs = [usb::UsbInventoryDevice::ZERO; usb::MAX_DEVICES];
        let mut merged_count = 0usize;
        let mut any_hdr = false;
        let mut first_bdf = 0u32;
        let mut first_vid = 0u16;
        let mut first_did = 0u16;
        let mut first_hci = 0u16;
        let mut total_slots = 0u8;
        let mut total_ports = 0u8;
        let mut all_flags = usb::USB_FLAG_IOMMU_ISOLATED
            | usb::USB_FLAG_MSI_ACTIVE
            | usb::USB_FLAG_BIOS_HANDOFF_DONE;
        let mut any_flags = 0u8;
        let mut total_trbs = 0u64;
        let mut total_hid = 0u64;
        let mut total_blocks = 0u64;
        let mut raw = [0u8; usb::MAX_BYTES];

        for slot in &self.xhci_slots {
            let Some(vmo) = slot.inventory_vmo.as_ref() else {
                continue;
            };
            let Ok(len) = vmo.read(0, &mut raw) else {
                continue;
            };
            let Ok(hdr) = usb::validate_and_decode_header(&raw[..len]) else {
                continue;
            };
            if !any_hdr {
                any_hdr = true;
                first_bdf = hdr.controller_bdf_packed;
                first_vid = hdr.controller_vendor_id;
                first_did = hdr.controller_device_id;
                first_hci = hdr.hci_version;
            }
            total_slots = total_slots.saturating_add(hdr.max_slots);
            total_ports = total_ports.saturating_add(hdr.max_ports);
            all_flags &= hdr.flags;
            any_flags |= hdr.flags & (usb::USB_FLAG_BOT_ONLINE | usb::USB_FLAG_BT_HCI_ONLINE);
            total_trbs = total_trbs.saturating_add(hdr.completed_trbs);
            total_hid = total_hid.saturating_add(hdr.hid_events);
            total_blocks = total_blocks.saturating_add(hdr.bot_blocks_io);
            for d_idx in 0..usize::from(hdr.device_count) {
                if merged_count >= usb::MAX_DEVICES {
                    break;
                }
                if let Ok(rec) = usb::decode_device(&raw[..len], d_idx) {
                    merged_devs[merged_count] = rec;
                    merged_count += 1;
                }
            }
        }
        if !any_hdr {
            return;
        }
        self.usb_inventory_generation = self.usb_inventory_generation.saturating_add(1);
        let merged_hdr = usb::UsbInventoryHeader {
            generation: self.usb_inventory_generation,
            controller_bdf_packed: first_bdf,
            controller_vendor_id: first_vid,
            controller_device_id: first_did,
            hci_version: first_hci,
            max_slots: total_slots,
            max_ports: total_ports,
            device_count: merged_count as u8,
            flags: all_flags | any_flags,
            completed_trbs: total_trbs,
            hid_events: total_hid,
            bot_blocks_io: total_blocks,
        };
        if let Ok(total_len) = usb::encode(&merged_hdr, &merged_devs[..merged_count], &mut raw) {
            if let Ok(vmo) = Vmo::create(total_len as u64) {
                if vmo.write(0, &raw[..total_len]).is_ok() {
                    self.usb_inventory_vmo = Some(vmo);
                }
            }
        }
    }

    fn sync_xhci_service_health(&mut self) {
        if self.registry.state("usb:hid") == Some(ServiceState::Online)
            && !self.xhci_slots.iter().any(|s| s.hid_online && !s.failed)
        {
            self.registry.mark_failed("usb:hid");
        }
        if self.registry.state("block:usb") == Some(ServiceState::Online)
            && !self.xhci_slots.iter().any(|s| s.block_online && !s.failed)
        {
            self.registry.mark_failed("block:usb");
        }
        if self.registry.state("bt:usb") == Some(ServiceState::Online)
            && !self.xhci_slots.iter().any(|s| s.bt_online && !s.failed)
        {
            self.registry.mark_failed("bt:usb");
        }
    }

    fn poll_xhci_host(&mut self) {
        let mut buf = [0u8; 96];
        let mut inventory_changed = false;
        for (idx, &drv_name) in XHCI_DRIVER_NAMES.iter().enumerate() {
            let Some(host) = self.xhci_slots[idx].host.take() else {
                continue;
            };
            let mut keep_alive = true;
            let mut budget = POLL_BUDGET_PER_TICK;
            loop {
                budget = match budget.checked_sub(1) {
                    Some(remaining) => remaining,
                    None => break,
                };
                match host.bootstrap.read_optional_handle(&mut buf) {
                    Ok((n, Some(handle)))
                        if &buf[..n] == protocol::USB_INVENTORY_VMO_UPDATE.as_bytes() =>
                    {
                        let vmo = Vmo::from_handle(handle);
                        let mut check = [0u8; usb::MAX_BYTES];
                        if let Ok(len) = vmo.read(0, &mut check) {
                            if usb::validate_and_decode_header(&check[..len]).is_ok() {
                                self.xhci_slots[idx].inventory_vmo = Some(vmo);
                                inventory_changed = true;
                            }
                        }
                    }
                    Ok((_n, Some(handle))) => drop(handle),
                    Ok((n, None)) => {
                        let msg = &buf[..n];
                        if msg == protocol::XHCI_HOST_READY.as_bytes() {
                            self.xhci_slots[idx].ready = true;
                            println!("[driver-manager] {} ready", drv_name);
                        } else if msg == protocol::USB_HID_READY.as_bytes() {
                            self.xhci_slots[idx].hid_online = true;
                            self.registry.mark_online("usb:hid");
                            println!(
                                "[driver-manager] USB HID input service online ({})",
                                drv_name
                            );
                        } else if msg == protocol::BLOCK_USB_READY.as_bytes() {
                            self.xhci_slots[idx].block_online = true;
                            self.registry.mark_online("block:usb");
                            println!(
                                "[driver-manager] USB BOT BlockDevice service online ({})",
                                drv_name
                            );
                        } else if msg == protocol::USB_BT_READY.as_bytes() {
                            self.xhci_slots[idx].bt_online = true;
                            self.registry.mark_online("bt:usb");
                            println!(
                                "[driver-manager] USB Wireless Bluetooth HCI bridge online ({})",
                                drv_name
                            );
                        } else if msg == protocol::USB_BRINGUP_FAILED.as_bytes()
                            || msg == protocol::USB_MISSING_RESOURCES.as_bytes()
                            || msg == protocol::USB_DEVICE_GONE.as_bytes()
                        {
                            self.xhci_slots[idx].failed = true;
                            self.xhci_slots[idx].ready = false;
                            self.xhci_slots[idx].hid_online = false;
                            self.xhci_slots[idx].block_online = false;
                            self.xhci_slots[idx].bt_online = false;
                            self.xhci_slots[idx].inventory_vmo = None;
                            inventory_changed = true;
                            self.revoke_driver_lease(drv_name);
                            self.sync_xhci_service_health();
                            println!("[driver-manager] {} halted/offline", drv_name);
                            keep_alive = false;
                            break;
                        }
                    }
                    Err(ErrorCode::ShouldWait) | Err(ErrorCode::TimedOut) => break,
                    Err(error) => {
                        println!(
                            "[driver-manager] {} channel read failed: {}",
                            drv_name,
                            error.as_str()
                        );
                        self.xhci_slots[idx].failed = true;
                        self.xhci_slots[idx].ready = false;
                        self.xhci_slots[idx].hid_online = false;
                        self.xhci_slots[idx].block_online = false;
                        self.xhci_slots[idx].bt_online = false;
                        self.xhci_slots[idx].inventory_vmo = None;
                        inventory_changed = true;
                        self.revoke_driver_lease(drv_name);
                        self.sync_xhci_service_health();
                        keep_alive = false;
                        break;
                    }
                }
            }
            if keep_alive {
                self.xhci_slots[idx].host = Some(host);
            }
        }
        if inventory_changed {
            self.rebuild_aggregated_usb_inventory();
        }
        self.maybe_bridge_xhci_and_btl();
    }

    fn poll_input_host(&mut self) {
        let mut buf = [0u8; 64];
        // Bounded per tick, as in `poll_nvme_host`: a peer that keeps
        // talking must never hold the boot main loop inside one
        // stage. Draining "until empty" is only safe against a peer
        // that eventually goes quiet.
        let mut budget = POLL_BUDGET_PER_TICK;
        loop {
            budget = match budget.checked_sub(1) {
                Some(remaining) => remaining,
                None => return,
            };
            let Some(host) = self.input_host.as_ref() else {
                return;
            };
            let _keep_process_alive = &host.process;
            match host.bootstrap.read_into(&mut buf) {
                Ok(n) => self.handle_input_host_message(&buf[..n]),
                Err(ErrorCode::ShouldWait) => return,
                Err(e) => {
                    println!(
                        "[driver-manager] input host channel read failed: {}",
                        e.as_str()
                    );
                    return;
                }
            }
        }
    }

    fn poll_nvme_host(&mut self) {
        let mut buf = [0u8; 128];
        // Bounded per tick. Under the high queue-depth soak the NVMe
        // host produces messages continuously, so an unbounded drain
        // never returns and every later service in the main loop --
        // including the package probe -- is starved for the life of
        // the run. Draining "until empty" is only safe against a peer
        // that eventually goes quiet.
        let mut budget = POLL_BUDGET_PER_TICK;
        loop {
            budget = match budget.checked_sub(1) {
                Some(remaining) => remaining,
                None => return,
            };
            let Some(host) = self.nvme_host.as_ref() else {
                return;
            };
            let _keep_process_alive = &host.process;
            match host.bootstrap.read_into(&mut buf) {
                Ok(n) => self.handle_nvme_host_message(&buf[..n]),
                Err(ErrorCode::ShouldWait) => return,
                Err(error) => {
                    println!(
                        "[driver-manager] NVMe host channel read failed: {}",
                        error.as_str()
                    );
                    self.revoke_driver_lease("driver-host-nvme");
                    self.registry.mark_failed("block:nvme");
                    return;
                }
            }
        }
    }

    fn poll_hxfs_service(&mut self) {
        let mut buf = [0u8; 64];
        // Take the host by value so we can drop it on the PeerClosed
        // branch without fighting the borrow checker. Without the
        // take, the next main-loop iteration would see
        // `self.hxfs_service.is_some()` true and re-poll the closed
        // channel forever, flooding the serial log with a
        // Hxfs-service-channel-failed marker on every tick.
        let Some(host) = self.hxfs_service.take() else {
            return;
        };
        let _keep_process_alive = &host.process;
        // Bounded per tick, as in `poll_nvme_host`: a peer that keeps
        // talking must never hold the boot main loop inside one
        // stage. Draining "until empty" is only safe against a peer
        // that eventually goes quiet.
        let mut budget = POLL_BUDGET_PER_TICK;
        loop {
            budget = match budget.checked_sub(1) {
                Some(remaining) => remaining,
                None => {
                    self.hxfs_service = Some(host);
                    return;
                }
            };
            match host.bootstrap.read_into(&mut buf) {
                Ok(n) if &buf[..n] == protocol::HXFS_READY.as_bytes() => {
                    self.hxfs_ready = true;
                    self.hxfs_failed = false;
                    // Re-arm the boot-health window for this service
                    // generation (a live post-install restart must prove
                    // health again before its boot gets confirmed).
                    self.storage_health_ticks = 0;
                    self.esp_confirm_done = false;
                    self.hxfs_service = Some(host);
                    println!("[driver-manager] Hxfs service ready");
                    self.storage_milestone(100);
                    self.attach_own_hxfs_client();
                    self.maybe_attach_wlan_hxfs();
                    self.maybe_attach_btl_hxfs();
                    #[cfg(feature = "key-broker-fail-smoke")]
                    self.probe_key_broker_fail_closed();
                    return;
                }
                Ok(n) if &buf[..n] == protocol::HXFS_NO_ROOT.as_bytes() => {
                    // Deterministic unprovisioned-disk report: the host is
                    // dropped (the service exits after writing the marker).
                    // Init learns immediately via `storage:degraded` instead
                    // of waiting out the splash timeout; a successful
                    // installer run clears `hxfs_failed` so the main loop
                    // live-mounts the freshly written volume.
                    self.mark_hxfs_failed();
                    self.hxfs_ready = false;
                    // Auto-install only fires on an unprovisioned disk; an
                    // already-provisioned volume is left untouched.
                    self.storage_unprovisioned = true;
                    println!(
                        "[driver-manager] storage unprovisioned (no root volume); reporting degraded"
                    );
                    // Kick the automatic install immediately instead of
                    // waiting for the next HBI arrival or `install:auto`
                    // message; the HBI may already be in hand.
                    if self.installer_auto {
                        self.try_start_installer();
                    }
                    return;
                }
                Ok(n) if &buf[..n] == protocol::HXFS_SERVICE_UNAVAILABLE.as_bytes() => {
                    self.mark_hxfs_failed();
                    self.hxfs_ready = false;
                    // host is dropped here; the explicit unavailable
                    // marker is permanent for this bring-up.
                    println!("[driver-manager] Hxfs service unavailable");
                    return;
                }
                Ok(_) => {}
                Err(ErrorCode::ShouldWait) => {
                    // Restore the host on a benign no-message yield;
                    // we still want to keep polling it next tick.
                    self.hxfs_service = Some(host);
                    return;
                }
                Err(error) => {
                    println!(
                        "[driver-manager] Hxfs service channel failed: {} (host dropped, no more polls)",
                        error.as_str()
                    );
                    self.mark_hxfs_failed();
                    self.hxfs_ready = false;
                    // host is dropped here; do not put it back so the
                    // busy-poll on the closed channel cannot resume.
                    return;
                }
            }
        }
    }

    fn poll_net_service(&mut self) {
        let Some(host) = self.net_service.take() else {
            return;
        };
        let mut buf = [0u8; 64];
        let mut budget = POLL_BUDGET_PER_TICK;
        loop {
            let Some(rem) = budget.checked_sub(1) else {
                self.net_service = Some(host);
                return;
            };
            budget = rem;
            match host.bootstrap.read_into(&mut buf) {
                Ok(n) if &buf[..n] == protocol::NET_READY.as_bytes() => {
                    println!("[driver-manager] net-service reported ready");
                    self.net_ready = true;
                    self.net_failed = false;
                }
                Ok(_) => {}
                Err(ErrorCode::ShouldWait) => {
                    self.net_service = Some(host);
                    return;
                }
                Err(err) => {
                    println!(
                        "[driver-manager] net-service channel closed: {}",
                        err.as_str()
                    );
                    self.revoke_driver_lease("net-service");
                    self.net_relaunches = self.net_relaunches.saturating_add(1);
                    self.net_failed = self.net_relaunches > SERVICE_RELAUNCH_LIMIT;
                    self.net_ready = false;
                    return;
                }
            }
        }
    }

    fn poll_wlan_service(&mut self) {
        let Some(host) = self.wlan_service.take() else {
            return;
        };
        let mut buf = [0u8; 64];
        let mut budget = POLL_BUDGET_PER_TICK;
        loop {
            let Some(rem) = budget.checked_sub(1) else {
                self.wlan_service = Some(host);
                return;
            };
            budget = rem;
            match host.bootstrap.read_into(&mut buf) {
                Ok(n) if &buf[..n] == protocol::WLAN_READY.as_bytes() => {
                    println!("[driver-manager] wlan-service reported ready");
                    self.wlan_ready = true;
                    self.wlan_failed = false;
                }
                Ok(_) => {}
                Err(ErrorCode::ShouldWait) => {
                    self.wlan_service = Some(host);
                    return;
                }
                Err(err) => {
                    println!(
                        "[driver-manager] wlan-service channel closed: {}",
                        err.as_str()
                    );
                    self.revoke_driver_lease("wlan-service");
                    self.wlan_relaunches = self.wlan_relaunches.saturating_add(1);
                    self.wlan_failed = self.wlan_relaunches > SERVICE_RELAUNCH_LIMIT;
                    self.wlan_ready = false;
                    return;
                }
            }
        }
    }

    fn poll_snd_host(&mut self) {
        let Some(host) = self.snd_host.take() else {
            return;
        };
        let mut buf = [0u8; 64];
        let mut budget = POLL_BUDGET_PER_TICK;
        loop {
            let Some(rem) = budget.checked_sub(1) else {
                self.snd_host = Some(host);
                return;
            };
            budget = rem;
            match host.bootstrap.read_into(&mut buf) {
                Ok(n) if &buf[..n] == protocol::SND_HOST_READY.as_bytes() => {
                    println!("[driver-manager] driver-host-snd reported ready");
                    self.snd_ready = true;
                    self.snd_failed = false;
                    self.registry.mark_online("audio:snd");
                    self.snd_host = Some(host);
                    self.maybe_bridge_snd_and_audio();
                    self.try_start_audio_service();
                    return;
                }
                Ok(n) if &buf[..n] == protocol::SND_HOST_DEGRADED.as_bytes() => {
                    println!("[driver-manager] driver-host-snd reported degraded");
                    self.snd_ready = false;
                    self.snd_failed = true;
                    self.snd_host = Some(host);
                    self.try_start_audio_service();
                    return;
                }
                Ok(_) => {}
                Err(ErrorCode::ShouldWait) | Err(ErrorCode::TimedOut) => {
                    self.snd_host = Some(host);
                    return;
                }
                Err(err) => {
                    println!(
                        "[driver-manager] driver-host-snd channel closed: {}",
                        err.as_str()
                    );
                    self.registry.mark_failed("audio:snd");
                    self.revoke_driver_lease("driver-host-snd");
                    self.snd_failed = true;
                    self.snd_ready = false;
                    return;
                }
            }
        }
    }

    fn poll_eth_host(&mut self) {
        let Some(host) = self.eth_host.take() else {
            return;
        };
        let mut buf = [0u8; 64];
        let mut budget = POLL_BUDGET_PER_TICK;
        loop {
            let Some(rem) = budget.checked_sub(1) else {
                self.eth_host = Some(host);
                return;
            };
            budget = rem;
            match host.bootstrap.read_into(&mut buf) {
                Ok(n) if &buf[..n] == protocol::ETH_HOST_READY.as_bytes() => {
                    println!("[driver-manager] driver-host-eth reported ready");
                    self.eth_ready = true;
                    self.eth_failed = false;
                    self.registry.mark_online("net:eth0");
                    self.eth_host = Some(host);
                    self.maybe_bridge_net_and_eth();
                    return;
                }
                Ok(n) if &buf[..n] == protocol::ETH_HOST_DEGRADED.as_bytes() => {
                    println!("[driver-manager] driver-host-eth reported degraded");
                    self.eth_ready = false;
                    self.eth_failed = true;
                    self.eth_host = Some(host);
                    return;
                }
                Ok(_) => {}
                Err(ErrorCode::ShouldWait) | Err(ErrorCode::TimedOut) => {
                    self.eth_host = Some(host);
                    return;
                }
                Err(err) => {
                    println!(
                        "[driver-manager] driver-host-eth channel closed: {}",
                        err.as_str()
                    );
                    self.registry.mark_failed("net:eth0");
                    self.revoke_driver_lease("driver-host-eth");
                    self.eth_failed = true;
                    self.eth_ready = false;
                    self.net_eth_bridged = false;
                    return;
                }
            }
        }
    }

    #[cfg(feature = "win64-smoke")]
    fn poll_win64_host(&mut self) {
        let Some(host) = self.win64_host.take() else {
            return;
        };
        let mut buf = [0u8; 64];
        let mut budget = POLL_BUDGET_PER_TICK;
        loop {
            let Some(rem) = budget.checked_sub(1) else {
                self.win64_host = Some(host);
                return;
            };
            budget = rem;
            match host.bootstrap.read_into(&mut buf) {
                Ok(n) if &buf[..n] == protocol::WIN64_HOST_READY.as_bytes() => {
                    println!("[driver-manager] driver-host-win64 reported ready");
                    self.win64_ready = true;
                    self.win64_failed = false;
                    self.on_driver_host_healthy("driver-host-win64");
                    self.win64_host = Some(host);
                    self.maybe_bridge_net_and_win64();
                    return;
                }
                Ok(n) if &buf[..n] == protocol::WIN64_HOST_DEGRADED.as_bytes() => {
                    println!("[driver-manager] driver-host-win64 reported degraded");
                    self.win64_ready = false;
                    self.win64_failed = true;
                    self.win64_host = Some(host);
                    return;
                }
                Ok(_) => {}
                Err(ErrorCode::ShouldWait) | Err(ErrorCode::TimedOut) => {
                    self.win64_host = Some(host);
                    return;
                }
                Err(err) => {
                    println!(
                        "[driver-manager] driver-host-win64 channel closed: {}",
                        err.as_str()
                    );
                    self.revoke_driver_lease("driver-host-win64");
                    // Clean scenario completion (exit 0) is success:
                    // forgive crash history and mark done so the
                    // single-shot host is not respawned in a loop.
                    // Any other exit feeds the quarantine circuit
                    // breaker (availability gates the relaunch).
                    let mut exit_code = host.process.poll_exit().ok().flatten();
                    let mut waited_ms = 0u64;
                    while exit_code.is_none() && waited_ms < 200 {
                        libcanvas::system::sleep_ms(1);
                        waited_ms += 1;
                        exit_code = host.process.poll_exit().ok().flatten();
                    }
                    match exit_code {
                        Some(0) => {
                            println!("[driver-manager] driver-host-win64 exited cleanly");
                            self.on_driver_host_healthy("driver-host-win64");
                            self.win64_done = true;
                        }
                        _ => {
                            let _ = self.on_driver_host_crash("driver-host-win64");
                        }
                    }
                    self.win64_ready = false;
                    self.net_win64_bridged = false;
                    return;
                }
            }
        }
    }

    fn poll_btl_service(&mut self) {
        let Some(host) = self.btl_service.take() else {
            return;
        };
        let mut buf = [0u8; 64];
        let mut budget = POLL_BUDGET_PER_TICK;
        loop {
            let Some(rem) = budget.checked_sub(1) else {
                self.btl_service = Some(host);
                return;
            };
            budget = rem;
            match host.bootstrap.read_into(&mut buf) {
                Ok(n) if &buf[..n] == protocol::BTL_READY.as_bytes() => {
                    println!("[driver-manager] btl-service reported ready");
                    self.btl_ready = true;
                    self.btl_failed = false;
                    self.btl_service = Some(host);
                    self.maybe_bridge_xhci_and_btl();
                    self.maybe_bridge_btl_and_wlan_coex();
                    self.maybe_attach_btl_hxfs();
                    self.maybe_bridge_audio_and_btl();
                    self.try_start_audio_service();
                    return;
                }
                Ok(_) => {}
                Err(ErrorCode::ShouldWait) | Err(ErrorCode::TimedOut) => {
                    self.btl_service = Some(host);
                    return;
                }
                Err(err) => {
                    println!(
                        "[driver-manager] btl-service channel closed: {}",
                        err.as_str()
                    );
                    self.btl_relaunches = self.btl_relaunches.saturating_add(1);
                    self.btl_failed = self.btl_relaunches > SERVICE_RELAUNCH_LIMIT;
                    self.btl_ready = false;
                    return;
                }
            }
        }
    }

    fn poll_audio_service(&mut self) {
        let Some(host) = self.audio_service.take() else {
            return;
        };
        let mut buf = [0u8; 64];
        let mut budget = POLL_BUDGET_PER_TICK;
        loop {
            let Some(rem) = budget.checked_sub(1) else {
                self.audio_service = Some(host);
                return;
            };
            budget = rem;
            match host.bootstrap.read_into(&mut buf) {
                Ok(n) if &buf[..n] == protocol::AUDIO_READY.as_bytes() => {
                    println!("[driver-manager] audio-service reported ready");
                    self.audio_ready = true;
                    self.audio_failed = false;
                    self.audio_service = Some(host);
                    self.maybe_bridge_snd_and_audio();
                    self.maybe_bridge_audio_and_btl();
                    return;
                }
                Ok(_) => {}
                Err(ErrorCode::ShouldWait) | Err(ErrorCode::TimedOut) => {
                    self.audio_service = Some(host);
                    return;
                }
                Err(err) => {
                    println!(
                        "[driver-manager] audio-service channel closed: {}",
                        err.as_str()
                    );
                    self.audio_relaunches = self.audio_relaunches.saturating_add(1);
                    self.audio_failed = self.audio_relaunches > SERVICE_RELAUNCH_LIMIT;
                    self.audio_ready = false;
                    return;
                }
            }
        }
    }

    fn send_hotplug_response_on(
        channel: &Channel,
        request: pci_hotplug::HotplugHandoff,
        status: pci_hotplug::HotplugHandoffStatus,
        process_koid: u64,
    ) {
        let response = pci_hotplug::HotplugHandoff::response(request, status, process_koid);
        let bytes = response.encode();
        let _ = channel.write(&bytes);
    }

    fn revoke_hotplug_lease(lease: &Handle) {
        if let Ok(info) = libcanvas::device_lease::query(lease) {
            if info.revoked == 0 {
                let _ = libcanvas::device_lease::revoke(
                    lease,
                    info.generation,
                    pci_lease::revoke_flags::FAILED,
                );
            }
        }
    }

    fn reject_pending_hotplug(
        &mut self,
        channel: &Channel,
        pending: PendingHotplug,
        status: pci_hotplug::HotplugHandoffStatus,
    ) {
        let request = pending.request;
        if let Some(lease) = pending.lease.as_ref() {
            Self::revoke_hotplug_lease(lease);
        }
        drop(pending);
        Self::send_hotplug_response_on(channel, request, status, 0);
    }

    /// Reject a malformed message that nevertheless names a live pending
    /// handoff. Protocol errors after `BindRequest` are terminal for that
    /// generation: dropping only the newly received handle would strand the
    /// lease and any earlier resources in `hotplug_pending`.
    fn reject_pending_for_message(
        &mut self,
        channel: &Channel,
        message: pci_hotplug::HotplugHandoff,
        status: pci_hotplug::HotplugHandoffStatus,
    ) -> bool {
        let Some(slot) = self.hotplug_pending.iter().position(|pending| {
            pending.as_ref().is_some_and(|pending| {
                pending.request.manager_generation == message.manager_generation
                    && pending.request.device_id == message.device_id
                    && pending.request.lease_generation == message.lease_generation
                    && pending.request.bdf == message.bdf
                    && pending.request.driver == message.driver
            })
        }) else {
            return false;
        };
        let Some(pending) = self.hotplug_pending[slot].take() else {
            return false;
        };
        self.reject_pending_hotplug(channel, pending, status);
        true
    }

    fn handle_hotplug_message(
        &mut self,
        channel: &Channel,
        message: pci_hotplug::HotplugHandoff,
        handle: Option<Handle>,
    ) {
        if message.manager_generation != self.pci_manager_generation {
            if let Some(handle) = handle {
                drop(handle);
            }
            Self::send_hotplug_response_on(
                channel,
                message,
                pci_hotplug::HotplugHandoffStatus::Stale,
                0,
            );
            return;
        }
        match message.op {
            pci_hotplug::HotplugHandoffOp::BindRequest => {
                let Some(lease) = handle else {
                    Self::send_hotplug_response_on(
                        channel,
                        message,
                        pci_hotplug::HotplugHandoffStatus::Invalid,
                        0,
                    );
                    return;
                };
                if message.driver != pci_hotplug::HotplugDriverKind::Nvme {
                    drop(lease);
                    Self::send_hotplug_response_on(
                        channel,
                        message,
                        pci_hotplug::HotplugHandoffStatus::Unsupported,
                        0,
                    );
                    return;
                }
                let valid_lease = libcanvas::device_lease::query(&lease)
                    .ok()
                    .is_some_and(|info| {
                        info.revoked == 0
                            && info.device_id == message.device_id
                            && info.generation == message.lease_generation
                            && info.pci_address_packed == message.bdf
                    });
                if !valid_lease {
                    drop(lease);
                    Self::send_hotplug_response_on(
                        channel,
                        message,
                        pci_hotplug::HotplugHandoffStatus::Invalid,
                        0,
                    );
                    return;
                }
                if self.hotplug_pending.iter().flatten().any(|pending| {
                    pending.request.device_id == message.device_id
                        && pending.request.lease_generation == message.lease_generation
                }) || self.hotplug_hosts.iter().flatten().any(|host| {
                    host.request.device_id == message.device_id
                        && host.request.lease_generation == message.lease_generation
                }) {
                    drop(lease);
                    Self::send_hotplug_response_on(
                        channel,
                        message,
                        pci_hotplug::HotplugHandoffStatus::Busy,
                        0,
                    );
                    return;
                }
                let Some(slot) = self.hotplug_pending.iter().position(Option::is_none) else {
                    drop(lease);
                    Self::send_hotplug_response_on(
                        channel,
                        message,
                        pci_hotplug::HotplugHandoffStatus::Busy,
                        0,
                    );
                    return;
                };
                self.hotplug_pending[slot] = Some(PendingHotplug::new(message, lease));
                println!(
                    "[driver-manager] hotplug bind request accepted device=0x{:x} generation={}",
                    message.device_id, message.lease_generation
                );
            }
            pci_hotplug::HotplugHandoffOp::BindResource => {
                let Some(handle) = handle else {
                    if !self.reject_pending_for_message(
                        channel,
                        message,
                        pci_hotplug::HotplugHandoffStatus::Invalid,
                    ) {
                        Self::send_hotplug_response_on(
                            channel,
                            message,
                            pci_hotplug::HotplugHandoffStatus::Invalid,
                            0,
                        );
                    }
                    return;
                };
                let Some(slot) = self.hotplug_pending.iter().position(|pending| {
                    pending.as_ref().is_some_and(|pending| {
                        pending.request.device_id == message.device_id
                            && pending.request.lease_generation == message.lease_generation
                            && pending.request.bdf == message.bdf
                            && pending.request.driver == message.driver
                    })
                }) else {
                    drop(handle);
                    Self::send_hotplug_response_on(
                        channel,
                        message,
                        pci_hotplug::HotplugHandoffStatus::Stale,
                        0,
                    );
                    return;
                };
                let Some(resource_index) = PendingHotplug::resource_index(message.resource_kind)
                else {
                    drop(handle);
                    if !self.reject_pending_for_message(
                        channel,
                        message,
                        pci_hotplug::HotplugHandoffStatus::Invalid,
                    ) {
                        Self::send_hotplug_response_on(
                            channel,
                            message,
                            pci_hotplug::HotplugHandoffStatus::Invalid,
                            0,
                        );
                    }
                    return;
                };
                let invalid_resource = self.hotplug_pending[slot].as_ref().is_none_or(|pending| {
                    pending.resources[resource_index].handle.is_some()
                        || message
                            .resource_base
                            .checked_add(message.resource_len)
                            .is_none()
                });
                if invalid_resource {
                    drop(handle);
                    if !self.reject_pending_for_message(
                        channel,
                        message,
                        pci_hotplug::HotplugHandoffStatus::Invalid,
                    ) {
                        Self::send_hotplug_response_on(
                            channel,
                            message,
                            pci_hotplug::HotplugHandoffStatus::Invalid,
                            0,
                        );
                    }
                    return;
                }
                let Some(pending) = self.hotplug_pending[slot].as_mut() else {
                    drop(handle);
                    Self::send_hotplug_response_on(
                        channel,
                        message,
                        pci_hotplug::HotplugHandoffStatus::Stale,
                        0,
                    );
                    return;
                };
                let resource = &mut pending.resources[resource_index];
                resource.kind = message.resource_kind;
                resource.base = message.resource_base;
                resource.len = message.resource_len;
                resource.exclusive = message.resource_exclusive;
                resource.handle = Some(handle);
            }
            pci_hotplug::HotplugHandoffOp::BindComplete => {
                if let Some(handle) = handle {
                    drop(handle);
                    if !self.reject_pending_for_message(
                        channel,
                        message,
                        pci_hotplug::HotplugHandoffStatus::Invalid,
                    ) {
                        Self::send_hotplug_response_on(
                            channel,
                            message,
                            pci_hotplug::HotplugHandoffStatus::Invalid,
                            0,
                        );
                    }
                    return;
                }
                let Some(slot) = self.hotplug_pending.iter().position(|pending| {
                    pending.as_ref().is_some_and(|pending| {
                        pending.request.device_id == message.device_id
                            && pending.request.lease_generation == message.lease_generation
                            && pending.request.bdf == message.bdf
                            && pending.request.driver == message.driver
                    })
                }) else {
                    Self::send_hotplug_response_on(
                        channel,
                        message,
                        pci_hotplug::HotplugHandoffStatus::Stale,
                        0,
                    );
                    return;
                };
                let complete = self.hotplug_pending[slot]
                    .as_ref()
                    .is_some_and(PendingHotplug::complete);
                let Some(pending) = self.hotplug_pending[slot].take() else {
                    Self::send_hotplug_response_on(
                        channel,
                        message,
                        pci_hotplug::HotplugHandoffStatus::Stale,
                        0,
                    );
                    return;
                };
                if !complete {
                    self.reject_pending_hotplug(
                        channel,
                        pending,
                        pci_hotplug::HotplugHandoffStatus::Invalid,
                    );
                } else {
                    self.launch_hotplug_host(channel, pending);
                }
            }
            pci_hotplug::HotplugHandoffOp::RemoveRequest => {
                if let Some(handle) = handle {
                    drop(handle);
                    Self::send_hotplug_response_on(
                        channel,
                        message,
                        pci_hotplug::HotplugHandoffStatus::Invalid,
                        0,
                    );
                    return;
                }
                if let Some(slot) = self.hotplug_pending.iter().position(|pending| {
                    pending.as_ref().is_some_and(|pending| {
                        pending.request.manager_generation == message.manager_generation
                            && pending.request.device_id == message.device_id
                            && pending.request.lease_generation == message.lease_generation
                            && pending.request.bdf == message.bdf
                            && pending.request.driver == message.driver
                    })
                }) {
                    let Some(pending) = self.hotplug_pending[slot].take() else {
                        Self::send_hotplug_response_on(
                            channel,
                            message,
                            pci_hotplug::HotplugHandoffStatus::Stale,
                            0,
                        );
                        return;
                    };
                    if let Some(lease) = pending.lease.as_ref() {
                        Self::revoke_hotplug_lease(lease);
                    }
                    drop(pending);
                    Self::send_hotplug_response_on(
                        channel,
                        message,
                        pci_hotplug::HotplugHandoffStatus::Ok,
                        0,
                    );
                    return;
                }
                if let Some(slot) = self.hotplug_hosts.iter().position(|host| {
                    host.as_ref().is_some_and(|host| {
                        host.request.manager_generation == message.manager_generation
                            && host.request.device_id == message.device_id
                            && host.request.lease_generation == message.lease_generation
                            && host.request.bdf == message.bdf
                            && host.request.driver == message.driver
                    })
                }) {
                    let Some(host) = self.hotplug_hosts[slot].take() else {
                        Self::send_hotplug_response_on(
                            channel,
                            message,
                            pci_hotplug::HotplugHandoffStatus::Stale,
                            0,
                        );
                        return;
                    };
                    let _ = host.process.terminate(0);
                    Self::revoke_hotplug_lease(&host.lease);
                    drop(host);
                    Self::send_hotplug_response_on(
                        channel,
                        message,
                        pci_hotplug::HotplugHandoffStatus::Ok,
                        0,
                    );
                } else {
                    Self::send_hotplug_response_on(
                        channel,
                        message,
                        pci_hotplug::HotplugHandoffStatus::Stale,
                        0,
                    );
                }
            }
            pci_hotplug::HotplugHandoffOp::BindResponse
            | pci_hotplug::HotplugHandoffOp::RemoveResponse => {
                if let Some(handle) = handle {
                    drop(handle);
                }
            }
        }
    }

    fn launch_hotplug_host(&mut self, channel: &Channel, mut pending: PendingHotplug) {
        let request = pending.request;
        let Some(host_slot) = self.hotplug_hosts.iter().position(Option::is_none) else {
            self.reject_pending_hotplug(channel, pending, pci_hotplug::HotplugHandoffStatus::Busy);
            return;
        };
        let attach_ok = match (pending.lease.as_ref(), pending.resources[2].handle.as_ref()) {
            (Some(lease), Some(dma)) => {
                libcanvas::device_lease::attach_dma(lease, dma, request.lease_generation).is_ok()
            }
            _ => false,
        };
        if !attach_ok {
            self.reject_pending_hotplug(
                channel,
                pending,
                pci_hotplug::HotplugHandoffStatus::Failed,
            );
            return;
        }
        let Some(spec) = self.nvme_boot_driver else {
            self.reject_pending_hotplug(
                channel,
                pending,
                pci_hotplug::HotplugHandoffStatus::Unsupported,
            );
            return;
        };
        let Some(bootfs) = self.fs.bootfs() else {
            self.reject_pending_hotplug(
                channel,
                pending,
                pci_hotplug::HotplugHandoffStatus::Failed,
            );
            return;
        };
        let Some(bootfs_vmo) = self.fs.vmo() else {
            self.reject_pending_hotplug(
                channel,
                pending,
                pci_hotplug::HotplugHandoffStatus::Failed,
            );
            return;
        };
        let Ok(Some(entry)) = bootfs.get_entry(spec.elf_path()) else {
            self.reject_pending_hotplug(
                channel,
                pending,
                pci_hotplug::HotplugHandoffStatus::Unsupported,
            );
            return;
        };
        let Ok((process, child)) = libcanvas::process::spawn_elf_from_vmo(
            "driver-host-nvme-hotplug",
            bootfs_vmo,
            entry.offset,
            entry.len,
        ) else {
            self.reject_pending_hotplug(
                channel,
                pending,
                pci_hotplug::HotplugHandoffStatus::Failed,
            );
            return;
        };
        let Ok(process_koid) = process.koid() else {
            let _ = process.terminate(-1);
            self.reject_pending_hotplug(
                channel,
                pending,
                pci_hotplug::HotplugHandoffStatus::Failed,
            );
            return;
        };
        let Some(lease_ro) = pending.lease.as_ref().and_then(|lease| {
            lease
                .duplicate(libcanvas::rights::READ | libcanvas::rights::TRANSFER)
                .ok()
        }) else {
            let _ = process.terminate(-1);
            self.reject_pending_hotplug(
                channel,
                pending,
                pci_hotplug::HotplugHandoffStatus::Failed,
            );
            return;
        };
        if let Err((_error, _returned)) =
            child.write_handle(pci_manager::DEVICE_LEASE_NVME_RO_LABEL, lease_ro)
        {
            let _ = process.terminate(-1);
            self.reject_pending_hotplug(
                channel,
                pending,
                pci_hotplug::HotplugHandoffStatus::Failed,
            );
            return;
        }
        for resource_index in 0..pending.resources.len() {
            let (kind, base, len, exclusive) = {
                let resource = &pending.resources[resource_index];
                (
                    resource.kind,
                    resource.base,
                    resource.len,
                    resource.exclusive,
                )
            };
            let Some(handle) = pending.resources[resource_index].handle.take() else {
                let _ = process.terminate(-1);
                self.reject_pending_hotplug(
                    channel,
                    pending,
                    pci_hotplug::HotplugHandoffStatus::Invalid,
                );
                return;
            };
            let mut label = HotplugLabel::new();
            let kind_name = match kind {
                pci_hotplug::HotplugResourceKind::Mmio => "mmio",
                pci_hotplug::HotplugResourceKind::Irq => "irq",
                pci_hotplug::HotplugResourceKind::DmaPool => "dma",
                _ => "invalid",
            };
            let _ = write!(
                label,
                "resource:driver-host-nvme:{}:{:#x}:{:#x}:{}",
                kind_name,
                base,
                len,
                if exclusive { "excl" } else { "shared" }
            );
            match child.write_handle(label.as_bytes(), handle) {
                Ok(()) => {}
                Err((error, returned)) => {
                    pending.resources[resource_index].handle = Some(returned);
                    println!(
                        "[driver-manager] hotplug resource transfer failed: {}",
                        error.as_str()
                    );
                    let _ = process.terminate(-1);
                    self.reject_pending_hotplug(
                        channel,
                        pending,
                        pci_hotplug::HotplugHandoffStatus::Failed,
                    );
                    return;
                }
            }
        }
        if child
            .write(protocol::RESOURCE_TRANSFER_COMPLETE.as_bytes())
            .is_err()
        {
            let _ = process.terminate(-1);
            self.reject_pending_hotplug(
                channel,
                pending,
                pci_hotplug::HotplugHandoffStatus::Failed,
            );
            return;
        }
        let Some(lease) = pending.lease.take() else {
            let _ = process.terminate(-1);
            self.reject_pending_hotplug(
                channel,
                pending,
                pci_hotplug::HotplugHandoffStatus::Invalid,
            );
            return;
        };
        self.hotplug_hosts[host_slot] = Some(HotplugHost {
            request,
            process,
            bootstrap: child,
            lease,
            ready_reported: false,
        });
        println!(
            "[driver-manager] launched live NVMe DriverHost device=0x{:x} process={}",
            request.device_id, process_koid
        );
    }

    fn poll_hotplug_hosts(&mut self) {
        for slot in 0..MAX_HOTPLUG_HOSTS {
            let Some(mut host) = self.hotplug_hosts[slot].take() else {
                continue;
            };
            let mut failed = false;
            let mut buffer = [0u8; 128];
            let mut budget = POLL_BUDGET_PER_TICK;
            while budget != 0 {
                budget -= 1;
                match host.bootstrap.read_into(&mut buffer) {
                    Ok(length) => {
                        let message = &buffer[..length];
                        if message == b"driver-host:nvme:ready" && !host.ready_reported {
                            host.ready_reported = true;
                            let koid = host.process.koid().unwrap_or(0);
                            if let Some(manager) = self.pci_manager.as_ref() {
                                Self::send_hotplug_response_on(
                                    &manager.bootstrap,
                                    host.request,
                                    pci_hotplug::HotplugHandoffStatus::Ok,
                                    koid,
                                );
                            }
                            println!(
                                "[driver-manager] live NVMe DriverHost ready device=0x{:x} koid={}",
                                host.request.device_id, koid
                            );
                        } else if message == b"service:block:nvme:bringup-failed" {
                            failed = true;
                            break;
                        }
                    }
                    Err(ErrorCode::ShouldWait) | Err(ErrorCode::TimedOut) => break,
                    Err(_) => {
                        failed = true;
                        break;
                    }
                }
            }
            if !failed && host.process.poll_exit().ok().flatten().is_some() {
                failed = true;
            }
            if failed {
                if let Some(manager) = self.pci_manager.as_ref() {
                    Self::send_hotplug_response_on(
                        &manager.bootstrap,
                        host.request,
                        pci_hotplug::HotplugHandoffStatus::Failed,
                        0,
                    );
                }
                let _ = host.process.terminate(-1);
                Self::revoke_hotplug_lease(&host.lease);
                println!(
                    "[driver-manager] live NVMe DriverHost failed device=0x{:x}",
                    host.request.device_id
                );
            } else {
                self.hotplug_hosts[slot] = Some(host);
            }
        }
    }

    fn drop_hotplug_bindings(&mut self) {
        for pending in &mut self.hotplug_pending {
            if let Some(pending) = pending.take() {
                if let Some(lease) = pending.lease.as_ref() {
                    Self::revoke_hotplug_lease(lease);
                }
                drop(pending);
            }
        }
        for host in &mut self.hotplug_hosts {
            if let Some(host) = host.take() {
                let _ = host.process.terminate(-1);
                Self::revoke_hotplug_lease(&host.lease);
                drop(host);
            }
        }
    }

    fn poll_pci_manager(&mut self) {
        let Some(host) = self.pci_manager.take() else {
            return;
        };
        let _keep_process_alive = &host.process;
        let mut bytes = [0u8; 96];
        for _ in 0..32 {
            match host.bootstrap.read_optional_handle(&mut bytes) {
                Ok((length, Some(handle))) => {
                    let label = &bytes[..length];
                    if let Some(message) = pci_hotplug::HotplugHandoff::decode(label) {
                        self.handle_hotplug_message(&host.bootstrap, message, Some(handle));
                    } else if label.len() == pci_hotplug::HANDOFF_MESSAGE_BYTES
                        && label[..4] == pci_hotplug::HANDOFF_MAGIC.to_le_bytes()
                    {
                        // A malformed handoff cannot be matched safely to a
                        // pending identity. Drop the received capability and
                        // rebuild the generation so every previously retained
                        // lease/resource is cleaned up by the bounded restart
                        // path instead of being stranded in FIFO state.
                        drop(handle);
                        println!(
                            "[driver-manager] malformed PCI hotplug handoff; restarting generation"
                        );
                        self.schedule_pci_manager_restart();
                        return;
                    } else if label == pci_manager::DEVICE_LEASE_RO_LABEL {
                        if libcanvas::device_lease::query(&handle).is_ok()
                            && self.pci_bound_leases_len < self.pci_bound_leases.len()
                        {
                            self.pci_bound_leases[self.pci_bound_leases_len] = Some(handle);
                            self.pci_bound_leases_len += 1;
                        } else {
                            drop(handle);
                        }
                    } else if label == pci_manager::DEVICE_LEASE_NVME_RO_LABEL {
                        if libcanvas::device_lease::query(&handle).is_ok() {
                            self.nvme_lease_ro = Some(handle);
                        } else {
                            println!(
                                "[driver-manager] NVMe RO lease query failed; dropping handoff"
                            );
                            drop(handle);
                        }
                    } else if label == pci_manager::DEVICE_LEASE_NVME_RW_LABEL {
                        if libcanvas::device_lease::query(&handle).is_ok() {
                            self.nvme_lease_rw = Some(handle);
                        } else {
                            println!(
                                "[driver-manager] NVMe RW lease query failed; dropping handoff"
                            );
                            drop(handle);
                        }
                    } else if label == pci_manager::DEVICE_LEASE_NET_RW_LABEL {
                        if libcanvas::device_lease::query(&handle).is_ok() {
                            self.net_lease_rw = Some(handle);
                        } else {
                            drop(handle);
                        }
                    } else if label == pci_manager::DEVICE_LEASE_WLAN_RW_LABEL {
                        if libcanvas::device_lease::query(&handle).is_ok() {
                            self.wlan_lease_rw = Some(handle);
                        } else {
                            drop(handle);
                        }
                    } else if label == pci_manager::DEVICE_LEASE_XHCI_RO_LABEL {
                        if libcanvas::device_lease::query(&handle).is_ok() {
                            if let Some(slot) = self
                                .xhci_slots
                                .iter_mut()
                                .find(|s| s.lease_ro.is_none() && s.host.is_none())
                            {
                                slot.lease_ro = Some(handle);
                            } else {
                                drop(handle);
                            }
                        } else {
                            drop(handle);
                        }
                    } else if label == pci_manager::DEVICE_LEASE_XHCI_RW_LABEL {
                        if libcanvas::device_lease::query(&handle).is_ok() {
                            if let Some(slot) = self
                                .xhci_slots
                                .iter_mut()
                                .find(|s| s.lease_rw.is_none() && s.host.is_none())
                            {
                                slot.lease_rw = Some(handle);
                            } else {
                                drop(handle);
                            }
                        } else {
                            drop(handle);
                        }
                    } else if label == pci_manager::DEVICE_LEASE_SND_RO_LABEL {
                        if libcanvas::device_lease::query(&handle).is_ok() {
                            self.snd_lease_ro = Some(handle);
                        } else {
                            drop(handle);
                        }
                    } else if label == pci_manager::DEVICE_LEASE_SND_RW_LABEL {
                        if libcanvas::device_lease::query(&handle).is_ok() {
                            self.snd_lease_rw = Some(handle);
                        } else {
                            drop(handle);
                        }
                    } else if label == pci_manager::DEVICE_LEASE_ETH_RO_LABEL {
                        if libcanvas::device_lease::query(&handle).is_ok() {
                            self.eth_lease_ro = Some(handle);
                        } else {
                            drop(handle);
                        }
                    } else if label == pci_manager::DEVICE_LEASE_ETH_RW_LABEL {
                        if libcanvas::device_lease::query(&handle).is_ok() {
                            self.eth_lease_rw = Some(handle);
                        } else {
                            drop(handle);
                        }
                    } else if label == pci_manager::DEVICE_LEASE_WIN64_RO_LABEL {
                        if libcanvas::device_lease::query(&handle).is_ok() {
                            self.win64_lease_ro = Some(handle);
                        } else {
                            drop(handle);
                        }
                    } else if label == pci_manager::DEVICE_LEASE_WIN64_RW_LABEL {
                        if libcanvas::device_lease::query(&handle).is_ok() {
                            self.win64_lease_rw = Some(handle);
                        } else {
                            drop(handle);
                        }
                    } else if label.starts_with(RESOURCE_LABEL_PREFIX) {
                        self.record_resource_handle(label, handle);
                    } else if label == pci_manager::LEASE_RESOURCE_LABEL {
                        if self.pci_bound_resources_len < self.pci_bound_resources.len() {
                            self.pci_bound_resources[self.pci_bound_resources_len] = Some(handle);
                            self.pci_bound_resources_len += 1;
                        } else {
                            drop(handle);
                        }
                    } else if label == pci_manager::INVENTORY_VMO_LABEL {
                        self.retain_pci_inventory(handle);
                    } else {
                        drop(handle);
                    }
                    continue;
                }
                Ok((length, None)) => {
                    if let Some(message) = pci_hotplug::HotplugHandoff::decode(&bytes[..length]) {
                        self.handle_hotplug_message(&host.bootstrap, message, None);
                        self.pci_manager = Some(host);
                        return;
                    }
                    if length == pci_hotplug::HANDOFF_MESSAGE_BYTES
                        && bytes[..4] == pci_hotplug::HANDOFF_MAGIC.to_le_bytes()
                    {
                        println!(
                            "[driver-manager] malformed PCI hotplug handoff; restarting generation"
                        );
                        self.schedule_pci_manager_restart();
                        return;
                    }
                    let Some(message) = pci_manager::decode(&bytes[..length]) else {
                        println!("[driver-manager] malformed PCI manager control message");
                        self.schedule_pci_manager_restart();
                        return;
                    };
                    if message.manager_generation != self.pci_manager_generation {
                        println!("[driver-manager] stale PCI manager generation ignored");
                        self.pci_manager = Some(host);
                        return;
                    }
                    match (message.opcode, message.status) {
                        (pci_manager::Opcode::Ready, pci_manager::Status::NoRootsFailClosed) => {
                            self.pci_manager_ready = true;
                            self.pci_manager_restart.record_ready();
                            println!("[driver-manager] PCI manager ready (no roots; fail-closed)");
                        }
                        (pci_manager::Opcode::Ready, pci_manager::Status::ConfigAuthorityReady) => {
                            self.pci_manager_ready = true;
                            self.pci_config_authority_ready = true;
                            self.pci_manager_restart.record_ready();
                            if cfg!(feature = "pci-force-legacy") {
                                println!(
                                    "[driver-manager] PCI manager ready (legacy CF8/CFC backend)"
                                );
                            } else {
                                println!(
                                    "[driver-manager] PCI manager ready (read-only config authority, windows {})",
                                    message.detail
                                );
                            }
                        }
                        (pci_manager::Opcode::RootTableAccepted, pci_manager::Status::Ok) => {
                            println!(
                                "[driver-manager] PCI manager accepted HPCI root table: {} root(s)",
                                message.detail
                            );
                            if !self.pci_write_upgrade_requested && self.acpi_hpci_eligible {
                                self.pci_write_upgrade_requested = true;
                                self.pci_write_upgrade_stage = 1;
                                self.pci_write_upgrade_error = 0;
                                let upgrade_msg = if cfg!(feature = "pci-force-legacy") {
                                    pci_manager::Message::write_authority_complete(
                                        self.pci_manager_generation,
                                        1,
                                    )
                                } else {
                                    pci_manager::Message::prepare_write_upgrade(
                                        self.pci_manager_generation,
                                        0,
                                    )
                                };
                                let mut out = [0u8; pci_manager::MESSAGE_BYTES];
                                if let Some(len) = pci_manager::encode(upgrade_msg, &mut out) {
                                    let _ = host.bootstrap.write(&out[..len]);
                                }
                            }
                        }
                        (pci_manager::Opcode::WriteUpgradePrepared, pci_manager::Status::Ok) => {
                            self.pci_manager = Some(host);
                            self.pci_write_upgrade_stage = 2;
                            self.handoff_write_config_authority();
                            self.maybe_publish_mediation();
                            self.maybe_handoff_pci_roots();
                            return;
                        }
                        (
                            pci_manager::Opcode::WriteAuthorityReady,
                            pci_manager::Status::WriteAuthorityReady,
                        ) => {
                            self.pci_write_authority_ready = true;
                            self.pci_write_upgrade_stage = 4;
                            println!(
                                "[driver-manager] PCI manager ready (write-capable config authority, windows {})",
                                message.detail
                            );
                        }
                        (
                            pci_manager::Opcode::RootTableRejected,
                            pci_manager::Status::InvalidRootTable,
                        ) => {
                            println!("[driver-manager] PCI manager rejected HPCI root table");
                            self.pci_bindings_settled = true;
                            if !self.storage_off && self.nvme_lease_ro.is_none() {
                                self.storage_skipped_pending = true;
                            }
                            self.try_start_pending_hosts();
                        }
                        (pci_manager::Opcode::InventoryPublished, pci_manager::Status::Ok) => {
                            println!(
                                "[driver-manager] PCI diagnostic inventory published: {} function(s) (FirmwareResourcesAvailable)",
                                message.detail
                            );
                        }
                        (
                            pci_manager::Opcode::InventoryPublished,
                            pci_manager::Status::FirmwareResourcesUnavailable,
                        ) => {
                            println!(
                                "[driver-manager] PCI diagnostic inventory published: {} function(s) (FirmwareResourcesUnavailable)",
                                message.detail
                            );
                            self.pci_bindings_settled = true;
                            if !self.storage_off && self.nvme_lease_ro.is_none() {
                                self.storage_skipped_pending = true;
                            }
                            self.try_start_pending_hosts();
                        }
                        (pci_manager::Opcode::DriverBindingPublished, pci_manager::Status::Ok) => {
                            println!(
                                "[driver-manager] obs h3-handoff bound={} ro_leases={} minted_resources={}",
                                message.detail,
                                self.pci_bound_leases_len,
                                self.pci_bound_resources_len
                            );
                            self.pci_bindings_settled = true;
                            if !self.storage_off && self.nvme_lease_ro.is_some() {
                                self.mark_driver_grants_ready(NVME_DRIVER_NAME);
                            } else if !self.storage_off {
                                self.storage_skipped_pending = true;
                            }
                            self.try_start_pending_hosts();
                        }
                        (pci_manager::Opcode::Heartbeat, _) => {}
                        (pci_manager::Opcode::ThermalSample, pci_manager::Status::Ok) => {
                            let mc = message.detail as i32;
                            if (1_000..=150_000).contains(&mc) {
                                self.amd_zen_temp_mc = Some(mc);
                            }
                        }
                        _ => println!("[driver-manager] unexpected PCI manager control message"),
                    }
                }
                Err(ErrorCode::ShouldWait) | Err(ErrorCode::TimedOut) => break,
                Err(error) => {
                    println!(
                        "[driver-manager] PCI manager channel failed: {}; disabling new PCI operations",
                        error.as_str()
                    );
                    self.schedule_pci_manager_restart();
                    return;
                }
            }
        }
        self.pci_manager = Some(host);
        self.maybe_publish_mediation();
        self.maybe_handoff_pci_roots();
    }

    /// Create and transfer the private ACPI ↔ PCI mediation channel
    /// pair once both supervised managers in the current combination
    /// are ready (and PCI configuration authority is granted).
    ///
    /// One end goes to PCI Manager (label
    /// [`pci_mediation::MEDIATION_CHANNEL_LABEL`]) as the serving side,
    /// the other to the ACPI manager as the requesting side, followed by
    /// a plain `pci-config-read-gen:<pci generation>` announcement on the
    /// ACPI manager's bootstrap channel so the requester can bind its
    /// requests to the right PCI generation.
    ///
    /// Idempotent per (PCI, ACPI) generation combination; both restarts
    /// reset `config_mediation_established` so the pair is rebuilt. If
    /// either transfer fails, both ends are dropped and the affected
    /// manager is restarted so a fresh pair is attempted next time.
    fn maybe_publish_mediation(&mut self) {
        if self.config_mediation_established {
            return;
        }
        if !self.pci_config_authority_ready || !self.acpi_manager_ready {
            return;
        }
        let Some(pci) = self.pci_manager.take() else {
            return;
        };
        let Some(acpi) = self.acpi_manager.take() else {
            self.pci_manager = Some(pci);
            return;
        };
        let pci = pci;
        let acpi = acpi;
        let _keep_processes_alive = (&pci.process, &acpi.process);
        let pair = Channel::pair();
        let setup = (|| {
            let (pci_end, acpi_end) = pair.ok()?;
            match pci.bootstrap.write_handle(
                pci_mediation::MEDIATION_CHANNEL_LABEL,
                pci_end.into_handle(),
            ) {
                Ok(()) => {}
                Err((_error, returned)) => {
                    drop(returned);
                    return None;
                }
            }
            match acpi.bootstrap.write_handle(
                pci_mediation::MEDIATION_CHANNEL_LABEL,
                acpi_end.into_handle(),
            ) {
                Ok(()) => {}
                Err((_error, returned)) => {
                    drop(returned);
                    return None;
                }
            }
            // Announcement: plain bytes on the ACPI bootstrap channel.
            // Ordering is guaranteed by channel FIFO semantics: the
            // channel end precedes this announcement.
            let mut announce = [0u8; 64];
            let prefix = pci_mediation::MEDIATION_GENERATION_PREFIX;
            announce[..prefix.len()].copy_from_slice(prefix);
            let mut length = prefix.len();
            let mut digits = [0u8; 20];
            let mut digit_count = 0usize;
            let mut value = self.pci_manager_generation;
            loop {
                digits[digit_count] = b'0' + (value % 10) as u8;
                digit_count += 1;
                value /= 10;
                if value == 0 {
                    break;
                }
            }
            for index in 0..digit_count {
                announce[length] = digits[digit_count - 1 - index];
                length += 1;
            }
            acpi.bootstrap.write(&announce[..length]).ok()?;
            Some(())
        })();
        match setup {
            Some(()) => {
                self.config_mediation_established = true;
                if !self.acpi_namespace_initialized {
                    let now = libcanvas::system::monotonic_ticks().unwrap_or(0);
                    self.acpi_init_watchdog.arm(
                        self.acpi_manager_generation,
                        now,
                        ACPI_MANAGER_INIT_WATCHDOG_TICKS,
                    );
                }
                println!(
                    "[driver-manager] mediation channel pair established for pci generation {} acpi generation {}",
                    self.pci_manager_generation, self.acpi_manager_generation
                );
                self.pci_manager = Some(pci);
                self.acpi_manager = Some(acpi);
            }
            None => {
                println!(
                    "[driver-manager] mediation channel pair failed; restarting supervised managers"
                );
                drop(acpi);
                drop(pci);
                self.schedule_acpi_manager_restart();
                self.schedule_pci_manager_restart();
            }
        }
    }

    /// Mint (or settle) the read-only PCI config authority for the
    /// current PCI Manager generation.
    ///
    /// Idempotent per PCI Manager generation: at most one authority
    /// burst (HMCF duplicate + one ECAM capability per HMCF record in
    /// canonical order + the [`pci_manager::Opcode::AuthorityComplete`]
    /// sentinel) is sent before the generation exits. A settle
    /// sentinel with `window_count == 0` is only sent once the ACPI
    /// authority decision is final for the current generation (ACPI
    /// ready processed, or its restart budget exhausted) — a PCI
    /// Manager started before ACPI settles keeps waiting instead of
    /// being told a premature "no snapshot".
    ///
    /// Minting never happens on ACPI generation renewals once the PCI
    /// Manager already holds a burst (physical ECAM windows do not
    /// move); a PCI Manager restart replays a fresh, validated mint
    /// from the retained HMCF.
    fn handoff_config_authority(&mut self) {
        if self.config_authority_handed_off {
            return;
        }
        let Some(host) = self.pci_manager.take() else {
            return;
        };
        let _keep_process_alive = &host.process;

        // Re-decode the retained snapshot for its identity fields
        // rather than caching them: the image is tiny and the decode
        // is the same one retain_hmcf already ran.
        let decoded = self.hmcf.as_ref().and_then(|vmo| {
            let mut header = [0u8; hmcf::HEADER_BYTES];
            if !read_vmo_exact(vmo, 0, &mut header) {
                return None;
            }
            let declared = hmcf::declared_size(&header).ok()?;
            let mut image = [0u8; hmcf::MAX_BYTES];
            if !read_vmo_exact(vmo, 0, &mut image[..declared]) {
                return None;
            }
            hmcf::decode(&image[..declared]).ok().map(|view| {
                (
                    view.firmware_snapshot_id(),
                    view.producer_generation(),
                    view.record_count(),
                )
            })
        });

        match decoded {
            Some((snapshot, producer_generation, record_count)) => {
                let Some(authority) = self.config_mint.as_ref() else {
                    println!("[driver-manager] config capability mint rejected: authority missing");
                    self.settle_config_authority(host);
                    return;
                };
                let Some(hmcf_vmo) = self.hmcf.as_ref() else {
                    println!("[driver-manager] config capability mint rejected: snapshot vanished");
                    self.settle_config_authority(host);
                    return;
                };
                let force_legacy = cfg!(feature = "pci-force-legacy");
                let expected_capabilities = if force_legacy { 1 } else { record_count };
                let request = pci_config::PciConfigMintRequest {
                    version: pci_config::MINT_REQUEST_VERSION,
                    kind: if force_legacy {
                        pci_config::MINT_KIND_LEGACY_CF8_CFC
                    } else {
                        pci_config::MINT_KIND_ECAM_WINDOWS
                    },
                    reserved: 0,
                    firmware_snapshot_id: snapshot,
                    producer_generation,
                    hmcf_vmo: hmcf_vmo.handle().raw(),
                };
                match libcanvas::pci_config::mint(authority, &request) {
                    Ok(mut capabilities) => {
                        if capabilities.len() != expected_capabilities {
                            println!(
                                "[driver-manager] config capability mint rejected: {} capability(ies), expected {}",
                                capabilities.len(),
                                expected_capabilities
                            );
                            self.settle_config_authority(host);
                            return;
                        }
                        if !send_config_authority_burst(
                            &host,
                            hmcf_vmo,
                            &mut capabilities,
                            expected_capabilities,
                            self.pci_manager_generation,
                            force_legacy,
                        ) {
                            // Mid-burst failure: drop the host so the
                            // child exits on PEER_CLOSED and the restart
                            // path re-mints a fresh, complete burst.
                            println!(
                                "[driver-manager] config authority transfer failed; restarting PCI manager"
                            );
                            drop(host);
                            self.schedule_pci_manager_restart();
                            return;
                        }
                        self.config_authority_handed_off = true;
                        self.config_minted = Some(expected_capabilities);
                        self.pci_manager = Some(host);
                        self.maybe_handoff_storage_boot_info();
                        self.maybe_handoff_device_lease_authority();
                        if force_legacy {
                            println!(
                                "[driver-manager] minted legacy CF8/CFC capability for PCI manager generation {} (snapshot {})",
                                self.pci_manager_generation, snapshot
                            );
                        } else {
                            println!(
                                "[driver-manager] minted {} read-only config capability(ies) for PCI manager generation {} (snapshot {})",
                                record_count, self.pci_manager_generation, snapshot
                            );
                        }
                    }
                    Err(error) => {
                        println!(
                            "[driver-manager] config capability mint rejected: {}",
                            error.as_str()
                        );
                        self.settle_config_authority(host);
                    }
                }
            }
            None => {
                if self.hmcf.is_some() {
                    println!(
                        "[driver-manager] config capability mint rejected: retained HMCF unreadable"
                    );
                    self.settle_config_authority(host);
                    return;
                }
                if self.acpi_authority_settled {
                    // ACPI authority decision is final: no snapshot will
                    // ever come this generation; settle the child.
                    self.settle_config_authority(host);
                } else {
                    // ACPI not settled yet; keep the child waiting.
                    self.pci_manager = Some(host);
                }
            }
        }
    }

    fn maybe_handoff_device_lease_authority(&mut self) {
        self.maybe_handoff_storage_boot_info();
        if !self.config_authority_handed_off || self.pci_device_lease_handed_off {
            return;
        }
        let Some(auth) = self.device_lease_authority.as_ref() else {
            return;
        };
        let Some(host) = self.pci_manager.as_ref() else {
            return;
        };
        let Ok(dup) = auth.duplicate(libcanvas::rights::SAME_RIGHTS) else {
            println!("[driver-manager] DeviceLeaseAuthority duplicate failed");
            return;
        };
        match host
            .bootstrap
            .write_handle(pci_manager::DEVICE_LEASE_AUTHORITY_LABEL, dup)
        {
            Ok(()) => {
                self.pci_device_lease_handed_off = true;
                println!(
                    "[driver-manager] forwarded DeviceLeaseAuthority to PCI manager generation {}",
                    self.pci_manager_generation
                );
            }
            Err((error, _handle)) => {
                println!(
                    "[driver-manager] DeviceLeaseAuthority transfer failed: {}",
                    error.as_str()
                );
            }
        }
    }

    fn maybe_handoff_storage_boot_info(&mut self) {
        if self.pci_storage_boot_handed_off {
            return;
        }
        let Some(info) = self.storage_boot else {
            return;
        };
        let Some(host) = self.pci_manager.as_ref() else {
            return;
        };
        let prefix_len = pci_manager::STORAGE_BOOT_INFO_LABEL.len();
        let mut message = [0u8; 64];
        message[..prefix_len].copy_from_slice(pci_manager::STORAGE_BOOT_INFO_LABEL);
        let Some(payload_len) = storage_boot::encode(&info, &mut message[prefix_len..]) else {
            println!("[driver-manager] PCI manager storage DMA metadata encode failed");
            return;
        };
        let total = prefix_len + payload_len;
        match host.bootstrap.write(&message[..total]) {
            Ok(()) => {
                self.pci_storage_boot_handed_off = true;
                println!(
                    "[driver-manager] forwarded storage DMA metadata to PCI manager generation {}",
                    self.pci_manager_generation
                );
            }
            Err(error) => {
                println!(
                    "[driver-manager] PCI manager storage DMA metadata delivery failed: {:?}",
                    error
                );
            }
        }
    }

    /// Send the explicit zero-capability sentinel so the PCI Manager
    /// can settle into its fail-closed state. Delivery failure is not
    /// fatal: the child already reported fail-closed readiness and
    /// stays that way forever.
    fn settle_config_authority(&mut self, host: ManagedHost) {
        let message = pci_manager::Message::authority_complete(self.pci_manager_generation, 0);
        let mut bytes = [0u8; pci_manager::MESSAGE_BYTES];
        if let Some(length) = pci_manager::encode(message, &mut bytes) {
            let _ = host.bootstrap.write(&bytes[..length]);
        }
        self.config_authority_handed_off = true;
        self.pci_manager = Some(host);
        self.maybe_handoff_storage_boot_info();
        self.pci_bindings_settled = true;
        if !self.storage_off && self.nvme_lease_ro.is_none() {
            self.storage_skipped_pending = true;
        }
        self.try_start_pending_hosts();
    }

    /// Validate and retain one `HMCF` config-window snapshot received
    /// from the current ACPI manager generation.
    ///
    /// Envelope/size/generation only: the full image is checked for
    /// magic, version, declared size, reserved fields, count bound,
    /// checksum consistency, per-record arithmetic, canonical order and
    /// the producer-generation/snapshot binding. PCI semantics stay
    /// with the producer (MCFG validation) and the kernel mint
    /// cross-check; this function never interprets ECAM meaning.
    ///
    /// On any rejection the VMO is dropped and the ACPI lifecycle
    /// continues untouched — no snapshot means downstream minting
    /// stays fail-closed. The supervised process is not restarted for
    /// a bad snapshot; a malicious or buggy producer cannot escalate
    /// through this path.
    fn retain_hmcf(&mut self, handle: Handle) {
        let vmo = Vmo::from_handle(handle);
        let mut header = [0u8; hmcf::HEADER_BYTES];
        let declared = if read_vmo_exact(&vmo, 0, &mut header) {
            match hmcf::declared_size(&header) {
                Ok(total) => total,
                Err(error) => {
                    println!("[driver-manager] HMCF rejected: {}", hmcf_error_name(error));
                    return;
                }
            }
        } else {
            println!("[driver-manager] HMCF rejected: short header read");
            return;
        };
        let mut image = [0u8; hmcf::MAX_BYTES];
        if !read_vmo_exact(&vmo, 0, &mut image[..declared]) {
            println!("[driver-manager] HMCF rejected: short image read");
            return;
        }
        // Split validation from retention so every rejection path
        // drops the VMO exactly once by simply returning.
        let view = match hmcf::decode(&image[..declared]) {
            Ok(view) => view,
            Err(error) => {
                println!("[driver-manager] HMCF rejected: {}", hmcf_error_name(error));
                return;
            }
        };
        // The image must belong to the *current* supervised
        // generation and to the snapshot identity of the archive
        // bound to this manager, never to values the image merely
        // carries.
        let mut archive_header = [0u8; acpi_archive::HEADER_BYTES];
        let expected_snapshot = self
            .acpi_tables
            .as_ref()
            .and_then(|tables| {
                if read_vmo_exact(tables, 0, &mut archive_header) {
                    acpi_archive::decode_v2_header(&archive_header).ok()
                } else {
                    None
                }
            })
            .map(|header| header.firmware_snapshot_id);
        let Some(expected_snapshot) = expected_snapshot else {
            println!("[driver-manager] HMCF rejected: bound archive unavailable");
            return;
        };
        if let Err(error) = view.check_binding(self.acpi_manager_generation, expected_snapshot) {
            println!(
                "[driver-manager] HMCF rejected: {} (generation {}, snapshot {})",
                hmcf_error_name(error),
                self.acpi_manager_generation,
                expected_snapshot
            );
            return;
        }
        println!(
            "[driver-manager] retained HMCF: {} window(s), snapshot {}, generation {}",
            view.record_count(),
            expected_snapshot,
            self.acpi_manager_generation
        );
        // Replacing a retained snapshot can only happen across
        // generations (the current one was dropped on restart), so the
        // replaced snapshot is stale by definition.
        self.hmcf = Some(vmo);
        self.acpi_availability.record_snapshot();
        self.handoff_config_authority();
    }

    /// Validate and retain one `HPCI` root-bridge table received from
    /// the current ACPI manager generation against the already-retained `HMCF`.
    fn retain_hpci(&mut self, handle: Handle) {
        self.hpci_recv = self.retain_hpci_inner(handle);
    }

    fn retain_hpci_inner(&mut self, handle: Handle) -> u8 {
        let vmo = Vmo::from_handle(handle);
        let Some(hmcf_vmo) = self.hmcf.as_ref() else {
            println!("[driver-manager] HPCI rejected: no retained HMCF");
            return 2;
        };
        let mut hmcf_hdr = [0u8; hmcf::HEADER_BYTES];
        if !read_vmo_exact(hmcf_vmo, 0, &mut hmcf_hdr) {
            println!("[driver-manager] HPCI rejected: retained HMCF header unreadable");
            return 3;
        }
        let Ok(hmcf_declared) = hmcf::declared_size(&hmcf_hdr) else {
            println!("[driver-manager] HPCI rejected: retained HMCF header invalid");
            return 3;
        };
        let mut hmcf_buf = [0u8; hmcf::MAX_BYTES];
        if !read_vmo_exact(hmcf_vmo, 0, &mut hmcf_buf[..hmcf_declared]) {
            println!("[driver-manager] HPCI rejected: retained HMCF body unreadable");
            return 3;
        }
        let Ok(hmcf_view) = hmcf::decode(&hmcf_buf[..hmcf_declared]) else {
            println!("[driver-manager] HPCI rejected: retained HMCF decode failed");
            return 3;
        };

        let mut hpci_hdr = [0u8; huesos_abi::pci::HEADER_BYTES];
        if !read_vmo_exact(&vmo, 0, &mut hpci_hdr) {
            println!("[driver-manager] HPCI rejected: short header read");
            return 4;
        }
        let declared = match huesos_abi::pci::declared_size(&hpci_hdr) {
            Ok(len) => len,
            Err(error) => {
                println!("[driver-manager] HPCI rejected: {:?}", error);
                return 4;
            }
        };
        let mut hpci_buf = [0u8; huesos_abi::pci::MAX_ENCODED_BYTES];
        if !read_vmo_exact(&vmo, 0, &mut hpci_buf[..declared]) {
            println!("[driver-manager] HPCI rejected: short image read");
            return 4;
        }
        let table = match huesos_abi::pci::decode(&hpci_buf[..declared]) {
            Ok(table) => table,
            Err(error) => {
                println!("[driver-manager] HPCI rejected: {:?}", error);
                return 4;
            }
        };
        if let Err(error) = huesos_abi::pci::validate_roots_and_hmcf(&table, &hmcf_view) {
            println!("[driver-manager] HPCI consistency rejected: {:?}", error);
            return 5;
        }
        println!(
            "[driver-manager] retained HPCI: {} root(s), {} aperture(s), generation {}",
            table.root_count, table.aperture_count, self.acpi_manager_generation
        );
        self.hpci = Some(vmo);
        1
    }

    /// Validate and retain one `HIOM` IOMMU discovery snapshot received
    /// from the current ACPI manager generation (Stages N.1 & N.3).
    fn retain_hiom(&mut self, handle: Handle) {
        let vmo = Vmo::from_handle(handle);
        let mut hdr = [0u8; pci_iommu::HEADER_BYTES];
        if !read_vmo_exact(&vmo, 0, &mut hdr) {
            println!("[driver-manager] HIOM rejected: short header read");
            return;
        }
        let Ok(declared) = pci_iommu::declared_size(&hdr) else {
            println!("[driver-manager] HIOM rejected: invalid header");
            return;
        };
        let mut buf = [0u8; pci_iommu::MAX_BYTES];
        if !read_vmo_exact(&vmo, 0, &mut buf[..declared]) {
            println!("[driver-manager] HIOM rejected: short body read");
            return;
        }
        let Ok(snap) = pci_iommu::decode(&buf[..declared]) else {
            println!("[driver-manager] HIOM rejected: decode failed");
            return;
        };
        let mut archive_header = [0u8; acpi_archive::HEADER_BYTES];
        let expected_snapshot = self
            .acpi_tables
            .as_ref()
            .and_then(|tables| {
                if read_vmo_exact(tables, 0, &mut archive_header) {
                    acpi_archive::decode_v2_header(&archive_header).ok()
                } else {
                    None
                }
            })
            .map(|h| h.firmware_snapshot_id);
        let Some(expected_snapshot) = expected_snapshot else {
            println!("[driver-manager] HIOM rejected: bound archive unavailable");
            return;
        };
        if snap
            .check_binding(self.acpi_manager_generation, expected_snapshot)
            .is_err()
        {
            println!(
                "[driver-manager] HIOM rejected: binding mismatch (gen {}, snapshot {})",
                self.acpi_manager_generation, expected_snapshot
            );
            return;
        }
        println!(
            "[driver-manager] retained HIOM: hw={}, status={}, units={}, regions={}, gen {}",
            snap.hardware_kind.label(),
            snap.discovery_status.label(),
            snap.unit_count,
            snap.region_count,
            self.acpi_manager_generation
        );
        self.hiom = Some(vmo);
    }

    /// Validate and retain one `HPIN` PCI inventory VMO published by the
    /// current PCI Manager generation (Stage D.3).
    #[inline(never)]
    fn retain_pci_inventory(&mut self, handle: Handle) {
        let vmo = Vmo::from_handle(handle);
        let mut hdr_bytes = [0u8; pci_inventory::HEADER_BYTES];
        if !read_vmo_exact(&vmo, 0, &mut hdr_bytes) {
            println!("[driver-manager] HPIN rejected: short header read");
            return;
        }
        let Ok(declared) = pci_inventory::declared_size(&hdr_bytes) else {
            println!("[driver-manager] HPIN rejected: invalid header");
            return;
        };
        let mut buf = [0u8; pci_inventory::MAX_BYTES];
        if !read_vmo_exact(&vmo, 0, &mut buf[..declared]) {
            println!("[driver-manager] HPIN rejected: short body read");
            return;
        }
        let Ok(hdr) = pci_inventory::validate_and_decode_header(&buf[..declared]) else {
            println!("[driver-manager] HPIN rejected: checksum or canonical validation failed");
            return;
        };
        if hdr.manager_generation != self.pci_manager_generation {
            println!(
                "[driver-manager] HPIN rejected: stale PCI manager generation {} != {}",
                hdr.manager_generation, self.pci_manager_generation
            );
            return;
        }
        println!(
            "[driver-manager] retained HPIN inventory VMO: {} function(s), topo_gen={}, pci_gen={}",
            hdr.function_count, hdr.topology_generation, hdr.manager_generation
        );
        self.pci_inventory_vmo = Some(vmo);
    }

    /// Notify PCI Manager to freeze new inventory generations when ACPI crashes
    /// or completes without usable `HPCI`.
    fn notify_pci_acpi_frozen(&self, no_hpci: bool) {
        if !self.pci_config_authority_ready {
            return;
        }
        let Some(host) = self.pci_manager.as_ref() else {
            return;
        };
        let message =
            pci_manager::Message::acpi_generation_frozen(self.pci_manager_generation, no_hpci);
        let mut bytes = [0u8; pci_manager::MESSAGE_BYTES];
        if let Some(len) = pci_manager::encode(message, &mut bytes) {
            let _ = host.bootstrap.write(&bytes[..len]);
        }
    }

    fn maybe_handoff_pci_roots(&mut self) {
        if self.pci_roots_handed_off || !self.pci_config_authority_ready {
            return;
        }
        if self.acpi_namespace_initialized && !self.acpi_hpci_eligible {
            self.acpi_frozen_notified = true;
            self.pci_roots_handed_off = true;
            self.notify_pci_acpi_frozen(true);
            self.pci_bindings_settled = true;
            if !self.storage_off && self.nvme_lease_ro.is_none() {
                self.storage_skipped_pending = true;
            }
            self.try_start_pending_hosts();
            return;
        }
        if !self.acpi_hpci_eligible {
            return;
        }
        let (Some(host), Some(hpci_vmo)) = (self.pci_manager.as_ref(), self.hpci.as_ref()) else {
            return;
        };
        if !self.pci_iommu_handed_off {
            if let Some(hiom_vmo) = self.hiom.as_ref() {
                if let Ok(hiom_dup) =
                    hiom_vmo.duplicate(huesos_abi::rights::READ | huesos_abi::rights::TRANSFER)
                {
                    if host
                        .bootstrap
                        .write_handle(pci_manager::IOMMU_VMO_LABEL, hiom_dup.into_handle())
                        .is_ok()
                    {
                        self.pci_iommu_handed_off = true;
                        println!(
                            "[driver-manager] forwarded HIOM IOMMU snapshot to PCI manager generation {}",
                            self.pci_manager_generation
                        );
                    }
                }
            }
        }
        let Ok(duplicate) =
            hpci_vmo.duplicate(huesos_abi::rights::READ | huesos_abi::rights::TRANSFER)
        else {
            println!("[driver-manager] HPCI duplicate failed; withholding forwarding");
            return;
        };
        if let Err((error, _handle)) = host
            .bootstrap
            .write_handle(pci_manager::ROOT_TABLE_VMO_LABEL, duplicate.into_handle())
        {
            println!(
                "[driver-manager] HPCI transfer to PCI manager failed: {}",
                error.as_str()
            );
            return;
        }
        self.pci_roots_handed_off = true;
        println!(
            "[driver-manager] forwarded HPCI root table to PCI manager generation {}",
            self.pci_manager_generation
        );
    }

    /// Mint and deliver write-capable ECAM capabilities after `pci-manager`
    /// has accepted `HPCI` and released its initial read-only ECAM mappings (AP-17).
    fn handoff_write_config_authority(&mut self) {
        if self.pci_write_authority_ready || !self.acpi_hpci_eligible {
            return;
        }
        let Some(host) = self.pci_manager.take() else {
            return;
        };
        let _keep_process_alive = &host.process;

        let decoded = self.hmcf.as_ref().and_then(|vmo| {
            let mut header = [0u8; hmcf::HEADER_BYTES];
            if !read_vmo_exact(vmo, 0, &mut header) {
                return None;
            }
            let declared = hmcf::declared_size(&header).ok()?;
            let mut image = [0u8; hmcf::MAX_BYTES];
            if !read_vmo_exact(vmo, 0, &mut image[..declared]) {
                return None;
            }
            hmcf::decode(&image[..declared]).ok().map(|view| {
                (
                    view.firmware_snapshot_id(),
                    view.producer_generation(),
                    view.record_count(),
                )
            })
        });

        let Some((snapshot, producer_generation, record_count)) = decoded else {
            self.pci_write_upgrade_error = 1;
            println!("[driver-manager] write config authority mint rejected: HMCF unreadable");
            self.pci_manager = Some(host);
            return;
        };
        let (Some(authority), Some(hmcf_vmo)) = (self.config_mint.as_ref(), self.hmcf.as_ref())
        else {
            self.pci_write_upgrade_error = 2;
            println!("[driver-manager] write config authority mint rejected: authority missing");
            self.pci_manager = Some(host);
            return;
        };
        let request = pci_config::PciConfigMintRequest {
            version: pci_config::MINT_REQUEST_VERSION,
            kind: pci_config::MINT_KIND_ECAM_WINDOWS_RW,
            reserved: 0,
            firmware_snapshot_id: snapshot,
            producer_generation,
            hmcf_vmo: hmcf_vmo.handle().raw(),
        };
        match libcanvas::pci_config::mint(authority, &request) {
            Ok(mut capabilities) => {
                if capabilities.len() != record_count {
                    self.pci_write_upgrade_error = 3;
                    println!(
                        "[driver-manager] write config authority mint rejected: {} capability(ies), expected {}",
                        capabilities.len(),
                        record_count
                    );
                    self.pci_manager = Some(host);
                    return;
                }
                for index in 0..record_count {
                    let Some(handle) = capabilities.take(index) else {
                        self.pci_write_upgrade_error = 4;
                        println!(
                            "[driver-manager] write config authority transfer failed: capability {} missing",
                            index
                        );
                        drop(host);
                        self.schedule_pci_manager_restart();
                        return;
                    };
                    if let Err((error, _handle)) = host
                        .bootstrap
                        .write_handle(pci_manager::CONFIG_ECAM_RW_LABEL, handle)
                    {
                        self.pci_write_upgrade_error = 5;
                        println!(
                            "[driver-manager] write config authority transfer failed: {}",
                            error.as_str()
                        );
                        drop(host);
                        self.schedule_pci_manager_restart();
                        return;
                    }
                }
                let sentinel = pci_manager::Message::write_authority_complete(
                    self.pci_manager_generation,
                    record_count as u32,
                );
                let mut bytes = [0u8; pci_manager::MESSAGE_BYTES];
                if let Some(len) = pci_manager::encode(sentinel, &mut bytes) {
                    if host.bootstrap.write(&bytes[..len]).is_err() {
                        self.pci_write_upgrade_error = 6;
                        println!(
                            "[driver-manager] write config authority sentinel delivery failed"
                        );
                        drop(host);
                        self.schedule_pci_manager_restart();
                        return;
                    }
                }
                self.pci_write_upgrade_stage = 3;
                self.pci_manager = Some(host);
                println!(
                    "[driver-manager] minted {} write-capable config capability(ies) for PCI manager generation {} (snapshot {})",
                    record_count, self.pci_manager_generation, snapshot
                );
            }
            Err(error) => {
                self.pci_write_upgrade_error = 7;
                println!(
                    "[driver-manager] write config authority mint rejected: {}",
                    error.as_str()
                );
                self.pci_manager = Some(host);
            }
        }
    }

    fn poll_acpi_manager(&mut self) {
        let now = libcanvas::system::monotonic_ticks().unwrap_or(0);
        if self
            .acpi_init_watchdog
            .is_expired(self.acpi_manager_generation, now)
        {
            println!(
                "[driver-manager] ACPI manager init watchdog expired for generation {}; scheduling restart",
                self.acpi_manager_generation
            );
            self.record_acpi_failure(0, 0, AcpiDeathCause::Watchdog);
            self.schedule_acpi_manager_restart();
            return;
        }
        let Some(host) = self.acpi_manager.take() else {
            return;
        };
        let _keep_process_alive = &host.process;
        let mut bytes = [0u8; 64];
        let mut budget = POLL_BUDGET_PER_TICK;
        loop {
            budget = match budget.checked_sub(1) {
                Some(remaining) => remaining,
                None => {
                    self.acpi_manager = Some(host);
                    self.maybe_publish_mediation();
                    self.maybe_handoff_pci_roots();
                    return;
                }
            };
            // `read_optional_handle` dispatches every message
            // exactly once regardless of whether it carries a
            // transferred handle. The HMCF snapshot arrives as one
            // labelled handle-bearing message and must not be
            // confused with the plain control stream.
            match host.bootstrap.read_optional_handle(&mut bytes) {
                Ok((length, Some(handle)))
                    if &bytes[..length] == protocol::ACPI_MANAGER_HMCF.as_bytes() =>
                {
                    self.retain_hmcf(handle);
                    continue;
                }
                Ok((length, Some(handle))) if &bytes[..length] == acpi_manager::HPCI_VMO_LABEL => {
                    self.retain_hpci(handle);
                    continue;
                }
                Ok((length, Some(handle))) if &bytes[..length] == acpi_manager::IOMMU_VMO_LABEL => {
                    self.retain_hiom(handle);
                    continue;
                }
                Ok((length, Some(handle))) if &bytes[..length] == acpi_manager::POWER_VMO_LABEL => {
                    self.retain_hpwr(handle);
                    continue;
                }
                Ok((_length, Some(handle))) => {
                    println!("[driver-manager] unexpected ACPI manager handle message");
                    drop(handle);
                    continue;
                }
                Ok((length, None)) => {
                    let Some(message) = acpi_manager::decode(&bytes[..length]) else {
                        println!("[driver-manager] malformed ACPI manager control message");
                        self.record_acpi_failure(0, 0, AcpiDeathCause::NoMessage);
                        self.schedule_acpi_manager_restart();
                        return;
                    };
                    if message.manager_generation != self.acpi_manager_generation {
                        println!("[driver-manager] stale ACPI manager generation ignored");
                        continue;
                    }
                    match (message.opcode, message.status) {
                        (acpi_manager::Opcode::Ready, acpi_manager::Status::ArchiveBrokerReady) => {
                            self.acpi_manager_ready = true;
                            self.acpi_last_failure = None;
                            self.acpi_init_watchdog.disarm();
                            self.acpi_manager_restart.record_ready();
                            self.acpi_availability.record_runtime_ready();
                            println!(
                                "[driver-manager] ACPI manager ready generation {} tables {}",
                                message.manager_generation, message.detail
                            );
                            self.acpi_authority_settled = true;
                            self.handoff_config_authority();
                            self.maybe_publish_mediation();
                        }
                        (
                            acpi_manager::Opcode::NamespaceInitialized,
                            acpi_manager::Status::NamespaceInitOk,
                        ) => {
                            self.acpi_init_watchdog.disarm();
                            self.acpi_namespace_initialized = true;
                            self.acpi_hpci_eligible = self.hpci.is_some();
                            self.acpi_init_status = acpi_manager::Status::NamespaceInitOk as i32;
                            self.acpi_init_detail = message.detail;
                            println!(
                                "[driver-manager] ACPI namespace initialized generation {} hpci_eligible={} detail=0x{:x}",
                                message.manager_generation, self.acpi_hpci_eligible, message.detail
                            );
                            self.maybe_handoff_pci_roots();
                        }
                        (
                            acpi_manager::Opcode::NamespaceInitialized,
                            status @ (acpi_manager::Status::NamespaceInitDegraded
                            | acpi_manager::Status::NamespaceInitFailed),
                        ) => {
                            self.acpi_init_watchdog.disarm();
                            self.acpi_namespace_initialized = true;
                            let eligible = status != acpi_manager::Status::NamespaceInitFailed
                                && !acpi_manager::detail_blocks_hpci(message.detail)
                                && self.hpci.is_some();
                            if !eligible {
                                self.hpci = None;
                                self.hiom = None;
                            }
                            self.acpi_hpci_eligible = eligible;
                            self.acpi_init_status = status as i32;
                            self.acpi_init_detail = message.detail;
                            println!(
                                "[driver-manager] ACPI namespace initialized generation {} hpci_eligible={} status={} detail=0x{:x} (HMCF retained)",
                                message.manager_generation, eligible, status as i32, message.detail
                            );
                            self.maybe_handoff_pci_roots();
                        }
                        (acpi_manager::Opcode::Heartbeat, acpi_manager::Status::Ok) => {
                            self.acpi_heartbeat_count = self.acpi_heartbeat_count.wrapping_add(1);
                        }
                        (acpi_manager::Opcode::Phase, acpi_manager::Status::Ok) => {
                            // Track the bootstrap step in flight; a silent
                            // exit or watchdog hang is attributed to it.
                            self.acpi_phase = message.detail;
                        }
                        (acpi_manager::Opcode::PowerOffPrepared, _) => {
                            // The pre-quiesce HPWR read in `start_quiesce` can be
                            // stale by the time the manager answers. Trust the
                            // reply when it carries valid values; otherwise
                            // refresh from the live HPWR snapshot instead of
                            // keeping the pre-quiesce numbers.
                            let fresh = self.read_hpwr_snapshot();
                            if let Some(q) = self.pending_quiesce.as_mut() {
                                let (v, a, b) = huesos_abi::power::unpack_s5_detail(message.detail);
                                if v {
                                    q.s5_valid = true;
                                    q.typa = a;
                                    q.typb = b;
                                } else {
                                    q.s5_valid = fresh.s5_available();
                                    q.typa = fresh.s5_slp_typa & 0x7;
                                    q.typb = fresh.s5_slp_typb & 0x7;
                                }
                                q.acpi_done = true;
                            }
                        }
                        (acpi_manager::Opcode::Failed, status) => {
                            println!(
                                "[driver-manager] ACPI manager reported failure status {} detail {}",
                                status as i32, message.detail
                            );
                            self.record_acpi_failure(
                                status as i32,
                                message.detail,
                                AcpiDeathCause::Message,
                            );
                            self.schedule_acpi_manager_restart();
                            return;
                        }
                        _ => {
                            println!("[driver-manager] unexpected ACPI manager control message");
                            self.record_acpi_failure(0, 0, AcpiDeathCause::NoMessage);
                            self.schedule_acpi_manager_restart();
                            return;
                        }
                    }
                }
                Err(ErrorCode::ShouldWait) | Err(ErrorCode::TimedOut) => {
                    self.acpi_manager = Some(host);
                    self.maybe_publish_mediation();
                    self.maybe_handoff_pci_roots();
                    return;
                }
                Err(error) => {
                    println!(
                        "[driver-manager] ACPI manager channel failed: {}",
                        error.as_str()
                    );
                    self.record_acpi_failure(0, 0, AcpiDeathCause::NoMessage);
                    self.schedule_acpi_manager_restart();
                    return;
                }
            }
        }
    }

    /// Record the first failure tail (`:reason`) the NVMe host sends;
    /// later failures must not overwrite the root cause.
    fn note_nvme_failure(&mut self, tail: &[u8]) {
        if self.nvme_failure_len == 0 {
            let n = tail.len().min(self.nvme_failure.len());
            self.nvme_failure[..n].copy_from_slice(&tail[..n]);
            self.nvme_failure_len = n as u8;
        }
    }

    fn handle_nvme_host_message(&mut self, msg: &[u8]) {
        if msg == protocol::NVME_HOST_STARTING.as_bytes() {
            println!("[driver-manager] NVMe DriverHost starting");
            self.storage_milestone(35);
        } else if msg == protocol::NVME_HOST_RESOURCES_READY.as_bytes()
            || msg == protocol::NVME_BLOCK_READY.as_bytes()
        {
            let owner = self.registry.owner("block:nvme").unwrap_or("unknown-host");
            println!(
                "[driver-manager] registered Stage-A block:nvme resources from {}",
                owner
            );
            self.storage_milestone(45);
        } else if msg == protocol::NVME_BLOCK_IDENTIFIED.as_bytes() {
            let owner = self.registry.owner("block:nvme").unwrap_or("unknown-host");
            println!(
                "[driver-manager] registered identified block:nvme namespace from {}",
                owner
            );
            self.registry.mark_online("block:nvme");
            // Controller enumerated; the Hxfs mount is what remains.
            self.storage_milestone(60);
        } else if msg.starts_with(protocol::NVME_BLOCK_BRINGUP_FAILED.as_bytes()) {
            let tail = &msg[protocol::NVME_BLOCK_BRINGUP_FAILED.len()..];
            self.note_nvme_failure(tail);
            println!(
                "[driver-manager] NVMe controller bring-up failed{}",
                core::str::from_utf8(tail).unwrap_or("")
            );
            self.registry.mark_failed("block:nvme");
        } else if msg == protocol::NVME_HOST_READY.as_bytes() {
            println!("[driver-manager] NVMe DriverHost ready (resource-only Stage A)");
        } else if msg.starts_with(protocol::NVME_HOST_MISSING_RESOURCES.as_bytes()) {
            let tail = &msg[protocol::NVME_HOST_MISSING_RESOURCES.len()..];
            self.note_nvme_failure(tail);
            println!(
                "[driver-manager] NVMe DriverHost missing required resources{}",
                core::str::from_utf8(tail).unwrap_or("")
            );
            self.registry.mark_failed("block:nvme");
        } else if msg == b"heartbeat:nvme" {
            self.nvme_heartbeat_count = self.nvme_heartbeat_count.wrapping_add(1);
        } else {
            println!("[driver-manager] unknown NVMe-host message");
        }
    }

    fn handle_input_host_message(&mut self, msg: &[u8]) {
        if msg == protocol::INPUT_HOST_STARTING.as_bytes() {
            println!("[driver-manager] input DriverHost starting");
        } else if msg == protocol::KEYBOARD_SERVICE_READY.as_bytes() {
            let owner = self.registry.owner("keyboard").unwrap_or("unknown-host");
            println!(
                "[driver-manager] registered service keyboard from {}",
                owner
            );
            self.registry.mark_online("keyboard");
        } else if msg == protocol::INPUT_HOST_READY.as_bytes() {
            println!("[driver-manager] input DriverHost ready");
        } else if msg == protocol::KEYBOARD_SERVICE_FAILED.as_bytes() {
            println!("[driver-manager] keyboard service failed");
            self.registry.mark_failed("keyboard");
            self.on_driver_host_crash("input-host");
        } else if msg == protocol::INPUT_HOST_ERROR.as_bytes() {
            println!("[driver-manager] input DriverHost reported error");
        } else if msg == protocol::INPUT_HEARTBEAT.as_bytes() {
            self.heartbeat_count += 1;
            if self.heartbeat_count == 3 {
                // Three heartbeats prove the host is stably up: forgive
                // its in-window crash history (quarantine wiring).
                self.on_driver_host_healthy("input-host");
            }
            if self.heartbeat_count <= 3 || self.heartbeat_count.is_multiple_of(64) {
                println!("[driver-manager] input heartbeat #{}", self.heartbeat_count);
            }
        } else {
            println!("[driver-manager] unknown input-host message");
        }
    }
}

/// Lowercase hex of a content hash, as a package index stores it.
fn hash_to_hex(hash: &[u8; 32]) -> [u8; 64] {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = [0u8; 64];
    let mut index = 0usize;
    while index < 32 {
        out[index * 2] = HEX[(hash[index] >> 4) as usize];
        out[index * 2 + 1] = HEX[(hash[index] & 0x0f) as usize];
        index += 1;
    }
    out
}

/// Deliver one read-only config authority burst to a PCI Manager
/// bootstrap channel: an HMCF duplicate (`READ | TRANSFER`), one
/// labelled read-only ECAM capability per HMCF record (canonical
/// order), then the `AuthorityComplete` sentinel. Returns `false` if
/// any step fails; the caller restarts the generation.
fn send_config_authority_burst(
    host: &ManagedHost,
    hmcf_vmo: &Vmo,
    capabilities: &mut libcanvas::pci_config::MintedConfigCapabilities,
    count: usize,
    generation: u64,
    force_legacy: bool,
) -> bool {
    let Ok(hmcf_duplicate) =
        hmcf_vmo.duplicate(huesos_abi::rights::READ | huesos_abi::rights::TRANSFER)
    else {
        println!("[driver-manager] config capability mint rejected: HMCF duplicate failed");
        return false;
    };
    if let Err((error, _hmcf)) = host
        .bootstrap
        .write_handle(pci_manager::HMCF_VMO_LABEL, hmcf_duplicate.into_handle())
    {
        println!(
            "[driver-manager] config authority transfer failed: {}",
            error.as_str()
        );
        return false;
    }
    if force_legacy {
        let Some(handle) = capabilities.take(0) else {
            println!(
                "[driver-manager] config authority transfer failed: legacy capability missing"
            );
            return false;
        };
        if let Err((error, _handle)) = host
            .bootstrap
            .write_handle(pci_manager::LEGACY_IOPORT_LABEL, handle)
        {
            println!(
                "[driver-manager] config authority transfer failed: {}",
                error.as_str()
            );
            return false;
        }
    } else {
        for index in 0..count {
            let Some(handle) = capabilities.take(index) else {
                println!(
                    "[driver-manager] config authority transfer failed: capability {} missing",
                    index
                );
                return false;
            };
            if let Err((error, _handle)) = host
                .bootstrap
                .write_handle(pci_manager::CONFIG_ECAM_LABEL, handle)
            {
                println!(
                    "[driver-manager] config authority transfer failed: {}",
                    error.as_str()
                );
                return false;
            }
        }
    }
    let message = pci_manager::Message::authority_complete(generation, count as u32);
    let mut bytes = [0u8; pci_manager::MESSAGE_BYTES];
    let Some(length) = pci_manager::encode(message, &mut bytes) else {
        return false;
    };
    if host.bootstrap.write(&bytes[..length]).is_err() {
        println!("[driver-manager] config authority sentinel delivery failed");
        return false;
    }
    true
}

/// Read exactly `buf.len()` bytes from a VMO at `offset`.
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

#[inline(never)]
fn append_hpin_func_rows(inv_vmo: &Vmo, out: &mut QueryBuf<3840>) {
    use core::fmt::Write;
    let mut hdr_bytes = [0u8; pci_inventory::HEADER_BYTES];
    if !read_vmo_exact(inv_vmo, 0, &mut hdr_bytes) {
        return;
    }
    let Ok(declared) = pci_inventory::declared_size(&hdr_bytes) else {
        return;
    };
    let mut buf = [0u8; pci_inventory::MAX_BYTES];
    if !read_vmo_exact(inv_vmo, 0, &mut buf[..declared]) {
        return;
    }
    let Ok(hdr) = pci_inventory::validate_and_decode_header(&buf[..declared]) else {
        return;
    };
    for idx in 0..usize::from(hdr.function_count) {
        if out.len + 512 > 3840 {
            break;
        }
        if let Ok(rec) = pci_inventory::decode_record(&buf[..declared], idx) {
            let class_short =
                pci_inventory::class_short_name(rec.class_code, rec.subclass, rec.prog_if);
            let _ = writeln!(
                out,
                "func\t{}\t{:02x}\t{}\t{:02x}:{:02x}.{}\t{:04x}:{:04x},{},irq={}",
                rec.segment,
                rec.bus,
                class_short,
                rec.bus,
                rec.device,
                rec.function,
                rec.vendor_id,
                rec.device_id,
                rec.lease_state.label(),
                rec.irq_mode.label()
            );
        }
    }
}

struct QueryBuf<const N: usize> {
    buf: [u8; N],
    len: usize,
}

impl<const N: usize> QueryBuf<N> {
    const fn new() -> Self {
        Self {
            buf: [0u8; N],
            len: 0,
        }
    }

    fn as_bytes(&self) -> &[u8] {
        &self.buf[..self.len]
    }
}

impl<const N: usize> core::fmt::Write for QueryBuf<N> {
    fn write_str(&mut self, s: &str) -> core::fmt::Result {
        let avail = N.saturating_sub(self.len);
        let bytes = s.as_bytes();
        let copy = bytes.len().min(avail);
        self.buf[self.len..self.len + copy].copy_from_slice(&bytes[..copy]);
        self.len += copy;
        Ok(())
    }
}
