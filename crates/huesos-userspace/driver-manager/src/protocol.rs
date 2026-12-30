//! DriverManager bootstrap protocol message constants.

/// DriverHost reported it is starting.
pub const INPUT_HOST_STARTING: &str = "driver-host:input:starting";
/// DriverHost reported all mandatory startup checks passed.
pub const INPUT_HOST_READY: &str = "driver-host:input:ready";
/// Input host keyboard service is ready.
pub const KEYBOARD_SERVICE_READY: &str = "service:keyboard:ready";
/// Input host keyboard service failed.
pub const KEYBOARD_SERVICE_FAILED: &str = "service:keyboard:failed";
/// Input host heartbeat prefix.
pub const INPUT_HEARTBEAT: &str = "heartbeat:input";
/// Generic input host error.
pub const INPUT_HOST_ERROR: &str = "driver-host:input:error";

/// Init passes a DriverManager service registry channel with this message.
pub const REGISTRY_CHANNEL: &str = "registry-channel";
/// Client asks DriverManager to open the keyboard service.
pub const OPEN_KEYBOARD: &str = "open:keyboard";
/// DriverManager responds with a keyboard service channel.
pub const KEYBOARD_CHANNEL: &str = "service:keyboard:channel";
/// DriverManager tells input-host about a new keyboard client channel.
pub const ATTACH_KEYBOARD_CLIENT: &str = "keyboard-client";

/// Init passes the BOOTFS image as a VMO handle with this message.
pub const BOOTFS_VMO: &str = "bootfs-vmo";
/// Init passes the kernel-produced storage boot-info VMO with this message.
pub const STORAGE_BOOT_VMO: &str = "storage-boot-vmo";
/// Init tells DriverManager that every `resource:*` grant for a
/// specific driver has been transferred and DriverManager is now
/// free to spawn that DriverHost. Full label:
/// `manifest:grants-complete:<driver-name>` (e.g.
/// `manifest:grants-complete:input-host`). This closes the race
/// where DM used to start a host as soon as the BOOTFS VMO
/// arrived and then had no handles to forward to it because init
/// was still busy minting them.
pub const MANIFEST_GRANTS_COMPLETE_PREFIX: &str = "manifest:grants-complete:";

/// DriverManager writes this on a DriverHost's bootstrap channel
/// immediately after the last resource handle it forwards, so the
/// child's `consume_manifest_resources` drain loop has a
/// deterministic exit condition instead of relying on the kernel's
/// `WaitSetWait` timeout (which is not honoured today). Sent even
/// when the manifest declared no grants so the child does not need
/// to know that up front.
pub const RESOURCE_TRANSFER_COMPLETE: &str = "resource:transfer-complete";
/// Init passes the immutable ACPI table archive with this message.
pub const ACPI_TABLES_VMO: &str = "acpi-tables-vmo";
/// Init passes the unique deny-by-default ACPI broker capability.
pub const ACPI_BROKER: &str = "acpi-broker";

/// Init passes the I2C-HID touchpad driver's `'m'` packet stream with
/// this label. DriverManager merges it into the multiplexed mouse
/// channel next to the USB HID mouse, so the terminal sees one pointer.
pub const TOUCHPAD_HOST: &str = "touchpad-host";

/// EC driver service channel (init -> DriverManager; forwarded to each
/// acpi-manager generation as [`ACPI_MANAGER_EC_HOST`]).
pub const ACPI_EC_HOST: &str = "acpi-ec-host";
/// EC driver console channel (init -> DriverManager registry; handed
/// out to console tools as [`EC_CTL_CHANNEL`]).
pub const EC_CTL: &str = "ec-ctl";
/// Client asks DriverManager to open the EC console channel.
pub const OPEN_EC_CTL: &str = "open:ec-ctl";
/// DriverManager responds with the EC console channel.
pub const EC_CTL_CHANNEL: &str = "service:ec-ctl:channel";
/// EC console channel is not available.
pub const EC_CTL_UNAVAILABLE: &str = "err:ec-ctl";
/// Init passes the validated FADT SCI `Irq` resource.
pub const ACPI_SCI_IRQ: &str = "acpi-sci-irq";
/// DriverManager passes the SCI resource to the isolated ACPI manager.
pub const ACPI_MANAGER_SCI_IRQ: &str = "acpi-sci-irq";
/// Init/DriverManager uses this marker when no validated FADT SCI exists.
pub const ACPI_SCI_UNAVAILABLE: &str = "acpi-sci-unavailable";
/// Private ACPI Notify events are sent from `acpi-manager` to `pci-manager`.
pub const ACPI_MANAGER_HOTPLUG_EVENTS: &str = "pci-hotplug-events";
/// Init delegates the unique KeyBroker generation-grant channel.
pub const KEY_BROKER_MANAGER: &str = "key-broker:manager-channel";
/// Init delegates the unique `PciConfigMint` authority (AP-8). DriverManager
/// is the only component besides `init` that ever holds it; it mints
/// generation-bound read-only ECAM capabilities for PCI Manager and never
/// duplicates or re-transfers the authority itself.
pub const CONFIG_MINT_AUTHORITY: &str = "pci-config-mint:manager-authority";
/// Init delegates the unique `DeviceLeaseAuthority` capability (AP-20) to
/// DriverManager, which forwards a copy to PCI Manager so it can mint
/// kernel-enforced `DeviceLease` handles.
pub const DEVICE_LEASE_AUTHORITY: &str = "pci-lease-auth";
/// DriverManager passes the archive to the isolated ACPI manager.
pub const ACPI_MANAGER_TABLES: &str = "acpi-tables-vmo";
/// DriverManager passes the unique broker capability to the ACPI manager.
pub const ACPI_MANAGER_BROKER: &str = "acpi-broker";
/// DriverManager passes the child process's own root VMAR capability.
pub const ACPI_MANAGER_SELF_VMAR: &str = "acpi-self-vmar";

/// EC driver service channel as handed to an acpi-manager generation.
pub const ACPI_MANAGER_EC_HOST: &str = "ec-host";
/// ACPI manager transfers the validated `HMCF` config-window snapshot
/// with this label. The VMO carries `READ | DUPLICATE | TRANSFER` rights
/// only; DriverManager validates the envelope/size/generation and
/// retains it immutably for the current manager generation.
pub const ACPI_MANAGER_HMCF: &str = "acpi-hmcf-vmo";
/// Client asks DriverManager to open FileSystemService.
pub const OPEN_FILESYSTEM: &str = "open:filesystem";
/// Client asks DriverManager to open DevFS.
pub const OPEN_DEVFS: &str = "open:devfs";
/// Client asks DriverManager to open BlobFS.
pub const OPEN_BLOBFS: &str = "open:blobfs";
/// DriverManager responds with a FileSystemService channel.
pub const FILESYSTEM_CHANNEL: &str = "service:filesystem:channel";
/// DriverManager responds with a DevFS channel.
pub const DEVFS_CHANNEL: &str = "service:devfs:channel";
/// DevFS is not currently available.
pub const DEVFS_UNAVAILABLE: &str = "err:devfs-unavailable";
/// DriverManager responds with a BlobFS channel.
pub const BLOBFS_CHANNEL: &str = "service:blobfs:channel";
/// BlobFS is not currently mounted/available.
pub const BLOBFS_UNAVAILABLE: &str = "err:blobfs-unavailable";
/// BlobFS returns an opened blob as a VMO handle.
pub const BLOBFS_BLOB_VMO: &str = "service:blobfs:blob-vmo";
/// Client asks DriverManager to open Hxfs.
pub const OPEN_HXFS: &str = "open:hxfs";
/// DriverManager responds with an Hxfs service channel.
pub const HXFS_CHANNEL: &str = "service:hxfs:channel";
/// Hxfs is not mounted/available.
pub const HXFS_UNAVAILABLE: &str = "err:hxfs-unavailable";
/// DriverManager passes a filesystem-candidate BlockDevice to Hxfs service.
pub const HXFS_BLOCK_DEVICE: &str = "hxfs:block-device";
/// DriverManager attaches an Hxfs client channel to Hxfs service.
pub const ATTACH_HXFS_CLIENT: &str = "hxfs-client";
/// Hxfs service mounted successfully.
pub const HXFS_READY: &str = "service:hxfs:ready";
/// Hxfs service failed to mount.
pub const HXFS_SERVICE_UNAVAILABLE: &str = "service:hxfs:unavailable";
/// Hxfs service found the disk deterministically unprovisioned: a valid GPT
/// without a `GUID_HXFS_V7` root partition, or a bare volume without an HxFS
/// superblock. DriverManager converts this into `storage:degraded` for init
/// (no 30-second splash timeout) and retries the mount after a successful
/// installer run (live post-mkfs mount, no reboot).
pub const HXFS_NO_ROOT: &str = "service:hxfs:no-root";
/// Client asks DriverManager to open the NVMe-backed async BlockDevice service.
pub const OPEN_BLOCK_NVME: &str = "open:block:nvme";
/// Client asks DriverManager to open the system volume.
pub const OPEN_VOLUME_SYSTEM: &str = "open:volume:system";
/// DriverManager responds with an NVMe BlockDevice service channel.
pub const BLOCK_NVME_CHANNEL: &str = "service:block:nvme:channel";
/// DriverManager tells NVMe DriverHost about a new block client channel.
pub const ATTACH_BLOCK_NVME_CLIENT: &str = "block:nvme-client";
/// NVMe block service is not currently online.
pub const BLOCK_NVME_UNAVAILABLE: &str = "err:block:nvme-unavailable";
/// DriverManager responds with a system Volume channel.
pub const VOLUME_SYSTEM_CHANNEL: &str = "service:volume:system:channel";
/// System volume is not currently available.
pub const VOLUME_SYSTEM_UNAVAILABLE: &str = "err:volume:system-unavailable";
/// VolumeManager responds with a range-relative BlockDevice channel.
pub const VOLUME_BLOCK_RANGE_CHANNEL: &str = "service:volume:block-range:channel";
/// VolumeManager responds with the first filesystem-candidate BlockDevice channel.
pub const VOLUME_FS_CANDIDATE_CHANNEL: &str = "service:volume:fs-candidate:channel";
/// NVMe DriverHost reported it is starting.
pub const NVME_HOST_STARTING: &str = "driver-host:nvme:starting";
/// NVMe DriverHost has received the Stage-A hardware resources.
pub const NVME_HOST_RESOURCES_READY: &str = "driver-host:nvme:resources-ready";
/// NVMe DriverHost reported its resource set is missing/incomplete.
pub const NVME_HOST_MISSING_RESOURCES: &str = "service:block:nvme:missing-resources";
/// NVMe DriverHost reported ready. In Stage A this means resources are present,
/// not that a real BlockDevice channel is available.
pub const NVME_HOST_READY: &str = "driver-host:nvme:ready";
/// NVMe DriverHost completed Identify Controller/Namespace on target.
pub const NVME_BLOCK_IDENTIFIED: &str = "service:block:nvme:identified";
/// NVMe DriverHost failed controller bring-up after resources mapped.
pub const NVME_BLOCK_BRINGUP_FAILED: &str = "service:block:nvme:bringup-failed";
/// NVMe skeleton compatibility message for resource-only readiness.
pub const NVME_BLOCK_READY: &str = "service:block:nvme:ready";
/// Client queries PCI topology/root-bridge/lease summary as TSV text.
pub const QUERY_PCI: &str = "query:pci";
/// Client requests a read-only duplicate of the `HPIN` PCI inventory VMO (Stage D.3).
pub const QUERY_PCI_VMO: &str = "query:pci:vmo";
/// DriverManager replies with a read-only `HPIN` PCI inventory VMO handle.
pub const PCI_INVENTORY_VMO_REPLY: &str = "service:pci:inventory-vmo";
/// DriverManager replies when the `HPIN` PCI inventory VMO is not yet published.
pub const PCI_INVENTORY_UNAVAILABLE: &str = "err:pci-inventory-unavailable";
/// Client queries ACPI archive/manager summary as TSV text.
pub const QUERY_ACPI: &str = "query:acpi";
/// Client queries merged `HPWR` v1 power, battery, AC, and thermal snapshot.
pub const QUERY_POWER: &str = "query:power";
/// Supervisor (`init`) requests HxFS checkpoint + ACPI `_PTS(5)` before power-off.
pub const SYSTEM_QUIESCE_POWEROFF: &str = "system:quiesce:poweroff";
/// Supervisor (`init`) requests HxFS checkpoint before hardware reboot.
pub const SYSTEM_QUIESCE_REBOOT: &str = "system:quiesce:reboot";
/// Prefix of DriverManager's quiesce reply (`quiesce:ok:<s5_valid><typa><typb>`).
pub const QUIESCE_OK_PREFIX: &[u8] = b"quiesce:ok:";
/// Client queries DriverManager-supervised processes and services as TSV text.
pub const QUERY_PS: &str = "query:ps";
/// Client requests a dedicated read-only query channel (`query:pci`/`acpi`/`ps`).
pub const OPEN_QUERY: &str = "open:query";
/// DriverManager returns a read-only query channel handle.
pub const QUERY_CHANNEL: &str = "service:query:channel";
/// Client asks DriverManager to open a full-access (`net=rw`) `net-service` channel.
pub const OPEN_NET: &str = "open:net";
/// Client asks DriverManager to open a read-only (`net=ro`) `net-service` channel.
pub const OPEN_NET_RO: &str = "open:net:ro";
/// DriverManager responds with a `net-service` channel.
pub const NET_CHANNEL: &str = "service:net:channel";
/// `net-service` is not currently available.
pub const NET_UNAVAILABLE: &str = "err:net-unavailable";
/// DriverManager attaches a RW client channel to `net-service`.
pub const ATTACH_NET_CLIENT: &str = "net-client";
/// DriverManager attaches a RO client channel to `net-service`.
pub const ATTACH_NET_CLIENT_RO: &str = "net-client:ro";
/// `net-service` reported ready.
pub const NET_READY: &str = "service:net:ready";
/// Client asks DriverManager to open an admin (`wlan=admin`) `wlan-service` channel.
pub const OPEN_WLAN: &str = "open:wlan";
/// Client asks DriverManager to open a read-only (`wlan=ro`) `wlan-service` channel.
pub const OPEN_WLAN_RO: &str = "open:wlan:ro";
/// DriverManager responds with a `wlan-service` channel.
pub const WLAN_CHANNEL: &str = "service:wlan:channel";
/// `wlan-service` is not currently available.
pub const WLAN_UNAVAILABLE: &str = "err:wlan-unavailable";
/// DriverManager attaches an admin client channel to `wlan-service`.
pub const ATTACH_WLAN_CLIENT: &str = "wlan-client";
/// DriverManager attaches a RO client channel to `wlan-service`.
pub const ATTACH_WLAN_CLIENT_RO: &str = "wlan-client:ro";
/// `wlan-service` reported ready.
pub const WLAN_READY: &str = "service:wlan:ready";

/// Client asks DriverManager to open the USB HID mouse service.
pub const OPEN_MOUSE: &str = "open:mouse";
/// DriverManager responds with a mouse service channel.
pub const MOUSE_CHANNEL: &str = "service:mouse:channel";
/// Mouse service is not currently available.
pub const MOUSE_UNAVAILABLE: &str = "err:mouse-unavailable";
/// DriverManager attaches a mouse client channel to `driver-host-xhci`.
pub const ATTACH_MOUSE_CLIENT: &str = "mouse-client";

/// Client asks DriverManager to open the USB BOT async BlockDevice service.
pub const OPEN_BLOCK_USB: &str = "open:block:usb";
/// DriverManager responds with a USB BOT BlockDevice service channel.
pub const BLOCK_USB_CHANNEL: &str = "service:block:usb:channel";
/// USB BOT BlockDevice service is not currently online.
pub const BLOCK_USB_UNAVAILABLE: &str = "err:block:usb-unavailable";
/// DriverManager attaches a USB BOT block client channel to `driver-host-xhci`.
pub const ATTACH_BLOCK_USB_CLIENT: &str = "block:usb-client";

/// xHCI DriverHost reported ready.
pub const XHCI_HOST_READY: &str = "driver-host:xhci:ready";
/// xHCI DriverHost USB HID input service is ready.
pub const USB_HID_READY: &str = "service:usb:hid:ready";
/// xHCI DriverHost USB BOT block service is ready.
pub const BLOCK_USB_READY: &str = "service:block:usb:ready";
/// xHCI DriverHost bring-up failed.
pub const USB_BRINGUP_FAILED: &str = "service:usb:bringup-failed";
/// xHCI DriverHost missing required resources.
pub const USB_MISSING_RESOURCES: &str = "service:usb:missing-resources";
/// xHCI DriverHost observed `PORT_PACKET_DEVICE_GONE`.
pub const USB_DEVICE_GONE: &str = "service:usb:device-gone";
/// xHCI DriverHost published a read-only `HUSB` inventory VMO.
pub const USB_INVENTORY_VMO_UPDATE: &str = "service:usb:inventory-vmo";

/// Client queries USB controller & attached device inventory as TSV text.
pub const QUERY_USB: &str = "query:usb";
/// Client requests a read-only duplicate of the `HUSB` USB inventory VMO.
pub const QUERY_USB_VMO: &str = "query:usb:vmo";
/// DriverManager replies with a read-only `HUSB` USB inventory VMO handle.
pub const USB_INVENTORY_VMO_REPLY: &str = "service:usb:inventory-vmo";
/// DriverManager replies when no `HUSB` USB inventory VMO is published.
pub const USB_INVENTORY_UNAVAILABLE: &str = "err:usb-inventory-unavailable";
/// xHCI DriverHost USB Wireless Bluetooth HCI bridge is online.
pub const USB_BT_READY: &str = "service:bt:usb:ready";
/// DriverManager attaches `btl-service` to `driver-host-xhci`'s USB-BT bridge.
pub const ATTACH_USB_BT_CLIENT: &str = "bt-hci-client";

/// `VirtIO-Sound` (`driver-host-snd`) reported ready.
pub const SND_HOST_READY: &str = "driver-host:snd:ready";
/// `VirtIO-Sound` (`driver-host-snd`) started without hardware.
pub const SND_HOST_DEGRADED: &str = "driver-host:snd:degraded";
/// DriverManager attaches `audio-service` to `driver-host-snd`.
pub const ATTACH_SND_CLIENT: &str = "snd-client";

/// PCIe Gigabit Ethernet (`driver-host-eth`) reported ready.
pub const ETH_HOST_READY: &str = "driver-host:eth:ready";
/// `driver-host-win64` finished its real-bridge bootstrap (resources +
/// uplink attached) and started the guest scenarios.
#[allow(dead_code)]
pub const WIN64_HOST_READY: &str = "driver-host:win64:ready";
/// `driver-host-win64` could not obtain its MMIO window / net uplink.
#[allow(dead_code)]
pub const WIN64_HOST_DEGRADED: &str = "driver-host:win64:degraded";
/// PCIe Gigabit Ethernet (`driver-host-eth`) started without hardware.
pub const ETH_HOST_DEGRADED: &str = "driver-host:eth:degraded";

/// Client asks DriverManager to open an admin (`btl=admin`) `/net/btl` channel.
pub const OPEN_BTL: &str = "open:btl";
/// Client asks DriverManager to open an L2CAP/SDP (`btl=rw`) `/net/btl` channel.
pub const OPEN_BTL_RW: &str = "open:btl:rw";
/// Client asks DriverManager to open a read-only (`btl=ro`) `/net/btl` channel.
pub const OPEN_BTL_RO: &str = "open:btl:ro";
/// DriverManager responds with a `btl-service` channel.
pub const BTL_CHANNEL: &str = "service:btl:channel";
/// `btl-service` is not currently available.
pub const BTL_UNAVAILABLE: &str = "err:btl-unavailable";
/// DriverManager attaches an admin client channel to `btl-service`.
pub const ATTACH_BTL_CLIENT: &str = "btl-client";
/// DriverManager attaches an L2CAP/SDP (`rw`) client channel to `btl-service`.
pub const ATTACH_BTL_CLIENT_RW: &str = "btl-client:rw";
/// DriverManager attaches a read-only (`ro`) client channel to `btl-service`.
pub const ATTACH_BTL_CLIENT_RO: &str = "btl-client:ro";
/// `btl-service` reported ready.
pub const BTL_READY: &str = "service:btl:ready";

/// Client asks DriverManager to open an admin (`audio=admin`) `audio-service` channel.
pub const OPEN_AUDIO: &str = "open:audio";
/// Client asks DriverManager to open a stream playback (`audio=rw`) `audio-service` channel.
pub const OPEN_AUDIO_RW: &str = "open:audio:rw";
/// Client asks DriverManager to open a read-only (`audio=ro`) `audio-service` channel.
pub const OPEN_AUDIO_RO: &str = "open:audio:ro";
/// DriverManager responds with an `audio-service` channel.
pub const AUDIO_CHANNEL: &str = "service:audio:channel";
/// `audio-service` is not currently available.
pub const AUDIO_UNAVAILABLE: &str = "err:audio-unavailable";
/// DriverManager attaches an admin client channel to `audio-service`.
pub const ATTACH_AUDIO_CLIENT: &str = "audio-client";
/// DriverManager attaches a playback (`rw`) client channel to `audio-service`.
pub const ATTACH_AUDIO_CLIENT_RW: &str = "audio-client:rw";
/// DriverManager attaches a read-only (`ro`) client channel to `audio-service`.
pub const ATTACH_AUDIO_CLIENT_RO: &str = "audio-client:ro";
/// `audio-service` reported ready.
pub const AUDIO_READY: &str = "service:audio:ready";

// ---------------------------------------------------------------------------
// UEFI/NVMe installer bootstrap protocol (ROADMAP Part I.1).
//
// Wire tags are plain ASCII, matched by init (sender) and DriverManager
// (matcher), following the same convention as BOOTFS_VMO and friends.
// ---------------------------------------------------------------------------

/// Init passes the complete verified HBI image as a VMO handle with this
/// message, so DriverManager can duplicate it into `/bin/install.elf`.
pub const HBI_VMO: &str = "hbi-vmo";
/// Init tells DriverManager that `install.auto=1` was requested on the
/// kernel command line; start the installer once its inputs are present.
pub const INSTALL_AUTO: &str = "install:auto";
/// A registry client asks DriverManager to start the installer (human path).
pub const INSTALL_RUN: &str = "install:run";
/// DriverManager reports the installer was launched to the requester.
pub const INSTALLER_STARTED: &str = "installer:started";
/// DriverManager reports the installer could not be launched.
pub const INSTALLER_START_FAILED: &str = "installer:err";
/// DriverManager passes the verified HBI VMO handle to the installer.
pub const INSTALLER_HBI_VMO: &str = "installer:hbi-vmo";
/// DriverManager passes a writable raw-disk block channel to the installer.
pub const INSTALLER_BLOCK_DEVICE: &str = "installer:block-device";
/// DriverManager tells the installer that no key grant is coming (no
/// KeyBroker authority, or the grant attempt failed): the installer formats
/// a plain volume, which hxfs-service mounts with `key = None` too. The
/// granted path needs no dedicated label — the installer recognises a
/// `GrantRequest` by decoding it (embedded generation + attached reply
/// channel).
pub const INSTALLER_NO_KEY: &str = "installer:no-key";
/// Installer reports its final outcome; full label is
/// `installer:result:<status>` (e.g. `installer:result:ok`).
pub const INSTALLER_RESULT_PREFIX: &str = "installer:result:";
/// DriverManager tells init the installation finished successfully.
pub const INSTALLER_DONE: &str = "installer:done";
/// DriverManager tells init the installation failed.
pub const INSTALLER_FAILED: &str = "installer:failed";
