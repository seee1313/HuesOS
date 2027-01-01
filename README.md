# HuesOS

**HuesOS** is an x86_64 capability-based microkernel operating system written in
Rust, inspired by Google Zircon (Fuchsia). It boots exclusively via UEFI
(Limine base revision 3) and runs isolated Ring-3 services, drivers, dynamic
ELF64 and native Win64 PE32+ executables, an interactive shell (`hsh`), storage
(`HxFS v9` over NVMe and `FAT16/FAT32` over USB 3.x `xHCI`), networking
(`TCP/IPv4`, `802.11 WPA2-CCMP`, `TLS 1.3`, and the `surf` TrueColor web
browser), and Bluetooth Classic + PCIe audio (`RTL8821CE` `btrtl` `A2DP` +
`VirtIO-Sound`) strictly over capability-checked IPC and hardware IOMMU DMA
domains.

## Status: Active Development (Not Production-Ready)

Current implementation/evidence map: [docs/STATUS.md](docs/STATUS.md).
Technical production blockers: [docs/ROADMAP.md](docs/ROADMAP.md).
Reading guide: [docs/INDEX.md](docs/INDEX.md). Workflow definitions and roadmap
ledgers are not substitutes for verification on a specific commit or physical
machine.

## Verified Working (Host Suites + QEMU CI Matrix)

- ✅ **UEFI + Signed HBI v2.2 boot**: Limine protocol 0.6.5 (base revision 3),
  Ed25519-verified HBI packaging (`tools/hbi-gen`), TPM-sealed/KeyBroker volume
  key handoff, and bitmap PMM over the real Limine memory map.
- ✅ **Paging & supervisor memory protection**: independent per-process PML4s,
  W^X user mappings, SMEP/SMAP/UMIP where supported, HHDM base-rev-3 explicit
  ACPI/MMIO mappings, and recoverable `.ex_table` user copies (`huesos-extable`).
- ✅ **SMP v2 & Scheduler v2 (`MAX_CPUS = 256`, `MAX_TASKS = 8192`)**: MADT
  `xAPIC`/`x2APIC` 32-bit APIC IDs, `CPUID 0x1F/0x0B` topology discovery, AP
  `IA32_PAT` sync (`WC` framebuffer parity on all cores), per-task `XSAVE`/`FXSAVE`
  SIMD state, 16 KiB unmapped-guard-paged `NX` kernel stacks, per-`CR3` targeted
  TLB shootdowns, `IA32_TSC_DEADLINE` / periodic LAPIC timer, two-level
  request-based **EEVDF** (`Job` + `Thread`) + **CBS** deadline reservations,
  single-writer per-CPU runqueues with lock-free bitmap remote inboxes, and
  topology-aware idle pull/placement.
- ✅ **Ring-3 ACPI, Userspace PCI Manager, Hardware IOMMU & Hotplug (`AP-0..AP-24`, `Stage N.2`)**:
  immutable kernel ACPI archive v2, isolated Ring-3 `uacpi-runtime`
  (`acpi-manager` publishing `HMCF`, `HPCI` v2 `_SEG`/`_BBN`/`_CRS`/`_PRT`/`_OSC`,
  `HIOM` `DMAR`/`IVRS`, and `SCI -> GPE -> Notify` hotplug events), sole
  config-space ownership in `pci-manager` (ECAM + forced-legacy `CF8/CFC`), live
  BAR/bridge window planning with rollback and hotplug reserves, kernel
  `DeviceLease` revocation (`PORT_PACKET_DEVICE_GONE`), hardware **Intel VT-d**
  (`DMAR`) & **AMD-Vi** (`IVRS`) second-stage DMA domains (`huesos-iommu` +
  `Syscall::DeviceLeaseAttachDma = 96`, synchronous teardown on `revoke`/`Drop`),
  bounded live PCI hotplug (`HPHG` v1 + `[84..100 MiB)` dynamic DMA slots inside
  `BOOT_DMA_POOL_LEN = 100 MiB` + `Syscall::PciHotplugTrigger = 98`), MSI-X/MSI/INTx
  + `DmaPoolGrant` handoff, and zero-bus-traffic `HPIN` v1 inventory (`pci -v`,
  `pci --iommu`). Zero PCI enumeration remains in the kernel
  (`tools/check-kernel-no-pci.py`).
- ✅ **Userspace NVMe & mutable `HxFS v9`**: Ring-3 `driver-host-nvme` +
  `hxfs-service` with multi-level `BTIN` B+-tree internal nodes, BLAKE3-256
  default Hxblob hashing, the zero-heap `HxC` v1 codec (`COMPRESSION_HXC = 3`),
  CoW checkpoints, AES-GCM extent encryption (96-bit nonces), LZ4 compression, random-offset
  RMW writes & `truncate`, symlinks (`O_NOFOLLOW`), POSIX modes (`chmod`),
  `StatFs`, persistent named snapshots, journal replay, power-fail recovery,
  online `scrub`/`fsck`, and explicit `v6`/`v7`/`v8 → v9` migration
  (`tools/hxfs-migrate --commit`).
- ✅ **Zero-Heap Ring-3 USB 3.x (`xHCI`), HID Report Mice & FAT32 `/mnt/usb0`**:
  `#![forbid(unsafe_code)]` `huesos-usb` (xHCI 1.x rings/contexts, periodic
  `Max ESIT Payload`, USB 2.0/3.x Hub, HID Boot Keyboard, multi-interface HID
  Report Descriptor `0x22` `HidMouseDecoder` supporting Report IDs and
  8/12/16/32-bit relative & absolute axes, BOT SCSI, USB Bluetooth HCI, and
  `TrbCompletionTable` futures) + zero-heap `driver-host-xhci` under hardware
  IOMMU isolation, PS/2 + USB keyboard/mouse multiplexing in `driver-manager`,
  zero-bus-traffic `HUSB` v1 inventory (`lsusb`), and `#![forbid(unsafe_code)]`
  `huesos-fat` (FAT16/FAT32 + VFAT LFN R/W) transparently mounted at `/mnt/usb0`.
- ✅ **HIVE Compiled Registry (`.hcr` v1)**: standalone zero-dependency
  `hive/` subtree (`hive-reader`, `hive-core`, `hive-host`) shared by
  `huesos-bootux`, Win64 `advapi32.dll`, `huesos-hive` (optional AES-256-GCM
  `crypto` feature), Ring-3 `hived`, and `hivectl`, with canonical
  `hive-merkle-v1` roots, real DAG commits, `.hrl`/modified-JSON compilers,
  and hardened line framing (`docs/HIVE_FORMAT.md`, `docs/HIVE_TRANSPORT.md`).
- ✅ **Dynamic ELF64 & Native Win64 PE32+ loaders**: `/lib/ld-huesos.so`
  (`BIND_NOW`, full `RELRO`, TLS, `canvas_dlopen_*`, shared `/lib/libcanvas.so`)
  and `/lib/ld-pe.so` + native `x86_64-huesos-pe64` system DLLs (`ntdll.dll`,
  `kernel32.dll`, `ucrtbase.dll`, `msvcrt.dll`, `ws2_32.dll`, `bcrypt.dll`,
  `advapi32.dll`) with Ring-3 `GS_BASE` (`TEB`/`PEB`), `.pdata`/`.xdata` SEH
  unwinding (`huesos-pe`), deadlock-free `huesos_pe::srwlock`, and read-only
  `win64.hcr` registry redirection.
- ✅ **Userspace Networking, Wi-Fi, TLS 1.3 & `surf` Web Browser**:
  `#![forbid(unsafe_code)]` `huesos-net` (`Ethernet`/`ARP`/`IPv4`/`ICMP`/`UDP`/
  `DHCP`/`DNS`/`TCP`) inside `net-service` (VirtIO 1.0 Modern PCIe NIC +
  `wlan-service` dual-uplink), `huesos-ieee80211` + `huesos-wpa` (`WPA2-PSK` /
  `AES-128-CCMP`) + `huesos-rtw88` (`RTL8821CE` PCIe HAL), pure-Rust `huesos-tls`
  (TLS 1.3 + X.509v3 CA verification powering `/bin/curl.elf`), and
  `#![forbid(unsafe_code)]` `huesos-web` powering `/bin/surf.elf` (HTML5/CSS,
  `gzip`/`deflate`, inline `PNG`/`JPEG`/`BMP`/`GIF` TrueColor images, Reader
  Mode, forms, and full USB mouse navigation).
- ✅ **Bluetooth Classic (`RTL8821CE`) & Userspace Audio (`VirtIO-Sound` / `A2DP`)**:
  `#![forbid(unsafe_code)]` `huesos-bt` + `btl-service` (`btrtl` USB-HCI
  firmware loader, SSP Just-Works, L2CAP, SDP, `btsnoop`, PTA coex) and
  `#![forbid(unsafe_code)]` `huesos-audio` + `audio-service` + zero-heap
  `driver-host-snd` (`HARB` SPSC VMO mixer, `A2DP` `SBC` + `AVRCP`, `aplay`,
  `audioctl`, `btctl`, and Freedoom SFX + OPL2 music).
- ✅ **Embedded Controller & native battery/fan control (`PRs #327–#331` + BIG EC
  Update)**: Ring-3 `driver-host-ec` with kernel `IoPort` grants for the ACPI EC
  channel (`0x62`/`0x66`), a broker `EmbeddedControl` OpRegion handler so the
  **native DSDT** `_BIF`/`_BST` battery methods run unchanged (`acpi -b`),
  read-only ITE chip-ID probing via `0x2E`/`0x2F` plus GodMode chip-ID read, a
  read-only 256-cell EC RAM sweep, and full EC RAM control on the **real
  reverse-engineered Infinix register map** (live-tested on the user's
  laptop): `ecctl fan <0..200|auto|turbo>` with a 60 s fan-guard watchdog,
  `sensors`, `charge-limit`, `wake` (S5 alarm), `led`, `fn-lock`, `ec-reset`,
  `gm-read` (GodMode, read-only) and raw `get`/`set` — every write logged,
  `selftest` sim-only. The EC firmware flash is never written and GodMode is
  read-only — no flash command and no GodMode write exist in the wire
  protocol; the model flags the `0xDC` flash command and GPIO power-rail
  writes as violations. QEMU-gated by `ec_sim=1`
  (`scripts/ci-qemu-ec-sim.sh`).
- ✅ **Interactive userland & cross-platform `hsh` (`terminal`, `hsh/`, `huesos-std`, 54 `coreutils` binaries)**:
  buffered dirty-row truecolor terminal (`Cozette 6×13` & `8×8` ASCII + Cyrillic
  + box-drawing glyphs, `12×18` pixel mouse cursor, SGR 1006 mouse tracking),
  cross-platform `hsh` (`hsh/crates/hsh-core` + `hsh/crates/hsh-linux` + `/bin/hsh.elf`)
  with Fish-style highlighting/completion, scripting, structured `Table`
  converters (`from-json`, `from-tsv`, `from-csv`, `from-cols`, `to-json`, `to-csv`),
  N-stage streaming pipelines, job control/`Ctrl-C`, and unified `@caps(...)`
  capability attenuation (HuesOS capability handles + fail-closed Linux Landlock LSM
  & Seccomp-BPF; `cargo install --path hsh/crates/hsh-linux`), 64-slot cached
  Scudo-hardened `huesos-std`, full-screen truecolor `btop`, `fdisk`, `surf`,
  and `nano` TUI studios, Snake, and Freedoom.

## Known Limitations & Open Production Gates

See [docs/ROADMAP.md](docs/ROADMAP.md) for the complete technical Production OS
checklist:

- **Installer & power-transition qualification beyond one laptop:** the self-hosted
  UEFI/NVMe installer (`/bin/install.elf`, A/B ESP, rollback-safe) and ACPI `S5`
  power-off / hardware `reboot` are implemented and QEMU-gated
  (`ci-qemu-installer-smoke.sh`, `ci-qemu-ab-rollback-smoke.sh`,
  `ci-qemu-power-transition-smoke.sh`); S5 power-off is also physically
  qualified on the Infinix YL51A5 ([docs/SHUTDOWN.md](docs/SHUTDOWN.md)), but
  neither the installer nor the power transitions have been qualified on
  additional bare-metal platforms yet.
- **Storage & PCI production gates remain `false`:** `HxFS v9` format freeze
  awaits proven stability on physical NVMe hardware (read/write, reboot
  persistence, soak, and clean `scrub`/`fsck`; external third-party review is
  not required — see [docs/STORAGE_PRODUCTION_GATE.md](docs/STORAGE_PRODUCTION_GATE.md)).
  PCI/IOMMU production readiness awaits AMD-Vi interrupt remapping (`Stage N.3`
  remainder; Intel VT-d IRTE is implemented), QMP hotplug soak (`Stage O.2`),
  and bare-metal qualification (`Stage O.3` in
  [docs/PCI_PRODUCTION_ROADMAP.md](docs/PCI_PRODUCTION_ROADMAP.md)). Bare-metal
  first boots on machines holding another OS should use `STORAGE_OFF=1` first.
- **Physical audio & NIC coverage:** PCIe audio currently drives `VirtIO-Sound`
  (plus Bluetooth `A2DP`); native `Intel HDA / Azalia` (`04:03:00`) for physical
  laptop speakers and wired PCIe Ethernet `DriverHost`s remain open.
- **USB class coverage:** USB 2.0/3.x Hubs, HID Boot Keyboards, Report-Protocol
  & Boot-Protocol HID Mice (`0x22` Report Descriptors), Bluetooth USB-HCI, and
  BOT mass-storage drives work end-to-end ([docs/USB_XHCI.md](docs/USB_XHCI.md));
  isochronous endpoints and UASP remain open.
- **Scheduler, quotas & networking polish:** hardware `CR3` `PCID`/`INVPCID`
  activation, per-handle hard caps & page-table frame charging in `Job` quotas
  ([docs/QUOTAS.md](docs/QUOTAS.md)), supervisor service restart policies, and
  Wi-Fi/DHCP reconnect resilience remain active production work.
- **Display model:** bitmap ASCII/Cyrillic/box-drawing terminal glyphs and 24-bit
  TrueColor cell blits only (no GPU 3D acceleration or window compositor).

## Quick Start

```bash
# Restore pinned Rust toolchain, QEMU, swtpm, cargo-audit/cargo-fuzz on Ubuntu/Debian
bash scripts/restore-dev-env.sh
source "$HOME/.cargo/env"

# Enforce safety budget, lock ranks, policy crates, doc links, and formatting
make audit-check

# Run host unit tests across hardware-independent and policy crates
make test

# Build + package a bootable UEFI ISO + boot in QEMU (SMP 2)
make run
make run PROFILE=release
```

See [docs/BUILD.md](docs/BUILD.md) for full build profiles (`iso-release` vs
`boot-selftest`) and [docs/TESTING.md](docs/TESTING.md) for QEMU smoke/soak and
sanitizer suites. Building on Windows — officially recommended: **WSL2 with Ubuntu/Debian**;
see [docs/BUILD_WINDOWS.md](docs/BUILD_WINDOWS.md) (WSL2 path plus a
best-effort native Windows path with a `windows-latest` CI build proof).

## Documentation Map

Start at [docs/INDEX.md](docs/INDEX.md) and [docs/STATUS.md](docs/STATUS.md):

- **Core kernel & SMP:** [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md),
  [docs/SCHEDULER_V2.md](docs/SCHEDULER_V2.md), [docs/SMP_V2.md](docs/SMP_V2.md),
  [docs/USER_MEMORY.md](docs/USER_MEMORY.md), [docs/FAULTS_AND_PANIC.md](docs/FAULTS_AND_PANIC.md),
  [docs/LOCK_ORDER.md](docs/LOCK_ORDER.md), [docs/UNSAFE_AUDIT.md](docs/UNSAFE_AUDIT.md).
- **ACPI, PCI, IOMMU, USB & storage:** [docs/ACPI_RING3.md](docs/ACPI_RING3.md),
  [docs/PCI_MANAGER_ARCHITECTURE.md](docs/PCI_MANAGER_ARCHITECTURE.md),
  [docs/PCI_PRODUCTION_ROADMAP.md](docs/PCI_PRODUCTION_ROADMAP.md),
  [docs/IOMMU_VTD.md](docs/IOMMU_VTD.md),
  [docs/USB_XHCI.md](docs/USB_XHCI.md),
  [docs/NVME.md](docs/NVME.md), [docs/HXFS_DESIGN.md](docs/HXFS_DESIGN.md),
  [docs/STORAGE_PRODUCTION_GATE.md](docs/STORAGE_PRODUCTION_GATE.md).
- **Userspace, loaders, audio/BT, EC & web:** [docs/USERSPACE.md](docs/USERSPACE.md),
  [docs/SHELL_AND_STD.md](docs/SHELL_AND_STD.md),
  [docs/EXECUTABLE_LOADERS.md](docs/EXECUTABLE_LOADERS.md),
  [docs/NETWORKING.md](docs/NETWORKING.md),
  [docs/AUDIO_AND_BTL.md](docs/AUDIO_AND_BTL.md),
  [docs/EC_INFINIX_YL51A5.md](docs/EC_INFINIX_YL51A5.md),
  [docs/SURF_BROWSER.md](docs/SURF_BROWSER.md),
  [docs/OPERATIONS.md](docs/OPERATIONS.md).
- **Hardware, build & roadmap:** [docs/HARDWARE.md](docs/HARDWARE.md),
  [docs/BUILD.md](docs/BUILD.md), [docs/BUILD_WINDOWS.md](docs/BUILD_WINDOWS.md),
  [docs/ROADMAP.md](docs/ROADMAP.md), [docs/PRODUCTION_ROADMAP.md](docs/PRODUCTION_ROADMAP.md).

## Project Structure

```text
HuesOS/
├── crates/
│   ├── huesos-boot, huesos-kernel, huesos-arch, huesos-hal, huesos-pmm, huesos-alloc
│   ├── huesos-object, huesos-syscalls, huesos-abi, huesos-sync, huesos-fb, huesos-bootux
│   ├── huesos-sched, huesos-lifecycle, huesos-proclife, huesos-handlemove,
│   │   huesos-waitset, huesos-extable, huesos-ioapic, huesos-iommu, huesos-quota, hues-async
│   ├── huesos-uacpi, huesos-pci, huesos-usb, huesos-tpm, huesos-nvme, huesos-gpt, huesos-fat
│   ├── huesos-hxfs, huesos-hxfs-proto, huesos-blobfs, huesos-amlscan, huesos-klog, huesos-blake2
│   ├── huesos-ec-vm, huesos-ec-proto
│   ├── huesos-net, huesos-tls, huesos-ieee80211, huesos-wpa, huesos-rtw88,
│   │   huesos-bt, huesos-audio, huesos-eth, huesos-web
│   ├── huesos-elf, huesos-pe, huesos-scudo, huesos-hsh, huesos-hive
│   ├── huesos-gfx-proto, huesos-hexagon, huesos-win-sys, huesos-i2c-hid, huesos-touch
│   ├── huesos-decoder-fuzz, huesos-scudo-fuzz
│   └── huesos-userspace/
│       ├── libcanvas, huesos-std
│       ├── init, driver-manager, hived, acpi-manager, pci-manager, uacpi-runtime
│       ├── driver-host-input, driver-host-nvme, driver-host-xhci, driver-host-snd,
│       │   driver-host-eth, driver-host-ec, driver-host-gpu, driver-host-win64,
│       │   driver-host-touchpad, ec-sim,
│       │   hxfs-service, key-broker, shutdown-broker, pci-hotplug-test
│       ├── net-service, wlan-service, btl-service, audio-service
│       ├── huekrnl, huesos-gfx-client (huegfx.dll)
│       ├── ld-huesos, ld-pe, win64-runtime (ntdll, kernel32, ucrtbase, msvcrt, ws2_32, ...)
│       └── terminal, hsh-bin, coreutils (54 binaries), fdisk, install, doom, fault-probe
├── hive/                  # Standalone zero-dep HIVE subtree (hive-reader, hive-core, hive-host)
├── hives/                 # Shipped .hrl sources & compiled .hcr registries (init, services, drivers, win64)
├── hsh/                   # Standalone zero-dep hsh shell subtree
├── scripts/               # QEMU CI gates, ISO/HBI builders, dev-env bootstrap
├── tools/                 # Safety/lock/policy gates, hbi-gen, hivectl, hxfs-migrate, benchmarks
├── third_party/           # Vendored Limine, OVMF, uACPI, RTL8821C FW, DoomGeneric, Freedoom, CA bundle
├── docs/                  # Subsystem contracts, status map, and production gates
└── Makefile
```

## Contributing & Licensing

See [CONTRIBUTING.md](CONTRIBUTING.md) for strict safety-budget, lock-ordering,
and verification rules (`make audit-check` must never regress).

First-party HuesOS Rust code is MIT-licensed (`LICENSE`). Third-party vendored
components retain their upstream licenses: DoomGeneric (`GPL-2.0-only`, isolated
userspace binary), Freedoom (`BSD-3-Clause`), Limine (`BSD-2-Clause`), OVMF/edk2
(`BSD-2-Clause-Patent`), uACPI (`MIT`), Linux/Realtek `rtw88`/`rtl_bt`
redistributable firmware (`LICENCE.rtlwifi_firmware.txt`), and Mozilla root
certificates (`MPL-2.0`).
