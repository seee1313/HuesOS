# HuesOS status and evidence map

Status reviewed against `main` at `f471a0b` (2026-12-09; through PR #311), plus
the bare-metal PCIe/NVMe fix branch `fix/baremetal-pci-nvme` at `8559b85`. This is a
versioned snapshot, not a live dashboard and not a claim that every current CI
job passed. Docs-only follow-ups do not change implementation status.

## Read this first

**Diagnostics without a UART.** HuesOS keeps its text log in a kernel ring
(`huesos-klog`, `Syscall::SystemLogRead`) and ships `dmesg`, so a machine with no
serial port can still show its own boot log. See [DMESG.md](DMESG.md).

Implementation, host tests, QEMU evidence, and physical hardware evidence are
separate dimensions. A workflow definition is a configured gate, not its result.
A checked box in a roadmap is not a release approval.

| Area | Implemented boundary | Host coverage / QEMU gate | Physical evidence / remaining boundary |
| --- | --- | --- | --- |
| Boot and ring3 | Limine UEFI base-rev-3, independent PML4s, W^X ELF/PE launch, capability syscalls, Scudo userspace heap (`huesos-scudo` with 64-slot FIFO/best-fit secondary cache) | Host ELF/PMM/Scudo/object suites; `scripts/ci-qemu-smoke.sh` checks ring3, VMO, IPC, `std-smoke`, and `hsh` startup smokes | One MSI Modern 15 B5M smoke report (`STORAGE_OFF=1`); standalone UEFI/NVMe installer and ACPI `S5` power-off / `reboot` remain open |
| Signed boot image | HBI v2.2 Ed25519 verification, KeyBroker one-shot volume key handoff, TPM unseal path | `scripts/ci-qemu-hbi-signature-smoke.sh`, `ci-qemu-secure-boot-smoke.sh`, `ci-qemu-tpm-sealed-key-smoke.sh`, `ci-qemu-key-broker-fail-smoke.sh` | Optional Encrypted-Volume Hardware Profile requires physical Secure Boot/TPM PCR verification where hardware-sealed encryption is claimed |
| User-copy & CPU hardening | Bounds/page-table validation, process memory lock, `.ex_table` recoverable copies, sealed `UserRecord` allowlist, SMEP/SMAP/UMIP enablement | Syscall/extable host suites; `scripts/ci-qemu-extable-smoke.sh` and `scripts/ci-qemu-smep-smap-smoke.sh` | Real-CPU feature evidence must distinguish enabled hardware controls from degraded mode |
| Objects, processes & quotas | `RefAccount` registry, `ProcessLifecycle`, exit ports, foreign `ProcessTerminate`, deferred teardown, bounded graveyard, hierarchical `Job` VMO/CPU/IPC quotas | Policy/object host suites (`huesos-lifecycle`, `huesos-proclife`, `huesos-quota`, `huesos-handlemove`, `huesos-waitset`), 4096-exit graveyard tests, 32-exit init probe | Per-handle hard caps, page-table metadata charging, and long-haul cancellation storms remain open |
| Scheduler v2 & SMP v2 | `MAX_CPUS = 256`, `MAX_TASKS = 8192`, generation-tagged `TaskId`/`TaskDirectory`, single-writer per-CPU runqueues + bitmap `TaskInbox`, two-level `Job`→`Thread` EEVDF + CBS reservations over `TscClock`, `x2APIC`/`xAPIC` 32-bit APIC IDs, `CPUID 0x1F/0x0B` topology, AP `IA32_PAT` sync (`WC`), `XSAVE`/`FXSAVE` SIMD, 16 KiB guard-paged `NX` stacks, `CR4.PCIDE` + `INVPCID` + `PcidTable` (`1..=4095`) + per-`CR3` `tlb_gen` lazy shootdowns, `IA32_TSC_DEADLINE`/LAPIC timer, futexes, and topology-aware idle pull | `huesos-sched` host suite (EEVDF, CBS, `TaskDirectory`, `PcidTable`, `SmtCoreGate`); QEMU debug/release SMP 1/2/4/8 boot, soak, and `ci-qemu-e1000e-pcid-smoke.sh` (`+pcid,+invpcid`) gates | Cross-SMT core-scheduling barriers and multi-platform bare-metal latency benchmarks remain open |
| IRQ routing | Multi-controller IOAPIC route manager, dynamic vectors, typed IRQ/GSI objects, level ACK | `huesos-ioapic` host suite; `scripts/ci-qemu-ioapic-delivery.sh`; `scripts/ci-qemu-irq-level-smoke.sh` | Bare-metal multi-IOAPIC and non-QEMU device GSI coverage remain open |
| ACPI, PCI Manager, VT-d / AMD-Vi IOMMU & Hotplug (`AP-0..AP-24`, `K.2`, `N.2`) | Immutable ACPI archive v2 + broker; Ring-3 `uacpi-runtime` & `acpi-manager` (`HMCF`, `HPCI` v2 `_SEG`/`_BBN`/`_CRS`/`_PRT`/`_OSC`, `HIOM` `DMAR`/`IVRS`, FADT SCI `INIT_ACPI_SCI_IRQ_HANDLE` → `SCI -> GPE -> Notify` hotplug bridge over `pci-hotplug-events`); sole config executor `pci-manager` (ECAM + forced-legacy, `B.4` write policy, live BAR/bridge planner with rollback & hotplug reserves, `HPIN` v1 `pci -v`, bounded `HPHG` v1 hotplug ingestion & generation-bound `DriverHost` handoff/rollback/teardown), kernel `DeviceLease` + `PORT_PACKET_DEVICE_GONE`, authoritative `[84..100 MiB)` dynamic hotplug DMA slots inside `BOOT_DMA_POOL_LEN = 100 MiB`, Intel VT-d (`DMAR`) & AMD-Vi (`IVRS`) hardware DMA domains (`huesos-iommu` + `vtd.rs`/`amd_vi.rs`, synchronous teardown on `revoke`/`Drop`, `RMRR`/`IVMD`, `FRCD`/Event Log fault drain, `pci --iommu`), `Syscall::PciHotplugTrigger = 98`, MSI-X/MSI/INTx + `DmaPoolGrant` driving `driver-host-nvme`/`driver-host-xhci`/`driver-host-snd`/`driver-host-eth`/`net-service` (`VIRTIO_F_ACCESS_PLATFORM`)/`wlan-service`; kernel PCI scan removed (`tools/check-kernel-no-pci.py`) | `huesos-abi`, `huesos-pci`, & `huesos-iommu` host suites (hotplug storms, rebalance fault injection, `HPHG` v1, `DMAR`/`IVRS`, VT-d & AMD-Vi codecs/domains); ASan `test-uacpi-runtime.sh`; QEMU `ci-qemu-smoke.sh` (`pci-hotplug-test` syscall 98), `ci-qemu-pci-mediation-smoke.sh`, `ci-qemu-acpi-restart-smoke.sh`, `ci-qemu-e1000e-pcid-smoke.sh`, & 3-leg `ci-qemu-iommu-vtd-smoke.sh` (`intel-iommu` + `amd-iommu` + `Trusted` fallback) | 1,000-cycle QMP Root-Port `device_add`/`device_del` soak (`O.2`), live `QuiesceRemap` driver (`M.2`), interrupt remapping (`N.3`), and bare-metal qualification (`O.3`) remain open; `PCI production-ready = false` |
| NVMe & `HxFS v7` | Ring-3 `driver-host-nvme` + mutable `HxFS v7` (`AES-GCM` 64-bit extent nonces, `LZ4`, `Hxblob`, random-offset RMW, `truncate`, symlinks, `chmod`, `StatFs`, persistent named snapshots, journal replay, `scrub`/`fsck`, explicit `v6 → v7` migration) | Host `huesos-nvme`/`huesos-hxfs`/GPT suites, `migration-check`, benchmark gate, and QEMU `gcm-inject`/`crc-inject`/`no-tpm`/`powerfail`/`shutdown-cycle`/`stress`/`long-soak` | Real-hardware NVMe `HxFS v7` stability proof (read/write, reboot persistence, soak, clean `scrub` + `fsck`) and owner format freeze remain open (external third-party review not required); `storage production-ready = false` |
| Loaders & Win64 PE32+ | Static `huesos-elf`, dynamic `/lib/ld-huesos.so` (`BIND_NOW`, `RELRO`, TLS, `canvas_dlopen_*`, `libcanvas.so`), and native Win64 PE32+ (`huesos-pe` + `/lib/ld-pe.so` + `ntdll`/`kernel32`/`ucrtbase`/`msvcrt`/`ws2_32`/`bcrypt`/`advapi32`, `GS_BASE` `SwapGsGuard`, `.pdata`/`.xdata` SEH unwind) | `huesos-elf` & `huesos-pe` host suites; QEMU dynamic ELF (`dyn-rust-smoke`, `dyn-c-smoke`, `smoke-plugin`) and Win64 PE32+ selftest gates | Subset of Win32/NT console, file, sync, CRT, and Winsock APIs; GUI/Win32k/COM subsystems are not claimed |
| Networking, GbE (`driver-host-eth`), Wi-Fi, TLS 1.3 & Web (`surf`) | `#![forbid(unsafe_code)]` `huesos-net` (`Eth`/`ARP`/`IPv4`/`ICMP`/`UDP`/`DHCP` `T1`/`T2`/`DNS`/`TCP` + passive `TcpListener`), `#![forbid(unsafe_code)]` `huesos-eth` + zero-heap Ring-3 `driver-host-eth` (`Intel e1000e`/`I219` & `Realtek r8169` under `[80..84 MiB)` IOMMU `DeviceLease`), `net-service` (VirtIO 1.0 + `eth0` + `wlan0` multi-uplink), `huesos-ieee80211` + `huesos-wpa` (`WPA2-CCMP` 4-way + 2-way `GTK` rekey) + `huesos-rtw88` (`RTL8821CE` + beacon-loss/auto-reconnect) in `wlan-service`, pure-Rust `huesos-tls` (TLS 1.3 + X.509v3 CA validation), and `#![forbid(unsafe_code)]` `huesos-web` powering `/bin/surf.elf` | Host + ASan suites across `huesos-net`, `huesos-eth`, `huesos-ieee80211`, `huesos-wpa`, `huesos-rtw88`, `huesos-tls`, and `huesos-web`; QEMU `boot-selftest` + `scripts/ci-qemu-e1000e-pcid-smoke.sh` exercise VirtIO, VT-d-isolated `e1000e` DHCP/ICMP, `TcpListener`, simulated 802.11 WPA2, and TLS | IPv4 stack (no IPv6); physical `RTL8821CE` RF soak and physical `e1000e`/`r8169` bare-metal NIC qualification remain open |
| Bluetooth Classic & Audio | `#![forbid(unsafe_code)]` `huesos-bt` + `btl-service` (`RTL8821CE` `btrtl` USB-HCI firmware uploader, SSP Just-Works, L2CAP, SDP, `btsnoop`, PTA coex) and `#![forbid(unsafe_code)]` `huesos-audio` + `audio-service` + zero-heap `driver-host-snd` (`VirtIO-Sound` PCIe `[68..72 MiB)` `DmaPool`, `HARB` SPSC VMO mixer, `A2DP` `SBC` + `AVRCP`, `btctl`/`audioctl`/`aplay`, Doom SFX & OPL2) | `huesos-bt`, `huesos-audio`, and `huesos-abi` host + ASan suites; QEMU `boot-selftest` virtual HCI/A2DP and `VirtIO-Sound` smoke | Physical `RTL8821CE` USB Bluetooth + `A2DP` bare-metal test and native PCIe `Intel HDA / Azalia` (`04:03:00`) laptop speaker driver remain open |
| USB 3.x (`xHCI`), HID & FAT32 `/mnt/usb0` | `#![forbid(unsafe_code)]` `huesos-usb` (xHCI 1.x rings/contexts, periodic `Max ESIT Payload`, Ch9, Hub, HID Boot Keyboard, multi-interface `0x22` HID Report Descriptor `HidMouseDecoder` for Report IDs & 8/12/16/32-bit relative/absolute axes, BOT SCSI, USB Bluetooth HCI, `(slot, dci)` `TrbCompletionTable` futures) + `#![forbid(unsafe_code)]` `huesos-fat` (FAT16/FAT32 + VFAT LFN R/W), zero-heap Ring-3 `driver-host-xhci` (`[72..76 MiB)` IOMMU-isolated `DmaPool`), `driver-manager` PS/2+USB keyboard/mouse mux + `/dev/block/usb0` + `HUSB` v1 VMO (`lsusb`), and `/mnt/usb0` VFS mount | `huesos-abi::usb`, `huesos-usb`, & `huesos-fat` host + ASan suites; `scripts/ci-qemu-usb-xhci-smoke.sh` (Q35 `intel-iommu` + `qemu-xhci` + `usb-hub` + QMP `usb-kbd` + `usb-mouse` SGR 1006 motion/click + MBR/FAT32 `/mnt/usb0` LFN R/W persistence) | Isochronous endpoints, non-pointer arbitrary HID usages, UASP, and physical xHCI controller qualification remain open |
| Display, `hsh` & userland | Kernel capability-gated `huesos-fb` (`src_stride` dirty blits), buffered truecolor `terminal` (`Cozette 6×13`/`8×8` ASCII + Cyrillic + box-drawing glyphs, `12×18` pixel mouse cursor, SGR 1006 mouse events), `hsh` (`@caps`, N-stage pipes, scripting, job control), `huesos-std`, 50 `coreutils` binaries, `surf`/`btop`/`fdisk`/`nano` TUIs, Snake, Freedoom | `huesos-fb` & `huesos-hsh` host suites; QEMU smoke + `ci-qemu-usb-xhci-smoke.sh` verify `std-smoke`, `hsh` pipes, SGR 1006 mouse, and terminal readiness | Bitmap ASCII/Cyrillic/box-drawing fonts only; no GPU 3D acceleration or window compositor claimed |

## Which documents are authoritative?

- **Current status overview:** this file ([STATUS.md](STATUS.md)).
- **Core kernel, scheduler & SMP:** [ARCHITECTURE.md](ARCHITECTURE.md),
  [SCHEDULER_V2.md](SCHEDULER_V2.md), [SMP_V2.md](SMP_V2.md),
  [USER_MEMORY.md](USER_MEMORY.md), [OBJECT_LIFECYCLE.md](OBJECT_LIFECYCLE.md),
  [DYNAMIC_PROCESSES.md](DYNAMIC_PROCESSES.md), [TASK_GENERATIONS.md](TASK_GENERATIONS.md),
  [IOAPIC_ROUTING.md](IOAPIC_ROUTING.md), [QUOTAS.md](QUOTAS.md).
- **ACPI, PCI, IOMMU, USB, storage, audio/BT & networking:** [ACPI_RING3.md](ACPI_RING3.md),
  [UACPI.md](UACPI.md), [PCI_MANAGER_ARCHITECTURE.md](PCI_MANAGER_ARCHITECTURE.md),
  [PCI_PRODUCTION_ROADMAP.md](PCI_PRODUCTION_ROADMAP.md), [IOMMU_VTD.md](IOMMU_VTD.md),
  [USB_XHCI.md](USB_XHCI.md), [NVME.md](NVME.md),
  [HXFS_DESIGN.md](HXFS_DESIGN.md), [STORAGE_PRODUCTION_GATE.md](STORAGE_PRODUCTION_GATE.md),
  [NETWORKING.md](NETWORKING.md), [AUDIO_AND_BTL.md](AUDIO_AND_BTL.md),
  [SURF_BROWSER.md](SURF_BROWSER.md).
- **Userspace, loaders & tools:** [USERSPACE.md](USERSPACE.md),
  [SHELL_AND_STD.md](SHELL_AND_STD.md), [EXECUTABLE_LOADERS.md](EXECUTABLE_LOADERS.md),
  [OPERATIONS.md](OPERATIONS.md).
- **Verification & physical hardware:** [TESTING.md](TESTING.md),
  [HARDWARE.md](HARDWARE.md). Listing host hardware in `HARDWARE.md` never
  implies HuesOS exercised every device on that board.
- **Active work queues:** [ROADMAP.md](ROADMAP.md),
  [PRODUCTION_ROADMAP.md](PRODUCTION_ROADMAP.md),
  [ARCHITECTURE_ROADMAP.md](ARCHITECTURE_ROADMAP.md).

See [INDEX.md](INDEX.md) for a newcomer reading order.

## Maintenance contract

When changing a subsystem boundary, update both its contract document and this
snapshot in the same PR. Record implementation, host tests, QEMU gates, and
bare-metal evidence separately; never turn a configured gate into a pass or
claim production readiness while release blockers remain open.
