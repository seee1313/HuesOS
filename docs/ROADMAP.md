# HuesOS Technical Production Roadmap

**Snapshot baseline:** `main` at `cb4a7bf` (2027-01-01; through PR #377).

Authoritative implementation and evidence boundaries live in [STATUS.md](STATUS.md).
Subsystem gate details live in [STORAGE_PRODUCTION_GATE.md](STORAGE_PRODUCTION_GATE.md)
(with historical stage logs in [PRODUCTION_ROADMAP.md](PRODUCTION_ROADMAP.md))
and [PCI_PRODUCTION_ROADMAP.md](PCI_PRODUCTION_ROADMAP.md).

## Roadmap Charter (Strictly Technical Scope)

This document tracks **only the technical engineering requirements needed to turn
HuesOS into a self-sustaining Production OS on real `x86_64` hardware**. It
deliberately excludes hobbyist demos, non-essential bundled applications, and
external ceremonial reviews.

Work is split into two concrete layers:

1. **Part I — Core OS Production Blockers:** platform, storage, power, resource
   isolation, fault-recovery, and hardware-safety mechanisms without which the
   OS cannot be deployed and operated unassisted on physical machines.
2. **Part II — Physical Hardware & Platform Profile:** real-silicon driver and
   firmware coverage required for practical bare-metal laptops and workstations,
   plus optional hardware-security profiles.

---

## Part I — Core OS Production Blockers (`Production v1.0` Gate)

### 1. Self-Hosted UEFI + NVMe Installation & Rollback-Safe Boot

HuesOS historically booted only as a Live/RAM image (`BOOTFS`) or by mounting
an existing HxFS partition (`GUID_HXFS_V7` GPT type, currently `HxFS v9` format);
deploying its own boot chain onto an internal drive from userspace was the gap
this section closed.

> **Status (2026-12-04):** the full chain is now verified end-to-end by
> `scripts/ci-qemu-installer-smoke.sh` (release, smp 2): bare-disk GPT layout,
> FAT32 ESP population (A/B slots, hash-locked `limine.conf`), kernel + signed
> HBI write-verify, atomic slot flip, live HxFS mount without reboot, and a
> cold boot from the installed ESP that activates the ESP boot state and
> confirms boot health — with no installer re-run despite the baked
> `install.auto=1`. Two firmware-compat fixes were needed along the way: the
> ESP geometry must clear EDK2's 65 525-cluster FAT32 floor, and FAT32 chain
> terminators must use the spec EOC band (0x0FFF_FFF8+), which EDK2 enforces.
> The rollback half now has its own fault-injection gate,
> `scripts/ci-qemu-ab-rollback-smoke.sh`: it installs twice (the second
> install over a host-hidden HXFS GPT entry produces the dual-entry conf
> rollback requires), hard-kills the VM between the ESP marker pass and the
> health point to simulate a boot that died before confirmation, then proves
> the next boot swaps the conf back to the fallback slot (`/default_entry`,
> backup copy and marker pair asserted on disk), and the boot after that
> adopts the rolled-back slot without a second rollback.

- **Standalone bare-metal installer (`/bin/install.elf`) (done, QEMU-verified
  2026-12-04):** partition/select a
  target GPT range (`GUID_HXFS_V7`) without disturbing coexisting EFI or user
  data partitions, format the current HxFS linear format (`HxFS v9`), and
  populate the target FAT32 EFI System Partition (`GUID_ESP`) with
  `BOOTX64.EFI`, `limine.conf`, `huesos-boot`, and
  the signed `huesos.hbi` image so the machine boots natively without external
  USB media. Bare-metal installation on physical hardware is still to be
  recorded.
- **Deterministic unformatted-NVMe boot & live mount:** distinguish a valid GPT
  disk lacking a `GUID_HXFS_V7` partition from a bare superfloppy volume in
  `hxfs-service`, report `storage:degraded` immediately from `driver-manager` to
  `init` (eliminating the 30-second splash timeout on unprovisioned drives), and
  support live post-`mkfs` mounting without requiring a reboot.
- **Atomic A/B `/boot` update slot (done):** the installer lays down an A/B
  ESP (`/slots/a`, `/slots/b`) with a dual-entry, hash-locked `limine.conf`
  and flips the active slot atomically (write-verify `limine.conf.new` +
  rename); DriverManager keeps `/boot-attempt`/`/boot-confirm` markers on the
  ESP and rolls the conf back to the fallback slot automatically when a boot
  never reaches the HxFS health point. Limine has no automatic
  kernel-panic fallback, so a panic before DriverManager runs is covered by
  the manual serial boot menu (`timeout: 3` + `serial: yes`) — UEFI Boot
  Loader Interface variables remain future work.

### 2. `HxFS v9` Real-Hardware Stability & On-Disk Format Freeze (`STORAGE_PRODUCTION_GATE.md`)

Mutable `HxFS v9` (`FORMAT_VERSION = 9`: universal multi-level `BTIN` B+-tree
internal nodes, BLAKE3-256 default `Hxblob` hashing, `HxC` v1 codec
`COMPRESSION_HXC = 3`, CoW checkpoints, 64-bit AES-GCM extent nonces, LZ4,
random-offset RMW, `truncate`, symlinks, `chmod`, `StatFs`, persistent named
snapshots, journal replay, online `scrub`/`fsck`, and `v6`/`v7`/`v8 → v9`
migration via `tools/hxfs-migrate --commit`) is implemented and verified under
host crash matrices and QEMU `powerfail` / `gcm-inject` / `crc-inject` /
`no-tpm` gates. The GPT partition type remains `GUID_HXFS_V7`.

- **Real-hardware NVMe stability proof (replaces external audit gates):** prove
  sustained, error-free `HxFS v9` operation on physical NVMe silicon — covering
  fresh partition formatting, multi-megabyte read/write/delete/snapshot churn,
  repeated clean `shutdown`/reboot persistence cycles, and post-soak `scrub` +
  `fsck` completing with zero errors. External third-party review is **not**
  required.
- **Long-haul soak & baseline delta check (`Stage E.3`):** run extended
  unattended endurance workloads without memory leaks, descriptor exhaustion, or
  throughput collapse.
- **Owner-approved `HxFS v9` format freeze:** lock the linear v9 on-disk layout
  once physical NVMe stability is recorded (`storage production-ready = true`).

### 3. Hardware Power State Control (`ACPI S5` Power-Off & `Reboot`)

**Implemented, QEMU-gated, and physically qualified on Infinix YL51A5.**
The interactive `hsh` commands `shutdown` / `poweroff` perform a graceful ACPI
S5 request, and `reboot` performs an orderly hardware reset. Init coordinates
HxFS checkpointing and driver quiesce, Ring-3 `acpi-manager`/uACPI evaluates
`_PTS(5)` and obtains the firmware `\_S5_` sleep types, and capability-gated
`shutdown-broker` authority passes the transition to the kernel. The kernel
uses FADT PM registers for S5 and FADT `RESET_REG` → x86 `0xCF9` → 8042 reset
fallbacks for reboot. Missing S5 support falls back to a software halt on bare
metal rather than guessing firmware values. Since PR #322 the S5 path is
degraded-load proof: `_PTS(5)`/`_SST(0)` are evaluated unconditionally and
`SLP_TYPa/b` are recovered from raw DSDT/SSDT AML by the shared
`huesos-amlscan` scanner (kernel `PM1a_CNT` fallback write) when the AML
namespace lacks `\_S5_`.

The end-to-end gate `scripts/ci-qemu-power-transition-smoke.sh` verifies HxFS
flush, a reboot into a second OVMF boot, and natural QEMU exit after S5. First
physical qualification: `seee1313`'s Infinix YL51A5 (AMI UEFI) confirms full
S5 soft power-off on bare metal. Record physical ACPI S5 and reboot
qualification per additional platform before claiming that hardware profile is
verified.

### 4. Kernel Resource Quotas, Lifecycle Hardening & Service Fault Recovery

A production microkernel must prevent a buggy or hostile Ring-3 process from
exhausting kernel memory or permanently wedging a subsystem.

- **Complete `Job` memory & handle accounting (`QUOTAS.md`):** enforce hard
  per-process/per-`Job` handle-table caps and charge user page-table frames and
  IPC message buffers against `Job` memory limits.
- **Sustained cancellation & teardown stress (`OBJECT_LIFECYCLE.md`):** close
  long-haul concurrent `WaitSet`/IPC cancellation and process-termination races
  without leaked KOIDs or graveyard growth.
- **Supervisor restart & re-bind policies (`driver-manager`):** extend bounded
  restart + capability re-handoff (already proven for `acpi-manager`) across
  non-critical services (`net-service`, `wlan-service`, `btl-service`,
  `audio-service`, and `driver-host-*`) so transient driver crashes recover
  without a full OS reboot.

### 5. PCIe / IOMMU Isolation Closure (`PCI_PRODUCTION_ROADMAP.md`)

Ring-3 `acpi-manager`, `pci-manager`, `DeviceLease` revocation, dynamic hotplug
DMA windows, Intel VT-d (`DMAR`) / AMD-Vi (`IVRS`) second-stage DMA page
tables, and Intel VT-d interrupt remapping (`IRTA`/`IRTE`, `GCMD.IRE`,
`Syscall::SystemIommuAllocIr = 102`) are active (`Stages A–M.1, N.1–N.3`;
AMD-Vi IR remains a compat-format stub).

- **AMD-Vi interrupt remapping (`Stage N.3` remainder):** extend the implemented
  Intel VT-d IRTE path to AMD-Vi IRT tables so untrusted DMA-capable PCIe
  endpoints cannot spoof arbitrary MSI/MSI-X vectors on AMD platforms under the
  Isolated Profile.
- **Hotplug endurance & bare-metal PCIe validation (`Stages M.2, O.2, O.3`):**
  close 1,000-cycle QMP Root-Port hotplug soak, wire one live `QuiesceRemap`
  driver, and record physical AMD/Intel PCIe + IOMMU (`pci --iommu`) bring-up
  without unhandled IOMMU faults.

### 6. Production Networking Resilience & CPU Context-Switch Efficiency (Implemented; Bare-Metal Qualification Open)

- **Link supervision & socket completeness (`NETWORKING.md`) — Implemented:** automatic
  `WPA2-PSK` 2-way group-key rotation (`GTK` rekey + RSC) and hardware beacon-loss
  AP disconnect/exponential-backoff reconnect recovery in `wlan-service`, `DHCPv4`
  `T1`/`T2`/expiry lease renewal in `net-service`, real `QueryArp`, and multi-client
  passive `TcpListener` (`NetOp::ListenTcp`) sockets (`huesos_std::net::TcpListener`).
- **Hardware `CR3` `PCID` / `INVPCID` activation (`SCHEDULER_V2.md`) — Implemented:**
  `huesos_sched::hw::PcidTable` (`1..=4095`) + `CR4.PCIDE` + `INVPCID` + Dekker-ordered
  per-`CR3` `tlb_gen` lazy shootdown wired into `huesos-arch` context switches and
  verified on SMP QEMU (`scripts/ci-qemu-e1000e-pcid-smoke.sh`).

### 7. Planned Next-Wave Tracks (Added post-HxFS v9)

- **Hive Security v2 (`HIVE_SECURITY_FUTURE.md`, `huesos-hive` / `hived`):**
  Ed25519-signed commit graph (`commit.hash` provenance verification without
  shared secrets), per-directory DEK wrapping via `key-broker`, strict 96-bit
  nonce + sequence-in-AAD discipline with per-generation HKDF, and asymmetric
  sealed values (X25519/AEAD recipient sealing) with zero-heap fuzz coverage.
- **`HxFS v9` Multi-Level Writer & Repair Closure (`PRODUCTION_ROADMAP.md`) — Implemented:**
  `FixedHxfsWriter::build_quota_tree_block` and `build_directory_tree_block`
  emit on-disk `ROOT (BTIN) -> LEAF` trees on overflow with recursive bounded
  mount/scrub traversal (`MAX_BTIN_DEPTH = 4`, `MAX_QUOTA_RECORDS = 128`,
  `QUOTA_LEAF_RECORDS = 64`), verified across remount; `tools/hxfs-scrub.py`
  now walks full metadata/`BTIN` trees and supports `--inject-bad-lba`, and
  `tools/hxfs-fsck.py` adds structured reports with consent-gated
  `--fix --yes/--confirm` derivable CRC32C repair.
- **TPM-Backed Key Provider (`PRODUCTION_ROADMAP.md` Track D.2, `VERIFIED_BOOT_TPM.md`):**
  wire `huesos-tpm` into `key-broker` alongside the bootloader key blob, with
  PCR-bound seal/unseal policies and negative/tamper tests.
- **Kernel-Side Per-Job Quotas & `O_DIRECT` VMO Bypass (`PRODUCTION_ROADMAP.md`) — Implemented:**
  `huesos-quota` tracks all 8 resources (`Memory`, `Handles`, `CpuTicks`,
  `Processes`, `Threads`, `Channels`, `StorageBytes`, `StorageObjects`) plus
  zero-heap `JobHxfsQuotaBridge`; `huesos-object` and `huesos-syscalls` enforce
  and roll back `Handles`, `Processes`, `Threads`, and `Channels` alongside
  `Memory`/`CpuTicks`; `huesos-hxfs` + `hxfs-service` replace the Stage B.4
  `O_DIRECT` deny stub with strict 4 KiB-aligned page-cache bypass
  (`validate_direct_io`, `read_file_at_direct`, `write_file_at_direct`,
  `InvalidArgs` on unaligned transfers, pre/post invalidation).
- **Dual-Backend PE32+ Execution (`EXECUTABLE_LOADERS.md`, `huesos-pe` / `ld-pe`) — Implemented:**
  alongside **Backend 1** (Win64 compatibility via `ntdll.dll`/`kernel32.dll`/
  `PEB`/`TEB`), **Backend 2** (`IMAGE_SUBSYSTEM_HUESOS = 17`) runs native
  HuesOS PE32+ executables directly against HuesOS syscalls via
  `HuesosPeBootInfo` (`extern "sysv64"`, zero Win32 DLLs, zero `PEB`/`TEB`),
  wired into `hsh-bin` and `scripts/ci-qemu-smoke.sh` (`/bin/native-pe-smoke.exe`).
- **Windows `.sys` Driver Sandbox & Driver Manager v2 ([WINDOWS_DRIVER_SANDBOX_ROADMAP.md](WINDOWS_DRIVER_SANDBOX_ROADMAP.md)) — Implemented (Phases 1–6 + HueKrnl Phases 1+2 + Phase 6a DXGK; full Phase 6b WDDM remains open):**
  Genode-style Ring-3 `driver-host-win64` isolation (private per-driver HIVE
  control plane + `sDDF`-style SPSC VMO data plane + strict IOMMU
  `DeviceLease`/IRTE + `ShadowProxy` recovery), dynamic Fuchsia DFv2-style
  `driver-index` & Node DAG with `native > win-sys` precedence, and phased
  bring-up for Ethernet/Wi-Fi (`ndis.sys`), Audio (`portcls.sys`), and GPU
  (`KMDOD` → thin `dxgkrnl.sys` shim). Phase 6a DXGK display-only shim landed in
  PR #376 (`huesos-win-sys/src/dxgk.rs`, host thunks, clean-room
  `huesos-test-dxgk` `.sys` fixture, QEMU DXGK smoke mode); the native GPU
  analogue is [HUEKRNL.md](HUEKRNL.md) (HDDM/HGFX, PRs #374/#375).

---

## Part II — Physical Hardware & Platform Profile

These items expand bare-metal device usability on real laptops and desktops
without altering core kernel invariants:

- **Native PCIe HD Audio (`Intel HDA / Azalia`, class `04:03:00`):** extend
  `driver-host-snd` alongside QEMU `VirtIO-Sound` with CORB/RIRB command rings,
  AFG codec widget discovery (`DAC → Pin Complex` + `EAPD` amplifier enable),
  and BDL DMA streaming for integrated Intel/AMD laptop speakers and headset
  jacks.
- **Bare-Metal Wireless & Wired Ethernet Qualification:** `#![forbid(unsafe_code)]`
  `huesos-eth` + zero-heap Ring-3 `driver-host-eth` (`Intel e1000e`/`I219` &
  `Realtek r8169`/`RTL8168` under IOMMU `DeviceLease`) is implemented and QEMU-verified
  (`ci-qemu-e1000e-pcid-smoke.sh`); physical RF soak on `Realtek RTL8821CE`
  (Wi-Fi + Bluetooth confirmed in daily use on Infinix YL51A5) and physical
  bare-metal NIC soak on `e1000e`/`r8169` hardware.
- **Laptop Input & ACPI Power Telemetry:** I2C-HID / PS/2 touchpad reporting
  into `driver-manager`'s unified pointer mux alongside USB HID mice, plus
  Ring-3 ACPI `PNP0C0A` battery (`_BIF`/`_BIX`, `_BST`) and thermal-zone
  (`_TMP`) telemetry. Status on Infinix YL51A5: thermal `_TMP` telemetry works
  (`acpi -t`, `btop`) and the battery works via the broker-mediated EC path
  (PR #329, below). The platform I2C(-HID) touchpad stack is implemented
  (DesignWare MMIO + `PNP0C50` discovery, IRQ-driven precision pointer pipeline;
  see [TOUCHPAD_I2C.md](TOUCHPAD_I2C.md)) and is queued for the tester's
  bare-metal confirmation, with USB HID as the fallback (the EC work below is
  complete; acceptance was locked 2026-12-22: host tests + a synthetic I2C-HID
  smoke in QEMU on a mock/sim I2C bus, plus a real-laptop check).
- **Native ITE EC driver (`driver-host-ec`, EC + battery + fan) — complete
  (PRs #327–#331):** see the
  dedicated machine-specific notes in
  [`EC_INFINIX_YL51A5.md`](EC_INFINIX_YL51A5.md) (the EC of the Infinix
  YL51A5, Ryzen 5 7430U — not any Intel board; `INTEL AL325A` is only the
  firmware's project codename). The `PNP0C0A` battery is served since
  PR #329: `_BIF`/`_BST` read the `EmbeddedControl` OpRegion, which the
  Ring-3 broker now routes to `driver-host-ec` instead of degrading as
  unsupported, so the native DSDT methods run unchanged. ACPI still never
  exports fan RPM/PWM ("птичьи права" per tester) — fan duty is controlled
  through `ecctl fan` instead.

  **Design decisions (2026-12-20, tester-confirmed).** *Hard limit, from
  the tester: EC RAM may be "damaged" by bad client behavior (it has been
  wedged before and recovered), but the EC firmware flash must NEVER be
  written — no ROM/flash commands, no ITE config-mode entry (the `0x87
  0x87` sequence on `0x2E`), nothing that can reflash, from any HuesOS
  component.* Sub-PR sequence, all merged:
  * **PR-1** (merged, PRs #327/#328): `huesos-ec-vm` + `huesos-ec-proto`,
    `ec_sim=1` kernel PIO loopback, `ec-sim` service + `ec_smoke` suite,
    QEMU boot smoke (`ci-qemu-ec-sim.sh`).
  * **PR-2** (battery, merged as PR #329): the broker `EmbeddedControl`
    handler serves the uACPI OpRegion so the **native DSDT** `_BIF`/`_BST`
    methods run unchanged (no synthesized battery data), `driver-host-ec`
    lives in userspace with kernel `IoPort` grants for `0x62`/`0x66`,
    acceptance = host tests + QEMU `ec_sim` smoke + `acpi -b` on bare
    metal.
  * **PR-3** (discovery, merged as PR #330): chip-ID probe via `0x2E`/`0x2F`
    (standard read-only ITE procedure: index registers `0x20..0x2F` only,
    never config mode), plus a read-only RAM sweep both at service start
    and on console command, results to log/docs.
  * **PR-4** (control, merged as PR #331): full control policy — fan PWM,
    brightness and hotkeys may write EC RAM from day one (RAM damage
    acceptable), with the flash prohibition above as the only absolute
    line. Ships: `RD_EC`/`WR_EC` console cell access (`ecctl get`/`set`),
    the named fan-duty write (`ecctl fan`, driver maps the cell by
    controller mode), every write logged, and a sim-only `ecctl selftest`
    control gate (real hardware gets no boot-time writes).
  * **BIG EC Update** (2026-12-24, merged): the tester's agent fully
    reverse-engineered this EC's firmware and live-tested the recovered
    registers on this machine (Linux live image) — the full register table
    now lives in [`EC_INFINIX_YL51A5.md`](EC_INFINIX_YL51A5.md) §6 and is
    the single source of truth for code, simulator and docs. Ships: the
    `huesos-ec-vm` model rewritten faithful to the real map (big-endian
    fan RPM `0x76..=0x77` and S5 alarm `0xE6..=0xE7`, factory command
    mailbox `0x30`/`0x32`/`0x33`, GodMode service channel `0xA3`/`0xA2`/
    `0xA4`/`0xA5` with XRAM alias and chip-ID, real `\_Qxx` query
    numbers, red-zone violations `FlashCommand`/`GpioRedZone`); the
    `ecctl fan` bug fixed (the real manual pair is `0x4F`/`0x4B` 0..=200 —
    the old `0x6d` write would not have controlled the fan on hardware);
    a 60 s fan-guard watchdog restoring auto mode (red zone #3: manual
    duty is obeyed even at 95 °C); new console commands `fan auto`/
    `fan turbo`/`sensors`/`charge-limit`/`wake`/`led`/`fn-lock`/
    `ec-reset`/`gm-read` (GodMode read-only — no GodMode write exists in
    the wire); CI gate extended (exactly 5 deliberate violations incl. the
    flash-entry command and a GPIO red-zone write against the model,
    GodMode chip-ID, sensors and gm-read console gates).

  **Open follow-ups:** record the bare-metal `acpi -b`, `ecctl id`,
  `ecctl dump`, `ecctl sensors`, `ecctl fan`/`fan auto`, `ecctl
  charge-limit`, `ecctl wake` and `ecctl gm-read 0x2000` results from the
  Infinix YL51A5 in [`EC_INFINIX_YL51A5.md`](EC_INFINIX_YL51A5.md); fan
  RPM/duty surfaces in `acpi`/`btop`; brightness and hotkey write cells are
  **deferred by tester decision (2026-12-22)** (the agent's `0x10`/
  `0xA6`/`0xA7`/GodMode `0x1806` findings make them cheaper) and also
  await the named AML fields from the raw DSDT/SSDT.
- **S3 Suspend/Resume (future):** context-preserving suspend-to-RAM with SCI/
  GPE wake, reusing the `_PTS`/`_SST` and FADT PM1 `SLP_TYPa/b` plumbing proven
  by the S5 campaign. Firmware side is known-good: Linux S3 suspend/resume
  works on Infinix YL51A5 with this DSDT.
- **Optional Hardware Security Profile (Non-blocking for plain deployments):**
  physical UEFI Secure Boot custom key enrollment and hardware TPM 2.0 PCR-sealed
  `KeyBroker` volume unlock ([`VERIFIED_BOOT_TPM.md`](VERIFIED_BOOT_TPM.md)) for
  deployments requiring hardware-bound disk encryption.

---

## Completed Milestones Summary

- **Windows `.sys` Sandbox Phases 1–6, HueKrnl GPU Phases 1+2 & DXGK Phase 6a (PRs #367–#376, 2026-12-29–2027-01-01):**
  Ring-3 `driver-host-win64` parent/guest pair running PE32+ drivers against
  `huesos-win-sys` shims (HAL/NDIS/WDF class stacks, Phase 6 `portcls` audio),
  zero-copy arena shadow journal, ESP-persistent per-driver quarantine, and
  generation-badged escrow re-bind (PR #372); HDDM/HueKrnl design contract
  ([HUEKRNL.md](HUEKRNL.md), PR #374) and Phase 1+2 code (PR #375):
  `huesos-gfx-proto` (HGFX codec + ADR decision cores, host-tested),
  `huekrnl.exe` service, `driver-host-gpu` (VirtIO-GPU KMD), and
  `huesos-gfx-client` (`huegfx.dll`), embedded in BOOTFS with hives entries;
  Phase 6a DXGK display-only shim + clean-room `huesos-test-dxgk` fixture and
  QEMU smoke mode (PR #376). Remaining: GPU 6b full WDDM adapter and the HueKrnl
  QEMU present gate.
- **Native Windows build support (PR #332, 2026-12-22):** the kernel, every
  embedded userspace service, and the PE32+ win64 runtime DLLs compile
  natively on Windows (`windows-build` CI job on `windows-latest`): `clang`/
  `clang++` with `--target=x86_64-unknown-none-elf` for the freestanding
  C/C++ objects (DoomGeneric, Scudo, uACPI — `gcc`/`g++` on Windows only
  emit COFF), host-triple autodetection in `scripts/mkhbi.sh`, `rust-lld.exe`
  discovery in `lld_gnu_command`, and a freestanding `<inttypes.h>` shim for
  the DoomGeneric objects. `docs/BUILD_WINDOWS.md` documents the WSL2 and
  native paths; the full test/CI gates remain Linux/WSL2-only.
- **Embedded Controller, native battery telemetry & EC RAM control (PRs
  #327–#331 + BIG EC Update):** `huesos-ec-vm` + `huesos-ec-proto`
  (protocol, dynamics, damage detection, faithful to the recovered Infinix
  YL51A5 register map), `ec_sim=1` kernel PIO loopback + `ec-sim` service +
  `ci-qemu-ec-sim.sh`, the broker `EmbeddedControl` OpRegion handler so the
  native DSDT `_BIF`/`_BST` battery methods run unchanged, Ring-3
  `driver-host-ec` with `IoPort` grants for `0x62`/`0x66`, the read-only ITE
  chip-ID probe (`0x2E`/`0x2F`, index `0x20..=0x2F` only) plus GodMode
  chip-ID read, read-only 256-cell RAM sweep, and full EC RAM control on the
  real register map (`ecctl fan <0..200|auto|turbo>` with a 60 s fan-guard
  watchdog, `sensors`, `charge-limit`, `wake`, `led`, `fn-lock`, `ec-reset`,
  `gm-read`, `get`/`set`/`selftest`, every write logged). The EC firmware
  flash is never written and GodMode is read-only — no flash command and no
  GodMode write exist in the `ec-ctl` wire protocol.
- **Self-hosted UEFI/NVMe installer & rollback-safe A/B boot (QEMU-verified
  2026-12-04):** `/bin/install.elf` lays down GPT + FAT32 ESP (A/B slots,
  hash-locked `limine.conf`, signed HBI), flips the active slot atomically,
  and boots cold from the installed ESP (`ci-qemu-installer-smoke.sh`);
  `ci-qemu-ab-rollback-smoke.sh` proves the conf rollback to the fallback
  slot when a boot dies before the health point.
- **ACPI S5 Power-Off Hardening (PR #322): shared raw-AML `\_S5_` scanner
  (`huesos-amlscan`) with kernel `PM1a_CNT` fallback and Ring-3 recovery,
  unconditional `_PTS(5)`/`_SST(0)` evaluation, soft archive checksum policy
  (skip bad tables, fail closed only without FADT/DSDT), and truthful HPWR
  diagnostics — first physical S5 qualification (Infinix YL51A5).
- **Universal USB HID Report Mouse, `surf` Web Browser & Audio/Bluetooth Stack (PRs #294–#300):**
  - `#![forbid(unsafe_code)]` `huesos-bt` + `btl-service` (`RTL8821CE` `btrtl`
    USB-HCI firmware loader, SSP Just-Works, L2CAP, SDP, `btsnoop`, PTA coex)
    and `#![forbid(unsafe_code)]` `huesos-audio` + `audio-service` + zero-heap
    `driver-host-snd` (`VirtIO-Sound` PCIe, `HARB` SPSC VMO mixer, `A2DP` `SBC`
    + `AVRCP`, Freedoom SFX & OPL2 synth, `btctl`/`audioctl`/`aplay`);
  - `#![forbid(unsafe_code)]` `huesos-web` (HTML5, CSS, `gzip`/`deflate`,
    `PNG`/`JPEG`/`BMP`/`GIF` decoders, Reader Mode, forms, tables) powering the
    TrueColor HTTPS TUI browser `/bin/surf.elf` (`SURF_BROWSER.md`) with
    Cyrillic `Cozette 6×13` / `8×8` bitmap fonts;
  - Multi-interface USB HID Report Descriptor (`0x22`) inspection, `SET_IDLE`,
    periodic `Max ESIT Payload` programming, 64-byte interrupt IN transfers with
    halt recovery, and `HidMouseDecoder` (Boot & Report Protocol, Report IDs,
    8/12/16/32-bit relative & absolute axes) feeding `terminal`'s `12×18` pixel
    cursor and SGR 1006 mouse UI across `surf`, `btop`, `fdisk`, and `nano`,
    backed by a 64-slot FIFO/best-fit `huesos-scudo` secondary cache.
- **AP-0…AP-24 — Ring-3 ACPI, Userspace PCI Manager, IOMMU & Hotplug (PRs #240–#262, #283, #288, #290, #292, #293):**
  immutable ACPI archive v2, isolated Ring-3 `uacpi-runtime` (`HMCF`, `HPCI` v2
  `_SEG`/`_BBN`/`_CRS`/`_PRT`/`_OSC`, `HIOM` v1 `DMAR`/`IVRS`, FADT SCI → GPE →
  `Notify` hotplug forwarding), `PciConfigMint` RO→RW ECAM + `B.4` write policy,
  live Type-0/Type-1 BAR & 64-bit bridge window sizing/planning with rollback
  and hotplug reserves, kernel `DeviceLease` + `PORT_PACKET_DEVICE_GONE`,
  hardware Intel VT-d & AMD-Vi second-stage DMA domains (`huesos-iommu`),
  `[84..100 MiB)` dynamic hotplug DMA slots + `Syscall::PciHotplugTrigger = 98`,
  MSI-X/MSI/INTx + `DmaPoolGrant` binding, deletion of kernel PCI bootstrap scan,
  and zero-bus-traffic `HPIN` v1 inventory (`pci -v`, `pci --iommu`).
- **Ring-3 USB 3.x (`xHCI`) & `#![forbid(unsafe_code)]` FAT32 `/mnt/usb0` (PRs #291, #292):**
  `#![forbid(unsafe_code)]` `huesos-usb` (xHCI 1.x rings/contexts, Ch9, USB
  2.0/3.x Hub, HID Keyboard/Mouse, BOT SCSI, `TrbCompletionTable` futures),
  zero-heap Ring-3 `driver-host-xhci` under IOMMU isolation, PS/2 + USB input
  multiplexing, `HUSB` v1 `lsusb`, and `#![forbid(unsafe_code)]` `huesos-fat`
  (FAT16/FAT32 + VFAT LFN R/W) mounted transparently at `/mnt/usb0`.
- **Scheduler v2 & SMP v2 (PRs #280, #281, #287):** `MAX_CPUS = 256`,
  `MAX_TASKS = 8192`, single-writer per-CPU runqueues + bitmap `TaskInbox`,
  two-level `Job`→`Thread` EEVDF + CBS reservations over `TscClock`, `x2APIC`/
  `xAPIC` 32-bit APIC IDs, CPUID `0x1F`/`0x0B` topology, AP `IA32_PAT` sync
  (`WC`), `XSAVE`/`FXSAVE`, 16 KiB guard-paged `NX` stacks, per-`CR3` targeted
  TLB shootdowns, `TSC-deadline` timer, and futexes.
- **Networking, 802.11 WPA2-CCMP & TLS 1.3 (PRs #282–#286):** `huesos-net`,
  `net-service`, `huesos-ieee80211`, `huesos-wpa`, `huesos-rtw88`,
  `wlan-service`, `huesos-tls`, and `netctl`/`wlanctl`/`ping`/`curl`.
- **Dynamic ELF64 & Native Win64 PE32+ (PRs #263, #264, #282, #283):**
  `/lib/ld-huesos.so` (`BIND_NOW`, `RELRO`, TLS, `canvas_dlopen_*`,
  `libcanvas.so`) and `huesos-pe` + `/lib/ld-pe.so` + native `ntdll`/`kernel32`/
  `ucrtbase`/`msvcrt`/`ws2_32`/`bcrypt`/`advapi32` DLLs with `GS_BASE`
  `SwapGsGuard` and SEH virtual unwind.
- **`HxFS v7`, `huesos-std`, Scripting `hsh` & Truecolor TUIs (PRs #265–#281):**
  `HxFS v7` symlinks/snapshots/`StatFs`/random-offset RMW/`truncate`,
  Scudo-backed `huesos-std`, Fish-UX scripting `hsh` with N-stage streaming
  pipes, job control/`Ctrl-C` (`ProcessTerminate`), `@caps` attenuation, 54
  `coreutils` binaries, and full-screen truecolor `btop` and `fdisk` TUI studios.
