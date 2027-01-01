# HuesOS Windows `.sys` Driver Sandbox & Driver Manager v2 Roadmap

- **Status:** Phase 1 core implemented (`arena/win-sys-sandbox-phase1`); Phase 2 core implemented (`arena/win-sys-sandbox-phase2`: private HIVE generator + `Zw*Key` jail); **Phase 3 core implemented** (`arena/win-sys-sandbox-phase3`: `hal.sys` shim on `DeviceLease` grants + transport trait, IOVA magazine `Strict`/`LazyFq` + SWIOTLB pool, dynamic driver-index/registry replacing `MAX_SERVICES=16`, Stage N.3 IRTE rebased from `arena/n3-irte`); **Phase 4 core implemented** (`arena/win-sys-sandbox-phase4`: `tools/win-drv-import.py` importer + DriverStore scan, `ShadowProxy` journal in the hal shim, quarantine/backoff policy core); **Phase 5 core implemented** (`arena/win-sys-sandbox-phase5`: `ndis` miniport shim — broad OID engine, packet-filter semantics, sDDF-style frame rings + `NetStackBridge` trait, ShadowProxy class-op replay of MAC/MTU/multicast/link); **Phase 4 wiring landed** (`arena/win-sys-sandbox-phase4-wiring`: bundle loader + supervisor quarantine — §9.4); **minimal real `driver-host-win64` implemented** (`arena/driver-host-win64`: standalone Ring-3 host crate — parent spawns a guest copy of itself, maps a synthetic PE32+ driver W^X into the guest VMAR via `huesos-pe`, patches its IAT to guest shim thunks, jumps `DriverEntry`, extracts the ShadowProxy journal on graceful `KeBugCheckEx`, contains a hard `#PF` to the guest; loopback HAL/NDIS bridges — §9.5; **local QEMU smoke green** (`WIN64_HOST_PASS`, both scenarios) after four fixes: driver-manager hash-manifest cap 8 KiB→1 MiB heap read (8203-byte manifest bricked BOOTFS — that was the branch-wide CI boot failure); guest self-mapping instead of parent mapping (kernel launch-window rule — parent hands the guest its own root VMAR, acpi-manager pattern; sandbox layout moved 0x10_0000_0000→0x0040_0000_0000 out of the guest ASLR window); guest stack raised to 1 MiB (by-value `SandboxRuntime` frame ~0.9 MiB; default 512 KiB overflows); blocking handle receive in the guest (`read_handle` is non-blocking) + `DUPLICATE` right on the init→parent BOOTFS duplicate); the smoke is gated behind `HUESOS_WIN64_SMOKE=1` + init feature `win64-smoke` (parent spawned from its BOOTFS entry, no embedded copy, host ELF enters BOOTFS only when gated): the generic debug boot job ran within ~8 MiB of OOM (`spawn '/bin/wc.elf' failed: out of memory` in the hsh 8-stage pipeline; PMM plateau ~2200 free frames) and the ungated smoke's ~400-frame resident footprint tipped it over — root-caused on `arena/win64-mega-stage` to the unstripped dev-profile kernel: its ~25 MiB of DWARF/symtab (never mapped by the loader) was packaged into the HBI, loaded whole by Limine and copied again into init's verified-HBI VMO, a double ~50 MiB charge release boots never paid; `scripts/mkhbi.sh`/`mkiso.sh` now strip a packaged kernel copy used byte-identically for the ISO boot file and the HBI kernel module (boot + PCR12 PT_LOAD measurement unchanged), restoring debug/release PMM parity (banner 52151 vs 51843 free frames) — gate kept for dedicated-job scoping, `qemu-win64-host` job unaffected; real `NetStackBridge`→`huesos-net` host bridge, live QEMU `e1000e` miniport (explicit test flag), **supervisor-spawned imported-bundle hosts landed** (`arena/win64-bundle-host`: gated build.rs compiles the clean-room `tools/test-drivers/huesos-test-drv` miniport to a PE32+ `.sys` via rustc build-std + rust-lld and bundles it with the Phase 4 importer into BOOTFS; driver-manager verifies the SHA-256 pin at BOOTFS install, registers the bundle, generates its private HIVE, and forwards sys+HIVE VMOs (`bundle:sys:`/`bundle:hive:`) to the spawned win64 host, whose guest maps the arbitrary PE at the day-1 base and runs it over 13 shim thunks — miniport registration with synchronous InitializeEx, OID query/set journaling class ops, MmMapIoSpace over the real BAR window, stall, private-HIVE seed query — ending in the bundle happy-path bugcheck `0xE1000010` over the real e1000e/net-service bridges); on `arena/win64-mega-stage` the remaining tracks also landed: KMDF-shaped Wi-Fi fixture + minimal `wdfldr.sys` bind (OID_802_11 base), hardware `WRPKRU` Phase 3b (CR4.PKE/XCR0.PKE enablement, per-task PKRU, PTE protection keys, host jail fencing), `hived` HXFS-backed persistence for the services hive, supervisor win64/quarantine extraction (`supervisor/win64.rs` + `quarantine.rs`), and the debug-boot packaging strip above
- **Scope:** Genode-style Ring-3 isolation for x86_64 Windows kernel drivers (`.sys`), per-driver private HIVE configuration, Driver Manager v2 redesign, and a phased path covering **Ethernet/Wi-Fi**, **Audio**, and **GPU** (via a thin `dxgkrnl.sys` shim)
- **Related Docs:** [EXECUTABLE_LOADERS.md](EXECUTABLE_LOADERS.md), [PCI_MANAGER_ARCHITECTURE.md](PCI_MANAGER_ARCHITECTURE.md), [IOMMU_VTD.md](IOMMU_VTD.md), [HIVE_FORMAT.md](HIVE_FORMAT.md), [HIVE_SECURITY_FUTURE.md](HIVE_SECURITY_FUTURE.md), [QUOTAS.md](QUOTAS.md), [ROADMAP.md](ROADMAP.md)

---

## 1. Strategic Goals, Scope & Legal Hygiene

### 1.1 Hard Scope Decisions

Windows `.sys` compatibility is **strictly additive** and exists only where hardware variety explodes:

| Device Class | Strategy | Rationale |
|---|---|---|
| **USB (`xHCI`), NVMe, Touchpad (`I2C-HID`), EC** | **Native HuesOS only** | Already implemented or actively owned natively; zero reason to import `.sys`. |
| **Ethernet & Wi-Fi** | **`.sys` driver allowed, native network stack** | Keep `huesos-net` / `huesos-ieee80211` / `huesos-wpa`; thin `ndis.sys` miniport shim feeds HuesOS rings. |
| **Audio** | **`.sys` driver allowed** | Thin `portcls.sys` + `ks.sys` + `drmk.sys` shim feeds `audio-service` ring buffers. |
| **GPU** | **Ambitious long-term target via thin `dxgkrnl.sys` shim** | Do **not** build Windows GDI/DWM in-kernel; expose minimal WDDM (`KMDOD` first, then `amdkmdag.sys` display-only, then command submission + `D3DKMT*` for Vulkan UMDs). |

**Non-negotiable precedence rule:** a native HuesOS `driver-host-*` **always** outranks an imported `.sys` for the same PCI/ACPI device (modeled after Fuchsia DFv2's `fallback` flag).

### 1.2 Legal & Clean-Room Rules

1. **Driver supply options (1 + optional 2 only):**
   - **Option 1 (default):** the user explicitly drops `.sys` + `.inf` + firmware files into the import staging directory. HuesOS ships zero proprietary binaries.
   - **Option 2 (optional, read-only):** a local helper script inspects an existing Windows `DriverStore\FileRepository` on the user's machine, checks PCI `VID:DID` against native HuesOS drivers first, and only offers to import unmatched devices after explicit user consent.
   - **Option 3 (rejected):** automated downloading of vendor `.sys` binaries from the internet is **out of scope** (EULA redistribution issues and supply-chain risk).
2. **Documentation & clean-room discipline:**
   - **Primary specification:** official **Microsoft Learn WDK / DDI documentation** (struct layouts, `NTSTATUS`, IRQL rules, NDIS/PortCls/WDDM contracts).
   - **Secondary behavioral reference:** **ReactOS** may be consulted to understand undocumented edge cases and callback ordering. Because ReactOS is **GPLv2** and HuesOS is **MIT**, **zero ReactOS code may be copied or line-by-line translated** — all HuesOS code is written from scratch from specifications and tests.
3. **CI policy:** **no proprietary `.sys` binaries ever enter the repository or CI.** All automated testing uses a clean-room, repo-owned `huesos-test-drv.sys` (and later open-source WDK-style test miniports).

---

## 2. Current HuesOS Driver Ecosystem (Baseline Audit)

Measured against repository state on `arena/pe-sys-sandbox-roadmap`:

### 2.1 What HuesOS Already Has (Strong Foundation)

HuesOS already owns ~70% of the isolation primitives missing from historical `.sys` wrappers (such as early NDISwrapper):

- **Ring-3 DriverHosts & device arbitration:** `pci-manager` (6,396 lines in `crates/huesos-userspace/pci-manager/src/main.rs`) implements `ReadOnlyTransport`, `ReadWriteTransport`, `ConfigAuthority`, `ActiveDeviceLease`, and `PciConfigMint`.
- **Hardware IOMMU domains:** `crates/huesos-iommu/` ships `#![forbid(unsafe_code)]` codecs for **both** Intel VT-d (`lib.rs`, 1,124 lines) and AMD-Vi (`amd_vi.rs`, 388 lines, default-deny blocked `DomainId = 1` + 4-level 48-bit IOVA).
- **Kernel `DeviceLease` (`crates/huesos-object/src/device_lease.rs`, 755 lines):** generation-checked ownership, `IommuLeaseHooks` (`bind_dma` / `teardown`), `attach_dma_range`, `revoke`, and `PORT_PACKET_DEVICE_GONE` notifications.
- **Per-`Job` 8-resource quotas (`huesos-quota` + `huesos-object` + `huesos-syscalls`):** enforces `Memory`, `Handles`, `CpuTicks`, `Processes`, `Threads`, `Channels`, `StorageBytes`, and `StorageObjects` with rollback.
- **PE32+ loader & Win64 runtime (`huesos-pe` + `ld-pe` 2,590 lines + `win64-runtime`):** Backend 1 (Win64 userspace DLLs) and Backend 2 (`IMAGE_SUBSYSTEM_HUESOS = 17` native PE32+) are already implemented with relocations, `.pdata`/unwind, and `GS_BASE` handling.
- **HIVE configuration system (`hived`, `huesos-hive`, `hives/drivers/drivers.hrl`, `hives/win64/win64.hrl`):** compiled `.hcr` / `.hrl` registry images with `@caps(...)` capability values.
- **Native driver hosts:** `driver-host-ec` (809 LOC), `driver-host-eth` (380 LOC), `driver-host-input` (450 LOC), `driver-host-nvme` (1,150 LOC), `driver-host-snd` (957 LOC), `driver-host-touchpad` (925 LOC), `driver-host-xhci` (4,969 LOC).

### 2.2 Exact Bottlenecks & Open Gaps (Why Driver Manager v2 Is Needed)

| Area | Current State | Impact on `.sys` & Scaling |
|---|---|---|
| `driver-manager/src/supervisor.rs` | **8,513 lines** in one monolithic file | Hard to extend safely for dynamic PE hosts, shadow recovery, and composite devices. |
| `driver-manager/src/registry.rs` | Fixed `MAX_SERVICES = 16` backed by static `DRIVER_HOSTS` compile-time table | Cannot register dynamically imported `.sys` drivers or evaluate priority/fallback rules. |
| `driver-manager/src/hive_manifest.rs` | `MAX_HIVE_BYTES = 4096`; reads `elf` path, single `irq`/`ioport`, up to 8 resources | No PE/`.sys` binary kind, no PCI/ACPI bind rules, no `fallback` precedence, no per-driver HIVE mount path. |
| `pci-manager/src/main.rs` | **6,396 lines** single file | Bus discovery, BAR planning, lease lifecycle, and hotplug are tightly coupled. |
| `docs/PCI_MANAGER_ARCHITECTURE.md` | `Stage M.2` (live `QuiesceRemap`), `Stage N.3` (interrupt remapping / IRTE), `Stage O` (bare-metal qualification) remain open | Without **Interrupt Remapping (`Stage N.3`)**, an untrusted device behind DMA remapping could still forge MSI writes targeting arbitrary APIC vectors. |
| `huesos-iommu` / DMA | Static lease DMA ranges; no per-CPU magazine IOVA allocator or SWIOTLB bounce layer yet | High-rate NIC/Wi-Fi/audio drivers need fast safe IOVA allocation and TOCTOU-free bounce buffers. |
| GPU resources | Current DMA slots target modest pools (`[84..100 MiB)`) | `amdkmdag.sys` needs Resizable/large BARs, APU carveout/GART backing, and UEFI GOP/VBIOS handoff. |

---

## 3. 2024–2026 State-of-the-Art Algorithms & Cross-OS Synthesis

The design combines the strongest proven mechanisms from contemporary microkernels, OS security research, and 2025–2026 industry trends:

| Source / Paper / OS | Key Idea / Algorithm | How HuesOS Uses It |
|---|---|---|
| **Genode / Sculpt OS 26.05 & 26.10** (2025–2026) | Per-component sandboxes; separate `discover` component; **client-budgeted DMA allocation**; **explicit MSI/MSI-X allocation** (INTx emulation broke Intel BE201 Wi-Fi); cryptographically signed profiles (Sequoia). | Mirror `discover` vs policy split; enforce per-`Job` DMA byte budgets; require **real MSI/MSI-X** routing for modern Wi-Fi `.sys`; sign driver manifests via `Hive Security v2` + `TPM Track D.2`. |
| **Fuchsia DFv2** (`driver_manager`, `driver-index`, `driver_host2`) | Dynamic **Node DAG**; declarative `driver-index` bind rules; **`fallback` precedence flag**; mutual exclusion of `colocate` and `host_restart_on_crash`; **composite nodes**. | Replace static `MAX_SERVICES = 16` with `driver-index` HIVE rules; enforce `colocate = false` + `MUST_ISOLATE` + `host_restart_on_crash = true` for all `.sys`; set `fallback = true` on `.sys` so native drivers always win; model audio+amp / GPU+backlight as composite nodes. |
| **seL4 sDDF 0.7.0** (Aug 2026) & **LionsOS** | 4-interface device model (Control/MMIO, Notification/IRQ, Data/DMA, Metadata/rings); **zero-copy lock-free bounded SPSC rings** (`TxA`/`TxF`, `RxA`/`RxF`, single-writer `head`/`tail`, explicit ownership state machine `OS → Driver → Device → Driver → OS`); **data region can stay unmapped from the driver**. | Use **HIVE strictly for control plane** (config/state/.inf) and **sDDF-style SPSC rings in shared VMO for data plane** (NIC packets, audio PCM, GPU fences). Never serialize packets through HIVE. |
| **Google Kage + VKage** (Oct 2026, LLVM LFI) & **SafeBPF / Intel MPK** | In-process defense-in-depth using **Lightweight Fault Isolation (LFI)** (x86_64 targeting LLVM 24) and **Intel MPK / PKU (`PKRU`)** (~4% overhead reported by SafeBPF); inverted VirtIO (`VKage`) transport. | Keep **process + IOMMU `DeviceLease`** as the hard boundary. As an optional Phase 2b/3 hardening upgrade, place `ntoskrnl.sys` shim metadata behind **Intel MPK (`PKRU`)** protection keys so a buggy `.sys` cannot corrupt shim tables inside its own host process without an extra IPC hop. |
| **Linux 6.x–7.5 IOMMU / IOVA** (Dec 2026) & **LWN May 2026** | Top-down **RB-tree + lazy per-CPU Magazine cache** (`iova_rcache`, 127-PFN 1 KiB magazines, 6 power-of-two size classes `1..32` pages, periodic depot trim); **Strict vs Lazy (`DMA-FQ`) IOTLB invalidation** (Linux 7.5 saw **~4× NVMe drop** when flush queue was bypassed: 2.7 GiB/s vs 10.6–11.9 GiB/s); **shadow/bounce buffers (`SWIOTLB`)** for byte-granularity DMA & **TOCTOU prevention**. | Default **all untrusted `.sys` domains to Strict Mode** (zero stale IOTLB window). Allow trusted native NVMe/NIC drivers to opt into bounded **Lazy `DMA-FQ`** batching with a max age deadline. Use bounce buffers whenever transfer size/alignment is sub-page or crosses untrusted boundaries to prevent descriptor TOCTOU. |
| **Shadow Drivers + Nooks + CuriOS + VampOS** | Passive **configuration-op log** + clean cached driver image → on crash, impersonate briefly, kill host, reset device, restart clean, replay config log (**99% fault recovery** in Nooks/Shadow); **CuriOS** stores client state outside server memory; enables **zero-reboot hot updates**. | Add a tiny per-class `ShadowProxy` (NIC: MAC/MTU/multicast/link; Audio: sample rate/format/volume; Display: mode/edid/plane). On `KeBugCheckEx`/`#PF`/`#GP`, kill sandbox, revoke `DeviceLease`, relaunch clean image, replay config, zero OS panic. |
| **Microsoft Driver Resiliency Initiative** (Nov 2025) | Industry convergence after July 2024 outage: process isolation, mandatory IOMMU DMA-remapping, reduced kernel-mode footprint, hybrid inbox+vendor model. | Validates HuesOS's architecture as aligned with where Windows itself is moving. |
| **WDDM `KMDOD`** (`DxgkInitializeDisplayOnlyDriver`) | Minimal display-only WDDM contract (`KMDDOD_INITIALIZATION_DATA`, `DxgkCbAcquirePostDisplayOwnership`, `DxgkDdiPresentDisplayOnly`, `DxgkDdiEscape`). | Gives a small, testable first vertical slice for the thin `dxgkrnl.sys` shim before tackling full `DxgkInitialize` + `amdkmdag.sys`. |

---

## 4. Target Architecture: Genode-Style `driver-host-win64`

Each imported `.sys` executes inside its own dedicated, isolated **Ring-3 process** inside a dedicated **`Job`**:

```text
┌──────────────────────────────────────────────────────────────────────┐
│ Driver Manager v2 (policy + dynamic Node DAG + driver-index HIVE)    │
│   Precedence: native driver-host-*  >  imported .sys (fallback=true) │
│   ShadowProxy: config-op log + crash backoff/quarantine              │
└──────────────────┬───────────────────────────────────┬───────────────┘
                   │ DeviceLease + MSI/MSI-X           │ control HIVE
                   │ + Stage N.3 IRTE + IOMMU domain   │ (private, RO/RW)
                   ▼                                   ▼
┌──────────────────────────────────────────────────────────────────────┐
│ driver-host-win64  (1 .sys = 1 Process = 1 Job, colocate = false)    │
│   Job quotas: Memory, Handles, CpuTicks, Threads, Channels, DMA cap  │
│                                                                      │
│   ┌─ Ring-3 Shim Layer (MIT clean-room; optional MPK key #1) ──────┐ │
│   │  ld-pe (Subsystem = 1 / Native Driver PE32+)                   │ │
│   │  ntoskrnl.sys   (virtual IRQL, pool/VMAR, KPCR64/KPRCB64,      │ │
│   │                  sync, IRP/MDL, Ob, Po, Ps, Rtl, Zw*Key→HIVE)  │ │
│   │  hal.sys        (BAR/Port allowlist RPC → DeviceLease only)    │ │
│   │  [Phase 3+] wdfldr.sys (minimal KMDF)                          │ │
│   │  [Phase 4]  ndis.sys   ──► sDDF SPSC VMO rings ──► hues-net    │ │
│   │  [Phase 5]  portcls.sys/ks.sys ──► SPSC VMO ──► audio-service  │ │
│   │  [Phase 6]  thin dxgkrnl.sys   ──► SPSC VMO ──► gfx framework  │ │
│   └────────────────────────────────────────────────────────────────┘ │
│   ┌─ Untrusted Vendor Binary (optional MPK key #0) ────────────────┐ │
│   │  <vendor>.sys  (no Ring-0, no cli/sti/CR*, strict DMA domain)  │ │
│   └────────────────────────────────────────────────────────────────┘ │
│   ┌─ Private Per-Driver HIVE ──────────────────────────────────────┐ │
│   │  /hives/win-drivers/<sha256-or-id>.hcr (Services + Enum\PCI)   │ │
│   └────────────────────────────────────────────────────────────────┘ │
└──────────────────────────────────────────────────────────────────────┘
```

### 4.1 Hard Isolation Invariants

1. **No Ring-0 privileges ever.** `cli`/`sti`, `mov cr*`, `rdmsr`/`wrmsr`, `lgdt`/`lidt`, `sysret` trap as `#GP` and immediately terminate only that `driver-host-win64`.
   - *Design choice for `in`/`out`:* trap-and-emulate **only** port ranges explicitly granted in the `DeviceLease` allowlist (or fail closed if HAL-only mode is selected — see Section 9).
2. **Virtual IRQL, never `CR8`.**
   - `PASSIVE_LEVEL (0)`, `APC_LEVEL (1)`, `DISPATCH_LEVEL (2)` are modeled as a per-host virtual state (`AtomicU8` + host dispatcher discipline).
   - `KeAcquireSpinLock*` raises virtual IRQL and locks inside the sandbox; a buggy `.sys` can never mask host CPU interrupts or deadlock the kernel.
   - Hardware interrupts (`DIRQL`) arrive from the HuesOS `Interrupt` handle into a dedicated high-priority sandbox thread.
3. **Synthetic `GS_BASE` (`KPCR64` / `KPRCB64` / `KTHREAD64`).**
   - Unlike Ring-3 `.exe` (`TEB` at `gs:[0x30]`), x64 kernel drivers read `KPCR`/`KPRCB`/`KTHREAD` through `gs:[...]`.
   - `driver-host-win64` maps a per-thread synthetic `KPCR64` page via `ThreadSetGsBase` containing current thread, current virtual IRQL, processor index, and `KdDebuggerEnabled = 0`.
4. **Strict IOMMU `DeviceLease` + Interrupt Remapping (`Stage N.3`).**
   - `MmAllocateContiguousMemory*`, `IoGetDmaAdapter`, and `MDL` map **only** pages allocated from the device's DMA budget in its own VT-d / AMD-Vi domain (**Strict Mode** IOTLB invalidation by default for `.sys`).
   - Byte-granularity / unaligned / descriptor-validated transfers use **bounce buffers (`SWIOTLB`)** to eliminate partial-page leakage and TOCTOU races.
   - **`Stage N.3` (IRTE / Interrupt Remapping)** is required before loading untrusted PCIe `.sys` drivers on bare metal so a compromised device cannot forge arbitrary MSI writes.
5. **Control Plane vs Data Plane Split.**
   - **Control Plane → Private HIVE:** `.inf` registry keys, driver configuration, policies, SHA-256 identity, `Zw*Key` / `Rtl*Registry*` / `IoOpenDeviceRegistryKey`. Each driver gets an isolated `.hcr`/overlay file — zero lock contention with other drivers, instant rollback by deleting one file, zero visibility into HuesOS system hives or `key-broker`.
   - **Data Plane → `sDDF`-style SPSC VMO rings + `Channel`:** Ethernet frames, audio PCM buffers, GPU fences/presents, and IRQ notifications. Packets **never** pass through HIVE.
6. **Fail-Stop Containment & Shadow Recovery.**
   - `KeBugCheck` / `KeBugCheckEx`, `#PF`, `#GP`, or quota exhaustion kills **only** the offending `driver-host-win64`.
   - Kernel tears down `DeviceLease` (clears Bus Master, flushes/blocks VT-d or AMD-Vi DTE, masks MSI-X/IRQ, notifies `PORT_PACKET_DEVICE_GONE`).
   - `ShadowProxy` restarts a fresh host from the cached clean image and replays the bounded configuration log, guarded by exponential backoff and a **quarantine circuit breaker** (e.g. max 3 crashes in 60s → disable device node, notify user).

---

## 5. Driver Manager v2 Redesign

Instead of piling `.sys` logic onto the 8,513-line `supervisor.rs` and static `MAX_SERVICES = 16` registry, refactor incrementally in small modules:

1. **Dynamic `driver-index` (replaces static `DRIVER_HOSTS` + `MAX_SERVICES = 16`):**
   - Stores compiled HIVE manifests (removing the 4,096-byte cap via streaming/mapped HIVE reads).
   - Evaluates declarative **bind rules** (`bus`, `pci.vendor`, `pci.device`, `pci.class`, `acpi.hid`, `subsystem`, `abi = elf64 | pe-huesos | pe-win-sys`).
   - Enforces precedence score: `native-exact > native-class > win-sys-exact (fallback) > win-sys-class (fallback)`.
2. **Dynamic Node DAG (inspired by Fuchsia DFv2):**
   - Represents discovered hardware as nodes (`root -> acpi/pci -> 00:14.0 -> child/composite`).
   - Supports **composite nodes** (e.g. HDA codec + companion amplifier GPIO + ACPI `_CRS`; GPU + eDP backlight).
   - Separates `discover` (from `pci-manager` / `acpi-manager`) from binding/supervision policy (Genode 26.05 pattern).
3. **Isolation & Restart Policy per Node:**
   - Fields in HIVE manifest: `kind` (`elf64` / `pe-win-sys`), `colocate` (forced `false` for `pe-win-sys`), `fallback` (forced `true` for `pe-win-sys`), `host_restart_on_crash`, `dma_budget_bytes`, `iommu_mode` (`strict` | `fq-lazy`), `hive_path`, `sha256`, `signature` (for `Hive Security v2` + `TPM Track D.2`).
4. **Supervisor Decomposition:**
   - Split `supervisor.rs` into focused units: `node_graph.rs`, `driver_index.rs`, `policy.rs`, `shadow_log.rs`, `backoff.rs`, `host_launcher.rs` (launching ELF64, native PE32+, or `driver-host-win64`).
5. **IOMMU / IOVA Upgrades (in `huesos-iommu` + kernel DMA):**
   - Add top-down RB-tree + lazy per-CPU magazine cache (`iova_rcache`-style, 127-PFN magazines, 6 size classes) for fast DMA map/unmap.
   - Add `IommuMode::Strict` (default for `.sys`) vs `IommuMode::LazyFq` (opt-in for trusted native drivers).
   - Add `SwiotlbPool` bounce-buffer layer for sub-page / misaligned / TOCTOU-sensitive buffers.
   - Plan large/Resizable BAR and APU carveout/GART support for future GPU leases.

---

## 6. Compact NT Kernel API Surface (Priority Buckets)

Build **vertical slices driven by real driver imports**, not a blind 350-function checklist.

### 6.1 Mandatory Additions Often Missed in Naive Lists

Without these, most real x64 `.sys` binaries fail in `DriverEntry`:

- **Dynamic resolution:** `MmGetSystemRoutineAddress` (mandatory — drivers look up half their APIs dynamically).
- **Device registry:** `IoOpenDeviceRegistryKey` (maps straight to the driver's private HIVE).
- **Driver/IRP helpers:** `IofCallDriver`, `IofCompleteRequest`, `IoGetAttachedDeviceReference`, `IoCreateDriver`, `IoAllocateDriverObjectExtension`, `IoGetDriverObjectExtension`.
- **Modern Win10/11 sync:** `KeAcquireSpinLockRaiseToDpc`, `KfRaiseIrql`, `Ke*GuardedMutex`, `Ex*PushLock*`.
- **CRT / SEH / stack cookies from `ntoskrnl.exe`:** `__chkstk`, `__C_specific_handler`, `_local_unwind`, `__security_cookie`, `__security_check_cookie`, `__report_gsfailure`.
- **Crash & control:** `KeBugCheck`, `KeBugCheckEx` (controlled report + sandbox teardown).
- **Exported *data* symbols (not functions):** `KdDebuggerEnabled` (`0`), `KdDebuggerNotPresent` (`1`), `InitSafeBootMode` (`0`), `NtBuildNumber`, `KeTickCount`.
- **PCI config on modern WDM:** `BUS_INTERFACE_STANDARD` via `IRP_MN_QUERY_INTERFACE` (preferred over legacy `HalGetBusData*`).
- **Additional MDL / Pool:** `MmAllocateMdlForIoSpace`, `MmFreeContiguousMemorySpecifyCache`, `MmCopyMemory`, `ExAllocatePoolZero`, `ExAllocatePoolUninitialized`.

### 6.2 Safe No-Op / Minimal Stubs (v1)

- `Etw*`, `WmiTraceMessage`, `IoWMI*` → structured no-op stubs.
- `MmPageEntireDriver`, `MmResetDriverPaging`, `MmLockPagable*` → no-op (paging is owned by `VMAR`).
- `Se*` → minimal pass-through stubs (the real security boundary is the `driver-host-win64` sandbox + `DeviceLease`, not Windows ACL emulation).
- `KeStallExecutionProcessor` → bounded TSC spin with hard cap to prevent CPU starvation.

### 6.3 Explicitly Deferred

- **`FsRtl*`** → Windows filesystem / filter-manager / cache-manager API; unrelated to `HxFS`. Defer indefinitely.
- **`Wsk*`** → Defer until a real class driver explicitly imports Winsock Kernel.

---

## 7. Phased Delivery Roadmap (Isolation → HIVE → Import → Classes)

Order matters: **prove the sandbox and HIVE contract with clean-room code before touching any real `.sys` binary.**

### Phase 0 — Design Lock & Tooling Skeleton *(current doc PR)*
- Merge this roadmap and link from [INDEX.md](INDEX.md) / [ROADMAP.md](ROADMAP.md).
- Lock the open decisions in Section 9.

### Phase 1 — `driver-host-win64` Isolation v1 + Clean-Room Test Driver
- Add `IMAGE_SUBSYSTEM_NATIVE (1)` `.sys` loading path to `ld-pe` inside a dedicated `driver-host-win64` process (`colocate = false`, dedicated `Job` quotas).
- Implement synthetic `KPCR64` / `KPRCB64` / `KTHREAD64` + `ThreadSetGsBase`.
- Implement core `ntoskrnl.sys` shim (~60–80 functions): `ExAllocatePool2`/`ExFreePool*`, lookaside lists, `Ke*Event`/`Wait`/`SpinLock`/`Timer`/`Dpc`/virtual IRQL, `IoCreateDevice`/IRP/`MDL`, `MmGetSystemRoutineAddress`, `Rtl*UnicodeString`/memory/bitmap/`RtlGetVersion`, `KeBugCheckEx`, SEH/cookie exports.
- Ship clean-room **`huesos-test-drv.sys`** in CI verifying load, alloc/free, DPC/timer, IRP completion, and `KeBugCheckEx` isolation (only sandbox dies). **Minimal real host landed** (`arena/driver-host-win64`, §9.5): dedicated `crates/huesos-userspace/driver-host-win64` (not an `ld-pe` mode — a kernel driver never runs in the usermode PE loader); synthetic hand-assembled test driver verifies load + IAT thunking + pool alloc/free + HAL BAR round-trip + NDIS loopback echo + graceful-bugcheck journal extraction + hard-`#PF` containment, booted via init boot-selftest (`scripts/ci-qemu-win64-host-smoke.sh`).

### Phase 2 — Per-Driver Private HIVE Generator & Jail ✅ core implemented
- Define per-driver HIVE schema (`/Services/<drv>/...`, `/Enum/PCI/...`, `/meta/sha256`, `/meta/bind`). **Done:** `DriverHiveSpec` → `PrivateHive::generate` in `crates/huesos-win-sys/src/registry.rs` (`/meta/{driver_id,sha256,class,platform,bind,merkle}`, seeded service values, Enum instance `VEN_xxxx&DEV_xxxx` derived from PCI bind); `.hcr` roundtrip via `hive-core` (`to_hcr_bytes`/`from_hcr_bytes`). Persistence through `hived` is deferred to Phase 3/4.
- Wire `Zw*Key`, `Rtl*Registry*`, and `IoOpenDeviceRegistryKey` strictly to the driver's private HIVE overlay (no cross-hive escape). **Done:** virtual `\Registry\Machine\...` paths rebase into the jail (`Services/<drv>` RW; own Enum instance read-only except `Device Parameters` RW; `/meta` system-only), case-insensitive keys/values, handle access masks, stale-handle detection. `ZwLoadKey`/`ZwUnloadKey` are implemented as a *jailed mount* (validated `HiveFile`, no `Encrypted` values or traversal segments, merged only below the driver's own writable subtree) — never as a system-hive mount. `REG_MULTI_SZ`/`REG_EXPAND_SZ` writes return `STATUS_NOT_SUPPORTED`.
- Add negative tests proving a driver cannot open `/hives/init.hcr`, `key-broker` keys, or another driver's HIVE. **Done:** `phase2_jail_negative_suite` + `phase2_load_unload_key_is_jailed` (other service/instance, absolute internal paths, `..` traversal, Enum identity writes, protected-root deletes, encrypted/traversal load payloads).

### Phase 3 — Driver Manager v2 + `hal.sys` + Hardened `DeviceLease` ✅ core implemented
- Split `supervisor.rs` and replace static `MAX_SERVICES = 16` with dynamic `driver-index` + Node DAG + `native > win-sys` precedence. **Done (increment):** `supervisor.rs` moved to `supervisor/mod.rs` (further logical extraction is follow-up work); `ServiceRegistry` is now a dynamic `Vec` (no 16-cap, API-compatible with the live supervisor); new `driver_index.rs` engine (`native > win-sys` → priority → registration order, `fallback` demotion within kind, composite `NodeGraph` with cycle-checked parents) wired into `populate_from_manifests` with a `register_win_sys_driver` hook for the Phase 4 importer.
- Implement `hal.sys` shim backed strictly by `DeviceLease` (BAR/Port allowlist, MSI/MSI-X allocation, `BUS_INTERFACE_STANDARD`). **Done:** `crates/huesos-win-sys/src/hal.rs` — grant tables (ports/BARs/config/MSI pool) + `HalTransport` trait for host-side access; `revoke()` clears Bus Master/Memory Space through the transport, sandbox `terminate()` force-revokes local MSI state and reports leaked vectors.
- Add `huesos-iommu` IOVA magazine cache, `Strict` vs `LazyFq` mode flag, and `SwiotlbPool` bounce buffers. **Done:** `crates/huesos-iommu/src/magazine.rs` (6 size classes, LIFO magazines, retire-on-overflow, immediate vs queued invalidations with forced flush) and `swiotlb.rs` (8×4 KiB generation-checked bounce slots).
- Close **`Stage N.3` Interrupt Remapping (IRTE)** and add negative tamper tests (unowned BAR denied, out-of-range DMA caught by VT-d/AMD-Vi, forged MSI blocked, crash clears Bus Master). **Done:** the four `arena/n3-irte` commits rebased onto current main (adapted for the `UserRecord` syscall boundary + safety budget); QEMU smoke `scripts/ci-qemu-iommu-vtd-ir-smoke.sh` rides along. Hal-shim tamper tests cover unowned port/BAR, forged MSI address/vector, and Bus Master clearing on revoke/bugcheck.
- Optional Phase 3b: Intel MPK (`PKRU`) separation between shim metadata and `.sys` code/data inside `driver-host-win64`. **Deferred:** day-1 layout exists (Phase 1); hardware `WRPKRU` lands with the `driver-host-win64` process wiring.

### Phase 4 — Import Tooling ("The Dirt": Options 1 + Optional 2) ✅ core implemented
- `tools/win-drv-import.py`: parses PE32+ imports (reports missing APIs & required class stacks like `wdfldr.sys`/`ndis.sys`/`portcls.sys`/`dxgkrnl.sys`), converts `.inf` → private driver bundle (`driver.hrl` + authoritative `manifest.json` with SHA-256 pins, PCI binds, PE report and jail-relative `seed_values` for `PrivateHive::generate`), copies declared firmware blobs into the driver's sandboxed asset dir. ✅
- Optional `--scan-win-store <path>` read-only scanner with mandatory `native > win-sys` check and explicit consent prompt. ✅
- Integrate `ShadowProxy` v1 + exponential backoff / quarantine supervisor. ✅ core + live wiring (`arena/win-sys-sandbox-phase4-wiring`: bundle loader registers imported drivers behind their binds; supervisor records driver-host crashes into the circuit breaker — see §9.4 locks 18–19). ✅ core (hal-shim config-op journal with replay; `RestartPolicy`/`CrashTracker` circuit breaker next to driver-index; live supervisor/host wiring is a follow-up, same pattern as Phase 3).

### Phase 5 — Class Stack #1: Ethernet/Wi-Fi (`ndis.sys` + minimal `wdfldr.sys`) ✅ core implemented
- Thin `ndis.sys` miniport shim mapping `NET_BUFFER_LIST` + `OID_*` onto `sDDF`-style SPSC VMO rings feeding native `huesos-net` / `huesos-ieee80211` / `huesos-wpa`. **Core done:** `crate::ndis` in `huesos-win-sys` (adapter state, broad OID engine, packet-filter acceptance, `FrameRing` + `NetStackBridge` trait); the VMO/host half lands with `driver-host-win64` (minimal loopback host landed — §9.5; real VMO/IPC bridge to `pci-manager`/`net-service` remains). ✅ core
- First live milestone: Ethernet miniport in QEMU (`e1000e` / `r8169` — **separate from native drivers via explicit test flag**), then Wi-Fi miniport (requires MSI-X + firmware loader + `OID_DOT11_*` + minimal `wdfldr.sys`). *(open — needs the host; `wdfldr.sys` stays a stub table until Wi-Fi)*
- Add `ShadowProxy` replay of MAC, MTU, multicast filters, and link state across forced `.sys` crash. ✅ (`Net*` class ops in the Phase 4 journal, `replay_full` into a fresh adapter)

### Phase 6 — Class Stack #2 (`portcls.sys`) & Class Stack #3 (Thin `dxgkrnl.sys` / GPU)
- **Audio:** thin `portcls.sys` + `ks.sys` + `drmk.sys` shim → `audio-service` SPSC PCM rings (composite node if companion amp/GPIO exists). **Done (`arena/win64-arena-journal-quarantine-escrow-portcls`):** `crate::portcls` in `huesos-win-sys` (subdevice registration, KS STOP→PAUSE→RUN pin state machine, WAVEFORMATEX validation, PCM push with mono→stereo upmix, volume) with `AudioCommitFormat`/`AudioSetVolume` class ops in the ShadowProxy journal; host wiring in `driver-host-win64` — guest thunks `PcRegisterSubdevice`/`PcPinSetState`/`PcWriteFrames`/`PcSetVolume` (slots 14–17), HARB ring VMO mapped at `AUDIO_RING_VA`, sink writes frames in place; parent opens a stream on the audio-service client channel (`audio-client:win64` bridge from driver-manager) or falls back to a loopback ring; synthetic scenario streams 4 frames and sets volume before the happy bugcheck (CI asserts `audio_frames=4 audio_state=2`). Cross-cutting infrastructure on the same branch: the journal lives in a zero-copy reserve-commit VMO arena (`crates/huesos-win-sys/src/shadow_arena.rs`) so ops survive a hard guest `#PF`; per-driver persistent quarantine beats span the ESP across reboots (the built-in native input/nvme/snd/eth hosts included, keyed `host@builtin` and gated at spawn); supervisor resources escrow badged by service generation (`supervisor/escrow.rs`) for restart/re-bind.
- **GPU (2 sub-steps, never skipping step A):**
  - **6a. `KMDOD` vertical slice (done, PR #376):** `KMDDOD_INITIALIZATION_DATA` + `DxgkInitializeDisplayOnlyDriver` (`DxgkCbAcquirePostDisplayOwnership`, `DxgkDdiPresentDisplayOnly`, `DxgkDdiEscape`, `DxgkDdiCheckConfig`/`ApplyConfig`, `DisplaySink`/`NullSink`, `ShadowProxy` display ops, 5 host thunks in `driver-host-win64`) verified with the clean-room `tools/test-drivers/huesos-test-dxgk` display-only `.sys` fixture and `HUESOS_DXGK_SMOKE=1` in `scripts/ci-qemu-win64-host-smoke.sh`.
  - **6b. Full WDDM miniport (`amdkmdag.sys` target):** extend `DeviceLease` for large/Resizable BAR + APU carveout/GART + VBIOS/GOP handoff; implement minimal `DxgkInitialize` + `DxgkCb*` + `VidPn` display-only first, then command submission/fences + optional `D3DKMT*` bridge in `win64-runtime` for Vulkan UMDs (e.g. `amdvlk64.dll`).

- **Naming/scope lock (2026-12-31):** the dxgkrnl analogue is codenamed **HueKrnl** (from *hues* — shades, not "bones"). Scope is the full analogue (6b-class) designed first as a dual-use graphics-kernel core — future native HuesOS display drivers target it directly, Windows `.sys` miniports reach it through a DXGK shim layer written afterwards.
- **Design landed (2027-01-01):** the full architecture is [HUEKRNL.md](HUEKRNL.md) (model **HDDM**, protocol **HGFX**). It **supersedes** the earlier "locked shape" sketch (framebuffer VMO mapped into the guest, miniport copying dirty rects, `PresentDisplayOnly` after `StartDevice`): the landed shape is a separate top-level `huekrnl.exe` service, zero-copy page flip through the GPU display plane, per-client GPUVM, SPSC VMO rings, and a two-stage TDR with journal replay. The DXGK shim remains an adapter over the native HGFX protocol, not part of the core. Design is project-lead owned; Phase 1+2 implementation landed in PR #375 (`huesos-gfx-proto`, `huekrnl.exe`, `driver-host-gpu`, `huesos-gfx-client`); Phase 6a DXGK display-only shim landed in PR #376; Phase 6b full WDDM miniport remains open.

*(Note: existing [ROADMAP.md](ROADMAP.md) §7 tracks — `Hive Security v2` and `TPM Track D.2` — remain parked and cleanly plug into Phase 4 manifest signing and driver-HIVE encryption.)*

---

## 8. Verification & Security Test Matrix

| Gate | Requirement |
|---|---|
| Clean-room unit & host tests | `huesos-pe` driver-subsystem parser, `driver-index` bind/precedence engine, `.inf`→HIVE compiler, IOVA magazine allocator, `SwiotlbPool` bounds, `ShadowProxy` replay. |
| QEMU sandbox smoke (`huesos-test-drv.sys`) | `DriverEntry`, pool/lookaside, virtual IRQL/spinlock, timer/DPC, IRP/MDL, `MmGetSystemRoutineAddress`, private HIVE R/W, controlled `KeBugCheckEx` recovery. |
| Negative / tamper suite | Unmapped/foreign BAR denied; out-of-bounds DMA faults in VT-d / AMD-Vi; forged MSI blocked (once `Stage N.3` lands); `cli`/`rdmsr`/`mov cr3` kills only host; HIVE traversal (`..`/system hive) denied; 3 rapid crashes trigger quarantine. |
| Soak & recovery | Repeated crash-restart cycles verify zero leaked `DeviceLease`, zero leaked DMA pages, and Bus Master disabled on exit. |

---

## 9. Decisions Locked

1. **`in`/`out` instruction policy:** **LOCKED — strictly `HAL-only`** (`IoPortPolicy::HalOnly`: direct `in`/`out` traps kill only the offending sandbox; ports go exclusively via `hal.sys` → `DeviceLease`).
2. **MPK / `PKRU` timing:** **LOCKED — day-1 page-aligned layout** (`SandboxMemoryLayout` separates `driver = 0`, `shim = 1`, `kpcr = 2`, `private_hive = 3` from Phase 1; hardware `WRPKRU` activation lands in Phase 3b).
3. **First `ndis.sys` validation target:** **LOCKED — QEMU `e1000e`** (with native driver disabled via explicit test boot knob in Phase 5).
4. **`wdfldr.sys` scope:** **LOCKED — Phase 1 includes the `wdfldr.sys` stub table** (`WdfVersionBind`/`Unbind`/`BindClass`/`UnbindClass`/`WdfLdrQueryInterface` return `STATUS_NOT_SUPPORTED` until Phase 5).
5. **Driver signing policy:** user-confirmed SHA-256 pinning **landed in Phase 4** (every bundle file pinned in `manifest.json`); full Ed25519 signing remains open until `Hive Security v2` + `TPM Track D.2` land.

### 9.1 Phase 2 Decisions (Locked)

6. **Private HIVE storage:** **`hive-core` `TreeNode` backend** — `huesos-win-sys` depends on `huesos-hive` with `default-features = false` (no AES/aead pulled in); mutations are in-memory with full `.hcr` serialization roundtrips; durable persistence via `hived` lands in Phase 3/4.
7. **Windows path mapping:** **virtual `\Registry\Machine` overlay over the jail** (`Services/<drv>` RW, own-Enum read-only except `Device Parameters` RW, `/meta` + bind system-only; everything else `STATUS_ACCESS_DENIED`).
8. **`Zw*Key` surface:** **full core CRUD** including **jailed `ZwLoadKey`/`ZwUnloadKey`** (validated payload merged only below the driver's own writable subtree; mounting over protected roots or carrying `Encrypted` values is denied) — deliberately *not* a Windows-style system hive mount.
9. **`REG_*` mapping:** **advapi32-compatible** (`REG_SZ↔Str`, `REG_DWORD↔Int(u32)`, `REG_QWORD↔Int(i64)`, `REG_BINARY↔Bytes`; `REG_MULTI_SZ`/`REG_EXPAND_SZ` writes → `STATUS_NOT_SUPPORTED`; `Encrypted` values never leave the jail).

### 9.2 Phase 3 Decisions (Locked)

10. **Phase 3 scope:** **everything in one PR** — hal shim, IOVA magazine/SWIOTLB, driver-index + dynamic registry (supervisor split started mechanically; full body extraction remains follow-up), and IRTE.
11. **hal ↔ DeviceLease binding:** **grant snapshot + `HalTransport` trait** — `HalState` owns policy (ports/BAR/config/MSI/generation/revoke); the host (`driver-host-win64` → `pci-manager` RPC in a later step) performs actual accesses through the trait. No direct dependency on kernel `huesos-object` from the Ring-3 shim.
12. **Stage N.3 (IRTE):** **rebased into the Phase 3 branch** from `arena/n3-irte` (4 commits, adapted to current main's `UserRecord` boundary and safety budget) instead of merging the stale branch separately.
13. **Magazine/SWIOTLB mode:** **`Strict` by default** (synchronous TLB invalidation, no stale window for untrusted `.sys` DMA); `LazyFq` only as an explicit opt-in flag with an observable pending-invalidation queue.

### 9.3 Phase 4 Decisions (Locked)

14. **Phase 4 scope:** **importer + ShadowProxy v1 core + quarantine policy in one PR** — `tools/win-drv-import.py`, the hal-shim config-op journal/replay, and the `RestartPolicy`/`CrashTracker` core next to driver-index. Live wiring (supervisor consuming quarantine decisions, host replaying journals, importer bundles feeding `register_win_sys_driver`) lands as follow-ups, mirroring the Phase 3 pattern.
15. **Bundle format:** `driver.hrl` (make_hives-supported subset: string/int/bool only, binary seeds rendered as hex for audit) **+ `manifest.json` as the authoritative record** (schema v1: SHA-256 per file, PCI binds, service definition, PE import/missing-API report, `seed_values` as `{subkey, name, reg_type, data_hex}` ready for `DriverHiveSpec`); `binaries/*.sys` + `assets/*` firmware copies; deterministic output (no timestamps unless explicitly requested).
16. **INF grammar:** **full generic grammar + semantic core** — sections/entries/quoted fields/comments, UTF-16LE or UTF-8, recursive `%Strings%` substitution (numeric `%NN%` dir macros preserved), arch-variant sections; semantic extraction covers `[Version]`, Manufacturer models/PCI IDs, `CopyFiles` (+`DestinationDirs`, firmware classification), `AddReg`/`DelReg` (flags/type-code decoding, DELVAL/KEYONLY), `AddService`, `[SourceDisksFiles]`. Registry writes outside the driver jail subtree are *recorded, not seeded*; `REG_MULTI_SZ`/`REG_EXPAND_SZ` seeds carry `unsupported_in_jail` per the Phase 2 mapping.
17. **ShadowProxy + quarantine semantics:** the journal is **shim-owned, bounded FIFO** (default 1024 ops) of *grant-checked writes only* — denied accesses never enter it; it survives `terminate()` (`CrashReport.shadow_journal_ops`); replay re-applies port/BAR/config writes onto the fresh transport and **skips MSI programming** (vectors must be re-allocated under the new lease generation). Circuit breaker defaults: backoff 200 ms doubling to a 30 s cap, **3 crashes within 60 s → 10 min quarantine**; crashes during quarantine are counted but never extend it; a healthy run forgives the window without lifting an active quarantine.

### 9.4 Phase 4 Wiring Follow-up Decisions (Locked)

18. **Bundle loader:** driver-manager has **no JSON dependency** (and none added) — `bundle_loader.rs` carries a small strict parser for the manifest subset and rejects whole bundles on malformed JSON, a missing `driver` object, a non-64-hex SHA-256 pin, or bad seed hex; `load_manifests` collects per-bundle errors so one corrupt bundle cannot abort boot. Filesystem enumeration stays supervisor-side (bootfs/blobfs paths); the loader sees manifest texts. Registration keys are `pci:vvvv:dddd` per deduped bind, raw ACPI ids, or the service name when bindless; priority `0`, kind `WinSys`, `fallback=true` (Phase 3 hook). Seeds decode to bytes in an `ImportedDriver` mirror struct — conversion to `huesos-win-sys` `DriverHiveSpec` happens when the generating host exists.
19. **Quarantine wiring scope:** **driver-host services only** (user lock) — acpi/pci managers keep their bespoke `RestartBackoff` paths untouched. The supervisor gains a lazy per-host `CrashTracker` map (`DriverManager.crash_trackers`, clock = `libcanvas::system::monotonic_ns`): input-host launch failure, `KEYBOARD_SERVICE_FAILED`, and nvme-host launch failure record crashes (decision logged); the 3rd input heartbeat records success. Remaining hosts adopt the same two-line calls as a follow-up; selection consumption goes through `ServiceRegistry::select_host_when` + `DriverManager::driver_host_available` once device→host selection queries the registry.

### 9.5 `driver-host-win64` Minimal Real Host Decisions (Locked)

20. **Scope:** **minimal real host** (user lock) — a standalone userspace crate (`crates/huesos-userspace/driver-host-win64`, lib + bin) that really loads a PE32+ driver image, patches its IAT, and jumps to `DriverEntry`; the driver under test is a synthetic clean-room image hand-assembled by host code (pool + HAL BAR + NDIS echo + graceful bugcheck, plus a hard-fault variant). Running a live proprietary `.sys` (e1000e) is the next increment, not this PR (such files cannot live in the repo/CI by policy).
21. **Execution model:** **process-per-driver jump** (Genode model). A ring-3 process holds no handle to its own VMAR (heap pages are `NO_EXECUTE`), so the host runs as *parent + guest*: the parent spawns a guest copy of itself with `spawn_elf_from_vmo_with_vmar`, retains the guest root VMAR, and maps the driver W^X into the **day-1 layout regions** of the guest VMAR (driver `0x0010_0000_0000`, shim `0x0010_0100_0000`); the guest publishes its `extern "win64"` thunk VAs in a shared info page, the parent patches the staged image's IAT to those VAs before mapping, and the guest jumps `DriverEntry`. Graceful `KeBugCheckEx` extracts the ShadowProxy journal to the parent before the guest exits; a hard `#PF` kills only the guest (journal extraction on hard faults is a documented v1 limitation). WRPKRU marking stays reserved for Phase 3b.
22. **Bridges:** **loopback fakes** (user lock) — `HalTransport` over an in-memory device model and `NetStackBridge` as an echo loopback, both inside the guest; this proves the thunks→rings→OID wiring without IPC. Real bridges to `pci-manager`/`net-service` (DeviceLease RPC + frame channel), supervisor spawning of hosts for imported bundles, and quarantine consumption at selection time are follow-ups. Import surface v1: `ExAllocatePool2`/`ExFreePool`/`KeBugCheckEx` (ntoskrnl), `HalWriteBarU8`/`HalReadBarU8` (hal.dll shim names), `NdisSendFrame`/`NdisReceiveFrame` (whole-frame shim API per the Phase 5 lock); unknown imports fail the load loudly, never silently.
23. **Bundle host:** **supervisor-spawned imported-bundle hosts** (`arena/win64-bundle-host`, win64-smoke gated) — the kernel build compiles a clean-room miniport (`tools/test-drivers/huesos-test-drv`, in-tree Rust + `defs/*.def` import libs; proprietary `.sys` files still cannot enter repo/CI per lock 20) to a PE32+ `.sys` with rustc build-std + rust-lld at the day-1 base `0x4000000000`, runs it through the Phase 4 importer, and stages `/drivers/bundles/huesostestdrv/{manifest.json,*.inf,binaries/*.sys}` in BOOTFS. At BOOTFS install driver-manager discovers bundles (listing prefix `/drivers/bundles`), parses manifests (`bundle_loader`), verifies each `.sys` against its SHA-256 pin (`huesos-blobfs`), registers it behind its binds, converts seeds to a `DriverHiveSpec` and generates the private HIVE (`huesos-win-sys`); at win64 host spawn the first pending bundle's sys+HIVE bytes ride `bundle:sys:<len>`/`bundle:hive:<len>` VMOs (single-slot v1 — the lease carries no vendor/device to match against). The host parent runs a `bundle` scenario first (real bridges), the guest attaches the HIVE (`attach_private_hive_hcr`), maps the arbitrary PE (headers parsed from the materialized backing; images must fit below the pool window at `DRIVER_BASE+0x80000`), and jumps `DriverEntry`; the import surface grows to 13 thunks (slots 7–12: `NdisMRegisterMiniportDriver` — traits recorded, `InitializeEx` invoked synchronously without the state lock, `MmMapIoSpace` → the mapped BAR window VA, `NdisOidRequest`/`NdisOidSet`, `KeStallExecutionProcessor`, `RtlQueryRegistryValue` over absolute jail paths). Unknown imports still fail the load loudly. Gated smoke green (`WIN64BUGCHECK code=3774873616` = `0xE1000010`, `bar_ops=1 net_ops=2 rx_frames=1 mode=real`).

---

## 10. References & Prior Art

- Microsoft Learn — *DriverEntry of Display Miniport Driver* (`DxgkInitialize` / `DxgkInitializeDisplayOnlyDriver` / `KMDOD`): <https://learn.microsoft.com/en-us/windows-hardware/drivers/display/driverentry-of-display-miniport-driver>
- Microsoft Driver Resiliency Initiative (2025 overview): <https://windowsforum.com/news/microsoft-driver-resiliency-inbox-drivers-isolation-and-kernel-safeguards.389927/>
- Google Kage / VKage — LLVM Lightweight Fault Isolation for Driver Sandboxing (Oct 2026): <https://www.phoronix.com/news/Kage-Linux-Driver-Isolation>
- SafeBPF / Hardware-assisted Defense-in-Depth (Intel MPK/PKU) & eBPF'26 Papers: <https://www.yunwei37.com/blog/2025>, <https://ebpf.github.io/2026/papers.html>
- seL4 Device Driver Framework (`sDDF` 0.7.0, Aug 2026) & LionsOS: <https://trustworthy.systems/projects/drivers/>, <https://trustworthy.systems/projects/drivers/sddf-design-latest.pdf>
- Fuchsia Driver Framework v2 (DFv2) — Nodes, Bind Rules, Runner (`fallback`, `colocate`, `host_restart_on_crash`): <https://fuchsia.googlesource.com/fuchsia/+/83854f31e881f0f9aa2bd848a84a94e01fb09dd9/docs/concepts/drivers/driver_framework.md>, <https://fuchsia.dev/fuchsia-src/concepts/components/v2/driver_runner>
- Genode OS Framework 26.05 & Sculpt OS 26.10 (2025–2026): <https://genode.org/documentation/release-notes/26.05>, <https://genode.org/about/road-map>, <https://www.sel4.com/Summit/2025/slides/sculpt-os.pdf>
- Linux IOMMU IOVA Magazine Allocator, Strict vs Lazy (`DMA-FQ`) Invalidation (Linux 7.5, Dec 2026), & Bounce-Buffer TOCTOU Discussion (LWN, May 2026): <https://kernel-internals.org/iommu/iova-allocator/>, <https://commandlinux.com/news/linux-7-5-fixes-large-nvme-throughput-regression-present-since-linux-7-3>, <https://lwn.net/Articles/1072552/>
- Shadow Drivers & Nooks Recovery (Swift et al.) and Component-Level Recovery (`VampOS`, DSN 2024): <https://pages.cs.wisc.edu/~swift/papers/recovering-drivers.pdf>, <https://dsn2024uq.github.io/Proceedings/pdfs/DSN2024-6rvE3SSpzFYmysif75Dkid/410500a015/410500a015.pdf>
