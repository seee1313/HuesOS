# HUEKRNL / HDDM — HuesOS Display & Graphics Kernel

Status: **design + Phase 1+2 code landed, DXGK 6a display-only shim landed** (2027-01-01, project-lead owned; PR #374 design, PR #375 native HueKrnl code, PR #376 `dxgkrnl.sys` display-only shim).
This document is the authority for the GPU/display stack. Where it differs from
the 2026-12-31 "locked shape" note in
[WINDOWS_DRIVER_SANDBOX_ROADMAP.md](WINDOWS_DRIVER_SANDBOX_ROADMAP.md) §6, this
document wins and §6 points here.

Nothing here is "verified" in the sense of [STATUS.md](STATUS.md): it is a
design contract. Every implementation claim must still be backed by a host test,
a QEMU gate, or a bare-metal run.

---

## 1. Scope and principles

**Name lock.** The display-driver model is **HDDM** (Hues Display Driver
Model). The native protocol is **HGFX**. The system service is `huekrnl.exe`.
The high-level client bridge is `huekrnl.dll`. The zero-heap ICD transport is
`huegfx.dll` (crate `huesos-gfx-client`). The compositor is `hexagon.elf`.

**Principles.**

1. **Dual-use, native first.** `huekrnl.exe` is a general graphics-kernel core.
   Native HuesOS GPU drivers target it directly; Windows `.sys` miniports reach
   it through a DXGK shim that is an **adapter**, not part of the core. The core
   is WDDM-agnostic: no `Dxgk*`/`VidPn`/`D3DKMT*` concept may appear in it.
2. **Zero-syscall data plane.** Rendering commands are written by clients into
   VMO rings in place; IPC is used only for doorbells, fence waits, and control
   plane operations.
3. **Capability isolation.** All GPU resources are HuesOS objects reached
   through handles with rights. The GPU page table (PDB) is the hardware
   isolation boundary (ADR-002).
4. **Recoverability.** A GPU driver or `huekrnl.exe` crash must not take down
   the display session; the last valid frame stays on screen and the stack
   re-arms through escrow + journal replay (§9).
5. **No full GUI before 2D acceleration.** A desktop environment is out of
   scope until the compositor can blend through at least one hardware plane
   with a hardware cursor and page flip, not a CPU dirty-blit. The terminal
   remains the primary UI until then.

---

## 2. Reference architectures (do not reinvent)

Each mechanism below is adapted from a named, shipped design. The adaptation is
HuesOS-specific; the idea is not.

| Concern | Source design | What HuesOS takes |
| --- | --- | --- |
| MSD / ICD split, VMO buffers, per-connection GPU address space, client-managed GPUVA, import/export, per-connection fault containment | **Fuchsia Magma** (RFC-0198 + Magma design) | `huekrnl.exe` = MSD, `huegfx.dll` = ICD transport, VMO = buffer, per-client GPUVM, client picks GPUVA, `GROWABLE` maps, connection-scoped GPU faults |
| Buffer sharing + explicit sync + CPU cache bracket | **Linux dma-buf** (`DMA_BUF_IOCTL_SYNC` START/END + READ/WRITE, `dma-resv`, `sync_file` import/export) | `VmoBeginCpuAccess`/`VmoEndCpuAccess`, per-range cache policy, fence import/export (§5.1, §7) |
| Memory placement, LRU eviction, VM_BIND, protected-allocation budget | **Linux TTM / Xe** (`ttm_bo_validate`, `VM_BIND`, DMEMCG) | placement rules, per-context GPU budget, protected-vs-unprotected eviction (ADR-006) |
| GPU job scheduling, priority starvation, deadline policy | **Linux DRM scheduler** (FIFO → deadline RFC → fair/CFS-inspired; Linux 7.2 fair default reverted) | single `VidSch`, per-context entities, priority buckets v1, optional `deadline` (ADR-004) |
| VidMm / VidSch / VidPn, TDR, device-lost recovery, GPUVA | **Windows WDDM** | vocabulary + recovery shape for the shim; TDR two-stage (§9) |
| SPSC rings, lazy doorbell, data region unmapped from driver | **seL4 sDDF** | submission rings + `Channel`/`Event` doorbell (§6) |
| Driver framework, composite nodes, `driver-index`, restart policy | **Fuchsia DFv2** / HuesOS `driver-manager` | `huekrnl` + `driver-host-gpu-*` composite node (§3) |
| Atomic plane-stack commit, EDID, mode list | **Linux DRM/KMS** | `DisplayConfigSnapshot` + `CheckConfig`/`ApplyConfig` + `config_stamp` (§8) |
| Framebuffer fallback before a GPU driver | **Redox `vesad`** / UEFI GOP | terminal owns GOP until `huekrnl` takes over (§8.6) |

---

## 3. Topology and processes

```
init
├── huekrnl.exe            (top-level system service, like net-service/audio-service)
├── hexagon.elf            (compositor, renders into VMO surfaces)
├── terminal.elf           (boot console + GOP fallback)
└── driver-manager
    └── driver-host-gpu-*  (hardware owner: native driver or .sys shim)
```

- `huekrnl.exe` is spawned by **`init`/supervisor** as a top-level service, not
  by `driver-manager`. It is the display/memory/scheduling authority.
- `driver-host-gpu-*` is spawned by **`driver-manager`** and owns the
  `DeviceLease` (MMIO/BAR, interrupts, DMA). It never exposes hardware directly
  to clients.
- `huekrnl.exe` and `driver-host-gpu-*` are a **composite node** in
  `driver-index` (like audio+amp), `colocate = false`,
  `host_restart_on_crash = true`, with a generation-badged re-bind.
- `huegfx.dll` (in `huesos-gfx-client`) is the zero-heap ICD transport linked
  into Vulkan UMDs (RADV / `amdvlk64.dll`). `huekrnl.dll` is the high-level
  bridge used by `gdi32.dll` (`D3DKMT*`) and the native compositor.

**Two client classes, one protocol.** ICDs (in app processes, via `huegfx.dll`)
and KMDs (in `driver-host-gpu-*`) are both clients of `huekrnl.exe` over HGFX.
This is the Magma MSD/KMD/ICD triple.

---

## 4. Native protocol (HGFX) — ADR-005

**Context.** The native ABI is the product; the DXGK shim is an adapter. It
must be versioned, `#[repr(C)]`, host-testable, and shared by ICD, KMD, and
`huekrnl`.

**Decision.** New crate **`huesos-gfx-proto`** (`#![forbid(unsafe_code)]`),
following the existing `huesos-hxfs-proto` / `huesos-ec-proto` pattern:

- All cross-process GPU structures are `#[repr(C)]` and live only here.
- Protocol version + feature flags in a manifest, negotiated at connect.
- Objects: `Vmo`, `GpuVmo` (a VMO bound into a GPUVM), `Context`, `Queue`,
  `Fence`, `DisplayPath`, `PlaneStack`.
- Command stream is a **hybrid**: standardized control operations
  (`AllocVmo`, `MapGpu`, `Present`/`Flip`, `TimelineFence`, `VmBind`) plus an
  opaque **vendor blob** for rendering commands. The core never parses PM4.
- Host-testable: the protocol codec and state machine run in the host suite
  without hardware, like the other `-proto` crates.

**Consequences.** Native drivers and UMDs can be built and tested without a
`.sys`; the DXGK shim is a pure translation layer; ABI breaks are visible as
protocol-version gates, not runtime surprises.

---

## 5. Memory model

### 5.1 Cache coherence — ADR-001

**Context.** Zero-copy on a UMA APU (Ryzen Barcelo) means the same physical
pages are written by the CPU and read by the GPU (and vice versa). Without a
cache protocol this is silently corrupt.

**Source.** Linux **dma-buf**: `DMA_BUF_IOCTL_SYNC` brackets CPU access with
`SYNC_START`/`SYNC_END` and `READ`/`WRITE` flags, and explicitly provides *cache
coherency only, not access exclusion* (ordering is the client's job via fences).

**Decision.**

- Every GPU-accessible VMO range has a `CachePolicy`: `Uncached`,
  `WriteCombined` (CPU-write/GPU-read fast path), or `WriteBack`.
- CPU access is bracketed by `VmoBeginCpuAccess(vmo, range, Access)` /
  `VmoEndCpuAccess(vmo, range, Access)`. `Begin` performs the required cache
  maintenance for the transition into CPU access; `End` performs the
  transition out. `Access` is `Read`/`Write`/`ReadWrite`.
- Ordering is **explicit only**: a client must wait on the GPU fence before
  `Begin(Read)`, and must signal the fence after `End(Write)` before the GPU
  may read. There is no implicit kernel ordering (this is the dma-buf split:
  sync ≠ exclusion).
- For UMA: vertex/texture upload buffers are `WriteCombined`; render targets
  that the CPU reads back are `WriteBack` and are invalidated on
  `Begin(Read)` after the GPU fence.

**Consequences.** Zero-copy is safe; the cost is a cache op per ownership
transfer, which is exactly what dma-buf does. The old "хз" is now a contract.

### 5.2 GPU page table is the security boundary — ADR-002

**Context.** GPUVA is translated by hardware, so the GPU page table (PDB) is
the isolation boundary. If it is programmable by an untrusted party, a client
can point GPUVA at another client's (or the kernel's) physical pages.

**Source.** **Fuchsia Magma**: each connection gets a private GPU address
space; a client program can only access buffers imported into that connection;
a GPU fault in one connection tears down only that connection. **Linux**:
per-process PPGTT/GPUVM, driver-managed page tables.

**Decision.**

- Each client connection has a `GpuVm` object with a 48-bit GPUVA space and a
  `GpuVaMap` registry (range → `GpuVmo` + rights + generation).
- **The client picks GPUVA** (Magma's preferred model: avoids per-submit
  patching), but `MapGpu` is validated by `huekrnl.exe`: the range must lie
  within a VMO the client owns, the VMO must be bound to that client's GPUVM
  and IOMMU domain, and the requested rights must be a subset of the VMO's.
- **Only the driver programs the PDB**, under its `DeviceLease`. `huekrnl`
  never writes PDB entries directly; it only validates `MapGpu` requests and
  hands the driver a validated mapping descriptor. The driver is trusted (it is
  the hardware owner) but its input is a allowlist of validated mappings.
- A GPU fault on an invalid/unmapped GPUVA is **contained per connection**:
  unmap the range, invalidate the GPUVM's TLB entries, mark the context
  `DEVICE_LOST`, report to that client only. Other connections are untouched.
- Mappings are generation-badged; a stale `GpuVaMap` from a previous driver
  generation is rejected.

**Consequences.** The security invariant is explicit: *a command buffer can
only reference GPUVA that `huekrnl` validated at `MapGpu` time; the GPU MMU
enforces the rest.* This is the GPU analogue of W^X + IOMMU for DMA.

### 5.3 GPU memory budget and eviction — ADR-006

**Context.** On an iGPU/UMA, one process can allocate all of system RAM. There
must be a hard budget, and eventually eviction.

**Source.** **Linux TTM / Xe**: buffer objects have placement rules (VRAM
preferred, sysmem fallback), are charged to a budget, and are evicted LRU-style
behind fences; **DMEMCG** adds protected allocations that can evict unprotected
ones but not vice versa.

**Decision.**

- Every GPU allocation has **placement rules** (`VramPreferred`,
  `VramRequired`, `SysmemOnly`, `Stolen` for GOP) and is charged against a
  **per-context / per-Job GPU memory budget** (an extension of the existing
  `Job` quota, see [QUOTAS.md](QUOTAS.md)).
- **v1: hard budget, no eviction.** Allocation fails with an out-of-memory
  error when the budget is exceeded. This is correct for UMA iGPU and avoids
  the TTM complexity before it is needed.
- **v2: TTM-style eviction.** LRU eviction of unlocked buffers behind their
  `dma-resv`-style fences, with protected (compositor) allocations able to
  evict unprotected ones, never the reverse. Moves use the GPU copy/blit
  engine when available, CPU memcpy as fallback (as i915/xe do).
- **Sparse / partial residency** is the `GROWABLE` case: `MapGpu` may map a
  range with uncommitted pages; a GPU fault on such a page invokes the driver's
  fault handler to commit pages (async `VmBind` bound to a timeline fence), and
  the fault is reported to the owning client only.

**Consequences.** No single app can starve the compositor; the path to discrete
VRAM and eviction is designed in, not bolted on.

---

## 6. Submission and scheduling — ADR-004

**Context.** Two schedulers (a KMD VidSch and a HueKrnl VidSch) will fight;
and strict priority buckets starve low-priority clients.

**Source.** **Linux DRM scheduler**: one scheduler per GPU, entities = contexts;
FIFO has priority starvation; the **deadline policy** (RFC v3) assigns
`deadline = submit_ts + offset[priority]` (≈100µs kernel / 1ms high / 5ms
normal / 100ms low) in a single run queue; the **fair/CFS-inspired** policy
(Linux 7.2) was **reverted as default** after compositor freezes, so it is not
the safe v1 choice.

**Decision.**

- **One scheduler.** `huekrnl.exe` `VidSch` is the only HuesOS-level GPU job
  scheduler. Per-context software queues are arbitrated by `VidSch`; the KMD's
  own scheduler is not used for HuesOS clients — for the `.sys` path the shim
  maps WDDM queue semantics onto one huekrnl entity per context.
- **v1: 2–3 strict priority buckets** (Realtime/Compositor > Normal >
  Background), FIFO inside each bucket. This is the safe choice given the
  Linux 7.2 revert.
- **Optional `deadline` on submit** (the DRM deadline policy): the compositor
  submits with `deadline = next_vblank`. A later high-priority job can overtake
  an earlier low-priority one, but the low-priority job still gets its turn.
  This is the planned v2 evolution and costs one field now.
- **Preemption: command-buffer-boundary only in v1** (no mid-shader). A single
  long command buffer must not block the compositor for seconds. Mid-shader
  preemption (VGPR/SGPR context save, `DxgkDdiPreemptCommand`) is deferred.
- **Submission transport:** SPSC VMO rings per sDDF (Request/Used +
  Free/Completion), with `Channel`/`Event` as a **lazy doorbell** only when the
  ring was empty, and for rare control ops (`VmBind`, `CreateAllocation`).
- **Cancellation:** killing a context cancels all its queued command buffers and
  signals their fences with an error, so waiters do not hang.

**Consequences.** The compositor is protected from both priority inversion and
a single runaway client; the scheduler story is defensible against the Linux
7.2 experience instead of repeating it.

---

## 7. Fences and synchronization

**Source.** Linux **dma-buf** `sync_file` export/import + **DRM syncobj**;
Vulkan `VK_KHR_external_fence_*`; Wayland/X11 explicit ownership transfer.

**Decision.**

- A fence is a **timeline counter in a shared VMO** (`AtomicU64`); `Event`/
  `Channel` is used only to sleep/wake a waiting thread (futex-style). This is
  the zero-syscall path: a waiter polls the VMO, and only sleeps if needed.
- Fences are **importable/exportable** as VMO handles, so a compositor can wait
  on an app's fence and an app can wait on a compositor fence (explicit sync).
  Cross-process and cross-device (multi-GPU) sharing uses the same handle.
- **Explicit sync only.** There is no implicit kernel ordering; ownership
  transfer points in the protocol guarantee that only one component uses a
  buffer at a time (the Wayland present/idle model). This is required for
  zero-copy.
- `VSync VMO` carries `vblank_seq` **and** `latest_applied_config_stamp`, so a
  client can tell which frame/layout is physically on the panel without a
  syscall.

---

## 8. Display

### 8.1 Ownership and scanout

- In steady state **`huekrnl.exe` owns the GOP framebuffer and the presentation
  authority**; the driver maps it read-only for scanout. "Ownership" means the
  master handle + the right to present, not exclusive mapping.
- Flip is a **zero-copy page flip through the GPU display plane**
  (`DxgkDdiSetVidPnSourceAddress` on the WDDM path). CPU blit is only the
  emergency GOP fallback when no GPU driver is running or the driver crashed.
- The `hexagon.elf` compositor and `terminal` render into their own VMO
  surfaces and hand them to `huekrnl.exe` for display.

### 8.2 Atomic plane-stack commit

- The whole screen topology is one flat `#[repr(C)]` `DisplayConfigSnapshot`
  (zero-heap, no iterators/callbacks), committed in two phases:
  `CheckConfig(snapshot)` (dry-run: can the hardware drive this at this
  bandwidth?) then `ApplyConfig(snapshot, config_stamp)`.
- `config_stamp: u64` is monotonic. The driver publishes
  `latest_applied_config_stamp` in the VSync VMO; the compositor sees which
  layout is live without a syscall. This is DRM atomic modeset with a
  data-driven snapshot.
- The driver translates the snapshot into WDDM
  (`DxgkDdiCheckMultiPlaneOverlaySupport3` + `DxgkDdiCommitVidPn` +
  `DxgkDdiSetVidPnSourceAddressWithMultiPlaneOverlay3`) **only on
  `mode_changed`**; ordinary frame/layer changes pass VMO addresses only.

### 8.3 Vblank, cursor, EDID

- **Vblank is waited on by the driver** (MSI/IRQ from the CRTC/DCN); `huekrnl`
  gets an async notification via the fence/VSync VMO and unblocks the present
  queue.
- **Hardware cursor plane** with its own VMO and position, updatable without a
  mode set.
- **EDID parsing lives in `huekrnl.exe`** in a `#![forbid(unsafe_code)]`
  zero-heap module; drivers and `acpi-manager` pass raw 128–512 byte blobs.
- **Mode list = intersection** of EDID base modes + GOP fallback + driver
  hardware limits. If EDID is missing on an internal panel: ACPI `_DDC` →
  `DxgkDdiRecommendFunctionalVidPn` → synthesize a single GOP mode
  (width/height/60 Hz).
- **Multi-display, rotation, HDR/color management: deferred.**

### 8.4 Mode set ownership

Mode changes are always coordinated by `huekrnl.exe`; the driver reprograms the
controller (`DxgkDdiCommitVidPn` for mode, `DxgkDdiSetVidPnSourceAddress` for
flip) because `huekrnl` has no MMIO access.

### 8.5 Power

DPM/SMU/GFXOFF/clock gating live in the driver (`amdkmdag.sys` in
`driver-host-win64`); laptop thermals (TDP/STT/fans) are coordinated with
EC/ACPI; `huekrnl.exe` only sends load hints (`Idle`/`Active`/`Boost`).

### 8.6 Boot handoff

Before `huekrnl.exe` is up, the **terminal owns the GOP framebuffer** (Redox
`vesad` model). The handoff is a real capability transfer of the master GOP
VMO handle with revocation of the previous owner's write rights. If both
`huekrnl.exe` and `hexagon.elf` are down, the supervisor's escrowed master
handle goes to the terminal, so the boot console always has a path back.

---

## 9. TDR and recovery — ADR-003

**Context.** `huekrnl.exe` is a single point of failure, and a hung GPU must
not wedge the desktop.

**Source.** **Windows WDDM TDR** (two-stage: engine reset, then driver restart)
and the project's own **`shadow_arena.rs` / `supervisor/escrow.rs`**
(generation-badged journal replay used by `driver-host-win64`).

**Decision.**

- **Watchdog (2000 ms, `hues-async`):** if a context has submitted work but its
  `completed_seq` in the Fence VMO has not advanced, raise TDR.
- **Stage 1 — soft engine reset** (`DxgkDdiResetFromTimeout` /
  `ResetFromTimeout`): reset the hung ring, mark only the guilty context
  `DEVICE_LOST`. The compositor and other windows keep running.
- **Stage 2 — hard reset:** if the driver does not acknowledge within 500 ms or
  the reset fails, the supervisor kills `driver-host-gpu`, performs synchronous
  `DeviceLease` teardown + IOTLB invalidation + PCI FLR, switches to GOP
  scanout, and starts a new driver generation.
- **State replay:** the shadow journal is a zero-copy reserve-commit VMO arena
  of **declarative** operations only (`Allocation`, `MapGpu`, `DisplayConfig`,
  `PlaneStack`). It never logs `Present`/`Flip` or PM4 contents. On restart,
  the supervisor re-binds a fresh driver and replays the journal
  (idempotent, generation-badged); clients re-import their VMOs. A `huekrnl`
  crash must not require a compositor restart.
- **Restart policy:** `host_restart_on_crash = true` with a budget (e.g. 2–3
  restarts per 10–15 s) and automatic **quarantine** (persistent on ESP) with a
  fallback to GOP scanout.
- **On `.sys` crash during present:** freeze the last valid frame and switch to
  GOP scanout (no bare terminal while `huekrnl`/`hexagon` are alive).

**Consequences.** The recovery story is the WDDM TDR shape implemented with the
project's existing journal/escrow machinery, and the journal is bounded to
control-plane state.

---

## 10. Security

- **PDB is the boundary** (ADR-002): validated `MapGpu` only; driver programs
  page tables; per-connection fault containment.
- **`DxgkDdiEscape` is never passed through.** Allowlist by known escape codes
  and UMD contexts; all buffers are copied in/out with bounds checks and hard
  pointer isolation.
- **Firmware/VBIOS** is loaded through a capability like the `btrtl` USB-HCI
  loader, pinned by hash, and is never writable by the guest. (The old "хз"
  on VBIOS is now: use the `btrtl`/Phase-4 bundle importer, pin the blob, and
  verify on the Infinix before committing to 6b.)
- **IOMMU:** one hardware domain per driver (inside `DeviceLease`), plus
  per-client GPU page tables — not per-client IOMMU domains (matches Magma).
- **DMA:** `DeviceLease` + `DmaPool`, extended with `DeviceLeaseAttachVmo` so
  user VMOs are DMA'd directly without a bounce buffer.
- **MPK/PKRU jail** is extended into `driver-host-gpu` **only if CPUID `PKU`
  is present** (Zen 3/Barcelo may lack it). If absent, the fallback is the
  normal ring-3 + IOMMU isolation — never "no isolation".
- **Shadow journal** logs control plane only (§9).

---

## 11. WDDM / `.sys` adapter

The DXGK shim is an **adapter**, not the core.

- **6a (KMDOD vertical slice, mandatory first):** `KMDDOD_INITIALIZATION_DATA`
  + `DxgkInitializeDisplayOnlyDriver` (`DxgkCbAcquirePostDisplayOwnership` from
  GOP, `DxgkDdiPresentDisplayOnly`, filtered `DxgkDdiEscape`), verified with a
  clean-room display-only test `.sys`. Present goes through the `huekrnl`
  present queue, never directly to GOP.
- **6b (full WDDM miniport, `amdkmdag.sys` target):** minimal `DxgkInitialize`
  + `DxgkCb*` + VidPn display-only first, then command submission/fences, then
  the optional `D3DKMT*` bridge in `win64-runtime` for Vulkan UMDs
  (`amdvlk64.dll`) or a ported **Mesa RADV** ICD over `huegfx.dll`.
- The KMD's queue model is mapped onto one huekrnl entity per context; the KMD
  VidSch does not arbitrate HuesOS clients.
- **Native path is first-class and ships first** (see §13), so the `.sys` path
  is not on the critical path for "GPU works".

---

## 12. CI and testing

Following the project's `ec_sim` / `i2c_sim` pattern:

- **`huesos-gpu-vm`**: a simulated GPU (virtio-gpu / Bochs in QEMU) plus a
  native `driver-host-gpu-virtio`. This exercises the full stack — protocol,
  `MapGpu`, commit, fences, plane-stack, TDR — without hardware.
- **Host suite** for `huesos-gfx-proto` (codec, state machine, validation).
- **Fault injection:** GPU hang (TDR both stages), invalid GPUVA fault,
  `.sys` crash during present, driver restart + journal replay, quarantine
  after rapid crashes.
- **QEMU gates** in `scripts/ci-qemu-*`, mirroring the existing smoke gates.

---

## 13. Phasing and gates

The native stack is the critical path; the `.sys` adapter is an add-on.

1. **Native protocol + memory + display:** `huesos-gfx-proto`, `huekrnl.exe`
   skeleton, virtio-gpu native driver, `huegfx.dll`, `hexagon` present.
   *Status:* code landed — `huesos-gfx-proto` (codec + ADR decision cores,
   host-tested), `huekrnl.exe` (HGFX server), `driver-host-gpu` (VirtIO-GPU
   KMD), `huesos-gfx-client` (`huegfx.dll`). *Gate (not yet run):* a
   triangle/surface presented via a hardware plane in QEMU, terminal still
   the boot console.
2. **Scheduling + fences + recovery:** per-context queues, deadline field,
   fence import/export, TDR stage 1/2, journal replay.
   *Status:* decision cores landed in `huesos-gfx-proto` (`sched.rs`,
   `fence.rs`, `tdr.rs`, host-tested); wired into `huekrnl.exe`. *Gate (not
   yet run):* compositor keeps rendering while a client hangs; recovery
   with no compositor restart.
3. **6a KMDOD `.sys`:** clean-room display-only miniport.
4. **6b full WDDM:** `amdkmdag.sys` display-only, then submission, then
   `D3DKMT*`/RADV.
   *Gate (6b):* Vulkan triangle on the Infinix (Barcelo) via RADV or
   `amdvlk64.dll`.

A desktop environment is explicitly **after** phase 2 and is gated on hardware
plane composition, not CPU blitting.

---

## 14. Open questions (was "хз")

| # | Question | Proposal |
| --- | --- | --- |
| 37 | Multi-display in v1 | Defer; design one path, allow a list |
| 38 | eDP backlight | Composite node (GPU + EC), exposed as a display property; defer |
| 53 | Cache flush/invalidate | **Closed: ADR-001** |
| 58 | Power gating | Driver (SMU) + EC thermals + huekrnl hints (§8.5) |
| 65 | Bundle signatures | Reuse Phase-4 manifest pinning; Ed25519 only with Hive Security v2 |
| 72 | First `.sys` | Clean-room KMDOD first, then `amdkmdag.sys` |
| 73 | VBIOS/firmware | `btrtl`-style loader, pinned blob; verify on Infinix |
| 75 | 6a acceptance | `hsh`/test surface through the present queue |
| 76 | 6b acceptance | Vulkan triangle on Infinix |
| 77 | Order | 6a before 6b; native virtio before both |
| 79 | Compositor in v1 | Yes (hexagon), single fullscreen client at first |
| 83 | HIVE keys | `huekrnl.hcr` for static policy/presets only; runtime topology in shared VMO |
| 84 | Manifest | `gfx:huekrnl` composite node |
| 85 | `huesos-fb`/`terminal` | Move to huekrnl; keep GOP fallback |

---

## 15. References

- Fuchsia RFC-0198, *Magma API* — https://fuchsia.dev/fuchsia-src/contribute/governance/rfcs/0198_magma_api_design
- Fuchsia, *Magma: Design* — https://fuchsia.dev/fuchsia-src/development/graphics/magma/concepts/design
- Linux kernel, *Buffer Sharing and Synchronization (dma-buf)* — https://docs.kernel.org/driver-api/dma-buf.html
- LWN, *dma-buf: Add an API for exporting sync files* — https://lwn.net/Articles/894061/
- Linux kernel, *Xe Memory Management (TTM, VM_BIND, eviction)* — https://docs.kernel.org/gpu/xe/xe_mm.html
- Tvrtko Ursulin (Igalia), *Deadline policy for the DRM scheduler* (RFC v3) — https://www.mail-archive.com/dri-devel@lists.freedesktop.org/msg537798.html
- Igalia, *Fair(er) DRM GPU scheduler* — https://blogs.igalia.com/tursulin/fair-er-drm-gpu-scheduler/
- Phoronix, *Fair DRM Scheduler v4* — https://www.phoronix.com/news/Fair-DRM-Scheduler-v4
- heise, *Linux 7.2* (fair GPU scheduler reverted as default) — https://www.heise.de/en/news/Linux-7-2-New-Kernel-Brings-Performance-Optimization-11426046.html
- Microsoft, *Timeout Detection and Recovery (TDR)* — https://learn.microsoft.com/en-us/windows-hardware/drivers/display/timeout-detection-and-recovery
- seL4 Summit 2022, *The seL4 Device Driver Framework (sDDF)* — https://sel4.systems/Summit/2022/slides/d1_06_The_seL4_Device_Driver_Framework_(sDDF)_Lucy_Parker.pdf
