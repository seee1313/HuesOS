# NVMe Driver (ring-3 DriverHost)

Status: **userspace PCI Manager handoff (`AP-21`/`AP-22`) + `DeviceLease` + MSI-X/MSI + `HxFS v7` active on `main`; legacy kernel PCI scan removed (`tools/check-kernel-no-pci.py`)**.
`pci-manager` enumerates NVMe (`01:08:02`), validates/commits BAR0, programs MSI-X/MSI/INTx, and publishes a `Fixed`-relocation binding; `driver-manager` mints a generation-bound `DeviceLease`, BAR0 `Mmio` `Resource`, IRQ handles, and `DmaPoolGrant` VMO, then launches `/drivers/driver-host-nvme.elf` from BOOTFS. `driver-host-nvme` maps BAR0/DMA, initializes admin and per-CPU I/O queues (Identify Controller/Namespace model/serial/firmware metadata, PRPs up to 1 MiB), and serves the async `BlockDevice` and `VolumeManager` (including GPT partition discovery alongside raw superfloppy volumes) channels.

## Goal

A userspace NVMe driver running as a ring-3 DriverHost process, built on
`hues-async`. Scope (agreed): userspace DriverHost loaded from HBI `.img`, preallocated
64 MiB DMA pool, no heap allocation after initialization, interrupt-first I/O
(MSI-X → MSI → polling fallback), per-CPU I/O queues with depth 256, 1 MiB max
request size, and async BlockDevice protocol over Channel submissions plus Port
completions. This is the original staged goal; BlobFS/HxFS/VFS integration
now exists. Consult [STATUS.md](STATUS.md) and
[STORAGE_PRODUCTION_GATE.md](STORAGE_PRODUCTION_GATE.md) for current limits.

## Layering

The diagram below records the original staged implementation order. Labels
such as "later slice" are historical milestones, not a current status table;
use [STATUS.md](STATUS.md) and the production gate for current boundaries.

```
+------------------------------------------------------------+
|  Block service (read_blocks / write_blocks by LBA, Channel) |  <- later slice
+------------------------------------------------------------+
|  Async Controller (hues-async): submit -> CQE -> wake task  |  <- next slice
+------------------------------------------------------------+
|  Protocol foundation (this slice, host-tested):             |
|   regs  - controller register map + bitfields (CAP/CC/...)  |
|   cmd   - SQE/CQE, opcodes, status, Identify/Features,      |
|           admin + NVM I/O command builders                  |
|   prp   - PRP (Physical Region Page) layout                 |
+------------------------------------------------------------+
|  Transport abstraction: NvmeRegs (MMIO) + DmaMemory         |  <- with controller
+------------------------------------------------------------+
|  Kernel plumbing: map BAR into DriverHost + coherent DMA    |  <- on-target slice
+------------------------------------------------------------+
```

## Protocol foundation (`crates/huesos-nvme`, this slice)

Pure `no_std` + `core`, host-unit-tested (29 tests):

- `regs`: BAR0 register offsets and bitfield helpers — CAP (MQES, doorbell
  stride, timeout, page-size range), CC (enable with MPS/IOSQES/IOCQES/CSS),
  CSTS (RDY/CFS/SHST), AQA (admin queue depths), and doorbell offset
  computation from `CAP.DSTRD`.
- `cmd`: SQE (16 LE dwords = 64 B) and CQE (4 dwords = 16 B) as explicit dword
  arrays with accessors; admin and NVM I/O opcodes; completion status decoding
  (phase / SCT / SC / DNR / More); Identify CNS and Set-Features FID constants;
  builders for Identify, Create I/O CQ/SQ, Set Number of Queues, Read, Write,
  Flush.
- `prp`: PRP1 (offset-carrying first address), page-count, PRP-list detection,
  and per-page rest-entry computation for Read/Write.

No `unsafe`, no `unwrap`/`expect`/`panic!` (budget-neutral). The controller
rejects zero-block, namespace-out-of-range, short-buffer, DMA-window overflow,
invalid MDTS values, and malformed block-wire requests before touching queues or
device memory. The first controller slice uses one reusable bounded DMA data
buffer plus one PRP-list page for I/O, so repeated reads/writes no longer consume
the DMA window monotonically; transfers that would require chained PRP-list pages
are rejected until chaining is implemented.

## Async Controller (next slice)

Built on `hues-async`. The controller owns the admin queue and one-or-more I/O
queue pairs (SQ/CQ in DMA memory). Model:

- `submit(sqe)` writes the SQE to the SQ tail, assigns a command id (CID) tied
  to a `hues-async` task/waker, advances the tail, and rings the SQ doorbell.
- The completion loop (hybrid: a short CQ poll window after a submit, then
  waiting on the MSI-X interrupt delivered via a HuesOS `Port`) reads CQEs,
  matches the CID, and wakes the corresponding task. The CQ phase bit tracks
  wraparound; the CQ head doorbell is rung after processing.
- An I/O operation is a future that resolves with the CQE result once its
  completion arrives.

The whole submit -> CQE -> wake path is host-testable against an in-memory mock
controller (a `NvmeTransport` implementation that responds to register writes
and processes the queues), so the async logic is verified without hardware.

## Transport abstraction + kernel plumbing (on-target slice)

The driver accesses the device through two abstractions:

- `NvmeRegs`: 64/32-bit register reads/writes on BAR0.
- `DmaMemory`: physically-addressable memory for the SQ/CQ and data buffers
  (and PRP-list pages).

On-target, these are backed by kernel-provided capabilities:

- **Resource-backed BAR mapping**: Stage A discovers NVMe PCI functions through
  the validated ECAM/`HPCI` roots (legacy `0xCF8/0xCFC` only under
  `--features force-legacy`, which exists to exercise that path on machines
  without ECAM), validates BAR0 as a memory BAR, sizes it, and forwards an
  exclusive `Mmio` Resource label to `driver-host-nvme`. A 64-bit BAR0 (what
  every real consumer NVMe presents; QEMU's is 32-bit) contributes both its
  halves to sizing and only its low half to the requirement list, and an
  unassigned BAR (`base == 0`) is never forwarded: `driver-host-nvme` rejects
  it as `mmio-unassigned` rather than mapping the zero page. Stage B adds
  `Syscall::ResourceMap`, allowing a process that already holds an `Mmio` or
  `DmaPool` Resource handle to map only that Resource's page-aligned range into
  its own root VMAR. MMIO mappings are installed user-accessible, writable, NX,
  and `NO_CACHE`.
- **MSI-X/MSI interrupts**: Stage A records INTx line/pin and MSI/MSI-X
  capability metadata. The follow-up interrupt slice programs MSI-X table entries
  in BAR0 when available, falls back to MSI if MSI-X is unavailable/unsupported,
  disables INTx when message-signalled interrupts are enabled, reserves an `Irq`
  Resource over the programmed vector range, and lets `driver-host-nvme` create
  Interrupt objects from that Resource and bind them to a userspace Port. If
  neither MSI-X nor MSI can be programmed, the driver stays on the polling
  fallback path.

  The vector range is not a local convention: `huesos_abi::msi_vectors` owns the
  window (`0xD0..=0xE7`, 24 vectors), the per-device cap (8), and the
  `is_pci_msi_vector` / `pci_msi_window_fits` predicates. The IDT installer, the
  `InterruptCreateForResource` gate, the interrupt planner and the `pci-manager`
  allocator all read those constants. An exhausted window is *planned* as the
  INTx/polling fallback (`status=vector-window-exhausted fallback=polling`), not
  discovered as a failed `Interrupt::create_from_resource` after the device has
  already been programmed.

  Under an IOMMU the MSI doorbell page (`0xFEE0_0000`) is mapped into the device
  domain by both the VT-d and AMD-Vi bind paths. It belongs to no `DeviceLease`,
  so without that mapping a device's interrupt write faults and no interrupt is
  ever delivered, a failure mode that cannot appear on a machine without
  interrupt remapping.
- **Coherent DMA buffers**: boot reserves a preallocated `DmaPool` resource for
  the DriverHost. The first production target is a 64 MiB pool, physically
  contiguous, pinned, below 4 GiB when available, and device-visible. Stage B maps
  this pool into the DriverHost and carves admin queues, I/O queues, Identify
  buffers, the reusable data buffer, and PRP-list page from it without a heap.

The ABI side has a `ResourceKindAbi::DmaPool` / object `ResourceKind::DmaPool`
capability, a storage boot-info VMO (`huesos_abi::storage_boot`), and
`ResourceMapArgs` / `ResourceUnmapArgs` for fixed-address self-mapping
(`Syscall::ResourceMap` / `Syscall::ResourceUnmap`, the latter removing a
previously recorded mapping with a cross-CPU TLB shootdown).

## Block protocol / DriverManager registry

The async BlockDevice control protocol is a fixed request record over a Channel
and Port completions keyed by `request_id`. DriverManager reserves the registry
request:

```text
open:block:nvme
```

with the success response:

```text
service:block:nvme:channel
```

Stage C exposes the identified NVMe namespace through DriverManager. Clients send
`open:block:nvme` to the registry and receive `service:block:nvme:channel`. The
client then transfers a completion Port and VMO-backed buffer handles to the
DriverHost; fixed `AsyncBlockRequest` records submit Info/Read/Write/Flush and
completion packets are queued to the supplied Port. DriverManager still returns
`err:block:nvme-unavailable` until the DriverHost has identified the namespace.

Stage D adds `open:volume:system`: a handle-first VolumeManager service that
produces one raw whole-namespace system volume. This is intentionally optimized
for NVMe/SSD systems only, not generic rotational storage. `Volume.GetInfo`
returns the raw NVMe namespace geometry, `Volume.OpenBlockRange` returns a
range-relative BlockDevice handle with bounds enforcement, and
`Volume.OpenFsCandidate` returns the first block range future BlobFS/Hxfs code
should probe.

## Controller bring-up details that differ from QEMU

QEMU's NVMe model is forgiving in ways real controllers are not. The driver now
matches the spec on these points:

- **Page size** comes from `CAP.MPSMIN`, not from a hard-coded 4 KiB. A
  controller whose minimum page is larger rejects a lower `CC.MPS` and never
  enables.
- **Waits are wall-clock.** `CAP.TO` (500 ms units, floored at 500 ms) is the
  deadline for `CC.EN`/`CC.EN=0`; admin and I/O commands are bounded by the same
  timeout. A loop-iteration counter is not a timeout on real MMIO, where one
  read can cost microseconds. The ring-3 driver supplies the clock through
  `ClockGetMonotonicNs`; without a clock the loop guards still bound the wait.
- **Barriers.** The queue bases, `AQA`, and `CC` are separated by fences so the
  device cannot observe `CC.EN=1` before its queues exist.
- **Clean shutdown.** `Controller::shutdown` sets `CC.SHN = normal shutdown`,
  waits for `CSTS.SHST == complete`, and only then clears `CC.EN`. Previously
  shutdown jumped straight to `CC.EN=0`, leaving a real SSD to reset without
  flushing.
- **Namespace selection** comes from Identify CNS `0x02` (active namespace
  list), not from the assumption that NSID 1 exists.
- **LBA format fallback** is reported (`Controller::lba_format_fallback`) when
  the block size came from LBAF0 because the FLBAS-selected descriptor was
  unusable, instead of being silently papered over.
- **MSI Enable readback** verifies `MME` as well as `Enable`: a controller that
  implements fewer vectors keeps a smaller `MME`, and checking only bit 0 let the
  driver wait forever on a vector the device was never allowed to use.

## On-target verification checklist

Stage A/B/C + MSI-X/MSI completed in code:

- Boot reserves/logs the bounded DMA pool (`DmaPoolGrant`).
- `pci-manager` discovers NVMe PCI function(s) from validated `HPCI` roots,
  validates BAR0, programs MSI-X/MSI/INTx, and emits `DriverBindingPublished`
  with `RelocationClass::Fixed` (the old kernel `boot/storage.rs` PCI scan was
  deleted in `AP-22`).
- `driver-manager` mints the `DeviceLease`, BAR0 `Mmio`, IRQ, and `DmaPool`
  capabilities and launches `/drivers/driver-host-nvme.elf` from HBI BOOTFS when
  hardware is present.
- `driver-host-nvme` maps BAR0/DMA with `ResourceMap`, binds MSI-X/MSI vectors to
  a Port when vector resources are present, initializes the controller, and logs
  namespace id, block size, block count, max request, queue count, and bound IRQ
  count.
- The controller path disables/enables CC.EN with CAP.TO-derived bounded waits,
  programs AQA/ASQ/ACQ, submits Identify Controller/Namespace, Set Features
  Number of Queues, and Create I/O CQ/SQ commands.
- DriverManager attaches NVMe block clients and returns a real service channel.
- `driver-host-nvme` accepts completion Ports and VMO buffer handles, executes
  Info/Read/Write/Flush, and queues async completion packets to client Ports.
- `libcanvas::block::BlockDevice` provides synchronous convenience helpers over
  the Channel+Port async protocol.
- DriverManager's VolumeManager exposes `service:volume:system:channel`, raw
  NVMe namespace volume info, range-relative BlockDevice proxy handles, and a
  filesystem-candidate handle for the FS layer.
- BlobFS read-only service mounts from the system Volume fs-candidate, validates
  the v1 superblock/table, verifies SHA-256 on blob open, and returns read-only
  blob VMOs by hash.
- DevFS exposes a runtime handle namespace: `/dev/block/system` opens a Volume
  handle and `/dev/nvme0/ns1` opens a BlockDevice handle.

Remaining later work:

- Replace the current synchronous per-request server execution with fully async
  queue-slot tracking driven directly by the bound MSI-X/MSI Port.
- Physical data-path validation remains open. QEMU data-path/queue-depth gates
  are documented in [STORAGE_PRODUCTION_GATE.md](STORAGE_PRODUCTION_GATE.md);
  this document does not assert a new test result.
- Multiple namespaces beyond the current system namespace-first policy.
- Mutable HxFS foundation is documented in [HXFS_V6.md](HXFS_V6.md); storage
  release approval remains governed by [STORAGE_PRODUCTION_GATE.md](STORAGE_PRODUCTION_GATE.md).
