# uACPI integration

- **Status:** implemented and active on `main` — kernel barebones/archive-v2
  bootstrap (`huesos-uacpi`) plus isolated Ring-3 full AML runtime
  (`uacpi-runtime` inside `acpi-manager`, `AP-1..AP-18` & `AP-23`) publishing
  `HMCF`, `HPCI` v2 (`_SEG`/`_BBN`/`_CRS`/`_PRT`/`_OSC`), and `HIOM` v1
  (`DMAR`/`IVRS`), verified by host ASan/UBSan suites and QEMU Q35 restart /
  PCI-mediation gates
- **Architecture:** [ACPI_RING3.md](ACPI_RING3.md)
- **Production roadmap:** [PCI_PRODUCTION_ROADMAP.md](PCI_PRODUCTION_ROADMAP.md)

## 1. Decision and pinned source

HuesOS uses **uACPI**, not ACPICA, for standards-complete ACPI and AML support.
The vendored code is pinned to:

```text
repository: https://github.com/uACPI/uACPI
commit:     686a9a52d9ad72690406d7cada82801377d5e2fa
tag:        7.0.0
license:    MIT
```

The upstream license, README, headers, sources, and exact revision are stored
under `third_party/uacpi/`. Updating the revision requires a dedicated PR,
review of the complete Rust/C boundary, host ASan/UBSan runs, firmware/AML
corpus runs, and safety-budget update. A uACPI update is not combined with the
first Ring-3 runtime enablement.

---

## 2. Permanent two-runtime split

HuesOS deliberately uses two separately built uACPI integrations.

### 2.1 Kernel bootstrap crate

`huesos-uacpi` remains permanently compiled with `UACPI_BAREBONES_MODE`.
It owns only:

- bootloader RSDP handoff;
- RSDP/XSDT/RSDT traversal;
- SDT mapping, checksums, references, and metadata;
- table lookup needed by early platform bootstrap;
- MADT access for APIC/SMP initialization;
- immutable ACPI archive construction inputs.

The kernel crate never loads the AML namespace, executes methods, handles GPEs,
or exposes full-operation-region callbacks.

### 2.2 Userspace runtime crate

The separate `huesos-uacpi-runtime` crate compiles the full uACPI source set
without barebones mode and is intended to link only into `acpi-manager`. AP-3
lands the build and a complete C-signature-checked host callback table, but all
callbacks remain denied/unavailable and the production manager does not yet
link or execute it.

The separation is physical, not just a Cargo feature selected on one shared
kernel crate. This prevents feature unification or a build-configuration error
from silently linking AML execution into the kernel.

Individual callback families become active only in their own PR after the
corresponding capability protocol and negative tests exist. The AP-3 host smoke
links the full C runtime and executes denial checks under ASan/UBSan.

---

## 3. Current kernel boundary

The implemented foreign boundary in `huesos-uacpi` includes table-subsystem C
APIs such as:

- `uacpi_setup_early_table_access`;
- `uacpi_table_subsystem_available`;
- table count, metadata, lookup, get, and unref calls.

The implemented early host callbacks are:

- `uacpi_kernel_get_rsdp`;
- `uacpi_kernel_map`;
- `uacpi_kernel_unmap`;
- `uacpi_kernel_log`.

Every unsafe operation has a local contract. Foreign strings are bounded,
table lengths are capped, null pointers are rejected, and early firmware
mappings go through the fallible HHDM page-table API. The descriptor scratch
buffer is static, aligned, and serialized without `static mut`.

Barebones failure is not a kernel panic. Invalid table initialization or MADT
lookup emits a serial diagnostic and retains the existing degraded/uniprocessor
policy.

---

## 4. Userspace runtime host boundary

The Ring-3 host callbacks are grouped by authority and land incrementally.

### 4.1 Process-local runtime primitives

AP-4 implements these callbacks inside the userspace runtime/libcanvas
boundary, without enabling AML or hardware access:

- sized allocation/free and zeroed allocation through the embedding process's
  global allocator;
- monotonic nanoseconds derived from the current 100 Hz hardware clock;
- bounded microsecond stall and cooperative tick-rounded millisecond sleep;
- counting semaphores with exact uACPI timeout values (uACPI's mutex and
  event objects are layered on top of them since 7.0);
- process-local spin/dispatch guards;
- stable identity for the current single userspace thread.

Semaphore and spin handles come from independent fixed registries (4096 sync
slots); exhaustion returns null instead of aliasing an existing object. Deferred work,
firmware fatal/breakpoint handling, and IRQ delivery remain fail-closed until
their later AP stages.

Ring-3 code cannot execute privileged interrupt-disable instructions. uACPI's
interrupt-state callbacks are represented as suppression/restoration of ACPI
interrupt dispatch in the manager event loop. Hardware interrupt masking and
routing remain kernel mechanisms.

### 4.2 Immutable table mapping

AP-5 adds the runtime mechanism to map ACPI archive v2 once at a fixed
userspace address with read-only/non-executable VMAR permissions. The archive
VMO must carry `READ | MAP` and the manager must receive its own root VMAR
capability; AP-6 supplies the generation-safe bootstrap transport. The runtime
retains both handles and revalidates the mapped bytes before publication.

`uacpi_kernel_get_rsdp()` returns the original physical RSDP address recorded in
the archive, and `uacpi_kernel_map()` translates only ranges represented by the
archive's physical-to-VMO index. It never performs a physical-map syscall and
never maps AML-selected SystemMemory. A zero, overflowing, cross-record, gap,
or out-of-index request returns `UACPI_MAP_FAILED`.

### 4.3 Privileged hardware callbacks

| uACPI operation | HuesOS authority |
|---|---|
| SystemIO | exact-width ACPI broker request |
| SystemMemory OperationRegion | explicit address-space handler → ACPI broker |
| PCI config | dedicated mediated request → `pci-manager` |
| interrupt install/uninstall | IRQ capability/broker protocol |
| reset/poweroff | dedicated power capability and DriverManager coordination |
| table map | read-only archive translation, not a broker |

The legacy ACPI broker `PciRead`/`PciWrite` opcodes remain hard-denied. Full
runtime code must not call a kernel PCI execution backend.

---

## 5. Full runtime initialization order

The normative startup sequence is:

```text
receive archive-v2 duplicate, broker, generation, and snapshot ID
→ validate and map the complete archive read-only
→ construct all process-local synchronization/work primitives
→ initialize uACPI without exposing unready hardware handlers
→ validate MCFG and publish HMCF
→ wait for pci-manager read-only config authority
→ load AML namespace
→ install SystemIO/SystemMemory/PCI/IRQ handlers
→ set the interrupt model (_PIC) when available
→ initialize namespace (_STA/_INI/_REG)
→ publish HPCI root descriptors
→ enable only the GPE/notification classes with complete teardown support
```

Namespace load follows uACPI's count-and-continue policy: a table that fails
to load, or any `UACPI_LOG_ERROR` logged during load, degrades the generation
(AP-14 `INIT_DETAIL_AML_ERROR` detail) instead of aborting the bootstrap —
matching uACPI, ACPICA, and NT. Only a non-zero uACPI status aborts load; a
hard AP-14 blocker (denied PCI write, watchdog expiry) still forbids HPCI
publication; `_PIC` failure and OpRegion denials stay diagnostic-only.

Entering ACPI mode must not occur before the fixed FADT broker policy and
required runtime primitives are ready. If the pinned uACPI API uses
`UACPI_FLAG_NO_ACPI_MODE`, the manager delays the explicit mode transition
until that point.

MCFG/HMCF bootstrap does not authorize public PCI enumeration or driver launch.
It exists so PCI Config OperationRegions can be served by the sole PCI Manager
during namespace initialization.

The first PCI callback phase is read-only. Any write request returns a
structured denial. A platform whose root discovery requires a config write is
reported as degraded until a separate reviewed B.4 write-policy PR supports
that operation.

---

## 6. Namespace and resource extraction

After successful load/initialization, the runtime uses public uACPI APIs to:

- find `PNP0A03` and `PNP0A08` root devices;
- evaluate bounded `_SEG`, `_BBN`, `_CRS`, and later `_PRT`/`_OSC` results;
- decode resources through uACPI's public resource representation;
- preserve PCI-to-CPU translation and producer/consumer semantics;
- reject malformed packages, duplicate roots, crossing bus ranges, overflows,
  and unsupported resource descriptors;
- encode immutable HPCI rather than exporting uACPI object pointers.

No pointer, namespace node, or uACPI-owned object crosses the process boundary.
All IPC payloads are bounded, versioned, pointer-free wire formats.

---

## 7. Failure and teardown

Every initialization level has an explicit failure state. Failure does not
cause the kernel to fall back to executing AML.

On `acpi-manager` termination:

1. stop accepting new broker and PCI mediation calls;
2. remove or mask installed interrupt handlers;
3. drain in-flight interrupt callbacks;
4. drain/cancel deferred work;
5. disconnect address-space handlers;
6. release runtime objects and archive mappings;
7. report a structured reason and generation to DriverManager.

AP-6 makes DriverManager retain duplicable archive/broker capabilities, assigns
non-zero manager generations, transfers the child self-VMAR, validates binary
ready/heartbeat/failure messages, and applies bounded restart backoff. It
freezes new ACPI-dependent lifecycle work while the runtime is unavailable.
Future HMCF/HPCI stages attach actual last-good snapshots to the already
host-tested freeze policy. Existing drivers may continue only with already
granted resources and operations that do not need new AML evaluation.

A fatal AML request, namespace timeout, work-queue overflow, malformed result,
or broker denial is observable. It is never translated into silent success.
AML errors logged during namespace load are observable too — surfaced as the
AP-14 `INIT_DETAIL_AML_ERROR` detail bit — but follow the count-and-continue
load policy and degrade the generation instead of aborting it.

---

## 8. Lock and execution rules

- the kernel counting-semaphore callback implements timeout `0`, finite
  milliseconds, and `0xFFFF` infinite wait exactly, and uACPI's
  non-recursive mutexes are layered on top;
- callbacks do not hold Rust allocator internals across IPC;
- no ACPI lock is held while waiting for DriverManager;
- synchronous PCI mediation has a bounded deadline and does not run while
  `pci-manager` holds topology/config transaction locks across ACPI IPC;
- GPE work is CPU-0-affine in the first profile;
- IRQ delivery only queues work; AML is not evaluated inline in the interrupt
  receive path;
- completion waits drain interrupt callbacks before deferred work;
- shutdown cannot free callback context while a worker or interrupt references
  it.

Lock ranks and callback reentrancy are documented alongside each activated
host callback family.

---

## 9. Verification gates

Before full namespace initialization reaches the production boot path:

- the complete userspace C/Rust boundary is listed and reviewed;
- every callback has success, denial, timeout, teardown, and malformed-input
  tests;
- host ASan/UBSan runs cover the full C runtime and synthetic AML corpus;
- archive translation cannot escape the read-only VMO;
- physical-index capacity errors are explicit;
- SystemMemory and PCI config cannot bypass their brokers;
- writes are denied and observed in the first PCI phase;
- manager crash/restart and stale-generation tests pass;
- Q35/OVMF namespace load and HPCI publication pass in QEMU;
- at least one Intel and one AMD bare-metal firmware corpus is archived and
  replayable before broad hardware claims.

The kernel `huesos-uacpi` safety budget and userspace
`huesos-uacpi-runtime` safety budget are tracked separately. No new `unsafe`,
`unsafe impl`, `unwrap`, `expect`, `panic!`, or `static mut` is accepted outside
a dedicated review with machine-readable budget updates where applicable.

---

## 10. Production qualification

The `AP-0..AP-23` bring-up cascade is merged on `main`. Remaining hardware
qualification gates (`Stage O`) are tracked in
[PCI_PRODUCTION_ROADMAP.md](PCI_PRODUCTION_ROADMAP.md). No future change may
weaken the broker or snapshot-binding boundaries by adding a permissive stub or
raw hardware grant.


## HPCI root-collection fail codes (state-line `detail`)

`acpi-manager` withholds HPCI and reports `root_collect_fail_code` in the
supervisor state line as `detail = 0x29 | (code << 6)`:

| code | meaning |
|------|---------|
| 1 | namespace/HMCF not ready |
| 2 | non-OK uACPI collector status |
| 3 | degraded evaluation (diagnostic-only) |
| 5 | encode failure |
| 16 | `EmptyRoots` — no bridge passed the HID + `_STA` gate |
| 17 | root bus range outside HMCF coverage |
| 18 | other `ConsistencyError` |
| 19 | `RootHidStaError` — bridge HID matched, `_STA` evaluation failed |
| 20 | `RootHidStaZero` — bridge HID matched, `_STA` reports absent |

Codes 19/20 come from the C-side diagnostic walk that re-checks every
`PNP0A08`/`PNP0A03` device when the collector returns zero roots; the same
walk logs `hues: pci root walk: ...` (plus every `\_OSI` query) to the boot
console for photo capture. Decoded photo values: 16 -> `0x429`, 19 -> `0x4E9`,
20 -> `0x529`.


### HMCF/MCFG fallback for hidden roots

When the namespace yields no usable root bridges (codes 16/19/20 above),
`collect_and_encode_hpci` builds `HPCI` directly from a single-window
firmware-signed `HMCF`/MCFG record: an ECAM root
`(segment, start_bus..=end_bus, ecam_base)` plus identity apertures that
partition cpu space (Io 64 KiB, Mmio32 below 4 GiB, Mmio64 up to 48 bits)
with the ECAM window punched out. This mirrors the Linux `pci=nocrs`
policy — trust the firmware-programmed BAR assignments and only check
containment — and never triggers on machines where ACPI reports roots
(QEMU included) or on multi-record `HMCF` images, which keep the
diagnostic codes because they need the precise `_CRS` windows.
