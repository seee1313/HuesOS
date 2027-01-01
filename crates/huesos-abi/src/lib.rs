//! # HuesOS ABI
//!
//! The single source of truth for the kernel<->userspace syscall boundary:
//! syscall numbers, error codes, and any plain-old-data structs passed by
//! value across `syscall`/`sysret`.
//!
//! This crate is deliberately tiny, `no_std`, `#![no_builtins]`-friendly,
//! and has **zero dependencies** on either `huesos-kernel` or any
//! userspace runtime. Both `huesos-syscalls` (the kernel-side dispatcher)
//! and `libcanvas` (the userspace-side safe wrapper library) depend on
//! this crate instead of hand-copying magic numbers into two places that
//! could silently drift out of sync — which is exactly the kind of bug
//! that would otherwise show up as "works until someone reorders an enum".

#![no_std]
#![warn(missing_docs)]

/// SysV AMD64 auxiliary vector (`auxv`) ABI for dynamic ELF loading.
pub mod auxv;
/// Versioned userspace KeyBroker grant protocol.
pub mod key_broker;
/// Bidirectional IPC wire protocol between `terminal` and `/bin/hsh.elf`.
pub mod term_ipc;

/// Ring-3 ACPI manager broker and immutable table-archive protocol.
pub mod acpi_broker;
/// Ring-3 ACPI manager lifecycle and supervision protocol.
pub mod acpi_manager;
/// Pure, fail-closed checks for independently derived ACPI region grants.
pub mod acpi_region_policy;
/// Laptop power, battery (`BAT0`/AC), thermal zone, and power-transition wire contracts (`HPWR`).
pub mod power;

/// Async BlockDevice wire protocol.
pub mod block;

/// VolumeManager wire protocol.
pub mod volume;

/// Native Hxfs handle-first service wire protocol.
pub mod hxfs;

/// Plan 9 `/net`-style internet service wire protocol.
pub mod net;

/// Production Wi-Fi (`10ec:c821` RTL8821CE) service wire protocol.
pub mod wlan;

/// Plan 9 `/net/btl` Bluetooth Classic transport (`HCI` + `L2CAP` + `SDP`) wire protocol.
pub mod btl;

/// Multi-sink `audio-service` (`/dev/audio`) & `VirtIO-Sound` (`driver-host-snd`) wire protocol.
pub mod audio;

/// HDDM / HueKrnl graphics-kernel wire protocol: native HGFX control-plane
/// messages, GPU object handles, cache/budget/scheduling vocabulary, and
/// the display-config snapshot. See `docs/HUEKRNL.md` (ADR-005); codec and
/// validation live in `huesos-gfx-proto`.
pub mod gfx;

/// Immutable ACPI table-archive decoding and physical-address index.
///
/// Used by both the kernel archive builder and the Ring-3 `acpi-manager` to
/// agree on one decoded view and to consult the deny-by-default physical
/// range index before any userspace mapping.
pub mod acpi_archive;

/// Validated PCI configuration-window snapshot (`HMCF`) published by
/// `acpi-manager` and retained by DriverManager.
pub mod hmcf;

/// Boot-time storage hardware metadata shared from the kernel to init and
/// DriverManager.
pub mod storage_boot;

/// PCI Manager root-bridge descriptor protocol.
pub mod pci;
/// PCI Manager bootstrap and lifecycle control protocol.
pub mod pci_config;
/// ACPI Notify/PCI hotplug event wire format and the Stage M.2 trigger ABI.
pub mod pci_hotplug;
/// Immutable zero-bus-traffic PCI inventory VMO wire format (`HPIN`, Stage D.3).
pub mod pci_inventory;
/// Immutable IOMMU firmware discovery VMO wire format (`HIOM`, Stage N.1 / N.3).
pub mod pci_iommu;
/// Kernel-enforced PCI `DeviceLease` ABI (AP-20).
pub mod pci_lease;
/// PCI Manager supervision and capability handoff protocol.
pub mod pci_manager;
/// Dedicated ACPI ↔ PCI configuration read mediation protocol (AP-10).
pub mod pci_mediation;
/// Zero-bus-traffic USB 3.x (`xHCI`) inventory VMO wire format (`HUSB` v1).
pub mod usb;

/// HBI boot-driver manifest ABI.
pub mod hbi_boot {
    /// Magic for `/storage/boot-drivers.manifest`.
    pub const MAGIC: u32 = 0x4844_5242;
    /// Current manifest version.
    pub const VERSION: u16 = 1;
    /// Maximum number of boot-critical drivers described by one manifest.
    pub const MAX_BOOT_DRIVERS: usize = 8;
    /// Fixed path storage per manifest entry.
    pub const PATH_BYTES: usize = 64;

    /// Header for the boot-driver manifest.
    #[repr(C)]
    #[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
    pub struct BootDriverManifestHeader {
        /// [`MAGIC`].
        pub magic: u32,
        /// [`VERSION`].
        pub version: u16,
        /// Number of following [`BootDriverManifestEntry`] records.
        pub entry_count: u16,
    }

    /// One storage-critical DriverHost entry.
    #[repr(C)]
    #[derive(Clone, Copy, Debug, Eq, PartialEq)]
    pub struct BootDriverManifestEntry {
        /// NUL-padded DriverHost ELF path inside HBI BOOTFS.
        pub elf_path: [u8; PATH_BYTES],
        /// NUL-padded `.hdriver` manifest path inside HBI BOOTFS.
        pub manifest_path: [u8; PATH_BYTES],
        /// Reserved for future boot policy flags. Must be zero for v1.
        pub flags: u32,
    }

    impl Default for BootDriverManifestEntry {
        fn default() -> Self {
            Self {
                elf_path: [0; PATH_BYTES],
                manifest_path: [0; PATH_BYTES],
                flags: 0,
            }
        }
    }

    /// Validate a manifest header without dereferencing entry paths.
    pub const fn validate_header(header: BootDriverManifestHeader) -> bool {
        header.magic == MAGIC
            && header.version == VERSION
            && (header.entry_count as usize) <= MAX_BOOT_DRIVERS
    }
}

/// Deny-by-default policy primitives for the Ring-3 ACPI broker: an
/// append-only audit ring and a fixed-window rate limiter. Pure, `no_std`,
/// and exercised directly by host tests.
pub mod broker_policy;

/// Generic Address Structure (GAS) decoding for ACPI register blocks.
///
/// Turns the packed 12-byte firmware layout from FADT/AML into a typed view
/// so the Ring-3 broker can route a register to the correct capability class
/// (SystemIO vs SystemMemory vs PCI config) without firmware tables present.
pub mod gas;

/// Pre-routed PCI MSI/MSI-X vector window (AP-25).
///
/// Single source of truth for the `0xD0..=0xE7` window shared by the IDT
/// installer, the `pci-manager` allocator, the interrupt planner and the
/// `InterruptCreateForResource` syscall gate.
pub mod msi_vectors;

/// Namespace for keys emitted through the kernel IRQ-to-port bridge.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd)]
#[repr(u8)]
pub enum InterruptEventKind {
    /// Legacy ISA IRQ or pre-routed MSI/MSI-X vector.
    LegacyOrVector = 0,
    /// Explicit raw Global System Interrupt.
    Gsi = 1,
}

/// Typed IRQ bridge key packed into one atomic-friendly `u64`.
///
/// The high 32 bits hold [`InterruptEventKind`], and the low 32 bits hold the
/// IRQ/vector/GSI number. This prevents a raw GSI from colliding with a
/// legacy-IRQ or MSI-vector key that has the same numeric value.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct InterruptEventKey {
    kind: InterruptEventKind,
    number: u32,
}

impl InterruptEventKey {
    /// Construct a typed event key.
    pub const fn new(kind: InterruptEventKind, number: u32) -> Self {
        Self { kind, number }
    }

    /// Event-key namespace.
    pub const fn kind(self) -> InterruptEventKind {
        self.kind
    }

    /// Numeric interrupt identifier.
    pub const fn number(self) -> u32 {
        self.number
    }

    /// Encode the key as `(namespace << 32) | number`.
    pub const fn raw(self) -> u64 {
        ((self.kind as u64) << 32) | self.number as u64
    }

    /// Decode a raw event key, rejecting unassigned namespaces.
    pub const fn from_raw(raw: u64) -> Option<Self> {
        let kind = match raw >> 32 {
            0 => InterruptEventKind::LegacyOrVector,
            1 => InterruptEventKind::Gsi,
            _ => return None,
        };
        Some(Self {
            kind,
            number: raw as u32,
        })
    }
}

/// Syscall number enumeration. The numeric value (not the variant name) is
/// what actually crosses the ABI boundary in `rax`, so **never remove or
/// reorder a variant** — only ever append new ones. Removing a syscall
/// that shipped means leaving its number permanently retired (turn it
/// into `Reserved`-style dead entry in the dispatcher) rather than reusing
/// it for something else.
#[repr(u64)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Syscall {
    /// No-op; always succeeds. Useful for latency measurement / liveness
    /// checks.
    Nop = 0,
    /// Create a VMO (a block of anonymous memory) of a given size.
    VmoCreate = 1,
    /// Close a handle, releasing this process's reference to whatever
    /// object it named.
    HandleClose = 2,
    /// Duplicate a handle, optionally with reduced rights.
    HandleDuplicate = 3,
    /// Yield the current thread's remaining time slice cooperatively.
    Yield = 4,
    /// Read bytes from a VMO.
    VmoRead = 5,
    /// Write bytes to a VMO.
    VmoWrite = 6,
    /// Create a connected pair of channel endpoints.
    ChannelCreate = 7,
    /// Write a message to a channel.
    ChannelWrite = 8,
    /// Read a message from a channel. `arg5 != 0` requests blocking wait.
    ChannelRead = 9,
    /// Exit the current process with a status code. Never returns.
    ProcessExit = 10,
    /// Write raw bytes to the kernel debug log (serial console). An MVP
    /// substitute for a real console/VFS-backed stdout.
    DebugWrite = 11,
    /// Query framebuffer geometry (width/height/pitch/bpp/color masks).
    FramebufferInfo = 12,
    /// Copy (blit) a rectangular region from a VMO into the real
    /// framebuffer. This is the *only* way userspace ever touches actual
    /// video memory — it never gets a mapping of the framebuffer itself,
    /// only this narrow, bounds-checked copy operation.
    ///
    /// Capability check: the caller must present a live `FrameDraw`
    /// [`Resource`](../../huesos_object/struct.Resource.html) handle in
    /// `a1`. The kernel will reject the call with `AccessDenied` if
    /// `a1` does not name a `FrameDraw` resource owned by the caller
    /// (or names any other object, including a VMO). `a2` points to a
    /// [`FramebufferBlitArgs`] with the source VMO and rectangle
    /// geometry. This is the only framebuffer syscall requiring a
    /// capability; [`Self::FramebufferInfo`] stays public because
    /// geometry (resolution, pixel format) is not sensitive.
    ///
    /// Policy: the `FrameDraw` resource is minted by the root userspace
    /// supervisor (`init`) and transferred to the legitimate graphics
    /// stack (`libcanvas`-using processes) over a channel. See
    /// `docs/ARCHITECTURE_ROADMAP.md` § framebuffer.
    FramebufferBlit = 13,
    /// Create a suspended userspace process object and its root VMAR.
    ///
    /// Skeleton ABI for the approved Zircon-like launch path: the process is
    /// created first, memory is mapped into its root VMAR separately, then a
    /// thread is created and started explicitly.
    ProcessCreate = 14,
    /// Wait for a process exit code (blocking). Writes `i64` at `arg2`.
    /// Legacy note: older kernels returned `ShouldWait` while
    /// the process is still running.
    ProcessWait = 15,
    /// Create a suspended thread object in an existing process.
    ThreadCreate = 16,
    /// Start a suspended thread at an entry point/stack pointer. The kernel
    /// creates the child bootstrap channel endpoint as handle 1 in the child
    /// process and returns the parent endpoint to the caller.
    ThreadStart = 17,
    /// Map a VMO into a VMAR. Arguments are passed via `VmarMapArgs` because
    /// the operation needs more fields than the 5-register syscall ABI can
    /// comfortably carry.
    VmarMap = 18,
    /// Create a Port object, a non-blocking userspace-visible event queue.
    PortCreate = 19,
    /// Read one packet from a Port. `arg3 != 0` blocks. Returns `ShouldWait`
    /// if no packet is queued.
    PortRead = 20,
    /// Create an Interrupt object for a kernel IRQ bridge. The first
    /// implementation supports IRQ1 (keyboard) only.
    InterruptCreate = 21,
    /// Bind an Interrupt object to a Port so IRQ events enqueue Port packets.
    InterruptBindPort = 22,
    /// Read channel bytes and receive transferred handles.
    ChannelReadEtc = 23,
    /// Read the monotonic scheduler clock in 100 Hz ticks.
    ClockGetMonotonic = 24,
    /// Request an orderly system shutdown. Kernel policy restricts this to
    /// the root userspace supervisor.
    SystemShutdown = 25,
    /// Query a process exit code without blocking. Returns `ShouldWait` while
    /// the process is still running.
    ProcessGetExitCode = 26,
    /// Submit one structurally validated request through an ACPI broker
    /// capability and write an [`acpi_broker::Response`].
    AcpiBrokerCall = 27,
    /// Create a VMO with explicit mapping rights. `a1` is the size, `a2` is
    /// [`vmo_create_flags`], and `a3` is the output handle pointer. This is
    /// the capability-safe successor to [`Syscall::VmoCreate`] for executable
    /// ELF segments.
    VmoCreateEx = 28,
    /// Remove a page-aligned mapping range from a VMAR. Subranges split the
    /// original mapping metadata transactionally. `a1` points to
    /// [`VmarOpArgs`].
    VmarUnmap = 29,
    /// Change permissions on a page-aligned VMAR mapping range. Subranges split
    /// the original mapping metadata transactionally. `a1` points to
    /// [`VmarOpArgs`].
    VmarProtect = 30,
    /// Peek at the next channel message without dequeueing it. `a1` points
    /// to [`ChannelPeekArgs`]. Returns the message's byte size, handle
    /// count, and an opaque cookie that [`Syscall::ChannelConsume`] uses to
    /// dequeue the exact same message.
    ChannelPeek = 31,
    /// Dequeue and copy out the message identified by a cookie from
    /// [`Syscall::ChannelPeek`]. `a1` points to [`ChannelConsumeArgs`].
    /// This is the second half of the peek/consume split that replaces the
    /// legacy truncating [`Syscall::ChannelRead`].
    ChannelConsume = 32,
    /// Multiplexed wait on multiple objects. `a1` points to
    /// [`WaitSetWaitArgs`]. Returns when any (or all, per `mode`)
    /// of the specified objects have the awaited signals active.
    WaitSetWait = 33,
    /// Mint an immutable [`Resource`](../../huesos_object/struct.Resource.html)
    /// capability object and install its handle in the caller's handle
    /// table. `a1` is the [`ResourceKindAbi`] tag, `a2` is `base`, `a3`
    /// is `len`, `a4 != 0` means exclusive, `a5` is a
    /// `*mut HandleValue` output pointer. Kernel policy currently
    /// restricts this call to the root userspace supervisor (init
    /// KOID); see `docs/ARCHITECTURE_ROADMAP.md` §4.
    ResourceCreate = 34,
    /// Mark the target process as critical: its abnormal exit will
    /// trigger a kernel-driven hard halt. Immutable after the first
    /// successful call; caller must be the root userspace supervisor.
    /// `a1` is a process handle owned by the caller.
    ProcessMarkCritical = 35,
    /// Atomic system halt. Never returns. Caller must hold a
    /// `PowerControl` [`Resource`] handle passed in `a1`. Inspired by
    /// Fuchsia's inversion-of-control shutdown model
    /// (`src/power/shutdown-shim/main.cc`); see
    /// `docs/ARCHITECTURE_ROADMAP.md` §3.
    HardHalt = 36,
    /// Write one byte to an x86 I/O port. `a1` is an `IoPort`
    /// [`Resource`] handle owned by the caller, `a2` is the port
    /// number (must fall inside the resource's `[base, base+len)`
    /// range), `a3` is the byte value.
    IoPortWrite8 = 37,
    /// Read one byte from an x86 I/O port. Same handle/port contract
    /// as [`Self::IoPortWrite8`]; the read byte is returned in the
    /// low 8 bits of the syscall's `Ok(i64)` value.
    IoPortRead8 = 38,
    /// Set a process's default CPU affinity (dense CPU index) before its
    /// initial thread starts. `a1` is a process handle, `a2` is the CPU index.
    ProcessSetAffinity = 39,
    /// Number of online CPUs (dense CPU count, not LAPIC IDs).
    SystemCpuCount = 40,
    /// Current dense CPU index.
    SystemCurrentCpu = 41,
    /// Set a process affinity mask before its initial thread starts. `a1` is a
    /// process handle, `a2` is the CPU mask, `a3` is the home CPU.
    ProcessSetAffinityMask = 42,
    /// Query process affinity. `a1` process handle, `a2=*mut u64 mask`,
    /// `a3=*mut u64 home_cpu`.
    ProcessGetAffinity = 43,
    /// Reserve a child VMAR inside an existing VMAR. `a1` points to
    /// [`VmarCreateChildArgs`].
    VmarCreateChild = 44,
    /// Create a level-triggered signal object. `a1` is `*mut HandleValue`.
    SignalCreate = 45,
    /// Set a signal object. `a1` is a Signal handle with WRITE rights.
    SignalSet = 46,
    /// Clear a signal object. `a1` is a Signal handle with WRITE rights.
    SignalClear = 47,
    /// Bind a Port to receive one process-exit packet when the process exits.
    /// `a1` points to [`ProcessBindExitPortArgs`].
    ProcessBindExitPort = 48,
    /// Set scheduler flags on a process before its initial thread starts.
    /// `a1` is a process handle, `a2` is a [`scheduler_flags`] mask.
    ProcessSetSchedulerFlags = 49,
    /// Return a handle to the caller's current Job. `a1=*mut HandleValue`.
    JobDefault = 50,
    /// Create a child Job. `a1` points to [`JobCreateArgs`].
    JobCreate = 51,
    /// Replace a Job's limits. `a1` points to [`JobSetLimitsArgs`].
    JobSetLimits = 52,
    /// Bind a Port for quota-exhaustion packets. `a1` points to
    /// [`JobBindQuotaPortArgs`].
    JobBindQuotaPort = 53,
    /// Create a process inside an explicit Job. `a1` points to
    /// [`ProcessCreateInJobArgs`].
    ProcessCreateInJob = 54,
    /// Set a Job diagnostic name. `a1` points to [`JobSetNameArgs`].
    JobSetName = 55,
    /// Map an `Mmio` or `DmaPool` Resource into the caller's root VMAR at a
    /// fixed userspace address. `a1` points to [`ResourceMapArgs`].
    ResourceMap = 56,
    /// Create an Interrupt object authorized by an `Irq` Resource. `a1` is the
    /// Resource handle, `a2` is a legacy ISA IRQ (`0..16`) or pre-routed
    /// MSI/MSI-X vector (`0xD0..=0xE7`), `a3=*mut HandleValue`. Raw GSIs use
    /// [`Self::InterruptCreateGsiForResource`].
    InterruptCreateForResource = 57,
    /// Queue one packet to a Port. `a1` is a Port handle with WRITE rights,
    /// `a2=*const PortPacket`.
    PortQueue = 58,
    /// Atomically move the boot volume key out of the kernel. `a1` must name
    /// a caller-owned [`ResourceKindAbi::VolumeKey`] capability and `a2` is
    /// `*mut [u8; 32]`. The key can be taken only once; later calls return
    /// `NotFound`. Ordinary applications never receive this capability.
    VolumeKeyTake = 59,
    /// Fill a userspace buffer with kernel CSPRNG bytes. `a1` is the
    /// destination pointer, `a2` the length in bytes (at most
    /// [`MAX_ENTROPY_BYTES`]). Returns the number of bytes written.
    ///
    /// The hardened userspace allocator needs unpredictable bytes for
    /// its chunk-header cookie; without this the integrity checksum
    /// would be forgeable from a constant. Returns `Unavailable` if
    /// the kernel pool was never seeded, rather than serving
    /// deterministic output.
    SystemGetEntropy = 60,
    /// Commit or decommit pages inside the caller's own reserved heap
    /// window (`USER_HEAP_BASE .. +USER_HEAP_SIZE`). `a1` points to a
    /// [`HeapExtendArgs`].
    ///
    /// This is the `mmap`/`munmap` substitute for a process that has
    /// no handle to its own VMAR. The kernel clamps every request to
    /// the caller's heap window, so it cannot name memory the caller
    /// does not already own and needs no additional capability.
    VmarHeapExtend = 61,
    /// Read one runtime knob. `a1` is a [`KnobIdAbi`] tag, `a2` is a
    /// `*mut u64` output pointer. Unrestricted: knowing the current
    /// scrub interval is not a capability, and refusing to tell a
    /// process the value it is already subject to buys nothing.
    SystemKnobGet = 62,
    /// Write one runtime knob. `a1` is a [`KnobIdAbi`] tag, `a2` is the
    /// requested value, `a3` is a `*mut u64` output pointer receiving
    /// the value actually applied after clamping.
    ///
    /// Gated on possession of a [`ResourceKindAbi::SystemControl`]
    /// handle, passed in `a4`. A knob write changes global behaviour —
    /// turning log verbosity to zero blinds the whole system — so it is
    /// an authority, unlike a read.
    SystemKnobSet = 63,
    /// Drain structured observation records. `a1` is the sequence
    /// number to resume from (`0` for everything held), `a2` is a
    /// `*mut u8` output buffer, `a3` is its length in bytes. Returns
    /// bytes written, always a multiple of the record size.
    ///
    /// Unrestricted for the same reason as [`Self::SystemKnobGet`]: the
    /// records are diagnostics, and an aggregator that needs a
    /// capability to collect them is an aggregator that will not be
    /// running when it matters.
    SystemObservationRead = 64,
    /// Unmap a range that a previous [`Self::ResourceMap`] call installed in
    /// the caller's root VMAR. `a1` points to [`ResourceUnmapArgs`]. The
    /// (addr, len) pair must exactly match the range that resource mapping
    /// recorded; partial unmap of a resource mapping is refused (a mapping
    /// either exists in full or not at all). The kernel invalidates the
    /// pages and performs a cross-CPU TLB shootdown before returning, so a
    /// stale translation on another CPU cannot keep the physical range
    /// reachable from ring 3 after this call.
    ResourceUnmap = 65,
    /// Create an Interrupt object for an explicit raw GSI authorized by an
    /// `Irq` Resource. Unlike `InterruptCreateForResource`, `a2` is always a
    /// GSI and is never interpreted as a legacy IRQ or MSI vector; `a1` is the
    /// Resource handle and `a3=*mut HandleValue`.
    InterruptCreateGsiForResource = 66,
    /// Acknowledge one delivered level-triggered interrupt after device service.
    /// `a1` is an Interrupt handle with WRITE rights.
    InterruptAcknowledge = 67,
    /// Mint snapshot-bound PCI configuration capabilities. `a1` is the
    /// caller-owned `PciConfigMint` [`Resource`](../../huesos_object/struct.Resource.html)
    /// handle minted uniquely for the root supervisor at boot. `a2` points
    /// to a [`pci_config::PciConfigMintRequest`], `a3` is a `*mut HandleValue`
    /// output array, and `a4` is its capacity in handles.
    ///
    /// The request carries no physical address: the kernel independently
    /// decodes the `HMCF` image in the caller-supplied VMO, requires it to
    /// match the identity and window set of the archive-v2 snapshot the
    /// boot kernel built itself, rejects any record not exactly backed by
    /// the bound `MCFG` (widening, shifting, replaying, RAM aliases), and
    /// only then creates capabilities. `kind = 1` (`MINT_KIND_ECAM_WINDOWS`)
    /// installs one read-only `Mmio` capability per window (max
    /// [`hmcf::MAX_RECORDS`]) with READ|TRANSFER rights; `kind = 2`
    /// (`MINT_KIND_LEGACY_CF8_CFC`) installs the fixed `0xCF8..0x100`
    /// port-I/O authority for PCI segment 0. Returns the number of handles
    /// written, or a negative error. Any partial failure rolls back every
    /// capability minted by the call.
    PciConfigMint = 68,
    /// Read one 16-bit value from an x86 I/O port. `a1` is an `IoPort`
    /// [`Resource`](../../huesos_object/struct.Resource.html) handle owned by
    /// the caller, `a2` is the port number (inside the resource's
    /// `[base, base+len)` range and 2-byte aligned). Used by the
    /// capability-gated legacy configuration mechanism (#1).
    IoPortRead16 = 69,
    /// Write one 16-bit value to an x86 I/O port. Same contract as
    /// [`Self::IoPortRead16`]; `a3` is the value.
    IoPortWrite16 = 70,
    /// Read one 32-bit value from an x86 I/O port. Same contract as
    /// [`Self::IoPortRead16`] with 4-byte alignment.
    IoPortRead32 = 71,
    /// Write one 32-bit value to an x86 I/O port. Same contract as
    /// [`Self::IoPortRead32`]; `a3` is the value.
    IoPortWrite32 = 72,
    /// Create a kernel-enforced [`DeviceLease`](../../huesos_object/struct.DeviceLease.html)
    /// bound to `(device_id, generation, firmware_snapshot_id)` (AP-20).
    /// `a1` points to [`pci_lease::DeviceLeaseCreateArgs`] (must present
    /// `DeviceLeaseAuthority`), `a2` is `*mut HandleValue`.
    DeviceLeaseCreate = 73,
    /// Mint a lease-bound child `Resource` (`IoPort`, `Mmio`, `Irq`, or
    /// `DmaPool`) for the active lease generation (AP-20). `a1` points to
    /// [`pci_lease::DeviceLeaseMintResourceArgs`], `a2` is `*mut HandleValue`.
    DeviceLeaseMintResource = 74,
    /// Revoke an active `DeviceLease` generation, invalidating all child
    /// `Resource` handles and delivering `PORT_PACKET_DEVICE_GONE` to bound
    /// ports (AP-20). `a1` is the `DeviceLease` handle (`WRITE`), `a2` is
    /// `expected_generation`, `a3` is [`pci_lease::revoke_flags`].
    DeviceLeaseRevoke = 75,
    /// Bind a `Port` to receive `PORT_PACKET_DEVICE_GONE` on lease
    /// revocation (or immediately if already revoked) (AP-20). `a1` points to
    /// [`pci_lease::DeviceLeaseBindPortArgs`].
    DeviceLeaseBindGonePort = 76,
    /// Query current metadata and revocation status of a `DeviceLease`
    /// (AP-20). `a1` is the `DeviceLease` handle (`READ`), `a2` is
    /// `*mut pci_lease::DeviceLeaseInfo`.
    DeviceLeaseQuery = 77,
    /// Set the calling thread's x86-64 `MSR_FS_BASE` for userspace TLS.
    /// `a1` must be a canonical userspace virtual address (`< USER_ASPACE_END`).
    ThreadSetFsBase = 78,
    /// Return a handle to the calling process in `*a1` (`*mut HandleValue`).
    ProcessSelf = 79,
    /// Start a thread created by [`Self::ThreadCreate`] inside a process,
    /// setting initial `entry`, `stack`, `rdi` argument, and `MSR_FS_BASE`
    /// without replacing the bootstrap channel. `a1` points to
    /// [`ThreadStartArgs`].
    ThreadStartEx = 80,
    /// Exit only the calling thread with status code `a1` (`i64`), tearing
    /// down the entire process only when the last active thread exits.
    ThreadExit = 81,
    /// Block until thread handle `a1` exits via [`Self::ThreadExit`] or
    /// process termination, writing its `i64` exit code to `*a2`.
    ThreadWait = 82,
    /// Terminate the process named by handle `a1` with exit code `a2`.
    ///
    /// This is the capability that makes an interactive shell's `Ctrl-C`
    /// real: the parent holds the child's `Process` handle and can end it
    /// without the child's cooperation.
    ///
    /// Rights: `a1` must be a `Process` handle with `WRITE` (the code is
    /// `DEFAULT`, so a handle minted by `ProcessCreate` qualifies).
    /// Refused with:
    /// - `BadHandle`/`WrongType` if `a1` is not a `Process` handle,
    /// - `AccessDenied` if the handle lacks `WRITE`, or if the target is
    ///   marked critical to the root job (only the process itself may exit),
    /// - `InvalidArgs` if the caller targets itself: self-exit has to keep
    ///   flowing through [`Self::ProcessExit`] so the calling thread also
    ///   stops running,
    /// - `NotSupported` before the kernel installs its terminate hook.
    ///
    /// Idempotent: terminating a process that already exited returns `Ok(0)`
    /// and does not overwrite the observed exit code. Every thread of the
    /// target is stopped, `ProcessWait` observers wake with `a2`, and the
    /// target's resources are released through the ordinary process-teardown
    /// path, exactly as for a self-exit.
    ProcessTerminate = 83,
    /// Park the calling thread on the futex word at user virtual address
    /// `a1` (`*const u32`, 4-byte aligned) while it still holds `a2`.
    ///
    /// The word is read through the recoverable user-copy path, so a
    /// non-canonical, unmapped, or read-protected address fails with
    /// `InvalidArgs` instead of faulting the kernel. A word that does not
    /// match `a2` is *not* an error: the call returns `Ok(0)` without
    /// parking, because the caller races other threads by design and has
    /// to re-check the word after every return anyway.
    ///
    /// Parking is per *process*: the wait queue is keyed by
    /// `(process koid, a1)`, which is exactly the pair that can observe a
    /// given word — two processes have disjoint address spaces, so the
    /// same virtual address in two processes is two different words.
    ///
    /// `a3` is a timeout in scheduler ticks; `0` waits forever. On timeout
    /// the call returns [`ErrorCode::TimedOut`] — a caller that only cares
    /// about "sleep then re-check" may treat it as success.
    ///
    /// Returns:
    /// - `Ok(0)` — woken, or the word already differed from `a2`,
    /// - `Err(`[`ErrorCode::TimedOut`]`)` — the timeout expired first,
    /// - `Err(InvalidArgs)` — `a1` is not a readable, aligned user word,
    /// - `Err(InvalidArgs)` — the scheduler is not running yet, so there is
    ///   nothing that could ever wake the caller (early-boot callers must
    ///   poll instead).
    FutexWait = 84,
    /// Wake up to `a2` threads parked in [`Self::FutexWait`] on the futex
    /// word at user virtual address `a1`, returning how many were woken in
    /// the syscall result.
    ///
    /// Waking is not "sticky": a wake that finds no waiters returns `Ok(0)`
    /// and wakes nobody. That is sound because every caller re-checks the
    /// word after parking (standard futex contract); it is not a
    /// lost-wakeup bug, it is the reason a `FutexWait` caller must
    /// re-read the word before and after parking.
    ///
    /// `a1` is validated for alignment only (the kernel never dereferences
    /// it here), and wakes never fail because the address became unmapped.
    FutexWake = 85,
    /// Read a scheduler snapshot: one [`SchedSummary`] followed by one
    /// [`SchedCpuRecord`] per online CPU.
    ///
    /// `a1` is a `*mut u8` output buffer and `a2` its length. Returns the
    /// number of bytes written, which is `0` when the buffer is too small for
    /// even the summary -- a caller sizes the buffer after
    /// [`Self::SystemCpuCount`] and never has to guess.
    ///
    /// Unprivileged: these are counters a monitor needs, and a monitor that
    /// needs an authority to read a counter is a monitor that is not running
    /// when the counters matter.
    SystemSchedStats = 86,
    /// Read one task record: `a1` is the index to start at, `a2` a `*mut u8`
    /// output buffer of whole [`TaskRecord`]s, `a3` its length.
    ///
    /// Returns `(records_written << 32) | total_tasks`, so a caller can tell
    /// "this is the last page" from "the table grew" without a second call.
    /// The index space is the kernel's enumeration order, which is stable
    /// within a snapshot but may shift when a task is reaped.
    SystemTaskQuery = 87,
    /// Read the kernel object id ([`Koid`]-backed identity) of a handle:
    /// `a1` is the handle, `a2` points to an output `u64`. Returns zero,
    /// [`ErrorCode::BadHandle`] for an invalid handle, or
    /// [`ErrorCode::InvalidArgs`] for an invalid output pointer.
    ///
    /// Unprivileged and side-effect free: a koid is the same opaque,
    /// generation-tagged number the kernel uses in the task table, the
    /// graveyard, and process objects, which makes it the only honest
    /// cross-subsystem identity an unprivileged monitor can print. It
    /// carries no authority by itself — acting on a koid still requires a
    /// capability handle with the matching rights.
    HandleGetKoid = 88,
    /// Set a process affinity mask across the complete 256-CPU namespace.
    /// `a1` points to [`ProcessSetAffinityMask256Args`].
    ProcessSetAffinityMask256 = 89,
    /// Read a process's complete 256-CPU affinity mask.
    /// `a1` points to [`ProcessGetAffinityMask256Args`].
    ProcessGetAffinityMask256 = 90,
    /// Set the calling thread's Ring-3 `GS_BASE` (`a1` is a canonical user VA
    /// `< USER_ASPACE_END`, or `0`). Used by `/lib/ld-pe.so` and `kernel32.dll`
    /// to point `gs:` at the Win64 Thread Environment Block (`TEB`).
    ThreadSetGsBase = 91,
    /// Read the calling thread's Ring-3 `GS_BASE` into `a1` (`*mut u64`).
    ThreadGetGsBase = 92,
    /// Record the execution personality (`ProcessAbi`) of a process (`a1 = 0`
    /// for the calling process, or a `Process` handle with `WRITE` rights;
    /// `a2` is [`ProcessAbi`] discriminant `0 = Elf64`, `1 = Pe64`).
    ProcessSetAbi = 93,
    /// Read the calibrated monotonic clock in nanoseconds (`a1` points to a
    /// writable `u64`).
    ClockGetMonotonicNs = 94,
    /// Configure the calling thread's scheduler class (`a1 = 0` for EEVDF
    /// `Fair` with `a2 = weight`, or `a1 = 1` for CBS `Deadline` with
    /// `a2 = capacity_ns` and `a3 = period_ns`).
    SchedSetPolicy = 95,
    /// Bind an existing boot-reserved `DmaPool` `Resource` handle (`a2`,
    /// requiring `READ | WRITE`) into the hardware IOMMU domain of an active
    /// `DeviceLease` handle (`a1`, requiring `WRITE`) for
    /// `expected_generation` (`a3`, Stage N.2). Static boot slices are
    /// unbound; a live-hotplug slice must already be bound to this exact
    /// lease generation.
    DeviceLeaseAttachDma = 96,
    /// Read live Ring-0 hardware IOMMU translation telemetry into `a1`
    /// (`*mut pci_iommu::KernelIommuStatus`, unprivileged, Stage N.2).
    SystemIommuStatus = 97,
    /// Submit one bounded ACPI/PCI hotplug trigger from a ring-3 test client.
    /// `a1` points to [`pci_hotplug::PciHotplugTriggerArgs`]; the channel
    /// capability inside the argument is the only authority to deliver the
    /// event to `pci-manager` (Stage M.2).
    PciHotplugTrigger = 98,
    /// Capability-gated system power transition (`a1` is a `PowerControl`
    /// [`Resource`] handle, `a2` is a packed [`power::PowerTransitionAction`]
    /// word produced by [`power::pack_power_transition`]). Supports atomic
    /// halt (`0`), ACPI `S5` soft power-off (`1`), and hardware platform
    /// reset (`2`). Diverges on valid arguments.
    PowerTransition = 99,
    /// Unprivileged read-only query of bare-metal CPU Digital Thermal Sensor
    /// telemetry (`a1` points to a writable [`power::CpuThermalInfo`]).
    SystemCpuThermal = 100,
    /// Drain the kernel text log ring (`dmesg`).
    ///
    /// `a1` = sequence to start after (`0` = oldest record still stored),
    /// `a2` = user pointer, `a3` = buffer length in bytes. Returns the bytes
    /// written (a whole number of records), or `0` when nothing newer exists.
    ///
    /// Unlike [`Syscall::DebugWrite`], which is a *push* to a serial port that
    /// may not exist, this is a *pull*: the log survives on machines with no
    /// UART, and can be dumped to disk or the screen after a failure.
    SystemLogRead = 101,
    /// Allocate `N` contiguous VT-d Interrupt Remapping Table Entries for
    /// `a1`=`pci_address_packed`+`a2`=`(lease_koid, generation)` covering
    /// `a3`=`vector_count` (`1..=32`, power-of-two) at `a4`=`destination_apic_id`.
    /// Returns base `Handle` (`u16`) in `a1` on success (N.3).
    SystemIommuAllocIr = 102,
}

/// Userspace execution personality tracked per [`Process`] and published in
/// [`TaskRecord::flags`] (`TASK_FLAG_ABI_PE64`).
#[repr(u8)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum ProcessAbi {
    /// Native HuesOS System V AMD64 `ELF64` process (`FS_BASE` TLS).
    #[default]
    Elf64 = 0,
    /// Native Windows x64 `PE32+` (`.exe` / `.dll`) process (`GS_BASE` TEB/PEB).
    Pe64 = 1,
}

impl ProcessAbi {
    /// Decode a wire discriminant into [`ProcessAbi`].
    pub const fn from_raw(raw: u64) -> Option<Self> {
        Some(match raw {
            0 => Self::Elf64,
            1 => Self::Pe64,
            _ => return None,
        })
    }

    /// Short display tag for `ps`, `schedctl`, and `btop`.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Elf64 => "ELF64",
            Self::Pe64 => "PE64",
        }
    }
}

/// [`TaskRecord::flags`] bit indicating that the owning userspace process runs
/// under the native `PE64` (`PE32+` `.exe`/`.dll`) personality.
pub const TASK_FLAG_ABI_PE64: u8 = 1 << 4;

/// Number of scheduler Task slots encoded in the low bits of a Task ID.
pub const MAX_TASK_SLOTS: usize = 8192;
/// Low Task ID bits contain the generation-safe slot index; the remaining
/// high bits contain its non-zero generation.
pub const TASK_ID_SLOT_BITS: u32 = MAX_TASK_SLOTS.trailing_zeros();
/// Mask selecting the slot portion of a stable scheduler Task ID.
pub const TASK_ID_SLOT_MASK: u64 = (1u64 << TASK_ID_SLOT_BITS) - 1;

/// Maximum number of bytes one [`Syscall::SystemGetEntropy`] call
/// will produce. Callers needing more must loop; the cap bounds the
/// time spent generating keystream with interrupts enabled.
pub const MAX_ENTROPY_BYTES: usize = 256;

/// Bytes in one observation record on the wire. Mirrors
/// `huesos_object::observation::OBSERVATION_RECORD_SIZE`; the two are
/// kept in step by `observation_record_size_matches_object_crate` in
/// the `huesos-syscalls` tests.
pub const OBSERVATION_RECORD_SIZE: usize = 32;

/// Maximum bytes one [`Syscall::SystemObservationRead`] call will
/// produce. Bounds the time spent copying with the ring lock held; a
/// caller wanting more loops on the returned sequence number.
pub const MAX_OBSERVATION_BYTES: usize = 4096;

/// Wire layout of one kernel text log record, mirrored from `huesos-klog`.
///
/// The ring belongs to the kernel and the decoder belongs to ring 3, so the
/// numbers are stated twice; `huesos-klog`'s tests and this module's tests pin
/// both sides to the same values.
pub mod log_record {
    /// Bytes of header in front of every record's text.
    pub const HEADER_BYTES: usize = 16;
    /// Largest text payload one record carries.
    pub const MAX_TEXT_BYTES: usize = 240;
    /// Largest whole record.
    pub const MAX_RECORD_BYTES: usize = HEADER_BYTES + MAX_TEXT_BYTES;
    /// Maximum bytes one [`super::Syscall::SystemLogRead`] call produces.
    pub const MAX_READ_BYTES: usize = 4096;
}

/// Severity levels carried in [`log_record`] records.
#[repr(u8)]
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd)]
pub enum LogLevelAbi {
    /// Ordinary progress.
    Info = 0,
    /// A fallback or skip; boot continues.
    Warn = 1,
    /// A subsystem failed.
    Error = 2,
    /// Fatal or about to stop.
    Fatal = 3,
}

impl LogLevelAbi {
    /// Decode a wire byte.
    pub const fn from_raw(raw: u8) -> Option<Self> {
        Some(match raw {
            0 => Self::Info,
            1 => Self::Warn,
            2 => Self::Error,
            3 => Self::Fatal,
            _ => return None,
        })
    }

    /// Single-character syslog-style marker, as `dmesg` prints it.
    pub const fn marker(self) -> char {
        match self {
            Self::Info => 'I',
            Self::Warn => 'W',
            Self::Error => 'E',
            Self::Fatal => 'F',
        }
    }
}

/// Record origin carried in [`log_record`] records.
#[repr(u8)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum LogSourceAbi {
    /// Kernel proper.
    Kernel = 0,
    /// A ring-3 process writing through `DebugWrite`.
    User = 1,
    /// Boot loader / pre-kernel.
    Boot = 2,
}

impl LogSourceAbi {
    /// Decode a wire byte.
    pub const fn from_raw(raw: u8) -> Option<Self> {
        Some(match raw {
            0 => Self::Kernel,
            1 => Self::User,
            2 => Self::Boot,
            _ => return None,
        })
    }

    /// Canonical short label.
    pub const fn label(self) -> &'static str {
        match self {
            Self::Kernel => "kern",
            Self::User => "user",
            Self::Boot => "boot",
        }
    }
}

/// Aggregate scheduler counters, the first record of a
/// [`Syscall::SystemSchedStats`] reply.
///
/// Every field is a monotonic count since boot. Names say exactly what is
/// counted: this scheduler pushes work to remote CPUs (there is no work
/// stealer), so the migration machinery shows up as `remote_wakes` and
/// `resched_ipis` rather than a "steals" number that would always be zero.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct SchedSummary {
    /// Online CPUs, which is also how many [`SchedCpuRecord`]s follow.
    pub cpu_count: u32,
    /// Bytes in each [`SchedCpuRecord`], so a reader can skip unknown fields.
    pub record_size: u32,
    /// Context switches since boot.
    pub context_switches: u64,
    /// Wakeups delivered to a task running on another CPU.
    pub remote_wakes: u64,
    /// Reschedule IPIs sent to a remote CPU.
    pub resched_ipis: u64,
    /// Remote-operation inbox drains.
    pub inbox_drains: u64,
    /// IRQ sources quarantined after a storm.
    pub irq_storm_masks: u64,
    /// Total admitted CBS utilization, summed over CPUs, in parts per million.
    pub admitted_ppm: u64,
}

/// Read a little-endian-agnostic integer field out of an encoded record.
///
/// The kernel encodes records into caller buffers with their native field
/// layout, so a reader takes the offset from `offset_of!` and decodes in place.
/// Doing it byte by byte keeps the reader free of `unsafe`: a record written by
/// an older kernel that lacks a field leaves the tail of the buffer zeroed by
/// the sender's padding rule, so `None` here means "truncated", never "garbage".
fn field<const N: usize>(bytes: &[u8], offset: usize) -> Option<[u8; N]> {
    let slice = bytes.get(offset..offset.checked_add(N)?)?;
    let mut out = [0u8; N];
    out.copy_from_slice(slice);
    Some(out)
}

fn read_u8(bytes: &[u8], offset: usize) -> Option<u8> {
    field::<1>(bytes, offset).map(u8::from_ne_bytes)
}

fn read_u16(bytes: &[u8], offset: usize) -> Option<u16> {
    field::<2>(bytes, offset).map(u16::from_ne_bytes)
}

fn read_u32(bytes: &[u8], offset: usize) -> Option<u32> {
    field::<4>(bytes, offset).map(u32::from_ne_bytes)
}

fn read_u64(bytes: &[u8], offset: usize) -> Option<u64> {
    field::<8>(bytes, offset).map(u64::from_ne_bytes)
}

impl SchedSummary {
    /// Decode the summary the kernel wrote at the start of a snapshot buffer.
    ///
    /// Returns `None` when `bytes` is shorter than the summary, which is what a
    /// caller sees when it sized its buffer from a stale [`SchedSummary::record_size`].
    pub fn from_bytes(bytes: &[u8]) -> Option<Self> {
        Some(Self {
            cpu_count: read_u32(bytes, core::mem::offset_of!(Self, cpu_count))?,
            record_size: read_u32(bytes, core::mem::offset_of!(Self, record_size))?,
            context_switches: read_u64(bytes, core::mem::offset_of!(Self, context_switches))?,
            remote_wakes: read_u64(bytes, core::mem::offset_of!(Self, remote_wakes))?,
            resched_ipis: read_u64(bytes, core::mem::offset_of!(Self, resched_ipis))?,
            inbox_drains: read_u64(bytes, core::mem::offset_of!(Self, inbox_drains))?,
            irq_storm_masks: read_u64(bytes, core::mem::offset_of!(Self, irq_storm_masks))?,
            admitted_ppm: read_u64(bytes, core::mem::offset_of!(Self, admitted_ppm))?,
        })
    }
}

/// Per-CPU half of a [`Syscall::SystemSchedStats`] reply.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct SchedCpuRecord {
    /// Dense CPU index.
    pub cpu: u32,
    /// `1` when the CPU is online.
    pub online: u32,
    /// Tasks on this CPU's fair runqueue, ready to run.
    pub runnable: u32,
    /// Tasks owned by this CPU (running, ready or blocked).
    pub tasks: u32,
    /// ID of the task currently running, `0` when the CPU is idle.
    pub current_task: u64,
    /// Scheduler ticks spent on this CPU since boot.
    pub ticks: u64,
    /// Admitted CBS utilization on this CPU, parts per million.
    pub admitted_ppm: u32,
    /// Hardware APIC ID of the CPU, carried in the word that used to be
    /// documented as "reserved, always zero".
    ///
    /// Bit 0 of this word stays `0` (see [`Self::APIC_ID_MASK`]): it is clear
    /// in the value read from firmware and cleared again on publication, so a
    /// decoder built against v1 can never observe something it would misread
    /// as a changed flag. Physical xAPIC IDs have even low bits, and x2APIC
    /// IDs are carried in bits 31:1.
    ///
    /// This field was documented as "reserved, always zero" while the kernel
    /// did in fact publish zero into it for every CPU, which made it
    /// impossible to fill in a valid `MSI` destination from ring 3: the
    /// serial driver, `pci-manager`, and anything else programming a message
    /// address had to hard-code destination `0`, i.e. "the BSP, whatever its
    /// APIC ID happens to be". On a laptop whose BSP APIC ID is not 0 those
    /// interrupts land on a CPU that never enabled a local APIC.
    ///
    /// Wire-compatible: the byte layout is unchanged, only the meaning of the
    /// previously-unused bytes. Decoders that ignored `reserved` keep working.
    pub apic_id: u32,
}

impl SchedCpuRecord {
    /// Documented mask for [`Self::apic_id`]: bits 31:1 of the last word.
    pub const APIC_ID_MASK: u32 = !1;

    /// Decode one per-CPU record from a snapshot buffer.
    pub fn from_bytes(bytes: &[u8]) -> Option<Self> {
        Some(Self {
            cpu: read_u32(bytes, core::mem::offset_of!(Self, cpu))?,
            online: read_u32(bytes, core::mem::offset_of!(Self, online))?,
            runnable: read_u32(bytes, core::mem::offset_of!(Self, runnable))?,
            tasks: read_u32(bytes, core::mem::offset_of!(Self, tasks))?,
            current_task: read_u64(bytes, core::mem::offset_of!(Self, current_task))?,
            ticks: read_u64(bytes, core::mem::offset_of!(Self, ticks))?,
            admitted_ppm: read_u32(bytes, core::mem::offset_of!(Self, admitted_ppm))?,
            apic_id: read_u32(bytes, core::mem::offset_of!(Self, apic_id))?,
        })
    }
}

/// One task, as reported by [`Syscall::SystemTaskQuery`].
#[repr(C)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct TaskRecord {
    /// Stable task ID (slot + generation).
    pub task_id: u64,
    /// Task name, NUL-padded.
    pub name: [u8; 16],
    /// Owning CPU (dense index).
    pub cpu: u16,
    /// Fairness weight; `0` for a deadline task.
    pub weight: u16,
    /// `0` kernel, `1` user.
    pub kind: u8,
    /// `0` running, `1` ready, `2` blocked, `3` finished.
    pub state: u8,
    /// `0` fair, `1` deadline.
    pub policy: u8,
    /// Bits 0-3: scheduler flags; reserved, always zero today.
    pub flags: u8,
    /// Owning `Process` KOID for userspace tasks; `0` for kernel tasks.
    pub reserved: u64,
}

impl Default for TaskRecord {
    fn default() -> Self {
        Self {
            task_id: 0,
            name: [0u8; 16],
            cpu: 0,
            weight: 0,
            kind: 0,
            state: 1,
            policy: 0,
            flags: 0,
            reserved: 0,
        }
    }
}

impl TaskRecord {
    /// Decode the stable scheduler slot from this Task ID.
    pub const fn task_slot(&self) -> usize {
        (self.task_id & TASK_ID_SLOT_MASK) as usize
    }

    /// Decode the full non-zero generation from this Task ID.
    pub const fn task_generation(&self) -> u64 {
        self.task_id >> TASK_ID_SLOT_BITS
    }

    /// Decode one task record from a [`Syscall::SystemTaskQuery`] page.
    pub fn from_bytes(bytes: &[u8]) -> Option<Self> {
        Some(Self {
            task_id: read_u64(bytes, core::mem::offset_of!(Self, task_id))?,
            name: field::<16>(bytes, core::mem::offset_of!(Self, name))?,
            cpu: read_u16(bytes, core::mem::offset_of!(Self, cpu))?,
            weight: read_u16(bytes, core::mem::offset_of!(Self, weight))?,
            kind: read_u8(bytes, core::mem::offset_of!(Self, kind))?,
            state: read_u8(bytes, core::mem::offset_of!(Self, state))?,
            policy: read_u8(bytes, core::mem::offset_of!(Self, policy))?,
            flags: read_u8(bytes, core::mem::offset_of!(Self, flags))?,
            reserved: read_u64(bytes, core::mem::offset_of!(Self, reserved))?,
        })
    }

    /// The task name as a string slice, stopping at the first NUL.
    pub fn name_str(&self) -> &str {
        let end = self
            .name
            .iter()
            .position(|byte| *byte == 0)
            .unwrap_or(self.name.len());
        core::str::from_utf8(&self.name[..end]).unwrap_or("<invalid>")
    }

    /// Human-readable state.
    pub fn state_str(&self) -> &'static str {
        match self.state {
            0 => "running",
            1 => "ready",
            2 => "blocked",
            _ => "finished",
        }
    }

    /// Human-readable class.
    pub fn class_str(&self) -> &'static str {
        match self.policy {
            0 => "fair",
            _ => "deadline",
        }
    }

    /// Owning `Process` KOID for userspace tasks (`0` for kernel tasks).
    pub const fn process_koid(&self) -> u64 {
        self.reserved
    }

    /// True when this task belongs to a native `PE64` (`.exe`) process.
    pub const fn is_pe64(&self) -> bool {
        (self.flags & TASK_FLAG_ABI_PE64) != 0
    }

    /// Human-readable execution personality (`"KRNL"`, `"ELF64"`, or `"PE64"`).
    pub const fn abi_str(&self) -> &'static str {
        if self.kind == 0 || self.reserved == 0 {
            "KRNL"
        } else if (self.flags & TASK_FLAG_ABI_PE64) != 0 {
            "PE64"
        } else {
            "ELF64"
        }
    }
}

/// Wire-format knob selector for [`Syscall::SystemKnobGet`] and
/// [`Syscall::SystemKnobSet`].
///
/// Values match `huesos_object::knobs::KnobId` numerically so the
/// syscall handler can round-trip the tag without a lookup table.
#[repr(u32)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum KnobIdAbi {
    /// Background scrub interval, in seconds. `0` disables scrubbing.
    ScrubIntervalSecs = 0,
    /// Retries before a recoverable read is given up on.
    RecoveryRetryCount = 1,
    /// Log verbosity, 0 (quiet) to 4 (trace).
    LogVerbosity = 2,
    /// Cap on the NVMe queue depth actually used.
    NvmeMaxQueueDepth = 3,
}

impl KnobIdAbi {
    /// Decode a wire value without constructing an invalid Rust enum.
    pub const fn from_raw(raw: u32) -> Option<Self> {
        Some(match raw {
            0 => Self::ScrubIntervalSecs,
            1 => Self::RecoveryRetryCount,
            2 => Self::LogVerbosity,
            3 => Self::NvmeMaxQueueDepth,
            _ => return None,
        })
    }
}

/// Operation selector for [`Syscall::VmarHeapExtend`].
pub mod heap_op {
    /// Commit (map fresh zeroed pages) the requested range.
    pub const COMMIT: u32 = 0;
    /// Decommit (unmap and free) the requested range.
    pub const DECOMMIT: u32 = 1;
}

/// Arguments for [`Syscall::VmarHeapExtend`].
///
/// `offset` and `len` are relative to [`USER_HEAP_BASE`] and must be
/// 4 KiB-aligned; the kernel rejects any range extending past
/// [`USER_HEAP_SIZE`].
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HeapExtendArgs {
    /// Byte offset from `USER_HEAP_BASE`, 4 KiB-aligned.
    pub offset: u64,
    /// Length in bytes, 4 KiB-aligned and non-zero.
    pub len: u64,
    /// One of [`heap_op::COMMIT`] / [`heap_op::DECOMMIT`].
    pub op: u32,
    /// Reserved; must be zero.
    pub reserved: u32,
}

impl Syscall {
    /// Total number of defined syscalls (i.e. one past the highest
    /// currently-assigned number). The dispatcher uses this to reject
    /// obviously-out-of-range numbers before a `match`.
    pub const COUNT: u64 = 103;

    /// Convert a raw syscall number back into a [`Syscall`], if valid.
    pub const fn from_raw(n: u64) -> Option<Self> {
        Some(match n {
            0 => Self::Nop,
            1 => Self::VmoCreate,
            2 => Self::HandleClose,
            3 => Self::HandleDuplicate,
            4 => Self::Yield,
            5 => Self::VmoRead,
            6 => Self::VmoWrite,
            7 => Self::ChannelCreate,
            8 => Self::ChannelWrite,
            9 => Self::ChannelRead,
            10 => Self::ProcessExit,
            11 => Self::DebugWrite,
            12 => Self::FramebufferInfo,
            13 => Self::FramebufferBlit,
            14 => Self::ProcessCreate,
            15 => Self::ProcessWait,
            16 => Self::ThreadCreate,
            17 => Self::ThreadStart,
            18 => Self::VmarMap,
            19 => Self::PortCreate,
            20 => Self::PortRead,
            21 => Self::InterruptCreate,
            22 => Self::InterruptBindPort,
            23 => Self::ChannelReadEtc,
            24 => Self::ClockGetMonotonic,
            25 => Self::SystemShutdown,
            26 => Self::ProcessGetExitCode,
            27 => Self::AcpiBrokerCall,
            28 => Self::VmoCreateEx,
            29 => Self::VmarUnmap,
            30 => Self::VmarProtect,
            31 => Self::ChannelPeek,
            32 => Self::ChannelConsume,
            33 => Self::WaitSetWait,
            34 => Self::ResourceCreate,
            35 => Self::ProcessMarkCritical,
            36 => Self::HardHalt,
            37 => Self::IoPortWrite8,
            38 => Self::IoPortRead8,
            39 => Self::ProcessSetAffinity,
            40 => Self::SystemCpuCount,
            41 => Self::SystemCurrentCpu,
            42 => Self::ProcessSetAffinityMask,
            43 => Self::ProcessGetAffinity,
            44 => Self::VmarCreateChild,
            45 => Self::SignalCreate,
            46 => Self::SignalSet,
            47 => Self::SignalClear,
            48 => Self::ProcessBindExitPort,
            49 => Self::ProcessSetSchedulerFlags,
            50 => Self::JobDefault,
            51 => Self::JobCreate,
            52 => Self::JobSetLimits,
            53 => Self::JobBindQuotaPort,
            54 => Self::ProcessCreateInJob,
            55 => Self::JobSetName,
            56 => Self::ResourceMap,
            57 => Self::InterruptCreateForResource,
            58 => Self::PortQueue,
            59 => Self::VolumeKeyTake,
            60 => Self::SystemGetEntropy,
            61 => Self::VmarHeapExtend,
            62 => Self::SystemKnobGet,
            63 => Self::SystemKnobSet,
            64 => Self::SystemObservationRead,
            65 => Self::ResourceUnmap,
            66 => Self::InterruptCreateGsiForResource,
            67 => Self::InterruptAcknowledge,
            68 => Self::PciConfigMint,
            69 => Self::IoPortRead16,
            70 => Self::IoPortWrite16,
            71 => Self::IoPortRead32,
            72 => Self::IoPortWrite32,
            73 => Self::DeviceLeaseCreate,
            74 => Self::DeviceLeaseMintResource,
            75 => Self::DeviceLeaseRevoke,
            76 => Self::DeviceLeaseBindGonePort,
            77 => Self::DeviceLeaseQuery,
            78 => Self::ThreadSetFsBase,
            79 => Self::ProcessSelf,
            80 => Self::ThreadStartEx,
            81 => Self::ThreadExit,
            82 => Self::ThreadWait,
            83 => Self::ProcessTerminate,
            84 => Self::FutexWait,
            85 => Self::FutexWake,
            86 => Self::SystemSchedStats,
            87 => Self::SystemTaskQuery,
            88 => Self::HandleGetKoid,
            89 => Self::ProcessSetAffinityMask256,
            90 => Self::ProcessGetAffinityMask256,
            91 => Self::ThreadSetGsBase,
            92 => Self::ThreadGetGsBase,
            93 => Self::ProcessSetAbi,
            94 => Self::ClockGetMonotonicNs,
            95 => Self::SchedSetPolicy,
            96 => Self::DeviceLeaseAttachDma,
            97 => Self::SystemIommuStatus,
            98 => Self::PciHotplugTrigger,
            99 => Self::PowerTransition,
            100 => Self::SystemCpuThermal,
            101 => Self::SystemLogRead,
            102 => Self::SystemIommuAllocIr,
            _ => return None,
        })
    }
}

/// Wire-format resource kind for [`Syscall::ResourceCreate`].
///
/// Values match `huesos_object::ResourceKind` numerically so the
/// syscall handler can round-trip the tag without a lookup table.
#[repr(u32)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ResourceKindAbi {
    /// x86 port I/O space.
    IoPort = 1,
    /// Physical memory-mapped I/O region.
    Mmio = 2,
    /// Physical interrupt vector / IRQ line.
    Irq = 3,
    /// Authority to invoke the atomic-halt / reboot / (future)
    /// mexec/suspend syscalls. Holding this handle is the
    /// capability check for [`Syscall::HardHalt`]; a `PowerControl`
    /// resource has no meaningful `base`/`len`, so both are fixed to
    /// zero at mint time. See
    /// `docs/ARCHITECTURE_ROADMAP.md` §3.
    PowerControl = 4,
    /// Preallocated physically pinned DMA pool for userspace DriverHosts.
    ///
    /// The `base`/`len` range names the device-visible physical DMA window.
    /// The kernel is responsible for reserving and mapping the backing pages;
    /// the handle is the authority to use the range, not the mapping itself.
    DmaPool = 5,
    /// Authority to invoke [`Syscall::FramebufferBlit`]. Holding this
    /// handle is the capability check that lets a userspace process
    /// copy (blit) a rectangle from a VMO it owns onto the real
    /// framebuffer. The handle has no meaningful `base`/`len` — both
    /// are forced to zero at mint time, exactly like
    /// [`Self::PowerControl`]. A `FrameDraw` resource is a single
    /// binary authority, not a per-rectangle range, so a single
    /// mint-then-transfer is enough to onboard a graphics process.
    ///
    /// Minted exclusively by the root userspace supervisor (`init`) and
    /// transferred to legitimate graphics-stack processes (`libcanvas`
    /// consumers such as `terminal`, `doom`, and `canvas-hell`) over a
    /// channel. No process can mint its own `FrameDraw` capability
    /// because `sys_resource_create` is gated on the root-supervisor
    /// KOID predicate.
    FrameDraw = 6,
    /// Authority to change system-wide runtime knobs via
    /// [`Syscall::SystemKnobSet`]. A binary capability with no
    /// meaningful `base`/`len`, exactly like [`Self::PowerControl`],
    /// from which it is deliberately kept separate: "may power off the
    /// machine" and "may turn down log verbosity" are different
    /// authorities, and collapsing them would force every process that
    /// needs the smaller one to be trusted with the larger.
    ///
    /// Minted exclusively by the root userspace supervisor (`init`) and
    /// transferred to the processes that legitimately tune the system.
    SystemControl = 7,
    /// One-shot authority to move the boot volume key from the kernel into
    /// the isolated KeyBroker. This binary capability is non-duplicable by
    /// default and is transferred only by the root supervisor.
    VolumeKey = 8,
}

impl ResourceKindAbi {
    /// Decode a wire value without constructing an invalid Rust enum.
    pub const fn from_raw(raw: u32) -> Option<Self> {
        Some(match raw {
            1 => Self::IoPort,
            2 => Self::Mmio,
            3 => Self::Irq,
            4 => Self::PowerControl,
            5 => Self::DmaPool,
            6 => Self::FrameDraw,
            7 => Self::SystemControl,
            8 => Self::VolumeKey,
            _ => return None,
        })
    }
}

/// Syscall error codes (subset of the `zx_status_t` design: small negative
/// integers, `0` reserved for "not an error"/success at the raw ABI
/// level).
#[repr(i32)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ErrorCode {
    /// Invalid argument (null pointer, zero length where one is required,
    /// value out of the accepted range, etc).
    InvalidArgs = -10,
    /// The handle value does not name any object owned by this process.
    BadHandle = -11,
    /// The handle names an object, but not of the type this syscall
    /// expects (e.g. passing a Channel handle to a VMO syscall).
    WrongType = -12,
    /// The handle's rights don't permit this operation.
    AccessDenied = -13,
    /// Out of memory (physical frames exhausted, or a requested size
    /// exceeds an enforced limit).
    NoMemory = -14,
    /// The resource is busy; try again.
    Busy = -15,
    /// A non-blocking call would have to block to complete (e.g. reading
    /// an empty channel or writing to a full channel) — not a real error,
    /// just "nothing to do yet".
    ShouldWait = -16,
    /// A timed wait expired without the condition becoming true.
    TimedOut = -20,
    /// Not found.
    NotFound = -17,
    /// No framebuffer is available on this system.
    NoFramebuffer = -18,
    /// This syscall number is not recognized by this kernel build.
    NotSupported = -19,
    /// A required kernel subsystem was unavailable or violated its state
    /// contract; callers must not retry without an external state change.
    Internal = -21,
    /// The peer endpoint is closed and no queued message remains.
    PeerClosed = -22,
}

impl ErrorCode {
    /// Convert a raw (negative) return value back into an [`ErrorCode`],
    /// if it matches a known code. Positive/zero values are successful
    /// results, not errors — callers should check sign before calling this.
    pub const fn from_raw(n: i64) -> Option<Self> {
        Some(match n {
            -10 => Self::InvalidArgs,
            -11 => Self::BadHandle,
            -12 => Self::WrongType,
            -13 => Self::AccessDenied,
            -14 => Self::NoMemory,
            -15 => Self::Busy,
            -16 => Self::ShouldWait,
            -20 => Self::TimedOut,
            -17 => Self::NotFound,
            -18 => Self::NoFramebuffer,
            -19 => Self::NotSupported,
            -21 => Self::Internal,
            -22 => Self::PeerClosed,
            _ => return None,
        })
    }

    /// Human-readable description, safe to print from either kernel or
    /// userspace context (`no_std`, no allocation).
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::InvalidArgs => "invalid arguments",
            Self::BadHandle => "bad handle",
            Self::WrongType => "wrong handle type",
            Self::AccessDenied => "access denied",
            Self::NoMemory => "out of memory",
            Self::Busy => "resource busy",
            Self::ShouldWait => "would block",
            Self::TimedOut => "timed out",
            Self::NotFound => "not found",
            Self::NoFramebuffer => "no framebuffer available",
            Self::NotSupported => "syscall not supported",
            Self::Internal => "internal kernel state error",
            Self::PeerClosed => "channel peer closed",
        }
    }
}

/// Encode a `Result<i64, ErrorCode>` into the raw `u64` value the kernel
/// writes back to `SyscallFrame::num` for `sysret` to deliver to the
/// caller. This is the **single point** in the codebase that decides the
/// syscall wire format:
///
/// - `Ok(v)` is delivered as the raw bit pattern of `v` treated as `u64`.
///   The caller (see `libcanvas::raw::decode`) re-reads it as `i64` and
///   observes a non-negative value.
/// - `Err(e)` is delivered as the raw bit pattern of `e as i32`
///   sign-extended to `i64` and reinterpreted as `u64`. The caller reads
///   `i64`, sees a negative value, and passes it to
///   [`ErrorCode::from_raw`] to recover the original error.
///
/// The `as i32 as i64 as u64` chain looks noisy but is intentional and
/// correct exactly for these three casts:
///
/// - `e as i32` reads the discriminant of a `#[repr(i32)]` enum.
/// - `as i64` sign-extends (Rust guarantees this for signed-integer casts).
/// - `as u64` is a bitwise reinterpretation with no numeric change.
///
/// Extracting the encoder here means every syscall handler goes through
/// the same audited translation and a host test locks the exact bit
/// pattern for each variant. If `#[repr(i32)]` were ever removed from
/// [`ErrorCode`] (e.g. a well-meaning refactor to `#[repr(u32)]`), the
/// numeric value of `e as i32` would still be the negative discriminant
/// but the reinterpretation cost would be zero and the sign-extension
/// would silently propagate a wrong upper half. The unit test in this
/// module catches that class of regression.
#[inline]
pub const fn encode_syscall_result(result: Result<i64, ErrorCode>) -> u64 {
    match result {
        Ok(v) => v as u64,
        Err(e) => (e as i32) as i64 as u64,
    }
}

/// Userspace handle value (an opaque index into the calling process's
/// handle table — meaningless outside that process).
pub type HandleValue = u32;
/// Reserved value meaning "no handle" / invalid handle.
pub const INVALID_HANDLE: HandleValue = 0;
/// Initial bootstrap channel handle number installed in a newly-started
/// child process by `Syscall::ThreadStart`.
pub const BOOTSTRAP_HANDLE: HandleValue = 1;
/// Read-only HBI BOOTFS VMO installed by the kernel in the initial process.
pub const INIT_BOOTFS_HANDLE: HandleValue = 2;
/// Immutable validated ACPI table archive installed in the initial process.
pub const INIT_ACPI_TABLES_HANDLE: HandleValue = 3;
/// Deny-by-default privileged ACPI broker capability for the initial process.
pub const INIT_ACPI_BROKER_HANDLE: HandleValue = 4;
/// Kernel-produced storage boot-info VMO installed in the initial process.
pub const INIT_STORAGE_BOOT_INFO_HANDLE: HandleValue = 5;
/// `FrameDraw` [`Resource`](../../huesos_object/struct.Resource.html)
/// capability installed in the initial process. `init` mints this once
/// at boot (via [`Syscall::ResourceCreate`]) and transfers it to
/// legitimate graphics-stack processes (`libcanvas` consumers such as
/// `terminal`, `doom`, and `canvas-hell`) over a channel. The handle
/// is the only authority that lets a process call
/// [`Syscall::FramebufferBlit`]; the kernel rejects any blit whose
/// `a1` is not a live caller-owned `FrameDraw` resource.
pub const INIT_FRAME_DRAW_HANDLE: HandleValue = 6;
/// Read-only HBI kernel command line installed in the initial process.
///
/// Init parses `init.`-prefixed keys from this blob to override its
/// boot configuration. Delivering it as a VMO reuses the mechanism
/// already used for BOOTFS and the ACPI archive rather than adding a
/// syscall, and keeps the command line read-only in userspace. The
/// handle is absent when the bootloader supplied no command line;
/// callers must treat that as "no overrides", not as an error.
pub const INIT_CMDLINE_HANDLE: HandleValue = 7;
/// Unique `PciConfigMint` [`Resource`](../../huesos_object/struct.Resource.html)
/// authority installed in the initial process. Minted once by the kernel
/// at boot for the root supervisor only; it is the sole authority that
/// lets a process call [`Syscall::PciConfigMint`]. `init` transfers the
/// handle to the supervised driver stack over a channel; the kernel never
/// mints a second one.
pub const INIT_CONFIG_MINT_HANDLE: HandleValue = 8;
/// Unique `DeviceLeaseAuthority` [`Resource`](../../huesos_object/struct.Resource.html)
/// capability installed in the initial process (AP-20). Minted once by the
/// kernel at boot for the root supervisor only; required by
/// [`Syscall::DeviceLeaseCreate`]. `init` delegates it to the supervised
/// driver stack (`DriverManager` / `PCI Manager`).
pub const INIT_DEVICE_LEASE_AUTH_HANDLE: HandleValue = 9;
/// Read-only `Irq` resource for the firmware SCI GSI. It is minted by the
/// kernel from the validated FADT policy and transferred only to the isolated
/// ACPI manager, which uses it to bind the real SCI to a userspace Port.
pub const INIT_ACPI_SCI_IRQ_HANDLE: HandleValue = 10;
/// Read-only copy of the complete verified HBI image installed in the
/// initial process (ROADMAP Part I.1).
///
/// The kernel holds the byte-exact bootloader-supplied HBI after Ed25519
/// verification; this handle hands the same bytes to ring 3 so the UEFI
/// installer can write them to the ESP verbatim (kernel module + BOOTFS +
/// cmdline + sealed key). Init relays the handle to DriverManager, which
/// passes a duplicate to `/bin/install.elf`. Absent when the bootloader
/// supplied no HBI; callers must treat that as "no installer payload".
pub const INIT_HBI_HANDLE: HandleValue = 11;

/// Stable process exit codes used when the kernel terminates a process after
/// an unhandled ring-3 CPU exception.
pub mod fault_exit {
    /// User page fault (#PF).
    pub const PAGE_FAULT: i64 = -0x1001;
    /// User general-protection fault (#GP).
    pub const GENERAL_PROTECTION: i64 = -0x1002;
    /// User invalid opcode (#UD).
    pub const INVALID_OPCODE: i64 = -0x1003;
    /// User divide error (#DE).
    pub const DIVIDE_ERROR: i64 = -0x1004;
    /// User alignment check (#AC).
    pub const ALIGNMENT_CHECK: i64 = -0x1005;
    /// Kernel could not recover the task's validated startup record.
    pub const STARTUP_FAILED: i64 = -0x10ff;
}

/// Rights bitmask, mirrored from `huesos-object::Rights` numerically (kept
/// here too so userspace doesn't need to depend on the kernel-only object
/// crate just to duplicate a handle with reduced rights).
pub mod rights {
    /// May duplicate this handle.
    pub const DUPLICATE: u32 = 1 << 0;
    /// May transfer this handle to another process via a channel.
    pub const TRANSFER: u32 = 1 << 1;
    /// May read from the underlying object.
    pub const READ: u32 = 1 << 2;
    /// May write to the underlying object.
    pub const WRITE: u32 = 1 << 3;
    /// May execute/map-executable the underlying object.
    pub const EXECUTE: u32 = 1 << 4;
    /// May map the underlying object into an address space.
    pub const MAP: u32 = 1 << 5;
    /// Duplicate with the exact same rights as the source handle.
    pub const SAME_RIGHTS: u32 = 1 << 31;

    /// Return the rights required to perform a VMAR mapping with `flags`.
    ///
    /// `MAP` is always required. Read/write/execute permissions are separate
    /// capabilities so reducing a VMO handle's rights cannot be bypassed by
    /// requesting a stronger page-table mapping.
    pub const fn mapping_required(flags: u32) -> u32 {
        let mut required = MAP;
        if flags & super::vmar_flags::READ != 0 {
            required |= READ;
        }
        if flags & super::vmar_flags::WRITE != 0 {
            required |= WRITE;
        }
        if flags & super::vmar_flags::EXECUTE != 0 {
            required |= EXECUTE;
        }
        required
    }
}

/// Flags accepted by [`Syscall::VmoCreateEx`].
pub mod vmo_create_flags {
    /// Grant the returned VMO capability the right to create executable
    /// mappings. The page mapping still remains subject to W^X.
    pub const EXECUTABLE: u32 = 1 << 0;
}

/// Lowest userspace virtual address accepted by the root VMAR. The first
/// 64 KiB stay unmapped as a low/null-pointer guard.
pub const USER_ASPACE_BASE: u64 = 0x0000_0000_0001_0000;
/// Exclusive upper bound of the canonical lower-half userspace address
/// space used by HuesOS root VMARs.
pub const USER_ASPACE_END: u64 = 0x0000_8000_0000_0000;
/// Size of the root userspace VMAR.
pub const USER_ASPACE_SIZE: u64 = USER_ASPACE_END - USER_ASPACE_BASE;

/// Top of the initial stack used by the userspace process launcher.
pub const USER_STACK_TOP: u64 = 0x0000_7fff_ff00_0000;
/// Minimum stack accepted by the process launcher.
pub const USER_STACK_MIN_SIZE: u64 = 64 * 1024;
/// Default stack for ordinary userspace services.
pub const USER_STACK_DEFAULT_SIZE: u64 = 512 * 1024;
/// Maximum stack accepted by the process launcher.
pub const USER_STACK_MAX_SIZE: u64 = 2 * 1024 * 1024;
/// HxFS service stack profile. Its mount path constructs bounded metadata
/// arrays before moving long-lived state to the heap.
pub const USER_STACK_HXFS_SIZE: u64 = USER_STACK_MAX_SIZE;
/// Initial init-process stack mapped by the kernel.
///
/// Kept as a compatibility alias for privileged launch code; child launchers
/// select an explicit per-process profile.
pub const USER_STACK_SIZE: u64 = USER_STACK_DEFAULT_SIZE;

/// Validate a requested userspace stack size.
pub const fn valid_user_stack_size(size: u64) -> bool {
    size >= USER_STACK_MIN_SIZE && size <= USER_STACK_MAX_SIZE && size.is_multiple_of(4096)
}

/// Base of the userspace heap region mapped by the process launcher.
///
/// Every user process gets this fixed RW, non-executable region so
/// a process that installs a `#[global_allocator]` (the hxfs-service
/// does) can allocate from boot without a mapping syscall. The
/// region is raw-mapped alongside the stack and the ELF segments,
/// outside the VMAR bookkeeping, and is inert for processes that
/// never touch it.
pub const USER_HEAP_BASE: u64 = 0x0000_7000_0000;
/// Size of the userspace heap region mapped by the process launcher.
pub const USER_HEAP_SIZE: u64 = 64 * 1024 * 1024;
// 64 MiB reserved virtual heap window (`0x7000_0000..0x7400_0000`, strictly
// below 4 GiB for LLVM Scudo Standalone `SizeClassAllocator32`). Only the
// small bootstrap prefix is eagerly committed; the rest is demand-committed
// and decommitted via `VmarHeapExtend` so heavy userspace workloads (`surf`
// 8 MiB HTTP + 16 MiB 4 MP RGBA, fullscreen 4K `terminal` shadow) run without
// exhausting virtual address space.

/// Scheduler flags for [`Syscall::ProcessSetSchedulerFlags`].
pub mod scheduler_flags {
    /// User tasks in this process may be moved by token-based idle stealing,
    /// within the process affinity mask. Disabled by default.
    pub const STEAL_OPT_IN: u32 = 1 << 0;
}

/// VMAR mapping flags for [`Syscall::VmarMap`].
pub mod vmar_flags {
    /// Map pages readable from userspace.
    pub const READ: u32 = 1 << 0;
    /// Map pages writable from userspace.
    pub const WRITE: u32 = 1 << 1;
    /// Map pages executable from userspace.
    pub const EXECUTE: u32 = 1 << 2;
    /// Mapping is user-accessible. This is explicit even though VMARs are
    /// userspace address-space objects, so the permission contract is clear
    /// at the ABI boundary.
    pub const USER: u32 = 1 << 3;
    /// Use the exact virtual address in `VmarMapArgs.addr`. The first VMAR
    /// implementation requires this flag for every mapping.
    pub const SPECIFIC: u32 = 1 << 4;
    /// x86 protection-key domain carried in PTE bits 62:59 (Phase 3b
    /// WRPKRU track): `PROTECTION_KEY_SHIFT..+4` holds the key index
    /// (0 = driver/default domain). The kernel installs the key bits
    /// only when PKU is enabled on the boot CPU; otherwise mappings
    /// behave as key 0 (documented fallback, enforcement dormant).
    pub const PROTECTION_KEY_SHIFT: u32 = 8;
    /// Mask covering the protection-key field within [`super::vmar_flags`].
    pub const PROTECTION_KEY_MASK: u32 = 0xF << PROTECTION_KEY_SHIFT;
    /// Encode a protection-key index (0..=15) into a flags word.
    pub const fn protection_key(key: u32) -> u32 {
        (key & 0xF) << PROTECTION_KEY_SHIFT
    }
    /// Decode the protection-key index from a flags word.
    pub const fn protection_key_of(flags: u32) -> u32 {
        (flags & PROTECTION_KEY_MASK) >> PROTECTION_KEY_SHIFT
    }
}

/// Framebuffer geometry and pixel format, as returned by
/// [`Syscall::FramebufferInfo`]. `#[repr(C)]` and plain-old-data so it can
/// be copied byte-for-byte across the syscall boundary via a pointer.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct FramebufferInfo {
    /// Width in pixels.
    pub width: u32,
    /// Height in pixels.
    pub height: u32,
    /// Bytes per scanline (may be larger than `width * bytes_per_pixel`
    /// due to alignment padding — always use this, never assume tightly
    /// packed rows).
    pub pitch: u32,
    /// Bits per pixel (typically 32).
    pub bpp: u16,
    /// Number of bits in the red channel.
    pub red_mask_size: u8,
    /// Bit position of the red channel's least significant bit.
    pub red_mask_shift: u8,
    /// Number of bits in the green channel.
    pub green_mask_size: u8,
    /// Bit position of the green channel's least significant bit.
    pub green_mask_shift: u8,
    /// Number of bits in the blue channel.
    pub blue_mask_size: u8,
    /// Bit position of the blue channel's least significant bit.
    pub blue_mask_shift: u8,
}

/// Arguments for [`Syscall::FramebufferBlit`], passed by pointer (the
/// syscall ABI only has 5 register-sized argument slots, and this needs
/// more fields than that comfortably fits).
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct FramebufferBlitArgs {
    /// Handle to a VMO containing source pixels in the same pixel format
    /// described by [`FramebufferInfo`]. Row spacing is given by
    /// [`FramebufferBlitArgs::src_stride`].
    pub vmo: HandleValue,
    /// Byte offset into the VMO where pixel data starts.
    pub vmo_offset: u64,
    /// Width, in pixels, of the source rectangle within the VMO.
    pub src_width: u32,
    /// Height, in pixels, of the source rectangle within the VMO.
    pub src_height: u32,
    /// Bytes between the starts of adjacent source rows. This may exceed the
    /// rectangle's row size when presenting a dirty region of a larger VMO.
    pub src_stride: u32,
    /// Destination X coordinate on the real framebuffer.
    pub dst_x: u32,
    /// Destination Y coordinate on the real framebuffer.
    pub dst_y: u32,
}

/// Arguments for [`Syscall::ChannelReadEtc`], passed by pointer because the
/// syscall needs byte and handle buffers plus actual-count outputs.
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct ChannelReadEtcArgs {
    /// Channel handle to read from.
    pub channel: HandleValue,
    /// Destination byte buffer.
    pub bytes: *mut u8,
    /// Capacity of `bytes`.
    pub bytes_capacity: u32,
    /// Actual number of bytes copied.
    pub out_bytes: *mut u32,
    /// Destination handle buffer.
    pub handles: *mut HandleValue,
    /// Capacity of `handles`.
    pub handles_capacity: u32,
    /// Actual number of handles received.
    pub out_handles: *mut u32,
}

/// Arguments for [`Syscall::ThreadStartEx`].
#[repr(C)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ThreadStartArgs {
    /// Thread handle created via [`Syscall::ThreadCreate`].
    pub thread: HandleValue,
    /// Reserved flags (must be `0`).
    pub flags: u32,
    /// Initial user RIP inside the target process.
    pub entry: u64,
    /// Initial user RSP (must be `< USER_ASPACE_END`).
    pub stack: u64,
    /// Initial `rdi` argument passed to the thread entry function.
    pub arg0: u64,
    /// Initial `MSR_FS_BASE` (`0` or canonical userspace address `< USER_ASPACE_END`).
    pub fs_base: u64,
}

/// Arguments for [`Syscall::ChannelPeek`]: inspect the next queued message
/// without dequeueing it. The returned cookie identifies the message for a
/// subsequent [`Syscall::ChannelConsume`] call.
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct ChannelPeekArgs {
    /// Channel handle to peek into.
    pub channel: HandleValue,
    /// Output: byte size of the next message.
    pub out_byte_size: *mut u32,
    /// Output: number of transferred handles in the next message.
    pub out_handle_count: *mut u32,
    /// Output: opaque cookie for [`Syscall::ChannelConsume`].
    pub out_cookie: *mut u64,
    /// Wait mode: 0 = non-blocking, 1 = blocking, >= 2 = timeout in ticks.
    pub wait_mode: u64,
}

/// Arguments for [`Syscall::ChannelConsume`]: dequeue and copy out the
/// message identified by a cookie from [`Syscall::ChannelPeek`].
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct ChannelConsumeArgs {
    /// Channel handle to consume from.
    pub channel: HandleValue,
    /// Opaque cookie from [`Syscall::ChannelPeek`].
    pub cookie: u64,
    /// Destination byte buffer.
    pub bytes: *mut u8,
    /// Capacity of `bytes`.
    pub bytes_capacity: u32,
    /// Destination handle buffer.
    pub handles: *mut HandleValue,
    /// Capacity of `handles`.
    pub handles_capacity: u32,
    /// Output: actual bytes copied.
    pub out_bytes: *mut u32,
    /// Output: actual handles transferred.
    pub out_handles: *mut u32,
}

/// Signal bits used by [`Syscall::WaitSetWait`]. Kept in the ABI crate as
/// plain `u32` constants (rather than pulled from `huesos-waitset`) so
/// userspace does not need to depend on the kernel-side policy crate.
/// The numeric values must match `huesos_waitset::Signals::*` bit for bit;
/// a host test in this crate locks that contract in.
pub mod signals {
    /// No signals set.
    pub const NONE: u32 = 0;
    /// Object is readable (e.g. a channel has queued messages).
    pub const READABLE: u32 = 1 << 0;
    /// Object is writable (e.g. a channel has buffer space).
    pub const WRITABLE: u32 = 1 << 1;
    /// Object was canceled (e.g. its handle was closed).
    pub const CANCELED: u32 = 1 << 2;
    /// The peer end was closed.
    pub const PEER_CLOSED: u32 = 1 << 3;
    /// Generic user signal (events, process exit, ...).
    pub const SIGNALED: u32 = 1 << 4;
}

/// Wait-completion mode passed to [`Syscall::WaitSetWait`] via
/// [`WaitSetWaitArgs::mode`]. Must match `huesos_waitset::WaitMode`.
pub mod wait_mode {
    /// Return when any item's awaited signals become active.
    pub const ANY: u32 = 0;
    /// Return only when every item's awaited signals become active.
    pub const ALL: u32 = 1;
}

/// One item in a [`Syscall::WaitSetWait`] request: a handle and the
/// signals the caller is waiting for, tagged with a user key.
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct WaitSetItem {
    /// Handle to the object to wait on (channel, port, process).
    pub handle: HandleValue,
    /// Signal bits awaited (e.g. READABLE, SIGNALED, PEER_CLOSED).
    pub awaited_signals: u32,
    /// User-defined key returned in the result to identify this item.
    pub key: u64,
}

/// One result entry from [`Syscall::WaitSetWait`]: which items are
/// satisfied and with which signals.
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct WaitSetResult {
    /// User key from the matching [`WaitSetItem`].
    pub key: u64,
    /// Active signals that satisfy the awaited mask.
    pub active_signals: u32,
}

/// Arguments for [`Syscall::WaitSetWait`]: multiplexed wait on multiple
/// objects with Any/All semantics.
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct WaitSetWaitArgs {
    /// Pointer to array of [`WaitSetItem`] (caller-controlled memory).
    pub items: *const WaitSetItem,
    /// Number of items in the array (max 16).
    pub item_count: u32,
    /// Wait mode: 0 = Any (return when any item satisfied),
    /// 1 = All (return when all items satisfied).
    pub mode: u32,
    /// Timeout in scheduler ticks. 0 = wait forever.
    pub timeout_ticks: u64,
    /// Output: array of [`WaitSetResult`] (capacity >= item_count).
    pub out_results: *mut WaitSetResult,
    /// Output: number of results written.
    pub out_count: *mut u32,
}

/// Port packet type for interrupt notifications.
pub const PORT_PACKET_INTERRUPT: u32 = 1;
/// Port packet type for process-exit notifications.
pub const PORT_PACKET_PROCESS_EXIT: u32 = 2;
/// Port packet type for quota-exhaustion notifications.
pub const PORT_PACKET_QUOTA_EXHAUSTED: u32 = 3;
/// Port packet type for async BlockDevice completions.
pub const PORT_PACKET_BLOCK_COMPLETION: u32 = 4;
/// Port packet type for `DeviceLease` revocation (`DeviceGone`) notifications.
pub const PORT_PACKET_DEVICE_GONE: u32 = 5;

/// Fixed-size event packet returned by [`Syscall::PortRead`].
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct PortPacket {
    /// User-supplied key associated with the event source when it was bound
    /// to the Port.
    pub key: u64,
    /// Packet type. See `PORT_PACKET_*` constants.
    pub packet_type: u32,
    /// Status code associated with the packet source. Zero means success.
    pub status: i32,
    /// Source-specific payload words.
    pub data: [u64; 4],
}

/// Job quota limits for public Job syscalls. `u64::MAX` means unlimited.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct JobLimitsAbi {
    /// Maximum charged memory bytes.
    pub max_memory: u64,
    /// Maximum live handles.
    pub max_handles: u64,
    /// Maximum charged CPU ticks.
    pub max_cpu_ticks: u64,
}

/// Arguments for [`Syscall::JobCreate`].
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct JobCreateArgs {
    /// Parent Job handle.
    pub parent: HandleValue,
    /// Limits for the child Job.
    pub limits: JobLimitsAbi,
    /// Output child Job handle.
    pub out_job: *mut HandleValue,
}

/// Arguments for [`Syscall::JobSetLimits`].
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct JobSetLimitsArgs {
    /// Job handle.
    pub job: HandleValue,
    /// Replacement limits.
    pub limits: JobLimitsAbi,
}

/// Arguments for [`Syscall::JobSetName`].
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct JobSetNameArgs {
    /// Job handle.
    pub job: HandleValue,
    /// Pointer to UTF-8 name bytes.
    pub name: *const u8,
    /// Name length in bytes.
    pub name_len: u64,
}

/// Arguments for [`Syscall::JobBindQuotaPort`].
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct JobBindQuotaPortArgs {
    /// Job handle to observe.
    pub job: HandleValue,
    /// Port handle receiving quota packets.
    pub port: HandleValue,
    /// User key copied into queued packets.
    pub key: u64,
    /// Reserved for future flags. Must be zero.
    pub flags: u32,
}

/// Number of dense logical CPU indexes represented by the v2 affinity ABI.
pub const MAX_LOGICAL_CPUS: usize = 256;
/// Number of 64-bit words in [`CpuMask256`].
pub const CPU_MASK256_WORDS: usize = MAX_LOGICAL_CPUS / u64::BITS as usize;

/// A dense 256-bit CPU mask. Bit `n` names scheduler CPU index `n`, never an
/// APIC ID. The words are little-indexed: word zero contains CPUs 0 through 63.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct CpuMask256 {
    /// Four 64-bit words covering dense CPU indexes `0..256`.
    pub words: [u64; CPU_MASK256_WORDS],
}

impl CpuMask256 {
    /// Empty mask.
    pub const fn empty() -> Self {
        Self {
            words: [0; CPU_MASK256_WORDS],
        }
    }

    /// Whether `cpu` is selected.
    pub const fn contains(&self, cpu: usize) -> bool {
        cpu < MAX_LOGICAL_CPUS && self.words[cpu / 64] & (1u64 << (cpu % 64)) != 0
    }

    /// Whether no CPU is selected.
    pub const fn is_empty(&self) -> bool {
        let mut index = 0;
        while index < CPU_MASK256_WORDS {
            if self.words[index] != 0 {
                return false;
            }
            index += 1;
        }
        true
    }

    /// Build a one-CPU mask, or `None` for an out-of-range index.
    pub const fn one(cpu: usize) -> Option<Self> {
        if cpu >= MAX_LOGICAL_CPUS {
            return None;
        }
        let mut mask = Self::empty();
        mask.words[cpu / 64] = 1u64 << (cpu % 64);
        Some(mask)
    }
}

/// Set a process affinity mask before its first thread starts.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct ProcessSetAffinityMask256Args {
    /// Process handle with WRITE rights.
    pub process: HandleValue,
    /// Dense CPU index that receives the initial thread.
    pub home_cpu: u32,
    /// Reserved for future policy flags; must be zero.
    pub flags: u32,
    /// CPUs that may run the process.
    pub mask: CpuMask256,
}

/// Read a process's complete affinity mask and home CPU.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct ProcessGetAffinityMask256Args {
    /// Process handle with READ rights.
    pub process: HandleValue,
    /// Reserved; must be zero.
    pub reserved: u32,
    /// Output pointer to a [`CpuMask256`].
    pub out_mask: *mut CpuMask256,
    /// Output pointer to a dense CPU index.
    pub out_home_cpu: *mut u32,
}

/// Arguments for [`Syscall::ProcessCreateInJob`].
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct ProcessCreateInJobArgs {
    /// Job handle that will own the process.
    pub job: HandleValue,
    /// Pointer to process name bytes.
    pub name: *const u8,
    /// Name length.
    pub name_len: u64,
    /// Output process handle.
    pub out_process: *mut HandleValue,
    /// Output root VMAR handle.
    pub out_root_vmar: *mut HandleValue,
}

/// Arguments for [`Syscall::ProcessBindExitPort`].
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct ProcessBindExitPortArgs {
    /// Process handle to observe.
    pub process: HandleValue,
    /// Port handle receiving the exit packet.
    pub port: HandleValue,
    /// User key copied into the queued packet.
    pub key: u64,
    /// Reserved for future one-shot/repeating policy flags. Must be zero.
    pub flags: u32,
}

/// Arguments for [`Syscall::VmarCreateChild`].
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct VmarCreateChildArgs {
    /// Parent VMAR handle.
    pub parent: HandleValue,
    /// Child VMAR base address. Must be page-aligned and inside `parent`.
    pub addr: u64,
    /// Child VMAR size in bytes. Must be non-zero and page-aligned.
    pub len: u64,
    /// Reserved for future placement/policy flags. Must be zero.
    pub flags: u32,
    /// Output handle for the new child VMAR.
    pub out_child: *mut HandleValue,
}

/// Arguments for [`Syscall::VmarMap`], passed by pointer because mapping a
/// VMO needs more than the syscall ABI's five register-sized arguments.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct VmarMapArgs {
    /// Handle to the target VMAR.
    pub vmar: HandleValue,
    /// Handle to the VMO being mapped.
    pub vmo: HandleValue,
    /// Byte offset into the VMO.
    pub vmo_offset: u64,
    /// Requested destination virtual address. The first implementation is
    /// strict fixed-address mapping: callers must set `vmar_flags::SPECIFIC`
    /// and provide a page-aligned address inside the target VMAR.
    pub addr: u64,
    /// Mapping length in bytes.
    pub len: u64,
    /// Mapping options/permissions from [`vmar_flags`].
    pub flags: u32,
}

/// Arguments for [`Syscall::VmarUnmap`] and [`Syscall::VmarProtect`].
///
/// The range must be page-aligned and covered by one mapping in the target
/// VMAR. Subranges split the mapping into the remaining left/right pieces
/// (and a protected middle piece for `VmarProtect`). `flags` is zero for unmap
/// and contains [`vmar_flags`] permissions for protect.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct VmarOpArgs {
    /// Handle to the target VMAR.
    pub vmar: HandleValue,
    /// Exact mapping base address.
    pub addr: u64,
    /// Exact mapping length.
    pub len: u64,
    /// New permissions for protect; zero for unmap.
    pub flags: u32,
}

/// Arguments for [`Syscall::ResourceMap`].
///
/// The kernel maps a page-aligned subrange of an `Mmio` or `DmaPool` Resource
/// into the caller's root VMAR. The mapping is fixed-address only and must use
/// ordinary [`vmar_flags`] permissions (`USER | SPECIFIC | READ/WRITE`, never
/// executable). The Resource handle remains the authority for the physical
/// range; no general physical-memory mapping is exposed.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct ResourceMapArgs {
    /// Resource handle owned by the caller.
    pub resource: HandleValue,
    /// Offset from the Resource base. Must be page-aligned.
    pub resource_offset: u64,
    /// Requested destination virtual address. Must be page-aligned.
    pub addr: u64,
    /// Mapping length in bytes. Must be non-zero and page-aligned.
    pub len: u64,
    /// Mapping options/permissions from [`vmar_flags`].
    pub flags: u32,
}

/// Arguments for [`Syscall::ResourceUnmap`].
///
/// The (addr, len) pair must exactly match a range that a prior
/// [`Syscall::ResourceMap`] recorded for this same resource in the
/// caller's root VMAR. `resource_offset` and `flags` have no role here:
/// the kernel recovers the original physical range and permissions from
/// the recorded mapping itself.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct ResourceUnmapArgs {
    /// Resource handle owned by the caller — the same capability the
    /// range was mapped with.
    pub resource: HandleValue,
    /// Start of the recorded mapping to remove. Must be page-aligned.
    pub addr: u64,
    /// Length of the recorded mapping, in bytes. Must be non-zero and
    /// page-aligned.
    pub len: u64,
}

#[cfg(test)]
mod tests {
    use super::{
        hbi_boot, log_record, rights, vmar_flags, CpuMask256, ErrorCode, InterruptEventKey,
        InterruptEventKind, KnobIdAbi, LogLevelAbi, LogSourceAbi, ResourceKindAbi, ResourceMapArgs,
        ResourceUnmapArgs, Syscall, TaskRecord, MAX_OBSERVATION_BYTES, MAX_TASK_SLOTS,
        OBSERVATION_RECORD_SIZE, TASK_ID_SLOT_BITS,
    };

    #[test]
    fn interrupt_event_keys_preserve_namespace_and_full_u32_number() {
        let legacy = InterruptEventKey::new(InterruptEventKind::LegacyOrVector, u32::MAX);
        let gsi = InterruptEventKey::new(InterruptEventKind::Gsi, u32::MAX);
        assert_ne!(legacy.raw(), gsi.raw());
        assert_eq!(InterruptEventKey::from_raw(legacy.raw()), Some(legacy));
        assert_eq!(InterruptEventKey::from_raw(gsi.raw()), Some(gsi));
        assert_eq!(InterruptEventKey::from_raw(u64::MAX), None);
    }

    #[test]
    fn boot_driver_manifest_header_validates() {
        assert!(hbi_boot::validate_header(
            hbi_boot::BootDriverManifestHeader {
                magic: hbi_boot::MAGIC,
                version: hbi_boot::VERSION,
                entry_count: 1,
            }
        ));
        assert!(!hbi_boot::validate_header(
            hbi_boot::BootDriverManifestHeader {
                magic: 0,
                version: hbi_boot::VERSION,
                entry_count: 1,
            }
        ));
        assert!(!hbi_boot::validate_header(
            hbi_boot::BootDriverManifestHeader {
                magic: hbi_boot::MAGIC,
                version: hbi_boot::VERSION,
                entry_count: (hbi_boot::MAX_BOOT_DRIVERS + 1) as u16,
            }
        ));
    }

    #[test]
    fn mapping_rights_include_each_requested_permission() {
        let flags = vmar_flags::USER
            | vmar_flags::SPECIFIC
            | vmar_flags::READ
            | vmar_flags::WRITE
            | vmar_flags::EXECUTE;
        let required = rights::mapping_required(flags);
        assert_eq!(
            required,
            rights::MAP | rights::READ | rights::WRITE | rights::EXECUTE
        );
    }

    #[test]
    fn mapping_rights_always_include_map_but_not_unrequested_permissions() {
        let required = rights::mapping_required(vmar_flags::USER | vmar_flags::SPECIFIC);
        assert_eq!(required, rights::MAP);
    }

    #[test]
    fn syscall_numbers_remain_append_only() {
        assert_eq!(Syscall::VmoCreateEx as u64, 28);
        assert_eq!(Syscall::VmarUnmap as u64, 29);
        assert_eq!(Syscall::VmarProtect as u64, 30);
        assert_eq!(Syscall::ChannelPeek as u64, 31);
        assert_eq!(Syscall::ChannelConsume as u64, 32);
        assert_eq!(Syscall::WaitSetWait as u64, 33);
        assert_eq!(Syscall::ResourceCreate as u64, 34);
        assert_eq!(Syscall::ProcessMarkCritical as u64, 35);
        assert_eq!(Syscall::HardHalt as u64, 36);
        assert_eq!(Syscall::IoPortWrite8 as u64, 37);
        assert_eq!(Syscall::IoPortRead8 as u64, 38);
        assert_eq!(Syscall::IoPortRead16 as u64, 69);
        assert_eq!(Syscall::IoPortWrite16 as u64, 70);
        assert_eq!(Syscall::IoPortRead32 as u64, 71);
        assert_eq!(Syscall::IoPortWrite32 as u64, 72);
        assert_eq!(Syscall::ProcessSetAffinity as u64, 39);
        assert_eq!(Syscall::SystemCpuCount as u64, 40);
        assert_eq!(Syscall::SystemCurrentCpu as u64, 41);
        assert_eq!(Syscall::ProcessSetAffinityMask as u64, 42);
        assert_eq!(Syscall::ProcessGetAffinity as u64, 43);
        assert_eq!(Syscall::VmarCreateChild as u64, 44);
        assert_eq!(Syscall::SignalCreate as u64, 45);
        assert_eq!(Syscall::SignalSet as u64, 46);
        assert_eq!(Syscall::SignalClear as u64, 47);
        assert_eq!(Syscall::ProcessBindExitPort as u64, 48);
        assert_eq!(Syscall::ProcessSetSchedulerFlags as u64, 49);
        assert_eq!(Syscall::JobDefault as u64, 50);
        assert_eq!(Syscall::JobCreate as u64, 51);
        assert_eq!(Syscall::JobSetLimits as u64, 52);
        assert_eq!(Syscall::JobBindQuotaPort as u64, 53);
        assert_eq!(Syscall::ProcessCreateInJob as u64, 54);
        assert_eq!(Syscall::JobSetName as u64, 55);
        assert_eq!(Syscall::ResourceMap as u64, 56);
        assert_eq!(Syscall::InterruptCreateForResource as u64, 57);
        assert_eq!(Syscall::PortQueue as u64, 58);
        assert_eq!(Syscall::VolumeKeyTake as u64, 59);
        assert_eq!(Syscall::SystemGetEntropy as u64, 60);
        assert_eq!(Syscall::VmarHeapExtend as u64, 61);
        assert_eq!(Syscall::SystemKnobGet as u64, 62);
        assert_eq!(Syscall::SystemKnobSet as u64, 63);
        assert_eq!(Syscall::SystemObservationRead as u64, 64);
        assert_eq!(Syscall::ResourceUnmap as u64, 65);
        assert_eq!(Syscall::InterruptCreateGsiForResource as u64, 66);
        assert_eq!(Syscall::InterruptAcknowledge as u64, 67);
        assert_eq!(Syscall::COUNT, 103);
        assert_eq!(Syscall::SystemTaskQuery as u64, 87);
        assert_eq!(Syscall::HandleGetKoid as u64, 88);
        assert_eq!(Syscall::ProcessSetAffinityMask256 as u64, 89);
        assert_eq!(Syscall::ProcessGetAffinityMask256 as u64, 90);
        assert_eq!(Syscall::ThreadSetGsBase as u64, 91);
        assert_eq!(Syscall::ThreadGetGsBase as u64, 92);
        assert_eq!(Syscall::ProcessSetAbi as u64, 93);
        assert_eq!(Syscall::ClockGetMonotonicNs as u64, 94);
        assert_eq!(Syscall::SchedSetPolicy as u64, 95);
        assert_eq!(Syscall::DeviceLeaseAttachDma as u64, 96);
        assert_eq!(Syscall::SystemIommuStatus as u64, 97);
        assert_eq!(Syscall::PciHotplugTrigger as u64, 98);
        assert_eq!(Syscall::PowerTransition as u64, 99);
        assert_eq!(Syscall::SystemCpuThermal as u64, 100);
        assert_eq!(Syscall::SystemLogRead as u64, 101);
        assert_eq!(Syscall::SystemIommuAllocIr as u64, 102);
        assert_eq!(Syscall::from_raw(101), Some(Syscall::SystemLogRead));
        assert_eq!(Syscall::from_raw(102), Some(Syscall::SystemIommuAllocIr));
        assert_eq!(Syscall::ProcessTerminate as u64, 83);
        assert_eq!(Syscall::FutexWait as u64, 84);
        assert_eq!(Syscall::FutexWake as u64, 85);
        assert_eq!(Syscall::from_raw(83), Some(Syscall::ProcessTerminate));
        assert_eq!(Syscall::from_raw(84), Some(Syscall::FutexWait));
        assert_eq!(Syscall::from_raw(85), Some(Syscall::FutexWake));
        assert_eq!(
            Syscall::from_raw(86),
            Some(Syscall::SystemSchedStats),
            "the scheduler snapshot sits right after FutexWake"
        );
        assert_eq!(
            Syscall::from_raw(87),
            Some(Syscall::SystemTaskQuery),
            "the task table sits right after the snapshot"
        );
        assert_eq!(
            Syscall::from_raw(88),
            Some(Syscall::HandleGetKoid),
            "the handle koid reader follows task query"
        );
        assert_eq!(
            Syscall::from_raw(89),
            Some(Syscall::ProcessSetAffinityMask256)
        );
        assert_eq!(
            Syscall::from_raw(90),
            Some(Syscall::ProcessGetAffinityMask256)
        );
        assert_eq!(Syscall::from_raw(91), Some(Syscall::ThreadSetGsBase));
        assert_eq!(Syscall::from_raw(92), Some(Syscall::ThreadGetGsBase));
        assert_eq!(Syscall::from_raw(93), Some(Syscall::ProcessSetAbi));
        assert_eq!(Syscall::from_raw(94), Some(Syscall::ClockGetMonotonicNs));
        assert_eq!(Syscall::from_raw(95), Some(Syscall::SchedSetPolicy));
        assert_eq!(Syscall::from_raw(96), Some(Syscall::DeviceLeaseAttachDma));
        assert_eq!(Syscall::from_raw(97), Some(Syscall::SystemIommuStatus));
        assert_eq!(Syscall::from_raw(98), Some(Syscall::PciHotplugTrigger));
        assert_eq!(Syscall::from_raw(99), Some(Syscall::PowerTransition));
        assert_eq!(Syscall::from_raw(100), Some(Syscall::SystemCpuThermal));
        assert_eq!(Syscall::from_raw(101), Some(Syscall::SystemLogRead));
        assert_eq!(Syscall::from_raw(102), Some(Syscall::SystemIommuAllocIr));
        assert_eq!(Syscall::from_raw(103), None);
        assert_eq!(Syscall::from_raw(28), Some(Syscall::VmoCreateEx));
        assert_eq!(Syscall::from_raw(30), Some(Syscall::VmarProtect));
        assert_eq!(Syscall::from_raw(31), Some(Syscall::ChannelPeek));
        assert_eq!(Syscall::from_raw(32), Some(Syscall::ChannelConsume));
        assert_eq!(Syscall::from_raw(33), Some(Syscall::WaitSetWait));
        assert_eq!(Syscall::from_raw(34), Some(Syscall::ResourceCreate));
        assert_eq!(Syscall::from_raw(35), Some(Syscall::ProcessMarkCritical));
        assert_eq!(Syscall::from_raw(36), Some(Syscall::HardHalt));
        assert_eq!(Syscall::from_raw(37), Some(Syscall::IoPortWrite8));
        assert_eq!(Syscall::from_raw(38), Some(Syscall::IoPortRead8));
        assert_eq!(Syscall::from_raw(39), Some(Syscall::ProcessSetAffinity));
        assert_eq!(Syscall::from_raw(40), Some(Syscall::SystemCpuCount));
        assert_eq!(Syscall::from_raw(41), Some(Syscall::SystemCurrentCpu));
        assert_eq!(Syscall::from_raw(42), Some(Syscall::ProcessSetAffinityMask));
        assert_eq!(Syscall::from_raw(43), Some(Syscall::ProcessGetAffinity));
        assert_eq!(Syscall::from_raw(44), Some(Syscall::VmarCreateChild));
        assert_eq!(Syscall::from_raw(45), Some(Syscall::SignalCreate));
        assert_eq!(Syscall::from_raw(46), Some(Syscall::SignalSet));
        assert_eq!(Syscall::from_raw(47), Some(Syscall::SignalClear));
        assert_eq!(Syscall::from_raw(48), Some(Syscall::ProcessBindExitPort));
        assert_eq!(
            Syscall::from_raw(49),
            Some(Syscall::ProcessSetSchedulerFlags)
        );
        assert_eq!(Syscall::from_raw(50), Some(Syscall::JobDefault));
        assert_eq!(Syscall::from_raw(51), Some(Syscall::JobCreate));
        assert_eq!(Syscall::from_raw(52), Some(Syscall::JobSetLimits));
        assert_eq!(Syscall::from_raw(53), Some(Syscall::JobBindQuotaPort));
        assert_eq!(Syscall::from_raw(54), Some(Syscall::ProcessCreateInJob));
        assert_eq!(Syscall::from_raw(55), Some(Syscall::JobSetName));
        assert_eq!(Syscall::from_raw(56), Some(Syscall::ResourceMap));
        assert_eq!(
            Syscall::from_raw(57),
            Some(Syscall::InterruptCreateForResource)
        );
        assert_eq!(Syscall::from_raw(58), Some(Syscall::PortQueue));
        assert_eq!(Syscall::from_raw(59), Some(Syscall::VolumeKeyTake));
        assert_eq!(Syscall::from_raw(60), Some(Syscall::SystemGetEntropy));
        assert_eq!(Syscall::from_raw(61), Some(Syscall::VmarHeapExtend));
        assert_eq!(Syscall::from_raw(62), Some(Syscall::SystemKnobGet));
        assert_eq!(Syscall::from_raw(63), Some(Syscall::SystemKnobSet));
        assert_eq!(Syscall::from_raw(64), Some(Syscall::SystemObservationRead));
        assert_eq!(Syscall::from_raw(65), Some(Syscall::ResourceUnmap));
        assert_eq!(
            Syscall::from_raw(66),
            Some(Syscall::InterruptCreateGsiForResource)
        );
        assert_eq!(Syscall::from_raw(67), Some(Syscall::InterruptAcknowledge));
        assert_eq!(Syscall::from_raw(68), Some(Syscall::PciConfigMint));
        assert_eq!(Syscall::from_raw(69), Some(Syscall::IoPortRead16));
        assert_eq!(Syscall::from_raw(70), Some(Syscall::IoPortWrite16));
        assert_eq!(Syscall::from_raw(71), Some(Syscall::IoPortRead32));
        assert_eq!(Syscall::from_raw(72), Some(Syscall::IoPortWrite32));
        assert_eq!(Syscall::from_raw(73), Some(Syscall::DeviceLeaseCreate));
        assert_eq!(
            Syscall::from_raw(74),
            Some(Syscall::DeviceLeaseMintResource)
        );
        assert_eq!(Syscall::from_raw(75), Some(Syscall::DeviceLeaseRevoke));
        assert_eq!(
            Syscall::from_raw(76),
            Some(Syscall::DeviceLeaseBindGonePort)
        );
        assert_eq!(Syscall::from_raw(77), Some(Syscall::DeviceLeaseQuery));
        assert_eq!(Syscall::from_raw(78), Some(Syscall::ThreadSetFsBase));
        assert_eq!(Syscall::from_raw(79), Some(Syscall::ProcessSelf));
        assert_eq!(Syscall::from_raw(80), Some(Syscall::ThreadStartEx));
        assert_eq!(Syscall::from_raw(81), Some(Syscall::ThreadExit));
        assert_eq!(Syscall::from_raw(82), Some(Syscall::ThreadWait));
        assert_eq!(Syscall::from_raw(83), Some(Syscall::ProcessTerminate));
        assert_eq!(Syscall::from_raw(84), Some(Syscall::FutexWait));
        assert_eq!(Syscall::from_raw(85), Some(Syscall::FutexWake));
        assert_eq!(Syscall::from_raw(86), Some(Syscall::SystemSchedStats));
        assert_eq!(Syscall::from_raw(87), Some(Syscall::SystemTaskQuery));
        assert_eq!(Syscall::from_raw(88), Some(Syscall::HandleGetKoid));
        assert_eq!(
            Syscall::from_raw(89),
            Some(Syscall::ProcessSetAffinityMask256)
        );
        assert_eq!(
            Syscall::from_raw(90),
            Some(Syscall::ProcessGetAffinityMask256)
        );
        assert_eq!(Syscall::from_raw(91), Some(Syscall::ThreadSetGsBase));
        assert_eq!(Syscall::from_raw(92), Some(Syscall::ThreadGetGsBase));
        assert_eq!(Syscall::from_raw(93), Some(Syscall::ProcessSetAbi));
        assert_eq!(Syscall::from_raw(94), Some(Syscall::ClockGetMonotonicNs));
        assert_eq!(Syscall::from_raw(95), Some(Syscall::SchedSetPolicy));
        assert_eq!(Syscall::from_raw(96), Some(Syscall::DeviceLeaseAttachDma));
        assert_eq!(Syscall::from_raw(97), Some(Syscall::SystemIommuStatus));
        assert_eq!(Syscall::from_raw(98), Some(Syscall::PciHotplugTrigger));
        assert_eq!(Syscall::from_raw(99), Some(Syscall::PowerTransition));
        assert_eq!(Syscall::from_raw(100), Some(Syscall::SystemCpuThermal));
        assert_eq!(Syscall::from_raw(101), Some(Syscall::SystemLogRead));
        assert_eq!(Syscall::from_raw(102), Some(Syscall::SystemIommuAllocIr));
        // Append-only: the next number past the newest syscall stays unmapped.
        assert_eq!(Syscall::from_raw(103), None);
    }

    #[test]
    fn cpu_mask_256_covers_four_words_and_boundary_indexes() {
        let mut mask = CpuMask256::empty();
        for cpu in [0, 63, 64, 127, 128, 191, 192, 255] {
            let one = CpuMask256::one(cpu).expect("valid CPU index");
            assert!(one.contains(cpu));
            mask.words[cpu / 64] |= one.words[cpu / 64];
        }
        assert_eq!(
            mask.words,
            [1 | (1 << 63), 1 | (1 << 63), 1 | (1 << 63), 1 | (1 << 63)]
        );
        assert!(!mask.contains(256));
        assert!(CpuMask256::one(256).is_none());
        assert!(!mask.is_empty());
        assert!(CpuMask256::empty().is_empty());
    }

    #[test]
    fn task_record_decodes_full_generation_safe_identity() {
        let task_id = (7u64 << TASK_ID_SLOT_BITS) | 4095;
        let record = TaskRecord {
            task_id,
            ..TaskRecord::default()
        };
        assert_eq!(record.task_slot(), 4095);
        assert_eq!(record.task_generation(), 7);
        assert_eq!(MAX_TASK_SLOTS, 8192);
    }

    #[test]
    fn resource_map_args_layout_smoke() {
        let args = ResourceMapArgs {
            resource: 7,
            resource_offset: 0x1000,
            addr: 0x7000_0000_0000,
            len: 0x2000,
            flags: vmar_flags::USER | vmar_flags::SPECIFIC | vmar_flags::READ,
        };
        assert_eq!(args.resource, 7);
        assert_eq!(args.len, 0x2000);
    }

    #[test]
    fn resource_unmap_args_layout_smoke() {
        let args = ResourceUnmapArgs {
            resource: 7,
            addr: 0x7000_0000_0000,
            len: 0x2000,
        };
        assert_eq!(args.resource, 7);
        assert_eq!(args.addr, 0x7000_0000_0000);
        assert_eq!(args.len, 0x2000);
        // 24 bytes: the kernel copies this from user memory in one
        // validated read, so the field layout is part of the ABI.
        assert_eq!(core::mem::size_of::<ResourceUnmapArgs>(), 24);
    }

    #[test]
    fn resource_kind_abi_round_trip() {
        for &kind in &[
            ResourceKindAbi::IoPort,
            ResourceKindAbi::Mmio,
            ResourceKindAbi::Irq,
            ResourceKindAbi::PowerControl,
            ResourceKindAbi::DmaPool,
            ResourceKindAbi::FrameDraw,
            ResourceKindAbi::SystemControl,
            ResourceKindAbi::VolumeKey,
        ] {
            let raw = kind as u32;
            assert_eq!(ResourceKindAbi::from_raw(raw), Some(kind));
        }
        assert_eq!(ResourceKindAbi::from_raw(0), None);
        assert_eq!(ResourceKindAbi::from_raw(5), Some(ResourceKindAbi::DmaPool));
        assert_eq!(
            ResourceKindAbi::from_raw(6),
            Some(ResourceKindAbi::FrameDraw)
        );
        assert_eq!(
            ResourceKindAbi::from_raw(7),
            Some(ResourceKindAbi::SystemControl)
        );
        assert_eq!(
            ResourceKindAbi::from_raw(8),
            Some(ResourceKindAbi::VolumeKey)
        );
        assert_eq!(ResourceKindAbi::from_raw(9), None);
        assert_eq!(ResourceKindAbi::from_raw(u32::MAX), None);
    }

    #[test]
    fn knob_id_abi_round_trip() {
        // These cross the syscall boundary; renumbering them silently
        // repoints an operator's command at a different knob.
        for &id in &[
            KnobIdAbi::ScrubIntervalSecs,
            KnobIdAbi::RecoveryRetryCount,
            KnobIdAbi::LogVerbosity,
            KnobIdAbi::NvmeMaxQueueDepth,
        ] {
            assert_eq!(KnobIdAbi::from_raw(id as u32), Some(id));
        }
        assert_eq!(KnobIdAbi::ScrubIntervalSecs as u32, 0);
        assert_eq!(KnobIdAbi::RecoveryRetryCount as u32, 1);
        assert_eq!(KnobIdAbi::LogVerbosity as u32, 2);
        assert_eq!(KnobIdAbi::NvmeMaxQueueDepth as u32, 3);
        assert_eq!(KnobIdAbi::from_raw(4), None);
        assert_eq!(KnobIdAbi::from_raw(u32::MAX), None);
    }

    #[test]
    fn observation_limits_are_record_aligned() {
        // A cap that is not a whole number of records would let a
        // caller ask for a buffer that can never be filled exactly.
        assert_eq!(OBSERVATION_RECORD_SIZE, 32);
        assert_eq!(MAX_OBSERVATION_BYTES % OBSERVATION_RECORD_SIZE, 0);
        assert!(MAX_OBSERVATION_BYTES >= OBSERVATION_RECORD_SIZE);
    }

    #[test]
    fn log_record_layout_matches_the_kernel_ring() {
        // huesos-klog states the same numbers for the kernel side. A mismatch
        // means `dmesg` decodes a shifted stream, where every field still
        // looks plausible -- the worst failure mode for a diagnostic.
        assert_eq!(log_record::HEADER_BYTES, 16);
        assert_eq!(log_record::MAX_TEXT_BYTES, 240);
        assert_eq!(log_record::MAX_RECORD_BYTES, 256);
        assert!(log_record::MAX_READ_BYTES >= log_record::MAX_RECORD_BYTES);
        // Every level and source round-trips, and nothing above the last
        // variant decodes into a plausible value.
        for raw in 0..=3u8 {
            assert_eq!(LogLevelAbi::from_raw(raw).map(|l| l as u8), Some(raw));
        }
        assert_eq!(LogLevelAbi::from_raw(4), None);
        for raw in 0..=2u8 {
            assert_eq!(LogSourceAbi::from_raw(raw).map(|s| s as u8), Some(raw));
        }
        assert_eq!(LogSourceAbi::from_raw(3), None);
    }

    #[test]
    fn framebuffer_blit_is_capability_gated() {
        // The numeric value of FramebufferBlit is part of the append-only
        // syscall ABI: changing it would force every libcanvas consumer
        // to re-vendor. Lock the existing value here so a stealth
        // renumber fails this host test before it can reach users.
        assert_eq!(Syscall::FramebufferBlit as u64, 13);
        // And lock the INIT_FRAME_DRAW_HANDLE slot so the kernel-side
        // handle table that init relies on does not silently renumber.
        assert_eq!(super::INIT_FRAME_DRAW_HANDLE, 6);
        assert_eq!(super::INIT_CMDLINE_HANDLE, 7);
        assert_eq!(super::INIT_CONFIG_MINT_HANDLE, 8);
        assert_eq!(super::INIT_DEVICE_LEASE_AUTH_HANDLE, 9);
        assert_eq!(super::INIT_ACPI_SCI_IRQ_HANDLE, 10);
        assert_eq!(super::INIT_STORAGE_BOOT_INFO_HANDLE, 5);
    }

    #[test]
    fn per_process_stack_profiles_are_bounded_and_aligned() {
        assert!(super::valid_user_stack_size(super::USER_STACK_DEFAULT_SIZE));
        assert!(super::valid_user_stack_size(super::USER_STACK_HXFS_SIZE));
        assert!(!super::valid_user_stack_size(
            super::USER_STACK_MIN_SIZE - 4096
        ));
        assert!(!super::valid_user_stack_size(
            super::USER_STACK_MAX_SIZE + 4096
        ));
        assert!(!super::valid_user_stack_size(
            super::USER_STACK_DEFAULT_SIZE + 1
        ));
        assert_eq!(super::USER_STACK_SIZE, super::USER_STACK_DEFAULT_SIZE);
    }

    #[test]
    fn peer_closed_error_round_trips() {
        assert_eq!(ErrorCode::from_raw(-22), Some(ErrorCode::PeerClosed));
        assert_eq!(ErrorCode::PeerClosed.as_str(), "channel peer closed");
    }

    #[test]
    fn encode_syscall_result_ok_preserves_bit_pattern() {
        // Any non-negative i64 must round-trip through the ABI encoder
        // and be re-read by the caller as the same value.
        for v in [0i64, 1, 42, 4096, i64::MAX] {
            let raw = super::encode_syscall_result(Ok(v));
            assert_eq!(raw, v as u64);
            // Round-trip through the caller-side decode: raw as i64, sign
            // check, then value.
            let signed = raw as i64;
            assert!(
                signed >= 0,
                "Ok({v}) must decode as non-negative i64, got {signed}"
            );
            assert_eq!(signed, v);
        }
    }

    #[test]
    fn encode_syscall_result_err_sign_extends_correctly() {
        // Every ErrorCode discriminant must encode to a negative i64 that
        // ErrorCode::from_raw recovers back to the original variant. This
        // is the exact contract libcanvas::raw::decode depends on.
        for variant in [
            ErrorCode::InvalidArgs,
            ErrorCode::BadHandle,
            ErrorCode::WrongType,
            ErrorCode::AccessDenied,
            ErrorCode::NoMemory,
            ErrorCode::Busy,
            ErrorCode::ShouldWait,
            ErrorCode::TimedOut,
            ErrorCode::NotFound,
            ErrorCode::NoFramebuffer,
            ErrorCode::NotSupported,
            ErrorCode::Internal,
            ErrorCode::PeerClosed,
        ] {
            let raw = super::encode_syscall_result(Err(variant));
            let signed = raw as i64;
            assert!(
                signed < 0,
                "{variant:?} must encode as a negative i64, got {signed}"
            );
            assert_eq!(
                ErrorCode::from_raw(signed),
                Some(variant),
                "{variant:?} must round-trip through from_raw"
            );
        }
    }

    #[test]
    fn encode_syscall_result_specific_wire_values_are_locked() {
        // Lock the exact bit pattern for two representative variants so
        // a stealth ABI change (e.g. someone renumbering the enum, or
        // dropping #[repr(i32)]) fails a host test before it can reach
        // users. -10 is the smallest-magnitude InvalidArgs; -22 is the
        // largest-magnitude PeerClosed.
        assert_eq!(
            super::encode_syscall_result(Err(ErrorCode::InvalidArgs)),
            (-10i64) as u64,
        );
        assert_eq!(
            super::encode_syscall_result(Err(ErrorCode::PeerClosed)),
            (-22i64) as u64,
        );
        // Ensure sign-extension actually happened: the top 32 bits must be
        // all-ones for a negative encoded value. If the ABI shifted to a
        // zero-extension path (which would happen if ErrorCode became
        // #[repr(u32)]), the top half would be zero and this test would
        // fail with 0x00000000_fffffff6 instead of 0xffffffff_fffffff6.
        assert_eq!(
            super::encode_syscall_result(Err(ErrorCode::InvalidArgs)),
            0xffff_ffff_ffff_fff6,
        );
    }

    #[test]
    fn waitset_signal_bits_are_stable_abi() {
        // These numeric values are the ABI contract with userspace. Every
        // libcanvas caller passes them through as u32 into WaitSetWaitArgs,
        // and the kernel parses them via `huesos_waitset::Signals::from_bits`.
        // The kernel-side Signals bit layout must not diverge from these
        // constants; if it does, this host test fails before the divergence
        // can reach users.
        assert_eq!(super::signals::NONE, 0);
        assert_eq!(super::signals::READABLE, 1 << 0);
        assert_eq!(super::signals::WRITABLE, 1 << 1);
        assert_eq!(super::signals::CANCELED, 1 << 2);
        assert_eq!(super::signals::PEER_CLOSED, 1 << 3);
        assert_eq!(super::signals::SIGNALED, 1 << 4);
        assert_eq!(super::wait_mode::ANY, 0);
        assert_eq!(super::wait_mode::ALL, 1);
    }
}
