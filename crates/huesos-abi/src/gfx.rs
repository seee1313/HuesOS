//! Wire protocol for the HDDM / HueKrnl graphics kernel
//! (`huekrnl.exe` service, native `huegfx.dll` ICD transport, and the
//! `driver-host-gpu` hardware owner).
//!
//! ADR-005: the native ABI is the product; the DXGK shim is an adapter.
//! All cross-process GPU structures are `#[repr(C)]` and live here so the
//! kernel, `huekrnl.exe`, `driver-host-gpu-*`, and `huegfx.dll` share one
//! versioned contract. The protocol codec and validation live in
//! `huesos-gfx-proto` (`#![forbid(unsafe_code)]`, host-testable).
//!
//! Data plane is zero-syscall: rendering commands are written by clients
//! into VMO rings in place; this module carries only the control-plane
//! messages that cross a channel or a VMO boundary.

#![forbid(unsafe_code)]

/// Wire magic `"HGFX"` in little-endian for the native HDDM protocol.
pub const MAGIC: u32 = 0x5846_4748;

/// Protocol version. Bump on any wire-struct layout change; the
/// negotiation handshake refuses mismatched major versions.
pub const VERSION: u16 = 1;

/// Max GPUVA bits a single mapping request may request (48-bit GPU space).
pub const GPUVA_BITS: u32 = 48;

/// Maximum number of planes in a single display config snapshot.
pub const MAX_PLANES: usize = 8;

/// Maximum layer count per display path.
pub const MAX_LAYERS: usize = 8;

/// Handle kinds exchanged over HGFX. Stable integer discriminants.
#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GfxHandleKind {
    /// A GPU-accessible VMO (backing store for a surface/texture/cmdbuf).
    Vmo = 0,
    /// A VMO already bound into a client's GPUVM (`MapGpu` output).
    GpuVmo = 1,
    /// A render context (per-client GPUVM + command queue).
    Context = 2,
    /// A command queue belonging to a context.
    Queue = 3,
    /// A timeline fence backed by a shared VMO.
    Fence = 4,
    /// A display path (a set of planes driven by one connector).
    DisplayPath = 5,
    /// None — used for error results with no returned handle.
    None = 0xFF,
}

impl GfxHandleKind {
    /// Decode from wire byte; `None` for unknown discriminants.
    pub const fn from_raw(raw: u8) -> Option<Self> {
        Some(match raw {
            0 => Self::Vmo,
            1 => Self::GpuVmo,
            2 => Self::Context,
            3 => Self::Queue,
            4 => Self::Fence,
            5 => Self::DisplayPath,
            0xFF => Self::None,
            _ => return None,
        })
    }

    /// Human-readable name for diagnostics.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Vmo => "vmo",
            Self::GpuVmo => "gpuvmo",
            Self::Context => "context",
            Self::Queue => "queue",
            Self::Fence => "fence",
            Self::DisplayPath => "display",
            Self::None => "none",
        }
    }
}

/// CPU access mode for a VMO cache bracket (ADR-001).
#[repr(u8)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Access {
    /// CPU will read the range; GPU must have completed prior writes.
    #[default]
    Read = 0,
    /// CPU will write the range; GPU must not read until the bracket closes.
    Write = 1,
    /// CPU will read and write the range.
    ReadWrite = 2,
}

impl Access {
    /// Decode from wire byte.
    pub const fn from_raw(raw: u8) -> Option<Self> {
        Some(match raw {
            0 => Self::Read,
            1 => Self::Write,
            2 => Self::ReadWrite,
            _ => return None,
        })
    }
}

/// Cache policy for a GPU-accessible VMO range (ADR-001).
#[repr(u8)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum CachePolicy {
    /// No cache coherence; only for DMA-owned buffers never CPU-touched.
    #[default]
    Uncached = 0,
    /// CPU-write / GPU-read fast path; write-combining on UMA.
    WriteCombined = 1,
    /// Cacheable; requires explicit cache maintenance at ownership changes.
    WriteBack = 2,
}

impl CachePolicy {
    /// Decode from wire byte.
    pub const fn from_raw(raw: u8) -> Option<Self> {
        Some(match raw {
            0 => Self::Uncached,
            1 => Self::WriteCombined,
            2 => Self::WriteBack,
            _ => return None,
        })
    }
}

/// Memory placement rule for a GPU allocation (ADR-006, TTM/Xe-style).
#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PlacementRule {
    /// Prefer VRAM, fall back to system memory.
    VramPreferred = 0,
    /// Require VRAM; allocation fails if VRAM is exhausted.
    VramRequired = 1,
    /// System memory only (e.g. staging buffers).
    SysmemOnly = 2,
    /// The GOP framebuffer master (special-cased, never evicted).
    Stolen = 3,
}

impl PlacementRule {
    /// Decode from wire byte.
    pub const fn from_raw(raw: u8) -> Option<Self> {
        Some(match raw {
            0 => Self::VramPreferred,
            1 => Self::VramRequired,
            2 => Self::SysmemOnly,
            3 => Self::Stolen,
            _ => return None,
        })
    }
}

/// GPUVM mapping rights, a subset of the VMO's rights.
/// The GPU page table (PDB) enforces these at the hardware MMU level
/// (ADR-002); `huekrnl.exe` validates the requested rights are a subset
/// of the VMO's before the driver programs the PDB.
/// GPUVM mapping rights, a subset of the VMO's rights.
/// The GPU page table (PDB) enforces these at the hardware MMU level
/// (ADR-002); `huekrnl.exe` validates the requested rights are a subset
/// of the VMO's before the driver programs the PDB.
/// GPUVM mapping right: GPU may read the mapped range.
pub const GFX_MAP_RIGHT_READ: u32 = 0x01;
/// GPUVM mapping right: GPU may write the mapped range.
pub const GFX_MAP_RIGHT_WRITE: u32 = 0x02;
/// GPUVM mapping right: GPU may execute from the mapped range.
pub const GFX_MAP_RIGHT_EXECUTE: u32 = 0x04;

/// All valid GPUVM mapping rights (bitmask).
pub const GFX_MAP_RIGHTS_ALL: u32 =
    GFX_MAP_RIGHT_READ | GFX_MAP_RIGHT_WRITE | GFX_MAP_RIGHT_EXECUTE;

/// A capability handle exchanged over HGFX. Stable, `#[repr(C)]`.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct GfxHandle {
    /// What kind of GPU object this handle refers to.
    pub kind: GfxHandleKind,
    /// Opaque object id assigned by `huekrnl.exe`.
    pub id: u64,
    /// Rights granted with this handle (HuesOS object rights).
    pub rights: u64,
}

impl GfxHandle {
    /// A handle carrying only an error (no object).
    pub const fn none() -> Self {
        Self {
            kind: GfxHandleKind::None,
            id: 0,
            rights: 0,
        }
    }
}

/// HGFX control-plane opcodes.
///
/// Standardized control operations (ADR-005); the opaque vendor blob
/// for rendering commands rides along [`SubmitRequest::cmd_blob`] and is
/// never parsed by `huekrnl.exe` — only the driver interprets PM4.
#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GfxOp {
    /// Connect + version handshake: client sends its supported feature
    /// flags and version; service replies with the negotiated version.
    Negotiate = 1,
    /// Allocate a GPU-accessible VMO of `len` bytes with `policy`.
    AllocVmo = 2,
    /// Map a VMO into the caller's GPUVM at `gpuva` (ADR-002). Validated
    /// by `huekrnl.exe`; the driver programs the PDB.
    MapGpu = 3,
    /// Unmap a GPUVM range (invalidate TLB, release PDB references).
    UnmapGpu = 4,
    /// Bind a placement to a range (`VmBind`, ADR-006): migrate or
    /// commit sparse pages behind a fence.
    VmBind = 5,
    /// Begin a CPU access bracket over a VMO range (ADR-001).
    BeginCpuAccess = 6,
    /// Close a CPU access bracket (ADR-001).
    EndCpuAccess = 7,
    /// Create a render context (per-client GPUVM + budget).
    CreateContext = 8,
    /// Destroy a render context; cancels its queued command buffers.
    DestroyContext = 9,
    /// Create a command queue belonging to a context.
    CreateQueue = 10,
    /// Submit a command buffer: the client wrote it into a VMO ring in
    /// place; this is the doorbell (zero-syscall data plane).
    Submit = 11,
    /// Create / import a timeline fence backed by a shared VMO.
    CreateFence = 12,
    /// Wait on a fence (returns the reached sequence or an error).
    WaitFence = 13,
    /// Present / flip a surface to a display path (page flip, zero-copy
    /// through the GPU display plane).
    Present = 14,
    /// Query vblank + applied config stamp from the VSync VMO (§7).
    VSync = 15,
    /// CheckConfig: dry-run whether the hardware can drive a snapshot.
    DisplayConfigCheck = 16,
    /// ApplyConfig: commit a display config snapshot (atomic plane-stack).
    DisplayConfigApply = 17,
    /// Report a GPU fault (invalid GPUVA) for the calling context.
    FaultReport = 18,
    /// Acknowledge a TDR stage (soft reset / hard reset done).
    TdrAck = 19,
    /// DeviceLost notification sent to a context after a TDR or fault.
    DeviceLost = 20,
}

impl GfxOp {
    /// Decode from wire byte.
    pub const fn from_raw(raw: u8) -> Option<Self> {
        Some(match raw {
            1 => Self::Negotiate,
            2 => Self::AllocVmo,
            3 => Self::MapGpu,
            4 => Self::UnmapGpu,
            5 => Self::VmBind,
            6 => Self::BeginCpuAccess,
            7 => Self::EndCpuAccess,
            8 => Self::CreateContext,
            9 => Self::DestroyContext,
            10 => Self::CreateQueue,
            11 => Self::Submit,
            12 => Self::CreateFence,
            13 => Self::WaitFence,
            14 => Self::Present,
            15 => Self::VSync,
            16 => Self::DisplayConfigCheck,
            17 => Self::DisplayConfigApply,
            18 => Self::FaultReport,
            19 => Self::TdrAck,
            20 => Self::DeviceLost,
            _ => return None,
        })
    }
}

/// Feature flags negotiated at handshake. Each bit enables an optional
/// protocol capability so the service and client agree on what's safe.
/// Feature: deadline-based GPU scheduling (ADR-004).
pub const GFX_FEAT_DEADLINE: u32 = 1 << 0;
/// Feature: fence import/export across processes (§7).
pub const GFX_FEAT_IMPORT_EXPORT_FENCE: u32 = 1 << 1;
/// Feature: sparse / partial-residency VmBind (ADR-006 v2).
pub const GFX_FEAT_SPARSE_VM_BIND: u32 = 1 << 2;
/// Feature: display-config snapshot commit (§8.2).
pub const GFX_FEAT_DISPLAY_CONFIG: u32 = 1 << 3;

/// A negotiated handshake message.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NegotiateMsg {
    /// Wire protocol version the client requests.
    pub version: u16,
    /// Client feature flags.
    pub client_features: u32,
    /// Service feature flags (what it can honor).
    pub service_features: u32,
    /// Negotiated version (min of the two, capped at VERSION).
    pub negotiated_version: u16,
}

/// `AllocVmo` request.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AllocVmoMsg {
    /// Backing size in bytes.
    pub len: u64,
    /// Cache policy (ADR-001).
    pub policy: CachePolicy,
    /// Placement rule (ADR-006).
    pub placement: PlacementRule,
}

/// `MapGpu` request (ADR-002). `gpuva` is a virtual address in the
/// caller's 48-bit GPUVM space chosen by the client (Magma model);
/// `huekrnl.exe` validates the range lies within a VMO the client owns.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MapGpuMsg {
    /// GPUVA to map at (must be page-aligned).
    pub gpuva: u64,
    /// VMO handle to map.
    pub vmo: GfxHandle,
    /// Length of the mapping in bytes.
    pub len: u64,
    /// Requested GPUVM rights (subset of the VMO's rights).
    pub rights: u32,
    /// Mapping flags: 0 = normal, 1 = GROWABLE (sparse commit).
    pub flags: u32,
}

/// `BeginCpuAccess` / `EndCpuAccess` request (ADR-001).
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CpuAccessMsg {
    /// VMO handle.
    pub vmo: GfxHandle,
    /// Byte offset into the VMO.
    pub offset: u64,
    /// Byte length of the bracketed range.
    pub len: u64,
    /// Access direction.
    pub access: Access,
}

/// `CreateContext` request.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CreateContextMsg {
    /// Per-context GPU memory budget in bytes (ADR-006).
    pub budget_bytes: u64,
    /// Initial GPUVM size in bytes.
    pub gpuvm_bytes: u64,
}

/// `CreateQueue` request.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CreateQueueMsg {
    /// Context this queue belongs to.
    pub context: GfxHandle,
    /// Submit ring VMO handle (SPSC, sDDF-style).
    pub submit_ring: GfxHandle,
    /// Completion ring VMO handle.
    pub completion_ring: GfxHandle,
}

/// `Submit` request — the zero-syscall data-plane doorbell. The client
/// already wrote the command buffer into the submit ring VMO; this only
/// rings the doorbell and attaches a fence.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SubmitMsg {
    /// Queue this submission targets.
    pub queue: GfxHandle,
    /// Sequence number the client assigned to this submission.
    pub seq: u64,
    /// Fence that will signal when this submission completes.
    pub fence: GfxHandle,
    /// Size of the command blob in the ring.
    pub cmd_blob_len: u32,
    /// Priority bucket (ADR-004): 0 RT/Compositor, 1 Normal, 2 Background.
    pub priority: u8,
    /// Deadline offset in microseconds from submit (0 = none; the
    /// `GFX_FEAT_DEADLINE` feature enables deadline-based scheduling).
    pub deadline_us: u32,
}

/// `CreateFence` request. A fence is a timeline counter in a shared VMO.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CreateFenceMsg {
    /// Length of the timeline VMO in bytes (must hold the counter).
    pub vmo_len: u64,
    /// Initial timeline value.
    pub initial: u64,
}

/// `Present` request — flip a surface onto a display path.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PresentMsg {
    /// Display path to present to.
    pub display: GfxHandle,
    /// Surface VMO to flip (already GPU-mapped).
    pub surface: GfxHandle,
    /// Layer index within the display path.
    pub layer: u32,
    /// Fence signaling the flip completed (vblank).
    pub flip_fence: GfxHandle,
}

/// VSync snapshot read from the shared VSync VMO (§7): `vblank_seq` plus
/// the `config_stamp` of the layout physically on the panel.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct VSyncMsg {
    /// Monotonically increasing vblank sequence counter.
    pub vblank_seq: u64,
    /// Monotonic config stamp of the currently applied display config.
    pub config_stamp: u64,
}

/// Plane kind for a display config snapshot.
#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PlaneKind {
    /// Primary scanout plane.
    Primary = 0,
    /// Overlay plane (composited by the GPU, not the CPU).
    Overlay = 1,
    /// Hardware cursor plane (own VMO, updatable without a mode set).
    Cursor = 2,
}

impl PlaneKind {
    /// Decode from wire byte.
    pub const fn from_raw(raw: u8) -> Option<Self> {
        Some(match raw {
            0 => Self::Primary,
            1 => Self::Overlay,
            2 => Self::Cursor,
            _ => return None,
        })
    }
}

/// A single plane entry in a display config snapshot.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PlaneEntry {
    /// Which kind of plane.
    pub kind: PlaneKind,
    /// Enabled for this config (1) or disabled (0).
    pub enabled: u8,
    /// Surface VMO bound to this plane.
    pub surface: GfxHandle,
    /// Layer index within the display path.
    pub layer: u32,
    /// Horizontal offset in pixels.
    pub x: u32,
    /// Vertical offset in pixels.
    pub y: u32,
    /// Layer width in pixels.
    pub width: u32,
    /// Layer height in pixels.
    pub height: u32,
    /// Refresh rate in Hz (mode, not layer).
    pub refresh_hz: u32,
}

/// A display config snapshot — the flat, data-driven topology committed
/// atomically (§8.2, DRM atomic modeset with a data-driven snapshot).
/// Fixed-size, zero-heap, no iterators/callbacks.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DisplayConfigSnapshot {
    /// Connector / display path this snapshot targets.
    pub display: GfxHandle,
    /// Total width in pixels.
    pub width: u32,
    /// Total height in pixels.
    pub height: u32,
    /// Refresh rate in Hz.
    pub refresh_hz: u32,
    /// Monotonic config stamp (echoed in VSync so clients see the live
    /// layout without a syscall).
    pub config_stamp: u64,
    /// Number of valid plane entries (`<= MAX_PLANES`).
    pub plane_count: u32,
    /// Plane entries; unused slots are zeroed.
    pub planes: [PlaneEntry; MAX_PLANES],
}

/// `DisplayConfigCheck` / `DisplayConfigApply` request.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DisplayConfigMsg {
    /// The snapshot to check or apply.
    pub snapshot: DisplayConfigSnapshot,
}

/// TDR acknowledgement (§9).
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TdrAckMsg {
    /// Context that was reset.
    pub context: GfxHandle,
    /// Stage that completed: 1 = soft engine reset, 2 = hard reset.
    pub stage: u8,
    /// Reason code: 0 = ok, 1 = reset failed, 2 = quarantine.
    pub reason: u8,
}

/// Standardized status codes for HGFX operations.
#[repr(u32)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GfxStatus {
    /// Success.
    Ok = 0,
    /// Generic failure.
    Fail = 1,
    /// Argument invalid (bad enum, bad length, bad rights).
    InvalidArg = 2,
    /// The requested operation is not permitted by the capability.
    BadRights = 3,
    /// GPU memory budget exceeded (ADR-006 v1).
    OutOfMemory = 4,
    /// The VMO is not bound to this client's GPUVM (ADR-002).
    NotBound = 5,
    /// The GPUVA range is invalid or already mapped.
    BadGpuVa = 6,
    /// Cache policy/bracket inconsistent (ADR-001).
    BadCache = 7,
    /// The object/context is in DeviceLost state (after TDR/fault).
    DeviceLost = 8,
    /// Protocol version mismatch.
    VersionMismatch = 9,
    /// The feature flag was not negotiated.
    FeatureUnsupported = 10,
}

impl GfxStatus {
    /// Decode from wire byte.
    pub const fn from_raw(raw: u32) -> Option<Self> {
        Some(match raw {
            0 => Self::Ok,
            1 => Self::Fail,
            2 => Self::InvalidArg,
            3 => Self::BadRights,
            4 => Self::OutOfMemory,
            5 => Self::NotBound,
            6 => Self::BadGpuVa,
            7 => Self::BadCache,
            8 => Self::DeviceLost,
            9 => Self::VersionMismatch,
            10 => Self::FeatureUnsupported,
            _ => return None,
        })
    }
}

/// A standardized response header: status + an optional returned handle.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct GfxResponse {
    /// Operation status.
    pub status: GfxStatus,
    /// Optional handle returned by the operation.
    pub handle: GfxHandle,
    /// Operation-specific scalar result (e.g. mapped GPUVA, fence value).
    pub value: u64,
}

impl GfxResponse {
    /// A successful response with no handle.
    pub const fn ok() -> Self {
        Self {
            status: GfxStatus::Ok,
            handle: GfxHandle::none(),
            value: 0,
        }
    }

    /// An error response with no handle.
    pub const fn err(status: GfxStatus) -> Self {
        Self {
            status,
            handle: GfxHandle::none(),
            value: 0,
        }
    }
}

/// The fixed-size header preceding every HGFX message. The body is the
/// `GfxOp`-specific payload, decoded by `huesos-gfx-proto`.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct GfxHeader {
    /// Wire magic (`MAGIC`).
    pub magic: u32,
    /// Protocol version.
    pub version: u16,
    /// Operation opcode.
    pub op: GfxOp,
    /// Length of the following payload in bytes.
    pub payload_len: u32,
}

/// Bytes of a fixed HGFX header. The `#[repr(C)]` layout of
/// [`GfxHeader`] (u32 magic + u16 version + u8 op + u32 payload_len,
/// with one byte of padding to align `payload_len`) is 12 bytes.
pub const GFX_HEADER_BYTES: usize = 12;
