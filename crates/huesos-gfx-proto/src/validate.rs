//! Validation for HGFX control operations.
//!
//! These functions are the *decision cores* of ADR-001 (cache coherence),
//! ADR-002 (GPU page table as the security boundary), and ADR-006 (GPU
//! memory budget/eviction). They are pure — given a request plus the
//! state `huekrnl.exe` tracks, they return a `GfxStatus`. That makes them
//! host-testable without hardware, which is exactly why the design calls
//! them out as such.
//!
//! The rule each ADR enforces:
//! - **ADR-001**: a CPU access bracket is well-formed (range inside the
//!   VMO, policy-consistent, no overlapping open bracket of the opposite
//!   kind) and the cache maintenance is ordered.
//! - **ADR-002**: a `MapGpu` request only maps GPUVA inside a VMO the
//!   client owns, bound to its GPUVM, with rights a subset of the VMO's,
//!   and the range is not already mapped.
//! - **ADR-006**: a VMO allocation fits the context's GPU memory budget.

#![forbid(unsafe_code)]

use alloc::vec::Vec;

use huesos_abi::gfx::{GfxStatus, MapGpuMsg, GFX_MAP_RIGHTS_ALL};

/// Outcome of a validation check: `Ok(())` or a concrete status.
pub type Validation = Result<(), GfxStatus>;

/// A VMO's tracked state that `huekrnl.exe` maintains per GPU-accessible
/// object: its size and cache policy, and whether CPU access is currently
/// open over a range (ADR-001).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct VmoState {
    /// Object id assigned by `huekrnl.exe` (matches `GfxHandle::id`).
    pub id: u64,
    /// Backing size in bytes.
    pub len: u64,
    /// Cache policy the VMO was allocated with (ADR-001).
    pub policy: huesos_abi::gfx::CachePolicy,
    /// Byte offset of an open CPU-access bracket, or `None` if closed.
    pub cpu_bracket_offset: Option<u64>,
    /// Length of the open CPU-access bracket.
    pub cpu_bracket_len: u64,
    /// Access mode of the open bracket.
    pub cpu_bracket_access: Option<huesos_abi::gfx::Access>,
}

impl VmoState {
    /// A fresh VMO with no open bracket.
    pub const fn new(id: u64, len: u64, policy: huesos_abi::gfx::CachePolicy) -> Self {
        Self {
            id,
            len,
            policy,
            cpu_bracket_offset: None,
            cpu_bracket_len: 0,
            cpu_bracket_access: None,
        }
    }

    /// The rights the GPU may hold over this VMO (subset ceiling for
    /// `MapGpu` validation, ADR-002). A VMO grants the full GPUVM right
    /// set by default; per-VMO restrictions narrow it.
    pub const fn granted_rights(&self) -> u32 {
        GFX_MAP_RIGHTS_ALL
    }
}

/// A tracked GPUVM mapping (ADR-002). `huekrnl.exe` records every
/// validated `MapGpu` so it can reject overlapping ranges and validate
/// the PDB programming the driver will do.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct GpuVmEntry {
    /// GPUVA base (page-aligned).
    pub gpuva: u64,
    /// Mapping length in bytes.
    pub len: u64,
    /// VMO this range is mapped from.
    pub vmo_id: u64,
    /// GPUVM rights granted.
    pub rights: u32,
    /// Mapping generation (for stale-entry rejection on driver restart).
    pub generation: u64,
}

/// The state `huekrnl.exe` keeps for one client connection: its owned
/// VMOs, its GPUVM mappings, and its GPU memory budget (ADR-006).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ClientGpuState {
    /// GPU memory budget in bytes (ADR-006 v1 hard limit).
    pub budget_bytes: u64,
    /// Bytes of GPU-accessible VMOs currently allocated to this client.
    pub allocated_bytes: u64,
    /// VMOs the client owns, keyed by id.
    pub vmos: Vec<VmoState>,
    /// GPUVM mappings this client has, in order.
    pub mappings: Vec<GpuVmEntry>,
}

impl ClientGpuState {
    /// A fresh client state with a budget and no allocations/mappings.
    pub fn new(budget_bytes: u64) -> Self {
        Self {
            budget_bytes,
            allocated_bytes: 0,
            vmos: Vec::new(),
            mappings: Vec::new(),
        }
    }
}

/// Page size used for alignment checks. Matches the GPU page granularity
/// the PDB is programmed at.
pub const PAGE_SIZE: u64 = 4096;

/// Check that a byte range `[offset, offset+len)` lies inside `[0, vmo.len)`.
pub fn range_within(vmo: &VmoState, offset: u64, len: u64) -> bool {
    offset.checked_add(len).is_some() && offset + len <= vmo.len
}

/// ADR-001: validate a `BeginCpuAccess` bracket.
///
/// Rules:
/// - the range must be inside the VMO;
/// - the range must not overlap an already-open bracket (explicit sync
///   only — two CPU accessors at once would corrupt data);
/// - the VMO's cache policy must permit the requested access.
pub fn validate_begin_cpu_access(
    vmo: &VmoState,
    offset: u64,
    len: u64,
    access: huesos_abi::gfx::Access,
) -> Validation {
    if !range_within(vmo, offset, len) {
        return Err(GfxStatus::InvalidArg);
    }
    // No overlap with an open bracket.
    if let Some(open_offset) = vmo.cpu_bracket_offset {
        let open_end = open_offset + vmo.cpu_bracket_len;
        let new_end = offset + len;
        let overlap = offset < open_end && open_offset < new_end;
        if overlap {
            return Err(GfxStatus::BadCache);
        }
    }
    // Write-back caches require bracketed access; uncached buffers are
    // DMA-owned and must not be CPU-bracketed at all (ADR-001: sync is
    // explicit and policy-consistent).
    match vmo.policy {
        huesos_abi::gfx::CachePolicy::Uncached => {
            return Err(GfxStatus::BadCache);
        }
        huesos_abi::gfx::CachePolicy::WriteCombined => {
            // Write-combining is the CPU-write/GPU-read fast path; a CPU
            // read bracket on it would need a full invalidate, which the
            // bracket does. Both directions are allowed but bracketed.
            let _ = access;
        }
        huesos_abi::gfx::CachePolicy::WriteBack => {
            let _ = access;
        }
    }
    Ok(())
}

/// ADR-001: validate an `EndCpuAccess` bracket.
///
/// Must match the currently-open bracket exactly (same offset, length,
/// and access), otherwise the cache maintenance would be applied to the
/// wrong range.
pub fn validate_end_cpu_access(
    vmo: &VmoState,
    offset: u64,
    len: u64,
    access: huesos_abi::gfx::Access,
) -> Validation {
    match (vmo.cpu_bracket_offset, vmo.cpu_bracket_access) {
        (Some(open_offset), Some(open_access)) => {
            if open_offset != offset || vmo.cpu_bracket_len != len || open_access != access {
                return Err(GfxStatus::BadCache);
            }
            Ok(())
        }
        // No bracket open, or a bracket with a missing access mode (an
        // inconsistent state): both are cache-policy errors.
        (None, _) | (Some(_), None) => Err(GfxStatus::BadCache),
    }
}

/// ADR-002: validate a `MapGpu` request against the client's state.
///
/// Rules (the GPU page table is the security boundary):
/// - `gpuva` must be page-aligned and the range must fit the 48-bit space;
/// - the VMO must exist and be owned by the client;
/// - the mapping rights must be a subset of the VMO's rights
///   (`GFX_MAP_RIGHTS_ALL` is the ceiling, but the real check is against
///   the VMO's granted rights — here we check the request is well-formed
///   and within the all-rights ceiling);
/// - the range must not already be mapped (PDB would double-map);
/// - the mapping length must be non-zero and within the VMO.
pub fn validate_map_gpu(client: &ClientGpuState, msg: &MapGpuMsg) -> Validation {
    // GPUVA alignment + 48-bit space + non-zero length.
    if !msg.gpuva.is_multiple_of(PAGE_SIZE) {
        return Err(GfxStatus::BadGpuVa);
    }
    let gpuva_max = 1u64 << huesos_abi::gfx::GPUVA_BITS;
    if msg.gpuva >= gpuva_max {
        return Err(GfxStatus::BadGpuVa);
    }
    if msg.len == 0 || msg.len > gpuva_max - msg.gpuva {
        return Err(GfxStatus::BadGpuVa);
    }
    // Find the VMO by handle id (the client owns it).
    let vmo = match client.vmos.iter().find(|v| v.id == msg.vmo.id) {
        Some(v) => v,
        None => return Err(GfxStatus::NotBound),
    };
    // Rights subset check: the request must be a subset of the VMO's
    // granted rights and include at least one right.
    if msg.rights & !vmo.granted_rights() != 0 {
        return Err(GfxStatus::BadRights);
    }
    if msg.rights == 0 {
        return Err(GfxStatus::InvalidArg);
    }
    // The mapping length must not exceed the VMO backing.
    if msg.len > vmo.len {
        return Err(GfxStatus::NotBound);
    }
    // No overlapping existing mapping (PDB double-map protection).
    let range_start = msg.gpuva;
    let range_end = msg.gpuva + msg.len;
    for entry in &client.mappings {
        let entry_end = entry.gpuva + entry.len;
        if range_start < entry_end && entry.gpuva < range_end {
            return Err(GfxStatus::BadGpuVa);
        }
    }
    Ok(())
}

/// ADR-006 v1: validate a VMO allocation against the client's GPU budget.
///
/// v1 is a hard budget with no eviction: the allocation fails with
/// `OutOfMemory` when it would exceed the budget. This is the safe,
/// correct-for-UMA-iGPU choice before TTM-style eviction lands in v2.
pub fn validate_alloc_vmo(client: &ClientGpuState, len: u64) -> Validation {
    if len == 0 {
        return Err(GfxStatus::InvalidArg);
    }
    if client.allocated_bytes.checked_add(len).is_some()
        && client.allocated_bytes + len <= client.budget_bytes
    {
        Ok(())
    } else {
        Err(GfxStatus::OutOfMemory)
    }
}

/// Record a successfully-validated allocation (ADR-006).
pub fn record_alloc(
    client: &mut ClientGpuState,
    id: u64,
    len: u64,
    policy: huesos_abi::gfx::CachePolicy,
) {
    client.allocated_bytes += len;
    client.vmos.push(VmoState::new(id, len, policy));
}

/// Record a successfully-validated `MapGpu` (ADR-002).
pub fn record_map_gpu(client: &mut ClientGpuState, msg: &MapGpuMsg, generation: u64) {
    client.mappings.push(GpuVmEntry {
        gpuva: msg.gpuva,
        len: msg.len,
        vmo_id: msg.vmo.id,
        rights: msg.rights,
        generation,
    });
}

/// Validate a `Present` request: the surface must be GPU-mapped (it's
/// flipped through the display plane, zero-copy, §8.1).
pub fn validate_present(client: &ClientGpuState, surface_id: u64) -> Validation {
    // The surface must have a live GPUVM mapping in this client's space.
    if client.mappings.iter().any(|m| m.vmo_id == surface_id) {
        Ok(())
    } else {
        Err(GfxStatus::NotBound)
    }
}

#[cfg(test)]
extern crate std;

#[cfg(test)]
mod tests {
    use super::*;
    use huesos_abi::gfx::{
        Access, CachePolicy, GfxHandle, GfxHandleKind, GfxStatus, MapGpuMsg, GFX_MAP_RIGHT_EXECUTE,
        GFX_MAP_RIGHT_READ, GFX_MAP_RIGHT_WRITE,
    };

    fn alloc_client(budget: u64, vmo_id: u64, vmo_len: u64, policy: CachePolicy) -> ClientGpuState {
        let mut c = ClientGpuState::new(budget);
        record_alloc(&mut c, vmo_id, vmo_len, policy);
        c
    }

    #[test]
    fn range_within_checks_bounds() {
        let vmo = VmoState::new(1, 4096, CachePolicy::WriteBack);
        assert!(range_within(&vmo, 0, 4096));
        assert!(!range_within(&vmo, 4096, 1));
        assert!(!range_within(&vmo, 0, 4097));
    }

    #[test]
    fn adr001_begin_access_ok_when_range_inside() {
        let vmo = VmoState::new(1, 4096, CachePolicy::WriteBack);
        assert_eq!(
            validate_begin_cpu_access(&vmo, 0, 1024, Access::Read),
            Ok(())
        );
    }

    #[test]
    fn adr001_begin_access_rejects_uncached() {
        let vmo = VmoState::new(1, 4096, CachePolicy::Uncached);
        assert_eq!(
            validate_begin_cpu_access(&vmo, 0, 1024, Access::Read),
            Err(GfxStatus::BadCache)
        );
    }

    #[test]
    fn adr001_begin_access_rejects_out_of_range() {
        let vmo = VmoState::new(1, 4096, CachePolicy::WriteBack);
        assert_eq!(
            validate_begin_cpu_access(&vmo, 4096, 1, Access::Read),
            Err(GfxStatus::InvalidArg)
        );
    }

    #[test]
    fn adr001_begin_access_rejects_overlap() {
        let mut vmo = VmoState::new(1, 8192, CachePolicy::WriteBack);
        vmo.cpu_bracket_offset = Some(0);
        vmo.cpu_bracket_len = 4096;
        vmo.cpu_bracket_access = Some(Access::Read);
        // Overlaps the open bracket.
        assert_eq!(
            validate_begin_cpu_access(&vmo, 2048, 1024, Access::Write),
            Err(GfxStatus::BadCache)
        );
        // Disjoint range is fine.
        assert_eq!(
            validate_begin_cpu_access(&vmo, 5000, 1024, Access::Write),
            Ok(())
        );
    }

    #[test]
    fn adr001_end_access_must_match_open_bracket() {
        let mut vmo = VmoState::new(1, 4096, CachePolicy::WriteBack);
        vmo.cpu_bracket_offset = Some(0);
        vmo.cpu_bracket_len = 1024;
        vmo.cpu_bracket_access = Some(Access::Read);
        assert_eq!(validate_end_cpu_access(&vmo, 0, 1024, Access::Read), Ok(()));
        assert_eq!(
            validate_end_cpu_access(&vmo, 0, 2048, Access::Read),
            Err(GfxStatus::BadCache)
        );
    }

    #[test]
    fn adr001_end_access_rejects_no_open_bracket() {
        let vmo = VmoState::new(1, 4096, CachePolicy::WriteBack);
        assert_eq!(
            validate_end_cpu_access(&vmo, 0, 1024, Access::Read),
            Err(GfxStatus::BadCache)
        );
    }

    #[test]
    fn adr002_map_gpu_ok() {
        let client = alloc_client(1 << 30, 1, 64 * 1024, CachePolicy::WriteBack);
        let msg = MapGpuMsg {
            gpuva: 0x1000,
            vmo: GfxHandle {
                kind: GfxHandleKind::Vmo,
                id: 1,
                rights: 0,
            },
            len: 4096,
            rights: GFX_MAP_RIGHT_READ | GFX_MAP_RIGHT_WRITE,
            flags: 0,
        };
        assert_eq!(validate_map_gpu(&client, &msg), Ok(()));
    }

    #[test]
    fn adr002_map_gpu_rejects_misaligned_gpuva() {
        let client = alloc_client(1 << 30, 1, 64 * 1024, CachePolicy::WriteBack);
        let msg = MapGpuMsg {
            gpuva: 0x1001,
            vmo: GfxHandle {
                kind: GfxHandleKind::Vmo,
                id: 1,
                rights: 0,
            },
            len: 4096,
            rights: GFX_MAP_RIGHT_READ,
            flags: 0,
        };
        assert_eq!(validate_map_gpu(&client, &msg), Err(GfxStatus::BadGpuVa));
    }

    #[test]
    fn adr002_map_gpu_rejects_bad_rights() {
        let client = alloc_client(1 << 30, 1, 64 * 1024, CachePolicy::WriteBack);
        // Request a right outside the all-rights ceiling.
        let msg = MapGpuMsg {
            gpuva: 0x1000,
            vmo: GfxHandle {
                kind: GfxHandleKind::Vmo,
                id: 1,
                rights: 0,
            },
            len: 4096,
            rights: 0x1000,
            flags: 0,
        };
        assert_eq!(validate_map_gpu(&client, &msg), Err(GfxStatus::BadRights));
    }

    #[test]
    fn adr002_map_gpu_rejects_unknown_vmo() {
        let client = alloc_client(1 << 30, 1, 64 * 1024, CachePolicy::WriteBack);
        let msg = MapGpuMsg {
            gpuva: 0x1000,
            vmo: GfxHandle {
                kind: GfxHandleKind::Vmo,
                id: 999,
                rights: 0,
            },
            len: 4096,
            rights: GFX_MAP_RIGHT_READ,
            flags: 0,
        };
        assert_eq!(validate_map_gpu(&client, &msg), Err(GfxStatus::NotBound));
    }

    #[test]
    fn adr002_map_gpu_rejects_overlapping_range() {
        let mut client = alloc_client(1 << 30, 1, 64 * 1024, CachePolicy::WriteBack);
        let first = MapGpuMsg {
            gpuva: 0x1000,
            vmo: GfxHandle {
                kind: GfxHandleKind::Vmo,
                id: 1,
                rights: 0,
            },
            len: 4096,
            rights: GFX_MAP_RIGHT_READ,
            flags: 0,
        };
        assert_eq!(validate_map_gpu(&client, &first), Ok(()));
        record_map_gpu(&mut client, &first, 0);
        // Overlapping mapping at the same GPUVA.
        let second = MapGpuMsg {
            gpuva: 0x2000,
            vmo: GfxHandle {
                kind: GfxHandleKind::Vmo,
                id: 1,
                rights: 0,
            },
            len: 4096,
            rights: GFX_MAP_RIGHT_READ,
            flags: 0,
        };
        assert_eq!(validate_map_gpu(&client, &second), Ok(()));
        // Fully overlapping: same base.
        let overlap = MapGpuMsg {
            gpuva: 0x1000,
            vmo: GfxHandle {
                kind: GfxHandleKind::Vmo,
                id: 1,
                rights: 0,
            },
            len: 4096,
            rights: GFX_MAP_RIGHT_READ,
            flags: 0,
        };
        assert_eq!(
            validate_map_gpu(&client, &overlap),
            Err(GfxStatus::BadGpuVa)
        );
    }

    #[test]
    fn adr006_alloc_within_budget() {
        let client = ClientGpuState::new(1024);
        assert_eq!(validate_alloc_vmo(&client, 512), Ok(()));
    }

    #[test]
    fn adr006_alloc_exceeds_budget() {
        let client = ClientGpuState::new(1024);
        assert_eq!(
            validate_alloc_vmo(&client, 1025),
            Err(GfxStatus::OutOfMemory)
        );
    }

    #[test]
    fn adr006_alloc_rejects_zero() {
        let client = ClientGpuState::new(1024);
        assert_eq!(validate_alloc_vmo(&client, 0), Err(GfxStatus::InvalidArg));
    }

    #[test]
    fn adr006_record_alloc_accumulates() {
        let mut client = ClientGpuState::new(1024);
        record_alloc(&mut client, 1, 256, CachePolicy::WriteBack);
        record_alloc(&mut client, 2, 256, CachePolicy::WriteBack);
        assert_eq!(client.allocated_bytes, 512);
        assert_eq!(validate_alloc_vmo(&client, 512), Ok(()));
        assert_eq!(
            validate_alloc_vmo(&client, 513),
            Err(GfxStatus::OutOfMemory)
        );
    }

    #[test]
    fn present_requires_mapped_surface() {
        let mut client = ClientGpuState::new(1 << 30);
        record_alloc(&mut client, 1, 64 * 1024, CachePolicy::WriteBack);
        let msg = MapGpuMsg {
            gpuva: 0x1000,
            vmo: GfxHandle {
                kind: GfxHandleKind::Vmo,
                id: 1,
                rights: 0,
            },
            len: 4096,
            rights: GFX_MAP_RIGHT_READ | GFX_MAP_RIGHT_WRITE | GFX_MAP_RIGHT_EXECUTE,
            flags: 0,
        };
        record_map_gpu(&mut client, &msg, 0);
        assert_eq!(validate_present(&client, 1), Ok(()));
        assert_eq!(validate_present(&client, 999), Err(GfxStatus::NotBound));
    }
}
