//! Intel VT-d Interrupt Remapping (IR) codecs — host-testable, forbid unsafe.
//!
//! Covers the single-level Interrupt Remapping Table (IRT) used by
//! Stage N.3 (`PCI Isolated Profile`) to prevent MSI/MSI-X vector spoofing:
//! - `IRTA_REG` (0xB8) base + size (`S` field) encoding,
//! - 128-bit `Irte` (Remapped format, `P=1, IM=0`) with `vector`, `dst`,
//!   `sid` / `svt=01` / `sq=0` source validation,
//! - `GCMD.SIRTP` / `GCMD.IRE` and `GSTS.IRTPS` / `GSTS.IRES` polling.
//!
//! AMD-Vi interrupt controls live in `amd_vi::AmdViDte` (IV / IntCtl / IRT
//! pointer); the unified per-lease IR domain table here tracks the
//! allocated `Irte` index per lease, while the actual hardware programming
//! is in `huesos-arch::x86_64::vtd` / `amd_vi`.
//! See `docs/IOMMU_VTD.md` § N.3 and Intel VT-d Spec §5.1, §9.9.

use crate::{VtdError, PAGE_SIZE_4K, PHYS_ADDR_MASK_52};

/// VT-d `IRTA_REG` offset from `register_base` (64-bit, RW).
pub const REG_IRTA: usize = 0xB8;

/// `GCMD` / `GSTS`: Set Interrupt Remapping Table Pointer (`SIRTP` / `IRTPS`).
pub const GCMD_SIRTP: u32 = 1 << 24;
/// `GCMD` / `GSTS`: Interrupt Remapping Enable (`IRE` / `IRES`).
pub const GCMD_IRE: u32 = 1 << 25;

/// `IRTA_REG` size field `S` (bits 3:0): table size = `2^(S+1)` entries
/// (`S=7` → 256 entries = 4 KiB, `S=15` → 65536 entries = 1 MiB).
pub const IRTA_S_MASK: u64 = 0xF;
/// Maximum `S` (64K entries).
pub const IRTA_S_MAX: u64 = 15;
/// Minimum `S` we program (256 entries = 4 KiB) for QEMU / small configs.
pub const IRTA_S_256: u64 = 7;
/// IRTA must be 4 KiB aligned; low 12 bits are `S` + reserved.
pub const IRTA_ALIGN: u64 = PAGE_SIZE_4K;

/// Remapped MSI Address (`u32`) and Data (`u32`) helpers.
///
/// When `IRE=1`, MSI/MSI-X must be programmed in Remapped format (Addr
/// bit4=1). For single-vector use (`SHV=0`), `interrupt_index = Handle`.
/// For multi-vector (N=2^n), `SHV=1` and `Data[log2 N -1:0]` carries sub-handle.
pub const MSI_ADDRESS_BASE: u32 = 0xFEE0_0000;
pub const REMAPPED_FMT_BIT: u32 = 1 << 4;
pub const SHV_BIT: u32 = 1 << 3;

/// Encode a Remapped-format MSI address for `handle` (IRTE index) and `shv`.
/// `shv=true` indicates `Data` subhandle will carry vector offset (multi-MSI).
pub const fn encode_remapped_msi_address(handle: u16, shv: bool) -> u32 {
    let h = handle as u32;
    let low_handle = (h & 0x7FFF) << 5;
    let high_handle = ((h >> 15) & 1) << 2;
    let shv_bit = if shv { SHV_BIT } else { 0 };
    MSI_ADDRESS_BASE | low_handle | REMAPPED_FMT_BIT | shv_bit | high_handle
}

/// Encode MSI Data for remapped format: `0` when `SHV=0`, `subhandle` when `SHV=1`.
pub const fn encode_remapped_msi_data(subhandle: u16, shv: bool) -> u32 {
    if shv {
        subhandle as u32
    } else {
        0
    }
}

/// Decode Handle from a remapped MSI address (inverse of `encode_remapped_msi_address`).
pub const fn decode_remapped_handle(addr: u32) -> u16 {
    let low = ((addr >> 5) & 0x7FFF) as u16;
    let high = ((addr >> 2) & 1) as u16;
    low | (high << 15)
}

/// True iff `addr` is in Remapped Format (bit4=1 and top is 0xFEE).
pub const fn is_remapped_msi_address(addr: u32) -> bool {
    (addr & 0xFFF0_0000) == 0xFEE0_0000 && (addr & REMAPPED_FMT_BIT) != 0
}

/// Encode `IRTA_REG` value for `base_phys` (4 KiB aligned) and `s` (`S` field).
/// Returns `Err(InvalidAddress)` if misaligned or `S` out of range.
pub const fn encode_irta(base_phys: u64, s: u64) -> Result<u64, VtdError> {
    if base_phys == 0
        || (base_phys & (IRTA_ALIGN - 1)) != 0
        || (base_phys & !PHYS_ADDR_MASK_52) != 0
    {
        return Err(VtdError::InvalidAddress);
    }
    if s > IRTA_S_MAX {
        return Err(VtdError::InvalidRange);
    }
    Ok((base_phys & PHYS_ADDR_MASK_52) | (s & IRTA_S_MASK))
}

/// Decode `IRTA_REG` base address (bits 63:12).
pub const fn decode_irta_base(irta: u64) -> u64 {
    irta & PHYS_ADDR_MASK_52
}

/// Decode `IRTA_REG` `S` field (bits 3:0).
pub const fn decode_irta_s(irta: u64) -> u64 {
    irta & IRTA_S_MASK
}

/// Number of IRTE entries for `S`.
pub const fn irta_entry_count(s: u64) -> usize {
    // S encodes log2(entries) - 1 → entries = 1 << (S+1)
    // For S=15 → 65536, S=7 → 256. Clamp shift to avoid overflow.
    if s > 31 {
        0
    } else {
        1usize << (s + 1)
    }
}

/// VT-d delivery mode (bits 10:8 of IRTE lo, remapped format).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum DeliveryMode {
    Fixed = 0b000,
    LowestPriority = 0b001,
    SMI = 0b010,
    NMI = 0b100,
    INIT = 0b101,
    ExtINT = 0b111,
}

/// Source Validation Type (bits 83:82 of IRTE hi).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum SourceValidation {
    /// No validation (`SVT=00`): any requester may use this IRTE.
    None = 0b00,
    /// `SID` must match requester BDF (`SVT=01`).
    VerifySid = 0b01,
    /// `SID` must match requester BDF, qualify sub-handle (`SVT=10`, not used in HuesOS).
    VerifySidSq = 0b10,
}

/// 128-bit VT-d Interrupt Remapping Table Entry (IRTE), Remapped format (`IM=0`).
///
/// Layout (remapped, per Spec §9.9 and `include/linux/dmar.h`):
/// - `lo` bits 63:0:
///   - 0: `P` (Present)
///   - 1: `FPD` (Fault Processing Disable)
///   - 7:2 reserved
///   - 10:8 `Delivery Mode`
///   - 11 `Destination Mode` (0=Physical, 1=Logical)
///   - 12 `RH` (Redirection Hint)
///   - 13 `TM` (Trigger Mode: 0 Edge, 1 Level)
///   - 15 `IM` (0 Remapped, 1 Posted) — must be 0 for HuesOS N.3
///   - 23:16 `Vector`
///   - 31:24 reserved
///   - 63:32 `Destination ID` (x2APIC 32-bit `DST` for N.3)
/// - `hi` bits 63:0 (IRTE bits 127:64):
///   - 15:0 `SID` (Source ID BDF `bus<<8 | devfn`)
///   - 17:16 `SQ` (Source Qualification, 0 = verify exact)
///   - 19:18 `SVT` (Source Validation Type)
///   - 63:20 reserved
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub struct Irte {
    pub lo: u64,
    pub hi: u64,
}

impl Irte {
    /// Empty (Present = 0) — hardware blocks all MSI targeting this index.
    pub const EMPTY: Self = Self { lo: 0, hi: 0 };

    /// Encode a present remapped IRTE.
    ///
    /// * `vector` — IDT vector (0..255) as programmed in the IDT / IOAPIC RTE.
    /// * `dest_apic_id` — x2APIC destination (BSP = 0 on UP, real APIC ID on SMP).
    /// * `sid` — requester BDF `(bus<<8 | devfn)` used when `svt = VerifySid`.
    /// * `svt` — source validation; HuesOS N.3 always uses `VerifySid` for isolation.
    ///
    /// Fixed fields for HuesOS Isolated profile:
    /// `FPD=0, DM=Fixed, DstMode=Physical, RH=0, TM=Edge, IM=0`.
    pub const fn remapped(
        vector: u8,
        dest_apic_id: u32,
        sid: u16,
        svt: SourceValidation,
    ) -> Result<Self, VtdError> {
        // vector 0 is reserved / spurious on x86; still encodable but we treat as valid
        // for the codec — policy layer may reject it.
        let lo = 1u64                     // P
            | ((vector as u64) << 16)     // Vector 23:16
            | ((dest_apic_id as u64) << 32); // DST 63:32 (x2APIC)
                                             // FPD=0, DM=000, DSTMode=0, RH=0, TM=0, IM=0 are zero
        let hi = (sid as u64)              // SID 15:0
            | ((svt as u64) << 18); // SVT at bits 19:18? layout is 82:83 spec → 18:19 hi?
                                    // We map SVT to bits 18:19 of hi (82:83 globally)
                                    // SQ=00 stays 0
        Ok(Self { lo, hi })
    }

    /// Present bit.
    pub const fn is_present(self) -> bool {
        (self.lo & 1) != 0
    }

    /// Vector field (23:16).
    pub const fn vector(self) -> u8 {
        ((self.lo >> 16) & 0xFF) as u8
    }

    /// Destination ID (63:32) raw.
    pub const fn dest(self) -> u32 {
        ((self.lo >> 32) & 0xFFFF_FFFF) as u32
    }

    /// SID (15:0 of hi).
    pub const fn sid(self) -> u16 {
        (self.hi & 0xFFFF) as u16
    }

    /// SVT (19:18 of hi, mapping 82:83 globally).
    pub const fn svt(self) -> u8 {
        ((self.hi >> 18) & 0b11) as u8
    }

    /// Encode to 16 bytes little-endian (as DMA-writable to IR table frame).
    pub const fn to_bytes(self) -> [u8; 16] {
        let mut out = [0u8; 16];
        // manual little-endian split without loops (const fn)
        out[0] = self.lo as u8;
        out[1] = (self.lo >> 8) as u8;
        out[2] = (self.lo >> 16) as u8;
        out[3] = (self.lo >> 24) as u8;
        out[4] = (self.lo >> 32) as u8;
        out[5] = (self.lo >> 40) as u8;
        out[6] = (self.lo >> 48) as u8;
        out[7] = (self.lo >> 56) as u8;
        out[8] = self.hi as u8;
        out[9] = (self.hi >> 8) as u8;
        out[10] = (self.hi >> 16) as u8;
        out[11] = (self.hi >> 24) as u8;
        out[12] = (self.hi >> 32) as u8;
        out[13] = (self.hi >> 40) as u8;
        out[14] = (self.hi >> 48) as u8;
        out[15] = (self.hi >> 56) as u8;
        out
    }

    pub fn from_bytes(bytes: &[u8; 16]) -> Self {
        let lo = u64::from_le_bytes([
            bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7],
        ]);
        let hi = u64::from_le_bytes([
            bytes[8], bytes[9], bytes[10], bytes[11], bytes[12], bytes[13], bytes[14], bytes[15],
        ]);
        Self { lo, hi }
    }
}

/// Kind of interrupt source an IRTE validates.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum IrSourceKind {
    /// PCI MSI/MSI-X: `sid_bdf` validated with `SVT=01`.
    Pci { bdf: u16 },
    /// IOAPIC GSI: `SVT=00` (no BDF validation), `gsi` kept for diagnostics.
    IoApic { gsi: u32 },
}

/// Per-lease Interrupt Remapping context tracked alongside DMA `DomainTable`.
///
/// Each active `DeviceLease` that requested MSI/MSI-X gets one `IRTE` index
/// (Handle `0..entries-1`), or `N` contiguous indices for multi-vector MSI.
/// For IOAPIC dynamic reservation (`dynamic_ioapic` policy) the record uses
/// `source = IoApic` with `SVT=00`. Host-side policy ensures distinct leases
/// never alias the same `Handle` / `BDF` validation, and that `handle 0` is
/// reserved for the blocked `IRTE::EMPTY`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct IrRecord {
    pub active: bool,
    pub lease_koid: u64,
    pub lease_generation: u64,
    pub sid_bdf: u16,
    pub handle: u16,       // base IRTE index (Handle)
    pub handle_count: u16, // N contiguous IRTEs (1..=32, power-of-two for MSI)
    pub vector: u8,        // base vector
    pub vector_count: u16,
    pub dest_apic_id: u32,
    pub is_ioapic: bool,
    pub ioapic_gsi: u32,
}

impl IrRecord {
    pub const EMPTY: Self = Self {
        active: false,
        lease_koid: 0,
        lease_generation: 0,
        sid_bdf: 0,
        handle: 0,
        handle_count: 0,
        vector: 0,
        vector_count: 0,
        dest_apic_id: 0,
        is_ioapic: false,
        ioapic_gsi: 0,
    };
    pub const fn source_kind(self) -> Option<IrSourceKind> {
        if !self.active {
            return None;
        }
        if self.is_ioapic {
            Some(IrSourceKind::IoApic {
                gsi: self.ioapic_gsi,
            })
        } else {
            Some(IrSourceKind::Pci { bdf: self.sid_bdf })
        }
    }
}

impl Default for IrRecord {
    fn default() -> Self {
        Self::EMPTY
    }
}

/// Fixed-capacity IR table state (mirrors `DomainTable` sizing).
pub const MAX_ACTIVE_IR: usize = 64;

#[derive(Clone, Copy, Debug)]
pub struct IrTable {
    slots: [IrRecord; MAX_ACTIVE_IR],
    active_count: u32,
    next_handle: u16, // bump allocator, skips 0 (blocked)
}

impl Default for IrTable {
    fn default() -> Self {
        Self::new()
    }
}

impl IrTable {
    pub const fn new() -> Self {
        Self {
            slots: [IrRecord::EMPTY; MAX_ACTIVE_IR],
            active_count: 0,
            next_handle: 1,
        }
    }

    pub const fn active_count(&self) -> u32 {
        self.active_count
    }

    pub const fn slots(&self) -> &[IrRecord; MAX_ACTIVE_IR] {
        &self.slots
    }

    /// Allocate an IR handle for `(lease_koid, generation)` bound to `sid_bdf`.
    /// Returns `(slot_index, handle)`. Fails if `handle` space exhausted or
    /// `sid_bdf` already owned by another lease.
    pub fn allocate(
        &mut self,
        lease_koid: u64,
        lease_generation: u64,
        sid_bdf: u16,
        vector: u8,
        dest_apic_id: u32,
        max_handles: usize,
    ) -> Result<(usize, u16), VtdError> {
        self.allocate_n(
            lease_koid,
            lease_generation,
            sid_bdf,
            vector,
            dest_apic_id,
            1,
            max_handles,
        )
        .map(|(idx, base, _)| (idx, base))
    }

    /// Allocate `count` contiguous IR handles (power-of-two, `1..=32`) for
    /// multi-vector MSI. Base handle is aligned to `count`. Returns
    /// `(slot_index, base_handle, count)`.
    #[allow(clippy::too_many_arguments)] // mirrors VT-d IRTE field set
    pub fn allocate_n(
        &mut self,
        lease_koid: u64,
        lease_generation: u64,
        sid_bdf: u16,
        vector: u8,
        dest_apic_id: u32,
        count: usize,
        max_handles: usize,
    ) -> Result<(usize, u16, usize), VtdError> {
        if count == 0 || count > 32 || (count & (count - 1)) != 0 {
            return Err(VtdError::InvalidRange);
        }
        if count > max_handles {
            return Err(VtdError::DomainIdOutOfRange);
        }
        // unique BDF check (PCI only; IOAPIC uses separate allocate_ioapic)
        let mut i = 0;
        while i < MAX_ACTIVE_IR {
            let r = self.slots[i];
            if r.active
                && !r.is_ioapic
                && r.sid_bdf == sid_bdf
                && (r.lease_koid != lease_koid || r.lease_generation != lease_generation)
            {
                return Err(VtdError::IsolationGroupConflict);
            }
            i += 1;
        }
        let mut free = None;
        let mut j = 0;
        while j < MAX_ACTIVE_IR {
            if !self.slots[j].active {
                free = Some(j);
                break;
            }
            j += 1;
        }
        let slot_idx = free.ok_or(VtdError::DomainTableFull)?;
        // bump handle, skip 0, keep base aligned to count
        let mut attempts = 0usize;
        let mut handle = self.next_handle;
        loop {
            if handle == 0 {
                handle = 1;
            }
            // align base
            let mis = (handle as usize) % count;
            if mis != 0 {
                handle = handle.wrapping_add((count - mis) as u16);
                if handle == 0 {
                    handle = count as u16;
                }
            }
            if (handle as usize) + count > max_handles {
                handle = count as u16; // wrap to first aligned
                if handle == 0 {
                    handle = 1;
                }
            }
            // check N contiguous not in use (and not covering handle 0)
            let mut ok = true;
            if handle == 0 {
                ok = false;
            } else {
                let mut off = 0usize;
                while off < count {
                    let h = handle.wrapping_add(off as u16);
                    if h == 0 {
                        ok = false;
                        break;
                    }
                    let mut k = 0;
                    while k < MAX_ACTIVE_IR {
                        let rec = self.slots[k];
                        if rec.active {
                            let mut roff = 0usize;
                            while roff < rec.handle_count as usize {
                                if rec.handle.wrapping_add(roff as u16) == h {
                                    ok = false;
                                    break;
                                }
                                roff += 1;
                            }
                            if !ok {
                                break;
                            }
                        }
                        k += 1;
                    }
                    if !ok {
                        break;
                    }
                    off += 1;
                }
            }
            if ok {
                break;
            }
            handle = handle.wrapping_add(count as u16);
            attempts += 1;
            if attempts > max_handles + MAX_ACTIVE_IR {
                return Err(VtdError::DomainIdOutOfRange);
            }
        }
        self.slots[slot_idx] = IrRecord {
            active: true,
            lease_koid,
            lease_generation,
            sid_bdf,
            handle,
            handle_count: count as u16,
            vector,
            vector_count: count as u16,
            dest_apic_id,
            is_ioapic: false,
            ioapic_gsi: 0,
        };
        self.active_count = self.active_count.saturating_add(1);
        self.next_handle = handle.wrapping_add(count as u16);
        if self.next_handle == 0 {
            self.next_handle = 1;
        }
        Ok((slot_idx, handle, count))
    }

    /// Dynamic IOAPIC GSI reservation (SVT=00, no BDF validation).
    pub fn allocate_ioapic(
        &mut self,
        gsi: u32,
        vector: u8,
        dest_apic_id: u32,
        max_handles: usize,
    ) -> Result<(usize, u16), VtdError> {
        // unique GSI check
        let mut i = 0;
        while i < MAX_ACTIVE_IR {
            let r = self.slots[i];
            if r.active && r.is_ioapic && r.ioapic_gsi == gsi {
                return Err(VtdError::IsolationGroupConflict);
            }
            i += 1;
        }
        let mut free = None;
        let mut j = 0;
        while j < MAX_ACTIVE_IR {
            if !self.slots[j].active {
                free = Some(j);
                break;
            }
            j += 1;
        }
        let slot_idx = free.ok_or(VtdError::DomainTableFull)?;
        // bump single handle (IOAPIC always single)
        let mut attempts = 0usize;
        let mut handle = self.next_handle;
        loop {
            if handle == 0 {
                handle = 1;
            }
            if (handle as usize) >= max_handles {
                handle = 1;
            }
            let mut in_use = false;
            let mut k = 0;
            while k < MAX_ACTIVE_IR {
                let rec = self.slots[k];
                if rec.active {
                    let mut off = 0usize;
                    while off < rec.handle_count as usize {
                        if rec.handle.wrapping_add(off as u16) == handle {
                            in_use = true;
                            break;
                        }
                        off += 1;
                    }
                    if in_use {
                        break;
                    }
                }
                k += 1;
            }
            if !in_use {
                break;
            }
            handle = handle.wrapping_add(1);
            attempts += 1;
            if attempts > max_handles + MAX_ACTIVE_IR {
                return Err(VtdError::DomainIdOutOfRange);
            }
        }
        self.slots[slot_idx] = IrRecord {
            active: true,
            lease_koid: 0xFFFF_FFFF_0000_0000 | u64::from(gsi),
            lease_generation: 0,
            sid_bdf: 0,
            handle,
            handle_count: 1,
            vector,
            vector_count: 1,
            dest_apic_id,
            is_ioapic: true,
            ioapic_gsi: gsi,
        };
        self.active_count = self.active_count.saturating_add(1);
        self.next_handle = handle.wrapping_add(1);
        if self.next_handle == 0 {
            self.next_handle = 1;
        }
        Ok((slot_idx, handle))
    }

    pub fn find_by_lease(&self, lease_koid: u64, lease_generation: u64) -> Option<usize> {
        let mut i = 0;
        while i < MAX_ACTIVE_IR {
            let r = &self.slots[i];
            if r.active && r.lease_koid == lease_koid && r.lease_generation == lease_generation {
                return Some(i);
            }
            i += 1;
        }
        None
    }

    pub fn release(&mut self, lease_koid: u64, lease_generation: u64) -> Option<IrRecord> {
        let idx = self.find_by_lease(lease_koid, lease_generation)?;
        let rec = self.slots[idx];
        self.slots[idx] = IrRecord::EMPTY;
        self.active_count = self.active_count.saturating_sub(1);
        Some(rec)
    }

    pub fn release_ioapic(&mut self, gsi: u32) -> Option<IrRecord> {
        let mut i = 0;
        while i < MAX_ACTIVE_IR {
            let r = self.slots[i];
            if r.active && r.is_ioapic && r.ioapic_gsi == gsi {
                self.slots[i] = IrRecord::EMPTY;
                self.active_count = self.active_count.saturating_sub(1);
                return Some(r);
            }
            i += 1;
        }
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn irta_encode() {
        assert_eq!(encode_irta(0, 7), Err(VtdError::InvalidAddress));
        assert_eq!(encode_irta(0x1000, 16), Err(VtdError::InvalidRange));
        assert_eq!(encode_irta(0x1001, 7), Err(VtdError::InvalidAddress));
        let Ok(irta) = encode_irta(0x0020_0000, IRTA_S_256) else {
            return;
        };
        assert_eq!(decode_irta_base(irta), 0x0020_0000);
        assert_eq!(decode_irta_s(irta), 7);
        assert_eq!(irta_entry_count(7), 256);
        assert_eq!(irta_entry_count(15), 65536);
    }

    #[test]
    fn remapped_msi_address_codec() {
        // Single vector: SHV=0, handle=5
        let addr = encode_remapped_msi_address(5, false);
        assert!(is_remapped_msi_address(addr));
        assert_eq!(decode_remapped_handle(addr), 5);
        assert_eq!(encode_remapped_msi_data(0, false), 0);
        // Multi-vector: handle=0x8000 (top bit set)
        let addr2 = encode_remapped_msi_address(0x8000, true);
        assert_eq!(decode_remapped_handle(addr2), 0x8000);
        assert!(addr2 & SHV_BIT != 0);
        assert_eq!(encode_remapped_msi_data(3, true), 3);
        // Compatibility format is not remapped
        assert!(!is_remapped_msi_address(0xFEE0_0000 | (1 << 12)));
    }

    #[test]
    fn irte_remapped_codec() {
        let Ok(irte) = Irte::remapped(0x20, 0, 0x0020, SourceValidation::VerifySid) else {
            return;
        };
        assert!(irte.is_present());
        assert_eq!(irte.vector(), 0x20);
        assert_eq!(irte.dest(), 0);
        assert_eq!(irte.sid(), 0x0020);
        assert_eq!(irte.svt(), 0b01);
        let bytes = irte.to_bytes();
        let back = Irte::from_bytes(&bytes);
        assert_eq!(irte, back);
        assert_eq!(Irte::EMPTY.is_present(), false);
    }

    #[test]
    fn ir_table_alloc_release() {
        let mut tbl = IrTable::new();
        let Ok((idx, h)) = tbl.allocate(100, 1, 0x0010, 0x30, 0, 256) else {
            return;
        };
        assert_eq!(h, 1);
        assert_eq!(tbl.active_count(), 1);
        // same BDF different lease → conflict
        assert_eq!(
            tbl.allocate(101, 1, 0x0010, 0x31, 0, 256),
            Err(VtdError::IsolationGroupConflict)
        );
        // release and reuse BDF
        let Some(rec) = tbl.release(100, 1) else {
            return;
        };
        assert_eq!(rec.handle, h);
        assert_eq!(tbl.active_count(), 0);
        let Ok((_, h2)) = tbl.allocate(101, 1, 0x0010, 0x31, 0, 256) else {
            return;
        };
        assert_eq!(h2, 2); // bumped
        assert_eq!(idx, 0);
        let _ = h2;
    }

    #[test]
    fn ir_table_alloc_contiguous() {
        let mut tbl = IrTable::new();
        // single then contiguous 4
        let Ok((_, h1)) = tbl.allocate(10, 1, 0x0010, 0x30, 0, 256) else {
            return;
        };
        assert_eq!(h1, 1);
        let Ok((_, base4, cnt)) = tbl.allocate_n(11, 1, 0x0020, 0x40, 0, 4, 256) else {
            return;
        };
        assert_eq!(cnt, 4);
        assert_eq!(base4 % 4, 0);
        assert!(base4 != 1);
        // IOAPIC dynamic
        let Ok((_, h_io)) = tbl.allocate_ioapic(1, 0x21, 0, 256) else {
            return;
        };
        assert!(h_io != h1 && h_io != base4);
        let Some(released) = tbl.release_ioapic(1) else {
            return;
        };
        assert_eq!(released.handle, h_io);
        assert_eq!(tbl.active_count(), 2);
    }
}
