//! Snapshot-bound PCI configuration mint authority ABI (AP-8).
//!
//! HuesOS never lets ring 3 name a raw physical range for PCI
//! configuration access. Instead, the firmware publishes its ECAM windows
//! in the `MCFG` table; the boot kernel snapshots the validated archive,
//! the isolated ACPI manager re-decodes `MCFG` and publishes a bounded
//! `HMCF` image, and DriverManager retains it for the current supervised
//! generation. This module defines the **request** a caller presents to
//! turn that retained evidence into capabilities, and the pure cross-check
//! the kernel applies before minting anything.
//!
//! The request never carries a physical address. It carries the firmware
//! snapshot identity and the supervised producer generation bound by the
//! `HMCF` image itself, so a stale archive or a replayed generation cannot
//! be used to mint authority for another boot's firmware layout.
//!
//! ## What the kernel checks (in order)
//!
//! 1. the caller presented the unique `PciConfigMint` resource handle;
//! 2. the `HMCF` bytes decode and validate (format, sizes, canonical order,
//!    checksum — see [`crate::hmcf`]);
//! 3. the image's `firmware_snapshot_id` equals both the request's and the
//!    identity the boot kernel stashed from its own archive-v2 build, and
//!    the image's `producer_generation` equals the request's;
//! 4. every `HMCF` record matches **exactly** one window the boot kernel
//!    independently decoded from the bound archive's `MCFG` (same segment,
//!    same bus range, same base, same span) — a subset is fine, every
//!    record is mandatory; anything else is rejected, including widened
//!    or otherwise reshaped requests;
//! 5. no minted window byte overlaps general-purpose usable RAM: a
//!    declared span that crosses into RAM is clamped to its RAM-free
//!    bus prefix (see [`ram_safe_prefix`]); only a window whose first
//!    bus page already aliases RAM is rejected outright. Firmware on AMD
//!    platforms publishes oversized `MCFG` allocations (e.g. base
//!    `0xF800_0000`, buses `0..=255`) whose upper half lies in above-4 GiB
//!    system memory and is not physically decodable;
//! 6. the range is not already held (an exact duplicate request fails as
//!    [`crate::ErrorCode::Busy`]).
//!
//! Checksums in `HMCF` and `MCFG` are consistency checks, not
//! authentication; authenticity comes from the immutable VMOs and the
//! kernel's independent decoding of the boot archive. Generation
//! freshness relative to the *live* supervisor is enforced by
//! DriverManager, which owns the supervision timeline; the kernel
//! enforces the archive/snapshot binding and the window equality.

use crate::hmcf::{HmcfRecord, HmcfView};
use crate::HandleValue;

/// Wire version of [`PciConfigMintRequest`].
pub const MINT_REQUEST_VERSION: u16 = 1;
/// Mint one read-only `Mmio` capability per window carried by the
/// bound `HMCF` image.
pub const MINT_KIND_ECAM_WINDOWS: u16 = 1;
/// Mint the fixed legacy configuration I/O-port authority
/// (`0xCF8..0x100`, mechanism #1) for PCI segment 0.
pub const MINT_KIND_LEGACY_CF8_CFC: u16 = 2;
/// Upgrade ECAM windows to read-write `Mmio` capabilities after validated
/// `HPCI` roots and B.4 write-policy gating (AP-17).
pub const MINT_KIND_ECAM_WINDOWS_RW: u16 = 3;
/// Base of the fixed legacy configuration I/O-port window.
pub const LEGACY_CF8_CFC_BASE: u64 = 0x0CF8;
/// Width of the fixed legacy configuration I/O-port window: `0xCF8`
/// (address) through `0xCFF` (data) inclusive.
pub const LEGACY_CF8_CFC_LEN: u64 = 8;
/// Encoded size of [`PciConfigMintRequest`].
pub const MINT_REQUEST_BYTES: usize = 32;

/// Bounded mint request. Passed by pointer to
/// [`crate::Syscall::PciConfigMint`].
#[repr(C)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PciConfigMintRequest {
    /// Must equal [`MINT_REQUEST_VERSION`].
    pub version: u16,
    /// One of [`MINT_KIND_ECAM_WINDOWS`], [`MINT_KIND_LEGACY_CF8_CFC`], or
    /// [`MINT_KIND_ECAM_WINDOWS_RW`]; anything else is rejected.
    pub kind: u16,
    /// Reserved; must be zero.
    pub reserved: u32,
    /// Firmware snapshot identity the caller expects to be bound to the
    /// `HMCF` image. Must equal both the image's and the kernel-stashed
    /// archive-v2 identity.
    pub firmware_snapshot_id: u64,
    /// Supervised producer generation the caller expects to be bound to
    /// the `HMCF` image. Must equal the image's.
    pub producer_generation: u64,
    /// Caller-owned, read-only handle to the `HMCF` image.
    pub hmcf_vmo: HandleValue,
}

impl Default for PciConfigMintRequest {
    fn default() -> Self {
        Self {
            version: MINT_REQUEST_VERSION,
            kind: MINT_KIND_ECAM_WINDOWS,
            reserved: 0,
            firmware_snapshot_id: 0,
            producer_generation: 0,
            hmcf_vmo: 0,
        }
    }
}

/// Structural rejection reasons for [`PciConfigMintRequest::validate`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum MintRequestError {
    /// Unsupported `version`.
    Version,
    /// `kind` is not one of the defined mint kinds.
    Kind,
    /// Reserved field non-zero.
    Reserved,
    /// `firmware_snapshot_id` or `producer_generation` is zero.
    Identity,
    /// `hmcf_vmo` is not a legal (non-zero) handle value.
    Handle,
}

impl PciConfigMintRequest {
    /// Validate the fixed parts of the request. Does not look at the
    /// `HMCF` image itself; the kernel performs that against the VMO.
    pub const fn validate(&self) -> Result<(), MintRequestError> {
        if self.version != MINT_REQUEST_VERSION {
            return Err(MintRequestError::Version);
        }
        if !matches!(
            self.kind,
            MINT_KIND_ECAM_WINDOWS | MINT_KIND_LEGACY_CF8_CFC | MINT_KIND_ECAM_WINDOWS_RW
        ) {
            return Err(MintRequestError::Kind);
        }
        if self.reserved != 0 {
            return Err(MintRequestError::Reserved);
        }
        if self.firmware_snapshot_id == 0 || self.producer_generation == 0 {
            return Err(MintRequestError::Identity);
        }
        if self.hmcf_vmo == 0 {
            return Err(MintRequestError::Handle);
        }
        Ok(())
    }
}

/// One validated config-window allocation from the bound archive's
/// `MCFG` table, as decoded by the boot kernel. This is the kernel's
/// independent view the `HMCF` image must agree with exactly.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct EcamAllocation {
    /// PCI segment group.
    pub segment: u16,
    /// First bus number covered by the window.
    pub start_bus: u8,
    /// Last bus number covered by the window.
    pub end_bus: u8,
    /// Physical base of the ECAM window (page/MiB aligned).
    pub ecam_base: u64,
    /// Window width in bytes; always `(end_bus - start_bus + 1) * 1 MiB`.
    pub span_bytes: u64,
}

impl EcamAllocation {
    /// Whether `record` names exactly this allocation — same segment,
    /// same bus range, same base, same span.
    pub const fn matches_record(&self, record: &HmcfRecord) -> bool {
        record.segment == self.segment
            && record.start_bus == self.start_bus
            && record.end_bus == self.end_bus
            && record.ecam_base == self.ecam_base
            && record.span_bytes == self.span_bytes
    }
}

/// Failure of the `HMCF` ↔ bound-`MCFG` cross-check.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CrossCheckError {
    /// No window in the bound `MCFG` matches an `HMCF` record exactly.
    /// This covers widening, shifting, reshaping, and replaying a
    /// record that does not belong to this firmware snapshot.
    UnknownWindow {
        /// Index of the offending record in canonical wire order.
        record_index: usize,
    },
    /// A minted window overlaps general-purpose usable RAM at its first
    /// bus page, so no RAM-free prefix exists. Crossings further into the
    /// span are clamped by [`ram_safe_prefix`] instead of rejected.
    RamAlias {
        /// Index of the offending record in canonical wire order.
        record_index: usize,
    },
}

/// Verify that every record of `view` is exactly backed by one window in
/// `windows`.
///
/// `windows` must come from the boot kernel's own decode of the bound
/// archive's `MCFG` (at most [`crate::hmcf::MAX_RECORDS`] entries).
/// Returns the number of records validated (equal to
/// `view.record_count()`).
///
/// Subset semantics: the image may claim fewer windows than the `MCFG`
/// publishes (a producer may legitimately withhold a window it has no
/// use for); it may never claim one the `MCFG` does not publish, nor
/// reshape one it does.
///
/// RAM safety is a separate, per-record step: the mint clamps every
/// matched record to its [`ram_safe_prefix`] before creating a resource.
pub fn verify_hmcf_against_mcfg(
    view: &HmcfView<'_>,
    windows: &[EcamAllocation],
) -> Result<usize, CrossCheckError> {
    for (record_index, record) in view.records().enumerate() {
        let matched = windows.iter().any(|window| window.matches_record(&record));
        if !matched {
            return Err(CrossCheckError::UnknownWindow { record_index });
        }
    }
    Ok(view.record_count())
}

/// Largest bus-page-multiple prefix of `[base, base+span)` that does not
/// intersect any usable RAM region, or `None` when even the first bus
/// page aliases RAM (or the arithmetic is unrepresentable).
///
/// This is the **strict** variant: a declared window whose very first bus
/// page overlaps usable RAM is rejected outright. Use
/// [`ram_safe_prefix_for_window`] for real firmware, where the boot
/// memory map can misclassify the `MCFG`-declared ECAM aperture itself
/// as usable RAM and the declared aperture must take precedence.
///
/// Real firmware — notably AMD platforms — publishes `MCFG` allocations
/// whose declared bus range extends past the low 4 GiB MMIO hole into
/// above-4 GiB system memory (e.g. base `0xF800_0000`, buses `0..=255`
/// with DRAM starting at `0x1_0000_0000`). The upper buses are not
/// physically reachable there; only the RAM-free prefix of the aperture
/// is. Minting that prefix keeps every mapped byte inside real MMIO
/// while the declared bus range stays intact in `HMCF`/`HPCI`
/// consistency checks.
pub fn ram_safe_prefix(base: u64, span: u64, usable_ram: &[(u64, u64)]) -> Option<u64> {
    let end = base.checked_add(span)?;
    let mut limit = end;
    for &(ram_base, ram_len) in usable_ram {
        if ram_len == 0 {
            continue;
        }
        // An overflowing RAM region is not representable; treat it as
        // covering everything rather than minting something unverifiable.
        let ram_end = ram_base.checked_add(ram_len)?;
        if ram_base < end && base < ram_end {
            let hit = if ram_base > base { ram_base } else { base };
            if hit < limit {
                limit = hit;
            }
        }
    }
    let prefix = limit.checked_sub(base)?;
    // Floor to a whole bus page so the minted extent stays aligned with
    // the ECAM layout even if the RAM boundary is only page-aligned.
    let prefix = prefix - (prefix % crate::hmcf::BUS_BYTES);
    (prefix >= crate::hmcf::BUS_BYTES).then_some(prefix)
}

/// Largest bus-page-multiple prefix of `[base, base+span)` that does not
/// intersect any usable RAM region, **except** where that RAM overlaps a
/// firmware-declared ECAM aperture, which is configuration MMIO rather
/// than general-purpose memory.
///
/// This is the real-hardware variant of [`ram_safe_prefix`]. On genuine
/// AMD platforms the boot memory map can classify the ECAM base itself
/// (e.g. `0xF800_0000`) as usable DRAM even though the `MCFG` table —
/// the authoritative declaration of PCI config windows — names that exact
/// range as configuration space. Treating that overlap as a RAM alias
/// rejects the whole window ([`ram_safe_prefix`] returns `None`), so no
/// PCI device is ever configured and the PCI-E bus never starts on
/// physical hardware. The `MCFG` declaration is authoritative: the
/// portion of any usable-RAM region that overlaps a declared ECAM
/// aperture is excluded from the alias check.
///
/// `reserved` is the set of declared ECAM aperture spans (`(base, len)`),
/// taken from the kernel's own boot-time `MCFG` decode and cross-checked
/// against the `HMCF` image before minting. Any usable RAM *outside*
/// those apertures still clamps the span, so a genuinely over-declared
/// window that crosses into above-4 GiB DRAM keeps its correct prefix.
pub fn ram_safe_prefix_for_window(
    base: u64,
    span: u64,
    usable_ram: &[(u64, u64)],
    reserved: &[(u64, u64)],
) -> Option<u64> {
    let end = base.checked_add(span)?;
    // First address at or after `base` that is usable RAM and not covered
    // by any declared config aperture; the prefix ends there.
    let limit = first_unreserved_ram(base, usable_ram, reserved)
        .unwrap_or(end)
        .min(end);
    let mut prefix = limit.checked_sub(base)?;
    prefix -= prefix % crate::hmcf::BUS_BYTES;
    (prefix >= crate::hmcf::BUS_BYTES).then_some(prefix)
}

/// Smallest address `>= start` that lies in a usable RAM region and is
/// not covered by any declared config aperture, or `None` if none exists.
fn first_unreserved_ram(
    start: u64,
    usable_ram: &[(u64, u64)],
    reserved: &[(u64, u64)],
) -> Option<u64> {
    for &(ram_base, ram_len) in usable_ram {
        if ram_len == 0 {
            continue;
        }
        let ram_end = ram_base.checked_add(ram_len)?;
        if ram_end <= start {
            continue;
        }
        // Candidate: this RAM region beginning at or after `start`.
        let mut cur = if ram_base > start { ram_base } else { start };
        // Skip past every declared config aperture that covers `cur`.
        // The apertures are physically disjoint (the `MCFG` decoder
        // rejects overlapping allocations), so a bounded pass converges;
        // loop defensively for degenerate input.
        let mut advanced = true;
        while advanced {
            advanced = false;
            for &(res_base, res_len) in reserved {
                if res_len == 0 {
                    continue;
                }
                let res_end = res_base.checked_add(res_len)?;
                if res_base <= cur && cur < res_end {
                    cur = res_end;
                    advanced = true;
                }
            }
        }
        if cur < ram_end {
            return Some(cur);
        }
    }
    None
}

#[cfg(test)]
mod tests {
    extern crate alloc;
    use super::*;
    use crate::hmcf::{decode, encode, HmcfRecord, MAX_BYTES, MAX_RECORDS};

    const SNAPSHOT: u64 = 0x1122_3344_5566_7788;
    const GENERATION: u64 = 42;

    const FALLBACK_RECORD: HmcfRecord = HmcfRecord {
        segment: 0,
        start_bus: 0,
        end_bus: 0,
        ecam_base: 0,
        span_bytes: 1 << 20,
        flags: 0,
    };

    macro_rules! decode_or_return {
        ($image:expr) => {
            match decode(&$image) {
                Ok(view) => view,
                Err(_) => {
                    assert!(false, "decode must succeed");
                    return;
                }
            }
        };
    }

    fn record(segment: u16, start_bus: u8, end_bus: u8, ecam_base: u64) -> HmcfRecord {
        match HmcfRecord::new(segment, start_bus, end_bus, ecam_base) {
            Ok(record) => record,
            Err(_) => {
                assert!(false, "record must validate");
                FALLBACK_RECORD
            }
        }
    }

    fn allocation_for(record: &HmcfRecord) -> EcamAllocation {
        EcamAllocation {
            segment: record.segment,
            start_bus: record.start_bus,
            end_bus: record.end_bus,
            ecam_base: record.ecam_base,
            span_bytes: record.span_bytes,
        }
    }

    fn windows_from(records: &[HmcfRecord]) -> [EcamAllocation; MAX_RECORDS as usize] {
        let mut out = [EcamAllocation {
            segment: 0,
            start_bus: 0,
            end_bus: 0,
            ecam_base: 0,
            span_bytes: 1 << 20,
        }; MAX_RECORDS as usize];
        for (index, record) in records.iter().enumerate() {
            out[index] = allocation_for(record);
        }
        out
    }

    fn image(records: &[HmcfRecord]) -> alloc::vec::Vec<u8> {
        let mut out = alloc::vec![0u8; MAX_BYTES];
        match encode(SNAPSHOT, GENERATION, records, &mut out) {
            Ok(len) => {
                out.truncate(len);
                out
            }
            Err(_) => {
                assert!(false, "encode must succeed");
                alloc::vec::Vec::new()
            }
        }
    }

    #[test]
    fn identical_windows_pass() {
        let records = [
            record(0, 0, 255, 0xE000_0000),
            record(1, 0, 63, 0xF000_0000),
        ];
        let image = image(&records);
        let view = decode_or_return!(&image);
        let windows = windows_from(&records);
        assert_eq!(verify_hmcf_against_mcfg(&view, &windows[..2]), Ok(2));
    }

    #[test]
    fn subset_of_bound_windows_passes() {
        let records = [record(0, 0, 255, 0xE000_0000)];
        let image = image(&records);
        let view = decode_or_return!(&image);
        let bound = [record(0, 0, 255, 0xE000_0000), record(7, 0, 0, 0x4000_0000)];
        let windows = windows_from(&bound);
        assert_eq!(verify_hmcf_against_mcfg(&view, &windows[..2]), Ok(1));
    }

    #[test]
    fn widened_record_is_rejected() {
        let image = image(&[record(0, 0, 255, 0xE000_0000)]);
        let view = decode_or_return!(&image);
        let narrow = [EcamAllocation {
            segment: 0,
            start_bus: 0,
            end_bus: 127,
            ecam_base: 0xE000_0000,
            span_bytes: 128 * (1 << 20),
        }];
        assert_eq!(
            verify_hmcf_against_mcfg(&view, &narrow),
            Err(CrossCheckError::UnknownWindow { record_index: 0 })
        );
    }

    #[test]
    fn span_mismatch_is_rejected() {
        let image = image(&[record(0, 0, 255, 0xE000_0000)]);
        let view = decode_or_return!(&image);
        let reshaped = [EcamAllocation {
            segment: 0,
            start_bus: 0,
            end_bus: 255,
            ecam_base: 0xE000_0000,
            span_bytes: 128 * (1 << 20),
        }];
        assert_eq!(
            verify_hmcf_against_mcfg(&view, &reshaped),
            Err(CrossCheckError::UnknownWindow { record_index: 0 })
        );
    }

    #[test]
    fn foreign_replayed_window_is_rejected() {
        let image = image(&[record(9, 128, 255, 0x0200_0000)]);
        let view = decode_or_return!(&image);
        assert_eq!(
            verify_hmcf_against_mcfg(&view, &[]),
            Err(CrossCheckError::UnknownWindow { record_index: 0 })
        );
        let windows = [EcamAllocation {
            segment: 9,
            start_bus: 128,
            end_bus: 255,
            ecam_base: 0x0200_0000,
            span_bytes: 128 * (1 << 20),
        }];
        assert_eq!(verify_hmcf_against_mcfg(&view, &windows), Ok(1));
    }

    #[test]
    fn ram_prefix_clamps_span_crossing_into_ram() {
        // 32 MiB window with DRAM starting 16 MiB in: only the first
        // 16 bus pages are physically reachable.
        let ram = [(0x1100_0000u64, 0x0400_0000u64)];
        assert_eq!(ram_safe_prefix(0x1000_0000, 32 << 20, &ram), Some(16 << 20));
    }

    #[test]
    fn amd_oversized_mcfg_span_clamps_to_low_mmio() {
        // Ryzen-style firmware: base 0xF800_0000, buses 0..=255, DRAM
        // above 4 GiB. The declared 256 MiB span crosses 0x1_0000_0000;
        // the RAM-free prefix is the 128 MiB low-MMIO half.
        let ram = [
            (0x0000_0000u64, 0xC000_0000u64),
            (0x1_0000_0000u64, 0x3_0000_0000u64),
        ];
        assert_eq!(
            ram_safe_prefix(0xF800_0000, 256 << 20, &ram),
            Some(128 << 20)
        );
    }

    #[test]
    fn ram_prefix_rejects_base_inside_ram() {
        // The first bus page itself aliases RAM: no prefix can be minted.
        let ram = [(0x0C00_0000u64, 0x0800_0000u64)];
        assert_eq!(ram_safe_prefix(0x1000_0000, 32 << 20, &ram), None);
    }

    #[test]
    fn ram_prefix_floors_to_bus_boundary() {
        // A RAM boundary that is only page-aligned trims the partial
        // bus page conservatively: 21 MiB, not 21.33 MiB.
        let ram = [(0x1155_0000u64, 0x0400_0000u64)];
        assert_eq!(
            ram_safe_prefix(0x1000_0000, 32 << 20, &ram),
            Some(0x150_0000)
        );
    }

    #[test]
    fn adjacent_ram_yields_full_span() {
        let record = record(0, 0, 31, 0x1000_0000);
        let image = image(&[record]);
        let view = decode_or_return!(&image);
        let windows = [allocation_for(&record)];
        assert_eq!(verify_hmcf_against_mcfg(&view, &windows), Ok(1));
        let ram = [(0x1200_0000u64, 0x0400_0000u64)];
        assert_eq!(ram_safe_prefix(0x1000_0000, 32 << 20, &ram), Some(32 << 20));
    }

    #[test]
    fn empty_usable_ram_map_accepts() {
        let record = record(0, 0, 255, 0xE000_0000);
        let image = image(&[record]);
        let view = decode_or_return!(&image);
        let windows = [allocation_for(&record)];
        assert_eq!(verify_hmcf_against_mcfg(&view, &windows), Ok(1));
        assert_eq!(
            ram_safe_prefix(0xE000_0000, 256 << 20, &[]),
            Some(256 << 20)
        );
    }

    #[test]
    fn ecam_base_in_ram_excluded_when_declared() {
        // Real AMD firmware: the MCFG-declared ECAM base 0xF800_0000 is
        // classified as usable RAM by the boot memory map. The aperture
        // itself is config MMIO, so excluding the declared span must let
        // the window through instead of rejecting it.
        let ram = [(0xF000_0000u64, 0x1_0000_0000u64)];
        let reserved = [(0xF800_0000u64, 0x1_0000_0000u64)];
        assert_eq!(
            ram_safe_prefix_for_window(0xF800_0000, 256 << 20, &ram, &reserved),
            Some(256 << 20)
        );
    }

    #[test]
    fn ecam_excluded_still_clamps_real_ram_crossing() {
        // Excluding the declared aperture must not let real usable RAM
        // further into the span grant an unsafe prefix. The aperture
        // covers the low half (the misclassified ECAM base); real DRAM
        // begins at 0x1_0000_0000 and clamps the prefix to 128 MiB.
        let ram = [
            (0xF000_0000u64, 0x1_0000_0000u64),
            (0x1_0000_0000u64, 0x3_0000_0000u64),
        ];
        let reserved = [(0xF800_0000u64, 0x800_0000u64)];
        assert_eq!(
            ram_safe_prefix_for_window(0xF800_0000, 256 << 20, &ram, &reserved),
            Some(128 << 20)
        );
    }

    #[test]
    fn ecam_exclusion_requires_declared_aperture() {
        // Without a declared aperture covering the base, the strict
        // rejection still applies: a base inside RAM stays rejected.
        let ram = [(0xF000_0000u64, 0x1_0000_0000u64)];
        let reserved: [(u64, u64); 0] = [];
        assert_eq!(
            ram_safe_prefix_for_window(0xF800_0000, 256 << 20, &ram, &reserved),
            None
        );
    }

    #[test]
    fn ecam_exclusion_never_grants_past_end() {
        // A declared aperture that covers the whole span yields the full
        // prefix, but never more than the requested span.
        let ram = [(0x0000_0000u64, 0x2_0000_0000u64)];
        let reserved = [(0xF800_0000u64, 256 << 20)];
        assert_eq!(
            ram_safe_prefix_for_window(0xF800_0000, 256 << 20, &ram, &reserved),
            Some(256 << 20)
        );
    }

    #[test]
    fn ecam_stops_before_device_bars_in_the_gap_to_high_ram() {
        let window = (0xf000_0000, 128 << 20);
        let ram = [(0, 0xc000_0000), (0x1_0000_0000, 12 << 30)];
        assert_eq!(
            ram_safe_prefix_for_window(window.0, window.1, &ram, &[window]),
            Some(window.1)
        );
    }

    #[test]
    fn ecam_exclusion_partial_aperture_at_base() {
        // Declared aperture covers only the base bus page; the next bus
        // page is real RAM, so the prefix is exactly one bus page.
        let ram = [(0xF800_0000u64, 0x1_0000_0000u64)];
        let reserved = [(0xF800_0000u64, 1 << 20)];
        assert_eq!(
            ram_safe_prefix_for_window(0xF800_0000, 8 << 20, &ram, &reserved),
            Some(1 << 20)
        );
    }

    #[test]
    fn request_validation() {
        let mut req = PciConfigMintRequest {
            version: MINT_REQUEST_VERSION,
            kind: MINT_KIND_ECAM_WINDOWS,
            reserved: 0,
            firmware_snapshot_id: 42,
            producer_generation: 3,
            hmcf_vmo: 9,
        };
        assert_eq!(req.validate(), Ok(()));
        req.version = 2;
        assert_eq!(req.validate(), Err(MintRequestError::Version));
        req.version = MINT_REQUEST_VERSION;
        req.kind = 77;
        assert_eq!(req.validate(), Err(MintRequestError::Kind));
        req.kind = MINT_KIND_LEGACY_CF8_CFC;
        req.reserved = 1;
        assert_eq!(req.validate(), Err(MintRequestError::Reserved));
        req.reserved = 0;
        req.firmware_snapshot_id = 0;
        assert_eq!(req.validate(), Err(MintRequestError::Identity));
        req.producer_generation = 0;
        req.firmware_snapshot_id = 42;
        assert_eq!(req.validate(), Err(MintRequestError::Identity));
        req.producer_generation = 3;
        req.hmcf_vmo = 0;
        assert_eq!(req.validate(), Err(MintRequestError::Handle));
        req.hmcf_vmo = 9;
        req.kind = MINT_KIND_ECAM_WINDOWS_RW;
        assert_eq!(req.validate(), Ok(()));
        assert_eq!(
            PciConfigMintRequest::default().validate(),
            Err(MintRequestError::Identity)
        );
    }

    #[test]
    fn request_layout_is_locked() {
        assert_eq!(
            core::mem::size_of::<PciConfigMintRequest>(),
            MINT_REQUEST_BYTES
        );
        assert_eq!(MINT_KIND_ECAM_WINDOWS, 1);
        assert_eq!(MINT_KIND_LEGACY_CF8_CFC, 2);
        assert_eq!(MINT_KIND_ECAM_WINDOWS_RW, 3);
        assert_eq!(LEGACY_CF8_CFC_BASE, 0x0CF8);
        assert_eq!(LEGACY_CF8_CFC_LEN, 8);
    }
}
