//! AP-15 PCI root-bridge (`PNP0A03`/`PNP0A08`) discovery and `HPCI` table
//! construction over the isolated Ring-3 uACPI namespace.

use huesos_abi::hmcf;
use huesos_abi::pci::{
    self, Aperture, ApertureKind, ConfigBackend, ConsistencyError, OscStatus, PrtEntry,
    PrtSourceKind, RootBridge, RootBridgeTable, MAX_APERTURES, MAX_ENCODED_BYTES, MAX_PRT_ENTRIES,
    MAX_ROOTS,
};

#[repr(C)]
#[derive(Clone, Copy)]
struct RawPciRootDesc {
    segment: u16,
    start_bus: u8,
    end_bus: u8,
    has_bus_range: u8,
    has_bbn: u8,
    aperture_start: u16,
    aperture_count: u16,
    prt_start: u16,
    prt_count: u16,
    osc_status: u8,
    _pad: u8,
    flags: u32,
    osc_support: u32,
    osc_requested_control: u32,
    osc_granted_control: u32,
    osc_error_flags: u32,
}

impl RawPciRootDesc {
    const fn zero() -> Self {
        Self {
            segment: 0,
            start_bus: 0,
            end_bus: 0,
            has_bus_range: 0,
            has_bbn: 0,
            aperture_start: 0,
            aperture_count: 0,
            prt_start: 0,
            prt_count: 0,
            osc_status: 0,
            _pad: 0,
            flags: 0,
            osc_support: 0,
            osc_requested_control: 0,
            osc_granted_control: 0,
            osc_error_flags: 0,
        }
    }
}

#[repr(C)]
#[derive(Clone, Copy)]
struct RawPciApertureDesc {
    root_index: u16,
    kind: u8,
    _pad: u8,
    flags: u32,
    pci_base: u64,
    cpu_base: u64,
    len: u64,
}

impl RawPciApertureDesc {
    const fn zero() -> Self {
        Self {
            root_index: 0,
            kind: 0,
            _pad: 0,
            flags: 0,
            pci_base: 0,
            cpu_base: 0,
            len: 0,
        }
    }
}

#[repr(C)]
#[derive(Clone, Copy)]
struct RawPciPrtEntryDesc {
    root_index: u16,
    device: u8,
    pin: u8,
    gsi: u32,
    source_kind: u8,
    link_active: u8,
    triggering: u8,
    polarity: u8,
}

impl RawPciPrtEntryDesc {
    const fn zero() -> Self {
        Self {
            root_index: 0,
            device: 0,
            pin: 0,
            gsi: 0,
            source_kind: 0,
            link_active: 0,
            triggering: 0,
            polarity: 0,
        }
    }
}

#[repr(C)]
struct RawPciRootsOut {
    root_count: u16,
    aperture_count: u16,
    prt_count: u16,
    _pad: u16,
    roots: [RawPciRootDesc; MAX_ROOTS],
    apertures: [RawPciApertureDesc; MAX_APERTURES],
    prt_entries: [RawPciPrtEntryDesc; MAX_PRT_ENTRIES],
}

impl RawPciRootsOut {
    const fn zero() -> Self {
        Self {
            root_count: 0,
            aperture_count: 0,
            prt_count: 0,
            _pad: 0,
            roots: [RawPciRootDesc::zero(); MAX_ROOTS],
            apertures: [RawPciApertureDesc::zero(); MAX_APERTURES],
            prt_entries: [RawPciPrtEntryDesc::zero(); MAX_PRT_ENTRIES],
        }
    }
}

extern "C" {
    fn hues_uacpi_collect_pci_roots(out: *mut RawPciRootsOut) -> i32;
}

/// Failure while collecting or validating `HPCI` root descriptors.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RootCollectError {
    /// Runtime capabilities or HMCF view were invalid.
    NotReady,
    /// uACPI C evaluation returned an error status.
    UacpiStatus(i32),
    /// An AML error or denied/unsupported OpRegion occurred during root eval.
    DegradedEvaluation,
    /// Root table was empty, invalid, or inconsistent with HMCF.
    Consistency(ConsistencyError),
    /// Encoding the `HPCI` binary blob failed.
    Encode(pci::Error),
}

/// Deterministic root identity bound to `(snapshot_id, segment, start_bus, end_bus)`.
pub(crate) fn canonical_root_id(snapshot_id: u64, segment: u16, start_bus: u8, end_bus: u8) -> u64 {
    let mut x = snapshot_id.wrapping_mul(0x9e37_79b9_7f4a_7c15)
        ^ (u64::from(segment) << 16)
        ^ (u64::from(start_bus) << 8)
        ^ u64::from(end_bus);
    x ^= x >> 30;
    x = x.wrapping_mul(0xbf58_476d_1ce4_e5b9);
    x ^= x >> 27;
    x.max(1)
}

fn aperture_kind_from_raw(raw: u8) -> Option<ApertureKind> {
    match raw {
        1 => Some(ApertureKind::Io),
        2 => Some(ApertureKind::Mmio32),
        3 => Some(ApertureKind::Mmio64),
        4 => Some(ApertureKind::PrefetchableMemory),
        _ => None,
    }
}

fn osc_status_from_raw(raw: u8) -> Option<OscStatus> {
    match raw {
        0 => Some(OscStatus::NotPresent),
        1 => Some(OscStatus::Granted),
        2 => Some(OscStatus::Masked),
        3 => Some(OscStatus::Failed),
        _ => None,
    }
}

fn prt_source_kind_from_raw(raw: u8) -> Option<PrtSourceKind> {
    match raw {
        1 => Some(PrtSourceKind::DirectGsi),
        2 => Some(PrtSourceKind::PciLinkDevice),
        3 => Some(PrtSourceKind::UnresolvedLink),
        _ => None,
    }
}

/// Identity window sizes for the HMCF fallback (cpu base == pci base). The
/// non-I/O classes partition cpu space so no two apertures overlap
/// (`validate_roots_and_hmcf` checks that globally): Mmio32 owns the first
/// 4 GiB, Mmio64 the rest up to 48 bits; prefetchable resources reclassify
/// into whichever containing class `classify_mem_bar` picks, so no separate
/// Prefetchable window is required. The ECAM hole is punched out of both
/// MMIO windows (I/O space is exempt in validation).
const FALLBACK_IO_LEN: u64 = 0x1_0000;
const FALLBACK_MMIO32_LEN: u64 = 1u64 << 32;
const FALLBACK_MMIO64_END: u64 = 1u64 << 48;

/// Push `[win_lo, win_hi)` minus optional `[hole_lo, hole_hi)` as identity
/// apertures owned by `root_index`; returns how many pieces were pushed.
fn push_identity_window(
    table: &mut RootBridgeTable,
    root_index: u16,
    kind: ApertureKind,
    win_lo: u64,
    win_hi: u64,
    hole: Option<(u64, u64)>,
) -> Result<u16, RootCollectError> {
    let mut segments = [(0u64, 0u64); 2];
    let segment_count = match hole {
        None => {
            segments[0] = (win_lo, win_hi);
            1
        }
        Some((hole_lo, hole_hi)) => {
            let mut count = 0;
            let first_end = win_hi.min(hole_lo);
            if win_lo < first_end {
                segments[count] = (win_lo, first_end);
                count += 1;
            }
            let second_start = win_lo.max(hole_hi);
            if second_start < win_hi {
                segments[count] = (second_start, win_hi);
                count += 1;
            }
            count
        }
    };

    let mut pushed = 0u16;
    for &(base, end) in &segments[..segment_count] {
        let aperture = Aperture {
            root_index,
            kind,
            flags: 0,
            pci_base: base,
            cpu_base: base,
            len: end - base,
        };
        if !table.push_aperture(aperture) {
            return Err(RootCollectError::Encode(pci::Error::BadLength));
        }
        pushed += 1;
    }
    Ok(pushed)
}

/// Build and encode `HPCI` straight from the firmware-signed `HMCF`/MCFG
/// records when the ACPI namespace yields no usable root bridges (firmware
/// hides `PNP0A03`/`PNP0A08` behind `_STA` or omits them). A single MCFG
/// window is the common laptop/desktop layout and the only one the identity
/// fallback can express without cross-root cpu-range collisions; additional
/// records keep the original diagnostic failure (precise `_CRS` windows are
/// required there). Mirrors the Linux `pci=nocrs` policy — trust the
/// firmware-programmed BAR assignments and only check containment.
fn synth_roots_from_hmcf(
    snapshot_id: u64,
    hmcf_view: &hmcf::HmcfView<'_>,
    acpi_failure: ConsistencyError,
    out_buf: &mut [u8; MAX_ENCODED_BYTES],
) -> Result<(usize, RootBridgeTable), RootCollectError> {
    let mut records = hmcf_view.records();
    let Some(record) = records.next() else {
        return Err(RootCollectError::Consistency(acpi_failure));
    };
    if records.next().is_some() {
        return Err(RootCollectError::Consistency(acpi_failure));
    }

    let ecam_hole = (
        record.ecam_base,
        record.ecam_base.saturating_add(record.span_bytes),
    );
    let mut table = RootBridgeTable::empty();
    // Push apertures first (root_index 0), then the root carrying their count.
    let io_pieces =
        push_identity_window(&mut table, 0, ApertureKind::Io, 0, FALLBACK_IO_LEN, None)?;
    let mmio32_pieces = push_identity_window(
        &mut table,
        0,
        ApertureKind::Mmio32,
        0,
        FALLBACK_MMIO32_LEN,
        Some(ecam_hole),
    )?;
    let mmio64_pieces = push_identity_window(
        &mut table,
        0,
        ApertureKind::Mmio64,
        FALLBACK_MMIO32_LEN,
        FALLBACK_MMIO64_END,
        Some(ecam_hole),
    )?;
    let aperture_count = io_pieces + mmio32_pieces + mmio64_pieces;

    let root = RootBridge {
        root_id: canonical_root_id(
            snapshot_id,
            record.segment,
            record.start_bus,
            record.end_bus,
        ),
        segment: record.segment,
        start_bus: record.start_bus,
        end_bus: record.end_bus,
        backend: ConfigBackend::Ecam,
        flags: 0,
        ecam_base: record.ecam_base,
        aperture_start: 0,
        aperture_count,
        prt_start: 0,
        prt_count: 0,
        osc_status: OscStatus::NotPresent,
        osc_support: 0,
        osc_requested_control: 0,
        osc_granted_control: 0,
        osc_error_flags: 0,
    };
    if !table.push_root(root) {
        return Err(RootCollectError::Encode(pci::Error::BadLength));
    }

    pci::validate_roots_and_hmcf(&table, hmcf_view).map_err(RootCollectError::Consistency)?;
    let encoded_len = pci::encode(&table, out_buf).map_err(RootCollectError::Encode)?;
    Ok((encoded_len, table))
}

/// Discover `PNP0A03`/`PNP0A08` PCI roots from the initialized uACPI
/// namespace, evaluate bounded `_SEG`, `_BBN`, and `_CRS` resources, validate
/// consistency against `hmcf_bytes`, and encode the canonical `HPCI` blob.
pub fn collect_and_encode_hpci(
    snapshot_id: u64,
    hmcf_bytes: &[u8],
    out_buf: &mut [u8; MAX_ENCODED_BYTES],
) -> Result<(usize, RootBridgeTable), RootCollectError> {
    if snapshot_id == 0 || !crate::broker_installed() {
        return Err(RootCollectError::NotReady);
    }
    let hmcf_view = hmcf::decode(hmcf_bytes).map_err(|_| RootCollectError::NotReady)?;

    crate::broker::clear_degraded_opregion();
    crate::broker::clear_logged_aml_error();

    let mut raw = RawPciRootsOut::zero();
    // SAFETY: `hues_uacpi_collect_pci_roots` takes a valid mutable pointer to
    // stack-allocated `RawPciRootsOut` and writes only bounded fixed arrays.
    let status = unsafe { hues_uacpi_collect_pci_roots(&mut raw as *mut RawPciRootsOut) };
    if status != 0 {
        return Err(RootCollectError::UacpiStatus(status));
    }
    let root_count = usize::from(raw.root_count);
    let aperture_count = usize::from(raw.aperture_count);
    let prt_count = usize::from(raw.prt_count);
    // ACPI yielded no usable roots: count 0, or the C-side diagnostic
    // sentinels 0xFFFF (HID matched, _STA errored) / 0xFFFE (_STA reports
    // absent). Fall back to deriving roots from the firmware-signed
    // HMCF/MCFG records; the specific diagnostic code survives only when
    // HMCF itself carries no records to derive roots from.
    let acpi_failure = if raw.root_count == 0xFFFF {
        Some(ConsistencyError::RootHidStaError)
    } else if raw.root_count == 0xFFFE {
        Some(ConsistencyError::RootHidStaZero)
    } else if root_count == 0 {
        Some(ConsistencyError::EmptyRoots)
    } else {
        None
    };
    if let Some(failure) = acpi_failure {
        return synth_roots_from_hmcf(snapshot_id, &hmcf_view, failure, out_buf);
    }
    if root_count > MAX_ROOTS || aperture_count > MAX_APERTURES || prt_count > MAX_PRT_ENTRIES {
        return Err(RootCollectError::Consistency(ConsistencyError::EmptyRoots));
    }

    let mut table = RootBridgeTable::empty();
    for raw_root in &raw.roots[..root_count] {
        let mut matched_ecam = None;
        let mut start_bus = raw_root.start_bus;
        let mut end_bus = raw_root.end_bus;
        for record in hmcf_view.records() {
            if record.segment == raw_root.segment
                && raw_root.start_bus <= record.end_bus
                && raw_root.end_bus >= record.start_bus
            {
                // Real firmware routinely advertises a wider bus window in
                // `_CRS` (e.g. 0x00-0xFF) than the MCFG ECAM window covers
                // (e.g. 128 buses). MCFG is the ground truth for config
                // space, so clip the root to the overlapping record instead
                // of withholding HPCI over the overclaim.
                start_bus = raw_root.start_bus.max(record.start_bus);
                end_bus = raw_root.end_bus.min(record.end_bus);
                if start_bus > end_bus {
                    break;
                }
                let bus_off = u64::from(start_bus - record.start_bus);
                if let Some(base) = record.ecam_base.checked_add(bus_off << 20) {
                    matched_ecam = Some(base);
                }
                break;
            }
        }
        let Some(ecam_base) = matched_ecam else {
            return Err(RootCollectError::Consistency(
                ConsistencyError::MissingHmcfCoverage,
            ));
        };
        let Some(osc_status) = osc_status_from_raw(raw_root.osc_status) else {
            return Err(RootCollectError::Encode(pci::Error::UnknownKind));
        };
        let root = RootBridge {
            root_id: canonical_root_id(snapshot_id, raw_root.segment, start_bus, end_bus),
            segment: raw_root.segment,
            start_bus,
            end_bus,
            backend: ConfigBackend::Ecam,
            flags: raw_root.flags,
            ecam_base,
            aperture_start: raw_root.aperture_start,
            aperture_count: raw_root.aperture_count,
            prt_start: raw_root.prt_start,
            prt_count: raw_root.prt_count,
            osc_status,
            osc_support: raw_root.osc_support,
            osc_requested_control: raw_root.osc_requested_control,
            osc_granted_control: raw_root.osc_granted_control,
            osc_error_flags: raw_root.osc_error_flags,
        };
        if !table.push_root(root) {
            return Err(RootCollectError::Encode(pci::Error::BadLength));
        }
    }

    for raw_ap in &raw.apertures[..aperture_count] {
        let Some(kind) = aperture_kind_from_raw(raw_ap.kind) else {
            return Err(RootCollectError::Encode(pci::Error::UnknownKind));
        };
        let ap = Aperture {
            root_index: raw_ap.root_index,
            kind,
            flags: raw_ap.flags,
            pci_base: raw_ap.pci_base,
            cpu_base: raw_ap.cpu_base,
            len: raw_ap.len,
        };
        if !table.push_aperture(ap) {
            return Err(RootCollectError::Encode(pci::Error::BadLength));
        }
    }

    for raw_prt in &raw.prt_entries[..prt_count] {
        let Some(source_kind) = prt_source_kind_from_raw(raw_prt.source_kind) else {
            return Err(RootCollectError::Encode(pci::Error::UnknownKind));
        };
        let entry = PrtEntry {
            root_index: raw_prt.root_index,
            device: raw_prt.device,
            pin: raw_prt.pin,
            gsi: raw_prt.gsi,
            source_kind,
            link_active: raw_prt.link_active != 0,
            triggering: raw_prt.triggering,
            polarity: raw_prt.polarity,
        };
        if !table.push_prt(entry) {
            return Err(RootCollectError::Encode(pci::Error::BadLength));
        }
    }

    pci::validate_roots_and_hmcf(&table, &hmcf_view).map_err(RootCollectError::Consistency)?;
    let encoded_len = pci::encode(&table, out_buf).map_err(RootCollectError::Encode)?;
    Ok((encoded_len, table))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fallback_builds_roots_from_hmcf_records() {
        let records = [
            hmcf::HmcfRecord::new(0, 0, 127, 0xF000_0000).expect("fixture record must construct")
        ];
        let mut hmcf_buf = [0u8; 4096];
        let hmcf_len = hmcf::encode(0x1122_3344_5566_7788, 7, &records, &mut hmcf_buf)
            .expect("fixture hmcf must encode");
        let view = hmcf::decode(&hmcf_buf[..hmcf_len]).expect("fixture hmcf must decode");

        let mut out = [0u8; MAX_ENCODED_BYTES];
        let (encoded_len, table) =
            synth_roots_from_hmcf(1, &view, ConsistencyError::EmptyRoots, &mut out)
                .expect("HMCF fallback must succeed");

        assert_eq!(table.root_count, 1);
        let root = table.roots[0];
        assert_eq!((root.segment, root.start_bus, root.end_bus), (0, 0, 127));
        assert_eq!(root.ecam_base, 0xF000_0000);
        assert_eq!(root.backend, ConfigBackend::Ecam);
        assert_eq!(root.prt_count, 0);
        // Io [0,64 KiB) + Mmio32 split around the 128 MiB ECAM window
        // [0xF000_0000, 0xF800_0000) (buses 0..=127) + Mmio64 above 4 GiB:
        // the ECAM hole keeps ApertureOverlapsEcam quiet and the classes
        // stay disjoint on cpu.
        assert_eq!(root.aperture_count, 4);
        assert_eq!(table.aperture_count, 4);
        assert_eq!(table.apertures[0].kind, ApertureKind::Io);
        assert_eq!(table.apertures[1].kind, ApertureKind::Mmio32);
        assert_eq!(
            (table.apertures[1].cpu_base, table.apertures[1].len),
            (0, 0xF000_0000)
        );
        assert_eq!(table.apertures[2].kind, ApertureKind::Mmio32);
        assert_eq!(
            (table.apertures[2].cpu_base, table.apertures[2].len),
            (0xF800_0000, 0x1_0000_0000 - 0xF800_0000)
        );
        assert_eq!(table.apertures[3].kind, ApertureKind::Mmio64);
        assert_eq!(
            (table.apertures[3].cpu_base, table.apertures[3].len),
            (0x1_0000_0000, FALLBACK_MMIO64_END - 0x1_0000_0000)
        );

        let decoded = pci::decode(&out[..encoded_len]).expect("HPCI must round-trip");
        assert_eq!(decoded.root_count, 1);
        assert_eq!(decoded.roots[0].root_id, root.root_id);
        assert_eq!(decoded.aperture_count, 4);
    }

    #[test]
    fn fallback_keeps_diagnostic_failure_for_multi_record_hmcf() {
        let records = [
            hmcf::HmcfRecord::new(0, 0, 63, 0x8000_0000).expect("fixture record must construct"),
            hmcf::HmcfRecord::new(0, 64, 127, 0xA000_0000).expect("fixture record must construct"),
        ];
        let mut hmcf_buf = [0u8; 4096];
        let hmcf_len = hmcf::encode(0x1122_3344_5566_7788, 7, &records, &mut hmcf_buf)
            .expect("fixture hmcf must encode");
        let view = hmcf::decode(&hmcf_buf[..hmcf_len]).expect("fixture hmcf must decode");

        let mut out = [0u8; MAX_ENCODED_BYTES];
        let err = synth_roots_from_hmcf(1, &view, ConsistencyError::RootHidStaZero, &mut out)
            .expect_err("multi-record HMCF must keep the diagnostic failure");
        assert!(matches!(
            err,
            RootCollectError::Consistency(ConsistencyError::RootHidStaZero)
        ));
    }
}
