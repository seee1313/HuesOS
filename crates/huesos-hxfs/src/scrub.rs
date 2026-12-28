//! Hxfs scrub/fsck validation primitives.
//!
//! Stage I provides report structures and metadata validation helpers for online
//! scrub. Repair is intentionally out of scope.

use crate::checksum_tree::{ChecksumLeaf, ChecksumScrubReport, ChecksumTreeError};
use crate::crc32c::metadata_crc32c;
use crate::format::{BlockHeader, BLOCK_SIZE};
use crate::reader::BlockReader;
use crate::{validate_metadata_block, HxfsError};

/// Scrub finding kind.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ScrubFindingKind {
    /// Metadata checksum failed.
    BadChecksum,
    /// Metadata block type/owner/lba was unexpected.
    BadMetadata,
    /// Tree ordering or shape is invalid.
    BadTree,
    /// Plaintext data extent failed its `FEATURE_RO_COMPAT_CHECKSUM_TREE` CRC32C check.
    BadDataChecksum,
}

/// One scrub finding.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ScrubFinding {
    /// LBA where the issue was found.
    pub lba: u64,
    /// Finding kind.
    pub kind: ScrubFindingKind,
}

/// Fixed-capacity scrub report.
pub struct ScrubReport<const N: usize> {
    findings: [Option<ScrubFinding>; N],
    total_findings: u64,
}

impl<const N: usize> Default for ScrubReport<N> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const N: usize> ScrubReport<N> {
    /// Empty report.
    pub const fn new() -> Self {
        Self {
            findings: [const { None }; N],
            total_findings: 0,
        }
    }

    /// Record a finding. Once the inline table is full, only the total counter
    /// continues to grow.
    pub fn record(&mut self, finding: ScrubFinding) {
        self.total_findings = self.total_findings.saturating_add(1);
        if let Some(slot) = self.findings.iter_mut().find(|slot| slot.is_none()) {
            *slot = Some(finding);
        }
    }

    /// Total findings, including those beyond inline capacity.
    pub const fn total_findings(&self) -> u64 {
        self.total_findings
    }

    /// Inline retained findings.
    pub fn findings(&self) -> &[Option<ScrubFinding>; N] {
        &self.findings
    }

    /// Whether no findings were recorded.
    pub const fn is_clean(&self) -> bool {
        self.total_findings == 0
    }
}

/// Validate one metadata block and record a scrub finding on failure.
pub fn scrub_metadata_block<const N: usize>(
    report: &mut ScrubReport<N>,
    block: &[u8; BLOCK_SIZE],
    expected_lba: u64,
    expected_type: u32,
    expected_owner: u64,
) -> Result<BlockHeader, HxfsError> {
    match validate_metadata_block(block, expected_lba, expected_type, expected_owner) {
        Ok(header) => Ok(header),
        Err(HxfsError::BadChecksum) => {
            report.record(ScrubFinding {
                lba: expected_lba,
                kind: ScrubFindingKind::BadChecksum,
            });
            Err(HxfsError::BadChecksum)
        }
        Err(error) => {
            report.record(ScrubFinding {
                lba: expected_lba,
                kind: ScrubFindingKind::BadMetadata,
            });
            Err(error)
        }
    }
}

/// Quick checksum-only validation useful for background scans.
pub fn checksum_matches(block: &[u8; BLOCK_SIZE], stored_crc32c: u32) -> bool {
    metadata_crc32c(block) == stored_crc32c
}

/// Validate a `FEATURE_RO_COMPAT_CHECKSUM_TREE` leaf and record any findings in `report`.
pub fn scrub_plaintext_checksum_leaf<R: BlockReader, const N: usize>(
    leaf_block: &[u8; BLOCK_SIZE],
    leaf_lba: u64,
    reader: &mut R,
    scratch: &mut [u8; BLOCK_SIZE],
    report: &mut ScrubReport<N>,
) -> Result<ChecksumScrubReport, ChecksumTreeError> {
    let leaf = match ChecksumLeaf::decode(leaf_block) {
        Ok(view) => view,
        Err(err @ ChecksumTreeError::BadChecksum) => {
            report.record(ScrubFinding {
                lba: leaf_lba,
                kind: ScrubFindingKind::BadChecksum,
            });
            return Err(err);
        }
        Err(err) => {
            report.record(ScrubFinding {
                lba: leaf_lba,
                kind: ScrubFindingKind::BadMetadata,
            });
            return Err(err);
        }
    };
    let summary = leaf.scrub(reader, scratch);
    if summary.mismatched > 0 {
        report.record(ScrubFinding {
            lba: leaf_lba,
            kind: ScrubFindingKind::BadDataChecksum,
        });
    }
    if summary.io_errors > 0 {
        report.record(ScrubFinding {
            lba: leaf_lba,
            kind: ScrubFindingKind::BadMetadata,
        });
    }
    Ok(summary)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::checksum_tree::{encode_checksum_leaf, ExtentChecksumEntry};
    use crate::reader::SliceBlockReader;

    #[test]
    fn report_tracks_overflow_count() {
        let mut report = ScrubReport::<1>::new();
        report.record(ScrubFinding {
            lba: 1,
            kind: ScrubFindingKind::BadTree,
        });
        report.record(ScrubFinding {
            lba: 2,
            kind: ScrubFindingKind::BadTree,
        });
        assert_eq!(report.total_findings(), 2);
        assert!(report.findings()[0].is_some());
    }

    #[test]
    fn scrub_records_plaintext_data_checksum_mismatch() -> Result<(), ChecksumTreeError> {
        let mut disk = [0u8; BLOCK_SIZE * 4];
        disk[BLOCK_SIZE * 2..BLOCK_SIZE * 3].fill(0x5A);
        let entries = [ExtentChecksumEntry {
            physical_lba: 2,
            block_count: 1,
            generation: 3,
            data_crc32c: ExtentChecksumEntry::compute_crc32c(&disk[BLOCK_SIZE * 2..BLOCK_SIZE * 3]),
        }];
        let mut leaf_block = [0u8; BLOCK_SIZE];
        encode_checksum_leaf(&entries, &mut leaf_block)?;
        let mut scratch = [0u8; BLOCK_SIZE];
        let mut report = ScrubReport::<4>::new();
        let mut reader = SliceBlockReader::new(&disk);
        let ok =
            scrub_plaintext_checksum_leaf(&leaf_block, 1, &mut reader, &mut scratch, &mut report)?;
        assert_eq!(ok.matched, 1);
        assert_eq!(report.total_findings(), 0);

        disk[BLOCK_SIZE * 2 + 17] ^= 0x80;
        let mut reader2 = SliceBlockReader::new(&disk);
        let bad =
            scrub_plaintext_checksum_leaf(&leaf_block, 1, &mut reader2, &mut scratch, &mut report)?;
        assert_eq!(bad.mismatched, 1);
        assert_eq!(report.total_findings(), 1);
        assert_eq!(
            report.findings()[0],
            Some(ScrubFinding {
                lba: 1,
                kind: ScrubFindingKind::BadDataChecksum,
            })
        );
        Ok(())
    }
}
