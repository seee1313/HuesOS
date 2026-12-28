//! HxFS v8 RO-compat plaintext data-checksum side tree (`FEATURE_RO_COMPAT_CHECKSUM_TREE`).
//!
//! Zero-allocation `#![no_std]` foundation implementing Section 4.3 of
//! `docs/design/HXFS_V8_HXC.md`. Encrypted volumes already authenticate data
//! blocks with AES-GCM; this side-tree leaf stores per-extent CRC32C values so
//! `hxfs-scrub` detects silent bit-rot in uncompressed plaintext user data
//! without breaking older read-only mounts.
//!
//! Binary layout (little-endian, `BLOCK_SIZE = 4096` bytes):
//! - `0..4`:   magic `b"HXCS"`
//! - `4..6`:   version `u16` (`1`)
//! - `6..8`:   reserved `u16` (`0`)
//! - `8..12`:  `entry_count` `u32` (max `MAX_CHECKSUM_ENTRIES = 203`)
//! - `12..16`: `crc32c` `u32` (CRC32C over bytes `0..12` and `16..BLOCK_SIZE`)
//! - `16..`:   sorted 20-byte records:
//!   - `physical_lba: u64` (LE)
//!   - `block_count: u32` (LE)
//!   - `generation: u32` (LE)
//!   - `data_crc32c: u32` (LE)

use crate::crc32c::crc32c_with_seed;
use crate::format::BLOCK_SIZE;
use crate::reader::BlockReader;
use crate::HxfsError;

/// Magic bytes for a plaintext data-checksum side-tree leaf (`"HXCS"`).
pub const CHECKSUM_TREE_MAGIC: [u8; 4] = *b"HXCS";
/// Wire format version for checksum-tree leaves.
pub const CHECKSUM_TREE_VERSION: u16 = 1;
/// Header size in bytes.
pub const CHECKSUM_LEAF_HEADER_BYTES: usize = 16;
/// Fixed record size in bytes (`lba + block_count + generation + crc32c`).
pub const CHECKSUM_RECORD_BYTES: usize = 20;
/// Maximum records that fit inside one 4 KiB leaf.
pub const MAX_CHECKSUM_ENTRIES: usize =
    (BLOCK_SIZE - CHECKSUM_LEAF_HEADER_BYTES) / CHECKSUM_RECORD_BYTES;

/// One plaintext extent checksum entry.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ExtentChecksumEntry {
    /// Starting physical 4 KiB LBA of the extent.
    pub physical_lba: u64,
    /// Number of consecutive 4 KiB blocks covered by `data_crc32c`.
    pub block_count: u32,
    /// Allocation generation matching the extent descriptor.
    pub generation: u32,
    /// CRC32C over the raw extent bytes (`block_count * BLOCK_SIZE`).
    pub data_crc32c: u32,
}

impl ExtentChecksumEntry {
    /// Compute the CRC32C over raw extent bytes.
    pub fn compute_crc32c(bytes: &[u8]) -> u32 {
        crc32c_with_seed(0, bytes)
    }

    fn encode(self, out: &mut [u8]) {
        out[0..8].copy_from_slice(&self.physical_lba.to_le_bytes());
        out[8..12].copy_from_slice(&self.block_count.to_le_bytes());
        out[12..16].copy_from_slice(&self.generation.to_le_bytes());
        out[16..20].copy_from_slice(&self.data_crc32c.to_le_bytes());
    }

    fn decode(bytes: &[u8]) -> Self {
        Self {
            physical_lba: u64::from_le_bytes([
                bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7],
            ]),
            block_count: u32::from_le_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]),
            generation: u32::from_le_bytes([bytes[12], bytes[13], bytes[14], bytes[15]]),
            data_crc32c: u32::from_le_bytes([bytes[16], bytes[17], bytes[18], bytes[19]]),
        }
    }
}

/// Validation / encoding errors for checksum-tree leaves.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ChecksumTreeError {
    /// Header magic, version, or reserved field is invalid.
    BadHeader,
    /// Leaf CRC32C mismatch.
    BadChecksum,
    /// Entry count exceeds `MAX_CHECKSUM_ENTRIES`.
    Full,
    /// Entries are not strictly sorted by `physical_lba`, or overlap.
    UnsortedOrOverlapping,
    /// Record has `block_count == 0`.
    EmptyExtent,
}

/// Result of scrubbing plaintext extents against a checksum leaf.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct ChecksumScrubReport {
    /// Total entries checked.
    pub checked: usize,
    /// Entries whose on-disk bytes matched the recorded CRC32C.
    pub matched: usize,
    /// Entries whose on-disk bytes differed from the recorded CRC32C.
    pub mismatched: usize,
    /// Entries that failed to read from the underlying block device.
    pub io_errors: usize,
}

fn leaf_crc32c(block: &[u8; BLOCK_SIZE]) -> u32 {
    let h = crc32c_with_seed(0, &block[0..12]);
    crc32c_with_seed(h, &block[16..BLOCK_SIZE])
}

/// Encode strictly sorted, non-overlapping extent checksum entries into one 4 KiB leaf.
pub fn encode_checksum_leaf(
    entries: &[ExtentChecksumEntry],
    out: &mut [u8; BLOCK_SIZE],
) -> Result<(), ChecksumTreeError> {
    if entries.len() > MAX_CHECKSUM_ENTRIES {
        return Err(ChecksumTreeError::Full);
    }
    out.fill(0);
    let mut prev_end = 0u64;
    for (i, entry) in entries.iter().enumerate() {
        if entry.block_count == 0 {
            return Err(ChecksumTreeError::EmptyExtent);
        }
        if i > 0 && entry.physical_lba < prev_end {
            return Err(ChecksumTreeError::UnsortedOrOverlapping);
        }
        prev_end = entry
            .physical_lba
            .checked_add(u64::from(entry.block_count))
            .ok_or(ChecksumTreeError::UnsortedOrOverlapping)?;
        let off = CHECKSUM_LEAF_HEADER_BYTES + i * CHECKSUM_RECORD_BYTES;
        entry.encode(&mut out[off..off + CHECKSUM_RECORD_BYTES]);
    }
    out[0..4].copy_from_slice(&CHECKSUM_TREE_MAGIC);
    out[4..6].copy_from_slice(&CHECKSUM_TREE_VERSION.to_le_bytes());
    out[6..8].copy_from_slice(&0u16.to_le_bytes());
    out[8..12].copy_from_slice(&(entries.len() as u32).to_le_bytes());
    let crc = leaf_crc32c(out);
    out[12..16].copy_from_slice(&crc.to_le_bytes());
    Ok(())
}

/// Validated read-only view over a checksum-tree leaf block.
#[derive(Clone, Copy, Debug)]
pub struct ChecksumLeaf<'a> {
    block: &'a [u8; BLOCK_SIZE],
    entry_count: usize,
}

impl<'a> ChecksumLeaf<'a> {
    /// Validate header, bounds, and leaf CRC32C.
    pub fn decode(block: &'a [u8; BLOCK_SIZE]) -> Result<Self, ChecksumTreeError> {
        if block[0..4] != CHECKSUM_TREE_MAGIC {
            return Err(ChecksumTreeError::BadHeader);
        }
        let version = u16::from_le_bytes([block[4], block[5]]);
        let reserved = u16::from_le_bytes([block[6], block[7]]);
        if version != CHECKSUM_TREE_VERSION || reserved != 0 {
            return Err(ChecksumTreeError::BadHeader);
        }
        let stored_crc = u32::from_le_bytes([block[12], block[13], block[14], block[15]]);
        if stored_crc != leaf_crc32c(block) {
            return Err(ChecksumTreeError::BadChecksum);
        }
        let entry_count = u32::from_le_bytes([block[8], block[9], block[10], block[11]]) as usize;
        if entry_count > MAX_CHECKSUM_ENTRIES {
            return Err(ChecksumTreeError::Full);
        }
        Ok(Self { block, entry_count })
    }

    /// Number of checksum records in this leaf.
    pub const fn entry_count(&self) -> usize {
        self.entry_count
    }

    /// Read record at `index` (`0..entry_count`).
    pub fn entry(&self, index: usize) -> Option<ExtentChecksumEntry> {
        if index >= self.entry_count {
            return None;
        }
        let off = CHECKSUM_LEAF_HEADER_BYTES + index * CHECKSUM_RECORD_BYTES;
        Some(ExtentChecksumEntry::decode(
            &self.block[off..off + CHECKSUM_RECORD_BYTES],
        ))
    }

    /// Binary-search for the record matching `physical_lba`.
    pub fn find(&self, physical_lba: u64) -> Option<ExtentChecksumEntry> {
        let mut lo = 0usize;
        let mut hi = self.entry_count;
        while lo < hi {
            let mid = lo + (hi - lo) / 2;
            let entry = self.entry(mid)?;
            match entry.physical_lba.cmp(&physical_lba) {
                core::cmp::Ordering::Equal => return Some(entry),
                core::cmp::Ordering::Less => lo = mid + 1,
                core::cmp::Ordering::Greater => hi = mid,
            }
        }
        None
    }

    /// Verify raw extent bytes against the recorded checksum and generation.
    pub fn verify_extent(&self, physical_lba: u64, generation: u32, data: &[u8]) -> Option<bool> {
        let entry = self.find(physical_lba)?;
        if entry.generation != generation {
            return Some(false);
        }
        let expected_len = (entry.block_count as usize).checked_mul(BLOCK_SIZE)?;
        if data.len() != expected_len {
            return Some(false);
        }
        Some(ExtentChecksumEntry::compute_crc32c(data) == entry.data_crc32c)
    }

    /// Report-only scrub of every extent recorded in this leaf using `reader`.
    pub fn scrub<R: BlockReader>(
        &self,
        reader: &mut R,
        scratch: &mut [u8; BLOCK_SIZE],
    ) -> ChecksumScrubReport {
        let mut report = ChecksumScrubReport::default();
        for i in 0..self.entry_count {
            let Some(entry) = self.entry(i) else {
                break;
            };
            report.checked += 1;
            let mut crc = 0u32;
            let mut ok = true;
            for b in 0..entry.block_count {
                match reader.read_blocks(entry.physical_lba + u64::from(b), 1, scratch) {
                    Ok(()) => crc = crc32c_with_seed(crc, scratch),
                    Err(HxfsError::Io) | Err(_) => {
                        report.io_errors += 1;
                        ok = false;
                        break;
                    }
                }
            }
            if ok {
                if crc == entry.data_crc32c {
                    report.matched += 1;
                } else {
                    report.mismatched += 1;
                }
            }
        }
        report
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::reader::SliceBlockReader;

    #[test]
    fn encodes_looks_up_and_scrubs_plaintext_bit_rot() -> Result<(), ChecksumTreeError> {
        let mut disk = [0u8; BLOCK_SIZE * 8];
        disk[BLOCK_SIZE * 2..BLOCK_SIZE * 3].fill(0x11);
        disk[BLOCK_SIZE * 3..BLOCK_SIZE * 4].fill(0x22);
        disk[BLOCK_SIZE * 5..BLOCK_SIZE * 6].fill(0xAA);

        let entries = [
            ExtentChecksumEntry {
                physical_lba: 2,
                block_count: 2,
                generation: 7,
                data_crc32c: ExtentChecksumEntry::compute_crc32c(
                    &disk[BLOCK_SIZE * 2..BLOCK_SIZE * 4],
                ),
            },
            ExtentChecksumEntry {
                physical_lba: 5,
                block_count: 1,
                generation: 9,
                data_crc32c: ExtentChecksumEntry::compute_crc32c(
                    &disk[BLOCK_SIZE * 5..BLOCK_SIZE * 6],
                ),
            },
        ];

        let mut leaf_block = [0u8; BLOCK_SIZE];
        encode_checksum_leaf(&entries, &mut leaf_block)?;
        let leaf = ChecksumLeaf::decode(&leaf_block)?;
        assert_eq!(leaf.entry_count(), 2);
        assert_eq!(
            leaf.verify_extent(2, 7, &disk[BLOCK_SIZE * 2..BLOCK_SIZE * 4]),
            Some(true)
        );
        assert_eq!(
            leaf.verify_extent(2, 8, &disk[BLOCK_SIZE * 2..BLOCK_SIZE * 4]),
            Some(false)
        );
        assert_eq!(leaf.verify_extent(99, 1, &[]), None);

        let mut scratch = [0u8; BLOCK_SIZE];
        let mut reader = SliceBlockReader::new(&disk);
        let clean = leaf.scrub(&mut reader, &mut scratch);
        assert_eq!(
            clean,
            ChecksumScrubReport {
                checked: 2,
                matched: 2,
                mismatched: 0,
                io_errors: 0,
            }
        );

        // Flip a single bit inside plaintext extent at LBA 5.
        disk[BLOCK_SIZE * 5 + 123] ^= 0x04;
        let mut reader2 = SliceBlockReader::new(&disk);
        let dirty = leaf.scrub(&mut reader2, &mut scratch);
        assert_eq!(
            dirty,
            ChecksumScrubReport {
                checked: 2,
                matched: 1,
                mismatched: 1,
                io_errors: 0,
            }
        );
        Ok(())
    }

    #[test]
    fn rejects_overlapping_and_corrupt_leaf() -> Result<(), ChecksumTreeError> {
        let overlap = [
            ExtentChecksumEntry {
                physical_lba: 10,
                block_count: 3,
                generation: 1,
                data_crc32c: 0,
            },
            ExtentChecksumEntry {
                physical_lba: 12,
                block_count: 1,
                generation: 1,
                data_crc32c: 0,
            },
        ];
        let mut block = [0u8; BLOCK_SIZE];
        assert_eq!(
            encode_checksum_leaf(&overlap, &mut block),
            Err(ChecksumTreeError::UnsortedOrOverlapping)
        );

        encode_checksum_leaf(&overlap[..1], &mut block)?;
        block[CHECKSUM_LEAF_HEADER_BYTES] ^= 0x01;
        assert_eq!(
            ChecksumLeaf::decode(&block).unwrap_err(),
            ChecksumTreeError::BadChecksum
        );
        Ok(())
    }

    #[test]
    fn deterministic_zero_heap_fuzz_hxcs_decode_never_panics() {
        let mut rng = 0xC5E0_1337_ABCD_EF01u64;
        let mut block = [0u8; BLOCK_SIZE];
        for iter in 0..200usize {
            for b in &mut block[..128] {
                rng ^= rng << 13;
                rng ^= rng >> 7;
                rng ^= rng << 17;
                *b = rng as u8;
            }
            if iter % 4 == 0 {
                block[0..4].copy_from_slice(&CHECKSUM_TREE_MAGIC);
                block[4..6].copy_from_slice(&CHECKSUM_TREE_VERSION.to_le_bytes());
            }
            let _ = ChecksumLeaf::decode(&block);
        }
    }
}
