//! HxFS v8 prefix-compressed directory leaf (`front-coding` + restart points).
//!
//! Zero-allocation `#![no_std]` format implementing Section 4.2 of
//! `docs/design/HXFS_V8_HXC.md`. Entries inside a 4 KiB leaf are sorted by
//! raw UTF-8 byte order and grouped by `PREFIX_RESTART_INTERVAL = 8`:
//!
//! - Every restart entry encodes `shared_prefix_len = 0` and stores its full
//!   name so binary search over restart offsets runs in **O(log n)** without
//!   scanning earlier groups.
//! - Entries inside a group store `(shared_prefix_len, suffix_len, suffix,
//!   object_id, entry_type, flags)`, typically cutting leaf size ~2× for
//!   hierarchical paths and package directories.
//!
//! Binary layout (little-endian, inside a `BLOCK_SIZE = 4096` byte block):
//! - `0..4`:   magic `b"HXPD"`
//! - `4..6`:   version `u16` (`1`)
//! - `6..8`:   `restart_interval` `u16` (`8`)
//! - `8..12`:  `entry_count` `u32`
//! - `12..16`: `restart_count` `u32`
//! - `16..20`: `data_end` `u32` (byte offset where encoded entries end)
//! - `20..24`: `crc32c` `u32` (CRC32C over bytes `0..20` and `24..block.len()`)
//! - `24..data_end`: packed front-coded records:
//!   - `shared_prefix_len: u8`
//!   - `suffix_len: u8`
//!   - `entry_type: u8`
//!   - `flags: u8`
//!   - `object_id: u64` (LE)
//!   - `suffix: [u8; suffix_len]`
//! - `table_start..BLOCK_SIZE`: trailing restart offset array (`restart_count * 4`
//!   bytes, each `u32` LE byte offset relative to block start).
//!   `table_start = BLOCK_SIZE - restart_count * 4`.

use crate::crc32c::crc32c_with_seed;
use crate::format::BLOCK_SIZE;

/// Magic bytes for a prefix-compressed directory leaf (`"HXPD"`).
pub const PREFIX_DIRENT_MAGIC: [u8; 4] = *b"HXPD";
/// Wire format version for prefix-compressed directory leaves.
pub const PREFIX_DIRENT_VERSION: u16 = 1;
/// Number of consecutive entries sharing a full-name restart anchor.
pub const PREFIX_RESTART_INTERVAL: usize = 8;
/// Header size in bytes.
pub const PREFIX_DIRENT_HEADER_BYTES: usize = 24;
/// Fixed per-record header size (`shared + suffix + type + flags + object_id`).
pub const PREFIX_RECORD_HEADER_BYTES: usize = 12;
/// Maximum supported name length in a single front-coded record.
pub const PREFIX_MAX_NAME_BYTES: usize = 255;

/// Input entry for encoding a sorted prefix-compressed directory leaf.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PrefixDirentInput<'a> {
    /// Entry name (must be non-empty, ≤ 255 bytes, strictly sorted).
    pub name: &'a [u8],
    /// Target object id.
    pub object_id: u64,
    /// Entry type code (file/dir/symlink).
    pub entry_type: u8,
    /// Additional entry flags.
    pub flags: u8,
}

/// Decoded directory entry returned by lookup or iteration.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PrefixDirent {
    /// Target object id.
    pub object_id: u64,
    /// Entry type code.
    pub entry_type: u8,
    /// Additional entry flags.
    pub flags: u8,
    /// Exact length of the reconstructed name in the caller buffer.
    pub name_len: usize,
}

/// Validation or encoding error for prefix-compressed directory leaves.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PrefixDirentError {
    /// Block slice length is not `BLOCK_SIZE`.
    BadBlockSize,
    /// Magic or version header mismatch.
    BadHeader,
    /// Leaf CRC32C check failed.
    BadChecksum,
    /// Entry name is empty or exceeds 255 bytes.
    InvalidName,
    /// Input entries are not strictly sorted by byte order.
    UnsortedOrDuplicate,
    /// Encoded records + restart table do not fit in `BLOCK_SIZE`.
    Full,
    /// Structural corruption inside record stream or restart table.
    Corrupt,
}

fn leaf_crc32c(block: &[u8; BLOCK_SIZE]) -> u32 {
    let h = crc32c_with_seed(0, &block[0..20]);
    crc32c_with_seed(h, &block[24..BLOCK_SIZE])
}

#[inline]
fn common_prefix_len(a: &[u8], b: &[u8]) -> usize {
    let limit = a.len().min(b.len()).min(u8::MAX as usize);
    let mut i = 0usize;
    while i < limit && a[i] == b[i] {
        i += 1;
    }
    i
}

/// Encode strictly sorted directory entries into a `BLOCK_SIZE` prefix-compressed leaf.
pub fn encode_prefix_dirent_leaf(
    entries: &[PrefixDirentInput<'_>],
    out: &mut [u8; BLOCK_SIZE],
) -> Result<usize, PrefixDirentError> {
    out.fill(0);
    let restart_count = if entries.is_empty() {
        0usize
    } else {
        entries.len().div_ceil(PREFIX_RESTART_INTERVAL)
    };
    let table_bytes = restart_count
        .checked_mul(4)
        .ok_or(PrefixDirentError::Full)?;
    let table_start = BLOCK_SIZE
        .checked_sub(table_bytes)
        .ok_or(PrefixDirentError::Full)?;
    if table_start < PREFIX_DIRENT_HEADER_BYTES {
        return Err(PrefixDirentError::Full);
    }

    let mut cursor = PREFIX_DIRENT_HEADER_BYTES;
    let mut prev_name: &[u8] = &[];
    let mut restart_idx = 0usize;

    for (idx, entry) in entries.iter().enumerate() {
        if entry.name.is_empty() || entry.name.len() > PREFIX_MAX_NAME_BYTES {
            return Err(PrefixDirentError::InvalidName);
        }
        if idx > 0 && entry.name <= prev_name {
            return Err(PrefixDirentError::UnsortedOrDuplicate);
        }
        let is_restart = idx % PREFIX_RESTART_INTERVAL == 0;
        let shared = if is_restart {
            let slot = table_start + restart_idx * 4;
            out[slot..slot + 4].copy_from_slice(&(cursor as u32).to_le_bytes());
            restart_idx += 1;
            0usize
        } else {
            common_prefix_len(prev_name, entry.name)
        };
        let suffix = &entry.name[shared..];
        let rec_len = PREFIX_RECORD_HEADER_BYTES + suffix.len();
        if cursor + rec_len > table_start {
            return Err(PrefixDirentError::Full);
        }
        out[cursor] = shared as u8;
        out[cursor + 1] = suffix.len() as u8;
        out[cursor + 2] = entry.entry_type;
        out[cursor + 3] = entry.flags;
        out[cursor + 4..cursor + 12].copy_from_slice(&entry.object_id.to_le_bytes());
        out[cursor + 12..cursor + rec_len].copy_from_slice(suffix);
        cursor += rec_len;
        prev_name = entry.name;
    }

    out[0..4].copy_from_slice(&PREFIX_DIRENT_MAGIC);
    out[4..6].copy_from_slice(&PREFIX_DIRENT_VERSION.to_le_bytes());
    out[6..8].copy_from_slice(&(PREFIX_RESTART_INTERVAL as u16).to_le_bytes());
    out[8..12].copy_from_slice(&(entries.len() as u32).to_le_bytes());
    out[12..16].copy_from_slice(&(restart_count as u32).to_le_bytes());
    out[16..20].copy_from_slice(&(cursor as u32).to_le_bytes());
    let crc = leaf_crc32c(out);
    out[20..24].copy_from_slice(&crc.to_le_bytes());
    Ok(cursor - PREFIX_DIRENT_HEADER_BYTES + table_bytes)
}

/// Validated read-only view over a prefix-compressed directory leaf.
#[derive(Clone, Copy, Debug)]
pub struct PrefixDirentLeaf<'a> {
    block: &'a [u8; BLOCK_SIZE],
    entry_count: usize,
    restart_count: usize,
    data_end: usize,
    table_start: usize,
}

impl<'a> PrefixDirentLeaf<'a> {
    /// Validate header, bounds, and CRC32C, returning a borrowed view.
    pub fn decode(block: &'a [u8; BLOCK_SIZE]) -> Result<Self, PrefixDirentError> {
        if block[0..4] != PREFIX_DIRENT_MAGIC {
            return Err(PrefixDirentError::BadHeader);
        }
        let version = u16::from_le_bytes([block[4], block[5]]);
        let interval = u16::from_le_bytes([block[6], block[7]]) as usize;
        if version != PREFIX_DIRENT_VERSION || interval != PREFIX_RESTART_INTERVAL {
            return Err(PrefixDirentError::BadHeader);
        }
        let stored_crc = u32::from_le_bytes([block[20], block[21], block[22], block[23]]);
        if stored_crc != leaf_crc32c(block) {
            return Err(PrefixDirentError::BadChecksum);
        }
        let entry_count = u32::from_le_bytes([block[8], block[9], block[10], block[11]]) as usize;
        let restart_count =
            u32::from_le_bytes([block[12], block[13], block[14], block[15]]) as usize;
        let data_end = u32::from_le_bytes([block[16], block[17], block[18], block[19]]) as usize;
        let expected_restarts = if entry_count == 0 {
            0usize
        } else {
            entry_count.div_ceil(PREFIX_RESTART_INTERVAL)
        };
        if restart_count != expected_restarts {
            return Err(PrefixDirentError::Corrupt);
        }
        let table_bytes = restart_count
            .checked_mul(4)
            .ok_or(PrefixDirentError::Corrupt)?;
        let table_start = BLOCK_SIZE
            .checked_sub(table_bytes)
            .ok_or(PrefixDirentError::Corrupt)?;
        if data_end < PREFIX_DIRENT_HEADER_BYTES || data_end > table_start {
            return Err(PrefixDirentError::Corrupt);
        }
        Ok(Self {
            block,
            entry_count,
            restart_count,
            data_end,
            table_start,
        })
    }

    /// Number of entries in this leaf.
    pub const fn entry_count(&self) -> usize {
        self.entry_count
    }

    /// Number of restart anchor offsets in this leaf.
    pub const fn restart_count(&self) -> usize {
        self.restart_count
    }

    /// Total encoded payload bytes (front-coded records + restart table).
    pub const fn encoded_bytes(&self) -> usize {
        (self.data_end - PREFIX_DIRENT_HEADER_BYTES) + self.restart_count * 4
    }

    fn restart_offset(&self, index: usize) -> Result<usize, PrefixDirentError> {
        let slot = self.table_start + index * 4;
        let off = u32::from_le_bytes([
            self.block[slot],
            self.block[slot + 1],
            self.block[slot + 2],
            self.block[slot + 3],
        ]) as usize;
        if off < PREFIX_DIRENT_HEADER_BYTES || off >= self.data_end {
            return Err(PrefixDirentError::Corrupt);
        }
        Ok(off)
    }

    fn decode_record(
        &self,
        offset: usize,
        name_buf: &mut [u8; PREFIX_MAX_NAME_BYTES],
    ) -> Result<(PrefixDirent, usize), PrefixDirentError> {
        let end_hdr = offset
            .checked_add(PREFIX_RECORD_HEADER_BYTES)
            .ok_or(PrefixDirentError::Corrupt)?;
        if end_hdr > self.data_end {
            return Err(PrefixDirentError::Corrupt);
        }
        let shared = self.block[offset] as usize;
        let suffix_len = self.block[offset + 1] as usize;
        let entry_type = self.block[offset + 2];
        let flags = self.block[offset + 3];
        let object_id = u64::from_le_bytes([
            self.block[offset + 4],
            self.block[offset + 5],
            self.block[offset + 6],
            self.block[offset + 7],
            self.block[offset + 8],
            self.block[offset + 9],
            self.block[offset + 10],
            self.block[offset + 11],
        ]);
        let name_len = shared
            .checked_add(suffix_len)
            .ok_or(PrefixDirentError::Corrupt)?;
        if name_len == 0 || name_len > PREFIX_MAX_NAME_BYTES {
            return Err(PrefixDirentError::Corrupt);
        }
        let next = end_hdr
            .checked_add(suffix_len)
            .ok_or(PrefixDirentError::Corrupt)?;
        if next > self.data_end {
            return Err(PrefixDirentError::Corrupt);
        }
        name_buf[shared..name_len].copy_from_slice(&self.block[end_hdr..next]);
        Ok((
            PrefixDirent {
                object_id,
                entry_type,
                flags,
                name_len,
            },
            next,
        ))
    }

    /// Binary-search restart points (O(log n)), then scan at most `PREFIX_RESTART_INTERVAL` entries.
    pub fn lookup(&self, target: &[u8]) -> Result<Option<PrefixDirent>, PrefixDirentError> {
        if self.entry_count == 0 || target.is_empty() || target.len() > PREFIX_MAX_NAME_BYTES {
            return Ok(None);
        }
        let mut lo = 0usize;
        let mut hi = self.restart_count;
        let mut name_buf = [0u8; PREFIX_MAX_NAME_BYTES];
        while lo < hi {
            let mid = lo + (hi - lo) / 2;
            let off = self.restart_offset(mid)?;
            if self.block[off] != 0 {
                return Err(PrefixDirentError::Corrupt);
            }
            let (entry, _) = self.decode_record(off, &mut name_buf)?;
            let key = &name_buf[..entry.name_len];
            match key.cmp(target) {
                core::cmp::Ordering::Equal => return Ok(Some(entry)),
                core::cmp::Ordering::Less => lo = mid + 1,
                core::cmp::Ordering::Greater => hi = mid,
            }
        }
        // `lo == 0` means target sorts strictly before the very first restart key.
        if lo == 0 {
            return Ok(None);
        }
        let group = lo - 1;
        let mut off = self.restart_offset(group)?;
        let group_start = group * PREFIX_RESTART_INTERVAL;
        let group_end = (group_start + PREFIX_RESTART_INTERVAL).min(self.entry_count);
        for _ in group_start..group_end {
            let (entry, next) = self.decode_record(off, &mut name_buf)?;
            let key = &name_buf[..entry.name_len];
            match key.cmp(target) {
                core::cmp::Ordering::Equal => return Ok(Some(entry)),
                core::cmp::Ordering::Greater => return Ok(None),
                core::cmp::Ordering::Less => off = next,
            }
        }
        Ok(None)
    }

    /// Visit every decoded `(name, PrefixDirent)` in sorted order without heap allocation.
    pub fn for_each<F>(&self, mut visit: F) -> Result<(), PrefixDirentError>
    where
        F: FnMut(&[u8], PrefixDirent),
    {
        let mut off = PREFIX_DIRENT_HEADER_BYTES;
        let mut name_buf = [0u8; PREFIX_MAX_NAME_BYTES];
        for i in 0..self.entry_count {
            if i % PREFIX_RESTART_INTERVAL == 0 && self.block[off] != 0 {
                return Err(PrefixDirentError::Corrupt);
            }
            let (entry, next) = self.decode_record(off, &mut name_buf)?;
            visit(&name_buf[..entry.name_len], entry);
            off = next;
        }
        if off != self.data_end {
            return Err(PrefixDirentError::Corrupt);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::format;
    use alloc::string::String;
    use alloc::vec::Vec;

    #[test]
    fn encodes_hierarchical_names_with_high_density_and_o_log_n_lookup(
    ) -> Result<(), PrefixDirentError> {
        let names: Vec<String> = (0..80)
            .map(|i| format!("packages/org.huesos.driver.nvme.v1/component-{i:03}.hxp"))
            .collect();
        let inputs: Vec<PrefixDirentInput<'_>> = names
            .iter()
            .enumerate()
            .map(|(i, s)| PrefixDirentInput {
                name: s.as_bytes(),
                object_id: 1000 + i as u64,
                entry_type: 1,
                flags: (i & 0x0f) as u8,
            })
            .collect();

        let mut block = [0u8; BLOCK_SIZE];
        let encoded_bytes = encode_prefix_dirent_leaf(&inputs, &mut block)?;
        let flat_bytes: usize = inputs.iter().map(|e| e.name.len() + 12).sum();
        assert!(
            encoded_bytes * 2 < flat_bytes,
            "expected >2x density win on hierarchical names: prefix={encoded_bytes}, flat={flat_bytes}"
        );

        let leaf = PrefixDirentLeaf::decode(&block)?;
        assert_eq!(leaf.entry_count(), 80);
        assert_eq!(leaf.restart_count(), 10);

        // Hit every entry across restart boundaries.
        for (i, s) in names.iter().enumerate() {
            let found = leaf
                .lookup(s.as_bytes())?
                .ok_or(PrefixDirentError::Corrupt)?;
            assert_eq!(found.object_id, 1000 + i as u64);
            assert_eq!(found.flags, (i & 0x0f) as u8);
        }
        // Miss before first, between entries, and after last.
        assert_eq!(leaf.lookup(b"aaa")?, None);
        assert_eq!(
            leaf.lookup(b"packages/org.huesos.driver.nvme.v1/component-007a.hxp")?,
            None
        );
        assert_eq!(leaf.lookup(b"zzz")?, None);

        // Full iteration matches order and count.
        let mut seen = 0usize;
        leaf.for_each(|name, entry| {
            assert_eq!(name, names[seen].as_bytes());
            assert_eq!(entry.object_id, 1000 + seen as u64);
            seen += 1;
        })?;
        assert_eq!(seen, 80);
        Ok(())
    }

    #[test]
    fn rejects_empty_leaf_unsorted_inputs_and_bit_flips() -> Result<(), PrefixDirentError> {
        let mut empty = [0u8; BLOCK_SIZE];
        encode_prefix_dirent_leaf(&[], &mut empty)?;
        let view = PrefixDirentLeaf::decode(&empty)?;
        assert_eq!(view.entry_count(), 0);
        assert_eq!(view.lookup(b"x")?, None);

        let unsorted = [
            PrefixDirentInput {
                name: b"beta",
                object_id: 2,
                entry_type: 1,
                flags: 0,
            },
            PrefixDirentInput {
                name: b"alpha",
                object_id: 1,
                entry_type: 1,
                flags: 0,
            },
        ];
        let mut block = [0u8; BLOCK_SIZE];
        assert_eq!(
            encode_prefix_dirent_leaf(&unsorted, &mut block),
            Err(PrefixDirentError::UnsortedOrDuplicate)
        );

        let valid = [unsorted[1], unsorted[0]];
        encode_prefix_dirent_leaf(&valid, &mut block)?;
        block[PREFIX_DIRENT_HEADER_BYTES + 12] ^= 0x01;
        assert_eq!(
            PrefixDirentLeaf::decode(&block).unwrap_err(),
            PrefixDirentError::BadChecksum
        );
        Ok(())
    }

    #[test]
    fn deterministic_zero_heap_fuzz_hxpd_decode_never_panics() {
        let mut rng = 0xD1E0_0001_CAFE_BABEu64;
        let mut block = [0u8; BLOCK_SIZE];
        for iter in 0..200usize {
            for b in &mut block[..128] {
                rng ^= rng << 13;
                rng ^= rng >> 7;
                rng ^= rng << 17;
                *b = rng as u8;
            }
            if iter % 4 == 0 {
                block[0..4].copy_from_slice(&PREFIX_DIRENT_MAGIC);
                block[4..6].copy_from_slice(&PREFIX_DIRENT_VERSION.to_le_bytes());
            }
            let _ = PrefixDirentLeaf::decode(&block);
        }
    }
}
