//! HxFS v8 inline tail-merging sub-block slab (`HXTL` v1).
//!
//! Files whose trailing bytes fall in `1..=2048` bytes normally waste an entire
//! 4 KiB allocation block. `tail_slab` packs multiple small tails into a single
//! checksummed 4 KiB slab block (`docs/design/HXFS_V8_HXC.md` §4.5):
//!
//! ```text
//! Header (16 bytes):
//!   0x00  u32  magic = 0x4C54_5848 ("HXTL")
//!   0x04  u16  version = 1
//!   0x06  u16  entry_count
//!   0x08  u32  used_bytes (total payload + directory bytes from offset 16)
//!   0x0C  u32  body_crc32c (Castagnoli over bytes[16..16+used_bytes])
//!
//! Directory (12 bytes per entry, immediately after header):
//!   0x00  u64  object_id
//!   0x08  u16  payload_offset (relative to slab start, >= header + dir)
//!   0x0A  u16  payload_len (1..=MAX_TAIL_BYTES)
//! ```
//!
//! Zero heap allocations, zero `unsafe`, zero `unwrap`/`expect`/`panic!`.

use crate::crc32c::crc32c;
use crate::format::BLOCK_SIZE;

/// Wire magic `"HXTL"` (little-endian).
pub const TAIL_SLAB_MAGIC: u32 = 0x4C54_5848;
/// Wire format version for `HXTL`.
pub const TAIL_SLAB_VERSION: u16 = 1;
/// Header size in bytes.
pub const TAIL_SLAB_HEADER_BYTES: usize = 16;
/// Fixed size of one directory slot in bytes.
pub const TAIL_SLAB_ENTRY_BYTES: usize = 12;
/// Maximum tail payload eligible for inline tail-merging (half of a 4 KiB block).
pub const MAX_TAIL_BYTES: usize = BLOCK_SIZE / 2;

/// Input descriptor for packing a file tail into an `HXTL` slab.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct TailItem<'a> {
    /// Owning HxFS object identifier.
    pub object_id: u64,
    /// Trailing bytes (`1..=MAX_TAIL_BYTES`).
    pub bytes: &'a [u8],
}

/// Errors returned by `HXTL` tail-slab encoding and lookup.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TailSlabError {
    /// Caller buffer is too small for the encoded slab.
    BufferTooSmall,
    /// Entry length is zero or exceeds [`MAX_TAIL_BYTES`].
    InvalidLength,
    /// Duplicate `object_id` supplied to encoder.
    DuplicateObject,
    /// Entries do not fit inside one 4 KiB slab block.
    SlabFull,
    /// Corrupt magic, version, bounds, or truncated header.
    Corrupt,
    /// CRC32C check over the slab body failed.
    BadChecksum,
    /// Requested `object_id` is not present in the slab.
    NotFound,
}

fn read_u16_le(buf: &[u8], off: usize) -> u16 {
    u16::from_le_bytes([buf[off], buf[off + 1]])
}

fn read_u32_le(buf: &[u8], off: usize) -> u32 {
    u32::from_le_bytes([buf[off], buf[off + 1], buf[off + 2], buf[off + 3]])
}

fn read_u64_le(buf: &[u8], off: usize) -> u64 {
    u64::from_le_bytes([
        buf[off],
        buf[off + 1],
        buf[off + 2],
        buf[off + 3],
        buf[off + 4],
        buf[off + 5],
        buf[off + 6],
        buf[off + 7],
    ])
}

/// Encode `items` into a single checksummed 4 KiB `HXTL` tail slab.
///
/// Unused trailing bytes in `out[..BLOCK_SIZE]` are zero-filled for deterministic
/// image hashes and clean compression. Returns the active byte count
/// (`TAIL_SLAB_HEADER_BYTES + used_bytes`).
pub fn encode_tail_slab(items: &[TailItem<'_>], out: &mut [u8]) -> Result<usize, TailSlabError> {
    if out.len() < BLOCK_SIZE {
        return Err(TailSlabError::BufferTooSmall);
    }
    let dir_bytes = items
        .len()
        .checked_mul(TAIL_SLAB_ENTRY_BYTES)
        .ok_or(TailSlabError::SlabFull)?;
    let data_start = TAIL_SLAB_HEADER_BYTES
        .checked_add(dir_bytes)
        .ok_or(TailSlabError::SlabFull)?;
    if data_start > BLOCK_SIZE {
        return Err(TailSlabError::SlabFull);
    }

    for (i, item) in items.iter().enumerate() {
        if item.bytes.is_empty() || item.bytes.len() > MAX_TAIL_BYTES {
            return Err(TailSlabError::InvalidLength);
        }
        for other in &items[..i] {
            if other.object_id == item.object_id {
                return Err(TailSlabError::DuplicateObject);
            }
        }
    }

    out[..BLOCK_SIZE].fill(0);
    let mut cursor = data_start;
    for (i, item) in items.iter().enumerate() {
        let next = cursor
            .checked_add(item.bytes.len())
            .ok_or(TailSlabError::SlabFull)?;
        if next > BLOCK_SIZE {
            return Err(TailSlabError::SlabFull);
        }
        let d_off = TAIL_SLAB_HEADER_BYTES + i * TAIL_SLAB_ENTRY_BYTES;
        out[d_off..d_off + 8].copy_from_slice(&item.object_id.to_le_bytes());
        out[d_off + 8..d_off + 10].copy_from_slice(&(cursor as u16).to_le_bytes());
        out[d_off + 10..d_off + 12].copy_from_slice(&(item.bytes.len() as u16).to_le_bytes());
        out[cursor..next].copy_from_slice(item.bytes);
        cursor = next;
    }

    let used_bytes = cursor - TAIL_SLAB_HEADER_BYTES;
    let body_crc = crc32c(&out[TAIL_SLAB_HEADER_BYTES..cursor]);
    out[0..4].copy_from_slice(&TAIL_SLAB_MAGIC.to_le_bytes());
    out[4..6].copy_from_slice(&TAIL_SLAB_VERSION.to_le_bytes());
    out[6..8].copy_from_slice(&(items.len() as u16).to_le_bytes());
    out[8..12].copy_from_slice(&(used_bytes as u32).to_le_bytes());
    out[12..16].copy_from_slice(&body_crc.to_le_bytes());
    Ok(cursor)
}

/// Verify an `HXTL` slab header/CRC32C and look up `object_id`'s tail slice.
pub fn lookup_tail(slab: &[u8], object_id: u64) -> Result<&[u8], TailSlabError> {
    if slab.len() < TAIL_SLAB_HEADER_BYTES {
        return Err(TailSlabError::Corrupt);
    }
    if read_u32_le(slab, 0) != TAIL_SLAB_MAGIC {
        return Err(TailSlabError::Corrupt);
    }
    if read_u16_le(slab, 4) != TAIL_SLAB_VERSION {
        return Err(TailSlabError::Corrupt);
    }
    let count = read_u16_le(slab, 6) as usize;
    let used_bytes = read_u32_le(slab, 8) as usize;
    let stored_crc = read_u32_le(slab, 12);
    let end = TAIL_SLAB_HEADER_BYTES
        .checked_add(used_bytes)
        .ok_or(TailSlabError::Corrupt)?;
    if end > slab.len() || end > BLOCK_SIZE {
        return Err(TailSlabError::Corrupt);
    }
    let dir_end = TAIL_SLAB_HEADER_BYTES
        .checked_add(
            count
                .checked_mul(TAIL_SLAB_ENTRY_BYTES)
                .ok_or(TailSlabError::Corrupt)?,
        )
        .ok_or(TailSlabError::Corrupt)?;
    if dir_end > end {
        return Err(TailSlabError::Corrupt);
    }
    if crc32c(&slab[TAIL_SLAB_HEADER_BYTES..end]) != stored_crc {
        return Err(TailSlabError::BadChecksum);
    }

    for i in 0..count {
        let d_off = TAIL_SLAB_HEADER_BYTES + i * TAIL_SLAB_ENTRY_BYTES;
        let oid = read_u64_le(slab, d_off);
        let p_off = read_u16_le(slab, d_off + 8) as usize;
        let p_len = read_u16_le(slab, d_off + 10) as usize;
        if p_off < dir_end || p_len == 0 || p_len > MAX_TAIL_BYTES {
            return Err(TailSlabError::Corrupt);
        }
        let p_end = p_off.checked_add(p_len).ok_or(TailSlabError::Corrupt)?;
        if p_end > end {
            return Err(TailSlabError::Corrupt);
        }
        if oid == object_id {
            return Ok(&slab[p_off..p_end]);
        }
    }
    Err(TailSlabError::NotFound)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tail_slab_packs_multiple_tails_and_rejects_corruption() -> Result<(), TailSlabError> {
        let a = [0x11u8; 1025];
        let b = [0x22u8; 1536];
        let c = [0x33u8; 512];
        let items = [
            TailItem {
                object_id: 101,
                bytes: &a,
            },
            TailItem {
                object_id: 202,
                bytes: &b,
            },
            TailItem {
                object_id: 303,
                bytes: &c,
            },
        ];
        let mut slab = [0u8; BLOCK_SIZE];
        let used = encode_tail_slab(&items, &mut slab)?;
        assert!(used <= BLOCK_SIZE);
        assert_eq!(lookup_tail(&slab, 101)?, &a[..]);
        assert_eq!(lookup_tail(&slab, 202)?, &b[..]);
        assert_eq!(lookup_tail(&slab, 303)?, &c[..]);
        assert_eq!(lookup_tail(&slab, 999), Err(TailSlabError::NotFound));

        // Corrupt one payload byte and confirm CRC32C fails closed.
        slab[used - 1] ^= 0x5A;
        assert_eq!(lookup_tail(&slab, 303), Err(TailSlabError::BadChecksum));
        Ok(())
    }

    #[test]
    fn tail_slab_rejects_overflow_duplicate_and_oversized_entry() {
        let mut slab = [0u8; BLOCK_SIZE];
        let big = [0xAAu8; MAX_TAIL_BYTES + 1];
        assert_eq!(
            encode_tail_slab(
                &[TailItem {
                    object_id: 1,
                    bytes: &big
                }],
                &mut slab
            ),
            Err(TailSlabError::InvalidLength)
        );
        let half = [0xBBu8; MAX_TAIL_BYTES];
        assert_eq!(
            encode_tail_slab(
                &[
                    TailItem {
                        object_id: 1,
                        bytes: &half
                    },
                    TailItem {
                        object_id: 1,
                        bytes: &[7u8; 4]
                    },
                ],
                &mut slab
            ),
            Err(TailSlabError::DuplicateObject)
        );
        assert_eq!(
            encode_tail_slab(
                &[
                    TailItem {
                        object_id: 1,
                        bytes: &half
                    },
                    TailItem {
                        object_id: 2,
                        bytes: &half
                    },
                ],
                &mut slab
            ),
            Err(TailSlabError::SlabFull)
        );
    }

    #[test]
    fn deterministic_zero_heap_fuzz_hxtl_decode_never_panics() {
        let mut rng = 0x7A11_51AB_DEAD_BEEFu64;
        let mut slab = [0u8; BLOCK_SIZE];
        for iter in 0..200usize {
            for b in &mut slab[..128] {
                rng ^= rng << 13;
                rng ^= rng >> 7;
                rng ^= rng << 17;
                *b = rng as u8;
            }
            if iter % 4 == 0 {
                slab[0..4].copy_from_slice(&TAIL_SLAB_MAGIC.to_le_bytes());
                slab[4..6].copy_from_slice(&TAIL_SLAB_VERSION.to_le_bytes());
            }
            let _ = lookup_tail(&slab, iter as u64);
        }
    }
}
