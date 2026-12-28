//! ZXC-inspired block LZ codec and O(1) `SEK` seek table (zero-heap, safe Rust).
//!
//! Two structural ideas adopted from ZXC (2025–2026):
//! 1. **Aligned sequence stream (GHI-style):** literals and packed `u32`
//!    sequences `(lit_len: u8, match_code: u8, offset: u16)` are stored in
//!    separate contiguous streams so entropy coding (`PivCo`) and decoding stay
//!    predictable, branch-light, and bounds-safe.
//! 2. **Optional `SEK` seek table (`K = 64` blocks/group):** records one `u64`
//!    anchor offset and up to 64 `u32` compressed block sizes per group, giving
//!    O(1) random access into multi-block compressed extents without scanning
//!    or decompressing preceding blocks.
//!
//! Pre-loading a caller-provided [`CompressionDict`] populates the LZ window
//! before position 0, enabling strong ratios on small 4 KiB config/log/Hive
//! blocks without inflating per-block headers or allocating heap memory.

use crate::crc32c::crc32c;
use crate::HxcError;

/// Minimum LZ match length for emitted sequences.
pub const MIN_MATCH: usize = 4;
/// Maximum LZ match length encodable in one `u32` sequence descriptor.
pub const MAX_MATCH: usize = 258; // code 1..=255 -> 4..=258
/// Maximum literal run encodable in one `u32` sequence descriptor.
pub const MAX_LIT_RUN: usize = 255;
/// Maximum dictionary length accepted for zero-heap pre-loading.
pub const MAX_DICT_BYTES: usize = 16 * 1024;
/// Number of entries in the fixed stack hash table (4 KiB on stack).
const HASH_SIZE: usize = 2048;
const HASH_MASK: usize = HASH_SIZE - 1;
const ZXC_HEADER_BYTES: usize = 8;

/// Immutable shared dictionary for small-block compression (zero-heap borrow).
#[derive(Clone, Copy, Debug)]
pub struct CompressionDict<'a> {
    /// Stable dictionary identifier authenticated inside the HxC frame header.
    pub dict_id: u16,
    /// Prefix bytes prepended virtually before block offset 0.
    pub bytes: &'a [u8],
}

impl<'a> CompressionDict<'a> {
    /// Empty dictionary (id `0`).
    pub const NONE: Self = Self {
        dict_id: 0,
        bytes: &[],
    };

    /// Construct a validated dictionary (id `!= 0` required when non-empty).
    pub const fn new(dict_id: u16, bytes: &'a [u8]) -> Result<Self, HxcError> {
        if bytes.len() > MAX_DICT_BYTES {
            return Err(HxcError::BadDictionary);
        }
        if !bytes.is_empty() && dict_id == 0 {
            return Err(HxcError::BadDictionary);
        }
        Ok(Self { dict_id, bytes })
    }
}

/// Encode `input` into a ZXC-style split `literals + packed u32 sequences` stream.
///
/// `seq_scratch` must hold temporary packed sequences (typically inside the
/// caller's fixed scratch buffer; at most `input.len()` bytes is always enough).
/// Returns total encoded bytes, or [`HxcError::Incompressible`] if output is
/// not strictly smaller than `input.len()`.
pub fn encode_zxc(
    input: &[u8],
    dict: CompressionDict<'_>,
    seq_scratch: &mut [u8],
    out: &mut [u8],
) -> Result<usize, HxcError> {
    let n = input.len();
    if n < MIN_MATCH + 4 || out.len() < ZXC_HEADER_BYTES {
        return Err(HxcError::Incompressible);
    }
    if dict.bytes.len() > MAX_DICT_BYTES {
        return Err(HxcError::BadDictionary);
    }
    let dict_bytes = dict.bytes;
    let dict_len = dict_bytes.len();
    if dict_len + n > usize::from(u16::MAX) {
        return Err(HxcError::BufferTooSmall);
    }

    // Reserve 8-byte header; write literals straight into `out[8..]` and
    // sequences into `seq_scratch`, then append sequences right after literals.
    let mut lit_pos = 0usize;
    let mut seq_pos = 0usize;
    let lit_cap = out.len() - ZXC_HEADER_BYTES;
    let mut hash = [u16::MAX; HASH_SIZE];

    // Pre-index dictionary bytes into the hash table (virtual positions 0..dict_len).
    if dict_len >= MIN_MATCH {
        let mut d = 0usize;
        while d + MIN_MATCH <= dict_len {
            let h = hash4(read_virt_u32(dict_bytes, input, d));
            hash[h] = d as u16;
            d += 2; // stride-2 pre-index keeps 4 KiB encode very fast
        }
    }

    let mut pos = 0usize;
    let mut anchor = 0usize;
    let limit = n.saturating_sub(MIN_MATCH);
    let max_out = n; // strict shrink guarantee

    while pos <= limit {
        let vpos = dict_len + pos;
        let cur_word = read_u32_le(input, pos);
        let h = hash4(cur_word);
        let candidate = hash[h];
        hash[h] = vpos as u16;

        if candidate == u16::MAX {
            pos += 1;
            continue;
        }
        let c_vpos = usize::from(candidate);
        if c_vpos >= vpos {
            pos += 1;
            continue;
        }
        let offset = vpos - c_vpos;
        if offset == 0 || offset > usize::from(u16::MAX) {
            pos += 1;
            continue;
        }
        if read_virt_u32(dict_bytes, input, c_vpos) != cur_word {
            pos += 1;
            continue;
        }

        // Extend match up to MAX_MATCH (supporting overlapping RLE matches).
        let mut mlen = MIN_MATCH;
        let max_mlen = (n - pos).min(MAX_MATCH);
        while mlen < max_mlen {
            let a = read_virt_byte(dict_bytes, input, c_vpos + mlen);
            let b = input[pos + mlen];
            if a != b {
                break;
            }
            mlen += 1;
        }

        // Emit preceding literals (split into chunks of <= MAX_LIT_RUN).
        let mut lit_rem = pos - anchor;
        let mut lit_src = anchor;
        while lit_rem > MAX_LIT_RUN {
            push_lit_and_seq(
                &input[lit_src..lit_src + MAX_LIT_RUN],
                0,
                0,
                out,
                &mut lit_pos,
                lit_cap,
                seq_scratch,
                &mut seq_pos,
                max_out,
            )?;
            lit_src += MAX_LIT_RUN;
            lit_rem -= MAX_LIT_RUN;
        }
        let match_code = (mlen - MIN_MATCH + 1) as u8;
        push_lit_and_seq(
            &input[lit_src..lit_src + lit_rem],
            match_code,
            offset as u16,
            out,
            &mut lit_pos,
            lit_cap,
            seq_scratch,
            &mut seq_pos,
            max_out,
        )?;

        // Light hash refresh inside skipped match bytes for better subsequent hits.
        if mlen >= 6 && pos + mlen <= limit {
            let mid = pos + (mlen / 2);
            let hm = hash4(read_u32_le(input, mid));
            hash[hm] = (dict_len + mid) as u16;
        }
        pos += mlen;
        anchor = pos;
    }

    // Emit remaining tail literals.
    let mut tail_rem = n - anchor;
    let mut tail_src = anchor;
    while tail_rem > 0 {
        let chunk = tail_rem.min(MAX_LIT_RUN);
        push_lit_and_seq(
            &input[tail_src..tail_src + chunk],
            0,
            0,
            out,
            &mut lit_pos,
            lit_cap,
            seq_scratch,
            &mut seq_pos,
            max_out,
        )?;
        tail_src += chunk;
        tail_rem -= chunk;
    }

    let total = ZXC_HEADER_BYTES + lit_pos + seq_pos;
    if total >= max_out || total > out.len() {
        return Err(HxcError::Incompressible);
    }
    let seq_count = (seq_pos / 4) as u32;
    out[0..4].copy_from_slice(&(lit_pos as u32).to_le_bytes());
    out[4..8].copy_from_slice(&seq_count.to_le_bytes());
    out[ZXC_HEADER_BYTES + lit_pos..total].copy_from_slice(&seq_scratch[..seq_pos]);
    Ok(total)
}

/// Decode a ZXC-style split `literals + packed u32 sequences` stream.
pub fn decode_zxc(
    payload: &[u8],
    expected_len: usize,
    dict: CompressionDict<'_>,
    out: &mut [u8],
) -> Result<usize, HxcError> {
    if out.len() < expected_len {
        return Err(HxcError::BufferTooSmall);
    }
    if payload.len() < ZXC_HEADER_BYTES {
        return Err(HxcError::CorruptStream);
    }
    if dict.bytes.len() > MAX_DICT_BYTES {
        return Err(HxcError::BadDictionary);
    }
    let lit_total = u32::from_le_bytes([payload[0], payload[1], payload[2], payload[3]]) as usize;
    let seq_count = u32::from_le_bytes([payload[4], payload[5], payload[6], payload[7]]) as usize;
    let seq_bytes = seq_count.checked_mul(4).ok_or(HxcError::CorruptStream)?;
    let expected_payload = ZXC_HEADER_BYTES
        .checked_add(lit_total)
        .and_then(|v| v.checked_add(seq_bytes))
        .ok_or(HxcError::CorruptStream)?;
    if payload.len() != expected_payload {
        return Err(HxcError::CorruptStream);
    }

    let literals = &payload[ZXC_HEADER_BYTES..ZXC_HEADER_BYTES + lit_total];
    let sequences = &payload[ZXC_HEADER_BYTES + lit_total..];
    let dict_bytes = dict.bytes;
    let dict_len = dict_bytes.len();

    let mut lit_pos = 0usize;
    let mut out_pos = 0usize;
    let mut s = 0usize;
    while s < seq_count {
        let off = s * 4;
        let desc = u32::from_le_bytes([
            sequences[off],
            sequences[off + 1],
            sequences[off + 2],
            sequences[off + 3],
        ]);
        let lit_len = (desc & 0xFF) as usize;
        let match_code = ((desc >> 8) & 0xFF) as usize;
        let offset = (desc >> 16) as usize;

        if lit_len > 0 {
            let lit_end = lit_pos
                .checked_add(lit_len)
                .ok_or(HxcError::CorruptStream)?;
            let out_end = out_pos
                .checked_add(lit_len)
                .ok_or(HxcError::CorruptStream)?;
            if lit_end > lit_total || out_end > expected_len {
                return Err(HxcError::CorruptStream);
            }
            out[out_pos..out_end].copy_from_slice(&literals[lit_pos..lit_end]);
            lit_pos = lit_end;
            out_pos = out_end;
        }

        if match_code > 0 {
            if offset == 0 || offset > out_pos.saturating_add(dict_len) {
                return Err(HxcError::CorruptStream);
            }
            let mlen = match_code - 1 + MIN_MATCH;
            let out_end = out_pos.checked_add(mlen).ok_or(HxcError::CorruptStream)?;
            if out_end > expected_len {
                return Err(HxcError::CorruptStream);
            }
            let mut k = 0usize;
            while k < mlen {
                let dst = out_pos + k;
                let byte = if offset <= dst {
                    out[dst - offset]
                } else {
                    let from_dict_end = offset - dst;
                    let dict_idx = dict_len
                        .checked_sub(from_dict_end)
                        .ok_or(HxcError::CorruptStream)?;
                    dict_bytes[dict_idx]
                };
                out[dst] = byte;
                k += 1;
            }
            out_pos = out_end;
        } else if offset != 0 {
            return Err(HxcError::CorruptStream);
        }

        s += 1;
    }

    if lit_pos != lit_total || out_pos != expected_len {
        return Err(HxcError::LengthMismatch);
    }
    Ok(expected_len)
}

#[allow(clippy::too_many_arguments)]
#[inline]
fn push_lit_and_seq(
    lits: &[u8],
    match_code: u8,
    offset: u16,
    out: &mut [u8],
    lit_pos: &mut usize,
    lit_cap: usize,
    seq_scratch: &mut [u8],
    seq_pos: &mut usize,
    max_out: usize,
) -> Result<(), HxcError> {
    let next_lit = lit_pos
        .checked_add(lits.len())
        .ok_or(HxcError::Incompressible)?;
    let next_seq = seq_pos.checked_add(4).ok_or(HxcError::Incompressible)?;
    let projected = ZXC_HEADER_BYTES
        .checked_add(next_lit)
        .and_then(|v| v.checked_add(next_seq))
        .ok_or(HxcError::Incompressible)?;
    if projected >= max_out || next_lit > lit_cap || next_seq > seq_scratch.len() {
        return Err(HxcError::Incompressible);
    }
    let lit_start = ZXC_HEADER_BYTES + *lit_pos;
    out[lit_start..lit_start + lits.len()].copy_from_slice(lits);
    let desc =
        u32::from(lits.len() as u8) | (u32::from(match_code) << 8) | (u32::from(offset) << 16);
    seq_scratch[*seq_pos..next_seq].copy_from_slice(&desc.to_le_bytes());
    *lit_pos = next_lit;
    *seq_pos = next_seq;
    Ok(())
}

#[inline]
fn hash4(word: u32) -> usize {
    ((word.wrapping_mul(0x9E37_79B1)) >> 21) as usize & HASH_MASK
}

#[inline]
fn read_u32_le(buf: &[u8], off: usize) -> u32 {
    u32::from_le_bytes([buf[off], buf[off + 1], buf[off + 2], buf[off + 3]])
}

#[inline]
fn read_virt_byte(dict: &[u8], input: &[u8], vpos: usize) -> u8 {
    if vpos < dict.len() {
        dict[vpos]
    } else {
        input[vpos - dict.len()]
    }
}

#[inline]
fn read_virt_u32(dict: &[u8], input: &[u8], vpos: usize) -> u32 {
    u32::from_le_bytes([
        read_virt_byte(dict, input, vpos),
        read_virt_byte(dict, input, vpos + 1),
        read_virt_byte(dict, input, vpos + 2),
        read_virt_byte(dict, input, vpos + 3),
    ])
}

// --- ZXC v1.1-inspired O(1) `SEK` Seek Table ---

/// Magic of an encoded HxC seek table (`"SEK1"`).
pub const SEEK_TABLE_MAGIC: u32 = 0x314B_4553;
/// Number of blocks indexed per seek group (`K = 64`, matching ZXC format v9).
pub const SEEK_GROUP_SIZE: usize = 64;
/// Byte width of the seek table header (`magic: u32, block_count: u32, block_size: u32, crc32c: u32`).
pub const SEEK_HEADER_BYTES: usize = 16;
/// Byte width of one seek group (`anchor_offset: u64 + 64 * u32`).
pub const SEEK_GROUP_BYTES: usize = 8 + SEEK_GROUP_SIZE * 4;

/// Compute the exact encoded byte length of a seek table covering `block_count` blocks.
#[inline]
pub const fn seek_table_bytes(block_count: usize) -> usize {
    let groups = block_count.div_ceil(SEEK_GROUP_SIZE);
    SEEK_HEADER_BYTES + groups * SEEK_GROUP_BYTES
}

/// Encode per-block compressed byte sizes into a checksummed O(1) `SEK1` seek table.
///
/// The resulting table maps any `block_index` to `(byte_offset, compressed_bytes)`
/// inside the multi-block payload region in O(1) time (at most 63 integer additions).
pub fn encode_seek_table(
    block_sizes: &[u32],
    uncompressed_block_bytes: u32,
    out: &mut [u8],
) -> Result<usize, HxcError> {
    let total_bytes = seek_table_bytes(block_sizes.len());
    if out.len() < total_bytes {
        return Err(HxcError::BufferTooSmall);
    }
    let groups = block_sizes.len().div_ceil(SEEK_GROUP_SIZE);
    let mut anchor = 0u64;
    let mut g = 0usize;
    while g < groups {
        let g_off = SEEK_HEADER_BYTES + g * SEEK_GROUP_BYTES;
        out[g_off..g_off + 8].copy_from_slice(&anchor.to_le_bytes());
        let mut i = 0usize;
        while i < SEEK_GROUP_SIZE {
            let idx = g * SEEK_GROUP_SIZE + i;
            let sz = if idx < block_sizes.len() {
                block_sizes[idx]
            } else {
                0
            };
            let s_off = g_off + 8 + i * 4;
            out[s_off..s_off + 4].copy_from_slice(&sz.to_le_bytes());
            anchor = anchor
                .checked_add(u64::from(sz))
                .ok_or(HxcError::CorruptStream)?;
            i += 1;
        }
        g += 1;
    }

    let body_crc = crc32c(&out[SEEK_HEADER_BYTES..total_bytes]);
    out[0..4].copy_from_slice(&SEEK_TABLE_MAGIC.to_le_bytes());
    out[4..8].copy_from_slice(&(block_sizes.len() as u32).to_le_bytes());
    out[8..12].copy_from_slice(&uncompressed_block_bytes.to_le_bytes());
    out[12..16].copy_from_slice(&body_crc.to_le_bytes());
    Ok(total_bytes)
}

/// Pre-validated zero-copy view over a checksummed `SEK1` seek table.
///
/// Validates magic, length, and CRC32C once on construction so subsequent
/// [`Self::block_range`] lookups run in pure O(1) without re-hashing the table.
#[derive(Clone, Copy, Debug)]
pub struct SeekTableView<'a> {
    table: &'a [u8],
    block_count: usize,
    uncompressed_block_bytes: u32,
}

impl<'a> SeekTableView<'a> {
    /// Parse and authenticate a `SEK1` seek table once.
    pub fn parse(table: &'a [u8]) -> Result<Self, HxcError> {
        if table.len() < SEEK_HEADER_BYTES {
            return Err(HxcError::CorruptStream);
        }
        if read_u32_le(table, 0) != SEEK_TABLE_MAGIC {
            return Err(HxcError::BadMagic);
        }
        let block_count = read_u32_le(table, 4) as usize;
        let uncompressed_block_bytes = read_u32_le(table, 8);
        let stored_crc = read_u32_le(table, 12);
        let expected_bytes = seek_table_bytes(block_count);
        if table.len() < expected_bytes {
            return Err(HxcError::CorruptStream);
        }
        if crc32c(&table[SEEK_HEADER_BYTES..expected_bytes]) != stored_crc {
            return Err(HxcError::BadChecksum);
        }
        Ok(Self {
            table: &table[..expected_bytes],
            block_count,
            uncompressed_block_bytes,
        })
    }

    /// Number of blocks described by this table.
    #[inline]
    pub fn block_count(&self) -> usize {
        self.block_count
    }

    /// Logical uncompressed block size recorded in the `SEK1` header.
    #[inline]
    pub fn uncompressed_block_bytes(&self) -> u32 {
        self.uncompressed_block_bytes
    }

    /// Resolve `(offset_in_payload, block_bytes)` for `block_index` in O(1)
    /// without re-checking the table CRC32C.
    #[inline]
    pub fn block_range(&self, block_index: usize) -> Result<(u64, u32), HxcError> {
        if block_index >= self.block_count {
            return Err(HxcError::SeekOutOfRange);
        }
        let g = block_index / SEEK_GROUP_SIZE;
        let slot = block_index % SEEK_GROUP_SIZE;
        let g_off = SEEK_HEADER_BYTES + g * SEEK_GROUP_BYTES;
        let mut offset = u64::from_le_bytes([
            self.table[g_off],
            self.table[g_off + 1],
            self.table[g_off + 2],
            self.table[g_off + 3],
            self.table[g_off + 4],
            self.table[g_off + 5],
            self.table[g_off + 6],
            self.table[g_off + 7],
        ]);
        let mut i = 0usize;
        while i < slot {
            let s_off = g_off + 8 + i * 4;
            offset = offset
                .checked_add(u64::from(read_u32_le(self.table, s_off)))
                .ok_or(HxcError::CorruptStream)?;
            i += 1;
        }
        let target_size = read_u32_le(self.table, g_off + 8 + slot * 4);
        Ok((offset, target_size))
    }
}

/// Look up `(offset_in_payload, block_bytes)` for `block_index` in O(1) time.
///
/// Validates magic, CRC32C over the group body, and `block_index < block_count`.
/// For repeated lookups on the same table, prefer [`SeekTableView::parse`].
pub fn seek_block_range(table: &[u8], block_index: usize) -> Result<(u64, u32), HxcError> {
    SeekTableView::parse(table)?.block_range(block_index)
}
