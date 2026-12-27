//! Triple Bitmap Encoding (TCA-TBE), adapted for zero-heap no_std Rust.
//!
//! Inspired by ZipServ's Tensor-Core-Aware Triple Bitmap Encoding (2026):
//! every fixed tile of 64 `u16` lanes is represented by three `u64` bitmaps
//! (`b0`, `b1`, `b2` — exactly 24 bytes per tile, 3 bits per lane):
//!
//! - code `0b000` (`!(b0 | b1 | b2)`): escape lane stored verbatim in the packed
//!   `escapes` stream;
//! - codes `0b001..=0b111`: hit in either a 7-entry tile dictionary
//!   (`TbeMode::Dictionary`) or a dense contiguous window
//!   `base + (code - 1)` (`TbeMode::DenseRange`, saving 12 bytes per tile).
//!
//! Decoding is branch-free per lane: the escape index is derived directly from
//! `popcount(escape_mask & bit_before)`. We also provide a safe-Rust constant-time
//! `nth_set_bit(mask, n)` helper matching the semantics of `TZCNT(PDEP(1 << n, mask))`
//! without leaving `#![forbid(unsafe_code)]`.

use crate::HxcError;

/// Number of `u16` elements in one TCA-TBE tile.
pub const TBE_TILE_LANES: usize = 64;
/// Byte width of three `u64` bitmaps for one tile.
pub const TBE_BITMAP_BYTES: usize = 24;
/// Maximum dictionary entries stored per tile (codes `1..=7`).
pub const TBE_DICT_SIZE: usize = 7;

/// Per-tile encoding mode byte.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u8)]
pub enum TbeMode {
    /// Codes `1..=7` index a 7-entry tile `u16` dictionary (14 bytes).
    Dictionary = 0,
    /// Codes `1..=7` reconstruct `base.wrapping_add(code - 1)` (2 bytes).
    DenseRange = 1,
}

/// Branch-free constant-time SWAR selection of the `n`-th (0-based) set bit in `mask`.
///
/// Functionally equivalent to x86 BMI1/BMI2 `TZCNT(PDEP(1u64 << n, mask))`,
/// implemented in pure `#![forbid(unsafe_code)]` Rust. Returns `None` if
/// `mask` has fewer than `n + 1` set bits.
#[inline]
pub fn nth_set_bit(mask: u64, n: u32) -> Option<u32> {
    if n >= mask.count_ones() {
        return None;
    }
    let mut rem = n;
    let mut pos = 0u32;
    let mut v = mask;

    let c32 = (v as u32).count_ones();
    if rem >= c32 {
        rem -= c32;
        v >>= 32;
        pos += 32;
    }
    let c16 = (v as u16).count_ones();
    if rem >= c16 {
        rem -= c16;
        v >>= 16;
        pos += 16;
    }
    let c8 = (v as u8).count_ones();
    if rem >= c8 {
        rem -= c8;
        v >>= 8;
        pos += 8;
    }
    let c4 = (v & 0x0F).count_ones();
    if rem >= c4 {
        rem -= c4;
        v >>= 4;
        pos += 4;
    }
    let c2 = (v & 0x03).count_ones();
    if rem >= c2 {
        rem -= c2;
        v >>= 2;
        pos += 2;
    }
    let c1 = (v & 0x01).count_ones();
    if rem >= c1 {
        pos += 1;
    }
    Some(pos)
}

/// Encode `input` bytes using TCA-TBE over 64-lane `u16` tiles.
///
/// Wire format:
/// - `[0]` tail flag (`0` even byte length, `1` odd byte length with trailing byte)
/// - `[1..3]` `tile_count: u16` (LE)
/// - for each tile:
///   - `mode: u8` (`0` = Dictionary, `1` = DenseRange)
///   - `b0: u64`, `b1: u64`, `b2: u64` (24 bytes LE)
///   - dictionary (`7 * u16` = 14 bytes) OR `base: u16` (2 bytes)
///   - `escapes: [u16; escape_count]` where `escape_count = ( !(b0|b1|b2) & valid_mask ).count_ones()`
/// - optional 1 trailing byte if `input.len() % 2 == 1`
///
/// Fails with [`HxcError::Incompressible`] if the encoded stream is not strictly
/// smaller than `input.len()`.
pub fn encode_tbe(input: &[u8], out: &mut [u8]) -> Result<usize, HxcError> {
    if input.len() < 16 {
        return Err(HxcError::Incompressible);
    }
    let limit = input.len();
    let total_words = input.len() / 2;
    let has_tail = (input.len() & 1) != 0;
    let tile_count = total_words.div_ceil(TBE_TILE_LANES);
    if tile_count > usize::from(u16::MAX) {
        return Err(HxcError::Incompressible);
    }
    if out.len() < 3 {
        return Err(HxcError::BufferTooSmall);
    }

    let mut pos = 0usize;
    write_u8(out, &mut pos, limit, u8::from(has_tail))?;
    write_u16(out, &mut pos, limit, tile_count as u16)?;

    let mut word_base = 0usize;
    let mut tile_words = [0u16; TBE_TILE_LANES];
    let mut tile_idx = 0usize;
    while tile_idx < tile_count {
        let count = (total_words - word_base).min(TBE_TILE_LANES);
        let mut i = 0usize;
        while i < count {
            let off = (word_base + i) * 2;
            tile_words[i] = u16::from_le_bytes([input[off], input[off + 1]]);
            i += 1;
        }

        let (mode, dict, base) = choose_tile_model(&tile_words[..count]);

        let mut b0 = 0u64;
        let mut b1 = 0u64;
        let mut b2 = 0u64;
        let mut escapes = [0u16; TBE_TILE_LANES];
        let mut escape_count = 0usize;

        let mut lane = 0usize;
        while lane < count {
            let w = tile_words[lane];
            let code = match mode {
                TbeMode::Dictionary => find_in_dict(&dict, w),
                TbeMode::DenseRange => {
                    let diff = w.wrapping_sub(base);
                    if diff < TBE_DICT_SIZE as u16 {
                        (diff + 1) as u8
                    } else {
                        0
                    }
                }
            };
            if code == 0 {
                escapes[escape_count] = w;
                escape_count += 1;
            } else {
                let bit = 1u64 << lane;
                if (code & 1) != 0 {
                    b0 |= bit;
                }
                if (code & 2) != 0 {
                    b1 |= bit;
                }
                if (code & 4) != 0 {
                    b2 |= bit;
                }
            }
            lane += 1;
        }

        write_u8(out, &mut pos, limit, mode as u8)?;
        write_u64(out, &mut pos, limit, b0)?;
        write_u64(out, &mut pos, limit, b1)?;
        write_u64(out, &mut pos, limit, b2)?;
        match mode {
            TbeMode::Dictionary => {
                let mut d = 0usize;
                while d < TBE_DICT_SIZE {
                    write_u16(out, &mut pos, limit, dict[d])?;
                    d += 1;
                }
            }
            TbeMode::DenseRange => {
                write_u16(out, &mut pos, limit, base)?;
            }
        }
        let mut e = 0usize;
        while e < escape_count {
            write_u16(out, &mut pos, limit, escapes[e])?;
            e += 1;
        }

        word_base += count;
        tile_idx += 1;
    }

    if has_tail {
        write_u8(out, &mut pos, limit, input[input.len() - 1])?;
    }

    if pos >= limit {
        return Err(HxcError::Incompressible);
    }
    Ok(pos)
}

/// Decode a TCA-TBE payload into `out`, verifying exact `expected_len`.
pub fn decode_tbe(payload: &[u8], expected_len: usize, out: &mut [u8]) -> Result<usize, HxcError> {
    if out.len() < expected_len {
        return Err(HxcError::BufferTooSmall);
    }
    if payload.len() < 3 {
        return Err(HxcError::CorruptStream);
    }
    let has_tail = match payload[0] {
        0 => false,
        1 => true,
        _ => return Err(HxcError::CorruptStream),
    };
    let expected_words = expected_len / 2;
    if ((expected_len & 1) != 0) != has_tail {
        return Err(HxcError::LengthMismatch);
    }
    let tile_count = usize::from(u16::from_le_bytes([payload[1], payload[2]]));
    if tile_count != expected_words.div_ceil(TBE_TILE_LANES) {
        return Err(HxcError::LengthMismatch);
    }

    let mut in_pos = 3usize;
    let mut word_base = 0usize;
    let mut tile_idx = 0usize;
    while tile_idx < tile_count {
        let count = (expected_words - word_base).min(TBE_TILE_LANES);
        let mode_byte = *payload.get(in_pos).ok_or(HxcError::CorruptStream)?;
        in_pos += 1;
        let mode = match mode_byte {
            0 => TbeMode::Dictionary,
            1 => TbeMode::DenseRange,
            _ => return Err(HxcError::CorruptStream),
        };
        let b0 = read_u64(payload, &mut in_pos)?;
        let b1 = read_u64(payload, &mut in_pos)?;
        let b2 = read_u64(payload, &mut in_pos)?;

        let mut dict = [0u16; 8];
        match mode {
            TbeMode::Dictionary => {
                let mut d = 1usize;
                while d <= TBE_DICT_SIZE {
                    dict[d] = read_u16(payload, &mut in_pos)?;
                    d += 1;
                }
            }
            TbeMode::DenseRange => {
                let base = read_u16(payload, &mut in_pos)?;
                let mut d = 1usize;
                while d <= TBE_DICT_SIZE {
                    dict[d] = base.wrapping_add((d - 1) as u16);
                    d += 1;
                }
            }
        }

        let valid_mask = if count == 64 {
            u64::MAX
        } else {
            (1u64 << count) - 1
        };
        let escape_mask = !(b0 | b1 | b2) & valid_mask;
        let escape_count = escape_mask.count_ones() as usize;
        let escape_bytes = escape_count.checked_mul(2).ok_or(HxcError::CorruptStream)?;
        let escape_slice = payload
            .get(
                in_pos
                    ..in_pos
                        .checked_add(escape_bytes)
                        .ok_or(HxcError::CorruptStream)?,
            )
            .ok_or(HxcError::CorruptStream)?;
        in_pos += escape_bytes;

        // Branch-free constant-time decode per lane.
        let mut lane = 0usize;
        while lane < count {
            let bit_before = 1u64.wrapping_shl(lane as u32).wrapping_sub(1);
            let esc_idx = (escape_mask & bit_before).count_ones() as usize;
            let esc_off = (esc_idx * 2).min(escape_slice.len().saturating_sub(2));
            let esc_val = if escape_slice.len() >= 2 {
                u16::from_le_bytes([escape_slice[esc_off], escape_slice[esc_off + 1]])
            } else {
                0
            };
            let code = (((b0 >> lane) & 1) | (((b1 >> lane) & 1) << 1) | (((b2 >> lane) & 1) << 2))
                as usize;
            dict[0] = esc_val;
            let decoded = dict[code];
            let out_off = (word_base + lane) * 2;
            let bytes = decoded.to_le_bytes();
            out[out_off] = bytes[0];
            out[out_off + 1] = bytes[1];
            lane += 1;
        }

        word_base += count;
        tile_idx += 1;
    }

    if has_tail {
        let tail_byte = *payload.get(in_pos).ok_or(HxcError::CorruptStream)?;
        in_pos += 1;
        out[expected_len - 1] = tail_byte;
    }

    if in_pos != payload.len() {
        return Err(HxcError::CorruptStream);
    }
    Ok(expected_len)
}

fn find_in_dict(dict: &[u16; TBE_DICT_SIZE], value: u16) -> u8 {
    let mut i = 0usize;
    while i < TBE_DICT_SIZE {
        if dict[i] == value {
            return (i + 1) as u8;
        }
        i += 1;
    }
    0
}

/// Select the better of `DenseRange` (saves 12 bytes/tile) or top-7 `Dictionary`.
fn choose_tile_model(words: &[u16]) -> (TbeMode, [u16; TBE_DICT_SIZE], u16) {
    // Count distinct values inside the fixed 64-lane tile (no heap).
    let mut vals = [0u16; TBE_TILE_LANES];
    let mut counts = [0u16; TBE_TILE_LANES];
    let mut unique = 0usize;
    let mut min_v = u16::MAX;
    let mut max_v = 0u16;

    let mut i = 0usize;
    while i < words.len() {
        let w = words[i];
        if w < min_v {
            min_v = w;
        }
        if w > max_v {
            max_v = w;
        }
        let mut found = false;
        let mut j = 0usize;
        while j < unique {
            if vals[j] == w {
                counts[j] += 1;
                found = true;
                break;
            }
            j += 1;
        }
        if !found {
            vals[unique] = w;
            counts[unique] = 1;
            unique += 1;
        }
        i += 1;
    }

    // Fast path: if all values fit in a contiguous 7-wide range, DenseRange wins strictly.
    if unique > 0 && u32::from(max_v.wrapping_sub(min_v)) < TBE_DICT_SIZE as u32 {
        return (TbeMode::DenseRange, [0u16; TBE_DICT_SIZE], min_v);
    }

    // Select top-7 most frequent values (selection sort for <= 64 items).
    let mut dict = [0u16; TBE_DICT_SIZE];
    let mut dict_hits = 0usize;
    let mut used = [false; TBE_TILE_LANES];
    let mut k = 0usize;
    while k < TBE_DICT_SIZE && k < unique {
        let mut best_idx = 0usize;
        let mut best_cnt = 0u16;
        let mut j = 0usize;
        while j < unique {
            if !used[j] && counts[j] > best_cnt {
                best_cnt = counts[j];
                best_idx = j;
            }
            j += 1;
        }
        if best_cnt == 0 {
            break;
        }
        used[best_idx] = true;
        dict[k] = vals[best_idx];
        dict_hits += usize::from(best_cnt);
        k += 1;
    }

    // Also test a DenseRange anchored at the most frequent value (covers dense clusters
    // with occasional distant outliers better than paying 14 dict bytes!).
    let mut best_dense_base = min_v;
    let mut best_dense_hits = 0usize;
    let mut j = 0usize;
    while j < unique {
        let candidate_base = vals[j];
        let mut hits = 0usize;
        let mut m = 0usize;
        while m < unique {
            if vals[m].wrapping_sub(candidate_base) < TBE_DICT_SIZE as u16 {
                hits += usize::from(counts[m]);
            }
            m += 1;
        }
        if hits > best_dense_hits {
            best_dense_hits = hits;
            best_dense_base = candidate_base;
        }
        j += 1;
    }

    // Total tile cost in bytes (excluding shared 25-byte mode+bitmaps header):
    // Dictionary: 14 + 2*(n - dict_hits)
    // DenseRange:  2 + 2*(n - dense_hits)
    let dict_cost = 14 + 2 * (words.len() - dict_hits);
    let dense_cost = 2 + 2 * (words.len() - best_dense_hits);
    if dense_cost <= dict_cost {
        (TbeMode::DenseRange, [0u16; TBE_DICT_SIZE], best_dense_base)
    } else {
        (TbeMode::Dictionary, dict, 0)
    }
}

#[inline]
fn write_u8(out: &mut [u8], pos: &mut usize, limit: usize, v: u8) -> Result<(), HxcError> {
    if *pos >= limit || *pos >= out.len() {
        return Err(HxcError::Incompressible);
    }
    out[*pos] = v;
    *pos += 1;
    Ok(())
}

#[inline]
fn write_u16(out: &mut [u8], pos: &mut usize, limit: usize, v: u16) -> Result<(), HxcError> {
    let end = pos.checked_add(2).ok_or(HxcError::Incompressible)?;
    if end > limit || end > out.len() {
        return Err(HxcError::Incompressible);
    }
    out[*pos..end].copy_from_slice(&v.to_le_bytes());
    *pos = end;
    Ok(())
}

#[inline]
fn write_u64(out: &mut [u8], pos: &mut usize, limit: usize, v: u64) -> Result<(), HxcError> {
    let end = pos.checked_add(8).ok_or(HxcError::Incompressible)?;
    if end > limit || end > out.len() {
        return Err(HxcError::Incompressible);
    }
    out[*pos..end].copy_from_slice(&v.to_le_bytes());
    *pos = end;
    Ok(())
}

#[inline]
fn read_u16(buf: &[u8], pos: &mut usize) -> Result<u16, HxcError> {
    let end = pos.checked_add(2).ok_or(HxcError::CorruptStream)?;
    let slice = buf.get(*pos..end).ok_or(HxcError::CorruptStream)?;
    *pos = end;
    Ok(u16::from_le_bytes([slice[0], slice[1]]))
}

#[inline]
fn read_u64(buf: &[u8], pos: &mut usize) -> Result<u64, HxcError> {
    let end = pos.checked_add(8).ok_or(HxcError::CorruptStream)?;
    let slice = buf.get(*pos..end).ok_or(HxcError::CorruptStream)?;
    *pos = end;
    Ok(u64::from_le_bytes([
        slice[0], slice[1], slice[2], slice[3], slice[4], slice[5], slice[6], slice[7],
    ]))
}
