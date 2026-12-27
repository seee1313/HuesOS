//! PivCo-inspired compact canonical Huffman entropy coder (zero-heap, max 11 bits).
//!
//! Matches ZXC v0.13's design trade-off for HxFS:
//! - maximum code length capped at **11 bits** (`DECODE_TABLE_SIZE = 2048` entries,
//!   4 KiB on the stack) for single-lookup O(1) decoding without branches or heap;
//! - compact presence bitmap (`32 bytes`) + packed 4-bit code lengths (nibble/sym);
//! - dedicated `RLE1` mode for single-symbol blocks (e.g. zero pages -> 2 bytes);
//! - deterministic Kraft-valid length cap via frequency halving.

use crate::HxcError;

/// Maximum canonical Huffman code length in bits.
pub const MAX_CODE_BITS: usize = 11;
/// Size of the single-lookup decode table (`1 << MAX_CODE_BITS`).
const DECODE_TABLE_SIZE: usize = 1 << MAX_CODE_BITS;
const SYM_COUNT: usize = 256;

const MODE_RLE1: u8 = 0x01;
const MODE_HUFF11: u8 = 0x02;

/// Encode `input` with PivCo canonical Huffman (or `RLE1` for uniform input).
///
/// Fails with [`HxcError::Incompressible`] if output is not strictly smaller than `input.len()`.
pub fn encode_pivco(input: &[u8], out: &mut [u8]) -> Result<usize, HxcError> {
    if input.len() < 4 {
        return Err(HxcError::Incompressible);
    }
    let limit = input.len();
    if out.is_empty() {
        return Err(HxcError::BufferTooSmall);
    }

    let mut freq = [0u32; SYM_COUNT];
    let mut i = 0usize;
    while i < input.len() {
        freq[usize::from(input[i])] = freq[usize::from(input[i])].saturating_add(1);
        i += 1;
    }

    // Count distinct symbols.
    let mut unique = 0usize;
    let mut single_sym = 0u8;
    let mut s = 0usize;
    while s < SYM_COUNT {
        if freq[s] > 0 {
            unique += 1;
            single_sym = s as u8;
        }
        s += 1;
    }

    if unique == 0 {
        return Err(HxcError::Incompressible);
    }
    if unique == 1 {
        if limit <= 2 || out.len() < 2 {
            return Err(HxcError::Incompressible);
        }
        out[0] = MODE_RLE1;
        out[1] = single_sym;
        return Ok(2);
    }

    // Build length-limited (<= 11 bits) canonical Huffman lengths.
    // If raw Huffman exceeds MAX_CODE_BITS, halve non-zero frequencies and retry
    // deterministically (guarantees Kraft-valid lengths <= 11).
    let mut work_freq = freq;
    let mut lengths = [0u8; SYM_COUNT];
    let mut attempts = 0usize;
    loop {
        if build_code_lengths(&work_freq, &mut lengths) {
            break;
        }
        attempts += 1;
        if attempts >= 24 {
            return Err(HxcError::Incompressible);
        }
        let mut k = 0usize;
        while k < SYM_COUNT {
            if work_freq[k] > 1 {
                work_freq[k] = work_freq[k].div_ceil(2);
            }
            k += 1;
        }
    }

    // Derive LSB-first canonical codes.
    let mut codes = [0u16; SYM_COUNT];
    build_canonical_codes(&lengths, &mut codes)?;

    // Header: mode(1) + presence bitmap(32) + packed 4-bit lengths for present symbols.
    let nibble_bytes = unique.div_ceil(2);
    let header_len = 1 + 32 + nibble_bytes;
    if header_len >= limit || out.len() < header_len {
        return Err(HxcError::Incompressible);
    }

    out[0] = MODE_HUFF11;
    let mut present = [0u8; 32];
    let mut packed_idx = 0usize;
    let mut pos = 1 + 32;
    let mut sym = 0usize;
    let mut pending_nibble = 0u8;
    while sym < SYM_COUNT {
        let len = lengths[sym];
        if len > 0 {
            present[sym >> 3] |= 1u8 << (sym & 7);
            if (packed_idx & 1) == 0 {
                pending_nibble = len & 0x0F;
            } else {
                out[pos] = pending_nibble | ((len & 0x0F) << 4);
                pos += 1;
                pending_nibble = 0;
            }
            packed_idx += 1;
        }
        sym += 1;
    }
    if (packed_idx & 1) == 1 {
        out[pos] = pending_nibble;
        pos += 1;
    }
    out[1..33].copy_from_slice(&present);

    // Emit LSB-first bitstream with bit-reversed canonical codes so the decoder
    // can index directly with the low `MAX_CODE_BITS` bits of its bit buffer.
    let mut bit_buf = 0u64;
    let mut bit_count = 0u32;
    let mut idx = 0usize;
    while idx < input.len() {
        let b = usize::from(input[idx]);
        let len = u32::from(lengths[b]);
        let rev_code = u64::from(reverse_bits(codes[b], len));
        bit_buf |= rev_code << bit_count;
        bit_count += len;
        while bit_count >= 8 {
            if pos >= limit || pos >= out.len() {
                return Err(HxcError::Incompressible);
            }
            out[pos] = bit_buf as u8;
            pos += 1;
            bit_buf >>= 8;
            bit_count -= 8;
        }
        idx += 1;
    }
    if bit_count > 0 {
        if pos >= limit || pos >= out.len() {
            return Err(HxcError::Incompressible);
        }
        out[pos] = bit_buf as u8;
        pos += 1;
    }

    if pos >= limit {
        return Err(HxcError::Incompressible);
    }
    Ok(pos)
}

/// Decode a PivCo stream back into `expected_len` bytes.
pub fn decode_pivco(
    payload: &[u8],
    expected_len: usize,
    out: &mut [u8],
) -> Result<usize, HxcError> {
    if out.len() < expected_len {
        return Err(HxcError::BufferTooSmall);
    }
    let mode = *payload.first().ok_or(HxcError::CorruptStream)?;
    match mode {
        MODE_RLE1 => {
            if payload.len() != 2 {
                return Err(HxcError::CorruptStream);
            }
            let sym = payload[1];
            out[..expected_len].fill(sym);
            Ok(expected_len)
        }
        MODE_HUFF11 => decode_huff11(payload, expected_len, &mut out[..expected_len]),
        _ => Err(HxcError::CorruptStream),
    }
}

fn decode_huff11(payload: &[u8], expected_len: usize, out: &mut [u8]) -> Result<usize, HxcError> {
    if payload.len() < 33 {
        return Err(HxcError::CorruptStream);
    }
    let present = &payload[1..33];
    let mut unique = 0usize;
    let mut byte_idx = 0usize;
    while byte_idx < 32 {
        unique += present[byte_idx].count_ones() as usize;
        byte_idx += 1;
    }
    if unique < 2 {
        return Err(HxcError::CorruptStream);
    }
    let nibble_bytes = unique.div_ceil(2);
    let data_start = 33usize
        .checked_add(nibble_bytes)
        .ok_or(HxcError::CorruptStream)?;
    if payload.len() < data_start {
        return Err(HxcError::CorruptStream);
    }

    let mut lengths = [0u8; SYM_COUNT];
    let mut packed_idx = 0usize;
    let mut sym = 0usize;
    while sym < SYM_COUNT {
        if (present[sym >> 3] & (1u8 << (sym & 7))) != 0 {
            let b = payload[33 + (packed_idx >> 1)];
            let len = if (packed_idx & 1) == 0 {
                b & 0x0F
            } else {
                b >> 4
            };
            if len == 0 || usize::from(len) > MAX_CODE_BITS {
                return Err(HxcError::CorruptStream);
            }
            lengths[sym] = len;
            packed_idx += 1;
        }
        sym += 1;
    }
    // Reject non-zero trailing padding nibble on odd symbol counts.
    if (packed_idx & 1) == 1 && (payload[33 + (packed_idx >> 1)] >> 4) != 0 {
        return Err(HxcError::CorruptStream);
    }

    // Verify exact Kraft sum == 1 << MAX_CODE_BITS (no oversubscribed or incomplete tree).
    let mut kraft = 0u32;
    let mut s = 0usize;
    while s < SYM_COUNT {
        if lengths[s] > 0 {
            kraft = kraft.saturating_add(1u32 << (MAX_CODE_BITS - usize::from(lengths[s])));
        }
        s += 1;
    }
    if kraft != (DECODE_TABLE_SIZE as u32) {
        return Err(HxcError::CorruptStream);
    }

    let mut codes = [0u16; SYM_COUNT];
    build_canonical_codes(&lengths, &mut codes)?;

    // Build single-lookup 2048-entry decode table: `(len << 8) | sym`.
    let mut table = [0u16; DECODE_TABLE_SIZE];
    let mut sym_i = 0usize;
    while sym_i < SYM_COUNT {
        let len = usize::from(lengths[sym_i]);
        if len > 0 {
            let rev = usize::from(reverse_bits(codes[sym_i], len as u32));
            let step = 1usize << len;
            let entry = ((len as u16) << 8) | (sym_i as u16);
            let mut slot = rev;
            while slot < DECODE_TABLE_SIZE {
                table[slot] = entry;
                slot += step;
            }
        }
        sym_i += 1;
    }

    // Fast LSB-first table-lookup decode loop.
    let data = &payload[data_start..];
    let mut in_pos = 0usize;
    let mut bit_buf = 0u64;
    let mut bit_count = 0u32;
    let mut out_pos = 0usize;
    let mask = (DECODE_TABLE_SIZE - 1) as u64;

    while out_pos < expected_len {
        while bit_count < (MAX_CODE_BITS as u32) && in_pos < data.len() {
            bit_buf |= u64::from(data[in_pos]) << bit_count;
            bit_count += 8;
            in_pos += 1;
        }
        let entry = table[(bit_buf & mask) as usize];
        let len = u32::from(entry >> 8);
        if len == 0 || len > bit_count {
            return Err(HxcError::CorruptStream);
        }
        out[out_pos] = (entry & 0xFF) as u8;
        out_pos += 1;
        bit_buf >>= len;
        bit_count -= len;
    }

    // Reject unused trailing bytes and require zero padding bits.
    if in_pos != data.len() || bit_count >= 8 || bit_buf != 0 {
        return Err(HxcError::CorruptStream);
    }
    Ok(expected_len)
}

/// Build Huffman code lengths using fixed stack arrays (no heap, max 511 nodes).
/// Returns `false` if any code length exceeds [`MAX_CODE_BITS`].
fn build_code_lengths(freq: &[u32; SYM_COUNT], lengths: &mut [u8; SYM_COUNT]) -> bool {
    const MAX_NODES: usize = SYM_COUNT * 2;
    let mut weight = [0u64; MAX_NODES];
    let mut parent = [u16::MAX; MAX_NODES];
    let mut active = [false; MAX_NODES];
    let mut sym_node = [u16::MAX; SYM_COUNT];
    let mut node_count = 0usize;

    let mut s = 0usize;
    while s < SYM_COUNT {
        if freq[s] > 0 {
            weight[node_count] = u64::from(freq[s]);
            active[node_count] = true;
            sym_node[s] = node_count as u16;
            node_count += 1;
        }
        s += 1;
    }

    let live_leaves = node_count;
    if live_leaves < 2 {
        return false;
    }

    // Merge the two lightest active nodes until one root remains.
    let mut remaining = live_leaves;
    while remaining > 1 {
        let mut a = MAX_NODES;
        let mut b = MAX_NODES;
        let mut i = 0usize;
        while i < node_count {
            if active[i] {
                if a == MAX_NODES || weight[i] < weight[a] {
                    b = a;
                    a = i;
                } else if b == MAX_NODES || weight[i] < weight[b] {
                    b = i;
                }
            }
            i += 1;
        }
        if a == MAX_NODES || b == MAX_NODES || node_count >= MAX_NODES {
            return false;
        }
        active[a] = false;
        active[b] = false;
        parent[a] = node_count as u16;
        parent[b] = node_count as u16;
        weight[node_count] = weight[a].saturating_add(weight[b]);
        active[node_count] = true;
        node_count += 1;
        remaining -= 1;
    }

    lengths.fill(0);
    let mut sym = 0usize;
    while sym < SYM_COUNT {
        let n = sym_node[sym];
        if n != u16::MAX {
            let mut depth = 0usize;
            let mut cur = usize::from(n);
            while parent[cur] != u16::MAX {
                depth += 1;
                if depth > MAX_CODE_BITS {
                    return false;
                }
                cur = usize::from(parent[cur]);
            }
            lengths[sym] = depth as u8;
        }
        sym += 1;
    }
    true
}

fn build_canonical_codes(
    lengths: &[u8; SYM_COUNT],
    codes: &mut [u16; SYM_COUNT],
) -> Result<(), HxcError> {
    let mut bl_count = [0u16; MAX_CODE_BITS + 1];
    let mut s = 0usize;
    while s < SYM_COUNT {
        let l = usize::from(lengths[s]);
        if l > MAX_CODE_BITS {
            return Err(HxcError::CorruptStream);
        }
        if l > 0 {
            bl_count[l] += 1;
        }
        s += 1;
    }
    let mut next_code = [0u16; MAX_CODE_BITS + 1];
    let mut code = 0u16;
    let mut bits = 1usize;
    while bits <= MAX_CODE_BITS {
        code = code
            .checked_add(bl_count[bits - 1])
            .ok_or(HxcError::CorruptStream)?
            .checked_shl(1)
            .ok_or(HxcError::CorruptStream)?;
        next_code[bits] = code;
        bits += 1;
    }
    codes.fill(0);
    let mut sym = 0usize;
    while sym < SYM_COUNT {
        let l = usize::from(lengths[sym]);
        if l > 0 {
            codes[sym] = next_code[l];
            next_code[l] = next_code[l].wrapping_add(1);
        }
        sym += 1;
    }
    Ok(())
}

#[inline]
fn reverse_bits(mut code: u16, bits: u32) -> u16 {
    let mut rev = 0u16;
    let mut i = 0u32;
    while i < bits {
        rev = (rev << 1) | (code & 1);
        code >>= 1;
        i += 1;
    }
    rev
}
