//! OpenZL-inspired reversible micro-transform DAG (fixed depth <= 2, zero-heap).
//!
//! Instead of sending raw structured bytes straight into a byte-level LZ77
//! matcher, the encoder selects up to two reversible pre-transforms (for
//! example `Delta8 -> ByteShuffle8` for monotonic LBA/timestamp/generation
//! tables) and records the exact DAG byte in the self-describing frame header.
//! No bytecode interpreter or dynamic graph allocation is required on decode.

use crate::HxcError;

/// Atomic reversible byte transform.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u8)]
pub enum Transform {
    /// No-op transform.
    Identity = 0,
    /// Transpose 4-byte lanes (`[a0 a1 a2 a3 b0 b1 b2 b3] -> [a0 b0 a1 b1 a2 b2 a3 b3]`).
    ByteShuffle4 = 1,
    /// Transpose 8-byte lanes.
    ByteShuffle8 = 2,
    /// Byte-wise wrapping delta (`b[i] - b[i-1]`).
    Delta1 = 3,
    /// Little-endian `u32` wrapping delta (tail bytes preserved verbatim).
    Delta4 = 4,
    /// Little-endian `u64` wrapping delta (tail bytes preserved verbatim).
    Delta8 = 5,
    /// Word-wise XOR against the previous little-endian `u32` word.
    XorPrev4 = 6,
}

impl Transform {
    /// Parse a transform id from a 4-bit nibble.
    #[inline]
    pub const fn from_nibble(nibble: u8) -> Result<Self, HxcError> {
        match nibble & 0x0F {
            0 => Ok(Self::Identity),
            1 => Ok(Self::ByteShuffle4),
            2 => Ok(Self::ByteShuffle8),
            3 => Ok(Self::Delta1),
            4 => Ok(Self::Delta4),
            5 => Ok(Self::Delta8),
            6 => Ok(Self::XorPrev4),
            _ => Err(HxcError::BadTransform),
        }
    }

    /// Encode this transform as a 4-bit nibble.
    #[inline]
    pub const fn as_nibble(self) -> u8 {
        self as u8
    }
}

/// Self-describing two-stage transform DAG encoded in a single header byte.
///
/// Low nibble = first stage on encode (second stage on decode).
/// High nibble = second stage on encode (first stage on decode).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct TransformDag {
    /// First reversible transform applied during encoding.
    pub first: Transform,
    /// Second reversible transform applied during encoding.
    pub second: Transform,
}

impl TransformDag {
    /// Identity DAG (no transforms).
    pub const IDENTITY: Self = Self {
        first: Transform::Identity,
        second: Transform::Identity,
    };

    /// Construct a single-stage DAG.
    #[inline]
    pub const fn single(first: Transform) -> Self {
        Self {
            first,
            second: Transform::Identity,
        }
    }

    /// Pack into one header byte.
    #[inline]
    pub const fn to_byte(self) -> u8 {
        self.first.as_nibble() | (self.second.as_nibble() << 4)
    }

    /// Unpack from one header byte, failing closed on unknown transform ids.
    #[inline]
    pub const fn from_byte(byte: u8) -> Result<Self, HxcError> {
        let first = match Transform::from_nibble(byte & 0x0F) {
            Ok(t) => t,
            Err(e) => return Err(e),
        };
        let second = match Transform::from_nibble(byte >> 4) {
            Ok(t) => t,
            Err(e) => return Err(e),
        };
        Ok(Self { first, second })
    }

    /// Apply forward DAG transform (`input -> out`), using `tmp` when two stages run.
    pub fn encode(self, input: &[u8], tmp: &mut [u8], out: &mut [u8]) -> Result<(), HxcError> {
        let len = input.len();
        if out.len() < len {
            return Err(HxcError::BufferTooSmall);
        }
        match (self.first, self.second) {
            (Transform::Identity, Transform::Identity) => {
                out[..len].copy_from_slice(input);
                Ok(())
            }
            (t1, Transform::Identity) => apply_forward(t1, input, &mut out[..len]),
            (Transform::Identity, t2) => apply_forward(t2, input, &mut out[..len]),
            (t1, t2) => {
                if tmp.len() < len {
                    return Err(HxcError::BufferTooSmall);
                }
                apply_forward(t1, input, &mut tmp[..len])?;
                apply_forward(t2, &tmp[..len], &mut out[..len])
            }
        }
    }

    /// Apply inverse DAG transform (`input -> out`), using `tmp` when two stages run.
    pub fn decode(self, input: &[u8], tmp: &mut [u8], out: &mut [u8]) -> Result<(), HxcError> {
        let len = input.len();
        if out.len() < len {
            return Err(HxcError::BufferTooSmall);
        }
        match (self.first, self.second) {
            (Transform::Identity, Transform::Identity) => {
                out[..len].copy_from_slice(input);
                Ok(())
            }
            (t1, Transform::Identity) => apply_inverse(t1, input, &mut out[..len]),
            (Transform::Identity, t2) => apply_inverse(t2, input, &mut out[..len]),
            (t1, t2) => {
                if tmp.len() < len {
                    return Err(HxcError::BufferTooSmall);
                }
                apply_inverse(t2, input, &mut tmp[..len])?;
                apply_inverse(t1, &tmp[..len], &mut out[..len])
            }
        }
    }
}

/// Candidate DAGs evaluated by the fast structural heuristic.
pub const CANDIDATE_DAGS: [TransformDag; 8] = [
    TransformDag::IDENTITY,
    TransformDag::single(Transform::ByteShuffle4),
    TransformDag::single(Transform::ByteShuffle8),
    TransformDag::single(Transform::Delta1),
    TransformDag {
        first: Transform::Delta4,
        second: Transform::ByteShuffle4,
    },
    TransformDag {
        first: Transform::Delta8,
        second: Transform::ByteShuffle8,
    },
    TransformDag::single(Transform::XorPrev4),
    TransformDag {
        first: Transform::XorPrev4,
        second: Transform::ByteShuffle4,
    },
];

/// Cheap compressibility score for transformed bytes (higher is better).
///
/// Counts adjacent equal bytes and zero bytes — strongly correlated with both
/// LZ77 sequence collapsing and canonical Huffman/PivCo coding efficiency,
/// computed in a single branch-light linear pass without floating point.
pub fn score_transformed(bytes: &[u8]) -> u32 {
    if bytes.is_empty() {
        return 0;
    }
    let mut score = 0u32;
    let mut prev = bytes[0];
    if prev == 0 {
        score = score.saturating_add(2);
    }
    let mut i = 1usize;
    while i < bytes.len() {
        let cur = bytes[i];
        if cur == 0 {
            score = score.saturating_add(2);
        }
        if cur == prev {
            score = score.saturating_add(3);
        }
        prev = cur;
        i += 1;
    }
    score
}

/// Estimate whether `input` looks high-entropy (random/encrypted) so we can
/// skip expensive DAG trials quickly. Uses a 256-bit presence mask over the
/// first 256 bytes plus adjacent-repeat count.
pub fn looks_incompressible(input: &[u8]) -> bool {
    if input.len() < 128 {
        return false;
    }
    let sample = &input[..input.len().min(512)];
    let mut seen = [0u64; 4];
    let mut unique = 0u32;
    let mut zero_or_repeat = 0u32;
    let mut prev = sample[0];
    let mut i = 0usize;
    while i < sample.len() {
        let b = sample[i];
        let word = (b >> 6) as usize;
        let bit = 1u64 << (b & 63);
        if (seen[word] & bit) == 0 {
            seen[word] |= bit;
            unique += 1;
        }
        if b == 0 || (i > 0 && b == prev) {
            zero_or_repeat += 1;
        }
        prev = b;
        i += 1;
    }
    // Nearly all byte values seen and almost no repeats/zeros: check 4-byte/8-byte
    // stride delta before giving up (encrypted blocks never pass this either).
    unique >= 235 && zero_or_repeat < 6 && !has_strided_structure(sample)
}

fn has_strided_structure(sample: &[u8]) -> bool {
    if sample.len() < 64 {
        return false;
    }
    let mut match4 = 0u32;
    let mut match8 = 0u32;
    let mut i = 8usize;
    while i < sample.len() {
        if sample[i] == sample[i - 4] {
            match4 += 1;
        }
        if sample[i] == sample[i - 8] {
            match8 += 1;
        }
        i += 1;
    }
    let threshold = (sample.len() as u32) / 10;
    match4 >= threshold || match8 >= threshold
}

fn apply_forward(transform: Transform, input: &[u8], out: &mut [u8]) -> Result<(), HxcError> {
    if out.len() < input.len() {
        return Err(HxcError::BufferTooSmall);
    }
    let out = &mut out[..input.len()];
    match transform {
        Transform::Identity => out.copy_from_slice(input),
        Transform::ByteShuffle4 => shuffle_forward::<4>(input, out),
        Transform::ByteShuffle8 => shuffle_forward::<8>(input, out),
        Transform::Delta1 => delta1_forward(input, out),
        Transform::Delta4 => delta_word_forward::<4>(input, out),
        Transform::Delta8 => delta_word_forward::<8>(input, out),
        Transform::XorPrev4 => xor_prev4_forward(input, out),
    }
    Ok(())
}

fn apply_inverse(transform: Transform, input: &[u8], out: &mut [u8]) -> Result<(), HxcError> {
    if out.len() < input.len() {
        return Err(HxcError::BufferTooSmall);
    }
    let out = &mut out[..input.len()];
    match transform {
        Transform::Identity => out.copy_from_slice(input),
        Transform::ByteShuffle4 => shuffle_inverse::<4>(input, out),
        Transform::ByteShuffle8 => shuffle_inverse::<8>(input, out),
        Transform::Delta1 => delta1_inverse(input, out),
        Transform::Delta4 => delta_word_inverse::<4>(input, out),
        Transform::Delta8 => delta_word_inverse::<8>(input, out),
        Transform::XorPrev4 => xor_prev4_inverse(input, out),
    }
    Ok(())
}

fn shuffle_forward<const W: usize>(input: &[u8], out: &mut [u8]) {
    let groups = input.len() / W;
    let tail = groups * W;
    let mut lane = 0usize;
    while lane < W {
        let dst_base = lane * groups;
        let mut g = 0usize;
        while g < groups {
            out[dst_base + g] = input[g * W + lane];
            g += 1;
        }
        lane += 1;
    }
    if tail < input.len() {
        out[tail..].copy_from_slice(&input[tail..]);
    }
}

fn shuffle_inverse<const W: usize>(input: &[u8], out: &mut [u8]) {
    let groups = input.len() / W;
    let tail = groups * W;
    let mut lane = 0usize;
    while lane < W {
        let src_base = lane * groups;
        let mut g = 0usize;
        while g < groups {
            out[g * W + lane] = input[src_base + g];
            g += 1;
        }
        lane += 1;
    }
    if tail < input.len() {
        out[tail..].copy_from_slice(&input[tail..]);
    }
}

fn delta1_forward(input: &[u8], out: &mut [u8]) {
    if input.is_empty() {
        return;
    }
    let mut prev = 0u8;
    let mut i = 0usize;
    while i < input.len() {
        let cur = input[i];
        out[i] = cur.wrapping_sub(prev);
        prev = cur;
        i += 1;
    }
}

fn delta1_inverse(input: &[u8], out: &mut [u8]) {
    if input.is_empty() {
        return;
    }
    let mut acc = 0u8;
    let mut i = 0usize;
    while i < input.len() {
        acc = acc.wrapping_add(input[i]);
        out[i] = acc;
        i += 1;
    }
}

fn delta_word_forward<const W: usize>(input: &[u8], out: &mut [u8]) {
    let words = input.len() / W;
    let tail = words * W;
    let mut prev = 0u64;
    let mut w = 0usize;
    while w < words {
        let off = w * W;
        let cur = read_le_word::<W>(input, off);
        let diff = cur.wrapping_sub(prev);
        write_le_word::<W>(out, off, diff);
        prev = cur;
        w += 1;
    }
    if tail < input.len() {
        out[tail..].copy_from_slice(&input[tail..]);
    }
}

fn delta_word_inverse<const W: usize>(input: &[u8], out: &mut [u8]) {
    let words = input.len() / W;
    let tail = words * W;
    let mut acc = 0u64;
    let mut w = 0usize;
    while w < words {
        let off = w * W;
        let diff = read_le_word::<W>(input, off);
        acc = acc.wrapping_add(diff);
        write_le_word::<W>(out, off, acc);
        w += 1;
    }
    if tail < input.len() {
        out[tail..].copy_from_slice(&input[tail..]);
    }
}

fn xor_prev4_forward(input: &[u8], out: &mut [u8]) {
    let words = input.len() / 4;
    let tail = words * 4;
    let mut prev = 0u64;
    let mut w = 0usize;
    while w < words {
        let off = w * 4;
        let cur = read_le_word::<4>(input, off);
        write_le_word::<4>(out, off, cur ^ prev);
        prev = cur;
        w += 1;
    }
    if tail < input.len() {
        out[tail..].copy_from_slice(&input[tail..]);
    }
}

fn xor_prev4_inverse(input: &[u8], out: &mut [u8]) {
    let words = input.len() / 4;
    let tail = words * 4;
    let mut acc = 0u64;
    let mut w = 0usize;
    while w < words {
        let off = w * 4;
        acc ^= read_le_word::<4>(input, off);
        write_le_word::<4>(out, off, acc);
        w += 1;
    }
    if tail < input.len() {
        out[tail..].copy_from_slice(&input[tail..]);
    }
}

#[inline]
fn read_le_word<const W: usize>(buf: &[u8], off: usize) -> u64 {
    let mut val = 0u64;
    let mut b = 0usize;
    while b < W {
        val |= u64::from(buf[off + b]) << (b * 8);
        b += 1;
    }
    val
}

#[inline]
fn write_le_word<const W: usize>(buf: &mut [u8], off: usize, val: u64) {
    let mut b = 0usize;
    while b < W {
        buf[off + b] = ((val >> (b * 8)) & 0xFF) as u8;
        b += 1;
    }
}
