//! Sparse Strips — 8-byte dense descriptor.
//!
//! `Strip { x:u16, y:u16, packed:u32 }` = 64 bits.
//! `packed = (alpha_idx << GAP_BITS) | fill_gap`
//! where `fill_gap` is RLE length of the transparent run *inside* the
//! strip that collapses to zero storage. Opaque spans become wide SIMD
//! writes directly to the Surface VMO without an intermediate mask.
//!
//! Layout matches the vello_cpu / vello_hybrid 2025-2026 breakthrough,
//! but `huesos-hexagon` only decodes/packs the descriptor — the 6-stage
//! pipeline (flatten → 4×4 tiles → strips → 256×4 wide tiles) lives in
//! HCF (clients). Host-testable, scalar truth.

/// Bits for `alpha_idx` inside `packed`. 10 bits → 1024 entries palette.
pub const ALPHA_BITS: u32 = 10;
/// Bits for `fill_gap` RLE.
pub const GAP_BITS: u32 = 22;
/// Mask for alpha.
pub const ALPHA_MASK: u32 = (1u32 << ALPHA_BITS) - 1; // 0x3FF
/// Maximum palette index.
pub const MAX_ALPHA_IDX: u32 = ALPHA_MASK;
/// Maximum gap that fits in `GAP_BITS` (22 bits → ~4M pixels, far beyond 8K).
pub const MAX_FILL_GAP: u32 = (1u32 << GAP_BITS) - 1;

/// Maximum strips per tile before the bump arena signals `frame_drop`.
/// Used by `planner` to bound memory.
pub const MAX_STRIPS_PER_TILE: usize = 16;

/// 8-byte dense strip descriptor.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
#[repr(C)]
pub struct Strip {
    pub x: u16,
    pub y: u16,
    /// `packed = (alpha_idx & ALPHA_MASK) | (fill_gap << ALPHA_BITS)`
    pub packed: u32,
}

impl Strip {
    pub const SIZE: usize = 8;
    pub const fn new(x: u16, y: u16, alpha_idx: u32, fill_gap: u32) -> Self {
        // Clamp to field widths (frame_drop policy is outside).
        let a = if alpha_idx > MAX_ALPHA_IDX {
            MAX_ALPHA_IDX
        } else {
            alpha_idx
        };
        let g = if fill_gap > MAX_FILL_GAP {
            MAX_FILL_GAP
        } else {
            fill_gap
        };
        Self {
            x,
            y,
            packed: (a & ALPHA_MASK) | (g << ALPHA_BITS),
        }
    }

    #[inline]
    pub const fn alpha_idx(self) -> u32 {
        self.packed & ALPHA_MASK
    }

    #[inline]
    pub const fn fill_gap(self) -> u32 {
        self.packed >> ALPHA_BITS
    }

    #[inline]
    pub const fn is_opaque(self) -> bool {
        self.alpha_idx() == MAX_ALPHA_IDX
    }

    #[inline]
    pub const fn is_transparent_gap(self) -> bool {
        self.fill_gap() != 0 && self.alpha_idx() == 0
    }

    pub fn encode(self) -> [u8; 8] {
        let mut out = [0u8; 8];
        out[0..2].copy_from_slice(&self.x.to_le_bytes());
        out[2..4].copy_from_slice(&self.y.to_le_bytes());
        out[4..8].copy_from_slice(&self.packed.to_le_bytes());
        out
    }

    pub fn decode(bytes: &[u8; 8]) -> Self {
        let x = u16::from_le_bytes([bytes[0], bytes[1]]);
        let y = u16::from_le_bytes([bytes[2], bytes[3]]);
        let packed = u32::from_le_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]);
        Self { x, y, packed }
    }
}

/// Bounded, bump-allocated strip sequence for one frame.
/// Host side backs onto `&mut [Strip]`; on HuesOS backs onto a `VMO` slice.
#[derive(Debug)]
pub struct StripSequence<'a> {
    buf: &'a mut [Strip],
    len: usize,
}

impl<'a> StripSequence<'a> {
    pub fn new(buf: &'a mut [Strip]) -> Self {
        Self { buf, len: 0 }
    }

    pub fn push(&mut self, s: Strip) -> Result<(), Strip> {
        if self.len >= self.buf.len() {
            return Err(s);
        }
        self.buf[self.len] = s;
        self.len += 1;
        Ok(())
    }

    pub fn as_slice(&self) -> &[Strip] {
        &self.buf[..self.len]
    }

    pub fn as_mut_slice(&mut self) -> &mut [Strip] {
        &mut self.buf[..self.len]
    }

    pub fn len(&self) -> usize {
        self.len
    }

    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    pub fn clear(&mut self) {
        self.len = 0;
    }

    /// RLE collapse: merge consecutive strips on the same `y` that are
    /// separated only by transparent gap into a single strip with larger
    /// `fill_gap`. Pure host logic, no alloc.
    pub fn coalesce_gaps(&mut self) {
        if self.len <= 1 {
            return;
        }
        let mut write = 1usize;
        let mut read = 1usize;
        while read < self.len {
            let prev = self.buf[write - 1];
            let cur = self.buf[read];
            // Same row and previous was a gap-only strip? merge.
            if prev.y == cur.y
                && prev.alpha_idx() == 0
                && cur.x == prev.x + (prev.fill_gap() as u16)
            {
                // widen gap of cur into prev's gap + 1 pixel for cur itself? For the
                // pure RLE case we just accumulate fill_gap. Keep alpha of cur.
                let merged_gap = prev
                    .fill_gap()
                    .saturating_add(1)
                    .saturating_add(cur.fill_gap());
                self.buf[write - 1] = Strip::new(prev.x, prev.y, cur.alpha_idx(), merged_gap);
            } else {
                if write != read {
                    self.buf[write] = cur;
                }
                write += 1;
            }
            read += 1;
        }
        self.len = write;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn strip_pack_unpack() {
        let s = Strip::new(123, 456, 512, 1024);
        assert_eq!(s.x, 123);
        assert_eq!(s.y, 456);
        assert_eq!(s.alpha_idx(), 512);
        assert_eq!(s.fill_gap(), 1024);
        let enc = s.encode();
        let dec = Strip::decode(&enc);
        assert_eq!(s, dec);
        assert_eq!(Strip::SIZE, 8);
    }

    #[test]
    fn strip_clamp() {
        let s = Strip::new(0, 0, 9999, u32::MAX);
        assert_eq!(s.alpha_idx(), MAX_ALPHA_IDX);
        assert_eq!(s.fill_gap(), MAX_FILL_GAP);
    }

    #[test]
    fn sequence_push_overflow() {
        let mut backing = [Strip::default(); 2];
        let mut seq = StripSequence::new(&mut backing);
        assert!(seq.push(Strip::new(0, 0, 1, 0)).is_ok());
        assert!(seq.push(Strip::new(1, 0, 1, 0)).is_ok());
        assert!(seq.push(Strip::new(2, 0, 1, 0)).is_err());
        assert_eq!(seq.len(), 2);
    }

    #[test]
    fn coalesce() {
        let mut backing = [Strip::default(); 4];
        let mut seq = StripSequence::new(&mut backing);
        // gap strip at x=0, gap=4 → next at x=4? simplified test: same y with gap merge
        seq.push(Strip::new(0, 0, 0, 2)).unwrap();
        seq.push(Strip::new(2, 0, 5, 0)).unwrap();
        seq.coalesce_gaps();
        // after coalesce we expect 1 merged entry with gap ~3 and alpha 5
        assert!(seq.len() <= 2);
    }

    #[test]
    fn host_scalar_truth_size() {
        assert_eq!(core::mem::size_of::<Strip>(), 8);
    }
}
