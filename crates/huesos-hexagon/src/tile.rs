//! Screen TileBitset — damage & occlusion as fixed `u64` bitset.
//!
//! A screen is tiled `32×32` (or `64×64` in v2) pixels. A `FullHD`
//! `1920×1080` screen is `60×34 = 2040` tiles → `[u64; 32]` = 256 B.
//! `4K` `3840×2160` is `120×68 = 8160` tiles → `[u64; 128]` = 1 KiB.
//! The whole bitset lives in registers/stack, no heap, and the
//! front-to-back occlusion walk is pure `& !` + `|`.

/// Tile size in pixels. Keep as const for 32 / 64 switch.
pub const TILE_32: usize = 32;
pub const TILE_64: usize = 64;

/// Tile coordinate (tile-space, not pixel-space).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TileCoord {
    pub tx: u16,
    pub ty: u16,
}

impl TileCoord {
    pub const fn new(tx: u16, ty: u16) -> Self {
        Self { tx, ty }
    }

    /// Pixel rect of this tile for `tile = 32`.
    pub const fn pixel_rect_32(self) -> (u16, u16, u16, u16) {
        let x = self.tx as usize * TILE_32;
        let y = self.ty as usize * TILE_32;
        (x as u16, y as u16, TILE_32 as u16, TILE_32 as u16)
    }
}

/// Fixed-capacity bitset. `N` words → `N*64` tiles.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TileBitset<const N: usize> {
    words: [u64; N],
}

impl<const N: usize> TileBitset<N> {
    pub const WORDS: usize = N;
    pub const BITS: usize = N * 64;

    pub const fn new() -> Self {
        Self { words: [0u64; N] }
    }

    pub fn clear(&mut self) {
        let mut i = 0;
        while i < N {
            self.words[i] = 0;
            i += 1;
        }
    }

    pub fn set(&mut self, bit: usize) {
        if bit < Self::BITS {
            self.words[bit / 64] |= 1u64 << (bit % 64);
        }
    }

    pub fn clear_bit(&mut self, bit: usize) {
        if bit < Self::BITS {
            self.words[bit / 64] &= !(1u64 << (bit % 64));
        }
    }

    pub fn test(&self, bit: usize) -> bool {
        if bit >= Self::BITS {
            return false;
        }
        (self.words[bit / 64] >> (bit % 64)) & 1 != 0
    }

    pub fn union_with(&mut self, other: &Self) {
        let mut i = 0;
        while i < N {
            self.words[i] |= other.words[i];
            i += 1;
        }
    }

    pub fn intersect_with(&mut self, other: &Self) {
        let mut i = 0;
        while i < N {
            self.words[i] &= other.words[i];
            i += 1;
        }
    }

    pub fn difference_with(&mut self, other: &Self) {
        let mut i = 0;
        while i < N {
            self.words[i] &= !other.words[i];
            i += 1;
        }
    }

    pub fn and_not(&self, other: &Self) -> Self {
        let mut out = Self::new();
        let mut i = 0;
        while i < N {
            out.words[i] = self.words[i] & !other.words[i];
            i += 1;
        }
        out
    }

    pub fn or(&self, other: &Self) -> Self {
        let mut out = Self::new();
        let mut i = 0;
        while i < N {
            out.words[i] = self.words[i] | other.words[i];
            i += 1;
        }
        out
    }

    pub fn is_empty(&self) -> bool {
        let mut i = 0;
        while i < N {
            if self.words[i] != 0 {
                return false;
            }
            i += 1;
        }
        true
    }

    pub fn count(&self) -> usize {
        let mut c = 0;
        let mut i = 0;
        while i < N {
            c += self.words[i].count_ones() as usize;
            i += 1;
        }
        c
    }

    /// Iterate dirty tile indices `0..N*64`.
    pub fn iter_bits(&self) -> TileBitIter<'_, N> {
        TileBitIter {
            bitset: self,
            word_idx: 0,
            bit_in_word: 0,
        }
    }

    /// Build from a pixel rect `x,y,w,h` on a screen `screen_w×screen_h`
    /// tiled `tile = 32`. Clamps.
    #[allow(clippy::too_many_arguments)]
    pub fn from_rect(
        &mut self,
        x: u16,
        y: u16,
        w: u16,
        h: u16,
        screen_w: u16,
        screen_h: u16,
        tile: usize,
    ) {
        self.clear();
        if w == 0 || h == 0 {
            return;
        }
        let tiles_x = (screen_w as usize).div_ceil(tile);
        let tiles_y = (screen_h as usize).div_ceil(tile);
        let x0 = (x as usize) / tile;
        let y0 = (y as usize) / tile;
        let x1 = ((x as usize + w as usize).div_ceil(tile)).min(tiles_x);
        let y1 = ((y as usize + h as usize).div_ceil(tile)).min(tiles_y);
        let mut ty = y0;
        while ty < y1 {
            let mut tx = x0;
            while tx < x1 {
                let bit = ty * tiles_x + tx;
                self.set(bit);
                tx += 1;
            }
            ty += 1;
        }
    }

    /// Raw words for `huesos-fb` / MPO.
    pub fn as_words(&self) -> &[u64; N] {
        &self.words
    }

    pub fn words_mut(&mut self) -> &mut [u64; N] {
        &mut self.words
    }
}

impl<const N: usize> Default for TileBitset<N> {
    fn default() -> Self {
        Self::new()
    }
}

pub struct TileBitIter<'a, const N: usize> {
    bitset: &'a TileBitset<N>,
    word_idx: usize,
    bit_in_word: usize,
}

impl<'a, const N: usize> Iterator for TileBitIter<'a, N> {
    type Item = usize;
    fn next(&mut self) -> Option<Self::Item> {
        while self.word_idx < N {
            let w = self.bitset.words[self.word_idx];
            while self.bit_in_word < 64 {
                let bit = self.word_idx * 64 + self.bit_in_word;
                let b = self.bit_in_word;
                self.bit_in_word += 1;
                if (w >> b) & 1 != 0 {
                    return Some(bit);
                }
            }
            self.word_idx += 1;
            self.bit_in_word = 0;
        }
        None
    }
}

/// Front-to-back occlusion walk.
///
/// `layers` are in z-order front→back. Returns per-layer `visible` bitsets
/// (what of that layer is not covered by any layer in front of it).
pub fn occlusion_walk<const N: usize>(layers: &[TileBitset<N>], out_visible: &mut [TileBitset<N>]) {
    assert!(out_visible.len() >= layers.len());
    let mut occluded = TileBitset::<N>::new();
    let mut i = 0;
    while i < layers.len() {
        let mut vis = layers[i];
        vis.difference_with(&occluded);
        out_visible[i] = vis;
        let mut nxt = occluded;
        nxt.union_with(&layers[i]);
        occluded = nxt;
        i += 1;
    }
    // Tail (unused) clear.
    while i < out_visible.len() {
        out_visible[i] = TileBitset::new();
        i += 1;
    }
}

/// Damage = `prev XOR next` (what changed between frames).
pub fn damage<const N: usize>(prev: &TileBitset<N>, next: &TileBitset<N>) -> TileBitset<N> {
    let mut out = TileBitset::new();
    let mut i = 0;
    while i < N {
        out.words[i] = prev.words[i] ^ next.words[i];
        i += 1;
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn new_is_empty() {
        let b = TileBitset::<32>::new();
        assert!(b.is_empty());
        assert_eq!(b.count(), 0);
    }

    #[test]
    fn set_test_count() {
        let mut b = TileBitset::<2>::new();
        b.set(0);
        b.set(63);
        b.set(64);
        assert!(b.test(0));
        assert!(b.test(63));
        assert!(b.test(64));
        assert!(!b.test(1));
        assert_eq!(b.count(), 3);
        b.clear_bit(63);
        assert!(!b.test(63));
        assert_eq!(b.count(), 2);
    }

    #[test]
    fn union_intersect() {
        let mut a = TileBitset::<1>::new();
        let mut b = TileBitset::<1>::new();
        a.set(1);
        b.set(2);
        let mut u = a;
        u.union_with(&b);
        assert_eq!(u.count(), 2);
        let mut i = a;
        i.intersect_with(&b);
        assert!(i.is_empty());
    }

    #[test]
    fn from_rect_32() {
        // 1920x1080, tile 32 → 60×34
        let mut b = TileBitset::<32>::new();
        b.from_rect(0, 0, 64, 32, 1920, 1080, 32);
        // 2×1 tiles
        assert_eq!(b.count(), 2);
        // clamped outside screen → still bounded
        b.from_rect(1900, 1060, 100, 100, 1920, 1080, 32);
        assert!(b.count() <= 4);
    }

    #[test]
    fn occlusion_walk_front_covers_back() {
        // 1 word → 64 tiles
        let mut front = TileBitset::<1>::new();
        let mut back = TileBitset::<1>::new();
        front.set(0);
        front.set(1);
        back.set(1);
        back.set(2);
        let layers = [front, back];
        let mut vis = [TileBitset::new(), TileBitset::new()];
        occlusion_walk(&layers, &mut vis);
        assert_eq!(vis[0].count(), 2); // front fully visible
        assert!(vis[1].test(2));
        assert!(!vis[1].test(1)); // occluded
        assert_eq!(vis[1].count(), 1);
    }

    #[test]
    fn damage_xor() {
        let mut a = TileBitset::<1>::new();
        let mut b = TileBitset::<1>::new();
        a.set(0);
        a.set(1);
        b.set(1);
        b.set(2);
        let d = damage(&a, &b);
        assert!(d.test(0));
        assert!(!d.test(1));
        assert!(d.test(2));
        assert_eq!(d.count(), 2);
    }

    #[test]
    fn iter_bits() {
        let mut b = TileBitset::<1>::new();
        b.set(5);
        b.set(63);
        let v: std::vec::Vec<usize> = b.iter_bits().collect();
        assert_eq!(v, std::vec![5, 63]);
    }
}
