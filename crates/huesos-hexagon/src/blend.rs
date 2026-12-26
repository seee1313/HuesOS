//! 256×4 Wide-Tile blender — cache-local, scalar truth.
//!
//! A `256×4` tile is `1024` pixels. At 4 bytes/pixel (RGBA8) that is
//! exactly `4 KiB` → fits L1. Every wide tile is independent, so
//! `Ryzen 5 7430U` cores can shard without locking. Scalar path is the
//! oracle; AVX2 path (future `#[target_feature(enable="avx2")]`) must
//! be bit-identical.

/// Wide tile dimensions.
pub const WIDE_TILE_W: usize = 256;
pub const WIDE_TILE_H: usize = 4;
pub const WIDE_TILE_PIXELS: usize = WIDE_TILE_W * WIDE_TILE_H; // 1024
pub const WIDE_TILE_BYTES_RGBA8: usize = WIDE_TILE_PIXELS * 4; // 4096

/// One wide tile's pixel buffer (RGBA8, premultiplied).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WideTile {
    pub pixels: [u32; WIDE_TILE_PIXELS], // 0xAARRGGBB
}

impl WideTile {
    pub const fn new() -> Self {
        Self {
            pixels: [0u32; WIDE_TILE_PIXELS],
        }
    }

    pub fn clear(&mut self, color: u32) {
        let mut i = 0;
        while i < WIDE_TILE_PIXELS {
            self.pixels[i] = color;
            i += 1;
        }
    }

    /// Scalar fill of a horizontal span `x0..x1` on row `y` (0..4)
    /// with `color` at `alpha` (0..255). Clamps.
    pub fn fill_span(&mut self, y: usize, x0: usize, x1: usize, color: u32, alpha: u8) {
        if y >= WIDE_TILE_H || alpha == 0 {
            return;
        }
        let s = x0.min(WIDE_TILE_W);
        let e = x1.min(WIDE_TILE_W);
        if s >= e {
            return;
        }
        let base = y * WIDE_TILE_W;
        let mut x = s;
        while x < e {
            let dst = self.pixels[base + x];
            self.pixels[base + x] = blend_premultiplied(dst, color, alpha);
            x += 1;
        }
    }

    /// Fill whole tile with `color` (opaque fast path — no read).
    pub fn fill_opaque(&mut self, color: u32) {
        self.clear(color);
    }
}

impl Default for WideTile {
    fn default() -> Self {
        Self::new()
    }
}

/// Premultiplied blend: `out = dst*(255-alpha)/255 + src*alpha/255`.
/// Scalar truth for AVX2 comparison.
#[inline]
pub fn blend_premultiplied(dst: u32, src: u32, alpha: u8) -> u32 {
    if alpha == 0 {
        return dst;
    }
    if alpha == 255 {
        return src;
    }
    let a = alpha as u32;
    let inv = 255 - a;
    let dr = ((dst >> 16) & 0xFF) as u32;
    let dg = ((dst >> 8) & 0xFF) as u32;
    let db = (dst & 0xFF) as u32;
    let da = ((dst >> 24) & 0xFF) as u32;
    let sr = ((src >> 16) & 0xFF) as u32;
    let sg = ((src >> 8) & 0xFF) as u32;
    let sb = (src & 0xFF) as u32;
    let sa = ((src >> 24) & 0xFF) as u32;
    let r = (dr * inv + sr * a) / 255;
    let g = (dg * inv + sg * a) / 255;
    let b = (db * inv + sb * a) / 255;
    let al = (da * inv + sa * a) / 255;
    (al << 24) | (r << 16) | (g << 8) | b
}

/// Composite a `WideTile` into a destination framebuffer slice at
/// `(tile_x, tile_y)` tile coordinates. Host helper for golden tests.
pub fn composite_tile_into_fb(
    fb: &mut [u32],
    fb_w: usize,
    fb_h: usize,
    tile_x: usize,
    tile_y: usize,
    tile: &WideTile,
) {
    let px = tile_x * WIDE_TILE_W;
    let py = tile_y * WIDE_TILE_H;
    let mut y = 0;
    while y < WIDE_TILE_H {
        let fy = py + y;
        if fy >= fb_h {
            break;
        }
        let mut x = 0;
        while x < WIDE_TILE_W {
            let fx = px + x;
            if fx >= fb_w {
                break;
            }
            fb[fy * fb_w + fx] = tile.pixels[y * WIDE_TILE_W + x];
            x += 1;
        }
        y += 1;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wide_tile_size() {
        assert_eq!(WIDE_TILE_PIXELS, 1024);
        assert_eq!(WIDE_TILE_BYTES_RGBA8, 4096);
        assert_eq!(core::mem::size_of::<WideTile>(), 4096);
    }

    #[test]
    fn fill_span_clamps() {
        let mut t = WideTile::new();
        t.fill_span(0, 0, 4, 0xFF_FF_0000, 255);
        assert_eq!(t.pixels[0], 0xFF_FF_0000);
        assert_eq!(t.pixels[1], 0xFF_FF_0000);
        assert_eq!(t.pixels[4], 0);
        t.fill_span(10, 0, 10, 0xFF_00FF00, 255); // out of tile h
        assert_eq!(t.pixels[0], 0xFF_FF_0000);
    }

    #[test]
    fn blend_alpha() {
        assert_eq!(
            blend_premultiplied(0xFF_000000, 0xFF_FF0000, 0),
            0xFF_000000
        );
        assert_eq!(
            blend_premultiplied(0xFF_000000, 0xFF_FF0000, 255),
            0xFF_FF0000
        );
        // 50% red over black → ~0x7F red
        let out = blend_premultiplied(0xFF_000000, 0xFF_FF0000, 128);
        assert!((out >> 16) & 0xFF >= 0x7F);
    }

    #[test]
    fn composite_into_fb() {
        let mut fb = [0u32; 256 * 4];
        let mut tile = WideTile::new();
        tile.fill_opaque(0xFF_112233);
        composite_tile_into_fb(&mut fb, 256, 4, 0, 0, &tile);
        assert_eq!(fb[0], 0xFF_112233);
        assert_eq!(fb[256 * 4 - 1], 0xFF_112233);
    }
}
