//! Pure-Rust `#![forbid(unsafe_code)]` image decoder (`PNG`, `JPEG`, `BMP`, `GIF`)
//! and 24-bit TrueColor half-block (`▀`) resampler for terminal rendering.

use alloc::vec;
use alloc::vec::Vec;

use crate::http::decompress_zlib;

/// Maximum decoded pixel count (4 megapixels = 16 MiB RGBA) to bound heap usage.
const MAX_IMAGE_PIXELS: usize = 4 * 1024 * 1024;

/// Decoded RGBA8 image in row-major order (`4` bytes per pixel).
#[derive(Clone, Debug)]
pub struct DecodedImage {
    pub width: u32,
    pub height: u32,
    pub rgba: Vec<u8>,
}

/// One terminal character cell rendered via `'▀'` (`fg` = top half, `bg` = bottom half).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct HalfBlockCell {
    pub top: (u8, u8, u8),
    pub bottom: (u8, u8, u8),
}

/// Downsampled TrueColor terminal image ready to embed into document lines.
#[derive(Clone, Debug)]
pub struct HalfBlockImage {
    pub cols: usize,
    pub rows: Vec<Vec<HalfBlockCell>>,
    pub orig_w: u32,
    pub orig_h: u32,
}

impl HalfBlockImage {
    /// Resample `img` to fit within `(max_cols, max_cell_rows)` while preserving
    /// geometric aspect ratio on a `6 × 14` cell (`6 × 7` per half-block pixel).
    pub fn from_decoded(
        img: &DecodedImage,
        max_cols: usize,
        max_cell_rows: usize,
        matte_bg: (u8, u8, u8),
    ) -> Option<Self> {
        if img.width == 0 || img.height == 0 || max_cols < 4 || max_cell_rows < 2 {
            return None;
        }
        let src_w = img.width as usize;
        let src_h = img.height as usize;
        if src_w
            .checked_mul(src_h)
            .and_then(|px| px.checked_mul(4))
            .is_none_or(|need| need > img.rgba.len())
        {
            return None;
        }

        // Natural cell size: 1 column = ~6 screen px, 1 half-row = ~7 screen px.
        // Scale down if larger than viewport, or cap small icons near 1:4px so favicons stay crisp.
        let mut target_cols = (src_w.div_ceil(4)).clamp(4, max_cols);
        // Corresponding half-block vertical pixels: (target_cols * 6 * src_h) / (src_w * 7)
        let mut target_half_rows =
            ((target_cols as u64 * 6 * src_h as u64).div_ceil(src_w as u64 * 7) as usize).max(2);
        let max_half_rows = max_cell_rows.saturating_mul(2);
        if target_half_rows > max_half_rows {
            target_half_rows = max_half_rows;
            target_cols = ((target_half_rows as u64 * 7 * src_w as u64).div_ceil(src_h as u64 * 6)
                as usize)
                .clamp(2, max_cols);
        }
        if !target_half_rows.is_multiple_of(2) {
            target_half_rows += 1;
        }
        let cell_rows = target_half_rows / 2;
        let mut rows = Vec::with_capacity(cell_rows);

        for cy in 0..cell_rows {
            let mut line = Vec::with_capacity(target_cols);
            let py_top = cy * 2;
            let py_bot = cy * 2 + 1;
            for cx in 0..target_cols {
                let top = sample_box(img, cx, py_top, target_cols, target_half_rows, matte_bg);
                let bottom = sample_box(img, cx, py_bot, target_cols, target_half_rows, matte_bg);
                line.push(HalfBlockCell { top, bottom });
            }
            rows.push(line);
        }

        Some(Self {
            cols: target_cols,
            rows,
            orig_w: img.width,
            orig_h: img.height,
        })
    }
}

fn sample_box(
    img: &DecodedImage,
    dst_x: usize,
    dst_y: usize,
    dst_w: usize,
    dst_h: usize,
    matte: (u8, u8, u8),
) -> (u8, u8, u8) {
    let sw = img.width as usize;
    let sh = img.height as usize;
    if sw == 0 || sh == 0 || dst_w == 0 || dst_h == 0 {
        return matte;
    }
    let x0 = ((dst_x as u64 * sw as u64) / dst_w as u64) as usize;
    let x0 = x0.min(sw - 1);
    let x1 = (((dst_x as u64 + 1) * sw as u64).div_ceil(dst_w as u64) as usize)
        .max(x0 + 1)
        .min(sw);
    let y0 = ((dst_y as u64 * sh as u64) / dst_h as u64) as usize;
    let y0 = y0.min(sh - 1);
    let y1 = (((dst_y as u64 + 1) * sh as u64).div_ceil(dst_h as u64) as usize)
        .max(y0 + 1)
        .min(sh);

    let mut r_acc = 0u64;
    let mut g_acc = 0u64;
    let mut b_acc = 0u64;
    let mut count = 0u64;

    for y in y0..y1 {
        let row_off = y * sw * 4;
        for x in x0..x1 {
            let off = row_off + x * 4;
            let sr = u64::from(img.rgba[off]);
            let sg = u64::from(img.rgba[off + 1]);
            let sb = u64::from(img.rgba[off + 2]);
            let sa = u64::from(img.rgba[off + 3]);
            let inv_a = 255 - sa;
            r_acc += (sr * sa + u64::from(matte.0) * inv_a) / 255;
            g_acc += (sg * sa + u64::from(matte.1) * inv_a) / 255;
            b_acc += (sb * sa + u64::from(matte.2) * inv_a) / 255;
            count += 1;
        }
    }
    match (
        r_acc.checked_div(count),
        g_acc.checked_div(count),
        b_acc.checked_div(count),
    ) {
        (Some(r), Some(g), Some(b)) => (r as u8, g as u8, b as u8),
        _ => matte,
    }
}

/// Auto-detect and decode `PNG`, `JPEG`, `BMP`, or `GIF` image bytes.
pub fn decode_image(bytes: &[u8]) -> Result<DecodedImage, &'static str> {
    if bytes.len() >= 8 && &bytes[..8] == b"\x89PNG\r\n\x1a\n" {
        decode_png(bytes)
    } else if bytes.len() >= 3 && bytes[0] == 0xFF && bytes[1] == 0xD8 && bytes[2] == 0xFF {
        decode_jpeg(bytes)
    } else if bytes.len() >= 14 && &bytes[..2] == b"BM" {
        decode_bmp(bytes)
    } else if bytes.len() >= 6 && (&bytes[..6] == b"GIF87a" || &bytes[..6] == b"GIF89a") {
        decode_gif(bytes)
    } else {
        Err("unsupported image format")
    }
}

// ============================================================================
// PNG Decoder (RFC 2083)
// ============================================================================

fn paeth_predictor(a: u8, b: u8, c: u8) -> u8 {
    let ia = i32::from(a);
    let ib = i32::from(b);
    let ic = i32::from(c);
    let p = ia + ib - ic;
    let pa = (p - ia).abs();
    let pb = (p - ib).abs();
    let pc = (p - ic).abs();
    if pa <= pb && pa <= pc {
        a
    } else if pb <= pc {
        b
    } else {
        c
    }
}

fn unfilter_pass(
    raw: &[u8],
    w: usize,
    h: usize,
    bit_depth: u8,
    channels: usize,
) -> Result<Vec<u8>, &'static str> {
    if w == 0 || h == 0 {
        return Ok(Vec::new());
    }
    let bits_per_pixel = usize::from(bit_depth) * channels;
    let bpp = bits_per_pixel.div_ceil(8).max(1);
    let stride = (w * bits_per_pixel).div_ceil(8);
    let needed = h.saturating_mul(stride + 1);
    if raw.len() < needed {
        return Err("truncated PNG IDAT scanlines");
    }
    let mut out = vec![0u8; h * stride];
    for y in 0..h {
        let src_row = &raw[y * (stride + 1)..(y + 1) * (stride + 1)];
        let filter = src_row[0];
        let src = &src_row[1..];
        let dst_off = y * stride;
        for x in 0..stride {
            let a = if x >= bpp { out[dst_off + x - bpp] } else { 0 };
            let b = if y > 0 { out[(y - 1) * stride + x] } else { 0 };
            let c = if y > 0 && x >= bpp {
                out[(y - 1) * stride + x - bpp]
            } else {
                0
            };
            let val = match filter {
                0 => src[x],
                1 => src[x].wrapping_add(a),
                2 => src[x].wrapping_add(b),
                3 => src[x].wrapping_add(((u16::from(a) + u16::from(b)) / 2) as u8),
                4 => src[x].wrapping_add(paeth_predictor(a, b, c)),
                _ => return Err("invalid PNG scanline filter"),
            };
            out[dst_off + x] = val;
        }
    }
    Ok(out)
}

fn unpack_png_row_to_rgba(
    row: &[u8],
    w: usize,
    bit_depth: u8,
    color_type: u8,
    palette: &[[u8; 4]],
    trns: &[u8],
    dst_rgba: &mut [u8],
) {
    let read_sample = |idx: usize| -> u8 {
        match bit_depth {
            1 => {
                let b = row.get(idx / 8).copied().unwrap_or(0);
                (b >> (7 - (idx % 8))) & 1
            }
            2 => {
                let b = row.get(idx / 4).copied().unwrap_or(0);
                (b >> (6 - (idx % 4) * 2)) & 3
            }
            4 => {
                let b = row.get(idx / 2).copied().unwrap_or(0);
                (b >> (4 - (idx % 2) * 4)) & 0x0F
            }
            16 => row.get(idx * 2).copied().unwrap_or(0),
            _ => row.get(idx).copied().unwrap_or(0),
        }
    };
    let scale_gray = |v: u8| -> u8 {
        match bit_depth {
            1 => v * 255,
            2 => v * 85,
            4 => v * 17,
            _ => v,
        }
    };

    for x in 0..w {
        let out = &mut dst_rgba[x * 4..x * 4 + 4];
        match color_type {
            0 => {
                let raw_v = read_sample(x);
                let g = scale_gray(raw_v);
                let a = if trns.len() >= 2 && raw_v == trns[1] {
                    0
                } else {
                    255
                };
                out.copy_from_slice(&[g, g, g, a]);
            }
            2 => {
                let r = read_sample(x * 3);
                let g = read_sample(x * 3 + 1);
                let b = read_sample(x * 3 + 2);
                let a = if trns.len() >= 6 && r == trns[1] && g == trns[3] && b == trns[5] {
                    0
                } else {
                    255
                };
                out.copy_from_slice(&[r, g, b, a]);
            }
            3 => {
                let idx = usize::from(read_sample(x));
                let c = palette.get(idx).copied().unwrap_or([0, 0, 0, 255]);
                out.copy_from_slice(&c);
            }
            4 => {
                let g = scale_gray(read_sample(x * 2));
                let a = scale_gray(read_sample(x * 2 + 1));
                out.copy_from_slice(&[g, g, g, a]);
            }
            6 => {
                let r = read_sample(x * 4);
                let g = read_sample(x * 4 + 1);
                let b = read_sample(x * 4 + 2);
                let a = read_sample(x * 4 + 3);
                out.copy_from_slice(&[r, g, b, a]);
            }
            _ => out.copy_from_slice(&[0, 0, 0, 255]),
        }
    }
}

fn decode_png(bytes: &[u8]) -> Result<DecodedImage, &'static str> {
    let mut pos = 8usize;
    let mut width = 0u32;
    let mut height = 0u32;
    let mut bit_depth = 8u8;
    let mut color_type = 6u8;
    let mut interlace = 0u8;
    let mut palette: Vec<[u8; 4]> = Vec::new();
    let mut trns: Vec<u8> = Vec::new();
    let mut idat = Vec::new();

    while pos + 8 <= bytes.len() {
        let len = u32::from_be_bytes([bytes[pos], bytes[pos + 1], bytes[pos + 2], bytes[pos + 3]])
            as usize;
        let kind = &bytes[pos + 4..pos + 8];
        pos += 8;
        if pos.saturating_add(len).saturating_add(4) > bytes.len() {
            break;
        }
        let chunk = &bytes[pos..pos + len];
        match kind {
            b"IHDR" => {
                if chunk.len() < 13 {
                    return Err("short PNG IHDR");
                }
                width = u32::from_be_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]);
                height = u32::from_be_bytes([chunk[4], chunk[5], chunk[6], chunk[7]]);
                bit_depth = chunk[8];
                color_type = chunk[9];
                interlace = chunk[12];
            }
            b"PLTE" => {
                palette.clear();
                for rgb in chunk.chunks_exact(3) {
                    palette.push([rgb[0], rgb[1], rgb[2], 255]);
                }
            }
            b"tRNS" => {
                trns.clear();
                trns.extend_from_slice(chunk);
                if color_type == 3 {
                    for (i, &alpha) in chunk.iter().enumerate() {
                        if let Some(entry) = palette.get_mut(i) {
                            entry[3] = alpha;
                        }
                    }
                }
            }
            b"IDAT" => {
                idat.extend_from_slice(chunk);
            }
            b"IEND" => break,
            _ => {}
        }
        pos += len + 4;
    }

    let w = width as usize;
    let h = height as usize;
    if w == 0 || h == 0 || w.saturating_mul(h) > MAX_IMAGE_PIXELS {
        return Err("invalid or oversized PNG dimensions");
    }
    let channels: usize = match color_type {
        0 | 3 => 1,
        4 => 2,
        2 => 3,
        6 => 4,
        _ => return Err("unsupported PNG color type"),
    };
    if !matches!(bit_depth, 1 | 2 | 4 | 8 | 16) {
        return Err("unsupported PNG bit depth");
    }

    let max_raw = w
        .saturating_mul(h)
        .saturating_mul(8)
        .saturating_add(h * 8 + 64);
    let raw = decompress_zlib(&idat, max_raw)?;
    let mut rgba = vec![0u8; w * h * 4];

    if interlace == 0 {
        let bits_per_pixel = usize::from(bit_depth) * channels;
        let stride = (w * bits_per_pixel).div_ceil(8);
        let unfiltered = unfilter_pass(&raw, w, h, bit_depth, channels)?;
        for y in 0..h {
            unpack_png_row_to_rgba(
                &unfiltered[y * stride..(y + 1) * stride],
                w,
                bit_depth,
                color_type,
                &palette,
                &trns,
                &mut rgba[y * w * 4..(y + 1) * w * 4],
            );
        }
    } else if interlace == 1 {
        const X0: [usize; 7] = [0, 4, 0, 2, 0, 1, 0];
        const Y0: [usize; 7] = [0, 0, 4, 0, 2, 0, 1];
        const DX: [usize; 7] = [8, 8, 4, 4, 2, 2, 1];
        const DY: [usize; 7] = [8, 8, 8, 4, 4, 2, 2];
        let bits_per_pixel = usize::from(bit_depth) * channels;
        let mut cursor = 0usize;
        for pass in 0..7 {
            let pw = if w > X0[pass] {
                (w - X0[pass]).div_ceil(DX[pass])
            } else {
                0
            };
            let ph = if h > Y0[pass] {
                (h - Y0[pass]).div_ceil(DY[pass])
            } else {
                0
            };
            if pw == 0 || ph == 0 {
                continue;
            }
            let stride = (pw * bits_per_pixel).div_ceil(8);
            let pass_bytes = ph * (stride + 1);
            if cursor + pass_bytes > raw.len() {
                return Err("truncated Adam7 PNG stream");
            }
            let unfiltered = unfilter_pass(
                &raw[cursor..cursor + pass_bytes],
                pw,
                ph,
                bit_depth,
                channels,
            )?;
            cursor += pass_bytes;
            let mut pass_row_rgba = vec![0u8; pw * 4];
            for py in 0..ph {
                unpack_png_row_to_rgba(
                    &unfiltered[py * stride..(py + 1) * stride],
                    pw,
                    bit_depth,
                    color_type,
                    &palette,
                    &trns,
                    &mut pass_row_rgba,
                );
                let dst_y = Y0[pass] + py * DY[pass];
                for px in 0..pw {
                    let dst_x = X0[pass] + px * DX[pass];
                    let dst_off = (dst_y * w + dst_x) * 4;
                    rgba[dst_off..dst_off + 4].copy_from_slice(&pass_row_rgba[px * 4..px * 4 + 4]);
                }
            }
        }
    } else {
        return Err("unsupported PNG interlace mode");
    }

    Ok(DecodedImage {
        width,
        height,
        rgba,
    })
}

// ============================================================================
// BMP Decoder (24-bit, 32-bit, 8-bit uncompressed DIB)
// ============================================================================

fn decode_bmp(bytes: &[u8]) -> Result<DecodedImage, &'static str> {
    if bytes.len() < 54 {
        return Err("truncated BMP header");
    }
    let pixel_offset = u32::from_le_bytes([bytes[10], bytes[11], bytes[12], bytes[13]]) as usize;
    let dib_size = u32::from_le_bytes([bytes[14], bytes[15], bytes[16], bytes[17]]) as usize;
    let raw_w = i32::from_le_bytes([bytes[18], bytes[19], bytes[20], bytes[21]]);
    let raw_h = i32::from_le_bytes([bytes[22], bytes[23], bytes[24], bytes[25]]);
    let bpp = u16::from_le_bytes([bytes[28], bytes[29]]);
    let compression = u32::from_le_bytes([bytes[30], bytes[31], bytes[32], bytes[33]]);

    if raw_w <= 0 || raw_h == 0 || (compression != 0 && compression != 3) {
        return Err("unsupported BMP variant");
    }
    let top_down = raw_h < 0;
    let w = raw_w as usize;
    let h = raw_h.unsigned_abs() as usize;
    if w.saturating_mul(h) > MAX_IMAGE_PIXELS {
        return Err("oversized BMP image");
    }

    let mut palette = [[0u8; 4]; 256];
    if bpp == 8 {
        let pal_off = 14usize.saturating_add(dib_size);
        for (i, slot) in palette.iter_mut().enumerate() {
            let off = pal_off + i * 4;
            if off + 4 <= bytes.len() && off + 4 <= pixel_offset {
                *slot = [bytes[off + 2], bytes[off + 1], bytes[off], 255];
            }
        }
    }

    let row_stride = ((w * usize::from(bpp)).div_ceil(32)) * 4;
    if pixel_offset.saturating_add(row_stride.saturating_mul(h)) > bytes.len() {
        return Err("truncated BMP pixel array");
    }

    let mut rgba = vec![0u8; w * h * 4];
    for sy in 0..h {
        let dy = if top_down { sy } else { h - 1 - sy };
        let src = &bytes[pixel_offset + sy * row_stride..pixel_offset + (sy + 1) * row_stride];
        let dst = &mut rgba[dy * w * 4..(dy + 1) * w * 4];
        match bpp {
            24 => {
                for x in 0..w {
                    dst[x * 4] = src[x * 3 + 2];
                    dst[x * 4 + 1] = src[x * 3 + 1];
                    dst[x * 4 + 2] = src[x * 3];
                    dst[x * 4 + 3] = 255;
                }
            }
            32 => {
                for x in 0..w {
                    dst[x * 4] = src[x * 4 + 2];
                    dst[x * 4 + 1] = src[x * 4 + 1];
                    dst[x * 4 + 2] = src[x * 4];
                    let a = src[x * 4 + 3];
                    dst[x * 4 + 3] = if a == 0 && compression == 0 { 255 } else { a };
                }
            }
            8 => {
                for x in 0..w {
                    let c = palette[usize::from(src[x])];
                    dst[x * 4..x * 4 + 4].copy_from_slice(&c);
                }
            }
            _ => return Err("unsupported BMP bits-per-pixel"),
        }
    }

    Ok(DecodedImage {
        width: w as u32,
        height: h as u32,
        rgba,
    })
}

// ============================================================================
// GIF87a / GIF89a First-Frame Decoder
// ============================================================================

fn decode_gif_lzw(
    min_code_size: u8,
    blocks: &[u8],
    max_pixels: usize,
) -> Result<Vec<u8>, &'static str> {
    if !(2..=8).contains(&min_code_size) {
        return Err("invalid GIF LZW min_code_size");
    }
    let clear_code = 1u16 << min_code_size;
    let end_code = clear_code + 1;
    let mut code_size = u32::from(min_code_size) + 1;
    let mut next_code = end_code + 1;

    let mut prefix = [0u16; 4096];
    let mut suffix = [0u8; 4096];
    for i in 0..clear_code {
        suffix[usize::from(i)] = i as u8;
    }

    let mut bit_buf = 0u32;
    let mut bit_cnt = 0u32;
    let mut byte_pos = 0usize;
    let mut out = Vec::with_capacity(max_pixels.min(65_536));
    let mut stack = [0u8; 4096];
    let mut prev_code: Option<u16> = None;
    let mut first_byte = 0u8;

    loop {
        while bit_cnt < code_size && byte_pos < blocks.len() {
            bit_buf |= u32::from(blocks[byte_pos]) << bit_cnt;
            byte_pos += 1;
            bit_cnt += 8;
        }
        if bit_cnt < code_size {
            break;
        }
        let code = (bit_buf & ((1u32 << code_size) - 1)) as u16;
        bit_buf >>= code_size;
        bit_cnt -= code_size;

        if code == clear_code {
            code_size = u32::from(min_code_size) + 1;
            next_code = end_code + 1;
            prev_code = None;
            continue;
        }
        if code == end_code {
            break;
        }

        let mut sp = 0usize;
        let cur = if code < next_code {
            code
        } else if code == next_code {
            let Some(p) = prev_code else {
                return Err("corrupt GIF LZW stream");
            };
            stack[sp] = first_byte;
            sp += 1;
            p
        } else {
            return Err("GIF LZW code out of range");
        };

        let mut c = cur;
        while c >= clear_code && sp + 1 < stack.len() {
            stack[sp] = suffix[usize::from(c)];
            sp += 1;
            c = prefix[usize::from(c)];
        }
        first_byte = suffix[usize::from(c)];
        stack[sp] = first_byte;
        sp += 1;

        for i in (0..sp).rev() {
            if out.len() < max_pixels {
                out.push(stack[i]);
            }
        }

        if let Some(p) = prev_code {
            if next_code < 4096 {
                prefix[usize::from(next_code)] = p;
                suffix[usize::from(next_code)] = first_byte;
                next_code += 1;
                if u32::from(next_code) == (1u32 << code_size) && code_size < 12 {
                    code_size += 1;
                }
            }
        }
        prev_code = Some(code);
        if out.len() >= max_pixels {
            break;
        }
    }

    Ok(out)
}

fn decode_gif(bytes: &[u8]) -> Result<DecodedImage, &'static str> {
    if bytes.len() < 13 {
        return Err("truncated GIF header");
    }
    let screen_w = usize::from(u16::from_le_bytes([bytes[6], bytes[7]]));
    let screen_h = usize::from(u16::from_le_bytes([bytes[8], bytes[9]]));
    if screen_w == 0 || screen_h == 0 || screen_w.saturating_mul(screen_h) > MAX_IMAGE_PIXELS {
        return Err("invalid GIF dimensions");
    }
    let packed = bytes[10];
    let mut pos = 13usize;
    let mut global_pal = [[0u8; 4]; 256];
    if (packed & 0x80) != 0 {
        let count = 1usize << ((packed & 0x07) + 1);
        if pos + count * 3 > bytes.len() {
            return Err("truncated GIF global color table");
        }
        for i in 0..count {
            global_pal[i] = [bytes[pos], bytes[pos + 1], bytes[pos + 2], 255];
            pos += 3;
        }
    }

    let mut transparent_idx: Option<u8> = None;
    while pos < bytes.len() {
        match bytes[pos] {
            0x21 => {
                // Extension block
                if pos + 2 > bytes.len() {
                    break;
                }
                let ext_label = bytes[pos + 1];
                pos += 2;
                if ext_label == 0xF9 && pos + 6 <= bytes.len() && bytes[pos] == 4 {
                    let gce_packed = bytes[pos + 1];
                    if (gce_packed & 0x01) != 0 {
                        transparent_idx = Some(bytes[pos + 4]);
                    }
                }
                while pos < bytes.len() {
                    let sub_len = usize::from(bytes[pos]);
                    pos += 1;
                    if sub_len == 0 {
                        break;
                    }
                    pos = pos.saturating_add(sub_len);
                }
            }
            0x2C => {
                // Image Descriptor
                if pos + 10 > bytes.len() {
                    return Err("truncated GIF image descriptor");
                }
                let img_x = usize::from(u16::from_le_bytes([bytes[pos + 1], bytes[pos + 2]]));
                let img_y = usize::from(u16::from_le_bytes([bytes[pos + 3], bytes[pos + 4]]));
                let img_w = usize::from(u16::from_le_bytes([bytes[pos + 5], bytes[pos + 6]]));
                let img_h = usize::from(u16::from_le_bytes([bytes[pos + 7], bytes[pos + 8]]));
                let flags = bytes[pos + 9];
                pos += 10;

                let mut pal = global_pal;
                if (flags & 0x80) != 0 {
                    let count = 1usize << ((flags & 0x07) + 1);
                    if pos + count * 3 > bytes.len() {
                        return Err("truncated GIF local color table");
                    }
                    for slot in pal.iter_mut().take(count) {
                        *slot = [bytes[pos], bytes[pos + 1], bytes[pos + 2], 255];
                        pos += 3;
                    }
                }
                if let Some(ti) = transparent_idx {
                    pal[usize::from(ti)][3] = 0;
                }
                if pos >= bytes.len() {
                    return Err("missing GIF LZW code size");
                }
                let min_code_size = bytes[pos];
                pos += 1;
                let mut lzw_data = Vec::new();
                while pos < bytes.len() {
                    let sub_len = usize::from(bytes[pos]);
                    pos += 1;
                    if sub_len == 0 {
                        break;
                    }
                    if pos + sub_len > bytes.len() {
                        break;
                    }
                    lzw_data.extend_from_slice(&bytes[pos..pos + sub_len]);
                    pos += sub_len;
                }
                let indices =
                    decode_gif_lzw(min_code_size, &lzw_data, img_w.saturating_mul(img_h))?;
                let mut rgba = vec![0u8; screen_w * screen_h * 4];
                let interlaced = (flags & 0x40) != 0;
                let mut src_row_idx = 0usize;
                let passes: [(usize, usize); 4] = if interlaced {
                    [(0, 8), (4, 8), (2, 4), (1, 2)]
                } else {
                    [(0, 1), (img_h, 1), (img_h, 1), (img_h, 1)]
                };
                for &(start_y, step_y) in &passes {
                    let mut py = start_y;
                    while py < img_h {
                        let dy = img_y + py;
                        if dy < screen_h {
                            for px in 0..img_w {
                                let dx = img_x + px;
                                let idx_pos = src_row_idx * img_w + px;
                                if dx < screen_w && idx_pos < indices.len() {
                                    let c = pal[usize::from(indices[idx_pos])];
                                    let off = (dy * screen_w + dx) * 4;
                                    rgba[off..off + 4].copy_from_slice(&c);
                                }
                            }
                        }
                        src_row_idx += 1;
                        py += step_y;
                    }
                }
                return Ok(DecodedImage {
                    width: screen_w as u32,
                    height: screen_h as u32,
                    rgba,
                });
            }
            0x3B => break,
            _ => pos += 1,
        }
    }
    Err("no image frame found in GIF")
}

// ============================================================================
// Baseline JPEG Decoder (SOF0, Grayscale & YCbCr 4:4:4 / 4:2:2 / 4:2:0)
// ============================================================================

#[rustfmt::skip]
const ZIGZAG: [usize; 64] = [
     0,  1,  8, 16,  9,  2,  3, 10,
    17, 24, 32, 25, 18, 11,  4,  5,
    12, 19, 26, 33, 40, 48, 41, 34,
    27, 20, 13,  6,  7, 14, 21, 28,
    35, 42, 49, 56, 57, 50, 43, 36,
    29, 22, 15, 23, 30, 37, 44, 51,
    58, 59, 52, 45, 38, 31, 39, 46,
    53, 60, 61, 54, 47, 55, 62, 63,
];

#[derive(Clone)]
struct JpegHuffTable {
    min_code: [i32; 17],
    max_code: [i32; 17],
    val_ptr: [usize; 17],
    vals: Vec<u8>,
}

impl JpegHuffTable {
    fn empty() -> Self {
        Self {
            min_code: [0; 17],
            max_code: [-1; 17],
            val_ptr: [0; 17],
            vals: Vec::new(),
        }
    }

    fn build(counts: &[u8; 16], vals: Vec<u8>) -> Self {
        let mut min_code = [0i32; 17];
        let mut max_code = [-1i32; 17];
        let mut val_ptr = [0usize; 17];
        let mut code = 0i32;
        let mut k = 0usize;
        for bits in 1..=16 {
            let cnt = usize::from(counts[bits - 1]);
            if cnt > 0 {
                val_ptr[bits] = k;
                min_code[bits] = code;
                code += cnt as i32;
                max_code[bits] = code - 1;
                k += cnt;
            }
            code <<= 1;
        }
        Self {
            min_code,
            max_code,
            val_ptr,
            vals,
        }
    }
}

struct JpegBitStream<'a> {
    data: &'a [u8],
    pos: usize,
    bit_buf: u32,
    bit_cnt: u8,
    marker_hit: Option<u8>,
}

impl<'a> JpegBitStream<'a> {
    fn new(data: &'a [u8], start: usize) -> Self {
        Self {
            data,
            pos: start,
            bit_buf: 0,
            bit_cnt: 0,
            marker_hit: None,
        }
    }

    fn fill_byte(&mut self) {
        if self.marker_hit.is_some() || self.pos >= self.data.len() {
            self.bit_buf <<= 8;
            self.bit_cnt += 8;
            return;
        }
        let b = self.data[self.pos];
        self.pos += 1;
        if b == 0xFF {
            while self.pos < self.data.len() && self.data[self.pos] == 0xFF {
                self.pos += 1;
            }
            if self.pos < self.data.len() {
                let m = self.data[self.pos];
                self.pos += 1;
                if m == 0x00 {
                    self.bit_buf = (self.bit_buf << 8) | 0xFF;
                    self.bit_cnt += 8;
                    return;
                } else {
                    self.marker_hit = Some(m);
                    self.bit_buf <<= 8;
                    self.bit_cnt += 8;
                    return;
                }
            }
        }
        self.bit_buf = (self.bit_buf << 8) | u32::from(b);
        self.bit_cnt += 8;
    }

    fn read_bits(&mut self, n: u8) -> u16 {
        if n == 0 {
            return 0;
        }
        while self.bit_cnt < n {
            self.fill_byte();
        }
        self.bit_cnt -= n;
        ((self.bit_buf >> self.bit_cnt) & ((1u32 << n) - 1)) as u16
    }

    fn decode_huff(&mut self, table: &JpegHuffTable) -> Result<u8, &'static str> {
        let mut code = 0i32;
        for bits in 1..=16 {
            let bit = i32::from(self.read_bits(1));
            code = (code << 1) | bit;
            if code <= table.max_code[bits] {
                let idx = table.val_ptr[bits] + (code - table.min_code[bits]) as usize;
                return table
                    .vals
                    .get(idx)
                    .copied()
                    .ok_or("invalid JPEG Huffman symbol");
            }
        }
        Err("JPEG Huffman code > 16 bits")
    }

    fn reset_restart(&mut self) {
        self.bit_buf = 0;
        self.bit_cnt = 0;
        if matches!(self.marker_hit, Some(0xD0..=0xD7)) {
            self.marker_hit = None;
        } else {
            while self.pos + 1 < self.data.len() {
                if self.data[self.pos] == 0xFF && (0xD0..=0xD7).contains(&self.data[self.pos + 1]) {
                    self.pos += 2;
                    break;
                }
                self.pos += 1;
            }
        }
    }
}

fn receive_extend(bits: u16, count: u8) -> i32 {
    if count == 0 {
        return 0;
    }
    let vt = 1i32 << (count - 1);
    let v = i32::from(bits);
    if v < vt {
        v + ((-1i32) << count) + 1
    } else {
        v
    }
}

fn idct_8x8(block: &[i32; 64], out: &mut [u8; 64]) {
    const C1: i32 = 1004;
    const C2: i32 = 946;
    const C3: i32 = 851;
    const C4: i32 = 724;
    const C5: i32 = 569;
    const C6: i32 = 392;
    const C7: i32 = 200;

    let mut tmp = [0i32; 64];
    for row in 0..8 {
        let b = &block[row * 8..row * 8 + 8];
        if b[1] == 0 && b[2] == 0 && b[3] == 0 && b[4] == 0 && b[5] == 0 && b[6] == 0 && b[7] == 0 {
            let dc = b[0] * C4;
            for col in 0..8 {
                tmp[row * 8 + col] = dc;
            }
            continue;
        }
        let e0 = (b[0] + b[4]) * C4;
        let e1 = (b[0] - b[4]) * C4;
        let e2 = b[2] * C6 - b[6] * C2;
        let e3 = b[2] * C2 + b[6] * C6;
        let s0 = e0 + e3;
        let s1 = e1 + e2;
        let s2 = e1 - e2;
        let s3 = e0 - e3;

        let o0 = b[1] * C1 + b[3] * C3 + b[5] * C5 + b[7] * C7;
        let o1 = b[1] * C3 - b[3] * C7 - b[5] * C1 - b[7] * C5;
        let o2 = b[1] * C5 - b[3] * C1 + b[5] * C7 + b[7] * C3;
        let o3 = b[1] * C7 - b[3] * C5 + b[5] * C3 - b[7] * C1;

        tmp[row * 8] = s0 + o0;
        tmp[row * 8 + 7] = s0 - o0;
        tmp[row * 8 + 1] = s1 + o1;
        tmp[row * 8 + 6] = s1 - o1;
        tmp[row * 8 + 2] = s2 + o2;
        tmp[row * 8 + 5] = s2 - o2;
        tmp[row * 8 + 3] = s3 + o3;
        tmp[row * 8 + 4] = s3 - o3;
    }

    for col in 0..8 {
        let t0 = tmp[col] >> 10;
        let t1 = tmp[8 + col] >> 10;
        let t2 = tmp[16 + col] >> 10;
        let t3 = tmp[24 + col] >> 10;
        let t4 = tmp[32 + col] >> 10;
        let t5 = tmp[40 + col] >> 10;
        let t6 = tmp[48 + col] >> 10;
        let t7 = tmp[56 + col] >> 10;

        let e0 = (t0 + t4) * C4;
        let e1 = (t0 - t4) * C4;
        let e2 = t2 * C6 - t6 * C2;
        let e3 = t2 * C2 + t6 * C6;
        let s0 = e0 + e3;
        let s1 = e1 + e2;
        let s2 = e1 - e2;
        let s3 = e0 - e3;

        let o0 = t1 * C1 + t3 * C3 + t5 * C5 + t7 * C7;
        let o1 = t1 * C3 - t3 * C7 - t5 * C1 - t7 * C5;
        let o2 = t1 * C5 - t3 * C1 + t5 * C7 + t7 * C3;
        let o3 = t1 * C7 - t3 * C5 + t5 * C3 - t7 * C1;

        let vals = [
            s0 + o0,
            s1 + o1,
            s2 + o2,
            s3 + o3,
            s3 - o3,
            s2 - o2,
            s1 - o1,
            s0 - o0,
        ];
        for (r, &v) in vals.iter().enumerate() {
            // Divide by (8 * 1024 * 1024 / 1024) = 8192 = >> 13, level shift +128
            let sample = ((v + 4096) >> 13) + 128;
            out[r * 8 + col] = sample.clamp(0, 255) as u8;
        }
    }
}

#[derive(Clone, Copy, Default)]
struct JpegComp {
    id: u8,
    h_samp: usize,
    v_samp: usize,
    tq: usize,
    td: usize,
    ta: usize,
}

fn decode_jpeg(bytes: &[u8]) -> Result<DecodedImage, &'static str> {
    let mut pos = 2usize;
    let mut qt = [[1i32; 64]; 4];
    let mut dc_huff = [
        JpegHuffTable::empty(),
        JpegHuffTable::empty(),
        JpegHuffTable::empty(),
        JpegHuffTable::empty(),
    ];
    let mut ac_huff = [
        JpegHuffTable::empty(),
        JpegHuffTable::empty(),
        JpegHuffTable::empty(),
        JpegHuffTable::empty(),
    ];
    let mut width = 0usize;
    let mut height = 0usize;
    let mut comps: Vec<JpegComp> = Vec::new();
    let mut restart_interval = 0usize;
    let mut scan_start = None;

    while pos + 2 <= bytes.len() {
        if bytes[pos] != 0xFF {
            pos += 1;
            continue;
        }
        while pos < bytes.len() && bytes[pos] == 0xFF {
            pos += 1;
        }
        if pos >= bytes.len() {
            break;
        }
        let marker = bytes[pos];
        pos += 1;
        if marker == 0xD9 {
            break;
        }
        if marker == 0xD8 || (0xD0..=0xD7).contains(&marker) || marker == 0x01 {
            continue;
        }
        if pos + 2 > bytes.len() {
            break;
        }
        let seg_len = usize::from(u16::from_be_bytes([bytes[pos], bytes[pos + 1]]));
        if seg_len < 2 || pos + seg_len > bytes.len() {
            break;
        }
        let seg = &bytes[pos + 2..pos + seg_len];
        pos += seg_len;

        match marker {
            0xDB => {
                let mut sp = 0usize;
                while sp < seg.len() {
                    let pq = seg[sp] >> 4;
                    let tq = usize::from(seg[sp] & 0x0F);
                    sp += 1;
                    if tq >= 4 {
                        break;
                    }
                    if pq == 0 {
                        if sp + 64 > seg.len() {
                            break;
                        }
                        for i in 0..64 {
                            qt[tq][ZIGZAG[i]] = i32::from(seg[sp + i]);
                        }
                        sp += 64;
                    } else {
                        if sp + 128 > seg.len() {
                            break;
                        }
                        for i in 0..64 {
                            qt[tq][ZIGZAG[i]] = i32::from(u16::from_be_bytes([
                                seg[sp + i * 2],
                                seg[sp + i * 2 + 1],
                            ]));
                        }
                        sp += 128;
                    }
                }
            }
            0xC4 => {
                let mut sp = 0usize;
                while sp + 17 <= seg.len() {
                    let tc = seg[sp] >> 4;
                    let th = usize::from(seg[sp] & 0x0F);
                    let mut counts = [0u8; 16];
                    counts.copy_from_slice(&seg[sp + 1..sp + 17]);
                    sp += 17;
                    let total: usize = counts.iter().map(|&c| usize::from(c)).sum();
                    if sp + total > seg.len() || th >= 4 {
                        break;
                    }
                    let vals = seg[sp..sp + total].to_vec();
                    sp += total;
                    if tc == 0 {
                        dc_huff[th] = JpegHuffTable::build(&counts, vals);
                    } else {
                        ac_huff[th] = JpegHuffTable::build(&counts, vals);
                    }
                }
            }
            0xDD => {
                if seg.len() >= 2 {
                    restart_interval = usize::from(u16::from_be_bytes([seg[0], seg[1]]));
                }
            }
            0xC0 | 0xC1 => {
                if seg.len() < 6 {
                    return Err("short JPEG SOF0");
                }
                height = usize::from(u16::from_be_bytes([seg[1], seg[2]]));
                width = usize::from(u16::from_be_bytes([seg[3], seg[4]]));
                let ncomp = usize::from(seg[5]);
                if !matches!(ncomp, 1 | 3) || seg.len() < 6 + ncomp * 3 {
                    return Err("unsupported JPEG component count");
                }
                comps.clear();
                for i in 0..ncomp {
                    let c_id = seg[6 + i * 3];
                    let hv = seg[6 + i * 3 + 1];
                    let tq = usize::from(seg[6 + i * 3 + 2]).min(3);
                    comps.push(JpegComp {
                        id: c_id,
                        h_samp: usize::from(hv >> 4).clamp(1, 2),
                        v_samp: usize::from(hv & 0x0F).clamp(1, 2),
                        tq,
                        td: 0,
                        ta: 0,
                    });
                }
            }
            0xC2 => {
                return Err("progressive JPEG not supported in baseline decoder");
            }
            0xDA => {
                if seg.is_empty() {
                    return Err("short JPEG SOS");
                }
                let ns = usize::from(seg[0]);
                if seg.len() < 1 + ns * 2 {
                    return Err("short JPEG SOS component map");
                }
                for i in 0..ns {
                    let cs = seg[1 + i * 2];
                    let tda = seg[1 + i * 2 + 1];
                    if let Some(c) = comps.iter_mut().find(|c| c.id == cs) {
                        c.td = usize::from(tda >> 4).min(3);
                        c.ta = usize::from(tda & 0x0F).min(3);
                    }
                }
                scan_start = Some(pos);
                break;
            }
            _ => {}
        }
    }

    let Some(ecs_pos) = scan_start else {
        return Err("missing JPEG SOS scan");
    };
    if width == 0 || height == 0 || width.saturating_mul(height) > MAX_IMAGE_PIXELS {
        return Err("invalid or oversized JPEG dimensions");
    }

    let max_h = comps.iter().map(|c| c.h_samp).max().unwrap_or(1);
    let max_v = comps.iter().map(|c| c.v_samp).max().unwrap_or(1);
    let mcu_w = max_h * 8;
    let mcu_h = max_v * 8;
    let mcus_x = width.div_ceil(mcu_w);
    let mcus_y = height.div_ceil(mcu_h);

    let mut bs = JpegBitStream::new(bytes, ecs_pos);
    let mut dc_pred = [0i32; 3];
    let mut mcu_counter = 0usize;
    let mut rgba = vec![255u8; width * height * 4];

    // Per-component MCU pixel planes (up to 2x2 blocks = 16x16 = 256 samples)
    let mut planes = [[128u8; 256]; 3];

    for my in 0..mcus_y {
        for mx in 0..mcus_x {
            if restart_interval > 0
                && mcu_counter > 0
                && mcu_counter.is_multiple_of(restart_interval)
            {
                bs.reset_restart();
                dc_pred = [0; 3];
            }
            mcu_counter += 1;

            for (ci, comp) in comps.iter().enumerate() {
                for by in 0..comp.v_samp {
                    for bx in 0..comp.h_samp {
                        let mut coeff = [0i32; 64];
                        let s = bs.decode_huff(&dc_huff[comp.td])?;
                        let diff = receive_extend(bs.read_bits(s & 0x0F), s & 0x0F);
                        dc_pred[ci] = dc_pred[ci].wrapping_add(diff);
                        coeff[0] = dc_pred[ci] * qt[comp.tq][0];

                        let mut k = 1usize;
                        while k < 64 {
                            let rs = bs.decode_huff(&ac_huff[comp.ta])?;
                            let r = usize::from(rs >> 4);
                            let s_ac = rs & 0x0F;
                            if s_ac == 0 {
                                if r == 15 {
                                    k += 16;
                                    continue;
                                }
                                break;
                            }
                            k += r;
                            if k >= 64 {
                                break;
                            }
                            let ac_val = receive_extend(bs.read_bits(s_ac), s_ac);
                            coeff[ZIGZAG[k]] = ac_val * qt[comp.tq][ZIGZAG[k]];
                            k += 1;
                        }

                        let mut pix = [0u8; 64];
                        idct_8x8(&coeff, &mut pix);
                        let stride = comp.h_samp * 8;
                        for py in 0..8 {
                            for px in 0..8 {
                                planes[ci][(by * 8 + py) * stride + bx * 8 + px] = pix[py * 8 + px];
                            }
                        }
                    }
                }
            }

            for py in 0..mcu_h {
                let iy = my * mcu_h + py;
                if iy >= height {
                    continue;
                }
                for px in 0..mcu_w {
                    let ix = mx * mcu_w + px;
                    if ix >= width {
                        continue;
                    }
                    let sample_comp = |ci: usize| -> i32 {
                        let c = &comps[ci];
                        let sx = (px * c.h_samp) / max_h;
                        let sy = (py * c.v_samp) / max_v;
                        i32::from(planes[ci][sy * (c.h_samp * 8) + sx])
                    };
                    let out_off = (iy * width + ix) * 4;
                    if comps.len() == 1 {
                        let yv = sample_comp(0) as u8;
                        rgba[out_off] = yv;
                        rgba[out_off + 1] = yv;
                        rgba[out_off + 2] = yv;
                    } else {
                        let yv = sample_comp(0);
                        let cb = sample_comp(1) - 128;
                        let cr = sample_comp(2) - 128;
                        let r = (yv + ((1436 * cr) >> 10)).clamp(0, 255) as u8;
                        let g = (yv - ((352 * cb + 731 * cr) >> 10)).clamp(0, 255) as u8;
                        let b = (yv + ((1815 * cb) >> 10)).clamp(0, 255) as u8;
                        rgba[out_off] = r;
                        rgba[out_off + 1] = g;
                        rgba[out_off + 2] = b;
                    }
                    rgba[out_off + 3] = 255;
                }
            }
        }
    }

    Ok(DecodedImage {
        width: width as u32,
        height: height as u32,
        rgba,
    })
}
