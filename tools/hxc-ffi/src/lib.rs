//! Cross-platform zero-heap C99 ABI wrapper for `huesos-hxc`.
//!
//! Keeps `crates/huesos-hxc` itself `#![forbid(unsafe_code)]` while offering
//! a clean `.so`/`.a` (Linux) and `.dll`/`.lib` (Windows) interface for C, C++,
//! Python `ctypes`, Go cgo, and other languages.

use std::slice;

use huesos_hxc::crc32c::crc32c;
use huesos_hxc::{
    compress_block, decompress_block, encode_seek_table, seek_block_range, seek_table_bytes,
    CompressionDict, HxcError, SeekTableView, HXC_MAX_BLOCK_BYTES, HXC_VERSION,
};

#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "sse4.2")]
unsafe fn crc32c_sse42(bytes: &[u8]) -> u32 {
    use core::arch::x86_64::{_mm_crc32_u64, _mm_crc32_u8};
    let mut crc: u64 = 0xFFFF_FFFF;
    let mut i = 0usize;
    let end8 = bytes.len() & !7;
    while i < end8 {
        let word = u64::from_le_bytes([
            bytes[i],
            bytes[i + 1],
            bytes[i + 2],
            bytes[i + 3],
            bytes[i + 4],
            bytes[i + 5],
            bytes[i + 6],
            bytes[i + 7],
        ]);
        crc = _mm_crc32_u64(crc, word);
        i += 8;
    }
    let mut crc32 = crc as u32;
    while i < bytes.len() {
        crc32 = _mm_crc32_u8(crc32, bytes[i]);
        i += 1;
    }
    !crc32
}

#[inline]
fn crc32c_fast(bytes: &[u8]) -> u32 {
    #[cfg(target_arch = "x86_64")]
    {
        if std::is_x86_feature_detected!("sse4.2") {
            return unsafe { crc32c_sse42(bytes) };
        }
    }
    crc32c(bytes)
}

pub const HXC_OK: i32 = 0;
pub const HXC_ERR_INCOMPRESSIBLE: i32 = -1;
pub const HXC_ERR_INVALID_ARG: i32 = -2;
pub const HXC_ERR_BUFFER_SMALL: i32 = -3;
pub const HXC_ERR_BAD_MAGIC: i32 = -4;
pub const HXC_ERR_BAD_CHECKSUM: i32 = -5;
pub const HXC_ERR_DICT_MISMATCH: i32 = -6;
pub const HXC_ERR_CORRUPT: i32 = -7;

fn map_err(err: HxcError) -> i32 {
    match err {
        HxcError::Incompressible => HXC_ERR_INCOMPRESSIBLE,
        HxcError::BufferTooSmall => HXC_ERR_BUFFER_SMALL,
        HxcError::BadMagic => HXC_ERR_BAD_MAGIC,
        HxcError::BadChecksum => HXC_ERR_BAD_CHECKSUM,
        HxcError::DictionaryMismatch => HXC_ERR_DICT_MISMATCH,
        HxcError::BadDictionary => HXC_ERR_INVALID_ARG,
        HxcError::UnsupportedVersion
        | HxcError::CorruptStream
        | HxcError::BadTransform
        | HxcError::SeekOutOfRange
        | HxcError::LengthMismatch => HXC_ERR_CORRUPT,
    }
}

/// # Safety
/// Caller must ensure non-null pointers are valid for the given byte counts.
unsafe fn build_dict<'a>(
    dict_id: u16,
    dict_bytes: *const u8,
    dict_len: usize,
) -> Result<CompressionDict<'a>, i32> {
    if dict_id == 0 {
        if dict_len == 0 {
            return Ok(CompressionDict::NONE);
        }
        return Err(HXC_ERR_INVALID_ARG);
    }
    if dict_bytes.is_null() || dict_len == 0 {
        return Err(HXC_ERR_INVALID_ARG);
    }
    let bytes = unsafe { slice::from_raw_parts(dict_bytes, dict_len) };
    Ok(CompressionDict { dict_id, bytes })
}

#[no_mangle]
pub extern "C" fn hxc_version() -> u32 {
    u32::from(HXC_VERSION)
}

#[no_mangle]
pub extern "C" fn hxc_max_block_bytes() -> usize {
    HXC_MAX_BLOCK_BYTES
}

#[no_mangle]
pub extern "C" fn hxc_required_work_compress(input_len: usize) -> usize {
    input_len.saturating_mul(3)
}

#[no_mangle]
pub extern "C" fn hxc_required_work_decompress(raw_len: usize) -> usize {
    raw_len.saturating_mul(2)
}

/// # Safety
/// If `data` is non-null, it must be readable for `len` bytes.
#[no_mangle]
pub unsafe extern "C" fn hxc_crc32c(data: *const u8, len: usize) -> u32 {
    if data.is_null() || len == 0 {
        return 0;
    }
    let slice = unsafe { slice::from_raw_parts(data, len) };
    crc32c_fast(slice)
}

/// Verify a `SEK1` seek table once (magic, bounds, CRC32C) and return its block count.
///
/// # Safety
/// `table` must be readable for `table_len` bytes; `out_block_count` must be writable.
#[no_mangle]
pub unsafe extern "C" fn hxc_seek_table_verify(
    table: *const u8,
    table_len: usize,
    out_block_count: *mut usize,
) -> i32 {
    if table.is_null() || out_block_count.is_null() {
        return HXC_ERR_INVALID_ARG;
    }
    let tbl_s = unsafe { slice::from_raw_parts(table, table_len) };
    match SeekTableView::parse(tbl_s) {
        Ok(view) => {
            unsafe { *out_block_count = view.block_count() };
            HXC_OK
        }
        Err(err) => map_err(err),
    }
}

/// O(1) lookup on a `SEK1` table previously authenticated by `hxc_seek_table_verify`
/// (skips re-hashing the group body CRC32C on every call).
///
/// # Safety
/// `table` must be readable for `table_len` bytes; output pointers must be writable.
#[no_mangle]
pub unsafe extern "C" fn hxc_seek_block_range_verified(
    table: *const u8,
    table_len: usize,
    block_index: usize,
    out_offset: *mut u64,
    out_stored_bytes: *mut u32,
) -> i32 {
    if table.is_null() || out_offset.is_null() || out_stored_bytes.is_null() || table_len < 16 {
        return HXC_ERR_INVALID_ARG;
    }
    let tbl_s = unsafe { slice::from_raw_parts(table, table_len) };
    let block_count = u32::from_le_bytes([tbl_s[4], tbl_s[5], tbl_s[6], tbl_s[7]]) as usize;
    let expected = seek_table_bytes(block_count);
    if table_len < expected {
        return HXC_ERR_CORRUPT;
    }
    if block_index >= block_count {
        return HXC_ERR_CORRUPT;
    }
    let g = block_index / huesos_hxc::SEEK_GROUP_SIZE;
    let slot = block_index % huesos_hxc::SEEK_GROUP_SIZE;
    let g_off = 16 + g * (8 + huesos_hxc::SEEK_GROUP_SIZE * 4);
    let mut offset = u64::from_le_bytes([
        tbl_s[g_off],
        tbl_s[g_off + 1],
        tbl_s[g_off + 2],
        tbl_s[g_off + 3],
        tbl_s[g_off + 4],
        tbl_s[g_off + 5],
        tbl_s[g_off + 6],
        tbl_s[g_off + 7],
    ]);
    let mut i = 0usize;
    while i < slot {
        let s_off = g_off + 8 + i * 4;
        let sz = u32::from_le_bytes([
            tbl_s[s_off],
            tbl_s[s_off + 1],
            tbl_s[s_off + 2],
            tbl_s[s_off + 3],
        ]);
        offset = match offset.checked_add(u64::from(sz)) {
            Some(v) => v,
            None => return HXC_ERR_CORRUPT,
        };
        i += 1;
    }
    let s_off = g_off + 8 + slot * 4;
    let stored = u32::from_le_bytes([
        tbl_s[s_off],
        tbl_s[s_off + 1],
        tbl_s[s_off + 2],
        tbl_s[s_off + 3],
    ]);
    unsafe {
        *out_offset = offset;
        *out_stored_bytes = stored;
    }
    HXC_OK
}

/// # Safety
/// All non-null pointers must remain valid for the duration of the call and
/// must not alias mutable output/work regions.
#[no_mangle]
pub unsafe extern "C" fn hxc_compress_block(
    input: *const u8,
    input_len: usize,
    dict_id: u16,
    dict_bytes: *const u8,
    dict_len: usize,
    work: *mut u8,
    work_len: usize,
    out: *mut u8,
    out_len: usize,
    out_written: *mut usize,
) -> i32 {
    if input.is_null() || work.is_null() || out.is_null() || out_written.is_null() {
        return HXC_ERR_INVALID_ARG;
    }
    let dict = match unsafe { build_dict(dict_id, dict_bytes, dict_len) } {
        Ok(d) => d,
        Err(code) => return code,
    };
    let in_s = unsafe { slice::from_raw_parts(input, input_len) };
    let work_s = unsafe { slice::from_raw_parts_mut(work, work_len) };
    let out_s = unsafe { slice::from_raw_parts_mut(out, out_len) };
    match compress_block(in_s, dict, work_s, out_s) {
        Ok(n) => {
            unsafe { *out_written = n };
            HXC_OK
        }
        Err(err) => {
            unsafe { *out_written = 0 };
            map_err(err)
        }
    }
}

/// # Safety
/// All non-null pointers must remain valid for the duration of the call and
/// must not alias mutable output/work regions.
#[no_mangle]
pub unsafe extern "C" fn hxc_decompress_block(
    frame: *const u8,
    frame_len: usize,
    dict_id: u16,
    dict_bytes: *const u8,
    dict_len: usize,
    work: *mut u8,
    work_len: usize,
    out: *mut u8,
    out_len: usize,
    out_written: *mut usize,
) -> i32 {
    if frame.is_null() || work.is_null() || out.is_null() || out_written.is_null() {
        return HXC_ERR_INVALID_ARG;
    }
    let dict = match unsafe { build_dict(dict_id, dict_bytes, dict_len) } {
        Ok(d) => d,
        Err(code) => return code,
    };
    let frame_s = unsafe { slice::from_raw_parts(frame, frame_len) };
    let work_s = unsafe { slice::from_raw_parts_mut(work, work_len) };
    let out_s = unsafe { slice::from_raw_parts_mut(out, out_len) };
    match decompress_block(frame_s, dict, work_s, out_s) {
        Ok(n) => {
            unsafe { *out_written = n };
            HXC_OK
        }
        Err(err) => {
            unsafe { *out_written = 0 };
            map_err(err)
        }
    }
}

#[no_mangle]
pub extern "C" fn hxc_seek_table_bytes(block_count: usize) -> usize {
    seek_table_bytes(block_count)
}

/// # Safety
/// Caller must ensure pointers are valid for their respective element counts.
#[no_mangle]
pub unsafe extern "C" fn hxc_encode_seek_table(
    block_sizes: *const u32,
    block_count: usize,
    uncompressed_block_bytes: u32,
    out: *mut u8,
    out_len: usize,
    out_written: *mut usize,
) -> i32 {
    if block_sizes.is_null() || out.is_null() || out_written.is_null() {
        return HXC_ERR_INVALID_ARG;
    }
    let sizes = unsafe { slice::from_raw_parts(block_sizes, block_count) };
    let out_s = unsafe { slice::from_raw_parts_mut(out, out_len) };
    match encode_seek_table(sizes, uncompressed_block_bytes, out_s) {
        Ok(n) => {
            unsafe { *out_written = n };
            HXC_OK
        }
        Err(err) => {
            unsafe { *out_written = 0 };
            map_err(err)
        }
    }
}

/// # Safety
/// Caller must ensure pointers are valid for the given lengths.
#[no_mangle]
pub unsafe extern "C" fn hxc_seek_block_range(
    table: *const u8,
    table_len: usize,
    block_index: usize,
    out_offset: *mut u64,
    out_stored_bytes: *mut u32,
) -> i32 {
    if table.is_null() || out_offset.is_null() || out_stored_bytes.is_null() {
        return HXC_ERR_INVALID_ARG;
    }
    let tbl = unsafe { slice::from_raw_parts(table, table_len) };
    match seek_block_range(tbl, block_index) {
        Ok((offset, stored)) => {
            unsafe {
                *out_offset = offset;
                *out_stored_bytes = stored;
            }
            HXC_OK
        }
        Err(err) => map_err(err),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::ptr;

    #[test]
    fn ffi_roundtrips_and_rejects_null_and_corruption() {
        assert_eq!(hxc_version(), 1);
        assert_eq!(hxc_max_block_bytes(), 65_536);

        let mut src = vec![0u8; 4096];
        for i in 0..(4096 / 8) {
            src[i * 8..i * 8 + 8].copy_from_slice(&(1000u64 + i as u64 * 16).to_le_bytes());
        }
        let mut work = vec![0u8; hxc_required_work_compress(src.len())];
        let mut frame = vec![0u8; src.len()];
        let mut written = 0usize;

        let rc = unsafe {
            hxc_compress_block(
                src.as_ptr(),
                src.len(),
                0,
                ptr::null(),
                0,
                work.as_mut_ptr(),
                work.len(),
                frame.as_mut_ptr(),
                frame.len(),
                &mut written,
            )
        };
        assert_eq!(rc, HXC_OK);
        assert!(written > 0 && written < 256);

        let mut out = vec![0u8; src.len()];
        let mut dec_written = 0usize;
        let rc2 = unsafe {
            hxc_decompress_block(
                frame.as_ptr(),
                written,
                0,
                ptr::null(),
                0,
                work.as_mut_ptr(),
                hxc_required_work_decompress(src.len()),
                out.as_mut_ptr(),
                out.len(),
                &mut dec_written,
            )
        };
        assert_eq!(rc2, HXC_OK);
        assert_eq!(dec_written, src.len());
        assert_eq!(out, src);

        // Single bit flip must fail closed with HXC_ERR_BAD_CHECKSUM.
        frame[written - 1] ^= 0x01;
        let rc3 = unsafe {
            hxc_decompress_block(
                frame.as_ptr(),
                written,
                0,
                ptr::null(),
                0,
                work.as_mut_ptr(),
                hxc_required_work_decompress(src.len()),
                out.as_mut_ptr(),
                out.len(),
                &mut dec_written,
            )
        };
        assert_eq!(rc3, HXC_ERR_BAD_CHECKSUM);
    }
}
