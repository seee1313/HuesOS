//! Table-driven Castagnoli CRC32C (no_std, safe Rust, zero dependencies).

const CRC32C_POLY_REFLECTED: u32 = 0x82F6_3B78;

const fn build_table() -> [u32; 256] {
    let mut table = [0u32; 256];
    let mut i = 0usize;
    while i < 256 {
        let mut crc = i as u32;
        let mut bit = 0;
        while bit < 8 {
            if (crc & 1) != 0 {
                crc = (crc >> 1) ^ CRC32C_POLY_REFLECTED;
            } else {
                crc >>= 1;
            }
            bit += 1;
        }
        table[i] = crc;
        i += 1;
    }
    table
}

const CRC32C_TABLE: [u32; 256] = build_table();

/// Compute the CRC32C checksum of `bytes`.
#[inline]
pub fn crc32c(bytes: &[u8]) -> u32 {
    !crc32c_update(!0u32, bytes)
}

/// Update an ongoing inverted CRC32C accumulator with `bytes`.
#[inline]
pub fn crc32c_update(mut crc: u32, bytes: &[u8]) -> u32 {
    let mut i = 0usize;
    while i < bytes.len() {
        let idx = ((crc as u8) ^ bytes[i]) as usize;
        crc = (crc >> 8) ^ CRC32C_TABLE[idx];
        i += 1;
    }
    crc
}

/// Compute the CRC32C over a frame header prefix (`bytes[..12]`) and payload (`bytes[16..]`).
#[inline]
pub fn crc32c_parts(a: &[u8], b: &[u8]) -> u32 {
    let c = crc32c_update(!0u32, a);
    !crc32c_update(c, b)
}
