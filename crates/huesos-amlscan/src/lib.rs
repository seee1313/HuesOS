//! Bounded, zero-unsafe raw-AML `\_S5_` scanner.
//!
//! The kernel S5 fallback and the Ring-3 uACPI runtime share this decoder to
//! recover `SLP_TYPa`/`SLP_TYPb` straight from raw DSDT/SSDT bytes when the
//! AML namespace load dropped (or never installed) the `\_S5_` declaration.
//! It is intentionally not a general AML parser: it byte-scans for the
//! `Name (\_S5_, Package(...))` shape and decodes only the integer encodings
//! the ACPI sleep-type package may use.

#![no_std]
#![forbid(unsafe_code)]

pub mod platform;

fn decode_aml_pkg_length(bytes: &[u8], start: usize) -> Option<(usize, usize)> {
    let lead = *bytes.get(start)?;
    let extra = usize::from(lead >> 6);
    if extra == 0 {
        return Some((usize::from(lead & 0x3F), 1));
    }
    let mut len = usize::from(lead & 0x0F);
    for i in 0..extra {
        let b = *bytes.get(start + 1 + i)?;
        len |= usize::from(b) << (4 + i * 8);
    }
    Some((len, 1 + extra))
}

fn decode_aml_int(bytes: &[u8], pos: usize) -> Option<(u32, usize)> {
    match *bytes.get(pos)? {
        0x00 => Some((0, 1)),
        0x01 => Some((1, 1)),
        0x0A => Some((u32::from(*bytes.get(pos + 1)?), 2)),
        0x0B => {
            let b0 = *bytes.get(pos + 1)?;
            let b1 = *bytes.get(pos + 2)?;
            Some((u32::from(u16::from_le_bytes([b0, b1])), 3))
        }
        0x0C => {
            let s = bytes.get(pos + 1..pos + 5)?;
            Some((u32::from_le_bytes([s[0], s[1], s[2], s[3]]), 5))
        }
        _ => None,
    }
}

/// Bounded zero-unsafe scanner for `Name (\_S5_, Package(...) { typa, typb, ... })`
/// or `Name (_S5_, Package(...) { ... })` inside raw AML bytecode.
///
/// Accepts packages with 1..=4 elements. A two-or-more-element package yields
/// elements 0 and 1; a one-element package yields the ACPI §7.4.2.5 packed
/// encoding (`SLP_TYPb` in bits 10:8). Both values must fit in 3 bits.
pub fn find_s5_in_aml(aml: &[u8]) -> Option<(u8, u8)> {
    let mut i = 0usize;
    while i + 7 < aml.len() {
        if aml[i] == 0x08 {
            let name_pos = if aml.get(i + 1) == Some(&0x5C) {
                i + 2
            } else {
                i + 1
            };
            if aml.get(name_pos..name_pos + 4) == Some(b"_S5_")
                && aml.get(name_pos + 4) == Some(&0x12)
            {
                let pkg_pos = name_pos + 5;
                if let Some((pkg_len, hdr_len)) = decode_aml_pkg_length(aml, pkg_pos) {
                    let pkg_end = pkg_pos.saturating_add(pkg_len);
                    let elem_count_pos = pkg_pos.saturating_add(hdr_len);
                    if (2..=64).contains(&pkg_len) && pkg_end <= aml.len() {
                        if let Some(&elem_count) = aml.get(elem_count_pos) {
                            if (1..=4).contains(&elem_count) {
                                let p0 = elem_count_pos + 1;
                                if let Some((a, len0)) = decode_aml_int(aml, p0) {
                                    let p1 = p0 + len0;
                                    if elem_count >= 2 && p1 < pkg_end {
                                        if let Some((b, len1)) = decode_aml_int(aml, p1) {
                                            if p1 + len1 <= pkg_end && a <= 7 && b <= 7 {
                                                return Some((a as u8, b as u8));
                                            }
                                        }
                                    } else if elem_count == 1 && p1 <= pkg_end && a <= 0x0707 {
                                        let typa = (a & 0x7) as u8;
                                        let typb = ((a >> 8) & 0x7) as u8;
                                        if (a & !0x0707) == 0 {
                                            return Some((typa, typb));
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
        i += 1;
    }
    None
}

/// Scan the AML body of a full SDT (the 36-byte ACPI system-description
/// header is skipped). Returns `None` for buffers shorter than a header.
pub fn find_s5_in_sdt(table: &[u8]) -> Option<(u8, u8)> {
    find_s5_in_aml(table.get(36..)?)
}

#[cfg(test)]
mod tests {
    use super::{find_s5_in_aml, find_s5_in_sdt};

    #[test]
    fn finds_infinix_four_element_package() {
        // Infinix YL51A5 DSDT @9851: Name (\_S5_, Package (0x04) { 5, 0, 0, 0 })
        let aml = b"\x08_S5_\x12\x07\x04\x0a\x05\x00\x00\x00";
        assert_eq!(find_s5_in_aml(aml), Some((5, 0)));
    }

    #[test]
    fn finds_root_prefixed_name() {
        let aml = b"\x08\\_S5_\x12\x07\x04\x0a\x05\x00\x00\x00";
        assert_eq!(find_s5_in_aml(aml), Some((5, 0)));
    }

    #[test]
    fn finds_two_element_word_package() {
        let aml = b"\x08_S5_\x12\x08\x02\x0b\x05\x00\x0b\x00\x00";
        assert_eq!(find_s5_in_aml(aml), Some((5, 0)));
    }

    #[test]
    fn finds_single_packed_element() {
        // Package (1) { 0x0505 }: SLP_TYPa=5 in bits 2:0, SLP_TYPb=5 in 10:8.
        let aml = b"\x08_S5_\x12\x07\x01\x0c\x05\x05\x00\x00";
        assert_eq!(find_s5_in_aml(aml), Some((5, 5)));
    }

    #[test]
    fn rejects_absent_or_out_of_range_values() {
        assert_eq!(find_s5_in_aml(&[0u8; 32]), None);
        // Second element 8 > 7 must be rejected.
        let aml = b"\x08_S5_\x12\x06\x02\x0a\x05\x0a\x08";
        assert_eq!(find_s5_in_aml(aml), None);
    }

    #[test]
    fn sdt_wrapper_strips_header() {
        let mut table = [0u8; 36 + 13];
        table[36..].copy_from_slice(b"\x08_S5_\x12\x07\x04\x0a\x05\x00\x00\x00");
        assert_eq!(find_s5_in_sdt(&table), Some((5, 0)));
        assert_eq!(find_s5_in_sdt(&table[..20]), None);
    }
}
