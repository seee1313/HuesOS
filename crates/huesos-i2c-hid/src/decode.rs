//! O(1) bit-slice decoding of compiled HID fields.
//!
//! Once [`crate::descriptor::compile_report_descriptor`] has produced a
//! [`CompiledReportMap`], the interrupt/poll path never looks at HID tags
//! again: each field is a shift, a mask and (for signed fields) a sign
//! extension over the report payload. The helpers here are also the place
//! where a report is turned into a [`TouchFrame`] for the pointer pipeline.

use crate::descriptor::{CompiledReportMap, FieldKind, FieldSlot, MAX_CONTACTS};

/// Largest input report payload the decoder accepts, in bytes.
pub const MAX_INPUT_BYTES: usize = 64;

/// One decoded contact.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct Contact {
    /// X coordinate in device (logical) units.
    pub x: i32,
    /// Y coordinate in device (logical) units.
    pub y: i32,
    /// Contact identifier reported by the device.
    pub id: u8,
    /// `true` while the finger touches the pad.
    pub tip: bool,
}

/// One decoded touchpad frame.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct TouchFrame {
    /// Per-contact state; only `[..contact_count]` is meaningful.
    pub contacts: [Contact; MAX_CONTACTS],
    /// Number of valid entries in [`Self::contacts`].
    pub contact_count: u8,
    /// `BUTTON_LEFT | BUTTON_RIGHT | BUTTON_MIDDLE` state.
    pub buttons: u8,
    /// Digitizer scan time in 100 µs units, when the device reports it.
    pub scan_time: u32,
}

impl Default for TouchFrame {
    fn default() -> Self {
        Self {
            contacts: [Contact::default(); MAX_CONTACTS],
            contact_count: 0,
            buttons: 0,
            scan_time: 0,
        }
    }
}

/// Decoded button bits (matching the `'m'` pointer packet layout).
pub mod buttons {
    /// Primary (left) button.
    pub const LEFT: u8 = 1 << 0;
    /// Secondary (right) button.
    pub const RIGHT: u8 = 1 << 1;
    /// Middle button.
    pub const MIDDLE: u8 = 1 << 2;
}

/// Extract one field from `payload`, returning `0` when the slot lies
/// outside the report.
///
/// HID packs field bits least-significant-bit first inside each byte, and a
/// non-zero report ID occupies the first payload byte without being counted
/// in the descriptor's bit offsets — which is exactly what [`FieldSlot`]
/// records.
pub fn decode_field(payload: &[u8], slot: &FieldSlot) -> i32 {
    let bit_len = u32::from(slot.bit_len);
    if bit_len == 0 || bit_len > 32 {
        return 0;
    }
    let id_bits = if slot.report_id == 0 { 0u32 } else { 8 };
    let start = id_bits + u32::from(slot.bit_offset);
    let total_bits = (payload.len() as u32).saturating_mul(8);
    if start
        .checked_add(bit_len)
        .map_or(true, |end| end > total_bits)
    {
        return 0;
    }

    let mut value = 0u32;
    let mut bit = 0u32;
    while bit < bit_len {
        let source = start + bit;
        let byte = payload[(source / 8) as usize];
        let one = (byte >> (source % 8)) & 1;
        value |= u32::from(one) << bit;
        bit += 1;
    }

    if slot.is_signed() && bit_len < 32 && (value >> (bit_len - 1)) & 1 != 0 {
        let mask = (1u32 << bit_len) - 1;
        (value | !mask) as i32
    } else {
        value as i32
    }
}

/// True when `payload` starts with the report ID the map's touch fields use.
pub fn matches_report_id(map: &CompiledReportMap, payload: &[u8]) -> bool {
    let id = map.input_report_id();
    if id == 0 {
        return true;
    }
    payload.first().copied() == Some(id)
}

/// Decode one input payload into a [`TouchFrame`].
///
/// Returns `None` when the payload is empty, carries the wrong report ID, or
/// the descriptor has no usable contact fields.
pub fn decode_touch_frame(map: &CompiledReportMap, payload: &[u8]) -> Option<TouchFrame> {
    if payload.is_empty() || payload.len() > MAX_INPUT_BYTES || !matches_report_id(map, payload) {
        return None;
    }
    let declared_contacts = map.contact_count().min(MAX_CONTACTS as u8);
    if declared_contacts == 0 {
        return None;
    }

    let mut frame = TouchFrame::default();
    let mut valid = 0u8;
    let mut index = 0u8;
    while index < declared_contacts {
        let Some(x_slot) = map.field_at(FieldKind::X, index) else {
            break;
        };
        let Some(y_slot) = map.field_at(FieldKind::Y, index) else {
            break;
        };
        let tip = map
            .field_at(FieldKind::TipSwitch, index)
            .map(|slot| decode_field(payload, slot) != 0)
            .unwrap_or(false);
        let id = map
            .field_at(FieldKind::ContactId, index)
            .map(|slot| decode_field(payload, slot).clamp(0, 255) as u8)
            .unwrap_or(index);
        frame.contacts[usize::from(index)] = Contact {
            x: decode_field(payload, x_slot),
            y: decode_field(payload, y_slot),
            id,
            tip,
        };
        valid = valid.saturating_add(1);
        index += 1;
    }

    // The device's own contact count is authoritative when present; it can
    // be smaller than the number of compiled groups (fingers lifted).
    if let Some(slot) = map.field(FieldKind::ContactCount) {
        let reported = decode_field(payload, slot).clamp(0, MAX_CONTACTS as i32) as u8;
        frame.contact_count = reported.min(valid);
    } else {
        let mut tips = 0u8;
        let mut idx = 0u8;
        while idx < valid {
            if frame.contacts[usize::from(idx)].tip {
                tips = tips.saturating_add(1);
            }
            idx += 1;
        }
        frame.contact_count = tips;
    }

    let mut buttons_state = 0u8;
    if let Some(slot) = map.field(FieldKind::Button1) {
        if decode_field(payload, slot) != 0 {
            buttons_state |= buttons::LEFT;
        }
    }
    if let Some(slot) = map.field(FieldKind::Button2) {
        if decode_field(payload, slot) != 0 {
            buttons_state |= buttons::RIGHT;
        }
    }
    if let Some(slot) = map.field(FieldKind::Button3) {
        if decode_field(payload, slot) != 0 {
            buttons_state |= buttons::MIDDLE;
        }
    }
    frame.buttons = buttons_state;
    if let Some(slot) = map.field(FieldKind::ScanTime) {
        frame.scan_time = decode_field(payload, slot).max(0) as u32;
    }
    Some(frame)
}

/// Write `value` into `payload` at `slot`'s bit position.
///
/// The inverse of [`decode_field`] for feature reports (`Input Mode`,
/// vendor configuration). Bits outside `payload` are left untouched and the
/// call returns `false`; callers treat that as "field does not fit".
pub fn encode_field(payload: &mut [u8], slot: &FieldSlot, value: u32) -> bool {
    let bit_len = u32::from(slot.bit_len);
    if bit_len == 0 || bit_len > 32 {
        return false;
    }
    let id_bits = if slot.report_id == 0 { 0u32 } else { 8 };
    let start = id_bits + u32::from(slot.bit_offset);
    let end = match start.checked_add(bit_len) {
        Some(end) => end,
        None => return false,
    };
    if end > (payload.len() as u32).saturating_mul(8) {
        return false;
    }
    let masked = if bit_len == 32 {
        value
    } else {
        value & ((1u32 << bit_len) - 1)
    };
    let mut bit = 0u32;
    while bit < bit_len {
        let target = start + bit;
        let byte = &mut payload[(target / 8) as usize];
        let mask = 1u8 << (target % 8);
        if (masked >> bit) & 1 != 0 {
            *byte |= mask;
        } else {
            *byte &= !mask;
        }
        bit += 1;
    }
    true
}

/// The primary (first touching) contact, if any.
pub fn primary_contact(frame: &TouchFrame) -> Option<&Contact> {
    let mut idx = 0usize;
    while idx < usize::from(frame.contact_count.min(MAX_CONTACTS as u8)) {
        let contact = &frame.contacts[idx];
        if contact.tip {
            return Some(contact);
        }
        idx += 1;
    }
    None
}

/// Average position of the touching contacts (`None` when no finger is down).
pub fn contact_centroid(frame: &TouchFrame) -> Option<(i32, i32)> {
    let mut idx = 0usize;
    let mut count = 0i64;
    let mut sum_x = 0i64;
    let mut sum_y = 0i64;
    while idx < usize::from(frame.contact_count.min(MAX_CONTACTS as u8)) {
        let contact = &frame.contacts[idx];
        if contact.tip {
            sum_x += i64::from(contact.x);
            sum_y += i64::from(contact.y);
            count += 1;
        }
        idx += 1;
    }
    if count == 0 {
        return None;
    }
    Some(((sum_x / count) as i32, (sum_y / count) as i32))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::descriptor::compile_report_descriptor;

    const DESCRIPTOR: &[u8] = &[
        0x05, 0x0D, 0x09, 0x05, 0xA1, 0x01, // Digitizer / Touch Pad
        0x09, 0x42, 0x15, 0x00, 0x25, 0x01, 0x75, 0x01, 0x95, 0x01, 0x81, 0x02, // tip
        0x95, 0x07, 0x81, 0x03, // padding
        0x05, 0x01, 0x09, 0x30, 0x09, 0x31, 0x15, 0x00, 0x26, 0xFF, 0x0F, 0x75, 0x0C, 0x95, 0x02,
        0x81, 0x02, // x/y 12-bit
        0x05, 0x09, 0x09, 0x01, 0x09, 0x02, 0x09, 0x03, 0x15, 0x00, 0x25, 0x01, 0x75, 0x01, 0x95,
        0x03, 0x81, 0x02, // buttons
        0x95, 0x05, 0x81, 0x03, // padding
        0xC0,
    ];

    fn payload(tip: bool, x: u16, y: u16, buttons_state: u8) -> [u8; 6] {
        let mut report = [0u8; 6];
        if tip {
            report[0] |= 0x01;
        }
        let x = u32::from(x) & 0x0FFF;
        let y = u32::from(y) & 0x0FFF;
        report[1] = (x & 0xFF) as u8;
        report[2] = ((x >> 8) & 0x0F) as u8 | ((y & 0x0F) as u8) << 4;
        report[3] = ((y >> 4) & 0xFF) as u8;
        report[4] = buttons_state & 0x07;
        report
    }

    #[test]
    fn decodes_coordinates_and_buttons() {
        let Ok(map) = compile_report_descriptor(DESCRIPTOR) else {
            unreachable!()
        };
        let report = payload(true, 1234, 3210, buttons::LEFT | buttons::MIDDLE);
        let Some(frame) = decode_touch_frame(&map, &report) else {
            unreachable!()
        };
        assert_eq!(frame.contact_count, 1);
        let Some(contact) = primary_contact(&frame) else {
            unreachable!()
        };
        assert_eq!(contact.x, 1234);
        assert_eq!(contact.y, 3210);
        assert_eq!(frame.buttons, buttons::LEFT | buttons::MIDDLE);
    }

    #[test]
    fn sign_extension_round_trips_negative_values() {
        let descriptor = [
            0x05, 0x01, 0x09, 0x30, 0x15, 0x80, 0x25, 0x7F, 0x75, 0x08, 0x95, 0x01, 0x81, 0x02,
        ];
        let Ok(map) = compile_report_descriptor(&descriptor) else {
            unreachable!()
        };
        let Some(slot) = map.field(FieldKind::X) else {
            unreachable!()
        };
        assert_eq!(decode_field(&[0xFF], slot), -1);
        assert_eq!(decode_field(&[0x80], slot), -128);
        assert_eq!(decode_field(&[0x7F], slot), 127);
    }

    #[test]
    fn short_payload_never_reads_out_of_bounds() {
        let Ok(map) = compile_report_descriptor(DESCRIPTOR) else {
            unreachable!()
        };
        let Some(slot) = map.field(FieldKind::Y) else {
            unreachable!()
        };
        assert_eq!(decode_field(&[0x00, 0x00], slot), 0);
    }
}
