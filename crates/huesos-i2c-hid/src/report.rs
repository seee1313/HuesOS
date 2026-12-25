//! Touchpad input report parsing.
//!
//! The synthetic touchpad emits the compact 7-byte report below. Real
//! HID touchpads carry vendor-specific report descriptors; the smoke
//! path needs a deterministic one, and the parser is deliberately
//! strict so a short or corrupt frame fails loudly instead of
//! inventing contacts.

use crate::{le16, I2cError};

/// One finger contact on the pad.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TouchContact {
    /// Contact id within the frame.
    pub contact_id: u8,
    /// X position, `0..=4095`.
    pub x: u16,
    /// Y position, `0..=4095`.
    pub y: u16,
    /// `true` while the finger touches the pad.
    pub tip: bool,
}

/// Wire report size in bytes (no length prefix).
pub const TOUCHPAD_REPORT_LEN: usize = 7;
/// Report ID byte of the synthetic touchpad report.
pub const TOUCHPAD_REPORT_ID: u8 = 0x01;

/// Flags byte bits.
pub mod flags {
    /// Finger touches the pad (tip switch).
    pub const TIP: u8 = 0x01;
    /// Contact is in range.
    pub const IN_RANGE: u8 = 0x02;
}

/// Serialise one contact into the 7-byte wire report.
pub fn encode_touchpad_report(contact: &TouchContact) -> [u8; TOUCHPAD_REPORT_LEN] {
    let mut raw = [0u8; TOUCHPAD_REPORT_LEN];
    raw[0] = TOUCHPAD_REPORT_ID;
    raw[1] = if contact.tip {
        flags::TIP | flags::IN_RANGE
    } else {
        0
    };
    raw[2] = (contact.x & 0xff) as u8;
    raw[3] = (contact.x >> 8) as u8;
    raw[4] = (contact.y & 0xff) as u8;
    raw[5] = (contact.y >> 8) as u8;
    raw[6] = contact.contact_id;
    raw
}

/// Parse the 7-byte wire report into a contact.
///
/// An empty payload (length 0) is a legal "no event" answer and
/// yields `Ok(None)`; anything malformed is an error.
pub fn parse_touchpad_report(payload: &[u8]) -> Result<Option<TouchContact>, I2cError> {
    if payload.is_empty() {
        return Ok(None);
    }
    if payload.len() < TOUCHPAD_REPORT_LEN {
        return Err(I2cError::Malformed);
    }
    if payload[0] != TOUCHPAD_REPORT_ID {
        return Err(I2cError::Malformed);
    }
    let tip = payload[1] & flags::TIP != 0;
    let x = le16(payload, 2) & 0x0fff;
    let y = le16(payload, 4) & 0x0fff;
    let contact_id = payload[6];
    Ok(Some(TouchContact {
        contact_id,
        x,
        y,
        tip,
    }))
}
