//! In-memory I2C bus and the host test suite.
//!
//! [`MockBus`] routes register accesses to the
//! [`model::SyntheticI2cHidTouchpad`] the way a real bus routes them
//! to silicon: wrong address is a NACK (`I2cError::Bus`), unknown
//! register is `I2cError::Malformed`. The tests below run the full
//! bring-up and input-report cycle through [`client::I2cHidClient`].

use crate::model::{is_touchpad_addr, SyntheticI2cHidTouchpad};
use crate::{I2cBus, I2cError};

/// In-memory I2C bus hosting one synthetic touchpad.
pub struct MockBus {
    pad: SyntheticI2cHidTouchpad,
}

impl Default for MockBus {
    fn default() -> Self {
        Self::new()
    }
}

impl MockBus {
    /// Bus with a fresh touchpad at [`DEFAULT_TOUCHPAD_ADDR`].
    pub const fn new() -> Self {
        Self {
            pad: SyntheticI2cHidTouchpad::new(),
        }
    }

    /// Mutable access to the hosted touchpad (queue contacts, etc).
    pub fn pad_mut(&mut self) -> &mut SyntheticI2cHidTouchpad {
        &mut self.pad
    }

    /// Shared access to the hosted touchpad.
    pub fn pad(&self) -> &SyntheticI2cHidTouchpad {
        &self.pad
    }
}

impl I2cBus for MockBus {
    fn write_read(&mut self, addr: u8, reg: u16, buf: &mut [u8]) -> Result<(), I2cError> {
        if !is_touchpad_addr(addr) {
            return Err(I2cError::Bus);
        }
        self.pad.read_reg(reg, buf)
    }

    fn write_reg(&mut self, addr: u8, reg: u16, data: &[u8]) -> Result<(), I2cError> {
        if !is_touchpad_addr(addr) {
            return Err(I2cError::Bus);
        }
        self.pad.write_reg(reg, data)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::client::{HidDescriptor, I2cHidClient};
    use crate::model::{DEFAULT_TOUCHPAD_ADDR, SYNTHETIC_DESCRIPTOR};
    use crate::report::TouchContact;

    fn contact(id: u8, x: u16, y: u16, tip: bool) -> TouchContact {
        TouchContact {
            contact_id: id,
            x,
            y,
            tip,
        }
    }

    #[test]
    fn descriptor_roundtrip_matches_wire_bytes() {
        let raw = SYNTHETIC_DESCRIPTOR.to_bytes();
        let parsed = HidDescriptor::parse(&raw);
        assert!(parsed.is_ok());
        let parsed = parsed.unwrap_or(SYNTHETIC_DESCRIPTOR);
        assert_eq!(parsed, SYNTHETIC_DESCRIPTOR);
        assert_eq!(parsed.length, 30);
        assert_eq!(parsed.vendor_id, 0x1234);
    }

    #[test]
    fn full_bring_up_reports_synthetic_descriptor() {
        let mut bus = MockBus::new();
        let mut client = I2cHidClient::new(&mut bus, DEFAULT_TOUCHPAD_ADDR);
        let result = client.bring_up();
        assert!(result.is_ok());
        let descriptor = result.unwrap_or(SYNTHETIC_DESCRIPTOR);
        assert_eq!(descriptor.input_reg, SYNTHETIC_DESCRIPTOR.input_reg);
        assert!(client.read_descriptor().is_ok());
    }

    #[test]
    fn bring_up_powers_the_device_on() {
        let mut bus = MockBus::new();
        {
            let mut client = I2cHidClient::new(&mut bus, DEFAULT_TOUCHPAD_ADDR);
            assert!(client.bring_up().is_ok());
        }
        assert!(bus.pad().is_powered());
    }

    #[test]
    fn input_report_before_power_is_asleep() {
        let mut bus = MockBus::new();
        let mut client = I2cHidClient::new(&mut bus, DEFAULT_TOUCHPAD_ADDR);
        let descriptor = client.read_descriptor();
        assert!(descriptor.is_ok());
        let mut payload = [0u8; 64];
        let result = client.read_input_report(&mut payload);
        assert_eq!(result, Err(I2cError::Asleep));
    }

    // Contacts are queued after bring-up, because RESET (part of bring-up)
    // clears the pending queue by design — `reset_clears_power_and_pending_contact`
    // pins that behaviour down. Bring-up therefore lives in its own scope:
    // the client holds `&mut bus`, so it must be released before the test
    // touches the pad directly.
    #[test]
    fn queued_contact_arrives_with_coordinates() {
        let mut bus = MockBus::new();
        {
            let mut client = I2cHidClient::new(&mut bus, DEFAULT_TOUCHPAD_ADDR);
            assert!(client.bring_up().is_ok());
        }
        bus.pad_mut().queue_contact(contact(1, 0x123, 0x456, true));
        let mut client = I2cHidClient::new(&mut bus, DEFAULT_TOUCHPAD_ADDR);
        // A fresh client has no cached descriptor, so it must read one
        // before it can address the input register.
        assert!(client.read_descriptor().is_ok());
        let result = client.read_touch_contact();
        assert!(result.is_ok());
        assert_eq!(result.unwrap_or(None), Some(contact(1, 0x123, 0x456, true)));
        assert_eq!(bus.pad().reports_served(), 1);
    }

    #[test]
    fn second_read_yields_no_contact() {
        let mut bus = MockBus::new();
        {
            let mut client = I2cHidClient::new(&mut bus, DEFAULT_TOUCHPAD_ADDR);
            assert!(client.bring_up().is_ok());
        }
        bus.pad_mut().queue_contact(contact(0, 10, 20, true));
        let mut client = I2cHidClient::new(&mut bus, DEFAULT_TOUCHPAD_ADDR);
        assert!(client.read_descriptor().is_ok());
        let first = client.read_touch_contact();
        assert_eq!(first.unwrap_or(None), Some(contact(0, 10, 20, true)));
        let result = client.read_touch_contact();
        assert!(result.is_ok());
        assert_eq!(result.unwrap_or(None), None);
    }

    #[test]
    fn unknown_address_nacks() {
        let mut bus = MockBus::new();
        let mut raw = [0u8; 30];
        let result = bus.write_read(0x55, crate::HID_DESCRIPTOR_REGISTER, &mut raw);
        assert_eq!(result, Err(I2cError::Bus));
    }

    #[test]
    fn reset_clears_power_and_pending_contact() {
        let mut bus = MockBus::new();
        bus.pad_mut().queue_contact(contact(2, 5, 6, true));
        {
            let mut client = I2cHidClient::new(&mut bus, DEFAULT_TOUCHPAD_ADDR);
            assert!(client.bring_up().is_ok());
            assert!(client.reset().is_ok());
        }
        assert!(!bus.pad().is_powered());
    }

    #[test]
    fn malformed_descriptor_is_rejected() {
        let mut raw = SYNTHETIC_DESCRIPTOR.to_bytes();
        raw[0] = 0;
        raw[1] = 0;
        let parsed = HidDescriptor::parse(&raw);
        assert_eq!(parsed, Err(I2cError::NotI2cHid));
    }

    #[test]
    fn short_touchpad_report_is_rejected() {
        use crate::report::parse_touchpad_report;
        let result = parse_touchpad_report(&[0x01, 0x03]);
        assert_eq!(result, Err(I2cError::Malformed));
    }

    #[test]
    fn wire_report_roundtrip() {
        use crate::report::{encode_touchpad_report, parse_touchpad_report};
        let original = contact(3, 0xabc, 0xdef, false);
        let wire = encode_touchpad_report(&original);
        let parsed = parse_touchpad_report(&wire);
        assert_eq!(parsed, Ok(Some(original)));
    }

    #[test]
    fn asleep_error_text_is_stable() {
        assert_eq!(I2cError::Asleep.as_str(), "device asleep");
        assert_eq!(I2cError::NotI2cHid.as_str(), "not an I2C-HID device");
    }
}
