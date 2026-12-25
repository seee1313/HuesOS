//! Synthetic I2C-HID touchpad device model.
//!
//! Answers register accesses the way a real I2C-HID touchpad does:
//! descriptor register read, RESET, SET_POWER, then input report
//! reads. The model is pure safe Rust and drives both the host tests
//! and the QEMU `i2c_sim=1` kernel loopback, so the same behaviour is
//! exercised on both sides of the syscall boundary.

use crate::client::HidDescriptor;
use crate::report::{encode_touchpad_report, TouchContact, TOUCHPAD_REPORT_LEN};
use crate::{command, le16, power, I2cError, HID_DESCRIPTOR_LEN};

/// Default I2C address of a touchpad (most Windows laptops use 0x2C).
pub const DEFAULT_TOUCHPAD_ADDR: u8 = 0x2c;

/// The synthetic touchpad device state.
pub struct SyntheticI2cHidTouchpad {
    descriptor: HidDescriptor,
    /// Power state: `true` after `SET_POWER(ON)`, cleared by RESET.
    powered: bool,
    /// Input report the next input-register read returns.
    pending_contact: Option<TouchContact>,
    /// Queue one demo contact when the device is powered on (the
    /// QEMU `i2c_sim=1` smoke uses this so a boot-time poll observes
    /// a real report without extra simulation commands).
    demo_on_power: bool,
    /// Total input reports served (test observability).
    reports_served: u32,
}

/// Fixed descriptor values of the synthetic pad. Register addresses
/// mirror the HID-over-I2C v1.0 layout.
pub const SYNTHETIC_DESCRIPTOR: HidDescriptor = HidDescriptor {
    length: HID_DESCRIPTOR_LEN as u16,
    bcd_version: 0x0100,
    report_desc_len: 0,
    report_desc_reg: 0x0002,
    input_reg: 0x0003,
    max_input_len: (TOUCHPAD_REPORT_LEN + 2) as u16,
    output_reg: 0x0004,
    max_output_len: 0,
    command_reg: 0x0005,
    data_reg: 0x0006,
    vendor_id: 0x1234,
    product_id: 0x5678,
    version_id: 0x0001,
};

impl Default for SyntheticI2cHidTouchpad {
    fn default() -> Self {
        Self::new()
    }
}

impl SyntheticI2cHidTouchpad {
    /// Fresh device: descriptor present, powered off, no contact.
    pub const fn new() -> Self {
        Self {
            descriptor: SYNTHETIC_DESCRIPTOR,
            powered: false,
            pending_contact: None,
            demo_on_power: false,
            reports_served: 0,
        }
    }

    /// Enable the boot-time demo contact: `SET_POWER(ON)` queues one
    /// deterministic contact so the QEMU smoke observes a real report.
    pub const fn with_demo_contact_on_power(mut self) -> Self {
        self.demo_on_power = true;
        self
    }

    /// The deterministic demo contact used by the smoke path.
    pub const fn demo_contact() -> TouchContact {
        TouchContact {
            contact_id: 0,
            x: 512,
            y: 768,
            tip: true,
        }
    }

    /// Queue one contact for the next input-report read.
    pub fn queue_contact(&mut self, contact: TouchContact) {
        self.pending_contact = Some(contact);
    }

    /// Number of input reports served so far.
    pub fn reports_served(&self) -> u32 {
        self.reports_served
    }

    /// `true` while the device is powered on.
    pub fn is_powered(&self) -> bool {
        self.powered
    }

    /// Handle a register read of `len` bytes starting at `reg`.
    pub fn read_reg(&mut self, reg: u16, buf: &mut [u8]) -> Result<(), I2cError> {
        if reg == crate::HID_DESCRIPTOR_REGISTER {
            if buf.len() < HID_DESCRIPTOR_LEN {
                return Err(I2cError::Malformed);
            }
            let raw = self.descriptor.to_bytes();
            buf[..HID_DESCRIPTOR_LEN].copy_from_slice(&raw);
            return Ok(());
        }
        if reg == self.descriptor.input_reg {
            if buf.len() < 2 {
                return Err(I2cError::Malformed);
            }
            if !self.powered {
                return Err(I2cError::Asleep);
            }
            let mut report = [0u8; TOUCHPAD_REPORT_LEN + 2];
            let payload_len = match self.pending_contact.take() {
                Some(contact) => {
                    let wire = encode_touchpad_report(&contact);
                    report[2..2 + TOUCHPAD_REPORT_LEN].copy_from_slice(&wire);
                    TOUCHPAD_REPORT_LEN
                }
                None => 0,
            };
            let total = (payload_len + 2) as u16;
            report[0] = (total & 0xff) as u8;
            report[1] = (total >> 8) as u8;
            if buf.len() < total as usize {
                return Err(I2cError::Malformed);
            }
            buf[..total as usize].copy_from_slice(&report[..total as usize]);
            self.reports_served = self.reports_served.wrapping_add(1);
            return Ok(());
        }
        Err(I2cError::Malformed)
    }

    /// Handle a register write of `data` at `reg`.
    pub fn write_reg(&mut self, reg: u16, data: &[u8]) -> Result<(), I2cError> {
        let Some(&byte) = data.first() else {
            return Err(I2cError::Malformed);
        };
        if reg == self.descriptor.command_reg {
            match byte {
                command::RESET => {
                    self.powered = false;
                    self.pending_contact = None;
                    Ok(())
                }
                command::SET_POWER => {
                    // Power argument arrives on the data register; the
                    // command register write is the commit point.
                    Ok(())
                }
                _ => Err(I2cError::Malformed),
            }
        } else if reg == self.descriptor.data_reg {
            match byte {
                power::ON => {
                    self.powered = true;
                    if self.demo_on_power && self.pending_contact.is_none() {
                        self.pending_contact = Some(Self::demo_contact());
                    }
                    Ok(())
                }
                power::SLEEP => {
                    self.powered = false;
                    Ok(())
                }
                _ => Err(I2cError::Malformed),
            }
        } else {
            Err(I2cError::Malformed)
        }
    }

    /// Current descriptor (test observability).
    pub fn descriptor(&self) -> HidDescriptor {
        self.descriptor
    }
}

/// Address the model answers to on the mock bus.
pub fn is_touchpad_addr(addr: u8) -> bool {
    addr == DEFAULT_TOUCHPAD_ADDR
}

/// Parse the 2-byte length prefix of an input report frame.
pub fn input_frame_len(frame: &[u8]) -> usize {
    le16(frame, 0) as usize
}
