//! Synthetic I2C-HID touchpad device model.
//!
//! Answers register accesses the way a real I2C-HID touchpad does:
//! descriptor register read, RESET, SET_POWER, then input report
//! reads. The model is pure safe Rust and drives both the host tests
//! and the QEMU `i2c_sim=1` kernel loopback, so the same behaviour is
//! exercised on both sides of the syscall boundary.

use crate::client::HidDescriptor;
use crate::report::{encode_touchpad_report, TouchContact, TOUCHPAD_REPORT_LEN};
use crate::{command, le16, power, report_type, I2cError, HID_DESCRIPTOR_LEN};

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
    /// Command awaiting its data-register argument (0 = none).
    pending_command: u8,
    /// Last feature report written by the host.
    feature: [u8; 8],
    /// Number of valid bytes in [`Self::feature`].
    feature_len: u8,
    /// Report ID of the last feature report.
    feature_report_id: u8,
    /// Digitizer `Input Mode` (0 = mouse, 3 = Windows Precision Touchpad).
    input_mode: u8,
}

/// Fixed descriptor values of the synthetic pad. Register addresses
/// mirror the HID-over-I2C v1.0 layout.
pub const SYNTHETIC_DESCRIPTOR: HidDescriptor = HidDescriptor {
    length: HID_DESCRIPTOR_LEN as u16,
    bcd_version: 0x0100,
    report_desc_len: SYNTHETIC_REPORT_DESCRIPTOR.len() as u16,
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

/// Report descriptor of the synthetic pad: two digitizer contacts with
/// 12-bit X/Y, a contact count, three buttons, and an `Input Mode` feature
/// report (max value 3, i.e. Windows Precision Touchpad capable).
///
/// Field layout of input report ID 1 (bits):
/// `[0]` tip0, `[1]` in-range0, `[8..20]` x0, `[20..32]` y0,
/// `[32..36]` id0, then the same 36-bit group for contact 1 starting at bit
/// 40, then the 3-bit contact count and the 3 button bits.
pub const SYNTHETIC_REPORT_DESCRIPTOR: &[u8] = &[
    0x05, 0x0D, 0x09, 0x05, 0xA1, 0x01, 0x85, 0x01, 0x09, 0x22, 0xA1, 0x02,
    0x09, 0x42, 0x15, 0x00, 0x25, 0x01, 0x75, 0x01, 0x95, 0x01, 0x81, 0x02,
    0x09, 0x32, 0x81, 0x02, 0x95, 0x06, 0x81, 0x03, 0x09, 0x51, 0x25, 0x0F,
    0x75, 0x04, 0x95, 0x01, 0x81, 0x02, 0x05, 0x01, 0x09, 0x30, 0x09, 0x31,
    0x16, 0x00, 0x00, 0x26, 0xFF, 0x0F, 0x75, 0x0C, 0x95, 0x02, 0x81, 0x02,
    0xC0, 0x09, 0x22, 0xA1, 0x02, 0x09, 0x42, 0x15, 0x00, 0x25, 0x01, 0x75,
    0x01, 0x95, 0x01, 0x81, 0x02, 0x09, 0x32, 0x81, 0x02, 0x95, 0x06, 0x81,
    0x03, 0x09, 0x51, 0x25, 0x0F, 0x75, 0x04, 0x95, 0x01, 0x81, 0x02, 0x05,
    0x01, 0x09, 0x30, 0x09, 0x31, 0x16, 0x00, 0x00, 0x26, 0xFF, 0x0F, 0x75,
    0x0C, 0x95, 0x02, 0x81, 0x02, 0xC0, 0x05, 0x0D, 0x09, 0x54, 0x25, 0x05,
    0x75, 0x03, 0x95, 0x01, 0x81, 0x02, 0x95, 0x05, 0x81, 0x03, 0x05, 0x09,
    0x09, 0x01, 0x09, 0x02, 0x09, 0x03, 0x15, 0x00, 0x25, 0x01, 0x75, 0x01,
    0x95, 0x03, 0x81, 0x02, 0x95, 0x05, 0x81, 0x03, 0x85, 0x03, 0x05, 0x0D,
    0x09, 0x52, 0x15, 0x00, 0x25, 0x03, 0x75, 0x08, 0x95, 0x01, 0xB1, 0x02,
    0xC0,
];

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
            pending_command: 0,
            feature: [0; 8],
            feature_len: 0,
            feature_report_id: 0,
            input_mode: 0,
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

    /// Digitizer `Input Mode` last written by the host.
    pub fn input_mode(&self) -> u8 {
        self.input_mode
    }

    /// Last feature report written by the host, if any.
    pub fn feature_report(&self) -> Option<(u8, &[u8])> {
        if self.feature_len == 0 {
            None
        } else {
            Some((
                self.feature_report_id,
                &self.feature[..usize::from(self.feature_len)],
            ))
        }
    }

    fn apply_power_on(&mut self) {
        self.powered = true;
        if self.demo_on_power && self.pending_contact.is_none() {
            self.pending_contact = Some(Self::demo_contact());
        }
    }

    fn reset_state(&mut self) {
        self.powered = false;
        self.pending_contact = None;
        self.pending_command = 0;
        self.feature_len = 0;
        self.feature_report_id = 0;
        self.input_mode = 0;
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
        if reg == self.descriptor.report_desc_reg
            && self.descriptor.report_desc_len != 0
            && !SYNTHETIC_REPORT_DESCRIPTOR.is_empty()
        {
            let len = usize::from(self.descriptor.report_desc_len);
            if buf.len() < len {
                return Err(I2cError::Malformed);
            }
            buf[..len].copy_from_slice(SYNTHETIC_REPORT_DESCRIPTOR);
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
    ///
    /// HID-over-I2C command/data pairs are strictly ordered: the command
    /// register write arms [`Self::pending_command`] and the data register
    /// write commits it. A direct data write with no pending command is kept
    /// for the legacy synthetic tests.
    pub fn write_reg(&mut self, reg: u16, data: &[u8]) -> Result<(), I2cError> {
        let Some(&byte) = data.first() else {
            return Err(I2cError::Malformed);
        };
        if reg == self.descriptor.command_reg {
            match byte {
                command::RESET => {
                    self.reset_state();
                    Ok(())
                }
                command::SET_POWER | command::SET_REPORT | command::GET_REPORT => {
                    self.pending_command = byte;
                    Ok(())
                }
                _ => Err(I2cError::Malformed),
            }
        } else if reg == self.descriptor.data_reg {
            let pending = self.pending_command;
            self.pending_command = 0;
            match pending {
                command::SET_POWER => {
                    match byte {
                        power::ON => self.apply_power_on(),
                        power::SLEEP => self.powered = false,
                        _ => return Err(I2cError::Malformed),
                    }
                    Ok(())
                }
                command::SET_REPORT => {
                    if data.len() < 2 || data[0] != report_type::FEATURE {
                        return Err(I2cError::Malformed);
                    }
                    let report_id = data[1];
                    let payload = &data[2..];
                    let len = payload.len().min(self.feature.len());
                    self.feature[..len].copy_from_slice(&payload[..len]);
                    self.feature_len = len as u8;
                    self.feature_report_id = report_id;
                    if report_id == 3 {
                        self.input_mode = payload.first().copied().unwrap_or(0);
                    }
                    Ok(())
                }
                command::GET_REPORT => Ok(()),
                0 => match byte {
                    power::ON => {
                        self.apply_power_on();
                        Ok(())
                    }
                    power::SLEEP => {
                        self.powered = false;
                        Ok(())
                    }
                    _ => Err(I2cError::Malformed),
                },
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
