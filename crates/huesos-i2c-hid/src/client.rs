//! HID-over-I2C register protocol client.

use crate::report::{parse_touchpad_report, TouchContact};
use crate::{command, le16, power, I2cBus, I2cError, HID_DESCRIPTOR_LEN, HID_DESCRIPTOR_REGISTER};

/// Parsed 30-byte HID descriptor (Microsoft "HID over I2C" v1.0).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HidDescriptor {
    /// Total descriptor length in bytes (always 30 here).
    pub length: u16,
    /// Specification version (`0x0100` for v1.0).
    pub bcd_version: u16,
    /// Report descriptor length in bytes.
    pub report_desc_len: u16,
    /// Report descriptor register address.
    pub report_desc_reg: u16,
    /// Input report register address.
    pub input_reg: u16,
    /// Maximum input report length (including the 2-byte length).
    pub max_input_len: u16,
    /// Output report register address.
    pub output_reg: u16,
    /// Maximum output report length.
    pub max_output_len: u16,
    /// Command register address.
    pub command_reg: u16,
    /// Data register address.
    pub data_reg: u16,
    /// Vendor ID.
    pub vendor_id: u16,
    /// Product ID.
    pub product_id: u16,
    /// Product version.
    pub version_id: u16,
}

impl HidDescriptor {
    /// Parse the raw 30 bytes read from the descriptor register.
    pub fn parse(raw: &[u8; HID_DESCRIPTOR_LEN]) -> Result<Self, I2cError> {
        let length = le16(raw, 0);
        if length != HID_DESCRIPTOR_LEN as u16 {
            return Err(I2cError::NotI2cHid);
        }
        let bcd_version = le16(raw, 2);
        if bcd_version == 0 {
            return Err(I2cError::NotI2cHid);
        }
        Ok(Self {
            length,
            bcd_version,
            report_desc_len: le16(raw, 4),
            report_desc_reg: le16(raw, 6),
            input_reg: le16(raw, 8),
            max_input_len: le16(raw, 10),
            output_reg: le16(raw, 12),
            max_output_len: le16(raw, 14),
            command_reg: le16(raw, 16),
            data_reg: le16(raw, 18),
            vendor_id: le16(raw, 20),
            product_id: le16(raw, 22),
            version_id: le16(raw, 24),
        })
    }

    /// Serialise back to the 30-byte wire form (used by the model).
    pub fn to_bytes(&self) -> [u8; HID_DESCRIPTOR_LEN] {
        let mut raw = [0u8; HID_DESCRIPTOR_LEN];
        let fields: [u16; 13] = [
            self.length,
            self.bcd_version,
            self.report_desc_len,
            self.report_desc_reg,
            self.input_reg,
            self.max_input_len,
            self.output_reg,
            self.max_output_len,
            self.command_reg,
            self.data_reg,
            self.vendor_id,
            self.product_id,
            self.version_id,
        ];
        for (index, value) in fields.iter().enumerate() {
            let base = index * 2;
            raw[base] = (*value & 0xff) as u8;
            raw[base + 1] = (*value >> 8) as u8;
        }
        raw
    }
}

/// I2C-HID protocol client bound to one device address on one bus.
pub struct I2cHidClient<'a, B: I2cBus> {
    bus: &'a mut B,
    addr: u8,
    desc_reg: u16,
    descriptor: Option<HidDescriptor>,
}

/// Largest input report this client accepts (length prefix included).
pub const MAX_INPUT_REPORT: usize = 64;

impl<'a, B: I2cBus> I2cHidClient<'a, B> {
    /// Client for `addr` using the standard descriptor register.
    pub fn new(bus: &'a mut B, addr: u8) -> Self {
        Self::with_descriptor_register(bus, addr, HID_DESCRIPTOR_REGISTER)
    }

    /// Client for `addr` with an explicit descriptor register.
    pub fn with_descriptor_register(bus: &'a mut B, addr: u8, desc_reg: u16) -> Self {
        Self {
            bus,
            addr,
            desc_reg,
            descriptor: None,
        }
    }

    /// Read and parse the HID descriptor.
    pub fn read_descriptor(&mut self) -> Result<HidDescriptor, I2cError> {
        let mut raw = [0u8; HID_DESCRIPTOR_LEN];
        self.bus.write_read(self.addr, self.desc_reg, &mut raw)?;
        let descriptor = HidDescriptor::parse(&raw)?;
        self.descriptor = Some(descriptor);
        Ok(descriptor)
    }

    /// HID-over-I2C RESET command.
    pub fn reset(&mut self) -> Result<(), I2cError> {
        let descriptor = self.descriptor.ok_or(I2cError::Malformed)?;
        self.bus
            .write_reg(self.addr, descriptor.command_reg, &[command::RESET])
    }

    /// SET_POWER command (`power::ON` / `power::SLEEP`).
    pub fn set_power(&mut self, mode: u8) -> Result<(), I2cError> {
        let descriptor = self.descriptor.ok_or(I2cError::Malformed)?;
        self.bus
            .write_reg(self.addr, descriptor.data_reg, &[mode])?;
        self.bus
            .write_reg(self.addr, descriptor.command_reg, &[command::SET_POWER])
    }

    /// Full device bring-up: descriptor, RESET, power on.
    pub fn bring_up(&mut self) -> Result<HidDescriptor, I2cError> {
        let descriptor = self.read_descriptor()?;
        self.reset()?;
        self.set_power(power::ON)?;
        Ok(descriptor)
    }

    /// Poll the input report register. Returns the report payload
    /// (without the 2-byte length prefix) and its length.
    pub fn read_input_report(&mut self, out: &mut [u8]) -> Result<usize, I2cError> {
        let descriptor = self.descriptor.ok_or(I2cError::Malformed)?;
        if descriptor.max_input_len < 2 || (descriptor.max_input_len as usize) > MAX_INPUT_REPORT {
            return Err(I2cError::Malformed);
        }
        let mut raw = [0u8; MAX_INPUT_REPORT];
        let want = descriptor.max_input_len as usize;
        self.bus
            .write_read(self.addr, descriptor.input_reg, &mut raw[..want])?;
        let total = le16(&raw, 0) as usize;
        if total < 2 || total > want {
            return Err(I2cError::Malformed);
        }
        let payload = &raw[2..total];
        if payload.len() > out.len() {
            return Err(I2cError::Malformed);
        }
        out[..payload.len()].copy_from_slice(payload);
        Ok(payload.len())
    }

    /// Poll one touchpad report and parse its first contact.
    pub fn read_touch_contact(&mut self) -> Result<Option<TouchContact>, I2cError> {
        let mut payload = [0u8; MAX_INPUT_REPORT];
        let len = self.read_input_report(&mut payload)?;
        parse_touchpad_report(&payload[..len])
    }
}
