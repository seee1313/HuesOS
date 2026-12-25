//! HID-over-I2C register protocol client.

use crate::decode::{decode_touch_frame, encode_field, TouchFrame};
use crate::descriptor::{compile_report_descriptor, CompiledReportMap, FieldKind};
use crate::report::{parse_touchpad_report, TouchContact};
use crate::{
    command, le16, power, report_type, I2cBus, I2cError, HID_DESCRIPTOR_LEN,
    HID_DESCRIPTOR_REGISTER,
};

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
    /// Compiled report map, present after [`Self::bring_up_touchpad`].
    report_map: Option<CompiledReportMap>,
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
            report_map: None,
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
    ///
    /// HID-over-I2C orders the command first and the argument second: the
    /// command register write arms the device, the data register write
    /// commits. The synthetic model mirrors that state machine.
    pub fn set_power(&mut self, mode: u8) -> Result<(), I2cError> {
        let descriptor = self.descriptor.ok_or(I2cError::Malformed)?;
        self.bus
            .write_reg(self.addr, descriptor.command_reg, &[command::SET_POWER])?;
        self.bus.write_reg(self.addr, descriptor.data_reg, &[mode])
    }

    /// Largest report descriptor this client will read (bytes).
    pub const MAX_REPORT_DESCRIPTOR: usize = 512;

    /// Read the HID report descriptor into `out`, returning its length.
    ///
    /// `out` must be at least `HidDescriptor::report_desc_len` bytes. The
    /// caller compiles it with
    /// [`crate::descriptor::compile_report_descriptor`].
    pub fn read_report_descriptor(&mut self, out: &mut [u8]) -> Result<usize, I2cError> {
        let descriptor = self.descriptor.ok_or(I2cError::Malformed)?;
        let len = usize::from(descriptor.report_desc_len);
        if len == 0 || len > Self::MAX_REPORT_DESCRIPTOR || out.len() < len {
            return Err(I2cError::Malformed);
        }
        self.bus
            .write_read(self.addr, descriptor.report_desc_reg, &mut out[..len])?;
        Ok(len)
    }

    /// SET_REPORT (feature): write `data` as feature report `report_id`.
    ///
    /// The I2C-HID data register carries `[report_type, report_id, data..]`.
    pub fn set_feature_report(&mut self, report_id: u8, data: &[u8]) -> Result<(), I2cError> {
        let descriptor = self.descriptor.ok_or(I2cError::Malformed)?;
        if data.len() + 2 > 34 {
            return Err(I2cError::Malformed);
        }
        let mut payload = [0u8; 34];
        payload[0] = report_type::FEATURE;
        payload[1] = report_id;
        payload[2..2 + data.len()].copy_from_slice(data);
        self.bus
            .write_reg(self.addr, descriptor.command_reg, &[command::SET_REPORT])?;
        self.bus.write_reg(
            self.addr,
            descriptor.data_reg,
            &payload[..2 + data.len()],
        )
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
        if total == 0 {
            // HID-over-I2C answers "no report pending" with a zero length
            // prefix; that is an idle poll, not a protocol error.
            return Ok(0);
        }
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

    /// Full touchpad bring-up: descriptor, report-descriptor compile,
    /// RESET, power on, and Windows Precision Touchpad mode when the
    /// firmware advertises `Input Mode` up to 3.
    ///
    /// `report_descriptor` is caller-owned scratch storage (at least
    /// [`Self::MAX_REPORT_DESCRIPTOR`] bytes); nothing is heap-allocated.
    /// Returns the compiled bit-slice map the poll loop decodes with.
    pub fn bring_up_touchpad(
        &mut self,
        report_descriptor: &mut [u8],
    ) -> Result<CompiledReportMap, I2cError> {
        let _ = self.read_descriptor()?;
        let len = self.read_report_descriptor(report_descriptor)?;
        let map = compile_report_descriptor(&report_descriptor[..len])
            .map_err(|_| I2cError::NotI2cHid)?;
        if !map.is_touchpad() {
            return Err(I2cError::NotI2cHid);
        }
        self.reset()?;
        self.set_power(power::ON)?;
        if map.supports_precision_mode() {
            if let Some(slot) = map.field(FieldKind::InputMode) {
                let mut payload = [0u8; 8];
                let report_id = slot.report_id;
                if report_id != 0 {
                    payload[0] = report_id;
                }
                if encode_field(&mut payload, slot, 3) {
                    let value_start = usize::from(report_id != 0);
                    let bit_end =
                        usize::from(slot.bit_offset) + usize::from(slot.bit_len);
                    let data_len = (value_start + (bit_end + 7) / 8).min(payload.len());
                    self.set_feature_report(report_id, &payload[value_start..data_len])?;
                }
            }
        }
        self.report_map = Some(map);
        Ok(map)
    }

    /// Compiled map from the last [`Self::bring_up_touchpad`].
    pub const fn report_map(&self) -> Option<&CompiledReportMap> {
        self.report_map.as_ref()
    }

    /// Poll one input report and decode it into a [`TouchFrame`].
    ///
    /// Requires a previous [`Self::bring_up_touchpad`]. `Ok(None)` means the
    /// device had no report pending (an idle poll), not an error.
    pub fn read_touch_frame(&mut self) -> Result<Option<TouchFrame>, I2cError> {
        let map = self.report_map.ok_or(I2cError::Malformed)?;
        let mut payload = [0u8; MAX_INPUT_REPORT];
        let len = self.read_input_report(&mut payload)?;
        if len == 0 {
            return Ok(None);
        }
        // A report with an unexpected ID is treated as an idle poll: the
        // descriptor was validated at bring-up, so this is stale/queued data
        // rather than a configuration error.
        Ok(decode_touch_frame(&map, &payload[..len]))
    }

    /// Poll one touchpad report and parse its first contact.
    pub fn read_touch_contact(&mut self) -> Result<Option<TouchContact>, I2cError> {
        let mut payload = [0u8; MAX_INPUT_REPORT];
        let len = self.read_input_report(&mut payload)?;
        parse_touchpad_report(&payload[..len])
    }
}
