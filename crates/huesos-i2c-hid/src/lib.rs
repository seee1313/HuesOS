#![no_std]
//! I2C-HID (HID over I2C) protocol and synthetic touchpad model.
//!
//! Two halves of one protocol live here:
//!
//! * [`client::I2cHidClient`] speaks the HID-over-I2C register
//!   protocol against any [`I2cBus`] implementation: read the 30-byte
//!   HID descriptor, RESET, SET_POWER, then poll the input report
//!   register. Touch contacts are parsed into [`report::TouchContact`]
//!   values by [`report::parse_touchpad_report`].
//! * [`model::SyntheticI2cHidTouchpad`] answers those same register
//!   accesses in memory, so host tests and the QEMU `i2c_sim=1`
//!   smoke boot exercise the identical client code that real
//!   hardware will run.
//!
//! No allocation, no `unsafe`, no panics. Register addresses and the
//! descriptor layout follow the Microsoft "HID over I2C" v1.0
//! specification; the HID descriptor register defaults to
//! [`HID_DESCRIPTOR_REGISTER`] (`0x0001`) and the client accepts an
//! override for hardware that reports a different one.

#![deny(unsafe_code)]

pub mod client;
pub mod decode;
pub mod descriptor;
pub mod mock;
pub mod model;
pub mod report;

/// HID descriptor register address (Microsoft "HID over I2C" v1.0).
pub const HID_DESCRIPTOR_REGISTER: u16 = 0x0001;
/// HID descriptor size in bytes.
pub const HID_DESCRIPTOR_LEN: usize = 30;

/// Command register opcodes (written to `wCommandRegister`).
pub mod command {
    /// Reset the device.
    pub const RESET: u8 = 0x01;
    /// Retrieve a report (feature/input/output) into the data register.
    pub const GET_REPORT: u8 = 0x02;
    /// Set a feature report from the data register.
    pub const SET_REPORT: u8 = 0x03;
    /// Sleep / wake (argument in the data register).
    pub const SET_POWER: u8 = 0x08;
}

/// Report type byte used by `GET_REPORT` / `SET_REPORT`.
pub mod report_type {
    /// Input report.
    pub const INPUT: u8 = 0x01;
    /// Output report.
    pub const OUTPUT: u8 = 0x02;
    /// Feature report.
    pub const FEATURE: u8 = 0x03;
}

/// `SET_POWER` arguments.
pub mod power {
    /// Full power, input reports flowing.
    pub const ON: u8 = 0x00;
    /// Low power, no input reports.
    pub const SLEEP: u8 = 0x01;
}

/// Errors surfaced by the bus and the protocol client.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum I2cError {
    /// The bus refused the transfer (NACK, timeout, no device).
    Bus,
    /// The device answered with a malformed or truncated structure.
    Malformed,
    /// The device does not speak I2C-HID (bad descriptor magic).
    NotI2cHid,
    /// The device is in low power and refused the operation.
    Asleep,
}

impl I2cError {
    /// Static name for console output.
    pub fn as_str(&self) -> &'static str {
        match self {
            I2cError::Bus => "bus error",
            I2cError::Malformed => "malformed response",
            I2cError::NotI2cHid => "not an I2C-HID device",
            I2cError::Asleep => "device asleep",
        }
    }
}

/// Register-level I2C access: write the 16-bit register address, then
/// read or write the payload. Every transport that can move bytes on
/// an I2C bus implements this trait — the in-memory [`mock::MockBus`]
/// for host tests, the `i2c_sim=1` kernel loopback in the QEMU smoke,
/// and the DesignWare controller path on real hardware later.
pub trait I2cBus {
    /// Write `reg` (little endian) to device `addr`, then read
    /// `buf.len()` bytes from it.
    fn write_read(&mut self, addr: u8, reg: u16, buf: &mut [u8]) -> Result<(), I2cError>;
    /// Write `reg` (little endian) followed by `data` to `addr`.
    fn write_reg(&mut self, addr: u8, reg: u16, data: &[u8]) -> Result<(), I2cError>;
}

/// Little-endian u16 helper shared by descriptor and report parsing.
pub fn le16(bytes: &[u8], offset: usize) -> u16 {
    let lo = bytes.get(offset).copied().unwrap_or(0) as u16;
    let hi = bytes.get(offset + 1).copied().unwrap_or(0) as u16;
    lo | (hi << 8)
}
