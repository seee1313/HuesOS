//! EC RAM map served by the `EcVm` model.
//!
//! PLACEHOLDER map: the offsets below are a documented stand-in so the
//! protocol, dynamics and damage-detection layers have concrete cells to
//! work against. The real Infinix YL51A5 map replaces this module once
//! the `ec_probe.py` sessions land (see `docs/EC_INFINIX_YL51A5.md`,
//! "EC RAM map" section). Multi-byte cells are little-endian.

/// AC adapter present (0 = battery, 1 = AC).
pub const AC_PRESENT: u8 = 0x30;
/// Lid state (0 = closed, 1 = open).
pub const LID_STATE: u8 = 0x31;
/// CPU temperature, deci-Celsius, u16.
pub const TEMP_CPU: u8 = 0x32;
/// Fan PWM duty, 0..=255.
pub const FAN_PWM: u8 = 0x34;
/// Fan tachometer, RPM, u16.
pub const FAN_RPM: u8 = 0x36;
/// Battery status bits (see the `BAT_*` constants in the crate root).
pub const BAT_STATUS: u8 = 0x40;
/// Battery rate, signed mA (positive = discharge), i16.
pub const BAT_RATE: u8 = 0x42;
/// Remaining capacity, mAh, u16.
pub const BAT_REMAIN: u8 = 0x44;
/// Present voltage, mV, u16.
pub const BAT_VOLT: u8 = 0x46;
/// Design capacity, mAh, u16.
pub const BAT_DESIGN: u8 = 0x48;
/// Last full-charge capacity, mAh, u16.
pub const BAT_FULL: u8 = 0x4A;

/// Fan curve (deci-Celsius breakpoint -> PWM duty), ITE-style table.
pub const FAN_CURVE: [(u16, u8); 5] = [
    (450, 0),
    (550, 64),
    (650, 128),
    (750, 192),
    (850, 255),
];

/// ACPI query event numbers the model raises (DSDT `\_Qxx` stand-ins).
pub const EVT_AC_CHANGE: u8 = 0x20;
/// Lid open/close event.
pub const EVT_LID: u8 = 0x21;
/// Thermal threshold crossing event.
pub const EVT_THERMAL: u8 = 0x22;
