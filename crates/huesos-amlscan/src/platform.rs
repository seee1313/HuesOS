//! Bounded, zero-unsafe ACPI platform-device discovery.
//!
//! Real laptops describe the I2C-HID touchpad as two ACPI devices:
//!
//! ```text
//! Device (I2C0) {                     // DesignWare controller
//!     Name (_HID, "AMDI0010")         // or "80860F41" / "AMDI0011"
//!     Name (_CRS, ResourceTemplate {
//!         Memory32Fixed (ReadWrite, 0xFEDC0000, 0x1000)
//!     })
//! }
//! Device (TPD0) {                     // HID-over-I2C touchpad
//!     Name (_HID, "PNP0C50")
//!     Name (_CRS, ResourceTemplate {
//!         I2cSerialBus (0x002C, ControllerInitiated, 400000,
//!                       AddressingMode7Bit, "\\_SB.I2C0", ...)
//!         Interrupt (ResourceConsumer, Level, ActiveLow, Exclusive) { 42 }
//!     })
//! }
//! ```
//!
//! Rather than pull in a full AML interpreter, this module scans raw
//! DSDT/SSDT bytes for those three shapes, with hard bounds on every search:
//!
//! * a device's `_HID` string and its `_CRS` descriptor always live within a
//!   few hundred bytes of each other, so each search is limited to
//!   [`SEARCH_WINDOW`] bytes after the HID;
//! * `Memory32Fixed` (`0x86`) is validated for length, alignment and caps;
//! * `I2cSerialBus` (`0x8E`) is parsed with the ACPI-defined layout and the
//!   7-bit address range is enforced;
//! * `Interrupt` (`0x89`) yields an optional IRQ; polling works without it.
* `GpioInt` (`0x8C`) yields an optional `GpioIrq` (controller name hash,
  pin, trigger, polarity). It is reported, not yet driven: there is no
  GPIO/pinctrl stack, so the driver still polls.
//!
//! The scanner never allocates, never dereferences firmware pointers and
//! returns `None` for anything it does not fully understand — a missing
//! touchpad must degrade to "no device", never to a bogus MMIO window.

/// Maximum bytes searched after a `_HID`/`_CID` string for its `_CRS`.
pub const SEARCH_WINDOW: usize = 4096;

/// Largest `Memory32Fixed` window accepted for an I2C controller.
pub const MAX_CONTROLLER_WINDOW: u32 = 0x1_0000;

/// ACPI `_HID` values used by Synopsys DesignWare I2C controllers.
const AMDI0010: &[u8] = b"AMDI0010";
const AMDI0011: &[u8] = b"AMDI0011";
const AMDI0019: &[u8] = b"AMDI0019";
const INTEL_BSW_I2C: &[u8] = b"80860F41";
const INTEL_BSW_I2C_ALT: &[u8] = b"808622C1";

/// All DesignWare controller `_HID` values recognised by the scanner.
pub const DESIGNWARE_HIDS: [&[u8]; 5] = [
    AMDI0010,
    AMDI0011,
    AMDI0019,
    INTEL_BSW_I2C,
    INTEL_BSW_I2C_ALT,
];

/// ACPI `_HID`/`_CID` of a HID-over-I2C touchpad.
const PNP0C50: &[u8] = b"PNP0C50";
const PNP0C51: &[u8] = b"PNP0C51";
const MSFT0001: &[u8] = b"MSFT0001";

/// All HID-over-I2C device `_HID`/`_CID` values recognised by the scanner.
pub const I2C_HID_IDS: [&[u8]; 3] = [PNP0C50, PNP0C51, MSFT0001];

/// One DesignWare controller memory window from `_CRS`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct I2cController {
    /// 4 KiB-aligned MMIO base address.
    pub mmio_base: u64,
    /// Window length in bytes.
    pub mmio_len: u32,
}

/// One GPIO-routed interrupt from a `GpioInt` (`0x8C`) descriptor.
///
/// The touchpad's data-ready line is often a GPIO pin rather than a `0x89`
/// GSI. This struct records that line so the platform lease can say it
/// exists. Nothing drives it yet.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct GpioIrq {
    /// Stable FNV-1a fingerprint of the resource-source (controller) name.
    pub controller_code: u32,
    /// First pin number in the descriptor's pin table.
    pub pin: u16,
    /// Number of pins in the pin table.
    pub pin_count: u16,
    /// `true` for edge-triggered, `false` for level-triggered.
    pub edge: bool,
    /// Descriptor polarity: 0 = active high, 1 = active low, 2 = both.
    pub polarity: u8,
}

/// One HID-over-I2C device from `_CRS`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct I2cHidDevice {
    /// 7-bit I2C slave address.
    pub slave_address: u8,
    /// First `Interrupt` descriptor vector, when the firmware provides one.
    pub irq: Option<u16>,
    /// First `GpioInt` descriptor, when the firmware provides one.
    pub gpio_irq: Option<GpioIrq>,
    /// Stable 32-bit fingerprint of the matched `_HID`/`_CID` string.
    ///
    /// It is the high word of the platform `DeviceLease` token; the low word
    /// is the slave address. No ACPI-HID-to-IVRS lookup is needed because a
    /// polled I2C controller is not a DMA master.
    pub hid_code: u32,
}

/// Find the first DesignWare I2C controller memory window in `aml`.
pub fn find_i2c_controller(aml: &[u8]) -> Option<I2cController> {
    for hid in DESIGNWARE_HIDS {
        let mut cursor = 0usize;
        while let Some(rel) = find_bytes(&aml[cursor..], hid) {
            let at = cursor + rel;
            let start = at.saturating_add(hid.len());
            let window_end = start.saturating_add(SEARCH_WINDOW).min(aml.len());
            if let Some(controller) = find_memory32fixed(&aml[start..window_end]) {
                return Some(controller);
            }
            cursor = at + 1;
        }
    }
    None
}

/// Find the first HID-over-I2C device (address + optional IRQ) in `aml`.
pub fn find_i2c_hid(aml: &[u8]) -> Option<I2cHidDevice> {
    for hid in I2C_HID_IDS {
        let mut cursor = 0usize;
        while let Some(rel) = find_bytes(&aml[cursor..], hid) {
            let at = cursor + rel;
            let start = at.saturating_add(hid.len());
            let window_end = start.saturating_add(SEARCH_WINDOW).min(aml.len());
            let window = &aml[start..window_end];
            if let Some((slave_address, irq)) = find_serial_bus_and_irq(window) {
                return Some(I2cHidDevice {
                    slave_address,
                    irq,
                    gpio_irq: find_gpio_int(window),
                    hid_code: fnv1a(hid),
                });
            }
            cursor = at + 1;
        }
    }
    None
}

/// Find the first well-formed `GpioInt` (`0x8C`) descriptor in `bytes`.
fn find_gpio_int(bytes: &[u8]) -> Option<GpioIrq> {
    let mut idx = 0usize;
    while idx < bytes.len() {
        if bytes[idx] == 0x8C {
            if let Some(gpio) = parse_gpio_int(&bytes[idx..]) {
                return Some(gpio);
            }
        }
        idx += 1;
    }
    None
}

/// Parse one `GpioInt` descriptor laid out as ACPI `aml_resource_gpio`.
///
/// Offsets are from the descriptor start: revision `3`, connection type `4`
/// (`0` = interrupt), interrupt flags `7..9` (bit 0 edge, bits 1..3
/// polarity), pin table offset `14..16`, resource source offset `17..19`.
/// The pin table is 16-bit pin numbers that end where the resource source
/// name begins. The name is NUL-terminated.
fn parse_gpio_int(bytes: &[u8]) -> Option<GpioIrq> {
    const HEADER_BYTES: usize = 3;
    const FIXED_END: usize = 23;
    let len = usize::from(u16::from_le_bytes([*bytes.get(1)?, *bytes.get(2)?]));
    let total = len.checked_add(HEADER_BYTES)?;
    if !(FIXED_END..=256).contains(&total) || total > bytes.len() {
        return None;
    }
    let d = &bytes[..total];
    if d[3] != 1 || d[4] != 0 {
        return None;
    }
    let int_flags = u16::from_le_bytes([d[7], d[8]]);
    let polarity = ((int_flags >> 1) & 0x3) as u8;
    if polarity > 2 {
        return None;
    }
    let pin_table = usize::from(u16::from_le_bytes([d[14], d[15]]));
    let source = usize::from(u16::from_le_bytes([d[17], d[18]]));
    if pin_table < FIXED_END || source <= pin_table || source >= total {
        return None;
    }
    let span = source - pin_table;
    if span & 1 != 0 {
        return None;
    }
    let pin_count = u16::try_from(span / 2).ok()?;
    let pin = u16::from_le_bytes([d[pin_table], d[pin_table + 1]]);
    let name = &d[source..];
    let name_len = name.iter().position(|&b| b == 0)?;
    if name_len == 0 {
        return None;
    }
    Some(GpioIrq {
        controller_code: fnv1a(&name[..name_len]),
        pin,
        pin_count,
        edge: (int_flags & 1) == 1,
        polarity,
    })
}

/// FNV-1a over the HID string: stable across boots, no allocation.
pub fn fnv1a(bytes: &[u8]) -> u32 {
    let mut hash = 0x811c_9dc5u32;
    let mut index = 0usize;
    while index < bytes.len() {
        hash ^= bytes[index] as u32;
        hash = hash.wrapping_mul(0x0100_0193);
        index += 1;
    }
    hash
}

fn find_bytes(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || haystack.len() < needle.len() {
        return None;
    }
    let last = haystack.len() - needle.len();
    let mut idx = 0usize;
    while idx <= last {
        if &haystack[idx..idx + needle.len()] == needle {
            return Some(idx);
        }
        idx += 1;
    }
    None
}

/// Parse one `Memory32Fixed` (`0x86`) descriptor.
fn find_memory32fixed(bytes: &[u8]) -> Option<I2cController> {
    let mut idx = 0usize;
    while idx + 12 <= bytes.len() {
        if bytes[idx] == 0x86 {
            let len = usize::from(u16::from_le_bytes([bytes[idx + 1], bytes[idx + 2]]));
            if len == 9 && idx + 3 + len <= bytes.len() {
                let info = bytes[idx + 3];
                let base = u64::from(u32::from_le_bytes([
                    bytes[idx + 4],
                    bytes[idx + 5],
                    bytes[idx + 6],
                    bytes[idx + 7],
                ]));
                let length = u32::from_le_bytes([
                    bytes[idx + 8],
                    bytes[idx + 9],
                    bytes[idx + 10],
                    bytes[idx + 11],
                ]);
                // `_RNG` bits: 0 = non-cacheable, 1 = cacheable. Anything
                // else is not a memory window we understand.
                if info & !0x03 == 0
                    && base != 0
                    && (base & 0xFFF) == 0
                    && length != 0
                    && length <= MAX_CONTROLLER_WINDOW
                    && (length & 0xFFF) == 0
                {
                    return Some(I2cController {
                        mmio_base: base,
                        mmio_len: length,
                    });
                }
            }
        }
        idx += 1;
    }
    None
}

/// Parse `I2cSerialBus` (`0x8E`) and an optional `Interrupt` (`0x89`).
fn find_serial_bus_and_irq(bytes: &[u8]) -> Option<(u8, Option<u16>)> {
    let mut idx = 0usize;
    let mut irq = None;
    let mut address = None;
    while idx + 4 <= bytes.len() {
        match bytes[idx] {
            0x8E => {
                let len = usize::from(u16::from_le_bytes([bytes[idx + 1], bytes[idx + 2]]));
                if (18..=256).contains(&len) && idx + len <= bytes.len() {
                    // Layout (ACPI 6.4 §6.4.3.8.2): revision[3],
                    // source index[4], serial bus type[5] (1 = I2C),
                    // flags[6], type flags[7..9], type revision[9],
                    // type data length[10..12], speed[12..16],
                    // slave address[16..18].
                    let descriptor = &bytes[idx..idx + len];
                    if descriptor[5] == 1
                        && u16::from_le_bytes([descriptor[10], descriptor[11]]) >= 6
                    {
                        let candidate = u16::from_le_bytes([descriptor[16], descriptor[17]]);
                        if (1..=0x7F).contains(&candidate) && address.is_none() {
                            address = Some(candidate as u8);
                        }
                    }
                }
                idx += 1;
            }
            0x89 => {
                let len = usize::from(u16::from_le_bytes([bytes[idx + 1], bytes[idx + 2]]));
                if (9..=64).contains(&len) && idx + len <= bytes.len() && bytes[idx + 4] >= 1 {
                    // ACPI 6.4 §6.4.3.8.5: the interrupt table holds one
                    // 32-bit GSI per entry, not a 16-bit ISA IRQ.
                    let vector = u32::from_le_bytes([
                        bytes[idx + 5],
                        bytes[idx + 6],
                        bytes[idx + 7],
                        bytes[idx + 8],
                    ]);
                    if vector > 0 && vector <= u32::from(u16::MAX) && irq.is_none() {
                        irq = Some(vector as u16);
                    }
                }
                idx += 1;
            }
            _ => idx += 1,
        }
    }
    address.map(|address| (address, irq))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn push_memory32fixed(out: &mut [u8], at: usize, base: u32, len: u32) {
        out[at] = 0x86;
        out[at + 1] = 9;
        out[at + 2] = 0;
        out[at + 3] = 1; // ReadWrite, non-cacheable
        out[at + 4..at + 8].copy_from_slice(&base.to_le_bytes());
        out[at + 8..at + 12].copy_from_slice(&len.to_le_bytes());
    }

    fn push_i2c_serial(out: &mut [u8], at: usize, address: u16) {
        out[at] = 0x8E;
        out[at + 1] = 18;
        out[at + 2] = 0;
        out[at + 3] = 1; // revision
        out[at + 4] = 0; // source index
        out[at + 5] = 1; // I2C
        out[at + 6] = 1;
        out[at + 7] = 0;
        out[at + 8] = 0;
        out[at + 9] = 1;
        out[at + 10] = 6;
        out[at + 11] = 0;
        out[at + 12..at + 16].copy_from_slice(&400_000u32.to_le_bytes());
        out[at + 16..at + 18].copy_from_slice(&address.to_le_bytes());
    }

    #[test]
    fn finds_designware_controller() {
        let mut aml = [0u8; 256];
        aml[16..24].copy_from_slice(b"AMDI0010");
        push_memory32fixed(&mut aml, 64, 0xFEDC_0000, 0x1000);
        assert_eq!(
            find_i2c_controller(&aml),
            Some(I2cController {
                mmio_base: 0xFEDC_0000,
                mmio_len: 0x1000
            })
        );
    }

    #[test]
    fn rejects_misaligned_or_huge_windows() {
        let mut aml = [0u8; 256];
        aml[16..24].copy_from_slice(b"AMDI0010");
        push_memory32fixed(&mut aml, 64, 0xFEDC_0800, 0x1000);
        assert_eq!(find_i2c_controller(&aml), None);

        let mut aml = [0u8; 256];
        aml[16..24].copy_from_slice(b"AMDI0010");
        push_memory32fixed(&mut aml, 64, 0xFEDC_0000, 0x2_0000);
        assert_eq!(find_i2c_controller(&aml), None);
    }

    #[test]
    fn finds_hid_device_address_and_irq() {
        let mut aml = [0u8; 256];
        aml[8..15].copy_from_slice(b"PNP0C50");
        push_i2c_serial(&mut aml, 32, 0x2C);
        aml[64] = 0x89;
        aml[65] = 9;
        aml[66] = 0;
        aml[67] = 0;
        aml[68] = 1;
        aml[69] = 42;
        aml[70] = 0;
        aml[71] = 0;
        aml[72] = 0;
        let Some(device) = find_i2c_hid(&aml) else {
            unreachable!()
        };
        assert_eq!(device.slave_address, 0x2C);
        assert_eq!(device.irq, Some(42));
        assert_eq!(device.hid_code, fnv1a(b"PNP0C50"));
    }

    #[test]
    fn accepts_gsi_above_the_legacy_isa_range() {
        let mut aml = [0u8; 128];
        aml[8..15].copy_from_slice(b"PNP0C50");
        push_i2c_serial(&mut aml, 32, 0x2C);
        aml[64] = 0x89;
        aml[65] = 9;
        aml[66] = 0;
        aml[67] = 0;
        aml[68] = 1;
        aml[69] = 0x2C;
        aml[70] = 0x01;
        aml[71] = 0;
        aml[72] = 0;
        let Some(device) = find_i2c_hid(&aml) else {
            unreachable!()
        };
        assert_eq!(device.irq, Some(300));
    }

    fn push_gpio_int(out: &mut [u8], at: usize, pin: u16, edge: bool, polarity: u16, source: &[u8]) {
        let pin_table = 23usize;
        let source_offset = pin_table + 2;
        let total = source_offset + source.len() + 1;
        out[at] = 0x8C;
        out[at + 1..at + 3].copy_from_slice(&((total - 3) as u16).to_le_bytes());
        out[at + 3] = 1; // revision
        out[at + 4] = 0; // interrupt connection
        let int_flags = u16::from(edge) | (polarity << 1);
        out[at + 7..at + 9].copy_from_slice(&int_flags.to_le_bytes());
        out[at + 14..at + 16].copy_from_slice(&(pin_table as u16).to_le_bytes());
        out[at + 17..at + 19].copy_from_slice(&(source_offset as u16).to_le_bytes());
        out[at + pin_table..at + pin_table + 2].copy_from_slice(&pin.to_le_bytes());
        out[at + source_offset..at + source_offset + source.len()].copy_from_slice(source);
    }

    #[test]
    fn finds_hid_device_gpio_irq() {
        let mut aml = [0u8; 256];
        aml[8..15].copy_from_slice(b"PNP0C50");
        push_i2c_serial(&mut aml, 32, 0x2C);
        push_gpio_int(&mut aml, 64, 0x0017, true, 1, b"\\_SB.GPI0");
        let Some(device) = find_i2c_hid(&aml) else {
            unreachable!()
        };
        assert_eq!(device.irq, None);
        assert_eq!(
            device.gpio_irq,
            Some(GpioIrq {
                controller_code: fnv1a(b"\\_SB.GPI0"),
                pin: 0x17,
                pin_count: 1,
                edge: true,
                polarity: 1,
            })
        );
    }

    #[test]
    fn rejects_malformed_gpio_int() {
        let mut aml = [0u8; 128];
        push_gpio_int(&mut aml, 0, 0x17, true, 1, b"\\_SB.GPI0");
        assert!(find_gpio_int(&aml).is_some());
        aml[14] = 10; // pin table inside the fixed header
        assert_eq!(find_gpio_int(&aml), None);

        let mut aml = [0u8; 128];
        push_gpio_int(&mut aml, 0, 0x17, true, 1, b"\\_SB.GPI0");
        aml[4] = 1; // GpioIo, not an interrupt
        assert_eq!(find_gpio_int(&aml), None);
    }

    #[test]
    fn missing_crs_is_not_a_device() {
        let mut aml = [0u8; 64];
        aml[8..15].copy_from_slice(b"PNP0C50");
        assert_eq!(find_i2c_hid(&aml), None);
    }

    #[test]
    fn bounded_search_ignores_crs_far_away() {
        let mut aml = [0u8; SEARCH_WINDOW + 512];
        aml[8..15].copy_from_slice(b"PNP0C50");
        let far = SEARCH_WINDOW + 64;
        push_i2c_serial(&mut aml, far, 0x2C);
        assert_eq!(find_i2c_hid(&aml), None);
    }
}
