//! Zero-heap, single-pass HID report-descriptor compiler.
//!
//! Real HID touchpads ship a vendor-specific report descriptor: a stream of
//! short items that set global state (`UsagePage`, `ReportSize`,
//! `ReportCount`, `LogicalMin/Max`, `Push`/`Pop`), local usages, and main
//! items (`Input`, `Feature`, `Collection`). A conventional parser builds a
//! collection tree on the heap before it knows which fields matter. This
//! compiler does the opposite: it walks the stream exactly once with a
//! fixed-size state machine and, at every `Input` (`0x81`) or `Feature`
//! (`0xB1`) main item, computes the exact bit offset/length of the fields the
//! touchpad pipeline needs and stores them in a flat [`CompiledReportMap`].
//!
//! Everything lives on the stack or in caller-owned storage:
//!
//! * [`HidGlobalState`] — the current global item state;
//! * `[HidGlobalState; MAX_PUSH_DEPTH]` — `Push`/`Pop` stack (real descriptors
//!   never nest deeper than two levels; four is generous);
//! * `[u32; MAX_LOCAL_USAGES]` — the local usage list for the current main
//!   item;
//! * `[FieldSlot; MAX_FIELDS]` — the compiled bit-slice table.
//!
//! The result is O(1) per report at runtime: [`crate::decode::decode_field`]
//! extracts a field with a shift, a mask and a sign extension — no descriptor
//! parsing, no allocation, no branches on HID tags.
//!
//! # Scope
//!
//! The compiler understands the subset of HID 1.11 that touchpads and
//! Windows Precision Touchpads actually use: variable (non-array) fields,
//! 1–32-bit report sizes, report IDs `0..=7`, and per-contact field groups
//! ordered with `Tip Switch` first (the layout Microsoft's precision
//! touchpad sample descriptors use). Delimiter items and long items are
//! skipped so an exotic descriptor degrades to "field not found" instead of
//! failing the whole device.

/// Maximum number of compiled fields kept in one [`CompiledReportMap`].
pub const MAX_FIELDS: usize = 32;
/// Maximum `Push` nesting depth.
pub const MAX_PUSH_DEPTH: usize = 4;
/// Maximum local usages tracked for one main item.
pub const MAX_LOCAL_USAGES: usize = 16;
/// Number of report IDs the compiler tracks (IDs `0..=7`).
pub const MAX_REPORT_IDS: usize = 8;
/// Maximum number of per-contact field groups (five-finger precision pads).
pub const MAX_CONTACTS: usize = 5;
/// Hard cap on the bits a single report may consume (DoS bound).
pub const MAX_REPORT_BITS: u32 = 4096;

/// Kind of field the touch pipeline cares about.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u8)]
pub enum FieldKind {
    /// Generic Desktop `X` (`0x01/0x30`).
    X = 1,
    /// Generic Desktop `Y` (`0x01/0x31`).
    Y = 2,
    /// Digitizer `Tip Switch` (`0x0D/0x42`).
    TipSwitch = 3,
    /// Digitizer `Contact Identifier` (`0x0D/0x51`).
    ContactId = 4,
    /// Digitizer `Contact Count` (`0x0D/0x54`).
    ContactCount = 5,
    /// Button page `Button 1` (`0x09/0x01`).
    Button1 = 6,
    /// Button page `Button 2` (`0x09/0x02`).
    Button2 = 7,
    /// Button page `Button 3` (`0x09/0x03`).
    Button3 = 8,
    /// Digitizer `Input Mode` feature (`0x0D/0x52`).
    InputMode = 9,
    /// Digitizer `Scan Time` (`0x0D/0x56`).
    ScanTime = 10,
    /// Digitizer `Width` (`0x0D/0x48`).
    Width = 11,
    /// Digitizer `Height` (`0x0D/0x49`).
    Height = 12,
}

impl FieldKind {
    /// Decode a wire discriminant (used by fixed-size ABI mirrors).
    pub const fn from_u8(raw: u8) -> Option<Self> {
        Some(match raw {
            1 => Self::X,
            2 => Self::Y,
            3 => Self::TipSwitch,
            4 => Self::ContactId,
            5 => Self::ContactCount,
            6 => Self::Button1,
            7 => Self::Button2,
            8 => Self::Button3,
            9 => Self::InputMode,
            10 => Self::ScanTime,
            11 => Self::Width,
            12 => Self::Height,
            _ => return None,
        })
    }

    /// `(usage_page, usage_id)` this field is matched against.
    pub const fn target(self) -> (u16, u16) {
        match self {
            Self::X => (0x01, 0x30),
            Self::Y => (0x01, 0x31),
            Self::TipSwitch => (0x0D, 0x42),
            Self::ContactId => (0x0D, 0x51),
            Self::ContactCount => (0x0D, 0x54),
            Self::Button1 => (0x09, 0x01),
            Self::Button2 => (0x09, 0x02),
            Self::Button3 => (0x09, 0x03),
            Self::InputMode => (0x0D, 0x52),
            Self::ScanTime => (0x0D, 0x56),
            Self::Width => (0x0D, 0x48),
            Self::Height => (0x0D, 0x49),
        }
    }
}

/// Map one full usage (`page << 16 | id`) to the field kind we compile.
pub const fn field_kind_for_usage(usage: u32) -> Option<FieldKind> {
    let page = (usage >> 16) as u16;
    let id = (usage & 0xFFFF) as u16;
    Some(match (page, id) {
        (0x01, 0x30) => FieldKind::X,
        (0x01, 0x31) => FieldKind::Y,
        (0x0D, 0x42) => FieldKind::TipSwitch,
        (0x0D, 0x51) => FieldKind::ContactId,
        (0x0D, 0x54) => FieldKind::ContactCount,
        (0x09, 0x01) => FieldKind::Button1,
        (0x09, 0x02) => FieldKind::Button2,
        (0x09, 0x03) => FieldKind::Button3,
        (0x0D, 0x52) => FieldKind::InputMode,
        (0x0D, 0x56) => FieldKind::ScanTime,
        (0x0D, 0x48) => FieldKind::Width,
        (0x0D, 0x49) => FieldKind::Height,
        _ => return None,
    })
}

/// Current global item state of the descriptor compiler.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct HidGlobalState {
    /// Current usage page applied to short (1/2-byte) local usages.
    pub usage_page: u16,
    /// Logical minimum of the next field.
    pub logical_min: i32,
    /// Logical maximum of the next field.
    pub logical_max: i32,
    /// Physical minimum (informational).
    pub physical_min: i32,
    /// Physical maximum (informational).
    pub physical_max: i32,
    /// Unit exponent (informational).
    pub unit_exponent: u8,
    /// Unit (informational).
    pub unit: u16,
    /// Report size in bits (`1..=32`).
    pub report_size: u16,
    /// Report count (number of fields in the next main item).
    pub report_count: u16,
    /// Active report ID (`0` = no report ID prefix).
    pub report_id: u8,
}

impl HidGlobalState {
    /// Neutral state at the start of a descriptor.
    pub const fn new() -> Self {
        Self {
            usage_page: 0,
            logical_min: 0,
            logical_max: 0,
            physical_min: 0,
            physical_max: 0,
            unit_exponent: 0,
            unit: 0,
            report_size: 0,
            report_count: 0,
            report_id: 0,
        }
    }
}

impl Default for HidGlobalState {
    fn default() -> Self {
        Self::new()
    }
}

/// One compiled bit slice: where a field lives and how to interpret it.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(C)]
pub struct FieldSlot {
    /// [`FieldKind`] discriminant.
    pub kind: u8,
    /// Report ID this field belongs to (`0` = unprefixed report).
    pub report_id: u8,
    /// Per-contact group index (0 for the first finger / non-contact fields).
    pub contact_index: u8,
    /// Bit offset inside the report payload, excluding any report ID byte.
    pub bit_offset: u16,
    /// Field width in bits (`1..=32`).
    pub bit_len: u8,
    /// [`field_flags`] bits.
    pub flags: u8,
    /// Logical minimum (negative values mean the field is signed).
    pub logical_min: i32,
    /// Logical maximum.
    pub logical_max: i32,
}

impl FieldSlot {
    const fn empty() -> Self {
        Self {
            kind: 0,
            report_id: 0,
            contact_index: 0,
            bit_offset: 0,
            bit_len: 0,
            flags: 0,
            logical_min: 0,
            logical_max: 0,
        }
    }

    /// Field kind, if the slot is populated.
    pub fn kind(&self) -> Option<FieldKind> {
        FieldKind::from_u8(self.kind)
    }

    /// True when the value must be sign-extended.
    pub const fn is_signed(&self) -> bool {
        self.flags & field_flags::SIGNED != 0
    }

    /// True when the field is an array index rather than a variable value.
    pub const fn is_array(&self) -> bool {
        self.flags & field_flags::ARRAY != 0
    }
}

/// [`FieldSlot::flags`] bits.
pub mod field_flags {
    /// The field is signed (`logical_min < 0`).
    pub const SIGNED: u8 = 1 << 0;
    /// The main item declared an array field (no variable bit).
    pub const ARRAY: u8 = 1 << 1;
}

/// Errors returned while compiling a report descriptor.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DescriptorError {
    /// The item header promised more bytes than the descriptor holds.
    Truncated,
    /// More than [`MAX_FIELDS`] relevant fields were found.
    TooManyFields,
    /// `Push` nested deeper than [`MAX_PUSH_DEPTH`].
    PushOverflow,
    /// A field exceeded [`MAX_REPORT_BITS`] or a report ID exceeded
    /// [`MAX_REPORT_IDS`].
    ReportTooLarge,
    /// A main item declared a report size of zero or more than 32 bits.
    BadReportSize,
}

impl DescriptorError {
    /// Static diagnostic name.
    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::Truncated => "truncated HID item",
            Self::TooManyFields => "too many compiled HID fields",
            Self::PushOverflow => "HID Push nesting too deep",
            Self::ReportTooLarge => "HID report exceeds compiler bounds",
            Self::BadReportSize => "invalid HID report size",
        }
    }
}

/// Flat compiled view of one report descriptor.
#[derive(Clone, Copy)]
pub struct CompiledReportMap {
    slots: [FieldSlot; MAX_FIELDS],
    count: usize,
    input_bits: [u32; MAX_REPORT_IDS],
    feature_bits: [u32; MAX_REPORT_IDS],
    input_report_id: u8,
    input_mode_max: u8,
    has_input_mode: bool,
    contact_count: u8,
}

impl CompiledReportMap {
    const fn empty() -> Self {
        Self {
            slots: [FieldSlot::empty(); MAX_FIELDS],
            count: 0,
            input_bits: [0; MAX_REPORT_IDS],
            feature_bits: [0; MAX_REPORT_IDS],
            input_report_id: 0,
            input_mode_max: 0,
            has_input_mode: false,
            contact_count: 0,
        }
    }

    /// Number of compiled fields.
    pub const fn len(&self) -> usize {
        self.count
    }

    /// True when the map holds no fields.
    pub const fn is_empty(&self) -> bool {
        self.count == 0
    }

    /// Iterate the compiled fields.
    pub fn slots(&self) -> &[FieldSlot] {
        &self.slots[..self.count]
    }

    /// First slot of `kind` (contact 0).
    pub fn field(&self, kind: FieldKind) -> Option<&FieldSlot> {
        self.field_at(kind, 0)
    }

    /// Slot of `kind` for `contact_index`.
    pub fn field_at(&self, kind: FieldKind, contact_index: u8) -> Option<&FieldSlot> {
        let mut idx = 0usize;
        while idx < self.count {
            let slot = &self.slots[idx];
            if slot.kind == kind as u8 && slot.contact_index == contact_index {
                return Some(slot);
            }
            idx += 1;
        }
        None
    }

    /// Total input-report bits for `report_id`.
    pub fn input_report_bits(&self, report_id: u8) -> Option<u32> {
        self.input_bits.get(usize::from(report_id)).copied()
    }

    /// Total feature-report bits for `report_id`.
    pub fn feature_report_bits(&self, report_id: u8) -> Option<u32> {
        self.feature_bits.get(usize::from(report_id)).copied()
    }

    /// Report ID used by the input reports that carry the touch fields.
    pub const fn input_report_id(&self) -> u8 {
        self.input_report_id
    }

    /// Number of distinct contact groups the descriptor declared.
    pub const fn contact_count(&self) -> u8 {
        self.contact_count
    }

    /// True when the descriptor exposes an `Input Mode` feature report.
    pub const fn has_input_mode(&self) -> bool {
        self.has_input_mode
    }

    /// Highest `Input Mode` value the firmware declared.
    pub const fn input_mode_max(&self) -> u8 {
        self.input_mode_max
    }

    /// True when the descriptor can be switched to Windows Precision
    /// Touchpad mode (`Input Mode` logical maximum `>= 3`).
    pub const fn supports_precision_mode(&self) -> bool {
        self.has_input_mode && self.input_mode_max >= 3
    }

    /// True when the map carries usable X/Y/tip fields.
    pub fn is_touchpad(&self) -> bool {
        self.field(FieldKind::X).is_some()
            && self.field(FieldKind::Y).is_some()
            && self.field(FieldKind::TipSwitch).is_some()
    }
}

/// Streaming single-pass compiler over `bytes`.
///
/// The returned map is owned by the caller (no allocation), and is cheap to
/// copy so the driver can keep it in `.bss` next to its device state.
pub fn compile_report_descriptor(bytes: &[u8]) -> Result<CompiledReportMap, DescriptorError> {
    let mut map = CompiledReportMap::empty();
    let mut globals = HidGlobalState::new();
    let mut stack = [HidGlobalState::new(); MAX_PUSH_DEPTH];
    let mut stack_len = 0usize;
    let mut locals = [0u32; MAX_LOCAL_USAGES];
    let mut local_count = 0usize;
    let mut usage_min: Option<u32> = None;
    let mut last_usage: Option<u32> = None;
    let mut contact_index = 0u8;
    let mut first_input_report_id: Option<u8> = None;

    let mut offset = 0usize;
    while offset < bytes.len() {
        let prefix = bytes[offset];
        offset += 1;
        if prefix == 0xFE {
            // Long item: size byte, tag byte, payload. Nothing standard uses
            // them; skip rather than fail the whole device.
            if offset + 2 > bytes.len() {
                return Err(DescriptorError::Truncated);
            }
            let size = usize::from(bytes[offset]);
            offset += 2;
            if offset + size > bytes.len() {
                return Err(DescriptorError::Truncated);
            }
            offset += size;
            continue;
        }

        let size = match prefix & 0x03 {
            0 => 0usize,
            1 => 1,
            2 => 2,
            _ => 4,
        };
        if offset + size > bytes.len() {
            return Err(DescriptorError::Truncated);
        }
        let data = &bytes[offset..offset + size];
        offset += size;
        let item_type = (prefix >> 2) & 0x03;
        let tag = prefix >> 4;

        match item_type {
            // Main items.
            0 => match tag {
                // Input (0x8) and Feature (0xB).
                0x8 | 0xB => {
                    let flags = data.first().copied().unwrap_or(0);
                    let is_input = tag == 0x8;
                    let constant = flags & 0x01 != 0;
                    let variable = flags & 0x02 != 0;
                    let array = !variable;
                    let report_size = globals.report_size;
                    let report_count = globals.report_count;
                    let total_bits = u32::from(report_size) * u32::from(report_count);
                    let report_id = globals.report_id;

                    if report_size > 32 {
                        return Err(DescriptorError::BadReportSize);
                    }
                    if report_size == 0 && report_count > 0 && !constant {
                        return Err(DescriptorError::BadReportSize);
                    }
                    // Report IDs the driver never decodes (>= 8) are skipped
                    // without touching the compiled table: their bit counters
                    // are irrelevant because no field of ours lives there.
                    if usize::from(report_id) >= MAX_REPORT_IDS {
                        local_count = 0;
                        usage_min = None;
                        last_usage = None;
                        continue;
                    }

                    let base = if is_input {
                        map.input_bits[usize::from(report_id)]
                    } else {
                        map.feature_bits[usize::from(report_id)]
                    };
                    let end = base
                        .checked_add(total_bits)
                        .ok_or(DescriptorError::ReportTooLarge)?;
                    if end > MAX_REPORT_BITS {
                        return Err(DescriptorError::ReportTooLarge);
                    }

                    let mut index = 0u32;
                    while index < u32::from(report_count) {
                        let usage = locals
                            .get(index as usize)
                            .copied()
                            .or(last_usage)
                            .or_else(|| usage_min.map(|min| min.saturating_add(index)));
                        // Constant padding and array fields carry no
                        // variable value: they advance the bit cursor but
                        // must not consume usages or contact groups.
                        if !constant && !array && report_size > 0 {
                            if let Some(usage) = usage {
                                if let Some(kind) = field_kind_for_usage(usage) {
                                    if kind == FieldKind::TipSwitch {
                                        contact_index =
                                            contact_index.saturating_add(1).min(MAX_CONTACTS as u8);
                                    }
                                    let contact = if is_contact_field(kind) {
                                        contact_index.saturating_sub(1)
                                    } else {
                                        0
                                    };
                                    push_slot(
                                        &mut map,
                                        FieldSlot {
                                            kind: kind as u8,
                                            report_id,
                                            contact_index: contact,
                                            bit_offset: u16::try_from(
                                                base + index * u32::from(report_size),
                                            )
                                            .unwrap_or(u16::MAX),
                                            bit_len: report_size as u8,
                                            flags: if globals.logical_min < 0 {
                                                field_flags::SIGNED
                                            } else {
                                                0
                                            },
                                            logical_min: globals.logical_min,
                                            logical_max: globals.logical_max,
                                        },
                                    )?;
                                    if kind == FieldKind::InputMode {
                                        map.has_input_mode = true;
                                        map.input_mode_max =
                                            globals.logical_max.clamp(0, 255) as u8;
                                    }
                                    if is_input
                                        && matches!(
                                            kind,
                                            FieldKind::X
                                                | FieldKind::Y
                                                | FieldKind::TipSwitch
                                        )
                                    {
                                        first_input_report_id.get_or_insert(report_id);
                                    }
                                }
                            }
                        }
                        index += 1;
                    }

                    if is_input {
                        map.input_bits[usize::from(report_id)] = end;
                    } else {
                        map.feature_bits[usize::from(report_id)] = end;
                    }
                    if is_input {
                        map.contact_count = contact_index.min(MAX_CONTACTS as u8);
                    }
                    // Locals apply to a single main item.
                    local_count = 0;
                    usage_min = None;
                    last_usage = None;
                }
                // Output (0x9), Collection (0xA), End Collection (0xC):
                // no field tracking needed.
                0x9 | 0xA | 0xC => {
                    local_count = 0;
                    usage_min = None;
                    last_usage = None;
                }
                _ => {}
            },
            // Global items.
            1 => match tag {
                0x0 => globals.usage_page = data_u32(data) as u16,
                0x1 => globals.logical_min = signed_value(data, true),
                0x2 => globals.logical_max = signed_value(data, false),
                0x3 => globals.physical_min = signed_value(data, true),
                0x4 => globals.physical_max = signed_value(data, false),
                0x5 => globals.unit_exponent = data.first().copied().unwrap_or(0),
                0x6 => globals.unit = data_u32(data) as u16,
                0x7 => globals.report_size = data_u32(data).min(u16::MAX as u32) as u16,
                0x8 => globals.report_id = data.first().copied().unwrap_or(0),
                0x9 => globals.report_count = data_u32(data).min(u16::MAX as u32) as u16,
                0xA => {
                    if stack_len >= MAX_PUSH_DEPTH {
                        return Err(DescriptorError::PushOverflow);
                    }
                    stack[stack_len] = globals;
                    stack_len += 1;
                }
                0xB => {
                    if stack_len > 0 {
                        stack_len -= 1;
                        globals = stack[stack_len];
                    }
                }
                _ => {}
            },
            // Local items.
            2 => match tag {
                0x0 => {
                    let usage = local_usage(data, size, globals.usage_page);
                    if local_count < MAX_LOCAL_USAGES {
                        locals[local_count] = usage;
                        local_count += 1;
                    }
                    last_usage = Some(usage);
                }
                0x1 => usage_min = Some(local_usage(data, size, globals.usage_page)),
                // Usage Maximum is not needed: usages are enumerated by
                // `Usage Minimum + index` inside the main-item loop.
                _ => {}
            },
            _ => {}
        }
    }

    if let Some(id) = first_input_report_id {
        map.input_report_id = id;
    }
    Ok(map)
}

/// True for fields that belong to one contact group (per-finger layout).
const fn is_contact_field(kind: FieldKind) -> bool {
    matches!(
        kind,
        FieldKind::X
            | FieldKind::Y
            | FieldKind::TipSwitch
            | FieldKind::ContactId
            | FieldKind::Width
            | FieldKind::Height
    )
}

fn local_usage(data: &[u8], size: usize, page: u16) -> u32 {
    let raw = data_u32(data);
    if size == 4 {
        raw
    } else {
        (u32::from(page) << 16) | raw
    }
}

fn push_slot(map: &mut CompiledReportMap, slot: FieldSlot) -> Result<(), DescriptorError> {
    if map.count >= MAX_FIELDS {
        return Err(DescriptorError::TooManyFields);
    }
    map.slots[map.count] = slot;
    map.count += 1;
    Ok(())
}

fn data_u32(data: &[u8]) -> u32 {
    let mut value = 0u32;
    let mut idx = 0usize;
    while idx < data.len() && idx < 4 {
        value |= u32::from(data[idx]) << (idx * 8);
        idx += 1;
    }
    value
}

/// Sign-extend a descriptor logical-min/max item. ACPI/HID encodes logical
/// minima as signed values and maxima as unsigned-in-width; both use the
/// same one's-complement style sign bit at the top of the item width.
fn signed_value(data: &[u8], always_signed: bool) -> i32 {
    let raw = data_u32(data);
    let bits = match data.len() {
        1 => 8,
        2 => 16,
        4 => 32,
        _ => return 0,
    };
    if always_signed && bits < 32 && raw & (1 << (bits - 1)) != 0 {
        (raw as i32) - (1i32 << bits)
    } else {
        raw as i32
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Minimal single-finger digitizer: tip, X, Y.
    const SIMPLE_TOUCHPAD: &[u8] = &[
        0x05, 0x0D, // Usage Page (Digitizers)
        0x09, 0x05, // Usage (Touch Pad)
        0xA1, 0x01, // Collection (Application)
        0x09, 0x42, //   Usage (Tip Switch)
        0x15, 0x00, //   Logical Minimum (0)
        0x25, 0x01, //   Logical Maximum (1)
        0x75, 0x01, //   Report Size (1)
        0x95, 0x01, //   Report Count (1)
        0x81, 0x02, //   Input (Data,Var,Abs)
        0x95, 0x07, //   Report Count (7) padding
        0x81, 0x03, //   Input (Const)
        0x05, 0x01, //   Usage Page (Generic Desktop)
        0x09, 0x30, //   Usage (X)
        0x09, 0x31, //   Usage (Y)
        0x16, 0x00, 0x00, // Logical Minimum (0)
        0x26, 0xFF, 0x0F, // Logical Maximum (4095)
        0x75, 0x0C, //   Report Size (12)
        0x95, 0x02, //   Report Count (2)
        0x81, 0x02, //   Input (Data,Var,Abs)
        0xC0, // End Collection
    ];

    #[test]
    fn compiles_simple_touchpad_offsets() {
        let Ok(map) = compile_report_descriptor(SIMPLE_TOUCHPAD) else {
            unreachable!()
        };
        assert!(map.is_touchpad());
        let Some(tip) = map.field(FieldKind::TipSwitch) else {
            unreachable!()
        };
        assert_eq!(tip.bit_offset, 0);
        assert_eq!(tip.bit_len, 1);
        let Some(x) = map.field(FieldKind::X) else {
            unreachable!()
        };
        // 8 bits of tip+padding, then X.
        assert_eq!(x.bit_offset, 8);
        assert_eq!(x.bit_len, 12);
        let Some(y) = map.field(FieldKind::Y) else {
            unreachable!()
        };
        assert_eq!(y.bit_offset, 20);
        assert_eq!(map.input_report_bits(0), Some(32));
        assert_eq!(map.input_report_id(), 0);
        assert!(!map.supports_precision_mode());
    }

    #[test]
    fn signed_logical_minimum_marks_field_signed() {
        const DESCRIPTOR: &[u8] = &[
            0x05, 0x01, 0x09, 0x30, 0x15, 0x80, 0x25, 0x7F, 0x75, 0x08, 0x95, 0x01, 0x81, 0x02,
        ];
        let Ok(map) = compile_report_descriptor(DESCRIPTOR) else {
            unreachable!()
        };
        let Some(x) = map.field(FieldKind::X) else {
            unreachable!()
        };
        assert!(x.is_signed());
        assert_eq!(x.logical_min, -128);
        assert_eq!(x.logical_max, 127);
    }

    #[test]
    fn push_pop_restores_global_state() {
        const DESCRIPTOR: &[u8] = &[
            0x05, 0x01, // Usage Page (Generic Desktop)
            0x75, 0x08, // Report Size (8)
            0x95, 0x01, // Report Count (1)
            0xA4, // Push
            0x05, 0x0D, // Usage Page (Digitizer)
            0x75, 0x04, // Report Size (4)
            0xB4, // Pop
            0x09, 0x30, // Usage (X)
            0x81, 0x02, // Input -> 8-bit X on page 0x01
        ];
        let Ok(map) = compile_report_descriptor(DESCRIPTOR) else {
            unreachable!()
        };
        let Some(x) = map.field(FieldKind::X) else {
            unreachable!()
        };
        assert_eq!(x.bit_len, 8);
    }

    #[test]
    fn report_id_separates_input_and_feature_bit_counters() {
        const DESCRIPTOR: &[u8] = &[
            0x05, 0x0D, 0x09, 0x05, 0xA1, 0x01, 0x85, 0x01, // Report ID 1
            0x09, 0x42, 0x15, 0x00, 0x25, 0x01, 0x75, 0x01, 0x95, 0x01, 0x81, 0x02, // tip
            0x95, 0x07, 0x81, 0x03, // padding
            0x05, 0x01, 0x09, 0x30, 0x09, 0x31, 0x26, 0xFF, 0x0F, 0x75, 0x0C, 0x95, 0x02,
            0x81, 0x02, // x/y
            0x85, 0x03, // Report ID 3 (feature)
            0x05, 0x0D, 0x09, 0x52, 0x15, 0x00, 0x25, 0x03, 0x75, 0x08, 0x95, 0x01, 0xB1,
            0x02, // input mode
            0xC0,
        ];
        let Ok(map) = compile_report_descriptor(DESCRIPTOR) else {
            unreachable!()
        };
        assert_eq!(map.input_report_id(), 1);
        assert_eq!(map.input_report_bits(1), Some(32));
        assert_eq!(map.feature_report_bits(3), Some(8));
        assert!(map.supports_precision_mode());
        let Some(mode) = map.field(FieldKind::InputMode) else {
            unreachable!()
        };
        assert_eq!(mode.report_id, 3);
        assert_eq!(mode.logical_max, 3);
    }

    #[test]
    fn truncated_item_is_rejected() {
        assert_eq!(
            compile_report_descriptor(&[0x05]),
            Err(DescriptorError::Truncated)
        );
    }
}
