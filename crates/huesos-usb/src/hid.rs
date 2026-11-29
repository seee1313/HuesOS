//! USB HID Boot Keyboard & Boot Mouse state machines producing HuesOS input packets.

/// HuesOS terminal/game special key code: Up Arrow (`0x80`).
pub const KEY_ARROW_UP: u8 = 0x80;
/// HuesOS terminal/game special key code: Down Arrow (`0x81`).
pub const KEY_ARROW_DOWN: u8 = 0x81;
/// HuesOS terminal/game special key code: Left Arrow (`0x82`).
pub const KEY_ARROW_LEFT: u8 = 0x82;
/// HuesOS terminal/game special key code: Right Arrow (`0x83`).
pub const KEY_ARROW_RIGHT: u8 = 0x83;
/// HuesOS terminal/game special key code: Home (`0x84`).
pub const KEY_HOME: u8 = 0x84;
/// HuesOS terminal/game special key code: End (`0x85`).
pub const KEY_END: u8 = 0x85;
/// HuesOS terminal/game special key code: Delete (`0x86`).
pub const KEY_DELETE: u8 = 0x86;
/// HuesOS terminal/game special key code: Page Up (`0x87`).
pub const KEY_PAGE_UP: u8 = 0x87;
/// HuesOS terminal/game special key code: Page Down (`0x88`).
pub const KEY_PAGE_DOWN: u8 = 0x88;

// Boot Keyboard modifier bitmask (`report[0]`).
const MOD_LCTRL: u8 = 1 << 0;
const MOD_LSHIFT: u8 = 1 << 1;
const MOD_RCTRL: u8 = 1 << 4;
const MOD_RSHIFT: u8 = 1 << 5;

/// Maximum key press/release transitions emitted by one 8-byte HID Boot Keyboard report.
pub const MAX_HID_KEY_EVENTS: usize = 12;

/// Normalized HuesOS key event (`[b'k', pressed as u8, key]` on wire).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct HidKeyEvent {
    /// Logical ASCII or `KEY_*` navigation byte.
    pub key: u8,
    /// `true` on key-down, `false` on key-up.
    pub pressed: bool,
}

impl HidKeyEvent {
    /// Encode into the 3-byte HuesOS `keyboard-client` wire message.
    pub const fn to_wire(self) -> [u8; 3] {
        [b'k', self.pressed as u8, self.key]
    }
}

/// Stateful USB HID Boot Keyboard (`8`-byte report) decoder.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct HidBootKeyboard {
    prev_keys: [u8; 6],
    prev_pressed_wire: [u8; 6],
    caps_lock: bool,
}

impl Default for HidBootKeyboard {
    fn default() -> Self {
        Self::new()
    }
}

impl HidBootKeyboard {
    /// Create an idle Boot Keyboard decoder.
    pub const fn new() -> Self {
        Self {
            prev_keys: [0; 6],
            prev_pressed_wire: [0; 6],
            caps_lock: false,
        }
    }

    /// Feed one 8-byte Boot Keyboard report (`[mods, reserved, k0..k5]`), writing
    /// resulting key-up and key-down transitions into `out` and returning count.
    pub fn feed_report(
        &mut self,
        report: &[u8],
        out: &mut [HidKeyEvent; MAX_HID_KEY_EVENTS],
    ) -> usize {
        if report.len() < 8 {
            return 0;
        }
        let mods = report[0];
        let keys = [
            report[2], report[3], report[4], report[5], report[6], report[7],
        ];
        // HID ErrorRollOver (`0x01` in any slot) indicates phantom state — ignore frame.
        let mut idx = 0usize;
        while idx < 6 {
            if keys[idx] == 0x01 {
                return 0;
            }
            idx += 1;
        }

        let shift = (mods & (MOD_LSHIFT | MOD_RSHIFT)) != 0;
        let ctrl = (mods & (MOD_LCTRL | MOD_RCTRL)) != 0;
        let mut count = 0usize;

        // 1. Emit releases for usages that were held in `prev_keys` and are now absent.
        let mut p = 0usize;
        while p < 6 {
            let old_usage = self.prev_keys[p];
            if old_usage != 0 && !contains_usage(&keys, old_usage) {
                let wire = self.prev_pressed_wire[p];
                if wire != 0 && count < MAX_HID_KEY_EVENTS {
                    out[count] = HidKeyEvent {
                        key: wire,
                        pressed: false,
                    };
                    count += 1;
                }
            }
            p += 1;
        }

        // 2. Build next active state & emit presses for newly appeared usages.
        let mut next_wire = [0u8; 6];
        let mut k = 0usize;
        while k < 6 {
            let usage = keys[k];
            if usage != 0 {
                if let Some(prev_slot) = find_usage(&self.prev_keys, usage) {
                    next_wire[k] = self.prev_pressed_wire[prev_slot];
                } else if usage == 0x39 {
                    // Caps Lock (`0x39`) toggles state without emitting a printable byte.
                    self.caps_lock = !self.caps_lock;
                } else if let Some(mapped) = translate_hid_usage(usage, shift, ctrl, self.caps_lock)
                {
                    next_wire[k] = mapped;
                    if count < MAX_HID_KEY_EVENTS {
                        out[count] = HidKeyEvent {
                            key: mapped,
                            pressed: true,
                        };
                        count += 1;
                    }
                }
            }
            k += 1;
        }

        self.prev_keys = keys;
        self.prev_pressed_wire = next_wire;
        count
    }
}

const fn contains_usage(arr: &[u8; 6], usage: u8) -> bool {
    find_usage(arr, usage).is_some()
}

const fn find_usage(arr: &[u8; 6], usage: u8) -> Option<usize> {
    let mut i = 0usize;
    while i < 6 {
        if arr[i] == usage {
            return Some(i);
        }
        i += 1;
    }
    None
}

/// Translate USB HID Keyboard/Keypad Page (`0x07`) usage ID into HuesOS wire byte.
pub const fn translate_hid_usage(
    usage: u8,
    shift: bool,
    ctrl: bool,
    caps_lock: bool,
) -> Option<u8> {
    if usage >= 0x04 && usage <= 0x1D {
        let base_lower = b'a' + (usage - 0x04);
        if ctrl {
            return Some((base_lower - b'a') + 1);
        }
        let upper = shift ^ caps_lock;
        return Some(if upper { base_lower - 32 } else { base_lower });
    }
    let ch = match (usage, shift) {
        (0x1E, false) => b'1',
        (0x1E, true) => b'!',
        (0x1F, false) => b'2',
        (0x1F, true) => b'@',
        (0x20, false) => b'3',
        (0x20, true) => b'#',
        (0x21, false) => b'4',
        (0x21, true) => b'$',
        (0x22, false) => b'5',
        (0x22, true) => b'%',
        (0x23, false) => b'6',
        (0x23, true) => b'^',
        (0x24, false) => b'7',
        (0x24, true) => b'&',
        (0x25, false) => b'8',
        (0x25, true) => b'*',
        (0x26, false) => b'9',
        (0x26, true) => b'(',
        (0x27, false) => b'0',
        (0x27, true) => b')',
        (0x28, _) | (0x58, _) => b'\n',
        (0x29, _) => 0x1B,
        (0x2A, _) => 0x08,
        (0x2B, _) => b'\t',
        (0x2C, _) => b' ',
        (0x2D, false) | (0x56, _) => b'-',
        (0x2D, true) => b'_',
        (0x2E, false) => b'=',
        (0x2E, true) => b'+',
        (0x2F, false) => b'[',
        (0x2F, true) => b'{',
        (0x30, false) => b']',
        (0x30, true) => b'}',
        (0x31, false) => b'\\',
        (0x31, true) => b'|',
        (0x33, false) => b';',
        (0x33, true) => b':',
        (0x34, false) => b'\'',
        (0x34, true) => b'"',
        (0x35, false) => b'`',
        (0x35, true) => b'~',
        (0x36, false) => b',',
        (0x36, true) => b'<',
        (0x37, false) | (0x63, _) => b'.',
        (0x37, true) => b'>',
        (0x38, false) | (0x54, _) => b'/',
        (0x38, true) => b'?',
        (0x55, _) => b'*',
        (0x57, _) => b'+',
        (0x4A, _) => KEY_HOME,
        (0x4B, _) => KEY_PAGE_UP,
        (0x4C, _) => KEY_DELETE,
        (0x4D, _) => KEY_END,
        (0x4E, _) => KEY_PAGE_DOWN,
        (0x4F, _) => KEY_ARROW_RIGHT,
        (0x50, _) => KEY_ARROW_LEFT,
        (0x51, _) => KEY_ARROW_DOWN,
        (0x52, _) => KEY_ARROW_UP,
        _ => return None,
    };
    Some(ch)
}

/// Decoded USB HID Boot Mouse packet (`[b'm', buttons, dx, dy, wheel]` on wire).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct HidMouseEvent {
    /// Button bitmask (`bit 0` = Left, `bit 1` = Right, `bit 2` = Middle).
    pub buttons: u8,
    /// Relative X motion.
    pub dx: i8,
    /// Relative Y motion.
    pub dy: i8,
    /// Optional wheel motion (`0` for 3-byte reports).
    pub wheel: i8,
}

impl HidMouseEvent {
    /// Decode a 3-byte or 4+-byte USB HID Boot Mouse report.
    pub const fn decode(report: &[u8]) -> Option<Self> {
        if report.len() < 3 {
            return None;
        }
        let wheel = if report.len() >= 4 {
            report[3] as i8
        } else {
            0
        };
        Some(Self {
            buttons: report[0] & 0x07,
            dx: report[1] as i8,
            dy: report[2] as i8,
            wheel,
        })
    }

    /// Encode into 5-byte `mouse-client` wire message.
    pub const fn to_wire(self) -> [u8; 5] {
        [
            b'm',
            self.buttons,
            self.dx as u8,
            self.dy as u8,
            self.wheel as u8,
        ]
    }
}

// ============================================================================
// USB HID 1.11 Report Descriptor (`0x22`) Parser & Universal Mouse Decoder
// ============================================================================

/// Maximum distinct Report IDs carrying pointer/mouse axes per HID interface.
const MAX_MOUSE_REPORT_FORMATS: usize = 6;
/// Maximum distinct Report IDs tracked for bit-offset accounting per HID interface.
const MAX_TRACKED_REPORT_IDS: usize = 16;

/// Bit-level location and scaling descriptor for one HID axis (`X`, `Y`, `Wheel`).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct HidAxisSpec {
    /// Bit offset from start of report payload (after the optional 8-bit `Report ID`).
    pub bit_offset: u16,
    /// Width in bits (`1..=32`).
    pub bit_size: u8,
    /// `true` if `Input` item declared `Relative` (`bit 2 = 1`), `false` for `Absolute`.
    pub is_relative: bool,
    /// `true` if values are two's-complement signed (`logical_min < 0` or `is_relative`).
    pub is_signed: bool,
    /// `Logical Minimum` declared in descriptor.
    pub logical_min: i32,
    /// `Logical Maximum` declared in descriptor.
    pub logical_max: i32,
}

/// Bit-exact layout of a single HID mouse/pointer/touchpad Input report.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct HidMouseReportFormat {
    /// `0` when the interface does not emit `Report ID` prefixes; `1..=255` otherwise.
    pub report_id: u8,
    /// Minimum payload bits required after the optional `Report ID` byte to read `X` & `Y`.
    pub min_payload_bits: u16,
    /// Bit offsets for Buttons 1..=3 (`Left`, `Right`, `Middle`).
    pub button_bits: [Option<u16>; 3],
    /// Optional `Array`-encoded button field `(bit_offset, bit_size, count)`.
    pub button_array: Option<(u16, u8, u8)>,
    /// Optional `Digitizer -> Tip Switch` (`0x0D / 0x42`) bit for touchpads/tablets.
    pub tip_switch_bit: Option<u16>,
    /// Horizontal axis (`Generic Desktop -> X`, `0x01 / 0x30`).
    pub x: Option<HidAxisSpec>,
    /// Vertical axis (`Generic Desktop -> Y`, `0x01 / 0x31`).
    pub y: Option<HidAxisSpec>,
    /// Scroll wheel (`Generic Desktop -> Wheel`, `0x01 / 0x38`).
    pub wheel: Option<HidAxisSpec>,
}

impl HidMouseReportFormat {
    const EMPTY: Self = Self {
        report_id: 0,
        min_payload_bits: 0,
        button_bits: [None; 3],
        button_array: None,
        tip_switch_bit: None,
        x: None,
        y: None,
        wheel: None,
    };
}

/// Zero-heap stateful decoder supporting both HID Report Protocol (`0x22` parsed:
/// optional `Report ID`, 8/12/16/32-bit packed relative axes, and absolute tablet/touchpad
/// conversion) and classic 3/4-byte Boot Protocol fallback.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct HidMouseDecoder {
    uses_report_protocol: bool,
    uses_report_ids: bool,
    format_count: u8,
    formats: [HidMouseReportFormat; MAX_MOUSE_REPORT_FORMATS],
    has_prev_abs: bool,
    prev_abs_x: i32,
    prev_abs_y: i32,
    prev_buttons: u8,
}

#[derive(Clone, Copy)]
struct HidGlobalState {
    usage_page: u16,
    logical_min: i32,
    logical_max: i32,
    report_size: u32,
    report_count: u32,
    report_id: u8,
}

impl HidGlobalState {
    const EMPTY: Self = Self {
        usage_page: 0,
        logical_min: 0,
        logical_max: 0,
        report_size: 0,
        report_count: 0,
        report_id: 0,
    };
}

#[derive(Clone, Copy)]
struct HidLocalState {
    usages: [u32; 32],
    usage_count: usize,
    usage_min: Option<u32>,
    usage_max: Option<u32>,
}

impl HidLocalState {
    const EMPTY: Self = Self {
        usages: [0; 32],
        usage_count: 0,
        usage_min: None,
        usage_max: None,
    };

    fn first_usage(&self) -> u32 {
        if self.usage_count > 0 {
            self.usages[0]
        } else {
            self.usage_min.unwrap_or(0)
        }
    }

    fn usage_at(&self, index: usize) -> u32 {
        if self.usage_count > 0 {
            let clamped = index.min(self.usage_count - 1);
            self.usages[clamped]
        } else if let (Some(umin), Some(umax)) = (self.usage_min, self.usage_max) {
            umin.saturating_add(index as u32).min(umax)
        } else {
            0
        }
    }
}

/// Returns `true` if a `0x22` HID Report Descriptor declares Keyboard/Keypad (`0x07`)
/// Input usages, allowing composite USB receivers to distinguish Keyboard interfaces from
/// vendor/consumer/mouse interfaces when `bInterfaceProtocol == 0`.
pub fn hid_report_has_keyboard_usage(desc: &[u8]) -> bool {
    let mut global = HidGlobalState::EMPTY;
    let mut g_stack = [HidGlobalState::EMPTY; 4];
    let mut g_depth = 0usize;
    let mut local = HidLocalState::EMPTY;
    let mut pos = 0usize;

    while pos < desc.len() {
        let b0 = desc[pos];
        if b0 == 0xFE {
            if pos + 3 > desc.len() {
                break;
            }
            let dlen = usize::from(desc[pos + 1]);
            if pos + 3 + dlen > desc.len() {
                break;
            }
            pos += 3 + dlen;
            continue;
        }
        let sz = match b0 & 0x03 {
            0 => 0usize,
            1 => 1usize,
            2 => 2usize,
            _ => 4usize,
        };
        if pos + 1 + sz > desc.len() {
            break;
        }
        let b_type = (b0 >> 2) & 0x03;
        let b_tag = (b0 >> 4) & 0x0F;
        let uval = read_item_u32(&desc[pos + 1..pos + 1 + sz]);
        pos += 1 + sz;

        match b_type {
            1 => match b_tag {
                0 => global.usage_page = (uval & 0xFFFF) as u16,
                7 => global.report_size = uval,
                9 => global.report_count = uval,
                10 if g_depth < g_stack.len() => {
                    g_stack[g_depth] = global;
                    g_depth += 1;
                }
                11 if g_depth > 0 => {
                    g_depth -= 1;
                    global = g_stack[g_depth];
                }
                _ => {}
            },
            2 => {
                let full_u = if sz == 4 {
                    uval
                } else {
                    (u32::from(global.usage_page) << 16) | (uval & 0xFFFF)
                };
                match b_tag {
                    0 if local.usage_count < local.usages.len() => {
                        local.usages[local.usage_count] = full_u;
                        local.usage_count += 1;
                    }
                    1 => local.usage_min = Some(full_u),
                    2 => local.usage_max = Some(full_u),
                    _ => {}
                }
            }
            0 => {
                // `Input` Main item (`b_tag == 8`), non-Constant (`bit 0 == 0`).
                if b_tag == 8 && (uval & 0x01) == 0 && global.report_count > 0 {
                    let u0 = local.first_usage();
                    if ((u0 >> 16) as u16) == 0x0007
                        && (global.report_size == 8 || global.report_count >= 6)
                    {
                        return true;
                    }
                }
                local = HidLocalState::EMPTY;
            }
            _ => {}
        }
    }
    false
}

impl HidMouseDecoder {
    /// Construct a classic 3/4-byte Boot Protocol fallback decoder.
    pub const fn boot_only() -> Self {
        Self {
            uses_report_protocol: false,
            uses_report_ids: false,
            format_count: 0,
            formats: [HidMouseReportFormat::EMPTY; MAX_MOUSE_REPORT_FORMATS],
            has_prev_abs: false,
            prev_abs_x: 0,
            prev_abs_y: 0,
            prev_buttons: 0,
        }
    }

    /// True when backed by a parsed `0x22` HID Report Descriptor (Report Protocol).
    pub const fn uses_report_protocol(&self) -> bool {
        self.uses_report_protocol
    }

    /// Parse a USB HID Report Descriptor (`0x22`) into a bit-exact [`HidMouseDecoder`].
    /// Returns `None` if the descriptor contains no mouse/pointer/touchpad `X`+`Y` Input report.
    pub fn parse_report_descriptor(desc: &[u8]) -> Option<Self> {
        if desc.is_empty() {
            return None;
        }
        let mut global = HidGlobalState::EMPTY;
        let mut g_stack = [HidGlobalState::EMPTY; 4];
        let mut g_depth = 0usize;
        let mut local = HidLocalState::EMPTY;
        let mut col_stack = [0u32; 16];
        let mut col_depth = 0usize;

        let mut uses_report_ids = false;
        let mut bit_cursors = [(0u8, 0u32, false); MAX_TRACKED_REPORT_IDS];
        let mut draft_formats = [HidMouseReportFormat::EMPTY; MAX_MOUSE_REPORT_FORMATS];
        let mut draft_used = [false; MAX_MOUSE_REPORT_FORMATS];

        let mut pos = 0usize;
        while pos < desc.len() {
            let b0 = desc[pos];
            if b0 == 0xFE {
                if pos + 3 > desc.len() {
                    break;
                }
                let dlen = usize::from(desc[pos + 1]);
                if pos + 3 + dlen > desc.len() {
                    break;
                }
                pos += 3 + dlen;
                continue;
            }
            let sz = match b0 & 0x03 {
                0 => 0usize,
                1 => 1usize,
                2 => 2usize,
                _ => 4usize,
            };
            if pos + 1 + sz > desc.len() {
                break;
            }
            let b_type = (b0 >> 2) & 0x03;
            let b_tag = (b0 >> 4) & 0x0F;
            let payload = &desc[pos + 1..pos + 1 + sz];
            let uval = read_item_u32(payload);
            let sval = read_item_i32(payload);
            pos += 1 + sz;

            match b_type {
                1 => match b_tag {
                    0 => global.usage_page = (uval & 0xFFFF) as u16,
                    1 => global.logical_min = sval,
                    2 => {
                        // Handle unsigned 1/2-byte Logical Max (`15 00 26 FF FF` -> `65535`).
                        global.logical_max =
                            if global.logical_min >= 0 && sval < global.logical_min && sz < 4 {
                                uval as i32
                            } else {
                                sval
                            };
                    }
                    7 => global.report_size = uval,
                    8 => {
                        uses_report_ids = true;
                        global.report_id = (uval & 0xFF) as u8;
                    }
                    9 => global.report_count = uval,
                    10 if g_depth < g_stack.len() => {
                        g_stack[g_depth] = global;
                        g_depth += 1;
                    }
                    11 if g_depth > 0 => {
                        g_depth -= 1;
                        global = g_stack[g_depth];
                    }
                    _ => {}
                },
                2 => {
                    let full_u = if sz == 4 {
                        uval
                    } else {
                        (u32::from(global.usage_page) << 16) | (uval & 0xFFFF)
                    };
                    match b_tag {
                        0 if local.usage_count < local.usages.len() => {
                            local.usages[local.usage_count] = full_u;
                            local.usage_count += 1;
                        }
                        1 => local.usage_min = Some(full_u),
                        2 => local.usage_max = Some(full_u),
                        _ => {}
                    }
                }
                0 => {
                    match b_tag {
                        // `Collection`
                        10 => {
                            let col_u = local.first_usage();
                            if col_depth < col_stack.len() {
                                col_stack[col_depth] = col_u;
                                col_depth += 1;
                            }
                        }
                        // `End Collection`
                        12 => {
                            col_depth = col_depth.saturating_sub(1);
                        }
                        // `Input`
                        8 => {
                            let cur_bit =
                                get_or_init_bit_cursor(&mut bit_cursors, global.report_id);
                            let total_bits = global.report_size.saturating_mul(global.report_count);
                            let is_const = (uval & 0x01) != 0;
                            let is_variable = (uval & 0x02) != 0;
                            let is_relative = (uval & 0x04) != 0;

                            let in_non_mouse = col_stack[..col_depth].iter().any(|&cu| {
                                matches!(
                                    cu,
                                    0x0001_0004 // Joystick
                                        | 0x0001_0005 // Game Pad
                                        | 0x0001_0006 // Keyboard
                                        | 0x0001_0007 // Keypad
                                        | 0x0001_0080 // System Control
                                        | 0x000C_0001 // Consumer Control
                                )
                            });

                            if !is_const
                                && !in_non_mouse
                                && (1..=32).contains(&global.report_size)
                                && global.report_count > 0
                                && cur_bit < 4096
                            {
                                if !is_variable {
                                    let first_u = local.first_usage();
                                    if ((first_u >> 16) as u16) == 0x0009
                                        && global.report_size <= 8
                                        && cur_bit <= u32::from(u16::MAX)
                                    {
                                        if let Some(fmt) = get_or_alloc_format(
                                            &mut draft_formats,
                                            &mut draft_used,
                                            global.report_id,
                                        ) {
                                            if fmt.button_array.is_none() {
                                                fmt.button_array = Some((
                                                    cur_bit as u16,
                                                    global.report_size as u8,
                                                    global.report_count.min(6) as u8,
                                                ));
                                            }
                                        }
                                    }
                                } else {
                                    let count_cap = global.report_count.min(32) as usize;
                                    let mut idx = 0usize;
                                    while idx < count_cap {
                                        let field_bit = cur_bit
                                            .saturating_add((idx as u32) * global.report_size);
                                        if field_bit > 4096 {
                                            break;
                                        }
                                        let u = local.usage_at(idx);
                                        let upage = (u >> 16) as u16;
                                        let uid = (u & 0xFFFF) as u16;
                                        match (upage, uid) {
                                            (0x0009, 1..=3) if global.report_size == 1 => {
                                                if let Some(fmt) = get_or_alloc_format(
                                                    &mut draft_formats,
                                                    &mut draft_used,
                                                    global.report_id,
                                                ) {
                                                    let bslot = usize::from(uid - 1);
                                                    if fmt.button_bits[bslot].is_none() {
                                                        fmt.button_bits[bslot] =
                                                            Some(field_bit as u16);
                                                    }
                                                }
                                            }
                                            (0x000D, 0x0042) if global.report_size == 1 => {
                                                if let Some(fmt) = get_or_alloc_format(
                                                    &mut draft_formats,
                                                    &mut draft_used,
                                                    global.report_id,
                                                ) {
                                                    fmt.tip_switch_bit = Some(field_bit as u16);
                                                    if fmt.button_bits[0].is_none() {
                                                        fmt.button_bits[0] = Some(field_bit as u16);
                                                    }
                                                }
                                            }
                                            (0x0001, 0x0030 | 0x0031 | 0x0038) => {
                                                if let Some(fmt) = get_or_alloc_format(
                                                    &mut draft_formats,
                                                    &mut draft_used,
                                                    global.report_id,
                                                ) {
                                                    let spec = HidAxisSpec {
                                                        bit_offset: field_bit as u16,
                                                        bit_size: global.report_size as u8,
                                                        is_relative,
                                                        is_signed: global.logical_min < 0
                                                            || is_relative,
                                                        logical_min: global.logical_min,
                                                        logical_max: global.logical_max,
                                                    };
                                                    match uid {
                                                        0x0030 if fmt.x.is_none() => {
                                                            fmt.x = Some(spec);
                                                        }
                                                        0x0031 if fmt.y.is_none() => {
                                                            fmt.y = Some(spec);
                                                        }
                                                        0x0038 if fmt.wheel.is_none() => {
                                                            fmt.wheel = Some(spec);
                                                        }
                                                        _ => {}
                                                    }
                                                }
                                            }
                                            _ => {}
                                        }
                                        idx += 1;
                                    }
                                }
                            }

                            advance_bit_cursor(&mut bit_cursors, global.report_id, total_bits);
                        }
                        _ => {}
                    }
                    local = HidLocalState::EMPTY;
                }
                _ => {}
            }
        }

        let mut valid_formats = [HidMouseReportFormat::EMPTY; MAX_MOUSE_REPORT_FORMATS];
        let mut valid_count = 0usize;
        let mut i = 0usize;
        while i < MAX_MOUSE_REPORT_FORMATS {
            if draft_used[i] {
                let mut f = draft_formats[i];
                if let (Some(ax), Some(ay)) = (f.x, f.y) {
                    let x_end = ax.bit_offset.saturating_add(u16::from(ax.bit_size));
                    let y_end = ay.bit_offset.saturating_add(u16::from(ay.bit_size));
                    f.min_payload_bits = x_end.max(y_end);
                    valid_formats[valid_count] = f;
                    valid_count += 1;
                }
            }
            i += 1;
        }

        if valid_count == 0 {
            return None;
        }

        Some(Self {
            uses_report_protocol: true,
            uses_report_ids,
            format_count: valid_count as u8,
            formats: valid_formats,
            has_prev_abs: false,
            prev_abs_x: 0,
            prev_abs_y: 0,
            prev_buttons: 0,
        })
    }

    /// Decode an incoming Interrupt IN payload into a [`HidMouseEvent`].
    pub fn decode_report(&mut self, raw: &[u8]) -> Option<HidMouseEvent> {
        if !self.uses_report_protocol {
            return HidMouseEvent::decode(raw);
        }
        if raw.is_empty() {
            return None;
        }

        let (report_id, payload) = if self.uses_report_ids {
            (raw[0], &raw[1..])
        } else {
            (0u8, raw)
        };

        let mut fmt_opt = None;
        let count = usize::from(self.format_count);
        let mut i = 0usize;
        while i < count {
            if self.formats[i].report_id == report_id {
                fmt_opt = Some(self.formats[i]);
                break;
            }
            i += 1;
        }
        let fmt = fmt_opt?;
        if payload.len().saturating_mul(8) < usize::from(fmt.min_payload_bits) {
            return None;
        }

        let mut buttons = 0u8;
        let mut b_idx = 0usize;
        while b_idx < 3 {
            if let Some(bit_off) = fmt.button_bits[b_idx] {
                if extract_unsigned_bits(payload, bit_off, 1) == Some(1) {
                    buttons |= 1u8 << b_idx;
                }
            }
            b_idx += 1;
        }
        if let Some((arr_off, arr_sz, arr_cnt)) = fmt.button_array {
            let mut k = 0u8;
            while k < arr_cnt {
                let off = arr_off.saturating_add(u16::from(k) * u16::from(arr_sz));
                if let Some(code) = extract_unsigned_bits(payload, off, arr_sz) {
                    if (1..=3).contains(&code) {
                        buttons |= 1u8 << (code - 1);
                    }
                }
                k += 1;
            }
        }

        let ax = fmt.x?;
        let ay = fmt.y?;
        let raw_x = read_axis_value(payload, ax)?;
        let raw_y = read_axis_value(payload, ay)?;

        let (dx_i32, dy_i32) = if ax.is_relative && ay.is_relative {
            (raw_x, raw_y)
        } else {
            // Absolute tablet / touchpad coordinates -> scaled relative pixel deltas.
            let touching = match fmt.tip_switch_bit {
                Some(tbit) => extract_unsigned_bits(payload, tbit, 1) == Some(1),
                None => true,
            };
            let norm_x = normalize_abs_axis(raw_x, ax, 1280);
            let norm_y = normalize_abs_axis(raw_y, ay, 800);
            if !touching {
                self.has_prev_abs = false;
                (0, 0)
            } else if !self.has_prev_abs {
                self.has_prev_abs = true;
                self.prev_abs_x = norm_x;
                self.prev_abs_y = norm_y;
                (0, 0)
            } else {
                let dx = clamp_i32_to_i8(norm_x.saturating_sub(self.prev_abs_x));
                let dy = clamp_i32_to_i8(norm_y.saturating_sub(self.prev_abs_y));
                self.prev_abs_x = self.prev_abs_x.saturating_add(i32::from(dx));
                self.prev_abs_y = self.prev_abs_y.saturating_add(i32::from(dy));
                (i32::from(dx), i32::from(dy))
            }
        };

        let wheel_i32 = match fmt.wheel {
            Some(aw) => read_axis_value(payload, aw).unwrap_or(0),
            None => 0,
        };

        let dx = clamp_i32_to_i8(dx_i32);
        let dy = clamp_i32_to_i8(dy_i32);
        let wheel = clamp_i32_to_i8(wheel_i32);

        if dx == 0 && dy == 0 && wheel == 0 && buttons == self.prev_buttons {
            // Suppress idle non-change frames (e.g. touchpad hover / vendor heartbeat)
            // unless buttons changed or motion occurred.
            return None;
        }
        self.prev_buttons = buttons;

        Some(HidMouseEvent {
            buttons,
            dx,
            dy,
            wheel,
        })
    }
}

fn read_item_u32(bytes: &[u8]) -> u32 {
    match bytes.len() {
        1 => u32::from(bytes[0]),
        2 => u32::from(u16::from_le_bytes([bytes[0], bytes[1]])),
        4 => u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]),
        _ => 0,
    }
}

fn read_item_i32(bytes: &[u8]) -> i32 {
    match bytes.len() {
        1 => i32::from(bytes[0] as i8),
        2 => i32::from(i16::from_le_bytes([bytes[0], bytes[1]])),
        4 => i32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]),
        _ => 0,
    }
}

fn get_or_init_bit_cursor(cursors: &mut [(u8, u32, bool); MAX_TRACKED_REPORT_IDS], id: u8) -> u32 {
    let mut i = 0usize;
    while i < MAX_TRACKED_REPORT_IDS {
        if cursors[i].2 && cursors[i].0 == id {
            return cursors[i].1;
        }
        i += 1;
    }
    let mut j = 0usize;
    while j < MAX_TRACKED_REPORT_IDS {
        if !cursors[j].2 {
            cursors[j] = (id, 0, true);
            return 0;
        }
        j += 1;
    }
    0
}

fn advance_bit_cursor(
    cursors: &mut [(u8, u32, bool); MAX_TRACKED_REPORT_IDS],
    id: u8,
    add_bits: u32,
) {
    let mut i = 0usize;
    while i < MAX_TRACKED_REPORT_IDS {
        if cursors[i].2 && cursors[i].0 == id {
            cursors[i].1 = cursors[i].1.saturating_add(add_bits);
            return;
        }
        i += 1;
    }
}

fn get_or_alloc_format<'a>(
    formats: &'a mut [HidMouseReportFormat; MAX_MOUSE_REPORT_FORMATS],
    used: &mut [bool; MAX_MOUSE_REPORT_FORMATS],
    id: u8,
) -> Option<&'a mut HidMouseReportFormat> {
    let mut i = 0usize;
    while i < MAX_MOUSE_REPORT_FORMATS {
        if used[i] && formats[i].report_id == id {
            return Some(&mut formats[i]);
        }
        i += 1;
    }
    let mut j = 0usize;
    while j < MAX_MOUSE_REPORT_FORMATS {
        if !used[j] {
            used[j] = true;
            formats[j] = HidMouseReportFormat::EMPTY;
            formats[j].report_id = id;
            return Some(&mut formats[j]);
        }
        j += 1;
    }
    None
}

fn extract_unsigned_bits(payload: &[u8], bit_offset: u16, bit_size: u8) -> Option<u32> {
    if bit_size == 0 || bit_size > 32 {
        return None;
    }
    let start = usize::from(bit_offset);
    let width = usize::from(bit_size);
    let end = start.saturating_add(width);
    if end > payload.len().saturating_mul(8) {
        return None;
    }
    let mut val = 0u32;
    let mut b = 0usize;
    while b < width {
        let abs_bit = start + b;
        if ((payload[abs_bit >> 3] >> (abs_bit & 7)) & 1) != 0 {
            val |= 1u32 << b;
        }
        b += 1;
    }
    Some(val)
}

fn sign_extend_bits(raw: u32, bit_size: u8) -> i32 {
    if bit_size == 0 || bit_size >= 32 {
        return raw as i32;
    }
    let shift = 32 - bit_size;
    ((raw << shift) as i32) >> shift
}

fn read_axis_value(payload: &[u8], spec: HidAxisSpec) -> Option<i32> {
    let raw = extract_unsigned_bits(payload, spec.bit_offset, spec.bit_size)?;
    if spec.is_signed {
        Some(sign_extend_bits(raw, spec.bit_size))
    } else {
        Some(raw as i32)
    }
}

fn normalize_abs_axis(val: i32, spec: HidAxisSpec, span_px: i32) -> i32 {
    let range = i64::from(spec.logical_max) - i64::from(spec.logical_min);
    if range <= 0 {
        return val;
    }
    let clamped = i64::from(val).clamp(i64::from(spec.logical_min), i64::from(spec.logical_max));
    let num = (clamped - i64::from(spec.logical_min)) * i64::from(span_px);
    (num / range) as i32
}

fn clamp_i32_to_i8(v: i32) -> i8 {
    v.clamp(-127, 127) as i8
}
