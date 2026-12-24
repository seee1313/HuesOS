//! Laptop power, battery (`BAT0` / AC), thermal zone, and power-transition
//! wire contracts (`HPWR`).
//!
//! `acpi-manager` publishes one 4096-byte read-only duplicate VMO (`HPWR`)
//! to `DriverManager` and updates its retained writable origin in place using
//! an even/odd sequence counter (`seq`). Readers spin briefly or fall back if
//! an update is in flight, without taking locks or generating extra IPC.

/// Wire magic: ASCII `HPWR` in little-endian (`0x5257_5048`).
pub const MAGIC: [u8; 4] = *b"HPWR";
/// Current wire format version.
pub const VERSION: u16 = 1;
/// Fixed VMO byte size for `HPWR`.
pub const VMO_BYTES: usize = 4096;
/// Header size in bytes.
pub const HEADER_BYTES: usize = 32;
/// Fixed byte size of one encoded [`BatteryRecord`].
pub const BATTERY_RECORD_BYTES: usize = 96;
/// Maximum batteries encoded in one `HPWR` snapshot (`BAT0`..`BAT3`).
pub const MAX_BATTERIES: usize = 4;
/// Fixed byte size of one encoded [`ThermalRecord`].
pub const THERMAL_RECORD_BYTES: usize = 32;
/// Maximum thermal zones encoded in one `HPWR` snapshot.
pub const MAX_THERMAL_ZONES: usize = 8;
/// Total active payload bytes (`32 + 4 * 96 + 8 * 32 = 672` bytes).
pub const PAYLOAD_BYTES: usize =
    HEADER_BYTES + MAX_BATTERIES * BATTERY_RECORD_BYTES + MAX_THERMAL_ZONES * THERMAL_RECORD_BYTES;

/// Snapshot flag: an AC adapter (`ACPI0003`) was discovered in the namespace.
pub const FLAG_AC_PRESENT: u32 = 1 << 0;
/// Snapshot flag: AC power is currently online (`_PSR == 1`).
pub const FLAG_AC_ONLINE: u32 = 1 << 1;
/// Snapshot flag: `\_S5_` sleep package resolved valid `SLP_TYPa` / `SLP_TYPb`.
pub const FLAG_S5_AVAILABLE: u32 = 1 << 2;
/// Snapshot flag: FADT defines a usable hardware `RESET_REG`.
pub const FLAG_RESET_REG_AVAILABLE: u32 = 1 << 3;
/// Snapshot flag: Embedded Controller (`PNP0C09` / `ECDT`) OpRegion active.
pub const FLAG_EC_ACTIVE: u32 = 1 << 4;
/// Snapshot flag: `acpi-manager` published an `HPWR` snapshot (even if diagnostic-only).
pub const FLAG_HPWR_PUBLISHED: u32 = 1 << 5;
/// Snapshot flag: PCI mediation or AML namespace initialization is still pending.
pub const FLAG_S5_NS_INIT_PENDING: u32 = 1 << 6;
/// Snapshot flag: `initialize_namespace()` failed or `acpi-manager` exited before init.
pub const FLAG_S5_NS_INIT_FAILED: u32 = 1 << 7;
/// Snapshot flag: the AC adapter `_PSR` method answered, so
/// [`FLAG_AC_ONLINE`] is meaningful. When [`FLAG_AC_PRESENT`] is set but this
/// flag is clear, the adapter exists in the namespace but its state is
/// unknown (firmware did not answer `_PSR`).
pub const FLAG_AC_PSR_OK: u32 = 1 << 20;

/// Bit shift for 4-bit [`S5DiagReason`] stored in `PowerSnapshot::flags`.
pub const S5_DIAG_SHIFT: u32 = 8;
/// Bitmask covering the 4-bit [`S5DiagReason`] field inside `PowerSnapshot::flags`.
pub const S5_DIAG_MASK: u32 = 0x0F << S5_DIAG_SHIFT;

/// Bit shift for compact 8-bit `uacpi_status` stored in `PowerSnapshot::flags`.
pub const S5_STATUS_SHIFT: u32 = 12;
/// Bitmask covering the compact 8-bit `uacpi_status` field inside `PowerSnapshot::flags`.
pub const S5_STATUS_MASK: u32 = 0xFF << S5_STATUS_SHIFT;

/// Compact diagnostic reason explaining why `\_S5_` is available or unavailable.
#[repr(u8)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum S5DiagReason {
    /// Legacy publisher without S5 diagnostic bits.
    #[default]
    Unknown = 0,
    /// `\_S5_` evaluated cleanly and produced valid `SLP_TYPa`/`SLP_TYPb`.
    Ok = 1,
    /// `\_S5_` namespace node was not found in the loaded DSDT/SSDT tables.
    NotFound = 2,
    /// `\_S5_` node exists, but `uacpi_eval_simple_package` failed.
    EvalError = 3,
    /// `\_S5_` evaluated to an empty, non-package, or non-integer object.
    BadPackage = 4,
    /// Namespace initialization is still waiting on PCI mediation / `_STA`/`_INI`/`_REG`.
    NsInitPending = 5,
    /// Namespace initialization failed with a uACPI error status.
    NsInitFailed = 6,
    /// `acpi-manager` has not published an `HPWR` snapshot yet.
    NotPublished = 7,
}

impl S5DiagReason {
    /// Decode a 4-bit wire value into [`S5DiagReason`].
    pub const fn from_u8(raw: u8) -> Self {
        match raw {
            1 => Self::Ok,
            2 => Self::NotFound,
            3 => Self::EvalError,
            4 => Self::BadPackage,
            5 => Self::NsInitPending,
            6 => Self::NsInitFailed,
            7 => Self::NotPublished,
            _ => Self::Unknown,
        }
    }

    /// Short human-readable diagnostic label for CLI output (`acpi -V`).
    pub const fn label(self) -> &'static str {
        match self {
            Self::Unknown => "unknown",
            Self::Ok => "ok",
            Self::NotFound => "_S5_ not found",
            Self::EvalError => "_S5_ eval error",
            Self::BadPackage => "invalid _S5_ package",
            Self::NsInitPending => "namespace init pending",
            Self::NsInitFailed => "namespace init failed",
            Self::NotPublished => "HPWR not published",
        }
    }
}

/// Losslessly pack a `uacpi_status` value into 8 bits for `HPWR` v1 `flags[12..20]`.
///
/// Values `0..=0x7F` (including `UACPI_STATUS_OK..=DENIED = 0..=20`) fit verbatim;
/// `UACPI_STATUS_AML_*` (`0x0EFF0000..=0x0EFF000F`) map to `0x80..=0x8F`; any other
/// non-zero status maps to `0xFF`.
pub const fn encode_uacpi_status_u8(raw: u32) -> u8 {
    if raw <= 0x7F {
        raw as u8
    } else if (raw & 0xFFFF_FFF0) == 0x0EFF_0000 {
        0x80 | ((raw & 0x0F) as u8)
    } else {
        0xFF
    }
}

/// Convert a compact `uacpi_status` code from [`encode_uacpi_status_u8`] to its name.
pub const fn uacpi_status_name(code: u8) -> &'static str {
    match code {
        0 => "OK",
        1 => "MAPPING_FAILED",
        2 => "OUT_OF_MEMORY",
        3 => "BAD_CHECKSUM",
        4 => "INVALID_SIGNATURE",
        5 => "INVALID_TABLE_LENGTH",
        6 => "NOT_FOUND",
        7 => "INVALID_ARGUMENT",
        8 => "UNIMPLEMENTED",
        9 => "ALREADY_EXISTS",
        10 => "INTERNAL_ERROR",
        11 => "TYPE_MISMATCH",
        12 => "INIT_LEVEL_MISMATCH",
        13 => "NAMESPACE_NODE_DANGLING",
        14 => "NO_HANDLER",
        15 => "NO_RESOURCE_END_TAG",
        16 => "COMPILED_OUT",
        17 => "HARDWARE_TIMEOUT",
        18 => "TIMEOUT",
        19 => "OVERRIDDEN",
        20 => "DENIED",
        0x80 => "AML_UNDEFINED_REFERENCE",
        0x81 => "AML_INVALID_NAMESTRING",
        0x82 => "AML_OBJECT_ALREADY_EXISTS",
        0x83 => "AML_INVALID_OPCODE",
        0x84 => "AML_INCOMPATIBLE_OBJECT_TYPE",
        0x85 => "AML_BAD_ENCODING",
        0x86 => "AML_OUT_OF_BOUNDS_INDEX",
        0x87 => "AML_SYNC_LEVEL_TOO_HIGH",
        0x88 => "AML_INVALID_RESOURCE",
        0x89 => "AML_LOOP_TIMEOUT",
        0x8A => "AML_CALL_STACK_DEPTH_LIMIT",
        0x8B => "AML_REFERENCE_CYCLE",
        _ => "OTHER_ERROR",
    }
}

/// Unknown battery percentage sentinel.
pub const BATTERY_PCT_UNKNOWN: u8 = 0xFF;
/// Unknown time-remaining sentinel (`u32::MAX` minutes).
pub const BATTERY_ETA_UNKNOWN: u32 = u32::MAX;

/// Diagnostic bits of [`BatteryRecord::diag`]: which AML data the firmware
/// evaluation returned successfully. A battery device present in the ACPI
/// namespace is reported optimistically even when some bits are clear.
pub const BAT_DIAG_STA_OK: u8 = 1 << 0;
/// `_STA` reported the pack physically inserted (bit 4).
pub const BAT_DIAG_STA_PRESENT: u8 = 1 << 1;
/// `_BIX` or `_BIF` capacities decoded successfully.
pub const BAT_DIAG_INFO_OK: u8 = 1 << 2;
/// `_BST` state/charge decoded successfully.
pub const BAT_DIAG_BST_OK: u8 = 1 << 3;
/// `_STA` reported the device present (bit 0).
pub const BAT_DIAG_STA_BIT0: u8 = 1 << 4;

/// Thermal zone flags ([`ThermalRecord::flags`]).
pub const THERMAL_FLAG_TEMP_VALID: u8 = 1 << 0;
/// `_CRT` critical temperature decoded successfully.
pub const THERMAL_FLAG_CRIT_VALID: u8 = 1 << 1;
/// `_HOT` hot temperature decoded successfully.
pub const THERMAL_FLAG_HOT_VALID: u8 = 1 << 2;
/// `_PSV` passive trip point decoded successfully.
pub const THERMAL_FLAG_PSV_VALID: u8 = 1 << 3;

/// Battery charging/discharging state derived from ACPI `_BST`.
#[repr(u8)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum BatteryState {
    /// State not reported by firmware.
    #[default]
    Unknown = 0,
    /// Discharging on battery power (`_BST` bit 0).
    Discharging = 1,
    /// Charging from AC power (`_BST` bit 1).
    Charging = 2,
    /// Present on AC and neither charging nor discharging.
    Full = 3,
    /// Critical low-battery state (`_BST` bit 2).
    Critical = 4,
}

impl BatteryState {
    /// Decode raw wire byte into [`BatteryState`].
    pub const fn from_u8(raw: u8) -> Self {
        match raw {
            1 => Self::Discharging,
            2 => Self::Charging,
            3 => Self::Full,
            4 => Self::Critical,
            _ => Self::Unknown,
        }
    }

    /// Short human-readable status token.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Unknown => "Unknown",
            Self::Discharging => "Discharging",
            Self::Charging => "Charging",
            Self::Full => "Full",
            Self::Critical => "Critical",
        }
    }

    /// Alias for [`Self::as_str`] matching other ABI enums.
    pub const fn label(self) -> &'static str {
        self.as_str()
    }
}

/// Origin of a [`ThermalRecord`] temperature sample.
#[repr(u8)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum ThermalSource {
    /// Unpopulated slot.
    #[default]
    None = 0,
    /// ACPI `ThermalZone` (`_TMP` / `_CRT` / `_PSV`).
    AcpiThermalZone = 1,
    /// AMD Zen Family `17h`/`19h`/`1Ah` SMN `THM_TCON_CUR_TMP` (`0x00059800`).
    CpuAmdZenSmn = 2,
    /// Intel Digital Thermal Sensor (`IA32_PACKAGE_THERM_STATUS` / `IA32_THERM_STATUS`).
    CpuIntelDts = 3,
}

impl ThermalSource {
    /// Decode raw wire byte into [`ThermalSource`].
    pub const fn from_u8(raw: u8) -> Self {
        match raw {
            1 => Self::AcpiThermalZone,
            2 => Self::CpuAmdZenSmn,
            3 => Self::CpuIntelDts,
            _ => Self::None,
        }
    }

    /// Short human-readable origin label.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::AcpiThermalZone => "acpi-tz",
            Self::CpuAmdZenSmn => "amd-smn",
            Self::CpuIntelDts => "intel-dts",
        }
    }

    /// Alias for [`Self::as_str`] matching other ABI enums.
    pub const fn label(self) -> &'static str {
        self.as_str()
    }
}

/// Decoded state of one ACPI Control-Method Battery (`PNP0C0A`).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct BatteryRecord {
    /// 0-based slot index (`0` = `BAT0`).
    pub slot: u8,
    /// Non-zero when battery pack is physically inserted (`_STA` bit 4).
    pub present: bool,
    ///Normalized charging/discharging state.
    pub state: BatteryState,
    /// Charge percentage `0..=100`, or [`BATTERY_PCT_UNKNOWN`].
    pub capacity_pct: u8,
    /// Design capacity normalized to `mWh` (`0` if unknown).
    pub design_capacity_mwh: u32,
    /// Last full-charge capacity normalized to `mWh` (`0` if unknown).
    pub full_charge_capacity_mwh: u32,
    /// Remaining capacity normalized to `mWh`.
    pub remaining_capacity_mwh: u32,
    /// Present charge/discharge power rate normalized to `mW`.
    pub present_rate_mw: u32,
    /// Design voltage in `mV`.
    pub design_voltage_mv: u32,
    /// Present terminal voltage in `mV`.
    pub present_voltage_mv: u32,
    /// Estimated minutes remaining (discharging) or to full (charging), or [`BATTERY_ETA_UNKNOWN`].
    pub eta_minutes: u32,
    /// Short ACPI object name (e.g. `BAT0`), NUL-padded UTF-8/ASCII.
    pub name: [u8; 8],
    /// Model number from `_BIF`/`_BIX`, NUL-padded ASCII.
    pub model: [u8; 24],
    /// OEM information from `_BIF`/`_BIX`, NUL-padded ASCII.
    pub oem: [u8; 16],
    /// `BAT_DIAG_*` bits: which AML data came back. Non-degraded records
    /// have `STA_OK | INFO_OK | BST_OK` set.
    pub diag: u8,
}

impl Default for BatteryRecord {
    fn default() -> Self {
        Self {
            slot: 0,
            present: false,
            state: BatteryState::Unknown,
            capacity_pct: BATTERY_PCT_UNKNOWN,
            design_capacity_mwh: 0,
            full_charge_capacity_mwh: 0,
            remaining_capacity_mwh: 0,
            present_rate_mw: 0,
            design_voltage_mv: 0,
            present_voltage_mv: 0,
            eta_minutes: BATTERY_ETA_UNKNOWN,
            name: [0; 8],
            model: [0; 24],
            oem: [0; 16],
            diag: 0,
        }
    }
}

impl BatteryRecord {
    /// True when the pack is reported inserted but some AML data
    /// (`_STA`/`_BIF`/`_BIX`/`_BST`) failed to decode — the record carries
    /// whatever was readable and the rest is unknown.
    pub fn degraded(&self) -> bool {
        if !self.present {
            return false;
        }
        (self.diag & (BAT_DIAG_INFO_OK | BAT_DIAG_BST_OK))
            != (BAT_DIAG_INFO_OK | BAT_DIAG_BST_OK)
    }

    /// Trim NUL/ASCII whitespace from `name`.
    pub fn name_str(&self) -> &str {
        trimmed_ascii(&self.name)
    }

    /// Trim NUL/ASCII whitespace from `model`.
    pub fn model_str(&self) -> &str {
        trimmed_ascii(&self.model)
    }

    /// Trim NUL/ASCII whitespace from `oem`.
    pub fn oem_str(&self) -> &str {
        trimmed_ascii(&self.oem)
    }
}

/// Decoded temperature sensor / thermal zone sample.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct ThermalRecord {
    /// Sensor backend origin.
    pub source: ThermalSource,
    /// `THERMAL_FLAG_*` bits: which temperature values decoded successfully.
    pub flags: u8,
    /// Current temperature in millidegrees Celsius (`45_250` = `45.25 °C`).
    pub temp_mc: i32,
    /// Critical trip point in millidegrees Celsius (`0` if unavailable).
    pub crit_mc: i32,
    /// Hot trip point in millidegrees Celsius (`0` if unavailable).
    pub hot_mc: i32,
    /// Passive cooling trip point in millidegrees Celsius (`0` if unavailable).
    pub psv_mc: i32,
    /// Short sensor name (e.g. `TZ0`, `Tctl`, `Pkg`), NUL-padded ASCII.
    pub label: [u8; 12],
}

impl ThermalRecord {
    /// True when [`ThermalRecord::temp_mc`] holds a real `_TMP` reading.
    pub fn temp_valid(&self) -> bool {
        (self.flags & THERMAL_FLAG_TEMP_VALID) != 0
    }

    /// Trim NUL/ASCII whitespace from `label`.
    pub fn label_str(&self) -> &str {
        trimmed_ascii(&self.label)
    }
}

/// Complete decoded `HPWR` snapshot.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PowerSnapshot {
    /// Even sequence number observed when reading.
    pub seq: u32,
    /// Bitmask of `FLAG_*` constants.
    pub flags: u32,
    /// Resolved `\_S5_` `SLP_TYPa` (`0..=7`) when `FLAG_S5_AVAILABLE` is set.
    pub s5_slp_typa: u8,
    /// Resolved `\_S5_` `SLP_TYPb` (`0..=7`) when `FLAG_S5_AVAILABLE` is set.
    pub s5_slp_typb: u8,
    /// Number of valid entries in `batteries` (`0..=MAX_BATTERIES`).
    pub battery_count: u8,
    /// Number of valid entries in `thermals` (`0..=MAX_THERMAL_ZONES`).
    pub thermal_count: u8,
    /// Firmware archive snapshot ID.
    pub snapshot_id: u64,
    /// Monotonic tick count when snapshot was written.
    pub updated_ticks: u64,
    /// Decoded battery slots.
    pub batteries: [BatteryRecord; MAX_BATTERIES],
    /// Decoded thermal zone slots.
    pub thermals: [ThermalRecord; MAX_THERMAL_ZONES],
}

impl Default for PowerSnapshot {
    fn default() -> Self {
        Self {
            seq: 0,
            flags: 0,
            s5_slp_typa: 0,
            s5_slp_typb: 0,
            battery_count: 0,
            thermal_count: 0,
            snapshot_id: 0,
            updated_ticks: 0,
            batteries: [BatteryRecord::default(); MAX_BATTERIES],
            thermals: [ThermalRecord::default(); MAX_THERMAL_ZONES],
        }
    }
}

impl PowerSnapshot {
    /// True when an `ACPI0003` AC adapter object was found in firmware.
    pub const fn ac_present(&self) -> bool {
        (self.flags & FLAG_AC_PRESENT) != 0
    }

    /// True when AC external power is currently online (`_PSR == 1`).
    pub const fn ac_online(&self) -> bool {
        (self.flags & FLAG_AC_ONLINE) != 0
    }

    /// True when the AC adapter `_PSR` method answered. When this is false
    /// but [`PowerSnapshot::ac_present`] is true, the adapter exists in the
    /// namespace but its on-line state is unknown.
    pub const fn ac_psr_ok(&self) -> bool {
        (self.flags & FLAG_AC_PSR_OK) != 0
    }

    /// True when `\_S5_` sleep package decoded valid `SLP_TYPa` / `SLP_TYPb`.
    pub const fn s5_available(&self) -> bool {
        (self.flags & FLAG_S5_AVAILABLE) != 0
    }

    /// True when FADT advertises a usable hardware `RESET_REG`.
    pub const fn reset_reg_available(&self) -> bool {
        (self.flags & FLAG_RESET_REG_AVAILABLE) != 0
    }

    /// True when the ACPI Embedded Controller (`PNP0C09` / `ECDT`) OpRegion is active.
    pub const fn ec_active(&self) -> bool {
        (self.flags & FLAG_EC_ACTIVE) != 0
    }

    /// True when `acpi-manager` published this `HPWR` snapshot.
    pub const fn hpwr_published(&self) -> bool {
        (self.flags & FLAG_HPWR_PUBLISHED) != 0
    }

    /// Decoded diagnostic reason for `\_S5_` availability.
    pub const fn s5_diag(&self) -> S5DiagReason {
        if self.s5_available() {
            return S5DiagReason::Ok;
        }
        let raw = ((self.flags & S5_DIAG_MASK) >> S5_DIAG_SHIFT) as u8;
        let reason = S5DiagReason::from_u8(raw);
        if matches!(reason, S5DiagReason::Unknown) {
            if (self.flags & FLAG_S5_NS_INIT_FAILED) != 0 {
                S5DiagReason::NsInitFailed
            } else if (self.flags & FLAG_S5_NS_INIT_PENDING) != 0 {
                S5DiagReason::NsInitPending
            } else if !self.hpwr_published() {
                S5DiagReason::NotPublished
            } else {
                S5DiagReason::Unknown
            }
        } else {
            reason
        }
    }

    /// Compact `uacpi_status` code associated with [`Self::s5_diag`].
    pub const fn s5_status_code(&self) -> u8 {
        ((self.flags & S5_STATUS_MASK) >> S5_STATUS_SHIFT) as u8
    }

    /// Set the S5 diagnostic reason and compact `uacpi_status` code inside `self.flags`.
    pub fn set_s5_diag(&mut self, reason: S5DiagReason, status_code: u8) {
        self.flags &= !(S5_DIAG_MASK | S5_STATUS_MASK);
        self.flags |= ((reason as u32) << S5_DIAG_SHIFT) & S5_DIAG_MASK;
        self.flags |= (u32::from(status_code) << S5_STATUS_SHIFT) & S5_STATUS_MASK;
    }
}

/// Copy up to `dst.len()` printable ASCII bytes from `src`, NUL-padding the rest.
pub fn copy_ascii_label(dst: &mut [u8], src: &[u8]) {
    dst.fill(0);
    let mut out = 0usize;
    for &b in src {
        if b == 0 || out >= dst.len() {
            break;
        }
        if (0x20..=0x7E).contains(&b) {
            dst[out] = b;
            out += 1;
        }
    }
}

fn trimmed_ascii(bytes: &[u8]) -> &str {
    let end = bytes.iter().position(|&b| b == 0).unwrap_or(bytes.len());
    let slice = &bytes[..end];
    core::str::from_utf8(slice).unwrap_or("").trim()
}

/// Encode `snap` into `buf` (`>= PAYLOAD_BYTES`) with even `seq`.
pub fn encode_snapshot(snap: &PowerSnapshot, seq_even: u32, buf: &mut [u8]) -> Option<usize> {
    if buf.len() < PAYLOAD_BYTES {
        return None;
    }
    let bat_count = usize::from(snap.battery_count).min(MAX_BATTERIES);
    let thm_count = usize::from(snap.thermal_count).min(MAX_THERMAL_ZONES);
    buf[..PAYLOAD_BYTES].fill(0);

    buf[0..4].copy_from_slice(&MAGIC);
    put_u16(buf, 4, VERSION);
    buf[6] = snap.s5_slp_typa & 0x7;
    buf[7] = snap.s5_slp_typb & 0x7;
    put_u32(buf, 8, seq_even & !1);
    put_u32(buf, 12, snap.flags);
    put_u64(buf, 16, snap.snapshot_id);
    put_u64(
        buf,
        24,
        (snap.updated_ticks & 0x0000_FFFF_FFFF_FFFF)
            | ((bat_count as u64) << 48)
            | ((thm_count as u64) << 56),
    );

    for (idx, bat) in snap.batteries.iter().take(bat_count).enumerate() {
        let base = HEADER_BYTES + idx * BATTERY_RECORD_BYTES;
        buf[base] = bat.slot;
        buf[base + 1] = u8::from(bat.present);
        buf[base + 2] = bat.state as u8;
        buf[base + 3] = bat.capacity_pct;
        put_u32(buf, base + 4, bat.design_capacity_mwh);
        put_u32(buf, base + 8, bat.full_charge_capacity_mwh);
        put_u32(buf, base + 12, bat.remaining_capacity_mwh);
        put_u32(buf, base + 16, bat.present_rate_mw);
        put_u32(buf, base + 20, bat.design_voltage_mv);
        put_u32(buf, base + 24, bat.present_voltage_mv);
        put_u32(buf, base + 28, bat.eta_minutes);
        buf[base + 32..base + 40].copy_from_slice(&bat.name);
        buf[base + 40..base + 64].copy_from_slice(&bat.model);
        buf[base + 64..base + 80].copy_from_slice(&bat.oem);
        buf[base + 80] = bat.diag;
    }

    let thm_start = HEADER_BYTES + MAX_BATTERIES * BATTERY_RECORD_BYTES;
    for (idx, thm) in snap.thermals.iter().take(thm_count).enumerate() {
        let base = thm_start + idx * THERMAL_RECORD_BYTES;
        buf[base] = thm.source as u8;
        buf[base + 1] = thm.flags;
        put_i32(buf, base + 4, thm.temp_mc);
        put_i32(buf, base + 8, thm.crit_mc);
        put_i32(buf, base + 12, thm.hot_mc);
        put_i32(buf, base + 16, thm.psv_mc);
        buf[base + 20..base + 32].copy_from_slice(&thm.label);
    }

    Some(PAYLOAD_BYTES)
}

/// Decode a consistent `HPWR` snapshot from `buf`. Returns `None` if `magic`,
/// `version`, length, or an odd (in-flight) sequence counter is observed.
pub fn decode_snapshot(buf: &[u8]) -> Option<PowerSnapshot> {
    if buf.len() < PAYLOAD_BYTES || buf[0..4] != MAGIC {
        return None;
    }
    if get_u16(buf, 4)? != VERSION {
        return None;
    }
    let seq = get_u32(buf, 8)?;
    if seq == 0 || (seq & 1) != 0 {
        return None;
    }
    let s5_slp_typa = buf[6] & 0x7;
    let s5_slp_typb = buf[7] & 0x7;
    let flags = get_u32(buf, 12)?;
    let snapshot_id = get_u64(buf, 16)?;
    let packed_ticks = get_u64(buf, 24)?;
    let updated_ticks = packed_ticks & 0x0000_FFFF_FFFF_FFFF;
    let battery_count = (((packed_ticks >> 48) & 0xFF) as usize).min(MAX_BATTERIES);
    let thermal_count = (((packed_ticks >> 56) & 0xFF) as usize).min(MAX_THERMAL_ZONES);

    let mut out = PowerSnapshot {
        seq,
        flags,
        s5_slp_typa,
        s5_slp_typb,
        battery_count: battery_count as u8,
        thermal_count: thermal_count as u8,
        snapshot_id,
        updated_ticks,
        batteries: [BatteryRecord::default(); MAX_BATTERIES],
        thermals: [ThermalRecord::default(); MAX_THERMAL_ZONES],
    };

    for idx in 0..battery_count {
        let base = HEADER_BYTES + idx * BATTERY_RECORD_BYTES;
        let mut name = [0u8; 8];
        let mut model = [0u8; 24];
        let mut oem = [0u8; 16];
        name.copy_from_slice(&buf[base + 32..base + 40]);
        model.copy_from_slice(&buf[base + 40..base + 64]);
        oem.copy_from_slice(&buf[base + 64..base + 80]);
        out.batteries[idx] = BatteryRecord {
            slot: buf[base],
            present: buf[base + 1] != 0,
            state: BatteryState::from_u8(buf[base + 2]),
            capacity_pct: buf[base + 3],
            design_capacity_mwh: get_u32(buf, base + 4)?,
            full_charge_capacity_mwh: get_u32(buf, base + 8)?,
            remaining_capacity_mwh: get_u32(buf, base + 12)?,
            present_rate_mw: get_u32(buf, base + 16)?,
            design_voltage_mv: get_u32(buf, base + 20)?,
            present_voltage_mv: get_u32(buf, base + 24)?,
            eta_minutes: get_u32(buf, base + 28)?,
            name,
            model,
            oem,
            diag: buf[base + 80],
        };
    }

    let thm_start = HEADER_BYTES + MAX_BATTERIES * BATTERY_RECORD_BYTES;
    for idx in 0..thermal_count {
        let base = thm_start + idx * THERMAL_RECORD_BYTES;
        let mut label = [0u8; 12];
        label.copy_from_slice(&buf[base + 20..base + 32]);
        out.thermals[idx] = ThermalRecord {
            source: ThermalSource::from_u8(buf[base]),
            flags: buf[base + 1],
            temp_mc: get_i32(buf, base + 4)?,
            crit_mc: get_i32(buf, base + 8)?,
            hot_mc: get_i32(buf, base + 12)?,
            psv_mc: get_i32(buf, base + 16)?,
            label,
        };
    }

    Some(out)
}

/// Capability-gated power transition action for [`crate::Syscall::PowerTransition`].
#[repr(u8)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PowerTransitionAction {
    /// Halt all CPUs without powering off (`hard_halt` equivalent).
    Halt = 0,
    /// Halt all CPUs and enter ACPI `S5` soft-off using `slp_typa` / `slp_typb`.
    PowerOffS5 = 1,
    /// Halt all CPUs and trigger hardware platform reset (`FADT RESET_REG` -> `0xCF9` -> `8042` -> triple fault).
    Reboot = 2,
}

impl PowerTransitionAction {
    /// Decode raw byte into [`PowerTransitionAction`].
    pub const fn from_u8(raw: u8) -> Option<Self> {
        match raw {
            0 => Some(Self::Halt),
            1 => Some(Self::PowerOffS5),
            2 => Some(Self::Reboot),
            _ => None,
        }
    }
}

/// Pack `(action, s5_valid, slp_typa, slp_typb)` into a single `u64` argument
/// for [`crate::Syscall::PowerTransition`].
pub const fn pack_power_transition(
    action: PowerTransitionAction,
    s5_valid: bool,
    slp_typa: u8,
    slp_typb: u8,
) -> u64 {
    (action as u64)
        | ((s5_valid as u64) << 8)
        | (((slp_typa & 0x7) as u64) << 16)
        | (((slp_typb & 0x7) as u64) << 24)
}

/// Unpack a `u64` argument passed to [`crate::Syscall::PowerTransition`].
pub const fn unpack_power_transition(packed: u64) -> Option<(PowerTransitionAction, bool, u8, u8)> {
    // Reject any unknown high bits so malformed callers fail closed.
    if (packed & !0x0000_0000_0707_01FF) != 0 {
        return None;
    }
    let Some(action) = PowerTransitionAction::from_u8((packed & 0xFF) as u8) else {
        return None;
    };
    let s5_valid = ((packed >> 8) & 1) != 0;
    let slp_typa = ((packed >> 16) & 0x7) as u8;
    let slp_typb = ((packed >> 24) & 0x7) as u8;
    Some((action, s5_valid, slp_typa, slp_typb))
}

/// Pack `(s5_valid, slp_typa, slp_typb)` into a `u32` IPC detail word.
pub const fn pack_s5_detail(s5_valid: bool, slp_typa: u8, slp_typb: u8) -> u32 {
    ((slp_typa & 0x7) as u32) | (((slp_typb & 0x7) as u32) << 8) | ((s5_valid as u32) << 16)
}

/// Unpack `(s5_valid, slp_typa, slp_typb)` from a `u32` IPC detail word.
pub const fn unpack_s5_detail(detail: u32) -> (bool, u8, u8) {
    let slp_typa = (detail & 0x7) as u8;
    let slp_typb = ((detail >> 8) & 0x7) as u8;
    let s5_valid = ((detail >> 16) & 1) != 0;
    (s5_valid, slp_typa, slp_typb)
}

/// Read-only CPU thermal telemetry returned by [`crate::Syscall::SystemCpuThermal`].
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct CpuThermalInfo {
    /// Non-zero when hardware MSR Digital Thermal Sensor reported a valid reading.
    pub valid: u8,
    /// Sensor kind (`3 = CpuIntelDts`, `0 = None`).
    pub source: u8,
    /// CPU family from `CPUID(1).EAX`.
    pub cpu_family: u8,
    /// Non-zero when `CPUID(1).ECX[31]` hypervisor bit is set.
    pub hypervisor: u8,
    /// Package or core temperature in millidegrees Celsius.
    pub temp_mc: i32,
    /// `TjMax` target temperature in millidegrees Celsius (`0` if unknown).
    pub tjmax_mc: i32,
    /// Reserved (`0`).
    pub reserved: u32,
}

fn put_u16(buf: &mut [u8], off: usize, v: u16) {
    buf[off..off + 2].copy_from_slice(&v.to_le_bytes());
}

fn put_u32(buf: &mut [u8], off: usize, v: u32) {
    buf[off..off + 4].copy_from_slice(&v.to_le_bytes());
}

fn put_i32(buf: &mut [u8], off: usize, v: i32) {
    buf[off..off + 4].copy_from_slice(&v.to_le_bytes());
}

fn put_u64(buf: &mut [u8], off: usize, v: u64) {
    buf[off..off + 8].copy_from_slice(&v.to_le_bytes());
}

fn get_u16(buf: &[u8], off: usize) -> Option<u16> {
    let b = buf.get(off..off + 2)?;
    Some(u16::from_le_bytes([b[0], b[1]]))
}

fn get_u32(buf: &[u8], off: usize) -> Option<u32> {
    let b = buf.get(off..off + 4)?;
    Some(u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
}

fn get_i32(buf: &[u8], off: usize) -> Option<i32> {
    let b = buf.get(off..off + 4)?;
    Some(i32::from_le_bytes([b[0], b[1], b[2], b[3]]))
}

fn get_u64(buf: &[u8], off: usize) -> Option<u64> {
    let b = buf.get(off..off + 8)?;
    Some(u64::from_le_bytes([
        b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7],
    ]))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn snapshot_roundtrip_and_seqlock_reject_odd() {
        let mut snap = PowerSnapshot {
            seq: 2,
            flags: FLAG_AC_PRESENT | FLAG_AC_ONLINE | FLAG_S5_AVAILABLE,
            s5_slp_typa: 5,
            s5_slp_typb: 0,
            battery_count: 1,
            thermal_count: 1,
            snapshot_id: 7,
            updated_ticks: 123_456,
            ..PowerSnapshot::default()
        };
        let mut bat = BatteryRecord {
            slot: 0,
            present: true,
            state: BatteryState::Charging,
            capacity_pct: 84,
            design_capacity_mwh: 50_000,
            full_charge_capacity_mwh: 48_500,
            remaining_capacity_mwh: 40_740,
            present_rate_mw: 18_500,
            design_voltage_mv: 11_550,
            present_voltage_mv: 12_100,
            eta_minutes: 25,
            ..BatteryRecord::default()
        };
        copy_ascii_label(&mut bat.name, b"BAT0");
        copy_ascii_label(&mut bat.model, b"YL51A5-50WH");
        copy_ascii_label(&mut bat.oem, b"Infinix");
        snap.batteries[0] = bat;

        let mut thm = ThermalRecord {
            source: ThermalSource::AcpiThermalZone,
            flags: 0,
            temp_mc: 46_850,
            crit_mc: 105_000,
            hot_mc: 98_000,
            psv_mc: 85_000,
            label: [0; 12],
        };
        copy_ascii_label(&mut thm.label, b"TZ0");
        snap.thermals[0] = thm;

        let mut buf = [0u8; VMO_BYTES];
        assert_eq!(encode_snapshot(&snap, 2, &mut buf), Some(PAYLOAD_BYTES));
        let decoded = decode_snapshot(&buf);
        assert_eq!(decoded, Some(snap));
        if let Some(d) = decoded {
            assert_eq!(d.batteries[0].name_str(), "BAT0");
            assert_eq!(d.batteries[0].model_str(), "YL51A5-50WH");
            assert_eq!(d.thermals[0].label_str(), "TZ0");
        }

        // Odd sequence number indicates writer in progress and must be rejected.
        put_u32(&mut buf, 8, 3);
        assert!(decode_snapshot(&buf).is_none());
    }

    #[test]
    fn battery_diag_and_thermal_flags_roundtrip() {
        let mut snap = PowerSnapshot {
            seq: 2,
            flags: FLAG_AC_PRESENT,
            s5_slp_typa: 0,
            s5_slp_typb: 0,
            battery_count: 1,
            thermal_count: 1,
            snapshot_id: 9,
            updated_ticks: 42,
            ..PowerSnapshot::default()
        };
        // Degraded battery: inserted per optimistic policy but only _STA
        // answered — capacities unknown.
        snap.batteries[0] = BatteryRecord {
            slot: 0,
            present: true,
            state: BatteryState::Unknown,
            capacity_pct: BATTERY_PCT_UNKNOWN,
            eta_minutes: BATTERY_ETA_UNKNOWN,
            diag: BAT_DIAG_STA_OK | BAT_DIAG_STA_PRESENT,
            ..BatteryRecord::default()
        };
        // Thermal zone with unknown _TMP but a valid critical trip point.
        snap.thermals[0] = ThermalRecord {
            source: ThermalSource::AcpiThermalZone,
            flags: THERMAL_FLAG_CRIT_VALID,
            temp_mc: 0,
            crit_mc: 105_000,
            hot_mc: 0,
            psv_mc: 0,
            label: [0; 12],
        };

        let mut buf = [0u8; VMO_BYTES];
        assert_eq!(encode_snapshot(&snap, 2, &mut buf), Some(PAYLOAD_BYTES));
        let decoded = decode_snapshot(&buf);
        assert_eq!(decoded, Some(snap));
        if let Some(d) = decoded {
            assert!(d.batteries[0].degraded());
            assert!(!d.thermals[0].temp_valid());
            assert_eq!(d.thermals[0].crit_mc, 105_000);
        }
    }

    #[test]
    fn full_diag_battery_is_not_degraded() {
        let bat = BatteryRecord {
            present: true,
            diag: BAT_DIAG_STA_OK | BAT_DIAG_STA_PRESENT | BAT_DIAG_INFO_OK | BAT_DIAG_BST_OK,
            ..BatteryRecord::default()
        };
        assert!(!bat.degraded());
        let absent = BatteryRecord {
            present: false,
            diag: BAT_DIAG_STA_OK,
            ..BatteryRecord::default()
        };
        assert!(!absent.degraded());
    }

    #[test]
    fn power_transition_pack_unpack_fail_closed() {
        let packed = pack_power_transition(PowerTransitionAction::PowerOffS5, true, 5, 5);
        assert_eq!(
            unpack_power_transition(packed),
            Some((PowerTransitionAction::PowerOffS5, true, 5, 5))
        );
        let reboot = pack_power_transition(PowerTransitionAction::Reboot, false, 0, 0);
        assert_eq!(
            unpack_power_transition(reboot),
            Some((PowerTransitionAction::Reboot, false, 0, 0))
        );
        assert_eq!(unpack_power_transition(99), None);
        assert_eq!(unpack_power_transition(1 << 40), None);
    }
}
