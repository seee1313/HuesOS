//! Laptop power, battery (`PNP0C0A`), AC adapter (`ACPI0003`), thermal zone,
//! and `\_S5_` telemetry collection over the isolated Ring-3 uACPI namespace.

use crate::namespace::{AML_LOOP_TIMEOUT_SECS, AML_MAX_STACK_DEPTH};
use huesos_abi::power::{
    BatteryRecord, BatteryState, PowerSnapshot, S5DiagReason, ThermalRecord, ThermalSource,
    BATTERY_ETA_UNKNOWN, BATTERY_PCT_UNKNOWN, FLAG_AC_ONLINE, FLAG_AC_PRESENT, FLAG_AC_PSR_OK,
    FLAG_EC_ACTIVE, FLAG_HPWR_PUBLISHED, FLAG_RESET_REG_AVAILABLE, FLAG_S5_AVAILABLE, MAX_BATTERIES,
    MAX_THERMAL_ZONES,
};

#[repr(C)]
#[derive(Clone, Copy)]
struct RawBattery {
    present: u8,
    state: u8,
    power_unit: u8,
    diag: u8,
    design_capacity: u32,
    full_charge_capacity: u32,
    remaining_capacity: u32,
    present_rate: u32,
    design_voltage: u32,
    present_voltage: u32,
    name: [u8; 8],
    model: [u8; 24],
    oem: [u8; 16],
}

impl RawBattery {
    const fn zero() -> Self {
        Self {
            present: 0,
            state: 0,
            power_unit: 0,
            diag: 0,
            design_capacity: 0,
            full_charge_capacity: 0,
            remaining_capacity: 0,
            present_rate: 0,
            design_voltage: 0,
            present_voltage: 0,
            name: [0; 8],
            model: [0; 24],
            oem: [0; 16],
        }
    }
}

#[repr(C)]
#[derive(Clone, Copy)]
struct RawThermal {
    temp_mc: i32,
    crit_mc: i32,
    hot_mc: i32,
    psv_mc: i32,
    flags: u8,
    _pad: u8,
    _pad2: u16,
    label: [u8; 12],
}

impl RawThermal {
    const fn zero() -> Self {
        Self {
            temp_mc: 0,
            crit_mc: 0,
            hot_mc: 0,
            psv_mc: 0,
            flags: 0,
            _pad: 0,
            _pad2: 0,
            label: [0; 12],
        }
    }
}

/// Mirrors `HUES_AC_DIAG_PSR_OK` in `uacpi_shim.c`.
const AC_DIAG_PSR_OK: u8 = 1 << 0;

#[repr(C)]
struct RawPowerOut {
    ac_present: u8,
    ac_online: u8,
    s5_available: u8,
    s5_slp_typa: u8,
    s5_slp_typb: u8,
    reset_reg_available: u8,
    ec_active: u8,
    battery_count: u8,
    thermal_count: u8,
    s5_diag: u8,
    s5_status_code: u8,
    ac_diag: u8,
    _pad: [u8; 4],
    batteries: [RawBattery; MAX_BATTERIES],
    thermals: [RawThermal; MAX_THERMAL_ZONES],
}

impl RawPowerOut {
    const fn zero() -> Self {
        Self {
            ac_present: 0,
            ac_online: 0,
            s5_available: 0,
            s5_slp_typa: 0,
            s5_slp_typb: 0,
            reset_reg_available: 0,
            ec_active: 0,
            battery_count: 0,
            thermal_count: 0,
            s5_diag: 0,
            s5_status_code: 0,
            ac_diag: 0,
            _pad: [0; 4],
            batteries: [RawBattery::zero(); MAX_BATTERIES],
            thermals: [RawThermal::zero(); MAX_THERMAL_ZONES],
        }
    }
}

extern "C" {
    fn hues_uacpi_collect_power(
        loop_timeout_secs: u32,
        max_stack_depth: u32,
        out: *mut RawPowerOut,
    ) -> i32;
}

fn normalize_unit_to_mw(raw: u32, power_unit: u8, ref_mv: u32) -> u32 {
    if power_unit == 0 || raw == 0 {
        return raw;
    }
    let mv = if (3_000..=30_000).contains(&ref_mv) {
        u64::from(ref_mv)
    } else {
        11_100
    };
    u32::try_from((u64::from(raw).saturating_mul(mv)) / 1_000).unwrap_or(u32::MAX)
}

/// Result of probing `\_S5_` directly after `uacpi_namespace_load()` without
/// invoking EC initialization or AC/battery/thermal methods.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct S5ProbeResult {
    /// True when `\_S5_` resolved to valid `SLP_TYPa`/`SLP_TYPb` values.
    pub available: bool,
    /// `SLP_TYPa` (`0..=7`).
    pub slp_typa: u8,
    /// `SLP_TYPb` (`0..=7`).
    pub slp_typb: u8,
    /// Diagnostic reason when `available == false`.
    pub diag: S5DiagReason,
    /// Compact uACPI status code encoded by `hues_encode_status_u8`.
    pub status_code: u8,
}

const HUES_POWER_S5_ONLY_BIT: u32 = 1 << 31;

fn collect_raw(s5_only: bool) -> Option<RawPowerOut> {
    let mut raw = RawPowerOut::zero();
    let timeout = if s5_only {
        AML_LOOP_TIMEOUT_SECS | HUES_POWER_S5_ONLY_BIT
    } else {
        AML_LOOP_TIMEOUT_SECS
    };
    // SAFETY: `raw` is a stack-owned `#[repr(C)]` struct matching `struct HuesPowerOut`
    // in `uacpi_shim.c`; caller invokes this only after `load_namespace` succeeded.
    let status = unsafe { hues_uacpi_collect_power(timeout, AML_MAX_STACK_DEPTH, &mut raw) };
    if status != 0 {
        return None;
    }
    Some(raw)
}

/// Raw-AML recovery used when the namespace probe cannot resolve `\_S5_`:
/// scan the sealed archive's DSDT/SSDT blobs with the bounded scanner shared
/// with the kernel fallback.
fn s5_from_raw_aml() -> Option<S5ProbeResult> {
    let (typa, typb) = crate::archive::find_s5_in_archive()?;
    Some(S5ProbeResult {
        available: true,
        slp_typa: typa,
        slp_typb: typb,
        diag: S5DiagReason::Ok,
        status_code: 0,
    })
}

/// Probe `\_S5_` (and cached pre-init values) without initializing the EC or
/// polling AC/battery/thermal objects. Falls back to the raw archive AML scan
/// when the namespace probe cannot resolve `\_S5_` (or the shim call fails).
pub fn probe_loaded_s5() -> S5ProbeResult {
    let Some(raw) = collect_raw(true) else {
        return s5_from_raw_aml().unwrap_or(S5ProbeResult {
            diag: S5DiagReason::EvalError,
            ..S5ProbeResult::default()
        });
    };
    let available = raw.s5_available != 0;
    let result = S5ProbeResult {
        available,
        slp_typa: raw.s5_slp_typa & 0x7,
        slp_typb: raw.s5_slp_typb & 0x7,
        diag: if available {
            S5DiagReason::Ok
        } else {
            S5DiagReason::from_u8(raw.s5_diag)
        },
        status_code: if available { 0 } else { raw.s5_status_code },
    };
    if result.available {
        result
    } else {
        s5_from_raw_aml().unwrap_or(result)
    }
}

/// Poll the initialized uACPI namespace for AC adapter, Control-Method Battery,
/// `ThermalZone`, and `\_S5_` state, producing a normalized [`PowerSnapshot`].
pub fn collect_power_snapshot(snapshot_id: u64, updated_ticks: u64) -> Option<PowerSnapshot> {
    let raw = collect_raw(false)?;

    let mut flags = FLAG_HPWR_PUBLISHED;
    if raw.ac_present != 0 {
        flags |= FLAG_AC_PRESENT;
    }
    if raw.ac_diag & AC_DIAG_PSR_OK != 0 {
        flags |= FLAG_AC_PSR_OK;
    }
    if raw.ac_online != 0 {
        flags |= FLAG_AC_ONLINE;
    }
    if raw.s5_available != 0 {
        flags |= FLAG_S5_AVAILABLE;
    }
    if raw.reset_reg_available != 0 {
        flags |= FLAG_RESET_REG_AVAILABLE;
    }
    if raw.ec_active != 0 {
        flags |= FLAG_EC_ACTIVE;
    }

    let bat_count = usize::from(raw.battery_count).min(MAX_BATTERIES);
    let thm_count = usize::from(raw.thermal_count).min(MAX_THERMAL_ZONES);
    let mut snap = PowerSnapshot {
        seq: 0,
        flags,
        s5_slp_typa: raw.s5_slp_typa & 0x7,
        s5_slp_typb: raw.s5_slp_typb & 0x7,
        battery_count: bat_count as u8,
        thermal_count: thm_count as u8,
        snapshot_id,
        updated_ticks,
        batteries: [BatteryRecord::default(); MAX_BATTERIES],
        thermals: [ThermalRecord::default(); MAX_THERMAL_ZONES],
    };
    let s5_reason = if raw.s5_available != 0 {
        S5DiagReason::Ok
    } else {
        S5DiagReason::from_u8(raw.s5_diag)
    };
    let s5_code = if raw.s5_available != 0 {
        0
    } else {
        raw.s5_status_code
    };
    snap.set_s5_diag(s5_reason, s5_code);

    for (idx, rbat) in raw.batteries.iter().take(bat_count).enumerate() {
        let present = rbat.present != 0;
        let ref_mv = if rbat.design_voltage != 0 {
            rbat.design_voltage
        } else {
            rbat.present_voltage
        };
        let design_mwh = normalize_unit_to_mw(rbat.design_capacity, rbat.power_unit, ref_mv);
        let full_mwh_raw = normalize_unit_to_mw(rbat.full_charge_capacity, rbat.power_unit, ref_mv);
        let full_mwh = if full_mwh_raw != 0 {
            full_mwh_raw
        } else {
            design_mwh
        };
        let rem_mwh = normalize_unit_to_mw(rbat.remaining_capacity, rbat.power_unit, ref_mv);
        let rate_mw = normalize_unit_to_mw(rbat.present_rate, rbat.power_unit, ref_mv);

        let capacity_pct = if present && full_mwh > 0 {
            let pct = (u64::from(rem_mwh).saturating_mul(100) + u64::from(full_mwh / 2))
                / u64::from(full_mwh);
            pct.min(100) as u8
        } else {
            BATTERY_PCT_UNKNOWN
        };

        let state = if !present {
            BatteryState::Unknown
        } else if (rbat.state & 0x04) != 0 {
            BatteryState::Critical
        } else if (rbat.state & 0x01) != 0 {
            BatteryState::Discharging
        } else if (rbat.state & 0x02) != 0 {
            BatteryState::Charging
        } else if raw.ac_online != 0 || capacity_pct >= 98 {
            BatteryState::Full
        } else {
            BatteryState::Unknown
        };

        let eta_minutes = if rate_mw >= 100 {
            match state {
                BatteryState::Discharging | BatteryState::Critical => {
                    u32::try_from((u64::from(rem_mwh) * 60) / u64::from(rate_mw))
                        .unwrap_or(BATTERY_ETA_UNKNOWN)
                }
                BatteryState::Charging if full_mwh > rem_mwh => {
                    u32::try_from((u64::from(full_mwh - rem_mwh) * 60) / u64::from(rate_mw))
                        .unwrap_or(BATTERY_ETA_UNKNOWN)
                }
                _ => BATTERY_ETA_UNKNOWN,
            }
        } else {
            BATTERY_ETA_UNKNOWN
        };

        snap.batteries[idx] = BatteryRecord {
            slot: idx as u8,
            present,
            state,
            capacity_pct,
            design_capacity_mwh: design_mwh,
            full_charge_capacity_mwh: full_mwh,
            remaining_capacity_mwh: rem_mwh,
            present_rate_mw: rate_mw,
            design_voltage_mv: rbat.design_voltage,
            present_voltage_mv: rbat.present_voltage,
            eta_minutes,
            name: rbat.name,
            model: rbat.model,
            oem: rbat.oem,
            diag: rbat.diag,
        };
    }

    for (idx, rtz) in raw.thermals.iter().take(thm_count).enumerate() {
        snap.thermals[idx] = ThermalRecord {
            source: ThermalSource::AcpiThermalZone,
            flags: rtz.flags,
            temp_mc: rtz.temp_mc,
            crit_mc: rtz.crit_mc,
            hot_mc: rtz.hot_mc,
            psv_mc: rtz.psv_mc,
            label: rtz.label,
        };
    }

    Some(snap)
}
