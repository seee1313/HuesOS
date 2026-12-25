//! `/bin/acpi.elf` — laptop battery, AC adapter, CPU/ACPI thermal, power-state,
//! and firmware table inspector.
//!
//! Usage:
//! - `acpi` / `acpi -V`  — battery, AC adapter, thermal zones, and S5/reset state
//! - `acpi -b`           — battery telemetry only
//! - `acpi -a`           — AC adapter status only
//! - `acpi -t`           — CPU & ACPI thermal sensors only
//! - `acpi --tsv`        — structured TSV table for `hsh` pipelines (`acpi --tsv | where ...`)
//! - `acpi --tables`     — firmware ACPI table archive (`sig\trev\tphys_addr\t...`)

#![no_std]
#![no_main]

extern crate alloc;

use alloc::format;
use huesos_abi::power::{
    BatteryState, ThermalSource, BATTERY_ETA_UNKNOWN, BATTERY_PCT_UNKNOWN, BAT_DIAG_BST_OK,
    BAT_DIAG_INFO_OK, BAT_DIAG_STA_OK, THERMAL_FLAG_CRIT_VALID,
};
use huesos_coreutils as cu;

cu::coreutil_entry!(run);

fn run() -> i32 {
    let args = cu::collect_args();
    let mut only_bat = false;
    let mut only_ac = false;
    let mut only_therm = false;
    let mut verbose = false;
    let mut tsv = false;
    let mut tables = false;

    for arg in &args {
        match arg.as_str() {
            "-h" | "--help" => {
                cu::outln("usage: acpi [-V|-b|-a|-t|--tsv|--tables]");
                return 0;
            }
            "tables" | "--tables" => tables = true,
            "--tsv" => tsv = true,
            "-V" | "--everything" => verbose = true,
            "-b" | "--battery" => only_bat = true,
            "-a" | "--ac-adapter" => only_ac = true,
            "-t" | "--thermal" => only_therm = true,
            _ => {}
        }
    }

    if tables {
        return cu::run_registry_query("acpi", b"query:acpi");
    }

    if let Err(code) = cu::check_query_ro() {
        return code;
    }
    let Some(reg) = cu::take_registry() else {
        cu::errln("acpi: DriverManager query channel unavailable");
        return 1;
    };

    let snap = match libcanvas::system::query_power(&reg) {
        Ok(s) => s,
        Err(err) => {
            cu::errln(&format!("acpi: query:power failed: {}", err.as_str()));
            return 1;
        }
    };

    if tsv {
        cu::outln("device\tkind\tstate\tvalue\tdetail");
        if snap.ac_present() {
            let (ac_state, ac_val) = if !snap.ac_psr_ok() {
                ("unknown", alloc::string::String::from("unknown"))
            } else if snap.ac_online() {
                ("online", alloc::string::String::from("1"))
            } else {
                ("offline", alloc::string::String::from("0"))
            };
            cu::outln(&format!("ADP0\tac\t{}\t{}\t-", ac_state, ac_val));
        }
        let bcount = usize::from(snap.battery_count).min(snap.batteries.len());
        for bat in snap.batteries.iter().take(bcount) {
            let pct = if bat.capacity_pct != BATTERY_PCT_UNKNOWN {
                format!("{}%", bat.capacity_pct)
            } else {
                alloc::string::String::from("unknown")
            };
            cu::outln(&format!(
                "{}\tbattery\t{}\t{}\t{}mWh/{}mWh {}mW {}mV",
                bat.name_str(),
                bat.state.label(),
                pct,
                bat.remaining_capacity_mwh,
                bat.full_charge_capacity_mwh,
                bat.present_rate_mw,
                bat.present_voltage_mv
            ));
        }
        let tcount = usize::from(snap.thermal_count).min(snap.thermals.len());
        for tz in snap.thermals.iter().take(tcount) {
            let src = match tz.source {
                ThermalSource::CpuAmdZenSmn => "amd-smn",
                ThermalSource::CpuIntelDts => "intel-dts",
                ThermalSource::AcpiThermalZone => "acpi-tz",
                ThermalSource::None => "none",
            };
            let (state_tok, temp_tok) = if tz.temp_valid() {
                (
                    "ok",
                    format!("{}.{}C", tz.temp_mc / 1000, (tz.temp_mc.abs() % 1000) / 100),
                )
            } else {
                ("unknown", alloc::string::String::from("unknown"))
            };
            let crit_tok = if tz.flags & THERMAL_FLAG_CRIT_VALID != 0 {
                format!("{}.{}C", tz.crit_mc / 1000, (tz.crit_mc.abs() % 1000) / 100)
            } else {
                alloc::string::String::from("unknown")
            };
            cu::outln(&format!(
                "{}\t{}\t{}\t{}\tcrit={}",
                tz.label_str(),
                src,
                state_tok,
                temp_tok,
                crit_tok
            ));
        }
        return 0;
    }

    let show_all = !only_bat && !only_ac && !only_therm;
    let mut printed_any = false;

    if show_all || only_bat {
        let bcount = usize::from(snap.battery_count).min(snap.batteries.len());
        for (idx, bat) in snap.batteries.iter().take(bcount).enumerate() {
            printed_any = true;
            if !bat.present {
                cu::outln(&format!(
                    "Battery {} ({}): not present",
                    idx,
                    bat.name_str()
                ));
                continue;
            }
            let pct = if bat.capacity_pct != BATTERY_PCT_UNKNOWN {
                format!("{}%", bat.capacity_pct)
            } else {
                alloc::string::String::from("?%")
            };
            let eta = if bat.eta_minutes != BATTERY_ETA_UNKNOWN && bat.eta_minutes > 0 {
                match bat.state {
                    BatteryState::Discharging | BatteryState::Critical => format!(
                        ", {:02}:{:02}:00 remaining",
                        bat.eta_minutes / 60,
                        bat.eta_minutes % 60
                    ),
                    BatteryState::Charging => format!(
                        ", {:02}:{:02}:00 until charged",
                        bat.eta_minutes / 60,
                        bat.eta_minutes % 60
                    ),
                    _ => alloc::string::String::new(),
                }
            } else {
                alloc::string::String::new()
            };
            let w_whole = bat.present_rate_mw / 1000;
            let w_frac = (bat.present_rate_mw % 1000) / 10;
            let rem_wh = bat.remaining_capacity_mwh / 1000;
            let rem_wh_f = (bat.remaining_capacity_mwh % 1000) / 10;
            let full_wh = bat.full_charge_capacity_mwh / 1000;
            let full_wh_f = (bat.full_charge_capacity_mwh % 1000) / 10;
            let v_whole = bat.present_voltage_mv / 1000;
            let v_frac = (bat.present_voltage_mv % 1000) / 10;
            cu::outln(&format!(
                "Battery {} ({}): {}, {}{} ({}.{:02} W, {}.{:02} / {}.{:02} Wh, {}.{:02} V)",
                idx,
                bat.name_str(),
                bat.state.label(),
                pct,
                eta,
                w_whole,
                w_frac,
                rem_wh,
                rem_wh_f,
                full_wh,
                full_wh_f,
                v_whole,
                v_frac
            ));
            if bat.degraded() {
                let mut missing = alloc::vec::Vec::new();
                if bat.diag & BAT_DIAG_STA_OK == 0 {
                    missing.push("_STA");
                }
                if bat.diag & BAT_DIAG_INFO_OK == 0 {
                    missing.push("_BIF/_BIX");
                }
                if bat.diag & BAT_DIAG_BST_OK == 0 {
                    missing.push("_BST");
                }
                cu::outln(&format!(
                    "Battery {} ({}): degraded — firmware did not answer: {}",
                    idx,
                    bat.name_str(),
                    missing.join(", ")
                ));
            }
            if verbose && bat.design_capacity_mwh > 0 {
                let des_wh = bat.design_capacity_mwh / 1000;
                let des_wh_f = (bat.design_capacity_mwh % 1000) / 10;
                let health = (u64::from(bat.full_charge_capacity_mwh) * 100)
                    / u64::from(bat.design_capacity_mwh.max(1));
                cu::outln(&format!(
                    "Battery {} ({}): design capacity {}.{:02} Wh, last full {}.{:02} Wh ({}% health) {} {}",
                    idx,
                    bat.name_str(),
                    des_wh,
                    des_wh_f,
                    full_wh,
                    full_wh_f,
                    health,
                    bat.oem_str(),
                    bat.model_str()
                ));
            }
        }
        if only_bat && bcount == 0 {
            cu::outln("No battery information available (no PNP0C0A device in ACPI namespace)");
            printed_any = true;
        }
    }

    if only_ac || (show_all && snap.ac_present()) {
        printed_any = true;
        let st = if !snap.ac_present() {
            "not present"
        } else if !snap.ac_psr_ok() {
            "present (state unknown — firmware _PSR failed)"
        } else if snap.ac_online() {
            "on-line"
        } else {
            "off-line"
        };
        cu::outln(&format!("Adapter 0: {}", st));
    }

    if show_all || only_therm {
        let tcount = usize::from(snap.thermal_count).min(snap.thermals.len());
        for (idx, tz) in snap.thermals.iter().take(tcount).enumerate() {
            printed_any = true;
            let src = match tz.source {
                ThermalSource::CpuAmdZenSmn => "AMD SMN",
                ThermalSource::CpuIntelDts => "Intel DTS",
                ThermalSource::AcpiThermalZone => "ACPI TZ",
                ThermalSource::None => "Sensor",
            };
            let crit_str = if tz.flags & THERMAL_FLAG_CRIT_VALID != 0 {
                format!(
                    " (crit = {}.{} C)",
                    tz.crit_mc / 1000,
                    (tz.crit_mc.abs() % 1000) / 100
                )
            } else {
                alloc::string::String::new()
            };
            if tz.temp_valid() {
                cu::outln(&format!(
                    "Thermal {} ({} / {}): ok, {}.{} degrees C{}",
                    idx,
                    tz.label_str(),
                    src,
                    tz.temp_mc / 1000,
                    (tz.temp_mc.abs() % 1000) / 100,
                    crit_str
                ));
            } else {
                cu::outln(&format!(
                    "Thermal {} ({} / {}): temperature unknown (firmware _TMP failed){}",
                    idx,
                    tz.label_str(),
                    src,
                    crit_str
                ));
            }
        }
        if only_therm && tcount == 0 {
            cu::outln("No thermal sensor information available");
            printed_any = true;
        }
    }

    if show_all || verbose {
        printed_any = true;
        let s5 = if snap.s5_available() {
            format!("S5 (slp_typ={}/{})", snap.s5_slp_typa, snap.s5_slp_typb)
        } else {
            let diag = snap.s5_diag();
            let code = snap.s5_status_code();
            if code != 0 {
                format!(
                    "S5 unavailable ({}: {})",
                    diag.label(),
                    huesos_abi::power::uacpi_status_name(code)
                )
            } else {
                format!("S5 unavailable ({})", diag.label())
            }
        };
        let reset = if snap.reset_reg_available() {
            "FADT RESET_REG"
        } else {
            "0xCF9/8042 reset"
        };
        let ec = if snap.ec_active() {
            "EC active"
        } else {
            "no EC"
        };
        cu::outln(&format!("Power states: {}, {}, {}", s5, reset, ec));
    }

    if !printed_any {
        cu::outln("No ACPI power/thermal devices reported (try `acpi --tables`)");
    }
    0
}
