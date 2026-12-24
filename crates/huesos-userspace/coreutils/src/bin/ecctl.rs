//! `/bin/ecctl.elf` — EC discovery and control console (PR-3/PR-4/BIG-EC).
//!
//! Talks the [`huesos_ec_proto::ctl`] protocol to `driver-host-ec`
//! through the `ec-ctl` channel the DriverManager registry hands out.
//! Discovery: the chip-ID identification block (`0x20..=0x2F` index
//! window) and a read-only EC RAM sweep. Control: raw RAM cell
//! reads/writes plus the named operations of the REAL Infinix YL51A5
//! register map — manual fan duty (`0x4B`/`0x4F`, 0..=200, with a
//! 60 s driver-side guard that restores auto mode), factory fan
//! turbo, auto restore, sensors (big-endian RPM + CPU/NTC1/NTC2),
//! charge limit (`0x93`), S5 wake alarm (`0xE6`/`0xE7`), the factory
//! LED mailbox (`0x32`+`0x30=0x21`), Fn-Lock (`0x11`), the deferred EC
//! reset (`0x1F=0xAA`) and GodMode READS (`gm-read`).
//!
//! **EC flash is never written**: this wire speaks only `RD_EC`/
//! `WR_EC` RAM ops, config-window identification reads and GodMode
//! reads — it has no flash command and no GodMode write by
//! construction. The driver logs every write it executes.
//!
//! Usage:
//! - `ecctl`               — chip-ID block and RAM sweep (default)
//! - `ecctl id`            — chip-ID block only
//! - `ecctl dump`          — RAM sweep only (alias: `sweep`)
//! - `ecctl get <addr>`    — read one RAM cell (hex address)
//! - `ecctl set <addr> <val>` — write one RAM cell (hex, full control)
//! - `ecctl fan <0..200>`  — manual fan duty (guard restores auto in 60 s)
//! - `ecctl fan auto`      — restore automatic fan mode
//! - `ecctl fan turbo`     — factory fan turbo (guard restores auto in 60 s)
//! - `ecctl sensors`       — fan RPM + CPU/NTC1/NTC2 temperatures
//! - `ecctl charge-limit`  — read the charge limit (0x93)
//! - `ecctl charge-limit <1..100>` — set the charge limit (percent)
//! - `ecctl wake <secs>`   — arm the S5 self-wake alarm (max 655 s)
//! - `ecctl led <arg>`     — factory LED mailbox argument (hex)
//! - `ecctl fn-lock`       — toggle Fn-Lock (0x11)
//! - `ecctl ec-reset`      — arm the deferred EC reset (0x1F=0xAA; S5, AC)
//! - `ecctl gm-read <addr>`— GodMode read-only byte (hex 16-bit address)
//! - `ecctl selftest`      — sim-only control selftest

#![no_std]
#![no_main]

extern crate alloc;

use alloc::format;
use alloc::string::String;
use huesos_coreutils as cu;
use huesos_ec_proto::ctl;
use libcanvas::{Channel, ErrorCode};

cu::coreutil_entry!(run);

const USAGE: &str = concat!(
    "usage: ecctl [id|dump|get a|set a v|fan <0..200|auto|turbo>|sensors|",
    "charge-limit [1..100]|wake secs|led arg|fn-lock|ec-reset|gm-read addr|selftest]"
);

fn run() -> i32 {
    let args = cu::collect_args();
    let mut do_id = false;
    let mut do_dump = false;
    let mut request: Option<(&'static str, [u8; ctl::MAX_REQUEST_LEN], usize)> = None;
    let mut arg_iter = args.iter();
    if let Some(cmd) = arg_iter.next() {
        match cmd.as_str() {
            "-h" | "--help" => {
                cu::outln(USAGE);
                return 0;
            }
            "id" => do_id = true,
            "dump" | "sweep" => do_dump = true,
            "get" => {
                let Some(addr) = arg_iter.next().and_then(|s| parse_hex_u8(s)) else {
                    cu::errln("usage: ecctl get <hex-addr>");
                    return 1;
                };
                request = Some(("get", [ctl::REQ_READ_CELL, addr, 0], 2));
            }
            "set" => {
                let (Some(addr), Some(value)) = (
                    arg_iter.next().and_then(|s| parse_hex_u8(s)),
                    arg_iter.next().and_then(|s| parse_hex_u8(s)),
                ) else {
                    cu::errln("usage: ecctl set <hex-addr> <hex-value>");
                    return 1;
                };
                request = Some(("set", [ctl::REQ_WRITE_CELL, addr, value], 3));
            }
            "fan" => match arg_iter.next().map(String::as_str) {
                Some("auto") => request = Some(("fan-auto", [ctl::REQ_FAN_AUTO, 0, 0], 1)),
                Some("turbo") => request = Some(("fan-turbo", [ctl::REQ_FAN_TURBO, 0, 0], 1)),
                Some(text) => {
                    let Some(duty) = parse_u8(text) else {
                        cu::errln("usage: ecctl fan <0..200|auto|turbo>");
                        return 1;
                    };
                    request = Some(("fan", [ctl::REQ_WRITE_FAN, duty, 0], 2));
                }
                None => {
                    cu::errln("usage: ecctl fan <0..200|auto|turbo>");
                    return 1;
                }
            },
            "sensors" => request = Some(("sensors", [ctl::REQ_SENSORS, 0, 0], 1)),
            "charge-limit" => match arg_iter.next() {
                None => request = Some(("charge-read", [ctl::REQ_CHARGE_LIMIT_READ, 0, 0], 1)),
                Some(text) => {
                    let Some(pct) = parse_u8(text) else {
                        cu::errln("usage: ecctl charge-limit <1..100>");
                        return 1;
                    };
                    request = Some(("charge-set", [ctl::REQ_CHARGE_LIMIT_SET, pct, 0], 2));
                }
            },
            "wake" => {
                let Some(secs) = arg_iter.next().and_then(|s| parse_u16(s)) else {
                    cu::errln("usage: ecctl wake <seconds 1..655>");
                    return 1;
                };
                let be = secs.to_be_bytes();
                request = Some(("wake", [ctl::REQ_WAKE_ALARM, be[0], be[1]], 3));
            }
            "led" => {
                let Some(arg) = arg_iter.next().and_then(|s| parse_hex_u8(s)) else {
                    cu::errln("usage: ecctl led <hex-arg>");
                    return 1;
                };
                request = Some(("led", [ctl::REQ_LED, arg, 0], 2));
            }
            "fn-lock" => request = Some(("fn-lock", [ctl::REQ_FN_LOCK, 0, 0], 1)),
            "ec-reset" => request = Some(("ec-reset", [ctl::REQ_EC_RESET, 0, 0], 1)),
            "gm-read" => {
                let Some(addr) = arg_iter.next().and_then(|s| parse_hex_u16(s)) else {
                    cu::errln("usage: ecctl gm-read <hex-addr16>");
                    return 1;
                };
                let be = addr.to_be_bytes();
                request = Some(("gm-read", [ctl::REQ_GM_READ, be[0], be[1]], 3));
            }
            "selftest" => request = Some(("selftest", [ctl::REQ_SELFTEST, 0, 0], 1)),
            _ => {
                cu::errln(USAGE);
                return 1;
            }
        }
    }
    if request.is_none() && !do_id && !do_dump {
        do_id = true;
        do_dump = true;
    }

    let Some(reg) = cu::take_registry() else {
        cu::errln("ecctl: DriverManager query channel unavailable");
        return 1;
    };
    let Some(ctl_ch) = open_ctl(&reg) else {
        return 2;
    };

    if do_id {
        match exchange(&ctl_ch, &[ctl::REQ_CHIP_ID]) {
            Some(ctl::Response::ChipId(block)) => {
                let mut line = String::new();
                for byte in &block {
                    line.push_str(&format!("{:02x} ", byte));
                }
                cu::outln(&format!("[ecctl] chip-id {}", line.trim_end()));
            }
            Some(ctl::Response::Error { .. }) => {
                cu::errln("ecctl: no EC driver (discovery unavailable)");
                return 2;
            }
            _ => {
                cu::errln("ecctl: malformed chip-id response");
                return 1;
            }
        }
    }
    if do_dump {
        match exchange(&ctl_ch, &[ctl::REQ_SWEEP]) {
            Some(ctl::Response::Sweep(dump)) => {
                for row in 0..(ctl::SWEEP_LEN / 16) {
                    let mut line = String::new();
                    for cell in &dump[row * 16..row * 16 + 16] {
                        line.push_str(&format!("{:02x} ", cell));
                    }
                    cu::outln(&format!("{:02x}: {}", row * 16, line.trim_end()));
                }
                cu::outln("[ecctl] sweep 256 cells ok");
            }
            Some(ctl::Response::Error { .. }) => {
                cu::errln("ecctl: no EC driver (discovery unavailable)");
                return 2;
            }
            _ => {
                cu::errln("ecctl: malformed sweep response");
                return 1;
            }
        }
    }
    if let Some((verb, frame, len)) = request {
        return run_request(&ctl_ch, verb, &frame[..len]);
    }
    0
}

/// One control request (`get`/`set`/`fan`/…/`selftest`).
fn run_request(ctl_ch: &Channel, verb: &str, frame: &[u8]) -> i32 {
    match (verb, exchange(ctl_ch, frame)) {
        ("selftest", Some(ctl::Response::SelftestOk)) => {
            cu::outln("[ecctl] selftest ok");
            0
        }
        ("get", Some(ctl::Response::Cell { addr, value })) => {
            cu::outln(&format!("[ecctl] {:02x}={:02x}", addr, value));
            0
        }
        ("set", Some(ctl::Response::Written { addr, value })) => {
            cu::outln(&format!("[ecctl] wrote {:02x}={:02x}", addr, value));
            0
        }
        ("fan", Some(ctl::Response::Fan { addr, duty })) => {
            cu::outln(&format!(
                "[ecctl] fan manual duty={}/200 (reg {:02x}, guard restores auto in 60s)",
                duty, addr
            ));
            0
        }
        ("fan-auto", Some(ctl::Response::FanAutoOk)) => {
            cu::outln("[ecctl] fan auto mode restored");
            0
        }
        ("fan-turbo", Some(ctl::Response::FanTurboOk)) => {
            cu::outln("[ecctl] fan turbo engaged (guard restores auto in 60s)");
            0
        }
        (
            "sensors",
            Some(ctl::Response::Sensors {
                rpm,
                cpu,
                ntc1,
                ntc2,
            }),
        ) => {
            cu::outln(&format!(
                "[ecctl] sensors rpm={} cpu={}C ntc1={}C ntc2={}C",
                rpm, cpu, ntc1, ntc2
            ));
            0
        }
        ("charge-read", Some(ctl::Response::ChargeLimit { pct })) => {
            cu::outln(&format!("[ecctl] charge limit {}%", pct));
            0
        }
        ("charge-set", Some(ctl::Response::ChargeLimit { pct })) => {
            cu::outln(&format!("[ecctl] charge limit set to {}%", pct));
            0
        }
        ("wake", Some(ctl::Response::WakeAlarm { ticks })) => {
            cu::outln(&format!(
                "[ecctl] wake alarm armed: {} ms ({} ticks); counts immediately — power off now",
                u32::from(ticks) * 10,
                ticks
            ));
            0
        }
        ("led", Some(ctl::Response::Led { arg })) => {
            cu::outln(&format!("[ecctl] led mailbox arg={:02x} executed", arg));
            0
        }
        ("fn-lock", Some(ctl::Response::FnLock { state })) => {
            cu::outln(&format!("[ecctl] fn-lock toggled (reg 11={:02x})", state));
            0
        }
        ("ec-reset", Some(ctl::Response::EcResetOk)) => {
            cu::outln("[ecctl] EC reset armed: resets ~3s into S5 (AC required)");
            0
        }
        ("gm-read", Some(ctl::Response::GmRead { addr, value })) => {
            cu::outln(&format!("[ecctl] gm-read {:04x}={:02x}", addr, value));
            0
        }
        (_, Some(ctl::Response::Error { .. })) | (_, None) => {
            cu::errln("ecctl: no EC driver (control unavailable)");
            2
        }
        _ => {
            cu::errln("ecctl: malformed control response");
            1
        }
    }
}

/// Parse a byte from hex with or without a `0x` prefix.
fn parse_hex_u8(text: &str) -> Option<u8> {
    let digits = text.trim_start_matches("0x").trim_start_matches("0X");
    u8::from_str_radix(digits, 16).ok()
}

/// Parse a 16-bit value from hex with or without a `0x` prefix.
fn parse_hex_u16(text: &str) -> Option<u16> {
    let digits = text.trim_start_matches("0x").trim_start_matches("0X");
    u16::from_str_radix(digits, 16).ok()
}

/// Parse a byte from decimal, falling back to `0x` hex.
fn parse_u8(text: &str) -> Option<u8> {
    if let Some(hex) = text.strip_prefix("0x").or_else(|| text.strip_prefix("0X")) {
        u8::from_str_radix(hex, 16).ok()
    } else {
        text.parse::<u8>().ok()
    }
}

/// Parse a u16 from decimal, falling back to `0x` hex.
fn parse_u16(text: &str) -> Option<u16> {
    if let Some(hex) = text.strip_prefix("0x").or_else(|| text.strip_prefix("0X")) {
        u16::from_str_radix(hex, 16).ok()
    } else {
        text.parse::<u16>().ok()
    }
}

/// Open the `ec-ctl` channel through the DriverManager registry.
fn open_ctl(reg: &Channel) -> Option<Channel> {
    if reg.write(b"open:ec-ctl").is_err() {
        cu::errln("ecctl: registry write failed");
        return None;
    }
    let mut buf = [0u8; 64];
    for _ in 0..8 {
        match reg.read_optional_handle_timeout(&mut buf, 30) {
            Ok((n, Some(handle))) if &buf[..n] == b"service:ec-ctl:channel" => {
                return Some(Channel::from_handle(handle));
            }
            Ok((n, None)) if buf[..n].starts_with(b"err:ec-ctl") => {
                cu::errln("ecctl: no EC driver (discovery unavailable)");
                return None;
            }
            Ok((_n, Some(handle))) => drop(handle),
            Ok((_n, None)) => {}
            Err(ErrorCode::ShouldWait) | Err(ErrorCode::TimedOut) => {}
            Err(e) => {
                cu::errln(&format!("ecctl: registry read failed: {}", e.as_str()));
                return None;
            }
        }
    }
    cu::errln("ecctl: no EC driver (discovery unavailable)");
    None
}

/// One request/response round trip on the `ec-ctl` channel.
fn exchange(ctl_ch: &Channel, request: &[u8]) -> Option<ctl::Response> {
    if ctl_ch.write(request).is_err() {
        cu::errln("ecctl: ctl write failed");
        return None;
    }
    let mut buf = [0u8; ctl::MAX_RESPONSE_LEN];
    for _ in 0..8 {
        match ctl_ch.read_into_timeout(&mut buf, 600) {
            Ok(n) => return ctl::decode_response(&buf[..n]),
            Err(ErrorCode::ShouldWait) | Err(ErrorCode::TimedOut) => {}
            Err(e) => {
                cu::errln(&format!("ecctl: ctl read failed: {}", e.as_str()));
                return None;
            }
        }
    }
    cu::errln("ecctl: ctl response timed out");
    None
}
