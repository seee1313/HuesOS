//! `/bin/ecctl.elf` — EC discovery and control console (PR-3/PR-4).
//!
//! Talks the [`huesos_ec_proto::ctl`] protocol to `driver-host-ec`
//! through the `ec-ctl` channel the DriverManager registry hands out.
//! PR-3 discovery: the chip-ID identification block (`0x20..=0x2F`
//! index window) and a read-only EC RAM sweep. PR-4 control: raw RAM
//! cell reads/writes and the named fan-duty write — full EC RAM control
//! per the tester's policy. **EC flash is never written**: this wire
//! speaks only `RD_EC`/`WR_EC` RAM ops and has no flash command by
//! construction. The driver logs every write it executes.
//!
//! Usage:
//! - `ecctl`               — chip-ID block and RAM sweep (default)
//! - `ecctl id`            — chip-ID block only
//! - `ecctl dump`          — RAM sweep only (alias: `sweep`)
//! - `ecctl get <addr>`    — read one RAM cell (hex address)
//! - `ecctl set <addr> <val>` — write one RAM cell (hex, full control)
//! - `ecctl fan <duty>`    — fan PWM duty 0..=255 (driver picks the cell)
//! - `ecctl selftest`      — sim-only control selftest (writes 2 cells)

#![no_std]
#![no_main]

extern crate alloc;

use alloc::format;
use alloc::string::String;
use huesos_coreutils as cu;
use huesos_ec_proto::ctl;
use libcanvas::{Channel, ErrorCode};

cu::coreutil_entry!(run);

fn run() -> i32 {
    let args = cu::collect_args();
    let mut do_id = false;
    let mut do_dump = false;
    let mut request: Option<(String, [u8; ctl::MAX_REQUEST_LEN], usize)> = None;
    let mut arg_iter = args.iter();
    if let Some(cmd) = arg_iter.next() {
        match cmd.as_str() {
            "-h" | "--help" => {
                cu::outln("usage: ecctl [id|dump|sweep|get a|set a v|fan duty|selftest]");
                return 0;
            }
            "id" => do_id = true,
            "dump" | "sweep" => do_dump = true,
            "get" => {
                let Some(addr) = arg_iter.next().and_then(|s| parse_hex_u8(s)) else {
                    cu::errln("usage: ecctl get <hex-addr>");
                    return 1;
                };
                request = Some(("get".into(), [ctl::REQ_READ_CELL, addr, 0], 2));
            }
            "set" => {
                let (Some(addr), Some(value)) = (
                    arg_iter.next().and_then(|s| parse_hex_u8(s)),
                    arg_iter.next().and_then(|s| parse_hex_u8(s)),
                ) else {
                    cu::errln("usage: ecctl set <hex-addr> <hex-value>");
                    return 1;
                };
                request = Some(("set".into(), [ctl::REQ_WRITE_CELL, addr, value], 3));
            }
            "fan" => {
                let Some(duty) = arg_iter.next().and_then(|s| parse_u8(s)) else {
                    cu::errln("usage: ecctl fan <duty 0..=255>");
                    return 1;
                };
                request = Some(("fan".into(), [ctl::REQ_WRITE_FAN, duty, 0], 2));
            }
            "selftest" => {
                request = Some(("selftest".into(), [ctl::REQ_SELFTEST, 0, 0], 1));
            }
            _ => {
                cu::errln("usage: ecctl [id|dump|sweep|get a|set a v|fan duty|selftest]");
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
        return run_request(&ctl_ch, &verb, &frame[..len]);
    }
    0
}

/// One control request (`get`/`set`/`fan`/`selftest`).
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
            cu::outln(&format!("[ecctl] fan {:02x}={:02x}", addr, duty));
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

/// Parse a byte from decimal, falling back to `0x` hex.
fn parse_u8(text: &str) -> Option<u8> {
    if let Some(hex) = text.strip_prefix("0x").or_else(|| text.strip_prefix("0X")) {
        u8::from_str_radix(hex, 16).ok()
    } else {
        text.parse::<u8>().ok()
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
