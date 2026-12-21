//! `/bin/ecctl.elf` — read-only EC discovery console (PR-3).
//!
//! Talks the [`huesos_ec_proto::ctl`] protocol to `driver-host-ec`
//! through the `ec-ctl` channel the DriverManager registry hands out,
//! and prints the results the tester asked for: the chip-ID
//! identification block (`0x20..=0x2F` index window) and a read-only
//! EC RAM sweep (every cell `0x00..=0xFF`).
//!
//! Usage:
//! - `ecctl`        — chip-ID block and RAM sweep (default)
//! - `ecctl id`     — chip-ID block only
//! - `ecctl dump`   — RAM sweep only (alias: `sweep`)
//!
//! Everything on this wire is read-only. EC flash is never touched and
//! the tool cannot express a write of any kind.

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
    for arg in &args {
        match arg.as_str() {
            "-h" | "--help" => {
                cu::outln("usage: ecctl [id|dump|sweep]");
                return 0;
            }
            "id" => do_id = true,
            "dump" | "sweep" => do_dump = true,
            _ => {}
        }
    }
    if !do_id && !do_dump {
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
        match exchange(&ctl_ch, ctl::REQ_CHIP_ID) {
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
        match exchange(&ctl_ch, ctl::REQ_SWEEP) {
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
    0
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
fn exchange(ctl_ch: &Channel, request: u8) -> Option<ctl::Response> {
    if ctl_ch.write(&[request]).is_err() {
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
