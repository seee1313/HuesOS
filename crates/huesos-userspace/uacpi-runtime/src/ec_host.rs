//! Client half of the `ec-host` channel: EmbeddedControl OpRegion
//! accesses relayed to the userspace `driver-host-ec`, which owns the
//! `0x62`/`0x66` `IoPort` grants and speaks the ACPI EC byte protocol.
//!
//! The uACPI shim calls [`hues_ec_host_read_byte`]/[`hues_ec_host_write_byte`]
//! first and only falls back to the mediated SystemIO path when no
//! channel is installed (or the driver went away). Requests are
//! serialized by a mutex because the shim can be re-entered from
//! several evaluation contexts; the wire codec is
//! [`huesos_ec_proto::host`], shared with the driver and host-tested.

use huesos_ec_proto::host;
use libcanvas::{wait_any, Channel, ErrorCode, Signals, WaitItem};
use spin::Mutex;

/// Installed driver channel, once per acpi-manager generation.
static EC_HOST: Mutex<Option<Channel>> = Mutex::new(None);

/// Request sequence counter (echoed by the driver).
static SEQ: Mutex<u8> = Mutex::new(0);

/// Response budget in scheduler ticks (10 ms each): a wedged real EC
/// can take seconds per cell, and the shim's callers accept that.
const RESPONSE_TIMEOUT_TICKS: u64 = 600;

/// Install the driver channel and verify it answers a ping.
pub fn install(channel: Channel) {
    let mut guard = EC_HOST.lock();
    *guard = Some(channel);
    drop(guard);
    let mut scratch = [0u8; host::MAX_RESPONSE_LEN];
    match exchange(host::Request::Ping { seq: 0 }, &mut scratch) {
        Some(_) => {
            libcanvas::println!("[uacpi-rt] ec-host: driver channel online");
        }
        None => {
            libcanvas::println!("[uacpi-rt] ec-host: driver channel dead on arrival");
        }
    }
}

/// Drop the installed channel (called on peer close).
fn retire() {
    *EC_HOST.lock() = None;
}

/// One request/response round trip. Returns the raw response bytes.
fn exchange(request: host::Request, out: &mut [u8; host::MAX_RESPONSE_LEN]) -> Option<usize> {
    let mut seq = SEQ.lock();
    let request = match request {
        host::Request::ReadCell { seq: _, addr } => host::Request::ReadCell {
            seq: *seq,
            addr,
        },
        host::Request::WriteCell {
            seq: _,
            addr,
            value,
        } => host::Request::WriteCell {
            seq: *seq,
            addr,
            value,
        },
        host::Request::Ping { seq: _ } => host::Request::Ping { seq: *seq },
    };
    *seq = seq.wrapping_add(1);
    drop(seq);

    let mut request_bytes = [0u8; host::MAX_REQUEST_LEN];
    let n = host::encode_request(request, &mut request_bytes);
    let guard = EC_HOST.lock();
    let Some(channel) = guard.as_ref() else {
        return None;
    };
    if channel.write(&request_bytes[..n]).is_err() {
        drop(guard);
        retire();
        return None;
    }
    let items = [WaitItem::new(
        channel.handle().raw(),
        Signals::READABLE | Signals::PEER_CLOSED,
        0,
    )];
    let mut budget = RESPONSE_TIMEOUT_TICKS;
    loop {
        match wait_any(&items, budget) {
            Ok(_) => {}
            Err(_) => {
                return None;
            }
        }
        match channel.read_into(out) {
            Ok(got) => {
                return Some(got);
            }
            Err(ErrorCode::ShouldWait) | Err(ErrorCode::TimedOut) => {
                budget = budget.saturating_sub(1);
                if budget == 0 {
                    return None;
                }
            }
            Err(ErrorCode::PeerClosed) => {
                drop(guard);
                retire();
                return None;
            }
            Err(_) => {
                return None;
            }
        }
    }
}

/// Read one EC cell through the driver. `0` on success.
#[unsafe(no_mangle)]
pub extern "C" fn hues_ec_host_read_byte(addr: u8, out_val: *mut u8) -> i32 {
    if out_val.is_null() {
        return -1;
    }
    let mut response = [0u8; host::MAX_RESPONSE_LEN];
    let Some(got) = exchange(host::Request::ReadCell { seq: 0, addr }, &mut response)
    else {
        return -1;
    };
    match host::decode_response(&response[..got]) {
        Some((host::REQ_READ_CELL, host::Response::Cell { value, .. })) => {
            crate::primitives::store_scalar(out_val, value);
            0
        }
        _ => -1,
    }
}

/// Write one EC cell through the driver. `0` on success. EC RAM only:
/// the wire protocol cannot express flash/ROM commands.
#[unsafe(no_mangle)]
pub extern "C" fn hues_ec_host_write_byte(addr: u8, value: u8) -> i32 {
    let mut response = [0u8; host::MAX_RESPONSE_LEN];
    let request = host::Request::WriteCell {
        seq: 0,
        addr,
        value,
    };
    let Some(got) = exchange(request, &mut response) else {
        return -1;
    };
    match host::decode_response(&response[..got]) {
        Some((host::REQ_WRITE_CELL, host::Response::Ack { .. })) => 0,
        _ => -1,
    }
}
