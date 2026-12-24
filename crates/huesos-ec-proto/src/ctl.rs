//! Console control protocol for the `ec-ctl` channel (PR-3/PR-4/BIG-EC).
//!
//! One request per message on the channel init hands to
//! `driver-host-ec` (server) and the DriverManager registry (client
//! distribution). PR-3 is discovery (chip-ID block, read-only RAM
//! sweep); PR-4 adds full EC RAM control — cell reads and writes and
//! the named fan-duty write. The BIG EC update re-targets every named
//! operation at the REAL Infinix YL51A5 register map: manual fan is
//! `0x4B`/`0x4F` (0..=200), charge limit is `0x93`, the S5 wake alarm
//! is the big-endian word at `0xE6..=0xE7`, LED control is the factory
//! mailbox `0x32`+`0x30=0x21`, Fn-Lock is `0x11`, the deferred EC reset
//! is `0x1F=0xAA`, and `gm-read` speaks the GodMode service channel
//! (`0xA3`/`0xA2`/`0xA4`) read-only.
//!
//! Flash prohibition (tester policy): EC RAM may be wedged by bad
//! writes (that has happened and recovered), but the EC firmware flash
//! must NEVER be written. This protocol speaks only the ACPI EC RAM
//! ops (`RD_EC`/`WR_EC`), the identification window reads and
//! GodMode *reads*; it has no flash or ROM command **by construction**
//! and no GodMode *write* — the GPIO power-rail red zone
//! (`0x1601..=0x160D`) is unreachable from this wire. The driver logs
//! every write it executes so damage is always visible.
//!
//! Wire format (little-endian, fixed order):
//!
//! ```text
//! request:  [0x01]                     chip-ID read
//!           [0x02]                     RAM sweep (256 cells, read-only)
//!           [0x03, addr]               cell read
//!           [0x04, addr, value]        cell write (full control)
//!           [0x05, duty]               manual fan duty 0..=200 (0x4B/0x4F)
//!           [0x06]                     sim selftest (writes only in sim)
//!           [0x07]                     fan auto mode (restore 0x4F=0x00)
//!           [0x08]                     fan turbo (factory 0x32=0x02,0x30=0x11)
//!           [0x09]                     sensors (RPM + 3 temperatures)
//!           [0x0A]                     charge-limit read (0x93)
//!           [0x0B, pct]                charge-limit set 1..=100 (0x93)
//!           [0x0C, secs_hi, secs_lo]   S5 wake alarm, seconds (0xE6/E7 BE)
//!           [0x0D, arg]                LED mailbox (0x32=arg, 0x30=0x21)
//!           [0x0E]                     Fn-Lock toggle (0x11=0x01)
//!           [0x0F]                     arm deferred EC reset (0x1F=0xAA)
//!           [0x10, hi, lo]             GodMode read-only byte at addr
//! response: [0x81, 16, b0..b15]        chip-ID block
//!           [0x82, 256, b0..b255]      sweep dump
//!           [0x83, addr, value]        cell read result
//!           [0x84, addr, value]        cell write acknowledged
//!           [0x85, duty]               fan duty write acknowledged
//!           [0x86]                     selftest passed
//!           [0x87]                     fan auto restored
//!           [0x88]                     fan turbo engaged
//!           [0x89, rpm_hi, rpm_lo, cpu, ntc1, ntc2]  sensor block
//!           [0x8A, pct]                charge-limit value
//!           [0x8B, ticks_hi, ticks_lo] wake alarm armed (10 ms ticks)
//!           [0x8C, arg]                LED mailbox executed
//!           [0x8D, state]              Fn-Lock toggled, new raw state
//!           [0x8E]                     EC reset armed
//!           [0x8F, hi, lo, value]      GodMode byte read
//!           [0xE1, code]               error (1 bad request, 2 EC error)
//! ```

/// Request: read the identification block (`0x20..=0x2F` index window).
pub const REQ_CHIP_ID: u8 = 0x01;
/// Request: read-only RAM sweep of cells `0x00..=0xFF`.
pub const REQ_SWEEP: u8 = 0x02;
/// Request: read one EC RAM cell.
pub const REQ_READ_CELL: u8 = 0x03;
/// Request: write one EC RAM cell (the full-control primitive).
pub const REQ_WRITE_CELL: u8 = 0x04;
/// Request: manual fan duty 0..=200 (driver writes `0x4F=0x40` +
/// `0x4B=duty` and arms the fan guard).
pub const REQ_WRITE_FAN: u8 = 0x05;
/// Request: sim-only control selftest (writes authorized cells).
pub const REQ_SELFTEST: u8 = 0x06;
/// Request: restore automatic fan mode (`0x4F=0x00`).
pub const REQ_FAN_AUTO: u8 = 0x07;
/// Request: factory fan turbo (`0x32=0x02`, `0x30=0x11`).
pub const REQ_FAN_TURBO: u8 = 0x08;
/// Request: sensor block read (fan RPM + CPU/NTC1/NTC2 temperatures).
pub const REQ_SENSORS: u8 = 0x09;
/// Request: charge-limit read (`0x93`).
pub const REQ_CHARGE_LIMIT_READ: u8 = 0x0A;
/// Request: charge-limit set (`0x93`, 1..=100 percent).
pub const REQ_CHARGE_LIMIT_SET: u8 = 0x0B;
/// Request: arm the S5 wake alarm (`0xE6..=0xE7` big-endian ticks).
pub const REQ_WAKE_ALARM: u8 = 0x0C;
/// Request: factory LED mailbox (`0x32=arg`, `0x30=0x21`).
pub const REQ_LED: u8 = 0x0D;
/// Request: toggle Fn-Lock (`0x11=0x01`).
pub const REQ_FN_LOCK: u8 = 0x0E;
/// Request: arm the deferred EC reset (`0x1F=0xAA`).
pub const REQ_EC_RESET: u8 = 0x0F;
/// Request: GodMode read-only byte at a 16-bit internal address.
pub const REQ_GM_READ: u8 = 0x10;

/// Response tag for [`REQ_CHIP_ID`].
pub const RESP_CHIP_ID: u8 = 0x81;
/// Response tag for [`REQ_SWEEP`].
pub const RESP_SWEEP: u8 = 0x82;
/// Response tag for [`REQ_READ_CELL`].
pub const RESP_CELL: u8 = 0x83;
/// Response tag for [`REQ_WRITE_CELL`].
pub const RESP_WRITTEN: u8 = 0x84;
/// Response tag for [`REQ_WRITE_FAN`].
pub const RESP_FAN: u8 = 0x85;
/// Response tag for [`REQ_SELFTEST`].
pub const RESP_SELFTEST: u8 = 0x86;
/// Response tag for [`REQ_FAN_AUTO`].
pub const RESP_FAN_AUTO: u8 = 0x87;
/// Response tag for [`REQ_FAN_TURBO`].
pub const RESP_FAN_TURBO: u8 = 0x88;
/// Response tag for [`REQ_SENSORS`].
pub const RESP_SENSORS: u8 = 0x89;
/// Response tag for [`REQ_CHARGE_LIMIT_READ`]/[`REQ_CHARGE_LIMIT_SET`].
pub const RESP_CHARGE_LIMIT: u8 = 0x8A;
/// Response tag for [`REQ_WAKE_ALARM`].
pub const RESP_WAKE_ALARM: u8 = 0x8B;
/// Response tag for [`REQ_LED`].
pub const RESP_LED: u8 = 0x8C;
/// Response tag for [`REQ_FN_LOCK`].
pub const RESP_FN_LOCK: u8 = 0x8D;
/// Response tag for [`REQ_EC_RESET`].
pub const RESP_EC_RESET: u8 = 0x8E;
/// Response tag for [`REQ_GM_READ`].
pub const RESP_GM_READ: u8 = 0x8F;
/// Response tag for errors.
pub const RESP_ERR: u8 = 0xE1;

/// Error code: undecodable or unsupported request.
pub const ERR_BAD_REQUEST: u8 = 1;
/// Error code: the EC (or its model) refused or timed out.
pub const ERR_EC_ERROR: u8 = 2;

/// Chip-ID block length (index window `0x20..=0x2F`).
pub const CHIP_ID_LEN: usize = 16;
/// Sweep length (the whole 8-bit EC RAM).
pub const SWEEP_LEN: usize = 256;
/// Sensor block payload length: RPM hi/lo + CPU + NTC1 + NTC2.
pub const SENSORS_LEN: usize = 5;

/// Largest request frame.
pub const MAX_REQUEST_LEN: usize = 3;
/// Largest response frame: tag + length + sweep payload.
pub const MAX_RESPONSE_LEN: usize = 2 + SWEEP_LEN;

/// Decoded console request.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Request {
    /// Read the identification block.
    ChipId,
    /// Read-only RAM sweep.
    Sweep,
    /// Read one RAM cell.
    ReadCell { addr: u8 },
    /// Write one RAM cell.
    WriteCell { addr: u8, value: u8 },
    /// Manual fan duty, 0..=200.
    WriteFan { duty: u8 },
    /// Sim-only control selftest.
    Selftest,
    /// Restore automatic fan mode.
    FanAuto,
    /// Engage factory fan turbo.
    FanTurbo,
    /// Read the sensor block.
    Sensors,
    /// Read the charge limit.
    ChargeLimitRead,
    /// Set the charge limit, 1..=100 percent.
    ChargeLimitSet { pct: u8 },
    /// Arm the S5 wake alarm for `secs` seconds.
    WakeAlarm { secs: u16 },
    /// Execute a factory LED mailbox argument.
    Led { arg: u8 },
    /// Toggle Fn-Lock.
    FnLock,
    /// Arm the deferred EC reset.
    EcReset,
    /// GodMode read-only byte at `addr`.
    GmRead { addr: u16 },
}

/// Console response payload (the tag is supplied at encode time).
/// The sweep variant dwarfs the rest by design: the protocol carries a
/// whole 256-cell RAM image in one message, and this crate is
/// `no_std`/no-alloc, so boxing it is not an option. Buffers sized
/// `MAX_RESPONSE_LEN` already live on the caller's stack.
#[allow(clippy::large_enum_variant)]
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Response {
    /// Identification block, exactly [`CHIP_ID_LEN`] bytes.
    ChipId([u8; CHIP_ID_LEN]),
    /// Sweep dump, exactly [`SWEEP_LEN`] bytes.
    Sweep([u8; SWEEP_LEN]),
    /// Cell read result.
    Cell { addr: u8, value: u8 },
    /// Cell write acknowledged.
    Written { addr: u8, value: u8 },
    /// Fan duty write acknowledged (physical cell echoed back).
    Fan { addr: u8, duty: u8 },
    /// Selftest passed.
    SelftestOk,
    /// Automatic fan mode restored.
    FanAutoOk,
    /// Factory fan turbo engaged.
    FanTurboOk,
    /// Sensor block: fan RPM (already decoded from the big-endian
    /// register) plus CPU / NTC1 / NTC2 temperatures in °C.
    Sensors {
        rpm: u16,
        cpu: u8,
        ntc1: u8,
        ntc2: u8,
    },
    /// Charge-limit value after read or set.
    ChargeLimit { pct: u8 },
    /// Wake alarm armed; `ticks` is the 10 ms tick count written.
    WakeAlarm { ticks: u16 },
    /// LED mailbox executed with `arg`.
    Led { arg: u8 },
    /// Fn-Lock toggled; `state` is the raw register read back.
    FnLock { state: u8 },
    /// Deferred EC reset armed.
    EcResetOk,
    /// GodMode byte read: address echoed plus the value.
    GmRead { addr: u16, value: u8 },
    /// Failure with an [`ERR_*`] code.
    Error { code: u8 },
}

/// Decode one request frame; `None` on malformed or unknown input.
pub fn decode_request(bytes: &[u8]) -> Option<Request> {
    match bytes {
        [REQ_CHIP_ID] => Some(Request::ChipId),
        [REQ_SWEEP] => Some(Request::Sweep),
        [REQ_READ_CELL, addr] => Some(Request::ReadCell { addr: *addr }),
        [REQ_WRITE_CELL, addr, value] => Some(Request::WriteCell {
            addr: *addr,
            value: *value,
        }),
        [REQ_WRITE_FAN, duty] => Some(Request::WriteFan { duty: *duty }),
        [REQ_SELFTEST] => Some(Request::Selftest),
        [REQ_FAN_AUTO] => Some(Request::FanAuto),
        [REQ_FAN_TURBO] => Some(Request::FanTurbo),
        [REQ_SENSORS] => Some(Request::Sensors),
        [REQ_CHARGE_LIMIT_READ] => Some(Request::ChargeLimitRead),
        [REQ_CHARGE_LIMIT_SET, pct] => Some(Request::ChargeLimitSet { pct: *pct }),
        [REQ_WAKE_ALARM, hi, lo] => Some(Request::WakeAlarm {
            secs: u16::from_be_bytes([*hi, *lo]),
        }),
        [REQ_LED, arg] => Some(Request::Led { arg: *arg }),
        [REQ_FN_LOCK] => Some(Request::FnLock),
        [REQ_EC_RESET] => Some(Request::EcReset),
        [REQ_GM_READ, hi, lo] => Some(Request::GmRead {
            addr: u16::from_be_bytes([*hi, *lo]),
        }),
        _ => None,
    }
}

/// Encode `response` into `out`; returns the encoded length.
pub fn encode_response(response: Response, out: &mut [u8; MAX_RESPONSE_LEN]) -> usize {
    match response {
        Response::ChipId(bytes) => {
            out[0] = RESP_CHIP_ID;
            out[1] = CHIP_ID_LEN as u8;
            out[2..2 + CHIP_ID_LEN].copy_from_slice(&bytes);
            2 + CHIP_ID_LEN
        }
        Response::Sweep(bytes) => {
            out[0] = RESP_SWEEP;
            out[1] = 0;
            out[2..2 + SWEEP_LEN].copy_from_slice(&bytes);
            2 + SWEEP_LEN
        }
        Response::Cell { addr, value } => {
            out[0] = RESP_CELL;
            out[1] = addr;
            out[2] = value;
            3
        }
        Response::Written { addr, value } => {
            out[0] = RESP_WRITTEN;
            out[1] = addr;
            out[2] = value;
            3
        }
        Response::Fan { addr, duty } => {
            out[0] = RESP_FAN;
            out[1] = addr;
            out[2] = duty;
            3
        }
        Response::SelftestOk => {
            out[0] = RESP_SELFTEST;
            1
        }
        Response::FanAutoOk => {
            out[0] = RESP_FAN_AUTO;
            1
        }
        Response::FanTurboOk => {
            out[0] = RESP_FAN_TURBO;
            1
        }
        Response::Sensors {
            rpm,
            cpu,
            ntc1,
            ntc2,
        } => {
            let rpm_be = rpm.to_be_bytes();
            out[0] = RESP_SENSORS;
            out[1] = rpm_be[0];
            out[2] = rpm_be[1];
            out[3] = cpu;
            out[4] = ntc1;
            out[5] = ntc2;
            1 + SENSORS_LEN
        }
        Response::ChargeLimit { pct } => {
            out[0] = RESP_CHARGE_LIMIT;
            out[1] = pct;
            2
        }
        Response::WakeAlarm { ticks } => {
            let ticks_be = ticks.to_be_bytes();
            out[0] = RESP_WAKE_ALARM;
            out[1] = ticks_be[0];
            out[2] = ticks_be[1];
            3
        }
        Response::Led { arg } => {
            out[0] = RESP_LED;
            out[1] = arg;
            2
        }
        Response::FnLock { state } => {
            out[0] = RESP_FN_LOCK;
            out[1] = state;
            2
        }
        Response::EcResetOk => {
            out[0] = RESP_EC_RESET;
            1
        }
        Response::GmRead { addr, value } => {
            let addr_be = addr.to_be_bytes();
            out[0] = RESP_GM_READ;
            out[1] = addr_be[0];
            out[2] = addr_be[1];
            out[3] = value;
            4
        }
        Response::Error { code } => {
            out[0] = RESP_ERR;
            out[1] = code;
            2
        }
    }
}

/// Decode a response frame; `None` on malformed input.
pub fn decode_response(bytes: &[u8]) -> Option<Response> {
    match bytes {
        [RESP_ERR, code] => Some(Response::Error { code: *code }),
        [RESP_SELFTEST] => Some(Response::SelftestOk),
        [RESP_FAN_AUTO] => Some(Response::FanAutoOk),
        [RESP_FAN_TURBO] => Some(Response::FanTurboOk),
        [RESP_EC_RESET] => Some(Response::EcResetOk),
        [RESP_CHIP_ID, rest @ ..] => {
            if rest.len() == 1 + CHIP_ID_LEN && rest[0] == CHIP_ID_LEN as u8 {
                let mut block = [0u8; CHIP_ID_LEN];
                block.copy_from_slice(&rest[1..]);
                Some(Response::ChipId(block))
            } else {
                None
            }
        }
        [RESP_SWEEP, _len, rest @ ..] if rest.len() == SWEEP_LEN => {
            let mut dump = [0u8; SWEEP_LEN];
            dump.copy_from_slice(rest);
            Some(Response::Sweep(dump))
        }
        [RESP_CELL, addr, value] => Some(Response::Cell {
            addr: *addr,
            value: *value,
        }),
        [RESP_WRITTEN, addr, value] => Some(Response::Written {
            addr: *addr,
            value: *value,
        }),
        [RESP_FAN, addr, duty] => Some(Response::Fan {
            addr: *addr,
            duty: *duty,
        }),
        [RESP_SENSORS, rhi, rlo, cpu, ntc1, ntc2] => Some(Response::Sensors {
            rpm: u16::from_be_bytes([*rhi, *rlo]),
            cpu: *cpu,
            ntc1: *ntc1,
            ntc2: *ntc2,
        }),
        [RESP_CHARGE_LIMIT, pct] => Some(Response::ChargeLimit { pct: *pct }),
        [RESP_WAKE_ALARM, hi, lo] => Some(Response::WakeAlarm {
            ticks: u16::from_be_bytes([*hi, *lo]),
        }),
        [RESP_LED, arg] => Some(Response::Led { arg: *arg }),
        [RESP_FN_LOCK, state] => Some(Response::FnLock { state: *state }),
        [RESP_GM_READ, hi, lo, value] => Some(Response::GmRead {
            addr: u16::from_be_bytes([*hi, *lo]),
            value: *value,
        }),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn round_trip(response: Response) -> Option<Response> {
        let mut out = [0u8; MAX_RESPONSE_LEN];
        let n = encode_response(response, &mut out);
        decode_response(&out[..n])
    }

    #[test]
    fn request_round_trip() {
        assert_eq!(decode_request(&[REQ_CHIP_ID]), Some(Request::ChipId));
        assert_eq!(decode_request(&[REQ_SWEEP]), Some(Request::Sweep));
        assert_eq!(decode_request(&[0x00]), None);
        assert_eq!(decode_request(&[REQ_SWEEP, 0xFF]), None);
        assert_eq!(decode_request(&[]), None);
    }

    #[test]
    fn extended_request_round_trip() {
        assert_eq!(decode_request(&[REQ_FAN_AUTO]), Some(Request::FanAuto));
        assert_eq!(decode_request(&[REQ_FAN_TURBO]), Some(Request::FanTurbo));
        assert_eq!(decode_request(&[REQ_SENSORS]), Some(Request::Sensors));
        assert_eq!(
            decode_request(&[REQ_CHARGE_LIMIT_READ]),
            Some(Request::ChargeLimitRead)
        );
        assert_eq!(
            decode_request(&[REQ_CHARGE_LIMIT_SET, 80]),
            Some(Request::ChargeLimitSet { pct: 80 })
        );
        assert_eq!(
            decode_request(&[REQ_WAKE_ALARM, 0x00, 0x1E]),
            Some(Request::WakeAlarm { secs: 30 })
        );
        assert_eq!(
            decode_request(&[REQ_LED, 0x02]),
            Some(Request::Led { arg: 2 })
        );
        assert_eq!(decode_request(&[REQ_FN_LOCK]), Some(Request::FnLock));
        assert_eq!(decode_request(&[REQ_EC_RESET]), Some(Request::EcReset));
        assert_eq!(
            decode_request(&[REQ_GM_READ, 0x20, 0x00]),
            Some(Request::GmRead { addr: 0x2000 })
        );
    }

    #[test]
    fn chip_id_round_trip() {
        let mut block = [0u8; CHIP_ID_LEN];
        block[0] = 0x85;
        block[1] = 0x31;
        assert_eq!(
            round_trip(Response::ChipId(block)),
            Some(Response::ChipId(block))
        );
    }

    #[test]
    fn sweep_round_trip() {
        let mut dump = [0u8; SWEEP_LEN];
        for (i, cell) in dump.iter_mut().enumerate() {
            *cell = i as u8;
        }
        assert_eq!(
            round_trip(Response::Sweep(dump)),
            Some(Response::Sweep(dump))
        );
    }

    #[test]
    fn error_round_trip_and_rejects() {
        assert_eq!(
            round_trip(Response::Error { code: ERR_EC_ERROR }),
            Some(Response::Error { code: ERR_EC_ERROR })
        );
        assert_eq!(decode_response(&[RESP_CHIP_ID]), None);
        assert_eq!(decode_response(&[0x00, 0x00]), None);
    }

    #[test]
    fn cell_and_write_round_trip() {
        assert_eq!(
            decode_request(&[REQ_READ_CELL, 0x4B]),
            Some(Request::ReadCell { addr: 0x4B })
        );
        assert_eq!(
            decode_request(&[REQ_WRITE_CELL, 0x4B, 0xC0]),
            Some(Request::WriteCell {
                addr: 0x4B,
                value: 0xC0,
            })
        );
        assert_eq!(
            round_trip(Response::Written {
                addr: 0x4B,
                value: 0xC0,
            }),
            Some(Response::Written {
                addr: 0x4B,
                value: 0xC0,
            })
        );
    }

    #[test]
    fn fan_and_selftest_round_trip() {
        assert_eq!(
            decode_request(&[REQ_WRITE_FAN, 0x60]),
            Some(Request::WriteFan { duty: 0x60 })
        );
        assert_eq!(decode_request(&[REQ_SELFTEST]), Some(Request::Selftest));
        assert_eq!(
            round_trip(Response::Fan {
                addr: 0x4B,
                duty: 0x60,
            }),
            Some(Response::Fan {
                addr: 0x4B,
                duty: 0x60,
            })
        );
        assert_eq!(round_trip(Response::SelftestOk), Some(Response::SelftestOk));
    }

    #[test]
    fn extended_response_round_trip() {
        assert_eq!(round_trip(Response::FanAutoOk), Some(Response::FanAutoOk));
        assert_eq!(round_trip(Response::FanTurboOk), Some(Response::FanTurboOk));
        assert_eq!(round_trip(Response::EcResetOk), Some(Response::EcResetOk));
        assert_eq!(
            round_trip(Response::Sensors {
                rpm: 0x0BB8,
                cpu: 55,
                ntc1: 52,
                ntc2: 47,
            }),
            Some(Response::Sensors {
                rpm: 0x0BB8,
                cpu: 55,
                ntc1: 52,
                ntc2: 47,
            })
        );
        assert_eq!(
            round_trip(Response::ChargeLimit { pct: 80 }),
            Some(Response::ChargeLimit { pct: 80 })
        );
        assert_eq!(
            round_trip(Response::WakeAlarm { ticks: 3000 }),
            Some(Response::WakeAlarm { ticks: 3000 })
        );
        assert_eq!(
            round_trip(Response::Led { arg: 0x02 }),
            Some(Response::Led { arg: 0x02 })
        );
        assert_eq!(
            round_trip(Response::FnLock { state: 0x01 }),
            Some(Response::FnLock { state: 0x01 })
        );
        assert_eq!(
            round_trip(Response::GmRead {
                addr: 0x2000,
                value: 0x85,
            }),
            Some(Response::GmRead {
                addr: 0x2000,
                value: 0x85,
            })
        );
    }
}
