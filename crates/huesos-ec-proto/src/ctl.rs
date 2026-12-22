//! Console control protocol for the `ec-ctl` channel (PR-3/PR-4).
//!
//! One request per message on the channel init hands to
//! `driver-host-ec` (server) and the DriverManager registry (client
//! distribution). PR-3 is discovery (chip-ID block, read-only RAM
//! sweep); PR-4 adds full EC RAM control — cell reads and writes and
//! the named fan-duty write — per the tester's policy: EC RAM may be
//! wedged by bad writes (that has happened and recovered), but the EC
//! firmware flash must NEVER be written. This protocol speaks only the
//! ACPI EC RAM ops (`RD_EC`/`WR_EC`) and the identification window
//! reads; it has no flash or ROM command **by construction**, and the
//! driver logs every write it executes so damage is always visible.
//!
//! Wire format (little-endian, fixed order):
//!
//! ```text
//! request:  [0x01]                     chip-ID read
//!           [0x02]                     RAM sweep (256 cells, read-only)
//!           [0x03, addr]               cell read
//!           [0x04, addr, value]        cell write (full control)
//!           [0x05, duty]               fan PWM duty (driver picks the cell)
//!           [0x06]                     sim selftest (writes only in sim)
//! response: [0x81, 16, b0..b15]        chip-ID block
//!           [0x82, 256, b0..b255]      sweep dump
//!           [0x83, addr, value]        cell read result
//!           [0x84, addr, value]        cell write acknowledged
//!           [0x85, duty]               fan duty write acknowledged
//!           [0x86]                     selftest passed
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
/// Request: write the fan PWM duty (driver maps the physical cell).
pub const REQ_WRITE_FAN: u8 = 0x05;
/// Request: sim-only control selftest (writes two authorized cells).
pub const REQ_SELFTEST: u8 = 0x06;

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
    /// Write the fan PWM duty.
    WriteFan { duty: u8 },
    /// Sim-only control selftest.
    Selftest,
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
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn request_round_trip() {
        assert_eq!(decode_request(&[REQ_CHIP_ID]), Some(Request::ChipId));
        assert_eq!(decode_request(&[REQ_SWEEP]), Some(Request::Sweep));
        assert_eq!(decode_request(&[0x00]), None);
        assert_eq!(decode_request(&[REQ_SWEEP, 0xFF]), None);
        assert_eq!(decode_request(&[]), None);
    }

    #[test]
    fn chip_id_round_trip() {
        let mut block = [0u8; CHIP_ID_LEN];
        block[0] = 0x85;
        block[1] = 0x31;
        let mut out = [0u8; MAX_RESPONSE_LEN];
        let n = encode_response(Response::ChipId(block), &mut out);
        assert_eq!(n, 2 + CHIP_ID_LEN);
        assert_eq!(decode_response(&out[..n]), Some(Response::ChipId(block)));
    }

    #[test]
    fn sweep_round_trip() {
        let mut dump = [0u8; SWEEP_LEN];
        for (i, cell) in dump.iter_mut().enumerate() {
            *cell = i as u8;
        }
        let mut out = [0u8; MAX_RESPONSE_LEN];
        let n = encode_response(Response::Sweep(dump), &mut out);
        assert_eq!(n, 2 + SWEEP_LEN);
        assert_eq!(decode_response(&out[..n]), Some(Response::Sweep(dump)));
    }

    #[test]
    fn error_round_trip_and_rejects() {
        let mut out = [0u8; MAX_RESPONSE_LEN];
        let n = encode_response(Response::Error { code: ERR_EC_ERROR }, &mut out);
        assert_eq!(n, 2);
        assert_eq!(
            decode_response(&out[..n]),
            Some(Response::Error { code: ERR_EC_ERROR })
        );
        assert_eq!(decode_response(&[RESP_CHIP_ID]), None);
        assert_eq!(decode_response(&[0x00, 0x00]), None);
    }

    #[test]
    fn cell_and_write_round_trip() {
        assert_eq!(
            decode_request(&[REQ_READ_CELL, 0x34]),
            Some(Request::ReadCell { addr: 0x34 })
        );
        assert_eq!(
            decode_request(&[REQ_WRITE_CELL, 0x34, 0xC0]),
            Some(Request::WriteCell {
                addr: 0x34,
                value: 0xC0,
            })
        );
        let mut out = [0u8; MAX_RESPONSE_LEN];
        let n = encode_response(
            Response::Written {
                addr: 0x34,
                value: 0xC0,
            },
            &mut out,
        );
        assert_eq!(n, 3);
        assert_eq!(
            decode_response(&out[..n]),
            Some(Response::Written {
                addr: 0x34,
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
        let mut out = [0u8; MAX_RESPONSE_LEN];
        let n = encode_response(
            Response::Fan {
                addr: 0x34,
                duty: 0x60,
            },
            &mut out,
        );
        assert_eq!(n, 3);
        assert_eq!(
            decode_response(&out[..n]),
            Some(Response::Fan {
                addr: 0x34,
                duty: 0x60,
            })
        );
        let m = encode_response(Response::SelftestOk, &mut out);
        assert_eq!(m, 1);
        assert_eq!(decode_response(&out[..m]), Some(Response::SelftestOk));
    }
}
