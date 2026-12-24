//! Wire framing for the `ec-host` request channel.
//!
//! The Ring-3 uACPI runtime forwards EmbeddedControl OpRegion accesses
//! to the userspace `driver-host-ec`, which owns the `0x62`/`0x66`
//! `IoPort` grants and speaks [`crate::EcClient`] to the controller
//! (real ITE EC on hardware, the in-kernel `huesos-ec-vm` loopback in
//! `ec_sim=1` test boots). This module is the tiny request/response
//! codec shared by both ends: fixed-size byte messages over a
//! `libcanvas` `Channel`, `no_std`, allocation-free, fully host-tested
//! against the model.
//!
//! Wire format (request, then response):
//!
//! ```text
//! ReadCell:  [0x01, seq, addr]        -> [0x81, seq, value] | [0xE1, seq, code]
//! WriteCell: [0x02, seq, addr, value] -> [0x82, seq]        | [0xE2, seq, code]
//! Ping:      [0x03, seq]              -> [0x83, seq]        | [0xE3, seq, code]
//! ```
//!
//! `seq` is echoed unchanged so a client can pair responses even if it
//! ever pipelines. Error codes are [`ERR_BAD_REQUEST`], [`ERR_EC_ERROR`]
//! and [`ERR_INTERNAL`]. The protocol only ever performs EC RAM
//! reads/writes and queries — never flash/ROM commands.

use crate::{EcClient, EcTransport};

/// Request tag: read one EC RAM cell.
pub const REQ_READ_CELL: u8 = 0x01;
/// Request tag: write one EC RAM cell.
pub const REQ_WRITE_CELL: u8 = 0x02;
/// Request tag: liveness check.
pub const REQ_PING: u8 = 0x03;

/// Response tag bit: success (`tag | 0x80`).
pub const RESP_OK_BIT: u8 = 0x80;
/// Response tag bit: failure (`tag | 0xE0`).
pub const RESP_ERR_BIT: u8 = 0xE0;

/// Error code: malformed request.
pub const ERR_BAD_REQUEST: u8 = 1;
/// Error code: the EC transaction timed out.
pub const ERR_EC_ERROR: u8 = 2;
/// Error code: server-side failure.
pub const ERR_INTERNAL: u8 = 3;

/// Largest request message: `[tag, seq, addr, value]`.
pub const MAX_REQUEST_LEN: usize = 4;
/// Largest response message: `[tag, seq, value-or-code]`.
pub const MAX_RESPONSE_LEN: usize = 3;

/// A decoded client request.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Request {
    /// Read one cell.
    ReadCell {
        /// Client sequence number.
        seq: u8,
        /// EC RAM address.
        addr: u8,
    },
    /// Write one cell.
    WriteCell {
        /// Client sequence number.
        seq: u8,
        /// EC RAM address.
        addr: u8,
        /// Value to store.
        value: u8,
    },
    /// Liveness check.
    Ping {
        /// Client sequence number.
        seq: u8,
    },
}

/// A decoded server response (tag handled separately).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Response {
    /// Successful `ReadCell`: the cell value.
    Cell {
        /// Echoed sequence number.
        seq: u8,
        /// Cell value.
        value: u8,
    },
    /// Successful `WriteCell` or `Ping`.
    Ack {
        /// Echoed sequence number.
        seq: u8,
    },
    /// Failed request.
    Error {
        /// Echoed sequence number.
        seq: u8,
        /// Error code.
        code: u8,
    },
}

/// Encode a request into `out`; returns the encoded length.
pub fn encode_request(request: Request, out: &mut [u8; MAX_REQUEST_LEN]) -> usize {
    match request {
        Request::ReadCell { seq, addr } => {
            out[0] = REQ_READ_CELL;
            out[1] = seq;
            out[2] = addr;
            3
        }
        Request::WriteCell { seq, addr, value } => {
            out[0] = REQ_WRITE_CELL;
            out[1] = seq;
            out[2] = addr;
            out[3] = value;
            4
        }
        Request::Ping { seq } => {
            out[0] = REQ_PING;
            out[1] = seq;
            2
        }
    }
}

/// Decode a request from `bytes`; `None` on malformed input.
pub fn decode_request(bytes: &[u8]) -> Option<Request> {
    match *bytes.first()? {
        REQ_READ_CELL => match bytes {
            [_, seq, addr] => Some(Request::ReadCell {
                seq: *seq,
                addr: *addr,
            }),
            _ => None,
        },
        REQ_WRITE_CELL => match bytes {
            [_, seq, addr, value] => Some(Request::WriteCell {
                seq: *seq,
                addr: *addr,
                value: *value,
            }),
            _ => None,
        },
        REQ_PING => match bytes {
            [_, seq] => Some(Request::Ping { seq: *seq }),
            _ => None,
        },
        _ => None,
    }
}

/// Encode a response for request kind `tag` into `out`; returns the
/// encoded length. `tag` must be one of the `REQ_*` constants.
pub fn encode_response(tag: u8, response: Response, out: &mut [u8; MAX_RESPONSE_LEN]) -> usize {
    match response {
        Response::Cell { seq, value } => {
            out[0] = tag | RESP_OK_BIT;
            out[1] = seq;
            out[2] = value;
            3
        }
        Response::Ack { seq } => {
            out[0] = tag | RESP_OK_BIT;
            out[1] = seq;
            2
        }
        Response::Error { seq, code } => {
            out[0] = tag | RESP_ERR_BIT;
            out[1] = seq;
            out[2] = code;
            3
        }
    }
}

/// Decode a response from `bytes`; `None` on malformed input. Returns
/// the request tag the response belongs to plus the payload.
pub fn decode_response(bytes: &[u8]) -> Option<(u8, Response)> {
    let tag = *bytes.first()?;
    if !(tag & RESP_OK_BIT != 0 || tag & RESP_ERR_BIT == RESP_ERR_BIT) {
        return None;
    }
    let base = if tag & RESP_ERR_BIT == RESP_ERR_BIT {
        tag & !RESP_ERR_BIT
    } else {
        tag & !RESP_OK_BIT
    };
    if !(REQ_READ_CELL..=REQ_PING).contains(&base) {
        return None;
    }
    if tag & RESP_ERR_BIT != RESP_ERR_BIT {
        match (base, bytes) {
            (REQ_READ_CELL, [_, seq, value]) => Some((
                base,
                Response::Cell {
                    seq: *seq,
                    value: *value,
                },
            )),
            (_, [_, seq]) => Some((base, Response::Ack { seq: *seq })),
            _ => None,
        }
    } else {
        match bytes {
            [_, seq, code] => Some((
                base,
                Response::Error {
                    seq: *seq,
                    code: *code,
                },
            )),
            _ => None,
        }
    }
}

/// Execute one request against the EC and encode the response.
///
/// This is the exact server-side dispatch `driver-host-ec` runs, kept
/// here so host tests can drive it against the `huesos-ec-vm` model.
pub fn dispatch<T: EcTransport>(
    request: Request,
    client: &mut EcClient<T>,
    out: &mut [u8; MAX_RESPONSE_LEN],
) -> usize {
    match request {
        Request::ReadCell { seq, addr } => match client.read_cell(addr) {
            Ok(value) => encode_response(REQ_READ_CELL, Response::Cell { seq, value }, out),
            Err(_) => encode_response(
                REQ_READ_CELL,
                Response::Error {
                    seq,
                    code: ERR_EC_ERROR,
                },
                out,
            ),
        },
        Request::WriteCell { seq, addr, value } => match client.write_cell(addr, value) {
            Ok(()) => encode_response(REQ_WRITE_CELL, Response::Ack { seq }, out),
            Err(_) => encode_response(
                REQ_WRITE_CELL,
                Response::Error {
                    seq,
                    code: ERR_EC_ERROR,
                },
                out,
            ),
        },
        Request::Ping { seq } => encode_response(REQ_PING, Response::Ack { seq }, out),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use huesos_ec_vm::{map, EcVm, ViolationKind};

    /// `EcVm` behind the byte transport, fake clock ticking 1 ms per
    /// port operation (same shape as the lib tests).
    struct Link {
        vm: EcVm,
        now: u64,
    }

    impl Link {
        fn new() -> Self {
            Self {
                vm: EcVm::new(0),
                now: 0,
            }
        }
    }

    impl EcTransport for Link {
        fn now_ms(&mut self) -> u64 {
            self.now
        }
        fn read_status(&mut self) -> u8 {
            self.now += 1;
            self.vm.on_read_status(self.now)
        }
        fn read_data(&mut self) -> u8 {
            self.now += 1;
            self.vm.on_read_data(self.now)
        }
        fn write_cmd(&mut self, cmd: u8) {
            self.now += 1;
            self.vm.on_write_cmd(self.now, cmd);
        }
        fn write_data(&mut self, data: u8) {
            self.now += 1;
            self.vm.on_write_data(self.now, data);
        }
    }

    /// Transport that never clears IBF: every transaction times out.
    struct Stuck {
        now: u64,
    }

    impl EcTransport for Stuck {
        fn now_ms(&mut self) -> u64 {
            self.now
        }
        fn read_status(&mut self) -> u8 {
            self.now += 1;
            2
        }
        fn read_data(&mut self) -> u8 {
            self.now += 1;
            0xFF
        }
        fn write_cmd(&mut self, _cmd: u8) {
            self.now += 1;
        }
        fn write_data(&mut self, _data: u8) {
            self.now += 1;
        }
    }

    fn round_trip(request: Request, client: &mut EcClient<Link>) -> (u8, Response) {
        let mut req = [0u8; MAX_REQUEST_LEN];
        let n = encode_request(request, &mut req);
        let decoded = decode_request(&req[..n]);
        assert_eq!(decoded, Some(request));
        let mut out = [0u8; MAX_RESPONSE_LEN];
        let m = dispatch(
            decoded.unwrap_or(Request::Ping { seq: 0 }),
            client,
            &mut out,
        );
        let (tag, response) = decode_response(&out[..m]).unwrap_or((0, Response::Ack { seq: 0 }));
        (tag, response)
    }

    #[test]
    fn request_round_trip_shapes() {
        let cases = [
            (Request::ReadCell { seq: 7, addr: 0x30 }, 3),
            (
                Request::WriteCell {
                    seq: 1,
                    addr: 0x20,
                    value: 0xA5,
                },
                4,
            ),
            (Request::Ping { seq: 255 }, 2),
        ];
        for (request, len) in cases {
            let mut out = [0u8; MAX_REQUEST_LEN];
            assert_eq!(encode_request(request, &mut out), len);
            assert_eq!(decode_request(&out[..len]), Some(request));
        }
        assert_eq!(decode_request(&[0x01, 0x02]), None);
        assert_eq!(decode_request(&[0x02, 0x01, 0x02]), None);
        assert_eq!(decode_request(&[0x09, 0x00]), None);
    }

    #[test]
    fn response_round_trip_shapes() {
        let mut out = [0u8; MAX_RESPONSE_LEN];
        let n = encode_response(
            REQ_READ_CELL,
            Response::Cell { seq: 3, value: 42 },
            &mut out,
        );
        assert_eq!(
            decode_response(&out[..n]),
            Some((REQ_READ_CELL, Response::Cell { seq: 3, value: 42 }))
        );
        let n = encode_response(REQ_WRITE_CELL, Response::Ack { seq: 9 }, &mut out);
        assert_eq!(
            decode_response(&out[..n]),
            Some((REQ_WRITE_CELL, Response::Ack { seq: 9 }))
        );
        let n = encode_response(
            REQ_PING,
            Response::Error {
                seq: 1,
                code: ERR_EC_ERROR,
            },
            &mut out,
        );
        assert_eq!(
            decode_response(&out[..n]),
            Some((
                REQ_PING,
                Response::Error {
                    seq: 1,
                    code: ERR_EC_ERROR,
                },
            ))
        );
        assert_eq!(decode_response(&[0x00, 0x01]), None);
    }

    #[test]
    fn dispatch_reads_map_cells() {
        let mut client = EcClient::new(Link::new(), 50);
        let (tag, response) = round_trip(
            Request::ReadCell {
                seq: 11,
                addr: map::POWER_STATUS,
            },
            &mut client,
        );
        assert_eq!(tag, REQ_READ_CELL);
        // AC present + battery present.
        assert_eq!(response, Response::Cell { seq: 11, value: 3 });
    }

    #[test]
    fn dispatch_write_then_read() {
        let mut client = EcClient::new(Link::new(), 50);
        let (tag, response) = round_trip(
            Request::WriteCell {
                seq: 2,
                addr: map::SIM_SCRATCH,
                value: 0x5A,
            },
            &mut client,
        );
        assert_eq!(tag, REQ_WRITE_CELL);
        assert_eq!(response, Response::Ack { seq: 2 });
        let (tag, response) = round_trip(
            Request::ReadCell {
                seq: 3,
                addr: map::SIM_SCRATCH,
            },
            &mut client,
        );
        assert_eq!(tag, REQ_READ_CELL);
        assert_eq!(
            response,
            Response::Cell {
                seq: 3,
                value: 0x5A,
            }
        );
    }

    #[test]
    fn dispatch_ping() {
        let mut client = EcClient::new(Link::new(), 50);
        let (tag, response) = round_trip(Request::Ping { seq: 77 }, &mut client);
        assert_eq!(tag, REQ_PING);
        assert_eq!(response, Response::Ack { seq: 77 });
    }

    #[test]
    fn dispatch_timeout_maps_to_ec_error() {
        let mut client = EcClient::new(Stuck { now: 0 }, 20);
        let mut out = [0u8; MAX_RESPONSE_LEN];
        let n = dispatch(
            Request::ReadCell { seq: 5, addr: 0x40 },
            &mut client,
            &mut out,
        );
        assert_eq!(
            decode_response(&out[..n]),
            Some((
                REQ_READ_CELL,
                Response::Error {
                    seq: 5,
                    code: ERR_EC_ERROR,
                },
            ))
        );
    }

    #[test]
    fn dispatch_write_violation_leaves_ledger_trail() {
        // Writing an unauthorized model cell (0x00) is recorded as
        // UnauthorizedWrite in the model ledger even though the byte
        // protocol itself succeeds — exactly the "damage trail" the
        // tester wants visible.
        let mut client = EcClient::new(Link::new(), 50);
        let (tag, response) = round_trip(
            Request::WriteCell {
                seq: 6,
                addr: 0x00,
                value: 0x99,
            },
            &mut client,
        );
        assert_eq!(tag, REQ_WRITE_CELL);
        assert_eq!(response, Response::Ack { seq: 6 });
        let vm = &client.transport().vm;
        assert!(vm.violation_count() >= 1);
        let mask = vm.violation_kind_mask();
        assert_ne!(mask & (1u16 << (ViolationKind::UnauthorizedWrite as u8)), 0);
    }
}
