//! Console control protocol for the `ec-ctl` channel (PR-3).
//!
//! One request byte per message on the channel init hands to
//! `driver-host-ec` (server) and the DriverManager registry (client
//! distribution). Everything here is discovery-only: the chip-ID
//! identification block and a read-only EC RAM sweep. There is no write
//! request on this wire — EC RAM writes belong to the ACPI cell path
//! and EC flash never exists in any protocol.
//!
//! Wire format (little-endian, fixed order):
//!
//! ```text
//! request:  [0x01]                     chip-ID read
//!           [0x02]                     RAM sweep (256 cells, read-only)
//! response: [0x81, 16, b0..b15]        chip-ID block
//!           [0x82, 256, b0..b255]      sweep dump
//!           [0xE1, code]               error (1 bad request, 2 EC error)
//! ```

/// Request: read the identification block (`0x20..=0x2F` index window).
pub const REQ_CHIP_ID: u8 = 0x01;
/// Request: read-only RAM sweep of cells `0x00..=0xFF`.
pub const REQ_SWEEP: u8 = 0x02;

/// Response tag for [`REQ_CHIP_ID`].
pub const RESP_CHIP_ID: u8 = 0x81;
/// Response tag for [`REQ_SWEEP`].
pub const RESP_SWEEP: u8 = 0x82;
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
pub const MAX_REQUEST_LEN: usize = 1;
/// Largest response frame: tag + length + sweep payload.
pub const MAX_RESPONSE_LEN: usize = 2 + SWEEP_LEN;

/// Decoded console request.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Request {
    /// Read the identification block.
    ChipId,
    /// Read-only RAM sweep.
    Sweep,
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
    /// Failure with an [`ERR_*`] code.
    Error { code: u8 },
}

/// Decode one request frame; `None` on malformed or unknown input.
pub fn decode_request(bytes: &[u8]) -> Option<Request> {
    match bytes {
        [REQ_CHIP_ID] => Some(Request::ChipId),
        [REQ_SWEEP] => Some(Request::Sweep),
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
}
