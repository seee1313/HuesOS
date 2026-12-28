//! Wire-protocol logic for the Hxfs filesystem service.
//!
//! This crate holds the parts of `huesos-hxfs-service` that are pure
//! functions of bytes: framing a native request out of a channel
//! message, sizing the receive buffer, building responses, and mapping
//! filesystem errors onto protocol statuses.
//!
//! It exists so those rules can be unit tested on the host. The
//! service itself is a `no_std` binary whose logic previously required
//! live kernel channels to exercise, which meant a latent deadlock in
//! its receive-buffer sizing (a 256-byte buffer against a 4 KiB inline
//! write) shipped untested. See [`POLL_BUF_BYTES`].

#![no_std]
#![deny(unsafe_code)]
#![warn(missing_docs)]

use huesos_abi::hxfs::{
    HxfsHandleKind, HxfsRequest, HxfsResponse, HxfsStatus, HXFS_MAX_INLINE_WRITE_BYTES,
    HXFS_REQUEST_BYTES, HXFS_RESPONSE_BYTES,
};
use huesos_hxfs::HxfsError;

/// The largest native request a client may send: a fixed header plus
/// the maximum inline write payload the ABI permits.
pub const MAX_NATIVE_REQUEST_BYTES: usize = HXFS_REQUEST_BYTES + HXFS_MAX_INLINE_WRITE_BYTES;

/// Receive-buffer capacity for every channel the service polls.
///
/// This **must** equal [`MAX_NATIVE_REQUEST_BYTES`]. The kernel
/// returns `BytesTooSmall` for an oversized message *without*
/// dequeuing it, so a buffer smaller than the largest legal request
/// wedges the channel permanently: the service can never drain the
/// message at the head of the queue, and the client blocks forever.
///
/// This was a real defect — the buffer was 256 bytes, sized to the
/// largest request seen in the boot smoke test rather than to the ABI
/// limit. [`poll_buffer_admits_largest_legal_request`] pins it.
///
/// [`poll_buffer_admits_largest_legal_request`]: #
pub const POLL_BUF_BYTES: usize = MAX_NATIVE_REQUEST_BYTES;

/// Fields the service fills in when answering a request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ResponseMeta {
    /// Protocol status for the operation.
    pub status: HxfsStatus,
    /// Kind of handle returned, if any.
    pub handle_kind: HxfsHandleKind,
    /// Identifier of the returned handle.
    pub handle_id: u64,
    /// Rights granted with the handle.
    pub rights: u64,
    /// Filesystem object the response refers to.
    pub object_id: u64,
    /// Operation-specific scalar result.
    pub value: u64,
    /// Response flags.
    pub flags: u32,
}

impl ResponseMeta {
    /// A meta carrying only an error status.
    pub const fn error(status: HxfsStatus) -> Self {
        Self {
            status,
            handle_kind: HxfsHandleKind::None,
            handle_id: 0,
            rights: 0,
            object_id: 0,
            value: 0,
            flags: 0,
        }
    }
}

/// Split a received message into its request header and payload.
///
/// Returns `None` unless the message is exactly a header followed by
/// precisely `payload_len` bytes: a short, long or malformed frame is
/// rejected rather than being interpreted against adjacent bytes.
pub fn decode_native_message(bytes: &[u8]) -> Option<(HxfsRequest, &[u8])> {
    if bytes.len() < HXFS_REQUEST_BYTES {
        return None;
    }
    let request = HxfsRequest::decode(&bytes[..HXFS_REQUEST_BYTES])?;
    let payload_len = request.payload_len as usize;
    if bytes.len() != HXFS_REQUEST_BYTES.checked_add(payload_len)? {
        return None;
    }
    Some((request, &bytes[HXFS_REQUEST_BYTES..]))
}

/// Build the response header for `request`.
pub fn make_response(
    request: HxfsRequest,
    meta: ResponseMeta,
    payload_len: u32,
) -> [u8; HXFS_RESPONSE_BYTES] {
    HxfsResponse {
        version: huesos_abi::hxfs::HXFS_PROTOCOL_VERSION,
        reserved0: 0,
        status: meta.status,
        flags: meta.flags,
        request_id: request.request_id,
        handle_id: meta.handle_id,
        handle_kind: meta.handle_kind,
        rights: meta.rights,
        object_id: meta.object_id,
        value: meta.value,
        payload_len,
        reserved1: 0,
    }
    .encode()
}

/// Serialize a response and its payload into `out`.
///
/// The payload is truncated to [`HXFS_MAX_INLINE_WRITE_BYTES`] and the
/// declared `payload_len` always matches what was written, so a caller
/// cannot advertise more bytes than the frame carries. Returns the
/// number of bytes to send, or `None` if `out` is too small.
pub fn encode_response(
    request: HxfsRequest,
    meta: ResponseMeta,
    payload: &[u8],
    out: &mut [u8],
) -> Option<usize> {
    let payload_len = payload.len().min(HXFS_MAX_INLINE_WRITE_BYTES);
    let total = HXFS_RESPONSE_BYTES.checked_add(payload_len)?;
    if out.len() < total {
        return None;
    }
    let response = make_response(request, meta, payload_len as u32);
    out[..HXFS_RESPONSE_BYTES].copy_from_slice(&response);
    out[HXFS_RESPONSE_BYTES..total].copy_from_slice(&payload[..payload_len]);
    Some(total)
}

/// Map a filesystem error onto the protocol status a client sees.
pub fn status_for_error(error: HxfsError) -> HxfsStatus {
    match error {
        HxfsError::NotFound => HxfsStatus::NotFound,
        HxfsError::AlreadyExists => HxfsStatus::AlreadyExists,
        HxfsError::WrongType | HxfsError::DirectoryNotEmpty => HxfsStatus::WrongType,
        HxfsError::NeedsRecovery | HxfsError::BadJournal => HxfsStatus::NeedsRecovery,
        HxfsError::Io => HxfsStatus::IoError,
        HxfsError::NoSpace | HxfsError::QuotaExceeded => HxfsStatus::NoSpace,
        HxfsError::Compression => HxfsStatus::IoError,
        HxfsError::Unsupported | HxfsError::UnsupportedFormat | HxfsError::LegacyReadOnly => {
            HxfsStatus::Unsupported
        }
        HxfsError::EncryptedVolumeKeyUnavailable
        | HxfsError::EncryptedPolicyUnknown
        | HxfsError::EncryptedPolicyInvalid => HxfsStatus::EncryptedUnavailable,
        HxfsError::BufferTooSmall
        | HxfsError::OutOfRange
        | HxfsError::BadChecksum
        | HxfsError::BadBlock
        | HxfsError::BadTree
        | HxfsError::BadName
        | HxfsError::CompressionPolicyInvalid
        | HxfsError::InvalidArgs => HxfsStatus::Invalid,
        HxfsError::RefcountZero => HxfsStatus::RefcountZero,
    }
}

/// Split `bytes` into two NUL-separated non-empty UTF-8 strings.
pub fn split_two_strings(bytes: &[u8]) -> Option<(&str, &str)> {
    let split = bytes.iter().position(|&byte| byte == 0)?;
    let left = core::str::from_utf8(&bytes[..split]).ok()?;
    let right = core::str::from_utf8(&bytes[split + 1..]).ok()?;
    if left.is_empty() || right.is_empty() {
        return None;
    }
    Some((left, right))
}

/// Write `size=<decimal>` into `out`, returning the byte count.
pub fn write_size_info(out: &mut [u8], size: u64) -> usize {
    let prefix = b"size=";
    let mut len = prefix.len().min(out.len());
    out[..len].copy_from_slice(&prefix[..len]);
    let mut tmp = [0u8; 20];
    let mut value = size;
    let mut idx = tmp.len();
    if value == 0 {
        idx -= 1;
        tmp[idx] = b'0';
    }
    while value != 0 {
        idx -= 1;
        tmp[idx] = b'0' + (value % 10) as u8;
        value /= 10;
    }
    let digits = &tmp[idx..];
    let take = digits.len().min(out.len().saturating_sub(len));
    out[len..len + take].copy_from_slice(&digits[..take]);
    len += take;
    len
}

#[cfg(test)]
mod tests {
    use super::*;
    use huesos_abi::hxfs::HxfsOp;

    fn request(op: HxfsOp, payload_len: u32) -> HxfsRequest {
        HxfsRequest {
            version: huesos_abi::hxfs::HXFS_PROTOCOL_VERSION,
            reserved0: 0,
            op,
            flags: 0,
            request_id: 42,
            handle_id: 1,
            handle_kind: HxfsHandleKind::File,
            rights: 0,
            arg0: 0,
            arg1: 0,
            payload_len,
            reserved1: 0,
        }
    }

    /// Regression for the wedged-channel defect (audit finding #4).
    ///
    /// The receive buffer must admit the largest message the ABI lets
    /// a client send. When it was 256 bytes, a legal 4 KiB inline
    /// write could never be dequeued and the channel wedged forever.
    #[test]
    fn poll_buffer_admits_largest_legal_request() {
        assert_eq!(POLL_BUF_BYTES, MAX_NATIVE_REQUEST_BYTES);
        assert!(
            POLL_BUF_BYTES >= HXFS_REQUEST_BYTES + HXFS_MAX_INLINE_WRITE_BYTES,
            "a legal inline write must fit in the receive buffer"
        );

        // Build the largest legal frame and confirm it both fits the
        // buffer and decodes.
        let mut frame = [0u8; MAX_NATIVE_REQUEST_BYTES];
        let header = request(HxfsOp::WriteAt, HXFS_MAX_INLINE_WRITE_BYTES as u32).encode();
        frame[..HXFS_REQUEST_BYTES].copy_from_slice(&header);
        assert!(frame.len() <= POLL_BUF_BYTES);
        let Some((decoded, payload)) = decode_native_message(&frame) else {
            assert!(false, "largest legal frame must decode");
            return;
        };
        assert_eq!(decoded.payload_len as usize, HXFS_MAX_INLINE_WRITE_BYTES);
        assert_eq!(payload.len(), HXFS_MAX_INLINE_WRITE_BYTES);
    }

    #[test]
    fn decode_rejects_truncated_and_overlong_frames() {
        let header = request(HxfsOp::WriteAt, 8).encode();

        // Header only, payload missing.
        assert!(decode_native_message(&header).is_none());

        // Short header.
        assert!(decode_native_message(&header[..HXFS_REQUEST_BYTES - 1]).is_none());

        // Declares 8 payload bytes, carries 9.
        let mut long = [0u8; HXFS_REQUEST_BYTES + 9];
        long[..HXFS_REQUEST_BYTES].copy_from_slice(&header);
        assert!(decode_native_message(&long).is_none());

        // Exactly right.
        let mut exact = [0u8; HXFS_REQUEST_BYTES + 8];
        exact[..HXFS_REQUEST_BYTES].copy_from_slice(&header);
        let Some((_, payload)) = decode_native_message(&exact) else {
            assert!(false, "well-formed frame must decode");
            return;
        };
        assert_eq!(payload.len(), 8);
    }

    #[test]
    fn decode_rejects_payload_len_beyond_abi_limit() {
        // `HxfsRequest::decode` enforces the inline-write cap, so an
        // oversized declaration never reaches the framing check.
        let header = request(HxfsOp::WriteAt, HXFS_MAX_INLINE_WRITE_BYTES as u32 + 1).encode();
        let mut frame = [0u8; HXFS_REQUEST_BYTES];
        frame.copy_from_slice(&header);
        assert!(decode_native_message(&frame).is_none());
    }

    #[test]
    fn encode_response_declares_the_length_it_writes() {
        let req = request(HxfsOp::ReadAt, 0);
        let payload = [7u8; 32];
        let mut out = [0u8; MAX_NATIVE_REQUEST_BYTES];
        let Some(total) =
            encode_response(req, ResponseMeta::error(HxfsStatus::Ok), &payload, &mut out)
        else {
            assert!(false, "encoding must succeed");
            return;
        };
        assert_eq!(total, HXFS_RESPONSE_BYTES + payload.len());
        let Some(decoded) = HxfsResponse::decode(&out[..HXFS_RESPONSE_BYTES]) else {
            assert!(false, "response must decode");
            return;
        };
        assert_eq!(decoded.payload_len as usize, payload.len());
        assert_eq!(decoded.request_id, req.request_id);
        assert_eq!(&out[HXFS_RESPONSE_BYTES..total], &payload[..]);
    }

    #[test]
    fn encode_response_truncates_oversized_payload_consistently() {
        let req = request(HxfsOp::ReadAt, 0);
        let payload = [1u8; HXFS_MAX_INLINE_WRITE_BYTES + 64];
        let mut out = [0u8; MAX_NATIVE_REQUEST_BYTES];
        let Some(total) =
            encode_response(req, ResponseMeta::error(HxfsStatus::Ok), &payload, &mut out)
        else {
            assert!(false, "encoding must succeed");
            return;
        };
        assert_eq!(total, HXFS_RESPONSE_BYTES + HXFS_MAX_INLINE_WRITE_BYTES);
        let Some(decoded) = HxfsResponse::decode(&out[..HXFS_RESPONSE_BYTES]) else {
            assert!(false, "response must decode");
            return;
        };
        // The declared length must never exceed what was written.
        assert_eq!(
            decoded.payload_len as usize,
            total - HXFS_RESPONSE_BYTES,
            "declared payload_len must match the bytes actually sent"
        );
    }

    #[test]
    fn encode_response_refuses_a_short_buffer() {
        let req = request(HxfsOp::ReadAt, 0);
        let mut out = [0u8; HXFS_RESPONSE_BYTES];
        assert_eq!(
            encode_response(
                req,
                ResponseMeta::error(HxfsStatus::Ok),
                &[1, 2, 3],
                &mut out
            ),
            None
        );
    }

    #[test]
    fn quota_errors_map_to_no_space() {
        // The roadmap makes NoSpace the user-visible quota breach.
        assert_eq!(
            status_for_error(HxfsError::QuotaExceeded),
            HxfsStatus::NoSpace
        );
        assert_eq!(status_for_error(HxfsError::NoSpace), HxfsStatus::NoSpace);
        assert_eq!(status_for_error(HxfsError::NotFound), HxfsStatus::NotFound);
        assert_eq!(
            status_for_error(HxfsError::DirectoryNotEmpty),
            HxfsStatus::WrongType
        );
    }

    #[test]
    fn split_two_strings_requires_two_non_empty_parts() {
        assert_eq!(split_two_strings(b"from\0to"), Some(("from", "to")));
        assert_eq!(split_two_strings(b"\0to"), None);
        assert_eq!(split_two_strings(b"from\0"), None);
        assert_eq!(split_two_strings(b"no-separator"), None);
    }

    #[test]
    fn write_size_info_formats_and_bounds() {
        let mut out = [0u8; 32];
        let n = write_size_info(&mut out, 0);
        assert_eq!(&out[..n], b"size=0");

        let n = write_size_info(&mut out, 4096);
        assert_eq!(&out[..n], b"size=4096");

        let n = write_size_info(&mut out, u64::MAX);
        assert_eq!(&out[..n], b"size=18446744073709551615");

        // A short buffer must be respected, not overrun.
        let mut small = [0u8; 7];
        let n = write_size_info(&mut small, 123_456);
        assert!(n <= small.len());
        assert_eq!(&small[..n], b"size=12");
    }

    /// A CreateBlob response carries a 32-byte content hash after the
    /// fixed header, and the frame the service builds must declare
    /// exactly that much payload.
    ///
    /// Regression: the service originally answered CreateBlob with a
    /// bare header, so the caller received a readable view of an
    /// object whose name it could never learn -- useless in a
    /// content-addressed store.
    #[test]
    fn create_blob_frame_carries_the_content_hash() {
        let request = request(HxfsOp::CreateBlob, 0);
        let hash = [0xA7u8; 32];
        let meta = ResponseMeta {
            status: huesos_abi::hxfs::HxfsStatus::Ok,
            handle_kind: huesos_abi::hxfs::HxfsHandleKind::BlobView,
            handle_id: 9,
            rights: huesos_abi::hxfs::rights::READ,
            object_id: 0,
            value: 52,
            flags: huesos_abi::hxfs::response_flags::HANDLE_TRANSFERRED,
        };
        let mut out = [0u8; MAX_NATIVE_REQUEST_BYTES];
        let Some(total) = encode_response(request, meta, &hash, &mut out) else {
            assert!(false, "a 32-byte payload must encode");
            return;
        };
        assert_eq!(total, HXFS_RESPONSE_BYTES + 32);
        let Some(decoded) = HxfsResponse::decode(&out[..HXFS_RESPONSE_BYTES]) else {
            assert!(false, "the header must decode");
            return;
        };
        assert_eq!(decoded.payload_len, 32);
        assert_eq!(&out[HXFS_RESPONSE_BYTES..total], &hash);
    }

    /// The response must echo the request id, so a client can tell an
    /// answer to its own request from one left over on the channel.
    ///
    /// Regression: `request_id` used to be a constant nobody checked.
    /// A client that abandoned one request then read every later
    /// answer one message out of step -- and for a handle-carrying
    /// response that means adopting a view of the wrong object.
    #[test]
    fn responses_echo_the_request_id() {
        let mut request = request(HxfsOp::OpenBlob, 0);
        request.request_id = 0xDEAD_BEEF;
        let meta = ResponseMeta {
            status: huesos_abi::hxfs::HxfsStatus::Ok,
            handle_kind: huesos_abi::hxfs::HxfsHandleKind::BlobView,
            handle_id: 1,
            rights: huesos_abi::hxfs::rights::READ,
            object_id: 0,
            value: 0,
            flags: 0,
        };
        let encoded = make_response(request, meta, 0);
        let Some(decoded) = HxfsResponse::decode(&encoded) else {
            assert!(false, "the header must decode");
            return;
        };
        assert_eq!(decoded.request_id, 0xDEAD_BEEF);
    }

    #[test]
    fn cross_volume_quota_wire_records_roundtrip_and_fail_closed() {
        let rec = CrossVolumeQuotaRecord {
            volume_id: 7,
            max_bytes: 65536,
            used_bytes: 4096,
            max_objects: 64,
            used_objects: 3,
        };
        let mut buf = [0u8; CROSS_VOLUME_QUOTA_RECORD_BYTES];
        assert_eq!(rec.encode(&mut buf), Some(CROSS_VOLUME_QUOTA_RECORD_BYTES));
        assert_eq!(CrossVolumeQuotaRecord::decode(&buf), Some(rec));
        assert_eq!(CrossVolumeQuotaRecord::decode(&buf[..12]), None);

        let req = CrossVolumeQuotaRequest {
            op: CrossVolumeQuotaOp::Transfer,
            src_volume_id: 1,
            dst_volume_id: 2,
            bytes: 8192,
            objects: 4,
        };
        let mut rbuf = [0u8; CROSS_VOLUME_QUOTA_REQUEST_BYTES];
        assert_eq!(
            req.encode(&mut rbuf),
            Some(CROSS_VOLUME_QUOTA_REQUEST_BYTES)
        );
        assert_eq!(CrossVolumeQuotaRequest::decode(&rbuf), Some(req));
        rbuf[0] = 99; // unknown op
        assert_eq!(CrossVolumeQuotaRequest::decode(&rbuf), None);
        rbuf[0] = CrossVolumeQuotaOp::Transfer as u8;
        rbuf[1] = 1; // non-zero reserved byte
        assert_eq!(CrossVolumeQuotaRequest::decode(&rbuf), None);
    }

    #[test]
    fn dispatch_cross_volume_quota_frame_handles_get_set_transfer() {
        use huesos_hxfs::quota::{CrossVolumeQuotaPool, VolumeQuota, VolumeUsage};

        let mut pool = CrossVolumeQuotaPool::<4>::new();
        assert!(pool
            .register(
                10,
                VolumeQuota {
                    max_physical_bytes: 16_384,
                    max_objects: 8,
                },
                VolumeUsage {
                    physical_bytes: 4_096,
                    objects: 2,
                },
            )
            .is_ok());
        assert!(pool
            .register(
                20,
                VolumeQuota {
                    max_physical_bytes: 4_096,
                    max_objects: 4,
                },
                VolumeUsage {
                    physical_bytes: 0,
                    objects: 0,
                },
            )
            .is_ok());

        let mut req_buf = [0u8; CROSS_VOLUME_QUOTA_REQUEST_BYTES];
        let mut resp_buf = [0u8; CROSS_VOLUME_QUOTA_RECORD_BYTES];
        let xfer = CrossVolumeQuotaRequest {
            op: CrossVolumeQuotaOp::Transfer,
            src_volume_id: 10,
            dst_volume_id: 20,
            bytes: 4_096,
            objects: 2,
        };
        assert_eq!(xfer.encode(&mut req_buf), Some(40));
        assert_eq!(
            dispatch_cross_volume_quota_frame(&mut pool, &req_buf, &mut resp_buf),
            Ok(40)
        );
        let rec = CrossVolumeQuotaRecord::decode(&resp_buf);
        assert_eq!(rec.map(|r| r.max_bytes), Some(12_288));
        assert_eq!(rec.map(|r| r.max_objects), Some(6));
        assert_eq!(
            pool.get(20).map(|e| e.quota.max_physical_bytes),
            Some(8_192)
        );

        let set = CrossVolumeQuotaRequest {
            op: CrossVolumeQuotaOp::Set,
            src_volume_id: 20,
            dst_volume_id: 0,
            bytes: 10_240,
            objects: 10,
        };
        assert_eq!(set.encode(&mut req_buf), Some(40));
        assert_eq!(
            dispatch_cross_volume_quota_frame(&mut pool, &req_buf, &mut resp_buf),
            Ok(40)
        );
        assert_eq!(
            CrossVolumeQuotaRecord::decode(&resp_buf).map(|r| r.max_bytes),
            Some(10_240)
        );

        let get = CrossVolumeQuotaRequest {
            op: CrossVolumeQuotaOp::Get,
            src_volume_id: 20,
            dst_volume_id: 0,
            bytes: 0,
            objects: 0,
        };
        assert_eq!(get.encode(&mut req_buf), Some(40));
        assert_eq!(
            dispatch_cross_volume_quota_frame(&mut pool, &req_buf, &mut resp_buf),
            Ok(40)
        );
        assert_eq!(
            CrossVolumeQuotaRecord::decode(&resp_buf).map(|r| r.max_objects),
            Some(10)
        );
    }
}

/// Wire size of [`CrossVolumeQuotaRecord`].
pub const CROSS_VOLUME_QUOTA_RECORD_BYTES: usize = 40;
/// Wire size of [`CrossVolumeQuotaRequest`].
pub const CROSS_VOLUME_QUOTA_REQUEST_BYTES: usize = 40;

/// Zero-heap cross-volume quota management opcode.
#[repr(u8)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CrossVolumeQuotaOp {
    /// Query one volume's quota record.
    Get = 1,
    /// Set one volume's hard limits.
    Set = 2,
    /// Atomically transfer bytes/objects budget between two volumes.
    Transfer = 3,
}

impl CrossVolumeQuotaOp {
    /// Decode opcode from wire byte (fails closed on unknown values).
    pub const fn from_u8(v: u8) -> Option<Self> {
        match v {
            1 => Some(Self::Get),
            2 => Some(Self::Set),
            3 => Some(Self::Transfer),
            _ => None,
        }
    }
}

/// Zero-heap fixed-size cross-volume quota wire record (`40` bytes LE).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CrossVolumeQuotaRecord {
    /// Target volume identifier.
    pub volume_id: u64,
    /// Physical-byte hard limit (`0` = unlimited).
    pub max_bytes: u64,
    /// Current physical-byte usage.
    pub used_bytes: u64,
    /// Object-count hard limit (`0` = unlimited).
    pub max_objects: u64,
    /// Current object count.
    pub used_objects: u64,
}

impl CrossVolumeQuotaRecord {
    /// Encode into `out` (`CROSS_VOLUME_QUOTA_RECORD_BYTES` bytes).
    pub fn encode(&self, out: &mut [u8]) -> Option<usize> {
        if out.len() < CROSS_VOLUME_QUOTA_RECORD_BYTES {
            return None;
        }
        out[0..8].copy_from_slice(&self.volume_id.to_le_bytes());
        out[8..16].copy_from_slice(&self.max_bytes.to_le_bytes());
        out[16..24].copy_from_slice(&self.used_bytes.to_le_bytes());
        out[24..32].copy_from_slice(&self.max_objects.to_le_bytes());
        out[32..40].copy_from_slice(&self.used_objects.to_le_bytes());
        Some(CROSS_VOLUME_QUOTA_RECORD_BYTES)
    }

    /// Decode an exact `40`-byte record.
    pub fn decode(bytes: &[u8]) -> Option<Self> {
        if bytes.len() != CROSS_VOLUME_QUOTA_RECORD_BYTES {
            return None;
        }
        Some(Self {
            volume_id: u64::from_le_bytes([
                bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7],
            ]),
            max_bytes: u64::from_le_bytes([
                bytes[8], bytes[9], bytes[10], bytes[11], bytes[12], bytes[13], bytes[14],
                bytes[15],
            ]),
            used_bytes: u64::from_le_bytes([
                bytes[16], bytes[17], bytes[18], bytes[19], bytes[20], bytes[21], bytes[22],
                bytes[23],
            ]),
            max_objects: u64::from_le_bytes([
                bytes[24], bytes[25], bytes[26], bytes[27], bytes[28], bytes[29], bytes[30],
                bytes[31],
            ]),
            used_objects: u64::from_le_bytes([
                bytes[32], bytes[33], bytes[34], bytes[35], bytes[36], bytes[37], bytes[38],
                bytes[39],
            ]),
        })
    }
}

/// Zero-heap fixed-size cross-volume quota management request (`40` bytes LE).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CrossVolumeQuotaRequest {
    /// Operation selector.
    pub op: CrossVolumeQuotaOp,
    /// Source (or target for `Get`/`Set`) volume identifier.
    pub src_volume_id: u64,
    /// Destination volume identifier (`0` for `Get`/`Set`).
    pub dst_volume_id: u64,
    /// Bytes limit (for `Set`) or delta (for `Transfer`).
    pub bytes: u64,
    /// Objects limit (for `Set`) or delta (for `Transfer`).
    pub objects: u64,
}

impl CrossVolumeQuotaRequest {
    /// Encode into `out` (`CROSS_VOLUME_QUOTA_REQUEST_BYTES` bytes).
    pub fn encode(&self, out: &mut [u8]) -> Option<usize> {
        if out.len() < CROSS_VOLUME_QUOTA_REQUEST_BYTES {
            return None;
        }
        out[0] = self.op as u8;
        out[1..8].fill(0);
        out[8..16].copy_from_slice(&self.src_volume_id.to_le_bytes());
        out[16..24].copy_from_slice(&self.dst_volume_id.to_le_bytes());
        out[24..32].copy_from_slice(&self.bytes.to_le_bytes());
        out[32..40].copy_from_slice(&self.objects.to_le_bytes());
        Some(CROSS_VOLUME_QUOTA_REQUEST_BYTES)
    }

    /// Decode an exact `40`-byte request, rejecting unknown opcodes and non-zero reserved bytes.
    pub fn decode(bytes: &[u8]) -> Option<Self> {
        if bytes.len() != CROSS_VOLUME_QUOTA_REQUEST_BYTES {
            return None;
        }
        if bytes[1..8].iter().any(|&b| b != 0) {
            return None;
        }
        let op = CrossVolumeQuotaOp::from_u8(bytes[0])?;
        Some(Self {
            op,
            src_volume_id: u64::from_le_bytes([
                bytes[8], bytes[9], bytes[10], bytes[11], bytes[12], bytes[13], bytes[14],
                bytes[15],
            ]),
            dst_volume_id: u64::from_le_bytes([
                bytes[16], bytes[17], bytes[18], bytes[19], bytes[20], bytes[21], bytes[22],
                bytes[23],
            ]),
            bytes: u64::from_le_bytes([
                bytes[24], bytes[25], bytes[26], bytes[27], bytes[28], bytes[29], bytes[30],
                bytes[31],
            ]),
            objects: u64::from_le_bytes([
                bytes[32], bytes[33], bytes[34], bytes[35], bytes[36], bytes[37], bytes[38],
                bytes[39],
            ]),
        })
    }
}

/// Dispatch a decoded [`CrossVolumeQuotaRequest`] against a zero-heap
/// [`huesos_hxfs::quota::CrossVolumeQuotaPool`], returning the updated source
/// volume snapshot on success.
pub fn dispatch_cross_volume_quota<const N: usize>(
    pool: &mut huesos_hxfs::quota::CrossVolumeQuotaPool<N>,
    req: CrossVolumeQuotaRequest,
) -> Result<CrossVolumeQuotaRecord, huesos_hxfs::quota::QuotaPoolError> {
    use huesos_hxfs::quota::{QuotaPoolError, VolumeQuota};

    match req.op {
        CrossVolumeQuotaOp::Get => {
            let entry = pool
                .get(req.src_volume_id)
                .ok_or(QuotaPoolError::NotFound)?;
            Ok(CrossVolumeQuotaRecord {
                volume_id: entry.volume_id,
                max_bytes: entry.quota.max_physical_bytes,
                max_objects: entry.quota.max_objects,
                used_bytes: entry.usage.physical_bytes,
                used_objects: entry.usage.objects,
            })
        }
        CrossVolumeQuotaOp::Set => {
            pool.set_limits(
                req.src_volume_id,
                VolumeQuota {
                    max_physical_bytes: req.bytes,
                    max_objects: req.objects,
                },
            )?;
            let entry = pool
                .get(req.src_volume_id)
                .ok_or(QuotaPoolError::NotFound)?;
            Ok(CrossVolumeQuotaRecord {
                volume_id: entry.volume_id,
                max_bytes: entry.quota.max_physical_bytes,
                max_objects: entry.quota.max_objects,
                used_bytes: entry.usage.physical_bytes,
                used_objects: entry.usage.objects,
            })
        }
        CrossVolumeQuotaOp::Transfer => {
            pool.transfer_quota(req.src_volume_id, req.dst_volume_id, req.bytes, req.objects)?;
            let entry = pool
                .get(req.src_volume_id)
                .ok_or(QuotaPoolError::NotFound)?;
            Ok(CrossVolumeQuotaRecord {
                volume_id: entry.volume_id,
                max_bytes: entry.quota.max_physical_bytes,
                max_objects: entry.quota.max_objects,
                used_bytes: entry.usage.physical_bytes,
                used_objects: entry.usage.objects,
            })
        }
    }
}

/// Zero-heap wire entrypoint: decode a 40-byte request frame, apply it
/// atomically to `pool`, and encode the 40-byte response record into `out`.
pub fn dispatch_cross_volume_quota_frame<const N: usize>(
    pool: &mut huesos_hxfs::quota::CrossVolumeQuotaPool<N>,
    req_bytes: &[u8],
    out: &mut [u8],
) -> Result<usize, huesos_hxfs::quota::QuotaPoolError> {
    let req = CrossVolumeQuotaRequest::decode(req_bytes)
        .ok_or(huesos_hxfs::quota::QuotaPoolError::NotFound)?;
    let rec = dispatch_cross_volume_quota(pool, req)?;
    rec.encode(out)
        .ok_or(huesos_hxfs::quota::QuotaPoolError::PoolFull)
}
