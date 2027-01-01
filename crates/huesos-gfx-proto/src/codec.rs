//! Safe, allocation-free codec for the HGFX wire protocol (ADR-005).
//!
//! Every HGFX message is a fixed [`huesos_abi::gfx::GfxHeader`] followed
//! by an `op`-specific payload of fixed-size `#[repr(C)]` structs. This
//! module encodes and decodes those messages without `unsafe`, operating
//! over plain byte slices so it runs identically in the kernel, in
//! `huekrnl.exe`, and in host tests.
//!
//! The codec is the single place where wire bytes become typed structs and
//! back, so a layout change is one module to update and the host tests
//! below pin every round-trip.

#![forbid(unsafe_code)]

use huesos_abi::gfx::{
    Access, AllocVmoMsg, CachePolicy, CpuAccessMsg, CreateContextMsg, CreateFenceMsg,
    CreateQueueMsg, DisplayConfigMsg, DisplayConfigSnapshot, GfxHandle, GfxHandleKind, GfxHeader,
    GfxOp, GfxResponse, GfxStatus, MapGpuMsg, PlaneEntry, PlaneKind, PresentMsg, SubmitMsg,
    TdrAckMsg, VSyncMsg, MAX_PLANES,
};

/// A zeroed plane entry (kind disabled, empty handle), used to pad the
/// unused slots of a decoded snapshot so it round-trips cleanly.
const fn default_plane() -> PlaneEntry {
    PlaneEntry {
        kind: PlaneKind::Primary,
        enabled: 0,
        surface: GfxHandle::none(),
        layer: 0,
        x: 0,
        y: 0,
        width: 0,
        height: 0,
        refresh_hz: 0,
    }
}

/// Largest encoded HGFX message: header + the heaviest payload
/// (`DisplayConfigSnapshot` with a full plane array).
pub const MAX_MESSAGE_BYTES: usize = 1024;

/// A forward cursor writing typed fields into a fixed byte buffer.
///
/// All writes are bounds-checked; an overflow returns `None` rather than
/// panicking, so a malformed caller can never drive a write past the
/// buffer.
pub struct Writer<'a> {
    buf: &'a mut [u8],
    pos: usize,
}

impl<'a> Writer<'a> {
    /// Wrap a scratch buffer.
    pub fn new(buf: &'a mut [u8]) -> Self {
        Self { buf, pos: 0 }
    }

    /// Bytes written so far.
    pub const fn written(&self) -> usize {
        self.pos
    }

    fn put_u8(&mut self, value: u8) -> Option<()> {
        let slot = self.buf.get_mut(self.pos)?;
        *slot = value;
        self.pos += 1;
        Some(())
    }

    fn put_u16(&mut self, value: u16) -> Option<()> {
        self.put_u8(value as u8)?;
        self.put_u8((value >> 8) as u8)
    }

    fn put_u32(&mut self, value: u32) -> Option<()> {
        self.put_u16(value as u16)?;
        self.put_u16((value >> 16) as u16)
    }

    fn put_u64(&mut self, value: u64) -> Option<()> {
        self.put_u32(value as u32)?;
        self.put_u32((value >> 32) as u32)
    }
}

/// A forward cursor reading typed fields out of a byte slice.
///
/// Every read is bounds-checked; running past the end returns `None`, so
/// a truncated or malformed message is rejected rather than interpreted
/// against adjacent bytes (the same discipline `huesos-hxfs-proto` uses).
pub struct Reader<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    /// Wrap a slice.
    pub fn new(buf: &'a [u8]) -> Self {
        Self { buf, pos: 0 }
    }

    /// Bytes remaining to read.
    pub const fn remaining(&self) -> usize {
        self.buf.len() - self.pos
    }

    fn get_u8(&mut self) -> Option<u8> {
        let byte = *self.buf.get(self.pos)?;
        self.pos += 1;
        Some(byte)
    }

    fn get_u16(&mut self) -> Option<u16> {
        let lo = self.get_u8()?;
        let hi = self.get_u8()?;
        Some((hi as u16) << 8 | lo as u16)
    }

    fn get_u32(&mut self) -> Option<u32> {
        let lo = self.get_u16()?;
        let hi = self.get_u16()?;
        Some((hi as u32) << 16 | lo as u32)
    }

    fn get_u64(&mut self) -> Option<u64> {
        let lo = self.get_u32()?;
        let hi = self.get_u32()?;
        Some((hi as u64) << 32 | lo as u64)
    }
}

/// Encode the fixed header for `op` with a payload of `payload_len` bytes.
///
/// The wire layout matches the `#[repr(C)]` [`GfxHeader`]: magic (u32),
/// version (u16), op (u8), one padding byte (aligning `payload_len`),
/// payload_len (u32) — 12 bytes total.
pub fn encode_header(
    op: GfxOp,
    payload_len: u32,
) -> Option<[u8; huesos_abi::gfx::GFX_HEADER_BYTES]> {
    let mut buf = [0u8; huesos_abi::gfx::GFX_HEADER_BYTES];
    let mut w = Writer::new(&mut buf);
    w.put_u32(huesos_abi::gfx::MAGIC)?;
    w.put_u16(huesos_abi::gfx::VERSION)?;
    w.put_u8(op as u8)?;
    w.put_u8(0)?; // repr(C) padding to align payload_len
    w.put_u32(payload_len)?;
    if w.written() != huesos_abi::gfx::GFX_HEADER_BYTES {
        return None;
    }
    Some(buf)
}

/// Decode a fixed header from a slice.
///
/// Returns `None` unless the slice is exactly a header and the magic/
/// version/opcode are valid.
pub fn decode_header(bytes: &[u8]) -> Option<GfxHeader> {
    if bytes.len() != huesos_abi::gfx::GFX_HEADER_BYTES {
        return None;
    }
    let mut r = Reader::new(bytes);
    let magic = r.get_u32()?;
    let version = r.get_u16()?;
    let op_raw = r.get_u8()?;
    let _padding = r.get_u8()?; // repr(C) padding
    let payload_len = r.get_u32()?;
    if magic != huesos_abi::gfx::MAGIC {
        return None;
    }
    if version != huesos_abi::gfx::VERSION {
        return None;
    }
    let op = GfxOp::from_raw(op_raw)?;
    Some(GfxHeader {
        magic,
        version,
        op,
        payload_len,
    })
}

/// Encode a full message (header + payload) into `out`.
///
/// Returns the total bytes written, or `None` if `out` is too small.
pub fn encode_message(op: GfxOp, payload: &[u8], out: &mut [u8]) -> Option<usize> {
    let header = encode_header(op, payload.len() as u32)?;
    if out.len() < header.len() + payload.len() {
        return None;
    }
    out[..header.len()].copy_from_slice(&header);
    out[header.len()..header.len() + payload.len()].copy_from_slice(payload);
    Some(header.len() + payload.len())
}

/// Decode a full message: header + payload.
///
/// Returns the header and the payload slice (borrowed from `bytes`), or
/// `None` if the framing is malformed.
pub fn decode_message(bytes: &[u8]) -> Option<(GfxHeader, &[u8])> {
    let header_len = huesos_abi::gfx::GFX_HEADER_BYTES;
    if bytes.len() < header_len {
        return None;
    }
    // decode_header requires exactly header_len bytes; slice the fixed
    // header off the front of the full message before decoding it.
    let header = decode_header(&bytes[..header_len])?;
    let payload_len = header.payload_len as usize;
    let payload = bytes.get(header_len..header_len.checked_add(payload_len)?)?;
    Some((header, payload))
}

// ============================================================================
// Payload codecs
// ============================================================================

fn put_handle(w: &mut Writer, handle: GfxHandle) -> Option<()> {
    w.put_u8(handle.kind as u8)?;
    w.put_u64(handle.id)?;
    w.put_u64(handle.rights)
}

fn get_handle(r: &mut Reader) -> Option<GfxHandle> {
    let kind_raw = r.get_u8()?;
    let id = r.get_u64()?;
    let rights = r.get_u64()?;
    Some(GfxHandle {
        kind: GfxHandleKind::from_raw(kind_raw)?,
        id,
        rights,
    })
}

/// Encode `NegotiateMsg` into `out`.
pub fn encode_negotiate(msg: &huesos_abi::gfx::NegotiateMsg, out: &mut [u8]) -> Option<usize> {
    let mut w = Writer::new(out);
    w.put_u16(msg.version)?;
    w.put_u32(msg.client_features)?;
    w.put_u32(msg.service_features)?;
    w.put_u16(msg.negotiated_version)?;
    Some(w.written())
}

/// Decode `NegotiateMsg` from `bytes`.
pub fn decode_negotiate(bytes: &[u8]) -> Option<huesos_abi::gfx::NegotiateMsg> {
    let mut r = Reader::new(bytes);
    Some(huesos_abi::gfx::NegotiateMsg {
        version: r.get_u16()?,
        client_features: r.get_u32()?,
        service_features: r.get_u32()?,
        negotiated_version: r.get_u16()?,
    })
}

/// Encode `AllocVmoMsg` into `out`.
pub fn encode_alloc_vmo(msg: &AllocVmoMsg, out: &mut [u8]) -> Option<usize> {
    let mut w = Writer::new(out);
    w.put_u64(msg.len)?;
    w.put_u8(msg.policy as u8)?;
    w.put_u8(msg.placement as u8)?;
    Some(w.written())
}

/// Decode `AllocVmoMsg` from `bytes`.
pub fn decode_alloc_vmo(bytes: &[u8]) -> Option<AllocVmoMsg> {
    let mut r = Reader::new(bytes);
    let len = r.get_u64()?;
    let policy = CachePolicy::from_raw(r.get_u8()?)?;
    let placement = huesos_abi::gfx::PlacementRule::from_raw(r.get_u8()?)?;
    Some(AllocVmoMsg {
        len,
        policy,
        placement,
    })
}

/// Encode `MapGpuMsg` into `out`.
pub fn encode_map_gpu(msg: &MapGpuMsg, out: &mut [u8]) -> Option<usize> {
    let mut w = Writer::new(out);
    w.put_u64(msg.gpuva)?;
    put_handle(&mut w, msg.vmo)?;
    w.put_u64(msg.len)?;
    w.put_u32(msg.rights)?;
    w.put_u32(msg.flags)?;
    Some(w.written())
}

/// Decode `MapGpuMsg` from `bytes`.
pub fn decode_map_gpu(bytes: &[u8]) -> Option<MapGpuMsg> {
    let mut r = Reader::new(bytes);
    let gpuva = r.get_u64()?;
    let vmo = get_handle(&mut r)?;
    let len = r.get_u64()?;
    let rights = r.get_u32()?;
    let flags = r.get_u32()?;
    Some(MapGpuMsg {
        gpuva,
        vmo,
        len,
        rights,
        flags,
    })
}

/// Encode `CpuAccessMsg` into `out`.
pub fn encode_cpu_access(msg: &CpuAccessMsg, out: &mut [u8]) -> Option<usize> {
    let mut w = Writer::new(out);
    put_handle(&mut w, msg.vmo)?;
    w.put_u64(msg.offset)?;
    w.put_u64(msg.len)?;
    w.put_u8(msg.access as u8)?;
    Some(w.written())
}

/// Decode `CpuAccessMsg` from `bytes`.
pub fn decode_cpu_access(bytes: &[u8]) -> Option<CpuAccessMsg> {
    let mut r = Reader::new(bytes);
    let vmo = get_handle(&mut r)?;
    let offset = r.get_u64()?;
    let len = r.get_u64()?;
    let access = Access::from_raw(r.get_u8()?)?;
    Some(CpuAccessMsg {
        vmo,
        offset,
        len,
        access,
    })
}

/// Encode `CreateContextMsg` into `out`.
pub fn encode_create_context(msg: &CreateContextMsg, out: &mut [u8]) -> Option<usize> {
    let mut w = Writer::new(out);
    w.put_u64(msg.budget_bytes)?;
    w.put_u64(msg.gpuvm_bytes)?;
    Some(w.written())
}

/// Decode `CreateContextMsg` from `bytes`.
pub fn decode_create_context(bytes: &[u8]) -> Option<CreateContextMsg> {
    let mut r = Reader::new(bytes);
    let budget_bytes = r.get_u64()?;
    let gpuvm_bytes = r.get_u64()?;
    Some(CreateContextMsg {
        budget_bytes,
        gpuvm_bytes,
    })
}

/// Encode `CreateQueueMsg` into `out`.
pub fn encode_create_queue(msg: &CreateQueueMsg, out: &mut [u8]) -> Option<usize> {
    let mut w = Writer::new(out);
    put_handle(&mut w, msg.context)?;
    put_handle(&mut w, msg.submit_ring)?;
    put_handle(&mut w, msg.completion_ring)?;
    Some(w.written())
}

/// Decode `CreateQueueMsg` from `bytes`.
pub fn decode_create_queue(bytes: &[u8]) -> Option<CreateQueueMsg> {
    let mut r = Reader::new(bytes);
    let context = get_handle(&mut r)?;
    let submit_ring = get_handle(&mut r)?;
    let completion_ring = get_handle(&mut r)?;
    Some(CreateQueueMsg {
        context,
        submit_ring,
        completion_ring,
    })
}

/// Encode `SubmitMsg` into `out`.
pub fn encode_submit(msg: &SubmitMsg, out: &mut [u8]) -> Option<usize> {
    let mut w = Writer::new(out);
    put_handle(&mut w, msg.queue)?;
    w.put_u64(msg.seq)?;
    put_handle(&mut w, msg.fence)?;
    w.put_u32(msg.cmd_blob_len)?;
    w.put_u8(msg.priority)?;
    w.put_u32(msg.deadline_us)?;
    Some(w.written())
}

/// Decode `SubmitMsg` from `bytes`.
pub fn decode_submit(bytes: &[u8]) -> Option<SubmitMsg> {
    let mut r = Reader::new(bytes);
    let queue = get_handle(&mut r)?;
    let seq = r.get_u64()?;
    let fence = get_handle(&mut r)?;
    let cmd_blob_len = r.get_u32()?;
    let priority = r.get_u8()?;
    let deadline_us = r.get_u32()?;
    Some(SubmitMsg {
        queue,
        seq,
        fence,
        cmd_blob_len,
        priority,
        deadline_us,
    })
}

/// Encode `CreateFenceMsg` into `out`.
pub fn encode_create_fence(msg: &CreateFenceMsg, out: &mut [u8]) -> Option<usize> {
    let mut w = Writer::new(out);
    w.put_u64(msg.vmo_len)?;
    w.put_u64(msg.initial)?;
    Some(w.written())
}

/// Decode `CreateFenceMsg` from `bytes`.
pub fn decode_create_fence(bytes: &[u8]) -> Option<CreateFenceMsg> {
    let mut r = Reader::new(bytes);
    let vmo_len = r.get_u64()?;
    let initial = r.get_u64()?;
    Some(CreateFenceMsg { vmo_len, initial })
}

/// Encode `PresentMsg` into `out`.
pub fn encode_present(msg: &PresentMsg, out: &mut [u8]) -> Option<usize> {
    let mut w = Writer::new(out);
    put_handle(&mut w, msg.display)?;
    put_handle(&mut w, msg.surface)?;
    w.put_u32(msg.layer)?;
    put_handle(&mut w, msg.flip_fence)?;
    Some(w.written())
}

/// Decode `PresentMsg` from `bytes`.
pub fn decode_present(bytes: &[u8]) -> Option<PresentMsg> {
    let mut r = Reader::new(bytes);
    let display = get_handle(&mut r)?;
    let surface = get_handle(&mut r)?;
    let layer = r.get_u32()?;
    let flip_fence = get_handle(&mut r)?;
    Some(PresentMsg {
        display,
        surface,
        layer,
        flip_fence,
    })
}

/// Encode `VSyncMsg` into `out`.
pub fn encode_vsync(msg: &VSyncMsg, out: &mut [u8]) -> Option<usize> {
    let mut w = Writer::new(out);
    w.put_u64(msg.vblank_seq)?;
    w.put_u64(msg.config_stamp)?;
    Some(w.written())
}

/// Decode `VSyncMsg` from `bytes`.
pub fn decode_vsync(bytes: &[u8]) -> Option<VSyncMsg> {
    let mut r = Reader::new(bytes);
    let vblank_seq = r.get_u64()?;
    let config_stamp = r.get_u64()?;
    Some(VSyncMsg {
        vblank_seq,
        config_stamp,
    })
}

fn put_plane_entry(w: &mut Writer, entry: &PlaneEntry) -> Option<()> {
    w.put_u8(entry.kind as u8)?;
    w.put_u8(entry.enabled)?;
    put_handle(w, entry.surface)?;
    w.put_u32(entry.layer)?;
    w.put_u32(entry.x)?;
    w.put_u32(entry.y)?;
    w.put_u32(entry.width)?;
    w.put_u32(entry.height)?;
    w.put_u32(entry.refresh_hz)
}

fn get_plane_entry(r: &mut Reader) -> Option<PlaneEntry> {
    let kind = PlaneKind::from_raw(r.get_u8()?)?;
    let enabled = r.get_u8()?;
    let surface = get_handle(r)?;
    let layer = r.get_u32()?;
    let x = r.get_u32()?;
    let y = r.get_u32()?;
    let width = r.get_u32()?;
    let height = r.get_u32()?;
    let refresh_hz = r.get_u32()?;
    Some(PlaneEntry {
        kind,
        enabled,
        surface,
        layer,
        x,
        y,
        width,
        height,
        refresh_hz,
    })
}

/// Encode `DisplayConfigMsg` into `out`.
///
/// Only `plane_count` entries are written; the rest of the fixed plane
/// array is zeroed, so an encoded snapshot round-trips to the same
/// plane count it declared.
pub fn encode_display_config(msg: &DisplayConfigMsg, out: &mut [u8]) -> Option<usize> {
    let mut w = Writer::new(out);
    put_handle(&mut w, msg.snapshot.display)?;
    w.put_u32(msg.snapshot.width)?;
    w.put_u32(msg.snapshot.height)?;
    w.put_u32(msg.snapshot.refresh_hz)?;
    w.put_u64(msg.snapshot.config_stamp)?;
    w.put_u32(msg.snapshot.plane_count)?;
    let count = msg.snapshot.plane_count.min(MAX_PLANES as u32) as usize;
    for i in 0..count {
        put_plane_entry(&mut w, &msg.snapshot.planes[i])?;
    }
    Some(w.written())
}

/// Decode `DisplayConfigMsg` from `bytes`.
///
/// Validates that the declared `plane_count` does not exceed
/// [`MAX_PLANES`] and that the slice contains exactly that many entries.
pub fn decode_display_config(bytes: &[u8]) -> Option<DisplayConfigMsg> {
    let mut r = Reader::new(bytes);
    let display = get_handle(&mut r)?;
    let width = r.get_u32()?;
    let height = r.get_u32()?;
    let refresh_hz = r.get_u32()?;
    let config_stamp = r.get_u64()?;
    let plane_count = r.get_u32()?;
    if plane_count > MAX_PLANES as u32 {
        return None;
    }
    let mut planes = [default_plane(); MAX_PLANES];
    for entry in planes.iter_mut().take(plane_count as usize) {
        *entry = get_plane_entry(&mut r)?;
    }
    Some(DisplayConfigMsg {
        snapshot: DisplayConfigSnapshot {
            display,
            width,
            height,
            refresh_hz,
            config_stamp,
            plane_count,
            planes,
        },
    })
}

/// Encode `TdrAckMsg` into `out`.
pub fn encode_tdr_ack(msg: &TdrAckMsg, out: &mut [u8]) -> Option<usize> {
    let mut w = Writer::new(out);
    put_handle(&mut w, msg.context)?;
    w.put_u8(msg.stage)?;
    w.put_u8(msg.reason)?;
    Some(w.written())
}

/// Decode `TdrAckMsg` from `bytes`.
pub fn decode_tdr_ack(bytes: &[u8]) -> Option<TdrAckMsg> {
    let mut r = Reader::new(bytes);
    let context = get_handle(&mut r)?;
    let stage = r.get_u8()?;
    let reason = r.get_u8()?;
    Some(TdrAckMsg {
        context,
        stage,
        reason,
    })
}

/// Encode `GfxResponse` into `out`.
pub fn encode_response(resp: &GfxResponse, out: &mut [u8]) -> Option<usize> {
    let mut w = Writer::new(out);
    w.put_u32(resp.status as u32)?;
    put_handle(&mut w, resp.handle)?;
    w.put_u64(resp.value)?;
    Some(w.written())
}

/// Decode `GfxResponse` from `bytes`.
pub fn decode_response(bytes: &[u8]) -> Option<GfxResponse> {
    let mut r = Reader::new(bytes);
    let status_raw = r.get_u32()?;
    let handle = get_handle(&mut r)?;
    let value = r.get_u64()?;
    let status = GfxStatus::from_raw(status_raw)?;
    Some(GfxResponse {
        status,
        handle,
        value,
    })
}

#[cfg(test)]
extern crate std;

#[cfg(test)]
mod tests {
    use super::*;
    use huesos_abi::gfx::{
        Access, AllocVmoMsg, CachePolicy, CreateContextMsg, CreateFenceMsg, CreateQueueMsg,
        DisplayConfigMsg, DisplayConfigSnapshot, GfxHandle, GfxHandleKind, GfxOp, GfxResponse,
        GfxStatus, MapGpuMsg, PlacementRule, PlaneEntry, PlaneKind, PresentMsg, SubmitMsg,
        TdrAckMsg, VSyncMsg,
    };

    fn roundtrip(op: GfxOp, payload: &[u8], expected_len: usize) {
        let mut full = [0u8; MAX_MESSAGE_BYTES];
        let written = encode_message(op, payload, &mut full).expect("encode ok");
        assert_eq!(written, expected_len);
        let (header, got_payload) = decode_message(&full[..written]).expect("decode ok");
        assert_eq!(header.op, op);
        assert_eq!(header.payload_len as usize, payload.len());
        assert_eq!(got_payload, payload);
    }

    #[test]
    fn message_roundtrip_generic() {
        // Generic framing round-trip across opcodes with varying payload
        // sizes (including empty), exercising encode_message/decode_message
        // for the bare message envelope independent of typed codecs.
        roundtrip(GfxOp::VSync, &[], huesos_abi::gfx::GFX_HEADER_BYTES);
        roundtrip(
            GfxOp::AllocVmo,
            &[1u8, 2, 3, 4, 5],
            huesos_abi::gfx::GFX_HEADER_BYTES + 5,
        );
        let big = [0xABu8; 128];
        roundtrip(GfxOp::MapGpu, &big, huesos_abi::gfx::GFX_HEADER_BYTES + 128);
    }

    #[test]
    fn header_roundtrip() {
        let h = encode_header(GfxOp::Submit, 24).expect("header");
        assert_eq!(h.len(), huesos_abi::gfx::GFX_HEADER_BYTES);
        let decoded = decode_header(&h).expect("decode");
        assert_eq!(decoded.op, GfxOp::Submit);
        assert_eq!(decoded.payload_len, 24);
        assert_eq!(decoded.magic, huesos_abi::gfx::MAGIC);
    }

    #[test]
    fn header_rejects_bad_magic() {
        let mut h = encode_header(GfxOp::Submit, 0).unwrap();
        h[0] = 0xFF;
        assert!(decode_header(&h).is_none());
    }

    #[test]
    fn header_rejects_short() {
        assert!(decode_header(&[0u8; 8]).is_none());
    }

    #[test]
    fn alloc_vmo_roundtrip() {
        let msg = AllocVmoMsg {
            len: 1 << 20,
            policy: CachePolicy::WriteBack,
            placement: PlacementRule::VramPreferred,
        };
        let mut buf = [0u8; 64];
        let n = encode_alloc_vmo(&msg, &mut buf).unwrap();
        let got = decode_alloc_vmo(&buf[..n]).unwrap();
        assert_eq!(got, msg);
    }

    #[test]
    fn map_gpu_roundtrip() {
        let msg = MapGpuMsg {
            gpuva: 0x7_0000_0000,
            vmo: GfxHandle {
                kind: GfxHandleKind::Vmo,
                id: 42,
                rights: 7,
            },
            len: 65536,
            rights: huesos_abi::gfx::GFX_MAP_RIGHT_READ | huesos_abi::gfx::GFX_MAP_RIGHT_WRITE,
            flags: 1,
        };
        let mut buf = [0u8; 128];
        let n = encode_map_gpu(&msg, &mut buf).unwrap();
        assert_eq!(decode_map_gpu(&buf[..n]).unwrap(), msg);
    }

    #[test]
    fn cpu_access_roundtrip() {
        let msg = CpuAccessMsg {
            vmo: GfxHandle {
                kind: GfxHandleKind::Vmo,
                id: 1,
                rights: 0,
            },
            offset: 4096,
            len: 8192,
            access: Access::ReadWrite,
        };
        let mut buf = [0u8; 64];
        let n = encode_cpu_access(&msg, &mut buf).unwrap();
        assert_eq!(decode_cpu_access(&buf[..n]).unwrap(), msg);
    }

    #[test]
    fn submit_roundtrip() {
        let msg = SubmitMsg {
            queue: GfxHandle {
                kind: GfxHandleKind::Queue,
                id: 3,
                rights: 0,
            },
            seq: 1234,
            fence: GfxHandle {
                kind: GfxHandleKind::Fence,
                id: 7,
                rights: 0,
            },
            cmd_blob_len: 4096,
            priority: 0,
            deadline_us: 1000,
        };
        let mut buf = [0u8; 128];
        let n = encode_submit(&msg, &mut buf).unwrap();
        assert_eq!(decode_submit(&buf[..n]).unwrap(), msg);
    }

    #[test]
    fn present_roundtrip() {
        let msg = PresentMsg {
            display: GfxHandle {
                kind: GfxHandleKind::DisplayPath,
                id: 0,
                rights: 0,
            },
            surface: GfxHandle {
                kind: GfxHandleKind::GpuVmo,
                id: 9,
                rights: 0,
            },
            layer: 1,
            flip_fence: GfxHandle {
                kind: GfxHandleKind::Fence,
                id: 7,
                rights: 0,
            },
        };
        let mut buf = [0u8; 128];
        let n = encode_present(&msg, &mut buf).unwrap();
        assert_eq!(decode_present(&buf[..n]).unwrap(), msg);
    }

    #[test]
    fn vsync_roundtrip() {
        let msg = VSyncMsg {
            vblank_seq: 99,
            config_stamp: 5,
        };
        let mut buf = [0u8; 32];
        let n = encode_vsync(&msg, &mut buf).unwrap();
        assert_eq!(decode_vsync(&buf[..n]).unwrap(), msg);
    }

    #[test]
    fn tdr_ack_roundtrip() {
        let msg = TdrAckMsg {
            context: GfxHandle {
                kind: GfxHandleKind::Context,
                id: 2,
                rights: 0,
            },
            stage: 1,
            reason: 0,
        };
        let mut buf = [0u8; 32];
        let n = encode_tdr_ack(&msg, &mut buf).unwrap();
        assert_eq!(decode_tdr_ack(&buf[..n]).unwrap(), msg);
    }

    #[test]
    fn response_roundtrip() {
        let resp = GfxResponse {
            status: GfxStatus::OutOfMemory,
            handle: GfxHandle {
                kind: GfxHandleKind::Vmo,
                id: 1,
                rights: 0,
            },
            value: 4096,
        };
        let mut buf = [0u8; 64];
        let n = encode_response(&resp, &mut buf).unwrap();
        assert_eq!(decode_response(&buf[..n]).unwrap(), resp);
    }

    #[test]
    fn response_err_roundtrip() {
        let resp = GfxResponse::err(GfxStatus::BadGpuVa);
        let mut buf = [0u8; 64];
        let n = encode_response(&resp, &mut buf).unwrap();
        assert_eq!(decode_response(&buf[..n]).unwrap(), resp);
        assert_eq!(
            decode_response(&buf[..n]).unwrap().handle.kind,
            GfxHandleKind::None
        );
    }

    #[test]
    fn display_config_roundtrip_with_planes() {
        let mut planes = [default_plane(); MAX_PLANES];
        planes[0] = PlaneEntry {
            kind: PlaneKind::Primary,
            enabled: 1,
            surface: GfxHandle {
                kind: GfxHandleKind::GpuVmo,
                id: 1,
                rights: 0,
            },
            layer: 0,
            x: 0,
            y: 0,
            width: 1920,
            height: 1080,
            refresh_hz: 60,
        };
        planes[1] = PlaneEntry {
            kind: PlaneKind::Cursor,
            enabled: 1,
            surface: GfxHandle {
                kind: GfxHandleKind::GpuVmo,
                id: 2,
                rights: 0,
            },
            layer: 1,
            x: 100,
            y: 200,
            width: 32,
            height: 32,
            refresh_hz: 0,
        };
        let msg = DisplayConfigMsg {
            snapshot: DisplayConfigSnapshot {
                display: GfxHandle {
                    kind: GfxHandleKind::DisplayPath,
                    id: 0,
                    rights: 0,
                },
                width: 1920,
                height: 1080,
                refresh_hz: 60,
                config_stamp: 7,
                plane_count: 2,
                planes,
            },
        };
        let mut buf = [0u8; MAX_MESSAGE_BYTES];
        let n = encode_display_config(&msg, &mut buf).unwrap();
        let got = decode_display_config(&buf[..n]).unwrap();
        assert_eq!(got.snapshot.plane_count, 2);
        assert_eq!(got.snapshot.planes[0].surface.id, 1);
        assert_eq!(got.snapshot.planes[1].surface.id, 2);
        assert_eq!(got.snapshot.planes[1].kind, PlaneKind::Cursor);
    }

    #[test]
    fn display_config_rejects_over_max_planes() {
        let planes = [default_plane(); MAX_PLANES];
        let msg = DisplayConfigMsg {
            snapshot: DisplayConfigSnapshot {
                display: GfxHandle::none(),
                width: 1,
                height: 1,
                refresh_hz: 60,
                config_stamp: 0,
                plane_count: (MAX_PLANES as u32) + 1,
                planes,
            },
        };
        let mut buf = [0u8; MAX_MESSAGE_BYTES];
        let n = encode_display_config(&msg, &mut buf).unwrap();
        assert!(decode_display_config(&buf[..n]).is_none());
    }

    #[test]
    fn message_framing_rejects_truncated() {
        let mut full = [0u8; MAX_MESSAGE_BYTES];
        let n = encode_message(GfxOp::VSync, &[], &mut full).unwrap();
        assert!(decode_message(&full[..n - 1]).is_none());
    }

    #[test]
    fn encode_message_rejects_small_buffer() {
        let mut small = [0u8; 4];
        assert!(encode_message(GfxOp::VSync, &[], &mut small).is_none());
    }

    #[test]
    fn create_context_and_queue_roundtrip() {
        let ctx = CreateContextMsg {
            budget_bytes: 1 << 30,
            gpuvm_bytes: 1 << 28,
        };
        let mut b1 = [0u8; 32];
        let n1 = encode_create_context(&ctx, &mut b1).unwrap();
        assert_eq!(decode_create_context(&b1[..n1]).unwrap(), ctx);

        let q = CreateQueueMsg {
            context: GfxHandle {
                kind: GfxHandleKind::Context,
                id: 1,
                rights: 0,
            },
            submit_ring: GfxHandle {
                kind: GfxHandleKind::Vmo,
                id: 2,
                rights: 0,
            },
            completion_ring: GfxHandle {
                kind: GfxHandleKind::Vmo,
                id: 3,
                rights: 0,
            },
        };
        let mut b2 = [0u8; 96];
        let n2 = encode_create_queue(&q, &mut b2).unwrap();
        assert_eq!(decode_create_queue(&b2[..n2]).unwrap(), q);
    }

    #[test]
    fn create_fence_roundtrip() {
        let msg = CreateFenceMsg {
            vmo_len: 4096,
            initial: 0,
        };
        let mut buf = [0u8; 32];
        let n = encode_create_fence(&msg, &mut buf).unwrap();
        assert_eq!(decode_create_fence(&buf[..n]).unwrap(), msg);
    }
}
