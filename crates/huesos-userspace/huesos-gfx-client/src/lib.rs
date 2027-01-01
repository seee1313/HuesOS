//! `huegfx.dll` — the zero-heap ICD transport for the HDDM / HueKrnl
//! graphics stack.
//!
//! This is the client side of the native **HGFX** protocol, linked into
//! Vulkan UMDs (RADV / `amdvlk64.dll`) and the native compositor
//! (`hexagon.elf`). It connects to `huekrnl.exe` as an HGFX client,
//! negotiates the protocol version and feature flags, and exposes the
//! ICD-facing API:
//!
//! - [`GfxClient::alloc_vmo`] — allocate a GPU-accessible VMO (ADR-006).
//! - [`GfxClient::map_gpu`] — map a VMO into the caller's GPUVM
//!   (ADR-002; validated by `huekrnl.exe`, the PDB is programmed by the
//!   KMD).
//! - [`GfxClient::create_context`] / [`GfxClient::create_queue`] — the
//!   per-client render context and command queue.
//! - [`GfxClient::submit`] — ring the submission doorbell (the
//!   zero-syscall data plane: the command buffer was written into the
//!   VMO ring in place; this is just the doorbell).
//! - [`GfxClient::present`] — flip a surface to a display path
//!   (zero-copy through the GPU display plane, §8.1).
//! - [`GfxClient::vsync`] — read the VSync VMO (vblank + applied config
//!   stamp, §7).
//!
//! Zero heap: every request/response is encoded into a fixed stack
//! buffer. No allocation on the hot path.

#![no_std]
#![forbid(unsafe_code)]
#![warn(missing_docs)]

use huesos_abi::gfx::{
    AllocVmoMsg, CpuAccessMsg, CreateContextMsg, CreateFenceMsg, CreateQueueMsg, DisplayConfigMsg,
    GfxHandle, GfxHandleKind, GfxOp, GfxResponse, GfxStatus, MapGpuMsg, NegotiateMsg, PresentMsg,
    SubmitMsg, VSyncMsg, GFX_FEAT_DEADLINE, GFX_FEAT_DISPLAY_CONFIG, GFX_FEAT_IMPORT_EXPORT_FENCE,
    GFX_HEADER_BYTES, MAGIC, VERSION,
};
use huesos_gfx_proto::codec::{
    decode_header, decode_response, encode_alloc_vmo, encode_cpu_access, encode_create_context,
    encode_create_fence, encode_create_queue, encode_display_config, encode_map_gpu,
    encode_message, encode_negotiate, encode_present, encode_submit, MAX_MESSAGE_BYTES,
};
use libcanvas::{Channel, ErrorCode};

/// A connected HGFX client (ICD transport).
pub struct GfxClient {
    /// The channel to `huekrnl.exe`.
    ch: Channel,
    /// Negotiated feature flags.
    features: u32,
    /// Next object id hint (echoed from responses).
    next_id: u64,
}

impl GfxClient {
    /// Connect to `huekrnl.exe` over the given channel and negotiate the
    /// HGFX protocol.
    ///
    /// The caller passes a channel that `huekrnl.exe` has granted (via
    /// the bootstrap `huekrnl-client` message). This performs the
    /// `Negotiate` handshake and returns the connected client, or an
    /// error if the version mismatches.
    pub fn connect(ch: Channel) -> Result<Self, GfxStatus> {
        let client_features =
            GFX_FEAT_DEADLINE | GFX_FEAT_IMPORT_EXPORT_FENCE | GFX_FEAT_DISPLAY_CONFIG;
        let msg = NegotiateMsg {
            version: VERSION,
            client_features,
            service_features: 0,
            negotiated_version: 0,
        };
        let mut payload = [0u8; 32];
        let payload_len = encode_negotiate(&msg, &mut payload).ok_or(GfxStatus::InvalidArg)?;

        let mut full = [0u8; MAX_MESSAGE_BYTES];
        let written = encode_message(GfxOp::Negotiate, &payload[..payload_len], &mut full)
            .ok_or(GfxStatus::InvalidArg)?;
        ch.write(&full[..written]).map_err(|_| GfxStatus::Fail)?;

        // Read the response.
        let mut resp_buf = [0u8; MAX_MESSAGE_BYTES];
        let n = ch.read_into(&mut resp_buf).map_err(|_| GfxStatus::Fail)?;
        if n < GFX_HEADER_BYTES {
            return Err(GfxStatus::InvalidArg);
        }
        let header = decode_header(&resp_buf[..GFX_HEADER_BYTES]).ok_or(GfxStatus::InvalidArg)?;
        let payload_len = header.payload_len as usize;
        let resp = decode_response(&resp_buf[GFX_HEADER_BYTES..GFX_HEADER_BYTES + payload_len])
            .ok_or(GfxStatus::InvalidArg)?;
        if resp.status != GfxStatus::Ok {
            return Err(resp.status);
        }
        Ok(Self {
            ch,
            features: client_features,
            next_id: 0,
        })
    }

    /// Encode, send, and decode a request/response round-trip.
    fn roundtrip(&self, op: GfxOp, payload: &[u8]) -> Result<GfxResponse, GfxStatus> {
        let mut full = [0u8; MAX_MESSAGE_BYTES];
        let written = encode_message(op, payload, &mut full).ok_or(GfxStatus::InvalidArg)?;
        self.ch
            .write(&full[..written])
            .map_err(|_| GfxStatus::Fail)?;

        let mut resp_buf = [0u8; MAX_MESSAGE_BYTES];
        let n = self
            .ch
            .read_into(&mut resp_buf)
            .map_err(|_| GfxStatus::Fail)?;
        if n < GFX_HEADER_BYTES {
            return Err(GfxStatus::InvalidArg);
        }
        let header = decode_header(&resp_buf[..GFX_HEADER_BYTES]).ok_or(GfxStatus::InvalidArg)?;
        let payload_len = header.payload_len as usize;
        decode_response(&resp_buf[GFX_HEADER_BYTES..GFX_HEADER_BYTES + payload_len])
            .ok_or(GfxStatus::InvalidArg)
    }

    /// Allocate a GPU-accessible VMO (ADR-006).
    pub fn alloc_vmo(
        &mut self,
        len: u64,
        policy: huesos_abi::gfx::CachePolicy,
        placement: huesos_abi::gfx::PlacementRule,
    ) -> Result<GfxHandle, GfxStatus> {
        let msg = AllocVmoMsg {
            len,
            policy,
            placement,
        };
        let mut payload = [0u8; 32];
        let n = encode_alloc_vmo(&msg, &mut payload).ok_or(GfxStatus::InvalidArg)?;
        let resp = self.roundtrip(GfxOp::AllocVmo, &payload[..n])?;
        if resp.status == GfxStatus::Ok {
            self.next_id = resp.handle.id.max(self.next_id);
            Ok(resp.handle)
        } else {
            Err(resp.status)
        }
    }

    /// Map a VMO into the caller's GPUVM at `gpuva` (ADR-002).
    pub fn map_gpu(
        &mut self,
        gpuva: u64,
        vmo: GfxHandle,
        len: u64,
        rights: u32,
        flags: u32,
    ) -> Result<GfxHandle, GfxStatus> {
        let msg = MapGpuMsg {
            gpuva,
            vmo,
            len,
            rights,
            flags,
        };
        let mut payload = [0u8; 128];
        let n = encode_map_gpu(&msg, &mut payload).ok_or(GfxStatus::InvalidArg)?;
        let resp = self.roundtrip(GfxOp::MapGpu, &payload[..n])?;
        if resp.status == GfxStatus::Ok {
            self.next_id = resp.handle.id.max(self.next_id);
            Ok(resp.handle)
        } else {
            Err(resp.status)
        }
    }

    /// Begin a CPU access bracket over a VMO range (ADR-001).
    pub fn begin_cpu_access(
        &self,
        vmo: GfxHandle,
        offset: u64,
        len: u64,
        access: huesos_abi::gfx::Access,
    ) -> Result<(), GfxStatus> {
        let msg = CpuAccessMsg {
            vmo,
            offset,
            len,
            access,
        };
        let mut payload = [0u8; 64];
        let n = encode_cpu_access(&msg, &mut payload).ok_or(GfxStatus::InvalidArg)?;
        self.roundtrip(GfxOp::BeginCpuAccess, &payload[..n])
            .and_then(|r| {
                if r.status == GfxStatus::Ok {
                    Ok(())
                } else {
                    Err(r.status)
                }
            })
    }

    /// End a CPU access bracket (ADR-001).
    pub fn end_cpu_access(
        &self,
        vmo: GfxHandle,
        offset: u64,
        len: u64,
        access: huesos_abi::gfx::Access,
    ) -> Result<(), GfxStatus> {
        let msg = CpuAccessMsg {
            vmo,
            offset,
            len,
            access,
        };
        let mut payload = [0u8; 64];
        let n = encode_cpu_access(&msg, &mut payload).ok_or(GfxStatus::InvalidArg)?;
        self.roundtrip(GfxOp::EndCpuAccess, &payload[..n])
            .and_then(|r| {
                if r.status == GfxStatus::Ok {
                    Ok(())
                } else {
                    Err(r.status)
                }
            })
    }

    /// Create a render context (per-client GPUVM + budget).
    pub fn create_context(
        &mut self,
        budget_bytes: u64,
        gpuvm_bytes: u64,
    ) -> Result<GfxHandle, GfxStatus> {
        let msg = CreateContextMsg {
            budget_bytes,
            gpuvm_bytes,
        };
        let mut payload = [0u8; 32];
        let n = encode_create_context(&msg, &mut payload).ok_or(GfxStatus::InvalidArg)?;
        let resp = self.roundtrip(GfxOp::CreateContext, &payload[..n])?;
        if resp.status == GfxStatus::Ok {
            self.next_id = resp.handle.id.max(self.next_id);
            Ok(resp.handle)
        } else {
            Err(resp.status)
        }
    }

    /// Create a command queue belonging to a context.
    pub fn create_queue(
        &mut self,
        context: GfxHandle,
        submit_ring: GfxHandle,
        completion_ring: GfxHandle,
    ) -> Result<GfxHandle, GfxStatus> {
        let msg = CreateQueueMsg {
            context,
            submit_ring,
            completion_ring,
        };
        let mut payload = [0u8; 96];
        let n = encode_create_queue(&msg, &mut payload).ok_or(GfxStatus::InvalidArg)?;
        let resp = self.roundtrip(GfxOp::CreateQueue, &payload[..n])?;
        if resp.status == GfxStatus::Ok {
            self.next_id = resp.handle.id.max(self.next_id);
            Ok(resp.handle)
        } else {
            Err(resp.status)
        }
    }

    /// Submit a command buffer (the zero-syscall data-plane doorbell).
    ///
    /// The command buffer was already written into the submit ring VMO
    /// in place; this only rings the doorbell and attaches a fence.
    pub fn submit(
        &self,
        queue: GfxHandle,
        seq: u64,
        fence: GfxHandle,
        cmd_blob_len: u32,
        priority: u8,
        deadline_us: u32,
    ) -> Result<u64, GfxStatus> {
        let msg = SubmitMsg {
            queue,
            seq,
            fence,
            cmd_blob_len,
            priority,
            deadline_us,
        };
        let mut payload = [0u8; 128];
        let n = encode_submit(&msg, &mut payload).ok_or(GfxStatus::InvalidArg)?;
        let resp = self.roundtrip(GfxOp::Submit, &payload[..n])?;
        if resp.status == GfxStatus::Ok {
            Ok(resp.value)
        } else {
            Err(resp.status)
        }
    }

    /// Create / import a timeline fence.
    pub fn create_fence(&mut self, vmo_len: u64, initial: u64) -> Result<GfxHandle, GfxStatus> {
        let msg = CreateFenceMsg { vmo_len, initial };
        let mut payload = [0u8; 32];
        let n = encode_create_fence(&msg, &mut payload).ok_or(GfxStatus::InvalidArg)?;
        let resp = self.roundtrip(GfxOp::CreateFence, &payload[..n])?;
        if resp.status == GfxStatus::Ok {
            self.next_id = resp.handle.id.max(self.next_id);
            Ok(resp.handle)
        } else {
            Err(resp.status)
        }
    }

    /// Present / flip a surface to a display path (zero-copy page flip).
    pub fn present(
        &self,
        display: GfxHandle,
        surface: GfxHandle,
        layer: u32,
        flip_fence: GfxHandle,
    ) -> Result<(), GfxStatus> {
        let msg = PresentMsg {
            display,
            surface,
            layer,
            flip_fence,
        };
        let mut payload = [0u8; 128];
        let n = encode_present(&msg, &mut payload).ok_or(GfxStatus::InvalidArg)?;
        self.roundtrip(GfxOp::Present, &payload[..n]).and_then(|r| {
            if r.status == GfxStatus::Ok {
                Ok(())
            } else {
                Err(r.status)
            }
        })
    }

    /// Read the VSync VMO (vblank + applied config stamp, §7).
    pub fn vsync(&self) -> Result<VSyncMsg, GfxStatus> {
        let mut full = [0u8; MAX_MESSAGE_BYTES];
        let written = encode_message(GfxOp::VSync, &[], &mut full).ok_or(GfxStatus::InvalidArg)?;
        self.ch
            .write(&full[..written])
            .map_err(|_| GfxStatus::Fail)?;
        let mut resp_buf = [0u8; MAX_MESSAGE_BYTES];
        let n = self
            .ch
            .read_into(&mut resp_buf)
            .map_err(|_| GfxStatus::Fail)?;
        if n < GFX_HEADER_BYTES {
            return Err(GfxStatus::InvalidArg);
        }
        let header = decode_header(&resp_buf[..GFX_HEADER_BYTES]).ok_or(GfxStatus::InvalidArg)?;
        let payload_len = header.payload_len as usize;
        // The VSync response carries a VSyncMsg payload.
        huesos_gfx_proto::codec::decode_vsync(
            &resp_buf[GFX_HEADER_BYTES..GFX_HEADER_BYTES + payload_len],
        )
        .ok_or(GfxStatus::InvalidArg)
    }

    /// Apply a display config snapshot (atomic plane-stack commit, §8.2).
    pub fn apply_display_config(&self, snapshot: DisplayConfigMsg) -> Result<(), GfxStatus> {
        let mut payload = [0u8; MAX_MESSAGE_BYTES];
        let n = encode_display_config(&snapshot, &mut payload).ok_or(GfxStatus::InvalidArg)?;
        self.roundtrip(GfxOp::DisplayConfigApply, &payload[..n])
            .and_then(|r| {
                if r.status == GfxStatus::Ok {
                    Ok(())
                } else {
                    Err(r.status)
                }
            })
    }

    /// The negotiated feature flags for this connection.
    pub const fn features(&self) -> u32 {
        self.features
    }

    /// The raw channel (for callers that need to wait on it directly).
    pub const fn channel(&self) -> &Channel {
        &self.ch
    }
}

// Silence unused-import warnings for symbols that are part of the wire
// contract re-exported for callers.
#[allow(dead_code)]
fn _contract_smoke() -> (u32, u16, GfxHandleKind) {
    (MAGIC, VERSION, GfxHandleKind::None)
}

#[allow(dead_code)]
fn _err_smoke(e: ErrorCode) -> GfxStatus {
    let _ = e;
    GfxStatus::Fail
}
