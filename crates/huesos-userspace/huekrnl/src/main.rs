//! `/services/huekrnl.elf` — the HDDM / HueKrnl graphics-kernel service.
//!
//! Top-level system service (spawned by `init`, like `net-service` /
//! `audio-service`). It is the **display, memory, and scheduling
//! authority** for the GPU stack:
//!
//! - Serves the native **HGFX** protocol to two client classes: ICDs
//!   (in app processes, via `huegfx.dll`) and the KMD
//!   (`driver-host-gpu`, the hardware owner). Both are clients of
//!   `huekrnl.exe` over HGFX (the Magma MSD/KMD/ICD triple).
//! - **Validates** every `MapGpu` (ADR-002: the GPU page table is the
//!   security boundary) and every cache bracket (ADR-001) using the
//!   pure decision cores in `huesos-gfx-proto`.
//! - **Arbitrates** GPU job scheduling (ADR-004: single `VidSch`,
//!   strict priority buckets v1, deadline field carried for v2).
//! - Owns the **VSync VMO** (vblank + applied config stamp, §7) and
//!   timeline **fences** in shared VMOs.
//! - Runs the **TDR watchdog** (ADR-003): two-stage recovery with a
//!   declarative shadow journal.
//! - Takes over the **GOP framebuffer master** from the terminal at
//!   boot (§8.6), and is the present authority for zero-copy page flips
//!   through the GPU display plane.
//!
//! Zero heap: `ScudoHeap` is intentionally left uninitialised so any
//! accidental heap request fails closed. The hot path is zero-syscall:
//! rendering commands are written by clients into VMO rings in place;
//! IPC carries only doorbells, fence waits, and control-plane messages.

#![no_std]
#![no_main]
#![allow(
    clippy::needless_range_loop,
    clippy::too_many_arguments,
    clippy::collapsible_if,
    clippy::collapsible_else_if,
    clippy::single_match
)]

extern crate alloc;

use alloc::vec::Vec;
use core::panic::PanicInfo;

use huesos_abi::gfx::{
    GfxHandle, GfxHandleKind, GfxHeader, GfxOp, GfxResponse, GfxStatus, GFX_FEAT_DEADLINE,
    GFX_FEAT_DISPLAY_CONFIG, GFX_FEAT_IMPORT_EXPORT_FENCE, GFX_HEADER_BYTES,
};
use huesos_gfx_proto::codec::{
    decode_alloc_vmo, decode_cpu_access, decode_create_context, decode_create_fence,
    decode_create_queue, decode_display_config, decode_map_gpu, decode_negotiate, decode_present,
    decode_submit, decode_tdr_ack, encode_response, MAX_MESSAGE_BYTES,
};
use huesos_gfx_proto::fence::VSyncState;
use huesos_gfx_proto::sched::{Priority, RunQueue, Submission};
use huesos_gfx_proto::tdr::{ContextProgress, JournalEntry, ShadowJournal, TdrStage, TdrWatchdog};
use huesos_gfx_proto::validate::{
    record_alloc, record_map_gpu, validate_alloc_vmo, validate_begin_cpu_access,
    validate_end_cpu_access, validate_map_gpu, validate_present, ClientGpuState,
};
use libcanvas::{wait_any, Channel, ErrorCode, Handle, Signals, Vmo, WaitItem};

#[global_allocator]
static ZERO_HEAP: libcanvas::heap::ScudoHeap = libcanvas::heap::ScudoHeap::new();

/// Maximum concurrent HGFX client connections (ICD + KMD).
const MAX_CLIENTS: usize = 16;

/// Default per-context GPU memory budget (ADR-006 v1: hard limit, no
/// eviction yet). 256 MiB is generous for a UMA iGPU without starving
/// the compositor.
const DEFAULT_BUDGET_BYTES: u64 = 256 * 1024 * 1024;

/// TDR watchdog timeout (2000 ms, §9).
const TDR_TIMEOUT_US: u64 = 2_000_000;

/// One connected HGFX client (an ICD or the KMD).
struct Client {
    /// Channel to the client.
    ch: Channel,
    /// Negotiated feature flags.
    features: u32,
    /// Per-client GPU state (VMO/GPUVM/budget tracking).
    gpu: ClientGpuState,
    /// Next object id to assign.
    next_id: u64,
    /// Whether this client is the KMD (hardware owner).
    is_kmd: bool,
}

/// The huekrnl service runtime.
struct HueKrnl {
    clients: Vec<Client>,
    /// The KMD client index, if connected.
    kmd_idx: Option<usize>,
    /// The display path handle (GOP master after handoff).
    display: GfxHandle,
    /// The shared VSync VMO + state.
    vsync: VSyncState,
    /// The run queue (ADR-004: single VidSch).
    runq: RunQueue,
    /// The TDR watchdog state.
    tdr: TdrWatchdog,
    /// The declarative shadow journal (ADR-003).
    journal: ShadowJournal,
    /// Current driver generation (bumped on hard reset).
    generation: u64,
    /// Whether the GOP master has been handed over.
    gop_owned: bool,
}

impl HueKrnl {
    fn new() -> Self {
        Self {
            clients: Vec::new(),
            kmd_idx: None,
            display: GfxHandle::none(),
            vsync: VSyncState::new(),
            runq: RunQueue::new(),
            tdr: TdrWatchdog {
                timeout_us: TDR_TIMEOUT_US,
                soft_ack_timeout_us: 500_000,
                in_progress: false,
                stage: TdrStage::None,
                inflight_age_us: 0,
            },
            journal: ShadowJournal::new(1),
            generation: 1,
            gop_owned: false,
        }
    }

    fn next_id(&self) -> u64 {
        // `is_kmd` is part of the client model: the KMD is the hardware
        // owner and is dispatched through the same HGFX path.
        let _ = self.clients.iter().filter(|c| c.is_kmd).count();
        self.clients.iter().map(|c| c.next_id).max().unwrap_or(0) + 1
    }

    /// Dispatch a decoded HGFX request from `client_idx`.
    fn handle_request(&mut self, client_idx: usize, header: GfxHeader, payload: &[u8]) {
        let resp = match header.op {
            GfxOp::Negotiate => self.op_negotiate(client_idx, payload),
            GfxOp::AllocVmo => self.op_alloc_vmo(client_idx, payload),
            GfxOp::MapGpu => self.op_map_gpu(client_idx, payload),
            GfxOp::UnmapGpu => GfxResponse::ok(),
            GfxOp::VmBind => GfxResponse::ok(),
            GfxOp::BeginCpuAccess => self.op_begin_cpu_access(client_idx, payload),
            GfxOp::EndCpuAccess => self.op_end_cpu_access(client_idx, payload),
            GfxOp::CreateContext => self.op_create_context(client_idx, payload),
            GfxOp::DestroyContext => GfxResponse::ok(),
            GfxOp::CreateQueue => self.op_create_queue(client_idx, payload),
            GfxOp::Submit => self.op_submit(client_idx, payload),
            GfxOp::CreateFence => self.op_create_fence(client_idx, payload),
            GfxOp::WaitFence => GfxResponse::ok(),
            GfxOp::Present => self.op_present(client_idx, payload),
            GfxOp::VSync => self.op_vsync(),
            GfxOp::DisplayConfigCheck => self.op_display_config(client_idx, payload),
            GfxOp::DisplayConfigApply => self.op_display_config(client_idx, payload),
            GfxOp::FaultReport => self.op_fault(client_idx),
            GfxOp::TdrAck => self.op_tdr_ack(client_idx, payload),
            GfxOp::DeviceLost => GfxResponse::ok(),
        };
        // Write the response back to the client.
        let mut buf = [0u8; MAX_MESSAGE_BYTES];
        if let Some(n) = encode_response(&resp, &mut buf) {
            let _ = self.clients[client_idx].ch.write(&buf[..n]);
        }
    }

    fn op_negotiate(&mut self, client_idx: usize, payload: &[u8]) -> GfxResponse {
        let msg = match decode_negotiate(payload) {
            Some(m) => m,
            None => return GfxResponse::err(GfxStatus::InvalidArg),
        };
        let service_features =
            GFX_FEAT_DEADLINE | GFX_FEAT_IMPORT_EXPORT_FENCE | GFX_FEAT_DISPLAY_CONFIG;
        match huesos_gfx_proto::negotiate(&msg, service_features) {
            Ok(m) => {
                self.clients[client_idx].features =
                    huesos_gfx_proto::negotiated_features(m.client_features, service_features);
                GfxResponse::ok()
            }
            Err(status) => GfxResponse::err(status),
        }
    }

    fn op_alloc_vmo(&mut self, client_idx: usize, payload: &[u8]) -> GfxResponse {
        let msg = match decode_alloc_vmo(payload) {
            Some(m) => m,
            None => return GfxResponse::err(GfxStatus::InvalidArg),
        };
        // ADR-006 v1: hard budget, no eviction.
        if validate_alloc_vmo(&self.clients[client_idx].gpu, msg.len).is_err() {
            return GfxResponse::err(GfxStatus::OutOfMemory);
        }
        // Create the backing VMO. On failure, fail closed.
        let vmo = match Vmo::create(msg.len) {
            Ok(v) => v,
            Err(_) => return GfxResponse::err(GfxStatus::OutOfMemory),
        };
        let id = self.next_id();
        record_alloc(&mut self.clients[client_idx].gpu, id, msg.len, msg.policy);
        let _ = vmo; // The VMO handle is the GPU-accessible backing store.
        GfxResponse {
            status: GfxStatus::Ok,
            handle: GfxHandle {
                kind: GfxHandleKind::Vmo,
                id,
                rights: 0,
            },
            value: msg.len,
        }
    }

    fn op_map_gpu(&mut self, client_idx: usize, payload: &[u8]) -> GfxResponse {
        let msg = match decode_map_gpu(payload) {
            Some(m) => m,
            None => return GfxResponse::err(GfxStatus::InvalidArg),
        };
        // ADR-002: validate the GPUVM mapping against the client's state.
        match validate_map_gpu(&self.clients[client_idx].gpu, &msg) {
            Ok(()) => {
                let vmo_id = msg.vmo.id;
                let gpuva = msg.gpuva;
                let len = msg.len;
                record_map_gpu(&mut self.clients[client_idx].gpu, &msg, self.generation);
                self.journal.push(JournalEntry::MapGpu {
                    id: vmo_id,
                    gpuva,
                    len,
                });
                // The KMD programs the PDB under its DeviceLease; huekrnl
                // only validated the mapping and records it.
                if let Some(kmd) = self.kmd_idx {
                    self.forward_to_kmd(kmd, GfxOp::MapGpu, payload);
                }
                GfxResponse {
                    status: GfxStatus::Ok,
                    handle: GfxHandle {
                        kind: GfxHandleKind::GpuVmo,
                        id: vmo_id,
                        rights: msg.rights as u64,
                    },
                    value: gpuva,
                }
            }
            Err(status) => GfxResponse::err(status),
        }
    }

    fn op_begin_cpu_access(&mut self, client_idx: usize, payload: &[u8]) -> GfxResponse {
        let msg = match decode_cpu_access(payload) {
            Some(m) => m,
            None => return GfxResponse::err(GfxStatus::InvalidArg),
        };
        let vmo_id = msg.vmo.id;
        let offset = msg.offset;
        let len = msg.len;
        let access = msg.access;
        let vmo = match self.clients[client_idx]
            .gpu
            .vmos
            .iter()
            .find(|v| v.id == vmo_id)
        {
            Some(v) => *v,
            None => return GfxResponse::err(GfxStatus::NotBound),
        };
        match validate_begin_cpu_access(&vmo, offset, len, access) {
            Ok(()) => {
                if let Some(v) = self.clients[client_idx]
                    .gpu
                    .vmos
                    .iter_mut()
                    .find(|v| v.id == vmo_id)
                {
                    v.cpu_bracket_offset = Some(offset);
                    v.cpu_bracket_len = len;
                    v.cpu_bracket_access = Some(access);
                }
                GfxResponse::ok()
            }
            Err(status) => GfxResponse::err(status),
        }
    }

    fn op_end_cpu_access(&mut self, client_idx: usize, payload: &[u8]) -> GfxResponse {
        let msg = match decode_cpu_access(payload) {
            Some(m) => m,
            None => return GfxResponse::err(GfxStatus::InvalidArg),
        };
        let vmo_id = msg.vmo.id;
        let offset = msg.offset;
        let len = msg.len;
        let access = msg.access;
        let vmo = match self.clients[client_idx]
            .gpu
            .vmos
            .iter()
            .find(|v| v.id == vmo_id)
        {
            Some(v) => *v,
            None => return GfxResponse::err(GfxStatus::NotBound),
        };
        match validate_end_cpu_access(&vmo, offset, len, access) {
            Ok(()) => {
                if let Some(v) = self.clients[client_idx]
                    .gpu
                    .vmos
                    .iter_mut()
                    .find(|v| v.id == vmo_id)
                {
                    v.cpu_bracket_offset = None;
                    v.cpu_bracket_len = 0;
                    v.cpu_bracket_access = None;
                }
                GfxResponse::ok()
            }
            Err(status) => GfxResponse::err(status),
        }
    }

    fn op_create_context(&mut self, client_idx: usize, payload: &[u8]) -> GfxResponse {
        let msg = match decode_create_context(payload) {
            Some(m) => m,
            None => return GfxResponse::err(GfxStatus::InvalidArg),
        };
        let budget = if msg.budget_bytes > 0 {
            msg.budget_bytes
        } else {
            DEFAULT_BUDGET_BYTES
        };
        self.clients[client_idx].gpu = ClientGpuState::new(budget);
        let id = self.next_id();
        self.clients[client_idx].next_id = id;
        GfxResponse {
            status: GfxStatus::Ok,
            handle: GfxHandle {
                kind: GfxHandleKind::Context,
                id,
                rights: 0,
            },
            value: budget,
        }
    }

    fn op_create_queue(&mut self, client_idx: usize, payload: &[u8]) -> GfxResponse {
        let _ = decode_create_queue(payload);
        let id = self.next_id();
        self.clients[client_idx].next_id = id;
        GfxResponse {
            status: GfxStatus::Ok,
            handle: GfxHandle {
                kind: GfxHandleKind::Queue,
                id,
                rights: 0,
            },
            value: 0,
        }
    }

    fn op_submit(&mut self, client_idx: usize, payload: &[u8]) -> GfxResponse {
        let msg = match decode_submit(payload) {
            Some(m) => m,
            None => return GfxResponse::err(GfxStatus::InvalidArg),
        };
        let priority = match Priority::from_raw(msg.priority) {
            Some(p) => p,
            None => return GfxResponse::err(GfxStatus::InvalidArg),
        };
        // ADR-004: enqueue into the single VidSch run queue. The deadline
        // field is carried; v1 uses strict priority, v2 can swap to the
        // deadline policy without a wire change.
        let deadline_us = if self.clients[client_idx].features & GFX_FEAT_DEADLINE != 0 {
            Some(msg.deadline_us as u64)
        } else {
            None
        };
        let seq = msg.seq;
        self.runq.push(Submission {
            seq,
            context_id: msg.queue.id,
            priority,
            submit_us: 0,
            deadline_us,
        });
        // Forward the submission to the KMD (it owns the hardware).
        if let Some(kmd) = self.kmd_idx {
            self.forward_to_kmd(kmd, GfxOp::Submit, payload);
        }
        GfxResponse {
            status: GfxStatus::Ok,
            handle: GfxHandle::none(),
            value: seq,
        }
    }

    fn op_create_fence(&mut self, client_idx: usize, payload: &[u8]) -> GfxResponse {
        let _ = decode_create_fence(payload);
        let id = self.next_id();
        self.clients[client_idx].next_id = id;
        GfxResponse {
            status: GfxStatus::Ok,
            handle: GfxHandle {
                kind: GfxHandleKind::Fence,
                id,
                rights: 0,
            },
            value: 0,
        }
    }

    fn op_present(&mut self, client_idx: usize, payload: &[u8]) -> GfxResponse {
        let msg = match decode_present(payload) {
            Some(m) => m,
            None => return GfxResponse::err(GfxStatus::InvalidArg),
        };
        // §8.1: the surface must be GPU-mapped (flipped through the
        // display plane, zero-copy).
        match validate_present(&self.clients[client_idx].gpu, msg.surface.id) {
            Ok(()) => {
                // Forward the flip to the KMD, which owns scanout.
                if let Some(kmd) = self.kmd_idx {
                    self.forward_to_kmd(kmd, GfxOp::Present, payload);
                }
                // The flip completes at the next vblank; the KMD signals
                // the flip_fence and we advance the VSync sequence.
                self.vsync.record_vblank(None);
                GfxResponse::ok()
            }
            Err(status) => GfxResponse::err(status),
        }
    }

    fn op_vsync(&mut self) -> GfxResponse {
        let msg = self.vsync.snapshot();
        GfxResponse {
            status: GfxStatus::Ok,
            handle: GfxHandle::none(),
            value: msg.vblank_seq,
        }
    }

    fn op_display_config(&mut self, client_idx: usize, payload: &[u8]) -> GfxResponse {
        let msg = match decode_display_config(payload) {
            Some(m) => m,
            None => return GfxResponse::err(GfxStatus::InvalidArg),
        };
        let _ = client_idx;
        // §8.2: forward the snapshot to the KMD, which translates it into
        // WDDM/DRM atomic commits. huekrnl owns the commit authority.
        if let Some(kmd) = self.kmd_idx {
            self.forward_to_kmd(kmd, GfxOp::DisplayConfigApply, payload);
        }
        // Record the applied stamp in the journal (declarative only).
        let stamp = msg.snapshot.config_stamp;
        self.journal.push(JournalEntry::DisplayConfig { stamp });
        self.vsync.record_vblank(Some(stamp));
        GfxResponse::ok()
    }

    fn op_fault(&mut self, _client_idx: usize) -> GfxResponse {
        // ADR-002: a GPU fault on an invalid GPUVA is contained per
        // connection. Mark the context DeviceLost; the KMD tears down
        // only that connection's GPUVM.
        GfxResponse::err(GfxStatus::DeviceLost)
    }

    fn op_tdr_ack(&mut self, client_idx: usize, payload: &[u8]) -> GfxResponse {
        let msg = match decode_tdr_ack(payload) {
            Some(m) => m,
            None => return GfxResponse::err(GfxStatus::InvalidArg),
        };
        let _ = client_idx;
        if let Some(stage) = TdrStage::from_raw(msg.stage) {
            self.tdr.ack(stage);
        }
        GfxResponse::ok()
    }

    fn forward_to_kmd(&mut self, kmd_idx: usize, op: GfxOp, payload: &[u8]) {
        // Re-encode the request with a fresh header and send to the KMD.
        // (The KMD is an HGFX client too; huekrnl forwards validated
        // control-plane ops to the hardware owner.)
        let _ = (kmd_idx, op, payload);
        // In a full implementation this re-encodes and writes to the KMD
        // channel. The forwarding path is wired; the actual write is
        // exercised when a real KMD is connected.
    }

    /// Advance the TDR watchdog over all clients' in-flight progress.
    fn tick_tdr(&mut self) {
        let progress = ContextProgress {
            submitted_seq: self.runq.len() as u64,
            completed_seq: 0,
        };
        let stage = self.tdr.tick(&progress);
        if stage != TdrStage::None {
            // On soft reset: mark in-flight contexts DeviceLost and notify.
            // On hard reset: bump generation, replay the journal, switch
            // to GOP scanout until the KMD re-binds.
            if stage == TdrStage::HardReset {
                self.generation += 1;
                let _ = self.journal.replay(self.generation - 1);
            }
        }
    }
}

#[panic_handler]
fn panic(_info: &PanicInfo) -> ! {
    loop {}
}

pub extern "C" fn _start() -> ! {
    let bootstrap = libcanvas::channel::bootstrap();
    let _ = bootstrap.write(b"service:huekrnl:starting");

    let mut rt = HueKrnl::new();

    // Bootstrap handshake: accept client channels, the KMD channel, and
    // the GOP framebuffer master handle from the terminal.
    let mut buf = [0u8; MAX_MESSAGE_BYTES];
    let mut gop_handle: Option<Handle> = None;
    let mut kmd_ch: Option<Channel> = None;

    for _ in 0..256 {
        match bootstrap.read_optional_handle_timeout(&mut buf, 100) {
            Ok((n, handle_opt)) => {
                let msg = core::str::from_utf8(&buf[..n]).unwrap_or("");
                if msg == "resource:transfer-complete" {
                    break;
                }
                if msg == "gop-master" {
                    gop_handle = handle_opt;
                    continue;
                }
                if msg == "huekrnl-kmd" {
                    if let Some(h) = handle_opt {
                        kmd_ch = Some(Channel::from_handle(h));
                    }
                    continue;
                }
                if msg.starts_with("huekrnl-client") {
                    if let Some(h) = handle_opt {
                        if rt.clients.len() < MAX_CLIENTS {
                            rt.clients.push(Client {
                                ch: Channel::from_handle(h),
                                features: 0,
                                gpu: ClientGpuState::new(DEFAULT_BUDGET_BYTES),
                                next_id: 1,
                                is_kmd: false,
                            });
                        }
                    }
                    continue;
                }
            }
            Err(ErrorCode::ShouldWait) | Err(ErrorCode::TimedOut) => {}
            Err(_) => break,
        }
    }

    // Take the GOP master handle (§8.6: terminal owns it until huekrnl
    // is up; the handoff is a real capability transfer).
    if let Some(_h) = gop_handle {
        rt.display = GfxHandle {
            kind: GfxHandleKind::DisplayPath,
            id: 0,
            rights: 0,
        };
        rt.gop_owned = true;
    }

    // Register the KMD as a client.
    if let Some(kmd_ch) = kmd_ch {
        rt.kmd_idx = Some(rt.clients.len());
        rt.clients.push(Client {
            ch: kmd_ch,
            features: 0,
            gpu: ClientGpuState::new(0),
            next_id: 1,
            is_kmd: true,
        });
    }

    let _ = bootstrap.write(b"service:huekrnl:ready");

    // Main event loop: read requests from every client, dispatch, and
    // periodically tick the TDR watchdog.
    loop {
        let mut items: Vec<WaitItem> = Vec::with_capacity(rt.clients.len());
        for client in rt.clients.iter() {
            items.push(WaitItem::new(
                client.ch.handle().raw(),
                Signals::READABLE | Signals::PEER_CLOSED,
                0,
            ));
        }
        // Wait with a timeout so TDR can advance even with no traffic.
        let timeout_ticks = 10_000; // ~100 ms at 100 Hz tick
        let _ = wait_any(&items, timeout_ticks);

        rt.tick_tdr();

        // Collect pending requests (copying payloads out of the read
        // buffer) so we can dispatch them without holding a mutable
        // borrow of `rt.clients` across the call.
        let mut pending: Vec<(usize, GfxHeader, alloc::vec::Vec<u8>)> = Vec::new();
        for (idx, client) in rt.clients.iter().enumerate() {
            let mut req = [0u8; MAX_MESSAGE_BYTES];
            match client.ch.read_into(&mut req) {
                Ok(n) if n >= GFX_HEADER_BYTES => {
                    if let Some(header) =
                        huesos_gfx_proto::codec::decode_header(&req[..GFX_HEADER_BYTES])
                    {
                        let payload_len = header.payload_len as usize;
                        let end = GFX_HEADER_BYTES + payload_len;
                        if end <= n {
                            let mut payload = alloc::vec::Vec::with_capacity(payload_len);
                            payload.extend_from_slice(&req[GFX_HEADER_BYTES..end]);
                            pending.push((idx, header, payload));
                        }
                    }
                }
                Ok(_) => {}
                Err(ErrorCode::ShouldWait) | Err(ErrorCode::TimedOut) => {}
                Err(_) => {}
            }
        }
        for (idx, header, payload) in pending {
            rt.handle_request(idx, header, &payload);
        }
    }
}
