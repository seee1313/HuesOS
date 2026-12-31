//! VolumeManager service.
//!
//! Stage D is intentionally NVMe/SSD-specific: one raw whole-namespace system
//! volume is exposed over handle protocols. There is no attempt to optimize for
//! rotational or generic block devices.

use core::future::Future;
use core::pin::Pin;
use core::task::{Context, Poll};

use crate::protocol;
use hues_async::backend::UserBackend;
use hues_async::{Executor, TaskId};
use libcanvas::{println, Channel, ErrorCode, Port};

use huesos_abi::block::{
    completion_data, decode_completion_data, AsyncBlockInfo, AsyncBlockOp, AsyncBlockRequest,
    AsyncBlockStatus, ASYNC_INFO_MODEL_BYTES, ASYNC_INFO_RESPONSE_BYTES, ASYNC_INFO_SERIAL_BYTES,
};
use huesos_abi::volume::{
    VolumeInfo, VolumeOp, VolumeRequest, SYSTEM_VOLUME_ID, VOLUME_FLAG_NVME,
    VOLUME_FLAG_RAW_NAMESPACE, VOLUME_FLAG_SSD_OPTIMIZED, VOLUME_FLAG_SYSTEM, VOLUME_INFO_BYTES,
    VOLUME_KIND_RAW_NVME_NAMESPACE,
};
use huesos_abi::{rights, PORT_PACKET_BLOCK_COMPLETION};

const MAX_VOLUME_CLIENTS: usize = 4;
const MAX_BLOCK_RANGE_PROXIES: usize = 4;
const BACKEND_INFO_REQUEST_ID: u64 = u64::MAX - 1;
/// Deadline for the asynchronous system-volume Info exchange, in
/// 100 Hz scheduler ticks (5 s). The synchronous predecessor could
/// park the supervisor loop for ~31 s of retry sleeps; the async
/// attach reports failure at this deadline instead.
const ATTACH_TIMEOUT_TICKS: u64 = 500;

/// DriverManager-owned VolumeManager.
pub struct VolumeManagerService {
    system: Option<VolumeInfo>,
    backend_serial: [u8; ASYNC_INFO_SERIAL_BYTES],
    backend_model: [u8; ASYNC_INFO_MODEL_BYTES],
    clients: [Option<VolumeClient>; MAX_VOLUME_CLIENTS],
    proxies: [Option<BlockRangeProxy>; MAX_BLOCK_RANGE_PROXIES],
    /// Drives the one-shot system-volume attach task. Inline (no
    /// heap) like `driver-host-xhci`; `DriverManager` is placed in
    /// `main` before `run()` and never moved afterwards, so the
    /// executor's slot addresses stay stable once a task spawns.
    executor: Executor<2, 2048, UserBackend>,
    /// In-flight async attach, if any. The task owns the backend
    /// pair; this tracks its done channel, its wait items, and the
    /// deadline after which the supervisor stops waiting on it.
    attach: Option<AttachPending>,
    /// Registry channels queued behind the in-flight attach; each
    /// gets its system-volume reply (or `unavailable`) from
    /// `poll_attach` when the Info exchange lands.
    pending_system: [Option<Channel>; MAX_VOLUME_CLIENTS],
}

struct VolumeClient {
    channel: Channel,
}

struct BlockRangeProxy {
    client: Channel,
    backend: Channel,
    backend_completion: Port,
    client_completion: Option<Port>,
    start_block: u64,
    block_count: u64,
    block_size: u32,
    max_request_bytes: u32,
}

struct BackendAttachment {
    channel: Channel,
    completion: Port,
}

/// Bookkeeping for the in-flight async attach task. The raw backend
/// handles are captured at spawn time so `push_wait_items` can wake
/// the supervisor loop on completions while the task owns the
/// backend objects themselves.
struct AttachPending {
    task: TaskId,
    done_rx: Channel,
    backend_completion_raw: huesos_abi::HandleValue,
    backend_channel_raw: huesos_abi::HandleValue,
    deadline_ticks: u64,
}

impl VolumeManagerService {
    /// Empty service.
    pub fn new() -> Self {
        Self {
            system: None,
            backend_serial: [0u8; ASYNC_INFO_SERIAL_BYTES],
            backend_model: [0u8; ASYNC_INFO_MODEL_BYTES],
            clients: [const { None }; MAX_VOLUME_CLIENTS],
            proxies: [const { None }; MAX_BLOCK_RANGE_PROXIES],
            executor: Executor::new_with(UserBackend::new(
                park_yield,
                wake_noop,
                monotonic_ticks_now,
            )),
            attach: None,
            pending_system: [const { None }; MAX_VOLUME_CLIENTS],
        }
    }

    /// Open the system volume through the DriverManager registry.
    pub fn open_system_volume(
        &mut self,
        registry: &Channel,
        nvme_bootstrap: Option<&Channel>,
        nvme_online: bool,
    ) {
        if !nvme_online {
            let _ = registry.write(protocol::VOLUME_SYSTEM_UNAVAILABLE.as_bytes());
            println!("[driver-manager] system volume requested before NVMe online");
            return;
        }
        let Some(nvme_bootstrap) = nvme_bootstrap else {
            let _ = registry.write(protocol::VOLUME_SYSTEM_UNAVAILABLE.as_bytes());
            return;
        };
        if self.system.is_some() {
            self.reply_system_open(registry);
            return;
        }
        // The Info attach runs as a hues_async task; queue this
        // requester and let poll_attach reply once it lands (or
        // fail it if the exchange errors or times out).
        if self.kick_system_attach(nvme_bootstrap).is_err() {
            let _ = registry.write(protocol::VOLUME_SYSTEM_UNAVAILABLE.as_bytes());
            return;
        }
        let Some(slot) = self.pending_system.iter_mut().find(|slot| slot.is_none()) else {
            let _ = registry.write(protocol::VOLUME_SYSTEM_UNAVAILABLE.as_bytes());
            println!("[driver-manager] volume pending table full");
            return;
        };
        match registry.duplicate() {
            Ok(dup) => *slot = Some(dup),
            Err(_) => {
                let _ = registry.write(protocol::VOLUME_SYSTEM_UNAVAILABLE.as_bytes());
            }
        }
    }

    /// Hand `registry` a freshly paired system-volume client
    /// channel (its VolumeManager client slot is filled on success).
    /// Used for immediate opens and for requesters queued behind
    /// the async attach.
    fn reply_system_open(&mut self, registry: &Channel) {
        let Some(slot) = self.clients.iter_mut().find(|slot| slot.is_none()) else {
            let _ = registry.write(protocol::VOLUME_SYSTEM_UNAVAILABLE.as_bytes());
            println!("[driver-manager] volume client table full");
            return;
        };
        match Channel::pair() {
            Ok((client_end, server_end)) => {
                if let Err((error, _handle)) = registry.write_handle(
                    protocol::VOLUME_SYSTEM_CHANNEL.as_bytes(),
                    client_end.into_handle(),
                ) {
                    println!(
                        "[driver-manager] failed to return system volume channel: {}",
                        error.as_str()
                    );
                    return;
                }
                *slot = Some(VolumeClient {
                    channel: server_end,
                });
                println!("[driver-manager] opened system volume handle");
            }
            Err(error) => {
                println!(
                    "[driver-manager] failed to create volume channel: {}",
                    error.as_str()
                );
                let _ = registry.write(protocol::VOLUME_SYSTEM_UNAVAILABLE.as_bytes());
            }
        }
    }

    /// Open the filesystem-candidate block range for DevFS.
    pub fn open_fs_candidate_for_devfs(
        &mut self,
        target: &Channel,
        nvme_bootstrap: Option<&Channel>,
        nvme_online: bool,
    ) {
        let Some(nvme_bootstrap) = nvme_bootstrap else {
            let _ = target.write(b"err:volume");
            return;
        };
        match self.open_fs_candidate_channel(nvme_bootstrap, nvme_online) {
            Ok(channel) => {
                if let Err((error, _handle)) = target.write_handle(
                    protocol::VOLUME_FS_CANDIDATE_CHANNEL.as_bytes(),
                    channel.into_handle(),
                ) {
                    println!(
                        "[driver-manager] failed to return DevFS fs-candidate: {}",
                        error.as_str()
                    );
                }
            }
            Err(_) => {
                let _ = target.write(b"err:volume");
            }
        }
    }

    /// Open the filesystem-candidate block range for an internal service.
    pub fn open_fs_candidate_channel(
        &mut self,
        nvme_bootstrap: &Channel,
        nvme_online: bool,
    ) -> Result<Channel, ErrorCode> {
        if !nvme_online {
            return Err(ErrorCode::ShouldWait);
        }
        match self.system {
            Some(info) => self.create_range_channel(nvme_bootstrap, 0, info.block_count, true),
            None => {
                // Async attach still running (or just kicked): the
                // caller retries on a later tick instead of the
                // supervisor loop blocking on the Info exchange.
                self.kick_system_attach(nvme_bootstrap)?;
                Err(ErrorCode::ShouldWait)
            }
        }
    }

    /// Poll volume clients and block-range proxies.
    pub fn poll(&mut self, nvme_bootstrap: Option<&Channel>, nvme_online: bool) {
        self.poll_attach();
        let mut index = 0usize;
        while index < self.clients.len() {
            self.poll_volume_client(index, nvme_bootstrap, nvme_online);
            index += 1;
        }
        let mut proxy = 0usize;
        while proxy < self.proxies.len() {
            self.poll_proxy(proxy);
            proxy += 1;
        }
    }

    /// Append active client channels and backend completion ports to a wait set.
    pub fn push_wait_items(
        &self,
        push: &mut impl FnMut(huesos_abi::HandleValue, libcanvas::Signals),
    ) {
        let ch_sig = libcanvas::Signals::READABLE | libcanvas::Signals::PEER_CLOSED;
        for client in self.clients.iter().flatten() {
            push(client.channel.handle().raw(), ch_sig);
        }
        for proxy in self.proxies.iter().flatten() {
            push(proxy.client.handle().raw(), ch_sig);
            push(
                proxy.backend_completion.raw_handle(),
                libcanvas::Signals::READABLE,
            );
        }
        if let Some(pending) = self.attach.as_ref() {
            // Wake the supervisor loop when the attach task can
            // progress (completion, info payload, or its outcome
            // landing on the done channel).
            push(pending.done_rx.handle().raw(), ch_sig);
            push(pending.backend_completion_raw, libcanvas::Signals::READABLE);
            push(pending.backend_channel_raw, ch_sig);
        }
    }

    /// Start the asynchronous system-volume attach unless it is
    /// already running or done. The Info exchange itself runs as a
    /// `hues_async` task (`attach_info_future`); completion is
    /// reported over a done channel drained by `poll_attach`, so
    /// no supervisor tick ever blocks on the NVMe host.
    fn kick_system_attach(&mut self, nvme_bootstrap: &Channel) -> Result<(), ErrorCode> {
        if self.system.is_some() || self.attach.is_some() {
            return Ok(());
        }
        let backend = attach_backend(nvme_bootstrap)?;
        let (done_tx, done_rx) = Channel::pair()?;
        let deadline_ticks = monotonic_ticks_now().saturating_add(ATTACH_TIMEOUT_TICKS);
        let backend_completion_raw = backend.completion.raw_handle();
        let backend_channel_raw = backend.channel.handle().raw();
        let task = self
            .executor
            .spawn(attach_info_future(backend, done_tx, deadline_ticks))
            .map_err(|_| ErrorCode::Internal)?;
        self.attach = Some(AttachPending {
            task,
            done_rx,
            backend_completion_raw,
            backend_channel_raw,
            deadline_ticks,
        });
        Ok(())
    }

    /// Install the attached system volume from a decoded Info
    /// payload and reply to every requester queued behind the
    /// attach.
    fn install_system_volume(&mut self, info: AsyncBlockInfo) {
        self.backend_serial = info.serial;
        self.backend_model = info.model;
        self.system = Some(VolumeInfo {
            volume_id: SYSTEM_VOLUME_ID,
            kind: VOLUME_KIND_RAW_NVME_NAMESPACE,
            flags: VOLUME_FLAG_NVME
                | VOLUME_FLAG_SSD_OPTIMIZED
                | VOLUME_FLAG_RAW_NAMESPACE
                | VOLUME_FLAG_SYSTEM,
            block_size: info.block_size,
            reserved0: 0,
            block_count: info.block_count,
            max_request_bytes: info.max_request_bytes,
        });
        println!(
            "[driver-manager] VolumeManager system volume: raw NVMe namespace blocks={} block_size={}",
            info.block_count, info.block_size
        );
        let mut queued: [Option<Channel>; MAX_VOLUME_CLIENTS] =
            [const { None }; MAX_VOLUME_CLIENTS];
        for (dst, src) in queued.iter_mut().zip(self.pending_system.iter_mut()) {
            *dst = src.take();
        }
        for registry in queued.iter().flatten() {
            self.reply_system_open(registry);
        }
    }

    /// Fail every requester queued behind a dead attach; the next
    /// open request kicks a fresh attach.
    fn fail_system_attach(&mut self) {
        for slot in self.pending_system.iter_mut() {
            if let Some(registry) = slot.take() {
                let _ = registry.write(protocol::VOLUME_SYSTEM_UNAVAILABLE.as_bytes());
            }
        }
    }

    /// Drive the async attach one step: wake its task, run the
    /// executor, and drain the outcome it reports over the done
    /// channel (`attach:err` or the raw Info payload). Also reaps
    /// the attach at its deadline so requesters never hang longer
    /// than `ATTACH_TIMEOUT_TICKS` behind a wedged NVMe host; the
    /// orphaned task times out on the same clock and drops its
    /// backend handles.
    fn poll_attach(&mut self) {
        let Some(pending) = self.attach.take() else {
            return;
        };
        self.executor.wake(pending.task);
        self.executor.poll();
        let expired = monotonic_ticks_now() >= pending.deadline_ticks;
        let mut outcome: Option<Result<[u8; ASYNC_INFO_RESPONSE_BYTES], ()>> = None;
        let mut buf = [0u8; ASYNC_INFO_RESPONSE_BYTES];
        loop {
            match pending.done_rx.read_optional_handle(&mut buf) {
                Ok((n, None)) if n == ASYNC_INFO_RESPONSE_BYTES => {
                    outcome = Some(Ok(buf));
                    break;
                }
                Ok((n, None)) if buf[..n].starts_with(b"attach:err") => {
                    outcome = Some(Err(()));
                    break;
                }
                Ok((_n, handle)) => drop(handle),
                Err(_) => break,
            }
        }
        match outcome {
            Some(Ok(bytes)) => match AsyncBlockInfo::decode(&bytes) {
                Some(info) => self.install_system_volume(info),
                None => self.fail_system_attach(),
            },
            Some(Err(())) => self.fail_system_attach(),
            None if expired => {
                println!("[driver-manager] system volume attach timed out");
                self.fail_system_attach();
            }
            None => {
                self.attach = Some(pending);
            }
        }
    }

    fn poll_volume_client(
        &mut self,
        index: usize,
        nvme_bootstrap: Option<&Channel>,
        nvme_online: bool,
    ) {
        let mut request = [0u8; huesos_abi::volume::VOLUME_REQUEST_BYTES];
        loop {
            let Some(client) = self.clients[index].as_ref() else {
                return;
            };
            match client.channel.read_into(&mut request) {
                Ok(n) => {
                    self.handle_volume_request(index, nvme_bootstrap, nvme_online, &request[..n])
                }
                Err(ErrorCode::ShouldWait) | Err(ErrorCode::TimedOut) => return,
                Err(ErrorCode::PeerClosed) => {
                    self.clients[index] = None;
                    return;
                }
                Err(error) => {
                    println!(
                        "[driver-manager] volume client read failed: {}",
                        error.as_str()
                    );
                    return;
                }
            }
        }
    }

    fn handle_volume_request(
        &mut self,
        index: usize,
        nvme_bootstrap: Option<&Channel>,
        nvme_online: bool,
        bytes: &[u8],
    ) {
        let Some(request) = VolumeRequest::decode(bytes) else {
            self.write_volume_error(index);
            return;
        };
        match request.op {
            VolumeOp::GetInfo => self.write_volume_info(index),
            VolumeOp::OpenBlockRange => self.open_range(
                index,
                nvme_bootstrap,
                nvme_online,
                request.start_block,
                request.block_count,
                false,
            ),
            VolumeOp::OpenFsCandidate => {
                let Some(info) = self.system else {
                    self.write_volume_error(index);
                    return;
                };
                self.open_range(
                    index,
                    nvme_bootstrap,
                    nvme_online,
                    0,
                    info.block_count,
                    true,
                )
            }
        }
    }

    fn write_volume_info(&self, index: usize) {
        let Some(info) = self.system else {
            self.write_volume_error(index);
            return;
        };
        let Some(client) = self.clients[index].as_ref() else {
            return;
        };
        let bytes = info.encode();
        if bytes.len() != VOLUME_INFO_BYTES {
            return;
        }
        let _ = client.channel.write(&bytes);
    }

    fn open_range(
        &mut self,
        index: usize,
        nvme_bootstrap: Option<&Channel>,
        nvme_online: bool,
        start_block: u64,
        block_count: u64,
        fs_candidate: bool,
    ) {
        if !nvme_online {
            self.write_volume_error(index);
            return;
        }
        let Some(info) = self.system else {
            self.write_volume_error(index);
            return;
        };
        let Some(end) = start_block.checked_add(block_count) else {
            self.write_volume_error(index);
            return;
        };
        if block_count == 0 || end > info.block_count {
            self.write_volume_error(index);
            return;
        }
        let Some(nvme_bootstrap) = nvme_bootstrap else {
            self.write_volume_error(index);
            return;
        };
        let label = if fs_candidate {
            protocol::VOLUME_FS_CANDIDATE_CHANNEL.as_bytes()
        } else {
            protocol::VOLUME_BLOCK_RANGE_CHANNEL.as_bytes()
        };
        let range =
            self.create_range_channel(nvme_bootstrap, start_block, block_count, fs_candidate);
        let Ok(client_end) = range else {
            self.write_volume_error(index);
            return;
        };
        let Some(client) = self.clients[index].as_ref() else {
            return;
        };
        if let Err((error, _handle)) = client.channel.write_handle(label, client_end.into_handle())
        {
            println!(
                "[driver-manager] failed to return volume block range: {}",
                error.as_str()
            );
            self.write_volume_error(index);
        }
    }

    fn create_range_channel(
        &mut self,
        nvme_bootstrap: &Channel,
        start_block: u64,
        block_count: u64,
        fs_candidate: bool,
    ) -> Result<Channel, ErrorCode> {
        let Some(info) = self.system else {
            return Err(ErrorCode::InvalidArgs);
        };
        let Some(proxy_index) = self.proxies.iter().position(Option::is_none) else {
            println!("[driver-manager] volume block-range proxy table full");
            return Err(ErrorCode::NoMemory);
        };
        let backend = attach_backend(nvme_bootstrap)?;
        let (client_end, proxy_client) = Channel::pair()?;
        self.proxies[proxy_index] = Some(BlockRangeProxy {
            client: proxy_client,
            backend: backend.channel,
            backend_completion: backend.completion,
            client_completion: None,
            start_block,
            block_count,
            block_size: info.block_size,
            max_request_bytes: info.max_request_bytes,
        });
        println!(
            "[driver-manager] opened volume block range start={} count={} fs_candidate={}",
            start_block, block_count, fs_candidate as u8
        );
        Ok(client_end)
    }

    fn write_volume_error(&self, index: usize) {
        if let Some(client) = self.clients[index].as_ref() {
            let _ = client.channel.write(b"err:volume");
        }
    }

    fn poll_proxy(&mut self, index: usize) {
        self.drain_backend_completions(index);
        let mut buf = [0u8; 96];
        loop {
            let Some(proxy) = self.proxies[index].as_mut() else {
                return;
            };
            match proxy.client.read_optional_handle(&mut buf) {
                Ok((n, Some(handle))) if &buf[..n] == b"block:completion-port" => {
                    proxy.client_completion = Some(Port::from_handle(handle));
                }
                Ok((n, Some(handle))) if buf[..n].starts_with(b"block:buffer:0x") => {
                    if let Err((error, handle)) = proxy.backend.write_handle(&buf[..n], handle) {
                        println!(
                            "[driver-manager] failed to forward volume buffer handle: {}",
                            error.as_str()
                        );
                        drop(handle);
                    }
                }
                Ok((_n, Some(handle))) => drop(handle),
                Ok((n, None)) => self.handle_proxy_request(index, &buf[..n]),
                Err(ErrorCode::ShouldWait) | Err(ErrorCode::TimedOut) => return,
                Err(ErrorCode::PeerClosed) => {
                    self.proxies[index] = None;
                    return;
                }
                Err(error) => {
                    println!(
                        "[driver-manager] volume proxy read failed: {}",
                        error.as_str()
                    );
                    return;
                }
            }
        }
    }

    fn drain_backend_completions(&self, index: usize) {
        let Some(proxy) = self.proxies[index].as_ref() else {
            return;
        };
        loop {
            match proxy.backend_completion.read() {
                Ok(packet) => {
                    if let Some(client_port) = proxy.client_completion.as_ref() {
                        let _ = client_port.queue(&packet);
                    }
                }
                Err(ErrorCode::ShouldWait) | Err(ErrorCode::TimedOut) => return,
                Err(_) => return,
            }
        }
    }

    fn handle_proxy_request(&mut self, index: usize, bytes: &[u8]) {
        let Some(request) = AsyncBlockRequest::decode(bytes) else {
            self.complete_proxy(index, 0, AsyncBlockStatus::InvalidArgs, 0);
            return;
        };
        let Some(proxy) = self.proxies[index].as_ref() else {
            return;
        };
        match request.op {
            AsyncBlockOp::Info => {
                let info = AsyncBlockInfo {
                    namespace_id: 1,
                    block_size: proxy.block_size,
                    block_count: proxy.block_count,
                    max_request_bytes: proxy.max_request_bytes,
                    serial: self.backend_serial,
                    model: self.backend_model,
                };
                let _ = proxy.client.write(&info.encode());
                self.complete_proxy(
                    index,
                    request.request_id,
                    AsyncBlockStatus::Ok,
                    ASYNC_INFO_RESPONSE_BYTES as u64,
                );
            }
            AsyncBlockOp::Read | AsyncBlockOp::Write => self.forward_ranged_request(index, request),
            AsyncBlockOp::Flush => {
                let _ = proxy.backend.write(&request.encode());
            }
        }
    }

    fn forward_ranged_request(&self, index: usize, request: AsyncBlockRequest) {
        let Some(proxy) = self.proxies[index].as_ref() else {
            return;
        };
        let Some(end) = u64::from(request.block_count).checked_add(request.lba) else {
            self.complete_proxy(index, request.request_id, AsyncBlockStatus::InvalidArgs, 0);
            return;
        };
        if end > proxy.block_count {
            self.complete_proxy(index, request.request_id, AsyncBlockStatus::InvalidArgs, 0);
            return;
        }
        let Some(backing_lba) = proxy.start_block.checked_add(request.lba) else {
            self.complete_proxy(index, request.request_id, AsyncBlockStatus::InvalidArgs, 0);
            return;
        };
        let forwarded = AsyncBlockRequest {
            lba: backing_lba,
            ..request
        };
        if proxy.backend.write(&forwarded.encode()).is_err() {
            self.complete_proxy(index, request.request_id, AsyncBlockStatus::IoError, 0);
        }
    }

    fn complete_proxy(&self, index: usize, request_id: u64, status: AsyncBlockStatus, bytes: u64) {
        let Some(proxy) = self.proxies[index].as_ref() else {
            return;
        };
        let Some(port) = proxy.client_completion.as_ref() else {
            return;
        };
        let packet = libcanvas::PortPacket {
            key: request_id,
            packet_type: PORT_PACKET_BLOCK_COMPLETION,
            status: 0,
            data: completion_data(request_id, status, bytes, 0),
        };
        let _ = port.queue(&packet);
    }
}

fn attach_backend(nvme_bootstrap: &Channel) -> Result<BackendAttachment, ErrorCode> {
    let (client_end, server_end) = Channel::pair()?;
    nvme_bootstrap
        .write_handle(
            protocol::ATTACH_BLOCK_NVME_CLIENT.as_bytes(),
            server_end.into_handle(),
        )
        .map_err(|(error, _handle)| error)?;
    let completion = Port::create()?;
    let completion_for_backend = completion.handle().duplicate(rights::SAME_RIGHTS)?;
    client_end
        .write_handle(b"block:completion-port", completion_for_backend)
        .map_err(|(error, _handle)| error)?;
    Ok(BackendAttachment {
        channel: client_end,
        completion,
    })
}

/// `hues_async::UserBackend` park hook: yield the CPU; the
/// supervisor loop's own waitset does the real parking.
fn park_yield() {
    libcanvas::process::yield_now();
}

/// Single-threaded wake is a bit-set inside the executor, so the
/// backend wake hook is a no-op (same pattern as driver-host-xhci).
fn wake_noop(_slot: u32) {}

fn monotonic_ticks_now() -> u64 {
    libcanvas::system::monotonic_ticks().unwrap_or(0)
}

/// Await point that parks *without* self-waking: the attach future
/// makes progress only when `poll_attach` wakes its task on a
/// later supervisor tick. (`hues_async::yield_now` wakes itself,
/// which would spin inside a single `Executor::poll`.)
struct TickYield {
    yielded: bool,
}

impl Future for TickYield {
    type Output = ();

    fn poll(mut self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<()> {
        if self.yielded {
            Poll::Ready(())
        } else {
            self.yielded = true;
            Poll::Pending
        }
    }
}

/// One asynchronous system-volume Info exchange, driven by the
/// VolumeManager's `hues_async` executor. Reports exactly one
/// outcome over `done`: the raw `ASYNC_INFO_RESPONSE_BYTES` Info
/// payload on success, `attach:err` on any failure or deadline.
/// Never blocks: every wait parks on `TickYield` and re-checks
/// its inputs when `poll_attach` wakes the task next tick.
async fn attach_info_future(backend: BackendAttachment, done: Channel, deadline_ticks: u64) {
    let request = AsyncBlockRequest {
        op: AsyncBlockOp::Info,
        request_id: BACKEND_INFO_REQUEST_ID,
        namespace_id: 1,
        lba: 0,
        block_count: 0,
        buffer_id: 0,
    };
    if backend.channel.write(&request.encode()).is_err() {
        let _ = done.write(b"attach:err");
        return;
    }
    // Phase 1: await the Info completion packet.
    'completion: loop {
        if monotonic_ticks_now() >= deadline_ticks {
            let _ = done.write(b"attach:err");
            return;
        }
        match backend.completion.read() {
            Ok(packet) if packet.packet_type == PORT_PACKET_BLOCK_COMPLETION => {
                let Some((id, status, _bytes, _nvme)) = decode_completion_data(packet.data) else {
                    let _ = done.write(b"attach:err");
                    return;
                };
                if id != BACKEND_INFO_REQUEST_ID {
                    continue; // stale completion; keep waiting
                }
                if status != AsyncBlockStatus::Ok {
                    let _ = done.write(b"attach:err");
                    return;
                }
                break 'completion;
            }
            Ok(_) => {}
            Err(ErrorCode::ShouldWait) | Err(ErrorCode::TimedOut) => {
                TickYield { yielded: false }.await;
            }
            Err(_) => {
                let _ = done.write(b"attach:err");
                return;
            }
        }
    }
    // Phase 2: read the Info response payload (a single channel
    // message, exactly as the synchronous path read it).
    let mut bytes = [0u8; ASYNC_INFO_RESPONSE_BYTES];
    loop {
        if monotonic_ticks_now() >= deadline_ticks {
            let _ = done.write(b"attach:err");
            return;
        }
        match backend.channel.read_into(&mut bytes) {
            Ok(n) if n == bytes.len() => {
                let _ = done.write(&bytes);
                return;
            }
            Ok(_) => {
                let _ = done.write(b"attach:err");
                return;
            }
            Err(ErrorCode::ShouldWait) | Err(ErrorCode::TimedOut) => {
                TickYield { yielded: false }.await;
            }
            Err(_) => {
                let _ = done.write(b"attach:err");
                return;
            }
        }
    }
}
