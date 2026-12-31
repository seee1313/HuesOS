//! Fixed-capacity Hxfs userspace service.

#![no_std]
#![no_main]

extern crate alloc;

use alloc::boxed::Box;
use core::panic::PanicInfo;
use huesos_abi::hxfs::{
    request_flags, response_flags, rights as hxfs_rights, HxfsHandleKind, HxfsOp, HxfsRequest,
    HxfsStatus,
};
use huesos_hxfs::fixed_writer::FixedHxfsWriter;
use huesos_hxfs::format::{DirectoryHandle, FileHandle};
use huesos_hxfs::reader::BlockReader;
use huesos_hxfs::recovery::{replay_journal, BlockStore, ReplayOutcome};
use huesos_hxfs::HxfsError;
use huesos_hxfs_proto::{
    decode_native_message, encode_response, make_response, split_two_strings, status_for_error,
    write_size_info, ResponseMeta, MAX_NATIVE_REQUEST_BYTES, POLL_BUF_BYTES,
};
#[cfg(feature = "hxblob")]
use libcanvas::Handle;
use libcanvas::{println, wait_any, Channel, ErrorCode, Signals, Vmo, WaitItem};

/// A.6 live mount: the hxfs-service is the production
/// mount process. It needs a global allocator so the
/// `mount_with_policies` entry point on `huesos_hxfs` (which
/// allocates a `Vec<CompressionPolicy>` to hold the
/// per-volume policy table) can resolve compression
/// policies at read time. The heap is 256 KiB for the MVP
/// service profile; the kernel reserves the higher half
/// of the user address space for the heap and the
/// allocator grows into that region.
#[global_allocator]
static HEAP: libcanvas::heap::ScudoHeap = libcanvas::heap::ScudoHeap::new();

/// Initialise the hardened heap.
///
/// The allocator (`huesos-scudo`) grows the process's reserved heap
/// window on demand through `VmarHeapExtend`, so nothing but the
/// kernel's small bootstrap prefix is committed until the service
/// actually allocates. Its chunk-header cookie comes from kernel
/// entropy; if that is unavailable the heap stays uninitialised and
/// every allocation returns null, which the caller reports rather
/// than running with forgeable heap metadata.
fn init_heap() -> bool {
    // SAFETY: called exactly once, before the first allocation, and
    // before any additional thread could exist in this process.
    unsafe { HEAP.init() }
}

const MAX_CLIENTS: usize = 32;
const MAX_FILE_HANDLES: usize = 32;
const MAX_DIR_HANDLES: usize = 32;
/// Concurrently open BlobView handles.
#[cfg(feature = "hxblob")]
///
/// Blob views are read-only and short-lived (resolve a package, read
/// it, close), so the ceiling is deliberately lower than the file
/// table; each slot costs a channel plus a 32-byte hash.
const MAX_BLOB_HANDLES: usize = 16;

/// Messages one endpoint may be served per service-loop tick.
///
/// Every client, file, dir and blob shares a single loop, so a peer
/// that never stops talking would starve all the others if its slot
/// were drained "until empty".
const POLL_BUDGET_PER_TICK: u32 = 64;
const MAX_READ_BYTES: usize = 4096;
// `MAX_NATIVE_REQUEST_BYTES` and `POLL_BUF_BYTES` live in
// `huesos-hxfs-proto`, where the sizing rule that keeps a channel
// from wedging is unit tested on the host.
// Sized to fit the `mount_from_bootstrap` -> `FixedHxfsWriter::mount`
// stack frame inside `USER_STACK_SIZE` (128 KiB since the
// follow-up that added the boot write self-check; 64 KiB before,
// which the write path's crypto frames overflowed at ~62 KiB
// depth). The previous 32/64/64 capacities put roughly 30 KiB of
// fixed `[Option<T>; N]` arrays on the stack in a single frame,
// which overflowed the guard page (`user-fault rip=0x403f4d
// address=0x7ffffefef688` in the qemu-nvme-boot smoke). The seed
// v5 image uses only a handful of objects/entries/extents, so
// 16/16/16 leaves comfortable headroom.
// Stage E: raised so the on-target soak can exercise multi-block
// extent trees. The writer's fixed arrays live INSIDE the
// MountedHxfs value, which the service keeps on the stack; 512
// extents x ~64 B = ~32 KiB BSS is the largest that still leaves
// the 128 KiB stack safe alongside the crypto frames. A 1 MiB
// soak file (256 extents -> 3 leaves) exercises the tree; larger
// files need the writer to move off the stack (a Box/heap-based
// service runtime), tracked separately.
const SERVICE_MAX_OBJECTS: usize = 62;
const SERVICE_MAX_DIR_ENTRIES: usize = 128;
const SERVICE_MAX_EXTENTS: usize = 4200;
// The qemu-nvme-boot namespace is exposed with a 512-byte LBA while
// Hxfs internally works in 4 KiB blocks. The
// `libcanvas::block::BlockDevice` wire protocol speaks 512-byte LBAs,
// so a single hxfs 4 KiB block transfer is 8 LBAs. Translate the
// hxfs-side (lba, blocks) into NVMe-side (lba * 8, blocks * 8)
// before forwarding; otherwise the first 512 bytes of each hxfs
// read are valid and the remaining 3584 are uninitialised VMO
// memory, which fails the superblock/object-table CRC check with
// `BadBlock` immediately after `[hxfs] service started`.
const HXFS_LBA_FACTOR: u32 = 8;

/// The 512-byte-LBA window of the device that holds the HxFS volume.
///
/// A partitioned disk hands the filesystem a *slice* of the device: every
/// HxFS block I/O is offset by `first_lba` and bounds-checked against `blocks`.
/// Without the window, a volume in a GPT partition would be mounted from the
/// disk's block 0 — the protective MBR — and fail its superblock CRC.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct BlockWindow {
    /// First device LBA (512-byte units) of the partition.
    first_lba: u64,
    /// Partition length in 4 KiB HxFS blocks.
    blocks: u64,
}

/// The terminal classification of the bootstrap mount handoff.
enum MountOutcome {
    /// The volume mounted; the service can go ready.
    Mounted(Box<MountedHxfs>),
    /// The disk is readable but carries no mountable root: a valid GPT
    /// without `GUID_HXFS_V7`, or a bare volume without an HxFS
    /// superblock. DriverManager turns this into `storage:degraded` so boot
    /// proceeds immediately instead of waiting out the splash timeout, and a
    /// later installer run can live-mount without a reboot.
    Unprovisioned,
    /// Any real failure: I/O error, corrupt volume, key denial, handoff
    /// timeout, or a channel that closed mid-handoff.
    Failed,
}

/// Where the volume was found on the device.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum DiskLayout {
    /// A protective MBR + GPT with an HxFS v7 partition in it.
    GptPartition(BlockWindow),
    /// A bare filesystem with no partition table ("superfloppy").
    SuperFloppy,
    /// A protective MBR is present, but the disk carries no mountable
    /// `GUID_HXFS_V7` root: either a valid GPT without that partition or a
    /// GPT whose header/entries cannot be parsed. Deterministically
    /// unprovisioned (or corrupted) — not an I/O failure.
    GptWithoutRoot,
    /// No partition table and no HxFS superblock signature at LBA 0: a bare,
    /// unprovisioned volume (a blank or freshly partitioned disk).
    Unprovisioned,
    /// A read during the probe failed — a real device error, not an
    /// unprovisioned disk.
    IoError,
}

/// Decide whether the device carries a GPT with an HxFS partition.
///
/// The probe is deliberately read-only and cheap: one 4 KiB block for the
/// protective MBR plus the primary header, and one 4 KiB block per entry array
/// block it has to walk. A bare volume fails the MBR signature test on its
/// superblock bytes and is sniffed for an HxFS superblock in that same block,
/// so a disk without a partition table keeps working while a blank one is
/// reported as deterministically unprovisioned instead of surfacing as a
/// mount-error guess.
fn probe_disk_layout(device: &mut libcanvas::block::BlockDevice) -> DiskLayout {
    let mut block = [0u8; 4096];
    if device.read_blocks(0, HXFS_LBA_FACTOR, &mut block).is_err() {
        return DiskLayout::IoError;
    }
    // Protective MBR: boot signature plus a single type-0xEE entry at the
    // first partition slot.
    if block[510] != 0x55 || block[511] != 0xAA || block[446 + 4] != 0xEE {
        // Bare-volume candidate: LBA 0 carries the HxFS superblock when this
        // disk is a superfloppy volume.
        return if block_has_hxfs_superblock(&block) {
            DiskLayout::SuperFloppy
        } else {
            DiskLayout::Unprovisioned
        };
    }
    match gpt_root_window(&block, device) {
        GptRoot::Found(window) => DiskLayout::GptPartition(window),
        GptRoot::None => DiskLayout::GptWithoutRoot,
        GptRoot::Io => DiskLayout::IoError,
    }
}

/// Deterministic "does this block carry an HxFS superblock signature?" check.
///
/// This is deliberately NOT a mount validation — the real mount re-checks the
/// CRC, format GUID and version. It only separates "bare volume with a
/// filesystem" from "bare volume without one", so the unprovisioned case is a
/// positive detection instead of a byproduct of journal/mount error taxonomy.
fn block_has_hxfs_superblock(block: &[u8; 4096]) -> bool {
    let block_type = u32::from_le_bytes([block[0], block[1], block[2], block[3]]);
    if block_type != huesos_hxfs::format::BLOCK_TYPE_SUPERBLOCK {
        return false;
    }
    let type_version = u16::from_le_bytes([block[4], block[5]]);
    if type_version != 1 && type_version != 6 {
        return false;
    }
    let header_bytes = u16::from_le_bytes([block[6], block[7]]);
    if header_bytes != 40 {
        return false;
    }
    let self_lba = match block[24..32].try_into() {
        Ok(bytes) => u64::from_le_bytes(bytes),
        Err(_) => return false,
    };
    if self_lba != 0 {
        return false;
    }
    block[40..56] == huesos_hxfs::format::FORMAT_GUID
}

/// The outcome of walking a GPT for the HxFS root partition.
enum GptRoot {
    Found(BlockWindow),
    /// Parsed cleanly but no mountable `GUID_HXFS_V7` entry exists (or the
    /// GPT header/entries are corrupt, or the HxFS entry is misaligned/empty).
    None,
    /// A read during the walk failed.
    Io,
}

/// Find the HxFS v7 partition of a protective-MBR + GPT disk.
///
/// The caller has already verified the protective-MBR signature; this walks
/// the GPT header and entry array. Returns [`GptRoot::None`] for a disk that
/// parses cleanly but carries no mountable HxFS root, and [`GptRoot::Io`] when
/// a device read fails — the two must stay distinct so an I/O error is never
/// reported as an unprovisioned disk.
fn gpt_root_window(
    first_block: &[u8; 4096],
    device: &mut libcanvas::block::BlockDevice,
) -> GptRoot {
    let header = match huesos_hxfs::gpt::parse_gpt_header(&first_block[512..1024]) {
        Ok(header) => header,
        Err(_) => return GptRoot::None,
    };
    let entry_size = match usize::try_from(header.partition_entry_size) {
        Ok(size) => size,
        Err(_) => return GptRoot::None,
    };
    if !(huesos_gpt::GPT_ENTRY_SIZE..=4096).contains(&entry_size) {
        return GptRoot::None;
    }
    let entry_size_u64 = match u64::try_from(entry_size) {
        Ok(value) => value,
        Err(_) => return GptRoot::None,
    };
    let array_byte = match header.partition_entries_lba.checked_mul(512) {
        Some(byte) => byte,
        None => return GptRoot::None,
    };
    let mut block = *first_block;
    let mut cached_block = u64::MAX;
    for index in 0..header.partition_entry_count {
        let byte = match u64::from(index)
            .checked_mul(entry_size_u64)
            .and_then(|off| array_byte.checked_add(off))
        {
            Some(byte) => byte,
            None => return GptRoot::None,
        };
        let block_index = byte / 4096;
        let offset = match usize::try_from(byte % 4096) {
            Ok(offset) => offset,
            Err(_) => return GptRoot::None,
        };
        // An entry that straddles a 4 KiB block boundary would need a
        // two-block read; the UEFI baseline (128-byte entries) never does, and
        // refusing is safer than stitching.
        let end = match offset.checked_add(entry_size) {
            Some(end) => end,
            None => return GptRoot::None,
        };
        if end > block.len() {
            return GptRoot::None;
        }
        if block_index != cached_block {
            let lba = match block_index.checked_mul(u64::from(HXFS_LBA_FACTOR)) {
                Some(lba) => lba,
                None => return GptRoot::None,
            };
            if device
                .read_blocks(lba, HXFS_LBA_FACTOR, &mut block)
                .is_err()
            {
                return GptRoot::Io;
            }
            cached_block = block_index;
        }
        let entry = match huesos_hxfs::gpt::parse_partition_entry(&block[offset..end]) {
            Ok(entry) => entry,
            Err(_) => return GptRoot::None,
        };
        if entry.is_empty() || entry.type_guid != huesos_gpt::GUID_HXFS_V7_BYTES {
            continue;
        }
        // An HxFS volume is addressed in 4 KiB blocks, so a partition that
        // does not start on a 4 KiB boundary cannot be mounted as one.
        if !entry.first_lba.is_multiple_of(u64::from(HXFS_LBA_FACTOR)) {
            return GptRoot::None;
        }
        let blocks = match entry.block_count() {
            Ok(count) => count / u64::from(HXFS_LBA_FACTOR),
            Err(_) => return GptRoot::None,
        };
        if blocks == 0 {
            return GptRoot::None;
        }
        return GptRoot::Found(BlockWindow {
            first_lba: entry.first_lba,
            blocks,
        });
    }
    GptRoot::None
}

struct BlockDeviceReader {
    device: libcanvas::block::BlockDevice,
    window: Option<BlockWindow>,
    total_hxfs_blocks: u64,
}

impl BlockDeviceReader {
    fn new(mut device: libcanvas::block::BlockDevice, window: Option<BlockWindow>) -> Self {
        let total_hxfs_blocks = match window {
            Some(win) => win.blocks,
            None => device
                .info()
                .map(|info| {
                    if info.block_size == 0 {
                        0
                    } else {
                        info.block_count.saturating_mul(u64::from(info.block_size)) / 4096
                    }
                })
                .unwrap_or(0),
        };
        Self {
            device,
            window,
            total_hxfs_blocks,
        }
    }

    const fn total_blocks(&self) -> u64 {
        self.total_hxfs_blocks
    }

    /// Translate an HxFS `(lba, blocks)` request into device `(lba, blocks)`,
    /// both in 512-byte units, rejecting anything outside the partition.
    fn device_range(&self, lba: u64, blocks: u32) -> Result<(u64, u32), HxfsError> {
        let total = u64::from(blocks)
            .checked_mul(u64::from(HXFS_LBA_FACTOR))
            .ok_or(HxfsError::OutOfRange)?;
        let total = u32::try_from(total).map_err(|_| HxfsError::OutOfRange)?;
        let base = lba
            .checked_mul(u64::from(HXFS_LBA_FACTOR))
            .ok_or(HxfsError::OutOfRange)?;
        match self.window {
            Some(window) => {
                let end = lba
                    .checked_add(u64::from(blocks))
                    .ok_or(HxfsError::OutOfRange)?;
                if end > window.blocks {
                    return Err(HxfsError::OutOfRange);
                }
                let base = window
                    .first_lba
                    .checked_add(base)
                    .ok_or(HxfsError::OutOfRange)?;
                Ok((base, total))
            }
            None => Ok((base, total)),
        }
    }
}

impl BlockReader for BlockDeviceReader {
    fn read_blocks(&mut self, lba: u64, blocks: u32, out: &mut [u8]) -> Result<(), HxfsError> {
        let (lbas, total) = self.device_range(lba, blocks)?;
        self.device
            .read_blocks(lbas, total, out)
            .map_err(|_| HxfsError::Io)
    }
}

impl BlockStore for BlockDeviceReader {
    fn write_blocks(&mut self, lba: u64, blocks: u32, input: &[u8]) -> Result<(), HxfsError> {
        let (lbas, total) = self.device_range(lba, blocks)?;
        self.device
            .write_blocks(lbas, total, input)
            .map_err(|_| HxfsError::Io)
    }

    fn flush(&mut self) -> Result<(), HxfsError> {
        self.device.flush().map_err(|_| HxfsError::Io)
    }
}

type MountedHxfs = FixedHxfsWriter<
    BlockDeviceReader,
    SERVICE_MAX_OBJECTS,
    SERVICE_MAX_DIR_ENTRIES,
    SERVICE_MAX_EXTENTS,
>;

// `ResponseMeta` comes from `huesos-hxfs-proto`.

struct FileEndpoint {
    channel: Channel,
    handle: FileHandle,
    read_only: bool,
    /// When set, `ReadAt` / `WriteAt` enforce strict 4 KiB-aligned `O_DIRECT`
    /// bypass against `FixedPageCache` (unaligned I/O returns `Invalid`).
    direct_io: bool,
}

struct DirEndpoint {
    channel: Channel,
    handle: DirectoryHandle,
    read_only: bool,
}

/// A live BlobView handle.
///
/// Hxblob objects are content-addressed and immutable, so the
/// endpoint stores the hash rather than an object id: the hash is the
/// identity, it stays valid across checkpoints and reallocations, and
/// it lets every read re-check that the bytes still hash to what the
/// caller asked for.
#[cfg(feature = "hxblob")]
struct BlobEndpoint {
    channel: Channel,
    hash: [u8; 32],
    size: u64,
}

struct HxfsRuntime {
    fs: Box<MountedHxfs>,
    /// Receive buffer shared by every poll loop. Heap-resident (this
    /// whole struct is boxed) so a full ABI-sized message can be
    /// received without putting 4 KiB on the stack.
    poll_buf: Box<[u8; POLL_BUF_BYTES]>,
    clients: [Option<Channel>; MAX_CLIENTS],
    files: [Option<FileEndpoint>; MAX_FILE_HANDLES],
    dirs: [Option<DirEndpoint>; MAX_DIR_HANDLES],
    #[cfg(feature = "hxblob")]
    blobs: [Option<BlobEndpoint>; MAX_BLOB_HANDLES],
    // Stage E (Production polish): runtime knobs (sysctl-like).
    stats_interval_ticks: u32,
    stats_since: u32,
}

impl HxfsRuntime {
    fn new(fs: Box<MountedHxfs>) -> Self {
        Self {
            fs,
            poll_buf: Box::new([0u8; POLL_BUF_BYTES]),
            clients: [const { None }; MAX_CLIENTS],
            files: [const { None }; MAX_FILE_HANDLES],
            dirs: [const { None }; MAX_DIR_HANDLES],
            #[cfg(feature = "hxblob")]
            blobs: [const { None }; MAX_BLOB_HANDLES],
            stats_interval_ticks: 0,
            stats_since: 0,
        }
    }

    fn poll(&mut self, bootstrap: &Channel) {
        self.poll_bootstrap(bootstrap);
        let mut index = 0usize;
        while index < self.clients.len() {
            self.poll_client(index);
            index += 1;
        }
        let mut file = 0usize;
        while file < self.files.len() {
            self.poll_file(file);
            file += 1;
        }
        let mut dir = 0usize;
        while dir < self.dirs.len() {
            self.poll_dir(dir);
            dir += 1;
        }
        #[cfg(feature = "hxblob")]
        {
            let mut blob = 0usize;
            while blob < self.blobs.len() {
                self.poll_blob(blob);
                blob += 1;
            }
        }
    }

    fn wait_until_active(&self, bootstrap: &Channel, timeout_ticks: u64) {
        let mut items = [WaitItem::new(0, Signals::NONE, 0); 16];
        items[0] = WaitItem::new(
            bootstrap.handle().raw(),
            Signals::READABLE | Signals::PEER_CLOSED,
            0,
        );
        let mut count = 1usize;
        let signals = Signals::READABLE | Signals::PEER_CLOSED;
        for ch in self.clients.iter().flatten() {
            if count >= items.len() {
                break;
            }
            items[count] = WaitItem::new(ch.handle().raw(), signals, count as u64);
            count += 1;
        }
        for ep in self.files.iter().flatten() {
            if count >= items.len() {
                break;
            }
            items[count] = WaitItem::new(ep.channel.handle().raw(), signals, count as u64);
            count += 1;
        }
        for ep in self.dirs.iter().flatten() {
            if count >= items.len() {
                break;
            }
            items[count] = WaitItem::new(ep.channel.handle().raw(), signals, count as u64);
            count += 1;
        }
        #[cfg(feature = "hxblob")]
        for ep in self.blobs.iter().flatten() {
            if count >= items.len() {
                break;
            }
            items[count] = WaitItem::new(ep.channel.handle().raw(), signals, count as u64);
            count += 1;
        }
        let total_active = 1
            + self.clients.iter().flatten().count()
            + self.files.iter().flatten().count()
            + self.dirs.iter().flatten().count();
        #[cfg(feature = "hxblob")]
        let total_active = total_active + self.blobs.iter().flatten().count();
        let wait_ticks = if total_active > items.len() {
            1
        } else {
            timeout_ticks
        };
        let _ = wait_any(&items[..count], wait_ticks);
    }

    fn poll_bootstrap(&mut self, bootstrap: &Channel) {
        let mut buf = [0u8; 64];
        // Bounded per tick. An endpoint whose peer keeps talking must
        // not hold the service loop inside one slot: the other
        // clients, files, dirs and blobs are served by the SAME loop,
        // so an unbounded drain here is a fairness bug that presents
        // as an unrelated client hanging.
        let mut budget = POLL_BUDGET_PER_TICK;
        loop {
            budget = match budget.checked_sub(1) {
                Some(remaining) => remaining,
                None => return,
            };
            match bootstrap.read_optional_handle(&mut buf) {
                Ok((n, Some(handle))) if &buf[..n] == b"hxfs-client" => {
                    self.attach_client(Channel::from_handle(handle));
                }
                Ok((_n, Some(handle))) => drop(handle),
                Ok((_n, None)) => {}
                Err(ErrorCode::ShouldWait) | Err(ErrorCode::TimedOut) => return,
                Err(_) => return,
            }
        }
    }

    /// Drop every client and blob endpoint held by the boot
    /// self-check.
    ///
    /// Called once the check has printed its verdict, so the service
    /// enters its serving loop with the same empty tables a
    /// production build starts with.
    #[cfg(feature = "hxblob")]
    fn release_self_check_state(&mut self) {
        for slot in self.clients.iter_mut() {
            *slot = None;
        }
        for slot in self.blobs.iter_mut() {
            if let Some(endpoint) = slot.take() {
                // Stage F.2: every self-check view held one reference;
                // dropping the table releases them so the self-check
                // blobs stay exactly as reference-counted as any
                // client blob.
                if let Err(error) = self.fs.release_blob_ref(&endpoint.hash) {
                    println!("[hxfs] blob-ref underflow on self-check release: {error:?}");
                }
            }
        }
    }

    fn attach_client(&mut self, channel: Channel) {
        if !self.clients.iter().any(Option::is_none) {
            for idx in 0..self.clients.len() {
                self.poll_client(idx);
            }
        }
        let Some(slot) = self.clients.iter_mut().find(|slot| slot.is_none()) else {
            println!("[hxfs] client table full");
            drop(channel);
            return;
        };
        *slot = Some(channel);
    }

    fn poll_client(&mut self, index: usize) {
        // Borrow the heap buffer out of `self` for the duration of
        // the loop so the `&mut self` handler calls stay legal, and
        // put it back on every exit path.
        let mut buf = core::mem::replace(&mut self.poll_buf, Box::new([0u8; POLL_BUF_BYTES]));
        // Bounded per tick. An endpoint whose peer keeps talking must
        // not hold the service loop inside one slot: the other
        // clients, files, dirs and blobs are served by the SAME loop,
        // so an unbounded drain here is a fairness bug that presents
        // as an unrelated client hanging.
        let mut budget = POLL_BUDGET_PER_TICK;
        while let Some(client) = self.clients[index].as_ref() {
            budget = match budget.checked_sub(1) {
                Some(remaining) => remaining,
                None => break,
            };
            match client.read_into(buf.as_mut_slice()) {
                Ok(n) => self.handle_client_request(index, &buf[..n]),
                Err(ErrorCode::ShouldWait) | Err(ErrorCode::TimedOut) => break,
                Err(ErrorCode::PeerClosed) => {
                    self.clients[index] = None;
                    break;
                }
                Err(error) => {
                    // The buffer is ABI-sized, so `BytesTooSmall`
                    // means the peer sent something larger than the
                    // ABI permits. The kernel leaves such a message
                    // queued, so simply returning would wedge this
                    // channel forever. Drop the client instead: the
                    // peer violated the protocol and the endpoint
                    // cannot be drained.
                    println!("[hxfs] client {index} dropped: {error:?}");
                    self.clients[index] = None;
                    break;
                }
            }
        }
        self.poll_buf = buf;
    }

    fn handle_client_request(&mut self, index: usize, request: &[u8]) {
        if let Some((native, payload)) = decode_native_message(request) {
            self.handle_client_native(index, native, payload);
            return;
        }
        #[cfg(feature = "synthetic-key")]
        if self.handle_blob_command(index, request) {
            return;
        }
        if request == b"ROOT" || request == b"OPEN_DIR /" {
            self.return_dir(index, self.fs.root_directory());
            return;
        }
        if request == b"STATS" {
            // Stage E (Operations): observation surface. Prints a
            // one-line JSON-ish summary so an operator (or the
            // soak harness) can see mount-time health: bad extents
            // marked, scrub result, quota limits.
            let scrub = self.fs.scrub().map(|s| s.errors).unwrap_or(u64::MAX);
            let fsck = self.fs.fsck();
            println!(
                "[hxfs] stats bad_extents={} scrub_errors={} fsck_checks={} fsck_errors={}",
                self.fs.bad_extent_count(),
                scrub,
                fsck.checks,
                fsck.errors
            );
            self.write_client(index, b"stats-ok");
            return;
        }
        if request == b"SCRUB" {
            match self.fs.scrub() {
                Ok(s) => {
                    let (tree_blocks, tree_errors) = self.fs.scrub_all().unwrap_or((0, 1));
                    let fsck = self.fs.fsck();
                    let text = alloc::format!(
                        "scrub: metadata_blocks={} data_blocks={} data_bytes={} tree_blocks={} errors={}\n",
                        s.metadata_blocks,
                        s.data_blocks,
                        s.data_bytes,
                        tree_blocks,
                        s.errors
                            .saturating_add(tree_errors)
                            .saturating_add(fsck.errors)
                    );
                    self.write_client(index, text.as_bytes());
                }
                Err(err) => {
                    let text = alloc::format!("err:scrub:{err:?}");
                    self.write_client(index, text.as_bytes());
                }
            }
            return;
        }
        if request == b"FSCK" {
            let fsck = self.fs.fsck();
            let (tree_blocks, tree_errors) = self.fs.scrub_all().unwrap_or((0, 1));
            let text = alloc::format!(
                "fsck: checks={} tree_blocks={} errors={}\n",
                fsck.checks,
                tree_blocks,
                fsck.errors.saturating_add(tree_errors)
            );
            self.write_client(index, text.as_bytes());
            return;
        }
        if request == b"LIST_SNAPSHOTS" {
            let mut entries = [huesos_hxfs::fixed_writer::SnapshotEntry::EMPTY;
                huesos_hxfs::fixed_writer::MAX_NAMED_SNAPSHOTS];
            let count = self.fs.list_named_snapshots(&mut entries);
            let mut text = alloc::string::String::new();
            for entry in entries.iter().take(count) {
                use core::fmt::Write;
                let _ = writeln!(
                    &mut text,
                    "{}\tseq={}\tlba={}",
                    entry.name(),
                    entry.checkpoint_seq,
                    entry.checkpoint_lba
                );
            }
            self.write_client(index, text.as_bytes());
            return;
        }
        if let Some(rest) = strip_prefix(request, b"SET_KNOB ") {
            if let Some(eq) = rest.iter().position(|&b| b == b'=') {
                let name = &rest[..eq];
                let value = &rest[eq + 1..];
                let mut applied = false;
                if name == b"stats_interval" {
                    if let Ok(text) = core::str::from_utf8(value) {
                        if let Ok(ticks) = text.parse::<u32>() {
                            self.stats_interval_ticks = ticks;
                            self.stats_since = 0;
                            applied = true;
                        }
                    }
                }
                if applied {
                    self.write_client(index, b"knob-ok");
                } else {
                    self.write_client(index, b"err:knob");
                }
            } else {
                self.write_client(index, b"err:knob");
            }
            return;
        }
        if request == b"GET_KNOBS" {
            let mut reply = alloc::vec![0u8; 64];
            let text = alloc::format!("stats_interval={}\n", self.stats_interval_ticks);
            reply[..text.len()].copy_from_slice(text.as_bytes());
            self.write_client(index, &reply[..text.len()]);
            return;
        }
        if is_odirect_deny(request) {
            // Stage B.4: text-protocol equivalent of the
            // native `request_flags::O_DIRECT` deny. The
            // text protocol is a debug-only path used by the
            // qemu-nvme-soak harness; an O_DIRECT request
            // here gets the same `err:hxfs-unsupported`
            // reply as the native path so the harness can
            // assert on the deny end-to-end.
            self.write_client(index, b"err:hxfs-unsupported");
            return;
        }
        if let Some(path) = strip_prefix(request, b"OPEN_FILE ") {
            self.open_file_path(index, path);
            return;
        }
        if let Some(path) = strip_prefix(request, b"OPEN_DIR ") {
            self.open_dir_path(index, path);
            return;
        }
        self.write_client(index, b"err:hxfs-invalid");
    }

    fn handle_client_native(&mut self, index: usize, request: HxfsRequest, payload: &[u8]) {
        match request.op {
            HxfsOp::GetInfo => self.write_client_response(
                index,
                request,
                HxfsStatus::Ok,
                HxfsHandleKind::Volume,
                0,
                hxfs_rights::ALL,
                self.fs.volume_info().root_object_id,
                self.fs.superblock().sequence_number,
            ),
            HxfsOp::OpenRoot => {
                self.return_dir_abi_to_client(index, request, self.fs.root_directory())
            }
            HxfsOp::OpenPath => self.client_open_native(index, request, payload),
            HxfsOp::Mkdir => self.client_mkdir_native(index, request, payload),
            HxfsOp::CreateFile => self.client_create_file_native(index, request, payload),
            HxfsOp::Rename => self.client_rename_native(index, request, payload),
            HxfsOp::Unlink => self.client_unlink_native(index, request, payload),
            HxfsOp::Symlink => self.client_symlink_native(index, request, payload),
            HxfsOp::StatPath => self.client_stat_native(index, request, payload),
            HxfsOp::ReadLink => self.client_readlink_native(index, request, payload),
            HxfsOp::SetAttr => self.client_setattr_native(index, request, payload),
            HxfsOp::StatFs => self.client_statfs_native(index, request),
            HxfsOp::CreateSnapshot => self.client_create_snapshot_native(index, request, payload),
            HxfsOp::DeleteSnapshot => self.client_delete_snapshot_native(index, request, payload),
            HxfsOp::Fsync | HxfsOp::Checkpoint => self.client_checkpoint_native(index, request),
            #[cfg(feature = "hxblob")]
            HxfsOp::GcBlobs => {
                // Stage F.3: production GC entry point. The pass
                // commits its own checkpoint, so the reclaimed state
                // is durable by the time the response is written.
                match self.fs.gc_blobs() {
                    Ok(report) => {
                        println!(
                            "[hxfs] gc considered={} reclaimed={} skipped={} freed={}B",
                            report.considered, report.reclaimed, report.skipped, report.freed_bytes
                        );
                        self.write_client_response(
                            index,
                            request,
                            HxfsStatus::Ok,
                            HxfsHandleKind::Volume,
                            0,
                            hxfs_rights::ALL,
                            self.fs.volume_info().root_object_id,
                            report.reclaimed,
                        );
                    }
                    Err(error) => self.write_client_status(index, request, status_for_error(error)),
                }
            }
            #[cfg(feature = "hxblob")]
            HxfsOp::OpenBlob => self.client_open_blob_native(index, request, payload),
            #[cfg(feature = "hxblob")]
            HxfsOp::CreateBlob => self.client_create_blob_native(index, request, payload),
            _ => self.write_client_status(index, request, HxfsStatus::Unsupported),
        }
    }

    fn client_open_native(&mut self, index: usize, request: HxfsRequest, payload: &[u8]) {
        let Ok(path) = core::str::from_utf8(payload) else {
            self.write_client_status(index, request, HxfsStatus::Invalid);
            return;
        };
        let follow_final = request.flags & request_flags::O_NOFOLLOW == 0;
        match request.handle_kind {
            HxfsHandleKind::File => match self.fs.open_path_ex(path, follow_final) {
                Ok(file) => self.return_file_abi_to_client(index, request, file),
                Err(error) => self.write_client_status(index, request, status_for_error(error)),
            },
            HxfsHandleKind::Directory => {
                if request.flags & request_flags::O_DIRECT != 0 {
                    self.write_client_status(index, request, HxfsStatus::Invalid);
                    return;
                }
                if !follow_final {
                    if let Ok(st) = self.fs.stat_path(path, false) {
                        if st.object_type == huesos_hxfs::format::OBJECT_TYPE_SYMLINK {
                            self.write_client_status(index, request, HxfsStatus::WrongType);
                            return;
                        }
                    }
                }
                match self.fs.open_directory_path(path) {
                    Ok(dir) => self.return_dir_abi_to_client(index, request, dir),
                    Err(error) => self.write_client_status(index, request, status_for_error(error)),
                }
            }
            _ => self.write_client_status(index, request, HxfsStatus::Invalid),
        }
    }

    fn client_mkdir_native(&mut self, index: usize, request: HxfsRequest, payload: &[u8]) {
        let Ok(path) = core::str::from_utf8(payload) else {
            self.write_client_status(index, request, HxfsStatus::Invalid);
            return;
        };
        match self.fs.mkdir_path(path) {
            Ok(dir) => self.return_dir_abi_to_client(index, request, dir),
            Err(error) => self.write_client_status(index, request, status_for_error(error)),
        }
    }

    fn client_create_file_native(&mut self, index: usize, request: HxfsRequest, payload: &[u8]) {
        let Ok(path) = core::str::from_utf8(payload) else {
            self.write_client_status(index, request, HxfsStatus::Invalid);
            return;
        };
        match self.fs.create_file_path(path) {
            Ok(file) => self.return_file_abi_to_client(index, request, file),
            Err(error) => self.write_client_status(index, request, status_for_error(error)),
        }
    }

    fn client_rename_native(&mut self, index: usize, request: HxfsRequest, payload: &[u8]) {
        let Some((from, to)) = split_two_strings(payload) else {
            self.write_client_status(index, request, HxfsStatus::Invalid);
            return;
        };
        match self.fs.rename_path(from, to) {
            Ok(()) => self.write_client_response(
                index,
                request,
                HxfsStatus::Ok,
                HxfsHandleKind::None,
                0,
                0,
                0,
                0,
            ),
            Err(error) => self.write_client_status(index, request, status_for_error(error)),
        }
    }

    fn client_unlink_native(&mut self, index: usize, request: HxfsRequest, payload: &[u8]) {
        let Ok(path) = core::str::from_utf8(payload) else {
            self.write_client_status(index, request, HxfsStatus::Invalid);
            return;
        };
        match self.fs.unlink_path(path) {
            Ok(()) => self.write_client_response(
                index,
                request,
                HxfsStatus::Ok,
                HxfsHandleKind::None,
                0,
                0,
                0,
                0,
            ),
            Err(error) => self.write_client_status(index, request, status_for_error(error)),
        }
    }

    fn client_symlink_native(&mut self, index: usize, request: HxfsRequest, payload: &[u8]) {
        let Some((link_path, target)) = split_two_strings(payload) else {
            self.write_client_status(index, request, HxfsStatus::Invalid);
            return;
        };
        match self.fs.create_symlink_path(link_path, target) {
            Ok(obj_id) => self.write_client_response(
                index,
                request,
                HxfsStatus::Ok,
                HxfsHandleKind::None,
                0,
                0,
                obj_id,
                0,
            ),
            Err(error) => self.write_client_status(index, request, status_for_error(error)),
        }
    }

    fn client_stat_native(&mut self, index: usize, request: HxfsRequest, payload: &[u8]) {
        let Ok(path) = core::str::from_utf8(payload) else {
            self.write_client_status(index, request, HxfsStatus::Invalid);
            return;
        };
        let follow_final = request.flags & request_flags::O_NOFOLLOW == 0;
        match self.fs.stat_path(path, follow_final) {
            Ok(stat) => {
                let encoded = stat.encode();
                self.write_client_response_meta(
                    index,
                    request,
                    ResponseMeta {
                        status: HxfsStatus::Ok,
                        handle_kind: HxfsHandleKind::None,
                        handle_id: 0,
                        rights: 0,
                        object_id: stat.object_id,
                        value: stat.size,
                        flags: response_flags::INLINE_PAYLOAD,
                    },
                    &encoded,
                );
            }
            Err(error) => self.write_client_status(index, request, status_for_error(error)),
        }
    }

    fn client_readlink_native(&mut self, index: usize, request: HxfsRequest, payload: &[u8]) {
        let Ok(path) = core::str::from_utf8(payload) else {
            self.write_client_status(index, request, HxfsStatus::Invalid);
            return;
        };
        let mut target_buf = [0u8; huesos_abi::hxfs::HXFS_MAX_PATH_BYTES];
        match self.fs.readlink_path(path, &mut target_buf) {
            Ok(n) => self.write_client_response_meta(
                index,
                request,
                ResponseMeta {
                    status: HxfsStatus::Ok,
                    handle_kind: HxfsHandleKind::None,
                    handle_id: 0,
                    rights: 0,
                    object_id: 0,
                    value: n as u64,
                    flags: response_flags::INLINE_PAYLOAD,
                },
                &target_buf[..n],
            ),
            Err(error) => self.write_client_status(index, request, status_for_error(error)),
        }
    }

    fn client_setattr_native(&mut self, index: usize, request: HxfsRequest, payload: &[u8]) {
        let Ok(path) = core::str::from_utf8(payload) else {
            self.write_client_status(index, request, HxfsStatus::Invalid);
            return;
        };
        let mode_opt = if request.arg0 != u64::MAX {
            Some(request.arg0 as u32)
        } else {
            None
        };
        let mtime_opt = if request.arg1 != u64::MAX {
            Some(request.arg1 as i64)
        } else {
            None
        };
        let follow_final = request.flags & request_flags::O_NOFOLLOW == 0;
        match self
            .fs
            .set_attr_path(path, mode_opt, mtime_opt, follow_final)
        {
            Ok(stat) => self.write_client_response(
                index,
                request,
                HxfsStatus::Ok,
                HxfsHandleKind::None,
                0,
                0,
                stat.object_id,
                u64::from(stat.mode),
            ),
            Err(error) => self.write_client_status(index, request, status_for_error(error)),
        }
    }

    fn client_statfs_native(&self, index: usize, request: HxfsRequest) {
        let total_blocks = self.fs.store().total_blocks();
        let info = self.fs.stat_fs(total_blocks);
        let encoded = info.encode();
        self.write_client_response_meta(
            index,
            request,
            ResponseMeta {
                status: HxfsStatus::Ok,
                handle_kind: HxfsHandleKind::Volume,
                handle_id: 0,
                rights: hxfs_rights::ALL,
                object_id: self.fs.volume_info().root_object_id,
                value: info.avail_blocks,
                flags: response_flags::INLINE_PAYLOAD,
            },
            &encoded,
        );
    }

    fn client_create_snapshot_native(
        &mut self,
        index: usize,
        request: HxfsRequest,
        payload: &[u8],
    ) {
        let Ok(name) = core::str::from_utf8(payload) else {
            self.write_client_status(index, request, HxfsStatus::Invalid);
            return;
        };
        let now_ns = libcanvas::system::monotonic_ticks()
            .unwrap_or(0)
            .saturating_mul(10_000_000) as i64;
        match self.fs.create_named_snapshot(name, now_ns) {
            Ok(seq) => self.write_client_response(
                index,
                request,
                HxfsStatus::Ok,
                HxfsHandleKind::Volume,
                0,
                hxfs_rights::SNAPSHOT,
                self.fs.volume_info().root_object_id,
                seq,
            ),
            Err(error) => self.write_client_status(index, request, status_for_error(error)),
        }
    }

    fn client_delete_snapshot_native(
        &mut self,
        index: usize,
        request: HxfsRequest,
        payload: &[u8],
    ) {
        let Ok(name) = core::str::from_utf8(payload) else {
            self.write_client_status(index, request, HxfsStatus::Invalid);
            return;
        };
        match self.fs.delete_named_snapshot(name) {
            Ok(()) => self.write_client_response(
                index,
                request,
                HxfsStatus::Ok,
                HxfsHandleKind::Volume,
                0,
                hxfs_rights::SNAPSHOT,
                self.fs.volume_info().root_object_id,
                0,
            ),
            Err(error) => self.write_client_status(index, request, status_for_error(error)),
        }
    }

    fn client_checkpoint_native(&mut self, index: usize, request: HxfsRequest) {
        match self.fs.publish_checkpoint() {
            Ok(sequence) => self.write_client_response(
                index,
                request,
                HxfsStatus::Ok,
                HxfsHandleKind::Volume,
                0,
                hxfs_rights::SYNC,
                self.fs.volume_info().root_object_id,
                sequence,
            ),
            Err(error) => self.write_client_status(index, request, status_for_error(error)),
        }
    }

    fn open_file_path(&mut self, index: usize, path: &[u8]) {
        let Ok(path) = core::str::from_utf8(path) else {
            self.write_client(index, b"err:hxfs-bad-name");
            return;
        };
        match self.fs.open_path(path) {
            Ok(file) => self.return_file(index, file),
            Err(_) => self.write_client(index, b"err:hxfs-not-found"),
        }
    }

    fn open_dir_path(&mut self, index: usize, path: &[u8]) {
        let Ok(path) = core::str::from_utf8(path) else {
            self.write_client(index, b"err:hxfs-bad-name");
            return;
        };
        match self.fs.open_directory_path(path) {
            Ok(dir) => self.return_dir(index, dir),
            Err(_) => self.write_client(index, b"err:hxfs-not-found"),
        }
    }

    fn return_file(&mut self, index: usize, file: FileHandle) {
        let Some(slot) = self.files.iter_mut().find(|slot| slot.is_none()) else {
            self.write_client(index, b"err:hxfs-file-table-full");
            return;
        };
        let Ok((client_end, server_end)) = Channel::pair() else {
            self.write_client(index, b"err:hxfs-channel");
            return;
        };
        let Some(client) = self.clients[index].as_ref() else {
            return;
        };
        if client
            .write_handle(b"service:hxfs:file:channel", client_end.into_handle())
            .is_err()
        {
            return;
        }
        *slot = Some(FileEndpoint {
            channel: server_end,
            handle: file,
            read_only: false,
            direct_io: false,
        });
    }

    fn return_dir(&mut self, index: usize, dir: DirectoryHandle) {
        let Some(slot) = self.dirs.iter_mut().find(|slot| slot.is_none()) else {
            self.write_client(index, b"err:hxfs-dir-table-full");
            return;
        };
        let Ok((client_end, server_end)) = Channel::pair() else {
            self.write_client(index, b"err:hxfs-channel");
            return;
        };
        let Some(client) = self.clients[index].as_ref() else {
            return;
        };
        if client
            .write_handle(b"service:hxfs:dir:channel", client_end.into_handle())
            .is_err()
        {
            return;
        }
        *slot = Some(DirEndpoint {
            channel: server_end,
            handle: dir,
            read_only: false,
        });
    }

    fn write_client(&self, index: usize, bytes: &[u8]) {
        if let Some(client) = self.clients[index].as_ref() {
            let _ = client.write(bytes);
        }
    }

    fn write_client_status(&self, index: usize, request: HxfsRequest, status: HxfsStatus) {
        self.write_client_response_meta(index, request, error_meta(status), &[]);
    }

    #[allow(clippy::too_many_arguments)]
    fn write_client_response(
        &self,
        index: usize,
        request: HxfsRequest,
        status: HxfsStatus,
        handle_kind: HxfsHandleKind,
        handle_id: u64,
        rights: u64,
        object_id: u64,
        value: u64,
    ) {
        self.write_client_response_meta(
            index,
            request,
            ResponseMeta {
                status,
                handle_kind,
                handle_id,
                rights,
                object_id,
                value,
                flags: 0,
            },
            &[],
        );
    }

    fn write_client_response_meta(
        &self,
        index: usize,
        request: HxfsRequest,
        meta: ResponseMeta,
        payload: &[u8],
    ) {
        if let Some(client) = self.clients[index].as_ref() {
            write_response_to_channel(client, request, meta, payload);
        }
    }

    fn return_file_abi_to_client(&mut self, index: usize, request: HxfsRequest, file: FileHandle) {
        let Some(slot) = self.files.iter_mut().find(|slot| slot.is_none()) else {
            self.write_client_status(index, request, HxfsStatus::NoSpace);
            return;
        };
        let Ok((client_end, server_end)) = Channel::pair() else {
            self.write_client_status(index, request, HxfsStatus::NoSpace);
            return;
        };
        let Some(client) = self.clients[index].as_ref() else {
            return;
        };
        let read_only = request.rights != 0
            && (request.rights
                & (hxfs_rights::WRITE | hxfs_rights::CREATE | hxfs_rights::MODIFY_DIRECTORY))
                == 0;
        let granted_rights = if read_only {
            hxfs_rights::READ
        } else {
            hxfs_rights::READ | hxfs_rights::WRITE | hxfs_rights::SYNC
        };
        let response = make_response(
            request,
            ResponseMeta {
                status: HxfsStatus::Ok,
                handle_kind: HxfsHandleKind::File,
                handle_id: file.object_id,
                rights: granted_rights,
                object_id: file.object_id,
                value: file.size,
                flags: response_flags::HANDLE_TRANSFERRED,
            },
            0,
        );
        if client
            .write_handle(&response, client_end.into_handle())
            .is_err()
        {
            return;
        }
        *slot = Some(FileEndpoint {
            channel: server_end,
            handle: file,
            read_only,
            direct_io: request.flags & request_flags::O_DIRECT != 0,
        });
    }

    fn return_dir_abi_to_client(
        &mut self,
        index: usize,
        request: HxfsRequest,
        dir: DirectoryHandle,
    ) {
        let Some(slot) = self.dirs.iter_mut().find(|slot| slot.is_none()) else {
            self.write_client_status(index, request, HxfsStatus::NoSpace);
            return;
        };
        let Ok((client_end, server_end)) = Channel::pair() else {
            self.write_client_status(index, request, HxfsStatus::NoSpace);
            return;
        };
        let Some(client) = self.clients[index].as_ref() else {
            return;
        };
        let read_only = request.rights != 0
            && (request.rights
                & (hxfs_rights::WRITE | hxfs_rights::CREATE | hxfs_rights::MODIFY_DIRECTORY))
                == 0;
        let granted_rights = if read_only {
            hxfs_rights::READ
        } else {
            hxfs_rights::READ
                | hxfs_rights::CREATE
                | hxfs_rights::MODIFY_DIRECTORY
                | hxfs_rights::SYNC
        };
        let response = make_response(
            request,
            ResponseMeta {
                status: HxfsStatus::Ok,
                handle_kind: HxfsHandleKind::Directory,
                handle_id: dir.object_id,
                rights: granted_rights,
                object_id: dir.object_id,
                value: 0,
                flags: response_flags::HANDLE_TRANSFERRED,
            },
            0,
        );
        if client
            .write_handle(&response, client_end.into_handle())
            .is_err()
        {
            return;
        }
        *slot = Some(DirEndpoint {
            channel: server_end,
            handle: dir,
            read_only,
        });
    }

    fn poll_file(&mut self, index: usize) {
        let mut buf = core::mem::replace(&mut self.poll_buf, Box::new([0u8; POLL_BUF_BYTES]));
        // Bounded per tick. An endpoint whose peer keeps talking must
        // not hold the service loop inside one slot: the other
        // clients, files, dirs and blobs are served by the SAME loop,
        // so an unbounded drain here is a fairness bug that presents
        // as an unrelated client hanging.
        let mut budget = POLL_BUDGET_PER_TICK;
        while let Some(endpoint) = self.files[index].as_ref() {
            budget = match budget.checked_sub(1) {
                Some(remaining) => remaining,
                None => break,
            };
            match endpoint.channel.read_into(buf.as_mut_slice()) {
                Ok(n) if decode_native_message(&buf[..n]).is_some() => {
                    let Some((native, payload)) = decode_native_message(&buf[..n]) else {
                        break;
                    };
                    self.handle_file_native(index, native, payload);
                }
                Ok(n) if &buf[..n] == b"INFO" => self.file_info(index),
                Ok(n) if &buf[..n] == b"READ" => self.file_read_inline(index),
                Ok(n) if &buf[..n] == b"READ_VMO" => self.file_read_vmo(index),
                Ok(_) => self.write_file(index, b"err:hxfs-file-invalid"),
                Err(ErrorCode::ShouldWait) | Err(ErrorCode::TimedOut) => break,
                Err(ErrorCode::PeerClosed) => {
                    self.files[index] = None;
                    break;
                }
                Err(error) => {
                    // See `poll_client`: an undrainable message would
                    // wedge this endpoint permanently.
                    println!("[hxfs] file {index} dropped: {error:?}");
                    self.files[index] = None;
                    break;
                }
            }
        }
        self.poll_buf = buf;
    }

    fn file_info(&self, index: usize) {
        let Some(endpoint) = self.files[index].as_ref() else {
            return;
        };
        let mut out = [0u8; 48];
        let len = write_size_info(&mut out, endpoint.handle.size);
        let _ = endpoint.channel.write(&out[..len]);
    }

    fn file_read_inline(&mut self, index: usize) {
        let Some(endpoint) = self.files[index].as_ref() else {
            return;
        };
        if endpoint.handle.size as usize > MAX_READ_BYTES {
            self.write_file(index, b"err:hxfs-too-large");
            return;
        }
        let handle = endpoint.handle;
        let mut out = [0u8; MAX_READ_BYTES];
        match self.fs.read_file(handle, &mut out) {
            Ok(n) => self.write_file(index, &out[..n]),
            Err(_) => self.write_file(index, b"err:hxfs-read"),
        }
    }

    fn file_read_vmo(&mut self, index: usize) {
        let Some(endpoint) = self.files[index].as_ref() else {
            return;
        };
        let Ok(mut size) = usize::try_from(endpoint.handle.size) else {
            self.write_file(index, b"err:hxfs-too-large");
            return;
        };
        if size == 0 {
            size = 1;
        }
        let Ok(vmo) = Vmo::create(size as u64) else {
            self.write_file(index, b"err:hxfs-vmo");
            return;
        };
        let mut scratch = [0u8; MAX_READ_BYTES];
        if endpoint.handle.size as usize > scratch.len() {
            self.write_file(index, b"err:hxfs-too-large");
            return;
        }
        let handle = endpoint.handle;
        match self
            .fs
            .read_file(handle, &mut scratch[..endpoint.handle.size as usize])
        {
            Ok(n) => {
                if vmo.write(0, &scratch[..n]).ok() != Some(n) {
                    self.write_file(index, b"err:hxfs-vmo-write");
                    return;
                }
                let duplicate =
                    match vmo.duplicate(libcanvas::rights::READ | libcanvas::rights::TRANSFER) {
                        Ok(vmo) => vmo,
                        Err(_) => {
                            self.write_file(index, b"err:hxfs-vmo-dup");
                            return;
                        }
                    };
                if let Some(endpoint) = self.files[index].as_ref() {
                    let _ = endpoint
                        .channel
                        .write_handle(b"service:hxfs:file-vmo", duplicate.into_handle());
                }
            }
            Err(_) => self.write_file(index, b"err:hxfs-read"),
        }
    }

    fn write_file_status(&self, index: usize, request: HxfsRequest, status: HxfsStatus) {
        if let Some(endpoint) = self.files[index].as_ref() {
            write_response_to_channel(&endpoint.channel, request, error_meta(status), &[]);
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn write_file_response(
        &self,
        index: usize,
        request: HxfsRequest,
        status: HxfsStatus,
        file: FileHandle,
        value: u64,
        flags: u32,
        payload: &[u8],
    ) {
        if let Some(endpoint) = self.files[index].as_ref() {
            write_response_to_channel(
                &endpoint.channel,
                request,
                ResponseMeta {
                    status,
                    handle_kind: HxfsHandleKind::File,
                    handle_id: file.object_id,
                    rights: hxfs_rights::READ | hxfs_rights::WRITE | hxfs_rights::SYNC,
                    object_id: file.object_id,
                    value,
                    flags,
                },
                payload,
            );
        }
    }

    /// Open an existing blob by content hash.
    ///
    /// The payload is the raw 32-byte hash, not hex: this is the
    /// binary protocol, and hex would double the bytes for no gain.
    /// The blob is verified against its hash before the handle is
    /// returned, so a caller that receives a BlobView knows the
    /// object it names is intact -- an immutable object that fails
    /// its own checksum is corruption, and reporting it as `NotFound`
    /// would hide that.
    #[cfg(feature = "hxblob")]
    fn client_open_blob_native(&mut self, index: usize, request: HxfsRequest, payload: &[u8]) {
        let Some(hash) = blob_hash_from_payload(payload) else {
            self.write_client_status(index, request, HxfsStatus::Invalid);
            return;
        };
        let size = match self.fs.blob_info(&hash) {
            Ok((_, size)) => size,
            Err(error) => {
                self.write_client_status(index, request, status_for_error(error));
                return;
            }
        };
        match self.fs.verify_blob(&hash) {
            Ok(true) => {}
            Ok(false) => {
                println!("[hxfs] blob-corrupt on open");
                self.write_client_status(index, request, HxfsStatus::CorruptObject);
                return;
            }
            Err(error) => {
                self.write_client_status(index, request, status_for_error(error));
                return;
            }
        }
        // Stage F.2: the view the client is about to hold is one
        // reference for as long as the client keeps the channel open;
        // the matching release happens in `poll_blob` when the peer
        // closes.
        if let Err(error) = self.fs.acquire_blob_ref(&hash) {
            self.write_client_status(index, request, status_for_error(error));
            return;
        }
        self.return_blob_to_client(index, request, hash, size);
    }

    /// Store an inline payload as a blob and return a view of it.
    ///
    /// Re-storing identical bytes is not an error. The hash is the
    /// identity, so the correct answer to "create this blob" when it
    /// already exists is a handle to the existing object; returning
    /// `AlreadyExists` would force every caller to implement the same
    /// lookup-then-create race.
    #[cfg(feature = "hxblob")]
    fn client_create_blob_native(&mut self, index: usize, request: HxfsRequest, payload: &[u8]) {
        if payload.is_empty() {
            self.write_client_status(index, request, HxfsStatus::Invalid);
            return;
        }
        let hash = match self.fs.put_blob(payload) {
            // The new object's stored reference (one) IS the view we
            // are about to hand out, so no extra acquire is needed.
            Ok(hash) => hash,
            Err(HxfsError::AlreadyExists) => {
                // Content-addressed: the object is already stored and
                // by definition holds these exact bytes, so the right
                // answer is a view of it, not an error. The hash comes
                // from the filesystem's own hasher rather than a
                // second copy of SHA-256 in the service. That view is
                // an OPEN, so it takes a Stage F.2 reference like any
                // OpenBlob.
                let hash = self.fs.content_hash(payload);
                if let Err(error) = self.fs.acquire_blob_ref(&hash) {
                    self.write_client_status(index, request, status_for_error(error));
                    return;
                }
                hash
            }
            Err(error) => {
                self.write_client_status(index, request, status_for_error(error));
                return;
            }
        };
        let size = payload.len() as u64;
        self.return_blob_to_client(index, request, hash, size);
    }

    /// Mint a BlobView endpoint and hand its client end back.
    #[cfg(feature = "hxblob")]
    fn return_blob_to_client(
        &mut self,
        index: usize,
        request: HxfsRequest,
        hash: [u8; 32],
        size: u64,
    ) {
        let Some(slot) = self.blobs.iter_mut().find(|slot| slot.is_none()) else {
            self.write_client_status(index, request, HxfsStatus::NoSpace);
            return;
        };
        let Ok((client_end, server_end)) = Channel::pair() else {
            self.write_client_status(index, request, HxfsStatus::NoSpace);
            return;
        };
        let Some(client) = self.clients[index].as_ref() else {
            return;
        };
        // The content hash travels back as the payload. On CreateBlob
        // the caller cannot know it -- the hash is computed from the
        // bytes by the filesystem -- and without it the client has a
        // view it can read but an object it can never name again,
        // which is precisely what a content-addressed store is for.
        let mut frame = [0u8; huesos_abi::hxfs::HXFS_RESPONSE_BYTES + 32];
        let response = make_response(
            request,
            ResponseMeta {
                status: HxfsStatus::Ok,
                handle_kind: HxfsHandleKind::BlobView,
                handle_id: blob_handle_id(&hash),
                // Read-only by construction. A BlobView never carries
                // WRITE: the object it names is immutable, and the
                // rights word is the only thing a client inspects
                // before deciding whether a write is worth trying.
                rights: hxfs_rights::READ,
                object_id: 0,
                value: size,
                flags: response_flags::HANDLE_TRANSFERRED,
            },
            32,
        );
        frame[..huesos_abi::hxfs::HXFS_RESPONSE_BYTES].copy_from_slice(&response);
        frame[huesos_abi::hxfs::HXFS_RESPONSE_BYTES..].copy_from_slice(&hash);
        if client
            .write_handle(&frame, client_end.into_handle())
            .is_err()
        {
            return;
        }
        *slot = Some(BlobEndpoint {
            channel: server_end,
            hash,
            size,
        });
    }

    #[cfg(feature = "hxblob")]
    fn poll_blob(&mut self, index: usize) {
        // Bounded per tick. An endpoint whose peer keeps talking must
        // not hold the service loop inside one slot: the other
        // clients, files, dirs and blobs are served by the SAME loop,
        // so an unbounded drain here is a fairness bug that presents
        // as an unrelated client hanging.
        let mut budget = POLL_BUDGET_PER_TICK;
        loop {
            budget = match budget.checked_sub(1) {
                Some(remaining) => remaining,
                None => return,
            };
            let Some(endpoint) = self.blobs[index].as_ref() else {
                return;
            };
            let mut buf = core::mem::replace(&mut self.poll_buf, Box::new([0u8; POLL_BUF_BYTES]));
            let read = endpoint.channel.read_into(&mut buf[..]);
            let outcome = match read {
                Ok(n) => Some(n),
                Err(ErrorCode::ShouldWait) | Err(ErrorCode::TimedOut) => None,
                Err(ErrorCode::PeerClosed) => {
                    // Stage F.2: the closed view held one reference;
                    // dropping the endpoint releases it. An underflow
                    // here is a service bookkeeping bug, so it is
                    // logged loudly rather than retried or ignored.
                    if let Some(endpoint) = self.blobs[index].take() {
                        if let Err(error) = self.fs.release_blob_ref(&endpoint.hash) {
                            println!("[hxfs] blob-ref underflow on close: {error:?}");
                        }
                    }
                    None
                }
                Err(_) => None,
            };
            let Some(n) = outcome else {
                self.poll_buf = buf;
                return;
            };
            if let Some((request, payload)) = decode_native_message(&buf[..n]) {
                self.handle_blob_native(index, request, payload);
            }
            self.poll_buf = buf;
        }
    }

    #[cfg(feature = "hxblob")]
    fn handle_blob_native(&mut self, index: usize, request: HxfsRequest, _payload: &[u8]) {
        match request.op {
            HxfsOp::GetInfo => self.blob_info_native(index, request),
            HxfsOp::ReadAt => self.blob_read_native(index, request),
            // Everything else is refused by kind rather than by
            // failing later: a blob is immutable, so there is no
            // operation that could succeed here.
            _ => self.write_blob_status(index, request, HxfsStatus::WrongType),
        }
    }

    #[cfg(feature = "hxblob")]
    fn blob_info_native(&mut self, index: usize, request: HxfsRequest) {
        let Some(endpoint) = self.blobs[index].as_ref() else {
            return;
        };
        let (hash, size) = (endpoint.hash, endpoint.size);
        self.write_blob_response(
            index,
            request,
            HxfsStatus::Ok,
            size,
            response_flags::INLINE_PAYLOAD,
            &hash,
        );
    }

    #[cfg(feature = "hxblob")]
    fn blob_read_native(&mut self, index: usize, request: HxfsRequest) {
        let Some(endpoint) = self.blobs[index].as_ref() else {
            return;
        };
        let hash = endpoint.hash;
        let requested = if request.arg1 == 0 {
            MAX_READ_BYTES
        } else {
            match usize::try_from(request.arg1) {
                Ok(value) => value.min(MAX_READ_BYTES),
                Err(_) => {
                    self.write_blob_status(index, request, HxfsStatus::Invalid);
                    return;
                }
            }
        };
        let mut out = [0u8; MAX_READ_BYTES];
        match self
            .fs
            .read_blob_at(&hash, request.arg0, &mut out[..requested])
        {
            Ok(n) => self.write_blob_response(
                index,
                request,
                HxfsStatus::Ok,
                n as u64,
                response_flags::INLINE_PAYLOAD,
                &out[..n],
            ),
            Err(error) => self.write_blob_status(index, request, status_for_error(error)),
        }
    }

    #[cfg(feature = "hxblob")]
    fn write_blob_status(&self, index: usize, request: HxfsRequest, status: HxfsStatus) {
        self.write_blob_response(index, request, status, 0, 0, &[]);
    }

    #[cfg(feature = "hxblob")]
    fn write_blob_response(
        &self,
        index: usize,
        request: HxfsRequest,
        status: HxfsStatus,
        value: u64,
        flags: u32,
        payload: &[u8],
    ) {
        if let Some(endpoint) = self.blobs[index].as_ref() {
            write_response_to_channel(
                &endpoint.channel,
                request,
                ResponseMeta {
                    status,
                    handle_kind: HxfsHandleKind::BlobView,
                    handle_id: blob_handle_id(&endpoint.hash),
                    rights: hxfs_rights::READ,
                    object_id: 0,
                    value,
                    flags,
                },
                payload,
            );
        }
    }

    fn handle_file_native(&mut self, index: usize, request: HxfsRequest, payload: &[u8]) {
        match request.op {
            HxfsOp::GetInfo => self.file_info_native(index, request),
            HxfsOp::ReadAt => self.file_read_native(index, request),
            HxfsOp::WriteAt => self.file_write_native(index, request, payload),
            HxfsOp::Truncate => self.file_truncate_native(index, request),
            HxfsOp::SetAttr => self.file_setattr_native(index, request),
            HxfsOp::Fsync | HxfsOp::Checkpoint => self.file_checkpoint_native(index, request),
            _ => self.write_file_status(index, request, HxfsStatus::Unsupported),
        }
    }

    fn file_setattr_native(&mut self, index: usize, request: HxfsRequest) {
        let Some((handle, read_only)) = self.files[index]
            .as_ref()
            .map(|endpoint| (endpoint.handle, endpoint.read_only))
        else {
            return;
        };
        if read_only {
            self.write_file_status(index, request, HxfsStatus::AccessDenied);
            return;
        }
        let mode_opt = if request.arg0 != u64::MAX {
            Some(request.arg0 as u32)
        } else {
            None
        };
        let mtime_opt = if request.arg1 != u64::MAX {
            Some(request.arg1 as i64)
        } else {
            None
        };
        match self.fs.set_attr_file(handle, mode_opt, mtime_opt) {
            Ok(stat) => self.write_file_response(
                index,
                request,
                HxfsStatus::Ok,
                handle,
                u64::from(stat.mode),
                response_flags::DIRTY,
                &[],
            ),
            Err(error) => self.write_file_status(index, request, status_for_error(error)),
        }
    }

    fn file_info_native(&self, index: usize, request: HxfsRequest) {
        let Some(endpoint) = self.files[index].as_ref() else {
            return;
        };
        self.write_file_response(
            index,
            request,
            HxfsStatus::Ok,
            endpoint.handle,
            endpoint.handle.size,
            0,
            &[],
        );
    }

    fn file_read_native(&mut self, index: usize, request: HxfsRequest) {
        let Some(endpoint) = self.files[index].as_ref() else {
            return;
        };
        let requested = if request.arg1 == 0 {
            MAX_READ_BYTES
        } else {
            match usize::try_from(request.arg1) {
                Ok(value) => value.min(MAX_READ_BYTES),
                Err(_) => {
                    self.write_file_status(index, request, HxfsStatus::Invalid);
                    return;
                }
            }
        };
        let direct = endpoint.direct_io || (request.flags & request_flags::O_DIRECT != 0);
        let mut out = [0u8; MAX_READ_BYTES];
        let read_res = if direct {
            self.fs
                .read_file_at_direct(endpoint.handle, request.arg0, &mut out[..requested])
        } else {
            self.fs
                .read_file_at(endpoint.handle, request.arg0, &mut out[..requested])
        };
        match read_res {
            Ok(n) => self.write_file_response(
                index,
                request,
                HxfsStatus::Ok,
                endpoint.handle,
                n as u64,
                response_flags::INLINE_PAYLOAD,
                &out[..n],
            ),
            Err(error) => self.write_file_status(index, request, status_for_error(error)),
        }
    }

    fn file_write_native(&mut self, index: usize, request: HxfsRequest, payload: &[u8]) {
        let Some((handle, read_only, direct_io)) = self.files[index]
            .as_ref()
            .map(|endpoint| (endpoint.handle, endpoint.read_only, endpoint.direct_io))
        else {
            return;
        };
        if read_only {
            self.write_file_status(index, request, HxfsStatus::AccessDenied);
            return;
        }
        let direct = direct_io || (request.flags & request_flags::O_DIRECT != 0);
        let write_res = if direct {
            self.fs.write_file_at_direct(handle, request.arg0, payload)
        } else {
            self.fs
                .write_file_at_preserve(handle, request.arg0, payload)
        };
        match write_res {
            Ok(new_handle) => {
                if let Some(endpoint) = self.files[index].as_mut() {
                    endpoint.handle = new_handle;
                }
                self.write_file_response(
                    index,
                    request,
                    HxfsStatus::Ok,
                    new_handle,
                    payload.len() as u64,
                    response_flags::DIRTY,
                    &[],
                );
            }
            Err(error) => self.write_file_status(index, request, status_for_error(error)),
        }
    }

    fn file_truncate_native(&mut self, index: usize, request: HxfsRequest) {
        let Some((handle, read_only)) = self.files[index]
            .as_ref()
            .map(|endpoint| (endpoint.handle, endpoint.read_only))
        else {
            return;
        };
        if read_only {
            self.write_file_status(index, request, HxfsStatus::AccessDenied);
            return;
        }
        match self.fs.truncate_file(handle, request.arg0) {
            Ok(new_handle) => {
                if let Some(endpoint) = self.files[index].as_mut() {
                    endpoint.handle = new_handle;
                }
                self.write_file_response(
                    index,
                    request,
                    HxfsStatus::Ok,
                    new_handle,
                    new_handle.size,
                    response_flags::DIRTY,
                    &[],
                );
            }
            Err(error) => self.write_file_status(index, request, status_for_error(error)),
        }
    }

    fn file_checkpoint_native(&mut self, index: usize, request: HxfsRequest) {
        let Some(handle) = self.files[index].as_ref().map(|endpoint| endpoint.handle) else {
            return;
        };
        match self.fs.publish_checkpoint() {
            Ok(sequence) => {
                self.write_file_response(index, request, HxfsStatus::Ok, handle, sequence, 0, &[])
            }
            Err(error) => self.write_file_status(index, request, status_for_error(error)),
        }
    }

    fn write_file(&self, index: usize, bytes: &[u8]) {
        if let Some(endpoint) = self.files[index].as_ref() {
            let _ = endpoint.channel.write(bytes);
        }
    }

    fn poll_dir(&mut self, index: usize) {
        let mut buf = core::mem::replace(&mut self.poll_buf, Box::new([0u8; POLL_BUF_BYTES]));
        // Bounded per tick. An endpoint whose peer keeps talking must
        // not hold the service loop inside one slot: the other
        // clients, files, dirs and blobs are served by the SAME loop,
        // so an unbounded drain here is a fairness bug that presents
        // as an unrelated client hanging.
        let mut budget = POLL_BUDGET_PER_TICK;
        while let Some(endpoint) = self.dirs[index].as_ref() {
            budget = match budget.checked_sub(1) {
                Some(remaining) => remaining,
                None => break,
            };
            match endpoint.channel.read_into(buf.as_mut_slice()) {
                Ok(n) if decode_native_message(&buf[..n]).is_some() => {
                    let Some((native, payload)) = decode_native_message(&buf[..n]) else {
                        break;
                    };
                    self.handle_dir_native(index, native, payload);
                }
                Ok(n) if &buf[..n] == b"LIST" => self.dir_list(index),
                Ok(n) if buf[..n].starts_with(b"OPEN_FILE ") => {
                    let name_end = n;
                    let name_start = b"OPEN_FILE ".len();
                    // Copy the name out before calling back into
                    // `&mut self`: `buf` is borrowed from the same
                    // struct the handler mutates.
                    let mut name = [0u8; 256];
                    let len = (name_end - name_start).min(name.len());
                    name[..len].copy_from_slice(&buf[name_start..name_start + len]);
                    self.dir_open_file(index, &name[..len]);
                }
                Ok(_) => self.write_dir(index, b"err:hxfs-dir-invalid"),
                Err(ErrorCode::ShouldWait) | Err(ErrorCode::TimedOut) => break,
                Err(ErrorCode::PeerClosed) => {
                    self.dirs[index] = None;
                    break;
                }
                Err(error) => {
                    println!("[hxfs] dir {index} dropped: {error:?}");
                    self.dirs[index] = None;
                    break;
                }
            }
        }
        self.poll_buf = buf;
    }

    fn dir_list(&mut self, index: usize) {
        let Some(endpoint) = self.dirs[index].as_ref() else {
            return;
        };
        let handle = endpoint.handle;
        let mut out = [0u8; MAX_READ_BYTES];
        match self.fs.list_directory_entries(handle, &mut out) {
            Ok(n) => self.write_dir(index, &out[..n]),
            Err(_) => self.write_dir(index, b"err:hxfs-list"),
        }
    }

    fn dir_open_file(&mut self, index: usize, name: &[u8]) {
        let Some(endpoint) = self.dirs[index].as_ref() else {
            return;
        };
        let Ok(name) = core::str::from_utf8(name) else {
            self.write_dir(index, b"err:hxfs-bad-name");
            return;
        };
        match self.fs.open_child_file(endpoint.handle, name) {
            Ok(file) => self.return_file_to_dir(index, file),
            Err(_) => self.write_dir(index, b"err:hxfs-not-found"),
        }
    }

    fn return_file_to_dir(&mut self, index: usize, file: FileHandle) {
        let Some(slot) = self.files.iter_mut().find(|slot| slot.is_none()) else {
            self.write_dir(index, b"err:hxfs-file-table-full");
            return;
        };
        let Ok((client_end, server_end)) = Channel::pair() else {
            self.write_dir(index, b"err:hxfs-channel");
            return;
        };
        let Some(endpoint) = self.dirs[index].as_ref() else {
            return;
        };
        let parent_ro = endpoint.read_only;
        if endpoint
            .channel
            .write_handle(b"service:hxfs:file:channel", client_end.into_handle())
            .is_err()
        {
            return;
        }
        *slot = Some(FileEndpoint {
            channel: server_end,
            handle: file,
            read_only: parent_ro,
            direct_io: false,
        });
    }

    fn write_dir_status(&self, index: usize, request: HxfsRequest, status: HxfsStatus) {
        if let Some(endpoint) = self.dirs[index].as_ref() {
            write_response_to_channel(&endpoint.channel, request, error_meta(status), &[]);
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn write_dir_response(
        &self,
        index: usize,
        request: HxfsRequest,
        status: HxfsStatus,
        dir: DirectoryHandle,
        value: u64,
        flags: u32,
        payload: &[u8],
    ) {
        if let Some(endpoint) = self.dirs[index].as_ref() {
            write_response_to_channel(
                &endpoint.channel,
                request,
                ResponseMeta {
                    status,
                    handle_kind: HxfsHandleKind::Directory,
                    handle_id: dir.object_id,
                    rights: hxfs_rights::READ
                        | hxfs_rights::CREATE
                        | hxfs_rights::MODIFY_DIRECTORY
                        | hxfs_rights::SYNC,
                    object_id: dir.object_id,
                    value,
                    flags,
                },
                payload,
            );
        }
    }

    fn return_file_abi_to_dir(&mut self, index: usize, request: HxfsRequest, file: FileHandle) {
        let Some(slot) = self.files.iter_mut().find(|slot| slot.is_none()) else {
            self.write_dir_status(index, request, HxfsStatus::NoSpace);
            return;
        };
        let Ok((client_end, server_end)) = Channel::pair() else {
            self.write_dir_status(index, request, HxfsStatus::NoSpace);
            return;
        };
        let Some(endpoint) = self.dirs[index].as_ref() else {
            return;
        };
        let read_only = endpoint.read_only
            || (request.rights != 0
                && (request.rights
                    & (hxfs_rights::WRITE | hxfs_rights::CREATE | hxfs_rights::MODIFY_DIRECTORY))
                    == 0);
        let granted_rights = if read_only {
            hxfs_rights::READ
        } else {
            hxfs_rights::READ | hxfs_rights::WRITE | hxfs_rights::SYNC
        };
        let response = make_response(
            request,
            ResponseMeta {
                status: HxfsStatus::Ok,
                handle_kind: HxfsHandleKind::File,
                handle_id: file.object_id,
                rights: granted_rights,
                object_id: file.object_id,
                value: file.size,
                flags: response_flags::HANDLE_TRANSFERRED,
            },
            0,
        );
        if endpoint
            .channel
            .write_handle(&response, client_end.into_handle())
            .is_err()
        {
            return;
        }
        *slot = Some(FileEndpoint {
            channel: server_end,
            handle: file,
            read_only,
            direct_io: request.flags & request_flags::O_DIRECT != 0,
        });
    }

    fn return_dir_abi_to_dir(&mut self, index: usize, request: HxfsRequest, dir: DirectoryHandle) {
        let Some(slot_index) = self.dirs.iter().position(|slot| slot.is_none()) else {
            self.write_dir_status(index, request, HxfsStatus::NoSpace);
            return;
        };
        let Ok((client_end, server_end)) = Channel::pair() else {
            self.write_dir_status(index, request, HxfsStatus::NoSpace);
            return;
        };
        let Some(endpoint) = self.dirs[index].as_ref() else {
            return;
        };
        let read_only = endpoint.read_only
            || (request.rights != 0
                && (request.rights
                    & (hxfs_rights::WRITE | hxfs_rights::CREATE | hxfs_rights::MODIFY_DIRECTORY))
                    == 0);
        let granted_rights = if read_only {
            hxfs_rights::READ
        } else {
            hxfs_rights::READ
                | hxfs_rights::CREATE
                | hxfs_rights::MODIFY_DIRECTORY
                | hxfs_rights::SYNC
        };
        let response = make_response(
            request,
            ResponseMeta {
                status: HxfsStatus::Ok,
                handle_kind: HxfsHandleKind::Directory,
                handle_id: dir.object_id,
                rights: granted_rights,
                object_id: dir.object_id,
                value: 0,
                flags: response_flags::HANDLE_TRANSFERRED,
            },
            0,
        );
        if endpoint
            .channel
            .write_handle(&response, client_end.into_handle())
            .is_err()
        {
            return;
        }
        self.dirs[slot_index] = Some(DirEndpoint {
            channel: server_end,
            handle: dir,
            read_only,
        });
    }

    fn handle_dir_native(&mut self, index: usize, request: HxfsRequest, payload: &[u8]) {
        match request.op {
            HxfsOp::GetInfo => self.dir_info_native(index, request),
            HxfsOp::ListDirectory => self.dir_list_native(index, request),
            HxfsOp::OpenPath => self.dir_open_native(index, request, payload),
            HxfsOp::CreateFile => self.dir_create_file_native(index, request, payload),
            HxfsOp::Mkdir => self.dir_mkdir_native(index, request, payload),
            HxfsOp::Rename => self.dir_rename_native(index, request, payload),
            HxfsOp::Unlink => self.dir_unlink_native(index, request, payload),
            HxfsOp::Symlink => self.dir_symlink_native(index, request, payload),
            HxfsOp::StatPath => self.dir_stat_native(index, request, payload),
            HxfsOp::ReadLink => self.dir_readlink_native(index, request, payload),
            HxfsOp::SetAttr => self.dir_setattr_native(index, request, payload),
            HxfsOp::StatFs => self.dir_statfs_native(index, request),
            HxfsOp::Fsync | HxfsOp::Checkpoint => self.dir_checkpoint_native(index, request),
            _ => self.write_dir_status(index, request, HxfsStatus::Unsupported),
        }
    }

    fn dir_info_native(&self, index: usize, request: HxfsRequest) {
        let Some(endpoint) = self.dirs[index].as_ref() else {
            return;
        };
        self.write_dir_response(
            index,
            request,
            HxfsStatus::Ok,
            endpoint.handle,
            endpoint.handle.object_id,
            0,
            &[],
        );
    }

    fn dir_list_native(&mut self, index: usize, request: HxfsRequest) {
        let Some(endpoint) = self.dirs[index].as_ref() else {
            return;
        };
        let mut out = [0u8; MAX_READ_BYTES];
        match self.fs.list_directory_entries(endpoint.handle, &mut out) {
            Ok(n) => self.write_dir_response(
                index,
                request,
                HxfsStatus::Ok,
                endpoint.handle,
                n as u64,
                response_flags::INLINE_PAYLOAD,
                &out[..n],
            ),
            Err(error) => self.write_dir_status(index, request, status_for_error(error)),
        }
    }

    fn dir_open_native(&mut self, index: usize, request: HxfsRequest, payload: &[u8]) {
        let Some(endpoint) = self.dirs[index].as_ref() else {
            return;
        };
        let Ok(name) = core::str::from_utf8(payload) else {
            self.write_dir_status(index, request, HxfsStatus::Invalid);
            return;
        };
        let follow_final = request.flags & request_flags::O_NOFOLLOW == 0;
        let dir_handle = endpoint.handle;
        if !follow_final {
            if let Ok(st) = self.fs.stat_child(dir_handle, name, false) {
                if st.object_type == huesos_hxfs::format::OBJECT_TYPE_SYMLINK {
                    self.write_dir_status(index, request, HxfsStatus::WrongType);
                    return;
                }
            }
        }
        match request.handle_kind {
            HxfsHandleKind::File => match self.fs.open_child_file(dir_handle, name) {
                Ok(file) => self.return_file_abi_to_dir(index, request, file),
                Err(error) => self.write_dir_status(index, request, status_for_error(error)),
            },
            HxfsHandleKind::Directory => match self.fs.open_child_dir(dir_handle, name) {
                Ok(dir) => self.return_dir_abi_to_dir(index, request, dir),
                Err(error) => self.write_dir_status(index, request, status_for_error(error)),
            },
            _ => self.write_dir_status(index, request, HxfsStatus::Invalid),
        }
    }

    fn dir_create_file_native(&mut self, index: usize, request: HxfsRequest, payload: &[u8]) {
        let Some((parent, read_only)) = self.dirs[index]
            .as_ref()
            .map(|endpoint| (endpoint.handle, endpoint.read_only))
        else {
            return;
        };
        if read_only {
            self.write_dir_status(index, request, HxfsStatus::AccessDenied);
            return;
        }
        let Ok(name) = core::str::from_utf8(payload) else {
            self.write_dir_status(index, request, HxfsStatus::Invalid);
            return;
        };
        match self.fs.create_file_child(parent, name) {
            Ok(file) => self.return_file_abi_to_dir(index, request, file),
            Err(error) => self.write_dir_status(index, request, status_for_error(error)),
        }
    }

    fn dir_mkdir_native(&mut self, index: usize, request: HxfsRequest, payload: &[u8]) {
        let Some((parent, read_only)) = self.dirs[index]
            .as_ref()
            .map(|endpoint| (endpoint.handle, endpoint.read_only))
        else {
            return;
        };
        if read_only {
            self.write_dir_status(index, request, HxfsStatus::AccessDenied);
            return;
        }
        let Ok(name) = core::str::from_utf8(payload) else {
            self.write_dir_status(index, request, HxfsStatus::Invalid);
            return;
        };
        match self.fs.mkdir_child(parent, name) {
            Ok(dir) => self.return_dir_abi_to_dir(index, request, dir),
            Err(error) => self.write_dir_status(index, request, status_for_error(error)),
        }
    }

    fn dir_rename_native(&mut self, index: usize, request: HxfsRequest, payload: &[u8]) {
        let Some((parent, read_only)) = self.dirs[index]
            .as_ref()
            .map(|endpoint| (endpoint.handle, endpoint.read_only))
        else {
            return;
        };
        if read_only {
            self.write_dir_status(index, request, HxfsStatus::AccessDenied);
            return;
        }
        let Some((from, to)) = split_two_strings(payload) else {
            self.write_dir_status(index, request, HxfsStatus::Invalid);
            return;
        };
        match self.fs.rename_child(parent, from, parent, to) {
            Ok(()) => self.write_dir_response(
                index,
                request,
                HxfsStatus::Ok,
                parent,
                0,
                response_flags::DIRTY,
                &[],
            ),
            Err(error) => self.write_dir_status(index, request, status_for_error(error)),
        }
    }

    fn dir_unlink_native(&mut self, index: usize, request: HxfsRequest, payload: &[u8]) {
        let Some((parent, read_only)) = self.dirs[index]
            .as_ref()
            .map(|endpoint| (endpoint.handle, endpoint.read_only))
        else {
            return;
        };
        if read_only {
            self.write_dir_status(index, request, HxfsStatus::AccessDenied);
            return;
        }
        let Ok(name) = core::str::from_utf8(payload) else {
            self.write_dir_status(index, request, HxfsStatus::Invalid);
            return;
        };
        match self.fs.unlink_child(parent, name) {
            Ok(()) => self.write_dir_response(
                index,
                request,
                HxfsStatus::Ok,
                parent,
                0,
                response_flags::DIRTY,
                &[],
            ),
            Err(error) => self.write_dir_status(index, request, status_for_error(error)),
        }
    }

    fn dir_symlink_native(&mut self, index: usize, request: HxfsRequest, payload: &[u8]) {
        let Some((parent, read_only)) = self.dirs[index]
            .as_ref()
            .map(|endpoint| (endpoint.handle, endpoint.read_only))
        else {
            return;
        };
        if read_only {
            self.write_dir_status(index, request, HxfsStatus::AccessDenied);
            return;
        }
        let Some((link_rel, target)) = split_two_strings(payload) else {
            self.write_dir_status(index, request, HxfsStatus::Invalid);
            return;
        };
        match self.fs.create_symlink_child(parent, link_rel, target) {
            Ok(obj_id) => self.write_dir_response(
                index,
                request,
                HxfsStatus::Ok,
                parent,
                obj_id,
                response_flags::DIRTY,
                &[],
            ),
            Err(error) => self.write_dir_status(index, request, status_for_error(error)),
        }
    }

    fn dir_stat_native(&mut self, index: usize, request: HxfsRequest, payload: &[u8]) {
        let Some(parent) = self.dirs[index].as_ref().map(|endpoint| endpoint.handle) else {
            return;
        };
        let Ok(rel_path) = core::str::from_utf8(payload) else {
            self.write_dir_status(index, request, HxfsStatus::Invalid);
            return;
        };
        let follow_final = request.flags & request_flags::O_NOFOLLOW == 0;
        match self.fs.stat_child(parent, rel_path, follow_final) {
            Ok(stat) => {
                let encoded = stat.encode();
                self.write_dir_response(
                    index,
                    request,
                    HxfsStatus::Ok,
                    parent,
                    stat.size,
                    response_flags::INLINE_PAYLOAD,
                    &encoded,
                );
            }
            Err(error) => self.write_dir_status(index, request, status_for_error(error)),
        }
    }

    fn dir_readlink_native(&mut self, index: usize, request: HxfsRequest, payload: &[u8]) {
        let Some(parent) = self.dirs[index].as_ref().map(|endpoint| endpoint.handle) else {
            return;
        };
        let Ok(rel_path) = core::str::from_utf8(payload) else {
            self.write_dir_status(index, request, HxfsStatus::Invalid);
            return;
        };
        let mut target_buf = [0u8; huesos_abi::hxfs::HXFS_MAX_PATH_BYTES];
        match self.fs.readlink_child(parent, rel_path, &mut target_buf) {
            Ok(n) => self.write_dir_response(
                index,
                request,
                HxfsStatus::Ok,
                parent,
                n as u64,
                response_flags::INLINE_PAYLOAD,
                &target_buf[..n],
            ),
            Err(error) => self.write_dir_status(index, request, status_for_error(error)),
        }
    }

    fn dir_setattr_native(&mut self, index: usize, request: HxfsRequest, payload: &[u8]) {
        let Some((parent, read_only)) = self.dirs[index]
            .as_ref()
            .map(|endpoint| (endpoint.handle, endpoint.read_only))
        else {
            return;
        };
        if read_only {
            self.write_dir_status(index, request, HxfsStatus::AccessDenied);
            return;
        }
        let Ok(rel_path) = core::str::from_utf8(payload) else {
            self.write_dir_status(index, request, HxfsStatus::Invalid);
            return;
        };
        let mode_opt = if request.arg0 != u64::MAX {
            Some(request.arg0 as u32)
        } else {
            None
        };
        let mtime_opt = if request.arg1 != u64::MAX {
            Some(request.arg1 as i64)
        } else {
            None
        };
        let follow_final = request.flags & request_flags::O_NOFOLLOW == 0;
        match self
            .fs
            .set_attr_child(parent, rel_path, mode_opt, mtime_opt, follow_final)
        {
            Ok(stat) => self.write_dir_response(
                index,
                request,
                HxfsStatus::Ok,
                parent,
                u64::from(stat.mode),
                response_flags::DIRTY,
                &[],
            ),
            Err(error) => self.write_dir_status(index, request, status_for_error(error)),
        }
    }

    fn dir_statfs_native(&self, index: usize, request: HxfsRequest) {
        let Some(parent) = self.dirs[index].as_ref().map(|endpoint| endpoint.handle) else {
            return;
        };
        let total_blocks = self.fs.store().total_blocks();
        let info = self.fs.stat_fs(total_blocks);
        let encoded = info.encode();
        self.write_dir_response(
            index,
            request,
            HxfsStatus::Ok,
            parent,
            info.avail_blocks,
            response_flags::INLINE_PAYLOAD,
            &encoded,
        );
    }

    fn dir_checkpoint_native(&mut self, index: usize, request: HxfsRequest) {
        let Some(parent) = self.dirs[index].as_ref().map(|endpoint| endpoint.handle) else {
            return;
        };
        match self.fs.publish_checkpoint() {
            Ok(sequence) => {
                self.write_dir_response(index, request, HxfsStatus::Ok, parent, sequence, 0, &[])
            }
            Err(error) => self.write_dir_status(index, request, status_for_error(error)),
        }
    }

    fn write_dir(&self, index: usize, bytes: &[u8]) {
        if let Some(endpoint) = self.dirs[index].as_ref() {
            let _ = endpoint.channel.write(bytes);
        }
    }
}

/// Wall-clock budget for the block-device handoff, in kernel 100 Hz
/// monotonic ticks.
///
/// Generous on purpose: the handoff waits on DriverManager probing
/// PCI, attaching the NVMe controller and identifying a namespace,
/// which is slow on a debug build under a loaded CI runner. The
/// budget exists to convert "hangs forever" into "reports why and
/// exits", not to police normal boot latency.
const MOUNT_HANDOFF_BUDGET_TICKS: u64 = 100 * 90;

fn receive_key_grant(
    request: huesos_abi::key_broker::GrantRequest,
    channel: Channel,
) -> Result<Option<libcanvas::system::VolumeKey>, ErrorCode> {
    let mut bytes = [0u8; huesos_abi::key_broker::GRANT_REPLY_BYTES];
    let length = channel.read_into_timeout(&mut bytes, MOUNT_HANDOFF_BUDGET_TICKS)?;
    let reply = huesos_abi::key_broker::GrantReply::decode(&bytes[..length])
        .ok_or(ErrorCode::InvalidArgs)?;
    clear_secret(&mut bytes);
    if reply.generation() != request.generation {
        return Err(ErrorCode::AccessDenied);
    }
    match reply.status() {
        huesos_abi::key_broker::GrantStatus::Granted => {
            let key = reply.key().ok_or(ErrorCode::Internal)?;
            Ok(Some(libcanvas::system::VolumeKey::from_broker_reply(*key)))
        }
        huesos_abi::key_broker::GrantStatus::NotFound => Ok(None),
        huesos_abi::key_broker::GrantStatus::StaleGeneration
        | huesos_abi::key_broker::GrantStatus::Denied => Err(ErrorCode::AccessDenied),
    }
}

fn clear_secret(secret: &mut [u8]) {
    for byte in secret {
        *byte = 0;
        let _ = core::hint::black_box(*byte);
    }
}

fn mount_from_bootstrap(bootstrap: &Channel) -> MountOutcome {
    let mut buf = [0u8; 64];
    let mut volume_key: Option<libcanvas::system::VolumeKey> = None;
    // Bound the handoff in WALL TIME. This loop is the one place the
    // service is allowed to block -- it has nothing to serve until
    // the volume arrives -- but "block until it arrives" and "block
    // forever" are different contracts. A peer that holds the
    // channel open and never sends the handle (a DriverManager that
    // died after connecting, an NVMe controller that never
    // enumerates) would otherwise park the service in yield_now()
    // for the life of the machine, with no message and no exit.
    //
    // A retry COUNT would be the wrong unit: this loop yields, so it
    // spins as fast as the scheduler allows and a fixed number of
    // iterations expires in milliseconds while the device is
    // legitimately still coming up. The deadline is armed lazily on
    // the first wait so slow toolchain startup is not charged
    // against it.
    let mut deadline: Option<u64> = None;
    loop {
        match bootstrap.read_optional_handle(&mut buf) {
            Ok((n, Some(handle)))
                if huesos_abi::key_broker::GrantRequest::decode(&buf[..n]).is_some() =>
            {
                let Some(request) = huesos_abi::key_broker::GrantRequest::decode(&buf[..n]) else {
                    drop(handle);
                    return MountOutcome::Failed;
                };
                match receive_key_grant(request, Channel::from_handle(handle)) {
                    Ok(key) => {
                        volume_key = key;
                        println!(
                            "[hxfs] accepted generation-bound key grant {} ({})",
                            request.generation,
                            if volume_key.is_some() {
                                "key"
                            } else {
                                "plain-only"
                            }
                        );
                    }
                    Err(error) => {
                        println!("[hxfs] key grant rejected: {}", error.as_str());
                        return MountOutcome::Failed;
                    }
                }
            }
            Ok((n, Some(handle))) if &buf[..n] == b"hxfs:block-device" => {
                let channel = Channel::from_handle(handle);
                let Ok(mut device) = libcanvas::block::BlockDevice::from_channel(channel) else {
                    return MountOutcome::Failed;
                };
                // Partitioned disks carry a protective MBR + GPT; a bare
                // volume is a superfloppy. Probe before the first filesystem
                // read so the journal replay below already works on the
                // partition's block range.
                let layout = probe_disk_layout(&mut device);
                let window = match layout {
                    DiskLayout::GptPartition(window) => {
                        println!(
                            "[hxfs] layout=gpt-partition first_lba={} blocks={}",
                            window.first_lba, window.blocks
                        );
                        Some(window)
                    }
                    DiskLayout::SuperFloppy => {
                        println!("[hxfs] layout=superfloppy");
                        None
                    }
                    DiskLayout::GptWithoutRoot => {
                        println!("[hxfs] GPT disk without a mountable GUID_HXFS_V7 root partition");
                        return MountOutcome::Unprovisioned;
                    }
                    DiskLayout::Unprovisioned => {
                        println!("[hxfs] bare volume without an HxFS superblock");
                        return MountOutcome::Unprovisioned;
                    }
                    DiskLayout::IoError => {
                        println!("[hxfs] disk layout probe read failed");
                        return MountOutcome::Failed;
                    }
                };
                let mut reader = BlockDeviceReader::new(device, window);
                match replay_journal(&mut reader) {
                    Ok(ReplayOutcome::Clean) => {}
                    Ok(ReplayOutcome::Replayed {
                        sequence_number,
                        records,
                        final_checkpoint_lba,
                    }) => {
                        println!(
                            "[hxfs] replayed journal seq={} records={} checkpoint_lba={}",
                            sequence_number, records, final_checkpoint_lba
                        );
                    }
                    Err(error) => {
                        println!("[hxfs] journal replay failed: {:?}", error);
                        return MountOutcome::Failed;
                    }
                }
                // HxFS v6 makes the checkpoint's versioned policy roots the
                // only encryption/compression policy source. Test features may
                // enable additional probes, but they cannot alter mount policy.
                let key = volume_key
                    .as_ref()
                    .map(libcanvas::system::VolumeKey::as_bytes);
                if key.is_none() {
                    println!("[hxfs] no volume key available; plain volumes only");
                }
                let mounted = FixedHxfsWriter::mount_from_disk(reader, key);
                match mounted {
                    Ok(fs) => return MountOutcome::Mounted(Box::new(fs)),
                    Err(huesos_hxfs::HxfsError::EncryptedVolumeKeyUnavailable) => {
                        // Distinguish "this machine has no TPM" from
                        // "the filesystem is broken". Only the former
                        // is actionable by the operator, and a
                        // generic mount error hides which one it is.
                        println!(
                            "[hxfs] mount refused: volume is encrypted but no key is available"
                        );
                        println!("[hxfs] hint: this build needs a TPM-sealed or bootloader key");
                        return MountOutcome::Failed;
                    }
                    Err(error) => {
                        println!("[hxfs] mount failed: {:?}", error);
                        return MountOutcome::Failed;
                    }
                }
            }
            Ok((_n, Some(handle))) => drop(handle),
            Ok((_n, None)) => {}
            Err(ErrorCode::ShouldWait) | Err(ErrorCode::TimedOut) => {
                // Only a wait can time out; a message of any kind
                // means the peer is alive, so the budget is not
                // consumed by a chatty-but-correct handoff.
                // A clock read that FAILS leaves the deadline
                // unchanged and the loop waits on: aborting a mount
                // because the clock syscall misbehaved would fail a
                // healthy volume for a reason unrelated to storage.
                if let Ok(now) = libcanvas::system::monotonic_ticks() {
                    match deadline {
                        Some(limit) if now >= limit => {
                            println!(
                                "[hxfs] no block device handed over within {} s; giving up",
                                MOUNT_HANDOFF_BUDGET_TICKS / 100
                            );
                            println!("[hxfs] hint: DriverManager never sent hxfs:block-device");
                            return MountOutcome::Failed;
                        }
                        Some(_) => {}
                        None => {
                            deadline = Some(now.saturating_add(MOUNT_HANDOFF_BUDGET_TICKS));
                        }
                    }
                }
                libcanvas::process::yield_now();
            }
            Err(_) => return MountOutcome::Failed,
        }
    }
}

fn strip_prefix<'a>(bytes: &'a [u8], prefix: &[u8]) -> Option<&'a [u8]> {
    if bytes.starts_with(prefix) {
        Some(&bytes[prefix.len()..])
    } else {
        None
    }
}

/// Stage B.4 + B.5: text-protocol O_DIRECT deny predicate.
///
/// `handle_client_request` replies `err:hxfs-unsupported` when it
/// matches; the boot self-check drives the same predicate so the
/// soak can assert the deny on target without a client channel.
fn is_odirect_deny(request: &[u8]) -> bool {
    strip_prefix(request, b"OPEN_FILE O_DIRECT ").is_some()
}

fn write_response_to_channel(
    channel: &Channel,
    request: HxfsRequest,
    meta: ResponseMeta,
    payload: &[u8],
) {
    let mut out = [0u8; MAX_NATIVE_REQUEST_BYTES];
    if let Some(total) = encode_response(request, meta, payload, &mut out) {
        let _ = channel.write(&out[..total]);
    }
}

fn error_meta(status: HxfsStatus) -> ResponseMeta {
    ResponseMeta {
        status,
        handle_kind: HxfsHandleKind::None,
        handle_id: 0,
        rights: 0,
        object_id: 0,
        value: 0,
        flags: 0,
    }
}

#[unsafe(no_mangle)]
pub extern "C" fn _start() -> ! {
    println!("[hxfs] service started");
    // A.6 live mount: the production mount path
    // (mount_with_policies) allocates a Vec to hold the
    // per-volume compression policy table, so the heap has
    // to be live before mount_from_bootstrap runs.
    //
    // Initialisation can only fail if the kernel entropy pool is
    // unavailable, which would leave the allocator's header
    // checksum keyed by a predictable cookie. Refuse to run rather
    // than serve a filesystem on an unhardened heap: every
    // allocation would return null immediately afterwards anyway.
    if !init_heap() {
        println!("[hxfs] fatal: heap init failed (no kernel entropy)");
        libcanvas::process::exit(-1);
    }
    let bootstrap = libcanvas::channel::bootstrap();
    let fs = match mount_from_bootstrap(&bootstrap) {
        MountOutcome::Mounted(fs) => fs,
        MountOutcome::Unprovisioned => {
            // Deterministic "no root volume" report: DriverManager turns
            // this into `storage:degraded` for init (the splash proceeds
            // immediately instead of waiting out its timeout), and an
            // installer run — or a manual format — can live-mount the
            // finished volume later without a reboot.
            let _ = bootstrap.write(b"service:hxfs:no-root");
            println!("[hxfs] service exiting: disk unprovisioned");
            libcanvas::process::exit(-1);
        }
        MountOutcome::Failed => {
            // Send the explicit unavailable marker, then exit so
            // DriverManager observes PeerClosed on the bootstrap
            // channel and stops polling for a service that will
            // never become ready. Without the exit the hxfs
            // process would spin in a yield-only loop holding the
            // bootstrap channel open, and any retry from a client
            // (e.g. terminal's open_service) would also spin on the
            // registry channel and spam the serial log.
            let _ = bootstrap.write(b"service:hxfs:unavailable");
            println!("[hxfs] service exiting: mount failed");
            libcanvas::process::exit(-1);
        }
    };
    // Stage B.5: boot self-check (synthetic-key build only). It
    // drives the O_DIRECT deny probe and reads the seeded file;
    // a corrupted encrypted extent is detected and reported as
    // `bad-gcm-tag-marked` while the service keeps serving.
    #[cfg(feature = "synthetic-key")]
    let mut fs = fs;
    #[cfg(feature = "synthetic-key")]
    run_boot_self_check(&mut fs);
    // The runtime (and the stack-resident MountedHxfs with its
    // fixed extent array) lives on the HEAP: at Stage E capacities
    // the writer is ~32 KiB and the 128 KiB user stack must stay
    // free for the crypto read/write frames (several 4 KiB scratch
    // buffers per frame on the mount call chain). The 256 KiB
    // userspace heap fits it comfortably.
    let mut runtime = Box::new(HxfsRuntime::new(fs));
    // Phase-4 gate: exercise the native BlobView operations over a
    // real channel pair, through the same dispatch a client uses.
    // Calling `put_blob`/`get_blob` directly would prove the storage
    // layer works and say nothing about the protocol path, which is
    // what the gate is about.
    #[cfg(feature = "hxblob")]
    run_blob_view_check(&mut runtime);
    // Announce readiness only once the self-checks are done. The
    // marker is a promise that the next request will be served:
    // announcing first and then spending seconds inside a boot check
    // makes the first client request time out against a service that
    // said it was ready, which is exactly what it means for a
    // readiness signal to be wrong.
    let _ = bootstrap.write(b"service:hxfs:ready");
    loop {
        runtime.poll(&bootstrap);
        runtime.stats_since = runtime.stats_since.wrapping_add(1);
        if runtime.stats_interval_ticks != 0 && runtime.stats_since >= runtime.stats_interval_ticks
        {
            runtime.stats_since = 0;
            let scrub = runtime.fs.scrub().map(|s| s.errors).unwrap_or(u64::MAX);
            println!(
                "[hxfs] periodic-stats bad_extents={} scrub_errors={}",
                runtime.fs.bad_extent_count(),
                scrub
            );
        }
        runtime.wait_until_active(&bootstrap, 5);
    }
}

/// Stage B.5 boot self-check (synthetic-key test wiring only).
///
/// 1. O_DIRECT text-protocol deny predicate:
///    prints `[hxfs] odirect-deny-ok`.
/// 2. A read of the seeded file through the normal mount API: a
///    clean volume prints `[hxfs] self-check ok (N bytes)`; a
///    volume whose encrypted extent was corrupted
///    (`--inject-bad-gcm-tag`) prints
///    `[hxfs] bad-gcm-tag-marked` and the service continues
///    serving.
/// 3. Phase-1 follow-up: the on-target WRITE path. Two probe files
///    are created, written, checkpointed, reopened and read back
///    byte-for-byte through the real mount: a compressible file
///    (`[hxfs] write-roundtrip-ok`) and an incompressible full
///    4 KiB block that exercises the two-slot extent path on an
///    encrypted volume (`[hxfs] multi-slot-write-ok`).
///
/// The AEAD IKM is the documented developer placeholder derived
/// from the volume's instance UUID (see `Hxfs::mount_with_keys`);
/// the Stage D TPM-backed KeyProvider replaces this entire path.
/// The seeded file is 3584 bytes (one extent), within the
/// service's fixed-capacity read API.
#[cfg(feature = "synthetic-key")]
fn run_boot_self_check(fs: &mut MountedHxfs) {
    if is_odirect_deny(b"OPEN_FILE O_DIRECT seed.bin") {
        println!("[hxfs] odirect-deny-ok");
    }
    let root = fs.root_directory();
    match fs.open_child_file(root, huesos_hxfs::synthetic_key::SEED_FILE_NAME) {
        Ok(file) => {
            let mut buf = [0u8; 4096];
            match fs.read_file(file, &mut buf) {
                Ok(n) => println!("[hxfs] self-check ok ({} bytes)", n),
                Err(HxfsError::Compression) => {
                    // The seeded extent's integrity check failed.
                    // On an encrypted volume the failure is the GCM
                    // tag (--inject-bad-gcm-tag); on a plain volume
                    // it is the compressed-payload CRC32C
                    // (--inject-bad-crc). The volume type
                    // discriminates the two; the extent was marked
                    // bad and the service keeps serving.
                    if fs.encryption().is_some() {
                        println!("[hxfs] bad-gcm-tag-marked");
                    } else {
                        println!("[hxfs] bad-checksum-marked");
                    }
                }
                Err(error) => println!("[hxfs] self-check failed: {:?}", error),
            }
        }
        Err(error) => println!("[hxfs] self-check: seed file absent ({:?})", error),
    }
    if fs.bad_extent_count() > 0 {
        println!("[hxfs] extent-bad-marked ({})", fs.bad_extent_count());
    }
    write_roundtrip_check(fs);
    // Stage F (Phase-2 A): Hxblob round-trip through the object
    // store on target. A small payload is stored by content hash
    // and read back byte-for-byte; this exercises put_blob /
    // get_blob (and the SHA-256 hashing) in the production service.
    {
        let payload = b"Hxblob on-target object store round-trip 0123456789\n".repeat(8);
        // Content-addressed: on a reused soak image the blob is
        // already stored (AlreadyExists) — verify by hash instead
        // of failing the probe.
        let hash = match fs.put_blob(&payload) {
            Ok(hash) => Some(hash),
            Err(HxfsError::AlreadyExists) => Some(fs.content_hash(&payload)),
            Err(error) => {
                println!("[hxfs] stage-f-blob: put failed ({:?})", error);
                None
            }
        };
        if let Some(hash) = hash {
            match fs.get_blob(&hash) {
                Ok(got) if got == payload => {
                    println!("[hxfs] stage-f-blob-ok");
                }
                Ok(_) => println!("[hxfs] stage-f-blob: mismatch"),
                Err(error) => println!("[hxfs] stage-f-blob: get failed ({:?})", error),
            }
        }
    }
    // Phase-2 packages: a package-sized blob round-trips through
    // put_blob / get_blob. A full 4096-byte single-block blob used
    // to fault on target (the userspace allocator reused a too-small
    // freed block for the read buffer and the chunked fill wrote
    // past it); the Scudo port serves it from a validated size
    // class, so 4096 bytes - the full single-block size - is the probe.
    {
        let mut payload = alloc::vec![0u8; 4096];
        let mut i = 0usize;
        while i < payload.len() {
            payload[i] = (i as u8).wrapping_mul(7).wrapping_add(3);
            i += 1;
        }
        // Same content-addressed reuse handling as the small-blob
        // probe above.
        let hash = match fs.put_blob(&payload) {
            Ok(hash) => Some(hash),
            Err(HxfsError::AlreadyExists) => Some(fs.content_hash(&payload)),
            Err(error) => {
                println!("[hxfs] stage-f-blob-big: put failed ({:?})", error);
                None
            }
        };
        if let Some(hash) = hash {
            match fs.get_blob(&hash) {
                Ok(full) => {
                    let mut match_ok = full.len() == payload.len();
                    if match_ok {
                        let mut k = 0usize;
                        while k < full.len() {
                            if full[k] != payload[k] {
                                match_ok = false;
                                break;
                            }
                            k += 1;
                        }
                    }
                    if match_ok {
                        println!("[hxfs] stage-f-blob-big-ok");
                    } else {
                        println!("[hxfs] stage-f-blob-big: mismatch");
                    }
                }
                Err(error) => println!("[hxfs] stage-f-blob-big: get failed ({:?})", error),
            }
        }
    }
    // Phase-2 packages (step 3): WAD content delivery from the
    // object store. The seed stored a WAD header blob and recorded
    // its hash in 'wad.hash'; we fetch the blob chunked and verify
    // the IWAD magic - proving package-style content is delivered
    // from Hxblob on target.
    {
        let root = fs.root_directory();
        if let Ok(file) = fs.open_child_file(root, "wad.hash") {
            let mut hash_text = [0u8; 128];
            match fs.read_file(file, &mut hash_text) {
                Ok(n) => {
                    let text = hash_text[..n]
                        .iter()
                        .take_while(|&&b| b != b'\n' && b != b' ')
                        .copied()
                        .collect::<alloc::vec::Vec<u8>>();
                    if let Some(hash) = hex_decode(&text) {
                        if hash.len() == 32 {
                            let mut hash_bytes = [0u8; 32];
                            hash_bytes.copy_from_slice(&hash);
                            match fs.get_blob(&hash_bytes) {
                                Ok(wad) => {
                                    let is_wad = wad.len() >= 4
                                        && wad[0] == b'I'
                                        && wad[1] == b'W'
                                        && wad[2] == b'A'
                                        && wad[3] == b'D';
                                    println!(
                                        "[hxfs] stage-f-wad: {} bytes magic={}",
                                        wad.len(),
                                        if is_wad { "IWAD" } else { "bad" }
                                    );
                                    if is_wad {
                                        println!("[hxfs] stage-f-wad-ok");
                                    }
                                }
                                Err(error) => {
                                    println!("[hxfs] stage-f-wad: get failed ({:?})", error)
                                }
                            }
                        }
                    }
                }
                Err(error) => println!("[hxfs] stage-f-wad: read hash failed ({:?})", error),
            }
        }
    }

    run_reliability_checks(fs);
}

#[cfg(feature = "synthetic-key")]
/// Exercise and report the mounted page cache.
///
/// The cache lives in `FixedHxfsWriter`, so "the service has a cache"
/// is only true if the service's own mount is the one being hit. This
/// reads one file twice and prints the counters; the soak harness
/// asserts on the marker, which is what turns the gate from "code
/// exists" into "code ran under load".
///
/// The file read here must be one this boot WROTE, never the seeded
/// `seed.bin`: the fault-injection soak modes deliberately corrupt
/// that seed, so its second read fails its integrity check, is never
/// served from cache, and the gate fails on a healthy cache. That is
/// a broken test, not a broken cache -- it is why this runs after the
/// write round-trip rather than before it.
fn run_page_cache_check(fs: &mut MountedHxfs) {
    let root = fs.root_directory();
    let Ok(file) = fs.open_child_file(root, "probe-compress.bin") else {
        println!("[hxfs] page-cache: probe file missing");
        return;
    };
    let mut buf = [0u8; 4096];
    // Two reads: the first populates, the second must hit.
    if let Err(error) = fs.read_file(file, &mut buf) {
        println!("[hxfs] page-cache: first read failed ({error:?})");
        return;
    }
    let (hits_before, _) = fs.page_cache_stats();
    if let Err(error) = fs.read_file(file, &mut buf) {
        println!("[hxfs] page-cache: repeat read failed ({error:?})");
        return;
    }
    let (hits_after, misses) = fs.page_cache_stats();
    println!(
        "[hxfs] page-cache slots={} hits={} misses={} repeat-read-hits={}",
        fs.page_cache_capacity(),
        hits_after,
        misses,
        hits_after.saturating_sub(hits_before)
    );
}

/// Stage C: live scrub, structural fsck and quota enforcement
/// probes, all through the production write/read paths.
#[cfg(feature = "synthetic-key")]
fn run_reliability_checks(fs: &mut MountedHxfs) {
    // Live scrub: re-validates every metadata tree block and reads
    // every data extent through the full verify path.
    match fs.scrub() {
        Ok(summary) => println!(
            "[hxfs] scrub complete ({} blocks, {} errors)",
            summary.metadata_blocks + summary.data_blocks,
            summary.errors
        ),
        Err(error) => println!("[hxfs] scrub failed: {:?}", error),
    }
    // Full tree scrub: every checkpoint root on disk, read back
    // through the decrypt-aware path. The live scrub above walks
    // objects; this one walks the trees that describe them, so a
    // corrupt policy or index root cannot hide behind healthy
    // objects.
    match fs.scrub_all() {
        Ok((blocks, errors)) => println!(
            "[hxfs] tree-scrub complete ({} blocks, {} errors)",
            blocks, errors
        ),
        Err(error) => println!("[hxfs] tree-scrub failed: {:?}", error),
    }
    // Structural fsck: persisted roots + object model.
    let fsck = fs.fsck();
    if fsck.errors == 0 {
        println!("[hxfs] fsck clean ({} checks)", fsck.checks);
    } else {
        println!("[hxfs] fsck findings ({} errors)", fsck.errors);
    }
    // Quota enforcement on the production write path: set the
    // volume limit to exactly one block above the current usage,
    // then attempt two 4 KiB writes. The first must pass, the
    // second must be rejected. Both the writer's volume check
    // (QuotaExceeded) and the allocator gate (NoSpace, which is
    // the user-visible "quota breach" error per the roadmap) prove
    // enforcement, so either is accepted.
    //
    //
    // The headroom is exactly one block. It used to be two, which
    // happened to work only because `committed_physical_bytes` then
    // reported the append high-water mark and so already counted a
    // block the probe had not written yet. Now that the figure
    // counts live extents (the quota-leak fix), two blocks of
    // headroom admit both writes and the probe never sees the
    // limit. Derive the headroom from the block size rather than
    // hardcoding it, so this cannot drift again.
    use huesos_hxfs::format::BLOCK_SIZE_U64;
    let base = fs.committed_physical_bytes();
    if fs.set_quota_limits(base + BLOCK_SIZE_U64, 0).is_err() {
        println!("[hxfs] quota-probe-failed (set_quota_limits)");
        return;
    }
    let root = fs.root_directory();
    // Reused soak images already contain probe-quota.bin: reopen
    // and overwrite it (see the Stage E probe for the same
    // idempotence pattern) instead of failing on AlreadyExists.
    // The existing extents are already counted in `base`, so the
    // one-block headroom logic is unchanged.
    match fs
        .create_file_child(root, "probe-quota.bin")
        .or_else(|_| fs.open_child_file(root, "probe-quota.bin"))
    {
        Ok(file) => {
            let mut chunk = [0u8; 4096];
            let line: &[u8] = b"HuesOS quota probe 0123456789\n";
            let mut pos = 0usize;
            while pos < chunk.len() {
                let n = (chunk.len() - pos).min(line.len());
                chunk[pos..pos + n].copy_from_slice(&line[..n]);
                pos += n;
            }
            // Append at the current EOF: on a reused soak image the
            // file already owns extents counted in `base`, so an
            // in-place overwrite would not consume the one-block
            // headroom and the second write would wrongly pass.
            // Fresh file: size == 0, identical to the original probe.
            let first = fs.write_file_at(file, file.size, &chunk);
            let second = fs.write_file_at(file, file.size + BLOCK_SIZE_U64, &chunk);
            if first.is_ok()
                && matches!(
                    second,
                    Err(HxfsError::QuotaExceeded) | Err(HxfsError::NoSpace)
                )
            {
                println!("[hxfs] quota-enforced-ok");
            } else {
                println!(
                    "[hxfs] quota-probe-failed (first={:?} second={:?})",
                    first, second
                );
            }
        }
        Err(error) => println!("[hxfs] quota-probe-failed (create {:?})", error),
    }
    // Lift the probe quota so later checks (Hxblob) are not capped
    // by the temporary 8 KiB limit.
    let _ = fs.set_quota_limits(0, 0);
    // Bridge check: verify per-Job quota record sync/readback works.
    if fs.set_job_quota(0xC0DE, 8192, 4).is_ok()
        && fs.job_quota_limits(0xC0DE) == Some((8192, 0, 4, 0))
    {
        fs.set_active_job(Some(0xC0DE));
        println!("[hxfs] job-quota-bridge-ok");
        fs.set_active_job(None);
    }
}

/// Phase-1 follow-up: prove the write pipeline on target.
///
/// The Stage B soak proved only the read side of the
/// encrypted+compressed I/O pipeline. This creates two probe
/// files, writes them through `FixedHxfsWriter` (the same code the
/// native request handlers call), publishes a checkpoint, reopens
/// them with fresh handles and reads them back byte-for-byte:
///
/// - `probe-compress.bin`: 2048 bytes of a repeated pattern, which
///   must take the compressed (single-slot) write path;
/// - `probe-random.bin`: a full 4 KiB pseudo-random block, which
///   is incompressible and must take the two-slot extent path
///   ([`huesos_hxfs::format::EXTENT_FLAG_MULTI_SLOT`]) on an
///   encrypted volume.
///
/// Both files fit the service's fixed capacities (16 objects /
/// 32 dir entries / 16 extents).
#[cfg(feature = "synthetic-key")]
fn write_roundtrip_check(fs: &mut MountedHxfs) {
    // Each phase runs in its own scope so the compiler can reuse
    // the stack slots: the crypto write/read frames already keep
    // several 4 KiB scratch buffers live on the same call chain as
    // mount_from_bootstrap, and holding all probe buffers at once
    // overflowed the 64 KiB stack (the stack is now 128 KiB, but
    // keeping the probe footprint small is still the right habit).
    const LINE: &[u8] = b"HuesOS on-target write roundtrip probe 0123456789\n";
    let root = fs.root_directory();
    // Phase A: compressible probe (512 bytes of a repeated line).
    {
        let mut compressible = [0u8; 512];
        let mut pos = 0usize;
        while pos < compressible.len() {
            let n = (compressible.len() - pos).min(LINE.len());
            compressible[pos..pos + n].copy_from_slice(&LINE[..n]);
            pos += n;
        }
        match fs
            .create_file_child(root, "probe-compress.bin")
            .or_else(|_| fs.open_child_file(root, "probe-compress.bin"))
        {
            Ok(file) => {
                if let Err(error) = fs.write_file_at(file, 0, &compressible) {
                    println!("[hxfs] write-roundtrip: write failed ({:?})", error);
                }
            }
            Err(error) => println!("[hxfs] write-roundtrip: create failed ({:?})", error),
        }
    }
    // Phase B: incompressible probe — a full 4 KiB pseudo-random
    // block (deterministic xorshift64; incompressibility, not
    // randomness, is what matters). It must take the two-slot
    // extent path on the encrypted volume.
    {
        let mut random = [0u8; 4096];
        let mut state = 0x9E37_79B9_7F4A_7C15u64;
        let mut pos = 0usize;
        while pos < random.len() {
            let mut x = state;
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            state = x;
            let bytes = x.to_le_bytes();
            let n = (random.len() - pos).min(8);
            random[pos..pos + n].copy_from_slice(&bytes[..n]);
            pos += n;
        }
        match fs
            .create_file_child(root, "probe-random.bin")
            .or_else(|_| fs.open_child_file(root, "probe-random.bin"))
        {
            Ok(file) => {
                if let Err(error) = fs.write_file_at(file, 0, &random) {
                    println!("[hxfs] multi-slot-write: write failed ({:?})", error);
                }
            }
            Err(error) => println!("[hxfs] multi-slot-write: create failed ({:?})", error),
        }
    }
    // Persist both writes, then reopen with fresh handles.
    match fs.publish_checkpoint() {
        Ok(_) => {}
        Err(error) => {
            println!("[hxfs] write-roundtrip: checkpoint failed ({:?})", error);
            return;
        }
    }
    // Phase C: read back the compressible probe.
    {
        let mut cbuf = [0u8; 512];
        let expected = {
            let mut buf = [0u8; 512];
            let mut pos = 0usize;
            while pos < buf.len() {
                let n = (buf.len() - pos).min(LINE.len());
                buf[pos..pos + n].copy_from_slice(&LINE[..n]);
                pos += n;
            }
            buf
        };
        match fs.open_child_file(root, "probe-compress.bin") {
            Ok(file) => match fs.read_file(file, &mut cbuf) {
                Ok(n) if n == 512 && cbuf[..n] == expected[..] => {
                    println!("[hxfs] write-roundtrip-ok");
                    // The cache gate needs a file that is known good
                    // on every soak mode; this one was just written
                    // and verified by this boot.
                    run_page_cache_check(fs);
                }
                Ok(n) => println!("[hxfs] write-roundtrip: mismatch (n={n}, expected 512)"),
                Err(error) => println!("[hxfs] write-roundtrip: read failed ({:?})", error),
            },
            Err(error) => println!("[hxfs] write-roundtrip: reopen failed ({:?})", error),
        }
    }
    // Phase D: read back the incompressible probe.
    {
        let mut rbuf = [0u8; 4096];
        let mut expected = [0u8; 4096];
        let mut state = 0x9E37_79B9_7F4A_7C15u64;
        let mut pos = 0usize;
        while pos < expected.len() {
            let mut x = state;
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            state = x;
            let bytes = x.to_le_bytes();
            let n = (expected.len() - pos).min(8);
            expected[pos..pos + n].copy_from_slice(&bytes[..n]);
            pos += n;
        }
        match fs.open_child_file(root, "probe-random.bin") {
            Ok(file) => match fs.read_file(file, &mut rbuf) {
                Ok(n) if n == 4096 && rbuf[..n] == expected[..] => {
                    println!("[hxfs] multi-slot-write-ok");
                }
                Ok(n) => println!("[hxfs] multi-slot-write: mismatch (n={n}, expected 4096)"),
                Err(error) => println!("[hxfs] multi-slot-write: read failed ({:?})", error),
            },
            Err(error) => println!("[hxfs] multi-slot-write: reopen failed ({:?})", error),
        }
    }
    // Phase E (Stage E): a 4 MiB file with a compressible pattern,
    // written and read back in 4 KiB chunks through the real mount
    // API. 1024 extents exercise the multi-block extent tree (11
    // leaves) on target; the 16 MiB host test covers a deeper tree.
    // The size is bounded by the service's writer, which is created
    // on the mount call stack (SERVICE_MAX_EXTENTS = 1024 -> ~64 KiB
    // of fixed arrays) and then moved into the heap-backed runtime;
    // a larger on-target file needs the O(n^2) extent sort replaced.
    {
        const BIG_CHUNKS: usize = 4096;
        const BIG_FILE: &str = "probe-big.bin";
        // Idempotent across soak reruns on a reused volume image:
        // a leftover probe-big.bin from a previous boot is reopened
        // and overwritten in place with the identical pattern (the
        // read-back below reopens by name either way), so a second
        // boot on the same image passes instead of dying here on
        // AlreadyExists.
        match fs
            .create_file_child(root, BIG_FILE)
            .or_else(|_| fs.open_child_file(root, BIG_FILE))
        {
            Ok(file) => {
                let mut chunk = [0u8; 4096];
                let line: &[u8] = b"HuesOS 16MiB Stage E probe 0123456789\n";
                let mut chunk_index = 0usize;
                while chunk_index < BIG_CHUNKS {
                    chunk[0..8].copy_from_slice(&chunk_index.to_le_bytes());
                    let mut pos = 8usize;
                    while pos < chunk.len() {
                        let n = (chunk.len() - pos).min(line.len());
                        chunk[pos..pos + n].copy_from_slice(&line[..n]);
                        pos += n;
                    }
                    if let Err(error) = fs.write_file_at(file, (chunk_index * 4096) as u64, &chunk)
                    {
                        println!("[hxfs] stage-e-write: write failed ({:?})", error);
                        break;
                    }
                    chunk_index += 1;
                }
                if chunk_index == BIG_CHUNKS {
                    // Reopen with a fresh handle and read back in
                    // chunks, verifying the first 8 bytes of each.
                    if let Ok(file) = fs.open_child_file(root, BIG_FILE) {
                        let mut rbuf = [0u8; 4096];
                        let mut ok = true;
                        let mut index = 0usize;
                        while index < BIG_CHUNKS {
                            match fs.read_file_at(file, (index * 4096) as u64, &mut rbuf) {
                                Ok(_) => {
                                    let expect = index.to_le_bytes();
                                    if rbuf[..8] != expect[..] {
                                        println!(
                                            "[hxfs] stage-e-write: chunk {index} got {:?} want {:?}",
                                            &rbuf[..8],
                                            expect
                                        );
                                        ok = false;
                                        break;
                                    }
                                }
                                _ => {
                                    ok = false;
                                    break;
                                }
                            }
                            index += 1;
                        }
                        if ok {
                            println!("[hxfs] stage-e-16mib-ok");
                        } else {
                            println!("[hxfs] stage-e-write: verify failed at {index}");
                        }
                    } else {
                        println!("[hxfs] stage-e-write: reopen failed");
                    }
                }
            }
            Err(error) => println!("[hxfs] stage-e-write: create failed ({:?})", error),
        }
    }
    // Stage E (Production polish, soak inject=4): stress phase.
    // Sustained NVMe/page-cache churn without growing the extent
    // array: each cycle reads the 16 MiB probe file end-to-end
    // (verify pattern) and rewrites a small file. A single failure
    // fails the phase.
    {
        const STRESS_CYCLES: usize = 3;
        const STRESS_FILE: &str = "probe-big.bin";
        const TOUCH_FILE: &str = "probe-touch.bin";
        let mut ok = true;
        let mut cycle = 0usize;
        while cycle < STRESS_CYCLES {
            // 1) Full read of the 16 MiB file (chunked).
            match fs.open_child_file(root, STRESS_FILE) {
                Ok(file) => {
                    let mut rbuf = [0u8; 4096];
                    let mut probe = 0usize;
                    while probe < 4096 {
                        if let Err(error) = fs.read_file_at(file, (probe * 4096) as u64, &mut rbuf)
                        {
                            println!("[hxfs] stress: read failed at {} ({:?})", probe, error);
                            ok = false;
                            break;
                        }
                        if rbuf[..8] != probe.to_le_bytes()[..] {
                            println!("[hxfs] stress: verify failed at {}", probe);
                            ok = false;
                            break;
                        }
                        probe += 1;
                    }
                }
                Err(error) => {
                    println!("[hxfs] stress: open failed ({:?})", error);
                    ok = false;
                }
            }
            // 2) Rewrite a small file (1 block) to churn the write path.
            if ok {
                match fs.open_child_file(root, TOUCH_FILE) {
                    Ok(file) => {
                        let mut chunk = [0u8; 4096];
                        chunk[0..8].copy_from_slice(&cycle.to_le_bytes());
                        if let Err(error) = fs.write_file_at(file, 0, &chunk) {
                            println!("[hxfs] stress: touch write failed ({:?})", error);
                            ok = false;
                        }
                    }
                    Err(_) => {
                        // First cycle: create it.
                        if let Ok(file) = fs.create_file_child(root, TOUCH_FILE) {
                            let mut chunk = [0u8; 4096];
                            chunk[0..8].copy_from_slice(&cycle.to_le_bytes());
                            if let Err(error) = fs.write_file_at(file, 0, &chunk) {
                                println!("[hxfs] stress: touch create write failed ({:?})", error);
                                ok = false;
                            }
                        } else {
                            println!("[hxfs] stress: touch create failed");
                            ok = false;
                        }
                    }
                }
            }
            if !ok {
                break;
            }
            cycle += 1;
        }
        if ok {
            println!(
                "[hxfs] stress-ok ({} cycles x 16MiB read + touch)",
                STRESS_CYCLES
            );
        } else {
            println!("[hxfs] stress-failed at cycle {}", cycle);
        }
    }
}
// Stage F (Phase-2 A): Hxblob object-store commands over the text
// protocol. PUT_BLOB <hex> stores the decoded bytes and replies
// with the hex content hash; GET_BLOB <hex-hash> replies with the
// hex payload; LIST_BLOBS replies with the hex hashes, one per
// line. The blob API is host-tested; these commands make it usable
// from userspace (and from the soak harness).
#[cfg(feature = "synthetic-key")]
fn hex_value(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

#[cfg(feature = "synthetic-key")]
fn hex_decode(input: &[u8]) -> Option<alloc::vec::Vec<u8>> {
    if !input.len().is_multiple_of(2) {
        return None;
    }
    let mut out = alloc::vec::Vec::with_capacity(input.len() / 2);
    let mut index = 0usize;
    while index < input.len() {
        let hi = hex_value(input[index])?;
        let lo = hex_value(input[index + 1])?;
        out.push((hi << 4) | lo);
        index += 2;
    }
    Some(out)
}

#[cfg(feature = "synthetic-key")]
fn hex_encode(bytes: &[u8]) -> alloc::string::String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = alloc::string::String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        out.push(HEX[(byte >> 4) as usize] as char);
        out.push(HEX[(byte & 0x0f) as usize] as char);
    }
    out
}

impl HxfsRuntime {
    /// Stage F (Phase-2 A): handle one Hxblob text command.
    #[cfg(feature = "synthetic-key")]
    fn handle_blob_command(&mut self, index: usize, request: &[u8]) -> bool {
        if let Some(rest) = strip_prefix(request, b"PUT_BLOB ") {
            let Some(data) = hex_decode(rest) else {
                self.write_client(index, b"err:bad-hex");
                return true;
            };
            match self.fs.put_blob(&data) {
                Ok(hash) => {
                    let reply = hex_encode(&hash);
                    println!("[hxfs] blob-put hash={}", reply);
                    self.write_client(index, reply.as_bytes());
                }
                Err(e) => {
                    println!("[hxfs] blob-put failed: {:?}", e);
                    self.write_client(index, b"err:blob-put");
                }
            }
            return true;
        }
        if let Some(rest) = strip_prefix(request, b"GET_BLOB ") {
            let Some(hash) = hex_decode(rest) else {
                self.write_client(index, b"err:bad-hex");
                return true;
            };
            if hash.len() != 32 {
                self.write_client(index, b"err:bad-hash");
                return true;
            }
            let mut hash_bytes = [0u8; 32];
            hash_bytes.copy_from_slice(&hash);
            match self.fs.get_blob(&hash_bytes) {
                Ok(data) => {
                    let reply = hex_encode(&data);
                    println!("[hxfs] blob-get bytes={}", data.len());
                    self.write_client(index, reply.as_bytes());
                }
                Err(e) => {
                    println!("[hxfs] blob-get failed: {:?}", e);
                    self.write_client(index, b"err:not-found");
                }
            }
            return true;
        }
        if let Some(rest) = strip_prefix(request, b"GET_BLOB_CHUNK ") {
            // GET_BLOB_CHUNK <hash-hex> <offset-dec>: returns a hex
            // chunk of up to 2048 payload bytes starting at offset,
            // or an empty reply past the end. Enables streaming
            // large blobs (ELF/WAD) through the text protocol.
            let mut parts = rest.splitn(2, |&b| b == b' ');
            let Some(hash_hex) = parts.next() else {
                self.write_client(index, b"err:bad-args");
                return true;
            };
            let Some(offset_str) = parts.next() else {
                self.write_client(index, b"err:bad-args");
                return true;
            };
            let Some(hash) = hex_decode(hash_hex) else {
                self.write_client(index, b"err:bad-hex");
                return true;
            };
            if hash.len() != 32 {
                self.write_client(index, b"err:bad-hash");
                return true;
            }
            let Ok(offset_text) = core::str::from_utf8(offset_str) else {
                self.write_client(index, b"err:bad-offset");
                return true;
            };
            let Ok(offset) = offset_text.parse::<usize>() else {
                self.write_client(index, b"err:bad-offset");
                return true;
            };
            let mut hash_bytes = [0u8; 32];
            hash_bytes.copy_from_slice(&hash);
            match self.fs.get_blob(&hash_bytes) {
                Ok(data) => {
                    const CHUNK: usize = 2048;
                    let start = offset.min(data.len());
                    let end = (start + CHUNK).min(data.len());
                    let reply = hex_encode(&data[start..end]);
                    println!(
                        "[hxfs] blob-get-chunk offset={} bytes={}",
                        start,
                        end - start
                    );
                    self.write_client(index, reply.as_bytes());
                }
                Err(e) => {
                    println!("[hxfs] blob-get-chunk failed: {:?}", e);
                    self.write_client(index, b"err:not-found");
                }
            }
            return true;
        }
        if request == b"LIST_BLOBS" {
            let mut reply = alloc::string::String::new();
            for hash in self.fs.list_blobs() {
                reply.push_str(&hex_encode(&hash));
                reply.push('\n');
            }
            self.write_client(index, reply.as_bytes());
            return true;
        }
        // Stage F.2: text-protocol refcount controls. BLOB_OPEN takes
        // one reference (resurrecting a released blob), BLOB_CLOSE
        // releases one; a close that would run the count below zero
        // is refused with err:refcount-zero so the precise
        // HxfsError::RefcountZero is visible end-to-end.
        if let Some(rest) = strip_prefix(request, b"BLOB_OPEN ") {
            let Some(hash) = hash_from_text_command(rest) else {
                self.write_client(index, b"err:bad-hash");
                return true;
            };
            match self.fs.acquire_blob_ref(&hash) {
                Ok(count) => {
                    println!("[hxfs] blob-open refcount={}", count);
                    self.write_client(index, b"open-ok");
                }
                Err(e) => {
                    println!("[hxfs] blob-open failed: {:?}", e);
                    self.write_client(index, b"err:not-found");
                }
            }
            return true;
        }
        if let Some(rest) = strip_prefix(request, b"BLOB_CLOSE ") {
            let Some(hash) = hash_from_text_command(rest) else {
                self.write_client(index, b"err:bad-hash");
                return true;
            };
            match self.fs.release_blob_ref(&hash) {
                Ok(count) => {
                    println!("[hxfs] blob-close refcount={}", count);
                    self.write_client(index, b"close-ok");
                }
                Err(HxfsError::RefcountZero) => {
                    println!("[hxfs] blob-close refused: refcount already zero");
                    self.write_client(index, b"err:refcount-zero");
                }
                Err(e) => {
                    println!("[hxfs] blob-close failed: {:?}", e);
                    self.write_client(index, b"err:not-found");
                }
            }
            return true;
        }
        // Stage F.3: run one GC pass over the blob store and report
        // it. The pass commits its own checkpoint, so the reclaimed
        // state is durable by the time the reply is written.
        if request == b"BLOB_GC" {
            match self.fs.gc_blobs() {
                Ok(report) => {
                    println!(
                        "[hxfs] gc considered={} reclaimed={} skipped={} freed={}B",
                        report.considered, report.reclaimed, report.skipped, report.freed_bytes
                    );
                    self.write_client(index, b"gc-ok");
                }
                Err(e) => {
                    println!("[hxfs] gc failed: {:?}", e);
                    self.write_client(index, b"err:gc");
                }
            }
            return true;
        }
        false
    }
}

/// Decode a 32-byte hash from a text-protocol blob command argument.
#[cfg(feature = "synthetic-key")]
fn hash_from_text_command(rest: &[u8]) -> Option<[u8; 32]> {
    let hash = hex_decode(rest)?;
    if hash.len() != 32 {
        return None;
    }
    let mut hash_bytes = [0u8; 32];
    hash_bytes.copy_from_slice(&hash);
    Some(hash_bytes)
}

#[panic_handler]
fn panic(info: &PanicInfo) -> ! {
    use core::fmt::Write;
    // Full panic info (message + source location) to the debug
    // console: the soak harness needs to see WHY the service died,
    // not just that it did.
    let _ = writeln!(libcanvas::debug::DebugWriter, "[hxfs] PANIC: {info:?}");
    // Allocator diagnostics: on an OOM panic this shows how much the
    // heap was actually holding, and a non-zero corruption count
    // points at a bad free rather than genuine exhaustion.
    if let Some(stats) = HEAP.stats() {
        let _ = writeln!(
            libcanvas::debug::DebugWriter,
            "[hxfs] heap: live={} allocs={} frees={} oom={} corruption={}",
            stats.live_bytes,
            stats.allocations,
            stats.deallocations,
            stats.oom_failures,
            stats.corruption_failures
        );
    } else {
        let _ = writeln!(libcanvas::debug::DebugWriter, "[hxfs] heap: uninitialised");
    }
    libcanvas::process::exit(-1);
}

/// Decode a raw 32-byte content hash from a request payload.
#[cfg(feature = "hxblob")]
fn blob_hash_from_payload(payload: &[u8]) -> Option<[u8; 32]> {
    if payload.len() != 32 {
        return None;
    }
    let mut hash = [0u8; 32];
    hash.copy_from_slice(payload);
    Some(hash)
}

/// Stable handle id for a blob view.
///
/// Blobs have no object id a client should depend on (the backing
/// file can be reallocated), so the id is derived from the content
/// hash: stable for the same content, distinct across blobs.
#[cfg(feature = "hxblob")]
fn blob_handle_id(hash: &[u8; 32]) -> u64 {
    let mut id = [0u8; 8];
    id.copy_from_slice(&hash[..8]);
    u64::from_le_bytes(id)
}

/// On-target check of the native BlobView protocol path.
///
/// Drives CreateBlob -> BlobView -> GetInfo/ReadAt over a real
/// channel pair, plus the two refusals that matter: a write on an
/// immutable object, and an open of a hash that is not stored.
#[cfg(feature = "hxblob")]
fn run_blob_view_check(runtime: &mut HxfsRuntime) {
    let Ok((client, server)) = Channel::pair() else {
        println!("[hxfs] blob-view: no channel");
        return;
    };
    runtime.attach_client(server);
    let payload = b"HuesOS native BlobView object path 0123456789abcdef".repeat(4);

    // 1. CreateBlob over the wire.
    if send_native(
        &client,
        HxfsOp::CreateBlob,
        HxfsHandleKind::None,
        0,
        0,
        &payload,
    )
    .is_err()
    {
        println!("[hxfs] blob-view: create send failed");
        return;
    }
    runtime.poll_client(0);
    let Some((status, kind, rights, size, view)) = recv_native_handle(&client) else {
        println!("[hxfs] blob-view: no create response");
        return;
    };
    if status != HxfsStatus::Ok || kind != HxfsHandleKind::BlobView {
        println!(
            "[hxfs] blob-view: create status {:?} kind {:?}",
            status, kind
        );
        return;
    }
    // An immutable object must never be handed out writable.
    if rights & hxfs_rights::WRITE != 0 {
        println!("[hxfs] blob-view: handle carried WRITE rights");
        return;
    }
    if size != payload.len() as u64 {
        println!("[hxfs] blob-view: size {} != {}", size, payload.len());
        return;
    }
    let Some(view) = view else {
        println!("[hxfs] blob-view: create returned no handle");
        return;
    };
    let view = Channel::from_handle(view);

    // 2. GetInfo returns the content hash.
    if send_native(&view, HxfsOp::GetInfo, HxfsHandleKind::BlobView, 0, 0, &[]).is_err() {
        println!("[hxfs] blob-view: info send failed");
        return;
    }
    runtime.poll_blob(0);
    let mut hash = [0u8; 32];
    match recv_native_payload(&view, &mut hash) {
        Some((HxfsStatus::Ok, 32)) => {}
        other => {
            println!("[hxfs] blob-view: info {:?}", other);
            return;
        }
    }

    // 3. ReadAt returns the stored bytes.
    if send_native(
        &view,
        HxfsOp::ReadAt,
        HxfsHandleKind::BlobView,
        0,
        payload.len() as u64,
        &[],
    )
    .is_err()
    {
        println!("[hxfs] blob-view: read send failed");
        return;
    }
    runtime.poll_blob(0);
    let mut read_back = [0u8; 256];
    let Some((HxfsStatus::Ok, n)) = recv_native_payload(&view, &mut read_back) else {
        println!("[hxfs] blob-view: read failed");
        return;
    };
    if n != payload.len() || read_back[..n] != payload[..] {
        println!("[hxfs] blob-view: read mismatch ({} bytes)", n);
        return;
    }

    // 4. A write through a BlobView must be refused by kind.
    if send_native(&view, HxfsOp::WriteAt, HxfsHandleKind::BlobView, 0, 0, b"x").is_err() {
        println!("[hxfs] blob-view: write send failed");
        return;
    }
    runtime.poll_blob(0);
    let mut sink = [0u8; 8];
    match recv_native_payload(&view, &mut sink) {
        Some((HxfsStatus::WrongType, _)) => {}
        other => {
            println!("[hxfs] blob-view: write was not refused ({:?})", other);
            return;
        }
    }

    // 5. Opening an unknown hash reports NotFound, not a stale view.
    let absent = [0xEEu8; 32];
    if send_native(
        &client,
        HxfsOp::OpenBlob,
        HxfsHandleKind::BlobView,
        0,
        0,
        &absent,
    )
    .is_err()
    {
        println!("[hxfs] blob-view: open send failed");
        return;
    }
    runtime.poll_client(0);
    let mut sink = [0u8; 8];
    match recv_native_payload(&client, &mut sink) {
        Some((HxfsStatus::NotFound, _)) => {}
        other => {
            println!("[hxfs] blob-view: absent blob gave {:?}", other);
            return;
        }
    }

    println!("[hxfs] blob-view-native-ok bytes={}", payload.len());

    // Release everything the check occupied. Both tables are small
    // fixed arrays, and a boot self-check that keeps a client slot and
    // a blob endpoint for the life of the process is a self-check that
    // shrinks the service it is validating. The blob endpoints matter
    // most: the first real client's view lands in a later slot, and a
    // stale endpoint in an earlier one is polled forever against a
    // peer that will never speak again.
    runtime.release_self_check_state();
}

/// Encode and send one native request.
#[cfg(feature = "hxblob")]
fn send_native(
    channel: &Channel,
    op: HxfsOp,
    kind: HxfsHandleKind,
    arg0: u64,
    arg1: u64,
    payload: &[u8],
) -> Result<(), ErrorCode> {
    let request = HxfsRequest {
        version: huesos_abi::hxfs::HXFS_PROTOCOL_VERSION,
        reserved0: 0,
        op,
        flags: if payload.is_empty() {
            0
        } else {
            request_flags::INLINE_PAYLOAD
        },
        request_id: 7,
        handle_id: 0,
        handle_kind: kind,
        rights: hxfs_rights::ALL,
        arg0,
        arg1,
        payload_len: payload.len() as u32,
        reserved1: 0,
    };
    let mut frame = [0u8; POLL_BUF_BYTES];
    let header = request.encode();
    frame[..header.len()].copy_from_slice(&header);
    frame[header.len()..header.len() + payload.len()].copy_from_slice(payload);
    channel.write(&frame[..header.len() + payload.len()])
}

/// Receive a response that carries a transferred handle.
#[cfg(feature = "hxblob")]
#[allow(clippy::type_complexity)]
fn recv_native_handle(
    channel: &Channel,
) -> Option<(HxfsStatus, HxfsHandleKind, u64, u64, Option<Handle>)> {
    let mut buf = [0u8; 128];
    let (n, handle) = channel.read_optional_handle(&mut buf).ok()?;
    let response = huesos_abi::hxfs::HxfsResponse::decode(
        &buf[..n.min(huesos_abi::hxfs::HXFS_RESPONSE_BYTES)],
    )?;
    Some((
        response.status,
        response.handle_kind,
        response.rights,
        response.value,
        handle,
    ))
}

/// Receive a response and copy its inline payload into `out`.
#[cfg(feature = "hxblob")]
fn recv_native_payload(channel: &Channel, out: &mut [u8]) -> Option<(HxfsStatus, usize)> {
    let mut buf = [0u8; POLL_BUF_BYTES];
    let n = channel.read_into(&mut buf).ok()?;
    if n < huesos_abi::hxfs::HXFS_RESPONSE_BYTES {
        return None;
    }
    let response =
        huesos_abi::hxfs::HxfsResponse::decode(&buf[..huesos_abi::hxfs::HXFS_RESPONSE_BYTES])?;
    let payload_len = (response.payload_len as usize).min(out.len());
    out[..payload_len].copy_from_slice(
        &buf[huesos_abi::hxfs::HXFS_RESPONSE_BYTES
            ..huesos_abi::hxfs::HXFS_RESPONSE_BYTES + payload_len],
    );
    Some((response.status, payload_len))
}
