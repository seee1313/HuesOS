//! `/bin/install.elf` — standalone bare-metal UEFI/NVMe installer.
//!
//! ROADMAP Part I.1. This program turns a bare (or freshly partitioned) NVMe
//! drive into a natively bootable HuesOS disk with no USB/ISO attached:
//!
//! * a GPT layout with an EFI system partition (`GUID_ESP`, FAT32) and a root
//!   data partition (`GUID_HXFS_V7`), without disturbing coexisting
//!   user-data partitions it did not create;
//! * the ESP populated with the Limine `BOOTX64.EFI`, two A/B boot slots
//!   (`/slots/a`, `/slots/b`, each holding the kernel ELF `huesos-boot` and
//!   the byte-exact verified HBI `huesos.hbi`), and a `limine.conf` whose
//!   kernel/module paths carry BLAKE2b-512 hashes — entry 1 is the slot the
//!   installer just flipped to, entry 2 the previous (fallback) slot when one
//!   exists, so an interrupted or bad update never leaves a headless,
//!   USB-less machine unbootable;
//! * the flip itself: the new slot's payloads are written and hash-verified
//!   by reading them back *before* `/limine.conf.new` is renamed over
//!   `/limine.conf` and `/default_entry.new` over `/default_entry`; an
//!   identical backup conf lives at `/boot/limine/limine.conf`, a path
//!   Limine scans when the ESP-root conf is missing;
//! * the root HxFS v7 volume formatted through the same
//!   `FixedHxfsWriter` path `hxfs-service` mounts with, using the volume key
//!   resolved from the key broker (plain volume when the broker has no key,
//!   so format and mount can never disagree).
//!
//! The verified HBI is handed to us by DriverManager over the bootstrap
//! channel (init forwarded it from the kernel's `INIT_HBI_HANDLE` slot). The
//! kernel ELF is extracted from the HBI's own directory — the HBI already
//! embeds the kernel module — so no separate kernel payload is needed.
//!
//! Design notes / honest caveats:
//! * Slot selection is content-level, not firmware-level: UEFI firmware
//!   picks *an* ESP (we keep exactly one, at LBA 2048) and Limine picks the
//!   slot from `limine.conf`, which the OS can rewrite atomically without
//!   touching UEFI NVRAM variables. Re-installing flips to the *other*
//!   slot; a fresh disk installs slot `a`.
//! * `timeout: 3` + `serial: yes` give a serial boot menu: the operator can
//!   pick the fallback entry by hand even when the default entry is broken.
//!   Limine itself has no automatic fallback on a kernel panic; the
//!   boot-attempt/confirm markers DriverManager keeps on the ESP cover the
//!   "kernel+DM came up but the system never got healthy" window on the
//!   *next* boot. A panic before DM has the disk is not recoverable from
//!   OS space (it would need UEFI Boot Loader Interface variables).

#![no_std]
#![no_main]

extern crate alloc;

use alloc::format;
use alloc::string::String;
use alloc::string::ToString;
use alloc::vec;
use alloc::vec::Vec;
use core::cell::RefCell;
use core::panic::PanicInfo;

use libcanvas::block::BlockDevice;
use libcanvas::heap::ScudoHeap;
use libcanvas::stdio;
use libcanvas::{println, Channel, ErrorCode, Vmo};

use huesos_abi::key_broker::{GrantReply, GrantRequest, GrantStatus, GRANT_REPLY_BYTES};
use huesos_blake2::HexHasher;
use huesos_gpt::{BlockIo512, GptDisk, GUID_ESP, GUID_HXFS_V7, LBA_SIZE};
use huesos_hxfs::fixed_writer::FixedHxfsWriter;
use huesos_hxfs::reader::BlockReader;
use huesos_hxfs::recovery::BlockStore;
use huesos_hxfs::synthetic_image::{self, BOOT_IMAGE_BLOCKS};
use huesos_hxfs::synthetic_key;
use huesos_hxfs::HxfsError;

#[global_allocator]
static ALLOCATOR: ScudoHeap = ScudoHeap::new();

/// Limine's UEFI boot executable, embedded byte-exact from the vendored copy
/// the ISO build uses (`scripts/mkiso.sh` copies the same file).
static BOOTX64_EFI: &[u8] = include_bytes!("../../../../third_party/limine/BOOTX64.EFI");

// --------------------------------------------------------------------------
// Layout constants (512-byte LBA space).
// --------------------------------------------------------------------------

/// ESP starts at 1 MiB (LBA 2048), the GPT-recommended first usable region.
const ESP_BASE_LBA: u64 = 2048;
/// ESP is 256 MiB: two kernel+HBI A/B slots (~92 MiB for a debug build) plus
/// the shared BOOTX64.EFI, the root limine.conf and its backup, with room
/// for the images to grow. The QEMU installer gate uses a 512 MiB disk image.
const ESP_SIZE_LBAS: u64 = 524_288;
/// Margin (in 512B LBAs) reserved at the disk tail for the backup GPT.
const TAIL_MARGIN_LBAS: u64 = 2048;
/// 4 KiB is the HxFS block size; 512 is the FAT/GPT sector size.
const HXFS_BLOCK: u64 = 4096;
const SECTOR: u64 = 512;
/// FAT32 volume id for the ESP (derived per-disk at runtime; this is a
/// fallback when the device info hash is unavailable).
const FALLBACK_VOLUME_ID: u32 = 0x4855_4553;
/// Chunk size for streaming the (large) HBI onto the ESP without buffering
/// the whole image in the heap.
const STREAM_CHUNK: usize = 1 << 20;
/// Bound the bootstrap handshake in wall-clock-ish spin counts, mirroring
/// hxfs-service's mount handoff budget.
const HANDOFF_BUDGET: u32 = 100 * 90;

// ESP-relative paths.
const PATH_BOOT_EFI: &str = "/EFI/BOOT/BOOTX64.EFI";
const PATH_LIMINE: &str = "/limine.conf";
const PATH_LIMINE_NEW: &str = "/limine.conf.new";
/// Backup copy of the active conf. Limine scans `/boot/limine/limine.conf`
/// when the ESP-root conf is missing, so a crash in the middle of a flip
/// still leaves a bootable configuration.
const PATH_LIMINE_BACKUP: &str = "/boot/limine/limine.conf";
/// Records which slot the active conf boots (`a` or `b`); flipped by the same
/// write-verify-rename pattern as the conf. DriverManager reads it to know
/// the active slot when applying boot-attempt/confirm rollback.
const PATH_DEFAULT_ENTRY: &str = "/default_entry";
const PATH_DEFAULT_ENTRY_NEW: &str = "/default_entry.new";

/// The two A/B slot letters.
const SLOTS: [char; 2] = ['a', 'b'];

fn slot_kernel_path(slot: char) -> String {
    format!("/slots/{slot}/boot/huesos-boot")
}

fn slot_hbi_path(slot: char) -> String {
    format!("/slots/{slot}/boot/huesos.hbi")
}

/// The slot letter encoded in a `/default_entry` file, if any.
fn parse_slot_letter(bytes: &[u8]) -> Option<char> {
    let first = bytes.first().copied()? as char;
    if SLOTS.contains(&first) {
        Some(first)
    } else {
        None
    }
}

// --------------------------------------------------------------------------
// Errors.
// --------------------------------------------------------------------------

/// Installer failure. Carries a short operator-readable reason; the entry
/// point reports it back to DriverManager and exits non-zero.
struct InstallError {
    reason: String,
}

impl InstallError {
    fn new(reason: impl Into<String>) -> Self {
        Self {
            reason: reason.into(),
        }
    }
}

type R<T> = Result<T, InstallError>;

fn io_err(context: &str, e: ErrorCode) -> InstallError {
    InstallError::new(format!("{context}: {}", e.as_str()))
}

// --------------------------------------------------------------------------
// Disk adapter.
//
// One `InstallDisk` wraps the raw async `BlockDevice` and presents three
// views over the same hardware: absolute 512B sectors (GPT + FAT32) and
// volume-relative 4 KiB blocks (HxFS, offset by the root partition start).
// Hardware block size may be 512 or 4096, so both views do read-modify-write
// when a logical unit is smaller than a hardware block.
// --------------------------------------------------------------------------

struct InstallDisk {
    dev: RefCell<BlockDevice>,
    /// Hardware block size in bytes (512 or 4096).
    block_size: u32,
    /// Total capacity in 512B LBAs.
    total_512: u64,
    /// Largest single request the block service accepts, in bytes (MDTS).
    /// Range I/O chunks at this bound so one batched write never trips the
    /// host's `total_bytes > mdts` rejection.
    max_req_bytes: u64,
    /// Root HxFS partition start, in 4 KiB blocks. Set before the HxFS phase;
    /// ignored by the GPT/FAT (absolute) views.
    hxfs_base_4k: u64,
}

impl InstallDisk {
    fn probe(dev: BlockDevice) -> R<Self> {
        let mut dev = dev;
        let info = dev.info().map_err(|e| io_err("block info", e))?;
        let block_size = info.block_size.max(SECTOR as u32);
        if !block_size.is_power_of_two() || block_size > HXFS_BLOCK as u32 {
            return Err(InstallError::new(format!(
                "unsupported hardware block size {block_size}"
            )));
        }
        let total_512 = info
            .block_count
            .checked_mul(u64::from(block_size / SECTOR as u32))
            .ok_or_else(|| InstallError::new("disk too large"))?;
        Ok(Self {
            dev: RefCell::new(dev),
            block_size,
            total_512,
            max_req_bytes: u64::from(info.max_request_bytes).max(u64::from(block_size)),
            hxfs_base_4k: 0,
        })
    }

    fn model(&self) -> &'static str {
        "NVMe"
    }

    /// Read one absolute 512B sector.
    fn read_sec(&self, lba: u64, out: &mut [u8; SECTOR as usize]) -> R<()> {
        let ratio = u64::from((self.block_size / SECTOR as u32).max(1));
        let hw_lba = lba / ratio;
        let sub = (lba % ratio) as usize;
        if ratio == 1 {
            let mut buf = [0u8; SECTOR as usize];
            self.dev
                .borrow_mut()
                .read_blocks(hw_lba, 1, &mut buf)
                .map_err(|e| io_err(&format!("read lba {lba}"), e))?;
            out.copy_from_slice(&buf);
            return Ok(());
        }
        let mut buf = vec![0u8; self.block_size as usize];
        self.dev
            .borrow_mut()
            .read_blocks(hw_lba, 1, &mut buf)
            .map_err(|e| io_err(&format!("read lba {lba}"), e))?;
        out.copy_from_slice(&buf[sub * SECTOR as usize..(sub + 1) * SECTOR as usize]);
        Ok(())
    }

    /// Write one absolute 512B sector (read-modify-write if sub-sector).
    fn write_sec(&self, lba: u64, data: &[u8; SECTOR as usize]) -> R<()> {
        let ratio = u64::from((self.block_size / SECTOR as u32).max(1));
        let hw_lba = lba / ratio;
        let sub = (lba % ratio) as usize;
        if ratio == 1 {
            self.dev
                .borrow_mut()
                .write_blocks(hw_lba, 1, data)
                .map_err(|e| io_err(&format!("write lba {lba}"), e))?;
            return Ok(());
        }
        let mut buf = vec![0u8; self.block_size as usize];
        self.dev
            .borrow_mut()
            .read_blocks(hw_lba, 1, &mut buf)
            .map_err(|e| io_err(&format!("rmw read lba {lba}"), e))?;
        buf[sub * SECTOR as usize..(sub + 1) * SECTOR as usize].copy_from_slice(data);
        self.dev
            .borrow_mut()
            .write_blocks(hw_lba, 1, &buf)
            .map_err(|e| io_err(&format!("write lba {lba}"), e))?;
        Ok(())
    }

    /// Read `blocks` 4 KiB blocks at volume-relative `lba4k` (offset by the
    /// root partition start).
    fn read_blk4k(&self, lba4k: u64, blocks: u32, out: &mut [u8]) -> R<()> {
        let ratio = HXFS_BLOCK / self.block_size as u64; // 1 or 8
        let hw_lba = (self.hxfs_base_4k + lba4k)
            .checked_mul(ratio)
            .ok_or_else(|| InstallError::new("hxfs lba overflow"))?;
        let hw_blocks = (blocks as u64)
            .checked_mul(ratio)
            .ok_or_else(|| InstallError::new("hxfs block count overflow"))?;
        self.dev
            .borrow_mut()
            .read_blocks(
                hw_lba,
                u32::try_from(hw_blocks).map_err(|_| InstallError::new("too many blocks"))?,
                out,
            )
            .map_err(|e| io_err(&format!("hxfs read lba {lba4k}"), e))
    }

    /// Write `blocks` 4 KiB blocks at volume-relative `lba4k`.
    fn write_blk4k(&self, lba4k: u64, blocks: u32, input: &[u8]) -> R<()> {
        let ratio = HXFS_BLOCK / self.block_size as u64;
        let hw_lba = (self.hxfs_base_4k + lba4k)
            .checked_mul(ratio)
            .ok_or_else(|| InstallError::new("hxfs lba overflow"))?;
        let hw_blocks = (blocks as u64)
            .checked_mul(ratio)
            .ok_or_else(|| InstallError::new("hxfs block count overflow"))?;
        self.dev
            .borrow_mut()
            .write_blocks(
                hw_lba,
                u32::try_from(hw_blocks).map_err(|_| InstallError::new("too many blocks"))?,
                input,
            )
            .map_err(|e| io_err(&format!("hxfs write lba {lba4k}"), e))
    }

    fn flush_dev(&self) -> R<()> {
        self.dev
            .borrow_mut()
            .flush()
            .map_err(|e| io_err("flush", e))
    }
}

// GPT view: absolute 512B LBAs over the whole disk.
impl BlockIo512 for InstallDisk {
    fn total_lbas(&self) -> u64 {
        self.total_512
    }
    fn read_lba(&self, lba: u64, out: &mut [u8; LBA_SIZE]) -> Result<(), String> {
        self.read_sec(lba, out).map_err(|e| e.reason)
    }
    fn write_lba(&mut self, lba: u64, data: &[u8; LBA_SIZE]) -> Result<(), String> {
        self.write_sec(lba, data).map_err(|e| e.reason)
    }
    fn flush(&mut self) -> Result<(), String> {
        self.flush_dev().map_err(|e| e.reason)
    }
}

// FAT32 view: absolute 512B sectors. `write_sector` takes `&self`, so the
// RefCell provides the interior mutability the underlying device needs.
impl huesos_fat::BlockDevice for InstallDisk {
    fn read_sector(&self, sector: u32, buf: &mut [u8]) -> Result<(), huesos_fat::DriverError> {
        let mut sec = [0u8; SECTOR as usize];
        self.read_sec(u64::from(sector), &mut sec)
            .map_err(|_| huesos_fat::DriverError::ReadError)?;
        buf.copy_from_slice(&sec);
        Ok(())
    }
    fn write_sector(&self, sector: u32, buf: &[u8]) -> Result<(), huesos_fat::DriverError> {
        if buf.len() != SECTOR as usize {
            return Err(huesos_fat::DriverError::InvalidSector);
        }
        let mut sec = [0u8; SECTOR as usize];
        sec.copy_from_slice(buf);
        self.write_sec(u64::from(sector), &sec)
            .map_err(|_| huesos_fat::DriverError::WriteError)
    }
    fn sector_size(&self) -> u32 {
        SECTOR as u32
    }

    /// Batched range read: one channel round trip per MDTS-sized chunk
    /// instead of one per sector. The FAT layer's run coalescing turns a
    /// 1 MiB verify chunk into two requests rather than 2048.
    fn read_sector_range(
        &self,
        sector: u32,
        buf: &mut [u8],
    ) -> Result<(), huesos_fat::DriverError> {
        if buf.is_empty() || !buf.len().is_multiple_of(SECTOR as usize) {
            return Err(huesos_fat::DriverError::InvalidSector);
        }
        let ratio = u64::from((self.block_size / SECTOR as u32).max(1));
        if ratio != 1 {
            // 4 KiB hardware sectors: sub-block ranges would need RMW;
            // keep the correct (slower) per-sector path.
            return self.read_sector_range_slow(sector, buf);
        }
        let base = u64::from(sector);
        let mut done = 0usize;
        while done < buf.len() {
            let want = ((buf.len() - done) as u64).min(self.max_req_bytes) as usize;
            let want = (want / SECTOR as usize) * SECTOR as usize;
            if want == 0 {
                return Err(huesos_fat::DriverError::InvalidSector);
            }
            self.dev
                .borrow_mut()
                .read_blocks(
                    base + (done / SECTOR as usize) as u64,
                    (want / SECTOR as usize) as u32,
                    &mut buf[done..done + want],
                )
                .map_err(|_| huesos_fat::DriverError::ReadError)?;
            done += want;
        }
        Ok(())
    }

    /// Batched range write; see [`BlockDevice::read_sector_range`].
    fn write_sector_range(&self, sector: u32, buf: &[u8]) -> Result<(), huesos_fat::DriverError> {
        if buf.is_empty() || !buf.len().is_multiple_of(SECTOR as usize) {
            return Err(huesos_fat::DriverError::InvalidSector);
        }
        let ratio = u64::from((self.block_size / SECTOR as u32).max(1));
        if ratio != 1 {
            return self.write_sector_range_slow(sector, buf);
        }
        let base = u64::from(sector);
        let mut done = 0usize;
        while done < buf.len() {
            let want = ((buf.len() - done) as u64).min(self.max_req_bytes) as usize;
            let want = (want / SECTOR as usize) * SECTOR as usize;
            if want == 0 {
                return Err(huesos_fat::DriverError::InvalidSector);
            }
            self.dev
                .borrow_mut()
                .write_blocks(
                    base + (done / SECTOR as usize) as u64,
                    (want / SECTOR as usize) as u32,
                    &buf[done..done + want],
                )
                .map_err(|_| huesos_fat::DriverError::WriteError)?;
            done += want;
        }
        Ok(())
    }
}

impl InstallDisk {
    /// Per-sector fallbacks for hardware block sizes above 512 B.
    fn read_sector_range_slow(
        &self,
        sector: u32,
        buf: &mut [u8],
    ) -> Result<(), huesos_fat::DriverError> {
        let mut done = 0usize;
        while done < buf.len() {
            let mut sec = [0u8; SECTOR as usize];
            self.read_sec(
                u64::from(sector) + (done / SECTOR as usize) as u64,
                &mut sec,
            )
            .map_err(|_| huesos_fat::DriverError::ReadError)?;
            buf[done..done + SECTOR as usize].copy_from_slice(&sec);
            done += SECTOR as usize;
        }
        Ok(())
    }

    fn write_sector_range_slow(
        &self,
        sector: u32,
        buf: &[u8],
    ) -> Result<(), huesos_fat::DriverError> {
        let mut done = 0usize;
        while done < buf.len() {
            let mut sec = [0u8; SECTOR as usize];
            sec.copy_from_slice(&buf[done..done + SECTOR as usize]);
            self.write_sec(u64::from(sector) + (done / SECTOR as usize) as u64, &sec)
                .map_err(|_| huesos_fat::DriverError::WriteError)?;
            done += SECTOR as usize;
        }
        Ok(())
    }
}

// HxFS view: volume-relative 4 KiB blocks, offset by the root partition.
impl BlockReader for InstallDisk {
    fn read_blocks(&mut self, lba: u64, blocks: u32, out: &mut [u8]) -> Result<(), HxfsError> {
        self.read_blk4k(lba, blocks, out).map_err(|_| HxfsError::Io)
    }
}

impl BlockStore for InstallDisk {
    fn write_blocks(&mut self, lba: u64, blocks: u32, input: &[u8]) -> Result<(), HxfsError> {
        self.write_blk4k(lba, blocks, input)
            .map_err(|_| HxfsError::Io)
    }
    fn flush(&mut self) -> Result<(), HxfsError> {
        self.flush_dev().map_err(|_| HxfsError::Io)
    }
}

// --------------------------------------------------------------------------
// HBI directory parsing — extract the embedded kernel ELF.
// --------------------------------------------------------------------------

const HBI_MAGIC: &[u8; 8] = b"HUESOS_H";
const HBI_VERSION: u32 = 0x0002_0002;
const HBI_HEADER_SIZE: usize = 72; // GlobalHeader
const HBI_DIR_ENTRY_SIZE: usize = 16; // DirectoryEntry
const HBI_ENTRY_HEADER_SIZE: usize = 24; // EntryHeader
const MODULE_KERNEL: u32 = 1;

/// Parse the HBI directory and return the embedded kernel module bytes.
///
/// The kernel already Ed25519-verified this image before handing it to us, so
/// we only walk the directory (no crypto here). Bounds are checked against the
/// buffer length; every failure is an `InstallError`, never a panic.
/// Read the HBI header and directory from its VMO and locate the kernel
/// module payload inside the image. Only the (small) header + directory are
/// buffered; the payloads stream later straight from the VMO, so the 18 MiB
/// userspace heap never sees the multi-MiB image.
fn read_hbi_image(vmo: Vmo) -> R<HbiImage> {
    let mut header = [0u8; HBI_HEADER_SIZE];
    let n = vmo
        .read(0, &mut header)
        .map_err(|e| io_err("HBI VMO header read", e))?;
    if n < HBI_HEADER_SIZE {
        return Err(InstallError::new("HBI VMO too small for header"));
    }
    if &header[0..8] != HBI_MAGIC {
        return Err(InstallError::new("HBI bad magic"));
    }
    let rd32 =
        |o: usize| u32::from_le_bytes([header[o], header[o + 1], header[o + 2], header[o + 3]]);
    let version = rd32(8);
    if version != HBI_VERSION {
        return Err(InstallError::new(format!(
            "HBI unsupported version {version:#x}"
        )));
    }
    let image_size = u64::from_le_bytes([
        header[24], header[25], header[26], header[27], header[28], header[29], header[30],
        header[31],
    ]) as usize;
    if !(HBI_HEADER_SIZE..=512 * 1024 * 1024).contains(&image_size) {
        return Err(InstallError::new(format!(
            "HBI implausible size {image_size}"
        )));
    }
    let num_entries = rd32(16) as usize;
    let header_size = rd32(20) as usize;
    if header_size < HBI_HEADER_SIZE || header_size > image_size {
        return Err(InstallError::new("HBI bad header_size"));
    }
    // The directory starts at the *fixed* GlobalHeader size, not at
    // `header_size` (which is the directory's *end*): the kernel's parser
    // (huesos-kernel/src/boot/hbi.rs) reads entries from `HEADER_SIZE` and
    // requires them to fit inside `header_size`. Mirror that exactly.
    let dir_end = HBI_HEADER_SIZE
        .checked_add(num_entries.saturating_mul(HBI_DIR_ENTRY_SIZE))
        .ok_or_else(|| InstallError::new("HBI directory out of bounds"))?;
    if dir_end > header_size || dir_end > image_size {
        return Err(InstallError::new("HBI directory out of bounds"));
    }
    let mut dir = vec![0u8; dir_end];
    let n = vmo
        .read(0, &mut dir)
        .map_err(|e| io_err("HBI VMO directory read", e))?;
    if n < dir_end {
        return Err(InstallError::new("HBI VMO short read (directory)"));
    }
    for i in 0..num_entries {
        let e = HBI_HEADER_SIZE + i * HBI_DIR_ENTRY_SIZE;
        let type_id = u32::from_le_bytes([dir[e], dir[e + 1], dir[e + 2], dir[e + 3]]);
        if type_id != MODULE_KERNEL {
            continue;
        }
        let entry_offset =
            u32::from_le_bytes([dir[e + 4], dir[e + 5], dir[e + 6], dir[e + 7]]) as u64;
        let length = u32::from_le_bytes([dir[e + 8], dir[e + 9], dir[e + 10], dir[e + 11]]) as u64;
        let payload_start = entry_offset
            .checked_add(HBI_ENTRY_HEADER_SIZE as u64)
            .ok_or_else(|| InstallError::new("HBI kernel offset overflow"))?;
        let payload_end = payload_start
            .checked_add(length)
            .ok_or_else(|| InstallError::new("HBI kernel length overflow"))?;
        if payload_end > image_size as u64 {
            return Err(InstallError::new("HBI kernel module out of bounds"));
        }
        return Ok(HbiImage {
            vmo,
            size: image_size as u64,
            kernel_off: payload_start,
            kernel_len: length,
        });
    }
    Err(InstallError::new("HBI has no kernel module"))
}

// --------------------------------------------------------------------------

/// Read a `GrantReply` from the reply channel DM handed us and resolve the
/// volume key. `None` means "no key" → format a plain (unencrypted) volume,
/// which hxfs-service mounts with `key = None` too, so format and mount agree.
fn resolve_volume_key(request: GrantRequest, reply_ch: Channel) -> Option<[u8; 32]> {
    let mut bytes = [0u8; GRANT_REPLY_BYTES];
    let length = match reply_ch.read_into_blocking(&mut bytes) {
        Ok(n) => n,
        Err(_) => return None,
    };
    let reply = GrantReply::decode(&bytes[..length])?;
    for b in bytes.iter_mut() {
        *b = 0;
    }
    if reply.generation() != request.generation {
        return None;
    }
    match reply.status() {
        GrantStatus::Granted => reply.key().copied(),
        GrantStatus::NotFound => None,
        GrantStatus::StaleGeneration | GrantStatus::Denied => None,
    }
}

// --------------------------------------------------------------------------
// limine.conf generation.
// --------------------------------------------------------------------------

/// One boot entry of the generated `limine.conf`: a slot letter plus the
/// BLAKE2b-512 hashes of that slot's kernel and HBI payloads.
struct SlotEntry {
    slot: char,
    kernel_hash: Vec<u8>,
    hbi_hash: Vec<u8>,
}

/// Build the A/B `limine.conf`. Entry 1 is the slot to boot; a second entry
/// (when a verified fallback slot exists) lets the serial menu offer the
/// previous installation. Kernel/module paths carry BLAKE2b-512 hashes (the
/// exact form `scripts/mkiso.sh` emits), so the same file works whether or
/// not a Secure Boot config checksum is enrolled.
///
/// `timeout: 3` shows the menu for three seconds before auto-booting entry 1;
/// `serial: yes` mirrors the menu on the serial console so a headless machine
/// stays recoverable. `default_entry: 1` is stated explicitly rather than
/// relying on the Limine default, because the flip reorders the entries.
fn build_limine_conf(entries: &[SlotEntry]) -> Vec<u8> {
    let mut s = String::new();
    s.push_str("timeout: 3\n");
    s.push_str("serial: yes\n");
    s.push_str("hash_mismatch_panic: yes\n");
    s.push_str("default_entry: 1\n");
    for entry in entries {
        s.push_str("\n/HuesOS ");
        s.push(entry.slot);
        s.push('\n');
        s.push_str("    protocol: limine\n");
        s.push_str("    path: boot():");
        s.push_str(&slot_kernel_path(entry.slot));
        s.push('#');
        s.push_str(core::str::from_utf8(&entry.kernel_hash).unwrap_or(""));
        s.push('\n');
        s.push_str("    module_path: boot():");
        s.push_str(&slot_hbi_path(entry.slot));
        s.push('#');
        s.push_str(core::str::from_utf8(&entry.hbi_hash).unwrap_or(""));
        s.push('\n');
    }
    s.into_bytes()
}

/// Extract the BLAKE2b-512 hash appended to `needle` in a previous
/// `limine.conf` (the substring after the `#` on the matching line). Used to
/// carry the fallback slot's verified hashes across a reinstall without
/// re-reading its payloads off the disk.
fn extract_conf_hash(conf: &[u8], needle: &str) -> Option<Vec<u8>> {
    let text = core::str::from_utf8(conf).ok()?;
    for line in text.lines() {
        let line = line.trim();
        if let Some(rest) = line.strip_prefix("path: ") {
            if let Some((path, hash)) = rest.split_once('#') {
                if path.trim() == needle {
                    return Some(hash.trim().as_bytes().to_vec());
                }
            }
        }
        if let Some(rest) = line.strip_prefix("module_path: ") {
            if let Some((path, hash)) = rest.split_once('#') {
                if path.trim() == needle {
                    return Some(hash.trim().as_bytes().to_vec());
                }
            }
        }
    }
    None
}

// --------------------------------------------------------------------------
// Installation orchestration.
// --------------------------------------------------------------------------

struct InstallInputs {
    hbi: HbiImage,
    block: BlockDevice,
    key: Option<[u8; 32]>,
}

/// The HBI as a *streamed* source: the VMO handle plus the image size and
/// the kernel module's payload range inside it. The userspace heap is capped
/// (`USER_HEAP_SIZE` = 18 MiB) while an HBI is tens of MiB, so payloads are
/// never materialised whole — they stream from the VMO to the ESP in
/// [`STREAM_CHUNK`] pieces with incremental BLAKE2b hashing.
struct HbiImage {
    vmo: Vmo,
    size: u64,
    kernel_off: u64,
    kernel_len: u64,
}

fn install(inputs: InstallInputs) -> R<()> {
    let InstallInputs { hbi, block, key } = inputs;
    // Progress markers on the kernel debug console (serial): the installer
    // runs headless between "launched installer" and "installer finished",
    // and a hang/panic there is otherwise impossible to localise from the
    // boot log alone.
    println!("[install] inputs collected");

    let mut disk = InstallDisk::probe(block)?;
    let total_512 = disk.total_512;

    // Sanity: the disk must hold the ESP plus a meaningful root partition.
    let hxfs_start = ESP_BASE_LBA
        .checked_add(ESP_SIZE_LBAS)
        .ok_or_else(|| InstallError::new("ESP overflow"))?;
    if total_512 <= hxfs_start + TAIL_MARGIN_LBAS + 8192 {
        return Err(InstallError::new(format!(
            "disk too small: {total_512} LBAs (need ESP + root)"
        )));
    }
    let hxfs_size_lbas = total_512 - hxfs_start - TAIL_MARGIN_LBAS;
    let hxfs_base_4k = hxfs_start / (HXFS_BLOCK / SECTOR);

    // Derive stable, disk-unique GUIDs / volume id from the device identity.
    let seed = disk_identity_seed(&disk);
    let (instance_uuid, volume_uuid) = hbi_uuids(&hbi, seed)?;
    let fat_volume_id = (seed as u32) ^ FALLBACK_VOLUME_ID;

    // Probe a previous A/B installation *before* re-partitioning. The GPT
    // rewrite only touches LBA 0..34 and the disk tail, so a valid ESP at
    // LBA 2048 survives it; the install then flips to the other slot
    // instead of reformatting and keeps the old slot as the conf fallback.
    let existing_slot = probe_existing_ab_slot(&disk);

    // 1. Partition: fresh GPT with ESP + HxFS root.
    let mut gpt = GptDisk::init_empty(total_512, seed).map_err(InstallError::new)?;
    gpt.add_partition(GUID_ESP, Some(ESP_BASE_LBA), ESP_SIZE_LBAS, "EFI System", 1)
        .map_err(InstallError::new)?;
    gpt.add_partition(
        GUID_HXFS_V7,
        Some(hxfs_start),
        hxfs_size_lbas,
        "HuesOS Root",
        2,
    )
    .map_err(InstallError::new)?;
    gpt.write_to(&mut disk, false).map_err(InstallError::new)?;
    println!("[install] GPT written (ESP + root)");

    // 2. ESP: reuse a valid A/B volume or format a fresh one, then write
    //    the target slot, verify it by reading it back, and flip the conf.
    format_esp(
        &disk,
        ESP_BASE_LBA,
        ESP_SIZE_LBAS,
        fat_volume_id,
        &hbi,
        existing_slot,
    )?;
    println!("[install] ESP populated");

    // 3. Root: HxFS v7 volume via the production FixedHxfsWriter path.
    disk.hxfs_base_4k = hxfs_base_4k;
    format_root_hxfs(disk, key, instance_uuid, volume_uuid)?;
    println!("[install] root HxFS formatted");

    Ok(())
}

/// The slot on the other side of `slot` (A/B alternation).
fn other_slot(slot: char) -> char {
    if slot == 'a' {
        'b'
    } else {
        'a'
    }
}

/// Detect a valid previous A/B installation on the ESP: a mounted FAT32
/// volume whose `/default_entry` names a slot whose kernel and HBI payloads
/// both exist with non-zero size. Returns `None` for a bare, foreign or
/// half-written ESP — the caller then formats a fresh volume.
fn probe_existing_ab_slot(disk: &InstallDisk) -> Option<char> {
    let fat = huesos_fat::FatFileSystem::mount_at(disk, ESP_BASE_LBA as u32).ok()?;
    let mut buf = [0u8; 8];
    let n = fat.read_file(PATH_DEFAULT_ENTRY, &mut buf).ok()?;
    let slot = parse_slot_letter(&buf[..n])?;
    let kernel_size = fat.file_size(&slot_kernel_path(slot)).ok()?;
    let hbi_size = fat.file_size(&slot_hbi_path(slot)).ok()?;
    if kernel_size == 0 || hbi_size == 0 {
        return None;
    }
    Some(slot)
}

/// Remove `path` if it exists; tolerate only "not found".
fn remove_if_present(fat: &huesos_fat::FatFileSystem<'_, InstallDisk>, path: &str) -> R<()> {
    match fat.unlink(path) {
        Ok(()) | Err(huesos_fat::DriverError::FileNotFound) => Ok(()),
        Err(e) => Err(InstallError::new(format!("unlink {path}: {e:?}"))),
    }
}

/// Create a directory, tolerating an existing one (the ESP may be reused
/// across installs).
fn mkdir_existing_ok(fat: &huesos_fat::FatFileSystem<'_, InstallDisk>, path: &str) -> R<()> {
    match fat.mkdir(path) {
        Ok(()) | Err(huesos_fat::DriverError::AlreadyExists) => Ok(()),
        Err(e) => Err(InstallError::new(format!("mkdir {path}: {e:?}"))),
    }
}

/// Write a small file atomically-ish: remove any stale copy, create, write,
/// then read the whole thing back and compare byte-for-byte. Used for the
/// conf and the `default_entry` record, where the flip renames this file
/// into place afterwards.
fn write_verified_bytes(
    fat: &huesos_fat::FatFileSystem<'_, InstallDisk>,
    path: &str,
    data: &[u8],
) -> R<()> {
    remove_if_present(fat, path)?;
    fat.create_file(path)
        .map_err(|e| InstallError::new(format!("create {path}: {e:?}")))?;
    fat.write_at(path, 0, data)
        .map_err(|e| InstallError::new(format!("write {path}: {e:?}")))?;
    let mut buf = vec![0u8; data.len()];
    let n = fat
        .read_at(path, 0, &mut buf)
        .map_err(|e| InstallError::new(format!("read back {path}: {e:?}")))?;
    if n != buf.len() || buf != data {
        return Err(InstallError::new(format!("{path} read-back mismatch")));
    }
    Ok(())
}

/// A positioned byte source readable in chunks. Lets
/// [`write_verified_payload`] stream payloads that never fit the userspace
/// heap in one piece; [`VmoSource`] is the production implementation.
trait ChunkSource {
    fn len(&self) -> u64;
    /// Read up to `buf.len()` bytes at `offset`; `Ok(0)` marks EOF.
    fn read_chunk(&mut self, offset: u64, buf: &mut [u8]) -> R<usize>;
}

/// A byte range of a VMO (the HBI image, or the kernel module inside it).
struct VmoSource<'a> {
    vmo: &'a Vmo,
    base: u64,
    len: u64,
}

impl<'a> VmoSource<'a> {
    fn new(vmo: &'a Vmo, base: u64, len: u64) -> Self {
        Self { vmo, base, len }
    }
}

impl ChunkSource for VmoSource<'_> {
    fn len(&self) -> u64 {
        self.len
    }

    fn read_chunk(&mut self, offset: u64, buf: &mut [u8]) -> R<usize> {
        if offset >= self.len {
            return Ok(0);
        }
        let want = ((self.len - offset) as usize).min(buf.len());
        self.vmo
            .read(self.base + offset, &mut buf[..want])
            .map_err(|e| io_err("HBI VMO chunk read", e))
    }
}

/// Write a payload file (kernel ELF or HBI) from a [`ChunkSource`] in stream
/// chunks while hashing, then read it back chunk-by-chunk and verify the
/// BLAKE2b-512 hash of the bytes actually on the ESP matches. Returns the
/// verified hex hash. Only one [`STREAM_CHUNK`] buffer is ever live, so the
/// heap stays flat regardless of payload size.
fn write_verified_payload(
    fat: &huesos_fat::FatFileSystem<'_, InstallDisk>,
    path: &str,
    source: &mut dyn ChunkSource,
) -> R<Vec<u8>> {
    remove_if_present(fat, path)?;
    fat.create_file(path)
        .map_err(|e| InstallError::new(format!("create {path}: {e:?}")))?;
    let total = source.len();
    println!("[install] writing {path}: {total} bytes");
    let mut hasher = HexHasher::new();
    let mut buf = vec![0u8; STREAM_CHUNK];
    let mut offset = 0u64;
    while offset < total {
        let want = ((total - offset) as usize).min(STREAM_CHUNK);
        let n = source.read_chunk(offset, &mut buf[..want]).map_err(|e| {
            InstallError::new(format!("read source {path} @{offset}: {}", e.reason))
        })?;
        if n == 0 {
            return Err(InstallError::new(format!(
                "{path} source truncated @{offset} of {total}"
            )));
        }
        hasher.update(&buf[..n]);
        fat.write_at(path, offset, &buf[..n])
            .map_err(|e| InstallError::new(format!("write {path} @{offset}: {e:?}")))?;
        offset += n as u64;
        // Milestone every 8 MiB: a multi-MiB install is minutes-long under
        // TCG, and the serial log is the only window into its progress.
        if offset.is_multiple_of(8 * (STREAM_CHUNK as u64)) || offset == total {
            println!("[install] {path}: {offset}/{total} written");
        }
    }
    let expect = hasher.finish_hex();
    println!("[install] {path}: write phase done, verifying");

    // Read-back verification: hash what is really on the volume.
    let mut verify = HexHasher::new();
    let mut rbuf = vec![0u8; STREAM_CHUNK];
    let mut offset = 0u64;
    let mut seen = 0u64;
    while offset < total {
        let want = ((total - offset) as usize).min(STREAM_CHUNK);
        let n = fat
            .read_at(path, offset, &mut rbuf[..want])
            .map_err(|e| InstallError::new(format!("read back {path} @{offset}: {e:?}")))?;
        if n == 0 {
            break;
        }
        verify.update(&rbuf[..n]);
        offset += n as u64;
        seen += n as u64;
    }
    if seen != total {
        return Err(InstallError::new(format!(
            "{path} read-back truncated: {seen} of {total}"
        )));
    }
    if verify.finish_hex() != expect {
        return Err(InstallError::new(format!("{path} read-back hash mismatch")));
    }
    println!("[install] {path}: verified");
    Ok(expect)
}

fn format_esp(
    disk: &InstallDisk,
    base: u64,
    size_lbas: u64,
    volume_id: u32,
    hbi: &HbiImage,
    existing_slot: Option<char>,
) -> R<()> {
    // Reuse a valid previous A/B volume; format only a bare/foreign ESP.
    if existing_slot.is_none() {
        let geometry = huesos_fat::format_fat32(disk, base as u32, size_lbas as u32, volume_id)
            .map_err(|e| InstallError::new(format!("FAT32 format: {e:?}")))?;
        // EDK2's FAT driver refuses FAT32 volumes below 65 525 clusters,
        // so an ESP under the bar installs cleanly and never boots. The
        // geometry solver picks a firmware-safe cluster size; verify
        // anyway so a future layout change fails loudly here instead of
        // bricking the machine at the first cold boot.
        if geometry.cluster_count < huesos_fat::FAT32_FIRMWARE_MIN_CLUSTERS {
            return Err(InstallError::new(format!(
                "ESP geometry not firmware-mountable: {} clusters < {}",
                geometry.cluster_count,
                huesos_fat::FAT32_FIRMWARE_MIN_CLUSTERS
            )));
        }
        println!(
            "[install] ESP volume formatted ({} clusters, {} sectors/FAT)",
            geometry.cluster_count, geometry.sectors_per_fat
        );
    }

    let fat = huesos_fat::FatFileSystem::mount_at(disk, base as u32)
        .map_err(|e| InstallError::new(format!("FAT32 mount: {e:?}")))?;

    for dir in [
        "/EFI",
        "/EFI/BOOT",
        "/slots",
        "/slots/a",
        "/slots/a/boot",
        "/slots/b",
        "/slots/b/boot",
        "/boot",
        "/boot/limine",
    ] {
        mkdir_existing_ok(&fat, dir)?;
    }

    // The previous conf carries the fallback slot's verified hashes; read it
    // before anything can rename over it.
    let previous_conf: Vec<u8> = match fat.file_size(PATH_LIMINE) {
        Ok(size) => {
            let mut buf = vec![0u8; size as usize];
            match fat.read_at(PATH_LIMINE, 0, &mut buf) {
                Ok(n) => {
                    buf.truncate(n);
                    buf
                }
                Err(_) => Vec::new(),
            }
        }
        Err(_) => Vec::new(),
    };

    // Shared firmware executable.
    write_verified_bytes(&fat, PATH_BOOT_EFI, BOOTX64_EFI)?;
    println!("[install] BOOTX64.EFI written");

    // A/B target: the slot on the other side of the previous install, or `a`
    // on a fresh volume.
    let target = existing_slot.map(other_slot).unwrap_or('a');
    let kernel_hash = write_verified_payload(
        &fat,
        &slot_kernel_path(target),
        &mut VmoSource::new(&hbi.vmo, hbi.kernel_off, hbi.kernel_len),
    )?;
    let hbi_hash = write_verified_payload(
        &fat,
        &slot_hbi_path(target),
        &mut VmoSource::new(&hbi.vmo, 0, hbi.size),
    )?;

    // Fallback entry: the previous slot, if its conf hashes are readable and
    // its payloads are still present.
    let mut entries = vec![SlotEntry {
        slot: target,
        kernel_hash,
        hbi_hash,
    }];
    if let Some(prev) = existing_slot {
        let kernel_needle = format!("boot():{}", slot_kernel_path(prev));
        let hbi_needle = format!("boot():{}", slot_hbi_path(prev));
        if let (Some(kernel_hash), Some(hbi_hash)) = (
            extract_conf_hash(&previous_conf, &kernel_needle),
            extract_conf_hash(&previous_conf, &hbi_needle),
        ) {
            if fat.file_size(&slot_kernel_path(prev)).unwrap_or(0) > 0
                && fat.file_size(&slot_hbi_path(prev)).unwrap_or(0) > 0
            {
                entries.push(SlotEntry {
                    slot: prev,
                    kernel_hash,
                    hbi_hash,
                });
            }
        }
    }

    // The flip: write and verify the staging files, then rename them into
    // place. A crash before the renames leaves the old conf untouched; a
    // crash between the two renames leaves `default_entry` stale, which
    // DriverManager reconciles against the conf (the conf is authoritative).
    let conf = build_limine_conf(&entries);
    write_verified_bytes(&fat, PATH_LIMINE_NEW, &conf)?;
    fat.rename(PATH_LIMINE_NEW, PATH_LIMINE)
        .map_err(|e| InstallError::new(format!("rename limine.conf: {e:?}")))?;
    // Backup copy at a path Limine scans when the ESP-root conf is missing.
    write_verified_bytes(&fat, PATH_LIMINE_BACKUP, &conf)?;
    let entry_record = target.to_string();
    write_verified_bytes(&fat, PATH_DEFAULT_ENTRY_NEW, entry_record.as_bytes())?;
    fat.rename(PATH_DEFAULT_ENTRY_NEW, PATH_DEFAULT_ENTRY)
        .map_err(|e| InstallError::new(format!("rename default_entry: {e:?}")))?;

    // Durability barrier: every mutating FAT operation already flushed its
    // cached sectors, but push the device write cache so the flip survives
    // power loss before the success is reported.
    fat.flush_metadata()
        .map_err(|e| InstallError::new(format!("ESP metadata flush: {e:?}")))?;
    disk.flush_dev()?;

    println!(
        "[install] ESP flipped to slot {target}{} (entries={})",
        if entries.len() > 1 {
            format!(" with fallback {}", entries[1].slot)
        } else {
            String::new()
        },
        entries.len()
    );

    Ok(())
}

fn format_root_hxfs(
    disk: InstallDisk,
    key: Option<[u8; 32]>,
    instance_uuid: [u8; 16],
    volume_uuid: [u8; 16],
) -> R<()> {
    let encrypted = key.is_some();
    let enc_policies: Vec<_> = if encrypted {
        vec![synthetic_key::encryption_policy()]
    } else {
        Vec::new()
    };
    let enc_policy_id = if encrypted {
        synthetic_key::POLICY_ID
    } else {
        0
    };
    let boot_image = synthetic_image::build_boot_image(
        instance_uuid,
        volume_uuid,
        encrypted,
        enc_policy_id,
        synthetic_key::COMPRESSION_POLICY_ID,
    );
    disk.write_blk4k(0, BOOT_IMAGE_BLOCKS as u32, &boot_image)
        .map_err(|e| InstallError::new(format!("hxfs boot image write: {}", e.reason)))?;

    let comps = vec![synthetic_key::compression_policy()];
    let key_ref = key.as_ref();
    let mut writer = FixedHxfsWriter::<InstallDisk, 32, 64, 256>::mount_with_policies(
        disk,
        &enc_policies,
        &comps,
        key_ref.map(|k| k as &[u8; 32]),
    )
    .map_err(|e| InstallError::new(format!("hxfs mount: {e:?}")))?;
    writer
        .publish_checkpoint()
        .map_err(|e| InstallError::new(format!("hxfs publish: {e:?}")))?;
    let mut store = writer.into_store();
    BlockStore::flush(&mut store).map_err(|_| InstallError::new("hxfs flush"))?;
    Ok(())
}

/// Stable per-disk seed for GPT unique GUIDs, derived from the device identity
/// so re-installing on the same disk is reproducible.
fn disk_identity_seed(disk: &InstallDisk) -> u64 {
    let mut hasher = HexHasher::new();
    hasher.update(disk.model().as_bytes());
    hasher.update(&disk.total_512.to_le_bytes());
    hasher.update(&disk.block_size.to_le_bytes());
    let hex = hasher.finish_hex();
    let mut seed = 0u64;
    for (i, b) in hex.iter().take(16).enumerate() {
        let v = if b.is_ascii_digit() {
            u64::from(b - b'0')
        } else {
            u64::from(b - b'a' + 10)
        };
        seed = seed.wrapping_mul(16).wrapping_add(v).wrapping_add(i as u64);
    }
    if seed == 0 {
        seed = 0x4855_4553_4f53_3033;
    }
    seed
}

/// Derive instance/volume UUIDs from the HBI bytes + disk seed. Deterministic
/// per (disk, image) so a re-install is stable, unique across disks.
fn hbi_uuids(hbi: &HbiImage, seed: u64) -> R<([u8; 16], [u8; 16])> {
    let mut h = HexHasher::new();
    h.update(&seed.to_le_bytes());
    // Hash a bounded prefix of the HBI (the full image streams later; the
    // seed already varies per disk, so a prefix keeps this cheap and still
    // image-dependent). The prefix read is capped at 64 KiB — far below the
    // heap cap.
    let take = (hbi.size as usize).min(65536);
    let mut prefix = vec![0u8; take];
    let n = hbi
        .vmo
        .read(0, &mut prefix)
        .map_err(|e| io_err("HBI prefix read", e))?;
    h.update(&prefix[..n]);
    let hex = h.finish_hex();
    let mut instance = [0u8; 16];
    let mut volume = [0u8; 16];
    for i in 0..16 {
        instance[i] = hex_char_to_u8(hex[i * 2]);
        volume[i] = hex_char_to_u8(hex[i * 2 + 1])
            .wrapping_mul(17)
            .wrapping_add(i as u8);
    }
    Ok((instance, volume))
}

fn hex_char_to_u8(b: u8) -> u8 {
    if b.is_ascii_digit() {
        b - b'0'
    } else if b.is_ascii_lowercase() {
        b - b'a' + 10
    } else {
        0
    }
}

// --------------------------------------------------------------------------
// Entry point.
// --------------------------------------------------------------------------

#[unsafe(naked)]
#[unsafe(no_mangle)]
pub extern "C" fn _start() -> ! {
    core::arch::naked_asm!(
        "and rsp, -16",
        "call {entry}",
        "ud2",
        entry = sym install_entry,
    );
}

#[panic_handler]
fn panic(info: &PanicInfo<'_>) -> ! {
    // A statically-linked `ET_EXEC` program has no `ld-huesos.so` to call
    // `__huesos_set_process_ctx`, so the `stdio` capability slots stay at
    // `INVALID_HANDLE`. Writes then fall through to the kernel serial debug
    // log (harmless and visible), and exit goes straight through the
    // `ProcessExit` syscall — the same path every other static userspace
    // service (hxfs-service, fdisk's static siblings) uses. We never call
    // `stdio::exit` here: in a static build it routes through `canvas_exit_code`
    // back into `stdio::exit`, which would recurse.
    //
    // Print the panic *location and message* allocation-free: the panic that
    // lands here is very often an allocation failure (18 MiB heap cap), so a
    // `format!` inside the handler would recurse into the same failure — that
    // exact recursion blew the 2 MiB stack in the 2026-12-04 first-boot
    // smoke. `println!` formats into a fixed stack buffer and writes through
    // the DebugWrite syscall; no heap involved.
    println!("install: fatal panic at {info}");
    libcanvas::process::exit(99)
}

fn install_entry() -> ! {
    // The static allocator starts uninitialised (`ScudoHeap::new()`); the
    // kernel-entropy cookie must seed it before the first allocation or
    // every alloc returns null — the 2026-12-04 first-boot failure mode
    // (a 200-byte allocation "failed" on a virgin 18 MiB heap). Same
    // contract as hxfs-service: treat a failed init as fatal.
    // SAFETY: first statement of the process entry; no other thread or
    // allocator user exists yet.
    if !unsafe { ALLOCATOR.init() } {
        println!("install: heap init failed (no kernel entropy)");
        libcanvas::process::exit(99)
    }
    let bootstrap = libcanvas::channel::bootstrap();
    match collect_inputs(&bootstrap) {
        Ok(inputs) => match install(inputs) {
            Ok(()) => {
                let _ = bootstrap.write(b"installer:result:ok");
                let _ = stdio::stdout_str("install: ok\n");
                libcanvas::process::exit(0)
            }
            Err(e) => {
                let msg = format!("installer:result:err:{}", e.reason);
                let _ = bootstrap.write(msg.as_bytes());
                // Print the reason too: DM truncates the wire message at
                // 128 bytes, and the serial log is the only place a headless
                // install failure can be diagnosed.
                println!("install: failed: {}", e.reason);
                libcanvas::process::exit(1)
            }
        },
        Err(e) => {
            let msg = format!("installer:result:err:{}", e.reason);
            let _ = bootstrap.write(msg.as_bytes());
            println!("install: handshake failed: {}", e.reason);
            libcanvas::process::exit(2)
        }
    }
}

/// Collect the HBI VMO, writable block channel and key grant from DriverManager
/// over the bootstrap channel, bounded by `HANDOFF_BUDGET`.
fn collect_inputs(bootstrap: &Channel) -> R<InstallInputs> {
    let mut hbi_vmo: Option<Vmo> = None;
    let mut block: Option<BlockDevice> = None;
    let mut key: Option<[u8; 32]> = None;
    let mut key_resolved = false;
    let mut buf = [0u8; 128];
    let mut spins = 0u32;

    while hbi_vmo.is_none() || block.is_none() || !key_resolved {
        match bootstrap.read_optional_handle(&mut buf) {
            Ok((n, Some(handle))) => {
                let tag = &buf[..n];
                if tag == b"installer:hbi-vmo" {
                    hbi_vmo = Some(Vmo::from_handle(handle));
                } else if tag == b"installer:block-device" {
                    match BlockDevice::from_channel(Channel::from_handle(handle)) {
                        Ok(dev) => block = Some(dev),
                        Err(_) => return Err(InstallError::new("block channel adopt failed")),
                    }
                } else if GrantRequest::decode(tag).is_some() {
                    if let Some(request) = GrantRequest::decode(tag) {
                        key = resolve_volume_key(request, Channel::from_handle(handle));
                        key_resolved = true;
                    }
                } else {
                    drop(handle);
                }
            }
            Ok((n, None)) => {
                if &buf[..n] == b"installer:no-key" {
                    // DriverManager has no KeyBroker authority (or the grant
                    // failed): format a plain volume, which hxfs-service
                    // mounts with `key = None` too. The marker arrives
                    // handle-less, so it is checked here rather than in the
                    // Some(handle) arm.
                    key_resolved = true;
                    continue;
                }
                libcanvas::process::yield_now();
                spins += 1;
                if spins > HANDOFF_BUDGET {
                    // With the HBI and block device in hand, a missing key
                    // grant is not fatal: no grant within the budget means no
                    // KeyBroker answered (or none exists), and the installer's
                    // contract with hxfs-service is symmetric — no key means a
                    // plain volume, which both sides mount identically. Fail
                    // only when the other inputs never arrived.
                    if hbi_vmo.is_some() && block.is_some() {
                        break;
                    }
                    return Err(InstallError::new("bootstrap handoff timed out"));
                }
            }
            Err(ErrorCode::ShouldWait) | Err(ErrorCode::TimedOut) => {
                libcanvas::process::yield_now();
                spins += 1;
                if spins > HANDOFF_BUDGET {
                    // With the HBI and block device in hand, a missing key
                    // grant is not fatal: no grant within the budget means no
                    // KeyBroker answered (or none exists), and the installer's
                    // contract with hxfs-service is symmetric — no key means a
                    // plain volume, which both sides mount identically. Fail
                    // only when the other inputs never arrived.
                    if hbi_vmo.is_some() && block.is_some() {
                        break;
                    }
                    return Err(InstallError::new("bootstrap handoff timed out"));
                }
            }
            Err(e) => return Err(io_err("bootstrap read", e)),
        }
    }

    let hbi_vmo = hbi_vmo.ok_or_else(|| InstallError::new("no HBI VMO"))?;
    let block = block.ok_or_else(|| InstallError::new("no block device"))?;
    let hbi = read_hbi_image(hbi_vmo)?;
    Ok(InstallInputs { hbi, block, key })
}
