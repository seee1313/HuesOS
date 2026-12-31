//! ESP boot state: A/B slot markers and automatic rollback.
//!
//! ROADMAP Part I.1 pairs the installer's A/B ESP slots
//! (`/slots/a`, `/slots/b`, dual-entry `limine.conf`, `/default_entry`) with
//! boot-attempt/confirm markers kept on the ESP itself:
//!
//! * `/boot-attempt` — `"<slot> <counter>"`, rewritten by DriverManager at
//!   the start of *every* boot on the slot that boot is running.
//! * `/boot-confirm` — `"<slot> <counter>"`, written once the booted system
//!   proves healthy (the HxFS root mounted and stayed up).
//!
//! A boot whose marker pair never got confirmed means the previous boot of
//! that slot died before the health point. On the *next* boot DriverManager
//! sees `attempt.slot == active && attempt != confirm` and rolls the conf
//! back to the other slot: the two entry blocks of `limine.conf` are swapped,
//! the file is rewritten through the same write-verify-`limine.conf.new` +
//! rename pattern the installer uses, the `/boot/limine/limine.conf` backup
//! is re-synced, and `/default_entry` is updated. The current (already
//! booted) system keeps running; the fallback takes effect on the next boot.
//!
//! Honest limits, by design:
//! * A panic before DriverManager reaches this code (or a Limine hash-mismatch
//!   panic) leaves no markers behind — that window needs UEFI Boot Loader
//!   Interface variables, which ring-3 cannot write. The serial boot menu
//!   (Limine `timeout: 3` + `serial: yes`) is the manual escape hatch there.
//! * `limine.conf` is authoritative: if `/default_entry` is missing or stale
//!   (crash between the conf rename and the record rename), the active slot
//!   is re-derived from the conf's first entry block.
//! * I/O goes over a *direct* NVMe-host block channel (the same attach the
//!   registry's `block:nvme` service hands out), never the volume-service
//!   range proxy: the proxy is served by DriverManager's own loop, and
//!   blocking FAT reads inside that loop would deadlock. The host is a
//!   separate process, so its completions arrive regardless.

use alloc::format;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;
use core::cell::RefCell;

use huesos_fat::{DriverError, FatFileSystem};
use libcanvas::block::BlockDevice;

/// ESP start in 512-byte LBAs — must match the install crate's
/// `ESP_BASE_LBA` (the installer is the only writer of the GPT layout).
pub const ESP_BASE_LBA: u32 = 2048;

/// Loop iterations the HxFS root must stay up before a boot counts as
/// healthy and its `/boot-confirm` marker is written. Iterations, not
/// seconds: the run-loop period is not a stable unit, and the window only
/// has to be long enough to cover early boot crashes, which it is by a wide
/// margin.
pub const STORAGE_HEALTH_TICKS: u32 = 2000;

const PATH_ATTEMPT: &str = "/boot-attempt";
const PATH_CONFIRM: &str = "/boot-confirm";
const PATH_CONF: &str = "/limine.conf";
const PATH_CONF_NEW: &str = "/limine.conf.new";
const PATH_CONF_BACKUP: &str = "/boot/limine/limine.conf";
const PATH_DEFAULT_ENTRY: &str = "/default_entry";

const SECTOR: usize = 512;
/// Markers and the conf record are tiny; refuse absurd sizes so a corrupt
/// FAT directory cannot make DriverManager allocate megabytes.
const MAX_MARKER_BYTES: u64 = 4096;
const MAX_CONF_BYTES: u64 = 64 * 1024;

// --------------------------------------------------------------------------
// Device adapter: libcanvas BlockDevice -> huesos_fat::BlockDevice.
// --------------------------------------------------------------------------

/// Whole-namespace block device presenting absolute 512-byte sectors.
///
/// The hardware block size may be 512 or 4096, so sub-sector writes are
/// read-modify-write — the same mapping the installer's `InstallDisk` uses.
/// `huesos_fat::BlockDevice` takes `&self`, hence the `RefCell`.
pub struct EspDevice {
    dev: RefCell<BlockDevice>,
    block_size: u32,
}

impl EspDevice {
    /// Adopt a direct NVMe-host channel, probing its geometry once.
    pub fn new(mut dev: BlockDevice) -> Option<Self> {
        let info = dev.info().ok()?;
        let block_size = info.block_size.max(SECTOR as u32);
        if !block_size.is_power_of_two() || block_size > 4096 {
            return None;
        }
        Some(Self {
            dev: RefCell::new(dev),
            block_size,
        })
    }

    fn read_sec(&self, lba: u64, out: &mut [u8; SECTOR]) -> Result<(), DriverError> {
        let ratio = u64::from((self.block_size / SECTOR as u32).max(1));
        let hw_lba = lba / ratio;
        let sub = (lba % ratio) as usize;
        let mut dev = self.dev.borrow_mut();
        if ratio == 1 {
            let mut buf = [0u8; SECTOR];
            dev.read_blocks(hw_lba, 1, &mut buf)
                .map_err(|_| DriverError::ReadError)?;
            out.copy_from_slice(&buf);
            return Ok(());
        }
        let mut buf = vec![0u8; self.block_size as usize];
        dev.read_blocks(hw_lba, 1, &mut buf)
            .map_err(|_| DriverError::ReadError)?;
        out.copy_from_slice(&buf[sub * SECTOR..(sub + 1) * SECTOR]);
        Ok(())
    }

    fn write_sec(&self, lba: u64, data: &[u8; SECTOR]) -> Result<(), DriverError> {
        let ratio = u64::from((self.block_size / SECTOR as u32).max(1));
        let hw_lba = lba / ratio;
        let sub = (lba % ratio) as usize;
        let mut dev = self.dev.borrow_mut();
        if ratio == 1 {
            dev.write_blocks(hw_lba, 1, data)
                .map_err(|_| DriverError::WriteError)?;
            return Ok(());
        }
        let mut buf = vec![0u8; self.block_size as usize];
        dev.read_blocks(hw_lba, 1, &mut buf)
            .map_err(|_| DriverError::ReadError)?;
        buf[sub * SECTOR..(sub + 1) * SECTOR].copy_from_slice(data);
        dev.write_blocks(hw_lba, 1, &buf)
            .map_err(|_| DriverError::WriteError)?;
        Ok(())
    }
}

impl huesos_fat::BlockDevice for EspDevice {
    fn read_sector(&self, sector: u32, buf: &mut [u8]) -> Result<(), DriverError> {
        if buf.len() != SECTOR {
            return Err(DriverError::BufferTooSmall);
        }
        let mut sec = [0u8; SECTOR];
        self.read_sec(u64::from(sector), &mut sec)?;
        buf.copy_from_slice(&sec);
        Ok(())
    }

    fn write_sector(&self, sector: u32, buf: &[u8]) -> Result<(), DriverError> {
        if buf.len() != SECTOR {
            return Err(DriverError::InvalidSector);
        }
        let mut sec = [0u8; SECTOR];
        sec.copy_from_slice(buf);
        self.write_sec(u64::from(sector), &sec)
    }

    fn sector_size(&self) -> u32 {
        SECTOR as u32
    }
}

fn mount(dev: &EspDevice) -> Result<FatFileSystem<'_, EspDevice>, DriverError> {
    FatFileSystem::mount_at(dev, ESP_BASE_LBA)
}

// --------------------------------------------------------------------------
// Small-file helpers.
// --------------------------------------------------------------------------

/// Read a small file; any problem (missing, oversized, unreadable) yields an
/// empty vector — callers treat empty as "marker absent".
fn read_limited(fat: &FatFileSystem<'_, EspDevice>, path: &str, limit: u64) -> Vec<u8> {
    let Ok(size) = fat.file_size(path) else {
        return Vec::new();
    };
    if size == 0 || size > limit {
        return Vec::new();
    }
    let mut buf = vec![0u8; size as usize];
    match fat.read_at(path, 0, &mut buf) {
        Ok(n) => {
            buf.truncate(n);
            buf
        }
        Err(_) => Vec::new(),
    }
}

/// Replace a small file: remove any stale copy, create, write, then read it
/// back and compare byte-for-byte.
fn write_small_verified(
    fat: &FatFileSystem<'_, EspDevice>,
    path: &str,
    data: &[u8],
) -> Result<(), DriverError> {
    match fat.unlink(path) {
        Ok(()) | Err(DriverError::FileNotFound) => {}
        Err(e) => return Err(e),
    }
    fat.create_file(path)?;
    fat.write_at(path, 0, data)?;
    let mut buf = vec![0u8; data.len()];
    let n = fat.read_at(path, 0, &mut buf)?;
    if n != buf.len() || buf != data {
        return Err(DriverError::ReadError);
    }
    Ok(())
}

// --------------------------------------------------------------------------
// Marker / conf semantics.
// --------------------------------------------------------------------------

/// Parse a `"<slot> <counter>"` marker.
fn parse_marker(bytes: &[u8]) -> Option<(char, u32)> {
    let text = core::str::from_utf8(bytes).ok()?;
    let mut parts = text.split_whitespace();
    let slot = parts.next()?.as_bytes().first().copied()? as char;
    if slot != 'a' && slot != 'b' {
        return None;
    }
    let counter: u32 = parts.next()?.parse().ok()?;
    Some((slot, counter))
}

fn other_slot(slot: char) -> char {
    if slot == 'a' {
        'b'
    } else {
        'a'
    }
}

/// The slot named by an entry block's `path:`/`module_path:` lines, if any.
fn block_slot(block: &str) -> Option<char> {
    if block.contains("/slots/a/") {
        Some('a')
    } else if block.contains("/slots/b/") {
        Some('b')
    } else {
        None
    }
}

/// Resolve the slot this boot is running: `/default_entry` when readable,
/// otherwise the conf's first entry block (the conf is authoritative).
fn resolve_active_slot(entry: &[u8], conf: &[u8]) -> Option<char> {
    if let Some(first) = entry.first().copied() {
        let c = first as char;
        if c == 'a' || c == 'b' {
            return Some(c);
        }
    }
    let text = core::str::from_utf8(conf).ok()?;
    for line in text.lines() {
        if line.contains("/slots/a/") {
            return Some('a');
        }
        if line.contains("/slots/b/") {
            return Some('b');
        }
    }
    None
}

/// Swap the two entry blocks of an A/B `limine.conf`. Returns `None` unless
/// the conf holds exactly two entry blocks naming *different* slots — a
/// single-entry (fresh install) or malformed conf has no fallback to roll
/// back to.
fn swap_conf_blocks(conf: &[u8]) -> Option<Vec<u8>> {
    let text = core::str::from_utf8(conf).ok()?;
    let mut header: Vec<&str> = Vec::new();
    let mut blocks: Vec<String> = Vec::new();
    let mut current: Option<String> = None;
    for line in text.lines() {
        if line.starts_with('/') {
            if let Some(done) = current.take() {
                blocks.push(done);
            }
            let mut block = String::new();
            block.push_str(line);
            block.push('\n');
            current = Some(block);
        } else if let Some(block) = &mut current {
            block.push_str(line);
            block.push('\n');
        } else {
            header.push(line);
        }
    }
    if let Some(done) = current.take() {
        blocks.push(done);
    }
    if blocks.len() != 2 {
        return None;
    }
    match (block_slot(&blocks[0]), block_slot(&blocks[1])) {
        (Some(x), Some(y)) if x != y => {}
        _ => return None,
    }
    let mut out = String::new();
    for line in &header {
        out.push_str(line);
        out.push('\n');
    }
    out.push('\n');
    out.push_str(&blocks[1]);
    out.push('\n');
    out.push_str(&blocks[0]);
    Some(out.into_bytes())
}

// --------------------------------------------------------------------------
// Boot-state passes.
// --------------------------------------------------------------------------

/// What [`boot_marker_pass`] decided and recorded for this boot.
pub struct BootState {
    /// The slot this boot is running (the conf's active slot on entry).
    pub active_slot: char,
    /// The `/boot-attempt` record written for this boot: `"<slot> <n>"`.
    pub attempt_record: String,
    /// Set when the previous boot of this slot never confirmed and the conf
    /// was rolled back to this slot; carries the rollback target.
    pub rolled_back_to: Option<char>,
}

/// One-pass boot marker logic, run once per boot when the NVMe namespace is
/// online:
///
/// 1. mount the ESP; a mount failure (bare disk, foreign ESP, corrupt FAT)
///    is `Err` — the caller logs it and keeps the markers inactive for this
///    boot, there is nothing sane to roll back;
/// 2. if the attempt marker names the active slot and the confirm marker
///    does not match it, the previous boot of that slot died before the
///    health point: swap the conf entries through the write-verify-rename
///    flip and point `/default_entry` at the fallback;
/// 3. write this boot's attempt marker for the slot this boot is *running*
///    (the pre-rollback active slot — after a rollback the next boot loads
///    the fallback, whose DriverManager then sees `attempt.slot != active`
///    and adopts instead of rolling back again).
pub fn boot_marker_pass(dev: &EspDevice) -> Result<BootState, DriverError> {
    let fat = mount(dev)?;
    let attempt = read_limited(&fat, PATH_ATTEMPT, MAX_MARKER_BYTES);
    let confirm = read_limited(&fat, PATH_CONFIRM, MAX_MARKER_BYTES);
    let entry = read_limited(&fat, PATH_DEFAULT_ENTRY, MAX_MARKER_BYTES);
    let conf = read_limited(&fat, PATH_CONF, MAX_CONF_BYTES);
    let Some(active) = resolve_active_slot(&entry, &conf) else {
        // No A/B state on this ESP: bare disk, pre-A/B layout, or corrupt
        // markers *and* conf. Nothing to roll back or record against.
        return Err(DriverError::FileNotFound);
    };

    let mut rolled_back_to = None;
    let counter = parse_marker(&attempt)
        .map(|(_, c)| c.saturating_add(1))
        .unwrap_or(1);
    if let Some((attempt_slot, attempt_counter)) = parse_marker(&attempt) {
        let confirmed = match parse_marker(&confirm) {
            Some((slot, counter)) => slot == attempt_slot && counter == attempt_counter,
            None => false,
        };
        if attempt_slot == active && !confirmed {
            // The previous boot of `active` never reached the health point.
            // Roll the conf back to the other slot when one exists.
            if let Some(swapped) = swap_conf_blocks(&conf) {
                write_small_verified(&fat, PATH_CONF_NEW, &swapped)?;
                fat.rename(PATH_CONF_NEW, PATH_CONF)?;
                // Re-sync the backup copy Limine falls back to.
                let _ = write_small_verified(&fat, PATH_CONF_BACKUP, &swapped);
                let other = other_slot(active);
                // `/default_entry` is advisory (the conf is authoritative),
                // so a plain verified write suffices; if this is lost to a
                // crash the next boot re-derives the slot from the conf.
                let entry_record = format!("{other}");
                write_small_verified(&fat, PATH_DEFAULT_ENTRY, entry_record.as_bytes())?;
                rolled_back_to = Some(other);
            }
        }
    }

    let record = format!("{active} {counter}");
    write_small_verified(&fat, PATH_ATTEMPT, record.as_bytes())?;
    Ok(BootState {
        active_slot: active,
        attempt_record: record,
        rolled_back_to,
    })
}

/// Write the health confirmation for this boot's attempt record. Called once
/// the HxFS root has stayed up for [`STORAGE_HEALTH_TICKS`] iterations.
pub fn write_confirm(dev: &EspDevice, record: &str) -> Result<(), DriverError> {
    let fat = mount(dev)?;
    write_small_verified(&fat, PATH_CONFIRM, record.as_bytes())
}

/// Read a small ESP file written by a previous boot; `None` when absent,
/// oversized, or unreadable (callers treat all three as "no record").
pub fn read_small_file(dev: &EspDevice, path: &str, limit: u64) -> Option<Vec<u8>> {
    let fat = mount(dev).ok()?;
    let bytes = read_limited(&fat, path, limit);
    if bytes.is_empty() {
        None
    } else {
        Some(bytes)
    }
}

/// Replace a small ESP file with `data`, verified by read-back (the
/// same write path the boot markers use).
pub fn write_small_file(dev: &EspDevice, path: &str, data: &[u8]) -> Result<(), DriverError> {
    let fat = mount(dev)?;
    write_small_verified(&fat, path, data)
}
