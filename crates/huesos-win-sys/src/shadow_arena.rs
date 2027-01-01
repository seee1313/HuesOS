//! Zero-copy ShadowProxy journal arena (VMO-resident, reserve/commit).
//!
//! The arena is the *only* home of journal entries in the guest: the
//! shim reserves a fixed-size slot directly inside a shared VMO page
//! (mapped into the guest's shim PKRU domain), writes the encoded
//! [`ShadowOp`] in place, and commits it with a final flag byte. There
//! is no intermediate guest-private copy and no serialization step —
//! the bytes the parent later reads out of the VMO are the bytes the
//! shim wrote.
//!
//! Crash safety is the point of the reserve/commit split:
//!
//! * **Reserve** bumps `next_seq` in the arena header first. A hard
//!   `#PF` anywhere after the reserve burns that sequence number,
//!   leaving a detectable hole — never a torn entry.
//! * **Commit** is the very last store (after a `SeqCst` fence and the
//!   FNV-1a checksum), so an entry interrupted mid-write fails the
//!   checksum/commit validation on decode and is skipped, while every
//!   entry committed before the fault survives the guest process and
//!   can be replayed by the parent from the VMO alone.
//!
//! Layout (all little-endian):
//!
//! * Header page (4096 B): `magic u32 | version u32 | generation u64 |
//!   slot_count u32 | slot_bytes u32 | next_seq u64 | dropped_ops u64`.
//! * Slots of [`SHADOW_ARENA_SLOT_BYTES`]: `seq u64 | generation u64 |
//!   tag u8 | committed u8 | reserved u16 | checksum u32 | payload…`.
//!   Slot index is `(seq - 1) % slot_count` (ring), so at most the
//!   newest `slot_count` ops are retained and evictions are counted in
//!   the header, never silent.

use alloc::vec::Vec;

use crate::hal::{JournaledOp, ShadowOp, MAX_MULTICAST_LIST};

/// Arena header magic (`"SHDW"` little-endian).
pub const SHADOW_ARENA_MAGIC: u32 = 0x5744_4853;
/// Arena format version.
pub const SHADOW_ARENA_VERSION: u32 = 1;
/// Bytes reserved for the arena header (one page).
pub const SHADOW_ARENA_HEADER_BYTES: usize = 4096;
/// Fixed size of one journal slot; sized for the largest op
/// (`NetSetMulticast`: 32 × 6 B of addresses plus framing).
pub const SHADOW_ARENA_SLOT_BYTES: usize = 256;
/// Slot header bytes before the payload (`seq` + `generation` + flag
/// fields + checksum).
const SLOT_HEADER_BYTES: usize = 24;
/// Payload capacity inside one slot.
const SLOT_PAYLOAD_BYTES: usize = SHADOW_ARENA_SLOT_BYTES - SLOT_HEADER_BYTES;

// Header field offsets.
const HDR_MAGIC: usize = 0;
const HDR_VERSION: usize = 4;
const HDR_GENERATION: usize = 8;
const HDR_SLOT_COUNT: usize = 16;
const HDR_SLOT_BYTES: usize = 20;
const HDR_NEXT_SEQ: usize = 24;
const HDR_DROPPED_OPS: usize = 32;

// Slot field offsets.
const SLOT_SEQ: usize = 0;
const SLOT_GENERATION: usize = 8;
const SLOT_TAG: usize = 16;
const SLOT_COMMITTED: usize = 17;
const SLOT_CHECKSUM: usize = 20;

const TAG_PORT_WRITE: u8 = 0;
const TAG_BAR_WRITE: u8 = 1;
const TAG_CONFIG_WRITE: u8 = 2;
const TAG_MSI_PROGRAM: u8 = 3;
const TAG_NET_SET_MAC: u8 = 4;
const TAG_NET_SET_MTU: u8 = 5;
const TAG_NET_SET_MULTICAST: u8 = 6;
const TAG_NET_SET_LINK: u8 = 7;
const TAG_NET_SET_PACKET_FILTER: u8 = 8;
const TAG_WIFI_SET_SSID: u8 = 9;
const TAG_WDF_BOUND: u8 = 10;
const TAG_AUDIO_COMMIT_FORMAT: u8 = 11;
const TAG_AUDIO_SET_VOLUME: u8 = 12;
const TAG_DISPLAY_COMMIT_CONFIG: u8 = 13;
const TAG_DISPLAY_PRESENT: u8 = 14;
const TAG_DISPLAY_ACQUIRE_OWNERSHIP: u8 = 15;

/// Total VMO bytes for `slot_count` journal slots (header page + ring).
pub const fn shadow_arena_len(slot_count: usize) -> usize {
    SHADOW_ARENA_HEADER_BYTES + slot_count * SHADOW_ARENA_SLOT_BYTES
}

fn put_u16(out: &mut [u8], off: usize, v: u16) {
    out[off..off + 2].copy_from_slice(&v.to_le_bytes());
}
fn put_u32(out: &mut [u8], off: usize, v: u32) {
    out[off..off + 4].copy_from_slice(&v.to_le_bytes());
}
fn put_u64(out: &mut [u8], off: usize, v: u64) {
    out[off..off + 8].copy_from_slice(&v.to_le_bytes());
}
fn get_u16(b: &[u8], off: usize) -> u16 {
    u16::from_le_bytes([b[off], b[off + 1]])
}
fn get_u32(b: &[u8], off: usize) -> u32 {
    u32::from_le_bytes([b[off], b[off + 1], b[off + 2], b[off + 3]])
}
fn get_u64(b: &[u8], off: usize) -> u64 {
    u64::from_le_bytes([
        b[off],
        b[off + 1],
        b[off + 2],
        b[off + 3],
        b[off + 4],
        b[off + 5],
        b[off + 6],
        b[off + 7],
    ])
}

/// FNV-1a 32 over `seq || generation || tag || payload`.
fn slot_checksum(seq: u64, generation: u64, tag: u8, payload: &[u8]) -> u32 {
    let mut hash: u32 = 0x811C_9DC5;
    let mut mix = |bytes: &[u8]| {
        for &b in bytes {
            hash = (hash ^ u32::from(b)).wrapping_mul(0x0100_0193);
        }
    };
    mix(&seq.to_le_bytes());
    mix(&generation.to_le_bytes());
    mix(&[tag]);
    mix(payload);
    hash
}

fn encode_payload(op: &ShadowOp, out: &mut [u8]) {
    debug_assert!(out.len() >= SLOT_PAYLOAD_BYTES);
    match *op {
        ShadowOp::PortWrite { port, size, value } => {
            put_u16(out, 0, port);
            out[2] = size;
            put_u32(out, 4, value);
        }
        ShadowOp::BarWrite {
            bar_index,
            offset,
            size,
            value,
        } => {
            out[0] = bar_index;
            out[1] = size;
            put_u64(out, 8, offset);
            put_u32(out, 16, value);
        }
        ShadowOp::ConfigWrite {
            offset,
            size,
            value,
        } => {
            put_u16(out, 0, offset);
            out[2] = size;
            put_u32(out, 4, value);
        }
        ShadowOp::MsiProgram {
            vector_index,
            address,
            data,
        } => {
            put_u16(out, 0, vector_index);
            put_u64(out, 8, address);
            put_u32(out, 16, data);
        }
        ShadowOp::NetSetMac { mac } => out[0..6].copy_from_slice(&mac),
        ShadowOp::NetSetMtu { max_frame_size } => put_u32(out, 0, max_frame_size),
        ShadowOp::NetSetMulticast { count, entries } => {
            out[0] = count;
            for (i, mac) in entries.iter().enumerate() {
                let base = 8 + i * 6;
                out[base..base + 6].copy_from_slice(mac);
            }
        }
        ShadowOp::NetSetLink { up } => out[0] = u8::from(up),
        ShadowOp::NetSetPacketFilter { filter } => put_u32(out, 0, filter),
        ShadowOp::WifiSetSsid { ssid_len, ssid } => {
            out[0] = ssid_len;
            out[1..33].copy_from_slice(&ssid);
        }
        ShadowOp::WdfBound { func_count } => put_u32(out, 0, func_count),
        ShadowOp::AudioCommitFormat {
            sample_rate_hz,
            channels,
            bits_per_sample,
        } => {
            put_u32(out, 0, sample_rate_hz);
            out[4] = channels;
            out[5] = bits_per_sample;
        }
        ShadowOp::AudioSetVolume {
            volume_pct_x10,
            mute,
        } => {
            put_u32(out, 0, volume_pct_x10);
            out[4] = u8::from(mute);
        }
        ShadowOp::DisplayCommitConfig {
            width,
            height,
            refresh_hz,
            config_stamp,
            plane_count,
        } => {
            put_u32(out, 0, width);
            put_u32(out, 4, height);
            put_u32(out, 8, refresh_hz);
            put_u64(out, 16, config_stamp);
            out[24] = plane_count;
        }
        ShadowOp::DisplayPresent {
            surface_id,
            config_stamp,
        } => {
            put_u64(out, 0, surface_id);
            put_u64(out, 8, config_stamp);
        }
        ShadowOp::DisplayAcquireOwnership { surface_id } => {
            put_u64(out, 0, surface_id);
        }
    }
}

fn decode_payload(tag: u8, p: &[u8]) -> Option<ShadowOp> {
    Some(match tag {
        TAG_PORT_WRITE => ShadowOp::PortWrite {
            port: get_u16(p, 0),
            size: p[2],
            value: get_u32(p, 4),
        },
        TAG_BAR_WRITE => ShadowOp::BarWrite {
            bar_index: p[0],
            offset: get_u64(p, 8),
            size: p[1],
            value: get_u32(p, 16),
        },
        TAG_CONFIG_WRITE => ShadowOp::ConfigWrite {
            offset: get_u16(p, 0),
            size: p[2],
            value: get_u32(p, 4),
        },
        TAG_MSI_PROGRAM => ShadowOp::MsiProgram {
            vector_index: get_u16(p, 0),
            address: get_u64(p, 8),
            data: get_u32(p, 16),
        },
        TAG_NET_SET_MAC => ShadowOp::NetSetMac {
            mac: p[0..6].try_into().ok()?,
        },
        TAG_NET_SET_MTU => ShadowOp::NetSetMtu {
            max_frame_size: get_u32(p, 0),
        },
        TAG_NET_SET_MULTICAST => {
            let mut entries = [[0u8; 6]; MAX_MULTICAST_LIST];
            for (i, mac) in entries.iter_mut().enumerate() {
                let base = 8 + i * 6;
                mac.copy_from_slice(&p[base..base + 6]);
            }
            ShadowOp::NetSetMulticast {
                count: p[0],
                entries,
            }
        }
        TAG_NET_SET_LINK => ShadowOp::NetSetLink { up: p[0] != 0 },
        TAG_NET_SET_PACKET_FILTER => ShadowOp::NetSetPacketFilter {
            filter: get_u32(p, 0),
        },
        TAG_WIFI_SET_SSID => ShadowOp::WifiSetSsid {
            ssid_len: p[0],
            ssid: p[1..33].try_into().ok()?,
        },
        TAG_WDF_BOUND => ShadowOp::WdfBound {
            func_count: get_u32(p, 0),
        },
        TAG_AUDIO_COMMIT_FORMAT => ShadowOp::AudioCommitFormat {
            sample_rate_hz: get_u32(p, 0),
            channels: p[4],
            bits_per_sample: p[5],
        },
        TAG_AUDIO_SET_VOLUME => ShadowOp::AudioSetVolume {
            volume_pct_x10: get_u32(p, 0),
            mute: p[4] != 0,
        },
        TAG_DISPLAY_COMMIT_CONFIG => ShadowOp::DisplayCommitConfig {
            width: get_u32(p, 0),
            height: get_u32(p, 4),
            refresh_hz: get_u32(p, 8),
            config_stamp: get_u64(p, 16),
            plane_count: p[24],
        },
        TAG_DISPLAY_PRESENT => ShadowOp::DisplayPresent {
            surface_id: get_u64(p, 0),
            config_stamp: get_u64(p, 8),
        },
        TAG_DISPLAY_ACQUIRE_OWNERSHIP => ShadowOp::DisplayAcquireOwnership {
            surface_id: get_u64(p, 0),
        },
        _ => return None,
    })
}

/// Validate one slot and return its `(seq, tag)` when committed+intact.
fn valid_slot(slot: &[u8], slot_index: usize, slot_count: usize) -> Option<(u64, u8)> {
    if slot[SLOT_COMMITTED] != 1 {
        return None;
    }
    let seq = get_u64(slot, SLOT_SEQ);
    if seq == 0 || (seq - 1) as usize % slot_count != slot_index {
        return None;
    }
    let generation = get_u64(slot, SLOT_GENERATION);
    let tag = slot[SLOT_TAG];
    let payload = &slot[SLOT_HEADER_BYTES..SLOT_HEADER_BYTES + SLOT_PAYLOAD_BYTES];
    if slot_checksum(seq, generation, tag, payload) != get_u32(slot, SLOT_CHECKSUM) {
        return None;
    }
    Some((seq, tag))
}

/// Decoded arena contents: what the parent recovers from the VMO after
/// the guest exits (gracefully or by hard fault).
#[derive(Debug, Clone)]
pub struct ShadowArenaSnapshot {
    /// Lease generation stamped by the newest committed entry (0 if none).
    pub generation: u64,
    /// Next sequence number the guest would reserve (burned seqs of
    /// torn entries show up as gaps below this).
    pub next_seq: u64,
    /// Ops evicted by ring wrap since arena creation.
    pub dropped_ops: u64,
    /// Committed entries in sequence order.
    pub entries: Vec<JournaledOp>,
}

/// A journal living directly inside a caller-owned byte arena (in the
/// guest: the mapped VMO page range; in tests: a leaked `Vec<u8>`).
#[derive(Debug)]
pub struct ShadowArena<'a> {
    arena: &'a mut [u8],
    slot_count: usize,
}

impl<'a> ShadowArena<'a> {
    /// Initialize an arena over `arena` (header page + ring slots).
    /// Returns `None` when the slice cannot hold even one slot.
    /// Existing header contents are reset; callers handing over a
    /// fresh VMO get a clean journal.
    pub fn new(arena: &'a mut [u8]) -> Option<Self> {
        if arena.len() < SHADOW_ARENA_HEADER_BYTES + SHADOW_ARENA_SLOT_BYTES {
            return None;
        }
        let slot_count = (arena.len() - SHADOW_ARENA_HEADER_BYTES) / SHADOW_ARENA_SLOT_BYTES;
        arena[..SHADOW_ARENA_HEADER_BYTES].fill(0);
        put_u32(arena, HDR_MAGIC, SHADOW_ARENA_MAGIC);
        put_u32(arena, HDR_VERSION, SHADOW_ARENA_VERSION);
        put_u32(arena, HDR_SLOT_COUNT, slot_count as u32);
        put_u32(arena, HDR_SLOT_BYTES, SHADOW_ARENA_SLOT_BYTES as u32);
        put_u64(arena, HDR_NEXT_SEQ, 1);
        Some(Self { arena, slot_count })
    }

    fn slot_range(&self, index: usize) -> core::ops::Range<usize> {
        let base = SHADOW_ARENA_HEADER_BYTES + index * SHADOW_ARENA_SLOT_BYTES;
        base..base + SHADOW_ARENA_SLOT_BYTES
    }

    /// Reserve-commit one op: bump the header sequence first (a fault
    /// after this point burns the seq), write the slot in place, then
    /// publish checksum and commit flag with fences. Returns the
    /// reserved sequence number (1-based, monotonic).
    pub fn record(&mut self, generation: u64, op: ShadowOp) -> u64 {
        let seq = get_u64(self.arena, HDR_NEXT_SEQ).max(1);
        put_u64(self.arena, HDR_NEXT_SEQ, seq.saturating_add(1));
        put_u64(self.arena, HDR_GENERATION, generation);

        let index = (seq - 1) as usize % self.slot_count;
        // Eviction accounting: overwriting a still-valid older entry
        // counts as dropped, exactly like the VecDeque journal.
        {
            let (old_committed, old_seq) = {
                let slot = &self.arena[self.slot_range(index)];
                (slot[SLOT_COMMITTED] == 1, get_u64(slot, SLOT_SEQ))
            };
            if old_committed && old_seq != 0 && old_seq != seq {
                let dropped = get_u64(self.arena, HDR_DROPPED_OPS).saturating_add(1);
                put_u64(self.arena, HDR_DROPPED_OPS, dropped);
            }
        }

        let tag = match &op {
            ShadowOp::PortWrite { .. } => TAG_PORT_WRITE,
            ShadowOp::BarWrite { .. } => TAG_BAR_WRITE,
            ShadowOp::ConfigWrite { .. } => TAG_CONFIG_WRITE,
            ShadowOp::MsiProgram { .. } => TAG_MSI_PROGRAM,
            ShadowOp::NetSetMac { .. } => TAG_NET_SET_MAC,
            ShadowOp::NetSetMtu { .. } => TAG_NET_SET_MTU,
            ShadowOp::NetSetMulticast { .. } => TAG_NET_SET_MULTICAST,
            ShadowOp::NetSetLink { .. } => TAG_NET_SET_LINK,
            ShadowOp::NetSetPacketFilter { .. } => TAG_NET_SET_PACKET_FILTER,
            ShadowOp::WifiSetSsid { .. } => TAG_WIFI_SET_SSID,
            ShadowOp::WdfBound { .. } => TAG_WDF_BOUND,
            ShadowOp::AudioCommitFormat { .. } => TAG_AUDIO_COMMIT_FORMAT,
            ShadowOp::AudioSetVolume { .. } => TAG_AUDIO_SET_VOLUME,
            ShadowOp::DisplayCommitConfig { .. } => TAG_DISPLAY_COMMIT_CONFIG,
            ShadowOp::DisplayPresent { .. } => TAG_DISPLAY_PRESENT,
            ShadowOp::DisplayAcquireOwnership { .. } => TAG_DISPLAY_ACQUIRE_OWNERSHIP,
        };
        let range = self.slot_range(index);
        let slot = &mut self.arena[range];
        slot.fill(0);
        put_u64(slot, SLOT_SEQ, seq);
        put_u64(slot, SLOT_GENERATION, generation);
        slot[SLOT_TAG] = tag;
        encode_payload(&op, &mut slot[SLOT_HEADER_BYTES..]);
        let checksum = slot_checksum(
            seq,
            generation,
            tag,
            &slot[SLOT_HEADER_BYTES..SLOT_HEADER_BYTES + SLOT_PAYLOAD_BYTES],
        );
        // Publish order matters: payload+checksum first, commit last.
        core::sync::atomic::compiler_fence(core::sync::atomic::Ordering::SeqCst);
        put_u32(slot, SLOT_CHECKSUM, checksum);
        core::sync::atomic::compiler_fence(core::sync::atomic::Ordering::SeqCst);
        slot[SLOT_COMMITTED] = 1;
        core::sync::atomic::compiler_fence(core::sync::atomic::Ordering::SeqCst);
        seq
    }

    /// Number of committed, intact entries currently retained.
    pub fn committed_len(&self) -> usize {
        let mut n = 0;
        for index in 0..self.slot_count {
            if valid_slot(&self.arena[self.slot_range(index)], index, self.slot_count).is_some() {
                n += 1;
            }
        }
        n
    }

    /// `(total, bar_writes, net_ops)` over committed entries — the
    /// counts the graceful-bugcheck report carries, computed by
    /// scanning the arena in place (no decode/copy).
    pub fn stats(&self) -> (usize, usize, usize) {
        let mut total = 0usize;
        let mut bar = 0usize;
        let mut net = 0usize;
        for index in 0..self.slot_count {
            let Some((_seq, tag)) =
                valid_slot(&self.arena[self.slot_range(index)], index, self.slot_count)
            else {
                continue;
            };
            total += 1;
            match tag {
                TAG_BAR_WRITE => bar += 1,
                TAG_NET_SET_MAC
                | TAG_NET_SET_MTU
                | TAG_NET_SET_MULTICAST
                | TAG_NET_SET_LINK
                | TAG_NET_SET_PACKET_FILTER
                | TAG_AUDIO_COMMIT_FORMAT
                | TAG_AUDIO_SET_VOLUME => net += 1,
                _ => {}
            }
        }
        (total, bar, net)
    }

    pub fn dropped_ops(&self) -> u64 {
        get_u64(self.arena, HDR_DROPPED_OPS)
    }

    /// Decode all committed entries in sequence order (the parent-side
    /// recovery path after guest death).
    pub fn snapshot_entries(&self) -> Vec<JournaledOp> {
        let mut entries = Vec::new();
        for index in 0..self.slot_count {
            let slot = &self.arena[self.slot_range(index)];
            let Some((seq, tag)) = valid_slot(slot, index, self.slot_count) else {
                continue;
            };
            let Some(op) = decode_payload(
                tag,
                &slot[SLOT_HEADER_BYTES..SLOT_HEADER_BYTES + SLOT_PAYLOAD_BYTES],
            ) else {
                continue;
            };
            entries.push(JournaledOp {
                seq,
                generation: get_u64(slot, SLOT_GENERATION),
                op,
            });
        }
        entries.sort_by_key(|e| e.seq);
        entries
    }
}

/// Decode a raw arena image (e.g. VMO bytes read by the parent after
/// the guest died). Returns `None` on bad magic/version/geometry;
/// torn or uncommitted slots are skipped, never fatal.
pub fn decode_shadow_arena(bytes: &[u8]) -> Option<ShadowArenaSnapshot> {
    if bytes.len() < SHADOW_ARENA_HEADER_BYTES + SHADOW_ARENA_SLOT_BYTES {
        return None;
    }
    if get_u32(bytes, HDR_MAGIC) != SHADOW_ARENA_MAGIC
        || get_u32(bytes, HDR_VERSION) != SHADOW_ARENA_VERSION
    {
        return None;
    }
    let slot_count = get_u32(bytes, HDR_SLOT_COUNT) as usize;
    if slot_count == 0
        || get_u32(bytes, HDR_SLOT_BYTES) as usize != SHADOW_ARENA_SLOT_BYTES
        || bytes.len() < shadow_arena_len(slot_count)
    {
        return None;
    }
    let mut entries = Vec::new();
    for index in 0..slot_count {
        let base = SHADOW_ARENA_HEADER_BYTES + index * SHADOW_ARENA_SLOT_BYTES;
        let slot = &bytes[base..base + SHADOW_ARENA_SLOT_BYTES];
        let Some((seq, tag)) = valid_slot(slot, index, slot_count) else {
            continue;
        };
        let Some(op) = decode_payload(
            tag,
            &slot[SLOT_HEADER_BYTES..SLOT_HEADER_BYTES + SLOT_PAYLOAD_BYTES],
        ) else {
            continue;
        };
        entries.push(JournaledOp {
            seq,
            generation: get_u64(slot, SLOT_GENERATION),
            op,
        });
    }
    entries.sort_by_key(|e| e.seq);
    Some(ShadowArenaSnapshot {
        generation: entries.last().map_or(0, |e| e.generation),
        next_seq: get_u64(bytes, HDR_NEXT_SEQ),
        dropped_ops: get_u64(bytes, HDR_DROPPED_OPS),
        entries,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::boxed::Box;

    fn arena_with(slots: usize) -> ShadowArena<'static> {
        let bytes = alloc::vec![0u8; shadow_arena_len(slots)].into_boxed_slice();
        match ShadowArena::new(Box::leak(bytes)) {
            Some(arena) => arena,
            None => {
                assert!(false, "arena fits");
                arena_with(slots)
            }
        }
    }

    #[test]
    fn round_trip_all_op_variants() {
        let mut arena = arena_with(16);
        let mut ssid = [0u8; 32];
        ssid[..4].copy_from_slice(b"Hues");
        let mut multicast = [[0u8; 6]; MAX_MULTICAST_LIST];
        multicast[0] = [0x01, 0, 0x5E, 0, 0, 1];
        multicast[1] = [0x01, 0, 0x5E, 0, 0, 2];
        let ops = [
            ShadowOp::PortWrite {
                port: 0x2F8,
                size: 1,
                value: 0xAB,
            },
            ShadowOp::BarWrite {
                bar_index: 0,
                offset: 0x5400,
                size: 1,
                value: 0xCD,
            },
            ShadowOp::ConfigWrite {
                offset: 0x04,
                size: 4,
                value: 0xDEAD_BEEF,
            },
            ShadowOp::MsiProgram {
                vector_index: 3,
                address: 0xFEE0_0000,
                data: 0x40,
            },
            ShadowOp::NetSetMac {
                mac: [1, 2, 3, 4, 5, 6],
            },
            ShadowOp::NetSetMtu {
                max_frame_size: 1500,
            },
            ShadowOp::NetSetMulticast {
                count: 2,
                entries: multicast,
            },
            ShadowOp::NetSetLink { up: true },
            ShadowOp::NetSetPacketFilter { filter: 0xF },
            ShadowOp::WifiSetSsid { ssid_len: 4, ssid },
            ShadowOp::WdfBound { func_count: 42 },
            ShadowOp::AudioCommitFormat {
                sample_rate_hz: 48_000,
                channels: 2,
                bits_per_sample: 16,
            },
            ShadowOp::AudioSetVolume {
                volume_pct_x10: 800,
                mute: true,
            },
        ];
        for (i, op) in ops.iter().enumerate() {
            assert_eq!(arena.record(7, *op), i as u64 + 1);
        }
        let entries = arena.snapshot_entries();
        assert_eq!(entries.len(), ops.len());
        for (entry, op) in entries.iter().zip(ops.iter()) {
            assert_eq!(&entry.op, op);
            assert_eq!(entry.generation, 7);
        }
        assert_eq!(arena.committed_len(), ops.len());
        let (total, bar, net) = arena.stats();
        assert_eq!((total, bar, net), (ops.len(), 1, 7));
    }

    #[test]
    fn torn_entry_after_reserve_is_skipped_by_parent_decode() {
        // Simulate a guest #PF mid-record: reserve bumped next_seq and
        // the slot is half-written (commit flag never set). The parent
        // decode must yield only the previously committed op, with a
        // visible sequence gap.
        let mut arena = arena_with(8);
        arena.record(
            1,
            ShadowOp::BarWrite {
                bar_index: 0,
                offset: 0x10,
                size: 4,
                value: 0x1111_2222,
            },
        );
        // Hand-simulate the torn second record.
        let torn_seq = 2u64;
        let slot_base =
            SHADOW_ARENA_HEADER_BYTES + (torn_seq as usize - 1) * SHADOW_ARENA_SLOT_BYTES;
        arena.arena[slot_base + SLOT_SEQ..slot_base + SLOT_SEQ + 8]
            .copy_from_slice(&torn_seq.to_le_bytes());
        arena.arena[slot_base + SLOT_TAG] = TAG_BAR_WRITE;
        put_u64(arena.arena, HDR_NEXT_SEQ, 3); // reserve happened…
                                               // …but SLOT_COMMITTED stays 0. Parent view:
        let bytes: &[u8] = &arena.arena;
        let Some(snapshot) = decode_shadow_arena(bytes) else {
            assert!(false, "header valid");
            return;
        };
        assert_eq!(snapshot.entries.len(), 1);
        assert_eq!(snapshot.entries[0].seq, 1);
        assert_eq!(snapshot.next_seq, 3);
    }

    #[test]
    fn corrupted_committed_slot_fails_checksum() {
        let mut arena = arena_with(8);
        arena.record(
            1,
            ShadowOp::NetSetMtu {
                max_frame_size: 9000,
            },
        );
        // Flip a payload byte after commit: checksum must reject it.
        arena.arena[SHADOW_ARENA_HEADER_BYTES + SLOT_HEADER_BYTES] ^= 0xFF;
        assert_eq!(arena.committed_len(), 0);
        let Some(snapshot) = decode_shadow_arena(&arena.arena) else {
            assert!(false, "header valid");
            return;
        };
        assert!(snapshot.entries.is_empty());
    }

    #[test]
    fn ring_wrap_evicts_oldest_and_counts_drops() {
        let mut arena = arena_with(4);
        for i in 0..6u32 {
            arena.record(1, ShadowOp::NetSetPacketFilter { filter: i });
        }
        let entries = arena.snapshot_entries();
        assert_eq!(entries.len(), 4);
        assert_eq!(entries[0].seq, 3);
        assert_eq!(entries[3].seq, 6);
        assert_eq!(arena.dropped_ops(), 2);
    }

    #[test]
    fn bad_magic_is_rejected() {
        let bytes = alloc::vec![0u8; shadow_arena_len(4)];
        assert!(decode_shadow_arena(&bytes).is_none());
        let mut arena = arena_with(4);
        arena.record(1, ShadowOp::NetSetLink { up: false });
        assert!(decode_shadow_arena(&arena.arena).is_some());
    }

    #[test]
    fn too_small_slice_has_no_arena() {
        let mut tiny = alloc::vec![0u8; 128];
        assert!(ShadowArena::new(&mut tiny).is_none());
    }
}
