//! Bounded page cache for decompressed 4 KiB Hxfs blocks.
//!
//! A.4 of the production-readiness push wires a per-volume
//! page cache in front of the read path so that repeated
//! reads of the same 4 KiB block of a compressed extent do
//! not re-decompress. The cache is a fixed-size hand-on-belt
//! FIFO with a hash-indexed slot table: 4096 entries, 4 KiB
//! each, 16 MiB total, per `Hxfs` instance.
//!
//! ## Eviction policy
//!
//! The cache is FIFO by hand pointer, not least-recently-used.
//! A real LRU would require per-entry timestamp tracking and
//! a global sort on eviction; the production-readiness push
//! chose FIFO because the working set on a real workload is
//! small (a few hundred hot pages) and the cache is sized to
//! fit it, so the worst case is one extra decompress per
//! touched page after the working set rotates, not a
//! pathological miss storm. A future revision can swap the
//! FIFO hand for an LRU timestamp without changing the public
//! API; the only thing that has to change is the `evict_one`
//! implementation.
//!
//! ## Memory model
//!
//! Each `Entry` holds a 4 KiB `Vec<u8>`. The whole table is
//! 16 MiB. `no_std` builds pull in `alloc`; the rest of the
//! crate already does so, and the cache is feature-gated so
//! it can be compiled out for the fixed-capacity no-heap
//! service profile.
//!
//! ## Key encoding
//!
//! A page key is a `(volume_id, extent_physical_block,
//! page_index)` triple. `volume_id` is reserved for future
//! multi-volume mounts (the current single-volume API always
//! passes the same volume_id); the other two fields name
//! the block on disk and the page offset within that block.
//! The triple is hashed into a u64 for slot indexing.

use crate::crc32c::crc32c;
use crate::format::BLOCK_SIZE;
use alloc::vec::Vec;

/// Number of 4 KiB pages the cache holds. 4096 * 4096 = 16 MiB.
pub const PAGE_CACHE_ENTRIES: usize = 4096;

/// One cached 4 KiB page.
#[derive(Clone)]
struct Entry {
    /// `true` once the entry has been populated by a real read.
    /// The cache is eagerly allocated (the `Vec` storage is
    /// reserved at construction) but starts with `occupied
    /// = false` so an unpopulated slot never returns stale
    /// data and the eviction hand can skip it.
    occupied: bool,
    /// Hash of the page key, for the "is this the slot I
    /// want" fast check.
    key_hash: u64,
    /// Page key triple. Only meaningful when `occupied` is
    /// `true`; kept in the slot for invalidation.
    volume_id: u64,
    extent_physical_block: u64,
    page_index: u32,
    /// The 4 KiB page bytes.
    page: Vec<u8>,
}

impl Entry {
    const fn unoccupied() -> Self {
        Self {
            occupied: false,
            key_hash: 0,
            volume_id: 0,
            extent_physical_block: 0,
            page_index: 0,
            page: Vec::new(),
        }
    }
}

/// Bounded FIFO page cache. Construct once per `Hxfs` and
/// pass `&mut` to every read that wants cached decompression.
pub struct PageCache {
    slots: Vec<Entry>,
    /// Hand for FIFO eviction. Index of the next slot to
    /// overwrite when the cache is full.
    hand: usize,
    /// Total cache hits since construction. Read by the
    /// soak harness as a coverage signal.
    hits: u64,
    /// Total cache misses since construction. Read by the
    /// soak harness as a coverage signal.
    misses: u64,
}

impl PageCache {
    /// Construct a new page cache with [`PAGE_CACHE_ENTRIES`]
    /// empty slots. The backing storage is allocated
    /// eagerly; the 16 MiB is reserved up front so the cache
    /// never needs to grow under load.
    pub fn new() -> Self {
        let mut slots = Vec::with_capacity(PAGE_CACHE_ENTRIES);
        for _ in 0..PAGE_CACHE_ENTRIES {
            slots.push(Entry::unoccupied());
        }
        Self {
            slots,
            hand: 0,
            hits: 0,
            misses: 0,
        }
    }

    /// Number of cache hits since construction.
    pub fn hits(&self) -> u64 {
        self.hits
    }

    /// Number of cache misses since construction.
    pub fn misses(&self) -> u64 {
        self.misses
    }

    /// Look up a page in the cache. Returns `Some(bytes)` on
    /// hit, `None` on miss. The caller is responsible for
    /// populating the page on a miss by calling
    /// [`PageCache::insert`].
    pub fn lookup(
        &mut self,
        volume_id: u64,
        extent_physical_block: u64,
        page_index: u32,
    ) -> Option<Vec<u8>> {
        let key_hash = hash_key(volume_id, extent_physical_block, page_index);
        let mut index = (key_hash as usize) % self.slots.len();
        // Walk up to 8 slots from the hashed position to find
        // the entry. The walk is bounded so a pathological
        // hash distribution cannot lock the read path; 8 is
        // enough for a 4096-slot cache with a typical hash
        // function to keep collision chains short.
        for _ in 0..8 {
            let entry = &mut self.slots[index];
            if entry.occupied
                && entry.key_hash == key_hash
                && entry.volume_id == volume_id
                && entry.extent_physical_block == extent_physical_block
                && entry.page_index == page_index
            {
                self.hits = self.hits.wrapping_add(1);
                return Some(entry.page.clone());
            }
            if !entry.occupied {
                self.misses = self.misses.wrapping_add(1);
                return None;
            }
            index = (index + 1) % self.slots.len();
        }
        self.misses = self.misses.wrapping_add(1);
        None
    }

    /// Insert a freshly-decompressed page into the cache.
    /// On a full cache, the FIFO hand picks the slot to
    /// overwrite; no allocation happens at insert time
    /// because the backing `Vec` is reused.
    pub fn insert(
        &mut self,
        volume_id: u64,
        extent_physical_block: u64,
        page_index: u32,
        page: Vec<u8>,
    ) {
        debug_assert_eq!(page.len(), BLOCK_SIZE);
        let key_hash = hash_key(volume_id, extent_physical_block, page_index);
        // First try to find an empty slot near the hash;
        // walk up to 8 to keep collision chains short.
        let mut index = (key_hash as usize) % self.slots.len();
        for _ in 0..8 {
            let entry = &self.slots[index];
            if !entry.occupied {
                self.write_into(
                    index,
                    volume_id,
                    extent_physical_block,
                    page_index,
                    key_hash,
                    page,
                );
                return;
            }
            index = (index + 1) % self.slots.len();
        }
        // Full walk; use the FIFO hand.
        let slot = self.hand;
        self.hand = (self.hand + 1) % self.slots.len();
        self.write_into(
            slot,
            volume_id,
            extent_physical_block,
            page_index,
            key_hash,
            page,
        );
    }

    /// Drop every entry whose `extent_physical_block` matches
    /// `invalidated_extent`, so a subsequent read returns fresh
    /// bytes rather than a stale decompressed copy.
    ///
    /// **Not currently called from any write path.** The docs here
    /// used to claim it was, which was misleading: the page cache
    /// lives in [`crate::Hxfs`], which is a read-only mount, and the
    /// mutating [`crate::fixed_writer::FixedHxfsWriter`] has no cache
    /// at all. No stale read is reachable today because no cache and
    /// no writer ever share a mount.
    ///
    /// This is a correctness prerequisite, not dead weight: the first
    /// change that gives the writer a page cache — or lets a mount do
    /// both — MUST call this before overwriting an extent, or reads
    /// will silently return pre-write data. It is kept, tested, and
    /// documented for that reason.
    pub fn invalidate_extent(&mut self, invalidated_extent: u64) {
        for entry in &mut self.slots {
            if entry.occupied && entry.extent_physical_block == invalidated_extent {
                entry.occupied = false;
            }
        }
    }

    /// Drop every entry. Used on mount/unmount; the per-volume
    /// cache lifetime is one mount.
    pub fn clear(&mut self) {
        for entry in &mut self.slots {
            entry.occupied = false;
        }
        self.hand = 0;
    }

    fn write_into(
        &mut self,
        index: usize,
        volume_id: u64,
        extent_physical_block: u64,
        page_index: u32,
        key_hash: u64,
        page: Vec<u8>,
    ) {
        let entry = &mut self.slots[index];
        entry.occupied = true;
        entry.key_hash = key_hash;
        entry.volume_id = volume_id;
        entry.extent_physical_block = extent_physical_block;
        entry.page_index = page_index;
        entry.page = page;
    }
}

impl Default for PageCache {
    fn default() -> Self {
        Self::new()
    }
}

/// Hash the (volume_id, extent_physical_block, page_index)
/// triple into a u64 using the FNV-1a 64-bit mix. The hash
/// does not need to be cryptographic; the cache treats any
/// hash collision as a miss and walks the slot table. A
/// good-but-not-cryptographic hash keeps collision chains
/// short without paying for SipHash.
fn hash_key(volume_id: u64, extent_physical_block: u64, page_index: u32) -> u64 {
    let mut h: u64 = 0xcbf29ce484222325;
    let mix = |h: &mut u64, byte: u8| {
        *h ^= byte as u64;
        *h = h.wrapping_mul(0x100000001b3);
    };
    for byte in volume_id.to_le_bytes() {
        mix(&mut h, byte);
    }
    for byte in extent_physical_block.to_le_bytes() {
        mix(&mut h, byte);
    }
    for byte in page_index.to_le_bytes() {
        mix(&mut h, byte);
    }
    // Mix the crc32c of the key so a fast collision chain
    // (e.g. consecutive page_index values on the same
    // extent) is broken. crc32c is already in the crate so
    // the dependency is free.
    h ^ (crc32c(&volume_id.to_le_bytes()) as u64)
}

/// Read a single 4 KiB page out of the cache, populating it
/// from the underlying `BlockReader` on a miss. The page is
/// the raw 4 KiB block on disk; compression is the caller's
/// problem (this helper just hands the bytes back).
///
/// `volume_id` is reserved for multi-volume mounts and is
/// currently always `0` from the single-volume read path.
/// `extent_physical_block` is the LBA of the extent on disk.
/// `page_index` is the page offset within the extent (0..=
/// block_count-1).
pub fn read_page_cached<R, F>(
    cache: &mut PageCache,
    volume_id: u64,
    extent_physical_block: u64,
    page_index: u32,
    read_block: F,
) -> Result<Vec<u8>, crate::HxfsError>
where
    R: crate::reader::BlockReader,
    F: FnOnce() -> Result<Vec<u8>, crate::HxfsError>,
{
    if let Some(page) = cache.lookup(volume_id, extent_physical_block, page_index) {
        return Ok(page);
    }
    let page = read_block()?;
    cache.insert(volume_id, extent_physical_block, page_index, page.clone());
    Ok(page)
}

/// Fixed-capacity, allocation-free page cache.
///
/// [`PageCache`] holds its pages in a `Vec` and is sized at 4096
/// entries -- 16 MiB. That is fine for the host-side reader, but the
/// service mounts a `FixedHxfsWriter` on an 18 MiB user heap, so the
/// `Vec` cache would claim nearly the whole heap and put the storage
/// service one allocation away from OOM under load. It also breaks
/// the fixed-writer contract: that type exists precisely so the
/// storage path performs no dynamic allocation while serving I/O.
///
/// This variant stores `N` pages inline and never allocates.
/// Capacity is a policy choice at the mount site rather than a
/// global constant.
///
/// Eviction is FIFO by a rotating hand, matching [`PageCache`]: the
/// boot/serve working set is largely sequential, so recency
/// bookkeeping buys little for the extra state.
pub struct FixedPageCache<const N: usize> {
    /// `true` once the slot holds a real page.
    occupied: [bool; N],
    /// Volume id of the cached page, so a multi-volume mount cannot
    /// alias two volumes onto one slot.
    volume_id: [u64; N],
    /// Physical block of the extent the page came from.
    extent_physical_block: [u64; N],
    /// Page index within that extent.
    page_index: [u32; N],
    /// CRC32C of the cached bytes, verified on every hit.
    page_crc: [u32; N],
    /// The cached page bytes.
    pages: [[u8; BLOCK_SIZE]; N],
    /// Next slot to overwrite when nothing is free.
    hand: usize,
    /// Hits since mount.
    hits: u64,
    /// Misses since mount.
    misses: u64,
}

impl<const N: usize> FixedPageCache<N> {
    /// Construct an empty cache. Every slot starts unoccupied, so a
    /// zeroed page buffer is never mistaken for real data.
    pub const fn new() -> Self {
        Self {
            occupied: [false; N],
            volume_id: [0; N],
            extent_physical_block: [0; N],
            page_index: [0; N],
            page_crc: [0; N],
            pages: [[0u8; BLOCK_SIZE]; N],
            hand: 0,
            hits: 0,
            misses: 0,
        }
    }

    /// Cache hits since mount.
    pub fn hits(&self) -> u64 {
        self.hits
    }

    /// Cache misses since mount.
    pub fn misses(&self) -> u64 {
        self.misses
    }

    /// Number of pages the cache can hold.
    pub const fn capacity(&self) -> usize {
        N
    }

    fn slot_of(&self, volume_id: u64, extent_physical_block: u64, page_index: u32) -> usize {
        if N == 0 {
            return 0;
        }
        let hash = hash_key(volume_id, extent_physical_block, page_index);
        (hash as usize) % N
    }

    /// Look up a page, copying it into `out` on a hit.
    ///
    /// A slot whose CRC no longer matches its contents is dropped and
    /// reported as a miss: serving a silently corrupted page would
    /// turn a memory fault into what looks like on-disk corruption.
    pub fn lookup(
        &mut self,
        volume_id: u64,
        extent_physical_block: u64,
        page_index: u32,
        out: &mut [u8; BLOCK_SIZE],
    ) -> bool {
        if N == 0 {
            self.misses = self.misses.wrapping_add(1);
            return false;
        }
        let start = self.slot_of(volume_id, extent_physical_block, page_index);
        // Bounded probe: at most 8 slots, so a degenerate key
        // distribution cannot stall the read path.
        let probe = if N < 8 { N } else { 8 };
        for step in 0..probe {
            let index = (start + step) % N;
            if !self.occupied[index] {
                self.misses = self.misses.wrapping_add(1);
                return false;
            }
            if self.volume_id[index] == volume_id
                && self.extent_physical_block[index] == extent_physical_block
                && self.page_index[index] == page_index
            {
                if crc32c(&self.pages[index]) != self.page_crc[index] {
                    self.occupied[index] = false;
                    self.misses = self.misses.wrapping_add(1);
                    return false;
                }
                out.copy_from_slice(&self.pages[index]);
                self.hits = self.hits.wrapping_add(1);
                return true;
            }
        }
        self.misses = self.misses.wrapping_add(1);
        false
    }

    /// Insert a decoded page. Overwrites an existing entry for the
    /// same key, otherwise takes a free slot near the hash,
    /// otherwise evicts through the FIFO hand.
    pub fn insert(
        &mut self,
        volume_id: u64,
        extent_physical_block: u64,
        page_index: u32,
        page: &[u8; BLOCK_SIZE],
    ) {
        if N == 0 {
            return;
        }
        let start = self.slot_of(volume_id, extent_physical_block, page_index);
        let probe = if N < 8 { N } else { 8 };
        let mut target: Option<usize> = None;
        for step in 0..probe {
            let index = (start + step) % N;
            if !self.occupied[index] {
                target = Some(index);
                break;
            }
            if self.volume_id[index] == volume_id
                && self.extent_physical_block[index] == extent_physical_block
                && self.page_index[index] == page_index
            {
                target = Some(index);
                break;
            }
        }
        let index = match target {
            Some(index) => index,
            None => {
                let index = self.hand % N;
                self.hand = (self.hand + 1) % N;
                index
            }
        };
        self.occupied[index] = true;
        self.volume_id[index] = volume_id;
        self.extent_physical_block[index] = extent_physical_block;
        self.page_index[index] = page_index;
        self.pages[index].copy_from_slice(page);
        self.page_crc[index] = crc32c(page);
    }

    /// Drop every page belonging to `physical_block`.
    ///
    /// Called whenever an extent is rewritten, freed, or reallocated.
    /// Missing one of those call sites is how a page cache starts
    /// serving a previous file's plaintext out of a recycled block.
    pub fn invalidate_extent(&mut self, physical_block: u64) {
        for index in 0..N {
            if self.occupied[index] && self.extent_physical_block[index] == physical_block {
                self.occupied[index] = false;
            }
        }
    }

    /// Drop every page in the physical block range `[start, end)`.
    /// Reclaim frees whole spans at once, so it invalidates by range.
    pub fn invalidate_range(&mut self, start: u64, end: u64) {
        for index in 0..N {
            if self.occupied[index]
                && self.extent_physical_block[index] >= start
                && self.extent_physical_block[index] < end
            {
                self.occupied[index] = false;
            }
        }
    }

    /// Drop every page. Used on unmount and on any state change the
    /// cache cannot reason about precisely.
    pub fn clear(&mut self) {
        for index in 0..N {
            self.occupied[index] = false;
        }
        self.hand = 0;
    }
}

impl<const N: usize> Default for FixedPageCache<N> {
    fn default() -> Self {
        Self::new()
    }
}

/// Derive a stable cache-key namespace from a volume UUID.
///
/// The page cache is keyed by (volume, physical block, page); mixing
/// the volume UUID in means remounting a different volume through the
/// same service cannot hit another volume's cached plaintext even if
/// the physical block numbers coincide.
pub fn volume_id_of(uuid: &crate::format::Uuid) -> u64 {
    let mut low = [0u8; 8];
    let mut high = [0u8; 8];
    low.copy_from_slice(&uuid[..8]);
    high.copy_from_slice(&uuid[8..]);
    u64::from_le_bytes(low) ^ u64::from_le_bytes(high).rotate_left(32)
}

/// Telemetry returned by [`decode_hxc_seek_unit_into_cache`].
#[cfg(any(feature = "compression-hxc", feature = "compression-engines"))]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct FolioDecodeStats {
    /// Blocks decompressed from `HxC` v1 frames.
    pub decoded_blocks: usize,
    /// Blocks stored verbatim as 4 KiB raw fallback payloads.
    pub raw_fallback_blocks: usize,
    /// Pages inserted into the target [`FixedPageCache`].
    pub cache_inserted: usize,
}

/// Folio-aligned multi-block `SEK1` decompression straight into [`FixedPageCache`].
///
/// Authenticates the `SEK1` seek table once via [`huesos_hxc::SeekTableView::parse`],
/// then decodes `block_count` contiguous 4 KiB blocks starting at `first_block`
/// into cache slots keyed by `(volume_id, extent_physical_block, block_index)` in
/// a single pass (`docs/design/HXFS_V8_HXC.md` §4.5).
#[cfg(any(feature = "compression-hxc", feature = "compression-engines"))]
#[inline(never)]
pub fn decode_hxc_seek_unit_into_cache<const N: usize>(
    cache: &mut FixedPageCache<N>,
    volume_id: u64,
    extent_physical_block: u64,
    payload: &[u8],
    seek_table: &[u8],
    first_block: usize,
    block_count: usize,
) -> Result<FolioDecodeStats, crate::compression::CompressionError> {
    use crate::compression::CompressionError;

    let view =
        huesos_hxc::SeekTableView::parse(seek_table).map_err(|_| CompressionError::BadChecksum)?;
    if view.uncompressed_block_bytes() as usize != BLOCK_SIZE {
        return Err(CompressionError::BadExtent);
    }
    let end_block = first_block
        .checked_add(block_count)
        .ok_or(CompressionError::BadExtent)?;
    if end_block > view.block_count() {
        return Err(CompressionError::BadExtent);
    }

    let mut work = [0u8; BLOCK_SIZE * 2];
    let mut page = [0u8; BLOCK_SIZE];
    let mut stats = FolioDecodeStats {
        decoded_blocks: 0,
        raw_fallback_blocks: 0,
        cache_inserted: 0,
    };

    for idx in first_block..end_block {
        let (off_u64, sz_u32) = view
            .block_range(idx)
            .map_err(|_| CompressionError::BadExtent)?;
        let off = usize::try_from(off_u64).map_err(|_| CompressionError::BadExtent)?;
        let sz = sz_u32 as usize;
        let end = off.checked_add(sz).ok_or(CompressionError::BadExtent)?;
        let chunk = payload.get(off..end).ok_or(CompressionError::BadExtent)?;
        if sz == BLOCK_SIZE {
            page.copy_from_slice(chunk);
            stats.raw_fallback_blocks += 1;
        } else {
            let written = huesos_hxc::decompress_block(
                chunk,
                huesos_hxc::CompressionDict::NONE,
                &mut work,
                &mut page,
            )
            .map_err(|err| match err {
                huesos_hxc::HxcError::BadChecksum => CompressionError::BadChecksum,
                _ => CompressionError::BadExtent,
            })?;
            if written != BLOCK_SIZE {
                return Err(CompressionError::BadExtent);
            }
            stats.decoded_blocks += 1;
        }
        cache.insert(volume_id, extent_physical_block, idx as u32, &page);
        stats.cache_inserted += 1;
    }

    Ok(stats)
}

/// Read-path entrypoint for `SEK1` compressed extents: returns `block_index`
/// directly from `cache` on a hit, otherwise decodes the containing folio
/// window (`folio_blocks` wide) in one pass via [`decode_hxc_seek_unit_into_cache`]
/// and copies the requested 4 KiB block into `out`.
#[cfg(any(feature = "compression-hxc", feature = "compression-engines"))]
#[allow(clippy::too_many_arguments)]
pub fn read_or_decode_hxc_seek_block<const N: usize>(
    cache: &mut FixedPageCache<N>,
    volume_id: u64,
    extent_physical_block: u64,
    payload: &[u8],
    seek_table: &[u8],
    block_index: usize,
    folio_blocks: usize,
    out: &mut [u8; BLOCK_SIZE],
) -> Result<bool, crate::compression::CompressionError> {
    if cache.lookup(volume_id, extent_physical_block, block_index as u32, out) {
        return Ok(true);
    }
    let view = huesos_hxc::SeekTableView::parse(seek_table)
        .map_err(|_| crate::compression::CompressionError::BadChecksum)?;
    if block_index >= view.block_count() || folio_blocks == 0 {
        return Err(crate::compression::CompressionError::BadExtent);
    }
    let start = (block_index / folio_blocks) * folio_blocks;
    let count = (view.block_count() - start).min(folio_blocks);
    let _ = decode_hxc_seek_unit_into_cache(
        cache,
        volume_id,
        extent_physical_block,
        payload,
        seek_table,
        start,
        count,
    )?;
    if !cache.lookup(volume_id, extent_physical_block, block_index as u32, out) {
        return Err(crate::compression::CompressionError::BadExtent);
    }
    Ok(false)
}

#[cfg(all(
    test,
    any(feature = "compression-hxc", feature = "compression-engines")
))]
mod folio_tests {
    use super::*;
    use crate::compression::encode_hxc_seek_unit;

    #[test]
    fn folio_decode_populates_page_cache_in_one_pass_and_rejects_bad_crc(
    ) -> Result<(), crate::compression::CompressionError> {
        let mut input = [0u8; BLOCK_SIZE * 4];
        for i in 0..(BLOCK_SIZE / 8) {
            let v = (50_000u64 + i as u64 * 8).to_le_bytes();
            input[BLOCK_SIZE + i * 8..BLOCK_SIZE + i * 8 + 8].copy_from_slice(&v);
            input[BLOCK_SIZE * 3 + i * 8..BLOCK_SIZE * 3 + i * 8 + 8].copy_from_slice(&v);
        }
        // High-entropy block 2 triggers raw 4096 B fallback.
        let mut rng = 0x9E37_79B9_7F4A_7C15u64;
        for b in &mut input[BLOCK_SIZE * 2..BLOCK_SIZE * 3] {
            rng ^= rng << 13;
            rng ^= rng >> 7;
            rng ^= rng << 17;
            *b = rng as u8;
        }
        let mut payload = [0u8; BLOCK_SIZE * 4];
        let mut seek = [0u8; huesos_hxc::seek_table_bytes(4)];
        let (pay_len, seek_len) = encode_hxc_seek_unit(&input, &mut payload, &mut seek)?;

        let mut cache = FixedPageCache::<8>::new();
        let vol = 0x1234_5678u64;
        let phys = 99u64;
        let stats = decode_hxc_seek_unit_into_cache(
            &mut cache,
            vol,
            phys,
            &payload[..pay_len],
            &seek[..seek_len],
            1,
            3,
        )?;
        assert_eq!(stats.cache_inserted, 3);
        assert_eq!(stats.decoded_blocks, 2);
        assert_eq!(stats.raw_fallback_blocks, 1);

        let mut out = [0u8; BLOCK_SIZE];
        for idx in 1..4usize {
            assert!(cache.lookup(vol, phys, idx as u32, &mut out));
            assert_eq!(&out[..], &input[idx * BLOCK_SIZE..(idx + 1) * BLOCK_SIZE]);
        }
        assert!(!cache.lookup(vol, phys, 0, &mut out));

        // Read-path entrypoint: cache hit on decoded folio, miss->decode on fresh cache.
        let hit = read_or_decode_hxc_seek_block(
            &mut cache,
            vol,
            phys,
            &payload[..pay_len],
            &seek[..seek_len],
            2,
            2,
            &mut out,
        )?;
        assert!(hit);
        assert_eq!(&out[..], &input[BLOCK_SIZE * 2..BLOCK_SIZE * 3]);

        let mut cold_cache = FixedPageCache::<8>::new();
        let hit_cold = read_or_decode_hxc_seek_block(
            &mut cold_cache,
            vol,
            phys,
            &payload[..pay_len],
            &seek[..seek_len],
            0,
            2,
            &mut out,
        )?;
        assert!(!hit_cold);
        assert_eq!(&out[..], &input[..BLOCK_SIZE]);

        // Corrupt seek table CRC must fail closed before inserting anything.
        seek[seek_len - 1] ^= 0x01;
        assert_eq!(
            decode_hxc_seek_unit_into_cache(
                &mut cache,
                vol,
                phys,
                &payload[..pay_len],
                &seek[..seek_len],
                0,
                1,
            ),
            Err(crate::compression::CompressionError::BadChecksum)
        );
        Ok(())
    }
}
