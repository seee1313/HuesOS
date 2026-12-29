//! Phase 3: SWIOTLB bounce-buffer pool for DMA through IOVA translation.
//!
//! When a device (or its IOMMU domain) cannot DMA to the caller's buffer
//! directly, data is staged through a bounce slot: the host copies in, the
//! device DMAs to/from the slot's IOVA, and the host copies back out. This is
//! the fixed-capacity, zero-`unsafe` core of that mechanism: slots carry a
//! generation so stale handles (double-release, use-after-free) are detected
//! instead of corrupting a recycled buffer.

/// Number of bounce slots in the pool.
pub const MAX_BOUNCE_SLOTS: usize = 8;
/// Bytes per bounce slot (one 4 KiB page).
pub const BOUNCE_SLOT_BYTES: usize = 4096;

/// SWIOTLB errors.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SwiotlbError {
    /// Payload exceeds one bounce slot.
    TooLarge,
    /// No free slot in the pool.
    Exhausted,
    /// Handle does not refer to a live allocation (stale or forged).
    StaleHandle,
}

/// Handle to one live bounce allocation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BounceHandle {
    pub slot: usize,
    pub generation: u32,
    /// Bounce IOVA the device should target: `base + slot * SLOT_BYTES`.
    pub iova: u64,
    pub len: usize,
}

#[derive(Debug, Clone, Copy)]
struct BounceSlot {
    generation: u32,
    used: bool,
}

/// Fixed SWIOTLB bounce pool (8 x 4 KiB slots).
#[derive(Debug, Clone)]
pub struct SwiotlbPool {
    slots: [[u8; BOUNCE_SLOT_BYTES]; MAX_BOUNCE_SLOTS],
    meta: [BounceSlot; MAX_BOUNCE_SLOTS],
    iova_base: u64,
}

impl SwiotlbPool {
    /// Create a pool whose slot `i` is DMA-visible at `iova_base + i * 4096`.
    pub fn new(iova_base: u64) -> Self {
        Self {
            slots: [[0u8; BOUNCE_SLOT_BYTES]; MAX_BOUNCE_SLOTS],
            meta: [BounceSlot {
                generation: 0,
                used: false,
            }; MAX_BOUNCE_SLOTS],
            iova_base,
        }
    }

    pub fn active_count(&self) -> usize {
        self.meta.iter().filter(|s| s.used).count()
    }

    pub fn free_count(&self) -> usize {
        MAX_BOUNCE_SLOTS - self.active_count()
    }

    fn live_slot(&self, handle: BounceHandle) -> Result<usize, SwiotlbError> {
        match self.meta.get(handle.slot) {
            Some(s) if s.used && s.generation == handle.generation => Ok(handle.slot),
            _ => Err(SwiotlbError::StaleHandle),
        }
    }

    /// Copy `data` into a free slot and return its handle (device-visible).
    pub fn alloc_bounce(&mut self, data: &[u8]) -> Result<BounceHandle, SwiotlbError> {
        if data.len() > BOUNCE_SLOT_BYTES {
            return Err(SwiotlbError::TooLarge);
        }
        for (i, meta) in self.meta.iter_mut().enumerate() {
            if !meta.used {
                meta.generation = meta.generation.wrapping_add(1).max(1);
                meta.used = true;
                let slot_bytes = &mut self.slots[i];
                slot_bytes[..data.len()].copy_from_slice(data);
                return Ok(BounceHandle {
                    slot: i,
                    generation: meta.generation,
                    iova: self.iova_base + (i as u64) * (BOUNCE_SLOT_BYTES as u64),
                    len: data.len(),
                });
            }
        }
        Err(SwiotlbError::Exhausted)
    }

    /// Current device-visible contents (`len` bytes) of a live bounce slot.
    pub fn bounce_view(&self, handle: BounceHandle) -> Result<&[u8], SwiotlbError> {
        let slot = self.live_slot(handle)?;
        Ok(&self.slots[slot][..handle.len.min(BOUNCE_SLOT_BYTES)])
    }

    /// Refresh a slot from the host buffer before handing it to the device
    /// again (`sync_for_device` direction: host -> bounce).
    pub fn copy_in(&mut self, handle: BounceHandle, data: &[u8]) -> Result<(), SwiotlbError> {
        let slot = self.live_slot(handle)?;
        if data.len() > BOUNCE_SLOT_BYTES {
            return Err(SwiotlbError::TooLarge);
        }
        self.slots[slot][..data.len()].copy_from_slice(data);
        Ok(())
    }

    /// Copy device-written contents back to the host (`sync_for_cpu`).
    pub fn copy_out(&self, handle: BounceHandle, dest: &mut [u8]) -> Result<(), SwiotlbError> {
        let view = self.bounce_view(handle)?;
        if dest.len() < view.len() {
            return Err(SwiotlbError::TooLarge);
        }
        dest[..view.len()].copy_from_slice(view);
        Ok(())
    }

    /// Simulate device writes into the slot (host adapter performs the real
    /// DMA); used by tests to model the device half of the roundtrip.
    pub fn device_write(
        &mut self,
        handle: BounceHandle,
        offset: usize,
        data: &[u8],
    ) -> Result<(), SwiotlbError> {
        let slot = self.live_slot(handle)?;
        let end = offset
            .checked_add(data.len())
            .ok_or(SwiotlbError::TooLarge)?;
        if end > BOUNCE_SLOT_BYTES {
            return Err(SwiotlbError::TooLarge);
        }
        self.slots[slot][offset..end].copy_from_slice(data);
        Ok(())
    }

    /// Release a slot. The generation bump on next alloc makes this handle
    /// (and any stale copies) permanently invalid.
    pub fn release(&mut self, handle: BounceHandle) -> Result<(), SwiotlbError> {
        let slot = self.live_slot(handle)?;
        self.meta[slot].used = false;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const IOVA_BASE: u64 = 0x0000_8000_0000;

    #[test]
    fn swiotlb_roundtrip_and_release() {
        let mut pool = SwiotlbPool::new(IOVA_BASE);
        let Ok(h) = pool.alloc_bounce(b"hello dma") else {
            return;
        };
        assert_eq!(h.iova, IOVA_BASE + (h.slot as u64) * 4096);
        assert_eq!(h.len, 9);
        assert_eq!(pool.bounce_view(h), Ok(&b"hello dma"[..]));
        assert_eq!(pool.active_count(), 1);

        // Device writes, host copies back out (handle len stays 9).
        assert_eq!(pool.device_write(h, 0, b"HELLO"), Ok(()));
        let mut out = [0u8; 16];
        assert_eq!(pool.copy_out(h, &mut out), Ok(()));
        assert_eq!(&out[..9], b"HELLO dma");

        // Refresh from host buffer (sync_for_device direction).
        assert_eq!(pool.copy_in(h, b"reset"), Ok(()));
        assert_eq!(pool.bounce_view(h), Ok(&b"reset dma"[..]));

        // Release invalidates the handle for good.
        assert_eq!(pool.release(h), Ok(()));
        assert_eq!(pool.active_count(), 0);
        assert_eq!(pool.bounce_view(h), Err(SwiotlbError::StaleHandle));
        assert_eq!(pool.release(h), Err(SwiotlbError::StaleHandle));
    }

    #[test]
    fn swiotlb_limits_stale_handles_and_exhaustion() {
        let mut pool = SwiotlbPool::new(IOVA_BASE);
        let big = [7u8; BOUNCE_SLOT_BYTES + 1];
        assert_eq!(pool.alloc_bounce(&big), Err(SwiotlbError::TooLarge));

        let Ok(first) = pool.alloc_bounce(b"one") else {
            return;
        };
        assert_eq!(pool.release(first), Ok(()));
        let Ok(second) = pool.alloc_bounce(b"two") else {
            return;
        };
        // Same slot recycled with a bumped generation: old handle is stale.
        assert_eq!(second.slot, first.slot);
        assert_ne!(second.generation, first.generation);
        assert_eq!(pool.bounce_view(first), Err(SwiotlbError::StaleHandle));
        assert_eq!(pool.bounce_view(second), Ok(&b"two"[..]));

        // Forged handle (slot out of range) is rejected, never indexed blindly.
        let forged = BounceHandle {
            slot: 99,
            generation: 1,
            iova: IOVA_BASE,
            len: 1,
        };
        assert_eq!(pool.bounce_view(forged), Err(SwiotlbError::StaleHandle));

        // Fill the remaining slots: next allocation exhausts cleanly.
        let mut held = 1usize;
        while pool.alloc_bounce(b"x").is_ok() {
            held += 1;
        }
        assert_eq!(held, MAX_BOUNCE_SLOTS);
        assert_eq!(pool.alloc_bounce(b"x"), Err(SwiotlbError::Exhausted));
        assert_eq!(pool.free_count(), 0);
    }
}
