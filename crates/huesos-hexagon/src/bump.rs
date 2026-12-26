//! Per-Frame Ring / Bump VMO arena.
//!
//! The whole frame's temporary geometry (HCF strip slices, wide-tile
//! bins, composite spans) is written linearly by bumping
//! `offset += size` into a preallocated `VMO` slice. After `present`
//! (VSync) the offset is `store(0)` — one instruction, zero
//! fragmentation, zero `malloc/free`, 100% cache-local.
//!
//! On HuesOS the backing is a `VMO` Capability; on the host it is a
//! `&mut [u8]`. Same API, host-testable without QEMU.
//! No unsafe, no heap in the hot path.

/// Bump arena over a fixed slice. Single-writer per frame; shard to
/// per-core arenas when `wide tiles` are sharded across cores.
#[derive(Debug)]
pub struct BumpArena<'a> {
    buf: &'a mut [u8],
    offset: usize,
}

impl<'a> BumpArena<'a> {
    pub fn new(buf: &'a mut [u8]) -> Self {
        Self { buf, offset: 0 }
    }

    /// Capacity in bytes.
    pub fn capacity(&self) -> usize {
        self.buf.len()
    }

    /// Used bytes.
    pub fn used(&self) -> usize {
        self.offset
    }

    /// Remaining bytes.
    pub fn remaining(&self) -> usize {
        self.buf.len().saturating_sub(self.offset)
    }

    /// Reset to 0 — called once per VSync.
    pub fn reset(&mut self) {
        self.offset = 0;
    }

    /// Allocate `size` bytes aligned to `align` (power of two). Returns
    /// a disjoint `&mut [u8]` slice or `None` when out of memory
    /// (caller must `frame_drop`). Safe, no unsafe needed.
    pub fn alloc(&mut self, size: usize, align: usize) -> Option<&mut [u8]> {
        if size == 0 {
            return Some(&mut []);
        }
        let align = align.max(1);
        // align must be power of two; if not, round up to next pow2 for safety
        let align = if align.is_power_of_two() {
            align
        } else {
            align.next_power_of_two()
        };
        let cur = self.offset;
        let aligned = (cur + align - 1) & !(align - 1);
        let end = aligned.checked_add(size)?;
        if end > self.buf.len() {
            return None;
        }
        self.offset = end;
        // Safe mutable borrow of the exact range — disjoint from prior allocs
        // because offset only moves forward and we hold &mut self.
        Some(&mut self.buf[aligned..end])
    }

    /// Snapshot of the whole used prefix (for `present` checksum).
    pub fn used_slice(&self) -> &[u8] {
        &self.buf[..self.offset]
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bump_basic() {
        let mut backing = [0u8; 64];
        let mut arena = BumpArena::new(&mut backing);
        assert_eq!(arena.capacity(), 64);
        assert_eq!(arena.used(), 0);
        {
            let a = arena.alloc(16, 8).unwrap();
            a.fill(0xAA);
        }
        assert_eq!(arena.used(), 16);
        {
            let b = arena.alloc(8, 8).unwrap();
            assert_eq!(b.len(), 8);
        }
        assert_eq!(arena.used(), 24);
        arena.reset();
        assert_eq!(arena.used(), 0);
        {
            let c = arena.alloc(64, 1).unwrap();
            assert_eq!(c.len(), 64);
        }
        assert!(arena.alloc(1, 1).is_none());
    }

    #[test]
    fn bump_align() {
        let mut backing = [0u8; 32];
        let mut arena = BumpArena::new(&mut backing);
        let a_len = {
            let a = arena.alloc(1, 1).unwrap();
            a.len()
        };
        assert_eq!(a_len, 1);
        let b_ptr = {
            let b = arena.alloc(4, 8).unwrap();
            b.as_ptr() as usize
        };
        assert_eq!(b_ptr % 8, 0);
    }

    #[test]
    fn bump_zero() {
        let mut backing = [0u8; 8];
        let mut arena = BumpArena::new(&mut backing);
        let z = arena.alloc(0, 1).unwrap();
        assert_eq!(z.len(), 0);
        assert_eq!(arena.used(), 0);
    }
}
