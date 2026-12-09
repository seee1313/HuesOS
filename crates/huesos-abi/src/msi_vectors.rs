//! Pre-routed PCI MSI/MSI-X vector allocation constants (AP-25, bare-metal).
//!
//! Four places used to carry their own idea of "which vectors may a device
//! use": the IDT installer in `huesos-arch`, the `pci-manager` vector
//! allocator, the MSI/MSI-X planner in `huesos-pci`, and the
//! `InterruptCreateForResource` syscall gate. They disagreed, and the
//! disagreement is a bare-metal boot killer:
//!
//! * the IDT installs handlers only for [`PCI_MSI_VECTOR_BASE`] `..=`
//!   [`PCI_MSI_VECTOR_LAST`];
//! * the syscall gate refused anything outside the same window;
//! * the planner only checked that the window would not wrap past `0x100`;
//! * the `pci-manager` allocator handed out windows with an unconditional
//!   `fetch_add`.
//!
//! On a laptop the third and fourth disagreeing with the first two is exactly
//! what happens once two devices are bound: the second device's vectors land
//! above [`PCI_MSI_VECTOR_LAST`], the IDT has nothing there, and the
//! DriverHost dies in `Interrupt::create_from_resource` with `NotSupported`
//! before it ever tries the polling fallback. Whether that hits NVMe, xHCI or
//! the integrated NIC depends only on PCI bus/device/function order, which is
//! why different machines lost different drivers.
//!
//! Keeping the numbers in one `no_std` module lets `huesos-arch`,
//! `huesos-pci`, `huesos-syscalls` and ring-3 `pci-manager` share them.

/// First vector reserved for PCI MSI/MSI-X delivery.
pub const PCI_MSI_VECTOR_BASE: u32 = 0xD0;
/// Number of contiguous vectors the kernel installs IDT handlers for.
///
/// `0xD0..=0xE7` (24 vectors) is the historical HuesOS window; the vector
/// immediately after it (`0xE8`) is deliberately *not* installed so a stray
/// MSI from an unclaimed device lands in the spurious-vector path instead of
/// being acknowledged as somebody's interrupt.
pub const PCI_MSI_VECTOR_COUNT: u32 = 24;
/// Last vector the IDT installs and the syscall gate accepts, inclusive.
pub const PCI_MSI_VECTOR_LAST: u32 = PCI_MSI_VECTOR_BASE + PCI_MSI_VECTOR_COUNT - 1;
/// Upper bound on vectors handed to one device.
///
/// 24 total, 4 devices x 6 > 24, so no single device may claim the whole
/// window: a device that asks for more than this is planned with this many and
/// everything past it is polling/INTx territory.
pub const PCI_MSI_MAX_VECTORS_PER_DEVICE: u32 = 8;

/// True when `vector` is one the kernel can actually deliver.
pub const fn is_pci_msi_vector(vector: u32) -> bool {
    vector >= PCI_MSI_VECTOR_BASE && vector <= PCI_MSI_VECTOR_LAST
}

/// True when `[base, base + count)` lies entirely inside the delivered window.
pub const fn pci_msi_window_fits(base: u32, count: u32) -> bool {
    if count == 0 {
        return false;
    }
    match base.checked_add(count) {
        // `end` is exclusive: the last delivered vector is `PCI_MSI_VECTOR_LAST`.
        Some(end) => end <= PCI_MSI_VECTOR_LAST + 1,
        None => false,
    }
}

/// Bump allocator over the delivered window, shared by `pci-manager`.
///
/// Deliberately a plain value (not a global): the caller owns the cursor, so
/// tests can drive the exact exhaustion behaviour and the manager's single
/// thread has no lock to forget.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PciMsiVectorAllocator {
    next: u32,
}

impl PciMsiVectorAllocator {
    /// A fresh allocator starting at [`PCI_MSI_VECTOR_BASE`].
    pub const fn new() -> Self {
        Self {
            next: PCI_MSI_VECTOR_BASE,
        }
    }

    /// First vector not yet handed out.
    pub const fn next(&self) -> u32 {
        self.next
    }

    /// Vectors still available in the delivered window.
    pub const fn remaining(&self) -> u32 {
        match (PCI_MSI_VECTOR_LAST + 1).checked_sub(self.next) {
            Some(left) => left,
            None => 0,
        }
    }

    /// Reserve `want` contiguous vectors, clamped to
    /// [`PCI_MSI_MAX_VECTORS_PER_DEVICE`] and to what is left.
    ///
    /// Returns the base vector and the count actually granted, or `None` when
    /// the window is exhausted. A `None` here is the *designed* path to
    /// polling/INTx, not an error: the caller must fall back rather than mint
    /// a vector the kernel cannot deliver.
    pub fn allocate(&mut self, want: u32) -> Option<(u32, u32)> {
        let want = want.min(PCI_MSI_MAX_VECTORS_PER_DEVICE);
        let available = self.remaining().min(want);
        if available == 0 {
            return None;
        }
        let base = self.next;
        self.next = base + available;
        Some((base, available))
    }
}

impl Default for PciMsiVectorAllocator {
    fn default() -> Self {
        Self::new()
    }
}

/// Lock-free, process-global version of [`PciMsiVectorAllocator`].
///
/// `pci-manager` binds devices from a `for` loop over the topology, so a
/// `static` cursor is the natural home for "what is left". A CAS loop keeps
/// it allocation-free and safe if the manager ever grows a helper thread,
/// without dragging in a mutex or thread-local storage.
#[derive(Debug)]
pub struct PciMsiVectorWindow {
    next: core::sync::atomic::AtomicU32,
}

impl PciMsiVectorWindow {
    /// A window starting at [`PCI_MSI_VECTOR_BASE`].
    pub const fn new() -> Self {
        Self {
            next: core::sync::atomic::AtomicU32::new(PCI_MSI_VECTOR_BASE),
        }
    }

    /// Reserve up to [`PCI_MSI_MAX_VECTORS_PER_DEVICE`] vectors.
    ///
    /// Returns `(base, count)` or `None` when the window is exhausted. `None`
    /// is the designed fallback to INTx/polling, never an error.
    pub fn allocate(&self, want: u32) -> Option<(u32, u32)> {
        use core::sync::atomic::Ordering;
        let want = want.min(PCI_MSI_MAX_VECTORS_PER_DEVICE);
        if want == 0 {
            return None;
        }
        let mut current = self.next.load(Ordering::Relaxed);
        loop {
            let available = match (PCI_MSI_VECTOR_LAST + 1).checked_sub(current) {
                Some(left) => left.min(want),
                None => 0,
            };
            if available == 0 {
                return None;
            }
            match self.next.compare_exchange_weak(
                current,
                current + available,
                Ordering::AcqRel,
                Ordering::Relaxed,
            ) {
                Ok(_) => return Some((current, available)),
                Err(observed) => current = observed,
            }
        }
    }

    /// Vectors not yet handed out.
    pub fn remaining(&self) -> u32 {
        let next = self.next.load(core::sync::atomic::Ordering::Relaxed);
        (PCI_MSI_VECTOR_LAST + 1).saturating_sub(next)
    }
}

impl Default for PciMsiVectorWindow {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn window_is_the_idt_window() {
        assert_eq!(PCI_MSI_VECTOR_BASE, 0xD0);
        assert_eq!(PCI_MSI_VECTOR_LAST, 0xE7);
        assert!(is_pci_msi_vector(0xD0));
        assert!(is_pci_msi_vector(0xE7));
        // The two boundaries that used to be accepted by the planner and
        // rejected by the IDT/syscall gate.
        assert!(!is_pci_msi_vector(0xE8));
        assert!(!is_pci_msi_vector(0x100));
        assert!(!is_pci_msi_vector(0xD0 - 1));
    }

    #[test]
    fn window_fit_rejects_the_old_wrap_past_e7() {
        assert!(pci_msi_window_fits(0xD0, 24));
        assert!(pci_msi_window_fits(0xE7, 1));
        // Previously accepted because it only had to be <= 0x100.
        assert!(!pci_msi_window_fits(0xE0, 16));
        assert!(!pci_msi_window_fits(0xE8, 1));
        assert!(!pci_msi_window_fits(0xD0, 0));
        assert!(!pci_msi_window_fits(u32::MAX, 1));
    }

    #[test]
    fn allocator_clamps_per_device_and_never_leaves_the_window() {
        let mut alloc = PciMsiVectorAllocator::new();
        // A request larger than the per-device cap is clamped, not refused.
        assert_eq!(
            alloc.allocate(16),
            Some((0xD0, PCI_MSI_MAX_VECTORS_PER_DEVICE))
        );
        assert_eq!(alloc.next(), 0xD8);
        assert_eq!(alloc.allocate(4), Some((0xD8, 4)));
        assert_eq!(alloc.allocate(4), Some((0xDC, 4)));
        assert_eq!(alloc.allocate(4), Some((0xE0, 4)));
        assert_eq!(alloc.allocate(4), Some((0xE4, 4)));
        // Window is now exhausted: 0xE8 would be outside the IDT table.
        assert_eq!(alloc.allocate(4), None);
        assert_eq!(alloc.remaining(), 0);
    }

    #[test]
    fn allocator_grants_the_tail_partially() {
        // Start one short of the end of the window and ask for a full
        // per-device grant: the allocator hands out the single remaining
        // vector rather than refusing, so the device still gets an interrupt.
        let mut tail = PciMsiVectorAllocator { next: 0xE7 };
        assert_eq!(
            tail.allocate(PCI_MSI_MAX_VECTORS_PER_DEVICE),
            Some((0xE7, 1))
        );
        assert_eq!(tail.remaining(), 0);
        assert_eq!(tail.allocate(1), None);
    }

    #[test]
    fn allocator_exhausts_after_the_whole_window() {
        let mut alloc = PciMsiVectorAllocator::new();
        let mut granted = 0u32;
        while let Some((_, count)) = alloc.allocate(PCI_MSI_MAX_VECTORS_PER_DEVICE) {
            granted += count;
        }
        assert_eq!(granted, PCI_MSI_VECTOR_COUNT);
        assert_eq!(alloc.remaining(), 0);
    }

    #[test]
    fn global_window_never_escapes_the_abi_range() {
        // Fresh window per test: the atomic is per-instance, not global state
        // shared across tests.
        let window = PciMsiVectorWindow::new();
        let mut granted = 0u32;
        while let Some((base, count)) = window.allocate(PCI_MSI_MAX_VECTORS_PER_DEVICE) {
            assert!(pci_msi_window_fits(base, count));
            assert!(is_pci_msi_vector(base + count - 1));
            granted += count;
        }
        assert_eq!(granted, PCI_MSI_VECTOR_COUNT);
        assert_eq!(window.remaining(), 0);
        assert_eq!(window.allocate(1), None);
    }

    #[test]
    fn every_grant_is_inside_the_delivered_window() {
        let mut alloc = PciMsiVectorAllocator::new();
        while let Some((base, count)) = alloc.allocate(PCI_MSI_MAX_VECTORS_PER_DEVICE) {
            assert!(pci_msi_window_fits(base, count));
            assert!(is_pci_msi_vector(base));
            assert!(is_pci_msi_vector(base + count - 1));
        }
    }
}
