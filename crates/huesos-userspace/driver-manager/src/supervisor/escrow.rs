//! Generation-Badged Escrow for supervisor restart/re-bind.
//!
//! The restart budget alone is not enough: `forward_pending_resources`
//! *consumes* the pci-manager bucket on first launch, so a relaunched
//! generation used to start with no resource handles at all (and the
//! win64/snd/eth RO leases were `take()`n exactly once, making their
//! relaunch gates unsatisfiable). Escrow fixes the re-bind half: the
//! supervisor keeps a duplicate of every forwarded handle, badged by
//! the generation it was deposited under, and hands *duplicates of
//! the retained handles* to later generations — zero re-minting, zero
//! VMO re-allocation, zero copies of payload bytes.
//!
//! Badging discipline:
//! * `deposit` replaces any previous entry for `(driver, label)` — a
//!   freshly minted bucket from pci-manager always wins over escrow.
//! * `take` duplicates the retained handle (`SAME_RIGHTS`); the
//!   retained original never leaves the supervisor.
//! * Entries are dropped only by replacement (fresh bucket supersedes)
//!   — a dead generation does not invalidate its escrow, because the
//!   underlying device objects (BAR windows, DMA pools, IRQ handles)
//!   are pci-manager-owned and outlive any one driver generation;
//!   lease *authority* is still governed by the separate RW lease
//!   lifecycle (`revoke_driver_lease`).

use super::*;

/// One supervisor-retained duplicateable handle.
pub(super) struct EscrowEntry {
    driver: String,
    label: String,
    generation: u64,
    handle: Handle,
}

/// One supervisor-retained zero-alloc VMO (created once, duplicated
/// per consumer generation — never re-created or copied).
pub(super) struct EscrowVmoEntry {
    name: String,
    generation: u64,
    vmo: Vmo,
}

impl DriverManager {
    /// Generation counter used as the escrow badge for `driver`
    /// (0 for drivers without a tracked generation counter).
    fn escrow_generation_for(&self, driver: &str) -> u64 {
        match driver {
            "net-service" => self.net_generation,
            "wlan-service" => self.wlan_generation,
            "btl-service" => self.btl_generation,
            "audio-service" => self.audio_generation,
            "driver-host-snd" => self.snd_generation,
            "driver-host-eth" => self.eth_generation,
            "driver-host-win64" => self.win64_generation,
            _ => 0,
        }
    }

    /// Retain a duplicate of `handle` under `(driver, label)`,
    /// badged with the driver's current generation. Replacement is
    /// silent-by-design: a fresh deposit supersedes the old entry
    /// (whose retained handle is dropped here).
    pub(super) fn escrow_deposit(&mut self, driver: &str, label: &[u8], handle: &Handle) {
        let Ok(dup) = handle.duplicate(huesos_abi::rights::SAME_RIGHTS) else {
            return;
        };
        let label = String::from_utf8_lossy(label).into_owned();
        let generation = self.escrow_generation_for(driver);
        if let Some(slot) = self
            .escrow
            .iter_mut()
            .find(|e| e.driver == driver && e.label == label)
        {
            slot.generation = generation;
            slot.handle = dup;
            return;
        }
        self.escrow.push(EscrowEntry {
            driver: String::from(driver),
            label,
            generation,
            handle: dup,
        });
    }

    /// Duplicate of the retained handle for `(driver, label)`, if any.
    pub(super) fn escrow_take(&mut self, driver: &str, label: &[u8]) -> Option<Handle> {
        let label = String::from_utf8_lossy(label);
        let entry = self
            .escrow
            .iter()
            .find(|e| e.driver == driver && e.label == label.as_ref())?;
        entry.handle.duplicate(huesos_abi::rights::SAME_RIGHTS).ok()
    }

    /// `(label, handle-duplicate)` pairs retained for `driver`, for
    /// escrow re-forwarding when no fresh bucket exists. DMA-pool
    /// entries keep their `:dma:` labels so the caller re-binds them
    /// to the new lease generation exactly like bucket entries.
    pub(super) fn escrow_replay(&self, driver: &str) -> Vec<(Vec<u8>, Handle)> {
        let mut out = Vec::new();
        for entry in &self.escrow {
            if entry.driver != driver {
                continue;
            }
            if let Ok(dup) = entry.handle.duplicate(huesos_abi::rights::SAME_RIGHTS) {
                out.push((entry.label.clone().into_bytes(), dup));
            }
        }
        out
    }

    /// Number of retained handles for `driver` (diagnostics/logs).
    #[allow(dead_code)]
    pub(super) fn escrow_count(&self, driver: &str) -> usize {
        self.escrow.iter().filter(|e| e.driver == driver).count()
    }

    /// Retain `vmo` under `name`, badged by `generation` (replaces any
    /// previous entry; the old VMO is dropped).
    pub(super) fn escrow_put_vmo(&mut self, name: &str, generation: u64, vmo: Vmo) {
        if let Some(slot) = self.escrow_vmos.iter_mut().find(|e| e.name == name) {
            slot.generation = generation;
            slot.vmo = vmo;
            return;
        }
        self.escrow_vmos.push(EscrowVmoEntry {
            name: String::from(name),
            generation,
            vmo,
        });
    }

    /// The retained VMO for `name` whose badge matches `generation`
    /// (stale-generation VMOs are never handed out).
    pub(super) fn escrow_vmo(&self, name: &str, generation: u64) -> Option<&Vmo> {
        self.escrow_vmos
            .iter()
            .find(|e| e.name == name && e.generation == generation)
            .map(|e| &e.vmo)
    }
}
