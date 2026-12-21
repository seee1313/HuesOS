//! Isolated full-uACPI Ring-3 build scaffold.
//!
//! This crate deliberately compiles the complete pinned uACPI source set
//! separately from the kernel's permanent `UACPI_BAREBONES_MODE` crate. AP-4
//! activates process-local primitives; AP-5 adds only read-only translation
//! from an installed archive-v2 VMO; AP-10 activates the PCI_CONFIG
//! callback family behind the dedicated mediated channel (opaque handles,
//! reads only, writes hard-denied). It grants no raw physical map,
//! SystemIO, SystemMemory, interrupt, reset, or power authority. Later AP
//! stages replace callback families only after their capability protocols
//! and negative tests exist.

#![no_std]
#![warn(missing_docs)]

extern crate alloc;

mod archive;
mod broker;
mod ec_host;
pub mod namespace;
mod pci;
pub mod power;
mod primitives;
pub mod roots;
pub mod work;

pub use archive::{install_archive, ArchiveInstallError, ArchiveMappingInfo};
pub use broker::{broker_installed, had_degraded_opregion, install_broker};
pub use ec_host::install as install_ec_host;
pub use pci::{
    install_or_refresh_pci_mediation, install_pci_mediation, pci_mediation_installed,
    run_mediation_self_test,
};
pub use primitives::dispatch_suppressed;

/// Pinned vendored uACPI revision compiled by this runtime scaffold
/// (tag 7.0.0, matching `third_party/uacpi/UPSTREAM`).
pub const UPSTREAM_REVISION: &str = "686a9a52d9ad72690406d7cada82801377d5e2fa";

/// Whether any privileged host callback is active in this build stage.
///
/// AP-10 makes this `true`: the PCI_CONFIG family performs mediated
/// configuration reads. It is a review aid, not an authorization
/// predicate; actual authority is always enforced by kernel
/// handles/brokers (the mediation channel and the PCI Manager).
pub const fn privileged_callbacks_enabled() -> bool {
    true
}

/// Build-stage identity used in diagnostics and tests.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RuntimeStage {
    /// Process-local primitives and archive-only table translation are ready;
    /// every hardware callback remains denied or unavailable.
    ArchiveMapReady,
    /// PCI_CONFIG callbacks perform mediated reads through the private
    /// ACPI ↔ PCI channel; every write is hard-denied.
    PciMediationReady,
}

/// Return the current immutable runtime build stage.
pub const fn runtime_stage() -> RuntimeStage {
    RuntimeStage::PciMediationReady
}

#[cfg(test)]
mod tests {
    use super::UPSTREAM_REVISION;

    #[test]
    fn upstream_revision_matches_vendored_marker() {
        let marker = include_str!("../../../../third_party/uacpi/UPSTREAM");
        assert!(marker.contains(UPSTREAM_REVISION), "marker mismatch");
    }
}
