//! Shared resource-grant value type for driver manifests.
//!
//! Driver manifests are HIVE files now (`/manifests/drivers.hcr`,
//! hives/drivers/drivers.hrl): init mints grants from them with the
//! allocation-free bootux walker, driver-manager reads them with
//! `huesos-hive`. This module only carries the [`ResourceGrant`]
//! value both sides mint/transfer, so the wire form stays in one place.

use huesos_abi::ResourceKindAbi;

/// Maximum number of resource grants a single manifest may declare.
pub const MAX_RESOURCE_GRANTS: usize = 8;

/// One resource grant read from a manifest.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ResourceGrant {
    /// Kind of resource.
    pub kind: ResourceKindAbi,
    /// Inclusive lower bound of the range.
    pub base: u64,
    /// Length of the range in `kind`-native units.
    pub len: u64,
    /// `true` for exclusive-allocation grants; `false` for shared.
    pub exclusive: bool,
}
