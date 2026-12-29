//! Dynamic service registry owned by DriverManager (Driver Manager v2).
//!
//! Phase 3 replaced the fixed `[Option<ServiceEntry>; MAX_SERVICES]` table
//! (16 slots, silently dropping services past the cap) with a growable
//! `Vec`, and backed host selection by [`DriverIndex`](crate::driver_index)
//! so imported Windows `.sys` drivers can register as `fallback` candidates
//! behind native hosts (`native > win-sys` precedence, enforced by the
//! index — see `driver_index.rs`).

use alloc::vec::Vec;

use crate::driver_index::{DriverIndex, DriverKind};
use crate::manifest::{DriverHostManifest, DRIVER_HOSTS};

/// Runtime service state.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum ServiceState {
    /// Service is known from manifest but not online yet.
    Offline,
    /// Service provider reported ready.
    Online,
    /// Service provider reported failure.
    Failed,
}

/// One registered service entry.
#[derive(Clone, Copy)]
pub struct ServiceEntry {
    /// Service name.
    pub name: &'static str,
    /// Owning DriverHost name.
    pub host: &'static str,
    /// Runtime state.
    pub state: ServiceState,
}

/// Dynamic service registry (no fixed capacity).
pub struct ServiceRegistry {
    services: Vec<ServiceEntry>,
    index: DriverIndex,
}

impl ServiceRegistry {
    /// Empty registry; populate from manifests or dynamically.
    pub const fn new() -> Self {
        Self {
            services: Vec::new(),
            index: DriverIndex::new(),
        }
    }

    /// Number of registered services.
    #[allow(dead_code)] // Phase 4 importer / supervisor selection wiring
    pub fn service_count(&self) -> usize {
        self.services.len()
    }

    /// Populate from `DRIVER_HOSTS` manifest table. Each host also enters
    /// the driver-index as a native (non-fallback) candidate keyed by its
    /// host name, so Phase 4 `.sys` imports can register behind it.
    pub fn populate_from_manifests(&mut self) {
        let mut host_idx = 0;
        while host_idx < DRIVER_HOSTS.len() {
            self.add_host(DRIVER_HOSTS[host_idx]);
            let host = DRIVER_HOSTS[host_idx];
            self.index
                .register(host.name, host.name, DriverKind::Native, 0, false);
            host_idx += 1;
        }
    }

    /// Register an imported Windows `.sys` driver as a fallback candidate
    /// behind whatever native host owns `device_key` (Phase 4 importer hook).
    #[allow(dead_code)] // Phase 4 importer / supervisor selection wiring
    pub fn register_win_sys_driver(&mut self, device_key: &str, driver_id: &str, priority: i32) {
        self.index
            .register(device_key, driver_id, DriverKind::WinSys, priority, true);
    }

    /// Best driver id for `device_key` by index precedence
    /// (`native > win-sys`, priority, registration order).
    #[allow(dead_code)] // Phase 4 importer / supervisor selection wiring
    pub fn select_host(&self, device_key: &str) -> Option<&str> {
        self.index.select(device_key).map(|e| e.driver_id.as_str())
    }

    /// Best *available* driver id for `device_key`: same precedence ladder
    /// as [`ServiceRegistry::select_host`], but entries whose driver id the
    /// `available` predicate rejects are skipped. The supervisor passes a
    /// quarantine-aware predicate (`CrashTracker::is_available` via its
    /// per-host trackers), so a crash-looping win-sys driver parked by the
    /// circuit breaker falls back instead of being reselected.
    #[allow(dead_code)] // Phase 4 wiring: supervisor quarantine selection path
    pub fn select_host_when(
        &self,
        device_key: &str,
        available: impl Fn(&str) -> bool,
    ) -> Option<&str> {
        self.index
            .select_with(device_key, |e| available(&e.driver_id))
            .map(|e| e.driver_id.as_str())
    }

    /// Borrow the underlying driver-index (selection audits/tests).
    #[allow(dead_code)] // Phase 4 importer / supervisor selection wiring
    pub fn driver_index(&self) -> &DriverIndex {
        &self.index
    }

    /// Return the manifest owner for a registered service.
    pub fn owner(&self, name: &str) -> Option<&'static str> {
        self.services
            .iter()
            .find(|service| service.name == name)
            .map(|service| service.host)
    }

    /// Mark a service online.
    pub fn mark_online(&mut self, name: &str) {
        self.set_state(name, ServiceState::Online);
    }

    /// Mark a service failed.
    pub fn mark_failed(&mut self, name: &str) {
        self.set_state(name, ServiceState::Failed);
    }

    /// Return service state by name.
    pub fn state(&self, name: &str) -> Option<ServiceState> {
        self.services
            .iter()
            .find(|service| service.name.as_bytes() == name.as_bytes())
            .map(|service| service.state)
    }

    fn add_host(&mut self, host: DriverHostManifest) {
        for service in host.services {
            self.services.push(ServiceEntry {
                name: service.name,
                host: host.name,
                state: ServiceState::Offline,
            });
        }
    }

    fn set_state(&mut self, name: &str, state: ServiceState) {
        if let Some(service) = self
            .services
            .iter_mut()
            .find(|service| service.name.as_bytes() == name.as_bytes())
        {
            service.state = state;
        }
    }
}
