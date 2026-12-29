//! Driver Manager v2 *driver-index*: dynamic device → driver selection.
//!
//! Replaces the compile-time, fixed-size service table as the source of
//! truth for "which driver owns this device". Entries are registered by
//! device key (PCI `vid:did`, ACPI id, or host/service name for native
//! manifests) and selected by a strict precedence ladder:
//!
//! 1. **Kind precedence:** native HuesOS hosts always outrank imported
//!    Windows `.sys` drivers for the same device (`native > win-sys`,
//!    the Phase 1 non-negotiable rule).
//! 2. **Priority:** higher `priority` wins within a kind.
//! 3. **Registration order:** stable tie-break (earlier wins).
//!
//! `fallback` entries (typically imported `.sys` drivers) only win via
//! [`DriverIndex::select_with`] when every higher-precedence entry is
//! unavailable (e.g. crashed/quarantined), mirroring Fuchsia DFv2's
//! `fallback` semantics without importing its runtime.
//!
//! [`NodeGraph`] is the minimal composite-device DAG: nodes link to a
//! parent (e.g. a USB-C companion amp under a codec), parents must exist
//! before children, and ancestor walks are cycle-checked defensively.

#![allow(dead_code)] // Phase 4 importer/supervisor wiring consumes these APIs

use alloc::string::String;
use alloc::vec::Vec;

/// Driver origin; native hosts always outrank imported `.sys` drivers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DriverKind {
    Native,
    WinSys,
}

impl DriverKind {
    /// Lower wins.
    pub const fn precedence(self) -> u8 {
        match self {
            Self::Native => 0,
            Self::WinSys => 1,
        }
    }
}

/// One registered driver candidate for a device key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DriverIndexEntry {
    pub device_key: String,
    pub driver_id: String,
    pub kind: DriverKind,
    pub priority: i32,
    /// Only selected when higher-precedence entries are unavailable.
    pub fallback: bool,
    seq: u64,
}

impl DriverIndexEntry {
    fn order_key(&self) -> (u8, core::cmp::Reverse<i32>, u64) {
        (
            self.kind.precedence(),
            core::cmp::Reverse(self.priority),
            self.seq,
        )
    }
}

/// Dynamic device → driver index (no fixed capacity).
#[derive(Debug, Clone, Default)]
pub struct DriverIndex {
    entries: Vec<DriverIndexEntry>,
    next_seq: u64,
}

impl DriverIndex {
    pub const fn new() -> Self {
        Self {
            entries: Vec::new(),
            next_seq: 0,
        }
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Register a driver candidate. Re-registering the same
    /// `(device_key, driver_id)` replaces the old entry in place.
    pub fn register(
        &mut self,
        device_key: impl Into<String>,
        driver_id: impl Into<String>,
        kind: DriverKind,
        priority: i32,
        fallback: bool,
    ) {
        let device_key = device_key.into();
        let driver_id = driver_id.into();
        if let Some(old) = self
            .entries
            .iter_mut()
            .find(|e| e.device_key == device_key && e.driver_id == driver_id)
        {
            old.kind = kind;
            old.priority = priority;
            old.fallback = fallback;
            return;
        }
        let seq = self.next_seq;
        self.next_seq = self.next_seq.saturating_add(1);
        self.entries.push(DriverIndexEntry {
            device_key,
            driver_id,
            kind,
            priority,
            fallback,
            seq,
        });
    }

    /// Remove `(device_key, driver_id)`; returns whether it existed.
    pub fn unregister(&mut self, device_key: &str, driver_id: &str) -> bool {
        let before = self.entries.len();
        self.entries
            .retain(|e| !(e.device_key == device_key && e.driver_id == driver_id));
        self.entries.len() != before
    }

    /// All entries for `device_key` in selection order (best first).
    pub fn ordered(&self, device_key: &str) -> Vec<&DriverIndexEntry> {
        let mut hits: Vec<&DriverIndexEntry> = self
            .entries
            .iter()
            .filter(|e| e.device_key == device_key)
            .collect();
        hits.sort_by_key(|e| e.order_key());
        hits
    }

    /// Best entry overall for `device_key`, ignoring availability.
    pub fn select(&self, device_key: &str) -> Option<&DriverIndexEntry> {
        self.ordered(device_key).into_iter().next()
    }

    /// Best *available* entry: walks the precedence ladder (including
    /// `fallback` entries last within their kind tier) and returns the
    /// first entry for which `available` returns true.
    pub fn select_with(
        &self,
        device_key: &str,
        available: impl Fn(&DriverIndexEntry) -> bool,
    ) -> Option<&DriverIndexEntry> {
        // Ladder: kind precedence first (native > win-sys is never violated
        // by the fallback flag), then primaries before fallbacks within the
        // kind, then priority, then registration order.
        let mut hits = self.ordered(device_key);
        hits.sort_by_key(|e| {
            (
                e.kind.precedence(),
                u8::from(e.fallback),
                core::cmp::Reverse(e.priority),
                e.seq,
            )
        });
        hits.into_iter().find(|e| available(e))
    }
}

/// Node-graph errors.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GraphError {
    /// Node name already registered.
    DuplicateNode,
    /// Parent name not registered (parents must be added first).
    UnknownParent,
    /// Adding the node would close a cycle (defensive; unreachable when
    /// parents must pre-exist, kept for future reparent support).
    Cycle,
    /// Node name not registered.
    UnknownNode,
}

#[derive(Debug, Clone)]
struct GraphNode {
    name: String,
    parent: Option<String>,
}

/// Minimal composite-device DAG (parent must exist before its children).
#[derive(Debug, Clone, Default)]
pub struct NodeGraph {
    nodes: Vec<GraphNode>,
}

impl NodeGraph {
    pub const fn new() -> Self {
        Self { nodes: Vec::new() }
    }

    pub fn len(&self) -> usize {
        self.nodes.len()
    }

    pub fn is_empty(&self) -> bool {
        self.nodes.is_empty()
    }

    pub fn contains(&self, name: &str) -> bool {
        self.nodes.iter().any(|n| n.name == name)
    }

    /// Add `name` under `parent` (`None` for a root).
    pub fn add_node(
        &mut self,
        name: impl Into<String>,
        parent: Option<String>,
    ) -> Result<(), GraphError> {
        let name = name.into();
        if self.contains(&name) {
            return Err(GraphError::DuplicateNode);
        }
        if let Some(parent) = &parent {
            if !self.contains(parent) {
                return Err(GraphError::UnknownParent);
            }
            // Defensive cycle walk: the new node cannot be its own ancestor
            // today (it does not exist yet), but keep the invariant explicit.
            let mut cursor: String = parent.clone();
            loop {
                if cursor == name {
                    return Err(GraphError::Cycle);
                }
                match self.nodes.iter().find(|n| n.name == cursor) {
                    Some(node) => match node.parent.clone() {
                        Some(p) => cursor = p,
                        None => break,
                    },
                    None => break,
                }
            }
        }
        self.nodes.push(GraphNode { name, parent });
        Ok(())
    }

    /// Direct children of `name`, in registration order.
    pub fn children_of(&self, name: &str) -> Vec<&str> {
        self.nodes
            .iter()
            .filter(|n| n.parent.as_deref() == Some(name))
            .map(|n| n.name.as_str())
            .collect()
    }

    /// Root nodes (no parent), in registration order.
    pub fn roots(&self) -> Vec<&str> {
        self.nodes
            .iter()
            .filter(|n| n.parent.is_none())
            .map(|n| n.name.as_str())
            .collect()
    }

    /// Ancestor chain starting at the immediate parent, root last.
    pub fn ancestors_of(&self, name: &str) -> Result<Vec<String>, GraphError> {
        let mut node = self
            .nodes
            .iter()
            .find(|n| n.name == name)
            .ok_or(GraphError::UnknownNode)?;
        let mut out: Vec<String> = Vec::new();
        while let Some(parent) = &node.parent {
            out.push(parent.clone());
            node = self
                .nodes
                .iter()
                .find(|n| n.name == *parent)
                .ok_or(GraphError::UnknownNode)?;
        }
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::string::ToString;
    use alloc::vec;

    #[test]
    fn native_always_outranks_winsys_regardless_of_priority() {
        let mut idx = DriverIndex::new();
        idx.register("pci:8086:10d3", "e1000e-sys", DriverKind::WinSys, 100, true);
        idx.register(
            "pci:8086:10d3",
            "huesos-e1000",
            DriverKind::Native,
            0,
            false,
        );
        let best = idx.select("pci:8086:10d3");
        assert!(matches!(best, Some(e) if e.driver_id == "huesos-e1000"));
        // No device -> no driver.
        assert!(idx.select("pci:ffff:ffff").is_none());
    }

    #[test]
    fn fallback_only_when_primaries_unavailable() {
        let mut idx = DriverIndex::new();
        idx.register("net:e1000e", "native-net", DriverKind::Native, 0, false);
        idx.register("net:e1000e", "e1000e-sys", DriverKind::WinSys, 10, true);
        // Native up: fallback never selected.
        let got = idx.select_with("net:e1000e", |_| true);
        assert!(matches!(got, Some(e) if e.driver_id == "native-net"));
        // Native down: fallback wins.
        let got = idx.select_with("net:e1000e", |e| e.driver_id != "native-net");
        assert!(matches!(got, Some(e) if e.driver_id == "e1000e-sys"));
        // Everything down: None, never a dead driver.
        assert!(idx.select_with("net:e1000e", |_| false).is_none());
    }

    #[test]
    fn priority_then_registration_order_break_ties() {
        let mut idx = DriverIndex::new();
        idx.register("k", "low", DriverKind::Native, 1, false);
        idx.register("k", "high-a", DriverKind::Native, 5, false);
        idx.register("k", "high-b", DriverKind::Native, 5, false);
        let order: Vec<&str> = idx
            .ordered("k")
            .iter()
            .map(|e| e.driver_id.as_str())
            .collect();
        assert_eq!(order, vec!["high-a", "high-b", "low"]);
    }

    #[test]
    fn reregister_replaces_and_unregister_removes() {
        let mut idx = DriverIndex::new();
        idx.register("k", "drv", DriverKind::WinSys, 1, true);
        idx.register("k", "drv", DriverKind::Native, 2, false);
        assert_eq!(idx.len(), 1);
        let e = idx.select("k");
        assert!(matches!(e, Some(e) if e.kind == DriverKind::Native && e.priority == 2));
        assert!(idx.unregister("k", "drv"));
        assert!(!idx.unregister("k", "drv"));
        assert!(idx.is_empty());
    }

    #[test]
    fn node_graph_parents_children_and_errors() {
        let mut g = NodeGraph::new();
        assert_eq!(
            g.add_node("codec", Some("root".to_string())),
            Err(GraphError::UnknownParent)
        );
        assert_eq!(g.add_node("root", None), Ok(()));
        assert_eq!(g.add_node("root", None), Err(GraphError::DuplicateNode));
        assert_eq!(g.add_node("codec", Some("root".to_string())), Ok(()));
        assert_eq!(g.add_node("amp", Some("codec".to_string())), Ok(()));
        assert_eq!(g.roots(), vec!["root"]);
        assert_eq!(g.children_of("root"), vec!["codec"]);
        assert_eq!(g.children_of("codec"), vec!["amp"]);
        assert_eq!(
            g.ancestors_of("amp"),
            Ok(vec!["codec".to_string(), "root".to_string()])
        );
        assert_eq!(g.ancestors_of("missing"), Err(GraphError::UnknownNode));
    }
}
