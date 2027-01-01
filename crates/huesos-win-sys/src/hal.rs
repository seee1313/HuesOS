//! Phase 3: `hal.sys` shim backed strictly by a `DeviceLease`-style grant.
//!
//! The shim itself never touches hardware. It owns the *policy* state —
//! I/O-port ranges, BAR windows, MSI/MSI-X vector allocation, PCI config
//! bounds, Bus Master lifecycle, lease generation/revocation — while the
//! actual port/MMIO/config accesses go through the [`HalTransport`] trait
//! implemented by the host (`driver-host-win64` RPC to `pci-manager` later;
//! a fake transport in tests). Every access is checked against the attached
//! grant first; anything outside it (unowned ports/BARs, forged MSI
//! programming, use-after-revoke) is denied and counted.
//!
//! This replaces the Phase 1 boolean "denied without lease" gate: the old
//! `SandboxRuntime::hal_read_port_denied` probe now reports success only
//! while a live grant is attached.

use alloc::collections::VecDeque;

use crate::shadow_arena::ShadowArena;

use huesos_pe::sys_abi::{
    BUS_INTERFACE_VERSION, PCI_COMMAND_BUS_MASTER, PCI_COMMAND_MEMORY_SPACE,
    PCI_COMMAND_REGISTER_OFFSET, PCI_CONFIGURATION_SPACE_SIZE, STATUS_ACCESS_DENIED,
    STATUS_INVALID_PARAMETER, STATUS_NOT_SUPPORTED, STATUS_SUCCESS, STATUS_UNSUCCESSFUL,
};

/// Maximum I/O-port ranges per grant.
pub const MAX_PORT_GRANTS: usize = 4;
/// Maximum BAR windows per grant.
pub const MAX_BAR_GRANTS: usize = 4;
/// Maximum MSI/MSI-X vectors tracked per grant (bitmap width).
pub const MAX_MSI_VECTORS: u16 = 32;

/// One granted I/O-port range `[base, base + len)`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PortGrant {
    pub base: u16,
    pub len: u16,
}

impl PortGrant {
    pub const fn contains(&self, port: u16, size: u16) -> bool {
        let start = self.base as u32;
        let end = start + self.len as u32;
        let p = port as u32;
        p >= start && p + size as u32 <= end
    }
}

/// One granted BAR window (access is bounds-checked; GPA translation and DMA
/// remapping stay with `huesos-iommu`, not the hal shim).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BarGrant {
    /// PCI BAR index (0..=5).
    pub bar_index: u8,
    pub phys_base: u64,
    pub len: u64,
    pub io_space: bool,
}

/// Snapshot of what the host `DeviceLease` granted to this sandbox.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HalGrant {
    /// Lease generation this grant belongs to (stale generations are denied).
    pub generation: u64,
    pub ports: [PortGrant; MAX_PORT_GRANTS],
    pub port_count: usize,
    pub bars: [BarGrant; MAX_BAR_GRANTS],
    pub bar_count: usize,
    /// Total MSI/MSI-X vectors the host allocated for this device.
    pub msi_vector_total: u16,
    /// Remapped MSI address base assigned by the host (IRTE-backed since the
    /// Stage N.3 rebase). Programming any other address is a forged MSI.
    pub msi_address_base: u64,
    /// Usable PCI config-space bytes (<= 256).
    pub config_len: u16,
}

impl HalGrant {
    /// Empty grant for `generation` with full 256-byte config space.
    pub const fn new(generation: u64) -> Self {
        Self {
            generation,
            ports: [PortGrant { base: 0, len: 0 }; MAX_PORT_GRANTS],
            port_count: 0,
            bars: [BarGrant {
                bar_index: 0,
                phys_base: 0,
                len: 0,
                io_space: false,
            }; MAX_BAR_GRANTS],
            bar_count: 0,
            msi_vector_total: 0,
            msi_address_base: 0,
            config_len: PCI_CONFIGURATION_SPACE_SIZE,
        }
    }

    /// Add a port range; returns `false` when the table is full or invalid.
    pub fn add_port(&mut self, base: u16, len: u16) -> bool {
        if len == 0 || self.port_count >= MAX_PORT_GRANTS {
            return false;
        }
        if u32::from(base) + u32::from(len) > 0x1_0000 {
            return false;
        }
        self.ports[self.port_count] = PortGrant { base, len };
        self.port_count += 1;
        true
    }

    /// Add a BAR window; returns `false` when the table is full or invalid.
    pub fn add_bar(&mut self, bar: BarGrant) -> bool {
        if bar.len == 0 || bar.bar_index > 5 || self.bar_count >= MAX_BAR_GRANTS {
            return false;
        }
        self.bars[self.bar_count] = bar;
        self.bar_count += 1;
        true
    }
}

/// Hardware access surface supplied by the host process. Sizes are 1, 2, or 4.
pub trait HalTransport {
    fn port_read(&mut self, size: u8, port: u16) -> u32;
    fn port_write(&mut self, size: u8, port: u16, value: u32);
    fn config_read(&mut self, offset: u16, size: u8) -> u32;
    fn config_write(&mut self, offset: u16, size: u8, value: u32);
    fn bar_read(&mut self, bar_index: u8, offset: u64, size: u8) -> u32;
    fn bar_write(&mut self, bar_index: u8, offset: u64, size: u8, value: u32);
    fn msi_write(&mut self, address: u64, data: u32);
}

/// `BUS_INTERFACE_STANDARD` model handed to drivers via `IRP_MN_QUERY_INTERFACE`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BusInterfaceInfo {
    pub size_bytes: u16,
    pub version: u16,
    /// Lease generation the interface is bound to.
    pub context_generation: u64,
    pub port_grant_count: usize,
    pub bar_grant_count: usize,
    pub msi_vector_total: u16,
}

/// Default capacity of the ShadowProxy configuration-op journal (Phase 4).
pub const SHADOW_JOURNAL_CAPACITY: usize = 1024;

/// Maximum multicast addresses tracked in one [`ShadowOp::NetSetMulticast`].
pub const MAX_MULTICAST_LIST: usize = 32;

/// One grant-checked hardware *write* or class-stack config operation
/// performed by the driver (Phase 5 added the `Net*` adapter ops).
///
/// Reads are not journaled: the ShadowProxy log only needs to restore
/// device configuration state after a crash (Nooks/shadow-driver model,
/// roadmap §4/§6). Every op recorded here already passed the relevant
/// policy checks at record time — denied accesses (unowned ports/BARs,
/// forged MSI, use-after-revoke, rejected OID sets) never enter the
/// journal.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ShadowOp {
    PortWrite {
        port: u16,
        size: u8,
        value: u32,
    },
    BarWrite {
        bar_index: u8,
        offset: u64,
        size: u8,
        value: u32,
    },
    ConfigWrite {
        offset: u16,
        size: u8,
        value: u32,
    },
    /// MSI programming is journaled for audit, but replay *skips* it: the
    /// fresh host must re-allocate vectors (and re-bind the IRTE remapped
    /// address) under the new lease generation before programming again.
    MsiProgram {
        vector_index: u16,
        address: u64,
        data: u32,
    },
    /// NDIS adapter configuration ops (Phase 5). Replayed into the fresh
    /// adapter state by the class-stack shim, not via the hal transport.
    NetSetMac {
        mac: [u8; 6],
    },
    NetSetMtu {
        max_frame_size: u32,
    },
    NetSetMulticast {
        count: u8,
        entries: [[u8; 6]; MAX_MULTICAST_LIST],
    },
    NetSetLink {
        up: bool,
    },
    NetSetPacketFilter {
        filter: u32,
    },
    /// Wi-Fi desired-SSID configuration (OID_802_11 base, Phase 5
    /// fixture track). Replayed into the adapter state like the
    /// `Net*` ops above; scan results are not modeled (empty lists).
    WifiSetSsid {
        ssid_len: u8,
        ssid: [u8; 32],
    },
    /// KMDF function-table bind completed (`wdfldr` fixture path).
    /// Audit-only: replay needs no state, but the journal records
    /// that the guest driver bound through the minimal WDF table.
    WdfBound {
        func_count: u32,
    },
    /// portcls pin format committed (`PcRegisterSubdevice`, Phase 6).
    /// Replay re-commits the format on the fresh pin.
    AudioCommitFormat {
        sample_rate_hz: u32,
        channels: u8,
        bits_per_sample: u8,
    },
    /// portcls volume/mute property set (Phase 6), percent×10.
    AudioSetVolume {
        volume_pct_x10: u32,
        mute: bool,
    },
    /// DXGK display config committed (Phase 6 GPU, KMDOD 6a/6b).
    /// Replay re-applies the config on the fresh display device.
    DisplayCommitConfig {
        width: u32,
        height: u32,
        refresh_hz: u32,
        config_stamp: u64,
        plane_count: u8,
    },
    /// DXGK present accepted through the present queue (Phase 6 GPU).
    /// Audit-only: replay re-runs the lifecycle, not the flip itself.
    DisplayPresent {
        surface_id: u64,
        config_stamp: u64,
    },
    /// DXGK post-display ownership acquired from GOP (Phase 6 GPU).
    /// Replay re-grants the GOP framebuffer on the fresh device.
    DisplayAcquireOwnership {
        surface_id: u64,
    },
}

/// A [`ShadowOp`] stamped with its journal sequence number and the lease
/// generation it was recorded under (audit/lineage only — see
/// [`ShadowJournal::replay`] for why replay does not filter on it).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct JournaledOp {
    pub seq: u64,
    pub generation: u64,
    pub op: ShadowOp,
}

/// Outcome of replaying a [`ShadowJournal`] onto a fresh transport.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ReplayReport {
    /// Port/BAR/config writes re-applied to the hal transport.
    pub applied: usize,
    /// Class-stack (`Net*`) ops re-applied via the replay callback.
    pub applied_net: usize,
    /// `MsiProgram` ops skipped (vectors must be re-allocated first).
    pub skipped_msi: usize,
    /// `Net*` ops not consumed (hal-only replay, or callback refused).
    pub skipped_net: usize,
}

/// Bounded FIFO configuration-op log (ShadowProxy v1).
///
/// The host extracts the journal from a crashed sandbox
/// ([`HalState::take_shadow_journal`]), kills the host process, relaunches
/// a clean image, attaches the new `DeviceLease` grant, and replays the
/// journal through the new transport to restore device configuration
/// without rebooting the OS. The journal is shim-owned state: a buggy or
/// malicious driver can neither forge nor edit entries.
#[derive(Debug, Clone)]
pub struct ShadowJournal {
    ops: VecDeque<JournaledOp>,
    capacity: usize,
    next_seq: u64,
    dropped_ops: u64,
}

impl ShadowJournal {
    /// Empty journal keeping at most `capacity` newest ops (`0` disables
    /// recording entirely; evictions are counted, never silent).
    pub fn new(capacity: usize) -> Self {
        Self {
            ops: VecDeque::new(),
            capacity,
            next_seq: 1,
            dropped_ops: 0,
        }
    }

    /// Rebuild a journal from already-decoded entries (e.g. recovered
    /// from the VMO arena after a guest died): sequence numbers are
    /// preserved, `next_seq` resumes past the newest entry, and the
    /// recorded eviction count carries over.
    pub fn from_entries(entries: alloc::vec::Vec<JournaledOp>, dropped_ops: u64) -> Self {
        let next_seq = entries
            .iter()
            .map(|e| e.seq.saturating_add(1))
            .max()
            .unwrap_or(1);
        let capacity = entries.len().max(1);
        Self {
            ops: entries.into_iter().collect(),
            capacity,
            next_seq,
            dropped_ops,
        }
    }

    /// Append `op` recorded under lease `generation`; returns its sequence
    /// number (1-based, monotonic). When the journal is full the oldest
    /// entry is evicted and counted in [`ShadowJournal::dropped_ops`].
    pub fn record(&mut self, generation: u64, op: ShadowOp) -> u64 {
        let seq = self.next_seq;
        self.next_seq = self.next_seq.saturating_add(1);
        if self.capacity == 0 {
            self.dropped_ops = self.dropped_ops.saturating_add(1);
            return seq;
        }
        if self.ops.len() >= self.capacity {
            self.ops.pop_front();
            self.dropped_ops = self.dropped_ops.saturating_add(1);
        }
        self.ops.push_back(JournaledOp {
            seq,
            generation,
            op,
        });
        seq
    }

    pub fn iter(&self) -> impl Iterator<Item = &JournaledOp> {
        self.ops.iter()
    }

    pub fn len(&self) -> usize {
        self.ops.len()
    }

    pub fn is_empty(&self) -> bool {
        self.ops.is_empty()
    }

    /// Ops evicted (or refused by a zero-capacity journal) since creation.
    pub fn dropped_ops(&self) -> u64 {
        self.dropped_ops
    }

    /// Sequence number of the oldest retained op, if any.
    pub fn oldest_seq(&self) -> Option<u64> {
        self.ops.front().map(|entry| entry.seq)
    }

    /// Re-apply every journaled write to `t` in sequence order.
    ///
    /// The caller (host) guarantees `t` is bound to the *same device
    /// lineage* as the journal — replaying onto a different device would
    /// restore the wrong configuration. Grant re-checks are unnecessary
    /// here: entries were checked when recorded, and the journal itself is
    /// unreachable by the driver. `MsiProgram` ops are skipped (counted in
    /// [`ReplayReport::skipped_msi`]) because vector indices and the IRTE
    /// remapped address are only valid under the original lease generation.
    pub fn replay(&self, t: &mut impl HalTransport) -> ReplayReport {
        self.replay_full(t, &mut |_| false)
    }

    /// Replay with a class-stack sink: hal writes go to `t`, `Net*` ops are
    /// offered to `on_net` (the fresh NDIS adapter applies them and returns
    /// `true` when consumed). MSI ops are always skipped (see [`ShadowOp`]).
    pub fn replay_full(
        &self,
        t: &mut impl HalTransport,
        on_net: &mut impl FnMut(&ShadowOp) -> bool,
    ) -> ReplayReport {
        let mut report = ReplayReport {
            applied: 0,
            applied_net: 0,
            skipped_msi: 0,
            skipped_net: 0,
        };
        for entry in self.ops.iter() {
            match entry.op {
                ShadowOp::PortWrite { port, size, value } => {
                    t.port_write(size, port, value);
                    report.applied += 1;
                }
                ShadowOp::BarWrite {
                    bar_index,
                    offset,
                    size,
                    value,
                } => {
                    t.bar_write(bar_index, offset, size, value);
                    report.applied += 1;
                }
                ShadowOp::ConfigWrite {
                    offset,
                    size,
                    value,
                } => {
                    t.config_write(offset, size, value);
                    report.applied += 1;
                }
                ShadowOp::MsiProgram { .. } => {
                    report.skipped_msi += 1;
                }
                net_op => {
                    if on_net(&net_op) {
                        report.applied_net += 1;
                    } else {
                        report.skipped_net += 1;
                    }
                }
            }
        }
        report
    }
}

/// Where journal entries live: an in-memory FIFO (host tests and any
/// in-process caller), or the zero-copy VMO arena the guest shim
/// writes in place (the only backend that survives a guest `#PF`).
#[derive(Debug)]
enum ShadowBackend {
    Memory(ShadowJournal),
    Arena(ShadowArena<'static>),
}

/// Hal shim policy state for one sandbox.
#[derive(Debug)]
pub struct HalState {
    grant: Option<HalGrant>,
    revoked: bool,
    bus_master: bool,
    memory_space: bool,
    allocated_vectors: u32,
    denied_ops: u64,
    shadow: Option<ShadowBackend>,
}

impl HalState {
    pub const fn new() -> Self {
        Self {
            grant: None,
            revoked: false,
            bus_master: false,
            memory_space: false,
            allocated_vectors: 0,
            denied_ops: 0,
            shadow: None,
        }
    }

    /// Start (or restart) the ShadowProxy journal with the given capacity.
    /// Existing entries are discarded; call
    /// [`HalState::take_shadow_journal`] first to preserve them across a
    /// crash/restart cycle.
    pub fn enable_shadow(&mut self, capacity: usize) {
        self.shadow = Some(ShadowBackend::Memory(ShadowJournal::new(capacity)));
    }

    /// Live in the guest-mapped VMO arena instead: every recorded op is
    /// written straight into `arena` (zero intermediate copy), so the
    /// journal survives a hard guest fault for the parent to replay.
    /// Returns `false` when the slice is too small for one slot.
    pub fn enable_shadow_arena(&mut self, arena: &'static mut [u8]) -> bool {
        match ShadowArena::new(arena) {
            Some(arena) => {
                self.shadow = Some(ShadowBackend::Arena(arena));
                true
            }
            None => false,
        }
    }

    pub fn shadow_enabled(&self) -> bool {
        self.shadow.is_some()
    }

    /// Number of ops currently retained in the shadow journal (0 when the
    /// journal is disabled).
    pub fn shadow_ops_len(&self) -> usize {
        match self.shadow.as_ref() {
            Some(ShadowBackend::Memory(journal)) => journal.len(),
            Some(ShadowBackend::Arena(arena)) => arena.committed_len(),
            None => 0,
        }
    }

    /// `(total, bar_writes, net_ops)` over committed journal entries,
    /// computed in place for either backend (no decode/copy needed).
    pub fn shadow_stats(&self) -> (usize, usize, usize) {
        match self.shadow.as_ref() {
            Some(ShadowBackend::Memory(journal)) => {
                let mut bar = 0usize;
                let mut net = 0usize;
                for entry in journal.iter() {
                    match entry.op {
                        ShadowOp::BarWrite { .. } => bar += 1,
                        ShadowOp::NetSetMac { .. }
                        | ShadowOp::NetSetMtu { .. }
                        | ShadowOp::NetSetMulticast { .. }
                        | ShadowOp::NetSetLink { .. }
                        | ShadowOp::NetSetPacketFilter { .. }
                        | ShadowOp::AudioCommitFormat { .. }
                        | ShadowOp::AudioSetVolume { .. }
                        | ShadowOp::DisplayCommitConfig { .. }
                        | ShadowOp::DisplayPresent { .. }
                        | ShadowOp::DisplayAcquireOwnership { .. } => net += 1,
                        _ => {}
                    }
                }
                (journal.len(), bar, net)
            }
            Some(ShadowBackend::Arena(arena)) => arena.stats(),
            None => (0, 0, 0),
        }
    }

    /// Ops evicted since journal start (backend-dependent count).
    pub fn shadow_dropped_ops(&self) -> u64 {
        match self.shadow.as_ref() {
            Some(ShadowBackend::Memory(journal)) => journal.dropped_ops(),
            Some(ShadowBackend::Arena(arena)) => arena.dropped_ops(),
            None => 0,
        }
    }

    /// The in-memory journal, when the memory backend is active. The
    /// arena backend has no `ShadowJournal` to lend — decode the VMO
    /// instead (`decode_shadow_arena` / `take_shadow_journal`).
    pub fn shadow_journal(&self) -> Option<&ShadowJournal> {
        match self.shadow.as_ref() {
            Some(ShadowBackend::Memory(journal)) => Some(journal),
            _ => None,
        }
    }

    /// Detach the journal (e.g. the host extracts it right before killing
    /// a crashed host process). The journal remains fully replayable after
    /// this `HalState` is torn down. For the arena backend this decodes
    /// the committed entries into a plain [`ShadowJournal`].
    pub fn take_shadow_journal(&mut self) -> Option<ShadowJournal> {
        match self.shadow.take() {
            Some(ShadowBackend::Memory(journal)) => Some(journal),
            Some(ShadowBackend::Arena(arena)) => {
                let dropped = arena.dropped_ops();
                Some(ShadowJournal::from_entries(
                    arena.snapshot_entries(),
                    dropped,
                ))
            }
            None => None,
        }
    }

    /// Journal a class-stack config op (e.g. NDIS adapter state) into the
    /// same ShadowProxy log. No-op when the journal is disabled, exactly
    /// like direct hal writes. Callers must only record *accepted* ops.
    pub fn record_class_op(&mut self, op: ShadowOp) {
        self.record_shadow(op);
    }

    fn record_shadow(&mut self, op: ShadowOp) {
        let generation = match self.grant {
            Some(g) => g.generation,
            None => return,
        };
        match self.shadow.as_mut() {
            Some(ShadowBackend::Memory(journal)) => {
                journal.record(generation, op);
            }
            Some(ShadowBackend::Arena(arena)) => {
                arena.record(generation, op);
            }
            None => {}
        }
    }

    /// Attach the host grant. A second grant is refused while one is live.
    pub fn attach_grant(&mut self, grant: HalGrant) -> Result<(), i32> {
        if self.grant.is_some() && !self.revoked {
            return Err(self.deny());
        }
        self.grant = Some(grant);
        self.revoked = false;
        self.bus_master = false;
        self.memory_space = false;
        self.allocated_vectors = 0;
        Ok(())
    }

    pub fn has_active_grant(&self) -> bool {
        self.grant.is_some() && !self.revoked
    }

    pub fn grant(&self) -> Option<&HalGrant> {
        if self.revoked {
            None
        } else {
            self.grant.as_ref()
        }
    }

    pub fn denied_ops(&self) -> u64 {
        self.denied_ops
    }

    pub fn bus_master_enabled(&self) -> bool {
        self.bus_master
    }

    /// Number of currently allocated MSI vectors.
    pub fn allocated_vector_count(&self) -> u16 {
        let mut n: u16 = 0;
        let mut mask = self.allocated_vectors;
        while mask != 0 {
            n = n.saturating_add((mask & 1) as u16);
            mask >>= 1;
        }
        n
    }

    fn deny(&mut self) -> i32 {
        self.denied_ops = self.denied_ops.saturating_add(1);
        STATUS_ACCESS_DENIED
    }

    fn live_grant(&mut self) -> Result<HalGrant, i32> {
        match self.grant {
            Some(g) if !self.revoked => Ok(g),
            _ => Err(self.deny()),
        }
    }

    fn check_port(&mut self, port: u16, size: u16) -> Result<(), i32> {
        let granted = match self.live_grant() {
            Ok(g) => g
                .ports
                .iter()
                .take(g.port_count)
                .any(|p| p.contains(port, size)),
            Err(code) => return Err(code),
        };
        if granted {
            Ok(())
        } else {
            Err(self.deny())
        }
    }

    pub fn read_port_u8(&mut self, port: u16, t: &mut impl HalTransport) -> Result<u8, i32> {
        self.check_port(port, 1)?;
        Ok(t.port_read(1, port) as u8)
    }

    pub fn read_port_u16(&mut self, port: u16, t: &mut impl HalTransport) -> Result<u16, i32> {
        self.check_port(port, 2)?;
        Ok(t.port_read(2, port) as u16)
    }

    pub fn read_port_u32(&mut self, port: u16, t: &mut impl HalTransport) -> Result<u32, i32> {
        self.check_port(port, 4)?;
        Ok(t.port_read(4, port))
    }

    pub fn write_port_u8(
        &mut self,
        port: u16,
        value: u8,
        t: &mut impl HalTransport,
    ) -> Result<(), i32> {
        self.check_port(port, 1)?;
        t.port_write(1, port, u32::from(value));
        self.record_shadow(ShadowOp::PortWrite {
            port,
            size: 1,
            value: u32::from(value),
        });
        Ok(())
    }

    pub fn write_port_u16(
        &mut self,
        port: u16,
        value: u16,
        t: &mut impl HalTransport,
    ) -> Result<(), i32> {
        self.check_port(port, 2)?;
        t.port_write(2, port, u32::from(value));
        self.record_shadow(ShadowOp::PortWrite {
            port,
            size: 2,
            value: u32::from(value),
        });
        Ok(())
    }

    pub fn write_port_u32(
        &mut self,
        port: u16,
        value: u32,
        t: &mut impl HalTransport,
    ) -> Result<(), i32> {
        self.check_port(port, 4)?;
        t.port_write(4, port, value);
        self.record_shadow(ShadowOp::PortWrite {
            port,
            size: 4,
            value,
        });
        Ok(())
    }

    fn check_bar(&mut self, bar_index: u8, offset: u64, size: u64) -> Result<(), i32> {
        let granted = match self.live_grant() {
            Ok(g) => g.bars.iter().take(g.bar_count).any(|b| {
                b.bar_index == bar_index && offset.checked_add(size).is_some_and(|end| end <= b.len)
            }),
            Err(code) => return Err(code),
        };
        if granted {
            Ok(())
        } else {
            Err(self.deny())
        }
    }

    pub fn read_bar(
        &mut self,
        bar_index: u8,
        offset: u64,
        size: u8,
        t: &mut impl HalTransport,
    ) -> Result<u32, i32> {
        if !matches!(size, 1 | 2 | 4) {
            return Err(STATUS_INVALID_PARAMETER);
        }
        self.check_bar(bar_index, offset, u64::from(size))?;
        Ok(t.bar_read(bar_index, offset, size))
    }

    pub fn write_bar(
        &mut self,
        bar_index: u8,
        offset: u64,
        size: u8,
        value: u32,
        t: &mut impl HalTransport,
    ) -> Result<(), i32> {
        if !matches!(size, 1 | 2 | 4) {
            return Err(STATUS_INVALID_PARAMETER);
        }
        self.check_bar(bar_index, offset, u64::from(size))?;
        t.bar_write(bar_index, offset, size, value);
        self.record_shadow(ShadowOp::BarWrite {
            bar_index,
            offset,
            size,
            value,
        });
        Ok(())
    }

    fn check_config(&mut self, offset: u16, size: u16) -> Result<(), i32> {
        let limit = match self.live_grant() {
            Ok(g) => g.config_len.min(PCI_CONFIGURATION_SPACE_SIZE),
            Err(code) => return Err(code),
        };
        if u32::from(offset) + u32::from(size) <= u32::from(limit) {
            Ok(())
        } else {
            Err(self.deny())
        }
    }

    pub fn config_read(
        &mut self,
        offset: u16,
        size: u8,
        t: &mut impl HalTransport,
    ) -> Result<u32, i32> {
        if !matches!(size, 1 | 2 | 4) {
            return Err(STATUS_INVALID_PARAMETER);
        }
        self.check_config(offset, u16::from(size))?;
        Ok(t.config_read(offset, size))
    }

    pub fn config_write(
        &mut self,
        offset: u16,
        size: u8,
        value: u32,
        t: &mut impl HalTransport,
    ) -> Result<(), i32> {
        if !matches!(size, 1 | 2 | 4) {
            return Err(STATUS_INVALID_PARAMETER);
        }
        self.check_config(offset, u16::from(size))?;
        t.config_write(offset, size, value);
        self.record_shadow(ShadowOp::ConfigWrite {
            offset,
            size,
            value,
        });
        Ok(())
    }

    /// `BUS_INTERFACE_STANDARD` query result (`IRP_MN_QUERY_INTERFACE` model).
    pub fn query_bus_interface(&self) -> Option<BusInterfaceInfo> {
        let g = self.grant.as_ref()?;
        if self.revoked {
            return None;
        }
        Some(BusInterfaceInfo {
            size_bytes: 48,
            version: BUS_INTERFACE_VERSION,
            context_generation: g.generation,
            port_grant_count: g.port_count,
            bar_grant_count: g.bar_count,
            msi_vector_total: g.msi_vector_total.min(MAX_MSI_VECTORS),
        })
    }

    /// Allocate `count` (power of two, 1..=32) contiguous MSI vectors.
    /// Returns the base vector index, or `STATUS_UNSUCCESSFUL` when the
    /// grant's pool cannot satisfy the aligned run.
    pub fn alloc_msi(&mut self, count: u16) -> Result<u16, i32> {
        if !matches!(count, 1 | 2 | 4 | 8 | 16 | 32) {
            return Err(STATUS_INVALID_PARAMETER);
        }
        let total = match self.live_grant() {
            Ok(g) => g.msi_vector_total.min(MAX_MSI_VECTORS),
            Err(code) => return Err(code),
        };
        let mut base: u16 = 0;
        while base + count <= total {
            let mask: u32 = if count >= 32 {
                u32::MAX
            } else {
                (1u32 << count) - 1
            };
            let shifted = mask << base;
            if self.allocated_vectors & shifted == 0 {
                self.allocated_vectors |= shifted;
                return Ok(base);
            }
            base = base.saturating_add(count);
        }
        Err(STATUS_UNSUCCESSFUL)
    }

    /// Program one allocated vector with the host-assigned remapped address.
    /// Any other address (or an unallocated vector) is a forged MSI: denied.
    pub fn program_msi(
        &mut self,
        vector_index: u16,
        address: u64,
        data: u32,
        t: &mut impl HalTransport,
    ) -> Result<(), i32> {
        let expected = match self.live_grant() {
            Ok(g) => {
                if g.msi_vector_total == 0 || address != g.msi_address_base {
                    return Err(self.deny());
                }
                g.msi_address_base
            }
            Err(code) => return Err(code),
        };
        let bit = 1u32.checked_shl(u32::from(vector_index));
        match bit {
            Some(b) if self.allocated_vectors & b != 0 => {}
            _ => return Err(self.deny()),
        }
        debug_assert_eq!(expected, address);
        t.msi_write(address, data);
        self.record_shadow(ShadowOp::MsiProgram {
            vector_index,
            address,
            data,
        });
        Ok(())
    }

    /// Update Command-register enable bits through the transport.
    pub fn set_bus_master(&mut self, enable: bool, t: &mut impl HalTransport) -> Result<(), i32> {
        self.live_grant()?;
        let current = t.config_read(PCI_COMMAND_REGISTER_OFFSET, 2) as u16;
        let mut next = current;
        if enable {
            next |= PCI_COMMAND_BUS_MASTER | PCI_COMMAND_MEMORY_SPACE;
        } else {
            next &= !(PCI_COMMAND_BUS_MASTER | PCI_COMMAND_MEMORY_SPACE);
        }
        t.config_write(PCI_COMMAND_REGISTER_OFFSET, 2, u32::from(next));
        self.record_shadow(ShadowOp::ConfigWrite {
            offset: PCI_COMMAND_REGISTER_OFFSET,
            size: 2,
            value: u32::from(next),
        });
        self.bus_master = enable;
        self.memory_space = enable;
        Ok(())
    }

    /// Local (transport-less) teardown: drop allocations and freeze the grant.
    /// Used by sandbox `terminate()`; the host adapter additionally calls
    /// [`HalState::revoke`] with a transport before process exit to clear the
    /// hardware Command register bits.
    pub fn force_revoke_local(&mut self) -> usize {
        let leaked = self.allocated_vector_count() as usize;
        self.allocated_vectors = 0;
        self.bus_master = false;
        self.memory_space = false;
        if self.grant.is_some() {
            self.revoked = true;
        }
        leaked
    }

    /// Revoke the lease: clear Bus Master + Memory Space in config space via
    /// the transport, drop all vector allocations, and freeze the grant.
    /// Sandbox teardown (`KeBugCheck`) calls this so a crashed driver can
    /// never keep DMA alive.
    pub fn revoke(&mut self, t: &mut impl HalTransport) -> i32 {
        if self.grant.is_none() || self.revoked {
            return STATUS_NOT_SUPPORTED;
        }
        let current = t.config_read(PCI_COMMAND_REGISTER_OFFSET, 2) as u16;
        let next = current & !(PCI_COMMAND_BUS_MASTER | PCI_COMMAND_MEMORY_SPACE);
        t.config_write(PCI_COMMAND_REGISTER_OFFSET, 2, u32::from(next));
        self.bus_master = false;
        self.memory_space = false;
        self.allocated_vectors = 0;
        self.revoked = true;
        STATUS_SUCCESS
    }
}

impl Default for HalState {
    fn default() -> Self {
        Self::new()
    }
}
