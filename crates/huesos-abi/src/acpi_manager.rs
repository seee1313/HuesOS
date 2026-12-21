//! Generation-safe ACPI Manager lifecycle and supervision protocol.

/// Wire magic: ASCII `HACM` in little endian.
pub const MAGIC: u32 = 0x4d43_4148;
/// Current append-only protocol version.
pub const VERSION: u16 = 1;
/// Fixed control message bytes.
pub const MESSAGE_BYTES: usize = 24;
/// DriverManager transfers the immutable archive with this label.
pub const TABLES_VMO_LABEL: &[u8] = b"acpi-tables-vmo";
/// DriverManager transfers the deny-by-default broker with this label.
pub const BROKER_LABEL: &[u8] = b"acpi-broker";
/// DriverManager transfers the child process's own root VMAR with this label.
pub const SELF_VMAR_LABEL: &[u8] = b"acpi-self-vmar";

/// Driver-host EC service channel (optional; without it the uACPI
/// runtime falls back to mediated SystemIO for EC regions).
pub const EC_HOST_LABEL: &[u8] = b"ec-host";
/// DriverManager transfers the kernel-minted FADT SCI resource with this label.
pub const SCI_IRQ_LABEL: &[u8] = b"acpi-sci-irq";
/// DriverManager sends this plain marker when the validated ACPI snapshot has
/// no usable SCI IRQ. The manager remains alive but cannot receive hardware
/// hotplug notifications.
pub const SCI_UNAVAILABLE_LABEL: &[u8] = b"acpi-sci-unavailable";
/// DriverManager transfers the private ACPI-to-PCI hotplug event channel with
/// this label.
pub const HOTPLUG_EVENTS_LABEL: &[u8] = b"pci-hotplug-events";
/// `acpi-manager` transfers the validated `HMCF` config-window snapshot with
/// this label. The VMO carries `READ | DUPLICATE | TRANSFER` rights only;
/// it is immutable from every published handle.
pub const HMCF_VMO_LABEL: &[u8] = b"acpi-hmcf-vmo";
/// `acpi-manager` transfers the validated `HPCI` PCI root-bridge table with
/// this label. The VMO carries `READ | DUPLICATE | TRANSFER` rights only.
pub const HPCI_VMO_LABEL: &[u8] = b"acpi-hpci-vmo";
/// `acpi-manager` transfers the validated `HIOM` IOMMU firmware discovery
/// snapshot (`DMAR`/`IVRS`) with this label (`READ | DUPLICATE | TRANSFER`).
pub const IOMMU_VMO_LABEL: &[u8] = b"acpi-iommu-vmo";
/// `acpi-manager` transfers a read-only (`READ | DUPLICATE | TRANSFER`)
/// duplicate of its live `HPWR` laptop power/battery/thermal VMO with this
/// label while retaining its writable origin for seqlock updates.
pub const POWER_VMO_LABEL: &[u8] = b"acpi-power-vmo";
/// Test-only hello detail: generation one exits before readiness.
pub const HELLO_FLAG_INJECT_PRE_READY_EXIT: u32 = 1 << 0;
/// Test-only hello detail: the second generation exits right after readiness
/// is announced, proving restart from the crash-after-ready window.
pub const HELLO_FLAG_INJECT_POST_READY_EXIT: u32 = 1 << 1;
/// Test-only hello detail: the third and later generations emit one
/// foreign-generation heartbeat after readiness, proving stale control bytes
/// cannot move supervised state.
pub const HELLO_FLAG_INJECT_STALE_HEARTBEAT: u32 = 1 << 2;
/// Test-only hello detail: every generation exits before readiness,
/// proving the bounded restart budget and the explicit degraded state.
pub const HELLO_FLAG_INJECT_PRE_READY_ALWAYS: u32 = 1 << 3;
/// All hello flags known by version 1.
pub const HELLO_FLAGS_V1: u32 = HELLO_FLAG_INJECT_PRE_READY_EXIT
    | HELLO_FLAG_INJECT_POST_READY_EXIT
    | HELLO_FLAG_INJECT_STALE_HEARTBEAT
    | HELLO_FLAG_INJECT_PRE_READY_ALWAYS;

/// Lifecycle control operation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u16)]
pub enum Opcode {
    /// DriverManager starts one process generation.
    Hello = 1,
    /// ACPI Manager accepted archive, broker, and self-VMAR capabilities.
    Ready = 2,
    /// Periodic liveness marker.
    Heartbeat = 3,
    /// Manager reports a structured bootstrap/runtime failure.
    Failed = 4,
    /// ACPI Manager completed AP-14 `_PIC` + `_STA`/`_INI`/`_REG` init.
    NamespaceInitialized = 5,
    /// DriverManager requests bounded ACPI `S5` preparation (`_PTS(5)` + `_SST(0)`).
    PreparePowerOff = 6,
    /// ACPI Manager completed bounded `S5` preparation (`detail` carries `pack_s5_detail`).
    PowerOffPrepared = 7,
    /// ACPI Manager entered a bootstrap phase (`detail` is a `PHASE_*` code).
    /// Supervisor records the last phase so a silent exit or watchdog hang
    /// can be attributed to the step that was in flight.
    Phase = 8,
}

impl Opcode {
    fn from_raw(raw: u16) -> Option<Self> {
        match raw {
            1 => Some(Self::Hello),
            2 => Some(Self::Ready),
            3 => Some(Self::Heartbeat),
            4 => Some(Self::Failed),
            5 => Some(Self::NamespaceInitialized),
            6 => Some(Self::PreparePowerOff),
            7 => Some(Self::PowerOffPrepared),
            8 => Some(Self::Phase),
            _ => None,
        }
    }
}

/// Lifecycle status.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(i32)]
pub enum Status {
    /// Operation completed normally.
    Ok = 0,
    /// Archive, broker, and mapping authority are validated and retained.
    ArchiveBrokerReady = 1,
    /// Bounded namespace initialization succeeded cleanly; HPCI eligible.
    NamespaceInitOk = 2,
    /// Namespace initialization degraded (OpRegion/PCI write/method issue);
    /// base ACPI service and HMCF remain alive, HPCI is withheld.
    NamespaceInitDegraded = 3,
    /// Message bytes or generation were invalid.
    InvalidMessage = -1,
    /// Archive validation failed.
    InvalidArchive = -2,
    /// Broker self-test failed.
    BrokerDenied = -3,
    /// One mandatory capability was absent or malformed.
    MissingCapability = -4,
    /// Namespace initialization failed fatally.
    NamespaceInitFailed = -5,
}

impl Status {
    fn from_raw(raw: i32) -> Option<Self> {
        match raw {
            0 => Some(Self::Ok),
            1 => Some(Self::ArchiveBrokerReady),
            2 => Some(Self::NamespaceInitOk),
            3 => Some(Self::NamespaceInitDegraded),
            -1 => Some(Self::InvalidMessage),
            -2 => Some(Self::InvalidArchive),
            -3 => Some(Self::BrokerDenied),
            -4 => Some(Self::MissingCapability),
            -5 => Some(Self::NamespaceInitFailed),
            _ => None,
        }
    }
}

/// Detail bit: `_PIC` evaluation existed and failed. Diagnostic only —
/// `_PIC` is an advisory interrupt-model notification (our IRQ routing comes
/// from MADT/IVRS plus the pci-manager planner), so this never blocks HPCI.
pub const INIT_DETAIL_PIC_FAILED: u32 = 1 << 0;
/// Detail bit: an OpRegion access was denied or unsupported (`EC`/`GPIO`/`SMBus`).
pub const INIT_DETAIL_DENIED_OPREGION: u32 = 1 << 1;
/// Detail bit: an AML method attempted a denied PCI configuration write.
pub const INIT_DETAIL_DENIED_PCI_WRITE: u32 = 1 << 2;
/// Detail bit: uACPI logged a critical AML execution/init error.
pub const INIT_DETAIL_AML_ERROR: u32 = 1 << 3;
/// Detail bit: an external or internal watchdog deadline expired.
pub const INIT_DETAIL_WATCHDOG_EXPIRED: u32 = 1 << 4;
/// Detail bit: HPCI publication was withheld (root collection, VMO, or
/// transfer failed, or HMCF was absent). Bits 6..12 then carry the
/// [`hpci_fail_code`] diagnostic.
pub const INIT_DETAIL_HPCI_WITHHELD: u32 = 1 << 5;
/// Bit position of the [`INIT_DETAIL_HPCI_WITHHELD`] diagnostic code.
pub const INIT_DETAIL_HPCI_FAIL_SHIFT: u32 = 6;
/// All AP-14 namespace-init detail flags (bits 6..12 hold the HPCI
/// withheld code and ride along so `NamespaceInitialized` preserves them).
pub const INIT_DETAIL_MASK: u32 = INIT_DETAIL_PIC_FAILED
    | INIT_DETAIL_DENIED_OPREGION
    | INIT_DETAIL_DENIED_PCI_WRITE
    | INIT_DETAIL_AML_ERROR
    | INIT_DETAIL_WATCHDOG_EXPIRED
    | INIT_DETAIL_HPCI_WITHHELD
    | (0x3F << INIT_DETAIL_HPCI_FAIL_SHIFT);

/// Detail flags that permanently block HPCI publication for this manager
/// generation even when non-root devices also experienced OpRegion denials.
/// `_PIC` failure is deliberately absent: real firmware commonly errors in
/// `_PIC` while the rest of the namespace is healthy, and every mainstream
/// OS treats it as advisory.
pub const INIT_HPCI_BLOCKING_MASK: u32 =
    INIT_DETAIL_DENIED_PCI_WRITE | INIT_DETAIL_WATCHDOG_EXPIRED;

/// Whether `detail` carries a hard blocker that forbids HPCI root publication.
pub const fn detail_blocks_hpci(detail: u32) -> bool {
    (detail & INIT_HPCI_BLOCKING_MASK) != 0
}

/// Extract the HPCI-withheld failure code (0 when HPCI was not withheld).
pub const fn hpci_fail_code(detail: u32) -> u32 {
    (detail >> INIT_DETAIL_HPCI_FAIL_SHIFT) & 0x3F
}

/// Bootstrap phase codes carried by [`Opcode::Phase`]. One code is emitted
/// before each risky pre-ready step; the last code received pins the step
/// in flight when a generation dies without a [`Opcode::Failed`] message.
pub const PHASE_BOOTSTRAP: u32 = 1;
/// HMCF publish / HIOM encode from the archive.
pub const PHASE_IMAGES: u32 = 2;
/// Archive installation into the uACPI runtime.
pub const PHASE_ARCHIVE: u32 = 3;
/// Broker deny-by-default verification and installation.
pub const PHASE_BROKER: u32 = 4;
/// FADT SCI binding and the private hotplug channel.
pub const PHASE_IRQ: u32 = 5;
/// AML namespace load (`uacpi_initialize` + `uacpi_namespace_load`).
pub const PHASE_LOAD: u32 = 6;
/// Root Notify handler installation through the Ready announcement.
pub const PHASE_NOTIFY: u32 = 7;

/// Unique `detail` codes for [`Opcode::Failed`] so `ps -s` distinguishes the
/// failure site even though several sites share a `Status` class.
/// Archive validation additionally reports the raw `ArchiveReadError` in
/// `detail` instead of a site code.
pub const FAIL_ARCHIVE_MISSING: u32 = 1;
/// Broker capability absent at bootstrap.
pub const FAIL_BROKER_MISSING: u32 = 2;
/// Self-VMAR capability absent at bootstrap.
pub const FAIL_SELF_VMAR_MISSING: u32 = 3;
/// Private hotplug channel capability absent at bootstrap.
pub const FAIL_HOTPLUG_MISSING: u32 = 4;
/// Private hotplug channel installation failed.
pub const FAIL_HOTPLUG_INSTALL: u32 = 5;
/// Archive installation into the uACPI runtime failed.
pub const FAIL_ARCHIVE_INSTALL: u32 = 6;
/// Broker deny-by-default self-test failed.
pub const FAIL_VERIFY: u32 = 21;
/// Broker runtime installation failed.
pub const FAIL_INSTALL_BROKER: u32 = 22;
/// FADT SCI Port/Interrupt installation failed.
pub const FAIL_INSTALL_SCI: u32 = 23;
/// AML namespace load failed (see `NamespaceLoadError`).
pub const FAIL_LOAD: u32 = 24;
/// Root Notify handler installation failed.
pub const FAIL_NOTIFY: u32 = 25;

/// One fixed lifecycle message.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Message {
    /// Control operation.
    pub opcode: Opcode,
    /// Non-zero process incarnation selected by DriverManager.
    pub manager_generation: u64,
    /// Operation status.
    pub status: Status,
    /// Operation detail: hello flags, table count, or failure code.
    pub detail: u32,
}

impl Message {
    /// Construct a supervisor hello.
    pub const fn hello(manager_generation: u64, flags: u32) -> Self {
        Self {
            opcode: Opcode::Hello,
            manager_generation,
            status: Status::Ok,
            detail: flags,
        }
    }

    /// Construct readiness after archive/broker validation.
    pub const fn ready(manager_generation: u64, table_count: u32) -> Self {
        Self {
            opcode: Opcode::Ready,
            manager_generation,
            status: Status::ArchiveBrokerReady,
            detail: table_count,
        }
    }

    /// Construct AP-14 namespace-initialization status.
    pub const fn namespace_initialized(
        manager_generation: u64,
        degraded: bool,
        detail: u32,
    ) -> Self {
        Self {
            opcode: Opcode::NamespaceInitialized,
            manager_generation,
            status: if degraded {
                Status::NamespaceInitDegraded
            } else {
                Status::NamespaceInitOk
            },
            detail: detail & INIT_DETAIL_MASK,
        }
    }

    /// Construct a bootstrap phase marker.
    pub const fn phase(manager_generation: u64, phase: u32) -> Self {
        Self {
            opcode: Opcode::Phase,
            manager_generation,
            status: Status::Ok,
            detail: phase,
        }
    }
}

/// Bounded external deadline watchdog used by `driver-manager` to catch
/// wedged AML bootstrap/initialization phases independent of uACPI's inner
/// `uacpi_context_set_loop_timeout`.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct WatchdogDeadline {
    deadline_tick: Option<u64>,
    generation: u64,
}

impl WatchdogDeadline {
    /// Disarmed watchdog.
    pub const fn new() -> Self {
        Self {
            deadline_tick: None,
            generation: 0,
        }
    }

    /// Arm the watchdog for `generation` to expire at `now.saturating_add(timeout_ticks)`.
    pub fn arm(&mut self, generation: u64, now: u64, timeout_ticks: u64) {
        self.generation = generation;
        self.deadline_tick = Some(now.saturating_add(timeout_ticks.max(1)));
    }

    /// Disarm the watchdog.
    pub fn disarm(&mut self) {
        self.deadline_tick = None;
        self.generation = 0;
    }

    /// Whether the watchdog is armed for `generation` and `now >= deadline_tick`.
    pub const fn is_expired(&self, generation: u64, now: u64) -> bool {
        match self.deadline_tick {
            Some(deadline) => self.generation == generation && now >= deadline,
            None => false,
        }
    }

    /// Whether the watchdog is currently armed.
    pub const fn is_armed(&self) -> bool {
        self.deadline_tick.is_some()
    }
}

/// Bounded linear restart-backoff state.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct RestartBackoff {
    failures: u8,
    deadline: u64,
}

impl RestartBackoff {
    /// Empty state; immediate first launch.
    pub const fn new() -> Self {
        Self {
            failures: 0,
            deadline: 0,
        }
    }

    /// Consecutive failed generations.
    pub const fn failures(self) -> u8 {
        self.failures
    }

    /// Earliest monotonic tick for another attempt.
    pub const fn deadline(self) -> u64 {
        self.deadline
    }

    /// Whether a launch is admitted now.
    pub const fn can_attempt(self, now: u64, max_attempts: u8) -> bool {
        self.failures < max_attempts && now >= self.deadline
    }

    /// Record one failed generation and return whether a retry remains.
    pub fn record_failure(&mut self, now: u64, max_attempts: u8, base_delay: u64) -> bool {
        self.failures = self.failures.saturating_add(1);
        if self.failures >= max_attempts {
            self.deadline = u64::MAX;
            return false;
        }
        self.deadline = now.saturating_add(base_delay.saturating_mul(u64::from(self.failures)));
        true
    }

    /// Reset consecutive failure state after readiness.
    pub fn record_ready(&mut self) {
        self.failures = 0;
        self.deadline = 0;
    }

    /// Permanently exhaust this instance.
    pub fn exhaust(&mut self) {
        self.failures = u8::MAX;
        self.deadline = u64::MAX;
    }
}

/// Availability/freeze policy independent from process and IPC mechanisms.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct AvailabilityPolicy {
    runtime_ready: bool,
    last_good_snapshot: bool,
    frozen: bool,
}

impl AvailabilityPolicy {
    /// Initial fail-closed state.
    pub const fn new() -> Self {
        Self {
            runtime_ready: false,
            last_good_snapshot: false,
            frozen: true,
        }
    }

    /// Record runtime readiness. New lifecycle work remains blocked until a
    /// future HMCF/HPCI stage records one validated snapshot.
    pub fn record_runtime_ready(&mut self) {
        self.runtime_ready = true;
        self.frozen = !self.last_good_snapshot;
    }

    /// Record publication of a validated last-good firmware snapshot.
    pub fn record_snapshot(&mut self) {
        self.last_good_snapshot = true;
        self.frozen = !self.runtime_ready;
    }

    /// Freeze new lifecycle work after runtime failure while retaining data.
    pub fn record_runtime_failure(&mut self) {
        self.runtime_ready = false;
        self.frozen = true;
    }

    /// Existing non-ACPI-dependent devices may use last-good data.
    pub const fn existing_devices_may_continue(self) -> bool {
        self.last_good_snapshot
    }

    /// New leases/topology/hotplug require both a ready runtime and snapshot.
    pub const fn new_lifecycle_allowed(self) -> bool {
        self.runtime_ready && self.last_good_snapshot && !self.frozen
    }

    /// Whether the system is explicitly frozen for new lifecycle operations.
    pub const fn frozen(self) -> bool {
        self.frozen
    }
}

/// Encode one exact control message.
pub fn encode(message: Message, output: &mut [u8]) -> Option<usize> {
    if output.len() < MESSAGE_BYTES
        || message.manager_generation == 0
        || (message.opcode == Opcode::Hello && message.detail & !HELLO_FLAGS_V1 != 0)
    {
        return None;
    }
    output[..MESSAGE_BYTES].fill(0);
    output[0..4].copy_from_slice(&MAGIC.to_le_bytes());
    output[4..6].copy_from_slice(&VERSION.to_le_bytes());
    output[6..8].copy_from_slice(&(message.opcode as u16).to_le_bytes());
    output[8..16].copy_from_slice(&message.manager_generation.to_le_bytes());
    output[16..20].copy_from_slice(&(message.status as i32).to_le_bytes());
    output[20..24].copy_from_slice(&message.detail.to_le_bytes());
    Some(MESSAGE_BYTES)
}

/// Decode one exact control message.
pub fn decode(bytes: &[u8]) -> Option<Message> {
    if bytes.len() != MESSAGE_BYTES || u32_at(bytes, 0)? != MAGIC || u16_at(bytes, 4)? != VERSION {
        return None;
    }
    let opcode = Opcode::from_raw(u16_at(bytes, 6)?)?;
    let manager_generation = u64_at(bytes, 8)?;
    let status = Status::from_raw(i32_at(bytes, 16)?)?;
    let detail = u32_at(bytes, 20)?;
    if manager_generation == 0 || (opcode == Opcode::Hello && detail & !HELLO_FLAGS_V1 != 0) {
        return None;
    }
    Some(Message {
        opcode,
        manager_generation,
        status,
        detail,
    })
}

fn u16_at(bytes: &[u8], offset: usize) -> Option<u16> {
    let value = bytes.get(offset..offset + 2)?;
    Some(u16::from_le_bytes([value[0], value[1]]))
}

fn u32_at(bytes: &[u8], offset: usize) -> Option<u32> {
    let value = bytes.get(offset..offset + 4)?;
    Some(u32::from_le_bytes([value[0], value[1], value[2], value[3]]))
}

fn i32_at(bytes: &[u8], offset: usize) -> Option<i32> {
    let value = bytes.get(offset..offset + 4)?;
    Some(i32::from_le_bytes([value[0], value[1], value[2], value[3]]))
}

fn u64_at(bytes: &[u8], offset: usize) -> Option<u64> {
    let value = bytes.get(offset..offset + 8)?;
    Some(u64::from_le_bytes([
        value[0], value[1], value[2], value[3], value[4], value[5], value[6], value[7],
    ]))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lifecycle_messages_round_trip_and_reject_stale_shapes() {
        for message in [
            Message::hello(7, 0),
            Message::ready(7, 12),
            Message::namespace_initialized(7, false, 0),
            Message::namespace_initialized(7, true, INIT_DETAIL_DENIED_PCI_WRITE),
        ] {
            let mut bytes = [0u8; MESSAGE_BYTES];
            assert_eq!(encode(message, &mut bytes), Some(MESSAGE_BYTES));
            assert_eq!(decode(&bytes), Some(message));
        }
        let mut bytes = [0u8; MESSAGE_BYTES];
        assert_eq!(encode(Message::hello(0, 0), &mut bytes), None);
        assert_eq!(encode(Message::hello(1, u32::MAX), &mut bytes), None);
        assert_eq!(decode(&bytes[..MESSAGE_BYTES - 1]), None);
    }

    #[test]
    fn watchdog_deadline_arms_checks_generation_and_disarms() {
        let mut wd = WatchdogDeadline::new();
        assert!(!wd.is_armed());
        assert!(!wd.is_expired(1, 100));
        wd.arm(3, 50, 100);
        assert!(wd.is_armed());
        assert!(!wd.is_expired(3, 149));
        assert!(wd.is_expired(3, 150));
        assert!(!wd.is_expired(2, 500));
        wd.disarm();
        assert!(!wd.is_armed());
        assert!(!wd.is_expired(3, 500));
    }

    #[test]
    fn restart_backoff_is_bounded_and_saturating() {
        let mut backoff = RestartBackoff::new();
        assert!(backoff.record_failure(10, 3, 100));
        assert_eq!(backoff.deadline(), 110);
        assert!(!backoff.can_attempt(109, 3));
        assert!(backoff.record_failure(u64::MAX - 1, 3, 100));
        assert_eq!(backoff.deadline(), u64::MAX);
        assert!(!backoff.record_failure(u64::MAX, 3, 100));
        backoff.record_ready();
        assert_eq!(backoff, RestartBackoff::new());
        backoff.exhaust();
        assert!(!backoff.can_attempt(u64::MAX, u8::MAX));
    }

    #[test]
    fn failure_freezes_new_work_but_preserves_last_good_devices() {
        let mut policy = AvailabilityPolicy::new();
        policy.record_runtime_ready();
        assert!(policy.frozen());
        policy.record_snapshot();
        assert!(policy.new_lifecycle_allowed());
        policy.record_runtime_failure();
        assert!(policy.frozen());
        assert!(policy.existing_devices_may_continue());
        assert!(!policy.new_lifecycle_allowed());
        policy.record_runtime_ready();
        assert!(policy.new_lifecycle_allowed());
    }
}
