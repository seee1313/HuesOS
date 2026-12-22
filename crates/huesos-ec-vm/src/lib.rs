#![no_std]
//! Behavioral VM of the ITE-class embedded controller (EC) of the
//! Infinix YL51A5 (Ryzen 5 7430U).
//!
//! `EcVm` answers the ACPI EC byte protocol on the `0x62` (data) /
//! `0x66` (command/status) port interface through the `on_*` entry
//! points; every entry point takes a caller-supplied `now_ms` timestamp,
//! so the model is deterministic and needs no clock of its own (and no
//! `unsafe`). The model covers:
//!
//! * protocol timing: IBF hold, response latency, OBF latching;
//! * EC RAM ([`map`]) with animated battery, thermal and fan cells;
//! * ACPI query events (`0x84`, `\_Qxx` stand-ins) with a pending queue;
//! * a **violation ledger**: anything a client does that would wedge or
//!   damage a real EC — writing while busy, unknown commands,
//!   unauthorized cell writes, output overruns, phase desyncs — is
//!   recorded so tests can fail loudly ("damage is visible").
//!
//! Consumed by the `huesos-ec-proto` host tests and by the `ec-sim`
//! service that backs the kernel PIO loopback in QEMU test boots. The
//! RAM map in [`map`] is a placeholder until the real map lands from
//! `ec_probe.py` dumps.

pub mod map;

/// Status-port bit: output buffer full (data byte ready for the host).
pub const ST_OBF: u8 = 1 << 0;
/// Status-port bit: input buffer full (EC busy accepting a host byte).
pub const ST_IBF: u8 = 1 << 1;
/// Status-port bit: SCI event pending (query available).
pub const ST_SCI: u8 = 1 << 2;

/// Read one EC RAM cell (host sends: cmd, then address byte).
pub const CMD_RD_EC: u8 = 0x80;
/// Write one EC RAM cell (host sends: cmd, address, value).
pub const CMD_WR_EC: u8 = 0x81;
/// Fetch one pending ACPI query event (0x00 when none).
pub const CMD_QRY: u8 = 0x84;

/// How long the EC holds IBF after accepting a host byte, ms.
pub const IBF_HOLD_MS: u64 = 1;
/// Response latency of read/query commands, ms.
pub const RESP_MS: u64 = 2;

/// Battery status: discharging.
pub const BAT_DISCHARGING: u8 = 1 << 0;
/// Battery status: charging.
pub const BAT_CHARGING: u8 = 1 << 1;
/// Battery status: critically low.
pub const BAT_CRITICAL: u8 = 1 << 2;

/// Maximum number of violations kept in the ledger slice.
pub const VIOLATION_CAP: usize = 16;

/// Ledger padding value (never reported: the accessor slices to
/// `violation_count`).
const ZERO_VIOLATION: Violation = Violation {
    at_ms: 0,
    kind: ViolationKind::PhaseDesync,
    detail: 0,
};

/// Things a client can do to a real EC that wedge or damage it.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum ViolationKind {
    /// Host wrote a byte while IBF was still set (protocol race).
    WriteWhileBusy,
    /// Command byte outside the modelled set.
    UnknownCommand,
    /// `WR_EC` to a cell that was never authorized for writes.
    UnauthorizedWrite,
    /// A new response latched over unread output (OBF overrun).
    ObfOverrun,
    /// Data/command byte outside the expected phase.
    PhaseDesync,
    /// Data port read with no output pending.
    ReadWithoutData,
    /// Query queue overflowed; an event was dropped.
    QueryOverflow,
    /// Host wrote the config data port `0x2F` (flash-adjacent config
    /// writes are forbidden from every HuesOS component).
    ConfigDataWrite,
}

/// One recorded violation.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Violation {
    /// Model timestamp of the offending operation.
    pub at_ms: u64,
    /// What happened.
    pub kind: ViolationKind,
    /// Offending byte / address / value context.
    pub detail: u16,
}

/// The world the EC sees (tester knobs).
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub struct Scenario {
    /// AC adapter plugged in.
    pub ac_present: bool,
    /// Battery charging (only honored with `ac_present`).
    pub charging: bool,
    /// CPU load percent, 0..=100; drives heat and battery drain.
    pub load_pct: u8,
    /// Lid switch state.
    pub lid_open: bool,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Phase {
    Idle,
    RdAddr,
    WrAddr,
    WrVal { addr: u8 },
}

/// The virtual embedded controller.
pub struct EcVm {
    now_ms: u64,
    ram: [u8; 256],
    auth_writes: [bool; 256],
    phase: Phase,
    ibf_clear_at: u64,
    out_at: u64,
    pending_out: Option<u8>,
    data_reg: u8,
    data_ready: bool,
    queries: [u8; 16],
    q_head: usize,
    q_len: usize,
    scenario: Scenario,
    last_dync_ms: u64,
    temp_dc: i32,
    rpm_smooth: i32,
    hot_latched: bool,
    violations: [Violation; VIOLATION_CAP],
    violation_count: u16,
    violation_kinds: u8,
    cfg_index: u8,
    fan_manual: Option<u8>,
}

impl EcVm {
    /// Create a model with a default plugged-in scenario starting at
    /// `now_ms`.
    pub fn new(now_ms: u64) -> Self {
        let mut vm = Self {
            now_ms,
            ram: [0; 256],
            auth_writes: [false; 256],
            phase: Phase::Idle,
            ibf_clear_at: 0,
            out_at: 0,
            pending_out: None,
            data_reg: 0,
            data_ready: false,
            queries: [0; 16],
            q_head: 0,
            q_len: 0,
            scenario: Scenario {
                ac_present: true,
                charging: false,
                load_pct: 10,
                lid_open: true,
            },
            last_dync_ms: now_ms,
            temp_dc: 400,
            rpm_smooth: 0,
            hot_latched: false,
            violations: [ZERO_VIOLATION; VIOLATION_CAP],
            violation_count: 0,
            violation_kinds: 0,
            cfg_index: 0,
            fan_manual: None,
        };
        vm.set_u16(map::BAT_DESIGN, 4200);
        vm.set_u16(map::BAT_FULL, 3800);
        vm.set_u16(map::BAT_REMAIN, 2850);
        for a in map::SIM_SCRATCH..=map::SIM_SCRATCH_END {
            vm.authorize_write(a, true);
        }
        // Fan PWM duty is a normal control target (the EC fan controller
        // expects the OS to write it); such writes are not damage.
        vm.authorize_write(map::FAN_PWM, true);
        vm.dynamics(now_ms);
        vm
    }

    /// Port `0x2E` write: latch the config index selector. HuesOS only
    /// ever selects the identification window
    /// ([`map::CONFIG_ID_FIRST`]..=[`map::CONFIG_ID_LAST`]); the model
    /// latches any byte so a buggy client is visible via reads.
    pub fn on_write_config_index(&mut self, byte: u8) {
        self.cfg_index = byte;
    }

    /// Port `0x2E` read: the latched selector (diagnostics only).
    pub fn on_read_config_index(&self) -> u8 {
        self.cfg_index
    }

    /// Port `0x2F` read (read-only identification): the chip-ID block
    /// for indexes [`map::CONFIG_ID_FIRST`]..=[`map::CONFIG_ID_LAST`],
    /// `0xFF` for anything else (no config-mode shadow registers modelled).
    pub fn on_read_config_data(&self) -> u8 {
        let idx = self.cfg_index;
        if (map::CONFIG_ID_FIRST..=map::CONFIG_ID_LAST).contains(&idx) {
            map::CHIP_ID_REGS[usize::from(idx - map::CONFIG_ID_FIRST)]
        } else {
            0xFF
        }
    }

    /// Port `0x2F` write: always refused and flagged — writing the
    /// config data port is the config-mode family that can reflash the
    /// EC, the one absolute line HuesOS never crosses.
    pub fn on_write_config_data(&mut self, now_ms: u64, byte: u8) {
        self.now_ms = now_ms;
        self.flag(ViolationKind::ConfigDataWrite, u16::from(byte));
    }

    /// Port `0x66` write (command byte).
    pub fn on_write_cmd(&mut self, now_ms: u64, byte: u8) {
        self.settle(now_ms);
        if now_ms < self.ibf_clear_at {
            self.flag(ViolationKind::WriteWhileBusy, u16::from(byte));
            return;
        }
        if self.phase != Phase::Idle {
            self.flag(ViolationKind::PhaseDesync, u16::from(byte));
            self.phase = Phase::Idle;
        }
        self.ibf_clear_at = now_ms + IBF_HOLD_MS;
        if byte == CMD_RD_EC {
            self.phase = Phase::RdAddr;
        } else if byte == CMD_WR_EC {
            self.phase = Phase::WrAddr;
        } else if byte == CMD_QRY {
            let q = self.pop_query();
            self.queue_out(now_ms, q);
        } else {
            self.flag(ViolationKind::UnknownCommand, u16::from(byte));
        }
    }

    /// Port `0x62` write (data byte).
    pub fn on_write_data(&mut self, now_ms: u64, byte: u8) {
        self.settle(now_ms);
        if now_ms < self.ibf_clear_at {
            self.flag(ViolationKind::WriteWhileBusy, u16::from(byte));
            return;
        }
        self.ibf_clear_at = now_ms + IBF_HOLD_MS;
        match self.phase {
            Phase::RdAddr => {
                self.phase = Phase::Idle;
                let v = self.sim_read(byte);
                self.queue_out(now_ms, v);
            }
            Phase::WrAddr => self.phase = Phase::WrVal { addr: byte },
            Phase::WrVal { addr } => {
                self.phase = Phase::Idle;
                if self.sim_write(now_ms, addr, byte) {
                    return;
                }
                if !self.auth_writes[usize::from(addr)] {
                    self.flag(ViolationKind::UnauthorizedWrite, u16::from(addr));
                }
                self.ram[usize::from(addr)] = byte;
                // A manual fan-duty write overrides the thermal curve
                // until the model is rebuilt (full control, PR-4).
                if addr == map::FAN_PWM {
                    self.fan_manual = Some(byte);
                }
            }
            Phase::Idle => {
                self.flag(ViolationKind::PhaseDesync, u16::from(byte));
            }
        }
    }

    /// Port `0x66` read (status byte).
    pub fn on_read_status(&mut self, now_ms: u64) -> u8 {
        self.settle(now_ms);
        let mut st = 0u8;
        if self.data_ready {
            st |= ST_OBF;
        }
        if now_ms < self.ibf_clear_at {
            st |= ST_IBF;
        }
        if self.q_len > 0 {
            st |= ST_SCI;
        }
        st
    }

    /// Port `0x62` read (output data byte).
    pub fn on_read_data(&mut self, now_ms: u64) -> u8 {
        self.settle(now_ms);
        if !self.data_ready {
            self.flag(ViolationKind::ReadWithoutData, 0);
            return 0xFF;
        }
        self.data_ready = false;
        self.data_reg
    }

    /// Run the firmware loop step: settle protocol work and update the
    /// dynamic cells (battery, thermal, fan) from the scenario.
    pub fn advance(&mut self, now_ms: u64) {
        self.settle(now_ms);
        self.dynamics(now_ms);
    }

    /// Update the world; flips raise their ACPI query events. The new
    /// scenario applies to the dynamics step at `now_ms`.
    pub fn set_scenario(&mut self, now_ms: u64, sc: Scenario) {
        if sc.ac_present != self.scenario.ac_present {
            self.push_query(map::EVT_AC_CHANGE);
        }
        if sc.lid_open != self.scenario.lid_open {
            self.push_query(map::EVT_LID);
        }
        self.scenario = sc;
        self.advance(now_ms);
    }

    /// Current scenario.
    pub fn scenario(&self) -> Scenario {
        self.scenario
    }

    /// Allow or revoke host writes to one EC RAM cell. Production
    /// clients are read-only: every `WR_EC` to a non-authorized cell is
    /// recorded as a violation.
    pub fn authorize_write(&mut self, addr: u8, allow: bool) {
        self.auth_writes[usize::from(addr)] = allow;
    }

    /// Inject an ACPI query event (EC-side `\_Qxx` stand-in).
    pub fn inject_query(&mut self, q: u8) {
        self.push_query(q);
    }

    /// Direct EC RAM read (tests, inspection).
    pub fn peek(&self, addr: u8) -> u8 {
        self.ram[usize::from(addr)]
    }

    /// Direct little-endian u16 EC RAM read (tests, inspection).
    pub fn peek_u16(&self, addr: u8) -> u16 {
        let lo = u16::from(self.ram[usize::from(addr)]);
        let hi = u16::from(self.ram[usize::from(addr) + 1]);
        lo | (hi << 8)
    }

    /// Recorded violations (bounded slice; see [`Self::violation_count`]
    /// for the full count).
    pub fn violations(&self) -> &[Violation] {
        let n = usize::from(self.violation_count.min(VIOLATION_CAP as u16));
        &self.violations[..n]
    }

    /// Total violations recorded (may exceed the kept slice).
    pub fn violation_count(&self) -> u16 {
        self.violation_count
    }

    /// Bitmask OR of every `ViolationKind` observed so far
    /// (bit `kind as u8` per kind).
    pub fn violation_kind_mask(&self) -> u8 {
        self.violation_kinds
    }

    /// Reads of the sim block (`map::SIM_BASE`..=`map::SIM_MAGIC`) return
    /// live harness state instead of RAM. Ordinary cells pass through.
    fn sim_read(&self, addr: u8) -> u8 {
        if !(map::SIM_BASE..=map::SIM_MAGIC).contains(&addr) {
            return self.ram[usize::from(addr)];
        }
        match addr {
            map::SIM_VIOLATION_COUNT => self.violation_count as u8,
            map::SIM_VIOLATION_COUNT_HI => (self.violation_count >> 8) as u8,
            map::SIM_VIOLATION_KINDS => self.violation_kinds,
            map::SIM_SCENARIO => self.ram[usize::from(map::SIM_SCENARIO)],
            map::SIM_MAGIC => map::SIM_MAGIC_VALUE,
            _ => 0,
        }
    }

    /// Sim-block writes drive the harness world instead of RAM and are
    /// never flagged: the block exists only in `ec_sim=1` boots, where
    /// there is no real EC to damage. Returns `true` when consumed.
    fn sim_write(&mut self, now_ms: u64, addr: u8, byte: u8) -> bool {
        if !(map::SIM_BASE..=map::SIM_MAGIC).contains(&addr) {
            return false;
        }
        match addr {
            map::SIM_SCENARIO => {
                self.ram[usize::from(map::SIM_SCENARIO)] = byte;
                let sc = Scenario {
                    ac_present: byte & 1 != 0,
                    charging: byte & 2 != 0,
                    load_pct: (byte >> 4).min(10) * 10,
                    lid_open: byte & 4 != 0,
                };
                self.set_scenario(now_ms, sc);
            }
            map::SIM_EVENT => {
                self.inject_query(byte);
            }
            _ => {}
        }
        true
    }

    fn settle(&mut self, now_ms: u64) {
        self.now_ms = now_ms;
        if now_ms >= self.out_at {
            if let Some(v) = self.pending_out.take() {
                self.data_reg = v;
                self.data_ready = true;
            }
        }
    }

    fn queue_out(&mut self, now_ms: u64, value: u8) {
        if self.data_ready {
            self.flag(ViolationKind::ObfOverrun, u16::from(self.data_reg));
        }
        self.pending_out = Some(value);
        self.out_at = now_ms + RESP_MS;
    }

    fn push_query(&mut self, q: u8) {
        if self.q_len == self.queries.len() {
            self.flag(ViolationKind::QueryOverflow, u16::from(q));
            return;
        }
        let tail = (self.q_head + self.q_len) % self.queries.len();
        self.queries[tail] = q;
        self.q_len += 1;
    }

    fn pop_query(&mut self) -> u8 {
        if self.q_len == 0 {
            return 0;
        }
        let v = self.queries[self.q_head];
        self.q_head = (self.q_head + 1) % self.queries.len();
        self.q_len -= 1;
        v
    }

    fn set_u16(&mut self, addr: u8, v: u16) {
        let i = usize::from(addr);
        self.ram[i] = (v & 0xFF) as u8;
        self.ram[i + 1] = (v >> 8) as u8;
    }

    fn flag(&mut self, kind: ViolationKind, detail: u16) {
        if let Some(slot) = self.violations.get_mut(usize::from(self.violation_count)) {
            *slot = Violation {
                at_ms: self.now_ms,
                kind,
                detail,
            };
        }
        self.violation_kinds |= 1u8 << (kind as u8);
        self.violation_count = self.violation_count.saturating_add(1);
    }

    fn dynamics(&mut self, now_ms: u64) {
        let dt = now_ms.saturating_sub(self.last_dync_ms);
        self.last_dync_ms = now_ms;

        // Thermal: heat from load, cooling from airflow (previous rpm).
        let load = i32::from(self.scenario.load_pct.min(100));
        let cooling = self.rpm_smooth / 25;
        self.temp_dc = (400 + load * 4 - cooling).clamp(300, 1000);

        // Fan curve from the new temperature; the lag lives in the
        // tachometer smoothing below. A manual duty write (PR-4
        // control) overrides the curve.
        let mut duty: u8 = 0;
        for (break_dc, d) in map::FAN_CURVE {
            if self.temp_dc >= i32::from(break_dc) {
                duty = d;
            }
        }
        let duty = self.fan_manual.unwrap_or(duty);
        let target_rpm = i32::from(duty) * 4;
        self.rpm_smooth += (target_rpm - self.rpm_smooth) / 4;

        // Battery: positive rate = discharge (ACPI convention).
        let full = i32::from(self.peek_u16(map::BAT_FULL));
        let charging_now = self.scenario.charging && self.scenario.ac_present;
        let mut rate_out: i32 = 120 + load * 8;
        if self.scenario.ac_present {
            rate_out = 0;
        }
        if charging_now {
            rate_out = -1800;
        }
        let mut remain = i32::from(self.peek_u16(map::BAT_REMAIN));
        let delta = (i64::from(rate_out) * dt as i64) / 3_600_000;
        remain -= delta as i32;
        remain = remain.clamp(0, full);

        let mut status: u8 = 0;
        if !self.scenario.ac_present {
            status |= BAT_DISCHARGING;
        }
        if charging_now {
            status |= BAT_CHARGING;
        }
        if remain * 20 <= full {
            status |= BAT_CRITICAL;
        }
        let mut volt = 11400 - load * 2;
        if charging_now {
            volt += 1000;
        }

        self.ram[usize::from(map::AC_PRESENT)] = u8::from(self.scenario.ac_present);
        self.ram[usize::from(map::LID_STATE)] = u8::from(self.scenario.lid_open);
        self.set_u16(map::TEMP_CPU, self.temp_dc.clamp(0, 65535) as u16);
        self.ram[usize::from(map::FAN_PWM)] = duty;
        self.set_u16(map::FAN_RPM, self.rpm_smooth.clamp(0, 65535) as u16);
        self.ram[usize::from(map::BAT_STATUS)] = status;
        self.set_u16(map::BAT_RATE, rate_out as u16);
        self.set_u16(map::BAT_REMAIN, remain.clamp(0, 65535) as u16);
        self.set_u16(map::BAT_VOLT, volt.clamp(0, 65535) as u16);

        // Thermal threshold event (edge-triggered).
        let hot = self.temp_dc >= 850;
        if hot && !self.hot_latched {
            self.push_query(map::EVT_THERMAL);
        }
        self.hot_latched = hot;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ibf_lifecycle_sets_and_clears() {
        let mut vm = EcVm::new(0);
        vm.on_write_cmd(0, CMD_RD_EC);
        assert_eq!(vm.on_read_status(0) & ST_IBF, ST_IBF);
        assert_eq!(vm.on_read_status(IBF_HOLD_MS) & ST_IBF, 0);
    }

    #[test]
    fn query_fifo_and_empty_read() {
        let mut vm = EcVm::new(0);
        vm.inject_query(0x21);
        vm.inject_query(0x22);
        vm.on_write_cmd(0, CMD_QRY);
        assert_eq!(vm.on_read_data(RESP_MS), 0x21);
        vm.on_write_cmd(10, CMD_QRY);
        assert_eq!(vm.on_read_data(10 + RESP_MS), 0x22);
        vm.on_write_cmd(20, CMD_QRY);
        assert_eq!(vm.on_read_data(20 + RESP_MS), 0x00);
    }

    #[test]
    fn scenario_flips_raise_events() {
        let mut vm = EcVm::new(0);
        let mut sc = vm.scenario();
        sc.ac_present = false;
        vm.set_scenario(1000, sc);
        sc.lid_open = false;
        vm.set_scenario(2000, sc);
        vm.on_write_cmd(3000, CMD_QRY);
        assert_eq!(vm.on_read_data(3000 + RESP_MS), map::EVT_AC_CHANGE);
        vm.on_write_cmd(4000, CMD_QRY);
        assert_eq!(vm.on_read_data(4000 + RESP_MS), map::EVT_LID);
    }

    #[test]
    fn battery_moves_in_both_directions() {
        let mut vm = EcVm::new(0);
        let start = vm.peek_u16(map::BAT_REMAIN);
        let mut sc = vm.scenario();
        sc.ac_present = false;
        sc.charging = false;
        sc.load_pct = 100;
        vm.set_scenario(0, sc);
        vm.advance(60_000);
        let drained = vm.peek_u16(map::BAT_REMAIN);
        assert!(drained < start, "battery must drain on load");

        sc.ac_present = true;
        sc.charging = true;
        vm.set_scenario(60_000, sc);
        vm.advance(3_600_000);
        let charged = vm.peek_u16(map::BAT_REMAIN);
        assert!(charged > drained, "battery must charge on AC");
    }

    #[test]
    fn fan_curve_spin_up_under_load() {
        let mut vm = EcVm::new(0);
        let mut sc = vm.scenario();
        sc.load_pct = 100;
        vm.set_scenario(0, sc);
        for step in 1..=60u64 {
            vm.advance(step * 1000);
        }
        assert!(vm.peek_u16(map::FAN_RPM) > 0, "fan must spin up");
        assert!(vm.peek_u16(map::TEMP_CPU) > 400, "temp must rise");
    }

    #[test]
    fn unauthorized_write_is_flagged() {
        let mut vm = EcVm::new(0);
        vm.on_write_cmd(0, CMD_WR_EC);
        vm.on_write_data(2, 0x70);
        vm.on_write_data(4, 0xAB);
        assert_eq!(vm.peek(0x70), 0xAB);
        assert_eq!(vm.violation_count(), 1);
        assert_eq!(vm.violations()[0].kind, ViolationKind::UnauthorizedWrite);
    }

    #[test]
    fn busy_write_is_flagged() {
        let mut vm = EcVm::new(0);
        vm.on_write_cmd(0, CMD_RD_EC);
        vm.on_write_cmd(0, CMD_RD_EC);
        assert_eq!(vm.violations()[0].kind, ViolationKind::WriteWhileBusy);
    }

    #[test]
    fn unknown_command_is_flagged() {
        let mut vm = EcVm::new(0);
        vm.on_write_cmd(0, 0x99);
        assert_eq!(vm.violations()[0].kind, ViolationKind::UnknownCommand);
    }

    #[test]
    fn overrun_is_flagged() {
        let mut vm = EcVm::new(0);
        vm.inject_query(0x21);
        vm.on_write_cmd(0, CMD_QRY);
        assert_eq!(vm.on_read_status(RESP_MS) & ST_OBF, ST_OBF);
        vm.on_write_cmd(RESP_MS + 10, CMD_QRY);
        let found = vm
            .violations()
            .iter()
            .any(|v| v.kind == ViolationKind::ObfOverrun);
        assert!(found, "overrun must be flagged");
    }

    #[test]
    fn map_cells_do_not_overlap() {
        let spans: [(u8, u8, &str); 11] = [
            (map::AC_PRESENT, 1, "ac"),
            (map::LID_STATE, 1, "lid"),
            (map::TEMP_CPU, 2, "temp"),
            (map::FAN_PWM, 1, "pwm"),
            (map::FAN_RPM, 2, "rpm"),
            (map::BAT_STATUS, 1, "bat_status"),
            (map::BAT_RATE, 2, "bat_rate"),
            (map::BAT_REMAIN, 2, "bat_remain"),
            (map::BAT_VOLT, 2, "bat_volt"),
            (map::BAT_DESIGN, 2, "bat_design"),
            (map::BAT_FULL, 2, "bat_full"),
        ];
        for (i, &(a0, al, an)) in spans.iter().enumerate() {
            for &(b0, bl, bn) in spans.iter().skip(i + 1) {
                let disjoint = a0 + al <= b0 || b0 + bl <= a0;
                assert!(disjoint, "{} overlaps {}", an, bn);
            }
        }
    }

    #[test]
    fn sim_block_drives_world_and_reports_damage() {
        let mut vm = EcVm::new(0);
        // Sim magic is visible through an ordinary protocol read.
        vm.on_write_cmd(1, CMD_RD_EC);
        vm.on_write_data(3, map::SIM_MAGIC);
        assert_eq!(vm.on_read_data(3 + RESP_MS), map::SIM_MAGIC_VALUE);

        // An unauthorized write bumps the ledger (damage visibility).
        vm.on_write_cmd(10, CMD_WR_EC);
        vm.on_write_data(12, 0x00);
        vm.on_write_data(14, 0x99);
        assert_eq!(vm.violation_count(), 1);
        assert_eq!(
            vm.violation_kind_mask(),
            1u8 << (ViolationKind::UnauthorizedWrite as u8)
        );

        // The ledger is readable through the sim block.
        vm.on_write_cmd(20, CMD_RD_EC);
        vm.on_write_data(22, map::SIM_VIOLATION_COUNT);
        assert_eq!(vm.on_read_data(22 + RESP_MS), 1);
        vm.on_write_cmd(25, CMD_RD_EC);
        vm.on_write_data(27, map::SIM_VIOLATION_COUNT_HI);
        assert_eq!(vm.on_read_data(27 + RESP_MS), 0);

        // A scenario write raises the matching ACPI query event.
        // Byte 0x14: lid open, AC off, load 10 -> only AC flips.
        vm.on_write_cmd(30, CMD_WR_EC);
        vm.on_write_data(32, map::SIM_SCENARIO);
        vm.on_write_data(34, 0x14);
        vm.on_write_cmd(36, CMD_QRY);
        assert_eq!(vm.on_read_data(36 + RESP_MS), map::EVT_AC_CHANGE);

        // Scratch writes round-trip and are never flagged.
        vm.on_write_cmd(40, CMD_WR_EC);
        vm.on_write_data(42, map::SIM_SCRATCH);
        vm.on_write_data(44, 0xA5);
        vm.on_write_cmd(46, CMD_RD_EC);
        vm.on_write_data(48, map::SIM_SCRATCH);
        assert_eq!(vm.on_read_data(48 + RESP_MS), 0xA5);
        assert_eq!(vm.violation_count(), 1);
    }

    #[test]
    fn config_index_window_reads_chip_id() {
        let mut vm = EcVm::new(0);
        vm.on_write_config_index(map::CONFIG_ID_FIRST);
        assert_eq!(vm.on_read_config_index(), map::CONFIG_ID_FIRST);
        assert_eq!(vm.on_read_config_data(), map::CHIP_ID_REGS[0]);
        vm.on_write_config_index(0x21);
        assert_eq!(vm.on_read_config_data(), map::CHIP_ID_REGS[1]);
        vm.on_write_config_index(map::CONFIG_ID_LAST);
        assert_eq!(
            vm.on_read_config_data(),
            map::CHIP_ID_REGS[map::CHIP_ID_REGS.len() - 1]
        );
    }

    #[test]
    fn config_index_outside_window_reads_ff() {
        let mut vm = EcVm::new(0);
        vm.on_write_config_index(0x1F);
        assert_eq!(vm.on_read_config_data(), 0xFF);
        vm.on_write_config_index(0x30);
        assert_eq!(vm.on_read_config_data(), 0xFF);
        vm.on_write_config_index(0x87);
        assert_eq!(vm.on_read_config_data(), 0xFF);
    }

    #[test]
    fn config_data_write_is_flagged_and_refused() {
        let mut vm = EcVm::new(0);
        vm.on_write_config_index(map::CONFIG_ID_FIRST);
        vm.on_write_config_data(5, 0xAA);
        assert_eq!(vm.violation_count(), 1);
        assert_ne!(
            vm.violation_kind_mask() & (1u8 << (ViolationKind::ConfigDataWrite as u8)),
            0
        );
        // The refused write changed nothing readable.
        assert_eq!(vm.on_read_config_data(), map::CHIP_ID_REGS[0]);
    }

    /// Drive one clean `WR_EC` write through the byte protocol.
    fn write_cell(vm: &mut EcVm, addr: u8, value: u8) {
        vm.on_write_cmd(10, CMD_WR_EC);
        vm.on_write_data(20, addr);
        vm.on_write_data(30, value);
    }

    #[test]
    fn fan_pwm_write_is_control_not_damage() {
        let mut vm = EcVm::new(0);
        write_cell(&mut vm, map::FAN_PWM, 0xC0);
        assert_eq!(vm.sim_read(map::FAN_PWM), 0xC0);
        assert_eq!(vm.violation_count(), 0);
    }

    #[test]
    fn fan_pwm_manual_duty_overrides_curve() {
        let mut vm = EcVm::new(0);
        write_cell(&mut vm, map::FAN_PWM, 0xC0);
        vm.advance(60_000);
        // The manual duty survives thermal dynamics and drives the
        // tachometer (0xC0 * 4 = 768 target RPM, smoothed).
        assert_eq!(vm.sim_read(map::FAN_PWM), 0xC0);
        assert!(vm.peek_u16(map::FAN_RPM) > 0);
    }

    #[test]
    fn raw_scratch_write_round_trip_is_clean() {
        let mut vm = EcVm::new(0);
        write_cell(&mut vm, map::SIM_SCRATCH + 5, 0x5A);
        assert_eq!(vm.sim_read(map::SIM_SCRATCH + 5), 0x5A);
        assert_eq!(vm.violation_count(), 0);
    }
}
