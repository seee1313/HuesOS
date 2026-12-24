#![no_std]
//! Behavioral VM of the ITE-class embedded controller (EC) of the
//! Infinix YL51A5 (Ryzen 5 7430U), faithful to the real firmware
//! (ITE EC-V14.4-class 8051 controller, V09.02.516.0.14).
//!
//! `EcVm` answers the ACPI EC byte protocol on the `0x62` (data) /
//! `0x66` (command/status) port interface through the `on_*` entry
//! points; every entry point takes a caller-supplied `now_ms` timestamp,
//! so the model is deterministic and needs no clock of its own (and no
//! `unsafe`). The model covers:
//!
//! * protocol timing: IBF hold, response latency, OBF latching;
//! * the REAL EC RAM map ([`map`]) with animated battery, thermal and
//!   fan cells, big-endian RPM/alarm words, the factory command
//!   mailbox and the S5 wake alarm;
//! * the **GodMode service channel** (port commands `0xA3`/`0xA2`/
//!   `0xA4`/`0xA5`) with the documented XRAM/MMIO targets — chip-ID,
//!   power state, kbd-backlight PWM, sleep LED, fan power line;
//! * ACPI query events with the real `\_Qxx` numbers and a pending
//!   queue;
//! * a **violation ledger**: anything a client does that would wedge or
//!   damage a real EC — writing while busy, unknown commands,
//!   unauthorized cell writes, output overruns, phase desyncs, the
//!   flash-entry command `0xDC`, GPIO red-zone writes — is recorded so
//!   tests can fail loudly ("damage is visible").
//!
//! Consumed by the `huesos-ec-proto` host tests and by the `ec-sim`
//! service that backs the kernel PIO loopback in QEMU test boots. The
//! register sources (dump reverse vs live observation on the user's
//! laptop) are labelled per cell in `docs/EC_INFINIX_YL51A5.md`.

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

/// Battery status: discharging (`_BST` bit0).
pub const BAT_DISCHARGING: u8 = 1 << 0;
/// Battery status: charging (`_BST` bit1).
pub const BAT_CHARGING: u8 = 1 << 1;
/// Battery status: critically low (`_BST` bit6 on this EC).
pub const BAT_CRITICAL: u8 = 1 << 6;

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
    /// Host sent the flash-entry command `0xDC` on the command port —
    /// the one byte that makes the real EC kill cooling and wait for a
    /// flash erase. Nothing in HuesOS may ever send it.
    FlashCommand,
    /// GodMode write into the GPIO red zone `0x1601..=0x160D`
    /// (VR_ON / 3.3 V / 5 V / charger gates) or a factory GPIO command.
    /// On the real EC a wrong bit cuts power instantly.
    GpioRedZone,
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
    GmAddrHi,
    GmAddrLo,
    GmWriteData,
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
    overheat_latched: bool,
    bat_band: u8,
    limit_latched: bool,
    hb_accum_ms: u64,
    violations: [Violation; VIOLATION_CAP],
    violation_count: u16,
    violation_kinds: u16,
    cfg_index: u8,
    gm_addr: u16,
    gm_kbd_bl_pwm: u8,
    gm_sleep_led: u8,
    gm_fan_power: u8,
    turbo: bool,
    last_led_arg: u8,
    ec_reset_armed: bool,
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
            rpm_smooth: 96,
            hot_latched: false,
            overheat_latched: false,
            bat_band: 3,
            limit_latched: false,
            hb_accum_ms: 0,
            violations: [ZERO_VIOLATION; VIOLATION_CAP],
            violation_count: 0,
            violation_kinds: 0,
            cfg_index: 0,
            gm_addr: 0,
            gm_kbd_bl_pwm: 0,
            gm_sleep_led: 0,
            gm_fan_power: 1,
            turbo: false,
            last_led_arg: 0,
            ec_reset_armed: false,
        };
        // Platform init constants (firmware writes these once).
        vm.ram[usize::from(map::EC_STATUS)] = 0x01;
        vm.ram[usize::from(map::CONST_INIT_34)] = 0x80;
        vm.ram[usize::from(map::CONST_INIT_36)] = 0x3A;
        vm.ram[usize::from(map::CONST_INIT_3B)] = 0x01;
        vm.ram[usize::from(map::FIRST_SECOND)] = 1;
        // Battery block defaults: the values live-observed on the
        // user's Infinix YL51A5 (see docs/EC_INFINIX_YL51A5.md, "LIVE").
        vm.ram[usize::from(map::BAT_READY)] = 0x01;
        vm.set_u16(map::BAT_SERIAL, 7163);
        vm.set_u16(map::BAT_DESIGN_MV, 4330);
        vm.set_u16(map::BAT_DESIGN, 11550);
        vm.set_u16(map::BAT_FULL, 3191);
        vm.set_u16(map::BAT_REMAIN, 2400);
        vm.set_u16(map::BAT_CHARGER_MAX, 2000);
        vm.set_u16(map::BAT_CALIB, 0);
        vm.ram[usize::from(map::CHARGE_LIMIT)] = 100;
        vm.ram[usize::from(map::BAT_CUTOFF_TEMP)] = 45;
        vm.ram[usize::from(map::POWER_LOSS_MODE)] = 0x05;
        // Documented R/W control cells: writes here are control, not
        // damage. Everything else stays unauthorized (flagged+stored).
        let control_cells: [u8; 22] = [
            map::SLEEP_LOCK,
            map::KBD_BL_FORCE_OFF,
            map::FN_LOCK,
            map::EC_RESET,
            map::FACTORY_CMD,
            map::FACTORY_EXEC,
            map::FACTORY_ARG,
            map::FAN_PWM,
            map::FAN_MODE,
            map::NTC2_TEMP,
            map::ACPI_OS_ENABLE,
            map::CHARGE_LIMIT,
            map::KBD_BL_AC_TIMER,
            map::KBD_BL_BAT_TIMER,
            map::TOUCHPAD_MODE,
            map::BAT_LOW_NOTIFY,
            map::PERIPH_SLEEP_LOCK,
            map::PERIPH_SLEEP_LOCK + 1,
            map::S5_ALARM,
            map::S5_ALARM + 1,
            map::S5_ALARM_FIRED,
            map::POWER_LOSS_MODE,
        ];
        for a in control_cells {
            vm.authorize_write(a, true);
        }
        for a in map::SIM_SCRATCH..=map::SIM_SCRATCH_END {
            vm.authorize_write(a, true);
        }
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
        } else if byte == map::CMD_GM_ADDR_HI {
            self.phase = Phase::GmAddrHi;
        } else if byte == map::CMD_GM_ADDR_LO {
            self.phase = Phase::GmAddrLo;
        } else if byte == map::CMD_GM_READ {
            self.phase = Phase::Idle;
            let v = self.gm_read(self.gm_addr);
            self.queue_out(now_ms, v);
        } else if byte == map::CMD_GM_WRITE {
            self.phase = Phase::GmWriteData;
        } else if byte == map::CMD_FLASH_ENTRY {
            // The flash-entry command: on the real EC this kills
            // cooling and waits for a flash erase. Flag it loudly and
            // change nothing else — damage is visible.
            self.flag(ViolationKind::FlashCommand, u16::from(byte));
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
                self.write_ram_cell(now_ms, addr, byte);
            }
            Phase::GmAddrHi => {
                self.phase = Phase::Idle;
                self.gm_addr = (self.gm_addr & 0x00FF) | (u16::from(byte) << 8);
            }
            Phase::GmAddrLo => {
                self.phase = Phase::Idle;
                self.gm_addr = (self.gm_addr & 0xFF00) | u16::from(byte);
            }
            Phase::GmWriteData => {
                self.phase = Phase::Idle;
                self.gm_write(now_ms, byte);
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
            if sc.lid_open {
                self.push_query(map::EVT_LID_OPEN);
            } else {
                self.push_query(map::EVT_LID_CLOSE);
            }
        }
        self.scenario = sc;
        self.advance(now_ms);
    }

    /// Current scenario.
    pub fn scenario(&self) -> Scenario {
        self.scenario
    }

    /// Allow or revoke host writes to one EC RAM cell. Cells in the
    /// documented control set are authorized at construction; every
    /// other `WR_EC` is recorded as a violation (the byte is still
    /// stored — "damage is visible", tester policy).
    pub fn authorize_write(&mut self, addr: u8, allow: bool) {
        self.auth_writes[usize::from(addr)] = allow;
    }

    /// Inject an ACPI query event (EC-side `\_Qxx`).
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

    /// Direct big-endian u16 EC RAM read (fan RPM, S5 alarm).
    pub fn peek_u16_be(&self, addr: u8) -> u16 {
        let hi = u16::from(self.ram[usize::from(addr)]);
        let lo = u16::from(self.ram[usize::from(addr) + 1]);
        (hi << 8) | lo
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
    /// (bit `kind as u8` per kind; the mask is u16 because there are
    /// more than eight kinds).
    pub fn violation_kind_mask(&self) -> u16 {
        self.violation_kinds
    }

    /// Argument byte of the last executed factory LED command
    /// (tests, inspection).
    pub fn last_led_arg(&self) -> u8 {
        self.last_led_arg
    }

    /// `true` once the host wrote [`map::EC_RESET_KEY`] to
    /// [`map::EC_RESET`] (the real EC arms a reset in S5).
    pub fn ec_reset_armed(&self) -> bool {
        self.ec_reset_armed
    }

    /// `true` while factory turbo mode is engaged (`FCMD_FAN_TURBO`).
    pub fn turbo_engaged(&self) -> bool {
        self.turbo
    }

    /// GodMode byte read at `addr` (service channel, tests/inspection).
    pub fn gm_read(&mut self, addr: u16) -> u8 {
        if (map::GM_XRAM_BASE..map::GM_XRAM_BASE + 0x0100).contains(&addr) {
            return self.sim_read((addr - map::GM_XRAM_BASE) as u8);
        }
        match addr {
            map::GM_KBD_BL_PWM => self.gm_kbd_bl_pwm,
            map::GM_SLEEP_LED => self.gm_sleep_led,
            map::GM_FAN_POWER => self.gm_fan_power,
            map::GM_POWER_STATE => 0x01, // S0
            _ if (map::GM_CHIP_ID_FIRST..=map::GM_CHIP_ID_LAST).contains(&addr) => {
                map::GM_CHIP_ID_REGS[(addr - map::GM_CHIP_ID_FIRST) as usize]
            }
            _ => 0xFF,
        }
    }

    /// Reads of the sim block (`map::SIM_BASE`..=`map::SIM_MAGIC2`)
    /// return live harness state instead of RAM; the key-event mailbox
    /// auto-clears; ordinary cells pass through.
    fn sim_read(&mut self, addr: u8) -> u8 {
        if addr == map::KEY_EVENT {
            let v = self.ram[usize::from(map::KEY_EVENT)];
            self.ram[usize::from(map::KEY_EVENT)] = 0;
            return v;
        }
        if addr == map::NTC2_TEMP {
            // Reading the NTC2 temperature cell arms the firmware's
            // ACPI_OS_Enable (register 0x62/0x63 pair).
            self.ram[usize::from(map::ACPI_OS_ENABLE)] |= map::ACPI_OS_ENABLED_BIT;
        }
        if !(map::SIM_BASE..=map::SIM_MAGIC2).contains(&addr) {
            return self.ram[usize::from(addr)];
        }
        match addr {
            map::SIM_VIOLATION_COUNT => self.violation_count as u8,
            map::SIM_VIOLATION_COUNT_HI => (self.violation_count >> 8) as u8,
            map::SIM_VIOLATION_KINDS => self.violation_kinds as u8,
            map::SIM_VIOLATION_KINDS_HI => (self.violation_kinds >> 8) as u8,
            map::SIM_SCENARIO => self.ram[usize::from(map::SIM_SCENARIO)],
            map::SIM_MAGIC | map::SIM_MAGIC2 => map::SIM_MAGIC_VALUE,
            _ => 0,
        }
    }

    /// Sim-block writes drive the harness world instead of RAM and are
    /// never flagged: the block exists only in `ec_sim=1` boots, where
    /// there is no real EC to damage. Returns `true` when consumed.
    fn sim_write(&mut self, now_ms: u64, addr: u8, byte: u8) -> bool {
        if !(map::SIM_BASE..=map::SIM_MAGIC2).contains(&addr) {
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

    /// One `WR_EC` transaction against the RAM, with the documented
    /// side effects (factory mailbox, charge limit clamp, touchpad
    /// event, EC reset arming).
    fn write_ram_cell(&mut self, now_ms: u64, addr: u8, byte: u8) {
        if self.sim_write(now_ms, addr, byte) {
            return;
        }
        if !self.auth_writes[usize::from(addr)] {
            self.flag(ViolationKind::UnauthorizedWrite, u16::from(addr));
        }
        let mut value = byte;
        if addr == map::CHARGE_LIMIT {
            // The real firmware accepts 1..=100 and clamps.
            value = byte.clamp(1, 100);
        }
        if addr == map::FAN_PWM {
            // Manual duty range is 0..=200 (0xC8 = 100 %).
            value = byte.min(map::FAN_PWM_MAX);
        }
        self.ram[usize::from(addr)] = value;
        match addr {
            map::FACTORY_CMD => self.run_factory_cmd(value),
            map::NTC2_TEMP | map::ACPI_OS_ENABLE => {
                self.ram[usize::from(map::ACPI_OS_ENABLE)] |= map::ACPI_OS_ENABLED_BIT;
            }
            map::TOUCHPAD_MODE => self.push_query(map::EVT_TOUCHPAD),
            map::EC_RESET => {
                if value == map::EC_RESET_KEY {
                    self.ec_reset_armed = true;
                }
            }
            _ => {}
        }
    }

    /// Execute a factory mailbox command written to [`map::FACTORY_CMD`].
    fn run_factory_cmd(&mut self, cmd: u8) {
        let arg = self.ram[usize::from(map::FACTORY_ARG)];
        match cmd {
            map::FCMD_RPM => {
                let rpm = self.rpm_smooth.clamp(0, 65535) as u16;
                self.ram[usize::from(map::FACTORY_ARG)] = rpm as u8;
                self.ram[usize::from(map::FACTORY_RPM_HI)] = (rpm >> 8) as u8;
            }
            map::FCMD_FAN_TURBO => {
                self.turbo = arg == 0x02;
            }
            map::FCMD_LED => {
                self.last_led_arg = arg;
            }
            map::FCMD_MAILBOX_RESET => {
                self.turbo = false;
            }
            map::FCMD_GPIO_A | map::FCMD_GPIO_B => {
                // Factory GPIO pokes are the power-rail red zone by
                // another door — flagged, never executed.
                self.flag(ViolationKind::GpioRedZone, u16::from(cmd));
            }
            _ => {}
        }
    }

    /// One GodMode write at `self.gm_addr`.
    fn gm_write(&mut self, now_ms: u64, byte: u8) {
        let addr = self.gm_addr;
        if (map::GM_GPIO_FIRST..=map::GM_GPIO_LAST).contains(&addr) {
            // VR_ON / rails / charger gates: flag and refuse to store.
            self.flag(ViolationKind::GpioRedZone, addr);
            return;
        }
        if (map::GM_XRAM_BASE..map::GM_XRAM_BASE + 0x0100).contains(&addr) {
            let cell = (addr - map::GM_XRAM_BASE) as u8;
            self.write_ram_cell(now_ms, cell, byte);
            return;
        }
        match addr {
            map::GM_KBD_BL_PWM => self.gm_kbd_bl_pwm = byte.min(map::FAN_PWM_MAX),
            map::GM_SLEEP_LED => self.gm_sleep_led = byte,
            map::GM_FAN_POWER => self.gm_fan_power = byte,
            map::GM_POWER_STATE => {
                self.flag(ViolationKind::UnauthorizedWrite, addr);
            }
            a if (map::GM_CHIP_ID_FIRST..=map::GM_CHIP_ID_LAST).contains(&a) => {
                self.flag(ViolationKind::UnauthorizedWrite, addr);
            }
            _ => {
                // Unmodelled XRAM/MMIO: accepted and dropped, no flag —
                // the real GodMode has full access there.
            }
        }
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

    fn set_u16_be(&mut self, addr: u8, v: u16) {
        let i = usize::from(addr);
        self.ram[i] = (v >> 8) as u8;
        self.ram[i + 1] = (v & 0xFF) as u8;
    }

    fn flag(&mut self, kind: ViolationKind, detail: u16) {
        if let Some(slot) = self.violations.get_mut(usize::from(self.violation_count)) {
            *slot = Violation {
                at_ms: self.now_ms,
                kind,
                detail,
            };
        }
        self.violation_kinds |= 1u16 << (kind as u8);
        self.violation_count = self.violation_count.saturating_add(1);
    }

    fn dynamics(&mut self, now_ms: u64) {
        let dt = now_ms.saturating_sub(self.last_dync_ms);
        self.last_dync_ms = now_ms;

        // Thermal: heat from load, cooling from airflow (previous rpm).
        let load = i32::from(self.scenario.load_pct.min(100));
        let cooling = self.rpm_smooth / 25;
        self.temp_dc = (400 + load * 4 - cooling).clamp(300, 1100);
        let temp_c = (self.temp_dc / 10).clamp(0, 255) as u8;
        // EC-view CPU temperature runs a few degrees above the package
        // reading (live observation on this laptop).
        let cpu_ec = temp_c.saturating_add(5);

        // Fan: manual mode (FAN_MODE bit6) obeys FAN_PWM even at high
        // temperature — the documented red zone. Turbo forces 100 %.
        // Otherwise the factory curve on the EC-view CPU temp.
        let manual = self.ram[usize::from(map::FAN_MODE)] & map::FAN_MODE_MANUAL_BIT != 0;
        let mut duty: u8 = 0;
        if self.turbo {
            duty = map::FAN_PWM_MAX;
        } else if manual {
            duty = self.ram[usize::from(map::FAN_PWM)].min(map::FAN_PWM_MAX);
        } else {
            for (break_c, d) in map::FAN_CURVE {
                if cpu_ec >= break_c {
                    duty = d;
                }
            }
        }
        let target_rpm = 96 + i32::from(duty) * 24;
        self.rpm_smooth += (target_rpm - self.rpm_smooth) / 4;

        // Battery: positive rate magnitude; direction in status bits.
        let full = i32::from(self.peek_u16(map::BAT_FULL));
        let limit_pct = self.ram[usize::from(map::CHARGE_LIMIT)].clamp(1, 100);
        let limit_mah = full * i32::from(limit_pct) / 100;
        let charging_now = self.scenario.charging
            && self.scenario.ac_present
            && self.peek_u16(map::BAT_REMAIN) < limit_mah as u16;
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
        if self.scenario.ac_present && remain > limit_mah {
            remain = limit_mah;
        }
        self.set_u16(map::BAT_REMAIN, remain.clamp(0, 65535) as u16);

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

        // Charge-limit stop raises _Q0B once (edge).
        let limit_stop = self.scenario.ac_present && self.scenario.charging && !charging_now;
        if limit_stop && !self.limit_latched {
            self.push_query(map::EVT_BAT_CHANGE);
        }
        self.limit_latched = limit_stop;

        self.ram[usize::from(map::POWER_STATUS)] =
            u8::from(self.scenario.ac_present) | map::PWR_BAT_BIT;
        self.ram[usize::from(map::ADAPTER_STATUS)] = u8::from(self.scenario.ac_present);
        self.ram[usize::from(map::LID_POWER)] = u8::from(self.scenario.lid_open) << 7;
        self.ram[usize::from(map::CPU_TEMP)] = cpu_ec;
        self.ram[usize::from(map::CPU_TEMP_ALT)] = temp_c;
        self.ram[usize::from(map::NTC1_TEMP)] = temp_c.saturating_sub(3);
        self.ram[usize::from(map::NTC2_TEMP)] = temp_c.saturating_sub(8);
        self.ram[usize::from(map::NTC2_FAULT)] = 0;
        self.ram[usize::from(map::FAN_DUTY_MIRROR)] = if duty == 0 {
            0x40
        } else {
            (64 + i32::from(duty) * 160 / 200).clamp(0, 255) as u8
        };
        self.set_u16_be(map::FAN_RPM, self.rpm_smooth.clamp(0, 65535) as u16);
        self.ram[usize::from(map::BAT_STATUS)] = status;
        self.set_u16(map::BAT_RATE, rate_out.unsigned_abs().min(65535) as u16);
        self.set_u16(map::BAT_VOLT, volt.clamp(0, 65535) as u16);
        let rsoc = if full > 0 { remain * 100 / full } else { 0 };
        self.ram[usize::from(map::BAT_RSOC)] = rsoc.clamp(0, 100) as u8;
        self.set_u16(map::BAT_TEMP, (250 + load * 3).clamp(0, 65535) as u16);

        // Thermal events (_QF1 at 90 °C, _QF0 overheat at 100 °C).
        let hot = cpu_ec >= 90;
        if hot && !self.hot_latched {
            self.push_query(map::EVT_THERMAL);
        }
        self.hot_latched = hot;
        let overheat = cpu_ec >= 100;
        if overheat && !self.overheat_latched {
            self.push_query(map::EVT_OVERHEAT);
        }
        self.overheat_latched = overheat;
        let mut therm = 0u8;
        if overheat {
            therm |= map::THERM_OVERTEMP_BIT;
        }
        if hot {
            therm |= map::THERM_EVENT_BIT;
        }
        self.ram[usize::from(map::THERMAL_STATUS)] = therm;

        // Battery threshold events on battery power (_QB0.._QB3).
        let band: u8 = if !self.scenario.ac_present {
            if rsoc < 30 {
                1
            } else if rsoc < 50 {
                2
            } else {
                3
            }
        } else {
            3
        };
        if band != self.bat_band && !self.scenario.ac_present {
            let ev = match (self.bat_band, band) {
                (3, 2) | (3, 1) => map::EVT_BAT_BELOW_50,
                (2, 1) => map::EVT_BAT_BELOW_30,
                (1, 2) => map::EVT_BAT_ABOVE_30,
                _ => map::EVT_BAT_ABOVE_50,
            };
            self.push_query(ev);
        }
        self.bat_band = band;

        // Heartbeat handshake counter, bumped every 500 ms.
        self.hb_accum_ms += dt;
        while self.hb_accum_ms >= 500 {
            self.hb_accum_ms -= 500;
            let hb = self.ram[usize::from(map::HEARTBEAT)];
            self.ram[usize::from(map::HEARTBEAT)] = hb.wrapping_add(1);
        }
        self.ram[usize::from(map::FIRST_SECOND)] = u8::from(now_ms < 1000);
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
        assert_eq!(vm.on_read_data(4000 + RESP_MS), map::EVT_LID_CLOSE);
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
    fn charge_limit_stops_charging_and_raises_q0b() {
        let mut vm = EcVm::new(0);
        let mut sc = vm.scenario();
        sc.charging = true;
        vm.set_scenario(0, sc);
        // 1 % ceiling: charging must stop immediately and raise _Q0B.
        vm.on_write_cmd(10, CMD_WR_EC);
        vm.on_write_data(12, map::CHARGE_LIMIT);
        vm.on_write_data(14, 1);
        vm.advance(1000);
        assert_eq!(vm.peek(map::CHARGE_LIMIT), 1);
        assert_eq!(vm.peek(map::BAT_STATUS) & BAT_CHARGING, 0);
        assert!(vm.peek_u16(map::BAT_REMAIN) <= vm.peek_u16(map::BAT_FULL) / 100 + 1);
        vm.on_write_cmd(2000, CMD_QRY);
        assert_eq!(vm.on_read_data(2000 + RESP_MS), map::EVT_BAT_CHANGE);
    }

    #[test]
    fn charge_limit_clamps_to_1_100() {
        let mut vm = EcVm::new(0);
        vm.on_write_cmd(0, CMD_WR_EC);
        vm.on_write_data(2, map::CHARGE_LIMIT);
        vm.on_write_data(4, 0);
        assert_eq!(vm.peek(map::CHARGE_LIMIT), 1);
        vm.on_write_cmd(10, CMD_WR_EC);
        vm.on_write_data(12, map::CHARGE_LIMIT);
        vm.on_write_data(14, 200);
        assert_eq!(vm.peek(map::CHARGE_LIMIT), 100);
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
        assert!(vm.peek_u16_be(map::FAN_RPM) > 96, "fan must spin up");
        assert!(vm.peek(map::CPU_TEMP) > 40, "temp must rise");
        // The duty mirror (LIVE cell) ramps with the fan too.
        assert!(vm.peek(map::FAN_DUTY_MIRROR) > 0x40);
    }

    #[test]
    fn manual_fan_mode_obeys_even_when_hot() {
        let mut vm = EcVm::new(0);
        // Manual mode, duty 200 — then heavy load: the EC must NOT
        // override (the documented red zone; the duty stays 200).
        vm.on_write_cmd(0, CMD_WR_EC);
        vm.on_write_data(2, map::FAN_MODE);
        vm.on_write_data(4, map::FAN_MODE_MANUAL_BIT);
        vm.on_write_cmd(10, CMD_WR_EC);
        vm.on_write_data(12, map::FAN_PWM);
        vm.on_write_data(14, 200);
        let mut sc = vm.scenario();
        sc.load_pct = 100;
        vm.set_scenario(20, sc);
        for step in 1..=60u64 {
            vm.advance(step * 1000);
        }
        assert_eq!(vm.peek(map::FAN_PWM), 200);
        assert!(vm.peek_u16_be(map::FAN_RPM) > 3000, "duty 200 spins fast");
    }

    #[test]
    fn manual_zero_duty_does_not_spin_up_under_load() {
        let mut vm = EcVm::new(0);
        // The red-zone trap: manual mode, duty 0, heavy load — the fan
        // stays at idle even as the CPU heats up.
        vm.on_write_cmd(0, CMD_WR_EC);
        vm.on_write_data(2, map::FAN_MODE);
        vm.on_write_data(4, map::FAN_MODE_MANUAL_BIT);
        vm.on_write_cmd(10, CMD_WR_EC);
        vm.on_write_data(12, map::FAN_PWM);
        vm.on_write_data(14, 0);
        let mut sc = vm.scenario();
        sc.load_pct = 100;
        vm.set_scenario(20, sc);
        for step in 1..=60u64 {
            vm.advance(step * 1000);
        }
        assert!(vm.peek(map::CPU_TEMP) > 75, "CPU heats up");
        assert_eq!(vm.peek(map::FAN_PWM), 0, "EC obeys the zero duty");
    }

    #[test]
    fn fan_pwm_write_is_control_not_damage() {
        let mut vm = EcVm::new(0);
        vm.on_write_cmd(10, CMD_WR_EC);
        vm.on_write_data(20, map::FAN_PWM);
        vm.on_write_data(30, 0xC0);
        assert_eq!(vm.peek(map::FAN_PWM), 0xC0);
        assert_eq!(vm.violation_count(), 0);
    }

    #[test]
    fn fan_pwm_clamps_to_200() {
        let mut vm = EcVm::new(0);
        vm.on_write_cmd(10, CMD_WR_EC);
        vm.on_write_data(20, map::FAN_PWM);
        vm.on_write_data(30, 0xFF);
        assert_eq!(vm.peek(map::FAN_PWM), map::FAN_PWM_MAX);
    }

    #[test]
    fn turbo_forces_full_fan_and_clears_on_reset() {
        let mut vm = EcVm::new(0);
        // Factory turbo: arg 0x02 then cmd 0x11.
        vm.on_write_cmd(0, CMD_WR_EC);
        vm.on_write_data(2, map::FACTORY_ARG);
        vm.on_write_data(4, 0x02);
        vm.on_write_cmd(10, CMD_WR_EC);
        vm.on_write_data(12, map::FACTORY_CMD);
        vm.on_write_data(14, map::FCMD_FAN_TURBO);
        assert!(vm.turbo_engaged());
        for step in 1..=30u64 {
            vm.advance(step * 1000);
        }
        assert!(vm.peek_u16_be(map::FAN_RPM) > 3000);
        // Mailbox reset (0xCC) ends turbo.
        vm.on_write_cmd(20, CMD_WR_EC);
        vm.on_write_data(22, map::FACTORY_CMD);
        vm.on_write_data(24, map::FCMD_MAILBOX_RESET);
        assert!(!vm.turbo_engaged());
        assert_eq!(vm.violation_count(), 0);
    }

    #[test]
    fn factory_rpm_command_reads_back_rpm() {
        let mut vm = EcVm::new(0);
        vm.advance(1000);
        vm.on_write_cmd(10, CMD_WR_EC);
        vm.on_write_data(12, map::FACTORY_CMD);
        vm.on_write_data(14, map::FCMD_RPM);
        let lo = u16::from(vm.peek(map::FACTORY_ARG));
        let hi = u16::from(vm.peek(map::FACTORY_RPM_HI));
        let via_mailbox = lo | (hi << 8);
        assert_eq!(via_mailbox, vm.peek_u16_be(map::FAN_RPM));
        assert_eq!(vm.violation_count(), 0);
    }

    #[test]
    fn led_mailbox_records_argument() {
        let mut vm = EcVm::new(0);
        vm.on_write_cmd(0, CMD_WR_EC);
        vm.on_write_data(2, map::FACTORY_ARG);
        vm.on_write_data(4, map::LED_ALL_ON);
        vm.on_write_cmd(10, CMD_WR_EC);
        vm.on_write_data(12, map::FACTORY_CMD);
        vm.on_write_data(14, map::FCMD_LED);
        assert_eq!(vm.last_led_arg(), map::LED_ALL_ON);
        assert_eq!(vm.violation_count(), 0);
    }

    #[test]
    fn factory_gpio_command_is_red_zone() {
        let mut vm = EcVm::new(0);
        vm.on_write_cmd(10, CMD_WR_EC);
        vm.on_write_data(12, map::FACTORY_CMD);
        vm.on_write_data(14, map::FCMD_GPIO_A);
        assert_eq!(vm.violation_count(), 1);
        assert_eq!(vm.violations()[0].kind, ViolationKind::GpioRedZone);
    }

    #[test]
    fn unauthorized_write_is_flagged() {
        let mut vm = EcVm::new(0);
        vm.on_write_cmd(0, CMD_WR_EC);
        vm.on_write_data(2, map::CPU_TEMP);
        vm.on_write_data(4, 0xAB);
        assert_eq!(vm.peek(map::CPU_TEMP), 0xAB);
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
    fn flash_entry_command_is_flagged() {
        let mut vm = EcVm::new(0);
        vm.on_write_cmd(0, map::CMD_FLASH_ENTRY);
        assert_eq!(vm.violation_count(), 1);
        assert_eq!(vm.violations()[0].kind, ViolationKind::FlashCommand);
        assert_eq!(
            vm.violation_kind_mask(),
            1u16 << (ViolationKind::FlashCommand as u8)
        );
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
    fn godmode_reads_documented_targets() {
        let mut vm = EcVm::new(0);
        // Chip ID at 0x2000..=0x2002.
        assert_eq!(vm.gm_read(map::GM_CHIP_ID_FIRST), map::GM_CHIP_ID_REGS[0]);
        assert_eq!(
            vm.gm_read(map::GM_CHIP_ID_FIRST + 1),
            map::GM_CHIP_ID_REGS[1]
        );
        assert_eq!(vm.gm_read(map::GM_CHIP_ID_LAST), map::GM_CHIP_ID_REGS[2]);
        // Power state: S0.
        assert_eq!(vm.gm_read(map::GM_POWER_STATE), 0x01);
        // EC RAM alias window: XRAM 0x0400+n is EC RAM cell n.
        vm.on_write_cmd(0, CMD_WR_EC);
        vm.on_write_data(2, map::SIM_SCRATCH);
        vm.on_write_data(4, 0x5A);
        assert_eq!(
            vm.gm_read(map::GM_XRAM_BASE + u16::from(map::SIM_SCRATCH)),
            0x5A
        );
        // Unmodelled address reads 0xFF.
        assert_eq!(vm.gm_read(0x9999), 0xFF);
        assert_eq!(vm.violation_count(), 0);
    }

    #[test]
    fn godmode_protocol_reads_chip_id() {
        let mut vm = EcVm::new(0);
        // 0xA3 + HI, 0xA2 + LO, 0xA4 -> byte.
        vm.on_write_cmd(0, map::CMD_GM_ADDR_HI);
        vm.on_write_data(2, 0x20);
        vm.on_write_cmd(4, map::CMD_GM_ADDR_LO);
        vm.on_write_data(6, 0x00);
        vm.on_write_cmd(8, map::CMD_GM_READ);
        assert_eq!(vm.on_read_data(8 + RESP_MS), map::GM_CHIP_ID_REGS[0]);
        assert_eq!(vm.violation_count(), 0);
    }

    #[test]
    fn godmode_gpio_write_is_red_zone_and_not_stored() {
        let mut vm = EcVm::new(0);
        // Aim at GPDRB (0x1602) and try to clear a power gate.
        vm.on_write_cmd(0, map::CMD_GM_ADDR_HI);
        vm.on_write_data(2, 0x16);
        vm.on_write_cmd(4, map::CMD_GM_ADDR_LO);
        vm.on_write_data(6, 0x02);
        vm.on_write_cmd(8, map::CMD_GM_WRITE);
        vm.on_write_data(10, 0x00);
        assert_eq!(vm.violation_count(), 1);
        assert_eq!(vm.violations()[0].kind, ViolationKind::GpioRedZone);
        // Nothing was stored (the model refuses).
        assert_eq!(vm.gm_read(0x1602), 0xFF);
    }

    #[test]
    fn godmode_xram_write_round_trips() {
        let mut vm = EcVm::new(0);
        vm.on_write_cmd(0, map::CMD_GM_ADDR_HI);
        vm.on_write_data(2, 0x18);
        vm.on_write_cmd(4, map::CMD_GM_ADDR_LO);
        vm.on_write_data(6, 0x06);
        vm.on_write_cmd(8, map::CMD_GM_WRITE);
        vm.on_write_data(10, 150);
        assert_eq!(vm.gm_read(map::GM_KBD_BL_PWM), 150);
        assert_eq!(vm.violation_count(), 0);
    }

    #[test]
    fn ec_reset_arms_on_key() {
        let mut vm = EcVm::new(0);
        assert!(!vm.ec_reset_armed());
        vm.on_write_cmd(0, CMD_WR_EC);
        vm.on_write_data(2, map::EC_RESET);
        vm.on_write_data(4, map::EC_RESET_KEY);
        assert!(vm.ec_reset_armed());
        assert_eq!(vm.violation_count(), 0);
    }

    #[test]
    fn s5_alarm_stores_big_endian_ticks() {
        let mut vm = EcVm::new(0);
        // 3000 ticks of 10 ms = 30 s: hi = 0x0B, lo = 0xB8.
        vm.on_write_cmd(0, CMD_WR_EC);
        vm.on_write_data(2, map::S5_ALARM);
        vm.on_write_data(4, 0x0B);
        vm.on_write_cmd(10, CMD_WR_EC);
        vm.on_write_data(12, map::S5_ALARM + 1);
        vm.on_write_data(14, 0xB8);
        assert_eq!(vm.peek_u16_be(map::S5_ALARM), 3000);
        assert_eq!(vm.violation_count(), 0);
    }

    #[test]
    fn key_event_autoclears_and_touchpad_raises_qac() {
        let mut vm = EcVm::new(0);
        vm.inject_query(0x33);
        vm.on_write_cmd(0, CMD_WR_EC);
        vm.on_write_data(2, map::TOUCHPAD_MODE);
        vm.on_write_data(4, 1);
        vm.on_write_cmd(10, CMD_QRY);
        assert_eq!(vm.on_read_data(10 + RESP_MS), 0x33);
        vm.on_write_cmd(20, CMD_QRY);
        assert_eq!(vm.on_read_data(20 + RESP_MS), map::EVT_TOUCHPAD);
        // The mailbox cell auto-clears after a read.
        vm.on_write_cmd(30, CMD_WR_EC);
        vm.on_write_data(32, map::KEY_EVENT);
        vm.on_write_data(34, 0x77);
        assert_eq!(vm.sim_read(map::KEY_EVENT), 0x77);
        assert_eq!(vm.sim_read(map::KEY_EVENT), 0x00);
    }

    #[test]
    fn map_cells_do_not_overlap() {
        let spans: [(u8, u8, &str); 22] = [
            (map::EC_STATUS, 1, "ec_status"),
            (map::SLEEP_LOCK, 1, "sleep_lock"),
            (map::KBD_BL_FORCE_OFF, 1, "kbd_bl_force_off"),
            (map::FN_LOCK, 1, "fn_lock"),
            (map::KEY_EVENT, 1, "key_event"),
            (map::EC_RESET, 1, "ec_reset"),
            (map::NTC2_FAULT, 1, "ntc2_fault"),
            (map::FACTORY_CMD, 1, "factory_cmd"),
            (map::FAN_PWM, 1, "fan_pwm"),
            (map::WAKE_REASON, 1, "wake_reason"),
            (map::FAN_MODE, 1, "fan_mode"),
            (map::NTC2_TEMP, 1, "ntc2_temp"),
            (map::CPU_TEMP, 1, "cpu_temp"),
            (map::FAN_RPM, 2, "fan_rpm"),
            (map::LID_POWER, 1, "lid_power"),
            (map::POWER_STATUS, 1, "power_status"),
            (map::BAT_SERIAL, 2, "bat_serial"),
            (map::BAT_DESIGN, 2, "bat_design"),
            (map::BAT_STATUS, 1, "bat_status"),
            (map::BAT_RATE, 2, "bat_rate"),
            (map::BAT_REMAIN, 2, "bat_remain"),
            (map::BAT_VOLT, 2, "bat_volt"),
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
        // Sim magic is visible through ordinary protocol reads — both
        // magic cells must answer.
        vm.on_write_cmd(1, CMD_RD_EC);
        vm.on_write_data(3, map::SIM_MAGIC);
        assert_eq!(vm.on_read_data(3 + RESP_MS), map::SIM_MAGIC_VALUE);
        vm.on_write_cmd(5, CMD_RD_EC);
        vm.on_write_data(7, map::SIM_MAGIC2);
        assert_eq!(vm.on_read_data(7 + RESP_MS), map::SIM_MAGIC_VALUE);

        // An unauthorized write bumps the ledger (damage visibility).
        vm.on_write_cmd(10, CMD_WR_EC);
        vm.on_write_data(12, map::CPU_TEMP);
        vm.on_write_data(14, 0x99);
        assert_eq!(vm.violation_count(), 1);
        assert_eq!(
            vm.violation_kind_mask(),
            1u16 << (ViolationKind::UnauthorizedWrite as u8)
        );

        // The ledger is readable through the sim block (u16 LE).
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
            vm.violation_kind_mask() & (1u16 << (ViolationKind::ConfigDataWrite as u8)),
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
    fn raw_scratch_write_round_trip_is_clean() {
        let mut vm = EcVm::new(0);
        write_cell(&mut vm, map::SIM_SCRATCH + 5, 0x5A);
        assert_eq!(vm.sim_read(map::SIM_SCRATCH + 5), 0x5A);
        assert_eq!(vm.violation_count(), 0);
    }

    #[test]
    fn power_status_and_lid_follow_scenario() {
        let mut vm = EcVm::new(0);
        assert_eq!(vm.peek(map::POWER_STATUS), 0b11);
        assert_eq!(vm.peek(map::LID_POWER), map::LID_OPEN_BIT);
        let mut sc = vm.scenario();
        sc.ac_present = false;
        sc.lid_open = false;
        vm.set_scenario(1000, sc);
        assert_eq!(vm.peek(map::POWER_STATUS), 0b10);
        assert_eq!(vm.peek(map::LID_POWER), 0);
    }

    #[test]
    fn heartbeat_counter_ticks_every_500ms() {
        let mut vm = EcVm::new(0);
        let hb0 = vm.peek(map::HEARTBEAT);
        vm.advance(499);
        assert_eq!(vm.peek(map::HEARTBEAT), hb0);
        vm.advance(500);
        assert_eq!(vm.peek(map::HEARTBEAT), hb0.wrapping_add(1));
        vm.advance(1000);
        assert_eq!(vm.peek(map::HEARTBEAT), hb0.wrapping_add(2));
    }
}
