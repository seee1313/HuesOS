#![no_std]
//! ACPI EC byte-protocol client (host side of the `0x62`/`0x66`
//! channel).
//!
//! [`EcClient`] speaks the standard ACPI EmbeddedControl byte protocol:
//! command bytes on the status/command port, address/data bytes on the
//! data port, with IBF/OBF handshaking and bounded waits. It is the
//! piece that will let the Ring-3 uACPI broker serve
//! `OperationRegion (EmbeddedControl, ...)` AML (battery `_BIF`/`_BST`)
//! on the Infinix YL51A5, and it is fully transport-abstracted: the
//! same code drives real ports through the kernel IoPort mediation or
//! the `huesos-ec-vm` model in host tests. No `unsafe`, no allocation.

/// Byte transport of the ACPI EC channel: `0x62` data, `0x66` status
/// and command.
pub trait EcTransport {
    /// Monotonic milliseconds for timeout accounting.
    fn now_ms(&mut self) -> u64;
    /// Read the status port (`0x66`).
    fn read_status(&mut self) -> u8;
    /// Read the data port (`0x62`).
    fn read_data(&mut self) -> u8;
    /// Write the command port (`0x66`).
    fn write_cmd(&mut self, cmd: u8);
    /// Write the data port (`0x62`).
    fn write_data(&mut self, data: u8);
}

/// Request/response framing for the userspace `ec-host` channel
/// (uACPI runtime <-> `driver-host-ec`).
pub mod host;

/// Console control framing for the `ec-ctl` channel (chip-ID probe and
/// read-only RAM sweep; `driver-host-ec` <-> console tools).
pub mod ctl;

/// Read one EC RAM cell: command, address byte, response byte.
pub const CMD_RD_EC: u8 = 0x80;
/// Write one EC RAM cell: command, address byte, value byte.
pub const CMD_WR_EC: u8 = 0x81;
/// Fetch one pending ACPI query event (0x00 when none).
pub const CMD_QRY: u8 = 0x84;

/// GodMode command: latch address high byte (one data byte follows).
pub const CMD_GM_ADDR_HI: u8 = 0xA3;
/// GodMode command: latch address low byte (one data byte follows).
pub const CMD_GM_ADDR_LO: u8 = 0xA2;
/// GodMode command: read the addressed internal byte (response on data
/// port). Full internal XRAM/MMIO access, `0x0000..=0xFFFF`.
pub const CMD_GM_READ: u8 = 0xA4;
/// GodMode command: write the addressed internal byte (one data byte
/// follows). Only the model and host tests use this — no shipped
/// HuesOS control path can express it.
pub const CMD_GM_WRITE: u8 = 0xA5;

/// Status bit: output buffer full (response byte ready).
const ST_OBF: u8 = 1 << 0;
/// Status bit: input buffer full (EC still accepting).
const ST_IBF: u8 = 1 << 1;

/// Poll budget per wait, bounded even if the transport clock stalls.
const MAX_POLLS: u32 = 100_000;

/// Protocol errors.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum EcError {
    /// The EC did not clear IBF / raise OBF within the budget.
    Timeout,
    /// `QRY` completed with no pending event.
    NoEvent,
}

/// Client of one EC.
pub struct EcClient<T> {
    t: T,
    timeout_ms: u64,
}

impl<T: EcTransport> EcClient<T> {
    /// Wrap a transport; `timeout_ms` bounds every wait.
    pub fn new(t: T, timeout_ms: u64) -> Self {
        Self { t, timeout_ms }
    }

    /// Mutable access to the underlying transport (test control,
    /// service wiring).
    pub fn transport(&mut self) -> &mut T {
        &mut self.t
    }

    /// Read one EC RAM cell.
    pub fn read_cell(&mut self, addr: u8) -> Result<u8, EcError> {
        self.wait_ibf_clear()?;
        self.t.write_cmd(CMD_RD_EC);
        self.wait_ibf_clear()?;
        self.t.write_data(addr);
        self.wait_obf_set()?;
        Ok(self.t.read_data())
    }

    /// Write one EC RAM cell (only to cells the EC authorized).
    pub fn write_cell(&mut self, addr: u8, value: u8) -> Result<(), EcError> {
        self.wait_ibf_clear()?;
        self.t.write_cmd(CMD_WR_EC);
        self.wait_ibf_clear()?;
        self.t.write_data(addr);
        self.wait_ibf_clear()?;
        self.t.write_data(value);
        self.wait_ibf_clear()?;
        Ok(())
    }

    /// GodMode service-channel read of one internal byte at `addr`
    /// (`0x0000..=0xFFFF` XRAM/MMIO): latch ADDR_HI (`0xA3`), latch
    /// ADDR_LO (`0xA2`), then read (`0xA4`). Read-only access to the
    /// EC internals — chip-ID, power state, PWM registers. The write
    /// direction exists only in the model and host tests.
    pub fn gm_read(&mut self, addr: u16) -> Result<u8, EcError> {
        self.wait_ibf_clear()?;
        self.t.write_cmd(CMD_GM_ADDR_HI);
        self.wait_ibf_clear()?;
        self.t.write_data((addr >> 8) as u8);
        self.wait_ibf_clear()?;
        self.t.write_cmd(CMD_GM_ADDR_LO);
        self.wait_ibf_clear()?;
        self.t.write_data((addr & 0xFF) as u8);
        self.wait_ibf_clear()?;
        self.t.write_cmd(CMD_GM_READ);
        self.wait_obf_set()?;
        Ok(self.t.read_data())
    }

    /// GodMode service-channel write of one internal byte. This is
    /// the full-access path — including the GPIO power-rail red zone —
    /// so no shipped HuesOS control path calls it; it exists for the
    /// model's damage-visibility tests and for harness use. EC flash
    /// is NOT reachable through GodMode on this firmware family.
    pub fn gm_write(&mut self, addr: u16, value: u8) -> Result<(), EcError> {
        self.wait_ibf_clear()?;
        self.t.write_cmd(CMD_GM_ADDR_HI);
        self.wait_ibf_clear()?;
        self.t.write_data((addr >> 8) as u8);
        self.wait_ibf_clear()?;
        self.t.write_cmd(CMD_GM_ADDR_LO);
        self.wait_ibf_clear()?;
        self.t.write_data((addr & 0xFF) as u8);
        self.wait_ibf_clear()?;
        self.t.write_cmd(CMD_GM_WRITE);
        self.wait_ibf_clear()?;
        self.t.write_data(value);
        self.wait_ibf_clear()?;
        Ok(())
    }

    /// Fetch one pending ACPI query event.
    pub fn query_event(&mut self) -> Result<u8, EcError> {
        self.wait_ibf_clear()?;
        self.t.write_cmd(CMD_QRY);
        self.wait_obf_set()?;
        let v = self.t.read_data();
        if v == 0 {
            Err(EcError::NoEvent)
        } else {
            Ok(v)
        }
    }

    fn wait_ibf_clear(&mut self) -> Result<(), EcError> {
        let start = self.t.now_ms();
        for _ in 0..MAX_POLLS {
            if self.t.read_status() & ST_IBF == 0 {
                return Ok(());
            }
            if self.t.now_ms().wrapping_sub(start) > self.timeout_ms {
                return Err(EcError::Timeout);
            }
        }
        Err(EcError::Timeout)
    }

    fn wait_obf_set(&mut self) -> Result<(), EcError> {
        let start = self.t.now_ms();
        for _ in 0..MAX_POLLS {
            if self.t.read_status() & ST_OBF != 0 {
                return Ok(());
            }
            if self.t.now_ms().wrapping_sub(start) > self.timeout_ms {
                return Err(EcError::Timeout);
            }
        }
        Err(EcError::Timeout)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use huesos_ec_vm::{map, EcVm, Scenario, ViolationKind};

    /// Harness: an `EcVm` behind the byte transport, with a fake clock
    /// that ticks 1 ms per port operation (so timing waits resolve the
    /// way they would on hardware).
    struct Link {
        vm: EcVm,
        now: u64,
    }

    impl Link {
        fn new() -> Self {
            Self {
                vm: EcVm::new(0),
                now: 0,
            }
        }
    }

    impl EcTransport for Link {
        fn now_ms(&mut self) -> u64 {
            self.now
        }
        fn read_status(&mut self) -> u8 {
            self.now += 1;
            self.vm.on_read_status(self.now)
        }
        fn read_data(&mut self) -> u8 {
            self.now += 1;
            self.vm.on_read_data(self.now)
        }
        fn write_cmd(&mut self, cmd: u8) {
            self.now += 1;
            self.vm.on_write_cmd(self.now, cmd);
        }
        fn write_data(&mut self, data: u8) {
            self.now += 1;
            self.vm.on_write_data(self.now, data);
        }
    }

    struct Stuck {
        now: u64,
    }

    impl EcTransport for Stuck {
        fn now_ms(&mut self) -> u64 {
            self.now
        }
        fn read_status(&mut self) -> u8 {
            self.now += 1;
            ST_IBF
        }
        fn read_data(&mut self) -> u8 {
            self.now += 1;
            0xFF
        }
        fn write_cmd(&mut self, _cmd: u8) {
            self.now += 1;
        }
        fn write_data(&mut self, _data: u8) {
            self.now += 1;
        }
    }

    #[test]
    fn reads_default_map_cells() {
        let mut c = EcClient::new(Link::new(), 50);
        let power = c.read_cell(map::POWER_STATUS).unwrap_or(0);
        assert_eq!(power & map::PWR_AC_BIT, map::PWR_AC_BIT);
        let lo = c.read_cell(map::BAT_DESIGN).unwrap_or(0);
        let hi = c.read_cell(map::BAT_DESIGN + 1).unwrap_or(0);
        assert_eq!(u16::from(lo) | (u16::from(hi) << 8), 11550);
    }

    #[test]
    fn authorized_write_roundtrip() {
        let mut c = EcClient::new(Link::new(), 50);
        c.transport().vm.authorize_write(0x70, true);
        let _ = c.write_cell(0x70, 0xAB);
        let v = c.read_cell(0x70).unwrap_or(0);
        assert_eq!(v, 0xAB);
        assert_eq!(c.transport().vm.violation_count(), 0);
    }

    #[test]
    fn unauthorized_write_is_flagged() {
        let mut c = EcClient::new(Link::new(), 50);
        let _ = c.write_cell(0x71, 0x5A);
        let flagged = c
            .transport()
            .vm
            .violations()
            .iter()
            .any(|v| v.kind == ViolationKind::UnauthorizedWrite);
        assert!(flagged, "unauthorized write must be flagged");
    }

    #[test]
    fn query_event_and_no_event() {
        let mut c = EcClient::new(Link::new(), 50);
        c.transport().vm.inject_query(map::EVT_LID_CLOSE);
        let ev = c.query_event().unwrap_or(0);
        assert_eq!(ev, map::EVT_LID_CLOSE);
        assert_eq!(c.query_event(), Err(EcError::NoEvent));
    }

    #[test]
    fn stuck_ec_times_out() {
        let mut c = EcClient::new(Stuck { now: 0 }, 50);
        assert_eq!(c.read_cell(0x00), Err(EcError::Timeout));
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
        assert_eq!(vm.on_read_status(huesos_ec_vm::RESP_MS) & 1, 1);
        vm.on_write_cmd(huesos_ec_vm::RESP_MS + 10, CMD_QRY);
        let found = vm
            .violations()
            .iter()
            .any(|v| v.kind == ViolationKind::ObfOverrun);
        assert!(found, "overrun must be flagged");
    }

    #[test]
    fn clean_session_has_no_violations() {
        let mut c = EcClient::new(Link::new(), 50);
        let mut sc = c.transport().vm.scenario();
        sc.load_pct = 100;
        c.transport().vm.set_scenario(0, sc);
        c.transport().vm.advance(30_000);
        let _ = c.read_cell(map::CPU_TEMP);
        let _ = c.read_cell(map::FAN_RPM);
        let _ = c.read_cell(map::BAT_REMAIN);
        let _ = c.gm_read(map::GM_POWER_STATE);
        assert_eq!(c.transport().vm.violation_count(), 0);
    }

    #[test]
    fn dynamics_move_battery_and_fan() {
        let mut c = EcClient::new(Link::new(), 5000);
        let mut sc = Scenario::default();
        sc.ac_present = false;
        sc.load_pct = 100;
        c.transport().vm.set_scenario(0, sc);
        c.transport().vm.advance(60_000);
        let rpm_hi = c.read_cell(map::FAN_RPM).unwrap_or(0);
        let rpm_lo = c.read_cell(map::FAN_RPM + 1).unwrap_or(0);
        assert!(rpm_hi > 0 || rpm_lo > 0);
        let rate_lo = c.read_cell(map::BAT_RATE).unwrap_or(0);
        assert!(rate_lo > 0);
    }

    #[test]
    fn gm_read_reads_chip_id_and_xram() {
        let mut c = EcClient::new(Link::new(), 50);
        let id0 = c.gm_read(map::GM_CHIP_ID_FIRST).unwrap_or(0);
        assert_eq!(id0, map::GM_CHIP_ID_REGS[0]);
        let ps = c.gm_read(map::GM_POWER_STATE).unwrap_or(0);
        assert_eq!(ps, 0x01);
        // XRAM alias: write an EC RAM cell, read it back through
        // GodMode.
        let _ = c.write_cell(map::SIM_SCRATCH, 0x3C);
        let via_gm = c
            .gm_read(map::GM_XRAM_BASE + u16::from(map::SIM_SCRATCH))
            .unwrap_or(0);
        assert_eq!(via_gm, 0x3C);
        assert_eq!(c.transport().vm.violation_count(), 0);
    }

    #[test]
    fn gm_write_to_gpio_red_zone_is_flagged() {
        let mut c = EcClient::new(Link::new(), 50);
        let _ = c.gm_write(0x1602, 0x00);
        let flagged = c
            .transport()
            .vm
            .violations()
            .iter()
            .any(|v| v.kind == ViolationKind::GpioRedZone);
        assert!(flagged, "GPIO red-zone write must be flagged");
    }
}
