//! `i2c_sim=1` kernel loopback for the simulated I2C bus.
//!
//! While enabled at boot (the HBI command line carries `i2c_sim=1`, the
//! same test-boot family as `ec_sim=1`), every byte access to the
//! simulated I2C controller ports `0x6A` (register index) and `0x6B`
//! (register data) is looped back into an in-kernel register-based
//! I2C controller whose bus hosts the
//! [`huesos_i2c_hid::model::SyntheticI2cHidTouchpad`] model instead of
//! executing hardware I/O. Userspace then speaks the real I2C-HID
//! register protocol end to end — through the `IoPort*` syscalls — with
//! no I2C silicon involved.
//!
//! The model is pure safe Rust, so this module adds no `unsafe` and
//! touches no hardware. The device answers on address `0x2C`
//! (`DEFAULT_TOUCHPAD_ADDR`); transfers to any other address report a
//! bus error exactly like a NACK on a real wire.

use huesos_i2c_hid::model::{SyntheticI2cHidTouchpad, DEFAULT_TOUCHPAD_ADDR};
use huesos_i2c_hid::I2cError;
use spin::Mutex;

/// Register-index port of the simulated I2C controller.
pub const I2C_SIM_INDEX_PORT: u16 = 0x6a;
/// Register-data port of the simulated I2C controller.
pub const I2C_SIM_DATA_PORT: u16 = 0x6b;

/// Controller register map (selected by writing `I2C_SIM_INDEX_PORT`).
pub mod reg {
    /// Status: bit0 ready (always 1), bit1 ack, bit2 error.
    pub const STATUS: u8 = 0x00;
    /// 7-bit device address on the simulated bus.
    pub const ADDR: u8 = 0x01;
    /// Low byte of the 16-bit register address inside the device.
    pub const REG_LO: u8 = 0x02;
    /// High byte of the 16-bit register address inside the device.
    pub const REG_HI: u8 = 0x03;
    /// Transfer length in bytes (1..=32).
    pub const LEN: u8 = 0x04;
    /// Command: 1 = register write, 2 = register read.
    pub const CMD: u8 = 0x05;
    /// First data FIFO register (`0x06..=0x25` is 32 bytes).
    pub const FIFO_BASE: u8 = 0x06;
}

/// `CMD` opcodes of the simulated controller.
pub mod cmd {
    /// Register write: FIFO[..LEN] -> device register.
    pub const WRITE_REG: u8 = 1;
    /// Register read: device register -> FIFO[..LEN].
    pub const READ_REG: u8 = 2;
}

/// `STATUS` bits.
pub mod status {
    /// Controller is ready (always set in the sim).
    pub const READY: u8 = 0x01;
    /// Last transfer was acknowledged by the device.
    pub const ACK: u8 = 0x02;
    /// Last transfer failed (NACK, malformed, asleep).
    pub const ERR: u8 = 0x04;
}

const FIFO_LEN: usize = 32;

struct I2cSim {
    reg_index: u8,
    addr: u8,
    reg_lo: u8,
    reg_hi: u8,
    len: u8,
    status: u8,
    fifo: [u8; FIFO_LEN],
    fifo_pos: usize,
    pad: SyntheticI2cHidTouchpad,
}

impl I2cSim {
    const fn new() -> Self {
        Self {
            reg_index: 0,
            addr: DEFAULT_TOUCHPAD_ADDR,
            reg_lo: 0,
            reg_hi: 0,
            len: 1,
            status: status::READY,
            fifo: [0; FIFO_LEN],
            fifo_pos: 0,
            pad: SyntheticI2cHidTouchpad::new().with_demo_contact_on_power(),
        }
    }

    fn device_reg(&self) -> u16 {
        u16::from(self.reg_lo) | (u16::from(self.reg_hi) << 8)
    }

    fn write_reg(&mut self, reg: u8, value: u8) {
        match reg {
            reg::STATUS => {}
            reg::ADDR => self.addr = value,
            reg::REG_LO => self.reg_lo = value,
            reg::REG_HI => self.reg_hi = value,
            reg::LEN => self.len = value,
            reg::CMD => self.run_command(value),
            r if (reg::FIFO_BASE..reg::FIFO_BASE + FIFO_LEN as u8).contains(&r) => {
                let index = usize::from(r - reg::FIFO_BASE);
                self.fifo[index] = value;
                self.fifo_pos = index + 1;
            }
            _ => {}
        }
    }

    fn read_reg(&mut self, reg: u8) -> u8 {
        match reg {
            reg::STATUS => self.status,
            reg::ADDR => self.addr,
            reg::REG_LO => self.reg_lo,
            reg::REG_HI => self.reg_hi,
            reg::LEN => self.len,
            reg::CMD => 0,
            r if (reg::FIFO_BASE..reg::FIFO_BASE + FIFO_LEN as u8).contains(&r) => {
                let index = usize::from(r - reg::FIFO_BASE);
                self.fifo_pos = index + 1;
                self.fifo[index]
            }
            _ => 0,
        }
    }

    fn run_command(&mut self, command: u8) {
        if command != cmd::WRITE_REG && command != cmd::READ_REG {
            self.status = status::READY;
            return;
        }
        let len = usize::from(self.len).min(FIFO_LEN);
        if len == 0 {
            self.status = status::READY | status::ERR;
            return;
        }
        if self.addr != DEFAULT_TOUCHPAD_ADDR {
            self.status = status::READY | status::ERR;
            return;
        }
        let result = if command == cmd::WRITE_REG {
            self.pad.write_reg(self.device_reg(), &self.fifo[..len])
        } else {
            self.pad.read_reg(self.device_reg(), &mut self.fifo[..len])
        };
        match result {
            Ok(()) => {
                self.fifo_pos = 0;
                self.status = status::READY | status::ACK;
            }
            Err(I2cError::Asleep) | Err(I2cError::Malformed) | Err(I2cError::Bus) => {
                self.status = status::READY | status::ERR;
            }
            Err(I2cError::NotI2cHid) => {
                self.status = status::READY | status::ERR;
            }
        }
    }
}

static SIM: Mutex<Option<I2cSim>> = Mutex::new(None);

/// Enable the loopback exactly once. Called from kernel boot when the
/// HBI command line carries `i2c_sim=1`.
pub fn enable() {
    let mut guard = SIM.lock();
    if guard.is_none() {
        *guard = Some(I2cSim::new());
        emit("kernel I2C loopback active on 0x6A/0x6B (touchpad at 0x2C)");
    }
}

/// `true` while the loopback serves the I2C sim ports.
pub fn active() -> bool {
    SIM.lock().is_some()
}

/// Route one sim-port read; `None` means "not routed, do hardware I/O".
pub fn route_read(port: u16, width: u64) -> Option<u64> {
    if width != 1 || (port != I2C_SIM_INDEX_PORT && port != I2C_SIM_DATA_PORT) {
        return None;
    }
    let mut guard = SIM.lock();
    let sim = guard.as_mut()?;
    let value = if port == I2C_SIM_DATA_PORT {
        sim.read_reg(sim.reg_index)
    } else {
        0
    };
    Some(u64::from(value))
}

/// Route one sim-port write; `true` means "consumed, skip hardware I/O".
pub fn route_write(port: u16, width: u64, value: u64) -> bool {
    if width != 1 || (port != I2C_SIM_INDEX_PORT && port != I2C_SIM_DATA_PORT) {
        return false;
    }
    let mut guard = SIM.lock();
    let Some(sim) = guard.as_mut() else {
        return false;
    };
    let byte = value as u8;
    if port == I2C_SIM_INDEX_PORT {
        sim.reg_index = byte;
    } else {
        sim.write_reg(sim.reg_index, byte);
    }
    true
}

/// Write one `[i2c-sim]` line to the serial console (same channel the
/// smoke greps).
fn emit(message: &str) {
    use core::fmt::Write;
    let mut w = huesos_arch::serial::SerialWriter;
    let _ = w.write_str("[i2c-sim] ");
    let _ = w.write_str(message);
    let _ = w.write_str("\n");
}
