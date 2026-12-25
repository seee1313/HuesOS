//! DesignWare `DW_apb_i2c` master core (Intel LPSS I2C controllers).
//!
//! This is the register-level half of the real I2C path: it drives a
//! DesignWare master through a 32-bit register accessor ([`Mmio32`])
//! and exposes it as a [`huesos_i2c_hid::I2cBus`], so the HID-over-I2C
//! client that already runs against the simulated bus runs unchanged
//! against silicon.
//!
//! Design rules:
//!
//! * **Polling only.** No interrupt is enabled; every wait is a bounded
//!   spin on a status register. A stuck controller returns
//!   [`I2cError::Bus`] instead of hanging the driver host.
//! * **Bounded reads.** Read commands are issued through a fixed window
//!   ([`FIFO_WINDOW`]) and the RX FIFO is drained as bytes arrive, so a
//!   transfer longer than the hardware FIFO never overflows it.
//! * **Abort recovery.** Any transfer that ends with `IC_TX_ABRT_SOURCE`
//!   set clears the abort and flushes stale RX bytes before the error is
//!   returned, so one NACK does not poison the next transaction.
//! * **Safe Rust only.** Register access goes through [`Mmio32`]; the
//!   Ring-3 driver implements that trait over its capability-mapped BAR
//!   window, so this crate needs no `unsafe`.
//! * **No allocation.** All transfer buffers are fixed-size arrays.
//!
//! Register offsets and bit layouts follow the Synopsys DW_apb_i2c
//! databook as used by Intel LPSS. Clock timing (`SCL` high/low counts)
//! depends on the controller's reference clock and is supplied by the
//! caller through [`SclTiming`]; it is not derived here.

#![no_std]
#![deny(unsafe_code)]

use huesos_i2c_hid::{I2cBus, I2cError};

#[cfg(test)]
mod sim;

/// Register offsets (DesignWare DW_apb_i2c databook).
pub mod reg {
    /// Control register (master/speed/restart/slave-disable).
    pub const CON: usize = 0x00;
    /// Target address (7-bit, bits `9:0`). Writable only while disabled.
    pub const TAR: usize = 0x04;
    /// Data and command FIFO port.
    pub const DATA_CMD: usize = 0x10;
    /// Standard-mode SCL high count.
    pub const SS_SCL_HCNT: usize = 0x14;
    /// Standard-mode SCL low count.
    pub const SS_SCL_LCNT: usize = 0x18;
    /// Fast-mode SCL high count.
    pub const FS_SCL_HCNT: usize = 0x1C;
    /// Fast-mode SCL low count.
    pub const FS_SCL_LCNT: usize = 0x20;
    /// Interrupt mask (kept at zero: polling only).
    pub const INTR_MASK: usize = 0x30;
    /// RX FIFO threshold.
    pub const RX_TL: usize = 0x38;
    /// TX FIFO threshold.
    pub const TX_TL: usize = 0x3C;
    /// Read to clear all interrupt sources.
    pub const CLR_INTR: usize = 0x40;
    /// Read to clear the transmit-abort source latch.
    pub const CLR_TX_ABRT: usize = 0x54;
    /// Controller enable.
    pub const ENABLE: usize = 0x6C;
    /// Status flags (activity, FIFO space, FIFO data).
    pub const STATUS: usize = 0x70;
    /// Transmit-abort cause bits; any non-zero value is a failed transfer.
    pub const TX_ABRT_SOURCE: usize = 0x80;
    /// Live enable state (bit 0).
    pub const ENABLE_STATUS: usize = 0x9C;
}

/// `CON` register bits.
pub mod con {
    /// Master mode.
    pub const MASTER: u32 = 1 << 0;
    /// Standard speed (100 kHz class).
    pub const SPEED_STD: u32 = 1 << 1;
    /// Fast speed (400 kHz class).
    pub const SPEED_FAST: u32 = 2 << 1;
    /// Allow RESTART between write and read phases.
    pub const RESTART_EN: u32 = 1 << 5;
    /// Disable the slave function (master-only controller).
    pub const SLAVE_DISABLE: u32 = 1 << 6;
}

/// `DATA_CMD` write bits (the low byte carries the data).
pub mod cmd {
    /// Read one byte from the target (otherwise write).
    pub const READ: u32 = 1 << 8;
    /// Issue STOP after this byte.
    pub const STOP: u32 = 1 << 9;
    /// Issue a repeated START before this byte.
    pub const RESTART: u32 = 1 << 10;
}

/// `STATUS` register bits.
pub mod status {
    /// Controller is transferring.
    pub const ACTIVITY: u32 = 1 << 0;
    /// TX FIFO not full.
    pub const TFNF: u32 = 1 << 1;
    /// TX FIFO empty.
    pub const TFE: u32 = 1 << 2;
    /// RX FIFO not empty.
    pub const RFNE: u32 = 1 << 3;
}

/// Largest read transfer accepted in one call (matches the HID input
/// report ceiling in `huesos-i2c-hid`).
pub const MAX_READ: usize = 64;
/// Largest write payload accepted in one call, excluding the 2-byte
/// register address.
pub const MAX_WRITE_PAYLOAD: usize = 30;
/// Maximum read commands outstanding before their bytes are drained.
pub const FIFO_WINDOW: usize = 8;
/// Default bound on every polling loop, in register accesses.
pub const DEFAULT_SPIN_BUDGET: u32 = 1_000_000;

/// 32-bit register access to one DesignWare controller.
///
/// The Ring-3 driver implements this over its capability-mapped MMIO
/// window; host tests implement it over an in-memory controller model.
/// Methods take `&mut self` because a read can have side effects (the
/// DATA_CMD read pops the RX FIFO, the CLR_* reads clear latches).
pub trait Mmio32 {
    /// Read the 32-bit register at byte `offset`.
    fn read32(&mut self, offset: usize) -> u32;
    /// Write `value` to the 32-bit register at byte `offset`.
    fn write32(&mut self, offset: usize, value: u32);
}

/// I2C bus speed class.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Speed {
    /// Standard mode (up to 100 kHz).
    Standard,
    /// Fast mode (up to 400 kHz).
    Fast,
}

/// SCL timing for one speed class, in controller clock counts. The
/// caller derives these from the controller's reference clock.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SclTiming {
    /// Speed class these counts apply to.
    pub speed: Speed,
    /// SCL high-period count.
    pub high: u16,
    /// SCL low-period count.
    pub low: u16,
}

/// One DesignWare master, polled.
pub struct DwI2c<M: Mmio32> {
    mmio: M,
    timing: SclTiming,
    /// Address the controller is currently programmed to, if any.
    target: Option<u8>,
    spin_budget: u32,
    /// Remaining polls for the transfer in progress.
    spins_left: u32,
}

impl<M: Mmio32> DwI2c<M> {
    /// Wrap a register accessor. Call [`DwI2c::init`] before use.
    pub fn new(mmio: M, timing: SclTiming) -> Self {
        Self {
            mmio,
            timing,
            target: None,
            spin_budget: DEFAULT_SPIN_BUDGET,
            spins_left: 0,
        }
    }

    /// Override the polling bound (used by tests and slow hardware).
    pub fn with_spin_budget(mut self, budget: u32) -> Self {
        self.spin_budget = budget;
        self
    }

    /// Give back the register accessor.
    pub fn into_mmio(self) -> M {
        self.mmio
    }

    /// Program the controller as a polled master and enable it.
    pub fn init(&mut self) -> Result<(), I2cError> {
        self.disable()?;
        let (speed_bits, hcnt, lcnt) = match self.timing.speed {
            Speed::Standard => (con::SPEED_STD, reg::SS_SCL_HCNT, reg::SS_SCL_LCNT),
            Speed::Fast => (con::SPEED_FAST, reg::FS_SCL_HCNT, reg::FS_SCL_LCNT),
        };
        self.mmio.write32(hcnt, u32::from(self.timing.high));
        self.mmio.write32(lcnt, u32::from(self.timing.low));
        self.mmio.write32(
            reg::CON,
            con::MASTER | speed_bits | con::RESTART_EN | con::SLAVE_DISABLE,
        );
        self.mmio.write32(reg::INTR_MASK, 0);
        self.mmio.write32(reg::RX_TL, 0);
        self.mmio.write32(reg::TX_TL, 0);
        self.clear_interrupts();
        self.target = None;
        self.enable()
    }

    fn disable(&mut self) -> Result<(), I2cError> {
        self.mmio.write32(reg::ENABLE, 0);
        self.wait_enable_status(false)
    }

    fn enable(&mut self) -> Result<(), I2cError> {
        self.mmio.write32(reg::ENABLE, 1);
        self.wait_enable_status(true)
    }

    fn wait_enable_status(&mut self, want: bool) -> Result<(), I2cError> {
        for _ in 0..self.spin_budget {
            let on = (self.mmio.read32(reg::ENABLE_STATUS) & 1) != 0;
            if on == want {
                return Ok(());
            }
        }
        Err(I2cError::Bus)
    }

    fn clear_interrupts(&mut self) {
        let _ = self.mmio.read32(reg::CLR_INTR);
    }

    /// Reprogram the target address. TAR may only change while the
    /// controller is disabled, so this cycles the enable bit.
    fn set_target(&mut self, addr: u8) -> Result<(), I2cError> {
        self.target = None;
        self.disable()?;
        self.mmio.write32(reg::TAR, u32::from(addr) & 0x3ff);
        self.enable()?;
        self.target = Some(addr);
        Ok(())
    }

    fn select(&mut self, addr: u8) -> Result<(), I2cError> {
        if self.target == Some(addr) {
            Ok(())
        } else {
            self.set_target(addr)
        }
    }

    fn begin(&mut self) {
        self.spins_left = self.spin_budget;
    }

    /// Account one poll. Fails when the budget is spent or the
    /// controller reports a transmit abort.
    fn spin(&mut self) -> Result<(), I2cError> {
        if self.spins_left == 0 {
            return Err(I2cError::Bus);
        }
        self.spins_left -= 1;
        self.check_abort()
    }

    fn check_abort(&mut self) -> Result<(), I2cError> {
        if self.mmio.read32(reg::TX_ABRT_SOURCE) != 0 {
            Err(I2cError::Bus)
        } else {
            Ok(())
        }
    }

    /// Poll until `STATUS & mask` is non-zero (`want = true`) or zero
    /// (`want = false`).
    fn wait_status(&mut self, mask: u32, want: bool) -> Result<(), I2cError> {
        loop {
            let set = (self.mmio.read32(reg::STATUS) & mask) != 0;
            if set == want {
                return Ok(());
            }
            self.spin()?;
        }
    }

    fn push_cmd(&mut self, word: u32) -> Result<(), I2cError> {
        self.wait_status(status::TFNF, true)?;
        self.mmio.write32(reg::DATA_CMD, word);
        Ok(())
    }

    /// Clear a transmit abort and flush stale RX bytes so the next
    /// transfer starts from a clean controller.
    fn recover(&mut self) {
        let _ = self.mmio.read32(reg::CLR_TX_ABRT);
        self.clear_interrupts();
        for _ in 0..MAX_READ {
            if (self.mmio.read32(reg::STATUS) & status::RFNE) == 0 {
                break;
            }
            let _ = self.mmio.read32(reg::DATA_CMD);
        }
    }

    fn end(&mut self, result: Result<(), I2cError>) -> Result<(), I2cError> {
        if result.is_err() {
            self.recover();
        }
        result
    }

    fn txn_write(&mut self, addr: u8, reg_addr: u16, data: &[u8]) -> Result<(), I2cError> {
        self.select(addr)?;
        let mut frame = [0u8; MAX_WRITE_PAYLOAD + 2];
        let total = 2 + data.len();
        frame[0] = (reg_addr & 0xff) as u8;
        frame[1] = (reg_addr >> 8) as u8;
        frame[2..total].copy_from_slice(data);
        for (i, byte) in frame[..total].iter().enumerate() {
            let mut word = u32::from(*byte);
            if i + 1 == total {
                word |= cmd::STOP;
            }
            self.push_cmd(word)?;
        }
        self.wait_status(status::TFE, true)?;
        self.wait_status(status::ACTIVITY, false)?;
        self.check_abort()
    }

    fn txn_write_read(&mut self, addr: u8, reg_addr: u16, buf: &mut [u8]) -> Result<(), I2cError> {
        self.select(addr)?;
        self.push_cmd(u32::from(reg_addr & 0xff))?;
        self.push_cmd(u32::from(reg_addr >> 8))?;
        let total = buf.len();
        let mut issued = 0usize;
        let mut got = 0usize;
        while got < total {
            let st = self.mmio.read32(reg::STATUS);
            if issued < total && issued - got < FIFO_WINDOW && (st & status::TFNF) != 0 {
                let mut word = cmd::READ;
                if issued == 0 {
                    word |= cmd::RESTART;
                }
                if issued + 1 == total {
                    word |= cmd::STOP;
                }
                self.mmio.write32(reg::DATA_CMD, word);
                issued += 1;
            } else if (st & status::RFNE) != 0 {
                buf[got] = (self.mmio.read32(reg::DATA_CMD) & 0xff) as u8;
                got += 1;
            } else {
                self.spin()?;
            }
        }
        self.wait_status(status::ACTIVITY, false)?;
        self.check_abort()
    }
}

impl<M: Mmio32> I2cBus for DwI2c<M> {
    fn write_read(&mut self, addr: u8, reg_addr: u16, buf: &mut [u8]) -> Result<(), I2cError> {
        if buf.is_empty() || buf.len() > MAX_READ {
            return Err(I2cError::Malformed);
        }
        self.begin();
        let result = self.txn_write_read(addr, reg_addr, buf);
        self.end(result)
    }

    fn write_reg(&mut self, addr: u8, reg_addr: u16, data: &[u8]) -> Result<(), I2cError> {
        if data.len() > MAX_WRITE_PAYLOAD {
            return Err(I2cError::Malformed);
        }
        self.begin();
        let result = self.txn_write(addr, reg_addr, data);
        self.end(result)
    }
}
