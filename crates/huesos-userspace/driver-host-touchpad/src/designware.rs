//! Synopsys DesignWare (`DW_apb_i2c`) register-level I2C transport.
//!
//! This is the controller behind AMD's `AMDI0010`/`AMDI0011` and Intel's
//! `80860F41` ACPI objects. The driver receives its MMIO window as an
//! `Mmio` Resource, maps it with [`MappedWindow`] and programs the
//! controller directly; no address is hard-coded and no DMA is used, so the
//! device stays a non-DMA-master platform device (the IOMMU-gate exception
//! documented in `docs/ACPI_RING3.md`).
//!
//! Only master-mode, 7-bit-addressed, polled transfers are implemented:
//!
//! * clock counts are derived from a conservative 100 kHz target, which is
//!   in spec for every `ic_clk` between 25 MHz and 200 MHz;
//! * each push to the TX FIFO is bounded by a spin budget, so a wedged bus
//!   returns `I2cError::Bus` instead of hanging the driver;
//! * `TX_ABRT` is inspected after every STOP and cleared before the next
//!   transfer (a NACKed address is a normal probe outcome, not a panic).

use huesos_i2c_hid::{I2cBus, I2cError};
use libcanvas::resource::MappedWindow;

// Register offsets (Synopsys DW_apb_i2c databook).
const IC_CON: usize = 0x00;
const IC_TAR: usize = 0x04;
const IC_DATA_CMD: usize = 0x10;
const IC_SS_SCL_HCNT: usize = 0x14;
const IC_SS_SCL_LCNT: usize = 0x18;
const IC_FS_SCL_HCNT: usize = 0x1C;
const IC_FS_SCL_LCNT: usize = 0x20;
const IC_INTR_MASK: usize = 0x30;
const IC_RAW_INTR_STAT: usize = 0x34;
const IC_CLR_INTR: usize = 0x60;
const IC_RX_FIFO: usize = 0x40;
const IC_TX_FIFO: usize = 0x50;
const IC_ENABLE: usize = 0x6C;
const IC_STATUS: usize = 0x70;
const IC_TXFLR: usize = 0x74;
const IC_RXFLR: usize = 0x78;
const IC_SDA_HOLD: usize = 0x7C;
const IC_TX_ABRT_SOURCE: usize = 0x80;
const IC_ENABLE_STATUS: usize = 0x9C;
const IC_COMP_TYPE: usize = 0xFC;

// IC_CON bits.
const CON_MASTER: u32 = 1 << 0;
const CON_SPEED_STANDARD: u32 = 1 << 1;
const CON_RESTART_EN: u32 = 1 << 5;
const CON_SLAVE_DISABLE: u32 = 1 << 6;

// IC_DATA_CMD bits.
const CMD_READ: u32 = 1 << 8;
const CMD_STOP: u32 = 1 << 9;
const CMD_RESTART: u32 = 1 << 10;

// IC_RAW_INTR_STAT bits.
const INTR_TX_ABRT: u32 = 1 << 6;

// IC_STATUS bits.
const STATUS_MST_ACTIVITY: u32 = 1 << 5;

const TX_FIFO_DEPTH: u32 = 16;
const SPIN_BUDGET: u32 = 2_000_000;

/// `DW_apb_i2c` component type register value.
pub const COMP_TYPE_DW_APB_I2C: u32 = 0x4457_0140;

/// One DesignWare controller mapped into this address space.
pub struct DesignWareI2c<'a> {
    mmio: &'a MappedWindow,
    /// Controller input clock in Hz (from `_DSD clock-frequency`, else 100 MHz).
    clock_hz: u32,
}

impl<'a> DesignWareI2c<'a> {
    /// Wrap a mapped controller window.
    pub fn new(mmio: &'a MappedWindow, clock_hz: u32) -> Self {
        Self {
            mmio,
            clock_hz: if clock_hz == 0 { 100_000_000 } else { clock_hz },
        }
    }

    fn read(&self, reg: usize) -> u32 {
        self.mmio.read_u32(reg)
    }

    fn write(&self, reg: usize, value: u32) {
        let _ = self.mmio.write_u32(reg, value);
    }

    /// Hardware component type (`0x44570140` for DW_apb_i2c).
    pub fn component_type(&self) -> u32 {
        self.read(IC_COMP_TYPE)
    }

    /// True once the controller is enabled and idle.
    pub fn is_ready(&self) -> bool {
        self.read(IC_ENABLE_STATUS) & 1 != 0
    }

    /// Program the controller for master-mode polled transfers at `speed_hz`.
    ///
    /// The SCL high/low counts are derived from the input clock: the total
    /// period is `ic_clk / speed` cycles with a 40 % high phase. The result
    /// is clamped so an absurd clock still produces a legal-ish bus instead
    /// of zero counters.
    pub fn init(&self, speed_hz: u32) -> Result<(), I2cError> {
        let speed = speed_hz.clamp(50_000, 400_000);
        let total = (self.clock_hz / speed).clamp(16, 0xFFFF);
        let high = (total * 2 / 5).clamp(6, total - 6);
        let low = total - high;

        // Disable before touching timing registers.
        self.write(IC_ENABLE, 0);
        let mut budget = SPIN_BUDGET;
        while self.read(IC_ENABLE_STATUS) & 1 != 0 {
            budget = budget.saturating_sub(1);
            if budget == 0 {
                return Err(I2cError::Bus);
            }
            core::hint::spin_loop();
        }

        // Standard-mode counts plus fast-mode counts (same values: the
        // controller picks the pair matching IC_CON.SPEED).
        self.write(IC_SS_SCL_HCNT, high);
        self.write(IC_SS_SCL_LCNT, low);
        self.write(IC_FS_SCL_HCNT, high);
        self.write(IC_FS_SCL_LCNT, low);
        // 3 ic_clk SDA hold from TX, 10 from RX (databook defaults).
        self.write(IC_SDA_HOLD, 3 | (10 << 16));
        self.write(IC_INTR_MASK, 0);
        let _ = self.read(IC_CLR_INTR);
        let _ = self.read(IC_TX_ABRT_SOURCE);
        self.write(
            IC_CON,
            CON_MASTER | CON_SPEED_STANDARD | CON_RESTART_EN | CON_SLAVE_DISABLE,
        );
        self.write(IC_ENABLE, 1);

        let mut budget = SPIN_BUDGET;
        while self.read(IC_ENABLE_STATUS) & 1 == 0 {
            budget = budget.saturating_sub(1);
            if budget == 0 {
                return Err(I2cError::Bus);
            }
            core::hint::spin_loop();
        }
        Ok(())
    }

    fn clear_abort(&self) -> u32 {
        let source = self.read(IC_TX_ABRT_SOURCE);
        if source != 0 {
            // Reading the clear register releases the TX FIFO after an abort.
            let _ = self.read(IC_CLR_INTR);
        }
        source
    }

    fn wait_tx_space(&self) -> Result<(), I2cError> {
        let mut budget = SPIN_BUDGET;
        while self.read(IC_TXFLR) >= TX_FIFO_DEPTH {
            budget = budget.saturating_sub(1);
            if budget == 0 {
                return Err(I2cError::Bus);
            }
            if self.read(IC_RAW_INTR_STAT) & INTR_TX_ABRT != 0 {
                return Err(I2cError::Bus);
            }
            core::hint::spin_loop();
        }
        Ok(())
    }

    fn push(&self, value: u32) -> Result<(), I2cError> {
        self.wait_tx_space()?;
        self.write(IC_DATA_CMD, value);
        Ok(())
    }

    /// Wait for the TX FIFO to drain and the bus to go idle.
    fn wait_idle(&self) -> Result<(), I2cError> {
        let mut budget = SPIN_BUDGET;
        while self.read(IC_TXFLR) != 0 || self.read(IC_STATUS) & STATUS_MST_ACTIVITY != 0 {
            budget = budget.saturating_sub(1);
            if budget == 0 {
                return Err(I2cError::Bus);
            }
            if self.read(IC_RAW_INTR_STAT) & INTR_TX_ABRT != 0 {
                return Err(I2cError::Bus);
            }
            core::hint::spin_loop();
        }
        if self.clear_abort() != 0 {
            return Err(I2cError::Bus);
        }
        Ok(())
    }

    fn set_target(&self, addr: u8) -> Result<(), I2cError> {
        if addr > 0x7F {
            return Err(I2cError::Malformed);
        }
        if self.read(IC_STATUS) & STATUS_MST_ACTIVITY != 0 {
            return Err(I2cError::Bus);
        }
        self.write(IC_TAR, u32::from(addr));
        Ok(())
    }

    fn abort_transfer(&self) {
        self.write(IC_ENABLE, 1 | (1 << 1));
        let _ = self.read(IC_CLR_INTR);
        let _ = self.read(IC_TX_ABRT_SOURCE);
    }

    fn read_byte(&self, restart: bool, stop: bool) -> Result<u8, I2cError> {
        let mut command = CMD_READ;
        if restart {
            command |= CMD_RESTART;
        }
        if stop {
            command |= CMD_STOP;
        }
        self.push(command)?;
        let mut budget = SPIN_BUDGET;
        while self.read(IC_RXFLR) == 0 {
            budget = budget.saturating_sub(1);
            if budget == 0 {
                return Err(I2cError::Bus);
            }
            if self.read(IC_RAW_INTR_STAT) & INTR_TX_ABRT != 0 {
                return Err(I2cError::Bus);
            }
            core::hint::spin_loop();
        }
        Ok(self.read(IC_RX_FIFO) as u8)
    }

    fn write_byte(&self, byte: u8, stop: bool) -> Result<(), I2cError> {
        self.push(u32::from(byte) | if stop { CMD_STOP } else { 0 })
    }
}

impl I2cBus for DesignWareI2c<'_> {
    fn write_read(&mut self, addr: u8, reg: u16, buf: &mut [u8]) -> Result<(), I2cError> {
        if buf.is_empty() {
            return Err(I2cError::Malformed);
        }
        self.set_target(addr)?;
        self.clear_abort();
        // Register address, no STOP: the read phase issues a repeated start.
        self.write_byte((reg & 0xFF) as u8, false)?;
        self.write_byte((reg >> 8) as u8, false)?;

        // Let the address phase drain before the repeated start; the bus is
        // held (no STOP was queued) so the target stays selected.
        let mut budget = SPIN_BUDGET;
        while self.read(IC_TXFLR) != 0 {
            budget = budget.saturating_sub(1);
            if budget == 0 {
                self.abort_transfer();
                return Err(I2cError::Bus);
            }
            if self.read(IC_RAW_INTR_STAT) & INTR_TX_ABRT != 0 {
                self.abort_transfer();
                return Err(I2cError::Bus);
            }
            core::hint::spin_loop();
        }

        let len = buf.len();
        let mut index = 0usize;
        while index < len {
            let byte = self.read_byte(index == 0, index + 1 == len)?;
            buf[index] = byte;
            index += 1;
        }
        self.wait_idle()
    }

    fn write_reg(&mut self, addr: u8, reg: u16, data: &[u8]) -> Result<(), I2cError> {
        self.set_target(addr)?;
        self.clear_abort();
        // One transaction: 16-bit register address followed by the payload;
        // only the final byte carries STOP.
        let total = 2 + data.len();
        let mut index = 1usize;
        self.write_byte((reg & 0xFF) as u8, index == total)?;
        index += 1;
        self.write_byte((reg >> 8) as u8, index == total)?;
        for byte in data {
            index += 1;
            self.write_byte(*byte, index == total)?;
        }
        self.wait_idle()
    }
}

/// Split an `ic_clk`/speed pair into DesignWare SCL high/low counts.
pub fn scl_counts(clock_hz: u32, speed_hz: u32) -> (u16, u16) {
    let speed = speed_hz.clamp(50_000, 400_000);
    let total = (clock_hz / speed).clamp(16, 0xFFFF);
    let high = (total * 2 / 5).clamp(6, total - 6);
    (high as u16, (total - high) as u16)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scl_division_is_sane_for_common_clocks() {
        for clock in [25_000_000u32, 50_000_000, 100_000_000, 133_000_000] {
            let (high, low) = scl_counts(clock, 100_000);
            let total = u32::from(high) + u32::from(low);
            assert!(high >= 6 && low >= 6);
            let actual = clock / total.max(1);
            assert!(
                (50_000..=200_000).contains(&actual),
                "clock={clock} produced {actual} Hz"
            );
        }
    }

    #[test]
    fn absurd_clocks_are_clamped_not_divided_by_zero() {
        let (high, low) = scl_counts(1, 1_000_000);
        assert!(high > 0 && low > 0);
    }
}
