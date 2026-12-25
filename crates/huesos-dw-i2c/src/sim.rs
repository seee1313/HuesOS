//! Host-test model of a DesignWare master wired to the in-memory
//! I2C-HID touchpad.
//!
//! [`SimDwController`] answers the same register protocol a real
//! controller does: it latches `TAR`/`CON` writes, accepts `DATA_CMD`
//! bytes into a FIFO, and turns a completed write or read command group
//! into one [`huesos_i2c_hid::mock::MockBus`] transaction. A NACK latches
//! `TX_ABRT_SOURCE` and drops further commands until the driver clears
//! it, like the real flush-on-abort behaviour.

use huesos_i2c_hid::client::I2cHidClient;
use huesos_i2c_hid::mock::MockBus;
use huesos_i2c_hid::model::DEFAULT_TOUCHPAD_ADDR;
use huesos_i2c_hid::{I2cBus, I2cError, HID_DESCRIPTOR_REGISTER};

use crate::{cmd, con, reg, status, DwI2c, Mmio32, SclTiming, Speed, MAX_READ};

/// Transmit-abort cause for a NACKed address (`ABRT_7B_ADDR_NOACK`).
const ABRT_7B_ADDR_NOACK: u32 = 1 << 0;
const RX_DEPTH: usize = 64;

const TIMING: SclTiming = SclTiming {
    speed: Speed::Fast,
    high: 0x50,
    low: 0x80,
};

/// Register-level controller model over the in-memory touchpad bus.
pub struct SimDwController {
    /// The device on the wire.
    pub bus: MockBus,
    enable: u32,
    tar: u32,
    con: u32,
    abort_source: u32,
    /// Set when `TAR` or `CON` is written while the controller is
    /// enabled. Real hardware ignores such writes; the driver must
    /// never do it, so tests assert this stays `false`.
    pub cfg_violation: bool,
    wbuf: [u8; MAX_READ],
    wlen: usize,
    reading: bool,
    prefetch: [u8; MAX_READ],
    prefetch_ok: bool,
    read_pos: usize,
    rx: [u8; RX_DEPTH],
    rx_head: usize,
    rx_len: usize,
}

impl SimDwController {
    /// Fresh controller with an empty FIFO and an idle touchpad.
    pub fn new() -> Self {
        Self {
            bus: MockBus::new(),
            enable: 0,
            tar: 0,
            con: 0,
            abort_source: 0,
            cfg_violation: false,
            wbuf: [0; MAX_READ],
            wlen: 0,
            reading: false,
            prefetch: [0; MAX_READ],
            prefetch_ok: false,
            read_pos: 0,
            rx: [0; RX_DEPTH],
            rx_head: 0,
            rx_len: 0,
        }
    }

    fn rx_push(&mut self, byte: u8) {
        if self.rx_len < RX_DEPTH {
            let idx = (self.rx_head + self.rx_len) % RX_DEPTH;
            self.rx[idx] = byte;
            self.rx_len += 1;
        }
    }

    fn rx_pop(&mut self) -> u8 {
        if self.rx_len == 0 {
            return 0;
        }
        let byte = self.rx[self.rx_head];
        self.rx_head = (self.rx_head + 1) % RX_DEPTH;
        self.rx_len -= 1;
        byte
    }

    fn wbuf_reg(&self) -> u16 {
        u16::from(self.wbuf[0]) | (u16::from(self.wbuf[1]) << 8)
    }

    fn latch_nack(&mut self) {
        self.abort_source |= ABRT_7B_ADDR_NOACK;
        self.reading = false;
        self.wlen = 0;
    }

    /// Complete a write command group: `reg` then payload, one transaction.
    fn finish_write(&mut self) {
        if self.wlen < 2 {
            self.wlen = 0;
            return;
        }
        let reg = self.wbuf_reg();
        let mut data = [0u8; MAX_READ];
        let n = self.wlen - 2;
        data[..n].copy_from_slice(&self.wbuf[2..self.wlen]);
        self.wlen = 0;
        let addr = self.tar as u8;
        if self.bus.write_reg(addr, reg, &data[..n]).is_err() {
            self.latch_nack();
        }
    }

    /// Handle one `DATA_CMD` write.
    fn data_cmd(&mut self, word: u32) {
        if self.abort_source != 0 {
            // Flushed until the driver clears the abort latch.
            return;
        }
        let byte = (word & 0xff) as u8;
        let stop = (word & cmd::STOP) != 0;
        if (word & cmd::READ) == 0 {
            if self.wlen < MAX_READ {
                self.wbuf[self.wlen] = byte;
                self.wlen += 1;
            }
            if stop {
                self.finish_write();
            }
            return;
        }
        if !self.reading {
            // First read of a group: the queued write bytes are the
            // register address. Run the device read once, then stream it
            // out byte by byte as the controller would.
            if self.wlen < 2 {
                self.latch_nack();
                return;
            }
            let reg = self.wbuf_reg();
            self.wlen = 0;
            self.reading = true;
            self.read_pos = 0;
            let mut out = [0u8; MAX_READ];
            let addr = self.tar as u8;
            self.prefetch_ok = self.bus.write_read(addr, reg, &mut out).is_ok();
            self.prefetch = out;
        }
        if !self.prefetch_ok {
            self.latch_nack();
            return;
        }
        let byte_out = if self.read_pos < MAX_READ {
            self.prefetch[self.read_pos]
        } else {
            0xff
        };
        self.read_pos += 1;
        self.rx_push(byte_out);
        if stop {
            self.reading = false;
        }
    }
}

impl Default for SimDwController {
    fn default() -> Self {
        Self::new()
    }
}

impl Mmio32 for SimDwController {
    fn read32(&mut self, offset: usize) -> u32 {
        match offset {
            reg::CON => self.con,
            reg::TAR => self.tar,
            reg::DATA_CMD => u32::from(self.rx_pop()),
            reg::ENABLE => self.enable,
            reg::ENABLE_STATUS => self.enable & 1,
            reg::STATUS => {
                let mut st = status::TFNF | status::TFE;
                if self.rx_len > 0 {
                    st |= status::RFNE;
                }
                st
            }
            reg::TX_ABRT_SOURCE => self.abort_source,
            reg::CLR_TX_ABRT => {
                self.abort_source = 0;
                0
            }
            _ => 0,
        }
    }

    fn write32(&mut self, offset: usize, value: u32) {
        match offset {
            reg::ENABLE => self.enable = value & 1,
            reg::TAR => {
                if self.enable != 0 {
                    self.cfg_violation = true;
                }
                self.tar = value & 0x3ff;
            }
            reg::CON => {
                if self.enable != 0 {
                    self.cfg_violation = true;
                }
                self.con = value;
            }
            reg::DATA_CMD => self.data_cmd(value),
            _ => {}
        }
    }
}

/// Register accessor that never answers: every status read is zero.
struct StuckMmio;

impl Mmio32 for StuckMmio {
    fn read32(&mut self, _offset: usize) -> u32 {
        0
    }

    fn write32(&mut self, _offset: usize, _value: u32) {}
}

fn controller() -> DwI2c<SimDwController> {
    DwI2c::new(SimDwController::new(), TIMING).with_spin_budget(10_000)
}

#[test]
fn init_programs_fast_master_and_enables() {
    let mut dw = controller();
    assert_eq!(dw.init(), Ok(()));
    let sim = dw.into_mmio();
    assert_eq!(sim.enable, 1);
    assert_eq!(sim.con, con::MASTER | con::SPEED_FAST | con::RESTART_EN | con::SLAVE_DISABLE);
    assert!(!sim.cfg_violation);
}

#[test]
fn stuck_controller_fails_instead_of_hanging() {
    let mut dw = DwI2c::new(StuckMmio, TIMING).with_spin_budget(100);
    assert_eq!(dw.init(), Err(I2cError::Bus));
}

#[test]
fn full_hid_bring_up_runs_over_dw_registers() {
    let mut dw = controller();
    assert_eq!(dw.init(), Ok(()));
    let descriptor = {
        let mut client = I2cHidClient::new(&mut dw, DEFAULT_TOUCHPAD_ADDR);
        client.bring_up()
    };
    assert_eq!(descriptor.map(|d| (d.vendor_id, d.product_id)), Ok((0x1234, 0x5678)));
    assert!(!dw.into_mmio().cfg_violation);
}

#[test]
fn touch_contact_is_read_over_dw_registers() {
    let mut dw = controller();
    assert_eq!(dw.init(), Ok(()));
    let contact = {
        let mut client = I2cHidClient::new(&mut dw, DEFAULT_TOUCHPAD_ADDR);
        assert!(client.bring_up().is_ok());
        client.read_touch_contact()
    };
    // The demo contact is queued at power-on; id 0, (512, 768), tip down.
    assert_eq!(
        contact.map(|c| c.map(|c| (c.contact_id, c.x, c.y, c.tip))),
        Ok(Some((0, 512, 768, true)))
    );
}

#[test]
fn nack_is_reported_and_the_next_transfer_recovers() {
    let mut dw = controller();
    assert_eq!(dw.init(), Ok(()));
    assert_eq!(dw.write_reg(0x55, 0x0001, &[0x00]), Err(I2cError::Bus));
    let mut desc = [0u8; 30];
    assert_eq!(dw.write_read(DEFAULT_TOUCHPAD_ADDR, HID_DESCRIPTOR_REGISTER, &mut desc), Ok(()));
    assert_eq!(desc[0], 30);
    assert!(!dw.into_mmio().cfg_violation);
}

#[test]
fn reads_longer_than_the_fifo_window_stream_completely() {
    let mut dw = controller();
    assert_eq!(dw.init(), Ok(()));
    // 40 read commands is far beyond FIFO_WINDOW: the driver must drain
    // RX as it goes instead of overflowing the FIFO.
    let mut buf = [0u8; 40];
    assert_eq!(dw.write_read(DEFAULT_TOUCHPAD_ADDR, HID_DESCRIPTOR_REGISTER, &mut buf), Ok(()));
    assert_eq!(buf[0], 30);
    assert_eq!(buf[1], 0);
}

#[test]
fn bad_lengths_are_rejected_without_touching_the_bus() {
    let mut dw = controller();
    assert_eq!(dw.init(), Ok(()));
    let mut empty: [u8; 0] = [];
    assert_eq!(
        dw.write_read(DEFAULT_TOUCHPAD_ADDR, HID_DESCRIPTOR_REGISTER, &mut empty),
        Err(I2cError::Malformed)
    );
    let too_big = [0u8; 31];
    assert_eq!(dw.write_reg(DEFAULT_TOUCHPAD_ADDR, 0x0005, &too_big), Err(I2cError::Malformed));
    // The bus is still healthy afterwards.
    let mut desc = [0u8; 30];
    assert_eq!(dw.write_read(DEFAULT_TOUCHPAD_ADDR, HID_DESCRIPTOR_REGISTER, &mut desc), Ok(()));
}
