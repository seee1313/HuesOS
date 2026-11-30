//! Pure-Rust `#![no_std]` PCIe Gigabit Ethernet state machines (`Intel e1000e` & `Realtek r8169`).
//!
//! Designed to run inside the isolated ring-3 `driver-host-eth` process over
//! capability-checked `Mmio` and IOMMU-bound `DmaPool` windows with zero `unsafe` code.

#![no_std]
#![forbid(unsafe_code)]

use core::sync::atomic::{fence, Ordering};

/// Number of descriptors per RX/TX ring (power of two; `64 * 16 = 1024` bytes,
/// satisfying both Intel 128-byte and Realtek 256-byte descriptor-ring alignment).
pub const RING_DESC_COUNT: usize = 64;
/// Per-slot DMA packet buffer size (`2048` bytes).
pub const PACKET_BUF_SIZE: usize = 2048;
/// Byte offset of the 64-entry RX descriptor ring inside the DMA window.
pub const RX_RING_OFFSET: usize = 0x0000;
/// Byte offset of the 64-entry TX descriptor ring inside the DMA window.
pub const TX_RING_OFFSET: usize = 0x1000;
/// Byte offset of the 64 RX packet buffers (`64 * 2048 = 128 KiB`).
pub const RX_BUFS_OFFSET: usize = 0x2000;
/// Byte offset of the 64 TX packet buffers (`64 * 2048 = 128 KiB`).
pub const TX_BUFS_OFFSET: usize = RX_BUFS_OFFSET + RING_DESC_COUNT * PACKET_BUF_SIZE;
/// Minimum DMA window size required by [`PcieEthDriver`] (`270_336` bytes).
pub const MIN_DMA_WINDOW_BYTES: usize = TX_BUFS_OFFSET + RING_DESC_COUNT * PACKET_BUF_SIZE;

/// Minimum Ethernet payload+header length before 4-byte FCS (`60` bytes).
const MIN_ETH_FRAME_NO_FCS: usize = 60;
/// Maximum standard Ethernet frame accepted (`1522` bytes incl. optional VLAN tag).
pub const MAX_ETH_FRAME_BYTES: usize = 1522;

/// Supported PCIe Gigabit Ethernet silicon families.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum EthChipset {
    /// Intel 82540EM / 82574L (`e1000e`) / 82579 / I210 / I217 / I218 / I219 GbE.
    IntelE1000e,
    /// Realtek RTL8111 / RTL8168 / RTL810xE (`r8169` C+ descriptor family).
    RealtekR8169,
}

impl EthChipset {
    /// Human-readable driver family name for boot/status logs.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::IntelE1000e => "e1000e",
            Self::RealtekR8169 => "r8169",
        }
    }
}

/// Hardware initialization or I/O error returned by [`PcieEthDriver`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum EthError {
    /// DMA window is smaller than [`MIN_DMA_WINDOW_BYTES`] or unaligned.
    DmaWindowInvalid,
    /// Controller MMIO BAR returned all-ones (`0xFFFF_FFFF` surprise-removed / powered off).
    DeviceDisconnected,
    /// Controller self-reset failed to complete within timeout.
    ResetTimeout,
    /// Invalid Ethernet frame size (`< 14` or `> MAX_ETH_FRAME_BYTES`).
    FrameSizeInvalid,
    /// Hardware TX descriptor ring is currently full.
    TxRingFull,
}

/// Safe hardware-abstraction trait over mapped PCI MMIO BAR registers and DMA memory.
pub trait EthHal {
    /// Read an 8-bit MMIO register at `offset`.
    fn mmio_read8(&self, offset: usize) -> u8;
    /// Read a 16-bit MMIO register at `offset`.
    fn mmio_read16(&self, offset: usize) -> u16;
    /// Read a 32-bit MMIO register at `offset`.
    fn mmio_read32(&self, offset: usize) -> u32;
    /// Write an 8-bit MMIO register at `offset`.
    fn mmio_write8(&mut self, offset: usize, val: u8);
    /// Write a 16-bit MMIO register at `offset`.
    fn mmio_write16(&mut self, offset: usize, val: u16);
    /// Write a 32-bit MMIO register at `offset`.
    fn mmio_write32(&mut self, offset: usize, val: u32);
    /// Read a 32-bit little-endian word from the DMA window at `offset`.
    fn dma_read32(&self, offset: usize) -> u32;
    /// Write a 32-bit little-endian word to the DMA window at `offset`.
    fn dma_write32(&mut self, offset: usize, val: u32);
    /// Copy `dst.len()` bytes out of the DMA window starting at `offset`.
    fn dma_read_bytes(&self, offset: usize, dst: &mut [u8]);
    /// Copy `src.len()` bytes into the DMA window starting at `offset`.
    fn dma_write_bytes(&mut self, offset: usize, src: &[u8]);
    /// Zero `[offset, offset + len)` in the DMA window.
    fn dma_zero_range(&mut self, offset: usize, len: usize);
    /// Busy-wait or sleep for at least `us` microseconds during controller reset.
    fn delay_us(&mut self, us: u32);
}

/// Classify a `(vendor_id, device_id)` PCIe Ethernet function into a supported silicon driver.
pub const fn classify_pci_nic(vendor_id: u16, device_id: u16) -> Option<EthChipset> {
    match vendor_id {
        0x8086 => match device_id {
            // QEMU e1000 (82540EM) & e1000e (82574L), 82579LM/V, I210/I211
            0x100E | 0x100F | 0x1010 | 0x10D3 | 0x10F6 | 0x1502 | 0x1503 | 0x1533 | 0x1539
            | 0x157B
            // Intel I217 / I218 / I219 PCH integrated laptop & desktop GbE
            | 0x153A | 0x153B | 0x1559 | 0x155A | 0x156F | 0x1570 | 0x15A0..=0x15A3
            | 0x15B7..=0x15BE | 0x15D6..=0x15D8 | 0x15E3 | 0x0D4C..=0x0D55
            | 0x1A1C..=0x1A1F | 0x550A..=0x550F => Some(EthChipset::IntelE1000e),
            _ => None,
        },
        0x10EC => match device_id {
            // Realtek RTL8111/8168/8169 GbE & RTL810xE FE
            0x8129 | 0x8136 | 0x8161 | 0x8167 | 0x8168 | 0x8169 | 0x2502 | 0x2600 => {
                Some(EthChipset::RealtekR8169)
            }
            _ => None,
        },
        _ => None,
    }
}

// ============================================================================
// Intel `e1000e` / `e1000` / `I219` Register & Ring Engine
// ============================================================================

const E1000_CTRL: usize = 0x0000;
const E1000_STATUS: usize = 0x0008;
const E1000_EERD: usize = 0x0014;
const E1000_ICR: usize = 0x00C0;
const E1000_IMS: usize = 0x00D0;
const E1000_IMC: usize = 0x00D8;
const E1000_RCTL: usize = 0x0100;
const E1000_TCTL: usize = 0x0400;
const E1000_TIPG: usize = 0x0410;
const E1000_RDBAL: usize = 0x2800;
const E1000_RDBAH: usize = 0x2804;
const E1000_RDLEN: usize = 0x2808;
const E1000_RDH: usize = 0x2810;
const E1000_RDT: usize = 0x2818;
const E1000_RDTR: usize = 0x2820;
const E1000_RADV: usize = 0x282C;
const E1000_TDBAL: usize = 0x3800;
const E1000_TDBAH: usize = 0x3804;
const E1000_TDLEN: usize = 0x3808;
const E1000_TDH: usize = 0x3810;
const E1000_TDT: usize = 0x3818;
const E1000_MTA_BASE: usize = 0x5200;
const E1000_RAL0: usize = 0x5400;
const E1000_RAH0: usize = 0x5404;

const E1000_CTRL_ASDE: u32 = 1 << 5;
const E1000_CTRL_SLU: u32 = 1 << 6;
const E1000_CTRL_RST: u32 = 1 << 26;
const E1000_CTRL_VME: u32 = 1 << 30;

const E1000_STATUS_LU: u32 = 1 << 1;

const E1000_ICR_TXDW: u32 = 1 << 0;
const E1000_ICR_LSC: u32 = 1 << 2;
const E1000_ICR_RXDMT0: u32 = 1 << 4;
const E1000_ICR_RXO: u32 = 1 << 6;
const E1000_ICR_RXT0: u32 = 1 << 7;

const E1000_RCTL_EN: u32 = 1 << 1;
const E1000_RCTL_MPE: u32 = 1 << 4;
const E1000_RCTL_BAM: u32 = 1 << 15;
const E1000_RCTL_SECRC: u32 = 1 << 26;

const E1000_TCTL_EN: u32 = 1 << 1;
const E1000_TCTL_PSP: u32 = 1 << 3;
const E1000_TCTL_CT_SHIFT: u32 = 4;
const E1000_TCTL_COLD_SHIFT: u32 = 12;
const E1000_TCTL_RTLC: u32 = 1 << 24;

const E1000_RAH_AV: u32 = 1 << 31;

const E1000_RXD_STAT_DD: u32 = 1 << 0;
const E1000_RXD_STAT_EOP: u32 = 1 << 1;

const E1000_TXD_CMD_EOP: u32 = 1 << 0;
const E1000_TXD_CMD_IFCS: u32 = 1 << 1;
const E1000_TXD_CMD_RS: u32 = 1 << 3;
const E1000_TXD_STAT_DD: u32 = 1 << 0;

struct E1000eEngine {
    dma_phys: u64,
    rx_cur: usize,
    tx_tail: usize,
    mac: [u8; 6],
    link_up: bool,
    speed_mbps: u32,
}

impl E1000eEngine {
    fn read_eeprom_word(hal: &mut impl EthHal, word: u8) -> Option<u16> {
        // Try `e1000e` (82574L / ICH / PCH) format first: addr in bits [15:2], START=bit0, DONE=bit1
        hal.mmio_write32(E1000_EERD, (u32::from(word) << 2) | 1);
        for _ in 0..200 {
            let v = hal.mmio_read32(E1000_EERD);
            if (v & (1 << 1)) != 0 {
                return Some((v >> 16) as u16);
            }
            if (v & (1 << 4)) != 0 {
                return Some((v >> 16) as u16);
            }
            hal.delay_us(5);
        }
        // Fallback: legacy `82540EM` format: addr in bits [15:8], START=bit0, DONE=bit4
        hal.mmio_write32(E1000_EERD, (u32::from(word) << 8) | 1);
        for _ in 0..200 {
            let v = hal.mmio_read32(E1000_EERD);
            if (v & (1 << 4)) != 0 {
                return Some((v >> 16) as u16);
            }
            hal.delay_us(5);
        }
        None
    }

    fn probe_mac(hal: &mut impl EthHal) -> [u8; 6] {
        let ral = hal.mmio_read32(E1000_RAL0);
        let rah = hal.mmio_read32(E1000_RAH0);
        if (ral != 0 && ral != 0xFFFF_FFFF) || ((rah & 0xFFFF) != 0 && rah != 0xFFFF_FFFF) {
            let lo = ral.to_le_bytes();
            let hi = (rah as u16).to_le_bytes();
            let mac = [lo[0], lo[1], lo[2], lo[3], hi[0], hi[1]];
            if mac != [0; 6] && mac != [0xFF; 6] {
                return mac;
            }
        }
        if let (Some(w0), Some(w1), Some(w2)) = (
            Self::read_eeprom_word(hal, 0),
            Self::read_eeprom_word(hal, 1),
            Self::read_eeprom_word(hal, 2),
        ) {
            let b0 = w0.to_le_bytes();
            let b1 = w1.to_le_bytes();
            let b2 = w2.to_le_bytes();
            let mac = [b0[0], b0[1], b1[0], b1[1], b2[0], b2[1]];
            if mac != [0; 6] && mac != [0xFF; 6] {
                return mac;
            }
        }
        // Deterministic locally-administered fallback MAC if NVM/RAL was blank
        [0x52, 0x54, 0x00, 0xE1, 0x00, 0x0E]
    }

    fn decode_status(status: u32) -> (bool, u32) {
        if status == 0xFFFF_FFFF {
            return (false, 0);
        }
        let up = (status & E1000_STATUS_LU) != 0;
        let speed = match (status >> 6) & 0x3 {
            0 => 10,
            1 => 100,
            _ => 1000,
        };
        (up, if up { speed } else { 0 })
    }

    fn init(dma_phys: u64, hal: &mut impl EthHal) -> Result<Self, EthError> {
        let init_ctrl = hal.mmio_read32(E1000_CTRL);
        if init_ctrl == 0xFFFF_FFFF {
            return Err(EthError::DeviceDisconnected);
        }

        // Capture factory MAC before issuing `CTRL_RST` so we preserve UEFI/QEMU RAL0.
        let mac = Self::probe_mac(hal);

        // Mask interrupts and reset MAC CSR engine.
        hal.mmio_write32(E1000_IMC, 0xFFFF_FFFF);
        hal.mmio_write32(E1000_RCTL, 0);
        hal.mmio_write32(E1000_TCTL, 0);
        hal.mmio_write32(E1000_CTRL, (init_ctrl | E1000_CTRL_RST) & !E1000_CTRL_VME);
        hal.delay_us(2_000);

        let mut reset_done = false;
        for _ in 0..200 {
            let c = hal.mmio_read32(E1000_CTRL);
            if c != 0xFFFF_FFFF && (c & E1000_CTRL_RST) == 0 {
                reset_done = true;
                break;
            }
            hal.delay_us(100);
        }
        if !reset_done {
            return Err(EthError::ResetTimeout);
        }

        // Re-mask interrupts, clear pending causes, and force Link Up + Auto-Speed.
        hal.mmio_write32(E1000_IMC, 0xFFFF_FFFF);
        let _ = hal.mmio_read32(E1000_ICR);
        let ctrl = hal.mmio_read32(E1000_CTRL);
        hal.mmio_write32(
            E1000_CTRL,
            (ctrl | E1000_CTRL_SLU | E1000_CTRL_ASDE) & !E1000_CTRL_VME,
        );

        // Clear Multicast Table Array and program station MAC into RAL0/RAH0.
        for i in 0..128usize {
            hal.mmio_write32(E1000_MTA_BASE + i * 4, 0);
        }
        let ral0 = u32::from_le_bytes([mac[0], mac[1], mac[2], mac[3]]);
        let rah0 = u32::from(u16::from_le_bytes([mac[4], mac[5]])) | E1000_RAH_AV;
        hal.mmio_write32(E1000_RAL0, ral0);
        hal.mmio_write32(E1000_RAH0, rah0);

        // Zero DMA window and populate RX/TX descriptor rings.
        hal.dma_zero_range(0, MIN_DMA_WINDOW_BYTES);
        for idx in 0..RING_DESC_COUNT {
            let rx_desc_off = RX_RING_OFFSET + idx * 16;
            let rx_buf_pa = dma_phys + (RX_BUFS_OFFSET + idx * PACKET_BUF_SIZE) as u64;
            hal.dma_write32(rx_desc_off, rx_buf_pa as u32);
            hal.dma_write32(rx_desc_off + 4, (rx_buf_pa >> 32) as u32);
            hal.dma_write32(rx_desc_off + 8, 0);
            hal.dma_write32(rx_desc_off + 12, 0);

            let tx_desc_off = TX_RING_OFFSET + idx * 16;
            let tx_buf_pa = dma_phys + (TX_BUFS_OFFSET + idx * PACKET_BUF_SIZE) as u64;
            hal.dma_write32(tx_desc_off, tx_buf_pa as u32);
            hal.dma_write32(tx_desc_off + 4, (tx_buf_pa >> 32) as u32);
            hal.dma_write32(tx_desc_off + 8, 0);
            // Pre-mark `DD = 1` so all 64 TX descriptors start available for host submission.
            hal.dma_write32(tx_desc_off + 12, E1000_TXD_STAT_DD);
        }
        fence(Ordering::Release);

        let rx_ring_pa = dma_phys + RX_RING_OFFSET as u64;
        hal.mmio_write32(E1000_RDBAL, rx_ring_pa as u32);
        hal.mmio_write32(E1000_RDBAH, (rx_ring_pa >> 32) as u32);
        hal.mmio_write32(E1000_RDLEN, (RING_DESC_COUNT * 16) as u32);
        hal.mmio_write32(E1000_RDH, 0);
        hal.mmio_write32(E1000_RDT, (RING_DESC_COUNT - 1) as u32);
        hal.mmio_write32(E1000_RDTR, 0);
        hal.mmio_write32(E1000_RADV, 0);

        let tx_ring_pa = dma_phys + TX_RING_OFFSET as u64;
        hal.mmio_write32(E1000_TDBAL, tx_ring_pa as u32);
        hal.mmio_write32(E1000_TDBAH, (tx_ring_pa >> 32) as u32);
        hal.mmio_write32(E1000_TDLEN, (RING_DESC_COUNT * 16) as u32);
        hal.mmio_write32(E1000_TDH, 0);
        hal.mmio_write32(E1000_TDT, 0);
        hal.mmio_write32(E1000_TIPG, 0x0060_200A);

        hal.mmio_write32(
            E1000_TCTL,
            E1000_TCTL_EN
                | E1000_TCTL_PSP
                | (0x0Fu32 << E1000_TCTL_CT_SHIFT)
                | (0x3Fu32 << E1000_TCTL_COLD_SHIFT)
                | E1000_TCTL_RTLC,
        );
        hal.mmio_write32(
            E1000_RCTL,
            E1000_RCTL_EN | E1000_RCTL_BAM | E1000_RCTL_MPE | E1000_RCTL_SECRC,
        );
        hal.mmio_write32(
            E1000_IMS,
            E1000_ICR_TXDW | E1000_ICR_LSC | E1000_ICR_RXDMT0 | E1000_ICR_RXO | E1000_ICR_RXT0,
        );

        let (link_up, speed_mbps) = Self::decode_status(hal.mmio_read32(E1000_STATUS));
        Ok(Self {
            dma_phys,
            rx_cur: 0,
            tx_tail: 0,
            mac,
            link_up,
            speed_mbps,
        })
    }

    fn poll_link_and_irq(&mut self, hal: &mut impl EthHal) -> bool {
        let _icr = hal.mmio_read32(E1000_ICR);
        let (up, speed) = Self::decode_status(hal.mmio_read32(E1000_STATUS));
        let changed = up != self.link_up;
        self.link_up = up;
        self.speed_mbps = speed;
        changed
    }

    fn transmit(&mut self, hal: &mut impl EthHal, frame: &[u8]) -> Result<(), EthError> {
        if frame.len() < 14 || frame.len() > MAX_ETH_FRAME_BYTES {
            return Err(EthError::FrameSizeInvalid);
        }
        let idx = self.tx_tail;
        let desc_off = TX_RING_OFFSET + idx * 16;
        fence(Ordering::Acquire);
        let status_word = hal.dma_read32(desc_off + 12);
        if (status_word & E1000_TXD_STAT_DD) == 0 {
            return Err(EthError::TxRingFull);
        }

        let buf_off = TX_BUFS_OFFSET + idx * PACKET_BUF_SIZE;
        hal.dma_write_bytes(buf_off, frame);
        let wire_len = if frame.len() < MIN_ETH_FRAME_NO_FCS {
            hal.dma_zero_range(buf_off + frame.len(), MIN_ETH_FRAME_NO_FCS - frame.len());
            MIN_ETH_FRAME_NO_FCS
        } else {
            frame.len()
        };

        let tx_buf_pa = self.dma_phys + buf_off as u64;
        hal.dma_write32(desc_off, tx_buf_pa as u32);
        hal.dma_write32(desc_off + 4, (tx_buf_pa >> 32) as u32);
        let cmd = E1000_TXD_CMD_EOP | E1000_TXD_CMD_IFCS | E1000_TXD_CMD_RS;
        hal.dma_write32(desc_off + 8, (wire_len as u32) | (cmd << 24));
        hal.dma_write32(desc_off + 12, 0);
        fence(Ordering::Release);

        self.tx_tail = (idx + 1) % RING_DESC_COUNT;
        hal.mmio_write32(E1000_TDT, self.tx_tail as u32);
        Ok(())
    }

    fn poll_rx_one(&mut self, hal: &mut impl EthHal, out: &mut [u8]) -> Option<usize> {
        for _ in 0..RING_DESC_COUNT {
            let idx = self.rx_cur;
            let desc_off = RX_RING_OFFSET + idx * 16;
            fence(Ordering::Acquire);
            let status_err = hal.dma_read32(desc_off + 12);
            let status = status_err & 0xFF;
            if (status & E1000_RXD_STAT_DD) == 0 {
                return None;
            }
            let errors = (status_err >> 8) & 0xFF;
            let pkt_len = (hal.dma_read32(desc_off + 8) & 0xFFFF) as usize;
            let eop = (status & E1000_RXD_STAT_EOP) != 0;

            let mut copied = None;
            if eop && errors == 0 && (14..=MAX_ETH_FRAME_BYTES).contains(&pkt_len) {
                let n = pkt_len.min(out.len());
                hal.dma_read_bytes(RX_BUFS_OFFSET + idx * PACKET_BUF_SIZE, &mut out[..n]);
                copied = Some(n);
            }

            // Re-arm descriptor and advance RDT to `idx` so hardware never sees `RDH == RDT`.
            let rx_buf_pa = self.dma_phys + (RX_BUFS_OFFSET + idx * PACKET_BUF_SIZE) as u64;
            hal.dma_write32(desc_off, rx_buf_pa as u32);
            hal.dma_write32(desc_off + 4, (rx_buf_pa >> 32) as u32);
            hal.dma_write32(desc_off + 8, 0);
            hal.dma_write32(desc_off + 12, 0);
            fence(Ordering::Release);
            hal.mmio_write32(E1000_RDT, idx as u32);
            self.rx_cur = (idx + 1) % RING_DESC_COUNT;

            if copied.is_some() {
                return copied;
            }
        }
        None
    }

    fn quiesce(&mut self, hal: &mut impl EthHal) {
        hal.mmio_write32(E1000_IMC, 0xFFFF_FFFF);
        hal.mmio_write32(E1000_RCTL, 0);
        hal.mmio_write32(E1000_TCTL, 0);
        let _ = hal.mmio_read32(E1000_ICR);
    }
}

// ============================================================================
// Realtek `RTL8168` / `RTL8111` (`r8169` C+ Mode) Register & Ring Engine
// ============================================================================

const RTL_IDR0: usize = 0x00;
const RTL_MAR0: usize = 0x08;
const RTL_MAR4: usize = 0x0C;
const RTL_TX_DESC_LO: usize = 0x20;
const RTL_TX_DESC_HI: usize = 0x24;
const RTL_CHIP_CMD: usize = 0x37;
const RTL_TX_POLL: usize = 0x38;
const RTL_INTR_MASK: usize = 0x3C;
const RTL_INTR_STATUS: usize = 0x3E;
const RTL_TX_CONFIG: usize = 0x40;
const RTL_RX_CONFIG: usize = 0x44;
const RTL_CFG_9346: usize = 0x50;
const RTL_PHY_STATUS: usize = 0x6C;
const RTL_RX_MAX_SIZE: usize = 0xDA;
const RTL_CP_CMD: usize = 0xE0;
const RTL_RX_DESC_LO: usize = 0xE4;
const RTL_RX_DESC_HI: usize = 0xE8;
const RTL_MAX_TX_SIZE: usize = 0xEC;

const RTL_CMD_TX_EN: u8 = 1 << 2;
const RTL_CMD_RX_EN: u8 = 1 << 3;
const RTL_CMD_RESET: u8 = 1 << 4;
const RTL_TX_POLL_NPQ: u8 = 1 << 6;

const RTL_PHY_LINK_STS: u8 = 1 << 1;
const RTL_PHY_1000MF: u8 = 1 << 4;
const RTL_PHY_100M: u8 = 1 << 3;

const RTL_INTR_RX_OK: u16 = 1 << 0;
const RTL_INTR_RX_ERR: u16 = 1 << 1;
const RTL_INTR_TX_OK: u16 = 1 << 2;
const RTL_INTR_TX_ERR: u16 = 1 << 3;
const RTL_INTR_RX_UNAVAIL: u16 = 1 << 4;
const RTL_INTR_LINK_CHG: u16 = 1 << 5;

const RTL_DESC_OWN: u32 = 1 << 31;
const RTL_DESC_EOR: u32 = 1 << 30;
const RTL_DESC_FS: u32 = 1 << 29;
const RTL_DESC_LS: u32 = 1 << 28;
const RTL_RX_RES_ERR: u32 = 1 << 21;

struct R8169Engine {
    dma_phys: u64,
    rx_cur: usize,
    tx_cur: usize,
    mac: [u8; 6],
    link_up: bool,
    speed_mbps: u32,
}

impl R8169Engine {
    fn decode_phy(phy: u8) -> (bool, u32) {
        if phy == 0xFF {
            return (false, 0);
        }
        let up = (phy & RTL_PHY_LINK_STS) != 0;
        let speed = if (phy & RTL_PHY_1000MF) != 0 {
            1000
        } else if (phy & RTL_PHY_100M) != 0 {
            100
        } else {
            10
        };
        (up, if up { speed } else { 0 })
    }

    fn init(dma_phys: u64, hal: &mut impl EthHal) -> Result<Self, EthError> {
        if hal.mmio_read32(RTL_TX_CONFIG) == 0xFFFF_FFFF {
            return Err(EthError::DeviceDisconnected);
        }

        // Mask interrupts and issue software reset (`CMD_RESET`).
        hal.mmio_write16(RTL_INTR_MASK, 0);
        hal.mmio_write8(RTL_CHIP_CMD, RTL_CMD_RESET);
        let mut reset_ok = false;
        for _ in 0..200 {
            let cmd = hal.mmio_read8(RTL_CHIP_CMD);
            if cmd != 0xFF && (cmd & RTL_CMD_RESET) == 0 {
                reset_ok = true;
                break;
            }
            hal.delay_us(100);
        }
        if !reset_ok {
            return Err(EthError::ResetTimeout);
        }

        let mut mac = [0u8; 6];
        for (i, slot) in mac.iter_mut().enumerate() {
            *slot = hal.mmio_read8(RTL_IDR0 + i);
        }
        if mac == [0; 6] || mac == [0xFF; 6] {
            mac = [0x52, 0x54, 0x00, 0x81, 0x68, 0x01];
        }

        // Initialize C+ RX & TX descriptor rings (`DESC_EOR` on slot 63).
        hal.dma_zero_range(0, MIN_DMA_WINDOW_BYTES);
        for idx in 0..RING_DESC_COUNT {
            let eor = if idx + 1 == RING_DESC_COUNT {
                RTL_DESC_EOR
            } else {
                0
            };
            let rx_desc_off = RX_RING_OFFSET + idx * 16;
            let rx_buf_pa = dma_phys + (RX_BUFS_OFFSET + idx * PACKET_BUF_SIZE) as u64;
            hal.dma_write32(rx_desc_off + 4, 0);
            hal.dma_write32(rx_desc_off + 8, rx_buf_pa as u32);
            hal.dma_write32(rx_desc_off + 12, (rx_buf_pa >> 32) as u32);
            hal.dma_write32(
                rx_desc_off,
                RTL_DESC_OWN | eor | (PACKET_BUF_SIZE as u32 & 0x3FFF),
            );

            let tx_desc_off = TX_RING_OFFSET + idx * 16;
            let tx_buf_pa = dma_phys + (TX_BUFS_OFFSET + idx * PACKET_BUF_SIZE) as u64;
            hal.dma_write32(tx_desc_off, eor);
            hal.dma_write32(tx_desc_off + 4, 0);
            hal.dma_write32(tx_desc_off + 8, tx_buf_pa as u32);
            hal.dma_write32(tx_desc_off + 12, (tx_buf_pa >> 32) as u32);
        }
        fence(Ordering::Release);

        // Unlock configuration registers (`9346CR = 0xC0`).
        hal.mmio_write8(RTL_CFG_9346, 0xC0);
        hal.mmio_write32(RTL_MAR0, 0xFFFF_FFFF);
        hal.mmio_write32(RTL_MAR4, 0xFFFF_FFFF);
        hal.mmio_write16(RTL_RX_MAX_SIZE, 0x0600);
        hal.mmio_write8(RTL_MAX_TX_SIZE, 0x3B);
        hal.mmio_write16(RTL_CP_CMD, 0x0008);

        let rx_ring_pa = dma_phys + RX_RING_OFFSET as u64;
        let tx_ring_pa = dma_phys + TX_RING_OFFSET as u64;
        hal.mmio_write32(RTL_RX_DESC_LO, rx_ring_pa as u32);
        hal.mmio_write32(RTL_RX_DESC_HI, (rx_ring_pa >> 32) as u32);
        hal.mmio_write32(RTL_TX_DESC_LO, tx_ring_pa as u32);
        hal.mmio_write32(RTL_TX_DESC_HI, (tx_ring_pa >> 32) as u32);

        // Enable RX/TX before programming `TxConfig`/`RxConfig` per Realtek sequence.
        hal.mmio_write8(RTL_CHIP_CMD, RTL_CMD_RX_EN | RTL_CMD_TX_EN);
        hal.mmio_write32(RTL_TX_CONFIG, (3u32 << 24) | (6u32 << 8));
        hal.mmio_write32(
            RTL_RX_CONFIG,
            (7u32 << 13) | (6u32 << 8) | (1 << 3) | (1 << 2) | (1 << 1),
        );
        hal.mmio_write8(RTL_CFG_9346, 0x00);

        hal.mmio_write16(RTL_INTR_STATUS, 0xFFFF);
        hal.mmio_write16(
            RTL_INTR_MASK,
            RTL_INTR_RX_OK
                | RTL_INTR_RX_ERR
                | RTL_INTR_TX_OK
                | RTL_INTR_TX_ERR
                | RTL_INTR_RX_UNAVAIL
                | RTL_INTR_LINK_CHG,
        );

        let (link_up, speed_mbps) = Self::decode_phy(hal.mmio_read8(RTL_PHY_STATUS));
        Ok(Self {
            dma_phys,
            rx_cur: 0,
            tx_cur: 0,
            mac,
            link_up,
            speed_mbps,
        })
    }

    fn poll_link_and_irq(&mut self, hal: &mut impl EthHal) -> bool {
        let isr = hal.mmio_read16(RTL_INTR_STATUS);
        if isr != 0 && isr != 0xFFFF {
            hal.mmio_write16(RTL_INTR_STATUS, isr);
        }
        let (up, speed) = Self::decode_phy(hal.mmio_read8(RTL_PHY_STATUS));
        let changed = up != self.link_up;
        self.link_up = up;
        self.speed_mbps = speed;
        changed
    }

    fn transmit(&mut self, hal: &mut impl EthHal, frame: &[u8]) -> Result<(), EthError> {
        if frame.len() < 14 || frame.len() > MAX_ETH_FRAME_BYTES {
            return Err(EthError::FrameSizeInvalid);
        }
        let idx = self.tx_cur;
        let desc_off = TX_RING_OFFSET + idx * 16;
        fence(Ordering::Acquire);
        let opts1 = hal.dma_read32(desc_off);
        if (opts1 & RTL_DESC_OWN) != 0 {
            return Err(EthError::TxRingFull);
        }

        let buf_off = TX_BUFS_OFFSET + idx * PACKET_BUF_SIZE;
        hal.dma_write_bytes(buf_off, frame);
        let wire_len = if frame.len() < MIN_ETH_FRAME_NO_FCS {
            hal.dma_zero_range(buf_off + frame.len(), MIN_ETH_FRAME_NO_FCS - frame.len());
            MIN_ETH_FRAME_NO_FCS
        } else {
            frame.len()
        };
        let tx_buf_pa = self.dma_phys + buf_off as u64;
        hal.dma_write32(desc_off + 4, 0);
        hal.dma_write32(desc_off + 8, tx_buf_pa as u32);
        hal.dma_write32(desc_off + 12, (tx_buf_pa >> 32) as u32);
        let eor = if idx + 1 == RING_DESC_COUNT {
            RTL_DESC_EOR
        } else {
            0
        };
        fence(Ordering::Release);
        hal.dma_write32(
            desc_off,
            RTL_DESC_OWN | eor | RTL_DESC_FS | RTL_DESC_LS | (wire_len as u32 & 0x3FFF),
        );
        fence(Ordering::Release);

        self.tx_cur = (idx + 1) % RING_DESC_COUNT;
        hal.mmio_write8(RTL_TX_POLL, RTL_TX_POLL_NPQ);
        Ok(())
    }

    fn poll_rx_one(&mut self, hal: &mut impl EthHal, out: &mut [u8]) -> Option<usize> {
        for _ in 0..RING_DESC_COUNT {
            let idx = self.rx_cur;
            let desc_off = RX_RING_OFFSET + idx * 16;
            fence(Ordering::Acquire);
            let opts1 = hal.dma_read32(desc_off);
            if (opts1 & RTL_DESC_OWN) != 0 {
                return None;
            }

            let full_frame = (opts1 & (RTL_DESC_FS | RTL_DESC_LS)) == (RTL_DESC_FS | RTL_DESC_LS);
            let has_err = (opts1 & RTL_RX_RES_ERR) != 0;
            let raw_len = (opts1 & 0x3FFF) as usize;
            // RTL8168 includes the 4-byte Ethernet FCS in `opts1[13:0]`.
            let pkt_len = raw_len.saturating_sub(4);

            let mut copied = None;
            if full_frame && !has_err && (14..=MAX_ETH_FRAME_BYTES).contains(&pkt_len) {
                let n = pkt_len.min(out.len());
                hal.dma_read_bytes(RX_BUFS_OFFSET + idx * PACKET_BUF_SIZE, &mut out[..n]);
                copied = Some(n);
            }

            let eor = if idx + 1 == RING_DESC_COUNT {
                RTL_DESC_EOR
            } else {
                0
            };
            let rx_buf_pa = self.dma_phys + (RX_BUFS_OFFSET + idx * PACKET_BUF_SIZE) as u64;
            hal.dma_write32(desc_off + 4, 0);
            hal.dma_write32(desc_off + 8, rx_buf_pa as u32);
            hal.dma_write32(desc_off + 12, (rx_buf_pa >> 32) as u32);
            fence(Ordering::Release);
            hal.dma_write32(
                desc_off,
                RTL_DESC_OWN | eor | (PACKET_BUF_SIZE as u32 & 0x3FFF),
            );
            self.rx_cur = (idx + 1) % RING_DESC_COUNT;

            if copied.is_some() {
                return copied;
            }
        }
        None
    }

    fn quiesce(&mut self, hal: &mut impl EthHal) {
        hal.mmio_write16(RTL_INTR_MASK, 0);
        hal.mmio_write8(RTL_CHIP_CMD, 0);
        hal.mmio_write16(RTL_INTR_STATUS, 0xFFFF);
    }
}

// ============================================================================
// Unified Public `PcieEthDriver` Facade
// ============================================================================

enum Backend {
    E1000e(E1000eEngine),
    R8169(R8169Engine),
}

/// Unified PCIe Gigabit Ethernet driver instance (`Intel e1000e` or `Realtek r8169`).
pub struct PcieEthDriver {
    chipset: EthChipset,
    backend: Backend,
}

impl PcieEthDriver {
    /// Reset, initialize DMA descriptor rings, and bring up `chipset` using `dma_phys_base`.
    pub fn init(
        chipset: EthChipset,
        dma_phys_base: u64,
        dma_len: usize,
        hal: &mut impl EthHal,
    ) -> Result<Self, EthError> {
        if dma_len < MIN_DMA_WINDOW_BYTES || (dma_phys_base & 0xFF) != 0 {
            return Err(EthError::DmaWindowInvalid);
        }
        let backend = match chipset {
            EthChipset::IntelE1000e => Backend::E1000e(E1000eEngine::init(dma_phys_base, hal)?),
            EthChipset::RealtekR8169 => Backend::R8169(R8169Engine::init(dma_phys_base, hal)?),
        };
        Ok(Self { chipset, backend })
    }

    /// Silicon driver family (`e1000e` or `r8169`).
    pub const fn chipset(&self) -> EthChipset {
        self.chipset
    }

    /// Factory or fallback 6-byte IEEE 802.3 MAC address.
    pub const fn mac(&self) -> [u8; 6] {
        match &self.backend {
            Backend::E1000e(e) => e.mac,
            Backend::R8169(r) => r.mac,
        }
    }

    /// Current physical link state (`true` when carrier is up).
    pub const fn link_up(&self) -> bool {
        match &self.backend {
            Backend::E1000e(e) => e.link_up,
            Backend::R8169(r) => r.link_up,
        }
    }

    /// Negotiated link speed in Mbps (`10`, `100`, `1000`, or `0` if down).
    pub const fn speed_mbps(&self) -> u32 {
        match &self.backend {
            Backend::E1000e(e) => e.speed_mbps,
            Backend::R8169(r) => r.speed_mbps,
        }
    }

    /// Acknowledge pending hardware interrupt causes and return `true` if link state changed.
    pub fn poll_link_and_irq(&mut self, hal: &mut impl EthHal) -> bool {
        match &mut self.backend {
            Backend::E1000e(e) => e.poll_link_and_irq(hal),
            Backend::R8169(r) => r.poll_link_and_irq(hal),
        }
    }

    /// Enqueue one L2 Ethernet frame (`14..=1522` bytes, without FCS) for DMA transmission.
    pub fn transmit(&mut self, hal: &mut impl EthHal, frame: &[u8]) -> Result<(), EthError> {
        match &mut self.backend {
            Backend::E1000e(e) => e.transmit(hal, frame),
            Backend::R8169(r) => r.transmit(hal, frame),
        }
    }

    /// Poll the RX descriptor ring for one completed Ethernet frame (FCS stripped).
    pub fn poll_rx_one(&mut self, hal: &mut impl EthHal, out: &mut [u8]) -> Option<usize> {
        match &mut self.backend {
            Backend::E1000e(e) => e.poll_rx_one(hal, out),
            Backend::R8169(r) => r.poll_rx_one(hal, out),
        }
    }

    /// Mask interrupts and stop DMA engines prior to PCIe hotplug unbind or shutdown.
    pub fn quiesce_hardware(&mut self, hal: &mut impl EthHal) {
        match &mut self.backend {
            Backend::E1000e(e) => e.quiesce(hal),
            Backend::R8169(r) => r.quiesce(hal),
        }
    }
}

#[cfg(test)]
mod tests {
    extern crate alloc;
    use super::*;
    use alloc::vec;
    use alloc::vec::Vec;

    struct MockEthHal {
        chipset: EthChipset,
        mmio: Vec<u8>,
        dma: Vec<u8>,
    }

    impl MockEthHal {
        fn new(chipset: EthChipset) -> Self {
            let mut mmio = vec![0u8; 0x8000];
            match chipset {
                EthChipset::IntelE1000e => {
                    // Pre-populate QEMU e1000e factory MAC 52:54:00:12:34:56 + Link Up 1000M
                    mmio[E1000_RAL0..E1000_RAL0 + 4].copy_from_slice(&[0x52, 0x54, 0x00, 0x12]);
                    mmio[E1000_RAH0..E1000_RAH0 + 4]
                        .copy_from_slice(&(0x8000_5634u32).to_le_bytes());
                    mmio[E1000_STATUS..E1000_STATUS + 4]
                        .copy_from_slice(&(E1000_STATUS_LU | (2 << 6)).to_le_bytes());
                }
                EthChipset::RealtekR8169 => {
                    mmio[RTL_IDR0..RTL_IDR0 + 6]
                        .copy_from_slice(&[0x00, 0xE0, 0x4C, 0x68, 0x00, 0x01]);
                    mmio[RTL_PHY_STATUS] = RTL_PHY_LINK_STS | RTL_PHY_1000MF;
                }
            }
            Self {
                chipset,
                mmio,
                dma: vec![0u8; MIN_DMA_WINDOW_BYTES],
            }
        }
    }

    impl EthHal for MockEthHal {
        fn mmio_read8(&self, offset: usize) -> u8 {
            self.mmio.get(offset).copied().unwrap_or(0)
        }
        fn mmio_read16(&self, offset: usize) -> u16 {
            u16::from_le_bytes([self.mmio_read8(offset), self.mmio_read8(offset + 1)])
        }
        fn mmio_read32(&self, offset: usize) -> u32 {
            u32::from_le_bytes([
                self.mmio_read8(offset),
                self.mmio_read8(offset + 1),
                self.mmio_read8(offset + 2),
                self.mmio_read8(offset + 3),
            ])
        }
        fn mmio_write8(&mut self, offset: usize, mut val: u8) {
            if self.chipset == EthChipset::RealtekR8169 && offset == RTL_CHIP_CMD {
                // Hardware self-clears `RTL_CMD_RESET` immediately.
                val &= !RTL_CMD_RESET;
            }
            if let Some(slot) = self.mmio.get_mut(offset) {
                *slot = val;
            }
        }
        fn mmio_write16(&mut self, offset: usize, val: u16) {
            let b = val.to_le_bytes();
            self.mmio_write8(offset, b[0]);
            self.mmio_write8(offset + 1, b[1]);
        }
        fn mmio_write32(&mut self, offset: usize, mut val: u32) {
            if self.chipset == EthChipset::IntelE1000e && offset == E1000_CTRL {
                // Hardware self-clears `E1000_CTRL_RST`.
                val &= !E1000_CTRL_RST;
            }
            let b = val.to_le_bytes();
            for i in 0..4 {
                if let Some(slot) = self.mmio.get_mut(offset + i) {
                    *slot = b[i];
                }
            }
        }
        fn dma_read32(&self, offset: usize) -> u32 {
            u32::from_le_bytes([
                self.dma[offset],
                self.dma[offset + 1],
                self.dma[offset + 2],
                self.dma[offset + 3],
            ])
        }
        fn dma_write32(&mut self, offset: usize, val: u32) {
            self.dma[offset..offset + 4].copy_from_slice(&val.to_le_bytes());
        }
        fn dma_read_bytes(&self, offset: usize, dst: &mut [u8]) {
            dst.copy_from_slice(&self.dma[offset..offset + dst.len()]);
        }
        fn dma_write_bytes(&mut self, offset: usize, src: &[u8]) {
            self.dma[offset..offset + src.len()].copy_from_slice(src);
        }
        fn dma_zero_range(&mut self, offset: usize, len: usize) {
            self.dma[offset..offset + len].fill(0);
        }
        fn delay_us(&mut self, _us: u32) {}
    }

    #[test]
    fn pci_id_classification_covers_intel_and_realtek() {
        assert_eq!(
            classify_pci_nic(0x8086, 0x10D3),
            Some(EthChipset::IntelE1000e)
        );
        assert_eq!(
            classify_pci_nic(0x8086, 0x15B7),
            Some(EthChipset::IntelE1000e)
        );
        assert_eq!(
            classify_pci_nic(0x10EC, 0x8168),
            Some(EthChipset::RealtekR8169)
        );
        assert_eq!(classify_pci_nic(0x1AF4, 0x1000), None);
    }

    #[test]
    fn e1000e_init_tx_padding_and_rx_wraparound() {
        let mut hal = MockEthHal::new(EthChipset::IntelE1000e);
        let Ok(mut drv) = PcieEthDriver::init(
            EthChipset::IntelE1000e,
            0x0500_0000,
            MIN_DMA_WINDOW_BYTES,
            &mut hal,
        ) else {
            return;
        };
        assert_eq!(drv.mac(), [0x52, 0x54, 0x00, 0x12, 0x34, 0x56]);
        assert!(drv.link_up());
        assert_eq!(drv.speed_mbps(), 1000);
        assert_eq!(hal.mmio_read32(E1000_RDT), 63);

        // Transmit a 42-byte ARP frame -> padded to 60 bytes, `TDT` advances to 1.
        let arp = [0xAAu8; 42];
        assert_eq!(drv.transmit(&mut hal, &arp), Ok(()));
        assert_eq!(hal.mmio_read32(E1000_TDT), 1);
        assert_eq!(hal.dma_read32(TX_RING_OFFSET + 8) & 0xFFFF, 60);

        // Simulate 66 RX completions to exercise full 64-slot ring wraparound.
        let mut rx_buf = [0u8; 128];
        for seq in 0..66usize {
            let slot = seq % RING_DESC_COUNT;
            let mut pkt = [0x11u8; 64];
            pkt[14] = seq as u8;
            hal.dma_write_bytes(RX_BUFS_OFFSET + slot * PACKET_BUF_SIZE, &pkt);
            hal.dma_write32(RX_RING_OFFSET + slot * 16 + 8, 64);
            hal.dma_write32(
                RX_RING_OFFSET + slot * 16 + 12,
                E1000_RXD_STAT_DD | E1000_RXD_STAT_EOP,
            );

            assert_eq!(drv.poll_rx_one(&mut hal, &mut rx_buf), Some(64));
            assert_eq!(rx_buf[14], seq as u8);
            assert_eq!(hal.mmio_read32(E1000_RDT), slot as u32);
        }
    }

    #[test]
    fn r8169_init_tx_doorbell_and_rx_fcs_strip_wraparound() {
        let mut hal = MockEthHal::new(EthChipset::RealtekR8169);
        let Ok(mut drv) = PcieEthDriver::init(
            EthChipset::RealtekR8169,
            0x0500_0000,
            MIN_DMA_WINDOW_BYTES,
            &mut hal,
        ) else {
            return;
        };
        assert_eq!(drv.mac(), [0x00, 0xE0, 0x4C, 0x68, 0x00, 0x01]);
        assert!(drv.link_up());
        assert_eq!(drv.speed_mbps(), 1000);
        // Verify slot 63 has `DESC_EOR` armed.
        assert_ne!(hal.dma_read32(RX_RING_OFFSET + 63 * 16) & RTL_DESC_EOR, 0);

        let frame = [0x55u8; 64];
        assert_eq!(drv.transmit(&mut hal, &frame), Ok(()));
        assert_eq!(hal.mmio_read8(RTL_TX_POLL), RTL_TX_POLL_NPQ);
        assert_ne!(hal.dma_read32(TX_RING_OFFSET) & RTL_DESC_OWN, 0);

        // Simulate 65 RX completions (60-byte L2 frame + 4-byte FCS = 64 raw bytes).
        let mut out = [0u8; 128];
        for seq in 0..65usize {
            let slot = seq % RING_DESC_COUNT;
            let mut raw_pkt = [0x22u8; 64];
            raw_pkt[14] = seq as u8;
            hal.dma_write_bytes(RX_BUFS_OFFSET + slot * PACKET_BUF_SIZE, &raw_pkt);
            let eor = if slot + 1 == RING_DESC_COUNT {
                RTL_DESC_EOR
            } else {
                0
            };
            hal.dma_write32(
                RX_RING_OFFSET + slot * 16,
                eor | RTL_DESC_FS | RTL_DESC_LS | 64,
            );
            assert_eq!(drv.poll_rx_one(&mut hal, &mut out), Some(60));
            assert_eq!(out[14], seq as u8);
        }
        // After wrapping past slot 63, slot 63 must still carry `RTL_DESC_EOR | RTL_DESC_OWN`.
        let slot63 = hal.dma_read32(RX_RING_OFFSET + 63 * 16);
        assert_eq!(
            slot63 & (RTL_DESC_OWN | RTL_DESC_EOR),
            RTL_DESC_OWN | RTL_DESC_EOR
        );
    }
}
