//! Zero-heap Ring-3 PCIe Gigabit Ethernet DriverHost (`/drivers/driver-host-eth.elf`).
//!
//! Responsibilities:
//! - Owns one isolated PCIe Gigabit Ethernet controller (`Intel e1000e/I219` or
//!   `Realtek r8169/RTL8168/RTL8111`), its capability-minted MMIO BAR, its
//!   `4 MiB` `ETH_DMA_OFFSET` `DmaPool`, and its `DeviceLease` under Intel VT-d / AMD-Vi IOMMU.
//! - Runs with zero heap allocations (`ScudoHeap` intentionally left uninitialised
//!   so any accidental heap request fails closed) and zero `unsafe` blocks via
//!   [`libcanvas::resource::MappedWindow`] and [`huesos_eth::PcieEthDriver`].
//! - Bridges L2 Ethernet frames (`UPLINK_OP_STATE` + `UPLINK_OP_ETH_FRAME`) over
//!   the `"uplink:eth0"` IPC channel to `/services/net.elf` (`iface_id::ETH0`).

#![no_std]
#![no_main]

use core::panic::PanicInfo;

use huesos_abi::pci_manager::DEVICE_LEASE_ETH_RO_LABEL;
use huesos_abi::vmar_flags;
use huesos_abi::PORT_PACKET_DEVICE_GONE;
use huesos_eth::{
    classify_pci_nic, EthHal, PcieEthDriver, MAX_ETH_FRAME_BYTES, MIN_DMA_WINDOW_BYTES,
};
use libcanvas::port::Port;
use libcanvas::resource::MappedWindow;
use libcanvas::{println, wait_any, Channel, ErrorCode, Handle, Signals, Vmo, WaitItem};

#[global_allocator]
static ZERO_HEAP: libcanvas::heap::ScudoHeap = libcanvas::heap::ScudoHeap::new();

const DMA_MAP_VA: u64 = 0x0000_7500_0000_0000;
const MMIO_BAR_VA: u64 = 0x0000_7510_0000_0000;

const UPLINK_OP_STATE: u8 = 0x01;
const UPLINK_OP_ETH_FRAME: u8 = 0x02;
const GONE_PORT_KEY: u64 = 0xE710_DEAD;

fn parse_hex_u64(s: &str) -> Option<u64> {
    let trimmed = s
        .strip_prefix("0x")
        .or_else(|| s.strip_prefix("0X"))
        .unwrap_or(s);
    u64::from_str_radix(trimmed, 16).ok()
}

struct MappedEthHal {
    mmio: MappedWindow,
    dma: MappedWindow,
}

impl EthHal for MappedEthHal {
    fn mmio_read8(&self, offset: usize) -> u8 {
        self.mmio.read_u8(offset)
    }

    fn mmio_read16(&self, offset: usize) -> u16 {
        self.mmio.read_u16(offset)
    }

    fn mmio_read32(&self, offset: usize) -> u32 {
        self.mmio.read_u32(offset)
    }

    fn mmio_write8(&mut self, offset: usize, val: u8) {
        let _ = self.mmio.write_u8(offset, val);
    }

    fn mmio_write16(&mut self, offset: usize, val: u16) {
        let _ = self.mmio.write_u16(offset, val);
    }

    fn mmio_write32(&mut self, offset: usize, val: u32) {
        let _ = self.mmio.write_u32(offset, val);
    }

    fn dma_read32(&self, offset: usize) -> u32 {
        self.dma.read_u32(offset)
    }

    fn dma_write32(&mut self, offset: usize, val: u32) {
        let _ = self.dma.write_u32(offset, val);
    }

    fn dma_read_bytes(&self, offset: usize, dst: &mut [u8]) {
        let _ = self.dma.copy_to_slice(offset, dst);
    }

    fn dma_write_bytes(&mut self, offset: usize, src: &[u8]) {
        let _ = self.dma.copy_from_slice(offset, src);
    }

    fn dma_zero_range(&mut self, offset: usize, len: usize) {
        let _ = self.dma.zero_range(offset, len);
    }

    fn delay_us(&mut self, us: u32) {
        if us >= 1_000 {
            libcanvas::system::sleep_ms(u64::from(us.div_ceil(1_000)));
        } else {
            for _ in 0..(us.saturating_mul(64)) {
                core::hint::spin_loop();
            }
        }
    }
}

fn send_uplink_state(ch: &Channel, present: bool, link_up: bool, mac: [u8; 6], start_dhcp: bool) {
    let mut msg = [0u8; 19];
    msg[0] = UPLINK_OP_STATE;
    msg[1] = u8::from(present);
    msg[2] = u8::from(link_up);
    msg[3..9].copy_from_slice(&mac);
    msg[9] = u8::from(start_dhcp);
    let _ = ch.write(&msg);
}

#[unsafe(no_mangle)]
pub extern "C" fn _start() -> ! {
    let bootstrap = libcanvas::channel::bootstrap();
    let _ = bootstrap.write(b"driver-host:eth:starting");

    let mut dma_res: Option<(Handle, u64, u64)> = None;
    let mut mmio_res: Option<(Handle, u64)> = None;
    let mut pci_vd: Option<(u16, u16, u64)> = None;
    let mut retained_lease: Option<Handle> = None;
    let mut uplink_ch: Option<Channel> = None;

    let mut label_buf = [0u8; 128];
    for _ in 0..256 {
        match bootstrap.read_optional_handle_timeout(&mut label_buf, 100) {
            Ok((n, handle_opt)) => {
                if &label_buf[..n] == DEVICE_LEASE_ETH_RO_LABEL {
                    retained_lease = handle_opt;
                    continue;
                }
                let msg = core::str::from_utf8(&label_buf[..n]).unwrap_or("");
                if msg == "resource:transfer-complete" {
                    break;
                }
                if msg == "uplink:net" {
                    if let Some(h) = handle_opt {
                        uplink_ch = Some(Channel::from_handle(h));
                    }
                } else if let Some(rest) = msg.strip_prefix("resource:driver-host-eth:") {
                    let mut parts = rest.split(':');
                    let kind = parts.next().unwrap_or("");
                    let base = parts.next().and_then(parse_hex_u64).unwrap_or(0);
                    let len = parts.next().and_then(parse_hex_u64).unwrap_or(0);
                    if let Some(h) = handle_opt {
                        if kind == "dma" && dma_res.is_none() {
                            dma_res = Some((h, base, len));
                        } else if kind == "mmio" && len >= 0x1000 && mmio_res.is_none() {
                            mmio_res = Some((h, len));
                        } else if kind == "pciid" && pci_vd.is_none() {
                            let vmo = Vmo::from_handle(h);
                            let mut raw = [0u8; 16];
                            if vmo.read(0, &mut raw) == Ok(16) {
                                let vd = u64::from_le_bytes([
                                    raw[0], raw[1], raw[2], raw[3], raw[4], raw[5], raw[6], raw[7],
                                ]);
                                let bdf = u64::from_le_bytes([
                                    raw[8], raw[9], raw[10], raw[11], raw[12], raw[13], raw[14],
                                    raw[15],
                                ]);
                                pci_vd = Some((((vd >> 16) as u16), (vd as u16), bdf));
                            } else {
                                pci_vd = Some((((base >> 16) as u16), (base as u16), len));
                            }
                        }
                    }
                }
            }
            Err(ErrorCode::ShouldWait) | Err(ErrorCode::TimedOut) => {}
            Err(_) => break,
        }
    }

    let map_flags = vmar_flags::READ | vmar_flags::WRITE | vmar_flags::USER | vmar_flags::SPECIFIC;

    let mapped_dma = dma_res.and_then(|(h, pa, len)| {
        let map_len = len.min(4 * 1024 * 1024) & !0xFFF;
        if (map_len as usize) < MIN_DMA_WINDOW_BYTES {
            return None;
        }
        MappedWindow::map(h, 0, DMA_MAP_VA, map_len, map_flags)
            .ok()
            .map(|w| (w, pa))
    });

    let mapped_mmio = mmio_res.and_then(|(h, len)| {
        let map_len = (len + 0xFFF) & !0xFFF;
        MappedWindow::map(h, 0, MMIO_BAR_VA, map_len, map_flags).ok()
    });

    let gone_port = Port::create().ok();
    if let (Some(lease), Some(port)) = (retained_lease.as_ref(), gone_port.as_ref()) {
        let _ = libcanvas::device_lease::bind_gone_port(lease, port, GONE_PORT_KEY);
    }

    let mut active_nic: Option<(PcieEthDriver, MappedEthHal, u16, u16, u64)> = None;
    if let (Some((dma_win, dma_pa)), Some(mmio_win), Some((vendor_id, device_id, bdf))) =
        (mapped_dma, mapped_mmio, pci_vd)
    {
        if let Some(chipset) = classify_pci_nic(vendor_id, device_id) {
            let dma_len = dma_win.len();
            let mut hal = MappedEthHal {
                mmio: mmio_win,
                dma: dma_win,
            };
            match PcieEthDriver::init(chipset, dma_pa, dma_len, &mut hal) {
                Ok(drv) => {
                    let mac = drv.mac();
                    println!(
                        "[driver-host:eth] {} ({:04x}:{:04x}) bdf={:#06x} online: mac={:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x} link={} ({} Mbps) lease={}",
                        drv.chipset().as_str(),
                        vendor_id,
                        device_id,
                        bdf,
                        mac[0],
                        mac[1],
                        mac[2],
                        mac[3],
                        mac[4],
                        mac[5],
                        if drv.link_up() { "up" } else { "down" },
                        drv.speed_mbps(),
                        retained_lease.is_some()
                    );
                    active_nic = Some((drv, hal, vendor_id, device_id, bdf));
                }
                Err(err) => {
                    println!(
                        "[driver-host:eth] {} ({:04x}:{:04x}) bdf={:#06x} init failed: {:?}",
                        chipset.as_str(),
                        vendor_id,
                        device_id,
                        bdf,
                        err
                    );
                }
            }
        } else {
            println!(
                "[driver-host:eth] unsupported PCIe Ethernet {:04x}:{:04x} at bdf={:#06x}",
                vendor_id, device_id, bdf
            );
        }
    }

    let mut announced_to_uplink = false;
    if let Some((drv, _, _, _, _)) = active_nic.as_ref() {
        let _ = bootstrap.write(b"driver-host:eth:ready");
        if let Some(ch) = uplink_ch.as_ref() {
            send_uplink_state(ch, true, drv.link_up(), drv.mac(), drv.link_up());
            announced_to_uplink = true;
        }
    } else {
        println!("[driver-host:eth] started without supported PCIe Gigabit Ethernet controller");
        let _ = bootstrap.write(b"driver-host:eth:degraded");
    }

    let mut frame_buf = [0u8; 1 + MAX_ETH_FRAME_BYTES + 16];
    let mut tick_counter = 0u32;

    loop {
        // 1. Check `DeviceLease` revocation / PCIe hotplug surprise-removal first.
        if let Some(port) = gone_port.as_ref() {
            if let Ok(pkt) = port.read() {
                if pkt.packet_type == PORT_PACKET_DEVICE_GONE {
                    if let Some((mut drv, mut hal, _, _, bdf)) = active_nic.take() {
                        drv.quiesce_hardware(&mut hal);
                        let _ = hal.mmio.unmap();
                        let _ = hal.dma.unmap();
                        println!(
                            "[driver-host:eth] DeviceLease revoked at bdf={:#06x}; unmapped MMIO+DMA cleanly",
                            bdf
                        );
                    }
                    if let Some(ch) = uplink_ch.as_ref() {
                        send_uplink_state(ch, false, false, [0; 6], false);
                    }
                    libcanvas::process::exit(0);
                }
            }
        }

        // 2. Poll bootstrap for late `"uplink:net"` bridge attachment from DriverManager.
        for _ in 0..4 {
            let mut bmsg = [0u8; 64];
            match bootstrap.read_optional_handle(&mut bmsg) {
                Ok((n, Some(h))) if &bmsg[..n] == b"uplink:net" => {
                    uplink_ch = Some(Channel::from_handle(h));
                    announced_to_uplink = false;
                }
                Ok(_) => {}
                Err(_) => break,
            }
        }

        let mut had_traffic = false;
        if let Some((drv, hal, _, _, _)) = active_nic.as_mut() {
            if !announced_to_uplink {
                if let Some(ch) = uplink_ch.as_ref() {
                    send_uplink_state(ch, true, drv.link_up(), drv.mac(), drv.link_up());
                    announced_to_uplink = true;
                }
            }

            tick_counter = tick_counter.wrapping_add(1);
            if (tick_counter & 0x0F) == 0 && drv.poll_link_and_irq(hal) {
                if let Some(ch) = uplink_ch.as_ref() {
                    send_uplink_state(ch, true, drv.link_up(), drv.mac(), drv.link_up());
                }
            }

            // 3. Drain outbound L2 frames from `net-service` -> NIC TX DMA ring.
            if let Some(ch) = uplink_ch.as_ref() {
                let mut drop_uplink = false;
                for _ in 0..32 {
                    match ch.read_into(&mut frame_buf) {
                        Ok(n) if n > 15 && frame_buf[0] == UPLINK_OP_ETH_FRAME => {
                            let _ = drv.transmit(hal, &frame_buf[1..n]);
                            had_traffic = true;
                        }
                        Ok(_) => {}
                        Err(ErrorCode::ShouldWait) | Err(ErrorCode::TimedOut) => break,
                        Err(_) => {
                            drop_uplink = true;
                            break;
                        }
                    }
                }
                if drop_uplink {
                    uplink_ch = None;
                    announced_to_uplink = false;
                }
            }

            // 4. Drain inbound NIC RX DMA completions -> `net-service`.
            frame_buf[0] = UPLINK_OP_ETH_FRAME;
            for _ in 0..32 {
                let rx_dst = &mut frame_buf[1..1 + MAX_ETH_FRAME_BYTES];
                let Some(pkt_len) = drv.poll_rx_one(hal, rx_dst) else {
                    break;
                };
                had_traffic = true;
                if let Some(ch) = uplink_ch.as_ref() {
                    let _ = ch.write(&frame_buf[..1 + pkt_len]);
                }
            }
        }

        // 5. Bounded wait (1 tick when NIC link is active so RX polling stays sub-2ms).
        let awaited = Signals::READABLE | Signals::PEER_CLOSED;
        let mut items = [WaitItem::new(bootstrap.handle().raw(), awaited, 0); 2];
        let mut count = 1usize;
        if let Some(ch) = uplink_ch.as_ref() {
            items[count] = WaitItem::new(ch.handle().raw(), awaited, 1);
            count += 1;
        }
        let wait_ticks = if had_traffic {
            1
        } else if active_nic.as_ref().is_some_and(|(d, ..)| d.link_up()) {
            5
        } else {
            20
        };
        if let Err(err) = wait_any(&items[..count], wait_ticks) {
            if err != ErrorCode::TimedOut {
                libcanvas::system::sleep_ms(5);
            }
        }
    }
}

#[panic_handler]
fn panic(_info: &PanicInfo<'_>) -> ! {
    libcanvas::debug::write_str("[driver-host:eth] PANIC\n");
    libcanvas::process::exit(-97);
}
