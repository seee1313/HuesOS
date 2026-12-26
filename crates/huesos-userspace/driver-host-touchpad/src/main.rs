//! `/drivers/driver-host-touchpad.elf` — userspace I2C-HID touchpad driver.
//!
//! Two transports, one protocol stack:
//!
//! * **Platform / real hardware** — init discovers the DesignWare
//!   (`AMDI0010`/`80860F41`) controller and the `PNP0C50` HID device in the
//!   ACPI tables, mints a narrow `Mmio` window plus the optional `Irq`, and
//!   passes the 7-bit slave address over bootstrap. This driver maps the
//!   window with [`MappedWindow`], programs the controller
//!   ([`designware::DesignWareI2c`]), compiles the device's own HID report
//!   descriptor, switches it to Windows Precision Touchpad mode when
//!   available, and streams decoded frames through [`TouchPipeline`]
//!   (`huesos-touch`) into `[b'm', buttons, dx, dy, wheel]` packets. When
//!   ACPI exposes an `Interrupt` (`0x89`) descriptor for the device, init
//!   mints it under the lease and the driver binds the GSI to a Port: the
//!   idle loop sleeps in `wait_any` and only touches the bus after the
//!   kernel delivers an interrupt (with a 100 ms lost-IRQ safety poll).
//! * **Simulation** — with `i2c_sim=1` init grants the two loopback `IoPort`s
//!   of the synthetic controller; the same [`I2cHidClient`] speaks the same
//!   register protocol against the kernel model, so QEMU exercises the
//!   exact bring-up sequence.
//!
//! No heap, no floating point, no address constants: the controller window,
//! IRQ and slave address all arrive as capabilities/config, and the HID
//! layout comes from the device itself.

#![no_std]
#![no_main]

mod designware;

use core::panic::PanicInfo;
use designware::DesignWareI2c;
use huesos_abi::vmar_flags;
use huesos_i2c_hid::client::I2cHidClient;
use huesos_i2c_hid::descriptor::{CompiledReportMap, FieldKind};
use huesos_i2c_hid::report::TouchContact;
use huesos_i2c_hid::{I2cBus, I2cError};
use huesos_touch::{TouchConfig, TouchPipeline};
use libcanvas::channel::bootstrap;
use libcanvas::port::Port;
use libcanvas::resource::{IoPort, MappedWindow};
use libcanvas::{println, Channel, ErrorCode, Handle, Interrupt, Signals, WaitItem};

const READY_MESSAGE: &[u8] = b"driver-host:touchpad:ready";
/// Must match `I2cHidClient::MAX_REPORT_DESCRIPTOR`.
const REPORT_DESCRIPTOR_MAX: usize = 512;
const RESOURCE_LABEL_PREFIX: &[u8] = b"resource:";
const TOUCHPAD_LABEL_PREFIX: &[u8] = b"resource:driver-host-touchpad:";
const PLATFORM_ADDR_PREFIX: &[u8] = b"touchpad:platform:addr=0x";
const MOUSE_SUBMIT_LABEL: &[u8] = b"mouse:submit";
const LEASE_LABEL: &[u8] = b"driver-host-touchpad:lease";
/// Port key for the platform IRQ notification.
const IRQ_KEY: u64 = 0x70_0C_1;
/// `wait_any` timeout while idle, in 100 Hz scheduler ticks (100 ms). A
/// timeout is not an error: it is the lost-interrupt safety poll.
const IRQ_WAIT_TICKS: u64 = 10;

/// Virtual address the controller window is mapped at in this process.
const MMIO_MAP_VA: u64 = 0x0000_7710_0000_0000;

/// Simulated I2C controller ports (kept in sync with
/// `huesos_syscalls::i2c_sim`).
const I2C_SIM_INDEX_PORT: u16 = 0x6a;
const I2C_SIM_DATA_PORT: u16 = 0x6b;

const REG_STATUS: u8 = 0x00;
const REG_ADDR: u8 = 0x01;
const REG_REG_LO: u8 = 0x02;
const REG_REG_HI: u8 = 0x03;
const REG_LEN: u8 = 0x04;
const REG_CMD: u8 = 0x05;
const REG_FIFO_BASE: u8 = 0x06;

const CMD_WRITE_REG: u8 = 1;
const CMD_READ_REG: u8 = 2;

const STATUS_ACK: u8 = 0x02;
const STATUS_ERR: u8 = 0x04;

/// Register-level I2C access over the simulated controller ports.
struct SimI2cBus<'p> {
    index: &'p IoPort,
    data: &'p IoPort,
}

impl SimI2cBus<'_> {
    fn select(&self, reg: u8) {
        let _ = self.index.write_u8(I2C_SIM_INDEX_PORT, reg);
    }

    fn read_reg(&self, reg: u8) -> u8 {
        self.select(reg);
        self.data.read_u8(I2C_SIM_DATA_PORT).unwrap_or(0xff)
    }

    fn write_reg_raw(&self, reg: u8, value: u8) {
        self.select(reg);
        let _ = self.data.write_u8(I2C_SIM_DATA_PORT, value);
    }

    fn transfer(&self, addr: u8, reg: u16, buf: &mut [u8], write: bool) -> Result<(), I2cError> {
        if buf.is_empty() || buf.len() > 32 {
            return Err(I2cError::Malformed);
        }
        self.write_reg_raw(REG_ADDR, addr);
        self.write_reg_raw(REG_REG_LO, (reg & 0xff) as u8);
        self.write_reg_raw(REG_REG_HI, (reg >> 8) as u8);
        self.write_reg_raw(REG_LEN, buf.len() as u8);
        for (offset, byte) in buf.iter().enumerate() {
            if write {
                self.write_reg_raw(REG_FIFO_BASE + offset as u8, *byte);
            }
        }
        self.write_reg_raw(REG_CMD, if write { CMD_WRITE_REG } else { CMD_READ_REG });
        let status = self.read_reg(REG_STATUS);
        if status & STATUS_ERR != 0 {
            return Err(I2cError::Bus);
        }
        if status & STATUS_ACK == 0 {
            return Err(I2cError::Bus);
        }
        if !write {
            for (offset, byte) in buf.iter_mut().enumerate() {
                *byte = self.read_reg(REG_FIFO_BASE + offset as u8);
            }
        }
        Ok(())
    }
}

impl I2cBus for SimI2cBus<'_> {
    fn write_read(&mut self, addr: u8, reg: u16, buf: &mut [u8]) -> Result<(), I2cError> {
        self.transfer(addr, reg, buf, false)
    }

    fn write_reg(&mut self, addr: u8, reg: u16, data: &[u8]) -> Result<(), I2cError> {
        let mut buf = [0u8; 32];
        if data.len() > buf.len() {
            return Err(I2cError::Malformed);
        }
        buf[..data.len()].copy_from_slice(data);
        let len = data.len();
        self.transfer(addr, reg, &mut buf[..len], true)
    }
}

/// Capabilities collected from the bootstrap channel.
struct Grants {
    mmio: Option<(Handle, u64, u64)>,
    irq: Option<(Handle, u32)>,
    lease: Option<Handle>,
    mouse: Option<Channel>,
    ports: [Option<IoPort>; 2],
    port_count: usize,
    platform_addr: Option<u8>,
}

impl Grants {
    const fn new() -> Self {
        Self {
            mmio: None,
            irq: None,
            lease: None,
            mouse: None,
            ports: [None, None],
            port_count: 0,
            platform_addr: None,
        }
    }
}

fn parse_hex(s: &str) -> Option<u64> {
    let s = s
        .strip_prefix("0x")
        .or_else(|| s.strip_prefix("0X"))
        .unwrap_or(s);
    u64::from_str_radix(s, 16).ok()
}

fn drain_bootstrap(bootstrap: &Channel) -> Grants {
    let mut grants = Grants::new();
    let mut label = [0u8; 160];
    let mut idle = 0u32;
    while idle < 20 {
        match bootstrap.read_optional_handle_timeout(&mut label, 20) {
            Ok((n, handle)) => {
                idle = 0;
                let bytes = &label[..n];
                if let Some(handle) = handle {
                    if bytes == MOUSE_SUBMIT_LABEL {
                        grants.mouse = Some(Channel::from_handle(handle));
                    } else if bytes == LEASE_LABEL {
                        grants.lease = Some(handle);
                    } else if let Some(rest) = bytes
                        .strip_prefix(TOUCHPAD_LABEL_PREFIX)
                        .and_then(|rest| core::str::from_utf8(rest).ok())
                    {
                        let mut parts = rest.split(':');
                        let kind = parts.next().unwrap_or("");
                        let base = parts.next().and_then(parse_hex).unwrap_or(0);
                        let len = parts.next().and_then(parse_hex).unwrap_or(0);
                        if kind == "mmio" {
                            grants.mmio = Some((handle, base, len));
                        } else if kind == "irq" {
                            grants.irq = Some((handle, base as u32));
                        } else {
                            drop(handle);
                        }
                    } else if bytes.starts_with(RESOURCE_LABEL_PREFIX) {
                        // Simulation path: two IoPort grants, in order.
                        if grants.port_count < 2 {
                            grants.ports[grants.port_count] = Some(IoPort::from_handle(handle));
                            grants.port_count += 1;
                        } else {
                            drop(handle);
                        }
                    } else {
                        drop(handle);
                    }
                } else if let Some(rest) = bytes.strip_prefix(PLATFORM_ADDR_PREFIX) {
                    if let Ok(text) = core::str::from_utf8(rest) {
                        grants.platform_addr = parse_hex(text.trim()).map(|v| v as u8);
                    }
                }
            }
            Err(ErrorCode::ShouldWait) | Err(ErrorCode::TimedOut) => {
                idle += 1;
                if grants.mmio.is_some() || grants.port_count == 2 {
                    // Resources arrived; one more idle poll is enough to
                    // catch the address message that follows them.
                    if idle >= 2 {
                        break;
                    }
                }
            }
            Err(ErrorCode::PeerClosed) => break,
            Err(_) => break,
        }
    }
    grants
}

#[unsafe(no_mangle)]
pub extern "C" fn _start() -> ! {
    println!("[driver-host:touchpad] started");
    let bootstrap = bootstrap();
    let _ = bootstrap.write(b"driver-host:touchpad:starting");

    let mut grants = drain_bootstrap(&bootstrap);

    // Take the window out first: running the platform path moves all grants,
    // and moving a struct field then the whole struct is rejected.
    let mmio_grant = grants.mmio.take();
    if let Some((mmio_handle, base, len)) = mmio_grant {
        run_platform(bootstrap, mmio_handle, base, len, grants);
    }

    if grants.port_count == 2 {
        run_sim(bootstrap, grants);
    }

    println!("[driver-host:touchpad] no usable grants (need Mmio or two IoPorts)");
    let _ = bootstrap.write(b"driver-host:touchpad:missing-caps");
    libcanvas::process::exit(-1);
}

fn run_sim(bootstrap: Channel, mut grants: Grants) -> ! {
    let (Some(index_port), Some(data_port)) = (grants.ports[0].take(), grants.ports[1].take())
    else {
        libcanvas::process::exit(-1);
    };
    let mut bus = SimI2cBus {
        index: &index_port,
        data: &data_port,
    };
    let addr = grants
        .platform_addr
        .unwrap_or(huesos_i2c_hid::model::DEFAULT_TOUCHPAD_ADDR);
    let mut client = I2cHidClient::new(&mut bus, addr);
    let descriptor = match client.bring_up() {
        Ok(descriptor) => descriptor,
        Err(e) => {
            println!(
                "[driver-host:touchpad] I2C-HID bring-up failed: {}",
                e.as_str()
            );
            let _ = bootstrap.write(b"driver-host:touchpad:error");
            libcanvas::process::exit(-1);
        }
    };
    println!(
        "[driver-host:touchpad] I2C-HID descriptor OK vendor={:#06x} product={:#06x}",
        descriptor.vendor_id, descriptor.product_id
    );
    let _ = bootstrap.write(READY_MESSAGE);

    match client.read_touch_contact() {
        Ok(Some(contact)) => {
            log_contact(&contact);
            let _ = bootstrap.write(b"driver-host:touchpad:contact-ok");
        }
        Ok(None) => {
            println!("[driver-host:touchpad] no contact pending (pad idle)");
            let _ = bootstrap.write(b"driver-host:touchpad:idle");
        }
        Err(e) => {
            println!("[driver-host:touchpad] input report failed: {}", e.as_str());
            let _ = bootstrap.write(b"driver-host:touchpad:error");
            libcanvas::process::exit(-1);
        }
    }
    println!("[driver-host:touchpad] I2C-HID touchpad report OK");

    // Keep the simulation alive so init's bootstrap contract is unchanged.
    let items = [WaitItem::new(
        bootstrap.handle().raw(),
        Signals::READABLE | Signals::PEER_CLOSED,
        0,
    )];
    loop {
        match libcanvas::wait_any(&items, 1000) {
            Ok(_) => {}
            Err(ErrorCode::TimedOut) | Err(ErrorCode::ShouldWait) => {}
            Err(_) => libcanvas::process::yield_now(),
        }
        if let Ok(Some(contact)) = client.read_touch_contact() {
            log_contact(&contact);
        }
    }
}

fn log_contact(contact: &TouchContact) {
    println!(
        "[driver-host:touchpad] touch contact id={} x={} y={} tip={}",
        contact.contact_id, contact.x, contact.y, contact.tip
    );
}

fn run_platform(
    bootstrap: Channel,
    mmio_handle: Handle,
    base: u64,
    len: u64,
    mut grants: Grants,
) -> ! {
    if len == 0 || len > 0x1_0000 {
        println!("[driver-host:touchpad] controller window out of range: {len:#x}");
        let _ = bootstrap.write(b"driver-host:touchpad:error");
        libcanvas::process::exit(-1);
    }
    let map_len = (len + 0xFFF) & !0xFFF;
    let flags = vmar_flags::READ | vmar_flags::WRITE | vmar_flags::USER | vmar_flags::SPECIFIC;
    let mmio = match MappedWindow::map(mmio_handle, 0, MMIO_MAP_VA, map_len, flags) {
        Ok(window) => window,
        Err(e) => {
            println!(
                "[driver-host:touchpad] MMIO map failed at {base:#x}: {}",
                e.as_str()
            );
            let _ = bootstrap.write(b"driver-host:touchpad:error");
            libcanvas::process::exit(-1);
        }
    };

    let mut bus = DesignWareI2c::new(&mmio, 100_000_000);
    let component = bus.component_type();
    println!(
        "[driver-host:touchpad] DesignWare controller at {base:#x} len={len:#x} comp={component:#010x}"
    );
    if let Err(e) = bus.init(400_000) {
        println!(
            "[driver-host:touchpad] controller init failed: {}",
            e.as_str()
        );
        let _ = bootstrap.write(b"driver-host:touchpad:error");
        libcanvas::process::exit(-1);
    }

    let mut desc_scratch = [0u8; REPORT_DESCRIPTOR_MAX];
    let (map, address) = match bring_up_platform(&mut bus, grants.platform_addr, &mut desc_scratch)
    {
        Some(result) => result,
        None => {
            println!("[driver-host:touchpad] no I2C-HID touchpad answered on the bus");
            let _ = bootstrap.write(b"driver-host:touchpad:error");
            libcanvas::process::exit(-1);
        }
    };
    let irq_gsi = grants.irq.as_ref().map(|(_, gsi)| *gsi);
    println!(
        "[driver-host:touchpad] touchpad at {address:#04x}: contacts={} precision={} irq={}",
        map.contact_count(),
        map.supports_precision_mode(),
        irq_gsi.map_or(0, |gsi| gsi)
    );
    let _ = bootstrap.write(READY_MESSAGE);

    let mut pipeline = TouchPipeline::new(config_from_map(&map));
    let gone_port = grants.lease.as_ref().and_then(|lease| {
        let port = Port::create().ok()?;
        libcanvas::device_lease::bind_gone_port(lease, &port, 0x70_0C_4A_0D).ok()?;
        Some(port)
    });

    let mut client = I2cHidClient::new(&mut bus, address);
    let mut desc_again = [0u8; REPORT_DESCRIPTOR_MAX];
    if let Err(e) = client.bring_up_touchpad(&mut desc_again) {
        println!(
            "[driver-host:touchpad] second bring-up failed: {}",
            e.as_str()
        );
        let _ = bootstrap.write(b"driver-host:touchpad:error");
        libcanvas::process::exit(-1);
    }

    // Interrupt mode: bind the platform GSI minted under the lease to a
    // Port and let the kernel wake this thread when the touchpad asserts
    // its interrupt line. The controller is still polled *inside* a
    // transfer (the DesignWare has no usable per-report DMA), but the driver
    // no longer wakes every 2 ms to ask an idle bus.
    let mut irq_endpoint: Option<(Interrupt, Port)> =
        grants.irq.take().and_then(|(handle, gsi)| {
            let interrupt = Interrupt::create_gsi_from_resource(&handle, gsi).ok()?;
            let port = Port::create().ok()?;
            interrupt.bind_port(&port, IRQ_KEY).ok()?;
            Some((interrupt, port))
        });
    match irq_endpoint.as_ref() {
        Some((_, port)) => {
            // Drop anything the controller latched before the bind.
            while port.read().is_ok() {}
            println!(
                "[driver-host:touchpad] interrupt mode gsi={}",
                irq_gsi.unwrap_or(0)
            );
        }
        None => println!("[driver-host:touchpad] polled mode (no usable IRQ grant)"),
    }

    let mut now_ms: u32 = 0;
    let mut errors: u32 = 0;
    let mut frames: u32 = 0;
    loop {
        if let Some(port) = gone_port.as_ref() {
            if port.read().is_ok() {
                println!("[driver-host:touchpad] device lease revoked; stopping");
                libcanvas::process::exit(0);
            }
        }
        let mut irq_fired = false;
        let mut irq_dead = false;
        if let Some((interrupt, port)) = irq_endpoint.as_ref() {
            let items = [WaitItem::new(port.raw_handle(), Signals::READABLE, IRQ_KEY)];
            match libcanvas::wait_any(&items, IRQ_WAIT_TICKS) {
                Ok(outcome) => {
                    if !outcome.is_empty() {
                        while port.read().is_ok() {}
                        let _ = interrupt.acknowledge();
                        irq_fired = true;
                    }
                }
                Err(ErrorCode::TimedOut) | Err(ErrorCode::ShouldWait) => {}
                Err(error) => {
                    println!(
                        "[driver-host:touchpad] IRQ wait failed ({}); falling back to polling",
                        error.as_str()
                    );
                    irq_dead = true;
                }
            }
        } else {
            libcanvas::system::sleep_ms(2);
        }
        if irq_dead {
            irq_endpoint = None;
        }
        // On an interrupt (or with no IRQ at all) drain every pending report;
        // after a timeout do a single safety read in case a level IRQ was
        // coalesced or lost.
        let budget = if irq_endpoint.is_none() || irq_fired {
            8
        } else {
            1
        };
        let mut got = 0u32;
        while got < budget {
            match client.read_touch_frame() {
                Ok(Some(frame)) => {
                    errors = 0;
                    frames = frames.saturating_add(1);
                    now_ms = libcanvas::system::monotonic_ns()
                        .map(|ns| (ns / 1_000_000) as u32)
                        .unwrap_or_else(|_| now_ms.wrapping_add(2));
                    let _ = pipeline.process(&frame, now_ms);
                    while let Some(packet) = pipeline.pop() {
                        if let Some(mouse) = grants.mouse.as_ref() {
                            let _ = mouse.write(&packet.encode());
                        }
                    }
                }
                Ok(None) => break,
                Err(e) => {
                    errors = errors.saturating_add(1);
                    if errors == 1 || errors % 1000 == 0 {
                        println!(
                            "[driver-host:touchpad] poll error ({errors}): {}",
                            e.as_str()
                        );
                    }
                    if errors >= 10_000 {
                        println!("[driver-host:touchpad] bus wedged; exiting");
                        let _ = bootstrap.write(b"driver-host:touchpad:error");
                        libcanvas::process::exit(-1);
                    }
                    break;
                }
            }
            got += 1;
        }
        if frames == 1 {
            println!("[driver-host:touchpad] first input frame decoded");
            let _ = bootstrap.write(b"driver-host:touchpad:contact-ok");
        }
    }
}

fn config_from_map(map: &CompiledReportMap) -> TouchConfig {
    let mut config = TouchConfig::new();
    if let (Some(x), Some(y)) = (map.field(FieldKind::X), map.field(FieldKind::Y)) {
        if x.logical_max > x.logical_min && y.logical_max > y.logical_min {
            config.logical_min_x = x.logical_min;
            config.logical_max_x = x.logical_max;
            config.logical_min_y = y.logical_min;
            config.logical_max_y = y.logical_max;
        }
    }
    config
}

/// Probe for the HID device, compile its descriptor and enable precision mode.
fn bring_up_platform(
    bus: &mut DesignWareI2c<'_>,
    hinted_addr: Option<u8>,
    scratch: &mut [u8],
) -> Option<(CompiledReportMap, u8)> {
    let mut candidates = [0u8; 114];
    let mut count = 0usize;
    if let Some(addr) = hinted_addr {
        candidates[count] = addr;
        count += 1;
    }
    // Probe the 7-bit address space, skipping reserved 0x00-0x07 and
    // 0x78-0x7f. The first device that answers with a valid HID descriptor
    // and a touchpad report map wins; a NACK costs one short transfer.
    let mut addr = 0x08u8;
    while addr <= 0x77 {
        if Some(addr) != hinted_addr {
            candidates[count] = addr;
            count += 1;
        }
        addr += 1;
    }

    let mut idx = 0usize;
    while idx < count {
        let address = candidates[idx];
        idx += 1;
        let mut client = I2cHidClient::new(&mut *bus, address);
        if client.read_descriptor().is_err() {
            continue;
        }
        match client.bring_up_touchpad(&mut *scratch) {
            Ok(map) if map.is_touchpad() => return Some((map, address)),
            Ok(_) => continue,
            Err(e) => {
                if e != I2cError::Bus {
                    println!(
                        "[driver-host:touchpad] {address:#04x} is not a touchpad: {}",
                        e.as_str()
                    );
                }
            }
        }
    }
    None
}

#[panic_handler]
fn panic(_info: &PanicInfo) -> ! {
    libcanvas::debug::write_str("[driver-host:touchpad] PANIC\n");
    libcanvas::process::exit(-1);
}
