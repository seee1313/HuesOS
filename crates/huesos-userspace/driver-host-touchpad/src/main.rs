//! `/drivers/driver-host-touchpad.elf` — userspace I2C-HID touchpad driver.
//!
//! Owns the two single-port `IoPort` grants of the simulated I2C
//! controller (`0x6A` register index, `0x6B` register data) minted and
//! transferred by init, and speaks the HID-over-I2C register protocol
//! through the shared [`huesos_i2c_hid`] client — the exact code the
//! host tests run against the in-memory bus. With `i2c_sim=1` on the
//! HBI command line the kernel loops those ports back into the
//! [`huesos_i2c_hid::model::SyntheticI2cHidTouchpad`] model, so this
//! driver exercises a full I2C-HID bring-up (descriptor, RESET,
//! SET_POWER, input report) with no I2C silicon involved.
//!
//! Boot flow: adopt both grants from bootstrap, build the sim I2C bus
//! transport, run `I2cHidClient::bring_up`, poll one touch contact and
//! log it, then keep polling while serving attach requests from init.
//! A failure on any protocol step logs `driver-host:touchpad:error`
//! and exits — the QEMU smoke greps the OK marker and treats anything
//! else as a regression.

#![no_std]
#![no_main]

use core::panic::PanicInfo;
use huesos_i2c_hid::client::I2cHidClient;
use huesos_i2c_hid::report::TouchContact;
use huesos_i2c_hid::{I2cBus, I2cError};
use libcanvas::channel::bootstrap;
use libcanvas::resource::IoPort;
use libcanvas::{println, wait_any, Channel, ErrorCode, Signals, WaitItem};

const RESOURCE_LABEL_PREFIX: &[u8] = b"resource:";
const READY_MESSAGE: &[u8] = b"driver-host:touchpad:ready";

/// Simulated I2C controller ports (kept in sync with
/// `huesos_syscalls::i2c_sim`).
const I2C_SIM_INDEX_PORT: u16 = 0x6a;
const I2C_SIM_DATA_PORT: u16 = 0x6b;

/// Simulated controller register map (kept in sync with
/// `huesos_syscalls::i2c_sim::reg`).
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

    /// Run one controller transfer and report ACK.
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

#[unsafe(no_mangle)]
pub extern "C" fn _start() -> ! {
    println!("[driver-host:touchpad] started");
    let bootstrap = bootstrap();
    let _ = bootstrap.write(b"driver-host:touchpad:starting");

    let Some((index_port, data_port)) = receive_ports(&bootstrap) else {
        println!("[driver-host:touchpad] missing IoPort grants; exiting");
        let _ = bootstrap.write(b"driver-host:touchpad:missing-caps");
        libcanvas::process::exit(-1);
    };

    let mut bus = SimI2cBus {
        index: &index_port,
        data: &data_port,
    };
    let mut client = I2cHidClient::new(&mut bus, huesos_i2c_hid::model::DEFAULT_TOUCHPAD_ADDR);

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

    serve_loop(&bootstrap, &index_port, &data_port);
}

fn log_contact(contact: &TouchContact) {
    println!(
        "[driver-host:touchpad] touch contact id={} x={} y={} tip={}",
        contact.contact_id, contact.x, contact.y, contact.tip
    );
}

/// Adopt both `IoPort` grants from the bootstrap channel.
fn receive_ports(bootstrap: &Channel) -> Option<(IoPort, IoPort)> {
    let mut label = [0u8; 96];
    let items = [WaitItem::new(
        bootstrap.handle().raw(),
        Signals::READABLE | Signals::PEER_CLOSED,
        0,
    )];
    let mut index_port: Option<IoPort> = None;
    let mut data_port: Option<IoPort> = None;
    loop {
        if let Err(e) = wait_any(&items, 0) {
            println!(
                "[driver-host:touchpad] bootstrap wait failed: {}",
                e.as_str()
            );
            return None;
        }
        loop {
            match bootstrap.read_optional_handle(&mut label) {
                Ok((n, Some(handle))) => {
                    if label[..n].starts_with(RESOURCE_LABEL_PREFIX) {
                        if index_port.is_none() {
                            index_port = Some(IoPort::from_handle(handle));
                        } else if data_port.is_none() {
                            data_port = Some(IoPort::from_handle(handle));
                        } else {
                            println!("[driver-host:touchpad] extra resource handle dropped");
                            drop(handle);
                        }
                    } else {
                        println!("[driver-host:touchpad] unexpected handle label dropped");
                        drop(handle);
                    }
                    if index_port.is_some() && data_port.is_some() {
                        return Some((index_port?, data_port?));
                    }
                }
                Ok((n, None)) => {
                    println!("[driver-host:touchpad] ignoring {} plain byte(s)", n);
                }
                Err(ErrorCode::ShouldWait) | Err(ErrorCode::TimedOut) => break,
                Err(ErrorCode::PeerClosed) => {
                    println!("[driver-host:touchpad] init closed bootstrap before caps");
                    return None;
                }
                Err(e) => {
                    println!(
                        "[driver-host:touchpad] bootstrap read failed: {}",
                        e.as_str()
                    );
                    return None;
                }
            }
        }
    }
}

/// Park on the bootstrap channel; wake on attach requests and on the
/// poll timeout to look for fresh contacts.
fn serve_loop(bootstrap: &Channel, index_port: &IoPort, data_port: &IoPort) -> ! {
    let mut bus = SimI2cBus {
        index: index_port,
        data: data_port,
    };
    let mut client = I2cHidClient::new(&mut bus, huesos_i2c_hid::model::DEFAULT_TOUCHPAD_ADDR);
    // The descriptor is cached after bring_up; re-read it here so the
    // poll loop can run independently of the initial bring-up client.
    let _ = client.bring_up();

    let items = [WaitItem::new(
        bootstrap.handle().raw(),
        Signals::READABLE | Signals::PEER_CLOSED,
        0,
    )];
    let mut buf = [0u8; 96];
    loop {
        match wait_any(&items, 1000) {
            Ok(outcome) => {
                let mut bootstrap_ready = false;
                for result in outcome.satisfied() {
                    if result.key == 0 {
                        bootstrap_ready = true;
                    }
                }
                if bootstrap_ready {
                    loop {
                        match bootstrap.read_into(&mut buf) {
                            Ok(n) if n > 0 => {
                                let text = core::str::from_utf8(&buf[..n]).unwrap_or("?");
                                println!("[driver-host:touchpad] bootstrap message: {}", text);
                            }
                            Ok(_) | Err(ErrorCode::ShouldWait) => break,
                            Err(ErrorCode::PeerClosed) => {
                                println!("[driver-host:touchpad] init closed; exiting");
                                libcanvas::process::exit(0);
                            }
                            Err(e) => {
                                println!(
                                    "[driver-host:touchpad] bootstrap read failed: {}",
                                    e.as_str()
                                );
                                break;
                            }
                        }
                    }
                }
                if let Ok(Some(contact)) = client.read_touch_contact() {
                    log_contact(&contact);
                    let _ = bootstrap.write(b"driver-host:touchpad:contact");
                }
            }
            Err(ErrorCode::TimedOut) | Err(ErrorCode::ShouldWait) => {
                if let Ok(Some(contact)) = client.read_touch_contact() {
                    log_contact(&contact);
                    let _ = bootstrap.write(b"driver-host:touchpad:contact");
                }
            }
            Err(e) => {
                println!("[driver-host:touchpad] wait_any failed: {}", e.as_str());
                libcanvas::process::yield_now();
            }
        }
    }
}

#[panic_handler]
fn panic(_info: &PanicInfo) -> ! {
    libcanvas::debug::write_str("[driver-host:touchpad] PANIC\n");
    libcanvas::process::exit(-1);
}
