//! `/drivers/driver-host-ec.elf` — userspace ACPI EC driver (PR-2).
//!
//! Owns the two single-port `IoPort` grants (data `0x62`, status/cmd
//! `0x66`) minted and transferred by init, and serves
//! [`huesos_ec_proto::host`] requests over the `ec-host` channel the
//! Ring-3 uACPI runtime uses to run native DSDT `_BIF`/`_BST` battery
//! methods against the `EmbeddedControl` OpRegion.
//!
//! The byte protocol is [`huesos_ec_proto::EcClient`] — RD_EC `0x80`,
//! WR_EC `0x81`, QRY `0x84` only. **EC flash is never touched: no
//! ROM/flash commands, no ITE config-mode entry (`0x87 0x87` on
//! `0x2E`), nothing that can reflash, from any HuesOS component.** EC
//! RAM damage from bad client behavior is acceptable per the tester;
//! flash is the one absolute line.
//!
//! Boot flow: adopt grants and the channel from bootstrap, probe
//! `SIM_MAGIC` (`0xFE`): `0xEC` means the `ec_sim=1` in-kernel loopback
//! model (safe playground), anything else is real hardware. Then serve
//! requests until the peer closes.

#![forbid(unsafe_code)]

use huesos_ec_proto::host;
use huesos_ec_proto::{EcClient, EcTransport};
use libcanvas::channel::bootstrap;
use libcanvas::resource::IoPort;
use libcanvas::{println, wait_any, Channel, ErrorCode, Signals, WaitItem};

const RESOURCE_LABEL_PREFIX: &[u8] = b"resource:";
const EC_HOST_LABEL: &[u8] = b"ec-host";
const READY_MESSAGE: &[u8] = b"driver-host-ec:ready";

const EC_DATA_PORT: u16 = 0x62;
const EC_CMD_PORT: u16 = 0x66;

/// Per-cell protocol budget; a real EC answers in microseconds but a
/// wedged one must not hang the ACPI evaluator forever.
const PROTOCOL_TIMEOUT_MS: u64 = 5000;

/// Probe budget: must fail fast on machines without any EC so the
/// service never delays the boot.
const PROBE_TIMEOUT_MS: u64 = 250;

#[unsafe(no_mangle)]
pub extern "C" fn _start() -> ! {
    println!("[driver-host:ec] starting");
    let bootstrap = bootstrap();
    let _ = bootstrap.write(b"driver-host-ec:starting");

    let Some((data_port, ctrl_port, service)) = receive_caps(&bootstrap) else {
        println!("[driver-host:ec] missing capabilities; exiting");
        let _ = bootstrap.write(b"driver-host-ec:missing-caps");
        libcanvas::process::exit(-1);
    };

    let mode = probe_mode(&data_port, &ctrl_port);
    println!("[driver-host:ec] ready mode={}", mode);

    let _ = bootstrap.write(READY_MESSAGE);
    serve(&service, &data_port, &ctrl_port);
    libcanvas::process::exit(0);
}

/// `EcTransport` over the two granted `IoPort` capabilities.
struct IoTransport<'p> {
    data: &'p IoPort,
    ctrl: &'p IoPort,
}

impl EcTransport for IoTransport<'_> {
    fn now_ms(&mut self) -> u64 {
        libcanvas::system::monotonic_ns().unwrap_or(0) / 1_000_000
    }

    fn read_status(&mut self) -> u8 {
        self.ctrl.read_u8(EC_CMD_PORT).unwrap_or(0xFF)
    }

    fn read_data(&mut self) -> u8 {
        self.data.read_u8(EC_DATA_PORT).unwrap_or(0xFF)
    }

    fn write_cmd(&mut self, cmd: u8) {
        let _ = self.ctrl.write_u8(EC_CMD_PORT, cmd);
    }

    fn write_data(&mut self, data: u8) {
        let _ = self.data.write_u8(EC_DATA_PORT, data);
    }
}

/// Classify the controller behind the ports: the `ec_sim=1` model
/// answers `SIM_MAGIC` with `0xEC`; a real EC answers an ordinary RAM
/// read; silence means no controller at all.
fn probe_mode(data: &IoPort, ctrl: &IoPort) -> &'static str {
    let mut client = EcClient::new(IoTransport { data, ctrl }, PROBE_TIMEOUT_MS);
    match client.read_cell(huesos_ec_vm::map::SIM_MAGIC) {
        Ok(huesos_ec_vm::map::SIM_MAGIC_VALUE) => "sim",
        Ok(_) => "real",
        Err(_) => "absent",
    }
}

/// Adopt the two `IoPort` grants and the `ec-host` service channel
/// init transferred on the bootstrap channel (data port first, status/
/// command port second, channel third).
fn receive_caps(bootstrap: &Channel) -> Option<(IoPort, IoPort, Channel)> {
    let mut label = [0u8; 96];
    let items = [WaitItem::new(
        bootstrap.handle().raw(),
        Signals::READABLE | Signals::PEER_CLOSED,
        0,
    )];
    let mut data_port: Option<IoPort> = None;
    let mut ctrl_port: Option<IoPort> = None;
    let mut service: Option<Channel> = None;
    loop {
        if let Err(e) = wait_any(&items, 0) {
            println!("[driver-host:ec] bootstrap wait failed: {}", e.as_str());
            return None;
        }
        loop {
            match bootstrap.read_optional_handle(&mut label) {
                Ok((n, Some(handle))) => {
                    if label[..n].starts_with(RESOURCE_LABEL_PREFIX) {
                        if data_port.is_none() {
                            data_port = Some(IoPort::from_handle(handle));
                        } else if ctrl_port.is_none() {
                            ctrl_port = Some(IoPort::from_handle(handle));
                        } else {
                            println!("[driver-host:ec] extra resource handle dropped");
                            drop(handle);
                        }
                    } else if &label[..n] == EC_HOST_LABEL {
                        service = Some(Channel::from_handle(handle));
                    } else {
                        println!("[driver-host:ec] unexpected handle label dropped");
                        drop(handle);
                    }
                    if data_port.is_some() && ctrl_port.is_some() && service.is_some() {
                        return Some((data_port?, ctrl_port?, service?));
                    }
                }
                Ok((n, None)) => {
                    println!("[driver-host:ec] ignoring {} plain byte(s)", n);
                }
                Err(ErrorCode::ShouldWait) | Err(ErrorCode::TimedOut) => break,
                Err(ErrorCode::PeerClosed) => {
                    println!("[driver-host:ec] init closed bootstrap before caps");
                    return None;
                }
                Err(e) => {
                    println!("[driver-host:ec] bootstrap read failed: {}", e.as_str());
                    return None;
                }
            }
        }
    }
}

/// Serve `ec-host` requests until the uACPI runtime closes the channel.
fn serve(service: &Channel, data: &IoPort, ctrl: &IoPort) {
    let mut client = EcClient::new(IoTransport { data, ctrl }, PROTOCOL_TIMEOUT_MS);
    let items = [WaitItem::new(
        service.handle().raw(),
        Signals::READABLE | Signals::PEER_CLOSED,
        0,
    )];
    let mut buf = [0u8; host::MAX_REQUEST_LEN];
    let mut out = [0u8; host::MAX_RESPONSE_LEN];
    let mut seq_seen = 0u32;
    loop {
        match wait_any(&items, 0) {
            Ok(_) => {}
            Err(e) => {
                println!("[driver-host:ec] service wait failed: {}", e.as_str());
                return;
            }
        }
        loop {
            match service.read_into(&mut buf) {
                Ok(n) => {
                    let request = host::decode_request(&buf[..n]);
                    let Some(request) = request else {
                        let response = host::Response::Error {
                            seq: 0,
                            code: host::ERR_BAD_REQUEST,
                        };
                        let m = host::encode_response(host::REQ_READ_CELL, response, &mut out);
                        let _ = service.write(&out[..m]);
                        continue;
                    };
                    let m = host::dispatch(request, &mut client, &mut out);
                    seq_seen = seq_seen.wrapping_add(1);
                    let _ = service.write(&out[..m]);
                }
                Err(ErrorCode::ShouldWait) | Err(ErrorCode::TimedOut) => break,
                Err(ErrorCode::PeerClosed) => {
                    println!(
                        "[driver-host:ec] peer closed after {} request(s); exiting",
                        seq_seen
                    );
                    return;
                }
                Err(e) => {
                    println!("[driver-host:ec] service read failed: {}", e.as_str());
                    return;
                }
            }
        }
    }
}

// The panic handler keeps a wedged test boot diagnosable without the
// unwrap/expect/panic budget in shipped code paths.
#[panic_handler]
fn on_panic(_info: &core::panic::PanicInfo) -> ! {
    libcanvas::debug::write_str("[driver-host:ec] PANIC\n");
    libcanvas::process::exit(-1);
}
