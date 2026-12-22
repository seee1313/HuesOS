//! `/drivers/driver-host-ec.elf` — userspace ACPI EC driver (PR-2/PR-3).
//!
//! Owns four single-port `IoPort` grants (ACPI data `0x62`, status/cmd
//! `0x66`, config index `0x2E`, config data `0x2F`) minted and
//! transferred by init, and serves [`huesos_ec_proto::host`] requests
//! over the `ec-host` channel the Ring-3 uACPI runtime uses to run
//! native DSDT `_BIF`/`_BST` battery methods against the
//! `EmbeddedControl` OpRegion. A second channel, `ec-ctl`, serves the
//! discovery-only console protocol [`huesos_ec_proto::ctl`]: the
//! chip-ID probe and a read-only EC RAM sweep.
//!
//! The byte protocol is [`huesos_ec_proto::EcClient`] — RD_EC `0x80`,
//! WR_EC `0x81`, QRY `0x84` only. Discovery (PR-3) is read-only: the
//! chip-ID probe selects index registers `0x20..=0x2F` on `0x2E` and
//! reads `0x2F` back; the RAM sweep reads cells `0x00..=0xFF`. **EC
//! flash is never touched: no ROM/flash commands, no writes to `0x2F`,
//! no ITE config-mode entry (`0x87 0x87` on `0x2E`), nothing that can
//! reflash, from any HuesOS component.** EC RAM damage from bad client
//! behavior is acceptable per the tester; flash is the one absolute
//! line.
//!
//! Boot flow: adopt grants and the channels from bootstrap, probe
//! `SIM_MAGIC` (`0xFE`): `0xEC` means the `ec_sim=1` in-kernel loopback
//! model (safe playground), anything else is real hardware. On a live
//! controller, run the chip-ID probe and the read-only RAM sweep and
//! log both. Then serve requests until the peer closes.

#![no_std]
#![no_main]

use huesos_ec_proto::ctl;
use huesos_ec_proto::host;
use huesos_ec_proto::{EcClient, EcTransport};
use huesos_ec_vm::map;
use libcanvas::channel::bootstrap;
use libcanvas::resource::IoPort;
use libcanvas::{println, wait_any, Channel, ErrorCode, Signals, WaitItem};

const RESOURCE_LABEL_PREFIX: &[u8] = b"resource:";
const EC_HOST_LABEL: &[u8] = b"ec-host";
const EC_CTL_LABEL: &[u8] = b"ec-ctl";
const READY_MESSAGE: &[u8] = b"driver-host-ec:ready";

const EC_DATA_PORT: u16 = 0x62;
const EC_CMD_PORT: u16 = 0x66;
const EC_INDEX_PORT: u16 = 0x2E;
const EC_INDEX_DATA_PORT: u16 = 0x2F;

/// Per-cell protocol budget; a real EC answers in microseconds but a
/// wedged one must not hang the ACPI evaluator forever.
const PROTOCOL_TIMEOUT_MS: u64 = 5000;

/// Probe budget: must fail fast on machines without any EC so the
/// service never delays the boot.
const PROBE_TIMEOUT_MS: u64 = 250;

/// The one index window the chip-ID probe may select on `0x2E`
/// (identification registers only; never config mode).
const CHIP_ID_INDEX_FIRST: u8 = map::CONFIG_ID_FIRST;
const CHIP_ID_INDEX_LAST: u8 = map::CONFIG_ID_LAST;

#[unsafe(no_mangle)]
pub extern "C" fn _start() -> ! {
    println!("[driver-host:ec] starting");
    let bootstrap = bootstrap();
    let _ = bootstrap.write(b"driver-host-ec:starting");

    let Some((data_port, ctrl_port, index_port, index_data_port, service, ctl_service)) =
        receive_caps(&bootstrap)
    else {
        println!("[driver-host:ec] missing capabilities; exiting");
        let _ = bootstrap.write(b"driver-host-ec:missing-caps");
        libcanvas::process::exit(-1);
    };

    let mode = probe_mode(&data_port, &ctrl_port);
    println!("[driver-host:ec] ready mode={}", mode);
    if mode != "absent" {
        discover(&data_port, &ctrl_port, &index_port, &index_data_port);
    } else {
        println!("[driver-host:ec] discovery skipped (no EC)");
    }

    let _ = bootstrap.write(READY_MESSAGE);
    serve(
        &service,
        &ctl_service,
        &data_port,
        &ctrl_port,
        &index_port,
        &index_data_port,
        mode,
    );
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
    match client.read_cell(map::SIM_MAGIC) {
        Ok(map::SIM_MAGIC_VALUE) => "sim",
        Ok(_) => "real",
        Err(_) => "absent",
    }
}

/// Chip-ID probe (PR-3, read-only): select each identification index
/// `0x20..=0x2F` on the config index port and read the data port back.
/// Nothing outside that window is ever written anywhere.
fn probe_chip_id(index: &IoPort, index_data: &IoPort) -> [u8; ctl::CHIP_ID_LEN] {
    let mut block = [0u8; ctl::CHIP_ID_LEN];
    let mut idx = CHIP_ID_INDEX_FIRST;
    while idx <= CHIP_ID_INDEX_LAST {
        let _ = index.write_u8(EC_INDEX_PORT, idx);
        let slot = usize::from(idx - CHIP_ID_INDEX_FIRST);
        block[slot] = index_data.read_u8(EC_INDEX_DATA_PORT).unwrap_or(0xFF);
        idx += 1;
    }
    block
}

/// Read-only EC RAM sweep (PR-3): every cell `0x00..=0xFF` through the
/// ordinary RD_EC path. Unreadable cells come back `0xFF`.
fn sweep_ram(data: &IoPort, ctrl: &IoPort) -> [u8; ctl::SWEEP_LEN] {
    let mut client = EcClient::new(IoTransport { data, ctrl }, PROTOCOL_TIMEOUT_MS);
    let mut dump = [0u8; ctl::SWEEP_LEN];
    let mut addr = 0usize;
    while addr < ctl::SWEEP_LEN {
        dump[addr] = client.read_cell(addr as u8).unwrap_or(0xFF);
        addr += 1;
    }
    dump
}

/// Run discovery once at service start and log both results.
fn discover(data: &IoPort, ctrl: &IoPort, index: &IoPort, index_data: &IoPort) {
    let block = probe_chip_id(index, index_data);
    let mut line = [0u8; 3 * ctl::CHIP_ID_LEN];
    let mut i = 0;
    while i < ctl::CHIP_ID_LEN {
        let hi = b"0123456789abcdef"[(block[i] >> 4) as usize];
        let lo = b"0123456789abcdef"[(block[i] & 0x0F) as usize];
        line[3 * i] = hi;
        line[3 * i + 1] = lo;
        line[3 * i + 2] = b' ';
        i += 1;
    }
    if let Ok(text) = core::str::from_utf8(&line) {
        println!("[driver-host:ec] chip-id {}", text.trim_end());
    }
    let dump = sweep_ram(data, ctrl);
    log_sweep(&dump);
}

/// Log a sweep as 16 `sweep XX:` hexdump lines.
fn log_sweep(dump: &[u8; ctl::SWEEP_LEN]) {
    let mut row = 0usize;
    while row < ctl::SWEEP_LEN / 16 {
        let mut line = [0u8; 3 * 16];
        let mut i = 0;
        while i < 16 {
            let cell = dump[row * 16 + i];
            let hi = b"0123456789abcdef"[(cell >> 4) as usize];
            let lo = b"0123456789abcdef"[(cell & 0x0F) as usize];
            line[3 * i] = hi;
            line[3 * i + 1] = lo;
            line[3 * i + 2] = b' ';
            i += 1;
        }
        if let Ok(text) = core::str::from_utf8(&line) {
            println!(
                "[driver-host:ec] sweep {:02x}: {}",
                row * 16,
                text.trim_end()
            );
        }
        row += 1;
    }
}

/// Adopt the `IoPort` grants and service channels init transferred on
/// the bootstrap channel, in transfer order: data `0x62`, status/cmd
/// `0x66`, config index `0x2E`, config data `0x2F`, then the `ec-host`
/// service channel and the `ec-ctl` console channel.
fn receive_caps(bootstrap: &Channel) -> Option<(IoPort, IoPort, IoPort, IoPort, Channel, Channel)> {
    let mut label = [0u8; 96];
    let items = [WaitItem::new(
        bootstrap.handle().raw(),
        Signals::READABLE | Signals::PEER_CLOSED,
        0,
    )];
    let mut data_port: Option<IoPort> = None;
    let mut ctrl_port: Option<IoPort> = None;
    let mut index_port: Option<IoPort> = None;
    let mut index_data_port: Option<IoPort> = None;
    let mut service: Option<Channel> = None;
    let mut ctl_service: Option<Channel> = None;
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
                        } else if index_port.is_none() {
                            index_port = Some(IoPort::from_handle(handle));
                        } else if index_data_port.is_none() {
                            index_data_port = Some(IoPort::from_handle(handle));
                        } else {
                            println!("[driver-host:ec] extra resource handle dropped");
                            drop(handle);
                        }
                    } else if &label[..n] == EC_HOST_LABEL {
                        service = Some(Channel::from_handle(handle));
                    } else if &label[..n] == EC_CTL_LABEL {
                        ctl_service = Some(Channel::from_handle(handle));
                    } else {
                        println!("[driver-host:ec] unexpected handle label dropped");
                        drop(handle);
                    }
                    if data_port.is_some()
                        && ctrl_port.is_some()
                        && index_port.is_some()
                        && index_data_port.is_some()
                        && service.is_some()
                        && ctl_service.is_some()
                    {
                        return Some((
                            data_port?,
                            ctrl_port?,
                            index_port?,
                            index_data_port?,
                            service?,
                            ctl_service?,
                        ));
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

/// Serve `ec-host` cell requests and `ec-ctl` discovery requests until
/// the uACPI runtime closes the channel.
fn serve(
    service: &Channel,
    ctl_service: &Channel,
    data: &IoPort,
    ctrl: &IoPort,
    index: &IoPort,
    index_data: &IoPort,
    mode: &'static str,
) {
    let mut client = EcClient::new(IoTransport { data, ctrl }, PROTOCOL_TIMEOUT_MS);
    let items = [
        WaitItem::new(
            service.handle().raw(),
            Signals::READABLE | Signals::PEER_CLOSED,
            0,
        ),
        WaitItem::new(
            ctl_service.handle().raw(),
            Signals::READABLE | Signals::PEER_CLOSED,
            1,
        ),
    ];
    let mut buf = [0u8; host::MAX_REQUEST_LEN];
    let mut out = [0u8; host::MAX_RESPONSE_LEN];
    let mut seq_seen = 0u32;
    loop {
        if let Err(e) = wait_any(&items, 0) {
            println!("[driver-host:ec] service wait failed: {}", e.as_str());
            return;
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
        serve_ctl(ctl_service, data, ctrl, index, index_data, mode);
    }
}

/// Drain pending `ec-ctl` console requests (PR-3 discovery + PR-4
/// control). Without a live controller every request answers
/// `ERR_EC_ERROR` immediately: a dead port would otherwise burn the
/// per-cell timeout across a full sweep. Writes are EC RAM cell writes
/// (`WR_EC`) only — there is no flash command anywhere in this driver.
fn serve_ctl(
    ctl_service: &Channel,
    data: &IoPort,
    ctrl: &IoPort,
    index: &IoPort,
    index_data: &IoPort,
    mode: &'static str,
) {
    let live = mode != "absent";
    let mut client = EcClient::new(IoTransport { data, ctrl }, PROTOCOL_TIMEOUT_MS);
    let mut buf = [0u8; ctl::MAX_REQUEST_LEN];
    let mut out = [0u8; ctl::MAX_RESPONSE_LEN];
    loop {
        match ctl_service.read_into(&mut buf) {
            Ok(n) => {
                let response = match ctl::decode_request(&buf[..n]) {
                    Some(ctl::Request::ChipId) if live => {
                        ctl::Response::ChipId(probe_chip_id(index, index_data))
                    }
                    Some(ctl::Request::Sweep) if live => {
                        let dump = sweep_ram(data, ctrl);
                        log_sweep(&dump);
                        ctl::Response::Sweep(dump)
                    }
                    Some(ctl::Request::ReadCell { addr }) if live => {
                        let value = client.read_cell(addr).unwrap_or(0xFF);
                        ctl::Response::Cell { addr, value }
                    }
                    Some(ctl::Request::WriteCell { addr, value }) if live => {
                        match client.write_cell(addr, value) {
                            Ok(()) => {
                                log_write(addr, value);
                                ctl::Response::Written { addr, value }
                            }
                            Err(_) => ctl::Response::Error {
                                code: ctl::ERR_EC_ERROR,
                            },
                        }
                    }
                    Some(ctl::Request::WriteFan { duty }) if live => {
                        let addr = if mode == "sim" {
                            map::FAN_PWM
                        } else {
                            EC_FAN_PWM_REAL
                        };
                        match client.write_cell(addr, duty) {
                            Ok(()) => {
                                log_write(addr, duty);
                                ctl::Response::Fan { addr, duty }
                            }
                            Err(_) => ctl::Response::Error {
                                code: ctl::ERR_EC_ERROR,
                            },
                        }
                    }
                    Some(ctl::Request::Selftest) if mode == "sim" => run_selftest(&mut client),
                    Some(_) => ctl::Response::Error {
                        code: ctl::ERR_EC_ERROR,
                    },
                    None => ctl::Response::Error {
                        code: ctl::ERR_BAD_REQUEST,
                    },
                };
                let m = ctl::encode_response(response, &mut out);
                let _ = ctl_service.write(&out[..m]);
            }
            Err(ErrorCode::ShouldWait) | Err(ErrorCode::TimedOut) => return,
            Err(e) => {
                println!("[driver-host:ec] ctl read failed: {}", e.as_str());
                return;
            }
        }
    }
}

/// Fan PWM duty cell on the real Infinix EC (v1 RAM map, medium
/// confidence: `0x6d` ramped `0x40..=0xe0` under load). The model uses
/// `map::FAN_PWM`; `REQ_WRITE_FAN` picks by controller mode.
const EC_FAN_PWM_REAL: u8 = 0x6d;

/// Log one executed RAM write so any "damage" is visible in the boot
/// log (PR-4 policy: RAM writes are allowed, silence is not).
fn log_write(addr: u8, value: u8) {
    println!("[driver-host:ec] write {:02x}={:02x}", addr, value);
}

/// Sim-only control selftest: two authorized writes with readback.
/// Real controllers never see these bytes (the guard is `mode == "sim"`).
fn run_selftest(client: &mut EcClient<IoTransport<'_>>) -> ctl::Response {
    let probe = [(map::SIM_SCRATCH + 5, 0xABu8), (map::FAN_PWM, 0x60)];
    for (addr, value) in probe {
        if client.write_cell(addr, value).is_err() {
            return ctl::Response::Error {
                code: ctl::ERR_EC_ERROR,
            };
        }
        if client.read_cell(addr) != Ok(value) {
            return ctl::Response::Error {
                code: ctl::ERR_EC_ERROR,
            };
        }
        log_write(addr, value);
    }
    ctl::Response::SelftestOk
}

// The panic handler keeps a wedged test boot diagnosable without the
// unwrap/expect/panic budget in shipped code paths.
#[panic_handler]
fn on_panic(_info: &core::panic::PanicInfo) -> ! {
    libcanvas::debug::write_str("[driver-host:ec] PANIC\n");
    libcanvas::process::exit(-1);
}
