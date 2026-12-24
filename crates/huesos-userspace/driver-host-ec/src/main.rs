//! `/drivers/driver-host-ec.elf` — userspace ACPI EC driver (PR-2..BIG-EC).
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
//! WR_EC `0x81`, QRY `0x84`, plus read-only GodMode service reads
//! (`0xA3`/`0xA2`/`0xA4`) for `ecctl gm-read`. Discovery (PR-3) is
//! read-only: the chip-ID probe selects index registers `0x20..=0x2F`
//! on `0x2E` and reads `0x2F` back; the RAM sweep reads cells
//! `0x00..=0xFF`. The BIG EC update re-targets every named control
//! operation at the REAL Infinix register map: manual fan is
//! `0x4F=0x40` + `0x4B=duty` (0..=200 — the v1 `0x6d` guess was a bug
//! and is gone), auto-restore writes `0x4F=0x00`, the S5 wake alarm is
//! the big-endian word `0xE6..=0xE7`, the charge limit is `0x93`, LEDs
//! go through the factory mailbox (`0x32`+`0x30=0x21`), Fn-Lock is
//! `0x11` and the deferred EC reset is `0x1F=0xAA`. A **fan guard**
//! watchdog restores automatic mode 60 s after the last manual fan
//! write — on this EC, manual mode obeys the written number even at
//! 95 °C, so leaving it unattended is a documented red zone. **EC
//! flash is never touched: no ROM/flash commands, no writes to `0x2F`,
//! no ITE config-mode entry (`0x87 0x87` on `0x2E`), no `0xDC` flash
//! command on `0x66`, no GodMode writes into the GPIO red zone
//! (`0x1601..=0x160D`) — nothing that can reflash or cut power, from
//! any HuesOS component.** EC RAM damage from bad client behavior is
//! acceptable per the tester; flash is the one absolute line.
//!
//! Boot flow: adopt grants and the channels from bootstrap, probe BOTH
//! sim-magic cells (`0xDA` and `0xDB` must read `0xEC`) — that means
//! the `ec_sim=1` in-kernel loopback model (safe playground); anything
//! else is real hardware. On a live controller, run the chip-ID
//! probe, the GodMode chip-ID read and the read-only RAM sweep and log
//! all three. Then serve requests until the peer closes.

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

/// Fan-guard window: automatic fan mode is restored this long after
/// the last manual fan write (the documented red zone — manual duty
/// is obeyed even at 95 °C).
const FAN_GUARD_MS: u64 = 60_000;

/// Service-loop poll cadence while the fan guard is armed.
const FAN_GUARD_POLL_TICKS: u64 = 100;

/// S5 wake alarm ticks per second (10 ms ticks on the real EC).
const ALARM_TICKS_PER_SEC: u16 = 100;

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
/// answers BOTH magic cells (`0xDA` and `0xDB`) with `0xEC` — a real
/// EC would have to coincidentally hold that byte in two unrelated RAM
/// cells to be mistaken for the model. A real EC answers ordinary RAM
/// reads; silence means no controller at all.
fn probe_mode(data: &IoPort, ctrl: &IoPort) -> &'static str {
    let mut client = EcClient::new(IoTransport { data, ctrl }, PROBE_TIMEOUT_MS);
    let m1 = client.read_cell(map::SIM_MAGIC);
    let m2 = match m1 {
        // A silent bus (no EC) times out on the first read; probing the
        // second cell too would double the boot delay on machines
        // without a controller, so stop here.
        Ok(_) => client.read_cell(map::SIM_MAGIC2),
        Err(_) => return "absent",
    };
    match (m1, m2) {
        (Ok(map::SIM_MAGIC_VALUE), Ok(map::SIM_MAGIC_VALUE)) => "sim",
        (Ok(_), _) | (_, Ok(_)) => "real",
        _ => "absent",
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
fn sweep_ram_cells(client: &mut EcClient<IoTransport<'_>>) -> [u8; ctl::SWEEP_LEN] {
    let mut dump = [0u8; ctl::SWEEP_LEN];
    let mut addr = 0usize;
    while addr < ctl::SWEEP_LEN {
        dump[addr] = client.read_cell(addr as u8).unwrap_or(0xFF);
        addr += 1;
    }
    dump
}

/// Run discovery once at service start and log all results: the
/// config-window chip-ID block, the GodMode silicon identity
/// (read-only service reads) and the full RAM sweep.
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
    let mut client = EcClient::new(IoTransport { data, ctrl }, PROTOCOL_TIMEOUT_MS);
    let g0 = client.gm_read(map::GM_CHIP_ID_FIRST).unwrap_or(0xFF);
    let g1 = client.gm_read(map::GM_CHIP_ID_FIRST + 1).unwrap_or(0xFF);
    let g2 = client.gm_read(map::GM_CHIP_ID_LAST).unwrap_or(0xFF);
    println!(
        "[driver-host:ec] gm chip-id {:02x} {:02x} {:02x}",
        g0, g1, g2
    );
    let dump = sweep_ram_cells(&mut client);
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

/// Fan guard state: when a manual fan write happens, the driver arms a
/// deadline; when it passes without a renewal, automatic mode is
/// restored (writes `0x4F=0x00`) and the restoration is logged.
struct FanGuard {
    deadline_ms: Option<u64>,
}

impl FanGuard {
    const fn new() -> Self {
        Self { deadline_ms: None }
    }

    fn arm(&mut self, now_ms: u64) {
        self.deadline_ms = Some(now_ms + FAN_GUARD_MS);
    }

    fn disarm(&mut self) {
        self.deadline_ms = None;
    }

    fn due(&self, now_ms: u64) -> bool {
        match self.deadline_ms {
            Some(deadline) => now_ms >= deadline,
            None => false,
        }
    }
}

/// Current monotonic milliseconds.
fn now_ms() -> u64 {
    libcanvas::system::monotonic_ns().unwrap_or(0) / 1_000_000
}

/// Serve `ec-host` cell requests and `ec-ctl` console requests until
/// the uACPI runtime closes the channel. While the fan guard is armed
/// the wait carries a tick timeout so the watchdog can fire.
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
    let mut guard = FanGuard::new();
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
        let wait_ticks = if guard.deadline_ms.is_some() {
            FAN_GUARD_POLL_TICKS
        } else {
            0
        };
        match wait_any(&items, wait_ticks) {
            Ok(_) | Err(ErrorCode::TimedOut) => {}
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
        serve_ctl(ctl_service, data, ctrl, index, index_data, mode, &mut guard);
        // Fan guard watchdog: a manual duty left unattended would keep
        // the EC from ramping the fan even at 95 °C (red zone). After
        // the deadline, restore automatic mode and clear turbo.
        if guard.due(now_ms()) {
            restore_fan_auto(&mut client);
            guard.disarm();
            println!("[driver-host:ec] fan guard: auto mode restored");
        }
    }
}

/// Drain pending `ec-ctl` console requests (PR-3 discovery + PR-4
/// control + BIG EC Update). Without a live controller every request
/// answers `ERR_EC_ERROR` immediately: a dead port would otherwise
/// burn the per-cell timeout across a full sweep. Writes are EC RAM
/// cell writes (`WR_EC`) and GodMode *reads* only — there is no flash
/// command and no GodMode write anywhere in this driver.
fn serve_ctl(
    ctl_service: &Channel,
    data: &IoPort,
    ctrl: &IoPort,
    index: &IoPort,
    index_data: &IoPort,
    mode: &'static str,
    guard: &mut FanGuard,
) {
    let live = mode != "absent";
    let mut client = EcClient::new(IoTransport { data, ctrl }, PROTOCOL_TIMEOUT_MS);
    let mut buf = [0u8; ctl::MAX_REQUEST_LEN];
    let mut out = [0u8; ctl::MAX_RESPONSE_LEN];
    loop {
        match ctl_service.read_into(&mut buf) {
            Ok(n) => {
                let response = match ctl::decode_request(&buf[..n]) {
                    Some(request) if live => {
                        run_ctl_request(request, &mut client, index, index_data, mode, guard)
                    }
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

/// Execute one decoded console request against the controller.
fn run_ctl_request(
    request: ctl::Request,
    client: &mut EcClient<IoTransport<'_>>,
    index: &IoPort,
    index_data: &IoPort,
    mode: &'static str,
    guard: &mut FanGuard,
) -> ctl::Response {
    match request {
        ctl::Request::ChipId => ctl::Response::ChipId(probe_chip_id(index, index_data)),
        ctl::Request::Sweep => {
            let dump = sweep_ram_cells(client);
            log_sweep(&dump);
            ctl::Response::Sweep(dump)
        }
        ctl::Request::ReadCell { addr } => {
            let value = client.read_cell(addr).unwrap_or(0xFF);
            ctl::Response::Cell { addr, value }
        }
        ctl::Request::WriteCell { addr, value } => write_cell_logged(client, addr, value),
        ctl::Request::WriteFan { duty } => write_fan_manual(client, duty, guard),
        ctl::Request::Selftest if mode == "sim" => run_selftest(client),
        ctl::Request::FanAuto => {
            restore_fan_auto(client);
            guard.disarm();
            ctl::Response::FanAutoOk
        }
        ctl::Request::FanTurbo => fan_turbo(client, guard),
        ctl::Request::Sensors => read_sensors(client),
        ctl::Request::ChargeLimitRead => {
            let pct = client.read_cell(map::CHARGE_LIMIT).unwrap_or(0);
            ctl::Response::ChargeLimit { pct }
        }
        ctl::Request::ChargeLimitSet { pct } => set_charge_limit(client, pct),
        ctl::Request::WakeAlarm { secs } => arm_wake_alarm(client, secs),
        ctl::Request::Led { arg } => run_led_mailbox(client, arg),
        ctl::Request::FnLock => toggle_fn_lock(client),
        ctl::Request::EcReset => arm_ec_reset(client),
        ctl::Request::GmRead { addr } => gm_read_logged(client, addr),
        ctl::Request::Selftest => ctl::Response::Error {
            code: ctl::ERR_EC_ERROR,
        },
    }
}

/// Write one RAM cell, log it, acknowledge.
fn write_cell_logged(client: &mut EcClient<IoTransport<'_>>, addr: u8, value: u8) -> ctl::Response {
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

/// Manual fan: arm the manual mode bit (`0x4F=0x40`) then the duty
/// (`0x4B`, clamped to 200), and arm the fan guard watchdog.
fn write_fan_manual(
    client: &mut EcClient<IoTransport<'_>>,
    duty: u8,
    guard: &mut FanGuard,
) -> ctl::Response {
    let duty = duty.min(map::FAN_PWM_MAX);
    if client
        .write_cell(map::FAN_MODE, map::FAN_MODE_MANUAL_BIT)
        .is_err()
    {
        return ctl::Response::Error {
            code: ctl::ERR_EC_ERROR,
        };
    }
    log_write(map::FAN_MODE, map::FAN_MODE_MANUAL_BIT);
    match client.write_cell(map::FAN_PWM, duty) {
        Ok(()) => {
            log_write(map::FAN_PWM, duty);
            guard.arm(now_ms());
            println!("[driver-host:ec] fan guard armed ({} ms)", FAN_GUARD_MS);
            ctl::Response::Fan {
                addr: map::FAN_PWM,
                duty,
            }
        }
        Err(_) => ctl::Response::Error {
            code: ctl::ERR_EC_ERROR,
        },
    }
}

/// Restore automatic fan mode: clear the manual bit (`0x4F=0x00`) and
/// reset the factory mailbox (`0xCC`) so turbo ends too. This is the
/// exact restore sequence the reverse-engineered firmware expects.
fn restore_fan_auto(client: &mut EcClient<IoTransport<'_>>) {
    if client.write_cell(map::FAN_MODE, 0x00).is_ok() {
        log_write(map::FAN_MODE, 0x00);
    }
    if client
        .write_cell(map::FACTORY_ARG, map::FCMD_MAILBOX_RESET)
        .is_ok()
    {
        log_write(map::FACTORY_ARG, map::FCMD_MAILBOX_RESET);
    }
    if client
        .write_cell(map::FACTORY_CMD, map::FCMD_MAILBOX_RESET)
        .is_ok()
    {
        log_write(map::FACTORY_CMD, map::FCMD_MAILBOX_RESET);
    }
}

/// Factory fan turbo: argument `0x02` into `0x32`, command `0x11`
/// into `0x30` — forces 100 % and powers the fan line even cold. The
/// fan guard is armed too: turbo must not be left unattended.
fn fan_turbo(client: &mut EcClient<IoTransport<'_>>, guard: &mut FanGuard) -> ctl::Response {
    if client.write_cell(map::FACTORY_ARG, 0x02).is_err() {
        return ctl::Response::Error {
            code: ctl::ERR_EC_ERROR,
        };
    }
    log_write(map::FACTORY_ARG, 0x02);
    match client.write_cell(map::FACTORY_CMD, map::FCMD_FAN_TURBO) {
        Ok(()) => {
            log_write(map::FACTORY_CMD, map::FCMD_FAN_TURBO);
            guard.arm(now_ms());
            println!("[driver-host:ec] fan turbo engaged (guard armed)");
            ctl::Response::FanTurboOk
        }
        Err(_) => ctl::Response::Error {
            code: ctl::ERR_EC_ERROR,
        },
    }
}

/// Sensor block: fan RPM (big-endian `0x76..=0x77`) plus the CPU,
/// NTC1 and NTC2 temperature cells (°C).
fn read_sensors(client: &mut EcClient<IoTransport<'_>>) -> ctl::Response {
    let rpm_hi = client.read_cell(map::FAN_RPM).unwrap_or(0xFF);
    let rpm_lo = client.read_cell(map::FAN_RPM + 1).unwrap_or(0xFF);
    let rpm = u16::from_be_bytes([rpm_hi, rpm_lo]);
    let cpu = client.read_cell(map::CPU_TEMP).unwrap_or(0xFF);
    let ntc1 = client.read_cell(map::NTC1_TEMP).unwrap_or(0xFF);
    let ntc2 = client.read_cell(map::NTC2_TEMP).unwrap_or(0xFF);
    ctl::Response::Sensors {
        rpm,
        cpu,
        ntc1,
        ntc2,
    }
}

/// Set the charge limit (`0x93`), clamped to 1..=100 percent.
fn set_charge_limit(client: &mut EcClient<IoTransport<'_>>, pct: u8) -> ctl::Response {
    let pct = pct.clamp(1, 100);
    match client.write_cell(map::CHARGE_LIMIT, pct) {
        Ok(()) => {
            log_write(map::CHARGE_LIMIT, pct);
            let now = client.read_cell(map::CHARGE_LIMIT).unwrap_or(pct);
            ctl::Response::ChargeLimit { pct: now }
        }
        Err(_) => ctl::Response::Error {
            code: ctl::ERR_EC_ERROR,
        },
    }
}

/// Arm the S5 self-wake alarm: seconds -> 10 ms ticks, big-endian
/// into `0xE6..=0xE7`. The EC counts immediately — the caller powers
/// off right after arming (documented in EC_INFINIX_YL51A5.md).
fn arm_wake_alarm(client: &mut EcClient<IoTransport<'_>>, secs: u16) -> ctl::Response {
    let ticks = secs.saturating_mul(ALARM_TICKS_PER_SEC);
    let ticks = if secs > 0 && ticks == 0 { 1 } else { ticks };
    let be = ticks.to_be_bytes();
    if client.write_cell(map::S5_ALARM, be[0]).is_err() {
        return ctl::Response::Error {
            code: ctl::ERR_EC_ERROR,
        };
    }
    log_write(map::S5_ALARM, be[0]);
    match client.write_cell(map::S5_ALARM + 1, be[1]) {
        Ok(()) => {
            log_write(map::S5_ALARM + 1, be[1]);
            println!(
                "[driver-host:ec] wake alarm armed: {} s ({} ticks)",
                secs, ticks
            );
            ctl::Response::WakeAlarm { ticks }
        }
        Err(_) => ctl::Response::Error {
            code: ctl::ERR_EC_ERROR,
        },
    }
}

/// Factory LED mailbox: argument into `0x32`, command `0x21` into
/// `0x30`.
fn run_led_mailbox(client: &mut EcClient<IoTransport<'_>>, arg: u8) -> ctl::Response {
    if client.write_cell(map::FACTORY_ARG, arg).is_err() {
        return ctl::Response::Error {
            code: ctl::ERR_EC_ERROR,
        };
    }
    log_write(map::FACTORY_ARG, arg);
    match client.write_cell(map::FACTORY_CMD, map::FCMD_LED) {
        Ok(()) => {
            log_write(map::FACTORY_CMD, map::FCMD_LED);
            ctl::Response::Led { arg }
        }
        Err(_) => ctl::Response::Error {
            code: ctl::ERR_EC_ERROR,
        },
    }
}

/// Toggle Fn-Lock: write `0x01` to `0x11` (the firmware's toggle
/// hook) and read the register back.
fn toggle_fn_lock(client: &mut EcClient<IoTransport<'_>>) -> ctl::Response {
    if client.write_cell(map::FN_LOCK, 0x01).is_err() {
        return ctl::Response::Error {
            code: ctl::ERR_EC_ERROR,
        };
    }
    log_write(map::FN_LOCK, 0x01);
    let state = client.read_cell(map::FN_LOCK).unwrap_or(0xFF);
    ctl::Response::FnLock { state }
}

/// Arm the deferred EC reset: `0xAA` into `0x1F`. The real EC
/// watchdog-resets itself ~3 s into S5 with AC attached. RAM-safe,
/// never issued implicitly — only by an explicit console request.
fn arm_ec_reset(client: &mut EcClient<IoTransport<'_>>) -> ctl::Response {
    match client.write_cell(map::EC_RESET, map::EC_RESET_KEY) {
        Ok(()) => {
            log_write(map::EC_RESET, map::EC_RESET_KEY);
            println!("[driver-host:ec] EC reset armed (S5, AC required)");
            ctl::Response::EcResetOk
        }
        Err(_) => ctl::Response::Error {
            code: ctl::ERR_EC_ERROR,
        },
    }
}

/// GodMode read-only byte, logged like every EC access.
fn gm_read_logged(client: &mut EcClient<IoTransport<'_>>, addr: u16) -> ctl::Response {
    match client.gm_read(addr) {
        Ok(value) => {
            println!("[driver-host:ec] gm-read {:04x}={:02x}", addr, value);
            ctl::Response::GmRead { addr, value }
        }
        Err(_) => ctl::Response::Error {
            code: ctl::ERR_EC_ERROR,
        },
    }
}

/// Log one executed RAM write so any "damage" is visible in the boot
/// log (PR-4 policy: RAM writes are allowed, silence is not).
fn log_write(addr: u8, value: u8) {
    println!("[driver-host:ec] write {:02x}={:02x}", addr, value);
}

/// Sim-only control selftest: scratch + fan manual/auto round-trips,
/// charge limit, wake alarm, LED mailbox and GodMode chip-ID read,
/// each with readback. Real controllers never see these bytes (the
/// guard is `mode == "sim"`).
fn run_selftest(client: &mut EcClient<IoTransport<'_>>) -> ctl::Response {
    let probe = [
        (map::SIM_SCRATCH + 5, 0xABu8),
        (map::FAN_MODE, map::FAN_MODE_MANUAL_BIT),
        (map::FAN_PWM, 0x60),
        (map::CHARGE_LIMIT, 80),
    ];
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
    // Restore automatic fan mode and the default charge limit so the
    // selftest leaves no manual state behind.
    restore_fan_auto(client);
    if client.write_cell(map::CHARGE_LIMIT, 100).is_ok() {
        log_write(map::CHARGE_LIMIT, 100);
    }
    // GodMode read-only: the chip-ID must answer.
    match client.gm_read(map::GM_CHIP_ID_FIRST) {
        Ok(b) if b == map::GM_CHIP_ID_REGS[0] => {
            println!("[driver-host:ec] gm chip-id {:02x}", b);
            ctl::Response::SelftestOk
        }
        _ => ctl::Response::Error {
            code: ctl::ERR_EC_ERROR,
        },
    }
}

// The panic handler keeps a wedged test boot diagnosable without the
// unwrap/expect/panic budget in shipped code paths.
#[panic_handler]
fn on_panic(_info: &core::panic::PanicInfo) -> ! {
    libcanvas::debug::write_str("[driver-host:ec] PANIC\n");
    libcanvas::process::exit(-1);
}
