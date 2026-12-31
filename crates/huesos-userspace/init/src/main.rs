//! # HuesOS userspace init
//!
//! The first userspace process, launched by the kernel after boot. Init now
//! acts as a tiny userspace service launcher: it validates the syscall/IPC
//! basics, then starts DriverManager and the framebuffer terminal as real
//! child processes through the Zircon-like `ProcessCreate` -> `VmarMap` ->
//! `ThreadCreate` -> `ThreadStart` path.

#![no_std]
#![no_main]

mod boot_ui;
mod log;
mod splash;

use boot_ui::BootUi;
use core::panic::PanicInfo;
use huesos_bootux::config::InitConfig;
use huesos_bootux::progress::StageState;
use libcanvas::{Channel, ErrorCode, Process, Vmo};
use log::InitLogger;

macro_rules! init_logln {
    ($logger:expr, $($arg:tt)*) => {{
        $logger.line(format_args!($($arg)*));
    }};
}
pub(crate) use init_logln;

/// Largest BOOTFS image init will read into a stack buffer
/// (`init.hcr` / `services.hcr` / `drivers.hcr`, each ~1-2 KiB shipped).
/// The cap bounds the stack buffer and rejects a corrupt BOOTFS entry
/// claiming an absurd length rather than trusting it.
const MAX_CONFIG_BYTES: usize = 4096;

/// Load boot configuration from BOOTFS, then let the kernel command
/// line override it.
///
/// Ordering matters: the command line is the escape hatch used when a
/// machine will not boot far enough to rebuild an image, so it must win
/// over the file.
fn load_config(logger: &mut InitLogger, bootfs: &Vmo) -> (InitConfig, bool) {
    #[cfg(feature = "boot-selftest")]
    let mut config = InitConfig::new().with_default_stages();
    #[cfg(not(feature = "boot-selftest"))]
    let mut config = InitConfig::new().with_production_stages();
    let mut buf = [0u8; MAX_CONFIG_BYTES];

    // HIVE is the only shipped boot configuration (hard cutover:
    // /etc/init.conf is neither read nor shipped any more). A missing
    // or invalid init.hcr falls back to the built-in defaults; the
    // kernel command line below still overrides everything.
    match find_bootfs_entry(bootfs, b"/etc/init.hcr") {
        Ok(entry) => {
            let len = (entry.len as usize).min(MAX_CONFIG_BYTES);
            match bootfs.read(entry.offset, &mut buf[..len]) {
                Ok(read) if config.parse_hive_image(&buf[..read]) => {
                    init_logln!(logger, "[init] config: /etc/init.hcr ({} bytes)", read);
                }
                _ => {
                    init_logln!(
                        logger,
                        "[init] config: /etc/init.hcr invalid, using defaults"
                    );
                }
            }
        }
        Err(_) => {
            init_logln!(
                logger,
                "[init] config: /etc/init.hcr absent, using defaults"
            );
        }
    }

    // Absent command line is the common case, not an error.
    // The cmdline VMO handle is consumed here; parse the storage
    // kill switch from the same bytes so we do not try to reopen it.
    let mut storage_off = false;
    let cmdline = Vmo::take_init_cmdline();
    match cmdline.read(0, &mut buf) {
        Ok(read) if read > 0 => {
            config.parse_cmdline(&buf[..read], b"init.");
            init_logln!(logger, "[init] config: kernel cmdline applied");
            // Runtime knobs share the cmdline but not the config
            // struct: they live in the kernel, not in init's own
            // presentation settings.
            apply_cmdline_knobs(logger, &buf[..read]);
            storage_off = libcanvas::storage_boot::storage_off_requested(&buf[..read]);
            if buf[..read]
                .split(|byte| byte.is_ascii_whitespace())
                .any(|token| token == b"install.auto=1".as_slice())
            {
                INSTALL_AUTO.store(true, core::sync::atomic::Ordering::Relaxed);
            }
        }
        _ => {}
    }

    config.finish();
    if config.unknown_keys > 0 || config.bad_values > 0 {
        // Never fatal: a typo in a splash colour must not stop a
        // machine from booting. Reported so it stays discoverable.
        init_logln!(
            logger,
            "[init] config: {} unknown key(s), {} bad value(s) ignored",
            config.unknown_keys,
            config.bad_values
        );
    }
    (config, storage_off)
}

/// Launch registry read from `/etc/hives/services.hcr`: an explicit
/// `/services/<name>/critical=false` disables that service's launch.
/// Absent image or keys keep every service enabled (the shipped
/// registry lists all of them critical=true).
struct ServicesRegistry {
    key_broker: bool,
    hived: bool,
    driver_manager: bool,
    terminal: bool,
    shutdown_broker: bool,
}

fn load_services_registry(logger: &mut InitLogger, bootfs: &Vmo) -> ServicesRegistry {
    use huesos_bootux::hive_config::{for_each_hive_value, KIND_BOOL, KIND_INT};

    let enabled_all = || ServicesRegistry {
        key_broker: true,
        hived: true,
        driver_manager: true,
        terminal: true,
        shutdown_broker: true,
    };
    let mut registry = enabled_all();
    let mut buf = [0u8; MAX_CONFIG_BYTES];
    let entry = match find_bootfs_entry(bootfs, b"/etc/hives/services.hcr") {
        Ok(entry) => entry,
        Err(_) => {
            init_logln!(
                logger,
                "[init] services registry: absent, all services enabled"
            );
            return registry;
        }
    };
    if entry.len as usize > buf.len() {
        init_logln!(
            logger,
            "[init] services registry: image too large, all services enabled"
        );
        return registry;
    }
    let read = match bootfs.read(entry.offset, &mut buf[..entry.len as usize]) {
        Ok(n) => n,
        Err(e) => {
            init_logln!(
                logger,
                "[init] services registry: read failed: {}",
                e.as_str()
            );
            return registry;
        }
    };
    let ok = for_each_hive_value(&buf[..read], |path, v| {
        let enabled = match v.kind {
            KIND_BOOL | KIND_INT => v.int_value != 0,
            _ => return,
        };
        match path {
            b"/services/key-broker/critical" => registry.key_broker = enabled,
            b"/services/hived/critical" => registry.hived = enabled,
            b"/services/driver-manager/critical" => registry.driver_manager = enabled,
            b"/services/terminal/critical" => registry.terminal = enabled,
            b"/services/shutdown-broker/critical" => registry.shutdown_broker = enabled,
            _ => {}
        }
    });
    if !ok {
        init_logln!(
            logger,
            "[init] services registry: invalid image, all services enabled"
        );
        return enabled_all();
    }
    for (name, enabled) in [
        ("key-broker", registry.key_broker),
        ("hived", registry.hived),
        ("driver-manager", registry.driver_manager),
        ("terminal", registry.terminal),
        ("shutdown-broker", registry.shutdown_broker),
    ] {
        if !enabled {
            init_logln!(
                logger,
                "[init] services registry: {} disabled (critical=false)",
                name
            );
        }
    }
    registry
}

static DRIVER_MANAGER_ELF: &[u8] = include_bytes!(env!("HUESOS_DRIVER_MANAGER_PATH"));
static TERMINAL_ELF: &[u8] = include_bytes!(env!("HUESOS_TERMINAL_PATH"));
#[cfg(feature = "boot-selftest")]
static FAULT_PROBE_ELF: &[u8] = include_bytes!(env!("HUESOS_FAULT_PROBE_PATH"));
#[cfg(feature = "boot-selftest")]
static DYN_C_SMOKE_ELF: &[u8] = include_bytes!(env!("HUESOS_DYN_C_SMOKE_PATH"));
#[cfg(feature = "boot-selftest")]
static DYN_RUST_SMOKE_ELF: &[u8] = include_bytes!(env!("HUESOS_DYN_RUST_SMOKE_PATH"));
static SHUTDOWN_BROKER_ELF: &[u8] = include_bytes!(env!("HUESOS_SHUTDOWN_BROKER_PATH"));
static KEY_BROKER_ELF: &[u8] = include_bytes!(env!("HUESOS_KEY_BROKER_PATH"));
static HIVED_ELF: &[u8] = include_bytes!(env!("HUESOS_HIVED_PATH"));

/// Simulated-EC test service (PR-1 part 3); embedded only in
/// `HUESOS_EC_SMOKE=1` builds (init `ec-sim` feature).
#[cfg(feature = "ec-sim")]
static EC_SIM_ELF: &[u8] = include_bytes!(env!("HUESOS_EC_SIM_PATH"));

/// I2C-HID touchpad driver, embedded in every image; init launches it when
/// the ACPI archive exposes a DesignWare controller, and the `touchpad-sim`
/// feature additionally launches it against the loopback IoPorts.
#[cfg(feature = "touchpad-image")]
static TOUCHPAD_ELF: &[u8] = include_bytes!(env!("HUESOS_DRIVER_HOST_TOUCHPAD_PATH"));
/// Standalone `cargo build` of init (host tests, format-only builds) has no
/// embedded driver; the ACPI platform path then degrades to "no touchpad".
#[cfg(not(feature = "touchpad-image"))]
static TOUCHPAD_ELF: &[u8] = &[];
static DRIVER_HOST_EC_ELF: &[u8] = include_bytes!(env!("HUESOS_DRIVER_HOST_EC_PATH"));

/// ROADMAP Part I.1: set when the kernel cmdline carries `install.auto=1`.
/// Parsed once from the cmdline VMO during `load_config`; read by
/// `send_hbi_vmo` to ask DriverManager to start the installer unprompted.
static INSTALL_AUTO: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);

const BOOTFS_HEADER_SIZE: u64 = 16;
const BOOTFS_ENTRY_SIZE: u64 = 216;
const BOOTFS_PATH_SIZE: usize = 192;
const BOOTFS_MAGIC: &[u8; 8] = b"HBOOTFS1";

#[derive(Clone, Copy)]
struct BootfsEntry {
    offset: u64,
    len: u64,
}

#[unsafe(no_mangle)]
pub extern "C" fn _start() -> ! {
    let mut logger = InitLogger::new();
    let bootfs = Vmo::take_init_bootfs();
    let acpi_tables = Vmo::take_init_acpi_tables();
    let storage_boot_info = Vmo::take_init_storage_boot_info();
    let acpi_broker = libcanvas::Handle::take_init_acpi_broker();
    let acpi_sci_irq = libcanvas::Handle::take_init_acpi_sci_irq();
    // The unique DeviceLeaseAuthority is consumed here for the platform
    // touchpad lease and then delegated to DriverManager, so the platform
    // device never depends on an unbound resource path.
    let lease_authority = libcanvas::handle::Handle::take_init_device_lease_authority();
    let mut touchpad_platform =
        prepare_touchpad_platform(&mut logger, &acpi_tables, &lease_authority);
    init_logln!(logger, "[init] hello from ring3 userspace, via libcanvas");

    let (config, storage_off) = load_config(&mut logger, &bootfs);
    let mut ui = BootUi::new(&config, &mut logger);
    if ui.log_screen && !logger.enable_framebuffer() {
        init_logln!(logger, "[init] framebuffer log requested but unavailable");
    }

    #[cfg(feature = "boot-selftest")]
    selftests::run_boot_selftests(&mut ui, &mut logger, &bootfs);

    let services = load_services_registry(&mut logger, &bootfs);

    ui.begin(b"key-broker", &mut logger);
    let mut key_broker = if services.key_broker {
        launch_key_broker(&mut logger)
    } else {
        None
    };
    ui.end(
        b"key-broker",
        if key_broker.is_some() {
            StageState::Done
        } else {
            StageState::Failed
        },
        &mut logger,
    );

    // DriverManager launches before hived (was: hived right after
    // key-broker): hived receives a duplicate of the DM registry
    // channel so it can lazily `open:hxfs` for HIVE persistence once
    // hxfs-service appears. DM does not depend on hived at startup
    // (it loads BOOTFS hives directly), so the reorder is safe.
    ui.begin(b"driver-manager", &mut logger);
    let driver_manager = if services.driver_manager {
        launch_service(&mut logger, "driver-manager", DRIVER_MANAGER_ELF)
    } else {
        None
    };
    if driver_manager.is_none() {
        ui.end(b"driver-manager", StageState::Failed, &mut logger);
    }

    // Registry channel pair (DM end + client/terminal end), created
    // here rather than beside the terminal launch so hived can
    // receive a duplicate of the *client* end for lazy `open:hxfs`
    // adoption. The terminal still receives the original end via
    // send_terminal_registry_channel below (shared-bus semantics are
    // the pre-existing registry design: labelled replies, foreign
    // handles dropped by non-owners, clients retry).
    let registry_pair = create_driver_manager_registry_channel(&mut logger, &driver_manager);

    // HIVE daemon: spawned after driver-manager so the registry
    // channel handoff above is possible; its own readiness probe is
    // unchanged (BOOTFS seed first, HXFS adoption is lazy).
    let hived = if services.hived {
        launch_hived(&mut logger, &bootfs, registry_pair.as_ref())
    } else {
        None
    };

    if let Some(manager_channel) = key_broker
        .as_mut()
        .and_then(|(_, _, manager_channel)| manager_channel.take())
    {
        if let Some((_, dm_channel)) = &driver_manager {
            match dm_channel
                .write_handle(b"key-broker:manager-channel", manager_channel.into_handle())
            {
                Ok(()) => init_logln!(
                    logger,
                    "[init] delegated unique KeyBroker authority to DriverManager"
                ),
                Err((error, _handle)) => init_logln!(
                    logger,
                    "[init] KeyBroker authority transfer failed: {}",
                    error.as_str()
                ),
            }
        }
    }

    // Delegate the unique PciConfigMint authority (AP-8) to
    // DriverManager; it mints generation-bound, read-only configuration
    // capabilities for the supervised PCI Manager on every (re)start.
    // The handle carries no DUPLICATE right: this transfer is the only
    // path the authority ever takes out of `init`.
    if let Some((_, dm_channel)) = &driver_manager {
        let mint = libcanvas::handle::Handle::take_init_config_mint();
        match dm_channel.write_handle(b"pci-config-mint:manager-authority", mint) {
            Ok(()) => init_logln!(
                logger,
                "[init] delegated unique PciConfigMint authority to DriverManager"
            ),
            Err((error, _handle)) => init_logln!(
                logger,
                "[init] config mint authority transfer failed: {}",
                error.as_str()
            ),
        }
        match dm_channel.write_handle(b"pci-lease-auth", lease_authority) {
            Ok(()) => init_logln!(
                logger,
                "[init] delegated DeviceLeaseAuthority to DriverManager"
            ),
            Err((error, _handle)) => init_logln!(
                logger,
                "[init] device lease authority transfer failed: {}",
                error.as_str()
            ),
        }
    }

    if let Some((_, channel)) = &driver_manager {
        ui.wait_ready(b"driver-manager", channel, &mut logger);
        // Storage is a distinct stage because it is the long pole of the
        // boot: NVMe enumeration plus the Hxfs mount dominates, and the
        // handoff below is what makes it start.
        ui.begin(b"storage", &mut logger);
        // The handoff occupies the first quarter of the stage and the
        // work it triggers occupies the rest. Progress is monotonic, so
        // these must not overlap DriverManager's own reports, which
        // start at 30.
        // Send storage boot-info (DMA pool + kill switch) before BOOTFS
        // so DriverManager knows `storage_off` before launching pci-manager.
        send_storage_boot_info_vmo(&mut logger, channel, &storage_boot_info);
        if storage_off {
            let _ = channel.write(b"storage:off");
        }
        ui.step(b"storage", 5);
        send_bootfs_vmo(&mut logger, channel, &bootfs);
        // ROADMAP Part I.1: expose the verified HBI (and the install.auto
        // request) so DriverManager can launch /bin/install.elf.
        send_hbi_vmo(&mut logger, channel);
        ui.step(b"storage", 10);
        send_acpi_tables_vmo(&mut logger, channel, &acpi_tables);
        launch_touchpad_platform(&mut logger, &mut touchpad_platform, channel);
        ui.step(b"storage", 15);
        send_acpi_broker(&mut logger, channel, acpi_broker);
        send_acpi_sci_irq(&mut logger, channel, acpi_sci_irq);
        ui.step(b"storage", 20);
        send_manifest_grants(&mut logger, channel, &bootfs, "input-host");
        ui.step(b"storage", 25);
        let nvme_dma_ok = send_boot_dma_pool_grant(&mut logger, channel, &storage_boot_info);
        if storage_off {
            // Kernel already skipped storage and pci-manager leaves NVMe unbound.
            init_logln!(logger, "[init] storage disabled by init.storage=off");
            ui.end(b"storage", StageState::Skipped, &mut logger);
        } else if !nvme_dma_ok {
            // No DMA pool available for NVMe.
            ui.end(b"storage", StageState::Skipped, &mut logger);
        }
        // The stage deliberately stays open here. Handing over the
        // grants is where DriverManager's work *starts*: it then
        // enumerates the NVMe controller, mounts Hxfs and brings the
        // filesystem service online, which is the longest stretch of
        // the boot. Closing the stage now would fill a quarter of the
        // bar and then show nothing for several seconds. DriverManager
        // reports the rest over this same channel and closes the stage
        // with `storage:ready`.
    }

    // DriverManager owns the isolated ACPI manager launch because it receives
    // both the immutable table archive and the unique broker capability over
    // its bootstrap channel. Launching a second ACPI manager directly from init
    // would strand that process without its required handles.

    // Launch shutdown-broker: the userspace capability owner for
    // atomic halt (Fuchsia-style inversion of control, see
    // docs/ARCHITECTURE_ROADMAP.md §3). Init mints two Resources
    // (IoPort 0x64 + PowerControl), transfers them to the broker, and
    // marks the broker critical so a broker crash before it delivers
    // the halt triggers the kernel-side critical-exit fallback.
    ui.begin(b"shutdown-broker", &mut logger);
    let shutdown_broker = if services.shutdown_broker {
        launch_shutdown_broker(&mut logger)
    } else {
        None
    };
    ui.end(
        b"shutdown-broker",
        if shutdown_broker.is_some() {
            StageState::Done
        } else {
            StageState::Failed
        },
        &mut logger,
    );

    // EC simulator (test boots only; embedded when built with
    // HUESOS_EC_SMOKE=1). Quiet launch: no boot-bar stage, because
    // production images intentionally omit the service.
    #[cfg(feature = "ec-sim")]
    let _ = launch_ec_sim(&mut logger);

    // I2C-HID touchpad smoke (test boots only; embedded when built with
    // HUESOS_TOUCHPAD_SMOKE=1). Quiet launch, same contract as ec-sim.
    #[cfg(feature = "touchpad-sim")]
    let _ = launch_touchpad_sim(&mut logger);

    // Userspace EC driver (PR-2): owns IoPort 0x62/0x66 and serves the
    // uACPI runtime's EmbeddedControl OpRegion accesses so native DSDT
    // battery methods (_BIF/_BST) run unchanged. After launch_ec_sim
    // returned, the test suite has released the ports, so the mint
    // below cannot race it.
    launch_driver_host_ec(&mut logger, &driver_manager);

    ui.begin(b"terminal", &mut logger);
    let terminal = if services.terminal {
        launch_dynamic_service(&mut logger, "terminal", TERMINAL_ELF, &bootfs)
    } else {
        None
    };
    if terminal.is_none() {
        ui.end(b"terminal", StageState::Failed, &mut logger);
    }
    if let Some((_, channel)) = &terminal {
        ui.wait_ready(b"terminal", channel, &mut logger);
    }

    // Stages DriverManager drives (storage) are still in flight; pump
    // its channel until they settle so the last frame the user sees is
    // a finished bar rather than one frozen mid-way.
    if let Some((_, channel)) = &driver_manager {
        ui.drain(channel, &mut logger);
    }

    // Final frame while init still owns the display, then hand the
    // screen over. Anything drawn after this point would fight the
    // terminal for the framebuffer.
    ui.finish(&mut logger);
    let boot_failed = ui.any_failed();
    init_logln!(
        logger,
        "[init] framebuffer handoff: terminal owns the display"
    );
    logger.release_framebuffer();
    drop(ui);

    // The kernel installs exactly one `FrameDraw` handle in init and `Handle`
    // closes its table entry on drop. Take that single owner once, here, and
    // keep it alive for the rest of init's life: every graphics consumer
    // (terminal, doom, ...) is onboarded by duplicating it. Taking it inside
    // the hand-off helper instead closed the slot together with the helper's
    // local wrapper, so the *second* consumer got `bad handle`, had no
    // framebuffer authority at all, and Doom rendered nothing.
    let frame_draw = libcanvas::handle::Handle::take_init_frame_draw();

    if let Some((_, channel)) = &terminal {
        send_terminal_registry_channel(&mut logger, channel, registry_pair);
        if let Ok(bootfs_dup) = bootfs.duplicate(
            libcanvas::rights::READ | libcanvas::rights::TRANSFER | libcanvas::rights::DUPLICATE,
        ) {
            if let Err((error, _)) = channel.write_handle(b"bootfs-ro", bootfs_dup.into_handle()) {
                init_logln!(
                    logger,
                    "[init] bootfs-ro transfer to terminal failed: {}",
                    error.as_str()
                );
            }
        }
        // The screen handoff above stops init's own drawing; from this
        // point the terminal must be able to blit on its own. Deliver
        // the FrameDraw duplicate after the final frame is on screen so
        // the first pixels the terminal presents do not race init's
        // last present.
        send_frame_draw_capability(&mut logger, channel, "terminal", &frame_draw);

        // Boot gate: a *second* graphics consumer (doom) must still be able to
        // duplicate the same installed handle. A one-shot handoff used to close
        // the slot right after the terminal and nothing in the boot path
        // noticed until someone actually launched Doom by hand.
        #[cfg(feature = "boot-selftest")]
        match frame_draw.duplicate(
            libcanvas::rights::DUPLICATE
                | libcanvas::rights::TRANSFER
                | libcanvas::rights::READ
                | libcanvas::rights::WRITE,
        ) {
            Ok(probe) => {
                drop(probe);
                init_logln!(logger, "[init] FrameDraw duplicate self-check OK");
            }
            Err(error) => init_logln!(
                logger,
                "[init] FrameDraw duplicate self-check FAILED: {}",
                error.as_str()
            ),
        }
    }

    if boot_failed {
        init_logln!(logger, "[init] boot completed with stage failures");
    }

    // Stage E.2: emit the kernel's structured observation records on the
    // serial console as hex in test builds, so an off-target collector gets the
    // machine readable channel alongside the text trace from the same capture.
    // `tools/observation-decode.py` turns these lines back into records.
    #[cfg(feature = "boot-selftest")]
    dump_observation_records(&mut logger);
    init_logln!(
        logger,
        "[init] service launch complete; parking as init supervisor"
    );
    let mut supervisor_message = [0u8; 64];
    let mut doom_process: Option<Process> = None;
    let mut pending_doom_audio: Option<Channel> = None;
    loop {
        let _keep_services_alive = (&driver_manager, &key_broker, &hived);
        if let Some((_, channel)) = &terminal {
            match channel.read_optional_handle(&mut supervisor_message) {
                Ok((n, None)) if &supervisor_message[..n] == b"system:shutdown" => {
                    init_logln!(logger, "[init] terminal requested orderly shutdown");
                    let (s5_valid, typa, typb) = quiesce_driver_manager(
                        driver_manager.as_ref().map(|(_, ch)| ch),
                        true,
                        &mut logger,
                    );
                    if let Some((_, broker_channel)) = &shutdown_broker {
                        let mut cmd = [0u8; 11];
                        cmd[..9].copy_from_slice(b"poweroff:");
                        cmd[9] = (u8::from(s5_valid) << 7) | (typa & 0x7);
                        cmd[10] = typb & 0x7;
                        if let Err(error) = broker_channel.write(&cmd) {
                            init_logln!(
                                logger,
                                "[init] shutdown-broker forward failed: {}; falling back",
                                error.as_str()
                            );
                            fallback_legacy_shutdown(&mut logger);
                        }
                    } else {
                        init_logln!(
                            logger,
                            "[init] shutdown-broker unavailable; using legacy SystemShutdown"
                        );
                        fallback_legacy_shutdown(&mut logger);
                    }
                }
                Ok((n, None)) if &supervisor_message[..n] == b"system:reboot" => {
                    init_logln!(logger, "[init] terminal requested system reboot");
                    let _ = quiesce_driver_manager(
                        driver_manager.as_ref().map(|(_, ch)| ch),
                        false,
                        &mut logger,
                    );
                    if let Some((_, broker_channel)) = &shutdown_broker {
                        if let Err(error) = broker_channel.write(b"reboot") {
                            init_logln!(
                                logger,
                                "[init] shutdown-broker reboot forward failed: {}; falling back",
                                error.as_str()
                            );
                            fallback_legacy_shutdown(&mut logger);
                        }
                    } else {
                        fallback_legacy_shutdown(&mut logger);
                    }
                }
                Ok((n, Some(handle))) if &supervisor_message[..n] == b"system:doom-audio" => {
                    pending_doom_audio = Some(Channel::from_handle(handle));
                }
                Ok((n, Some(handle))) if &supervisor_message[..n] == b"system:launch-doom" => {
                    if doom_process.is_none() {
                        doom_process = launch_doom(
                            &mut logger,
                            channel,
                            Channel::from_handle(handle),
                            pending_doom_audio.take(),
                            &bootfs,
                            &frame_draw,
                        );
                    } else {
                        pending_doom_audio = None;
                        init_logln!(logger, "[init] Doom is already running");
                        let _ = channel.write(b"doom:error:busy");
                    }
                }
                Ok(_) | Err(ErrorCode::ShouldWait) | Err(ErrorCode::TimedOut) => {}
                Err(error) => init_logln!(
                    logger,
                    "[init] terminal supervisor channel error: {}",
                    error.as_str()
                ),
            }

            let doom_exit = doom_process
                .as_ref()
                .and_then(|process| process.poll_exit().ok().flatten());
            if let Some(code) = doom_exit {
                init_logln!(logger, "[init] Doom exited with status {}", code);
                doom_process = None;
                let _ = channel.write(b"doom:exited");
            }
        }
        if let Some((_, channel)) = &terminal {
            let item = [libcanvas::WaitItem::new(
                channel.handle().raw(),
                libcanvas::Signals::READABLE | libcanvas::Signals::PEER_CLOSED,
                0,
            )];
            let timeout_ticks = if doom_process.is_some() { 5 } else { 0 };
            if let Err(err) = libcanvas::wait_any(&item, timeout_ticks) {
                if err != ErrorCode::TimedOut {
                    libcanvas::system::sleep_ms(10);
                }
            }
        } else {
            libcanvas::system::sleep_ms(if doom_process.is_some() { 50 } else { 250 });
        }
    }
}

fn launch_doom(
    logger: &mut InitLogger,
    terminal: &Channel,
    keyboard: Channel,
    audio: Option<Channel>,
    bootfs: &Vmo,
    frame_draw: &libcanvas::handle::Handle,
) -> Option<Process> {
    init_logln!(logger, "[init] launching DoomGeneric/Freedoom from BOOTFS");
    let result = (|| -> libcanvas::Result<Process> {
        let doom = find_bootfs_entry(bootfs, b"/bin/doom.elf")?;
        let wad = find_bootfs_entry(bootfs, b"/data/freedoom1.wad")?;
        let (process, bootstrap) =
            libcanvas::process::spawn_elf_from_vmo("doom", bootfs, doom.offset, doom.len)?;
        init_logln!(logger, "[init] Doom process created; passing capabilities");
        bootstrap
            .write_handle(b"keyboard", keyboard.into_handle())
            .map_err(|(error, _handle)| error)?;

        if let Some(audio_ch) = audio {
            let _ = bootstrap.write_handle(b"audio", audio_ch.into_handle());
        }

        let wad_vmo = bootfs.duplicate(libcanvas::rights::READ | libcanvas::rights::TRANSFER)?;
        let mut metadata = [0u8; 20];
        metadata[..4].copy_from_slice(b"wad\0");
        metadata[4..12].copy_from_slice(&wad.offset.to_le_bytes());
        metadata[12..20].copy_from_slice(&wad.len.to_le_bytes());
        bootstrap
            .write_handle(&metadata, wad_vmo.into_handle())
            .map_err(|(error, _handle)| error)?;

        // Doom renders fullscreen and would otherwise blit with the
        // init-only FrameDraw slot (AccessDenied on every frame, exactly
        // the frozen-screen failure mode). It receives its own duplicate
        // like the terminal did at handoff.
        send_frame_draw_capability(logger, &bootstrap, "doom", frame_draw);
        init_logln!(logger, "[init] Doom keyboard, WAD VMO and FrameDraw passed");
        terminal.write(b"doom:started")?;
        Ok(process)
    })();
    match result {
        Ok(process) => Some(process),
        Err(error) => {
            init_logln!(logger, "[init] Doom launch failed: {}", error.as_str());
            let _ = terminal.write(b"doom:error");
            None
        }
    }
}

fn send_bootfs_vmo(logger: &mut InitLogger, dm_bootstrap: &Channel, bootfs: &Vmo) {
    let duplicate = bootfs.duplicate(
        libcanvas::rights::READ | libcanvas::rights::DUPLICATE | libcanvas::rights::TRANSFER,
    );
    let Ok(vmo) = duplicate else {
        init_logln!(logger, "[init] failed to duplicate HBI BOOTFS VMO");
        return;
    };
    match dm_bootstrap.write_handle(b"bootfs-vmo", vmo.into_handle()) {
        Ok(()) => init_logln!(logger, "[init] passed HBI BOOTFS VMO to DriverManager"),
        Err((e, _handle)) => {
            init_logln!(logger, "[init] failed to pass BOOTFS VMO: {}", e.as_str())
        }
    }
}

fn send_acpi_tables_vmo(logger: &mut InitLogger, dm_bootstrap: &Channel, tables: &Vmo) {
    let duplicate = tables.duplicate(
        libcanvas::rights::READ
            | libcanvas::rights::MAP
            | libcanvas::rights::DUPLICATE
            | libcanvas::rights::TRANSFER,
    );
    let Ok(vmo) = duplicate else {
        init_logln!(logger, "[init] ACPI table archive unavailable");
        return;
    };
    match dm_bootstrap.write_handle(b"acpi-tables-vmo", vmo.into_handle()) {
        Ok(()) => init_logln!(logger, "[init] passed ACPI table archive to DriverManager"),
        Err((e, _handle)) => {
            init_logln!(logger, "[init] failed to pass ACPI archive: {}", e.as_str())
        }
    }
}

/// ROADMAP Part I.1: hand the complete verified HBI image to DriverManager
/// so it can pass a duplicate to `/bin/install.elf` (UEFI/NVMe installer).
fn send_hbi_vmo(logger: &mut InitLogger, dm_bootstrap: &Channel) {
    let hbi = libcanvas::vmo::Vmo::take_init_hbi();
    let duplicate = hbi.duplicate(
        libcanvas::rights::READ | libcanvas::rights::DUPLICATE | libcanvas::rights::TRANSFER,
    );
    let Ok(vmo) = duplicate else {
        init_logln!(logger, "[init] verified HBI VMO not installed");
        return;
    };
    match dm_bootstrap.write_handle(b"hbi-vmo", vmo.into_handle()) {
        Ok(()) => init_logln!(logger, "[init] passed verified HBI VMO to DriverManager"),
        Err((e, _handle)) => {
            init_logln!(logger, "[init] failed to pass HBI VMO: {}", e.as_str())
        }
    }
    if INSTALL_AUTO.load(core::sync::atomic::Ordering::Relaxed) {
        let _ = dm_bootstrap.write(b"install:auto");
        init_logln!(logger, "[init] install.auto requested");
    }
}

fn send_acpi_broker(logger: &mut InitLogger, dm_bootstrap: &Channel, broker: libcanvas::Handle) {
    match dm_bootstrap.write_handle(b"acpi-broker", broker) {
        Ok(()) => init_logln!(logger, "[init] transferred ACPI broker capability"),
        Err((error, _handle)) => init_logln!(
            logger,
            "[init] failed to transfer ACPI broker: {}",
            error.as_str()
        ),
    }
}

fn send_acpi_sci_irq(logger: &mut InitLogger, dm_bootstrap: &Channel, irq: libcanvas::Handle) {
    match dm_bootstrap.write_handle(b"acpi-sci-irq", irq) {
        Ok(()) => init_logln!(logger, "[init] transferred firmware SCI IRQ resource"),
        Err((error, _handle)) => {
            init_logln!(
                logger,
                "[init] firmware SCI IRQ resource unavailable: {}",
                error.as_str()
            );
            let _ = dm_bootstrap.write(b"acpi-sci-unavailable");
        }
    }
}

fn send_storage_boot_info_vmo(logger: &mut InitLogger, dm_bootstrap: &Channel, storage: &Vmo) {
    let duplicate = storage.duplicate(
        libcanvas::rights::READ | libcanvas::rights::DUPLICATE | libcanvas::rights::TRANSFER,
    );
    let Ok(vmo) = duplicate else {
        init_logln!(logger, "[init] storage boot-info VMO unavailable");
        return;
    };
    match dm_bootstrap.write_handle(b"storage-boot-vmo", vmo.into_handle()) {
        Ok(()) => init_logln!(
            logger,
            "[init] passed storage boot-info VMO to DriverManager"
        ),
        Err((error, _handle)) => init_logln!(
            logger,
            "[init] failed to pass storage boot-info VMO: {}",
            error.as_str()
        ),
    }
}

/// Read a driver manifest from BOOTFS, mint the kernel-side `Resource`
/// capabilities it declares, and transfer each handle to driver-manager
/// via its bootstrap channel. The wire label carries the metadata
/// driver-manager needs to know what to do with each handle: it uses
/// the format `resource:<driver_name>:<kind>:<base_hex>:<len_hex>:<mode>`
/// (e.g. `resource:input-host:ioport:0x60:0x1:excl`).
///
/// See `docs/ARCHITECTURE_ROADMAP.md` §4: init is the root userspace
/// supervisor for this MVP and thus the only process the kernel will
/// accept `Syscall::ResourceCreate` from.
fn parse_hive_u64(s: &str) -> Option<u64> {
    match s.strip_prefix("0x") {
        Some(hex) => u64::from_str_radix(hex, 16).ok(),
        None => s.parse::<u64>().ok(),
    }
}

/// Parse one `@caps(Resource:<kind>:<base>:<len>:<mode>)` grant value
/// from drivers.hcr into the minting form init transfers.
fn parse_hive_resource_grant(caps: &str) -> Option<libcanvas::manifest::ResourceGrant> {
    use libcanvas::resource::ResourceKind;
    let inner = caps.strip_prefix("@caps(")?.strip_suffix(')')?;
    let mut parts = inner.split(':');
    if parts.next()? != "Resource" {
        return None;
    }
    let kind = match parts.next()? {
        "ioport" => ResourceKind::IoPort,
        "mmio" => ResourceKind::Mmio,
        "irq" => ResourceKind::Irq,
        "pwr" | "powercontrol" => ResourceKind::PowerControl,
        "dma" | "dmapool" => ResourceKind::DmaPool,
        "sysctl" | "systemcontrol" => ResourceKind::SystemControl,
        _ => return None,
    };
    let base = parse_hive_u64(parts.next()?)?;
    let len = parse_hive_u64(parts.next()?)?;
    let exclusive = match parts.next()? {
        "excl" | "exclusive" => true,
        "shared" => false,
        _ => return None,
    };
    if parts.next().is_some() {
        return None;
    }
    if matches!(kind, ResourceKind::IoPort) && (base > 0xffff || len > 0xffff) {
        return None;
    }
    Some(libcanvas::manifest::ResourceGrant {
        kind,
        base,
        len,
        exclusive,
    })
}

fn send_manifest_grants(logger: &mut InitLogger, dm_bootstrap: &Channel, bootfs: &Vmo, host: &str) {
    use huesos_bootux::hive_config::{for_each_hive_value, KIND_BOOL, KIND_CAPS, KIND_INT};
    use libcanvas::manifest::{ResourceGrant, MAX_RESOURCE_GRANTS};
    use libcanvas::resource::Resource;

    let driver_name = host;
    // 1. Read the HIVE driver manifests shipped in BOOTFS
    // (/manifests/drivers.hcr — the only manifest source since the
    // hard cutover; there is no .hdriver fallback).
    let entry = match find_bootfs_entry(bootfs, b"/manifests/drivers.hcr") {
        Ok(entry) => entry,
        Err(e) => {
            init_logln!(
                logger,
                "[init] manifest grants: BOOTFS entry not found for {}: {}",
                host,
                e.as_str()
            );
            return;
        }
    };
    // Bounded stack buffer: the shipped drivers.hcr is ~2 KiB.
    let mut buf = [0u8; MAX_CONFIG_BYTES];
    if entry.len as usize > buf.len() {
        init_logln!(
            logger,
            "[init] manifest grants: drivers.hcr too large for bounded parser"
        );
        return;
    }
    let read = match bootfs.read(entry.offset, &mut buf[..entry.len as usize]) {
        Ok(n) => n,
        Err(e) => {
            init_logln!(
                logger,
                "[init] manifest grants: read failed: {}",
                e.as_str()
            );
            return;
        }
    };

    // 2. Collect grants from /drivers/<host>/caps/* (@caps values) and
    // the critical flag. Fixed stack buffers keep init allocation-free.
    let mut caps_prefix = [0u8; 64];
    let mut plen = 0usize;
    for &b in b"/drivers/" {
        caps_prefix[plen] = b;
        plen += 1;
    }
    for &b in host.as_bytes() {
        if plen < caps_prefix.len() {
            caps_prefix[plen] = b;
            plen += 1;
        }
    }
    let caps_len = plen;
    for &b in b"/caps/" {
        if plen < caps_prefix.len() {
            caps_prefix[plen] = b;
            plen += 1;
        }
    }
    let mut critical_path = [0u8; 64];
    let mut clen = caps_len;
    critical_path[..caps_len].copy_from_slice(&caps_prefix[..caps_len]);
    for &b in b"/critical" {
        if clen < critical_path.len() {
            critical_path[clen] = b;
            clen += 1;
        }
    }
    let caps_prefix = &caps_prefix[..plen];
    let critical_path = &critical_path[..clen];

    let mut grants = [ResourceGrant {
        kind: libcanvas::resource::ResourceKind::IoPort,
        base: 0,
        len: 0,
        exclusive: false,
    }; MAX_RESOURCE_GRANTS];
    let mut grant_count = 0usize;
    let mut critical = false;
    let ok = for_each_hive_value(&buf[..read], |path, v| {
        if path == critical_path {
            critical = matches!(v.kind, KIND_BOOL | KIND_INT) && v.int_value != 0;
        } else if path.starts_with(caps_prefix)
            && v.kind == KIND_CAPS
            && grant_count < MAX_RESOURCE_GRANTS
        {
            if let Ok(s) = core::str::from_utf8(v.data) {
                if let Some(grant) = parse_hive_resource_grant(s) {
                    grants[grant_count] = grant;
                    grant_count += 1;
                }
            }
        }
    });
    if !ok {
        init_logln!(
            logger,
            "[init] manifest grants: drivers.hcr invalid; sending barrier only"
        );
        grant_count = 0;
        critical = false;
    }
    let grants = &grants[..grant_count];
    if grants.is_empty() {
        init_logln!(
            logger,
            "[init] manifest {} declares no resource grants; sending barrier",
            driver_name
        );
    } else {
        init_logln!(
            logger,
            "[init] manifest {}: minting {} resource grant(s)",
            driver_name,
            grants.len()
        );
    }

    // 3. For each grant: mint + transfer. Bounded-loop iteration keeps
    // us allocation-free, same as the previous text-manifest path.
    let mut sent = 0usize;
    let mut i = 0usize;
    while i < grants.len() && i < MAX_RESOURCE_GRANTS {
        let grant = grants[i];
        let resource = match Resource::create(grant.kind, grant.base, grant.len, grant.exclusive) {
            Ok(r) => r,
            Err(e) => {
                init_logln!(
                    logger,
                    "[init] manifest {}: Resource::create({:?}, base={:#x}, len={:#x}) failed: {}",
                    driver_name,
                    grant.kind,
                    grant.base,
                    grant.len,
                    e.as_str()
                );
                i += 1;
                continue;
            }
        };
        // Build the wire label into a bounded stack buffer.
        let mut label = [0u8; 96];
        let label_len = format_grant_label(&mut label, driver_name, &grant);
        // label_len is set by format_grant_label to a value <= label.len(),
        // so slicing is in-bounds. Guard against a formatter bug by clamping.
        let label_slice = &label[..label_len.min(label.len())];
        // Consume the Resource into an owned Handle and hand it to the
        // transfer syscall. On failure, write_handle returns the still-owned
        // handle; this call drops it after logging, so no reservation leaks.
        match dm_bootstrap.write_handle(label_slice, resource.into_handle()) {
            Ok(()) => sent += 1,
            Err((e, _handle)) => init_logln!(
                logger,
                "[init] manifest {}: write_handle failed for {}: {}",
                driver_name,
                core::str::from_utf8(label_slice).unwrap_or("?"),
                e.as_str()
            ),
        }
        i += 1;
    }
    init_logln!(
        logger,
        "[init] manifest {}: transferred {}/{} resource handle(s) to DriverManager",
        driver_name,
        sent,
        grants.len()
    );

    // 4. Critical flag: mark the eventual driver-host process critical
    // after driver-manager launches it. Currently we cannot mark it
    // from here because we don't own the driver-host process handle;
    // driver-manager does the mark_critical syscall when it spawns
    // the host. Signal our intent via a control message so driver-
    // manager knows to make the call.
    if critical {
        let mut label = [0u8; 64];
        let len = format_critical_label(&mut label, driver_name);
        let payload = &label[..len.min(label.len())];
        match dm_bootstrap.write(payload) {
            Ok(()) => init_logln!(
                logger,
                "[init] manifest {}: signalled critical=true to DriverManager",
                driver_name
            ),
            Err(e) => init_logln!(
                logger,
                "[init] manifest {}: failed to signal critical: {}",
                driver_name,
                e.as_str()
            ),
        }
    }

    // 5. Grants-complete barrier: tell DriverManager it is now safe
    // to spawn this DriverHost. Every `resource:*` transfer and any
    // `resource:mark-critical:*` control message queued before this
    // one is guaranteed by channel FIFO order to be observable by
    // DM before it processes the barrier — so `forward_pending_resources`
    // sees the full grant set. Without this signal DM used to spawn
    // the host as soon as the BOOTFS VMO arrived, racing init's
    // still-in-flight `Resource::create` calls.
    let mut label = [0u8; 96];
    let len = format_grants_complete_label(&mut label, driver_name);
    let payload = &label[..len.min(label.len())];
    match dm_bootstrap.write(payload) {
        Ok(()) => init_logln!(
            logger,
            "[init] manifest {}: signalled grants-complete to DriverManager",
            driver_name
        ),
        Err(e) => init_logln!(
            logger,
            "[init] manifest {}: failed to signal grants-complete: {}",
            driver_name,
            e.as_str()
        ),
    }
}

/// Mint and transfer the NVMe boot resources.
/// Transfer only the generic boot DMA pool Resource capability to
/// DriverManager (Stage J.3). PCI enumeration, BAR MMIO, and MSI/MSI-X IRQ
/// minting are performed exclusively by `pci-manager` via `DeviceLease`.
fn send_boot_dma_pool_grant(
    logger: &mut InitLogger,
    dm_bootstrap: &Channel,
    storage: &Vmo,
) -> bool {
    use libcanvas::manifest::ResourceGrant;
    use libcanvas::resource::{kind, Resource};
    use libcanvas::storage_boot;

    let mut bytes = [0u8; storage_boot::MAX_ENCODED_BYTES];
    let read = match storage.read(0, &mut bytes) {
        Ok(n) => n,
        Err(error) => {
            init_logln!(
                logger,
                "[init] boot DMA pool skipped: storage boot-info read failed: {}",
                error.as_str()
            );
            return false;
        }
    };
    let Some(info) = storage_boot::decode(&bytes[..read]) else {
        init_logln!(
            logger,
            "[init] boot DMA pool skipped: bad storage boot-info"
        );
        return false;
    };
    if !info.dma_pool.is_present() {
        return false;
    }

    // Carve isolated `[64..68 MiB)` (`net-service`), `[68..72 MiB)` (`wlan-service`),
    // `[72..76 MiB)` (`driver-host-xhci`), and `[76..80 MiB)` (`driver-host-snd`)
    // regardless of `init.storage=off` so networking, Wi-Fi, USB HID/BOT/BT, and
    // VirtIO-Sound work on Live ISO / ramdisk boots too.
    if info.dma_pool.len >= storage_boot::NET_DMA_OFFSET + storage_boot::NET_DMA_LEN {
        let net_grant = ResourceGrant {
            kind: kind::DMA_POOL,
            base: info.dma_pool.base + storage_boot::NET_DMA_OFFSET,
            len: storage_boot::NET_DMA_LEN,
            exclusive: true,
        };
        if let Ok(res) = Resource::create(
            net_grant.kind,
            net_grant.base,
            net_grant.len,
            net_grant.exclusive,
        ) {
            let mut label = [0u8; 96];
            let n = format_grant_label(&mut label, "net-service", &net_grant);
            if dm_bootstrap
                .write_handle(&label[..n.min(label.len())], res.into_handle())
                .is_ok()
            {
                let mut done = [0u8; 64];
                let dn = format_grants_complete_label(&mut done, "net-service");
                let _ = dm_bootstrap.write(&done[..dn.min(done.len())]);
                init_logln!(
                    logger,
                    "[init] net-service DMA pool transferred: dma={:#x}+{:#x}",
                    net_grant.base,
                    net_grant.len
                );
            }
        }
    }

    if info.dma_pool.len >= storage_boot::WLAN_DMA_OFFSET + storage_boot::WLAN_DMA_LEN {
        let wlan_grant = ResourceGrant {
            kind: kind::DMA_POOL,
            base: info.dma_pool.base + storage_boot::WLAN_DMA_OFFSET,
            len: storage_boot::WLAN_DMA_LEN,
            exclusive: true,
        };
        if let Ok(res) = Resource::create(
            wlan_grant.kind,
            wlan_grant.base,
            wlan_grant.len,
            wlan_grant.exclusive,
        ) {
            let mut label = [0u8; 96];
            let n = format_grant_label(&mut label, "wlan-service", &wlan_grant);
            if dm_bootstrap
                .write_handle(&label[..n.min(label.len())], res.into_handle())
                .is_ok()
            {
                let mut done = [0u8; 64];
                let dn = format_grants_complete_label(&mut done, "wlan-service");
                let _ = dm_bootstrap.write(&done[..dn.min(done.len())]);
                init_logln!(
                    logger,
                    "[init] wlan-service DMA pool transferred: dma={:#x}+{:#x}",
                    wlan_grant.base,
                    wlan_grant.len
                );
            }
        }
    }

    if info.dma_pool.len >= storage_boot::XHCI_DMA_OFFSET + storage_boot::XHCI_DMA_LEN {
        let xhci_grant = ResourceGrant {
            kind: kind::DMA_POOL,
            base: info.dma_pool.base + storage_boot::XHCI_DMA_OFFSET,
            len: storage_boot::XHCI_DMA_LEN,
            exclusive: true,
        };
        if let Ok(res) = Resource::create(
            xhci_grant.kind,
            xhci_grant.base,
            xhci_grant.len,
            xhci_grant.exclusive,
        ) {
            let mut label = [0u8; 96];
            let n = format_grant_label(&mut label, "driver-host-xhci", &xhci_grant);
            if dm_bootstrap
                .write_handle(&label[..n.min(label.len())], res.into_handle())
                .is_ok()
            {
                let mut done = [0u8; 64];
                let dn = format_grants_complete_label(&mut done, "driver-host-xhci");
                let _ = dm_bootstrap.write(&done[..dn.min(done.len())]);
                init_logln!(
                    logger,
                    "[init] driver-host-xhci DMA pool transferred: dma={:#x}+{:#x}",
                    xhci_grant.base,
                    xhci_grant.len
                );
            }
        }
    }

    if info.dma_pool.len >= storage_boot::AUDIO_DMA_OFFSET + storage_boot::AUDIO_DMA_LEN {
        let snd_grant = ResourceGrant {
            kind: kind::DMA_POOL,
            base: info.dma_pool.base + storage_boot::AUDIO_DMA_OFFSET,
            len: storage_boot::AUDIO_DMA_LEN,
            exclusive: true,
        };
        if let Ok(res) = Resource::create(
            snd_grant.kind,
            snd_grant.base,
            snd_grant.len,
            snd_grant.exclusive,
        ) {
            let mut label = [0u8; 96];
            let n = format_grant_label(&mut label, "driver-host-snd", &snd_grant);
            if dm_bootstrap
                .write_handle(&label[..n.min(label.len())], res.into_handle())
                .is_ok()
            {
                let mut done = [0u8; 64];
                let dn = format_grants_complete_label(&mut done, "driver-host-snd");
                let _ = dm_bootstrap.write(&done[..dn.min(done.len())]);
                init_logln!(
                    logger,
                    "[init] driver-host-snd DMA pool transferred: dma={:#x}+{:#x}",
                    snd_grant.base,
                    snd_grant.len
                );
            }
        }
    }

    if info.dma_pool.len >= storage_boot::ETH_DMA_OFFSET + storage_boot::ETH_DMA_LEN {
        let eth_grant = ResourceGrant {
            kind: kind::DMA_POOL,
            base: info.dma_pool.base + storage_boot::ETH_DMA_OFFSET,
            len: storage_boot::ETH_DMA_LEN,
            exclusive: true,
        };
        if let Ok(res) = Resource::create(
            eth_grant.kind,
            eth_grant.base,
            eth_grant.len,
            eth_grant.exclusive,
        ) {
            let mut label = [0u8; 96];
            let n = format_grant_label(&mut label, "driver-host-eth", &eth_grant);
            if dm_bootstrap
                .write_handle(&label[..n.min(label.len())], res.into_handle())
                .is_ok()
            {
                let mut done = [0u8; 64];
                let dn = format_grants_complete_label(&mut done, "driver-host-eth");
                let _ = dm_bootstrap.write(&done[..dn.min(done.len())]);
                init_logln!(
                    logger,
                    "[init] driver-host-eth DMA pool transferred: dma={:#x}+{:#x}",
                    eth_grant.base,
                    eth_grant.len
                );
            }
        }
    }

    // Zero-grant barrier for the win64 smoke host: it has no hive
    // `@caps` grants (pci-manager leases its e1000e instead), but
    // DriverManager only spawns it once grants-complete is signalled.
    #[cfg(feature = "win64-smoke")]
    {
        let mut done = [0u8; 64];
        let dn = format_grants_complete_label(&mut done, "driver-host-win64");
        let _ = dm_bootstrap.write(&done[..dn.min(done.len())]);
        init_logln!(
            logger,
            "[init] driver-host-win64 grants-complete signalled (zero hive grants)"
        );
    }

    for extra_idx in 0..storage_boot::XHCI_EXTRA_DMA_COUNT {
        let offset = storage_boot::XHCI_EXTRA_DMA_OFFSET
            + storage_boot::XHCI_EXTRA_DMA_LEN * extra_idx as u64;
        if info.dma_pool.len < offset + storage_boot::XHCI_EXTRA_DMA_LEN {
            break;
        }
        let xhci_extra_grant = ResourceGrant {
            kind: kind::DMA_POOL,
            base: info.dma_pool.base + offset,
            len: storage_boot::XHCI_EXTRA_DMA_LEN,
            exclusive: true,
        };
        let drv_name = match extra_idx {
            0 => "driver-host-xhci-1",
            1 => "driver-host-xhci-2",
            _ => "driver-host-xhci-3",
        };
        if let Ok(res) = Resource::create(
            xhci_extra_grant.kind,
            xhci_extra_grant.base,
            xhci_extra_grant.len,
            xhci_extra_grant.exclusive,
        ) {
            let mut label = [0u8; 96];
            let n = format_grant_label(&mut label, drv_name, &xhci_extra_grant);
            if dm_bootstrap
                .write_handle(&label[..n.min(label.len())], res.into_handle())
                .is_ok()
            {
                let mut done = [0u8; 64];
                let dn = format_grants_complete_label(&mut done, drv_name);
                let _ = dm_bootstrap.write(&done[..dn.min(done.len())]);
                init_logln!(
                    logger,
                    "[init] {} DMA pool transferred: dma={:#x}+{:#x}",
                    drv_name,
                    xhci_extra_grant.base,
                    xhci_extra_grant.len
                );
            }
        }
    }

    if info.storage_off() {
        return false;
    }

    let nvme_len = info.dma_pool.len.min(storage_boot::NVME_DMA_LEN);
    let grant = ResourceGrant {
        kind: kind::DMA_POOL,
        base: info.dma_pool.base + storage_boot::NVME_DMA_OFFSET,
        len: nvme_len,
        exclusive: true,
    };
    let resource = match Resource::create(grant.kind, grant.base, grant.len, grant.exclusive) {
        Ok(resource) => resource,
        Err(error) => {
            init_logln!(
                logger,
                "[init] boot DMA pool base={:#x} len={:#x} failed: {}",
                grant.base,
                grant.len,
                error.as_str()
            );
            return false;
        }
    };
    let mut label = [0u8; 96];
    let label_len = format_grant_label(&mut label, "driver-host-nvme", &grant);
    let payload = &label[..label_len.min(label.len())];
    match dm_bootstrap.write_handle(payload, resource.into_handle()) {
        Ok(()) => {
            init_logln!(
                logger,
                "[init] boot DMA pool transferred: dma={:#x}+{:#x}",
                grant.base,
                grant.len
            );
            true
        }
        Err((error, _handle)) => {
            init_logln!(
                logger,
                "[init] boot DMA pool transfer failed: {}",
                error.as_str()
            );
            false
        }
    }
}

fn format_grants_complete_label(out: &mut [u8], driver: &str) -> usize {
    let mut w = FixedWriter::new(out);
    let _ = w.write_bytes(b"manifest:grants-complete:");
    let _ = w.write_bytes(driver.as_bytes());
    w.len()
}

/// Write `resource:<driver>:<kind>:0x<base>:0x<len>:<mode>` into `out`;
/// return the number of bytes written.
fn format_grant_label(
    out: &mut [u8],
    driver: &str,
    grant: &libcanvas::manifest::ResourceGrant,
) -> usize {
    use libcanvas::resource::ResourceKind;
    // "pwr" is used as the short wire label for PowerControl to keep
    // shutdown-broker's manifest / label matcher compact. "framedraw"
    // is the short wire label for FrameDraw — init is the only process
    // that mints a FrameDraw resource and it transfers it to legitimate
    // graphics consumers over a channel. "sysctl" is the short wire
    // label for SystemControl, the authority to write runtime knobs.
    let kind = match grant.kind {
        ResourceKind::IoPort => "ioport",
        ResourceKind::Mmio => "mmio",
        ResourceKind::Irq => "irq",
        ResourceKind::PowerControl => "pwr",
        ResourceKind::DmaPool => "dma",
        ResourceKind::FrameDraw => "framedraw",
        ResourceKind::SystemControl => "sysctl",
        ResourceKind::VolumeKey => "volume-key",
    };
    let mode = if grant.exclusive { "excl" } else { "shared" };
    let mut w = FixedWriter::new(out);
    let _ = w.write_bytes(b"resource:");
    let _ = w.write_bytes(driver.as_bytes());
    let _ = w.write_bytes(b":");
    let _ = w.write_bytes(kind.as_bytes());
    let _ = w.write_bytes(b":0x");
    let _ = w.write_hex_u64(grant.base);
    let _ = w.write_bytes(b":0x");
    let _ = w.write_hex_u64(grant.len);
    let _ = w.write_bytes(b":");
    let _ = w.write_bytes(mode.as_bytes());
    w.len()
}

fn format_critical_label(out: &mut [u8], driver: &str) -> usize {
    let mut w = FixedWriter::new(out);
    let _ = w.write_bytes(b"resource:mark-critical:");
    let _ = w.write_bytes(driver.as_bytes());
    w.len()
}

/// Bounded no-alloc byte writer used to synthesise the wire labels
/// above. Silently truncates once the target slice is full so a
/// pathologically long driver name cannot cause a panic.
struct FixedWriter<'a> {
    buf: &'a mut [u8],
    len: usize,
}

impl<'a> FixedWriter<'a> {
    fn new(buf: &'a mut [u8]) -> Self {
        Self { buf, len: 0 }
    }

    fn len(&self) -> usize {
        self.len
    }

    fn write_bytes(&mut self, bytes: &[u8]) -> Result<(), ()> {
        for &b in bytes {
            if self.len >= self.buf.len() {
                return Err(());
            }
            self.buf[self.len] = b;
            self.len += 1;
        }
        Ok(())
    }

    fn write_hex_u64(&mut self, mut value: u64) -> Result<(), ()> {
        if value == 0 {
            return self.write_bytes(b"0");
        }
        let mut tmp = [0u8; 16];
        let mut idx = tmp.len();
        while value != 0 {
            idx -= 1;
            let nibble = (value & 0xf) as u8;
            tmp[idx] = if nibble < 10 {
                b'0' + nibble
            } else {
                b'a' + (nibble - 10)
            };
            value >>= 4;
        }
        self.write_bytes(&tmp[idx..])
    }
}

fn find_bootfs_entry(vmo: &Vmo, wanted: &[u8]) -> libcanvas::Result<BootfsEntry> {
    let mut header = [0u8; BOOTFS_HEADER_SIZE as usize];
    if vmo.read(0, &mut header)? != header.len() || &header[..8] != BOOTFS_MAGIC {
        return Err(ErrorCode::InvalidArgs);
    }
    let count = u32::from_le_bytes([header[8], header[9], header[10], header[11]]);
    if count > 4096 {
        return Err(ErrorCode::InvalidArgs);
    }
    let data_start = BOOTFS_HEADER_SIZE
        .checked_add(u64::from(count) * BOOTFS_ENTRY_SIZE)
        .ok_or(ErrorCode::InvalidArgs)?;
    let mut raw = [0u8; BOOTFS_ENTRY_SIZE as usize];
    for index in 0..count {
        let offset = BOOTFS_HEADER_SIZE + u64::from(index) * BOOTFS_ENTRY_SIZE;
        if vmo.read(offset, &mut raw)? != raw.len() {
            return Err(ErrorCode::InvalidArgs);
        }
        let path_len = match raw[..BOOTFS_PATH_SIZE].iter().position(|byte| *byte == 0) {
            Some(len) => len,
            None => BOOTFS_PATH_SIZE,
        };
        if &raw[..path_len] != wanted {
            continue;
        }
        let meta = &raw[BOOTFS_PATH_SIZE..];
        let file_offset =
            u64::from_le_bytes(meta[..8].try_into().map_err(|_| ErrorCode::InvalidArgs)?);
        let len = u64::from_le_bytes(meta[8..16].try_into().map_err(|_| ErrorCode::InvalidArgs)?);
        let end = file_offset
            .checked_add(len)
            .filter(|end| file_offset >= data_start && *end > file_offset)
            .ok_or(ErrorCode::InvalidArgs)?;
        // BOOTFS has no size syscall dependency: probing the final byte proves
        // the complete checked range is backed by this VMO.
        let mut probe = [0u8; 1];
        if vmo.read(end - 1, &mut probe)? != 1 {
            return Err(ErrorCode::InvalidArgs);
        }
        return Ok(BootfsEntry {
            offset: file_offset,
            len,
        });
    }
    Err(ErrorCode::NotFound)
}

fn create_driver_manager_registry_channel(
    logger: &mut InitLogger,
    driver_manager: &Option<(Process, Channel)>,
) -> Option<Channel> {
    let Some((_, dm_bootstrap)) = driver_manager else {
        return None;
    };
    match Channel::pair() {
        Ok((terminal_end, dm_end)) => {
            match dm_bootstrap.write_handle(b"registry-channel", dm_end.into_handle()) {
                Ok(()) => {
                    init_logln!(logger, "[init] passed registry channel to DriverManager");
                    Some(terminal_end)
                }
                Err((e, _handle)) => {
                    init_logln!(
                        logger,
                        "[init] failed to pass registry channel: {}",
                        e.as_str()
                    );
                    None
                }
            }
        }
        Err(e) => {
            init_logln!(
                logger,
                "[init] failed to create registry channel: {}",
                e.as_str()
            );
            None
        }
    }
}

/// Apply `knob.<name>=<value>` settings from the kernel command line
/// (Stage E.1).
///
/// This is the operator path that makes runtime knobs real: a machine
/// that misbehaves at high NVMe queue depth can be booted with
/// `init.knob.nvme.max_queue_depth=32` without rebuilding anything.
/// init mints the `SystemControl` capability for itself, applies the
/// requested knobs, and logs what actually took effect — which may
/// differ from what was asked for, because the kernel clamps.
///
/// A bad knob name or value is logged and skipped. A typo on the
/// command line must never stop a machine from booting; that is the
/// same rule the rest of the config parser follows.
fn apply_cmdline_knobs(logger: &mut InitLogger, cmdline: &[u8]) {
    use libcanvas::resource::{Resource, ResourceKind};
    use libcanvas::system::KnobId;

    // Names match huesos_object::knobs::KnobId::name(), so what an
    // operator types matches what the trace prints back.
    const KNOBS: &[(&[u8], KnobId)] = &[
        (b"scrub.interval_secs", KnobId::ScrubIntervalSecs),
        (b"recovery.retry_count", KnobId::RecoveryRetryCount),
        (b"log.verbosity", KnobId::LogVerbosity),
        (b"nvme.max_queue_depth", KnobId::NvmeMaxQueueDepth),
    ];

    // Cheap pre-check: minting the capability is pointless if no knob
    // was requested, and the common boot asks for none.
    let wanted = cmdline
        .split(|byte| byte.is_ascii_whitespace())
        .any(|token| token.starts_with(b"init.knob."));
    if !wanted {
        return;
    }

    let capability = match Resource::create(ResourceKind::SystemControl, 0, 1, true) {
        Ok(resource) => resource,
        Err(error) => {
            init_logln!(
                logger,
                "[init] knob: SystemControl mint failed: {}",
                error.as_str()
            );
            return;
        }
    };

    for token in cmdline.split(|byte| byte.is_ascii_whitespace()) {
        let Some(rest) = token.strip_prefix(b"init.knob.".as_slice()) else {
            continue;
        };
        let Some(eq) = rest.iter().position(|byte| *byte == b'=') else {
            init_logln!(logger, "[init] knob: missing '=' in cmdline token");
            continue;
        };
        let (name, value) = (&rest[..eq], &rest[eq + 1..]);
        let Some((_, id)) = KNOBS.iter().find(|(known, _)| *known == name) else {
            init_logln!(logger, "[init] knob: unknown knob {}", ascii_str(name));
            continue;
        };
        let Some(parsed) = parse_u64_ascii(value) else {
            init_logln!(logger, "[init] knob: bad value for {}", ascii_str(name));
            continue;
        };
        match libcanvas::system::knob_set(*id, parsed, capability.handle().raw()) {
            Ok(applied) => init_logln!(
                logger,
                "[init] knob {} = {} (requested {})",
                ascii_str(name),
                applied,
                parsed
            ),
            Err(error) => init_logln!(
                logger,
                "[init] knob {} failed: {}",
                ascii_str(name),
                error.as_str()
            ),
        }
    }
}

/// Parse a decimal `u64` from ASCII, rejecting anything else.
///
/// Returns `None` on an empty string, a non-digit, or overflow, so a
/// nonsense value is skipped rather than silently becoming zero.
fn parse_u64_ascii(bytes: &[u8]) -> Option<u64> {
    if bytes.is_empty() {
        return None;
    }
    let mut value: u64 = 0;
    for byte in bytes {
        if !byte.is_ascii_digit() {
            return None;
        }
        value = value.checked_mul(10)?;
        value = value.checked_add(u64::from(byte - b'0'))?;
    }
    Some(value)
}

/// Print the kernel's structured observation ring to the UART as hex.
///
/// One log line per record keeps each line short enough to survive a
/// serial capture, and means a truncated line costs one record rather
/// than the whole batch. Failures are logged and ignored: observability
/// must never be able to fail the boot it is observing.
#[cfg(feature = "boot-selftest")]
fn dump_observation_records(logger: &mut InitLogger) {
    use libcanvas::system::OBSERVATION_RECORD_SIZE;

    // 32 records per call; the loop continues from the last sequence
    // seen, so a fuller ring simply takes more iterations.
    let mut buffer = [0u8; OBSERVATION_RECORD_SIZE * 32];
    let mut after = 0u64;
    let mut total = 0usize;
    // Bounded: the ring holds a fixed number of records, so this can
    // only run as many times as it takes to drain it once.
    for _ in 0..16 {
        let written = match libcanvas::system::observation_read(after, &mut buffer) {
            Ok(0) => break,
            Ok(written) => written,
            Err(error) => {
                init_logln!(logger, "[init] observation read failed: {}", error.as_str());
                return;
            }
        };
        let count = written / OBSERVATION_RECORD_SIZE;
        for i in 0..count {
            let record = &buffer[i * OBSERVATION_RECORD_SIZE..(i + 1) * OBSERVATION_RECORD_SIZE];
            let mut line = [0u8; OBSERVATION_RECORD_SIZE * 2];
            for (j, byte) in record.iter().enumerate() {
                const HEX: &[u8; 16] = b"0123456789abcdef";
                line[j * 2] = HEX[usize::from(byte >> 4)];
                line[j * 2 + 1] = HEX[usize::from(byte & 0x0f)];
            }
            init_logln!(logger, "[observe] {}", ascii_str(&line));
            // The sequence is the first little-endian u64 of the record.
            let mut sequence_bytes = [0u8; 8];
            sequence_bytes.copy_from_slice(&record[0..8]);
            after = u64::from_le_bytes(sequence_bytes) + 1;
        }
        total += count;
        if count == 0 {
            break;
        }
    }
    init_logln!(logger, "[init] observation records dumped: {}", total);
}

/// Interpret a byte slice as ASCII for logging, replacing anything
/// unprintable. The hex encoder above only ever produces ASCII, so this
/// is a total function in practice.
fn ascii_str(bytes: &[u8]) -> &str {
    core::str::from_utf8(bytes).unwrap_or("<non-ascii>")
}

fn send_terminal_registry_channel(
    logger: &mut InitLogger,
    terminal_bootstrap: &Channel,
    registry: Option<Channel>,
) {
    let Some(registry) = registry else {
        init_logln!(
            logger,
            "[init] no DriverManager registry channel for terminal"
        );
        return;
    };
    match terminal_bootstrap.write_handle(b"driver-manager-registry", registry.into_handle()) {
        Ok(()) => init_logln!(logger, "[init] passed DriverManager registry to terminal"),
        Err((e, _handle)) => init_logln!(
            logger,
            "[init] failed to pass registry to terminal: {}",
            e.as_str()
        ),
    }
}

fn launch_service(logger: &mut InitLogger, name: &str, elf: &[u8]) -> Option<(Process, Channel)> {
    match libcanvas::process::spawn_elf(name, elf) {
        Ok((process, bootstrap)) => {
            init_logln!(logger, "[init] launched {}", name);
            Some((process, bootstrap))
        }
        Err(e) => {
            init_logln!(logger, "[init] failed to launch {}: {}", name, e.as_str());
            None
        }
    }
}

fn launch_dynamic_service(
    logger: &mut InitLogger,
    name: &str,
    elf: &[u8],
    lib_vmo: &Vmo,
) -> Option<(Process, Channel)> {
    match libcanvas::process::spawn_elf_with_lib(name, elf, lib_vmo) {
        Ok((process, bootstrap)) => {
            init_logln!(logger, "[init] launched {}", name);
            Some((process, bootstrap))
        }
        Err(e) => {
            init_logln!(logger, "[init] failed to launch {}: {}", name, e.as_str());
            None
        }
    }
}

/// Launch the isolated KeyBroker and delegate a unique manager channel.
///
/// The `VolumeKey` Resource is transferred, never duplicated. KeyBroker uses
/// it to atomically move the master key out of the kernel, while the manager
/// channel is later moved into DriverManager so only supervised HxFS
/// generations can receive a one-shot grant endpoint.
/// Spawn hived, wait for its readiness announcement, then probe the
/// line protocol (`PING` -> `PONG hive/1`) before reporting success.
fn launch_hived(
    logger: &mut InitLogger,
    bootfs: &Vmo,
    registry_client_end: Option<&Channel>,
) -> Option<(Process, Channel)> {
    let (process, bootstrap) = match libcanvas::process::spawn_elf("hived", HIVED_ELF) {
        Ok(pair) => pair,
        Err(error) => {
            init_logln!(logger, "[init] hived: spawn failed: {}", error.as_str());
            return None;
        }
    };
    // Hand hived a duplicated BOOTFS VMO before it announces readiness
    // (same `bootfs-vmo` label send_bootfs_vmo uses for DriverManager):
    // hived loads /etc/hives/services.hcr from it and only then writes
    // `hived:ready`.
    match bootfs.duplicate(
        libcanvas::rights::READ | libcanvas::rights::DUPLICATE | libcanvas::rights::TRANSFER,
    ) {
        Ok(vmo) => {
            if let Err((error, _)) = bootstrap.write_handle(b"bootfs-vmo", vmo.into_handle()) {
                init_logln!(
                    logger,
                    "[init] hived: BOOTFS VMO transfer failed: {}",
                    error.as_str()
                );
            }
        }
        Err(error) => {
            init_logln!(
                logger,
                "[init] hived: BOOTFS VMO duplicate failed: {}",
                error.as_str()
            );
        }
    }
    // Hand hived a duplicate of the registry channel *client* end
    // (label `registry-channel`; the pair's other end is DM's
    // registry endpoint) for lazy `open:hxfs` adoption: hived retries
    // until hxfs-service registers, then persists its hive to HXFS.
    // Best-effort: failure leaves hived in-memory (previous
    // behavior), never blocks readiness.
    if let Some(registry) = registry_client_end {
        match registry.duplicate() {
            Ok(dup) => {
                if let Err((error, _)) =
                    bootstrap.write_handle(b"registry-channel", dup.into_handle())
                {
                    init_logln!(
                        logger,
                        "[init] hived: registry channel transfer failed: {}",
                        error.as_str()
                    );
                }
            }
            Err(error) => {
                init_logln!(
                    logger,
                    "[init] hived: registry channel duplicate failed: {}",
                    error.as_str()
                );
            }
        }
    }
    let mut message = [0u8; 64];
    match bootstrap.read_into_timeout(&mut message, 3_000) {
        Ok(length) if &message[..length] == b"hived:ready" => {
            init_logln!(logger, "[init] hived ready");
        }
        Ok(_) => {
            init_logln!(logger, "[init] hived returned unexpected readiness");
            return None;
        }
        Err(error) => {
            init_logln!(logger, "[init] hived readiness failed: {}", error.as_str());
            return None;
        }
    }
    if bootstrap.write(b"PING").is_err() {
        init_logln!(logger, "[init] hived protocol probe write failed");
        return None;
    }
    match bootstrap.read_into_timeout(&mut message, 3_000) {
        Ok(length) if &message[..length] == b"PONG hive/1" => {
            init_logln!(logger, "[init] hived protocol OK");
            Some((process, bootstrap))
        }
        _ => {
            init_logln!(logger, "[init] hived protocol probe failed");
            None
        }
    }
}

fn launch_key_broker(logger: &mut InitLogger) -> Option<(Process, Channel, Option<Channel>)> {
    use libcanvas::resource::{kind, Resource};

    let authority = match Resource::create(kind::VOLUME_KEY, 0, 0, true) {
        Ok(authority) => authority,
        Err(error) => {
            init_logln!(
                logger,
                "[init] key-broker: authority mint failed: {}",
                error.as_str()
            );
            return None;
        }
    };
    let (manager_client, manager_server) = match Channel::pair() {
        Ok(pair) => pair,
        Err(error) => {
            init_logln!(
                logger,
                "[init] key-broker: manager channel failed: {}",
                error.as_str()
            );
            return None;
        }
    };
    let manager_client =
        match manager_client.restrict(libcanvas::rights::WRITE | libcanvas::rights::TRANSFER) {
            Ok(channel) => channel,
            Err(error) => {
                init_logln!(
                    logger,
                    "[init] key-broker: client right reduction failed: {}",
                    error.as_str()
                );
                return None;
            }
        };
    let manager_server =
        match manager_server.restrict(libcanvas::rights::READ | libcanvas::rights::TRANSFER) {
            Ok(channel) => channel,
            Err(error) => {
                init_logln!(
                    logger,
                    "[init] key-broker: server right reduction failed: {}",
                    error.as_str()
                );
                return None;
            }
        };
    let (process, bootstrap) = match libcanvas::process::spawn_elf("key-broker", KEY_BROKER_ELF) {
        Ok(pair) => pair,
        Err(error) => {
            init_logln!(
                logger,
                "[init] key-broker: spawn failed: {}",
                error.as_str()
            );
            return None;
        }
    };
    if let Err((error, _handle)) =
        bootstrap.write_handle(b"key-broker:volume-key-authority", authority.into_handle())
    {
        init_logln!(
            logger,
            "[init] key-broker: authority transfer failed: {}",
            error.as_str()
        );
        return None;
    }
    if let Err((error, _handle)) =
        bootstrap.write_handle(b"key-broker:manager-channel", manager_server.into_handle())
    {
        init_logln!(
            logger,
            "[init] key-broker: manager transfer failed: {}",
            error.as_str()
        );
        return None;
    }

    let mut message = [0u8; 64];
    match bootstrap.read_into_timeout(&mut message, 3_000) {
        Ok(length) if &message[..length] == b"key-broker:ready" => {
            init_logln!(logger, "[init] key-broker ready");
            Some((process, bootstrap, Some(manager_client)))
        }
        Ok(_) => {
            init_logln!(logger, "[init] key-broker returned unexpected readiness");
            None
        }
        Err(error) => {
            init_logln!(
                logger,
                "[init] key-broker readiness failed: {}",
                error.as_str()
            );
            None
        }
    }
}

/// Everything the touchpad driver needs, minted while init still holds the
/// unique `DeviceLeaseAuthority`.
struct PlatformTouchpad {
    lease: libcanvas::Handle,
    mmio: libcanvas::Handle,
    irq: Option<libcanvas::Handle>,
    irq_vector: Option<u16>,
    mmio_base: u64,
    mmio_len: u32,
    slave_address: u8,
}

/// Stream the immutable ACPI archive looking for a DesignWare I2C
/// controller plus a `PNP0C50` HID touchpad.
///
/// The archive is read through [`huesos_abi::acpi_archive`] in 16 KiB
/// windows with a 4 KiB overlap, so a `_CRS` that straddles a window
/// boundary is still seen; nothing is mapped and nothing is allocated.
fn discover_i2c_touchpad(
    tables: &Vmo,
) -> Option<(
    huesos_amlscan::platform::I2cController,
    huesos_amlscan::platform::I2cHidDevice,
    u64,
)> {
    use huesos_abi::acpi_archive;

    let mut header = [0u8; acpi_archive::HEADER_BYTES];
    if tables.read(0, &mut header).ok()? != header.len() {
        return None;
    }
    let header = acpi_archive::decode_v2_header(&header).ok()?;
    let snapshot_id = if header.firmware_snapshot_id == 0 {
        1
    } else {
        header.firmware_snapshot_id
    };
    let mut controller = None;
    let mut hid = None;
    let entries = header.table_count.min(64);
    let mut window = [0u8; 16 * 1024];
    let mut index = 0u32;
    while index < entries {
        let mut entry_bytes = [0u8; acpi_archive::TABLE_ENTRY_BYTES];
        let offset = header
            .table_entries_offset
            .checked_add(u64::from(index) * acpi_archive::TABLE_ENTRY_BYTES as u64)?;
        if tables.read(offset, &mut entry_bytes).ok()? != entry_bytes.len() {
            return None;
        }
        index += 1;
        let Ok(entry) = acpi_archive::decode_v2_table_entry(&entry_bytes) else {
            continue;
        };
        if &entry.signature != b"DSDT" && &entry.signature != b"SSDT" {
            continue;
        }
        let table_len = u64::from(entry.length);
        let mut cursor = 0u64;
        while cursor < table_len {
            let chunk = usize::try_from((table_len - cursor).min(window.len() as u64)).ok()?;
            if tables
                .read(entry.offset + cursor, &mut window[..chunk])
                .ok()?
                != chunk
            {
                break;
            }
            if controller.is_none() {
                controller = huesos_amlscan::platform::find_i2c_controller(&window[..chunk]);
            }
            if hid.is_none() {
                hid = huesos_amlscan::platform::find_i2c_hid(&window[..chunk]);
            }
            if let (Some(controller), Some(hid)) = (controller, hid) {
                return Some((controller, hid, snapshot_id));
            }
            if chunk < window.len() {
                break;
            }
            // 12 KiB step size leaves a 4 KiB overlap between windows.
            cursor += 12 * 1024;
        }
    }
    None
}

/// Discover the platform I2C touchpad and mint its `DeviceLease`, `Mmio`
/// window and optional `Irq` before the unique lease authority is delegated
/// to DriverManager.
///
/// The lease is an ACPI-platform lease with `requires_iommu = false`: the
/// DesignWare driver runs in polled PIO mode, so the controller is not a DMA
/// master. If it ever becomes one, the kernel refuses to map this window
/// until a real IOMMU domain exists (`Resource::is_mapping_allowed`).
fn prepare_touchpad_platform(
    logger: &mut InitLogger,
    tables: &Vmo,
    authority: &libcanvas::Handle,
) -> Option<PlatformTouchpad> {
    use libcanvas::resource::kind;

    if TOUCHPAD_ELF.is_empty() {
        return None;
    }
    let (controller, hid, snapshot_id) = discover_i2c_touchpad(tables)?;
    let device_id = (u64::from(hid.hid_code) << 32) | u64::from(hid.slave_address);
    let lease = match libcanvas::device_lease::create_acpi_platform(
        authority,
        device_id,
        snapshot_id,
        hid.hid_code,
        u32::from(hid.slave_address),
        false,
    ) {
        Ok(lease) => lease,
        Err(error) => {
            init_logln!(
                logger,
                "[init] touchpad: platform lease failed: {}",
                error.as_str()
            );
            return None;
        }
    };
    let mmio = match libcanvas::device_lease::mint_resource(
        &lease,
        kind::MMIO,
        1,
        controller.mmio_base,
        u64::from(controller.mmio_len),
        true,
    ) {
        Ok(resource) => resource,
        Err(error) => {
            init_logln!(
                logger,
                "[init] touchpad: leased MMIO mint failed: {}",
                error.as_str()
            );
            return None;
        }
    };
    let irq = hid.irq.and_then(|vector| {
        libcanvas::device_lease::mint_resource(&lease, kind::IRQ, 1, u64::from(vector), 1, true)
            .map_err(|error| {
                init_logln!(
                    logger,
                    "[init] touchpad: leased IRQ {} mint failed: {}",
                    vector,
                    error.as_str()
                );
            })
            .ok()
    });
    init_logln!(
        logger,
        "[init] touchpad: DesignWare at {:#x}+{:#x} addr={:#04x} leased",
        controller.mmio_base,
        controller.mmio_len,
        hid.slave_address
    );
    Some(PlatformTouchpad {
        lease,
        mmio,
        irq,
        irq_vector: hid.irq,
        mmio_base: controller.mmio_base,
        mmio_len: controller.mmio_len,
        slave_address: hid.slave_address,
    })
}

/// Launch the touchpad driver against a prepared platform lease.
///
/// Grants are deliberately narrow: the controller's `_CRS` memory window and
/// the device's `_CRS` interrupt only, both minted under the platform
/// `DeviceLease`. The driver's `'m'` stream goes to DriverManager over
/// `touchpad-host`, which merges it with the USB HID mouse stream.
fn launch_touchpad_platform(
    logger: &mut InitLogger,
    platform: &mut Option<PlatformTouchpad>,
    dm_channel: &Channel,
) {
    use libcanvas::resource::kind;

    let Some(platform) = platform.take() else {
        return;
    };
    let (process, bootstrap) =
        match libcanvas::process::spawn_elf("driver-host-touchpad", TOUCHPAD_ELF) {
            Ok(pair) => pair,
            Err(error) => {
                init_logln!(logger, "[init] touchpad: spawn failed: {}", error.as_str());
                return;
            }
        };
    let _ = process;

    let Ok((mouse_driver, mouse_manager)) = Channel::pair() else {
        init_logln!(logger, "[init] touchpad: mouse channel pair failed");
        return;
    };
    if let Err((error, _handle)) =
        bootstrap.write_handle(b"mouse:submit", mouse_driver.into_handle())
    {
        init_logln!(
            logger,
            "[init] touchpad: mouse channel transfer failed: {}",
            error.as_str()
        );
        return;
    }
    if let Err((error, _handle)) =
        bootstrap.write_handle(b"driver-host-touchpad:lease", platform.lease)
    {
        init_logln!(
            logger,
            "[init] touchpad: lease transfer failed: {}",
            error.as_str()
        );
        return;
    }

    let mmio_grant = libcanvas::manifest::ResourceGrant {
        kind: kind::MMIO,
        base: platform.mmio_base,
        len: u64::from(platform.mmio_len),
        exclusive: true,
    };
    let mut label = [0u8; 96];
    let mmio_label_len = format_grant_label(&mut label, "driver-host-touchpad", &mmio_grant);
    let mmio_label = &label[..mmio_label_len.min(label.len())];
    if let Err((error, _handle)) = bootstrap.write_handle(mmio_label, platform.mmio) {
        init_logln!(
            logger,
            "[init] touchpad: MMIO transfer failed: {}",
            error.as_str()
        );
        return;
    }
    if let (Some(irq), Some(vector)) = (platform.irq, platform.irq_vector) {
        let irq_grant = libcanvas::manifest::ResourceGrant {
            kind: kind::IRQ,
            base: u64::from(vector),
            len: 1,
            exclusive: true,
        };
        let irq_label_len = format_grant_label(&mut label, "driver-host-touchpad", &irq_grant);
        let irq_label = &label[..irq_label_len.min(label.len())];
        if let Err((error, _handle)) = bootstrap.write_handle(irq_label, irq) {
            init_logln!(
                logger,
                "[init] touchpad: IRQ transfer failed: {}",
                error.as_str()
            );
        }
    }
    let mut address = [0u8; 40];
    let address_len = {
        let mut writer = FixedWriter::new(&mut address);
        let _ = writer.write_bytes(b"touchpad:platform:addr=0x");
        let _ = writer.write_hex_u64(u64::from(platform.slave_address));
        writer.len()
    };
    let _ = bootstrap.write(&address[..address_len]);
    if let Err((error, _handle)) =
        dm_channel.write_handle(b"touchpad-host", mouse_manager.into_handle())
    {
        init_logln!(
            logger,
            "[init] touchpad: host channel transfer failed: {}",
            error.as_str()
        );
        return;
    }
    init_logln!(
        logger,
        "[init] touchpad: DesignWare at {:#x}+{:#x} addr={:#04x} launched",
        platform.mmio_base,
        platform.mmio_len,
        platform.slave_address
    );
}

/// Launch the I2C-HID touchpad smoke service and transfer its two
/// `IoPort` grants (sim controller index 0x6A + data 0x6B, exclusive)
/// over the bootstrap channel. Same shape as [`launch_ec_sim`].
#[cfg(feature = "touchpad-sim")]
fn launch_touchpad_sim(logger: &mut InitLogger) -> Option<(Process, Channel)> {
    use libcanvas::manifest::ResourceGrant;
    use libcanvas::resource::{kind, Resource};

    let index_grant = ResourceGrant {
        kind: kind::IO_PORT,
        base: 0x6a,
        len: 1,
        exclusive: true,
    };
    let data_grant = ResourceGrant {
        kind: kind::IO_PORT,
        base: 0x6b,
        len: 1,
        exclusive: true,
    };
    let mint = |grant: &ResourceGrant| {
        Resource::create(grant.kind, grant.base, grant.len, grant.exclusive)
    };
    let index_port = match mint(&index_grant) {
        Ok(r) => r,
        Err(e) => {
            init_logln!(
                logger,
                "[init] touchpad-sim: index IoPort mint failed: {}",
                e.as_str()
            );
            return None;
        }
    };
    let data_port = match mint(&data_grant) {
        Ok(r) => r,
        Err(e) => {
            init_logln!(
                logger,
                "[init] touchpad-sim: data IoPort mint failed: {}",
                e.as_str()
            );
            return None;
        }
    };
    let (process, bootstrap) =
        match libcanvas::process::spawn_elf("driver-host-touchpad", TOUCHPAD_ELF) {
            Ok(pair) => pair,
            Err(e) => {
                init_logln!(logger, "[init] touchpad-sim: spawn failed: {}", e.as_str());
                return None;
            }
        };
    let mut label = [0u8; 96];
    let index_label_len = format_grant_label(&mut label, "touchpad-sim", &index_grant);
    let index_label = &label[..index_label_len.min(label.len())];
    if let Err((e, _handle)) = bootstrap.write_handle(index_label, index_port.into_handle()) {
        init_logln!(
            logger,
            "[init] touchpad-sim: index IoPort transfer failed: {}",
            e.as_str()
        );
        return None;
    }
    let data_label_len = format_grant_label(&mut label, "touchpad-sim", &data_grant);
    let data_label = &label[..data_label_len.min(label.len())];
    if let Err((e, _handle)) = bootstrap.write_handle(data_label, data_port.into_handle()) {
        init_logln!(
            logger,
            "[init] touchpad-sim: data IoPort transfer failed: {}",
            e.as_str()
        );
        return None;
    }
    init_logln!(logger, "[init] touchpad-sim: launched (I2C-HID smoke)");
    Some((process, bootstrap))
}

/// Launch the ec-sim test service and transfer its two `IoPort` grants
/// (data 0x62 + status/cmd 0x66, exclusive) over the bootstrap channel.
/// Same shape as [`launch_shutdown_broker`] minus the critical mark and
/// go barrier: a test service may die without taking the machine with
/// it.
#[cfg(feature = "ec-sim")]
fn launch_ec_sim(logger: &mut InitLogger) -> Option<(Process, Channel)> {
    use libcanvas::manifest::ResourceGrant;
    use libcanvas::resource::{kind, Resource};

    // Two single-port grants (data 0x62, status/cmd 0x66) so neither
    // collides with the shutdown-broker's exclusive 0x64 claim.
    let data_grant = ResourceGrant {
        kind: kind::IO_PORT,
        base: 0x62,
        len: 1,
        exclusive: true,
    };
    let ctrl_grant = ResourceGrant {
        kind: kind::IO_PORT,
        base: 0x66,
        len: 1,
        exclusive: true,
    };
    let mint = |grant: &ResourceGrant| {
        Resource::create(grant.kind, grant.base, grant.len, grant.exclusive)
    };
    let data_port = match mint(&data_grant) {
        Ok(r) => r,
        Err(e) => {
            init_logln!(
                logger,
                "[init] ec-sim: data IoPort mint failed: {}",
                e.as_str()
            );
            return None;
        }
    };
    let ctrl_port = match mint(&ctrl_grant) {
        Ok(r) => r,
        Err(e) => {
            init_logln!(
                logger,
                "[init] ec-sim: ctrl IoPort mint failed: {}",
                e.as_str()
            );
            return None;
        }
    };
    let (process, bootstrap) = match libcanvas::process::spawn_elf("ec-sim", EC_SIM_ELF) {
        Ok(pair) => pair,
        Err(e) => {
            init_logln!(logger, "[init] ec-sim: spawn failed: {}", e.as_str());
            return None;
        }
    };
    let mut label = [0u8; 96];
    let data_label_len = format_grant_label(&mut label, "ec-sim", &data_grant);
    let data_label = &label[..data_label_len.min(label.len())];
    if let Err((e, _handle)) = bootstrap.write_handle(data_label, data_port.into_handle()) {
        init_logln!(
            logger,
            "[init] ec-sim: data IoPort transfer failed: {}",
            e.as_str()
        );
        return None;
    }
    let ctrl_label_len = format_grant_label(&mut label, "ec-sim", &ctrl_grant);
    let ctrl_label = &label[..ctrl_label_len.min(label.len())];
    if let Err((e, _handle)) = bootstrap.write_handle(ctrl_label, ctrl_port.into_handle()) {
        init_logln!(
            logger,
            "[init] ec-sim: ctrl IoPort transfer failed: {}",
            e.as_str()
        );
        return None;
    }
    let mut buf = [0u8; 64];
    let mut attempts = 0u32;
    loop {
        match bootstrap.read_into(&mut buf) {
            Ok(n) if &buf[..n] == b"ec-sim:ready" => {
                init_logln!(logger, "[init] ec-sim: ready");
            }
            Ok(n) if &buf[..n] == b"ec-sim:done" => {
                // The suite finished and released its IoPort grants, so
                // launch_driver_host_ec can mint 0x62/0x66 next.
                init_logln!(logger, "[init] ec-sim: suite done; ports released");
                return Some((process, bootstrap));
            }
            Ok(_) => {}
            Err(ErrorCode::ShouldWait) | Err(ErrorCode::TimedOut) => {}
            Err(e) => {
                init_logln!(logger, "[init] ec-sim: ready wait failed: {}", e.as_str());
                return None;
            }
        }
        attempts += 1;
        if attempts > 100_000 {
            init_logln!(logger, "[init] ec-sim: ready timeout");
            return None;
        }
        libcanvas::process::yield_now();
    }
}

/// Launch the userspace EC driver (`driver-host-ec`), mint and transfer
/// its two `IoPort` grants (data 0x62 + status/cmd 0x66, exclusive) and
/// the `ec-host` service channel server end, and hand the client end to
/// DriverManager for forwarding to the uACPI runtime. Waits for the
/// ready message.
fn launch_driver_host_ec(
    logger: &mut InitLogger,
    driver_manager: &Option<(Process, Channel)>,
) -> Option<(Process, Channel)> {
    use libcanvas::manifest::ResourceGrant;
    use libcanvas::resource::{kind, Resource};

    let Some((_, dm_bootstrap)) = driver_manager else {
        init_logln!(logger, "[init] driver-host-ec: no DriverManager channel");
        return None;
    };
    let (client_end, server_end) = match Channel::pair() {
        Ok(pair) => pair,
        Err(e) => {
            init_logln!(
                logger,
                "[init] driver-host-ec: channel pair failed: {}",
                e.as_str()
            );
            return None;
        }
    };
    if let Err((e, _handle)) = dm_bootstrap.write_handle(b"acpi-ec-host", client_end.into_handle())
    {
        init_logln!(
            logger,
            "[init] driver-host-ec: client channel transfer failed: {}",
            e.as_str()
        );
        return None;
    }
    let (ctl_client, ctl_server) = match Channel::pair() {
        Ok(pair) => pair,
        Err(e) => {
            init_logln!(
                logger,
                "[init] driver-host-ec: ctl channel pair failed: {}",
                e.as_str()
            );
            return None;
        }
    };
    if let Err((e, _handle)) = dm_bootstrap.write_handle(b"ec-ctl", ctl_client.into_handle()) {
        init_logln!(
            logger,
            "[init] driver-host-ec: ctl channel transfer failed: {}",
            e.as_str()
        );
        return None;
    }
    let data_grant = ResourceGrant {
        kind: kind::IO_PORT,
        base: 0x62,
        len: 1,
        exclusive: true,
    };
    let ctrl_grant = ResourceGrant {
        kind: kind::IO_PORT,
        base: 0x66,
        len: 1,
        exclusive: true,
    };
    let idx_grant = ResourceGrant {
        kind: kind::IO_PORT,
        base: 0x2E,
        len: 1,
        exclusive: true,
    };
    let idxd_grant = ResourceGrant {
        kind: kind::IO_PORT,
        base: 0x2F,
        len: 1,
        exclusive: true,
    };
    let data_port = match Resource::create(
        data_grant.kind,
        data_grant.base,
        data_grant.len,
        data_grant.exclusive,
    ) {
        Ok(r) => r,
        Err(e) => {
            init_logln!(
                logger,
                "[init] driver-host-ec: data IoPort mint failed: {}",
                e.as_str()
            );
            return None;
        }
    };
    let ctrl_port = match Resource::create(
        ctrl_grant.kind,
        ctrl_grant.base,
        ctrl_grant.len,
        ctrl_grant.exclusive,
    ) {
        Ok(r) => r,
        Err(e) => {
            init_logln!(
                logger,
                "[init] driver-host-ec: ctrl IoPort mint failed: {}",
                e.as_str()
            );
            return None;
        }
    };
    let idx_port = match Resource::create(
        idx_grant.kind,
        idx_grant.base,
        idx_grant.len,
        idx_grant.exclusive,
    ) {
        Ok(r) => r,
        Err(e) => {
            init_logln!(
                logger,
                "[init] driver-host-ec: index IoPort mint failed: {}",
                e.as_str()
            );
            return None;
        }
    };
    let idxd_port = match Resource::create(
        idxd_grant.kind,
        idxd_grant.base,
        idxd_grant.len,
        idxd_grant.exclusive,
    ) {
        Ok(r) => r,
        Err(e) => {
            init_logln!(
                logger,
                "[init] driver-host-ec: index-data IoPort mint failed: {}",
                e.as_str()
            );
            return None;
        }
    };
    let spawned = libcanvas::process::spawn_elf("driver-host-ec", DRIVER_HOST_EC_ELF);
    let (process, bootstrap) = match spawned {
        Ok(pair) => pair,
        Err(e) => {
            init_logln!(
                logger,
                "[init] driver-host-ec: spawn failed: {}",
                e.as_str()
            );
            return None;
        }
    };
    let mut label = [0u8; 96];
    let data_label_len = format_grant_label(&mut label, "driver-host-ec", &data_grant);
    let data_label = &label[..data_label_len.min(label.len())];
    if let Err((e, _handle)) = bootstrap.write_handle(data_label, data_port.into_handle()) {
        init_logln!(
            logger,
            "[init] driver-host-ec: data IoPort transfer failed: {}",
            e.as_str()
        );
        return None;
    }
    let ctrl_label_len = format_grant_label(&mut label, "driver-host-ec", &ctrl_grant);
    let ctrl_label = &label[..ctrl_label_len.min(label.len())];
    if let Err((e, _handle)) = bootstrap.write_handle(ctrl_label, ctrl_port.into_handle()) {
        init_logln!(
            logger,
            "[init] driver-host-ec: ctrl IoPort transfer failed: {}",
            e.as_str()
        );
        return None;
    }
    let idx_label_len = format_grant_label(&mut label, "driver-host-ec", &idx_grant);
    let idx_label = &label[..idx_label_len.min(label.len())];
    if let Err((e, _handle)) = bootstrap.write_handle(idx_label, idx_port.into_handle()) {
        init_logln!(
            logger,
            "[init] driver-host-ec: index IoPort transfer failed: {}",
            e.as_str()
        );
        return None;
    }
    let idxd_label_len = format_grant_label(&mut label, "driver-host-ec", &idxd_grant);
    let idxd_label = &label[..idxd_label_len.min(label.len())];
    if let Err((e, _handle)) = bootstrap.write_handle(idxd_label, idxd_port.into_handle()) {
        init_logln!(
            logger,
            "[init] driver-host-ec: index-data IoPort transfer failed: {}",
            e.as_str()
        );
        return None;
    }
    if let Err((e, _handle)) = bootstrap.write_handle(b"ec-host", server_end.into_handle()) {
        init_logln!(
            logger,
            "[init] driver-host-ec: service channel transfer failed: {}",
            e.as_str()
        );
        return None;
    }
    if let Err((e, _handle)) = bootstrap.write_handle(b"ec-ctl", ctl_server.into_handle()) {
        init_logln!(
            logger,
            "[init] driver-host-ec: ctl channel transfer failed: {}",
            e.as_str()
        );
        return None;
    }
    let mut buf = [0u8; 64];
    let mut attempts = 0u32;
    loop {
        match bootstrap.read_into(&mut buf) {
            Ok(n) if &buf[..n] == b"driver-host-ec:ready" => {
                init_logln!(logger, "[init] driver-host-ec: ready");
                return Some((process, bootstrap));
            }
            Ok(_) => {}
            Err(ErrorCode::ShouldWait) | Err(ErrorCode::TimedOut) => {}
            Err(e) => {
                init_logln!(
                    logger,
                    "[init] driver-host-ec: ready wait failed: {}",
                    e.as_str()
                );
                return None;
            }
        }
        attempts += 1;
        if attempts > 100_000 {
            init_logln!(logger, "[init] driver-host-ec: ready timeout");
            return None;
        }
        libcanvas::process::yield_now();
    }
}

/// Launch the userspace shutdown-broker, transfer it the two Resource
/// handles it needs (IoPort 0x64 + PowerControl), mark it critical, and
/// wait for its ready message. On any failure returns `None`; the main
/// supervisor loop then falls back to the legacy `SystemShutdown`
/// syscall path.
fn launch_shutdown_broker(logger: &mut InitLogger) -> Option<(Process, Channel)> {
    use libcanvas::manifest::ResourceGrant;
    use libcanvas::resource::{kind, Resource};

    // 1. Mint the two capabilities before spawn so any Resource-create
    // failure is diagnosed before we commit the child process.
    let ioport_grant = ResourceGrant {
        kind: kind::IO_PORT,
        base: 0x64,
        len: 1,
        exclusive: true,
    };
    let power_grant = ResourceGrant {
        kind: kind::POWER_CONTROL,
        base: 0,
        len: 0,
        exclusive: true,
    };
    let ioport = match Resource::create(
        ioport_grant.kind,
        ioport_grant.base,
        ioport_grant.len,
        ioport_grant.exclusive,
    ) {
        Ok(r) => r,
        Err(e) => {
            init_logln!(
                logger,
                "[init] shutdown-broker: IoPort resource mint failed: {}",
                e.as_str()
            );
            return None;
        }
    };
    let power = match Resource::create(
        power_grant.kind,
        power_grant.base,
        power_grant.len,
        power_grant.exclusive,
    ) {
        Ok(r) => r,
        Err(e) => {
            init_logln!(
                logger,
                "[init] shutdown-broker: PowerControl mint failed: {}",
                e.as_str()
            );
            drop(ioport);
            return None;
        }
    };

    // 2. Spawn the broker.
    let (process, bootstrap) =
        match libcanvas::process::spawn_elf("shutdown-broker", SHUTDOWN_BROKER_ELF) {
            Ok(pair) => pair,
            Err(e) => {
                init_logln!(
                    logger,
                    "[init] shutdown-broker: spawn failed: {}",
                    e.as_str()
                );
                drop(ioport);
                drop(power);
                return None;
            }
        };
    init_logln!(logger, "[init] shutdown-broker: spawned");

    // 3. Transfer capabilities via labelled bootstrap messages. Labels
    // are the same format PR-C uses for other manifest grants so the
    // broker can reuse a single parser.
    let mut label = [0u8; 96];
    let ioport_label_len = format_grant_label(&mut label, "shutdown-broker", &ioport_grant);
    let ioport_label = &label[..ioport_label_len.min(label.len())];
    if let Err((e, _handle)) = bootstrap.write_handle(ioport_label, ioport.into_handle()) {
        init_logln!(
            logger,
            "[init] shutdown-broker: IoPort transfer failed: {}",
            e.as_str()
        );
        drop(power);
        return None;
    }
    let mut label2 = [0u8; 96];
    let power_label_len = format_grant_label(&mut label2, "shutdown-broker", &power_grant);
    let power_label = &label2[..power_label_len.min(label2.len())];
    if let Err((e, _handle)) = bootstrap.write_handle(power_label, power.into_handle()) {
        init_logln!(
            logger,
            "[init] shutdown-broker: PowerControl transfer failed: {}",
            e.as_str()
        );
        return None;
    }

    // 4. Mark critical *before* the go barrier, so a broker crash
    // between now and the shutdown command trips the kernel's
    // critical-exit halt fallback.
    if let Err(e) = libcanvas::resource::mark_process_critical(process.handle().raw()) {
        init_logln!(
            logger,
            "[init] shutdown-broker: mark_critical failed: {}",
            e.as_str()
        );
        return None;
    }
    init_logln!(logger, "[init] shutdown-broker: marked critical");

    // 5. Release the broker into its main loop.
    if let Err(e) = bootstrap.write(b"shutdown-broker:go") {
        init_logln!(
            logger,
            "[init] shutdown-broker: go message failed: {}",
            e.as_str()
        );
        return None;
    }

    // 6. Wait for the ready ack.
    let mut buf = [0u8; 64];
    let mut attempts = 0u32;
    loop {
        match bootstrap.read_into(&mut buf) {
            Ok(n) if &buf[..n] == b"shutdown-broker:ready" => {
                init_logln!(logger, "[init] shutdown-broker: ready");
                return Some((process, bootstrap));
            }
            Ok(_) => {}
            Err(ErrorCode::ShouldWait) | Err(ErrorCode::TimedOut) => {}
            Err(e) => {
                init_logln!(
                    logger,
                    "[init] shutdown-broker: ready-wait failed: {}",
                    e.as_str()
                );
                return None;
            }
        }
        attempts = attempts.saturating_add(1);
        if attempts >= 200_000 {
            init_logln!(logger, "[init] shutdown-broker: ready timeout");
            return None;
        }
        if attempts >= 256 && (attempts & 63) == 0 {
            libcanvas::system::sleep_ms(10);
        } else {
            libcanvas::process::yield_now();
        }
    }
}

/// Deliver a `FrameDraw` capability duplicate to a graphics consumer.
///
/// The kernel mints exactly one exclusive `FrameDraw` resource and
/// installs it at `INIT_FRAME_DRAW_HANDLE` in the initial process. A second *mint* of the kind is impossible — the
/// per-kind overlap check rejects any other resource over `[0, 1)` —
/// so several consumers (terminal, doom, ...) are onboarded by
/// duplicating the installed handle and transferring each duplicate
/// over the consumer's bootstrap channel. Every consumer ends up
/// holding a live handle to the same single resource; the kernel's
/// per-caller blit check stays the only gate, and no new authority is
/// ever minted.
///
/// Without this handoff every consumer's blit bounces with
/// `AccessDenied` (their handle tables hold no `FrameDraw` slot), and
/// the screen freezes on the last frame init itself drew.
///
/// `installed` is the caller's long-lived owner of the installed handle
/// (see `_start`): duplicating from a temporary wrapper would close the slot on
/// drop and make every consumer after the first fail with `bad handle`.
fn send_frame_draw_capability(
    logger: &mut InitLogger,
    bootstrap: &Channel,
    consumer: &str,
    installed: &libcanvas::handle::Handle,
) {
    let duplicate_rights = libcanvas::rights::DUPLICATE
        | libcanvas::rights::TRANSFER
        | libcanvas::rights::READ
        | libcanvas::rights::WRITE;
    let duplicate = match installed.duplicate(duplicate_rights) {
        Ok(duplicate) => duplicate,
        Err(error) => {
            init_logln!(
                logger,
                "[init] FrameDraw duplicate for {} failed: {}",
                consumer,
                error.as_str()
            );
            return;
        }
    };
    match bootstrap.write_handle(b"framedraw", duplicate) {
        Ok(()) => init_logln!(
            logger,
            "[init] FrameDraw capability transferred to {}",
            consumer
        ),
        Err((error, _handle)) => init_logln!(
            logger,
            "[init] FrameDraw transfer to {} failed: {}",
            consumer,
            error.as_str()
        ),
    }
}

fn quiesce_driver_manager(
    dm_channel: Option<&Channel>,
    is_poweroff: bool,
    logger: &mut InitLogger,
) -> (bool, u8, u8) {
    let Some(dm) = dm_channel else {
        return (false, 0, 0);
    };
    let req: &[u8] = if is_poweroff {
        b"system:quiesce:poweroff"
    } else {
        b"system:quiesce:reboot"
    };
    if dm.write(req).is_err() {
        return (false, 0, 0);
    }
    let mut buf = [0u8; 64];
    for _ in 0..32 {
        match dm.read_optional_handle_timeout(&mut buf, 400) {
            Ok((_n, Some(h))) => drop(h),
            Ok((n, None)) if n == 14 && buf.starts_with(b"quiesce:ok:") => {
                let s5_valid = buf[11] != 0;
                let typa = buf[12] & 0x7;
                let typb = buf[13] & 0x7;
                init_logln!(
                    logger,
                    "[init] driver-manager quiesced (s5={}, slp_typ={}/{})",
                    s5_valid,
                    typa,
                    typb
                );
                return (s5_valid, typa, typb);
            }
            Ok((_n, None)) => continue,
            Err(_) => break,
        }
    }
    (false, 0, 0)
}

fn fallback_legacy_shutdown(logger: &mut InitLogger) {
    if let Err(error) = libcanvas::system::shutdown() {
        init_logln!(
            logger,
            "[init] shutdown request rejected: {}",
            error.as_str()
        );
    }
}

#[cfg(feature = "boot-selftest")]
mod selftests {
    use super::*;

    pub(super) fn run_boot_selftests(ui: &mut BootUi, logger: &mut InitLogger, bootfs: &Vmo) {
        ui.begin(b"selftest", logger);
        if libcanvas::diagnostics::user_pointer_guard_smoke_test() {
            init_logln!(logger, "[init] user pointer guard smoke OK");
        } else {
            init_logln!(logger, "[init] user pointer guard smoke FAILED");
        }

        run_vmo_check(logger);
        ui.step(b"selftest", 12);
        run_channel_check(logger);
        ui.step(b"selftest", 25);
        run_monotonic_clock_check(logger);
        ui.step(b"selftest", 37);
        run_smp_affinity_check(logger, bootfs);
        ui.step(b"selftest", 50);
        run_process_wait_stress(logger, bootfs);
        ui.step(b"selftest", 62);
        run_waitset_check(logger);
        ui.step(b"selftest", 75);
        run_fault_isolation_check(logger, bootfs);
        ui.step(b"selftest", 80);
        #[cfg(feature = "win64-smoke")]
        run_win64_host_smoke(logger, bootfs);
        run_dynamic_linking_smoke(logger, bootfs);
        ui.step(b"selftest", 90);
        run_shutdown_authorization_check(logger, bootfs);
        ui.end(b"selftest", StageState::Done, logger);
    }

    fn run_monotonic_clock_check(logger: &mut InitLogger) {
        let result = (|| -> libcanvas::Result<u64> {
            let (_tx, rx) = Channel::pair()?;
            let start = libcanvas::system::monotonic_ticks()?;
            let mut byte = [0u8; 1];
            match rx.read_into_timeout(&mut byte, 10) {
                Err(ErrorCode::TimedOut) => {}
                Ok(_) => return Err(ErrorCode::Busy),
                Err(error) => return Err(error),
            }
            Ok(libcanvas::system::monotonic_ticks()?.saturating_sub(start))
        })();

        match result {
            Ok(elapsed) if (9..=12).contains(&elapsed) => init_logln!(
                logger,
                "[init] monotonic clock OK (10-tick wait measured {} ticks)",
                elapsed
            ),
            Ok(elapsed) => init_logln!(
                logger,
                "[init] monotonic clock FAILED (measured {} ticks)",
                elapsed
            ),
            Err(error) => init_logln!(logger, "[init] monotonic clock FAILED ({})", error.as_str()),
        }
    }

    fn run_smp_affinity_check(logger: &mut InitLogger, lib_vmo: &Vmo) {
        let cpu_count = match libcanvas::system::cpu_count() {
            Ok(count) => count,
            Err(error) => {
                init_logln!(
                    logger,
                    "[init] SMP affinity self-test skipped ({})",
                    error.as_str()
                );
                return;
            }
        };
        if cpu_count < 2 {
            init_logln!(logger, "[init] SMP affinity self-test skipped (single CPU)");
            return;
        }
        let result = (|| -> libcanvas::Result<i64> {
            let (process, bootstrap) = libcanvas::process::spawn_elf_on_cpu_with_lib(
                "affinity-probe",
                FAULT_PROBE_ELF,
                1,
                lib_vmo,
            )?;
            match process.set_affinity(0) {
                Err(ErrorCode::Busy) => {}
                Ok(()) => return Err(ErrorCode::Busy),
                Err(error) => return Err(error),
            }
            bootstrap.write(b"cpu")?;
            wait_process_exit(&process)
        })();
        match result {
            Ok(1) => init_logln!(
                logger,
                "[init] SMP affinity self-test OK (child ran on CPU 1)"
            ),
            Ok(cpu) => init_logln!(
                logger,
                "[init] SMP affinity self-test FAILED (child ran on CPU {})",
                cpu
            ),
            Err(error) => init_logln!(
                logger,
                "[init] SMP affinity self-test FAILED ({})",
                error.as_str()
            ),
        }
    }

    fn wait_process_exit(process: &Process) -> libcanvas::Result<i64> {
        // Early boot must not park init indefinitely on a broken probe.
        // Fast cooperative polls handle immediate local exits; periodic 10 ms
        // sleeps after 256 polls prevent a solo-CPU spin in `--release` SMP
        // from exhausting the iteration budget while a child dynamic-links on
        // another core.
        for attempt in 0..100_000u32 {
            if let Some(code) = process.poll_exit()? {
                return Ok(code);
            }
            if attempt >= 256 && (attempt & 63) == 0 {
                libcanvas::system::sleep_ms(10);
            } else {
                libcanvas::process::yield_now();
            }
        }
        Err(ErrorCode::TimedOut)
    }

    /// Number of blocking `ProcessWait` wakes the self-test drives.
    ///
    /// 32 is the ordinary smoke; CI sets `HUESOS_LIFECYCLE_WAIT_STRESS=256` for
    /// the soak matrix. The value is baked in at build time by the kernel crate.
    fn lifecycle_wait_iterations() -> usize {
        match option_env!("HUESOS_LIFECYCLE_WAIT_STRESS") {
            Some("256") => 256,
            _ => 32,
        }
    }

    /// Drive the blocking `ProcessWait` path repeatedly.
    ///
    /// Each iteration spawns a probe child that yields before exiting, so the
    /// kernel must exercise wait registration, scheduler park/wake, lifecycle
    /// publication and exit-code delivery every single time. A single blocked
    /// wait proves the path works; this proves it keeps working under repetition,
    /// which is where stale-generation and reaper-timing bugs surface.
    fn run_process_wait_stress(logger: &mut InitLogger, lib_vmo: &Vmo) {
        let iterations = lifecycle_wait_iterations();
        for index in 0..iterations {
            let Ok((process, bootstrap)) =
                libcanvas::process::spawn_elf_with_lib("wait-probe", FAULT_PROBE_ELF, lib_vmo)
            else {
                init_logln!(
                    logger,
                    "[init] ProcessWait lifecycle FAILED (launch at {})",
                    index
                );
                return;
            };
            if bootstrap.write(b"wait").is_err() {
                init_logln!(
                    logger,
                    "[init] ProcessWait lifecycle FAILED (command at {})",
                    index
                );
                return;
            }
            drop(bootstrap);
            // The child yields before exit, so this must exercise wait registration,
            // scheduler park/wake, lifecycle publication, and exit-code delivery.
            match process.wait_exit() {
                Ok(0) => {
                    // The handle remains live after observation/reaping. A late
                    // ProcessWait must return the stored status without parking,
                    // and ProcessGetExitCode must report the identical result.
                    if process.wait_exit() != Ok(0) || process.poll_exit() != Ok(Some(0)) {
                        init_logln!(
                            logger,
                            "[init] ProcessWait lifecycle FAILED (repeat observation at {})",
                            index
                        );
                        return;
                    }
                    if (index + 1) % 32 == 0 && index + 1 != iterations {
                        init_logln!(
                            logger,
                            "[init] ProcessWait lifecycle progress {}/{}",
                            index + 1,
                            iterations
                        );
                    }
                }
                Ok(code) => {
                    init_logln!(
                        logger,
                        "[init] ProcessWait lifecycle FAILED (exit {} at {})",
                        code,
                        index
                    );
                    return;
                }
                Err(error) => {
                    init_logln!(
                        logger,
                        "[init] ProcessWait lifecycle FAILED ({} at {})",
                        error.as_str(),
                        index
                    );
                    return;
                }
            }
        }
        init_logln!(logger, "[init] ProcessWait repeated observation OK");
        let mode = if iterations == 256 { "soak" } else { "smoke" };
        init_logln!(
            logger,
            "[init] ProcessWait lifecycle {} OK ({} blocked wakes)",
            mode,
            iterations
        );
    }

    fn run_shutdown_authorization_check(logger: &mut InitLogger, lib_vmo: &Vmo) {
        let Ok((process, bootstrap)) =
            libcanvas::process::spawn_elf_with_lib("shutdown-probe", FAULT_PROBE_ELF, lib_vmo)
        else {
            init_logln!(logger, "[init] shutdown authorization FAILED (launch)");
            return;
        };
        if bootstrap.write(b"shutdown").is_err() {
            init_logln!(logger, "[init] shutdown authorization FAILED (command)");
            return;
        }
        drop(bootstrap);
        match wait_process_exit(&process) {
            Ok(0) => init_logln!(
                logger,
                "[init] shutdown authorization OK (unprivileged caller denied)"
            ),
            Ok(code) => init_logln!(
                logger,
                "[init] shutdown authorization FAILED (exit code {})",
                code
            ),
            Err(error) => init_logln!(
                logger,
                "[init] shutdown authorization FAILED ({})",
                error.as_str()
            ),
        }
    }

    /// Boot smoke for the minimal real `driver-host-win64`: the host spawns
    /// a guest copy of itself from BOOTFS (receiving this VMO by handle),
    /// maps the synthetic PE32+ driver into the guest VMAR, patches its IAT
    /// to the guest shim thunks, and must extract the ShadowProxy journal
    /// on the graceful bugcheck plus contain a hard #PF in the guest.
    #[cfg(feature = "win64-smoke")]
    fn run_win64_host_smoke(logger: &mut InitLogger, bootfs: &Vmo) {
        let result = (|| -> libcanvas::Result<i64> {
            // Spawn the parent from its BOOTFS entry (no embedded copy in
            // init: the generic debug boot job is within a few MiB of OOM
            // and every embedded KiB counts against it).
            let entry = find_bootfs_entry(bootfs, b"/drivers/driver-host-win64.elf")?;
            let (process, bootstrap) = libcanvas::process::spawn_elf_from_vmo(
                "driver-host-win64",
                bootfs,
                entry.offset,
                entry.len,
            )?;
            bootstrap.write(b"win64-parent")?;
            // Same rights as send_bootfs_vmo: DUPLICATE is required on the
            // source or the kernel denies duplicating further (the earlier
            // READ|MAP|TRANSFER set failed with access denied).
            let dup = bootfs.duplicate(
                libcanvas::rights::READ
                    | libcanvas::rights::DUPLICATE
                    | libcanvas::rights::TRANSFER,
            )?;
            bootstrap
                .write_handle(b"bootfs", dup.into_handle())
                .map_err(|(error, _handle)| error)?;
            drop(bootstrap);
            wait_process_exit(&process)
        })();
        match result {
            Ok(0) => init_logln!(logger, "[init] win64 driver-host smoke OK"),
            Ok(code) => {
                init_logln!(
                    logger,
                    "[init] win64 driver-host smoke FAILED (exit {code})"
                )
            }
            Err(error) => {
                init_logln!(
                    logger,
                    "[init] win64 driver-host smoke FAILED ({})",
                    error.as_str()
                )
            }
        }
    }

    fn run_fault_isolation_check(logger: &mut InitLogger, lib_vmo: &Vmo) {
        let cases: [(&[u8], i64); 4] = [
            (b"page", libcanvas::fault_exit::PAGE_FAULT),
            (b"opcode", libcanvas::fault_exit::INVALID_OPCODE),
            (b"gpf", libcanvas::fault_exit::GENERAL_PROTECTION),
            (b"divide", libcanvas::fault_exit::DIVIDE_ERROR),
        ];

        for (command, expected) in cases {
            let Ok((process, bootstrap)) =
                libcanvas::process::spawn_elf_with_lib("fault-probe", FAULT_PROBE_ELF, lib_vmo)
            else {
                init_logln!(logger, "[init] user fault isolation FAILED (launch)");
                return;
            };
            if let Err(error) = bootstrap.write(command) {
                init_logln!(
                    logger,
                    "[init] user fault isolation FAILED (command: {})",
                    error.as_str()
                );
                return;
            }
            drop(bootstrap);
            match wait_process_exit(&process) {
                Ok(code) if code == expected => {}
                Ok(code) => {
                    init_logln!(
                        logger,
                        "[init] user fault isolation FAILED (exit code {}, expected {})",
                        code,
                        expected
                    );
                    return;
                }
                Err(error) => {
                    init_logln!(
                        logger,
                        "[init] user fault isolation FAILED ({})",
                        error.as_str()
                    );
                    return;
                }
            }
        }
        init_logln!(
            logger,
            "[init] user fault isolation OK (#PF/#UD/#GP/#DE contained)"
        );
    }

    fn copy_bootfs_file_to_exec_vmo(bootfs: &Vmo, path: &[u8]) -> libcanvas::Result<Vmo> {
        let entry = find_bootfs_entry(bootfs, path)?;
        let aligned = (entry.len + 4095) & !4095;
        let vmo = Vmo::create_with_flags(aligned, libcanvas::vmo_create_flags::EXECUTABLE)?;
        let mut buf = [0u8; 4096];
        let mut copied = 0u64;
        while copied < entry.len {
            let chunk = (entry.len - copied).min(buf.len() as u64) as usize;
            let read_n = bootfs.read(entry.offset + copied, &mut buf[..chunk])?;
            if read_n != chunk {
                return Err(ErrorCode::Internal);
            }
            let wrote_n = vmo.write(copied, &buf[..chunk])?;
            if wrote_n != chunk {
                return Err(ErrorCode::Internal);
            }
            copied += chunk as u64;
        }
        Ok(vmo)
    }

    fn run_dynamic_linking_smoke(logger: &mut InitLogger, lib_vmo: &Vmo) {
        let Ok((c_proc, c_boot)) =
            libcanvas::process::spawn_elf_with_lib("dyn-c-smoke", DYN_C_SMOKE_ELF, lib_vmo)
        else {
            init_logln!(logger, "[init] dynamic linking smoke FAILED (c launch)");
            return;
        };
        drop(c_boot);
        match wait_process_exit(&c_proc) {
            Ok(0) => {}
            Ok(code) => {
                init_logln!(
                    logger,
                    "[init] dynamic linking smoke FAILED (c exit {})",
                    code
                );
                return;
            }
            Err(error) => {
                init_logln!(
                    logger,
                    "[init] dynamic linking smoke FAILED (c wait: {})",
                    error.as_str()
                );
                return;
            }
        }

        let Ok(plugin_vmo) = copy_bootfs_file_to_exec_vmo(lib_vmo, b"/lib/libsmoke_plugin.so")
        else {
            init_logln!(
                logger,
                "[init] dynamic linking smoke FAILED (plugin vmo extract)"
            );
            return;
        };
        let Ok((r_proc, r_boot)) =
            libcanvas::process::spawn_elf_with_lib("dyn-rust-smoke", DYN_RUST_SMOKE_ELF, lib_vmo)
        else {
            init_logln!(logger, "[init] dynamic linking smoke FAILED (rust launch)");
            return;
        };
        if let Err((error, _handle)) = r_boot.write_handle(b"plugin-vmo", plugin_vmo.into_handle())
        {
            init_logln!(
                logger,
                "[init] dynamic linking smoke FAILED (plugin handle send: {})",
                error.as_str()
            );
            return;
        }
        drop(r_boot);
        match wait_process_exit(&r_proc) {
            Ok(0) => {
                init_logln!(logger, "[init] dynamic linking smoke OK");
            }
            Ok(code) => {
                init_logln!(
                    logger,
                    "[init] dynamic linking smoke FAILED (rust exit {})",
                    code
                );
            }
            Err(error) => {
                init_logln!(
                    logger,
                    "[init] dynamic linking smoke FAILED (rust wait: {})",
                    error.as_str()
                );
            }
        }
    }

    fn run_vmo_check(logger: &mut InitLogger) {
        let payload = b"HuesOS VMO round-trip OK\n";
        let ok = (|| -> libcanvas::Result<bool> {
            let vmo = Vmo::create(4096)?;
            vmo.write(0, payload)?;
            let mut readback = [0u8; 32];
            let n = vmo.read(0, &mut readback)?;
            Ok(n >= payload.len() && &readback[..payload.len()] == payload)
        })();

        match ok {
            Ok(true) => init_logln!(logger, "[init] VMO read/write round-trip OK"),
            Ok(false) => init_logln!(
                logger,
                "[init] VMO read/write round-trip FAILED (data mismatch)"
            ),
            Err(e) => init_logln!(
                logger,
                "[init] VMO read/write round-trip FAILED ({})",
                e.as_str()
            ),
        }
    }

    fn run_channel_check(logger: &mut InitLogger) {
        let msg = b"ping over huesos channel\n";
        let ok = (|| -> libcanvas::Result<bool> {
            let (tx, rx) = libcanvas::Channel::pair()?;
            tx.write(msg)?;
            let (buf, n) = rx.read()?;
            Ok(n == msg.len() && &buf[..n] == msg)
        })();

        match ok {
            Ok(true) => init_logln!(logger, "[init] channel IPC round-trip OK"),
            Ok(false) => init_logln!(
                logger,
                "[init] channel IPC round-trip FAILED (data mismatch)"
            ),
            Err(e) => init_logln!(
                logger,
                "[init] channel IPC round-trip FAILED ({})",
                e.as_str()
            ),
        }
    }

    /// Regression suite for `Syscall::WaitSetWait`.
    ///
    /// Three properties, each a live end-to-end syscall probe:
    ///
    /// 1. **READABLE fires on channel wake.** A `wait_any` on the empty
    ///    receiver returns pending; after the peer writes a message the
    ///    same wait wakes and reports `Signals::READABLE` for the item.
    ///    The read then returns the payload — proving the wake was not
    ///    a spurious poll.
    ///
    /// 2. **`timeout_ticks` is honoured.** A `wait_any` on a channel
    ///    that never becomes readable returns `Err(TimedOut)` within
    ///    the requested budget. Between PR #126 and this PR the kernel
    ///    silently ignored `timeout_ticks` and looped forever, and the
    ///    only reason it did not lock up any real boot was that every
    ///    caller either passed `0` (wait forever) or had a peer that
    ///    eventually wrote something. driver-host-input was the first
    ///    caller that actually depended on timeout firing, and it
    ///    stalled.
    ///
    /// 3. **Ports report `READABLE`, not `SIGNALED`.** Bound-key IRQ
    ///    packets on a Port were previously reported under
    ///    `Signals::SIGNALED` while every driver awaited `READABLE`, so
    ///    the two never intersected and Port-based `wait_any` never
    ///    fired. Rectified in the same PR as this test.
    fn run_waitset_check(logger: &mut InitLogger) {
        use libcanvas::{wait_any, Signals, WaitItem};

        init_logln!(logger, "[init] waitset self-test starting");

        // Property 1 — READABLE fires on channel wake.
        let Ok((tx, rx)) = libcanvas::Channel::pair() else {
            init_logln!(logger, "[init] waitset self-test FAILED (channel pair)");
            return;
        };
        if let Err(e) = tx.write(b"waitset-probe") {
            init_logln!(
                logger,
                "[init] waitset self-test FAILED (write: {})",
                e.as_str()
            );
            return;
        }
        let items = [WaitItem::new(rx.handle().raw(), Signals::READABLE, 7)];
        match wait_any(&items, 0) {
            Ok(outcome) => {
                let found = outcome
                    .satisfied()
                    .iter()
                    .any(|r| r.key == 7 && (r.active_signals & Signals::READABLE.bits()) != 0);
                if !found {
                    init_logln!(
                        logger,
                        "[init] waitset self-test FAILED (READABLE not reported for channel)"
                    );
                    return;
                }
            }
            Err(e) => {
                init_logln!(
                    logger,
                    "[init] waitset self-test FAILED (channel wait_any: {})",
                    e.as_str()
                );
                return;
            }
        }
        init_logln!(logger, "[init] waitset self-test channel-readable OK");
        // Drain the probe message so the next iteration starts empty.
        let mut buf = [0u8; 32];
        let _ = rx.read_into(&mut buf);

        // Property 2 — timeout_ticks is honoured.
        let empty_items = [WaitItem::new(rx.handle().raw(), Signals::READABLE, 8)];
        match wait_any(&empty_items, 4) {
            Err(libcanvas::ErrorCode::TimedOut) => {}
            Ok(_) => {
                init_logln!(
                    logger,
                    "[init] waitset self-test FAILED (timeout returned Ok on empty channel)"
                );
                return;
            }
            Err(e) => {
                init_logln!(
                    logger,
                    "[init] waitset self-test FAILED (timeout wait_any: {})",
                    e.as_str()
                );
                return;
            }
        }
        init_logln!(logger, "[init] waitset self-test channel-timeout OK");

        // Property 3 — Port with no packet queued parks past the
        // deadline (times out) instead of spinning. This closes the
        // second half of the WaitSetWait timeout regression: even for
        // a Port item (which has different signal semantics than a
        // Channel) the timeout budget must be honoured.
        //
        // The complementary "packet arrives → wait wakes with
        // READABLE" property for Ports is validated end-to-end at
        // runtime by the input-host driver loop and asserted by the
        // CI serial-marker chain; init cannot re-run that check
        // without stealing the keyboard IRQ capability from input-host
        // (Interrupt::keyboard is exclusive).
        let Ok(idle_port) = libcanvas::Port::create() else {
            init_logln!(logger, "[init] waitset self-test FAILED (port create)");
            return;
        };
        let idle_items = [WaitItem::new(
            idle_port.handle().raw(),
            Signals::READABLE,
            9,
        )];
        match wait_any(&idle_items, 4) {
            Err(libcanvas::ErrorCode::TimedOut) => {}
            Ok(_) => {
                init_logln!(
                    logger,
                    "[init] waitset self-test FAILED (port timeout returned Ok on empty port)"
                );
                return;
            }
            Err(e) => {
                init_logln!(
                    logger,
                    "[init] waitset self-test FAILED (idle port wait_any: {})",
                    e.as_str()
                );
                return;
            }
        }
        init_logln!(logger, "[init] waitset self-test port-timeout OK");

        // Property 4 — PEER_CLOSED wakes wait_any. This is the invariant
        // the shutdown-broker bootstrap loop depends on for its "peer
        // died before completing the handshake" fast-fail path: without
        // it, closing one end of a channel with no queued messages would
        // leave the other end permanently parked in wait_any(READABLE |
        // PEER_CLOSED). Regression coverage for the broker rewrite from
        // bounded-yield-loop to blocking wait_any in PR-H.
        let Ok((peer_tx, peer_rx)) = libcanvas::Channel::pair() else {
            init_logln!(
                logger,
                "[init] waitset self-test FAILED (peer channel pair)"
            );
            return;
        };
        drop(peer_tx);
        let peer_items = [WaitItem::new(
            peer_rx.handle().raw(),
            Signals::READABLE | Signals::PEER_CLOSED,
            10,
        )];
        match wait_any(&peer_items, 0) {
            Ok(outcome) => {
                let found = outcome
                    .satisfied()
                    .iter()
                    .any(|r| r.key == 10 && (r.active_signals & Signals::PEER_CLOSED.bits()) != 0);
                if !found {
                    init_logln!(
                        logger,
                        "[init] waitset self-test FAILED (PEER_CLOSED not reported on dropped tx)"
                    );
                    return;
                }
            }
            Err(e) => {
                init_logln!(
                    logger,
                    "[init] waitset self-test FAILED (peer wait_any: {})",
                    e.as_str()
                );
                return;
            }
        }
        init_logln!(logger, "[init] waitset self-test peer-closed OK");

        init_logln!(logger, "[init] waitset self-test OK");
    }
}

#[panic_handler]
fn panic(_info: &PanicInfo) -> ! {
    libcanvas::debug::write_str("[init] PANIC in userspace init\n");
    libcanvas::process::exit(-1);
}
