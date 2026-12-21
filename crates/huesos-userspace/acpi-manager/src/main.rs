//! Supervised isolated Ring-3 ACPI manager bootstrap.
//!
//! AP-6 validates generation-tagged lifecycle control plus retained archive,
//! broker, and self-VMAR capabilities. AP-7 additionally interprets the
//! archived `MCFG` table and publishes one bounded, immutable `HMCF`
//! config-window snapshot for DriverManager to retain. Full uACPI namespace
//! execution remains disabled until the later AML stages.

#![no_std]
#![no_main]

use core::panic::PanicInfo;
use core::sync::atomic::{AtomicBool, Ordering};
use huesos_abi::acpi_archive::{
    ArchiveReadError, ArchiveReader, ArchiveSummary, TABLE_ENTRY_BYTES,
};
use huesos_abi::acpi_broker::{ArchiveError, MAX_ARCHIVE_BYTES};
use huesos_abi::acpi_manager;
use huesos_abi::hmcf;
use huesos_abi::pci_iommu;
use libcanvas::{println, wait_any, Channel, ErrorCode, Signals, Vmar, Vmo, WaitItem};

#[global_allocator]
static HEAP: libcanvas::heap::ScudoHeap = libcanvas::heap::ScudoHeap::new();

/// Set when the AP-13 namespace load logged `UACPI_LOG_ERROR` messages.
/// Survives into AP-14 so the degradation reaches `NamespaceInitialized`.
static LOAD_AML_ERRORS: AtomicBool = AtomicBool::new(false);

struct BootstrapInputs {
    generation: Option<u64>,
    hello_flags: u32,
    archive: Option<Vmo>,
    broker: Option<libcanvas::acpi_broker::AcpiBroker>,
    self_vmar: Option<Vmar>,
    sci_irq: Option<libcanvas::Handle>,
    sci_settled: bool,
    hotplug_events: Option<Channel>,
    ec_host: Option<Channel>,
}

impl BootstrapInputs {
    const fn new() -> Self {
        Self {
            generation: None,
            hello_flags: 0,
            archive: None,
            broker: None,
            self_vmar: None,
            sci_irq: None,
            sci_settled: false,
            hotplug_events: None,
            ec_host: None,
        }
    }

    fn complete(&self) -> bool {
        self.generation.is_some()
            && self.archive.is_some()
            && self.broker.is_some()
            && self.self_vmar.is_some()
            && self.sci_settled
            && self.hotplug_events.is_some()
    }
}

#[unsafe(no_mangle)]
pub extern "C" fn _start() -> ! {
    // SAFETY: called once at process startup before any allocation or
    // additional thread exists.
    if unsafe { !HEAP.init() } {
        libcanvas::debug::write_str("[acpi-manager] hardened heap init failed\n");
        libcanvas::process::exit(-10);
    }
    println!("[acpi-manager] isolated Ring-3 service started");
    let bootstrap = libcanvas::channel::bootstrap();
    let Some(mut inputs) = receive_bootstrap(&bootstrap) else {
        libcanvas::process::exit(-1);
    };
    let Some(generation) = inputs.generation else {
        libcanvas::process::exit(-2);
    };
    send_phase(&bootstrap, generation, acpi_manager::PHASE_BOOTSTRAP);

    #[cfg(feature = "restart-smoke")]
    if generation == 1 && inputs.hello_flags & acpi_manager::HELLO_FLAG_INJECT_PRE_READY_EXIT != 0 {
        println!("[acpi-manager] injected pre-ready exit generation 1");
        libcanvas::process::exit(-70);
    }
    #[cfg(feature = "restart-smoke")]
    if inputs.hello_flags & acpi_manager::HELLO_FLAG_INJECT_PRE_READY_ALWAYS != 0 {
        println!(
            "[acpi-manager] injected pre-ready exit generation {}",
            generation
        );
        libcanvas::process::exit(-71);
    }

    let Some(archive) = inputs.archive.take() else {
        send_failure(
            &bootstrap,
            generation,
            acpi_manager::Status::MissingCapability,
            1,
        );
        libcanvas::process::exit(-3);
    };
    let summary = match validate_archive(&archive) {
        Ok(summary) => summary,
        Err(error) => {
            println!(
                "[acpi-manager] invalid table archive: {}",
                archive_error_name(error)
            );
            send_failure(
                &bootstrap,
                generation,
                acpi_manager::Status::InvalidArchive,
                error as u32,
            );
            libcanvas::process::exit(-4);
        }
    };
    println!(
        "[acpi-manager] validated ACPI archive v{}: {} tables, {} physical mappings, snapshot {}",
        summary.version, summary.table_count, summary.mapping_count, summary.firmware_snapshot_id
    );
    // AP-7: publish the bounded HMCF snapshot from the archived MCFG.
    // Never blocks readiness: absence of a valid MCFG is reported and
    // the lifecycle continues fail-closed (no HMCF, no config
    // authority downstream).
    send_phase(&bootstrap, generation, acpi_manager::PHASE_IMAGES);
    let hmcf_image = publish_hmcf(&bootstrap, generation, &archive, &summary);
    let hiom_image = encode_hiom_from_archive(generation, &archive, &summary);

    let Some(self_vmar) = inputs.self_vmar.take() else {
        send_failure(
            &bootstrap,
            generation,
            acpi_manager::Status::MissingCapability,
            3,
        );
        libcanvas::process::exit(-7);
    };
    send_phase(&bootstrap, generation, acpi_manager::PHASE_ARCHIVE);
    if let Err(err) = huesos_uacpi_runtime::install_archive(archive, self_vmar) {
        println!("[acpi-manager] archive installation failed: {:?}", err);
        send_failure(
            &bootstrap,
            generation,
            acpi_manager::Status::InvalidArchive,
            acpi_manager::FAIL_ARCHIVE_INSTALL,
        );
        libcanvas::process::exit(-7);
    }

    let Some(broker) = inputs.broker.take() else {
        send_failure(
            &bootstrap,
            generation,
            acpi_manager::Status::MissingCapability,
            2,
        );
        libcanvas::process::exit(-5);
    };
    send_phase(&bootstrap, generation, acpi_manager::PHASE_BROKER);
    if !verify_deny_by_default(&broker) {
        println!("[acpi-manager] broker deny-by-default self-test failed");
        send_failure(
            &bootstrap,
            generation,
            acpi_manager::Status::BrokerDenied,
            acpi_manager::FAIL_VERIFY,
        );
        libcanvas::process::exit(-6);
    }
    println!("[acpi-manager] broker deny-by-default self-test OK");
    let mut ec_host_installed = false;
    if let Some(ec_host) = inputs.ec_host.take() {
        huesos_uacpi_runtime::install_ec_host(ec_host);
        ec_host_installed = true;
    }
    if !huesos_uacpi_runtime::install_broker(broker, summary.firmware_snapshot_id) {
        println!("[acpi-manager] broker runtime installation failed");
        send_failure(
            &bootstrap,
            generation,
            acpi_manager::Status::BrokerDenied,
            acpi_manager::FAIL_INSTALL_BROKER,
        );
        libcanvas::process::exit(-6);
    }
    huesos_uacpi_runtime::work::reset_generation(generation);
    send_phase(&bootstrap, generation, acpi_manager::PHASE_IRQ);
    if let Some(sci_irq) = inputs.sci_irq.take() {
        if !huesos_uacpi_runtime::work::install_sci_irq(sci_irq) {
            println!("[acpi-manager] SCI Port/Interrupt installation failed");
            send_failure(
                &bootstrap,
                generation,
                acpi_manager::Status::BrokerDenied,
                acpi_manager::FAIL_INSTALL_SCI,
            );
            libcanvas::process::exit(-7);
        }
        println!("[acpi-manager] FADT SCI bound to private Port");
    } else {
        println!("[acpi-manager] no validated FADT SCI; hotplug IRQ delivery disabled");
    }
    let Some(hotplug_events) = inputs.hotplug_events.take() else {
        send_failure(
            &bootstrap,
            generation,
            acpi_manager::Status::MissingCapability,
            acpi_manager::FAIL_HOTPLUG_MISSING,
        );
        libcanvas::process::exit(-7);
    };
    if !huesos_uacpi_runtime::work::install_hotplug_channel(
        hotplug_events,
        summary.firmware_snapshot_id,
    ) {
        println!("[acpi-manager] private PCI hotplug channel installation failed");
        send_failure(
            &bootstrap,
            generation,
            acpi_manager::Status::MissingCapability,
            acpi_manager::FAIL_HOTPLUG_INSTALL,
        );
        libcanvas::process::exit(-7);
    }
    send_phase(&bootstrap, generation, acpi_manager::PHASE_LOAD);
    match huesos_uacpi_runtime::namespace::load_namespace(summary.firmware_snapshot_id) {
        Ok(ns) => {
            LOAD_AML_ERRORS.store(ns.aml_errors_logged, Ordering::Release);
            println!(
                "[acpi-manager] AML namespace loaded (snapshot {}, degraded={}, aml_errors={})",
                ns.snapshot_id, ns.degraded_opregions, ns.aml_errors_logged
            );
        }
        Err(err) => {
            println!("[acpi-manager] AML namespace load failed: {:?}", err);
            send_failure(
                &bootstrap,
                generation,
                acpi_manager::Status::BrokerDenied,
                acpi_manager::FAIL_LOAD,
            );
            libcanvas::process::exit(-7);
        }
    }
    let mut loaded_s5 = huesos_uacpi_runtime::power::probe_loaded_s5();
    println!(
        "[acpi-manager] pre-init _S5_ probe: avail={} typ={}/{} diag={} status={}",
        loaded_s5.available,
        loaded_s5.slp_typa,
        loaded_s5.slp_typb,
        loaded_s5.diag.label(),
        huesos_abi::power::uacpi_status_name(loaded_s5.status_code)
    );

    send_phase(&bootstrap, generation, acpi_manager::PHASE_NOTIFY);
    if let Err(err) = huesos_uacpi_runtime::namespace::install_hotplug_notify() {
        println!(
            "[acpi-manager] ACPI Notify handler installation failed: {:?}",
            err
        );
        send_failure(
            &bootstrap,
            generation,
            acpi_manager::Status::BrokerDenied,
            acpi_manager::FAIL_NOTIFY,
        );
        libcanvas::process::exit(-8);
    }
    println!("[acpi-manager] SCI -> GPE -> Notify hotplug bridge installed");

    if !send_control(
        &bootstrap,
        acpi_manager::Message::ready(generation, summary.table_count),
    ) {
        libcanvas::process::exit(-8);
    }
    println!(
        "[acpi-manager] generation {} archive/broker capabilities ready",
        generation
    );

    // Crash-after-readiness smoke: announce readiness, then die. The next
    // generation observes a peer-closed channel after a recorded Ready.
    #[cfg(feature = "restart-smoke")]
    if generation == 2 && inputs.hello_flags & acpi_manager::HELLO_FLAG_INJECT_POST_READY_EXIT != 0
    {
        println!("[acpi-manager] injected post-ready exit generation 2");
        libcanvas::process::exit(-72);
    }

    // Stale-control smoke: a single heartbeat carrying a foreign generation
    // must be ignored by DriverManager's generation check.
    #[cfg(feature = "restart-smoke")]
    if generation >= 3 && inputs.hello_flags & acpi_manager::HELLO_FLAG_INJECT_STALE_HEARTBEAT != 0
    {
        let _ = send_control(
            &bootstrap,
            acpi_manager::Message {
                opcode: acpi_manager::Opcode::Heartbeat,
                manager_generation: generation - 1,
                status: acpi_manager::Status::Ok,
                detail: 0,
            },
        );
        println!(
            "[acpi-manager] injected foreign-generation heartbeat {} (self {})",
            generation - 1,
            generation
        );
    }

    let mut fallback_ticks = 0u64;
    let mut last_heartbeat = monotonic_or(&mut fallback_ticks);
    let mut pending_mediation: Option<Channel> = None;
    let mut last_pci_generation: Option<u64> = None;
    let mut namespace_initialized = false;
    let initial_s5_typs = loaded_s5
        .available
        .then_some((loaded_s5.slp_typa, loaded_s5.slp_typb));
    // Publish the real probe verdict (e.g. `NotFound` + uACPI status) instead of
    // masking it behind `NsInitPending`: the pending state is already carried by
    // `FLAG_S5_NS_INIT_PENDING`, while the reason/status fields stay truthful
    // so `acpi` can show what the namespace probe actually saw.
    let mut power_vmo: Option<(Vmo, u32)> = publish_diag_hpwr(
        &bootstrap,
        generation,
        summary.firmware_snapshot_id,
        last_heartbeat,
        None,
        huesos_abi::power::FLAG_S5_NS_INIT_PENDING,
        loaded_s5.diag,
        loaded_s5.status_code,
        initial_s5_typs,
    );
    let mut ns_init_attempted = false;
    let mut mediation_wait_logged = false;
    let mut heartbeats_waiting_mediation: u32 = 0;
    loop {
        let now = monotonic_or(&mut fallback_ticks);
        if now.saturating_sub(last_heartbeat) >= 100 {
            let heartbeat = acpi_manager::Message {
                opcode: acpi_manager::Opcode::Heartbeat,
                manager_generation: generation,
                status: acpi_manager::Status::Ok,
                detail: 0,
            };
            if !send_control(&bootstrap, heartbeat) {
                libcanvas::process::exit(-9);
            }
            if namespace_initialized {
                if let Some((vmo, seq)) = power_vmo.as_mut() {
                    refresh_hpwr_vmo(vmo, seq, summary.firmware_snapshot_id, now);
                }
            } else if !ns_init_attempted {
                if !loaded_s5.available {
                    loaded_s5 = huesos_uacpi_runtime::power::probe_loaded_s5();
                }
                heartbeats_waiting_mediation = heartbeats_waiting_mediation.saturating_add(1);
                if heartbeats_waiting_mediation >= 8 {
                    if huesos_uacpi_runtime::pci_mediation_installed() {
                        println!(
                            "[acpi-manager] PCI mediation ready after {} hb; running ns init",
                            heartbeats_waiting_mediation
                        );
                        ns_init_attempted = true;
                        namespace_initialized = run_namespace_initialize(
                            &bootstrap,
                            &mut power_vmo,
                            &mut loaded_s5,
                            generation,
                            summary.firmware_snapshot_id,
                            now,
                            hmcf_image.as_ref().map(|(buf, len)| &buf[..*len]),
                            hiom_image.as_ref().map(|(buf, len)| &buf[..*len]),
                        );
                    } else if !mediation_wait_logged {
                        mediation_wait_logged = true;
                        println!(
                            "[acpi-manager] waiting for PCI mediation after {} hb (s5_cached={})",
                            heartbeats_waiting_mediation, loaded_s5.available
                        );
                    }
                }
            }
            last_heartbeat = now;
        }
        drain_mediation_bootstrap(
            &bootstrap,
            &mut pending_mediation,
            &mut ec_host_installed,
            &mut last_pci_generation,
            &mut namespace_initialized,
            &mut ns_init_attempted,
            &mut power_vmo,
            &mut loaded_s5,
            generation,
            summary.firmware_snapshot_id,
            now,
            hmcf_image.as_ref().map(|(buf, len)| &buf[..*len]),
            hiom_image.as_ref().map(|(buf, len)| &buf[..*len]),
        );
        if huesos_uacpi_runtime::work::poll_sci_packet() {
            if let Err(err) = huesos_uacpi_runtime::namespace::dispatch_sci() {
                println!("[acpi-manager] SCI dispatch failed: {:?}", err);
            }
            huesos_uacpi_runtime::work::acknowledge_sci();
            if namespace_initialized {
                if let Some((ref vmo, ref mut seq)) = power_vmo {
                    refresh_hpwr_vmo(vmo, seq, summary.firmware_snapshot_id, now);
                }
            }
        }
        let elapsed = now.saturating_sub(last_heartbeat);
        let timeout_ticks = 100u64.saturating_sub(elapsed).clamp(1, 100);
        let awaited = libcanvas::Signals::READABLE | libcanvas::Signals::PEER_CLOSED;
        let mut items = [libcanvas::WaitItem::new(bootstrap.handle().raw(), awaited, 0); 2];
        let mut item_count = 1usize;
        if let Some(port) = huesos_uacpi_runtime::work::sci_port_handle() {
            items[item_count] = libcanvas::WaitItem::new(port, awaited, 1);
            item_count += 1;
        }
        if let Err(err) = libcanvas::wait_any(&items[..item_count], timeout_ticks) {
            if err != ErrorCode::TimedOut {
                libcanvas::system::sleep_ms(10);
            }
        }
    }
}

/// Drain any mediation-channel traffic that arrives after readiness:
/// the one private channel end (label
/// [`huesos_abi::pci_mediation::MEDIATION_CHANNEL_LABEL`]), the
/// optional `ec-host` driver channel (userspace EC driver may start
/// after acpi-manager's launch batch), and the
/// plain `pci-config-read-gen:<generation>` announcement that binds the
/// PCI Manager generation. Once both are present, install/refresh the
/// mediation requester in `uacpi-runtime`, run the bounded self-test, and
/// (once per `acpi-manager` generation) execute AP-14 namespace
/// initialization (`_PIC(IOAPIC)`, `_REG`, `_STA`, `_INI`) followed by AP-15
/// `HPCI` root-bridge publication when eligible.
#[allow(clippy::too_many_arguments)]
fn drain_mediation_bootstrap(
    bootstrap: &Channel,
    pending_mediation: &mut Option<Channel>,
    ec_host_installed: &mut bool,
    last_pci_generation: &mut Option<u64>,
    namespace_initialized: &mut bool,
    ns_init_attempted: &mut bool,
    power_vmo: &mut Option<(Vmo, u32)>,
    loaded_s5: &mut huesos_uacpi_runtime::power::S5ProbeResult,
    generation: u64,
    firmware_snapshot_id: u64,
    now_ticks: u64,
    hmcf_bytes: Option<&[u8]>,
    hiom_bytes: Option<&[u8]>,
) {
    let mut bytes = [0u8; 64];
    for _ in 0..4 {
        match bootstrap.read_optional_handle(&mut bytes) {
            Ok((length, Some(handle)))
                if &bytes[..length] == huesos_abi::pci_mediation::MEDIATION_CHANNEL_LABEL =>
            {
                *pending_mediation = Some(Channel::from_handle(handle));
            }
            Ok((length, Some(handle))) if &bytes[..length] == acpi_manager::EC_HOST_LABEL => {
                if *ec_host_installed {
                    drop(handle);
                } else {
                    *ec_host_installed = true;
                    huesos_uacpi_runtime::install_ec_host(Channel::from_handle(handle));
                }
            }
            Ok((_length, Some(handle))) => drop(handle),
            Ok((length, None)) => {
                if let Some(msg) = acpi_manager::decode(&bytes[..length]) {
                    if msg.manager_generation == generation
                        && msg.opcode == acpi_manager::Opcode::PreparePowerOff
                    {
                        let (mut s5_valid, mut typa, mut typb) = if *namespace_initialized {
                            huesos_uacpi_runtime::namespace::prepare_s5_poweroff()
                        } else {
                            (false, 0, 0)
                        };
                        if !s5_valid {
                            if !loaded_s5.available {
                                *loaded_s5 = huesos_uacpi_runtime::power::probe_loaded_s5();
                            }
                            if loaded_s5.available {
                                s5_valid = true;
                                typa = loaded_s5.slp_typa;
                                typb = loaded_s5.slp_typb;
                            }
                        }
                        let _ = send_control(
                            bootstrap,
                            acpi_manager::Message {
                                opcode: acpi_manager::Opcode::PowerOffPrepared,
                                manager_generation: generation,
                                status: acpi_manager::Status::Ok,
                                detail: huesos_abi::power::pack_s5_detail(s5_valid, typa, typb),
                            },
                        );
                        continue;
                    }
                }
                if let Some(pci_generation) = parse_generation_announcement(&bytes[..length]) {
                    if *last_pci_generation != Some(pci_generation) {
                        if let Some(channel) = pending_mediation.take() {
                            if huesos_uacpi_runtime::install_or_refresh_pci_mediation(
                                channel,
                                generation,
                                pci_generation,
                                firmware_snapshot_id,
                            ) {
                                *last_pci_generation = Some(pci_generation);
                                huesos_uacpi_runtime::run_mediation_self_test();
                                if !*ns_init_attempted && !*namespace_initialized {
                                    *ns_init_attempted = true;
                                    *namespace_initialized = run_namespace_initialize(
                                        bootstrap,
                                        power_vmo,
                                        loaded_s5,
                                        generation,
                                        firmware_snapshot_id,
                                        now_ticks,
                                        hmcf_bytes,
                                        hiom_bytes,
                                    );
                                }
                            }
                        }
                    }
                }
            }
            Err(ErrorCode::ShouldWait) | Err(ErrorCode::TimedOut) => break,
            Err(_) => break,
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn run_namespace_initialize(
    bootstrap: &Channel,
    power_vmo: &mut Option<(Vmo, u32)>,
    loaded_s5: &mut huesos_uacpi_runtime::power::S5ProbeResult,
    generation: u64,
    firmware_snapshot_id: u64,
    now_ticks: u64,
    hmcf_bytes: Option<&[u8]>,
    hiom_bytes: Option<&[u8]>,
) -> bool {
    match huesos_uacpi_runtime::namespace::initialize_namespace(firmware_snapshot_id) {
        Ok(init) => {
            println!(
                "[acpi-manager] AML namespace initialized (snapshot {}, degraded={}, hpci_eligible={}, detail=0x{:x}, pic_status={})",
                init.snapshot_id,
                init.degraded,
                init.hpci_eligible,
                init.detail_flags,
                init.pic_status
            );
            let mut detail_flags = init.detail_flags;
            if LOAD_AML_ERRORS.load(Ordering::Acquire) {
                detail_flags |= acpi_manager::INIT_DETAIL_AML_ERROR;
            }
            if init.hpci_eligible {
                if let Some(hmcf) = hmcf_bytes {
                    match publish_hpci(bootstrap, generation, firmware_snapshot_id, hmcf) {
                        Ok(()) => {
                            if let Some(hiom) = hiom_bytes {
                                publish_hiom(bootstrap, generation, firmware_snapshot_id, hiom);
                            }
                        }
                        Err(code) => {
                            detail_flags |= acpi_manager::INIT_DETAIL_HPCI_WITHHELD
                                | (code << acpi_manager::INIT_DETAIL_HPCI_FAIL_SHIFT);
                        }
                    }
                } else {
                    println!(
                        "[acpi-manager] HMCF absent; withholding HPCI publication (snapshot {})",
                        firmware_snapshot_id
                    );
                    detail_flags |= acpi_manager::INIT_DETAIL_HPCI_WITHHELD
                        | (10 << acpi_manager::INIT_DETAIL_HPCI_FAIL_SHIFT);
                }
            } else {
                println!(
                    "[acpi-manager] withholding HPCI due to blocking init flags 0x{:x}",
                    detail_flags
                );
            }
            let load_aml_errors = LOAD_AML_ERRORS.load(Ordering::Acquire);
            let msg = acpi_manager::Message::namespace_initialized(
                generation,
                init.degraded || load_aml_errors || acpi_manager::detail_blocks_hpci(detail_flags),
                detail_flags,
            );
            if !send_control(bootstrap, msg) {
                libcanvas::process::exit(-10);
            }
            if let Some((vmo, seq)) = power_vmo.as_mut() {
                refresh_hpwr_vmo(vmo, seq, firmware_snapshot_id, now_ticks);
            } else {
                *power_vmo =
                    publish_initial_hpwr(bootstrap, generation, firmware_snapshot_id, now_ticks);
            }
            true
        }
        Err(err) => {
            println!("[acpi-manager] AML namespace initialize failed: {:?}", err);
            let status_code = match err {
                huesos_uacpi_runtime::namespace::NamespaceLoadError::UacpiStatus(raw) => {
                    huesos_abi::power::encode_uacpi_status_u8(raw as u32)
                }
                huesos_uacpi_runtime::namespace::NamespaceLoadError::NotReady => {
                    huesos_abi::power::encode_uacpi_status_u8(12)
                }
            };
            if !loaded_s5.available {
                *loaded_s5 = huesos_uacpi_runtime::power::probe_loaded_s5();
            }
            let s5_typs = loaded_s5
                .available
                .then_some((loaded_s5.slp_typa, loaded_s5.slp_typb));
            let s5_reason = if loaded_s5.available {
                huesos_abi::power::S5DiagReason::Ok
            } else {
                huesos_abi::power::S5DiagReason::NsInitFailed
            };
            let existing = power_vmo.take();
            *power_vmo = publish_diag_hpwr(
                bootstrap,
                generation,
                firmware_snapshot_id,
                now_ticks,
                existing,
                huesos_abi::power::FLAG_S5_NS_INIT_FAILED,
                s5_reason,
                status_code,
                s5_typs,
            );
            let msg = acpi_manager::Message {
                opcode: acpi_manager::Opcode::NamespaceInitialized,
                manager_generation: generation,
                status: acpi_manager::Status::NamespaceInitFailed,
                detail: acpi_manager::INIT_DETAIL_AML_ERROR,
            };
            if !send_control(bootstrap, msg) {
                libcanvas::process::exit(-10);
            }
            false
        }
    }
}

fn publish_hpci(
    bootstrap: &Channel,
    generation: u64,
    firmware_snapshot_id: u64,
    hmcf_bytes: &[u8],
) -> Result<(), u32> {
    let mut hpci_buf = [0u8; huesos_abi::pci::MAX_ENCODED_BYTES];
    let (hpci_len, table) = match huesos_uacpi_runtime::roots::collect_and_encode_hpci(
        firmware_snapshot_id,
        hmcf_bytes,
        &mut hpci_buf,
    ) {
        Ok(res) => res,
        Err(error) => {
            println!(
                "[acpi-manager] HPCI root collection failed (withholding HPCI): {:?}",
                error
            );
            return Err(root_collect_fail_code(&error));
        }
    };
    let Ok(vmo) = Vmo::create(hpci_len as u64) else {
        println!("[acpi-manager] failed to create HPCI VMO; withholding HPCI");
        return Err(6);
    };
    match vmo.write(0, &hpci_buf[..hpci_len]) {
        Ok(written) if written == hpci_len => {}
        _ => {
            println!("[acpi-manager] failed to populate HPCI VMO; withholding HPCI");
            return Err(7);
        }
    }
    let rights =
        huesos_abi::rights::READ | huesos_abi::rights::DUPLICATE | huesos_abi::rights::TRANSFER;
    let Ok(duplicate) = vmo.duplicate(rights) else {
        println!("[acpi-manager] failed to seal HPCI VMO rights; withholding HPCI");
        return Err(8);
    };
    drop(vmo);
    if let Err((error, _handle)) =
        bootstrap.write_handle(acpi_manager::HPCI_VMO_LABEL, duplicate.into_handle())
    {
        println!("[acpi-manager] HPCI transfer failed: {}", error.as_str());
        return Err(9);
    }
    println!(
        "[acpi-manager] published HPCI: {} root(s), {} aperture(s), {} prt(s), snapshot {}, generation {}",
        table.root_count,
        table.aperture_count,
        table.prt_count,
        firmware_snapshot_id,
        generation
    );
    for idx in 0..table.root_count {
        let root = table.roots[idx];
        println!(
            "[acpi-manager] root[{}] seg={} bus={}..={} prt={} osc={:?} req=0x{:x} granted=0x{:x} err=0x{:x}",
            idx,
            root.segment,
            root.start_bus,
            root.end_bus,
            root.prt_count,
            root.osc_status,
            root.osc_requested_control,
            root.osc_granted_control,
            root.osc_error_flags
        );
    }
    Ok(())
}

/// Map root-collection failures to the `INIT_DETAIL_HPCI_WITHHELD` code
/// that rides in `NamespaceInitialized.detail` bits 6..12.
fn root_collect_fail_code(error: &huesos_uacpi_runtime::roots::RootCollectError) -> u32 {
    use huesos_abi::pci::ConsistencyError;
    use huesos_uacpi_runtime::roots::RootCollectError;
    match error {
        RootCollectError::NotReady => 1,
        RootCollectError::UacpiStatus(_) => 2,
        RootCollectError::DegradedEvaluation => 3,
        RootCollectError::Consistency(ConsistencyError::EmptyRoots) => 16,
        RootCollectError::Consistency(ConsistencyError::MissingHmcfCoverage) => 17,
        RootCollectError::Consistency(ConsistencyError::RootHidStaError) => 19,
        RootCollectError::Consistency(ConsistencyError::RootHidStaZero) => 20,
        RootCollectError::Consistency(_) => 18,
        RootCollectError::Encode(_) => 5,
    }
}

/// Parse `pci-config-read-gen:<decimal>` with a non-zero result.
fn parse_generation_announcement(bytes: &[u8]) -> Option<u64> {
    let rest = bytes.strip_prefix(huesos_abi::pci_mediation::MEDIATION_GENERATION_PREFIX)?;
    if rest.is_empty() || rest.len() > 20 {
        return None;
    }
    let mut value = 0u64;
    for &digit in rest {
        if !digit.is_ascii_digit() {
            return None;
        }
        value = value
            .checked_mul(10)?
            .checked_add(u64::from(digit - b'0'))?;
    }
    (value != 0).then_some(value)
}

fn receive_bootstrap(bootstrap: &Channel) -> Option<BootstrapInputs> {
    let mut inputs = BootstrapInputs::new();
    let mut bytes = [0u8; 64];
    let items = [WaitItem::new(
        bootstrap.handle().raw(),
        Signals::READABLE | Signals::PEER_CLOSED,
        0,
    )];
    while !inputs.complete() {
        wait_any(&items, 0).ok()?;
        loop {
            match bootstrap.read_optional_handle(&mut bytes) {
                Ok((length, Some(handle)))
                    if &bytes[..length] == acpi_manager::TABLES_VMO_LABEL =>
                {
                    if inputs.archive.is_some() {
                        drop(handle);
                        return None;
                    }
                    inputs.archive = Some(Vmo::from_handle(handle));
                }
                Ok((length, Some(handle))) if &bytes[..length] == acpi_manager::BROKER_LABEL => {
                    if inputs.broker.is_some() {
                        drop(handle);
                        return None;
                    }
                    inputs.broker = Some(libcanvas::acpi_broker::AcpiBroker::from_handle(handle));
                }
                Ok((length, Some(handle))) if &bytes[..length] == acpi_manager::SELF_VMAR_LABEL => {
                    if inputs.self_vmar.is_some() {
                        drop(handle);
                        return None;
                    }
                    inputs.self_vmar = Some(Vmar::from_handle(handle));
                }
                Ok((length, Some(handle))) if &bytes[..length] == acpi_manager::SCI_IRQ_LABEL => {
                    if inputs.sci_settled || inputs.sci_irq.is_some() {
                        drop(handle);
                        return None;
                    }
                    inputs.sci_irq = Some(handle);
                    inputs.sci_settled = true;
                }
                Ok((length, Some(handle))) if &bytes[..length] == acpi_manager::EC_HOST_LABEL => {
                    if inputs.ec_host.is_some() {
                        drop(handle);
                        return None;
                    }
                    inputs.ec_host = Some(Channel::from_handle(handle));
                }
                Ok((length, Some(handle)))
                    if &bytes[..length] == acpi_manager::HOTPLUG_EVENTS_LABEL =>
                {
                    if inputs.hotplug_events.is_some() {
                        drop(handle);
                        return None;
                    }
                    inputs.hotplug_events = Some(Channel::from_handle(handle));
                }
                Ok((_length, Some(handle))) => drop(handle),
                Ok((length, None)) if &bytes[..length] == acpi_manager::SCI_UNAVAILABLE_LABEL => {
                    if inputs.sci_settled {
                        return None;
                    }
                    inputs.sci_settled = true;
                }
                Ok((length, None)) => {
                    let message = acpi_manager::decode(&bytes[..length])?;
                    if message.opcode != acpi_manager::Opcode::Hello
                        || message.status != acpi_manager::Status::Ok
                        || inputs.generation.is_some()
                    {
                        return None;
                    }
                    inputs.generation = Some(message.manager_generation);
                    inputs.hello_flags = message.detail;
                }
                Err(ErrorCode::ShouldWait) | Err(ErrorCode::TimedOut) => break,
                Err(_) => return None,
            }
        }
    }
    Some(inputs)
}

fn verify_deny_by_default(broker: &libcanvas::acpi_broker::AcpiBroker) -> bool {
    let io_denied = broker.system_io_read(0x80, 1, 1, 1).is_ok_and(|response| {
        response.status == huesos_abi::acpi_broker::Status::AccessDenied as i32
            && response.request_id == 1
    });
    let mmio_denied = broker
        .mmio_read(0xFEE0_0000, 4, 1, 2)
        .is_ok_and(|response| {
            response.status == huesos_abi::acpi_broker::Status::AccessDenied as i32
                && response.request_id == 2
        });
    io_denied && mmio_denied
}

fn send_failure(bootstrap: &Channel, generation: u64, status: acpi_manager::Status, detail: u32) {
    let _ = send_control(
        bootstrap,
        acpi_manager::Message {
            opcode: acpi_manager::Opcode::Failed,
            manager_generation: generation,
            status,
            detail,
        },
    );
}

fn send_control(bootstrap: &Channel, message: acpi_manager::Message) -> bool {
    let mut bytes = [0u8; acpi_manager::MESSAGE_BYTES];
    let Some(length) = acpi_manager::encode(message, &mut bytes) else {
        return false;
    };
    bootstrap.write(&bytes[..length]).is_ok()
}

/// Best-effort phase marker: a dead channel is already being diagnosed by
/// the supervisor, so a failed phase send never aborts the bootstrap.
fn send_phase(bootstrap: &Channel, generation: u64, phase: u32) {
    let _ = send_control(bootstrap, acpi_manager::Message::phase(generation, phase));
}

fn monotonic_or(fallback: &mut u64) -> u64 {
    match libcanvas::system::monotonic_ticks() {
        Ok(ticks) => ticks,
        Err(_) => {
            *fallback = fallback.saturating_add(1);
            *fallback
        }
    }
}

struct VmoArchiveReader<'a> {
    vmo: &'a Vmo,
}

impl ArchiveReader for VmoArchiveReader<'_> {
    fn read_exact_at(&self, offset: u64, output: &mut [u8]) -> Result<(), ArchiveReadError> {
        match self.vmo.read(offset, output) {
            Ok(length) if length == output.len() => Ok(()),
            Ok(_) | Err(_) => Err(ArchiveReadError),
        }
    }
}

/// Interpret the archived `MCFG` table and publish one bounded,
/// immutable `HMCF` config-window snapshot on `bootstrap`.
///
/// Fail-closed at every step: any inconsistency — archive mutation
/// under us, an ambiguous or invalid MCFG, an identity mismatch —
/// means no HMCF is published. Readiness is unaffected; consumers
/// stay fail-closed until a valid bound snapshot arrives.
fn publish_hmcf(
    bootstrap: &Channel,
    generation: u64,
    archive: &Vmo,
    summary: &ArchiveSummary,
) -> Option<([u8; hmcf::MAX_BYTES], usize)> {
    let mut header = [0u8; huesos_abi::acpi_archive::HEADER_BYTES];
    if !vmo_read_exact(archive, 0, &mut header) {
        println!("[acpi-manager] failed to re-read archive header; HMCF not published");
        return None;
    }
    let Ok(header_v2) = huesos_abi::acpi_archive::decode_v2_header(&header) else {
        println!("[acpi-manager] archive header rejected on re-read; HMCF not published");
        return None;
    };
    if header_v2.firmware_snapshot_id != summary.firmware_snapshot_id {
        println!("[acpi-manager] archive snapshot changed under us; HMCF not published");
        return None;
    }

    // Locate the MCFG table. At most one is accepted; ambiguity is
    // rejected rather than guessed.
    let mut mcfg: Option<(u64, u32)> = None;
    for index in 0..header_v2.table_count {
        let entry_offset =
            header_v2.table_entries_offset + u64::from(index) * TABLE_ENTRY_BYTES as u64;
        let mut entry_bytes = [0u8; TABLE_ENTRY_BYTES];
        if !vmo_read_exact(archive, entry_offset, &mut entry_bytes) {
            println!(
                "[acpi-manager] table directory truncated at entry {}; HMCF not published",
                index
            );
            return None;
        }
        let Ok(entry) = huesos_abi::acpi_archive::decode_v2_table_entry(&entry_bytes) else {
            println!(
                "[acpi-manager] table directory entry {} invalid; HMCF not published",
                index
            );
            return None;
        };
        if entry.signature == *b"MCFG" {
            if mcfg.is_some() {
                println!("[acpi-manager] multiple MCFG tables in archive; HMCF not published");
                return None;
            }
            mcfg = Some((entry.offset, entry.length));
        }
    }
    let Some((mcfg_offset, mcfg_length)) = mcfg else {
        println!("[acpi-manager] no MCFG table in archive; HMCF not published");
        return None;
    };
    const MCFG_MAX_BYTES: usize = huesos_pci::mcfg::MCFG_HEADER_BYTES
        + huesos_pci::mcfg::MAX_MCFG_ALLOCATIONS * huesos_pci::mcfg::MCFG_ALLOCATION_BYTES;
    let length = mcfg_length as usize;
    if !(huesos_pci::mcfg::MCFG_HEADER_BYTES..=MCFG_MAX_BYTES).contains(&length) {
        println!(
            "[acpi-manager] MCFG table length {} out of bounds; HMCF not published",
            length
        );
        return None;
    }
    let mut mcfg_bytes = [0u8; MCFG_MAX_BYTES];
    if !vmo_read_exact(archive, mcfg_offset, &mut mcfg_bytes[..length]) {
        println!("[acpi-manager] MCFG table read failed; HMCF not published");
        return None;
    }
    let (window_count, windows) = match huesos_pci::mcfg::decode_all(&mcfg_bytes[..length]) {
        Ok(decoded) => decoded,
        Err(error) => {
            println!(
                "[acpi-manager] MCFG validation failed: {}; HMCF not published",
                mcfg_error_name(error)
            );
            return None;
        }
    };
    if window_count == 0 {
        println!("[acpi-manager] MCFG contains no allocations; HMCF not published");
        return None;
    }

    const EMPTY: hmcf::HmcfRecord = hmcf::HmcfRecord {
        segment: 0,
        start_bus: 0,
        end_bus: 0,
        ecam_base: 0,
        span_bytes: 0,
        flags: 0,
    };
    let mut records = [EMPTY; hmcf::MAX_RECORDS as usize];
    for (slot, region) in records.iter_mut().zip(windows.iter().take(window_count)) {
        let Ok(record) = hmcf::HmcfRecord::new(
            region.segment(),
            region.start_bus(),
            region.end_bus(),
            region.base(),
        ) else {
            println!("[acpi-manager] ECAM window failed derivation; HMCF not published");
            return None;
        };
        *slot = record;
    }
    let count = window_count;
    let mut image = [0u8; hmcf::MAX_BYTES];
    let Ok(total) = hmcf::encode(
        summary.firmware_snapshot_id,
        generation,
        &records[..count],
        &mut image,
    ) else {
        println!("[acpi-manager] HMCF encoding rejected; HMCF not published");
        return None;
    };

    let vmo = match Vmo::create(total as u64) {
        Ok(vmo) => vmo,
        Err(_) => {
            println!("[acpi-manager] failed to create HMCF VMO; HMCF not published");
            return None;
        }
    };
    match vmo.write(0, &image[..total]) {
        Ok(written) if written == total => {}
        _ => {
            println!("[acpi-manager] failed to fill HMCF VMO; HMCF not published");
            return None;
        }
    }
    // Publish read-only from every handle that leaves this process:
    // duplicate with READ|DUPLICATE|TRANSFER (no WRITE, no MAP), then
    // drop our own write-capable handle so the bytes are immutable
    // system-wide from this point on.
    let rights =
        huesos_abi::rights::READ | huesos_abi::rights::DUPLICATE | huesos_abi::rights::TRANSFER;
    let Ok(duplicate) = vmo.duplicate(rights) else {
        println!("[acpi-manager] failed to seal HMCF VMO rights; HMCF not published");
        return None;
    };
    drop(vmo);
    if let Err((error, _handle)) =
        bootstrap.write_handle(acpi_manager::HMCF_VMO_LABEL, duplicate.into_handle())
    {
        println!("[acpi-manager] HMCF transfer failed: {}", error.as_str());
        return None;
    }
    println!(
        "[acpi-manager] published HMCF: {} window(s), snapshot {}, generation {}",
        count, summary.firmware_snapshot_id, generation
    );
    Some((image, total))
}

/// Read exactly `buf.len()` bytes from the archive VMO at `offset`.
fn vmo_read_exact(vmo: &Vmo, offset: u64, buf: &mut [u8]) -> bool {
    let mut filled = 0usize;
    while filled < buf.len() {
        let Some(cursor) = offset.checked_add(filled as u64) else {
            return false;
        };
        match vmo.read(cursor, &mut buf[filled..]) {
            Ok(0) => return false,
            Ok(read_bytes) => filled += read_bytes,
            Err(_) => return false,
        }
    }
    true
}

const fn mcfg_error_name(error: huesos_pci::mcfg::McfgError) -> &'static str {
    match error {
        huesos_pci::mcfg::McfgError::BadSignature => "bad signature",
        huesos_pci::mcfg::McfgError::BadLength => "bad length",
        huesos_pci::mcfg::McfgError::BadChecksum => "bad checksum",
        huesos_pci::mcfg::McfgError::ReservedNonZero => "reserved field non-zero",
        huesos_pci::mcfg::McfgError::TooManyAllocations => "too many allocations",
        huesos_pci::mcfg::McfgError::InvalidAllocation(_) => "invalid allocation",
        huesos_pci::mcfg::McfgError::Overlap => "overlapping windows",
        huesos_pci::mcfg::McfgError::NoMemory => "allocation failure",
    }
}

fn validate_archive(vmo: &Vmo) -> Result<ArchiveSummary, ArchiveError> {
    let reader = VmoArchiveReader { vmo };
    huesos_abi::acpi_archive::validate(&reader, MAX_ARCHIVE_BYTES)
}

const fn archive_error_name(error: ArchiveError) -> &'static str {
    match error {
        ArchiveError::Format => "format",
        ArchiveError::UnsupportedVersion => "unsupported version",
        ArchiveError::Metadata => "metadata",
        ArchiveError::Range => "range",
        ArchiveError::Overlap => "overlap",
        ArchiveError::Reserved => "reserved field",
        ArchiveError::Checksum => "checksum",
        ArchiveError::Translation => "physical translation",
        ArchiveError::Capacity => "capacity",
        ArchiveError::Read => "short VMO read",
    }
}

#[inline(never)]
fn encode_hiom_from_archive(
    generation: u64,
    archive: &Vmo,
    summary: &ArchiveSummary,
) -> Option<([u8; pci_iommu::MAX_BYTES], usize)> {
    const MAX_IOMMU_SDT_BYTES: usize = 4096;

    let mut header = [0u8; huesos_abi::acpi_archive::HEADER_BYTES];
    if !vmo_read_exact(archive, 0, &mut header) {
        return None;
    }
    let Ok(header_v2) = huesos_abi::acpi_archive::decode_v2_header(&header) else {
        return None;
    };
    if header_v2.firmware_snapshot_id != summary.firmware_snapshot_id {
        return None;
    }

    let mut dmar_loc: Option<(u64, u32)> = None;
    let mut ivrs_loc: Option<(u64, u32)> = None;
    let mut ambiguous_or_oversized = false;

    for index in 0..header_v2.table_count {
        let entry_offset =
            header_v2.table_entries_offset + u64::from(index) * TABLE_ENTRY_BYTES as u64;
        let mut entry_bytes = [0u8; TABLE_ENTRY_BYTES];
        if !vmo_read_exact(archive, entry_offset, &mut entry_bytes) {
            return None;
        }
        let Ok(entry) = huesos_abi::acpi_archive::decode_v2_table_entry(&entry_bytes) else {
            return None;
        };
        if &entry.signature == b"DMAR" {
            if dmar_loc.is_some() || (entry.length as usize) > MAX_IOMMU_SDT_BYTES {
                ambiguous_or_oversized = true;
            } else {
                dmar_loc = Some((entry.offset, entry.length));
            }
        } else if &entry.signature == b"IVRS" {
            if ivrs_loc.is_some() || (entry.length as usize) > MAX_IOMMU_SDT_BYTES {
                ambiguous_or_oversized = true;
            } else {
                ivrs_loc = Some((entry.offset, entry.length));
            }
        }
    }

    let mut dmar_buf = [0u8; MAX_IOMMU_SDT_BYTES];
    let mut ivrs_buf = [0u8; MAX_IOMMU_SDT_BYTES];

    let snapshot = if ambiguous_or_oversized {
        pci_iommu::IommuSnapshot::trusted_fallback(
            summary.firmware_snapshot_id,
            generation,
            pci_iommu::IommuHardwareKind::None,
            pci_iommu::IommuDiscoveryStatus::ConflictFallbackTrusted,
        )
    } else {
        let dmar_slice = match dmar_loc {
            Some((offset, len)) => {
                let len = len as usize;
                if !vmo_read_exact(archive, offset, &mut dmar_buf[..len]) {
                    return None;
                }
                Some(&dmar_buf[..len])
            }
            None => None,
        };
        let ivrs_slice = match ivrs_loc {
            Some((offset, len)) => {
                let len = len as usize;
                if !vmo_read_exact(archive, offset, &mut ivrs_buf[..len]) {
                    return None;
                }
                Some(&ivrs_buf[..len])
            }
            None => None,
        };
        let report = huesos_pci::iommu::discover_from_acpi_tables(dmar_slice, ivrs_slice);
        report_to_hiom_snapshot(summary.firmware_snapshot_id, generation, &report)
    };

    let mut encoded = [0u8; pci_iommu::MAX_BYTES];
    let len = pci_iommu::encode(&snapshot, &mut encoded).ok()?;
    Some((encoded, len))
}

fn report_to_hiom_snapshot(
    firmware_snapshot_id: u64,
    producer_generation: u64,
    report: &huesos_pci::iommu::IommuDiscoveryReport,
) -> pci_iommu::IommuSnapshot {
    use huesos_pci::iommu::{FirmwareIommuKind, FirmwareIommuStatus};
    use huesos_pci::lease::DmaIsolation;

    let hardware_kind = match report.kind {
        FirmwareIommuKind::None => pci_iommu::IommuHardwareKind::None,
        FirmwareIommuKind::IntelVtd => pci_iommu::IommuHardwareKind::IntelVtd,
        FirmwareIommuKind::AmdVi => pci_iommu::IommuHardwareKind::AmdVi,
    };
    let discovery_status = match report.status {
        FirmwareIommuStatus::Absent => pci_iommu::IommuDiscoveryStatus::Absent,
        FirmwareIommuStatus::Valid => pci_iommu::IommuDiscoveryStatus::Valid,
        FirmwareIommuStatus::MalformedFallbackTrusted => {
            pci_iommu::IommuDiscoveryStatus::MalformedFallbackTrusted
        }
        FirmwareIommuStatus::ConflictFallbackTrusted => {
            pci_iommu::IommuDiscoveryStatus::ConflictFallbackTrusted
        }
    };
    let kernel_iommu = libcanvas::device_lease::system_iommu_status()
        .unwrap_or(pci_iommu::KernelIommuStatus::TRUSTED_INACTIVE);
    let active_mode = if report.status == FirmwareIommuStatus::Valid
        && kernel_iommu.mode() == pci_iommu::IommuMode::Isolated
        && kernel_iommu.kind() == hardware_kind
        && kernel_iommu.active_unit_count > 0
    {
        pci_iommu::IommuMode::Isolated
    } else {
        match report.active_dma_isolation {
            DmaIsolation::Trusted => pci_iommu::IommuMode::Trusted,
            DmaIsolation::IommuDomain(_) => pci_iommu::IommuMode::Isolated,
        }
    };
    let mut flags = 0u8;
    if report.interrupt_remapping_supported {
        flags |= pci_iommu::FLAG_INTR_REMAP_HW_SUPPORTED;
    }
    if report.interrupt_remapping_active {
        flags |= pci_iommu::FLAG_INTR_REMAP_ACTIVE;
    }
    if report.x2apic_opt_out {
        flags |= pci_iommu::FLAG_X2APIC_OPT_OUT;
    }

    let unit_count = report.unit_count.min(pci_iommu::MAX_UNITS);
    let mut units = [pci_iommu::IommuUnitDesc::ZERO; pci_iommu::MAX_UNITS];
    for (dst, src) in units.iter_mut().zip(report.units.iter()).take(unit_count) {
        let total_scope = usize::from(src.scope_bdf_count);
        let keep_scope = total_scope.min(4);
        let mut scope_bdfs = [0u16; 4];
        scope_bdfs[..keep_scope].copy_from_slice(&src.scope_bdfs[..keep_scope]);
        *dst = pci_iommu::IommuUnitDesc {
            segment: src.segment,
            flags: if src.include_pci_all || total_scope > 4 {
                pci_iommu::UNIT_FLAG_INCLUDE_PCI_ALL
            } else {
                0
            },
            scope_bdf_count: keep_scope as u8,
            register_base: src.register_base,
            scope_bdfs,
        };
    }

    let region_count = report.region_count.min(pci_iommu::MAX_REGIONS);
    let mut regions = [pci_iommu::IommuReservedRegion::ZERO; pci_iommu::MAX_REGIONS];
    for (dst, src) in regions
        .iter_mut()
        .zip(report.regions.iter())
        .take(region_count)
    {
        *dst = pci_iommu::IommuReservedRegion {
            segment: src.segment,
            requester_bdf: src.requester_bdf,
            flags: src.flags,
            base_address: src.base_address,
            limit_address: src.limit_address,
        };
    }

    pci_iommu::IommuSnapshot {
        firmware_snapshot_id,
        producer_generation,
        hardware_kind,
        discovery_status,
        active_mode,
        flags,
        host_address_width: report.host_address_width,
        unit_count,
        units,
        region_count,
        regions,
    }
}

fn publish_hiom(
    bootstrap: &Channel,
    generation: u64,
    firmware_snapshot_id: u64,
    hiom_bytes: &[u8],
) {
    let Ok(snapshot) = pci_iommu::decode(hiom_bytes) else {
        return;
    };
    let Ok(vmo) = Vmo::create(hiom_bytes.len() as u64) else {
        println!("[acpi-manager] failed to create HIOM VMO");
        return;
    };
    if vmo.write(0, hiom_bytes) != Ok(hiom_bytes.len()) {
        println!("[acpi-manager] short write to HIOM VMO");
        return;
    }
    let rights =
        huesos_abi::rights::READ | huesos_abi::rights::DUPLICATE | huesos_abi::rights::TRANSFER;
    let Ok(duplicate) = vmo.duplicate(rights) else {
        println!("[acpi-manager] failed to narrow HIOM VMO rights");
        return;
    };
    drop(vmo);
    if bootstrap
        .write_handle(acpi_manager::IOMMU_VMO_LABEL, duplicate.into_handle())
        .is_err()
    {
        println!("[acpi-manager] failed to publish HIOM VMO");
        return;
    }
    println!(
        "[acpi-manager] published HIOM (gen {}, snapshot {}, hw={}, status={}, units={}, regions={})",
        generation,
        firmware_snapshot_id,
        snapshot.hardware_kind.label(),
        snapshot.discovery_status.label(),
        snapshot.unit_count,
        snapshot.region_count
    );
}

fn publish_initial_hpwr(
    bootstrap: &Channel,
    generation: u64,
    firmware_snapshot_id: u64,
    now_ticks: u64,
) -> Option<(Vmo, u32)> {
    let Ok(vmo) = Vmo::create(huesos_abi::power::VMO_BYTES as u64) else {
        println!("[acpi-manager] failed to create HPWR VMO");
        return None;
    };
    let mut seq = 0u32;
    refresh_hpwr_vmo(&vmo, &mut seq, firmware_snapshot_id, now_ticks);
    let rights =
        huesos_abi::rights::READ | huesos_abi::rights::DUPLICATE | huesos_abi::rights::TRANSFER;
    let Ok(duplicate) = vmo.duplicate(rights) else {
        println!("[acpi-manager] failed to narrow HPWR VMO rights");
        return None;
    };
    if bootstrap
        .write_handle(acpi_manager::POWER_VMO_LABEL, duplicate.into_handle())
        .is_err()
    {
        println!("[acpi-manager] failed to publish HPWR VMO");
        return None;
    }
    println!(
        "[acpi-manager] published HPWR (gen {}, snapshot {})",
        generation, firmware_snapshot_id
    );
    Some((vmo, seq))
}

fn write_hpwr_snapshot(vmo: &Vmo, seq: &mut u32, snap: &huesos_abi::power::PowerSnapshot) {
    let next_even = seq.wrapping_add(2).max(2) & !1;
    let mut buf = [0u8; huesos_abi::power::PAYLOAD_BYTES];
    if huesos_abi::power::encode_snapshot(snap, next_even, &mut buf).is_none() {
        return;
    }
    let odd = (next_even - 1).to_le_bytes();
    let _ = vmo.write(8, &odd);
    let _ = vmo.write(12, &buf[12..]);
    let _ = vmo.write(0, &buf[..12]);
    *seq = next_even;
}

#[allow(clippy::too_many_arguments)]
fn publish_diag_hpwr(
    bootstrap: &Channel,
    generation: u64,
    firmware_snapshot_id: u64,
    now_ticks: u64,
    existing: Option<(Vmo, u32)>,
    extra_flags: u32,
    reason: huesos_abi::power::S5DiagReason,
    status_code: u8,
    s5_typs: Option<(u8, u8)>,
) -> Option<(Vmo, u32)> {
    let (s5_flags, s5_typa, s5_typb) = match s5_typs {
        Some((a, b)) => (huesos_abi::power::FLAG_S5_AVAILABLE, a & 0x7, b & 0x7),
        None => (0, 0, 0),
    };
    let mut snap = huesos_abi::power::PowerSnapshot {
        flags: huesos_abi::power::FLAG_HPWR_PUBLISHED | extra_flags | s5_flags,
        s5_slp_typa: s5_typa,
        s5_slp_typb: s5_typb,
        snapshot_id: firmware_snapshot_id,
        updated_ticks: now_ticks,
        ..huesos_abi::power::PowerSnapshot::default()
    };
    snap.set_s5_diag(reason, status_code);
    if let Some((vmo, mut seq)) = existing {
        write_hpwr_snapshot(&vmo, &mut seq, &snap);
        return Some((vmo, seq));
    }
    let Ok(vmo) = Vmo::create(huesos_abi::power::VMO_BYTES as u64) else {
        println!("[acpi-manager] failed to create diagnostic HPWR VMO");
        return None;
    };
    let mut seq = 0u32;
    write_hpwr_snapshot(&vmo, &mut seq, &snap);
    let rights =
        huesos_abi::rights::READ | huesos_abi::rights::DUPLICATE | huesos_abi::rights::TRANSFER;
    let Ok(duplicate) = vmo.duplicate(rights) else {
        println!("[acpi-manager] failed to narrow diagnostic HPWR VMO rights");
        return None;
    };
    if bootstrap
        .write_handle(acpi_manager::POWER_VMO_LABEL, duplicate.into_handle())
        .is_err()
    {
        println!("[acpi-manager] failed to publish diagnostic HPWR VMO");
        return None;
    }
    println!(
        "[acpi-manager] published diagnostic HPWR (gen {}, reason={}, status={})",
        generation,
        reason.label(),
        huesos_abi::power::uacpi_status_name(status_code)
    );
    Some((vmo, seq))
}

fn refresh_hpwr_vmo(vmo: &Vmo, seq: &mut u32, firmware_snapshot_id: u64, now_ticks: u64) {
    let Some(snap) =
        huesos_uacpi_runtime::power::collect_power_snapshot(firmware_snapshot_id, now_ticks)
    else {
        return;
    };
    write_hpwr_snapshot(vmo, seq, &snap);
}

#[panic_handler]
fn panic(_info: &PanicInfo) -> ! {
    libcanvas::debug::write_str("[acpi-manager] PANIC\n");
    libcanvas::process::exit(-127);
}
