//! Win64 bundle-host management extracted from `supervisor/mod.rs`
//! (mega-stage structural track): importer-bundle loading at BOOTFS
//! install, device-bind matching + forwarding at host spawn,
//! net-service bridging, and host polling (ready/degraded/exit
//! classification feeding the quarantine circuit breaker in
//! `quarantine.rs`). All items are `win64-smoke`-gated like the code
//! they replace; the `Supervisor` struct and its fields stay in
//! `mod.rs` (this submodule is a descendant, so field access is
//! unchanged).

use super::*;

/// A Phase-4 importer bundle staged in BOOTFS (`/drivers/bundles/`):
/// manifest-verified `.sys` bytes plus the private-HIVE HCR generated
/// from its seeds. Held pending until the win64 host spawn consumes
/// it (win64-smoke builds only; generic boots never stage bundles).
#[cfg(feature = "win64-smoke")]
pub(super) struct PendingBundle {
    driver_id: String,
    sys_bytes: Vec<u8>,
    hive_hcr: Vec<u8>,
    /// PCI binds from the manifest (`(vendor, device)` pairs);
    /// matched against the handed-off device at host spawn.
    pci_binds: Vec<(u16, u16)>,
}

/// Parse a <=4-digit hex label segment (pci-manager embeds plain
/// `{:04x}` vendor/device in resource labels; no `0x` prefix).
#[cfg(feature = "win64-smoke")]
pub(super) fn parse_hex_u16_bytes(bytes: &[u8]) -> Option<u16> {
    if bytes.is_empty() || bytes.len() > 4 {
        return None;
    }
    let mut value: u16 = 0;
    for &b in bytes {
        let digit = match b {
            b'0'..=b'9' => u16::from(b - b'0'),
            b'a'..=b'f' => u16::from(b - b'a' + 10),
            b'A'..=b'F' => u16::from(b - b'A' + 10),
            _ => return None,
        };
        value = (value << 4) | digit;
    }
    Some(value)
}

impl DriverManager {
    /// Load Phase-4 importer bundles staged in BOOTFS
    /// (`/drivers/bundles/<dir>/manifest.json`): parse each manifest,
    /// verify the staged `.sys` against its SHA-256 pin, generate the
    /// private HIVE from its seeds, and hold the result pending the
    /// win64 host spawn. Per-bundle failures are logged and skipped —
    /// one corrupt bundle must not block boot. Runs at BOOTFS install,
    /// before any host spawn.
    #[cfg(feature = "win64-smoke")]
    pub(super) fn load_boot_bundles(&mut self) {
        // Phase A (immutable borrows only): discover bundle dirs and
        // read every manifest text.
        let mut manifests: Vec<(String, String)> = Vec::new();
        {
            let Some(bootfs) = self.fs.bootfs() else {
                return;
            };
            let mut listing = alloc::vec![0u8; 64 * 1024];
            let Ok(n) = bootfs.list_text("/drivers/bundles", &mut listing) else {
                return;
            };
            let Ok(listing) = core::str::from_utf8(&listing[..n]) else {
                return;
            };
            let mut paths: Vec<String> = Vec::new();
            for path in listing.lines() {
                if path.ends_with("/manifest.json") {
                    paths.push(String::from(path));
                }
            }
            if paths.is_empty() {
                return;
            }
            let Some(vmo) = self.fs.vmo() else {
                return;
            };
            for path in paths {
                let Ok(Some(entry)) = bootfs.get_entry(&path) else {
                    continue;
                };
                if entry.len == 0 || entry.len > 1024 * 1024 {
                    println!(
                        "[driver-manager] bundle manifest {path}: size {} out of range; skipped",
                        entry.len
                    );
                    continue;
                }
                let mut buf = alloc::vec![0u8; entry.len as usize];
                if vmo.read(entry.offset, &mut buf).ok() != Some(buf.len()) {
                    println!("[driver-manager] bundle manifest {path}: short read; skipped");
                    continue;
                }
                match String::from_utf8(buf) {
                    Ok(text) => manifests.push((path, text)),
                    Err(_) => {
                        println!("[driver-manager] bundle manifest {path}: not UTF-8; skipped")
                    }
                }
            }
        }
        // Phase B: parse, verify, generate HIVE, queue pending.
        for (path, text) in &manifests {
            let driver = match crate::bundle_loader::parse_manifest(text) {
                Ok(driver) => driver,
                Err(error) => {
                    println!("[driver-manager] bundle {path}: rejected: {error}");
                    continue;
                }
            };
            let Some(dir) = path.strip_suffix("/manifest.json") else {
                continue;
            };
            let sys_path = alloc::format!("{dir}/{}", driver.sys_file);
            let sys_bytes = {
                let Some(bootfs) = self.fs.bootfs() else {
                    return;
                };
                let Some(vmo) = self.fs.vmo() else {
                    return;
                };
                let Ok(Some(entry)) = bootfs.get_entry(&sys_path) else {
                    println!(
                        "[driver-manager] bundle {}: sys {} missing from BOOTFS; skipped",
                        driver.driver_id, driver.sys_file
                    );
                    continue;
                };
                const MAX_SYS_BYTES: u64 = 16 * 1024 * 1024;
                if entry.len == 0 || entry.len > MAX_SYS_BYTES {
                    println!(
                        "[driver-manager] bundle {}: sys size {} out of range; skipped",
                        driver.driver_id, entry.len
                    );
                    continue;
                }
                let mut bytes = alloc::vec![0u8; entry.len as usize];
                if vmo.read(entry.offset, &mut bytes).ok() != Some(bytes.len()) {
                    println!(
                        "[driver-manager] bundle {}: sys short read; skipped",
                        driver.driver_id
                    );
                    continue;
                }
                bytes
            };
            // SHA-256 pin: refuse a bundle whose staged bytes do not
            // match the manifest (corrupt BOOTFS entry or a tampered
            // manifest both land here).
            let expected = driver.sha256_hex.to_ascii_lowercase();
            let verified = huesos_blobfs::parse_hash_hex(expected.as_bytes())
                .is_some_and(|pin| pin == huesos_blobfs::sha256(&sys_bytes));
            if !verified {
                println!(
                    "[driver-manager] bundle {}: SHA-256 mismatch (manifest {}); refused",
                    driver.driver_id, driver.sha256_hex
                );
                continue;
            }
            crate::bundle_loader::register_imported_drivers(
                &mut self.registry,
                core::slice::from_ref(&driver),
            );
            let seed_values: Vec<huesos_win_sys::SeedValue> = driver
                .seeds
                .iter()
                .filter(|seed| !seed.unsupported_in_jail)
                .map(|seed| huesos_win_sys::SeedValue {
                    subkey: seed.subkey.clone(),
                    name: seed.name.clone(),
                    reg_type: seed.reg_type,
                    data: seed.data.clone(),
                })
                .collect();
            let spec = huesos_win_sys::DriverHiveSpec {
                driver_id: driver.driver_id.clone(),
                sha256_hex: driver.sha256_hex.clone(),
                driver_class: driver.driver_class.clone(),
                bind_pci: driver.pci_binds.first().copied(),
                bind_acpi: driver.acpi_ids.first().cloned(),
                enum_instance: None,
                seed_values,
            };
            let hive = match huesos_win_sys::PrivateHive::generate(spec) {
                Ok(hive) => hive,
                Err(status) => {
                    println!(
                        "[driver-manager] bundle {}: HIVE generate failed ({status:#x}); skipped",
                        driver.driver_id
                    );
                    continue;
                }
            };
            let hive_hcr = hive.to_hcr_bytes(libcanvas::system::monotonic_ns().unwrap_or(0));
            println!(
                "[driver-manager] win64 bundle {} verified: sys {}B sha256=ok hive {}B binds={:?} seeds={}",
                driver.driver_id,
                sys_bytes.len(),
                hive_hcr.len(),
                driver.pci_binds,
                driver.seeds.len()
            );
            self.win64_bundles.push(PendingBundle {
                driver_id: driver.driver_id.clone(),
                sys_bytes,
                hive_hcr,
                pci_binds: driver.pci_binds.clone(),
            });
        }
    }
    #[cfg(feature = "win64-smoke")]
    pub(super) fn try_start_win64_host(&mut self) {
        // Relaunch re-bind: the RO lease went to the previous host
        // generation; restore its escrowed duplicate (badged).
        if self.win64_lease_ro.is_none() {
            self.win64_lease_ro = self.escrow_take(
                "driver-host-win64",
                pci_manager::DEVICE_LEASE_WIN64_RO_LABEL,
            );
        }
        if self.win64_host.is_some()
            || self.win64_failed
            || self.win64_done
            || !self.bootfs_loaded
            || !self.pci_bindings_settled
            || self.win64_lease_ro.is_none()
            || !self.driver_grants_ready(b"driver-host-win64")
        {
            return;
        }
        // Quarantine circuit breaker: a crash-looping win64 host
        // parks here until its backoff expires; the pending-hosts
        // tick re-invokes us, so expiry retries the spawn.
        if !self.driver_host_available("driver-host-win64", self.quarantine_now_ms()) {
            return;
        }
        let Some(bootfs) = self.fs.bootfs() else {
            return;
        };
        let Ok(Some(entry)) = bootfs.get_entry("/drivers/driver-host-win64.elf") else {
            println!("[driver-manager] driver-host-win64 ELF missing from BOOTFS");
            self.win64_failed = true;
            return;
        };
        let Some(bootfs_vmo) = self.fs.vmo() else {
            return;
        };
        let Ok((process, bootstrap)) = libcanvas::process::spawn_elf_from_vmo_with_stack(
            "driver-host-win64",
            bootfs_vmo,
            entry.offset,
            entry.len,
            huesos_abi::USER_STACK_HXFS_SIZE,
        ) else {
            println!("[driver-manager] failed to launch driver-host-win64");
            // Launch failure counts as a crash for the circuit
            // breaker (input/nvme pattern); quarantine gates the
            // retry — no permanent-failed latch for spawn errors.
            let _ = self.on_driver_host_crash("driver-host-win64");
            return;
        };
        self.win64_generation = self.win64_generation.saturating_add(1);
        // The parent spawns its guest from the same BOOTFS ELF, so it
        // needs its own duplicate of the archive VMO (same rights init
        // hands driver-manager at boot).
        if let Ok(dup) = bootfs_vmo.duplicate(
            libcanvas::rights::READ | libcanvas::rights::DUPLICATE | libcanvas::rights::TRANSFER,
        ) {
            let _ = bootstrap.write_handle(b"bootfs-vmo", dup.into_handle());
        }
        if let Some(ro_lease) = self.win64_lease_ro.take() {
            self.escrow_deposit(
                "driver-host-win64",
                pci_manager::DEVICE_LEASE_WIN64_RO_LABEL,
                &ro_lease,
            );
            let _ = bootstrap.write_handle(pci_manager::DEVICE_LEASE_WIN64_RO_LABEL, ro_lease);
        }
        // Verified bundle whose PCI bind matches the handed-off
        // device (vendor/device parsed from the MMIO label into
        // `win64_device`); a bindless (service-only) bundle is the
        // fallback for any device. sys + HIVE VMOs ride
        // `bundle:sys:<len>` / `bundle:hive:<len>` labels so the
        // host's bootstrap drain captures them before the
        // transfer-complete sentinel. The bundle stays queued: a
        // crash/quarantine relaunch re-attaches it (bounded by the
        // circuit breaker above).
        // Per-driver quarantine (persistent): a crash-looping bundle
        // is skipped at selection so the next candidate (or a
        // bindless fallback) gets the device instead of re-running
        // the same `.sys` into the same fault. The host-level breaker
        // above remains the backstop for the host process itself.
        let device_key = self.win64_device.map_or_else(
            || String::from("any"),
            |(v, d)| alloc::format!("{v:04x}:{d:04x}"),
        );
        let now_ms = self.quarantine_now_ms();
        let mut candidates: Vec<usize> = self
            .win64_bundles
            .iter()
            .enumerate()
            .filter(|(_, b)| match self.win64_device {
                Some(vd) => b.pci_binds.contains(&vd),
                None => b.pci_binds.is_empty(),
            })
            .map(|(i, _)| i)
            .collect();
        let bindless: Vec<usize> = self
            .win64_bundles
            .iter()
            .enumerate()
            .filter(|(_, b)| b.pci_binds.is_empty())
            .map(|(i, _)| i)
            .collect();
        for idx in bindless {
            if !candidates.contains(&idx) {
                candidates.push(idx);
            }
        }
        let mut chosen: Option<usize> = None;
        for idx in candidates {
            let key = alloc::format!("{}@{device_key}", self.win64_bundles[idx].driver_id);
            if self.driver_quarantined_now(&key, now_ms) {
                println!(
                    "[driver-manager] win64 bundle {} quarantined; skipping for device {device_key}",
                    self.win64_bundles[idx].driver_id
                );
                continue;
            }
            self.win64_current_key = Some(key);
            chosen = Some(idx);
            break;
        }
        if chosen.is_none() {
            self.win64_current_key = None;
        }
        if let Some(idx) = chosen {
            let bundle = &self.win64_bundles[idx];
            let mut attached = true;
            match Vmo::create_with_flags(bundle.sys_bytes.len() as u64, 0) {
                Ok(sys_vmo) => {
                    let _ = sys_vmo.write(0, &bundle.sys_bytes);
                    let label = alloc::format!("bundle:sys:{:x}", bundle.sys_bytes.len());
                    if bootstrap
                        .write_handle(label.as_bytes(), sys_vmo.into_handle())
                        .is_err()
                    {
                        attached = false;
                    }
                }
                Err(_) => attached = false,
            }
            match Vmo::create_with_flags(bundle.hive_hcr.len() as u64, 0) {
                Ok(hive_vmo) => {
                    let _ = hive_vmo.write(0, &bundle.hive_hcr);
                    let label = alloc::format!("bundle:hive:{:x}", bundle.hive_hcr.len());
                    if bootstrap
                        .write_handle(label.as_bytes(), hive_vmo.into_handle())
                        .is_err()
                    {
                        attached = false;
                    }
                }
                Err(_) => attached = false,
            }
            if attached {
                println!(
                    "[driver-manager] win64 bundle {} forwarded to driver-host-win64 for device {} (sys {}B, hive {}B)",
                    bundle.driver_id,
                    self.win64_device.map_or_else(
                        || String::from("unknown"),
                        |(v, d)| alloc::format!("{v:04x}:{d:04x}")
                    ),
                    bundle.sys_bytes.len(),
                    bundle.hive_hcr.len()
                );
            } else {
                println!(
                    "[driver-manager] win64 bundle {} forward to driver-host-win64 FAILED",
                    bundle.driver_id
                );
            }
        } else if !self.win64_bundles.is_empty() {
            println!(
                "[driver-manager] no win64 bundle matches device {}; pending: {}",
                self.win64_device.map_or_else(
                    || String::from("unknown"),
                    |(v, d)| alloc::format!("{v:04x}:{d:04x}")
                ),
                self.win64_bundles
                    .iter()
                    .map(|b| b.driver_id.as_str())
                    .collect::<Vec<_>>()
                    .join(", ")
            );
        }
        self.forward_pending_resources("driver-host-win64", &bootstrap, &process);
        println!(
            "[driver-manager] launched driver-host-win64 gen={}",
            self.win64_generation
        );
        self.win64_host = Some(ManagedHost { process, bootstrap });
        self.maybe_bridge_net_and_win64();
                    self.maybe_bridge_win64_and_audio();
    }
    #[cfg(feature = "win64-smoke")]
    pub(super) fn maybe_bridge_net_and_win64(&mut self) {
        if self.net_win64_bridged || !self.win64_ready {
            return;
        }
        let (Some(net), Some(win64)) = (self.net_service.as_ref(), self.win64_host.as_ref()) else {
            return;
        };
        let Ok((net_end, host_end)) = Channel::pair() else {
            return;
        };
        if net
            .bootstrap
            .write_handle(b"uplink:win64", net_end.into_handle())
            .is_ok()
            && win64
                .bootstrap
                .write_handle(b"uplink:win64", host_end.into_handle())
                .is_ok()
        {
            self.net_win64_bridged = true;
            println!("[driver-manager] bridged net-service <-> driver-host-win64 L2 uplink");
        }
    }
    /// Phase 6 bridge: hand driver-host-win64 an audio-service
    /// client channel (`audio-client:rw` into audio-service,
    /// `audio-client:win64` into the win64 host) so the guest's
    /// portcls pin can OpenStream and push HARB frames into the
    /// mixer ring. One-shot per win64 generation (latch reset on
    /// either peer's death; escrow re-bind covers the relaunch).
    #[cfg(feature = "win64-smoke")]
    pub(super) fn maybe_bridge_win64_and_audio(&mut self) {
        if self.win64_audio_bridged || !self.win64_ready {
            return;
        }
        let (Some(audio), Some(win64)) =
            (self.audio_service.as_ref(), self.win64_host.as_ref())
        else {
            return;
        };
        let Ok((audio_end, host_end)) = Channel::pair() else {
            return;
        };
        if audio
            .bootstrap
            .write_handle(b"audio-client:rw", audio_end.into_handle())
            .is_ok()
            && win64
                .bootstrap
                .write_handle(b"audio-client:win64", host_end.into_handle())
                .is_ok()
        {
            self.win64_audio_bridged = true;
            println!("[driver-manager] bridged audio-service <-> driver-host-win64 client");
        }
    }

    #[cfg(feature = "win64-smoke")]
    pub(super) fn poll_win64_host(&mut self) {
        let Some(host) = self.win64_host.take() else {
            return;
        };
        let mut buf = [0u8; 64];
        let mut budget = POLL_BUDGET_PER_TICK;
        loop {
            let Some(rem) = budget.checked_sub(1) else {
                self.win64_host = Some(host);
                return;
            };
            budget = rem;
            match host.bootstrap.read_into(&mut buf) {
                Ok(n) if &buf[..n] == protocol::WIN64_HOST_READY.as_bytes() => {
                    println!("[driver-manager] driver-host-win64 reported ready");
                    self.win64_ready = true;
                    self.win64_failed = false;
                    self.on_driver_host_healthy("driver-host-win64");
                    if let Some(key) = self.win64_current_key.clone() {
                        self.on_driver_healthy_persistent(&key);
                    }
                    self.win64_host = Some(host);
                    self.maybe_bridge_net_and_win64();
                    self.maybe_bridge_win64_and_audio();
                    return;
                }
                Ok(n) if &buf[..n] == protocol::WIN64_HOST_DEGRADED.as_bytes() => {
                    println!("[driver-manager] driver-host-win64 reported degraded");
                    self.win64_ready = false;
                    self.win64_failed = true;
                    self.win64_host = Some(host);
                    return;
                }
                Ok(_) => {}
                Err(ErrorCode::ShouldWait) | Err(ErrorCode::TimedOut) => {
                    self.win64_host = Some(host);
                    return;
                }
                Err(err) => {
                    println!(
                        "[driver-manager] driver-host-win64 channel closed: {}",
                        err.as_str()
                    );
                    self.revoke_driver_lease("driver-host-win64");
                    // Clean scenario completion (exit 0) is success:
                    // forgive crash history and mark done so the
                    // single-shot host is not respawned in a loop.
                    // Any other exit feeds the quarantine circuit
                    // breaker (availability gates the relaunch).
                    let mut exit_code = host.process.poll_exit().ok().flatten();
                    let mut waited_ms = 0u64;
                    while exit_code.is_none() && waited_ms < 200 {
                        libcanvas::system::sleep_ms(1);
                        waited_ms += 1;
                        exit_code = host.process.poll_exit().ok().flatten();
                    }
                    match exit_code {
                        Some(0) => {
                            println!("[driver-manager] driver-host-win64 exited cleanly");
                            self.on_driver_host_healthy("driver-host-win64");
                            self.win64_done = true;
                        }
                        _ => {
                            let _ = self.on_driver_host_crash("driver-host-win64");
                            // Attribute the crash to the bundle that
                            // was running: persistent per-driver
                            // quarantine decides the next selection.
                            if let Some(key) = self.win64_current_key.clone() {
                                let now_ms = self.quarantine_now_ms();
                                let _ = self.on_driver_crash_persistent(&key, now_ms);
                            }
                        }
                    }
                    self.win64_ready = false;
                    self.net_win64_bridged = false;
                    self.win64_audio_bridged = false;
                    return;
                }
            }
        }
    }
}
