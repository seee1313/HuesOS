//! Builds HuesOS userspace binaries as separate `cargo` invocations
//! (different target: ring3, low load address) and exposes their paths to
//! the kernel/init build.
//!
//! `huesos-init` remains the only binary embedded directly in the kernel.
//! Core early services remain embedded in init for deterministic bootstrap;
//! large optional applications and assets (Doom/Freedoom) live only in the
//! HBI BOOTFS and are launched through its read-only VMO capability.

use std::env;
use std::ffi::OsStr;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

fn main() {
    let manifest_dir = PathBuf::from(env::var("CARGO_MANIFEST_DIR").unwrap());
    let userspace_root = manifest_dir.parent().unwrap().join("huesos-userspace");
    let profile = "release";

    track_userspace_inputs(&userspace_root);
    println!("cargo:rerun-if-env-changed=CARGO_TARGET_DIR");
    println!("cargo:rerun-if-env-changed=HUESOS_BOOT_SELFTEST");
    println!("cargo:rerun-if-env-changed=HUESOS_WIN64_SMOKE");
    println!("cargo:rerun-if-env-changed=HUESOS_WIN64_WIFI_SMOKE");
    println!("cargo:rerun-if-env-changed=HUESOS_LIFECYCLE_WAIT_STRESS");

    // Stage D bootloader key blob: the soak harness (and a real
    // bootloader chain later) feeds the volume key hex here; the
    // kernel embeds it as a static the one-shot VolumeKeyTake syscall moves
    // into the isolated KeyBroker. Without the variable the blob is
    // None and encrypted volumes cannot be mounted.
    emit_boot_key_blob();
    emit_hbi_verify_key();
    println!("cargo:rerun-if-env-changed=HUESOS_CLIPPY_PLACEHOLDER_USERSPACE");
    if env::var("HUESOS_CLIPPY_PLACEHOLDER_USERSPACE").as_deref() == Ok("1") {
        let out_dir = PathBuf::from(env::var("OUT_DIR").unwrap_or_default());
        let placeholder = out_dir.join("clippy-placeholder-init.elf");
        if let Err(error) = fs::write(&placeholder, [0x7f, b'E', b'L', b'F', 0, 0, 0, 0]) {
            eprintln!(
                "failed to write clippy placeholder init ELF {}: {error}",
                placeholder.display()
            );
            std::process::exit(1);
        }
        println!("cargo:rustc-env=HUESOS_INIT_PATH={}", placeholder.display());
        return;
    }

    let boot_selftest = env::var_os("CARGO_FEATURE_BOOT_SELFTEST").is_some()
        || matches!(env::var("HUESOS_BOOT_SELFTEST").as_deref(), Ok("1"));
    // The win64 host smoke is heavy (parent + 2 guest processes, ~1 MiB
    // SandboxRuntime each); gate it behind its dedicated CI job instead
    // of every boot-selftest image (no host ELF in BOOTFS, no init
    // feature). (Historical note: the gate originally landed because the
    // debug generic boot sat ~8 MiB from OOM — root cause was the
    // unstripped dev kernel's DWARF packaged into the HBI, charged twice
    // (Limine module + init HBI VMO copy); scripts/mkhbi.sh now strips a
    // packaged kernel copy and debug/release PMM headroom is at parity.)
    let win64_smoke = boot_selftest && matches!(env::var("HUESOS_WIN64_SMOKE").as_deref(), Ok("1"));
    let lifecycle_wait_stress = env::var("HUESOS_LIFECYCLE_WAIT_STRESS")
        .ok()
        .filter(|value| matches!(value.as_str(), "32" | "256"))
        .unwrap_or_else(|| "32".into());

    // The production HxFS service always contains AES-GCM, compression and
    // Hxblob engines; versioned on-disk policy roots decide whether they are
    // used. `synthetic-key` now enables probes only and cannot change mount
    // policy. The userspace target has no saved SIMD state, so RustCrypto's
    // official software backends are mandatory for every service build.
    let hxfs_service_features = env::var("HUESOS_HXFS_SERVICE_FEATURES").unwrap_or_default();
    println!("cargo:rerun-if-env-changed=HUESOS_HXFS_SERVICE_FEATURES");
    let mut hxfs_args: Vec<String> = Vec::new();
    let hxfs_env: Vec<(&str, &OsStr)> = vec![(
        "RUSTFLAGS",
        OsStr::new("--cfg aes_force_soft --cfg polyval_force_soft"),
    )];
    if !hxfs_service_features.is_empty() {
        hxfs_args.push("--features".to_string());
        hxfs_args.push(hxfs_service_features);
    }
    let hxfs_args_refs: Vec<&str> = hxfs_args.iter().map(String::as_str).collect();

    let input_driver_host = build_userspace_program(
        &userspace_root,
        "driver-host-input",
        "huesos-driver-host-input",
        profile,
        &[],
        &[],
    );
    let nvme_driver_host = build_userspace_program(
        &userspace_root,
        "driver-host-nvme",
        "huesos-driver-host-nvme",
        profile,
        &[],
        &[],
    );
    let xhci_driver_host = build_userspace_program(
        &userspace_root,
        "driver-host-xhci",
        "huesos-driver-host-xhci",
        profile,
        &[],
        &[],
    );
    let snd_driver_host = build_userspace_program(
        &userspace_root,
        "driver-host-snd",
        "huesos-driver-host-snd",
        profile,
        &[],
        &[],
    );
    let eth_driver_host = build_userspace_program(
        &userspace_root,
        "driver-host-eth",
        "huesos-driver-host-eth",
        profile,
        &[],
        &[],
    );
    // Phase 6b (docs/HUEKRNL.md): the native VirtIO-GPU DriverHost — the
    // KMD in the HDDM triple. Owns the DeviceLease, programs the GPU
    // page table, and serves the KMD side of HGFX to huekrnl.exe.
    let gpu_driver_host = build_userspace_program(
        &userspace_root,
        "driver-host-gpu",
        "huesos-driver-host-gpu",
        profile,
        &[],
        &[],
    );
    let driver_host_win64 = if win64_smoke {
        Some(build_userspace_program(
            &userspace_root,
            "driver-host-win64",
            "huesos-driver-host-win64",
            profile,
            &[],
            &[],
        ))
    } else {
        None
    };
    // Clean-room `.sys` bundle for the win64 bundle-mode scenario;
    // built from in-tree source via the Phase 4 importer (see
    // `build_win64_test_bundle`). Its presence in BOOTFS is the only
    // trigger: driver-manager verifies + forwards it at boot.
    // HUESOS_WIN64_WIFI_SMOKE=1 stages the KMDF-shaped Wi-Fi fixture
    // bundle INSTEAD of the ethernet one; HUESOS_WIN64_DXGK_SMOKE=1
    // stages the DXGK display-only fixture (each binds the smoke
    // device; the gated script picks one boot mode per env).
    let win64_wifi_smoke = matches!(env::var("HUESOS_WIN64_WIFI_SMOKE").as_deref(), Ok("1"));
    let win64_dxgk_smoke = matches!(env::var("HUESOS_WIN64_DXGK_SMOKE").as_deref(), Ok("1"));
    let win64_test_bundle = if win64_smoke {
        match manifest_dir.parent().and_then(|p| p.parent()) {
            Some(repo_root) => Some(if win64_wifi_smoke {
                build_win64_test_bundle(
                    repo_root,
                    "huesos-test-wifi",
                    "huesos-test-wifi.sys",
                    "libhuesos_test_wifi.rlib",
                    &["ntoskrnl", "ndis", "wdfldr"],
                    "wifi-target",
                    "bundle-wifi",
                )
            } else if win64_dxgk_smoke {
                build_win64_test_bundle(
                    repo_root,
                    "huesos-test-dxgk",
                    "huesos-test-dxgk.sys",
                    "libhuesos_test_dxgk.rlib",
                    &["ntoskrnl", "hal", "dxgkrnl"],
                    "dxgk-target",
                    "bundle-dxgk",
                )
            } else {
                build_win64_test_bundle(
                    repo_root,
                    "huesos-test-drv",
                    "huesos-test-drv.sys",
                    "libhuesos_test_drv.rlib",
                    &["ntoskrnl", "hal", "ndis"],
                    "test-drv-target",
                    "bundle",
                )
            }),
            None => {
                eprintln!("cannot derive repo root from {}", manifest_dir.display());
                std::process::exit(1);
            }
        }
    } else {
        None
    };
    let pci_hotplug_test = if boot_selftest {
        Some(build_userspace_program(
            &userspace_root,
            "pci-hotplug-test",
            "huesos-pci-hotplug-test",
            profile,
            &[],
            &[],
        ))
    } else {
        None
    };
    let hxfs_service = build_userspace_program(
        &userspace_root,
        "hxfs-service",
        "huesos-hxfs-service",
        profile,
        &hxfs_env,
        &hxfs_args_refs,
    );
    let net_service = build_userspace_program(
        &userspace_root,
        "net-service",
        "huesos-net-service",
        profile,
        &[],
        &[],
    );
    let wlan_service_args: &[&str] = if boot_selftest {
        &["--features", "boot-selftest"]
    } else {
        &[]
    };
    let wlan_service = build_userspace_program(
        &userspace_root,
        "wlan-service",
        "huesos-wlan-service",
        profile,
        &[],
        wlan_service_args,
    );
    let btl_service = build_userspace_program(
        &userspace_root,
        "btl-service",
        "huesos-btl-service",
        profile,
        &[],
        wlan_service_args,
    );
    let audio_service = build_userspace_program(
        &userspace_root,
        "audio-service",
        "huesos-audio-service",
        profile,
        &[],
        &[],
    );
    // Phase 6b (docs/HUEKRNL.md): the HDDM / HueKrnl graphics-kernel
    // service. Top-level display/memory/scheduling authority; spawned by
    // init via the services.hcr registry. Serves the native HGFX protocol.
    let huekrnl_service = build_userspace_program(
        &userspace_root,
        "huekrnl",
        "huesos-huekrnl",
        profile,
        &[],
        &[],
    );
    println!("cargo:rerun-if-env-changed=HUESOS_ACPI_RESTART_SMOKE");
    println!("cargo:rerun-if-env-changed=HUESOS_ACPI_BUDGET_SMOKE");
    println!("cargo:rerun-if-env-changed=HUESOS_KEY_BROKER_FEATURES");
    println!("cargo:rerun-if-env-changed=HUESOS_PCI_FORCE_LEGACY");
    let acpi_restart_smoke = env::var_os("HUESOS_ACPI_RESTART_SMOKE").is_some();
    let acpi_budget_smoke = env::var_os("HUESOS_ACPI_BUDGET_SMOKE").is_some();
    let key_broker_features = env::var("HUESOS_KEY_BROKER_FEATURES").unwrap_or_default();
    let mut driver_manager_features = Vec::new();
    if acpi_restart_smoke {
        driver_manager_features.push("acpi-restart-smoke");
    }
    if acpi_budget_smoke {
        driver_manager_features.push("acpi-restart-budget-smoke");
    }
    if boot_selftest {
        driver_manager_features.push("hotplug-test");
    }
    if win64_smoke {
        driver_manager_features.push("win64-smoke");
    }
    if key_broker_features
        .split(',')
        .any(|feature| feature.trim() == "fail-after-first-grant")
    {
        driver_manager_features.push("key-broker-fail-smoke");
    }
    // AP-10 conformance knob: force the legacy CF8/CFC common subset
    // instead of ECAM. Builds both managers with matching features and is
    // intended only for the forced-legacy QEMU smoke.
    let pci_force_legacy = matches!(env::var("HUESOS_PCI_FORCE_LEGACY").as_deref(), Ok("1"));
    if pci_force_legacy {
        driver_manager_features.push("pci-force-legacy");
    }
    let mut driver_manager_args: Vec<String> = Vec::new();
    if !driver_manager_features.is_empty() {
        driver_manager_args.push("--features".to_string());
        driver_manager_args.push(driver_manager_features.join(","));
    }
    let driver_manager_args_refs: Vec<&str> =
        driver_manager_args.iter().map(String::as_str).collect();
    let acpi_manager_args = if acpi_restart_smoke || acpi_budget_smoke {
        ["--features", "restart-smoke"].as_slice()
    } else {
        [].as_slice()
    };
    let mut pci_manager_features: Vec<String> = Vec::new();
    if pci_force_legacy {
        pci_manager_features.push("force-legacy".to_string());
    }
    if win64_smoke {
        pci_manager_features.push("win64-smoke".to_string());
    }
    let mut pci_manager_args_owned: Vec<String> = Vec::new();
    if !pci_manager_features.is_empty() {
        pci_manager_args_owned.push("--features".to_string());
        pci_manager_args_owned.push(pci_manager_features.join(","));
    }
    let pci_manager_args_refs: Vec<&str> =
        pci_manager_args_owned.iter().map(String::as_str).collect();
    let driver_manager = build_userspace_program(
        &userspace_root,
        "driver-manager",
        "huesos-driver-manager",
        profile,
        &[(
            "HUESOS_INPUT_DRIVER_HOST_PATH",
            input_driver_host.as_os_str(),
        )],
        &driver_manager_args_refs,
    );
    let acpi_manager = build_userspace_program(
        &userspace_root,
        "acpi-manager",
        "huesos-acpi-manager",
        profile,
        &[],
        acpi_manager_args,
    );
    let pci_manager = build_userspace_program(
        &userspace_root,
        "pci-manager",
        "huesos-pci-manager",
        profile,
        &[],
        &pci_manager_args_refs,
    );
    let shutdown_broker = build_userspace_program(
        &userspace_root,
        "shutdown-broker",
        "huesos-shutdown-broker",
        profile,
        &[],
        &[],
    );
    let mut key_broker_args: Vec<String> = Vec::new();
    if !key_broker_features.is_empty() {
        key_broker_args.push("--features".to_string());
        key_broker_args.push(key_broker_features);
    }
    let key_broker_args_refs: Vec<&str> = key_broker_args.iter().map(String::as_str).collect();
    let key_broker = build_userspace_program(
        &userspace_root,
        "key-broker",
        "huesos-key-broker",
        profile,
        &[],
        &key_broker_args_refs,
    );
    // HIVE registry daemon (crates/huesos-userspace/hived): init spawns
    // it on the bootstrap channel right after key-broker.
    let hived =
        build_userspace_program(&userspace_root, "hived", "huesos-hived", profile, &[], &[]);
    let ld_huesos = build_ld_huesos(&userspace_root, profile);
    let libcanvas_so = build_libcanvas_so(&userspace_root, profile);
    let ld_pe =
        build_userspace_dynamic_program(&userspace_root, "ld-pe", "ld-pe", profile, &[], &[]);
    let win64_dir = build_win64_runtime(&userspace_root, profile, boot_selftest);
    let doom =
        build_userspace_dynamic_program(&userspace_root, "doom", "huesos-doom", profile, &[], &[]);
    let fdisk = build_userspace_dynamic_program(
        &userspace_root,
        "fdisk",
        "huesos-fdisk",
        profile,
        &[],
        &[],
    );
    // ROADMAP Part I.1: the standalone UEFI/NVMe installer. Built as a static
    // userspace program (like hxfs-service — it links the HxFS crypto/compression
    // engines, which the soft-float dynamic target's LLVM backend cannot lower)
    // and packaged into BOOTFS at `/bin/install.elf`; DriverManager launches it
    // with the verified HBI, a writable block channel and a key grant.
    // The installer embeds the HxFS writer (AES-GCM/crypto), so — exactly like
    // the hxfs-service build — it must force RustCrypto's software backends:
    // the freestanding userspace target saves no SIMD state, and without these
    // cfgs the vectorized AES-GCM/Polyval path crashes the LLVM backend.
    let install = build_userspace_program(
        &userspace_root,
        "install",
        "huesos-install",
        profile,
        &hxfs_env,
        // HUESOS_HXFS_SERVICE_FEATURES is hxfs-service's test wiring
        // (synthetic-key and friends) and must NOT be forwarded here: the
        // installer has no features to toggle — it always links the
        // production crypto/compression stack through its own Cargo.toml.
        // Forwarding the service's feature list broke every soak injection
        // build with "the package 'huesos-install' does not contain this
        // feature: synthetic-key" (2026-12-04).
        &[],
    );
    let hsh_args: &[&str] = if boot_selftest {
        &["--features", "boot-selftest"]
    } else {
        &[]
    };
    let hsh_bin =
        build_userspace_dynamic_program(&userspace_root, "hsh-bin", "hsh", profile, &[], hsh_args);
    let coreutils_dir = build_userspace_dynamic_bins(&userspace_root, "coreutils", profile);
    // Soak shutdown-cycle wiring (qemu-nvme-soak inject=3): the
    // harness exports HUESOS_TERMINAL_FEATURES=soak-shutdown so the
    // terminal auto-triggers an orderly userspace shutdown after a
    // few idle seconds. Production builds leave it unset.
    let terminal_features = env::var("HUESOS_TERMINAL_FEATURES").unwrap_or_default();
    println!("cargo:rerun-if-env-changed=HUESOS_TERMINAL_FEATURES");
    let mut term_feats: Vec<&str> = Vec::new();
    for feat in terminal_features
        .split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        term_feats.push(feat);
    }
    if boot_selftest && !term_feats.contains(&"boot-selftest") {
        term_feats.push("boot-selftest");
    }
    let joined_term_feats = term_feats.join(",");
    let mut terminal_args: Vec<String> = Vec::new();
    if !joined_term_feats.is_empty() {
        terminal_args.push("--features".to_string());
        terminal_args.push(joined_term_feats);
    }
    let terminal_args_refs: Vec<&str> = terminal_args.iter().map(String::as_str).collect();
    let terminal = build_userspace_dynamic_program(
        &userspace_root,
        "terminal",
        "huesos-terminal",
        profile,
        &[],
        &terminal_args_refs,
    );

    let (fault_probe, smoke_plugin_so, dyn_c_smoke, dyn_rust_smoke) = if boot_selftest {
        (
            Some(build_userspace_dynamic_program(
                &userspace_root,
                "fault-probe",
                "huesos-fault-probe",
                profile,
                &[],
                &[],
            )),
            Some(build_c_shared_lib(
                &userspace_root,
                "smoke-plugin",
                "plugin.c",
                "libsmoke_plugin.so",
                &libcanvas_so,
            )),
            Some(build_c_dynamic_program(
                &userspace_root,
                "dyn-c-smoke",
                "main.c",
                "dyn-c-smoke.elf",
                &libcanvas_so,
            )),
            Some(build_userspace_dynamic_program(
                &userspace_root,
                "dyn-rust-smoke",
                "huesos-dyn-rust-smoke",
                profile,
                &[],
                &[],
            )),
        )
    } else {
        (None, None, None, None)
    };

    let _bootfs = build_bootfs_image(
        &manifest_dir,
        BootfsInputs {
            input_driver_host: &input_driver_host,
            nvme_driver_host: &nvme_driver_host,
            xhci_driver_host: &xhci_driver_host,
            snd_driver_host: &snd_driver_host,
            eth_driver_host: &eth_driver_host,
            gpu_driver_host: &gpu_driver_host,
            driver_host_win64: driver_host_win64.as_deref(),
            win64_test_bundle: win64_test_bundle.as_deref(),
            win64_wifi_smoke,
            win64_dxgk_smoke,
            hxfs_service: &hxfs_service,
            net_service: &net_service,
            wlan_service: &wlan_service,
            btl_service: &btl_service,
            audio_service: &audio_service,
            huekrnl_service: &huekrnl_service,
            acpi_manager: &acpi_manager,
            pci_manager: &pci_manager,
            shutdown_broker: &shutdown_broker,
            terminal: &terminal,
            doom: &doom,
            fdisk: &fdisk,
            install: &install,
            hsh_bin: &hsh_bin,
            coreutils_dir: &coreutils_dir,
            ld_huesos: &ld_huesos,
            ld_pe: &ld_pe,
            libcanvas_so: &libcanvas_so,
            win64_dir: &win64_dir,
            pci_hotplug_test: pci_hotplug_test.as_deref(),
            smoke_plugin_so: smoke_plugin_so.as_deref(),
            boot_selftest,
        },
    );

    let ec_smoke = env::var_os("HUESOS_EC_SMOKE").is_some();
    println!("cargo:rerun-if-env-changed=HUESOS_EC_SMOKE");
    let touchpad_smoke = env::var_os("HUESOS_TOUCHPAD_SMOKE").is_some();
    println!("cargo:rerun-if-env-changed=HUESOS_TOUCHPAD_SMOKE");
    let ec_sim = if ec_smoke {
        Some(build_userspace_program(
            &userspace_root,
            "ec-sim",
            "huesos-ec-sim",
            profile,
            &[],
            &[],
        ))
    } else {
        None
    };

    let driver_host_ec = build_userspace_program(
        &userspace_root,
        "driver-host-ec",
        "huesos-driver-host-ec",
        profile,
        &[],
        &[],
    );
    // The I2C-HID touchpad driver is part of the normal image: init launches
    // it whenever the ACPI archive describes a DesignWare controller, and the
    // QEMU `touchpad-sim` feature reuses the same ELF for the loopback smoke.
    let driver_host_touchpad = build_userspace_program(
        &userspace_root,
        "driver-host-touchpad",
        "huesos-driver-host-touchpad",
        profile,
        &[],
        &[],
    );
    let mut init_env: Vec<(&str, &OsStr)> = vec![
        ("HUESOS_DRIVER_HOST_EC_PATH", driver_host_ec.as_os_str()),
        ("HUESOS_DRIVER_MANAGER_PATH", driver_manager.as_os_str()),
        ("HUESOS_TERMINAL_PATH", terminal.as_os_str()),
        (
            "HUESOS_LIFECYCLE_WAIT_STRESS",
            OsStr::new(&lifecycle_wait_stress),
        ),
        ("HUESOS_ACPI_MANAGER_PATH", acpi_manager.as_os_str()),
        ("HUESOS_SHUTDOWN_BROKER_PATH", shutdown_broker.as_os_str()),
        ("HUESOS_KEY_BROKER_PATH", key_broker.as_os_str()),
        ("HUESOS_HIVED_PATH", hived.as_os_str()),
    ];
    if let Some(ref es) = ec_sim {
        init_env.push(("HUESOS_EC_SIM_PATH", es.as_os_str()));
    }
    init_env.push((
        "HUESOS_DRIVER_HOST_TOUCHPAD_PATH",
        driver_host_touchpad.as_os_str(),
    ));
    if let Some(ref fp) = fault_probe {
        init_env.push(("HUESOS_FAULT_PROBE_PATH", fp.as_os_str()));
    }
    if let Some(ref dc) = dyn_c_smoke {
        init_env.push(("HUESOS_DYN_C_SMOKE_PATH", dc.as_os_str()));
    }
    if let Some(ref dr) = dyn_rust_smoke {
        init_env.push(("HUESOS_DYN_RUST_SMOKE_PATH", dr.as_os_str()));
    }
    let mut init_features: Vec<String> = Vec::new();
    if boot_selftest {
        init_features.push("boot-selftest".to_string());
    }
    if win64_smoke {
        init_features.push("win64-smoke".to_string());
    }
    if ec_smoke {
        init_features.push("ec-sim".to_string());
    }
    // The driver ELF is embedded in every image (the platform path needs
    // it); `touchpad-smoke` additionally selects the loopback launch.
    init_features.push("touchpad-image".to_string());
    if touchpad_smoke {
        init_features.push("touchpad-sim".to_string());
    }
    let mut init_args_owned: Vec<String> = Vec::new();
    if !init_features.is_empty() {
        init_args_owned.push("--features".to_string());
        init_args_owned.push(init_features.join(","));
    }
    let init_args: Vec<&str> = init_args_owned.iter().map(String::as_str).collect();
    let init = build_userspace_program(
        &userspace_root,
        "init",
        "huesos-init",
        profile,
        &init_env,
        &init_args,
    );

    println!("cargo:rustc-env=HUESOS_INIT_PATH={}", init.display());
}

/// Embed the Ed25519 public key that verifies signed HBI v2.2 images.
fn emit_hbi_verify_key() {
    use std::io::Write;
    println!("cargo:rerun-if-env-changed=HUESOS_HBI_VERIFY_KEY_HEX");
    let out_dir = PathBuf::from(env::var("OUT_DIR").unwrap_or_default());
    let path = out_dir.join("hbi_verify_key.rs");
    let parsed = env::var("HUESOS_HBI_VERIFY_KEY_HEX")
        .ok()
        .and_then(|value| decode_hex(&value))
        .filter(|bytes| bytes.len() == 32);
    let mut contents = String::from("// Generated HBI Ed25519 verification key.\n");
    match parsed {
        Some(bytes) => {
            contents.push_str("pub const HBI_VERIFY_KEY_CONFIGURED: bool = true;\n");
            contents.push_str("pub const HBI_VERIFY_KEY: [u8; 32] = [");
            for byte in bytes {
                contents.push_str(&format!("0x{byte:02x},"));
            }
            contents.push_str("];\n");
        }
        None => {
            contents.push_str("pub const HBI_VERIFY_KEY_CONFIGURED: bool = false;\n");
            contents.push_str("pub const HBI_VERIFY_KEY: [u8; 32] = [0; 32];\n");
        }
    }
    if let Err(error) = std::fs::File::create(&path).and_then(|mut file| {
        file.write_all(contents.as_bytes())?;
        Ok(())
    }) {
        eprintln!("failed to write {}: {error}", path.display());
        std::process::exit(1);
    }
}

/// Emit `$OUT_DIR/boot_key.rs` from `HUESOS_VOLUME_KEY_HEX` (64
/// hex chars -> `Some([u8; 32])`, absent/invalid -> `None`).
/// The kernel's `boot_key` module `include!`s it.
fn emit_boot_key_blob() {
    use std::io::Write;
    println!("cargo:rerun-if-env-changed=HUESOS_VOLUME_KEY_HEX");
    println!("cargo:rerun-if-env-changed=HUESOS_ALLOW_INSECURE_BUILD_KEY");
    let out_dir = PathBuf::from(env::var("OUT_DIR").unwrap_or_default());
    let path = out_dir.join("boot_key.rs");
    let value = env::var("HUESOS_VOLUME_KEY_HEX").unwrap_or_default();
    let trimmed = value.trim();
    let allow_insecure = env::var("HUESOS_ALLOW_INSECURE_BUILD_KEY").as_deref() == Ok("1");
    let key_is_valid = trimmed.len() == 64 && trimmed.chars().all(|c| c.is_ascii_hexdigit());
    if key_is_valid && !allow_insecure {
        eprintln!(
            "HUESOS_VOLUME_KEY_HEX is development-only; set HUESOS_ALLOW_INSECURE_BUILD_KEY=1 explicitly"
        );
        std::process::exit(1);
    }
    let mut contents =
        String::from("// Generated by build.rs from HUESOS_VOLUME_KEY_HEX. Do not edit.\n");
    if key_is_valid {
        let mut bytes = Vec::with_capacity(32);
        let mut index = 0usize;
        while index < 32 {
            // Unreachable error: the hex-digit check above passed.
            let byte =
                u8::from_str_radix(&trimmed[index * 2..index * 2 + 2], 16).unwrap_or_default();
            bytes.push(byte);
            index += 1;
        }
        contents.push_str("pub const BOOT_VOLUME_KEY_BLOB: Option<[u8; 32]> = Some([\n");
        let mut line = String::from("    ");
        for byte in &bytes {
            line.push_str(&format!("0x{byte:02x}, "));
            if line.len() > 60 {
                contents.push_str(&line);
                contents.push('\n');
                line = String::from("    ");
            }
        }
        contents.push_str(&line);
        contents.push_str("\n]);\n");
    } else {
        contents.push_str("pub const BOOT_VOLUME_KEY_BLOB: Option<[u8; 32]> = None;\n");
    }
    if let Err(error) = std::fs::File::create(&path).and_then(|mut file| {
        file.write_all(contents.as_bytes())?;
        Ok(())
    }) {
        eprintln!("failed to write {}: {error}", path.display());
        std::process::exit(1);
    }
}

fn track_userspace_inputs(userspace_root: &Path) {
    for program in [
        "init",
        "driver-manager",
        "driver-host-input",
        "driver-host-nvme",
        "driver-host-xhci",
        "driver-host-snd",
        "driver-host-eth",
        "driver-host-win64",
        "hxfs-service",
        "net-service",
        "wlan-service",
        "btl-service",
        "audio-service",
        "acpi-manager",
        "pci-manager",
        "pci-hotplug-test",
        "shutdown-broker",
        "key-broker",
        "terminal",
        "doom",
        "fdisk",
        "install",
        "hived",
        "hsh-bin",
        "coreutils",
        "huesos-std",
        "fault-probe",
        "dyn-rust-smoke",
        "ld-huesos",
        "ld-pe",
    ] {
        println!(
            "cargo:rerun-if-changed={}",
            userspace_root.join(program).join("src").display()
        );
        println!(
            "cargo:rerun-if-changed={}",
            userspace_root.join(program).join("Cargo.toml").display()
        );
    }
    println!(
        "cargo:rerun-if-changed={}",
        userspace_root
            .join("coreutils")
            .join("src")
            .join("bin")
            .display()
    );
    println!(
        "cargo:rerun-if-changed={}",
        userspace_root
            .join("smoke-plugin")
            .join("plugin.c")
            .display()
    );
    println!(
        "cargo:rerun-if-changed={}",
        userspace_root.join("dyn-c-smoke").join("main.c").display()
    );
    println!(
        "cargo:rerun-if-changed={}",
        userspace_root.join("libcanvas").join("include").display()
    );
    println!(
        "cargo:rerun-if-changed={}",
        userspace_root.join("libcanvas").join("c").display()
    );
    if let Some(repo_root) = userspace_root.parent().and_then(Path::parent) {
        // Compiled .hcr hives ship in BOOTFS / advapi32; a regenerated
        // hive must rebuild the image.
        println!(
            "cargo:rerun-if-changed={}",
            repo_root.join("hives").display()
        );
    }
    if let Some(repo_root) = userspace_root.parent().and_then(Path::parent) {
        println!(
            "cargo:rerun-if-changed={}",
            repo_root.join("third_party").join("scudo").display()
        );
    }
    // The userspace binaries embed workspace crates (huesos-hxfs,
    // huesos-abi, huesos-scudo); a change there must re-run
    // this build script so the recompiled binaries are re-embedded.
    // Without this, cargo considers the build script fresh (its
    // side-effect outputs are invisible to fingerprints) and the
    // ISO silently ships a stale service binary.
    for crate_dir in [
        "crates/huesos-hxfs",
        "crates/huesos-abi",
        "crates/huesos-elf",
        "crates/huesos-pe",
        "crates/huesos-net",
        "crates/huesos-eth",
        "crates/huesos-ieee80211",
        "crates/huesos-wpa",
        "crates/huesos-rtw88",
        "crates/huesos-scudo",
        "crates/huesos-hsh",
        "crates/huesos-hive",
        "hive/crates/hive-reader",
        "hive/crates/hive-core",
        "crates/huesos-gpt",
        "crates/huesos-tls",
        "crates/huesos-pci",
        "crates/huesos-nvme",
        "crates/huesos-usb",
        "crates/huesos-fat",
        "crates/huesos-blobfs",
        "crates/huesos-blake2",
        "crates/huesos-bootux",
        "crates/huesos-hxfs-proto",
        "crates/huesos-web",
    ] {
        println!("cargo:rerun-if-changed={crate_dir}");
        println!("cargo:rerun-if-changed={crate_dir}/src");
    }
    for sub in [
        "",
        "ntdll/src",
        "kernel32/src",
        "ucrtbase/src",
        "msvcrt/src",
        "ws2_32/src",
        "bcrypt/src",
        "bcryptprimitives/src",
        "advapi32/src",
        "win-apps/src",
    ] {
        println!(
            "cargo:rerun-if-changed={}",
            userspace_root.join("win64-runtime").join(sub).display()
        );
    }
    println!(
        "cargo:rerun-if-changed={}",
        userspace_root.join("x86_64-huesos-pe64.json").display()
    );
    println!("cargo:rerun-if-changed=../../third_party/firmware/rtw88/rtw8821c_fw.bin");
    println!("cargo:rerun-if-changed=../../third_party/firmware/rtl_bt/rtl8821c_fw.bin");
    println!("cargo:rerun-if-changed=../../third_party/firmware/rtl_bt/rtl8821c_config.bin");
    println!("cargo:rerun-if-changed=../huesos-bt/src");
    println!("cargo:rerun-if-changed=../huesos-audio/src");
    println!(
        "cargo:rerun-if-changed={}",
        userspace_root.join("libcanvas").join("src").display()
    );
    println!(
        "cargo:rerun-if-changed={}",
        userspace_root
            .join("libcanvas")
            .join("libcanvas.ver")
            .display()
    );
    println!(
        "cargo:rerun-if-changed={}",
        userspace_root
            .join("libcanvas")
            .join("Cargo.toml")
            .display()
    );
    println!(
        "cargo:rerun-if-changed={}",
        userspace_root
            .join("x86_64-huesos-userspace-dyn.json")
            .display()
    );
    println!(
        "cargo:rerun-if-changed={}",
        userspace_root.join("uacpi-runtime").join("src").display()
    );
    println!(
        "cargo:rerun-if-changed={}",
        userspace_root
            .join("uacpi-runtime")
            .join("build.rs")
            .display()
    );
    println!(
        "cargo:rerun-if-changed={}",
        userspace_root
            .join("uacpi-runtime")
            .join("Cargo.toml")
            .display()
    );
    println!(
        "cargo:rerun-if-changed={}",
        userspace_root.join("user_linker.ld").display()
    );
    println!("cargo:rerun-if-changed=../../third_party/freedoom/freedoom1.wad");
}

fn userspace_target_dir(program_dir: &Path, variant: &[&str]) -> PathBuf {
    let Some(configured) = env::var_os("CARGO_TARGET_DIR").filter(|value| !value.is_empty()) else {
        let base = program_dir.join("target");
        if variant.is_empty() {
            return base;
        }
        // Fork the target directory per feature selection. Cargo does not
        // re-link the final artifact when switching back to a previously
        // built feature set, so reusing one directory silently embeds a
        // stale smoke binary in the image.
        use std::hash::{Hash, Hasher};
        let mut hasher = std::collections::hash_map::DefaultHasher::new();
        variant.join("\u{1f}").hash(&mut hasher);
        return base.with_file_name(format!("target-smoke-{:016x}", hasher.finish()));
    };
    let configured = PathBuf::from(configured);
    if configured.is_absolute() {
        configured
    } else {
        // Nested Cargo resolves a relative target directory against its
        // working directory, which is the standalone program's directory.
        program_dir.join(configured)
    }
}

fn build_userspace_program(
    userspace_root: &Path,
    dir_name: &str,
    bin_name: &str,
    profile: &str,
    extra_env: &[(&str, &OsStr)],
    extra_args: &[&str],
) -> PathBuf {
    build_userspace_program_for_target(
        userspace_root,
        dir_name,
        bin_name,
        "x86_64-huesos-userspace",
        profile,
        extra_env,
        extra_args,
    )
}

fn build_userspace_dynamic_program(
    userspace_root: &Path,
    dir_name: &str,
    bin_name: &str,
    profile: &str,
    extra_env: &[(&str, &OsStr)],
    extra_args: &[&str],
) -> PathBuf {
    build_userspace_program_for_target(
        userspace_root,
        dir_name,
        bin_name,
        "x86_64-huesos-userspace-dyn",
        profile,
        extra_env,
        extra_args,
    )
}

fn cargo_userspace_command(dir: &Path) -> Command {
    let mut command = Command::new(env::var("CARGO").unwrap_or_else(|_| "cargo".into()));
    command
        .current_dir(dir)
        .env_remove("RUSTFLAGS")
        .env_remove("CARGO_ENCODED_RUSTFLAGS")
        .env_remove("RUSTC_WORKSPACE_WRAPPER")
        .env_remove("RUSTC_WRAPPER")
        .env_remove("CLIPPY_ARGS");
    command
}

/// Run a command, capture stdout, exit(1) on any failure.
fn run_capture(program: &str, args: &[&str]) -> String {
    match Command::new(program).args(args).output() {
        Ok(out) if out.status.success() => String::from_utf8_lossy(&out.stdout).into_owned(),
        Ok(out) => {
            eprintln!(
                "command {program} {args:?} failed with {}\n{}",
                out.status,
                String::from_utf8_lossy(&out.stderr)
            );
            std::process::exit(1);
        }
        Err(e) => {
            eprintln!("failed to run {program}: {e}");
            std::process::exit(1);
        }
    }
}

fn checked(cmd: &mut Command, what: &str) {
    match cmd.status() {
        Ok(s) if s.success() => {}
        Ok(s) => {
            eprintln!("{what} failed: {s}");
            std::process::exit(1);
        }
        Err(e) => {
            eprintln!("failed to run {what}: {e}");
            std::process::exit(1);
        }
    }
}

fn find_named_file(root: &Path, name: &str) -> Option<PathBuf> {
    let mut stack = vec![root.to_path_buf()];
    while let Some(dir) = stack.pop() {
        let Ok(entries) = fs::read_dir(&dir) else {
            continue;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            if path.is_file() && path.file_name().is_some_and(|n| n == name) {
                return Some(path);
            }
            if path.is_dir() {
                stack.push(path);
            }
        }
    }
    None
}

/// Build a clean-room test fixture (`tools/test-drivers/<fixture_name>`)
/// into a Phase-4 importer bundle under `<OUT_DIR>` and return its
/// directory. Pipeline (verified in the PE spike):
///   1. print the stock `x86_64-pc-windows-msvc` target spec (verbatim);
///   2. `cargo build -Z build-std` the fixture crate to a COFF rlib;
///   3. `rust-lld /lib` builds import libraries from `defs/*.def`;
///   4. `rust-lld /dll /subsystem:native /entry:DriverEntry` links the
///      rlib at the host day-1 base (`DRIVER_BASE` = 0x4000000000);
///   5. `tools/win-drv-import.py` bundles `.sys` + INF (SHA-pinned
///      manifest) for BOOTFS staging.
///
/// Runs only under `HUESOS_WIN64_SMOKE=1`; `HUESOS_WIN64_WIFI_SMOKE=1`
/// selects the KMDF-shaped Wi-Fi fixture instead of the ethernet one.
/// Any tool failure aborts the build loudly rather than silently
/// skipping the bundle.
fn build_win64_test_bundle(
    repo_root: &Path,
    fixture_name: &str,
    sys_file: &str,
    rlib_file: &str,
    defs: &[&str],
    target_subdir: &str,
    bundle_subdir: &str,
) -> PathBuf {
    let out_dir = PathBuf::from(env::var("OUT_DIR").unwrap_or_default());
    let fixture = repo_root.join("tools/test-drivers").join(fixture_name);
    let inf_file = format!("{fixture_name}.inf");
    for rel in ["src/lib.rs", "Cargo.toml"] {
        println!("cargo:rerun-if-changed={}", fixture.join(rel).display());
    }
    println!(
        "cargo:rerun-if-changed={}",
        fixture.join(&inf_file).display()
    );
    for name in defs {
        println!(
            "cargo:rerun-if-changed={}",
            fixture.join("defs").join(format!("{name}.def")).display()
        );
    }
    println!(
        "cargo:rerun-if-changed={}",
        repo_root.join("tools/win-drv-import.py").display()
    );

    // (1) Stock spec, verbatim — only the link step differs from a real
    // .sys build.
    let spec = run_capture(
        "rustc",
        &[
            "-Z",
            "unstable-options",
            "--print",
            "target-spec-json",
            "--target",
            "x86_64-pc-windows-msvc",
        ],
    );
    let spec_path = out_dir.join("x86_64-win64-sys.json");
    if let Err(e) = fs::write(&spec_path, spec) {
        eprintln!(
            "failed to write windows target spec {}: {e}",
            spec_path.display()
        );
        std::process::exit(1);
    }
    // rust-lld location from the host sysroot.
    let version = run_capture("rustc", &["-vV"]);
    let host = version
        .lines()
        .find_map(|l| l.strip_prefix("host: "))
        .unwrap_or("x86_64-unknown-linux-gnu");
    let sysroot = run_capture("rustc", &["--print", "sysroot"]);
    let lld = Path::new(sysroot.trim())
        .join("lib/rustlib")
        .join(host)
        .join("bin/rust-lld");
    if !lld.exists() {
        eprintln!(
            "rust-lld not found at {} (need a rustc with llvm-tools)",
            lld.display()
        );
        std::process::exit(1);
    }

    // (2) COFF rlib via build-std.
    let target_dir = out_dir.join(target_subdir);
    let mut cargo = cargo_userspace_command(&fixture);
    cargo
        .args(["build", "--release", "--offline", "--target"])
        .arg(&spec_path)
        .arg("--target-dir")
        .arg(&target_dir)
        .args([
            "-Z",
            "build-std=core,compiler_builtins,alloc",
            "-Z",
            "build-std-features=compiler-builtins-mem",
        ]);
    checked(&mut cargo, "cargo build test fixture");
    let rlib = match find_named_file(&target_dir, rlib_file) {
        Some(p) => p,
        None => {
            eprintln!(
                "test fixture rlib {rlib_file} not found under {}",
                target_dir.display()
            );
            std::process::exit(1);
        }
    };

    // (3) Import libraries from the def files.
    let mut libs: Vec<PathBuf> = Vec::new();
    for def in defs {
        let lib = out_dir.join(format!("{def}.lib"));
        let def_path = fixture.join("defs").join(format!("{def}.def"));
        let mut cmd = Command::new(&lld);
        cmd.args(["-flavor", "link", "/lib", "/machine:x64"])
            .arg(format!("/def:{}", def_path.display()))
            .arg(format!("/out:{}", lib.display()));
        checked(&mut cmd, "rust-lld import lib");
        libs.push(lib);
    }

    // (4) Link the .sys at the host day-1 driver base.
    let sys = out_dir.join(sys_file);
    let mut cmd = Command::new(&lld);
    cmd.args([
        "-flavor",
        "link",
        "/dll",
        "/machine:x64",
        "/subsystem:native",
        "/entry:DriverEntry",
        "/base:0x4000000000",
        "/nodefaultlib",
    ])
    .arg(&rlib);
    for lib in &libs {
        cmd.arg(lib);
    }
    cmd.arg(format!("/out:{}", sys.display()));
    checked(&mut cmd, "rust-lld link fixture .sys");

    // (5) Importer bundle (manifest SHA pinned here, re-verified by
    // driver-manager at boot).
    let bundle = out_dir.join(bundle_subdir);
    let mut cmd = Command::new("python3");
    cmd.arg(repo_root.join("tools/win-drv-import.py"))
        .arg(&sys)
        .arg(fixture.join(&inf_file))
        .arg("--out")
        .arg(&bundle)
        .arg("--force");
    checked(&mut cmd, "win-drv-import.py");
    bundle
}

fn build_userspace_dynamic_bins(userspace_root: &Path, dir_name: &str, profile: &str) -> PathBuf {
    let program_dir = userspace_root.join(dir_name);
    let target_dir = userspace_target_dir(&program_dir, &[]);
    let mut command = cargo_userspace_command(&program_dir);
    command
        .args(["build", "--release", "--bins", "--target-dir"])
        .arg(&target_dir);
    let status = match command.status() {
        Ok(s) => s,
        Err(error) => {
            eprintln!("failed to invoke cargo for {dir_name} userspace bins: {error}");
            std::process::exit(1);
        }
    };
    if !status.success() {
        eprintln!("building {dir_name} userspace binaries failed");
        std::process::exit(1);
    }
    target_dir.join("x86_64-huesos-userspace-dyn").join(profile)
}

fn build_userspace_program_for_target(
    userspace_root: &Path,
    dir_name: &str,
    bin_name: &str,
    target_dir_name: &str,
    profile: &str,
    extra_env: &[(&str, &OsStr)],
    extra_args: &[&str],
) -> PathBuf {
    let program_dir = userspace_root.join(dir_name);
    let target_dir = userspace_target_dir(&program_dir, extra_args);
    let mut command = cargo_userspace_command(&program_dir);
    command.args(["build", "--release"]);
    command.args(extra_args);
    for &(key, value) in extra_env {
        command.env(key, value);
    }
    // Keep Cargo's output directory in lockstep with `bin_path` below,
    // including the per-feature fork used by the smoke builds.
    command.arg("--target-dir").arg(&target_dir);

    let status = command
        .status()
        .unwrap_or_else(|_| panic!("failed to invoke cargo for {bin_name} userspace build"));
    if !status.success() {
        panic!("building {bin_name} userspace binary failed");
    }

    let bin_path = target_dir
        .join(target_dir_name)
        .join(profile)
        .join(bin_name);

    assert!(
        bin_path.exists(),
        "expected userspace binary at {}",
        bin_path.display()
    );
    strip_userspace_binary(&bin_path);
    bin_path
}

/// Best-effort `strip` of a freshly built userspace ELF. The kernel
/// loader only needs PT_LOAD segments, but every embedded or BOOTFS
/// binary otherwise carries its full symtab into the boot image —
/// enough dead weight to squeeze spawn headroom in 512M debug boots
/// (concurrent spawns failing with "out of memory"). Hosts without
/// `strip` (Windows runners) silently keep the unstripped binary;
/// the loader handles both.
fn strip_userspace_binary(path: &Path) {
    // Prefer rustc's bundled `llvm-strip` so Windows hosts also strip ELFs
    // cleanly; fall back to `strip` on PATH if unavailable.
    let rustc = env::var_os("RUSTC").unwrap_or_else(|| OsStr::new("rustc").to_os_string());
    if let Ok(output) = Command::new(&rustc)
        .args(["--print", "target-libdir"])
        .output()
    {
        if output.status.success() {
            let libdir = String::from_utf8_lossy(&output.stdout).trim().to_string();
            let bin_dir = Path::new(&libdir).parent().map(|p| p.join("bin"));
            if let Some(dir) = bin_dir {
                for name in ["llvm-strip", "llvm-strip.exe"] {
                    let cand = dir.join(name);
                    if cand.exists() {
                        if let Ok(st) = Command::new(&cand).arg(path).status() {
                            if st.success() {
                                return;
                            }
                        }
                    }
                }
            }
        }
    }
    let _ = std::process::Command::new("strip").arg(path).status();
}

fn build_ld_huesos(userspace_root: &Path, profile: &str) -> PathBuf {
    let program_dir = userspace_root.join("ld-huesos");
    let target_dir = userspace_target_dir(&program_dir, &[]);
    let mut command = cargo_userspace_command(&program_dir);
    command
        .args(["build", "--release"])
        .arg("--target-dir")
        .arg(&target_dir);

    let status = command
        .status()
        .expect("failed to invoke cargo for ld-huesos dynamic linker build");
    if !status.success() {
        panic!("building ld-huesos failed");
    }

    let bin_path = target_dir
        .join("x86_64-huesos-userspace-dyn")
        .join(profile)
        .join("ld-huesos");
    assert!(
        bin_path.exists(),
        "expected ld-huesos binary at {}",
        bin_path.display()
    );
    strip_userspace_binary(&bin_path);
    bin_path
}

/// Stamp `OptionalHeader64.Subsystem = IMAGE_SUBSYSTEM_HUESOS (17)` on a
/// Backend 2 native HuesOS PE32+ executable produced with `lld-link`'s
/// shared `/SUBSYSTEM:CONSOLE` workspace flag, and clear its optional checksum.
fn stamp_huesos_native_pe_subsystem(mut bytes: Vec<u8>) -> Vec<u8> {
    const IMAGE_SUBSYSTEM_HUESOS: u16 = 17;
    if bytes.len() < 0x40 || &bytes[0..2] != b"MZ" {
        eprintln!("native-pe-smoke.exe is not a valid PE32+ image (missing MZ header)");
        std::process::exit(1);
    }
    let lfanew = u32::from_le_bytes([bytes[0x3C], bytes[0x3D], bytes[0x3E], bytes[0x3F]]) as usize;
    let opt = lfanew.saturating_add(24);
    if bytes.len() < opt.saturating_add(72) || &bytes[lfanew..lfanew + 4] != b"PE\0\0" {
        eprintln!("native-pe-smoke.exe has truncated or invalid PE header");
        std::process::exit(1);
    }
    bytes[opt + 64..opt + 68].fill(0);
    bytes[opt + 68..opt + 70].copy_from_slice(&IMAGE_SUBSYSTEM_HUESOS.to_le_bytes());
    bytes
}

fn build_win64_runtime(userspace_root: &Path, _profile: &str, boot_selftest: bool) -> PathBuf {
    let program_dir = userspace_root.join("win64-runtime");
    let target_dir = userspace_target_dir(&program_dir, &[]);
    let mut command = cargo_userspace_command(&program_dir);
    command.args(["build", "--release"]);
    if boot_selftest {
        command.arg("--workspace");
    } else {
        command.args([
            "-p",
            "ntdll",
            "-p",
            "kernel32",
            "-p",
            "ucrtbase",
            "-p",
            "msvcrt",
            "-p",
            "ws2_32",
            "-p",
            "bcrypt",
            "-p",
            "bcryptprimitives",
            "-p",
            "advapi32",
        ]);
    }
    command.arg("--target-dir").arg(&target_dir);
    let status = match command.status() {
        Ok(s) => s,
        Err(error) => {
            eprintln!("failed to invoke cargo for win64-runtime PE32+ build: {error}");
            std::process::exit(1);
        }
    };
    if !status.success() {
        eprintln!("building win64-runtime PE32+ workspace failed");
        std::process::exit(1);
    }
    target_dir.join("x86_64-huesos-pe64").join("release")
}

fn build_libcanvas_so(userspace_root: &Path, profile: &str) -> PathBuf {
    let lib_dir = userspace_root.join("libcanvas");
    let target_dir = match env::var_os("CARGO_TARGET_DIR").filter(|value| !value.is_empty()) {
        Some(configured) => {
            let p = PathBuf::from(configured);
            if p.is_absolute() {
                p
            } else {
                lib_dir.join(p)
            }
        }
        None => lib_dir.join("target-cdylib"),
    };
    let ver_script = lib_dir.join("libcanvas.ver");
    let mut command = cargo_userspace_command(&lib_dir);
    command
        .args([
            "rustc",
            "--release",
            "--lib",
            "--crate-type",
            "staticlib",
            "--no-default-features",
            "--features",
            "c-abi",
            "--target",
            "../x86_64-huesos-userspace-dyn.json",
            "-Z",
            "build-std=core,compiler_builtins,alloc",
            "-Z",
            "build-std-features=compiler-builtins-mem",
            "-Z",
            "json-target-spec",
        ])
        .arg("--target-dir")
        .arg(&target_dir);

    let status = match command.status() {
        Ok(s) => s,
        Err(err) => {
            eprintln!("failed to invoke cargo for libcanvas staticlib build: {err}");
            std::process::exit(1);
        }
    };
    if !status.success() {
        eprintln!("building libcanvas staticlib failed");
        std::process::exit(1);
    }

    let out_dir = target_dir.join("x86_64-huesos-userspace-dyn").join(profile);
    let archive_path = out_dir.join("liblibcanvas.a");
    assert!(
        archive_path.exists(),
        "expected libcanvas staticlib at {}",
        archive_path.display()
    );
    let so_path = out_dir.join("libcanvas.so");
    run_checked_cmd(
        lld_gnu_command()
            .args([
                "-shared",
                "--gc-sections",
                "--eh-frame-hdr",
                "-z",
                "now",
                "-z",
                "relro",
                "-soname=libcanvas.so",
            ])
            .arg(format!("--version-script={}", ver_script.display()))
            .arg("--whole-archive")
            .arg(&archive_path)
            .arg("--no-whole-archive")
            .arg("-o")
            .arg(&so_path),
        "linking libcanvas.so with rust-lld",
    );

    strip_userspace_binary(&so_path);

    // Stage a `libcanvas.so` copy at the `-L` directory referenced by
    // dynamic applications' `.cargo/config.toml` (`#[link(name = "canvas")]`).
    let link_dir = lib_dir
        .join("target-cdylib")
        .join("x86_64-huesos-userspace-dyn")
        .join(profile);
    if let Err(error) = fs::create_dir_all(&link_dir) {
        eprintln!(
            "failed to create libcanvas link directory {}: {error}",
            link_dir.display()
        );
        std::process::exit(1);
    }
    let staged_so = link_dir.join("libcanvas.so");
    if staged_so != so_path {
        if let Err(error) = fs::copy(&so_path, &staged_so) {
            eprintln!(
                "failed to stage {} -> {}: {error}",
                so_path.display(),
                staged_so.display()
            );
            std::process::exit(1);
        }
    }
    staged_so
}

fn lld_gnu_command() -> Command {
    let rustc = env::var_os("RUSTC").unwrap_or_else(|| OsStr::new("rustc").to_os_string());
    if let Ok(output) = Command::new(rustc)
        .args(["--print", "target-libdir"])
        .output()
    {
        if output.status.success() {
            let libdir = String::from_utf8_lossy(&output.stdout);
            if let Some(target_dir) = Path::new(libdir.trim()).parent() {
                // Windows ships the same tools with an `.exe` suffix.
                let exe_suffix = if cfg!(target_os = "windows") {
                    ".exe"
                } else {
                    ""
                };
                let rust_lld = target_dir.join("bin").join(format!("rust-lld{exe_suffix}"));
                if rust_lld.is_file() {
                    let mut cmd = Command::new(rust_lld);
                    cmd.args(["-flavor", "gnu"]);
                    return cmd;
                }
                let gcc_ld = target_dir
                    .join("bin")
                    .join("gcc-ld")
                    .join(format!("ld.lld{exe_suffix}"));
                if gcc_ld.is_file() {
                    return Command::new(gcc_ld);
                }
            }
        }
    }
    let fallback = if cfg!(target_os = "windows") {
        "ld.lld.exe"
    } else {
        "ld.lld"
    };
    Command::new(fallback)
}

fn run_checked_cmd(cmd: &mut Command, label: &str) {
    match cmd.status() {
        Ok(status) if status.success() => {}
        Ok(status) => {
            eprintln!("{label} failed with status {status}");
            std::process::exit(1);
        }
        Err(err) => {
            eprintln!("failed to invoke {label}: {err}");
            std::process::exit(1);
        }
    }
}

fn build_c_shared_lib(
    userspace_root: &Path,
    dir_name: &str,
    src_file: &str,
    so_name: &str,
    libcanvas_so: &Path,
) -> PathBuf {
    let out_dir = PathBuf::from(env::var("OUT_DIR").unwrap_or_default()).join(dir_name);
    if let Err(error) = fs::create_dir_all(&out_dir) {
        eprintln!("failed to create {}: {error}", out_dir.display());
        std::process::exit(1);
    }
    let obj_path = out_dir.join("lib.o");
    let so_path = out_dir.join(so_name);
    let include_dir = userspace_root.join("libcanvas").join("include");
    let src_path = userspace_root.join(dir_name).join(src_file);
    run_checked_cmd(
        Command::new("gcc")
            .args([
                "-ffreestanding",
                "-fno-stack-protector",
                "-mno-red-zone",
                "-fPIC",
                "-O2",
                "-Wall",
                "-Wextra",
                "-Werror",
            ])
            .arg("-I")
            .arg(&include_dir)
            .arg("-c")
            .arg(&src_path)
            .arg("-o")
            .arg(&obj_path),
        "compiling C shared library",
    );
    let lib_dir = libcanvas_so.parent().unwrap_or_else(|| Path::new("."));
    run_checked_cmd(
        lld_gnu_command()
            .args([
                "-shared",
                "--gc-sections",
                "--eh-frame-hdr",
                "-z",
                "now",
                "-z",
                "relro",
            ])
            .arg(format!("-soname={so_name}"))
            .arg(&obj_path)
            .arg("-L")
            .arg(lib_dir)
            .arg("-lcanvas")
            .arg("-o")
            .arg(&so_path),
        "linking C shared library",
    );
    so_path
}

fn build_c_dynamic_program(
    userspace_root: &Path,
    dir_name: &str,
    src_file: &str,
    bin_name: &str,
    libcanvas_so: &Path,
) -> PathBuf {
    let out_dir = PathBuf::from(env::var("OUT_DIR").unwrap_or_default()).join(dir_name);
    if let Err(error) = fs::create_dir_all(&out_dir) {
        eprintln!("failed to create {}: {error}", out_dir.display());
        std::process::exit(1);
    }
    let obj_path = out_dir.join("main.o");
    let bin_path = out_dir.join(bin_name);
    let include_dir = userspace_root.join("libcanvas").join("include");
    let src_path = userspace_root.join(dir_name).join(src_file);
    run_checked_cmd(
        Command::new("gcc")
            .args([
                "-ffreestanding",
                "-fno-stack-protector",
                "-mno-red-zone",
                "-fPIE",
                "-O2",
                "-Wall",
                "-Wextra",
                "-Werror",
            ])
            .arg("-I")
            .arg(&include_dir)
            .arg("-c")
            .arg(&src_path)
            .arg("-o")
            .arg(&obj_path),
        "compiling C dynamic binary",
    );
    let lib_dir = libcanvas_so.parent().unwrap_or_else(|| Path::new("."));
    run_checked_cmd(
        lld_gnu_command()
            .args([
                "-pie",
                "--gc-sections",
                "--eh-frame-hdr",
                "-z",
                "now",
                "-z",
                "relro",
                "--dynamic-linker=/lib/ld-huesos.so",
                "-e",
                "_start",
            ])
            .arg(&obj_path)
            .arg("-L")
            .arg(lib_dir)
            .arg("-lcanvas")
            .arg("-o")
            .arg(&bin_path),
        "linking C dynamic binary",
    );
    bin_path
}

struct BootFsFile {
    path: &'static str,
    data: Vec<u8>,
}

struct BootfsInputs<'a> {
    input_driver_host: &'a Path,
    nvme_driver_host: &'a Path,
    xhci_driver_host: &'a Path,
    snd_driver_host: &'a Path,
    eth_driver_host: &'a Path,
    gpu_driver_host: &'a Path,
    driver_host_win64: Option<&'a Path>,
    win64_test_bundle: Option<&'a Path>,
    /// Which fixture the staged bundle is (staging paths differ).
    win64_wifi_smoke: bool,
    /// Whether the DXGK display-only fixture is staged (staging paths).
    win64_dxgk_smoke: bool,
    hxfs_service: &'a Path,
    net_service: &'a Path,
    wlan_service: &'a Path,
    btl_service: &'a Path,
    audio_service: &'a Path,
    huekrnl_service: &'a Path,
    acpi_manager: &'a Path,
    pci_manager: &'a Path,
    shutdown_broker: &'a Path,
    terminal: &'a Path,
    doom: &'a Path,
    fdisk: &'a Path,
    install: &'a Path,
    hsh_bin: &'a Path,
    coreutils_dir: &'a Path,
    ld_huesos: &'a Path,
    ld_pe: &'a Path,
    libcanvas_so: &'a Path,
    win64_dir: &'a Path,
    pci_hotplug_test: Option<&'a Path>,
    smoke_plugin_so: Option<&'a Path>,
    boot_selftest: bool,
}

fn build_bootfs_image(manifest_dir: &Path, inputs: BootfsInputs<'_>) -> PathBuf {
    let out_dir = PathBuf::from(env::var("OUT_DIR").unwrap());
    let bootfs_path = out_dir.join("huesos.bootfs");
    let mut files = vec![
        BootFsFile {
            path: "/welcome.txt",
            data: b"Welcome to HuesOS BOOTFS\nTry: ls /, ls /manifests, cat /welcome.txt\n"
                .to_vec(),
        },
        BootFsFile {
            // HIVE boot configuration (hives/init.hrl -> init.hcr).
            // init's only shipped boot configuration (hard cutover);
            // see huesos-bootux::hive_config. Regenerate with
            // `python3 tools/hive/make_hives.py` or `hivectl compile`.
            path: "/etc/init.hcr",
            data: read_build_input(&manifest_dir.join("../../hives/init.hcr"), "init.hcr"),
        },
        BootFsFile {
            // HIVE service registry (hives/services/services.hrl).
            path: "/etc/hives/services.hcr",
            data: read_build_input(
                &manifest_dir.join("../../hives/services/services.hcr"),
                "services.hcr",
            ),
        },
        BootFsFile {
            // HIVE driver manifests (hives/drivers/drivers.hrl) -
            // the only manifest source (hard cutover).
            path: "/manifests/drivers.hcr",
            data: read_build_input(
                &manifest_dir.join("../../hives/drivers/drivers.hcr"),
                "drivers.hcr",
            ),
        },
        BootFsFile {
            // Win64 registry redirection hive (hives/win64/win64.hrl);
            // also embedded into advapi32 at PE-runtime build time.
            path: "/etc/hives/win64.hcr",
            data: read_build_input(
                &manifest_dir.join("../../hives/win64/win64.hcr"),
                "win64.hcr",
            ),
        },
        BootFsFile {
            path: "/storage/boot-drivers.manifest",
            data: build_boot_driver_manifest(),
        },
        BootFsFile {
            path: "/drivers/input-host.elf",
            data: fs::read(inputs.input_driver_host).expect("failed to read input DriverHost ELF"),
        },
        BootFsFile {
            path: "/drivers/driver-host-nvme.elf",
            data: read_build_input(inputs.nvme_driver_host, "NVMe DriverHost ELF"),
        },
        BootFsFile {
            path: "/drivers/driver-host-xhci.elf",
            data: read_build_input(inputs.xhci_driver_host, "xHCI DriverHost ELF"),
        },
        BootFsFile {
            path: "/drivers/driver-host-snd.elf",
            data: read_build_input(inputs.snd_driver_host, "VirtIO-Sound DriverHost ELF"),
        },
        BootFsFile {
            path: "/drivers/driver-host-eth.elf",
            data: read_build_input(inputs.eth_driver_host, "PCIe GbE DriverHost ELF"),
        },
        BootFsFile {
            // Phase 6b: native VirtIO-GPU DriverHost (KMD).
            path: "/drivers/driver-host-gpu.elf",
            data: read_build_input(inputs.gpu_driver_host, "VirtIO-GPU DriverHost ELF"),
        },
        BootFsFile {
            path: "/services/hxfs.elf",
            data: read_build_input(inputs.hxfs_service, "Hxfs service ELF"),
        },
        BootFsFile {
            path: "/services/net.elf",
            data: read_build_input(inputs.net_service, "net-service ELF"),
        },
        BootFsFile {
            path: "/services/wlan.elf",
            data: read_build_input(inputs.wlan_service, "wlan-service ELF"),
        },
        BootFsFile {
            path: "/services/btl.elf",
            data: read_build_input(inputs.btl_service, "btl-service ELF"),
        },
        BootFsFile {
            path: "/services/audio.elf",
            data: read_build_input(inputs.audio_service, "audio-service ELF"),
        },
        BootFsFile {
            // Phase 6b: HDDM / HueKrnl graphics-kernel service.
            path: "/services/huekrnl.elf",
            data: read_build_input(inputs.huekrnl_service, "huekrnl service ELF"),
        },
        BootFsFile {
            path: "/services/acpi-manager.elf",
            data: read_build_input(inputs.acpi_manager, "ACPI manager ELF"),
        },
        BootFsFile {
            path: "/services/pci-manager.elf",
            data: read_build_input(inputs.pci_manager, "PCI manager ELF"),
        },
        BootFsFile {
            path: "/services/shutdown-broker.elf",
            data: read_build_input(inputs.shutdown_broker, "shutdown-broker ELF"),
        },
        BootFsFile {
            path: "/bin/terminal.elf",
            data: fs::read(inputs.terminal).expect("failed to read terminal ELF"),
        },
        BootFsFile {
            path: "/bin/doom.elf",
            data: read_build_input(inputs.doom, "Doom ELF"),
        },
        BootFsFile {
            path: "/bin/fdisk.elf",
            data: read_build_input(inputs.fdisk, "fdisk ELF"),
        },
        BootFsFile {
            path: "/bin/install.elf",
            data: read_build_input(inputs.install, "install ELF"),
        },
        BootFsFile {
            path: "/bin/hsh.elf",
            data: read_build_input(inputs.hsh_bin, "hsh ELF"),
        },
        BootFsFile {
            path: "/bin/ls.elf",
            data: read_build_input(&inputs.coreutils_dir.join("ls"), "ls ELF"),
        },
        BootFsFile {
            path: "/bin/cat.elf",
            data: read_build_input(&inputs.coreutils_dir.join("cat"), "cat ELF"),
        },
        BootFsFile {
            path: "/bin/stat.elf",
            data: read_build_input(&inputs.coreutils_dir.join("stat"), "stat ELF"),
        },
        BootFsFile {
            path: "/bin/touch.elf",
            data: read_build_input(&inputs.coreutils_dir.join("touch"), "touch ELF"),
        },
        BootFsFile {
            path: "/bin/mkdir.elf",
            data: read_build_input(&inputs.coreutils_dir.join("mkdir"), "mkdir ELF"),
        },
        BootFsFile {
            path: "/bin/rm.elf",
            data: read_build_input(&inputs.coreutils_dir.join("rm"), "rm ELF"),
        },
        BootFsFile {
            path: "/bin/mv.elf",
            data: read_build_input(&inputs.coreutils_dir.join("mv"), "mv ELF"),
        },
        BootFsFile {
            path: "/bin/write.elf",
            data: read_build_input(&inputs.coreutils_dir.join("write"), "write ELF"),
        },
        BootFsFile {
            path: "/bin/hxfs.elf",
            data: read_build_input(&inputs.coreutils_dir.join("hxfs"), "hxfs ELF"),
        },
        BootFsFile {
            path: "/bin/pci.elf",
            data: read_build_input(&inputs.coreutils_dir.join("pci"), "pci ELF"),
        },
        BootFsFile {
            // `dmesg` reads the kernel text log ring. Without it, a machine
            // with no UART has no way to show its own boot log after the fact.
            path: "/bin/dmesg.elf",
            data: read_build_input(&inputs.coreutils_dir.join("dmesg"), "dmesg ELF"),
        },
        BootFsFile {
            path: "/bin/lsusb.elf",
            data: read_build_input(&inputs.coreutils_dir.join("lsusb"), "lsusb ELF"),
        },
        BootFsFile {
            path: "/bin/acpi.elf",
            data: read_build_input(&inputs.coreutils_dir.join("acpi"), "acpi ELF"),
        },
        BootFsFile {
            path: "/bin/ecctl.elf",
            data: read_build_input(&inputs.coreutils_dir.join("ecctl"), "ecctl ELF"),
        },
        BootFsFile {
            path: "/bin/poweroff.elf",
            data: read_build_input(&inputs.coreutils_dir.join("poweroff"), "poweroff ELF"),
        },
        BootFsFile {
            path: "/bin/reboot.elf",
            data: read_build_input(&inputs.coreutils_dir.join("reboot"), "reboot ELF"),
        },
        BootFsFile {
            path: "/bin/ps.elf",
            data: read_build_input(&inputs.coreutils_dir.join("ps"), "ps ELF"),
        },
        BootFsFile {
            path: "/bin/sleep.elf",
            data: read_build_input(&inputs.coreutils_dir.join("sleep"), "sleep ELF"),
        },
        BootFsFile {
            path: "/bin/hexdump.elf",
            data: read_build_input(&inputs.coreutils_dir.join("hexdump"), "hexdump ELF"),
        },
        BootFsFile {
            path: "/bin/dd.elf",
            data: read_build_input(&inputs.coreutils_dir.join("dd"), "dd ELF"),
        },
        BootFsFile {
            path: "/bin/df.elf",
            data: read_build_input(&inputs.coreutils_dir.join("df"), "df ELF"),
        },
        BootFsFile {
            path: "/bin/du.elf",
            data: read_build_input(&inputs.coreutils_dir.join("du"), "du ELF"),
        },
        BootFsFile {
            path: "/bin/lsblk.elf",
            data: read_build_input(&inputs.coreutils_dir.join("lsblk"), "lsblk ELF"),
        },
        BootFsFile {
            path: "/bin/fsck.elf",
            data: read_build_input(&inputs.coreutils_dir.join("fsck"), "fsck ELF"),
        },
        BootFsFile {
            path: "/bin/mkfs.elf",
            data: read_build_input(&inputs.coreutils_dir.join("mkfs"), "mkfs ELF"),
        },
        BootFsFile {
            path: "/bin/grep.elf",
            data: read_build_input(&inputs.coreutils_dir.join("grep"), "grep ELF"),
        },
        BootFsFile {
            path: "/bin/find.elf",
            data: read_build_input(&inputs.coreutils_dir.join("find"), "find ELF"),
        },
        BootFsFile {
            path: "/bin/wc.elf",
            data: read_build_input(&inputs.coreutils_dir.join("wc"), "wc ELF"),
        },
        BootFsFile {
            path: "/bin/head.elf",
            data: read_build_input(&inputs.coreutils_dir.join("head"), "head ELF"),
        },
        BootFsFile {
            path: "/bin/tail.elf",
            data: read_build_input(&inputs.coreutils_dir.join("tail"), "tail ELF"),
        },
        BootFsFile {
            path: "/bin/sort.elf",
            data: read_build_input(&inputs.coreutils_dir.join("sort"), "sort ELF"),
        },
        BootFsFile {
            path: "/bin/tar.elf",
            data: read_build_input(&inputs.coreutils_dir.join("tar"), "tar ELF"),
        },
        BootFsFile {
            path: "/bin/sha256sum.elf",
            data: read_build_input(&inputs.coreutils_dir.join("sha256sum"), "sha256sum ELF"),
        },
        BootFsFile {
            path: "/bin/btop.elf",
            data: read_build_input(&inputs.coreutils_dir.join("btop"), "btop ELF"),
        },
        BootFsFile {
            path: "/bin/schedctl.elf",
            data: read_build_input(&inputs.coreutils_dir.join("schedctl"), "schedctl ELF"),
        },
        BootFsFile {
            path: "/bin/nano.elf",
            data: read_build_input(&inputs.coreutils_dir.join("nano"), "nano ELF"),
        },
        BootFsFile {
            path: "/bin/ln.elf",
            data: read_build_input(&inputs.coreutils_dir.join("ln"), "ln ELF"),
        },
        BootFsFile {
            path: "/bin/cp.elf",
            data: read_build_input(&inputs.coreutils_dir.join("cp"), "cp ELF"),
        },
        BootFsFile {
            path: "/bin/chmod.elf",
            data: read_build_input(&inputs.coreutils_dir.join("chmod"), "chmod ELF"),
        },
        BootFsFile {
            path: "/bin/readlink.elf",
            data: read_build_input(&inputs.coreutils_dir.join("readlink"), "readlink ELF"),
        },
        BootFsFile {
            path: "/bin/seq.elf",
            data: read_build_input(&inputs.coreutils_dir.join("seq"), "seq ELF"),
        },
        BootFsFile {
            path: "/bin/uniq.elf",
            data: read_build_input(&inputs.coreutils_dir.join("uniq"), "uniq ELF"),
        },
        BootFsFile {
            path: "/bin/tee.elf",
            data: read_build_input(&inputs.coreutils_dir.join("tee"), "tee ELF"),
        },
        BootFsFile {
            path: "/bin/basename.elf",
            data: read_build_input(&inputs.coreutils_dir.join("basename"), "basename ELF"),
        },
        BootFsFile {
            path: "/bin/dirname.elf",
            data: read_build_input(&inputs.coreutils_dir.join("dirname"), "dirname ELF"),
        },
        BootFsFile {
            path: "/bin/ping.elf",
            data: read_build_input(&inputs.coreutils_dir.join("ping"), "ping ELF"),
        },
        BootFsFile {
            path: "/bin/curl.elf",
            data: read_build_input(&inputs.coreutils_dir.join("curl"), "curl ELF"),
        },
        BootFsFile {
            path: "/bin/netctl.elf",
            data: read_build_input(&inputs.coreutils_dir.join("netctl"), "netctl ELF"),
        },
        BootFsFile {
            path: "/bin/wlanctl.elf",
            data: read_build_input(&inputs.coreutils_dir.join("wlanctl"), "wlanctl ELF"),
        },
        BootFsFile {
            path: "/bin/btctl.elf",
            data: read_build_input(&inputs.coreutils_dir.join("btctl"), "btctl ELF"),
        },
        BootFsFile {
            path: "/bin/audioctl.elf",
            data: read_build_input(&inputs.coreutils_dir.join("audioctl"), "audioctl ELF"),
        },
        BootFsFile {
            path: "/bin/aplay.elf",
            data: read_build_input(&inputs.coreutils_dir.join("aplay"), "aplay ELF"),
        },
        BootFsFile {
            path: "/bin/surf.elf",
            data: read_build_input(&inputs.coreutils_dir.join("surf"), "surf ELF"),
        },
        BootFsFile {
            path: "/lib/ld-huesos.so",
            data: read_build_input(inputs.ld_huesos, "ld-huesos.so"),
        },
        BootFsFile {
            path: "/lib/ld-pe.so",
            data: read_build_input(inputs.ld_pe, "ld-pe.so"),
        },
        BootFsFile {
            path: "/lib/libcanvas.so",
            data: read_build_input(inputs.libcanvas_so, "libcanvas.so"),
        },
        BootFsFile {
            path: "/lib/ntdll.dll",
            data: read_build_input(&inputs.win64_dir.join("ntdll.dll"), "ntdll.dll"),
        },
        BootFsFile {
            path: "/lib/kernel32.dll",
            data: read_build_input(&inputs.win64_dir.join("kernel32.dll"), "kernel32.dll"),
        },
        BootFsFile {
            path: "/lib/ucrtbase.dll",
            data: read_build_input(&inputs.win64_dir.join("ucrtbase.dll"), "ucrtbase.dll"),
        },
        BootFsFile {
            path: "/lib/msvcrt.dll",
            data: read_build_input(&inputs.win64_dir.join("msvcrt.dll"), "msvcrt.dll"),
        },
        BootFsFile {
            path: "/lib/ws2_32.dll",
            data: read_build_input(&inputs.win64_dir.join("ws2_32.dll"), "ws2_32.dll"),
        },
        BootFsFile {
            path: "/lib/bcrypt.dll",
            data: read_build_input(&inputs.win64_dir.join("bcrypt.dll"), "bcrypt.dll"),
        },
        BootFsFile {
            path: "/lib/bcryptprimitives.dll",
            data: read_build_input(
                &inputs.win64_dir.join("bcryptprimitives.dll"),
                "bcryptprimitives.dll",
            ),
        },
        BootFsFile {
            path: "/lib/advapi32.dll",
            data: read_build_input(&inputs.win64_dir.join("advapi32.dll"), "advapi32.dll"),
        },
        BootFsFile {
            path: "/lib/firmware/rtw88/rtw8821c_fw.bin",
            data: read_build_input(
                &manifest_dir.join("../../third_party/firmware/rtw88/rtw8821c_fw.bin"),
                "Realtek RTL8821CE firmware",
            ),
        },
        BootFsFile {
            path: "/lib/firmware/rtl_bt/rtl8821c_fw.bin",
            data: read_build_input(
                &manifest_dir.join("../../third_party/firmware/rtl_bt/rtl8821c_fw.bin"),
                "Realtek RTL8821CE Bluetooth firmware",
            ),
        },
        BootFsFile {
            path: "/lib/firmware/rtl_bt/rtl8821c_config.bin",
            data: read_build_input(
                &manifest_dir.join("../../third_party/firmware/rtl_bt/rtl8821c_config.bin"),
                "Realtek RTL8821CE Bluetooth config",
            ),
        },
        BootFsFile {
            path: "/etc/ssl/certs.pem",
            data: read_build_input(
                &manifest_dir.join("../../third_party/certs/ca-certificates.pem"),
                "WebPKI Root CA Bundle",
            ),
        },
        BootFsFile {
            path: "/data/freedoom1.wad",
            data: read_build_input(
                &manifest_dir.join("../../third_party/freedoom/freedoom1.wad"),
                "Freedoom WAD",
            ),
        },
    ];
    if inputs.boot_selftest {
        if let Some(test_binary) = inputs.pci_hotplug_test {
            files.push(BootFsFile {
                path: "/services/pci-hotplug-test.elf",
                data: read_build_input(test_binary, "pci-hotplug-test ELF"),
            });
        }
        files.push(BootFsFile {
            path: "/bin/std-smoke.elf",
            data: read_build_input(&inputs.coreutils_dir.join("std-smoke"), "std-smoke ELF"),
        });
        files.push(BootFsFile {
            path: "/bin/win-hello.exe",
            data: read_build_input(&inputs.win64_dir.join("win-hello.exe"), "win-hello.exe"),
        });
        files.push(BootFsFile {
            path: "/bin/native-pe-smoke.exe",
            data: stamp_huesos_native_pe_subsystem(read_build_input(
                &inputs.win64_dir.join("native-pe-smoke.exe"),
                "native-pe-smoke.exe",
            )),
        });
        files.push(BootFsFile {
            path: "/bin/win-threads.exe",
            data: read_build_input(&inputs.win64_dir.join("win-threads.exe"), "win-threads.exe"),
        });
        files.push(BootFsFile {
            path: "/bin/win-bench.exe",
            data: read_build_input(&inputs.win64_dir.join("win-bench.exe"), "win-bench.exe"),
        });
        files.push(BootFsFile {
            path: "/bin/win-crt-smoke.exe",
            data: read_build_input(
                &inputs.win64_dir.join("win-crt-smoke.exe"),
                "win-crt-smoke.exe",
            ),
        });
    }
    if let Some(driver_host_win64) = inputs.driver_host_win64 {
        files.push(BootFsFile {
            path: "/drivers/driver-host-win64.elf",
            data: read_build_input(driver_host_win64, "Win64 DriverHost ELF"),
        });
    }
    if let Some(bundle) = inputs.win64_test_bundle {
        // Phase-4 importer bundle for the clean-room test fixture
        // (win64-smoke only): driver-manager discovers
        // /drivers/bundles/*/manifest.json at BOOTFS install, verifies
        // the SHA-256 pin, and forwards sys + generated HIVE to the
        // win64 host. Exactly one fixture is staged per build
        // (HUESOS_WIN64_WIFI_SMOKE / HUESOS_WIN64_DXGK_SMOKE select);
        // paths are literals because BootFsFile paths are &'static str.
        let (manifest_path, inf_path, sys_path) = if inputs.win64_wifi_smoke {
            (
                "/drivers/bundles/huesostestwifi/manifest.json",
                "/drivers/bundles/huesostestwifi/huesos-test-wifi.inf",
                "/drivers/bundles/huesostestwifi/binaries/huesos-test-wifi.sys",
            )
        } else if inputs.win64_dxgk_smoke {
            (
                "/drivers/bundles/huesostestdxgk/manifest.json",
                "/drivers/bundles/huesostestdxgk/huesos-test-dxgk.inf",
                "/drivers/bundles/huesostestdxgk/binaries/huesos-test-dxgk.sys",
            )
        } else {
            (
                "/drivers/bundles/huesostestdrv/manifest.json",
                "/drivers/bundles/huesostestdrv/huesos-test-drv.inf",
                "/drivers/bundles/huesostestdrv/binaries/huesos-test-drv.sys",
            )
        };
        files.push(BootFsFile {
            path: manifest_path,
            data: read_build_input(&bundle.join("manifest.json"), "fixture manifest.json"),
        });
        // File names for the bundle input reads (derived from the
        // staged paths above; each fixture's `.inf`/`.sys` name matches).
        let inf_name = inf_path.rsplit('/').next().unwrap_or("huesos-test-drv.inf");
        let sys_name = sys_path.rsplit('/').next().unwrap_or("huesos-test-drv.sys");
        files.push(BootFsFile {
            path: inf_path,
            data: read_build_input(&bundle.join(inf_name), "fixture inf"),
        });
        files.push(BootFsFile {
            path: sys_path,
            data: read_build_input(&bundle.join("binaries").join(sys_name), "fixture sys"),
        });
    }
    if let Some(smoke_plugin_so) = inputs.smoke_plugin_so {
        files.push(BootFsFile {
            path: "/lib/libsmoke_plugin.so",
            data: read_build_input(smoke_plugin_so, "libsmoke_plugin.so"),
        });
    }
    let hash_manifest = build_bootfs_hash_manifest(&files);
    files.push(BootFsFile {
        path: "/manifests/bootfs.sha256",
        data: hash_manifest,
    });
    write_bootfs(&bootfs_path, &files);
    println!(
        "cargo:rerun-if-changed={}",
        manifest_dir.join("build.rs").display()
    );
    bootfs_path
}

fn build_bootfs_hash_manifest(files: &[BootFsFile]) -> Vec<u8> {
    use sha2::{Digest, Sha256};
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut manifest = Vec::new();
    for file in files {
        let trusted = file.path.ends_with(".elf")
            || file.path.ends_with(".so")
            || file.path.ends_with(".dll")
            || file.path.ends_with(".exe")
            || file.path.ends_with(".hcr")
            || file.path == "/lib/firmware/rtw88/rtw8821c_fw.bin"
            || file.path == "/etc/ssl/certs.pem"
            || file.path == "/storage/boot-drivers.manifest";
        if !trusted {
            continue;
        }
        let digest = Sha256::digest(&file.data);
        for byte in digest {
            manifest.push(HEX[(byte >> 4) as usize]);
            manifest.push(HEX[(byte & 0x0f) as usize]);
        }
        manifest.extend_from_slice(b"  ");
        manifest.extend_from_slice(file.path.as_bytes());
        manifest.push(b'\n');
    }
    manifest
}

fn build_boot_driver_manifest() -> Vec<u8> {
    const MAGIC: u32 = 0x4844_5242;
    const VERSION: u16 = 1;
    const PATH_BYTES: usize = 64;
    const ENTRY_BYTES: usize = PATH_BYTES * 2 + 4;

    let mut bytes = Vec::new();
    bytes.extend_from_slice(&MAGIC.to_le_bytes());
    bytes.extend_from_slice(&VERSION.to_le_bytes());
    bytes.extend_from_slice(&1u16.to_le_bytes());
    let mut entry = [0u8; ENTRY_BYTES];
    write_padded_path(&mut entry[..PATH_BYTES], b"/drivers/driver-host-nvme.elf");
    write_padded_path(
        &mut entry[PATH_BYTES..PATH_BYTES * 2],
        b"/manifests/drivers.hcr",
    );
    entry[PATH_BYTES * 2..PATH_BYTES * 2 + 4].copy_from_slice(&0u32.to_le_bytes());
    bytes.extend_from_slice(&entry);
    bytes
}

fn write_padded_path(dst: &mut [u8], path: &[u8]) {
    let len = path.len().min(dst.len().saturating_sub(1));
    dst[..len].copy_from_slice(&path[..len]);
}

fn read_build_input(path: &Path, label: &str) -> Vec<u8> {
    match fs::read(path) {
        Ok(data) => data,
        Err(error) => {
            eprintln!("failed to read {label} at {}: {error}", path.display());
            std::process::exit(1);
        }
    }
}

fn write_bootfs(path: &Path, files: &[BootFsFile]) {
    const MAGIC: &[u8; 8] = b"HBOOTFS1";
    const HEADER_SIZE: usize = 16;
    const ENTRY_SIZE: usize = 216;
    const PATH_SIZE: usize = 192;

    let mut image = Vec::new();
    image.extend_from_slice(MAGIC);
    image.extend_from_slice(&(files.len() as u32).to_le_bytes());
    image.extend_from_slice(&0u32.to_le_bytes());

    let entries_offset = HEADER_SIZE;
    let data_offset = entries_offset + files.len() * ENTRY_SIZE;
    image.resize(data_offset, 0);

    let mut cursor = data_offset as u64;
    for (idx, file) in files.iter().enumerate() {
        assert!(
            file.path.starts_with('/'),
            "BOOTFS path must be absolute: {}",
            file.path
        );
        assert!(
            file.path.len() < PATH_SIZE,
            "BOOTFS path too long: {}",
            file.path
        );
        let entry = entries_offset + idx * ENTRY_SIZE;
        image[entry..entry + file.path.len()].copy_from_slice(file.path.as_bytes());
        image[entry + PATH_SIZE..entry + PATH_SIZE + 8].copy_from_slice(&cursor.to_le_bytes());
        image[entry + PATH_SIZE + 8..entry + PATH_SIZE + 16]
            .copy_from_slice(&(file.data.len() as u64).to_le_bytes());
        image[entry + PATH_SIZE + 16..entry + PATH_SIZE + 20].copy_from_slice(&0u32.to_le_bytes());
        image[entry + PATH_SIZE + 20..entry + PATH_SIZE + 24].copy_from_slice(&0u32.to_le_bytes());
        image.extend_from_slice(&file.data);
        cursor += file.data.len() as u64;
    }

    fs::write(path, image).expect("failed to write BOOTFS image");
}

/// Decode an even-length hex string.
fn decode_hex(text: &str) -> Option<Vec<u8>> {
    let text = text.trim();
    if text.is_empty()
        || !text.len().is_multiple_of(2)
        || !text.chars().all(|c| c.is_ascii_hexdigit())
    {
        return None;
    }
    let mut bytes = Vec::with_capacity(text.len() / 2);
    let mut index = 0usize;
    while index < text.len() {
        bytes.push(u8::from_str_radix(&text[index..index + 2], 16).ok()?);
        index += 2;
    }
    Some(bytes)
}
