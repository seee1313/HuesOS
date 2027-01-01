// Userspace service registry (HIVE source) -> /etc/hives/services.hcr.
//
// One subtree per service: ELF path, criticality, IPC contract hints
// (channel quotas are enforced by the kernel/libcanvas today; the hive
// carries them as data so `hived` can answer capability queries).
// Secrets never live here: wlan profiles keep PMK-only storage in
// /etc/wlan/profiles.conf (see wlan-service); this hive holds only
// non-secret configuration.

hive services {
    hive wlan {
        key "/elf" = "/services/wlan.elf";
        key "/critical" = true;
        key "/regulatory/country" = "EU";
        key "/regulatory/domain" = "hive-default";
        key "/coex/bt-coexistence" = "auto";
        key "/caps/key-broker" = @caps(key-broker:wifi);
    }

    hive net {
        key "/elf" = "/services/net.elf";
        key "/critical" = true;
        key "/ipv4/lease" = handle(DeviceLease, "net0");
    }

    hive hived {
        key "/elf" = "/services/hived.elf";
        key "/critical" = true;
        key "/listen/tcp" = "127.0.0.1:7717";
    }

    // Init-launched services: init reads this registry at boot and
    // skips the launch of any service declared critical=false.
    // (ELFs for these are embedded into init by the kernel build;
    // the paths here are the registry labels.)
    hive key-broker {
        key "/elf" = "/services/key-broker.elf";
        key "/critical" = true;
    }

    hive driver-manager {
        key "/elf" = "/services/driver-manager.elf";
        key "/critical" = true;
    }

    hive terminal {
        key "/elf" = "/services/terminal.elf";
        key "/critical" = true;
    }

    hive shutdown-broker {
        key "/elf" = "/services/shutdown-broker.elf";
        key "/critical" = true;
    }

    // HDDM / HueKrnl graphics-kernel service (Phase 6b, docs/HUEKRNL.md).
    // Top-level display/memory/scheduling authority; spawned by init.
    // Serves the native HGFX protocol to ICDs (via huegfx.dll) and the
    // KMD (driver-host-gpu). Takes over the GOP framebuffer master from
    // the terminal at boot. Non-critical so a GPU failure does not
    // wedge the boot console (which retains the GOP fallback).
    hive huekrnl {
        key "/elf" = "/services/huekrnl.elf";
        key "/critical" = false;
        key "/provides" = "gpu:hddm";
    }
}
