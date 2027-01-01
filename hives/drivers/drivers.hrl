// DriverHost manifests (HIVE source) -> /manifests/drivers.hcr.
//
// Single source of truth for DriverHost manifests (hard cutover: legacy
// `/manifests/*.hdriver` files are no longer shipped or read). Edit here
// and regenerate with `python3 tools/hive/make_hives.py` or
// `hivectl compile --timestamp 0`. Resource grants are `@caps(...)` values
// so init/driver-manager can mint kernel handles from typed capabilities
// instead of parsing free-form text lines.

hive drivers {
    hive input-host {
        key "/elf" = "/drivers/input-host.elf";
        key "/kind" = "driver-host";
        key "/provides" = "keyboard";
        key "/critical" = false;
        key "/heartbeat" = true;
        key "/irq" = 1;
        key "/ioport" = "0x60:1";
        key "/caps/ioport" = @caps(Resource:ioport:0x60:1:excl);
        key "/caps/irq" = @caps(Resource:irq:1:1:excl);
    }

    hive shutdown-broker {
        key "/elf" = "/services/shutdown-broker.elf";
        key "/kind" = "service";
        key "/critical" = true;
        key "/caps/ioport" = @caps(Resource:ioport:0x64:1:excl);
        key "/caps/power" = @caps(Resource:pwr:0x0:0x0:excl);
    }

    hive driver-host-nvme {
        key "/elf" = "/drivers/driver-host-nvme.elf";
        key "/kind" = "driver-host";
        key "/provides" = "block:nvme";
        key "/critical" = false;
        key "/heartbeat" = false;
    }

    hive xhci {
        key "/elf" = "/drivers/driver-host-xhci.elf";
        key "/kind" = "driver-host";
        key "/provides" = "usb:hid,block:usb";
        key "/critical" = false;
        key "/heartbeat" = false;
    }

    // Native VirtIO-GPU (1af4:1050) DriverHost (Phase 6b, docs/HUEKRNL.md).
    // The KMD in the HDDM triple: owns the DeviceLease, programs the GPU
    // page table (PDB) under it (ADR-002), and serves the KMD side of
    // HGFX to huekrnl.exe. Non-critical; huekrnl falls back to GOP
    // scanout if no GPU driver binds.
    hive driver-host-gpu {
        key "/elf" = "/drivers/driver-host-gpu.elf";
        key "/kind" = "driver-host";
        key "/provides" = "gpu:virtio-gpu";
        key "/critical" = false;
        key "/heartbeat" = false;
    }
}
