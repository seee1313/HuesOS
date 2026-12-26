// DriverHost manifests (HIVE source) -> /manifests/drivers.hcr.
//
// Mirrors the .hdriver files packaged into BOOTFS by huesos-kernel's
// build.rs (single source of truth going forward: edit here, run
// `hivectl compile`, BOOTFS ships the .hcr). Resource grants are
// `@caps(...)` values so init/driver-manager can mint kernel handles
// from typed capabilities instead of parsing free-form text lines.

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
}
