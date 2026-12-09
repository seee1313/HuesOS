# HuesOS hardware compatibility notes

> `shutdown` is intentionally a software halt, not physical power removal.
> HuesOS disables PS/2 interfaces and halts all CPUs without ACPI; the operator
> must switch off power after the final screen appears. See [SHUTDOWN.md](SHUTDOWN.md).

This document records real-machine smoke tests reported by developers/users.
It is not a certification matrix yet; it is a lightweight compatibility log so
we can track which firmware/GPU/CPU combinations have booted beyond QEMU.

## First boot of a machine that already has another OS

Do **not** install Limine onto the internal EFI system partition and do
**not** let HuesOS talk to the internal NVMe until the storage kill
switch has been proven on that box.

1. Build a USB ISO that disables storage: `make iso STORAGE_OFF=1`.
2. Boot from the firmware boot menu (one-shot). Do not change boot order.
3. Confirm serial/framebuffer shows `[storage] disabled by init.storage=off`
   and that the original OS still boots after you remove the stick.

> **Status of the kill switch.** The `STORAGE_OFF=1` build option and the
> `init.storage=off` boot flag both exist in the tree, and the boot path logs
> `[storage] disabled by init.storage=off` when the flag is set. That log line is
> the *only* evidence this document has ever claimed for it: the storage-disabled
> path has been exercised in QEMU, **not** on a laptop with a live internal NVMe
> next to another OS. Treat step 1 as "the reviewed procedure", not as a
> completed safety test, and prefer booting with the internal drive unplugged or
> the slot disabled in firmware for the first physical run.
>
> NVMe on bare metal was never part of the report below. The MSI Modern 15 B5M
> entry says "all tested functionality reportedly worked"; storage was not one
> of the things tested. See [NVME.md](NVME.md) for the on-target path and the
> fixes made for real hardware in `fix/baremetal-pci-nvme`.

See [OPERATIONS.md](OPERATIONS.md#disabling-storage-on-a-live-disk).

## Successful smoke tests

The entry below is a **single guest-laptop report**, not a project
machine and not a repeated soak. Treat it as one data point.

### MSI Modern 15 B5M

- **Report date**: 2026-07-07
- **Result**: HuesOS booted and all tested functionality reportedly worked
  normally, including PS/2 keyboard input.
- **Machine**: Micro-Star International Modern 15 B5M, revision 1.0
- **Mainboard**: Micro-Star MS-15HK, revision 1.0
- **Firmware**: American Megatrends UEFI `E15HKAMS.109`, dated 2023-09-22
- **CPU**: AMD Ryzen 5 5625U with Radeon Graphics, 6 cores / 12 threads
- **Graphics**: AMD/ATI Barcelo / Radeon integrated graphics
- **Memory**: 8 GiB installed, approximately 7.13 GiB available to the host OS
- **Internal storage**: Phison 256GB NVMe (`EM280256GYTCTAS-E13T2MS`)
- **Boot media used in report**: Silicon Power USB 2.0 8 GiB flash drive
- **Network device**: MediaTek MT7921K Wi-Fi 6E
- **Bluetooth device**: MediaTek USB Bluetooth
- **Reference host OS used for collecting hardware info**: EndeavourOS,
  Linux `7.1.2-arch3-1`, KDE Plasma 6.7.2

Observed HuesOS-relevant coverage from this report:

- UEFI firmware can load the Limine/HuesOS boot path.
- Limine framebuffer handoff is usable on this AMD integrated GPU laptop.
- The current boot-to-userspace path is not QEMU-only.
- No failure was reported for the init / DriverManager / terminal smoke flow.
- PS/2 keyboard input worked on real hardware, including the current keyboard
  driver / IRQ bridge path used by the terminal shell.

Unknown / not yet recorded for this machine:

- Secure Boot state.
- Exact HuesOS framebuffer mode selected by Limine.
- Whether repeated warm/cold boots were tested.

When adding another hardware result, include firmware version, CPU/GPU,
RAM, boot media, HuesOS commit/branch, and what was actually exercised.
