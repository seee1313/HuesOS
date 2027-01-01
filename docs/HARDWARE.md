# HuesOS hardware compatibility notes

> `shutdown`/`poweroff` perform a full ACPI S5 soft power-off (physically
> confirmed on the Infinix YL51A5, PR #322); the orderly software halt is only
> the conservative fallback when firmware S5 data or the broker path is
> unavailable — in that case the operator must switch off power after the
> final screen appears. `reboot` performs an orderly hardware reset. See
> [SHUTDOWN.md](SHUTDOWN.md).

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

The entries below are single-machine bare-metal reports contributed by
project testers, not repeated long-soak certifications.

### Infinix YL51A5 (primary active test laptop)

- **Tester**: `seee1313`
- **Role**: Primary active bare-metal test laptop (replaced MSI testing for
  day-to-day verification).
- **Machine**: Infinix `YL51A5`
- **Mainboard**: `EM_AL325_200B_V1.0`
- **Firmware**: American Megatrends LLC. UEFI
  `YL51A5_BIOS_EM_AL325_200B_V1.0_Y3Plus_V0.29.11`, dated 2024-09-18
- **CPU**: AMD Ryzen 5 7430U with Radeon Graphics (Barcelo, 6 cores / 12 threads,
  L2 3 MiB, 423–2301 MHz reported base range)
- **Graphics**: AMD/ATI Barcelo integrated GPU (`amdgpu` / `radeonsi`, panel
  `1920x1080@60Hz`); Sonix USB Camera (`3277:00bb`, `uvcvideo`)
- **Memory**: 16 GiB RAM (15.01 GiB available to Linux)
- **Battery**: `BAT0`, 50 Wh (50/50 Wh full)
- **Internal storage**: Foresee 512GB NVMe SSD (`476.94 GiB`, Linux root
  `/dev/nvme0n1p5` xfs, `/boot` `/dev/nvme0n1p1` vfat, swap `/dev/nvme0n1p2`)
- **Audio**: AMD Renoir/Cezanne HDMI/DP Audio, AMD Audio Coprocessor, AMD Ryzen
  HD Audio (`snd_hda_intel`)
- **Network device**: Realtek RTL8821CE 802.11ac PCIe Wi-Fi (`rtw88_8821ce`)
- **Bluetooth device**: Realtek USB Bluetooth Radio (Bluetooth 4.2, `btusb`,
  `0bda:c821`)
- **Reference host OS used for collecting hardware info**: CachyOS, Linux
  `7.1.3-1-cachyos`, KDE Plasma 6.7.2, `fish`, `inxi 3.3.40`
- **Observed ACPI power facts (`FACP` / `DSDT`)**:
  - `SMI_CMD=0xB2`, `ACPI_ENABLE=0xA0`, `ACPI_DISABLE=0xA1`
  - `PM1a_EVT=0x800` (`PM1_EVT_LEN=4`), `PM1a_CNT=0x804` (`PM1_CNT_LEN=2`),
    `PM2_CNT=0xB4`, `PM_TMR=0x808` (`PM_TMR_LEN=4`), `GPE0=0x820` (`GPE0_LEN=8`)
  - `FADT flags = 0x0000C5AD` (`HW_REDUCED_ACPI=0`, `LOW_POWER_S0_IDLE=0`,
    `RESET_REG_SUP=1`)
  - `_S5_` is present in `/sys/firmware/acpi/tables/DSDT` at byte offset `9852`
    as standard AML `Name (\_S5_, Package (0x04) { 0x05, 0x00, 0x00, 0x00 })`
    (`08 5f 53 35 5f 12 07 04 0a 05 00 00 00`, `SLP_TYPa=5`, `SLP_TYPb=0`),
    followed by `Method (_PTS, 1)` at offset `9864`; Linux `dmesg` also confirms
    working S3 sleep/resume (`ACPI: PM: Preparing to enter system sleep state S3`
    / `Waking up from system sleep state S3`).

Observed HuesOS-relevant bare-metal coverage from reports up through PR #322
(`7c713c1`), plus the later EC/battery work from PRs #327–#331 (implemented and
QEMU-gated; its bare-metal confirmation runs are pending):

- Boots on bare metal to `hsh`; USB mouse and network work, and BT headphones
  connect.
- Idle CPU heat dropped noticeably on bare `hsh` after PR #320.
- **NVMe partition-deletion test**: deleting a single selected partition on the
  primary Foresee 512GB NVMe succeeded without damaging the existing Linux
  installation (`/dev/nvme0n1p5`), and Linux booted normally afterwards from
  the same drive.
- **`poweroff` works**: full ACPI S5 soft power-off now powers the machine off
  on bare metal (confirmed by `seee1313`, PR #322). `SLP_TYPa/b` are recovered
  from raw DSDT/SSDT AML by the shared `huesos-amlscan` scanner and the kernel
  fallback writes `PM1a_CNT=0x804` directly; PR #322 also evaluates
  `_PTS(5)`/`_SST(0)` unconditionally so the AMI SMI/EC preparation always
  runs even when the `\_S5_` namespace lookup fails.

Open items on this machine:

- **Battery & EC (implemented, bare-metal confirmation pending):** battery
  telemetry via the native DSDT `_BIF`/`_BST` methods over the broker
  `EmbeddedControl` handler shipped in PR #329 (`acpi -b`, QEMU-gated by
  `ec_sim=1`), and PRs #330/#331 added the `0x2E`/`0x2F` chip-ID probe, the
  read-only 256-cell EC RAM sweep, and full EC RAM control on the real
  reverse-engineered register map (`ecctl id`, `ecctl dump`, `ecctl
  get`/`set`, `ecctl fan <0..200|auto|turbo>` with a 60 s fan-guard
  watchdog, `ecctl sensors`, `ecctl charge-limit`, `ecctl wake`, `ecctl
  led`, `ecctl fn-lock`, `ecctl ec-reset`, `ecctl gm-read` — GodMode is
  read-only, EC flash
  never written). The bare-metal confirmation runs on this laptop (`acpi -b`,
  `ecctl id`/`dump`/`sensors`/`fan`/`charge-limit`/`wake`/`gm-read`) are
  pending the tester's next boot — the register table itself was
  live-tested on this laptop on a Linux live image (2026-12-24) — see
  [`EC_INFINIX_YL51A5.md`](EC_INFINIX_YL51A5.md). Brightness/hotkeys are
  deferred by tester decision (2026-12-22).
- The I2C(-HID) touchpad path is implemented (ACPI discovery, leased
  DesignWare MMIO window, zero-heap report-descriptor compiler, precision mode
  and an integer 1-Euro pointer pipeline) and is queued for the tester's next
  boot; USB HID remains the fallback. The ACPI `GpioInt` interrupt line is
  parsed from `_CRS` but not yet driven, so the touchpad polls. See
  [`TOUCHPAD_I2C.md`](TOUCHPAD_I2C.md).
- Native AMD Ryzen HD Audio speaker driver remains open.

### MSI Modern 15 B5M

- **Tester**: `tarhancut`
- **Role**: Historical / secondary bare-metal test machine (primary active
  testing currently runs on `seee1313`'s `Infinix YL51A5` above).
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
