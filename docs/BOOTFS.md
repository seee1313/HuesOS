# BOOTFS

BOOTFS (`HBOOTFS1`) is HuesOS's immutable RAM-resident bootstrap archive. It is
assembled at build time (`crates/huesos-kernel/build.rs`), packaged as a module
inside the Ed25519-signed **HBI v2.2** image (`tools/hbi-gen`), validated by the
kernel at boot, and handed to `init` as a read-only VMO (`INIT_BOOTFS_HANDLE`
with `READ | DUPLICATE | TRANSFER` rights).

While mutable persistent files live on `HxFS v9` (`hxfs-service` over
`driver-host-nvme`), `BOOTFS` remains the trusted, block-device-independent
source of core supervisors, drivers, shared libraries, shell utilities, firmware
blobs, and root certificates — allowing HuesOS to boot cleanly even with
`STORAGE_OFF=1` or before an NVMe volume is formatted.

## Archive format (`HBOOTFS1`)

All fields are little-endian:

```text
BootFsHeader (16 bytes)
  magic[8]    = "HBOOTFS1"
  file_count  = u32
  reserved    = u32

BootFsEntry[file_count] (216 bytes)
  path[192]   = UTF-8 absolute path, NUL-padded
  offset      = u64, byte offset from start of image
  len         = u64, payload length in bytes
  flags       = u32
  reserved    = u32

payload bytes...
```

## Current BOOTFS namespace layout

- `/services/*` — `acpi-manager.elf`, `pci-manager.elf`, `hxfs.elf`,
  `shutdown-broker.elf`, `net.elf`, `wlan.elf`, `audio.elf`, `btl.elf`
  (plus `pci-hotplug-test.elf` in `boot-selftest` builds). The EC pieces and
  `hived` are embedded in `init` rather than shipped as separate entries:
  `driver-host-ec` and `hived` are always embedded, and `ec-sim` only in
  `HUESOS_EC_SMOKE=1` builds
- `/etc/*` — `/etc/init.hcr` (boot UX config), `/etc/hives/services.hcr`
  (service registry), `/etc/hives/win64.hcr` (Win64 registry mirror; also
  embedded in `advapi32.dll`), and `/etc/ssl/certs.pem` (Mozilla TLS 1.3 root
  CA bundle)
- `/drivers/*`, `/manifests/*` & `/storage/*` — `input-host.elf`,
  `driver-host-nvme.elf`, `driver-host-xhci.elf`, `driver-host-snd.elf`,
  `driver-host-eth.elf`, `/manifests/drivers.hcr` (compiled from
  `hives/drivers/drivers.hrl`; legacy `.hdriver` files were removed),
  `/storage/boot-drivers.manifest`, and `/manifests/bootfs.sha256` (hashes all
  userspace ELFs, shared libraries, DLLs, `.exe`, and `.hcr` files)
- `/lib/*` — `/lib/ld-huesos.so`, `/lib/libcanvas.so`, `/lib/ld-pe.so`, and
  native Win64 PE32+ system DLLs (`ntdll.dll`, `kernel32.dll`, `ucrtbase.dll`,
  `msvcrt.dll`, `ws2_32.dll`, `bcrypt.dll`, `bcryptprimitives.dll`,
  `advapi32.dll`; see [EXECUTABLE_LOADERS.md](EXECUTABLE_LOADERS.md))
- `/bin/*` — `terminal.elf`, `hsh.elf`, `fdisk.elf`, `doom.elf`,
  `install.elf`, the bundled PE32+ test apps (`win-hello.exe`,
  `win-threads.exe`, `win-bench.exe`, `win-crt-smoke.exe`), and the 54
  user-facing `coreutils` binaries (`ls`, `cat`, `grep`, `tar`, `pci`, `lsusb`,
  `acpi`, `ecctl`, `dmesg`, `btop`, `nano`, `netctl`, `wlanctl`, `ping`, `curl`,
  ..., plus
  `/bin/std-smoke.elf` in `boot-selftest`; see [SHELL_AND_STD.md](SHELL_AND_STD.md))
- `/lib/firmware/rtw88/rtw8821c_fw.bin` — Realtek `RTL8821CE` Wi-Fi firmware blob
- `/data/freedoom1.wad` — Freedoom Phase 1 asset streamed via read-only VMO slice

## Access model

- `driver-manager` exposes read-only `BOOTFS` directory/file access and library
  sub-VMOs without copying payloads into per-client heaps.
- `huesos-std::fs` and `hsh` expose `BOOTFS` seamlessly alongside `HxFS v9` (and
  allow `@caps(bootfs=none)` attenuation when spawning untrusted children).
