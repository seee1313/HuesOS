# ITE EC (AL325A) Notes — Infinix YL51A5 Embedded Controller

**Status:** research notes. No datasheet or vendor documentation exists for
this EC, so everything below comes from the tester-provided firmware dump and
platform observation. Family-level statements are marked as such and must be
confirmed by live probing before being trusted.

**Scope:** deliberately specific to the ITE embedded controller of
`seee1313`'s Infinix YL51A5 (`EM_AL325_200B_V1.0`, AMD Ryzen 5 7430U).
Generic ACPI/AML context lives in [UACPI.md](UACPI.md) and
[ACPI_RING3.md](ACPI_RING3.md); the machine profile lives in
[HARDWARE.md](HARDWARE.md); tracked work lives in [ROADMAP.md](ROADMAP.md).

## 1. Why a native EC driver

The firmware's ACPI surface is deliberately thin (tester: "птичьи права"):

- thermal zones expose temperatures (`_TMP` — visible as `acpi -t` and in
  `btop`) but export no fan device, so fan RPM and PWM duty are invisible to
  AML clients;
- the `PNP0C0A` battery methods (`_BIF`/`_BIX`/`_BST`) read an
  `OperationRegion (EmbeddedControl, ...)` window, which the Ring-3 broker
  currently degrades as unsupported — battery telemetry is missing
  (`acpi -b` is empty);
- keyboard hotkeys and panel brightness (where EC-driven) are equally out of
  ACPI reach.

A native EC driver therefore serves two layers:

1. a mediated `EmbeddedControl` OpRegion handler, so plain ACPI battery
   methods start working, and
2. a direct service surface (fan RPM/PWM, hotkeys, brightness) that ACPI
   never exported.

## 2. Firmware dump

Provided by `seee1313` (renamed to `.png` for transport; renamed back to
`.bin` for analysis). The dump is proprietary firmware and is **not**
committed to the repository — only the findings below are.

| Property | Value |
| --- | --- |
| Size | 65536 bytes (64 KiB) |
| SHA-256 | `584d7b052c7e9b1dad24c02efc6548c9de0996bcdb022e8207595ffba0bdc39e` |
| Core | Intel 8051 (`LJMP` vector table at `0x0000`, `RETI` (`0x22`) fill) |
| Signature block | `A5 A5 A5 A5 A5 A5 A5 95 85 12 5A 5A AA 7F 55 55` at `0x0040` |
| Vendor banner | `ITE EC-V14.4` at `0x0050` |
| Project ID | `INTEL AL325A` at `0x7F80` |
| Build timestamp | `2024/05/27 17:35:30` at `0x7F90` |
| Firmware version | `V09.02.516.0.14` at `0x7FA6` |

Notes:

- the identity fields are `$`-terminated ASCII inside a fixed info sector at
  the top of a `0xFF`-erased area (`0x7F80..0x7FC0`), i.e. metadata, not code;
- the project ID predates the AMD variant: the same EC codebase/chassis
  appears to serve Intel and AMD boards (`EM_AL325_*` family);
- `ITE EC-V14.4` is the ITE firmware-toolkit banner, not a part number.

### Image layout (empirical)

| Range | Content |
| --- | --- |
| `0x0000..0x0040` | 8051 reset + interrupt vectors |
| `0x0040..0x0060` | signature block + `ITE EC-V14.4` banner |
| `0x0060..0x5000` | dense 8051 code; lookup-table runs around `0x3C00..0x4600` (descending byte ramps — likely thermal→PWM / duty curves) |
| `0x5000..0x7F80` | sparse tail (mostly `0xFF`) |
| `0x7F80..0x7FC0` | identity sector (project / date / time / version) |
| `0x8000..0xF000` | second code/data region (high `RETI` density at `0xD000..0xF000`) |
| `0xF000..0x10000` | sparse tail |

Both ends are dense and the image looks complete (a classic 8051 maps a 64 KiB
flash as its full code space), but the exact ITE part is **not** identified by
the dump alone.

## 3. Chip identification (open)

64 KiB internal flash + 8051 core is consistent with the IT858x/IT822x class
used widely in laptops — **do not assume a register map from that guess**. The
exact part must be read from the chip:

- live chip-ID probe via the ITE config port (`0x2E`/`0x2F` LDN interface), or
- vendor/EC command channel once the protocol driver exists.

## 4. Host interfaces (from the platform; see HARDWARE.md)

- ACPI EC channel: data port `0x62`, status/command port `0x66` — the standard
  ACPI EC protocol through which the `EmbeddedControl` OpRegion is accessed.
- `SMI_CMD=0xB2` with `ACPI_ENABLE=0xA0` / `ACPI_DISABLE=0xA1` (FADT).
- `GPE0=0x820` (8 bytes) — the EC SCI most likely rides a GPE bit (confirm
  from the DSDT `\_GPE` scope during live probing).
- The BIOS forwards only a small EC RAM window through ACPI and no fan
  object; everything else needs the native path.

## 5. Driver plan (tracked in ROADMAP.md Part II)

1. **`driver-host-ec` (read-only first):** ACPI EC protocol state machine
   (IBF/OBF handshake on `0x62`/`0x66`), bounded EC RAM reads, identity
   probes. Wire it under the existing I/O mediation (Port grants), not raw
   kernel access.
2. **Broker `EmbeddedControl` handler:** route uACPI OpRegion accesses to the
   EC service so `_BIF`/`_BST` battery methods work (`acpi -b`).
3. **Telemetry surfaces:** battery records in HPWR, fan RPM (tach) and PWM
   duty via `acpi`/`btop` paths.
4. **Hotkeys & brightness** (EC query/SCI events), later.

### Safety rules for all EC work

- reads first; no writes to EC RAM/registers that are not fully understood;
- never write firmware/flash (no reflashing from HuesOS);
- every write target must be justified by live observation and documented
  here first;
- dump–verify–dump loops whenever a write is eventually required.

## 6. EC RAM map (to be filled by live probing)

Not derivable from the dump in any trustworthy way. The first `driver-host-ec`
probe sweep (read-only, `0x00..0xFF`, through both the ACPI region window and
direct EC RAM reads where the chip allows) will produce the raw map. Record
observed deltas on battery vs AC, charging vs discharging, and fans at
different speeds — the deltas identify battery and fan registers empirically.

## 7. Changelog

- initial notes from the 64 KiB firmware dump (`V09.02.516.0.14`, built
  `2024-05-27 17:35:30`, project `INTEL AL325A`).
