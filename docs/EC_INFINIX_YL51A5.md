# Infinix YL51A5 (Ryzen 5 7430U) — Embedded Controller (EC)

> ⚠️ **This is documentation of the EC of ONE specific laptop — Infinix YL51A5,
> AMD Ryzen 5 7430U, mainboard `EM_AL325_200B_V1.0`.** It is **not**
> documentation of any Intel board. The string `INTEL AL325A` found in the
> firmware is only the vendor's internal **project codename** of the shared
> firmware codebase — it is **not** a chip model and **not** a register-map
> license. **Never apply register maps or writes taken from any "Intel
> AL325A" / AL325 / other-design source to this EC.** A wrong EC write can
> brick the machine's fan, keyboard, battery charging and power control, and
> there is no datasheet to recover with. Every claim below is confidence
> labeled — respect the labels.

**Status:** living research notes. No datasheet or vendor documentation exists
for this EC. Everything comes from the tester-provided firmware dump and
platform observation.

Labels used below:

| Label | Meaning |
| --- | --- |
| `FACT` | directly observed in the firmware dump or on the platform |
| `FAMILY` | general ITE-family knowledge — plausible here, **must be verified live before use** |
| `HYPOTHESIS` | reasoned guess — treat as a question, not an answer |

Generic ACPI/AML context: [UACPI.md](UACPI.md), [ACPI_RING3.md](ACPI_RING3.md).
Machine profile: [HARDWARE.md](HARDWARE.md). Tracked work: [ROADMAP.md](ROADMAP.md).

## 1. The machine

| Property | Value | Source |
| --- | --- | --- |
| Laptop | Infinix YL51A5 (`seee1313`) | `FACT` |
| CPU | AMD Ryzen 5 7430U (Barcelo-R) | `FACT` |
| Mainboard | `EM_AL325_200B_V1.0` | `FACT` |
| BIOS | AMI UEFI `2.20.0011` (UEFI 2.7, SMBIOS 3.4, `TESTING` build) | `FACT` |
| EC firmware | `V09.02.516.0.14`, project `INTEL AL325A`, built `2024-05-27 17:35:30` | `FACT` (dump) |
| EC core | Intel 8051 (ITE EC firmware toolkit banner `ITE EC-V14.4`) | `FACT` (dump) |

## 2. Firmware dump

Provided by `seee1313` (transmitted renamed to `.png`, renamed back to `.bin`
for analysis). The dump is proprietary firmware and is **not** committed to
the repository — only these findings are.

| Property | Value |
| --- | --- |
| Size | 65536 bytes (64 KiB) |
| SHA-256 | `584d7b052c7e9b1dad24c02efc6548c9de0996bcdb022e8207595ffba0bdc39e` |
| Reset/interrupt vectors | `0x0000` (`LJMP` entries, `RETI` (`0x22`) fill) |
| Signature block | `A5 A5 A5 A5 A5 A5 A5 95 85 12 5A 5A AA 7F 55 55` at `0x0040` |
| Toolkit banner | `ITE EC-V14.4` at `0x0050` |
| Identity sector | `0x7F80..0x7FC0`: project / date / time / version, `$`-terminated |

### Image layout (empirical)

| Range | Content |
| --- | --- |
| `0x0000..0x0040` | 8051 reset + interrupt vectors |
| `0x0040..0x0060` | signature block + `ITE EC-V14.4` banner |
| `0x0060..0x5000` | dense 8051 code; lookup-table runs around `0x3C00..0x4600` (descending byte ramps — `HYPOTHESIS`: thermal→PWM / fan-duty curves) |
| `0x5000..0x7F80` | sparse tail (mostly `0xFF`) |
| `0x7F80..0x7FC0` | identity sector |
| `0x8000..0xF000` | second code/data region (high `RETI` density at `0xD000..0xF000`) |
| `0xF000..0x10000` | sparse tail |

Both ends are dense; the image looks complete (a classic 8051 maps a 64 KiB
flash as its full code space). The exact ITE part is **not** identified by the
dump alone — the banner is a toolkit version, not a chip number.

## 3. How this EC works (logic reconstruction)

What follows is a full reconstruction of the EC's operating logic on **this**
machine, merging dump evidence (`FACT`), ITE-family structure (`FAMILY`), and
inference (`HYPOTHESIS`). Where the three disagree, live probing wins.

### 3.1 Boot and main loop

1. `FACT`: the 8051 reset vector at `0x0000` is a `LJMP` into init code;
   interrupt vectors occupy `0x0003..0x0040`, standard 8051 layout.
2. `FAMILY`: ITE EC firmware init sets up its GPIO matrix, SMBus/I²C masters,
   PWM/tach timers, ADC/thermal inputs, the ACPI EC host interface, then runs
   an event loop (timer ticks + interrupts). A watchdog is standard.
3. `FAMILY`: the firmware exposes its state to the host through an **EC RAM**
   window (byte-addressed scratch registers) plus ACPI/EC commands. Almost
   everything the OS ever sees goes through that window.

### 3.2 The host channel (ACPI EC protocol)

`FACT` (FADT on this machine, see [HARDWARE.md](HARDWARE.md)):

| Resource | Value | Role |
| --- | --- | --- |
| Data port | `0x62` | ACPI EC data |
| Status/command port | `0x66` | ACPI EC status/command |
| `SMI_CMD` | `0xB2` | mode switch (`ACPI_ENABLE=0xA0`, `ACPI_DISABLE=0xA1`) |
| `GPE0` | `0x820`, 8 bytes | SCI/GPE event line (EC events ride a GPE bit — `HYPOTHESIS`, confirm from DSDT `\_GPE`) |

`FAMILY` — the protocol handshake every EC driver must implement:

```
host -> 0x66: command (e.g. read=0x80, write=0x81, burst, ACPI query=0x84)
        wait: status(0x66).IBF == 0        (EC accepted previous byte)
host -> 0x62: EC RAM offset
host <->0x62: data byte(s)
        wait: status(0x66).OBF == 1        (EC produced output)
EC  -> GPE: SCI pulse on events (hotkey, adapter, lid, battery change)
```

The DSDT's `OperationRegion (EmbeddedControl, ...)` is served exactly over
this channel: each AML field read/write becomes a `0x80/0x81` transaction.

### 3.3 Subsystems and data flows

`FAMILY` (structure) + `FACT` (what this machine's ACPI shows):

```
                 +-----------------------------+
   SMBus/I2C ----| battery: SmartBattery       |
   (charger,     |  _BIF/_BIX static info      |
    pack)        |  _BST dynamic: rate, rem, V |
                 +-------------+---------------+
                               | EC RAM cells
                               v
 +-----------+   0x62/0x66  +------------------+     GPE/SCI     +---------+
 |   DSDT    |<------------>|   ITE EC (8051)  |---------------->|  OS     |
 | Embedded  |   EC RAM     |                  |   query/events  | (ACPI)  |
 | Control   |   window     |  fan: curve ->   |                 +---------+
 +-----------+              |  PWM, tach -> RPM|
   _TMP (temp) <------------|  thermal sensors |
   (works today)            |  keyboard matrix |
                            |  lid, adapter,   |
                            |  brightness      |
                            +------------------+
```

- **Battery & charger** (`HYPOTHESIS` + `FACT` about ACPI): the pack talks
  SMBus to the EC; `_BIF`/`_BIX`/`_BST` in AML read EC RAM cells through the
  `EmbeddedControl` region. `acpi -b` is served natively since PR #329: the
  broker's `EmbeddedControl` handler routes the OpRegion accesses to
  `driver-host-ec`, so the DSDT battery methods run unchanged (QEMU-gated by
  `ec_sim=1`; the bare-metal confirmation run is pending — see §5).
- **Thermal & fan** (`FACT` partial): temperature `_TMP` works (`acpi -t`,
  `btop`) — so the AML thermal path and EC temp cells are alive. Fan RPM and
  PWM duty are **never** exported through ACPI on this firmware ("птичьи
  права") — `HYPOTHESIS`: tach counters and PWM duty live in EC RAM cells the
  BIOS does not forward, serviced by the curve tables at `0x3C00..0x4600`.
- **Keyboard & hotkeys** (`FAMILY`): matrix scan runs inside the EC; special
  keys (Fn combos, brightness) surface as ACPI query events (EC query `0x84`
  → `\_Qxx` methods) — HuesOS routes these to the key broker today.
- **Brightness, lid, adapter** (`FAMILY`): brightness level, lid state and
  AC/adapter presence are EC RAM cells + SCI events.

### 3.4 Why ACPI shows so little

The firmware deliberately exposes a thin slice: temps via `_TMP`, keyboard
via query events, power-off via `_S5_`. Battery methods in AML were
dead-on-arrival until PR #329 broker-mediated their `EmbeddedControl` reads;
fan objects were never exported — fan duty is controlled through
`ecctl fan <duty>` instead. The information is all in the EC — the native
driver now reaches it, not more AML.

## 4. Chip identification (open)

`ITE EC-V14.4` is the firmware-toolkit banner, not a part number. 64 KiB
internal flash + 8051 is consistent with the IT858x/IT822x class — **do not
assume a register map from that guess** (`FAMILY` labels stay unverified until
then). Identify the part live:

- `FAMILY`: chip-ID probe via the ITE config port (`0x2E`/`0x2F` LDN
  interface), or
- vendor/EC command channel once the protocol driver exists.

Record the result in this document before any write is attempted.

**PR-3 ships the approved read-only probe** (`driver-host-ec`): it selects
index registers `0x20..=0x2F` on `0x2E` and reads `0x2F` back — never config
mode, never a data-port write. It runs at service start (serial log
`[driver-host:ec] chip-id …`) and on console command (`ecctl id`; `ecctl
dump` adds the read-only 256-cell RAM sweep, same shape as `ec_probe.py`).
Paste the chip-id line from bare metal here to close the `FAMILY` question.

## 5. Driver status (shipped PRs #327–#331; tracked in ROADMAP.md Part II)

1. **`driver-host-ec` (read-only first) — shipped (PRs #327/#328, #330):**
   ACPI EC protocol state machine on
   `0x62`/`0x66`, bounded EC RAM reads, identity probes. Wired under the
   existing I/O mediation (kernel `IoPort` grants), not raw kernel access.
2. **Broker `EmbeddedControl` handler — shipped (PR #329):** routes uACPI
   OpRegion accesses to the EC service so `_BIF`/`_BST` battery methods work
   (`acpi -b`, QEMU-gated; bare-metal confirmation pending).
3. **Telemetry surfaces — partially shipped:** battery via `acpi -b` works;
   fan PWM duty is writable via `ecctl fan <duty>` (PR #331). Fan RPM (tach)
   and duty surfaces in `acpi`/`btop` remain open.
4. **Hotkeys & brightness — deferred (tester decision, 2026-12-22):** the
   policy allows their write cells, but they land later together with the
   named AML fields from the raw DSDT/SSDT.

### PR-4 control (2026-12-22)

Full EC RAM control is now in place, per the tester's policy: *fan PWM,
brightness and hotkeys may write EC RAM from day one — RAM damage is
acceptable (it has been wedged and recovered before) — but the EC
firmware flash must NEVER be written.*

- `ecctl get <addr>` / `ecctl set <addr> <val>` — raw `RD_EC`/`WR_EC`
  cell access (hex addresses, full control primitive);
- `ecctl fan <duty>` — named fan PWM write; the driver maps the cell by
  controller mode: `0x6d` on the real EC (v1 map, medium confidence),
  `map::FAN_PWM` in the `ec_sim=1` model, where a manual duty overrides
  the thermal curve and the tachometer visibly follows;
- every executed write is logged (`[driver-host:ec] write aa=vv`) so
  damage is always visible in the boot log;
- `ecctl selftest` — sim-only control round-trip (two authorized cells
  with readback); real and absent controllers answer an error instead,
  so the boot gate never writes live hardware;
- brightness and hotkey write cells land when the named AML fields do
  (raw DSDT/SSDT awaited from the tester); the policy already allows
  them.

### Safety rules for all EC work on this laptop

- **firmware flash is the one absolute line** (tester, 2026-12-20): EC RAM
  may be wedged by bad writes — that has happened and recovered — but the
  EC firmware flash must NEVER be written. No ROM/flash commands, no ITE
  config-mode entry (`0x87 0x87` on `0x2E`), no reflashing from HuesOS.
  The `ec-ctl` wire speaks only `RD_EC`/`WR_EC` RAM ops and has no flash
  command by construction; the model flags any config-data-port write;
- EC RAM writes are allowed at will (PR-4 policy: RAM damage acceptable
  and expected); the driver logs every write, and dump–verify–dump loops
  remain good practice when chasing a specific cell;
- anything taken from other designs stays out (see the warning at the top).

## 6. EC RAM map (v1 — live observations, 2026-12-20)

Window: `ec_sys` exposes **256 bytes** at EC offset `0x00` (the DSDT region
below). Source data: one full hexdump (sha256 `2fe565e4…b5349397`), a ~40 s
`watch` run at ~2 s cadence, and three `diff` sessions. Findings, with
confidence:

| Cell(s)         | Observed behavior                                  | Hypothesis (confidence) |
|-----------------|----------------------------------------------------|--------------------------|
| `0x3c`,`0x3d`   | monotonic +~9/s, `0x3d` as high byte               | free-running u16 counter, ~10 Hz (high) |
| `0x38`          | 45–47, moves with load                             | CPU temperature, °C (high) |
| `0x6e`,`0x72`,`0x92` | 45–46, move in lockstep with `0x38`           | copies of the CPU temp exposed to different ACPI consumers (med) |
| `0x70`          | 51–52, ~6° above CPU cluster                       | second sensor: GPU/VRM/board, °C (med) |
| `0x6d`          | stair-step ramp `0x40→0x60→…→0xe0` under load      | fan PWM duty (med) |
| `0x77`          | flips between exactly `0x52`/`0x73`/`0x94`         | two/three-state register — charge current step or fan stage (low) |
| `0x37`          | bit7 (`0x80`) and bit6 (`0x40`) toggle            | **status flags byte** — bit6 flips in the charge/AC diff session (med) |
| `0x39`,`0x3e`   | `0x39` 0↔1; `0x3e` 0→2→3→0                        | status/event bytes, change with `0x37` bit6 (med) |
| `0x8d`          | noisy `0x17–0x1f`                                  | low byte of a noisy quantity: current/power (low) |
| `0x90`,`0x91`   | `0x91` swings `0xf5…0x02`, **crosses zero**        | i16 (LE) charge/discharge rate or power — sign flips on AC (med) |
| `0x93`,`0x94`   | +1 rarely                                          | slow counters (minutes / mAh) (low) |
| `0x00–0x0f`     | static                                             | identity/config block (low) |

Battery block hypothesis from the static dump — **internally coherent**:
`0x82` u16 = `0x1bfb` = 7163, `0x84` u16 = `0x10ea` = 4330, `0x86` u16 =
`0x2d1e` = 11550, `0x88` u16 = `0x0c77` = 3191 → design / full-charge /
voltage mV / remaining, all in mWh·mV, with remain = 74 % of full. Treat as
strong guess (medium-high).

Two gaps remain before this map is authoritative:

1. **AML fields missing.** The field scan found only
   `OperationRegion(ECF2, EmbeddedControl, 0x00, 255)` in the DSDT (at
   `0x5064`) and **zero** `Field` lists — the battery/method fields are
   either `IndexField`/`BankField` (not parsed by the probe yet) or built
   with computed offsets inside methods. The raw DSDT+SSDT tables resolve
   this definitively; the probe is not enough on its own.
2. **Weak deltas.** The three `diff` sessions moved only 3–8 cells; session
   1 (the presumed AC toggle) showed noise only. One clean diff across a
   real AC plug/unplug (or battery↔AC transition) pins the status flags.

Until (1) lands, `crates/huesos-ec-vm/src/map.rs` keeps its abstract
placeholder map: the real cells use bit-packed flag bytes (e.g. `0x37`)
while the model writes whole bytes, so promoting half-confirmed addresses
would bake in wrong semantics. One wholesale replacement once the DSDT
fields are known.

## 7. Changelog

- initial notes from the 64 KiB firmware dump (`V09.02.516.0.14`, built
  `2024-05-27 17:35:30`, project `INTEL AL325A`); machine-specific scope and
  full logic reconstruction added at tester request.
- v1 live RAM map from `ec_probe.py` sessions (dump + watch + 3 diffs);
  battery block hypothesis `0x82–0x88`; DSDT field names still pending.
