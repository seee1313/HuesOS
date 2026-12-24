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
| `CODE` | recovered by full reverse-engineering of this laptop's EC firmware dump (2026-12-24), including handlers, addresses and thresholds |
| `LIVE` | observed working on the user's own laptop — either by HuesOS `ec_probe.py` sessions (2026-12-20) or by the tester's agent on a Linux live image (2026-12-24); live-tested claims carry the highest confidence |
| `FAMILY` | general ITE-family knowledge — plausible here, **must be verified live before use** |
| `HYPOTHESIS` | reasoned guess — treat as a question, not an answer |

The 2026-12-24 register recovery was live-tested end to end on this exact
machine (Linux live image, direct EC port access) — registers marked `CODE
+LIVE` are both recovered from the dump **and** confirmed working on real
hardware. On Windows such low-level access is hard; in HuesOS every recipe
below maps onto a native `ecctl` command.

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
  `ec_sim=1`). On bare metal (2026-12-24, first confirmation run) the EC
  channel itself works — every `ecctl` command ran on real hardware — but
  `acpi -b` did not discover the battery although the device is present in
  the ACPI tables. ROOT-CAUSED AND FIXED the same day (power-path fix PR,
  2026-12-24): two compounding defects. (1) uACPI's `uacpi_find_devices()`
  evaluates `_STA` and SKIPS the device entirely when the evaluation errors —
  the Infinix battery `_STA` reads EC cells, and the EC was unreachable at
  collection time, so `hues_bat_cb` never even ran; the collector now walks
  every Device node via `uacpi_namespace_for_each_child()` and matches the
  PNP id inside the callback (no `_STA` filtering). (2) The `EmbeddedControl`
  region handler was installed only when the direct `0x62`/`0x66` port probe
  succeeded — impossible on real hardware (the ports are granted exclusively
  to `driver-host-ec`), and one-shot, so a driver channel arriving after
  namespace initialization could never arm it; the handler is now installed
  unconditionally and `ec_host.rs` re-arms it the moment the channel pings
  (`ec-host: EmbeddedControl region armed via driver channel`). Failed EC
  reads now return `UACPI_STATUS_HARDWARE_TIMEOUT` instead of silently
  reading zero. Optimistic display policy (tester decision, 2026-12-24):
  every `PNP0C0A` device in the namespace is always shown as a battery —
  readable values are displayed, the rest shows `unknown`, and per-battery
  `diag` bits plus boot-log warnings say exactly which of
  `_STA`/`_BIF`/`_BIX`/`_BST` failed. Regression gates: corpus smoke case 13
  (battery with failing `_STA` must still be reported) and the
  region-armed-via-channel marker in `ci-qemu-ec-sim.sh`.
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

## 4. Chip identification (open — two approved read paths)

`ITE EC-V14.4` is the firmware-toolkit banner, not a part number. The dump
reverse (`CODE`) places the controller in the ITE IT89xx/IT557x family
(8051 core + internal e-Flash, Keil C51, banked mode, banks selected via
`P1[2:0]` — dump bytes `0x2000..0x204F`), with the signature `85 12 5A 5A`
at `0x0040`. Total chip flash is **128 KiB** (Common 32 KiB + Bank 0/1/2 of
32 KiB each) — the provided dump covers only the first 64 KiB (Common +
Bank 0; Banks 1 and 2 were cut off in the transfer). **Never flash this
64 KiB image back — it would brick the EC** (the firmware itself enforces
the same rule in its update path). The exact part number is still open;
two approved read-only probes exist:

1. **Config index window** (`driver-host-ec`, PR-3): index registers
   `0x20..=0x2F` selected on `0x2E`, read back on `0x2F` — never config
   mode, never a data-port write. Log line `[driver-host:ec] chip-id …`,
   console `ecctl id`.
2. **GodMode chip-ID registers** (`CODE + LIVE`): internal addresses
   `0x2000..0x2002` = ECHIPID1/ECHIPID2/ECHIPVER, read through the service
   channel (`0xA3`/`0xA2`/`0xA4`). Since the BIG EC Update this runs at
   driver start (`[driver-host:ec] gm chip-id …`) and on the console
   (`ecctl gm-read 0x2000`). Read-only.

Paste both lines from bare metal here to close the chip question.

## 5. Driver status (shipped PRs #327–#331 + BIG EC Update; tracked in ROADMAP.md Part II)

1. **`driver-host-ec` (read-only first) — shipped (PRs #327/#328, #330):**
   ACPI EC protocol state machine on
   `0x62`/`0x66`, bounded EC RAM reads, identity probes. Wired under the
   existing I/O mediation (kernel `IoPort` grants), not raw kernel access.
2. **Broker `EmbeddedControl` handler — shipped (PR #329), reworked
   (power-path fix PR, 2026-12-24):** routes uACPI OpRegion accesses to the
   EC service so `_BIF`/`_BST` battery methods work (`acpi -b`, QEMU-gated).
   Bare metal (2026-12-24): EC traffic confirmed working, `acpi -b` did not
   discover the battery — root-caused the same day to `_STA`-error device
   skipping in `uacpi_find_devices()` plus the never-armed region handler
   (see §3.3); both fixed, awaiting the tester's next bare-metal boot for
   confirmation.
3. **Full EC RAM control — shipped (PR #331, re-targeted by the BIG EC
   Update):** `ecctl get/set`, the named operations below; every write is
   logged. Fan RPM and duty surfaces in `acpi`/`btop` remain open.
4. **Hotkeys & brightness — deferred (tester decision, 2026-12-22):** the
   policy allows their write cells (`0x10`, `0xA6`/`0xA7`, GodMode `0x1806`),
   but they land later together with the named AML fields from the raw
   DSDT/SSDT.

### BIG EC Update (2026-12-24) — the real register map lands

The tester's agent fully reverse-engineered this EC's firmware dump
(2026-12-24); the recovered registers were **live-tested on a Linux live
image on this exact machine** — they really work. HuesOS now speaks this
real map everywhere: the `huesos-ec-vm` model was rewritten faithful
(«точь в точь» per tester request), the fan control bug was fixed, and
every recovered capability got a native `ecctl` command.

**Fan control fix (a real bug on hardware).** PR #331's `ecctl fan` wrote
cell `0x6d` — a v1 medium-confidence guess. The reverse (`CODE + LIVE`)
shows the true manual pair: **`0x4F = 0x40`** (manual mode bit) plus
**`0x4B = duty`** (0..=200, 200 = 100 %, DCR6 PWM at internal `0x1808`).
`0x6d` is now understood as a read-only mirror of the applied duty (it
does ramp `0x40→0xe0` under load — the v1 `LIVE` observation stands, the
interpretation was wrong). The `0x6d` write path is gone from the driver.

New console surface (all native `ecctl`, no Linux-only recipes):

| Command | Registers | Notes |
| --- | --- | --- |
| `ecctl fan <0..200>` | `0x4F=0x40`, `0x4B=duty` | manual duty, clamped to 200; arms the **fan guard** |
| `ecctl fan auto` | `0x4F=0x00`, mailbox `0xCC` | restore the factory curve (the firmware's own restore sequence) |
| `ecctl fan turbo` | `0x32=0x02`, `0x30=0x11` | factory turbo: 100 % + fan line powered even cold; guard armed |
| `ecctl sensors` | `0x76..=0x77` (BE), `0x70`, `0x73`, `0x62` | fan RPM + CPU/NTC1/NTC2 °C |
| `ecctl charge-limit` / `<1..100>` | `0x93` | conservation charge ceiling; reaching it stops charging and raises `_Q0B` |
| `ecctl wake <secs>` | `0xE6..=0xE7` (BE, 10 ms ticks) | S5 self-wake alarm, max 655 s; **counts immediately — power off right after arming** |
| `ecctl led <arg>` | `0x32=arg`, `0x30=0x21` | factory LED mailbox (args in §7.3) |
| `ecctl fn-lock` | `0x11=0x01` | toggle Fn-Lock |
| `ecctl ec-reset` | `0x1F=0xAA` | arm the deferred EC reset: watchdog-resets ~3 s into S5, AC required. RAM-safe, explicit only |
| `ecctl gm-read <addr>` | GodMode `0xA3`/`0xA2`/`0xA4` | read-only peek at any internal XRAM/MMIO byte |

**First bare-metal run (2026-12-24, tester, release ISO built in WSL2):**
every command in this table was exercised on the real Infinix YL51A5 and
worked — except `ec-reset` and `led`, which the tester chose not to run.
The S5 self-wake alarm (`ecctl wake 60`) physically powered the laptop
back on ~60 s after arming. The alarm deserves special note: it is a
**vendor-hidden feature** — it exists nowhere in the laptop's ACPI tables
and in no published specification of this machine, yet the EC firmware
implements it (`0xE6..=0xE7` → virtual power press `0xD8E7` in S5) and it
works exactly as the recovered firmware says. It is documented only here,
because only the firmware reverse found it.

**Fan guard watchdog (red zone #3 made self-healing).** In manual mode
this EC *obeys the written duty even at 95 °C* — it will not ramp up on
its own. `driver-host-ec` therefore restores automatic mode (`0x4F=0x00`
+ mailbox reset `0xCC`) 60 s after the last manual fan write or turbo
command, and logs `[driver-host:ec] fan guard: auto mode restored`. Every
new manual write re-arms the guard; `ecctl fan auto` disarms it
immediately. QEMU-gated in the sim boot.

Every executed write is still logged (`[driver-host:ec] write aa=vv`).
`ecctl selftest` (sim-only) now round-trips scratch `0x25=0xAB`, the
manual fan pair `0x4F=0x40`/`0x4B=0x60` with auto-restore, and the charge
limit `0x93=80` with restore to 100, then verifies the GodMode chip-ID
read — all authorized control cells, no damage violations.

### Safety rules for all EC work on this laptop

- **firmware flash is the one absolute line** (tester, 2026-12-20,
  independently confirmed by the dump reverse 2026-12-24): EC RAM may be
  wedged by bad writes — that has happened and recovered — but the EC
  firmware flash must NEVER be written. No ROM/flash commands, no ITE
  config-mode entry (`0x87 0x87` on `0x2E`), no reflashing from HuesOS.
  The flash-entry command byte **`0xDC` on port `0x66`** (`CODE`: handler
  at `0x8758` — kills cooling and interrupts, copies a mini-flasher into
  RAM, waits for a flash erase) is denied in the model as a
  `FlashCommand` violation and exists in code only as that flag — no
  HuesOS component can send it;
- **the GPIO power-rail red zone** (`CODE`): GodMode writes to
  `0x1601..=0x160D` (GPDRB `0x1602`, GPDRC `0x1603`, GPDRG `0x1607` —
  VR_ON, 3.3 V/5 V rails, charger gates) and the factory GPIO commands
  `0x24`/`0x25` can cut power instantly. The model flags both as
  `GpioRedZone` violations; the `ec-ctl` wire has **no GodMode write
  command at all** and the driver never issues one — the red zone is
  unreachable by construction;
- **manual fan at zero under load** (red zone #3, `CODE + LIVE`): always
  restore `0x4F=0x00`. The driver's fan guard does this automatically
  after 60 s; do it by hand too if you scripted around the driver;
- EC RAM writes are allowed at will (PR-4 policy: RAM damage acceptable
  and expected); the driver logs every write, and dump–verify–dump loops
  remain good practice when chasing a specific cell;
- anything taken from other designs stays out (see the warning at the top).

## 6. EC RAM map — the real register table (2026-12-24)

Sources: **dump reverse** (`CODE`) produced by the tester's agent from the
same firmware dump as §2, **live-tested on a Linux live image on this
exact machine** (the registers below «реально работали» per tester), plus
the earlier `ec_probe.py` `LIVE` sessions (2026-12-20). Window: 256 bytes
at EC offset `0x00`; EC RAM cell `n` aliases internal XRAM `0x0400+n`.
This table is now the register source of `crates/huesos-ec-vm/src/map.rs`
and of every named `ecctl` operation.

### 6.1 Full register reference

| Cell | Access | Meaning | Source |
| --- | --- | --- | --- |
| `0x01` | R | EC status / sub-version | `CODE` |
| `0x07` | R/W | sleep / power-transition lock flag | `CODE` |
| `0x10` | R/W | bit0: force keyboard backlight off | `CODE` |
| `0x11` | R/W | Fn-Lock: writing `0x01`/`0x02` toggles (hooks `0xEEF0`/`0xEEA3`) | `CODE + LIVE` |
| `0x12` | R | key / system event mailbox, auto-clears after read | `CODE` |
| `0x1F` | W | deferred hardware EC reset: write `0xAA` → watchdog reset ~3 s into S5, AC required (`0xAFE3`/`0xB18E`/`0xB089`) | `CODE + LIVE` |
| `0x29` | R | bit0: NTC2 sensor fault | `CODE` |
| `0x30` | R/W | factory command mailbox: `0x10` RPM read, `0x11` fan turbo, `0x21` LEDs, `0x24`/`0x25` GPIO (**red zone**), `0xCC` mailbox reset | `CODE + LIVE` |
| `0x31` | W | factory execution trigger (S0) | `CODE` |
| `0x32` | R/W | factory argument / RPM response low byte | `CODE + LIVE` |
| `0x33` | R | RPM response high byte (with cmd `0x30=0x10`) | `CODE + LIVE` |
| `0x34` | R | platform init constant `0x80` | `CODE` |
| `0x36` | R | platform init constant `0x3A` | `CODE` |
| `0x38` | R | **CPU temperature, °C — load-reactive (`LIVE` 45–47 idle); ABSENT from the agent's "full" table, but the hardware demonstrably animates it** | `LIVE` (HuesOS probe) |
| `0x3B` | R | platform init constant `0x01` | `CODE` |
| `0x3C..=0x3E` | R/W | heartbeat / watchdog handshake counters, 500 ms cadence (`LIVE`: `0x3c`/`0x3d` counted +~9/s — the same counters seen from outside) | `CODE + LIVE` |
| `0x42`, `0x44` | — | cleared at power-sequence start (`0xAD22`) | `CODE` |
| `0x4B` | R/W | **manual fan duty 0..=200, `0xC8` = 100 %** (DCR6 PWM, internal `0x1808`) | `CODE + LIVE` |
| `0x4C` | R | wake reason marker; `0xEE` after an S5-alarm autostart | `CODE` |
| `0x4F` | R/W | **fan mode: bit6 (`0x40`) = manual, `0x00` = auto** | `CODE + LIVE` |
| `0x62` | R(/W) | NTC2 temperature, °C; reading/writing the `0x62`/`0x63` pair arms ACPI_OS_Enable | `CODE` |
| `0x63` | R/W | ACPI OS enable flag, bit0 | `CODE` |
| `0x66` | R | thermal status: bit0 CPU ≥ 100 °C, bit2 `_QF1` event | `CODE` |
| `0x68..=0x69` | R | battery temperature (raw u16 from XRAM `0x0504`) | `CODE` |
| `0x6A` | R | adapter / PSU status | `CODE` |
| `0x6d` | R | applied fan duty mirror (`LIVE` ramp `0x40→0xe0` under load) — read-only mirror, NOT a control cell (the v1 map's bug) | `LIVE` |
| `0x70` | R | CPU temperature as the EC sees it, °C — lags coretemp (`LIVE` 51–52 idle) | `CODE + LIVE` |
| `0x73` | R | board NTC1 temperature, °C | `CODE + LIVE` |
| `0x76..=0x77` | R | **fan RPM, u16 big-endian** (`LIVE`: `0x77` flipped `0x52`/`0x73`/`0x94` — the RPM low byte, ~82–148 RPM at idle; the v1 "charge current step" guess is resolved) | `CODE + LIVE` |
| `0x7F` | R | bit7: lid open | `CODE + LIVE` |
| `0x80` | R | bit0 AC present, bit1 battery present | `CODE + LIVE` |
| `0x81` | R | battery data ready (`0x01`) | `CODE` |
| `0x82..=0x83` | R | battery serial / cycles, u16 LE (`LIVE` static dump: `0x1BFB` = 7163) | `CODE + LIVE` |
| `0x84..=0x85` | R | DesignVoltage mV, u16 LE (`CODE` default 5000; `LIVE` dump: 4330) | `CODE + LIVE` |
| `0x86..=0x87` | R | DesignCapacity mAh, u16 LE (`LIVE` dump: 11550) | `CODE + LIVE` |
| `0x88..=0x89` | R | FullChargeCapacity mAh, u16 LE (`LIVE` dump: 3191) | `CODE + LIVE` |
| `0x8C` | R | battery status `_BST` bits: bit0 discharging, bit1 charging, bit6 critical | `CODE + LIVE` |
| `0x8D..=0x8E` | R | BatteryPresentRate mA magnitude, u16 LE (`LIVE`: `0x90`/`0x91` sign flips on AC — the rate pair seen from outside) | `CODE + LIVE` |
| `0x8F..=0x90` | R | RemainingCapacity mAh, u16 LE, accounts for `0x93` | `CODE + LIVE` |
| `0x91..=0x92` | R | BatteryVoltage mV, u16 LE | `CODE + LIVE` |
| `0x93` | R/W | **charge limit %, 1..=100, ships 100** (handlers `0xC1EA`, `0xCE28..0xCE79`; fires `_Q0B`) | `CODE + LIVE` |
| `0x94` | R | relative state of charge %, 0..=100 (`LIVE`: the "+1 rarely" slow counter — this is RSOC) | `CODE + LIVE` |
| `0x95..=0x96` | R | charger max current / telemetry, u16 LE | `CODE` |
| `0x9E..=0x9F` | R | battery calibration param | `CODE` |
| `0xA6` | R/W | kbd-backlight timer on AC: 0 always, 1 30 s, 2 60 s, 3 120 s, 4 200 s (`0xA978..0xAB08`) | `CODE + LIVE` |
| `0xA7` | R/W | kbd-backlight timer on battery, same encoding | `CODE + LIVE` |
| `0xB0` | R/W | touchpad / airplane-mode switch 0/1, raises `_QAC` | `CODE + LIVE` |
| `0xB1` | R/W | bit0: extended low-battery notifications (`_QB2`/`_QB3`) | `CODE` |
| `0xB3` | R | first-second-of-operation flag | `CODE` |
| `0xBE..=0xBF` | R/W | serial-line / peripheral sleep-lock flags | `CODE` |
| `0xC5..=0xC6` | R-only | hardware write-protected (`0xEE37`) | `CODE` |
| `0xE6..=0xE7` | R/W | **S5 self-wake alarm, u16 big-endian, 10 ms ticks** (`0xAE7F..0xAEE4`); counts immediately on write; max ≈ 10.9 min; fires a virtual power press (`0xD8E7`) in S5 | `CODE + LIVE` |
| `0xE8` | R/W | alarm-fired flag | `CODE` |
| `0xF1` | R | charge-cutoff battery temperature (45 °C = `0x2D`) | `CODE` |
| `0xFD` | R/W | post-power-loss mode / deep-off code (`0x05`) | `CODE` |

### 6.2 GodMode — the service channel (`CODE + LIVE`)

The same `0x62`/`0x66` ports accept four service commands giving full
read/write access to the EC's internal 64 KiB space (XRAM + MMIO,
`0x0000..=0xFFFF`):

```
0x66 <- 0xA3 ; 0x62 <- ADDR_HI      latch address high byte
0x66 <- 0xA2 ; 0x62 <- ADDR_LO      latch address low byte
read:  0x66 <- 0xA4 ; then read 0x62
write: 0x66 <- 0xA5 ; 0x62 <- data
```

Targets recovered from the dump (all `CODE`, live-tested):

| Address | Access | Meaning |
| --- | --- | --- |
| `0x1806` | R/W | DCR4 keyboard-backlight PWM, 0..=200 |
| `0x1850` | R/W | sleep-LED breathing generator (1/0) |
| `0x08F2` | R/W | fan power-line enable (1 lets `0x4B` drive the fan on a dead-cold CPU) |
| `0x00B0` | R | power-state machine: 1 = S0, 3 = S3, 5 = S5 |
| `0x2000..=0x2002` | R | ECHIPID1/ECHIPID2/ECHIPVER — exact silicon identity |
| `0x0400..=0x04FF` | R/W | alias of EC RAM cells `0x00..=0xFF` |

**HuesOS policy: GodMode is READ-ONLY.** `ecctl gm-read <addr>` exposes the
`0xA4` read; the `0xA5` write command exists only in the model and host
tests. This is by construction, not by discipline — see the GPIO red zone
below.

### 6.3 Red zones (`CODE`, enforced in the model)

1. **Flash-entry command `0xDC` on port `0x66`** (handler `0x8758`): kills
   cooling and interrupts, copies a mini-flasher from `0xFE00` into RAM
   and waits for a flash erase — the machine hangs until full power-off.
   **Never send it.** The model flags it as `FlashCommand`; the byte exists
   in HuesOS code only as that constant.
2. **GPIO power rails**: GodMode writes to `0x1601..=0x160D` (GPDRB
   `0x1602`, GPDRC `0x1603`, GPDRG `0x1607` — VR_ON, 3.3 V/5 V rails,
   charger power gates) and the factory GPIO commands `0x24`/`0x25` can
   cut power instantly. The model flags both as `GpioRedZone`; the control
   wire cannot express a GodMode write at all.
3. **Manual fan left at zero**: with `0x4F` bit6 set the EC obeys `0x4B`
   and will NOT ramp up even at 95 °C. Always restore `0x4F=0x00` — the
   driver's 60 s fan guard does it automatically, but a raw `ecctl set`
   to `0x4F`/`0x4B` bypasses the guard; know what you are doing.

### 6.4 SCI query events (`CODE` — the real `\_Qxx` numbers)

| Query | Raised on |
| --- | --- |
| `_Q06`/`_Q07`/`_Q08` | special hotkeys / system events |
| `_Q0A` | AC adapter in/out (GPDRH.1) |
| `_Q0B` | battery state / charge-limit change |
| `_Q0C`/`_Q0D` | lid close/open or power button |
| `_Q3D` | power controller / adapter |
| `_Q54`/`_Q60` | power-state transitions / buttons |
| `_QAC` | touchpad / airplane-mode toggle (`0xB0`) |
| `_QB0.._QB3` | battery thresholds on battery power (<50 / ≥50 / <30 / ≥30 %) |
| `_QD5`/`_QD6`/`_QE0` | sleep/wake |
| `_QF0`/`_QF1` | thermal (overheat ≥100 °C / thermal-zone change) |

### 6.5 Factory fan curve (`CODE`)

The automatic curve lives in firmware at `0x45A0`: 80–83 °C → 130/200,
86 °C → 150/200, 100 % only above 90 °C, driven by the lagging EC-view
temp `0x70`. The factory curve is deliberately conservative (quiet); the
manual pair `0x4F`/`0x4B` exists precisely because of it. The simulator's
`FAN_CURVE` reproduces these high breakpoints with modelled monotone steps
below (exact low breakpoints were not in the recovery).

### 6.6 Contradictions between the two live datasets — resolved

The 2026-12-20 `ec_probe.py` sessions and the 2026-12-24 dump reverse
disagreed on several cells. Resolution, cell by cell:

| Cell | v1 `LIVE` reading | `CODE` meaning | Resolution |
| --- | --- | --- | --- |
| `0x38` | 45–47, load-reactive, "CPU temp (high)" | absent from the "full" table | **Both right.** The agent's table is not exhaustive; the hardware animates `0x38`. Modelled as `CPU_TEMP_ALT` |
| `0x6d` | ramp `0x40→0xe0`, "fan PWM duty (med)" | real control = `0x4B`/`0x4F` | **Reading stands, interpretation corrected**: `0x6d` mirrors the applied duty. The v1 `ecctl fan` write to `0x6d` was a bug on hardware — fixed in the BIG EC Update |
| `0x70` | 51–52, "second sensor ~6° above" | CPU temp, EC view | **Compatible**: the EC-view CPU temp runs ~5° above the package reading (`0x38`); both modelled |
| `0x77` | flips `0x52`/`0x73`/`0x94`, "charge step (low)" | fan RPM low byte (BE word `0x76..=0x77`) | **Resolved**: 82/115/148 RPM — the fan idling. The v1 low-confidence guess was wrong |
| `0x3c`/`0x3d` | +~9/s counter | heartbeat counters, 500 ms handshake | **Compatible**: same counters, seen at higher granularity from outside |
| `0x93`/`0x94` | "+1 rarely, slow counters (low)" | charge limit % / RSOC % | **Resolved**: `0x94` is RSOC ticking up while charging; `0x93` is the static limit |
| `0x82..0x88` | static dump 7163/4330/11550/3191 | serial / DesignV / DesignCap / FullCharge | **Merged**: the v1 battery-block hypothesis lands exactly on the recovered layout; the model defaults to these LIVE values |

One provenance note: the agent's write-up framed its recipes for Linux
(`ec_sys`, `dd`/`printf` into `/sys/kernel/debug/ec/ec0/io`) and described
the platform as "Intel Alder Lake-N OEM/ODM". The first is fine — in
HuesOS every recipe maps onto a native `ecctl` command (see §5). The second
is the **codename trap this document has warned about since day one**: this
laptop is an AMD Ryzen 5 7430U machine, and `INTEL AL325A` is only the
firmware project name. The register table itself came from reversing this
machine's own dump and was live-tested on it, so the table stands — the
"Intel" framing does not.

### 6.7 Historical: v1 live-observation map (2026-12-20)

The original `ec_probe.py` findings, kept for the record (source data: one
full hexdump sha256 `2fe565e4…b5349397`, a ~40 s `watch` run, three
`diff` sessions):

| Cell(s)         | Observed behavior                                  | v1 hypothesis (now resolved in §6.6) |
|-----------------|----------------------------------------------------|--------------------------|
| `0x3c`,`0x3d`   | monotonic +~9/s, `0x3d` as high byte               | free-running u16 counter (high) |
| `0x38`          | 45–47, moves with load                             | CPU temperature, °C (high) |
| `0x6e`,`0x72`,`0x92` | 45–46, move in lockstep with `0x38`           | CPU-temp copies for other ACPI consumers (med) |
| `0x70`          | 51–52, ~6° above CPU cluster                       | second sensor (med) |
| `0x6d`          | stair-step ramp `0x40→0x60→…→0xe0` under load      | fan PWM duty (med) |
| `0x77`          | flips between exactly `0x52`/`0x73`/`0x94`         | state register (low) |
| `0x37`          | bit7 and bit6 toggle                               | status flags byte (med) |
| `0x39`,`0x3e`   | `0x39` 0↔1; `0x3e` 0→2→3→0                        | status/event bytes (med) |
| `0x8d`          | noisy `0x17–0x1f`                                  | low byte of noisy quantity (low) |
| `0x90`,`0x91`   | `0x91` swings `0xf5…0x02`, crosses zero            | i16 charge/discharge rate (med) |
| `0x93`,`0x94`   | +1 rarely                                          | slow counters (low) |
| `0x00–0x0f`     | static                                             | identity/config block (low) |

## 7. Changelog

- initial notes from the 64 KiB firmware dump (`V09.02.516.0.14`, built
  `2024-05-27 17:35:30`, project `INTEL AL325A`); machine-specific scope and
  full logic reconstruction added at tester request.
- v1 live RAM map from `ec_probe.py` sessions (dump + watch + 3 diffs);
  battery block hypothesis `0x82–0x88`; DSDT field names still pending.
- **BIG EC Update (2026-12-24):** the tester's agent fully
  reverse-engineered the dump; recovered registers **live-tested on this
  machine on a Linux live image**. This document gained the full register
  reference (§6.1), the GodMode service channel (§6.2, read-only in
  HuesOS), the red zones (§6.3, enforced in the model), the real `\_Qxx`
  SCI table (§6.4) and the factory fan curve (§6.5); every v1/CODE
  contradiction is resolved cell by cell (§6.6). Code side, same PR:
  `huesos-ec-vm` rewritten faithful to this table (incl. big-endian
  RPM/alarm, factory mailbox, GodMode channel, red-zone violations),
  the `ecctl fan` bug fixed (`0x4B`/`0x4F`, 0..=200 — the old `0x6d`
  write would NOT have controlled the fan on hardware), the fan-guard
  watchdog added, and new console commands shipped (`fan auto/turbo`,
  `sensors`, `charge-limit`, `wake`, `led`, `fn-lock`, `ec-reset`,
  `gm-read`). All of it tested on the simulator (`ec_sim=1` QEMU gate).
- **First bare-metal run (2026-12-24):** HuesOS booted on the Infinix
  YL51A5 itself (release ISO built in WSL2, `STORAGE_OFF=1`). Every
  `ecctl` command listed in the console surface above was exercised and
  worked on real hardware — `id`, `dump`, `get`/`set`, `fan`/`auto`/`turbo`,
  `sensors`, `charge-limit`, `fn-lock`, `gm-read`, and `wake`. The S5
  self-wake alarm powered the laptop on ~60 s after arming; this alarm is
  a vendor-hidden feature, described neither in the ACPI tables nor in any
  published material for this machine — only the firmware reverse exposed
  it. Two commands were not exercised, by the tester's explicit choice:
  `ec-reset` and `led`. One gap found: `acpi -b` does not discover the
  battery on bare metal although the device is present in the ACPI tables
  (QEMU-gated path works) — under investigation. The exact chip-ID
  register values returned by `gm-read 0x2000..0x2002` are still pending
  pasting, so the exact EC part number remains open.

## 8. Simulator coverage (`ec_sim=1`)

The `huesos-ec-vm` model implements this register table «точь в точь»
(tester requirement): real cell addresses and widths, big-endian fan RPM
(`0x76..=0x77`) and S5 alarm (`0xE6..=0xE7`), the factory command mailbox
(`0x30`/`0x32`/`0x33` with RPM readback, turbo, LED args, GPIO red-zone
flagging), the manual/auto fan pair with the documented red-zone behavior
(manual duty is obeyed even when hot), charge-limit clamping 1..=100 with
the `_Q0B` event on limit stop, `_QB0.._QB3` battery threshold events, the
500 ms heartbeat counter, key-event auto-clear, touchpad `_QAC`, the
deferred-EC-reset arming, and the full GodMode channel including the XRAM
alias window and chip-ID registers. The violation ledger flags the two
absolute red zones (`FlashCommand`, `GpioRedZone`) alongside the original
protocol violations. The sim harness block moved from `0xF0` to
`0xD0..=0xDB` because the real map owns `0xF1` and `0xFD`; the sim probe
now requires BOTH magic cells (`0xDA`, `0xDB`) to read `0xEC`.
