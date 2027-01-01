# `acpi -b` reports "no PNP0C0A device" on the Infinix YL51A5

Status: diagnostic and fixes implemented (landed with the platform I2C-HID
touchpad work; see [TOUCHPAD_I2C.md](TOUCHPAD_I2C.md) and [STATUS.md](STATUS.md)).

## Symptom

```text
$ acpi -b
No battery information available (no PNP0C0A device in ACPI namespace)
```

`battery_count` in the HPWR snapshot is `0`. The machine has a working
`BAT0` (50 Wh) and the DSDT contains `PNP0C0A`; Linux reports it fine.

## Where the count comes from

`acpi -b` only formats the HPWR VMO. The count is produced by
`hues_uacpi_collect_power()` in
`crates/huesos-userspace/uacpi-runtime/src/uacpi_shim.c`, which walks the
loaded namespace and adds one record per battery device. If that walk finds
nothing, the CLI prints the message above regardless of why the walk failed.

## Failure modes and fixes

### 1. `_STA` filtering dropped the device before the callback

`uacpi_find_devices()` uses `find_one_device()`, which evaluates `_STA` and
returns `UACPI_ITERATION_DECISION_NEXT_PEER` when `_STA` errors or reports the
device absent. On this laptop `_STA` reads EC cells; with the EC unreachable it
returns a hardware timeout and the battery disappeared before the collector
ever saw it.

Fix (already in this branch): the collector never uses
`uacpi_find_devices()`. It walks every `Device` node with
`uacpi_namespace_for_each_child()` and matches the PNP id inside the callback.
`_STA` is evaluated only for diagnostics and never gates reporting.

### 2. `_HID`/`_CID` evaluation can fail on its own

`uacpi_device_matches_pnp_id()` evaluates `_HID` (integer EISA id or string)
and `_CID` (integer, string, or package). A firmware method failure makes the
match return false even though the node is the battery.

Fix: a device that implements `_BIF` or `_BIX` **is** a battery. The collector
now falls back to method presence and logs:

```text
hues: battery BAT0 identified by _BIF/_BIX (HID match failed)
```

The AC adapter gets the symmetric fallback: a device exposing `_PSR` is an AC
adapter (ACPI 6.5 §10.2.2.5).

### 3. "Namespace is empty" vs "device is there"

The two situations above looked identical from the HPWR snapshot. Every
collection now logs a census that touches no `_STA` and therefore no EC:

```text
hues: namespace census: devices=… battery_methods=… ac_methods=… tz=…
```

* `battery_methods = 0` → the AML was not loaded (missing SSDT, failed
  namespace load, table archive gap) — look at namespace-load diagnostics.
* `battery_methods > 0` and `bat = 0` → identification failed; the `_BIF`
  fallback should now catch it, and the per-device line names the node.

### 4. Optimistic reporting (tester decision, 2026-12-24)

A battery node that is found is always reported as present. `_STA`, `_BIX`,
`_BIF` and `_BST` failures set diagnostic bits instead of hiding the record:

| bit | meaning |
|---|---|
| `HUES_BAT_DIAG_STA_OK` | `_STA` evaluated |
| `HUES_BAT_DIAG_STA_BIT0` | `_STA` bit 0 set |
| `HUES_BAT_DIAG_STA_PRESENT` | `_STA` bit 4 set |
| `HUES_BAT_DIAG_INFO_OK` | `_BIX` or `_BIF` parsed |
| `HUES_BAT_DIAG_BST_OK` | `_BST` parsed |

A laptop that shows a battery with missing capacity data is strictly better
than one that claims it has no battery.

## EC interaction

The EC handler is installed and `_REG` is run for the EmbeddedControl space
*before* device `_STA`/`_INI`, so native `_BIF`/`_BST` methods that read EC
fields can work. If the EC channel never arrives, reads time out; the census
and `ec_active` value in the HPWR snapshot separate "EC missing" from "battery
missing".

## Verification

Host corpus (`crates/huesos-userspace/uacpi-runtime/tests/namespace_corpus_smoke.c`):

* case 10: `BAT0` + AC adapter are collected;
* case 13: a battery whose `_STA` falls over is still reported
  (optimistic policy), with `STA_OK` clear.

QEMU smoke: `scripts/ci-qemu-ec-sim.sh` still requires
`[driver-host:ec] ready mode=sim`, `ec-host: driver channel online`, and the
GPIO red-zone violation marker.

On hardware, the new log lines to capture are:

```text
hues: namespace census: devices=… battery_methods=… ac_methods=… tz=…
hues: battery BAT0 identified by _BIF/_BIX (HID match failed)
hues: battery BAT0 reported: present=1 diag=0x…
```

## Known limits

* `_BIF`/`_BIX` package layouts are decoded with the ACPI-defined indices; a
  vendor package that returns strings where integers are expected yields zero
  capacities but still a battery record.
* A battery that lives in an SSDT which uACPI could not load cannot be
  recovered by this collector; the census is the signal to investigate table
  loading instead.
