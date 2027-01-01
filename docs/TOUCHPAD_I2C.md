# I2C-HID touchpad: platform discovery, ring-3 transport, zero-heap decode

Status: implemented (landed with the `acpi -b` fix; see [STATUS.md](STATUS.md)
for the bare-metal confirmation boundary). Applies to any laptop whose touchpad
is a `PNP0C50` device on a
Synopsys DesignWare I2C controller (`AMDI0010`/`AMDI0011`/`AMDI0019`,
`80860F41`, `808622C1`), including the Infinix YL51A5.

## 1. Why the old driver could never work on hardware

`driver-host-touchpad` spoke the correct I2C-HID register protocol, but only
against the kernel loopback model (`i2c_sim=1`): its `I2cBus` implementation
toggled the simulator's `0x6A/0x6B` ports. No component discovered a real
controller, nobody owned its MMIO window, and the decoded contact was only
logged — it never reached the pointer mux. On real hardware the driver was
effectively dead code.

## 2. Discovery: bounded `_HID`/`_CRS` scan, no interpreter

`crates/huesos-amlscan/src/platform.rs` scans raw DSDT/SSDT bytes:

| device | marker | descriptor | validation |
|---|---|---|---|
| controller | one of `DESIGNWARE_HIDS` | `Memory32Fixed` (`0x86`, len 9) | base non-zero, 4 KiB aligned, `len` non-zero, page multiple, ≤ 64 KiB, `_RNG` bits ≤ 1 |
| touchpad | one of `I2C_HID_IDS` | `I2cSerialBus` (`0x8E`) | ACPI 6.4 layout, bus type 1, address 1..=0x7F, type data length ≥ 6 |
| interrupt (optional) | — | `Interrupt` (`0x89`) | count ≥ 1, 32-bit GSI 1..=0xFFFF |
| GPIO interrupt (optional, reported only) | — | `GpioInt` (`0x8C`) | revision 1, interrupt connection, polarity ≤ 2, pin table before the NUL-terminated source name |

Each search is bounded to `SEARCH_WINDOW` = 4 KiB after the HID string, so a
stray `0x86`/`0x8E` byte elsewhere in the table cannot fabricate a device. The
scanner never allocates, never follows firmware pointers and returns `None`
when anything is ambiguous.

`init` streams the immutable ACPI archive (`huesos-abi::acpi_archive`) in
16 KiB windows with a 4 KiB overlap, so a `_CRS` crossing a window boundary is
still found. Windows are read through `Vmo::read`; no mapping, no heap.

The ACPI HID is reduced to a stable FNV-1a `hid_code`; the platform lease token
is `(hid_code << 32) | slave_address`. No ACPI-HID→IVRS lookup is needed
because this controller is polled (see §6).

## 3. Capabilities: narrow, leased, no hard-coded addresses

`init` still holds the unique `DeviceLeaseAuthority` at this point, so it
creates the platform lease **before** delegating that authority to
DriverManager:

```text
DeviceLease(source = ACPI_PLATFORM, token = hid<<32 | addr, requires_iommu = 0)
  ├── Mmio  [_CRS base, base+len)   exclusive
  └── Irq   [_CRS vector, +1)       exclusive, optional
```

The lease, the window and the IRQ are transferred over the driver bootstrap
channel; the 7-bit slave address travels as
`touchpad:platform:addr=0x2c`. There is no controller address constant in the
driver.

Wire labels:

| label | payload |
|---|---|
| `driver-host-touchpad:lease` | `DeviceLease` handle |
| `resource:driver-host-touchpad:mmio:<base>:<len>:<excl>` | `Mmio` handle |
| `resource:driver-host-touchpad:irq:<base>:<len>:<excl>` | `Irq` handle |
| `touchpad:platform:addr=0x<addr>` | plain bytes |
| `mouse:submit` | channel for `'m'` packets |

The simulation path is unchanged: two `IoPort` grants
(`resource:touchpad-sim:ioport:…`) select `SimI2cBus`.

## 4. Ring-3 transport: DesignWare in PIO mode

`driver-host-touchpad/src/designware.rs` implements `I2cBus` over a
`MappedWindow`:

* master mode, 7-bit addressing, no DMA, interrupts masked;
* SCL counts derived from `ic_clk` for a conservative 100 kHz target
  (`scl_counts`), legal for 25–200 MHz input clocks;
* every FIFO wait and every bus-idle wait is bounded by a spin budget;
* `TX_ABRT` is checked after each STOP and cleared before the next transfer,
  so a NACK while probing is a normal result, not a hang;
* `write_read` emits the 16-bit register address without STOP and then issues
  a repeated-start read, matching HID-over-I2C register semantics.

Bring-up order: read the 30-byte HID descriptor, compile the report
descriptor, `RESET`, `SET_POWER(ON)`, optionally `SET_REPORT(Input Mode = 3)`,
then poll the input register. If no address is hinted, the driver probes
`0x08..=0x77` and keeps the first device that yields a valid HID descriptor
and a touchpad report map.

The driver maps exactly the granted window length (rounded to pages) and
rejects windows larger than 64 KiB before mapping.

## 5. Zero-heap descriptor compiler and O(1) decode

`crates/huesos-i2c-hid/src/descriptor.rs` compiles the device's own report
descriptor once, with fixed storage:

* `HidGlobalState` (usage page, report size/count, logical min/max, report ID),
  `Push`/`Pop` stack of depth 4, local usage list of 16;
* every `Input (0x81)`/`Feature (0xB1)` main item walks its usages and records
  a flat `FieldSlot { kind, report_id, contact_index, bit_offset, bit_len,
  flags, logical_min, logical_max }`;
* constant and array fields advance the bit offset but never consume a usage
  or a contact group (a 7-bit padding field must not shift the contact index);
* bounds: 32 fields, report IDs 0..=7, 5 contacts, 4096 bits per report.

`decode.rs` then does, per field, a shift/mask/sign-extension
(`start = report-ID byte + bit_offset`), assembles a `TouchFrame`, and applies
the device's own contact count. Runtime cost is independent of descriptor size
and of the number of HID tags.

`bring_up_touchpad()` compiles the descriptor, rejects non-touchpads, and when
`Input Mode` advertises logical maximum ≥ 3 writes feature report value 3
(Windows Precision Touchpad mode) via `SET_REPORT`. Mode 3 is what makes
real pads report per-contact `Tip Switch`/`Contact ID`/`Contact Count` instead
of a single mouse-like blob.

## 6. IOMMU gate and the non-DMA-master exception

`DeviceLease` now carries:

* `source` — `Pci` or `AcpiPlatform`;
* `requires_iommu` — kernel-enforced MMIO gate.

`Resource::is_mapping_allowed()` is consulted by `sys_resource_map`: a
lease-bound DMA master cannot map its registers until `attach_dma_range()` has
installed the hardware domain. Every PCI lease sets the flag by default, so
this is the normal path, not an opt-in. `revoke()`/`Drop` still synchronously
tear that domain down.

ACPI platform leases pass `requires_iommu = false` **only** for the polled
DesignWare path: the driver never enables the controller's DMA handshake, so
the device cannot issue DMA and the IVRS/DMAR entry for it (if any) is
irrelevant. If such a device ever becomes a DMA master, setting the flag makes
the kernel fail closed (`IommuBindFailed`) because no ACPI-HID→DeviceID
resolver exists yet. That is deliberate: no pretend isolation.

PCI leases created through `libcanvas::device_lease::create()` always set
`CREATE_FLAG_REQUIRE_IOMMU`. The gate is evaluated at map time, so `pci-manager`
may still mint `Mmio` before DriverManager attaches the `DmaPool`; drivers map
only after `resource:transfer-complete`, which is sent after the attach.

## 7. Pointer pipeline: integer 1-Euro, tap, scroll, inertia

`crates/huesos-touch` (new crate, `no_std`, `forbid(unsafe_code)`):

* `fixed` — Q16.16 mul/div with saturation, round-half-up conversion,
  `2π` constant;
* `one_euro` — one-pole low-pass with
  `alpha = 2π·f·dt / (1 + 2π·f·dt)`, adaptive cutoff
  `min_cutoff + beta·|dx_hat|`, `dt` clamped to 1–250 ms, first sample passes
  through (`pointer_default`: 100 Hz pad → 1 Hz at rest, 0.01 Hz per px/s,
  5 Hz speed estimator);
* `pipeline` — absolute→screen Q16.16 mapping, tap-to-click (≤ 220 ms,
  ≤ 12 px travel, synthetic press+release pair), two-finger scrolling
  (pixels per tick), and inertial scrolling with per-10 ms decay, all
  allocation-free;
* output is the existing five-byte `[b'm', buttons, dx, dy, wheel]` packet.

`driver-manager` now owns a `touchpad-host` channel from `init` and merges its
`'m'` packets into the same multiplexed mouse stream as USB HID, so the
terminal needs no changes.

### Interrupt-driven idle loop

When the device `_CRS` exposes an `Interrupt` (`0x89`) descriptor, `init`
mints the GSI under the platform lease and sends it in the grant label
(`resource:driver-host-touchpad:irq:<gsi>:1:true`). The driver creates
`Interrupt::create_gsi_from_resource()` and binds it to a private `Port`;
the idle loop then blocks in `wait_any()` for up to 10 scheduler ticks
(100 ms) instead of waking every 2 ms. Each wake drains the Port, calls
`acknowledge()` for level-triggered routes and reads up to 8 input reports;
a timeout performs one safety read so a coalesced or lost level IRQ cannot
stall the pointer. Without a usable IRQ (or if the bind fails) the driver
logs `polled mode` and keeps the 2 ms loop. Bus errors are retried and only
10 000 consecutive failures stop the driver.

The controller is still polled *inside* a transfer: `DW_apb_i2c` has no
per-report DMA, and this driver keeps the device a non-DMA platform master
(§6). "IRQ instead of polled IO" therefore applies to the idle/wake path,
not to the FIFO handshake of an individual register read.

## 8. Diagnostics

Driver markers (greppable):

```text
[driver-host:touchpad] DesignWare controller at 0x... len=0x... comp=0x44570140
[driver-host:touchpad] touchpad at 0x2c: contacts=5 precision=true irq=42
[driver-host:touchpad] interrupt mode gsi=42
[driver-host:touchpad] first input frame decoded
[driver-host:touchpad] device lease revoked; stopping
```

`init` logs the discovered window/address and why preparation failed
(`platform lease failed`, `leased MMIO mint failed`, `leased IRQ … mint
failed`). `driver-manager` logs `received I2C-HID touchpad stream from init`.

## 9. What is not done

* `GpioInt` (`0x8C`) descriptors are now parsed into `GpioIrq` (controller
  name hash, pin, trigger, polarity) and exported with the device. A touchpad
  whose data-ready line is a GPIO pin (the common laptop layout) has no `0x89`
  GSI, so init still passes no IRQ and the driver stays in `polled mode`.
  Driving the pin needs a GPIO/pinctrl stack, which does not exist yet; this
  is the next step for that layout.
* The DesignWare controller's own interrupt line is not used; transfer
  completion is still a bounded FIFO spin inside the driver.
* Report IDs above 7, array fields, and more than five contacts are outside
  the compiler's fixed bounds (they degrade to "field not found").
* ACPI-HID→IVRS DeviceID resolution (for genuinely DMA-capable platform
  devices) is future work; the gate fails closed today.
* The scanner pairs the first DesignWare controller with the first
  `PNP0C50` device. Multi-controller laptops with several HID devices may
  need `_DEP`/path pairing.

Companion documents: `docs/ACPI_RING3.md` (authority model),
`docs/IOMMU_VTD.md` (hardware domains), `docs/BATTERY_PNP0C0A.md` (the other
bug fixed in this PR).
