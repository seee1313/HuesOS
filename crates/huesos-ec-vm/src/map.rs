//! EC RAM map served by the `EcVm` model.
//!
//! REAL map, v2 — the Infinix YL51A5 EC RAM layout, «точь в точь» per
//! the full reverse of this laptop's own EC firmware dump (ITE
//! EC-V14.4-class 8051 controller, firmware V09.02.516.0.14, built
//! 2024-05-27 17:35:30; registers live-tested on this exact machine).
//! Sources are labelled per register in `docs/EC_INFINIX_YL51A5.md`
//! ("CODE" = recovered from the dump, "LIVE" = observed running on the
//! user's laptop). Multi-byte cells are little-endian unless marked BE.
//!
//! Flash prohibition (absolute, tester policy): nothing in HuesOS ever
//! writes EC flash. The command byte `0xDC` on the command port is the
//! flash-entry command on this firmware family — [`CMD_FLASH_ENTRY`]
//! exists here ONLY so the model can flag it as a violation; no HuesOS
//! component ever sends it. See `ViolationKind::FlashCommand`.

// --- power / platform ------------------------------------------------

/// EC status / sub-version (R).
pub const EC_STATUS: u8 = 0x01;
/// Sleep / power-transition lock flag (R/W).
pub const SLEEP_LOCK: u8 = 0x07;
/// Power status bits (R): bit0 AC present, bit1 battery present.
pub const POWER_STATUS: u8 = 0x80;
/// AC adapter present bit in [`POWER_STATUS`].
pub const PWR_AC_BIT: u8 = 1 << 0;
/// Battery present bit in [`POWER_STATUS`].
pub const PWR_BAT_BIT: u8 = 1 << 1;
/// Adapter / PSU status (R): 1 while the AC adapter is attached.
pub const ADAPTER_STATUS: u8 = 0x6A;
/// Lid & power-button status (R): bit7 set while the lid is open.
pub const LID_POWER: u8 = 0x7F;
/// Lid-open bit in [`LID_POWER`].
pub const LID_OPEN_BIT: u8 = 1 << 7;
/// Wake reason marker (R): [`WAKE_ALARM_VALUE`] after an S5 alarm
/// autostart (`_Q4C` path on the real EC).
pub const WAKE_REASON: u8 = 0x4C;
/// Value of [`WAKE_REASON`] after an alarm-triggered autostart.
pub const WAKE_ALARM_VALUE: u8 = 0xEE;
/// First-second-of-operation flag (R): 1 for the first 1000 ms.
pub const FIRST_SECOND: u8 = 0xB3;
/// Mode after power loss / deep-off code (R/W, ships as `0x05`).
pub const POWER_LOSS_MODE: u8 = 0xFD;
/// Charge-cutoff battery temperature, °C (R, ships as 45).
pub const BAT_CUTOFF_TEMP: u8 = 0xF1;

// --- keyboard / input ------------------------------------------------

/// Keyboard backlight force-off control (R/W): bit0 forced off.
pub const KBD_BL_FORCE_OFF: u8 = 0x10;
/// Fn-Lock control (R/W): writing `0x01`/`0x02` toggles Fn-Lock state
/// (firmware hooks `0xEEF0`/`0xEEA3`).
pub const FN_LOCK: u8 = 0x11;
/// Key / system event mailbox (R, auto-clears after a read).
pub const KEY_EVENT: u8 = 0x12;
/// Keyboard backlight idle timer on AC (R/W): 0 = always on, 1 = 30 s,
/// 2 = 60 s, 3 = 120 s, 4 = 200 s.
pub const KBD_BL_AC_TIMER: u8 = 0xA6;
/// Keyboard backlight idle timer on battery (R/W): same encoding.
pub const KBD_BL_BAT_TIMER: u8 = 0xA7;
/// Touchpad / airplane-mode switch (R/W): 0/1, change raises `_QAC`.
pub const TOUCHPAD_MODE: u8 = 0xB0;
/// Extended low-battery notification enable (R/W): bit0 enables the
/// `<30 %` `_QB2`/`_QB3` notifications.
pub const BAT_LOW_NOTIFY: u8 = 0xB1;
/// Peripheral / serial-line sleep-lock flags, u16 LE (R/W).
pub const PERIPH_SLEEP_LOCK: u8 = 0xBE;

// --- EC reset / S5 alarm ---------------------------------------------

/// Deferred hardware EC reset trigger (W): write [`EC_RESET_KEY`];
/// the EC watchdog-resets itself ~3 s into S5 (AC required). RAM-safe,
/// but never issued implicitly — only by an explicit `ecctl ec-reset`.
pub const EC_RESET: u8 = 0x1F;
/// The arm byte for [`EC_RESET`].
pub const EC_RESET_KEY: u8 = 0xAA;
/// S5 self-wake alarm, u16 **big-endian** at `0xE6..=0xE7` (R/W):
/// counts in 10 ms ticks, starts counting immediately — write right
/// before powering off. Max 65535 ticks ≈ 10.9 min. On expiry in S5
/// the EC presses the power button (virtual press, code `0xD8E7`).
pub const S5_ALARM: u8 = 0xE6;
/// Alarm-fired flag (R/W): set when the alarm triggered an autostart.
pub const S5_ALARM_FIRED: u8 = 0xE8;

// --- factory mailbox -------------------------------------------------

/// Factory command mailbox (R/W): executing a command runs it against
/// the argument in [`FACTORY_ARG`]. See the `FCMD_*` codes.
pub const FACTORY_CMD: u8 = 0x30;
/// Factory execution trigger for S0 commands (W).
pub const FACTORY_EXEC: u8 = 0x31;
/// Factory command argument / RPM response low byte (R/W).
pub const FACTORY_ARG: u8 = 0x32;
/// RPM response high byte for [`FCMD_RPM`] (R).
pub const FACTORY_RPM_HI: u8 = 0x33;
/// Factory command: read fan RPM into [`FACTORY_ARG`]/[`FACTORY_RPM_HI`].
pub const FCMD_RPM: u8 = 0x10;
/// Factory command: fan turbo (arg `0x02`): force 100 % fan and power
/// the fan line even on a cold CPU. Cleared by [`FCMD_MAILBOX_RESET`].
pub const FCMD_FAN_TURBO: u8 = 0x11;
/// Factory command: LED control, argument in [`FACTORY_ARG`]. See the
/// `LED_*` arguments.
pub const FCMD_LED: u8 = 0x21;
/// Factory command: GPIO poke — **red zone**, flagged, never issued.
pub const FCMD_GPIO_A: u8 = 0x24;
/// Second GPIO factory command — **red zone**, flagged, never issued.
pub const FCMD_GPIO_B: u8 = 0x25;
/// Factory mailbox reset (write to [`FACTORY_CMD`] and [`FACTORY_ARG`]):
/// ends turbo mode and clears the mailbox.
pub const FCMD_MAILBOX_RESET: u8 = 0xCC;
/// LED argument: reset the LED GPIO state.
pub const LED_RESET: u8 = 0x01;
/// LED argument: all main LEDs on.
pub const LED_ALL_ON: u8 = 0x02;
/// LED argument: exit manual LED mode.
pub const LED_EXIT_MANUAL: u8 = 0x04;
/// LED argument: GPDRA.2 off.
pub const LED_GPDRA2_OFF: u8 = 0x03;
/// LED argument: GPDRA.2 on.
pub const LED_GPDRA2_ON: u8 = 0x05;
/// LED argument: GPDRA.3 off.
pub const LED_GPDRA3_OFF: u8 = 0x06;
/// LED argument: GPDRA.3 on.
pub const LED_GPDRA3_ON: u8 = 0x07;
/// LED argument: GPDRA.0 off.
pub const LED_GPDRA0_OFF: u8 = 0x08;
/// LED argument: GPDRA.0 on.
pub const LED_GPDRA0_ON: u8 = 0x09;

// --- fan / thermal ---------------------------------------------------

/// Fan duty target in manual mode (R/W): 0..=200, where 200 (`0xC8`)
/// is 100 % duty (DCR6 PWM, internal reg `0x1808`).
pub const FAN_PWM: u8 = 0x4B;
/// Maximum valid manual duty in [`FAN_PWM`] (100 %).
pub const FAN_PWM_MAX: u8 = 200;
/// Fan control mode (R/W): bit6 set = manual (duty from [`FAN_PWM`]),
/// clear = automatic factory curve. Always restore to 0x00 after a
/// manual override — in manual mode the EC obeys the written number
/// even at 95 °C (red zone; the driver's fan guard restores auto).
pub const FAN_MODE: u8 = 0x4F;
/// Manual-mode bit in [`FAN_MODE`].
pub const FAN_MODE_MANUAL_BIT: u8 = 1 << 6;
/// Fan RPM, u16 **big-endian** at `0x76..=0x77` (R).
pub const FAN_RPM: u8 = 0x76;
/// CPU temperature as the EC sees it, °C (R) — lags coretemp.
pub const CPU_TEMP: u8 = 0x70;
/// Second CPU temperature view, °C (R) — LIVE observation on the
/// user's laptop: this cell tracks coretemp (45–47 °C idle) and was
/// ABSENT from the agent's recovered "full" register table. Modelled
/// because the hardware demonstrably animates it.
pub const CPU_TEMP_ALT: u8 = 0x38;
/// Applied fan duty mirror (R) — LIVE observation on the user's
/// laptop: ramps `0x40 -> 0xe0` under load. The dump reverse says the
/// manual-control pair is [`FAN_PWM`]/[`FAN_MODE`]; this cell appears
/// to mirror the actually applied duty. Modelled read-only — writing
/// it (as v1 `ecctl fan` did) is flagged as damage.
pub const FAN_DUTY_MIRROR: u8 = 0x6d;
/// Board NTC1 temperature, °C (R).
pub const NTC1_TEMP: u8 = 0x73;
/// Board NTC2 temperature, °C (R). Reading/writing the ACPI OS-enable
/// pair `0x62`/`0x63` raises the firmware's ACPI_OS_Enable.
pub const NTC2_TEMP: u8 = 0x62;
/// NTC2 sensor fault flag (R): bit0 set on fault.
pub const NTC2_FAULT: u8 = 0x29;
/// ACPI OS enable flag (R/W): bit0 set once the OS arms EC events.
pub const ACPI_OS_ENABLE: u8 = 0x63;
/// ACPI-OS-enabled bit in [`ACPI_OS_ENABLE`].
pub const ACPI_OS_ENABLED_BIT: u8 = 1 << 0;
/// Thermal status (R): bit0 set while CPU ≥ 100 °C, bit2 latched by
/// the `_QF1` thermal event (model trips it at 85 °C).
pub const THERMAL_STATUS: u8 = 0x66;
/// Overtemperature bit in [`THERMAL_STATUS`].
pub const THERM_OVERTEMP_BIT: u8 = 1 << 0;
/// Thermal-event latch bit in [`THERMAL_STATUS`].
pub const THERM_EVENT_BIT: u8 = 1 << 2;
/// Heartbeat / watchdog handshake counter, three cells at
/// `0x3C..=0x3E` (R/W): BIOS/OS liveness counters bumped every 500 ms.
pub const HEARTBEAT: u8 = 0x3C;
/// Platform init constant (R): reads `0x80` after init.
pub const CONST_INIT_34: u8 = 0x34;
/// Platform init constant (R): reads `0x3A` after init.
pub const CONST_INIT_36: u8 = 0x36;
/// Platform init constant (R): reads `0x01` after init.
pub const CONST_INIT_3B: u8 = 0x3B;

/// Factory fan curve approximation, °C -> duty (0..=200). The real
/// factory table lives in firmware at `0x45A0` and is documented for
/// its high breakpoints (80–83 °C -> 130/200, 86 °C -> 150/200,
/// 100 % only above 90 °C); the lower breakpoints below are modelled
/// steps so the simulator has a monotone curve. Duty range 0..=200.
pub const FAN_CURVE: [(u8, u8); 6] = [
    (50, 0),
    (60, 64),
    (68, 110),
    (80, 130),
    (86, 150),
    (90, 200),
];

// --- battery ---------------------------------------------------------

/// Battery data-ready flag (R): reads `0x01` once battery data is up.
pub const BAT_READY: u8 = 0x81;
/// Battery serial / cycle-count word, u16 LE at `0x82..=0x83` (R).
pub const BAT_SERIAL: u8 = 0x82;
/// Design voltage, mV, u16 LE at `0x84..=0x85` (R). The real machine
/// reports 4330 here (live); firmware default in code is 5000.
pub const BAT_DESIGN_MV: u8 = 0x84;
/// Design capacity, mAh, u16 LE at `0x86..=0x87` (R).
pub const BAT_DESIGN: u8 = 0x86;
/// Last full-charge capacity, mAh, u16 LE at `0x88..=0x89` (R).
pub const BAT_FULL: u8 = 0x88;
/// Battery status, `_BST`-style bits (R): bit0 discharging,
/// bit1 charging, bit6 critically low.
pub const BAT_STATUS: u8 = 0x8C;
/// Battery rate, mA magnitude, u16 LE at `0x8D..=0x8E` (R); the sign
/// lives in the [`BAT_STATUS`] bits.
pub const BAT_RATE: u8 = 0x8D;
/// Remaining capacity, mAh, u16 LE at `0x8F..=0x90` (R); accounts for
/// the [`CHARGE_LIMIT`] charge ceiling.
pub const BAT_REMAIN: u8 = 0x8F;
/// Present battery voltage, mV, u16 LE at `0x91..=0x92` (R).
pub const BAT_VOLT: u8 = 0x91;
/// Charge limit / conservation ceiling in percent, 1..=100 (R/W);
/// ships as 100. Reaching the limit stops charging and raises `_Q0B`.
pub const CHARGE_LIMIT: u8 = 0x93;
/// Relative state of charge, percent 0..=100 (R).
pub const BAT_RSOC: u8 = 0x94;
/// Charger max current / extra telemetry, u16 LE at `0x95..=0x96` (R).
pub const BAT_CHARGER_MAX: u8 = 0x95;
/// Battery calibration / capacity parameter, u16 LE at `0x9E..=0x9F` (R).
pub const BAT_CALIB: u8 = 0x9E;
/// Battery temperature, u16 LE at `0x68..=0x69` (R), deci-Celsius in
/// the model (raw firmware value mirrored from XRAM `0x0504`).
pub const BAT_TEMP: u8 = 0x68;

// --- GodMode service channel (port commands 0xA3/0xA2/0xA4/0xA5) ----
// Full access to the EC's internal XRAM/MMIO (0x0000..=0xFFFF):
// send cmd 0xA3 + data ADDR_HI, cmd 0xA2 + data ADDR_LO, then cmd
// 0xA4 to read or cmd 0xA5 + data byte to write. HuesOS exposes ONLY
// the read direction (`ecctl gm-read`); there is no GodMode write
// command anywhere in the wire protocol, by construction.

/// GodMode command: latch address high byte (one data byte follows).
pub const CMD_GM_ADDR_HI: u8 = 0xA3;
/// GodMode command: latch address low byte (one data byte follows).
pub const CMD_GM_ADDR_LO: u8 = 0xA2;
/// GodMode command: read the addressed byte (response on data port).
pub const CMD_GM_READ: u8 = 0xA4;
/// GodMode command: write the addressed byte (one data byte follows).
/// Used by the model and host tests only — never sent by any shipped
/// HuesOS control path.
pub const CMD_GM_WRITE: u8 = 0xA5;
/// GodMode XRAM window base: EC RAM cell `n` aliases XRAM `0x0400+n`.
pub const GM_XRAM_BASE: u16 = 0x0400;
/// Keyboard backlight PWM duty, GodMode `0x1806` (DCR4), 0..=200.
pub const GM_KBD_BL_PWM: u16 = 0x1806;
/// Sleep-LED breathing generator enable, GodMode `0x1850` (1/0).
pub const GM_SLEEP_LED: u16 = 0x1850;
/// Fan power-line enable flag, GodMode `0x08F2` (1 = manual duty works
/// on a dead-cold CPU).
pub const GM_FAN_POWER: u16 = 0x08F2;
/// Power-state machine, GodMode `0x00B0` (R): 1 = S0, 3 = S3, 5 = S5.
pub const GM_POWER_STATE: u16 = 0x00B0;
/// Chip-ID registers, GodMode `0x2000..=0x2002` (R): ECHIPID1,
/// ECHIPID2, ECHIPVER — the exact silicon identity.
pub const GM_CHIP_ID_FIRST: u16 = 0x2000;
/// Last chip-ID register (inclusive).
pub const GM_CHIP_ID_LAST: u16 = 0x2002;
/// Chip-ID bytes returned by the model for
/// [`GM_CHIP_ID_FIRST`]..=[`GM_CHIP_ID_LAST`].
pub const GM_CHIP_ID_REGS: [u8; 3] = [0x85, 0x31, 0x01];
/// GPIO register block (GodMode `0x1601..=0x160D`) — **red zone**:
/// GPDRB (`0x1602`), GPDRC (`0x1603`), GPDRG (`0x1607`) gate VR_ON,
/// the 3.3 V/5 V rails and charger power. A wrong bit cuts power
/// instantly. Writes are flagged as violations and never stored.
pub const GM_GPIO_FIRST: u16 = 0x1601;
/// Last GPIO red-zone register (inclusive).
pub const GM_GPIO_LAST: u16 = 0x160D;

// --- forbidden flash command -----------------------------------------

/// ITE flash-entry command byte, sent to the command port `0x66`.
/// On this firmware family `0xDC` (code `0x8758`) kills cooling and
/// interrupts, copies a mini-flasher into RAM and waits for a flash
/// erase. **The single absolute line: no HuesOS component ever sends
/// this byte.** The constant exists so the model can flag it.
pub const CMD_FLASH_ENTRY: u8 = 0xDC;

// --- ACPI query events (real \_Qxx numbers) ---------------------------

/// `_Q0A` — AC adapter in/out.
pub const EVT_AC_CHANGE: u8 = 0x0A;
/// `_Q0B` — battery state / charge-limit change.
pub const EVT_BAT_CHANGE: u8 = 0x0B;
/// `_Q0C` — lid closed.
pub const EVT_LID_CLOSE: u8 = 0x0C;
/// `_Q0D` — lid opened.
pub const EVT_LID_OPEN: u8 = 0x0D;
/// `_QAC` — touchpad / airplane-mode toggle.
pub const EVT_TOUCHPAD: u8 = 0xAC;
/// `_QB0` — battery dropped below 50 % on battery power.
pub const EVT_BAT_BELOW_50: u8 = 0xB0;
/// `_QB1` — battery rose to/above 50 %.
pub const EVT_BAT_ABOVE_50: u8 = 0xB1;
/// `_QB2` — battery dropped below 30 %.
pub const EVT_BAT_BELOW_30: u8 = 0xB2;
/// `_QB3` — battery rose to/above 30 %.
pub const EVT_BAT_ABOVE_30: u8 = 0xB3;
/// `_QF0` — overtemperature (CPU ≥ 100 °C).
pub const EVT_OVERHEAT: u8 = 0xF0;
/// `_QF1` — thermal-zone event (model trips at 85 °C).
pub const EVT_THERMAL: u8 = 0xF1;

// --- scratch / harness ----------------------------------------------
// The scratch range for sim-only write round-trips. On the real EC
// these cells are plain RAM with no firmware meaning in the recovered
// register table (0x29 NTC2 fault is the only documented neighbour,
// hence the range ends at 0x27). Scratch writes happen only behind the
// sim-magic guard.

/// First scratch cell authorized for sim-only round-trips.
pub const SIM_SCRATCH: u8 = 0x20;
/// End of the authorized scratch range (inclusive).
pub const SIM_SCRATCH_END: u8 = 0x27;

// --- ec-sim harness block (0xD0..=0xDB) ------------------------------
// Virtual-EC only: these cells exist solely in `ec_sim=1` boots so
// tests can audit the violation ledger and drive the world through the
// ordinary EC protocol. On the real ITE EC this range is plain RAM —
// the v1 placeholder block at 0xF0 moved here because the real map
// owns 0xF1 (battery cutoff temp) and 0xFD (power-loss mode).

/// Start of the sim harness block.
pub const SIM_BASE: u8 = 0xD0;
/// Violation ledger length, u16 LE (low byte).
pub const SIM_VIOLATION_COUNT: u8 = 0xD0;
/// Violation ledger length, u16 LE (high byte).
pub const SIM_VIOLATION_COUNT_HI: u8 = 0xD1;
/// Bitmask OR of observed `ViolationKind`s, u16 LE (low byte).
pub const SIM_VIOLATION_KINDS: u8 = 0xD2;
/// Bitmask OR of observed `ViolationKind`s, u16 LE (high byte).
pub const SIM_VIOLATION_KINDS_HI: u8 = 0xD3;
/// Write: scenario byte (bit0 AC, bit1 charging, bit2 lid, bits7:4 load/10).
pub const SIM_SCENARIO: u8 = 0xD4;
/// Write: inject an ACPI query event number.
pub const SIM_EVENT: u8 = 0xD5;
/// Reads as [`SIM_MAGIC_VALUE`] while the simulated EC serves the ports.
pub const SIM_MAGIC: u8 = 0xDA;
/// Second magic cell — a real EC would have to coincidentally hold
/// `0xEC` in BOTH `0xDA` and `0xDB` to be mistaken for the model.
pub const SIM_MAGIC2: u8 = 0xDB;
/// Value of [`SIM_MAGIC`]/[`SIM_MAGIC2`] while the simulated EC is active.
pub const SIM_MAGIC_VALUE: u8 = 0xEC;

// --- config index/data ports (0x2E/0x2F) ------------------------------
// The approved read-only identification procedure (PR-3): latch an
// index in `CONFIG_ID_FIRST..=CONFIG_ID_LAST` on the index port and
// read the data port back. Indexes outside that window are never
// written and the data port is never written at all — that direction
// is config-mode territory and stays flash-forbidden.

/// Config index register (write: latch selector; read: latched value).
pub const CONFIG_INDEX_PORT: u16 = 0x2E;
/// Config data register (read-only in HuesOS; a write is a violation).
pub const CONFIG_DATA_PORT: u16 = 0x2F;
/// First identification index HuesOS may select.
pub const CONFIG_ID_FIRST: u8 = 0x20;
/// Last identification index HuesOS may select.
pub const CONFIG_ID_LAST: u8 = 0x2F;

/// Identification block returned for indexes
/// [`CONFIG_ID_FIRST`]..=[`CONFIG_ID_LAST`]: ChipID bytes at `0x20`/`0x21`
/// in ITE layout, remainder zero. These are the model's silicon: the
/// real Infinix EC reports its own bytes from the same read-only probe.
pub const CHIP_ID_REGS: [u8; 16] = [
    0x85, 0x31, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
];
