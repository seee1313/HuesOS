//! EC RAM map served by the `EcVm` model.
//!
//! PLACEHOLDER map: the offsets below are a documented stand-in so the
//! protocol, dynamics and damage-detection layers have concrete cells to
//! work against. The `ec_probe.py` sessions have landed (see the v1
//! "EC RAM map" section in `docs/EC_INFINIX_YL51A5.md`); this module is
//! replaced by the real Infinix YL51A5 map once the DSDT AML fields are
//! known — half-confirmed cell addresses would bake in wrong semantics.
//! Multi-byte cells are little-endian.

/// AC adapter present (0 = battery, 1 = AC).
pub const AC_PRESENT: u8 = 0x30;
/// Lid state (0 = closed, 1 = open).
pub const LID_STATE: u8 = 0x31;
/// CPU temperature, deci-Celsius, u16.
pub const TEMP_CPU: u8 = 0x32;
/// Fan PWM duty, 0..=255.
pub const FAN_PWM: u8 = 0x34;
/// Fan tachometer, RPM, u16.
pub const FAN_RPM: u8 = 0x36;
/// Battery status bits (see the `BAT_*` constants in the crate root).
pub const BAT_STATUS: u8 = 0x40;
/// Battery rate, signed mA (positive = discharge), i16.
pub const BAT_RATE: u8 = 0x42;
/// Remaining capacity, mAh, u16.
pub const BAT_REMAIN: u8 = 0x44;
/// Present voltage, mV, u16.
pub const BAT_VOLT: u8 = 0x46;
/// Design capacity, mAh, u16.
pub const BAT_DESIGN: u8 = 0x48;
/// Last full-charge capacity, mAh, u16.
pub const BAT_FULL: u8 = 0x4A;

/// Fan curve (deci-Celsius breakpoint -> PWM duty), ITE-style table.
pub const FAN_CURVE: [(u16, u8); 5] = [(450, 0), (550, 64), (650, 128), (750, 192), (850, 255)];

/// Scratch cells authorized for read/write round-trips by tests.
pub const SIM_SCRATCH: u8 = 0x20;
/// End of the authorized scratch range (inclusive).
pub const SIM_SCRATCH_END: u8 = 0x2F;

// --- ec-sim harness block (0xF0..=0xFE) --------------------------------
// Virtual-EC only: these cells exist solely in `ec_sim=1` boots so tests
// can audit the violation ledger and drive the world through the ordinary
// EC protocol. On the real ITE EC they are plain RAM; never write them.

/// Start of the sim harness block.
pub const SIM_BASE: u8 = 0xF0;
/// Violation ledger length, u16 LE (low byte).
pub const SIM_VIOLATION_COUNT: u8 = 0xF0;
/// Violation ledger length, u16 LE (high byte).
pub const SIM_VIOLATION_COUNT_HI: u8 = 0xF1;
/// Bitmask OR of observed `ViolationKind`s.
pub const SIM_VIOLATION_KINDS: u8 = 0xF2;
/// Write: scenario byte (bit0 AC, bit1 charging, bit2 lid, bits7:4 load/10).
pub const SIM_SCENARIO: u8 = 0xF4;
/// Write: inject an ACPI query event number.
pub const SIM_EVENT: u8 = 0xF5;
/// Reads as [`SIM_MAGIC_VALUE`] while the simulated EC serves the ports.
pub const SIM_MAGIC: u8 = 0xFE;
/// Value of [`SIM_MAGIC`] while the simulated EC is active.
pub const SIM_MAGIC_VALUE: u8 = 0xEC;

/// ACPI query event numbers the model raises (DSDT `\_Qxx` stand-ins).
pub const EVT_AC_CHANGE: u8 = 0x20;
/// Lid open/close event.
pub const EVT_LID: u8 = 0x21;
/// Thermal threshold crossing event.
pub const EVT_THERMAL: u8 = 0x22;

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
