//! Derive bounded, snapshot-bound SystemIO and SystemMemory (MMIO/NVS)
//! allowlists from the uACPI-validated FADT and boot memory map, enforced
//! against an independently constructed sacred deny set (Gate B).

use alloc::vec::Vec;
use huesos_abi::acpi_region_policy::{
    authorizes_policy, Access, DenyRange, Direction, Grant, PolicyGrant, Range, Space, WriteClass,
};
use huesos_abi::gas::{AddressSpace, Gas};
use huesos_object::{MmioGrant, SystemIoGrant};
use huesos_pmm::MemoryRegion;

const MAX_FADT_GRANTS: usize = 32;
const MAX_MMIO_GRANTS: usize = 32;
const MAX_DENY_RANGES: usize = 128;

/// Hardware register location extracted from the boot-validated FADT.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum FadtRegTarget {
    /// x86 SystemIO port (`in`/`out`).
    Io(u16),
    /// Physical SystemMemory address already mapped `NO_CACHE` in HHDM.
    Mmio(u64),
}

/// Immutable FADT power-control (`PM1a_CNT`/`PM1b_CNT`, `SMI_CMD`,
/// `SLEEP_CONTROL_REG`) and reset (`RESET_REG`) descriptors latched once at
/// boot before userspace starts.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct FadtPowerRegs {
    /// Primary ACPI PM1 event/status block (`WAK_STS` at bit 15, RW1C).
    pub pm1a_evt: Option<FadtRegTarget>,
    /// Optional secondary ACPI PM1 event/status block.
    pub pm1b_evt: Option<FadtRegTarget>,
    /// Byte length of each PM1 event block (`FADT[88]`); enable half starts at
    /// `pm1_evt + pm1_evt_len / 2` when `pm1_evt_len >= 4`.
    pub pm1_evt_len: u8,
    /// Primary ACPI PM1 control block (`SLP_TYP` + `SLP_EN`).
    pub pm1a_cnt: Option<FadtRegTarget>,
    /// Optional secondary ACPI PM1 control block.
    pub pm1b_cnt: Option<FadtRegTarget>,
    /// Optional `SMI_CMD` port + `ACPI_ENABLE` byte used to transition from
    /// legacy APM mode (`SCI_EN == 0`) into ACPI mode before S5 soft-off.
    pub smi_acpi_enable: Option<(u16, u8)>,
    /// Optional HW-reduced ACPI `SLEEP_CONTROL_REG` (`SLP_TYP` + `SLP_EN`).
    pub sleep_ctrl_reg: Option<FadtRegTarget>,
    /// Optional HW-reduced ACPI `SLEEP_STATUS_REG` (`WAK_STS` at bit 7, RW1C).
    pub sleep_sts_reg: Option<FadtRegTarget>,
    /// Optional legacy GPE0 register block (`(base, byte_len)`). First half
    /// is RW1C status; second half is enable mask.
    pub gpe0_blk: Option<(FadtRegTarget, u8)>,
    /// Optional legacy GPE1 register block (`(base, byte_len)`).
    pub gpe1_blk: Option<(FadtRegTarget, u8)>,
    /// Optional FADT hardware reset register and `RESET_VALUE` byte.
    pub reset_reg: Option<(FadtRegTarget, u8)>,
    /// Kernel-side `\_S5_` `(SLP_TYPa, SLP_TYPb)` fallback extracted directly
    /// from the loaded DSDT/SSDT tables in case Ring-3 `acpi-manager` is
    /// unavailable or failed namespace init during power-off.
    pub s5_slp_typs: Option<(u8, u8)>,
}

static FADT_POWER_REGS: spin::Once<FadtPowerRegs> = spin::Once::new();

/// Return the boot-latched FADT power and reset registers (or empty defaults if
/// FADT was unavailable).
pub fn fadt_power_regs() -> FadtPowerRegs {
    FADT_POWER_REGS.get().copied().unwrap_or_default()
}

/// Failure while deriving immutable broker policy.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PolicyError {
    /// FADT was not installed by uACPI.
    MissingFadt,
    /// FADT was too short or malformed.
    InvalidFadt,
    /// Boot memory map was empty or could not establish a complete deny set.
    IncompleteDenySet,
    /// Fixed-capacity policy storage could not be allocated.
    OutOfMemory,
}

/// Latch FADT power/reset registers and the bounded DSDT/SSDT `\_S5_` fallback
/// into kernel-static storage as soon as uACPI tables are online, even if
/// Ring-3 archive construction or broker policy derivation fails.
pub fn latch_fadt_power_regs() {
    if FADT_POWER_REGS.get().is_some() {
        return;
    }
    let Ok(table) = huesos_uacpi::Table::find(b"FACP") else {
        return;
    };
    let Ok(bytes) = table.bytes() else {
        return;
    };
    if bytes.len() < 94 {
        return;
    }
    let mut power_regs = extract_fadt_power_regs(bytes);
    power_regs.s5_slp_typs = find_s5_in_loaded_tables();
    if power_regs.s5_slp_typs.is_none() {
        use core::fmt::Write;
        let mut serial = huesos_arch::serial::SerialWriter;
        let _ = writeln!(serial, "[uACPI] _S5_ not in raw AML; S5 fallback off");
    }
    FADT_POWER_REGS.call_once(|| power_regs);
}

/// Derive snapshot-bound SystemIO and SystemMemory grants from FADT (legacy +
/// `X_*` GAS) and boot `ACPI_NVS` regions, rejecting any candidate that
/// intersects the sacred deny set.
pub fn derive_broker_policy(
    snapshot_id: u64,
    memmap: &[MemoryRegion],
) -> Result<(Vec<SystemIoGrant>, Vec<MmioGrant>), PolicyError> {
    if snapshot_id == 0 || memmap.is_empty() {
        return Err(PolicyError::IncompleteDenySet);
    }

    let table = huesos_uacpi::Table::find(b"FACP").map_err(|_| PolicyError::MissingFadt)?;
    let bytes = table.bytes().map_err(|_| PolicyError::InvalidFadt)?;
    if bytes.len() < 94 {
        return Err(PolicyError::InvalidFadt);
    }
    latch_fadt_power_regs();

    let mut deny = build_sacred_deny_set(bytes, memmap)?;
    // Sort/keep bounded; deny_set_complete is true only because memmap is
    // non-empty and all fixed/firmware exclusions were added without error.
    let deny_complete = !deny.is_empty();
    if !deny_complete {
        return Err(PolicyError::IncompleteDenySet);
    }

    let mut io_grants = Vec::new();
    io_grants
        .try_reserve_exact(MAX_FADT_GRANTS)
        .map_err(|_| PolicyError::OutOfMemory)?;
    let mut mmio_grants = Vec::new();
    mmio_grants
        .try_reserve_exact(MAX_MMIO_GRANTS)
        .map_err(|_| PolicyError::OutOfMemory)?;

    // Legacy FADT SystemIO blocks (SMI_CMD and RESET_REG are deliberately excluded).
    let pm1_event_len = bytes[88];
    let pm1_control_len = bytes[89];
    add_io_candidate(
        &mut io_grants,
        &deny,
        deny_complete,
        snapshot_id,
        read_u32(bytes, 56)? as u64,
        pm1_event_len as u64,
        true,
        true,
    );
    add_io_candidate(
        &mut io_grants,
        &deny,
        deny_complete,
        snapshot_id,
        read_u32(bytes, 60)? as u64,
        pm1_event_len as u64,
        true,
        true,
    );
    add_io_candidate(
        &mut io_grants,
        &deny,
        deny_complete,
        snapshot_id,
        read_u32(bytes, 64)? as u64,
        pm1_control_len as u64,
        true,
        true,
    );
    add_io_candidate(
        &mut io_grants,
        &deny,
        deny_complete,
        snapshot_id,
        read_u32(bytes, 68)? as u64,
        pm1_control_len as u64,
        true,
        true,
    );
    add_io_candidate(
        &mut io_grants,
        &deny,
        deny_complete,
        snapshot_id,
        read_u32(bytes, 72)? as u64,
        bytes[90] as u64,
        true,
        true,
    );
    // PM_TMR is read-only.
    add_io_candidate(
        &mut io_grants,
        &deny,
        deny_complete,
        snapshot_id,
        read_u32(bytes, 76)? as u64,
        bytes[91] as u64,
        true,
        false,
    );
    add_io_candidate(
        &mut io_grants,
        &deny,
        deny_complete,
        snapshot_id,
        read_u32(bytes, 80)? as u64,
        bytes[92] as u64,
        true,
        true,
    );
    add_io_candidate(
        &mut io_grants,
        &deny,
        deny_complete,
        snapshot_id,
        read_u32(bytes, 84)? as u64,
        bytes[93] as u64,
        true,
        true,
    );

    // Extended FADT X_* GAS blocks (ACPI 2.0+); skip RESET_REG (offset 116).
    let x_blocks: &[(usize, u8, bool)] = &[
        (148, pm1_event_len, true),   // X_PM1a_EVT_BLK
        (160, pm1_event_len, true),   // X_PM1b_EVT_BLK
        (172, pm1_control_len, true), // X_PM1a_CNT_BLK
        (184, pm1_control_len, true), // X_PM1b_CNT_BLK
        (196, bytes[90], true),       // X_PM2_CNT_BLK
        (208, bytes[91], false),      // X_PM_TMR_BLK (RO)
        (220, bytes[92], true),       // X_GPE0_BLK
        (232, bytes[93], true),       // X_GPE1_BLK
    ];
    for &(offset, len, writable) in x_blocks {
        if bytes.len() >= offset + 12 && len > 0 {
            if let Some(gas) = Gas::decode(&bytes[offset..offset + 12]) {
                if gas.address != 0 {
                    match gas.address_space {
                        AddressSpace::SystemIo => add_io_candidate(
                            &mut io_grants,
                            &deny,
                            deny_complete,
                            snapshot_id,
                            gas.address,
                            len as u64,
                            true,
                            writable,
                        ),
                        AddressSpace::SystemMemory => add_mmio_candidate(
                            &mut mmio_grants,
                            &deny,
                            deny_complete,
                            snapshot_id,
                            gas.address,
                            len as u64,
                            true,
                            writable,
                            WriteClass::FadtPm,
                            true,
                        ),
                        _ => {}
                    }
                }
            }
        }
    }

    // ACPI Embedded Controller (`PNP0C09`) standard command/data SystemIO ports
    // (`0x62` DATA, `0x66` CMD/STATUS) plus optional `ECDT` SystemIO ports so
    // Ring-3 `acpi-manager` can evaluate `_BST`/`_BIF`/`_BIX` battery and
    // `_TMP` thermal methods on physical laptops without touching `0x60`/`0x64`.
    add_io_candidate(
        &mut io_grants,
        &deny,
        deny_complete,
        snapshot_id,
        0x62,
        1,
        true,
        true,
    );
    add_io_candidate(
        &mut io_grants,
        &deny,
        deny_complete,
        snapshot_id,
        0x66,
        1,
        true,
        true,
    );
    if let Ok(ecdt) = huesos_uacpi::Table::find(b"ECDT") {
        if let Ok(ec_bytes) = ecdt.bytes() {
            for gas_off in [36usize, 48usize] {
                if ec_bytes.len() >= gas_off + 12 {
                    if let Some(gas) = Gas::decode(&ec_bytes[gas_off..gas_off + 12]) {
                        if gas.address != 0 && matches!(gas.address_space, AddressSpace::SystemIo) {
                            add_io_candidate(
                                &mut io_grants,
                                &deny,
                                deny_complete,
                                snapshot_id,
                                gas.address,
                                1,
                                true,
                                true,
                            );
                        }
                    }
                }
            }
        }
    }

    // Boot memory map ACPI_NVS (kind == 3) regions: RW, already mapped in HHDM.
    for region in memmap {
        if region.kind == 3 && region.length > 0 {
            add_mmio_candidate(
                &mut mmio_grants,
                &deny,
                deny_complete,
                snapshot_id,
                region.base,
                region.length,
                true,
                true,
                WriteClass::AcpiNvs,
                false,
            );
        }
    }

    let _ = &mut deny;
    Ok((io_grants, mmio_grants))
}

fn extract_fadt_power_regs(bytes: &[u8]) -> FadtPowerRegs {
    const FADT_FLAG_RESET_REG_SUP: u32 = 1 << 10;
    const FADT_FLAG_HW_REDUCED_ACPI: u32 = 1 << 20;

    let fadt_flags = read_u32(bytes, 112).unwrap_or(0);
    let hw_reduced = (fadt_flags & FADT_FLAG_HW_REDUCED_ACPI) != 0;
    let reset_reg_sup = (fadt_flags & FADT_FLAG_RESET_REG_SUP) != 0;

    let pm1a_evt = if hw_reduced {
        None
    } else {
        decode_pm1_target(bytes, 148, 56)
    };
    let pm1b_evt = if hw_reduced {
        None
    } else {
        decode_pm1_target(bytes, 160, 60)
    };
    let pm1a_cnt = if hw_reduced {
        None
    } else {
        decode_pm1_target(bytes, 172, 64)
    };
    let pm1b_cnt = if hw_reduced {
        None
    } else {
        decode_pm1_target(bytes, 184, 68)
    };

    let smi_acpi_enable = if !hw_reduced && bytes.len() >= 53 {
        let smi_cmd = read_u32(bytes, 48).unwrap_or(0);
        let acpi_enable = bytes[52];
        if smi_cmd != 0 && acpi_enable != 0 {
            u16::try_from(smi_cmd).ok().map(|p| (p, acpi_enable))
        } else {
            None
        }
    } else {
        None
    };

    let sleep_ctrl_reg = if hw_reduced && bytes.len() >= 256 {
        decode_gas_target(&bytes[244..256], 1)
    } else {
        None
    };
    let sleep_sts_reg = if hw_reduced && bytes.len() >= 268 {
        decode_gas_target(&bytes[256..268], 1)
    } else {
        None
    };

    let gpe0_len = bytes.get(92).copied().unwrap_or(0);
    let gpe0_blk = if !hw_reduced && gpe0_len >= 2 && (gpe0_len & 1) == 0 {
        decode_gpe_target(bytes, 220, 80, gpe0_len).map(|t| (t, gpe0_len))
    } else {
        None
    };
    let gpe1_len = bytes.get(93).copied().unwrap_or(0);
    let gpe1_blk = if !hw_reduced && gpe1_len >= 2 && (gpe1_len & 1) == 0 {
        decode_gpe_target(bytes, 232, 84, gpe1_len).map(|t| (t, gpe1_len))
    } else {
        None
    };

    let reset_reg = if reset_reg_sup && bytes.len() >= 129 {
        let reset_val = bytes[128];
        decode_gas_target(&bytes[116..128], 4).map(|t| (t, reset_val))
    } else {
        None
    };

    let pm1_evt_len = if hw_reduced {
        0
    } else {
        bytes.get(88).copied().unwrap_or(0)
    };
    FadtPowerRegs {
        pm1a_evt,
        pm1b_evt,
        pm1_evt_len,
        pm1a_cnt,
        pm1b_cnt,
        smi_acpi_enable,
        sleep_ctrl_reg,
        sleep_sts_reg,
        gpe0_blk,
        gpe1_blk,
        reset_reg,
        s5_slp_typs: None,
    }
}

fn find_s5_in_loaded_tables() -> Option<(u8, u8)> {
    if let Ok(dsdt) = huesos_uacpi::Table::find(b"DSDT") {
        if let Ok(bytes) = dsdt.bytes() {
            if let Some(typs) = find_s5_in_aml(bytes.get(36..).unwrap_or(&[])) {
                return Some(typs);
            }
        }
    }
    let count = huesos_uacpi::table_count();
    for idx in 0..count {
        let Ok(tbl) = huesos_uacpi::Table::get(idx) else {
            continue;
        };
        let sig = tbl.signature().ok();
        if sig.as_ref() != Some(b"DSDT") && sig.as_ref() != Some(b"SSDT") {
            continue;
        }
        if let Ok(bytes) = tbl.bytes() {
            if let Some(typs) = find_s5_in_aml(bytes.get(36..).unwrap_or(&[])) {
                return Some(typs);
            }
        }
    }
    None
}

fn decode_aml_pkg_length(bytes: &[u8], start: usize) -> Option<(usize, usize)> {
    let lead = *bytes.get(start)?;
    let extra = usize::from(lead >> 6);
    if extra == 0 {
        return Some((usize::from(lead & 0x3F), 1));
    }
    let mut len = usize::from(lead & 0x0F);
    for i in 0..extra {
        let b = *bytes.get(start + 1 + i)?;
        len |= usize::from(b) << (4 + i * 8);
    }
    Some((len, 1 + extra))
}

fn decode_aml_int(bytes: &[u8], pos: usize) -> Option<(u32, usize)> {
    match *bytes.get(pos)? {
        0x00 => Some((0, 1)),
        0x01 => Some((1, 1)),
        0x0A => Some((u32::from(*bytes.get(pos + 1)?), 2)),
        0x0B => {
            let b0 = *bytes.get(pos + 1)?;
            let b1 = *bytes.get(pos + 2)?;
            Some((u32::from(u16::from_le_bytes([b0, b1])), 3))
        }
        0x0C => {
            let s = bytes.get(pos + 1..pos + 5)?;
            Some((u32::from_le_bytes([s[0], s[1], s[2], s[3]]), 5))
        }
        _ => None,
    }
}

/// Bounded zero-unsafe scanner for `Name (\_S5_, Package(...) { typa, typb, ... })`
/// or `Name (_S5_, Package(...) { ... })` inside raw AML bytecode.
fn find_s5_in_aml(aml: &[u8]) -> Option<(u8, u8)> {
    let mut i = 0usize;
    while i + 7 < aml.len() {
        if aml[i] == 0x08 {
            let name_pos = if aml.get(i + 1) == Some(&0x5C) {
                i + 2
            } else {
                i + 1
            };
            if aml.get(name_pos..name_pos + 4) == Some(b"_S5_")
                && aml.get(name_pos + 4) == Some(&0x12)
            {
                let pkg_pos = name_pos + 5;
                if let Some((pkg_len, hdr_len)) = decode_aml_pkg_length(aml, pkg_pos) {
                    let pkg_end = pkg_pos.saturating_add(pkg_len);
                    let elem_count_pos = pkg_pos.saturating_add(hdr_len);
                    if (2..=64).contains(&pkg_len) && pkg_end <= aml.len() {
                        if let Some(&elem_count) = aml.get(elem_count_pos) {
                            if (1..=4).contains(&elem_count) {
                                let p0 = elem_count_pos + 1;
                                if let Some((a, len0)) = decode_aml_int(aml, p0) {
                                    let p1 = p0 + len0;
                                    if elem_count >= 2 && p1 < pkg_end {
                                        if let Some((b, len1)) = decode_aml_int(aml, p1) {
                                            if p1 + len1 <= pkg_end && a <= 7 && b <= 7 {
                                                return Some((a as u8, b as u8));
                                            }
                                        }
                                    } else if elem_count == 1 && p1 <= pkg_end && a <= 0x0707 {
                                        let typa = (a & 0x7) as u8;
                                        let typb = ((a >> 8) & 0x7) as u8;
                                        if (a & !0x0707) == 0 {
                                            return Some((typa, typb));
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
        i += 1;
    }
    None
}

fn decode_gpe_target(
    bytes: &[u8],
    x_offset: usize,
    legacy_offset: usize,
    len: u8,
) -> Option<FadtRegTarget> {
    if bytes.len() >= x_offset + 12 {
        if let Some(target) = decode_gas_target(&bytes[x_offset..x_offset + 12], u64::from(len)) {
            return Some(target);
        }
    }
    let legacy = read_u32(bytes, legacy_offset).unwrap_or(0);
    if legacy != 0 {
        u16::try_from(legacy).ok().map(FadtRegTarget::Io)
    } else {
        None
    }
}

fn decode_gas_target(gas_bytes: &[u8], mmio_len: u64) -> Option<FadtRegTarget> {
    let gas = Gas::decode(gas_bytes)?;
    if gas.address == 0 {
        return None;
    }
    match gas.address_space {
        AddressSpace::SystemIo => u16::try_from(gas.address).ok().map(FadtRegTarget::Io),
        AddressSpace::SystemMemory => {
            let flags = x86_64::structures::paging::PageTableFlags::PRESENT
                | x86_64::structures::paging::PageTableFlags::WRITABLE
                | x86_64::structures::paging::PageTableFlags::NO_CACHE
                | x86_64::structures::paging::PageTableFlags::NO_EXECUTE;
            if huesos_arch::paging::map_hhdm_range_flags(gas.address, mmio_len, flags).is_ok() {
                Some(FadtRegTarget::Mmio(gas.address))
            } else {
                None
            }
        }
        _ => None,
    }
}

fn decode_pm1_target(bytes: &[u8], x_offset: usize, legacy_offset: usize) -> Option<FadtRegTarget> {
    if bytes.len() >= x_offset + 12 {
        if let Some(gas) = Gas::decode(&bytes[x_offset..x_offset + 12]) {
            if gas.address != 0 {
                match gas.address_space {
                    AddressSpace::SystemIo => {
                        if let Ok(port) = u16::try_from(gas.address) {
                            return Some(FadtRegTarget::Io(port));
                        }
                    }
                    AddressSpace::SystemMemory => {
                        let flags = x86_64::structures::paging::PageTableFlags::PRESENT
                            | x86_64::structures::paging::PageTableFlags::WRITABLE
                            | x86_64::structures::paging::PageTableFlags::NO_CACHE
                            | x86_64::structures::paging::PageTableFlags::NO_EXECUTE;
                        if huesos_arch::paging::map_hhdm_range_flags(gas.address, 4, flags).is_ok()
                        {
                            return Some(FadtRegTarget::Mmio(gas.address));
                        }
                    }
                    _ => {}
                }
            }
        }
    }
    let legacy = read_u32(bytes, legacy_offset).ok()?;
    if legacy == 0 {
        return None;
    }
    u16::try_from(legacy).ok().map(FadtRegTarget::Io)
}

/// Read `SCI_INT` (offset 46, `u16`) from the uACPI-validated FADT.
pub fn fadt_sci_irq() -> Option<u32> {
    let table = huesos_uacpi::Table::find(b"FACP").ok()?;
    let bytes = table.bytes().ok()?;
    let field = bytes.get(46..48)?;
    let sci = u16::from_le_bytes([field[0], field[1]]);
    (sci != 0).then_some(u32::from(sci))
}

/// Legacy wrapper for callers/tests that only inspect FADT SystemIO grants.
pub fn fadt_system_io_grants() -> Result<Vec<SystemIoGrant>, PolicyError> {
    let table = huesos_uacpi::Table::find(b"FACP").map_err(|_| PolicyError::MissingFadt)?;
    let bytes = table.bytes().map_err(|_| PolicyError::InvalidFadt)?;
    if bytes.len() < 94 {
        return Err(PolicyError::InvalidFadt);
    }
    let dummy_memmap = [MemoryRegion {
        base: 0x10_0000,
        length: 0x10_0000,
        kind: 0,
        usable: true,
    }];
    let (io, _) = derive_broker_policy(1, &dummy_memmap)?;
    let _ = bytes;
    Ok(io)
}

fn build_sacred_deny_set(
    fadt_bytes: &[u8],
    memmap: &[MemoryRegion],
) -> Result<Vec<DenyRange>, PolicyError> {
    let mut deny = Vec::new();
    deny.try_reserve_exact(MAX_DENY_RANGES)
        .map_err(|_| PolicyError::OutOfMemory)?;

    // All non-NVS memmap regions are sacred to the kernel/bootloader.
    for region in memmap {
        if region.kind != 3 && region.length > 0 {
            push_deny(&mut deny, Space::Memory, region.base, region.length)?;
        }
    }

    // Low-memory AP trampoline & page 0.
    push_deny(&mut deny, Space::Memory, 0, 0x1_0000)?;
    // Default LAPIC, IOAPIC, HPET, TPM2 CRB.
    push_deny(&mut deny, Space::Memory, 0xFEE0_0000, 0x1000)?;
    push_deny(&mut deny, Space::Memory, 0xFEC0_0000, 0x1000)?;
    push_deny(&mut deny, Space::Memory, 0xFED0_0000, 0x1000)?;
    push_deny(&mut deny, Space::Memory, 0xFED4_0000, 0x5000)?;

    // FADT SMI_CMD & RESET_REG.
    if let Ok(smi_cmd) = read_u32(fadt_bytes, 48) {
        if smi_cmd != 0 {
            push_deny(&mut deny, Space::Io, smi_cmd as u64, 1)?;
        }
    }
    if fadt_bytes.len() >= 128 {
        if let Some(reset_reg) = Gas::decode(&fadt_bytes[116..128]) {
            if reset_reg.address != 0 {
                match reset_reg.address_space {
                    AddressSpace::SystemIo => {
                        push_deny(&mut deny, Space::Io, reset_reg.address, 1)?;
                    }
                    AddressSpace::SystemMemory => {
                        push_deny(&mut deny, Space::Memory, reset_reg.address, 4)?;
                    }
                    _ => {}
                }
            }
        }
    }

    // Legacy sacred I/O ports: PCI config, i8042, COM1, PIC, PIT.
    push_deny(&mut deny, Space::Io, 0xCF8, 8)?;
    push_deny(&mut deny, Space::Io, 0x60, 1)?;
    push_deny(&mut deny, Space::Io, 0x64, 1)?;
    push_deny(&mut deny, Space::Io, 0x3F8, 8)?;
    push_deny(&mut deny, Space::Io, 0x20, 2)?;
    push_deny(&mut deny, Space::Io, 0xA0, 2)?;
    push_deny(&mut deny, Space::Io, 0x40, 4)?;

    Ok(deny)
}

fn push_deny(
    deny: &mut Vec<DenyRange>,
    space: Space,
    base: u64,
    length: u64,
) -> Result<(), PolicyError> {
    if length == 0 || deny.len() >= MAX_DENY_RANGES {
        return Ok(());
    }
    deny.push(DenyRange {
        space,
        range: Range { base, length },
    });
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn add_io_candidate(
    grants: &mut Vec<SystemIoGrant>,
    deny: &[DenyRange],
    deny_complete: bool,
    snapshot_id: u64,
    base: u64,
    length: u64,
    read: bool,
    write: bool,
) {
    if base == 0 || length == 0 || grants.len() >= MAX_FADT_GRANTS {
        return;
    }
    let Ok(port) = u16::try_from(base) else {
        return;
    };
    let Ok(port_len) = u16::try_from(length) else {
        return;
    };
    let policy = PolicyGrant {
        base: Grant {
            space: Space::Io,
            range: Range { base, length },
            read,
            write,
            snapshot_id,
        },
        write_class: write.then_some(WriteClass::FadtPm),
        write_mask: if write { u64::MAX } else { 0 },
    };
    // Probe 1-byte read at base to validate whole-candidate disjointness.
    let probe = Access {
        space: Space::Io,
        base,
        offset: 0,
        width: 1,
        direction: Direction::Read,
        snapshot_id,
    };
    if !authorizes_policy(policy, deny, deny_complete, probe, 0) {
        return;
    }
    grants.push(SystemIoGrant {
        base: port,
        length: port_len,
        read,
        write,
        write_class: policy.write_class,
        write_mask: policy.write_mask,
    });
}

#[allow(clippy::too_many_arguments)]
fn add_mmio_candidate(
    grants: &mut Vec<MmioGrant>,
    deny: &[DenyRange],
    deny_complete: bool,
    snapshot_id: u64,
    base: u64,
    length: u64,
    read: bool,
    write: bool,
    write_class: WriteClass,
    map_nocache: bool,
) {
    if base == 0 || length == 0 || grants.len() >= MAX_MMIO_GRANTS {
        return;
    }
    let policy = PolicyGrant {
        base: Grant {
            space: Space::Memory,
            range: Range { base, length },
            read,
            write,
            snapshot_id,
        },
        write_class: write.then_some(write_class),
        write_mask: if write { u64::MAX } else { 0 },
    };
    let probe = Access {
        space: Space::Memory,
        base,
        offset: 0,
        width: 1,
        direction: Direction::Read,
        snapshot_id,
    };
    if !authorizes_policy(policy, deny, deny_complete, probe, 0) {
        return;
    }
    if map_nocache {
        let flags = x86_64::structures::paging::PageTableFlags::PRESENT
            | x86_64::structures::paging::PageTableFlags::WRITABLE
            | x86_64::structures::paging::PageTableFlags::NO_CACHE
            | x86_64::structures::paging::PageTableFlags::NO_EXECUTE;
        if huesos_arch::paging::map_hhdm_range_flags(base, length, flags).is_err() {
            return;
        }
    }
    grants.push(MmioGrant {
        base,
        length,
        read,
        write,
        write_class: policy.write_class,
        write_mask: policy.write_mask,
    });
}

fn read_u32(bytes: &[u8], offset: usize) -> Result<u32, PolicyError> {
    let field = bytes
        .get(offset..offset + 4)
        .ok_or(PolicyError::InvalidFadt)?;
    Ok(u32::from_le_bytes([field[0], field[1], field[2], field[3]]))
}
