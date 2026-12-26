//! Safe wrapper for kernel `DeviceLease` syscalls (AP-20 / Stages G.2 + G.3).

use crate::handle::Handle;
use crate::port::Port;
use crate::{raw, Result};
use huesos_abi::pci_lease::{
    DeviceLeaseBindPortArgs, DeviceLeaseCreateArgs, DeviceLeaseInfo, DeviceLeaseMintResourceArgs,
};
use huesos_abi::{HandleValue, ResourceKindAbi, Syscall, INVALID_HANDLE};

/// Create one active `DeviceLease` bound to `(device_id, firmware_snapshot_id, pci_address_packed)`.
pub fn create(
    authority: &Handle,
    device_id: u64,
    firmware_snapshot_id: u64,
    pci_address_packed: u64,
) -> Result<Handle> {
    create_with_flags(
        authority,
        device_id,
        firmware_snapshot_id,
        pci_address_packed,
        huesos_abi::pci_lease::CREATE_FLAG_REQUIRE_IOMMU,
    )
}

/// Create a PCI lease that the trusted manager may map before the DMA bind.
///
/// pci-manager programs MSI-X tables (BAR MMIO) while the function is still
/// quiescent; the kernel closes this window when `attach_dma` installs the
/// hardware domain.
pub fn create_with_setup_mapping(
    authority: &Handle,
    device_id: u64,
    firmware_snapshot_id: u64,
    pci_address_packed: u64,
) -> Result<Handle> {
    create_with_flags(
        authority,
        device_id,
        firmware_snapshot_id,
        pci_address_packed,
        huesos_abi::pci_lease::CREATE_FLAG_REQUIRE_IOMMU
            | huesos_abi::pci_lease::CREATE_FLAG_SETUP_MAPPING,
    )
}

fn create_with_flags(
    authority: &Handle,
    device_id: u64,
    firmware_snapshot_id: u64,
    pci_address_packed: u64,
    flags: u32,
) -> Result<Handle> {
    let args = DeviceLeaseCreateArgs {
        authority: authority.raw(),
        // Every PCI/PCIe function is a potential DMA master. `flags` carries
        // `CREATE_FLAG_REQUIRE_IOMMU`; pci-manager additionally sets
        // `CREATE_FLAG_SETUP_MAPPING` for its pre-handoff MSI-X programming
        // window, which the kernel closes on the first DMA bind.
        flags,
        source: huesos_abi::pci_lease::device_source::PCI,
        reserved: 0,
        device_id,
        firmware_snapshot_id,
        pci_address_packed,
    };
    let mut out: HandleValue = INVALID_HANDLE;
    let ret = raw::syscall2(
        Syscall::DeviceLeaseCreate,
        &args as *const DeviceLeaseCreateArgs as u64,
        &mut out as *mut HandleValue as u64,
    );
    raw::decode(ret)?;
    if out == INVALID_HANDLE {
        return Err(crate::ErrorCode::Internal);
    }
    Ok(Handle::from_syscall_out(out))
}

/// Create one `DeviceLease` for an ACPI platform device.
///
/// The token is `(hid_code << 32) | instance`; `requires_iommu` stays clear
/// because the caller only uses this for polled, non-DMA platform devices
/// (the DesignWare I2C touchpad). The kernel still refuses MMIO mapping for
/// such a lease if `require_iommu` is ever set, so this is not a bypass.
pub fn create_acpi_platform(
    authority: &Handle,
    device_id: u64,
    firmware_snapshot_id: u64,
    hid_code: u32,
    instance: u32,
    require_iommu: bool,
) -> Result<Handle> {
    let args = DeviceLeaseCreateArgs {
        authority: authority.raw(),
        flags: if require_iommu {
            huesos_abi::pci_lease::CREATE_FLAG_REQUIRE_IOMMU
        } else {
            0
        },
        source: huesos_abi::pci_lease::device_source::ACPI_PLATFORM,
        reserved: 0,
        device_id,
        firmware_snapshot_id,
        pci_address_packed: (u64::from(hid_code) << 32) | u64::from(instance),
    };
    let mut out: HandleValue = INVALID_HANDLE;
    let ret = raw::syscall2(
        Syscall::DeviceLeaseCreate,
        &args as *const DeviceLeaseCreateArgs as u64,
        &mut out as *mut HandleValue as u64,
    );
    raw::decode(ret)?;
    if out == INVALID_HANDLE {
        return Err(crate::ErrorCode::Internal);
    }
    Ok(Handle::from_syscall_out(out))
}

/// Mint a lease-bound child `Resource` (`IoPort`, `Mmio`, `Irq`, or `DmaPool`)
/// for `expected_generation`.
pub fn mint_resource(
    lease: &Handle,
    kind: ResourceKindAbi,
    expected_generation: u64,
    base: u64,
    len: u64,
    exclusive: bool,
) -> Result<Handle> {
    let args = DeviceLeaseMintResourceArgs {
        lease: lease.raw(),
        kind: kind as u32,
        expected_generation,
        base,
        len,
        exclusive: u32::from(exclusive),
        reserved: 0,
    };
    let mut out: HandleValue = INVALID_HANDLE;
    let ret = raw::syscall2(
        Syscall::DeviceLeaseMintResource,
        &args as *const DeviceLeaseMintResourceArgs as u64,
        &mut out as *mut HandleValue as u64,
    );
    raw::decode(ret)?;
    if out == INVALID_HANDLE {
        return Err(crate::ErrorCode::Internal);
    }
    Ok(Handle::from_syscall_out(out))
}

/// Revoke `expected_generation` of `lease`, invalidating all child resources
/// and delivering `PORT_PACKET_DEVICE_GONE` to bound ports.
pub fn revoke(lease: &Handle, expected_generation: u64, flags: u32) -> Result<u64> {
    let ret = raw::syscall3(
        Syscall::DeviceLeaseRevoke,
        lease.raw() as u64,
        expected_generation,
        u64::from(flags),
    );
    raw::decode(ret).map(|v| v as u64)
}

/// Bind a `Port` to receive `PORT_PACKET_DEVICE_GONE` when `lease` is revoked
/// (or immediately if already revoked).
pub fn bind_gone_port(lease: &Handle, port: &Port, key: u64) -> Result<()> {
    let args = DeviceLeaseBindPortArgs {
        lease: lease.raw(),
        port: port.raw_handle(),
        key,
        flags: 0,
        reserved: 0,
    };
    let ret = raw::syscall1(
        Syscall::DeviceLeaseBindGonePort,
        &args as *const DeviceLeaseBindPortArgs as u64,
    );
    raw::decode(ret).map(|_| ())
}

/// Query current metadata and revocation status of `lease`.
pub fn query(lease: &Handle) -> Result<DeviceLeaseInfo> {
    let mut info = DeviceLeaseInfo::default();
    let ret = raw::syscall2(
        Syscall::DeviceLeaseQuery,
        lease.raw() as u64,
        &mut info as *mut DeviceLeaseInfo as u64,
    );
    raw::decode(ret)?;
    Ok(info)
}

/// Bind an existing `DmaPool` `Resource` handle (`READ | WRITE`) into the
/// hardware IOMMU domain of `lease` (`WRITE`) for `expected_generation` (Stage N.2).
pub fn attach_dma(lease: &Handle, dma_resource: &Handle, expected_generation: u64) -> Result<()> {
    let ret = raw::syscall3(
        Syscall::DeviceLeaseAttachDma,
        lease.raw() as u64,
        dma_resource.raw() as u64,
        expected_generation,
    );
    raw::decode(ret).map(|_| ())
}

/// Query live Ring-0 hardware IOMMU translation telemetry (Stage N.2).
pub fn system_iommu_status() -> Result<huesos_abi::pci_iommu::KernelIommuStatus> {
    let mut status = huesos_abi::pci_iommu::KernelIommuStatus::TRUSTED_INACTIVE;
    let ret = raw::syscall1(
        Syscall::SystemIommuStatus,
        &mut status as *mut huesos_abi::pci_iommu::KernelIommuStatus as u64,
    );
    raw::decode(ret)?;
    Ok(status)
}

/// Allocate N contiguous interrupt remapping Handles for `lease` (Stage N.3).
/// Returns base Handle to program in MSI address (remapped format).
pub fn system_iommu_alloc_ir(
    lease: &Handle,
    pci_address_packed: u64,
    expected_generation: u64,
    base_vector: u32,
    vector_count: u16,
    destination_apic_id: u32,
) -> Result<u16> {
    let args = huesos_abi::pci_iommu::SystemIommuAllocIrArgs {
        lease: lease.raw(),
        pci_address_packed,
        expected_generation,
        base_vector,
        vector_count,
        destination_apic_id,
        reserved: 0,
    };
    if !args.validate() {
        return Err(crate::ErrorCode::InvalidArgs);
    }
    let mut out: u16 = 0;
    let ret = raw::syscall2(
        Syscall::SystemIommuAllocIr,
        &args as *const huesos_abi::pci_iommu::SystemIommuAllocIrArgs as u64,
        &mut out as *mut u16 as u64,
    );
    raw::decode(ret)?;
    Ok(out)
}
