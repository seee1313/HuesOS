//! Syscall handlers for the immutable `Resource` capability primitive
//! and its capability-gated system-control operations.
//!
//! `sys_resource_create` and `sys_process_mark_critical` are gated on the
//! root userspace supervisor (init KOID) so a compromised driver process
//! cannot forge capabilities. `sys_hard_halt` and the `sys_ioport_*`
//! operations gate on **capability possession** instead: the caller must
//! present a live `Resource` handle whose kind (and, for I/O ports,
//! whose range) authorises the requested operation. This matches the
//! Zircon model where a resource handle *is* the capability. See
//! `docs/ARCHITECTURE_ROADMAP.md` §2 and §3 for the design.

use huesos_abi::{
    vmar_flags, ErrorCode, HandleValue, ResourceKindAbi, ResourceMapArgs, ResourceUnmapArgs,
};
use huesos_object::{
    current_process, unregister_object, Handle, KernelObject, KernelObjectExt, Process, Resource,
    ResourceError, ResourceKind, Rights,
};

use crate::callbacks::{RESOURCE_MAP_FN, RESOURCE_UNMAP_FN};
use crate::user_memory;
use crate::SyscallResult;

/// Kernel-installed atomic halt. Diverges: the syscall never returns
/// to the caller. Registered once at boot from
/// `huesos_kernel::init::syscall_init`.
pub type HardHaltFn = fn() -> !;
static HARD_HALT_FN: spin::Mutex<Option<HardHaltFn>> = spin::Mutex::new(None);

/// Kernel-installed capability-gated power transition (halt, ACPI `S5`
/// soft-off, or hardware reboot). Diverges on valid execution.
pub type PowerTransitionFn = fn(huesos_abi::power::PowerTransitionAction, bool, u8, u8) -> !;
static POWER_TRANSITION_FN: spin::Mutex<Option<PowerTransitionFn>> = spin::Mutex::new(None);

/// Install the kernel-side atomic halt implementation. Called once
/// from `huesos_kernel::init::syscall_init`.
pub fn set_hard_halt_fn(f: HardHaltFn) {
    *HARD_HALT_FN.lock() = Some(f);
}

/// Install the kernel-side power transition implementation (ACPI `S5`
/// power-off and hardware platform reset). Called once from
/// `huesos_kernel::init::syscall_init`.
pub fn set_power_transition_fn(f: PowerTransitionFn) {
    *POWER_TRANSITION_FN.lock() = Some(f);
}

/// Kernel-configurable predicate: is `caller_koid` the root userspace
/// supervisor? Set once by the kernel during init via
/// [`set_root_supervisor_predicate`].
type RootSupervisorPredicate = fn(u64) -> bool;
static ROOT_SUPERVISOR_FN: spin::Mutex<Option<RootSupervisorPredicate>> = spin::Mutex::new(None);

/// Install the "is this KOID the root supervisor?" predicate. Called
/// once by `huesos-kernel::init` after the init process KOID is known.
pub fn set_root_supervisor_predicate(f: RootSupervisorPredicate) {
    *ROOT_SUPERVISOR_FN.lock() = Some(f);
}

fn caller_is_root_supervisor() -> Result<(), ErrorCode> {
    let caller = current_process().ok_or(ErrorCode::AccessDenied)?;
    let predicate = (*ROOT_SUPERVISOR_FN.lock()).ok_or(ErrorCode::NotSupported)?;
    if !predicate(caller.koid().0) {
        return Err(ErrorCode::AccessDenied);
    }
    Ok(())
}

pub(crate) fn sys_resource_create(
    kind: u32,
    base: u64,
    len: u64,
    exclusive: u32,
    out_handle: *mut HandleValue,
) -> SyscallResult {
    caller_is_root_supervisor()?;
    user_memory::validate_write(out_handle)?;

    let abi = ResourceKindAbi::from_raw(kind).ok_or(ErrorCode::InvalidArgs)?;
    let kernel_kind = match abi {
        ResourceKindAbi::IoPort => ResourceKind::IoPort,
        ResourceKindAbi::Mmio => ResourceKind::Mmio,
        ResourceKindAbi::Irq => ResourceKind::Irq,
        ResourceKindAbi::PowerControl => ResourceKind::PowerControl,
        ResourceKindAbi::DmaPool => ResourceKind::DmaPool,
        ResourceKindAbi::FrameDraw => ResourceKind::FrameDraw,
        ResourceKindAbi::SystemControl => ResourceKind::SystemControl,
        ResourceKindAbi::VolumeKey => ResourceKind::VolumeKey,
    };

    // `PowerControl`, `FrameDraw` and `SystemControl` are binary
    // capabilities with no meaningful range; force base/len to (0, 1)
    // at mint time so overlap-checked collisions deterministically
    // fire only on genuine double-mint attempts. Every other kind
    // keeps the caller-supplied range.
    if kernel_kind == ResourceKind::DmaPool
        && (!huesos_object::dma_pool_range_owned(base, len)
            || huesos_object::range_overlaps_dynamic_area(base, len))
    {
        // Unbound DmaPool resources are the fixed boot grants. The dynamic
        // hotplug area can only be entered through a lease-bound slot claim.
        return Err(ErrorCode::AccessDenied);
    }

    let (mint_base, mint_len) = if matches!(
        kernel_kind,
        ResourceKind::PowerControl
            | ResourceKind::FrameDraw
            | ResourceKind::SystemControl
            | ResourceKind::VolumeKey
    ) {
        (0, 1)
    } else {
        (base, len)
    };

    let resource = if exclusive != 0 {
        Resource::try_create_exclusive(kernel_kind, mint_base, mint_len)
    } else {
        Resource::try_create_shared(kernel_kind, mint_base, mint_len)
    }
    .map_err(|e| match e {
        ResourceError::InvalidRange => ErrorCode::InvalidArgs,
        ResourceError::Conflict => ErrorCode::Busy,
    })?;

    let koid = resource.koid();
    // The Resource constructor already registered it via
    // registry::try_register_resource_locked; do not register_object
    // again. Install the caller-owned handle with the standard triple
    // (READ | WRITE | TRANSFER) so the caller can transfer it via a
    // channel to the eventual driver process without needing extra
    // rights juggling later.
    let caller = current_process().ok_or(ErrorCode::AccessDenied)?;
    let rights = Rights::READ | Rights::WRITE | Rights::TRANSFER;
    match caller
        .handles
        .add_with_commit(Handle::new(koid, rights), |handle_value| {
            user_memory::write_value(out_handle, &handle_value)
        }) {
        Ok(_) => Ok(0),
        Err(error) => {
            unregister_object(koid);
            Err(error)
        }
    }
}

pub(crate) fn sys_resource_map(args_ptr: *const ResourceMapArgs) -> SyscallResult {
    let args = user_memory::read_value(args_ptr)?;
    let caller = current_process().ok_or(ErrorCode::AccessDenied)?;
    let handle = caller
        .handles
        .get(args.resource)
        .ok_or(ErrorCode::BadHandle)?;
    let required = if args.flags & vmar_flags::WRITE != 0 {
        Rights::READ | Rights::WRITE
    } else {
        Rights::READ
    };
    if !handle.has_rights(required) {
        return Err(ErrorCode::AccessDenied);
    }
    let object = huesos_object::lookup_object(handle.koid).ok_or(ErrorCode::BadHandle)?;
    let resource = object
        .downcast_ref::<Resource>()
        .ok_or(ErrorCode::WrongType)?;
    if !resource.is_lease_active() {
        return Err(ErrorCode::AccessDenied);
    }
    // Kernel-enforced IOMMU gate: a DMA-capable device cannot map its
    // registers before the hardware domain is programmed. ACPI platform
    // devices that are not DMA masters carry `requires_iommu == false` and
    // pass this check (the polled DesignWare I2C exception).
    if resource.kind() == ResourceKind::Mmio && !resource.is_mapping_allowed() {
        return Err(ErrorCode::AccessDenied);
    }
    let map = (*RESOURCE_MAP_FN.lock()).ok_or(ErrorCode::NotSupported)?;
    map(resource, args).map(|addr| addr as i64)
}

/// Remove a Resource mapping installed by [`sys_resource_map`].
///
/// Authority is the same capability that performed the map: the caller
/// must present the live `Resource` handle whose mapping is being
/// removed. The kernel recovers the physical range and permissions from
/// the recorded VMAR mapping (not from the arguments), so a caller cannot
/// unmap a range they never mapped or point the operation at a different
/// resource's pages.
pub(crate) fn sys_resource_unmap(args_ptr: *const ResourceUnmapArgs) -> SyscallResult {
    let args = user_memory::read_value(args_ptr)?;
    let caller = current_process().ok_or(ErrorCode::AccessDenied)?;
    let handle = caller
        .handles
        .get(args.resource)
        .ok_or(ErrorCode::BadHandle)?;
    if !handle.has_rights(Rights::READ) {
        return Err(ErrorCode::AccessDenied);
    }
    let object = huesos_object::lookup_object(handle.koid).ok_or(ErrorCode::BadHandle)?;
    let resource = object
        .downcast_ref::<Resource>()
        .ok_or(ErrorCode::WrongType)?;
    let unmap = (*RESOURCE_UNMAP_FN.lock()).ok_or(ErrorCode::NotSupported)?;
    unmap(resource, args).map(|addr| addr as i64)
}

pub(crate) fn sys_process_mark_critical(process_handle: HandleValue) -> SyscallResult {
    caller_is_root_supervisor()?;
    let caller = current_process().ok_or(ErrorCode::AccessDenied)?;
    let handle = caller
        .handles
        .get(process_handle)
        .ok_or(ErrorCode::BadHandle)?;
    let object = huesos_object::lookup_object(handle.koid).ok_or(ErrorCode::BadHandle)?;
    let process = object
        .downcast_ref::<Process>()
        .ok_or(ErrorCode::WrongType)?;
    process.mark_critical();
    Ok(0)
}

/// Look up a caller-owned handle and confirm it names a live
/// [`Resource`] of the requested kind. Returns the owning `Arc<dyn
/// KernelObject>` so the caller can downcast to `Resource` at the
/// point of use (the borrow-checker keeps the resource alive for
/// exactly the duration of the caller's use).
pub(crate) fn require_resource_of_kind(
    handle: HandleValue,
    kind: ResourceKind,
) -> Result<alloc::sync::Arc<dyn KernelObject>, ErrorCode> {
    let caller = current_process().ok_or(ErrorCode::AccessDenied)?;
    let entry = caller.handles.get(handle).ok_or(ErrorCode::BadHandle)?;
    let object = huesos_object::lookup_object(entry.koid).ok_or(ErrorCode::BadHandle)?;
    let resource = object
        .downcast_ref::<Resource>()
        .ok_or(ErrorCode::WrongType)?;
    if resource.kind() != kind {
        return Err(ErrorCode::WrongType);
    }
    Ok(object)
}

pub(crate) fn sys_hard_halt(resource_handle: HandleValue) -> SyscallResult {
    // Capability check: caller must present a live PowerControl resource
    // handle. Fuchsia-inspired inversion of control: the kernel does
    // not decide *when* to halt, only that halting is safe *now*.
    let guard = require_resource_of_kind(resource_handle, ResourceKind::PowerControl)?;
    let halt = (*HARD_HALT_FN.lock()).ok_or(ErrorCode::NotSupported)?;
    // Drop the Arc explicitly before the diverging call so the object
    // account is released even though the halt is followed by an hlt
    // loop that would otherwise reap the whole registry.
    drop(guard);
    halt();
}

pub(crate) fn sys_power_transition(
    resource_handle: HandleValue,
    packed_action: u64,
) -> SyscallResult {
    let (action, s5_valid, slp_typa, slp_typb) =
        huesos_abi::power::unpack_power_transition(packed_action).ok_or(ErrorCode::InvalidArgs)?;
    let guard = require_resource_of_kind(resource_handle, ResourceKind::PowerControl)?;
    let transition = (*POWER_TRANSITION_FN.lock()).ok_or(ErrorCode::NotSupported)?;
    drop(guard);
    transition(action, s5_valid, slp_typa, slp_typb);
}

pub(crate) fn sys_ioport_write8(
    resource_handle: HandleValue,
    port: u32,
    value: u32,
) -> SyscallResult {
    let port_u16 = ioport_check(resource_handle, port, 1)?;
    ioport_write(port_u16, 1, u64::from(value));
    Ok(0)
}

pub(crate) fn sys_ioport_read8(resource_handle: HandleValue, port: u32) -> SyscallResult {
    let port_u16 = ioport_check(resource_handle, port, 1)?;
    Ok(ioport_read(port_u16, 1) as i64)
}

/// Shared capability/range/alignment gate for the 8/16/32-bit I/O port
/// operations. The caller must own an `IoPort` resource whose
/// `[base, base+len)` range contains the access, and the access must be
/// naturally aligned for its width. Rights are enforced by minting
/// discipline (the legacy CF8/CFC authority carries READ|WRITE); the
/// alignment check the wider instructions require is applied for every
/// width.
fn ioport_check(resource_handle: HandleValue, port: u32, width: u64) -> Result<u16, ErrorCode> {
    let guard = require_resource_of_kind(resource_handle, ResourceKind::IoPort)?;
    let resource = guard
        .downcast_ref::<Resource>()
        .ok_or(ErrorCode::WrongType)?;
    if !resource.is_lease_active() {
        return Err(ErrorCode::AccessDenied);
    }
    let port_u16 = u16::try_from(port).map_err(|_| ErrorCode::InvalidArgs)?;
    if width != 0 && u64::from(port_u16) & (width - 1) != 0 {
        return Err(ErrorCode::InvalidArgs);
    }
    if !resource.contains(ResourceKind::IoPort, u64::from(port_u16), width) {
        return Err(ErrorCode::AccessDenied);
    }
    Ok(port_u16)
}

/// Perform one `in` instruction of the given width. The port has already
/// passed [`ioport_check`]; rights are enforced by minting discipline.
fn ioport_read(port: u16, width: u64) -> u64 {
    if let Some(v) = crate::ec_sim::route_read(port, width) {
        return v;
    }
    if let Some(v) = crate::i2c_sim::route_read(port, width) {
        return v;
    }
    // SAFETY: the port lies inside a range the caller was granted; the
    // capability gate has been performed. Each arm executes exactly one
    // `in` instruction of the requested (naturally aligned) width.
    unsafe {
        match width {
            1 => u64::from(x86_64::instructions::port::Port::<u8>::new(port).read()),
            2 => u64::from(x86_64::instructions::port::Port::<u16>::new(port).read()),
            _ => u64::from(x86_64::instructions::port::Port::<u32>::new(port).read()),
        }
    }
}

/// Perform one `out` instruction of the given width. Same contract as
/// [`ioport_read`].
fn ioport_write(port: u16, width: u64, value: u64) {
    if crate::ec_sim::route_write(port, width, value) {
        return;
    }
    if crate::i2c_sim::route_write(port, width, value) {
        return;
    }
    // SAFETY: same capability contract as `ioport_read`; each arm
    // executes exactly one `out` instruction of the requested width.
    unsafe {
        match width {
            1 => x86_64::instructions::port::Port::<u8>::new(port).write(value as u8),
            2 => x86_64::instructions::port::Port::<u16>::new(port).write(value as u16),
            _ => x86_64::instructions::port::Port::<u32>::new(port).write(value as u32),
        }
    }
}

pub(crate) fn sys_ioport_read16(resource_handle: HandleValue, port: u32) -> SyscallResult {
    let port_u16 = ioport_check(resource_handle, port, 2)?;
    Ok(ioport_read(port_u16, 2) as i64)
}

pub(crate) fn sys_ioport_write16(
    resource_handle: HandleValue,
    port: u32,
    value: u32,
) -> SyscallResult {
    let port_u16 = ioport_check(resource_handle, port, 2)?;
    ioport_write(port_u16, 2, u64::from(value));
    Ok(0)
}

pub(crate) fn sys_ioport_read32(resource_handle: HandleValue, port: u32) -> SyscallResult {
    let port_u16 = ioport_check(resource_handle, port, 4)?;
    Ok(ioport_read(port_u16, 4) as i64)
}

pub(crate) fn sys_ioport_write32(
    resource_handle: HandleValue,
    port: u32,
    value: u32,
) -> SyscallResult {
    let port_u16 = ioport_check(resource_handle, port, 4)?;
    ioport_write(port_u16, 4, u64::from(value));
    Ok(0)
}
