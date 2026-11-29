//! Safe userspace wrapper for `Syscall::ResourceCreate` and
//! `Syscall::ProcessMarkCritical`.
//!
//! These calls are restricted by the kernel to the root userspace
//! supervisor (init KOID). Every other process gets `AccessDenied`,
//! so this module is only useful for init / driver-manager / a
//! future component_manager. See `docs/ARCHITECTURE_ROADMAP.md` §4.

use crate::{raw, Handle, Result};
use huesos_abi::{HandleValue, ResourceMapArgs, ResourceUnmapArgs, Syscall, INVALID_HANDLE};

pub use huesos_abi::ResourceKindAbi as ResourceKind;

/// Immutable capability grant handle. Wraps a raw handle so it closes
/// itself on `Drop` via the shared `Handle` machinery.
pub struct Resource(Handle);

impl Resource {
    /// Mint a new `Resource` in the kernel and return an owning handle
    /// in this process's handle table. Fails with `AccessDenied` unless
    /// this process is the root userspace supervisor.
    pub fn create(kind: ResourceKind, base: u64, len: u64, exclusive: bool) -> Result<Self> {
        let mut out: HandleValue = INVALID_HANDLE;
        let ret = raw::syscall5(
            Syscall::ResourceCreate,
            kind as u32 as u64,
            base,
            len,
            if exclusive { 1 } else { 0 },
            &mut out as *mut HandleValue as u64,
        );
        raw::decode(ret)?;
        // SAFETY: kernel wrote a valid handle owned by this process
        // when ResourceCreate returned success.
        Ok(Self(unsafe { Handle::from_raw(out) }))
    }

    /// Adopt an already-owned handle as a generic Resource capability.
    pub fn from_handle(handle: Handle) -> Self {
        Self(handle)
    }

    /// Access the underlying handle for transfer through a channel.
    pub fn handle(&self) -> &Handle {
        &self.0
    }

    /// Map a page-aligned subrange of this Resource into the current process's
    /// root VMAR at a fixed address. Only `Mmio` and `DmaPool` resources are
    /// accepted by the kernel; flags are from [`huesos_abi::vmar_flags`].
    pub fn map_self(&self, resource_offset: u64, addr: u64, len: u64, flags: u32) -> Result<u64> {
        map_self(self.handle(), resource_offset, addr, len, flags)
    }

    /// Remove a mapping installed by [`Resource::map_self`]. The (addr, len)
    /// pair must exactly match the range that resource mapping recorded; the
    /// kernel invalidates the pages and performs a cross-CPU TLB shootdown
    /// before returning. Only `Mmio` and `DmaPool` resources are accepted.
    pub fn unmap_self(&self, addr: u64, len: u64) -> Result<u64> {
        unmap_self(self.handle(), addr, len)
    }

    /// Consume `self` and yield the raw handle for transfer semantics
    /// (e.g. `channel.write_with_handle(&msg, resource.into_raw())`),
    /// suppressing `Drop` so the receiver becomes the owner.
    pub fn into_raw(self) -> HandleValue {
        self.0.into_raw()
    }

    /// Consume `self` and yield the owned `Handle` for channel
    /// transfer via `Channel::write_handle`. This is the safe path
    /// callers should prefer over `into_raw()` — no `unsafe` needed
    /// on the caller side.
    pub fn into_handle(self) -> Handle {
        self.0
    }
}

/// Map a page-aligned Resource subrange into this process at a fixed virtual
/// address. Prefer [`Resource::map_self`] when the caller owns a typed wrapper;
/// this free function is convenient for DriverHosts that keep bootstrap
/// resources as generic [`Handle`] values.
pub fn map_self(
    resource: &Handle,
    resource_offset: u64,
    addr: u64,
    len: u64,
    flags: u32,
) -> Result<u64> {
    let args = ResourceMapArgs {
        resource: resource.raw(),
        resource_offset,
        addr,
        len,
        flags,
    };
    let ret = raw::syscall1(Syscall::ResourceMap, &args as *const _ as u64);
    raw::decode(ret).map(|mapped| mapped as u64)
}

/// Remove a Resource mapping installed by [`map_self`] at exactly the
/// recorded (addr, len) range. Prefer [`Resource::unmap_self`] when the
/// caller owns a typed wrapper; this free function is convenient for
/// DriverHosts that keep bootstrap resources as generic [`Handle`]
/// values. Fails with `NotFound` unless a matching mapping exists in
/// this process for this same resource.
pub fn unmap_self(resource: &Handle, addr: u64, len: u64) -> Result<u64> {
    let args = ResourceUnmapArgs {
        resource: resource.raw(),
        addr,
        len,
    };
    let ret = raw::syscall1(Syscall::ResourceUnmap, &args as *const _ as u64);
    raw::decode(ret).map(|unmapped| unmapped as u64)
}

/// Mark the target process as critical (see the kernel
/// `Process::mark_critical` docs). Fails with `AccessDenied` unless
/// the caller is the root userspace supervisor.
pub fn mark_process_critical(process_handle: HandleValue) -> Result<()> {
    let ret = raw::syscall1(Syscall::ProcessMarkCritical, process_handle as u64);
    raw::decode(ret)?;
    Ok(())
}

/// Wire-level ABI kind values, re-exported for callers that want to
/// name the enum without importing `huesos-abi` separately.
pub mod kind {
    use huesos_abi::ResourceKindAbi;

    /// x86 port I/O space.
    pub const IO_PORT: ResourceKindAbi = ResourceKindAbi::IoPort;
    /// Physical memory-mapped I/O region.
    pub const MMIO: ResourceKindAbi = ResourceKindAbi::Mmio;
    /// Physical interrupt vector / IRQ line.
    pub const IRQ: ResourceKindAbi = ResourceKindAbi::Irq;
    /// Atomic-halt / reboot / power-off capability.
    pub const POWER_CONTROL: ResourceKindAbi = ResourceKindAbi::PowerControl;
    /// Preallocated DMA pool capability for userspace DriverHosts.
    pub const DMA_POOL: ResourceKindAbi = ResourceKindAbi::DmaPool;
    /// One-shot boot volume-key transfer authority for KeyBroker.
    pub const VOLUME_KEY: ResourceKindAbi = ResourceKindAbi::VolumeKey;
}

/// Safe wrapper over an `IoPort` [`Resource`] handle. Provides typed
/// `read_u8`/`write_u8` methods that go through the kernel's
/// capability-checked `IoPortRead8`/`IoPortWrite8` syscalls.
pub struct IoPort {
    handle: Handle,
}

impl IoPort {
    /// Adopt an already-owned handle (e.g. one just received over a
    /// bootstrap channel) as an `IoPort` capability. The caller is
    /// responsible for having verified the handle really names an
    /// IoPort resource (the kernel will reject reads/writes with the
    /// wrong kind, so this is a safety-net, not a security check).
    pub fn from_handle(handle: Handle) -> Self {
        Self { handle }
    }

    /// The underlying raw handle, for passing to a syscall that needs
    /// it without transferring ownership.
    pub fn raw(&self) -> HandleValue {
        self.handle.raw()
    }

    /// Write one byte to `port`. Fails with `AccessDenied` if the port
    /// lies outside the resource's granted `[base, base+len)` range,
    /// or with `WrongType` if the handle does not name an IoPort
    /// resource.
    pub fn write_u8(&self, port: u16, value: u8) -> Result<()> {
        let ret = raw::syscall3(
            Syscall::IoPortWrite8,
            self.handle.raw() as u64,
            port as u64,
            value as u64,
        );
        raw::decode(ret)?;
        Ok(())
    }

    /// Read one byte from `port`. Same capability contract as
    /// [`Self::write_u8`].
    pub fn read_u8(&self, port: u16) -> Result<u8> {
        let ret = raw::syscall2(Syscall::IoPortRead8, self.handle.raw() as u64, port as u64);
        let value = raw::decode(ret)?;
        Ok(value as u8)
    }

    /// Write one 16-bit value to `port`. `port` must be 2-byte aligned
    /// and inside the resource range; `port == 0xCF8` (legacy config
    /// address) is the motivating client.
    pub fn write_u16(&self, port: u16, value: u16) -> Result<()> {
        let ret = raw::syscall3(
            Syscall::IoPortWrite16,
            self.handle.raw() as u64,
            port as u64,
            u64::from(value),
        );
        raw::decode(ret)?;
        Ok(())
    }

    /// Read one 16-bit value from `port`. Same contract as
    /// [`Self::write_u16`].
    pub fn read_u16(&self, port: u16) -> Result<u16> {
        let ret = raw::syscall2(Syscall::IoPortRead16, self.handle.raw() as u64, port as u64);
        let value = raw::decode(ret)?;
        Ok(value as u16)
    }

    /// Write one 32-bit value to `port`. `port` must be 4-byte aligned
    /// and inside the resource range.
    pub fn write_u32(&self, port: u16, value: u32) -> Result<()> {
        let ret = raw::syscall3(
            Syscall::IoPortWrite32,
            self.handle.raw() as u64,
            port as u64,
            u64::from(value),
        );
        raw::decode(ret)?;
        Ok(())
    }

    /// Read one 32-bit value from `port`. Same contract as
    /// [`Self::write_u32`].
    pub fn read_u32(&self, port: u16) -> Result<u32> {
        let ret = raw::syscall2(Syscall::IoPortRead32, self.handle.raw() as u64, port as u64);
        let value = raw::decode(ret)?;
        Ok(value as u32)
    }
}

/// Invoke the kernel's capability-gated atomic halt. Never returns on
/// success; on failure the kernel returns an `ErrorCode` and the
/// caller decides what to do. `power_control` must be a live handle
/// naming a [`ResourceKind::PowerControl`] resource; every other
/// process gets `AccessDenied`.
pub fn hard_halt(power_control: &Handle) -> ! {
    let ret = raw::syscall1(Syscall::HardHalt, power_control.raw() as u64);
    // If the kernel returned, halting failed. Fall through to an
    // exit-1 loop so the surrounding driver-manager's critical-exit
    // fallback still fires. This should never happen if the caller
    // holds a live PowerControl handle.
    let _ = raw::decode(ret);
    crate::process::exit(-1);
}

/// Invoke a capability-gated hardware power transition (`Halt`, `PowerOffS5`, or `Reboot`).
///
/// Requires a live [`kind::POWER_CONTROL`] resource handle (`shutdown-broker`).
/// Never returns on success; exits `-1` if rejected so the critical-process
/// fallback still fires.
pub fn power_transition(
    power_control: &Handle,
    action: huesos_abi::power::PowerTransitionAction,
    s5_valid: bool,
    slp_typa: u8,
    slp_typb: u8,
) -> ! {
    let detail = huesos_abi::power::pack_s5_detail(s5_valid, slp_typa, slp_typb);
    let ret = raw::syscall3(
        Syscall::PowerTransition,
        power_control.raw() as u64,
        action as u64,
        u64::from(detail),
    );
    let _ = raw::decode(ret);
    hard_halt(power_control);
}
