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

/// Bounds- and alignment-checked RAII window over a mapped `Mmio` or `DmaPool`
/// [`Resource`] capability.
///
/// Never exposes Rust `&[u8]`/`&mut [u8]` references to hardware-shared memory,
/// preventing aliasing undefined behaviour under concurrent DMA writes, and
/// automatically unmaps `[base, base + len)` on [`Drop`].
pub struct MappedWindow {
    resource: Handle,
    base: usize,
    len: usize,
    writable: bool,
}

impl MappedWindow {
    /// Map `[resource_offset, resource_offset + len)` of `resource` into the
    /// caller's root VMAR at page-aligned `addr` with `flags` (`vmar_flags`).
    pub fn map(
        resource: Handle,
        resource_offset: u64,
        addr: u64,
        len: u64,
        flags: u32,
    ) -> Result<Self> {
        if len == 0
            || (len & 0xFFF) != 0
            || (addr & 0xFFF) != 0
            || (flags & huesos_abi::vmar_flags::READ) == 0
        {
            return Err(huesos_abi::ErrorCode::InvalidArgs);
        }
        let mapped = map_self(&resource, resource_offset, addr, len, flags)? as usize;
        if (mapped & 0xFFF) != 0 {
            let _ = unmap_self(&resource, mapped as u64, len);
            return Err(huesos_abi::ErrorCode::InvalidArgs);
        }
        Ok(Self {
            resource,
            base: mapped,
            len: len as usize,
            writable: (flags & huesos_abi::vmar_flags::WRITE) != 0,
        })
    }

    /// Mapped virtual base address in this process.
    pub const fn base(&self) -> usize {
        self.base
    }

    /// Mapped byte length.
    pub const fn len(&self) -> usize {
        self.len
    }

    /// True if this window has already been unmapped.
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Explicitly unmap the window (for example prior to `DeviceLease::ack_unbind`).
    pub fn unmap(&mut self) -> Result<()> {
        if self.len != 0 {
            let len = self.len as u64;
            self.len = 0;
            unmap_self(&self.resource, self.base as u64, len)?;
        }
        Ok(())
    }

    fn volatile_load(&self, offset: usize, width: usize) -> Option<u64> {
        let end = offset.checked_add(width)?;
        if end > self.len || (offset & (width - 1)) != 0 {
            return None;
        }
        let addr = self.base + offset;
        // SAFETY: `[self.base, self.base + self.len)` is mapped readable by the
        // kernel until `Drop`/`unmap_into_handle`, `offset + width <= self.len`,
        // and `self.base` is 4 KiB-aligned so `(offset & (width - 1)) == 0`
        // guarantees natural alignment for volatile load without creating references.
        let val = unsafe {
            match width {
                1 => u64::from(core::ptr::read_volatile(addr as *const u8)),
                2 => u64::from(core::ptr::read_volatile(addr as *const u16)),
                4 => u64::from(core::ptr::read_volatile(addr as *const u32)),
                8 => core::ptr::read_volatile(addr as *const u64),
                _ => return None,
            }
        };
        Some(val)
    }

    fn volatile_store(&self, offset: usize, width: usize, value: u64) -> bool {
        if !self.writable {
            return false;
        }
        let Some(end) = offset.checked_add(width) else {
            return false;
        };
        if end > self.len || (offset & (width - 1)) != 0 {
            return false;
        }
        let addr = self.base + offset;
        // SAFETY: `[self.base, self.base + self.len)` is mapped writable by the
        // kernel until `Drop`/`unmap_into_handle`, `offset + width <= self.len`,
        // and `self.base` is 4 KiB-aligned so `(offset & (width - 1)) == 0`
        // guarantees natural alignment for volatile store without creating references.
        unsafe {
            match width {
                1 => core::ptr::write_volatile(addr as *mut u8, value as u8),
                2 => core::ptr::write_volatile(addr as *mut u16, value as u16),
                4 => core::ptr::write_volatile(addr as *mut u32, value as u32),
                8 => core::ptr::write_volatile(addr as *mut u64, value),
                _ => return false,
            }
        }
        true
    }

    /// Perform an 8-bit volatile load at `offset` (`0` if out of bounds).
    pub fn read_u8(&self, offset: usize) -> u8 {
        self.volatile_load(offset, 1).unwrap_or(0) as u8
    }

    /// Perform a 2-byte aligned 16-bit volatile load at `offset` (`0` if out of bounds).
    pub fn read_u16(&self, offset: usize) -> u16 {
        self.volatile_load(offset, 2).unwrap_or(0) as u16
    }

    /// Perform a 4-byte aligned 32-bit volatile load at `offset` (`0` if out of bounds).
    pub fn read_u32(&self, offset: usize) -> u32 {
        self.volatile_load(offset, 4).unwrap_or(0) as u32
    }

    /// Perform an 8-bit volatile store at `offset`.
    pub fn write_u8(&self, offset: usize, value: u8) -> bool {
        self.volatile_store(offset, 1, u64::from(value))
    }

    /// Perform a 2-byte aligned 16-bit volatile store at `offset`.
    pub fn write_u16(&self, offset: usize, value: u16) -> bool {
        self.volatile_store(offset, 2, u64::from(value))
    }

    /// Perform a 4-byte aligned 32-bit volatile store at `offset`.
    pub fn write_u32(&self, offset: usize, value: u32) -> bool {
        self.volatile_store(offset, 4, u64::from(value))
    }

    /// Copy `dst.len()` bytes out of `[offset, offset + dst.len())` using volatile reads.
    pub fn copy_to_slice(&self, offset: usize, dst: &mut [u8]) -> bool {
        let Some(end) = offset.checked_add(dst.len()) else {
            return false;
        };
        if end > self.len {
            return false;
        }
        let mut i = 0usize;
        while i < dst.len() && ((offset + i) & 7) != 0 {
            dst[i] = self.read_u8(offset + i);
            i += 1;
        }
        while i + 8 <= dst.len() {
            let q = self.volatile_load(offset + i, 8).unwrap_or(0).to_le_bytes();
            dst[i..i + 8].copy_from_slice(&q);
            i += 8;
        }
        while i < dst.len() {
            dst[i] = self.read_u8(offset + i);
            i += 1;
        }
        true
    }

    /// Copy `src.len()` bytes into `[offset, offset + src.len())` using volatile writes.
    pub fn copy_from_slice(&self, offset: usize, src: &[u8]) -> bool {
        if !self.writable {
            return false;
        }
        let Some(end) = offset.checked_add(src.len()) else {
            return false;
        };
        if end > self.len {
            return false;
        }
        let mut i = 0usize;
        while i < src.len() && ((offset + i) & 7) != 0 {
            let _ = self.write_u8(offset + i, src[i]);
            i += 1;
        }
        while i + 8 <= src.len() {
            let mut q = [0u8; 8];
            q.copy_from_slice(&src[i..i + 8]);
            let _ = self.volatile_store(offset + i, 8, u64::from_le_bytes(q));
            i += 8;
        }
        while i < src.len() {
            let _ = self.write_u8(offset + i, src[i]);
            i += 1;
        }
        true
    }

    /// Zero `[offset, offset + count)` using volatile writes.
    pub fn zero_range(&self, offset: usize, count: usize) -> bool {
        if !self.writable {
            return false;
        }
        let Some(end) = offset.checked_add(count) else {
            return false;
        };
        if end > self.len {
            return false;
        }
        let mut i = 0usize;
        while i < count && ((offset + i) & 7) != 0 {
            let _ = self.write_u8(offset + i, 0);
            i += 1;
        }
        while i + 8 <= count {
            let _ = self.volatile_store(offset + i, 8, 0);
            i += 8;
        }
        while i < count {
            let _ = self.write_u8(offset + i, 0);
            i += 1;
        }
        true
    }
}

impl Drop for MappedWindow {
    fn drop(&mut self) {
        if self.len != 0 {
            let _ = unmap_self(&self.resource, self.base as u64, self.len as u64);
            self.len = 0;
        }
    }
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
    let packed = huesos_abi::power::pack_power_transition(action, s5_valid, slp_typa, slp_typb);
    let ret = raw::syscall2(Syscall::PowerTransition, power_control.raw() as u64, packed);
    let _ = raw::decode(ret);
    hard_halt(power_control);
}
