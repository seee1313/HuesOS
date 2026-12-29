//! `Io*` devices, IRP stack dispatch, MDLs, symbolic links, and work items
//! inside `driver-host-win64`.

use huesos_pe::sys_abi::{STATUS_INVALID_PARAMETER, STATUS_NO_MEMORY, STATUS_SUCCESS};

pub const MAX_DEVICES: usize = 16;
pub const MAX_IRPS: usize = 32;
pub const MAX_MDLS: usize = 32;
pub const MAX_SYMLINKS: usize = 16;
pub const MAX_WORK_ITEMS: usize = 16;
pub const MAX_IRP_STACK: usize = 8;

/// Completion routine signature invoked on `IoCompleteRequest`.
pub type IrpCompletionFn = fn(device_id: usize, irp_id: usize, context: u64, status: i32) -> i32;
/// Work item callback signature invoked when the host worker drains items.
pub type WorkItemFn = fn(device_id: usize, context: u64);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IoError {
    TableFull,
    InvalidHandle,
    StackExhausted,
    NameTooLong,
    NameNotFound,
}

impl IoError {
    pub const fn to_ntstatus(self) -> i32 {
        match self {
            Self::TableFull => STATUS_NO_MEMORY,
            Self::InvalidHandle | Self::StackExhausted | Self::NameTooLong | Self::NameNotFound => {
                STATUS_INVALID_PARAMETER
            }
        }
    }
}

#[derive(Debug, Clone, Copy)]
pub struct DeviceObject {
    pub active: bool,
    pub device_type: u32,
    pub attached_to: Option<usize>,
    pub name_len: usize,
    pub name: [u8; 64],
}

impl DeviceObject {
    pub const EMPTY: Self = Self {
        active: false,
        device_type: 0,
        attached_to: None,
        name_len: 0,
        name: [0; 64],
    };
}

#[derive(Debug, Clone, Copy)]
pub struct IrpStackLocation {
    pub major_function: u8,
    pub minor_function: u8,
    pub device_id: usize,
    pub control_flags: u8,
    pub ioctl_code: u32,
    pub completion: Option<IrpCompletionFn>,
    pub completion_ctx: u64,
}

impl IrpStackLocation {
    pub const EMPTY: Self = Self {
        major_function: 0,
        minor_function: 0,
        device_id: 0,
        control_flags: 0,
        ioctl_code: 0,
        completion: None,
        completion_ctx: 0,
    };
}

#[derive(Debug, Clone, Copy)]
pub struct Irp {
    pub active: bool,
    pub stack_size: usize,
    pub current_location: usize,
    pub pending: bool,
    pub status: i32,
    pub information: usize,
    pub cancelled: bool,
    pub stack: [IrpStackLocation; MAX_IRP_STACK],
}

impl Irp {
    pub const EMPTY: Self = Self {
        active: false,
        stack_size: 0,
        current_location: 0,
        pending: false,
        status: STATUS_SUCCESS,
        information: 0,
        cancelled: false,
        stack: [IrpStackLocation::EMPTY; MAX_IRP_STACK],
    };
}

/// Memory Descriptor List (`MDL`) anchored to a driver pool offset.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Mdl {
    pub active: bool,
    pub virtual_addr: u64,
    pub byte_offset: u32,
    pub byte_count: u32,
    pub locked: bool,
    pub non_paged_built: bool,
}

impl Mdl {
    pub const EMPTY: Self = Self {
        active: false,
        virtual_addr: 0,
        byte_offset: 0,
        byte_count: 0,
        locked: false,
        non_paged_built: false,
    };
}

#[derive(Debug, Clone, Copy)]
struct SymLink {
    active: bool,
    link_len: usize,
    target_len: usize,
    link: [u8; 64],
    target: [u8; 64],
}

impl SymLink {
    const EMPTY: Self = Self {
        active: false,
        link_len: 0,
        target_len: 0,
        link: [0; 64],
        target: [0; 64],
    };
}

#[derive(Debug, Clone, Copy)]
struct WorkItem {
    active: bool,
    queued: bool,
    device_id: usize,
    callback: Option<WorkItemFn>,
    context: u64,
}

impl WorkItem {
    const EMPTY: Self = Self {
        active: false,
        queued: false,
        device_id: 0,
        callback: None,
        context: 0,
    };
}

/// Fixed-capacity `Io*` subsystem owned inside `PKRU_KEY_SHIM`.
pub struct IoState {
    pub devices: [DeviceObject; MAX_DEVICES],
    pub irps: [Irp; MAX_IRPS],
    pub mdls: [Mdl; MAX_MDLS],
    symlinks: [SymLink; MAX_SYMLINKS],
    work_items: [WorkItem; MAX_WORK_ITEMS],
}

impl IoState {
    pub const fn new() -> Self {
        Self {
            devices: [DeviceObject::EMPTY; MAX_DEVICES],
            irps: [Irp::EMPTY; MAX_IRPS],
            mdls: [Mdl::EMPTY; MAX_MDLS],
            symlinks: [SymLink::EMPTY; MAX_SYMLINKS],
            work_items: [WorkItem::EMPTY; MAX_WORK_ITEMS],
        }
    }

    pub fn io_create_device(&mut self, device_type: u32, name: &[u8]) -> Result<usize, IoError> {
        if name.len() > 64 {
            return Err(IoError::NameTooLong);
        }
        let idx = self
            .devices
            .iter()
            .position(|d| !d.active)
            .ok_or(IoError::TableFull)?;
        let mut dev = DeviceObject::EMPTY;
        dev.active = true;
        dev.device_type = device_type;
        dev.name_len = name.len();
        dev.name[..name.len()].copy_from_slice(name);
        self.devices[idx] = dev;
        Ok(idx)
    }

    pub fn io_delete_device(&mut self, dev_id: usize) -> Result<(), IoError> {
        let dev = self.devices.get_mut(dev_id).ok_or(IoError::InvalidHandle)?;
        if !dev.active {
            return Err(IoError::InvalidHandle);
        }
        *dev = DeviceObject::EMPTY;
        Ok(())
    }

    pub fn io_attach_device_to_stack(
        &mut self,
        source_dev: usize,
        target_dev: usize,
    ) -> Result<usize, IoError> {
        if !self.devices.get(target_dev).is_some_and(|d| d.active) {
            return Err(IoError::InvalidHandle);
        }
        let src = self
            .devices
            .get_mut(source_dev)
            .ok_or(IoError::InvalidHandle)?;
        if !src.active {
            return Err(IoError::InvalidHandle);
        }
        src.attached_to = Some(target_dev);
        Ok(target_dev)
    }

    pub fn io_detach_device(&mut self, source_dev: usize) -> Result<(), IoError> {
        let src = self
            .devices
            .get_mut(source_dev)
            .ok_or(IoError::InvalidHandle)?;
        if !src.active {
            return Err(IoError::InvalidHandle);
        }
        src.attached_to = None;
        Ok(())
    }

    pub fn io_allocate_irp(&mut self, stack_size: usize) -> Result<usize, IoError> {
        if stack_size == 0 || stack_size > MAX_IRP_STACK {
            return Err(IoError::StackExhausted);
        }
        let idx = self
            .irps
            .iter()
            .position(|i| !i.active)
            .ok_or(IoError::TableFull)?;
        let mut irp = Irp::EMPTY;
        irp.active = true;
        irp.stack_size = stack_size;
        irp.current_location = stack_size;
        self.irps[idx] = irp;
        Ok(idx)
    }

    pub fn io_free_irp(&mut self, irp_id: usize) -> Result<(), IoError> {
        let irp = self.irps.get_mut(irp_id).ok_or(IoError::InvalidHandle)?;
        if !irp.active {
            return Err(IoError::InvalidHandle);
        }
        *irp = Irp::EMPTY;
        Ok(())
    }

    pub fn io_get_next_irp_stack_location(
        &mut self,
        irp_id: usize,
    ) -> Result<&mut IrpStackLocation, IoError> {
        let irp = self.irps.get_mut(irp_id).ok_or(IoError::InvalidHandle)?;
        if !irp.active || irp.current_location == 0 {
            return Err(IoError::StackExhausted);
        }
        Ok(&mut irp.stack[irp.current_location - 1])
    }

    pub fn io_set_next_irp_stack_location(&mut self, irp_id: usize) -> Result<(), IoError> {
        let irp = self.irps.get_mut(irp_id).ok_or(IoError::InvalidHandle)?;
        if !irp.active || irp.current_location == 0 {
            return Err(IoError::StackExhausted);
        }
        irp.current_location -= 1;
        Ok(())
    }

    pub fn io_mark_irp_pending(&mut self, irp_id: usize) -> Result<(), IoError> {
        let irp = self.irps.get_mut(irp_id).ok_or(IoError::InvalidHandle)?;
        if !irp.active {
            return Err(IoError::InvalidHandle);
        }
        irp.pending = true;
        Ok(())
    }

    pub fn io_set_completion_routine(
        &mut self,
        irp_id: usize,
        routine: IrpCompletionFn,
        context: u64,
    ) -> Result<(), IoError> {
        let loc = self.io_get_next_irp_stack_location(irp_id)?;
        loc.completion = Some(routine);
        loc.completion_ctx = context;
        Ok(())
    }

    /// `IoCompleteRequest` / `IofCompleteRequest`: unwinds active completion
    /// routines from current location back to top of IRP stack.
    pub fn io_complete_request(
        &mut self,
        irp_id: usize,
        status: i32,
        info: usize,
    ) -> Result<usize, IoError> {
        let (stack_size, start_loc, snapshot) = {
            let irp = self.irps.get_mut(irp_id).ok_or(IoError::InvalidHandle)?;
            if !irp.active {
                return Err(IoError::InvalidHandle);
            }
            irp.status = status;
            irp.information = info;
            (irp.stack_size, irp.current_location, irp.stack)
        };
        let mut invoked = 0usize;
        let mut loc = start_loc;
        while loc < stack_size {
            if let Some(cb) = snapshot[loc].completion {
                let _ = cb(
                    snapshot[loc].device_id,
                    irp_id,
                    snapshot[loc].completion_ctx,
                    status,
                );
                invoked += 1;
            }
            loc += 1;
        }
        Ok(invoked)
    }

    pub fn io_allocate_mdl(&mut self, va: u64, length: u32) -> Result<usize, IoError> {
        let idx = self
            .mdls
            .iter()
            .position(|m| !m.active)
            .ok_or(IoError::TableFull)?;
        self.mdls[idx] = Mdl {
            active: true,
            virtual_addr: va,
            byte_offset: (va & 0xFFF) as u32,
            byte_count: length,
            locked: false,
            non_paged_built: false,
        };
        Ok(idx)
    }

    pub fn mm_build_mdl_for_non_paged_pool(&mut self, mdl_id: usize) -> Result<(), IoError> {
        let mdl = self.mdls.get_mut(mdl_id).ok_or(IoError::InvalidHandle)?;
        if !mdl.active {
            return Err(IoError::InvalidHandle);
        }
        mdl.non_paged_built = true;
        mdl.locked = true;
        Ok(())
    }

    pub fn io_free_mdl(&mut self, mdl_id: usize) -> Result<(), IoError> {
        let mdl = self.mdls.get_mut(mdl_id).ok_or(IoError::InvalidHandle)?;
        if !mdl.active {
            return Err(IoError::InvalidHandle);
        }
        *mdl = Mdl::EMPTY;
        Ok(())
    }

    pub fn io_create_symbolic_link(&mut self, link: &[u8], target: &[u8]) -> Result<(), IoError> {
        if link.len() > 64 || target.len() > 64 {
            return Err(IoError::NameTooLong);
        }
        let idx = self
            .symlinks
            .iter()
            .position(|s| !s.active)
            .ok_or(IoError::TableFull)?;
        let mut entry = SymLink::EMPTY;
        entry.active = true;
        entry.link_len = link.len();
        entry.target_len = target.len();
        entry.link[..link.len()].copy_from_slice(link);
        entry.target[..target.len()].copy_from_slice(target);
        self.symlinks[idx] = entry;
        Ok(())
    }

    pub fn io_delete_symbolic_link(&mut self, link: &[u8]) -> Result<(), IoError> {
        let idx = self
            .symlinks
            .iter()
            .position(|s| s.active && &s.link[..s.link_len] == link)
            .ok_or(IoError::NameNotFound)?;
        self.symlinks[idx] = SymLink::EMPTY;
        Ok(())
    }

    pub fn io_allocate_work_item(&mut self, device_id: usize) -> Result<usize, IoError> {
        if !self.devices.get(device_id).is_some_and(|d| d.active) {
            return Err(IoError::InvalidHandle);
        }
        let idx = self
            .work_items
            .iter()
            .position(|w| !w.active)
            .ok_or(IoError::TableFull)?;
        self.work_items[idx] = WorkItem {
            active: true,
            queued: false,
            device_id,
            callback: None,
            context: 0,
        };
        Ok(idx)
    }

    pub fn io_queue_work_item(
        &mut self,
        id: usize,
        callback: WorkItemFn,
        context: u64,
    ) -> Result<(), IoError> {
        let wi = self.work_items.get_mut(id).ok_or(IoError::InvalidHandle)?;
        if !wi.active {
            return Err(IoError::InvalidHandle);
        }
        wi.callback = Some(callback);
        wi.context = context;
        wi.queued = true;
        Ok(())
    }

    pub fn drain_work_items(&mut self) -> usize {
        let mut ran = 0usize;
        for wi in &mut self.work_items {
            if wi.active && wi.queued {
                wi.queued = false;
                if let Some(cb) = wi.callback {
                    cb(wi.device_id, wi.context);
                    ran += 1;
                }
            }
        }
        ran
    }

    pub fn io_free_work_item(&mut self, id: usize) -> Result<(), IoError> {
        let wi = self.work_items.get_mut(id).ok_or(IoError::InvalidHandle)?;
        if !wi.active {
            return Err(IoError::InvalidHandle);
        }
        *wi = WorkItem::EMPTY;
        Ok(())
    }

    pub fn active_device_count(&self) -> usize {
        self.devices.iter().filter(|d| d.active).count()
    }
}

impl Default for IoState {
    fn default() -> Self {
        Self::new()
    }
}
