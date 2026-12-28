//! Handle syscalls.

use huesos_abi::{ErrorCode, HandleValue, INVALID_HANDLE};
use huesos_object::{Handle, Rights};

use crate::{SyscallResult, user_memory, util::current_proc};

pub(crate) fn sys_handle_close(handle: HandleValue) -> SyscallResult {
    if handle == INVALID_HANDLE {
        return Err(ErrorCode::BadHandle);
    }
    let proc = current_proc()?;
    let removed = proc.handles.remove(handle).ok_or(ErrorCode::BadHandle)?;
    let _ = removed;
    let _ = proc.job().release(huesos_quota::Resource::Handles, 1);
    Ok(0)
}

pub(crate) fn sys_handle_get_koid(handle: HandleValue, out_koid: *mut u64) -> SyscallResult {
    if handle == INVALID_HANDLE {
        return Err(ErrorCode::BadHandle);
    }
    user_memory::validate_write(out_koid)?;
    let proc = current_proc()?;
    let h = proc.handles.get(handle).ok_or(ErrorCode::BadHandle)?;
    // A koid is opaque identity, not authority: any valid handle may report
    // the object it names. Acting on the object still requires rights. Write
    // through the pointer rather than returning it in the signed syscall
    // result register so all 64 identity bits remain representable.
    user_memory::write_value(out_koid, &h.koid.0)?;
    Ok(0)
}

pub(crate) fn sys_handle_duplicate(
    handle: HandleValue,
    rights: u32,
    out: *mut HandleValue,
) -> SyscallResult {
    if handle == INVALID_HANDLE {
        return Err(ErrorCode::InvalidArgs);
    }
    user_memory::validate_write(out)?;

    let proc = current_proc()?;
    let h = proc.handles.get(handle).ok_or(ErrorCode::BadHandle)?;
    if !h.has_rights(Rights::DUPLICATE) {
        return Err(ErrorCode::AccessDenied);
    }
    let new_rights = if rights == huesos_abi::rights::SAME_RIGHTS {
        h.rights
    } else {
        let requested = Rights::from_bits(rights).ok_or(ErrorCode::InvalidArgs)?;
        // Duplication may preserve or reduce a capability, never amplify it.
        if !h.rights.contains(requested) {
            return Err(ErrorCode::AccessDenied);
        }
        requested
    };
    let job = proc.job();
    if !job.charge(huesos_quota::Resource::Handles, 1) {
        return Err(ErrorCode::NoMemory);
    }
    let res = proc
        .handles
        .add_with_commit(Handle::new(h.koid, new_rights), |new_hv| {
            user_memory::write_value(out, &new_hv)
        })
        .map(|_| 0);
    if res.is_err() {
        let _ = job.release(huesos_quota::Resource::Handles, 1);
    }
    res
}
