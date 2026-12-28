//! Channel IPC syscalls.

use huesos_abi::{ChannelConsumeArgs, ChannelPeekArgs, ChannelReadEtcArgs, ErrorCode, HandleValue};
use huesos_handlemove as handlemove;
use huesos_object::{
    ChannelRecvError, ChannelSendFailure, Handle, KernelObject, KernelObjectExt, Rights,
};

use crate::{user_memory, util::current_proc, SyscallResult};

fn map_recv_error(error: ChannelRecvError) -> huesos_abi::ErrorCode {
    match error {
        ChannelRecvError::BytesTooSmall | ChannelRecvError::HandlesTooSmall => {
            ErrorCode::InvalidArgs
        }
        ChannelRecvError::PeerClosed => ErrorCode::PeerClosed,
    }
}

fn map_send_failure(failure: ChannelSendFailure) -> ErrorCode {
    match failure {
        ChannelSendFailure::PeerClosed => ErrorCode::PeerClosed,
        ChannelSendFailure::QuotaExceeded => ErrorCode::ShouldWait,
        ChannelSendFailure::OutOfMemory => ErrorCode::NoMemory,
    }
}

fn policy_rights(rights: Rights) -> handlemove::Rights {
    let mut out = handlemove::Rights::NONE;
    if rights.contains(Rights::DUPLICATE) {
        out = out.union(handlemove::Rights::DUPLICATE);
    }
    if rights.contains(Rights::TRANSFER) {
        out = out.union(handlemove::Rights::TRANSFER);
    }
    if rights.contains(Rights::READ) {
        out = out.union(handlemove::Rights::READ);
    }
    if rights.contains(Rights::WRITE) {
        out = out.union(handlemove::Rights::WRITE);
    }
    out
}

fn validate_move_dispositions(
    proc: &huesos_object::Process,
    raw_handles: &[HandleValue],
) -> Result<(), ErrorCode> {
    let mut src = handlemove::HandleTable::<{ user_memory::MAX_CHANNEL_HANDLES }>::new();
    let mut dst = handlemove::HandleTable::<{ user_memory::MAX_CHANNEL_HANDLES }>::new();
    let mut unique_raw = [0 as HandleValue; user_memory::MAX_CHANNEL_HANDLES];
    let mut unique_policy = [0u64; user_memory::MAX_CHANNEL_HANDLES];
    let mut unique_count = 0usize;
    let mut disps = [handlemove::Disposition {
        handle: 0,
        op: handlemove::DispOp::Move,
        rights: handlemove::Rights::NONE,
    }; user_memory::MAX_CHANNEL_HANDLES];

    for (index, &hv) in raw_handles.iter().enumerate() {
        let handle = proc.handles.get(hv).ok_or(ErrorCode::BadHandle)?;
        let rights = policy_rights(handle.rights);
        let mut policy_handle = None;
        for existing in 0..unique_count {
            if unique_raw[existing] == hv {
                policy_handle = Some(unique_policy[existing]);
                break;
            }
        }
        let policy_handle = match policy_handle {
            Some(value) => value,
            None => {
                let inserted = src.insert(rights).ok_or(ErrorCode::Internal)?;
                unique_raw[unique_count] = hv;
                unique_policy[unique_count] = inserted;
                unique_count += 1;
                inserted
            }
        };
        disps[index] = handlemove::Disposition {
            handle: policy_handle,
            op: handlemove::DispOp::Move,
            rights,
        };
    }

    handlemove::transfer(&mut src, &mut dst, &disps[..raw_handles.len()]).map_err(|error| {
        match error {
            handlemove::TransferError::NoSuchHandle => ErrorCode::BadHandle,
            handlemove::TransferError::MissingRight => ErrorCode::AccessDenied,
            handlemove::TransferError::AlreadyStaged => ErrorCode::InvalidArgs,
            handlemove::TransferError::DestinationFull => ErrorCode::NoMemory,
        }
    })?;
    Ok(())
}

pub(crate) fn sys_channel_create(out0: *mut HandleValue, out1: *mut HandleValue) -> SyscallResult {
    if out0 == out1 {
        return Err(ErrorCode::InvalidArgs);
    }
    user_memory::validate_write(out0)?;
    user_memory::validate_write(out1)?;

    let proc = current_proc()?;
    let job = proc.job();
    if !job.charge(huesos_quota::Resource::Channels, 2) {
        return Err(ErrorCode::NoMemory);
    }
    if !job.charge(huesos_quota::Resource::Handles, 2) {
        let _ = job.release(huesos_quota::Resource::Channels, 2);
        return Err(ErrorCode::NoMemory);
    }
    let (ch0, ch1) = match huesos_object::Channel::pair() {
        Ok(pair) => pair,
        Err(_) => {
            let _ = job.release(huesos_quota::Resource::Handles, 2);
            let _ = job.release(huesos_quota::Resource::Channels, 2);
            return Err(ErrorCode::NoMemory);
        }
    };
    let koid0 = ch0.koid();
    let koid1 = ch1.koid();
    huesos_object::register_object(ch0);
    huesos_object::register_object(ch1);
    let res = proc
        .handles
        .add_pair_with_commit(
            Handle::new(koid0, Rights::DEFAULT),
            Handle::new(koid1, Rights::DEFAULT),
            |hv0, hv1| {
                user_memory::write_value(out0, &hv0)?;
                user_memory::write_value(out1, &hv1)
            },
        )
        .map(|_| 0);
    if res.is_err() {
        huesos_object::unregister_object(koid0);
        huesos_object::unregister_object(koid1);
        let _ = job.release(huesos_quota::Resource::Handles, 2);
        let _ = job.release(huesos_quota::Resource::Channels, 2);
    }
    res
}

pub(crate) fn sys_channel_write(
    handle: HandleValue,
    bytes: *const u8,
    num_bytes: u32,
    handles: *const HandleValue,
    num_handles: u32,
) -> SyscallResult {
    let byte_count = num_bytes as usize;
    let handle_count = num_handles as usize;
    if byte_count > user_memory::MAX_CHANNEL_BYTES
        || handle_count > user_memory::MAX_CHANNEL_HANDLES
    {
        return Err(ErrorCode::InvalidArgs);
    }

    let proc = current_proc()?;
    let h = proc.handles.get(handle).ok_or(ErrorCode::BadHandle)?;
    if !h.has_rights(Rights::WRITE) {
        return Err(ErrorCode::AccessDenied);
    }
    let obj = huesos_object::lookup_object(h.koid).ok_or(ErrorCode::BadHandle)?;
    let ch = obj
        .downcast_ref::<huesos_object::Channel>()
        .ok_or(ErrorCode::WrongType)?;

    if byte_count <= huesos_object::CHANNEL_INLINE_BYTES
        && handle_count <= huesos_object::CHANNEL_INLINE_HANDLES
    {
        let mut inline_bytes = [0u8; huesos_object::CHANNEL_INLINE_BYTES];
        user_memory::copy_from_user_into(bytes, &mut inline_bytes[..byte_count])?;
        let mut raw_handles = [0 as HandleValue; huesos_object::CHANNEL_INLINE_HANDLES];
        for (index, slot) in raw_handles[..handle_count].iter_mut().enumerate() {
            *slot = user_memory::read_value(handles.wrapping_add(index))?;
        }
        validate_move_dispositions(&proc, &raw_handles[..handle_count])?;
        let mut transferred =
            [huesos_object::Handle::new(huesos_object::Koid::INVALID, Rights::DEFAULT);
                huesos_object::CHANNEL_INLINE_HANDLES];
        proc.handles
            .remove_many_keep_alive_into(&raw_handles[..handle_count], &mut transferred)
            .map_err(|error| match error {
                huesos_object::HandleTableError::Missing => ErrorCode::BadHandle,
                huesos_object::HandleTableError::Duplicate => ErrorCode::InvalidArgs,
                huesos_object::HandleTableError::OutOfMemory => ErrorCode::NoMemory,
            })?;
        let message = huesos_object::ChannelMessage::inline(
            &inline_bytes[..byte_count],
            &transferred[..handle_count],
        )
        .ok_or(ErrorCode::Internal)?;
        return send_or_restore(ch, &proc, &raw_handles[..handle_count], message);
    }

    // Slow path: snapshot larger caller-controlled memory into bounded Vecs.
    let data = user_memory::copy_from_user(bytes, byte_count)?;
    let raw_handles = user_memory::read_array(handles, handle_count)?;
    validate_move_dispositions(&proc, &raw_handles)?;
    let transferred =
        proc.handles
            .remove_many_keep_alive(&raw_handles)
            .map_err(|error| match error {
                huesos_object::HandleTableError::Missing => ErrorCode::BadHandle,
                huesos_object::HandleTableError::Duplicate => ErrorCode::InvalidArgs,
                huesos_object::HandleTableError::OutOfMemory => ErrorCode::NoMemory,
            })?;
    let message = huesos_object::ChannelMessage::new(data, transferred);
    send_or_restore(ch, &proc, &raw_handles, message)
}

/// Send bytes already copied into kernel memory through a caller-owned channel
/// without exposing a second user-memory copy path. Used by bounded kernel
/// adapters such as the ring-3 hotplug trigger.
pub(crate) fn sys_channel_write_kernel_bytes(handle: HandleValue, bytes: &[u8]) -> SyscallResult {
    if bytes.len() > user_memory::MAX_CHANNEL_BYTES {
        return Err(ErrorCode::InvalidArgs);
    }
    let proc = current_proc()?;
    let h = proc.handles.get(handle).ok_or(ErrorCode::BadHandle)?;
    if !h.has_rights(Rights::WRITE) {
        return Err(ErrorCode::AccessDenied);
    }
    let obj = huesos_object::lookup_object(h.koid).ok_or(ErrorCode::BadHandle)?;
    let ch = obj
        .downcast_ref::<huesos_object::Channel>()
        .ok_or(ErrorCode::WrongType)?;
    let message =
        huesos_object::ChannelMessage::inline(bytes, &[]).ok_or(ErrorCode::InvalidArgs)?;
    match ch.send(message) {
        Ok(()) => Ok(0),
        Err(error) => {
            let (_message, reason) = error.into_parts();
            Err(map_send_failure(reason))
        }
    }
}

fn send_or_restore(
    ch: &huesos_object::Channel,
    proc: &huesos_object::Process,
    raw_handles: &[HandleValue],
    message: huesos_object::ChannelMessage,
) -> SyscallResult {
    match ch.send(message) {
        Ok(()) => Ok(0),
        Err(error) => {
            let (mut message, reason) = error.into_parts();
            let mut restored =
                [huesos_object::Handle::new(huesos_object::Koid::INVALID, Rights::DEFAULT);
                    user_memory::MAX_CHANNEL_HANDLES];
            let restored_count = message.take_handles_into(&mut restored);
            for (hv, inner_h) in raw_handles
                .iter()
                .copied()
                .zip(restored[..restored_count].iter().copied())
            {
                match proc.handles.restore_existing_at(hv, inner_h) {
                    Ok(()) => {}
                    Err(lost) => huesos_object::note_handle_close(lost.koid),
                }
            }
            Err(map_send_failure(reason))
        }
    }
}

pub(crate) fn sys_channel_read(
    handle: HandleValue,
    buf: *mut u8,
    len: u32,
    out_actual: *mut u32,
    wait_mode: u64,
) -> SyscallResult {
    let capacity = len as usize;
    if capacity > user_memory::MAX_CHANNEL_BYTES {
        return Err(ErrorCode::InvalidArgs);
    }
    // Validate before blocking/dequeueing. Zero-capacity reads may use a null
    // byte pointer, but the actual-count output is always required.
    user_memory::validate_range(buf as u64, capacity, true)?;
    user_memory::validate_write(out_actual)?;

    let proc = current_proc()?;
    let h = proc.handles.get(handle).ok_or(ErrorCode::BadHandle)?;
    if !h.has_rights(Rights::READ) {
        return Err(ErrorCode::AccessDenied);
    }
    let obj = huesos_object::lookup_object(h.koid).ok_or(ErrorCode::BadHandle)?;
    let ch = obj
        .downcast_ref::<huesos_object::Channel>()
        .ok_or(ErrorCode::WrongType)?;
    let msg = match wait_mode {
        0 => match ch.recv_if_fits(capacity, 0) {
            Ok(Some(msg)) => msg,
            Ok(None) => return Err(ErrorCode::ShouldWait),
            Err(error) => return Err(map_recv_error(error)),
        },
        1 => ch
            .recv_if_fits_blocking(capacity, 0)
            .map_err(map_recv_error)?,
        ticks => loop {
            match ch.recv_if_fits(capacity, 0) {
                Ok(Some(msg)) => break msg,
                Ok(None) => {
                    let prepared = ch.reader_queue().prepare().ok_or(ErrorCode::PeerClosed)?;
                    match ch.recv_if_fits(capacity, 0) {
                        Ok(Some(msg)) => {
                            prepared.cancel();
                            break msg;
                        }
                        Ok(None) => match prepared.park_timeout(ticks) {
                            huesos_object::wait::ParkResult::Woken => continue,
                            huesos_object::wait::ParkResult::TimedOut => {
                                return Err(ErrorCode::TimedOut);
                            }
                        },
                        Err(error) => {
                            prepared.cancel();
                            return Err(map_recv_error(error));
                        }
                    }
                }
                Err(error) => return Err(map_recv_error(error)),
            }
        },
    };

    user_memory::copy_to_user(buf, msg.data())?;
    user_memory::write_value(out_actual, &(msg.data_len() as u32))?;
    Ok(0)
}

pub(crate) fn sys_channel_read_etc(
    args_ptr: *const ChannelReadEtcArgs,
    wait_mode: u64,
) -> SyscallResult {
    let args = user_memory::read_value(args_ptr)?;
    let byte_capacity = args.bytes_capacity as usize;
    let handle_capacity = args.handles_capacity as usize;
    if byte_capacity > user_memory::MAX_CHANNEL_BYTES
        || handle_capacity > user_memory::MAX_CHANNEL_HANDLES
    {
        return Err(ErrorCode::InvalidArgs);
    }

    // Validate every destination before waiting or consuming the message.
    user_memory::validate_range(args.bytes as u64, byte_capacity, true)?;
    user_memory::validate_write_array(args.handles, handle_capacity)?;
    user_memory::validate_write(args.out_bytes)?;
    user_memory::validate_write(args.out_handles)?;

    let proc = current_proc()?;
    let h = proc.handles.get(args.channel).ok_or(ErrorCode::BadHandle)?;
    if !h.has_rights(Rights::READ) {
        return Err(ErrorCode::AccessDenied);
    }
    let obj = huesos_object::lookup_object(h.koid).ok_or(ErrorCode::BadHandle)?;
    let ch = obj
        .downcast_ref::<huesos_object::Channel>()
        .ok_or(ErrorCode::WrongType)?;
    let mut msg = if wait_mode == 0 {
        match ch.recv_if_fits(byte_capacity, handle_capacity) {
            Ok(Some(msg)) => msg,
            Ok(None) => return Err(ErrorCode::ShouldWait),
            Err(error) => return Err(map_recv_error(error)),
        }
    } else {
        match ch.recv_if_fits_blocking(byte_capacity, handle_capacity) {
            Ok(msg) => msg,
            Err(error) => return Err(map_recv_error(error)),
        }
    };

    user_memory::copy_to_user(args.bytes, msg.data())?;
    user_memory::write_value(args.out_bytes, &(msg.data_len() as u32))?;

    let mut transferred =
        [huesos_object::Handle::new(huesos_object::Koid::INVALID, Rights::DEFAULT);
            user_memory::MAX_CHANNEL_HANDLES];
    let transferred_count = msg.take_handles_into(&mut transferred);
    let mut received_values = [0 as HandleValue; user_memory::MAX_CHANNEL_HANDLES];
    proc.handles.add_existing_many_with_commit(
        &transferred[..transferred_count],
        &mut received_values[..transferred_count],
        |values| {
            user_memory::write_array(args.handles, values)?;
            user_memory::write_value(args.out_handles, &(values.len() as u32))
        },
    )?;
    Ok(0)
}

/// Peek at the next channel message without dequeueing it. Returns the
/// message's byte size, handle count, and an opaque cookie for a
/// subsequent [`sys_channel_consume`] call. Supports blocking and timeout
/// wait modes via the existing channel wait-queue infrastructure.
pub(crate) fn sys_channel_peek(args_ptr: *const ChannelPeekArgs) -> SyscallResult {
    let args = user_memory::read_value(args_ptr)?;
    user_memory::validate_write(args.out_byte_size)?;
    user_memory::validate_write(args.out_handle_count)?;
    user_memory::validate_write(args.out_cookie)?;

    let proc = current_proc()?;
    let h = proc.handles.get(args.channel).ok_or(ErrorCode::BadHandle)?;
    if !h.has_rights(Rights::READ) {
        return Err(ErrorCode::AccessDenied);
    }
    let obj = huesos_object::lookup_object(h.koid).ok_or(ErrorCode::BadHandle)?;
    let ch = obj
        .downcast_ref::<huesos_object::Channel>()
        .ok_or(ErrorCode::WrongType)?;

    // Blocking/timeout: use the same prepare/park pattern as recv_blocking.
    if args.wait_mode != 0 {
        loop {
            match ch.peek().map_err(map_recv_error)? {
                Some(_) => break,
                None => {
                    if args.wait_mode == 1 {
                        let prepared = ch.reader_queue().prepare().ok_or(ErrorCode::PeerClosed)?;
                        if ch.peek().map_err(map_recv_error)?.is_some() {
                            prepared.cancel();
                            break;
                        }
                        prepared.park();
                    } else {
                        let prepared = ch.reader_queue().prepare().ok_or(ErrorCode::PeerClosed)?;
                        if ch.peek().map_err(map_recv_error)?.is_some() {
                            prepared.cancel();
                            break;
                        }
                        match prepared.park_timeout(args.wait_mode) {
                            huesos_object::wait::ParkResult::Woken => continue,
                            huesos_object::wait::ParkResult::TimedOut => {
                                return Err(ErrorCode::TimedOut);
                            }
                        }
                    }
                }
            }
        }
    }

    let (byte_size, handle_count, cookie) = ch
        .peek()
        .map_err(map_recv_error)?
        .ok_or(ErrorCode::ShouldWait)?;
    user_memory::write_value(args.out_byte_size, &(byte_size as u32))?;
    user_memory::write_value(args.out_handle_count, &(handle_count as u32))?;
    user_memory::write_value(args.out_cookie, &cookie)?;
    Ok(0)
}

/// Dequeue and copy out the message identified by a cookie from a prior
/// [`sys_channel_peek`]. If the cookie is stale (the queue moved on),
/// returns [`ErrorCode::InvalidArgs`].
pub(crate) fn sys_channel_consume(args_ptr: *const ChannelConsumeArgs) -> SyscallResult {
    let args = user_memory::read_value(args_ptr)?;
    let byte_capacity = args.bytes_capacity as usize;
    let handle_capacity = args.handles_capacity as usize;
    if byte_capacity > user_memory::MAX_CHANNEL_BYTES
        || handle_capacity > user_memory::MAX_CHANNEL_HANDLES
    {
        return Err(ErrorCode::InvalidArgs);
    }
    user_memory::validate_range(args.bytes as u64, byte_capacity, true)?;
    user_memory::validate_write_array(args.handles, handle_capacity)?;
    user_memory::validate_write(args.out_bytes)?;
    user_memory::validate_write(args.out_handles)?;

    let proc = current_proc()?;
    let h = proc.handles.get(args.channel).ok_or(ErrorCode::BadHandle)?;
    if !h.has_rights(Rights::READ) {
        return Err(ErrorCode::AccessDenied);
    }
    let obj = huesos_object::lookup_object(h.koid).ok_or(ErrorCode::BadHandle)?;
    let ch = obj
        .downcast_ref::<huesos_object::Channel>()
        .ok_or(ErrorCode::WrongType)?;

    let mut msg = ch
        .consume_if_fits(args.cookie, byte_capacity, handle_capacity)
        .map_err(map_recv_error)?
        .ok_or(ErrorCode::InvalidArgs)?;

    user_memory::copy_to_user(args.bytes, msg.data())?;
    user_memory::write_value(args.out_bytes, &(msg.data_len() as u32))?;

    let mut transferred =
        [huesos_object::Handle::new(huesos_object::Koid::INVALID, Rights::DEFAULT);
            user_memory::MAX_CHANNEL_HANDLES];
    let transferred_count = msg.take_handles_into(&mut transferred);
    let mut received_values = [0 as HandleValue; user_memory::MAX_CHANNEL_HANDLES];
    proc.handles.add_existing_many_with_commit(
        &transferred[..transferred_count],
        &mut received_values[..transferred_count],
        |values| {
            user_memory::write_array(args.handles, values)?;
            user_memory::write_value(args.out_handles, &(values.len() as u32))
        },
    )?;
    Ok(0)
}

#[cfg(test)]
mod tests {
    use super::{map_send_failure, validate_move_dispositions};
    use huesos_abi::ErrorCode;
    use huesos_object::{ChannelSendFailure, Handle, KernelObject, Process, Rights, Vmar};

    #[test]
    fn bounded_channel_queue_exhaustion_reports_retryable_backpressure() {
        assert_eq!(
            map_send_failure(ChannelSendFailure::QuotaExceeded),
            ErrorCode::ShouldWait
        );
        assert_eq!(
            map_send_failure(ChannelSendFailure::OutOfMemory),
            ErrorCode::NoMemory
        );
        assert_eq!(
            map_send_failure(ChannelSendFailure::PeerClosed),
            ErrorCode::PeerClosed
        );
    }

    /// Regression pin for the isolated-service bootstrap flow: the launcher
    /// (driver-manager) holds a copy of the child's root VMAR and forwards it
    /// over the bootstrap channel to the child (acpi-manager), which then maps
    /// the ACPI archive into its own address space. That move must be
    /// admitted by channel transfer validation. The security property is
    /// enforced at the syscall layer instead: `sys_vmar_map` authorizes a
    /// mapping only for the VMAR's owner (or during the launch window), so a
    /// VMAR handle held by any unrelated process is inert.
    #[test]
    fn launcher_can_forward_child_root_vmar() {
        let child = Process::new("acpi-manager");
        let launcher = Process::new("driver-manager");
        let vmar = Vmar::new_root(child.koid(), 0x10000, 0x100000);
        let hv = launcher.handles.add(Handle::new(
            vmar.koid(),
            Rights::DEFAULT | Rights::SET_PROPERTY,
        ));
        assert_eq!(validate_move_dispositions(&launcher, &[hv]), Ok(()));
    }

    /// Handles without the TRANSFER right are still rejected at the channel
    /// boundary; the restriction is rights-based, not object-type-based.
    #[test]
    fn vmar_handle_without_transfer_right_is_rejected() {
        let child = Process::new("acpi-manager");
        let launcher = Process::new("driver-manager");
        let vmar = Vmar::new_root(child.koid(), 0x10000, 0x100000);
        let no_transfer = Rights::READ | Rights::WRITE | Rights::SET_PROPERTY;
        let hv = launcher.handles.add(Handle::new(vmar.koid(), no_transfer));
        assert_eq!(
            validate_move_dispositions(&launcher, &[hv]),
            Err(ErrorCode::AccessDenied)
        );
    }
}

#[cfg(test)]
#[path = "error_regressions.rs"]
mod error_regressions;
