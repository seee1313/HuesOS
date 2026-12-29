//! Clean-room `huesos-test-drv.sys` Phase 1 verification suite.
//!
//! Zero proprietary binaries: builds a synthetic PE32+ image with
//! `IMAGE_SUBSYSTEM_NATIVE = 1` and drives the full Phase 1 sandbox lifecycle.

use core::sync::atomic::{AtomicU64, Ordering};

use huesos_pe::sys_abi::{
    PkruDomainRegion, PoolType, SandboxMemoryLayout, WdfBindInfoStub, WdfVersion, DISPATCH_LEVEL,
    HUESOS_SYS_ABI_VERSION, HUESOS_SYS_MAGIC, PASSIVE_LEVEL, PKRU_KEY_DRIVER, PKRU_KEY_KPCR,
    PKRU_KEY_PRIVATE_HIVE, PKRU_KEY_SHIM, POOL_FLAG_NON_PAGED, STATUS_ACCESS_DENIED,
    STATUS_INVALID_PARAMETER, STATUS_NOT_SUPPORTED, STATUS_SUCCESS, STATUS_TIMEOUT, SYS_PAGE_SIZE,
};
use huesos_pe::{
    PeBackend, IMAGE_DOS_SIGNATURE, IMAGE_FILE_EXECUTABLE_IMAGE, IMAGE_FILE_LARGE_ADDRESS_AWARE,
    IMAGE_FILE_MACHINE_AMD64, IMAGE_NT_OPTIONAL_HDR64_MAGIC, IMAGE_NT_SIGNATURE,
    IMAGE_SCN_CNT_CODE, IMAGE_SCN_MEM_EXECUTE, IMAGE_SCN_MEM_READ, IMAGE_SUBSYSTEM_NATIVE,
    IMAGE_SUBSYSTEM_WINDOWS_CUI,
};

use crate::pool::PoolError;
use crate::rtl::{
    rtl_compare_memory, rtl_equal_unicode_str, rtl_hash_unicode_str, rtl_secure_zero_memory,
    RtlBitmap, RtlSList,
};
use crate::sync_ke::{
    EventKind, KSemaphore, KSpinLock, PushLock, SyncError, MAX_STALL_MICROSECONDS,
};
use crate::{SandboxInitError, SandboxRuntime, SandboxState, SandboxTermination};

static DPC_HIT_SUM: AtomicU64 = AtomicU64::new(0);
static IRP_COMPLETION_HITS: AtomicU64 = AtomicU64::new(0);
static WORK_ITEM_HITS: AtomicU64 = AtomicU64::new(0);

fn test_dpc_cb(_id: usize, ctx: u64, arg1: u64, _arg2: u64) {
    DPC_HIT_SUM.fetch_add(ctx + arg1, Ordering::Relaxed);
}

fn test_irp_done(_dev: usize, _irp: usize, ctx: u64, status: i32) -> i32 {
    if status == STATUS_SUCCESS {
        IRP_COMPLETION_HITS.fetch_add(ctx, Ordering::Relaxed);
    }
    STATUS_SUCCESS
}

fn test_work_cb(_dev: usize, ctx: u64) {
    WORK_ITEM_HITS.fetch_add(ctx, Ordering::Relaxed);
}

fn test_layout() -> SandboxMemoryLayout {
    SandboxMemoryLayout {
        magic: HUESOS_SYS_MAGIC,
        version: HUESOS_SYS_ABI_VERSION,
        flags: 0,
        driver: PkruDomainRegion {
            base: 0x0010_0000_0000,
            len: 0x0010_0000,
            key: PKRU_KEY_DRIVER,
            flags: 0,
            reserved: [0; 6],
        },
        shim: PkruDomainRegion {
            base: 0x0010_0100_0000,
            len: 0x0008_0000,
            key: PKRU_KEY_SHIM,
            flags: 0,
            reserved: [0; 6],
        },
        kpcr: PkruDomainRegion {
            base: 0x0010_0200_0000,
            len: SYS_PAGE_SIZE,
            key: PKRU_KEY_KPCR,
            flags: 0,
            reserved: [0; 6],
        },
        private_hive: PkruDomainRegion {
            base: 0x0010_0300_0000,
            len: 0x0001_0000,
            key: PKRU_KEY_PRIVATE_HIVE,
            flags: 0,
            reserved: [0; 6],
        },
    }
}

/// Minimal clean-room PE32+ image (`huesos-test-drv.sys`) with configurable Subsystem.
fn build_clean_room_sys_pe64(subsystem: u16) -> [u8; 1024] {
    let mut buf = [0u8; 1024];
    buf[0..2].copy_from_slice(&IMAGE_DOS_SIGNATURE.to_le_bytes());
    buf[0x3C..0x40].copy_from_slice(&0x80u32.to_le_bytes());
    buf[0x80..0x84].copy_from_slice(&IMAGE_NT_SIGNATURE.to_le_bytes());
    // COFF header at 0x84
    buf[0x84..0x86].copy_from_slice(&IMAGE_FILE_MACHINE_AMD64.to_le_bytes());
    buf[0x86..0x88].copy_from_slice(&1u16.to_le_bytes()); // 1 `.text` section
    buf[0x94..0x96].copy_from_slice(&240u16.to_le_bytes()); // SizeOfOptionalHeader
    let chars = IMAGE_FILE_EXECUTABLE_IMAGE | IMAGE_FILE_LARGE_ADDRESS_AWARE;
    buf[0x96..0x98].copy_from_slice(&chars.to_le_bytes());
    // Optional header PE32+ at 0x98
    let opt = 0x98;
    buf[opt..opt + 2].copy_from_slice(&IMAGE_NT_OPTIONAL_HDR64_MAGIC.to_le_bytes());
    buf[opt + 16..opt + 20].copy_from_slice(&0x1000u32.to_le_bytes()); // EntryPoint
    buf[opt + 24..opt + 32].copy_from_slice(&0x0000_0001_4000_0000u64.to_le_bytes()); // ImageBase
    buf[opt + 32..opt + 36].copy_from_slice(&0x1000u32.to_le_bytes()); // SectionAlignment
    buf[opt + 36..opt + 40].copy_from_slice(&0x200u32.to_le_bytes()); // FileAlignment
    buf[opt + 56..opt + 60].copy_from_slice(&0x2000u32.to_le_bytes()); // SizeOfImage
    buf[opt + 60..opt + 64].copy_from_slice(&0x200u32.to_le_bytes()); // SizeOfHeaders
    buf[opt + 68..opt + 70].copy_from_slice(&subsystem.to_le_bytes());
    buf[opt + 108..opt + 112].copy_from_slice(&16u32.to_le_bytes()); // NumberOfRvaAndSizes
                                                                     // Single `.text` section header immediately after OptionalHeader64 (0x188)
    let sh = opt + 240;
    buf[sh..sh + 5].copy_from_slice(b".text");
    buf[sh + 8..sh + 12].copy_from_slice(&0x100u32.to_le_bytes()); // VirtualSize
    buf[sh + 12..sh + 16].copy_from_slice(&0x1000u32.to_le_bytes()); // VirtualAddress
    buf[sh + 16..sh + 20].copy_from_slice(&0x200u32.to_le_bytes()); // SizeOfRawData
    buf[sh + 20..sh + 24].copy_from_slice(&0x200u32.to_le_bytes()); // PointerToRawData
    let sc = IMAGE_SCN_CNT_CODE | IMAGE_SCN_MEM_EXECUTE | IMAGE_SCN_MEM_READ;
    buf[sh + 36..sh + 40].copy_from_slice(&sc.to_le_bytes());
    buf[0x200] = 0xC3; // `ret`
    buf
}

#[test]
fn clean_room_sys_image_accepted_and_exe_rejected() {
    let sb = SandboxRuntime::new(test_layout(), 64 * 1024);
    assert!(sb.is_ok());
    let Ok(sb) = sb else { return };

    let sys_bytes = build_clean_room_sys_pe64(IMAGE_SUBSYSTEM_NATIVE);
    assert!(sb.validate_driver_image(&sys_bytes).is_ok());

    let exe_bytes = build_clean_room_sys_pe64(IMAGE_SUBSYSTEM_WINDOWS_CUI);
    assert_eq!(
        sb.validate_driver_image(&exe_bytes).err(),
        Some(SandboxInitError::NotKernelDriver(PeBackend::Win64))
    );

    // Day-1 PKRU mode bits hide shim (key 1) from untrusted driver code.
    let drv_pkru = sb.pkru_for_mode(true);
    let shim_pkru = sb.pkru_for_mode(false);
    assert_eq!((drv_pkru >> 2) & 0b11, 0b11);
    assert_eq!((shim_pkru >> 2) & 0b11, 0b00);
}

#[test]
fn pool_quota_tags_double_free_and_lookaside_hits() {
    let Ok(mut sb) = SandboxRuntime::new(test_layout(), 128) else {
        return;
    };
    const TAG_DRV: u32 = u32::from_le_bytes(*b"HDrv");
    const TAG_BAD: u32 = u32::from_le_bytes(*b"Bad!");

    let p1 = sb.pool.ex_allocate_pool2(POOL_FLAG_NON_PAGED, 48, TAG_DRV);
    assert!(p1.is_ok());
    let Ok(p1) = p1 else { return };
    assert_eq!(sb.pool.bytes_used(), 48);
    // ExAllocatePool2 zeroes memory by default.
    assert_eq!(sb.pool.slice(p1), Some([0u8; 48].as_slice()));

    // Quota exhaustion blocks runaway driver allocation.
    assert_eq!(
        sb.pool.ex_allocate_pool2(POOL_FLAG_NON_PAGED, 128, TAG_DRV),
        Err(PoolError::QuotaExceeded)
    );

    // Wrong tag rejected; right tag frees cleanly; second free rejected.
    assert_eq!(
        sb.pool.ex_free_pool_with_tag(p1, TAG_BAD),
        Err(PoolError::TagMismatch {
            expected: TAG_BAD,
            actual: TAG_DRV
        })
    );
    assert_eq!(sb.pool.ex_free_pool_with_tag(p1, TAG_DRV), Ok(()));
    assert_eq!(
        sb.pool.ex_free_pool_with_tag(p1, TAG_DRV),
        Err(PoolError::DoubleFree)
    );

    // Lookaside hit path reuses cached block without touching pool again.
    let la = sb.lookasides.init(false, 32, TAG_DRV, 4);
    assert!(la.is_ok());
    let Ok(la) = la else { return };
    let b1 = sb.lookasides.alloc(&mut sb.pool, la);
    assert!(b1.is_ok());
    let Ok(b1) = b1 else { return };
    assert_eq!(sb.lookasides.free(&mut sb.pool, la, b1), Ok(()));
    let b2 = sb.lookasides.alloc(&mut sb.pool, la);
    assert_eq!(b2, Ok(b1));
    assert_eq!(sb.lookasides.free(&mut sb.pool, la, b1), Ok(()));
    assert_eq!(sb.lookasides.delete(&mut sb.pool, la), Ok(STATUS_SUCCESS));
    assert_eq!(sb.pool.live_allocations(), 0);
}

#[test]
fn virtual_irql_spinlock_event_timer_dpc_and_pushlock() {
    let Ok(mut sb) = SandboxRuntime::new(test_layout(), 4096) else {
        return;
    };
    DPC_HIT_SUM.store(0, Ordering::Relaxed);

    assert_eq!(sb.ke.ke_get_current_irql(), PASSIVE_LEVEL);
    assert_eq!(
        sb.ke.ke_lower_irql(DISPATCH_LEVEL),
        Err(SyncError::InvalidIrqlTransition)
    );

    let mut lock = KSpinLock::new();
    let old = sb.ke.ke_acquire_spin_lock(&mut lock);
    assert_eq!(old, Ok(PASSIVE_LEVEL));
    sb.sync_kpcr();
    assert_eq!(sb.kpcr.irql, DISPATCH_LEVEL);
    assert_eq!(sb.ke.ke_release_spin_lock(&mut lock, PASSIVE_LEVEL), Ok(()));
    sb.sync_kpcr();
    assert_eq!(sb.kpcr.irql, PASSIVE_LEVEL);

    // Bounded stall cap prevents infinite spin.
    assert_eq!(
        sb.ke.ke_stall_execution_processor(9_999_999),
        MAX_STALL_MICROSECONDS
    );

    // Synchronization event auto-resets on wait.
    let ev = sb.ke.ke_initialize_event(EventKind::Synchronization, false);
    assert!(ev.is_ok());
    let Ok(ev) = ev else { return };
    assert_eq!(sb.ke.ke_wait_for_single_event(ev), Ok(STATUS_TIMEOUT));
    assert_eq!(sb.ke.ke_set_event(ev), Ok(false));
    assert_eq!(sb.ke.ke_wait_for_single_event(ev), Ok(STATUS_SUCCESS));
    assert_eq!(sb.ke.ke_wait_for_single_event(ev), Ok(STATUS_TIMEOUT));

    // Timer fires DPC deterministically when ticks advance.
    let dpc = sb.ke.ke_initialize_dpc(test_dpc_cb, 100);
    let timer = sb.ke.ke_initialize_timer();
    assert!(dpc.is_ok() && timer.is_ok());
    let (Ok(dpc), Ok(timer)) = (dpc, timer) else {
        return;
    };
    assert_eq!(sb.ke.ke_set_timer_ex(timer, 50, 0, Some(dpc)), Ok(false));
    assert_eq!(sb.ke.advance_ticks(25), 0);
    assert_eq!(sb.ke.advance_ticks(25), 1);
    assert_eq!(sb.ke.ke_flush_queued_dpcs(), 1);
    assert_eq!(DPC_HIT_SUM.load(Ordering::Relaxed), 150);

    // PushLock & Semaphore basics.
    let mut pl = PushLock::new();
    assert!(pl.acquire_shared());
    assert!(pl.acquire_shared());
    assert!(!pl.acquire_exclusive());
    assert!(pl.release_shared());
    assert!(pl.release_shared());
    assert!(pl.acquire_exclusive());
    assert!(pl.release_exclusive());

    let mut sem = KSemaphore::new(1, 2);
    assert!(sem.try_acquire());
    assert!(!sem.try_acquire());
    assert_eq!(sem.release(2), Some(0));
    assert_eq!(sem.release(1), None);
}

#[test]
fn io_device_irp_mdl_work_item_and_rtl() {
    let Ok(mut sb) = SandboxRuntime::new(test_layout(), 4096) else {
        return;
    };
    IRP_COMPLETION_HITS.store(0, Ordering::Relaxed);
    WORK_ITEM_HITS.store(0, Ordering::Relaxed);

    let dev = sb.io.io_create_device(0x22, b"\\Device\\HuesTest0");
    assert!(dev.is_ok());
    let Ok(dev) = dev else { return };
    assert_eq!(
        sb.io
            .io_create_symbolic_link(b"\\DosDevices\\HuesTest0", b"\\Device\\HuesTest0"),
        Ok(())
    );

    let irp = sb.io.io_allocate_irp(2);
    assert!(irp.is_ok());
    let Ok(irp) = irp else { return };
    assert_eq!(
        sb.io.io_set_completion_routine(irp, test_irp_done, 42),
        Ok(())
    );
    assert_eq!(sb.io.io_set_next_irp_stack_location(irp), Ok(()));
    assert_eq!(sb.io.io_complete_request(irp, STATUS_SUCCESS, 16), Ok(1));
    assert_eq!(IRP_COMPLETION_HITS.load(Ordering::Relaxed), 42);
    assert_eq!(sb.io.io_free_irp(irp), Ok(()));

    let mdl = sb.io.io_allocate_mdl(0x0010_0000_0080, 512);
    assert!(mdl.is_ok());
    let Ok(mdl) = mdl else { return };
    assert_eq!(sb.io.mm_build_mdl_for_non_paged_pool(mdl), Ok(()));
    assert_eq!(sb.io.mdls[mdl].byte_offset, 0x80);
    assert_eq!(sb.io.mdls[mdl].byte_count, 512);
    assert!(sb.io.mdls[mdl].locked);
    assert_eq!(sb.io.io_free_mdl(mdl), Ok(()));

    let wi = sb.io.io_allocate_work_item(dev);
    assert!(wi.is_ok());
    let Ok(wi) = wi else { return };
    assert_eq!(sb.io.io_queue_work_item(wi, test_work_cb, 7), Ok(()));
    assert_eq!(sb.io.drain_work_items(), 1);
    assert_eq!(WORK_ITEM_HITS.load(Ordering::Relaxed), 7);
    assert_eq!(sb.io.io_free_work_item(wi), Ok(()));

    // Rtl helpers
    let a = [b'H' as u16, b'u' as u16, b'e' as u16];
    let b = [b'h' as u16, b'U' as u16, b'E' as u16];
    assert!(rtl_equal_unicode_str(&a, &b, true));
    assert!(!rtl_equal_unicode_str(&a, &b, false));
    assert_eq!(
        rtl_hash_unicode_str(&a, true),
        rtl_hash_unicode_str(&b, true)
    );

    let mut secret = [1u8, 2, 3, 4];
    rtl_secure_zero_memory(&mut secret);
    assert_eq!(rtl_compare_memory(&secret, &[0, 0, 0, 0]), 4);

    let mut bm: RtlBitmap<2> = RtlBitmap::new(128);
    assert!(bm.set_bit(0) && bm.set_bit(1) && bm.set_bit(2));
    assert_eq!(bm.number_of_set_bits(), 3);
    assert_eq!(bm.find_clear_bits(4), Some(3));

    let mut slist: RtlSList<4> = RtlSList::new();
    assert!(slist.push(11) && slist.push(22));
    assert_eq!(slist.depth(), 2);
    assert_eq!(slist.pop(), Some(22));
    assert_eq!(slist.pop(), Some(11));
}

#[test]
fn resolver_wdfldr_stub_hal_only_and_bugcheck_containment() {
    let Ok(mut sb) = SandboxRuntime::new(test_layout(), 4096) else {
        return;
    };

    // Resolver supports ASCII & UTF-16 plus data exports & full wdfldr stub table.
    assert!(sb.wdfldr_stub_table_complete());
    assert!(sb
        .mm_get_system_routine_address("ExAllocatePool2")
        .is_some());
    assert!(sb
        .mm_get_system_routine_address("KdDebuggerEnabled")
        .is_some());
    let utf16 = [
        b'W' as u16,
        b'd' as u16,
        b'f' as u16,
        b'V' as u16,
        b'e' as u16,
        b'r' as u16,
        b's' as u16,
        b'i' as u16,
        b'o' as u16,
        b'n' as u16,
        b'B' as u16,
        b'i' as u16,
        b'n' as u16,
        b'd' as u16,
    ];
    assert!(sb.mm_get_system_routine_address_utf16(&utf16).is_some());

    let wdf = WdfBindInfoStub {
        size: core::mem::size_of::<WdfBindInfoStub>() as u32,
        reserved: 0,
        component_va: 0x1000,
        version: WdfVersion {
            major: 1,
            minor: 33,
            build: 0,
        },
        func_count: 0,
        func_table_va: 0,
        module_va: 0,
    };
    assert_eq!(sb.wdf_version_bind_stub(&wdf), STATUS_NOT_SUPPORTED);
    let mut bad_wdf = wdf;
    bad_wdf.size = 4;
    assert_eq!(sb.wdf_version_bind_stub(&bad_wdf), STATUS_INVALID_PARAMETER);

    // HAL port access denied without DeviceLease.
    assert_eq!(sb.hal_read_port_denied(), STATUS_ACCESS_DENIED);
    assert_eq!(sb.denied_port_ops, 1);

    // Direct privileged instruction traps terminate only this sandbox.
    let gp = sb.handle_privileged_instruction_fault(13);
    assert_eq!(gp.reason, SandboxTermination::IllegalPrivilegedInstruction);
    assert_eq!(sb.state, SandboxState::Terminated(gp));

    // Intentional leak + KeBugCheckEx records exact leak count and reclaims pool.
    let Ok(mut sb2) = SandboxRuntime::new(test_layout(), 4096) else {
        return;
    };
    let _ = sb2.pool.ex_allocate_pool_with_tag(
        PoolType::NonPagedPoolNx,
        64,
        u32::from_le_bytes(*b"Leak"),
        true,
    );
    let _ = sb2.io.io_create_device(0x22, b"\\Device\\CrashMe");
    let crash = sb2.ke_bug_check_ex(0xDEAD_0001, 1, 2, 3, 4);
    assert_eq!(crash.reason, SandboxTermination::BugCheck);
    assert_eq!(crash.code, 0xDEAD_0001);
    assert_eq!(crash.leaked_pool_allocs, 1);
    assert_eq!(crash.remaining_devices, 1);
    assert_eq!(sb2.pool.live_allocations(), 0);
    assert_eq!(sb2.pool.bytes_used(), 0);
}
