//! Clean-room `huesos-test-drv.sys` Phase 1 verification suite.
//!
//! Zero proprietary binaries: builds a synthetic PE32+ image with
//! `IMAGE_SUBSYSTEM_NATIVE = 1` and drives the full Phase 1 sandbox lifecycle.

use core::sync::atomic::{AtomicU64, Ordering};

use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec::Vec;

use huesos_pe::sys_abi::{
    PkruDomainRegion, PoolType, SandboxMemoryLayout, WdfBindInfoStub, WdfVersion, DISPATCH_LEVEL,
    HUESOS_SYS_ABI_VERSION, HUESOS_SYS_MAGIC, KEY_ALL_ACCESS, KEY_QUERY_VALUE, PASSIVE_LEVEL,
    PKRU_KEY_DRIVER, PKRU_KEY_KPCR, PKRU_KEY_PRIVATE_HIVE, PKRU_KEY_SHIM, POOL_FLAG_NON_PAGED,
    REG_BINARY, REG_CREATED_NEW_KEY, REG_DWORD, REG_MULTI_SZ, REG_OPENED_EXISTING_KEY, REG_QWORD,
    REG_SZ, STATUS_ACCESS_DENIED, STATUS_INVALID_HANDLE, STATUS_INVALID_PARAMETER,
    STATUS_KEY_DELETED, STATUS_NOT_SUPPORTED, STATUS_NO_MORE_ENTRIES, STATUS_OBJECT_NAME_NOT_FOUND,
    STATUS_SUCCESS, STATUS_TIMEOUT, SYS_PAGE_SIZE,
};
use huesos_pe::{
    PeBackend, IMAGE_DOS_SIGNATURE, IMAGE_FILE_EXECUTABLE_IMAGE, IMAGE_FILE_LARGE_ADDRESS_AWARE,
    IMAGE_FILE_MACHINE_AMD64, IMAGE_NT_OPTIONAL_HDR64_MAGIC, IMAGE_NT_SIGNATURE,
    IMAGE_SCN_CNT_CODE, IMAGE_SCN_MEM_EXECUTE, IMAGE_SCN_MEM_READ, IMAGE_SUBSYSTEM_NATIVE,
    IMAGE_SUBSYSTEM_WINDOWS_CUI,
};

use crate::pool::PoolError;
use crate::registry::{DriverHiveSpec, PrivateHive, SeedValue};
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

// ---------------------------------------------------------------------------
// Phase 2: per-driver private HIVE generator + jail
// ---------------------------------------------------------------------------

const SVC_PATH: &str = r"\Registry\Machine\System\CurrentControlSet\Services\huesos-test-drv";
const ENUM_PATH: &str = r"\Registry\Machine\System\CurrentControlSet\Enum\PCI\VEN_8086&DEV_10D3";

fn phase2_spec() -> DriverHiveSpec {
    DriverHiveSpec {
        driver_id: "huesos-test-drv".to_string(),
        sha256_hex: "ab".repeat(32),
        driver_class: "net".to_string(),
        bind_pci: Some((0x8086, 0x10D3)),
        bind_acpi: None,
        enum_instance: None,
        seed_values: alloc::vec![SeedValue {
            subkey: "Parameters".to_string(),
            name: "NicTimeout".to_string(),
            reg_type: REG_DWORD,
            data: 3000u32.to_le_bytes().to_vec(),
        }],
    }
}

fn reg_sz_bytes(s: &str) -> Vec<u8> {
    let mut out: Vec<u8> = Vec::new();
    for u in s.encode_utf16() {
        out.extend_from_slice(&u.to_le_bytes());
    }
    out.extend_from_slice(&0u16.to_le_bytes());
    out
}

fn sandbox_with_hive() -> Option<SandboxRuntime> {
    let mut sb = SandboxRuntime::new(test_layout(), 4096).ok()?;
    sb.attach_private_hive(phase2_spec()).ok()?;
    Some(sb)
}

fn stored_str(sb: &SandboxRuntime, path: &str) -> Option<String> {
    let hive = sb.private_hive.as_ref()?;
    match hive.root().get(path) {
        Some(huesos_hive::Value::Str(s)) => Some(s.clone()),
        _ => None,
    }
}

#[test]
fn phase2_generator_schema_and_hcr_roundtrip() {
    let Ok(hive) = PrivateHive::generate(phase2_spec()) else {
        return;
    };
    assert_eq!(hive.driver_id(), "huesos-test-drv");
    assert_eq!(hive.enum_instance(), Some("VEN_8086&DEV_10D3"));
    assert_eq!(
        hive.root().get("/meta/driver_id"),
        Some(&huesos_hive::Value::Str("huesos-test-drv".to_string()))
    );
    assert_eq!(
        hive.root().get("/meta/sha256"),
        Some(&huesos_hive::Value::Str("ab".repeat(32)))
    );
    assert_eq!(
        hive.root().get("/meta/bind"),
        Some(&huesos_hive::Value::Str("pci:8086:10d3".to_string()))
    );
    assert_eq!(
        hive.root().get("/meta/class"),
        Some(&huesos_hive::Value::Str("net".to_string()))
    );
    assert_eq!(
        hive.root()
            .get("/Services/huesos-test-drv/Parameters/NicTimeout"),
        Some(&huesos_hive::Value::Int(3000))
    );
    assert!(hive
        .root()
        .get_dir("/Enum/PCI/VEN_8086&DEV_10D3/Device Parameters")
        .is_some());
    assert!(hive.root().get("/meta/merkle").is_some());

    // .hcr roundtrip preserves identity + seeded values + merkle.
    let bytes = hive.to_hcr_bytes(42);
    let Ok(back) = PrivateHive::from_hcr_bytes(&bytes) else {
        return;
    };
    assert_eq!(back.driver_id(), "huesos-test-drv");
    assert_eq!(back.enum_instance(), Some("VEN_8086&DEV_10D3"));
    assert_eq!(
        back.root()
            .get("/Services/huesos-test-drv/Parameters/NicTimeout"),
        Some(&huesos_hive::Value::Int(3000))
    );
    assert_eq!(back.meta_merkle_hex(), hive.meta_merkle_hex());

    // Bad specs are rejected before any tree is built.
    let mut bad = phase2_spec();
    bad.driver_id = "../evil".to_string();
    assert_eq!(
        PrivateHive::generate(bad).err(),
        Some(STATUS_INVALID_PARAMETER)
    );
    let mut bad = phase2_spec();
    bad.sha256_hex = "xyz".to_string();
    assert_eq!(
        PrivateHive::generate(bad).err(),
        Some(STATUS_INVALID_PARAMETER)
    );
    let mut bad = phase2_spec();
    bad.seed_values[0].reg_type = REG_MULTI_SZ;
    assert_eq!(PrivateHive::generate(bad).err(), Some(STATUS_NOT_SUPPORTED));

    // Sandbox attaches exactly one hive; without one Zw* is NOT_SUPPORTED.
    let Ok(mut sb) = SandboxRuntime::new(test_layout(), 4096) else {
        return;
    };
    assert_eq!(
        sb.zw_open_key(None, SVC_PATH, KEY_ALL_ACCESS),
        Err(STATUS_NOT_SUPPORTED)
    );
    assert_eq!(sb.attach_private_hive(phase2_spec()), Ok(()));
    assert_eq!(
        sb.attach_private_hive(phase2_spec()),
        Err(STATUS_ACCESS_DENIED)
    );
}

#[test]
fn phase2_zw_crud_case_insensitive_and_access_masks() {
    let Some(mut sb) = sandbox_with_hive() else {
        return;
    };

    // Case-insensitive absolute open of the service root.
    let upper = r"\REGISTRY\MACHINE\SYSTEM\CURRENTCONTROLSET\SERVICES\HUESOS-TEST-DRV";
    let Ok(svc) = sb.zw_open_key(None, upper, KEY_ALL_ACCESS) else {
        return;
    };
    let Ok((reg_type, image_path)) = sb.zw_query_value_key(svc, "imagepath") else {
        return;
    };
    assert_eq!(reg_type, REG_SZ);
    assert_eq!(
        image_path,
        reg_sz_bytes("\\SystemRoot\\System32\\drivers\\huesos-test-drv.sys")
    );

    // Create + reopen dispositions for a relative subkey.
    let Ok((adv, disp)) = sb.zw_create_key(Some(svc), r"Parameters\Advanced", KEY_ALL_ACCESS)
    else {
        return;
    };
    assert_eq!(disp, REG_CREATED_NEW_KEY);
    let Ok((adv2, disp2)) = sb.zw_create_key(Some(svc), "parameters\\ADVANCED", KEY_ALL_ACCESS)
    else {
        return;
    };
    assert_eq!(disp2, REG_OPENED_EXISTING_KEY);
    assert_eq!(sb.zw_close_key(adv2), STATUS_SUCCESS);

    // Typed writes roundtrip through the advapi32-compatible mapping.
    assert_eq!(
        sb.zw_set_value_key(adv, "Friendly", REG_SZ, &reg_sz_bytes("Test NIC")),
        STATUS_SUCCESS
    );
    assert_eq!(
        sb.zw_set_value_key(adv, "Count", REG_DWORD, &7u32.to_le_bytes()),
        STATUS_SUCCESS
    );
    assert_eq!(
        sb.zw_set_value_key(adv, "QwordVal", REG_QWORD, &(-5i64).to_le_bytes()),
        STATUS_SUCCESS
    );
    assert_eq!(
        sb.zw_set_value_key(adv, "Blob", REG_BINARY, &[1, 2, 3]),
        STATUS_SUCCESS
    );
    assert_eq!(
        sb.zw_set_value_key(adv, "", REG_DWORD, &42u32.to_le_bytes()),
        STATUS_SUCCESS
    );
    assert_eq!(
        sb.zw_query_value_key(adv, "friendly"),
        Ok((REG_SZ, reg_sz_bytes("Test NIC")))
    );
    assert_eq!(
        sb.zw_query_value_key(adv, "Count"),
        Ok((REG_DWORD, 7u32.to_le_bytes().to_vec()))
    );
    assert_eq!(
        sb.zw_query_value_key(adv, "QwordVal"),
        Ok((REG_QWORD, (-5i64).to_le_bytes().to_vec()))
    );
    assert_eq!(
        sb.zw_query_value_key(adv, "Blob"),
        Ok((REG_BINARY, alloc::vec![1, 2, 3]))
    );
    assert_eq!(
        sb.zw_query_value_key(adv, ""),
        Ok((REG_DWORD, 42u32.to_le_bytes().to_vec()))
    );

    // Unsupported / malformed writes fail loudly, never silently mangle.
    assert_eq!(
        sb.zw_set_value_key(adv, "List", REG_MULTI_SZ, &[0, 0, 0, 0]),
        STATUS_NOT_SUPPORTED
    );
    assert_eq!(
        sb.zw_set_value_key(adv, "Short", REG_DWORD, &[1, 2, 3]),
        STATUS_INVALID_PARAMETER
    );

    // Query/enumerate shape.
    let Ok(info) = sb.zw_query_key(adv) else {
        return;
    };
    assert_eq!(info.subkey_count, 0);
    assert_eq!(info.value_count, 5);
    let mut seen = 0usize;
    while sb.zw_enumerate_value_key(adv, seen).is_ok() {
        seen += 1;
    }
    assert_eq!(seen, 5);
    assert_eq!(
        sb.zw_enumerate_value_key(adv, seen),
        Err(STATUS_NO_MORE_ENTRIES)
    );
    let Ok(params) = sb.zw_open_key(Some(svc), "Parameters", KEY_ALL_ACCESS) else {
        return;
    };
    assert_eq!(sb.zw_enumerate_key(params, 0), Ok("Advanced".to_string()));
    assert_eq!(sb.zw_enumerate_key(params, 1), Err(STATUS_NO_MORE_ENTRIES));

    // Delete: value, then leaf key; the surviving twin handle goes stale.
    assert_eq!(sb.zw_delete_value_key(adv, "FRIENDLY"), STATUS_SUCCESS);
    assert_eq!(
        sb.zw_query_value_key(adv, "Friendly"),
        Err(STATUS_OBJECT_NAME_NOT_FOUND)
    );
    // A twin handle opened before deletion goes stale (KEY_DELETED); the
    // deleting handle itself is closed by ZwDeleteKey (INVALID_HANDLE).
    let Ok(twin) = sb.zw_open_key(
        None,
        &format!("{SVC_PATH}\\Parameters\\Advanced"),
        KEY_ALL_ACCESS,
    ) else {
        return;
    };
    assert_eq!(sb.zw_delete_key(adv), STATUS_SUCCESS);
    assert_eq!(
        sb.zw_query_value_key(twin, "Count"),
        Err(STATUS_KEY_DELETED)
    );
    assert_eq!(
        sb.zw_query_value_key(adv, "Count"),
        Err(STATUS_INVALID_HANDLE)
    );

    // Handle access masks are enforced.
    let Ok(ro) = sb.zw_open_key(Some(svc), "Parameters", KEY_QUERY_VALUE) else {
        return;
    };
    assert_eq!(
        sb.zw_set_value_key(ro, "Nope", REG_DWORD, &1u32.to_le_bytes()),
        STATUS_ACCESS_DENIED
    );
    assert!(sb.zw_query_value_key(ro, "NicTimeout").is_ok());
    assert_eq!(sb.zw_close_key(ro), STATUS_SUCCESS);
    assert_eq!(sb.zw_close_key(ro), STATUS_INVALID_HANDLE);
    assert_eq!(
        sb.zw_query_value_key(ro, "NicTimeout"),
        Err(STATUS_INVALID_HANDLE)
    );

    // Flush refreshes /meta/merkle and bumps the generation.
    let before = stored_str(&sb, "/meta/merkle");
    assert_eq!(
        sb.zw_set_value_key(svc, "DisplayName", REG_SZ, &reg_sz_bytes("Changed")),
        STATUS_SUCCESS
    );
    assert_eq!(sb.zw_flush_key(svc), STATUS_SUCCESS);
    let after = stored_str(&sb, "/meta/merkle");
    assert_ne!(before, after);
    let Some(hive) = sb.private_hive.as_ref() else {
        return;
    };
    assert_eq!(hive.flush_generation(), 1);
    assert_eq!(after, Some(hive.meta_merkle_hex()));
}

#[test]
fn phase2_jail_negative_suite() {
    let Some(mut sb) = sandbox_with_hive() else {
        return;
    };

    // Another driver's service key.
    assert_eq!(
        sb.zw_open_key(
            None,
            r"\Registry\Machine\System\CurrentControlSet\Services\other-drv",
            KEY_ALL_ACCESS
        ),
        Err(STATUS_ACCESS_DENIED)
    );
    // Absolute internal / system hive paths are not driver paths.
    assert_eq!(
        sb.zw_open_key(None, "/hives/init.hcr", KEY_ALL_ACCESS),
        Err(STATUS_ACCESS_DENIED)
    );
    assert_eq!(
        sb.zw_open_key(None, "/meta/driver_id", KEY_ALL_ACCESS),
        Err(STATUS_ACCESS_DENIED)
    );
    // Traversal out of the service key towards /meta.
    assert_eq!(
        sb.zw_open_key(
            None,
            r"\Registry\Machine\System\CurrentControlSet\Services\huesos-test-drv\Parameters\..\..\..\meta",
            KEY_ALL_ACCESS
        ),
        Err(STATUS_ACCESS_DENIED)
    );
    // Non-jail Machine branches.
    assert_eq!(
        sb.zw_open_key(
            None,
            r"\Registry\Machine\HARDWARE\DESCRIPTION",
            KEY_ALL_ACCESS
        ),
        Err(STATUS_ACCESS_DENIED)
    );
    assert_eq!(
        sb.zw_open_key(
            None,
            r"\Registry\Machine\Software\Microsoft\Windows",
            KEY_ALL_ACCESS
        ),
        Err(STATUS_ACCESS_DENIED)
    );

    let Ok(svc) = sb.zw_open_key(None, SVC_PATH, KEY_ALL_ACCESS) else {
        return;
    };
    // Relative traversal from a live handle.
    assert_eq!(
        sb.zw_open_key(Some(svc), r"..\meta", KEY_ALL_ACCESS),
        Err(STATUS_ACCESS_DENIED)
    );
    // The service root itself cannot be deleted through the jail.
    assert_eq!(sb.zw_delete_key(svc), STATUS_ACCESS_DENIED);
    assert_eq!(sb.zw_close_key(svc), STATUS_SUCCESS);

    // Enum: another PCI instance is denied outright.
    assert_eq!(
        sb.zw_open_key(
            None,
            r"\Registry\Machine\System\CurrentControlSet\Enum\PCI\VEN_8086&DEV_9999\Device Parameters",
            KEY_ALL_ACCESS
        ),
        Err(STATUS_ACCESS_DENIED)
    );
    // Enum: own identity fields are readable but not writable.
    let Ok(enum_key) = sb.zw_open_key(None, ENUM_PATH, KEY_ALL_ACCESS) else {
        return;
    };
    assert_eq!(
        sb.zw_query_value_key(enum_key, "Service"),
        Ok((REG_SZ, reg_sz_bytes("huesos-test-drv")))
    );
    assert_eq!(
        sb.zw_set_value_key(enum_key, "Service", REG_SZ, &reg_sz_bytes("pwned")),
        STATUS_ACCESS_DENIED
    );
    assert_eq!(sb.zw_delete_key(enum_key), STATUS_ACCESS_DENIED);
    // Enum Device Parameters is the writable pocket.
    let Ok(dev_params) = sb.zw_open_key(
        None,
        &format!("{ENUM_PATH}\\Device Parameters"),
        KEY_ALL_ACCESS,
    ) else {
        return;
    };
    assert_eq!(
        sb.zw_set_value_key(dev_params, "WakeEnabled", REG_DWORD, &1u32.to_le_bytes()),
        STATUS_SUCCESS
    );
    let Some(hive) = sb.private_hive.as_ref() else {
        return;
    };
    assert!(hive.denied_ops() >= 5);
}

#[test]
fn phase2_rtl_and_device_registry_key() {
    let Some(mut sb) = sandbox_with_hive() else {
        return;
    };
    let Ok(dev) = sb.io_open_device_registry_key(KEY_ALL_ACCESS) else {
        return;
    };
    assert_eq!(
        sb.rtl_query_registry_value(dev, "", "Service"),
        Ok((REG_SZ, reg_sz_bytes("huesos-test-drv")))
    );
    // Identity write through the device key is denied...
    assert_eq!(
        sb.rtl_write_registry_value(dev, "", "Service", REG_SZ, &reg_sz_bytes("pwned")),
        STATUS_ACCESS_DENIED
    );
    // ...but Device Parameters writes via Rtl* succeed.
    assert_eq!(
        sb.rtl_write_registry_value(
            dev,
            "Device Parameters",
            "WakeEnabled",
            REG_DWORD,
            &1u32.to_le_bytes()
        ),
        STATUS_SUCCESS
    );
    assert_eq!(
        sb.rtl_query_registry_value(dev, "Device Parameters", "WakeEnabled"),
        Ok((REG_DWORD, 1u32.to_le_bytes().to_vec()))
    );
    assert_eq!(
        sb.rtl_create_registry_key(dev, r"Device Parameters\Advanced"),
        STATUS_SUCCESS
    );
    let Ok(adv) = sb.zw_open_key(Some(dev), r"Device Parameters\Advanced", KEY_ALL_ACCESS) else {
        return;
    };
    assert_eq!(sb.zw_close_key(adv), STATUS_SUCCESS);
    assert_eq!(sb.zw_close_key(dev), STATUS_SUCCESS);
}

fn loaded_hcr_bytes(with_encrypted: bool, bad_segment: bool) -> Vec<u8> {
    let mut tree = huesos_hive::TreeNode::new("");
    let loaded = tree.ensure_dir("Loaded");
    loaded
        .values
        .insert("Param".to_string(), huesos_hive::Value::Int(7));
    loaded.ensure_dir("Nested");
    if with_encrypted {
        loaded.values.insert(
            "Secret".to_string(),
            huesos_hive::Value::Encrypted(alloc::vec![1, 2, 3]),
        );
    }
    if bad_segment {
        tree.children
            .insert("..".to_string(), huesos_hive::TreeNode::new(".."));
    }
    huesos_hive::write_hcr(&tree, 42)
}

#[test]
fn phase2_load_unload_key_is_jailed() {
    let Some(mut sb) = sandbox_with_hive() else {
        return;
    };
    let mount = format!("{SVC_PATH}\\LoadedMount");

    // Valid payload merges strictly below the service key.
    assert_eq!(
        sb.zw_load_key(&mount, &loaded_hcr_bytes(false, false)),
        STATUS_SUCCESS
    );
    let Ok(loaded) = sb.zw_open_key(None, &format!("{mount}\\Loaded"), KEY_ALL_ACCESS) else {
        return;
    };
    assert_eq!(
        sb.zw_query_value_key(loaded, "Param"),
        Ok((REG_DWORD, 7u32.to_le_bytes().to_vec()))
    );

    // Payloads carrying Encrypted values or traversal names are rejected
    // atomically: nothing is mounted.
    let evil_mount = format!("{SVC_PATH}\\EvilMount");
    assert_eq!(
        sb.zw_load_key(&evil_mount, &loaded_hcr_bytes(true, false)),
        STATUS_ACCESS_DENIED
    );
    assert_eq!(
        sb.zw_open_key(None, &format!("{evil_mount}\\Loaded"), KEY_ALL_ACCESS),
        Err(STATUS_OBJECT_NAME_NOT_FOUND)
    );
    assert_eq!(
        sb.zw_load_key(&evil_mount, &loaded_hcr_bytes(false, true)),
        STATUS_ACCESS_DENIED
    );
    assert_eq!(
        sb.zw_load_key(&evil_mount, &[0u8; 16]),
        STATUS_INVALID_PARAMETER
    );

    // Mounting over the service root (where ImagePath lives) is denied.
    assert_eq!(
        sb.zw_load_key(SVC_PATH, &loaded_hcr_bytes(false, false)),
        STATUS_ACCESS_DENIED
    );

    // Unload removes exactly the mounted subtree; repeat unload is NOT_FOUND.
    assert_eq!(sb.zw_unload_key(&mount), STATUS_SUCCESS);
    assert_eq!(
        sb.zw_open_key(None, &mount, KEY_ALL_ACCESS),
        Err(STATUS_OBJECT_NAME_NOT_FOUND)
    );
    assert_eq!(sb.zw_unload_key(&mount), STATUS_OBJECT_NAME_NOT_FOUND);
    // A never-mounted existing key cannot be unloaded.
    assert_eq!(
        sb.zw_unload_key(&format!("{SVC_PATH}\\Parameters")),
        STATUS_ACCESS_DENIED
    );
}

#[test]
fn phase2_bugcheck_closes_registry_handles() {
    let Some(mut sb) = sandbox_with_hive() else {
        return;
    };
    let opened = sb.zw_open_key(None, SVC_PATH, KEY_ALL_ACCESS);
    assert!(opened.is_ok());
    let crash = sb.ke_bug_check_ex(0xDEAD_0002, 0, 0, 0, 0);
    assert_eq!(crash.reason, SandboxTermination::BugCheck);
    assert_eq!(crash.open_registry_handles, 1);
    let Some(hive) = sb.private_hive.as_ref() else {
        return;
    };
    assert_eq!(hive.open_handle_count(), 0);
}
