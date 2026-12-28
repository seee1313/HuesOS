//! `/bin/native-pe-smoke.exe` — **Backend 2** native HuesOS PE32+ smoke binary.
//!
//! Built as a real `x86_64` PE32+ executable (`IMAGE_SUBSYSTEM_HUESOS = 17`),
//! loaded by `/lib/ld-pe.so` **without** `ntdll.dll`, `kernel32.dll`, or Win64
//! `PEB`/`TEB`. Invokes HuesOS kernel syscalls directly via `huesos-pe-rt`
//! (`extern "sysv64"`, zero-heap, zero Win32 imports).

#![no_std]
#![no_main]

use core::panic::PanicInfo;
use huesos_pe_rt::{HuesosPeBootInfo, HuesosPeContext};

#[used]
#[unsafe(no_mangle)]
pub static _fltused: i32 = 0;

#[panic_handler]
fn panic(_info: &PanicInfo<'_>) -> ! {
    loop {
        core::hint::spin_loop();
    }
}

/// Entry point invoked by `/lib/ld-pe.so` for `IMAGE_SUBSYSTEM_HUESOS = 17`.
#[unsafe(no_mangle)]
pub extern "sysv64" fn mainCRTStartup(boot_info: &HuesosPeBootInfo) -> i32 {
    let Ok(ctx) = HuesosPeContext::from_boot_info(boot_info) else {
        return 11;
    };
    if ctx.nop() != 0 {
        ctx.debug_writeln("[native-pe-smoke] FAIL: Syscall::Nop returned non-zero");
        return 12;
    }
    let _ = ctx.yield_now();
    ctx.debug_writeln("[native-pe-smoke] ok backend=huesos-native abi=v1 syscalls=huesos");
    0
}
