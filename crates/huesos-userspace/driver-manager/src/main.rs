//! Userspace DriverManager.
//!
//! DriverManager owns the driver manifest table, launches DriverHost
//! processes, registers services, and monitors DriverHost heartbeat/status
//! messages. This is the first step toward the chosen architecture where
//! drivers live in DriverHost processes and clients discover services through
//! DriverManager.

#![no_std]
#![no_main]

// ROADMAP Part I.1: the ESP boot-marker pass (esp_state) uses `Vec`/`String`
// for FAT I/O buffers and marker records. Static userspace binaries carry
// their own global allocator (same pattern as hxfs-service / install).
extern crate alloc;

#[global_allocator]
static HEAP: libcanvas::heap::ScudoHeap = libcanvas::heap::ScudoHeap::new();

mod blobfs_service;
mod bootfs;
mod bundle_loader;
mod devfs_service;
mod driver_index;
mod driver_quarantine;
mod esp_state;
mod fs_service;
mod hive_manifest;
mod manifest;
mod package_resolver;
mod protocol;
mod quarantine;
mod registry;
mod supervisor;
mod volume_service;

use core::panic::PanicInfo;
use libcanvas::println;
use supervisor::DriverManager;

#[unsafe(no_mangle)]
pub extern "C" fn _start() -> ! {
    // The static allocator starts uninitialised (`ScudoHeap::new()`); the
    // kernel-entropy cookie must seed it before the first allocation or
    // every alloc returns null. The ESP boot-marker pass allocates, so a
    // failed init is fatal here — same contract as hxfs-service.
    // SAFETY: first statement of the process entry; no other thread or
    // allocator user exists yet.
    if !unsafe { HEAP.init() } {
        println!("[driver-manager] heap init failed (no kernel entropy)");
        libcanvas::process::exit(-1);
    }
    println!("[driver-manager] started in userspace");

    let bootstrap = libcanvas::channel::bootstrap();

    let mut manager = DriverManager::new();

    if manager.keyboard_ready() {
        let _ = bootstrap.write(b"driver-manager:ready");
    } else {
        // Provisional: settles init's driver-manager stage so storage
        // bring-up (which launches the input host) can run. The run
        // loop upgrades this to `driver-manager:ready` once a keyboard
        // source is online (supervisor `dm_ready_reported` latch).
        let _ = bootstrap.write(b"driver-manager:degraded");
    }

    manager.run(bootstrap);
}

#[panic_handler]
fn panic(info: &PanicInfo) -> ! {
    // Allocation-free report (see install's panic handler for why): a panic
    // is very often an allocation failure, and `format!` here would recurse
    // into the same failure. `println!` formats into a fixed stack buffer.
    println!("[driver-manager] PANIC at {info}");
    libcanvas::process::exit(-1);
}
