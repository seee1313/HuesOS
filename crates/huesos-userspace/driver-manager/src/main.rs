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
mod devfs_service;
mod esp_state;
mod fs_service;
mod manifest;
mod package_resolver;
mod protocol;
mod registry;
mod supervisor;
mod volume_service;

use core::panic::PanicInfo;
use libcanvas::println;
use supervisor::DriverManager;

#[unsafe(no_mangle)]
pub extern "C" fn _start() -> ! {
    println!("[driver-manager] started in userspace");

    let bootstrap = libcanvas::channel::bootstrap();

    let mut manager = DriverManager::new();

    if manager.keyboard_ready() {
        let _ = bootstrap.write(b"driver-manager:ready");
    } else {
        let _ = bootstrap.write(b"driver-manager:degraded");
    }

    manager.run(bootstrap);
}

#[panic_handler]
fn panic(_info: &PanicInfo) -> ! {
    libcanvas::debug::write_str("[driver-manager] PANIC\n");
    libcanvas::process::exit(-1);
}
