//! `hived` — HIVE registry daemon.
//!
//! One binary, two runtimes, identical protocol (see `hive_core::server`):
//! - **HuesOS (ring 3, `target_os = "none"`)**: init spawns hived with a
//!   bootstrap `Channel` and hands it a duplicated BOOTFS VMO (label
//!   `bootfs-vmo`); hived loads `/etc/hives/services.hcr` from it, announces
//!   `hived:ready`, then serves line requests on that channel using a 4 KiB
//!   heap-allocated buffer. Note: ring-3 mutations are currently **in-memory
//!   only** (volatile across reboot) until persistent HxFS backing is wired.
//! - **Host (Linux/macOS/BSD/Windows)**: delegates directly to the hardened
//!   standalone `hive_host::run_daemon` (`0o600` atomic writes with rollback
//!   on persist failure, bounded line reads, `0o600` Unix sockets, owner+SYSTEM
//!   SDDL DACL + non-deadlocking `PeekNamedPipe` Windows named pipes, TCP).

#![cfg_attr(target_os = "none", no_std)]
#![cfg_attr(target_os = "none", no_main)]

#[cfg(target_os = "none")]
extern crate alloc;

#[cfg(not(target_os = "none"))]
fn main() {
    use std::path::PathBuf;
    use std::process::ExitCode;

    let mut args = std::env::args().skip(1);
    let mut file_path = PathBuf::from("hive.hcr");
    let mut endpoint = hive_core::transport::Endpoint::default_for_os();
    let mut create = false;

    while let Some(a) = args.next() {
        match a.as_str() {
            "--hive" => {
                if let Some(p) = args.next() {
                    file_path = PathBuf::from(p);
                } else {
                    eprintln!("hived: missing path after --hive");
                    std::process::exit(2);
                }
            }
            "--endpoint" => match args.next().and_then(|s| hive_core::transport::Endpoint::parse(&s)) {
                Some(ep) => endpoint = ep,
                None => {
                    eprintln!("hived: bad --endpoint (expected unix://.., pipe:.., or tcp://..)");
                    std::process::exit(2);
                }
            },
            "--create" => create = true,
            "-h" | "--help" => {
                eprintln!(
                    "usage: hived [<path.hcr>] [--hive <path.hcr>] [--endpoint unix://..|pipe:..|tcp://..] [--create]"
                );
                return;
            }
            other if !other.starts_with('-') => {
                // Keep positional compatibility with existing invocations:
                // `hived <path.hcr> [endpoint]`
                if file_path == PathBuf::from("hive.hcr") {
                    file_path = PathBuf::from(other);
                } else if let Some(ep) = hive_core::transport::Endpoint::parse(other) {
                    endpoint = ep;
                } else {
                    eprintln!("hived: unexpected arg `{other}`");
                    std::process::exit(2);
                }
            }
            other => {
                eprintln!("hived: unknown flag `{other}`");
                std::process::exit(2);
            }
        }
    }

    if let Err(e) = hive_host::run_daemon(&file_path, &endpoint, create) {
        eprintln!("hived: {e}");
        let _ = ExitCode::FAILURE;
        std::process::exit(1);
    }
}

#[cfg(target_os = "none")]
mod hues {
    use alloc::vec;
    use core::panic::PanicInfo;

    use huesos_hive::server::RegistryServer;
    use huesos_hive::TreeNode;
    use libcanvas::channel::Channel;
    use libcanvas::memory::Vmo;
    use libcanvas::scudo_heap::ScudoHeap;

    /// Scudo heap backing ring-3 allocations inside `hived`.
    static HEAP: ScudoHeap = ScudoHeap::new();

    const SERVICES_HIVE_PATH: &str = "/etc/hives/services.hcr";
    /// Maximum single IPC request size in ring 3 (heap-allocated to keep stack small).
    const MAX_RING3_LINE: usize = 4096;

    #[global_allocator]
    static GLOBAL_ALLOC: &ScudoHeap = &HEAP;

    #[panic_handler]
    fn panic(info: &PanicInfo) -> ! {
        libcanvas::debug::write_str("[hived] PANIC: ");
        if let Some(msg) = info.message().as_str() {
            libcanvas::debug::write_str(msg);
        }
        libcanvas::debug::write_str("\n");
        libcanvas::process::exit(-1);
    }

    fn genesis_server() -> RegistryServer {
        let mut server = RegistryServer::new_empty();
        server.file_mut().commit(TreeNode::new(""), 0, "genesis");
        server
    }

    /// Minimal read-only BOOTFS lookup inside the duplicated VMO.
    fn read_bootfs_file(bootfs: &Vmo, target_path: &str) -> Option<alloc::vec::Vec<u8>> {
        let map = bootfs.map_ro().ok()?;
        let data = map.as_slice();
        if data.len() < 16 || &data[0..8] != b"HUESBFS1" {
            return None;
        }
        let count = u32::from_le_bytes([data[8], data[9], data[10], data[11]]) as usize;
        let mut off = 16usize;
        for _ in 0..count {
            let end = off.checked_add(144)?;
            let entry = data.get(off..end)?;
            let path_raw = &entry[0..128];
            let path_len = path_raw.iter().position(|&b| b == 0).unwrap_or(128);
            let file_off = u64::from_le_bytes([
                entry[128], entry[129], entry[130], entry[131], entry[132], entry[133], entry[134],
                entry[135],
            ]) as usize;
            let file_len = u64::from_le_bytes([
                entry[136], entry[137], entry[138], entry[139], entry[140], entry[141], entry[142],
                entry[143],
            ]) as usize;
            if &path_raw[..path_len] == target_path.as_bytes() {
                let fend = file_off.checked_add(file_len)?;
                return Some(data.get(file_off..fend)?.to_vec());
            }
            off = end;
        }
        None
    }

    fn load_services_hive(channel: &Channel) -> RegistryServer {
        let mut label = [0u8; 64];
        // ~2 s at the 100 Hz tick: init sends immediately after spawn.
        let bootfs = match channel.read_optional_handle_timeout(&mut label, 200) {
            Ok((n, Some(handle))) if &label[..n] == b"bootfs-vmo" => Some(Vmo::from_handle(handle)),
            _ => None,
        };
        if let Some(bootfs) = bootfs {
            if let Some(bytes) = read_bootfs_file(&bootfs, SERVICES_HIVE_PATH) {
                if let Ok(server) = RegistryServer::open(&bytes) {
                    libcanvas::debug::write_str("[hived] loaded services.hcr from BOOTFS\n");
                    return server;
                }
            }
            libcanvas::debug::write_str("[hived] services.hcr unavailable; genesis hive\n");
        }
        genesis_server()
    }

    #[unsafe(no_mangle)]
    pub extern "C" fn _start() -> ! {
        if !HEAP.init_process_heap() {
            libcanvas::process::exit(-10);
        }
        let channel = libcanvas::channel::bootstrap();
        let mut server = load_services_hive(&channel);
        let _ = channel.write(b"hived:ready");
        let mut buf = vec![0u8; MAX_RING3_LINE];
        loop {
            match channel.read_into_blocking(&mut buf) {
                Ok(n) => {
                    if n >= MAX_RING3_LINE {
                        let _ = channel.write(b"ERR line-too-long");
                        continue;
                    }
                    let text = match core::str::from_utf8(&buf[..n]) {
                        Ok(s) => s.trim_end_matches(['\n', '\r', '\0']),
                        Err(_) => {
                            let _ = channel.write(b"ERR bad-utf8");
                            continue;
                        }
                    };
                    let now = match libcanvas::system::monotonic_ns() {
                        Ok(ns) => ns / 1_000_000_000,
                        Err(_) => 0,
                    };
                    let response = server.handle_line(0, text, now);
                    let _ = channel.write(response.as_bytes());
                    for note in server.take_notifications_for(0) {
                        let _ = channel.write(note.as_bytes());
                    }
                }
                Err(_) => libcanvas::process::exit(0),
            }
        }
    }
}
