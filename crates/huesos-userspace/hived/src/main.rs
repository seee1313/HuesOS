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
            "--endpoint" => match args
                .next()
                .and_then(|s| hive_core::transport::Endpoint::parse(&s))
            {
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
mod huesos {
    use core::panic::PanicInfo;

    use huesos_hive::server::RegistryServer;
    use huesos_hive::TreeNode;
    use libcanvas::channel::Channel;
    use libcanvas::vmo::Vmo;

    /// Static services carry their own global allocator (same pattern as
    /// driver-manager/init): `RegistryServer` allocates, so without this
    /// the HuesOS build would not link, let alone run.
    #[global_allocator]
    static HEAP: libcanvas::heap::ScudoHeap = libcanvas::heap::ScudoHeap::new();

    /// BOOTFS layout constants (kernel HBI image; same values the
    /// wlan-service BOOTFS reader uses).
    const BOOTFS_MAGIC: &[u8; 8] = b"HBOOTFS1";
    const BOOTFS_HEADER_SIZE: u64 = 16;
    const BOOTFS_ENTRY_SIZE: u64 = 216;
    const BOOTFS_PATH_SIZE: usize = 192;
    const SERVICES_HIVE_PATH: &str = "/etc/hives/services.hcr";
    /// Sanity cap for the embedded services hive (~2.2 KiB shipped).
    const MAX_SERVICES_HIVE: usize = 1024 * 1024;
    /// Maximum single IPC request size in ring 3 (heap-allocated to keep stack small).
    const MAX_RING3_LINE: usize = 4096;

    #[panic_handler]
    fn panic(info: &PanicInfo) -> ! {
        let _ = info;
        libcanvas::debug::write_str("[hived] PANIC\n");
        libcanvas::process::exit(-99);
    }

    fn genesis_server() -> RegistryServer {
        let mut server = RegistryServer::new_empty();
        server.file_mut().commit(TreeNode::new(""), 0, "genesis");
        server
    }

    /// Read one file out of the BOOTFS VMO (header + fixed-size entries),
    /// mirroring wlan-service's reader. Returns `None` on any mismatch.
    fn read_bootfs_file(bootfs: &Vmo, target_path: &str) -> Option<alloc::vec::Vec<u8>> {
        let mut hdr = [0u8; BOOTFS_HEADER_SIZE as usize];
        if bootfs.read(0, &mut hdr) != Ok(hdr.len()) || &hdr[..8] != BOOTFS_MAGIC {
            return None;
        }
        let count = u32::from_le_bytes([hdr[8], hdr[9], hdr[10], hdr[11]]);
        let mut raw = [0u8; BOOTFS_ENTRY_SIZE as usize];
        for idx in 0..count {
            let off = BOOTFS_HEADER_SIZE + u64::from(idx) * BOOTFS_ENTRY_SIZE;
            if bootfs.read(off, &mut raw) != Ok(raw.len()) {
                break;
            }
            let plen = raw[..BOOTFS_PATH_SIZE]
                .iter()
                .position(|&b| b == 0)
                .unwrap_or(BOOTFS_PATH_SIZE);
            if core::str::from_utf8(&raw[..plen]).ok() == Some(target_path) {
                let meta = &raw[BOOTFS_PATH_SIZE..];
                let eoff = u64::from_le_bytes([
                    meta[0], meta[1], meta[2], meta[3], meta[4], meta[5], meta[6], meta[7],
                ]);
                let elen = u64::from_le_bytes([
                    meta[8], meta[9], meta[10], meta[11], meta[12], meta[13], meta[14], meta[15],
                ]) as usize;
                if elen > MAX_SERVICES_HIVE {
                    return None;
                }
                let mut data = alloc::vec![0u8; elen];
                let mut done = 0usize;
                while done < elen {
                    let step = (elen - done).min(16 * 1024);
                    match bootfs.read(eoff + done as u64, &mut data[done..done + step]) {
                        Ok(n) if n > 0 => done += n,
                        _ => return None,
                    }
                }
                return Some(data);
            }
        }
        None
    }

    /// Initial server state: init hands hived a duplicated BOOTFS VMO on
    /// the bootstrap channel (label `bootfs-vmo`, same handoff
    /// driver-manager receives) before hived announces readiness. Load
    /// the shipped services hive from it; fall back to an empty genesis
    /// hive when no VMO arrives or the image does not verify.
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
        // Seed the Scudo heap before the first allocation (same contract
        // as driver-manager: uninitialised heap returns null).
        if !HEAP.init_process_heap() {
            libcanvas::process::exit(-10);
        }
        let channel = libcanvas::channel::bootstrap();
        let mut server = load_services_hive(&channel);
        let _ = channel.write(b"hived:ready");
        let mut buf = alloc::vec![0u8; MAX_RING3_LINE];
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
                    // Single bootstrap connection (conn 0): forward any
                    // notifications queued for it (watchers on this same
                    // channel are excluded by the core on SET, matching
                    // host behavior).
                    for note in server.take_notifications_for(0) {
                        let _ = channel.write(note.as_bytes());
                    }
                }
                Err(_) => libcanvas::process::exit(0),
            }
        }
    }
}
