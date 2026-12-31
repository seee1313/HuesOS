//! `hived` — HIVE registry daemon.
//!
//! One binary, two runtimes, identical protocol (see `hive_core::server`):
//! - **HuesOS (ring 3, `target_os = "none"`)**: init spawns hived with a
//!   bootstrap `Channel` and hands it a duplicated BOOTFS VMO (label
//!   `bootfs-vmo`) plus a duplicated DriverManager registry channel (label
//!   `registry-channel`); hived loads `/etc/hives/services.hcr` from BOOTFS,
//!   announces `hived:ready`, then serves line requests on that channel
//!   using a 4 KiB heap-allocated buffer. **Persistence (HxFS-backed):**
//!   when the registry channel yields an `open:hxfs` channel, hived adopts
//!   `/etc/hives/services.hcr` on the volume — a parseable persisted image
//!   wins over the BOOTFS seed (unless this boot already mutated), and
//!   every head-changing mutation is written back atomically
//!   (tmp file + fsync + rename + checkpoint). Without HXFS (no disk
//!   provisioned) hived stays in-memory exactly as before.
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
    use libcanvas::hxfs::Hxfs;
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
    /// Persistent image path on the HXFS volume (mirrors the BOOTFS path).
    const PERSIST_PATH: &str = "/etc/hives/services.hcr";
    const TMP_PATH: &str = "/etc/hives/services.hcr.tmp";
    /// Read tick for the serve loop (100 Hz ticks: 20 = 200 ms). The tick
    /// drives HXFS adoption retries without blocking line service.
    const READ_TICK: u64 = 20;
    /// Ticks between HXFS adoption retries (~2 s).
    const ADOPT_RETRY_TICKS: u32 = 10;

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

    /// Receive one labelled handle within a wall-clock budget (polls in
    /// 50-tick slices; the channel read itself is non-blocking beyond the
    /// slice). Returns `None` on timeout or any unexpected message.
    fn recv_handle(channel: &Channel, want: &[u8], budget_ns: u64) -> Option<libcanvas::Handle> {
        let deadline = libcanvas::system::monotonic_ns()
            .unwrap_or(0)
            .saturating_add(budget_ns);
        loop {
            let mut label = [0u8; 64];
            match channel.read_optional_handle_timeout(&mut label, 50) {
                Ok((n, Some(handle))) if &label[..n] == want => return Some(handle),
                Ok((_n, Some(handle))) => drop(handle),
                Ok((_n, None)) => return None,
                Err(_) => {
                    if libcanvas::system::monotonic_ns().unwrap_or(0) >= deadline {
                        return None;
                    }
                }
            }
        }
    }

    /// Initial server state + optional registry channel: init hands hived
    /// a duplicated BOOTFS VMO (label `bootfs-vmo`, same handoff
    /// driver-manager receives) and a duplicated DriverManager registry
    /// channel (label `registry-channel`, for lazy `open:hxfs` adoption)
    /// before hived announces readiness. Load the shipped services hive
    /// from BOOTFS; fall back to an empty genesis hive when no VMO
    /// arrives or the image does not verify.
    fn load_services_hive(channel: &Channel) -> (RegistryServer, Option<Channel>) {
        // ~2 s budget: init sends both handles immediately after spawn.
        let bootfs = recv_handle(channel, b"bootfs-vmo", 2_000_000_000).map(Vmo::from_handle);
        let registry =
            recv_handle(channel, b"registry-channel", 500_000_000).map(Channel::from_handle);
        if let Some(bootfs) = bootfs {
            if let Some(bytes) = read_bootfs_file(&bootfs, SERVICES_HIVE_PATH) {
                if let Ok(server) = RegistryServer::open(&bytes) {
                    libcanvas::debug::write_str("[hived] loaded services.hcr from BOOTFS\n");
                    return (server, registry);
                }
            }
            libcanvas::debug::write_str("[hived] services.hcr unavailable; genesis hive\n");
        }
        (genesis_server(), registry)
    }

    /// Head commit hash for mutation detection (None = genesis/empty).
    fn head_hash(server: &RegistryServer) -> Option<[u8; 32]> {
        server.file().head_commit().map(|c| c.hash)
    }

    /// Read the persisted image from HXFS (bounded like the BOOTFS seed).
    fn load_persisted(hxfs: &Hxfs) -> Option<alloc::vec::Vec<u8>> {
        let file = hxfs.open_file(PERSIST_PATH).ok()?;
        let size = file.size().ok()?;
        if size == 0 || size > MAX_SERVICES_HIVE as u64 {
            return None;
        }
        let mut data = alloc::vec![0u8; size as usize];
        let mut done = 0usize;
        while done < data.len() {
            let chunk = file.read_at(done as u64, &mut data[done..]).ok()?;
            if chunk.is_empty() {
                return None;
            }
            done += chunk.len();
        }
        Some(data)
    }

    /// Atomically persist the current hive image: write the tmp file,
    /// fsync, rename over the target, checkpoint the volume. Logs land
    /// only on success/failure transitions the operator must see at boot;
    /// mutation-triggered persists log one line each (mutations are rare:
    /// SETs from services, never from the read hot path).
    fn persist(hxfs: &Hxfs, server: &RegistryServer) -> bool {
        let bytes = server.file().to_bytes();
        let _ = hxfs.unlink(TMP_PATH);
        let file = match hxfs.create_file(TMP_PATH) {
            Ok(f) => f,
            Err(e) => {
                libcanvas::debug::write_str("[hived] persist: create tmp failed: ");
                libcanvas::debug::write_str(e.as_str());
                libcanvas::debug::write_str("\n");
                return false;
            }
        };
        let mut off = 0usize;
        while off < bytes.len() {
            let end = (off + 4096).min(bytes.len());
            match file.write_at(off as u64, &bytes[off..end]) {
                Ok(0) | Err(_) => {
                    libcanvas::debug::write_str("[hived] persist: tmp write failed\n");
                    return false;
                }
                Ok(n) => off += n,
            }
        }
        let _ = file.fsync();
        drop(file);
        match hxfs.rename(TMP_PATH, PERSIST_PATH) {
            Ok(()) => {
                let _ = hxfs.checkpoint();
                libcanvas::debug::write_str("[hived] persisted services.hcr to HXFS (");
                libcanvas::debug::write_str(alloc::format!("{}", bytes.len()).as_str());
                libcanvas::debug::write_str(" bytes)\n");
                true
            }
            Err(e) => {
                libcanvas::debug::write_str("[hived] persist: rename failed: ");
                libcanvas::debug::write_str(e.as_str());
                libcanvas::debug::write_str("\n");
                false
            }
        }
    }

    /// One bounded `open:hxfs` adoption attempt through the registry
    /// channel. On success the persisted image (when present and this
    /// boot has not mutated yet) replaces the BOOTFS seed; otherwise the
    /// current state is written through as the seed copy.
    fn try_adopt_hxfs(
        registry: &Channel,
        hxfs_out: &mut Option<Hxfs>,
        server: &mut RegistryServer,
        dirty: bool,
    ) {
        if registry.write(b"open:hxfs").is_err() {
            return;
        }
        let Some(handle) = recv_handle(registry, b"service:hxfs:channel", 300_000_000) else {
            return;
        };
        let hxfs = Hxfs::from_channel(Channel::from_handle(handle));
        // hived owns the /etc/hives namespace on the volume (mirrors the
        // BOOTFS layout); create dirs best-effort (already-exists is fine).
        // A TimedOut here means the fresh channel never answered
        // (lost first reply right after attach — see libcanvas
        // NATIVE_REPLY_BUDGET_NS): abandon this channel so the retry
        // tick re-attaches instead of trusting a dead session.
        // Other errors (dir already exists) are fine.
        let first = hxfs.mkdir("/etc");
        if matches!(first, Err(libcanvas::ErrorCode::TimedOut)) {
            return;
        }
        if matches!(
            hxfs.mkdir("/etc/hives"),
            Err(libcanvas::ErrorCode::TimedOut)
        ) {
            return;
        }
        if !dirty {
            if let Some(bytes) = load_persisted(&hxfs) {
                if let Ok(persisted) = RegistryServer::open(&bytes) {
                    if head_hash(&persisted) != head_hash(server) {
                        *server = persisted;
                        libcanvas::debug::write_str(
                            "[hived] adopted persisted services.hcr from HXFS (",
                        );
                        libcanvas::debug::write_str(alloc::format!("{}", bytes.len()).as_str());
                        libcanvas::debug::write_str(" bytes)\n");
                        *hxfs_out = Some(hxfs);
                        return;
                    }
                }
            }
        }
        // Only latch the channel when the seed copy actually landed;
        // a failed persist retries adoption with a fresh attach on
        // the next tick instead of pinning a broken session.
        if persist(&hxfs, server) {
            *hxfs_out = Some(hxfs);
        }
    }

    #[unsafe(no_mangle)]
    pub extern "C" fn _start() -> ! {
        // Seed the Scudo heap before the first allocation (same contract
        // as driver-manager: uninitialised heap returns null).
        if !HEAP.init_process_heap() {
            libcanvas::process::exit(-10);
        }
        let channel = libcanvas::channel::bootstrap();
        let (mut server, registry) = load_services_hive(&channel);
        let _ = channel.write(b"hived:ready");
        let mut buf = alloc::vec![0u8; MAX_RING3_LINE];
        // Persistence state: HXFS adopted lazily via the registry channel
        // (hxfs-service appears only once a disk is provisioned, possibly
        // long after hived:ready). `dirty` = this boot mutated the hive,
        // so a persisted image must not overwrite memory state on adopt.
        let mut hxfs: Option<Hxfs> = None;
        let mut dirty = false;
        let mut ticks_since_try = 0u32;
        loop {
            match channel.read_optional_handle_timeout(&mut buf, READ_TICK) {
                Ok((n, Some(handle))) => {
                    // No handle-bearing requests are defined on this
                    // channel after the bootstrap handoffs; drop extras.
                    drop(handle);
                    let _ = n;
                }
                Ok((n, None)) => {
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
                    let before = head_hash(&server);
                    let response = server.handle_line(0, text, now);
                    let _ = channel.write(response.as_bytes());
                    if head_hash(&server) != before {
                        dirty = true;
                        if let Some(h) = &hxfs {
                            let _ = persist(h, &server);
                        }
                    }
                    // Single bootstrap connection (conn 0): forward any
                    // notifications queued for it (watchers on this same
                    // channel are excluded by the core on SET, matching
                    // host behavior).
                    for note in server.take_notifications_for(0) {
                        let _ = channel.write(note.as_bytes());
                    }
                }
                Err(libcanvas::ErrorCode::TimedOut | libcanvas::ErrorCode::ShouldWait) => {
                    // Idle tick: retry HXFS adoption ~every 2 s until the
                    // volume (and its service channel) exists.
                    if hxfs.is_none() {
                        if let Some(reg) = &registry {
                            ticks_since_try += 1;
                            if ticks_since_try >= ADOPT_RETRY_TICKS {
                                ticks_since_try = 0;
                                try_adopt_hxfs(reg, &mut hxfs, &mut server, dirty);
                            }
                        }
                    }
                }
                Err(_) => libcanvas::process::exit(0),
            }
        }
    }
}
