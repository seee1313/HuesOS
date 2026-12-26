//! `hived` — HIVE registry daemon.
//!
//! One binary, two transports, identical protocol (see
//! `huesos_hive::server`):
//! - HuesOS (ring 3): init spawns hived with a bootstrap `Channel` and
//!   hands it a duplicated BOOTFS VMO (label `bootfs-vmo`); hived loads
//!   `/etc/hives/services.hcr` from it, announces `hived:ready`, then
//!   serves line requests on that channel.
//! - Linux: `unix:///run/hived/hive.sock` production socket (arg 2),
//!   `tcp://127.0.0.1:7717` dev loopback (the default).
//! - Windows: Named Pipe listener via `CreateNamedPipeW` (message mode,
//!   `winpipe` backend below) for `pipe:` endpoints; `tcp://` loopback
//!   also serves. See `huesos_hive::transport::Endpoint`.
//!
//! State is one `.hcr` file; every `SET`/`ROLLBACK` appends a commit
//! and persists the file before replying.

#![cfg_attr(target_os = "none", no_std)]
#![cfg_attr(target_os = "none", no_main)]

extern crate alloc;

use alloc::string::String;
use huesos_hive::server::RegistryServer;
use huesos_hive::TreeNode;

fn genesis_server() -> RegistryServer {
    let mut server = RegistryServer::new_empty();
    server.file_mut().commit(TreeNode::new(""), 0, "genesis");
    server
}

#[cfg(not(target_os = "none"))]
mod host {
    use std::io::{self, BufRead, BufReader, Read, Write};
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::sync::{Arc, Mutex};
    use std::time::{SystemTime, UNIX_EPOCH};

    use huesos_hive::server::RegistryServer;
    use huesos_hive::transport::is_mutating;

    pub type SharedServer = Arc<Mutex<RegistryServer>>;
    pub type Writers = Arc<Mutex<Vec<(u64, Arc<Mutex<Box<dyn Write + Send>>>)>>>;

    pub fn now_secs() -> u64 {
        match SystemTime::now().duration_since(UNIX_EPOCH) {
            Ok(d) => d.as_secs(),
            Err(_) => 0,
        }
    }

    /// A duplex byte stream that can be split into a reader half and a
    /// shared writer half (TCP here, Unix socket on Linux).
    pub trait DuplexStream: Read + Write + Send + 'static {
        fn dup(&self) -> io::Result<Self>
        where
            Self: Sized;
    }

    impl DuplexStream for std::net::TcpStream {
        fn dup(&self) -> io::Result<Self> {
            self.try_clone()
        }
    }

    #[cfg(unix)]
    impl DuplexStream for std::os::unix::net::UnixStream {
        fn dup(&self) -> io::Result<Self> {
            self.try_clone()
        }
    }

    /// Windows Named Pipe backend: message-mode pipe instances created
    /// with `CreateNamedPipeW`, connected synchronously, then wrapped as
    /// a `File` so the shared `accept_loop` can drive it like any socket.
    /// One instance per client: after the client disconnects the stream
    /// is dropped (handle closed) and the next `incoming()` step creates
    /// a fresh instance.
    #[cfg(windows)]
    pub mod winpipe {
        use std::ffi::c_void;
        use std::fs::File;
        use std::io::{self, Read, Write};
        use std::os::windows::io::FromRawHandle;

        use super::DuplexStream;

        type Handle = *mut c_void;
        const INVALID_HANDLE_VALUE: Handle = -1isize as Handle;
        /// PIPE_ACCESS_DUPLEX
        const PIPE_ACCESS_DUPLEX: u32 = 0x0000_0003;
        /// PIPE_TYPE_MESSAGE | PIPE_READMODE_MESSAGE (PIPE_WAIT is 0)
        const PIPE_MODE_MESSAGE: u32 = 0x0000_0004 | 0x0000_0002;
        const PIPE_UNLIMITED_INSTANCES: u32 = 255;
        /// Client connected between CreateNamedPipeW and ConnectNamedPipe.
        const ERROR_PIPE_CONNECTED: u32 = 535;

        extern "system" {
            fn CreateNamedPipeW(
                pipe_name: *const u16,
                open_mode: u32,
                pipe_mode: u32,
                max_instances: u32,
                out_buffer_size: u32,
                in_buffer_size: u32,
                default_time_out: u32,
                security_attributes: *mut c_void,
            ) -> Handle;
            fn ConnectNamedPipe(pipe: Handle, overlapped: *mut c_void) -> i32;
            fn GetLastError() -> u32;
        }

        /// One connected Named Pipe endpoint.
        pub struct PipeStream(File);

        impl Read for PipeStream {
            fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
                self.0.read(buf)
            }
        }

        impl Write for PipeStream {
            fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
                self.0.write(buf)
            }

            fn flush(&mut self) -> io::Result<()> {
                self.0.flush()
            }
        }

        impl DuplexStream for PipeStream {
            fn dup(&self) -> io::Result<Self> {
                Ok(PipeStream(self.0.try_clone()?))
            }
        }

        /// Take ownership of a freshly created pipe instance handle.
        fn wrap(handle: Handle) -> PipeStream {
            // SAFETY: `handle` is an owned server-side pipe instance from
            // CreateNamedPipeW that has not been wrapped yet; File takes
            // ownership and closes it on drop.
            PipeStream(unsafe { File::from_raw_handle(handle) })
        }

        /// Create one pipe instance and block until a client connects.
        fn next_connected(path: &str) -> io::Result<PipeStream> {
            let wide: Vec<u16> = path.encode_utf16().chain(std::iter::once(0)).collect();
            // SAFETY: `wide` is NUL-terminated and outlives the call; the
            // remaining arguments are constants/null. Failure returns
            // INVALID_HANDLE_VALUE with last-error set (Win32 contract).
            let handle = unsafe {
                CreateNamedPipeW(
                    wide.as_ptr(),
                    PIPE_ACCESS_DUPLEX,
                    PIPE_MODE_MESSAGE,
                    PIPE_UNLIMITED_INSTANCES,
                    4096,
                    4096,
                    0,
                    std::ptr::null_mut(),
                )
            };
            if handle == INVALID_HANDLE_VALUE {
                return Err(io::Error::last_os_error());
            }
            // SAFETY: synchronous mode (no OVERLAPPED). If a client
            // connected in the gap since creation this returns 0 with
            // ERROR_PIPE_CONNECTED, which also means "connected".
            let (connected, err) = unsafe {
                let ok = ConnectNamedPipe(handle, std::ptr::null_mut());
                (ok != 0, GetLastError())
            };
            if connected || err == ERROR_PIPE_CONNECTED {
                Ok(wrap(handle))
            } else {
                // Close the unconnected instance before propagating.
                drop(wrap(handle));
                Err(io::Error::from_raw_os_error(err as i32))
            }
        }

        /// Iterator of connected pipe endpoints for `accept_loop`: each
        /// step creates the next pipe instance and waits for its client.
        pub fn incoming(path: String) -> impl Iterator<Item = io::Result<PipeStream>> {
            std::iter::from_fn(move || Some(next_connected(&path)))
        }
    }

    fn write_bytes(writer: &Arc<Mutex<Box<dyn Write + Send>>>, bytes: &[u8]) -> bool {
        match writer.lock() {
            Ok(mut guard) => guard.write_all(bytes).is_ok(),
            Err(_) => false,
        }
    }

    fn handle_stream<S: DuplexStream>(
        read_half: S,
        writer: Arc<Mutex<Box<dyn Write + Send>>>,
        id: u64,
        server: SharedServer,
        writers: Writers,
        file_path: Arc<String>,
    ) {
        let mut reader = BufReader::new(read_half);
        let mut line = String::new();
        loop {
            line.clear();
            match reader.read_line(&mut line) {
                Ok(0) | Err(_) => break,
                Ok(_) => {}
            }
            let trimmed = line.trim_end_matches(['\n', '\r']).to_string();
            let mutating = is_mutating(&trimmed);
            let response = {
                let mut guard = match server.lock() {
                    Ok(g) => g,
                    Err(_) => break,
                };
                let resp = guard.handle_line(id, &trimmed, now_secs());
                if mutating {
                    let _ = std::fs::write(file_path.as_str(), guard.save());
                }
                resp
            };
            if !write_bytes(&writer, response.as_bytes()) || !write_bytes(&writer, b"\n") {
                break;
            }
            // Drain watcher notifications to their connections.
            let notes = {
                let mut guard = match server.lock() {
                    Ok(g) => g,
                    Err(_) => break,
                };
                guard.take_notifications()
            };
            if !notes.is_empty() {
                let mut dead: Vec<u64> = Vec::new();
                for (cid, text) in &notes {
                    let target = {
                        match writers.lock() {
                            Ok(guard) => guard
                                .iter()
                                .find(|(other_id, _)| *other_id == *cid)
                                .map(|(_, w)| Arc::clone(w)),
                            Err(_) => None,
                        }
                    };
                    if let Some(w) = target {
                        if !write_bytes(&w, text.as_bytes()) || !write_bytes(&w, b"\n") {
                            dead.push(*cid);
                        }
                    }
                }
                if !dead.is_empty() {
                    if let Ok(mut guard) = writers.lock() {
                        guard.retain(|(cid, _)| !dead.contains(cid));
                    }
                }
            }
        }
        if let Ok(mut guard) = writers.lock() {
            guard.retain(|(cid, _)| *cid != id);
        }
    }

    /// Accept loop shared by every stream transport (TCP, Unix socket):
    /// each accepted connection becomes a `handle_stream` thread with a
    /// stable id for `WATCH` routing.
    pub fn accept_loop<S, I>(
        incoming: I,
        server: SharedServer,
        writers: Writers,
        file_path: Arc<String>,
    ) where
        S: DuplexStream,
        I: Iterator<Item = io::Result<S>>,
    {
        let next_id = AtomicU64::new(1);
        for stream in incoming {
            let Ok(stream) = stream else { continue };
            let Ok(read_half) = stream.dup() else {
                continue;
            };
            let id = next_id.fetch_add(1, Ordering::SeqCst);
            let writer: Arc<Mutex<Box<dyn Write + Send>>> = Arc::new(Mutex::new(Box::new(stream)));
            if let Ok(mut guard) = writers.lock() {
                guard.retain(|(cid, _)| *cid != id);
                guard.push((id, Arc::clone(&writer)));
            }
            let server = Arc::clone(&server);
            let writers = Arc::clone(&writers);
            let file_path = Arc::clone(&file_path);
            std::thread::spawn(move || {
                handle_stream(read_half, writer, id, server, writers, file_path);
            });
        }
    }
}

#[cfg(not(target_os = "none"))]
fn main() {
    use huesos_hive::transport::{Endpoint, DEFAULT_TCP_ADDR};
    use std::sync::{Arc, Mutex};

    let args: Vec<String> = std::env::args().collect();
    let file_path = args
        .get(1)
        .cloned()
        .unwrap_or_else(|| "services.hcr".to_string());
    // Endpoint: `tcp://host:port` (or bare `host:port`, the dev default),
    // `unix:///run/hived/hive.sock` (Linux production), `pipe:<name>`
    // (Windows, parsed here; see transport.rs), `huesos` (HuesOS build).
    let endpoint = match args.get(2) {
        Some(a) => match Endpoint::parse(a) {
            Ok(e) => e,
            Err(e) => {
                eprintln!("hived: bad endpoint {a}: {e}");
                std::process::exit(2);
            }
        },
        None => Endpoint::Tcp(DEFAULT_TCP_ADDR.to_string()),
    };

    let server = if let Ok(bytes) = std::fs::read(&file_path) {
        match RegistryServer::open(&bytes) {
            Ok(s) => s,
            Err(e) => {
                eprintln!("hived: cannot open {file_path}: {e}");
                std::process::exit(1);
            }
        }
    } else {
        genesis_server()
    };
    if let Err(e) = std::fs::write(&file_path, server.save()) {
        eprintln!("hived: cannot create {file_path}: {e}");
        std::process::exit(1);
    }

    let server = Arc::new(Mutex::new(server));
    let writers: host::Writers = Arc::new(Mutex::new(Vec::new()));
    let file_path = Arc::new(file_path);

    match endpoint {
        Endpoint::Tcp(addr) => {
            let listener = match std::net::TcpListener::bind(&addr) {
                Ok(l) => l,
                Err(e) => {
                    eprintln!("hived: cannot bind {addr}: {e}");
                    std::process::exit(1);
                }
            };
            eprintln!(
                "hived: serving {} on tcp {addr} (line protocol, see hivectl/hive docs)",
                file_path.as_str()
            );
            host::accept_loop(listener.incoming(), server, writers, file_path);
        }
        Endpoint::UnixSocket(path) => {
            #[cfg(unix)]
            {
                let _ = std::fs::remove_file(&path);
                let listener = match std::os::unix::net::UnixListener::bind(&path) {
                    Ok(l) => l,
                    Err(e) => {
                        eprintln!("hived: cannot bind {path}: {e}");
                        std::process::exit(1);
                    }
                };
                eprintln!(
                    "hived: serving {} on unix {path} (line protocol, see hivectl/hive docs)",
                    file_path.as_str()
                );
                host::accept_loop(listener.incoming(), server, writers, file_path);
            }
            #[cfg(not(unix))]
            {
                eprintln!("hived: unix socket endpoint {path} is not supported on this OS");
                std::process::exit(1);
            }
        }
        Endpoint::WindowsPipe(path) => {
            #[cfg(windows)]
            {
                eprintln!(
                    "hived: serving {} on pipe {path} (line protocol, see hivectl/hive docs)",
                    file_path.as_str()
                );
                host::accept_loop(host::winpipe::incoming(path), server, writers, file_path);
            }
            #[cfg(not(windows))]
            {
                eprintln!("hived: Named Pipe endpoint {path} requires a Windows build");
                std::process::exit(1);
            }
        }
        Endpoint::HuesosBootstrap => {
            eprintln!("hived: the `huesos` endpoint requires the HuesOS (target_os=none) build");
            std::process::exit(1);
        }
    }
}

#[cfg(target_os = "none")]
mod huesos {
    use super::*;
    use core::panic::PanicInfo;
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
    /// Sanity cap for the embedded services hive (~1.5 KiB shipped).
    const MAX_SERVICES_HIVE: usize = 1024 * 1024;

    #[panic_handler]
    fn panic(info: &PanicInfo) -> ! {
        let _ = info;
        libcanvas::debug::write_str("[hived] PANIC\n");
        libcanvas::process::exit(-99);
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
        let mut buf = [0u8; 512];
        loop {
            match channel.read_into_blocking(&mut buf) {
                Ok(n) => {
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
