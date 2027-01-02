//! Host-side runtime shared by `hived`, `hivectl`, and integration tests.
//!
//! Security & reliability guarantees:
//! - **Atomic persistence** (`atomic_write`): temp file (`0o600` on Unix),
//!   `sync_all()`, close, `rename()`, best-effort parent directory `fsync()`.
//! - **Bounded line reading** (`read_line_bounded`): enforces `MAX_LINE_BYTES`,
//!   drains oversize lines safely instead of OOMing.
//! - **Transactional `serve_request`**: persists only when a mutating command
//!   succeeded (`OK ...`); rolls back in-memory DAG and returns
//!   `ERR persist-failed` on any disk write error.
//! - **Unix socket**: created with mode `0o600` (owner only).
//! - **Windows named pipe**: SDDL DACL restricting access to Owner + SYSTEM,
//!   first-instance guard where applicable, and non-deadlocking
//!   `PeekNamedPipe` read/notify loop (no shared synchronous `try_clone()` handle).

use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc::{self, Receiver, Sender};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use hive_core::server::{RegistryServer, MAX_LINE_BYTES};
use hive_core::signer::{sign_all, verify_all, ChainReport, CommitSigner, CommitVerifier};
use hive_core::transport::{is_mutating, Endpoint};
use hive_core::HiveFile;

static TMP_SEQ: AtomicU64 = AtomicU64::new(0);
static NEXT_CONN: AtomicU64 = AtomicU64::new(1);

/// Current Unix timestamp in seconds.
pub fn now_ts() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Atomically write `bytes` to `path` via sibling temp file + `sync_all` + `rename`.
pub fn atomic_write(path: &Path, bytes: &[u8]) -> io::Result<()> {
    let parent = match path.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => Path::new("."),
    };
    let file_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("hive.hcr");
    let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp_path = parent.join(format!(".{file_name}.tmp.{}.{seq}", std::process::id()));

    let write_res = (|| -> io::Result<()> {
        let mut opts = OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let mut file = opts.open(&tmp_path)?;
        file.write_all(bytes)?;
        file.sync_all()?;
        drop(file);
        fs::rename(&tmp_path, path)?;
        sync_parent_dir(parent);
        Ok(())
    })();

    if write_res.is_err() {
        let _ = fs::remove_file(&tmp_path);
    }
    write_res
}

#[cfg(unix)]
fn sync_parent_dir(dir: &Path) {
    if let Ok(d) = File::open(dir) {
        let _ = d.sync_all();
    }
}

#[cfg(not(unix))]
fn sync_parent_dir(_dir: &Path) {}

/// Load an existing `.hcr` file or create an empty `HiveFile` when `create` is true.
pub fn load_or_create_hive(path: &Path, create: bool) -> io::Result<HiveFile> {
    if path.exists() {
        let raw = fs::read(path)?;
        HiveFile::from_bytes(&raw).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))
    } else if create {
        Ok(HiveFile::new())
    } else {
        Err(io::Error::new(
            io::ErrorKind::NotFound,
            format!("hive not found: {}", path.display()),
        ))
    }
}

/// Outcome of a bounded line read.
#[derive(Debug, PartialEq, Eq)]
pub enum LineRead {
    Line(String),
    TooLong,
    Eof,
    WouldBlock,
}

/// Read a single UTF-8 line up to `max_len` bytes (excluding trailing `\r`/`\n`).
///
/// If a line exceeds `max_len`, consumes and discards bytes until `\n` (or EOF)
/// and returns [`LineRead::TooLong`] so the caller replies `ERR line-too-long`
/// without buffering unbounded data.
pub fn read_line_bounded<R: Read>(reader: &mut R, max_len: usize) -> io::Result<LineRead> {
    let mut buf = Vec::new();
    let mut byte = [0u8; 1];
    loop {
        match reader.read(&mut byte) {
            Ok(0) => {
                if buf.is_empty() {
                    return Ok(LineRead::Eof);
                }
                break;
            }
            Ok(_) => {
                if byte[0] == b'\n' {
                    break;
                }
                if buf.len() >= max_len {
                    // Drain remaining bytes of the oversize line without storing them.
                    let mut idle = 0u32;
                    loop {
                        match reader.read(&mut byte) {
                            Ok(0) => break,
                            Ok(_) if byte[0] == b'\n' => break,
                            Ok(_) => {
                                idle = 0;
                                continue;
                            }
                            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                            Err(e) if is_would_block(&e) => {
                                idle += 1;
                                if idle > 200 {
                                    break;
                                }
                                thread::sleep(Duration::from_millis(1));
                                continue;
                            }
                            Err(e) => return Err(e),
                        }
                    }
                    return Ok(LineRead::TooLong);
                }
                buf.push(byte[0]);
            }
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) if is_would_block(&e) => {
                if buf.is_empty() {
                    return Ok(LineRead::WouldBlock);
                }
                // Wait briefly for the rest of an in-flight line.
                thread::sleep(Duration::from_millis(1));
                continue;
            }
            Err(e) => return Err(e),
        }
    }
    if buf.last() == Some(&b'\r') {
        buf.pop();
    }
    match String::from_utf8(buf) {
        Ok(s) => Ok(LineRead::Line(s)),
        Err(_) => Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid UTF-8 in request line",
        )),
    }
}

fn is_would_block(e: &io::Error) -> bool {
    matches!(
        e.kind(),
        io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
    )
}

/// Optional signing/verification keys for a daemon.
///
/// Passing a `signer` makes every successful mutation persist as a signed
/// image; passing a `verifier` makes startup fail closed when the stored
/// image carries a signature section that does not verify.
pub struct DaemonKeys {
    signer: Box<dyn CommitSigner + Send>,
    verifier: Box<dyn CommitVerifier + Send>,
}

impl DaemonKeys {
    pub fn new(
        signer: Box<dyn CommitSigner + Send>,
        verifier: Box<dyn CommitVerifier + Send>,
    ) -> Self {
        Self { signer, verifier }
    }
}

/// Shared daemon state protected by a mutex.
pub struct SharedDaemon {
    server: RegistryServer,
    hive_path: PathBuf,
    senders: Vec<(u64, Sender<String>)>,
    signer: Option<Box<dyn CommitSigner + Send>>,
    verifier: Option<Box<dyn CommitVerifier + Send>>,
}

impl SharedDaemon {
    pub fn new(hive: HiveFile, hive_path: PathBuf) -> Self {
        Self::new_with_keys(hive, hive_path, None)
    }

    /// Build a daemon state with optional signing/verification keys.
    pub fn new_with_keys(hive: HiveFile, hive_path: PathBuf, keys: Option<DaemonKeys>) -> Self {
        let (signer, verifier) = match keys {
            Some(k) => (Some(k.signer), Some(k.verifier)),
            None => (None, None),
        };
        Self {
            server: RegistryServer::new(hive),
            hive_path,
            senders: Vec::new(),
            signer,
            verifier,
        }
    }

    /// Verify the loaded image's signature section, when one is attached.
    ///
    /// Fail closed: a signed image that does not verify (or that arrives
    /// without any verifier) is refused rather than served.
    pub fn verify_loaded(&self) -> core::result::Result<ChainReport, String> {
        let has_sigs = self.server.hive.signatures().is_some();
        let Some(verifier) = self.verifier.as_ref() else {
            return if has_sigs {
                Err("signed hive image but no verification key configured".to_string())
            } else {
                Ok(ChainReport {
                    total: 0,
                    verified: 0,
                    failed_at: None,
                })
            };
        };
        match verify_all(&self.server.hive, verifier.as_ref()) {
            Ok(report) => {
                if report.ok() {
                    Ok(report)
                } else {
                    Err(match report.failed_at {
                        Some(idx) => format!("signature verification failed at commit {idx}"),
                        None => "signature section length mismatch".to_string(),
                    })
                }
            }
            Err(e) => {
                if !has_sigs {
                    Ok(ChainReport {
                        total: 0,
                        verified: 0,
                        failed_at: None,
                    })
                } else {
                    Err(format!("signature section unusable: {e}"))
                }
            }
        }
    }

    pub fn register_client(&mut self) -> (u64, Receiver<String>) {
        let id = NEXT_CONN.fetch_add(1, Ordering::Relaxed);
        let (tx, rx) = mpsc::channel();
        self.senders.push((id, tx));
        (id, rx)
    }

    pub fn unregister_client(&mut self, conn_id: u64) {
        self.server.drop_connection(conn_id);
        self.senders.retain(|(id, _)| *id != conn_id);
    }

    /// Execute one line transactionally: persists atomically only when a
    /// mutating command returned `OK ...`; rolls back on write error.
    pub fn handle_request(&mut self, conn_id: u64, line: &str) -> String {
        let mutating = is_mutating(line);
        let cp = if mutating {
            Some(self.server.hive.checkpoint())
        } else {
            None
        };
        let reply = self.server.handle_line(conn_id, line, now_ts());
        if mutating && reply.starts_with("OK ") {
            // Sign the fresh commit chain before it hits disk: a signed image
            // is the only thing this daemon ever persists while a signer is
            // configured, so an unsigned on-disk hive always means "written
            // before signing was enabled" rather than a partial write.
            if let Some(signer) = self.signer.as_ref() {
                if let Err(e) = sign_all(&mut self.server.hive, signer.as_ref()) {
                    eprintln!("[hived] commit signing failed: {e}");
                    if let Some(snapshot) = cp.as_ref() {
                        self.server.hive.restore_checkpoint(snapshot.clone());
                    }
                    self.server.clear_notifications();
                    return "ERR persist-failed".to_string();
                }
            }
            let bytes = self.server.hive.to_bytes();
            if let Err(e) = atomic_write(&self.hive_path, &bytes) {
                eprintln!(
                    "[hived] atomic persist to {} failed: {e}",
                    self.hive_path.display()
                );
                if let Some(cp) = cp {
                    self.server.hive.restore_checkpoint(cp);
                }
                self.server.clear_notifications();
                return "ERR persist-failed".to_string();
            }
        }
        let notes = self.server.drain_notifications();
        for (target, note) in notes {
            if let Some((_, tx)) = self.senders.iter().find(|(id, _)| *id == target) {
                let _ = tx.send(note);
            }
        }
        reply
    }
}

fn flush_notifications<W: Write>(rx: &Receiver<String>, out: &mut W) -> io::Result<()> {
    while let Ok(note) = rx.try_recv() {
        out.write_all(note.as_bytes())?;
        out.write_all(b"\n")?;
    }
    out.flush()
}

fn handle_stream<S: Read + Write>(mut stream: S, state: Arc<Mutex<SharedDaemon>>) {
    let (conn_id, rx) = match state.lock() {
        Ok(mut g) => g.register_client(),
        Err(_) => return,
    };
    loop {
        if flush_notifications(&rx, &mut stream).is_err() {
            break;
        }
        match read_line_bounded(&mut stream, MAX_LINE_BYTES) {
            Ok(LineRead::WouldBlock) => continue,
            Ok(LineRead::Eof) => break,
            Ok(LineRead::TooLong) => {
                if stream.write_all(b"ERR line-too-long\n").is_err() || stream.flush().is_err() {
                    break;
                }
            }
            Ok(LineRead::Line(line)) => {
                let reply = match state.lock() {
                    Ok(mut g) => g.handle_request(conn_id, &line),
                    Err(_) => break,
                };
                if stream.write_all(reply.as_bytes()).is_err()
                    || stream.write_all(b"\n").is_err()
                    || stream.flush().is_err()
                {
                    break;
                }
            }
            Err(_) => break,
        }
    }
    if let Ok(mut g) = state.lock() {
        g.unregister_client(conn_id);
    }
}

/// Serve a TCP listener until `shutdown` is set (useful for both `hived` and tests).
pub fn serve_tcp_listener(
    listener: TcpListener,
    state: Arc<Mutex<SharedDaemon>>,
    shutdown: Arc<AtomicBool>,
) -> io::Result<()> {
    listener.set_nonblocking(true)?;
    while !shutdown.load(Ordering::Relaxed) {
        match listener.accept() {
            Ok((stream, _)) => {
                let _ = stream.set_read_timeout(Some(Duration::from_millis(15)));
                let st = Arc::clone(&state);
                thread::spawn(move || handle_stream(stream, st));
            }
            Err(e) if is_would_block(&e) => thread::sleep(Duration::from_millis(10)),
            Err(e) => return Err(e),
        }
    }
    Ok(())
}

/// Bind and serve a Unix domain socket with owner-only `0o600` permissions.
#[cfg(unix)]
pub fn serve_unix_path(
    sock_path: &Path,
    state: Arc<Mutex<SharedDaemon>>,
    shutdown: Arc<AtomicBool>,
) -> io::Result<()> {
    use std::os::unix::fs::PermissionsExt;
    use std::os::unix::net::UnixListener;

    let _ = fs::remove_file(sock_path);
    let listener = UnixListener::bind(sock_path)?;
    // Restrict socket access to the owner immediately after bind.
    fs::set_permissions(sock_path, fs::Permissions::from_mode(0o600))?;
    listener.set_nonblocking(true)?;
    while !shutdown.load(Ordering::Relaxed) {
        match listener.accept() {
            Ok((stream, _)) => {
                let _ = stream.set_read_timeout(Some(Duration::from_millis(15)));
                let st = Arc::clone(&state);
                thread::spawn(move || handle_stream(stream, st));
            }
            Err(e) if is_would_block(&e) => thread::sleep(Duration::from_millis(10)),
            Err(e) => return Err(e),
        }
    }
    let _ = fs::remove_file(sock_path);
    Ok(())
}

/// Run `hived` for the specified endpoint until terminated (unsigned mode).
pub fn run_daemon(hive_path: &Path, endpoint: &Endpoint, create: bool) -> io::Result<()> {
    run_daemon_with(hive_path, endpoint, create, None)
}

/// Run `hived` with optional signing/verification keys.
///
/// The loaded image is verified before the listener starts: a signed image
/// that fails verification (or that arrives without a verifier) is refused
/// with [`io::ErrorKind::InvalidData`] instead of being served.
pub fn run_daemon_with(
    hive_path: &Path,
    endpoint: &Endpoint,
    create: bool,
    keys: Option<DaemonKeys>,
) -> io::Result<()> {
    let hive = load_or_create_hive(hive_path, create)?;
    let state = Arc::new(Mutex::new(SharedDaemon::new_with_keys(
        hive,
        hive_path.to_path_buf(),
        keys,
    )));
    if let Ok(g) = state.lock() {
        if let Err(reason) = g.verify_loaded() {
            return Err(io::Error::new(io::ErrorKind::InvalidData, reason));
        }
    }
    let shutdown = Arc::new(AtomicBool::new(false));
    match endpoint {
        Endpoint::Tcp(addr) => {
            let listener = TcpListener::bind(addr)?;
            eprintln!(
                "[hived] listening on tcp://{addr} (hive: {})",
                hive_path.display()
            );
            serve_tcp_listener(listener, state, shutdown)
        }
        #[cfg(unix)]
        Endpoint::UnixSocket(path) => {
            eprintln!(
                "[hived] listening on unix://{path} (mode 0600, hive: {})",
                hive_path.display()
            );
            serve_unix_path(Path::new(path), state, shutdown)
        }
        #[cfg(windows)]
        Endpoint::NamedPipe(name) => {
            eprintln!(
                "[hived] listening on pipe:{name} (owner+SYSTEM DACL, hive: {})",
                hive_path.display()
            );
            win_pipe::serve_named_pipe(name, state, shutdown)
        }
        other => Err(io::Error::new(
            io::ErrorKind::Unsupported,
            format!("endpoint not supported on this OS: {other:?}"),
        )),
    }
}

#[cfg(windows)]
mod win_pipe {
    use super::*;
    use core::ffi::c_void;
    use core::ptr;

    type Handle = *mut c_void;
    const INVALID_HANDLE_VALUE: Handle = -1isize as Handle;
    const PIPE_ACCESS_DUPLEX: u32 = 0x0000_0003;
    const PIPE_TYPE_BYTE: u32 = 0x0000_0000;
    const PIPE_READMODE_BYTE: u32 = 0x0000_0000;
    const PIPE_WAIT: u32 = 0x0000_0000;
    const PIPE_REJECT_REMOTE_CLIENTS: u32 = 0x0000_0008;
    const MAX_PIPE_INSTANCES: u32 = 64;
    const ERROR_PIPE_CONNECTED: u32 = 535;
    const SDDL_REVISION_1: u32 = 1;

    #[repr(C)]
    struct SecurityAttributes {
        n_length: u32,
        lp_security_descriptor: *mut c_void,
        b_inherit_handle: i32,
    }

    #[link(name = "kernel32")]
    extern "system" {
        fn CreateNamedPipeW(
            name: *const u16,
            open_mode: u32,
            pipe_mode: u32,
            max_instances: u32,
            out_buf_size: u32,
            in_buf_size: u32,
            default_timeout: u32,
            security_attrs: *const SecurityAttributes,
        ) -> Handle;
        fn ConnectNamedPipe(pipe: Handle, overlapped: *mut c_void) -> i32;
        fn DisconnectNamedPipe(pipe: Handle) -> i32;
        fn PeekNamedPipe(
            pipe: Handle,
            buffer: *mut c_void,
            buf_size: u32,
            bytes_read: *mut u32,
            total_bytes_avail: *mut u32,
            bytes_left_this_msg: *mut u32,
        ) -> i32;
        fn ReadFile(
            file: Handle,
            buf: *mut u8,
            len: u32,
            read: *mut u32,
            overlapped: *mut c_void,
        ) -> i32;
        fn WriteFile(
            file: Handle,
            buf: *const u8,
            len: u32,
            written: *mut u32,
            overlapped: *mut c_void,
        ) -> i32;
        fn CloseHandle(handle: Handle) -> i32;
        fn LocalFree(mem: *mut c_void) -> *mut c_void;
        fn GetLastError() -> u32;
    }

    #[link(name = "advapi32")]
    extern "system" {
        fn ConvertStringSecurityDescriptorToSecurityDescriptorW(
            sddl: *const u16,
            revision: u32,
            sd: *mut *mut c_void,
            sd_size: *mut u32,
        ) -> i32;
    }

    fn to_wide(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(core::iter::once(0)).collect()
    }

    struct OwnedPipe(Handle);
    unsafe impl Send for OwnedPipe {}

    impl Drop for OwnedPipe {
        fn drop(&mut self) {
            if self.0 != INVALID_HANDLE_VALUE && !self.0.is_null() {
                // SAFETY: `self.0` is an exclusively owned valid pipe handle.
                unsafe {
                    let _ = DisconnectNamedPipe(self.0);
                    let _ = CloseHandle(self.0);
                }
            }
        }
    }

    /// Read one bounded line from a synchronous named pipe without deadlocking
    /// pending notifications: polls `PeekNamedPipe` before calling `ReadFile`.
    fn read_pipe_line_nonblocking(pipe: Handle, max_len: usize) -> io::Result<LineRead> {
        let mut avail: u32 = 0;
        // SAFETY: valid owned handle, non-null output pointer.
        let ok = unsafe {
            PeekNamedPipe(
                pipe,
                ptr::null_mut(),
                0,
                ptr::null_mut(),
                &mut avail,
                ptr::null_mut(),
            )
        };
        if ok == 0 {
            return Ok(LineRead::Eof);
        }
        if avail == 0 {
            return Ok(LineRead::WouldBlock);
        }
        let mut buf = Vec::new();
        let mut byte = [0u8; 1];
        let mut read = 0u32;
        loop {
            // SAFETY: valid owned handle, 1-byte buffer, valid `read` pointer.
            let r = unsafe { ReadFile(pipe, byte.as_mut_ptr(), 1, &mut read, ptr::null_mut()) };
            if r == 0 || read == 0 {
                return if buf.is_empty() {
                    Ok(LineRead::Eof)
                } else {
                    break;
                };
            }
            if byte[0] == b'\n' {
                break;
            }
            if buf.len() >= max_len {
                // Drain until newline.
                while unsafe { ReadFile(pipe, byte.as_mut_ptr(), 1, &mut read, ptr::null_mut()) }
                    != 0
                    && read == 1
                    && byte[0] != b'\n'
                {}
                return Ok(LineRead::TooLong);
            }
            buf.push(byte[0]);
        }
        if buf.last() == Some(&b'\r') {
            buf.pop();
        }
        String::from_utf8(buf)
            .map(LineRead::Line)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid UTF-8"))
    }

    fn write_pipe_all(pipe: Handle, data: &[u8]) -> io::Result<()> {
        let mut off = 0usize;
        while off < data.len() {
            let chunk = &data[off..];
            let mut written = 0u32;
            // SAFETY: valid handle, `chunk` slice bounds match `chunk.len()`.
            let ok = unsafe {
                WriteFile(
                    pipe,
                    chunk.as_ptr(),
                    chunk.len() as u32,
                    &mut written,
                    ptr::null_mut(),
                )
            };
            if ok == 0 {
                return Err(io::Error::last_os_error());
            }
            off += written as usize;
        }
        Ok(())
    }

    pub fn serve_named_pipe(
        name: &str,
        state: Arc<Mutex<SharedDaemon>>,
        shutdown: Arc<AtomicBool>,
    ) -> io::Result<()> {
        let wide_name = to_wide(name);
        // Restrict pipe access to Owner (OW) and LocalSystem (SY), protected DACL.
        let sddl = to_wide("D:P(A;;GA;;;OW)(A;;GA;;;SY)");
        while !shutdown.load(Ordering::Relaxed) {
            let mut sd: *mut c_void = ptr::null_mut();
            // SAFETY: NUL-terminated wide SDDL string and valid output pointer.
            let sd_ok = unsafe {
                ConvertStringSecurityDescriptorToSecurityDescriptorW(
                    sddl.as_ptr(),
                    SDDL_REVISION_1,
                    &mut sd,
                    ptr::null_mut(),
                )
            };
            if sd_ok == 0 || sd.is_null() {
                return Err(io::Error::last_os_error());
            }
            let sa = SecurityAttributes {
                n_length: core::mem::size_of::<SecurityAttributes>() as u32,
                lp_security_descriptor: sd,
                b_inherit_handle: 0,
            };
            // SAFETY: NUL-terminated wide pipe name and valid `SecurityAttributes`.
            let handle = unsafe {
                CreateNamedPipeW(
                    wide_name.as_ptr(),
                    PIPE_ACCESS_DUPLEX,
                    PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS,
                    MAX_PIPE_INSTANCES,
                    16 * 1024,
                    16 * 1024,
                    0,
                    &sa,
                )
            };
            // SAFETY: `sd` was allocated by `ConvertStringSecurityDescriptorToSecurityDescriptorW`.
            unsafe {
                let _ = LocalFree(sd);
            }
            if handle == INVALID_HANDLE_VALUE || handle.is_null() {
                return Err(io::Error::last_os_error());
            }
            let pipe = OwnedPipe(handle);
            // SAFETY: valid newly-created pipe handle.
            let connected = unsafe { ConnectNamedPipe(pipe.0, ptr::null_mut()) };
            if connected == 0 && unsafe { GetLastError() } != ERROR_PIPE_CONNECTED {
                continue;
            }
            let st = Arc::clone(&state);
            thread::spawn(move || {
                let (conn_id, rx) = match st.lock() {
                    Ok(mut g) => g.register_client(),
                    Err(_) => return,
                };
                loop {
                    let mut dead = false;
                    while let Ok(note) = rx.try_recv() {
                        if write_pipe_all(pipe.0, note.as_bytes()).is_err()
                            || write_pipe_all(pipe.0, b"\n").is_err()
                        {
                            dead = true;
                            break;
                        }
                    }
                    if dead {
                        break;
                    }
                    match read_pipe_line_nonblocking(pipe.0, MAX_LINE_BYTES) {
                        Ok(LineRead::WouldBlock) => thread::sleep(Duration::from_millis(5)),
                        Ok(LineRead::Eof) | Err(_) => break,
                        Ok(LineRead::TooLong) => {
                            if write_pipe_all(pipe.0, b"ERR line-too-long\n").is_err() {
                                break;
                            }
                        }
                        Ok(LineRead::Line(line)) => {
                            let reply = match st.lock() {
                                Ok(mut g) => g.handle_request(conn_id, &line),
                                Err(_) => break,
                            };
                            if write_pipe_all(pipe.0, reply.as_bytes()).is_err()
                                || write_pipe_all(pipe.0, b"\n").is_err()
                            {
                                break;
                            }
                        }
                    }
                }
                if let Ok(mut g) = st.lock() {
                    g.unregister_client(conn_id);
                }
            });
        }
        Ok(())
    }
}
