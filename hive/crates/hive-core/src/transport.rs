//! Shared transport abstraction for the HIVE line protocol.
//!
//! `serve_one` enforces `MAX_LINE_BYTES`, only invokes `persist` when a
//! mutating command succeeded (`OK ...`), and rolls back in-memory state
//! (returning `ERR persist-failed`) if persistence fails.

use alloc::string::{String, ToString};
use alloc::vec::Vec;

use crate::error::{HiveError, Result};
use crate::server::{RegistryServer, MAX_LINE_BYTES};

/// A bidirectional line-oriented connection to `hived`.
pub trait LineTransport {
    /// Send one line (without trailing `\n`).
    fn write_line(&mut self, line: &str) -> Result<()>;
    /// Read one line (trailing `\r`/`\n` stripped). `Ok(None)` = EOF.
    fn read_line(&mut self) -> Result<Option<String>>;
}

/// Address of a `hived` endpoint across supported OSes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Endpoint {
    /// HuesOS bootstrap / brokered IPC channel by service name.
    HuesOsChannel(String),
    /// Unix domain socket (Linux/macOS/BSD).
    UnixSocket(String),
    /// Windows named pipe (e.g. `\\.\pipe\hived`).
    NamedPipe(String),
    /// TCP loopback or remote (`host:port`).
    Tcp(String),
}

impl Endpoint {
    /// Parse a CLI `--endpoint` string.
    pub fn parse(spec: &str) -> Option<Self> {
        if let Some(p) = spec.strip_prefix("unix://") {
            Some(Endpoint::UnixSocket(p.to_string()))
        } else if let Some(p) = spec.strip_prefix("pipe:") {
            Some(Endpoint::NamedPipe(p.to_string()))
        } else if let Some(p) = spec.strip_prefix("tcp://") {
            Some(Endpoint::Tcp(p.to_string()))
        } else if let Some(p) = spec.strip_prefix("channel:") {
            Some(Endpoint::HuesOsChannel(p.to_string()))
        } else if spec.contains(':') {
            Some(Endpoint::Tcp(spec.to_string()))
        } else {
            None
        }
    }

    pub fn default_for_os() -> Self {
        #[cfg(target_os = "none")]
        {
            Endpoint::HuesOsChannel("hived".to_string())
        }
        #[cfg(target_os = "windows")]
        {
            Endpoint::NamedPipe(r"\\.\pipe\hived".to_string())
        }
        #[cfg(all(not(target_os = "none"), not(target_os = "windows")))]
        {
            Endpoint::UnixSocket("/run/hived.sock".to_string())
        }
    }
}

/// Serve one request line from `io`, persisting only on successful mutation.
///
/// If `persist` returns `Err`, the server restores its pre-command checkpoint,
/// discards queued notifications, and sends `ERR persist-failed`.
pub fn serve_one<T: LineTransport>(
    server: &mut RegistryServer,
    conn_id: u64,
    io: &mut T,
    now_ts: u64,
    mut persist: impl FnMut(&[u8]) -> Result<()>,
) -> Result<bool> {
    let Some(line) = io.read_line()? else {
        server.drop_connection(conn_id);
        return Ok(false);
    };
    if line.len() > MAX_LINE_BYTES {
        io.write_line("ERR line-too-long")?;
        return Ok(true);
    }
    let mutating = is_mutating(&line);
    let checkpoint = if mutating {
        Some(server.hive.checkpoint())
    } else {
        None
    };
    let reply = server.handle_line(conn_id, &line, now_ts);
    if mutating && reply.starts_with("OK ") {
        let bytes = server.hive.to_bytes();
        if let Err(_e) = persist(&bytes) {
            if let Some(cp) = checkpoint {
                server.hive.restore_checkpoint(cp);
            }
            server.clear_notifications();
            io.write_line("ERR persist-failed")?;
            return Ok(true);
        }
    }
    io.write_line(&reply)?;
    Ok(true)
}

/// Whether `line` invokes a mutating command.
pub fn is_mutating(line: &str) -> bool {
    let cmd = line.split_whitespace().next().unwrap_or("");
    matches!(cmd, "SET" | "ROLLBACK")
}

/// In-memory loopback transport for unit tests.
#[derive(Default)]
pub struct MemoryTransport {
    pub incoming: Vec<String>,
    pub outgoing: Vec<String>,
}

impl MemoryTransport {
    pub fn with_lines(lines: &[&str]) -> Self {
        Self {
            incoming: lines.iter().rev().map(|s| s.to_string()).collect(),
            outgoing: Vec::new(),
        }
    }
}

impl LineTransport for MemoryTransport {
    fn write_line(&mut self, line: &str) -> Result<()> {
        self.outgoing.push(line.to_string());
        Ok(())
    }

    fn read_line(&mut self) -> Result<Option<String>> {
        let Some(line) = self.incoming.pop() else {
            return Ok(None);
        };
        if line.len() > MAX_LINE_BYTES {
            return Err(HiveError::LineTooLong);
        }
        Ok(Some(line))
    }
}
