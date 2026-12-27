//! HuesOS transport abstraction wrapping [`hive_core::transport`] with
//! HuesOS-specific endpoint constants and transactional `serve_one`.

use alloc::collections::VecDeque;
use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec::Vec;

use crate::error::{HiveError, Result};
use crate::server::{RegistryServer, MAX_LINE_BYTES};

pub use hive_core::transport::is_mutating;

/// Dev/test TCP endpoint (loopback only).
pub const DEFAULT_TCP_ADDR: &str = "127.0.0.1:7717";
/// Linux production endpoint (Unix domain socket, mode `0o600`).
pub const UNIX_SOCKET_PATH: &str = "/run/hived/hive.sock";
/// Windows production endpoint (Named Pipe, owner+SYSTEM DACL).
pub const WINDOWS_PIPE_PATH: &str = r"\\.\pipe\hive";
/// HuesOS service name.
pub const HUESOS_SERVICE: &str = "hived";
/// Ready announcement init waits for from hived at boot.
pub const HUESOS_READY: &str = "hived:ready";

/// One line-oriented connection to a `hived`.
pub trait LineTransport {
    fn id(&self) -> u64;
    fn read_line(&mut self) -> Result<Option<String>>;
    fn write_line(&mut self, line: &str) -> Result<()>;
}

/// Accepted endpoints understood by the cross-platform daemon.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Endpoint {
    Tcp(String),
    UnixSocket(String),
    WindowsPipe(String),
    HuesosBootstrap,
}

impl Endpoint {
    pub fn default_for_platform() -> Self {
        #[cfg(target_os = "none")]
        {
            return Self::HuesosBootstrap;
        }
        #[cfg(target_os = "windows")]
        {
            return Self::WindowsPipe(WINDOWS_PIPE_PATH.to_string());
        }
        #[cfg(all(not(target_os = "none"), not(target_os = "windows")))]
        {
            return Self::UnixSocket(UNIX_SOCKET_PATH.to_string());
        }
    }

    pub fn parse(s: &str) -> Result<Self> {
        if s == "huesos" {
            Ok(Self::HuesosBootstrap)
        } else if let Some(path) = s.strip_prefix("unix://") {
            Ok(Self::UnixSocket(path.to_string()))
        } else if let Some(pipe) = s.strip_prefix("pipe:") {
            Ok(Self::WindowsPipe(pipe.to_string()))
        } else if let Some(addr) = s.strip_prefix("tcp://") {
            Ok(Self::Tcp(addr.to_string()))
        } else if s.contains(':') {
            Ok(Self::Tcp(s.to_string()))
        } else {
            Err(HiveError::Transport(format!("bad endpoint `{s}`")))
        }
    }

    pub fn as_str(&self) -> &str {
        match self {
            Self::Tcp(a) | Self::UnixSocket(a) | Self::WindowsPipe(a) => a,
            Self::HuesosBootstrap => HUESOS_SERVICE,
        }
    }
}

/// Serve one connection until EOF with bounded line length and transactional
/// rollback if `persist` fails after a mutating `OK` command.
pub fn serve_one<T: LineTransport>(
    server: &mut RegistryServer,
    transport: &mut T,
    now_secs: impl Fn() -> u64,
    persist: impl Fn(&RegistryServer) -> Result<()>,
) -> Result<()> {
    loop {
        let line = match transport.read_line()? {
            Some(l) => l,
            None => {
                server.drop_connection(transport.id());
                return Ok(());
            }
        };
        if line.len() > MAX_LINE_BYTES {
            transport.write_line("ERR line-too-long")?;
            continue;
        }
        let mutating = is_mutating(&line);
        let cp = if mutating {
            Some(server.checkpoint())
        } else {
            None
        };
        let response = server.handle_line(transport.id(), &line, now_secs());
        if mutating && response.starts_with("OK ") {
            if persist(server).is_err() {
                if let Some(cp) = cp {
                    server.restore_checkpoint(cp);
                }
                transport.write_line("ERR persist-failed")?;
                continue;
            }
        }
        for part in response.split('\n') {
            transport.write_line(part)?;
        }
        for note in server.take_notifications_for(transport.id()) {
            transport.write_line(&note)?;
        }
    }
}

/// In-memory [`LineTransport`] for unit tests.
#[derive(Debug, Default)]
pub struct MemoryTransport {
    id: u64,
    incoming: VecDeque<String>,
    outgoing: Vec<String>,
}

impl MemoryTransport {
    pub fn new(id: u64) -> Self {
        Self {
            id,
            incoming: VecDeque::new(),
            outgoing: Vec::new(),
        }
    }

    pub fn push_incoming(&mut self, line: &str) {
        self.incoming.push_back(line.to_string());
    }

    pub fn take_outgoing(&mut self) -> Vec<String> {
        let mut out = Vec::new();
        out.append(&mut self.outgoing);
        out
    }

    pub fn exchange(&mut self, server: &mut RegistryServer, line: &str, now: u64) -> Vec<String> {
        let response = server.handle_line(self.id, line, now);
        let mut out: Vec<String> = response.split('\n').map(|s| s.to_string()).collect();
        out.extend(server.take_notifications_for(self.id));
        out
    }
}

impl LineTransport for MemoryTransport {
    fn id(&self) -> u64 {
        self.id
    }

    fn read_line(&mut self) -> Result<Option<String>> {
        Ok(self.incoming.pop_front())
    }

    fn write_line(&mut self, line: &str) -> Result<()> {
        self.outgoing.push(line.to_string());
        Ok(())
    }
}
