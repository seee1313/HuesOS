//! Transport abstraction for the `hived` line protocol
//! ([`crate::server::RegistryServer`]).
//!
//! Every platform transport only moves text lines; all semantics live in
//! the server core so HuesOS `Channel`, Linux Unix sockets, Windows
//! Named Pipes and the dev TCP loopback behave identically:
//!
//! | Platform | Production endpoint | Constant |
//! |----------|---------------------|----------|
//! | HuesOS (ring 3) | bootstrap `Channel` handed over by init | [`HUESOS_SERVICE`] |
//! | Linux | Unix socket | [`UNIX_SOCKET_PATH`] |
//! | Windows | Named Pipe | [`WINDOWS_PIPE_PATH`] |
//! | dev / tests | TCP loopback | [`DEFAULT_TCP_ADDR`] |
//!
//! The Windows Named Pipe *listener* backend (CreateNamedPipeW,
//! message mode) lives in the `hived` binary behind this same trait
//! (`cfg(windows)`); TCP loopback remains available there too.
//!
//! A transport adapter implements [`LineTransport`] over any byte stream
//! (channel messages are already line-sized on HuesOS; sockets/pipes
//! need a small read buffer — see `huesos-hived`). [`serve_one`] runs
//! the blocking request/response loop for a single connection;
//! multi-connection daemons (the host `hived`) fan connections out to
//! threads/tasks and route [`RegistryServer::take_notifications`]'s
//! `CHANGED` lines via their connection table instead.

use alloc::collections::VecDeque;
use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec::Vec;

use crate::error::{HiveError, Result};
use crate::server::RegistryServer;

/// Dev/test TCP endpoint (loopback only; production uses the platform
/// socket/pipe below).
pub const DEFAULT_TCP_ADDR: &str = "127.0.0.1:7717";
/// Linux production endpoint (Unix domain socket).
pub const UNIX_SOCKET_PATH: &str = "/run/hived/hive.sock";
/// Windows production endpoint (Named Pipe).
pub const WINDOWS_PIPE_PATH: &str = r"\\.\pipe\hive";
/// HuesOS service name: init spawns hived and hands it a bootstrap
/// channel; hived announces `hived:ready` on it before serving.
pub const HUESOS_SERVICE: &str = "hived";
/// Ready announcement init waits for from hived at boot.
pub const HUESOS_READY: &str = "hived:ready";

/// One line-oriented connection to a `hived`.
pub trait LineTransport {
    /// Stable connection id used for `WATCH` routing in the server core.
    fn id(&self) -> u64;
    /// Read one request line (without trailing newline), or `Ok(None)`
    /// on clean EOF / channel close.
    fn read_line(&mut self) -> Result<Option<String>>;
    /// Write one response/notification line (a newline is added by
    /// stream transports; message transports send it as one message).
    fn write_line(&mut self, line: &str) -> Result<()>;
}

/// Accepted endpoints understood by the cross-platform daemon.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Endpoint {
    /// TCP `host:port` (dev loopback, or an explicit LAN bind).
    Tcp(String),
    /// Unix domain socket path (Linux production).
    UnixSocket(String),
    /// Windows Named Pipe path (Windows production).
    WindowsPipe(String),
    /// HuesOS bootstrap `Channel` (no address; init provides it).
    HuesosBootstrap,
}

impl Endpoint {
    /// Production endpoint for the platform this code was built for.
    pub fn default_for_platform() -> Self {
        #[cfg(target_os = "none")]
        {
            return Self::HuesosBootstrap;
        }
        #[cfg(windows)]
        {
            return Self::WindowsPipe(WINDOWS_PIPE_PATH.to_string());
        }
        #[cfg(unix)]
        {
            return Self::UnixSocket(UNIX_SOCKET_PATH.to_string());
        }
        #[allow(unreachable_code)]
        Self::Tcp(DEFAULT_TCP_ADDR.to_string())
    }

    /// Parse a CLI endpoint: `unix://<path>`, `pipe:\\.\pipe\<name>`,
    /// `tcp://<addr>`/`host:port`, or `huesos`.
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

    /// The address as passed to the platform listener (`hived` itself
    /// for the bootstrap channel).
    pub fn as_str(&self) -> &str {
        match self {
            Self::Tcp(a) | Self::UnixSocket(a) | Self::WindowsPipe(a) => a,
            Self::HuesosBootstrap => HUESOS_SERVICE,
        }
    }
}

/// Whether a request line mutates state (and therefore must be persisted
/// by the transport after handling — see `RegistryServer::save`).
pub fn is_mutating(line: &str) -> bool {
    let line = line.trim();
    line.starts_with("SET ") || line.starts_with("ROLLBACK ") || line == "SET" || line == "ROLLBACK"
}

/// Serve one connection until EOF: read line → handle → write response
/// lines, repeating. Returns `Ok(())` on clean EOF; transport errors are
/// propagated. `persist`, when given, runs after every mutating request
/// (the daemon writes the `.hcr` file there). Notifications queued for
/// *other* connections are left in the server core for the caller's
/// router; notifications for this connection are written immediately.
pub fn serve_one<T: LineTransport>(
    server: &mut RegistryServer,
    transport: &mut T,
    now_secs: impl Fn() -> u64,
    persist: impl Fn(&RegistryServer) -> Result<()>,
) -> Result<()> {
    loop {
        let line = match transport.read_line()? {
            Some(l) => l,
            None => return Ok(()),
        };
        let mutating = is_mutating(&line);
        let response = server.handle_line(transport.id(), &line, now_secs());
        if mutating {
            persist(server)?;
        }
        // Multi-line responses (LOG/DIFF) become one physical line each.
        for part in response.split('\n') {
            transport.write_line(part)?;
        }
        // Only this connection's notifications are drained here; other
        // connections' lines stay queued for their own transports (or
        // the daemon's connection-table router).
        for note in server.take_notifications_for(transport.id()) {
            transport.write_line(&note)?;
        }
    }
}

/// In-memory [`LineTransport`] for tests and in-process embedding:
/// feed request lines with [`MemoryTransport::push_incoming`], drain
/// responses with [`MemoryTransport::take_outgoing`].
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

    /// One full request/response round-trip through `serve_one`'s core:
    /// handle `line` directly and capture the response lines this
    /// connection would have received (including its notifications).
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
