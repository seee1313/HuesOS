//! HuesOS-compatible wrapper around [`hive_core::server::RegistryServer`].
//!
//! Preserves existing ring-3/host helper methods (`open`, `file`, `file_mut`,
//! `save`, `take_notifications`, `take_notifications_for`, `handle_line`) while
//! delegating all protocol parsing, `\r`/`\n`/`\\` escaping, `MAX_LINE_BYTES`
//! enforcement, `WATCH` path-boundary matching, and `END`-terminated multi-line
//! responses (`LOG`/`DIFF`) to `hive-core`.

use alloc::string::String;
use alloc::vec::Vec;

pub use hive_core::server::{escape_wire, format_value, unescape_wire, MAX_LINE_BYTES};

use crate::error::{HiveError, Result};
use crate::tree::TreeNode;
use crate::value::Value;
use crate::HiveFile;

/// Parse `(kind, raw)` into a typed [`Value`] using `hive-core`'s hardened
/// escape parser.
pub fn parse_typed_value(kind: &str, raw: &str) -> Result<Value> {
    let spec = alloc::format!("{kind}={raw}");
    hive_core::server::parse_typed_value(&spec).ok_or(HiveError::TypeMismatch)
}

/// Thin wrapper over [`hive_core::server::RegistryServer`].
pub struct RegistryServer {
    inner: hive_core::server::RegistryServer,
}

impl RegistryServer {
    pub fn new_empty() -> Self {
        Self {
            inner: hive_core::server::RegistryServer::new_empty(),
        }
    }

    pub fn open(bytes: &[u8]) -> Result<Self> {
        let hive = HiveFile::from_bytes(bytes)?;
        Ok(Self {
            inner: hive_core::server::RegistryServer::new(hive),
        })
    }

    pub fn file(&self) -> &HiveFile {
        &self.inner.hive
    }

    pub fn file_mut(&mut self) -> &mut HiveFile {
        &mut self.inner.hive
    }

    pub fn save(&self) -> Vec<u8> {
        self.inner.hive.to_bytes()
    }

    pub fn checkpoint(&self) -> crate::commit::HiveCheckpoint {
        self.inner.hive.checkpoint()
    }

    pub fn restore_checkpoint(&mut self, cp: crate::commit::HiveCheckpoint) {
        self.inner.hive.restore_checkpoint(cp);
        self.inner.clear_notifications();
    }

    pub fn drop_connection(&mut self, conn: u64) {
        self.inner.drop_connection(conn);
    }

    pub fn take_notifications(&mut self) -> Vec<(u64, String)> {
        self.inner.drain_notifications()
    }

    pub fn take_notifications_for(&mut self, conn: u64) -> Vec<String> {
        let all = self.inner.drain_notifications();
        let mut mine = Vec::new();
        for (cid, line) in all {
            if cid == conn {
                mine.push(line);
            } else {
                self.inner.notifications.push((cid, line));
            }
        }
        mine
    }

    pub fn handle_line(&mut self, conn: u64, line: &str, now: u64) -> String {
        self.inner.handle_line(conn, line, now)
    }
}

pub fn head_tree(server: &RegistryServer) -> Result<TreeNode> {
    server.file().head_tree()
}
