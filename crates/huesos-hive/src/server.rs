//! Transport-agnostic `hived` core: a [`HiveFile`] plus watchers, driven
//! by single-line requests. Transports (HuesOS `Channel`, Linux Unix
//! socket, Windows Named Pipe, dev TCP) only move bytes; all semantics
//! live here so every platform behaves identically.
//!
//! Protocol (one request per line, one response per line):
//! ```text
//! PING                                   -> PONG hive/1
//! HEAD                                   -> OK <commit-hex256>
//! GET /services/wlan/ssid                -> OK string <value>
//! SET /services/wlan/ssid str=HomeNet    -> OK <new-commit-hex>
//! SET /services/wlan/channel int=6       -> OK <new-commit-hex>
//! SET /services/wlan/enabled bool=true   -> OK <new-commit-hex>
//! LS /services/wlan                      -> OK ssid,channel,enabled
//! WATCH /services/wlan                   -> OK watching
//! LOG                                    -> OK <hex> <ts> ... (one per line)
//! DIFF <hexA> <hexB>                     -> OK <path> <old> -> <new> ...
//! ROLLBACK <hex>                         -> OK <hex>
//! ```
//! `SET` appends a commit (generation++), persists via the transport's
//! `save()`, and queues `CHANGED <path>` notifications for watchers.

use alloc::collections::BTreeMap;
use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec::Vec;

use crate::commit::HiveFile;
use crate::error::{HiveError, Result};
use crate::format::HASH_LEN;
use crate::tree::TreeNode;
use crate::value::Value;

/// Server state: one hive file + watcher table.
pub struct RegistryServer {
    file: HiveFile,
    /// conn id -> watched path prefix.
    watchers: BTreeMap<u64, String>,
    /// Queued (target conn, line) notifications from `SET`.
    pending: Vec<(u64, String)>,
}

impl RegistryServer {
    pub fn new_empty() -> Self {
        Self {
            file: HiveFile::new(),
            watchers: BTreeMap::new(),
            pending: Vec::new(),
        }
    }

    /// Open from `.hcr` bytes (verifies the commit graph).
    pub fn open(bytes: &[u8]) -> Result<Self> {
        Ok(Self {
            file: HiveFile::from_bytes(bytes)?,
            watchers: BTreeMap::new(),
            pending: Vec::new(),
        })
    }

    pub fn file(&self) -> &HiveFile {
        &self.file
    }

    pub fn file_mut(&mut self) -> &mut HiveFile {
        &mut self.file
    }

    /// Serialize current state (call after a mutating request to persist).
    pub fn save(&self) -> Vec<u8> {
        self.file.to_bytes()
    }

    /// Drain queued watcher notifications `(conn, line)`.
    pub fn take_notifications(&mut self) -> Vec<(u64, String)> {
        let mut out = Vec::new();
        out.append(&mut self.pending);
        out
    }

    /// Drain only the notifications addressed to `conn`, leaving other
    /// connections' lines queued for their transports/routers.
    pub fn take_notifications_for(&mut self, conn: u64) -> Vec<String> {
        let mut mine = Vec::new();
        let mut rest = Vec::with_capacity(self.pending.len());
        for (c, line) in self.pending.drain(..) {
            if c == conn {
                mine.push(line);
            } else {
                rest.push((c, line));
            }
        }
        self.pending = rest;
        mine
    }

    /// Handle one request line from connection `conn`.
    /// `now` is the transport clock (seconds); used as commit timestamp.
    pub fn handle_line(&mut self, conn: u64, line: &str, now: u64) -> String {
        let line = line.trim();
        if line.is_empty() {
            return "ERR empty".to_string();
        }
        let mut parts = line.splitn(2, ' ');
        let cmd = parts.next().unwrap_or("");
        let rest = parts.next().unwrap_or("").trim();
        match cmd {
            "PING" => "PONG hive/1".to_string(),
            "HEAD" => match self.head_hash() {
                Some(h) => format!("OK {}", crate::hex(&h)),
                None => "ERR no-commits".to_string(),
            },
            "GET" => self.cmd_get(rest),
            "SET" => self.cmd_set(conn, rest, now),
            "LS" => self.cmd_ls(rest),
            "WATCH" => {
                self.watchers.insert(conn, rest.to_string());
                "OK watching".to_string()
            }
            "LOG" => self.cmd_log(),
            "DIFF" => self.cmd_diff(rest),
            "ROLLBACK" => self.cmd_rollback(rest),
            _ => "ERR bad-request".to_string(),
        }
    }

    fn head_hash(&self) -> Option<[u8; HASH_LEN]> {
        self.file.commits.get(self.file.head).map(|c| c.hash)
    }

    fn cmd_get(&self, path: &str) -> String {
        if path.is_empty() {
            return "ERR bad-request".to_string();
        }
        match self.file.head_tree() {
            Ok(tree) => match tree.get(path) {
                Some(v) => format!("OK {} {}", v.kind_name(), format_value(v)),
                None => "ERR not-found".to_string(),
            },
            Err(_) => "ERR corrupt".to_string(),
        }
    }

    fn cmd_ls(&self, path: &str) -> String {
        match self.file.head_tree() {
            Ok(tree) => {
                let names = tree.ls(if path.is_empty() { "/" } else { path });
                format!("OK {}", names.join(","))
            }
            Err(_) => "ERR corrupt".to_string(),
        }
    }

    fn cmd_set(&mut self, conn: u64, rest: &str, now: u64) -> String {
        // `SET <path> <kind>=<value>`
        let (path, typed) = match rest.split_once(' ') {
            Some((p, t)) => (p, t),
            None => return "ERR bad-request".to_string(),
        };
        let (kind, raw) = match typed.split_once('=') {
            Some((k, v)) => (k, v),
            None => return "ERR bad-request".to_string(),
        };
        let value = match parse_typed_value(kind, raw) {
            Ok(v) => v,
            Err(_) => return "ERR bad-value".to_string(),
        };
        let mut tree = match self.file.head_tree() {
            Ok(t) => t,
            Err(_) => return "ERR corrupt".to_string(),
        };
        tree.set(path, value);
        let msg = format!("set {path}");
        let hash = self.file.commit(tree, now, &msg);
        // Notify watchers whose prefix covers the changed path.
        let watchers: Vec<(u64, String)> =
            self.watchers.iter().map(|(c, p)| (*c, p.clone())).collect();
        for (c, prefix) in watchers {
            if c != conn && path_starts_with(path, &prefix) {
                self.pending.push((c, format!("CHANGED {path}")));
            }
        }
        format!("OK {}", crate::hex(&hash))
    }

    fn cmd_log(&self) -> String {
        if self.file.commits.is_empty() {
            return "ERR no-commits".to_string();
        }
        let mut lines: Vec<String> = Vec::new();
        for c in self.file.commits.iter() {
            // Wire format (docs/HIVE_TRANSPORT.md): OK <hex> <ts> <msg>.
            // Messages live only in daemon memory (v1 binary stores
            // hashes/timestamps), so a reopened file logs the hash.
            let msg = if c.message.is_empty() {
                crate::hex(&c.hash)
            } else {
                c.message.clone()
            };
            lines.push(format!(
                "OK {} {} {}",
                crate::hex(&c.hash),
                c.timestamp,
                msg
            ));
        }
        lines.join("\n")
    }

    fn cmd_diff(&self, rest: &str) -> String {
        let parts: Vec<&str> = rest.split_whitespace().collect();
        if parts.len() != 2 {
            return "ERR bad-request".to_string();
        }
        let (Some(a), Some(b)) = (parse_hash(parts[0]), parse_hash(parts[1])) else {
            return "ERR bad-hash".to_string();
        };
        match self.file.diff(&a, &b) {
            Ok(rows) => {
                if rows.is_empty() {
                    return "OK <no-changes>".to_string();
                }
                let mut lines = Vec::new();
                for (path, old, new) in &rows {
                    lines.push(format!(
                        "OK {path} {} -> {}",
                        old.as_ref()
                            .map(format_value)
                            .unwrap_or_else(|| "-".to_string()),
                        new.as_ref()
                            .map(format_value)
                            .unwrap_or_else(|| "-".to_string())
                    ));
                }
                lines.join("\n")
            }
            Err(HiveError::NoSuchCommit) => "ERR no-such-commit".to_string(),
            Err(_) => "ERR corrupt".to_string(),
        }
    }

    fn cmd_rollback(&mut self, rest: &str) -> String {
        let Some(h) = parse_hash(rest.split_whitespace().next().unwrap_or("")) else {
            return "ERR bad-hash".to_string();
        };
        match self.file.rollback(&h) {
            Ok(()) => format!("OK {}", crate::hex(&h)),
            Err(HiveError::NoSuchCommit) => "ERR no-such-commit".to_string(),
            Err(_) => "ERR corrupt".to_string(),
        }
    }
}

/// Current HEAD tree (convenience for transports/tests).
pub fn head_tree(server: &RegistryServer) -> Result<TreeNode> {
    server.file().head_tree()
}

/// Format a value for `GET`/`DIFF` output.
pub fn format_value(v: &Value) -> String {
    match v {
        Value::Str(s) => s.clone(),
        Value::Int(n) => n.to_string(),
        Value::Bool(b) => {
            if *b {
                "true".to_string()
            } else {
                "false".to_string()
            }
        }
        Value::Bytes(b) => crate::hex(b),
        Value::HandleRef(s) | Value::Caps(s) => s.clone(),
        Value::Encrypted(b) => format!("encrypted:{}", crate::hex(b)),
    }
}

/// Parse `str=... | int=... | bool=... | hex=... | handle=... | caps=...`.
pub fn parse_typed_value(kind: &str, raw: &str) -> Result<Value> {
    match kind {
        "str" => Ok(Value::Str(raw.to_string())),
        "int" => raw
            .trim()
            .parse::<i64>()
            .map(Value::Int)
            .map_err(|_| HiveError::Parse("bad int".into())),
        "bool" => match raw.trim() {
            "true" | "1" => Ok(Value::Bool(true)),
            "false" | "0" => Ok(Value::Bool(false)),
            _ => Err(HiveError::Parse("bad bool".into())),
        },
        "hex" => crate::unhex(raw.trim())
            .map(Value::Bytes)
            .ok_or_else(|| HiveError::Parse("bad hex".into())),
        "handle" => Ok(Value::HandleRef(raw.to_string())),
        "caps" => Ok(Value::Caps(raw.to_string())),
        _ => Err(HiveError::Parse("unknown value kind".into())),
    }
}

fn parse_hash(s: &str) -> Option<[u8; HASH_LEN]> {
    let bytes = crate::unhex(s)?;
    if bytes.len() != HASH_LEN {
        return None;
    }
    let mut out = [0u8; HASH_LEN];
    out.copy_from_slice(&bytes);
    Some(out)
}

fn path_starts_with(path: &str, prefix: &str) -> bool {
    if prefix.is_empty() || prefix == "/" {
        return true;
    }
    let p = prefix.trim_end_matches('/');
    path == p || path.starts_with(&format!("{p}/"))
}
