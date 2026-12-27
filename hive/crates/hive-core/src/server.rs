//! Hardened line-based IPC server for `hived`.
//!
//! Framing invariants:
//! - Maximum request line size: [`MAX_LINE_BYTES`] (16 KiB).
//! - Raw `\r`, `\n`, or `\0` inside a request line is rejected (`ERR bad-request`).
//! - Strings on the wire escape `\`, `\n`, and `\r` as `\\`, `\n`, and `\r`.
//! - Multi-line responses (`LOG`, `DIFF`) always terminate with a literal `END` line.
//! - `WATCH` matches whole path boundaries (`/services/wlan` matches `/services/wlan`
//!   and `/services/wlan/channel`, never `/services/wlan2`).

use alloc::collections::BTreeMap;
use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec::Vec;

use crate::commit::HiveFile;
use crate::format::HASH_LEN;
use crate::value::Value;
use crate::{hex, unhex};

/// Maximum accepted line length (excluding trailing newline).
pub const MAX_LINE_BYTES: usize = 16 * 1024;

/// Escape `\`, `\n`, and `\r` so values always fit on one wire line.
pub fn escape_wire(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            c => out.push(c),
        }
    }
    out
}

/// Reverse [`escape_wire`]; rejects lone trailing backslashes and unknown escapes.
pub fn unescape_wire(s: &str) -> Option<String> {
    let mut out = String::with_capacity(s.len());
    let mut chars = s.chars();
    while let Some(ch) = chars.next() {
        if ch == '\\' {
            match chars.next()? {
                '\\' => out.push('\\'),
                'n' => out.push('\n'),
                'r' => out.push('\r'),
                _ => return None,
            }
        } else if ch == '\n' || ch == '\r' || ch == '\0' {
            return None;
        } else {
            out.push(ch);
        }
    }
    Some(out)
}

/// In-memory server state with per-connection watch subscriptions.
pub struct RegistryServer {
    pub hive: HiveFile,
    /// `conn_id -> watched path prefixes`.
    watches: BTreeMap<u64, Vec<String>>,
    /// Queued notifications `(target_conn_id, line)` produced by mutations.
    pub notifications: Vec<(u64, String)>,
}

impl RegistryServer {
    pub fn new(hive: HiveFile) -> Self {
        Self {
            hive,
            watches: BTreeMap::new(),
            notifications: Vec::new(),
        }
    }

    pub fn new_empty() -> Self {
        Self::new(HiveFile::new())
    }

    /// Remove all watches for a disconnected client.
    pub fn drop_connection(&mut self, conn_id: u64) {
        self.watches.remove(&conn_id);
    }

    /// Drain pending notifications for any connection.
    pub fn drain_notifications(&mut self) -> Vec<(u64, String)> {
        core::mem::take(&mut self.notifications)
    }

    /// Discard pending notifications (used when rolling back a failed persist).
    pub fn clear_notifications(&mut self) {
        self.notifications.clear();
    }

    /// Handle one request line from `conn_id`. Returns the reply (without
    /// trailing `\n`; multi-line replies `LOG`/`DIFF` end with `\nEND`).
    pub fn handle_line(&mut self, conn_id: u64, raw: &str, now_ts: u64) -> String {
        if raw.len() > MAX_LINE_BYTES {
            return "ERR line-too-long".to_string();
        }
        let trimmed = raw.strip_suffix('\n').unwrap_or(raw);
        let trimmed = trimmed.strip_suffix('\r').unwrap_or(trimmed);
        if trimmed.contains(['\r', '\n', '\0']) {
            return "ERR bad-request".to_string();
        }
        let line = trimmed.trim();
        if line.is_empty() {
            return "ERR empty".to_string();
        }
        let mut parts = line.splitn(3, ' ');
        let cmd = parts.next().unwrap_or("");
        match cmd {
            "PING" => "PONG hive/1".to_string(),
            "HEAD" => match self.hive.head_commit() {
                Some(c) => format!("OK {}", hex(&c.hash)),
                None => "ERR no-commits".to_string(),
            },
            "GET" => {
                let Some(path) = parts.next() else {
                    return "ERR usage: GET <path>".to_string();
                };
                let Ok(tree) = self.hive.head_tree() else {
                    return "ERR not-found".to_string();
                };
                match tree.get(path) {
                    Some(v) => format!("OK {}", format_value(v)),
                    None => "ERR not-found".to_string(),
                }
            }
            "LS" => {
                let path = parts.next().unwrap_or("/");
                let Ok(tree) = self.hive.head_tree() else {
                    return "ERR not-found".to_string();
                };
                match tree.ls(path) {
                    Some(names) => {
                        let escaped: Vec<String> = names.iter().map(|n| escape_wire(n)).collect();
                        format!("OK {}", escaped.join(" "))
                    }
                    None => "ERR not-found".to_string(),
                }
            }
            "SET" => {
                let Some(path) = parts.next() else {
                    return "ERR usage: SET <path> <type>=<value>".to_string();
                };
                let Some(rest) = parts.next() else {
                    return "ERR usage: SET <path> <type>=<value>".to_string();
                };
                if path.contains(['\r', '\n', '\0']) {
                    return "ERR bad-path".to_string();
                }
                let Some(val) = parse_typed_value(rest) else {
                    return "ERR bad-value".to_string();
                };
                let mut tree = self
                    .hive
                    .head_tree()
                    .unwrap_or_else(|_| crate::tree::TreeNode::new(""));
                tree.set(path, val.clone());
                let hash = self.hive.commit(tree, now_ts, format!("set {path}"));
                let note = format!("CHANGED {path} {}", format_value(&val));
                self.notify_watchers(conn_id, path, &note);
                format!("OK {}", hex(&hash))
            }
            "WATCH" => {
                let Some(prefix) = parts.next() else {
                    return "ERR usage: WATCH <prefix>".to_string();
                };
                let entry = self.watches.entry(conn_id).or_default();
                if !entry.iter().any(|p| p == prefix) {
                    entry.push(prefix.to_string());
                }
                "OK watching".to_string()
            }
            "UNWATCH" => {
                let Some(prefix) = parts.next() else {
                    return "ERR usage: UNWATCH <prefix>".to_string();
                };
                if let Some(entry) = self.watches.get_mut(&conn_id) {
                    entry.retain(|p| p != prefix);
                }
                "OK".to_string()
            }
            "LOG" => {
                let mut out = String::new();
                let head_idx = self.hive.head;
                for (i, c) in self.hive.commits.iter().enumerate().rev() {
                    if !out.is_empty() {
                        out.push('\n');
                    }
                    let mark = if i == head_idx { "*" } else { "-" };
                    let parent = hex(&c.parent_hash[..8]);
                    out.push_str(&format!(
                        "OK {mark} {} {} {parent} {}",
                        hex(&c.hash),
                        c.timestamp,
                        escape_wire(&c.message)
                    ));
                }
                if !out.is_empty() {
                    out.push('\n');
                }
                out.push_str("END");
                out
            }
            "DIFF" => {
                let Some(a_hex) = parts.next() else {
                    return "ERR usage: DIFF <hashA> <hashB>".to_string();
                };
                let Some(b_hex) = parts.next() else {
                    return "ERR usage: DIFF <hashA> <hashB>".to_string();
                };
                let (Some(a), Some(b)) = (parse_hash32(a_hex), parse_hash32(b_hex)) else {
                    return "ERR bad-hash".to_string();
                };
                match self.hive.diff(&a, &b) {
                    Ok(rows) => {
                        let mut out = String::new();
                        for (path, old, new) in rows {
                            if !out.is_empty() {
                                out.push('\n');
                            }
                            let o = old
                                .as_ref()
                                .map(format_value)
                                .unwrap_or_else(|| "none".to_string());
                            let n = new
                                .as_ref()
                                .map(format_value)
                                .unwrap_or_else(|| "none".to_string());
                            out.push_str(&format!("OK {} {o} -> {n}", escape_wire(&path)));
                        }
                        if !out.is_empty() {
                            out.push('\n');
                        }
                        out.push_str("END");
                        out
                    }
                    Err(_) => "ERR no-such-commit".to_string(),
                }
            }
            "ROLLBACK" => {
                let Some(target) = parts.next() else {
                    return "ERR usage: ROLLBACK <hash>".to_string();
                };
                let Some(hash) = parse_hash32(target) else {
                    return "ERR bad-hash".to_string();
                };
                match self.hive.rollback(&hash) {
                    Ok(()) => {
                        self.notify_watchers(conn_id, "/", &format!("CHANGED / rollback={target}"));
                        format!("OK {}", hex(&hash))
                    }
                    Err(_) => "ERR no-such-commit".to_string(),
                }
            }
            _ => "ERR unknown-command".to_string(),
        }
    }

    fn notify_watchers(&mut self, origin: u64, path: &str, line: &str) {
        for (&cid, prefixes) in &self.watches {
            if cid == origin {
                continue;
            }
            if prefixes.iter().any(|p| path_matches_prefix(path, p)) {
                self.notifications.push((cid, line.to_string()));
            }
        }
    }
}

fn path_matches_prefix(path: &str, prefix: &str) -> bool {
    if prefix == "/" {
        return true;
    }
    let prefix = prefix.trim_end_matches('/');
    path == prefix
        || path
            .strip_prefix(prefix)
            .is_some_and(|rest| rest.starts_with('/'))
}

fn parse_hash32(s: &str) -> Option<[u8; HASH_LEN]> {
    let raw = unhex(s)?;
    if raw.len() != HASH_LEN {
        return None;
    }
    let mut out = [0u8; HASH_LEN];
    out.copy_from_slice(&raw);
    Some(out)
}

/// Format a value for the single-line wire protocol (`type=escaped_value`).
pub fn format_value(v: &Value) -> String {
    match v {
        Value::Str(s) => format!("str={}", escape_wire(s)),
        Value::Int(n) => format!("int={n}"),
        Value::Bool(b) => format!("bool={b}"),
        Value::Bytes(raw) => format!("bytes={}", hex(raw)),
        Value::HandleRef(s) => format!("handle={}", escape_wire(s)),
        Value::Caps(s) => format!("caps={}", escape_wire(s)),
        Value::Encrypted(raw) => format!("enc={}", hex(raw)),
    }
}

/// Parse `type=escaped_value` from a `SET` command.
pub fn parse_typed_value(spec: &str) -> Option<Value> {
    let (ty, val) = spec.split_once('=')?;
    match ty {
        "str" => Some(Value::Str(unescape_wire(val)?)),
        "int" => Some(Value::Int(val.parse::<i64>().ok()?)),
        "bool" => match val {
            "true" | "1" => Some(Value::Bool(true)),
            "false" | "0" => Some(Value::Bool(false)),
            _ => None,
        },
        "bytes" => Some(Value::Bytes(unhex(val)?)),
        "handle" => Some(Value::HandleRef(unescape_wire(val)?)),
        "caps" => Some(Value::Caps(unescape_wire(val)?)),
        "enc" => Some(Value::Encrypted(unhex(val)?)),
        _ => None,
    }
}
