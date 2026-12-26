//! In-memory hive tree builder (used by compiler, `hived`, `hivectl`).

use alloc::collections::BTreeMap;
use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec::Vec;

use crate::format::{fnv1a, hash32, HASH_LEN};
use crate::value::Value;

/// One tree node: a directory or a leaf with values.
#[derive(Debug, Clone)]
pub struct TreeNode {
    pub name: String,
    pub children: BTreeMap<String, TreeNode>,
    pub values: BTreeMap<String, Value>,
    /// Optional `@caps` blob attached to this node (stored as node data).
    pub caps: Option<String>,
    /// Whether this node is marked encrypted (values underneath are encrypted).
    pub encrypted: bool,
}

impl TreeNode {
    pub fn new(name: &str) -> Self {
        Self {
            name: name.to_string(),
            children: BTreeMap::new(),
            values: BTreeMap::new(),
            caps: None,
            encrypted: false,
        }
    }

    pub fn dir(name: &str) -> Self {
        Self::new(name)
    }

    /// Ensure child directory exists, return mutable ref.
    pub fn ensure_dir(&mut self, name: &str) -> &mut TreeNode {
        self.children
            .entry(name.to_string())
            .or_insert_with(|| TreeNode::dir(name))
    }

    /// Insert value at `path` (e.g. `/services/wlan/ssid`). Creates dirs.
    pub fn set(&mut self, path: &str, value: Value) {
        let parts = split_path(path);
        if parts.is_empty() {
            return;
        }
        let mut cur = self;
        for part in &parts[..parts.len() - 1] {
            cur = cur.ensure_dir(part);
        }
        let leaf = &parts[parts.len() - 1];
        // If leaf already exists as dir, keep dir and add value under it as ""? No:
        // values live on nodes, so leaf node gets the value under its own name
        // in the parent. We store value in parent keyed by leaf name.
        cur.values.insert(leaf.to_string(), value);
    }

    /// Get value at `path`.
    pub fn get(&self, path: &str) -> Option<&Value> {
        let parts = split_path(path);
        if parts.is_empty() {
            return None;
        }
        let mut cur = self;
        for part in &parts[..parts.len() - 1] {
            cur = cur.children.get(part)?;
        }
        cur.values.get(&parts[parts.len() - 1])
    }

    /// List child names at `path` (empty if not a dir).
    pub fn ls(&self, path: &str) -> Vec<String> {
        let parts = split_path(path);
        let mut cur = self;
        for part in &parts {
            match cur.children.get(part) {
                Some(n) => cur = n,
                None => return Vec::new(),
            }
        }
        let mut out: Vec<String> = cur.children.keys().cloned().collect();
        out.extend(cur.values.keys().cloned());
        out.sort();
        out.dedup();
        out
    }

    /// Flatten to `(path, value)` pairs sorted by path.
    pub fn flatten(&self) -> Vec<(String, Value)> {
        let mut out = Vec::new();
        self.flatten_into("", &mut out);
        out.sort_by(|a, b| a.0.cmp(&b.0));
        out
    }

    fn flatten_into(&self, prefix: &str, out: &mut Vec<(String, Value)>) {
        for (k, v) in &self.values {
            let p = if prefix.is_empty() {
                format!("/{k}")
            } else {
                format!("{prefix}/{k}")
            };
            out.push((p, v.clone()));
        }
        for (k, child) in &self.children {
            let p = if prefix.is_empty() {
                format!("/{k}")
            } else {
                format!("{prefix}/{k}")
            };
            child.flatten_into(&p, out);
        }
    }

    /// Merkle root over the whole tree (sorted paths + values).
    pub fn merkle_root(&self) -> [u8; HASH_LEN] {
        let flat = self.flatten();
        let mut h = huesos_blake2::Blake2b512::new();
        h.update(b"hive-merkle-v1");
        for (path, value) in &flat {
            h.update(path.as_bytes());
            h.update(b"\0");
            h.update(value.kind_name().as_bytes());
            h.update(b"\0");
            match value {
                Value::Str(s) | Value::HandleRef(s) | Value::Caps(s) => {
                    h.update(s.as_bytes());
                }
                Value::Int(v) => h.update(&v.to_le_bytes()),
                Value::Bool(b) => h.update(&[*b as u8]),
                Value::Bytes(b) | Value::Encrypted(b) => h.update(b),
            }
            h.update(b"\0");
        }
        let full = h.finalize();
        let mut out = [0u8; HASH_LEN];
        out.copy_from_slice(&full[..HASH_LEN]);
        out
    }
}

/// Split `/a/b\c` into `["a","b","c"]`. Empty -> `[]`.
pub fn split_path(path: &str) -> Vec<String> {
    path.split(['/', '\\'])
        .filter(|s| !s.is_empty())
        .map(|s| s.to_string())
        .collect()
}

/// Join parts into `/a/b/c`.
pub fn join_path(parts: &[String]) -> String {
    if parts.is_empty() {
        return "/".to_string();
    }
    let mut s = String::new();
    for p in parts {
        s.push('/');
        s.push_str(p);
    }
    s
}

/// Key hash for a path component (FNV-1a).
pub fn key_hash(name: &str) -> u64 {
    fnv1a(name.as_bytes())
}

/// Hash a full path (for commit/diff identity).
pub fn path_hash(path: &str) -> [u8; HASH_LEN] {
    hash32(path.as_bytes())
}
