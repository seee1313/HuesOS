//! In-memory registry tree and canonical length-prefixed Merkle root.

use alloc::collections::BTreeMap;
use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec::Vec;

use crate::format::{
    hash32, HASH_LEN, KIND_BOOL, KIND_BYTES, KIND_CAPS, KIND_ENCRYPTED, KIND_HANDLE_REF, KIND_INT,
    KIND_STRING,
};
use crate::value::Value;

/// One directory node in the in-memory registry tree.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TreeNode {
    pub name: String,
    pub encrypted: bool,
    pub caps: Option<String>,
    pub values: BTreeMap<String, Value>,
    pub children: BTreeMap<String, TreeNode>,
}

impl TreeNode {
    pub fn new(name: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            encrypted: false,
            caps: None,
            values: BTreeMap::new(),
            children: BTreeMap::new(),
        }
    }

    /// Return a mutable handle to child directory `name`, creating it if absent.
    pub fn ensure_dir(&mut self, name: &str) -> &mut TreeNode {
        if !self.children.contains_key(name) {
            self.children.insert(name.to_string(), TreeNode::new(name));
        }
        // Unreachable fallback avoids `.unwrap()`.
        self.children
            .entry(name.to_string())
            .or_insert_with(|| TreeNode::new(name))
    }

    /// Insert or overwrite a value at an absolute or relative path.
    pub fn set(&mut self, path: &str, value: Value) {
        let parts = split_path(path);
        let Some((last, dirs)) = parts.split_last() else {
            return;
        };
        let mut cur = self;
        for d in dirs {
            cur = cur.ensure_dir(d);
        }
        cur.values.insert(last.to_string(), value);
    }

    /// Remove a value at `path`, returning the old value if present.
    pub fn remove(&mut self, path: &str) -> Option<Value> {
        let parts = split_path(path);
        let (last, dirs) = parts.split_last()?;
        let mut cur = self;
        for d in dirs {
            cur = cur.children.get_mut(*d)?;
        }
        cur.values.remove(*last)
    }

    /// Look up a value at `path`.
    pub fn get(&self, path: &str) -> Option<&Value> {
        let parts = split_path(path);
        let (last, dirs) = parts.split_last()?;
        let mut cur = self;
        for d in dirs {
            cur = cur.children.get(*d)?;
        }
        cur.values.get(*last)
    }

    /// Look up a directory node at `path`.
    pub fn get_dir(&self, path: &str) -> Option<&TreeNode> {
        let mut cur = self;
        for d in split_path(path) {
            cur = cur.children.get(d)?;
        }
        Some(cur)
    }

    /// Sorted list of immediate child directory and value names.
    pub fn ls(&self, path: &str) -> Option<Vec<String>> {
        let dir = self.get_dir(path)?;
        let mut out: Vec<String> = dir
            .children
            .keys()
            .chain(dir.values.keys())
            .cloned()
            .collect();
        out.sort();
        out.dedup();
        Some(out)
    }

    /// Flatten all values into `(full_path, value)` pairs sorted by path.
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

    /// Canonical, domain-separated, length-prefixed Blake2b-512/256 Merkle
    /// root covering directory structure (including empty directories),
    /// `encrypted`, `caps`, value names, value kinds, and full payloads.
    pub fn merkle_root(&self) -> [u8; HASH_LEN] {
        let mut buf = Vec::new();
        buf.extend_from_slice(b"hive-merkle-v1");
        self.hash_into("", &mut buf);
        hash32(&buf)
    }

    fn hash_into(&self, path: &str, buf: &mut Vec<u8>) {
        buf.push(b'D');
        push_bytes(buf, path.as_bytes());
        buf.push(u8::from(self.encrypted));
        match &self.caps {
            Some(c) => {
                buf.push(1);
                push_bytes(buf, c.as_bytes());
            }
            None => buf.push(0),
        }
        buf.extend_from_slice(&(self.values.len() as u32).to_le_bytes());
        for (k, v) in &self.values {
            buf.push(b'V');
            push_bytes(buf, k.as_bytes());
            match v {
                Value::Str(s) => {
                    buf.push(KIND_STRING);
                    push_bytes(buf, s.as_bytes());
                }
                Value::Int(n) => {
                    buf.push(KIND_INT);
                    buf.extend_from_slice(&n.to_le_bytes());
                }
                Value::Bool(b) => {
                    buf.push(KIND_BOOL);
                    buf.push(u8::from(*b));
                }
                Value::Bytes(raw) => {
                    buf.push(KIND_BYTES);
                    push_bytes(buf, raw);
                }
                Value::HandleRef(s) => {
                    buf.push(KIND_HANDLE_REF);
                    push_bytes(buf, s.as_bytes());
                }
                Value::Caps(s) => {
                    buf.push(KIND_CAPS);
                    push_bytes(buf, s.as_bytes());
                }
                Value::Encrypted(raw) => {
                    buf.push(KIND_ENCRYPTED);
                    push_bytes(buf, raw);
                }
            }
        }
        buf.extend_from_slice(&(self.children.len() as u32).to_le_bytes());
        for (k, child) in &self.children {
            let child_path = if path.is_empty() {
                format!("/{k}")
            } else {
                format!("{path}/{k}")
            };
            child.hash_into(&child_path, buf);
        }
    }
}

fn push_bytes(buf: &mut Vec<u8>, bytes: &[u8]) {
    buf.extend_from_slice(&(bytes.len() as u32).to_le_bytes());
    buf.extend_from_slice(bytes);
}

/// Split a path on `/` and `\`, skipping empty segments.
pub fn split_path(path: &str) -> Vec<&str> {
    path.split(['/', '\\'])
        .filter(|s| !s.is_empty())
        .collect()
}
