//! Zero-heap reader: direct offset lookup over mapped `.hcr` bytes.
//!
//! Used by ring-3 drivers, `advapi32`-style shims and boot code: no
//! allocation in `lookup`/`get_str`/`get_int`/`get_bytes` — just offset
//! arithmetic over the snapshot. Children of a node are one contiguous
//! run from `first_child`; a node's values are the run
//! `[first_value, next valued node's first_value)`.
//! The alloc-based [`crate::commit::HiveFile`] path is for `hived` /
//! compiler / `hivectl` where heap is allowed.

use alloc::string::{String, ToString};
use alloc::vec::Vec;

use crate::error::{HiveError, Result};
use crate::format::*;
use crate::value::Value;

/// A mapped `.hcr` image (file bytes or `VMO` contents).
pub struct HiveImage<'a> {
    data: &'a [u8],
    header: Header,
    head_snapshot_off: usize,
    head_snapshot_len: usize,
    node_count: u32,
    value_count: u32,
}

/// Next path component of `rest`: skips `/`/`\` separators.
/// Returns `(component, remainder)` or `("", "")` when exhausted.
fn next_component(rest: &str) -> (&str, &str) {
    let trimmed = rest.trim_start_matches(['/', '\\']);
    if trimmed.is_empty() {
        return ("", "");
    }
    match trimmed.find(['/', '\\']) {
        Some(i) => (&trimmed[..i], &trimmed[i..]),
        None => (trimmed, ""),
    }
}

/// Whether `path` has a component after `rest`.
fn has_more(rest: &str) -> bool {
    !next_component(rest).0.is_empty()
}

impl<'a> HiveImage<'a> {
    pub fn new(data: &'a [u8]) -> Result<Self> {
        let header = Header::decode(data)?;
        if header.commit_count == 0 {
            return Err(HiveError::NotFound);
        }
        let head_off = HEADER_LEN + (header.head_commit as usize) * COMMIT_SIZE;
        if data.len() < head_off + COMMIT_SIZE {
            return Err(HiveError::OutOfBounds);
        }
        let entry = CommitEntry::decode(&data[head_off..head_off + COMMIT_SIZE])?;
        let s_off = entry.snapshot_offset as usize;
        let s_len = entry.snapshot_len as usize;
        if s_off.checked_add(s_len).ok_or(HiveError::OutOfBounds)? > data.len() {
            return Err(HiveError::OutOfBounds);
        }
        Ok(Self {
            data,
            header,
            head_snapshot_off: s_off,
            head_snapshot_len: s_len,
            node_count: entry.node_count,
            value_count: entry.value_count,
        })
    }

    pub fn header(&self) -> &Header {
        &self.header
    }

    pub fn generation(&self) -> u64 {
        self.header.generation
    }

    fn snapshot(&self) -> &'a [u8] {
        &self.data[self.head_snapshot_off..self.head_snapshot_off + self.head_snapshot_len]
    }

    fn node(&self, idx: u32) -> Result<NodeEntry> {
        if idx >= self.node_count {
            return Err(HiveError::OutOfBounds);
        }
        let snap = self.snapshot();
        let off = (idx as usize) * NODE_SIZE;
        if off + NODE_SIZE > snap.len() {
            return Err(HiveError::OutOfBounds);
        }
        NodeEntry::decode(&snap[off..off + NODE_SIZE])
    }

    fn value(&self, idx: u32) -> Result<ValueEntry> {
        if idx >= self.value_count {
            return Err(HiveError::OutOfBounds);
        }
        let snap = self.snapshot();
        let nodes_end = (self.node_count as usize) * NODE_SIZE;
        let off = nodes_end + (idx as usize) * VALUE_SIZE;
        if off + VALUE_SIZE > snap.len() {
            return Err(HiveError::OutOfBounds);
        }
        ValueEntry::decode(&snap[off..off + VALUE_SIZE])
    }

    fn pool_str(&self, off: u32, len: u16) -> Result<&'a str> {
        let snap = self.snapshot();
        let start = off as usize;
        let end = start
            .checked_add(len as usize)
            .ok_or(HiveError::OutOfBounds)?;
        if end > snap.len() {
            return Err(HiveError::OutOfBounds);
        }
        core::str::from_utf8(&snap[start..end]).map_err(|_| HiveError::TypeMismatch)
    }

    fn pool_bytes(&self, off: u32, len: u32) -> Result<&'a [u8]> {
        let snap = self.snapshot();
        let start = off as usize;
        let end = start
            .checked_add(len as usize)
            .ok_or(HiveError::OutOfBounds)?;
        if end > snap.len() {
            return Err(HiveError::OutOfBounds);
        }
        Ok(&snap[start..end])
    }

    /// Value run `[start, end)` owned by node `idx` (empty when none).
    fn value_range(&self, idx: u32) -> Result<(u32, u32)> {
        let node = self.node(idx)?;
        if node.first_value == NONE_U32 {
            return Ok((NONE_U32, NONE_U32));
        }
        let mut end = self.value_count;
        for ni in (idx + 1)..self.node_count {
            let n = self.node(ni)?;
            if n.first_value != NONE_U32 {
                end = n.first_value;
                break;
            }
        }
        if end < node.first_value {
            return Err(HiveError::CorruptGraph);
        }
        Ok((node.first_value, end))
    }

    /// Find child directory `name` of node `parent` (zero-heap scan).
    fn child_dir(&self, parent: u32, name: &str) -> Result<u32> {
        let node = self.node(parent)?;
        if node.first_child == NONE_U32 {
            return Err(HiveError::NotFound);
        }
        let want = fnv1a(name.as_bytes());
        for i in 0..node.child_count {
            let child_idx = node.first_child + i;
            let child = self.node(child_idx)?;
            if child.key_hash == want && self.pool_str(child.name_offset, child.name_len)? == name {
                return Ok(child_idx);
            }
        }
        Err(HiveError::NotFound)
    }

    /// Resolve a directory `path` to its node index (0 = root for "").
    pub fn resolve_dir(&self, path: &str) -> Result<u32> {
        let mut cur: u32 = 0;
        let mut rest = path;
        loop {
            let (comp, next) = next_component(rest);
            if comp.is_empty() {
                return Ok(cur);
            }
            cur = self.child_dir(cur, comp)?;
            rest = next;
        }
    }

    /// Zero-heap lookup: resolve `path` (e.g. `/services/wlan/ssid`) to a
    /// value entry. All components but the last are directories; the last
    /// is a value name on the parent node. Returns `(entry, owner_node)`.
    pub fn lookup(&self, path: &str) -> Result<(ValueEntry, u32)> {
        let (first, _) = next_component(path);
        if first.is_empty() {
            return Err(HiveError::NotFound);
        }
        let mut cur: u32 = 0;
        let mut rest = path;
        loop {
            let (comp, next) = next_component(rest);
            if comp.is_empty() {
                return Err(HiveError::NotFound);
            }
            if !has_more(next) {
                // Last component: value on `cur`.
                let (start, end) = self.value_range(cur)?;
                if start == NONE_U32 {
                    return Err(HiveError::NotFound);
                }
                let want = fnv1a(comp.as_bytes());
                for vi in start..end {
                    let ve = self.value(vi)?;
                    if ve.key_hash == want && self.pool_str(ve.name_offset, ve.name_len)? == comp {
                        return Ok((ve, cur));
                    }
                }
                return Err(HiveError::NotFound);
            }
            cur = self.child_dir(cur, comp)?;
            rest = next;
        }
    }

    /// Get a value (allocates the owned [`Value`]; use the borrowed
    /// `get_str`/`get_int`/`get_bytes` on hot paths).
    pub fn get(&self, path: &str) -> Result<Value> {
        let (ve, _) = self.lookup(path)?;
        match ve.kind {
            KIND_STRING => Ok(Value::Str(
                self.pool_str(ve.data_offset, ve.data_len as u16)?
                    .to_string(),
            )),
            KIND_INT => Ok(Value::Int(ve.int_value)),
            KIND_BOOL => Ok(Value::Bool(ve.int_value != 0)),
            KIND_BYTES => Ok(Value::Bytes(
                self.pool_bytes(ve.data_offset, ve.data_len)?.to_vec(),
            )),
            KIND_HANDLE_REF => Ok(Value::HandleRef(
                self.pool_str(ve.data_offset, ve.data_len as u16)?
                    .to_string(),
            )),
            KIND_CAPS => Ok(Value::Caps(
                self.pool_str(ve.data_offset, ve.data_len as u16)?
                    .to_string(),
            )),
            KIND_ENCRYPTED => Ok(Value::Encrypted(
                self.pool_bytes(ve.data_offset, ve.data_len)?.to_vec(),
            )),
            _ => Err(HiveError::TypeMismatch),
        }
    }

    /// Zero-heap borrowed get for string(-like) values.
    pub fn get_str(&self, path: &str) -> Result<&'a str> {
        let (ve, _) = self.lookup(path)?;
        if ve.kind != KIND_STRING && ve.kind != KIND_HANDLE_REF && ve.kind != KIND_CAPS {
            return Err(HiveError::TypeMismatch);
        }
        self.pool_str(ve.data_offset, ve.data_len as u16)
    }

    /// Zero-heap borrowed get for int/bool values.
    pub fn get_int(&self, path: &str) -> Result<i64> {
        let (ve, _) = self.lookup(path)?;
        if ve.kind != KIND_INT && ve.kind != KIND_BOOL {
            return Err(HiveError::TypeMismatch);
        }
        Ok(ve.int_value)
    }

    /// Zero-heap borrowed get for bytes/encrypted values.
    pub fn get_bytes(&self, path: &str) -> Result<&'a [u8]> {
        let (ve, _) = self.lookup(path)?;
        if ve.kind != KIND_BYTES && ve.kind != KIND_ENCRYPTED {
            return Err(HiveError::TypeMismatch);
        }
        self.pool_bytes(ve.data_offset, ve.data_len)
    }

    /// Whether a directory exists at `path`.
    pub fn is_dir(&self, path: &str) -> bool {
        self.resolve_dir(path).is_ok()
    }

    /// List child names (dirs + values) at directory `path`.
    pub fn ls(&self, path: &str) -> Result<Vec<String>> {
        let cur = self.resolve_dir(path)?;
        let node = self.node(cur)?;
        let mut out: Vec<String> = Vec::new();
        if node.first_child != NONE_U32 {
            for i in 0..node.child_count {
                let child = self.node(node.first_child + i)?;
                out.push(
                    self.pool_str(child.name_offset, child.name_len)?
                        .to_string(),
                );
            }
        }
        let (start, end) = self.value_range(cur)?;
        if start != NONE_U32 {
            for vi in start..end {
                let ve = self.value(vi)?;
                out.push(self.pool_str(ve.name_offset, ve.name_len)?.to_string());
            }
        }
        out.sort();
        out.dedup();
        Ok(out)
    }
}
