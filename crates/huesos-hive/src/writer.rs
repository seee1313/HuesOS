//! `.hcr` writer: `TreeNode` + commit graph -> bytes.
//!
//! Snapshot layout (all offsets snapshot-relative):
//! ```text
//! [node table: node_count * 64B][value table: value_count * 32B][data pool]
//! ```
//! Nodes are stored in breadth-first (level) order, root first (index 0).
//! Level order guarantees the children of every node form one contiguous
//! run starting at `first_child` — the zero-heap reader relies on this.
//! Values are stored grouped by owning node in node order; a node's value
//! run is `[first_value, next node's first_value)` (or `value_count`).

use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

use crate::commit::HiveFile;
use crate::error::{HiveError, Result};
use crate::format::*;
use crate::tree::TreeNode;
use crate::value::Value;

/// Serialize a tree as a single-commit `.hcr` file (genesis commit).
pub fn write_hcr(tree: &TreeNode, timestamp: u64) -> Vec<u8> {
    let mut file = HiveFile::new();
    file.commit(tree.clone(), timestamp, "genesis");
    file.to_bytes()
}

/// Serialize with an explicit commit message (used by `hived` on Set).
pub fn write_hcr_with_commit(tree: &TreeNode, timestamp: u64, message: &str) -> Vec<u8> {
    let mut file = HiveFile::new();
    file.commit(tree.clone(), timestamp, message);
    file.to_bytes()
}

struct FlatNode {
    name: String,
    parent: u32,
    values: Vec<(String, Value)>,
    caps: Option<String>,
    encrypted: bool,
}

/// Encode one snapshot (node table + value table + data pool).
/// Returns `(snapshot_bytes, node_count, value_count)`.
pub(crate) fn encode_snapshot(tree: &TreeNode) -> (Vec<u8>, u32, u32) {
    // Breadth-first flatten: queue of (node, parent index); children are
    // appended level by level so they stay contiguous.
    let mut flat: Vec<FlatNode> = Vec::new();
    let mut queue: Vec<(&TreeNode, u32)> = Vec::new();
    queue.push((tree, NONE_U32));
    let mut head = 0usize;
    while head < queue.len() {
        let (node, parent) = queue[head];
        head += 1;
        let idx = flat.len() as u32;
        let mut values: Vec<(String, Value)> = node
            .values
            .iter()
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect();
        values.sort_by(|a, b| a.0.cmp(&b.0));
        flat.push(FlatNode {
            name: node.name.clone(),
            parent,
            values,
            caps: node.caps.clone(),
            encrypted: node.encrypted,
        });
        // BTreeMap iteration is sorted by name: deterministic layout.
        for child in node.children.values() {
            queue.push((child, idx));
        }
    }

    let node_count = flat.len() as u32;
    let mut value_count: u32 = 0;
    for n in &flat {
        value_count += n.values.len() as u32;
    }

    let nodes_end = (node_count as usize) * NODE_SIZE;
    let values_end = nodes_end + (value_count as usize) * VALUE_SIZE;
    let pool_base = values_end as u32;
    let mut pool: Vec<u8> = Vec::new();

    // Value-table start index per node (NONE when the node has no values).
    let mut first_value_of: Vec<u32> = vec![NONE_U32; flat.len()];
    let mut v_idx: u32 = 0;
    for (ni, n) in flat.iter().enumerate() {
        if !n.values.is_empty() {
            first_value_of[ni] = v_idx;
        }
        v_idx += n.values.len() as u32;
    }
    // Children run start per node: first flat index whose parent == ni.
    // Level order makes the run contiguous; verify by construction order.
    let mut first_child_of: Vec<u32> = vec![NONE_U32; flat.len()];
    for (ci, c) in flat.iter().enumerate() {
        if c.parent == NONE_U32 {
            continue;
        }
        let p = c.parent as usize;
        if first_child_of[p] == NONE_U32 {
            first_child_of[p] = ci as u32;
        }
    }
    let mut child_count_of: Vec<u32> = vec![0; flat.len()];
    for c in &flat {
        if c.parent != NONE_U32 {
            child_count_of[c.parent as usize] += 1;
        }
    }

    let mut node_entries: Vec<NodeEntry> = Vec::new();
    let mut value_entries: Vec<ValueEntry> = Vec::new();
    for (ni, n) in flat.iter().enumerate() {
        let name_off = pool_base + pool.len() as u32;
        pool.extend_from_slice(n.name.as_bytes());
        let (data_off, data_len) = if let Some(caps) = &n.caps {
            let off = pool_base + pool.len() as u32;
            let len = caps.len() as u32;
            pool.extend_from_slice(caps.as_bytes());
            (off, len)
        } else {
            (0, 0)
        };
        let mut flags: u16 = 0;
        if ni != 0 {
            flags |= NODE_IS_DIR;
        }
        if n.encrypted {
            flags |= NODE_ENCRYPTED;
        }
        if n.caps.is_some() {
            flags |= NODE_HAS_CAPS;
        }
        node_entries.push(NodeEntry {
            key_hash: fnv1a(n.name.as_bytes()),
            name_offset: name_off,
            name_len: n.name.len() as u16,
            flags,
            first_value: first_value_of[ni],
            first_child: first_child_of[ni],
            child_count: child_count_of[ni],
            parent: n.parent,
            data_offset: data_off,
            data_len,
        });
        for (vname, value) in &n.values {
            let vname_off = pool_base + pool.len() as u32;
            pool.extend_from_slice(vname.as_bytes());
            let (kind, voff, vlen, int_value, vflags) = match value {
                Value::Str(s) => {
                    let off = pool_base + pool.len() as u32;
                    pool.extend_from_slice(s.as_bytes());
                    (KIND_STRING, off, s.len() as u32, 0i64, 0u8)
                }
                Value::Int(v) => (KIND_INT, 0, 0, *v, 0),
                Value::Bool(b) => (KIND_BOOL, 0, 0, if *b { 1 } else { 0 }, 0),
                Value::Bytes(b) => {
                    let off = pool_base + pool.len() as u32;
                    pool.extend_from_slice(b);
                    (KIND_BYTES, off, b.len() as u32, 0, 0)
                }
                Value::HandleRef(s) => {
                    let off = pool_base + pool.len() as u32;
                    pool.extend_from_slice(s.as_bytes());
                    (KIND_HANDLE_REF, off, s.len() as u32, 0, 0)
                }
                Value::Caps(s) => {
                    let off = pool_base + pool.len() as u32;
                    pool.extend_from_slice(s.as_bytes());
                    (KIND_CAPS, off, s.len() as u32, 0, 0)
                }
                Value::Encrypted(b) => {
                    let off = pool_base + pool.len() as u32;
                    pool.extend_from_slice(b);
                    (KIND_ENCRYPTED, off, b.len() as u32, 0, VALUE_ENCRYPTED)
                }
            };
            value_entries.push(ValueEntry {
                name_offset: vname_off,
                name_len: vname.len() as u16,
                kind,
                flags: vflags,
                data_offset: voff,
                data_len: vlen,
                int_value,
                key_hash: fnv1a(vname.as_bytes()),
            });
        }
    }

    let mut snapshot = Vec::with_capacity(values_end + pool.len());
    let mut buf = [0u8; NODE_SIZE];
    for e in &node_entries {
        e.encode(&mut buf);
        snapshot.extend_from_slice(&buf);
    }
    let mut vbuf = [0u8; VALUE_SIZE];
    for e in &value_entries {
        e.encode(&mut vbuf);
        snapshot.extend_from_slice(&vbuf);
    }
    snapshot.extend_from_slice(&pool);
    (snapshot, node_count, value_count)
}

/// Value-table range `[start, end)` owned by node `idx`.
/// Values are grouped in node order, so the run ends at the next node (with
/// a smaller index) that has `first_value != NONE`, or at `value_count`.
pub(crate) fn value_range(nodes: &[NodeEntry], idx: usize, value_count: u32) -> (u32, u32) {
    let start = nodes[idx].first_value;
    if start == NONE_U32 {
        return (NONE_U32, NONE_U32);
    }
    let mut end = value_count;
    for n in &nodes[idx + 1..] {
        if n.first_value != NONE_U32 {
            end = n.first_value;
            break;
        }
    }
    if end < start {
        return (NONE_U32, NONE_U32);
    }
    (start, end)
}

/// Decode one snapshot back into a tree (used by `hived` / `hivectl`).
/// Bounds-checked throughout: malformed snapshots return `Err`, never panic.
pub(crate) fn decode_snapshot(
    snapshot: &[u8],
    node_count: u32,
    value_count: u32,
) -> Result<TreeNode> {
    let nodes_end = (node_count as usize)
        .checked_mul(NODE_SIZE)
        .ok_or(HiveError::OutOfBounds)?;
    let values_end = nodes_end
        .checked_add(
            (value_count as usize)
                .checked_mul(VALUE_SIZE)
                .ok_or(HiveError::OutOfBounds)?,
        )
        .ok_or(HiveError::OutOfBounds)?;
    if snapshot.len() < values_end {
        return Err(HiveError::OutOfBounds);
    }
    let mut nodes: Vec<NodeEntry> = Vec::with_capacity(node_count as usize);
    for i in 0..node_count as usize {
        let off = i * NODE_SIZE;
        nodes.push(NodeEntry::decode(&snapshot[off..off + NODE_SIZE])?);
    }
    let mut values: Vec<ValueEntry> = Vec::with_capacity(value_count as usize);
    for i in 0..value_count as usize {
        let off = nodes_end + i * VALUE_SIZE;
        values.push(ValueEntry::decode(&snapshot[off..off + VALUE_SIZE])?);
    }
    if nodes.is_empty() {
        return Ok(TreeNode::new(""));
    }
    build_node(0, &nodes, &values, snapshot, value_count, 0)
}

fn build_node(
    idx: usize,
    nodes: &[NodeEntry],
    values: &[ValueEntry],
    snapshot: &[u8],
    value_count: u32,
    depth: usize,
) -> Result<TreeNode> {
    // Level-order files have strictly increasing child indices; depth is
    // therefore bounded by node_count and cycles are impossible. Guard
    // anyway so crafted snapshots fail closed instead of recursing forever.
    if depth > nodes.len() || idx >= nodes.len() {
        return Err(HiveError::CorruptGraph);
    }
    let entry = &nodes[idx];
    let name = read_pool_str(snapshot, entry.name_offset, entry.name_len as usize)?;
    let mut node = TreeNode::new(&name);
    if entry.data_len > 0 {
        node.caps = Some(read_pool_str(
            snapshot,
            entry.data_offset,
            entry.data_len as usize,
        )?);
    }
    node.encrypted = (entry.flags & NODE_ENCRYPTED) != 0;

    let (vstart, vend) = value_range(nodes, idx, value_count);
    if vstart != NONE_U32 {
        for vi in vstart..vend {
            let ve = &values[vi as usize];
            let vname = read_pool_str(snapshot, ve.name_offset, ve.name_len as usize)?;
            let value = match ve.kind {
                KIND_STRING => Value::Str(read_pool_str(
                    snapshot,
                    ve.data_offset,
                    ve.data_len as usize,
                )?),
                KIND_INT => Value::Int(ve.int_value),
                KIND_BOOL => Value::Bool(ve.int_value != 0),
                KIND_BYTES => Value::Bytes(read_pool_bytes(
                    snapshot,
                    ve.data_offset,
                    ve.data_len as usize,
                )?),
                KIND_HANDLE_REF => Value::HandleRef(read_pool_str(
                    snapshot,
                    ve.data_offset,
                    ve.data_len as usize,
                )?),
                KIND_CAPS => Value::Caps(read_pool_str(
                    snapshot,
                    ve.data_offset,
                    ve.data_len as usize,
                )?),
                KIND_ENCRYPTED => Value::Encrypted(read_pool_bytes(
                    snapshot,
                    ve.data_offset,
                    ve.data_len as usize,
                )?),
                _ => return Err(HiveError::TypeMismatch),
            };
            node.values.insert(vname, value);
        }
    }

    if entry.first_child != NONE_U32 {
        for i in 0..entry.child_count {
            let child_idx = entry
                .first_child
                .checked_add(i)
                .ok_or(HiveError::CorruptGraph)? as usize;
            if child_idx <= idx || child_idx >= nodes.len() {
                return Err(HiveError::CorruptGraph);
            }
            let child = build_node(child_idx, nodes, values, snapshot, value_count, depth + 1)?;
            node.children.insert(child.name.clone(), child);
        }
    }
    Ok(node)
}

fn read_pool_str(snapshot: &[u8], off: u32, len: usize) -> Result<String> {
    let bytes = read_pool_bytes(snapshot, off, len)?;
    String::from_utf8(bytes).map_err(|_| HiveError::TypeMismatch)
}

fn read_pool_bytes(snapshot: &[u8], off: u32, len: usize) -> Result<Vec<u8>> {
    let start = off as usize;
    let end = start.checked_add(len).ok_or(HiveError::OutOfBounds)?;
    if end > snapshot.len() {
        return Err(HiveError::OutOfBounds);
    }
    Ok(snapshot[start..end].to_vec())
}
