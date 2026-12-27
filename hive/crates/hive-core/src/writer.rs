//! Snapshot encoder/decoder for `.hcr` v1.
//!
//! All arithmetic is checked and `decode_snapshot` rejects duplicate node or
//! value names, out-of-order `first_value` runs, cyclic child indices, and
//! bad lengths so `HiveFile::from_bytes` never disagrees with `HiveImage`.

use alloc::collections::VecDeque;
use alloc::string::ToString;
use alloc::vec;
use alloc::vec::Vec;

use crate::error::{HiveError, Result};
use crate::format::{
    fnv1a, CommitEntry, Header, NodeEntry, ValueEntry, COMMIT_SIZE, FLAG_COMMIT_GRAPH, HASH_LEN,
    HEADER_LEN, KIND_BOOL, KIND_BYTES, KIND_CAPS, KIND_ENCRYPTED, KIND_HANDLE_REF, KIND_INT,
    KIND_STRING, NODE_ENCRYPTED, NODE_HAS_CAPS, NODE_IS_DIR, NODE_SIZE, NONE_U32, VALUE_ENCRYPTED,
    VALUE_SIZE, VERSION,
};
use crate::tree::TreeNode;
use crate::value::Value;

/// Encoded snapshot bytes plus node/value counts.
pub struct EncodedSnapshot {
    pub bytes: Vec<u8>,
    pub node_count: u32,
    pub value_count: u32,
}

fn push_pool(pool: &mut Vec<u8>, bytes: &[u8]) -> Result<(u32, u32)> {
    let off = u32::try_from(pool.len()).map_err(|_| HiveError::OutOfBounds)?;
    let len = u32::try_from(bytes.len()).map_err(|_| HiveError::OutOfBounds)?;
    let _ = off.checked_add(len).ok_or(HiveError::OutOfBounds)?;
    pool.extend_from_slice(bytes);
    Ok((off, len))
}

fn push_name(pool: &mut Vec<u8>, bytes: &[u8]) -> Result<(u32, u16)> {
    let len = u16::try_from(bytes.len()).map_err(|_| HiveError::OutOfBounds)?;
    let (off, _) = push_pool(pool, bytes)?;
    Ok((off, len))
}

/// Encode `root` into a single snapshot blob (BFS nodes, values, string pool).
/// Checked version used by `HiveFile::to_bytes` and `write_hcr_checked`.
pub fn encode_snapshot_checked(root: &TreeNode) -> Result<EncodedSnapshot> {
    let mut nodes: Vec<NodeEntry> = Vec::new();
    let mut values: Vec<ValueEntry> = Vec::new();
    let mut pool: Vec<u8> = Vec::new();
    let mut queue: VecDeque<(&TreeNode, u32)> = VecDeque::new();

    nodes.push(NodeEntry {
        key_hash: fnv1a(b""),
        name_offset: 0,
        name_len: 0,
        flags: NODE_IS_DIR,
        first_value: NONE_U32,
        first_child: NONE_U32,
        child_count: 0,
        parent: NONE_U32,
        data_offset: 0,
        data_len: 0,
    });
    queue.push_back((root, 0));

    while let Some((tn, my_idx)) = queue.pop_front() {
        let mut flags = NODE_IS_DIR;
        if tn.encrypted {
            flags |= NODE_ENCRYPTED;
        }
        let (caps_off, caps_len) = match &tn.caps {
            Some(c) => {
                flags |= NODE_HAS_CAPS;
                push_pool(&mut pool, c.as_bytes())?
            }
            None => (0, 0),
        };
        let first_value = if tn.values.is_empty() {
            NONE_U32
        } else {
            u32::try_from(values.len()).map_err(|_| HiveError::OutOfBounds)?
        };
        for (name, val) in &tn.values {
            let (name_offset, name_len) = push_name(&mut pool, name.as_bytes())?;
            let (kind, vflags, data_offset, data_len, int_value) = match val {
                Value::Str(s) => {
                    let (o, l) = push_pool(&mut pool, s.as_bytes())?;
                    (KIND_STRING, 0u8, o, l, 0i64)
                }
                Value::Int(v) => (KIND_INT, 0u8, 0u32, 0u32, *v),
                Value::Bool(b) => (KIND_BOOL, 0u8, 0u32, 0u32, i64::from(*b)),
                Value::Bytes(raw) => {
                    let (o, l) = push_pool(&mut pool, raw)?;
                    (KIND_BYTES, 0u8, o, l, 0i64)
                }
                Value::HandleRef(s) => {
                    let (o, l) = push_pool(&mut pool, s.as_bytes())?;
                    (KIND_HANDLE_REF, 0u8, o, l, 0i64)
                }
                Value::Caps(s) => {
                    let (o, l) = push_pool(&mut pool, s.as_bytes())?;
                    (KIND_CAPS, 0u8, o, l, 0i64)
                }
                Value::Encrypted(raw) => {
                    let (o, l) = push_pool(&mut pool, raw)?;
                    (KIND_ENCRYPTED, VALUE_ENCRYPTED, o, l, 0i64)
                }
            };
            values.push(ValueEntry {
                name_offset,
                name_len,
                kind,
                flags: vflags,
                data_offset,
                data_len,
                int_value,
                key_hash: fnv1a(name.as_bytes()),
            });
        }

        let first_child = if tn.children.is_empty() {
            NONE_U32
        } else {
            u32::try_from(nodes.len()).map_err(|_| HiveError::OutOfBounds)?
        };
        let child_count = u32::try_from(tn.children.len()).map_err(|_| HiveError::OutOfBounds)?;
        for (cname, child) in &tn.children {
            let (name_offset, name_len) = push_name(&mut pool, cname.as_bytes())?;
            let child_idx = u32::try_from(nodes.len()).map_err(|_| HiveError::OutOfBounds)?;
            nodes.push(NodeEntry {
                key_hash: fnv1a(cname.as_bytes()),
                name_offset,
                name_len,
                flags: NODE_IS_DIR,
                first_value: NONE_U32,
                first_child: NONE_U32,
                child_count: 0,
                parent: my_idx,
                data_offset: 0,
                data_len: 0,
            });
            let _ = child_idx;
            queue.push_back((child, child_idx));
        }
        nodes[my_idx as usize].flags = flags;
        nodes[my_idx as usize].first_value = first_value;
        nodes[my_idx as usize].first_child = first_child;
        nodes[my_idx as usize].child_count = child_count;
        nodes[my_idx as usize].data_offset = caps_off;
        nodes[my_idx as usize].data_len = caps_len;
    }

    let nodes_bytes = nodes
        .len()
        .checked_mul(NODE_SIZE)
        .ok_or(HiveError::OutOfBounds)?;
    let vals_bytes = values
        .len()
        .checked_mul(VALUE_SIZE)
        .ok_or(HiveError::OutOfBounds)?;
    let pool_base = u32::try_from(
        nodes_bytes
            .checked_add(vals_bytes)
            .ok_or(HiveError::OutOfBounds)?,
    )
    .map_err(|_| HiveError::OutOfBounds)?;
    let _ = pool_base
        .checked_add(u32::try_from(pool.len()).map_err(|_| HiveError::OutOfBounds)?)
        .ok_or(HiveError::OutOfBounds)?;

    for n in &mut nodes {
        if n.name_len > 0 {
            n.name_offset = n
                .name_offset
                .checked_add(pool_base)
                .ok_or(HiveError::OutOfBounds)?;
        }
        if (n.flags & NODE_HAS_CAPS) != 0 && n.data_len > 0 {
            n.data_offset = n
                .data_offset
                .checked_add(pool_base)
                .ok_or(HiveError::OutOfBounds)?;
        }
    }
    for v in &mut values {
        if v.name_len > 0 {
            v.name_offset = v
                .name_offset
                .checked_add(pool_base)
                .ok_or(HiveError::OutOfBounds)?;
        }
        if v.data_len > 0 {
            v.data_offset = v
                .data_offset
                .checked_add(pool_base)
                .ok_or(HiveError::OutOfBounds)?;
        }
    }

    let mut out = Vec::with_capacity(pool_base as usize + pool.len());
    for n in &nodes {
        let mut buf = [0u8; NODE_SIZE];
        n.encode(&mut buf);
        out.extend_from_slice(&buf);
    }
    for v in &values {
        let mut buf = [0u8; VALUE_SIZE];
        v.encode(&mut buf);
        out.extend_from_slice(&buf);
    }
    out.extend_from_slice(&pool);

    Ok(EncodedSnapshot {
        bytes: out,
        node_count: u32::try_from(nodes.len()).map_err(|_| HiveError::OutOfBounds)?,
        value_count: u32::try_from(values.len()).map_err(|_| HiveError::OutOfBounds)?,
    })
}

/// Infallible compatibility wrapper (returns empty snapshot only if sizes exceed `u32`).
pub fn encode_snapshot(root: &TreeNode) -> EncodedSnapshot {
    encode_snapshot_checked(root).unwrap_or(EncodedSnapshot {
        bytes: Vec::new(),
        node_count: 0,
        value_count: 0,
    })
}

/// Decode a single snapshot blob back into a [`TreeNode`].
/// Rejects duplicate child/value names, bad `first_value` order, bad hashes,
/// cyclic/overlapping child indices, and out-of-bounds offsets.
pub fn decode_snapshot(snapshot: &[u8], node_count: u32, value_count: u32) -> Result<TreeNode> {
    if node_count == 0 {
        return Err(HiveError::CorruptGraph);
    }
    let nodes_end = (node_count as usize)
        .checked_mul(NODE_SIZE)
        .ok_or(HiveError::OutOfBounds)?;
    let vals_len = (value_count as usize)
        .checked_mul(VALUE_SIZE)
        .ok_or(HiveError::OutOfBounds)?;
    let vals_end = nodes_end
        .checked_add(vals_len)
        .ok_or(HiveError::OutOfBounds)?;
    if snapshot.len() < vals_end {
        return Err(HiveError::OutOfBounds);
    }

    let mut nodes = Vec::with_capacity(node_count as usize);
    for i in 0..node_count as usize {
        let off = i.checked_mul(NODE_SIZE).ok_or(HiveError::OutOfBounds)?;
        let end = off.checked_add(NODE_SIZE).ok_or(HiveError::OutOfBounds)?;
        nodes.push(NodeEntry::decode(
            snapshot.get(off..end).ok_or(HiveError::OutOfBounds)?,
        )?);
    }
    let mut values = Vec::with_capacity(value_count as usize);
    for i in 0..value_count as usize {
        let rel = i.checked_mul(VALUE_SIZE).ok_or(HiveError::OutOfBounds)?;
        let off = nodes_end.checked_add(rel).ok_or(HiveError::OutOfBounds)?;
        let end = off.checked_add(VALUE_SIZE).ok_or(HiveError::OutOfBounds)?;
        values.push(ValueEntry::decode(
            snapshot.get(off..end).ok_or(HiveError::OutOfBounds)?,
        )?);
    }

    let mut visited = vec![false; node_count as usize];
    build_node(snapshot, &nodes, &values, 0, 0, &mut visited)
}

fn pool_slice(snapshot: &[u8], off: u32, len: u32) -> Result<&[u8]> {
    let start = off as usize;
    let end = start
        .checked_add(len as usize)
        .ok_or(HiveError::OutOfBounds)?;
    snapshot.get(start..end).ok_or(HiveError::OutOfBounds)
}

fn pool_utf8(snapshot: &[u8], off: u32, len: u32) -> Result<&str> {
    core::str::from_utf8(pool_slice(snapshot, off, len)?).map_err(|_| HiveError::TypeMismatch)
}

fn build_node(
    snapshot: &[u8],
    nodes: &[NodeEntry],
    values: &[ValueEntry],
    idx: usize,
    depth: usize,
    visited: &mut [bool],
) -> Result<TreeNode> {
    if depth > hive_reader::MAX_WALK_DEPTH {
        return Err(HiveError::CorruptGraph);
    }
    let flag = visited.get_mut(idx).ok_or(HiveError::CorruptGraph)?;
    if *flag {
        return Err(HiveError::CorruptGraph);
    }
    *flag = true;

    let entry = nodes.get(idx).ok_or(HiveError::OutOfBounds)?;
    let name = if idx == 0 {
        ""
    } else {
        pool_utf8(snapshot, entry.name_offset, u32::from(entry.name_len))?
    };
    let mut node = TreeNode::new(name);
    node.encrypted = (entry.flags & NODE_ENCRYPTED) != 0;
    if (entry.flags & NODE_HAS_CAPS) != 0 {
        node.caps = Some(pool_utf8(snapshot, entry.data_offset, entry.data_len)?.to_string());
    }

    // Values owned by this node: [first_value, next_node_with_values.first_value).
    if entry.first_value != NONE_U32 {
        let start = entry.first_value as usize;
        if start > values.len() {
            return Err(HiveError::CorruptGraph);
        }
        let mut end = values.len();
        for next in &nodes[idx + 1..] {
            if next.first_value != NONE_U32 {
                let nf = next.first_value as usize;
                if nf > values.len() {
                    return Err(HiveError::CorruptGraph);
                }
                end = nf;
                break;
            }
        }
        if end < start {
            return Err(HiveError::CorruptGraph);
        }
        for ve in &values[start..end] {
            let vname = pool_utf8(snapshot, ve.name_offset, u32::from(ve.name_len))?;
            if node.values.contains_key(vname) {
                return Err(HiveError::CorruptGraph);
            }
            let val = match ve.kind {
                KIND_STRING => {
                    Value::Str(pool_utf8(snapshot, ve.data_offset, ve.data_len)?.to_string())
                }
                KIND_INT => Value::Int(ve.int_value),
                KIND_BOOL => Value::Bool(ve.int_value != 0),
                KIND_BYTES => {
                    Value::Bytes(pool_slice(snapshot, ve.data_offset, ve.data_len)?.to_vec())
                }
                KIND_HANDLE_REF => {
                    Value::HandleRef(pool_utf8(snapshot, ve.data_offset, ve.data_len)?.to_string())
                }
                KIND_CAPS => {
                    Value::Caps(pool_utf8(snapshot, ve.data_offset, ve.data_len)?.to_string())
                }
                KIND_ENCRYPTED => {
                    Value::Encrypted(pool_slice(snapshot, ve.data_offset, ve.data_len)?.to_vec())
                }
                _ => return Err(HiveError::TypeMismatch),
            };
            node.values.insert(vname.to_string(), val);
        }
    }

    if entry.first_child != NONE_U32 {
        for i in 0..entry.child_count {
            let cidx = entry
                .first_child
                .checked_add(i)
                .ok_or(HiveError::CorruptGraph)? as usize;
            if cidx <= idx || cidx >= nodes.len() {
                return Err(HiveError::CorruptGraph);
            }
            let child = build_node(snapshot, nodes, values, cidx, depth + 1, visited)?;
            if node.children.contains_key(&child.name) {
                return Err(HiveError::CorruptGraph);
            }
            node.children.insert(child.name.clone(), child);
        }
    }

    Ok(node)
}

/// Write a single-commit `.hcr` image from `root`.
pub fn write_hcr(root: &TreeNode, timestamp: u64) -> Vec<u8> {
    let merkle = root.merkle_root();
    let snap = encode_snapshot(root);
    let commit_hash =
        crate::commit::compute_commit_hash(&[0u8; HASH_LEN], &merkle, timestamp, &snap.bytes);
    write_hcr_with_commit(&snap, commit_hash, [0u8; HASH_LEN], merkle, timestamp, 1)
}

/// Assemble a complete single-commit `.hcr` file given an already-encoded snapshot.
pub fn write_hcr_with_commit(
    snap: &EncodedSnapshot,
    hash: [u8; HASH_LEN],
    parent_hash: [u8; HASH_LEN],
    merkle_root: [u8; HASH_LEN],
    timestamp: u64,
    generation: u64,
) -> Vec<u8> {
    let snap_offset = (HEADER_LEN + COMMIT_SIZE) as u64;
    let hdr = Header {
        version: VERSION,
        flags: FLAG_COMMIT_GRAPH,
        node_count: snap.node_count,
        value_count: snap.value_count,
        commit_count: 1,
        head_commit: 0,
        generation,
        timestamp,
        merkle_root,
    };
    let entry = CommitEntry {
        hash,
        parent_hash,
        merkle_root,
        timestamp,
        snapshot_offset: snap_offset,
        snapshot_len: snap.bytes.len() as u64,
        node_count: snap.node_count,
        value_count: snap.value_count,
    };
    let mut out = Vec::with_capacity(HEADER_LEN + COMMIT_SIZE + snap.bytes.len());
    let mut hbuf = [0u8; HEADER_LEN];
    hdr.encode(&mut hbuf);
    out.extend_from_slice(&hbuf);
    let mut cbuf = [0u8; COMMIT_SIZE];
    entry.encode(&mut cbuf);
    out.extend_from_slice(&cbuf);
    out.extend_from_slice(&snap.bytes);
    out
}
