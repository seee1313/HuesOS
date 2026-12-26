//! Git-style commit graph over `.hcr` snapshots.
//!
//! Each commit stores a full snapshot (copy-on-write by generation).
//! `HEAD` is an atomic index; rollback is `O(1)` (move `HEAD` to parent).
//! Hash chain: `hash = Blake2b(parent_hash || merkle_root || timestamp || snapshot)`.

use alloc::string::{String, ToString};
use alloc::vec::Vec;

use crate::error::{HiveError, Result};
use crate::format::*;
use crate::tree::TreeNode;
use crate::writer::{decode_snapshot, encode_snapshot};

/// One commit in the graph.
#[derive(Debug, Clone)]
pub struct Commit {
    pub hash: [u8; HASH_LEN],
    pub parent_hash: [u8; HASH_LEN],
    pub merkle_root: [u8; HASH_LEN],
    pub timestamp: u64,
    pub message: String,
    pub snapshot: Vec<u8>,
    pub node_count: u32,
    pub value_count: u32,
}

impl Commit {
    pub fn tree(&self) -> Result<TreeNode> {
        decode_snapshot(&self.snapshot, self.node_count, self.value_count)
    }
}

/// A whole `.hcr` file: header + commit table + snapshots.
#[derive(Debug, Clone)]
pub struct HiveFile {
    pub commits: Vec<Commit>,
    pub head: usize,
    pub generation: u64,
    pub flags: u32,
}

impl HiveFile {
    pub fn new() -> Self {
        Self {
            commits: Vec::new(),
            head: 0,
            generation: 0,
            flags: FLAG_COMMIT_GRAPH,
        }
    }

    /// Append a new commit (new HEAD). Returns its hash.
    pub fn commit(&mut self, tree: TreeNode, timestamp: u64, message: &str) -> [u8; HASH_LEN] {
        let (snapshot, node_count, value_count) = encode_snapshot(&tree);
        let merkle_root = tree.merkle_root();
        let parent_hash = if self.commits.is_empty() {
            [0u8; HASH_LEN]
        } else {
            self.commits[self.head].hash
        };
        let mut h = huesos_blake2::Blake2b512::new();
        h.update(b"hive-commit-v1");
        h.update(&parent_hash);
        h.update(&merkle_root);
        h.update(&timestamp.to_le_bytes());
        h.update(&snapshot);
        let full = h.finalize();
        let mut hash = [0u8; HASH_LEN];
        hash.copy_from_slice(&full[..HASH_LEN]);
        self.commits.push(Commit {
            hash,
            parent_hash,
            merkle_root,
            timestamp,
            message: message.to_string(),
            snapshot,
            node_count,
            value_count,
        });
        self.head = self.commits.len() - 1;
        self.generation = self.generation.wrapping_add(1);
        hash
    }

    /// Current HEAD tree.
    pub fn head_tree(&self) -> Result<TreeNode> {
        if self.commits.is_empty() {
            return Ok(TreeNode::new(""));
        }
        self.commits[self.head].tree()
    }

    /// Rollback HEAD to the commit with `hash` (O(1) pointer move).
    pub fn rollback(&mut self, hash: &[u8; HASH_LEN]) -> Result<()> {
        let idx = self
            .commits
            .iter()
            .position(|c| &c.hash == hash)
            .ok_or(HiveError::NoSuchCommit)?;
        self.head = idx;
        self.generation = self.generation.wrapping_add(1);
        Ok(())
    }

    /// Rollback one step (to parent of HEAD).
    pub fn rollback_one(&mut self) -> Result<()> {
        if self.commits.is_empty() {
            return Err(HiveError::NoSuchCommit);
        }
        let parent = self.commits[self.head].parent_hash;
        if parent == [0u8; HASH_LEN] {
            return Err(HiveError::NoSuchCommit);
        }
        self.rollback(&parent)
    }

    /// Serialize to `.hcr` bytes.
    pub fn to_bytes(&self) -> Vec<u8> {
        let commit_count = self.commits.len() as u32;
        let table_len = (commit_count as usize) * COMMIT_SIZE;
        let mut out = Vec::new();
        // Header placeholder.
        out.resize(HEADER_LEN, 0);
        // Commit table placeholder.
        out.resize(HEADER_LEN + table_len, 0);
        // Snapshots.
        let mut offsets: Vec<u64> = Vec::new();
        for c in &self.commits {
            offsets.push(out.len() as u64);
            out.extend_from_slice(&c.snapshot);
        }
        // Fill commit table.
        let mut cbuf = [0u8; COMMIT_SIZE];
        for (i, c) in self.commits.iter().enumerate() {
            let entry = CommitEntry {
                hash: c.hash,
                parent_hash: c.parent_hash,
                merkle_root: c.merkle_root,
                timestamp: c.timestamp,
                snapshot_offset: offsets[i],
                snapshot_len: c.snapshot.len() as u64,
                node_count: c.node_count,
                value_count: c.value_count,
            };
            entry.encode(&mut cbuf);
            let base = HEADER_LEN + i * COMMIT_SIZE;
            out[base..base + COMMIT_SIZE].copy_from_slice(&cbuf);
        }
        // Fill header.
        let (node_count, value_count) = if self.commits.is_empty() {
            (0, 0)
        } else {
            (
                self.commits[self.head].node_count,
                self.commits[self.head].value_count,
            )
        };
        let merkle_root = if self.commits.is_empty() {
            [0u8; HASH_LEN]
        } else {
            self.commits[self.head].merkle_root
        };
        let timestamp = if self.commits.is_empty() {
            0
        } else {
            self.commits[self.head].timestamp
        };
        let header = Header {
            version: VERSION,
            flags: self.flags,
            node_count,
            value_count,
            commit_count,
            head_commit: self.head as u32,
            generation: self.generation,
            timestamp,
            merkle_root,
        };
        let mut hbuf = [0u8; HEADER_LEN];
        header.encode(&mut hbuf);
        out[0..HEADER_LEN].copy_from_slice(&hbuf);
        out
    }

    /// Parse from `.hcr` bytes.
    pub fn from_bytes(data: &[u8]) -> Result<Self> {
        let header = Header::decode(data)?;
        if header.commit_count == 0 {
            return Ok(Self::new());
        }
        let table_base = HEADER_LEN;
        let table_end = table_base
            .checked_add((header.commit_count as usize) * COMMIT_SIZE)
            .ok_or(HiveError::OutOfBounds)?;
        if data.len() < table_end {
            return Err(HiveError::OutOfBounds);
        }
        let mut commits = Vec::with_capacity(header.commit_count as usize);
        for i in 0..header.commit_count as usize {
            let off = table_base + i * COMMIT_SIZE;
            let entry = CommitEntry::decode(&data[off..off + COMMIT_SIZE])?;
            let s_off = entry.snapshot_offset as usize;
            let s_len = entry.snapshot_len as usize;
            let s_end = s_off.checked_add(s_len).ok_or(HiveError::OutOfBounds)?;
            if s_end > data.len() {
                return Err(HiveError::OutOfBounds);
            }
            let snapshot = data[s_off..s_end].to_vec();
            // Verify merkle root matches snapshot tree (fail closed on corruption).
            let tree = decode_snapshot(&snapshot, entry.node_count, entry.value_count)?;
            if tree.merkle_root() != entry.merkle_root {
                return Err(HiveError::CorruptGraph);
            }
            commits.push(Commit {
                hash: entry.hash,
                parent_hash: entry.parent_hash,
                merkle_root: entry.merkle_root,
                timestamp: entry.timestamp,
                message: String::new(), // messages are not stored in v1 binary; see docs
                snapshot,
                node_count: entry.node_count,
                value_count: entry.value_count,
            });
        }
        // Verify hash chain.
        for (i, c) in commits.iter().enumerate() {
            if i == 0 {
                if c.parent_hash != [0u8; HASH_LEN] {
                    return Err(HiveError::CorruptGraph);
                }
            } else if c.parent_hash != commits[i - 1].hash {
                return Err(HiveError::CorruptGraph);
            }
            let mut h = huesos_blake2::Blake2b512::new();
            h.update(b"hive-commit-v1");
            h.update(&c.parent_hash);
            h.update(&c.merkle_root);
            h.update(&c.timestamp.to_le_bytes());
            h.update(&c.snapshot);
            let full = h.finalize();
            let mut expect = [0u8; HASH_LEN];
            expect.copy_from_slice(&full[..HASH_LEN]);
            if expect != c.hash {
                return Err(HiveError::CorruptGraph);
            }
        }
        if (header.head_commit as usize) >= commits.len() {
            return Err(HiveError::CorruptGraph);
        }
        Ok(Self {
            commits,
            head: header.head_commit as usize,
            generation: header.generation,
            flags: header.flags,
        })
    }

    /// Diff two commits: `(path, old, new)` where `None` means absent.
    pub fn diff(
        &self,
        from: &[u8; HASH_LEN],
        to: &[u8; HASH_LEN],
    ) -> Result<
        Vec<(
            String,
            Option<crate::value::Value>,
            Option<crate::value::Value>,
        )>,
    > {
        let from_c = self
            .commits
            .iter()
            .find(|c| &c.hash == from)
            .ok_or(HiveError::NoSuchCommit)?;
        let to_c = self
            .commits
            .iter()
            .find(|c| &c.hash == to)
            .ok_or(HiveError::NoSuchCommit)?;
        let from_flat = from_c.tree()?.flatten();
        let to_flat = to_c.tree()?.flatten();
        let mut out = Vec::new();
        let mut i = 0;
        let mut j = 0;
        while i < from_flat.len() || j < to_flat.len() {
            match (from_flat.get(i), to_flat.get(j)) {
                (Some((fp, fv)), Some((tp, tv))) => {
                    if fp == tp {
                        if fv != tv {
                            out.push((fp.clone(), Some(fv.clone()), Some(tv.clone())));
                        }
                        i += 1;
                        j += 1;
                    } else if fp < tp {
                        out.push((fp.clone(), Some(fv.clone()), None));
                        i += 1;
                    } else {
                        out.push((tp.clone(), None, Some(tv.clone())));
                        j += 1;
                    }
                }
                (Some((fp, fv)), None) => {
                    out.push((fp.clone(), Some(fv.clone()), None));
                    i += 1;
                }
                (None, Some((tp, tv))) => {
                    out.push((tp.clone(), None, Some(tv.clone())));
                    j += 1;
                }
                (None, None) => break,
            }
        }
        Ok(out)
    }
}

impl Default for HiveFile {
    fn default() -> Self {
        Self::new()
    }
}
