//! Git-like DAG commit graph over `.hcr` v1 snapshots.
//!
//! Commit `0` is the genesis commit (`parent_hash == [0; 32]`). Every later
//! commit `i > 0` may reference **any strictly earlier commit `j < i`** as
//! its `parent_hash`, so rolling back `HEAD` and committing a new branch
//! produces a valid, self-verifying DAG!

use alloc::collections::BTreeMap;
use alloc::string::String;
use alloc::vec::Vec;

use crate::error::{HiveError, Result};
use crate::format::{
    CommitEntry, CommitSig, Header, COMMIT_SIZE, FLAG_COMMIT_GRAPH, FLAG_SIGNED_COMMITS, HASH_LEN,
    HEADER_LEN, SIG_ENTRY_LEN, VERSION,
};
use crate::tree::TreeNode;
use crate::value::Value;
use crate::writer::{decode_snapshot, encode_snapshot};
use hive_reader::locate_signature_section;

/// Decode a trailing signature section into per-commit entries.
///
/// The section length is a multiple of [`SIG_ENTRY_LEN`] by construction
/// ([`locate_signature_section`]); every entry is bounds-checked so hostile
/// input yields `Err` rather than a panic.
fn decode_signature_section(section: &[u8]) -> Result<Vec<CommitSig>> {
    if section.len() % SIG_ENTRY_LEN != 0 {
        return Err(HiveError::CorruptGraph);
    }
    let count = section.len() / SIG_ENTRY_LEN;
    let mut sigs = Vec::with_capacity(count);
    for i in 0..count {
        let start = i * SIG_ENTRY_LEN;
        let end = start + SIG_ENTRY_LEN;
        let bytes = section.get(start..end).ok_or(HiveError::OutOfBounds)?;
        sigs.push(CommitSig::decode(bytes)?);
    }
    Ok(sigs)
}

/// Compute a commit's domain-separated Blake2b-512/256 hash:
/// `Blake2b("hive-commit-v1" || parent_hash || merkle_root || timestamp_le || snapshot)`.
pub fn compute_commit_hash(
    parent_hash: &[u8; HASH_LEN],
    merkle_root: &[u8; HASH_LEN],
    timestamp: u64,
    snapshot: &[u8],
) -> [u8; HASH_LEN] {
    let mut h = crate::blake2b::Blake2b512::new();
    h.update(b"hive-commit-v1");
    h.update(parent_hash);
    h.update(merkle_root);
    h.update(&timestamp.to_le_bytes());
    h.update(snapshot);
    let full = h.finalize();
    let mut out = [0u8; HASH_LEN];
    out.copy_from_slice(&full[..HASH_LEN]);
    out
}

/// One commit in the in-memory DAG.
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

/// A single diff row: `(path, old, new)`.
pub type DiffEntry = (String, Option<Value>, Option<Value>);

/// Lightweight checkpoint allowing callers (like `serve_one`) to roll back
/// failed-to-persist mutations atomically in memory.
#[derive(Debug, Clone)]
pub struct HiveCheckpoint {
    commit_len: usize,
    head: usize,
    generation: u64,
}

/// A mutable hive file carrying a validated DAG commit history.
///
/// `signatures` holds one Ed25519 [`CommitSig`] per commit, in commit order,
/// when the file carries a trailing signature section. The invariant is
/// structural: signatures are only valid for the exact commit list they were
/// attached to, so every mutation that changes that list (`commit`,
/// `restore_checkpoint`) clears them. Sign at persist time, verify at load
/// time (see `huesos_hive::security`).
#[derive(Debug, Clone)]
pub struct HiveFile {
    pub commits: Vec<Commit>,
    pub head: usize,
    pub generation: u64,
    signatures: Option<Vec<CommitSig>>,
}

impl Default for HiveFile {
    fn default() -> Self {
        Self::new()
    }
}

impl HiveFile {
    pub fn new() -> Self {
        Self {
            commits: Vec::new(),
            head: 0,
            generation: 0,
            signatures: None,
        }
    }

    /// Snapshot the current commit-table tip for transactional rollback.
    pub fn checkpoint(&self) -> HiveCheckpoint {
        HiveCheckpoint {
            commit_len: self.commits.len(),
            head: self.head,
            generation: self.generation,
        }
    }

    /// Restore a checkpoint taken immediately prior to a failed persistence write.
    pub fn restore_checkpoint(&mut self, cp: HiveCheckpoint) {
        self.commits.truncate(cp.commit_len);
        self.head = cp.head;
        self.generation = cp.generation;
        // The commit list shrank; signatures for the removed tail are void.
        self.signatures = None;
    }

    /// Commit `tree` on top of the current `HEAD` (creating a DAG branch if
    /// `HEAD` was previously rolled back).
    ///
    /// Note: commit messages are currently not persisted inside the 128-byte
    /// v1 `CommitEntry` table; `from_bytes` therefore hashes with `""`. To
    /// guarantee serialized DAG commits always verify byte-for-byte after
    /// reload, `commit()` hashes the on-disk canonical form (message `""`).
    pub fn commit(
        &mut self,
        tree: TreeNode,
        timestamp: u64,
        message: impl Into<String>,
    ) -> [u8; HASH_LEN] {
        let parent_hash = self
            .commits
            .get(self.head)
            .filter(|_| !self.commits.is_empty())
            .map(|c| c.hash)
            .unwrap_or([0u8; HASH_LEN]);
        let merkle_root = tree.merkle_root();
        let snap = encode_snapshot(&tree);
        let hash = compute_commit_hash(&parent_hash, &merkle_root, timestamp, &snap.bytes);
        self.commits.push(Commit {
            hash,
            parent_hash,
            merkle_root,
            timestamp,
            message: message.into(),
            snapshot: snap.bytes,
            node_count: snap.node_count,
            value_count: snap.value_count,
        });
        self.head = self.commits.len() - 1;
        self.generation = self.generation.wrapping_add(1);
        // A fresh commit has no signature yet; attached signatures described
        // the previous commit list and must be re-applied at persist time.
        self.signatures = None;
        hash
    }

    /// Return the current `HEAD` commit, if any.
    pub fn head_commit(&self) -> Option<&Commit> {
        if self.commits.is_empty() {
            return None;
        }
        self.commits.get(self.head)
    }

    /// Decode and return the `HEAD` tree.
    pub fn head_tree(&self) -> Result<TreeNode> {
        let c = self.head_commit().ok_or(HiveError::NotFound)?;
        decode_snapshot(&c.snapshot, c.node_count, c.value_count)
    }

    /// Find a commit index by full 32-byte hash.
    pub fn find_commit(&self, hash: &[u8; HASH_LEN]) -> Option<usize> {
        self.commits.iter().position(|c| &c.hash == hash)
    }

    /// Roll `HEAD` back to any commit in the DAG (instant, non-destructive).
    pub fn rollback(&mut self, target: &[u8; HASH_LEN]) -> Result<()> {
        let idx = self.find_commit(target).ok_or(HiveError::NoSuchCommit)?;
        self.head = idx;
        self.generation = self.generation.wrapping_add(1);
        Ok(())
    }

    /// Roll `HEAD` back one step along its parent link in the DAG.
    pub fn rollback_one(&mut self) -> Result<()> {
        let cur = self.head_commit().ok_or(HiveError::NoSuchCommit)?;
        if cur.parent_hash == [0u8; HASH_LEN] {
            return Err(HiveError::NoSuchCommit);
        }
        let parent_hash = cur.parent_hash;
        self.rollback(&parent_hash)
    }

    /// Attach one signature per commit, in commit order.
    ///
    /// Rejects a length mismatch with [`HiveError::CorruptGraph`]: a signed
    /// image always carries exactly `commit_count` entries, so a partial set
    /// would be unverifiable. Signing itself lives in `huesos_hive::security`
    /// (this crate stays dependency-free and treats signatures as opaque bytes).
    pub fn attach_signatures(&mut self, sigs: Vec<CommitSig>) -> Result<()> {
        if sigs.len() != self.commits.len() {
            return Err(HiveError::CorruptGraph);
        }
        self.signatures = Some(sigs);
        Ok(())
    }

    /// The attached signature section, if any (empty slice for an empty hive).
    pub fn signatures(&self) -> Option<&[CommitSig]> {
        self.signatures.as_deref()
    }

    /// Drop attached signatures; the next `to_bytes` emits an unsigned image.
    pub fn clear_signatures(&mut self) {
        self.signatures = None;
    }

    /// Walk ancestors from `HEAD` back to genesis (newest first).
    pub fn log_from_head(&self) -> Vec<&Commit> {
        let mut out = Vec::new();
        let Some(mut cur) = self.head_commit() else {
            return out;
        };
        let mut remaining = self.commits.len();
        loop {
            out.push(cur);
            if remaining == 0 || cur.parent_hash == [0u8; HASH_LEN] {
                break;
            }
            remaining -= 1;
            let Some(pidx) = self.find_commit(&cur.parent_hash) else {
                break;
            };
            cur = &self.commits[pidx];
        }
        out
    }

    /// Diff two commits `(from -> to)` sorted by path.
    pub fn diff(&self, from: &[u8; HASH_LEN], to: &[u8; HASH_LEN]) -> Result<Vec<DiffEntry>> {
        let a = self
            .commits
            .iter()
            .find(|c| &c.hash == from)
            .ok_or(HiveError::NoSuchCommit)?;
        let b = self
            .commits
            .iter()
            .find(|c| &c.hash == to)
            .ok_or(HiveError::NoSuchCommit)?;
        let ta = decode_snapshot(&a.snapshot, a.node_count, a.value_count)?;
        let tb = decode_snapshot(&b.snapshot, b.node_count, b.value_count)?;
        let ma: BTreeMap<String, Value> = ta.flatten().into_iter().collect();
        let mb: BTreeMap<String, Value> = tb.flatten().into_iter().collect();
        let mut out = Vec::new();
        for (k, va) in &ma {
            match mb.get(k) {
                None => out.push((k.clone(), Some(va.clone()), None)),
                Some(vb) if vb != va => out.push((k.clone(), Some(va.clone()), Some(vb.clone()))),
                _ => {}
            }
        }
        for (k, vb) in &mb {
            if !ma.contains_key(k) {
                out.push((k.clone(), None, Some(vb.clone())));
            }
        }
        out.sort_by(|x, y| x.0.cmp(&y.0));
        Ok(out)
    }

    /// Serialize the entire DAG into `.hcr` v1 bytes.
    pub fn to_bytes(&self) -> Vec<u8> {
        let table_len = self.commits.len() * COMMIT_SIZE;
        let mut next_off = (HEADER_LEN + table_len) as u64;
        let mut entries = Vec::with_capacity(self.commits.len());
        let mut total_snap = 0usize;
        for c in &self.commits {
            entries.push(CommitEntry {
                hash: c.hash,
                parent_hash: c.parent_hash,
                merkle_root: c.merkle_root,
                timestamp: c.timestamp,
                snapshot_offset: next_off,
                snapshot_len: c.snapshot.len() as u64,
                node_count: c.node_count,
                value_count: c.value_count,
            });
            next_off += c.snapshot.len() as u64;
            total_snap += c.snapshot.len();
        }
        let head = self.head_commit();
        // Signatures are emitted only when they cover the whole commit list
        // (the structural invariant from `attach_signatures`); anything else
        // serializes as a plain unsigned v1 image.
        let sigs = self
            .signatures
            .as_deref()
            .filter(|s| s.len() == self.commits.len());
        let mut flags = FLAG_COMMIT_GRAPH;
        if sigs.is_some() {
            flags |= FLAG_SIGNED_COMMITS;
        }
        let sig_bytes = sigs.map_or(0, |s| s.len() * SIG_ENTRY_LEN);
        let hdr = Header {
            version: VERSION,
            flags,
            node_count: head.map(|c| c.node_count).unwrap_or(0),
            value_count: head.map(|c| c.value_count).unwrap_or(0),
            commit_count: self.commits.len() as u32,
            head_commit: if self.commits.is_empty() {
                0
            } else {
                self.head as u32
            },
            generation: self.generation,
            timestamp: head.map(|c| c.timestamp).unwrap_or(0),
            merkle_root: head.map(|c| c.merkle_root).unwrap_or([0u8; HASH_LEN]),
        };
        let mut out = Vec::with_capacity(HEADER_LEN + table_len + total_snap + sig_bytes);
        let mut hbuf = [0u8; HEADER_LEN];
        hdr.encode(&mut hbuf);
        out.extend_from_slice(&hbuf);
        for e in &entries {
            let mut cbuf = [0u8; COMMIT_SIZE];
            e.encode(&mut cbuf);
            out.extend_from_slice(&cbuf);
        }
        for c in &self.commits {
            out.extend_from_slice(&c.snapshot);
        }
        if let Some(sigs) = sigs {
            for sig in sigs {
                let mut sbuf = [0u8; SIG_ENTRY_LEN];
                sig.encode(&mut sbuf);
                out.extend_from_slice(&sbuf);
            }
        }
        out
    }

    /// Parse and cryptographically verify an `.hcr` v1 file:
    /// - valid header, version, and `head_commit < commit_count`
    /// - valid acyclic DAG (`parent_hash == [0; 32]` only at genesis `i == 0`;
    ///   for `i > 0`, `parent_hash` matches some strictly earlier commit `j < i`)
    /// - no duplicate commit hashes
    /// - every commit's `merkle_root` matches its decoded snapshot
    /// - every commit's `hash` matches `Blake2b(parent || merkle || ts || "")`
    /// - header metadata (`node_count`, `value_count`, `merkle_root`) matches `HEAD`
    pub fn from_bytes(data: &[u8]) -> Result<Self> {
        let hdr = Header::decode(data)?;
        if hdr.commit_count == 0 {
            let signatures = match locate_signature_section(data, &hdr)? {
                Some(section) => Some(decode_signature_section(section)?),
                None => None,
            };
            return Ok(Self {
                commits: Vec::new(),
                head: 0,
                generation: hdr.generation,
                signatures,
            });
        }
        if hdr.head_commit >= hdr.commit_count {
            return Err(HiveError::CorruptGraph);
        }
        let table_len = (hdr.commit_count as usize)
            .checked_mul(COMMIT_SIZE)
            .ok_or(HiveError::OutOfBounds)?;
        let table_end = HEADER_LEN
            .checked_add(table_len)
            .ok_or(HiveError::OutOfBounds)?;
        if data.len() < table_end {
            return Err(HiveError::OutOfBounds);
        }

        let mut commits = Vec::with_capacity(hdr.commit_count as usize);
        let mut seen: BTreeMap<[u8; HASH_LEN], usize> = BTreeMap::new();
        for i in 0..hdr.commit_count as usize {
            let off = HEADER_LEN
                .checked_add(i.checked_mul(COMMIT_SIZE).ok_or(HiveError::OutOfBounds)?)
                .ok_or(HiveError::OutOfBounds)?;
            let end = off.checked_add(COMMIT_SIZE).ok_or(HiveError::OutOfBounds)?;
            let ce = CommitEntry::decode(data.get(off..end).ok_or(HiveError::OutOfBounds)?)?;

            // Validate DAG parent edge: genesis (i == 0) must have zero parent;
            // every subsequent commit must point to a strictly earlier commit.
            if i == 0 {
                if ce.parent_hash != [0u8; HASH_LEN] {
                    return Err(HiveError::CorruptGraph);
                }
            } else if !seen.contains_key(&ce.parent_hash) {
                return Err(HiveError::CorruptGraph);
            }
            if seen.contains_key(&ce.hash) {
                return Err(HiveError::CorruptGraph);
            }

            let s_off = usize::try_from(ce.snapshot_offset).map_err(|_| HiveError::OutOfBounds)?;
            let s_len = usize::try_from(ce.snapshot_len).map_err(|_| HiveError::OutOfBounds)?;
            if s_off < table_end {
                return Err(HiveError::CorruptGraph);
            }
            let s_end = s_off.checked_add(s_len).ok_or(HiveError::OutOfBounds)?;
            let snap = data
                .get(s_off..s_end)
                .ok_or(HiveError::OutOfBounds)?
                .to_vec();

            let tree = decode_snapshot(&snap, ce.node_count, ce.value_count)?;
            let actual_merkle = tree.merkle_root();
            if actual_merkle != ce.merkle_root {
                return Err(HiveError::CorruptGraph);
            }
            let expected_hash =
                compute_commit_hash(&ce.parent_hash, &ce.merkle_root, ce.timestamp, &snap);
            if ce.hash != expected_hash {
                return Err(HiveError::CorruptGraph);
            }

            seen.insert(ce.hash, i);
            commits.push(Commit {
                hash: ce.hash,
                parent_hash: ce.parent_hash,
                merkle_root: ce.merkle_root,
                timestamp: ce.timestamp,
                message: String::new(),
                snapshot: snap,
                node_count: ce.node_count,
                value_count: ce.value_count,
            });
        }

        let head = hdr.head_commit as usize;
        let head_c = &commits[head];
        if hdr.node_count != head_c.node_count
            || hdr.value_count != head_c.value_count
            || hdr.merkle_root != head_c.merkle_root
        {
            return Err(HiveError::CorruptGraph);
        }

        let signatures = match locate_signature_section(data, &hdr)? {
            Some(section) => Some(decode_signature_section(section)?),
            None => None,
        };

        Ok(Self {
            commits,
            head,
            generation: hdr.generation,
            signatures,
        })
    }
}
