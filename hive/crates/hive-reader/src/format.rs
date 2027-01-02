//! Binary `.hcr` format v1 — single source of truth shared by
//! `hive-reader`, `hive-core`, HuesOS `bootux`, and Win64 `advapi32`.
//!
//! All integers are little-endian. All offsets inside nodes/values are
//! relative to the start of their commit snapshot, so a snapshot can be
//! mapped as a read-only `VMO` and read zero-heap by offset arithmetic.

/// Magic bytes at offset 0.
pub const MAGIC: &[u8; 8] = b"HUESHCR1";
/// Format version.
pub const VERSION: u32 = 1;
/// Header size in bytes.
pub const HEADER_LEN: usize = 96;
/// Node table entry size (one CPU cache line).
pub const NODE_SIZE: usize = 64;
/// Value table entry size.
pub const VALUE_SIZE: usize = 32;
/// Commit table entry size.
pub const COMMIT_SIZE: usize = 128;
/// Hash size (Blake2b-512 truncated).
pub const HASH_LEN: usize = 32;
/// AES-GCM nonce size.
pub const NONCE_LEN: usize = 12;
/// AES-GCM tag size.
pub const TAG_LEN: usize = 16;
/// AES-256 key size.
pub const KEY_LEN: usize = 32;

/// Header flags.
pub const FLAG_ENCRYPTED: u32 = 1 << 0;
/// Commit graph present (always set in v1).
pub const FLAG_COMMIT_GRAPH: u32 = 1 << 1;
/// Trailing Ed25519 signature section present: one [`CommitSig`] per commit,
/// appended after the last snapshot. Unsigned v1 images keep this bit clear
/// and stay byte-identical to the historical layout.
pub const FLAG_SIGNED_COMMITS: u32 = 1 << 2;
/// Ed25519 signature length in bytes.
pub const SIG_LEN: usize = 64;
/// On-disk size of one signature entry: `key_id: u64 LE || signature: [u8; 64]`.
pub const SIG_ENTRY_LEN: usize = 8 + SIG_LEN;

/// Node flags.
pub const NODE_IS_DIR: u16 = 1 << 0;
pub const NODE_ENCRYPTED: u16 = 1 << 1;
pub const NODE_HAS_CAPS: u16 = 1 << 2;

/// Value kinds.
pub const KIND_STRING: u8 = 0;
pub const KIND_INT: u8 = 1;
pub const KIND_BOOL: u8 = 2;
pub const KIND_BYTES: u8 = 3;
pub const KIND_HANDLE_REF: u8 = 4;
pub const KIND_CAPS: u8 = 5;
pub const KIND_ENCRYPTED: u8 = 6;

/// Value flags.
pub const VALUE_ENCRYPTED: u8 = 1 << 0;

/// Sentinel for "no value / no child".
pub const NONE_U32: u32 = u32::MAX;

/// Decode error returned by the zero-allocation reader.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ReadError {
    /// Bad magic bytes or file shorter than `HEADER_LEN`.
    BadMagic,
    /// Unsupported `.hcr` version number.
    UnsupportedVersion(u32),
    /// Offset, length, or index out of bounds / integer overflow.
    OutOfBounds,
    /// Path or directory not found.
    NotFound,
    /// Directory/value kind mismatch or invalid UTF-8 string.
    TypeMismatch,
    /// Malformed commit table or snapshot structure.
    CorruptGraph,
}

/// FNV-1a 64-bit hash for key lookup (fast, no crypto needed for lookup).
pub fn fnv1a(data: &[u8]) -> u64 {
    let mut h: u64 = 0xcbf29ce484222325;
    for &b in data {
        h ^= b as u64;
        h = h.wrapping_mul(0x100000001b3);
    }
    h
}

#[inline]
pub(crate) fn read_u16_le(data: &[u8], off: usize) -> Result<u16, ReadError> {
    let end = off.checked_add(2).ok_or(ReadError::OutOfBounds)?;
    let s = data.get(off..end).ok_or(ReadError::OutOfBounds)?;
    Ok(u16::from_le_bytes([s[0], s[1]]))
}

#[inline]
pub(crate) fn read_u32_le(data: &[u8], off: usize) -> Result<u32, ReadError> {
    let end = off.checked_add(4).ok_or(ReadError::OutOfBounds)?;
    let s = data.get(off..end).ok_or(ReadError::OutOfBounds)?;
    Ok(u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
}

#[inline]
pub(crate) fn read_u64_le(data: &[u8], off: usize) -> Result<u64, ReadError> {
    let end = off.checked_add(8).ok_or(ReadError::OutOfBounds)?;
    let s = data.get(off..end).ok_or(ReadError::OutOfBounds)?;
    Ok(u64::from_le_bytes([
        s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7],
    ]))
}

#[inline]
pub(crate) fn read_hash(data: &[u8], off: usize) -> Result<[u8; HASH_LEN], ReadError> {
    let end = off.checked_add(HASH_LEN).ok_or(ReadError::OutOfBounds)?;
    let s = data.get(off..end).ok_or(ReadError::OutOfBounds)?;
    let mut out = [0u8; HASH_LEN];
    out.copy_from_slice(s);
    Ok(out)
}

/// Parsed file header (mirrors bytes `0..96`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Header {
    pub version: u32,
    pub flags: u32,
    pub node_count: u32,
    pub value_count: u32,
    pub commit_count: u32,
    pub head_commit: u32,
    pub generation: u64,
    pub timestamp: u64,
    pub merkle_root: [u8; HASH_LEN],
}

impl Header {
    pub fn encode(&self, out: &mut [u8; HEADER_LEN]) {
        out[0..8].copy_from_slice(MAGIC);
        out[8..12].copy_from_slice(&self.version.to_le_bytes());
        out[12..16].copy_from_slice(&self.flags.to_le_bytes());
        out[16..20].copy_from_slice(&(HEADER_LEN as u32).to_le_bytes());
        out[20..24].copy_from_slice(&self.node_count.to_le_bytes());
        out[24..28].copy_from_slice(&self.value_count.to_le_bytes());
        out[28..32].copy_from_slice(&self.commit_count.to_le_bytes());
        out[32..36].copy_from_slice(&self.head_commit.to_le_bytes());
        out[36..40].copy_from_slice(&0u32.to_le_bytes());
        out[40..48].copy_from_slice(&self.generation.to_le_bytes());
        out[48..56].copy_from_slice(&self.timestamp.to_le_bytes());
        out[56..88].copy_from_slice(&self.merkle_root);
        out[88..96].copy_from_slice(&0u64.to_le_bytes());
    }

    pub fn decode(data: &[u8]) -> Result<Self, ReadError> {
        if data.len() < HEADER_LEN || data.get(0..8) != Some(&MAGIC[..]) {
            return Err(ReadError::BadMagic);
        }
        let version = read_u32_le(data, 8)?;
        if version != VERSION {
            return Err(ReadError::UnsupportedVersion(version));
        }
        let header_len = read_u32_le(data, 16)? as usize;
        if header_len != HEADER_LEN {
            return Err(ReadError::CorruptGraph);
        }
        Ok(Self {
            version,
            flags: read_u32_le(data, 12)?,
            node_count: read_u32_le(data, 20)?,
            value_count: read_u32_le(data, 24)?,
            commit_count: read_u32_le(data, 28)?,
            head_commit: read_u32_le(data, 32)?,
            generation: read_u64_le(data, 40)?,
            timestamp: read_u64_le(data, 48)?,
            merkle_root: read_hash(data, 56)?,
        })
    }
}

/// One commit table entry (128 bytes).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CommitEntry {
    pub hash: [u8; HASH_LEN],
    pub parent_hash: [u8; HASH_LEN],
    pub merkle_root: [u8; HASH_LEN],
    pub timestamp: u64,
    pub snapshot_offset: u64,
    pub snapshot_len: u64,
    pub node_count: u32,
    pub value_count: u32,
}

impl CommitEntry {
    pub fn encode(&self, out: &mut [u8; COMMIT_SIZE]) {
        out[0..32].copy_from_slice(&self.hash);
        out[32..64].copy_from_slice(&self.parent_hash);
        out[64..96].copy_from_slice(&self.merkle_root);
        out[96..104].copy_from_slice(&self.timestamp.to_le_bytes());
        out[104..112].copy_from_slice(&self.snapshot_offset.to_le_bytes());
        out[112..120].copy_from_slice(&self.snapshot_len.to_le_bytes());
        out[120..124].copy_from_slice(&self.node_count.to_le_bytes());
        out[124..128].copy_from_slice(&self.value_count.to_le_bytes());
    }

    pub fn decode(data: &[u8]) -> Result<Self, ReadError> {
        if data.len() < COMMIT_SIZE {
            return Err(ReadError::OutOfBounds);
        }
        Ok(Self {
            hash: read_hash(data, 0)?,
            parent_hash: read_hash(data, 32)?,
            merkle_root: read_hash(data, 64)?,
            timestamp: read_u64_le(data, 96)?,
            snapshot_offset: read_u64_le(data, 104)?,
            snapshot_len: read_u64_le(data, 112)?,
            node_count: read_u32_le(data, 120)?,
            value_count: read_u32_le(data, 124)?,
        })
    }
}

/// One Ed25519 signature over a commit hash, bound to a signer key id.
///
/// Stored in the trailing signature section of a `.hcr` image when
/// [`FLAG_SIGNED_COMMITS`] is set. The signed message is domain-separated
/// (`hive-commit-sig-v1 || key_id_le || commit.hash`; see
/// `huesos_hive::security`), but this type only carries the wire bytes so the
/// zero-dependency reader can locate and bounds-check the section without any
/// crypto dependency.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CommitSig {
    /// Signer key tag chosen by the signer; the verifier maps it to a public key.
    pub key_id: u64,
    /// Raw Ed25519 signature (64 bytes).
    pub signature: [u8; SIG_LEN],
}

impl CommitSig {
    pub fn encode(&self, out: &mut [u8; SIG_ENTRY_LEN]) {
        out[0..8].copy_from_slice(&self.key_id.to_le_bytes());
        out[8..SIG_ENTRY_LEN].copy_from_slice(&self.signature);
    }

    pub fn decode(data: &[u8]) -> Result<Self, ReadError> {
        if data.len() < SIG_ENTRY_LEN {
            return Err(ReadError::OutOfBounds);
        }
        let key_id = read_u64_le(data, 0)?;
        let mut signature = [0u8; SIG_LEN];
        signature.copy_from_slice(&data[8..SIG_ENTRY_LEN]);
        Ok(Self { key_id, signature })
    }
}

/// One node table entry (64 bytes). Offsets are snapshot-relative.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NodeEntry {
    pub key_hash: u64,
    pub name_offset: u32,
    pub name_len: u16,
    pub flags: u16,
    pub first_value: u32,
    pub first_child: u32,
    pub child_count: u32,
    pub parent: u32,
    pub data_offset: u32,
    pub data_len: u32,
}

impl NodeEntry {
    pub fn encode(&self, out: &mut [u8; NODE_SIZE]) {
        out[0..8].copy_from_slice(&self.key_hash.to_le_bytes());
        out[8..12].copy_from_slice(&self.name_offset.to_le_bytes());
        out[12..14].copy_from_slice(&self.name_len.to_le_bytes());
        out[14..16].copy_from_slice(&self.flags.to_le_bytes());
        out[16..20].copy_from_slice(&self.first_value.to_le_bytes());
        out[20..24].copy_from_slice(&self.first_child.to_le_bytes());
        out[24..28].copy_from_slice(&self.child_count.to_le_bytes());
        out[28..32].copy_from_slice(&self.parent.to_le_bytes());
        out[32..36].copy_from_slice(&self.data_offset.to_le_bytes());
        out[36..40].copy_from_slice(&self.data_len.to_le_bytes());
        out[40..64].fill(0);
    }

    pub fn decode(data: &[u8]) -> Result<Self, ReadError> {
        if data.len() < NODE_SIZE {
            return Err(ReadError::OutOfBounds);
        }
        Ok(Self {
            key_hash: read_u64_le(data, 0)?,
            name_offset: read_u32_le(data, 8)?,
            name_len: read_u16_le(data, 12)?,
            flags: read_u16_le(data, 14)?,
            first_value: read_u32_le(data, 16)?,
            first_child: read_u32_le(data, 20)?,
            child_count: read_u32_le(data, 24)?,
            parent: read_u32_le(data, 28)?,
            data_offset: read_u32_le(data, 32)?,
            data_len: read_u32_le(data, 36)?,
        })
    }
}

/// One value table entry (32 bytes). Offsets are snapshot-relative.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ValueEntry {
    pub name_offset: u32,
    pub name_len: u16,
    pub kind: u8,
    pub flags: u8,
    pub data_offset: u32,
    pub data_len: u32,
    pub int_value: i64,
    pub key_hash: u64,
}

impl ValueEntry {
    pub fn encode(&self, out: &mut [u8; VALUE_SIZE]) {
        out[0..4].copy_from_slice(&self.name_offset.to_le_bytes());
        out[4..6].copy_from_slice(&self.name_len.to_le_bytes());
        out[6] = self.kind;
        out[7] = self.flags;
        out[8..12].copy_from_slice(&self.data_offset.to_le_bytes());
        out[12..16].copy_from_slice(&self.data_len.to_le_bytes());
        out[16..24].copy_from_slice(&self.int_value.to_le_bytes());
        out[24..32].copy_from_slice(&self.key_hash.to_le_bytes());
    }

    pub fn decode(data: &[u8]) -> Result<Self, ReadError> {
        if data.len() < VALUE_SIZE {
            return Err(ReadError::OutOfBounds);
        }
        Ok(Self {
            name_offset: read_u32_le(data, 0)?,
            name_len: read_u16_le(data, 4)?,
            kind: data[6],
            flags: data[7],
            data_offset: read_u32_le(data, 8)?,
            data_len: read_u32_le(data, 12)?,
            int_value: read_u64_le(data, 16)? as i64,
            key_hash: read_u64_le(data, 24)?,
        })
    }
}
