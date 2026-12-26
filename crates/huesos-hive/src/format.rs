//! Binary `.hcr` format v1 — see `docs/HIVE_FORMAT.md` for the full spec.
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

/// FNV-1a 64-bit hash for key lookup (fast, no crypto needed for lookup).
pub fn fnv1a(data: &[u8]) -> u64 {
    let mut h: u64 = 0xcbf29ce484222325;
    for &b in data {
        h ^= b as u64;
        h = h.wrapping_mul(0x100000001b3);
    }
    h
}

/// Blake2b-512 truncated to 32 bytes (commit / Merkle hashes).
pub fn hash32(data: &[u8]) -> [u8; HASH_LEN] {
    let full = huesos_blake2::blake2b512(data);
    let mut out = [0u8; HASH_LEN];
    out.copy_from_slice(&full[..HASH_LEN]);
    out
}

/// Parsed file header (mirrors bytes 0..96).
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

    pub fn decode(data: &[u8]) -> crate::error::Result<Self> {
        if data.len() < HEADER_LEN {
            return Err(crate::error::HiveError::BadMagic);
        }
        if data.get(0..8) != Some(&MAGIC[..]) {
            return Err(crate::error::HiveError::BadMagic);
        }
        let version = u32::from_le_bytes(data[8..12].try_into().unwrap_or_default());
        if version != VERSION {
            return Err(crate::error::HiveError::UnsupportedVersion(version));
        }
        let mut merkle_root = [0u8; HASH_LEN];
        merkle_root.copy_from_slice(&data[56..88]);
        Ok(Self {
            version,
            flags: u32::from_le_bytes(data[12..16].try_into().unwrap_or_default()),
            node_count: u32::from_le_bytes(data[20..24].try_into().unwrap_or_default()),
            value_count: u32::from_le_bytes(data[24..28].try_into().unwrap_or_default()),
            commit_count: u32::from_le_bytes(data[28..32].try_into().unwrap_or_default()),
            head_commit: u32::from_le_bytes(data[32..36].try_into().unwrap_or_default()),
            generation: u64::from_le_bytes(data[40..48].try_into().unwrap_or_default()),
            timestamp: u64::from_le_bytes(data[48..56].try_into().unwrap_or_default()),
            merkle_root,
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

    pub fn decode(data: &[u8]) -> crate::error::Result<Self> {
        if data.len() < COMMIT_SIZE {
            return Err(crate::error::HiveError::OutOfBounds);
        }
        let mut hash = [0u8; HASH_LEN];
        let mut parent_hash = [0u8; HASH_LEN];
        let mut merkle_root = [0u8; HASH_LEN];
        hash.copy_from_slice(&data[0..32]);
        parent_hash.copy_from_slice(&data[32..64]);
        merkle_root.copy_from_slice(&data[64..96]);
        Ok(Self {
            hash,
            parent_hash,
            merkle_root,
            timestamp: u64::from_le_bytes(data[96..104].try_into().unwrap_or_default()),
            snapshot_offset: u64::from_le_bytes(data[104..112].try_into().unwrap_or_default()),
            snapshot_len: u64::from_le_bytes(data[112..120].try_into().unwrap_or_default()),
            node_count: u32::from_le_bytes(data[120..124].try_into().unwrap_or_default()),
            value_count: u32::from_le_bytes(data[124..128].try_into().unwrap_or_default()),
        })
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

    pub fn decode(data: &[u8]) -> crate::error::Result<Self> {
        if data.len() < NODE_SIZE {
            return Err(crate::error::HiveError::OutOfBounds);
        }
        Ok(Self {
            key_hash: u64::from_le_bytes(data[0..8].try_into().unwrap_or_default()),
            name_offset: u32::from_le_bytes(data[8..12].try_into().unwrap_or_default()),
            name_len: u16::from_le_bytes(data[12..14].try_into().unwrap_or_default()),
            flags: u16::from_le_bytes(data[14..16].try_into().unwrap_or_default()),
            first_value: u32::from_le_bytes(data[16..20].try_into().unwrap_or_default()),
            first_child: u32::from_le_bytes(data[20..24].try_into().unwrap_or_default()),
            child_count: u32::from_le_bytes(data[24..28].try_into().unwrap_or_default()),
            parent: u32::from_le_bytes(data[28..32].try_into().unwrap_or_default()),
            data_offset: u32::from_le_bytes(data[32..36].try_into().unwrap_or_default()),
            data_len: u32::from_le_bytes(data[36..40].try_into().unwrap_or_default()),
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

    pub fn decode(data: &[u8]) -> crate::error::Result<Self> {
        if data.len() < VALUE_SIZE {
            return Err(crate::error::HiveError::OutOfBounds);
        }
        Ok(Self {
            name_offset: u32::from_le_bytes(data[0..4].try_into().unwrap_or_default()),
            name_len: u16::from_le_bytes(data[4..6].try_into().unwrap_or_default()),
            kind: data[6],
            flags: data[7],
            data_offset: u32::from_le_bytes(data[8..12].try_into().unwrap_or_default()),
            data_len: u32::from_le_bytes(data[12..16].try_into().unwrap_or_default()),
            int_value: i64::from_le_bytes(data[16..24].try_into().unwrap_or_default()),
            key_hash: u64::from_le_bytes(data[24..32].try_into().unwrap_or_default()),
        })
    }
}
