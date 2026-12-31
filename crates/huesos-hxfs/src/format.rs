//! HxFS v9 on-disk constants and stable decoded records.

/// Hxfs format GUID. Not an ASCII magic string; this is the stable format type
/// identity used by mount validation.
pub const FORMAT_GUID: [u8; 16] = [
    0x48, 0x78, 0x66, 0x73, 0x2d, 0x48, 0x75, 0x65, 0x73, 0x4f, 0x53, 0x2d, 0x76, 0x31, 0x00, 0x01,
];

/// HxFS v9 linear format version. Builds on HxFS v8 (`SEK1`, `HXPD`, `HXTL`,
/// `HXCS`) and adds universal multi-level B+-tree internal nodes (`BTIN`,
/// height >= 3) for object/extent/quota/storage trees plus BLAKE3-256 default
/// Hxblob content hashing.
///
/// Prior v8, v7, and v6 volumes mount read-only and require explicit host-tool
/// migration (`tools/hxfs-migrate --commit`) before mutation.
pub const FORMAT_VERSION: u32 = 9;
/// HxFS v9 metadata type-system version.
pub const TYPE_SYSTEM_VERSION: u32 = 9;
/// Previous writable format version (accepted read-only; migrates journaled
/// to v9 via `tools/hxfs-migrate --commit`).
pub const V8_LEGACY_FORMAT_VERSION: u32 = 8;
/// Type-system version paired with [`V8_LEGACY_FORMAT_VERSION`].
pub const V8_LEGACY_TYPE_SYSTEM_VERSION: u32 = 8;
/// Previous writable format version (accepted read-only; shares the 96-byte
/// refcounted Hxblob index record layout with v8/v9).
pub const V7_LEGACY_FORMAT_VERSION: u32 = 7;
/// Type-system version paired with [`V7_LEGACY_FORMAT_VERSION`].
pub const V7_LEGACY_TYPE_SYSTEM_VERSION: u32 = 7;
/// Earliest read-compatible legacy format. v6 volumes carry the 92-byte
/// Hxblob index record layout without a refcount field and mount read-only.
pub const LEGACY_FORMAT_VERSION: u32 = 6;
/// Type-system version paired with [`LEGACY_FORMAT_VERSION`].
pub const LEGACY_TYPE_SYSTEM_VERSION: u32 = 6;
/// Hxfs v5 block size.
pub const BLOCK_SIZE: usize = 4096;
/// Hxfs v5 block size as u64.
pub const BLOCK_SIZE_U64: u64 = BLOCK_SIZE as u64;
/// Maximum UTF-8 directory entry name length.
pub const MAX_NAME_BYTES: usize = 255;
/// Inline file data threshold from the design.
pub const INLINE_DATA_BYTES: usize = 1024;

/// Metadata block type: superblock/root-store record.
pub const BLOCK_TYPE_SUPERBLOCK: u32 = 1;
/// Metadata block type: checkpoint root.
pub const BLOCK_TYPE_CHECKPOINT: u32 = 2;
/// Metadata block type: volume table.
pub const BLOCK_TYPE_VOLUME_TABLE: u32 = 3;
/// Metadata block type: object table.
pub const BLOCK_TYPE_OBJECT_TABLE: u32 = 4;
/// Metadata block type: directory entries.
pub const BLOCK_TYPE_DIRECTORY: u32 = 5;
/// Metadata block type: file extent table.
pub const BLOCK_TYPE_EXTENT_TABLE: u32 = 6;
/// Metadata block type: journal replay record.
pub const BLOCK_TYPE_JOURNAL_RECORD: u32 = 7;
/// Metadata block type: persistent allocation tree root.
pub const BLOCK_TYPE_ALLOCATION_TREE: u32 = 8;
/// Metadata block type: persistent refcount tree root.
pub const BLOCK_TYPE_REFCOUNT_TREE: u32 = 9;
/// Metadata block type: persistent backref tree root.
pub const BLOCK_TYPE_BACKREF_TREE: u32 = 10;
/// Metadata block type: persistent quota tree root.
pub const BLOCK_TYPE_QUOTA_TREE: u32 = 11;
/// Metadata block type: persistent encryption policy tree root.
pub const BLOCK_TYPE_ENCRYPTION_POLICY_TREE: u32 = 12;
/// Metadata block type: persistent compression policy tree root.
pub const BLOCK_TYPE_COMPRESSION_POLICY_TREE: u32 = 13;
/// Metadata block type: persistent Hxblob index tree root.
pub const BLOCK_TYPE_HXBLOB_INDEX_TREE: u32 = 14;
/// Metadata block type: persistent Hxblob Merkle tree metadata root.
pub const BLOCK_TYPE_HXBLOB_MERKLE_TREE: u32 = 15;
/// Metadata block type: persistent virtual-volume topology root.
pub const BLOCK_TYPE_VIRTUAL_VOLUME_TREE: u32 = 16;
/// Metadata block type: GPT cooperation summary root.
pub const BLOCK_TYPE_GPT_SUMMARY: u32 = 17;
/// Metadata block type: installed layout manifest root.
pub const BLOCK_TYPE_INSTALL_MANIFEST: u32 = 18;

/// Metadata block type: extent table with v2 records.
///
/// A v2 extent-table block carries 40-byte records that extend the
/// v1 32-byte shape with an optional per-extent compression
/// descriptor (algorithm, compressed payload length, payload
/// CRC32C) plus an [`EXTENT_FLAG_COMPRESSED`] marker bit. The
/// writer emits a v2 block for an object only when at least one of
/// its extents is actually stored compressed; all-plain objects
/// keep the v1 block type so old readers of old volumes are
/// unaffected. A v1 reader that encounters a v2 block must reject
/// it (`BadBlock`) rather than parse v2 records with the v1
/// stride; this mirrors the v6-encrypted-metadata gate established
/// in Stage B.1.
pub const BLOCK_TYPE_EXTENT_TABLE_V2: u32 = 19;

/// Metadata block type: extent tree ROOT (Stage E scaling).
///
/// A root block is the indirection top of a multi-block extent
/// tree. Payload: `magic(4) + version(4) + count(4) + reserved(4)`
/// followed by `leaf_lbas[]`, where each `leaf_lba` points at an
/// [`BLOCK_TYPE_EXTENT_TREE_LEAF`] block holding up to
/// [`EXTENT_LEAF_RECORDS`] v2 records. The root lets a single
/// object own up to `EXTENT_LEAF_RECORDS^2` (~10 201) extents,
/// i.e. ~40 MiB at one 4 KiB extent per record. An object whose
/// `tree_lba` points here is a "tree object"; a `tree_lba` that
/// points at an extent-table block remains the single-block
/// layout, so old volumes keep working.
pub const BLOCK_TYPE_EXTENT_TREE_ROOT: u32 = 20;

/// Metadata block type: extent tree LEAF (Stage E scaling).
///
/// A leaf holds v2 extent records with the same record layout and
/// per-record compression descriptors as a v2 extent-table block,
/// but without the object header: the payload is just the raw
/// records (`EXTENT_LEAF_RECORDS * 40` bytes, the rest zero).
pub const BLOCK_TYPE_EXTENT_TREE_LEAF: u32 = 21;

/// Magic of the extent tree root payload.
pub const EXTENT_TREE_ROOT_MAGIC: u32 = 0x4558_5452; // "EXTR"
/// Version of the extent tree root payload.
pub const EXTENT_TREE_ROOT_VERSION: u32 = 1;
/// Number of v6 records a leaf block holds. `83 * 48 = 3984`, which fits
/// both a plaintext metadata payload and the 4028-byte AES-GCM envelope.
pub const EXTENT_LEAF_RECORDS: usize = 83;
/// Number of legacy v5 records a leaf block holds (`4056 / 40`).
pub const LEGACY_EXTENT_LEAF_RECORDS: usize = 101;
/// Maximum extents per object (one root + leaves).
pub const EXTENT_TREE_MAX_RECORDS: usize = EXTENT_LEAF_RECORDS * EXTENT_LEAF_RECORDS;

/// Metadata block type: allocation tree ROOT (Stage E scaling).
///
/// The allocator tree records physical-block ownership. A root
/// block is the indirection top of a multi-block allocation tree,
/// with the same shape as the extent tree root:
/// `magic + version + count + reserved + leaf_lbas[]`, each leaf
/// pointing at an [`BLOCK_TYPE_ALLOCATION_TREE_LEAF`] block.
pub const BLOCK_TYPE_ALLOCATION_TREE_ROOT: u32 = 22;

/// Metadata block type: allocation tree LEAF (Stage E scaling).
///
/// A leaf holds `AllocationRecord` entries (32 bytes each, up to
/// [`ALLOC_LEAF_RECORDS`] per block) with the same wire layout as
/// the single-block allocation tree.
pub const BLOCK_TYPE_ALLOCATION_TREE_LEAF: u32 = 23;

/// Magic of the allocation tree root payload.
pub const ALLOC_TREE_ROOT_MAGIC: u32 = 0x414c_4c54; // "ALLT"
/// Version of the allocation tree root payload.
pub const ALLOC_TREE_ROOT_VERSION: u32 = 1;
/// Number of allocation records a leaf block holds. Sized against
/// the encrypted-metadata plaintext capacity (4028 = nonce+tag
/// smaller than the plain 4056 payload): `4028 / 32` leaves the
/// 16-byte count prefix of the single-block form inside capacity
/// too (`16 + 125 * 32 = 4016`). A full leaf used to carry
/// `126 * 32 = 4032` payload bytes, which the AES-GCM metadata
/// envelope rejected on encrypted volumes.
pub const ALLOC_LEAF_RECORDS: usize = 125;
/// Maximum allocation records on a volume (one root + leaves).
pub const ALLOC_TREE_MAX_RECORDS: usize = ALLOC_LEAF_RECORDS * ALLOC_LEAF_RECORDS;

/// Metadata block type: refcount tree ROOT (Stage E scaling).
pub const BLOCK_TYPE_REFCOUNT_TREE_ROOT: u32 = 24;

/// Metadata block type: refcount tree LEAF (Stage E scaling).
pub const BLOCK_TYPE_REFCOUNT_TREE_LEAF: u32 = 25;

/// Magic of the refcount tree root payload.
pub const REFCOUNT_TREE_ROOT_MAGIC: u32 = 0x5245_4652; // "REFR"
/// Version of the refcount tree root payload.
pub const REFCOUNT_TREE_ROOT_VERSION: u32 = 1;
/// Number of refcount records a leaf holds (`4028 / 24`, the
/// encrypted-metadata plaintext capacity; see
/// [`ALLOC_LEAF_RECORDS`]). `16 + 167 * 24 = 4024` keeps the
/// single-block prefix form in capacity as well.
pub const REFCOUNT_LEAF_RECORDS: usize = 167;

/// Metadata block type: backref tree ROOT (Stage E scaling).
pub const BLOCK_TYPE_BACKREF_TREE_ROOT: u32 = 26;

/// Metadata block type: backref tree LEAF (Stage E scaling).
pub const BLOCK_TYPE_BACKREF_TREE_LEAF: u32 = 27;

/// Magic of the backref tree root payload.
pub const BACKREF_TREE_ROOT_MAGIC: u32 = 0x4241_434b; // "BACK"
/// Version of the backref tree root payload.
pub const BACKREF_TREE_ROOT_VERSION: u32 = 1;
/// Number of backref records a leaf holds (`4028 / 40`, the
/// encrypted-metadata plaintext capacity; see
/// [`ALLOC_LEAF_RECORDS`]). `16 + 100 * 40 = 4016` keeps the
/// single-block prefix form in capacity as well.
pub const BACKREF_LEAF_RECORDS: usize = 100;

/// Metadata block type: Hxblob index tree ROOT (Phase-2 packages).
///
/// The Hxblob index (hash -> object) is a two-level tree once it
/// grows past a single block: the root carries
/// `magic + version + leaf_count + leaf_lbas[]` like the other
/// multi-block trees, and each leaf holds up to
/// [`HXBLOB_LEAF_RECORDS`] 92-byte index records. Capacity:
/// 44 * 44 = 1936 blobs per volume.
pub const BLOCK_TYPE_HXBLOB_INDEX_TREE_ROOT: u32 = 28;

/// Metadata block type: Hxblob index tree LEAF.
///
/// A leaf holds `count(4)` followed by up to [`HXBLOB_LEAF_RECORDS`]
/// 92-byte records (hash, object_id, size, merkle_root,
/// merkle_tree_lba, flags), with the same wire layout as the
/// single-block Hxblob index.
pub const BLOCK_TYPE_HXBLOB_INDEX_TREE_LEAF: u32 = 29;

/// Metadata block type (HxFS v9): universal multi-level B+-tree INTERNAL node.
///
/// Payload layout: `magic(4) = "BTIN" + version(4) = 1 + tree_kind(2) +
/// level(2) + key_count(4) + keys[key_count](u64 LE) + child_lbas[key_count + 1](u64 LE)`.
pub const BLOCK_TYPE_BTREE_INTERNAL: u32 = 34;
/// Metadata block type (HxFS v9): multi-level object tree ROOT.
pub const BLOCK_TYPE_OBJECT_TREE_ROOT: u32 = 35;
/// Metadata block type (HxFS v9): multi-level object tree LEAF.
pub const BLOCK_TYPE_OBJECT_TREE_LEAF: u32 = 36;
/// Metadata block type (HxFS v9): multi-level quota tree ROOT.
pub const BLOCK_TYPE_QUOTA_TREE_ROOT: u32 = 37;
/// Metadata block type (HxFS v9): multi-level quota tree LEAF.
pub const BLOCK_TYPE_QUOTA_TREE_LEAF: u32 = 38;

/// Magic bytes for [`BLOCK_TYPE_BTREE_INTERNAL`] payloads (`"BTIN"` LE).
pub const BTREE_INTERNAL_MAGIC: u32 = 0x4254_494E;
/// Wire version for [`BLOCK_TYPE_BTREE_INTERNAL`] payloads.
pub const BTREE_INTERNAL_VERSION: u32 = 1;
/// Maximum separator keys carried in one 4056-byte `BTIN` internal payload
/// (`16 + 250 * 8 + 251 * 8 = 4024` bytes).
pub const BTREE_INTERNAL_MAX_KEYS: usize = 250;
/// `BTIN` tree-kind identifier: object table.
pub const BTREE_TREE_KIND_OBJECT: u16 = 1;
/// `BTIN` tree-kind identifier: extent tree.
pub const BTREE_TREE_KIND_EXTENT: u16 = 2;
/// `BTIN` tree-kind identifier: quota tree.
pub const BTREE_TREE_KIND_QUOTA: u16 = 3;
/// `BTIN` tree-kind identifier: allocation tree.
pub const BTREE_TREE_KIND_ALLOC: u16 = 4;
/// `BTIN` tree-kind identifier: refcount tree.
pub const BTREE_TREE_KIND_REFCOUNT: u16 = 5;
/// `BTIN` tree-kind identifier: backref tree.
pub const BTREE_TREE_KIND_BACKREF: u16 = 6;

/// Magic of the Hxblob index tree root payload.
pub const HXBLOB_TREE_ROOT_MAGIC: u32 = 0x4842_4c42; // "HBLB"
/// Version of the Hxblob index tree root payload.
pub const HXBLOB_TREE_ROOT_VERSION: u32 = 1;
/// Number of 96-byte v7 index records a leaf holds (`(4056 - 4) / 96`).
pub const HXBLOB_LEAF_RECORDS: usize = 42;
/// Number of 92-byte v6 index records a legacy leaf held.
pub const LEGACY_HXBLOB_LEAF_RECORDS: usize = 44;
/// Wire size of one v7 Hxblob index record:
/// `hash(32) + object_id(8) + size(8) + merkle_root(32) +
/// merkle_tree_lba(8) + refcount(4) + flags(4)`.
pub const HXBLOB_RECORD_BYTES: usize = 96;
/// Wire size of one legacy v6 Hxblob index record (no refcount).
pub const LEGACY_HXBLOB_RECORD_BYTES: usize = 92;
/// Maximum Hxblob objects per volume (one root + leaves).
pub const HXBLOB_TREE_MAX_RECORDS: usize = HXBLOB_LEAF_RECORDS * HXBLOB_LEAF_RECORDS;

/// Incompatible feature: v2 root-store state and feature flags are present.
pub const FEATURE_INCOMPAT_V2_ROOT_STORE: u64 = 1 << 0;
/// Incompatible feature: journal replay records may be required before mount.
pub const FEATURE_INCOMPAT_MUTABLE_JOURNAL: u64 = 1 << 1;
/// Incompatible feature: v3 persistent storage policy tree roots are present.
pub const FEATURE_INCOMPAT_V3_STORAGE_TREES: u64 = 1 << 2;
/// Incompatible feature: allocator charges enforce persistent quota records.
pub const FEATURE_INCOMPAT_QUOTA_ENFORCEMENT: u64 = 1 << 3;
/// Incompatible feature: v4 encryption/compression/Hxblob roots are present.
pub const FEATURE_INCOMPAT_V4_POLICY_AND_BLOB_TREES: u64 = 1 << 4;
/// Incompatible feature: Hxblob write-once index records may be present.
pub const FEATURE_INCOMPAT_HXBLOB_INDEX: u64 = 1 << 5;
/// Incompatible feature: v5 virtual-volume/GPT topology roots are present.
pub const FEATURE_INCOMPAT_V5_VOLUME_TOPOLOGY: u64 = 1 << 6;
/// Incompatible features required by a legacy v6 image.
pub const LEGACY_BASE_INCOMPAT_FEATURES: u64 = FEATURE_INCOMPAT_V2_ROOT_STORE
    | FEATURE_INCOMPAT_MUTABLE_JOURNAL
    | FEATURE_INCOMPAT_V3_STORAGE_TREES
    | FEATURE_INCOMPAT_V4_POLICY_AND_BLOB_TREES
    | FEATURE_INCOMPAT_V5_VOLUME_TOPOLOGY
    | FEATURE_INCOMPAT_V6_POLICY_TABLES_AND_GENERATION;
/// Incompatible feature: policy roots are authoritative and extent records
/// carry a full 64-bit generation.
pub const FEATURE_INCOMPAT_V6_POLICY_TABLES_AND_GENERATION: u64 = 1 << 8;
/// Incompatible features required for a normal v6 mutable HxFS image.
pub const BASE_INCOMPAT_FEATURES: u64 =
    LEGACY_BASE_INCOMPAT_FEATURES | FEATURE_INCOMPAT_V6_POLICY_TABLES_AND_GENERATION;
/// Incompatible feature: v6 encrypted metadata blocks are present.
/// A v5 reader that does not know this feature must reject the
/// volume with [`HxfsError::UnsupportedFormat`] rather than try
/// to mount it, because a v6 block is structurally different
/// (encrypted payload) and a v5 reader would either panic on a
/// `BadChecksum` or silently return garbage. Set by the
/// Stage B.1 fixed writer when the volume's
/// `encryption_policy_id != 0`.
pub const FEATURE_INCOMPAT_V6_ENCRYPTED_METADATA: u64 = 1 << 7;
/// Reserved incompatible feature bit for the staged HxFS v8 layout:
/// multi-block HxC `SEK1` seek tables, prefix-compressed directory leaves,
/// and per-volume/per-object compression dictionary descriptors.
/// (`FORMAT_VERSION` remains `7` until the owner-approved v8 cutover; see
/// `docs/design/HXFS_V8_HXC.md`.)
pub const FEATURE_INCOMPAT_V8_HXC_SEEK_DIR: u64 = 1 << 9;
/// Reserved read-only-compatible feature bit for the optional plaintext
/// data-checksum side tree in HxFS v8 (`docs/design/HXFS_V8_HXC.md`).
pub const FEATURE_RO_COMPAT_CHECKSUM_TREE: u64 = 1 << 0;
/// Incompatible feature bit for the HxFS v9 multi-level B+-tree (`BTIN`
/// internal nodes for height >= 3 object/extent/quota/storage trees).
pub const FEATURE_INCOMPAT_V9_MULTILEVEL_BTREE: u64 = 1 << 10;
/// Target linear format version for the staged HxFS v8 specification.
pub const V8_TARGET_FORMAT_VERSION: u32 = 8;
/// Target linear format version for HxFS v9.
pub const V9_TARGET_FORMAT_VERSION: u32 = 9;
/// Incompatible features supported by this implementation.
pub const SUPPORTED_INCOMPAT_FEATURES: u64 = BASE_INCOMPAT_FEATURES
    | FEATURE_INCOMPAT_QUOTA_ENFORCEMENT
    | FEATURE_INCOMPAT_HXBLOB_INDEX
    | FEATURE_INCOMPAT_V6_ENCRYPTED_METADATA
    | FEATURE_INCOMPAT_V6_POLICY_TABLES_AND_GENERATION
    | FEATURE_INCOMPAT_V8_HXC_SEEK_DIR
    | FEATURE_INCOMPAT_V9_MULTILEVEL_BTREE;
/// Compatible features supported by this implementation.
pub const SUPPORTED_COMPAT_FEATURES: u64 = 0;
/// Read-only-compatible features supported by this implementation.
pub const SUPPORTED_RO_COMPAT_FEATURES: u64 = FEATURE_RO_COMPAT_CHECKSUM_TREE;

/// Root-store state: clean checkpoint, no journal replay required.
pub const ROOT_STATE_CLEAN: u32 = 1;
/// Root-store state: valid checkpoint plus journal range that must be replayed.
pub const ROOT_STATE_RECOVERING: u32 = 2;

/// Journal record flag: replay this record last to publish the final clean
/// superblock/root-store block.
pub const JOURNAL_RECORD_FLAG_FINAL_SUPERBLOCK: u32 = 1 << 0;

/// Object type: regular file.
pub const OBJECT_TYPE_FILE: u32 = 1;
/// Object type: directory.
pub const OBJECT_TYPE_DIRECTORY: u32 = 2;
/// Object type: path-level symbolic link.
pub const OBJECT_TYPE_SYMLINK: u32 = 3;
/// Object type: BlobFS-compatible Hxblob view root.
pub const OBJECT_TYPE_BLOB_VIEW: u32 = 4;

/// Volume flag: system/boot-selected volume.
pub const VOLUME_FLAG_SYSTEM: u32 = 1 << 0;
/// Volume flag: encrypted volume. Stage G parser rejects it after parsing the
/// policy id because actual key handling is out of scope.
pub const VOLUME_FLAG_ENCRYPTED: u32 = 1 << 1;
/// Volume flag: Hxblob immutable package volume.
pub const VOLUME_FLAG_HXBLOB: u32 = 1 << 2;

/// File extent flag: sparse hole.
pub const EXTENT_FLAG_HOLE: u32 = 1 << 0;
/// File extent flag: preallocated/reserved extent.
pub const EXTENT_FLAG_PREALLOCATED: u32 = 1 << 1;

/// Extent flag: the extent carries a compression descriptor.
///
/// Set on v2 extent-table records whose on-disk block is the
/// compressed payload (optionally inside the encrypted envelope).
/// The record's `compressed_algorithm` / `compressed_bytes` /
/// `payload_crc32c` fields describe the payload; the read path
/// verifies the CRC32C after decoding so bit-rot in a compressed
/// extent surfaces as `CompressionError::BadChecksum` rather than
/// garbage bytes.
pub const EXTENT_FLAG_COMPRESSED: u32 = 1 << 2;

/// Extent flag: one logical block stored across two physical slots.
///
/// The encrypted envelope (`nonce(12) + ciphertext(4028) + tag(16)`)
/// holds at most 4028 plaintext bytes, but an incompressible full
/// 4 KiB block must be stored verbatim. A two-slot extent stores it
/// as two envelopes: slot 0 at `physical_block` carries the first
/// 4028 bytes, slot 1 at `physical_block + 1` carries the remaining
/// 68 bytes (padded). The record's `block_count` is 2 and the
/// compression descriptor is zero (no compression). The read path
/// decrypts both slots and concatenates them. Only produced on
/// encrypted volumes (a plain volume stores the block verbatim in
/// one slot); a two-slot record on a volume without a key is
/// rejected with `BadTree`.
pub const EXTENT_FLAG_MULTI_SLOT: u32 = 1 << 3;

/// Stable UUID/GUID bytes.
pub type Uuid = [u8; 16];

/// Every metadata block starts with this fixed header. The checksum field is a
/// CRC32C over the whole 4 KiB block with bytes `32..36` zeroed.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct BlockHeader {
    /// Block type id.
    pub block_type: u32,
    /// On-disk type version.
    pub type_version: u16,
    /// Header size in bytes.
    pub header_bytes: u16,
    /// Transaction/checkpoint generation.
    pub generation: u64,
    /// Owner id (volume/object/tree specific).
    pub owner_id: u64,
    /// Logical block address this metadata block expects to occupy.
    pub self_lba: u64,
    /// CRC32C checksum over the whole block with this field zeroed.
    pub crc32c: u32,
    /// Payload bytes after the header.
    pub payload_bytes: u32,
}

/// Decoded superblock/root-store record.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Superblock {
    /// Hxfs format GUID.
    pub format_guid: Uuid,
    /// Linear format version.
    pub format_version: u32,
    /// Stable type system version.
    pub type_system_version: u32,
    /// Filesystem instance UUID.
    pub instance_uuid: Uuid,
    /// Published sequence number.
    pub sequence_number: u64,
    /// Block size.
    pub block_size: u32,
    /// Primary checkpoint LBA.
    pub checkpoint_lba: u64,
    /// Backup checkpoint LBA, if known.
    pub backup_checkpoint_lba: u64,
    /// Journal start LBA (`0` means clean/no replay needed for Stage G).
    pub journal_start_lba: u64,
    /// Journal end LBA, exclusive.
    pub journal_end_lba: u64,
    /// Compatible feature bits.
    pub compatible_features: u64,
    /// Read-only-compatible feature bits.
    pub ro_compatible_features: u64,
    /// Incompatible feature bits.
    pub incompatible_features: u64,
    /// Root-store state, one of [`ROOT_STATE_CLEAN`] or [`ROOT_STATE_RECOVERING`].
    pub root_state: u32,
    /// Reserved root-store flags. Must be zero until defined.
    pub root_flags: u32,
}

/// Decoded journal replay record.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct JournalRecord {
    /// Transaction sequence number.
    pub sequence_number: u64,
    /// Zero-based record index.
    pub record_index: u32,
    /// Total records in this journal range.
    pub record_count: u32,
    /// LBA to rewrite during replay.
    pub target_lba: u64,
    /// LBA of the full 4 KiB data-copy block.
    pub data_lba: u64,
    /// CRC32C over the full 4 KiB data-copy block.
    pub data_crc32c: u32,
    /// Journal record flags.
    pub flags: u32,
    /// Checkpoint LBA that will be published by the final clean superblock.
    pub final_checkpoint_lba: u64,
}

/// Decoded checkpoint record.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Checkpoint {
    /// Checkpoint sequence number.
    pub sequence_number: u64,
    /// Volume table root LBA.
    pub volume_table_lba: u64,
    /// Number of volume descriptors in the table.
    pub volume_count: u32,
    /// Boot/system volume UUID found by boot metadata.
    pub system_volume_uuid: Uuid,
    /// Allocation tree root LBA, or zero if absent.
    pub allocation_tree_lba: u64,
    /// Refcount tree root LBA, or zero if absent.
    pub refcount_tree_lba: u64,
    /// Backref tree root LBA, or zero if absent.
    pub backref_tree_lba: u64,
    /// Quota tree root LBA, or zero if absent.
    pub quota_tree_lba: u64,
    /// Encryption policy tree root LBA, or zero if absent.
    pub encryption_policy_tree_lba: u64,
    /// Compression policy tree root LBA, or zero if absent.
    pub compression_policy_tree_lba: u64,
    /// Hxblob index tree root LBA, or zero if absent.
    pub hxblob_index_tree_lba: u64,
    /// Hxblob Merkle metadata tree root LBA, or zero if absent.
    pub hxblob_merkle_tree_lba: u64,
    /// Virtual-volume topology tree root LBA, or zero if absent.
    pub virtual_volume_tree_lba: u64,
    /// GPT cooperation summary root LBA, or zero if absent.
    pub gpt_summary_lba: u64,
    /// Installed layout manifest root LBA, or zero if absent.
    pub install_manifest_lba: u64,
}

/// Decoded volume descriptor.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct VolumeDescriptor {
    /// Volume UUID.
    pub uuid: Uuid,
    /// Root object id.
    pub root_object_id: u64,
    /// Object table root LBA.
    pub object_table_lba: u64,
    /// Number of object descriptors.
    pub object_count: u32,
    /// Volume flags.
    pub flags: u32,
    /// Encryption policy id.
    pub encryption_policy_id: u32,
    /// Compression policy id.
    pub compression_policy_id: u32,
    /// Physical-byte quota.
    pub quota_physical_bytes: u64,
    /// Object-count quota.
    pub quota_objects: u64,
}

/// Decoded object descriptor.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ObjectDescriptor {
    /// Object id.
    pub object_id: u64,
    /// Stable object type id.
    pub object_type: u32,
    /// Object type schema version.
    pub type_version: u32,
    /// File/directory logical size in bytes.
    pub size: u64,
    /// Modified time, Unix nanoseconds.
    pub modified_unix_ns: i64,
    /// Encryption policy id.
    pub encryption_policy_id: u32,
    /// Compression policy id.
    pub compression_policy_id: u32,
    /// Tree/inline-data LBA. Meaning depends on object type.
    pub tree_lba: u64,
    /// Entry or extent count.
    pub record_count: u32,
    /// Object flags.
    pub flags: u32,
}

/// Decoded directory entry.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct DirectoryEntry<'a> {
    /// Target object id.
    pub object_id: u64,
    /// UTF-8 name bytes. For a v5 plaintext dirent this is the
    /// name straight off disk; for a v6 encrypted dirent the
    /// caller has decrypted the body into a stack buffer and
    /// the borrow here points at that buffer. The lifetime is
    /// tied to the caller's scratch buffer, not to the disk
    /// block.
    pub name: &'a str,
}

/// Decoded file extent.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ExtentRecord {
    /// Logical file block.
    pub logical_block: u64,
    /// Physical filesystem block.
    pub physical_block: u64,
    /// Number of 4 KiB blocks.
    pub block_count: u32,
    /// Extent flags.
    pub flags: u32,
    /// How many times this physical block has been handed out.
    ///
    /// Mixed into the AES-GCM nonce and AAD for the extent's data
    /// block, so re-allocating a freed block produces a different
    /// (key, nonce) pair than its previous tenant did. Without this
    /// the allocator could not reuse a block on an encrypted volume
    /// at all: a repeated GCM nonce leaks the XOR of the two
    /// plaintexts and the GHASH authentication key.
    ///
    /// `0` means "first tenancy", which is what every extent written
    /// before this field existed implicitly used, so v1 and v2
    /// records without it decrypt unchanged.
    pub generation: u64,
}

/// Lightweight directory handle for the read-only prototype.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct DirectoryHandle {
    /// Directory object id.
    pub object_id: u64,
}

/// Lightweight file handle for the read-only prototype.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct FileHandle {
    /// File object id.
    pub object_id: u64,
    /// File size in bytes.
    pub size: u64,
}
