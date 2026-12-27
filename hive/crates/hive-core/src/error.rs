//! Error types for HIVE.

use alloc::string::String;
use hive_reader::ReadError;

/// All HIVE failures. No panics on malformed input — every parse/lookup
/// path returns one of these so `hived` and drivers fail closed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HiveError {
    /// Bad magic / truncated file.
    BadMagic,
    /// Unsupported format version.
    UnsupportedVersion(u32),
    /// Offset/length out of bounds or integer overflow.
    OutOfBounds,
    /// Path not found.
    NotFound,
    /// Path exists but is a directory where a value was expected (or vice versa),
    /// or invalid UTF-8 where UTF-8 is required.
    TypeMismatch,
    /// Malformed `.hrl` / modified-JSON source.
    Parse(String),
    /// `.hrl` type error.
    TypeError(String),
    /// `.hrl` ownership violation (linear/affine handle misuse).
    Ownership(String),
    /// AES-GCM failure (bad key, bad tag, bad nonce).
    Crypto,
    /// Encrypted value but no key supplied.
    NoKey,
    /// Commit graph or snapshot corruption (bad hash chain/DAG, bad Merkle root, duplicate entry).
    CorruptGraph,
    /// Rollback target not found.
    NoSuchCommit,
    /// Request line exceeded `MAX_LINE_BYTES`.
    LineTooLong,
    /// Persistence failed; mutating operation was rolled back in memory.
    PersistFailed(String),
    /// IO error (std feature only, stringified).
    Io(String),
    /// Watch/transport error.
    Transport(String),
}

impl From<ReadError> for HiveError {
    fn from(err: ReadError) -> Self {
        match err {
            ReadError::BadMagic => HiveError::BadMagic,
            ReadError::UnsupportedVersion(v) => HiveError::UnsupportedVersion(v),
            ReadError::OutOfBounds => HiveError::OutOfBounds,
            ReadError::NotFound => HiveError::NotFound,
            ReadError::TypeMismatch => HiveError::TypeMismatch,
            ReadError::CorruptGraph => HiveError::CorruptGraph,
        }
    }
}

impl core::fmt::Display for HiveError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            HiveError::BadMagic => write!(f, "bad .hcr magic"),
            HiveError::UnsupportedVersion(v) => write!(f, "unsupported .hcr version {v}"),
            HiveError::OutOfBounds => write!(f, "offset out of bounds"),
            HiveError::NotFound => write!(f, "path not found"),
            HiveError::TypeMismatch => write!(f, "type mismatch"),
            HiveError::Parse(m) => write!(f, "parse error: {m}"),
            HiveError::TypeError(m) => write!(f, "type error: {m}"),
            HiveError::Ownership(m) => write!(f, "ownership error: {m}"),
            HiveError::Crypto => write!(f, "AES-GCM failure"),
            HiveError::NoKey => write!(f, "encrypted value requires a key"),
            HiveError::CorruptGraph => write!(f, "corrupt commit graph"),
            HiveError::NoSuchCommit => write!(f, "no such commit"),
            HiveError::LineTooLong => write!(f, "line too long"),
            HiveError::PersistFailed(m) => write!(f, "persist failed: {m}"),
            HiveError::Io(m) => write!(f, "io: {m}"),
            HiveError::Transport(m) => write!(f, "transport: {m}"),
        }
    }
}

#[cfg(feature = "std")]
impl std::error::Error for HiveError {}

pub type Result<T> = core::result::Result<T, HiveError>;
