//! Error types for HIVE.

use alloc::string::String;

/// All HIVE failures. No panics on malformed input — every parse/lookup
/// path returns one of these so `hived` and drivers fail closed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HiveError {
    /// Bad magic / truncated file.
    BadMagic,
    /// Unsupported format version.
    UnsupportedVersion(u32),
    /// Offset/length out of bounds.
    OutOfBounds,
    /// Path not found.
    NotFound,
    /// Path exists but is a directory where a value was expected (or vice versa).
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
    /// Commit graph corruption (bad hash chain, missing parent).
    CorruptGraph,
    /// Rollback target not found.
    NoSuchCommit,
    /// IO error (std feature only, stringified).
    Io(String),
    /// Watch/transport error.
    Transport(String),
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
            HiveError::Io(m) => write!(f, "io: {m}"),
            HiveError::Transport(m) => write!(f, "transport: {m}"),
        }
    }
}

#[cfg(feature = "std")]
impl std::error::Error for HiveError {}

pub type Result<T> = core::result::Result<T, HiveError>;
