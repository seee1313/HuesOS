//! Re-exports `.hcr` v1 format types from [`hive_reader`] plus BLAKE2b-512 helper.

pub use hive_reader::format::*;

/// Blake2b-512 truncated to 32 bytes (commit / Merkle hashes).
pub fn hash32(data: &[u8]) -> [u8; HASH_LEN] {
    let full = crate::blake2b::blake2b512(data);
    let mut out = [0u8; HASH_LEN];
    out.copy_from_slice(&full[..HASH_LEN]);
    out
}
