//! Shared AAD builder for encrypted hive values.
//!
//! Note: `hive-core` itself has zero external dependencies so the standalone
//! `hive/` workspace builds cleanly offline and via `cargo install`. Actual
//! AES-256-GCM encryption/decryption lives behind the optional `crypto` feature
//! of `huesos-hive`.

use alloc::vec::Vec;

/// Build AAD binding `(path, generation)` so ciphertext cannot be transplanted
/// to a different hive path or generation.
pub fn build_aad(path: &str, generation: u64) -> Vec<u8> {
    let mut aad = Vec::with_capacity(path.len() + 8);
    aad.extend_from_slice(path.as_bytes());
    aad.extend_from_slice(&generation.to_le_bytes());
    aad
}
