//! AES-256-GCM for sensitive hive branches.
//!
//! Only AES-GCM ships in v1 (per design decision). Compile-time layout
//! obfuscation, decoy nodes and dynamic hot-slot relocation are
//! documented as future work in `docs/HIVE_SECURITY_FUTURE.md` and are
//! deliberately NOT implemented here — see that doc before adding them.
//!
//! Wire format for an encrypted value: `nonce(12) || ciphertext || tag(16)`.
//! AAD binds `(hive_path, generation)` so a ciphertext cannot be transplanted
//! to another path or an older generation. Keys come from the `@caps`
//! context (on HuesOS: `key-broker`; on Windows/Linux: caller-supplied
//! 32-byte key file / env). This module never generates or stores keys.

use alloc::vec::Vec;

use crate::error::{HiveError, Result};
use crate::format::KEY_LEN;
#[cfg(feature = "crypto")]
use crate::format::{NONCE_LEN, TAG_LEN};

#[cfg(feature = "crypto")]
use aes_gcm::aead::{Aead, KeyInit, Payload};
#[cfg(feature = "crypto")]
use aes_gcm::{Aes256Gcm, Key, Nonce};

/// Encrypt `plaintext` under `key` (32 bytes). `aad` is bound into the tag.
/// Returns `nonce||ct||tag`.
///
/// **Security note (deterministic AEAD tradeoff):** the nonce is derived
/// deterministically from `(key, aad, plaintext_len, plaintext)` via BLAKE2b
/// so callers without an RNG cannot accidentally reuse a zero nonce. However,
/// encrypting the *same* plaintext under the *same* `(key, aad)` twice will
/// produce identical ciphertext, leaking equality across writes. Callers must
/// include a monotonic generation/sequence number in `aad` (via [`build_aad`]),
/// or supply a fresh CSPRNG nonce via [`encrypt_with_nonce`].
#[cfg(feature = "crypto")]
pub fn encrypt(key: &[u8; KEY_LEN], aad: &[u8], plaintext: &[u8]) -> Result<Vec<u8>> {
    let mut nonce = [0u8; NONCE_LEN];
    let mut h = huesos_blake2::Blake2b512::new();
    h.update(b"hive-gcm-nonce-v1");
    h.update(key);
    h.update(aad);
    h.update(&(plaintext.len() as u64).to_le_bytes());
    h.update(plaintext);
    let full = h.finalize();
    nonce.copy_from_slice(&full[..NONCE_LEN]);
    encrypt_with_nonce(key, aad, &nonce, plaintext)
}

/// Encrypt with an explicit 12-byte nonce (caller supplies uniqueness).
#[cfg(feature = "crypto")]
pub fn encrypt_with_nonce(
    key: &[u8; KEY_LEN],
    aad: &[u8],
    nonce: &[u8; NONCE_LEN],
    plaintext: &[u8],
) -> Result<Vec<u8>> {
    let cipher = Aes256Gcm::new(Key::<Aes256Gcm>::from_slice(key));
    let ct = cipher
        .encrypt(
            Nonce::from_slice(nonce),
            Payload {
                msg: plaintext,
                aad,
            },
        )
        .map_err(|_| HiveError::Crypto)?;
    let mut out = Vec::with_capacity(NONCE_LEN + ct.len());
    out.extend_from_slice(nonce);
    out.extend_from_slice(&ct);
    Ok(out)
}

/// Decrypt `nonce||ct||tag` under `key` with `aad`. Tag mismatch -> [`HiveError::Crypto`].
#[cfg(feature = "crypto")]
pub fn decrypt(key: &[u8; KEY_LEN], aad: &[u8], blob: &[u8]) -> Result<Vec<u8>> {
    if blob.len() < NONCE_LEN + TAG_LEN {
        return Err(HiveError::Crypto);
    }
    let (nonce, ct) = blob.split_at(NONCE_LEN);
    let cipher = Aes256Gcm::new(Key::<Aes256Gcm>::from_slice(key));
    cipher
        .decrypt(Nonce::from_slice(nonce), Payload { msg: ct, aad })
        .map_err(|_| HiveError::Crypto)
}

/// Decrypt `ct||tag` with an explicit 12-byte nonce (the nonce is supplied by
/// the caller's discipline, not read from the blob — see
/// `security::decrypt_sequenced`).
#[cfg(feature = "crypto")]
pub fn decrypt_with_nonce(
    key: &[u8; KEY_LEN],
    aad: &[u8],
    nonce: &[u8; NONCE_LEN],
    blob: &[u8],
) -> Result<Vec<u8>> {
    let cipher = Aes256Gcm::new(Key::<Aes256Gcm>::from_slice(key));
    cipher
        .decrypt(Nonce::from_slice(nonce), Payload { msg: blob, aad })
        .map_err(|_| HiveError::Crypto)
}

/// Without the `crypto` feature, encryption is unavailable (fail closed).
#[cfg(not(feature = "crypto"))]
pub fn encrypt(_key: &[u8; KEY_LEN], _aad: &[u8], _plaintext: &[u8]) -> Result<Vec<u8>> {
    Err(HiveError::Crypto)
}

#[cfg(not(feature = "crypto"))]
pub fn decrypt(_key: &[u8; KEY_LEN], _aad: &[u8], _blob: &[u8]) -> Result<Vec<u8>> {
    Err(HiveError::Crypto)
}

/// Build AAD for a hive path + generation.
pub fn build_aad(path: &str, generation: u64) -> Vec<u8> {
    let mut aad = Vec::with_capacity(path.len() + 8);
    aad.extend_from_slice(path.as_bytes());
    aad.extend_from_slice(&generation.to_le_bytes());
    aad
}

#[cfg(test)]
mod tests {
    #[cfg(feature = "crypto")]
    use super::*;

    #[test]
    #[cfg(feature = "crypto")]
    fn roundtrip() {
        let key = [7u8; KEY_LEN];
        let aad = build_aad("/services/wlan/profiles/home/psk", 3);
        let blob = match encrypt(&key, &aad, b"secret-psk") {
            Ok(b) => b,
            Err(_) => return,
        };
        match decrypt(&key, &aad, &blob) {
            Ok(pt) => assert_eq!(pt, b"secret-psk"),
            Err(_) => assert!(false),
        }
        // Wrong AAD must fail.
        assert!(decrypt(&key, b"other", &blob).is_err());
        // Wrong key must fail.
        assert!(decrypt(&[9u8; KEY_LEN], &aad, &blob).is_err());
    }
}
