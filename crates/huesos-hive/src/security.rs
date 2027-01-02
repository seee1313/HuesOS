//! Hive Security v2: signed commit graph, per-directory DEK wrapping, and
//! sequenced-nonce discipline.
//!
//! Three primitives that close the v1 gaps documented in
//! `docs/HIVE_SECURITY_FUTURE.md` (see `docs/design/ADR_HIVE_SECURITY_V2.md`):
//!
//! 1. **Ed25519-signed commit graph.** Every commit hash is signed with a
//!    domain-separated message (`hive-commit-sig-v1 || key_id_le || hash`) so
//!    a reader can verify provenance without any shared secret. Signatures
//!    travel in the trailing `.hcr` section gated by `FLAG_SIGNED_COMMITS`;
//!    `hive-core` carries them as opaque bytes, this module does the crypto.
//! 2. **Per-directory DEK wrapping.** A master key (on HuesOS: the
//!    `key-broker`) derives a per-directory key via HKDF-SHA256 and wraps a
//!    random 32-byte DEK with AES-256-GCM bound to the directory path.
//! 3. **Sequenced-nonce discipline.** Per-generation keys come from HKDF over
//!    `(master, generation, purpose)`; the 96-bit nonce is a deterministic
//!    HKDF expansion over `(key, path, seq)` and the AAD binds
//!    `path || generation || seq`, so nonce uniqueness reduces to a
//!    monotonic per-path sequence number and ciphertexts cannot be
//!    transplanted across paths, generations, or sequence slots.
//!
//! Everything here is `#![forbid(unsafe_code)]` (crate level), `no_std` +
//! `alloc`, and panic-free on hostile input: malformed keys, tags, and
//! sections return `Err` instead of aborting. Asymmetric recipient sealing
//! (X25519) stays deferred — it needs a new dependency and is tracked in the
//! ADR as a follow-up.

use alloc::vec::Vec;

use ed25519_dalek::{Signature as EdSignature, Signer, SigningKey, VerifyingKey};
use hkdf::Hkdf;
use sha2::Sha256;

use crate::commit::HiveFile;
use crate::crypto::{decrypt, decrypt_with_nonce, encrypt, encrypt_with_nonce};
use crate::error::{HiveError, Result};
use crate::format::{CommitSig, KEY_LEN, NONCE_LEN};

/// Domain separator for commit signatures.
pub const SIG_DOMAIN: &[u8] = b"hive-commit-sig-v1";
/// Length of the signed message: `SIG_DOMAIN (18) || key_id (8) || hash (32)`.
pub const SIG_MSG_LEN: usize = 18 + 8 + 32;

/// Build the domain-separated message signed for one commit:
/// `hive-commit-sig-v1 || key_id_le || commit.hash`.
pub fn commit_sig_message(key_id: u64, commit_hash: &[u8; 32]) -> [u8; SIG_MSG_LEN] {
    let mut msg = [0u8; SIG_MSG_LEN];
    msg[..SIG_DOMAIN.len()].copy_from_slice(SIG_DOMAIN);
    let kid_off = SIG_DOMAIN.len();
    msg[kid_off..kid_off + 8].copy_from_slice(&key_id.to_le_bytes());
    msg[kid_off + 8..].copy_from_slice(commit_hash);
    msg
}

/// Sign every commit in `file`, in commit order, with the Ed25519 seed.
///
/// `key_id` is a signer-chosen tag recorded next to each signature; the
/// verifier maps it to a public key, which allows key rotation without a
/// format change. The returned vector is ready for
/// [`HiveFile::attach_signatures`] (same length as `file.commits`).
pub fn sign_chain(file: &HiveFile, seed: &[u8; 32], key_id: u64) -> Result<Vec<CommitSig>> {
    let signing_key = SigningKey::from_bytes(seed);
    let mut sigs = Vec::with_capacity(file.commits.len());
    for commit in &file.commits {
        let msg = commit_sig_message(key_id, &commit.hash);
        let sig = signing_key.sign(&msg);
        sigs.push(CommitSig {
            key_id,
            signature: sig.to_bytes(),
        });
    }
    Ok(sigs)
}

/// Result of verifying a signed commit chain.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ChainReport {
    /// Number of commits in the file.
    pub total: u32,
    /// How many leading commits verified before the first failure (or all).
    pub verified: u32,
    /// Index of the first commit that failed verification, if any.
    pub failed_at: Option<u32>,
}

impl ChainReport {
    /// True when every commit verified.
    pub fn ok(&self) -> bool {
        self.failed_at.is_none() && self.verified == self.total
    }
}

fn verify_one(pubkey: &[u8; 32], sig: &CommitSig, commit_hash: &[u8; 32]) -> bool {
    let Ok(vk) = VerifyingKey::from_bytes(pubkey) else {
        return false;
    };
    let Ok(ed_sig) = EdSignature::from_slice(&sig.signature) else {
        return false;
    };
    let msg = commit_sig_message(sig.key_id, commit_hash);
    vk.verify_strict(&msg, &ed_sig).is_ok()
}

/// Verify the attached signature section against a key lookup.
///
/// `key_for` maps a recorded `key_id` to the 32-byte Ed25519 public key;
/// returning `None` fails that commit (unknown signer). Verification stops at
/// the first bad commit and reports it. Returns [`HiveError::CorruptGraph`]
/// when the file carries no signature section at all (unsigned image).
pub fn verify_chain(
    file: &HiveFile,
    key_for: &dyn Fn(u64) -> Option<[u8; 32]>,
) -> Result<ChainReport> {
    let sigs = file.signatures().ok_or(HiveError::CorruptGraph)?;
    if sigs.len() != file.commits.len() {
        return Err(HiveError::CorruptGraph);
    }
    let mut report = ChainReport {
        total: file.commits.len() as u32,
        verified: 0,
        failed_at: None,
    };
    for (i, (commit, sig)) in file.commits.iter().zip(sigs.iter()).enumerate() {
        let ok = match key_for(sig.key_id) {
            Some(pk) => verify_one(&pk, sig, &commit.hash),
            None => false,
        };
        if ok {
            report.verified += 1;
        } else {
            report.failed_at = Some(i as u32);
            break;
        }
    }
    Ok(report)
}

/// Convenience wrapper for single-signer hives: one `key_id` → one public key.
pub fn verify_chain_with_key(
    file: &HiveFile,
    key_id: u64,
    pubkey: &[u8; 32],
) -> Result<ChainReport> {
    verify_chain(file, &|kid| {
        if kid == key_id {
            Some(*pubkey)
        } else {
            None
        }
    })
}

fn hkdf_expand(ikm: &[u8], salt: Option<&[u8]>, info: &[u8], out: &mut [u8]) -> Result<()> {
    let hk = Hkdf::<Sha256>::new(salt, ikm);
    hk.expand(info, out).map_err(|_| HiveError::Crypto)
}

/// Derive the per-directory key-encryption key from a master key.
///
/// `HKDF-SHA256(salt = "hive-dir-v1", ikm = master, info = "hive-dir-key-v1" || dir_path)`.
/// The path is bound into the derivation, so the same master key yields an
/// independent DEK-wrapping key per directory. Expanding 32 bytes with
/// HKDF-SHA256 cannot fail, hence the infallible signature.
pub fn derive_dir_key(master: &[u8; KEY_LEN], dir_path: &str) -> [u8; KEY_LEN] {
    let mut info = Vec::with_capacity(16 + dir_path.len());
    info.extend_from_slice(b"hive-dir-key-v1");
    info.extend_from_slice(dir_path.as_bytes());
    let mut key = [0u8; KEY_LEN];
    let _ = hkdf_expand(master, Some(b"hive-dir-v1"), &info, &mut key);
    key
}

/// Wrap a per-directory DEK under the master key (AES-256-GCM).
///
/// The AAD binds `hive-dek-wrap-v1 || dir_path`, so a wrapped blob cannot be
/// replayed into another directory. The nonce is derived deterministically
/// from `(dir_key, aad, dek)` (see `crypto::encrypt`): re-wrapping the same
/// DEK in the same directory is idempotent, and distinct directories use
/// distinct keys, so there is no cross-directory nonce reuse.
pub fn wrap_dek(master: &[u8; KEY_LEN], dir_path: &str, dek: &[u8; KEY_LEN]) -> Result<Vec<u8>> {
    let key = derive_dir_key(master, dir_path);
    let mut aad = Vec::with_capacity(16 + dir_path.len());
    aad.extend_from_slice(b"hive-dek-wrap-v1");
    aad.extend_from_slice(dir_path.as_bytes());
    encrypt(&key, &aad, dek)
}

/// Unwrap a per-directory DEK; fails on wrong master, wrong path, or tamper.
pub fn unwrap_dek(master: &[u8; KEY_LEN], dir_path: &str, blob: &[u8]) -> Result<[u8; KEY_LEN]> {
    let key = derive_dir_key(master, dir_path);
    let mut aad = Vec::with_capacity(16 + dir_path.len());
    aad.extend_from_slice(b"hive-dek-wrap-v1");
    aad.extend_from_slice(dir_path.as_bytes());
    let pt = decrypt(&key, &aad, blob)?;
    if pt.len() != KEY_LEN {
        return Err(HiveError::Crypto);
    }
    let mut dek = [0u8; KEY_LEN];
    dek.copy_from_slice(&pt);
    Ok(dek)
}

/// Derive a per-generation key: `HKDF-SHA256(salt = generation_le, ikm = master,
/// info = "hive-gen-key-v1" || purpose)`.
///
/// Rotating `generation` (the hive's monotonic generation counter) or
/// `purpose` yields an independent key, so a nonce/sequence space never spans
/// generations under the same key.
pub fn generation_key(master: &[u8; KEY_LEN], generation: u64, purpose: &[u8]) -> [u8; KEY_LEN] {
    let mut info = Vec::with_capacity(15 + purpose.len());
    info.extend_from_slice(b"hive-gen-key-v1");
    info.extend_from_slice(purpose);
    let mut key = [0u8; KEY_LEN];
    let _ = hkdf_expand(master, Some(&generation.to_le_bytes()), &info, &mut key);
    key
}

/// Derive the 96-bit nonce for `(key, path, seq)`:
/// `HKDF-Expand(key, "hive-nonce-v1" || path || seq_le, 12)`.
///
/// Uniqueness is the caller's discipline: `seq` must be strictly increasing
/// per `(key, path)` for the lifetime of the key. Because the nonce is a pure
/// function of that tuple, two writes with the same `(path, seq)` reuse the
/// nonce — never reuse a sequence number under one key.
pub fn sequenced_nonce(key: &[u8; KEY_LEN], path: &str, seq: u64) -> [u8; NONCE_LEN] {
    let mut info = Vec::with_capacity(15 + path.len() + 8);
    info.extend_from_slice(b"hive-nonce-v1");
    info.extend_from_slice(path.as_bytes());
    info.extend_from_slice(&seq.to_le_bytes());
    let mut nonce = [0u8; NONCE_LEN];
    let _ = hkdf_expand(key, None, &info, &mut nonce);
    nonce
}

/// AAD for sequenced writes: `path || generation_le || seq_le`.
pub fn build_aad_v2(path: &str, generation: u64, seq: u64) -> Vec<u8> {
    let mut aad = Vec::with_capacity(path.len() + 16);
    aad.extend_from_slice(path.as_bytes());
    aad.extend_from_slice(&generation.to_le_bytes());
    aad.extend_from_slice(&seq.to_le_bytes());
    aad
}

/// Encrypt with the sequenced-nonce discipline; returns `nonce || ct || tag`
/// where `nonce = sequenced_nonce(key, path, seq)`.
pub fn encrypt_sequenced(
    key: &[u8; KEY_LEN],
    path: &str,
    generation: u64,
    seq: u64,
    plaintext: &[u8],
) -> Result<Vec<u8>> {
    let nonce = sequenced_nonce(key, path, seq);
    let aad = build_aad_v2(path, generation, seq);
    encrypt_with_nonce(key, &aad, &nonce, plaintext)
}

/// Decrypt a sequenced write. Strict: the stored nonce prefix must equal the
/// derived nonce, and the AAD binds path/generation/seq, so a blob replayed
/// under a different path, generation, or sequence slot fails the tag.
pub fn decrypt_sequenced(
    key: &[u8; KEY_LEN],
    path: &str,
    generation: u64,
    seq: u64,
    blob: &[u8],
) -> Result<Vec<u8>> {
    if blob.len() < NONCE_LEN {
        return Err(HiveError::Crypto);
    }
    let (stored_nonce, ct) = blob.split_at(NONCE_LEN);
    let nonce = sequenced_nonce(key, path, seq);
    if stored_nonce != nonce {
        return Err(HiveError::Crypto);
    }
    let aad = build_aad_v2(path, generation, seq);
    decrypt_with_nonce(key, &aad, &nonce, ct)
}

/// One cached directory key: FNV-1a tag of the directory path + the unwrapped DEK.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DirKeySlot {
    pub dir_hash: u64,
    pub dek: [u8; KEY_LEN],
}

/// Fixed-capacity, zero-heap cache of unwrapped per-directory DEKs.
///
/// `hived` (and any ring-3 consumer) can hold unwrapped DEKs here without
/// touching the allocator: capacity `N` is a compile-time constant and every
/// operation is O(N) scan over a fixed array.
pub struct DirKeyRing<const N: usize> {
    slots: [Option<DirKeySlot>; N],
    len: usize,
}

impl<const N: usize> Default for DirKeyRing<N> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const N: usize> DirKeyRing<N> {
    pub const fn new() -> Self {
        Self {
            slots: [None; N],
            len: 0,
        }
    }

    pub fn len(&self) -> usize {
        self.len
    }

    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    pub fn is_full(&self) -> bool {
        self.len >= N
    }

    /// Insert or refresh a directory key. Fails with [`HiveError::OutOfBounds`]
    /// when the ring is full and the directory is not already present.
    pub fn insert(&mut self, dir_hash: u64, dek: [u8; KEY_LEN]) -> Result<()> {
        for slot in self.slots.iter_mut() {
            if matches!(slot, Some(e) if e.dir_hash == dir_hash) {
                *slot = Some(DirKeySlot { dir_hash, dek });
                return Ok(());
            }
        }
        if self.len >= N {
            return Err(HiveError::OutOfBounds);
        }
        for slot in self.slots.iter_mut() {
            if slot.is_none() {
                *slot = Some(DirKeySlot { dir_hash, dek });
                self.len += 1;
                return Ok(());
            }
        }
        Err(HiveError::OutOfBounds)
    }

    /// Look up a directory key by FNV-1a path tag.
    pub fn get(&self, dir_hash: u64) -> Option<[u8; KEY_LEN]> {
        self.slots.iter().find_map(|slot| match slot {
            Some(e) if e.dir_hash == dir_hash => Some(e.dek),
            _ => None,
        })
    }

    /// Remove a directory key; returns whether it was present.
    pub fn remove(&mut self, dir_hash: u64) -> bool {
        for slot in self.slots.iter_mut() {
            if matches!(slot, Some(e) if e.dir_hash == dir_hash) {
                *slot = None;
                self.len -= 1;
                return true;
            }
        }
        false
    }

    pub fn clear(&mut self) {
        for slot in self.slots.iter_mut() {
            *slot = None;
        }
        self.len = 0;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tree::TreeNode;
    use crate::Value;
    use alloc::string::ToString;

    fn sample_tree() -> TreeNode {
        let mut t = TreeNode::new("");
        t.set("/services/wlan/ssid", Value::Str("HomeNet".to_string()));
        t.set("/services/wlan/channel", Value::Int(6));
        t
    }

    fn three_commit_file() -> HiveFile {
        let mut f = HiveFile::new();
        f.commit(sample_tree(), 10, "genesis");
        let mut t2 = sample_tree();
        t2.set("/services/wlan/channel", Value::Int(11));
        f.commit(t2, 20, "second");
        let mut t3 = sample_tree();
        t3.set("/services/wlan/channel", Value::Int(36));
        f.commit(t3, 30, "third");
        f
    }

    fn hex_to_arr<const N: usize>(hex: &str) -> [u8; N] {
        let mut out = [0u8; N];
        let bytes = hex.as_bytes();
        for i in 0..N {
            let hi = (bytes[2 * i] as char).to_digit(16);
            let lo = (bytes[2 * i + 1] as char).to_digit(16);
            match (hi, lo) {
                (Some(h), Some(l)) => out[i] = ((h << 4) | l) as u8,
                _ => assert!(false, "bad hex digit"),
            }
        }
        out
    }

    #[test]
    fn hkdf_sha256_matches_rfc5869_test_case_1() {
        // RFC 5869 Test Case 1: IKM = 0x0b * 22, salt = 0x00..0x0c,
        // info = 0xf0..0xf9, L = 42.
        let mut ikm = [0u8; 22];
        ikm.fill(0x0b);
        let salt: [u8; 13] = core::array::from_fn(|i| i as u8);
        let info: [u8; 10] = core::array::from_fn(|i| 0xf0 + i as u8);
        let mut okm = [0u8; 42];
        let Ok(()) = hkdf_expand(&ikm, Some(&salt), &info, &mut okm) else {
            assert!(false, "HKDF expand failed");
            return;
        };
        let expected = hex_to_arr::<42>(
            "3cb25f25faacd57a90434f64d0362f2a\
             2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865",
        );
        assert_eq!(okm, expected);
    }

    #[test]
    fn signed_chain_verifies_and_detects_tampering() {
        use crate::format::SIG_ENTRY_LEN;

        let mut f = three_commit_file();
        let seed = [7u8; 32];
        let Ok(sigs) = sign_chain(&f, &seed, 0x1234) else {
            assert!(false, "sign_chain failed");
            return;
        };
        assert_eq!(sigs.len(), 3);
        assert_eq!(f.attach_signatures(sigs), Ok(()));
        let pubkey = SigningKey::from_bytes(&seed).verifying_key().to_bytes();

        let Ok(report) = verify_chain_with_key(&f, 0x1234, &pubkey) else {
            assert!(false, "verify_chain_with_key failed");
            return;
        };
        assert!(report.ok());
        assert_eq!(report.total, 3);
        assert_eq!(report.verified, 3);

        // Wrong public key fails at the first commit.
        let Ok(wrong) = verify_chain_with_key(&f, 0x1234, &[9u8; 32]) else {
            assert!(false, "verify returned Err for a wrong key");
            return;
        };
        assert_eq!(wrong.failed_at, Some(0));

        // Unknown key id fails (the lookup returns None).
        let Ok(unknown) = verify_chain(&f, &|_| None) else {
            assert!(false, "verify returned Err for an unknown id");
            return;
        };
        assert_eq!(unknown.failed_at, Some(0));

        // End-to-end through the wire format: flip a byte in the second
        // signature entry of the trailing section, reload, and verify.
        let bytes = f.to_bytes();
        let sec_off = bytes.len() - 3 * SIG_ENTRY_LEN;
        let mut bad_sig = bytes.clone();
        bad_sig[sec_off + SIG_ENTRY_LEN] ^= 0x01;
        let Ok(reloaded) = HiveFile::from_bytes(&bad_sig) else {
            assert!(false, "tampered-signature image failed to parse");
            return;
        };
        let Ok(tampered) = verify_chain_with_key(&reloaded, 0x1234, &pubkey) else {
            assert!(false, "verify returned Err on a tampered signature");
            return;
        };
        assert_eq!(tampered.failed_at, Some(1));
        assert_eq!(tampered.verified, 1);

        // Re-binding the first signature to another key id changes the signed
        // message even when the verifier trusts both ids.
        let mut rebound = bytes.clone();
        rebound[sec_off..sec_off + 8].copy_from_slice(&0x9999u64.to_le_bytes());
        let Ok(rebound_file) = HiveFile::from_bytes(&rebound) else {
            assert!(false, "rebound image failed to parse");
            return;
        };
        let Ok(rebound_report) = verify_chain(&rebound_file, &|kid| {
            if kid == 0x1234 || kid == 0x9999 {
                Some(pubkey)
            } else {
                None
            }
        }) else {
            assert!(false, "verify returned Err on a rebound key id");
            return;
        };
        assert_eq!(rebound_report.failed_at, Some(0));

        // An unsigned file has nothing to verify.
        let mut unsigned = three_commit_file();
        unsigned.clear_signatures();
        assert!(verify_chain_with_key(&unsigned, 0x1234, &pubkey).is_err());
    }

    #[test]
    fn dek_wrapping_is_path_bound() {
        let master = [3u8; KEY_LEN];
        let dek = [42u8; KEY_LEN];
        let Ok(blob) = wrap_dek(&master, "/services/wlan", &dek) else {
            assert!(false, "wrap_dek failed");
            return;
        };
        let Ok(got) = unwrap_dek(&master, "/services/wlan", &blob) else {
            assert!(false, "unwrap failed");
            return;
        };
        assert_eq!(got, dek);
        // Wrong directory under the same master fails.
        assert!(unwrap_dek(&master, "/services/net", &blob).is_err());
        // Wrong master fails.
        assert!(unwrap_dek(&[4u8; KEY_LEN], "/services/wlan", &blob).is_err());
        // Tampered blob fails.
        let mut bad = blob.clone();
        if let Some(last) = bad.last_mut() {
            *last ^= 0x01;
        }
        assert!(unwrap_dek(&master, "/services/wlan", &bad).is_err());
        // Per-directory keys are independent.
        assert_ne!(
            derive_dir_key(&master, "/services/wlan"),
            derive_dir_key(&master, "/services/net")
        );
    }

    #[test]
    fn generation_keys_and_sequenced_nonces_are_bound() {
        let master = [5u8; KEY_LEN];
        let g1 = generation_key(&master, 1, b"wlan-psk");
        let g2 = generation_key(&master, 2, b"wlan-psk");
        let g3 = generation_key(&master, 1, b"other");
        assert_ne!(g1, g2);
        assert_ne!(g1, g3);

        let n1 = sequenced_nonce(&g1, "/services/wlan/psk", 0);
        let n2 = sequenced_nonce(&g1, "/services/wlan/psk", 1);
        let n3 = sequenced_nonce(&g1, "/services/wlan/other", 0);
        assert_eq!(n1, sequenced_nonce(&g1, "/services/wlan/psk", 0));
        assert_ne!(n1, n2);
        assert_ne!(n1, n3);

        let Ok(blob) = encrypt_sequenced(&g1, "/services/wlan/psk", 1, 0, b"secret") else {
            assert!(false, "encrypt_sequenced failed");
            return;
        };
        let Ok(pt) = decrypt_sequenced(&g1, "/services/wlan/psk", 1, 0, &blob) else {
            assert!(false, "decrypt_sequenced failed");
            return;
        };
        assert_eq!(pt, b"secret");
        // Replay under a different sequence slot / generation / path fails.
        assert!(decrypt_sequenced(&g1, "/services/wlan/psk", 1, 1, &blob).is_err());
        assert!(decrypt_sequenced(&g1, "/services/wlan/psk", 2, 0, &blob).is_err());
        assert!(decrypt_sequenced(&g1, "/services/wlan/other", 1, 0, &blob).is_err());
        // A different generation key fails too.
        assert!(decrypt_sequenced(&g2, "/services/wlan/psk", 1, 0, &blob).is_err());
    }

    #[test]
    fn dir_key_ring_is_fixed_capacity() {
        let mut ring: DirKeyRing<2> = DirKeyRing::new();
        assert!(ring.is_empty());
        assert!(!ring.is_full());
        assert_eq!(ring.insert(1, [1u8; KEY_LEN]), Ok(()));
        assert_eq!(ring.insert(2, [2u8; KEY_LEN]), Ok(()));
        assert!(ring.is_full());
        // Full ring rejects a new directory but refreshes an existing one.
        assert_eq!(ring.insert(3, [3u8; KEY_LEN]), Err(HiveError::OutOfBounds));
        assert_eq!(ring.insert(1, [9u8; KEY_LEN]), Ok(()));
        assert_eq!(ring.get(1), Some([9u8; KEY_LEN]));
        assert_eq!(ring.get(3), None);
        assert!(ring.remove(1));
        assert!(!ring.remove(1));
        assert_eq!(ring.len(), 1);
        assert_eq!(ring.insert(3, [3u8; KEY_LEN]), Ok(()));
        ring.clear();
        assert!(ring.is_empty());
        assert_eq!(ring.get(2), None);
    }
}
