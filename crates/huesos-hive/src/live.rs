//! Live Hive Security v2 wiring: the pieces a running hive service needs.
//!
//! `hive-core::signer` owns the domain-separated message and the chain
//! helpers; this module supplies the Ed25519 implementation of
//! [`CommitSigner`] / [`CommitVerifier`] and the persistent sequence ledger
//! that makes the sequenced-nonce discipline in [`crate::security`] safe
//! across restarts.
//!
//! # Sequence ledger
//!
//! A deterministic nonce is only safe while its `(key, path, seq)` triple is
//! never reused, so `seq` must be monotonic *across reboots*, not just within
//! one process. [`SeqLedger`] persists `(seq, head_hash)`: whenever the hive
//! it guards is a different image than the one the ledger last saw (rollback
//! from a backup, a restored volume, a freshly seeded hive), the next
//! sequence number jumps forward instead of repeating a value whose nonce
//! may already have been used.
//!
//! The ledger is written **before** the image it guards, so a crash between
//! the two writes can only leave the ledger ahead of the image (one wasted
//! sequence number) — never behind it.

use alloc::format;
use alloc::vec::Vec;

use ed25519_dalek::{Signature as EdSignature, Signer, SigningKey, VerifyingKey};

use crate::commit::HiveFile;
use crate::error::{HiveError, Result};
use crate::format::HASH_LEN;
use crate::security::SIG_MSG_LEN;
use crate::signer::{commit_sig_message, ChainReport, CommitSigner, CommitVerifier};

/// Length of the persisted ledger record: `magic (8) || seq (8) || head (32)`.
pub const LEDGER_LEN: usize = 8 + 8 + HASH_LEN;
/// Magic of the persisted ledger record.
pub const LEDGER_MAGIC: &[u8; 8] = b"HIVESEQ1";

/// Ed25519 signer over one fixed seed and `key_id`.
pub struct Ed25519Signer {
    signing_key: SigningKey,
    key_id: u64,
}

impl Ed25519Signer {
    /// Build a signer from a 32-byte seed and the key tag recorded on disk.
    pub fn from_seed(seed: &[u8; 32], key_id: u64) -> Self {
        Self {
            signing_key: SigningKey::from_bytes(seed),
            key_id,
        }
    }

    /// Public key corresponding to this signer (for the verifier).
    pub fn verifying_key(&self) -> [u8; 32] {
        self.signing_key.verifying_key().to_bytes()
    }

    /// Key tag recorded next to every signature this signer produces.
    pub fn key_id(&self) -> u64 {
        self.key_id
    }
}

impl CommitSigner for Ed25519Signer {
    fn key_id(&self) -> u64 {
        self.key_id
    }

    fn sign(&self, message: &[u8; SIG_MSG_LEN]) -> Option<[u8; 64]> {
        Some(self.signing_key.sign(message).to_bytes())
    }
}

/// Ed25519 verifier bound to one `key_id` and public key.
pub struct Ed25519Verifier {
    verifying_key: VerifyingKey,
    key_id: u64,
}

impl Ed25519Verifier {
    /// Build a verifier; `None` when the public key is not a valid point.
    pub fn new(key_id: u64, public_key: &[u8; 32]) -> Option<Self> {
        let Ok(verifying_key) = VerifyingKey::from_bytes(public_key) else {
            return None;
        };
        Some(Self {
            verifying_key,
            key_id,
        })
    }

    /// Key tag this verifier accepts.
    pub fn key_id(&self) -> u64 {
        self.key_id
    }
}

impl CommitVerifier for Ed25519Verifier {
    fn verify(&self, key_id: u64, message: &[u8; SIG_MSG_LEN], signature: &[u8; 64]) -> bool {
        if key_id != self.key_id {
            return false;
        }
        let Ok(ed_sig) = EdSignature::from_slice(signature) else {
            return false;
        };
        self.verifying_key.verify_strict(message, &ed_sig).is_ok()
    }
}

/// Sign an in-memory hive and return the serialized signed image.
///
/// Convenience for callers that do not run the daemon (batch tooling, the
/// guest service): signs the whole chain and hands back the wire bytes.
pub fn sign_image(file: &mut HiveFile, signer: &dyn CommitSigner) -> Result<Vec<u8>> {
    crate::signer::sign_all(file, signer)?;
    Ok(file.to_bytes())
}

/// Parse `bytes` and verify its signature section, failing closed when the
/// image is signed but does not verify.
///
/// An unsigned image parses and returns a report with `total == 0`; a signed
/// image that fails verification (or whose section disagrees with the commit
/// count) yields [`HiveError::CorruptGraph`] / [`HiveError::Crypto`] instead
/// of a `HiveFile`, so a tampered or re-keyed image never reaches a caller.
pub fn open_verified(
    bytes: &[u8],
    verifier: &dyn CommitVerifier,
) -> Result<(HiveFile, ChainReport)> {
    let file = HiveFile::from_bytes(bytes)?;
    if file.signatures().is_none() {
        // Unsigned v1 image: nothing to verify, and the historical behavior is
        // to serve it. Callers that require signatures must check the report.
        return Ok((
            file,
            ChainReport {
                total: 0,
                verified: 0,
                failed_at: None,
            },
        ));
    }
    let report = crate::signer::verify_all(&file, verifier)?;
    if !report.ok() {
        return Err(HiveError::Crypto);
    }
    Ok((file, report))
}

/// Monotonic per-hive sequence ledger for the sequenced-nonce discipline.
///
/// Persisted as a fixed [`LEDGER_LEN`]-byte record next to the image. The
/// sequence number only ever moves forward, and any change of guarded image
/// head advances it, so a nonce is never reused after a rollback or restore.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SeqLedger {
    seq: u64,
    head: [u8; HASH_LEN],
    has_head: bool,
}

impl Default for SeqLedger {
    fn default() -> Self {
        Self::new()
    }
}

impl SeqLedger {
    /// A fresh ledger at sequence zero with no guarded image yet.
    pub const fn new() -> Self {
        Self {
            seq: 0,
            head: [0u8; HASH_LEN],
            has_head: false,
        }
    }

    /// Highest sequence number handed out so far.
    pub const fn seq(&self) -> u64 {
        self.seq
    }

    /// Head hash this ledger is currently bound to (`None` before first use).
    pub const fn head(&self) -> Option<[u8; HASH_LEN]> {
        if self.has_head {
            Some(self.head)
        } else {
            None
        }
    }

    /// Reserve the next sequence number for `head`.
    ///
    /// Returns the number to derive a nonce from. It is always strictly
    /// greater than every number this ledger has handed out, and it advances
    /// additionally when `head` differs from the last guarded image (rollback,
    /// restore, or a different hive reusing the same ledger).
    pub fn next_for(&mut self, head: [u8; HASH_LEN]) -> u64 {
        let moved = self.has_head && self.head != head;
        self.seq = self.seq.saturating_add(1);
        if moved {
            // The guarded image changed: burn one extra slot so a nonce that
            // belongs to the previous image can never be derived again.
            self.seq = self.seq.saturating_add(1);
        }
        self.head = head;
        self.has_head = true;
        self.seq
    }

    /// Encode the record for persistence.
    pub fn encode(&self) -> [u8; LEDGER_LEN] {
        let mut out = [0u8; LEDGER_LEN];
        out[..8].copy_from_slice(LEDGER_MAGIC);
        out[8..16].copy_from_slice(&self.seq.to_le_bytes());
        out[16..LEDGER_LEN].copy_from_slice(&self.head);
        out
    }

    /// Decode a persisted record; `None` when the magic does not match.
    pub fn decode(bytes: &[u8]) -> Option<Self> {
        if bytes.len() != LEDGER_LEN || &bytes[..8] != LEDGER_MAGIC {
            return None;
        }
        let mut seq_bytes = [0u8; 8];
        seq_bytes.copy_from_slice(&bytes[8..16]);
        let mut head = [0u8; HASH_LEN];
        head.copy_from_slice(&bytes[16..LEDGER_LEN]);
        Some(Self {
            seq: u64::from_le_bytes(seq_bytes),
            head,
            has_head: true,
        })
    }
}

/// Human-readable summary of a verification outcome (for daemon log lines).
pub fn describe(report: &ChainReport) -> alloc::string::String {
    match report.failed_at {
        Some(idx) => format!(
            "signature chain failed at commit {idx} ({} of {} verified)",
            report.verified, report.total
        ),
        None => format!(
            "signature chain verified ({}/{} commits)",
            report.verified, report.total
        ),
    }
}

/// Sign a hive with an explicit key tag and return the signature vector.
pub fn signatures_for(
    file: &HiveFile,
    signer: &Ed25519Signer,
) -> alloc::vec::Vec<crate::format::CommitSig> {
    let mut sigs = alloc::vec::Vec::with_capacity(file.commits.len());
    for commit in &file.commits {
        let msg = commit_sig_message(signer.key_id(), &commit.hash);
        if let Some(signature) = signer.sign(&msg) {
            sigs.push(crate::format::CommitSig {
                key_id: signer.key_id(),
                signature,
            });
        }
    }
    sigs
}

#[cfg(test)]
mod tests {
    use alloc::string::ToString;

    use super::*;

    fn seed(byte: u8) -> [u8; 32] {
        [byte; 32]
    }

    fn simple_tree() -> crate::tree::TreeNode {
        let mut root = crate::tree::TreeNode::new("/");
        root.set("a", crate::value::Value::Str("one".to_string()));
        root
    }

    #[test]
    fn ed25519_signer_roundtrips_through_verifier() {
        let signer = Ed25519Signer::from_seed(&seed(0x11), 7);
        let pubkey = signer.verifying_key();
        let verifier = match Ed25519Verifier::new(7, &pubkey) {
            Some(v) => v,
            None => {
                assert!(false, "valid seed must yield a valid public key");
                return;
            }
        };
        let msg = commit_sig_message(7, &[3u8; 32]);
        let Some(sig) = signer.sign(&msg) else {
            assert!(false, "signer produced no signature");
            return;
        };
        assert!(verifier.verify(7, &msg, &sig));
        assert!(!verifier.verify(8, &msg, &sig));
        let mut other = msg;
        other[SIG_MSG_LEN - 1] ^= 0x01;
        assert!(!verifier.verify(7, &other, &sig));
    }

    #[test]
    fn verifier_from_a_different_key_rejects_signatures() {
        let signer = Ed25519Signer::from_seed(&seed(0x44), 2);
        let other = Ed25519Signer::from_seed(&seed(0x45), 2);
        let msg = commit_sig_message(2, &[9u8; 32]);
        let Some(sig) = signer.sign(&msg) else {
            assert!(false, "signer produced no signature");
            return;
        };
        let pubkey = other.verifying_key();
        let Some(verifier) = Ed25519Verifier::new(2, &pubkey) else {
            assert!(false, "a valid Ed25519 public key must be accepted");
            return;
        };
        assert!(!verifier.verify(2, &msg, &sig));
    }

    #[test]
    fn sign_image_then_open_verified() {
        let mut hive = HiveFile::new();
        hive.commit(simple_tree(), 1, "one");
        let signer = Ed25519Signer::from_seed(&seed(0x22), 9);
        let pubkey = signer.verifying_key();
        let bytes = match sign_image(&mut hive, &signer) {
            Ok(b) => b,
            Err(e) => {
                assert!(false, "signing failed: {e}");
                return;
            }
        };
        let verifier = match Ed25519Verifier::new(9, &pubkey) {
            Some(v) => v,
            None => {
                assert!(false, "verifier construction failed");
                return;
            }
        };
        let Ok((opened, report)) = open_verified(&bytes, &verifier) else {
            assert!(false, "signed image must verify");
            return;
        };
        assert!(report.ok());
        assert_eq!(report.total, 1);
        assert_eq!(opened.commits.len(), 1);

        // Tamper: flip a byte inside the signature section.
        let mut tampered = bytes.clone();
        let last = tampered.len() - 1;
        tampered[last] ^= 0x01;
        assert!(matches!(
            open_verified(&tampered, &verifier),
            Err(HiveError::Crypto)
        ));
    }

    #[test]
    fn open_verified_accepts_unsigned_image() {
        let mut hive = HiveFile::new();
        hive.commit(simple_tree(), 1, "unsigned");
        let signer = Ed25519Signer::from_seed(&seed(0x33), 5);
        let pubkey = signer.verifying_key();
        let Some(verifier) = Ed25519Verifier::new(5, &pubkey) else {
            assert!(false, "verifier construction failed");
            return;
        };
        let Ok((opened, report)) = open_verified(&hive.to_bytes(), &verifier) else {
            assert!(false, "unsigned image must parse");
            return;
        };
        assert_eq!(report.total, 0);
        assert!(report.ok());
        assert_eq!(opened.commits.len(), 1);
    }

    #[test]
    fn seq_ledger_is_monotonic_and_rolls_forward_on_image_change() {
        let mut ledger = SeqLedger::new();
        assert_eq!(ledger.seq(), 0);
        assert_eq!(ledger.head(), None);

        let head_a = [0xa1u8; 32];
        assert_eq!(ledger.next_for(head_a), 1);
        assert_eq!(ledger.next_for(head_a), 2);
        assert_eq!(ledger.next_for(head_a), 3);

        // Same ledger, different guarded image: the sequence jumps, so a nonce
        // derived for the old image cannot come back.
        let head_b = [0xb2u8; 32];
        let jumped = ledger.next_for(head_b);
        assert!(jumped >= 5, "image change must burn a slot, got {jumped}");

        // Round-trip through the persisted record.
        let bytes = ledger.encode();
        let mut restored = match SeqLedger::decode(&bytes) {
            Some(l) => l,
            None => {
                assert!(false, "ledger record must decode");
                return;
            }
        };
        assert_eq!(restored, ledger);
        assert_eq!(restored.next_for(head_b), ledger.seq() + 1);

        // A corrupt record is rejected rather than trusted.
        let mut bad = bytes;
        bad[0] ^= 0xff;
        assert!(SeqLedger::decode(&bad).is_none());
        assert!(SeqLedger::decode(&bytes[..LEDGER_LEN - 1]).is_none());
    }
}
