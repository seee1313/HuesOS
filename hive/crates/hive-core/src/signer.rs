//! Generic commit-signature plumbing.
//!
//! The wire format (trailing [`CommitSig`] section, `FLAG_SIGNED_COMMITS`) and
//! the domain-separated signing message live here, in the dependency-free
//! core, so a signer implementation is all a caller has to supply. Real
//! Ed25519 lives in `huesos-hive`'s `crypto` feature; hosts and tests can
//! plug in any [`CommitSigner`] / [`CommitVerifier`] pair (including a MAC
//! built on [`crate::blake2b`]) without pulling a crypto dependency into the
//! `hive/` subtree.
//!
//! Signing covers every commit in the graph in commit order; the reader
//! verifies them in the same order and stops at the first failure, so a
//! partially signed or re-keyed chain reports exactly which commit broke
//! provenance.

use alloc::vec::Vec;

use crate::commit::HiveFile;
use crate::error::{HiveError, Result};
use crate::format::CommitSig;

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

/// Something that can produce commit signatures.
pub trait CommitSigner {
    /// Signer-chosen tag recorded next to every signature.
    fn key_id(&self) -> u64;
    /// Sign one domain-separated commit message.
    fn sign(&self, message: &[u8; SIG_MSG_LEN]) -> Option<[u8; 64]>;
}

/// Something that can check commit signatures.
pub trait CommitVerifier {
    /// Verify one signature produced by [`CommitSigner::sign`].
    fn verify(&self, key_id: u64, message: &[u8; SIG_MSG_LEN], signature: &[u8; 64]) -> bool;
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

/// Sign every commit in `file`, in commit order, and attach the section.
///
/// Fails closed: a signer that cannot produce one of the signatures leaves the
/// file unsigned (any previous signature section is cleared) and returns
/// [`HiveError::Crypto`]. A file that already carries signatures has them
/// replaced by the fresh ones for this key.
pub fn sign_all(file: &mut HiveFile, signer: &dyn CommitSigner) -> Result<()> {
    let key_id = signer.key_id();
    let mut sigs = Vec::with_capacity(file.commits.len());
    let mut failed = false;
    for commit in &file.commits {
        let msg = commit_sig_message(key_id, &commit.hash);
        match signer.sign(&msg) {
            Some(signature) => sigs.push(CommitSig { key_id, signature }),
            None => failed = true,
        }
    }
    if failed {
        // Fail closed: never persist a partial signature section.
        file.clear_signatures();
        return Err(HiveError::Crypto);
    }
    file.attach_signatures(sigs)
}

/// Verify the attached signature section against `verifier`.
///
/// Returns [`HiveError::CorruptGraph`] when the image carries no signature
/// section (unsigned) or when the section length disagrees with the commit
/// count. Otherwise every commit is checked in order and verification stops at
/// the first bad one.
pub fn verify_all(file: &HiveFile, verifier: &dyn CommitVerifier) -> Result<ChainReport> {
    let sigs = file.signatures().ok_or(HiveError::CorruptGraph)?;
    if sigs.len() != file.commits.len() {
        return Err(HiveError::CorruptGraph);
    }
    let mut report = ChainReport {
        total: file.commits.len() as u32,
        verified: 0,
        failed_at: None,
    };
    for (idx, (commit, sig)) in file.commits.iter().zip(sigs.iter()).enumerate() {
        let msg = commit_sig_message(sig.key_id, &commit.hash);
        if !verifier.verify(sig.key_id, &msg, &sig.signature) {
            report.failed_at = Some(idx as u32);
            return Ok(report);
        }
        report.verified += 1;
    }
    Ok(report)
}
