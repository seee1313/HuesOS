//! Strict `O_DIRECT` page-cache bypass policy.
//!
//! Replaces the Stage B.4 deny-only stub with the aligned 4 KiB bypass
//! contract:
//!
//! - `O_DIRECT_BIT` matches the Linux `O_DIRECT` constant (`0x4000`) so
//!   unmodified clients pass [`huesos_abi::hxfs::request_flags::O_DIRECT`]
//!   without translation.
//! - Transfers whose `offset` and `bytes` are both multiples of
//!   [`DIRECT_IO_ALIGN`] (`4096`) proceed directly against the block device,
//!   flushing/invalidating any overlapping cached slots first when directed
//!   by [`crate::cache_policy::decide_direct_io`].
//! - Unaligned `O_DIRECT` transfers are strictly rejected with
//!   [`crate::HxfsError::InvalidArgs`] — never silently downgraded to cached
//!   I/O.

use crate::cache_policy::{decide_direct_io, DirectIoDecision};
use crate::format::BLOCK_SIZE;
use crate::HxfsError;

/// Mask for the `O_DIRECT` bit on an Hxfs request.
pub const O_DIRECT_BIT: u32 = 0x4000;

/// Mandatory alignment (in bytes) for `O_DIRECT` offsets and transfer lengths.
pub const DIRECT_IO_ALIGN: u64 = BLOCK_SIZE as u64;

/// True if `flags` has the `O_DIRECT` bit set.
pub const fn has_o_direct(flags: u32) -> bool {
    flags & O_DIRECT_BIT != 0
}

/// Validate an `O_DIRECT` request against 4 KiB alignment and dirty-cache
/// coherency rules. Returns `Err(HxfsError::InvalidArgs)` when either
/// `offset` or `bytes` is unaligned (zero silent cached fallback).
pub fn validate_direct_io(
    offset: u64,
    bytes: u64,
    has_dirty_overlap: bool,
) -> Result<DirectIoDecision, HxfsError> {
    match decide_direct_io(offset, bytes, has_dirty_overlap) {
        DirectIoDecision::RejectUnaligned => Err(HxfsError::InvalidArgs),
        decision => Ok(decision),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn o_direct_bit_matches_linux_constant() {
        assert_eq!(O_DIRECT_BIT, 0x4000);
        assert_eq!(DIRECT_IO_ALIGN, 4096);
    }

    #[test]
    fn has_o_direct_detects_set_bit() {
        assert!(has_o_direct(O_DIRECT_BIT));
        assert!(has_o_direct(O_DIRECT_BIT | 0x01));
        assert!(has_o_direct(O_DIRECT_BIT | 0x8000_0000));
    }

    #[test]
    fn has_o_direct_rejects_unset_bit() {
        assert!(!has_o_direct(0));
        assert!(!has_o_direct(1));
        assert!(!has_o_direct(0x2000));
        assert!(!has_o_direct(0x8000));
        assert!(!has_o_direct(0x0F));
    }

    #[test]
    fn validate_direct_io_enforces_4k_alignment_and_flush_policy() {
        assert_eq!(
            validate_direct_io(0, 4096, false),
            Ok(DirectIoDecision::Proceed)
        );
        assert_eq!(
            validate_direct_io(8192, 4096 * 2, true),
            Ok(DirectIoDecision::FlushDirtyRange)
        );
        assert_eq!(
            validate_direct_io(1, 4096, false),
            Err(HxfsError::InvalidArgs)
        );
        assert_eq!(
            validate_direct_io(0, 512, false),
            Err(HxfsError::InvalidArgs)
        );
        assert_eq!(
            validate_direct_io(4096, 4097, true),
            Err(HxfsError::InvalidArgs)
        );
    }
}
