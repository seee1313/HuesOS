//! `hive-core` — HIVE (Compiled Registry, `.hcr` v1) core engine.
//!
//! Self-contained `#![no_std]` + `alloc` + `#![forbid(unsafe_code)]` crate
//! with zero external dependencies (BLAKE2b-512 RFC 7693 is in-tree).
//! Re-exports the zero-allocation [`hive_reader`] module as [`format`] and
//! [`reader`].

#![no_std]
#![forbid(unsafe_code)]

extern crate alloc;
#[cfg(feature = "std")]
extern crate std;

pub mod blake2b;
pub mod caps;
pub mod commit;
pub mod crypto;
pub mod error;
pub mod format;
#[cfg(feature = "compiler")]
pub mod hrl;
#[cfg(feature = "compiler")]
pub mod json;
pub mod reader;
pub mod server;
pub mod signer;
pub mod transport;
pub mod tree;
pub mod value;
pub mod writer;

pub use commit::{Commit, DiffEntry, HiveFile};
pub use error::{HiveError, Result};
pub use format::Header;
pub use hive_reader::{for_each_value, CommitSig, ReadError, ValueView};
pub use reader::HiveImage;
pub use server::{RegistryServer, MAX_LINE_BYTES};
pub use signer::{sign_all, verify_all, ChainReport, CommitSigner, CommitVerifier};
pub use tree::TreeNode;
pub use value::Value;
pub use writer::{write_hcr, write_hcr_with_commit};

/// Hex-encode bytes (lowercase), for commit hashes in CLI/wire output.
pub fn hex(bytes: &[u8]) -> alloc::string::String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut s = alloc::string::String::with_capacity(bytes.len() * 2);
    for b in bytes {
        s.push(HEX[(b >> 4) as usize] as char);
        s.push(HEX[(b & 0xf) as usize] as char);
    }
    s
}

/// Parse a hex string back to bytes. Returns `None` on odd length or invalid digits.
pub fn unhex(s: &str) -> Option<alloc::vec::Vec<u8>> {
    if (s.len() & 1) != 0 {
        return None;
    }
    let b = s.as_bytes();
    let mut out = alloc::vec::Vec::with_capacity(s.len() / 2);
    let mut i = 0;
    while i < b.len() {
        let hi = hex_val(b[i])?;
        let lo = hex_val(b[i + 1])?;
        out.push((hi << 4) | lo);
        i += 2;
    }
    Some(out)
}

fn hex_val(c: u8) -> Option<u8> {
    match c {
        b'0'..=b'9' => Some(c - b'0'),
        b'a'..=b'f' => Some(c - b'a' + 10),
        b'A'..=b'F' => Some(c - b'A' + 10),
        _ => None,
    }
}
