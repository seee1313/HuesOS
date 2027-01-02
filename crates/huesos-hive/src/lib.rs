//! `huesos-hive` — HuesOS workspace facade over standalone `hive-core` / `hive-reader`.
//!
//! All `.hcr` parsing, DAG commit graph verification, `.hrl` / modified-JSON
//! compilers, and hardened line-protocol framing live in the standalone
//! `hive/` subtree (zero external deps, exportable via `git subtree split --prefix=hive`).
//! This facade adds the optional AES-256-GCM `crypto` feature and keeps the
//! HuesOS ring-3 `server`/`transport` convenience APIs intact.

#![no_std]
#![forbid(unsafe_code)]

extern crate alloc;
#[cfg(feature = "std")]
extern crate std;

pub use hive_core::{
    blake2b, caps, commit, error, format, hex, reader, signer, tree, unhex, value, writer,
    ChainReport, Commit, CommitSig, CommitSigner, CommitVerifier, DiffEntry, Header, HiveError,
    HiveFile, HiveImage, ReadError, Result, TreeNode, Value, ValueView,
};
#[cfg(feature = "compiler")]
pub use hive_core::{hrl, json};

pub use hive_reader::{for_each_value, MAX_WALK_DEPTH, MAX_WALK_PATH};

pub mod crypto;
#[cfg(feature = "crypto")]
pub mod live;
#[cfg(feature = "crypto")]
pub mod security;
pub mod server;
pub mod transport;

pub use writer::write_hcr;

/// Single-commit `.hcr` writer matching the historical `huesos-hive` helper signature.
pub fn write_hcr_with_commit(
    root: &TreeNode,
    timestamp: u64,
    message: &str,
) -> alloc::vec::Vec<u8> {
    let mut hive = HiveFile::new();
    hive.commit(root.clone(), timestamp, message);
    hive.to_bytes()
}
