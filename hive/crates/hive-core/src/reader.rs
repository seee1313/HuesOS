//! High-level `.hcr` reader built directly on zero-alloc [`hive_reader::HiveImage`].

use alloc::string::{String, ToString};
use alloc::vec::Vec;

use crate::error::{HiveError, Result};
use crate::format::{
    CommitSig, Header, KIND_BOOL, KIND_BYTES, KIND_CAPS, KIND_ENCRYPTED, KIND_HANDLE_REF, KIND_INT,
    KIND_STRING,
};
use crate::value::Value;

/// A mapped `.hcr` image (file bytes or read-only `VMO`) wrapping
/// [`hive_reader::HiveImage`] with `alloc`-backed convenience methods.
#[derive(Clone, Copy, Debug)]
pub struct HiveImage<'a> {
    inner: hive_reader::HiveImage<'a>,
}

impl<'a> HiveImage<'a> {
    pub fn new(data: &'a [u8]) -> Result<Self> {
        Ok(Self {
            inner: hive_reader::HiveImage::new(data)?,
        })
    }

    pub fn raw(&self) -> &hive_reader::HiveImage<'a> {
        &self.inner
    }

    pub fn header(&self) -> &Header {
        self.inner.header()
    }

    pub fn generation(&self) -> u64 {
        self.inner.generation()
    }

    /// Trailing signature section bytes, when `FLAG_SIGNED_COMMITS` is set.
    pub fn signature_section(&self) -> Option<&'a [u8]> {
        self.inner.signature_section()
    }

    /// Number of signature entries in the trailing section (0 when unsigned).
    pub fn sig_count(&self) -> u32 {
        self.inner.sig_count()
    }

    /// Decode the `idx`-th commit signature from the trailing section.
    pub fn commit_sig(&self, idx: u32) -> Result<CommitSig> {
        Ok(self.inner.commit_sig(idx)?)
    }

    /// Zero-heap borrowed string lookup.
    pub fn get_str(&self, path: &str) -> Result<&'a str> {
        Ok(self.inner.get_str(path)?)
    }

    /// Zero-heap int/bool lookup.
    pub fn get_int(&self, path: &str) -> Result<i64> {
        Ok(self.inner.get_int(path)?)
    }

    /// Zero-heap bytes/encrypted lookup.
    pub fn get_bytes(&self, path: &str) -> Result<&'a [u8]> {
        Ok(self.inner.get_bytes(path)?)
    }

    /// Full typed value lookup.
    pub fn get(&self, path: &str) -> Result<Value> {
        let view = self.inner.get_view(path)?;
        Ok(match view.kind {
            KIND_STRING => Value::Str(
                core::str::from_utf8(view.data)
                    .map_err(|_| HiveError::TypeMismatch)?
                    .to_string(),
            ),
            KIND_INT => Value::Int(view.int_value),
            KIND_BOOL => Value::Bool(view.int_value != 0),
            KIND_BYTES => Value::Bytes(view.data.to_vec()),
            KIND_HANDLE_REF => Value::HandleRef(
                core::str::from_utf8(view.data)
                    .map_err(|_| HiveError::TypeMismatch)?
                    .to_string(),
            ),
            KIND_CAPS => Value::Caps(
                core::str::from_utf8(view.data)
                    .map_err(|_| HiveError::TypeMismatch)?
                    .to_string(),
            ),
            KIND_ENCRYPTED => Value::Encrypted(view.data.to_vec()),
            _ => return Err(HiveError::TypeMismatch),
        })
    }

    /// Whether a directory exists at `path`.
    pub fn is_dir(&self, path: &str) -> bool {
        self.inner.is_dir(path)
    }

    /// List child directory and value names at `path` (sorted, deduplicated).
    pub fn ls(&self, path: &str) -> Result<Vec<String>> {
        let mut names = Vec::new();
        self.inner
            .for_each_child(path, |s| names.push(s.to_string()))?;
        names.sort();
        names.dedup();
        Ok(names)
    }
}
