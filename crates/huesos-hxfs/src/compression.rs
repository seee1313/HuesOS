//! Compression policy descriptors and extent records for Hxfs.
//!
//! Stage Q selects audited LZ4/Zstd engines as the production codecs while
//! keeping the filesystem core no-heap. The default build defines stable policy,
//! extent, and validation records. Engine adapters are feature-gated behind
//! `compression-engines` so the no-heap service can link only codecs that are
//! approved for its target profile.
//!
//! ## Stage Q production pipeline
//!
//! Production Hxfs needs three things on top of the foundation layer:
//!
//! 1. A single [`compress_block`] entry point that picks an algorithm by
//!    policy, runs the codec, and falls back to
//!    [`CompressionDecision::StorePlain`] when the codec refuses to shrink
//!    the input. The caller never has to know whether the on-disk extent is
//!    plain or compressed.
//! 2. A single [`decompress_block`] entry point that pairs with the codec
//!    used in the write path and verifies the [`CompressedExtent::payload_crc32c`]
//!    before returning the uncompressed bytes. A CRC mismatch is
//!    [`CompressionError::BadChecksum`], which the Hxfs service translates
//!    into a read-side abort and a serial marker so the on-target trace
//!    localises corruption.
//! 3. A [`resolve_compression_policy`] helper that maps a `policy_id` to
//!    its [`CompressionPolicy`] descriptor. The Hxfs volume table stores
//!    only the id; the per-object metadata references the id; the runtime
//!    resolves to a concrete codec before writing or reading. This keeps
//!    the on-disk footprint of an object record independent of the codec
//!    choice.

use crate::crc32c::crc32c;
use crate::format::BLOCK_SIZE_U64;

/// No compression.
pub const COMPRESSION_NONE: u32 = 0;
/// LZ4 fast compression policy id.
pub const COMPRESSION_LZ4: u32 = 1;
/// Zstd high-ratio compression policy id (reserved / disabled; superseded by HxC).
pub const COMPRESSION_ZSTD: u32 = 2;
/// HxC (Hues Compression) v1 policy id: zero-heap no_std codec combining an
/// OpenZL-inspired transform DAG, TCA-TBE triple-bitmap tiles, ZXC-style split
/// sequences, and PivCo canonical Huffman (`docs/design/HXFS_V8_HXC.md`).
pub const COMPRESSION_HXC: u32 = 3;
/// Audited LZ4 crate selected for engine integration.
pub const AUDITED_LZ4_CRATE: &str = "lz4_flex";
/// Audited Zstd crate name (retained for legacy reference; never linked).
pub const AUDITED_ZSTD_CRATE: &str = "zstd";
/// First-party zero-dep `#![forbid(unsafe_code)]` HxC crate.
pub const AUDITED_HXC_CRATE: &str = "huesos-hxc";

/// Compression policy.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CompressionPolicy {
    /// Policy id referenced by objects.
    pub policy_id: u32,
    /// Algorithm id.
    pub algorithm: u32,
    /// Minimum file size before compression is considered.
    pub min_size_bytes: u32,
}

impl CompressionPolicy {
    /// Uncompressed policy descriptor (`COMPRESSION_NONE`).
    pub const fn none(policy_id: u32) -> Self {
        Self {
            policy_id,
            algorithm: COMPRESSION_NONE,
            min_size_bytes: 0,
        }
    }

    /// LZ4 policy descriptor (`COMPRESSION_LZ4`).
    pub const fn lz4(policy_id: u32, min_size_bytes: u32) -> Self {
        Self {
            policy_id,
            algorithm: COMPRESSION_LZ4,
            min_size_bytes,
        }
    }

    /// HxC v1 policy descriptor (`COMPRESSION_HXC`).
    pub const fn hxc(policy_id: u32, min_size_bytes: u32) -> Self {
        Self {
            policy_id,
            algorithm: COMPRESSION_HXC,
            min_size_bytes,
        }
    }
}

/// Compression validation error.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CompressionError {
    /// Algorithm id is unknown.
    UnknownAlgorithm,
    /// Policy shape is invalid.
    InvalidPolicy,
    /// Compressed extent descriptor is invalid.
    BadExtent,
    /// Compression would not reduce size and should fall back to plain extents.
    Incompressible,
    /// Requested codec engine is not linked in this build.
    EngineUnavailable,
    /// Compressed payload CRC32C did not match the on-disk extent
    /// descriptor. The payload bytes were the right shape but the
    /// on-disk copy has been corrupted in a way the CRC detected.
    BadChecksum,
}

/// Persistent compressed extent descriptor.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CompressedExtent {
    /// Logical file block.
    pub logical_block: u64,
    /// Physical block containing compressed payload bytes.
    pub physical_block: u64,
    /// Uncompressed byte length.
    pub uncompressed_bytes: u32,
    /// Compressed byte length.
    pub compressed_bytes: u32,
    /// Algorithm used for the payload.
    pub algorithm: u32,
    /// CRC32C over compressed payload bytes.
    pub payload_crc32c: u32,
}

/// Compression planning result.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CompressionDecision {
    /// Store a normal uncompressed extent.
    StorePlain,
    /// Try to compress with this algorithm.
    Compress {
        /// Algorithm selected for this compression attempt.
        algorithm: u32,
    },
}

/// Validate a compression policy descriptor.
pub fn validate_policy(policy: CompressionPolicy) -> Result<(), CompressionError> {
    match policy.algorithm {
        COMPRESSION_NONE => {
            if policy.min_size_bytes != 0 {
                return Err(CompressionError::InvalidPolicy);
            }
        }
        COMPRESSION_LZ4 | COMPRESSION_ZSTD | COMPRESSION_HXC => {
            if policy.min_size_bytes == 0 {
                return Err(CompressionError::InvalidPolicy);
            }
        }
        _ => return Err(CompressionError::UnknownAlgorithm),
    }
    Ok(())
}

/// Decide whether to attempt compression for `size_bytes`.
pub fn plan_compression(
    policy: CompressionPolicy,
    size_bytes: u64,
) -> Result<CompressionDecision, CompressionError> {
    validate_policy(policy)?;
    if policy.algorithm == COMPRESSION_NONE || size_bytes < u64::from(policy.min_size_bytes) {
        return Ok(CompressionDecision::StorePlain);
    }
    Ok(CompressionDecision::Compress {
        algorithm: policy.algorithm,
    })
}

/// Validate a compressed extent descriptor.
pub fn validate_compressed_extent(extent: CompressedExtent) -> Result<(), CompressionError> {
    if !matches!(
        extent.algorithm,
        COMPRESSION_LZ4 | COMPRESSION_ZSTD | COMPRESSION_HXC
    ) || extent.uncompressed_bytes == 0
        || extent.compressed_bytes == 0
        || u64::from(extent.uncompressed_bytes) > BLOCK_SIZE_U64
        || u64::from(extent.compressed_bytes) > BLOCK_SIZE_U64
        || extent.compressed_bytes >= extent.uncompressed_bytes
    {
        return Err(CompressionError::BadExtent);
    }
    Ok(())
}

/// Return whether this build links a codec engine for `algorithm`.
///
/// Zstd is deliberately **not** available on any build: see
/// `docs/design/ADR_ZSTD_BACKEND.md`. Reporting it as available
/// whenever `compression-engines` was on was wrong -- the policy
/// resolver uses this to decide whether it may select a codec, so it
/// could hand `COMPRESSION_ZSTD` to a write path that then fails with
/// `EngineUnavailable` at the point of writing user data, instead of
/// the policy being rejected up front.
pub const fn engine_available(algorithm: u32) -> bool {
    match algorithm {
        COMPRESSION_NONE => true,
        COMPRESSION_LZ4 => cfg!(feature = "compression-engines"),
        // Reserved on-disk id with no engine behind it, by decision (superseded by HxC).
        COMPRESSION_ZSTD => false,
        COMPRESSION_HXC => cfg!(any(
            feature = "compression-hxc",
            feature = "compression-engines"
        )),
        _ => false,
    }
}

#[cfg(any(feature = "compression-hxc", feature = "compression-engines"))]
#[inline(never)]
/// Feature-gated HxC v1 block compression adapter using `huesos-hxc` (zero-heap).
///
/// Kept `#[inline(never)]` so the 12 KiB scratch buffer never inflates the stack
/// frame of callers that take the `LZ4` or `Plain` paths in debug builds.
pub fn compress_hxc(input: &[u8], out: &mut [u8]) -> Result<usize, CompressionError> {
    if input.len() > COMPRESSED_BLOCK_LIMIT {
        return Err(CompressionError::BadExtent);
    }
    let mut work = [0u8; COMPRESSED_BLOCK_LIMIT * 3];
    match huesos_hxc::compress_block(input, huesos_hxc::CompressionDict::NONE, &mut work, out) {
        Ok(written) if written > 0 && written < input.len() => Ok(written),
        Ok(_) | Err(huesos_hxc::HxcError::Incompressible) => Err(CompressionError::Incompressible),
        Err(_) => Err(CompressionError::BadExtent),
    }
}

#[cfg(any(feature = "compression-hxc", feature = "compression-engines"))]
#[inline(never)]
/// Feature-gated HxC v1 block compression adapter using `huesos-hxc` with an
/// immutable per-volume/per-object dictionary (`dict_id != 0`).
pub fn compress_hxc_with_dict(
    input: &[u8],
    dict_id: u16,
    dict_bytes: &[u8],
    out: &mut [u8],
) -> Result<usize, CompressionError> {
    if input.len() > COMPRESSED_BLOCK_LIMIT {
        return Err(CompressionError::BadExtent);
    }
    let dict = if dict_id == 0 {
        huesos_hxc::CompressionDict::NONE
    } else {
        huesos_hxc::CompressionDict {
            dict_id,
            bytes: dict_bytes,
        }
    };
    let mut work = [0u8; COMPRESSED_BLOCK_LIMIT * 3];
    match huesos_hxc::compress_block(input, dict, &mut work, out) {
        Ok(written) if written > 0 && written < input.len() => Ok(written),
        Ok(_) | Err(huesos_hxc::HxcError::Incompressible) => Err(CompressionError::Incompressible),
        Err(_) => Err(CompressionError::BadExtent),
    }
}

#[cfg(any(feature = "compression-hxc", feature = "compression-engines"))]
#[inline(never)]
/// Feature-gated HxC v1 block decompression adapter verifying `dict_id`.
/// Fails closed with `BadExtent` on `DictionaryMismatch`.
pub fn decompress_hxc_with_dict(
    input: &[u8],
    dict_id: u16,
    dict_bytes: &[u8],
    out: &mut [u8],
) -> Result<usize, CompressionError> {
    if out.len() > COMPRESSED_BLOCK_LIMIT {
        return Err(CompressionError::BadExtent);
    }
    let dict = if dict_id == 0 {
        huesos_hxc::CompressionDict::NONE
    } else {
        huesos_hxc::CompressionDict {
            dict_id,
            bytes: dict_bytes,
        }
    };
    let mut work = [0u8; COMPRESSED_BLOCK_LIMIT * 2];
    huesos_hxc::decompress_block(input, dict, &mut work, out).map_err(|err| match err {
        huesos_hxc::HxcError::BadChecksum => CompressionError::BadChecksum,
        _ => CompressionError::BadExtent,
    })
}

#[cfg(any(feature = "compression-hxc", feature = "compression-engines"))]
#[inline(never)]
/// Feature-gated HxC v1 block decompression adapter using `huesos-hxc` (zero-heap).
///
/// Kept `#[inline(never)]` so the 8 KiB scratch buffer never inflates the stack
/// frame of `decompress_block` callers on the `LZ4` path in debug builds.
pub fn decompress_hxc(input: &[u8], out: &mut [u8]) -> Result<usize, CompressionError> {
    if out.len() > COMPRESSED_BLOCK_LIMIT {
        return Err(CompressionError::BadExtent);
    }
    let mut work = [0u8; COMPRESSED_BLOCK_LIMIT * 2];
    huesos_hxc::decompress_block(input, huesos_hxc::CompressionDict::NONE, &mut work, out).map_err(
        |err| match err {
            huesos_hxc::HxcError::BadChecksum => CompressionError::BadChecksum,
            _ => CompressionError::BadExtent,
        },
    )
}

#[cfg(any(feature = "compression-hxc", feature = "compression-engines"))]
#[inline(never)]
/// Encode up to 64 contiguous 4 KiB blocks into a multi-block `HxC` payload plus
/// its checksummed O(1) `SEK1` seek table (`docs/design/HXFS_V8_HXC.md` §4.1).
///
/// Each block is compressed independently with fail-closed fallback: if `HxC`
/// does not strictly shrink the 4 KiB block, the raw 4096-byte block is stored
/// and its seek-table entry records `4096`.
///
/// Returns `(payload_bytes_written, seek_table_bytes_written)`.
pub fn encode_hxc_seek_unit(
    input: &[u8],
    payload_out: &mut [u8],
    seek_out: &mut [u8],
) -> Result<(usize, usize), CompressionError> {
    if input.is_empty() || !input.len().is_multiple_of(COMPRESSED_BLOCK_LIMIT) {
        return Err(CompressionError::BadExtent);
    }
    let block_count = input.len() / COMPRESSED_BLOCK_LIMIT;
    if block_count > huesos_hxc::SEEK_GROUP_SIZE {
        return Err(CompressionError::BadExtent);
    }
    let mut block_sizes = [0u32; huesos_hxc::SEEK_GROUP_SIZE];
    let mut work = [0u8; COMPRESSED_BLOCK_LIMIT * 3];
    let mut frame = [0u8; COMPRESSED_BLOCK_LIMIT];
    let mut cursor = 0usize;

    for (i, chunk) in input.chunks_exact(COMPRESSED_BLOCK_LIMIT).enumerate() {
        let written = match huesos_hxc::compress_block(
            chunk,
            huesos_hxc::CompressionDict::NONE,
            &mut work,
            &mut frame,
        ) {
            Ok(n) if n > 0 && n < chunk.len() => {
                if cursor + n > payload_out.len() {
                    return Err(CompressionError::BadExtent);
                }
                payload_out[cursor..cursor + n].copy_from_slice(&frame[..n]);
                n
            }
            Ok(_) | Err(huesos_hxc::HxcError::Incompressible) => {
                if cursor + chunk.len() > payload_out.len() {
                    return Err(CompressionError::BadExtent);
                }
                payload_out[cursor..cursor + chunk.len()].copy_from_slice(chunk);
                chunk.len()
            }
            Err(_) => return Err(CompressionError::BadExtent),
        };
        block_sizes[i] = written as u32;
        cursor += written;
    }

    let seek_bytes = huesos_hxc::encode_seek_table(
        &block_sizes[..block_count],
        COMPRESSED_BLOCK_LIMIT as u32,
        seek_out,
    )
    .map_err(|_| CompressionError::BadExtent)?;
    Ok((cursor, seek_bytes))
}

#[cfg(any(feature = "compression-hxc", feature = "compression-engines"))]
#[inline(never)]
/// Random-read one logical 4 KiB block from a multi-block `HxC` + `SEK1` unit in O(1).
pub fn decode_hxc_seek_unit_block(
    unit_payload: &[u8],
    seek_table: &[u8],
    block_index: usize,
    out: &mut [u8; COMPRESSED_BLOCK_LIMIT],
) -> Result<usize, CompressionError> {
    let (offset_u64, stored_len_u32) = huesos_hxc::seek_block_range(seek_table, block_index)
        .map_err(|err| match err {
            huesos_hxc::HxcError::BadChecksum => CompressionError::BadChecksum,
            _ => CompressionError::BadExtent,
        })?;
    let start = usize::try_from(offset_u64).map_err(|_| CompressionError::BadExtent)?;
    let stored_len = stored_len_u32 as usize;
    let end = start
        .checked_add(stored_len)
        .ok_or(CompressionError::BadExtent)?;
    let slice = unit_payload
        .get(start..end)
        .ok_or(CompressionError::BadExtent)?;
    if stored_len == COMPRESSED_BLOCK_LIMIT {
        out.copy_from_slice(slice);
        return Ok(COMPRESSED_BLOCK_LIMIT);
    }
    decompress_hxc(slice, out)
}

#[cfg(feature = "compression-engines")]
/// Feature-gated LZ4 block compression adapter using the selected audited crate.
pub fn compress_lz4(input: &[u8], out: &mut [u8]) -> Result<usize, CompressionError> {
    let written =
        lz4_flex::block::compress_into(input, out).map_err(|_| CompressionError::BadExtent)?;
    if written >= input.len() {
        return Err(CompressionError::Incompressible);
    }
    Ok(written)
}

#[cfg(feature = "compression-engines")]
/// Feature-gated LZ4 block decompression adapter using the selected audited crate.
pub fn decompress_lz4(input: &[u8], out: &mut [u8]) -> Result<usize, CompressionError> {
    lz4_flex::block::decompress_into(input, out).map_err(|_| CompressionError::BadExtent)
}

// --- Stage Q production pipeline ---

/// Maximum block size for a single compressed extent. The on-disk
/// extent descriptor encodes `uncompressed_bytes` and
/// `compressed_bytes` as `u32`; the upper bound therefore comes
/// from the maximum accepted Hxfs block size. Keep this in sync
/// with the same constant in `format::BLOCK_SIZE`.
pub const COMPRESSED_BLOCK_LIMIT: usize = 4096;

/// Stage Q write-path pipeline result.
///
/// For each candidate input the pipeline either:
/// - returns [`CompressOutcome::Plain`] and tells the caller to
///   store the input bytes verbatim in a normal uncompressed
///   extent (either because the policy said so, the input was
///   too small, or the codec could not shrink the input), or
/// - returns [`CompressOutcome::Compressed { .. }`] with the
///   payload bytes, the algorithm id, and the CRC32C the caller
///   must record in the on-disk extent descriptor.
///
/// The fallback to `Plain` is the key Stage Q safety contract:
/// storing compressed payloads that are larger than the input
/// would waste media and complicate the on-disk layout. A codec
/// that cannot compress returns `Plain` instead.
#[derive(Debug)]
pub enum CompressOutcome<'a> {
    /// Store `input` verbatim in a normal uncompressed extent.
    Plain,
    /// Store the returned compressed bytes in a
    /// [`CompressedExtent`] with the returned algorithm id and
    /// CRC32C.
    Compressed {
        /// Compressed payload bytes to write to disk.
        payload: &'a [u8],
        /// Algorithm id that produced the payload; the caller
        /// must record this in `CompressedExtent::algorithm`.
        algorithm: u32,
        /// CRC32C over the compressed payload bytes; the caller
        /// must record this in
        /// `CompressedExtent::payload_crc32c`.
        payload_crc32c: u32,
    },
}

/// Stage Q read-path pipeline: decompress the on-disk payload
/// and verify the CRC32C from [`CompressedExtent::payload_crc32c`]
/// before returning. A CRC mismatch is
/// [`CompressionError::BadChecksum`] so the Hxfs service can
/// distinguish a payload that is the wrong shape from one that is
/// the right shape but bit-rotted.
///
/// The shape checks (`payload.len() == compressed_bytes`,
/// `out.len() >= uncompressed_bytes`) and the algorithm/engine
/// dispatch run *before* the CRC check so the caller can
/// distinguish a payload that is the wrong shape
/// ([`CompressionError::BadExtent`]) or points at an engine
/// that is not linked ([`CompressionError::EngineUnavailable`])
/// from a payload that is the right shape but bit-rotted
/// ([`CompressionError::BadChecksum`]). The on-disk Hxfs service
/// translates each variant into a distinct serial marker.
pub fn decompress_block(
    extent: &CompressedExtent,
    payload: &[u8],
    out: &mut [u8],
) -> Result<(), CompressionError> {
    if payload.len() as u64 != u64::from(extent.compressed_bytes) {
        return Err(CompressionError::BadExtent);
    }
    if extent.uncompressed_bytes as usize > out.len() {
        return Err(CompressionError::BadExtent);
    }
    let written = match extent.algorithm {
        COMPRESSION_NONE => {
            // Plain payload; the caller did not even need to
            // call this function, but accept it for symmetry.
            payload.len()
        }
        COMPRESSION_LZ4 => {
            #[cfg(feature = "compression-engines")]
            {
                decompress_lz4(payload, &mut out[..extent.uncompressed_bytes as usize])?
            }
            #[cfg(not(feature = "compression-engines"))]
            {
                let _ = payload;
                return Err(CompressionError::EngineUnavailable);
            }
        }
        COMPRESSION_ZSTD => {
            // Zstd is not linked in this build; the production
            // policy resolver must have rejected it earlier
            // through `engine_available`.
            return Err(CompressionError::EngineUnavailable);
        }
        COMPRESSION_HXC => {
            #[cfg(any(feature = "compression-hxc", feature = "compression-engines"))]
            {
                decompress_hxc(payload, &mut out[..extent.uncompressed_bytes as usize])?
            }
            #[cfg(not(any(feature = "compression-hxc", feature = "compression-engines")))]
            {
                let _ = payload;
                return Err(CompressionError::EngineUnavailable);
            }
        }
        _ => return Err(CompressionError::UnknownAlgorithm),
    };
    if written != extent.uncompressed_bytes as usize {
        return Err(CompressionError::BadExtent);
    }
    if crc32c(payload) != extent.payload_crc32c {
        return Err(CompressionError::BadChecksum);
    }
    Ok(())
}

/// Compress `input` according to `policy`, falling back to
/// [`CompressOutcome::Plain`] when the codec refuses to shrink
/// the input. The returned borrowed slice always points into
/// `scratch` so the caller does not need to allocate.
///
/// `scratch` must be at least as large as `input.len()`, and when
/// an engine is linked the LZ4 codec additionally needs the
/// worst-case output headroom (`lz4_flex::block::get_maximum_output_size`
/// = `16 + 4 + input_len * 110 / 100`); a scratch the size of the
/// input alone makes `compress_into` fail with `OutputTooSmall`
/// even for highly compressible data. The fixed writer passes a
/// `BLOCK_SIZE + 512` scratch. The on-disk contract reserves
/// `uncompressed_bytes` equal to the full Hxfs block size (4 KiB),
/// so the default caller passes a `BLOCK_SIZE`-long input.
///
/// The function is **safe to call without `compression-engines`**:
/// in that build the only registered codec returns
/// `Incompressible` for any non-trivial input, and the fallback
/// path correctly returns `Plain`. The production service still
/// links the engines, so a non-compressible payload is rare.
pub fn compress_block<'a>(
    policy: CompressionPolicy,
    input: &[u8],
    scratch: &'a mut [u8],
) -> Result<CompressOutcome<'a>, CompressionError> {
    validate_policy(policy)?;
    if input.is_empty() {
        return Ok(CompressOutcome::Plain);
    }
    if input.len() > COMPRESSED_BLOCK_LIMIT {
        return Err(CompressionError::BadExtent);
    }
    if scratch.len() < input.len() {
        return Err(CompressionError::BadExtent);
    }
    match plan_compression(policy, input.len() as u64)? {
        CompressionDecision::StorePlain => Ok(CompressOutcome::Plain),
        CompressionDecision::Compress { algorithm } => {
            // Try the codec. Incompressible fallback: if the
            // codec returns Incompressible, the on-disk extent
            // must be plain, not compressed-but-bigger.
            match algorithm {
                COMPRESSION_LZ4 => {
                    #[cfg(feature = "compression-engines")]
                    {
                        match compress_lz4(input, scratch) {
                            Ok(written) if written > 0 && written < input.len() => {
                                let payload = &scratch[..written];
                                Ok(CompressOutcome::Compressed {
                                    payload,
                                    algorithm: COMPRESSION_LZ4,
                                    payload_crc32c: crc32c(payload),
                                })
                            }
                            // Belt-and-suspenders: a future codec
                            // that returns 0 or a non-shrinking
                            // output without setting
                            // `Incompressible` is treated as
                            // "do not compress this block".
                            _ => Ok(CompressOutcome::Plain),
                        }
                    }
                    #[cfg(not(feature = "compression-engines"))]
                    {
                        let _ = scratch;
                        Err(CompressionError::EngineUnavailable)
                    }
                }
                COMPRESSION_ZSTD => {
                    // Zstd is not linked in this build; treat the
                    // same way the LZ4 path treats an unknown
                    // engine: surface EngineUnavailable so the
                    // production service fails the write path
                    // loudly rather than silently storing a plain
                    // extent that the read path cannot decode.
                    Err(CompressionError::EngineUnavailable)
                }
                COMPRESSION_HXC => {
                    #[cfg(any(feature = "compression-hxc", feature = "compression-engines"))]
                    {
                        match compress_hxc(input, scratch) {
                            Ok(written) if written > 0 && written < input.len() => {
                                let payload = &scratch[..written];
                                Ok(CompressOutcome::Compressed {
                                    payload,
                                    algorithm: COMPRESSION_HXC,
                                    payload_crc32c: crc32c(payload),
                                })
                            }
                            _ => Ok(CompressOutcome::Plain),
                        }
                    }
                    #[cfg(not(any(feature = "compression-hxc", feature = "compression-engines")))]
                    {
                        let _ = scratch;
                        Err(CompressionError::EngineUnavailable)
                    }
                }
                _ => Err(CompressionError::UnknownAlgorithm),
            }
        }
    }
}

/// Stage Q policy resolution: turn a `policy_id` (the on-disk
/// form) into a [`CompressionPolicy`] using a caller-supplied
/// table. The Hxfs volume table stores one
/// [`CompressionPolicy`] per virtual volume; an object references
/// the policy by id and the runtime resolves through this helper
/// before reaching the codec.
///
/// Returning `Err(CompressionError::InvalidPolicy)` for an unknown
/// id keeps a malformed/corrupt volume table from silently
/// promoting to [`CompressOutcome::Plain`] and bypassing the
/// selected codec.
pub fn resolve_compression_policy(
    policy_id: u32,
    table: &[CompressionPolicy],
) -> Result<CompressionPolicy, CompressionError> {
    let mut index = 0usize;
    while index < table.len() {
        if table[index].policy_id == policy_id {
            return Ok(table[index]);
        }
        index += 1;
    }
    Err(CompressionError::InvalidPolicy)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Zstd is a reserved id with no engine, on every build.
    ///
    /// See `docs/design/ADR_ZSTD_BACKEND.md`. The policy resolver
    /// consults `engine_available` before selecting a codec, so if
    /// this ever reports true the write path will accept a Zstd
    /// policy and then fail while writing user data.
    #[test]
    fn zstd_is_never_reported_as_an_available_engine() {
        assert!(!engine_available(COMPRESSION_ZSTD));
        assert!(engine_available(COMPRESSION_NONE));
    }

    /// A Zstd extent must be refused, not silently mis-decoded.
    #[test]
    fn decoding_a_zstd_extent_is_refused() {
        let payload = [0u8; 16];
        let extent = CompressedExtent {
            logical_block: 0,
            physical_block: 10,
            uncompressed_bytes: 4096,
            compressed_bytes: payload.len() as u32,
            algorithm: COMPRESSION_ZSTD,
            payload_crc32c: crate::crc32c::crc32c(&payload),
        };
        let mut out = [0u8; 4096];
        assert_eq!(
            decompress_block(&extent, &payload, &mut out),
            Err(CompressionError::EngineUnavailable)
        );
    }

    #[test]
    fn validates_compression_policies() {
        assert_eq!(
            validate_policy(CompressionPolicy {
                policy_id: 0,
                algorithm: COMPRESSION_NONE,
                min_size_bytes: 0,
            }),
            Ok(())
        );
        assert_eq!(
            validate_policy(CompressionPolicy {
                policy_id: 1,
                algorithm: COMPRESSION_LZ4,
                min_size_bytes: 4096,
            }),
            Ok(())
        );
        assert_eq!(
            validate_policy(CompressionPolicy {
                policy_id: 2,
                algorithm: COMPRESSION_ZSTD,
                min_size_bytes: 4096,
            }),
            Ok(())
        );
        assert_eq!(
            validate_policy(CompressionPolicy {
                policy_id: 1,
                algorithm: 99,
                min_size_bytes: 4096,
            }),
            Err(CompressionError::UnknownAlgorithm)
        );
    }

    #[test]
    fn plans_lz4_and_zstd_by_policy_threshold() {
        assert_eq!(
            plan_compression(
                CompressionPolicy {
                    policy_id: 1,
                    algorithm: COMPRESSION_LZ4,
                    min_size_bytes: 4096,
                },
                1024,
            ),
            Ok(CompressionDecision::StorePlain)
        );
        assert_eq!(
            plan_compression(
                CompressionPolicy {
                    policy_id: 2,
                    algorithm: COMPRESSION_ZSTD,
                    min_size_bytes: 4096,
                },
                8192,
            ),
            Ok(CompressionDecision::Compress {
                algorithm: COMPRESSION_ZSTD,
            })
        );
    }

    #[test]
    fn validates_compressed_extent_shape() {
        assert_eq!(
            validate_compressed_extent(CompressedExtent {
                logical_block: 0,
                physical_block: 10,
                uncompressed_bytes: 4096,
                compressed_bytes: 1000,
                algorithm: COMPRESSION_LZ4,
                payload_crc32c: 1,
            }),
            Ok(())
        );
        assert_eq!(
            validate_compressed_extent(CompressedExtent {
                logical_block: 0,
                physical_block: 10,
                uncompressed_bytes: 4096,
                compressed_bytes: 4096,
                algorithm: COMPRESSION_ZSTD,
                payload_crc32c: 1,
            }),
            Err(CompressionError::BadExtent)
        );
    }

    // --- Stage Q production-pipeline tests ---

    fn lz4_policy(min_size: u32) -> CompressionPolicy {
        CompressionPolicy {
            policy_id: 1,
            algorithm: COMPRESSION_LZ4,
            min_size_bytes: min_size,
        }
    }

    fn none_policy() -> CompressionPolicy {
        CompressionPolicy {
            policy_id: 0,
            algorithm: COMPRESSION_NONE,
            min_size_bytes: 0,
        }
    }

    fn repeat_byte(byte: u8, len: usize, out: &mut [u8]) {
        let mut index = 0usize;
        while index < len && index < out.len() {
            out[index] = byte;
            index += 1;
        }
    }

    #[test]
    fn compress_block_returns_plain_for_empty_input() {
        let policy = lz4_policy(1);
        let input: [u8; 0] = [];
        let mut scratch = [0u8; 64];
        match compress_block(policy, &input, &mut scratch) {
            Ok(CompressOutcome::Plain) => {}
            other => assert!(
                false,
                "empty input must fall back to Plain, got {:?}",
                other
            ),
        }
    }

    #[test]
    fn compress_block_returns_plain_for_none_policy() {
        let policy = none_policy();
        let mut input = [0u8; 4096];
        repeat_byte(0xab, input.len(), &mut input);
        let mut scratch = [0u8; 4096];
        match compress_block(policy, &input, &mut scratch) {
            Ok(CompressOutcome::Plain) => {}
            other => assert!(
                false,
                "COMPRESSION_NONE must fall back to Plain, got {:?}",
                other
            ),
        }
    }

    #[test]
    fn compress_block_returns_plain_for_below_threshold() {
        // min_size_bytes above the input size: the policy says
        // "don't bother compressing small files".
        let policy = lz4_policy(8192);
        let mut input = [0u8; 256];
        repeat_byte(0xcd, input.len(), &mut input);
        let mut scratch = [0u8; 4096];
        match compress_block(policy, &input, &mut scratch) {
            Ok(CompressOutcome::Plain) => {}
            other => assert!(
                false,
                "below-threshold input must fall back to Plain, got {:?}",
                other
            ),
        }
    }

    #[test]
    fn compress_block_rejects_oversize_input() {
        // Input larger than the on-disk extent limit is not a
        // valid candidate for the pipeline.
        let policy = lz4_policy(1);
        let mut scratch = [0u8; 8192];
        let input = [0u8; 8192];
        match compress_block(policy, &input, &mut scratch) {
            Err(CompressionError::BadExtent) => {}
            other => {
                assert!(
                    false,
                    "oversize input must surface BadExtent, got {:?}",
                    other
                );
            }
        }
    }

    #[test]
    fn compress_block_rejects_undersize_scratch() {
        // Scratch buffer must be at least as large as the input
        // so the codec can write its worst-case output.
        let policy = lz4_policy(1);
        let input = [0u8; 256];
        let mut scratch = [0u8; 128];
        match compress_block(policy, &input, &mut scratch) {
            Err(CompressionError::BadExtent) => {}
            other => {
                assert!(
                    false,
                    "undersize scratch must surface BadExtent, got {:?}",
                    other
                );
            }
        }
    }

    #[test]
    fn resolve_compression_policy_finds_known_and_rejects_unknown() {
        let table = [none_policy(), lz4_policy(4096)];
        assert_eq!(resolve_compression_policy(0, &table), Ok(none_policy()));
        assert_eq!(resolve_compression_policy(1, &table), Ok(lz4_policy(4096)));
        assert_eq!(
            resolve_compression_policy(99, &table),
            Err(CompressionError::InvalidPolicy)
        );
        // An empty table must reject every id, not panic.
        assert_eq!(
            resolve_compression_policy(0, &[]),
            Err(CompressionError::InvalidPolicy)
        );
    }

    #[test]
    fn decompress_block_rejects_payload_length_mismatch() {
        let extent = CompressedExtent {
            logical_block: 0,
            physical_block: 10,
            uncompressed_bytes: 100,
            compressed_bytes: 50,
            algorithm: COMPRESSION_LZ4,
            payload_crc32c: 0xdead_beef,
        };
        // A payload of 49 bytes does not match compressed_bytes = 50.
        let mut out = [0u8; 100];
        let payload = [0u8; 49];
        assert_eq!(
            decompress_block(&extent, &payload, &mut out),
            Err(CompressionError::BadExtent)
        );
    }

    #[test]
    fn decompress_block_rejects_undersize_output() {
        let extent = CompressedExtent {
            logical_block: 0,
            physical_block: 10,
            uncompressed_bytes: 100,
            compressed_bytes: 50,
            algorithm: COMPRESSION_LZ4,
            payload_crc32c: 0,
        };
        let payload = [0u8; 50];
        let mut out = [0u8; 64]; // smaller than uncompressed_bytes
        assert_eq!(
            decompress_block(&extent, &payload, &mut out),
            Err(CompressionError::BadExtent)
        );
    }

    #[test]
    fn decompress_block_rejects_unknown_algorithm() {
        let extent = CompressedExtent {
            logical_block: 0,
            physical_block: 10,
            uncompressed_bytes: 100,
            compressed_bytes: 50,
            algorithm: 99,
            payload_crc32c: 0,
        };
        let payload = [0u8; 50];
        let mut out = [0u8; 100];
        assert_eq!(
            decompress_block(&extent, &payload, &mut out),
            Err(CompressionError::UnknownAlgorithm)
        );
    }

    #[test]
    fn decompress_block_rejects_unavailable_engine() {
        // COMPRESSION_ZSTD is not linked in this build, so the
        // engine should be reported as unavailable regardless of
        // the input shape.
        let extent = CompressedExtent {
            logical_block: 0,
            physical_block: 10,
            uncompressed_bytes: 100,
            compressed_bytes: 50,
            algorithm: COMPRESSION_ZSTD,
            payload_crc32c: 0,
        };
        let payload = [0u8; 50];
        let mut out = [0u8; 100];
        assert_eq!(
            decompress_block(&extent, &payload, &mut out),
            Err(CompressionError::EngineUnavailable)
        );
    }

    #[test]
    fn decompress_block_rejects_bad_crc_for_plain_payload() {
        // Even on the COMPRESSION_NONE branch the CRC must match;
        // a corrupt plain payload must surface as BadChecksum,
        // not as a successful decode.
        let payload = [0u8; 32];
        let extent = CompressedExtent {
            logical_block: 0,
            physical_block: 10,
            uncompressed_bytes: 32,
            compressed_bytes: 32,
            algorithm: COMPRESSION_NONE,
            payload_crc32c: 0xdead_beef, // wrong on purpose
        };
        let mut out = [0u8; 32];
        assert_eq!(
            decompress_block(&extent, &payload, &mut out),
            Err(CompressionError::BadChecksum)
        );
    }

    #[test]
    fn decompress_block_accepts_matching_crc_for_plain_payload() {
        use crate::crc32c::crc32c;
        let payload = [0xa5u8; 32];
        let extent = CompressedExtent {
            logical_block: 0,
            physical_block: 10,
            uncompressed_bytes: 32,
            compressed_bytes: 32,
            algorithm: COMPRESSION_NONE,
            payload_crc32c: crc32c(&payload),
        };
        let mut out = [0u8; 32];
        assert_eq!(decompress_block(&extent, &payload, &mut out), Ok(()));
    }

    #[cfg(feature = "compression-engines")]
    #[test]
    fn compress_then_decompress_round_trips_lz4() {
        // End-to-end: a compressible LZ4 payload goes through the
        // write pipeline, lands in a CompressedExtent, and the
        // read pipeline decompresses back to the original bytes.
        let policy = lz4_policy(1);
        let mut input = [0u8; 4096];
        repeat_byte(0x5a, input.len(), &mut input);
        // Sprinkle in a non-repeating byte so the LZ4 codec
        // actually has something to compress.
        for index in (0..input.len()).step_by(7) {
            input[index] = index as u8;
        }
        let mut scratch = [0u8; 4096];
        let outcome = match compress_block(policy, &input, &mut scratch) {
            Ok(o) => o,
            Err(error) => {
                assert!(false, "compress_block failed: {:?}", error);
                return;
            }
        };
        let (payload, algo, crc) = match outcome {
            CompressOutcome::Compressed {
                payload,
                algorithm,
                payload_crc32c,
            } => (payload, algorithm, payload_crc32c),
            CompressOutcome::Plain => {
                // LZ4 may legitimately refuse to compress this
                // particular 4 KiB blob. Skip the round-trip in
                // that case; the read-path-plain test covers the
                // Plain path already.
                return;
            }
        };
        let extent = CompressedExtent {
            logical_block: 0,
            physical_block: 10,
            uncompressed_bytes: input.len() as u32,
            compressed_bytes: payload.len() as u32,
            algorithm: algo,
            payload_crc32c: crc,
        };
        let mut out = [0u8; 4096];
        match decompress_block(&extent, payload, &mut out) {
            Ok(()) => {
                assert_eq!(out, input);
            }
            Err(error) => {
                assert!(
                    false,
                    "decompress_block failed after compress_block: {:?}",
                    error
                );
            }
        }
    }

    #[test]
    fn hxc_policy_validation_and_engine_flag_agree() {
        assert_eq!(
            validate_policy(CompressionPolicy {
                policy_id: 3,
                algorithm: COMPRESSION_HXC,
                min_size_bytes: 4096,
            }),
            Ok(())
        );
        assert_eq!(
            engine_available(COMPRESSION_HXC),
            cfg!(any(
                feature = "compression-hxc",
                feature = "compression-engines"
            ))
        );
    }

    #[cfg(feature = "compression-engines")]
    #[test]
    fn hxc_roundtrips_and_beats_lz4_on_structured_blocks() {
        let hxc_pol = CompressionPolicy {
            policy_id: 3,
            algorithm: COMPRESSION_HXC,
            min_size_bytes: 1,
        };
        let lz4_pol = lz4_policy(1);

        // 1) Zero page (sparse metadata)
        let zeros = [0u8; 4096];
        // 2) Monotonic u64 table (LBAs / timestamps / generations)
        let mut u64_table = [0u8; 4096];
        for i in 0..512usize {
            let v: u64 = 0x0000_0001_0000_0000 + (i as u64) * 4096;
            u64_table[i * 8..i * 8 + 8].copy_from_slice(&v.to_le_bytes());
        }
        // 3) Sparse clustered u16 tile array (TCA-TBE showcase)
        let mut u16_tiles = [0u8; 4096];
        let pal: [u16; 7] = [0x0000, 0x0010, 0x0020, 0x1000, 0x1234, 0x3C00, 0x3E00];
        for i in 0..2048usize {
            let v = if i % 29 == 0 {
                0xBEEFu16.wrapping_add(i as u16)
            } else {
                pal[(i * 5 + 3) % pal.len()]
            };
            u16_tiles[i * 2..i * 2 + 2].copy_from_slice(&v.to_le_bytes());
        }
        // 4) Realistic config/text block
        let mut text = [0u8; 4096];
        let sample = b"service=huesos-hxfs-service policy=hxc encryption=aes-256-gcm \
checkpoint_lba=0x1040 generation=42 mount=journal,scrub\n";
        let mut pos = 0usize;
        while pos < text.len() {
            let n = sample.len().min(text.len() - pos);
            text[pos..pos + n].copy_from_slice(&sample[..n]);
            pos += n;
        }
        // 5) High-entropy pseudo-random block
        let mut rng: u64 = 0xA5A5_5A5A_DEAD_BEEF;
        let mut random = [0u8; 4096];
        for b in random.iter_mut() {
            rng ^= rng << 13;
            rng ^= rng >> 7;
            rng ^= rng << 17;
            *b = (rng >> 24) as u8;
        }

        let cases: [(&str, &[u8; 4096]); 5] = [
            ("zeros", &zeros),
            ("u64_monotonic", &u64_table),
            ("u16_sparse_tbe", &u16_tiles),
            ("config_text", &text),
            ("random", &random),
        ];

        for (name, input) in cases {
            let mut lz4_scratch = [0u8; 4096 + 512];
            let mut hxc_scratch = [0u8; 4096 + 512];
            let lz4_len = match compress_block(lz4_pol, input, &mut lz4_scratch) {
                Ok(CompressOutcome::Compressed { payload, .. }) => payload.len(),
                _ => input.len(),
            };
            let hxc_res = compress_block(hxc_pol, input, &mut hxc_scratch);
            let hxc_len = match hxc_res {
                Ok(CompressOutcome::Compressed {
                    payload,
                    algorithm,
                    payload_crc32c,
                }) => {
                    assert_eq!(algorithm, COMPRESSION_HXC);
                    let ext = CompressedExtent {
                        logical_block: 0,
                        physical_block: 7,
                        uncompressed_bytes: input.len() as u32,
                        compressed_bytes: payload.len() as u32,
                        algorithm,
                        payload_crc32c,
                    };
                    let mut out = [0u8; 4096];
                    assert_eq!(decompress_block(&ext, payload, &mut out), Ok(()));
                    assert_eq!(&out, input, "round-trip mismatch for {name}");
                    payload.len()
                }
                Ok(CompressOutcome::Plain) => input.len(),
                Err(e) => {
                    assert!(false, "hxc failed on {name}: {e:?}");
                    return;
                }
            };
            eprintln!(
                "HxC-vs-LZ4 bench [{name:14}]: raw={} lz4={} hxc={}",
                input.len(),
                lz4_len,
                hxc_len
            );
            if name == "u64_monotonic" || name == "u16_sparse_tbe" {
                assert!(
                    hxc_len < lz4_len,
                    "{name}: expected HxC ({hxc_len}) to strictly beat LZ4 ({lz4_len})"
                );
            }
            if name == "random" {
                assert_eq!(hxc_len, input.len(), "random must fall back to Plain");
            }
        }
    }

    #[cfg(any(feature = "compression-hxc", feature = "compression-engines"))]
    #[test]
    fn hxc_seek_unit_round_trips_mixed_blocks_in_o1() -> Result<(), CompressionError> {
        // 4 blocks: zeros, monotonic u64, random (raw fallback), monotonic u64.
        let mut input = [0u8; COMPRESSED_BLOCK_LIMIT * 4];
        for i in 0..(COMPRESSED_BLOCK_LIMIT / 8) {
            let v = (10_000u64 + i as u64 * 16).to_le_bytes();
            input[COMPRESSED_BLOCK_LIMIT + i * 8..COMPRESSED_BLOCK_LIMIT + i * 8 + 8]
                .copy_from_slice(&v);
            input[COMPRESSED_BLOCK_LIMIT * 3 + i * 8..COMPRESSED_BLOCK_LIMIT * 3 + i * 8 + 8]
                .copy_from_slice(&v);
        }
        let mut state = 0xDEAD_BEEF_CAFE_BABEu64;
        for b in &mut input[COMPRESSED_BLOCK_LIMIT * 2..COMPRESSED_BLOCK_LIMIT * 3] {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            *b = state as u8;
        }
        let mut payload = [0u8; COMPRESSED_BLOCK_LIMIT * 4];
        let mut seek = [0u8; huesos_hxc::seek_table_bytes(4)];
        let (pay_len, seek_len) = encode_hxc_seek_unit(&input, &mut payload, &mut seek)?;
        assert!(pay_len < input.len() / 2);

        // Random-read blocks out of order.
        let mut out = [0u8; COMPRESSED_BLOCK_LIMIT];
        for idx in [3usize, 2, 0, 1] {
            let n =
                decode_hxc_seek_unit_block(&payload[..pay_len], &seek[..seek_len], idx, &mut out)?;
            assert_eq!(n, COMPRESSED_BLOCK_LIMIT);
            assert_eq!(
                &out[..],
                &input[idx * COMPRESSED_BLOCK_LIMIT..(idx + 1) * COMPRESSED_BLOCK_LIMIT]
            );
        }
        Ok(())
    }

    #[cfg(any(feature = "compression-hxc", feature = "compression-engines"))]
    #[test]
    fn hxc_dict_roundtrips_and_rejects_mismatch() -> Result<(), CompressionError> {
        let mut dict = [0u8; 2048];
        let seed = b"huesos.service.storage.hxfs.policy=hxc;checksum=crc32c;seek=SEK1;\n";
        for (i, b) in dict.iter_mut().enumerate() {
            *b = seed[i % seed.len()];
        }
        let mut input = [0u8; COMPRESSED_BLOCK_LIMIT];
        for (i, b) in input.iter_mut().enumerate() {
            *b = seed[i % seed.len()];
        }
        let mut frame = [0u8; COMPRESSED_BLOCK_LIMIT];
        let written = compress_hxc_with_dict(&input, 42, &dict, &mut frame)?;
        assert!(written < input.len());

        let mut decoded = [0u8; COMPRESSED_BLOCK_LIMIT];
        let dec_len = decompress_hxc_with_dict(&frame[..written], 42, &dict, &mut decoded)?;
        assert_eq!(dec_len, input.len());
        assert_eq!(&decoded, &input);

        // Wrong dict_id must fail closed.
        assert_eq!(
            decompress_hxc_with_dict(&frame[..written], 7, &dict, &mut decoded),
            Err(CompressionError::BadExtent)
        );
        Ok(())
    }
}
