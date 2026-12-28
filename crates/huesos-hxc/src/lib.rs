//! Hues Compression (`HxC`) v1 — zero-allocation `#![no_std]` codec for HxFS.
//!
//! Designed as the safe, auditable replacement for Zstd inside HuesOS's
//! no-heap storage service (`docs/design/HXFS_V8_HXC.md`):
//!
//! - **OpenZL-inspired transform DAG** ([`dag`]): self-describing reversible
//!   1–2 stage structural pre-transforms (`Delta4/8`, `ByteShuffle4/8`,
//!   `XorPrev4`, `Delta1`).
//! - **TCA-TBE triple-bitmap tiles** ([`tbe`]): 64×`u16` tiles encoded via
//!   three `u64` bitmaps with branch-free `popcount`-indexed escape decode.
//! - **ZXC-style block LZ + O(1) seek table** ([`zxc`]): split `literals` and
//!   aligned `u32` sequences, optional immutable [`CompressionDict`] pre-load,
//!   and `K = 64` `SEK1` seek groups.
//! - **PivCo-inspired canonical Huffman** ([`pivco`]): length-limited (≤ 11 bit)
//!   entropy stage with single-lookup stack decode table and `RLE1` uniform fast path.
//!
//! Every public API is fail-closed: `compress_block` returns
//! [`HxcError::Incompressible`] unless the framed output is strictly smaller
//! than `input.len()`, and `decompress_block` verifies magic, version, bounds,
//! dictionary id, CRC32C, and exact decoded length.

#![no_std]
#![forbid(unsafe_code)]
#![warn(missing_docs)]

pub mod crc32c;
pub mod dag;
pub mod pivco;
pub mod tbe;
pub mod zxc;

pub use dag::{Transform, TransformDag};
pub use zxc::{
    encode_seek_table, seek_block_range, seek_table_bytes, CompressionDict, SeekTableView,
    SEEK_GROUP_SIZE, SEEK_TABLE_MAGIC,
};

/// Magic bytes for an HxC v1 frame (`"HXC1"` little-endian).
pub const HXC_MAGIC: u32 = 0x3143_5848;
/// Wire format version for HxC frames.
pub const HXC_VERSION: u8 = 1;
/// Size of the fixed HxC frame header in bytes.
pub const HXC_HEADER_BYTES: usize = 16;
/// Maximum uncompressed block size supported by this zero-heap build (64 KiB).
pub const HXC_MAX_BLOCK_BYTES: usize = 65_536;
/// Recommended scratch buffer size for encoding/decoding a 4 KiB HxFS block
/// (needs at least `3 * input.len()` for multi-stage zero-heap candidates).
pub const HXC_SCRATCH_4K: usize = 4096 * 3;

/// Entropy / block backend recorded in `FrameHeader::backend`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u8)]
pub enum Backend {
    /// PivCo canonical Huffman (or `RLE1`) directly over DAG-transformed bytes.
    PivCo = 1,
    /// ZXC-style split literals + `u32` sequences over DAG-transformed bytes.
    Zxc = 2,
    /// ZXC followed by PivCo entropy coding over the full ZXC payload.
    ZxcPivCo = 3,
    /// TCA-TBE triple-bitmap encoding over 64-lane `u16` tiles.
    Tbe = 4,
    /// TCA-TBE followed by PivCo entropy coding over the TBE stream.
    TbePivCo = 5,
}

impl Backend {
    /// Parse a backend id byte, failing closed on unknown values.
    #[inline]
    pub const fn from_u8(byte: u8) -> Result<Self, HxcError> {
        match byte {
            1 => Ok(Self::PivCo),
            2 => Ok(Self::Zxc),
            3 => Ok(Self::ZxcPivCo),
            4 => Ok(Self::Tbe),
            5 => Ok(Self::TbePivCo),
            _ => Err(HxcError::CorruptStream),
        }
    }
}

/// Decoded 16-byte HxC v1 frame header.
///
/// Layout (little-endian):
/// - `0..4`: `magic` (`"HXC1"`)
/// - `4`: `version` (`1`)
/// - `5`: `dag` (packed 2-stage [`TransformDag`])
/// - `6`: `backend` ([`Backend`])
/// - `7`: `reserved` (must be `0`)
/// - `8..10`: `dict_id` (`u16`, `0` = no dictionary)
/// - `10..12`: `raw_len_minus_1` (`u16`, encodes `1..=65536`)
/// - `12..16`: `payload_crc32c` (`u32` over `frame[16..]`)
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct FrameHeader {
    /// Two-stage reversible transform DAG applied before coding.
    pub dag: TransformDag,
    /// Entropy/block codec backend applied after the DAG.
    pub backend: Backend,
    /// Required shared dictionary id (`0` if none).
    pub dict_id: u16,
    /// Exact uncompressed block length (`1..=65536`).
    pub raw_len: usize,
    /// CRC32C over frame header prefix (`0..12`) and payload (`16..`).
    pub payload_crc32c: u32,
}

impl FrameHeader {
    /// Encode header into a 16-byte array.
    pub const fn encode(self) -> [u8; HXC_HEADER_BYTES] {
        let m = HXC_MAGIC.to_le_bytes();
        let d = self.dict_id.to_le_bytes();
        let r = ((self.raw_len.saturating_sub(1)) as u16).to_le_bytes();
        let c = self.payload_crc32c.to_le_bytes();
        [
            m[0],
            m[1],
            m[2],
            m[3],
            HXC_VERSION,
            self.dag.to_byte(),
            self.backend as u8,
            0,
            d[0],
            d[1],
            r[0],
            r[1],
            c[0],
            c[1],
            c[2],
            c[3],
        ]
    }

    /// Parse and validate a 16-byte header, failing closed on any unknown field.
    pub fn decode(bytes: &[u8]) -> Result<Self, HxcError> {
        if bytes.len() < HXC_HEADER_BYTES {
            return Err(HxcError::CorruptStream);
        }
        let magic = u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
        if magic != HXC_MAGIC {
            return Err(HxcError::BadMagic);
        }
        if bytes[4] != HXC_VERSION {
            return Err(HxcError::UnsupportedVersion);
        }
        let dag = TransformDag::from_byte(bytes[5])?;
        let backend = Backend::from_u8(bytes[6])?;
        if bytes[7] != 0 {
            return Err(HxcError::CorruptStream);
        }
        let dict_id = u16::from_le_bytes([bytes[8], bytes[9]]);
        let raw_len = usize::from(u16::from_le_bytes([bytes[10], bytes[11]])) + 1;
        let payload_crc32c = u32::from_le_bytes([bytes[12], bytes[13], bytes[14], bytes[15]]);
        Ok(Self {
            dag,
            backend,
            dict_id,
            raw_len,
            payload_crc32c,
        })
    }
}

/// Errors returned by HxC encoding, decoding, and seek operations.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum HxcError {
    /// Caller buffer or scratch buffer was too small.
    BufferTooSmall,
    /// Block did not strictly shrink below its raw length.
    Incompressible,
    /// Malformed bitstream, invalid mode, or truncated input.
    CorruptStream,
    /// Missing or wrong frame/table magic bytes.
    BadMagic,
    /// Unsupported HxC format version.
    UnsupportedVersion,
    /// Payload CRC32C check failed (bit-rot or tampering).
    BadChecksum,
    /// Unknown transform id inside DAG header byte.
    BadTransform,
    /// Invalid dictionary definition (too large or zero id with bytes).
    BadDictionary,
    /// Frame requires a dictionary id that does not match caller's dictionary.
    DictionaryMismatch,
    /// Seek table index exceeds recorded block count.
    SeekOutOfRange,
    /// Decoded byte length did not match header's exact `raw_len`.
    LengthMismatch,
}

/// Summary of the winning pipeline chosen by [`compress_block_with_stats`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CompressStats {
    /// Winning transform DAG.
    pub dag: TransformDag,
    /// Winning backend.
    pub backend: Backend,
    /// Total framed output bytes (including 16-byte header).
    pub written_bytes: usize,
    /// Original uncompressed input bytes.
    pub raw_bytes: usize,
}

/// Compress a single block (`1..=65536` bytes) without heap allocation.
///
/// Requires `scratch.len() >= input.len() * 3` (e.g. [`HXC_SCRATCH_4K`] for a
/// 4 KiB HxFS block) and `out.len() >= input.len()`. Returns
/// [`HxcError::Incompressible`] unless the complete framed output is strictly
/// smaller than `input.len()`.
pub fn compress_block(
    input: &[u8],
    dict: CompressionDict<'_>,
    scratch: &mut [u8],
    out: &mut [u8],
) -> Result<usize, HxcError> {
    compress_block_with_stats(input, dict, scratch, out).map(|s| s.written_bytes)
}

/// Same as [`compress_block`], returning metadata on the winning DAG + backend.
pub fn compress_block_with_stats(
    input: &[u8],
    dict: CompressionDict<'_>,
    scratch: &mut [u8],
    out: &mut [u8],
) -> Result<CompressStats, HxcError> {
    let n = input.len();
    if n <= HXC_HEADER_BYTES || n > HXC_MAX_BLOCK_BYTES {
        return Err(HxcError::Incompressible);
    }
    if dict.bytes.len() > zxc::MAX_DICT_BYTES {
        return Err(HxcError::BadDictionary);
    }
    let need_scratch = n.checked_mul(3).ok_or(HxcError::BufferTooSmall)?;
    if scratch.len() < need_scratch || out.len() < n {
        return Err(HxcError::BufferTooSmall);
    }

    // Fast exit for high-entropy / encrypted blocks unless a dictionary is provided.
    if dict.bytes.is_empty() && dag::looks_incompressible(input) {
        return Err(HxcError::Incompressible);
    }

    let (work_a, rest) = scratch.split_at_mut(n);
    let (work_b, work_c) = rest.split_at_mut(n);

    // Track the best payload strictly smaller than `n - HXC_HEADER_BYTES`.
    let payload_budget = n - HXC_HEADER_BYTES;
    let mut best_len = payload_budget; // must beat strictly (< best_len)
    let mut best_dag = TransformDag::IDENTITY;
    let mut best_backend = Backend::PivCo;
    let mut found = false;

    let out_payload = &mut out[HXC_HEADER_BYTES..n];

    // Step 1: Select top-2 structural DAGs (always include Identity if dict present).
    let mut top_dag = TransformDag::IDENTITY;
    let mut top_score = dag::score_transformed(input);
    let mut i = 1usize;
    while i < dag::CANDIDATE_DAGS.len() {
        let cand = dag::CANDIDATE_DAGS[i];
        if cand.encode(input, work_b, work_a).is_ok() {
            let s = dag::score_transformed(work_a);
            if s > top_score {
                top_score = s;
                top_dag = cand;
            }
        }
        i += 1;
    }

    // Evaluate Identity first (best for text/dictionaries/TBE), then `top_dag` if different.
    let dags_to_try: [TransformDag; 2] = [TransformDag::IDENTITY, top_dag];
    let dag_count = if top_dag == TransformDag::IDENTITY {
        1
    } else {
        2
    };

    let mut d_idx = 0usize;
    while d_idx < dag_count {
        let cur_dag = dags_to_try[d_idx];
        let src: &[u8] = if cur_dag == TransformDag::IDENTITY {
            input
        } else {
            cur_dag.encode(input, work_b, work_a)?;
            &work_a[..n]
        };

        // Candidate A: PivCo directly on transformed bytes (wins on RLE1 zeros & narrow symbols).
        if let Ok(plen) = pivco::encode_pivco(src, work_b) {
            if plen < best_len {
                best_len = plen;
                best_dag = cur_dag;
                best_backend = Backend::PivCo;
                out_payload[..plen].copy_from_slice(&work_b[..plen]);
                found = true;
            }
        }

        // Candidate B: ZXC split stream (with dictionary when supplied on Identity DAG).
        let use_dict = if cur_dag == TransformDag::IDENTITY {
            dict
        } else {
            CompressionDict::NONE
        };
        if let Ok(zlen) = zxc::encode_zxc(src, use_dict, work_c, work_b) {
            if zlen < best_len {
                best_len = zlen;
                best_dag = cur_dag;
                best_backend = Backend::Zxc;
                out_payload[..zlen].copy_from_slice(&work_b[..zlen]);
                found = true;
            }
            // Candidate C: ZXC + PivCo over the literals+sequences stream.
            // Prefix with 2-byte LE inner_len so decode is strictly bounded and exact.
            if zlen <= usize::from(u16::MAX) && work_c.len() >= 2 {
                if let Ok(plen) = pivco::encode_pivco(&work_b[..zlen], &mut work_c[2..]) {
                    let total_p = plen + 2;
                    if total_p < best_len {
                        best_len = total_p;
                        best_dag = cur_dag;
                        best_backend = Backend::ZxcPivCo;
                        out_payload[0..2].copy_from_slice(&(zlen as u16).to_le_bytes());
                        out_payload[2..total_p].copy_from_slice(&work_c[2..total_p]);
                        found = true;
                    }
                }
            }
        }

        // Candidate D: TCA-TBE triple-bitmap encoding (best on sparse/clustered u16 tiles).
        if cur_dag == TransformDag::IDENTITY {
            if let Ok(tlen) = tbe::encode_tbe(src, work_b) {
                if tlen < best_len {
                    best_len = tlen;
                    best_dag = cur_dag;
                    best_backend = Backend::Tbe;
                    out_payload[..tlen].copy_from_slice(&work_b[..tlen]);
                    found = true;
                }
                // Candidate E: TCA-TBE + PivCo entropy coding.
                if tlen <= usize::from(u16::MAX) && work_c.len() >= 2 {
                    if let Ok(plen) = pivco::encode_pivco(&work_b[..tlen], &mut work_c[2..]) {
                        let total_p = plen + 2;
                        if total_p < best_len {
                            best_len = total_p;
                            best_dag = cur_dag;
                            best_backend = Backend::TbePivCo;
                            out_payload[0..2].copy_from_slice(&(tlen as u16).to_le_bytes());
                            out_payload[2..total_p].copy_from_slice(&work_c[2..total_p]);
                            found = true;
                        }
                    }
                }
            }
        }

        d_idx += 1;
    }

    if !found {
        return Err(HxcError::Incompressible);
    }

    let used_dict_id = if best_dag == TransformDag::IDENTITY
        && matches!(best_backend, Backend::Zxc | Backend::ZxcPivCo)
    {
        dict.dict_id
    } else {
        0
    };

    let header_wo_crc = FrameHeader {
        dag: best_dag,
        backend: best_backend,
        dict_id: used_dict_id,
        raw_len: n,
        payload_crc32c: 0,
    }
    .encode();
    let crc = crc32c::crc32c_parts(
        &header_wo_crc[..12],
        &out[HXC_HEADER_BYTES..HXC_HEADER_BYTES + best_len],
    );
    let header = FrameHeader {
        dag: best_dag,
        backend: best_backend,
        dict_id: used_dict_id,
        raw_len: n,
        payload_crc32c: crc,
    };
    out[..HXC_HEADER_BYTES].copy_from_slice(&header.encode());
    let total = HXC_HEADER_BYTES + best_len;
    Ok(CompressStats {
        dag: best_dag,
        backend: best_backend,
        written_bytes: total,
        raw_bytes: n,
    })
}

/// Decompress a single HxC v1 frame into `out`, verifying CRC32C and exact length.
///
/// Requires `scratch.len() >= header.raw_len * 2` (for two-stage decoding and
/// inverse DAG transforms). Returns the number of bytes written (`header.raw_len`).
pub fn decompress_block(
    frame: &[u8],
    dict: CompressionDict<'_>,
    scratch: &mut [u8],
    out: &mut [u8],
) -> Result<usize, HxcError> {
    let header = FrameHeader::decode(frame)?;
    let raw_len = header.raw_len;
    if raw_len > HXC_MAX_BLOCK_BYTES || out.len() < raw_len {
        return Err(HxcError::BufferTooSmall);
    }
    if header.dict_id != 0 && header.dict_id != dict.dict_id {
        return Err(HxcError::DictionaryMismatch);
    }
    let payload = &frame[HXC_HEADER_BYTES..];
    if crc32c::crc32c_parts(&frame[..12], payload) != header.payload_crc32c {
        return Err(HxcError::BadChecksum);
    }
    let need_scratch = raw_len.checked_mul(2).ok_or(HxcError::BufferTooSmall)?;
    if scratch.len() < need_scratch {
        return Err(HxcError::BufferTooSmall);
    }

    let (buf_a, buf_b) = scratch.split_at_mut(raw_len);
    let active_dict = if header.dict_id == 0 {
        CompressionDict::NONE
    } else {
        dict
    };

    // Decode backend into `buf_a[..raw_len]`.
    match header.backend {
        Backend::PivCo => {
            pivco::decode_pivco(payload, raw_len, buf_a)?;
        }
        Backend::Zxc => {
            zxc::decode_zxc(payload, raw_len, active_dict, buf_a)?;
        }
        Backend::ZxcPivCo => {
            // Two-stage: unwrap PivCo into `buf_b`, then ZXC into `buf_a`.
            // Guard against corrupt payload expanding beyond `raw_len` bytes.
            let zlen = decode_pivco_bounded(payload, raw_len, buf_b)?;
            zxc::decode_zxc(&buf_b[..zlen], raw_len, active_dict, buf_a)?;
        }
        Backend::Tbe => {
            tbe::decode_tbe(payload, raw_len, buf_a)?;
        }
        Backend::TbePivCo => {
            let tlen = decode_pivco_bounded(payload, raw_len, buf_b)?;
            tbe::decode_tbe(&buf_b[..tlen], raw_len, buf_a)?;
        }
    }

    // Apply inverse DAG transform into `out[..raw_len]`.
    header
        .dag
        .decode(&buf_a[..raw_len], buf_b, &mut out[..raw_len])?;
    Ok(raw_len)
}

/// Decode a PivCo-wrapped intermediate stream whose exact decoded length is
/// stored in a 2-byte LE `inner_len` prefix at the start of `payload`.
fn decode_pivco_bounded(payload: &[u8], max_len: usize, out: &mut [u8]) -> Result<usize, HxcError> {
    if payload.len() < 2 {
        return Err(HxcError::CorruptStream);
    }
    let inner_len = usize::from(u16::from_le_bytes([payload[0], payload[1]]));
    if inner_len == 0 || inner_len >= max_len || inner_len > out.len() {
        return Err(HxcError::CorruptStream);
    }
    pivco::decode_pivco(&payload[2..], inner_len, out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn roundtrip_assert(input: &[u8], dict: CompressionDict<'_>) -> CompressStats {
        let mut scratch = [0u8; 4096 * 3];
        let mut compressed = [0u8; 4096];
        let mut decoded = [0u8; 4096];
        let Ok(stats) = compress_block_with_stats(input, dict, &mut scratch, &mut compressed)
        else {
            assert!(false, "expected compressible block");
            return CompressStats {
                dag: TransformDag::IDENTITY,
                backend: Backend::PivCo,
                written_bytes: 0,
                raw_bytes: input.len(),
            };
        };
        assert!(stats.written_bytes < input.len());
        let Ok(written) = decompress_block(
            &compressed[..stats.written_bytes],
            dict,
            &mut scratch,
            &mut decoded,
        ) else {
            assert!(false, "decode failed");
            return stats;
        };
        assert_eq!(written, input.len());
        assert_eq!(&decoded[..input.len()], input);
        stats
    }

    #[test]
    fn nth_set_bit_matches_naive_scan() {
        let masks: [u64; 5] = [0, 1, 0x8000_0000_0000_0001, 0xF0F0_0F0F_5555_AAAA, u64::MAX];
        for mask in masks {
            let mut expected = 0u32;
            for bit in 0..64u32 {
                if (mask & (1u64 << bit)) != 0 {
                    assert_eq!(tbe::nth_set_bit(mask, expected), Some(bit));
                    expected += 1;
                }
            }
            assert_eq!(tbe::nth_set_bit(mask, expected), None);
        }
    }

    #[test]
    fn all_dag_transforms_roundtrip_even_and_odd_lengths() {
        let mut input = [0u8; 257];
        for (i, b) in input.iter_mut().enumerate() {
            *b = ((i * 73 + 19) ^ (i >> 2)) as u8;
        }
        let mut tmp = [0u8; 257];
        let mut enc = [0u8; 257];
        let mut dec = [0u8; 257];
        for dag in dag::CANDIDATE_DAGS {
            for len in [1usize, 3, 4, 7, 8, 15, 64, 255, 257] {
                assert_eq!(dag.encode(&input[..len], &mut tmp, &mut enc), Ok(()));
                assert_eq!(dag.decode(&enc[..len], &mut tmp, &mut dec), Ok(()));
                assert_eq!(&dec[..len], &input[..len], "dag={dag:?} len={len}");
            }
        }
    }

    #[test]
    fn compresses_zero_page_to_tiny_rle1_frame() {
        let zeros = [0u8; 4096];
        let stats = roundtrip_assert(&zeros, CompressionDict::NONE);
        assert_eq!(stats.backend, Backend::PivCo);
        assert_eq!(stats.written_bytes, HXC_HEADER_BYTES + 2);
    }

    #[test]
    fn compresses_monotonic_u64_table_via_delta_shuffle_dag() {
        let mut block = [0u8; 4096];
        for i in 0..512usize {
            let val: u64 = 0x0000_0001_0000_0000 + (i as u64) * 4096;
            block[i * 8..i * 8 + 8].copy_from_slice(&val.to_le_bytes());
        }
        let stats = roundtrip_assert(&block, CompressionDict::NONE);
        assert!(
            stats.written_bytes < 256,
            "expected massive compression on monotonic u64 table, got {}",
            stats.written_bytes
        );
    }

    #[test]
    fn compresses_sparse_u16_tile_with_tbe() {
        let mut block = [0u8; 4096];
        let palette: [u16; 7] = [0x0000, 0x0010, 0x0020, 0x1000, 0x1234, 0x3C00, 0x3E00];
        for i in 0..2048usize {
            let val = if i % 29 == 0 {
                0xBEEFu16.wrapping_add(i as u16)
            } else {
                palette[(i * 5 + 3) % palette.len()]
            };
            block[i * 2..i * 2 + 2].copy_from_slice(&val.to_le_bytes());
        }
        let stats = roundtrip_assert(&block, CompressionDict::NONE);
        assert!(
            stats.written_bytes < 1600,
            "expected strong TBE/entropy ratio, got {} bytes",
            stats.written_bytes
        );
        // Also test standalone TBE encode/decode directly with odd length.
        let mut tbe_buf = [0u8; 4096];
        let mut out_buf = [0u8; 4096];
        let Ok(tlen) = tbe::encode_tbe(&block[..2047], &mut tbe_buf) else {
            assert!(false, "tbe encode failed");
            return;
        };
        assert!(tlen < 2047);
        assert_eq!(
            tbe::decode_tbe(&tbe_buf[..tlen], 2047, &mut out_buf),
            Ok(2047)
        );
        assert_eq!(&out_buf[..2047], &block[..2047]);
    }

    #[test]
    fn dictionary_improves_small_config_block_and_enforces_dict_id() {
        let dict_data = b"volume_uuid=00000000-0000-0000-0000-000000000000\n\
compression_policy=hxc\nencryption_policy=aes-256-gcm\n\
mount_options=journal,noatime,scrub\nservice_name=huesos-hxfs-service\n";
        let Ok(dict) = CompressionDict::new(42, dict_data) else {
            assert!(false, "dict init failed");
            return;
        };
        let mut block = [0u8; 512];
        let mut pos = 0usize;
        for line in [
            b"service_name=huesos-hxfs-service\n".as_slice(),
            b"compression_policy=hxc\n",
            b"encryption_policy=aes-256-gcm\n",
            b"mount_options=journal,noatime,scrub\n",
            b"volume_uuid=11112222-3333-4444-5555-666677778888\n",
        ] {
            let n = line.len().min(block.len() - pos);
            block[pos..pos + n].copy_from_slice(&line[..n]);
            pos += n;
        }
        let stats_dict = roundtrip_assert(&block[..pos], dict);
        let mut scratch = [0u8; 4096 * 3];
        let mut comp = [0u8; 4096];
        let mut out = [0u8; 4096];
        let len_nodict = compress_block(
            &block[..pos],
            CompressionDict::NONE,
            &mut scratch,
            &mut comp,
        )
        .unwrap_or(pos);
        assert!(
            stats_dict.written_bytes < len_nodict,
            "dict={} should beat nodict={}",
            stats_dict.written_bytes,
            len_nodict
        );
        // Wrong dictionary id must fail closed.
        let mut comp_dict = [0u8; 4096];
        let Ok(clen) = compress_block(&block[..pos], dict, &mut scratch, &mut comp_dict) else {
            assert!(false, "dict compress failed");
            return;
        };
        let Ok(hdr) = FrameHeader::decode(&comp_dict[..clen]) else {
            assert!(false, "header decode failed");
            return;
        };
        if hdr.dict_id != 0 {
            let Ok(wrong) = CompressionDict::new(99, dict_data) else {
                assert!(false, "wrong dict init failed");
                return;
            };
            assert_eq!(
                decompress_block(&comp_dict[..clen], wrong, &mut scratch, &mut out),
                Err(HxcError::DictionaryMismatch)
            );
        }
    }

    #[test]
    fn high_entropy_block_fails_closed_as_incompressible() {
        // xorshift64 pseudo-random bytes
        let mut x: u64 = 0xDEAD_BEEF_CAFE_BABE;
        let mut block = [0u8; 4096];
        for b in block.iter_mut() {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            *b = (x >> 24) as u8;
        }
        let mut scratch = [0u8; 4096 * 3];
        let mut out = [0u8; 4096];
        assert_eq!(
            compress_block(&block, CompressionDict::NONE, &mut scratch, &mut out),
            Err(HxcError::Incompressible)
        );
    }

    #[test]
    fn seek_table_provides_o1_random_access_across_multiple_groups() {
        const BLOCKS: usize = 130; // > 2 groups of K=64
        let mut sizes = [0u32; BLOCKS];
        let mut expected_offsets = [0u64; BLOCKS];
        let mut acc = 0u64;
        for i in 0..BLOCKS {
            expected_offsets[i] = acc;
            sizes[i] = 100 + ((i * 37) % 3900) as u32;
            acc += u64::from(sizes[i]);
        }
        const TBYTES: usize = seek_table_bytes(BLOCKS);
        let mut table = [0u8; TBYTES];
        assert_eq!(encode_seek_table(&sizes, 4096, &mut table), Ok(table.len()));

        for i in 0..BLOCKS {
            assert_eq!(
                seek_block_range(&table, i),
                Ok((expected_offsets[i], sizes[i]))
            );
        }
        assert_eq!(
            seek_block_range(&table, BLOCKS),
            Err(HxcError::SeekOutOfRange)
        );
        // Bit-flip detection inside seek table.
        table[zxc::SEEK_HEADER_BYTES + 20] ^= 0x01;
        assert_eq!(seek_block_range(&table, 0), Err(HxcError::BadChecksum));
    }

    #[test]
    fn single_bit_flip_is_always_rejected_without_panic() {
        let mut block = [0u8; 4096];
        for i in 0..4096usize {
            block[i] = if i % 4 == 0 { (i / 16) as u8 } else { 0 };
        }
        let mut scratch = [0u8; 4096 * 3];
        let mut comp = [0u8; 4096];
        let mut out = [0u8; 4096];
        let Ok(clen) = compress_block(&block, CompressionDict::NONE, &mut scratch, &mut comp)
        else {
            assert!(false, "compress failed");
            return;
        };
        // Flip every single bit of every byte in the frame.
        for pos in 0..clen {
            for bit in 0..8u8 {
                let mut mutated = [0u8; 4096];
                mutated[..clen].copy_from_slice(&comp[..clen]);
                mutated[pos] ^= 1u8 << bit;
                let res = decompress_block(
                    &mutated[..clen],
                    CompressionDict::NONE,
                    &mut scratch,
                    &mut out,
                );
                assert!(
                    res.is_err(),
                    "bit flip at byte {pos} bit {bit} was silently accepted"
                );
            }
        }
        // Truncations never panic.
        for trunc in 0..clen {
            assert!(decompress_block(
                &comp[..trunc],
                CompressionDict::NONE,
                &mut scratch,
                &mut out
            )
            .is_err());
        }
    }

    #[test]
    fn malformed_raw_backend_streams_fail_closed_without_panic() {
        let mut x: u64 = 0x1234_5678_9ABC_DEF0;
        let mut junk = [0u8; 128];
        let mut out = [0u8; 256];
        for iter in 0..200usize {
            let len = (iter * 13) % junk.len();
            for b in &mut junk[..len] {
                x ^= x << 13;
                x ^= x >> 7;
                x ^= x << 17;
                *b = (x >> 16) as u8;
            }
            let _ = pivco::decode_pivco(&junk[..len], 64, &mut out);
            let _ = tbe::decode_tbe(&junk[..len], 64, &mut out);
            let _ = zxc::decode_zxc(&junk[..len], 64, CompressionDict::NONE, &mut out);
            let _ = seek_block_range(&junk[..len], iter % 8);
        }
    }

    #[test]
    fn deterministic_zero_heap_fuzz_roundtrip_and_sek1_view() {
        let mut rng: u64 = 0xCAFE_BABE_DEAD_BEEFu64;
        let mut raw = [0u8; 2048];
        let mut work_c = [0u8; 2048 * 3];
        let mut work_d = [0u8; 2048 * 2];
        let mut frame = [0u8; 2048];
        let mut out = [0u8; 2048];
        let mut sizes = [0u32; 70];
        let mut tbl = [0u8; seek_table_bytes(70)];

        for iter in 0..120usize {
            let len = 64 + ((iter * 97) % (raw.len() - 64));
            let mode = iter % 4;
            for (i, b) in raw[..len].iter_mut().enumerate() {
                rng ^= rng << 13;
                rng ^= rng >> 7;
                rng ^= rng << 17;
                *b = match mode {
                    0 => 0,
                    1 => ((i / 8) as u8).wrapping_mul(3),
                    2 => ((i % 7) as u8) * 16,
                    _ => (rng & 0x0F) as u8,
                };
            }
            if let Ok(n) =
                compress_block(&raw[..len], CompressionDict::NONE, &mut work_c, &mut frame)
            {
                assert!(n < len);
                let dec = decompress_block(
                    &frame[..n],
                    CompressionDict::NONE,
                    &mut work_d,
                    &mut out[..len],
                );
                assert_eq!(dec, Ok(len));
                assert_eq!(&out[..len], &raw[..len]);
                if n > 1 {
                    assert!(decompress_block(
                        &frame[..n - 1],
                        CompressionDict::NONE,
                        &mut work_d,
                        &mut out[..len],
                    )
                    .is_err());
                }
                sizes[iter % sizes.len()] = n as u32;
            } else {
                sizes[iter % sizes.len()] = len as u32;
            }
        }

        let written = encode_seek_table(&sizes, 2048, &mut tbl);
        assert!(written.is_ok());
        if let Ok(tlen) = written {
            let view = SeekTableView::parse(&tbl[..tlen]);
            assert!(view.is_ok());
            if let Ok(v) = view {
                assert_eq!(v.block_count(), sizes.len());
                let mut expected_off = 0u64;
                for (i, &sz) in sizes.iter().enumerate() {
                    assert_eq!(v.block_range(i), Ok((expected_off, sz)));
                    expected_off += u64::from(sz);
                }
                assert_eq!(v.block_range(sizes.len()), Err(HxcError::SeekOutOfRange));
            }
        }
    }
}
