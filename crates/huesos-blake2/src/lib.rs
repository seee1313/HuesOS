//! `huesos-blake2` — minimal, dependency-free BLAKE2b-512 (RFC 7693).
//!
//! Why this exists in-tree: Limine verifies `limine.conf` file references
//! against appended BLAKE2b-512 digests (`boot():/path#<128 hex chars>`),
//! and the UEFI installer must compute those digests for the kernel and HBI
//! images it writes to the ESP. The host `b2sum` tool cannot run in ring 3,
//! and no other crate in the workspace implements BLAKE2, so the hash lives
//! here.
//!
//! Only the unkeyed 512-bit configuration used by Limine is implemented
//! (`blake2b512`). The streaming [`Blake2b512`] state supports incremental
//! hashing of multi-megabyte boot images without buffering them whole.
//!
//! This module is pure, `no_std`-compatible data processing: no `unsafe`,
//! no allocation required by the core API (the convenience helpers use
//! `alloc` behind the default feature set, mirroring sibling crates).

#![no_std]
#![forbid(unsafe_code)]

extern crate alloc;

use alloc::vec::Vec;

/// Digest size of BLAKE2b-512 in bytes.
pub const HASH_LEN: usize = 64;

/// Block size of BLAKE2b in bytes.
pub const BLOCK_LEN: usize = 128;

/// SHA-512 initial values — also the BLAKE2b IV (RFC 7693 section 2.6).
const IV: [u64; 8] = [
    0x6a09_e667_f3bc_c908,
    0xbb67_ae85_84ca_a73b,
    0x3c6e_f372_fe94_f82b,
    0xa54f_f53a_5f1d_36f1,
    0x510e_527f_ade6_82d1,
    0x9b05_688c_2b3e_6c1f,
    0x1f83_d9ab_fb41_bd6b,
    0x5be0_cd19_137e_2179,
];

/// Message-word permutations for the 12 compression rounds (RFC 7693).
const SIGMA: [[usize; 16]; 12] = [
    [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15],
    [14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3],
    [11, 8, 12, 0, 5, 2, 15, 13, 10, 14, 3, 6, 7, 1, 9, 4],
    [7, 9, 3, 1, 13, 12, 11, 14, 2, 6, 5, 10, 4, 0, 15, 8],
    [9, 0, 5, 7, 2, 4, 10, 15, 14, 1, 11, 12, 6, 8, 3, 13],
    [2, 12, 6, 10, 0, 11, 8, 3, 4, 13, 7, 5, 15, 14, 1, 9],
    [12, 5, 1, 15, 14, 13, 4, 10, 0, 7, 6, 3, 9, 2, 8, 11],
    [13, 11, 7, 14, 12, 1, 3, 9, 5, 0, 15, 4, 8, 6, 2, 10],
    [6, 15, 14, 9, 11, 3, 0, 8, 12, 2, 13, 7, 1, 4, 10, 5],
    [10, 2, 8, 4, 7, 6, 1, 5, 15, 11, 9, 14, 3, 12, 13, 0],
    [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15],
    [14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3],
];

const fn rotr64(x: u64, n: u32) -> u64 {
    (x >> n) | (x << (64 - n))
}

/// Streaming BLAKE2b-512 state.
#[derive(Clone)]
pub struct Blake2b512 {
    h: [u64; 8],
    buf: [u8; BLOCK_LEN],
    /// Bytes currently held in `buf`.
    buf_len: usize,
    /// Total bytes absorbed so far, low 64 bits.
    t_lo: u64,
    /// Total bytes absorbed so far, high 64 bits.
    t_hi: u64,
}

impl Default for Blake2b512 {
    fn default() -> Self {
        Self::new()
    }
}

impl Blake2b512 {
    /// Fresh unkeyed BLAKE2b-512 state.
    pub const fn new() -> Self {
        // Parameter block for keylen=0, outlen=64: h[0] ^= 0x01010000 ^ 0 ^ 64.
        let mut h = IV;
        h[0] ^= 0x0101_0000 ^ 64;
        Self {
            h,
            buf: [0u8; BLOCK_LEN],
            buf_len: 0,
            t_lo: 0,
            t_hi: 0,
        }
    }

    /// Absorb more input.
    ///
    /// A full buffer is only compressed once more data provably follows
    /// (in this call or a later non-empty one): until then it may still
    /// be the message's final block, which must carry `last = true` and
    /// the total-length counter. This mirrors the reference
    /// implementation's lazy-final-block rule.
    pub fn update(&mut self, data: &[u8]) {
        if data.is_empty() {
            return;
        }
        // A buffer left full by an earlier call is no longer potentially
        // final, so it can be compressed now.
        if self.buf_len == BLOCK_LEN {
            let block = self.buf;
            self.advance_counter(BLOCK_LEN as u64);
            self.compress(&block, false);
            self.buf_len = 0;
        }
        let mut data = data;
        while !data.is_empty() {
            let take = core::cmp::min(BLOCK_LEN - self.buf_len, data.len());
            self.buf[self.buf_len..self.buf_len + take].copy_from_slice(&data[..take]);
            self.buf_len += take;
            data = &data[take..];
            if self.buf_len == BLOCK_LEN {
                if data.is_empty() {
                    // Possibly the final block: keep it pending.
                    break;
                }
                let block = self.buf;
                self.advance_counter(BLOCK_LEN as u64);
                self.compress(&block, false);
                self.buf_len = 0;
            }
        }
    }

    /// Consume the state and produce the 64-byte digest.
    pub fn finalize(mut self) -> [u8; HASH_LEN] {
        // The pending buffer (0..=128 bytes) is the final block: zero-pad
        // it and charge the counter with its real length so `t` equals the
        // total message size, as RFC 7693 requires.
        let pending = self.buf_len;
        for byte in &mut self.buf[pending..] {
            *byte = 0;
        }
        self.advance_counter(pending as u64);
        let block = self.buf;
        self.compress(&block, true);
        let mut out = [0u8; HASH_LEN];
        for (i, word) in self.h.iter().enumerate() {
            out[i * 8..i * 8 + 8].copy_from_slice(&word.to_le_bytes());
        }
        out
    }

    fn advance_counter(&mut self, delta: u64) {
        let new_lo = self.t_lo.wrapping_add(delta);
        let carry = u64::from(new_lo < self.t_lo);
        self.t_lo = new_lo;
        self.t_hi = self.t_hi.wrapping_add(carry);
    }

    fn compress(&mut self, block: &[u8; BLOCK_LEN], last: bool) {
        let mut m = [0u64; 16];
        for (i, word) in m.iter_mut().enumerate() {
            let mut buf = [0u8; 8];
            buf.copy_from_slice(&block[i * 8..i * 8 + 8]);
            *word = u64::from_le_bytes(buf);
        }

        let mut v = [0u64; 16];
        v[..8].copy_from_slice(&self.h);
        v[8..].copy_from_slice(&IV);
        v[12] ^= self.t_lo;
        v[13] ^= self.t_hi;
        if last {
            v[14] = !v[14];
        }

        for round in 0..12 {
            let s = &SIGMA[round];
            g(&mut v, 0, 4, 8, 12, m[s[0]], m[s[1]]);
            g(&mut v, 1, 5, 9, 13, m[s[2]], m[s[3]]);
            g(&mut v, 2, 6, 10, 14, m[s[4]], m[s[5]]);
            g(&mut v, 3, 7, 11, 15, m[s[6]], m[s[7]]);
            g(&mut v, 0, 5, 10, 15, m[s[8]], m[s[9]]);
            g(&mut v, 1, 6, 11, 12, m[s[10]], m[s[11]]);
            g(&mut v, 2, 7, 8, 13, m[s[12]], m[s[13]]);
            g(&mut v, 3, 4, 9, 14, m[s[14]], m[s[15]]);
        }

        for i in 0..8 {
            self.h[i] ^= v[i] ^ v[i + 8];
        }
    }
}

#[inline(always)]
fn g(v: &mut [u64; 16], a: usize, b: usize, c: usize, d: usize, x: u64, y: u64) {
    v[a] = v[a].wrapping_add(v[b]).wrapping_add(x);
    v[d] = rotr64(v[d] ^ v[a], 32);
    v[c] = v[c].wrapping_add(v[d]);
    v[b] = rotr64(v[b] ^ v[c], 24);
    v[a] = v[a].wrapping_add(v[b]).wrapping_add(y);
    v[d] = rotr64(v[d] ^ v[a], 16);
    v[c] = v[c].wrapping_add(v[d]);
    v[b] = rotr64(v[b] ^ v[c], 63);
}

/// One-shot BLAKE2b-512 of `data`.
pub fn blake2b512(data: &[u8]) -> [u8; HASH_LEN] {
    let mut hasher = Blake2b512::new();
    hasher.update(data);
    hasher.finalize()
}

/// Lowercase hex encoding of a BLAKE2b-512 digest (128 characters), the
/// exact form Limine appends after `#` in `limine.conf` paths.
pub fn blake2b512_hex(data: &[u8]) -> [u8; HASH_LEN * 2] {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let digest = blake2b512(data);
    let mut out = [0u8; HASH_LEN * 2];
    for (i, byte) in digest.iter().enumerate() {
        out[i * 2] = HEX[(byte >> 4) as usize];
        out[i * 2 + 1] = HEX[(byte & 0x0f) as usize];
    }
    out
}

/// Streaming hex helper for large images: hash in chunks without ever
/// holding the whole input.
pub struct HexHasher {
    state: Blake2b512,
}

impl HexHasher {
    /// New streaming hex hasher.
    pub fn new() -> Self {
        Self {
            state: Blake2b512::new(),
        }
    }

    /// Absorb another chunk of input.
    pub fn update(&mut self, data: &[u8]) {
        self.state.update(data);
    }

    /// Finish and return the 128-character lowercase hex digest.
    pub fn finish_hex(self) -> Vec<u8> {
        let digest = self.state.finalize();
        const HEX: &[u8; 16] = b"0123456789abcdef";
        let mut out = Vec::with_capacity(HASH_LEN * 2);
        for byte in digest {
            out.push(HEX[(byte >> 4) as usize]);
            out.push(HEX[(byte & 0x0f) as usize]);
        }
        out
    }
}

impl Default for HexHasher {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(bytes: &[u8]) -> alloc::string::String {
        let mut s = alloc::string::String::new();
        for b in bytes {
            use alloc::fmt::Write;
            let _ = write!(s, "{b:02x}");
        }
        s
    }

    /// RFC 7693 / reference test vector: BLAKE2b-512 of the empty input.
    #[test]
    fn empty_input_vector() {
        let digest = blake2b512(b"");
        assert_eq!(
            hex(&digest),
            "786a02f742015903c6c6fd852552d272912f4740e15847618a86e217f71f5419d25e1031afee585313896444934eb04b903a685b1448b755d56f701afe9be2ce"
        );
    }

    /// Reference test vector: BLAKE2b-512 of "abc".
    #[test]
    fn abc_input_vector() {
        let digest = blake2b512(b"abc");
        assert_eq!(
            hex(&digest),
            "ba80a53f981c4d0d6a2797b69f12f6e94c212f14685ac4b74b12bb6fdbffa2d17d87c5392aab792dc252d5de4533cc9518d38aa8dbf1925ab92386edd4009923"
        );
    }

    /// Multi-block streaming must equal one-shot for inputs spanning the
    /// 128-byte block boundary (catches counter/last-block bugs).
    #[test]
    fn streaming_matches_one_shot() {
        let mut data = alloc::vec![0u8; 550];
        for (i, b) in data.iter_mut().enumerate() {
            *b = (i % 251) as u8;
        }
        let one_shot = blake2b512(&data);

        // Chunk sizes that straddle block boundaries awkwardly.
        for chunk in [1usize, 7, 63, 127, 128, 129, 256] {
            let mut state = Blake2b512::new();
            let mut off = 0;
            while off < data.len() {
                let end = core::cmp::min(off + chunk, data.len());
                state.update(&data[off..end]);
                off = end;
            }
            assert_eq!(state.finalize(), one_shot, "chunk size {chunk}");
        }
    }

    /// Exactly-one-block and exactly-two-block inputs (the `update`
    /// fast paths) must hash correctly.
    #[test]
    fn block_aligned_lengths() {
        for len in [128usize, 256, 384] {
            let data = alloc::vec![0xa5u8; len];
            let mut state = Blake2b512::new();
            state.update(&data);
            assert_eq!(state.finalize(), blake2b512(&data), "len {len}");
        }
    }

    /// The hex helper must produce the lowercase 128-char form Limine
    /// expects, consistent with the raw digest.
    #[test]
    fn hex_form() {
        let digest = blake2b512(b"");
        let hexed = blake2b512_hex(b"");
        assert_eq!(hexed.len(), 128);
        let expected = hex(&digest);
        let got = alloc::string::String::from_utf8(hexed.to_vec()).expect("ascii hex");
        assert_eq!(got, expected);
    }

    /// Ground-truth vectors from a spec-compliant BLAKE2b implementation
    /// (Python `hashlib.blake2b(digest_size=64)`) over the pattern
    /// `bytes(i % 251)`, covering short, block-boundary, exact-multiple
    /// and multi-block lengths. Each is checked both one-shot and with
    /// chunked feeds that straddle the 128-byte block boundary.
    #[test]
    fn hashlib_ground_truth_vectors() {
        const CASES: &[(usize, &str)] = &[
            (
                127,
                "b6292669ccd38d5f01caae96ba272c76a879a45743afa0725d83b9ebb26665b73\
                 1f1848c52f11972b6644f554c064fa90780dbbbf3a89d4fc31f67df3e5857ef",
            ),
            (
                128,
                "2319e3789c47e2daa5fe807f61bec2a1a6537fa03f19ff32e87eecbfd64b7e0e\
                 8ccff439ac333b040f19b0c4ddd11a61e24ac1fe0f10a039806c5dcc0da3d115",
            ),
            (
                129,
                "f59711d44a031d5f97a9413c065d1e614c417ede998590325f49bad2fd444d3e\
                 4418be19aec4e11449ac1a57207898bc57d76a1bcf3566292c20c683a5c4648f",
            ),
            (
                255,
                "fe2c02da499516b0e9fb2dd70c49eb3629039f632e20a880946fb7bc97a7ab09\
                 deb7d48774d7f0648141c9d9ede19ae6e0dbf07863a128cf4b00195f0f179f74",
            ),
            (
                256,
                "93463ac058b6163eb43be3f5bb32b28541498f4e3366f1effe253ad44e1e076e\
                 41c3616046027c82a7124f8f4746668ad10b12e8e25a95ac8f3151df01cd5a93",
            ),
            (
                1000,
                "c11e1c0340bd7e5a1b275f1230c962fad215ecb1391486e74e31b960a2f29963\
                 81a5fad092da06841d5f26e38f6ecfeaf441acbcd1c2de61aef121e7927175f5",
            ),
        ];
        for &(len, expected) in CASES {
            let data: alloc::vec::Vec<u8> = (0..len as u32).map(|i| (i % 251) as u8).collect();
            let expected = expected
                .lines()
                .collect::<alloc::string::String>()
                .replace(' ', "");
            assert_eq!(hex(&blake2b512(&data)), expected, "one-shot len {len}");
            for chunk in [1usize, 63, 127, 128, 129, 256] {
                let mut state = Blake2b512::new();
                let mut off = 0;
                while off < data.len() {
                    let end = core::cmp::min(off + chunk, data.len());
                    state.update(&data[off..end]);
                    off = end;
                }
                assert_eq!(hex(&state.finalize()), expected, "chunk {chunk} len {len}");
            }
        }
    }

    /// Streaming hex hasher equals one-shot hex.
    #[test]
    fn streaming_hex_matches() {
        let data: alloc::vec::Vec<u8> = (0..1000u32).map(|i| (i % 253) as u8).collect();
        let mut hasher = HexHasher::new();
        hasher.update(&data[..500]);
        hasher.update(&data[500..]);
        let streamed = hasher.finish_hex();
        assert_eq!(streamed, blake2b512_hex(&data).to_vec());
    }
}
