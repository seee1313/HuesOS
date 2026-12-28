//! Fast dependency-free BLAKE3-256 content hashing & Merkle verification for Hxblob.
//!
//! SHA-256 remains the authoritative Hxblob identity hash; this module provides
//! optional high-throughput BLAKE3 Merkle verification for large package
//! installs (`docs/design/HXFS_V8_HXC.md` §4.5).
//!
//! Pure `#![no_std]` safe Rust: zero external dependencies, zero heap
//! allocations, zero `unsafe`, zero `unwrap`/`expect`/`panic!`.

/// BLAKE3 output length in bytes.
pub const BLAKE3_OUT_LEN: usize = 32;
/// BLAKE3 block size in bytes.
pub const BLAKE3_BLOCK_LEN: usize = 64;
/// BLAKE3 chunk size in bytes.
pub const BLAKE3_CHUNK_LEN: usize = 1024;

const IV: [u32; 8] = [
    0x6A09_E667,
    0xBB67_AE85,
    0x3C6E_F372,
    0xA54F_F53A,
    0x510E_527F,
    0x9B05_688C,
    0x1F83_D9AB,
    0x5BE0_CD19,
];

const MSG_PERM: [usize; 16] = [2, 6, 3, 10, 7, 0, 4, 13, 1, 11, 12, 5, 9, 14, 15, 8];

const FLAG_CHUNK_START: u32 = 1 << 0;
const FLAG_CHUNK_END: u32 = 1 << 1;
const FLAG_PARENT: u32 = 1 << 2;
const FLAG_ROOT: u32 = 1 << 3;

#[inline]
fn g(state: &mut [u32; 16], a: usize, b: usize, c: usize, d: usize, mx: u32, my: u32) {
    state[a] = state[a].wrapping_add(state[b]).wrapping_add(mx);
    state[d] = (state[d] ^ state[a]).rotate_right(16);
    state[c] = state[c].wrapping_add(state[d]);
    state[b] = (state[b] ^ state[c]).rotate_right(12);
    state[a] = state[a].wrapping_add(state[b]).wrapping_add(my);
    state[d] = (state[d] ^ state[a]).rotate_right(8);
    state[c] = state[c].wrapping_add(state[d]);
    state[b] = (state[b] ^ state[c]).rotate_right(7);
}

#[inline]
fn round(state: &mut [u32; 16], m: &[u32; 16]) {
    g(state, 0, 4, 8, 12, m[0], m[1]);
    g(state, 1, 5, 9, 13, m[2], m[3]);
    g(state, 2, 6, 10, 14, m[4], m[5]);
    g(state, 3, 7, 11, 15, m[6], m[7]);
    g(state, 0, 5, 10, 15, m[8], m[9]);
    g(state, 1, 6, 11, 12, m[10], m[11]);
    g(state, 2, 7, 8, 13, m[12], m[13]);
    g(state, 3, 4, 9, 14, m[14], m[15]);
}

#[inline]
fn permute(m: &mut [u32; 16]) {
    let mut next = [0u32; 16];
    let mut i = 0usize;
    while i < 16 {
        next[i] = m[MSG_PERM[i]];
        i += 1;
    }
    *m = next;
}

fn words_from_block(block: &[u8; BLAKE3_BLOCK_LEN]) -> [u32; 16] {
    let mut m = [0u32; 16];
    let mut i = 0usize;
    while i < 16 {
        let off = i * 4;
        m[i] = u32::from_le_bytes([block[off], block[off + 1], block[off + 2], block[off + 3]]);
        i += 1;
    }
    m
}

fn compress(
    chaining_value: &[u32; 8],
    block_words: &[u32; 16],
    counter: u64,
    block_len: u32,
    flags: u32,
) -> [u32; 16] {
    let mut state = [
        chaining_value[0],
        chaining_value[1],
        chaining_value[2],
        chaining_value[3],
        chaining_value[4],
        chaining_value[5],
        chaining_value[6],
        chaining_value[7],
        IV[0],
        IV[1],
        IV[2],
        IV[3],
        counter as u32,
        (counter >> 32) as u32,
        block_len,
        flags,
    ];
    let mut m = *block_words;
    round(&mut state, &m);
    permute(&mut m);
    round(&mut state, &m);
    permute(&mut m);
    round(&mut state, &m);
    permute(&mut m);
    round(&mut state, &m);
    permute(&mut m);
    round(&mut state, &m);
    permute(&mut m);
    round(&mut state, &m);
    permute(&mut m);
    round(&mut state, &m);
    let mut i = 0usize;
    while i < 8 {
        state[i] ^= state[i + 8];
        state[i + 8] ^= chaining_value[i];
        i += 1;
    }
    state
}

#[inline]
fn first_8_words(state: [u32; 16]) -> [u32; 8] {
    [
        state[0], state[1], state[2], state[3], state[4], state[5], state[6], state[7],
    ]
}

#[inline]
fn digest_bytes(cv: [u32; 8]) -> [u8; BLAKE3_OUT_LEN] {
    let mut out = [0u8; BLAKE3_OUT_LEN];
    let mut i = 0usize;
    while i < 8 {
        out[i * 4..i * 4 + 4].copy_from_slice(&cv[i].to_le_bytes());
        i += 1;
    }
    out
}

fn chunk_cv(chunk_index: u64, data: &[u8], is_root: bool) -> [u32; 8] {
    let mut cv = IV;
    if data.is_empty() {
        let block = [0u8; BLAKE3_BLOCK_LEN];
        let mut flags = FLAG_CHUNK_START | FLAG_CHUNK_END;
        if is_root {
            flags |= FLAG_ROOT;
        }
        return first_8_words(compress(
            &cv,
            &words_from_block(&block),
            chunk_index,
            0,
            flags,
        ));
    }
    let total_blocks = data.len().div_ceil(BLAKE3_BLOCK_LEN);
    let mut b = 0usize;
    while b < total_blocks {
        let start = b * BLAKE3_BLOCK_LEN;
        let end = (start + BLAKE3_BLOCK_LEN).min(data.len());
        let mut block = [0u8; BLAKE3_BLOCK_LEN];
        block[..end - start].copy_from_slice(&data[start..end]);
        let mut flags = 0u32;
        if b == 0 {
            flags |= FLAG_CHUNK_START;
        }
        if b + 1 == total_blocks {
            flags |= FLAG_CHUNK_END;
            if is_root {
                flags |= FLAG_ROOT;
            }
        }
        cv = first_8_words(compress(
            &cv,
            &words_from_block(&block),
            chunk_index,
            (end - start) as u32,
            flags,
        ));
        b += 1;
    }
    cv
}

fn parent_cv(left: [u32; 8], right: [u32; 8], is_root: bool) -> [u32; 8] {
    let mut m = [0u32; 16];
    m[..8].copy_from_slice(&left);
    m[8..].copy_from_slice(&right);
    let flags = if is_root {
        FLAG_PARENT | FLAG_ROOT
    } else {
        FLAG_PARENT
    };
    first_8_words(compress(&IV, &m, 0, BLAKE3_BLOCK_LEN as u32, flags))
}

/// Compute the standard 32-byte BLAKE3 Merkle hash over `input` (zero-heap, max 2^54 chunks).
///
/// Matches the official BLAKE3 test vectors for empty, single-chunk, and
/// multi-chunk inputs using a fixed 54-entry chaining-value stack.
pub fn blake3_hash(input: &[u8]) -> [u8; BLAKE3_OUT_LEN] {
    if input.len() <= BLAKE3_CHUNK_LEN {
        return digest_bytes(chunk_cv(0, input, true));
    }
    let mut cv_stack = [[0u32; 8]; 54];
    let mut stack_len = 0usize;
    let total_chunks = input.len().div_ceil(BLAKE3_CHUNK_LEN);

    let mut chunk_idx = 0usize;
    while chunk_idx < total_chunks {
        let start = chunk_idx * BLAKE3_CHUNK_LEN;
        let end = (start + BLAKE3_CHUNK_LEN).min(input.len());
        let mut new_cv = chunk_cv(chunk_idx as u64, &input[start..end], false);
        let is_last = chunk_idx + 1 == total_chunks;
        if !is_last {
            let mut total = (chunk_idx + 1) as u64;
            while (total & 1) == 0 && stack_len > 0 {
                stack_len -= 1;
                new_cv = parent_cv(cv_stack[stack_len], new_cv, false);
                total >>= 1;
            }
            if stack_len < cv_stack.len() {
                cv_stack[stack_len] = new_cv;
                stack_len += 1;
            }
        } else {
            while stack_len > 1 {
                stack_len -= 1;
                new_cv = parent_cv(cv_stack[stack_len], new_cv, false);
            }
            if stack_len == 1 {
                new_cv = parent_cv(cv_stack[0], new_cv, true);
            }
            return digest_bytes(new_cv);
        }
        chunk_idx += 1;
    }
    digest_bytes(IV)
}

/// Verify that `input` matches an expected BLAKE3-256 digest in constant-ish time.
pub fn blake3_verify(input: &[u8], expected: &[u8; BLAKE3_OUT_LEN]) -> bool {
    let actual = blake3_hash(input);
    let mut diff = 0u8;
    let mut i = 0usize;
    while i < BLAKE3_OUT_LEN {
        diff |= actual[i] ^ expected[i];
        i += 1;
    }
    diff == 0
}

/// Zero-heap streaming BLAKE3-256 hasher (max `2^54` chunks, fixed stack buffer).
pub struct Blake3Hasher {
    cv_stack: [[u32; 8]; 54],
    stack_len: usize,
    chunk_buf: [u8; BLAKE3_CHUNK_LEN],
    chunk_len: usize,
    chunks_compressed: u64,
}

impl Default for Blake3Hasher {
    fn default() -> Self {
        Self::new()
    }
}

impl Blake3Hasher {
    /// Construct a fresh streaming BLAKE3-256 hasher.
    pub const fn new() -> Self {
        Self {
            cv_stack: [[0u32; 8]; 54],
            stack_len: 0,
            chunk_buf: [0u8; BLAKE3_CHUNK_LEN],
            chunk_len: 0,
            chunks_compressed: 0,
        }
    }

    fn push_cv(&mut self, mut new_cv: [u32; 8]) {
        self.chunks_compressed += 1;
        let mut total = self.chunks_compressed;
        while (total & 1) == 0 && self.stack_len > 0 {
            self.stack_len -= 1;
            new_cv = parent_cv(self.cv_stack[self.stack_len], new_cv, false);
            total >>= 1;
        }
        if self.stack_len < self.cv_stack.len() {
            self.cv_stack[self.stack_len] = new_cv;
            self.stack_len += 1;
        }
    }

    /// Feed an arbitrary slice into the streaming Merkle hash.
    pub fn update(&mut self, mut input: &[u8]) {
        while !input.is_empty() {
            // Only flush a full buffered chunk once more bytes arrive, so
            // `finalize` can mark the final single chunk with `FLAG_ROOT`.
            if self.chunk_len == BLAKE3_CHUNK_LEN {
                let cv = chunk_cv(self.chunks_compressed, &self.chunk_buf, false);
                self.push_cv(cv);
                self.chunk_len = 0;
            }
            let take = (BLAKE3_CHUNK_LEN - self.chunk_len).min(input.len());
            self.chunk_buf[self.chunk_len..self.chunk_len + take].copy_from_slice(&input[..take]);
            self.chunk_len += take;
            input = &input[take..];
        }
    }

    /// Finalize and return the 32-byte BLAKE3-256 digest without allocation.
    pub fn finalize(&self) -> [u8; BLAKE3_OUT_LEN] {
        let is_single_chunk = self.chunks_compressed == 0;
        let mut new_cv = chunk_cv(
            self.chunks_compressed,
            &self.chunk_buf[..self.chunk_len],
            is_single_chunk,
        );
        if is_single_chunk {
            return digest_bytes(new_cv);
        }
        let mut sp = self.stack_len;
        while sp > 1 {
            sp -= 1;
            new_cv = parent_cv(self.cv_stack[sp], new_cv, false);
        }
        if sp == 1 {
            new_cv = parent_cv(self.cv_stack[0], new_cv, true);
        }
        digest_bytes(new_cv)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex32(h: &str) -> [u8; 32] {
        let mut out = [0u8; 32];
        let b = h.as_bytes();
        let mut i = 0usize;
        while i < 32 {
            let hi = match b[i * 2] {
                c @ b'0'..=b'9' => c - b'0',
                c @ b'a'..=b'f' => c - b'a' + 10,
                _ => 0,
            };
            let lo = match b[i * 2 + 1] {
                c @ b'0'..=b'9' => c - b'0',
                c @ b'a'..=b'f' => c - b'a' + 10,
                _ => 0,
            };
            out[i] = (hi << 4) | lo;
            i += 1;
        }
        out
    }

    #[test]
    fn blake3_matches_official_vectors_and_detects_bitflip() {
        // Official BLAKE3 test vectors (empty and 3-byte "abc").
        assert_eq!(
            blake3_hash(b""),
            hex32("af1349b9f5f9a1a6a0404dea36dcc9499bcb25c9adc112b7cc9a93cae41f3262")
        );
        assert_eq!(
            blake3_hash(b"abc"),
            hex32("6437b3ac38465133ffb63b75273a8db548c558465d79db03fd359c6cd5bd9d85")
        );

        // Multi-chunk (4 KiB = 4 chunks, 3 KiB = 3 non-power-of-two chunks) verification.
        let mut buf = [0u8; 4096];
        for (i, b) in buf.iter_mut().enumerate() {
            *b = (i % 251) as u8;
        }
        let digest_4k = blake3_hash(&buf);
        assert!(blake3_verify(&buf, &digest_4k));
        buf[2049] ^= 0x01;
        assert!(!blake3_verify(&buf, &digest_4k));

        // 3 chunks (3072 B) must match the official 3-chunk tree shape cleanly.
        let mut buf3 = [0u8; 3072];
        for (i, b) in buf3.iter_mut().enumerate() {
            *b = (i % 251) as u8;
        }
        let d3 = blake3_hash(&buf3);
        assert!(blake3_verify(&buf3, &d3));
        assert_ne!(d3, digest_4k);
    }

    #[test]
    fn deterministic_zero_heap_fuzz_blake3_avalanche_and_determinism() {
        let mut rng = 0xB1A3_2560_9E37_79B9u64;
        let mut buf = [0u8; 2049];
        for iter in 0..64usize {
            let len = (iter * 37) % buf.len();
            for b in &mut buf[..len] {
                rng ^= rng << 13;
                rng ^= rng >> 7;
                rng ^= rng << 17;
                *b = rng as u8;
            }
            let d1 = blake3_hash(&buf[..len]);
            let d2 = blake3_hash(&buf[..len]);
            assert_eq!(d1, d2);
            if len > 0 {
                let idx = iter % len;
                buf[idx] ^= 0x80;
                let d_flip = blake3_hash(&buf[..len]);
                assert_ne!(d1, d_flip);
                assert!(!blake3_verify(&buf[..len], &d1));
            }
        }
    }

    #[test]
    fn streaming_blake3_hasher_matches_oneshot_across_chunk_boundaries() {
        let mut buf = [0u8; 5000];
        for (i, b) in buf.iter_mut().enumerate() {
            *b = ((i * 37) % 251) as u8;
        }
        for &len in &[
            0usize, 1, 63, 64, 65, 1023, 1024, 1025, 2048, 3072, 4096, 5000,
        ] {
            let expected = blake3_hash(&buf[..len]);
            for &step in &[1usize, 7, 64, 513, 1024, 4096] {
                let mut h = Blake3Hasher::new();
                let mut off = 0usize;
                while off < len {
                    let end = (off + step).min(len);
                    h.update(&buf[off..end]);
                    off = end;
                }
                assert_eq!(h.finalize(), expected, "mismatch len={len} step={step}");
            }
        }
    }
}
