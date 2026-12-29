//! `Rtl*` helpers: UTF-16 string operations, safe memory routines, bitmaps,
//! `RtlGetVersion`, and bounded `SList`.

/// `RTL_OSVERSIONINFOW` baseline returned by `RtlGetVersion`.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OsVersionInfoW {
    pub major_version: u32,
    pub minor_version: u32,
    pub build_number: u32,
    pub platform_id: u32,
}

impl OsVersionInfoW {
    /// Synthetic Windows 10 22H2 (10.0.19045) baseline advertised inside the sandbox.
    pub const WIN10_22H2: Self = Self {
        major_version: 10,
        minor_version: 0,
        build_number: 19045,
        platform_id: 2, // VER_PLATFORM_WIN32_NT
    };
}

/// Case-insensitive (or sensitive) UTF-16 slice comparison (`RtlCompareUnicodeString`).
pub fn rtl_compare_unicode_str(
    a: &[u16],
    b: &[u16],
    case_insensitive: bool,
) -> core::cmp::Ordering {
    let min_len = a.len().min(b.len());
    for i in 0..min_len {
        let (mut ca, mut cb) = (a[i], b[i]);
        if case_insensitive {
            if ca <= 0x7F {
                ca = (ca as u8).to_ascii_uppercase() as u16;
            }
            if cb <= 0x7F {
                cb = (cb as u8).to_ascii_uppercase() as u16;
            }
        }
        if ca != cb {
            return ca.cmp(&cb);
        }
    }
    a.len().cmp(&b.len())
}

/// `RtlEqualUnicodeString`.
pub fn rtl_equal_unicode_str(a: &[u16], b: &[u16], case_insensitive: bool) -> bool {
    rtl_compare_unicode_str(a, b, case_insensitive) == core::cmp::Ordering::Equal
}

/// FNV-1a-style deterministic hash for UTF-16 strings (`RtlHashUnicodeString`).
pub fn rtl_hash_unicode_str(s: &[u16], case_insensitive: bool) -> u32 {
    let mut hash: u32 = 0x811C_9DC5;
    for &unit in s {
        let c = if case_insensitive && unit <= 0x7F {
            (unit as u8).to_ascii_uppercase() as u16
        } else {
            unit
        };
        hash ^= c as u32;
        hash = hash.wrapping_mul(0x0100_0193);
    }
    hash
}

/// `RtlSecureZeroMemory` using black-box barrier writes so the compiler cannot elide clearing.
pub fn rtl_secure_zero_memory(buf: &mut [u8]) {
    for byte in buf.iter_mut() {
        *byte = core::hint::black_box(0);
    }
    let _ = core::hint::black_box(buf);
}

/// Safe `RtlCompareMemory`: returns the number of leading matching bytes.
pub fn rtl_compare_memory(a: &[u8], b: &[u8]) -> usize {
    let max = a.len().min(b.len());
    for i in 0..max {
        if a[i] != b[i] {
            return i;
        }
    }
    max
}

/// Fixed-capacity bitmap (`RTL_BITMAP`, up to `N * 64` bits).
#[derive(Debug, Clone, Copy)]
pub struct RtlBitmap<const WORDS: usize> {
    bits: [u64; WORDS],
    size_bits: usize,
}

impl<const WORDS: usize> RtlBitmap<WORDS> {
    pub const fn new(size_bits: usize) -> Self {
        let max_bits = WORDS * 64;
        Self {
            bits: [0; WORDS],
            size_bits: if size_bits > max_bits {
                max_bits
            } else {
                size_bits
            },
        }
    }

    pub fn set_bit(&mut self, idx: usize) -> bool {
        if idx >= self.size_bits {
            return false;
        }
        self.bits[idx / 64] |= 1u64 << (idx % 64);
        true
    }

    pub fn clear_bit(&mut self, idx: usize) -> bool {
        if idx >= self.size_bits {
            return false;
        }
        self.bits[idx / 64] &= !(1u64 << (idx % 64));
        true
    }

    pub fn test_bit(&self, idx: usize) -> bool {
        if idx >= self.size_bits {
            return false;
        }
        (self.bits[idx / 64] & (1u64 << (idx % 64))) != 0
    }

    pub fn number_of_set_bits(&self) -> usize {
        self.bits.iter().map(|w| w.count_ones() as usize).sum()
    }

    pub fn clear_all(&mut self) {
        self.bits.fill(0);
    }

    pub fn find_clear_bits(&self, count: usize) -> Option<usize> {
        if count == 0 || count > self.size_bits {
            return None;
        }
        let mut run = 0usize;
        let mut start = 0usize;
        for i in 0..self.size_bits {
            if !self.test_bit(i) {
                if run == 0 {
                    start = i;
                }
                run += 1;
                if run == count {
                    return Some(start);
                }
            } else {
                run = 0;
            }
        }
        None
    }
}

/// Fixed-depth LIFO `SLIST_HEADER` implementation (`Rtl*SList`).
#[derive(Debug, Clone, Copy)]
pub struct RtlSList<const CAP: usize> {
    items: [u64; CAP],
    len: usize,
}

impl<const CAP: usize> RtlSList<CAP> {
    pub const fn new() -> Self {
        Self {
            items: [0; CAP],
            len: 0,
        }
    }

    pub fn push(&mut self, entry: u64) -> bool {
        if self.len >= CAP {
            return false;
        }
        self.items[self.len] = entry;
        self.len += 1;
        true
    }

    pub fn pop(&mut self) -> Option<u64> {
        if self.len == 0 {
            return None;
        }
        self.len -= 1;
        Some(self.items[self.len])
    }

    pub const fn depth(&self) -> usize {
        self.len
    }
}

impl<const CAP: usize> Default for RtlSList<CAP> {
    fn default() -> Self {
        Self::new()
    }
}
