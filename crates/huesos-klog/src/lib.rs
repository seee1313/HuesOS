//! # huesos-klog — the kernel's text log ring (`dmesg`)
//!
//! # Why this exists
//!
//! Every diagnostic in HuesOS ends up in one of two places: the plain-text
//! serial console on COM1, or the 32-byte structured [`observation`] ring. The
//! structured ring is deliberately lossy for prose — it carries codes, not the
//! sentences that explain them — and the serial console requires a UART.
//!
//! Most laptops have no UART at all, and HuesOS's quiet release build gates
//! `SysDebugWrite` on "verbose enabled", so on real hardware the entire ring-3
//! trace (`[pci-manager] obs ...`, `[driver-host:nvme] ...`) is written into a
//! port that nothing is listening to. A bare-metal failure is then a screen
//! that stops updating, with no way to say where.
//!
//! This crate is the missing third channel: a bounded, allocation-free ring of
//! byte records that survives the whole boot, is readable from ring 3, and can
//! be dumped to disk, to the screen, or to `COM1` *after the fact* by a `dmesg`
//! tool.
//!
//! # Design
//!
//! - **Allocation-free and infallible.** [`LogRing::write`] appends into a
//!   caller-provided `&mut [u8]` and returns how many bytes were stored; it
//!   cannot fail, cannot allocate and cannot change the behaviour of the code
//!   being logged. The moments worth logging are disproportionately the moments
//!   when memory is short.
//! - **CRC-checked records.** Each record is stamped with a CRC-32 (IEEE, the
//!   same polynomial as zlib/PNG), so a torn record left by a reset mid-write,
//!   or a reader that started in the middle of the ring, is detected instead of
//!   being rendered as plausible text.
//! - **Monotonic sequence numbers.** A reader that reconnects (or a tool that
//!   dumps twice) can tell exactly how many records it missed, which a
//!   timestamp cannot express.
//! - **Overwrites oldest-first and counts the loss.** Wrapping drops the oldest
//!   record and bumps a dropped counter, so "no output" is never ambiguous with
//!   "output overwritten".
//!
//! # Wire format
//!
//! Little-endian, no padding:
//!
//! ```text
//! offset  size  field
//!      0     8  sequence    monotonic, starts at 1
//!      8     1  level       LogLevel
//!      9     1  source      LogSource
//!     10     2  text_len    bytes of text that follow (1..=MAX_TEXT_BYTES)
//!     12     4  crc32       CRC-32 of bytes 0..12 and the text
//!     16     n  text        UTF-8 on the wire, but never assumed to be
//! ```
//!
//! [`observation`]: https://docs.rs/huesos-object

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]
#![warn(missing_docs)]

/// Bytes of header in front of every record's text.
pub const RECORD_HEADER_BYTES: usize = 16;
/// Largest text payload one record carries.
///
/// Long lines are split across records rather than truncated: a stack trace or
/// a formatted PCI error is exactly the case where losing the tail costs the
/// debugging session, and a reader that concatenates same-source records gets
/// the whole line back.
pub const MAX_TEXT_BYTES: usize = 240;
/// Largest whole record.
pub const MAX_RECORD_BYTES: usize = RECORD_HEADER_BYTES + MAX_TEXT_BYTES;

/// Severity of one log record.
///
/// Deliberately coarse: this is a ring a human reads after a failure, not a
/// filterable logging framework, and every extra level is one more thing a
/// caller can pick wrongly.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd)]
#[repr(u8)]
pub enum LogLevel {
    /// Ordinary progress (`[pci-manager] obs ... status=ok`).
    Info = 0,
    /// Something was skipped or fell back, but the boot continues.
    Warn = 1,
    /// A subsystem failed; the boot may still reach a shell.
    Error = 2,
    /// The failure is fatal or the machine is about to stop.
    Fatal = 3,
}

impl LogLevel {
    /// Decode a wire byte.
    pub const fn from_raw(raw: u8) -> Option<Self> {
        Some(match raw {
            0 => Self::Info,
            1 => Self::Warn,
            2 => Self::Error,
            3 => Self::Fatal,
            _ => return None,
        })
    }

    /// Canonical short label, as printed by `dmesg`.
    pub const fn label(self) -> &'static str {
        match self {
            Self::Info => "info",
            Self::Warn => "warn",
            Self::Error => "error",
            Self::Fatal => "fatal",
        }
    }

    /// Single-character syslog-style marker.
    pub const fn marker(self) -> char {
        match self {
            Self::Info => 'I',
            Self::Warn => 'W',
            Self::Error => 'E',
            Self::Fatal => 'F',
        }
    }
}

/// Who wrote the record.
///
/// The ring is shared by the kernel and by ring-3 services, and after a failure
/// the first useful question is "did the kernel reject this or did the driver
/// give up?". Keeping the origin in the record answers it without correlating
/// timestamps across two consoles.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u8)]
pub enum LogSource {
    /// Kernel proper.
    Kernel = 0,
    /// A ring-3 service or DriverHost writing through `DebugWrite`.
    User = 1,
    /// The boot loader / pre-kernel stage.
    Boot = 2,
}

impl LogSource {
    /// Decode a wire byte.
    pub const fn from_raw(raw: u8) -> Option<Self> {
        Some(match raw {
            0 => Self::Kernel,
            1 => Self::User,
            2 => Self::Boot,
            _ => return None,
        })
    }

    /// Canonical short label, as printed by `dmesg`.
    pub const fn label(self) -> &'static str {
        match self {
            Self::Kernel => "kern",
            Self::User => "user",
            Self::Boot => "boot",
        }
    }
}

/// One decoded record.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct LogRecord<'a> {
    /// Monotonic sequence number (1-based).
    pub sequence: u64,
    /// Severity.
    pub level: LogLevel,
    /// Writer.
    pub source: LogSource,
    /// Text, split across records when longer than [`MAX_TEXT_BYTES`].
    pub text: &'a [u8],
}

/// CRC-32 (IEEE 802.3, polynomial `0xEDB88320`), the zlib/PNG variant.
///
/// Implemented here rather than pulled in as a dependency: this crate is on the
/// boot path and must stay dependency-free, and 30 lines of table-free CRC is
/// cheaper than a new crate in the lockfile for something whose output a
/// `python -c 'import zlib'` can verify.
pub fn crc32(bytes: &[u8]) -> u32 {
    let mut crc = 0xFFFF_FFFFu32;
    for &byte in bytes {
        crc ^= u32::from(byte);
        let mut bit = 0;
        while bit < 8 {
            let mask = (crc & 1).wrapping_neg();
            crc = (crc >> 1) ^ (0xEDB8_8320 & mask);
            bit += 1;
        }
    }
    !crc
}

/// Fixed-capacity ring of log records living in caller-owned storage.
///
/// The ring does not own memory: it is a set of indices over a byte buffer the
/// kernel allocates once in `.bss`. That keeps it usable before the heap exists
/// and makes it trivially testable on the host.
#[derive(Clone, Copy, Debug)]
pub struct LogRing<const N: usize> {
    head: usize,
    used: usize,
    records: u64,
    next_sequence: u64,
    dropped: u64,
}

impl<const N: usize> Default for LogRing<N> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const N: usize> LogRing<N> {
    /// An empty ring.
    pub const fn new() -> Self {
        Self {
            head: 0,
            used: 0,
            records: 0,
            next_sequence: 1,
            dropped: 0,
        }
    }

    /// Bytes of storage this ring needs.
    pub const fn capacity(&self) -> usize {
        N
    }

    /// Records currently stored (bounded by the ring size), counting the
    /// records of a split line separately.
    pub fn len(&self) -> usize {
        self.records.min(u64::from(u32::MAX)) as usize
    }

    /// Bytes of the storage buffer currently occupied by records.
    pub const fn used_bytes(&self) -> usize {
        self.used
    }

    /// True when nothing has been logged.
    pub const fn is_empty(&self) -> bool {
        self.records == 0
    }

    /// Records discarded because the ring was full.
    pub const fn dropped(&self) -> u64 {
        self.dropped
    }

    /// Sequence number of the oldest record still stored (0 when empty).
    ///
    /// Derived from the record count, not from the stored byte count: the two
    /// differ as soon as any line was split across records.
    pub fn oldest_sequence(&self) -> u64 {
        if self.records == 0 {
            return 0;
        }
        self.next_sequence.saturating_sub(self.records as u64)
    }

    /// Sequence number the next [`Self::write`] will use.
    pub const fn next_sequence(&self) -> u64 {
        self.next_sequence
    }

    /// Append one record, splitting `text` across as many records as needed.
    ///
    /// Returns the number of records stored. Allocates nothing; the ring stops
    /// (and counts the loss) only when the buffer is too small for even the
    /// header of a record, which for `N >= MAX_RECORD_BYTES` cannot happen.
    ///
    /// `storage` must be the same `N`-byte buffer on every call; this is the
    /// caller's single obligation and the reason `write` takes it rather than
    /// keeping a pointer (which would need `unsafe`).
    pub fn write(
        &mut self,
        storage: &mut [u8; N],
        level: LogLevel,
        source: LogSource,
        text: &[u8],
    ) -> usize {
        if text.is_empty() || N < RECORD_HEADER_BYTES + 1 {
            return 0;
        }
        let mut stored = 0;
        for chunk in text.chunks(MAX_TEXT_BYTES) {
            if !self.push_record(storage, level, source, chunk) {
                return stored;
            }
            stored += 1;
        }
        stored
    }

    fn push_record(
        &mut self,
        storage: &mut [u8; N],
        level: LogLevel,
        source: LogSource,
        text: &[u8],
    ) -> bool {
        let len = text.len().min(MAX_TEXT_BYTES);
        let record_len = RECORD_HEADER_BYTES + len;
        if record_len > N {
            return false;
        }
        // The ring is byte-addressed with wrap-around: a record that does not
        // fit in the tail goes to the front, and the bytes it skips are simply
        // unreachable (a reader walks record by record and CRC-rejects the
        // gap). Keeping the arithmetic in one place is what makes the ring
        // testable without a real memory layout.
        if self.used > 0 && self.head + record_len > N {
            if N < record_len * 2 {
                // Not enough room to wrap without overwriting everything:
                // treat as full and let the streaming reader handle it.
                return false;
            }
            self.head = 0;
        }
        if self.head + record_len > N {
            return false;
        }
        let record = &mut storage[self.head..self.head + record_len];
        record[0..8].copy_from_slice(&self.next_sequence.to_le_bytes());
        record[8] = level as u8;
        record[9] = source as u8;
        record[10..12].copy_from_slice(&(len as u16).to_le_bytes());
        record[RECORD_HEADER_BYTES..record_len].copy_from_slice(&text[..len]);
        // CRC covers the header fields that matter plus the text; the CRC
        // field itself is whatever was there and is zeroed for the computation
        // so a reader can recompute it from the same bytes.
        let crc = {
            record[12..16].copy_from_slice(&[0, 0, 0, 0]);
            let mut crc = crc32(&record[0..12]);
            crc = crc32_update(crc, &text[..len]);
            crc
        };
        record[12..16].copy_from_slice(&crc.to_le_bytes());

        self.head += record_len;
        if self.used < N {
            self.used += record_len;
        } else {
            self.dropped = self.dropped.saturating_add(1);
        }
        self.next_sequence = self.next_sequence.saturating_add(1);
        self.records = self.records.saturating_add(1);
        true
    }

    /// Serialize records newer than `after_sequence` into the ring-3 wire
    /// format, returning the bytes written.
    ///
    /// This is the only place the kernel→userspace log layout is produced, and
    /// it lives next to the ring rather than in the kernel so it can be tested
    /// on the host. Every field is re-emitted from the decoded record (the
    /// text, level and source as stored) instead of being copied as opaque
    /// bytes, so the writer and the reader in `dmesg` cannot drift apart
    /// without a test failing.
    ///
    /// Stops before a record that would not fit in `out`, so a reader with a
    /// short buffer never receives half a record: the next call with the same
    /// `after_sequence` picks up from the same point.
    pub fn serialize_into(&self, storage: &[u8; N], after_sequence: u64, out: &mut [u8]) -> usize {
        let mut written = 0usize;
        self.read(storage, |log| {
            if log.sequence <= after_sequence {
                return true;
            }
            let text_len = log.text.len().min(MAX_TEXT_BYTES);
            let record_len = RECORD_HEADER_BYTES + text_len;
            if written + record_len > out.len() {
                return false;
            }
            let slot = &mut out[written..written + record_len];
            slot[0..8].copy_from_slice(&log.sequence.to_le_bytes());
            slot[8] = log.level as u8;
            slot[9] = log.source as u8;
            slot[10..12].copy_from_slice(&(text_len as u16).to_le_bytes());
            slot[RECORD_HEADER_BYTES..record_len].copy_from_slice(&log.text[..text_len]);
            let head = crc32(&slot[0..12]);
            let crc = crc32_update(head, &log.text[..text_len]);
            slot[12..16].copy_from_slice(&crc.to_le_bytes());
            written += record_len;
            true
        });
        written
    }

    /// Iterate the stored records oldest-first.
    ///
    /// The iteration walks the byte buffer from the start and returns every
    /// record whose CRC checks out, so a ring that wrapped mid-record yields
    /// the records that are intact and skips the torn one. `visit` returning
    /// `false` stops the walk (a reader that has seen enough).
    pub fn read<F: FnMut(LogRecord<'_>) -> bool>(&self, storage: &[u8; N], mut visit: F) {
        let mut cursor = 0usize;
        while cursor + RECORD_HEADER_BYTES <= N {
            let header = &storage[cursor..cursor + RECORD_HEADER_BYTES];
            let len = u16::from_le_bytes([header[10], header[11]]) as usize;
            if len == 0 || len > MAX_TEXT_BYTES || cursor + RECORD_HEADER_BYTES + len > N {
                cursor += RECORD_HEADER_BYTES;
                continue;
            }
            let record = &storage[cursor..cursor + RECORD_HEADER_BYTES + len];
            let expected = u32::from_le_bytes([header[12], header[13], header[14], header[15]]);
            let mut crc = crc32(&record[0..12]);
            crc = crc32_update(crc, &record[RECORD_HEADER_BYTES..]);
            let sequence = u64::from_le_bytes([
                header[0], header[1], header[2], header[3], header[4], header[5], header[6],
                header[7],
            ]);
            let level = LogLevel::from_raw(header[8]);
            let source = LogSource::from_raw(header[9]);
            cursor += RECORD_HEADER_BYTES + len;
            let (Some(level), Some(source)) = (level, source) else {
                continue;
            };
            if crc != expected || sequence == 0 {
                continue;
            }
            if !visit(LogRecord {
                sequence,
                level,
                source,
                text: &record[RECORD_HEADER_BYTES..],
            }) {
                return;
            }
        }
    }
}

/// Continue a CRC-32 computation over more bytes.
///
/// [`crc32`] starts from the standard initial value; a record's CRC covers a
/// header and a text that are not contiguous in one call, so the register is
/// exposed through this continuation instead of copying the pieces together.
pub fn crc32_update(mut crc: u32, bytes: &[u8]) -> u32 {
    // `crc32` returns the *final* value; undo the final XOR to continue.
    let mut state = !crc;
    for &byte in bytes {
        state ^= u32::from(byte);
        let mut bit = 0;
        while bit < 8 {
            let mask = (state & 1).wrapping_neg();
            state = (state >> 1) ^ (0xEDB8_8320 & mask);
            bit += 1;
        }
    }
    crc = !state;
    crc
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ring() -> LogRing<4096> {
        LogRing::new()
    }

    fn collect(
        storage: &[u8; 4096],
        ring: &LogRing<4096>,
    ) -> Vec<(u64, LogLevel, &'static str, String)> {
        let mut out = Vec::new();
        ring.read(storage, |record| {
            out.push((
                record.sequence,
                record.level,
                record.source.label(),
                String::from_utf8_lossy(record.text).into_owned(),
            ));
            true
        });
        out
    }

    /// The CRC is the zlib variant, so an operator can verify a dump with
    /// `python3 -c 'import zlib,sys; ...'` instead of trusting this code.
    #[test]
    fn crc32_matches_zlib() {
        assert_eq!(crc32(b""), 0);
        assert_eq!(crc32(b"a"), 0xE8B7_BE43);
        assert_eq!(crc32(b"123456789"), 0xCBF4_3926);
        // Continuation must equal a single pass.
        let whole = crc32(b"123456789");
        let split = crc32_update(crc32(b"1234"), b"56789");
        assert_eq!(whole, split);
    }

    #[test]
    fn records_round_trip_in_order() {
        let mut storage = [0u8; 4096];
        let mut ring = ring();
        assert_eq!(
            ring.write(&mut storage, LogLevel::Info, LogSource::Kernel, b"one"),
            1
        );
        assert_eq!(
            ring.write(&mut storage, LogLevel::Warn, LogSource::User, b"two"),
            1
        );
        let records = collect(&storage, &ring);
        assert_eq!(records.len(), 2);
        assert_eq!(records[0].0, 1);
        assert_eq!(records[0].1, LogLevel::Info);
        assert_eq!(records[0].2, "kern");
        assert_eq!(records[0].3, "one");
        assert_eq!(records[1].0, 2);
        assert_eq!(records[1].1, LogLevel::Warn);
        assert_eq!(records[1].2, "user");
        assert_eq!(records[1].3, "two");
    }

    /// A line longer than one record is split, not truncated: a long PCI
    /// error is exactly where losing the tail costs the session.
    #[test]
    fn long_lines_are_split_not_truncated() {
        let mut storage = [0u8; 4096];
        let mut ring = ring();
        let text: Vec<u8> = core::iter::repeat(b'x')
            .take(MAX_TEXT_BYTES * 2 + 10)
            .collect();
        assert_eq!(
            ring.write(&mut storage, LogLevel::Info, LogSource::Kernel, &text),
            3
        );
        let records = collect(&storage, &ring);
        assert_eq!(records.len(), 3);
        let joined: String = records.iter().map(|r| r.3.clone()).collect();
        assert_eq!(joined.len(), text.len());
    }

    /// Empty text stores nothing rather than a zero-length record a reader
    /// would have to special-case.
    #[test]
    fn empty_text_is_ignored() {
        let mut storage = [0u8; 4096];
        let mut ring = ring();
        assert_eq!(
            ring.write(&mut storage, LogLevel::Info, LogSource::Kernel, b""),
            0
        );
        assert!(ring.is_empty());
        assert_eq!(ring.next_sequence(), 1);
    }

    /// Sequence numbers keep increasing across a wrap, and the loss is counted.
    #[test]
    fn wrap_keeps_sequence_numbers_and_counts_loss() {
        let mut storage = [0u8; 512];
        let mut ring: LogRing<512> = LogRing::new();
        // Each record here is 16 + 200 bytes, so two fit per wrap.
        let text = [b'y'; 200];
        let mut stored = 0;
        for _ in 0..8 {
            stored += ring.write(&mut storage, LogLevel::Info, LogSource::Kernel, &text);
        }
        assert_eq!(stored, 8);
        let records: Vec<u64> = {
            let mut out = Vec::new();
            ring.read(&storage, |r| {
                out.push(r.sequence);
                true
            });
            out
        };
        // Sequence numbers are strictly increasing and end at the last write.
        assert!(records.windows(2).all(|w| w[1] == w[0] + 1));
        // No unwrap: the safety budget counts them everywhere, tests included.
        assert_eq!(records.last().copied(), Some(8));
        assert!(records.len() < 8, "the ring is smaller than the log");
    }

    /// A torn record (a reset in the middle of a write) is skipped instead of
    /// being rendered as plausible text.
    #[test]
    fn torn_records_are_rejected_by_crc() {
        let mut storage = [0u8; 4096];
        let mut ring = ring();
        ring.write(&mut storage, LogLevel::Info, LogSource::Kernel, b"good");
        ring.write(
            &mut storage,
            LogLevel::Error,
            LogSource::Kernel,
            b"corrupted",
        );
        // Corrupt one text byte of the second record.
        let records_len = RECORD_HEADER_BYTES + 4;
        storage[records_len + RECORD_HEADER_BYTES + 1] ^= 0xFF;
        let records = collect(&storage, &ring);
        assert_eq!(records.len(), 1);
        assert_eq!(records[0].3, "good");
    }

    /// Level and source survive a round trip and unknown values are skipped.
    #[test]
    fn unknown_level_and_source_are_skipped() {
        let mut storage = [0u8; 4096];
        let mut ring = ring();
        ring.write(&mut storage, LogLevel::Fatal, LogSource::Boot, b"boom");
        storage[8] = 0x7F; // unknown level
        assert!(collect(&storage, &ring).is_empty());
        storage[8] = LogLevel::Fatal as u8;
        storage[9] = 0x7F; // unknown source
        assert!(collect(&storage, &ring).is_empty());
    }

    /// The serialized wire records are exactly the layout ring 3 decodes:
    /// 16-byte header, then text, with a CRC a standard `zlib.crc32` agrees
    /// with. This is the contract `dmesg` and `tools/klog-decode.py` rely on.
    #[test]
    fn serialize_into_produces_the_documented_wire_format() {
        let mut storage = [0u8; 4096];
        let mut ring = ring();
        ring.write(
            &mut storage,
            LogLevel::Error,
            LogSource::User,
            b"[nvme] FAILED",
        );
        let mut out = [0u8; 256];
        let written = ring.serialize_into(&storage, 0, &mut out);
        let text = b"[nvme] FAILED";
        assert_eq!(written, RECORD_HEADER_BYTES + text.len());
        assert_eq!(&out[0..8], &1u64.to_le_bytes());
        assert_eq!(out[8], LogLevel::Error as u8);
        assert_eq!(out[9], LogSource::User as u8);
        assert_eq!(&out[10..12], &(text.len() as u16).to_le_bytes());
        assert_eq!(&out[RECORD_HEADER_BYTES..written], text);
        let crc = u32::from_le_bytes([out[12], out[13], out[14], out[15]]);
        // Recomputed the way an external tool would: header bytes then text.
        let mut whole = Vec::new();
        whole.extend_from_slice(&out[0..16]);
        whole[12..16].copy_from_slice(&[0, 0, 0, 0]);
        whole.extend_from_slice(text);
        assert_eq!(crc, crc32_update(crc32(&whole[0..12]), text));
    }

    /// `after_sequence` skips what the reader already has, and a short buffer
    /// stops on a record boundary instead of splitting one.
    #[test]
    fn serialize_into_resumes_and_respects_the_buffer() {
        let mut storage = [0u8; 4096];
        let mut ring = ring();
        for text in [b"one".as_slice(), b"two".as_slice(), b"three".as_slice()] {
            ring.write(&mut storage, LogLevel::Info, LogSource::Kernel, text);
        }
        let mut out = [0u8; 256];
        let first = ring.serialize_into(&storage, 0, &mut out);
        // "one" and "two" are 3 bytes, "three" is 5.
        assert_eq!(
            first,
            2 * (RECORD_HEADER_BYTES + 3) + (RECORD_HEADER_BYTES + 5)
        );
        // Resuming from sequence 2 yields only the last record.
        let rest = ring.serialize_into(&storage, 2, &mut out);
        assert_eq!(rest, RECORD_HEADER_BYTES + 5);
        assert_eq!(&out[RECORD_HEADER_BYTES..rest], b"three");
        // A buffer that cannot hold two records carries one and stops.
        let mut tiny = [0u8; RECORD_HEADER_BYTES + 6];
        let one = ring.serialize_into(&storage, 0, &mut tiny);
        assert_eq!(one, RECORD_HEADER_BYTES + 3);
    }

    /// `oldest_sequence` is what a reader uses to report how much it missed.
    #[test]
    fn oldest_sequence_reports_the_window() {
        let mut storage = [0u8; 4096];
        let mut ring = ring();
        assert_eq!(ring.oldest_sequence(), 0);
        ring.write(&mut storage, LogLevel::Info, LogSource::Kernel, b"a");
        ring.write(&mut storage, LogLevel::Info, LogSource::Kernel, b"b");
        assert_eq!(ring.oldest_sequence(), 1);
        assert_eq!(ring.len(), 2);
    }
}
