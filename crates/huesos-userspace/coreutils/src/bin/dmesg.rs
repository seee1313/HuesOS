#![no_std]
#![no_main]

//! `dmesg` — read the kernel text log ring.
//!
//! Every HuesOS diagnostic used to end at the serial port, which most laptops
//! do not have. The kernel keeps the same lines in a ring (`huesos-klog`) and
//! this tool drains it, so a bare-metal failure can be read back on the machine
//! itself instead of requiring a UART capture that the hardware cannot produce.
//!
//! Usage:
//!   dmesg            print the whole ring
//!   dmesg -n         print the newest N records only (default: all)
//!   dmesg -w         follow: poll for new records until interrupted
//!   dmesg -q         print the text only, no level/source/sequence columns
//!   dmesg -f FILE    also append the text to FILE (for pulling off the box)

extern crate alloc;

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use huesos_abi::log_record::{HEADER_BYTES, MAX_READ_BYTES, MAX_RECORD_BYTES};
use huesos_abi::{LogLevelAbi, LogSourceAbi};
use huesos_coreutils as cu;

cu::coreutil_entry!(run);

/// One decoded record, owning its text so a whole dump can be filtered before
/// printing.
struct Entry {
    sequence: u64,
    level: LogLevelAbi,
    source: LogSourceAbi,
    text: String,
}

/// Destination for `-f`: a log file on the filesystem, flushed at exit.
struct LogFile {
    file: huesos_std::fs::File,
    failed: bool,
}

impl LogFile {
    fn create(path: &str) -> Result<Self, huesos_std::error::Error> {
        use huesos_std::fs::OpenOptions;
        let file = OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .open(&cu::normalize_path(path))?;
        Ok(Self {
            file,
            failed: false,
        })
    }
}

/// Fetch every record currently in the ring, in sequence order.
///
/// Reads until the kernel stops returning records. The bound is the ring's own
/// capacity stated as a maximum iteration count: a ring that keeps returning
/// data forever would otherwise hang `dmesg`, and `dmesg` is a tool people run
/// when something already went wrong.
fn read_all() -> Vec<Entry> {
    let mut entries: Vec<Entry> = Vec::new();
    let mut buffer = [0u8; MAX_READ_BYTES];
    let mut after = 0u64;
    // 64 KiB ring / smallest record (17 bytes) is under 4000 records; the cap
    // is deliberately loose so a bigger ring does not silently truncate.
    for _ in 0..16384 {
        let written = match libcanvas::system::log_read(after, &mut buffer) {
            Ok(0) => break,
            Ok(written) => written,
            Err(error) => {
                cu::errln(&format!("dmesg: log read failed: {}", error.as_str()));
                break;
            }
        };
        let mut consumed = 0usize;
        while consumed + HEADER_BYTES <= written {
            let record = &buffer[consumed..written];
            let sequence = u64::from_le_bytes([
                record[0], record[1], record[2], record[3], record[4], record[5], record[6],
                record[7],
            ]);
            let level = LogLevelAbi::from_raw(record[8]);
            let source = LogSourceAbi::from_raw(record[9]);
            let text_len = u16::from_le_bytes([record[10], record[11]]) as usize;
            if text_len == 0
                || text_len > MAX_RECORD_BYTES - HEADER_BYTES
                || consumed + HEADER_BYTES + text_len > written
            {
                // A torn or unknown record: skip it rather than rendering
                // whatever bytes happen to follow as if they were text.
                consumed += HEADER_BYTES;
                continue;
            }
            let text_start = consumed + HEADER_BYTES;
            let text_end = text_start + text_len;
            if let (Some(level), Some(source)) = (level, source) {
                let text = core::str::from_utf8(&buffer[text_start..text_end])
                    .unwrap_or("<non-utf8>")
                    .trim_end_matches(['\n', '\r'])
                    .into();
                entries.push(Entry {
                    sequence,
                    level,
                    source,
                    text,
                });
                after = sequence;
            }
            consumed = text_end;
        }
        if consumed == 0 {
            break;
        }
    }
    entries
}

fn run() -> i32 {
    let args = cu::collect_args();
    let mut newest_only: Option<usize> = None;
    let mut quiet = false;
    let mut follow = false;
    let mut sink: Option<LogFile> = None;
    let mut index = 0usize;
    while index < args.len() {
        let arg = args[index].as_str();
        match arg {
            "-n" => {
                index += 1;
                newest_only = args
                    .get(index)
                    .and_then(|value| value.parse::<usize>().ok());
            }
            "-q" => quiet = true,
            "-w" => follow = true,
            "-f" => {
                index += 1;
                if let Some(path) = args.get(index) {
                    match LogFile::create(path.as_str()) {
                        Ok(file) => sink = Some(file),
                        Err(error) => {
                            cu::errln(&format!("dmesg: cannot open '{path}': {error}"));
                            return 1;
                        }
                    }
                }
            }
            "-h" | "--help" => {
                cu::out(
                    "usage: dmesg [-n COUNT] [-q] [-w] [-f FILE]\n\
                     \n\
                     Prints the kernel text log ring. Records are shown oldest first\n\
                     with their sequence number, level and origin; a gap in the\n\
                     sequence numbers means the ring wrapped and older lines were lost.\n",
                );
                return 0;
            }
            _ => {}
        }
        index += 1;
    }

    let entries = read_all();
    if entries.is_empty() {
        cu::outln("dmesg: kernel log ring is empty");
        if follow {
            follow_ring(0, quiet, &mut sink);
        }
        return 0;
    }
    let start = match newest_only {
        Some(count) => entries.len().saturating_sub(count),
        None => 0,
    };
    let last = entries[entries.len() - 1].sequence;
    for entry in &entries[start..] {
        emit(entry, quiet, &mut sink);
    }
    if follow {
        follow_ring(last, quiet, &mut sink);
        return 0;
    }
    if let Some(sink) = sink.filter(|sink| !sink.failed) {
        let _ = sink.file.fsync();
    }
    if let Some(first) = entries.get(start) {
        cu::outln(&format!(
            "dmesg: {} record(s), sequence {}-{}",
            entries.len() - start,
            first.sequence,
            last
        ));
    }
    0
}

fn emit(entry: &Entry, quiet: bool, sink: &mut Option<LogFile>) {
    if quiet {
        cu::outln(&entry.text);
    } else {
        cu::outln(&format!(
            "[{:>8}] {} {}: {}",
            entry.sequence,
            entry.level.marker(),
            entry.source.label(),
            entry.text
        ));
    }
    if let Some(sink) = sink.as_mut().filter(|sink| !sink.failed) {
        let mut line = entry.text.clone();
        line.push('\n');
        if let Err(error) = huesos_std::io::write_all(&mut sink.file, line.as_bytes()) {
            // Losing the file must not lose the console output; report and stop
            // trying instead of failing once per line.
            cu::errln(&format!("dmesg: write failed: {error}"));
            sink.failed = true;
        }
    }
}

/// Poll for records after `after`, printing each batch as it arrives.
///
/// Sleeps between polls instead of spinning: this runs on the same machine the
/// operator is watching, and a busy `dmesg -w` would make the machine slower
/// while they are trying to diagnose why it is slow.
fn follow_ring(mut after: u64, quiet: bool, sink: &mut Option<LogFile>) {
    let mut buffer = [0u8; MAX_READ_BYTES];
    loop {
        let written = match libcanvas::system::log_read(after, &mut buffer) {
            Ok(0) => {
                libcanvas::system::sleep_ms(200);
                continue;
            }
            Ok(written) => written,
            Err(_) => return,
        };
        let mut consumed = 0usize;
        while consumed + HEADER_BYTES <= written {
            let record = &buffer[consumed..written];
            let sequence = u64::from_le_bytes([
                record[0], record[1], record[2], record[3], record[4], record[5], record[6],
                record[7],
            ]);
            let level = LogLevelAbi::from_raw(record[8]);
            let source = LogSourceAbi::from_raw(record[9]);
            let text_len = u16::from_le_bytes([record[10], record[11]]) as usize;
            if text_len == 0 || consumed + HEADER_BYTES + text_len > written {
                break;
            }
            let start = consumed + HEADER_BYTES;
            let end = start + text_len;
            if let (Some(level), Some(source)) = (level, source) {
                let text = core::str::from_utf8(&buffer[start..end])
                    .unwrap_or("<non-utf8>")
                    .trim_end_matches(['\n', '\r'])
                    .into();
                emit(
                    &Entry {
                        sequence,
                        level,
                        source,
                        text,
                    },
                    quiet,
                    sink,
                );
                after = sequence;
            }
            consumed = end;
        }
    }
}
