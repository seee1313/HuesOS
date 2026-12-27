//! Cross-platform CLI for Hues Compression (`HxC`) v1 seekable containers.
//!
//! Uses only Rust `std` and the zero-dependency `#![no_std]` `huesos-hxc` crate,
//! so it compiles and behaves identically on Linux and Windows.
//!
//! Container format (`HXCF` v1, little-endian):
//! - Header (32 bytes):
//!   - `0..4`:   magic `b"HXCF"`
//!   - `4..6`:   version `u16` (`1`)
//!   - `6..8`:   reserved `u16` (`0`)
//!   - `8..12`:  `block_size` `u32` (default `4096`, range `1..=65536`)
//!   - `12..16`: `block_count` `u32`
//!   - `16..24`: `original_size` `u64`
//!   - `24..28`: `table_crc32c` `u32` (CRC32C over the seek-table bytes)
//!   - `28..32`: `header_crc32c` `u32` (CRC32C over bytes `0..28`)
//! - Seek table (`block_count * 16` bytes):
//!   - `0..8`:   `offset` `u64` (relative to start of payload region)
//!   - `8..12`:  `stored_len` `u32`
//!   - `12..14`: `raw_len_minus_1` `u16` (encodes `1..=65536`)
//!   - `14..16`: `kind` `u16` (`0` = raw, `1` = HxC frame)
//! - Payload region: concatenated block payloads.

use std::fs::{self, File};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::path::Path;
use std::time::Instant;

use huesos_hxc::crc32c::crc32c;
use huesos_hxc::{
    compress_block, decompress_block, CompressionDict, FrameHeader, HxcError, HXC_MAX_BLOCK_BYTES,
};

const FILE_MAGIC: [u8; 4] = *b"HXCF";
const FILE_VERSION: u16 = 1;
const FILE_HEADER_BYTES: usize = 32;
const SEEK_ENTRY_BYTES: usize = 16;
const DEFAULT_BLOCK_SIZE: usize = 4096;

const KIND_RAW: u16 = 0;
const KIND_HXC: u16 = 1;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct FileHeader {
    block_size: u32,
    block_count: u32,
    original_size: u64,
    table_crc32c: u32,
}

impl FileHeader {
    fn encode(self) -> [u8; FILE_HEADER_BYTES] {
        let mut out = [0u8; FILE_HEADER_BYTES];
        out[0..4].copy_from_slice(&FILE_MAGIC);
        out[4..6].copy_from_slice(&FILE_VERSION.to_le_bytes());
        out[6..8].copy_from_slice(&0u16.to_le_bytes());
        out[8..12].copy_from_slice(&self.block_size.to_le_bytes());
        out[12..16].copy_from_slice(&self.block_count.to_le_bytes());
        out[16..24].copy_from_slice(&self.original_size.to_le_bytes());
        out[24..28].copy_from_slice(&self.table_crc32c.to_le_bytes());
        let hcrc = crc32c(&out[0..28]);
        out[28..32].copy_from_slice(&hcrc.to_le_bytes());
        out
    }

    fn decode(bytes: &[u8; FILE_HEADER_BYTES]) -> Result<Self, String> {
        if bytes[0..4] != FILE_MAGIC {
            return Err("invalid HXCF magic".into());
        }
        let version = u16::from_le_bytes([bytes[4], bytes[5]]);
        if version != FILE_VERSION {
            return Err(format!("unsupported HXCF version: {version}"));
        }
        let reserved = u16::from_le_bytes([bytes[6], bytes[7]]);
        if reserved != 0 {
            return Err(format!("non-zero reserved header field: {reserved}"));
        }
        let stored_crc = u32::from_le_bytes([bytes[28], bytes[29], bytes[30], bytes[31]]);
        let actual_crc = crc32c(&bytes[0..28]);
        if stored_crc != actual_crc {
            return Err(format!(
                "header CRC32C mismatch (stored {stored_crc:#010x}, actual {actual_crc:#010x})"
            ));
        }
        let block_size = u32::from_le_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]);
        if block_size == 0 || block_size as usize > HXC_MAX_BLOCK_BYTES {
            return Err(format!("invalid block_size: {block_size}"));
        }
        let block_count = u32::from_le_bytes([bytes[12], bytes[13], bytes[14], bytes[15]]);
        let original_size = u64::from_le_bytes([
            bytes[16], bytes[17], bytes[18], bytes[19], bytes[20], bytes[21], bytes[22], bytes[23],
        ]);
        let table_crc32c = u32::from_le_bytes([bytes[24], bytes[25], bytes[26], bytes[27]]);
        Ok(Self {
            block_size,
            block_count,
            original_size,
            table_crc32c,
        })
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct SeekEntry {
    offset: u64,
    stored_len: u32,
    raw_len: usize,
    kind: u16,
}

impl SeekEntry {
    fn encode(self) -> [u8; SEEK_ENTRY_BYTES] {
        let mut out = [0u8; SEEK_ENTRY_BYTES];
        out[0..8].copy_from_slice(&self.offset.to_le_bytes());
        out[8..12].copy_from_slice(&self.stored_len.to_le_bytes());
        let raw_m1 = (self.raw_len.saturating_sub(1)) as u16;
        out[12..14].copy_from_slice(&raw_m1.to_le_bytes());
        out[14..16].copy_from_slice(&self.kind.to_le_bytes());
        out
    }

    fn decode(bytes: &[u8]) -> Result<Self, String> {
        if bytes.len() != SEEK_ENTRY_BYTES {
            return Err("truncated seek entry".into());
        }
        let offset = u64::from_le_bytes([
            bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7],
        ]);
        let stored_len = u32::from_le_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]);
        let raw_len = u16::from_le_bytes([bytes[12], bytes[13]]) as usize + 1;
        let kind = u16::from_le_bytes([bytes[14], bytes[15]]);
        if kind != KIND_RAW && kind != KIND_HXC {
            return Err(format!("unknown block kind: {kind}"));
        }
        if kind == KIND_RAW && stored_len as usize != raw_len {
            return Err(format!(
                "raw block length mismatch (stored {stored_len}, raw {raw_len})"
            ));
        }
        Ok(Self {
            offset,
            stored_len,
            raw_len,
            kind,
        })
    }
}

fn read_exact_or_eof(r: &mut impl Read, buf: &mut [u8]) -> io::Result<usize> {
    let mut total = 0usize;
    while total < buf.len() {
        match r.read(&mut buf[total..]) {
            Ok(0) => break,
            Ok(n) => total += n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        }
    }
    Ok(total)
}

fn compress_bytes(data: &[u8], block_size: usize) -> Result<Vec<u8>, String> {
    if block_size == 0 || block_size > HXC_MAX_BLOCK_BYTES {
        return Err(format!(
            "block_size must be in 1..={HXC_MAX_BLOCK_BYTES}, got {block_size}"
        ));
    }
    let block_count = if data.is_empty() {
        0usize
    } else {
        data.len().div_ceil(block_size)
    };
    let block_count_u32 =
        u32::try_from(block_count).map_err(|_| "input exceeds u32 block count limit")?;

    let mut entries = Vec::with_capacity(block_count);
    let mut payloads = Vec::with_capacity(data.len());
    let mut work = vec![0u8; block_size * 3];
    let mut out_block = vec![0u8; block_size];

    for chunk in data.chunks(block_size) {
        let offset = payloads.len() as u64;
        match compress_block(chunk, CompressionDict::NONE, &mut work, &mut out_block) {
            Ok(n) if n > 0 && n < chunk.len() => {
                payloads.extend_from_slice(&out_block[..n]);
                entries.push(SeekEntry {
                    offset,
                    stored_len: n as u32,
                    raw_len: chunk.len(),
                    kind: KIND_HXC,
                });
            }
            Ok(_) | Err(HxcError::Incompressible) => {
                payloads.extend_from_slice(chunk);
                entries.push(SeekEntry {
                    offset,
                    stored_len: chunk.len() as u32,
                    raw_len: chunk.len(),
                    kind: KIND_RAW,
                });
            }
            Err(e) => return Err(format!("compression failed: {e:?}")),
        }
    }

    let mut table = Vec::with_capacity(entries.len() * SEEK_ENTRY_BYTES);
    for entry in &entries {
        table.extend_from_slice(&entry.encode());
    }
    let header = FileHeader {
        block_size: block_size as u32,
        block_count: block_count_u32,
        original_size: data.len() as u64,
        table_crc32c: crc32c(&table),
    };

    let mut output = Vec::with_capacity(FILE_HEADER_BYTES + table.len() + payloads.len());
    output.extend_from_slice(&header.encode());
    output.extend_from_slice(&table);
    output.extend_from_slice(&payloads);
    Ok(output)
}

fn decompress_bytes(data: &[u8]) -> Result<Vec<u8>, String> {
    if data.len() < FILE_HEADER_BYTES {
        return Err("file smaller than HXCF header".into());
    }
    let header_arr: &[u8; FILE_HEADER_BYTES] = data[0..FILE_HEADER_BYTES]
        .try_into()
        .map_err(|_| "header slice error")?;
    let header = FileHeader::decode(header_arr)?;
    let table_len = (header.block_count as usize)
        .checked_mul(SEEK_ENTRY_BYTES)
        .ok_or("seek table size overflow")?;
    let payload_base = FILE_HEADER_BYTES
        .checked_add(table_len)
        .ok_or("payload base overflow")?;
    if data.len() < payload_base {
        return Err("truncated seek table".into());
    }
    let table = &data[FILE_HEADER_BYTES..payload_base];
    let actual_table_crc = crc32c(table);
    if actual_table_crc != header.table_crc32c {
        return Err(format!(
            "seek table CRC32C mismatch (stored {:#010x}, actual {actual_table_crc:#010x})",
            header.table_crc32c
        ));
    }

    let mut out = Vec::with_capacity(usize::try_from(header.original_size).unwrap_or(0));
    let mut work = vec![0u8; header.block_size as usize * 2];
    let mut block_out = vec![0u8; header.block_size as usize];

    for i in 0..header.block_count as usize {
        let off = i * SEEK_ENTRY_BYTES;
        let entry = SeekEntry::decode(&table[off..off + SEEK_ENTRY_BYTES])?;
        if entry.raw_len > header.block_size as usize {
            return Err(format!("block {i} raw_len exceeds block_size"));
        }
        let start = payload_base
            .checked_add(usize::try_from(entry.offset).map_err(|_| "offset overflow")?)
            .ok_or("block start overflow")?;
        let end = start
            .checked_add(entry.stored_len as usize)
            .ok_or("block end overflow")?;
        let payload = data
            .get(start..end)
            .ok_or_else(|| format!("block {i} payload out of bounds"))?;
        match entry.kind {
            KIND_RAW => out.extend_from_slice(payload),
            KIND_HXC => {
                let decoded = decompress_block(
                    payload,
                    CompressionDict::NONE,
                    &mut work,
                    &mut block_out[..entry.raw_len],
                )
                .map_err(|e| format!("block {i} decode failed: {e:?}"))?;
                if decoded != entry.raw_len {
                    return Err(format!(
                        "block {i} decoded len mismatch (got {decoded}, expected {})",
                        entry.raw_len
                    ));
                }
                out.extend_from_slice(&block_out[..decoded]);
            }
            _ => unreachable!(),
        }
    }

    if out.len() as u64 != header.original_size {
        return Err(format!(
            "total size mismatch (decoded {}, expected {})",
            out.len(),
            header.original_size
        ));
    }
    Ok(out)
}

fn cmd_compress(input: &Path, output: &Path, block_size: usize) -> Result<(), String> {
    let data = fs::read(input).map_err(|e| format!("read {}: {e}", input.display()))?;
    let t0 = Instant::now();
    let encoded = compress_bytes(&data, block_size)?;
    let elapsed = t0.elapsed();
    fs::write(output, &encoded).map_err(|e| format!("write {}: {e}", output.display()))?;
    let ratio = if data.is_empty() {
        1.0
    } else {
        encoded.len() as f64 / data.len() as f64
    };
    println!(
        "compressed {} -> {} ({} -> {} bytes, ratio {:.3}, {:.2} ms)",
        input.display(),
        output.display(),
        data.len(),
        encoded.len(),
        ratio,
        elapsed.as_secs_f64() * 1000.0
    );
    Ok(())
}

fn cmd_decompress(input: &Path, output: &Path) -> Result<(), String> {
    let data = fs::read(input).map_err(|e| format!("read {}: {e}", input.display()))?;
    let t0 = Instant::now();
    let decoded = decompress_bytes(&data)?;
    let elapsed = t0.elapsed();
    fs::write(output, &decoded).map_err(|e| format!("write {}: {e}", output.display()))?;
    println!(
        "decompressed {} -> {} ({} -> {} bytes, {:.2} ms)",
        input.display(),
        output.display(),
        data.len(),
        decoded.len(),
        elapsed.as_secs_f64() * 1000.0
    );
    Ok(())
}

fn cmd_info(input: &Path) -> Result<(), String> {
    let mut file = File::open(input).map_err(|e| format!("open {}: {e}", input.display()))?;
    let file_len = file
        .metadata()
        .map_err(|e| format!("stat {}: {e}", input.display()))?
        .len();
    let mut hdr_buf = [0u8; FILE_HEADER_BYTES];
    if read_exact_or_eof(&mut file, &mut hdr_buf).map_err(|e| e.to_string())? != FILE_HEADER_BYTES {
        return Err("file smaller than HXCF header".into());
    }
    let header = FileHeader::decode(&hdr_buf)?;
    let table_len = (header.block_count as usize)
        .checked_mul(SEEK_ENTRY_BYTES)
        .ok_or("seek table overflow")?;
    let mut table = vec![0u8; table_len];
    if read_exact_or_eof(&mut file, &mut table).map_err(|e| e.to_string())? != table_len {
        return Err("truncated seek table".into());
    }
    let actual_table_crc = crc32c(&table);
    if actual_table_crc != header.table_crc32c {
        return Err("seek table CRC32C mismatch".into());
    }

    let payload_base = (FILE_HEADER_BYTES + table_len) as u64;
    let mut raw_blocks = 0usize;
    let mut hxc_blocks = 0usize;
    let mut dag_counts = [0usize; 64];
    for i in 0..header.block_count as usize {
        let entry = SeekEntry::decode(&table[i * SEEK_ENTRY_BYTES..(i + 1) * SEEK_ENTRY_BYTES])?;
        if entry.kind == KIND_RAW {
            raw_blocks += 1;
        } else {
            hxc_blocks += 1;
            if entry.stored_len >= 16 {
                let mut fhdr = [0u8; 16];
                if file
                    .seek(SeekFrom::Start(payload_base + entry.offset))
                    .is_ok()
                    && read_exact_or_eof(&mut file, &mut fhdr).unwrap_or(0) == 16
                {
                    if let Ok(decoded_hdr) = FrameHeader::decode(&fhdr) {
                        let idx = usize::from(decoded_hdr.dag.to_byte()) & 0x3f;
                        dag_counts[idx] += 1;
                    }
                }
            }
        }
    }
    let ratio = if header.original_size == 0 {
        1.0
    } else {
        file_len as f64 / header.original_size as f64
    };
    println!("file:          {}", input.display());
    println!("format:        HXCF v{FILE_VERSION}");
    println!("block_size:    {} bytes", header.block_size);
    println!(
        "blocks:        {} ({} hxc, {} raw)",
        header.block_count, hxc_blocks, raw_blocks
    );
    println!("original_size: {} bytes", header.original_size);
    println!("packed_size:   {file_len} bytes (ratio {ratio:.3})");
    println!(
        "os/arch:       {}/{}",
        std::env::consts::OS,
        std::env::consts::ARCH
    );
    let _ = dag_counts;
    Ok(())
}

fn cmd_bench(input: &Path, block_size: usize) -> Result<(), String> {
    let data = fs::read(input).map_err(|e| format!("read {}: {e}", input.display()))?;
    let t0 = Instant::now();
    let encoded = compress_bytes(&data, block_size)?;
    let enc_s = t0.elapsed().as_secs_f64().max(1e-9);
    let t1 = Instant::now();
    let decoded = decompress_bytes(&encoded)?;
    let dec_s = t1.elapsed().as_secs_f64().max(1e-9);
    if decoded != data {
        return Err("round-trip verification failed!".into());
    }
    let mib = data.len() as f64 / (1024.0 * 1024.0);
    let ratio = if data.is_empty() {
        1.0
    } else {
        encoded.len() as f64 / data.len() as f64
    };
    println!(
        "bench ({}/{}): {} bytes, block_size={}, ratio={:.3}, enc={:.1} MiB/s, dec={:.1} MiB/s (verified OK)",
        std::env::consts::OS,
        std::env::consts::ARCH,
        data.len(),
        block_size,
        ratio,
        mib / enc_s,
        mib / dec_s
    );
    Ok(())
}

fn parse_block_size(args: &[String], start: usize) -> Result<usize, String> {
    let mut bs = DEFAULT_BLOCK_SIZE;
    let mut i = start;
    while i < args.len() {
        if args[i] == "--block-size" {
            let val = args
                .get(i + 1)
                .ok_or("--block-size requires an integer value")?;
            bs = val
                .parse::<usize>()
                .map_err(|_| format!("invalid --block-size: {val}"))?;
            i += 2;
        } else {
            return Err(format!("unexpected argument: {}", args[i]));
        }
    }
    if bs == 0 || bs > HXC_MAX_BLOCK_BYTES {
        return Err(format!("--block-size must be in 1..={HXC_MAX_BLOCK_BYTES}"));
    }
    Ok(bs)
}

fn usage() -> ! {
    let _ = writeln!(
        io::stderr(),
        "usage:\n  hxc compress <input> <output> [--block-size N]\n  hxc decompress <input> <output>\n  hxc info <file>\n  hxc bench <file> [--block-size N]"
    );
    std::process::exit(2);
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let Some(cmd) = args.get(1).map(String::as_str) else {
        usage();
    };
    let res = match cmd {
        "compress" => {
            if args.len() < 4 {
                usage();
            }
            parse_block_size(&args, 4)
                .and_then(|bs| cmd_compress(Path::new(&args[2]), Path::new(&args[3]), bs))
        }
        "decompress" => {
            if args.len() != 4 {
                usage();
            }
            cmd_decompress(Path::new(&args[2]), Path::new(&args[3]))
        }
        "info" => {
            if args.len() != 3 {
                usage();
            }
            cmd_info(Path::new(&args[2]))
        }
        "bench" => {
            if args.len() < 3 {
                usage();
            }
            parse_block_size(&args, 3).and_then(|bs| cmd_bench(Path::new(&args[2]), bs))
        }
        "--help" | "-h" | "help" => usage(),
        other => Err(format!("unknown command: {other}")),
    };
    if let Err(err) = res {
        eprintln!("hxc: error: {err}");
        std::process::exit(1);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn xorshift64(state: &mut u64) -> u64 {
        let mut x = *state;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        *state = x;
        x
    }

    #[test]
    fn roundtrip_empty_file() {
        let packed = compress_bytes(&[], 4096).expect("compress empty");
        assert_eq!(packed.len(), FILE_HEADER_BYTES);
        let decoded = decompress_bytes(&packed).expect("decompress empty");
        assert!(decoded.is_empty());
    }

    #[test]
    fn roundtrip_structured_and_tail_block() {
        let mut src = Vec::with_capacity(4096 * 3 + 777);
        for i in 0..((src.capacity()) / 8) {
            src.extend_from_slice(&(100_000u64 + i as u64 * 16).to_le_bytes());
        }
        src.extend_from_slice(&[0xAB; 5]);
        let packed = compress_bytes(&src, 4096).expect("compress monotonic");
        assert!(
            packed.len() < src.len() / 2,
            "expected strong compression: {} -> {}",
            src.len(),
            packed.len()
        );
        let decoded = decompress_bytes(&packed).expect("decompress monotonic");
        assert_eq!(decoded, src);
    }

    #[test]
    fn roundtrip_random_incompressible_falls_back_to_raw() {
        let mut state = 0x1234_5678_9ABC_DEF0u64;
        let mut src = vec![0u8; 8192 + 321];
        for b in &mut src {
            *b = xorshift64(&mut state) as u8;
        }
        let packed = compress_bytes(&src, 4096).expect("compress random");
        let decoded = decompress_bytes(&packed).expect("decompress random");
        assert_eq!(decoded, src);
    }

    #[test]
    fn rejects_corrupt_header_and_table_and_payload() {
        let src = vec![0x42u8; 5000];
        let packed = compress_bytes(&src, 4096).expect("compress");

        let mut bad_hdr = packed.clone();
        bad_hdr[8] ^= 0x01;
        assert!(decompress_bytes(&bad_hdr).is_err());

        let mut bad_tbl = packed.clone();
        bad_tbl[FILE_HEADER_BYTES] ^= 0x01;
        assert!(decompress_bytes(&bad_tbl).is_err());

        let mut bad_pay = packed.clone();
        let last = bad_pay.len() - 1;
        bad_pay[last] ^= 0x01;
        assert!(decompress_bytes(&bad_pay).is_err());
    }
}
