//! HTTP/1.1 response framing, `Transfer-Encoding: chunked`, RFC 1951/1950/1952
//! `DEFLATE` / `zlib` / `gzip` decompression, session `CookieJar`, and
//! UTF-8 / `windows-1251` / `KOI8-R` / `ISO-8859-1` charset decoding.

use alloc::format;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

use crate::url::WebUrl;

/// Maximum decompressed payload size (8 MiB) to prevent zip-bomb memory exhaustion.
pub const MAX_DECOMPRESSED_BYTES: usize = 8 * 1024 * 1024;

const MAX_CODE_BITS: usize = 15;

struct BitReader<'a> {
    data: &'a [u8],
    byte_pos: usize,
    bit_buf: u32,
    bit_cnt: u8,
}

impl<'a> BitReader<'a> {
    fn new(data: &'a [u8]) -> Self {
        Self {
            data,
            byte_pos: 0,
            bit_buf: 0,
            bit_cnt: 0,
        }
    }

    fn ensure_bits(&mut self, need: u8) {
        while self.bit_cnt < need && self.byte_pos < self.data.len() {
            self.bit_buf |= u32::from(self.data[self.byte_pos]) << self.bit_cnt;
            self.byte_pos += 1;
            self.bit_cnt += 8;
        }
    }

    fn read_bits(&mut self, count: u8) -> Result<u32, &'static str> {
        if count == 0 {
            return Ok(0);
        }
        self.ensure_bits(count);
        if self.bit_cnt < count {
            return Err("unexpected EOF in DEFLATE stream");
        }
        let mask = (1u32 << count) - 1;
        let val = self.bit_buf & mask;
        self.bit_buf >>= count;
        self.bit_cnt -= count;
        Ok(val)
    }

    fn align_byte(&mut self) {
        let drop_bits = self.bit_cnt % 8;
        self.bit_buf >>= drop_bits;
        self.bit_cnt -= drop_bits;
    }

    fn read_u16_le_aligned(&mut self) -> Result<u16, &'static str> {
        self.align_byte();
        let lo = self.read_bits(8)? as u16;
        let hi = self.read_bits(8)? as u16;
        Ok(lo | (hi << 8))
    }

    fn copy_stored(&mut self, len: usize, out: &mut Vec<u8>) -> Result<(), &'static str> {
        self.align_byte();
        let mut rem = len;
        while self.bit_cnt >= 8 && rem > 0 {
            out.push((self.bit_buf & 0xFF) as u8);
            self.bit_buf >>= 8;
            self.bit_cnt -= 8;
            rem -= 1;
        }
        if rem > 0 {
            if self.byte_pos + rem > self.data.len() {
                return Err("unexpected EOF in stored DEFLATE block");
            }
            out.extend_from_slice(&self.data[self.byte_pos..self.byte_pos + rem]);
            self.byte_pos += rem;
        }
        Ok(())
    }
}

struct HuffmanTree {
    counts: [u16; MAX_CODE_BITS + 1],
    symbols: Vec<u16>,
}

impl HuffmanTree {
    fn from_lengths(lengths: &[u8]) -> Result<Self, &'static str> {
        let mut counts = [0u16; MAX_CODE_BITS + 1];
        for &len in lengths {
            let l = usize::from(len);
            if l > MAX_CODE_BITS {
                return Err("Huffman code length > 15");
            }
            if l > 0 {
                counts[l] = counts[l].saturating_add(1);
            }
        }
        let mut offsets = [0usize; MAX_CODE_BITS + 1];
        let mut total = 0usize;
        for bits in 1..=MAX_CODE_BITS {
            offsets[bits] = total;
            total += usize::from(counts[bits]);
        }
        let mut symbols = vec![0u16; total];
        for (sym, &len) in lengths.iter().enumerate() {
            let l = usize::from(len);
            if l > 0 {
                let slot = offsets[l];
                if slot < symbols.len() {
                    symbols[slot] = sym as u16;
                }
                offsets[l] += 1;
            }
        }
        Ok(Self { counts, symbols })
    }

    fn decode(&self, reader: &mut BitReader<'_>) -> Result<u16, &'static str> {
        let mut code = 0i32;
        let mut first = 0i32;
        let mut index = 0usize;
        for bits in 1..=MAX_CODE_BITS {
            let bit = reader.read_bits(1)? as i32;
            code |= bit;
            let count = i32::from(self.counts[bits]);
            if code - count < first {
                let sym_idx = index + (code - first) as usize;
                return self
                    .symbols
                    .get(sym_idx)
                    .copied()
                    .ok_or("invalid Huffman symbol");
            }
            index += count as usize;
            first = (first + count) << 1;
            code <<= 1;
        }
        Err("unmatched Huffman code")
    }
}

fn fixed_trees() -> Result<(HuffmanTree, HuffmanTree), &'static str> {
    let mut lit = [0u8; 288];
    for i in 0..=143 {
        lit[i] = 8;
    }
    for i in 144..=255 {
        lit[i] = 9;
    }
    for i in 256..=279 {
        lit[i] = 7;
    }
    for i in 280..=287 {
        lit[i] = 8;
    }
    let dist = [5u8; 32];
    Ok((
        HuffmanTree::from_lengths(&lit)?,
        HuffmanTree::from_lengths(&dist)?,
    ))
}

fn dynamic_trees(reader: &mut BitReader<'_>) -> Result<(HuffmanTree, HuffmanTree), &'static str> {
    const CL_ORDER: [usize; 19] = [
        16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15,
    ];
    let hlit = reader.read_bits(5)? as usize + 257;
    let hdist = reader.read_bits(5)? as usize + 1;
    let hclen = reader.read_bits(4)? as usize + 4;
    if hlit > 286 || hdist > 32 {
        return Err("invalid dynamic Huffman header");
    }
    let mut cl_lens = [0u8; 19];
    for i in 0..hclen {
        cl_lens[CL_ORDER[i]] = reader.read_bits(3)? as u8;
    }
    let cl_tree = HuffmanTree::from_lengths(&cl_lens)?;
    let total = hlit + hdist;
    let mut lengths = Vec::with_capacity(total);
    while lengths.len() < total {
        let sym = cl_tree.decode(reader)?;
        match sym {
            0..=15 => lengths.push(sym as u8),
            16 => {
                let prev = *lengths
                    .last()
                    .ok_or("repeat code with no previous length")?;
                let repeat = reader.read_bits(2)? as usize + 3;
                for _ in 0..repeat {
                    if lengths.len() < total {
                        lengths.push(prev);
                    }
                }
            }
            17 => {
                let repeat = reader.read_bits(3)? as usize + 3;
                for _ in 0..repeat {
                    if lengths.len() < total {
                        lengths.push(0);
                    }
                }
            }
            18 => {
                let repeat = reader.read_bits(7)? as usize + 11;
                for _ in 0..repeat {
                    if lengths.len() < total {
                        lengths.push(0);
                    }
                }
            }
            _ => return Err("invalid code-length symbol"),
        }
    }
    let lit_tree = HuffmanTree::from_lengths(&lengths[..hlit])?;
    let dist_tree = if lengths[hlit..].iter().all(|&x| x == 0) {
        HuffmanTree::from_lengths(&[1u8])?
    } else {
        HuffmanTree::from_lengths(&lengths[hlit..])?
    };
    Ok((lit_tree, dist_tree))
}

/// Decompress a raw RFC 1951 `DEFLATE` stream.
pub fn inflate_raw(data: &[u8], max_out: usize) -> Result<Vec<u8>, &'static str> {
    const LEN_BASE: [usize; 29] = [
        3, 4, 5, 6, 7, 8, 9, 10, 11, 13, 15, 17, 19, 23, 27, 31, 35, 43, 51, 59, 67, 83, 99, 115,
        131, 163, 195, 227, 258,
    ];
    const LEN_EXTRA: [u8; 29] = [
        0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 0,
    ];
    const DIST_BASE: [usize; 30] = [
        1, 2, 3, 4, 5, 7, 9, 13, 17, 25, 33, 49, 65, 97, 129, 193, 257, 385, 513, 769, 1025, 1537,
        2049, 3073, 4097, 6145, 8193, 12289, 16385, 24577,
    ];
    const DIST_EXTRA: [u8; 30] = [
        0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6, 7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12,
        13, 13,
    ];

    let mut reader = BitReader::new(data);
    let mut out = Vec::new();
    let cap = max_out.min(MAX_DECOMPRESSED_BYTES);

    for _block_guard in 0..65_536u32 {
        let bfinal = reader.read_bits(1)?;
        let btype = reader.read_bits(2)?;
        match btype {
            0 => {
                let len = usize::from(reader.read_u16_le_aligned()?);
                let nlen = usize::from(reader.read_u16_le_aligned()?);
                if (len ^ 0xFFFF) != nlen {
                    return Err("corrupt stored DEFLATE block length");
                }
                if out.len().saturating_add(len) > cap {
                    return Err("decompressed output exceeds limit");
                }
                reader.copy_stored(len, &mut out)?;
            }
            1 | 2 => {
                let (lit_tree, dist_tree) = if btype == 1 {
                    fixed_trees()?
                } else {
                    dynamic_trees(&mut reader)?
                };
                loop {
                    let sym = lit_tree.decode(&mut reader)?;
                    if sym < 256 {
                        if out.len() >= cap {
                            return Err("decompressed output exceeds limit");
                        }
                        out.push(sym as u8);
                    } else if sym == 256 {
                        break;
                    } else {
                        let l_idx = usize::from(sym - 257);
                        if l_idx >= LEN_BASE.len() {
                            return Err("invalid DEFLATE length code");
                        }
                        let length = LEN_BASE[l_idx] + reader.read_bits(LEN_EXTRA[l_idx])? as usize;
                        let d_sym = usize::from(dist_tree.decode(&mut reader)?);
                        if d_sym >= DIST_BASE.len() {
                            return Err("invalid DEFLATE distance code");
                        }
                        let distance =
                            DIST_BASE[d_sym] + reader.read_bits(DIST_EXTRA[d_sym])? as usize;
                        if distance == 0 || distance > out.len() {
                            return Err("DEFLATE back-reference before start of output");
                        }
                        if out.len().saturating_add(length) > cap {
                            return Err("decompressed output exceeds limit");
                        }
                        let start = out.len() - distance;
                        for i in 0..length {
                            let b = out[start + i];
                            out.push(b);
                        }
                    }
                }
            }
            _ => return Err("reserved DEFLATE block type 3"),
        }
        if bfinal != 0 {
            break;
        }
    }
    Ok(out)
}

/// Decompress an RFC 1950 `zlib`-wrapped stream (used by PNG `IDAT` and HTTP `deflate`).
pub fn decompress_zlib(data: &[u8], max_out: usize) -> Result<Vec<u8>, &'static str> {
    if data.len() >= 2 {
        let cmf = data[0];
        let flg = data[1];
        let method = cmf & 0x0F;
        let hdr_u16 = (u16::from(cmf) << 8) | u16::from(flg);
        if method == 8 && hdr_u16.is_multiple_of(31) {
            let fdict = (flg & 0x20) != 0;
            let start = if fdict { 6 } else { 2 };
            if start <= data.len() {
                if let Ok(decoded) = inflate_raw(&data[start..], max_out) {
                    return Ok(decoded);
                }
            }
        }
    }
    // Some HTTP servers send raw RFC 1951 DEFLATE for `Content-Encoding: deflate`.
    inflate_raw(data, max_out)
}

/// Decompress an RFC 1952 `gzip` stream.
pub fn decompress_gzip(data: &[u8], max_out: usize) -> Result<Vec<u8>, &'static str> {
    if data.len() < 10 || data[0] != 0x1F || data[1] != 0x8B || data[2] != 0x08 {
        return Err("invalid gzip header");
    }
    let flags = data[3];
    let mut pos = 10usize;
    // FEXTRA
    if (flags & 0x04) != 0 {
        if pos + 2 > data.len() {
            return Err("truncated gzip FEXTRA");
        }
        let xlen = usize::from(u16::from_le_bytes([data[pos], data[pos + 1]]));
        pos = pos.saturating_add(2 + xlen);
    }
    // FNAME
    if (flags & 0x08) != 0 {
        while pos < data.len() && data[pos] != 0 {
            pos += 1;
        }
        pos += 1;
    }
    // FCOMMENT
    if (flags & 0x10) != 0 {
        while pos < data.len() && data[pos] != 0 {
            pos += 1;
        }
        pos += 1;
    }
    // FHCRC
    if (flags & 0x02) != 0 {
        pos += 2;
    }
    if pos > data.len() {
        return Err("truncated gzip header");
    }
    inflate_raw(&data[pos..], max_out)
}

/// Decode an HTTP/1.1 `Transfer-Encoding: chunked` body.
pub fn decode_chunked_body(raw: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut pos = 0usize;
    while pos < raw.len() {
        let Some(rel_end) = raw[pos..].windows(2).position(|w| w == b"\r\n") else {
            break;
        };
        let size_line = core::str::from_utf8(&raw[pos..pos + rel_end]).unwrap_or("");
        let hex_part = size_line.split(';').next().unwrap_or("").trim();
        let Ok(chunk_len) = usize::from_str_radix(hex_part, 16) else {
            break;
        };
        pos += rel_end + 2;
        if chunk_len == 0 {
            break;
        }
        let avail = raw.len().saturating_sub(pos);
        let take = chunk_len.min(avail);
        if out.len().saturating_add(take) > MAX_DECOMPRESSED_BYTES {
            break;
        }
        out.extend_from_slice(&raw[pos..pos + take]);
        pos += take;
        if pos + 2 <= raw.len() && &raw[pos..pos + 2] == b"\r\n" {
            pos += 2;
        }
    }
    out
}

/// Parsed HTTP/1.1 response.
#[derive(Clone, Debug)]
pub struct HttpResponse {
    pub status_code: u16,
    pub reason: String,
    pub headers: Vec<(String, String)>,
    pub content_type: Option<String>,
    pub location: Option<String>,
    pub set_cookies: Vec<String>,
    pub body: Vec<u8>,
}

/// Parse raw HTTP/1.1 wire bytes, decoding `chunked` transfer framing and
/// `gzip` / `deflate` content compression automatically.
pub fn parse_http_response(raw: &[u8]) -> Result<HttpResponse, &'static str> {
    let (hdr_end, sep_len) = if let Some(idx) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
        (idx, 4usize)
    } else if let Some(idx) = raw.windows(2).position(|w| w == b"\n\n") {
        (idx, 2usize)
    } else {
        return Err("malformed HTTP response (missing header terminator)");
    };

    let hdr_str = String::from_utf8_lossy(&raw[..hdr_end]);
    let mut lines = hdr_str.lines();
    let status_line = lines.next().unwrap_or("");
    let mut parts = status_line.splitn(3, ' ');
    let _http_ver = parts.next().unwrap_or("HTTP/1.1");
    let status_code = parts
        .next()
        .and_then(|s| s.trim().parse::<u16>().ok())
        .unwrap_or(200);
    let reason = String::from(parts.next().unwrap_or("").trim());

    let mut headers = Vec::new();
    let mut content_type = None;
    let mut location = None;
    let mut transfer_chunked = false;
    let mut content_encoding = String::new();
    let mut set_cookies = Vec::new();

    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            let name = k.trim();
            let val = v.trim();
            if name.eq_ignore_ascii_case("content-type") {
                content_type = Some(String::from(val));
            } else if name.eq_ignore_ascii_case("location") {
                location = Some(String::from(val));
            } else if name.eq_ignore_ascii_case("transfer-encoding") {
                if val.to_ascii_lowercase().contains("chunked") {
                    transfer_chunked = true;
                }
            } else if name.eq_ignore_ascii_case("content-encoding") {
                content_encoding = val.to_ascii_lowercase();
            } else if name.eq_ignore_ascii_case("set-cookie") {
                set_cookies.push(String::from(val));
            }
            headers.push((String::from(name), String::from(val)));
        }
    }

    let wire_body = &raw[hdr_end + sep_len..];
    let unchunked = if transfer_chunked {
        decode_chunked_body(wire_body)
    } else {
        wire_body.to_vec()
    };

    let body = if content_encoding.contains("gzip") {
        decompress_gzip(&unchunked, MAX_DECOMPRESSED_BYTES).unwrap_or(unchunked)
    } else if content_encoding.contains("deflate") {
        decompress_zlib(&unchunked, MAX_DECOMPRESSED_BYTES)
            .or_else(|_| decompress_deflate(&unchunked, MAX_DECOMPRESSED_BYTES))
            .unwrap_or(unchunked)
    } else if unchunked.len() >= 3
        && unchunked[0] == 0x1F
        && unchunked[1] == 0x8B
        && unchunked[2] == 0x08
    {
        decompress_gzip(&unchunked, MAX_DECOMPRESSED_BYTES).unwrap_or(unchunked)
    } else {
        unchunked
    };

    Ok(HttpResponse {
        status_code,
        reason,
        headers,
        content_type,
        location,
        set_cookies,
        body,
    })
}

/// Simple in-memory session cookie jar.
#[derive(Clone, Debug, Default)]
pub struct CookieJar {
    entries: Vec<CookieEntry>,
}

#[derive(Clone, Debug)]
struct CookieEntry {
    domain: String,
    path: String,
    name: String,
    value: String,
    secure: bool,
}

fn cookie_path_matches(req_path: &str, cookie_path: &str) -> bool {
    let rp = if req_path.is_empty() { "/" } else { req_path };
    if rp == cookie_path {
        return true;
    }
    if rp.starts_with(cookie_path) {
        return cookie_path.ends_with('/') || rp.as_bytes().get(cookie_path.len()) == Some(&b'/');
    }
    false
}

impl CookieJar {
    pub fn new() -> Self {
        Self {
            entries: Vec::new(),
        }
    }

    /// Ingest `Set-Cookie` headers received from `url`.
    pub fn store_from_url(&mut self, url: &WebUrl, set_cookies: &[String]) {
        if url.host.is_empty() {
            return;
        }
        for raw in set_cookies {
            let mut segs = raw.split(';');
            let Some(nv) = segs.next() else {
                continue;
            };
            let Some((n, v)) = nv.split_once('=') else {
                continue;
            };
            let name = String::from(n.trim());
            let value = String::from(v.trim());
            if name.is_empty() {
                continue;
            }
            let mut domain = url.host.clone();
            let mut path = String::from("/");
            let mut secure = false;
            let mut delete_cookie = false;
            for attr in segs {
                let trimmed = attr.trim();
                if trimmed.eq_ignore_ascii_case("secure") {
                    secure = true;
                    continue;
                }
                if let Some((ak, av)) = trimmed.split_once('=') {
                    let ak = ak.trim();
                    let av_raw = av.trim();
                    let av = av_raw.trim_start_matches('.');
                    if ak.eq_ignore_ascii_case("domain") && !av.is_empty() {
                        domain = av.to_ascii_lowercase();
                    } else if ak.eq_ignore_ascii_case("path") && av_raw.starts_with('/') {
                        path = String::from(av_raw);
                    } else if ak.eq_ignore_ascii_case("max-age") {
                        if let Ok(secs) = av_raw.parse::<i64>() {
                            if secs <= 0 {
                                delete_cookie = true;
                            }
                        }
                    }
                }
            }
            // Security check: domain must match or be a parent suffix of url.host,
            // and Secure cookies cannot be set over plain HTTP.
            if url.host != domain && !url.host.ends_with(&format!(".{domain}")) {
                continue;
            }
            if secure && url.scheme != crate::url::UrlScheme::Https {
                continue;
            }
            if delete_cookie {
                self.entries
                    .retain(|e| !(e.domain == domain && e.path == path && e.name == name));
                continue;
            }
            if let Some(existing) = self
                .entries
                .iter_mut()
                .find(|e| e.domain == domain && e.path == path && e.name == name)
            {
                existing.value = value;
                existing.secure = secure;
            } else if self.entries.len() < 128 {
                self.entries.push(CookieEntry {
                    domain,
                    path,
                    name,
                    value,
                    secure,
                });
            }
        }
    }

    /// Build a `Cookie: a=1; b=2` value for `url`, if any cookies match.
    pub fn header_value_for(&self, url: &WebUrl) -> Option<String> {
        let mut pairs = Vec::new();
        let is_https = url.scheme == crate::url::UrlScheme::Https;
        for e in &self.entries {
            if e.secure && !is_https {
                continue;
            }
            let domain_ok = url.host == e.domain || url.host.ends_with(&format!(".{}", e.domain));
            let path_ok = cookie_path_matches(&url.path, &e.path);
            if domain_ok && path_ok {
                pairs.push(format!("{}={}", e.name, e.value));
            }
        }
        if pairs.is_empty() {
            None
        } else {
            Some(pairs.join("; "))
        }
    }
}

// ============================================================================
// Multi-Charset Text Decoder (UTF-8, Windows-1251, KOI8-R, ISO-8859-1)
// ============================================================================

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum TextCharset {
    Utf8,
    Windows1251,
    Koi8R,
    Latin1,
}

fn parse_charset_label(label: &str) -> Option<TextCharset> {
    let l = label.trim().trim_matches(['"', '\'']).to_ascii_lowercase();
    if l.contains("1251") {
        Some(TextCharset::Windows1251)
    } else if l.contains("koi8") {
        Some(TextCharset::Koi8R)
    } else if l.contains("8859-1") || l == "latin1" || l == "iso8859-1" {
        Some(TextCharset::Latin1)
    } else if l.contains("utf-8") || l == "utf8" {
        Some(TextCharset::Utf8)
    } else {
        None
    }
}

fn sniff_meta_charset(bytes: &[u8]) -> Option<TextCharset> {
    let head_len = bytes.len().min(2048);
    let ascii: String = bytes[..head_len]
        .iter()
        .map(|&b| {
            if b.is_ascii() {
                char::from(b).to_ascii_lowercase()
            } else {
                ' '
            }
        })
        .collect();
    let mut search = ascii.as_str();
    while let Some(idx) = search.find("charset=") {
        let after = search[idx + 8..].trim_start();
        let token: String = after
            .chars()
            .skip_while(|&c| c == '"' || c == '\'')
            .take_while(|&c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
            .collect();
        if let Some(cs) = parse_charset_label(&token) {
            return Some(cs);
        }
        search = &search[idx + 8..];
    }
    None
}

/// Decode an HTML or plain-text byte buffer into UTF-8 `String`, honoring
/// `Content-Type` `charset=...`, `<meta charset=...>`, and falling back to
/// `windows-1251` when invalid UTF-8 high bytes are present.
pub fn decode_text_body(bytes: &[u8], content_type: Option<&str>) -> String {
    let hdr_cs = content_type.and_then(|ct| {
        let lower = ct.to_ascii_lowercase();
        let idx = lower.find("charset=")?;
        let val = lower[idx + 8..].split(';').next()?;
        parse_charset_label(val)
    });
    let cs = hdr_cs
        .or_else(|| sniff_meta_charset(bytes))
        .unwrap_or_else(|| {
            if core::str::from_utf8(bytes).is_ok() {
                TextCharset::Utf8
            } else {
                TextCharset::Windows1251
            }
        });

    match cs {
        TextCharset::Utf8 => String::from_utf8_lossy(bytes).into_owned(),
        TextCharset::Windows1251 => decode_cp1251(bytes),
        TextCharset::Koi8R => decode_koi8r(bytes),
        TextCharset::Latin1 => bytes.iter().map(|&b| char::from(b)).collect(),
    }
}

fn decode_cp1251(bytes: &[u8]) -> String {
    #[rustfmt::skip]
    const HIGH_80_BF: [char; 64] = [
        'Ђ', 'Ѓ', '‚', 'ѓ', '„', '…', '†', '‡', '€', '‰', 'Љ', '‹', 'Њ', 'Ќ', 'Ћ', 'Џ',
        'ђ', '‘', '’', '“', '”', '•', '–', '—', ' ', '™', 'љ', '›', 'њ', 'ќ', 'ћ', 'џ',
        '\u{00A0}', 'Ў', 'ў', 'Ј', '¤', 'Ґ', '¦', '§', 'Ё', '©', 'Є', '«', '¬', '\u{00AD}', '®', 'Ї',
        '°', '±', 'І', 'і', 'ґ', 'µ', '¶', '·', 'ё', '№', 'є', '»', 'ј', 'Ѕ', 'ѕ', 'ї',
    ];
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        if b < 0x80 {
            out.push(char::from(b));
        } else if b < 0xC0 {
            out.push(HIGH_80_BF[usize::from(b - 0x80)]);
        } else {
            // 0xC0..=0xDF -> А..Я (U+0410..=U+042F), 0xE0..=0xFF -> а..я (U+0430..=U+044F)
            let code = 0x0410u32 + u32::from(b - 0xC0);
            if let Some(ch) = char::from_u32(code) {
                out.push(ch);
            }
        }
    }
    out
}

fn decode_koi8r(bytes: &[u8]) -> String {
    #[rustfmt::skip]
    const KOI8_C0_FF: [char; 64] = [
        'ю', 'а', 'б', 'ц', 'д', 'е', 'ф', 'г', 'х', 'и', 'й', 'к', 'л', 'м', 'н', 'о',
        'п', 'я', 'р', 'с', 'т', 'у', 'ж', 'в', 'ь', 'ы', 'з', 'ш', 'э', 'щ', 'ч', 'ъ',
        'Ю', 'А', 'Б', 'Ц', 'Д', 'Е', 'Ф', 'Г', 'Х', 'И', 'Й', 'К', 'Л', 'М', 'Н', 'О',
        'П', 'Я', 'Р', 'С', 'Т', 'У', 'Ж', 'В', 'Ь', 'Ы', 'З', 'Ш', 'Э', 'Щ', 'Ч', 'Ъ',
    ];
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        if b < 0x80 {
            out.push(char::from(b));
        } else if b == 0xA3 {
            out.push('ё');
        } else if b == 0xB3 {
            out.push('Ё');
        } else if b >= 0xC0 {
            out.push(KOI8_C0_FF[usize::from(b - 0xC0)]);
        } else {
            out.push(' ');
        }
    }
    out
}
