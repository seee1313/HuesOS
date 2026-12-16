//! `/bin/surf.elf` — HuesOS Full-Screen TrueColor Terminal Web Browser.
//!
//! Combines Chawan + w3m + Vimium ergonomics (`f` link hints, `j/k` scrolling,
//! `t/w/1..9` tabs, `o`/`Ctrl+L` omnibox, `r` Reader Mode, `<form>` submission,
//! Cyrillic typography, and inline 24-bit TrueColor `▀` PNG/JPEG/BMP/GIF images)
//! over HuesOS `net-service` + pure-Rust `huesos-tls` TLS 1.3.

#![no_std]
#![no_main]
#![forbid(unsafe_code)]
#![allow(
    clippy::too_many_arguments,
    clippy::collapsible_if,
    clippy::collapsible_else_if,
    clippy::collapsible_match
)]

extern crate alloc;

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

use huesos_coreutils as cu;
use huesos_std::error::{Error as StdError, ErrorKind};
use huesos_std::fs::{self, EntryKind};
use huesos_std::io::{self, Read, Write};
use huesos_std::net::{self, TcpStream};
use huesos_std::time::Duration;
use huesos_std::tui::{self, ansi, bg_rgb, fg_rgb, FrameBuffer};
use huesos_tls::crypto::HashAlg;
use huesos_tls::{TlsClientConfig, TlsError, TlsStream, TlsTransport, TrustStore, VerifyMode};
use huesos_web::dom::{markdown_to_html, parse_html, DomDocument};
use huesos_web::http::{decode_text_body, parse_http_response, CookieJar};
use huesos_web::image::{decode_image, HalfBlockCell, HalfBlockImage};
use huesos_web::render::{
    generate_hint_labels, layout_document, FormState, InteractiveKind, LayoutOptions,
    RenderedDocument, RenderedLine,
};
use huesos_web::url::{parse_omnibox, resolve_url, UrlScheme, WebUrl};
use libcanvas::stdio::{take_cap_handle, CapKind};
use libcanvas::Vmo;

cu::coreutil_entry!(run);

const BOOTFS_HEADER_SIZE: u64 = 16;
const BOOTFS_ENTRY_SIZE: u64 = 216;
const BOOTFS_PATH_SIZE: usize = 192;
const BOOTFS_MAGIC: &[u8; 8] = b"HBOOTFS1";
const DEFAULT_CA_BUNDLE: &str = "/etc/ssl/certs.pem";
const WEB_DIR: &str = "/etc/web";
const BOOKMARKS_PATH: &str = "/etc/web/bookmarks.tsv";
const HISTORY_PATH: &str = "/etc/web/history.tsv";
const DOWNLOADS_DIR: &str = "/var/downloads";

const MAX_REDIRECTS: usize = 8;
const MAX_INLINE_IMAGES_PER_PAGE: usize = 6;
const MAX_IMAGE_CACHE: usize = 24;
const MAX_IMAGE_FETCH_BYTES: usize = 2 * 1024 * 1024;

// Obsidian TrueColor UI Chrome Palette (`#0B0E14` native match)
const BG_TABBAR: (u8, u8, u8) = (13, 18, 28);
const BG_OMNIBOX: (u8, u8, u8) = (20, 28, 44);
const BG_OMNIBOX_EDIT: (u8, u8, u8) = (28, 42, 68);
const BG_PAGE: (u8, u8, u8) = (11, 14, 20);
const BG_STATUS: (u8, u8, u8) = (16, 22, 34);
const BG_FOCUS: (u8, u8, u8) = (32, 74, 112);
const BG_BTN: (u8, u8, u8) = (25, 36, 56);
const BG_BTN_ACTIVE: (u8, u8, u8) = (34, 78, 118);
const BG_HOVER: (u8, u8, u8) = (58, 102, 156);
const BG_HINT: (u8, u8, u8) = (246, 196, 68);
const BG_MATCH: (u8, u8, u8) = (112, 78, 20);

const FG_TITLE: (u8, u8, u8) = (105, 240, 190);
const FG_TEXT: (u8, u8, u8) = (214, 226, 244);
const FG_MUTED: (u8, u8, u8) = (122, 142, 172);
const FG_CYAN: (u8, u8, u8) = (95, 222, 245);
const FG_AMBER: (u8, u8, u8) = (250, 202, 96);
const FG_CORAL: (u8, u8, u8) = (250, 108, 118);
const FG_DARK: (u8, u8, u8) = (12, 16, 24);

// ============================================================================
// UTF-8 + VT100 + SGR 1006 Mouse Input Reader
// ============================================================================

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum SurfKey {
    Char(char),
    Ctrl(u8),
    Enter,
    Backspace,
    Tab,
    BackTab,
    Escape,
    Up,
    Down,
    Left,
    Right,
    PageUp,
    PageDown,
    Home,
    End,
    Mouse {
        cb: u8,
        col: usize,
        row: usize,
        pressed: bool,
    },
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum UiAction {
    NewTab,
    Help,
    Quit,
    SelectTab(usize),
    CloseTab(usize),
    Back,
    Forward,
    Reload,
    Home,
    ToggleBookmark,
    ToggleReader,
    ToggleImages,
    DownloadPage,
    FocusOmnibox,
    SubmitInput,
    CancelInput,
    PageScrollUp,
    PageScrollDown,
    OpenBookmarks,
    OpenHistory,
    ToggleSource,
}

#[derive(Clone, Copy, Debug)]
struct UiHitZone {
    row: usize,
    col_start: usize,
    col_end: usize,
    action: UiAction,
}

struct BarLineBuilder {
    out: String,
    row: usize,
    vis_col: usize,
    hover_col: Option<usize>,
}

impl BarLineBuilder {
    fn new(row: usize, mouse_pos: Option<(usize, usize)>) -> Self {
        let hover_col = mouse_pos.and_then(|(mc, mr)| if mr == row { Some(mc) } else { None });
        Self {
            out: String::new(),
            row,
            vis_col: 1,
            hover_col,
        }
    }

    fn push_raw_styled(
        &mut self,
        text: &str,
        fg: (u8, u8, u8),
        bg: Option<(u8, u8, u8)>,
        bold: bool,
    ) {
        let len = text.chars().count();
        if len == 0 {
            return;
        }
        if let Some((br, bg_g, bb)) = bg {
            self.out.push_str(&bg_rgb(br, bg_g, bb));
        }
        self.out.push_str(&fg_rgb(fg.0, fg.1, fg.2));
        if bold {
            self.out.push_str(ansi::BOLD);
        }
        self.out.push_str(text);
        self.out.push_str(ansi::RESET);
        self.vis_col += len;
    }

    fn push_space(&mut self, count: usize) {
        for _ in 0..count {
            self.out.push(' ');
        }
        self.vis_col += count;
    }

    fn push_btn(
        &mut self,
        hits: &mut Vec<UiHitZone>,
        label: &str,
        fg: (u8, u8, u8),
        bg: Option<(u8, u8, u8)>,
        bold: bool,
        action: UiAction,
    ) {
        let len = label.chars().count();
        if len == 0 {
            return;
        }
        let start = self.vis_col;
        let end = start + len - 1;
        let hovered = self.hover_col.is_some_and(|hc| hc >= start && hc <= end);
        let eff_bg = if hovered { Some(BG_HOVER) } else { bg };
        let eff_fg = if hovered { (255, 255, 255) } else { fg };
        self.push_raw_styled(label, eff_fg, eff_bg, bold || hovered);
        hits.push(UiHitZone {
            row: self.row,
            col_start: start,
            col_end: end,
            action,
        });
    }
}

struct SurfInputReader {
    stdin: io::Stdin,
    buf: [u8; 128],
    pos: usize,
    len: usize,
}

impl SurfInputReader {
    fn new(stdin: io::Stdin) -> Self {
        Self {
            stdin,
            buf: [0u8; 128],
            pos: 0,
            len: 0,
        }
    }

    fn has_buffered(&self) -> bool {
        self.pos < self.len
    }

    fn next_byte(&mut self) -> Option<u8> {
        if self.pos < self.len {
            let b = self.buf[self.pos];
            self.pos += 1;
            return Some(b);
        }
        match self.stdin.read(&mut self.buf) {
            Ok(n) if n > 0 => {
                self.pos = 1;
                self.len = n;
                Some(self.buf[0])
            }
            _ => None,
        }
    }

    fn next_byte_timeout(&mut self, ms: u64) -> Option<u8> {
        if self.pos < self.len {
            let b = self.buf[self.pos];
            self.pos += 1;
            return Some(b);
        }
        match self
            .stdin
            .read_timeout(&mut self.buf, Duration::from_millis(ms))
        {
            Ok(n) if n > 0 => {
                self.pos = 1;
                self.len = n;
                Some(self.buf[0])
            }
            _ => None,
        }
    }

    fn parse_sgr_mouse(&mut self) -> Option<SurfKey> {
        let mut nums = [0usize; 3];
        let mut idx = 0usize;
        loop {
            let b = self.next_byte_timeout(20)?;
            if b.is_ascii_digit() {
                if idx < 3 {
                    nums[idx] = nums[idx]
                        .saturating_mul(10)
                        .saturating_add((b - b'0') as usize);
                }
            } else if b == b';' {
                idx += 1;
                if idx >= 3 {
                    return Some(SurfKey::Escape);
                }
            } else if b == b'M' || b == b'm' {
                return Some(SurfKey::Mouse {
                    cb: (nums[0] & 0xFF) as u8,
                    col: nums[1].max(1),
                    row: nums[2].max(1),
                    pressed: b == b'M',
                });
            } else {
                return Some(SurfKey::Escape);
            }
        }
    }

    fn read_key(&mut self) -> Option<SurfKey> {
        let b0 = self.next_byte()?;
        match b0 {
            b'\r' | b'\n' => Some(SurfKey::Enter),
            b'\t' => Some(SurfKey::Tab),
            0x7f | 0x08 => Some(SurfKey::Backspace),
            0x1b => {
                let Some(b1) = self.next_byte_timeout(20) else {
                    return Some(SurfKey::Escape);
                };
                if b1 != b'[' && b1 != b'O' {
                    return Some(SurfKey::Escape);
                }
                let Some(b2) = self.next_byte_timeout(20) else {
                    return Some(SurfKey::Escape);
                };
                if b1 == b'O' {
                    return match b2 {
                        b'A' => Some(SurfKey::Up),
                        b'B' => Some(SurfKey::Down),
                        b'C' => Some(SurfKey::Right),
                        b'D' => Some(SurfKey::Left),
                        b'H' => Some(SurfKey::Home),
                        b'F' => Some(SurfKey::End),
                        _ => Some(SurfKey::Escape),
                    };
                }
                match b2 {
                    b'<' => self.parse_sgr_mouse(),
                    b'A' => Some(SurfKey::Up),
                    b'B' => Some(SurfKey::Down),
                    b'C' => Some(SurfKey::Right),
                    b'D' => Some(SurfKey::Left),
                    b'H' => Some(SurfKey::Home),
                    b'F' => Some(SurfKey::End),
                    b'Z' => Some(SurfKey::BackTab),
                    b'0'..=b'9' => {
                        let mut code = (b2 - b'0') as u32;
                        while let Some(next) = self.next_byte_timeout(20) {
                            if next.is_ascii_digit() {
                                code = code.saturating_mul(10).saturating_add((next - b'0') as u32);
                            } else {
                                break;
                            }
                        }
                        match code {
                            1 | 7 => Some(SurfKey::Home),
                            4 | 8 => Some(SurfKey::End),
                            5 => Some(SurfKey::PageUp),
                            6 => Some(SurfKey::PageDown),
                            _ => Some(SurfKey::Escape),
                        }
                    }
                    _ => Some(SurfKey::Escape),
                }
            }
            1..=26 => Some(SurfKey::Ctrl(b0)),
            0x20..=0x7e => Some(SurfKey::Char(char::from(b0))),
            0xC2..=0xDF => {
                let b1 = self.next_byte_timeout(20)?;
                let raw = [b0, b1];
                core::str::from_utf8(&raw)
                    .ok()
                    .and_then(|s| s.chars().next())
                    .map(SurfKey::Char)
            }
            0xE0..=0xEF => {
                let b1 = self.next_byte_timeout(20)?;
                let b2 = self.next_byte_timeout(20)?;
                let raw = [b0, b1, b2];
                core::str::from_utf8(&raw)
                    .ok()
                    .and_then(|s| s.chars().next())
                    .map(SurfKey::Char)
            }
            0xF0..=0xF4 => {
                let b1 = self.next_byte_timeout(20)?;
                let b2 = self.next_byte_timeout(20)?;
                let b3 = self.next_byte_timeout(20)?;
                let raw = [b0, b1, b2, b3];
                core::str::from_utf8(&raw)
                    .ok()
                    .and_then(|s| s.chars().next())
                    .map(SurfKey::Char)
            }
            _ => None,
        }
    }
}

// ============================================================================
// BOOTFS CA Bundle & TLS 1.3 Transport Adapter
// ============================================================================

struct TcpTlsAdapter(TcpStream);

impl TlsTransport for TcpTlsAdapter {
    type Error = StdError;

    fn read(&mut self, buf: &mut [u8]) -> Result<usize, Self::Error> {
        Read::read(&mut self.0, buf)
    }

    fn write_all(&mut self, buf: &[u8]) -> Result<(), Self::Error> {
        self.0.write_all(buf)
    }
}

fn bootfs_vmo() -> Option<&'static Vmo> {
    static BOOTFS: spin::Once<Option<Vmo>> = spin::Once::new();
    BOOTFS
        .call_once(|| take_cap_handle(CapKind::BootfsRo).map(Vmo::from_handle))
        .as_ref()
}

fn read_bootfs_file(path: &str) -> Option<Vec<u8>> {
    let vmo = bootfs_vmo()?;
    let mut header = [0u8; BOOTFS_HEADER_SIZE as usize];
    if vmo.read(0, &mut header).ok()? != header.len() || &header[..8] != BOOTFS_MAGIC {
        return None;
    }
    let count = u32::from_le_bytes([header[8], header[9], header[10], header[11]]);
    let wanted = path.as_bytes();
    let mut raw = [0u8; BOOTFS_ENTRY_SIZE as usize];
    for index in 0..count {
        let entry_off = BOOTFS_HEADER_SIZE + u64::from(index) * BOOTFS_ENTRY_SIZE;
        if vmo.read(entry_off, &mut raw).ok()? != raw.len() {
            return None;
        }
        let path_len = raw[..BOOTFS_PATH_SIZE]
            .iter()
            .position(|&b| b == 0)
            .unwrap_or(BOOTFS_PATH_SIZE);
        if &raw[..path_len] == wanted {
            let meta = &raw[BOOTFS_PATH_SIZE..];
            let offset = u64::from_le_bytes([
                meta[0], meta[1], meta[2], meta[3], meta[4], meta[5], meta[6], meta[7],
            ]);
            let len = u64::from_le_bytes([
                meta[8], meta[9], meta[10], meta[11], meta[12], meta[13], meta[14], meta[15],
            ]);
            if len == 0 || len > 4 * 1024 * 1024 {
                return None;
            }
            let mut out = alloc::vec![0u8; len as usize];
            if vmo.read(offset, &mut out).ok()? == out.len() {
                return Some(out);
            }
            return None;
        }
    }
    None
}

fn list_bootfs_dir(dir_path: &str) -> Option<Vec<(String, EntryKind, Option<u64>)>> {
    let vmo = bootfs_vmo()?;
    let mut header = [0u8; BOOTFS_HEADER_SIZE as usize];
    if vmo.read(0, &mut header).ok()? != header.len() || &header[..8] != BOOTFS_MAGIC {
        return None;
    }
    let count = u32::from_le_bytes([header[8], header[9], header[10], header[11]]);
    let norm = if dir_path.is_empty() || dir_path == "/" {
        String::from("/")
    } else {
        format!("{}/", dir_path.trim_end_matches('/'))
    };
    let mut out: Vec<(String, EntryKind, Option<u64>)> = Vec::new();
    let mut raw = [0u8; BOOTFS_ENTRY_SIZE as usize];
    for index in 0..count {
        let entry_off = BOOTFS_HEADER_SIZE + u64::from(index) * BOOTFS_ENTRY_SIZE;
        if vmo.read(entry_off, &mut raw).ok()? != raw.len() {
            break;
        }
        let path_len = raw[..BOOTFS_PATH_SIZE]
            .iter()
            .position(|&b| b == 0)
            .unwrap_or(BOOTFS_PATH_SIZE);
        let Ok(entry_path) = core::str::from_utf8(&raw[..path_len]) else {
            continue;
        };
        if !entry_path.starts_with(&norm) {
            continue;
        }
        let rest = &entry_path[norm.len()..];
        if rest.is_empty() {
            continue;
        }
        let meta = &raw[BOOTFS_PATH_SIZE..];
        let len = u64::from_le_bytes([
            meta[8], meta[9], meta[10], meta[11], meta[12], meta[13], meta[14], meta[15],
        ]);
        if let Some(slash) = rest.find('/') {
            let sub = String::from(&rest[..slash]);
            if !sub.is_empty() && !out.iter().any(|(n, _, _)| *n == sub) {
                out.push((sub, EntryKind::Dir, None));
            }
        } else {
            let name = String::from(rest);
            if !out.iter().any(|(n, _, _)| *n == name) {
                out.push((name, EntryKind::File, Some(len)));
            }
        }
    }
    if out.is_empty() {
        None
    } else {
        Some(out)
    }
}

fn load_trust_store() -> Option<TrustStore> {
    let pem_bytes = match fs::read(DEFAULT_CA_BUNDLE) {
        Ok(b) => b,
        Err(_) => read_bootfs_file(DEFAULT_CA_BUNDLE)?,
    };
    TrustStore::from_pem_bytes(&pem_bytes).ok()
}

fn generate_tls_entropy(counter: u64) -> [u8; 128] {
    let mut seed_material = Vec::with_capacity(160);
    seed_material.extend_from_slice(&counter.to_le_bytes());
    let ticks = libcanvas::system::monotonic_ticks().unwrap_or(0x9E37_79B9_7F4A_7C15);
    seed_material.extend_from_slice(&ticks.to_le_bytes());
    for i in 0..16u64 {
        let r = libcanvas::memory::random_u64()
            .unwrap_or_else(|_| ticks.wrapping_mul(6364136223846793005).wrapping_add(i));
        seed_material.extend_from_slice(&r.to_le_bytes());
    }
    let mut out = [0u8; 128];
    for block in 0..4u32 {
        let mut blk_in = Vec::with_capacity(seed_material.len() + 4);
        blk_in.extend_from_slice(&seed_material);
        blk_in.extend_from_slice(&block.to_be_bytes());
        let digest = HashAlg::Sha256.digest(&blk_in);
        let off = (block as usize) * 32;
        out[off..off + 32].copy_from_slice(&digest);
    }
    out
}

// ============================================================================
// HTTP/HTTPS Network Exchange & Resource Loader
// ============================================================================

struct FetchedResource {
    final_url: WebUrl,
    status_code: u16,
    content_type: String,
    was_compressed: bool,
    raw_headers: Vec<(String, String)>,
    body: Vec<u8>,
}

fn fetch_http_single(
    target: &WebUrl,
    is_post: bool,
    post_body: Option<&str>,
    cookies: &CookieJar,
    insecure_tls: bool,
    trust_store: Option<&TrustStore>,
    timeout_ms: u32,
    salt: u64,
    max_bytes: usize,
) -> Result<Vec<u8>, String> {
    let ip = net::resolve_host(&target.host).map_err(|err| match err.kind() {
        ErrorKind::NetworkUnreachable => format!(
            "Сеть недоступна при разрешении '{}' (проверьте Wi-Fi / DHCP)",
            target.host
        ),
        ErrorKind::TimedOut => format!("Таймаут DNS для '{}'", target.host),
        _ => format!("Не удалось разрешить домен '{}': {err}", target.host),
    })?;

    let mut stream = TcpStream::connect_timeout(ip, target.port, timeout_ms).map_err(|err| {
        format!(
            "Не удалось подключиться к {} ({}.{}.{}.{}:{}): {}",
            target.host, ip[0], ip[1], ip[2], ip[3], target.port, err
        )
    })?;
    stream.set_read_timeout_ms(timeout_ms);

    let verb = if is_post { "POST" } else { "GET" };
    let default_port = if target.scheme == UrlScheme::Https {
        443
    } else {
        80
    };
    let host_hdr = if target.port == default_port || target.port == 0 {
        target.host.clone()
    } else {
        format!("{}:{}", target.host, target.port)
    };
    let req_path = if target.path.is_empty() {
        "/"
    } else {
        target.path.as_str()
    };

    let mut req = format!(
        "{verb} {req_path} HTTP/1.1\r\n\
         Host: {host_hdr}\r\n\
         User-Agent: Mozilla/5.0 (HuesOS; x86_64) Surf/1.0\r\n\
         Accept: text/html,application/xhtml+xml,text/plain,image/*,*/*;q=0.8\r\n\
         Accept-Encoding: gzip, deflate\r\n\
         Accept-Language: ru,en;q=0.9\r\n\
         Connection: close\r\n"
    );
    if let Some(cookie_hdr) = cookies.header_value_for(target) {
        req.push_str("Cookie: ");
        req.push_str(&cookie_hdr);
        req.push_str("\r\n");
    }
    if let Some(body) = post_body {
        req.push_str("Content-Type: application/x-www-form-urlencoded\r\n");
        req.push_str(&format!("Content-Length: {}\r\n", body.len()));
    }
    req.push_str("\r\n");
    if let Some(body) = post_body {
        req.push_str(body);
    }

    if target.scheme == UrlScheme::Https {
        let verify_mode = if insecure_tls {
            VerifyMode::InsecureSkipVerify
        } else {
            let Some(store) = trust_store else {
                return Err(String::from(
                    "Отсутствует хранилище корневых сертификатов (/etc/ssl/certs.pem); нажмите K для небезопасного режима",
                ));
            };
            VerifyMode::Strict(store)
        };
        let tls_cfg = TlsClientConfig {
            verify_mode,
            now_unix_secs: None,
            alpn_protocol: Some(b"http/1.1"),
        };
        let entropy = generate_tls_entropy(salt);
        let mut tls = TlsStream::connect(TcpTlsAdapter(stream), &target.host, entropy, &tls_cfg)
            .map_err(|err| match err {
                TlsError::CertificateValidation(_) | TlsError::InvalidCertificateVerify => format!(
                    "Ошибка проверки TLS-сертификата {}: {err} (нажмите K для пропуска проверки)",
                    target.host
                ),
                _ => format!("Ошибка рукопожатия TLS 1.3 с {}: {err}", target.host),
            })?;

        tls.write_all(req.as_bytes())
            .map_err(|err| format!("Ошибка отправки по TLS: {err}"))?;

        let mut raw = Vec::new();
        let mut chunk = [0u8; 8192];
        loop {
            match tls.read(&mut chunk) {
                Ok(0) => break,
                Ok(n) => {
                    raw.extend_from_slice(&chunk[..n]);
                    if raw.len() >= max_bytes {
                        break;
                    }
                }
                Err(err) => {
                    if raw.is_empty() {
                        return Err(format!("Ошибка чтения TLS-ответа: {err}"));
                    }
                    break;
                }
            }
        }
        let _ = tls.send_close_notify();
        Ok(raw)
    } else {
        stream
            .write_all(req.as_bytes())
            .map_err(|err| format!("Ошибка отправки HTTP: {err}"))?;

        let mut raw = Vec::new();
        let mut chunk = [0u8; 8192];
        loop {
            match stream.read(&mut chunk) {
                Ok(0) => break,
                Ok(n) => {
                    raw.extend_from_slice(&chunk[..n]);
                    if raw.len() >= max_bytes {
                        break;
                    }
                }
                Err(err) => {
                    if raw.is_empty() {
                        return Err(format!("Ошибка чтения HTTP-ответа: {err}"));
                    }
                    break;
                }
            }
        }
        Ok(raw)
    }
}

fn fetch_with_redirects(
    initial: &WebUrl,
    initial_post: bool,
    initial_body: Option<&str>,
    cookies: &mut CookieJar,
    insecure_tls: bool,
    trust_store: Option<&TrustStore>,
    timeout_ms: u32,
    max_bytes: usize,
) -> Result<FetchedResource, String> {
    let mut current = initial.clone();
    let mut is_post = initial_post;
    let mut body_opt: Option<String> = initial_body.map(String::from);

    for hop in 0..=MAX_REDIRECTS {
        let raw = fetch_http_single(
            &current,
            is_post,
            body_opt.as_deref(),
            cookies,
            insecure_tls,
            trust_store,
            timeout_ms,
            hop as u64 + 1,
            max_bytes,
        )?;
        let parsed = parse_http_response(&raw)
            .map_err(|e| format!("Некорректный HTTP-ответ от {}: {e}", current.host))?;
        cookies.store_from_url(&current, &parsed.set_cookies);

        if matches!(parsed.status_code, 301..=303 | 307 | 308) {
            if let Some(loc) = &parsed.location {
                if hop == MAX_REDIRECTS {
                    return Err(String::from("Слишком много перенаправлений (HTTP 3xx)"));
                }
                let Some(mut next_url) = resolve_url(&current, loc) else {
                    return Err(format!("Некорректный заголовок Location: {loc}"));
                };
                if next_url.fragment.is_none() && current.fragment.is_some() {
                    next_url.fragment = current.fragment.clone();
                }
                if matches!(parsed.status_code, 301..=303) {
                    is_post = false;
                    body_opt = None;
                }
                current = next_url;
                continue;
            }
        }

        let was_compressed = parsed.headers.iter().any(|(k, v)| {
            k.eq_ignore_ascii_case("content-encoding")
                && !v.trim().is_empty()
                && !v.trim().eq_ignore_ascii_case("identity")
        });

        return Ok(FetchedResource {
            final_url: current,
            status_code: parsed.status_code,
            content_type: parsed.content_type.unwrap_or_default(),
            was_compressed,
            raw_headers: parsed.headers,
            body: parsed.body,
        });
    }

    Err(String::from("Превышен лимит редиректов"))
}

// ============================================================================
// Persistent Bookmarks & History on HxFS (`/etc/web/*.tsv`)
// ============================================================================

fn load_tsv_pairs(path: &str) -> Vec<(String, String)> {
    let Ok(bytes) = fs::read(path) else {
        return Vec::new();
    };
    let text = String::from_utf8_lossy(&bytes);
    let mut out = Vec::new();
    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        if let Some((u, t)) = trimmed.split_once('\t') {
            out.push((String::from(u.trim()), String::from(t.trim())));
        } else {
            out.push((String::from(trimmed), String::new()));
        }
    }
    out
}

fn save_tsv_pairs(path: &str, pairs: &[(String, String)]) -> bool {
    let _ = fs::create_dir("/etc");
    let _ = fs::create_dir(WEB_DIR);
    let mut out = String::new();
    for (u, t) in pairs {
        let clean_u = u.replace(['\t', '\r', '\n'], " ");
        let clean_t = t.replace(['\t', '\r', '\n'], " ");
        out.push_str(&clean_u);
        out.push('\t');
        out.push_str(&clean_t);
        out.push('\n');
    }
    fs::write(path, out.as_bytes()).is_ok()
}

fn save_download_file(filename: &str, data: &[u8]) -> Result<String, String> {
    let _ = fs::create_dir("/var");
    let _ = fs::create_dir(DOWNLOADS_DIR);
    let clean_name: String = filename
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_') {
                c
            } else {
                '_'
            }
        })
        .collect();
    let leaf = if clean_name.is_empty() {
        String::from("download.bin")
    } else {
        clean_name
    };
    let full = format!("{DOWNLOADS_DIR}/{leaf}");
    fs::write(&full, data).map_err(|e| format!("Ошибка записи {full}: {e}"))?;
    Ok(full)
}

// ============================================================================
// Browser Tabs, Modes, and State
// ============================================================================

#[derive(Clone)]
struct NavHistoryItem {
    url: WebUrl,
    scroll: usize,
    selected_item: Option<usize>,
}

struct BrowserTab {
    url: WebUrl,
    status_code: u16,
    was_compressed: bool,
    byte_size: usize,
    dom: DomDocument,
    source_view_text: String,
    raw_download_bytes: Vec<u8>,
    forms_state: FormState,
    rendered: RenderedDocument,
    scroll: usize,
    selected_item: Option<usize>,
    source_mode: bool,
    back_stack: Vec<NavHistoryItem>,
    forward_stack: Vec<NavHistoryItem>,
}

#[derive(Clone)]
enum InputMode {
    Normal,
    Omnibox {
        buf: String,
    },
    Search {
        buf: String,
    },
    FormInput {
        form_id: usize,
        name: String,
        password: bool,
        buf: String,
    },
    Hints {
        typed: String,
        targets: Vec<(String, usize)>,
    },
}

struct SurfApp {
    cols: usize,
    rows: usize,
    tabs: Vec<BrowserTab>,
    active_tab: usize,
    reader_mode: bool,
    show_images: bool,
    insecure_tls: bool,
    trust_store_loaded: bool,
    trust_store: Option<TrustStore>,
    cookies: CookieJar,
    image_cache: Vec<(String, HalfBlockImage)>,
    bookmarks: Vec<(String, String)>,
    history: Vec<(String, String)>,
    mode: InputMode,
    search_query: String,
    status_msg: String,
    flash_msg: Option<String>,
    mouse_pos: Option<(usize, usize)>,
    ui_hits: Vec<UiHitZone>,
    frame_buf: FrameBuffer,
}

impl SurfApp {
    fn new(
        cols: usize,
        rows: usize,
        reader_mode: bool,
        show_images: bool,
        insecure_tls: bool,
    ) -> Self {
        let bookmarks = load_tsv_pairs(BOOKMARKS_PATH);
        let history = load_tsv_pairs(HISTORY_PATH);
        let placeholder_url = parse_omnibox("about:home");
        let empty_dom = parse_html("");
        let mut fs_init = FormState::default();
        let empty_rendered = layout_document(
            &empty_dom,
            &placeholder_url,
            LayoutOptions {
                width: cols.saturating_sub(4).max(40),
                reader_mode,
                show_images,
            },
            &mut fs_init,
            &[],
        );

        let initial_tab = BrowserTab {
            url: placeholder_url,
            status_code: 200,
            was_compressed: false,
            byte_size: 0,
            dom: empty_dom,
            source_view_text: String::new(),
            raw_download_bytes: Vec::new(),
            forms_state: fs_init,
            rendered: empty_rendered,
            scroll: 0,
            selected_item: None,
            source_mode: false,
            back_stack: Vec::new(),
            forward_stack: Vec::new(),
        };

        Self {
            cols,
            rows,
            tabs: alloc::vec![initial_tab],
            active_tab: 0,
            reader_mode,
            show_images,
            insecure_tls,
            trust_store_loaded: false,
            trust_store: None,
            cookies: CookieJar::new(),
            image_cache: Vec::new(),
            bookmarks,
            history,
            mode: InputMode::Normal,
            search_query: String::new(),
            status_msg: String::from(
                "Готово · Кликайте мышью по ссылкам/кнопкам или нажмите f:Метки · o:URL · ?:Справка",
            ),
            flash_msg: None,
            mouse_pos: None,
            ui_hits: Vec::new(),
            frame_buf: FrameBuffer::new(cols, rows),
        }
    }

    fn set_flash(&mut self, msg: String) {
        self.status_msg = msg.clone();
        self.flash_msg = Some(msg);
    }

    fn viewport_height(&self) -> usize {
        self.rows.saturating_sub(3).max(6)
    }

    fn ensure_trust_store_for(&mut self, scheme: UrlScheme) {
        if scheme == UrlScheme::Https && !self.insecure_tls && !self.trust_store_loaded {
            self.trust_store_loaded = true;
            self.trust_store = load_trust_store();
        }
    }

    fn layout_width(&self) -> usize {
        let full = self.cols.saturating_sub(4).max(36);
        if self.reader_mode {
            full.min(104)
        } else {
            full
        }
    }

    fn doc_left_margin(&self) -> usize {
        if self.reader_mode {
            let content_cols = self.cols.saturating_sub(2).max(20);
            let lw = self.layout_width().min(content_cols.saturating_sub(1));
            1 + content_cols.saturating_sub(lw + 1) / 2
        } else {
            1
        }
    }

    fn relayout_active_tab(&mut self) {
        let width = self.layout_width();
        let reader_mode = self.reader_mode;
        let show_images = self.show_images;
        let Some(tab) = self.tabs.get_mut(self.active_tab) else {
            return;
        };
        if tab.source_mode {
            let src_html = build_source_html(&tab.url, &tab.source_view_text);
            let src_dom = parse_html(&src_html);
            let mut tmp_state = FormState::default();
            tab.rendered = layout_document(
                &src_dom,
                &tab.url,
                LayoutOptions {
                    width,
                    reader_mode: false,
                    show_images: false,
                },
                &mut tmp_state,
                &[],
            );
        } else {
            tab.rendered = layout_document(
                &tab.dom,
                &tab.url,
                LayoutOptions {
                    width,
                    reader_mode,
                    show_images,
                },
                &mut tab.forms_state,
                &self.image_cache,
            );
        }
        if tab.rendered.items.is_empty() {
            tab.selected_item = None;
        } else if let Some(sel) = tab.selected_item {
            if sel >= tab.rendered.items.len() {
                tab.selected_item = Some(0);
            }
        }
        let max_scroll = tab.rendered.lines.len().saturating_sub(1);
        if tab.scroll > max_scroll {
            tab.scroll = max_scroll;
        }
    }

    fn record_history(&mut self, url_str: &str, title: &str) {
        if url_str.starts_with("about:") {
            return;
        }
        if self.history.last().is_some_and(|(u, _)| u == url_str) {
            return;
        }
        if self.history.len() >= 200 {
            let _ = self.history.remove(0);
        }
        self.history
            .push((String::from(url_str), String::from(title)));
        let _ = save_tsv_pairs(HISTORY_PATH, &self.history);
    }

    fn is_bookmarked(&self, url_str: &str) -> bool {
        self.bookmarks.iter().any(|(u, _)| u == url_str)
    }

    fn toggle_bookmark_current(&mut self) {
        let Some(tab) = self.tabs.get(self.active_tab) else {
            return;
        };
        let u = tab.url.as_string();
        let title = tab.rendered.title.clone();
        if let Some(idx) = self.bookmarks.iter().position(|(bu, _)| *bu == u) {
            let _ = self.bookmarks.remove(idx);
            let _ = save_tsv_pairs(BOOKMARKS_PATH, &self.bookmarks);
            self.set_flash(format!("☆ Закладка удалена: {u}"));
        } else {
            self.bookmarks.push((u.clone(), title));
            let saved = save_tsv_pairs(BOOKMARKS_PATH, &self.bookmarks);
            let msg = if saved {
                format!("★ Сохранено в {BOOKMARKS_PATH}")
            } else {
                String::from("★ Закладка добавлена в память сессии")
            };
            self.set_flash(msg);
        }
    }

    fn cache_decoded_image(&mut self, url_key: String, hb: HalfBlockImage) {
        if let Some((_, existing)) = self.image_cache.iter_mut().find(|(k, _)| *k == url_key) {
            *existing = hb;
            return;
        }
        if self.image_cache.len() >= MAX_IMAGE_CACHE {
            let _ = self.image_cache.remove(0);
        }
        self.image_cache.push((url_key, hb));
    }

    fn fetch_inline_images_for_active<W: Write>(&mut self, screen: &mut tui::Screen<W>) {
        if !self.show_images {
            return;
        }
        let Some(tab) = self.tabs.get(self.active_tab) else {
            return;
        };
        let candidates = tab.rendered.image_urls.clone();
        let max_cells_w = self.layout_width().saturating_sub(4).clamp(16, 76);
        let max_cells_h = (self.viewport_height() / 2).clamp(6, 18);

        let mut fetched_any = false;
        let mut count = 0usize;
        for img_url in candidates {
            if count >= MAX_INLINE_IMAGES_PER_PAGE {
                break;
            }
            let key = img_url.as_string();
            let lower_path = img_url.path.to_ascii_lowercase();
            if lower_path.ends_with(".svg") || lower_path.contains(".svg?") {
                continue;
            }
            if self.image_cache.iter().any(|(k, _)| *k == key) {
                count += 1;
                continue;
            }

            self.status_msg = format!("Загрузка изображения {}…", img_url.suggested_filename());
            self.draw(screen);

            let bytes_opt = match img_url.scheme {
                UrlScheme::File => fs::read(&img_url.path)
                    .ok()
                    .or_else(|| read_bootfs_file(&img_url.path)),
                UrlScheme::Http | UrlScheme::Https => {
                    self.ensure_trust_store_for(img_url.scheme);
                    fetch_with_redirects(
                        &img_url,
                        false,
                        None,
                        &mut self.cookies,
                        self.insecure_tls,
                        self.trust_store.as_ref(),
                        3_500,
                        MAX_IMAGE_FETCH_BYTES,
                    )
                    .ok()
                    .filter(|r| r.status_code < 400)
                    .map(|r| r.body)
                }
                UrlScheme::About => None,
            };

            if let Some(raw_img) = bytes_opt {
                if let Ok(decoded) = decode_image(&raw_img) {
                    // Skip 1x1 / 2x2 tracking pixels
                    if decoded.width > 2 && decoded.height > 2 {
                        if let Some(hb) = HalfBlockImage::from_decoded(
                            &decoded,
                            max_cells_w,
                            max_cells_h,
                            BG_PAGE,
                        ) {
                            self.cache_decoded_image(key, hb);
                            fetched_any = true;
                        }
                    }
                }
            }
            count += 1;
        }

        if fetched_any {
            self.relayout_active_tab();
        }
    }

    fn navigate<W: Write>(
        &mut self,
        target: WebUrl,
        is_post: bool,
        post_body: Option<&str>,
        push_history: bool,
        screen: &mut tui::Screen<W>,
    ) {
        // Same-document `#fragment` jump without network round-trip!
        if !is_post {
            if let Some(tab) = self.tabs.get_mut(self.active_tab) {
                if tab.url.without_fragment() == target.without_fragment()
                    && target.fragment.is_some()
                {
                    if push_history {
                        tab.back_stack.push(NavHistoryItem {
                            url: tab.url.clone(),
                            scroll: tab.scroll,
                            selected_item: tab.selected_item,
                        });
                        tab.forward_stack.clear();
                    }
                    tab.url = target.clone();
                    if let Some(frag) = &target.fragment {
                        if let Some((_, line)) =
                            tab.rendered.anchors.iter().find(|(a, _)| a == frag)
                        {
                            tab.scroll = *line;
                        }
                    }
                    self.status_msg =
                        format!("Переход к #{}", target.fragment.as_deref().unwrap_or(""));
                    return;
                }
            }
        }

        if push_history {
            if let Some(tab) = self.tabs.get_mut(self.active_tab) {
                if !tab.dom.nodes.is_empty() && tab.byte_size > 0 {
                    tab.back_stack.push(NavHistoryItem {
                        url: tab.url.clone(),
                        scroll: tab.scroll,
                        selected_item: tab.selected_item,
                    });
                    tab.forward_stack.clear();
                }
            }
        }

        self.status_msg = format!("Загрузка {} …", target.as_string());
        self.draw(screen);

        match target.scheme {
            UrlScheme::About => {
                let html =
                    huesos_web::builtin_about_html(&target.path, &self.bookmarks, &self.history);
                self.install_html_document(target, 200, false, html.as_bytes().to_vec(), &[], html);
                self.status_msg = String::from(
                    "Готово · f:Метки ссылок · o:URL/Поиск · r:Reader · i:Картинки · ?:Справка",
                );
            }
            UrlScheme::File => {
                self.load_local_file(target);
            }
            UrlScheme::Http | UrlScheme::Https => {
                self.ensure_trust_store_for(target.scheme);
                match fetch_with_redirects(
                    &target,
                    is_post,
                    post_body,
                    &mut self.cookies,
                    self.insecure_tls,
                    self.trust_store.as_ref(),
                    8_000,
                    4 * 1024 * 1024,
                ) {
                    Ok(res) => {
                        let ct_low = res.content_type.to_ascii_lowercase();
                        let path_low = res.final_url.path.to_ascii_lowercase();

                        if ct_low.starts_with("image/")
                            || path_low.ends_with(".png")
                            || path_low.ends_with(".jpg")
                            || path_low.ends_with(".jpeg")
                            || path_low.ends_with(".bmp")
                            || path_low.ends_with(".gif")
                        {
                            self.install_standalone_image(res);
                        } else if is_binary_download(&ct_low, &path_low) {
                            let fname = res.final_url.suggested_filename();
                            match save_download_file(&fname, &res.body) {
                                Ok(saved_path) => {
                                    self.set_flash(format!(
                                        "↓ Файл скачан: {saved_path} ({} байт)",
                                        res.body.len()
                                    ));
                                }
                                Err(e) => {
                                    self.set_flash(e);
                                }
                            }
                        } else {
                            let mut cur_res = res;
                            for _ in 0..3 {
                                let probe_txt =
                                    decode_text_body(&cur_res.body, Some(&cur_res.content_type));
                                if cur_res.content_type.to_ascii_lowercase().contains("html")
                                    || probe_txt.trim_start().starts_with('<')
                                {
                                    let probe_dom = parse_html(&probe_txt);
                                    if let Some(ref_str) = &probe_dom.meta_refresh {
                                        if let Some(next_u) =
                                            resolve_url(&cur_res.final_url, ref_str)
                                        {
                                            if next_u.without_fragment()
                                                != cur_res.final_url.without_fragment()
                                                && matches!(
                                                    next_u.scheme,
                                                    UrlScheme::Http | UrlScheme::Https
                                                )
                                            {
                                                self.ensure_trust_store_for(next_u.scheme);
                                                if let Ok(next_res) = fetch_with_redirects(
                                                    &next_u,
                                                    false,
                                                    None,
                                                    &mut self.cookies,
                                                    self.insecure_tls,
                                                    self.trust_store.as_ref(),
                                                    8_000,
                                                    4 * 1024 * 1024,
                                                ) {
                                                    cur_res = next_res;
                                                    continue;
                                                }
                                            }
                                        }
                                    }
                                }
                                break;
                            }

                            let ct_cur = cur_res.content_type.to_ascii_lowercase();
                            let path_cur = cur_res.final_url.path.to_ascii_lowercase();
                            let decoded_txt =
                                decode_text_body(&cur_res.body, Some(&cur_res.content_type));
                            let html = if ct_cur.contains("html")
                                || decoded_txt.trim_start().starts_with('<')
                            {
                                decoded_txt
                            } else if path_cur.ends_with(".md") {
                                markdown_to_html(&decoded_txt)
                            } else {
                                wrap_plain_text_as_html(
                                    &cur_res.final_url.as_string(),
                                    &decoded_txt,
                                )
                            };
                            let final_u = cur_res.final_url.clone();
                            let status = cur_res.status_code;
                            let comp = cur_res.was_compressed;
                            let bytes = cur_res.body;
                            let hdrs = cur_res.raw_headers;
                            self.install_html_document(
                                final_u.clone(),
                                status,
                                comp,
                                bytes,
                                &hdrs,
                                html,
                            );
                            let title = self.tabs[self.active_tab].rendered.title.clone();
                            self.record_history(&final_u.as_string(), &title);
                            self.fetch_inline_images_for_active(screen);
                            self.status_msg = format!(
                                "HTTP {status} · {} · {} ссылок/полей",
                                format_bytes(self.tabs[self.active_tab].byte_size),
                                self.tabs[self.active_tab].rendered.items.len()
                            );
                        }
                    }
                    Err(err_msg) => {
                        let err_html = format!(
                            "<!DOCTYPE html><html><head><title>Ошибка загрузки</title></head><body>\
                             <h1>Не удалось открыть страницу</h1>\
                             <blockquote>{}</blockquote>\
                             <p>Адрес: <code>{}</code></p>\
                             <ul>\
                               <li>Проверьте подключение: <code>wlanctl status</code> и <code>netctl status</code></li>\
                               <li>Для локальных HTTPS-роутеров с самоподписанным сертификатом нажмите <code>K</code></li>\
                               <li><a href=\"about:home\">Вернуться на стартовую страницу</a></li>\
                             </ul></body></html>",
                            escape_html(&err_msg),
                            escape_html(&target.as_string())
                        );
                        self.install_html_document(
                            target,
                            0,
                            false,
                            err_html.as_bytes().to_vec(),
                            &[],
                            err_html,
                        );
                        self.set_flash(err_msg);
                    }
                }
            }
        }
    }

    fn load_local_file(&mut self, target: WebUrl) {
        let mut cur_target = target;
        for _ in 0..4 {
            let path = cur_target.path.clone();
            let dir_items: Option<Vec<(String, EntryKind, Option<u64>)>> = match fs::list(&path) {
                Ok(entries) => Some(
                    entries
                        .into_iter()
                        .map(|e| (e.name, e.kind, e.size))
                        .collect(),
                ),
                Err(_) => list_bootfs_dir(&path),
            };
            if let Some(entries) = dir_items {
                let mut html = format!(
                    "<!DOCTYPE html><html><head><title>Каталог {p}</title></head><body>\
                     <h1>Локальный каталог {p}</h1><ul>",
                    p = escape_html(&path)
                );
                if path != "/" {
                    let parent = parent_dir(&path);
                    html.push_str(&format!(
                        "<li>▸ <a href=\"file://{parent}\">[..] (вверх)</a></li>"
                    ));
                }
                for (name, kind, size) in entries {
                    let child = if path == "/" {
                        format!("/{name}")
                    } else {
                        format!("{}/{name}", path.trim_end_matches('/'))
                    };
                    let icon = if kind == EntryKind::Dir {
                        "[ПАПКА]"
                    } else {
                        "•"
                    };
                    let sz = size
                        .map(|s| format!(" <small>({})</small>", format_bytes(s as usize)))
                        .unwrap_or_default();
                    html.push_str(&format!(
                        "<li>{icon} <a href=\"file://{}\">{}</a>{sz}</li>",
                        escape_html(&child),
                        escape_html(&name)
                    ));
                }
                html.push_str("</ul></body></html>");
                self.install_html_document(
                    cur_target,
                    200,
                    false,
                    html.as_bytes().to_vec(),
                    &[],
                    html,
                );
                self.status_msg = format!("Открыт каталог {path}");
                return;
            }

            let file_res = fs::read(&path).or_else(|e| read_bootfs_file(&path).ok_or(e));
            match file_res {
                Ok(bytes) => {
                    let low = path.to_ascii_lowercase();
                    if low.ends_with(".png")
                        || low.ends_with(".jpg")
                        || low.ends_with(".jpeg")
                        || low.ends_with(".bmp")
                        || low.ends_with(".gif")
                    {
                        self.install_standalone_image(FetchedResource {
                            final_url: cur_target,
                            status_code: 200,
                            content_type: String::from("image/octet-stream"),
                            was_compressed: false,
                            raw_headers: Vec::new(),
                            body: bytes,
                        });
                        return;
                    }
                    let txt = decode_text_body(&bytes, None);
                    let html = if low.ends_with(".html") || low.ends_with(".htm") {
                        let probe_dom = parse_html(&txt);
                        if let Some(ref_str) = &probe_dom.meta_refresh {
                            if let Some(next_u) = resolve_url(&cur_target, ref_str) {
                                if next_u.scheme == UrlScheme::File
                                    && next_u.without_fragment() != cur_target.without_fragment()
                                {
                                    cur_target = next_u;
                                    continue;
                                }
                            }
                        }
                        txt
                    } else if low.ends_with(".md") {
                        markdown_to_html(&txt)
                    } else {
                        wrap_plain_text_as_html(&path, &txt)
                    };
                    self.install_html_document(cur_target, 200, false, bytes, &[], html);
                    self.status_msg = format!("Открыт локальный файл {path}");
                    return;
                }
                Err(err) => {
                    let err_html = format!(
                        "<html><body><h1>Файл не найден</h1><p><code>{}</code>: {}</p>\
                         <p><a href=\"about:home\">На стартовую</a></p></body></html>",
                        escape_html(&path),
                        err
                    );
                    self.install_html_document(
                        cur_target,
                        404,
                        false,
                        err_html.as_bytes().to_vec(),
                        &[],
                        err_html,
                    );
                    self.set_flash(format!("Ошибка чтения {path}: {err}"));
                    return;
                }
            }
        }
    }

    fn install_standalone_image(&mut self, res: FetchedResource) {
        let max_w = self.layout_width().saturating_sub(4).max(20);
        let max_h = self.viewport_height().saturating_sub(4).max(10);
        let key = res.final_url.as_string();
        let mut info = String::new();
        if let Ok(decoded) = decode_image(&res.body) {
            info = format!("{}×{} px", decoded.width, decoded.height);
            if let Some(hb) = HalfBlockImage::from_decoded(&decoded, max_w, max_h, BG_PAGE) {
                self.cache_decoded_image(key.clone(), hb);
            }
        }
        let prev_imgs = self.show_images;
        self.show_images = true;
        let html = format!(
            "<!DOCTYPE html><html><head><title>Изображение {name}</title></head><body>\
             <h1>{name} <small>({info}, {sz})</small></h1>\
             <p><img src=\"{u}\" alt=\"{name}\" /></p>\
             <p>Нажмите <code>d</code> для сохранения оригинала в <code>/var/downloads/{name}</code>.</p>\
             </body></html>",
            name = escape_html(&res.final_url.suggested_filename()),
            sz = format_bytes(res.body.len()),
            u = escape_html(&key)
        );
        self.install_html_document(
            res.final_url,
            res.status_code,
            res.was_compressed,
            res.body,
            &res.raw_headers,
            html,
        );
        self.show_images = prev_imgs;
        self.status_msg = format!("Изображение отрендерено ({info}) · d:Скачать");
    }

    fn install_html_document(
        &mut self,
        final_url: WebUrl,
        status_code: u16,
        was_compressed: bool,
        raw_bytes: Vec<u8>,
        headers: &[(String, String)],
        html: String,
    ) {
        let dom = parse_html(&html);
        let mut src_inspector = String::new();
        if !headers.is_empty() {
            src_inspector.push_str(&format!("HTTP/1.1 {status_code}\n"));
            for (k, v) in headers {
                src_inspector.push_str(k);
                src_inspector.push_str(": ");
                src_inspector.push_str(v);
                src_inspector.push('\n');
            }
            src_inspector.push_str("\n────────────────────────────────────────\n\n");
        }
        src_inspector.push_str(&html);

        let mut fstate = FormState::default();
        let rendered = layout_document(
            &dom,
            &final_url,
            LayoutOptions {
                width: self.layout_width(),
                reader_mode: self.reader_mode,
                show_images: self.show_images,
            },
            &mut fstate,
            &self.image_cache,
        );

        let mut initial_scroll = 0usize;
        if let Some(frag) = &final_url.fragment {
            if let Some((_, line)) = rendered.anchors.iter().find(|(a, _)| a == frag) {
                initial_scroll = *line;
            }
        }
        let first_sel = if rendered.items.is_empty() {
            None
        } else {
            Some(0)
        };

        if let Some(tab) = self.tabs.get_mut(self.active_tab) {
            tab.url = final_url;
            tab.status_code = status_code;
            tab.was_compressed = was_compressed;
            tab.byte_size = raw_bytes.len();
            tab.dom = dom;
            tab.source_view_text = src_inspector;
            tab.raw_download_bytes = raw_bytes;
            tab.forms_state = fstate;
            tab.rendered = rendered;
            tab.scroll = initial_scroll;
            tab.selected_item = first_sel;
            tab.source_mode = false;
        }
    }

    // ========================================================================
    // Interactive Actions (Activate Item, Hints, Search, Back/Forward)
    // ========================================================================

    fn activate_item<W: Write>(
        &mut self,
        item_id: usize,
        new_tab: bool,
        screen: &mut tui::Screen<W>,
    ) {
        let Some(tab) = self.tabs.get_mut(self.active_tab) else {
            return;
        };
        let Some(item) = tab.rendered.items.get(item_id).cloned() else {
            return;
        };
        tab.selected_item = Some(item_id);

        match item.kind {
            InteractiveKind::Link { target } | InteractiveKind::Image { src: target, .. } => {
                if new_tab && self.tabs.len() < 9 {
                    self.open_new_tab_with(target, screen);
                } else {
                    self.navigate(target, false, None, true, screen);
                }
            }
            InteractiveKind::TextInput {
                form_id,
                name,
                password,
                ..
            } => {
                let cur = tab.forms_state.get_text(form_id, &name, "");
                self.mode = InputMode::FormInput {
                    form_id,
                    name,
                    password,
                    buf: cur,
                };
            }
            InteractiveKind::Checkbox {
                form_id,
                name,
                value,
            } => {
                let cur = tab.forms_state.is_checked(form_id, &name, &value, false);
                tab.forms_state.toggle_checkbox(form_id, &name, &value, cur);
                self.relayout_active_tab();
            }
            InteractiveKind::Radio {
                form_id,
                name,
                value,
            } => {
                tab.forms_state.select_radio(form_id, &name, &value);
                self.relayout_active_tab();
            }
            InteractiveKind::Select {
                form_id,
                name,
                options,
            } => {
                let cur = tab.forms_state.get_select_idx(form_id, &name, 0);
                tab.forms_state
                    .cycle_select(form_id, &name, options.len(), cur);
                self.relayout_active_tab();
            }
            InteractiveKind::Submit { form_id, .. } => {
                if let Some(sub) =
                    tab.rendered
                        .build_form_submission(form_id, &tab.forms_state, Some(item_id))
                {
                    self.navigate(
                        sub.url,
                        sub.method_post,
                        sub.post_body.as_deref(),
                        true,
                        screen,
                    );
                }
            }
        }
    }

    fn enter_hint_mode(&mut self) {
        let vh = self.viewport_height();
        let Some(tab) = self.tabs.get(self.active_tab) else {
            return;
        };
        let end_line = tab.scroll + vh;
        let visible_ids: Vec<usize> = tab
            .rendered
            .items
            .iter()
            .filter(|it| it.line >= tab.scroll && it.line < end_line)
            .map(|it| it.id)
            .collect();
        if visible_ids.is_empty() {
            self.status_msg = String::from("На текущем экране нет интерактивных ссылок или полей");
            return;
        }
        let labels = generate_hint_labels(visible_ids.len());
        let targets: Vec<(String, usize)> = labels.into_iter().zip(visible_ids).collect();
        self.mode = InputMode::Hints {
            typed: String::new(),
            targets,
        };
    }

    fn cycle_focus(&mut self, forward: bool) {
        let vh = self.viewport_height();
        let Some(tab) = self.tabs.get_mut(self.active_tab) else {
            return;
        };
        let total = tab.rendered.items.len();
        if total == 0 {
            return;
        }
        let next_idx = match tab.selected_item {
            None => {
                if forward {
                    tab.rendered
                        .items
                        .iter()
                        .position(|it| it.line >= tab.scroll)
                        .unwrap_or(0)
                } else {
                    total - 1
                }
            }
            Some(cur) => {
                if forward {
                    (cur + 1) % total
                } else if cur == 0 {
                    total - 1
                } else {
                    cur - 1
                }
            }
        };
        tab.selected_item = Some(next_idx);
        let line = tab.rendered.items[next_idx].line;
        if line < tab.scroll {
            tab.scroll = line.saturating_sub(1);
        } else if line >= tab.scroll + vh {
            tab.scroll = line.saturating_sub(vh / 2);
        }
    }

    fn jump_search(&mut self, forward: bool) {
        if self.search_query.is_empty() {
            return;
        }
        let needle = to_lowercase_unicode(&self.search_query);
        let vh = self.viewport_height();
        let Some(tab) = self.tabs.get_mut(self.active_tab) else {
            return;
        };
        let total = tab.rendered.lines.len();
        if total == 0 {
            return;
        }
        for step in 1..=total {
            let idx = if forward {
                (tab.scroll + step) % total
            } else {
                (tab.scroll + total - (step % total)) % total
            };
            let plain_low = to_lowercase_unicode(&tab.rendered.lines[idx].plain_text());
            if plain_low.contains(&needle) {
                tab.scroll = idx.saturating_sub(vh / 4);
                if let Some(iid) = tab.rendered.lines[idx].first_item() {
                    tab.selected_item = Some(iid);
                }
                self.status_msg =
                    format!("Совпадение '{}' на строке {}", self.search_query, idx + 1);
                return;
            }
        }
        self.status_msg = format!("Не найдено: '{}'", self.search_query);
    }

    fn go_back<W: Write>(&mut self, screen: &mut tui::Screen<W>) {
        let prev_opt = self.tabs.get_mut(self.active_tab).and_then(|tab| {
            let entry = tab.back_stack.pop()?;
            tab.forward_stack.push(NavHistoryItem {
                url: tab.url.clone(),
                scroll: tab.scroll,
                selected_item: tab.selected_item,
            });
            Some(entry)
        });
        if let Some(prev) = prev_opt {
            self.navigate(prev.url, false, None, false, screen);
            if let Some(tab) = self.tabs.get_mut(self.active_tab) {
                tab.scroll = prev.scroll.min(tab.rendered.lines.len().saturating_sub(1));
                tab.selected_item = prev.selected_item;
            }
        } else {
            self.status_msg = String::from("Начало истории вкладки");
        }
    }

    fn go_forward<W: Write>(&mut self, screen: &mut tui::Screen<W>) {
        let next_opt = self.tabs.get_mut(self.active_tab).and_then(|tab| {
            let entry = tab.forward_stack.pop()?;
            tab.back_stack.push(NavHistoryItem {
                url: tab.url.clone(),
                scroll: tab.scroll,
                selected_item: tab.selected_item,
            });
            Some(entry)
        });
        if let Some(next) = next_opt {
            self.navigate(next.url, false, None, false, screen);
            if let Some(tab) = self.tabs.get_mut(self.active_tab) {
                tab.scroll = next.scroll.min(tab.rendered.lines.len().saturating_sub(1));
                tab.selected_item = next.selected_item;
            }
        } else {
            self.status_msg = String::from("Конец истории вкладки");
        }
    }

    fn open_new_tab_with<W: Write>(&mut self, target: WebUrl, screen: &mut tui::Screen<W>) {
        if self.tabs.len() >= 9 {
            self.status_msg = String::from("Достигнут максимум из 9 открытых вкладок");
            return;
        }
        let empty_dom = parse_html("");
        let mut fstate = FormState::default();
        let empty_rendered = layout_document(
            &empty_dom,
            &target,
            LayoutOptions {
                width: self.layout_width(),
                reader_mode: self.reader_mode,
                show_images: self.show_images,
            },
            &mut fstate,
            &[],
        );
        self.tabs.push(BrowserTab {
            url: target.clone(),
            status_code: 200,
            was_compressed: false,
            byte_size: 0,
            dom: empty_dom,
            source_view_text: String::new(),
            raw_download_bytes: Vec::new(),
            forms_state: fstate,
            rendered: empty_rendered,
            scroll: 0,
            selected_item: None,
            source_mode: false,
            back_stack: Vec::new(),
            forward_stack: Vec::new(),
        });
        self.active_tab = self.tabs.len() - 1;
        self.navigate(target, false, None, false, screen);
    }

    fn save_current_page(&mut self) {
        let Some(tab) = self.tabs.get(self.active_tab) else {
            return;
        };
        let fname = tab.url.suggested_filename();
        let bytes = tab.raw_download_bytes.clone();
        match save_download_file(&fname, &bytes) {
            Ok(p) => {
                self.set_flash(format!(
                    "↓ Текущая страница сохранена в {p} ({})",
                    format_bytes(bytes.len())
                ));
            }
            Err(e) => self.set_flash(e),
        }
    }

    fn download_focused_or_current<W: Write>(&mut self, screen: &mut tui::Screen<W>) {
        let focused_url = self.tabs.get(self.active_tab).and_then(|tab| {
            let sel = tab.selected_item?;
            match &tab.rendered.items.get(sel)?.kind {
                InteractiveKind::Link { target } | InteractiveKind::Image { src: target, .. } => {
                    if matches!(target.scheme, UrlScheme::Http | UrlScheme::Https) {
                        Some(target.clone())
                    } else {
                        None
                    }
                }
                _ => None,
            }
        });

        if let Some(dl_url) = focused_url {
            self.status_msg = format!("Скачивание {} …", dl_url.as_string());
            self.draw(screen);
            self.ensure_trust_store_for(dl_url.scheme);
            match fetch_with_redirects(
                &dl_url,
                false,
                None,
                &mut self.cookies,
                self.insecure_tls,
                self.trust_store.as_ref(),
                10_000,
                8 * 1024 * 1024,
            ) {
                Ok(res) => match save_download_file(&res.final_url.suggested_filename(), &res.body)
                {
                    Ok(p) => {
                        self.set_flash(format!(
                            "↓ Сохранено в {p} ({})",
                            format_bytes(res.body.len())
                        ));
                    }
                    Err(e) => self.set_flash(e),
                },
                Err(e) => self.set_flash(e),
            }
        } else {
            self.save_current_page();
        }
    }

    // ========================================================================
    // Full-Screen TrueColor Renderer + Mouse Hit-Zone Builder
    // ========================================================================

    fn draw<W: Write>(&mut self, screen: &mut tui::Screen<W>) {
        let mut hits: Vec<UiHitZone> = Vec::with_capacity(32);
        let tab_bar = self.render_tab_bar(&mut hits);
        let omnibox_bar = self.render_omnibox_bar(&mut hits);
        let status_bar = self.render_status_bar(&mut hits);
        self.ui_hits = hits;

        let mut fb = core::mem::replace(&mut self.frame_buf, FrameBuffer::empty());
        fb.reset(self.cols, self.rows);
        fb.put_bar_row(1, BG_TABBAR, &tab_bar);
        fb.put_bar_row(
            2,
            if matches!(self.mode, InputMode::Normal | InputMode::Hints { .. }) {
                BG_OMNIBOX
            } else {
                BG_OMNIBOX_EDIT
            },
            &omnibox_bar,
        );

        let vh = self.viewport_height();
        if let Some(tab) = self.tabs.get(self.active_tab) {
            let total_lines = tab.rendered.lines.len();
            for row_off in 0..vh {
                let doc_line_idx = tab.scroll + row_off;
                let screen_row = 3 + row_off;
                let scroll_glyph = scrollbar_cell(row_off, vh, tab.scroll, total_lines);

                if let Some(rline) = tab.rendered.lines.get(doc_line_idx) {
                    let formatted = self.format_document_line(tab, rline, scroll_glyph);
                    fb.put_bar_row(screen_row, BG_PAGE, &formatted);
                } else {
                    let pad: String =
                        core::iter::repeat_n(' ', self.cols.saturating_sub(1)).collect();
                    let empty_row = format!(
                        "{}{pad}{}{scroll_glyph}",
                        fg_rgb(FG_MUTED.0, FG_MUTED.1, FG_MUTED.2),
                        fg_rgb(76, 108, 152)
                    );
                    fb.put_bar_row(screen_row, BG_PAGE, &empty_row);
                }
            }
        }

        fb.put_bar_row(self.rows, BG_STATUS, &status_bar);
        let _ = fb.flush_to(screen.out());
        self.frame_buf = fb;
    }

    fn render_tab_bar(&self, hits: &mut Vec<UiHitZone>) -> String {
        let mut b = BarLineBuilder::new(1, self.mouse_pos);
        // Fixed left-anchored window controls:
        // " ● Surf " (cols 1..=8), "[+ Вкл]" (9..=15), "[? Спр]" (17..=23), "[× Вых]" (25..=31)
        b.push_raw_styled(" ● Surf ", FG_TITLE, None, true);
        b.push_btn(
            hits,
            "[+ Вкл]",
            FG_CYAN,
            Some(BG_BTN),
            true,
            UiAction::NewTab,
        );
        b.push_space(1);
        b.push_btn(
            hits,
            "[? Спр]",
            FG_TEXT,
            Some(BG_BTN),
            false,
            UiAction::Help,
        );
        b.push_space(1);
        b.push_btn(
            hits,
            "[× Вых]",
            FG_CORAL,
            Some(BG_BTN),
            true,
            UiAction::Quit,
        );
        b.push_space(1);

        let multi = self.tabs.len() > 1;
        for (i, tab) in self.tabs.iter().enumerate() {
            if b.vis_col + 12 > self.cols {
                break;
            }
            let short_title = truncate_str(&tab.rendered.title, 15);
            if i == self.active_tab {
                let lbl = format!(" {}: {short_title} ", i + 1);
                b.push_btn(
                    hits,
                    &lbl,
                    (240, 248, 255),
                    Some(BG_BTN_ACTIVE),
                    true,
                    UiAction::SelectTab(i),
                );
                if multi {
                    b.push_btn(
                        hits,
                        "× ",
                        FG_CORAL,
                        Some(BG_BTN_ACTIVE),
                        true,
                        UiAction::CloseTab(i),
                    );
                }
            } else {
                let lbl = if multi {
                    format!("[{}: {short_title} ", i + 1)
                } else {
                    format!("[{}: {short_title}]", i + 1)
                };
                b.push_btn(
                    hits,
                    &lbl,
                    FG_MUTED,
                    Some(BG_BTN),
                    false,
                    UiAction::SelectTab(i),
                );
                if multi {
                    b.push_btn(
                        hits,
                        "×]",
                        FG_MUTED,
                        Some(BG_BTN),
                        false,
                        UiAction::CloseTab(i),
                    );
                }
            }
            b.push_space(1);
        }

        if self.insecure_tls && b.vis_col + 14 <= self.cols {
            b.push_raw_styled("[TLS:INSECURE]", FG_CORAL, None, true);
        }
        b.out
    }

    fn render_omnibox_bar(&self, hits: &mut Vec<UiHitZone>) -> String {
        let mut b = BarLineBuilder::new(2, self.mouse_pos);
        match &self.mode {
            InputMode::Omnibox { buf } => {
                b.push_space(1);
                b.push_btn(
                    hits,
                    "[× Отм]",
                    FG_CORAL,
                    Some(BG_BTN),
                    true,
                    UiAction::CancelInput,
                );
                b.push_space(1);
                b.push_btn(
                    hits,
                    "[Перейти →]",
                    FG_TITLE,
                    Some(BG_BTN_ACTIVE),
                    true,
                    UiAction::SubmitInput,
                );
                b.push_raw_styled(" URL/Поиск ▸ ", FG_CYAN, None, true);
                b.push_raw_styled(&format!("{buf}█"), (255, 255, 255), None, false);
                b.out
            }
            InputMode::Search { buf } => {
                b.push_space(1);
                b.push_btn(
                    hits,
                    "[× Отм]",
                    FG_CORAL,
                    Some(BG_BTN),
                    true,
                    UiAction::CancelInput,
                );
                b.push_space(1);
                b.push_btn(
                    hits,
                    "[Найти →]",
                    FG_AMBER,
                    Some(BG_BTN_ACTIVE),
                    true,
                    UiAction::SubmitInput,
                );
                b.push_raw_styled(" Поиск / ▸ ", FG_AMBER, None, true);
                b.push_raw_styled(&format!("{buf}█"), (255, 255, 255), None, false);
                b.out
            }
            InputMode::FormInput {
                name,
                password,
                buf,
                ..
            } => {
                let shown: String = if *password {
                    core::iter::repeat_n('•', buf.chars().count()).collect()
                } else {
                    buf.clone()
                };
                b.push_space(1);
                b.push_btn(
                    hits,
                    "[× Отм]",
                    FG_CORAL,
                    Some(BG_BTN),
                    true,
                    UiAction::CancelInput,
                );
                b.push_space(1);
                b.push_btn(
                    hits,
                    "[Отпр →]",
                    FG_TITLE,
                    Some(BG_BTN_ACTIVE),
                    true,
                    UiAction::SubmitInput,
                );
                b.push_raw_styled(&format!(" Поле [{name}] ▸ "), FG_TITLE, None, true);
                b.push_raw_styled(&format!("{shown}█"), (255, 255, 255), None, false);
                b.out
            }
            InputMode::Hints { typed, targets } => {
                b.push_space(1);
                b.push_btn(
                    hits,
                    "[× Отм]",
                    FG_CORAL,
                    Some(BG_BTN),
                    true,
                    UiAction::CancelInput,
                );
                b.push_raw_styled(
                    &format!(" МЕТКИ [f] ({} на экране): ", targets.len()),
                    FG_AMBER,
                    None,
                    true,
                );
                b.push_raw_styled(&format!("{typed}█"), (255, 255, 255), None, true);
                b.out
            }
            InputMode::Normal => {
                let Some(tab) = self.tabs.get(self.active_tab) else {
                    return String::new();
                };
                let back_fg = if tab.back_stack.is_empty() {
                    FG_MUTED
                } else {
                    FG_TEXT
                };
                let fwd_fg = if tab.forward_stack.is_empty() {
                    FG_MUTED
                } else {
                    FG_TEXT
                };
                let is_starred = self.is_bookmarked(&tab.url.as_string());

                // Fixed left-anchored toolbar buttons:
                // [←](2..=4) [→](6..=8) [Обн](10..=14) [Дом](16..=20)
                // [★/☆](22..=24) [Чит](26..=30) [Карт](32..=37) [Скач](39..=44)
                b.push_space(1);
                b.push_btn(
                    hits,
                    "[←]",
                    back_fg,
                    Some(BG_BTN),
                    !tab.back_stack.is_empty(),
                    UiAction::Back,
                );
                b.push_space(1);
                b.push_btn(
                    hits,
                    "[→]",
                    fwd_fg,
                    Some(BG_BTN),
                    !tab.forward_stack.is_empty(),
                    UiAction::Forward,
                );
                b.push_space(1);
                b.push_btn(
                    hits,
                    "[Обн]",
                    FG_TEXT,
                    Some(BG_BTN),
                    false,
                    UiAction::Reload,
                );
                b.push_space(1);
                b.push_btn(hits, "[Дом]", FG_TITLE, Some(BG_BTN), false, UiAction::Home);
                b.push_space(1);
                b.push_btn(
                    hits,
                    if is_starred { "[★]" } else { "[☆]" },
                    if is_starred { FG_AMBER } else { FG_TEXT },
                    Some(if is_starred { BG_BTN_ACTIVE } else { BG_BTN }),
                    is_starred,
                    UiAction::ToggleBookmark,
                );
                b.push_space(1);
                b.push_btn(
                    hits,
                    "[Чит]",
                    if self.reader_mode { FG_AMBER } else { FG_TEXT },
                    Some(if self.reader_mode {
                        BG_BTN_ACTIVE
                    } else {
                        BG_BTN
                    }),
                    self.reader_mode,
                    UiAction::ToggleReader,
                );
                b.push_space(1);
                b.push_btn(
                    hits,
                    "[Карт]",
                    if self.show_images { FG_CYAN } else { FG_MUTED },
                    Some(if self.show_images {
                        BG_BTN_ACTIVE
                    } else {
                        BG_BTN
                    }),
                    self.show_images,
                    UiAction::ToggleImages,
                );
                b.push_space(1);
                b.push_btn(
                    hits,
                    "[Скач]",
                    FG_CYAN,
                    Some(BG_BTN),
                    false,
                    UiAction::DownloadPage,
                );
                b.push_raw_styled(" │ ", FG_MUTED, None, false);

                let (scheme_txt, scheme_fg) = match tab.url.scheme {
                    UrlScheme::Https => ("TLS1.3 ", FG_TITLE),
                    UrlScheme::Http => ("HTTP ", FG_AMBER),
                    UrlScheme::File => ("FILE ", FG_CYAN),
                    UrlScheme::About => ("SURF ", FG_CYAN),
                };
                let url_zone_start = b.vis_col;
                b.push_raw_styled(scheme_txt, scheme_fg, None, true);

                let gz = if tab.was_compressed { "·GZ" } else { "" };
                let code_part = if tab.status_code > 0 && tab.status_code != 200 {
                    format!("{}·", tab.status_code)
                } else {
                    String::new()
                };
                let meta_suffix = format!(" ({code_part}{}{gz})", format_bytes(tab.byte_size));
                let remain = self.cols.saturating_sub(b.vis_col);
                let url_budget = remain
                    .saturating_sub(meta_suffix.chars().count() + 1)
                    .max(8);
                let shown_url = truncate_str(&tab.url.as_string(), url_budget);
                let hovered_url = b
                    .hover_col
                    .is_some_and(|hc| hc >= url_zone_start && hc <= self.cols);
                b.push_raw_styled(
                    &shown_url,
                    if hovered_url {
                        (255, 255, 255)
                    } else {
                        FG_TEXT
                    },
                    if hovered_url { Some(BG_HOVER) } else { None },
                    hovered_url,
                );
                if b.vis_col + meta_suffix.chars().count() <= self.cols {
                    b.push_raw_styled(&meta_suffix, FG_MUTED, None, false);
                }
                hits.push(UiHitZone {
                    row: 2,
                    col_start: url_zone_start,
                    col_end: self.cols.max(url_zone_start),
                    action: UiAction::FocusOmnibox,
                });
                b.out
            }
        }
    }

    fn format_document_line(
        &self,
        tab: &BrowserTab,
        rline: &RenderedLine,
        scroll_glyph: char,
    ) -> String {
        let content_cols = self.cols.saturating_sub(2).max(20);
        let left_margin = self.doc_left_margin();
        let mut out: String = core::iter::repeat_n(' ', left_margin).collect();
        let mut used = left_margin;

        match rline {
            RenderedLine::ImageRow {
                indent,
                cells,
                item_id,
            } => {
                let ind = (*indent).min(content_cols.saturating_sub(4));
                for _ in 0..ind {
                    out.push(' ');
                    used += 1;
                }
                if let InputMode::Hints { typed, targets } = &self.mode {
                    if let Some(iid) = item_id {
                        // Show hint tag only on the first row of the image
                        if tab.rendered.items.get(*iid).is_some_and(|it| {
                            tab.rendered
                                .lines
                                .get(it.line)
                                .is_some_and(|l| core::ptr::eq(l, rline))
                        }) {
                            if let Some((lbl, _)) = targets.iter().find(|(_, tid)| tid == iid) {
                                if lbl.starts_with(typed.as_str()) {
                                    let badge = format!("[{lbl}]");
                                    used += badge.chars().count();
                                    out.push_str(&format!(
                                        "{}{}{}{badge}{}",
                                        bg_rgb(BG_HINT.0, BG_HINT.1, BG_HINT.2),
                                        fg_rgb(FG_DARK.0, FG_DARK.1, FG_DARK.2),
                                        ansi::BOLD,
                                        ansi::RESET
                                    ));
                                }
                            }
                        }
                    }
                }
                emit_halfblock_row(&mut out, cells, content_cols.saturating_sub(used));
                used += cells.len().min(content_cols.saturating_sub(used));
            }
            RenderedLine::Text(spans) => {
                let mut hinted_items_on_line: Vec<usize> = Vec::new();
                let has_search = !self.search_query.is_empty();
                let search_low = if has_search {
                    to_lowercase_unicode(&self.search_query)
                } else {
                    String::new()
                };

                for sp in spans {
                    if used >= content_cols {
                        break;
                    }
                    // Prepend Vimium `[a]` hint tag on first span of visible item
                    if let InputMode::Hints { typed, targets } = &self.mode {
                        if let Some(iid) = sp.item_id {
                            if !hinted_items_on_line.contains(&iid) {
                                hinted_items_on_line.push(iid);
                                if let Some((lbl, _)) = targets.iter().find(|(_, tid)| *tid == iid)
                                {
                                    if lbl.starts_with(typed.as_str()) {
                                        let badge = format!("[{lbl}]");
                                        let blen = badge.chars().count();
                                        if used + blen <= content_cols {
                                            out.push_str(&format!(
                                                "{}{}{}{badge}{}",
                                                bg_rgb(BG_HINT.0, BG_HINT.1, BG_HINT.2),
                                                fg_rgb(FG_DARK.0, FG_DARK.1, FG_DARK.2),
                                                ansi::BOLD,
                                                ansi::RESET
                                            ));
                                            used += blen;
                                        }
                                    }
                                }
                            }
                        }
                    }

                    let avail = content_cols.saturating_sub(used);
                    if avail == 0 {
                        break;
                    }
                    let clipped: String = sp.text.chars().take(avail).collect();
                    let clen = clipped.chars().count();
                    let is_focused = sp.item_id.is_some() && sp.item_id == tab.selected_item;
                    let is_match =
                        has_search && to_lowercase_unicode(&clipped).contains(&search_low);

                    if is_focused {
                        out.push_str(&bg_rgb(BG_FOCUS.0, BG_FOCUS.1, BG_FOCUS.2));
                        out.push_str(&fg_rgb(255, 255, 255));
                        out.push_str(ansi::BOLD);
                    } else {
                        if is_match {
                            out.push_str(&bg_rgb(BG_MATCH.0, BG_MATCH.1, BG_MATCH.2));
                        } else if let Some((br, bg, bb)) = sp.bg {
                            out.push_str(&bg_rgb(br, bg, bb));
                        }
                        out.push_str(&fg_rgb(sp.fg.0, sp.fg.1, sp.fg.2));
                        if sp.bold {
                            out.push_str(ansi::BOLD);
                        } else if sp.dim {
                            out.push_str(ansi::DIM);
                        }
                    }
                    out.push_str(&clipped);
                    out.push_str(ansi::RESET);
                    used += clen;
                }
            }
        }

        while used <= content_cols {
            out.push(' ');
            used += 1;
        }
        out.push_str(&fg_rgb(56, 78, 112));
        out.push(scroll_glyph);
        out.push_str(ansi::RESET);
        out
    }

    fn render_status_bar(&self, hits: &mut Vec<UiHitZone>) -> String {
        let Some(tab) = self.tabs.get(self.active_tab) else {
            return String::new();
        };
        let total = tab.rendered.lines.len().max(1);
        let vh = self.viewport_height();
        let pct = if tab.scroll + vh >= total {
            100
        } else {
            ((tab.scroll + vh) * 100) / total
        };

        let (left_info, left_fg) = if let Some(flash) = &self.flash_msg {
            (flash.clone(), FG_AMBER)
        } else if let Some(sel) = tab.selected_item {
            if let Some(it) = tab.rendered.items.get(sel) {
                let s = match &it.kind {
                    InteractiveKind::Link { target } => format!("→ {}", target.as_string()),
                    InteractiveKind::Image { src, .. } => format!("[IMG] {}", src.as_string()),
                    InteractiveKind::TextInput { name, .. } => {
                        format!("▸ Поле [{name}] — клик или Enter для ввода")
                    }
                    InteractiveKind::Submit { value, .. } => {
                        format!("→ Отправить форму [{value}]")
                    }
                    InteractiveKind::Select { name, .. } => {
                        format!("▾ Выбор [{name}] — клик или Enter")
                    }
                    InteractiveKind::Checkbox { name, .. }
                    | InteractiveKind::Radio { name, .. } => {
                        format!("✓ Переключатель [{name}] — клик или Enter")
                    }
                };
                (s, FG_CYAN)
            } else {
                (self.status_msg.clone(), FG_CYAN)
            }
        } else {
            (self.status_msg.clone(), FG_CYAN)
        };

        // Right-side clickable status widgets:
        // " [↑] [↓] [Закл] [Ист] [Код] 100% " (33 chars)
        let right_reserved = 34usize;
        let left_budget = self.cols.saturating_sub(right_reserved + 2).max(10);
        let fitted_left = truncate_str(&left_info, left_budget);
        let pad_len = left_budget.saturating_sub(fitted_left.chars().count());

        let mut b = BarLineBuilder::new(self.rows, self.mouse_pos);
        b.push_space(1);
        b.push_raw_styled(&fitted_left, left_fg, None, self.flash_msg.is_some());
        b.push_space(pad_len + 1);

        if b.vis_col + 31 <= self.cols {
            b.push_btn(
                hits,
                "[↑]",
                FG_TEXT,
                Some(BG_BTN),
                false,
                UiAction::PageScrollUp,
            );
            b.push_space(1);
            b.push_btn(
                hits,
                "[↓]",
                FG_TEXT,
                Some(BG_BTN),
                false,
                UiAction::PageScrollDown,
            );
            b.push_space(1);
            b.push_btn(
                hits,
                "[Закл]",
                FG_AMBER,
                Some(BG_BTN),
                false,
                UiAction::OpenBookmarks,
            );
            b.push_space(1);
            b.push_btn(
                hits,
                "[Ист]",
                FG_TEXT,
                Some(BG_BTN),
                false,
                UiAction::OpenHistory,
            );
            b.push_space(1);
            b.push_btn(
                hits,
                "[Код]",
                if tab.source_mode { FG_TITLE } else { FG_MUTED },
                Some(if tab.source_mode {
                    BG_BTN_ACTIVE
                } else {
                    BG_BTN
                }),
                tab.source_mode,
                UiAction::ToggleSource,
            );
            b.push_raw_styled(&format!(" {pct:>3}%"), FG_MUTED, None, false);
        }
        b.out
    }

    fn close_tab_at(&mut self, idx: usize) -> bool {
        if idx >= self.tabs.len() {
            return false;
        }
        if self.tabs.len() <= 1 {
            return true;
        }
        let _ = self.tabs.remove(idx);
        if self.active_tab >= self.tabs.len() {
            self.active_tab = self.tabs.len() - 1;
        } else if idx < self.active_tab {
            self.active_tab -= 1;
        }
        self.relayout_active_tab();
        self.set_flash(String::from("Вкладка закрыта"));
        false
    }

    fn submit_current_modal<W: Write>(&mut self, screen: &mut tui::Screen<W>) {
        match self.mode.clone() {
            InputMode::Omnibox { buf } => {
                self.mode = InputMode::Normal;
                if !buf.trim().is_empty() {
                    let target = parse_omnibox(&buf);
                    self.navigate(target, false, None, true, screen);
                }
            }
            InputMode::Search { buf } => {
                self.search_query = buf;
                self.mode = InputMode::Normal;
                self.jump_search(true);
            }
            InputMode::FormInput {
                form_id, name, buf, ..
            } => {
                let sub_opt = if let Some(tab) = self.tabs.get_mut(self.active_tab) {
                    tab.forms_state.set_text(form_id, &name, buf);
                    tab.rendered
                        .build_form_submission(form_id, &tab.forms_state, None)
                } else {
                    None
                };
                self.mode = InputMode::Normal;
                self.relayout_active_tab();
                if let Some(sub) = sub_opt {
                    self.navigate(
                        sub.url,
                        sub.method_post,
                        sub.post_body.as_deref(),
                        true,
                        screen,
                    );
                }
            }
            _ => {
                self.mode = InputMode::Normal;
            }
        }
    }

    fn trigger_ui_action<W: Write>(
        &mut self,
        action: UiAction,
        screen: &mut tui::Screen<W>,
    ) -> bool {
        let vh = self.viewport_height();
        match action {
            UiAction::Quit => return true,
            UiAction::NewTab => {
                self.mode = InputMode::Normal;
                self.open_new_tab_with(parse_omnibox("about:home"), screen);
            }
            UiAction::Help => {
                self.mode = InputMode::Normal;
                self.navigate(parse_omnibox("about:help"), false, None, true, screen);
            }
            UiAction::SelectTab(i) => {
                if i < self.tabs.len() {
                    self.mode = InputMode::Normal;
                    self.active_tab = i;
                    self.relayout_active_tab();
                }
            }
            UiAction::CloseTab(i) => {
                self.mode = InputMode::Normal;
                if self.close_tab_at(i) {
                    return true;
                }
            }
            UiAction::Back => {
                self.mode = InputMode::Normal;
                self.go_back(screen);
            }
            UiAction::Forward => {
                self.mode = InputMode::Normal;
                self.go_forward(screen);
            }
            UiAction::Reload => {
                self.mode = InputMode::Normal;
                if let Some(u) = self.tabs.get(self.active_tab).map(|t| t.url.clone()) {
                    self.navigate(u, false, None, false, screen);
                }
            }
            UiAction::Home => {
                self.mode = InputMode::Normal;
                self.navigate(parse_omnibox("about:home"), false, None, true, screen);
            }
            UiAction::ToggleBookmark => {
                self.toggle_bookmark_current();
            }
            UiAction::ToggleReader => {
                self.reader_mode = !self.reader_mode;
                self.relayout_active_tab();
                self.set_flash(if self.reader_mode {
                    String::from("Включён Reader Mode (чистый текст статьи)")
                } else {
                    String::from("Полный режим вёрстки страницы")
                });
            }
            UiAction::ToggleImages => {
                self.show_images = !self.show_images;
                if self.show_images {
                    self.fetch_inline_images_for_active(screen);
                    self.relayout_active_tab();
                    self.set_flash(String::from("TrueColor ▀ изображения включены"));
                } else {
                    self.relayout_active_tab();
                    self.set_flash(String::from("Встроенные изображения скрыты"));
                }
            }
            UiAction::DownloadPage => {
                self.save_current_page();
            }
            UiAction::FocusOmnibox => {
                self.mode = InputMode::Omnibox { buf: String::new() };
            }
            UiAction::SubmitInput => {
                self.submit_current_modal(screen);
            }
            UiAction::CancelInput => {
                self.mode = InputMode::Normal;
            }
            UiAction::PageScrollUp => {
                if let Some(tab) = self.tabs.get_mut(self.active_tab) {
                    tab.scroll = tab.scroll.saturating_sub(vh.saturating_sub(2).max(1));
                }
            }
            UiAction::PageScrollDown => {
                if let Some(tab) = self.tabs.get_mut(self.active_tab) {
                    let max_s = tab.rendered.lines.len().saturating_sub(1);
                    tab.scroll = (tab.scroll + vh.saturating_sub(2).max(1)).min(max_s);
                }
            }
            UiAction::OpenBookmarks => {
                self.mode = InputMode::Normal;
                self.navigate(parse_omnibox("about:bookmarks"), false, None, true, screen);
            }
            UiAction::OpenHistory => {
                self.mode = InputMode::Normal;
                self.navigate(parse_omnibox("about:history"), false, None, true, screen);
            }
            UiAction::ToggleSource => {
                if let Some(tab) = self.tabs.get_mut(self.active_tab) {
                    tab.source_mode = !tab.source_mode;
                    tab.scroll = 0;
                }
                self.relayout_active_tab();
                let is_src = self.tabs[self.active_tab].source_mode;
                self.set_flash(if is_src {
                    String::from("Просмотр HTTP-заголовков и исходного HTML")
                } else {
                    String::from("Возврат к отрендеренной странице")
                });
            }
        }
        false
    }

    fn scroll_to_scrollbar_row(&mut self, row: usize) {
        let vh = self.viewport_height();
        let Some(tab) = self.tabs.get_mut(self.active_tab) else {
            return;
        };
        let total = tab.rendered.lines.len();
        if total <= vh || vh <= 1 {
            tab.scroll = 0;
            return;
        }
        let max_s = total.saturating_sub(vh);
        let row_off = row.saturating_sub(3).min(vh - 1);
        tab.scroll = (row_off * max_s) / (vh - 1);
    }

    fn hit_test_viewport_item(&self, col: usize, row: usize) -> Option<usize> {
        if row < 3 || row >= self.rows || col >= self.cols.saturating_sub(1) {
            return None;
        }
        let tab = self.tabs.get(self.active_tab)?;
        let doc_line = tab.scroll + (row - 3);
        let col0 = col.saturating_sub(1 + self.doc_left_margin());
        tab.rendered.hit_test_line_col(doc_line, col0)
    }

    fn handle_mouse_event<W: Write>(
        &mut self,
        cb: u8,
        col: usize,
        row: usize,
        pressed: bool,
        screen: &mut tui::Screen<W>,
    ) -> bool {
        self.mouse_pos = Some((col, row));

        // Wheel up (`64`) / Wheel down (`65`)
        if cb == 64 {
            if let Some(tab) = self.tabs.get_mut(self.active_tab) {
                tab.scroll = tab.scroll.saturating_sub(3);
            }
            return false;
        }
        if cb == 65 {
            if let Some(tab) = self.tabs.get_mut(self.active_tab) {
                let max_s = tab.rendered.lines.len().saturating_sub(1);
                tab.scroll = (tab.scroll + 3).min(max_s);
            }
            return false;
        }

        // Motion (`35` = passive hover, `32` = left-drag)
        if cb >= 32 {
            if cb == 32 && row >= 3 && row < self.rows && col >= self.cols.saturating_sub(1) {
                self.scroll_to_scrollbar_row(row);
            } else if let Some(iid) = self.hit_test_viewport_item(col, row) {
                if let Some(tab) = self.tabs.get_mut(self.active_tab) {
                    tab.selected_item = Some(iid);
                }
            }
            return false;
        }

        if !pressed {
            return false;
        }

        let btn = cb & 0x03;
        self.flash_msg = None;

        // Right click (`btn == 2`): cancel modal or navigate Back
        if btn == 2 {
            if !matches!(self.mode, InputMode::Normal) {
                self.mode = InputMode::Normal;
            } else {
                self.go_back(screen);
            }
            return false;
        }

        // Middle click (`btn == 1`): close tab on Row 1, or open link in new tab
        if btn == 1 {
            if let Some(hit) = self
                .ui_hits
                .iter()
                .copied()
                .find(|z| z.row == row && col >= z.col_start && col <= z.col_end)
            {
                match hit.action {
                    UiAction::SelectTab(i) | UiAction::CloseTab(i) => {
                        if self.close_tab_at(i) {
                            return true;
                        }
                    }
                    _ => {}
                }
                return false;
            }
            if let Some(iid) = self.hit_test_viewport_item(col, row) {
                self.mode = InputMode::Normal;
                self.activate_item(iid, true, screen);
            }
            return false;
        }

        // Left click (`btn == 0`)
        if let Some(hit) = self
            .ui_hits
            .iter()
            .copied()
            .find(|z| z.row == row && col >= z.col_start && col <= z.col_end)
        {
            return self.trigger_ui_action(hit.action, screen);
        }

        if row >= 3 && row < self.rows {
            if !matches!(self.mode, InputMode::Normal | InputMode::Hints { .. }) {
                self.mode = InputMode::Normal;
            }
            if col >= self.cols.saturating_sub(1) {
                self.scroll_to_scrollbar_row(row);
                return false;
            }
            if let Some(iid) = self.hit_test_viewport_item(col, row) {
                self.mode = InputMode::Normal;
                self.activate_item(iid, false, screen);
            }
        }
        false
    }

    // ========================================================================
    // Main Event Loop
    // ========================================================================

    fn event_loop<W: Write>(
        &mut self,
        screen: &mut tui::Screen<W>,
        reader: &mut SurfInputReader,
        start_url: WebUrl,
    ) {
        self.navigate(start_url, false, None, false, screen);

        loop {
            let (new_cols, new_rows) = tui::viewport_size();
            if new_cols != self.cols || new_rows != self.rows {
                self.cols = new_cols;
                self.rows = new_rows;
                self.relayout_active_tab();
            }

            self.draw(screen);

            let Some(mut key) = reader.read_key() else {
                break;
            };

            let mut batched = 0usize;
            let mut should_quit = false;
            loop {
                // Coalesce burst of queued passive mouse-motion events before redrawing
                while let SurfKey::Mouse {
                    cb,
                    col,
                    row,
                    pressed,
                } = key
                {
                    if cb >= 32 && reader.has_buffered() {
                        let _ = self.handle_mouse_event(cb, col, row, pressed, screen);
                        if let Some(next_k) = reader.read_key() {
                            key = next_k;
                            continue;
                        }
                    }
                    break;
                }

                if let SurfKey::Mouse {
                    cb,
                    col,
                    row,
                    pressed,
                } = key
                {
                    if self.handle_mouse_event(cb, col, row, pressed, screen) {
                        should_quit = true;
                    }
                    break;
                }

                if self.dispatch_key_event(key, screen) {
                    should_quit = true;
                    break;
                }

                batched += 1;
                if batched >= 16 || !reader.has_buffered() {
                    break;
                }
                let Some(next_k) = reader.read_key() else {
                    break;
                };
                if matches!(next_k, SurfKey::Mouse { .. }) {
                    // Redraw first so `self.ui_hits` reflects any mode change before click hit-testing.
                    self.draw(screen);
                    if let SurfKey::Mouse {
                        cb,
                        col,
                        row,
                        pressed,
                    } = next_k
                    {
                        if self.handle_mouse_event(cb, col, row, pressed, screen) {
                            should_quit = true;
                        }
                    }
                    break;
                }
                key = next_k;
            }

            if should_quit {
                break;
            }
        }
    }

    fn dispatch_key_event<W: Write>(&mut self, key: SurfKey, screen: &mut tui::Screen<W>) -> bool {
        self.flash_msg = None;

        match self.mode.clone() {
            InputMode::Omnibox { mut buf } => match key {
                SurfKey::Escape | SurfKey::Ctrl(3) | SurfKey::Ctrl(7) => {
                    self.mode = InputMode::Normal;
                }
                SurfKey::Backspace => {
                    let _ = buf.pop();
                    self.mode = InputMode::Omnibox { buf };
                }
                SurfKey::Ctrl(21) => {
                    buf.clear();
                    self.mode = InputMode::Omnibox { buf };
                }
                SurfKey::Enter => {
                    self.mode = InputMode::Normal;
                    if !buf.trim().is_empty() {
                        let target = parse_omnibox(&buf);
                        self.navigate(target, false, None, true, screen);
                    }
                }
                SurfKey::Char(ch) => {
                    buf.push(ch);
                    self.mode = InputMode::Omnibox { buf };
                }
                _ => {}
            },

            InputMode::Search { mut buf } => match key {
                SurfKey::Escape | SurfKey::Ctrl(3) => {
                    self.mode = InputMode::Normal;
                }
                SurfKey::Backspace => {
                    let _ = buf.pop();
                    self.mode = InputMode::Search { buf };
                }
                SurfKey::Ctrl(21) => {
                    buf.clear();
                    self.mode = InputMode::Search { buf };
                }
                SurfKey::Enter => {
                    self.search_query = buf;
                    self.mode = InputMode::Normal;
                    self.jump_search(true);
                }
                SurfKey::Char(ch) => {
                    buf.push(ch);
                    self.mode = InputMode::Search { buf };
                }
                _ => {}
            },

            InputMode::FormInput {
                form_id,
                name,
                password,
                mut buf,
            } => match key {
                SurfKey::Escape | SurfKey::Ctrl(3) => {
                    self.mode = InputMode::Normal;
                }
                SurfKey::Tab => {
                    if let Some(tab) = self.tabs.get_mut(self.active_tab) {
                        tab.forms_state.set_text(form_id, &name, buf);
                    }
                    self.mode = InputMode::Normal;
                    self.relayout_active_tab();
                    self.cycle_focus(true);
                }
                SurfKey::Backspace => {
                    let _ = buf.pop();
                    self.mode = InputMode::FormInput {
                        form_id,
                        name,
                        password,
                        buf,
                    };
                }
                SurfKey::Ctrl(21) => {
                    buf.clear();
                    self.mode = InputMode::FormInput {
                        form_id,
                        name,
                        password,
                        buf,
                    };
                }
                SurfKey::Enter => {
                    let sub_opt = if let Some(tab) = self.tabs.get_mut(self.active_tab) {
                        tab.forms_state.set_text(form_id, &name, buf);
                        tab.rendered
                            .build_form_submission(form_id, &tab.forms_state, None)
                    } else {
                        None
                    };
                    self.mode = InputMode::Normal;
                    self.relayout_active_tab();
                    if let Some(sub) = sub_opt {
                        self.navigate(
                            sub.url,
                            sub.method_post,
                            sub.post_body.as_deref(),
                            true,
                            screen,
                        );
                    }
                }
                SurfKey::Char(ch) => {
                    buf.push(ch);
                    self.mode = InputMode::FormInput {
                        form_id,
                        name,
                        password,
                        buf,
                    };
                }
                _ => {}
            },

            InputMode::Hints { mut typed, targets } => match key {
                SurfKey::Escape | SurfKey::Ctrl(3) => {
                    self.mode = InputMode::Normal;
                }
                SurfKey::Backspace => {
                    let _ = typed.pop();
                    self.mode = InputMode::Hints { typed, targets };
                }
                SurfKey::Char(ch) if ch.is_ascii_alphabetic() => {
                    let is_upper = ch.is_ascii_uppercase();
                    typed.push(ch.to_ascii_lowercase());
                    if let Some((_, item_id)) = targets.iter().find(|(lbl, _)| *lbl == typed) {
                        let id = *item_id;
                        self.mode = InputMode::Normal;
                        self.activate_item(id, is_upper, screen);
                    } else if targets.iter().any(|(lbl, _)| lbl.starts_with(&typed)) {
                        self.mode = InputMode::Hints { typed, targets };
                    } else {
                        self.mode = InputMode::Normal;
                        self.status_msg = format!("Метка '{typed}' не найдена");
                    }
                }
                _ => {
                    self.mode = InputMode::Normal;
                }
            },

            InputMode::Normal => {
                if self.handle_normal_key(key, screen) {
                    return true;
                }
            }
        }
        false
    }

    fn handle_normal_key<W: Write>(&mut self, key: SurfKey, screen: &mut tui::Screen<W>) -> bool {
        let vh = self.viewport_height();
        let half = (vh / 2).max(1);

        match key {
            SurfKey::Char('q') | SurfKey::Ctrl(17) | SurfKey::Ctrl(3) => return true,

            // Vertical scrolling
            SurfKey::Down | SurfKey::Char('j') => {
                if let Some(tab) = self.tabs.get_mut(self.active_tab) {
                    let max_s = tab.rendered.lines.len().saturating_sub(1);
                    tab.scroll = (tab.scroll + 1).min(max_s);
                }
            }
            SurfKey::Up | SurfKey::Char('k') => {
                if let Some(tab) = self.tabs.get_mut(self.active_tab) {
                    tab.scroll = tab.scroll.saturating_sub(1);
                }
            }
            SurfKey::PageDown | SurfKey::Char(' ') | SurfKey::Ctrl(6) => {
                if let Some(tab) = self.tabs.get_mut(self.active_tab) {
                    let max_s = tab.rendered.lines.len().saturating_sub(1);
                    tab.scroll = (tab.scroll + vh.saturating_sub(2).max(1)).min(max_s);
                }
            }
            SurfKey::PageUp | SurfKey::Ctrl(2) => {
                if let Some(tab) = self.tabs.get_mut(self.active_tab) {
                    tab.scroll = tab.scroll.saturating_sub(vh.saturating_sub(2).max(1));
                }
            }
            SurfKey::Ctrl(4) => {
                if let Some(tab) = self.tabs.get_mut(self.active_tab) {
                    let max_s = tab.rendered.lines.len().saturating_sub(1);
                    tab.scroll = (tab.scroll + half).min(max_s);
                }
            }
            SurfKey::Ctrl(21) => {
                if let Some(tab) = self.tabs.get_mut(self.active_tab) {
                    tab.scroll = tab.scroll.saturating_sub(half);
                }
            }
            SurfKey::Home | SurfKey::Char('g') => {
                if let Some(tab) = self.tabs.get_mut(self.active_tab) {
                    tab.scroll = 0;
                }
            }
            SurfKey::End | SurfKey::Char('G') => {
                if let Some(tab) = self.tabs.get_mut(self.active_tab) {
                    tab.scroll = tab.rendered.lines.len().saturating_sub(vh);
                }
            }

            // Link & form control navigation
            SurfKey::Tab | SurfKey::Char(']') => self.cycle_focus(true),
            SurfKey::BackTab | SurfKey::Char('[') => self.cycle_focus(false),
            SurfKey::Char('f') => self.enter_hint_mode(),
            SurfKey::Enter | SurfKey::Right => {
                if let Some(sel) = self.tabs.get(self.active_tab).and_then(|t| t.selected_item) {
                    self.activate_item(sel, false, screen);
                }
            }
            SurfKey::Char('T') => {
                if let Some(sel) = self.tabs.get(self.active_tab).and_then(|t| t.selected_item) {
                    self.activate_item(sel, true, screen);
                }
            }

            // Back / Forward / Reload / Home
            SurfKey::Backspace | SurfKey::Left | SurfKey::Char('H') => self.go_back(screen),
            SurfKey::Char('L') => self.go_forward(screen),
            SurfKey::Char('R') | SurfKey::Ctrl(18) => {
                if let Some(u) = self.tabs.get(self.active_tab).map(|t| t.url.clone()) {
                    self.navigate(u, false, None, false, screen);
                }
            }
            SurfKey::Char('M') => {
                self.navigate(parse_omnibox("about:home"), false, None, true, screen);
            }

            // Omnibox (`o` clears for quick query/URL, `O` / `Ctrl+L` pre-fills current URL)
            SurfKey::Char('o') => {
                self.mode = InputMode::Omnibox { buf: String::new() };
            }
            SurfKey::Char('O') | SurfKey::Ctrl(12) => {
                let cur = self
                    .tabs
                    .get(self.active_tab)
                    .map(|t| t.url.as_string())
                    .unwrap_or_default();
                self.mode = InputMode::Omnibox { buf: cur };
            }

            // Search (`/`, `n`, `N`)
            SurfKey::Char('/') => {
                self.mode = InputMode::Search { buf: String::new() };
            }
            SurfKey::Char('n') => self.jump_search(true),
            SurfKey::Char('N') => self.jump_search(false),

            // Reader Mode (`r`), Inline Images (`i`), Source/Headers (`v`), TLS Insecure (`K`)
            SurfKey::Char('r') => {
                self.reader_mode = !self.reader_mode;
                self.relayout_active_tab();
                self.set_flash(if self.reader_mode {
                    String::from("Включён Reader Mode (чистый текст статьи)")
                } else {
                    String::from("Полный режим вёрстки страницы")
                });
            }
            SurfKey::Char('i') => {
                self.show_images = !self.show_images;
                if self.show_images {
                    self.fetch_inline_images_for_active(screen);
                    self.relayout_active_tab();
                    self.set_flash(String::from("TrueColor ▀ изображения включены"));
                } else {
                    self.relayout_active_tab();
                    self.set_flash(String::from("Встроенные изображения скрыты"));
                }
            }
            SurfKey::Char('v') => {
                if let Some(tab) = self.tabs.get_mut(self.active_tab) {
                    tab.source_mode = !tab.source_mode;
                    tab.scroll = 0;
                }
                self.relayout_active_tab();
                let is_src = self.tabs[self.active_tab].source_mode;
                self.set_flash(if is_src {
                    String::from("Просмотр HTTP-заголовков и исходного HTML (v — назад)")
                } else {
                    String::from("Возврат к отрендеренной странице")
                });
            }
            SurfKey::Char('K') => {
                self.insecure_tls = !self.insecure_tls;
                self.set_flash(if self.insecure_tls {
                    String::from("Внимание: проверка TLS-сертификатов отключена (-k)")
                } else {
                    String::from("Строгая проверка TLS-сертификатов X.509v3 включена")
                });
            }

            // Bookmarks, History, Downloads, Help
            SurfKey::Char('b') => self.toggle_bookmark_current(),
            SurfKey::Char('B') => {
                self.navigate(parse_omnibox("about:bookmarks"), false, None, true, screen);
            }
            SurfKey::Char('Y') => {
                self.navigate(parse_omnibox("about:history"), false, None, true, screen);
            }
            SurfKey::Char('d') => self.download_focused_or_current(screen),
            SurfKey::Char('?') => {
                self.navigate(parse_omnibox("about:help"), false, None, true, screen);
            }

            // Tabs (`t`, `w`, `<`/`>`, `1..9`)
            SurfKey::Char('t') => {
                self.open_new_tab_with(parse_omnibox("about:home"), screen);
            }
            SurfKey::Char('w') => {
                if self.close_tab_at(self.active_tab) {
                    return true;
                }
            }
            SurfKey::Char('>') => {
                self.active_tab = (self.active_tab + 1) % self.tabs.len();
                self.relayout_active_tab();
            }
            SurfKey::Char('<') => {
                self.active_tab = if self.active_tab == 0 {
                    self.tabs.len() - 1
                } else {
                    self.active_tab - 1
                };
                self.relayout_active_tab();
            }
            SurfKey::Char(d @ '1'..='9') => {
                let idx = (d as usize) - ('1' as usize);
                if idx < self.tabs.len() {
                    self.active_tab = idx;
                    self.relayout_active_tab();
                }
            }

            _ => {}
        }
        false
    }
}

// ============================================================================
// Formatting Helpers & CLI Entrypoint
// ============================================================================

fn emit_halfblock_row(out: &mut String, cells: &[HalfBlockCell], max_cols: usize) {
    let mut prev_top: Option<(u8, u8, u8)> = None;
    let mut prev_bot: Option<(u8, u8, u8)> = None;
    for cell in cells.iter().take(max_cols) {
        if prev_top != Some(cell.top) {
            out.push_str(&fg_rgb(cell.top.0, cell.top.1, cell.top.2));
            prev_top = Some(cell.top);
        }
        if prev_bot != Some(cell.bottom) {
            out.push_str(&bg_rgb(cell.bottom.0, cell.bottom.1, cell.bottom.2));
            prev_bot = Some(cell.bottom);
        }
        out.push('▀');
    }
    out.push_str(ansi::RESET);
}

fn scrollbar_cell(row_off: usize, vh: usize, scroll: usize, total: usize) -> char {
    if total <= vh || vh == 0 {
        return ' ';
    }
    let thumb_h = ((vh * vh) / total).max(1);
    let max_scroll = total.saturating_sub(vh).max(1);
    let thumb_top = (scroll.min(max_scroll) * (vh - thumb_h)) / max_scroll;
    if row_off >= thumb_top && row_off < thumb_top + thumb_h {
        '█'
    } else {
        '│'
    }
}

fn is_binary_download(ct_low: &str, path_low: &str) -> bool {
    if ct_low.starts_with("application/octet-stream")
        || ct_low.starts_with("application/zip")
        || ct_low.starts_with("application/gzip")
        || ct_low.starts_with("application/pdf")
        || ct_low.starts_with("audio/")
        || ct_low.starts_with("video/")
    {
        return true;
    }
    const BIN_EXTS: &[&str] = &[
        ".zip", ".tar", ".gz", ".xz", ".zst", ".pdf", ".iso", ".elf", ".exe", ".wav", ".mp3",
    ];
    BIN_EXTS.iter().any(|ext| path_low.ends_with(ext))
}

fn wrap_plain_text_as_html(title: &str, body: &str) -> String {
    format!(
        "<!DOCTYPE html><html><head><title>{}</title></head><body><pre>{}</pre></body></html>",
        escape_html(title),
        escape_html(body)
    )
}

fn build_source_html(url: &WebUrl, source_text: &str) -> String {
    format!(
        "<!DOCTYPE html><html><head><title>Исходный код: {}</title></head><body>\
         <h1>Исходный HTML и HTTP-заголовки</h1><pre>{}</pre></body></html>",
        escape_html(&url.as_string()),
        escape_html(source_text)
    )
}

fn escape_html(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            _ => out.push(ch),
        }
    }
    out
}

fn truncate_str(s: &str, max_chars: usize) -> String {
    let count = s.chars().count();
    if count <= max_chars {
        return String::from(s);
    }
    if max_chars <= 1 {
        return s.chars().take(max_chars).collect();
    }
    let mut out: String = s.chars().take(max_chars - 1).collect();
    out.push('…');
    out
}

fn format_bytes(bytes: usize) -> String {
    if bytes < 1024 {
        format!("{bytes} B")
    } else if bytes < 1024 * 1024 {
        let kb10 = (bytes * 10) / 1024;
        format!("{}.{} KiB", kb10 / 10, kb10 % 10)
    } else {
        let mb10 = (bytes * 10) / (1024 * 1024);
        format!("{}.{} MiB", mb10 / 10, mb10 % 10)
    }
}

fn parent_dir(path: &str) -> String {
    let trimmed = path.trim_end_matches('/');
    match trimmed.rfind('/') {
        Some(0) | None => String::from("/"),
        Some(idx) => String::from(&trimmed[..idx]),
    }
}

fn to_lowercase_unicode(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        if ('А'..='Я').contains(&ch) {
            if let Some(low) = char::from_u32(ch as u32 + 32) {
                out.push(low);
                continue;
            }
        } else if ch == 'Ё' {
            out.push('ё');
            continue;
        }
        out.push(ch.to_ascii_lowercase());
    }
    out
}

fn usage() {
    cu::outln("usage: surf [-r] [-I] [-k] [--dump] [URL | FILE | SEARCH_QUERY...]");
    cu::outln("  -r, --reader      Start in distraction-free Reader Mode");
    cu::outln("  -I, --no-images   Disable inline TrueColor half-block images");
    cu::outln("  -k, --insecure    Skip X.509v3 TLS certificate validation");
    cu::outln("      --dump        Render URL/file as plain text to stdout and exit");
    cu::outln("  -h, --help        Show this help message");
}

fn run_dump_mode(target: &WebUrl, reader_mode: bool, insecure_tls: bool) -> i32 {
    let mut cookies = CookieJar::new();
    let mut cur_url = target.clone();
    let mut html = String::new();

    for _ in 0..4 {
        html = match cur_url.scheme {
            UrlScheme::About => {
                let bm = load_tsv_pairs(BOOKMARKS_PATH);
                let hi = load_tsv_pairs(HISTORY_PATH);
                huesos_web::builtin_about_html(&cur_url.path, &bm, &hi)
            }
            UrlScheme::File => {
                match fs::read(&cur_url.path).or_else(|e| read_bootfs_file(&cur_url.path).ok_or(e))
                {
                    Ok(bytes) => {
                        let txt = decode_text_body(&bytes, None);
                        if cur_url.path.to_ascii_lowercase().ends_with(".md") {
                            markdown_to_html(&txt)
                        } else if cur_url.path.to_ascii_lowercase().ends_with(".html")
                            || cur_url.path.to_ascii_lowercase().ends_with(".htm")
                        {
                            txt
                        } else {
                            wrap_plain_text_as_html(&cur_url.path, &txt)
                        }
                    }
                    Err(e) => {
                        cu::errln(&format!("surf: {}: {e}", cur_url.path));
                        return 1;
                    }
                }
            }
            UrlScheme::Http | UrlScheme::Https => {
                let trust = if cur_url.scheme == UrlScheme::Https && !insecure_tls {
                    load_trust_store()
                } else {
                    None
                };
                match fetch_with_redirects(
                    &cur_url,
                    false,
                    None,
                    &mut cookies,
                    insecure_tls,
                    trust.as_ref(),
                    8_000,
                    4 * 1024 * 1024,
                ) {
                    Ok(res) => {
                        cur_url = res.final_url;
                        decode_text_body(&res.body, Some(&res.content_type))
                    }
                    Err(e) => {
                        cu::errln(&format!("surf: {e}"));
                        return 1;
                    }
                }
            }
        };

        let probe = parse_html(&html);
        if let Some(ref_str) = &probe.meta_refresh {
            if let Some(next_u) = resolve_url(&cur_url, ref_str) {
                if next_u.without_fragment() != cur_url.without_fragment() {
                    cur_url = next_u;
                    continue;
                }
            }
        }
        break;
    }

    let dom = parse_html(&html);
    let mut fstate = FormState::default();
    let rendered = layout_document(
        &dom,
        &cur_url,
        LayoutOptions {
            width: 88,
            reader_mode,
            show_images: false,
        },
        &mut fstate,
        &[],
    );
    cu::out(&rendered.to_plain_text());
    0
}

fn run() -> i32 {
    let args = cu::collect_args();
    let mut reader_mode = false;
    let mut show_images = true;
    let mut insecure_tls = false;
    let mut dump_mode = false;
    let mut positional: Vec<String> = Vec::new();

    for arg in &args {
        match arg.as_str() {
            "-h" | "--help" => {
                usage();
                return 0;
            }
            "-r" | "--reader" => reader_mode = true,
            "-I" | "--no-images" => show_images = false,
            "-k" | "--insecure" => insecure_tls = true,
            "--dump" => dump_mode = true,
            _ => positional.push(arg.clone()),
        }
    }

    let start_url = if positional.is_empty() {
        parse_omnibox("about:home")
    } else {
        parse_omnibox(&positional.join(" "))
    };

    if dump_mode {
        return run_dump_mode(&start_url, reader_mode, insecure_tls);
    }

    let (cols, rows) = tui::viewport_size();
    let mut screen = tui::Screen::new(io::stdout());
    if screen.enter_fullscreen().is_err() {
        cu::errln("surf: не удалось инициализировать полноэкранный терминал");
        return 1;
    }
    let _ = screen
        .out()
        .write(b"\x1b[?1000h\x1b[?1002h\x1b[?1003h\x1b[?1006h");
    let _ = screen.out().flush();

    let mut app = SurfApp::new(cols, rows, reader_mode, show_images, insecure_tls);
    let mut reader = SurfInputReader::new(io::stdin());
    app.event_loop(&mut screen, &mut reader, start_url);

    let _ = screen
        .out()
        .write(b"\x1b[?1000l\x1b[?1002l\x1b[?1003l\x1b[?1006l");
    let _ = screen.leave_fullscreen();
    0
}
