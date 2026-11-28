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
// UTF-8 + VT100 Terminal Key Reader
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
}

fn read_byte<R: Read>(r: &mut R) -> Option<u8> {
    let mut b = [0u8; 1];
    match r.read(&mut b) {
        Ok(1) => Some(b[0]),
        _ => None,
    }
}

fn read_surf_key<R: Read>(r: &mut R) -> Option<SurfKey> {
    let b0 = read_byte(r)?;
    match b0 {
        b'\r' | b'\n' => Some(SurfKey::Enter),
        b'\t' => Some(SurfKey::Tab),
        0x7f | 0x08 => Some(SurfKey::Backspace),
        0x1b => {
            let Some(b1) = read_byte(r) else {
                return Some(SurfKey::Escape);
            };
            if b1 != b'[' && b1 != b'O' {
                return Some(SurfKey::Escape);
            }
            let b2 = read_byte(r)?;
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
                b'A' => Some(SurfKey::Up),
                b'B' => Some(SurfKey::Down),
                b'C' => Some(SurfKey::Right),
                b'D' => Some(SurfKey::Left),
                b'H' => Some(SurfKey::Home),
                b'F' => Some(SurfKey::End),
                b'Z' => Some(SurfKey::BackTab),
                b'0'..=b'9' => {
                    let mut code = (b2 - b'0') as u32;
                    loop {
                        let next = read_byte(r)?;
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
            let b1 = read_byte(r)?;
            let raw = [b0, b1];
            core::str::from_utf8(&raw)
                .ok()
                .and_then(|s| s.chars().next())
                .map(SurfKey::Char)
        }
        0xE0..=0xEF => {
            let b1 = read_byte(r)?;
            let b2 = read_byte(r)?;
            let raw = [b0, b1, b2];
            core::str::from_utf8(&raw)
                .ok()
                .and_then(|s| s.chars().next())
                .map(SurfKey::Char)
        }
        0xF0..=0xF4 => {
            let b1 = read_byte(r)?;
            let b2 = read_byte(r)?;
            let b3 = read_byte(r)?;
            let raw = [b0, b1, b2, b3];
            core::str::from_utf8(&raw)
                .ok()
                .and_then(|s| s.chars().next())
                .map(SurfKey::Char)
        }
        _ => None,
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

        if matches!(parsed.status_code, 301 | 302 | 303 | 307 | 308) {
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
                if matches!(parsed.status_code, 301 | 302 | 303) {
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
                "Готово · f:Метки ссылок · o:URL/Поиск · r:Reader · ?:Справка",
            ),
        }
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
        self.cols.saturating_sub(4).max(36)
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
            self.status_msg = format!("Закладка удалена: {u}");
        } else {
            self.bookmarks.push((u.clone(), title));
            let saved = save_tsv_pairs(BOOKMARKS_PATH, &self.bookmarks);
            self.status_msg = if saved {
                format!("★ Сохранено в {BOOKMARKS_PATH}")
            } else {
                String::from("★ Закладка добавлена в память сессии")
            };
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
                UrlScheme::File => fs::read(&img_url.path).ok(),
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
                                    self.status_msg = format!(
                                        "⬇ Файл скачан: {saved_path} ({} байт)",
                                        res.body.len()
                                    );
                                }
                                Err(e) => {
                                    self.status_msg = e;
                                }
                            }
                        } else {
                            let decoded_txt = decode_text_body(&res.body, Some(&res.content_type));
                            let html = if ct_low.contains("html")
                                || decoded_txt.trim_start().starts_with('<')
                            {
                                decoded_txt
                            } else if path_low.ends_with(".md") {
                                markdown_to_html(&decoded_txt)
                            } else {
                                wrap_plain_text_as_html(&res.final_url.as_string(), &decoded_txt)
                            };
                            let final_u = res.final_url.clone();
                            let status = res.status_code;
                            let comp = res.was_compressed;
                            let bytes = res.body;
                            let hdrs = res.raw_headers;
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
                        self.status_msg = err_msg;
                    }
                }
            }
        }
    }

    fn load_local_file(&mut self, target: WebUrl) {
        let path = target.path.clone();
        if let Ok(entries) = fs::list(&path) {
            let mut html = format!(
                "<!DOCTYPE html><html><head><title>Каталог {p}</title></head><body>\
                 <h1>Локальный каталог {p}</h1><ul>",
                p = escape_html(&path)
            );
            if path != "/" {
                let parent = parent_dir(&path);
                html.push_str(&format!(
                    "<li><a href=\"file://{parent}\">📁 .. (вверх)</a></li>"
                ));
            }
            for e in entries {
                let child = if path == "/" {
                    format!("/{}", e.name)
                } else {
                    format!("{}/{}", path.trim_end_matches('/'), e.name)
                };
                let icon = if e.kind == EntryKind::Dir {
                    "📁"
                } else {
                    "📄"
                };
                let sz = e
                    .size
                    .map(|s| format!(" <small>({})</small>", format_bytes(s as usize)))
                    .unwrap_or_default();
                html.push_str(&format!(
                    "<li>{icon} <a href=\"file://{}\">{}</a>{sz}</li>",
                    escape_html(&child),
                    escape_html(&e.name)
                ));
            }
            html.push_str("</ul></body></html>");
            self.install_html_document(target, 200, false, html.as_bytes().to_vec(), &[], html);
            self.status_msg = format!("Открыт каталог {path}");
            return;
        }

        match fs::read(&path) {
            Ok(bytes) => {
                let low = path.to_ascii_lowercase();
                if low.ends_with(".png")
                    || low.ends_with(".jpg")
                    || low.ends_with(".jpeg")
                    || low.ends_with(".bmp")
                    || low.ends_with(".gif")
                {
                    self.install_standalone_image(FetchedResource {
                        final_url: target,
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
                    txt
                } else if low.ends_with(".md") {
                    markdown_to_html(&txt)
                } else {
                    wrap_plain_text_as_html(&path, &txt)
                };
                self.install_html_document(target, 200, false, bytes, &[], html);
                self.status_msg = format!("Открыт локальный файл {path}");
            }
            Err(err) => {
                let err_html = format!(
                    "<html><body><h1>Файл не найден</h1><p><code>{}</code>: {}</p>\
                     <p><a href=\"about:home\">На стартовую</a></p></body></html>",
                    escape_html(&path),
                    err
                );
                self.install_html_document(
                    target,
                    404,
                    false,
                    err_html.as_bytes().to_vec(),
                    &[],
                    err_html,
                );
                self.status_msg = format!("Ошибка чтения {path}: {err}");
            }
        }
    }

    fn install_standalone_image(&mut self, res: FetchedResource) {
        let max_w = self.layout_width().saturating_sub(4).clamp(20, 120);
        let max_h = self.viewport_height().saturating_sub(4).clamp(10, 40);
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
                        self.status_msg =
                            format!("⬇ Сохранено в {p} ({})", format_bytes(res.body.len()));
                    }
                    Err(e) => self.status_msg = e,
                },
                Err(e) => self.status_msg = e,
            }
        } else if let Some(tab) = self.tabs.get(self.active_tab) {
            let fname = tab.url.suggested_filename();
            match save_download_file(&fname, &tab.raw_download_bytes) {
                Ok(p) => {
                    self.status_msg = format!(
                        "⬇ Текущая страница сохранена в {p} ({})",
                        format_bytes(tab.raw_download_bytes.len())
                    );
                }
                Err(e) => self.status_msg = e,
            }
        }
    }

    // ========================================================================
    // Full-Screen TrueColor Renderer
    // ========================================================================

    fn draw<W: Write>(&self, screen: &mut tui::Screen<W>) {
        let mut fb = FrameBuffer::new(self.cols, self.rows);
        fb.put_bar_row(1, BG_TABBAR, &self.render_tab_bar());
        fb.put_bar_row(
            2,
            if matches!(self.mode, InputMode::Normal | InputMode::Hints { .. }) {
                BG_OMNIBOX
            } else {
                BG_OMNIBOX_EDIT
            },
            &self.render_omnibox_bar(),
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
                        fg_rgb(44, 58, 82)
                    );
                    fb.put_bar_row(screen_row, BG_PAGE, &empty_row);
                }
            }
        }

        fb.put_bar_row(self.rows, BG_STATUS, &self.render_status_bar());
        let _ = fb.flush_to(screen.out());
    }

    fn render_tab_bar(&self) -> String {
        let mut s = format!(
            " {}{}◆ Surf{} ",
            ansi::BOLD,
            fg_rgb(FG_TITLE.0, FG_TITLE.1, FG_TITLE.2),
            ansi::RESET
        );
        for (i, tab) in self.tabs.iter().enumerate() {
            let short_title = truncate_str(&tab.rendered.title, 18);
            if i == self.active_tab {
                s.push_str(&format!(
                    "{}{}{} {}: {} {} ",
                    bg_rgb(30, 48, 76),
                    fg_rgb(240, 248, 255),
                    ansi::BOLD,
                    i + 1,
                    short_title,
                    ansi::RESET
                ));
            } else {
                s.push_str(&format!(
                    "{}[{}: {}]{} ",
                    fg_rgb(FG_MUTED.0, FG_MUTED.1, FG_MUTED.2),
                    i + 1,
                    short_title,
                    ansi::RESET
                ));
            }
        }

        if self.reader_mode {
            s.push_str(&format!(
                " {}{}[READER]{}",
                fg_rgb(FG_AMBER.0, FG_AMBER.1, FG_AMBER.2),
                ansi::BOLD,
                ansi::RESET
            ));
        }
        if self.show_images {
            s.push_str(&format!(
                " {}[IMG:▀]{}",
                fg_rgb(FG_CYAN.0, FG_CYAN.1, FG_CYAN.2),
                ansi::RESET
            ));
        }
        if self.insecure_tls {
            s.push_str(&format!(
                " {}[TLS:INSECURE]{}",
                fg_rgb(FG_CORAL.0, FG_CORAL.1, FG_CORAL.2),
                ansi::RESET
            ));
        }
        s
    }

    fn render_omnibox_bar(&self) -> String {
        match &self.mode {
            InputMode::Omnibox { buf } => format!(
                " {}{}URL / Поиск ▸{} {}{buf}█{}",
                ansi::BOLD,
                fg_rgb(FG_CYAN.0, FG_CYAN.1, FG_CYAN.2),
                ansi::RESET,
                fg_rgb(255, 255, 255),
                ansi::RESET
            ),
            InputMode::Search { buf } => format!(
                " {}{}Поиск на странице / ▸{} {}{buf}█{}",
                ansi::BOLD,
                fg_rgb(FG_AMBER.0, FG_AMBER.1, FG_AMBER.2),
                ansi::RESET,
                fg_rgb(255, 255, 255),
                ansi::RESET
            ),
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
                format!(
                    " {}{}Поле [{name}] (Enter=Отправить, Tab=Готово) ▸{} {}{shown}█{}",
                    ansi::BOLD,
                    fg_rgb(FG_TITLE.0, FG_TITLE.1, FG_TITLE.2),
                    ansi::RESET,
                    fg_rgb(255, 255, 255),
                    ansi::RESET
                )
            }
            InputMode::Hints { typed, targets } => format!(
                " {}{}МЕТКИ ССЫЛОК [f]{} · Введите буквы метки ({} на экране): {}{typed}█{} (Esc — отмена)",
                ansi::BOLD,
                fg_rgb(FG_AMBER.0, FG_AMBER.1, FG_AMBER.2),
                ansi::RESET,
                targets.len(),
                fg_rgb(255, 255, 255),
                ansi::RESET
            ),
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
                let scheme_badge = match tab.url.scheme {
                    UrlScheme::Https => format!(
                        "{}TLS1.3{}",
                        fg_rgb(FG_TITLE.0, FG_TITLE.1, FG_TITLE.2),
                        ansi::RESET
                    ),
                    UrlScheme::Http => format!(
                        "{}HTTP{}",
                        fg_rgb(FG_AMBER.0, FG_AMBER.1, FG_AMBER.2),
                        ansi::RESET
                    ),
                    UrlScheme::File => format!(
                        "{}FILE{}",
                        fg_rgb(FG_CYAN.0, FG_CYAN.1, FG_CYAN.2),
                        ansi::RESET
                    ),
                    UrlScheme::About => format!(
                        "{}SURF{}",
                        fg_rgb(FG_CYAN.0, FG_CYAN.1, FG_CYAN.2),
                        ansi::RESET
                    ),
                };
                let star = if self.is_bookmarked(&tab.url.as_string()) {
                    format!(" {}★{}", fg_rgb(FG_AMBER.0, FG_AMBER.1, FG_AMBER.2), ansi::RESET)
                } else {
                    String::new()
                };
                let gz = if tab.was_compressed { "·GZ" } else { "" };
                let code_part = if tab.status_code > 0 && tab.status_code != 200 {
                    format!("{}·", tab.status_code)
                } else {
                    String::new()
                };
                let max_url_w = self.cols.saturating_sub(34).max(20);
                let shown_url = truncate_str(&tab.url.as_string(), max_url_w);
                format!(
                    " {}←{} {}→{} │ {scheme_badge} {}{shown_url}{}{star} {}({code_part}{}{gz}){}",
                    fg_rgb(back_fg.0, back_fg.1, back_fg.2),
                    ansi::RESET,
                    fg_rgb(fwd_fg.0, fwd_fg.1, fwd_fg.2),
                    ansi::RESET,
                    fg_rgb(FG_TEXT.0, FG_TEXT.1, FG_TEXT.2),
                    ansi::RESET,
                    fg_rgb(FG_MUTED.0, FG_MUTED.1, FG_MUTED.2),
                    format_bytes(tab.byte_size),
                    ansi::RESET
                )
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
        let mut out = String::from(" ");
        let mut used = 1usize;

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

    fn render_status_bar(&self) -> String {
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

        let left_info = if let Some(sel) = tab.selected_item {
            if let Some(it) = tab.rendered.items.get(sel) {
                match &it.kind {
                    InteractiveKind::Link { target } => format!("→ {}", target.as_string()),
                    InteractiveKind::Image { src, .. } => format!("🖼 {}", src.as_string()),
                    InteractiveKind::TextInput { name, .. } => {
                        format!("✎ Поле [{name}] — Enter для ввода")
                    }
                    InteractiveKind::Submit { value, .. } => {
                        format!("↵ Отправить форму [{value}]")
                    }
                    InteractiveKind::Select { name, .. } => {
                        format!("▾ Выбор [{name}] — Enter для переключения")
                    }
                    InteractiveKind::Checkbox { name, .. }
                    | InteractiveKind::Radio { name, .. } => {
                        format!("✓ Переключатель [{name}] — Enter")
                    }
                }
            } else {
                self.status_msg.clone()
            }
        } else {
            self.status_msg.clone()
        };

        let right_keys =
            format!(" {pct:>3}% │ f:Метки o:URL r:Reader i:Img d:Скачать ?:Спр q:Выход ");
        let right_len = right_keys.chars().count();
        let left_budget = self.cols.saturating_sub(right_len + 2).max(12);
        let fitted_left = truncate_str(&left_info, left_budget);
        let pad_len = left_budget.saturating_sub(fitted_left.chars().count());
        let pad: String = core::iter::repeat_n(' ', pad_len).collect();

        format!(
            " {}{fitted_left}{pad}{}{}{right_keys}{}",
            fg_rgb(FG_CYAN.0, FG_CYAN.1, FG_CYAN.2),
            ansi::RESET,
            fg_rgb(FG_MUTED.0, FG_MUTED.1, FG_MUTED.2),
            ansi::RESET
        )
    }

    // ========================================================================
    // Main Event Loop
    // ========================================================================

    fn event_loop<W: Write, R: Read>(
        &mut self,
        screen: &mut tui::Screen<W>,
        input: &mut R,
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

            let Some(key) = read_surf_key(input) else {
                break;
            };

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
                        break;
                    }
                }
            }
        }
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
                self.status_msg = if self.reader_mode {
                    String::from("Включён Reader Mode (чистый текст статьи)")
                } else {
                    String::from("Полный режим вёрстки страницы")
                };
            }
            SurfKey::Char('i') => {
                self.show_images = !self.show_images;
                if self.show_images {
                    self.fetch_inline_images_for_active(screen);
                    self.relayout_active_tab();
                    self.status_msg = String::from("TrueColor ▀ изображения включены");
                } else {
                    self.relayout_active_tab();
                    self.status_msg = String::from("Встроенные изображения скрыты");
                }
            }
            SurfKey::Char('v') => {
                if let Some(tab) = self.tabs.get_mut(self.active_tab) {
                    tab.source_mode = !tab.source_mode;
                    tab.scroll = 0;
                }
                self.relayout_active_tab();
                self.status_msg = if self.tabs[self.active_tab].source_mode {
                    String::from("Просмотр HTTP-заголовков и исходного HTML (v — назад)")
                } else {
                    String::from("Возврат к отрендеренной странице")
                };
            }
            SurfKey::Char('K') => {
                self.insecure_tls = !self.insecure_tls;
                self.status_msg = if self.insecure_tls {
                    String::from("Внимание: проверка TLS-сертификатов отключена (-k)")
                } else {
                    String::from("Строгая проверка TLS-сертификатов X.509v3 включена")
                };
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
                if self.tabs.len() > 1 {
                    let _ = self.tabs.remove(self.active_tab);
                    if self.active_tab >= self.tabs.len() {
                        self.active_tab = self.tabs.len() - 1;
                    }
                    self.relayout_active_tab();
                    self.status_msg = String::from("Вкладка закрыта");
                } else {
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
        '┃'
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
    let html = match target.scheme {
        UrlScheme::About => {
            let bm = load_tsv_pairs(BOOKMARKS_PATH);
            let hi = load_tsv_pairs(HISTORY_PATH);
            huesos_web::builtin_about_html(&target.path, &bm, &hi)
        }
        UrlScheme::File => match fs::read(&target.path) {
            Ok(bytes) => {
                let txt = decode_text_body(&bytes, None);
                if target.path.to_ascii_lowercase().ends_with(".md") {
                    markdown_to_html(&txt)
                } else if target.path.to_ascii_lowercase().ends_with(".html")
                    || target.path.to_ascii_lowercase().ends_with(".htm")
                {
                    txt
                } else {
                    wrap_plain_text_as_html(&target.path, &txt)
                }
            }
            Err(e) => {
                cu::errln(&format!("surf: {}: {e}", target.path));
                return 1;
            }
        },
        UrlScheme::Http | UrlScheme::Https => {
            let trust = if target.scheme == UrlScheme::Https && !insecure_tls {
                load_trust_store()
            } else {
                None
            };
            match fetch_with_redirects(
                target,
                false,
                None,
                &mut cookies,
                insecure_tls,
                trust.as_ref(),
                8_000,
                4 * 1024 * 1024,
            ) {
                Ok(res) => decode_text_body(&res.body, Some(&res.content_type)),
                Err(e) => {
                    cu::errln(&format!("surf: {e}"));
                    return 1;
                }
            }
        }
    };

    let dom = parse_html(&html);
    let mut fstate = FormState::default();
    let rendered = layout_document(
        &dom,
        target,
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

    let mut app = SurfApp::new(cols, rows, reader_mode, show_images, insecure_tls);
    let mut stdin = io::stdin();
    app.event_loop(&mut screen, &mut stdin, start_url);

    let _ = screen.leave_fullscreen();
    0
}
