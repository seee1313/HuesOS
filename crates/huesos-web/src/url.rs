//! URL parsing, relative reference resolution, omnibox heuristics, and
//! `application/x-www-form-urlencoded` percent-encoding.

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

/// Supported URL schemes in the HuesOS `surf` TUI browser.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum UrlScheme {
    Http,
    Https,
    File,
    About,
}

/// Normalized parsed URL.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct WebUrl {
    pub scheme: UrlScheme,
    pub host: String,
    pub port: u16,
    /// Path + optional `?query` (always starts with `/` for HTTP(S)/File, or page name for `about:`).
    pub path: String,
    pub fragment: Option<String>,
}

impl WebUrl {
    /// Built-in `about:home` start page.
    pub fn about_home() -> Self {
        Self {
            scheme: UrlScheme::About,
            host: String::new(),
            port: 0,
            path: String::from("home"),
            fragment: None,
        }
    }

    /// Built-in `about:<name>` page.
    pub fn about(name: &str) -> Self {
        Self {
            scheme: UrlScheme::About,
            host: String::new(),
            port: 0,
            path: String::from(name.trim()),
            fragment: None,
        }
    }

    /// Format the canonical URL string for the address bar, history, and bookmarks.
    pub fn as_string(&self) -> String {
        let frag_suffix = match &self.fragment {
            Some(f) if !f.is_empty() => format!("#{f}"),
            _ => String::new(),
        };
        match self.scheme {
            UrlScheme::About => format!("about:{}{}", self.path, frag_suffix),
            UrlScheme::File => format!("file://{}{}", self.path, frag_suffix),
            UrlScheme::Http => {
                if self.port == 80 || self.port == 0 {
                    format!("http://{}{}{}", self.host, self.path, frag_suffix)
                } else {
                    format!(
                        "http://{}:{}{}{}",
                        self.host, self.port, self.path, frag_suffix
                    )
                }
            }
            UrlScheme::Https => {
                if self.port == 443 || self.port == 0 {
                    format!("https://{}{}{}", self.host, self.path, frag_suffix)
                } else {
                    format!(
                        "https://{}:{}{}{}",
                        self.host, self.port, self.path, frag_suffix
                    )
                }
            }
        }
    }

    /// Return a copy without `#fragment` (used as network request identity).
    pub fn without_fragment(&self) -> Self {
        let mut copy = self.clone();
        copy.fragment = None;
        copy
    }

    /// Suggested filename when saving this URL to disk.
    pub fn suggested_filename(&self) -> String {
        if self.scheme == UrlScheme::About {
            return format!("{}.html", self.path);
        }
        let path_only = self.path.split('?').next().unwrap_or("/");
        let tail = path_only.rsplit('/').next().unwrap_or("");
        let clean: String = tail
            .chars()
            .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_'))
            .collect();
        if clean.is_empty() {
            if self.host.is_empty() {
                String::from("page.html")
            } else {
                format!("{}.html", self.host.replace(':', "_"))
            }
        } else if !clean.contains('.') {
            format!("{clean}.html")
        } else {
            clean
        }
    }
}

fn split_fragment(raw: &str) -> (&str, Option<String>) {
    match raw.split_once('#') {
        Some((before, frag)) => (before, Some(String::from(frag))),
        None => (raw, None),
    }
}

fn is_private_or_local_host(host: &str) -> bool {
    let h = host.split(':').next().unwrap_or(host);
    if h.eq_ignore_ascii_case("localhost") || h.ends_with(".local") || h.ends_with(".lan") {
        return true;
    }
    let mut parts = [0u16; 4];
    let mut idx = 0usize;
    for seg in h.split('.') {
        if idx >= 4 {
            return false;
        }
        let Ok(v) = seg.parse::<u16>() else {
            return false;
        };
        if v > 255 {
            return false;
        }
        parts[idx] = v;
        idx += 1;
    }
    if idx != 4 {
        return false;
    }
    parts[0] == 10
        || parts[0] == 127
        || (parts[0] == 192 && parts[1] == 168)
        || (parts[0] == 172 && (16..=31).contains(&parts[1]))
}

/// Parse an explicit URL (`http://`, `https://`, `file://`, `about:`).
pub fn parse_url(raw: &str) -> Result<WebUrl, &'static str> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("empty URL");
    }
    let (no_frag, fragment) = split_fragment(trimmed);

    if let Some(rest) = no_frag.strip_prefix("about:") {
        let page = if rest.trim().is_empty() {
            "home"
        } else {
            rest.trim()
        };
        return Ok(WebUrl {
            scheme: UrlScheme::About,
            host: String::new(),
            port: 0,
            path: String::from(page),
            fragment,
        });
    }

    if let Some(rest) = no_frag.strip_prefix("file://") {
        let p = if rest.starts_with('/') {
            String::from(rest)
        } else {
            format!("/{rest}")
        };
        return Ok(WebUrl {
            scheme: UrlScheme::File,
            host: String::new(),
            port: 0,
            path: p,
            fragment,
        });
    }

    let (scheme, default_port, rest) = if let Some(r) = no_frag.strip_prefix("https://") {
        (UrlScheme::Https, 443u16, r)
    } else if let Some(r) = no_frag.strip_prefix("http://") {
        (UrlScheme::Http, 80u16, r)
    } else {
        return Err("unsupported URL scheme");
    };

    let (authority, path) = match rest.find(|c| c == '/' || c == '?') {
        Some(idx) => {
            if rest.as_bytes()[idx] == b'?' {
                (&rest[..idx], format!("/{}", &rest[idx..]))
            } else {
                (&rest[..idx], String::from(&rest[idx..]))
            }
        }
        None => (rest, String::from("/")),
    };

    // Strip optional userinfo@
    let host_port = match authority.rsplit_once('@') {
        Some((_, hp)) => hp,
        None => authority,
    };
    if host_port.is_empty() {
        return Err("empty host in URL");
    }

    let (host, port) = if let Some((h, p_str)) = host_port.rsplit_once(':') {
        let p = p_str.parse::<u16>().map_err(|_| "invalid port")?;
        (h, p)
    } else {
        (host_port, default_port)
    };
    if host.is_empty() {
        return Err("empty host in URL");
    }

    let parsed = WebUrl {
        scheme,
        host: host.to_ascii_lowercase(),
        port,
        path,
        fragment,
    };
    Ok(unwrap_search_redirect(parsed))
}

/// Unwrap DuckDuckGo HTML redirect links (`/l/?uddg=https%3A%2F%2F...`) directly
/// to the destination URL so search results open in a single hop.
pub fn unwrap_search_redirect(url: WebUrl) -> WebUrl {
    if (url.host == "duckduckgo.com" || url.host.ends_with(".duckduckgo.com"))
        && (url.path.starts_with("/l/?") || url.path.starts_with("/l?"))
    {
        if let Some((_, query)) = url.path.split_once('?') {
            for pair in query.split('&') {
                if let Some((k, v)) = pair.split_once('=') {
                    if k == "uddg" {
                        let decoded = percent_decode(v);
                        if let Ok(inner) = parse_url(&decoded) {
                            return inner;
                        }
                    }
                }
            }
        }
    }
    url
}

/// Parse user input from the omnibox or CLI argument:
/// - `about:*`, `http://*`, `https://*`, `file://*` -> parsed directly
/// - `/path/to/file` or `./file` -> `file://`
/// - `192.168.1.1` or `localhost:8080` -> `http://...`
/// - `example.com` or `habr.com/ru` -> `https://...`
/// - anything else (with spaces or no domain dot) -> DuckDuckGo HTML Lite search
pub fn parse_omnibox(input: &str) -> WebUrl {
    let trimmed = input.trim();
    if trimmed.is_empty() {
        return WebUrl::about_home();
    }
    if trimmed.starts_with("about:")
        || trimmed.starts_with("http://")
        || trimmed.starts_with("https://")
        || trimmed.starts_with("file://")
    {
        if let Ok(u) = parse_url(trimmed) {
            return u;
        }
    }
    if trimmed.starts_with('/') {
        return WebUrl {
            scheme: UrlScheme::File,
            host: String::new(),
            port: 0,
            path: String::from(trimmed),
            fragment: None,
        };
    }
    if !trimmed.contains(char::is_whitespace) {
        let host_part = trimmed.split('/').next().unwrap_or(trimmed);
        let bare_host = host_part.split(':').next().unwrap_or(host_part);
        let has_port = host_part
            .rsplit_once(':')
            .is_some_and(|(_, p)| p.parse::<u16>().is_ok());
        if is_private_or_local_host(bare_host) || (has_port && !bare_host.is_empty()) {
            if let Ok(u) = parse_url(&format!("http://{trimmed}")) {
                return u;
            }
        }
        if bare_host.contains('.') && !bare_host.starts_with('.') && !bare_host.ends_with('.') {
            if let Ok(u) = parse_url(&format!("https://{trimmed}")) {
                return u;
            }
        }
    }
    search_query_url(trimmed)
}

/// Construct a DuckDuckGo HTML Lite search URL for `query`.
pub fn search_query_url(query: &str) -> WebUrl {
    let encoded = percent_encode_form(query.trim());
    WebUrl {
        scheme: UrlScheme::Https,
        host: String::from("html.duckduckgo.com"),
        port: 443,
        path: format!("/html/?q={encoded}"),
        fragment: None,
    }
}

/// Normalize `.` and `..` segments inside an absolute URL path.
fn normalize_url_path(path: &str) -> String {
    let (dir_part, query_opt) = match path.split_once('?') {
        Some((p, q)) => (p, Some(q)),
        None => (path, None),
    };
    let trailing_slash = dir_part.len() > 1 && dir_part.ends_with('/');
    let mut stack: Vec<&str> = Vec::new();
    for seg in dir_part.split('/') {
        if seg.is_empty() || seg == "." {
            continue;
        }
        if seg == ".." {
            let _ = stack.pop();
        } else {
            stack.push(seg);
        }
    }
    let mut out = String::from("/");
    out.push_str(&stack.join("/"));
    if trailing_slash && !out.ends_with('/') {
        out.push('/');
    }
    if let Some(q) = query_opt {
        out.push('?');
        out.push_str(q);
    }
    out
}

/// Resolve a relative or absolute `href` against `base`.
pub fn resolve_url(base: &WebUrl, href: &str) -> Option<WebUrl> {
    let trimmed = href.trim();
    if trimmed.is_empty() {
        return Some(base.clone());
    }
    // Reject non-navigable pseudo-schemes
    let lower_prefix: String = trimmed
        .chars()
        .take(16)
        .collect::<String>()
        .to_ascii_lowercase();
    if lower_prefix.starts_with("javascript:")
        || lower_prefix.starts_with("mailto:")
        || lower_prefix.starts_with("tel:")
        || lower_prefix.starts_with("data:")
    {
        return None;
    }

    if trimmed.starts_with("http://")
        || trimmed.starts_with("https://")
        || trimmed.starts_with("file://")
        || trimmed.starts_with("about:")
    {
        return parse_url(trimmed).ok();
    }

    if let Some(schemeless) = trimmed.strip_prefix("//") {
        let prefix = match base.scheme {
            UrlScheme::Http => "http://",
            _ => "https://",
        };
        return parse_url(&format!("{prefix}{schemeless}")).ok();
    }

    if let Some(frag) = trimmed.strip_prefix('#') {
        let mut next = base.clone();
        next.fragment = Some(String::from(frag));
        return Some(next);
    }

    if base.scheme == UrlScheme::About {
        return parse_url(trimmed).ok();
    }

    let (rel_no_frag, fragment) = split_fragment(trimmed);
    let combined_path = if rel_no_frag.starts_with('/') {
        normalize_url_path(rel_no_frag)
    } else if rel_no_frag.starts_with('?') {
        let base_no_q = base.path.split('?').next().unwrap_or("/");
        format!("{base_no_q}{rel_no_frag}")
    } else {
        let base_no_q = base.path.split('?').next().unwrap_or("/");
        let dir = match base_no_q.rfind('/') {
            Some(idx) => &base_no_q[..=idx],
            None => "/",
        };
        normalize_url_path(&format!("{dir}{rel_no_frag}"))
    };

    let resolved = WebUrl {
        scheme: base.scheme,
        host: base.host.clone(),
        port: base.port,
        path: combined_path,
        fragment,
    };
    Some(unwrap_search_redirect(resolved))
}

/// Encode `s` using `application/x-www-form-urlencoded` rules (`' '` -> `'+'`).
pub fn percent_encode_form(s: &str) -> String {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    let mut out = String::with_capacity(s.len());
    for &b in s.as_bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(char::from(b));
        } else if b == b' ' {
            out.push('+');
        } else {
            out.push('%');
            out.push(char::from(HEX[usize::from(b >> 4)]));
            out.push(char::from(HEX[usize::from(b & 0x0F)]));
        }
    }
    out
}

/// Decode a percent-encoded query/URL component (`'+'` -> `' '`).
pub fn percent_decode(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out: Vec<u8> = Vec::with_capacity(bytes.len());
    let mut i = 0usize;
    while i < bytes.len() {
        match bytes[i] {
            b'+' => {
                out.push(b' ');
                i += 1;
            }
            b'%' if i + 2 < bytes.len() => {
                let hi = hex_val(bytes[i + 1]);
                let lo = hex_val(bytes[i + 2]);
                if let (Some(h), Some(l)) = (hi, lo) {
                    out.push((h << 4) | l);
                    i += 3;
                } else {
                    out.push(bytes[i]);
                    i += 1;
                }
            }
            b => {
                out.push(b);
                i += 1;
            }
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}
