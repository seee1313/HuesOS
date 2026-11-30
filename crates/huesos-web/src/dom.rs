//! Bounded arena-backed HTML5 tokenizer, DOM tree builder, HTML entity decoder,
//! Markdown converter, and Reader-Mode article extractor.

use alloc::string::String;
use alloc::vec::Vec;

const MAX_DOM_NODES: usize = 24_576;
const MAX_OPEN_DEPTH: usize = 96;

/// Arena node inside [`DomDocument`].
#[derive(Clone, Debug)]
pub enum DomNodeKind {
    Document,
    Element {
        tag: String,
        attrs: Vec<(String, String)>,
    },
    Text(String),
}

/// Single node in the flat arena.
#[derive(Clone, Debug)]
pub struct DomNode {
    pub kind: DomNodeKind,
    pub parent: Option<usize>,
    pub children: Vec<usize>,
}

impl DomNode {
    /// Lowercase tag name if this node is an element.
    pub fn tag(&self) -> Option<&str> {
        match &self.kind {
            DomNodeKind::Element { tag, .. } => Some(tag.as_str()),
            _ => None,
        }
    }

    /// Case-insensitive attribute lookup on an element node.
    pub fn attr(&self, wanted: &str) -> Option<&str> {
        match &self.kind {
            DomNodeKind::Element { attrs, .. } => attrs
                .iter()
                .find(|(k, _)| k.eq_ignore_ascii_case(wanted))
                .map(|(_, v)| v.as_str()),
            _ => None,
        }
    }
}

/// Parsed HTML document stored in a flat node arena (no deep drop/recursion).
#[derive(Clone, Debug)]
pub struct DomDocument {
    pub nodes: Vec<DomNode>,
    pub root: usize,
    pub title: String,
    pub base_href: Option<String>,
    pub meta_refresh: Option<String>,
}

impl DomDocument {
    /// Collect concatenated plain text underneath `node_id` (bounded).
    pub fn inner_text(&self, start_id: usize) -> String {
        let mut out = String::new();
        let mut stack = Vec::new();
        stack.push(start_id);
        let mut steps = 0usize;
        while let Some(nid) = stack.pop() {
            steps += 1;
            if steps > MAX_DOM_NODES * 2 {
                break;
            }
            let Some(node) = self.nodes.get(nid) else {
                continue;
            };
            match &node.kind {
                DomNodeKind::Text(t) => out.push_str(t),
                DomNodeKind::Element { tag, .. } => {
                    if matches!(
                        tag.as_str(),
                        "script" | "style" | "noscript" | "template" | "head"
                    ) {
                        continue;
                    }
                    if tag == "br" {
                        out.push('\n');
                    }
                    for &child in node.children.iter().rev() {
                        stack.push(child);
                    }
                }
                DomNodeKind::Document => {
                    for &child in node.children.iter().rev() {
                        stack.push(child);
                    }
                }
            }
        }
        out
    }
}

fn is_void_element(tag: &str) -> bool {
    matches!(
        tag,
        "area"
            | "base"
            | "br"
            | "col"
            | "embed"
            | "hr"
            | "img"
            | "input"
            | "link"
            | "meta"
            | "param"
            | "source"
            | "track"
            | "wbr"
    )
}

fn auto_closes_previous(new_tag: &str, open_tag: &str) -> bool {
    match new_tag {
        "p" | "h1" | "h2" | "h3" | "h4" | "h5" | "h6" | "ul" | "ol" | "pre" | "blockquote"
        | "table" | "hr" | "div" | "section" | "article" | "header" | "footer" | "nav"
        | "aside" | "main" | "form" => open_tag == "p",
        "li" => open_tag == "li",
        "dt" | "dd" => matches!(open_tag, "dt" | "dd"),
        "tr" => matches!(open_tag, "tr" | "td" | "th"),
        "td" | "th" => matches!(open_tag, "td" | "th"),
        "option" => open_tag == "option",
        _ => false,
    }
}

/// Parse an HTML string into a [`DomDocument`].
pub fn parse_html(html: &str) -> DomDocument {
    let mut nodes = Vec::with_capacity(512);
    nodes.push(DomNode {
        kind: DomNodeKind::Document,
        parent: None,
        children: Vec::new(),
    });
    let root = 0usize;
    let mut open_stack: Vec<usize> = alloc::vec![root];
    let mut title = String::new();
    let mut base_href: Option<String> = None;
    let mut meta_refresh: Option<String> = None;

    let bytes = html.as_bytes();
    let mut pos = 0usize;

    while pos < bytes.len() && nodes.len() < MAX_DOM_NODES {
        if bytes[pos] == b'<' {
            // Comment `<!-- ... -->`
            if html[pos..].starts_with("<!--") {
                if let Some(end_rel) = html[pos + 4..].find("-->") {
                    pos += 4 + end_rel + 3;
                } else {
                    break;
                }
                continue;
            }
            // `<!DOCTYPE ...>` or `<![CDATA[...]]>`
            if html[pos..].starts_with("<![CDATA[") {
                let start = pos + 9;
                let end = html[start..]
                    .find("]]>")
                    .map(|r| start + r)
                    .unwrap_or(bytes.len());
                let text = &html[start..end];
                if !text.is_empty() {
                    let parent = *open_stack.last().unwrap_or(&root);
                    let id = nodes.len();
                    nodes.push(DomNode {
                        kind: DomNodeKind::Text(String::from(text)),
                        parent: Some(parent),
                        children: Vec::new(),
                    });
                    nodes[parent].children.push(id);
                }
                pos = (end + 3).min(bytes.len());
                continue;
            }
            if pos + 1 < bytes.len() && (bytes[pos + 1] == b'!' || bytes[pos + 1] == b'?') {
                if let Some(gt) = html[pos + 2..].find('>') {
                    pos += 2 + gt + 1;
                } else {
                    break;
                }
                continue;
            }

            // Closing tag `</tag>`
            if pos + 2 < bytes.len() && bytes[pos + 1] == b'/' {
                let Some(gt_rel) = html[pos + 2..].find('>') else {
                    break;
                };
                let raw_name = html[pos + 2..pos + 2 + gt_rel].trim();
                let close_tag = raw_name
                    .split_whitespace()
                    .next()
                    .unwrap_or("")
                    .to_ascii_lowercase();
                pos += 2 + gt_rel + 1;
                if !close_tag.is_empty() {
                    if let Some(found_idx) = open_stack[1..].iter().rposition(|&nid| {
                        nodes
                            .get(nid)
                            .and_then(DomNode::tag)
                            .is_some_and(|t| t == close_tag)
                    }) {
                        open_stack.truncate(found_idx + 1);
                    }
                }
                continue;
            }

            // Opening tag `<tag attr="val">`
            if pos + 1 < bytes.len() && bytes[pos + 1].is_ascii_alphabetic() {
                let (tag, attrs, self_closing, next_pos) = parse_open_tag(html, pos);
                pos = next_pos;

                if tag == "base" && base_href.is_none() {
                    if let Some((_, href)) =
                        attrs.iter().find(|(k, _)| k.eq_ignore_ascii_case("href"))
                    {
                        if !href.trim().is_empty() {
                            base_href = Some(href.clone());
                        }
                    }
                } else if tag == "meta" && meta_refresh.is_none() {
                    let is_refresh = attrs.iter().any(|(k, v)| {
                        k.eq_ignore_ascii_case("http-equiv") && v.eq_ignore_ascii_case("refresh")
                    });
                    if is_refresh {
                        if let Some((_, content)) = attrs
                            .iter()
                            .find(|(k, _)| k.eq_ignore_ascii_case("content"))
                        {
                            if let Some(u) = extract_meta_refresh_url(content) {
                                meta_refresh = Some(u);
                            }
                        }
                    }
                }

                // Raw text elements (`script`, `style`): skip directly to closing tag!
                if matches!(tag.as_str(), "script" | "style") {
                    if !self_closing {
                        pos = skip_raw_text_element(html, pos, &tag);
                    }
                    continue;
                }

                // Auto-close implicit siblings (`<p>`, `<li>`, `<td>`, etc.)
                while open_stack.len() > 1 {
                    let top_nid = *open_stack.last().unwrap_or(&root);
                    let Some(open_tag) = nodes.get(top_nid).and_then(DomNode::tag) else {
                        break;
                    };
                    if auto_closes_previous(&tag, open_tag) {
                        let _ = open_stack.pop();
                    } else {
                        break;
                    }
                }

                let parent = *open_stack.last().unwrap_or(&root);
                let id = nodes.len();
                let is_void = self_closing || is_void_element(&tag);
                let is_title = tag == "title";
                nodes.push(DomNode {
                    kind: DomNodeKind::Element { tag, attrs },
                    parent: Some(parent),
                    children: Vec::new(),
                });
                nodes[parent].children.push(id);

                if is_title && !is_void {
                    let (raw_title, after_title) = read_raw_until_close(html, pos, "title");
                    pos = after_title;
                    if title.is_empty() {
                        title = collapse_inline_whitespace(&decode_html_entities(raw_title));
                    }
                } else if !is_void && open_stack.len() < MAX_OPEN_DEPTH {
                    open_stack.push(id);
                }
                continue;
            }
        }

        // Plain text slice up to next `<` (scan raw bytes so multi-byte UTF-8
        // at `pos` never splits a codepoint at `pos + 1`).
        let next_lt = bytes[pos + 1..]
            .iter()
            .position(|&b| b == b'<')
            .map(|r| pos + 1 + r)
            .unwrap_or(bytes.len());
        let raw_slice = &html[pos..next_lt];
        pos = next_lt;
        let decoded = decode_html_entities(raw_slice);
        if !decoded.is_empty() {
            let parent = *open_stack.last().unwrap_or(&root);
            let id = nodes.len();
            nodes.push(DomNode {
                kind: DomNodeKind::Text(decoded),
                parent: Some(parent),
                children: Vec::new(),
            });
            nodes[parent].children.push(id);
        }
    }

    DomDocument {
        nodes,
        root,
        title,
        base_href,
        meta_refresh,
    }
}

fn parse_open_tag(html: &str, start_lt: usize) -> (String, Vec<(String, String)>, bool, usize) {
    let bytes = html.as_bytes();
    let mut i = start_lt + 1;
    let name_start = i;
    while i < bytes.len() && !bytes[i].is_ascii_whitespace() && bytes[i] != b'>' && bytes[i] != b'/'
    {
        i += 1;
    }
    let tag = html[name_start..i].to_ascii_lowercase();
    let mut attrs = Vec::new();
    let mut self_closing = false;

    while i < bytes.len() {
        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        if i >= bytes.len() {
            break;
        }
        if bytes[i] == b'>' {
            i += 1;
            break;
        }
        if bytes[i] == b'/' {
            self_closing = true;
            i += 1;
            if i < bytes.len() && bytes[i] == b'>' {
                i += 1;
                break;
            }
            continue;
        }

        let attr_start = i;
        while i < bytes.len()
            && !bytes[i].is_ascii_whitespace()
            && bytes[i] != b'='
            && bytes[i] != b'>'
            && bytes[i] != b'/'
        {
            i += 1;
        }
        let attr_name = html[attr_start..i].to_ascii_lowercase();
        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        let mut attr_val = String::new();
        if i < bytes.len() && bytes[i] == b'=' {
            i += 1;
            while i < bytes.len() && bytes[i].is_ascii_whitespace() {
                i += 1;
            }
            if i < bytes.len() && (bytes[i] == b'"' || bytes[i] == b'\'') {
                let quote = bytes[i];
                i += 1;
                let val_start = i;
                while i < bytes.len() && bytes[i] != quote {
                    i += 1;
                }
                attr_val = decode_html_entities(&html[val_start..i]);
                if i < bytes.len() && bytes[i] == quote {
                    i += 1;
                }
            } else {
                let val_start = i;
                while i < bytes.len() && !bytes[i].is_ascii_whitespace() && bytes[i] != b'>' {
                    i += 1;
                }
                attr_val = decode_html_entities(&html[val_start..i]);
            }
        }
        if !attr_name.is_empty() && attrs.len() < 32 {
            attrs.push((attr_name, attr_val));
        }
    }

    (tag, attrs, self_closing, i)
}

fn skip_raw_text_element(html: &str, start: usize, tag: &str) -> usize {
    let (_, after) = read_raw_until_close(html, start, tag);
    after
}

fn read_raw_until_close<'a>(html: &'a str, start: usize, tag: &str) -> (&'a str, usize) {
    let bytes = html.as_bytes();
    let tbytes = tag.as_bytes();
    let mut i = start;
    while i + 2 + tbytes.len() <= bytes.len() {
        if bytes[i] == b'<' && bytes[i + 1] == b'/' {
            let cand = &bytes[i + 2..i + 2 + tbytes.len()];
            let matches_tag = cand
                .iter()
                .zip(tbytes.iter())
                .all(|(a, b)| a.eq_ignore_ascii_case(b));
            let after_idx = i + 2 + tbytes.len();
            let boundary = after_idx >= bytes.len()
                || bytes[after_idx] == b'>'
                || bytes[after_idx].is_ascii_whitespace();
            if matches_tag && boundary {
                let content = &html[start..i];
                let end_gt = html[after_idx..]
                    .find('>')
                    .map(|r| after_idx + r + 1)
                    .unwrap_or(bytes.len());
                return (content, end_gt);
            }
        }
        i += 1;
    }
    (&html[start..], bytes.len())
}

fn extract_meta_refresh_url(content: &str) -> Option<String> {
    let lower = content.to_ascii_lowercase();
    let idx = lower.find("url=")?;
    let raw = content[idx + 4..].trim().trim_matches(['\'', '"']);
    if raw.is_empty() {
        None
    } else {
        Some(String::from(raw))
    }
}

/// Collapse runs of ASCII whitespace into single spaces and trim ends.
pub fn collapse_inline_whitespace(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut prev_space = true;
    for ch in s.chars() {
        if ch.is_ascii_whitespace() {
            if !prev_space {
                out.push(' ');
                prev_space = true;
            }
        } else {
            out.push(ch);
            prev_space = false;
        }
    }
    if out.ends_with(' ') {
        let _ = out.pop();
    }
    out
}

/// Decode HTML5 named and numeric (`&#...;` / `&#x...;`) character references.
pub fn decode_html_entities(input: &str) -> String {
    if !input.contains('&') {
        return String::from(input);
    }
    let mut out = String::with_capacity(input.len());
    let bytes = input.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'&' {
            let max_scan = (i + 16).min(bytes.len());
            if let Some(semi_rel) = bytes[i + 1..max_scan].iter().position(|&b| b == b';') {
                let ent = &input[i + 1..i + 1 + semi_rel];
                if let Some(decoded) = resolve_entity(ent) {
                    out.push_str(decoded);
                    i += 1 + semi_rel + 1;
                    continue;
                }
                if let Some(ch) = resolve_numeric_entity(ent) {
                    out.push(ch);
                    i += 1 + semi_rel + 1;
                    continue;
                }
            }
        }
        let Some(ch) = input[i..].chars().next() else {
            break;
        };
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

fn resolve_numeric_entity(ent: &str) -> Option<char> {
    let rest = ent.strip_prefix('#')?;
    let code = if let Some(hex) = rest.strip_prefix('x').or_else(|| rest.strip_prefix('X')) {
        u32::from_str_radix(hex, 16).ok()?
    } else {
        rest.parse::<u32>().ok()?
    };
    // Common Windows-1252 C1 references in HTML5
    match code {
        0 => Some('\u{FFFD}'),
        0x80 => Some('€'),
        0x85 => Some('…'),
        0x91 => Some('‘'),
        0x92 => Some('’'),
        0x93 => Some('“'),
        0x94 => Some('”'),
        0x95 => Some('•'),
        0x96 => Some('–'),
        0x97 => Some('—'),
        0x99 => Some('™'),
        _ => char::from_u32(code),
    }
}

fn resolve_entity(ent: &str) -> Option<&'static str> {
    match ent {
        "amp" | "AMP" => Some("&"),
        "lt" | "LT" => Some("<"),
        "gt" | "GT" => Some(">"),
        "quot" | "QUOT" => Some("\""),
        "apos" | "#39" => Some("'"),
        "nbsp" | "NBSP" => Some(" "),
        "ndash" => Some("–"),
        "mdash" => Some("—"),
        "laquo" => Some("«"),
        "raquo" => Some("»"),
        "ldquo" | "bdquo" => Some("“"),
        "rdquo" => Some("”"),
        "lsquo" | "sbquo" => Some("‘"),
        "rsquo" => Some("’"),
        "hellip" => Some("…"),
        "bull" => Some("•"),
        "middot" => Some("·"),
        "copy" | "COPY" => Some("©"),
        "reg" | "REG" => Some("®"),
        "trade" | "TRADE" => Some("™"),
        "deg" => Some("°"),
        "plusmn" => Some("±"),
        "times" => Some("×"),
        "divide" => Some("÷"),
        "euro" => Some("€"),
        "pound" => Some("£"),
        "yen" => Some("¥"),
        "cent" => Some("¢"),
        "sect" => Some("§"),
        "para" => Some("¶"),
        "numero" => Some("№"),
        "larr" => Some("←"),
        "uarr" => Some("↑"),
        "rarr" => Some("→"),
        "darr" => Some("↓"),
        "check" | "checkmark" => Some("✓"),
        "cross" => Some("✗"),
        "starf" => Some("★"),
        "star" => Some("☆"),
        "ensp" | "emsp" | "thinsp" => Some(" "),
        "shy" => Some(""),
        _ => None,
    }
}

// ============================================================================
// Reader Mode Extraction & Markdown Support
// ============================================================================

/// Returns `true` if `node` is hidden via HTML `hidden` / `aria-hidden="true"` /
/// `style="display:none"`.
pub fn is_hidden_element(node: &DomNode) -> bool {
    if node.attr("hidden").is_some() {
        return true;
    }
    if let Some(style) = node.attr("style") {
        let compact: String = style
            .chars()
            .filter(|c| !c.is_ascii_whitespace())
            .map(|c| c.to_ascii_lowercase())
            .collect();
        if compact.contains("display:none") || compact.contains("visibility:hidden") {
            return true;
        }
    }
    false
}

/// Returns `true` if `node` represents navigation/chrome clutter pruned in Reader Mode.
pub fn is_reader_clutter(node: &DomNode) -> bool {
    let Some(tag) = node.tag() else {
        return false;
    };
    if matches!(
        tag,
        "nav" | "footer" | "aside" | "menu" | "dialog" | "noscript" | "iframe" | "svg"
    ) {
        return true;
    }
    if let Some(role) = node.attr("role") {
        if matches!(
            role.trim().to_ascii_lowercase().as_str(),
            "navigation" | "banner" | "contentinfo" | "complementary" | "search" | "menubar"
        ) {
            return true;
        }
    }
    let mut hint = String::new();
    if let Some(id) = node.attr("id") {
        hint.push_str(&id.to_ascii_lowercase());
        hint.push(' ');
    }
    if let Some(cls) = node.attr("class") {
        hint.push_str(&cls.to_ascii_lowercase());
    }
    const CLUTTER_TOKENS: &[&str] = &[
        "navbar",
        "nav-bar",
        "sidebar",
        "side-bar",
        "footer",
        "breadcrumb",
        "cookie",
        "gdpr",
        "consent",
        "share-",
        "social-",
        "newsletter",
        "popup",
        "promo",
        "advert",
        "sponsor",
        "mw-navigation",
        "mw-panel",
        "catlinks",
        "navbox",
    ];
    CLUTTER_TOKENS.iter().any(|tok| hint.contains(tok))
}

/// Select the best main-content root node for Reader Mode (`r`).
pub fn select_reader_root(doc: &DomDocument) -> usize {
    let mut best_node = doc.root;
    let mut best_score = 0i64;

    for (nid, node) in doc.nodes.iter().enumerate() {
        let Some(tag) = node.tag() else {
            continue;
        };
        if !matches!(tag, "article" | "main" | "section" | "div" | "body") {
            continue;
        }
        if is_hidden_element(node) || is_reader_clutter(node) {
            continue;
        }

        let mut tag_bonus = match tag {
            "article" => 450i64,
            "main" => 350i64,
            _ => 0i64,
        };
        if let Some(role) = node.attr("role") {
            if role.eq_ignore_ascii_case("main") || role.eq_ignore_ascii_case("article") {
                tag_bonus += 350;
            }
        }
        for attr_name in ["id", "class"] {
            if let Some(val) = node.attr(attr_name) {
                let lv = val.to_ascii_lowercase();
                if lv.contains("article")
                    || lv.contains("content")
                    || lv.contains("post")
                    || lv.contains("entry")
                    || lv.contains("story")
                    || lv.contains("mw-body-content")
                {
                    tag_bonus += 220;
                }
            }
        }

        let (prose_chars, punct_hits, link_chars) = score_subtree_prose(doc, nid);
        if prose_chars < 120 && tag != "article" && tag != "main" {
            continue;
        }
        let score =
            tag_bonus + prose_chars as i64 + (punct_hits as i64 * 24) - (link_chars as i64 / 2);
        if score > best_score {
            best_score = score;
            best_node = nid;
        }
    }

    best_node
}

fn score_subtree_prose(doc: &DomDocument, root_id: usize) -> (usize, usize, usize) {
    let mut prose_chars = 0usize;
    let mut punct_hits = 0usize;
    let mut link_chars = 0usize;

    let mut stack: Vec<(usize, bool, bool)> = Vec::new();
    stack.push((root_id, false, false));
    let mut steps = 0usize;

    while let Some((nid, in_prose, in_link)) = stack.pop() {
        steps += 1;
        if steps > 4096 {
            break;
        }
        let Some(node) = doc.nodes.get(nid) else {
            continue;
        };
        match &node.kind {
            DomNodeKind::Text(t) => {
                let trimmed = t.trim();
                let len = trimmed.chars().count();
                if in_link {
                    link_chars += len;
                } else if in_prose && len > 0 {
                    prose_chars += len;
                    punct_hits += trimmed
                        .chars()
                        .filter(|c| matches!(c, '.' | ',' | '!' | '?' | ';' | '—'))
                        .count();
                }
            }
            DomNodeKind::Element { tag, .. } => {
                if matches!(tag.as_str(), "script" | "style" | "noscript" | "head")
                    || is_hidden_element(node)
                    || is_reader_clutter(node)
                {
                    continue;
                }
                let next_prose = in_prose
                    || matches!(
                        tag.as_str(),
                        "p" | "blockquote" | "pre" | "article" | "td" | "li"
                    );
                let next_link = in_link || tag == "a";
                for &ch in node.children.iter().rev() {
                    stack.push((ch, next_prose, next_link));
                }
            }
            DomNodeKind::Document => {
                for &ch in node.children.iter().rev() {
                    stack.push((ch, in_prose, in_link));
                }
            }
        }
    }

    (prose_chars, punct_hits, link_chars)
}

/// Convert simple Markdown (`.md`) text into HTML so `surf README.md` renders richly.
pub fn markdown_to_html(md: &str) -> String {
    let mut html = String::from("<!DOCTYPE html><html><body><article>");
    let mut in_code = false;
    let mut in_list = false;
    for line in md.lines() {
        if line.trim_start().starts_with("```") {
            if in_list {
                html.push_str("</ul>");
                in_list = false;
            }
            if in_code {
                html.push_str("</code></pre>");
                in_code = false;
            } else {
                html.push_str("<pre><code>");
                in_code = true;
            }
            continue;
        }
        if in_code {
            push_escaped(&mut html, line);
            html.push('\n');
            continue;
        }
        let trimmed = line.trim();
        if trimmed.is_empty() {
            if in_list {
                html.push_str("</ul>");
                in_list = false;
            }
            continue;
        }
        if trimmed == "---" || trimmed == "***" {
            if in_list {
                html.push_str("</ul>");
                in_list = false;
            }
            html.push_str("<hr>");
            continue;
        }
        let hashes = trimmed.chars().take_while(|&c| c == '#').count();
        if (1..=6).contains(&hashes) && trimmed[hashes..].starts_with(' ') {
            if in_list {
                html.push_str("</ul>");
                in_list = false;
            }
            html.push_str(&alloc::format!("<h{hashes}>"));
            push_md_inline(&mut html, trimmed[hashes + 1..].trim());
            html.push_str(&alloc::format!("</h{hashes}>"));
            continue;
        }
        if let Some(item) = trimmed
            .strip_prefix("- ")
            .or_else(|| trimmed.strip_prefix("* "))
        {
            if !in_list {
                html.push_str("<ul>");
                in_list = true;
            }
            html.push_str("<li>");
            push_md_inline(&mut html, item);
            html.push_str("</li>");
            continue;
        }
        if let Some(quote) = trimmed.strip_prefix("> ") {
            if in_list {
                html.push_str("</ul>");
                in_list = false;
            }
            html.push_str("<blockquote>");
            push_md_inline(&mut html, quote);
            html.push_str("</blockquote>");
            continue;
        }
        html.push_str("<p>");
        push_md_inline(&mut html, trimmed);
        html.push_str("</p>");
    }
    if in_list {
        html.push_str("</ul>");
    }
    if in_code {
        html.push_str("</code></pre>");
    }
    html.push_str("</article></body></html>");
    html
}

fn push_escaped(out: &mut String, s: &str) {
    for ch in s.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            _ => out.push(ch),
        }
    }
}

fn push_md_inline(out: &mut String, s: &str) {
    let mut rest = s;
    while !rest.is_empty() {
        if let Some(after_tick) = rest.strip_prefix('`') {
            if let Some(end) = after_tick.find('`') {
                out.push_str("<code>");
                push_escaped(out, &after_tick[..end]);
                out.push_str("</code>");
                rest = &after_tick[end + 1..];
                continue;
            }
        }
        if let Some(after_lb) = rest.strip_prefix('[') {
            if let Some(rb) = after_lb.find("](") {
                let label = &after_lb[..rb];
                let after_paren = &after_lb[rb + 2..];
                if let Some(rp) = after_paren.find(')') {
                    let href = &after_paren[..rp];
                    out.push_str("<a href=\"");
                    push_escaped(out, href);
                    out.push_str("\">");
                    push_escaped(out, label);
                    out.push_str("</a>");
                    rest = &after_paren[rp + 1..];
                    continue;
                }
            }
        }
        let Some(ch) = rest.chars().next() else {
            break;
        };
        push_escaped(out, &rest[..ch.len_utf8()]);
        rest = &rest[ch.len_utf8()..];
    }
}
