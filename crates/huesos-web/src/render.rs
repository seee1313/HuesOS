//! Document layout engine: HTML DOM -> styled wrapped lines, box-drawing grid
//! tables, interactive `<form>` controls, inline TrueColor `▀` images, anchor
//! targets, and prefix-free Vimium/Chawan link hints.

use alloc::format;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

use crate::dom::{
    collapse_inline_whitespace, is_hidden_element, is_reader_clutter, select_reader_root,
    DomDocument, DomNode, DomNodeKind,
};
use crate::image::HalfBlockImage;
use crate::url::{percent_encode_form, resolve_url, WebUrl};

// Palette tuned to HuesOS `#0B0E14` obsidian terminal
pub const COL_TEXT: (u8, u8, u8) = (214, 226, 244);
pub const COL_MUTED: (u8, u8, u8) = (124, 144, 174);
pub const COL_H1: (u8, u8, u8) = (105, 240, 190);
pub const COL_H2: (u8, u8, u8) = (95, 222, 245);
pub const COL_H3: (u8, u8, u8) = (250, 202, 96);
pub const COL_H4: (u8, u8, u8) = (198, 146, 252);
pub const COL_LINK: (u8, u8, u8) = (108, 184, 255);
pub const COL_CODE_FG: (u8, u8, u8) = (156, 234, 208);
pub const COL_CODE_BG: (u8, u8, u8) = (20, 27, 40);
pub const COL_QUOTE: (u8, u8, u8) = (166, 188, 218);
pub const COL_BORDER: (u8, u8, u8) = (64, 88, 124);
pub const COL_INPUT_FG: (u8, u8, u8) = (235, 244, 255);
pub const COL_INPUT_BG: (u8, u8, u8) = (26, 38, 58);
pub const COL_BTN_FG: (u8, u8, u8) = (14, 20, 30);
pub const COL_BTN_BG: (u8, u8, u8) = (95, 225, 185);
pub const COL_IMG_TAG: (u8, u8, u8) = (242, 178, 102);

/// Styled inline span inside a rendered text line.
#[derive(Clone, Debug)]
pub struct StyledSpan {
    pub text: String,
    pub fg: (u8, u8, u8),
    pub bg: Option<(u8, u8, u8)>,
    pub bold: bool,
    pub dim: bool,
    pub item_id: Option<usize>,
}

/// One visual row in the rendered viewport.
#[derive(Clone, Debug)]
pub enum RenderedLine {
    Text(Vec<StyledSpan>),
    ImageRow {
        indent: usize,
        cells: Vec<crate::image::HalfBlockCell>,
        item_id: Option<usize>,
    },
}

impl RenderedLine {
    /// Extract plain unstyled text for search (`/`) and `--dump` mode.
    pub fn plain_text(&self) -> String {
        match self {
            Self::Text(spans) => {
                let mut s = String::new();
                for sp in spans {
                    s.push_str(&sp.text);
                }
                s
            }
            Self::ImageRow { .. } => String::new(),
        }
    }

    /// First interactive item ID referenced on this line, if any.
    pub fn first_item(&self) -> Option<usize> {
        match self {
            Self::Text(spans) => spans.iter().find_map(|s| s.item_id),
            Self::ImageRow { item_id, .. } => *item_id,
        }
    }

    /// Exact interactive item ID under 0-based character column `col_0` on this line.
    pub fn item_at_col(&self, col_0: usize) -> Option<usize> {
        match self {
            Self::Text(spans) => {
                let mut cur = 0usize;
                for sp in spans {
                    let w = sp.text.chars().count();
                    if col_0 >= cur && col_0 < cur + w {
                        return sp.item_id;
                    }
                    cur += w;
                }
                None
            }
            Self::ImageRow {
                indent,
                cells,
                item_id,
            } => {
                if col_0 >= *indent && col_0 < *indent + cells.len() {
                    *item_id
                } else {
                    None
                }
            }
        }
    }
}

/// Form container metadata extracted from `<form>`.
#[derive(Clone, Debug)]
pub struct FormSpec {
    pub action: WebUrl,
    pub is_post: bool,
    pub hidden: Vec<(String, String)>,
}

/// Interactive element kind navigable via `Tab` / `[` / `]` / `f` hints.
#[derive(Clone, Debug)]
pub enum InteractiveKind {
    Link {
        target: WebUrl,
    },
    Image {
        src: WebUrl,
        alt: String,
    },
    TextInput {
        form_id: usize,
        name: String,
        password: bool,
        placeholder: String,
    },
    Checkbox {
        form_id: usize,
        name: String,
        value: String,
    },
    Radio {
        form_id: usize,
        name: String,
        value: String,
    },
    Select {
        form_id: usize,
        name: String,
        options: Vec<(String, String)>,
    },
    Submit {
        form_id: usize,
        name: Option<String>,
        value: String,
    },
}

/// Interactive element positioned inside [`RenderedDocument`].
#[derive(Clone, Debug)]
pub struct InteractiveItem {
    pub id: usize,
    pub line: usize,
    pub col: usize,
    pub label: String,
    pub kind: InteractiveKind,
}

/// Mutable form widget state preserved across re-layouts of the same page.
#[derive(Clone, Debug, Default)]
pub struct FormState {
    /// Keyed by `(form_id, control_ordinal)` -> current string/bool/index state.
    pub text_values: Vec<((usize, String), String)>,
    pub checked_boxes: Vec<((usize, String, String), bool)>,
    pub select_indices: Vec<((usize, String), usize)>,
}

impl FormState {
    pub fn get_text(&self, form_id: usize, name: &str, default: &str) -> String {
        self.text_values
            .iter()
            .find(|((fid, n), _)| *fid == form_id && n == name)
            .map(|(_, v)| v.clone())
            .unwrap_or_else(|| String::from(default))
    }

    pub fn set_text(&mut self, form_id: usize, name: &str, val: String) {
        if let Some((_, slot)) = self
            .text_values
            .iter_mut()
            .find(|((fid, n), _)| *fid == form_id && n == name)
        {
            *slot = val;
        } else {
            self.text_values.push(((form_id, String::from(name)), val));
        }
    }

    pub fn is_checked(&self, form_id: usize, name: &str, value: &str, default: bool) -> bool {
        self.checked_boxes
            .iter()
            .find(|((fid, n, v), _)| *fid == form_id && n == name && v == value)
            .map(|(_, c)| *c)
            .unwrap_or(default)
    }

    pub fn toggle_checkbox(&mut self, form_id: usize, name: &str, value: &str, current: bool) {
        if let Some((_, slot)) = self
            .checked_boxes
            .iter_mut()
            .find(|((fid, n, v), _)| *fid == form_id && n == name && v == value)
        {
            *slot = !current;
        } else {
            self.checked_boxes
                .push(((form_id, String::from(name), String::from(value)), !current));
        }
    }

    pub fn select_radio(&mut self, form_id: usize, name: &str, value: &str) {
        for ((fid, n, v), slot) in &mut self.checked_boxes {
            if *fid == form_id && n == name {
                *slot = v == value;
            }
        }
        if !self
            .checked_boxes
            .iter()
            .any(|((fid, n, v), _)| *fid == form_id && n == name && v == value)
        {
            self.checked_boxes
                .push(((form_id, String::from(name), String::from(value)), true));
        }
    }

    pub fn get_select_idx(&self, form_id: usize, name: &str, default: usize) -> usize {
        self.select_indices
            .iter()
            .find(|((fid, n), _)| *fid == form_id && n == name)
            .map(|(_, idx)| *idx)
            .unwrap_or(default)
    }

    pub fn cycle_select(&mut self, form_id: usize, name: &str, count: usize, current: usize) {
        if count == 0 {
            return;
        }
        let next = (current + 1) % count;
        if let Some((_, slot)) = self
            .select_indices
            .iter_mut()
            .find(|((fid, n), _)| *fid == form_id && n == name)
        {
            *slot = next;
        } else {
            self.select_indices
                .push(((form_id, String::from(name)), next));
        }
    }
}

/// Encoded HTTP request produced when submitting an HTML `<form>`.
#[derive(Clone, Debug)]
pub struct FormSubmission {
    pub url: WebUrl,
    pub method_post: bool,
    pub post_body: Option<String>,
}

/// Layout options passed to [`layout_document`].
#[derive(Clone, Copy, Debug)]
pub struct LayoutOptions {
    pub width: usize,
    pub reader_mode: bool,
    pub show_images: bool,
}

/// Complete laid-out document ready for viewport rendering.
#[derive(Clone, Debug)]
pub struct RenderedDocument {
    pub title: String,
    pub lines: Vec<RenderedLine>,
    pub items: Vec<InteractiveItem>,
    pub forms: Vec<FormSpec>,
    pub anchors: Vec<(String, usize)>,
    pub image_urls: Vec<WebUrl>,
}

impl RenderedDocument {
    /// Hit-test interactive item at `(doc_line, content_col_0)` in document coordinates.
    pub fn hit_test_line_col(&self, doc_line: usize, content_col_0: usize) -> Option<usize> {
        self.lines.get(doc_line)?.item_at_col(content_col_0)
    }

    /// Build a `GET` or `POST` [`FormSubmission`] for `form_id`.
    pub fn build_form_submission(
        &self,
        form_id: usize,
        state: &FormState,
        trigger_submit: Option<usize>,
    ) -> Option<FormSubmission> {
        let form = self.forms.get(form_id)?;
        let mut pairs: Vec<(String, String)> = form.hidden.clone();

        for item in &self.items {
            match &item.kind {
                InteractiveKind::TextInput {
                    form_id: fid, name, ..
                } if *fid == form_id && !name.is_empty() => {
                    let val = state.get_text(form_id, name, "");
                    pairs.push((name.clone(), val));
                }
                InteractiveKind::Checkbox {
                    form_id: fid,
                    name,
                    value,
                }
                | InteractiveKind::Radio {
                    form_id: fid,
                    name,
                    value,
                } if *fid == form_id && !name.is_empty() => {
                    if state.is_checked(form_id, name, value, false) {
                        pairs.push((name.clone(), value.clone()));
                    }
                }
                InteractiveKind::Select {
                    form_id: fid,
                    name,
                    options,
                } if *fid == form_id && !name.is_empty() && !options.is_empty() => {
                    let idx = state
                        .get_select_idx(form_id, name, 0)
                        .min(options.len() - 1);
                    pairs.push((name.clone(), options[idx].0.clone()));
                }
                InteractiveKind::Submit {
                    form_id: fid,
                    name: Some(name),
                    value,
                } if *fid == form_id && trigger_submit == Some(item.id) && !name.is_empty() => {
                    pairs.push((name.clone(), value.clone()));
                }
                _ => {}
            }
        }

        let mut encoded = String::new();
        for (i, (k, v)) in pairs.iter().enumerate() {
            if i > 0 {
                encoded.push('&');
            }
            encoded.push_str(&percent_encode_form(k));
            encoded.push('=');
            encoded.push_str(&percent_encode_form(v));
        }

        if form.is_post {
            Some(FormSubmission {
                url: form.action.clone(),
                method_post: true,
                post_body: Some(encoded),
            })
        } else {
            let mut target = form.action.clone();
            let base_path = target.path.split('?').next().unwrap_or("/");
            target.path = if encoded.is_empty() {
                String::from(base_path)
            } else {
                format!("{base_path}?{encoded}")
            };
            Some(FormSubmission {
                url: target,
                method_post: false,
                post_body: None,
            })
        }
    }

    /// Format the entire document as plain text (for `surf --dump`).
    pub fn to_plain_text(&self) -> String {
        let mut out = String::new();
        for line in &self.lines {
            let txt = line.plain_text();
            out.push_str(txt.trim_end());
            out.push('\n');
        }
        out
    }
}

#[derive(Clone, Copy)]
struct InlineStyle {
    fg: (u8, u8, u8),
    bg: Option<(u8, u8, u8)>,
    bold: bool,
    dim: bool,
    item_id: Option<usize>,
}

impl Default for InlineStyle {
    fn default() -> Self {
        Self {
            fg: COL_TEXT,
            bg: None,
            bold: false,
            dim: false,
            item_id: None,
        }
    }
}

struct LayoutBuilder<'a> {
    doc: &'a DomDocument,
    base_url: WebUrl,
    opts: LayoutOptions,
    forms_state: &'a mut FormState,
    images: &'a [(String, HalfBlockImage)],
    lines: Vec<RenderedLine>,
    cur_spans: Vec<StyledSpan>,
    cur_col: usize,
    indent: usize,
    quote_depth: usize,
    items: Vec<InteractiveItem>,
    forms: Vec<FormSpec>,
    active_form: Option<usize>,
    anchors: Vec<(String, usize)>,
    image_urls: Vec<WebUrl>,
}

impl<'a> LayoutBuilder<'a> {
    fn ensure_indent(&mut self) {
        if self.cur_col == 0 && (self.indent > 0 || self.quote_depth > 0) {
            let mut prefix = String::new();
            for _ in 0..self.quote_depth {
                prefix.push_str("│ ");
            }
            for _ in 0..self.indent {
                prefix.push(' ');
            }
            let p_len = prefix.chars().count();
            if p_len > 0 {
                self.cur_spans.push(StyledSpan {
                    text: prefix,
                    fg: COL_H2,
                    bg: None,
                    bold: false,
                    dim: true,
                    item_id: None,
                });
                self.cur_col = p_len;
            }
        }
    }

    fn flush_line(&mut self) {
        if !self.cur_spans.is_empty() {
            let spans = core::mem::take(&mut self.cur_spans);
            self.lines.push(RenderedLine::Text(spans));
            self.cur_col = 0;
        }
    }

    fn ensure_blank_line(&mut self) {
        self.flush_line();
        let need_blank = match self.lines.last() {
            None => false,
            Some(RenderedLine::Text(spans)) => spans.iter().any(|s| !s.text.trim().is_empty()),
            Some(RenderedLine::ImageRow { .. }) => true,
        };
        if need_blank {
            self.lines.push(RenderedLine::Text(Vec::new()));
        }
    }

    fn register_item(&mut self, label: String, kind: InteractiveKind) -> usize {
        let id = self.items.len();
        let line = self.lines.len();
        let col = self.cur_col.max(self.indent + self.quote_depth * 2);
        self.items.push(InteractiveItem {
            id,
            line,
            col,
            label,
            kind,
        });
        id
    }

    fn push_raw_span(&mut self, text: &str, style: InlineStyle) {
        if text.is_empty() {
            return;
        }
        self.ensure_indent();
        let count = text.chars().count();
        if let Some(last) = self.cur_spans.last_mut() {
            if last.fg == style.fg
                && last.bg == style.bg
                && last.bold == style.bold
                && last.dim == style.dim
                && last.item_id == style.item_id
            {
                last.text.push_str(text);
                self.cur_col += count;
                return;
            }
        }
        self.cur_spans.push(StyledSpan {
            text: String::from(text),
            fg: style.fg,
            bg: style.bg,
            bold: style.bold,
            dim: style.dim,
            item_id: style.item_id,
        });
        self.cur_col += count;
    }

    fn push_wrapped_text(&mut self, text: &str, style: InlineStyle) {
        let max_w = self.opts.width.max(24);
        let collapsed = collapse_inline_spacing_preserving_edges(text);
        if collapsed.is_empty() {
            return;
        }

        let mut i = 0usize;
        let bytes = collapsed.as_bytes();
        while i < bytes.len() {
            if bytes[i] == b' ' {
                i += 1;
                let min_col = self.indent + self.quote_depth * 2;
                if self.cur_col > min_col && self.cur_col + 1 < max_w {
                    self.push_raw_span(" ", style);
                }
                continue;
            }
            let w_start = i;
            while i < bytes.len() && bytes[i] != b' ' {
                i += 1;
            }
            let word = &collapsed[w_start..i];
            let w_len = word.chars().count();
            let min_col = self.indent + self.quote_depth * 2;

            if self.cur_col > min_col && self.cur_col + w_len > max_w {
                self.flush_line();
            }

            if w_len <= max_w.saturating_sub(min_col).max(8) {
                self.push_raw_span(word, style);
            } else {
                // Hard-wrap very long URLs/tokens across lines
                let mut chunk = String::new();
                let mut chunk_len = 0usize;
                for ch in word.chars() {
                    let avail = max_w.saturating_sub(self.cur_col.max(min_col)).max(4);
                    if chunk_len >= avail {
                        self.push_raw_span(&chunk, style);
                        chunk.clear();
                        chunk_len = 0;
                        self.flush_line();
                    }
                    chunk.push(ch);
                    chunk_len += 1;
                }
                if !chunk.is_empty() {
                    self.push_raw_span(&chunk, style);
                }
            }
        }
    }

    fn record_anchor(&mut self, node: &DomNode) {
        let line_idx = self.lines.len();
        if let Some(id) = node.attr("id") {
            let trimmed = id.trim();
            if !trimmed.is_empty() && !self.anchors.iter().any(|(a, _)| a == trimmed) {
                self.anchors.push((String::from(trimmed), line_idx));
            }
        }
        if node.tag() == Some("a") {
            if let Some(name) = node.attr("name") {
                let trimmed = name.trim();
                if !trimmed.is_empty() && !self.anchors.iter().any(|(a, _)| a == trimmed) {
                    self.anchors.push((String::from(trimmed), line_idx));
                }
            }
        }
    }

    fn walk(&mut self, nid: usize, style: InlineStyle, depth: usize) {
        if depth > 80 {
            return;
        }
        let Some(node) = self.doc.nodes.get(nid) else {
            return;
        };

        match &node.kind {
            DomNodeKind::Document => {
                let children = node.children.clone();
                for ch in children {
                    self.walk(ch, style, depth + 1);
                }
            }
            DomNodeKind::Text(t) => {
                let mut quote_style = style;
                if self.quote_depth > 0 && quote_style.fg == COL_TEXT {
                    quote_style.fg = COL_QUOTE;
                }
                self.push_wrapped_text(t, quote_style);
            }
            DomNodeKind::Element { tag, .. } => {
                if matches!(
                    tag.as_str(),
                    "head" | "script" | "style" | "template" | "noscript"
                ) || is_hidden_element(node)
                {
                    return;
                }
                if self.opts.reader_mode && depth > 0 && is_reader_clutter(node) {
                    return;
                }

                self.record_anchor(node);
                let tag_str = tag.clone();
                let children = node.children.clone();

                match tag_str.as_str() {
                    "br" => {
                        self.flush_line();
                    }
                    "hr" => {
                        self.ensure_blank_line();
                        let rule_w = self.opts.width.saturating_sub(self.indent + 2).max(12);
                        let rule: String = core::iter::repeat_n('─', rule_w).collect();
                        self.push_raw_span(
                            &rule,
                            InlineStyle {
                                fg: COL_BORDER,
                                dim: true,
                                ..Default::default()
                            },
                        );
                        self.flush_line();
                    }
                    "h1" | "h2" | "h3" | "h4" | "h5" | "h6" => {
                        self.ensure_blank_line();
                        let (fg, prefix, underline_ch) = match tag_str.as_str() {
                            "h1" => (COL_H1, "", Some('═')),
                            "h2" => (COL_H2, "", Some('─')),
                            "h3" => (COL_H3, "▸ ", None),
                            _ => (COL_H4, "• ", None),
                        };
                        let h_style = InlineStyle {
                            fg,
                            bold: true,
                            ..style
                        };
                        let start_line = self.lines.len();
                        if !prefix.is_empty() {
                            self.push_raw_span(prefix, h_style);
                        }
                        for ch in children {
                            self.walk(ch, h_style, depth + 1);
                        }
                        let last_w = self.cur_col;
                        self.flush_line();
                        if let Some(uch) = underline_ch {
                            if self.lines.len() > start_line {
                                let uw = heading_rule_width(last_w, self.opts.width);
                                let rule: String = core::iter::repeat_n(uch, uw).collect();
                                self.push_raw_span(
                                    &rule,
                                    InlineStyle {
                                        fg,
                                        dim: true,
                                        ..Default::default()
                                    },
                                );
                                self.flush_line();
                            }
                        }
                    }
                    "p" | "div" | "section" | "article" | "main" | "header" | "footer"
                    | "figcaption" | "details" | "summary" | "tr" => {
                        let is_para = matches!(tag_str.as_str(), "p" | "summary" | "figcaption");
                        if is_para {
                            self.ensure_blank_line();
                        } else {
                            self.flush_line();
                        }
                        for ch in children {
                            self.walk(ch, style, depth + 1);
                        }
                        if is_para {
                            self.ensure_blank_line();
                        } else {
                            self.flush_line();
                        }
                    }
                    "blockquote" => {
                        self.ensure_blank_line();
                        self.quote_depth += 1;
                        for ch in children {
                            self.walk(ch, style, depth + 1);
                        }
                        self.flush_line();
                        self.quote_depth = self.quote_depth.saturating_sub(1);
                        self.ensure_blank_line();
                    }
                    "ul" | "ol" => {
                        if self.indent == 0 {
                            self.ensure_blank_line();
                        } else {
                            self.flush_line();
                        }
                        let ordered = tag_str == "ol";
                        let mut idx_num = 1usize;
                        for ch in children {
                            let is_li = self
                                .doc
                                .nodes
                                .get(ch)
                                .and_then(DomNode::tag)
                                .is_some_and(|t| t == "li");
                            if is_li {
                                self.flush_line();
                                let marker = if ordered {
                                    let m = format!(" {idx_num}. ");
                                    idx_num += 1;
                                    m
                                } else if self.indent == 0 {
                                    String::from(" • ")
                                } else {
                                    String::from(" - ")
                                };
                                let m_len = marker.chars().count();
                                self.push_raw_span(
                                    &marker,
                                    InlineStyle {
                                        fg: COL_H2,
                                        bold: true,
                                        ..style
                                    },
                                );
                                self.indent += m_len;
                                let li_children = self.doc.nodes[ch].children.clone();
                                for lch in li_children {
                                    self.walk(lch, style, depth + 2);
                                }
                                self.flush_line();
                                self.indent = self.indent.saturating_sub(m_len);
                            } else {
                                self.walk(ch, style, depth + 1);
                            }
                        }
                    }
                    "dl" => {
                        self.ensure_blank_line();
                        for ch in children {
                            let sub_tag = self.doc.nodes.get(ch).and_then(DomNode::tag);
                            if sub_tag == Some("dt") {
                                self.flush_line();
                                let dt_style = InlineStyle {
                                    fg: COL_H3,
                                    bold: true,
                                    ..style
                                };
                                for dch in self.doc.nodes[ch].children.clone() {
                                    self.walk(dch, dt_style, depth + 2);
                                }
                                self.flush_line();
                            } else if sub_tag == Some("dd") {
                                self.flush_line();
                                self.indent += 3;
                                for dch in self.doc.nodes[ch].children.clone() {
                                    self.walk(dch, style, depth + 2);
                                }
                                self.flush_line();
                                self.indent = self.indent.saturating_sub(3);
                            } else {
                                self.walk(ch, style, depth + 1);
                            }
                        }
                    }
                    "pre" => {
                        self.ensure_blank_line();
                        let raw = self.doc.inner_text(nid);
                        let box_w = self.opts.width.saturating_sub(self.indent + 2).max(20);
                        let code_style = InlineStyle {
                            fg: COL_CODE_FG,
                            bg: Some(COL_CODE_BG),
                            ..Default::default()
                        };
                        for src_line in raw.trim_matches('\n').lines() {
                            let expanded = src_line.replace('\t', "    ");
                            if expanded.is_empty() {
                                let pad: String = core::iter::repeat_n(' ', box_w).collect();
                                self.push_raw_span(&pad, code_style);
                                self.flush_line();
                                continue;
                            }
                            let chars: Vec<char> = expanded.chars().collect();
                            let mut off = 0usize;
                            while off < chars.len() {
                                let take = (box_w.saturating_sub(2)).max(8).min(chars.len() - off);
                                let mut row_str = String::from(" ");
                                for &c in &chars[off..off + take] {
                                    row_str.push(c);
                                }
                                let cur_len = row_str.chars().count();
                                for _ in cur_len..box_w {
                                    row_str.push(' ');
                                }
                                self.push_raw_span(&row_str, code_style);
                                self.flush_line();
                                off += take;
                            }
                        }
                        self.ensure_blank_line();
                    }
                    "code" | "kbd" | "samp" => {
                        let c_style = InlineStyle {
                            fg: COL_CODE_FG,
                            bg: Some(COL_CODE_BG),
                            ..style
                        };
                        for ch in children {
                            self.walk(ch, c_style, depth + 1);
                        }
                    }
                    "b" | "strong" | "th" => {
                        let b_style = InlineStyle {
                            bold: true,
                            ..style
                        };
                        for ch in children {
                            self.walk(ch, b_style, depth + 1);
                        }
                    }
                    "em" | "i" => {
                        let e_style = InlineStyle {
                            fg: if style.fg == COL_TEXT {
                                (236, 224, 186)
                            } else {
                                style.fg
                            },
                            ..style
                        };
                        for ch in children {
                            self.walk(ch, e_style, depth + 1);
                        }
                    }
                    "small" | "sub" | "sup" => {
                        let s_style = InlineStyle {
                            fg: if style.fg == COL_TEXT {
                                COL_MUTED
                            } else {
                                style.fg
                            },
                            dim: true,
                            ..style
                        };
                        for ch in children {
                            self.walk(ch, s_style, depth + 1);
                        }
                    }
                    "a" => {
                        let href_opt = self.doc.nodes[nid].attr("href").map(String::from);
                        if let Some(href) = href_opt {
                            if let Some(target) = resolve_url(&self.base_url, &href) {
                                let label = collapse_inline_whitespace(&self.doc.inner_text(nid));
                                let display_lbl = if label.is_empty() {
                                    target.as_string()
                                } else {
                                    label
                                };
                                let item_id = self
                                    .register_item(display_lbl, InteractiveKind::Link { target });
                                let a_style = InlineStyle {
                                    fg: COL_LINK,
                                    item_id: Some(item_id),
                                    ..style
                                };
                                let before_col = self.cur_col;
                                let before_lines = self.lines.len();
                                for ch in children {
                                    self.walk(ch, a_style, depth + 1);
                                }
                                if self.lines.len() == before_lines && self.cur_col == before_col {
                                    self.push_wrapped_text("[link]", a_style);
                                }
                                return;
                            }
                        }
                        for ch in children {
                            self.walk(ch, style, depth + 1);
                        }
                    }
                    "img" => {
                        self.render_img(nid, style);
                    }
                    "form" => {
                        self.render_form(nid, style, depth);
                    }
                    "input" => {
                        self.render_input(nid);
                    }
                    "button" => {
                        self.render_button(nid);
                    }
                    "select" => {
                        self.render_select(nid);
                    }
                    "textarea" => {
                        self.render_textarea(nid);
                    }
                    "table" => {
                        self.render_table(nid, style, depth);
                    }
                    _ => {
                        for ch in children {
                            self.walk(ch, style, depth + 1);
                        }
                    }
                }
            }
        }
    }

    fn render_img(&mut self, nid: usize, inherited_style: InlineStyle) {
        let node = &self.doc.nodes[nid];
        let src_raw = node
            .attr("src")
            .or_else(|| node.attr("data-src"))
            .unwrap_or("")
            .trim();
        let alt = collapse_inline_whitespace(node.attr("alt").unwrap_or(""));
        if src_raw.is_empty() {
            if !alt.is_empty() {
                self.push_wrapped_text(
                    &format!("[IMG: {alt}]"),
                    InlineStyle {
                        fg: COL_IMG_TAG,
                        dim: true,
                        ..inherited_style
                    },
                );
            }
            return;
        }
        let Some(src_url) = resolve_url(&self.base_url, src_raw) else {
            return;
        };
        if self.image_urls.len() < 16 && !self.image_urls.contains(&src_url) {
            self.image_urls.push(src_url.clone());
        }

        let key = src_url.as_string();
        let item_id = if let Some(parent_link) = inherited_style.item_id {
            parent_link
        } else {
            self.register_item(
                if alt.is_empty() {
                    src_url.suggested_filename()
                } else {
                    alt.clone()
                },
                InteractiveKind::Image {
                    src: src_url.clone(),
                    alt: alt.clone(),
                },
            )
        };

        if self.opts.show_images {
            if let Some((_, hb)) = self.images.iter().find(|(u, _)| *u == key) {
                self.flush_line();
                if let Some(it) = self.items.get_mut(item_id) {
                    it.line = self.lines.len();
                }
                let ind = self.indent + self.quote_depth * 2 + 1;
                for row_cells in &hb.rows {
                    self.lines.push(RenderedLine::ImageRow {
                        indent: ind,
                        cells: row_cells.clone(),
                        item_id: Some(item_id),
                    });
                }
                let caption = if alt.is_empty() {
                    format!("  [img {}×{}]", hb.orig_w, hb.orig_h)
                } else {
                    format!("  [img {}×{}: {alt}]", hb.orig_w, hb.orig_h)
                };
                self.push_wrapped_text(
                    &caption,
                    InlineStyle {
                        fg: COL_IMG_TAG,
                        dim: true,
                        item_id: Some(item_id),
                        ..Default::default()
                    },
                );
                self.flush_line();
                return;
            }
        }

        let badge = if alt.is_empty() {
            format!("[IMG: {}]", src_url.suggested_filename())
        } else {
            format!("[IMG: {alt}]")
        };
        self.push_wrapped_text(
            &badge,
            InlineStyle {
                fg: COL_IMG_TAG,
                item_id: Some(item_id),
                ..inherited_style
            },
        );
    }

    fn ensure_form_context(&mut self) -> usize {
        if let Some(fid) = self.active_form {
            fid
        } else {
            let fid = self.forms.len();
            self.forms.push(FormSpec {
                action: self.base_url.clone(),
                is_post: false,
                hidden: Vec::new(),
            });
            self.active_form = Some(fid);
            fid
        }
    }

    fn render_form(&mut self, nid: usize, style: InlineStyle, depth: usize) {
        let node = &self.doc.nodes[nid];
        let action_attr = node.attr("action").unwrap_or("");
        let action =
            resolve_url(&self.base_url, action_attr).unwrap_or_else(|| self.base_url.clone());
        let is_post = node
            .attr("method")
            .is_some_and(|m| m.trim().eq_ignore_ascii_case("post"));
        let fid = self.forms.len();
        self.forms.push(FormSpec {
            action,
            is_post,
            hidden: Vec::new(),
        });
        let prev = self.active_form;
        self.active_form = Some(fid);
        let children = node.children.clone();
        self.flush_line();
        for ch in children {
            self.walk(ch, style, depth + 1);
        }
        self.flush_line();
        self.active_form = prev;
    }

    fn render_input(&mut self, nid: usize) {
        let form_id = self.ensure_form_context();
        let node = &self.doc.nodes[nid];
        let input_type = node
            .attr("type")
            .unwrap_or("text")
            .trim()
            .to_ascii_lowercase();
        let name = String::from(node.attr("name").unwrap_or("").trim());
        let default_val = String::from(node.attr("value").unwrap_or(""));
        let placeholder = String::from(node.attr("placeholder").unwrap_or(""));
        let default_checked = node.attr("checked").is_some();

        match input_type.as_str() {
            "hidden" => {
                if !name.is_empty() {
                    if let Some(f) = self.forms.get_mut(form_id) {
                        f.hidden.push((name, default_val));
                    }
                }
            }
            "submit" | "button" | "image" => {
                let lbl = if default_val.trim().is_empty() {
                    String::from("Submit")
                } else {
                    collapse_inline_whitespace(&default_val)
                };
                let item_id = self.register_item(
                    lbl.clone(),
                    InteractiveKind::Submit {
                        form_id,
                        name: if name.is_empty() { None } else { Some(name) },
                        value: lbl.clone(),
                    },
                );
                let pill = format!(" [ {lbl} → ] ");
                self.push_raw_span(
                    &pill,
                    InlineStyle {
                        fg: COL_BTN_FG,
                        bg: Some(COL_BTN_BG),
                        bold: true,
                        dim: false,
                        item_id: Some(item_id),
                    },
                );
            }
            "checkbox" => {
                let val_str = if default_val.is_empty() {
                    String::from("on")
                } else {
                    default_val
                };
                let checked =
                    self.forms_state
                        .is_checked(form_id, &name, &val_str, default_checked);
                // Seed default if untouched
                if default_checked
                    && !self
                        .forms_state
                        .checked_boxes
                        .iter()
                        .any(|((fid, n, v), _)| *fid == form_id && *n == name && *v == val_str)
                {
                    self.forms_state
                        .checked_boxes
                        .push(((form_id, name.clone(), val_str.clone()), true));
                }
                let item_id = self.register_item(
                    name.clone(),
                    InteractiveKind::Checkbox {
                        form_id,
                        name,
                        value: val_str,
                    },
                );
                let box_txt = if checked { "[✓] " } else { "[ ] " };
                self.push_raw_span(
                    box_txt,
                    InlineStyle {
                        fg: COL_H1,
                        bg: Some(COL_INPUT_BG),
                        bold: true,
                        dim: false,
                        item_id: Some(item_id),
                    },
                );
            }
            "radio" => {
                let val_str = if default_val.is_empty() {
                    String::from("on")
                } else {
                    default_val
                };
                if default_checked
                    && !self
                        .forms_state
                        .checked_boxes
                        .iter()
                        .any(|((fid, n, _), _)| *fid == form_id && *n == name)
                {
                    self.forms_state.select_radio(form_id, &name, &val_str);
                }
                let checked = self.forms_state.is_checked(form_id, &name, &val_str, false);
                let item_id = self.register_item(
                    name.clone(),
                    InteractiveKind::Radio {
                        form_id,
                        name,
                        value: val_str,
                    },
                );
                let rad_txt = if checked { "(●) " } else { "( ) " };
                self.push_raw_span(
                    rad_txt,
                    InlineStyle {
                        fg: COL_H2,
                        bg: Some(COL_INPUT_BG),
                        bold: true,
                        dim: false,
                        item_id: Some(item_id),
                    },
                );
            }
            _ => {
                let password = input_type == "password";
                if !default_val.is_empty()
                    && !self
                        .forms_state
                        .text_values
                        .iter()
                        .any(|((fid, n), _)| *fid == form_id && *n == name)
                {
                    self.forms_state
                        .set_text(form_id, &name, default_val.clone());
                }
                let cur_val = self.forms_state.get_text(form_id, &name, &default_val);
                let label = if !placeholder.is_empty() {
                    placeholder.clone()
                } else if !name.is_empty() {
                    name.clone()
                } else {
                    String::from("input")
                };
                let item_id = self.register_item(
                    label,
                    InteractiveKind::TextInput {
                        form_id,
                        name,
                        password,
                        placeholder: placeholder.clone(),
                    },
                );
                let field_w = 36usize.min(self.opts.width.saturating_sub(12)).max(12);
                let shown = if !cur_val.is_empty() {
                    if password {
                        core::iter::repeat_n('•', cur_val.chars().count().min(field_w)).collect()
                    } else {
                        truncate_chars(&cur_val, field_w)
                    }
                } else if !placeholder.is_empty() {
                    truncate_chars(&placeholder, field_w)
                } else {
                    String::new()
                };
                let pad_len = field_w.saturating_sub(shown.chars().count());
                let pad: String = core::iter::repeat_n('_', pad_len).collect();
                let box_str = format!("[ {shown}{pad} ] ");
                self.push_raw_span(
                    &box_str,
                    InlineStyle {
                        fg: if cur_val.is_empty() {
                            COL_MUTED
                        } else {
                            COL_INPUT_FG
                        },
                        bg: Some(COL_INPUT_BG),
                        bold: !cur_val.is_empty(),
                        dim: false,
                        item_id: Some(item_id),
                    },
                );
            }
        }
    }

    fn render_textarea(&mut self, nid: usize) {
        let form_id = self.ensure_form_context();
        let node = &self.doc.nodes[nid];
        let name = String::from(node.attr("name").unwrap_or("").trim());
        let placeholder = String::from(node.attr("placeholder").unwrap_or("text..."));
        let default_val = collapse_inline_whitespace(&self.doc.inner_text(nid));
        if !default_val.is_empty()
            && !self
                .forms_state
                .text_values
                .iter()
                .any(|((fid, n), _)| *fid == form_id && *n == name)
        {
            self.forms_state
                .set_text(form_id, &name, default_val.clone());
        }
        let cur_val = self.forms_state.get_text(form_id, &name, &default_val);
        let item_id = self.register_item(
            if name.is_empty() {
                String::from("textarea")
            } else {
                name.clone()
            },
            InteractiveKind::TextInput {
                form_id,
                name,
                password: false,
                placeholder: placeholder.clone(),
            },
        );
        let field_w = 36usize.min(self.opts.width.saturating_sub(10)).max(14);
        let shown = if !cur_val.is_empty() {
            truncate_chars(&cur_val, field_w)
        } else {
            truncate_chars(&placeholder, field_w)
        };
        let pad: String =
            core::iter::repeat_n('_', field_w.saturating_sub(shown.chars().count())).collect();
        self.push_raw_span(
            &format!("[ {shown}{pad} ] "),
            InlineStyle {
                fg: if cur_val.is_empty() {
                    COL_MUTED
                } else {
                    COL_INPUT_FG
                },
                bg: Some(COL_INPUT_BG),
                bold: !cur_val.is_empty(),
                dim: false,
                item_id: Some(item_id),
            },
        );
    }

    fn render_button(&mut self, nid: usize) {
        let form_id = self.ensure_form_context();
        let node = &self.doc.nodes[nid];
        let btn_type = node.attr("type").unwrap_or("submit");
        if btn_type.eq_ignore_ascii_case("button") {
            return;
        }
        let name = node
            .attr("name")
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(String::from);
        let lbl_raw = collapse_inline_whitespace(&self.doc.inner_text(nid));
        let lbl = if lbl_raw.is_empty() {
            String::from(node.attr("value").unwrap_or("Submit"))
        } else {
            lbl_raw
        };
        let value = String::from(node.attr("value").unwrap_or(&lbl));
        let item_id = self.register_item(
            lbl.clone(),
            InteractiveKind::Submit {
                form_id,
                name,
                value,
            },
        );
        self.push_raw_span(
            &format!(" [ {lbl} → ] "),
            InlineStyle {
                fg: COL_BTN_FG,
                bg: Some(COL_BTN_BG),
                bold: true,
                dim: false,
                item_id: Some(item_id),
            },
        );
    }

    fn render_select(&mut self, nid: usize) {
        let form_id = self.ensure_form_context();
        let node = &self.doc.nodes[nid];
        let name = String::from(node.attr("name").unwrap_or("").trim());
        let mut options: Vec<(String, String)> = Vec::new();
        let mut default_idx = 0usize;
        let mut stack: Vec<usize> = node.children.iter().copied().rev().collect();
        while let Some(cid) = stack.pop() {
            let Some(cn) = self.doc.nodes.get(cid) else {
                continue;
            };
            if cn.tag() == Some("option") {
                let text = collapse_inline_whitespace(&self.doc.inner_text(cid));
                let val = cn
                    .attr("value")
                    .map(String::from)
                    .unwrap_or_else(|| text.clone());
                if cn.attr("selected").is_some() {
                    default_idx = options.len();
                }
                let disp = if text.is_empty() { val.clone() } else { text };
                options.push((val, disp));
            } else {
                for &gch in cn.children.iter().rev() {
                    stack.push(gch);
                }
            }
        }
        if options.is_empty() {
            return;
        }
        let sel_idx = self
            .forms_state
            .get_select_idx(form_id, &name, default_idx)
            .min(options.len() - 1);
        let shown = options[sel_idx].1.clone();
        let item_id = self.register_item(
            shown.clone(),
            InteractiveKind::Select {
                form_id,
                name,
                options,
            },
        );
        self.push_raw_span(
            &format!("[ ▾ {shown} ] "),
            InlineStyle {
                fg: COL_INPUT_FG,
                bg: Some(COL_INPUT_BG),
                bold: true,
                dim: false,
                item_id: Some(item_id),
            },
        );
    }

    fn render_table(&mut self, nid: usize, style: InlineStyle, depth: usize) {
        let mut raw_rows: Vec<Vec<(usize, bool)>> = Vec::new();
        self.collect_table_rows(nid, &mut raw_rows, 0);

        let max_cols = raw_rows.iter().map(Vec::len).max().unwrap_or(0);
        let avail_w = self
            .opts
            .width
            .saturating_sub(self.indent + self.quote_depth * 2);

        // Single-column layout tables (like DuckDuckGo HTML wrapper tables) or
        // tables too wide for grid borders render cleanly as vertical blocks
        // while preserving all links and form widgets!
        if max_cols <= 1 || max_cols > 6 || avail_w < max_cols * 9 + (max_cols + 1) {
            self.flush_line();
            for row in raw_rows {
                if row.len() <= 1 {
                    for (cell_nid, is_th) in row {
                        let c_style = if is_th {
                            InlineStyle {
                                fg: COL_H2,
                                bold: true,
                                ..style
                            }
                        } else {
                            style
                        };
                        self.walk(cell_nid, c_style, depth + 1);
                    }
                    self.flush_line();
                } else {
                    for (ci, (cell_nid, is_th)) in row.into_iter().enumerate() {
                        if ci > 0 {
                            self.push_raw_span(
                                " │ ",
                                InlineStyle {
                                    fg: COL_BORDER,
                                    dim: true,
                                    ..Default::default()
                                },
                            );
                        }
                        let c_style = if is_th {
                            InlineStyle {
                                fg: COL_H2,
                                bold: true,
                                ..style
                            }
                        } else {
                            style
                        };
                        let children = self.doc.nodes[cell_nid].children.clone();
                        for ch in children {
                            self.walk(ch, c_style, depth + 2);
                        }
                    }
                    self.flush_line();
                }
            }
            return;
        }

        // True multi-column box-drawing grid layout!
        let mut natural_w = vec![4usize; max_cols];
        for row in &raw_rows {
            for (ci, &(cell_nid, _)) in row.iter().enumerate() {
                let txt = collapse_inline_whitespace(&self.doc.inner_text(cell_nid));
                natural_w[ci] = natural_w[ci].max(txt.chars().count().min(48));
            }
        }

        let border_overhead = max_cols * 3 + 1;
        let budget = avail_w.saturating_sub(border_overhead).max(max_cols * 4);
        let total_nat: usize = natural_w.iter().sum::<usize>().max(1);
        let mut col_w = vec![4usize; max_cols];
        let mut assigned = 0usize;
        for ci in 0..max_cols {
            let w = if total_nat <= budget {
                natural_w[ci]
            } else {
                ((natural_w[ci] * budget) / total_nat).max(4)
            };
            col_w[ci] = w;
            assigned += w;
        }
        if assigned < budget && total_nat > budget {
            col_w[max_cols - 1] += budget - assigned;
        }

        self.ensure_blank_line();
        let border_style = InlineStyle {
            fg: COL_BORDER,
            dim: false,
            ..Default::default()
        };

        self.push_raw_span(&table_border_line(&col_w, '┌', '┬', '┐'), border_style);
        self.flush_line();

        let num_rows = raw_rows.len();
        for (ri, row) in raw_rows.into_iter().enumerate() {
            let mut cell_renders: Vec<Vec<Vec<StyledSpan>>> = Vec::with_capacity(max_cols);
            let mut row_height = 1usize;

            for ci in 0..max_cols {
                if let Some(&(cell_nid, is_th)) = row.get(ci) {
                    let sub_lines = self.render_subcell(cell_nid, col_w[ci], is_th, depth + 2);
                    row_height = row_height.max(sub_lines.len().max(1));
                    cell_renders.push(sub_lines);
                } else {
                    cell_renders.push(Vec::new());
                }
            }

            let base_line_idx = self.lines.len();
            for sub_y in 0..row_height {
                self.push_raw_span("│ ", border_style);
                for ci in 0..max_cols {
                    let target_w = col_w[ci];
                    let mut printed = 0usize;
                    if let Some(spans) = cell_renders[ci].get(sub_y) {
                        for sp in spans {
                            if let Some(iid) = sp.item_id {
                                if let Some(it) = self.items.get_mut(iid) {
                                    it.line = base_line_idx + sub_y;
                                    it.col = self.cur_col;
                                }
                            }
                            let c_len = sp.text.chars().count();
                            if printed + c_len <= target_w {
                                self.push_raw_span(
                                    &sp.text,
                                    InlineStyle {
                                        fg: sp.fg,
                                        bg: sp.bg,
                                        bold: sp.bold,
                                        dim: sp.dim,
                                        item_id: sp.item_id,
                                    },
                                );
                                printed += c_len;
                            } else if printed < target_w {
                                let part = truncate_chars(&sp.text, target_w - printed);
                                printed += part.chars().count();
                                self.push_raw_span(
                                    &part,
                                    InlineStyle {
                                        fg: sp.fg,
                                        bg: sp.bg,
                                        bold: sp.bold,
                                        dim: sp.dim,
                                        item_id: sp.item_id,
                                    },
                                );
                            }
                        }
                    }
                    if printed < target_w {
                        let pad: String = core::iter::repeat_n(' ', target_w - printed).collect();
                        self.push_raw_span(&pad, InlineStyle::default());
                    }
                    if ci + 1 < max_cols {
                        self.push_raw_span(" │ ", border_style);
                    } else {
                        self.push_raw_span(" │", border_style);
                    }
                }
                self.flush_line();
            }

            if ri + 1 < num_rows {
                self.push_raw_span(&table_border_line(&col_w, '├', '┼', '┤'), border_style);
                self.flush_line();
            }
        }

        self.push_raw_span(&table_border_line(&col_w, '└', '┴', '┘'), border_style);
        self.flush_line();
    }

    fn render_subcell(
        &mut self,
        cell_nid: usize,
        width: usize,
        is_th: bool,
        depth: usize,
    ) -> Vec<Vec<StyledSpan>> {
        let saved_lines = core::mem::take(&mut self.lines);
        let saved_spans = core::mem::take(&mut self.cur_spans);
        let saved_col = self.cur_col;
        let saved_indent = self.indent;
        let saved_quote = self.quote_depth;
        let saved_w = self.opts.width;

        self.cur_col = 0;
        self.indent = 0;
        self.quote_depth = 0;
        self.opts.width = width.max(4);

        let c_style = if is_th {
            InlineStyle {
                fg: COL_H2,
                bold: true,
                ..Default::default()
            }
        } else {
            InlineStyle::default()
        };
        let children = self.doc.nodes[cell_nid].children.clone();
        for ch in children {
            self.walk(ch, c_style, depth + 1);
        }
        self.flush_line();

        let sub_rendered = core::mem::replace(&mut self.lines, saved_lines);
        self.cur_spans = saved_spans;
        self.cur_col = saved_col;
        self.indent = saved_indent;
        self.quote_depth = saved_quote;
        self.opts.width = saved_w;

        let mut out = Vec::new();
        for rl in sub_rendered {
            if let RenderedLine::Text(spans) = rl {
                if !spans.is_empty() {
                    out.push(spans);
                }
            }
        }
        out
    }

    fn collect_table_rows(&self, nid: usize, rows: &mut Vec<Vec<(usize, bool)>>, depth: usize) {
        if depth > 12 || rows.len() >= 128 {
            return;
        }
        let Some(node) = self.doc.nodes.get(nid) else {
            return;
        };
        for &cid in &node.children {
            let Some(cn) = self.doc.nodes.get(cid) else {
                continue;
            };
            match cn.tag() {
                Some("thead") | Some("tbody") | Some("tfoot") => {
                    self.collect_table_rows(cid, rows, depth + 1);
                }
                Some("tr") => {
                    let mut cells = Vec::new();
                    for &tc in &cn.children {
                        if let Some(tcn) = self.doc.nodes.get(tc) {
                            match tcn.tag() {
                                Some("th") => cells.push((tc, true)),
                                Some("td") => cells.push((tc, false)),
                                _ => {}
                            }
                        }
                    }
                    if !cells.is_empty() {
                        rows.push(cells);
                    }
                }
                _ => {}
            }
        }
    }
}

fn table_border_line(col_w: &[usize], left: char, mid: char, right: char) -> String {
    let mut s = String::new();
    s.push(left);
    for (i, &w) in col_w.iter().enumerate() {
        for _ in 0..(w + 2) {
            s.push('─');
        }
        if i + 1 < col_w.len() {
            s.push(mid);
        }
    }
    s.push(right);
    s
}

fn truncate_chars(s: &str, max_chars: usize) -> String {
    s.chars().take(max_chars).collect()
}

fn collapse_inline_spacing_preserving_edges(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut in_space = false;
    for ch in s.chars() {
        if ch.is_ascii_whitespace() || ch == '\u{00A0}' {
            if !in_space {
                out.push(' ');
                in_space = true;
            }
        } else {
            out.push(ch);
            in_space = false;
        }
    }
    out
}

/// Lay out a [`DomDocument`] into styled lines, interactive controls, and forms.
pub fn layout_document(
    doc: &DomDocument,
    page_url: &WebUrl,
    opts: LayoutOptions,
    forms_state: &mut FormState,
    images: &[(String, HalfBlockImage)],
) -> RenderedDocument {
    let base_url = doc
        .base_href
        .as_deref()
        .and_then(|b| resolve_url(page_url, b))
        .unwrap_or_else(|| page_url.clone());

    let start_root = if opts.reader_mode {
        select_reader_root(doc)
    } else {
        doc.root
    };

    let mut builder = LayoutBuilder {
        doc,
        base_url,
        opts,
        forms_state,
        images,
        lines: Vec::new(),
        cur_spans: Vec::new(),
        cur_col: 0,
        indent: 0,
        quote_depth: 0,
        items: Vec::new(),
        forms: Vec::new(),
        active_form: None,
        anchors: Vec::new(),
        image_urls: Vec::new(),
    };

    // In Reader Mode, emit the document `<title>` at the top if the selected
    // article subtree didn't include an `<h1>` of its own.
    if opts.reader_mode && !doc.title.is_empty() && start_root != doc.root {
        builder.push_wrapped_text(
            &doc.title,
            InlineStyle {
                fg: COL_H1,
                bold: true,
                ..Default::default()
            },
        );
        let w = heading_rule_width(builder.cur_col, opts.width);
        builder.flush_line();
        let rule: String = core::iter::repeat_n('═', w).collect();
        builder.push_raw_span(
            &rule,
            InlineStyle {
                fg: COL_H1,
                dim: true,
                ..Default::default()
            },
        );
        builder.flush_line();
        builder.ensure_blank_line();
    }

    builder.walk(start_root, InlineStyle::default(), 0);
    builder.flush_line();

    // If Reader Mode produced an empty page, fall back to full document root.
    if opts.reader_mode && builder.lines.is_empty() && start_root != doc.root {
        builder.walk(doc.root, InlineStyle::default(), 0);
        builder.flush_line();
    }

    if let Some(refresh_target) = &doc.meta_refresh {
        if let Some(u) = resolve_url(&builder.base_url, refresh_target) {
            builder.ensure_blank_line();
            let iid = builder.register_item(
                format!("Meta Redirect -> {}", u.as_string()),
                InteractiveKind::Link { target: u.clone() },
            );
            builder.push_wrapped_text(
                &format!(
                    "→ Page redirects to {} — click or press Enter to follow",
                    u.as_string()
                ),
                InlineStyle {
                    fg: COL_H3,
                    bold: true,
                    item_id: Some(iid),
                    ..Default::default()
                },
            );
            builder.flush_line();
        }
    }

    let title = if !doc.title.is_empty() {
        doc.title.clone()
    } else {
        page_url.as_string()
    };

    RenderedDocument {
        title,
        lines: builder.lines,
        items: builder.items,
        forms: builder.forms,
        anchors: builder.anchors,
        image_urls: builder.image_urls,
    }
}

/// Generate `count` conflict-free (prefix-free) Vimium/Chawan alphabetic hint labels.
///
/// Uses ergonomic home-row-first letters (`asdghjklqwertyuiopzxcvbnm`) so single
/// keystrokes work when `count <= 25`, and 2-character prefix-free labels scale
/// up to `600+` visible links on dense pages.
pub fn generate_hint_labels(count: usize) -> Vec<String> {
    const ALPHABET: &[u8] = b"asdghjklqwertyuiopzxcvbnm";
    let base = ALPHABET.len();
    let mut out = Vec::with_capacity(count);
    if count == 0 {
        return out;
    }
    if count <= base {
        for &b in ALPHABET.iter().take(count) {
            let mut s = String::with_capacity(1);
            s.push(char::from(b));
            out.push(s);
        }
        return out;
    }

    // Determine how many initial letters must expand into 2-char prefixes so
    // single-letter hints and 2-letter hints never share a prefix!
    let extra_needed = count - base;
    let expand_prefixes = extra_needed.div_ceil(base - 1).min(base);
    let single_count = base - expand_prefixes;

    for &b in ALPHABET.iter().take(single_count) {
        let mut s = String::with_capacity(1);
        s.push(char::from(b));
        out.push(s);
    }
    for &p in ALPHABET.iter().skip(single_count) {
        for &c in ALPHABET {
            if out.len() >= count {
                return out;
            }
            let mut s = String::with_capacity(2);
            s.push(char::from(p));
            s.push(char::from(c));
            out.push(s);
        }
    }
    out
}

fn heading_rule_width(text_cols: usize, avail_width: usize) -> usize {
    let max_w = avail_width.saturating_sub(2).max(1);
    let min_w = 8usize.min(max_w);
    text_cols.clamp(min_w, max_w)
}
