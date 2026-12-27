//! Modified JSON -> hive tree.
//!
//! Extensions over standard JSON: `//` comments, trailing commas,
//! `@caps(...)` and `@handle(Kind, "id")` values, `encrypted: true` flag
//! on objects (values underneath are stored as [`Value::Encrypted`] by
//! the caller with a key — the parser itself only marks them).

use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec::Vec;

use crate::error::{HiveError, Result};
use crate::tree::TreeNode;
use crate::value::Value;

const MAX_JSON_DEPTH: usize = 64;

/// Compile modified-JSON source to a hive tree.
pub fn compile_json(src: &str) -> Result<TreeNode> {
    let mut p = JsonParser {
        src: src.as_bytes(),
        i: 0,
        depth: 0,
    };
    let v = p.parse_value()?;
    p.skip_ws_comments();
    if p.i != p.src.len() {
        return Err(HiveError::Parse(format!(
            "trailing characters at byte {}",
            p.i
        )));
    }
    let mut root = TreeNode::new("");
    emit_json(&v, "", &mut root)?;
    Ok(root)
}

#[derive(Debug, Clone)]
enum Json {
    Str(String),
    Int(i64),
    Bool(bool),
    Null,
    Caps(String),
    Handle(String, String),
    Array(Vec<Json>),
    Object(Vec<(String, Json)>),
}

struct JsonParser<'a> {
    src: &'a [u8],
    i: usize,
    depth: usize,
}

impl<'a> JsonParser<'a> {
    fn skip_ws_comments(&mut self) {
        loop {
            while self.i < self.src.len() && (self.src[self.i] as char).is_whitespace() {
                self.i += 1;
            }
            if self.i + 1 < self.src.len()
                && self.src[self.i] == b'/'
                && self.src[self.i + 1] == b'/'
            {
                while self.i < self.src.len() && self.src[self.i] != b'\n' {
                    self.i += 1;
                }
                continue;
            }
            break;
        }
    }

    fn peek(&self) -> Option<u8> {
        self.src.get(self.i).copied()
    }

    fn parse_value(&mut self) -> Result<Json> {
        if self.depth >= MAX_JSON_DEPTH {
            return Err(HiveError::Parse("json nesting too deep".into()));
        }
        self.depth += 1;
        let res = (|| {
            self.skip_ws_comments();
            match self.peek() {
                Some(b'"') => Ok(Json::Str(self.parse_string()?)),
                Some(b'{') => self.parse_object(),
                Some(b'[') => self.parse_array(),
                Some(b'@') => self.parse_at(),
                Some(b't') | Some(b'f') => self.parse_bool(),
                Some(b'n') => {
                    self.expect_lit("null")?;
                    Ok(Json::Null)
                }
                Some(b'-') | Some(b'0'..=b'9') => Ok(Json::Int(self.parse_int()?)),
                other => Err(HiveError::Parse(format!(
                    "unexpected JSON value {other:?} at byte {}",
                    self.i
                ))),
            }
        })();
        self.depth -= 1;
        res
    }

    fn expect_lit(&mut self, lit: &str) -> Result<()> {
        if self.src[self.i..].starts_with(lit.as_bytes()) {
            self.i += lit.len();
            Ok(())
        } else {
            Err(HiveError::Parse(format!(
                "expected `{lit}` at byte {}",
                self.i
            )))
        }
    }

    fn parse_bool(&mut self) -> Result<Json> {
        if self.src[self.i..].starts_with(b"true") {
            self.i += 4;
            Ok(Json::Bool(true))
        } else if self.src[self.i..].starts_with(b"false") {
            self.i += 5;
            Ok(Json::Bool(false))
        } else {
            Err(HiveError::Parse(format!("bad bool at byte {}", self.i)))
        }
    }

    fn parse_int(&mut self) -> Result<i64> {
        let start = self.i;
        if self.peek() == Some(b'-') {
            self.i += 1;
        }
        while matches!(self.peek(), Some(b'0'..=b'9')) {
            self.i += 1;
        }
        let text = core::str::from_utf8(&self.src[start..self.i])
            .map_err(|_| HiveError::Parse("bad int".into()))?;
        text.parse::<i64>()
            .map_err(|_| HiveError::Parse(format!("bad int `{text}`")))
    }

    fn parse_hex4(&mut self) -> Result<u32> {
        let mut v: u32 = 0;
        for _ in 0..4 {
            let b = self
                .peek()
                .ok_or_else(|| HiveError::Parse("truncated \\u escape".into()))?;
            let d = match b {
                b'0'..=b'9' => u32::from(b - b'0'),
                b'a'..=b'f' => u32::from(b - b'a' + 10),
                b'A'..=b'F' => u32::from(b - b'A' + 10),
                _ => {
                    return Err(HiveError::Parse(format!(
                        "bad hex digit in \\u escape at byte {}",
                        self.i
                    )))
                }
            };
            v = v * 16 + d;
            self.i += 1;
        }
        Ok(v)
    }

    fn parse_string(&mut self) -> Result<String> {
        // Assumes current byte is `"`.
        self.i += 1;
        let mut s = String::new();
        while self.i < self.src.len() {
            match self.src[self.i] {
                b'"' => {
                    self.i += 1;
                    return Ok(s);
                }
                b'\\' => {
                    self.i += 1;
                    if self.i >= self.src.len() {
                        break;
                    }
                    match self.src[self.i] {
                        b'n' => s.push('\n'),
                        b'r' => s.push('\r'),
                        b't' => s.push('\t'),
                        b'b' => s.push('\u{0008}'),
                        b'f' => s.push('\u{000C}'),
                        b'"' => s.push('"'),
                        b'\\' => s.push('\\'),
                        b'/' => s.push('/'),
                        b'u' => {
                            self.i += 1;
                            let cp = self.parse_hex4()?;
                            if (0xD800..0xDC00).contains(&cp) {
                                // High surrogate: a `\uXXXX` low surrogate
                                // must follow.
                                if self.src.get(self.i) == Some(&b'\\')
                                    && self.src.get(self.i + 1) == Some(&b'u')
                                {
                                    self.i += 2;
                                    let lo = self.parse_hex4()?;
                                    if !(0xDC00..0xE000).contains(&lo) {
                                        return Err(HiveError::Parse(
                                            "bad surrogate pair in \\u escape".into(),
                                        ));
                                    }
                                    let joined = 0x10000 + ((cp - 0xD800) << 10) + (lo - 0xDC00);
                                    match char::from_u32(joined) {
                                        Some(ch) => s.push(ch),
                                        None => {
                                            return Err(HiveError::Parse("bad \\u escape".into()))
                                        }
                                    }
                                } else {
                                    return Err(HiveError::Parse(
                                        "lone surrogate in \\u escape".into(),
                                    ));
                                }
                            } else if (0xDC00..0xE000).contains(&cp) {
                                return Err(HiveError::Parse(
                                    "lone low surrogate in \\u escape".into(),
                                ));
                            } else {
                                match char::from_u32(cp) {
                                    Some(ch) => s.push(ch),
                                    None => return Err(HiveError::Parse("bad \\u escape".into())),
                                }
                            }
                            continue;
                        }
                        other => {
                            return Err(HiveError::Parse(format!(
                                "bad escape `\\{}` at byte {}",
                                other as char, self.i
                            )))
                        }
                    }
                    self.i += 1;
                }
                b => {
                    if b < 0x80 {
                        s.push(b as char);
                        self.i += 1;
                    } else {
                        let rest = core::str::from_utf8(&self.src[self.i..])
                            .map_err(|_| HiveError::Parse("bad utf8".into()))?;
                        let Some(ch) = rest.chars().next() else {
                            return Err(HiveError::Parse("bad utf8".into()));
                        };
                        s.push(ch);
                        self.i += ch.len_utf8();
                    }
                }
            }
        }
        Err(HiveError::Parse("unterminated string".into()))
    }

    fn parse_object(&mut self) -> Result<Json> {
        self.i += 1; // {
        let mut entries = Vec::new();
        loop {
            self.skip_ws_comments();
            if self.peek() == Some(b'}') {
                self.i += 1;
                break;
            }
            let key = self.parse_string()?;
            self.skip_ws_comments();
            if self.peek() != Some(b':') {
                return Err(HiveError::Parse(format!("expected `:` at byte {}", self.i)));
            }
            self.i += 1;
            let val = self.parse_value()?;
            entries.push((key, val));
            self.skip_ws_comments();
            if self.peek() == Some(b',') {
                self.i += 1;
                continue;
            }
            if self.peek() == Some(b'}') {
                self.i += 1;
                break;
            }
            return Err(HiveError::Parse(format!(
                "expected `,` or `}}` at byte {}",
                self.i
            )));
        }
        Ok(Json::Object(entries))
    }

    fn parse_array(&mut self) -> Result<Json> {
        self.i += 1; // [
        let mut items = Vec::new();
        loop {
            self.skip_ws_comments();
            if self.peek() == Some(b']') {
                self.i += 1;
                break;
            }
            items.push(self.parse_value()?);
            self.skip_ws_comments();
            if self.peek() == Some(b',') {
                self.i += 1;
                continue;
            }
            if self.peek() == Some(b']') {
                self.i += 1;
                break;
            }
            return Err(HiveError::Parse(format!(
                "expected `,` or `]` at byte {}",
                self.i
            )));
        }
        Ok(Json::Array(items))
    }

    fn parse_at(&mut self) -> Result<Json> {
        // `@caps(Kind:arg:...)` or `@handle(Kind, "id")`
        self.i += 1; // @
        let start = self.i;
        while matches!(self.peek(), Some(b'a'..=b'z') | Some(b'A'..=b'Z')) {
            self.i += 1;
        }
        let kw = core::str::from_utf8(&self.src[start..self.i])
            .map_err(|_| HiveError::Parse("bad @ expr".into()))?
            .to_string();
        if self.peek() != Some(b'(') {
            return Err(HiveError::Parse(format!("expected `(` after `@{kw}`")));
        }
        self.i += 1;
        if kw == "caps" {
            // Read until `)`.
            let inner_start = self.i;
            while self.i < self.src.len() && self.src[self.i] != b')' {
                self.i += 1;
            }
            let inner = core::str::from_utf8(&self.src[inner_start..self.i])
                .map_err(|_| HiveError::Parse("bad @caps".into()))?
                .trim()
                .to_string();
            if self.peek() != Some(b')') {
                return Err(HiveError::Parse("unterminated @caps".into()));
            }
            self.i += 1;
            Ok(Json::Caps(format!("@caps({inner})")))
        } else if kw == "handle" {
            self.skip_ws_comments();
            let kind_start = self.i;
            while matches!(
                self.peek(),
                Some(b'a'..=b'z') | Some(b'A'..=b'Z') | Some(b'0'..=b'9') | Some(b'_')
            ) {
                self.i += 1;
            }
            let kind = core::str::from_utf8(&self.src[kind_start..self.i])
                .map_err(|_| HiveError::Parse("bad @handle kind".into()))?
                .to_string();
            self.skip_ws_comments();
            if self.peek() != Some(b',') {
                return Err(HiveError::Parse("expected `,` in @handle".into()));
            }
            self.i += 1;
            self.skip_ws_comments();
            let id = if self.peek() == Some(b'"') {
                self.parse_string()?
            } else {
                let s = self.i;
                while matches!(
                    self.peek(),
                    Some(b'a'..=b'z')
                        | Some(b'A'..=b'Z')
                        | Some(b'0'..=b'9')
                        | Some(b'_')
                        | Some(b'-')
                ) {
                    self.i += 1;
                }
                core::str::from_utf8(&self.src[s..self.i])
                    .map_err(|_| HiveError::Parse("bad @handle id".into()))?
                    .to_string()
            };
            self.skip_ws_comments();
            if self.peek() != Some(b')') {
                return Err(HiveError::Parse("unterminated @handle".into()));
            }
            self.i += 1;
            Ok(Json::Handle(kind, id))
        } else {
            Err(HiveError::Parse(format!("unknown `@{kw}`")))
        }
    }
}

fn emit_json(v: &Json, path: &str, root: &mut TreeNode) -> Result<()> {
    match v {
        Json::Object(entries) => {
            for (k, val) in entries {
                // `encrypted: true` marks the subtree; values are stored
                // as-is here — encryption happens at write time with a key.
                if k == "encrypted" {
                    if let Json::Bool(true) = val {
                        // Mark current dir encrypted.
                        if !path.is_empty() {
                            let parts = crate::tree::split_path(path);
                            let mut cur = &mut *root;
                            for part in &parts {
                                cur = cur.ensure_dir(part);
                            }
                            cur.encrypted = true;
                        }
                        continue;
                    }
                }
                let child_path = if path.is_empty() {
                    format!("/{k}")
                } else {
                    format!("{path}/{k}")
                };
                emit_json(val, &child_path, root)?;
            }
            Ok(())
        }
        Json::Str(s) => {
            root.set(path, Value::Str(s.clone()));
            Ok(())
        }
        Json::Int(n) => {
            root.set(path, Value::Int(*n));
            Ok(())
        }
        Json::Bool(b) => {
            root.set(path, Value::Bool(*b));
            Ok(())
        }
        Json::Null => Ok(()),
        Json::Caps(s) => {
            root.set(path, Value::Caps(s.clone()));
            Ok(())
        }
        Json::Handle(kind, id) => {
            root.set(path, Value::HandleRef(format!("{kind}:{id}")));
            Ok(())
        }
        Json::Array(items) => {
            // Arrays encode as comma-joined string (same as .hrl lists).
            let mut s = String::new();
            for (i, item) in items.iter().enumerate() {
                if i > 0 {
                    s.push(',');
                }
                match item {
                    Json::Str(x) => s.push_str(x),
                    Json::Int(n) => s.push_str(&n.to_string()),
                    Json::Bool(b) => s.push_str(if *b { "true" } else { "false" }),
                    _ => {
                        return Err(HiveError::Parse(
                            "nested arrays/objects not supported".into(),
                        ))
                    }
                }
            }
            root.set(path, Value::Str(s));
            Ok(())
        }
    }
}
