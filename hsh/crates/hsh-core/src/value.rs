//! Structured values and Nushell-inspired table pipeline operators.

use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec::Vec;
use core::cmp::Ordering;
use core::fmt::Write;

use crate::ast::CmpOp;

/// Tabular value with named columns and string cells.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Table {
    pub columns: Vec<String>,
    pub rows: Vec<Vec<String>>,
}

/// Dynamically-typed shell value flowing through variables and pipes.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Value {
    Empty,
    Text(String),
    Int(i64),
    Bool(bool),
    List(Vec<Value>),
    Table(Table),
}

impl Value {
    /// Convert any value into a plain display string (tables render cleanly).
    pub fn into_text(&self) -> String {
        match self {
            Value::Empty => String::new(),
            Value::Text(s) => s.clone(),
            Value::Int(n) => format!("{n}"),
            Value::Bool(b) => String::from(if *b { "true" } else { "false" }),
            Value::List(items) => {
                let mut out = String::new();
                for (i, item) in items.iter().enumerate() {
                    if i > 0 {
                        out.push('\n');
                    }
                    out.push_str(&item.into_text());
                }
                out
            }
            Value::Table(tbl) => tbl.render(),
        }
    }

    /// Convert to TSV/wire text when piping into an external ELF `stdin`.
    pub fn to_pipe_bytes(&self) -> Vec<u8> {
        let mut bytes = match self {
            Value::Empty => return Vec::new(),
            Value::Table(tbl) => tbl.to_tsv().into_bytes(),
            other => other.into_text().into_bytes(),
        };
        if !bytes.is_empty() && !bytes.ends_with(b"\n") {
            bytes.push(b'\n');
        }
        bytes
    }

    /// Evaluate truthiness (`false`, `0`, empty text/list/table -> false).
    pub fn is_truthy(&self) -> bool {
        match self {
            Value::Empty => false,
            Value::Bool(b) => *b,
            Value::Int(n) => *n != 0,
            Value::Text(s) => !s.is_empty() && s != "false" && s != "0",
            Value::List(items) => !items.is_empty(),
            Value::Table(tbl) => !tbl.rows.is_empty(),
        }
    }
}

impl Table {
    /// Construct an empty table with the given column headers.
    pub fn new(columns: Vec<String>) -> Self {
        Self {
            columns,
            rows: Vec::new(),
        }
    }

    /// Parse tab-separated text (`col1\tcol2\n...`) into a [`Table`].
    pub fn from_tsv(input: &str) -> Option<Self> {
        let mut lines = input.lines().filter(|l| !l.trim().is_empty());
        let header = lines.next()?;
        if !header.contains('\t') {
            return None;
        }
        let mut columns: Vec<String> = header.split('\t').map(|s| String::from(s.trim())).collect();
        if columns.is_empty() {
            return None;
        }
        let mut rows: Vec<Vec<String>> = Vec::new();
        for line in lines {
            rows.push(line.split('\t').map(|s| String::from(s.trim())).collect());
        }
        // Keep rows wider than the header (the supervisor `state` row carries
        // more fields than the `pci` table header names): widen the header
        // with empty names instead of silently dropping the extra cells.
        let ncols = columns
            .len()
            .max(rows.iter().map(Vec::len).max().unwrap_or(0));
        columns.resize(ncols, String::new());
        for row in &mut rows {
            row.resize(ncols, String::new());
        }
        Some(Self { columns, rows })
    }

    /// Serialize back to TSV text.
    pub fn to_tsv(&self) -> String {
        let mut out = String::new();
        out.push_str(&self.columns.join("\t"));
        out.push('\n');
        for row in &self.rows {
            out.push_str(&row.join("\t"));
            out.push('\n');
        }
        out
    }

    /// Parse RFC 4180 comma-separated values (`col1,col2\n...`) into a [`Table`].
    pub fn from_csv(input: &str) -> Option<Self> {
        let records = parse_csv_records(input);
        let mut iter = records
            .into_iter()
            .filter(|r| !(r.len() == 1 && r[0].trim().is_empty()));
        let header = iter.next()?;
        if header.is_empty() {
            return None;
        }
        let columns: Vec<String> = header.into_iter().map(|s| String::from(s.trim())).collect();
        let ncols = columns.len();
        let mut rows = Vec::new();
        for mut rec in iter {
            rec.resize(ncols, String::new());
            rows.push(rec);
        }
        Some(Self { columns, rows })
    }

    /// Serialize [`Table`] into RFC 4180 CSV text.
    pub fn to_csv(&self) -> String {
        let mut out = String::new();
        write_csv_row(&mut out, &self.columns);
        for row in &self.rows {
            write_csv_row(&mut out, row);
        }
        out
    }

    /// Parse whitespace-aligned UNIX command output (`df -h`, `ps aux`, `free -m`) into a [`Table`].
    ///
    /// Trailing tokens beyond the header column count are merged into the final
    /// column so command lines with spaces remain intact.
    pub fn from_cols(input: &str) -> Option<Self> {
        let mut lines = input.lines().filter(|l| !l.trim().is_empty());
        let header = lines.next()?;
        let columns: Vec<String> = header.split_whitespace().map(String::from).collect();
        let ncols = columns.len();
        if ncols == 0 {
            return None;
        }
        let mut rows = Vec::new();
        for line in lines {
            let trimmed = line.trim();
            // Skip ASCII divider rows (`---  ----`).
            if trimmed
                .bytes()
                .all(|b| matches!(b, b'-' | b'=' | b' ' | b'\t'))
            {
                continue;
            }
            let mut row = Vec::with_capacity(ncols);
            let mut rest = trimmed;
            for col_idx in 0..ncols {
                rest = rest.trim_start();
                if rest.is_empty() {
                    row.push(String::new());
                } else if col_idx + 1 == ncols {
                    row.push(String::from(rest.trim_end()));
                    rest = "";
                } else if let Some(ws_pos) = rest.find(char::is_whitespace) {
                    row.push(String::from(&rest[..ws_pos]));
                    rest = &rest[ws_pos..];
                } else {
                    row.push(String::from(rest));
                    rest = "";
                }
            }
            rows.push(row);
        }
        Some(Self { columns, rows })
    }

    /// Parse a JSON array of objects, single JSON object, or JSON scalar array into a [`Table`].
    pub fn from_json(input: &str) -> Result<Self, String> {
        let mut parser = JsonParser::new(input);
        let root = parser.parse_value()?;
        parser.skip_ws();
        if parser.pos < parser.bytes.len() {
            return Err(String::from("from-json: trailing data after JSON value"));
        }
        match root {
            JsonVal::Array(items) => {
                if items.is_empty() {
                    return Ok(Self::new(Vec::new()));
                }
                if items.iter().all(|v| matches!(v, JsonVal::Object(_))) {
                    let mut columns: Vec<String> = Vec::new();
                    for item in &items {
                        if let JsonVal::Object(entries) = item {
                            for (k, _) in entries {
                                if !columns.iter().any(|c| c == k) {
                                    columns.push(k.clone());
                                }
                            }
                        }
                    }
                    let mut rows = Vec::with_capacity(items.len());
                    for item in &items {
                        if let JsonVal::Object(entries) = item {
                            let mut row = Vec::with_capacity(columns.len());
                            for col in &columns {
                                let cell = entries
                                    .iter()
                                    .find(|(k, _)| k == col)
                                    .map(|(_, v)| v.to_cell_string())
                                    .unwrap_or_default();
                                row.push(cell);
                            }
                            rows.push(row);
                        }
                    }
                    Ok(Self { columns, rows })
                } else {
                    let rows = items
                        .into_iter()
                        .map(|v| alloc::vec![v.to_cell_string()])
                        .collect();
                    Ok(Self {
                        columns: alloc::vec![String::from("value")],
                        rows,
                    })
                }
            }
            JsonVal::Object(entries) => {
                let rows = entries
                    .into_iter()
                    .map(|(k, v)| alloc::vec![k, v.to_cell_string()])
                    .collect();
                Ok(Self {
                    columns: alloc::vec![String::from("key"), String::from("value")],
                    rows,
                })
            }
            scalar => Ok(Self {
                columns: alloc::vec![String::from("value")],
                rows: alloc::vec![alloc::vec![scalar.to_cell_string()]],
            }),
        }
    }

    /// Serialize [`Table`] into a formatted JSON array of objects.
    pub fn to_json(&self) -> String {
        let mut out = String::from("[");
        for (r_idx, row) in self.rows.iter().enumerate() {
            if r_idx > 0 {
                out.push(',');
            }
            out.push_str("\n  {");
            for (c_idx, col) in self.columns.iter().enumerate() {
                if c_idx > 0 {
                    out.push_str(", ");
                }
                write_json_escaped(&mut out, col);
                out.push_str(": ");
                let cell = row.get(c_idx).map(String::as_str).unwrap_or("");
                if let Ok(int_val) = cell.parse::<i64>() {
                    if format!("{int_val}") == cell {
                        let _ = write!(out, "{int_val}");
                        continue;
                    }
                }
                if cell == "true" || cell == "false" {
                    out.push_str(cell);
                } else {
                    write_json_escaped(&mut out, cell);
                }
            }
            out.push('}');
        }
        if !self.rows.is_empty() {
            out.push('\n');
        }
        out.push(']');
        out
    }

    /// Render as a neat column-aligned ASCII table.
    pub fn render(&self) -> String {
        if self.columns.is_empty() {
            return String::new();
        }
        let mut widths: Vec<usize> = self.columns.iter().map(|c| c.len()).collect();
        for row in &self.rows {
            for (idx, cell) in row.iter().enumerate() {
                if idx < widths.len() {
                    widths[idx] = widths[idx].max(cell.len());
                }
            }
        }
        let mut out = String::new();
        for (i, col) in self.columns.iter().enumerate() {
            if i > 0 {
                out.push_str("  ");
            }
            let _ = write!(out, "{:<width$}", col, width = widths[i]);
        }
        out.push('\n');
        for (i, w) in widths.iter().enumerate() {
            if i > 0 {
                out.push_str("  ");
            }
            for _ in 0..*w {
                out.push('-');
            }
        }
        out.push('\n');
        for row in &self.rows {
            for (i, w) in widths.iter().enumerate() {
                if i > 0 {
                    out.push_str("  ");
                }
                let cell = row.get(i).map(String::as_str).unwrap_or("");
                let _ = write!(out, "{:<width$}", cell, width = *w);
            }
            out.push('\n');
        }
        out
    }

    fn col_index(&self, name: &str) -> Option<usize> {
        self.columns
            .iter()
            .position(|c| c.eq_ignore_ascii_case(name))
    }

    /// Filter rows with `where <col> <op> <val>`.
    pub fn filter_where(&self, col: &str, op: CmpOp, rhs: &str) -> Result<Self, String> {
        let idx = self
            .col_index(col)
            .ok_or_else(|| format!("unknown column '{col}'"))?;
        let mut rows = Vec::new();
        for row in &self.rows {
            let lhs = row.get(idx).map(String::as_str).unwrap_or("");
            if compare_cells(lhs, op, rhs) {
                rows.push(row.clone());
            }
        }
        Ok(Self {
            columns: self.columns.clone(),
            rows,
        })
    }

    /// Project columns `select <col1> [<col2> ...]`.
    pub fn select_cols(&self, cols: &[String]) -> Result<Self, String> {
        let mut indices = Vec::with_capacity(cols.len());
        let mut new_cols = Vec::with_capacity(cols.len());
        for col in cols {
            let idx = self
                .col_index(col)
                .ok_or_else(|| format!("unknown column '{col}'"))?;
            indices.push(idx);
            new_cols.push(self.columns[idx].clone());
        }
        let mut rows = Vec::with_capacity(self.rows.len());
        for row in &self.rows {
            let projected = indices
                .iter()
                .map(|&idx| row.get(idx).cloned().unwrap_or_default())
                .collect();
            rows.push(projected);
        }
        Ok(Self {
            columns: new_cols,
            rows,
        })
    }

    /// Sort rows by `col` (default first column), ascending or descending.
    pub fn sort_by(&self, col: Option<&str>, desc: bool) -> Result<Self, String> {
        let idx = match col {
            Some(c) => self
                .col_index(c)
                .ok_or_else(|| format!("unknown column '{c}'"))?,
            None => 0,
        };
        let mut rows = self.rows.clone();
        rows.sort_by(|a, b| {
            let sa = a.get(idx).map(String::as_str).unwrap_or("");
            let sb = b.get(idx).map(String::as_str).unwrap_or("");
            let ord = cmp_scalar(sa, sb);
            if desc {
                ord.reverse()
            } else {
                ord
            }
        });
        Ok(Self {
            columns: self.columns.clone(),
            rows,
        })
    }

    /// Keep first `n` rows.
    pub fn head(&self, n: usize) -> Self {
        Self {
            columns: self.columns.clone(),
            rows: self.rows.iter().take(n).cloned().collect(),
        }
    }

    /// Keep last `n` rows.
    pub fn tail(&self, n: usize) -> Self {
        let skip = self.rows.len().saturating_sub(n);
        Self {
            columns: self.columns.clone(),
            rows: self.rows.iter().skip(skip).cloned().collect(),
        }
    }

    /// Filter rows containing `pattern` (case-insensitive) in any column.
    pub fn grep(&self, pattern: &str) -> Self {
        let pat_lower = pattern.to_ascii_lowercase();
        let rows = self
            .rows
            .iter()
            .filter(|row| {
                row.iter()
                    .any(|cell| cell.to_ascii_lowercase().contains(&pat_lower))
            })
            .cloned()
            .collect();
        Self {
            columns: self.columns.clone(),
            rows,
        }
    }
}

/// Compare two cell/scalar strings numerically if both parse as integers/hex, else lexicographically.
pub fn cmp_scalar(lhs: &str, rhs: &str) -> Ordering {
    if let (Some(a), Some(b)) = (parse_num(lhs), parse_num(rhs)) {
        return a.cmp(&b);
    }
    lhs.to_ascii_lowercase().cmp(&rhs.to_ascii_lowercase())
}

fn parse_num(s: &str) -> Option<i128> {
    let t = s.trim();
    if let Some(hex) = t.strip_prefix("0x").or_else(|| t.strip_prefix("0X")) {
        return i128::from_str_radix(hex, 16).ok();
    }
    t.parse::<i128>().ok()
}

/// Evaluate a binary comparison `lhs <op> rhs`.
pub fn compare_cells(lhs: &str, op: CmpOp, rhs: &str) -> bool {
    match op {
        CmpOp::Eq => {
            if let (Some(a), Some(b)) = (parse_num(lhs), parse_num(rhs)) {
                a == b
            } else {
                lhs.eq_ignore_ascii_case(rhs)
            }
        }
        CmpOp::Ne => !compare_cells(lhs, CmpOp::Eq, rhs),
        CmpOp::Lt => cmp_scalar(lhs, rhs) == Ordering::Less,
        CmpOp::Gt => cmp_scalar(lhs, rhs) == Ordering::Greater,
        CmpOp::Le => cmp_scalar(lhs, rhs) != Ordering::Greater,
        CmpOp::Ge => cmp_scalar(lhs, rhs) != Ordering::Less,
        CmpOp::Contains => lhs.to_ascii_lowercase().contains(&rhs.to_ascii_lowercase()),
    }
}

/// Run a built-in table/text transform (`where`, `select`, `sort`, `head`, `tail`, `count`, `grep`).
/// Returns `Ok(Some(value))` if `cmd` is a stream/table filter, or `Ok(None)` if not.
pub fn try_apply_pipe_builtin(
    cmd: &str,
    args: &[String],
    input: &Value,
) -> Result<Option<Value>, String> {
    match cmd {
        "where" => {
            if args.len() < 3 {
                return Err(String::from("usage: where <col> <op> <value>"));
            }
            let op = match args[1].as_str() {
                "==" => CmpOp::Eq,
                "!=" => CmpOp::Ne,
                "<" => CmpOp::Lt,
                ">" => CmpOp::Gt,
                "<=" => CmpOp::Le,
                ">=" => CmpOp::Ge,
                "contains" => CmpOp::Contains,
                other => return Err(alloc::format!("invalid where operator '{other}'")),
            };
            let tbl = match input {
                Value::Table(t) => t.clone(),
                Value::Text(s) => {
                    Table::from_tsv(s).ok_or_else(|| String::from("where requires table input"))?
                }
                _ => return Err(String::from("where requires table input")),
            };
            Ok(Some(Value::Table(
                tbl.filter_where(&args[0], op, &args[2])?,
            )))
        }
        "select" => {
            if args.is_empty() {
                return Err(String::from("usage: select <col1> [<col2> ...]"));
            }
            let tbl = match input {
                Value::Table(t) => t.clone(),
                Value::Text(s) => {
                    Table::from_tsv(s).ok_or_else(|| String::from("select requires table input"))?
                }
                _ => return Err(String::from("select requires table input")),
            };
            Ok(Some(Value::Table(tbl.select_cols(args)?)))
        }
        "sort" => {
            let mut desc = false;
            let mut col: Option<&str> = None;
            for arg in args {
                if arg == "--desc" || arg == "-r" {
                    desc = true;
                } else {
                    col = Some(arg.as_str());
                }
            }
            match input {
                Value::Table(t) => Ok(Some(Value::Table(t.sort_by(col, desc)?))),
                Value::Text(s) => {
                    if let Some(t) = Table::from_tsv(s) {
                        Ok(Some(Value::Table(t.sort_by(col, desc)?)))
                    } else {
                        let mut lines: Vec<&str> = s.lines().collect();
                        lines.sort_by(|a, b| if desc { b.cmp(a) } else { a.cmp(b) });
                        Ok(Some(Value::Text(lines.join("\n"))))
                    }
                }
                Value::List(items) => {
                    let mut strs: Vec<String> = items.iter().map(Value::into_text).collect();
                    strs.sort_by(|a, b| {
                        let o = cmp_scalar(a, b);
                        if desc {
                            o.reverse()
                        } else {
                            o
                        }
                    });
                    Ok(Some(Value::List(
                        strs.into_iter().map(Value::Text).collect(),
                    )))
                }
                _ => Ok(Some(input.clone())),
            }
        }
        "head" => {
            let n = args
                .first()
                .and_then(|s| s.parse::<usize>().ok())
                .unwrap_or(10);
            match input {
                Value::Table(t) => Ok(Some(Value::Table(t.head(n)))),
                Value::List(items) => {
                    Ok(Some(Value::List(items.iter().take(n).cloned().collect())))
                }
                other => {
                    let txt = other.into_text();
                    let out: Vec<&str> = txt.lines().take(n).collect();
                    Ok(Some(Value::Text(out.join("\n"))))
                }
            }
        }
        "tail" => {
            let n = args
                .first()
                .and_then(|s| s.parse::<usize>().ok())
                .unwrap_or(10);
            match input {
                Value::Table(t) => Ok(Some(Value::Table(t.tail(n)))),
                Value::List(items) => {
                    let skip = items.len().saturating_sub(n);
                    Ok(Some(Value::List(
                        items.iter().skip(skip).cloned().collect(),
                    )))
                }
                other => {
                    let txt = other.into_text();
                    let lines: Vec<&str> = txt.lines().collect();
                    let skip = lines.len().saturating_sub(n);
                    Ok(Some(Value::Text(lines[skip..].join("\n"))))
                }
            }
        }
        "count" => {
            let n = match input {
                Value::Empty => 0,
                Value::Table(t) => t.rows.len() as i64,
                Value::List(items) => items.len() as i64,
                Value::Text(s) => s.lines().filter(|l| !l.is_empty()).count() as i64,
                _ => 1,
            };
            Ok(Some(Value::Text(n.to_string())))
        }
        "grep" => {
            let pat = args
                .first()
                .ok_or_else(|| String::from("usage: grep <pattern>"))?;
            match input {
                Value::Table(t) => Ok(Some(Value::Table(t.grep(pat)))),
                other => {
                    let pat_l = pat.to_ascii_lowercase();
                    let txt = other.into_text();
                    let matched: Vec<&str> = txt
                        .lines()
                        .filter(|l| l.to_ascii_lowercase().contains(&pat_l))
                        .collect();
                    Ok(Some(Value::Text(matched.join("\n"))))
                }
            }
        }
        "from-tsv" => {
            let txt = input.into_text();
            let tbl = Table::from_tsv(&txt).unwrap_or_else(|| Table::new(Vec::new()));
            Ok(Some(Value::Table(tbl)))
        }
        "from-csv" => {
            let txt = input.into_text();
            let tbl = Table::from_csv(&txt).unwrap_or_else(|| Table::new(Vec::new()));
            Ok(Some(Value::Table(tbl)))
        }
        "from-cols" | "from-ssv" => {
            let txt = input.into_text();
            let tbl = Table::from_cols(&txt).unwrap_or_else(|| Table::new(Vec::new()));
            Ok(Some(Value::Table(tbl)))
        }
        "from-json" => {
            let txt = input.into_text();
            let tbl = Table::from_json(&txt)?;
            Ok(Some(Value::Table(tbl)))
        }
        "to-tsv" => match input {
            Value::Table(t) => Ok(Some(Value::Text(String::from(
                t.to_tsv().trim_end_matches('\n'),
            )))),
            other => Ok(Some(Value::Text(other.into_text()))),
        },
        "to-csv" => match input {
            Value::Table(t) => Ok(Some(Value::Text(String::from(
                t.to_csv().trim_end_matches('\n'),
            )))),
            other => Ok(Some(Value::Text(other.into_text()))),
        },
        "to-json" => match input {
            Value::Table(t) => Ok(Some(Value::Text(t.to_json()))),
            Value::List(items) => {
                let mut out = String::from("[");
                for (idx, item) in items.iter().enumerate() {
                    if idx > 0 {
                        out.push_str(", ");
                    }
                    write_json_escaped(&mut out, &item.into_text());
                }
                out.push(']');
                Ok(Some(Value::Text(out)))
            }
            other => {
                let mut out = String::new();
                write_json_escaped(&mut out, &other.into_text());
                Ok(Some(Value::Text(out)))
            }
        },
        _ => Ok(None),
    }
}

fn parse_csv_records(input: &str) -> Vec<Vec<String>> {
    let mut records = Vec::new();
    let mut row = Vec::new();
    let mut field = String::new();
    let mut in_quotes = false;
    let mut chars = input.chars().peekable();

    while let Some(c) = chars.next() {
        if in_quotes {
            if c == '"' {
                if chars.peek() == Some(&'"') {
                    let _ = chars.next();
                    field.push('"');
                } else {
                    in_quotes = false;
                }
            } else {
                field.push(c);
            }
        } else {
            match c {
                '"' => in_quotes = true,
                ',' => {
                    row.push(core::mem::take(&mut field));
                }
                '\r' => {
                    if chars.peek() == Some(&'\n') {
                        let _ = chars.next();
                    }
                    row.push(core::mem::take(&mut field));
                    records.push(core::mem::take(&mut row));
                }
                '\n' => {
                    row.push(core::mem::take(&mut field));
                    records.push(core::mem::take(&mut row));
                }
                _ => field.push(c),
            }
        }
    }
    if !field.is_empty() || !row.is_empty() {
        row.push(field);
        records.push(row);
    }
    records
}

fn write_csv_row(out: &mut String, fields: &[String]) {
    for (idx, cell) in fields.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        if cell.contains([',', '"', '\n', '\r']) {
            out.push('"');
            for ch in cell.chars() {
                if ch == '"' {
                    out.push_str("\"\"");
                } else {
                    out.push(ch);
                }
            }
            out.push('"');
        } else {
            out.push_str(cell);
        }
    }
    out.push('\n');
}

fn write_json_escaped(out: &mut String, s: &str) {
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out.push('"');
}

enum JsonVal {
    Null,
    Bool(bool),
    Number(String),
    Str(String),
    Array(Vec<JsonVal>),
    Object(Vec<(String, JsonVal)>),
}

impl JsonVal {
    fn to_cell_string(&self) -> String {
        match self {
            Self::Null => String::new(),
            Self::Bool(b) => String::from(if *b { "true" } else { "false" }),
            Self::Number(n) | Self::Str(n) => n.clone(),
            Self::Array(items) => {
                let parts: Vec<String> = items.iter().map(Self::to_cell_string).collect();
                format!("[{}]", parts.join(", "))
            }
            Self::Object(entries) => {
                let parts: Vec<String> = entries
                    .iter()
                    .map(|(k, v)| format!("{k}: {}", v.to_cell_string()))
                    .collect();
                format!("{{{}}}", parts.join(", "))
            }
        }
    }
}

struct JsonParser<'a> {
    bytes: &'a [u8],
    pos: usize,
    depth: usize,
}

impl<'a> JsonParser<'a> {
    const MAX_DEPTH: usize = 32;

    fn new(src: &'a str) -> Self {
        Self {
            bytes: src.as_bytes(),
            pos: 0,
            depth: 0,
        }
    }

    fn skip_ws(&mut self) {
        while self.pos < self.bytes.len()
            && matches!(self.bytes[self.pos], b' ' | b'\t' | b'\r' | b'\n')
        {
            self.pos += 1;
        }
    }

    fn parse_value(&mut self) -> Result<JsonVal, String> {
        if self.depth >= Self::MAX_DEPTH {
            return Err(String::from("from-json: nesting depth limit exceeded"));
        }
        self.skip_ws();
        let b = *self
            .bytes
            .get(self.pos)
            .ok_or_else(|| String::from("from-json: unexpected end of JSON input"))?;
        match b {
            b'"' => self.parse_string().map(JsonVal::Str),
            b'{' => self.parse_object(),
            b'[' => self.parse_array(),
            b't' => self.expect_lit(b"true", JsonVal::Bool(true)),
            b'f' => self.expect_lit(b"false", JsonVal::Bool(false)),
            b'n' => self.expect_lit(b"null", JsonVal::Null),
            b'-' | b'0'..=b'9' => self.parse_number(),
            _ => Err(format!(
                "from-json: unexpected byte 0x{b:02x} at offset {}",
                self.pos
            )),
        }
    }

    fn expect_lit(&mut self, lit: &[u8], val: JsonVal) -> Result<JsonVal, String> {
        if self.bytes.get(self.pos..self.pos + lit.len()) == Some(lit) {
            self.pos += lit.len();
            Ok(val)
        } else {
            Err(format!("from-json: invalid literal at offset {}", self.pos))
        }
    }

    fn parse_number(&mut self) -> Result<JsonVal, String> {
        let start = self.pos;
        if self.bytes.get(self.pos) == Some(&b'-') {
            self.pos += 1;
        }
        while let Some(&b) = self.bytes.get(self.pos) {
            if b.is_ascii_digit() || matches!(b, b'.' | b'e' | b'E' | b'+' | b'-') {
                self.pos += 1;
            } else {
                break;
            }
        }
        let slice = core::str::from_utf8(&self.bytes[start..self.pos])
            .map_err(|_| String::from("from-json: invalid UTF-8 in number"))?;
        if slice.is_empty() || slice == "-" {
            return Err(String::from("from-json: empty number"));
        }
        Ok(JsonVal::Number(String::from(slice)))
    }

    fn parse_string(&mut self) -> Result<String, String> {
        self.pos += 1; // skip opening '"'
        let mut out = String::new();
        while self.pos < self.bytes.len() {
            let b = self.bytes[self.pos];
            if b == b'"' {
                self.pos += 1;
                return Ok(out);
            }
            if b == b'\\' {
                self.pos += 1;
                let esc = *self
                    .bytes
                    .get(self.pos)
                    .ok_or_else(|| String::from("from-json: unterminated string escape"))?;
                self.pos += 1;
                match esc {
                    b'"' => out.push('"'),
                    b'\\' => out.push('\\'),
                    b'/' => out.push('/'),
                    b'b' => out.push('\x08'),
                    b'f' => out.push('\x0c'),
                    b'n' => out.push('\n'),
                    b'r' => out.push('\r'),
                    b't' => out.push('\t'),
                    b'u' => {
                        let hex = self
                            .bytes
                            .get(self.pos..self.pos + 4)
                            .ok_or_else(|| String::from("from-json: short \\uXXXX escape"))?;
                        let hex_str = core::str::from_utf8(hex)
                            .map_err(|_| String::from("from-json: invalid \\uXXXX digits"))?;
                        let cp = u32::from_str_radix(hex_str, 16)
                            .map_err(|_| String::from("from-json: invalid \\uXXXX hex"))?;
                        self.pos += 4;
                        out.push(char::from_u32(cp).unwrap_or('\u{FFFD}'));
                    }
                    _ => return Err(format!("from-json: unsupported escape '\\{}'", esc as char)),
                }
                continue;
            }
            // Decode next UTF-8 scalar cleanly without unsafe.
            let rem = core::str::from_utf8(&self.bytes[self.pos..])
                .map_err(|_| String::from("from-json: invalid UTF-8 in string"))?;
            let ch = rem
                .chars()
                .next()
                .ok_or_else(|| String::from("from-json: empty UTF-8 tail"))?;
            out.push(ch);
            self.pos += ch.len_utf8();
        }
        Err(String::from("from-json: unterminated JSON string"))
    }

    fn parse_array(&mut self) -> Result<JsonVal, String> {
        self.depth += 1;
        self.pos += 1; // '['
        let mut items = Vec::new();
        self.skip_ws();
        if self.bytes.get(self.pos) == Some(&b']') {
            self.pos += 1;
            self.depth -= 1;
            return Ok(JsonVal::Array(items));
        }
        loop {
            items.push(self.parse_value()?);
            self.skip_ws();
            match self.bytes.get(self.pos) {
                Some(&b',') => self.pos += 1,
                Some(&b']') => {
                    self.pos += 1;
                    self.depth -= 1;
                    return Ok(JsonVal::Array(items));
                }
                _ => {
                    self.depth -= 1;
                    return Err(format!(
                        "from-json: expected ',' or ']' at offset {}",
                        self.pos
                    ));
                }
            }
        }
    }

    fn parse_object(&mut self) -> Result<JsonVal, String> {
        self.depth += 1;
        self.pos += 1; // '{'
        let mut entries = Vec::new();
        self.skip_ws();
        if self.bytes.get(self.pos) == Some(&b'}') {
            self.pos += 1;
            self.depth -= 1;
            return Ok(JsonVal::Object(entries));
        }
        loop {
            self.skip_ws();
            if self.bytes.get(self.pos) != Some(&b'"') {
                self.depth -= 1;
                return Err(format!(
                    "from-json: expected object key string at offset {}",
                    self.pos
                ));
            }
            let key = self.parse_string()?;
            self.skip_ws();
            if self.bytes.get(self.pos) != Some(&b':') {
                self.depth -= 1;
                return Err(format!(
                    "from-json: expected ':' after object key at offset {}",
                    self.pos
                ));
            }
            self.pos += 1;
            let val = self.parse_value()?;
            entries.push((key, val));
            self.skip_ws();
            match self.bytes.get(self.pos) {
                Some(&b',') => self.pos += 1,
                Some(&b'}') => {
                    self.pos += 1;
                    self.depth -= 1;
                    return Ok(JsonVal::Object(entries));
                }
                _ => {
                    self.depth -= 1;
                    return Err(format!(
                        "from-json: expected ',' or '}}' at offset {}",
                        self.pos
                    ));
                }
            }
        }
    }
}

#[cfg(test)]
mod tsv_wide_row_tests {
    use super::Table;

    #[test]
    fn from_tsv_keeps_cells_beyond_header_width() {
        let tsv = "kind\tstatus\nstate\tns=true\twr_stage=3\twr_ready=false\n";
        let tbl = Table::from_tsv(tsv).expect("tsv parses");
        assert_eq!(tbl.columns.len(), 4);
        assert_eq!(tbl.rows.len(), 1);
        assert_eq!(tbl.rows[0].len(), 4);
        assert_eq!(tbl.rows[0][3], "wr_ready=false");
        assert!(tbl.render().contains("wr_ready=false"));
    }
}
