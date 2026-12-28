//! Interactive prompt, VT line editing, Tab completion, and table rendering for `hsh-windows`.

use std::fs;
use std::io::{self, Write};

use hsh_core::{ShellEnv, Value};

use crate::builtins::BUILTIN_NAMES;
use crate::editor::{EditorAction, LineEditor, VtParser};
use crate::ffi::{self, RawConsoleGuard};
use crate::host::WindowsHost;
use crate::paths;

pub enum ReadLineResult {
    Line(String),
    Interrupted,
    Eof,
}

/// Format a `Value` for terminal output (aligned ASCII/Unicode columns for `Table`).
pub fn render_output_value(val: &Value) -> String {
    match val {
        Value::Table(table) => {
            if table.columns.is_empty() {
                return String::new();
            }
            let max_cols = table.columns.len();
            let mut widths: Vec<usize> = table.columns.iter().map(|c| c.chars().count()).collect();
            for row in &table.rows {
                for (i, cell) in row.iter().take(max_cols).enumerate() {
                    let w = cell.chars().count();
                    if w > widths[i] {
                        widths[i] = w;
                    }
                }
            }
            let _term_cols = ffi::terminal_cols();

            let mut out = String::new();
            for (i, col) in table.columns.iter().enumerate() {
                if i > 0 {
                    out.push_str("  ");
                }
                let pad = widths[i].saturating_sub(col.chars().count());
                out.push_str(col);
                for _ in 0..pad {
                    out.push(' ');
                }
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
            for row in &table.rows {
                out.push('\n');
                for (i, cell) in row.iter().take(max_cols).enumerate() {
                    if i > 0 {
                        out.push_str("  ");
                    }
                    let pad = widths[i].saturating_sub(cell.chars().count());
                    out.push_str(cell);
                    for _ in 0..pad {
                        out.push(' ');
                    }
                }
            }
            out
        }
        other => other.into_text(),
    }
}

fn format_prompt(host: &WindowsHost, last_status: i32, vt_enabled: bool) -> String {
    let cwd = host.cwd().display();
    if vt_enabled {
        let status_color = if last_status == 0 { "32" } else { "31" };
        format!("\x1b[36m{cwd}\x1b[0m \x1b[{status_color}m>\x1b[0m ")
    } else if last_status == 0 {
        format!("{cwd} > ")
    } else {
        format!("{cwd} [{last_status}] > ")
    }
}

fn complete_token(host: &WindowsHost, prefix: &str) -> Vec<String> {
    let mut matches: Vec<String> = Vec::new();
    for &b in BUILTIN_NAMES {
        if b.starts_with(prefix) {
            matches.push(String::from(b));
        }
    }
    if let Ok(entries) = fs::read_dir(host.cwd()) {
        for entry in entries.flatten() {
            let name = entry.file_name().to_string_lossy().into_owned();
            let hit = if cfg!(windows) {
                name.to_ascii_lowercase()
                    .starts_with(&prefix.to_ascii_lowercase())
            } else {
                name.starts_with(prefix)
            };
            if hit && !matches.contains(&name) {
                matches.push(name);
            }
        }
    }
    matches.sort();
    matches
}

fn redraw_line(stdout: &mut io::Stdout, prompt: &str, text: &str, cursor: usize) -> io::Result<()> {
    write!(stdout, "\r\x1b[2K{prompt}{text}")?;
    let total_chars = text.chars().count();
    let move_left = total_chars.saturating_sub(cursor);
    if move_left > 0 {
        write!(stdout, "\x1b[{move_left}D")?;
    }
    stdout.flush()
}

/// Read one statement from interactive stdin with VT line editing when available.
pub fn read_interactive_statement(
    host: &WindowsHost,
    _env: &ShellEnv,
    last_status: i32,
    vt_enabled: bool,
) -> io::Result<ReadLineResult> {
    let prompt = format_prompt(host, last_status, vt_enabled);
    let mut stdout = io::stdout();

    if vt_enabled {
        if let Some(mut raw) = RawConsoleGuard::enter() {
            let mut parser = VtParser::new();
            let mut editor = LineEditor::new(host.history());
            redraw_line(&mut stdout, &prompt, "", 0)?;
            while let Some(byte) = raw.read_byte() {
                let Some(key) = parser.feed(byte) else {
                    continue;
                };
                match editor.handle_key(key, |prefix| complete_token(host, prefix)) {
                    EditorAction::Redraw => {
                        redraw_line(&mut stdout, &prompt, &editor.text(), editor.cursor())?;
                    }
                    EditorAction::Submit(line) => {
                        writeln!(stdout)?;
                        stdout.flush()?;
                        return Ok(ReadLineResult::Line(line));
                    }
                    EditorAction::Interrupt => {
                        writeln!(stdout, "^C")?;
                        stdout.flush()?;
                        return Ok(ReadLineResult::Interrupted);
                    }
                    EditorAction::Eof => {
                        writeln!(stdout)?;
                        stdout.flush()?;
                        return Ok(ReadLineResult::Eof);
                    }
                    EditorAction::ClearScreen => {
                        write!(stdout, "\x1b[2J\x1b[H")?;
                        redraw_line(&mut stdout, &prompt, &editor.text(), editor.cursor())?;
                    }
                    EditorAction::ShowCompletions(items) => {
                        writeln!(stdout, "\n{}", items.join("  "))?;
                        redraw_line(&mut stdout, &prompt, &editor.text(), editor.cursor())?;
                    }
                }
            }
            return Ok(ReadLineResult::Eof);
        }
    }

    stdout.write_all(prompt.as_bytes())?;
    stdout.flush()?;
    let mut line = String::new();
    let n = io::stdin().read_line(&mut line)?;
    if n == 0 {
        return Ok(ReadLineResult::Eof);
    }
    Ok(ReadLineResult::Line(String::from(paths::strip_crlf(&line))))
}
