//! Interactive prompt & table rendering for `hsh-windows`.

use std::io::{self, Write};

use hsh_core::{ShellEnv, Value};

use crate::ffi;
use crate::host::WindowsHost;
use crate::paths;

pub enum ReadLineResult {
    Line(String),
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
            let term_cols = ffi::terminal_cols();
            let _ = term_cols;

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

/// Read one statement from interactive stdin with a status-aware prompt.
pub fn read_interactive_statement(
    host: &WindowsHost,
    _env: &ShellEnv,
    last_status: i32,
    vt_enabled: bool,
) -> io::Result<ReadLineResult> {
    let cwd = host.cwd().display();
    let prompt = if vt_enabled {
        let status_color = if last_status == 0 { "32" } else { "31" };
        format!("\x1b[36m{cwd}\x1b[0m \x1b[{status_color}m>\x1b[0m ")
    } else if last_status == 0 {
        format!("{cwd} > ")
    } else {
        format!("{cwd} [{last_status}] > ")
    };

    let mut stdout = io::stdout();
    stdout.write_all(prompt.as_bytes())?;
    stdout.flush()?;

    let mut line = String::new();
    let n = io::stdin().read_line(&mut line)?;
    if n == 0 {
        return Ok(ReadLineResult::Eof);
    }
    Ok(ReadLineResult::Line(String::from(paths::strip_crlf(&line))))
}
