//! Structured `Value::Table` builtins for `hsh-windows`.

use std::collections::BTreeMap;
use std::fs;
use std::path::Path;
#[cfg(windows)]
use std::process::Command;

use hsh_core::{ExecOutcome, Table, Value};

use crate::ffi;
use crate::paths;

pub const BUILTIN_NAMES: &[&str] = &[
    "ls", "dir", "ps", "env", "caps", "pwd", "cat", "type", "echo", "which", "where", "help",
    "cls", "clear", "jobs", "wait", "kill",
];

pub fn ls_args_are_structured(args: &[String]) -> bool {
    !args.iter().any(|a| a == "--raw" || a == "-1")
}

pub fn builtin_ls(cwd: &Path, args: &[String], env: &BTreeMap<String, String>) -> ExecOutcome {
    let target = args
        .iter()
        .find(|a| !a.starts_with('-'))
        .map(|raw| paths::resolve_user_path(raw, cwd, env))
        .unwrap_or_else(|| cwd.to_path_buf());

    let entries = match fs::read_dir(&target) {
        Ok(rd) => rd,
        Err(e) => {
            return ExecOutcome::err(1, format!("ls: {}: {e}", target.display()));
        }
    };

    let mut rows: Vec<Vec<String>> = Vec::new();
    for entry in entries.flatten() {
        let name = entry.file_name().to_string_lossy().into_owned();
        let meta = entry.metadata();
        let (kind, size, readonly) = match meta {
            Ok(m) => {
                let k = if m.is_dir() {
                    "dir"
                } else if m.is_file() {
                    "file"
                } else {
                    "other"
                };
                (k, m.len(), m.permissions().readonly())
            }
            Err(_) => ("unknown", 0, false),
        };
        rows.push(vec![
            name,
            String::from(kind),
            size.to_string(),
            readonly.to_string(),
        ]);
    }
    rows.sort_by(|a, b| a[0].cmp(&b[0]));

    ExecOutcome::ok(Value::Table(Table {
        columns: vec![
            String::from("name"),
            String::from("kind"),
            String::from("size"),
            String::from("readonly"),
        ],
        rows,
    }))
}

pub fn builtin_env_table(env: &BTreeMap<String, String>) -> ExecOutcome {
    let rows = env
        .iter()
        .map(|(k, v)| vec![k.clone(), v.clone()])
        .collect();
    ExecOutcome::ok(Value::Table(Table {
        columns: vec![String::from("name"), String::from("value")],
        rows,
    }))
}

pub fn builtin_caps_table() -> ExecOutcome {
    let integrity_status = match ffi::current_integrity_rid() {
        Some(rid) => {
            let level = if rid >= 0x4000 {
                "System"
            } else if rid >= 0x3000 {
                "High"
            } else if rid >= 0x2000 {
                "Medium"
            } else if rid >= 0x1000 {
                "Low"
            } else {
                "Untrusted"
            };
            let low_il = if ffi::low_integrity_token_available() {
                "low-IL token: ready"
            } else {
                "low-IL token: unavailable"
            };
            format!("{level} (0x{rid:04x}; {low_il})")
        }
        None if cfg!(windows) => String::from("unavailable"),
        None => String::from("host-non-windows"),
    };
    let rows = vec![
        vec![
            String::from("fs"),
            String::from("AppContainer -> Low-IL RestrictedToken + JobObject"),
            if cfg!(windows) {
                String::from("active (strict: AppContainer fail-closed)")
            } else {
                String::from("host-non-windows")
            },
        ],
        vec![
            String::from("net"),
            String::from("AppContainer zero-capability (no internetClient)"),
            if cfg!(windows) {
                String::from("active (fallback Low-IL in non-strict)")
            } else {
                String::from("host-non-windows")
            },
        ],
        vec![
            String::from("integrity"),
            String::from("Mandatory Integrity Level (advapi32 OpenProcessToken probe)"),
            integrity_status,
        ],
        vec![
            String::from("process"),
            String::from("Windows Job Objects (kill-on-close, memory & @caps proc caps)"),
            if cfg!(windows) {
                String::from("active")
            } else {
                String::from("host-non-windows")
            },
        ],
        vec![
            String::from("console"),
            String::from("Win32 Virtual Terminal (VT100/ANSI)"),
            if cfg!(windows) {
                String::from("active")
            } else {
                String::from("host-non-windows")
            },
        ],
    ];
    ExecOutcome::ok(Value::Table(Table {
        columns: vec![
            String::from("subsystem"),
            String::from("mechanism"),
            String::from("status"),
        ],
        rows,
    }))
}

pub fn builtin_ps() -> ExecOutcome {
    #[cfg(windows)]
    {
        if let Ok(output) = Command::new("tasklist")
            .args(["/FO", "CSV", "/NH"])
            .output()
        {
            if output.status.success() {
                let text = String::from_utf8_lossy(&output.stdout);
                let mut rows = Vec::new();
                for line in text.lines() {
                    let cols = parse_csv_line(line);
                    if cols.len() >= 2 {
                        rows.push(vec![
                            cols[1].clone(),
                            cols[0].clone(),
                            String::from("running"),
                        ]);
                    }
                }
                if !rows.is_empty() {
                    return ExecOutcome::ok(Value::Table(Table {
                        columns: vec![
                            String::from("pid"),
                            String::from("name"),
                            String::from("state"),
                        ],
                        rows,
                    }));
                }
            }
        }
    }
    ExecOutcome::ok(Value::Table(Table {
        columns: vec![
            String::from("pid"),
            String::from("name"),
            String::from("state"),
        ],
        rows: vec![vec![
            ffi::current_pid().to_string(),
            String::from("hsh"),
            String::from("running"),
        ]],
    }))
}

pub fn builtin_help() -> ExecOutcome {
    ExecOutcome::ok_text(
        "hsh (Windows host) builtins:\n\
         \x20 ls/dir [path]    Structured directory table (name, kind, size, readonly)\n\
         \x20 ps               Structured process table (pid, name, state)\n\
         \x20 env              Structured environment variable table\n\
         \x20 caps             Capability isolation status for Windows\n\
         \x20 pwd / cd         Print or change working directory (supports ~ and drive paths)\n\
         \x20 cat/type <file>  Print file contents\n\
         \x20 which/where <c>  Resolve command via PATH + PATHEXT\n\
         \x20 jobs / wait / kill  Background job control\n\
         \x20 cls / clear      Clear terminal screen\n\
         \x20 help             Show this help\n\
         Structured pipelines: ls | where kind == file | sort size desc | select name size",
    )
}

#[cfg(any(windows, test))]
fn parse_csv_line(line: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut in_quotes = false;
    let mut chars = line.chars().peekable();
    while let Some(c) = chars.next() {
        match c {
            '"' if in_quotes && chars.peek() == Some(&'"') => {
                cur.push('"');
                chars.next();
            }
            '"' => in_quotes = !in_quotes,
            ',' if !in_quotes => {
                out.push(std::mem::take(&mut cur));
            }
            '\r' => {}
            _ => cur.push(c),
        }
    }
    out.push(cur);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_tasklist_csv_line() {
        let cols = parse_csv_line("\"hsh.exe\",\"1234\",\"Console\",\"1\",\"4,096 K\"");
        assert_eq!(cols[0], "hsh.exe");
        assert_eq!(cols[1], "1234");
        assert_eq!(cols[4], "4,096 K");
    }
}
