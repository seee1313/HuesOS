//! Native structured `Value::Table` commands and user help for `hsh-linux`.

use std::collections::BTreeMap;
use std::fs;
use std::os::unix::fs::{FileTypeExt, MetadataExt, PermissionsExt};
use std::path::Path;

use hsh_core::{ExecOutcome, Table, Value};

use crate::sandbox;

/// All shell keywords, pipeline operators, and builtins highlighted in the Fish-style TTY.
pub const BUILTIN_NAMES: &[&str] = &[
    "cd",
    "pwd",
    "cls",
    "clear",
    "echo",
    "printf",
    "test",
    "[",
    "true",
    "false",
    "export",
    "env",
    "exit",
    "help",
    "history",
    "jobs",
    "fg",
    "wait",
    "kill",
    "caps",
    "caps-status",
    "ls",
    "ps",
    "where",
    "select",
    "sort",
    "head",
    "tail",
    "count",
    "grep",
    "from-tsv",
    "from-csv",
    "from-cols",
    "from-ssv",
    "from-json",
    "to-tsv",
    "to-csv",
    "to-json",
];

/// Returns `true` when `ls` arguments can be served by the structured `Table` builtin
/// rather than delegating GNU-specific flags to `/usr/bin/ls`.
pub fn ls_args_are_structured(args: &[String]) -> bool {
    for arg in args {
        if let Some(flags) = arg.strip_prefix('-') {
            if flags.is_empty() || flags.starts_with('-') {
                return false;
            }
            if !flags.chars().all(|c| matches!(c, 'a' | 'l' | '1')) {
                return false;
            }
        }
    }
    true
}

pub fn builtin_ls(cwd: &Path, args: &[String]) -> ExecOutcome {
    let mut show_hidden = false;
    let mut targets: Vec<String> = Vec::new();
    for arg in args {
        if let Some(flags) = arg.strip_prefix('-') {
            if flags.contains('a') {
                show_hidden = true;
            }
        } else {
            targets.push(arg.clone());
        }
    }
    if targets.is_empty() {
        targets.push(String::from("."));
    }

    let include_target_prefix = targets.len() > 1;
    let columns = vec![
        String::from("name"),
        String::from("type"),
        String::from("size"),
        String::from("mode"),
        String::from("readonly"),
    ];
    let mut rows: Vec<Vec<String>> = Vec::new();

    for raw_target in &targets {
        let resolved = if Path::new(raw_target).is_absolute() {
            Path::new(raw_target).to_path_buf()
        } else {
            cwd.join(raw_target)
        };

        let meta = match fs::symlink_metadata(&resolved) {
            Ok(m) => m,
            Err(e) => return ExecOutcome::err(1, format!("ls: {raw_target}: {e}")),
        };

        if !meta.is_dir() {
            rows.push(format_entry_row(raw_target, &meta));
            continue;
        }

        let rd = match fs::read_dir(&resolved) {
            Ok(r) => r,
            Err(e) => return ExecOutcome::err(1, format!("ls: {raw_target}: {e}")),
        };

        let mut entries: Vec<(String, fs::Metadata)> = Vec::new();
        for item in rd.flatten() {
            let name = item.file_name().to_string_lossy().into_owned();
            if !show_hidden && name.starts_with('.') {
                continue;
            }
            if let Ok(m) = item
                .metadata()
                .or_else(|_| fs::symlink_metadata(item.path()))
            {
                let display = if include_target_prefix {
                    format!("{}/{name}", raw_target.trim_end_matches('/'))
                } else {
                    name
                };
                entries.push((display, m));
            }
        }
        entries.sort_by(|a, b| a.0.cmp(&b.0));
        for (name, m) in entries {
            rows.push(format_entry_row(&name, &m));
        }
    }

    ExecOutcome::ok(Value::Table(Table { columns, rows }))
}

fn format_entry_row(name: &str, meta: &fs::Metadata) -> Vec<String> {
    let ft = meta.file_type();
    let kind = if ft.is_dir() {
        "dir"
    } else if ft.is_symlink() {
        "symlink"
    } else if ft.is_char_device() {
        "chardev"
    } else if ft.is_block_device() {
        "blockdev"
    } else if ft.is_fifo() {
        "fifo"
    } else if ft.is_socket() {
        "socket"
    } else {
        "file"
    };
    let mode = meta.permissions().mode() & 0o7777;
    let readonly = meta.permissions().readonly();
    vec![
        String::from(name),
        String::from(kind),
        meta.len().to_string(),
        format!("{mode:04o}"),
        String::from(if readonly { "true" } else { "false" }),
    ]
}

/// Structured `/proc` process table (`pid`, `ppid`, `state`, `threads`, `rss_kib`, `name`).
pub fn builtin_ps() -> ExecOutcome {
    let rd = match fs::read_dir("/proc") {
        Ok(r) => r,
        Err(e) => return ExecOutcome::err(1, format!("ps: /proc unavailable: {e}")),
    };

    let mut procs: Vec<(u32, Vec<String>)> = Vec::new();
    for entry in rd.flatten() {
        let fname = entry.file_name();
        let Some(pid_str) = fname.to_str() else {
            continue;
        };
        let Ok(pid) = pid_str.parse::<u32>() else {
            continue;
        };
        if let Some(row) = read_proc_row(pid) {
            procs.push((pid, row));
        }
    }
    procs.sort_by_key(|(pid, _)| *pid);

    let columns = vec![
        String::from("pid"),
        String::from("ppid"),
        String::from("state"),
        String::from("threads"),
        String::from("rss_kib"),
        String::from("name"),
    ];
    let rows = procs.into_iter().map(|(_, r)| r).collect();
    ExecOutcome::ok(Value::Table(Table { columns, rows }))
}

fn read_proc_row(pid: u32) -> Option<Vec<String>> {
    let stat_txt = fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    // `/proc/<pid>/stat`: `<pid> (<comm>) <state> <ppid> ...` (`comm` itself may contain spaces/parens).
    let open_paren = stat_txt.find('(')?;
    let close_paren = stat_txt.rfind(')')?;
    if close_paren <= open_paren {
        return None;
    }
    let comm = &stat_txt[open_paren + 1..close_paren];
    let rest: Vec<&str> = stat_txt[close_paren + 1..].split_whitespace().collect();
    let state = *rest.first()?;
    let ppid = *rest.get(1)?;
    let threads = rest.get(17).copied().unwrap_or("1");

    // Read accurate VmRSS in KiB from `/proc/<pid>/status` when available.
    let mut rss_kib = String::from("0");
    if let Ok(status_txt) = fs::read_to_string(format!("/proc/{pid}/status")) {
        for line in status_txt.lines() {
            if let Some(val) = line.strip_prefix("VmRSS:") {
                if let Some(num) = val.split_whitespace().next() {
                    rss_kib = String::from(num);
                }
                break;
            }
        }
    }

    Some(vec![
        pid.to_string(),
        String::from(ppid),
        String::from(state),
        String::from(threads),
        rss_kib,
        String::from(comm),
    ])
}

pub fn builtin_env_table(shell_vars: &BTreeMap<String, String>) -> ExecOutcome {
    let mut merged: BTreeMap<String, String> = std::env::vars().collect();
    for (k, v) in shell_vars {
        merged.insert(k.clone(), v.clone());
    }
    let columns = vec![String::from("name"), String::from("value")];
    let rows = merged.into_iter().map(|(k, v)| vec![k, v]).collect();
    ExecOutcome::ok(Value::Table(Table { columns, rows }))
}

pub fn builtin_caps_table() -> ExecOutcome {
    let report = sandbox::probe_kernel_support();
    let ll_status = match report.landlock_abi {
        Some(abi) => format!("enforced (ABI v{abi})"),
        None => format!(
            "unavailable — fail-closed ({})",
            report
                .landlock_error
                .as_deref()
                .unwrap_or("kernel Landlock disabled")
        ),
    };
    let seccomp_status = format!("enforced ({}, AUDIT_ARCH verified)", report.arch_name);

    let columns = vec![
        String::from("subsystem"),
        String::from("backend"),
        String::from("status"),
        String::from("grants"),
    ];
    let rows = vec![
        vec![
            String::from("filesystem"),
            String::from("Linux Landlock LSM"),
            ll_status.clone(),
            String::from("fs=none|ro|rw, dir=/path:ro|rw, bootfs=none|ro"),
        ],
        vec![
            String::from("devices"),
            String::from("Linux Landlock LSM (/dev + ioctl)"),
            ll_status,
            String::from("audio=none|ro|rw, fb=none|rw, block=none|ro|rw"),
        ],
        vec![
            String::from("network"),
            String::from("Linux Seccomp-BPF"),
            seccomp_status.clone(),
            String::from("net=none|ro|rw"),
        ],
        vec![
            String::from("wireless"),
            String::from("Linux Seccomp-BPF (nl80211 / AF_BLUETOOTH)"),
            seccomp_status,
            String::from("wlan=none|ro|admin, btl=none|ro|admin"),
        ],
    ];
    ExecOutcome::ok(Value::Table(Table { columns, rows }))
}

pub fn builtin_help() -> ExecOutcome {
    let text = "\
hsh — Capability-First Structured Shell (Linux & HuesOS)

LANGUAGE & CONTROL FLOW
  let x = \"hello\"                 Immutable-by-feel variable binding (no word-splitting!)
  export PATH=\"/usr/bin:/bin\"     Export variable to child OS processes
  if $status == 0 { ... }         Rust-style conditionals, `else if`, `else`
  for f in *.rs { echo $f }       Glob / list iteration (`break`, `continue`)
  fn greet(name) { echo $name }   User-defined shell functions (`return`)

STRUCTURED TABLE PIPELINES
  ls | where size > 4096 | sort -desc size | head 10
  ps | where rss_kib > 20000 | select pid name rss_kib
  env | where name ~= PATH
  cat data.json | from-json | where active == true | to-csv
  df -h | from-cols | select Filesystem Size Used

  Table operators:  where, select, sort [-desc], head, tail, count, grep
  Converters:       from-json, from-tsv, from-csv, from-cols, to-json, to-tsv, to-csv

CAPABILITY ATTENUATION (@caps — Fail-Closed Landlock + Seccomp-BPF)
  @caps(net=none, fs=ro) curl https://example.com
  @caps(fs=none, dir=./out:rw, net=none) ./untrusted-tool
  @caps(fs=rw, audio=none, fb=none, btl=none, wlan=none) make test

  Run `caps` to inspect live Linux kernel Landlock ABI & Seccomp-BPF enforcement status.

INTERACTIVE KEYS
  Right / Ctrl-F   Accept ghost autosuggestion    Tab         Path / command completion
  Ctrl-R           Reverse history search         Ctrl-L      Clear terminal screen
  Ctrl-A / Ctrl-E  Start / end of line            Ctrl-W / U  Delete word / line";
    ExecOutcome::ok_text(text)
}
