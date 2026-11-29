//! Fish-inspired interactive terminal line editor and Unicode `Table` renderer.
//!
//! Features:
//! - Live syntax highlighting via `hsh_core::highlight_line` + `$PATH` command verification
//! - History-backed inline ghost autosuggestions (`Right` / `Ctrl-F` full accept, `Alt-F` word accept)
//! - Prefix-filtered `Up` / `Down` history navigation & `Ctrl-R` incremental reverse search
//! - Context-aware `Tab` completion (`@caps(...)` grants, `$PATH`/builtins/functions, filesystem paths)
//! - Multi-line block continuation for unclosed `{ ... }`, quotes, or trailing `|`
//! - Terminal-width-aware rounded Unicode box-drawing renderer for `Value::Table`

use std::io::{self, Read, Write};

use hsh_core::{highlight_line, HighlightKind, ShellEnv, Table, Value};

use crate::builtins::BUILTIN_NAMES;
use crate::ffi::{
    self, Termios, BRKINT, CS8, CSIZE, ECHO, ECHONL, ICANON, ICRNL, IEXTEN, IGNBRK, IGNCR, INLCR,
    ISIG, ISTRIP, IXON, PARENB, PARMRK, STDIN_FILENO, STDOUT_FILENO, TCSAFLUSH, TCSANOW, VMIN,
    VTIME,
};
use crate::host::LinuxHost;

const CAPS_COMPLETIONS: &[&str] = &[
    "fs=none",
    "fs=ro",
    "fs=rw",
    "dir=",
    "net=none",
    "net=ro",
    "net=rw",
    "audio=none",
    "audio=ro",
    "audio=rw",
    "btl=none",
    "btl=ro",
    "btl=admin",
    "wlan=none",
    "wlan=ro",
    "wlan=admin",
    "fb=none",
    "fb=rw",
    "block=none",
    "block=ro",
    "block=rw",
    "bootfs=none",
    "bootfs=ro",
];

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ReadLineResult {
    Line(String),
    Interrupted,
    Eof,
}

struct RawModeGuard {
    orig: Termios,
}

impl RawModeGuard {
    fn enter() -> io::Result<Self> {
        let orig = ffi::get_termios(STDIN_FILENO)?;
        let mut raw = orig;
        raw.c_iflag &= !(IGNBRK | BRKINT | PARMRK | ISTRIP | INLCR | IGNCR | ICRNL | IXON);
        raw.c_cflag &= !(CSIZE | PARENB);
        raw.c_cflag |= CS8;
        raw.c_lflag &= !(ECHO | ECHONL | ICANON | ISIG | IEXTEN);
        raw.c_cc[VMIN] = 1;
        raw.c_cc[VTIME] = 0;
        ffi::set_termios(STDIN_FILENO, TCSANOW, &raw)?;
        Ok(Self { orig })
    }
}

impl Drop for RawModeGuard {
    fn drop(&mut self) {
        let _ = ffi::set_termios(STDIN_FILENO, TCSAFLUSH, &self.orig);
    }
}

pub fn colors_enabled() -> bool {
    ffi::fd_is_tty(STDOUT_FILENO) && std::env::var_os("NO_COLOR").is_none()
}

/// Build the visible prompt (`(plain_width, ansi_rendered)`).
pub fn format_prompt(host: &LinuxHost, last_status: i32, continuation: bool) -> (usize, String) {
    let color = colors_enabled();
    if continuation {
        let plain = "  ... ❯ ";
        let rendered = if color {
            String::from("\x1b[90m  ... ❯ \x1b[0m")
        } else {
            String::from(plain)
        };
        return (8, rendered);
    }

    let cwd_raw = host.cwd().to_string_lossy();
    let cwd_short = match host.exported_var("HOME") {
        Some(home) if !home.is_empty() && cwd_raw == home => String::from("~"),
        Some(home) if !home.is_empty() && cwd_raw.starts_with(&format!("{home}/")) => {
            format!("~{}", &cwd_raw[home.len()..])
        }
        _ => cwd_raw.into_owned(),
    };

    let status_badge = if last_status != 0 {
        format!(" [{last_status}]")
    } else {
        String::new()
    };

    let plain_width = cwd_short.chars().count() + status_badge.chars().count() + 3;
    if !color {
        return (plain_width, format!("{cwd_short}{status_badge} ❯ "));
    }

    let arrow_color = if last_status == 0 {
        "\x1b[1;32m"
    } else {
        "\x1b[1;31m"
    };
    let badge_ansi = if last_status != 0 {
        format!("\x1b[31m{status_badge}\x1b[0m")
    } else {
        String::new()
    };
    let rendered = format!("\x1b[1;34m{cwd_short}\x1b[0m{badge_ansi} {arrow_color}❯\x1b[0m ");
    (plain_width, rendered)
}

/// Check whether `script` needs multi-line continuation (unclosed `{`, `(`, quote, or trailing `|` / `\`).
pub fn needs_continuation(script: &str) -> bool {
    let trimmed = script.trim_end();
    if trimmed.is_empty() {
        return false;
    }
    if trimmed.ends_with('\\') || trimmed.ends_with('|') && !trimmed.ends_with("||") {
        return true;
    }

    let mut in_single = false;
    let mut in_double = false;
    let mut escaped = false;
    let mut brace_depth = 0i32;
    let mut paren_depth = 0i32;

    for ch in script.chars() {
        if escaped {
            escaped = false;
            continue;
        }
        if in_single {
            if ch == '\'' {
                in_single = false;
            }
            continue;
        }
        if in_double {
            if ch == '\\' {
                escaped = true;
            } else if ch == '"' {
                in_double = false;
            }
            continue;
        }
        match ch {
            '#' => break,
            '\\' => escaped = true,
            '\'' => in_single = true,
            '"' => in_double = true,
            '{' => brace_depth += 1,
            '}' => brace_depth -= 1,
            '(' => paren_depth += 1,
            ')' => paren_depth -= 1,
            _ => {}
        }
    }
    in_single || in_double || brace_depth > 0 || paren_depth > 0
}

/// Read one complete (possibly multi-line) command from the interactive TTY.
pub fn read_interactive_statement(
    host: &LinuxHost,
    env: &ShellEnv,
    last_status: i32,
) -> io::Result<ReadLineResult> {
    let mut accumulated = String::new();
    loop {
        let is_cont = !accumulated.is_empty();
        match read_single_tty_line(host, env, last_status, is_cont)? {
            ReadLineResult::Line(line) => {
                if let Some(stripped) = line.strip_suffix('\\') {
                    accumulated.push_str(stripped);
                    accumulated.push(' ');
                    continue;
                }
                if !accumulated.is_empty() {
                    accumulated.push('\n');
                }
                accumulated.push_str(&line);
                if needs_continuation(&accumulated) {
                    continue;
                }
                return Ok(ReadLineResult::Line(accumulated));
            }
            ReadLineResult::Interrupted => return Ok(ReadLineResult::Interrupted),
            ReadLineResult::Eof => {
                if accumulated.is_empty() {
                    return Ok(ReadLineResult::Eof);
                }
                return Ok(ReadLineResult::Line(accumulated));
            }
        }
    }
}

fn read_single_tty_line(
    host: &LinuxHost,
    env: &ShellEnv,
    last_status: i32,
    continuation: bool,
) -> io::Result<ReadLineResult> {
    let _guard = RawModeGuard::enter()?;
    let (prompt_cols, prompt_ansi) = format_prompt(host, last_status, continuation);

    let mut buf = String::new();
    let mut cursor = 0usize; // byte offset into `buf` (always on UTF-8 char boundary)
    let mut hist_cursor: Option<usize> = None;
    let mut saved_draft = String::new();
    let mut search_mode: Option<(String, Option<usize>)> = None; // `(query, matched_hist_idx)`

    let mut stdout = io::stdout();
    redraw_line(
        &mut stdout,
        &prompt_ansi,
        prompt_cols,
        &buf,
        cursor,
        host,
        env,
        search_mode.as_ref(),
    )?;

    let mut stdin = io::stdin();
    loop {
        let key = read_key_event(&mut stdin)?;

        // Handle Ctrl-R incremental search mode first when active.
        if let Some((mut query, mut matched_idx)) = search_mode.take() {
            match key {
                KeyEvent::Ctrl('r') => {
                    let start_before = matched_idx.unwrap_or(host.history().len());
                    if let Some((idx, entry)) =
                        find_history_substring(host.history(), &query, start_before)
                    {
                        matched_idx = Some(idx);
                        buf = entry;
                        cursor = buf.len();
                    }
                    search_mode = Some((query, matched_idx));
                }
                KeyEvent::Char(ch) => {
                    query.push(ch);
                    if let Some((idx, entry)) =
                        find_history_substring(host.history(), &query, host.history().len())
                    {
                        matched_idx = Some(idx);
                        buf = entry;
                        cursor = buf.len();
                    }
                    search_mode = Some((query, matched_idx));
                }
                KeyEvent::Backspace => {
                    let _ = query.pop();
                    if let Some((idx, entry)) =
                        find_history_substring(host.history(), &query, host.history().len())
                    {
                        matched_idx = Some(idx);
                        buf = entry;
                        cursor = buf.len();
                    }
                    search_mode = Some((query, matched_idx));
                }
                KeyEvent::Enter => {
                    redraw_line(
                        &mut stdout,
                        &prompt_ansi,
                        prompt_cols,
                        &buf,
                        cursor,
                        host,
                        env,
                        None,
                    )?;
                    stdout.write_all(b"\r\n")?;
                    stdout.flush()?;
                    return Ok(ReadLineResult::Line(buf));
                }
                KeyEvent::Ctrl('g') | KeyEvent::Escape => {
                    buf = saved_draft.clone();
                    cursor = buf.len();
                }
                KeyEvent::Ctrl('c') => {
                    stdout.write_all(b"^C\r\n")?;
                    stdout.flush()?;
                    return Ok(ReadLineResult::Interrupted);
                }
                _ => {
                    // Exit search mode keeping the matched line in the editor buffer.
                }
            }
            redraw_line(
                &mut stdout,
                &prompt_ansi,
                prompt_cols,
                &buf,
                cursor,
                host,
                env,
                search_mode.as_ref(),
            )?;
            continue;
        }

        match key {
            KeyEvent::Enter => {
                // Render without ghost text before submitting.
                render_final_before_submit(&mut stdout, &prompt_ansi, &buf, host, env)?;
                stdout.write_all(b"\r\n")?;
                stdout.flush()?;
                return Ok(ReadLineResult::Line(buf));
            }
            KeyEvent::Ctrl('c') => {
                stdout.write_all(b"^C\r\n")?;
                stdout.flush()?;
                return Ok(ReadLineResult::Interrupted);
            }
            KeyEvent::Ctrl('d') => {
                if buf.is_empty() {
                    stdout.write_all(b"\r\n")?;
                    stdout.flush()?;
                    return Ok(ReadLineResult::Eof);
                }
                delete_char_at(&mut buf, cursor);
            }
            KeyEvent::Ctrl('l') => {
                stdout.write_all(b"\x1b[2J\x1b[H")?;
            }
            KeyEvent::Ctrl('r') => {
                saved_draft = buf.clone();
                search_mode = Some((String::new(), None));
            }
            KeyEvent::Ctrl('a') | KeyEvent::Home => {
                cursor = 0;
            }
            KeyEvent::Ctrl('e') | KeyEvent::End => {
                if cursor == buf.len() {
                    if let Some(ghost) = compute_ghost_suffix(&buf, host, env) {
                        buf.push_str(&ghost);
                    }
                }
                cursor = buf.len();
            }
            KeyEvent::Ctrl('u') => {
                buf.drain(0..cursor);
                cursor = 0;
            }
            KeyEvent::Ctrl('k') => {
                buf.truncate(cursor);
            }
            KeyEvent::Ctrl('w') => {
                let new_cur = prev_word_boundary(&buf, cursor);
                buf.drain(new_cur..cursor);
                cursor = new_cur;
            }
            KeyEvent::Backspace => {
                if cursor > 0 {
                    let prev = prev_char_boundary(&buf, cursor);
                    buf.drain(prev..cursor);
                    cursor = prev;
                }
            }
            KeyEvent::Delete => {
                delete_char_at(&mut buf, cursor);
            }
            KeyEvent::Left | KeyEvent::Ctrl('b') => {
                if cursor > 0 {
                    cursor = prev_char_boundary(&buf, cursor);
                }
            }
            KeyEvent::Right | KeyEvent::Ctrl('f') => {
                if cursor < buf.len() {
                    cursor = next_char_boundary(&buf, cursor);
                } else if let Some(ghost) = compute_ghost_suffix(&buf, host, env) {
                    buf.push_str(&ghost);
                    cursor = buf.len();
                }
            }
            KeyEvent::AltLeft => {
                cursor = prev_word_boundary(&buf, cursor);
            }
            KeyEvent::AltRight => {
                if cursor < buf.len() {
                    cursor = next_word_boundary(&buf, cursor);
                } else if let Some(ghost) = compute_ghost_suffix(&buf, host, env) {
                    let take_bytes = next_word_boundary(&ghost, 0);
                    buf.push_str(&ghost[..take_bytes]);
                    cursor = buf.len();
                }
            }
            KeyEvent::Up | KeyEvent::Ctrl('p') => {
                let history = host.history();
                if !history.is_empty() {
                    let filter_prefix = if hist_cursor.is_none() {
                        saved_draft = buf.clone();
                        saved_draft.as_str()
                    } else {
                        saved_draft.as_str()
                    };
                    let search_from = hist_cursor.unwrap_or(history.len());
                    if let Some(prev_idx) = (0..search_from)
                        .rev()
                        .find(|&i| history[i].starts_with(filter_prefix))
                    {
                        hist_cursor = Some(prev_idx);
                        buf = history[prev_idx].clone();
                        cursor = buf.len();
                    }
                }
            }
            KeyEvent::Down | KeyEvent::Ctrl('n') => {
                let history = host.history();
                if let Some(cur_idx) = hist_cursor {
                    if let Some(next_idx) = ((cur_idx + 1)..history.len())
                        .find(|&i| history[i].starts_with(&saved_draft))
                    {
                        hist_cursor = Some(next_idx);
                        buf = history[next_idx].clone();
                        cursor = buf.len();
                    } else {
                        hist_cursor = None;
                        buf = saved_draft.clone();
                        cursor = buf.len();
                    }
                }
            }
            KeyEvent::Tab => {
                handle_tab_completion(&mut stdout, &mut buf, &mut cursor, host, env)?;
            }
            KeyEvent::Char(ch) => {
                buf.insert(cursor, ch);
                cursor += ch.len_utf8();
                hist_cursor = None;
            }
            KeyEvent::Ctrl(_) | KeyEvent::Escape | KeyEvent::Unknown => {}
        }

        redraw_line(
            &mut stdout,
            &prompt_ansi,
            prompt_cols,
            &buf,
            cursor,
            host,
            env,
            None,
        )?;
    }
}

#[derive(Clone, Copy, Debug)]
enum KeyEvent {
    Char(char),
    Enter,
    Tab,
    Backspace,
    Delete,
    Up,
    Down,
    Left,
    Right,
    AltLeft,
    AltRight,
    Home,
    End,
    Escape,
    Ctrl(char),
    Unknown,
}

fn read_key_event(stdin: &mut io::Stdin) -> io::Result<KeyEvent> {
    let mut b = [0u8; 1];
    let n = stdin.read(&mut b)?;
    if n == 0 {
        return Ok(KeyEvent::Ctrl('d'));
    }
    match b[0] {
        b'\r' | b'\n' => Ok(KeyEvent::Enter),
        b'\t' => Ok(KeyEvent::Tab),
        0x7f | 0x08 => Ok(KeyEvent::Backspace),
        0x1b => read_escape_sequence(stdin),
        c @ 0x01..=0x1a => {
            let letter = (b'a' + (c - 1)) as char;
            Ok(KeyEvent::Ctrl(letter))
        }
        first if first < 0x80 => Ok(KeyEvent::Char(first as char)),
        first => {
            let width = if first & 0b1110_0000 == 0b1100_0000 {
                2
            } else if first & 0b1111_0000 == 0b1110_0000 {
                3
            } else {
                4
            };
            let mut utf8 = [0u8; 4];
            utf8[0] = first;
            stdin.read_exact(&mut utf8[1..width])?;
            let ch = std::str::from_utf8(&utf8[..width])
                .ok()
                .and_then(|s| s.chars().next())
                .unwrap_or('\u{FFFD}');
            Ok(KeyEvent::Char(ch))
        }
    }
}

fn read_escape_sequence(stdin: &mut io::Stdin) -> io::Result<KeyEvent> {
    let mut seq = [0u8; 1];
    if stdin.read(&mut seq)? == 0 {
        return Ok(KeyEvent::Escape);
    }
    match seq[0] {
        b'b' => Ok(KeyEvent::AltLeft),
        b'f' => Ok(KeyEvent::AltRight),
        b'[' => {
            let mut code = [0u8; 1];
            if stdin.read(&mut code)? == 0 {
                return Ok(KeyEvent::Escape);
            }
            match code[0] {
                b'A' => Ok(KeyEvent::Up),
                b'B' => Ok(KeyEvent::Down),
                b'C' => Ok(KeyEvent::Right),
                b'D' => Ok(KeyEvent::Left),
                b'H' => Ok(KeyEvent::Home),
                b'F' => Ok(KeyEvent::End),
                b'1' => {
                    let mut rest = [0u8; 1];
                    if stdin.read(&mut rest)? == 0 {
                        return Ok(KeyEvent::Unknown);
                    }
                    if rest[0] == b'~' {
                        return Ok(KeyEvent::Home);
                    }
                    if rest[0] == b';' {
                        let mut mod_dir = [0u8; 2];
                        if stdin.read_exact(&mut mod_dir).is_ok() {
                            return match mod_dir {
                                [b'3', b'C'] | [b'5', b'C'] => Ok(KeyEvent::AltRight),
                                [b'3', b'D'] | [b'5', b'D'] => Ok(KeyEvent::AltLeft),
                                _ => Ok(KeyEvent::Unknown),
                            };
                        }
                    }
                    Ok(KeyEvent::Unknown)
                }
                b'3' => {
                    let mut tilde = [0u8; 1];
                    let _ = stdin.read(&mut tilde);
                    Ok(KeyEvent::Delete)
                }
                b'4' => {
                    let mut tilde = [0u8; 1];
                    let _ = stdin.read(&mut tilde);
                    Ok(KeyEvent::End)
                }
                _ => Ok(KeyEvent::Unknown),
            }
        }
        b'O' => {
            let mut code = [0u8; 1];
            let _ = stdin.read(&mut code);
            match code[0] {
                b'H' => Ok(KeyEvent::Home),
                b'F' => Ok(KeyEvent::End),
                _ => Ok(KeyEvent::Unknown),
            }
        }
        _ => Ok(KeyEvent::Escape),
    }
}

#[allow(clippy::too_many_arguments)]
fn redraw_line(
    stdout: &mut io::Stdout,
    prompt_ansi: &str,
    prompt_cols: usize,
    buf: &str,
    cursor: usize,
    host: &LinuxHost,
    env: &ShellEnv,
    search_mode: Option<&(String, Option<usize>)>,
) -> io::Result<()> {
    let mut out = String::from("\r\x1b[2K");
    if let Some((query, _)) = search_mode {
        let prefix = format!("(reverse-i-search `{query}`): ");
        let prefix_cols = prefix.chars().count();
        if colors_enabled() {
            out.push_str("\x1b[1;36m");
            out.push_str(&prefix);
            out.push_str("\x1b[0m");
        } else {
            out.push_str(&prefix);
        }
        out.push_str(&render_highlighted_line(buf, host, env));
        let cur_cols = prefix_cols + buf[..cursor].chars().count();
        out.push_str(&format!("\r\x1b[{cur_cols}C"));
        stdout.write_all(out.as_bytes())?;
        return stdout.flush();
    }

    out.push_str(prompt_ansi);
    out.push_str(&render_highlighted_line(buf, host, env));

    if cursor == buf.len() && !buf.is_empty() {
        if let Some(ghost) = compute_ghost_suffix(buf, host, env) {
            if colors_enabled() {
                out.push_str("\x1b[90m");
                out.push_str(&ghost);
                out.push_str("\x1b[0m");
            }
        }
    }

    let target_col = prompt_cols + buf[..cursor].chars().count();
    out.push('\r');
    if target_col > 0 {
        out.push_str(&format!("\x1b[{target_col}C"));
    }
    stdout.write_all(out.as_bytes())?;
    stdout.flush()
}

fn render_final_before_submit(
    stdout: &mut io::Stdout,
    prompt_ansi: &str,
    buf: &str,
    host: &LinuxHost,
    env: &ShellEnv,
) -> io::Result<()> {
    let mut out = String::from("\r\x1b[2K");
    out.push_str(prompt_ansi);
    out.push_str(&render_highlighted_line(buf, host, env));
    stdout.write_all(out.as_bytes())
}

pub fn render_highlighted_line(buf: &str, host: &LinuxHost, env: &ShellEnv) -> String {
    if !colors_enabled() || buf.is_empty() {
        return String::from(buf);
    }
    let spans = highlight_line(buf, BUILTIN_NAMES);
    let mut out = String::with_capacity(buf.len() + spans.len() * 10);
    let mut pos = 0usize;

    for sp in spans {
        if sp.span.start > pos {
            out.push_str(&buf[pos..sp.span.start]);
        }
        let slice = &buf[sp.span.start..sp.span.end];
        let color = match sp.kind {
            HighlightKind::Caps => "\x1b[1;35m",
            HighlightKind::Keyword => "\x1b[1;33m",
            HighlightKind::Builtin => "\x1b[1;36m",
            HighlightKind::Command => {
                if host.command_exists(slice, env) {
                    "\x1b[1;32m"
                } else {
                    "\x1b[1;31m"
                }
            }
            HighlightKind::StringLit => "\x1b[32m",
            HighlightKind::Variable => "\x1b[96m",
            HighlightKind::Operator => "\x1b[1;37m",
            HighlightKind::Number => "\x1b[35m",
            HighlightKind::Comment => "\x1b[90m",
            HighlightKind::Default => "",
        };
        if color.is_empty() {
            out.push_str(slice);
        } else {
            out.push_str(color);
            out.push_str(slice);
            out.push_str("\x1b[0m");
        }
        pos = sp.span.end;
    }
    if pos < buf.len() {
        out.push_str(&buf[pos..]);
    }
    out
}

fn compute_ghost_suffix(buf: &str, host: &LinuxHost, env: &ShellEnv) -> Option<String> {
    if buf.is_empty() {
        return None;
    }
    // 1. Most recent matching command in history.
    for entry in host.history().iter().rev() {
        if entry.len() > buf.len() && entry.starts_with(buf) {
            return Some(String::from(&entry[buf.len()..]));
        }
    }
    // 2. Single-token command suggestion when typing the first command word.
    if !buf.contains(char::is_whitespace) && !buf.starts_with('@') {
        let candidates = host.complete_commands(buf, env);
        if let Some(first) = candidates.first() {
            if first.len() > buf.len() {
                return Some(String::from(&first[buf.len()..]));
            }
        }
    }
    None
}

fn find_history_substring(
    history: &[String],
    query: &str,
    before_idx: usize,
) -> Option<(usize, String)> {
    let limit = before_idx.min(history.len());
    for idx in (0..limit).rev() {
        if history[idx].contains(query) {
            return Some((idx, history[idx].clone()));
        }
    }
    None
}

fn handle_tab_completion(
    stdout: &mut io::Stdout,
    buf: &mut String,
    cursor: &mut usize,
    host: &LinuxHost,
    env: &ShellEnv,
) -> io::Result<()> {
    let head = &buf[..*cursor];

    // Case 1: Inside `@caps(...)` before closing `)` -> complete capability attributes!
    if let Some(caps_open) = head.rfind("@caps(") {
        let inside = &head[caps_open + 6..];
        if !inside.contains(')') {
            let tok_start = inside
                .rfind(|c: char| c == ',' || c.is_whitespace())
                .map(|i| caps_open + 6 + i + 1)
                .unwrap_or(caps_open + 6);
            let prefix = &buf[tok_start..*cursor];
            if let Some(dir_val) = prefix.strip_prefix("dir=") {
                let paths: Vec<String> = host
                    .complete_paths(dir_val)
                    .into_iter()
                    .map(|p| format!("dir={p}"))
                    .collect();
                return apply_completions(stdout, buf, cursor, tok_start, &paths, false);
            }
            let matches: Vec<String> = CAPS_COMPLETIONS
                .iter()
                .filter(|c| c.starts_with(prefix))
                .map(|s| String::from(*s))
                .collect();
            return apply_completions(stdout, buf, cursor, tok_start, &matches, false);
        }
    }

    // Extract current word boundary before `cursor`.
    let tok_start = head
        .rfind(|c: char| c.is_whitespace() || matches!(c, '|' | ';' | '&' | '(' | '{'))
        .map(|i| i + 1)
        .unwrap_or(0);
    let prefix = &buf[tok_start..*cursor];

    // Determine whether `tok_start` sits in command position.
    let before_tok = buf[..tok_start].trim_end();
    let in_cmd_pos = (before_tok.is_empty()
        || before_tok.ends_with('|')
        || before_tok.ends_with(';')
        || before_tok.ends_with("&&")
        || before_tok.ends_with("||")
        || before_tok.ends_with('{')
        || before_tok.ends_with(')'))
        && !prefix.contains('/')
        && !prefix.starts_with('.')
        && !prefix.starts_with('~');

    if in_cmd_pos {
        let cmds = host.complete_commands(prefix, env);
        apply_completions(stdout, buf, cursor, tok_start, &cmds, true)
    } else {
        let paths = host.complete_paths(prefix);
        apply_completions(stdout, buf, cursor, tok_start, &paths, true)
    }
}

fn apply_completions(
    stdout: &mut io::Stdout,
    buf: &mut String,
    cursor: &mut usize,
    tok_start: usize,
    candidates: &[String],
    append_space_on_exact: bool,
) -> io::Result<()> {
    if candidates.is_empty() {
        return Ok(());
    }
    if candidates.len() == 1 {
        let mut replacement = candidates[0].clone();
        if append_space_on_exact && !replacement.ends_with('/') && !replacement.ends_with('=') {
            replacement.push(' ');
        }
        buf.replace_range(tok_start..*cursor, &replacement);
        *cursor = tok_start + replacement.len();
        return Ok(());
    }

    let lcp = longest_common_prefix(candidates);
    let current_len = *cursor - tok_start;
    if lcp.len() > current_len {
        buf.replace_range(tok_start..*cursor, &lcp);
        *cursor = tok_start + lcp.len();
        return Ok(());
    }

    // Print multi-column candidate grid below current line.
    let cols = ffi::terminal_size(STDOUT_FILENO)
        .map(|(c, _)| usize::from(c))
        .unwrap_or(80);
    let max_item = candidates
        .iter()
        .map(|s| s.chars().count())
        .max()
        .unwrap_or(8)
        + 3;
    let per_row = (cols / max_item.max(1)).max(1);

    stdout.write_all(b"\r\n")?;
    for (idx, item) in candidates.iter().take(60).enumerate() {
        let pad = max_item.saturating_sub(item.chars().count());
        let cell = format!("{item}{}", " ".repeat(pad));
        stdout.write_all(cell.as_bytes())?;
        if (idx + 1).is_multiple_of(per_row) {
            stdout.write_all(b"\r\n")?;
        }
    }
    if !candidates.len().min(60).is_multiple_of(per_row) {
        stdout.write_all(b"\r\n")?;
    }
    if candidates.len() > 60 {
        let more = format!("... ({} total matches)\r\n", candidates.len());
        stdout.write_all(more.as_bytes())?;
    }
    stdout.flush()
}

fn longest_common_prefix(items: &[String]) -> String {
    let Some(first) = items.first() else {
        return String::new();
    };
    let mut prefix_bytes = first.len();
    for item in &items[1..] {
        let common = first
            .chars()
            .zip(item.chars())
            .take_while(|(a, b)| a == b)
            .map(|(c, _)| c.len_utf8())
            .sum::<usize>();
        prefix_bytes = prefix_bytes.min(common);
    }
    String::from(&first[..prefix_bytes])
}

fn prev_char_boundary(s: &str, idx: usize) -> usize {
    s[..idx].char_indices().last().map(|(i, _)| i).unwrap_or(0)
}

fn next_char_boundary(s: &str, idx: usize) -> usize {
    s[idx..]
        .chars()
        .next()
        .map(|c| idx + c.len_utf8())
        .unwrap_or(s.len())
}

fn delete_char_at(s: &mut String, idx: usize) {
    if idx < s.len() {
        let next = next_char_boundary(s, idx);
        s.drain(idx..next);
    }
}

fn prev_word_boundary(s: &str, idx: usize) -> usize {
    let trimmed = s[..idx].trim_end();
    if trimmed.is_empty() {
        return 0;
    }
    trimmed
        .rfind(|c: char| c.is_whitespace() || c == '/')
        .map(|i| i + 1)
        .unwrap_or(0)
}

fn next_word_boundary(s: &str, idx: usize) -> usize {
    let rest = &s[idx..];
    let ws_skip: usize = rest
        .chars()
        .take_while(|c| c.is_whitespace())
        .map(char::len_utf8)
        .sum();
    let word_take: usize = rest[ws_skip..]
        .chars()
        .take_while(|c| !c.is_whitespace())
        .map(char::len_utf8)
        .sum();
    idx + ws_skip + word_take
}

/// Render a `Value` for interactive display (rounded box-drawing table when stdout is a TTY).
pub fn render_output_value(val: &Value) -> String {
    match val {
        Value::Empty => String::new(),
        Value::Table(tbl) if ffi::fd_is_tty(STDOUT_FILENO) => render_unicode_table(tbl),
        other => other.into_text(),
    }
}

pub fn render_unicode_table(tbl: &Table) -> String {
    if tbl.columns.is_empty() {
        return String::from("(empty table)");
    }
    let ncols = tbl.columns.len();
    let term_cols = ffi::terminal_size(STDOUT_FILENO)
        .map(|(c, _)| usize::from(c))
        .unwrap_or(100);
    let max_col_cap = (term_cols.saturating_sub(ncols * 3 + 4)).clamp(12, 64);

    let mut widths: Vec<usize> = tbl
        .columns
        .iter()
        .map(|c| c.chars().count().min(max_col_cap))
        .collect();
    let mut numeric_col = vec![!tbl.rows.is_empty(); ncols];

    for row in &tbl.rows {
        for (i, w) in widths.iter_mut().enumerate() {
            let cell = row.get(i).map(String::as_str).unwrap_or("");
            *w = (*w).max(cell.chars().count().min(max_col_cap));
            if !cell.is_empty() && cell.parse::<i64>().is_err() {
                numeric_col[i] = false;
            }
        }
    }

    let color = colors_enabled();
    let mut out = String::new();

    // Top border: ╭───┬───╮
    out.push('╭');
    for (i, &w) in widths.iter().enumerate() {
        if i > 0 {
            out.push('┬');
        }
        out.push_str(&"─".repeat(w + 2));
    }
    out.push_str("╮\n");

    // Header row
    out.push('│');
    for (i, col) in tbl.columns.iter().enumerate() {
        let cell = truncate_chars(col, widths[i]);
        let pad = widths[i].saturating_sub(cell.chars().count());
        out.push(' ');
        if color {
            out.push_str("\x1b[1;36m");
            out.push_str(&cell);
            out.push_str("\x1b[0m");
        } else {
            out.push_str(&cell);
        }
        out.push_str(&" ".repeat(pad + 1));
        out.push('│');
    }
    out.push('\n');

    // Divider: ├───┼───┤
    out.push('├');
    for (i, &w) in widths.iter().enumerate() {
        if i > 0 {
            out.push('┼');
        }
        out.push_str(&"─".repeat(w + 2));
    }
    out.push_str("┤\n");

    // Data rows
    for row in &tbl.rows {
        out.push('│');
        for (i, &w) in widths.iter().enumerate() {
            let raw = row.get(i).map(String::as_str).unwrap_or("");
            let cell = truncate_chars(raw, w);
            let pad = w.saturating_sub(cell.chars().count());
            if numeric_col[i] {
                out.push_str(&" ".repeat(pad + 1));
                out.push_str(&cell);
                out.push(' ');
            } else {
                out.push(' ');
                out.push_str(&cell);
                out.push_str(&" ".repeat(pad + 1));
            }
            out.push('│');
        }
        out.push('\n');
    }

    // Bottom border: ╰───┴───╯
    out.push('╰');
    for (i, &w) in widths.iter().enumerate() {
        if i > 0 {
            out.push('┴');
        }
        out.push_str(&"─".repeat(w + 2));
    }
    out.push('╯');
    out
}

fn truncate_chars(s: &str, max_chars: usize) -> String {
    let count = s.chars().count();
    if count <= max_chars {
        return String::from(s);
    }
    if max_chars <= 1 {
        return String::from("…");
    }
    let mut out: String = s.chars().take(max_chars - 1).collect();
    out.push('…');
    out
}
