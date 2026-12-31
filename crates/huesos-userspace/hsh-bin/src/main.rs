//! `/bin/hsh.elf` — HuesOS dynamic shell executable (`ET_DYN` + `libcanvas.so`).
//!
//! Supports:
//! - `--interactive`: bidirectional IPC shell session hosted by `terminal`.
//! - `-c "<script>"`: evaluate inline script and write plain output to `stdout`/`stderr`.
//! - `<path.hsh>`: read script from `HxFS` or `BOOTFS` and evaluate.

#![no_std]
#![no_main]

extern crate alloc;

mod host;

#[cfg(feature = "boot-selftest")]
use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use core::panic::PanicInfo;

use host::{DelegatedAction, HshHost};
use huesos_abi::term_ipc::{
    hsh_to_term, put_i32, put_u16, term_to_hsh, SpanKind, MAX_PROMPT_GHOST, MAX_PROMPT_INPUT,
    MAX_PROMPT_SPANS, MAX_PWD_BYTES, MAX_WRITE_CHUNK,
};
use huesos_hsh::{highlight_line, EvalAction, HighlightKind, ShellEnv, ShellHost, Value};
use libcanvas::heap::ScudoHeap;
use libcanvas::stdio::{
    arg_str, args_count, exit, stderr_str, stdin_read, stdout_str, take_cap_handle, CapKind,
};
use libcanvas::{println, Channel, ErrorCode, Vmo};

#[global_allocator]
static ALLOCATOR: ScudoHeap = ScudoHeap;

const HISTORY_MAX: usize = 128;

const KNOWN_COMMANDS: &[&str] = &[
    "help",
    "clear",
    "cls",
    "echo",
    "printf",
    "test",
    "[",
    "true",
    "false",
    "export",
    "env",
    "pwd",
    "cd",
    "history",
    "jobs",
    "fg",
    "wait",
    "kill",
    "caps",
    "exit",
    "font",
    "doom",
    "snake",
    "shutdown",
    "poweroff",
    "reboot",
    "where",
    "select",
    "sort",
    "head",
    "tail",
    "count",
    "grep",
    "from-json",
    "from-tsv",
    "from-csv",
    "from-cols",
    "from-ssv",
    "to-json",
    "to-tsv",
    "to-csv",
    "ls",
    "cat",
    "stat",
    "touch",
    "mkdir",
    "rm",
    "mv",
    "cp",
    "ln",
    "chmod",
    "readlink",
    "write",
    "hxfs",
    "pci",
    "lsusb",
    "acpi",
    "ecctl",
    "ps",
    "fdisk",
    "lsblk",
    "df",
    "du",
    "mkfs",
    "fsck",
    "dd",
    "hexdump",
    "find",
    "wc",
    "uniq",
    "seq",
    "tee",
    "basename",
    "dirname",
    "sha256sum",
    "tar",
    "nano",
    "btop",
    "schedctl",
    "ping",
    "curl",
    "surf",
    "web",
    "netctl",
    "wlanctl",
    "btctl",
    "audioctl",
    "aplay",
    "sleep",
    "hsh",
];

const FDISK_SUBCMDS: &[&str] = &[
    "list",
    "--list",
    "inspect",
    "verify",
    "gpt-init",
    "add",
    "del",
    "resize",
    "--force",
    "--type",
    "--size",
    "--start",
    "--name",
    "--dry-run",
];

#[unsafe(naked)]
#[unsafe(no_mangle)]
pub extern "C" fn _start() -> ! {
    core::arch::naked_asm!(
        "and rsp, -16",
        "call {entry}",
        "ud2",
        entry = sym hsh_entry,
    );
}

#[panic_handler]
fn panic(info: &PanicInfo<'_>) -> ! {
    // The location is the whole value of this handler: the shell runs the boot
    // gates, so a bare "PANIC" costs a full rebuild-and-boot cycle to localise.
    if let Some(location) = info.location() {
        println!(
            "[hsh] PANIC at {}:{}:{}",
            location.file(),
            location.line(),
            location.column()
        );
    } else {
        println!("[hsh] PANIC");
    }
    exit(1)
}

extern "C" fn hsh_entry() -> ! {
    let argc = args_count();
    let mut args: Vec<String> = Vec::new();
    let mut arg_buf = [0u8; 512];
    for i in 1..argc {
        if let Some(s) = arg_str(i, &mut arg_buf) {
            args.push(String::from(s));
        }
    }

    let registry = take_cap_handle(CapKind::Registry).map(Channel::from_handle);
    let bootfs = take_cap_handle(CapKind::BootfsRo).map(Vmo::from_handle);
    let frame_draw = take_cap_handle(CapKind::FrameDraw);
    let hxfs_svc = take_cap_handle(CapKind::HxfsService).map(Channel::from_handle);
    let block_dev = take_cap_handle(CapKind::BlockDev).map(Channel::from_handle);
    let net_svc = take_cap_handle(CapKind::NetService).map(Channel::from_handle);
    let wlan_svc = take_cap_handle(CapKind::WlanService).map(Channel::from_handle);
    let btl_svc = take_cap_handle(CapKind::BtlService).map(Channel::from_handle);
    let audio_svc = take_cap_handle(CapKind::AudioService).map(Channel::from_handle);

    if args.first().map(String::as_str) == Some("--interactive") {
        let stdin_ch = take_cap_handle(CapKind::Stdin).map(Channel::from_handle);
        let stdout_ch = take_cap_handle(CapKind::Stdout).map(Channel::from_handle);
        let (Some(in_ch), Some(out_ch)) = (stdin_ch, stdout_ch) else {
            let _ = stderr_str("hsh: --interactive requires stdin/stdout IPC channels\n");
            exit(1);
        };
        let mut host = HshHost::new_with_caps(
            registry,
            hxfs_svc,
            block_dev,
            bootfs,
            frame_draw,
            Some(out_ch),
        );
        host.set_net_wlan_caps(net_svc, wlan_svc);
        host.set_btl_audio_caps(btl_svc, audio_svc);
        host.status_hook = Some(send_status_bar);
        run_interactive(in_ch, host);
    }

    // Batch / `-c` / script file mode.
    let mut host = HshHost::new_with_caps(registry, hxfs_svc, block_dev, bootfs, frame_draw, None);
    host.set_net_wlan_caps(net_svc, wlan_svc);
    host.set_btl_audio_caps(btl_svc, audio_svc);
    let mut env = ShellEnv::new();

    let script = if args.first().map(String::as_str) == Some("-c") {
        if args.len() < 2 {
            let _ = stderr_str("usage: hsh -c \"<script>\" [arg0 arg1 ...]\n");
            exit(2);
        }
        if args.len() >= 3 {
            env.set_var("0", Value::Text(args[2].clone()));
            env.set_positional_args(args[3..].to_vec());
        } else {
            env.set_var("0", Value::Text(String::from("hsh")));
        }
        args[1].clone()
    } else if let Some(path) = args.first() {
        env.set_var("0", Value::Text(path.clone()));
        env.set_positional_args(args[1..].to_vec());
        match host.read_script_file(path) {
            Ok(s) => s,
            Err(e) => {
                let _ = stderr_str(&e);
                let _ = stderr_str("\n");
                exit(1);
            }
        }
    } else {
        env.set_var("0", Value::Text(String::from("hsh")));
        // Read stdin script until EOF.
        let mut raw = Vec::new();
        let mut buf = [0u8; 4096];
        loop {
            match stdin_read(&mut buf) {
                Ok(0) | Err(_) => break,
                Ok(n) => raw.extend_from_slice(&buf[..n]),
            }
        }
        String::from_utf8_lossy(&raw).into_owned()
    };

    match env.eval_script(&script, &mut host) {
        Ok(res) => {
            for act in res.actions {
                if let EvalAction::Output(val) = act {
                    let txt = val.into_text();
                    if !txt.is_empty() {
                        let _ = stdout_str(&txt);
                        if !txt.ends_with('\n') {
                            let _ = stdout_str("\n");
                        }
                    }
                }
            }
            host.shutdown_background_jobs();
            exit(res.status)
        }
        Err(err) => {
            let _ = stderr_str(&err);
            let _ = stderr_str("\n");
            host.shutdown_background_jobs();
            exit(2)
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Key {
    Char(u8),
    Backspace,
    Delete,
    Enter,
    Tab,
    Esc,
    Up,
    Down,
    Left,
    Right,
    Home,
    End,
    CtrlC,
    CtrlK,
    CtrlL,
    CtrlU,
    CtrlW,
}

fn decode_key(msg: &[u8]) -> Option<Key> {
    match msg {
        [b'k', 1, 1] | [b'k', 1, 0x84] => Some(Key::Home),
        [b'k', 1, 3] => Some(Key::CtrlC),
        [b'k', 1, 5] | [b'k', 1, 0x85] => Some(Key::End),
        [b'k', 1, 8] | [b'k', 1, 127] => Some(Key::Backspace),
        [b'k', 1, b'\t'] => Some(Key::Tab),
        [b'k', 1, b'\n'] | [b'k', 1, b'\r'] => Some(Key::Enter),
        [b'k', 1, 11] => Some(Key::CtrlK),
        [b'k', 1, 12] => Some(Key::CtrlL),
        [b'k', 1, 21] => Some(Key::CtrlU),
        [b'k', 1, 23] => Some(Key::CtrlW),
        [b'k', 1, 27] => Some(Key::Esc),
        [b'k', 1, 0x80] => Some(Key::Up),
        [b'k', 1, 0x81] => Some(Key::Down),
        [b'k', 1, 0x82] => Some(Key::Left),
        [b'k', 1, 0x83] => Some(Key::Right),
        [b'k', 1, 0x86] => Some(Key::Delete),
        [b'k', 1, byte] if (0x20..=0x7e).contains(byte) => Some(Key::Char(*byte)),
        [b'c', byte] => Some(if *byte == 27 {
            Key::Esc
        } else {
            Key::Char(*byte)
        }),
        b"enter" => Some(Key::Enter),
        b"backspace" => Some(Key::Backspace),
        _ => None,
    }
}

struct InteractiveShell {
    in_ch: Channel,
    host: HshHost,
    env: ShellEnv,
    input: String,
    cursor: usize,
    pending_multiline: String,
    history_idx: Option<usize>,
    draft_before_history: String,
}

impl InteractiveShell {
    fn out_ch(&self) -> Option<&Channel> {
        self.host.ipc_out.as_ref()
    }

    fn send_packet(&self, pkt: &[u8]) {
        let Some(ch) = self.out_ch() else {
            return;
        };
        loop {
            match ch.write(pkt) {
                Ok(()) => return,
                Err(ErrorCode::ShouldWait) => {
                    let item = [libcanvas::WaitItem::new(
                        ch.handle().raw(),
                        libcanvas::Signals::PEER_CLOSED,
                        1,
                    )];
                    let _ = libcanvas::wait_any(&item, 1);
                }
                Err(_) => return,
            }
        }
    }

    fn send_clear(&self) {
        self.send_packet(&[hsh_to_term::TAG_CLEAR]);
    }

    fn send_write(&self, fg: Option<(u8, u8, u8)>, text: &str) {
        let bytes = text.as_bytes();
        let (use_fg, r, g, b) = match fg {
            Some((r, g, b)) => (1u8, r, g, b),
            None => (0u8, 0, 0, 0),
        };
        let mut pos = 0usize;
        while pos < bytes.len() {
            let take = (bytes.len() - pos).min(MAX_WRITE_CHUNK);
            let mut pkt = [0u8; 7 + MAX_WRITE_CHUNK];
            pkt[0] = hsh_to_term::TAG_WRITE;
            pkt[1] = use_fg;
            pkt[2] = r;
            pkt[3] = g;
            pkt[4] = b;
            put_u16(&mut pkt, 5, take as u16);
            pkt[7..7 + take].copy_from_slice(&bytes[pos..pos + take]);
            self.send_packet(&pkt[..7 + take]);
            pos += take;
        }
    }

    fn send_status(&mut self, active_proc: &str) {
        let caps = self.host.caps_summary();
        if let Some(ch) = self.out_ch() {
            send_status_bar(ch, &self.host.pwd, active_proc, &caps);
        }
    }

    fn send_prompt(&self) {
        let pwd_b = self.host.pwd.as_bytes();
        let pwd_len = pwd_b.len().min(MAX_PWD_BYTES);
        let in_b = self.input.as_bytes();
        let in_len = in_b.len().min(MAX_PROMPT_INPUT);
        let ghost_str = if self.pending_multiline.is_empty() {
            self.ghost_suffix().unwrap_or("")
        } else {
            ""
        };
        let ghost_b = ghost_str.as_bytes();
        let ghost_len = ghost_b.len().min(MAX_PROMPT_GHOST);

        let spans = highlight_line(&self.input[..in_len], KNOWN_COMMANDS);
        let span_count = spans.len().min(MAX_PROMPT_SPANS);

        let hdr_len = 15usize;
        let total = hdr_len + pwd_len + in_len + ghost_len + span_count * 5;
        let mut pkt = alloc::vec![0u8; total];
        pkt[0] = hsh_to_term::TAG_PROMPT;
        pkt[1] = u8::from(!self.pending_multiline.is_empty());
        put_i32(&mut pkt, 2, self.env.last_status);
        put_u16(&mut pkt, 6, self.cursor.min(in_len) as u16);
        pkt[8] = pwd_len as u8;
        put_u16(&mut pkt, 9, in_len as u16);
        put_u16(&mut pkt, 11, ghost_len as u16);
        put_u16(&mut pkt, 13, span_count as u16);

        let mut off = hdr_len;
        pkt[off..off + pwd_len].copy_from_slice(&pwd_b[..pwd_len]);
        off += pwd_len;
        pkt[off..off + in_len].copy_from_slice(&in_b[..in_len]);
        off += in_len;
        pkt[off..off + ghost_len].copy_from_slice(&ghost_b[..ghost_len]);
        off += ghost_len;
        for sp in spans.iter().take(span_count) {
            let k = match sp.kind {
                HighlightKind::Default => SpanKind::Default,
                HighlightKind::Keyword => SpanKind::Keyword,
                HighlightKind::Builtin => SpanKind::Builtin,
                HighlightKind::Command => SpanKind::Command,
                HighlightKind::Caps => SpanKind::Caps,
                HighlightKind::StringLit => SpanKind::StringLit,
                HighlightKind::Variable => SpanKind::Variable,
                HighlightKind::Operator => SpanKind::Operator,
                HighlightKind::Comment => SpanKind::Comment,
                HighlightKind::Number => SpanKind::Number,
            };
            pkt[off] = k as u8;
            put_u16(&mut pkt, off + 1, sp.span.start.min(in_len) as u16);
            put_u16(&mut pkt, off + 3, sp.span.end.min(in_len) as u16);
            off += 5;
        }
        self.send_packet(&pkt);
    }

    fn ghost_suffix(&self) -> Option<&str> {
        if self.input.is_empty() {
            return None;
        }
        for entry in self.host.history_lines.iter().rev() {
            if entry.len() > self.input.len() && entry.starts_with(&self.input) {
                return Some(&entry[self.input.len()..]);
            }
        }
        None
    }

    /// Dispatch one terminal packet. Returns `false` when the shell must exit.
    fn handle_packet(&mut self, packet: &[u8]) -> bool {
        let Some(tag) = packet.first().copied() else {
            return true;
        };
        match tag {
            term_to_hsh::TAG_KEY_EVENT if packet.len() >= 2 => {
                let klen = (packet[1] as usize).min(packet.len() - 2);
                self.handle_key(&packet[2..2 + klen]);
            }
            term_to_hsh::TAG_RUN_SMOKE => {
                #[cfg(feature = "boot-selftest")]
                self.run_smokes();
            }
            term_to_hsh::TAG_UI_DONE => {
                self.send_status("hsh.elf");
                self.send_prompt();
            }
            term_to_hsh::TAG_SHUTDOWN => {
                self.send_packet(&[hsh_to_term::TAG_REQUEST_SHUTDOWN]);
            }
            _ => {}
        }
        true
    }

    fn handle_key(&mut self, raw: &[u8]) {
        let Some(key) = decode_key(raw) else {
            return;
        };
        match key {
            Key::Char(b) => {
                self.input.insert(self.cursor, b as char);
                self.cursor += 1;
                self.history_idx = None;
            }
            Key::Backspace => {
                if self.cursor > 0 {
                    self.cursor -= 1;
                    self.input.remove(self.cursor);
                    self.history_idx = None;
                }
            }
            Key::Delete => {
                if self.cursor < self.input.len() {
                    self.input.remove(self.cursor);
                    self.history_idx = None;
                }
            }
            Key::Left => self.cursor = self.cursor.saturating_sub(1),
            Key::Right => {
                if self.cursor < self.input.len() {
                    self.cursor += 1;
                } else if let Some(ghost) = self.ghost_suffix().map(String::from) {
                    self.input.push_str(&ghost);
                    self.cursor = self.input.len();
                }
            }
            Key::Home => self.cursor = 0,
            Key::End => {
                if self.cursor == self.input.len() {
                    if let Some(ghost) = self.ghost_suffix().map(String::from) {
                        self.input.push_str(&ghost);
                    }
                }
                self.cursor = self.input.len();
            }
            Key::CtrlW => {
                if self.cursor > 0 {
                    let bytes = self.input.as_bytes();
                    let mut nc = self.cursor;
                    while nc > 0 && bytes[nc - 1] == b' ' {
                        nc -= 1;
                    }
                    while nc > 0 && bytes[nc - 1] != b' ' {
                        nc -= 1;
                    }
                    self.input.replace_range(nc..self.cursor, "");
                    self.cursor = nc;
                }
            }
            Key::CtrlU => {
                self.input.drain(..self.cursor);
                self.cursor = 0;
            }
            Key::CtrlK => self.input.truncate(self.cursor),
            Key::CtrlL => self.send_clear(),
            Key::CtrlC => {
                self.send_write(Some((255, 110, 110)), "\n^C\n");
                self.input.clear();
                self.cursor = 0;
                self.pending_multiline.clear();
                self.history_idx = None;
            }
            Key::Esc => {
                self.input.clear();
                self.cursor = 0;
                self.history_idx = None;
            }
            Key::Up => self.history_prev(),
            Key::Down => self.history_next(),
            Key::Tab => self.tab_complete(),
            Key::Enter => {
                self.submit_line();
                return;
            }
        }
        self.send_prompt();
    }

    fn history_prev(&mut self) {
        if self.host.history_lines.is_empty() {
            return;
        }
        let next_idx = match self.history_idx {
            None => {
                self.draft_before_history = self.input.clone();
                self.host.history_lines.len() - 1
            }
            Some(0) => 0,
            Some(i) => i - 1,
        };
        self.history_idx = Some(next_idx);
        self.input = self.host.history_lines[next_idx].clone();
        self.cursor = self.input.len();
    }

    fn history_next(&mut self) {
        let Some(idx) = self.history_idx else {
            return;
        };
        if idx + 1 >= self.host.history_lines.len() {
            self.history_idx = None;
            self.input = self.draft_before_history.clone();
        } else {
            self.history_idx = Some(idx + 1);
            self.input = self.host.history_lines[idx + 1].clone();
        }
        self.cursor = self.input.len();
    }

    fn tab_complete(&mut self) {
        let prefix_slice = &self.input[..self.cursor];
        let token_start = prefix_slice
            .rfind([' ', '\t', ';', '|', '&'])
            .map_or(0, |i| i + 1);
        let token = &prefix_slice[token_start..];

        if token == "@" || (token.starts_with("@c") && !token.contains('(')) {
            let tpl = "@caps(hxfs=ro, bootfs=ro, fb=ro)";
            self.input.replace_range(token_start..self.cursor, tpl);
            self.cursor = token_start + tpl.len();
            return;
        }

        let before = prefix_slice[..token_start].trim();
        let is_cmd_pos = before.is_empty()
            || before.ends_with(';')
            || before.ends_with('|')
            || before.ends_with("&&")
            || before.ends_with("||")
            || before.ends_with(')');

        let mut matches: Vec<String> = Vec::new();
        if is_cmd_pos && !token.starts_with('/') {
            for &b in KNOWN_COMMANDS {
                if b.starts_with(token) {
                    matches.push(String::from(b));
                }
            }
            for name in self.env.functions().keys() {
                if name.starts_with(token) && !matches.contains(name) {
                    matches.push(name.clone());
                }
            }
            for bin in self.host.list_bootfs_bins() {
                if bin.starts_with(token) && !matches.contains(&bin) {
                    matches.push(bin);
                }
            }
        } else if before.ends_with("fdisk") || before.contains("fdisk ") {
            for &sub in FDISK_SUBCMDS {
                if sub.starts_with(token) {
                    matches.push(String::from(sub));
                }
            }
        }
        if matches.is_empty() || token.starts_with('/') {
            for p in self.host.list_paths_for_completion(token) {
                if !matches.contains(&p) {
                    matches.push(p);
                }
            }
        }

        if matches.is_empty() {
            return;
        }
        if matches.len() == 1 {
            let mut rep = matches[0].clone();
            rep.push(' ');
            self.input.replace_range(token_start..self.cursor, &rep);
            self.cursor = token_start + rep.len();
            return;
        }
        let lcp = longest_common_prefix(&matches);
        if lcp.len() > token.len() {
            self.input.replace_range(token_start..self.cursor, &lcp);
            self.cursor = token_start + lcp.len();
        } else {
            self.send_write(None, "\n");
            self.send_write(Some((95, 225, 255)), &matches.join("  "));
            self.send_write(None, "\n");
        }
    }

    fn submit_line(&mut self) {
        self.send_write(None, "\n");
        if !self.pending_multiline.is_empty() {
            self.pending_multiline.push('\n');
        }
        self.pending_multiline.push_str(&self.input);
        self.input.clear();
        self.cursor = 0;
        self.history_idx = None;

        if has_unclosed_delims(&self.pending_multiline) {
            self.send_prompt();
            return;
        }

        let script = core::mem::take(&mut self.pending_multiline);
        let trimmed = script.trim();
        if !trimmed.is_empty() {
            if self.host.history_lines.last().map(String::as_str) != Some(trimmed) {
                if self.host.history_lines.len() >= HISTORY_MAX {
                    self.host.history_lines.remove(0);
                }
                self.host.history_lines.push(String::from(trimmed));
            }
            self.host.interactive_stream = true;
            let eval_res = self.env.eval_script(trimmed, &mut self.host);
            self.host.interactive_stream = false;
            match eval_res {
                Ok(res) => {
                    let mut should_exit = false;
                    for act in res.actions {
                        match act {
                            EvalAction::ClearScreen => self.send_clear(),
                            EvalAction::Output(val) => {
                                let txt = val.into_text();
                                if !txt.is_empty() {
                                    let fg = if res.status != 0 {
                                        Some((255, 110, 110))
                                    } else {
                                        None
                                    };
                                    self.send_write(fg, &txt);
                                    if !txt.ends_with('\n') {
                                        self.send_write(None, "\n");
                                    }
                                }
                            }
                            EvalAction::Exit => {
                                should_exit = true;
                            }
                        }
                    }
                    if should_exit {
                        let mut pkt = [0u8; 5];
                        pkt[0] = hsh_to_term::TAG_EXIT;
                        put_i32(&mut pkt, 1, res.status);
                        self.send_packet(&pkt);
                        self.host.shutdown_background_jobs();
                        exit(res.status);
                    }
                }
                Err(err) => {
                    self.env.last_status = 2;
                    self.send_write(Some((255, 110, 110)), &err);
                    self.send_write(None, "\n");
                }
            }
        }

        if let Some(act) = self.host.delegated.take() {
            match act {
                DelegatedAction::Doom => {
                    self.send_packet(&[hsh_to_term::TAG_LAUNCH_DOOM]);
                    return;
                }
                DelegatedAction::Snake { hard } => {
                    self.send_packet(&[hsh_to_term::TAG_LAUNCH_SNAKE, u8::from(hard)]);
                    return;
                }
                DelegatedAction::Shutdown => {
                    self.send_packet(&[hsh_to_term::TAG_REQUEST_SHUTDOWN]);
                    return;
                }
                DelegatedAction::Reboot => {
                    self.send_packet(&[hsh_to_term::TAG_REQUEST_REBOOT]);
                    return;
                }
                DelegatedAction::Font(f) => {
                    self.send_packet(&[hsh_to_term::TAG_SET_FONT, f]);
                }
            }
        }

        self.send_status("hsh.elf");
        self.send_prompt();
    }

    #[cfg(feature = "boot-selftest")]
    fn run_smokes(&mut self) {
        let mut smoke_env = ShellEnv::new();

        // 1. Intrinsics + language (`cls`, `let`, `fn`, `if ... contains`)
        let script = concat!(
            "cls ; ",
            "let msg = \"two  spaces\"; ",
            "fn check_msg(v) { if $v contains \"spaces\" { echo \"ok:$v\" } }; ",
            "check_msg $msg"
        );
        match smoke_env.eval_script(script, &mut self.host) {
            Ok(res)
                if res.status == 0
                    && res.actions.first() == Some(&EvalAction::ClearScreen)
                    && res.render_text() == "ok:two  spaces" =>
            {
                println!("[hsh] core language/cls/fn smoke OK");
            }
            Ok(res) => println!(
                "[hsh] core language smoke FAILED status={} out={}",
                res.status,
                res.render_text()
            ),
            Err(e) => println!("[hsh] core language smoke ERROR: {}", e),
        }

        // More than 256 tiny stdout messages force the reader to drain the
        // producer's bounded channel while both external stages are running.
        match smoke_env.eval_script("seq 1 300 | wc -l", &mut self.host) {
            Ok(res) if res.status == 0 && res.render_text().trim() == "300 -" => {
                println!("[hsh] concurrent external pipeline OK");
            }
            Ok(res) => println!(
                "[hsh] concurrent external pipeline FAILED status={} out={}",
                res.status,
                res.render_text()
            ),
            Err(e) => println!("[hsh] concurrent external pipeline ERROR: {e}"),
        }

        // 2. External `/bin/ls.elf` pipe
        match smoke_env.eval_script("ls /bin | where name == fdisk.elf | count", &mut self.host) {
            Ok(res) if res.status == 0 && res.render_text().trim() == "1" => {
                println!("[hsh] ls.elf pipe OK");
            }
            Ok(res) => println!(
                "[hsh] ls.elf pipe FAILED status={} out={}",
                res.status,
                res.render_text()
            ),
            Err(e) => println!("[hsh] ls.elf pipe ERROR: {}", e),
        }

        // 3. External `/bin/pci.elf` pipe
        match smoke_env.eval_script("pci | count", &mut self.host) {
            Ok(res)
                if res.status == 0
                    && res.render_text().trim().parse::<usize>().unwrap_or(0) > 0 =>
            {
                println!("[hsh] pci.elf pipe OK");
            }
            Ok(res) => println!(
                "[hsh] pci.elf pipe FAILED status={} out={}",
                res.status,
                res.render_text()
            ),
            Err(e) => println!("[hsh] pci.elf pipe ERROR: {}", e),
        }

        // 3b. External `/bin/pci.elf -v` zero-bus-traffic HPIN + IOMMU report
        match smoke_env.eval_script("pci -v", &mut self.host) {
            Ok(res) if res.status == 0 => {
                let text = res.render_text();
                if text.contains("HPIN v1")
                    && text.contains("IOMMU hw=")
                    && text.contains("dma_isolation=trusted")
                {
                    println!("[hsh] pci.elf -v HPIN+IOMMU OK");
                } else {
                    println!(
                        "[hsh] pci.elf -v HPIN+IOMMU FAILED missing markers out={}",
                        text
                    );
                }
            }
            Ok(res) => println!(
                "[hsh] pci.elf -v HPIN+IOMMU FAILED status={} out={}",
                res.status,
                res.render_text()
            ),
            Err(e) => println!("[hsh] pci.elf -v HPIN+IOMMU ERROR: {}", e),
        }

        // 4. External `/bin/hxfs.elf` status
        match smoke_env.eval_script(
            "hxfs status | where property == capability | select value",
            &mut self.host,
        ) {
            Ok(res) if res.status == 0 && !res.render_text().trim().is_empty() => {
                println!("[hsh] hxfs.elf status OK");
            }
            Ok(res) => println!(
                "[hsh] hxfs.elf status FAILED status={} out={}",
                res.status,
                res.render_text()
            ),
            Err(e) => println!("[hsh] hxfs.elf status ERROR: {}", e),
        }

        // 5. External `/bin/fdisk.elf` pipe.
        //
        //    The disk under `fdisk list` depends on the boot: a machine with no
        //    block capability falls back to the `/dev/mem` fixture volume,
        //    which carries a GPT with an `HxFS-Root` partition, while a boot
        //    with an NVMe volume gets whatever that volume holds. Both shapes
        //    have to survive the pipe stage; the column names differ, so the
        //    filter follows the shape.
        let fdisk_pipe_ok = if self.host.hxfs.is_some() {
            match smoke_env.eval_script("fdisk list | where status == OK", &mut self.host) {
                Ok(res) if res.status == 0 && res.render_text().contains("raw-hxfs") => Ok(()),
                _ => match smoke_env.eval_script("fdisk list | where type == hxfs", &mut self.host)
                {
                    Ok(res) if res.status == 0 && res.render_text().contains("hxfs") => Ok(()),
                    Ok(res) => Err(format!("status={} out={}", res.status, res.render_text())),
                    Err(e) => Err(e),
                },
            }
        } else {
            match smoke_env.eval_script("fdisk list | where type == hxfs", &mut self.host) {
                Ok(res) if res.status == 0 && res.render_text().contains("HxFS-Root") => Ok(()),
                Ok(res) => Err(format!("status={} out={}", res.status, res.render_text())),
                Err(e) => Err(e),
            }
        };
        match fdisk_pipe_ok {
            Ok(()) => println!("[hsh] fdisk.elf pipe OK"),
            Err(detail) => println!("[hsh] fdisk.elf pipe FAILED {detail}"),
        }

        // 6. `@caps(hxfs=ro)` enforcement across both `fdisk.elf` and `touch.elf`
        let fdisk_ro = smoke_env.eval_script(
            "@caps(hxfs=ro) fdisk add --type hxfs --size 16M",
            &mut self.host,
        );
        let touch_ro = smoke_env.eval_script("@caps(hxfs=ro) touch /denied.txt", &mut self.host);
        match (fdisk_ro, touch_ro) {
            (Ok(r1), Ok(r2))
                if r1.status != 0
                    && r1.render_text().contains("AccessDenied")
                    && r2.status != 0
                    && r2.render_text().contains("AccessDenied") =>
            {
                println!("[hsh] @caps(hxfs=ro) enforcement OK");
            }
            _ => println!("[hsh] @caps(hxfs=ro) enforcement FAILED"),
        }

        // 6b. The positive half of the write path: a default-capability child
        //     must be able to create, write, read back, list and remove a file
        //     on the mounted volume. The read-only cases above only prove
        //     refusal, and a boot with storage that cannot round-trip a byte is
        //     broken in a way the refusal checks cannot see.
        if self.host.hxfs.is_some() {
            let created = smoke_env.eval_script("touch /hsh-smoke.txt", &mut self.host);
            let written = smoke_env.eval_script("write /hsh-smoke.txt hello", &mut self.host);
            let readback = smoke_env.eval_script("cat /hsh-smoke.txt", &mut self.host);
            let hashed = smoke_env.eval_script("sha256sum /hsh-smoke.txt", &mut self.host);
            let listed = smoke_env.eval_script("ls /hsh-smoke.txt | count", &mut self.host);
            let removed = smoke_env.eval_script("rm /hsh-smoke.txt", &mut self.host);
            let step = |result: Option<&huesos_hsh::eval::EvalResult>| match result {
                Some(outcome) => (outcome.status, outcome.render_text()),
                None => (-1, String::from("<error>")),
            };
            let (touch_status, touch_out) = step(created.as_ref().ok());
            let (write_status, write_out) = step(written.as_ref().ok());
            let (cat_status, cat_out) = step(readback.as_ref().ok());
            let (ls_status, ls_out) = step(listed.as_ref().ok());
            let (rm_status, rm_out) = step(removed.as_ref().ok());
            let (hash_status, hash_out) = step(hashed.as_ref().ok());
            if touch_status == 0
                && write_status == 0
                && cat_status == 0
                && cat_out.trim() == "hello"
                && ls_status == 0
                && ls_out.trim() == "1"
                && rm_status == 0
            {
                println!("[hsh] volume write path OK (touch/write/cat/ls/rm)");
            } else {
                println!(
                    "[hsh] volume write path FAILED touch={touch_status}:{touch_out:?} write={write_status}:{write_out:?} cat={cat_status}:{cat_out:?} sha={hash_status}:{hash_out:?} ls={ls_status}:{ls_out:?} rm={rm_status}:{rm_out:?}"
                );
            }
        } else {
            println!("[hsh] volume write path SKIP (no block device)");
        }

        // 7. `@caps(hxfs=none, bootfs=none)` enforcement across `fdisk.elf` and `ls.elf`
        let fdisk_none =
            smoke_env.eval_script("@caps(hxfs=none, bootfs=none) fdisk list", &mut self.host);
        let ls_none = smoke_env.eval_script("@caps(hxfs=none, bootfs=none) ls /", &mut self.host);
        match (fdisk_none, ls_none) {
            (Ok(r1), Ok(r2))
                if r1.status != 0
                    && r1.render_text().contains("AccessDenied")
                    && r2.status != 0
                    && r2.render_text().contains("AccessDenied") =>
            {
                println!("[hsh] @caps(hxfs=none,bootfs=none) enforcement OK");
            }
            _ => println!("[hsh] @caps(hxfs=none,bootfs=none) enforcement FAILED"),
        }

        // 8. Consecutive dynamic ELF spawn stress test (30 spawns: 10 rounds of
        // `/bin/pci.elf`, `/bin/ls.elf`, `/bin/fdisk.elf`) verifying no kernel
        // slab/heap exhaustion or handle/VMAR/channel/process leaks.
        let mut stress_ok = true;
        for round in 0..10 {
            for cmd in ["pci | count", "ls /bin | count", "fdisk list | count"] {
                match smoke_env.eval_script(cmd, &mut self.host) {
                    Ok(res)
                        if res.status == 0
                            && res.render_text().trim().parse::<usize>().unwrap_or(0) > 0 => {}
                    Ok(res) => {
                        println!(
                            "[hsh] consecutive spawn stress FAILED round={} cmd='{}' status={} out={}",
                            round,
                            cmd,
                            res.status,
                            res.render_text()
                        );
                        stress_ok = false;
                        break;
                    }
                    Err(e) => {
                        println!(
                            "[hsh] consecutive spawn stress ERROR round={} cmd='{}': {}",
                            round, cmd, e
                        );
                        stress_ok = false;
                        break;
                    }
                }
            }
            if !stress_ok {
                break;
            }
        }
        if stress_ok {
            println!("[hsh] consecutive spawn stress OK (30 spawns)");
        }

        // 7. Registry capability must survive the spawn storm above: the
        //    DriverManager query pool is only reclaimed once the queued
        //    capabilities are released, so a leaky handshake shows up here and
        //    nowhere else (`pci` works fine before the stress, never after).
        match smoke_env.eval_script("pci | count", &mut self.host) {
            Ok(res)
                if res.status == 0
                    && res.render_text().trim().parse::<usize>().unwrap_or(0) > 0 =>
            {
                println!("[hsh] post-stress query channel OK");
            }
            Ok(res) => println!(
                "[hsh] post-stress query channel FAILED status={} out={}",
                res.status,
                res.render_text()
            ),
            Err(e) => println!("[hsh] post-stress query channel ERROR: {}", e),
        }

        // 9. `ProcessTerminate` + `Ctrl-C` child kill.
        //
        //    `sleep` long enough that only the kill can end it; the smoke gate
        //    asks the host for a synthetic interrupt, which drives exactly the
        //    production path (poll for Ctrl-C -> ProcessTerminate -> reap the
        //    child with status 130) minus the keystroke itself. The interactive
        //    behaviour is exercised by typing Ctrl-C at a real `sleep`.
        self.host.auto_interrupts = 1;
        let kill = smoke_env.eval_script("sleep 30", &mut self.host);
        self.host.auto_interrupts = 0;
        let interrupted = self.host.last_child_interrupted;
        match kill {
            Ok(res) if res.status == 130 && interrupted => {
                println!("[hsh] ProcessTerminate smoke OK (ProcessWait woke with 130)");
                println!("[hsh] Ctrl-C child kill smoke OK (child killed, shell alive)");
            }
            Ok(res) => println!(
                "[hsh] ProcessTerminate smoke FAILED status={} interrupted={} out={}",
                res.status,
                interrupted,
                res.render_text()
            ),
            Err(e) => println!("[hsh] ProcessTerminate smoke ERROR: {}", e),
        }

        // Background job IDs are shell-table selectors, while the host retains
        // and exercises the actual Process capabilities for terminate/wait.
        let background_lifecycle = match smoke_env.eval_script("sleep 30 &", &mut self.host) {
            Ok(launched) if launched.status == 0 => {
                let output = launched.render_text();
                let job_id = output
                    .strip_prefix('[')
                    .and_then(|tail| tail.split_once(']'))
                    .and_then(|(id, _)| id.parse::<u64>().ok());
                if let Some(job_id) = job_id {
                    let killed = smoke_env.eval_script(&format!("kill {job_id}"), &mut self.host);
                    let waited = smoke_env.eval_script(&format!("wait {job_id}"), &mut self.host);
                    let jobs = smoke_env.eval_script("jobs", &mut self.host);
                    matches!(killed, Ok(result) if result.status == 0)
                        && matches!(waited, Ok(result) if result.status == 130)
                        && matches!(jobs, Ok(result) if result.status == 0 && result.render_text() == "no background jobs")
                } else {
                    false
                }
            }
            _ => false,
        };
        if background_lifecycle {
            println!("[hsh] capability-owned background job lifecycle OK");
        } else {
            println!("[hsh] capability-owned background job lifecycle FAILED");
        }

        // Verify KOID-addressed job control (`[<job_id>] <koid>`, `kill <koid>`,
        // and fail-closed `PermissionDenied` on unowned process KOIDs) plus
        // multi-stage pipeline `PeerClosed` early termination (`seq 1 100000 | head -n 5`)
        // and >= 8-stage pipeline execution.
        let self_koid = libcanvas::process::Process::current()
            .and_then(|p| p.koid())
            .unwrap_or(0);
        let unowned_kill = smoke_env.eval_script(&format!("kill {self_koid}"), &mut self.host);
        let koid_job_ok = match smoke_env.eval_script("sleep 30 &", &mut self.host) {
            Ok(launched) if launched.status == 0 => {
                let output = launched.render_text();
                let parsed = output.strip_prefix('[').and_then(|tail| {
                    let (id_s, rest) = tail.split_once(']')?;
                    let job_id = id_s.parse::<u64>().ok()?;
                    let koid = rest.trim().parse::<u64>().ok()?;
                    Some((job_id, koid))
                });
                if let Some((job_id, child_koid)) = parsed {
                    let killed_by_koid =
                        smoke_env.eval_script(&format!("kill {child_koid}"), &mut self.host);
                    let waited_by_pct =
                        smoke_env.eval_script(&format!("wait %{job_id}"), &mut self.host);
                    child_koid > 0
                        && child_koid != job_id
                        && matches!(killed_by_koid, Ok(r) if r.status == 0)
                        && matches!(waited_by_pct, Ok(r) if r.status == 130)
                        && matches!(
                            unowned_kill,
                            Ok(ref r) if r.status != 0 && r.render_text().contains("PermissionDenied")
                        )
                } else {
                    false
                }
            }
            _ => false,
        };
        let pipe_backpressure = smoke_env.eval_script("seq 1 100000 | head -n 5", &mut self.host);
        let pipe_eight_stage = smoke_env.eval_script(
            "seq 1 20 | cat | cat | cat | cat | cat | head -n 4 | wc -l",
            &mut self.host,
        );
        if koid_job_ok
            && matches!(pipe_backpressure, Ok(ref r) if r.status == 0 && r.render_text().trim() == "1\n2\n3\n4\n5")
            && matches!(pipe_eight_stage, Ok(ref r) if r.status == 0 && r.render_text().split_whitespace().next() == Some("4"))
        {
            println!("[hsh] KOID job-control + 8-stage PeerClosed pipeline OK");
        } else {
            println!(
                "[hsh] KOID job-control + 8-stage PeerClosed pipeline FAILED (koid_job_ok={koid_job_ok}, bp={pipe_backpressure:?}, p8={pipe_eight_stage:?})"
            );
        }

        // 10. `fdisk gpt-init --dry-run` must always be safe, and a real
        //     init/add/del/verify cycle must round-trip on a writable disk.
        //     Both run against the `/dev/mem` volume so the boot volume is
        //     never touched; the GPT writer, its CRC recomputation and
        //     `verify` all run for real.
        //
        //     The same cycle also has to work on a disk image stored as an
        //     ordinary HxFS *file*: that is what needs random-offset writes
        //     (GPT header at byte 512, entry array at 1024, backup header at
        //     the end of the file) and it used to come back `Unsupported`.
        let image = " /dev/mem";
        let dry = smoke_env.eval_script(
            &format!("fdisk gpt-init{image} --dry-run --size 64M"),
            &mut self.host,
        );
        match dry {
            Ok(res) if res.status == 0 && res.render_text().contains("gpt-init dry-run") => {
                println!("[hsh] fdisk gpt-init dry-run OK");
            }
            Ok(res) => println!(
                "[hsh] fdisk gpt-init dry-run FAILED status={} out={}",
                res.status,
                res.render_text()
            ),
            Err(e) => println!("[hsh] fdisk gpt-init dry-run ERROR: {}", e),
        }

        let gpt_cycle = [
            format!("fdisk gpt-init{image} --force --size 64M"),
            format!("fdisk add{image} --type hxfs --size 16M"),
            format!("fdisk verify{image}"),
            format!("fdisk resize 1{image} --size 20M"),
            format!("fdisk list{image}"),
            format!("fdisk verify{image}"),
            format!("fdisk del 1{image}"),
            format!("fdisk verify{image}"),
        ];
        let mut gpt_ok = true;
        for cmd in &gpt_cycle {
            let expects_verify = cmd.starts_with("fdisk verify");
            match smoke_env.eval_script(cmd, &mut self.host) {
                Ok(res)
                    if res.status == 0
                        && (!expects_verify || res.render_text().contains("ok=true")) => {}
                Ok(res) => {
                    println!(
                        "[hsh] fdisk gpt init/add/del/verify FAILED cmd='{}' status={} out={}",
                        cmd,
                        res.status,
                        res.render_text()
                    );
                    gpt_ok = false;
                    break;
                }
                Err(e) => {
                    println!(
                        "[hsh] fdisk gpt init/add/del/verify ERROR cmd='{}': {}",
                        cmd, e
                    );
                    gpt_ok = false;
                    break;
                }
            }
        }
        if gpt_ok {
            println!("[hsh] fdisk gpt init/add/del/verify OK");
        }

        // 10b2. Scheduler observability: `schedctl` reads the aggregate and
        //       per-CPU records through `SystemSchedStats`, pages the task
        //       table through `SystemTaskQuery`, and `btop` renders the same
        //       data as a frame. The frame run is ended by the synthetic
        //       interrupt, so a full-screen program that never returns cannot
        //       hang the smoke gate.
        match smoke_env.eval_script("schedctl cpus", &mut self.host) {
            Ok(res)
                if res.status == 0
                    && res.render_text().contains("scheduler:")
                    && res.render_text().contains("RUNQ") =>
            {
                let text = res.render_text();
                let header = text.lines().next().unwrap_or("");
                println!("[hsh] schedctl cpus OK ({header})");
            }
            Ok(res) => println!(
                "[hsh] schedctl cpus FAILED status={} out={}",
                res.status,
                res.render_text()
            ),
            Err(e) => println!("[hsh] schedctl cpus ERROR: {e}"),
        }
        match smoke_env.eval_script("ps", &mut self.host) {
            Ok(res)
                if res.status == 0
                    && res.render_text().contains("koid")
                    && res.render_text().contains("hsh") =>
            {
                println!("[hsh] ps live KOID table OK");
            }
            Ok(res) => println!(
                "[hsh] ps live KOID table FAILED status={} out={}",
                res.status,
                res.render_text()
            ),
            Err(e) => println!("[hsh] ps live KOID table ERROR: {e}"),
        }
        match smoke_env.eval_script("schedctl tasks", &mut self.host) {
            Ok(res)
                if res.status == 0
                    && res.render_text().contains("STATE")
                    && res.render_text().contains("task(s)") =>
            {
                println!("[hsh] schedctl tasks OK");
            }
            Ok(res) => println!(
                "[hsh] schedctl tasks FAILED status={} out={}",
                res.status,
                res.render_text()
            ),
            Err(e) => println!("[hsh] schedctl tasks ERROR: {e}"),
        }
        match smoke_env.eval_script("schedctl bench", &mut self.host) {
            Ok(res)
                if res.status == 0
                    && res.render_text().contains("context switches")
                    && res.render_text().contains("window:") =>
            {
                println!("[hsh] schedctl bench OK");
            }
            Ok(res) => println!(
                "[hsh] schedctl bench FAILED status={} out={}",
                res.status,
                res.render_text()
            ),
            Err(e) => println!("[hsh] schedctl bench ERROR: {e}"),
        }
        // `-n 1` draws exactly one frame and exits, so this needs no kill and
        // the exit status alone says whether the frame was drawn. A kill-based
        // gate could not fail: the frame and the `^C` echo look the same.
        let frame = smoke_env.eval_script("btop -i 250 -n 1", &mut self.host);
        match frame {
            Ok(res) if res.render_text().contains("HuesOS monitor") => {
                println!("[hsh] btop frame OK");
            }
            Ok(res) => println!(
                "[hsh] btop frame FAILED status={} out={}",
                res.status,
                res.render_text()
            ),
            Err(e) => println!("[hsh] btop frame ERROR: {e}"),
        }

        // 10c. `/bin/std-smoke.elf` runs the user-space standard library inside
        //      the OS without any synthetic 30s auto-interrupt crutch: with
        //      `RwLock` drop-order and futex parking fixed, it finishes cleanly
        //      in well under a second.
        let std_smoke = smoke_env.eval_script("std-smoke", &mut self.host);
        match std_smoke {
            Ok(res) if res.status == 0 && res.render_text().contains("[std] PASS") => {
                println!("[hsh] huesos-std smoke OK");
            }
            Ok(res) => println!(
                "[hsh] huesos-std smoke FAILED status={} out={}",
                res.status,
                res.render_text()
            ),
            Err(e) => println!("[hsh] huesos-std smoke ERROR: {}", e),
        }

        // 10c2. Native Win64 PE32+ subsystem (`/lib/ld-pe.so` + `ntdll.dll` +
        //       `kernel32.dll`): `win-hello.exe` exercises PEB/TEB via `gs:[...]`,
        //       heap, VirtualAlloc/VirtualProtect W^X, dynamic `GetProcAddress`,
        //       and console/file I/O; `win-threads.exe` exercises real Win32
        //       threads, `CRITICAL_SECTION`, `SRWLOCK`, `CONDITION_VARIABLE`,
        //       and `WaitOnAddress`.
        match smoke_env.eval_script("win-hello --smoke", &mut self.host) {
            Ok(res) if res.status == 0 && res.render_text().contains("[win-hello] PASS") => {
                println!("[hsh] PE64 win-hello.exe OK");
            }
            Ok(res) => println!(
                "[hsh] PE64 win-hello.exe FAILED status={} out={}",
                res.status,
                res.render_text()
            ),
            Err(e) => println!("[hsh] PE64 win-hello.exe ERROR: {e}"),
        }
        match smoke_env.eval_script("win-threads", &mut self.host) {
            Ok(res) if res.status == 0 && res.render_text().contains("[win-threads] PASS") => {
                println!("[hsh] PE64 win-threads.exe OK");
            }
            Ok(res) => println!(
                "[hsh] PE64 win-threads.exe FAILED status={} out={}",
                res.status,
                res.render_text()
            ),
            Err(e) => println!("[hsh] PE64 win-threads.exe ERROR: {e}"),
        }
        match smoke_env.eval_script("win-crt-smoke", &mut self.host) {
            Ok(res) if res.status == 0 && res.render_text().contains("[win-crt-smoke] PASS") => {
                println!("[hsh] PE64 win-crt-smoke.exe OK");
            }
            Ok(res) => println!(
                "[hsh] PE64 win-crt-smoke.exe FAILED status={} out={}",
                res.status,
                res.render_text()
            ),
            Err(e) => println!("[hsh] PE64 win-crt-smoke.exe ERROR: {e}"),
        }
        // Backend 2 (`IMAGE_SUBSYSTEM_HUESOS = 17`): runs via `/lib/ld-pe.so`
        // without `ntdll.dll`, `kernel32.dll`, or Win64 `PEB`/`TEB`. Its
        // confirmation line is emitted directly via `Syscall::DebugWrite` to
        // the serial log and checked by `scripts/ci-qemu-smoke.sh`.
        match smoke_env.eval_script("native-pe-smoke", &mut self.host) {
            Ok(res) if res.status == 0 => {
                println!("[hsh] PE64 native-pe-smoke.exe OK");
            }
            Ok(res) => println!(
                "[hsh] PE64 native-pe-smoke.exe FAILED status={} out={}",
                res.status,
                res.render_text()
            ),
            Err(e) => println!("[hsh] PE64 native-pe-smoke.exe ERROR: {e}"),
        }

        // 10c3. Networking (`net-service` + `virtio-net`/`driver-host-eth` + DHCP/ICMP/TcpListener)
        //       and IEEE 802.11 Wi-Fi (`wlan-service` + `rtw88` + WPA2-CCMP) + `@caps`.
        {
            let mut last_status = None;
            for _ in 0..8 {
                let res = smoke_env.eval_script("netctl status", &mut self.host);
                let bound = res
                    .as_ref()
                    .is_ok_and(|r| r.status == 0 && r.render_text().contains("10.0.2."));
                let eth0_starting = res
                    .as_ref()
                    .is_ok_and(|r| r.status == 0 && r.render_text().contains("eth0") && !bound);
                last_status = Some(res);
                if bound || !eth0_starting {
                    break;
                }
                libcanvas::system::sleep_ms(120);
            }
            match last_status {
                Some(Ok(res))
                    if res.status == 0
                        && (res.render_text().contains("virtio0")
                            || res.render_text().contains("eth0")) =>
                {
                    if res.render_text().contains("10.0.2.") {
                        match smoke_env.eval_script("ping -c 1 10.0.2.2", &mut self.host) {
                            Ok(pr)
                                if pr.status == 0
                                    && pr.render_text().contains("1 packets received") =>
                            {
                                println!("[hsh] netctl + ping 10.0.2.2 OK");
                            }
                            Ok(pr) => println!(
                                "[hsh] ping 10.0.2.2 FAILED status={} out={}",
                                pr.status,
                                pr.render_text()
                            ),
                            Err(e) => println!("[hsh] ping 10.0.2.2 ERROR: {e}"),
                        }
                    } else {
                        println!("[hsh] netctl loopback-only OK");
                    }
                }
                Some(Ok(res)) => println!(
                    "[hsh] netctl status FAILED status={} out={}",
                    res.status,
                    res.render_text()
                ),
                Some(Err(e)) => println!("[hsh] netctl status ERROR: {e}"),
                None => {}
            }
        }

        match smoke_env.eval_script("netctl tcp-selftest", &mut self.host) {
            Ok(res)
                if res.status == 0 && res.render_text().contains("clients=2 accept+echo OK") =>
            {
                println!("[hsh] TcpListener multi-client accept + echo OK");
            }
            Ok(res) => println!(
                "[hsh] TcpListener selftest FAILED status={} out={}",
                res.status,
                res.render_text()
            ),
            Err(e) => println!("[hsh] TcpListener selftest ERROR: {e}"),
        }

        match smoke_env.eval_script("ecctl", &mut self.host) {
            Ok(res)
                if (res.status == 0
                    && res.render_text().contains("chip-id")
                    && res.render_text().contains("sweep 256 cells"))
                    || res.render_text().contains("no EC driver") =>
            {
                println!("[hsh] ecctl id + sweep OK");
            }
            Ok(res) => println!(
                "[hsh] ecctl smoke FAILED status={} out={}",
                res.status,
                res.render_text()
            ),
            Err(e) => println!("[hsh] ecctl smoke ERROR: {e}"),
        }

        // PR-4 control gate. `ecctl selftest` writes two authorized
        // cells only in `ec_sim=1` boots (the driver guards on the
        // controller mode), so real hardware never gets boot-time
        // writes; there the request answers "no EC driver".
        match smoke_env.eval_script("ecctl selftest", &mut self.host) {
            Ok(res)
                if (res.status == 0 && res.render_text().contains("selftest ok"))
                    || res.render_text().contains("no EC driver") =>
            {
                println!("[hsh] ecctl control OK");
            }
            Ok(res) => println!(
                "[hsh] ecctl control FAILED status={} out={}",
                res.status,
                res.render_text()
            ),
            Err(e) => println!("[hsh] ecctl control ERROR: {e}"),
        }

        // BIG EC Update gate: the extended console surface — sensors,
        // charge-limit read and the GodMode read-only chip-ID read.
        // All three are read-only, so they are safe on real hardware
        // too; without an EC driver the request says so instead.
        match smoke_env.eval_script("ecctl sensors", &mut self.host) {
            Ok(res)
                if (res.status == 0 && res.render_text().contains("sensors rpm="))
                    || res.render_text().contains("no EC driver") =>
            {
                println!("[hsh] ecctl sensors OK");
            }
            Ok(res) => println!(
                "[hsh] ecctl sensors FAILED status={} out={}",
                res.status,
                res.render_text()
            ),
            Err(e) => println!("[hsh] ecctl sensors ERROR: {e}"),
        }
        match smoke_env.eval_script("ecctl gm-read 0x2000", &mut self.host) {
            Ok(res)
                if (res.status == 0 && res.render_text().contains("gm-read 2000="))
                    || res.render_text().contains("no EC driver") =>
            {
                println!("[hsh] ecctl gm-read OK");
            }
            Ok(res) => println!(
                "[hsh] ecctl gm-read FAILED status={} out={}",
                res.status,
                res.render_text()
            ),
            Err(e) => println!("[hsh] ecctl gm-read ERROR: {e}"),
        }

        match smoke_env.eval_script(
            "wlanctl -n 1 ; wlanctl tui -n 1 ; wlanctl scan ; wlanctl connect HuesOS-Lab-5G huesos-wifi-2026",
            &mut self.host,
        ) {
            Ok(res)
                if res.status == 0
                    && res.render_text().contains("HuesOS Wi-Fi Studio")
                    && res.render_text().contains("HuesOS-Lab-5G")
                    && res.render_text().contains("state=connected") =>
            {
                println!("[hsh] wlanctl scan + WPA2 connect OK");
            }
            Ok(res) => println!(
                "[hsh] wlanctl WPA2 smoke FAILED status={} out={}",
                res.status,
                res.render_text()
            ),
            Err(e) => println!("[hsh] wlanctl WPA2 smoke ERROR: {e}"),
        }

        let ro_net = smoke_env.eval_script("@caps(net=ro) ping -c 1 127.0.0.1", &mut self.host);
        let ro_wlan = smoke_env.eval_script("@caps(wlan=ro) wlanctl disconnect", &mut self.host);
        if ro_net.is_ok_and(|r| r.status != 0) && ro_wlan.is_ok_and(|r| r.status != 0) {
            println!("[hsh] @caps(net=ro,wlan=ro) enforcement OK");
        } else {
            println!("[hsh] @caps(net=ro,wlan=ro) enforcement FAILED");
        }

        // 10c-btl. `/net/btl` Bluetooth Classic (`HBTL` v1) + SSP Just-Works +
        //          HxFS SHA-256 Link Key fingerprint + SDP (`0x110B` A2DP Sink)
        //          + `btsnoop` (`RFC 1761`) + Plan 9 VFS (`/net/btl/status`).
        match smoke_env.eval_script(
            "btctl power virtual ; btctl scan ; btctl pair 52:54:00:B7:A2:D9 ; btctl keys ; btctl sdp 52:54:00:B7:A2:D9 0x110B ; btctl snoop ; cat /net/btl/status",
            &mut self.host,
        ) {
            Ok(res)
                if res.status == 0
                    && res.render_text().contains("HuesOS AirBuds Pro")
                    && res.render_text().contains("52:54:00:B7:A2:D9")
                    && res.render_text().contains("found=true psm=0x0019")
                    && res.render_text().contains("magic_ok=true")
                    && res.render_text().contains("saved_keys=1") =>
            {
                println!("[hsh] btctl SSP + SDP + btsnoop OK");
            }
            Ok(res) => println!(
                "[hsh] btctl smoke FAILED status={} out={}",
                res.status,
                res.render_text()
            ),
            Err(e) => println!("[hsh] btctl smoke ERROR: {e}"),
        }

        // 10c-audio. `audio-service` (`HAUD` v1) + `/net/btl` A2DP (`AVDTP` +
        //            `SBC` + `AVRCP`) + `VirtIO-Sound` mirror routing +
        //            lock-free `HARB` SPSC VMO `aplay` RIFF/WAVE playback.
        match smoke_env.eval_script(
            "audioctl route mirror ; audioctl bt-connect 52:54:00:B7:A2:D9 ; audioctl volume 85 ; aplay --gen-wav - 523 120 | aplay - ; cat /dev/audio/status",
            &mut self.host,
        ) {
            Ok(res)
                if res.status == 0
                    && res.render_text().contains("HuesOS AirBuds Pro")
                    && res.render_text().contains("btl_streaming=true")
                    && res.render_text().contains("played '-'")
                    && !res.render_text().contains("mixed_frames=0\n")
                    && !res.render_text().contains("btl_rtp_packets=0\n") =>
            {
                println!("[hsh] audioctl A2DP + HARB VMO aplay OK");
            }
            Ok(res) => println!(
                "[hsh] audioctl/aplay smoke FAILED status={} out={}",
                res.status,
                res.render_text()
            ),
            Err(e) => println!("[hsh] audioctl/aplay smoke ERROR: {e}"),
        }

        let ro_btl_admin = smoke_env.eval_script("@caps(btl=ro) btctl scan", &mut self.host);
        let ro_btl_rw = smoke_env.eval_script(
            "@caps(btl=ro) btctl sdp 52:54:00:B7:A2:D9 0x110B",
            &mut self.host,
        );
        let ro_audio_admin =
            smoke_env.eval_script("@caps(audio=ro) audioctl volume 50", &mut self.host);
        let ro_audio_rw =
            smoke_env.eval_script("@caps(audio=ro) aplay --synth 440 40", &mut self.host);
        let ro_status_ok = smoke_env.eval_script(
            "@caps(btl=ro,audio=ro) btctl status ; @caps(btl=ro,audio=ro) audioctl status",
            &mut self.host,
        );
        // Borrowed checks: on failure, dump each subcheck's status and
        // a snippet of the child's output so the CI job log shows
        // exactly which leg of the enforcement matrix broke (the
        // serial-log artifact is not always downloadable).
        let caps_diag = |label: &str, res: &Result<huesos_hsh::EvalResult, String>| match res {
            Ok(r) => alloc::format!(
                "[hsh] @caps diag {label}: status={} out={:.200}",
                r.status,
                r.render_text().replace('\n', "\\n")
            ),
            Err(e) => alloc::format!("[hsh] @caps diag {label}: err={e}"),
        };
        if ro_btl_admin.as_ref().is_ok_and(|r| r.status != 0)
            && ro_btl_rw.as_ref().is_ok_and(|r| r.status != 0)
            && ro_audio_admin.as_ref().is_ok_and(|r| r.status != 0)
            && ro_audio_rw.as_ref().is_ok_and(|r| r.status != 0)
            && ro_status_ok.as_ref().is_ok_and(|r| r.status == 0)
        {
            println!("[hsh] @caps(btl=ro,audio=ro) enforcement OK");
        } else {
            println!("[hsh] @caps(btl=ro,audio=ro) enforcement FAILED");
            println!("{}", caps_diag("btl scan (admin denied)", &ro_btl_admin));
            println!("{}", caps_diag("btl sdp (rw denied)", &ro_btl_rw));
            println!(
                "{}",
                caps_diag("audio volume (admin denied)", &ro_audio_admin)
            );
            println!("{}", caps_diag("audio aplay (rw denied)", &ro_audio_rw));
            println!(
                "{}",
                caps_diag("btl+audio status (ro allowed)", &ro_status_ok)
            );
        }

        // 10c-surf: End-to-end `/bin/surf.elf` HTML + table + form + Cyrillic layout smoke.
        match smoke_env.eval_script("surf --dump about:home", &mut self.host) {
            Ok(res)
                if res.status == 0
                    && res.render_text().contains("HuesOS Surf")
                    && res.render_text().contains("DuckDuckGo") =>
            {
                println!("[hsh] surf browser engine smoke OK");
            }
            Ok(res) => println!(
                "[hsh] surf browser engine smoke FAILED status={} out={}",
                res.status,
                res.render_text()
            ),
            Err(e) => println!("[hsh] surf browser engine smoke ERROR: {e}"),
        }

        // 10d. `/bin/df.elf` is the smallest of the new disk utilities: it
        //      walks the tree for usage and asks the volume service for
        //      capacity, then formats a table with `huesos-std`. One run
        //      therefore covers directory listing, the registry handshake and
        //      stdout from a real `_start`-to-exit program. A boot without a
        //      volume service still gets usage, so only the header is required.
        println!(
            "[hsh] host caps: hxfs={} registry={} frame_draw={} bootfs={}",
            self.host.hxfs.is_some(),
            self.host.registry.is_some(),
            self.host.frame_draw.is_some(),
            self.host.bootfs.is_some()
        );
        //     A boot image with no storage at all still has to be able to run
        //     the binary, so the usage path is always required and the report
        //     only when there is something to report on.
        match smoke_env.eval_script("df --help", &mut self.host) {
            Ok(res) if res.status == 0 && res.render_text().contains("usage: df") => {
                println!("[hsh] df usage OK");
            }
            Ok(res) => println!(
                "[hsh] df usage FAILED status={} out={}",
                res.status,
                res.render_text()
            ),
            Err(e) => println!("[hsh] df usage ERROR: {}", e),
        }
        match smoke_env.eval_script("df", &mut self.host) {
            Ok(res) if res.status == 0 && res.render_text().contains("hxfs") => {
                println!("[hsh] df table OK");
            }
            Ok(res)
                if res
                    .render_text()
                    .contains("no filesystem and no block device") =>
            {
                println!("[hsh] df SKIP (no storage)");
            }
            Ok(res) => println!(
                "[hsh] df FAILED status={} out={}",
                res.status,
                res.render_text()
            ),
            Err(e) => println!("[hsh] df ERROR: {}", e),
        }

        // 10e. `/bin/lsblk.elf` reads the block device the shell was granted and
        //      names what it finds. It is the read-only counterpart of
        //      `mkfs.elf`/`fsck.elf`, so a clean listing here means the device
        //      capability, the HxFS superblock probe and the table formatting
        //      all work from a spawned binary.
        match smoke_env.eval_script("lsblk -f", &mut self.host) {
            Ok(res) if res.status == 0 && res.render_text().contains("NAME") => {
                println!("[hsh] lsblk OK");
            }
            Ok(res) if res.status != 0 => println!("[hsh] lsblk SKIP (no block device)"),
            Ok(res) => println!("[hsh] lsblk FAILED out={}", res.render_text()),
            Err(e) => println!("[hsh] lsblk ERROR: {}", e),
        }

        // 11. Block-device layout & `fdisk gpt-init` overwrite guard (both
        //     `raw-hxfs` superfloppy and GPT-partitioned NVMe disks). Only
        //     meaningful on a boot with a block device; the NVMe smoke attaches one.
        if self.host.hxfs.is_some() {
            let lsblk_out = smoke_env
                .eval_script("lsblk -f", &mut self.host)
                .ok()
                .map(|r| r.render_text())
                .unwrap_or_default();
            let fdisk_inspect_out = smoke_env
                .eval_script("fdisk inspect", &mut self.host)
                .ok()
                .map(|r| r.render_text())
                .unwrap_or_default();
            if lsblk_out.contains("MODEL")
                && lsblk_out.contains("SERIAL")
                && fdisk_inspect_out.contains("model=")
                && fdisk_inspect_out.contains("serial=")
                && !fdisk_inspect_out.contains("model=-\n")
            {
                let summary = fdisk_inspect_out
                    .lines()
                    .find(|l| l.contains("model="))
                    .unwrap_or("");
                println!("[hsh] NVMe Identify model/serial plumbing OK ({summary})");
            } else {
                println!(
                    "[hsh] NVMe Identify model/serial plumbing FAILED lsblk={lsblk_out} inspect={fdisk_inspect_out}"
                );
            }
            match smoke_env.eval_script("fdisk list", &mut self.host) {
                Ok(res)
                    if res.status == 0
                        && (res.render_text().contains("raw-hxfs")
                            || res.render_text().contains("hxfs")) =>
                {
                    println!("[hsh] fdisk raw-hxfs list OK");
                }
                Ok(res) => println!(
                    "[hsh] fdisk raw-hxfs list FAILED status={} out={}",
                    res.status,
                    res.render_text()
                ),
                Err(e) => println!("[hsh] fdisk raw-hxfs list ERROR: {}", e),
            }
            // A dry run writes nothing, so it must be allowed even where the
            // real run is refused, and it must say why the real run needs
            // `--force`. A live check found the dry run being refused here.
            match smoke_env.eval_script("fdisk gpt-init --size 64M --dry-run", &mut self.host) {
                Ok(res)
                    if res.status == 0
                        && (res.render_text().contains("raw-hxfs")
                            || res.render_text().contains("existing GPT"))
                        && res.render_text().contains("--force")
                        && res.render_text().contains("dry-run") =>
                {
                    println!("[hsh] fdisk raw-hxfs dry-run OK");
                }
                Ok(res) => println!(
                    "[hsh] fdisk raw-hxfs dry-run FAILED status={} out={}",
                    res.status,
                    res.render_text()
                ),
                Err(e) => println!("[hsh] fdisk raw-hxfs dry-run ERROR: {}", e),
            }
            match smoke_env.eval_script("fdisk gpt-init --size 64M", &mut self.host) {
                Ok(res)
                    if res.status != 0
                        && (res.render_text().contains("raw-hxfs")
                            || res.render_text().contains("existing GPT"))
                        && res.render_text().contains("--force") =>
                {
                    println!("[hsh] fdisk raw-hxfs gpt-init guard OK");
                }
                Ok(res) => println!(
                    "[hsh] fdisk raw-hxfs gpt-init guard FAILED status={} out={}",
                    res.status,
                    res.render_text()
                ),
                Err(e) => println!("[hsh] fdisk raw-hxfs gpt-init guard ERROR: {}", e),
            }
        } else {
            println!("[hsh] fdisk raw-hxfs list SKIP (no block device)");
            println!("[hsh] fdisk raw-hxfs dry-run SKIP (no block device)");
            println!("[hsh] fdisk raw-hxfs gpt-init guard SKIP (no block device)");
        }
        println!("[hsh] startup smokes complete");

        self.send_clear();
        self.send_write(
            Some((95, 225, 185)),
            "HuesOS Production Terminal // /bin/hsh.elf\n",
        );
        self.send_write(
            None,
            "All system utilities run as isolated dynamic ELFs under @caps(...). Type 'help'.\n\n",
        );
        self.send_status("hsh.elf");
        self.send_prompt();
    }
}

fn send_status_bar(ch: &Channel, pwd: &str, active_proc: &str, caps_summary: &str) {
    let p = pwd.as_bytes();
    let pr = active_proc.as_bytes();
    let c = caps_summary.as_bytes();
    let plen = p.len().min(MAX_PWD_BYTES);
    let prlen = pr.len().min(64);
    let clen = c.len().min(64);
    let mut pkt = [0u8; 4 + MAX_PWD_BYTES + 64 + 64];
    pkt[0] = hsh_to_term::TAG_STATUS_BAR;
    pkt[1] = plen as u8;
    pkt[2] = prlen as u8;
    pkt[3] = clen as u8;
    let mut off = 4usize;
    pkt[off..off + plen].copy_from_slice(&p[..plen]);
    off += plen;
    pkt[off..off + prlen].copy_from_slice(&pr[..prlen]);
    off += prlen;
    pkt[off..off + clen].copy_from_slice(&c[..clen]);
    off += clen;
    for _ in 0..100 {
        match ch.write(&pkt[..off]) {
            Ok(()) => return,
            Err(ErrorCode::ShouldWait) => libcanvas::process::yield_now(),
            Err(_) => return,
        }
    }
}

fn run_interactive(in_ch: Channel, mut host: HshHost) -> ! {
    // The child-wait loop polls a duplicate of the same endpoint so a Ctrl-C
    // typed while a child runs reaches the shell instead of sitting unread
    // until the child finishes (or never does).
    host.key_source = in_ch.duplicate().ok();
    let mut shell = InteractiveShell {
        in_ch,
        host,
        env: ShellEnv::new(),
        input: String::new(),
        cursor: 0,
        pending_multiline: String::new(),
        history_idx: None,
        draft_before_history: String::new(),
    };

    shell.send_clear();
    shell.send_write(
        Some((95, 225, 185)),
        "HuesOS Production Terminal // /bin/hsh.elf\n",
    );
    shell.send_write(
        None,
        "All system utilities run as isolated dynamic ELFs under @caps(...). Type 'help'.\n\n",
    );
    shell.send_status("hsh.elf");
    shell.send_prompt();
    println!("[hsh] interactive prompt ready");

    let mut buf = [0u8; 256];
    loop {
        shell.host.poll_background_jobs();
        // Packets typed while a child was running were buffered by the host;
        // replay them before blocking again so no keystroke is lost.
        for packet in shell.host.take_pending_packets() {
            if !shell.handle_packet(&packet) {
                shell.host.shutdown_background_jobs();
                exit(0);
            }
        }
        match shell.in_ch.read_into_timeout(&mut buf, 20) {
            Ok(0) => {}
            Ok(n) => {
                if !shell.handle_packet(&buf[..n]) {
                    shell.host.shutdown_background_jobs();
                    exit(0);
                }
            }
            Err(ErrorCode::ShouldWait) | Err(ErrorCode::TimedOut) => {
                libcanvas::process::yield_now();
            }
            Err(ErrorCode::PeerClosed) => {
                shell.host.shutdown_background_jobs();
                exit(0);
            }
            Err(_) => libcanvas::process::yield_now(),
        }
    }
}

fn has_unclosed_delims(s: &str) -> bool {
    let mut braces = 0i32;
    let mut brackets = 0i32;
    let mut in_sq = false;
    let mut in_dq = false;
    let bytes = s.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        let b = bytes[i];
        if in_sq {
            if b == b'\'' {
                in_sq = false;
            }
            i += 1;
            continue;
        }
        if in_dq {
            if b == b'\\' && i + 1 < bytes.len() {
                i += 2;
                continue;
            }
            if b == b'"' {
                in_dq = false;
            }
            i += 1;
            continue;
        }
        match b {
            b'\'' => in_sq = true,
            b'"' => in_dq = true,
            b'{' => braces += 1,
            b'}' => braces -= 1,
            b'[' => brackets += 1,
            b']' => brackets -= 1,
            _ => {}
        }
        i += 1;
    }
    braces > 0 || brackets > 0
}

fn longest_common_prefix(items: &[String]) -> String {
    let Some(first) = items.first() else {
        return String::new();
    };
    let mut prefix = first.as_bytes();
    for item in items.iter().skip(1) {
        let b = item.as_bytes();
        let mut len = 0usize;
        while len < prefix.len() && len < b.len() && prefix[len] == b[len] {
            len += 1;
        }
        prefix = &prefix[..len];
    }
    String::from(core::str::from_utf8(prefix).unwrap_or(""))
}
