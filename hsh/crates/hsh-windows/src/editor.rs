//! Pure-Rust interactive line editor and VT escape sequence parser.
//!
//! Works identically in unit tests on Linux and with `RawConsoleGuard`
//! (`ENABLE_VIRTUAL_TERMINAL_INPUT`) in Windows Terminal / ConHost.

/// Logical key event decoded from raw VT terminal bytes.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum KeyEvent {
    Char(char),
    Enter,
    Backspace,
    Delete,
    Left,
    Right,
    Up,
    Down,
    Home,
    End,
    Tab,
    CtrlC,
    CtrlD,
    CtrlK,
    CtrlU,
    CtrlW,
    CtrlL,
    Unknown,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum ParseState {
    Normal,
    Esc,
    Csi,
    Ss3,
}

/// Stateful VT100/ANSI input byte decoder (supports UTF-8 scalar values).
pub struct VtParser {
    state: ParseState,
    params: [u8; 16],
    param_len: usize,
    utf8_buf: [u8; 4],
    utf8_len: usize,
    utf8_need: usize,
}

impl Default for VtParser {
    fn default() -> Self {
        Self::new()
    }
}

impl VtParser {
    pub const fn new() -> Self {
        Self {
            state: ParseState::Normal,
            params: [0u8; 16],
            param_len: 0,
            utf8_buf: [0u8; 4],
            utf8_len: 0,
            utf8_need: 0,
        }
    }

    /// Feed one raw byte; returns `Some(KeyEvent)` once a key is complete.
    pub fn feed(&mut self, byte: u8) -> Option<KeyEvent> {
        match self.state {
            ParseState::Normal => self.feed_normal(byte),
            ParseState::Esc => match byte {
                b'[' => {
                    self.state = ParseState::Csi;
                    self.param_len = 0;
                    None
                }
                b'O' => {
                    self.state = ParseState::Ss3;
                    None
                }
                _ => {
                    self.state = ParseState::Normal;
                    Some(KeyEvent::Unknown)
                }
            },
            ParseState::Ss3 => {
                self.state = ParseState::Normal;
                Some(match byte {
                    b'H' => KeyEvent::Home,
                    b'F' => KeyEvent::End,
                    b'A' => KeyEvent::Up,
                    b'B' => KeyEvent::Down,
                    b'C' => KeyEvent::Right,
                    b'D' => KeyEvent::Left,
                    _ => KeyEvent::Unknown,
                })
            }
            ParseState::Csi => {
                if byte.is_ascii_digit() || byte == b';' {
                    if self.param_len < self.params.len() {
                        self.params[self.param_len] = byte;
                        self.param_len += 1;
                    }
                    return None;
                }
                let params = &self.params[..self.param_len];
                self.state = ParseState::Normal;
                self.param_len = 0;
                Some(match byte {
                    b'A' => KeyEvent::Up,
                    b'B' => KeyEvent::Down,
                    b'C' => KeyEvent::Right,
                    b'D' => KeyEvent::Left,
                    b'H' => KeyEvent::Home,
                    b'F' => KeyEvent::End,
                    b'~' if params == b"3" => KeyEvent::Delete,
                    b'~' if params == b"1" || params == b"7" => KeyEvent::Home,
                    b'~' if params == b"4" || params == b"8" => KeyEvent::End,
                    _ => KeyEvent::Unknown,
                })
            }
        }
    }

    fn feed_normal(&mut self, byte: u8) -> Option<KeyEvent> {
        if self.utf8_need > 0 {
            if byte & 0xc0 != 0x80 {
                self.utf8_need = 0;
                self.utf8_len = 0;
            } else {
                self.utf8_buf[self.utf8_len] = byte;
                self.utf8_len += 1;
                if self.utf8_len == self.utf8_need {
                    let slice = &self.utf8_buf[..self.utf8_len];
                    self.utf8_need = 0;
                    self.utf8_len = 0;
                    if let Ok(s) = std::str::from_utf8(slice) {
                        return s.chars().next().map(KeyEvent::Char);
                    }
                }
                return None;
            }
        }
        match byte {
            0x1b => {
                self.state = ParseState::Esc;
                None
            }
            b'\r' | b'\n' => Some(KeyEvent::Enter),
            0x7f | 0x08 => Some(KeyEvent::Backspace),
            0x09 => Some(KeyEvent::Tab),
            0x01 => Some(KeyEvent::Home),
            0x05 => Some(KeyEvent::End),
            0x03 => Some(KeyEvent::CtrlC),
            0x04 => Some(KeyEvent::CtrlD),
            0x0b => Some(KeyEvent::CtrlK),
            0x15 => Some(KeyEvent::CtrlU),
            0x17 => Some(KeyEvent::CtrlW),
            0x0c => Some(KeyEvent::CtrlL),
            0x20..=0x7e => Some(KeyEvent::Char(byte as char)),
            b if b >= 0xc0 => {
                self.utf8_need = if b & 0xe0 == 0xc0 {
                    2
                } else if b & 0xf0 == 0xe0 {
                    3
                } else if b & 0xf8 == 0xf0 {
                    4
                } else {
                    return None;
                };
                self.utf8_buf[0] = b;
                self.utf8_len = 1;
                None
            }
            _ => None,
        }
    }
}

/// Outcome of handling one key event inside [`LineEditor`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum EditorAction {
    Redraw,
    Submit(String),
    Interrupt,
    Eof,
    ClearScreen,
    /// Tab completion returned multiple options to display above the prompt.
    ShowCompletions(Vec<String>),
}

/// Stateful line editor with cursor motion, history navigation, and Tab completion.
pub struct LineEditor<'a> {
    buf: Vec<char>,
    cursor: usize,
    history: &'a [String],
    history_pos: Option<usize>,
    draft: Vec<char>,
}

impl<'a> LineEditor<'a> {
    pub fn new(history: &'a [String]) -> Self {
        Self {
            buf: Vec::new(),
            cursor: 0,
            history,
            history_pos: None,
            draft: Vec::new(),
        }
    }

    pub fn text(&self) -> String {
        self.buf.iter().collect()
    }

    pub fn cursor(&self) -> usize {
        self.cursor
    }

    pub fn handle_key<F>(&mut self, key: KeyEvent, complete: F) -> EditorAction
    where
        F: FnOnce(&str) -> Vec<String>,
    {
        match key {
            KeyEvent::Char(ch) => {
                self.buf.insert(self.cursor, ch);
                self.cursor += 1;
                EditorAction::Redraw
            }
            KeyEvent::Enter => EditorAction::Submit(self.text()),
            KeyEvent::Backspace => {
                if self.cursor > 0 {
                    self.cursor -= 1;
                    self.buf.remove(self.cursor);
                }
                EditorAction::Redraw
            }
            KeyEvent::Delete => {
                if self.cursor < self.buf.len() {
                    self.buf.remove(self.cursor);
                }
                EditorAction::Redraw
            }
            KeyEvent::Left => {
                if self.cursor > 0 {
                    self.cursor -= 1;
                }
                EditorAction::Redraw
            }
            KeyEvent::Right => {
                if self.cursor < self.buf.len() {
                    self.cursor += 1;
                }
                EditorAction::Redraw
            }
            KeyEvent::Home => {
                self.cursor = 0;
                EditorAction::Redraw
            }
            KeyEvent::End => {
                self.cursor = self.buf.len();
                EditorAction::Redraw
            }
            KeyEvent::Up => {
                if self.history.is_empty() {
                    return EditorAction::Redraw;
                }
                let next_pos = match self.history_pos {
                    None => {
                        self.draft = self.buf.clone();
                        self.history.len() - 1
                    }
                    Some(0) => 0,
                    Some(i) => i - 1,
                };
                self.history_pos = Some(next_pos);
                self.buf = self.history[next_pos].chars().collect();
                self.cursor = self.buf.len();
                EditorAction::Redraw
            }
            KeyEvent::Down => {
                if let Some(pos) = self.history_pos {
                    if pos + 1 < self.history.len() {
                        let next_pos = pos + 1;
                        self.history_pos = Some(next_pos);
                        self.buf = self.history[next_pos].chars().collect();
                    } else {
                        self.history_pos = None;
                        self.buf = std::mem::take(&mut self.draft);
                    }
                    self.cursor = self.buf.len();
                }
                EditorAction::Redraw
            }
            KeyEvent::CtrlK => {
                self.buf.truncate(self.cursor);
                EditorAction::Redraw
            }
            KeyEvent::CtrlU => {
                self.buf.drain(0..self.cursor);
                self.cursor = 0;
                EditorAction::Redraw
            }
            KeyEvent::CtrlW => {
                let mut start = self.cursor;
                while start > 0 && self.buf[start - 1].is_whitespace() {
                    start -= 1;
                }
                while start > 0 && !self.buf[start - 1].is_whitespace() {
                    start -= 1;
                }
                self.buf.drain(start..self.cursor);
                self.cursor = start;
                EditorAction::Redraw
            }
            KeyEvent::CtrlC => EditorAction::Interrupt,
            KeyEvent::CtrlD => {
                if self.buf.is_empty() {
                    EditorAction::Eof
                } else {
                    if self.cursor < self.buf.len() {
                        self.buf.remove(self.cursor);
                    }
                    EditorAction::Redraw
                }
            }
            KeyEvent::CtrlL => EditorAction::ClearScreen,
            KeyEvent::Tab => self.apply_completion(complete),
            KeyEvent::Unknown => EditorAction::Redraw,
        }
    }

    fn apply_completion<F>(&mut self, complete: F) -> EditorAction
    where
        F: FnOnce(&str) -> Vec<String>,
    {
        let start = self.buf[..self.cursor]
            .iter()
            .rposition(|c| c.is_whitespace())
            .map(|i| i + 1)
            .unwrap_or(0);
        let prefix: String = self.buf[start..self.cursor].iter().collect();
        let candidates = complete(&prefix);
        if candidates.is_empty() {
            return EditorAction::Redraw;
        }
        let replacement = if candidates.len() == 1 {
            candidates[0].clone()
        } else {
            longest_common_prefix(&candidates)
        };
        if replacement.len() > prefix.len() {
            let new_chars: Vec<char> = replacement.chars().collect();
            self.buf
                .splice(start..self.cursor, new_chars.iter().copied());
            self.cursor = start + new_chars.len();
            if candidates.len() == 1 {
                return EditorAction::Redraw;
            }
        }
        if candidates.len() > 1 {
            EditorAction::ShowCompletions(candidates)
        } else {
            EditorAction::Redraw
        }
    }
}

fn longest_common_prefix(items: &[String]) -> String {
    let Some(first) = items.first() else {
        return String::new();
    };
    let mut prefix: Vec<char> = first.chars().collect();
    for item in &items[1..] {
        let mut matched = 0usize;
        for (a, b) in prefix.iter().zip(item.chars()) {
            if *a == b {
                matched += 1;
            } else {
                break;
            }
        }
        prefix.truncate(matched);
    }
    prefix.into_iter().collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_vt_arrows_delete_and_utf8() {
        let mut p = VtParser::new();
        assert_eq!(p.feed(0x1b), None);
        assert_eq!(p.feed(b'['), None);
        assert_eq!(p.feed(b'A'), Some(KeyEvent::Up));

        assert_eq!(p.feed(0x1b), None);
        assert_eq!(p.feed(b'['), None);
        assert_eq!(p.feed(b'3'), None);
        assert_eq!(p.feed(b'~'), Some(KeyEvent::Delete));

        // Cyrillic 'Ж' (0xD0 0x96)
        assert_eq!(p.feed(0xD0), None);
        assert_eq!(p.feed(0x96), Some(KeyEvent::Char('Ж')));
    }

    #[test]
    fn edits_cursor_history_and_word_delete() {
        let history = vec![String::from("ls | count"), String::from("echo hi")];
        let mut ed = LineEditor::new(&history);
        for c in "draft".chars() {
            ed.handle_key(KeyEvent::Char(c), |_| vec![]);
        }
        assert_eq!(ed.text(), "draft");

        ed.handle_key(KeyEvent::Up, |_| vec![]);
        assert_eq!(ed.text(), "echo hi");
        ed.handle_key(KeyEvent::Up, |_| vec![]);
        assert_eq!(ed.text(), "ls | count");
        ed.handle_key(KeyEvent::Down, |_| vec![]);
        assert_eq!(ed.text(), "echo hi");
        ed.handle_key(KeyEvent::Down, |_| vec![]);
        assert_eq!(ed.text(), "draft");

        ed.handle_key(KeyEvent::Home, |_| vec![]);
        ed.handle_key(KeyEvent::Right, |_| vec![]);
        ed.handle_key(KeyEvent::Delete, |_| vec![]);
        assert_eq!(ed.text(), "daft");

        ed.handle_key(KeyEvent::End, |_| vec![]);
        ed.handle_key(KeyEvent::CtrlW, |_| vec![]);
        assert_eq!(ed.text(), "");
        assert_eq!(
            ed.handle_key(KeyEvent::CtrlD, |_| vec![]),
            EditorAction::Eof
        );
    }

    #[test]
    fn completes_common_prefix_and_unique_match() {
        let mut ed = LineEditor::new(&[]);
        for c in "ca".chars() {
            ed.handle_key(KeyEvent::Char(c), |_| vec![]);
        }
        let act = ed.handle_key(KeyEvent::Tab, |_| {
            vec![String::from("caps"), String::from("cat")]
        });
        assert_eq!(
            act,
            EditorAction::ShowCompletions(vec![String::from("caps"), String::from("cat")])
        );
        assert_eq!(ed.text(), "ca");

        let act2 = ed.handle_key(KeyEvent::Tab, |_| vec![String::from("cargo.toml")]);
        assert_eq!(act2, EditorAction::Redraw);
        assert_eq!(ed.text(), "cargo.toml");
    }
}
