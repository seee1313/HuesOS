//! `.hrl` lexer.

use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec::Vec;

use crate::error::{HiveError, Result};

/// Token kinds.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TokenKind {
    Ident(String),
    StringLit(String),
    IntLit(i64),
    BoolLit(bool),
    // Keywords
    Hive,
    Key,
    Type,
    Enum,
    Struct,
    Fn,
    Let,
    In,
    Match,
    If,
    Then,
    Else,
    True,
    False,
    Contract,
    Caps,
    Handle,
    // Punctuation
    LBrace,
    RBrace,
    LParen,
    RParen,
    LBracket,
    RBracket,
    Eq,
    EqEq,
    Ne,
    Arrow,
    Colon,
    Comma,
    Semi,
    Dot,
    At,
    Pipe,
    Plus,
    Minus,
    Star,
    Slash,
    Eof,
}

/// One token with byte position (for error messages).
#[derive(Debug, Clone)]
pub struct Token {
    pub kind: TokenKind,
    pub pos: usize,
}

/// Lex `.hrl` source. `//` line comments and `/* */` block comments.
pub fn lex(src: &str) -> Result<Vec<Token>> {
    let bytes = src.as_bytes();
    let mut i = 0;
    let mut out = Vec::new();
    while i < bytes.len() {
        let c = bytes[i] as char;
        // Whitespace.
        if c.is_whitespace() {
            i += 1;
            continue;
        }
        // Comments.
        if c == '/' && i + 1 < bytes.len() && bytes[i + 1] == b'/' {
            while i < bytes.len() && bytes[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        if c == '/' && i + 1 < bytes.len() && bytes[i + 1] == b'*' {
            i += 2;
            while i + 1 < bytes.len() && !(bytes[i] == b'*' && bytes[i + 1] == b'/') {
                i += 1;
            }
            i = (i + 2).min(bytes.len());
            continue;
        }
        let pos = i;
        match c {
            '{' => {
                out.push(Token {
                    kind: TokenKind::LBrace,
                    pos,
                });
                i += 1;
            }
            '}' => {
                out.push(Token {
                    kind: TokenKind::RBrace,
                    pos,
                });
                i += 1;
            }
            '(' => {
                out.push(Token {
                    kind: TokenKind::LParen,
                    pos,
                });
                i += 1;
            }
            ')' => {
                out.push(Token {
                    kind: TokenKind::RParen,
                    pos,
                });
                i += 1;
            }
            '[' => {
                out.push(Token {
                    kind: TokenKind::LBracket,
                    pos,
                });
                i += 1;
            }
            ']' => {
                out.push(Token {
                    kind: TokenKind::RBracket,
                    pos,
                });
                i += 1;
            }
            ',' => {
                out.push(Token {
                    kind: TokenKind::Comma,
                    pos,
                });
                i += 1;
            }
            ';' => {
                out.push(Token {
                    kind: TokenKind::Semi,
                    pos,
                });
                i += 1;
            }
            '.' => {
                out.push(Token {
                    kind: TokenKind::Dot,
                    pos,
                });
                i += 1;
            }
            ':' => {
                out.push(Token {
                    kind: TokenKind::Colon,
                    pos,
                });
                i += 1;
            }
            '|' => {
                out.push(Token {
                    kind: TokenKind::Pipe,
                    pos,
                });
                i += 1;
            }
            '+' => {
                out.push(Token {
                    kind: TokenKind::Plus,
                    pos,
                });
                i += 1;
            }
            '*' => {
                out.push(Token {
                    kind: TokenKind::Star,
                    pos,
                });
                i += 1;
            }
            '@' => {
                out.push(Token {
                    kind: TokenKind::At,
                    pos,
                });
                i += 1;
            }
            '-' => {
                if i + 1 < bytes.len() && bytes[i + 1] == b'>' {
                    out.push(Token {
                        kind: TokenKind::Arrow,
                        pos,
                    });
                    i += 2;
                } else {
                    out.push(Token {
                        kind: TokenKind::Minus,
                        pos,
                    });
                    i += 1;
                }
            }
            '!' => {
                if i + 1 < bytes.len() && bytes[i + 1] == b'=' {
                    out.push(Token {
                        kind: TokenKind::Ne,
                        pos,
                    });
                    i += 2;
                } else {
                    return Err(HiveError::Parse(format!("unexpected '!' at byte {pos}")));
                }
            }
            '=' => {
                if i + 1 < bytes.len() && bytes[i + 1] == b'=' {
                    out.push(Token {
                        kind: TokenKind::EqEq,
                        pos,
                    });
                    i += 2;
                } else {
                    out.push(Token {
                        kind: TokenKind::Eq,
                        pos,
                    });
                    i += 1;
                }
            }
            '/' => {
                out.push(Token {
                    kind: TokenKind::Slash,
                    pos,
                });
                i += 1;
            }
            '"' => {
                i += 1;
                let mut s = String::new();
                let mut closed = false;
                while i < bytes.len() {
                    match bytes[i] {
                        b'"' => {
                            closed = true;
                            i += 1;
                            break;
                        }
                        b'\\' => {
                            i += 1;
                            if i >= bytes.len() {
                                break;
                            }
                            match bytes[i] {
                                b'n' => s.push('\n'),
                                b't' => s.push('\t'),
                                b'"' => s.push('"'),
                                b'\\' => s.push('\\'),
                                other => s.push(other as char),
                            }
                            i += 1;
                        }
                        b => {
                            // UTF-8 safe: push byte as char for ASCII; for
                            // non-ASCII, decode via str slice below.
                            if b < 0x80 {
                                s.push(b as char);
                                i += 1;
                            } else {
                                // Copy the full UTF-8 char.
                                let rest = &src[i..];
                                let ch_len = rest.chars().next().map(|c| c.len_utf8()).unwrap_or(1);
                                s.push_str(&rest[..ch_len]);
                                i += ch_len;
                            }
                        }
                    }
                }
                if !closed {
                    return Err(HiveError::Parse(format!(
                        "unterminated string at byte {pos}"
                    )));
                }
                out.push(Token {
                    kind: TokenKind::StringLit(s),
                    pos,
                });
            }
            '0'..='9' => {
                let start = i;
                // Hex?
                if c == '0' && i + 1 < bytes.len() && (bytes[i + 1] == b'x' || bytes[i + 1] == b'X')
                {
                    i += 2;
                    while i < bytes.len() && (bytes[i] as char).is_ascii_hexdigit() {
                        i += 1;
                    }
                    let text = &src[start..i];
                    let v = i64::from_str_radix(&text[2..], 16)
                        .map_err(|_| HiveError::Parse(format!("bad hex literal at byte {pos}")))?;
                    out.push(Token {
                        kind: TokenKind::IntLit(v),
                        pos,
                    });
                } else {
                    while i < bytes.len() && (bytes[i] as char).is_ascii_digit() {
                        i += 1;
                    }
                    let text = &src[start..i];
                    let v: i64 = text
                        .parse()
                        .map_err(|_| HiveError::Parse(format!("bad int literal at byte {pos}")))?;
                    out.push(Token {
                        kind: TokenKind::IntLit(v),
                        pos,
                    });
                }
            }
            _ if c.is_alphabetic() || c == '_' => {
                let start = i;
                while i < bytes.len() {
                    let ch = bytes[i] as char;
                    if ch.is_alphanumeric() || ch == '_' {
                        i += 1;
                    } else if ch == '-'
                        && i + 1 < bytes.len()
                        && (bytes[i + 1] as char).is_ascii_alphabetic()
                    {
                        // Hyphenated identifiers (hive names like
                        // `driver-host-nvme`): `-` joins the identifier
                        // only when a letter follows, so `a-1` stays
                        // subtraction. `a-b` without spaces lexes as one
                        // identifier; write `a - b` for subtraction.
                        i += 1;
                    } else {
                        break;
                    }
                }
                let word = &src[start..i];
                let kind = match word {
                    "hive" => TokenKind::Hive,
                    "key" => TokenKind::Key,
                    "type" => TokenKind::Type,
                    "enum" => TokenKind::Enum,
                    "struct" => TokenKind::Struct,
                    "fn" => TokenKind::Fn,
                    "let" => TokenKind::Let,
                    "in" => TokenKind::In,
                    "match" => TokenKind::Match,
                    "if" => TokenKind::If,
                    "then" => TokenKind::Then,
                    "else" => TokenKind::Else,
                    "true" => TokenKind::True,
                    "false" => TokenKind::False,
                    "contract" => TokenKind::Contract,
                    "caps" => TokenKind::Caps,
                    "handle" => TokenKind::Handle,
                    _ => TokenKind::Ident(word.to_string()),
                };
                out.push(Token { kind, pos });
            }
            _ => {
                return Err(HiveError::Parse(format!(
                    "unexpected character '{c}' at byte {pos}"
                )));
            }
        }
    }
    out.push(Token {
        kind: TokenKind::Eof,
        pos: src.len(),
    });
    Ok(out)
}
