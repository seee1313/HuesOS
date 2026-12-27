//! `.hrl` parser (recursive descent).

use alloc::boxed::Box;
use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec;
use alloc::vec::Vec;

use crate::error::{HiveError, Result};
use crate::hrl::ast::*;
use crate::hrl::lexer::{lex, Token, TokenKind};

/// Parse `.hrl` source into a [`Program`].
pub fn parse_hrl(src: &str) -> Result<Program> {
    let tokens = lex(src)?;
    let mut p = Parser { tokens, i: 0 };
    let mut decls = Vec::new();
    while !p.at_eof() {
        decls.push(p.parse_decl()?);
    }
    Ok(Program { decls })
}

struct Parser {
    tokens: Vec<Token>,
    i: usize,
}

impl Parser {
    fn peek(&self) -> &TokenKind {
        &self.tokens[self.i].kind
    }

    fn next(&mut self) -> Token {
        let t = self.tokens[self.i].clone();
        if self.i + 1 < self.tokens.len() {
            self.i += 1;
        }
        t
    }

    fn at_eof(&self) -> bool {
        matches!(self.peek(), TokenKind::Eof)
    }

    fn expect_tok(&mut self, want: &TokenKind) -> Result<()> {
        if self.peek() == want {
            self.next();
            Ok(())
        } else {
            Err(HiveError::Parse(format!(
                "expected {want:?}, found {:?} at byte {}",
                self.peek(),
                self.tokens[self.i].pos
            )))
        }
    }

    fn ident(&mut self) -> Result<String> {
        match self.next().kind {
            TokenKind::Ident(s) => Ok(s),
            other => Err(HiveError::Parse(format!(
                "expected identifier, found {other:?}"
            ))),
        }
    }

    fn parse_decl(&mut self) -> Result<Decl> {
        match self.peek().clone() {
            TokenKind::Hive => {
                self.next();
                let name = self.ident()?;
                self.expect_tok(&TokenKind::LBrace)?;
                let mut body = Vec::new();
                while !matches!(self.peek(), TokenKind::RBrace) {
                    if self.at_eof() {
                        return Err(HiveError::Parse("unterminated hive body".into()));
                    }
                    body.push(self.parse_decl()?);
                }
                self.expect_tok(&TokenKind::RBrace)?;
                Ok(Decl::Hive { name, body })
            }
            TokenKind::Key => {
                self.next();
                let path = match self.next().kind {
                    TokenKind::StringLit(s) => s,
                    other => {
                        return Err(HiveError::Parse(format!(
                            "expected string path after `key`, found {other:?}"
                        )))
                    }
                };
                self.expect_tok(&TokenKind::Eq)?;
                let value = self.parse_expr()?;
                self.expect_tok(&TokenKind::Semi)?;
                Ok(Decl::Key { path, value })
            }
            TokenKind::Type => {
                self.next();
                let name = self.ident()?;
                self.expect_tok(&TokenKind::Eq)?;
                let ty = self.parse_type()?;
                self.expect_tok(&TokenKind::Semi)?;
                Ok(Decl::TypeAlias { name, ty })
            }
            TokenKind::Enum => {
                self.next();
                let name = self.ident()?;
                self.expect_tok(&TokenKind::LBrace)?;
                let mut variants = Vec::new();
                while !matches!(self.peek(), TokenKind::RBrace) {
                    let vname = self.ident()?;
                    let mut args = Vec::new();
                    if matches!(self.peek(), TokenKind::LParen) {
                        self.next();
                        while !matches!(self.peek(), TokenKind::RParen) {
                            args.push(self.parse_type()?);
                            if matches!(self.peek(), TokenKind::Comma) {
                                self.next();
                            } else {
                                break;
                            }
                        }
                        self.expect_tok(&TokenKind::RParen)?;
                    }
                    variants.push((vname, args));
                    if matches!(self.peek(), TokenKind::Comma) {
                        self.next();
                    }
                }
                self.expect_tok(&TokenKind::RBrace)?;
                self.expect_tok(&TokenKind::Semi)?;
                Ok(Decl::Enum { name, variants })
            }
            TokenKind::Struct => {
                self.next();
                let name = self.ident()?;
                self.expect_tok(&TokenKind::LBrace)?;
                let mut fields = Vec::new();
                while !matches!(self.peek(), TokenKind::RBrace) {
                    let fname = self.ident()?;
                    self.expect_tok(&TokenKind::Colon)?;
                    let fty = self.parse_type()?;
                    fields.push((fname, fty));
                    if matches!(self.peek(), TokenKind::Comma) {
                        self.next();
                    }
                }
                self.expect_tok(&TokenKind::RBrace)?;
                self.expect_tok(&TokenKind::Semi)?;
                Ok(Decl::Struct { name, fields })
            }
            TokenKind::Fn => {
                self.next();
                let name = self.ident()?;
                self.expect_tok(&TokenKind::LParen)?;
                let mut params = Vec::new();
                while !matches!(self.peek(), TokenKind::RParen) {
                    let pname = self.ident()?;
                    self.expect_tok(&TokenKind::Colon)?;
                    let pty = self.parse_type()?;
                    params.push((pname, pty));
                    if matches!(self.peek(), TokenKind::Comma) {
                        self.next();
                    } else {
                        break;
                    }
                }
                self.expect_tok(&TokenKind::RParen)?;
                self.expect_tok(&TokenKind::Arrow)?;
                let ret = self.parse_type()?;
                self.expect_tok(&TokenKind::Eq)?;
                let body = self.parse_expr()?;
                self.expect_tok(&TokenKind::Semi)?;
                Ok(Decl::Fn {
                    name,
                    params,
                    ret,
                    body,
                })
            }
            TokenKind::Contract => {
                self.next();
                let name = self.ident()?;
                self.expect_tok(&TokenKind::LBrace)?;
                let mut body = Vec::new();
                while !matches!(self.peek(), TokenKind::RBrace) {
                    if self.at_eof() {
                        return Err(HiveError::Parse("unterminated contract body".into()));
                    }
                    body.push(self.parse_decl()?);
                }
                self.expect_tok(&TokenKind::RBrace)?;
                self.expect_tok(&TokenKind::Semi)?;
                Ok(Decl::Contract { name, body })
            }
            other => Err(HiveError::Parse(format!(
                "unexpected {other:?} at top level"
            ))),
        }
    }

    fn parse_type(&mut self) -> Result<TypeExpr> {
        match self.peek().clone() {
            TokenKind::LBracket => {
                self.next();
                let inner = self.parse_type()?;
                self.expect_tok(&TokenKind::RBracket)?;
                Ok(TypeExpr::List(Box::new(inner)))
            }
            TokenKind::LParen => {
                self.next();
                let mut parts = Vec::new();
                while !matches!(self.peek(), TokenKind::RParen) {
                    parts.push(self.parse_type()?);
                    if matches!(self.peek(), TokenKind::Comma) {
                        self.next();
                    } else {
                        break;
                    }
                }
                self.expect_tok(&TokenKind::RParen)?;
                if parts.len() == 1 {
                    match parts.into_iter().next() {
                        Some(x) => Ok(x),
                        None => Err(HiveError::Parse("empty type tuple".into())),
                    }
                } else {
                    Ok(TypeExpr::Tuple(parts))
                }
            }
            TokenKind::Ident(name) => {
                self.next();
                Ok(TypeExpr::Named(name))
            }
            other => Err(HiveError::Parse(format!("expected type, found {other:?}"))),
        }
    }

    fn parse_expr(&mut self) -> Result<Expr> {
        match self.peek().clone() {
            TokenKind::Let => {
                self.next();
                let name = self.ident()?;
                self.expect_tok(&TokenKind::Eq)?;
                let bound = self.parse_expr()?;
                self.expect_tok(&TokenKind::In)?;
                let body = self.parse_expr()?;
                Ok(Expr::Let(name, Box::new(bound), Box::new(body)))
            }
            TokenKind::If => {
                self.next();
                let cond = self.parse_expr()?;
                self.expect_tok(&TokenKind::Then)?;
                let then = self.parse_expr()?;
                self.expect_tok(&TokenKind::Else)?;
                let els = self.parse_expr()?;
                Ok(Expr::If(Box::new(cond), Box::new(then), Box::new(els)))
            }
            TokenKind::Match => {
                self.next();
                let scrut = self.parse_expr()?;
                // `with` is an identifier in this grammar (not a keyword).
                let _with = self.ident()?;
                let mut arms = Vec::new();
                loop {
                    self.expect_tok(&TokenKind::Pipe)?;
                    let pat = self.parse_pattern()?;
                    self.expect_tok(&TokenKind::Arrow)?;
                    let body = self.parse_expr()?;
                    arms.push((pat, body));
                    // Arms are separated by `|`; stop when next is not `|`.
                    if !matches!(self.peek(), TokenKind::Pipe) {
                        break;
                    }
                }
                Ok(Expr::Match(Box::new(scrut), arms))
            }
            _ => self.parse_binop(),
        }
    }

    fn parse_binop(&mut self) -> Result<Expr> {
        let mut lhs = self.parse_atom()?;
        loop {
            let op = match self.peek() {
                TokenKind::Plus => Some(BinOp::Add),
                TokenKind::Minus => Some(BinOp::Sub),
                TokenKind::Star => Some(BinOp::Mul),
                TokenKind::Slash => Some(BinOp::Div),
                TokenKind::EqEq => Some(BinOp::Eq),
                TokenKind::Ne => Some(BinOp::Ne),
                _ => None,
            };
            if let Some(op) = op {
                self.next();
                let rhs = self.parse_atom()?;
                lhs = Expr::BinOp(op, Box::new(lhs), Box::new(rhs));
            } else {
                break;
            }
        }
        Ok(lhs)
    }

    fn parse_atom(&mut self) -> Result<Expr> {
        match self.next().kind {
            TokenKind::Minus => {
                // Unary minus: -literal or 0 - expr.
                match self.peek().clone() {
                    TokenKind::IntLit(v) => {
                        self.next();
                        Ok(Expr::Int(-v))
                    }
                    _ => {
                        let inner = self.parse_atom()?;
                        Ok(Expr::BinOp(
                            BinOp::Sub,
                            Box::new(Expr::Int(0)),
                            Box::new(inner),
                        ))
                    }
                }
            }
            TokenKind::IntLit(v) => Ok(Expr::Int(v)),
            TokenKind::StringLit(s) => Ok(Expr::Str(s)),
            TokenKind::True => Ok(Expr::Bool(true)),
            TokenKind::False => Ok(Expr::Bool(false)),
            TokenKind::At => {
                // `@caps(Kind:arg:...)` — the lexer maps the word `caps`
                // to its own keyword token, so accept either form here.
                match self.next().kind {
                    TokenKind::Caps => {}
                    TokenKind::Ident(s) if s == "caps" => {}
                    other => {
                        return Err(HiveError::Parse(format!(
                            "expected `caps` after `@`, found `{other:?}`"
                        )));
                    }
                }
                self.expect_tok(&TokenKind::LParen)?;
                let kind = self.ident()?;
                let mut args = Vec::new();
                while matches!(self.peek(), TokenKind::Colon) {
                    self.next();
                    // Arg: ident, int, or string.
                    match self.next().kind {
                        TokenKind::Ident(s) => args.push(s),
                        TokenKind::IntLit(v) => args.push(v.to_string()),
                        TokenKind::StringLit(s) => args.push(s),
                        other => {
                            return Err(HiveError::Parse(format!("bad @caps argument: {other:?}")))
                        }
                    }
                }
                self.expect_tok(&TokenKind::RParen)?;
                Ok(Expr::Caps(kind, args))
            }
            TokenKind::Handle => {
                self.expect_tok(&TokenKind::LParen)?;
                let kind = self.ident()?;
                self.expect_tok(&TokenKind::Comma)?;
                let id = match self.next().kind {
                    TokenKind::StringLit(s) => s,
                    TokenKind::IntLit(v) => v.to_string(),
                    TokenKind::Ident(s) => s,
                    other => return Err(HiveError::Parse(format!("bad handle id: {other:?}"))),
                };
                self.expect_tok(&TokenKind::RParen)?;
                Ok(Expr::Handle(kind, id))
            }
            TokenKind::LBrace => {
                let mut fields = Vec::new();
                while !matches!(self.peek(), TokenKind::RBrace) {
                    let fname = self.ident()?;
                    self.expect_tok(&TokenKind::Eq)?;
                    let fval = self.parse_expr()?;
                    fields.push((fname, fval));
                    if matches!(self.peek(), TokenKind::Comma) {
                        self.next();
                    } else {
                        break;
                    }
                }
                self.expect_tok(&TokenKind::RBrace)?;
                Ok(Expr::Record(fields))
            }
            TokenKind::LBracket => {
                let mut items = Vec::new();
                while !matches!(self.peek(), TokenKind::RBracket) {
                    items.push(self.parse_expr()?);
                    if matches!(self.peek(), TokenKind::Comma) {
                        self.next();
                    } else {
                        break;
                    }
                }
                self.expect_tok(&TokenKind::RBracket)?;
                Ok(Expr::List(items))
            }
            TokenKind::LParen => {
                // Tuple or parenthesized expr.
                if matches!(self.peek(), TokenKind::RParen) {
                    self.next();
                    return Ok(Expr::Tuple(Vec::new()));
                }
                let first = self.parse_expr()?;
                if matches!(self.peek(), TokenKind::Comma) {
                    let mut items = vec![first];
                    while matches!(self.peek(), TokenKind::Comma) {
                        self.next();
                        if matches!(self.peek(), TokenKind::RParen) {
                            break;
                        }
                        items.push(self.parse_expr()?);
                    }
                    self.expect_tok(&TokenKind::RParen)?;
                    Ok(Expr::Tuple(items))
                } else {
                    self.expect_tok(&TokenKind::RParen)?;
                    Ok(first)
                }
            }
            TokenKind::Ident(name) => {
                // Call? Variant?
                if matches!(self.peek(), TokenKind::LParen) {
                    self.next();
                    let mut args = Vec::new();
                    while !matches!(self.peek(), TokenKind::RParen) {
                        args.push(self.parse_expr()?);
                        if matches!(self.peek(), TokenKind::Comma) {
                            self.next();
                        } else {
                            break;
                        }
                    }
                    self.expect_tok(&TokenKind::RParen)?;
                    // Heuristic: uppercase first letter => variant, else call.
                    // Both are represented; typechecker resolves.
                    if name
                        .chars()
                        .next()
                        .map(|c| c.is_uppercase())
                        .unwrap_or(false)
                    {
                        Ok(Expr::Variant(name, args))
                    } else {
                        Ok(Expr::Call(name, args))
                    }
                } else {
                    // Field access chain is handled by caller? Handle here:
                    let mut e = Expr::Var(name);
                    while matches!(self.peek(), TokenKind::Dot) {
                        self.next();
                        let field = self.ident()?;
                        e = Expr::Field(Box::new(e), field);
                    }
                    Ok(e)
                }
            }
            other => Err(HiveError::Parse(format!(
                "expected expression, found {other:?}"
            ))),
        }
    }

    fn parse_pattern(&mut self) -> Result<Pattern> {
        match self.next().kind {
            TokenKind::Ident(s) => {
                if s == "_" {
                    Ok(Pattern::Wildcard)
                } else if s.chars().next().map(|c| c.is_uppercase()).unwrap_or(false) {
                    // Variant pattern, maybe with args.
                    if matches!(self.peek(), TokenKind::LParen) {
                        self.next();
                        let mut args = Vec::new();
                        while !matches!(self.peek(), TokenKind::RParen) {
                            args.push(self.parse_pattern()?);
                            if matches!(self.peek(), TokenKind::Comma) {
                                self.next();
                            } else {
                                break;
                            }
                        }
                        self.expect_tok(&TokenKind::RParen)?;
                        Ok(Pattern::Variant(s, args))
                    } else {
                        Ok(Pattern::Variant(s, Vec::new()))
                    }
                } else {
                    Ok(Pattern::Var(s))
                }
            }
            TokenKind::IntLit(v) => Ok(Pattern::Int(v)),
            TokenKind::StringLit(s) => Ok(Pattern::Str(s)),
            TokenKind::True => Ok(Pattern::Bool(true)),
            TokenKind::False => Ok(Pattern::Bool(false)),
            other => Err(HiveError::Parse(format!(
                "expected pattern, found {other:?}"
            ))),
        }
    }
}
