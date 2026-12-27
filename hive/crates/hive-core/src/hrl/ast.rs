//! `.hrl` AST.

use alloc::boxed::Box;
use alloc::string::String;
use alloc::vec::Vec;

/// A type expression in source.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TypeExpr {
    Named(String),
    List(Box<TypeExpr>),
    Tuple(Vec<TypeExpr>),
    Fn(Vec<TypeExpr>, Box<TypeExpr>),
}

/// An expression.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Expr {
    Int(i64),
    Str(String),
    Bool(bool),
    Var(String),
    /// `@caps(Kind:arg:...)`
    Caps(String, Vec<String>),
    /// `handle(Kind, "id")`
    Handle(String, String),
    /// `let x = e1 in e2`
    Let(String, Box<Expr>, Box<Expr>),
    /// `if c then a else b`
    If(Box<Expr>, Box<Expr>, Box<Expr>),
    /// `match e with | pat -> body ...`
    Match(Box<Expr>, Vec<(Pattern, Expr)>),
    /// Function call `f(a, b)`.
    Call(String, Vec<Expr>),
    /// Binary op.
    BinOp(BinOp, Box<Expr>, Box<Expr>),
    /// Record literal `{ field = e, ... }`.
    Record(Vec<(String, Expr)>),
    /// List literal `[e, ...]`.
    List(Vec<Expr>),
    /// Tuple `(a, b)`.
    Tuple(Vec<Expr>),
    /// Field access `e.field`.
    Field(Box<Expr>, String),
    /// Enum constructor `Variant(args...)`.
    Variant(String, Vec<Expr>),
}

/// Binary operators (pragmatic subset).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BinOp {
    Add,
    Sub,
    Mul,
    Div,
    Eq,
    Ne,
}

/// A pattern.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Pattern {
    Wildcard,
    Var(String),
    Int(i64),
    Str(String),
    Bool(bool),
    Variant(String, Vec<Pattern>),
    Record(Vec<(String, Pattern)>),
}

/// A top-level declaration.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Decl {
    /// `hive name { ... }`
    Hive { name: String, body: Vec<Decl> },
    /// `key "path" = expr;`
    Key { path: String, value: Expr },
    /// `type Name = Type;`
    TypeAlias { name: String, ty: TypeExpr },
    /// `enum Name { Variant(Type, ...), ... }`
    Enum {
        name: String,
        variants: Vec<(String, Vec<TypeExpr>)>,
    },
    /// `struct Name { field: Type, ... }`
    Struct {
        name: String,
        fields: Vec<(String, TypeExpr)>,
    },
    /// `fn name(x: T, ...) -> R = expr;`
    Fn {
        name: String,
        params: Vec<(String, TypeExpr)>,
        ret: TypeExpr,
        body: Expr,
    },
    /// `contract name { ... }` — IPC contract (channels, quotas, handles).
    Contract { name: String, body: Vec<Decl> },
}

/// A whole `.hrl` program.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Program {
    pub decls: Vec<Decl>,
}
