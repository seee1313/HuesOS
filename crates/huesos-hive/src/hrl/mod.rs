//! `.hrl` (HIVE Registry Lang) — pragmatic Haskell-like language.
//!
//! Design (see `docs/HIVE_HRL.md`): strict evaluation, no GC, RAII +
//! ownership. No lazy evaluation, no monads, no typeclasses, no
//! higher-kinded types — those are the "academic bullshit" we skip.
//! What we keep: algebraic types (enums/records), pattern matching,
//! pure functions, and linear/affine handle types checked at compile time.

pub mod ast;
pub mod compile;
pub mod lexer;
pub mod parser;
pub mod ssa;
pub mod types;

pub use ast::{Decl, Expr, Program, TypeExpr};
pub use compile::compile_hrl;
pub use lexer::{Token, TokenKind};
pub use parser::parse_hrl;
pub use types::{check_program, Type};
