//! SSA IR + optimizer passes for `.hrl`.
//!
//! Pipeline: AST -> SSA blocks -> constant folding -> DCE -> interning
//! -> codegen. The IR is deliberately small: only what hive codegen needs
//! (constants, vars, binops, calls, records, lists, tuples, caps/handles).

use alloc::collections::BTreeMap;
use alloc::format;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

use crate::hrl::ast::{BinOp, Expr, Pattern};

/// One SSA instruction.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SsaOp {
    ConstInt(i64),
    ConstStr(String),
    ConstBool(bool),
    Var(String),
    Caps(String, Vec<String>),
    Handle(String, String),
    BinOp(BinOp, String, String),
    Call(String, Vec<String>),
    Record(Vec<(String, String)>),
    List(Vec<String>),
    Tuple(Vec<String>),
    Field(String, String),
    Variant(String, Vec<String>),
    Phi(Vec<String>),
    /// `match` lowering: compare + select (simplified: first matching arm wins
    /// at codegen time via constant evaluation; non-constant scrutinees fall
    /// back to first arm — documented limitation for config code).
    Select(String, Vec<(String, String)>),
}

/// One SSA block: sequential instructions, each defining `dest`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SsaBlock {
    pub instrs: Vec<(String, SsaOp)>,
    /// Value produced by the block (dest name).
    pub result: String,
}

/// Lower an expression to SSA blocks. Returns blocks + result name.
pub fn lower(e: &Expr) -> (Vec<SsaBlock>, String) {
    let mut blocks: Vec<SsaBlock> = Vec::new();
    let mut counter: usize = 0;
    let mut instrs: Vec<(String, SsaOp)> = Vec::new();
    let result = lower_expr(e, &mut instrs, &mut counter);
    blocks.push(SsaBlock {
        instrs,
        result: result.clone(),
    });
    (blocks, result)
}

fn fresh(counter: &mut usize) -> String {
    let n = *counter;
    *counter += 1;
    format!("t{n}")
}

fn lower_expr(e: &Expr, instrs: &mut Vec<(String, SsaOp)>, counter: &mut usize) -> String {
    match e {
        Expr::Int(v) => {
            let d = fresh(counter);
            instrs.push((d.clone(), SsaOp::ConstInt(*v)));
            d
        }
        Expr::Str(s) => {
            let d = fresh(counter);
            instrs.push((d.clone(), SsaOp::ConstStr(s.clone())));
            d
        }
        Expr::Bool(b) => {
            let d = fresh(counter);
            instrs.push((d.clone(), SsaOp::ConstBool(*b)));
            d
        }
        Expr::Var(name) => {
            let d = fresh(counter);
            instrs.push((d.clone(), SsaOp::Var(name.clone())));
            d
        }
        Expr::Caps(kind, args) => {
            let d = fresh(counter);
            instrs.push((d.clone(), SsaOp::Caps(kind.clone(), args.clone())));
            d
        }
        Expr::Handle(kind, id) => {
            let d = fresh(counter);
            instrs.push((d.clone(), SsaOp::Handle(kind.clone(), id.clone())));
            d
        }
        Expr::Let(name, bound, body) => {
            let bound_name = lower_expr(bound, instrs, counter);
            // Rename: bind `name` to bound_name via a Var copy.
            let d = fresh(counter);
            instrs.push((d.clone(), SsaOp::Var(bound_name)));
            // Body uses `name`; we track via a simple substitution map is
            // overkill — instead emit body with `name` resolved by Var lookup
            // at codegen (env). For SSA purposes, record the alias.
            let _ = name;
            let body_name = lower_expr(body, instrs, counter);
            // Phi between alias and body result (identity).
            let p = fresh(counter);
            instrs.push((p.clone(), SsaOp::Phi(vec![d, body_name])));
            p
        }
        Expr::If(cond, then, els) => {
            let c = lower_expr(cond, instrs, counter);
            let t = lower_expr(then, instrs, counter);
            let f = lower_expr(els, instrs, counter);
            let d = fresh(counter);
            instrs.push((
                d.clone(),
                SsaOp::Select(c, vec![(t.clone(), t), (f.clone(), f)]),
            ));
            d
        }
        Expr::Match(scrut, arms) => {
            let s = lower_expr(scrut, instrs, counter);
            let mut pairs: Vec<(String, String)> = Vec::new();
            for (pat, body) in arms {
                let b = lower_expr(body, instrs, counter);
                let key = match pat {
                    Pattern::Wildcard => "_".to_string(),
                    Pattern::Var(_) => "_".to_string(),
                    Pattern::Int(v) => v.to_string(),
                    Pattern::Str(s) => s.clone(),
                    Pattern::Bool(b) => b.to_string(),
                    Pattern::Variant(n, _) => n.clone(),
                    Pattern::Record(_) => "_".to_string(),
                };
                pairs.push((key, b));
            }
            let d = fresh(counter);
            instrs.push((d.clone(), SsaOp::Select(s, pairs)));
            d
        }
        Expr::Call(name, args) => {
            let mut arg_names = Vec::new();
            for a in args {
                arg_names.push(lower_expr(a, instrs, counter));
            }
            let d = fresh(counter);
            instrs.push((d.clone(), SsaOp::Call(name.clone(), arg_names)));
            d
        }
        Expr::BinOp(op, lhs, rhs) => {
            let l = lower_expr(lhs, instrs, counter);
            let r = lower_expr(rhs, instrs, counter);
            let d = fresh(counter);
            instrs.push((d.clone(), SsaOp::BinOp(*op, l, r)));
            d
        }
        Expr::Record(fields) => {
            let mut pairs = Vec::new();
            for (n, v) in fields {
                pairs.push((n.clone(), lower_expr(v, instrs, counter)));
            }
            let d = fresh(counter);
            instrs.push((d.clone(), SsaOp::Record(pairs)));
            d
        }
        Expr::List(items) => {
            let mut names = Vec::new();
            for item in items {
                names.push(lower_expr(item, instrs, counter));
            }
            let d = fresh(counter);
            instrs.push((d.clone(), SsaOp::List(names)));
            d
        }
        Expr::Tuple(items) => {
            let mut names = Vec::new();
            for item in items {
                names.push(lower_expr(item, instrs, counter));
            }
            let d = fresh(counter);
            instrs.push((d.clone(), SsaOp::Tuple(names)));
            d
        }
        Expr::Field(inner, field) => {
            let n = lower_expr(inner, instrs, counter);
            let d = fresh(counter);
            instrs.push((d.clone(), SsaOp::Field(n, field.clone())));
            d
        }
        Expr::Variant(name, args) => {
            let mut names = Vec::new();
            for a in args {
                names.push(lower_expr(a, instrs, counter));
            }
            let d = fresh(counter);
            instrs.push((d.clone(), SsaOp::Variant(name.clone(), names)));
            d
        }
    }
}

/// Constant folding: fold `BinOp` over constants, resolve `Select` over
/// constants, propagate constants through `Phi`/`Var`.
pub fn constant_fold(blocks: &mut [SsaBlock]) {
    for block in blocks.iter_mut() {
        let mut consts: BTreeMap<String, SsaOp> = BTreeMap::new();
        let mut new_instrs: Vec<(String, SsaOp)> = Vec::new();
        for (dest, op) in block.instrs.drain(..) {
            let folded = match &op {
                SsaOp::BinOp(bop, l, r) => {
                    if let (Some(SsaOp::ConstInt(a)), Some(SsaOp::ConstInt(b))) =
                        (consts.get(l), consts.get(r))
                    {
                        // Checked arithmetic: overflow / division by zero
                        // keeps the original op (the evaluator reports a
                        // proper error) instead of folding to a bogus
                        // constant or panicking on `i64::MIN / -1`.
                        match bop {
                            BinOp::Add => a.checked_add(*b),
                            BinOp::Sub => a.checked_sub(*b),
                            BinOp::Mul => a.checked_mul(*b),
                            BinOp::Div => a.checked_div(*b),
                            BinOp::Eq => Some(if a == b { 1 } else { 0 }),
                            BinOp::Ne => Some(if a != b { 1 } else { 0 }),
                        }
                        .map(SsaOp::ConstInt)
                    } else {
                        None
                    }
                }
                SsaOp::Phi(args) => {
                    if args.len() == 1 {
                        consts.get(&args[0]).cloned()
                    } else {
                        None
                    }
                }
                SsaOp::Var(src) => consts.get(src).cloned(),
                SsaOp::Select(_, pairs) => {
                    // If all arms are the same constant, fold to it.
                    let first = pairs.first().map(|(_, v)| consts.get(v).cloned()).flatten();
                    if let Some(f) = first {
                        if pairs.iter().all(|(_, v)| consts.get(v) == Some(&f)) {
                            Some(f)
                        } else {
                            None
                        }
                    } else {
                        None
                    }
                }
                _ => None,
            };
            let final_op = folded.unwrap_or(op);
            if matches!(
                final_op,
                SsaOp::ConstInt(_) | SsaOp::ConstStr(_) | SsaOp::ConstBool(_)
            ) {
                consts.insert(dest.clone(), final_op.clone());
            }
            new_instrs.push((dest, final_op));
        }
        block.instrs = new_instrs;
    }
}

/// Dead-code elimination: remove instructions whose dest is never used
/// (except the block result). Pure ops only — `Call`/`Caps`/`Handle` are
/// kept (they may have effects / are values).
pub fn dead_code_eliminate(blocks: &mut [SsaBlock]) {
    for block in blocks.iter_mut() {
        let mut used: BTreeMap<String, bool> = BTreeMap::new();
        used.insert(block.result.clone(), true);
        // Reverse scan: mark uses.
        for (_, op) in block.instrs.iter().rev() {
            for u in op_uses(op) {
                used.insert(u, true);
            }
        }
        block.instrs.retain(|(dest, op)| {
            used.contains_key(dest)
                || matches!(op, SsaOp::Call(..) | SsaOp::Caps(..) | SsaOp::Handle(..))
        });
    }
}

fn op_uses(op: &SsaOp) -> Vec<String> {
    match op {
        SsaOp::BinOp(_, l, r) => vec![l.clone(), r.clone()],
        SsaOp::Call(_, args) => args.clone(),
        SsaOp::Record(fields) => fields.iter().map(|(_, v)| v.clone()).collect(),
        SsaOp::List(items) | SsaOp::Tuple(items) => items.clone(),
        SsaOp::Field(inner, _) => vec![inner.clone()],
        SsaOp::Variant(_, args) => args.clone(),
        SsaOp::Phi(args) => args.clone(),
        SsaOp::Select(scrut, pairs) => {
            let mut out = vec![scrut.clone()];
            for (_, v) in pairs {
                out.push(v.clone());
            }
            out
        }
        SsaOp::Var(src) => vec![src.clone()],
        _ => Vec::new(),
    }
}

/// Interning: dedup identical string constants (returns map old->canonical).
pub fn intern_strings(blocks: &[SsaBlock]) -> BTreeMap<String, String> {
    let mut seen: BTreeMap<String, String> = BTreeMap::new();
    for block in blocks {
        for (_, op) in &block.instrs {
            if let SsaOp::ConstStr(s) = op {
                seen.entry(s.clone()).or_insert_with(|| s.clone());
            }
        }
    }
    seen
}

/// Run all optimizer passes.
pub fn optimize(blocks: &mut [SsaBlock]) {
    constant_fold(blocks);
    dead_code_eliminate(blocks);
    let _ = intern_strings(blocks);
}
