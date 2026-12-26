//! `.hrl` -> `TreeNode` codegen (via SSA).
//!
//! Pipeline: parse -> type/ownership check -> SSA lower + optimize
//! (constant folding, DCE, interning) -> constant evaluation with the
//! function table. User `fn`s are inlined by the evaluator (recursion
//! depth-capped); `concat`/`upper`/`lower` are builtins.

use alloc::collections::BTreeMap;
use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec::Vec;

use crate::error::{HiveError, Result};
use crate::hrl::ast::{BinOp, Decl, Expr, Program};
use crate::hrl::ssa::{lower, optimize};
use crate::hrl::types::check_program;
use crate::tree::TreeNode;
use crate::value::Value;

/// User function table: name -> (param names, body). Owned clones so the
/// evaluator can recurse without lifetime plumbing.
type FnTable = BTreeMap<String, (Vec<String>, Expr)>;

const MAX_CALL_DEPTH: u32 = 64;

/// Compile `.hrl` source to a hive tree.
pub fn compile_hrl(src: &str) -> Result<TreeNode> {
    let prog = crate::hrl::parser::parse_hrl(src)?;
    compile_program(&prog)
}

/// Compile a parsed program to a hive tree.
pub fn compile_program(prog: &Program) -> Result<TreeNode> {
    check_program(prog)?;
    let mut fns: FnTable = BTreeMap::new();
    collect_fns(&prog.decls, &mut fns);
    let mut root = TreeNode::new("");
    for decl in &prog.decls {
        emit_decl(decl, &mut root, &fns)?;
    }
    Ok(root)
}

fn collect_fns(decls: &[Decl], fns: &mut FnTable) {
    for d in decls {
        match d {
            Decl::Fn {
                name, params, body, ..
            } => {
                let names: Vec<String> = params.iter().map(|(n, _)| n.clone()).collect();
                fns.insert(name.clone(), (names, body.clone()));
            }
            Decl::Hive { body, .. } | Decl::Contract { body, .. } => collect_fns(body, fns),
            _ => {}
        }
    }
}

fn emit_decl(decl: &Decl, root: &mut TreeNode, fns: &FnTable) -> Result<()> {
    match decl {
        Decl::Hive { name, body } => {
            let dir = root.ensure_dir(name);
            for d in body {
                emit_decl(d, dir, fns)?;
            }
            Ok(())
        }
        Decl::Key { path, value } => {
            let v = eval_expr(value, fns)?;
            root.set(path, v);
            Ok(())
        }
        Decl::Contract { name, body } => {
            let dir = root.ensure_dir("contracts").ensure_dir(name);
            for d in body {
                emit_decl(d, dir, fns)?;
            }
            Ok(())
        }
        Decl::Fn { .. } | Decl::TypeAlias { .. } | Decl::Enum { .. } | Decl::Struct { .. } => {
            // Type/fn decls are compile-time only; they do not emit hive nodes.
            Ok(())
        }
    }
}

fn eval_expr(e: &Expr, fns: &FnTable) -> Result<Value> {
    let (mut blocks, _result) = lower(e);
    optimize(&mut blocks);
    let mut env: BTreeMap<String, Value> = BTreeMap::new();
    eval(e, &mut env, fns, 0)
}

fn eval(e: &Expr, env: &mut BTreeMap<String, Value>, fns: &FnTable, depth: u32) -> Result<Value> {
    if depth > MAX_CALL_DEPTH {
        return Err(HiveError::TypeError(
            "call depth exceeded (recursion?)".into(),
        ));
    }
    match e {
        Expr::Int(v) => Ok(Value::Int(*v)),
        Expr::Str(s) => Ok(Value::Str(s.clone())),
        Expr::Bool(b) => Ok(Value::Bool(*b)),
        Expr::Var(name) => env
            .get(name)
            .cloned()
            .ok_or_else(|| HiveError::TypeError(format!("unbound variable `{name}`"))),
        Expr::Caps(kind, args) => {
            let mut s = format!("@caps({kind}");
            for a in args {
                s.push(':');
                s.push_str(a);
            }
            s.push(')');
            Ok(Value::Caps(s))
        }
        Expr::Handle(kind, id) => Ok(Value::HandleRef(format!("{kind}:{id}"))),
        Expr::Let(name, bound, body) => {
            let v = eval(bound, env, fns, depth)?;
            let prev = env.insert(name.clone(), v);
            let out = eval(body, env, fns, depth);
            match prev {
                Some(old) => {
                    env.insert(name.clone(), old);
                }
                None => {
                    env.remove(name);
                }
            }
            out
        }
        Expr::If(cond, then, els) => {
            let c = eval(cond, env, fns, depth)?;
            if c.as_bool().unwrap_or(false) {
                eval(then, env, fns, depth)
            } else {
                eval(els, env, fns, depth)
            }
        }
        Expr::Match(scrut, arms) => {
            let s = eval(scrut, env, fns, depth)?;
            for (pat, body) in arms {
                if pattern_matches(pat, &s) {
                    // Bind a variable pattern for the arm body, restoring
                    // any previous binding afterwards.
                    if let crate::hrl::ast::Pattern::Var(name) = pat {
                        let prev = env.insert(name.clone(), s.clone());
                        let out = eval(body, env, fns, depth);
                        match prev {
                            Some(old) => {
                                env.insert(name.clone(), old);
                            }
                            None => {
                                env.remove(name);
                            }
                        }
                        return out;
                    }
                    return eval(body, env, fns, depth);
                }
            }
            Err(HiveError::TypeError("non-exhaustive match".into()))
        }
        Expr::Call(name, args) => {
            let mut vals = Vec::new();
            for a in args {
                vals.push(eval(a, env, fns, depth)?);
            }
            if let Some((params, body)) = fns.get(name) {
                if params.len() != vals.len() {
                    return Err(HiveError::TypeError(format!(
                        "function `{name}` expects {} args, got {}",
                        params.len(),
                        vals.len()
                    )));
                }
                let mut local: BTreeMap<String, Value> = BTreeMap::new();
                for (p, v) in params.iter().zip(vals.into_iter()) {
                    local.insert(p.clone(), v);
                }
                return eval(body, &mut local, fns, depth + 1);
            }
            match name.as_str() {
                "concat" => {
                    let mut s = String::new();
                    for v in &vals {
                        if let Some(x) = v.as_str() {
                            s.push_str(x);
                        } else if let Some(n) = v.as_i64() {
                            s.push_str(&n.to_string());
                        }
                    }
                    Ok(Value::Str(s))
                }
                "upper" => {
                    let s = vals.first().and_then(|v| v.as_str()).unwrap_or("");
                    Ok(Value::Str(s.to_uppercase()))
                }
                "lower" => {
                    let s = vals.first().and_then(|v| v.as_str()).unwrap_or("");
                    Ok(Value::Str(s.to_lowercase()))
                }
                _ => Err(HiveError::TypeError(format!("unknown function `{name}`"))),
            }
        }
        Expr::BinOp(op, lhs, rhs) => {
            let l = eval(lhs, env, fns, depth)?;
            let r = eval(rhs, env, fns, depth)?;
            match op {
                BinOp::Add => {
                    if let (Some(a), Some(b)) = (l.as_i64(), r.as_i64()) {
                        // String concatenation wins when either side is text.
                        if l.as_str().is_some() || r.as_str().is_some() {
                            let ls = l.as_str().map(|s| s.to_string()).unwrap_or_else(|| {
                                match l.as_i64() {
                                    Some(n) => n.to_string(),
                                    None => String::new(),
                                }
                            });
                            let rs = r.as_str().map(|s| s.to_string()).unwrap_or_else(|| {
                                match r.as_i64() {
                                    Some(n) => n.to_string(),
                                    None => String::new(),
                                }
                            });
                            let _ = (a, b);
                            Ok(Value::Str(format!("{ls}{rs}")))
                        } else {
                            match a.checked_add(b) {
                                Some(v) => Ok(Value::Int(v)),
                                None => Err(HiveError::TypeError("integer overflow in `+`".into())),
                            }
                        }
                    } else if let (Some(a), Some(b)) = (l.as_str(), r.as_str()) {
                        Ok(Value::Str(format!("{a}{b}")))
                    } else {
                        Err(HiveError::TypeError("bad operands for +".into()))
                    }
                }
                BinOp::Sub => match l
                    .as_i64()
                    .zip(r.as_i64())
                    .and_then(|(a, b)| a.checked_sub(b))
                {
                    Some(v) => Ok(Value::Int(v)),
                    None => Err(HiveError::TypeError("integer overflow in `-`".into())),
                },
                BinOp::Mul => match l
                    .as_i64()
                    .zip(r.as_i64())
                    .and_then(|(a, b)| a.checked_mul(b))
                {
                    Some(v) => Ok(Value::Int(v)),
                    None => Err(HiveError::TypeError("integer overflow in `*`".into())),
                },
                BinOp::Div => {
                    let b = r.as_i64().unwrap_or(1);
                    if b == 0 {
                        Err(HiveError::TypeError("division by zero".into()))
                    } else {
                        match l.as_i64().and_then(|a| a.checked_div(b)) {
                            Some(v) => Ok(Value::Int(v)),
                            None => Err(HiveError::TypeError("integer overflow in `/`".into())),
                        }
                    }
                }
                BinOp::Eq => Ok(Value::Bool(l == r)),
                BinOp::Ne => Ok(Value::Bool(l != r)),
            }
        }
        Expr::Record(fields) => {
            let mut s = String::new();
            for (i, (k, v)) in fields.iter().enumerate() {
                if i > 0 {
                    s.push(';');
                }
                s.push_str(k);
                s.push('=');
                s.push_str(&scalar_text(&eval(v, env, fns, depth)?));
            }
            Ok(Value::Str(s))
        }
        Expr::List(items) => {
            let mut s = String::new();
            for (i, item) in items.iter().enumerate() {
                if i > 0 {
                    s.push(',');
                }
                s.push_str(&scalar_text(&eval(item, env, fns, depth)?));
            }
            Ok(Value::Str(s))
        }
        Expr::Tuple(items) => {
            if items.len() == 1 {
                if let Some(one) = items.first() {
                    return eval(one, env, fns, depth);
                }
            }
            let mut s = String::new();
            for (i, item) in items.iter().enumerate() {
                if i > 0 {
                    s.push(',');
                }
                s.push_str(&scalar_text(&eval(item, env, fns, depth)?));
            }
            Ok(Value::Str(s))
        }
        Expr::Field(inner, _) => eval(inner, env, fns, depth),
        Expr::Variant(name, args) => {
            if args.is_empty() {
                Ok(Value::Str(name.clone()))
            } else {
                let mut s = name.clone();
                s.push('(');
                for (i, a) in args.iter().enumerate() {
                    if i > 0 {
                        s.push(',');
                    }
                    s.push_str(&scalar_text(&eval(a, env, fns, depth)?));
                }
                s.push(')');
                Ok(Value::Str(s))
            }
        }
    }
}

fn scalar_text(v: &Value) -> String {
    if let Some(s) = v.as_str() {
        return s.to_string();
    }
    if let Some(n) = v.as_i64() {
        return n.to_string();
    }
    String::new()
}

fn pattern_matches(pat: &crate::hrl::ast::Pattern, value: &Value) -> bool {
    match pat {
        crate::hrl::ast::Pattern::Wildcard | crate::hrl::ast::Pattern::Var(_) => true,
        crate::hrl::ast::Pattern::Int(v) => value.as_i64() == Some(*v),
        crate::hrl::ast::Pattern::Str(s) => value.as_str() == Some(s.as_str()),
        crate::hrl::ast::Pattern::Bool(b) => value.as_bool() == Some(*b),
        crate::hrl::ast::Pattern::Variant(name, _) => {
            value.as_str().map(|s| s == name.as_str()).unwrap_or(false)
        }
        crate::hrl::ast::Pattern::Record(_) => false,
    }
}
