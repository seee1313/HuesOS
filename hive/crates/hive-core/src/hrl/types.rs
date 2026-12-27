//! `.hrl` type checker + linear/affine ownership checker.
//!
//! Pragmatic, not academic: no inference, no typeclasses. Types are
//! checked structurally; handle types are linear (move-only).

use alloc::boxed::Box;
use alloc::collections::BTreeMap;
use alloc::format;
use alloc::string::String;
use alloc::string::ToString;
use alloc::vec::Vec;

use crate::caps::is_linear_handle;
use crate::error::{HiveError, Result};
use crate::hrl::ast::*;

/// A checked type.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Type {
    Int,
    Bool,
    Str,
    Bytes,
    Handle(String),
    Caps(String),
    List(Box<Type>),
    Tuple(Vec<Type>),
    Record(Vec<(String, Type)>),
    Enum(String),
    Unknown,
}

impl Type {
    pub fn is_linear(&self) -> bool {
        match self {
            Type::Handle(kind) => is_linear_handle(kind),
            _ => false,
        }
    }

    pub fn name(&self) -> String {
        match self {
            Type::Int => "Int".into(),
            Type::Bool => "Bool".into(),
            Type::Str => "String".into(),
            Type::Bytes => "Bytes".into(),
            Type::Handle(k) => k.clone(),
            Type::Caps(k) => format!("@caps({k})"),
            Type::List(t) => format!("[{}]", t.name()),
            Type::Tuple(ts) => format!(
                "({})",
                ts.iter().map(|t| t.name()).collect::<Vec<_>>().join(", ")
            ),
            Type::Record(fs) => format!(
                "{{ {} }}",
                fs.iter()
                    .map(|(n, t)| format!("{n}: {}", t.name()))
                    .collect::<Vec<_>>()
                    .join(", ")
            ),
            Type::Enum(n) => n.clone(),
            Type::Unknown => "_".into(),
        }
    }
}

fn type_from_expr(te: &TypeExpr) -> Type {
    match te {
        TypeExpr::Named(n) => match n.as_str() {
            "Int" => Type::Int,
            "Bool" => Type::Bool,
            "String" => Type::Str,
            "Bytes" => Type::Bytes,
            "Handle" | "VMO" | "Channel" | "Port" | "DeviceLease" | "MmioPartitionCap"
            | "IrqMintCap" | "IommuBindCap" | "Resource" => Type::Handle(n.clone()),
            other => Type::Enum(other.to_string()),
        },
        TypeExpr::List(inner) => Type::List(Box::new(type_from_expr(inner))),
        TypeExpr::Tuple(parts) => Type::Tuple(parts.iter().map(type_from_expr).collect()),
        TypeExpr::Fn(_, _) => Type::Unknown,
    }
}

/// Check a whole program (types + ownership). Returns `Ok` or first error.
/// Function signature table: name -> (params, return type).
type SigTable = BTreeMap<String, (Vec<(String, Type)>, Type)>;

pub fn check_program(prog: &Program) -> Result<()> {
    let mut fns: SigTable = BTreeMap::new();
    collect_fns(&prog.decls, &mut fns);
    for decl in &prog.decls {
        check_decl(decl, &fns)?;
    }
    Ok(())
}

fn collect_fns(decls: &[Decl], fns: &mut SigTable) {
    for d in decls {
        match d {
            Decl::Fn {
                name, params, ret, ..
            } => {
                let ps: Vec<(String, Type)> = params
                    .iter()
                    .map(|(n, t)| (n.clone(), type_from_expr(t)))
                    .collect();
                fns.insert(name.clone(), (ps, type_from_expr(ret)));
            }
            Decl::Hive { body, .. } | Decl::Contract { body, .. } => collect_fns(body, fns),
            _ => {}
        }
    }
}

fn check_decl(decl: &Decl, fns: &SigTable) -> Result<()> {
    match decl {
        Decl::Hive { body, .. } | Decl::Contract { body, .. } => {
            for d in body {
                check_decl(d, fns)?;
            }
            Ok(())
        }
        Decl::Key { value, .. } => {
            let mut env = Env::new();
            check_expr(value, &mut env, fns)?;
            env.finish()?;
            Ok(())
        }
        Decl::Fn {
            name,
            params,
            ret,
            body,
            ..
        } => {
            let mut env = Env::new();
            for (pname, ty) in params {
                env.bind(pname.clone(), type_from_expr(ty))?;
            }
            let actual = check_expr(body, &mut env, fns)?;
            env.finish()?;
            let expected = type_from_expr(ret);
            if expected != actual && expected != Type::Unknown && actual != Type::Unknown {
                return Err(HiveError::TypeError(format!(
                    "fn `{name}` declared return {}, found {}",
                    expected.name(),
                    actual.name()
                )));
            }
            Ok(())
        }
        _ => Ok(()),
    }
}

/// Ownership environment: tracks linear handle bindings.
#[derive(Clone)]
struct Env {
    bindings: BTreeMap<String, Binding>,
}

#[derive(Clone)]
struct Binding {
    ty: Type,
    moved: bool,
    used: bool,
}

impl Env {
    fn new() -> Self {
        Self {
            bindings: BTreeMap::new(),
        }
    }

    fn bind(&mut self, name: String, ty: Type) -> Result<()> {
        if let Some(old) = self.bindings.get(&name) {
            if old.ty.is_linear() && !old.moved && !old.used {
                return Err(HiveError::Ownership(format!(
                    "shadowing unconsumed handle `{name}` leaks it"
                )));
            }
        }
        self.bindings.insert(
            name,
            Binding {
                ty,
                moved: false,
                used: false,
            },
        );
        Ok(())
    }

    fn bind_scoped(&mut self, name: String, ty: Type) -> Result<Option<Binding>> {
        let prev = self.bindings.get(&name).cloned();
        if let Some(ref old) = prev {
            if old.ty.is_linear() && !old.moved && !old.used {
                return Err(HiveError::Ownership(format!(
                    "shadowing unconsumed handle `{name}` leaks it"
                )));
            }
        }
        self.bindings.insert(
            name,
            Binding {
                ty,
                moved: false,
                used: false,
            },
        );
        Ok(prev)
    }

    fn restore_scoped(&mut self, name: &str, prev: Option<Binding>) -> Result<()> {
        if let Some(cur) = self.bindings.remove(name) {
            if cur.ty.is_linear() && !cur.moved && !cur.used {
                return Err(HiveError::Ownership(format!(
                    "leaked handle `{name}` (linear type must be moved, returned, or consumed)"
                )));
            }
        }
        if let Some(old) = prev {
            self.bindings.insert(name.to_string(), old);
        }
        Ok(())
    }

    fn merge_branches(&mut self, branches: &[Env]) -> Result<()> {
        let Some(first) = branches.first() else {
            return Ok(());
        };
        for (name, binding) in self.bindings.iter_mut() {
            if !binding.ty.is_linear() || binding.moved {
                continue;
            }
            let first_moved = first.bindings.get(name).is_some_and(|b| b.moved);
            for other in &branches[1..] {
                let other_moved = other.bindings.get(name).is_some_and(|b| b.moved);
                if other_moved != first_moved {
                    return Err(HiveError::Ownership(format!(
                        "linear handle `{name}` moved inconsistently across branches"
                    )));
                }
            }
            if first_moved {
                binding.moved = true;
                binding.used = true;
            }
        }
        Ok(())
    }

    fn use_var(&mut self, name: &str) -> Result<Type> {
        let b = self
            .bindings
            .get_mut(name)
            .ok_or_else(|| HiveError::TypeError(format!("unbound variable `{name}`")))?;
        if b.moved {
            return Err(HiveError::Ownership(format!(
                "use of moved handle `{name}` (linear type: moved values cannot be reused)"
            )));
        }
        b.used = true;
        // Linear handles are moved on use (consumed by the operation).
        if b.ty.is_linear() {
            b.moved = true;
        }
        Ok(b.ty.clone())
    }

    fn finish(&self) -> Result<()> {
        for (name, b) in &self.bindings {
            if b.ty.is_linear() && !b.moved && !b.used {
                return Err(HiveError::Ownership(format!(
                    "leaked handle `{name}` (linear type must be moved, returned, or consumed)"
                )));
            }
        }
        Ok(())
    }
}

fn check_expr(e: &Expr, env: &mut Env, fns: &SigTable) -> Result<Type> {
    match e {
        Expr::Int(_) => Ok(Type::Int),
        Expr::Str(_) => Ok(Type::Str),
        Expr::Bool(_) => Ok(Type::Bool),
        Expr::Var(name) => env.use_var(name),
        Expr::Caps(kind, _) => Ok(Type::Caps(kind.clone())),
        Expr::Handle(kind, _) => Ok(Type::Handle(kind.clone())),
        Expr::Let(name, bound, body) => {
            let ty = check_expr(bound, env, fns)?;
            let prev = env.bind_scoped(name.clone(), ty)?;
            let res = check_expr(body, env, fns)?;
            env.restore_scoped(name, prev)?;
            Ok(res)
        }
        Expr::If(cond, then, els) => {
            let ct = check_expr(cond, env, fns)?;
            if ct != Type::Bool && ct != Type::Unknown {
                return Err(HiveError::TypeError(format!(
                    "if condition must be Bool, found {}",
                    ct.name()
                )));
            }
            let mut then_env = env.clone();
            let mut els_env = env.clone();
            let tt = check_expr(then, &mut then_env, fns)?;
            let et = check_expr(els, &mut els_env, fns)?;
            if tt != et && tt != Type::Unknown && et != Type::Unknown {
                return Err(HiveError::TypeError(format!(
                    "if branches disagree: {} vs {}",
                    tt.name(),
                    et.name()
                )));
            }
            env.merge_branches(&[then_env, els_env])?;
            Ok(if tt == Type::Unknown { et } else { tt })
        }
        Expr::Match(scrut, arms) => {
            let st = check_expr(scrut, env, fns)?;
            let mut result: Option<Type> = None;
            let mut arm_envs = Vec::with_capacity(arms.len());
            for (pat, body) in arms {
                let mut arm_env = env.clone();
                let mut bound_names = Vec::new();
                bind_pattern(pat, &st, &mut arm_env, &mut bound_names)?;
                let bt = check_expr(body, &mut arm_env, fns)?;
                for bn in &bound_names {
                    if let Some(b) = arm_env.bindings.get(bn) {
                        if b.ty.is_linear() && !b.moved && !b.used {
                            return Err(HiveError::Ownership(format!(
                                "leaked handle `{bn}` bound in match arm"
                            )));
                        }
                    }
                }
                match &result {
                    None => result = Some(bt),
                    Some(prev) => {
                        if *prev != bt && *prev != Type::Unknown && bt != Type::Unknown {
                            return Err(HiveError::TypeError(format!(
                                "match arms disagree: {} vs {}",
                                prev.name(),
                                bt.name()
                            )));
                        }
                    }
                }
                arm_envs.push(arm_env);
            }
            env.merge_branches(&arm_envs)?;
            Ok(result.unwrap_or(Type::Unknown))
        }
        Expr::Call(name, args) => {
            if !fns.contains_key(name) && !matches!(name.as_str(), "concat" | "upper" | "lower") {
                return Err(HiveError::TypeError(format!("unknown function `{name}`")));
            }
            let (params, ret) = fns
                .get(name)
                .cloned()
                .unwrap_or((Vec::new(), Type::Unknown));
            for (i, arg) in args.iter().enumerate() {
                let at = check_expr(arg, env, fns)?;
                if let Some((_, pt)) = params.get(i) {
                    if *pt != at && *pt != Type::Unknown && at != Type::Unknown {
                        return Err(HiveError::TypeError(format!(
                            "arg {i} of `{name}`: expected {}, found {}",
                            pt.name(),
                            at.name()
                        )));
                    }
                }
            }
            Ok(ret)
        }
        Expr::BinOp(op, lhs, rhs) => {
            let lt = check_expr(lhs, env, fns)?;
            let rt = check_expr(rhs, env, fns)?;
            match op {
                BinOp::Add | BinOp::Sub | BinOp::Mul | BinOp::Div => {
                    if lt != Type::Int || rt != Type::Int {
                        return Err(HiveError::TypeError(format!(
                            "arithmetic requires Int, found {} and {}",
                            lt.name(),
                            rt.name()
                        )));
                    }
                    Ok(Type::Int)
                }
                BinOp::Eq | BinOp::Ne => Ok(Type::Bool),
            }
        }
        Expr::Record(fields) => {
            let mut tys = Vec::new();
            for (n, v) in fields {
                tys.push((n.clone(), check_expr(v, env, fns)?));
            }
            Ok(Type::Record(tys))
        }
        Expr::List(items) => {
            let mut elem = Type::Unknown;
            for item in items {
                let t = check_expr(item, env, fns)?;
                if elem == Type::Unknown {
                    elem = t;
                } else if elem != t {
                    return Err(HiveError::TypeError("list elements disagree".into()));
                }
            }
            Ok(Type::List(Box::new(elem)))
        }
        Expr::Tuple(items) => {
            let mut tys = Vec::new();
            for item in items {
                tys.push(check_expr(item, env, fns)?);
            }
            Ok(Type::Tuple(tys))
        }
        Expr::Field(inner, _) => check_expr(inner, env, fns),
        Expr::Variant(name, args) => {
            for a in args {
                check_expr(a, env, fns)?;
            }
            Ok(Type::Enum(name.clone()))
        }
    }
}

fn bind_pattern(
    pat: &Pattern,
    ty: &Type,
    env: &mut Env,
    bound_names: &mut Vec<String>,
) -> Result<()> {
    match pat {
        Pattern::Wildcard => Ok(()),
        Pattern::Var(name) => {
            env.bind(name.clone(), ty.clone())?;
            bound_names.push(name.clone());
            Ok(())
        }
        Pattern::Int(_) => {
            if *ty != Type::Int && *ty != Type::Unknown {
                return Err(HiveError::TypeError("int pattern on non-Int".into()));
            }
            Ok(())
        }
        Pattern::Str(_) => {
            if *ty != Type::Str && *ty != Type::Unknown {
                return Err(HiveError::TypeError("string pattern on non-String".into()));
            }
            Ok(())
        }
        Pattern::Bool(_) => {
            if *ty != Type::Bool && *ty != Type::Unknown {
                return Err(HiveError::TypeError("bool pattern on non-Bool".into()));
            }
            Ok(())
        }
        Pattern::Variant(_, args) => {
            for a in args {
                bind_pattern(a, &Type::Unknown, env, bound_names)?;
            }
            Ok(())
        }
        Pattern::Record(fields) => {
            for (_, p) in fields {
                bind_pattern(p, &Type::Unknown, env, bound_names)?;
            }
            Ok(())
        }
    }
}
