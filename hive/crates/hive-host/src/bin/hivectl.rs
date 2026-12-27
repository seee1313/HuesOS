//! `hivectl` — cross-platform CLI for compiling, inspecting, editing, diffing,
//! rolling back, and verifying HIVE `.hcr` v1 files.

use std::fs;
use std::path::Path;
use std::process::ExitCode;

use hive_core::hrl::compile_hrl;
use hive_core::json::compile_json;
use hive_core::server::{format_value, parse_typed_value};
use hive_core::{hex, unhex, HiveFile, HiveImage};
use hive_host::{atomic_write, now_ts};

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.is_empty() {
        return usage();
    }
    let res = match args[0].as_str() {
        "compile" => cmd_compile(&args[1..]),
        "get" => cmd_get(&args[1..]),
        "set" => cmd_set(&args[1..]),
        "ls" => cmd_ls(&args[1..]),
        "log" => cmd_log(&args[1..]),
        "diff" => cmd_diff(&args[1..]),
        "rollback" => cmd_rollback(&args[1..]),
        "verify" => cmd_verify(&args[1..]),
        "-h" | "--help" => return usage(),
        other => Err(format!("unknown subcommand `{other}`")),
    };
    match res {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("hivectl: {e}");
            ExitCode::FAILURE
        }
    }
}

fn usage() -> ExitCode {
    eprintln!(
        "usage: hivectl <cmd> ...\n\
         \x20 compile <in.hrl|in.json> -o <out.hcr> [--timestamp <n>]\n\
         \x20 get <hive.hcr> <path>\n\
         \x20 set <hive.hcr> <path> <type>=<value>\n\
         \x20 ls <hive.hcr> [path]\n\
         \x20 log <hive.hcr>\n\
         \x20 diff <hive.hcr> <hashA> <hashB>\n\
         \x20 rollback <hive.hcr> <hash>\n\
         \x20 verify <hive.hcr>"
    );
    ExitCode::from(2)
}

fn load_hive(path: &str) -> Result<HiveFile, String> {
    let raw = fs::read(path).map_err(|e| format!("read {path}: {e}"))?;
    HiveFile::from_bytes(&raw).map_err(|e| format!("parse {path}: {e}"))
}

fn save_hive(path: &str, hive: &HiveFile) -> Result<(), String> {
    let bytes = hive.to_bytes();
    atomic_write(Path::new(path), &bytes).map_err(|e| format!("write {path}: {e}"))
}

fn cmd_compile(args: &[String]) -> Result<(), String> {
    if args.is_empty() {
        return Err("compile: missing input path".into());
    }
    let input = &args[0];
    let mut output: Option<String> = None;
    let mut ts: Option<u64> = None;
    let mut i = 1;
    while i < args.len() {
        match args[i].as_str() {
            "-o" | "--out" => {
                output = args.get(i + 1).cloned();
                i += 2;
            }
            "--timestamp" => {
                let s = args
                    .get(i + 1)
                    .ok_or_else(|| "compile: missing --timestamp value".to_string())?;
                ts = Some(
                    s.parse::<u64>()
                        .map_err(|_| "compile: bad --timestamp".to_string())?,
                );
                i += 2;
            }
            other => return Err(format!("compile: unknown flag `{other}`")),
        }
    }
    let out = output.ok_or_else(|| "compile: missing -o <out.hcr>".to_string())?;
    let src = fs::read_to_string(input).map_err(|e| format!("read {input}: {e}"))?;
    let tree = if input.ends_with(".json") {
        compile_json(&src)
    } else {
        compile_hrl(&src)
    }
    .map_err(|e| format!("compile {input}: {e}"))?;

    let mut hive = HiveFile::new();
    let hash = hive.commit(tree, ts.unwrap_or_else(now_ts), format!("compile {input}"));
    save_hive(&out, &hive)?;
    println!("{}", hex(&hash));
    Ok(())
}

fn cmd_get(args: &[String]) -> Result<(), String> {
    if args.len() < 2 {
        return Err("usage: get <hive.hcr> <path>".into());
    }
    let raw = fs::read(&args[0]).map_err(|e| format!("read {}: {e}", args[0]))?;
    let img = HiveImage::new(&raw).map_err(|e| format!("open {}: {e}", args[0]))?;
    let val = img
        .get(&args[1])
        .map_err(|e| format!("get {}: {e}", args[1]))?;
    println!("{}", format_value(&val));
    Ok(())
}

fn cmd_set(args: &[String]) -> Result<(), String> {
    if args.len() < 3 {
        return Err("usage: set <hive.hcr> <path> <type>=<value>".into());
    }
    let mut hive = load_hive(&args[0])?;
    let val = parse_typed_value(&args[2]).ok_or_else(|| "bad value spec".to_string())?;
    let mut tree = hive
        .head_tree()
        .unwrap_or_else(|_| hive_core::TreeNode::new(""));
    tree.set(&args[1], val);
    let hash = hive.commit(tree, now_ts(), format!("set {}", args[1]));
    save_hive(&args[0], &hive)?;
    println!("{}", hex(&hash));
    Ok(())
}

fn cmd_ls(args: &[String]) -> Result<(), String> {
    if args.is_empty() {
        return Err("usage: ls <hive.hcr> [path]".into());
    }
    let path = args.get(1).map(|s| s.as_str()).unwrap_or("/");
    let raw = fs::read(&args[0]).map_err(|e| format!("read {}: {e}", args[0]))?;
    let img = HiveImage::new(&raw).map_err(|e| format!("open {}: {e}", args[0]))?;
    let names = img.ls(path).map_err(|e| format!("ls {path}: {e}"))?;
    for n in names {
        println!("{n}");
    }
    Ok(())
}

fn cmd_log(args: &[String]) -> Result<(), String> {
    if args.is_empty() {
        return Err("usage: log <hive.hcr>".into());
    }
    let hive = load_hive(&args[0])?;
    for (i, c) in hive.commits.iter().enumerate().rev() {
        let mark = if i == hive.head { "*" } else { "-" };
        println!(
            "{mark} {} ts={} parent={} nodes={} values={}",
            hex(&c.hash),
            c.timestamp,
            hex(&c.parent_hash[..8]),
            c.node_count,
            c.value_count
        );
    }
    Ok(())
}

fn parse_hash(s: &str) -> Result<[u8; 32], String> {
    let raw = unhex(s).ok_or_else(|| "bad hex hash".to_string())?;
    if raw.len() != 32 {
        return Err("hash must be 64 hex chars".into());
    }
    let mut out = [0u8; 32];
    out.copy_from_slice(&raw);
    Ok(out)
}

fn cmd_diff(args: &[String]) -> Result<(), String> {
    if args.len() < 3 {
        return Err("usage: diff <hive.hcr> <hashA> <hashB>".into());
    }
    let hive = load_hive(&args[0])?;
    let a = parse_hash(&args[1])?;
    let b = parse_hash(&args[2])?;
    let rows = hive.diff(&a, &b).map_err(|e| format!("diff: {e}"))?;
    for (path, old, new) in rows {
        let o = old
            .as_ref()
            .map(format_value)
            .unwrap_or_else(|| "none".into());
        let n = new
            .as_ref()
            .map(format_value)
            .unwrap_or_else(|| "none".into());
        println!("{path}: {o} -> {n}");
    }
    Ok(())
}

fn cmd_rollback(args: &[String]) -> Result<(), String> {
    if args.len() < 2 {
        return Err("usage: rollback <hive.hcr> <hash>".into());
    }
    let mut hive = load_hive(&args[0])?;
    let h = parse_hash(&args[1])?;
    hive.rollback(&h).map_err(|e| format!("rollback: {e}"))?;
    save_hive(&args[0], &hive)?;
    println!("rolled back HEAD to {}", hex(&h));
    Ok(())
}

fn cmd_verify(args: &[String]) -> Result<(), String> {
    if args.is_empty() {
        return Err("usage: verify <hive.hcr>".into());
    }
    let hive = load_hive(&args[0])?;
    println!(
        "OK {} commit(s), head={}, generation={}",
        hive.commits.len(),
        hive.head,
        hive.generation
    );
    Ok(())
}
