//! `hivectl` — HIVE registry command line tool (Linux/Windows/macOS/HuesOS host).
//!
//! This workspace wrapper adds optional AES-256-GCM branch encryption (`--key`)
//! via `huesos-hive`'s `crypto` feature. For the zero-dependency standalone CLI
//! shipped with the exportable `hive/` subtree, see
//! `hive/crates/hive-host/src/bin/hivectl.rs`.
//!
//! ```text
//! hivectl compile <src.hrl|src.json> <out.hcr> [--timestamp N] [--key <64-hex>]
//! hivectl get     <file.hcr> <path>
//! hivectl set     <file.hcr> <path> <kind>=<value> [--timestamp N]
//! hivectl ls      <file.hcr> [path]
//! hivectl log     <file.hcr>
//! hivectl diff    <file.hcr> <hexA> <hexB>
//! hivectl rollback <file.hcr> <hex>
//! hivectl verify  <file.hcr>
//! ```
//! `compile` is reproducible: with `--timestamp 0` (the default) the same
//! source always yields identical bytes.

use std::process::exit;

use huesos_hive::server::{format_value, parse_typed_value};
use huesos_hive::{hex, HiveError, HiveFile, HiveImage, Value};

fn fail(msg: &str) -> ! {
    eprintln!("hivectl: error: {msg}");
    exit(1)
}

fn usage() -> ! {
    eprintln!(
        "usage:\n  hivectl compile <src.hrl|src.json> <out.hcr> [--timestamp N] [--key <64-hex>]\n  hivectl get <file.hcr> <path>\n  hivectl set <file.hcr> <path> <kind>=<value> [--timestamp N]\n  hivectl ls <file.hcr> [path]\n  hivectl log <file.hcr>\n  hivectl diff <file.hcr> <hexA> <hexB>\n  hivectl rollback <file.hcr> <hex>\n  hivectl verify <file.hcr>"
    );
    exit(2)
}

fn read_file(path: &str) -> Vec<u8> {
    match std::fs::read(path) {
        Ok(b) => b,
        Err(e) => fail(&format!("cannot read {path}: {e}")),
    }
}

fn load_hive(path: &str) -> HiveFile {
    let bytes = read_file(path);
    match HiveFile::from_bytes(&bytes) {
        Ok(f) => f,
        Err(e) => fail(&format!("{path}: {e}")),
    }
}

fn save_hive(path: &str, file: &HiveFile) {
    if let Err(e) = hive_host::atomic_write(std::path::Path::new(path), &file.to_bytes()) {
        fail(&format!("cannot write {path}: {e}"));
    }
}

/// Extract `--timestamp N` (removes it from args). Default 0 = reproducible.
fn take_timestamp(args: &mut Vec<String>) -> u64 {
    let mut i = 0;
    while i < args.len() {
        if args[i] == "--timestamp" {
            if i + 1 >= args.len() {
                fail("--timestamp needs a value");
            }
            let v: u64 = args[i + 1]
                .parse()
                .unwrap_or_else(|_| fail("bad --timestamp"));
            args.remove(i);
            args.remove(i);
            return v;
        }
        i += 1;
    }
    0
}

fn take_key(args: &mut Vec<String>) -> Option<[u8; 32]> {
    let mut i = 0;
    while i < args.len() {
        if args[i] == "--key" {
            if i + 1 >= args.len() {
                fail("--key needs a value");
            }
            let hexs = args[i + 1].clone();
            args.remove(i);
            args.remove(i);
            return match huesos_hive::unhex(&hexs) {
                Some(v) if v.len() == 32 => {
                    let mut k = [0u8; 32];
                    k.copy_from_slice(&v);
                    Some(k)
                }
                _ => fail("--key must be 64 hex chars (32 bytes)"),
            };
        }
        i += 1;
    }
    None
}

fn cmd_compile(args: &[String]) {
    if args.len() < 2 {
        usage();
    }
    let (src, out) = (&args[0], &args[1]);
    let mut rest: Vec<String> = args[2..].to_vec();
    let ts = take_timestamp(&mut rest);
    let key = take_key(&mut rest);
    let text = match std::fs::read_to_string(src) {
        Ok(t) => t,
        Err(e) => fail(&format!("cannot read {src}: {e}")),
    };
    let lower = src.to_lowercase();
    let mut tree = if lower.ends_with(".hrl") {
        match huesos_hive::hrl::compile_hrl(&text) {
            Ok(t) => t,
            Err(e) => fail(&format!("{src}: {e}")),
        }
    } else if lower.ends_with(".json") {
        match huesos_hive::json::compile_json(&text) {
            Ok(t) => t,
            Err(e) => fail(&format!("{src}: {e}")),
        }
    } else {
        fail("compile: source must be .hrl or .json");
    };
    if let Some(k) = &key {
        encrypt_marked(&mut tree, k, "");
    } else if tree_has_encrypted_marker(&tree) {
        eprintln!("hivectl: warning: encrypted branches present but no --key given; storing plaintext WITHOUT the marker");
        clear_encrypted_markers(&mut tree);
    }
    let bytes = huesos_hive::write_hcr_with_commit(&tree, ts, "genesis");
    if let Err(e) = hive_host::atomic_write(std::path::Path::new(out), &bytes) {
        fail(&format!("cannot write {out}: {e}"));
    }
    println!(
        "compiled {src} -> {out} ({} bytes, {} keys)",
        bytes.len(),
        tree.flatten().len()
    );
}

/// Encrypt string values under nodes marked encrypted (JSON `"encrypted": true`).
fn encrypt_marked(node: &mut huesos_hive::TreeNode, key: &[u8; 32], path: &str) {
    if node.encrypted {
        let keys: Vec<String> = node.values.keys().cloned().collect();
        for name in keys {
            let p = format!("{path}/{name}");
            if let Some(Value::Str(s)) = node.values.get(&name).cloned() {
                let aad = huesos_hive::crypto::build_aad(&p, 1);
                match huesos_hive::crypto::encrypt(key, &aad, s.as_bytes()) {
                    Ok(blob) => {
                        node.values.insert(name, Value::Encrypted(blob));
                    }
                    Err(e) => fail(&format!("encrypt {p}: {e}")),
                }
            }
        }
    }
    for (name, child) in node.children.iter_mut() {
        encrypt_marked(child, key, &format!("{path}/{name}"));
    }
}

fn tree_has_encrypted_marker(node: &huesos_hive::TreeNode) -> bool {
    node.encrypted
        || node.children.values().any(tree_has_encrypted_marker)
        || node
            .values
            .values()
            .any(|v| matches!(v, Value::Encrypted(_)))
}

fn clear_encrypted_markers(node: &mut huesos_hive::TreeNode) {
    node.encrypted = false;
    for child in node.children.values_mut() {
        clear_encrypted_markers(child);
    }
}

fn cmd_get(file: &str, path: &str) {
    let bytes = read_file(file);
    let img = match HiveImage::new(&bytes) {
        Ok(i) => i,
        Err(e) => fail(&format!("{file}: {e}")),
    };
    match img.get(path) {
        Ok(v) => println!("{} {}", v.kind_name(), format_value(&v)),
        Err(HiveError::NotFound) => fail(&format!("get: path not found: {path}")),
        Err(e) => fail(&format!("get: {e}")),
    }
}

fn cmd_set(args: &[String]) {
    if args.len() < 3 {
        usage();
    }
    let (file, path, typed) = (&args[0], &args[1], &args[2]);
    let mut rest: Vec<String> = args[3..].to_vec();
    let ts = take_timestamp(&mut rest);
    let (kind, raw) = match typed.split_once('=') {
        Some((k, v)) => (k, v),
        None => fail("set: expected <kind>=<value> (str|int|bool|hex|handle|caps)"),
    };
    let value = match parse_typed_value(kind, raw) {
        Ok(v) => v,
        Err(e) => fail(&format!("set: {e}")),
    };
    let mut hf = load_hive(file);
    let mut tree = match hf.head_tree() {
        Ok(t) => t,
        Err(e) => fail(&format!("{file}: {e}")),
    };
    tree.set(path, value);
    let hash = hf.commit(tree, ts, format!("set {path}"));
    save_hive(file, &hf);
    println!("OK {}", hex(&hash));
}

fn cmd_ls(args: &[String]) {
    if args.is_empty() {
        usage();
    }
    let bytes = read_file(&args[0]);
    let img = match HiveImage::new(&bytes) {
        Ok(i) => i,
        Err(e) => fail(&format!("{}: {e}", args[0])),
    };
    let path = if args.len() > 1 {
        args[1].as_str()
    } else {
        "/"
    };
    match img.ls(path) {
        Ok(names) => {
            for n in names {
                println!("{n}");
            }
        }
        Err(e) => fail(&format!("ls: {e}")),
    }
}

fn cmd_log(file: &str) {
    let hf = load_hive(file);
    if hf.commits.is_empty() {
        println!("(no commits)");
        return;
    }
    for (i, c) in hf.commits.iter().enumerate() {
        let marker = if i == hf.head { "*" } else { " " };
        let msg = if c.message.is_empty() {
            "(loaded)"
        } else {
            &c.message
        };
        println!("{marker}{} {} {}", hex(&c.hash), c.timestamp, msg);
    }
}

fn parse_hash(s: &str) -> [u8; 32] {
    match huesos_hive::unhex(s) {
        Some(v) if v.len() == 32 => {
            let mut h = [0u8; 32];
            h.copy_from_slice(&v);
            h
        }
        _ => fail("bad commit hash (want 64 hex chars)"),
    }
}

fn cmd_diff(file: &str, a: &str, b: &str) {
    let hf = load_hive(file);
    match hf.diff(&parse_hash(a), &parse_hash(b)) {
        Ok(rows) => {
            if rows.is_empty() {
                println!("(no changes)");
            }
            for (path, old, new) in &rows {
                let o = old
                    .as_ref()
                    .map(format_value)
                    .unwrap_or_else(|| "-".to_string());
                let n = new
                    .as_ref()
                    .map(format_value)
                    .unwrap_or_else(|| "-".to_string());
                println!("{path}: {o} -> {n}");
            }
        }
        Err(e) => fail(&format!("diff: {e}")),
    }
}

fn cmd_rollback(file: &str, hash_s: &str) {
    let mut hf = load_hive(file);
    match hf.rollback(&parse_hash(hash_s)) {
        Ok(()) => {
            save_hive(file, &hf);
            println!("OK {}", hash_s);
        }
        Err(e) => fail(&format!("rollback: {e}")),
    }
}

fn cmd_verify(file: &str) {
    let bytes = read_file(file);
    match HiveFile::from_bytes(&bytes) {
        Ok(hf) => {
            println!(
                "OK {} ({} bytes, {} commits, head {})",
                file,
                bytes.len(),
                hf.commits.len(),
                hf.head
            );
        }
        Err(e) => fail(&format!("verify: {file}: {e}")),
    }
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.is_empty() {
        usage();
    }
    match args[0].as_str() {
        "compile" => cmd_compile(&args[1..]),
        "get" => {
            if args.len() < 3 {
                usage();
            }
            cmd_get(&args[1], &args[2]);
        }
        "set" => cmd_set(&args[1..]),
        "ls" => cmd_ls(&args[1..]),
        "log" => {
            if args.len() < 2 {
                usage();
            }
            cmd_log(&args[1]);
        }
        "diff" => {
            if args.len() < 4 {
                usage();
            }
            cmd_diff(&args[1], &args[2], &args[3]);
        }
        "rollback" => {
            if args.len() < 3 {
                usage();
            }
            cmd_rollback(&args[1], &args[2]);
        }
        "verify" => {
            if args.len() < 2 {
                usage();
            }
            cmd_verify(&args[1]);
        }
        "-h" | "--help" | "help" => usage(),
        other => {
            eprintln!("hivectl: unknown command '{other}'");
            usage();
        }
    }
}
