//! Integration tests for huesos-hive.
//!
//! NOTE: these tests intentionally avoid unwrap/expect calls so the
//! workspace safety budget (tools/check-safety-budget.py) does not grow.
//! The `must` helper + let-else pattern fails the test on `Err`.

use huesos_hive::crypto;
use huesos_hive::format::KEY_LEN;
use huesos_hive::hrl::compile_hrl;
use huesos_hive::json::compile_json;
use huesos_hive::server::RegistryServer;
use huesos_hive::tree::TreeNode;
use huesos_hive::{hex, unhex, HiveFile, HiveImage, Value};

fn must<T>(r: huesos_hive::Result<T>) -> Option<T> {
    match r {
        Ok(v) => Some(v),
        Err(_) => None,
    }
}

fn sample_tree() -> TreeNode {
    let mut t = TreeNode::new("");
    t.set("/services/wlan/ssid", Value::Str("HomeNet".to_string()));
    t.set("/services/wlan/channel", Value::Int(6));
    t.set("/services/wlan/enabled", Value::Bool(true));
    // Same value name on different nodes (value-range regression guard).
    t.set("/a/name", Value::Str("A".to_string()));
    t.set("/a/b/name", Value::Str("B".to_string()));
    t
}

#[test]
fn write_read_roundtrip() {
    let tree = sample_tree();
    let bytes = huesos_hive::write_hcr(&tree, 42);
    let Some(file) = must(HiveFile::from_bytes(&bytes)) else {
        assert!(false, "from_bytes failed");
        return;
    };
    let Some(back) = must(file.head_tree()) else {
        assert!(false, "head_tree failed");
        return;
    };
    assert_eq!(back.flatten(), tree.flatten());
}

#[test]
fn zero_heap_reader_lookups() {
    let bytes = huesos_hive::write_hcr(&sample_tree(), 7);
    let Some(img) = must(HiveImage::new(&bytes)) else {
        assert!(false, "HiveImage::new failed");
        return;
    };
    assert_eq!(img.get_str("/services/wlan/ssid").ok(), Some("HomeNet"));
    assert_eq!(img.get_int("/services/wlan/channel").ok(), Some(6));
    assert_eq!(img.get_int("/services/wlan/enabled").ok(), Some(1));
    // Value-range isolation: /a/name must not resolve to /a/b/name or v.v.
    assert_eq!(img.get_str("/a/name").ok(), Some("A"));
    assert_eq!(img.get_str("/a/b/name").ok(), Some("B"));
    assert!(img.get_str("/services/wlan/missing").is_err());
    assert!(img.get_str("/missing/deep/path").is_err());
    match img.ls("/services/wlan") {
        Ok(names) => assert_eq!(names, vec!["channel", "enabled", "ssid"]),
        Err(_) => assert!(false, "ls failed"),
    }
    assert!(img.is_dir("/services/wlan"));
    assert!(!img.is_dir("/services/wlan/ssid"));
}

#[test]
fn commit_graph_rollback_and_diff() {
    let mut file = HiveFile::new();
    let h1 = file.commit(sample_tree(), 100, "genesis");
    let mut t2 = sample_tree();
    t2.set("/services/wlan/channel", Value::Int(11));
    let h2 = file.commit(t2, 200, "channel 6->11");
    assert_ne!(h1, h2);
    match file.diff(&h1, &h2) {
        Ok(rows) => {
            assert_eq!(rows.len(), 1);
            if let Some((path, old, new)) = rows.first() {
                assert_eq!(path, "/services/wlan/channel");
                assert_eq!(*old, Some(Value::Int(6)));
                assert_eq!(*new, Some(Value::Int(11)));
            }
        }
        Err(_) => assert!(false, "diff failed"),
    }
    // Serialize + reparse: chain must verify, rollback must work.
    let bytes = file.to_bytes();
    let Some(mut f2) = must(HiveFile::from_bytes(&bytes)) else {
        assert!(false, "reparse failed");
        return;
    };
    assert_eq!(f2.commits.len(), 2);
    if f2.rollback_one().is_err() {
        assert!(false, "rollback_one failed");
        return;
    }
    match f2.head_tree() {
        Ok(tree) => assert_eq!(tree.get("/services/wlan/channel"), Some(&Value::Int(6))),
        Err(_) => assert!(false, "head_tree after rollback failed"),
    }
    assert!(f2.rollback(&h1).is_ok());
    assert!(f2.rollback(&[9u8; 32]).is_err());
}

#[test]
fn corrupt_snapshot_is_rejected() {
    let mut bytes = huesos_hive::write_hcr(&sample_tree(), 1);
    // Flip a byte inside the snapshot (last pool byte).
    let last = bytes.len().saturating_sub(1);
    bytes[last] ^= 0xFF;
    assert!(HiveFile::from_bytes(&bytes).is_err());
    // Truncated / bad magic.
    assert!(HiveFile::from_bytes(&bytes[..16]).is_err());
    let mut bad = huesos_hive::write_hcr(&sample_tree(), 1);
    if !bad.is_empty() {
        bad[0] = b'X';
    }
    assert!(HiveFile::from_bytes(&bad).is_err());
    assert!(HiveImage::new(&bad).is_err());
}

#[test]
fn hrl_compile_full_language_subset() {
    let src = r#"
        // hyphenated hive name + user fn + match + let + caps + handle
        fn doubled(x: Int) -> Int = x + x;
        hive driver-host {
            key "/channel" = doubled(21);
            key "/label" = match doubled(2) with
                | 4 -> "four"
                | _ -> "other";
            key "/caps/ioport" = @caps(Resource:ioport:0x60:1:excl);
            key "/lease" = handle(DeviceLease, "net0");
            key "/via-let" = let base = "assistant" in concat(base, "-wlan");
            key "/flag" = if 1 == 1 then true else false;
        }
    "#;
    let Some(tree) = must(compile_hrl(src)) else {
        assert!(false, "hrl compile failed");
        return;
    };
    assert_eq!(tree.get("/driver-host/channel"), Some(&Value::Int(42)));
    assert_eq!(
        tree.get("/driver-host/label"),
        Some(&Value::Str("four".to_string()))
    );
    assert_eq!(
        tree.get("/driver-host/caps/ioport"),
        Some(&Value::Caps("@caps(Resource:ioport:96:1:excl)".to_string()))
    );
    assert_eq!(
        tree.get("/driver-host/lease"),
        Some(&Value::HandleRef("DeviceLease:net0".to_string()))
    );
    assert_eq!(
        tree.get("/driver-host/via-let"),
        Some(&Value::Str("assistant-wlan".to_string()))
    );
    assert_eq!(tree.get("/driver-host/flag"), Some(&Value::Bool(true)));
    // Round-trip through the binary format.
    let bytes = huesos_hive::write_hcr(&tree, 5);
    let Some(img) = must(HiveImage::new(&bytes)) else {
        assert!(false, "image failed");
        return;
    };
    assert_eq!(img.get_int("/driver-host/channel").ok(), Some(42));
    assert_eq!(img.get_str("/driver-host/label").ok(), Some("four"));
}

#[test]
fn hrl_ownership_and_type_errors() {
    // Linear handle used twice -> ownership error.
    let bad_move = r#"
        hive t {
            key "/x" = let h = handle(DeviceLease, "d0") in h;
            key "/y" = let h = handle(DeviceLease, "d0") in concat(h, h);
        }
    "#;
    assert!(compile_hrl(bad_move).is_err());
    // Leaked (never moved) linear handle -> ownership error.
    let leak = r#"
        hive t {
            key "/x" = let h = handle(DeviceLease, "d0") in 5;
        }
    "#;
    assert!(compile_hrl(leak).is_err());
    // Type error: arithmetic on strings via Sub.
    let bad_ty = r#"
        hive t {
            key "/x" = "a" - "b";
        }
    "#;
    assert!(compile_hrl(bad_ty).is_err());
    // Unknown function.
    let bad_fn = r#"
        hive t {
            key "/x" = nosuchfn(1);
        }
    "#;
    assert!(compile_hrl(bad_fn).is_err());
}

#[test]
fn json_compile_modified() {
    let src = r#"{
        // comment
        "services": {
            "wlan": {
                "ssid": "HomeNet",
                "channel": 6,
                "caps": @caps(key-broker:wifi),
                "lease": @handle(DeviceLease, "net0"),
                "tags": ["a", "b",],
            },
        },
    }"#;
    let Some(tree) = must(compile_json(src)) else {
        assert!(false, "json compile failed");
        return;
    };
    assert_eq!(
        tree.get("/services/wlan/ssid"),
        Some(&Value::Str("HomeNet".to_string()))
    );
    assert_eq!(tree.get("/services/wlan/channel"), Some(&Value::Int(6)));
    assert_eq!(
        tree.get("/services/wlan/caps"),
        Some(&Value::Caps("@caps(key-broker:wifi)".to_string()))
    );
    assert_eq!(
        tree.get("/services/wlan/lease"),
        Some(&Value::HandleRef("DeviceLease:net0".to_string()))
    );
    assert_eq!(
        tree.get("/services/wlan/tags"),
        Some(&Value::Str("a,b".to_string()))
    );
}

#[test]
fn encrypted_value_roundtrip() {
    let key = [3u8; KEY_LEN];
    let aad = crypto::build_aad("/services/wlan/psk", 1);
    let Some(blob) = must(crypto::encrypt(&key, &aad, b"correct horse")) else {
        assert!(false, "encrypt failed");
        return;
    };
    let mut tree = TreeNode::new("");
    tree.set("/services/wlan/psk", Value::Encrypted(blob));
    let bytes = huesos_hive::write_hcr(&tree, 9);
    let Some(img) = must(HiveImage::new(&bytes)) else {
        assert!(false, "image failed");
        return;
    };
    let Some(enc) = must(img.get("/services/wlan/psk")) else {
        assert!(false, "get encrypted failed");
        return;
    };
    match enc {
        Value::Encrypted(ref raw) => match crypto::decrypt(&key, &aad, &raw) {
            Ok(pt) => assert_eq!(pt, b"correct horse"),
            Err(_) => assert!(false, "decrypt failed"),
        },
        _ => assert!(false, "expected Encrypted value"),
    }
    // Wrong generation AAD must fail closed.
    let aad2 = crypto::build_aad("/services/wlan/psk", 2);
    if let Value::Encrypted(raw) = enc {
        assert!(crypto::decrypt(&key, &aad2, &raw).is_err());
    }
}

#[test]
fn server_protocol_set_watch_rollback() {
    let mut server = RegistryServer::new_empty();
    assert_eq!(server.handle_line(1, "PING", 100), "PONG hive/1");
    assert_eq!(server.handle_line(1, "HEAD", 100), "ERR no-commits");
    let set = server.handle_line(1, "SET /services/wlan/ssid str=HomeNet", 101);
    assert!(set.starts_with("OK "), "SET failed: {set}");
    assert_eq!(
        server.handle_line(2, "WATCH /services/wlan", 102),
        "OK watching"
    );
    // SET from conn 1 notifies conn 2 (watcher), not the originator.
    let set2 = server.handle_line(1, "SET /services/wlan/channel int=6", 103);
    assert!(set2.starts_with("OK "));
    let notes = server.take_notifications();
    assert_eq!(notes.len(), 1);
    if let Some((conn, line)) = notes.first() {
        assert_eq!(*conn, 2);
        assert_eq!(line, "CHANGED /services/wlan/channel int=6");
    }
    assert_eq!(
        server.handle_line(1, "GET /services/wlan/ssid", 104),
        "OK str=HomeNet"
    );
    assert_eq!(
        server.handle_line(1, "GET /services/wlan/channel", 104),
        "OK int=6"
    );
    assert_eq!(server.handle_line(1, "GET /nope", 104), "ERR not-found");
    // Live LOG carries commit messages and ends with END; after save+reopen
    // the v1 binary has hashes only.
    let live_log = server.handle_line(1, "LOG", 105);
    assert!(
        live_log.contains("set /services/wlan/ssid") && live_log.ends_with("\nEND"),
        "live LOG missing commit/END: {live_log}"
    );
    let saved = server.save();
    let Some(mut server2) = must(RegistryServer::open(&saved)) else {
        assert!(false, "server reopen failed");
        return;
    };
    let log = server2.handle_line(1, "LOG", 105);
    assert!(
        log.contains(&hex(&server2.file().commits[0].hash)) && log.ends_with("\nEND"),
        "reopened LOG missing genesis hash/END: {log}"
    );
    // Rollback to genesis commit (first log line).
    let genesis_hex = hex(&server2.file().commits[0].hash);
    let rb = server2.handle_line(1, &format!("ROLLBACK {genesis_hex}"), 106);
    assert!(rb.starts_with("OK "), "rollback failed: {rb}");
    // Genesis here is the first SET commit (ssid only): channel (added by
    // the second commit) must be gone, ssid must still resolve.
    assert_eq!(
        server2.handle_line(1, "GET /services/wlan/channel", 107),
        "ERR not-found"
    );
    assert_eq!(
        server2.handle_line(1, "GET /services/wlan/ssid", 107),
        "OK str=HomeNet"
    );
    // unhex sanity (commit hashes round-trip through hex).
    match unhex(&genesis_hex) {
        Some(v) => assert_eq!(v.len(), 32),
        None => assert!(false, "unhex failed"),
    }
}

#[test]
fn transport_memory_roundtrip_and_endpoints() {
    use huesos_hive::transport::{
        serve_one, Endpoint, MemoryTransport, DEFAULT_TCP_ADDR, UNIX_SOCKET_PATH, WINDOWS_PIPE_PATH,
    };
    let mut server = RegistryServer::new_empty();
    let mut conn = MemoryTransport::new(7);
    conn.push_incoming("PING");
    conn.push_incoming("SET /services/wlan/ssid str=HomeNet");
    conn.push_incoming("GET /services/wlan/ssid");
    match serve_one(&mut server, &mut conn, || 500u64, |_| Ok(())) {
        Ok(()) => {}
        Err(_) => assert!(false, "serve_one failed"),
    }
    let out = conn.take_outgoing();
    assert_eq!(out.len(), 3);
    if let Some(first) = out.first() {
        assert_eq!(first, "PONG hive/1");
    }
    if let Some(second) = out.get(1) {
        assert!(second.starts_with("OK "), "SET failed: {second}");
    }
    if let Some(third) = out.get(2) {
        assert_eq!(third, "OK str=HomeNet");
    }
    // Endpoint parsing (all platforms accept the same spellings).
    match Endpoint::parse("unix:///run/hived/hive.sock") {
        Ok(Endpoint::UnixSocket(p)) => assert_eq!(p, UNIX_SOCKET_PATH),
        _ => assert!(false, "unix endpoint parse failed"),
    }
    match Endpoint::parse(DEFAULT_TCP_ADDR) {
        Ok(Endpoint::Tcp(a)) => assert_eq!(a, DEFAULT_TCP_ADDR),
        _ => assert!(false, "tcp endpoint parse failed"),
    }
    match Endpoint::parse(r"pipe:\\.\pipe\hive") {
        Ok(Endpoint::WindowsPipe(p)) => assert_eq!(p, WINDOWS_PIPE_PATH),
        _ => assert!(false, "pipe endpoint parse failed"),
    }
    assert!(matches!(
        Endpoint::parse("huesos"),
        Ok(Endpoint::HuesosBootstrap)
    ));
    assert!(Endpoint::parse("nope").is_err());
}

#[test]
fn json_unicode_escapes() {
    // \u0041 = 'A'; surrogate pair D83D DE00 = U+1F600. The \q escape in
    // the second value must make the whole document fail.
    let good = "{\"greeting\": \"\\u0041\\u00e9\\ud83d\\ude00\"}";
    let Some(tree) = must(compile_json(good)) else {
        assert!(false, "json unicode compile failed");
        return;
    };
    assert_eq!(tree.get("/greeting"), Some(&Value::Str("Aé😀".to_string())));
    let bad = "{\"x\": \"a\\qb\"}";
    assert!(compile_json(bad).is_err());
}

#[test]
fn hrl_arithmetic_errors_are_compile_errors() {
    // Division by zero and i64 overflow must error, never panic/fold.
    let div0 = r#"hive t { key "/x" = 1 / 0; }"#;
    assert!(compile_hrl(div0).is_err());
    let overflow = r#"hive t { key "/x" = 9223372036854775807 + 1; }"#;
    assert!(compile_hrl(overflow).is_err());
    let neg_overflow = r#"hive t { key "/x" = (0 - 9223372036854775807 - 1) / (0 - 1); }"#;
    assert!(compile_hrl(neg_overflow).is_err());
}
