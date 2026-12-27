//! End-to-end tests for `hive-host` (`atomic_write`, `read_line_bounded`,
//! live TCP daemon, `WATCH`, DAG rollback + restart, `0o600` Unix socket,
//! and rollback-on-persist-failure).

use std::fs;
use std::io::{BufRead, BufReader, Cursor, Write};
use std::net::{TcpListener, TcpStream};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use hive_core::server::MAX_LINE_BYTES;
use hive_core::HiveFile;
use hive_host::{atomic_write, read_line_bounded, serve_tcp_listener, LineRead, SharedDaemon};

fn unique_tmp_dir(tag: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let dir = std::env::temp_dir().join(format!(
        "hive-host-test-{tag}-{}-{nanos}",
        std::process::id()
    ));
    let _ = fs::create_dir_all(&dir);
    dir
}

fn send_cmd(stream: &mut TcpStream, reader: &mut BufReader<TcpStream>, cmd: &str) -> String {
    let _ = stream.write_all(cmd.as_bytes());
    let _ = stream.write_all(b"\n");
    let _ = stream.flush();
    let mut line = String::new();
    let _ = reader.read_line(&mut line);
    line.trim_end_matches(&['\r', '\n'][..]).to_string()
}

fn send_multiline(
    stream: &mut TcpStream,
    reader: &mut BufReader<TcpStream>,
    cmd: &str,
) -> Vec<String> {
    let _ = stream.write_all(cmd.as_bytes());
    let _ = stream.write_all(b"\n");
    let _ = stream.flush();
    let mut out = Vec::new();
    loop {
        let mut line = String::new();
        let n = reader.read_line(&mut line).unwrap_or(0);
        if n == 0 {
            break;
        }
        let s = line.trim_end_matches(&['\r', '\n'][..]).to_string();
        out.push(s.clone());
        if s == "END" {
            break;
        }
    }
    out
}

#[test]
fn atomic_write_replaces_cleanly_without_leftover_tmp() {
    let dir = unique_tmp_dir("atomic");
    let path = dir.join("test.hcr");
    assert!(atomic_write(&path, b"first").is_ok());
    assert!(atomic_write(&path, b"second-payload").is_ok());
    assert_eq!(
        fs::read(&path).ok().as_deref(),
        Some(&b"second-payload"[..])
    );
    let entries: Vec<String> = fs::read_dir(&dir)
        .map(|rd| {
            rd.filter_map(|e| e.ok())
                .filter_map(|e| e.file_name().into_string().ok())
                .collect()
        })
        .unwrap_or_default();
    assert_eq!(entries, vec!["test.hcr"]);
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn read_line_bounded_rejects_oversize_and_drains() {
    let huge = format!("{}\nPING\n", "x".repeat(MAX_LINE_BYTES + 200));
    let mut cur = Cursor::new(huge.into_bytes());
    assert_eq!(
        read_line_bounded(&mut cur, MAX_LINE_BYTES).ok(),
        Some(LineRead::TooLong)
    );
    assert_eq!(
        read_line_bounded(&mut cur, MAX_LINE_BYTES).ok(),
        Some(LineRead::Line("PING".to_string()))
    );
    assert_eq!(
        read_line_bounded(&mut cur, MAX_LINE_BYTES).ok(),
        Some(LineRead::Eof)
    );
}

#[test]
fn tcp_daemon_dag_watch_framing_and_restart() {
    let dir = unique_tmp_dir("tcp");
    let hive_path = dir.join("live.hcr");
    let listener = match TcpListener::bind("127.0.0.1:0") {
        Ok(l) => l,
        Err(_) => {
            assert!(false, "bind failed");
            return;
        }
    };
    let addr = match listener.local_addr() {
        Ok(a) => a,
        Err(_) => {
            assert!(false, "local_addr failed");
            return;
        }
    };
    let state = Arc::new(Mutex::new(SharedDaemon::new(
        HiveFile::new(),
        hive_path.clone(),
    )));
    let shutdown = Arc::new(AtomicBool::new(false));
    let st = Arc::clone(&state);
    let sd = Arc::clone(&shutdown);
    let handle = thread::spawn(move || serve_tcp_listener(listener, st, sd));

    let Ok(mut c1) = TcpStream::connect(addr) else {
        assert!(false, "connect c1 failed");
        return;
    };
    let Ok(c1_read) = c1.try_clone() else {
        assert!(false, "clone c1 failed");
        return;
    };
    let mut r1 = BufReader::new(c1_read);

    let Ok(mut c2) = TcpStream::connect(addr) else {
        assert!(false, "connect c2 failed");
        return;
    };
    let Ok(c2_read) = c2.try_clone() else {
        assert!(false, "clone c2 failed");
        return;
    };
    let _ = c2_read.set_read_timeout(Some(Duration::from_secs(2)));
    let mut r2 = BufReader::new(c2_read);

    assert_eq!(send_cmd(&mut c1, &mut r1, "PING"), "PONG hive/1");
    assert_eq!(send_cmd(&mut c2, &mut r2, "WATCH /svc"), "OK watching");

    let s1 = send_cmd(&mut c1, &mut r1, r"SET /svc/msg str=hello\nworld");
    assert!(s1.starts_with("OK "), "{s1}");
    let h1 = s1.trim_start_matches("OK ").to_string();

    // Watcher c2 receives the escaped single-line CHANGED notification.
    let mut note = String::new();
    let _ = r2.read_line(&mut note);
    assert_eq!(
        note.trim_end_matches(&['\r', '\n'][..]),
        r"CHANGED /svc/msg str=hello\nworld"
    );

    let s2 = send_cmd(&mut c1, &mut r1, "SET /svc/ch int=11");
    assert!(s2.starts_with("OK "), "{s2}");
    let h2 = s2.trim_start_matches("OK ").to_string();

    // Rollback to h1, then commit a sibling branch h3 -> valid DAG on disk!
    assert_eq!(
        send_cmd(&mut c1, &mut r1, &format!("ROLLBACK {h1}")),
        format!("OK {h1}")
    );
    let s3 = send_cmd(&mut c1, &mut r1, "SET /svc/ch int=36");
    assert!(s3.starts_with("OK "), "{s3}");
    let h3 = s3.trim_start_matches("OK ").to_string();
    assert_ne!(h2, h3);

    // LOG and DIFF end with END.
    let log_lines = send_multiline(&mut c1, &mut r1, "LOG");
    assert_eq!(log_lines.last().map(|s| s.as_str()), Some("END"));
    assert_eq!(log_lines.len(), 4); // 3 commits + END

    let diff_lines = send_multiline(&mut c1, &mut r1, &format!("DIFF {h2} {h3}"));
    assert_eq!(diff_lines.last().map(|s| s.as_str()), Some("END"));
    assert!(diff_lines
        .iter()
        .any(|l| l.contains("/svc/ch int=11 -> int=36")));

    // Oversize line returns ERR line-too-long without disconnecting!
    let huge = format!("GET /{}", "a".repeat(MAX_LINE_BYTES + 32));
    assert_eq!(send_cmd(&mut c1, &mut r1, &huge), "ERR line-too-long");
    assert_eq!(
        send_cmd(&mut c1, &mut r1, "GET /svc/msg"),
        r"OK str=hello\nworld"
    );

    drop(c1);
    drop(c2);
    shutdown.store(true, Ordering::Relaxed);
    let _ = handle.join();

    // Reload from disk and verify DAG persisted cleanly.
    let raw = match fs::read(&hive_path) {
        Ok(b) => b,
        Err(_) => {
            assert!(false, "read persisted hive failed");
            return;
        }
    };
    let reloaded = match HiveFile::from_bytes(&raw) {
        Ok(f) => f,
        Err(e) => {
            assert!(false, "reloaded DAG invalid: {e}");
            return;
        }
    };
    assert_eq!(reloaded.commits.len(), 3);
    assert_eq!(reloaded.head, 2);
    assert_eq!(
        reloaded
            .head_tree()
            .ok()
            .and_then(|t| t.get("/svc/ch").cloned()),
        Some(hive_core::Value::Int(36))
    );
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn failed_persist_rolls_back_daemon_state() {
    let dir = unique_tmp_dir("fail-persist");
    // Using a directory path as hive_path makes `fs::rename` fail deterministically!
    let mut daemon = SharedDaemon::new(HiveFile::new(), dir.clone());
    let resp = daemon.handle_request(1, "SET /k str=should_not_persist");
    assert_eq!(resp, "ERR persist-failed");
    assert_eq!(daemon.handle_request(1, "HEAD"), "ERR no-commits");
    assert_eq!(daemon.handle_request(1, "GET /k"), "ERR not-found");
    let _ = fs::remove_dir_all(&dir);
}

#[cfg(unix)]
#[test]
fn unix_socket_uses_0600_permissions() {
    use std::os::unix::fs::PermissionsExt;
    use std::os::unix::net::UnixStream;

    let dir = unique_tmp_dir("unix");
    let sock = dir.join("hived.sock");
    let hive_path = dir.join("u.hcr");
    let state = Arc::new(Mutex::new(SharedDaemon::new(HiveFile::new(), hive_path)));
    let shutdown = Arc::new(AtomicBool::new(false));
    let sock_c = sock.clone();
    let sd = Arc::clone(&shutdown);
    let handle = thread::spawn(move || hive_host::serve_unix_path(&sock_c, state, sd));

    for _ in 0..50 {
        if sock.exists() {
            break;
        }
        thread::sleep(Duration::from_millis(10));
    }
    let meta = match fs::metadata(&sock) {
        Ok(m) => m,
        Err(_) => {
            assert!(false, "socket missing");
            return;
        }
    };
    assert_eq!(meta.permissions().mode() & 0o777, 0o600);

    let Ok(mut s) = UnixStream::connect(&sock) else {
        assert!(false, "unix connect failed");
        return;
    };
    let _ = s.write_all(b"PING\n");
    let _ = s.flush();
    let mut r = BufReader::new(s);
    let mut line = String::new();
    let _ = r.read_line(&mut line);
    assert_eq!(line.trim(), "PONG hive/1");

    shutdown.store(true, Ordering::Relaxed);
    let _ = handle.join();
    let _ = fs::remove_dir_all(&dir);
}
