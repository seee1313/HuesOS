//! Integration tests for `hive-core`.
//!
//! Avoids `.unwrap()`/`.expect()`/`panic!` to match HuesOS safety conventions.

use hive_core::format::{COMMIT_SIZE, HEADER_LEN};
use hive_core::hrl::compile_hrl;
use hive_core::json::compile_json;
use hive_core::server::{RegistryServer, MAX_LINE_BYTES};
use hive_core::transport::{serve_one, MemoryTransport};
use hive_core::tree::TreeNode;
use hive_core::{hex, HiveError, HiveFile, HiveImage, Value};

fn sample_tree() -> TreeNode {
    let mut t = TreeNode::new("");
    t.set("/services/wlan/ssid", Value::Str("HomeNet".to_string()));
    t.set("/services/wlan/channel", Value::Int(6));
    t.set("/services/wlan/enabled", Value::Bool(true));
    t.set("/a/name", Value::Str("A".to_string()));
    t.set("/a/b/name", Value::Str("B".to_string()));
    t
}

#[test]
fn dag_rollback_then_commit_roundtrips_and_verifies() {
    let mut f = HiveFile::new();
    let h1 = f.commit(sample_tree(), 10, "genesis");

    let mut t2 = sample_tree();
    t2.set("/services/wlan/channel", Value::Int(11));
    let h2 = f.commit(t2, 20, "branch-a");

    // Roll back to genesis and commit a sibling branch!
    assert_eq!(f.rollback(&h1), Ok(()));
    let mut t3 = sample_tree();
    t3.set("/services/wlan/channel", Value::Int(36));
    let h3 = f.commit(t3, 30, "branch-b");

    assert_ne!(h2, h3);
    assert_eq!(f.commits.len(), 3);
    assert_eq!(f.commits[2].parent_hash, h1);
    assert_eq!(f.head, 2);

    // Serialize + reload MUST verify DAG and preserve HEAD=h3!
    let bytes = f.to_bytes();
    let Ok(f2) = HiveFile::from_bytes(&bytes) else {
        assert!(false, "DAG roundtrip failed");
        return;
    };
    assert_eq!(f2.head, 2);
    assert_eq!(f2.commits.len(), 3);
    assert_eq!(f2.commits[2].parent_hash, h1);
    assert_eq!(f2.commits[1].parent_hash, h1);
    match f2.head_tree() {
        Ok(t) => assert_eq!(t.get("/services/wlan/channel"), Some(&Value::Int(36))),
        Err(_) => assert!(false, "head_tree failed"),
    }
    // log_from_head walks h3 -> h1 (skips sibling h2).
    let branch_log: Vec<[u8; 32]> = f2.log_from_head().iter().map(|c| c.hash).collect();
    assert_eq!(branch_log, vec![h3, h1]);
}

#[test]
fn rejects_corrupt_dag_and_forward_parent() {
    let mut f = HiveFile::new();
    let h1 = f.commit(sample_tree(), 10, "c1");
    let mut t2 = sample_tree();
    t2.set("/services/wlan/channel", Value::Int(11));
    let _h2 = f.commit(t2, 20, "c2");

    // Flip parent_hash of commit 1 to bogus bytes -> CorruptGraph.
    let mut bad_parent = f.to_bytes();
    bad_parent[HEADER_LEN + COMMIT_SIZE + 32] ^= 0xAA;
    assert!(HiveFile::from_bytes(&bad_parent).is_err());

    // Flip head_commit in header past commit_count -> CorruptGraph.
    let mut bad_head = f.to_bytes();
    bad_head[32..36].copy_from_slice(&5u32.to_le_bytes());
    assert_eq!(
        HiveFile::from_bytes(&bad_head).err(),
        Some(HiveError::CorruptGraph)
    );
    assert!(HiveImage::new(&bad_head).is_err());

    // Flip header merkle_root -> mismatch with HEAD commit.
    let mut bad_merkle = f.to_bytes();
    bad_merkle[56] ^= 1;
    assert_eq!(
        HiveFile::from_bytes(&bad_merkle).err(),
        Some(HiveError::CorruptGraph)
    );

    // Genesis commit with non-zero parent -> CorruptGraph.
    let mut bad_root = f.to_bytes();
    bad_root[HEADER_LEN + 32] ^= 1;
    assert_eq!(
        HiveFile::from_bytes(&bad_root).err(),
        Some(HiveError::CorruptGraph)
    );
    let _ = h1;
}

#[test]
fn merkle_covers_empty_dirs_caps_and_encrypted() {
    let mut t1 = TreeNode::new("");
    t1.set("/a/b", Value::Str("1".to_string()));
    let mut t2 = t1.clone();
    t2.ensure_dir("empty");
    assert_ne!(t1.merkle_root(), t2.merkle_root());

    let mut t3 = t1.clone();
    t3.ensure_dir("a").encrypted = true;
    assert_ne!(t1.merkle_root(), t3.merkle_root());

    let mut t4 = t1.clone();
    t4.ensure_dir("a").caps = Some("@caps(Resource:ioport:96:1:excl)".to_string());
    assert_ne!(t1.merkle_root(), t4.merkle_root());
}

#[test]
fn large_string_over_64k_does_not_truncate() {
    let big = "Z".repeat(70_000);
    let mut t = TreeNode::new("");
    t.set("/blob/text", Value::Str(big.clone()));
    let bytes = hive_core::write_hcr(&t, 1);
    let Ok(img) = HiveImage::new(&bytes) else {
        assert!(false, "HiveImage::new failed");
        return;
    };
    assert_eq!(img.get_str("/blob/text").ok(), Some(big.as_str()));
}

#[test]
fn server_hardened_framing_and_watch_boundaries() {
    let mut srv = RegistryServer::new_empty();
    // Escaped newlines round-trip cleanly on a single wire line.
    let set = srv.handle_line(1, r"SET /msg/text str=line1\nline2\r\\ok", 10);
    assert!(set.starts_with("OK "), "{set}");
    let got = srv.handle_line(1, "GET /msg/text", 11);
    assert_eq!(got, r"OK str=line1\nline2\r\\ok");
    // Unrecognized escape or raw embedded newline rejected.
    assert_eq!(
        srv.handle_line(1, "GET /msg/text\nPING", 12),
        "ERR bad-request"
    );
    assert_eq!(
        srv.handle_line(1, r"SET /msg/bad str=oops\q", 12),
        "ERR bad-value"
    );

    // Oversize line rejected.
    let huge = format!("GET /{}", "a".repeat(MAX_LINE_BYTES + 10));
    assert_eq!(srv.handle_line(1, &huge, 13), "ERR line-too-long");

    // LOG and DIFF end with explicit END marker.
    let log = srv.handle_line(1, "LOG", 14);
    assert!(log.ends_with("\nEND"), "LOG missing END: {log}");
    let h1 = set.trim_start_matches("OK ").to_string();
    let diff = srv.handle_line(1, &format!("DIFF {h1} {h1}"), 15);
    assert_eq!(diff, "END");

    // WATCH prefix boundary: /services/wlan must NOT match /services/wlan2.
    assert_eq!(
        srv.handle_line(2, "WATCH /services/wlan", 16),
        "OK watching"
    );
    let _ = srv.handle_line(1, "SET /services/wlan2/x int=1", 17);
    assert!(srv.drain_notifications().is_empty());
    let _ = srv.handle_line(1, "SET /services/wlan/x int=2", 18);
    let notes = srv.drain_notifications();
    assert_eq!(notes.len(), 1);
    assert_eq!(notes[0].0, 2);
}

#[test]
fn serve_one_rolls_back_on_persist_failure() {
    let mut srv = RegistryServer::new_empty();
    let mut ok_io = MemoryTransport::with_lines(&["SET /k str=initial"]);
    assert_eq!(serve_one(&mut srv, 1, &mut ok_io, 1, |_| Ok(())), Ok(true));
    let head_before = match srv.hive.head_commit() {
        Some(c) => c.hash,
        None => {
            assert!(false, "expected initial commit");
            return;
        }
    };

    // Persist fails -> reply ERR persist-failed and state MUST roll back!
    let mut fail_io = MemoryTransport::with_lines(&["SET /k str=should_rollback"]);
    assert_eq!(
        serve_one(&mut srv, 1, &mut fail_io, 2, |_| Err(HiveError::Io(
            "disk full".into()
        ))),
        Ok(true)
    );
    assert_eq!(fail_io.outgoing, vec!["ERR persist-failed"]);
    assert_eq!(srv.hive.head_commit().map(|c| c.hash), Some(head_before));
    assert_eq!(srv.hive.commits.len(), 1);
    assert_eq!(
        srv.hive.head_tree().ok().and_then(|t| t.get("/k").cloned()),
        Some(Value::Str("initial".to_string()))
    );
    assert!(srv.drain_notifications().is_empty());

    // Invalid SET must NOT even invoke persist.
    let mut persist_called = false;
    let mut bad_io = MemoryTransport::with_lines(&["SET /k badtype=123"]);
    assert_eq!(
        serve_one(&mut srv, 1, &mut bad_io, 3, |_| {
            persist_called = true;
            Ok(())
        }),
        Ok(true)
    );
    assert!(!persist_called);
    assert_eq!(bad_io.outgoing, vec!["ERR bad-value"]);
    let _ = hex(&head_before);
}

#[test]
fn hrl_linear_ownership_branches_shadowing_and_ret_type() {
    // Move inside one branch only -> ownership error!
    let asym_if = r#"
        hive t {
            key "/x" = let h = handle(DeviceLease, "d0") in
                if true then h else "nope";
        }
    "#;
    assert!(compile_hrl(asym_if).is_err());

    // Move in BOTH branches -> valid!
    let sym_if = r#"
        hive t {
            key "/x" = let h = handle(DeviceLease, "d0") in
                if true then concat(h, "") else concat(h, "");
        }
    "#;
    assert!(compile_hrl(sym_if).is_ok());

    // Shadowing an unconsumed linear handle leaks it -> ownership error!
    let shadow_leak = r#"
        hive t {
            key "/x" = let h = handle(DeviceLease, "d0") in
                let h = 1 in h;
        }
    "#;
    assert!(compile_hrl(shadow_leak).is_err());

    // Declared return type mismatch -> type error!
    let bad_ret = r#"
        fn bad() -> Int = "not an int";
        hive t { key "/x" = bad(); }
    "#;
    assert!(compile_hrl(bad_ret).is_err());
}

#[test]
fn json_rejects_excessive_nesting() {
    let deep = format!("{}{}", "[".repeat(80), "]".repeat(80));
    assert!(compile_json(&deep).is_err());
}

// ---------------------------------------------------------------------------
// Signed commit graph: trailing signature section (FLAG_SIGNED_COMMITS).
// ---------------------------------------------------------------------------

use hive_core::format::{
    CommitSig, FLAG_COMMIT_GRAPH, FLAG_SIGNED_COMMITS, SIG_ENTRY_LEN, SIG_LEN,
};

fn dummy_sigs(count: usize) -> Vec<CommitSig> {
    let mut sigs = Vec::with_capacity(count);
    for i in 0..count {
        let mut signature = [0u8; SIG_LEN];
        signature[0] = i as u8;
        signature[SIG_LEN - 1] = (i as u8).wrapping_add(1);
        sigs.push(CommitSig {
            key_id: i as u64 + 1,
            signature,
        });
    }
    sigs
}

#[test]
fn unsigned_image_stays_plain_v1() {
    let mut f = HiveFile::new();
    f.commit(sample_tree(), 10, "genesis");
    let mut t2 = sample_tree();
    t2.set("/services/wlan/channel", Value::Int(11));
    f.commit(t2, 20, "second");
    let bytes = f.to_bytes();
    let snap_total: usize = f.commits.iter().map(|c| c.snapshot.len()).sum();
    // No signature section: exactly the historical v1 layout.
    assert_eq!(bytes.len(), HEADER_LEN + 2 * COMMIT_SIZE + snap_total);
    let Ok(img) = HiveImage::new(&bytes) else {
        assert!(false, "unsigned image failed to parse");
        return;
    };
    assert_eq!(img.header().flags & FLAG_SIGNED_COMMITS, 0);
    assert_eq!(img.header().flags & FLAG_COMMIT_GRAPH, FLAG_COMMIT_GRAPH);
    assert_eq!(img.sig_count(), 0);
    assert!(img.signature_section().is_none());
    let Ok(g) = HiveFile::from_bytes(&bytes) else {
        assert!(false, "unsigned reload failed");
        return;
    };
    assert!(g.signatures().is_none());
}

#[test]
fn signed_image_roundtrips_signature_section() {
    let mut f = HiveFile::new();
    f.commit(sample_tree(), 10, "genesis");
    let mut t2 = sample_tree();
    t2.set("/services/wlan/channel", Value::Int(11));
    f.commit(t2, 20, "second");
    let sigs = dummy_sigs(2);
    assert_eq!(f.attach_signatures(sigs.clone()), Ok(()));
    let bytes = f.to_bytes();
    let Ok(img) = HiveImage::new(&bytes) else {
        assert!(false, "signed image failed to parse");
        return;
    };
    assert_ne!(img.header().flags & FLAG_SIGNED_COMMITS, 0);
    assert_eq!(img.sig_count(), 2);
    match img.signature_section() {
        Some(section) => assert_eq!(section.len(), 2 * SIG_ENTRY_LEN),
        None => assert!(false, "signature section missing"),
    }
    let Ok(s0) = img.commit_sig(0) else {
        assert!(false, "commit_sig(0) failed");
        return;
    };
    assert_eq!(s0, sigs[0]);
    assert!(img.commit_sig(2).is_err());

    let Ok(g) = HiveFile::from_bytes(&bytes) else {
        assert!(false, "signed reload failed");
        return;
    };
    match g.signatures() {
        Some(list) => {
            assert_eq!(list.len(), 2);
            for (a, b) in list.iter().zip(sigs.iter()) {
                assert_eq!(a, b);
            }
        }
        None => assert!(false, "signatures lost on reload"),
    }
    // Re-serializing the loaded signed file reproduces the same bytes.
    assert_eq!(g.to_bytes(), bytes);
}

#[test]
fn attach_signatures_requires_one_per_commit() {
    let mut f = HiveFile::new();
    f.commit(sample_tree(), 10, "genesis");
    f.commit(sample_tree(), 20, "second");
    assert_eq!(
        f.attach_signatures(dummy_sigs(1)),
        Err(HiveError::CorruptGraph)
    );
    assert!(f.signatures().is_none());
    assert_eq!(
        f.attach_signatures(dummy_sigs(3)),
        Err(HiveError::CorruptGraph)
    );
    assert!(f.signatures().is_none());
}

#[test]
fn commit_and_checkpoint_restore_clear_signatures() {
    let mut f = HiveFile::new();
    let h1 = f.commit(sample_tree(), 10, "genesis");
    assert_eq!(f.attach_signatures(dummy_sigs(1)), Ok(()));
    let cp = f.checkpoint();
    f.commit(sample_tree(), 20, "second");
    // A new commit invalidates the attached section until re-signed.
    assert!(f.signatures().is_none());
    assert_eq!(f.attach_signatures(dummy_sigs(2)), Ok(()));
    // Rollback moves HEAD but keeps the commit list: signatures survive.
    assert_eq!(f.rollback(&h1), Ok(()));
    assert!(f.signatures().is_some());
    // Restoring a checkpoint truncates the commit list: signatures are void.
    f.restore_checkpoint(cp);
    assert!(f.signatures().is_none());
    assert_eq!(f.commits.len(), 1);
}

#[test]
fn signed_image_rejects_truncated_or_tampered_section() {
    let mut f = HiveFile::new();
    f.commit(sample_tree(), 10, "genesis");
    f.commit(sample_tree(), 20, "second");
    assert_eq!(f.attach_signatures(dummy_sigs(2)), Ok(()));
    let bytes = f.to_bytes();

    let mut truncated = bytes.clone();
    truncated.pop();
    assert!(HiveFile::from_bytes(&truncated).is_err());

    let mut short_section = bytes.clone();
    short_section.truncate(short_section.len() - SIG_ENTRY_LEN);
    assert!(HiveFile::from_bytes(&short_section).is_err());

    // Tampering a snapshot byte keeps the DAG check authoritative even when
    // the (opaque) signature section is intact.
    let mut tampered = bytes.clone();
    let snap_off = HEADER_LEN + 2 * COMMIT_SIZE;
    if snap_off < tampered.len() {
        tampered[snap_off] ^= 0x01;
    }
    assert!(HiveFile::from_bytes(&tampered).is_err());
}

#[test]
fn empty_signed_hive_roundtrips() {
    let mut f = HiveFile::new();
    assert_eq!(f.attach_signatures(Vec::new()), Ok(()));
    let bytes = f.to_bytes();
    assert_eq!(bytes.len(), HEADER_LEN);
    let Ok(g) = HiveFile::from_bytes(&bytes) else {
        assert!(false, "empty signed hive failed to reload");
        return;
    };
    match g.signatures() {
        Some(list) => assert_eq!(list.len(), 0),
        None => assert!(false, "empty signature section lost"),
    }
    assert_eq!(g.to_bytes(), bytes);
}
