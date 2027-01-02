//! `hive-reader` — zero-allocation, dependency-free `.hcr` v1 reader.
//!
//! Designed to be embedded anywhere without `std` or `alloc`: HuesOS boot
//! (`huesos-bootux`, `init`), ring-3 drivers, Win64 `advapi32.dll`, and
//! `hive-core`.

#![no_std]
#![forbid(unsafe_code)]

pub mod format;
pub mod image;

pub use format::{
    fnv1a, CommitEntry, CommitSig, Header, NodeEntry, ReadError, ValueEntry, COMMIT_SIZE,
    FLAG_COMMIT_GRAPH, FLAG_ENCRYPTED, FLAG_SIGNED_COMMITS, HASH_LEN, HEADER_LEN, KEY_LEN,
    KIND_BOOL, KIND_BYTES, KIND_CAPS, KIND_ENCRYPTED, KIND_HANDLE_REF, KIND_INT, KIND_STRING,
    MAGIC, NODE_ENCRYPTED, NODE_HAS_CAPS, NODE_IS_DIR, NODE_SIZE, NONCE_LEN, NONE_U32,
    SIG_ENTRY_LEN, SIG_LEN, TAG_LEN, VALUE_ENCRYPTED, VALUE_SIZE, VERSION,
};
pub use image::{
    for_each_value, locate_signature_section, HiveImage, ValueView, MAX_WALK_DEPTH, MAX_WALK_PATH,
};

#[cfg(test)]
mod tests {
    use super::*;

    fn write_minimal_hcr(buf: &mut [u8], head_commit: u32, commit_count: u32) -> usize {
        // 1 root node, 1 string value "hello"="world"
        let snap_off = HEADER_LEN + (commit_count as usize) * COMMIT_SIZE;
        let nodes_end = NODE_SIZE;
        let vals_end = nodes_end + VALUE_SIZE;
        let name_off = vals_end as u32;
        let data_off = name_off + 5;
        let snap_len = (data_off + 5) as usize;

        let hdr = Header {
            version: VERSION,
            flags: FLAG_COMMIT_GRAPH,
            node_count: 1,
            value_count: 1,
            commit_count,
            head_commit,
            generation: 1,
            timestamp: 0,
            merkle_root: [0u8; HASH_LEN],
        };
        let mut hbuf = [0u8; HEADER_LEN];
        hdr.encode(&mut hbuf);
        buf[..HEADER_LEN].copy_from_slice(&hbuf);

        let ce = CommitEntry {
            hash: [1u8; HASH_LEN],
            parent_hash: [0u8; HASH_LEN],
            merkle_root: [0u8; HASH_LEN],
            timestamp: 0,
            snapshot_offset: snap_off as u64,
            snapshot_len: snap_len as u64,
            node_count: 1,
            value_count: 1,
        };
        let mut cbuf = [0u8; COMMIT_SIZE];
        ce.encode(&mut cbuf);
        buf[HEADER_LEN..HEADER_LEN + COMMIT_SIZE].copy_from_slice(&cbuf);

        let root = NodeEntry {
            key_hash: fnv1a(b""),
            name_offset: name_off,
            name_len: 0,
            flags: 0,
            first_value: 0,
            first_child: NONE_U32,
            child_count: 0,
            parent: NONE_U32,
            data_offset: 0,
            data_len: 0,
        };
        let mut nbuf = [0u8; NODE_SIZE];
        root.encode(&mut nbuf);
        buf[snap_off..snap_off + NODE_SIZE].copy_from_slice(&nbuf);

        let val = ValueEntry {
            name_offset: name_off,
            name_len: 5,
            kind: KIND_STRING,
            flags: 0,
            data_offset: data_off,
            data_len: 5,
            int_value: 0,
            key_hash: fnv1a(b"hello"),
        };
        let mut vbuf = [0u8; VALUE_SIZE];
        val.encode(&mut vbuf);
        buf[snap_off + NODE_SIZE..snap_off + NODE_SIZE + VALUE_SIZE].copy_from_slice(&vbuf);

        buf[snap_off + name_off as usize..snap_off + name_off as usize + 5]
            .copy_from_slice(b"hello");
        buf[snap_off + data_off as usize..snap_off + data_off as usize + 5]
            .copy_from_slice(b"world");
        snap_off + snap_len
    }

    #[test]
    fn rejects_bad_head_commit_and_overflow() {
        let mut buf = [0u8; 512];
        let len = write_minimal_hcr(&mut buf, 1, 1);
        assert_eq!(
            HiveImage::new(&buf[..len]).err(),
            Some(ReadError::CorruptGraph)
        );

        let len = write_minimal_hcr(&mut buf, 0, 0);
        assert_eq!(HiveImage::new(&buf[..len]).err(), Some(ReadError::NotFound));

        // Corrupt snapshot_offset to cause overflow on offset + len.
        let mut buf2 = [0u8; 512];
        let len2 = write_minimal_hcr(&mut buf2, 0, 1);
        buf2[HEADER_LEN + 104..HEADER_LEN + 112].copy_from_slice(&u64::MAX.to_le_bytes());
        assert_eq!(
            HiveImage::new(&buf2[..len2]).err(),
            Some(ReadError::OutOfBounds)
        );

        // Corrupt child_count / first_child to cause u32 overflow.
        let mut buf3 = [0u8; 512];
        let len3 = write_minimal_hcr(&mut buf3, 0, 1);
        let snap_off = HEADER_LEN + COMMIT_SIZE;
        buf3[snap_off + 20..snap_off + 24].copy_from_slice(&(u32::MAX - 1).to_le_bytes());
        buf3[snap_off + 24..snap_off + 28].copy_from_slice(&5u32.to_le_bytes());
        let img = HiveImage::new(&buf3[..len3]);
        assert!(img.is_ok());
        if let Ok(i) = img {
            assert_eq!(i.child_dir_bytes(0, b"x"), Err(ReadError::CorruptGraph));
        }
    }

    #[test]
    fn reads_valid_snapshot_and_case_insensitive() {
        let mut buf = [0u8; 512];
        let len = write_minimal_hcr(&mut buf, 0, 1);
        let img = HiveImage::new(&buf[..len]);
        assert!(img.is_ok(), "valid snapshot rejected");
        if let Ok(img) = img {
            assert_eq!(img.get_str("/hello"), Ok("world"));
            assert!(img.find_value_ignore_ascii_case(0, b"HELLO").is_ok());
            let mut seen = false;
            let res = img.for_each_value(|path, view| {
                if path == b"/hello" && view.as_str() == Ok("world") {
                    seen = true;
                }
            });
            assert_eq!(res, Ok(()));
            assert!(seen);
        }
    }

    #[test]
    fn rejects_snapshot_overlapping_commit_table() {
        let mut buf = [0u8; 512];
        let len = write_minimal_hcr(&mut buf, 0, 1);
        buf[HEADER_LEN + 104..HEADER_LEN + 112].copy_from_slice(&(HEADER_LEN as u64).to_le_bytes());
        assert_eq!(
            HiveImage::new(&buf[..len]).err(),
            Some(ReadError::CorruptGraph)
        );
    }

    #[test]
    fn rejects_bad_header_len_and_truncation() {
        let mut buf = [0u8; 512];
        let len = write_minimal_hcr(&mut buf, 0, 1);
        buf[16..20].copy_from_slice(&64u32.to_le_bytes());
        assert_eq!(
            HiveImage::new(&buf[..len]).err(),
            Some(ReadError::CorruptGraph)
        );
        assert_eq!(HiveImage::new(&buf[..10]).err(), Some(ReadError::BadMagic));
    }
}
