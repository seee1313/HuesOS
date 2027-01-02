//! Zero-allocation, bounds- and overflow-checked reader over mapped `.hcr` bytes.
//!
//! Used by `hive-core`, HuesOS `bootux`/`init`, ring-3 drivers, and Win64
//! `advapi32`: every lookup validates table offsets, `head_commit < commit_count`,
//! snapshot bounds, monotonic `first_value` runs, full `u32` `data_len` values,
//! and strict BFS child indices (`child_idx > parent && child_idx < node_count`).

use crate::format::{
    fnv1a, CommitEntry, CommitSig, Header, NodeEntry, ReadError, ValueEntry, COMMIT_SIZE,
    FLAG_SIGNED_COMMITS, HEADER_LEN, KIND_BOOL, KIND_BYTES, KIND_CAPS, KIND_ENCRYPTED,
    KIND_HANDLE_REF, KIND_INT, KIND_STRING, NODE_SIZE, NONE_U32, SIG_ENTRY_LEN, VALUE_SIZE,
};

/// Maximum nesting depth accepted by [`for_each_value`] and directory walks.
pub const MAX_WALK_DEPTH: usize = 64;
/// Maximum full path buffer size in bytes for [`for_each_value`].
pub const MAX_WALK_PATH: usize = 256;

/// Borrowed view of one value in a HEAD snapshot.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ValueView<'a> {
    pub kind: u8,
    pub flags: u8,
    pub data: &'a [u8],
    pub int_value: i64,
}

impl<'a> ValueView<'a> {
    pub fn as_str(&self) -> Result<&'a str, ReadError> {
        if self.kind != KIND_STRING && self.kind != KIND_HANDLE_REF && self.kind != KIND_CAPS {
            return Err(ReadError::TypeMismatch);
        }
        core::str::from_utf8(self.data).map_err(|_| ReadError::TypeMismatch)
    }

    pub fn as_int(&self) -> Result<i64, ReadError> {
        if self.kind != KIND_INT && self.kind != KIND_BOOL {
            return Err(ReadError::TypeMismatch);
        }
        Ok(self.int_value)
    }

    pub fn as_bool(&self) -> Result<bool, ReadError> {
        if self.kind != KIND_BOOL && self.kind != KIND_INT {
            return Err(ReadError::TypeMismatch);
        }
        Ok(self.int_value != 0)
    }

    pub fn as_bytes(&self) -> Result<&'a [u8], ReadError> {
        if self.kind != KIND_BYTES && self.kind != KIND_ENCRYPTED {
            return Err(ReadError::TypeMismatch);
        }
        Ok(self.data)
    }
}

/// Next path component of `rest`: skips `/` and `\` separators.
/// Returns `(component, remainder)` or `("", "")` when exhausted.
fn next_component(rest: &str) -> (&str, &str) {
    let trimmed = rest.trim_start_matches(['/', '\\']);
    if trimmed.is_empty() {
        return ("", "");
    }
    match trimmed.find(['/', '\\']) {
        Some(i) => (&trimmed[..i], &trimmed[i..]),
        None => (trimmed, ""),
    }
}

fn has_more(rest: &str) -> bool {
    !next_component(rest).0.is_empty()
}

/// Locate the trailing signature section of a signed image, if any.
///
/// When [`FLAG_SIGNED_COMMITS`] is set, the section is exactly
/// `commit_count * SIG_ENTRY_LEN` bytes at the very end of `data` and must
/// begin after the highest snapshot end in the commit table. Returns `None`
/// for unsigned images (the historical v1 layout, which tolerates trailing
/// bytes). Zero heap allocations; every arithmetic step is checked so hostile
/// input yields `Err` instead of a panic.
pub fn locate_signature_section<'a>(
    data: &'a [u8],
    header: &Header,
) -> Result<Option<&'a [u8]>, ReadError> {
    if header.flags & FLAG_SIGNED_COMMITS == 0 {
        return Ok(None);
    }
    let commit_count = header.commit_count as usize;
    let sig_len = commit_count
        .checked_mul(SIG_ENTRY_LEN)
        .ok_or(ReadError::OutOfBounds)?;
    let sig_off = data
        .len()
        .checked_sub(sig_len)
        .ok_or(ReadError::OutOfBounds)?;
    let table_entries = match commit_count.checked_mul(COMMIT_SIZE) {
        Some(v) => v,
        None => return Err(ReadError::OutOfBounds),
    };
    let table_end = match HEADER_LEN.checked_add(table_entries) {
        Some(v) => v,
        None => return Err(ReadError::OutOfBounds),
    };
    if sig_off < table_end {
        return Err(ReadError::CorruptGraph);
    }
    let mut max_end = table_end;
    for i in 0..commit_count {
        let rel = match i.checked_mul(COMMIT_SIZE) {
            Some(v) => v,
            None => return Err(ReadError::OutOfBounds),
        };
        let off = match HEADER_LEN.checked_add(rel) {
            Some(v) => v,
            None => return Err(ReadError::OutOfBounds),
        };
        let end = match off.checked_add(COMMIT_SIZE) {
            Some(v) => v,
            None => return Err(ReadError::OutOfBounds),
        };
        let bytes = match data.get(off..end) {
            Some(b) => b,
            None => return Err(ReadError::OutOfBounds),
        };
        let ce = CommitEntry::decode(bytes)?;
        let s_off = match usize::try_from(ce.snapshot_offset) {
            Ok(v) => v,
            Err(_) => return Err(ReadError::OutOfBounds),
        };
        let s_len = match usize::try_from(ce.snapshot_len) {
            Ok(v) => v,
            Err(_) => return Err(ReadError::OutOfBounds),
        };
        let s_end = match s_off.checked_add(s_len) {
            Some(v) => v,
            None => return Err(ReadError::OutOfBounds),
        };
        if s_end > data.len() {
            return Err(ReadError::OutOfBounds);
        }
        if s_end > max_end {
            max_end = s_end;
        }
    }
    if sig_off < max_end {
        return Err(ReadError::CorruptGraph);
    }
    Ok(Some(data.get(sig_off..).ok_or(ReadError::OutOfBounds)?))
}

/// A mapped `.hcr` image (file bytes or read-only `VMO`).
#[derive(Clone, Copy, Debug)]
pub struct HiveImage<'a> {
    header: Header,
    snapshot: &'a [u8],
    node_count: u32,
    value_count: u32,
    nodes_end: usize,
    sig_section: Option<&'a [u8]>,
}

impl<'a> HiveImage<'a> {
    /// Validate header, commit-table bounds, `head_commit < commit_count`,
    /// and HEAD snapshot table bounds. Zero heap allocations.
    pub fn new(data: &'a [u8]) -> Result<Self, ReadError> {
        let header = Header::decode(data)?;
        if header.commit_count == 0 {
            return Err(ReadError::NotFound);
        }
        if header.head_commit >= header.commit_count {
            return Err(ReadError::CorruptGraph);
        }
        let table_len = (header.commit_count as usize)
            .checked_mul(COMMIT_SIZE)
            .ok_or(ReadError::OutOfBounds)?;
        let table_end = HEADER_LEN
            .checked_add(table_len)
            .ok_or(ReadError::OutOfBounds)?;
        if data.len() < table_end {
            return Err(ReadError::OutOfBounds);
        }
        let head_off = HEADER_LEN
            .checked_add(
                (header.head_commit as usize)
                    .checked_mul(COMMIT_SIZE)
                    .ok_or(ReadError::OutOfBounds)?,
            )
            .ok_or(ReadError::OutOfBounds)?;
        let head_end = head_off
            .checked_add(COMMIT_SIZE)
            .ok_or(ReadError::OutOfBounds)?;
        let head_bytes = data.get(head_off..head_end).ok_or(ReadError::OutOfBounds)?;
        let entry = CommitEntry::decode(head_bytes)?;

        let s_off = usize::try_from(entry.snapshot_offset).map_err(|_| ReadError::OutOfBounds)?;
        let s_len = usize::try_from(entry.snapshot_len).map_err(|_| ReadError::OutOfBounds)?;
        let s_end = s_off.checked_add(s_len).ok_or(ReadError::OutOfBounds)?;
        if s_off < table_end {
            return Err(ReadError::CorruptGraph);
        }
        let snapshot = data.get(s_off..s_end).ok_or(ReadError::OutOfBounds)?;

        let nodes_end = (entry.node_count as usize)
            .checked_mul(NODE_SIZE)
            .ok_or(ReadError::OutOfBounds)?;
        let values_len = (entry.value_count as usize)
            .checked_mul(VALUE_SIZE)
            .ok_or(ReadError::OutOfBounds)?;
        let values_end = nodes_end
            .checked_add(values_len)
            .ok_or(ReadError::OutOfBounds)?;
        if snapshot.len() < values_end {
            return Err(ReadError::OutOfBounds);
        }

        let sig_section = locate_signature_section(data, &header)?;

        Ok(Self {
            header,
            snapshot,
            node_count: entry.node_count,
            value_count: entry.value_count,
            nodes_end,
            sig_section,
        })
    }

    pub fn header(&self) -> &Header {
        &self.header
    }

    /// Trailing signature section bytes, when [`FLAG_SIGNED_COMMITS`] is set.
    pub fn signature_section(&self) -> Option<&'a [u8]> {
        self.sig_section
    }

    /// Number of signature entries in the trailing section (0 when unsigned).
    pub fn sig_count(&self) -> u32 {
        match self.sig_section {
            Some(section) => (section.len() / SIG_ENTRY_LEN) as u32,
            None => 0,
        }
    }

    /// Decode the `idx`-th commit signature from the trailing section.
    ///
    /// Returns [`ReadError::NotFound`] for unsigned images and
    /// [`ReadError::OutOfBounds`] when `idx` is past the section.
    pub fn commit_sig(&self, idx: u32) -> Result<CommitSig, ReadError> {
        let section = self.sig_section.ok_or(ReadError::NotFound)?;
        let start = (idx as usize)
            .checked_mul(SIG_ENTRY_LEN)
            .ok_or(ReadError::OutOfBounds)?;
        let end = start
            .checked_add(SIG_ENTRY_LEN)
            .ok_or(ReadError::OutOfBounds)?;
        let bytes = section.get(start..end).ok_or(ReadError::OutOfBounds)?;
        CommitSig::decode(bytes)
    }

    pub fn generation(&self) -> u64 {
        self.header.generation
    }

    pub fn node_count(&self) -> u32 {
        self.node_count
    }

    pub fn value_count(&self) -> u32 {
        self.value_count
    }

    pub fn node(&self, idx: u32) -> Result<NodeEntry, ReadError> {
        if idx >= self.node_count {
            return Err(ReadError::OutOfBounds);
        }
        let off = (idx as usize)
            .checked_mul(NODE_SIZE)
            .ok_or(ReadError::OutOfBounds)?;
        let end = off.checked_add(NODE_SIZE).ok_or(ReadError::OutOfBounds)?;
        let bytes = self.snapshot.get(off..end).ok_or(ReadError::OutOfBounds)?;
        NodeEntry::decode(bytes)
    }

    pub fn value(&self, idx: u32) -> Result<ValueEntry, ReadError> {
        if idx >= self.value_count {
            return Err(ReadError::OutOfBounds);
        }
        let rel = (idx as usize)
            .checked_mul(VALUE_SIZE)
            .ok_or(ReadError::OutOfBounds)?;
        let off = self
            .nodes_end
            .checked_add(rel)
            .ok_or(ReadError::OutOfBounds)?;
        let end = off.checked_add(VALUE_SIZE).ok_or(ReadError::OutOfBounds)?;
        let bytes = self.snapshot.get(off..end).ok_or(ReadError::OutOfBounds)?;
        ValueEntry::decode(bytes)
    }

    pub fn pool_bytes(&self, off: u32, len: u32) -> Result<&'a [u8], ReadError> {
        let start = off as usize;
        let end = start
            .checked_add(len as usize)
            .ok_or(ReadError::OutOfBounds)?;
        self.snapshot.get(start..end).ok_or(ReadError::OutOfBounds)
    }

    pub fn pool_str(&self, off: u32, len: u32) -> Result<&'a str, ReadError> {
        core::str::from_utf8(self.pool_bytes(off, len)?).map_err(|_| ReadError::TypeMismatch)
    }

    pub fn node_name_bytes(&self, idx: u32) -> Result<&'a [u8], ReadError> {
        let n = self.node(idx)?;
        self.pool_bytes(n.name_offset, u32::from(n.name_len))
    }

    pub fn value_name_bytes(&self, ve: &ValueEntry) -> Result<&'a [u8], ReadError> {
        self.pool_bytes(ve.name_offset, u32::from(ve.name_len))
    }

    /// Borrowed value view for a decoded [`ValueEntry`].
    pub fn value_view(&self, ve: &ValueEntry) -> Result<ValueView<'a>, ReadError> {
        let data = match ve.kind {
            KIND_INT | KIND_BOOL => &[][..],
            KIND_STRING | KIND_BYTES | KIND_HANDLE_REF | KIND_CAPS | KIND_ENCRYPTED => {
                self.pool_bytes(ve.data_offset, ve.data_len)?
            }
            _ => return Err(ReadError::TypeMismatch),
        };
        Ok(ValueView {
            kind: ve.kind,
            flags: ve.flags,
            data,
            int_value: ve.int_value,
        })
    }

    /// Value run `[start, end)` owned by node `idx`. Rejects out-of-order
    /// or out-of-bounds `first_value` entries.
    pub fn value_range(&self, idx: u32) -> Result<(u32, u32), ReadError> {
        let node = self.node(idx)?;
        if node.first_value == NONE_U32 {
            return Ok((NONE_U32, NONE_U32));
        }
        if node.first_value > self.value_count {
            return Err(ReadError::CorruptGraph);
        }
        let mut end = self.value_count;
        let mut ni = idx.checked_add(1).ok_or(ReadError::OutOfBounds)?;
        while ni < self.node_count {
            let n = self.node(ni)?;
            if n.first_value != NONE_U32 {
                if n.first_value > self.value_count {
                    return Err(ReadError::CorruptGraph);
                }
                end = n.first_value;
                break;
            }
            ni = ni.checked_add(1).ok_or(ReadError::OutOfBounds)?;
        }
        if end < node.first_value {
            return Err(ReadError::CorruptGraph);
        }
        Ok((node.first_value, end))
    }

    /// Find child directory `name` under `parent` (exact byte match).
    pub fn child_dir_bytes(&self, parent: u32, name: &[u8]) -> Result<u32, ReadError> {
        let node = self.node(parent)?;
        if node.first_child == NONE_U32 {
            return Err(ReadError::NotFound);
        }
        let want = fnv1a(name);
        for i in 0..node.child_count {
            let child_idx = node
                .first_child
                .checked_add(i)
                .ok_or(ReadError::CorruptGraph)?;
            if child_idx <= parent || child_idx >= self.node_count {
                return Err(ReadError::CorruptGraph);
            }
            let child = self.node(child_idx)?;
            if child.key_hash == want
                && self.pool_bytes(child.name_offset, u32::from(child.name_len))? == name
            {
                return Ok(child_idx);
            }
        }
        Err(ReadError::NotFound)
    }

    /// Find child directory `name` under `parent` (ASCII case-insensitive,
    /// used by Win32 registry redirection).
    pub fn child_dir_ignore_ascii_case(&self, parent: u32, name: &[u8]) -> Result<u32, ReadError> {
        let node = self.node(parent)?;
        if node.first_child == NONE_U32 {
            return Err(ReadError::NotFound);
        }
        for i in 0..node.child_count {
            let child_idx = node
                .first_child
                .checked_add(i)
                .ok_or(ReadError::CorruptGraph)?;
            if child_idx <= parent || child_idx >= self.node_count {
                return Err(ReadError::CorruptGraph);
            }
            let child = self.node(child_idx)?;
            if self
                .pool_bytes(child.name_offset, u32::from(child.name_len))?
                .eq_ignore_ascii_case(name)
            {
                return Ok(child_idx);
            }
        }
        Err(ReadError::NotFound)
    }

    /// Find value `name` on `node_idx` (exact byte match).
    pub fn find_value_bytes(&self, node_idx: u32, name: &[u8]) -> Result<ValueEntry, ReadError> {
        let (start, end) = self.value_range(node_idx)?;
        if start == NONE_U32 {
            return Err(ReadError::NotFound);
        }
        let want = fnv1a(name);
        for vi in start..end {
            let ve = self.value(vi)?;
            if ve.key_hash == want
                && self.pool_bytes(ve.name_offset, u32::from(ve.name_len))? == name
            {
                return Ok(ve);
            }
        }
        Err(ReadError::NotFound)
    }

    /// Find value `name` on `node_idx` (ASCII case-insensitive).
    pub fn find_value_ignore_ascii_case(
        &self,
        node_idx: u32,
        name: &[u8],
    ) -> Result<ValueEntry, ReadError> {
        let (start, end) = self.value_range(node_idx)?;
        if start == NONE_U32 {
            return Err(ReadError::NotFound);
        }
        for vi in start..end {
            let ve = self.value(vi)?;
            if self
                .pool_bytes(ve.name_offset, u32::from(ve.name_len))?
                .eq_ignore_ascii_case(name)
            {
                return Ok(ve);
            }
        }
        Err(ReadError::NotFound)
    }

    /// Resolve a directory `path` to its node index (`0` = root for `""`/`"/"`).
    pub fn resolve_dir(&self, path: &str) -> Result<u32, ReadError> {
        let mut cur: u32 = 0;
        let mut rest = path;
        let mut depth: usize = 0;
        loop {
            let (comp, next) = next_component(rest);
            if comp.is_empty() {
                // Ensure root exists on empty-node snapshots.
                let _ = self.node(cur)?;
                return Ok(cur);
            }
            if depth >= MAX_WALK_DEPTH {
                return Err(ReadError::CorruptGraph);
            }
            cur = self.child_dir_bytes(cur, comp.as_bytes())?;
            rest = next;
            depth += 1;
        }
    }

    /// Zero-heap lookup: resolve `path` to `(ValueEntry, owner_node)`.
    pub fn lookup(&self, path: &str) -> Result<(ValueEntry, u32), ReadError> {
        let (first, _) = next_component(path);
        if first.is_empty() {
            return Err(ReadError::NotFound);
        }
        let mut cur: u32 = 0;
        let mut rest = path;
        let mut depth: usize = 0;
        loop {
            let (comp, next) = next_component(rest);
            if comp.is_empty() {
                return Err(ReadError::NotFound);
            }
            if depth >= MAX_WALK_DEPTH {
                return Err(ReadError::CorruptGraph);
            }
            if !has_more(next) {
                let ve = self.find_value_bytes(cur, comp.as_bytes())?;
                return Ok((ve, cur));
            }
            cur = self.child_dir_bytes(cur, comp.as_bytes())?;
            rest = next;
            depth += 1;
        }
    }

    /// Zero-heap borrowed lookup returning a [`ValueView`].
    pub fn get_view(&self, path: &str) -> Result<ValueView<'a>, ReadError> {
        let (ve, _) = self.lookup(path)?;
        self.value_view(&ve)
    }

    /// Zero-heap borrowed string lookup (uses full `u32` `data_len`).
    pub fn get_str(&self, path: &str) -> Result<&'a str, ReadError> {
        self.get_view(path)?.as_str()
    }

    /// Zero-heap int/bool lookup.
    pub fn get_int(&self, path: &str) -> Result<i64, ReadError> {
        self.get_view(path)?.as_int()
    }

    /// Zero-heap bytes/encrypted lookup.
    pub fn get_bytes(&self, path: &str) -> Result<&'a [u8], ReadError> {
        self.get_view(path)?.as_bytes()
    }

    /// Whether a directory exists at `path`.
    pub fn is_dir(&self, path: &str) -> bool {
        self.resolve_dir(path).is_ok()
    }

    /// Invoke `f` for every child directory name and value name at `path`
    /// without allocating.
    pub fn for_each_child<F: FnMut(&'a str)>(&self, path: &str, mut f: F) -> Result<(), ReadError> {
        let cur = self.resolve_dir(path)?;
        let node = self.node(cur)?;
        if node.first_child != NONE_U32 {
            for i in 0..node.child_count {
                let child_idx = node
                    .first_child
                    .checked_add(i)
                    .ok_or(ReadError::CorruptGraph)?;
                if child_idx <= cur || child_idx >= self.node_count {
                    return Err(ReadError::CorruptGraph);
                }
                let child = self.node(child_idx)?;
                f(self.pool_str(child.name_offset, u32::from(child.name_len))?);
            }
        }
        let (start, end) = self.value_range(cur)?;
        if start != NONE_U32 {
            for vi in start..end {
                let ve = self.value(vi)?;
                f(self.pool_str(ve.name_offset, u32::from(ve.name_len))?);
            }
        }
        Ok(())
    }

    /// Walk every value in the HEAD snapshot without allocating.
    ///
    /// Paths longer than `MAX_WALK_PATH` bytes are skipped (never truncated
    /// into a colliding path!). Returns `Err` if snapshot structure is invalid.
    pub fn for_each_value<F: FnMut(&[u8], ValueView<'a>)>(
        &self,
        mut f: F,
    ) -> Result<(), ReadError> {
        if self.node_count == 0 {
            return Ok(());
        }
        let mut path = [0u8; MAX_WALK_PATH];
        self.walk_node(0, &mut path, 0, 0, &mut f)
    }

    fn walk_node<F: FnMut(&[u8], ValueView<'a>)>(
        &self,
        idx: u32,
        path: &mut [u8; MAX_WALK_PATH],
        path_len: usize,
        depth: usize,
        f: &mut F,
    ) -> Result<(), ReadError> {
        if depth > MAX_WALK_DEPTH {
            return Err(ReadError::CorruptGraph);
        }
        let (start, end) = self.value_range(idx)?;
        if start != NONE_U32 {
            for vi in start..end {
                let ve = self.value(vi)?;
                let vname = self.value_name_bytes(&ve)?;
                if let Some(full_len) = append_path_segment(path, path_len, vname) {
                    let view = self.value_view(&ve)?;
                    f(&path[..full_len], view);
                }
            }
        }
        let node = self.node(idx)?;
        if node.first_child != NONE_U32 {
            for i in 0..node.child_count {
                let child_idx = node
                    .first_child
                    .checked_add(i)
                    .ok_or(ReadError::CorruptGraph)?;
                if child_idx <= idx || child_idx >= self.node_count {
                    return Err(ReadError::CorruptGraph);
                }
                let cname = self.node_name_bytes(child_idx)?;
                if let Some(next_len) = append_path_segment(path, path_len, cname) {
                    self.walk_node(child_idx, path, next_len, depth + 1, f)?;
                }
            }
        }
        Ok(())
    }
}

/// Append `/<seg>` onto `buf[..cur]`, returning the new length or `None` if
/// it would overflow `MAX_WALK_PATH` (never silently truncates).
fn append_path_segment(buf: &mut [u8; MAX_WALK_PATH], cur: usize, seg: &[u8]) -> Option<usize> {
    let need = cur.checked_add(1)?.checked_add(seg.len())?;
    if need > MAX_WALK_PATH {
        return None;
    }
    buf[cur] = b'/';
    buf[cur + 1..need].copy_from_slice(seg);
    Some(need)
}

/// Convenience zero-allocation walker matching the `bootux` callback signature.
pub fn for_each_value<'a, F: FnMut(&[u8], ValueView<'a>)>(
    image: &'a [u8],
    f: F,
) -> Result<(), ReadError> {
    HiveImage::new(image)?.for_each_value(f)
}
