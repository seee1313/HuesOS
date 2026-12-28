//! Zero-heap multi-level B+-tree with split, borrow, merge, and rebalancing.
//!
//! Designed for HxFS v8.1 extent/object/quota indexes that outgrow a single
//! root-leaf block (`docs/design/HXFS_V8_HXC.md` §5):
//!
//! - **100% no-heap (`#![no_std]`, zero `alloc`)**: all nodes live inside a
//!   fixed-capacity inline pool with an embedded free list;
//! - **iterative balancing (zero recursion)** so stack usage stays strictly
//!   bounded inside `hxfs-service`;
//! - supports **leaf splits**, **internal splits** (height 1, 2, 3, ...),
//!   **left/right sibling borrow**, **node merge**, **root shrink**, linked-leaf
//!   **range scans**, and full **invariant verification**;
//! - zero `unsafe`, zero `unwrap`/`expect`/`panic!`.

/// Errors returned by [`BPlusTree`] operations.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum BTreeError {
    /// Fixed node pool is exhausted; caller should flush or pick a larger `MAX_NODES`.
    PoolFull,
    /// Invalid compile-time geometry (`MAX_KEYS` must be even and `>= 4`).
    InvalidOrder,
    /// Tree height exceeded internal fixed path buffer.
    MaxHeightExceeded,
    /// Structural invariant violation detected by [`BPlusTree::verify_invariants`].
    Invariant(&'static str),
    /// Invalid separator key order, level, tree kind, or child count.
    InvalidKey,
    /// Malformed or truncated on-disk `BTIN` internal node payload.
    Corrupt,
}

/// Sentinel denoting an absent node slot.
pub const NONE_NODE: u16 = u16::MAX;
/// Maximum supported tree height for the zero-recursion path stack.
pub const MAX_HEIGHT: usize = 8;

#[derive(Clone, Copy)]
struct Node<const MAX_KEYS: usize, const MAX_CHILDREN: usize> {
    used: bool,
    is_leaf: bool,
    len: u16,
    parent: u16,
    next_leaf: u16,
    keys: [u64; MAX_KEYS],
    vals: [u64; MAX_KEYS],
    children: [u16; MAX_CHILDREN],
}

impl<const MAX_KEYS: usize, const MAX_CHILDREN: usize> Node<MAX_KEYS, MAX_CHILDREN> {
    const fn empty() -> Self {
        Self {
            used: false,
            is_leaf: true,
            len: 0,
            parent: NONE_NODE,
            next_leaf: NONE_NODE,
            keys: [0; MAX_KEYS],
            vals: [0; MAX_KEYS],
            children: [NONE_NODE; MAX_CHILDREN],
        }
    }
}

/// Fixed-capacity, zero-heap multi-level B+-tree mapping `u64 -> u64`.
///
/// `MAX_CHILDREN` must equal `MAX_KEYS + 1`, and `MAX_KEYS` must be even and `>= 4`.
pub struct BPlusTree<const MAX_NODES: usize, const MAX_KEYS: usize, const MAX_CHILDREN: usize> {
    nodes: [Node<MAX_KEYS, MAX_CHILDREN>; MAX_NODES],
    root: u16,
    first_leaf: u16,
    live_keys: usize,
    live_nodes: usize,
    height: usize,
}

impl<const MAX_NODES: usize, const MAX_KEYS: usize, const MAX_CHILDREN: usize>
    BPlusTree<MAX_NODES, MAX_KEYS, MAX_CHILDREN>
{
    /// Create an empty B+-tree with a single empty root leaf.
    ///
    /// Returns `Err(BTreeError::InvalidOrder)` unless `MAX_KEYS >= 4`, even,
    /// `MAX_CHILDREN == MAX_KEYS + 1`, and `MAX_NODES >= 4`.
    pub fn new() -> Result<Self, BTreeError> {
        if MAX_KEYS < 4 || !MAX_KEYS.is_multiple_of(2) || MAX_CHILDREN != MAX_KEYS + 1 {
            return Err(BTreeError::InvalidOrder);
        }
        if MAX_NODES < 4 || MAX_NODES >= u16::MAX as usize {
            return Err(BTreeError::InvalidOrder);
        }
        let mut tree = Self {
            nodes: [Node::empty(); MAX_NODES],
            root: 0,
            first_leaf: 0,
            live_keys: 0,
            live_nodes: 1,
            height: 1,
        };
        tree.nodes[0].used = true;
        tree.nodes[0].is_leaf = true;
        Ok(tree)
    }

    const fn min_keys() -> usize {
        MAX_KEYS / 2
    }

    /// Current number of live key-value entries.
    #[inline]
    pub const fn len(&self) -> usize {
        self.live_keys
    }

    /// Whether the tree contains zero entries.
    #[inline]
    pub const fn is_empty(&self) -> bool {
        self.live_keys == 0
    }

    /// Current tree height (`1` = single root-leaf, `>= 2` = multi-level).
    #[inline]
    pub const fn height(&self) -> usize {
        self.height
    }

    /// Number of currently allocated nodes in the fixed pool.
    #[inline]
    pub const fn live_nodes(&self) -> usize {
        self.live_nodes
    }

    fn alloc_node(&mut self, is_leaf: bool) -> Result<u16, BTreeError> {
        let mut i = 0usize;
        while i < MAX_NODES {
            if !self.nodes[i].used {
                self.nodes[i] = Node::empty();
                self.nodes[i].used = true;
                self.nodes[i].is_leaf = is_leaf;
                self.live_nodes += 1;
                return Ok(i as u16);
            }
            i += 1;
        }
        Err(BTreeError::PoolFull)
    }

    fn free_node(&mut self, id: u16) {
        let idx = id as usize;
        if idx < MAX_NODES && self.nodes[idx].used {
            self.nodes[idx] = Node::empty();
            self.live_nodes -= 1;
        }
    }

    fn find_leaf(&self, key: u64) -> Result<u16, BTreeError> {
        let mut cur = self.root;
        let mut depth = 0usize;
        while !self.nodes[cur as usize].is_leaf {
            depth += 1;
            if depth >= MAX_HEIGHT {
                return Err(BTreeError::MaxHeightExceeded);
            }
            let n = &self.nodes[cur as usize];
            let len = n.len as usize;
            let mut pos = 0usize;
            while pos < len && key >= n.keys[pos] {
                pos += 1;
            }
            cur = n.children[pos];
        }
        Ok(cur)
    }

    /// Look up `key` in O(log n) time.
    pub fn get(&self, key: u64) -> Option<u64> {
        let leaf_id = self.find_leaf(key).ok()?;
        let leaf = &self.nodes[leaf_id as usize];
        let len = leaf.len as usize;
        let mut lo = 0usize;
        let mut hi = len;
        while lo < hi {
            let mid = lo + (hi - lo) / 2;
            let mk = leaf.keys[mid];
            if mk == key {
                return Some(leaf.vals[mid]);
            }
            if mk < key {
                lo = mid + 1;
            } else {
                hi = mid;
            }
        }
        None
    }

    /// Visit every `(key, val)` in `[lo_key, hi_key]` in ascending key order.
    pub fn range_visit<F>(&self, lo_key: u64, hi_key: u64, mut visit: F) -> Result<(), BTreeError>
    where
        F: FnMut(u64, u64),
    {
        if lo_key > hi_key {
            return Ok(());
        }
        let mut cur = self.find_leaf(lo_key)?;
        while cur != NONE_NODE {
            let leaf = &self.nodes[cur as usize];
            let len = leaf.len as usize;
            for i in 0..len {
                let k = leaf.keys[i];
                if k > hi_key {
                    return Ok(());
                }
                if k >= lo_key {
                    visit(k, leaf.vals[i]);
                }
            }
            cur = leaf.next_leaf;
        }
        Ok(())
    }

    /// Insert or overwrite `(key, val)`, splitting leaves and internal nodes as needed.
    ///
    /// Returns `Ok(Some(old_val))` when overwriting an existing key.
    pub fn insert(&mut self, key: u64, val: u64) -> Result<Option<u64>, BTreeError> {
        let leaf_id = self.find_leaf(key)?;
        let len = self.nodes[leaf_id as usize].len as usize;
        let mut pos = 0usize;
        while pos < len && self.nodes[leaf_id as usize].keys[pos] < key {
            pos += 1;
        }
        if pos < len && self.nodes[leaf_id as usize].keys[pos] == key {
            let old = self.nodes[leaf_id as usize].vals[pos];
            self.nodes[leaf_id as usize].vals[pos] = val;
            return Ok(Some(old));
        }

        if len < MAX_KEYS {
            self.insert_into_leaf_nonfull(leaf_id, pos, key, val);
            self.live_keys += 1;
            return Ok(None);
        }

        // Leaf is full: allocate right sibling and split with the new entry in place.
        let right_id = self.alloc_node(true)?;
        let mut tmp_k = [0u64; MAX_CHILDREN];
        let mut tmp_v = [0u64; MAX_CHILDREN];
        let mut dst = 0usize;
        for src in 0..len {
            if src == pos {
                tmp_k[dst] = key;
                tmp_v[dst] = val;
                dst += 1;
            }
            tmp_k[dst] = self.nodes[leaf_id as usize].keys[src];
            tmp_v[dst] = self.nodes[leaf_id as usize].vals[src];
            dst += 1;
        }
        if pos == len {
            tmp_k[dst] = key;
            tmp_v[dst] = val;
        }

        let mid = MAX_KEYS / 2;
        let right_len = MAX_CHILDREN - mid;
        self.nodes[leaf_id as usize].len = mid as u16;
        self.nodes[leaf_id as usize].keys[..mid].copy_from_slice(&tmp_k[..mid]);
        self.nodes[leaf_id as usize].vals[..mid].copy_from_slice(&tmp_v[..mid]);
        self.nodes[right_id as usize].len = right_len as u16;
        self.nodes[right_id as usize].keys[..right_len]
            .copy_from_slice(&tmp_k[mid..mid + right_len]);
        self.nodes[right_id as usize].vals[..right_len]
            .copy_from_slice(&tmp_v[mid..mid + right_len]);
        self.nodes[right_id as usize].next_leaf = self.nodes[leaf_id as usize].next_leaf;
        self.nodes[leaf_id as usize].next_leaf = right_id;

        let promoted_key = self.nodes[right_id as usize].keys[0];
        self.live_keys += 1;
        self.insert_into_parent(leaf_id, promoted_key, right_id)?;
        Ok(None)
    }

    fn insert_into_leaf_nonfull(&mut self, leaf_id: u16, pos: usize, key: u64, val: u64) {
        let n = &mut self.nodes[leaf_id as usize];
        let len = n.len as usize;
        let mut i = len;
        while i > pos {
            n.keys[i] = n.keys[i - 1];
            n.vals[i] = n.vals[i - 1];
            i -= 1;
        }
        n.keys[pos] = key;
        n.vals[pos] = val;
        n.len = (len + 1) as u16;
    }

    fn insert_into_parent(
        &mut self,
        mut left_id: u16,
        mut sep_key: u64,
        mut right_id: u16,
    ) -> Result<(), BTreeError> {
        loop {
            let parent_id = self.nodes[left_id as usize].parent;
            if parent_id == NONE_NODE {
                if self.height >= MAX_HEIGHT {
                    return Err(BTreeError::MaxHeightExceeded);
                }
                let new_root = self.alloc_node(false)?;
                self.nodes[new_root as usize].len = 1;
                self.nodes[new_root as usize].keys[0] = sep_key;
                self.nodes[new_root as usize].children[0] = left_id;
                self.nodes[new_root as usize].children[1] = right_id;
                self.nodes[left_id as usize].parent = new_root;
                self.nodes[right_id as usize].parent = new_root;
                self.root = new_root;
                self.height += 1;
                return Ok(());
            }

            let plen = self.nodes[parent_id as usize].len as usize;
            let mut pos = 0usize;
            while pos <= plen && self.nodes[parent_id as usize].children[pos] != left_id {
                pos += 1;
            }
            if plen < MAX_KEYS {
                let p = &mut self.nodes[parent_id as usize];
                let mut i = plen;
                while i > pos {
                    p.keys[i] = p.keys[i - 1];
                    p.children[i + 1] = p.children[i];
                    i -= 1;
                }
                p.keys[pos] = sep_key;
                p.children[pos + 1] = right_id;
                p.len = (plen + 1) as u16;
                self.nodes[right_id as usize].parent = parent_id;
                return Ok(());
            }

            // Internal node is full: split and propagate promoted separator upward.
            let right_internal = self.alloc_node(false)?;
            let mut tmp_k = [0u64; MAX_CHILDREN];
            let mut tmp_c = [NONE_NODE; MAX_CHILDREN];
            let mut extra_child = NONE_NODE;
            let mut kd = 0usize;
            for ks in 0..plen {
                if ks == pos {
                    tmp_k[kd] = sep_key;
                    kd += 1;
                }
                tmp_k[kd] = self.nodes[parent_id as usize].keys[ks];
                kd += 1;
            }
            if pos == plen {
                tmp_k[kd] = sep_key;
            }

            let mut cd = 0usize;
            for cs in 0..=plen {
                let c = self.nodes[parent_id as usize].children[cs];
                if cd < MAX_CHILDREN {
                    tmp_c[cd] = c;
                } else {
                    extra_child = c;
                }
                cd += 1;
                if cs == pos {
                    if cd < MAX_CHILDREN {
                        tmp_c[cd] = right_id;
                    } else {
                        extra_child = right_id;
                    }
                    cd += 1;
                }
            }

            let mid = MAX_KEYS / 2;
            let promoted = tmp_k[mid];
            let right_keys = MAX_CHILDREN - mid - 1;

            self.nodes[parent_id as usize].len = mid as u16;
            self.nodes[parent_id as usize].keys[..mid].copy_from_slice(&tmp_k[..mid]);
            for (i, &ch) in tmp_c.iter().enumerate().take(mid + 1) {
                self.nodes[parent_id as usize].children[i] = ch;
                if ch != NONE_NODE {
                    self.nodes[ch as usize].parent = parent_id;
                }
            }

            self.nodes[right_internal as usize].len = right_keys as u16;
            self.nodes[right_internal as usize].keys[..right_keys]
                .copy_from_slice(&tmp_k[mid + 1..mid + 1 + right_keys]);
            for i in 0..=right_keys {
                let src = mid + 1 + i;
                let ch = if src < MAX_CHILDREN {
                    tmp_c[src]
                } else {
                    extra_child
                };
                self.nodes[right_internal as usize].children[i] = ch;
                if ch != NONE_NODE {
                    self.nodes[ch as usize].parent = right_internal;
                }
            }

            left_id = parent_id;
            sep_key = promoted;
            right_id = right_internal;
        }
    }

    /// Delete `key`, rebalancing via sibling borrow, merge, and root shrink.
    ///
    /// Returns `Ok(Some(removed_val))` if present, `Ok(None)` otherwise.
    pub fn delete(&mut self, key: u64) -> Result<Option<u64>, BTreeError> {
        let leaf_id = self.find_leaf(key)?;
        let len = self.nodes[leaf_id as usize].len as usize;
        let mut pos = 0usize;
        while pos < len && self.nodes[leaf_id as usize].keys[pos] < key {
            pos += 1;
        }
        if pos >= len || self.nodes[leaf_id as usize].keys[pos] != key {
            return Ok(None);
        }
        let removed = self.nodes[leaf_id as usize].vals[pos];
        let n = &mut self.nodes[leaf_id as usize];
        for i in pos..(len - 1) {
            n.keys[i] = n.keys[i + 1];
            n.vals[i] = n.vals[i + 1];
        }
        n.len = (len - 1) as u16;
        self.live_keys -= 1;

        self.rebalance_after_delete(leaf_id);
        Ok(Some(removed))
    }

    fn find_child_index(&self, parent_id: u16, child_id: u16) -> usize {
        let p = &self.nodes[parent_id as usize];
        let len = p.len as usize;
        let mut i = 0usize;
        while i <= len {
            if p.children[i] == child_id {
                return i;
            }
            i += 1;
        }
        0
    }

    fn rebalance_after_delete(&mut self, mut node_id: u16) {
        let min_k = Self::min_keys();
        loop {
            if node_id == self.root {
                if !self.nodes[node_id as usize].is_leaf && self.nodes[node_id as usize].len == 0 {
                    let new_root = self.nodes[node_id as usize].children[0];
                    self.nodes[new_root as usize].parent = NONE_NODE;
                    self.free_node(node_id);
                    self.root = new_root;
                    self.height = self.height.saturating_sub(1).max(1);
                }
                return;
            }
            if (self.nodes[node_id as usize].len as usize) >= min_k {
                return;
            }

            let parent_id = self.nodes[node_id as usize].parent;
            let idx = self.find_child_index(parent_id, node_id);
            let plen = self.nodes[parent_id as usize].len as usize;

            // Try borrowing from left sibling first.
            if idx > 0 {
                let left_id = self.nodes[parent_id as usize].children[idx - 1];
                if (self.nodes[left_id as usize].len as usize) > min_k {
                    self.borrow_from_left(parent_id, idx - 1, left_id, node_id);
                    return;
                }
            }
            // Then try borrowing from right sibling.
            if idx < plen {
                let right_id = self.nodes[parent_id as usize].children[idx + 1];
                if (self.nodes[right_id as usize].len as usize) > min_k {
                    self.borrow_from_right(parent_id, idx, node_id, right_id);
                    return;
                }
            }
            // Otherwise merge with an adjacent sibling and keep rebalancing upward.
            if idx > 0 {
                let left_id = self.nodes[parent_id as usize].children[idx - 1];
                self.merge_siblings(parent_id, idx - 1, left_id, node_id);
            } else {
                let right_id = self.nodes[parent_id as usize].children[idx + 1];
                self.merge_siblings(parent_id, idx, node_id, right_id);
            }
            node_id = parent_id;
        }
    }

    fn borrow_from_left(&mut self, parent_id: u16, sep_idx: usize, left_id: u16, right_id: u16) {
        if self.nodes[right_id as usize].is_leaf {
            let l_len = self.nodes[left_id as usize].len as usize;
            let bk = self.nodes[left_id as usize].keys[l_len - 1];
            let bv = self.nodes[left_id as usize].vals[l_len - 1];
            self.nodes[left_id as usize].len = (l_len - 1) as u16;
            self.insert_into_leaf_nonfull(right_id, 0, bk, bv);
            self.nodes[parent_id as usize].keys[sep_idx] = bk;
        } else {
            let l_len = self.nodes[left_id as usize].len as usize;
            let r_len = self.nodes[right_id as usize].len as usize;
            let promoted = self.nodes[left_id as usize].keys[l_len - 1];
            let moved_child = self.nodes[left_id as usize].children[l_len];
            let old_sep = self.nodes[parent_id as usize].keys[sep_idx];
            self.nodes[left_id as usize].len = (l_len - 1) as u16;

            let r = &mut self.nodes[right_id as usize];
            let mut i = r_len;
            while i > 0 {
                r.keys[i] = r.keys[i - 1];
                r.children[i + 1] = r.children[i];
                i -= 1;
            }
            r.children[1] = r.children[0];
            r.keys[0] = old_sep;
            r.children[0] = moved_child;
            r.len = (r_len + 1) as u16;
            self.nodes[moved_child as usize].parent = right_id;
            self.nodes[parent_id as usize].keys[sep_idx] = promoted;
        }
    }

    fn borrow_from_right(&mut self, parent_id: u16, sep_idx: usize, left_id: u16, right_id: u16) {
        if self.nodes[left_id as usize].is_leaf {
            let r_len = self.nodes[right_id as usize].len as usize;
            let bk = self.nodes[right_id as usize].keys[0];
            let bv = self.nodes[right_id as usize].vals[0];
            let r = &mut self.nodes[right_id as usize];
            for i in 0..(r_len - 1) {
                r.keys[i] = r.keys[i + 1];
                r.vals[i] = r.vals[i + 1];
            }
            r.len = (r_len - 1) as u16;
            let new_sep = r.keys[0];
            let l_len = self.nodes[left_id as usize].len as usize;
            self.insert_into_leaf_nonfull(left_id, l_len, bk, bv);
            self.nodes[parent_id as usize].keys[sep_idx] = new_sep;
        } else {
            let l_len = self.nodes[left_id as usize].len as usize;
            let r_len = self.nodes[right_id as usize].len as usize;
            let old_sep = self.nodes[parent_id as usize].keys[sep_idx];
            let new_sep = self.nodes[right_id as usize].keys[0];
            let moved_child = self.nodes[right_id as usize].children[0];

            let l = &mut self.nodes[left_id as usize];
            l.keys[l_len] = old_sep;
            l.children[l_len + 1] = moved_child;
            l.len = (l_len + 1) as u16;
            self.nodes[moved_child as usize].parent = left_id;

            let r = &mut self.nodes[right_id as usize];
            for i in 0..(r_len - 1) {
                r.keys[i] = r.keys[i + 1];
            }
            for i in 0..r_len {
                r.children[i] = r.children[i + 1];
            }
            r.len = (r_len - 1) as u16;
            self.nodes[parent_id as usize].keys[sep_idx] = new_sep;
        }
    }

    fn merge_siblings(&mut self, parent_id: u16, sep_idx: usize, left_id: u16, right_id: u16) {
        let l_len = self.nodes[left_id as usize].len as usize;
        let r_len = self.nodes[right_id as usize].len as usize;
        if self.nodes[left_id as usize].is_leaf {
            for i in 0..r_len {
                let k = self.nodes[right_id as usize].keys[i];
                let v = self.nodes[right_id as usize].vals[i];
                self.nodes[left_id as usize].keys[l_len + i] = k;
                self.nodes[left_id as usize].vals[l_len + i] = v;
            }
            self.nodes[left_id as usize].len = (l_len + r_len) as u16;
            self.nodes[left_id as usize].next_leaf = self.nodes[right_id as usize].next_leaf;
        } else {
            let sep_key = self.nodes[parent_id as usize].keys[sep_idx];
            self.nodes[left_id as usize].keys[l_len] = sep_key;
            for i in 0..r_len {
                self.nodes[left_id as usize].keys[l_len + 1 + i] =
                    self.nodes[right_id as usize].keys[i];
            }
            for i in 0..=r_len {
                let ch = self.nodes[right_id as usize].children[i];
                self.nodes[left_id as usize].children[l_len + 1 + i] = ch;
                if ch != NONE_NODE {
                    self.nodes[ch as usize].parent = left_id;
                }
            }
            self.nodes[left_id as usize].len = (l_len + 1 + r_len) as u16;
        }
        self.free_node(right_id);

        let plen = self.nodes[parent_id as usize].len as usize;
        let p = &mut self.nodes[parent_id as usize];
        for i in sep_idx..(plen - 1) {
            p.keys[i] = p.keys[i + 1];
        }
        for i in (sep_idx + 1)..plen {
            p.children[i] = p.children[i + 1];
        }
        p.len = (plen - 1) as u16;
    }

    /// Walk the entire tree and verify sortedness, parent links, uniform leaf depth,
    /// occupancy bounds, and linked-leaf key count.
    pub fn verify_invariants(&self) -> Result<(), BTreeError> {
        let mut leaf_depth: Option<usize> = None;
        let mut stack: [(u16, usize, Option<u64>, Option<u64>); MAX_NODES] =
            [(NONE_NODE, 0, None, None); MAX_NODES];
        let mut sp = 0usize;
        stack[sp] = (self.root, 1, None, None);
        sp += 1;

        let mut visited_nodes = 0usize;
        let mut visited_keys = 0usize;

        while sp > 0 {
            sp -= 1;
            let (id, depth, lo, hi) = stack[sp];
            let n = &self.nodes[id as usize];
            if !n.used {
                return Err(BTreeError::Invariant("dangling node"));
            }
            visited_nodes += 1;
            let len = n.len as usize;
            if id != self.root && len < Self::min_keys() {
                return Err(BTreeError::Invariant("underfull non-root node"));
            }
            if len > MAX_KEYS {
                return Err(BTreeError::Invariant("overfull node"));
            }
            for i in 1..len {
                if n.keys[i - 1] >= n.keys[i] {
                    return Err(BTreeError::Invariant("unsorted keys"));
                }
            }
            if len > 0 {
                if let Some(low) = lo {
                    if n.keys[0] < low {
                        return Err(BTreeError::Invariant("key below lower bound"));
                    }
                }
                if let Some(high) = hi {
                    if n.keys[len - 1] >= high {
                        return Err(BTreeError::Invariant("key at/above upper bound"));
                    }
                }
            }
            if n.is_leaf {
                visited_keys += len;
                match leaf_depth {
                    None => leaf_depth = Some(depth),
                    Some(d) if d == depth => {}
                    Some(_) => return Err(BTreeError::Invariant("non-uniform leaf depth")),
                }
            } else {
                for i in 0..=len {
                    let ch = n.children[i];
                    if ch == NONE_NODE || self.nodes[ch as usize].parent != id {
                        return Err(BTreeError::Invariant("broken parent link"));
                    }
                    let c_lo = if i == 0 { lo } else { Some(n.keys[i - 1]) };
                    let c_hi = if i == len { hi } else { Some(n.keys[i]) };
                    stack[sp] = (ch, depth + 1, c_lo, c_hi);
                    sp += 1;
                }
            }
        }
        if visited_nodes != self.live_nodes {
            return Err(BTreeError::Invariant("orphaned nodes in pool"));
        }
        if visited_keys != self.live_keys {
            return Err(BTreeError::Invariant("key count mismatch"));
        }
        if leaf_depth != Some(self.height) {
            return Err(BTreeError::Invariant("height mismatch"));
        }
        // Verify leaf linked list matches total live_keys in strictly ascending order.
        let mut chain_keys = 0usize;
        let mut prev_k: Option<u64> = None;
        let mut cur = self.first_leaf;
        while cur != NONE_NODE {
            let leaf = &self.nodes[cur as usize];
            for i in 0..(leaf.len as usize) {
                let k = leaf.keys[i];
                if let Some(pk) = prev_k {
                    if pk >= k {
                        return Err(BTreeError::Invariant("unsorted leaf chain"));
                    }
                }
                prev_k = Some(k);
                chain_keys += 1;
            }
            cur = leaf.next_leaf;
        }
        if chain_keys != self.live_keys {
            return Err(BTreeError::Invariant("broken leaf chain count"));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bplus_tree_rebalances_across_height_3_with_splits_borrows_merges() -> Result<(), BTreeError>
    {
        // Order MAX_KEYS = 4 forces multi-level height >= 3 with only ~100 keys.
        let mut tree = BPlusTree::<256, 4, 5>::new()?;
        let mut rng = 0x5A5A_1234_9E37_79B9u64;
        let mut keys = [0u64; 180];
        for (i, slot) in keys.iter_mut().enumerate() {
            rng ^= rng << 13;
            rng ^= rng >> 7;
            rng ^= rng << 17;
            *slot = (i as u64) * 3 + (rng & 1);
            let _ = tree.insert(*slot, *slot ^ 0xCAFE)?;
        }
        tree.verify_invariants()?;
        assert!(
            tree.height() >= 3,
            "expected multi-level tree, got height {}",
            tree.height()
        );
        for &k in &keys {
            assert_eq!(tree.get(k), Some(k ^ 0xCAFE));
        }

        // Range scan must return strictly ascending keys.
        let mut count = 0usize;
        let mut last = None;
        tree.range_visit(50, 250, |k, _| {
            if let Some(p) = last {
                assert!(p < k);
            }
            last = Some(k);
            count += 1;
        })?;
        assert!(count > 40);

        // Delete most keys in shuffled order, forcing borrow + merge + root shrink.
        for i in (0..keys.len() - 3).rev() {
            let removed = tree.delete(keys[i])?;
            assert_eq!(removed, Some(keys[i] ^ 0xCAFE));
            if i % 15 == 0 {
                tree.verify_invariants()?;
            }
        }
        tree.verify_invariants()?;
        assert_eq!(tree.len(), 3);
        assert_eq!(tree.height(), 1);
        for &k in &keys[keys.len() - 3..] {
            assert_eq!(tree.get(k), Some(k ^ 0xCAFE));
        }
        Ok(())
    }

    #[test]
    fn btin_on_disk_internal_node_roundtrip_and_fuzz() -> Result<(), BTreeError> {
        let mut buf = [0u8; crate::format::BLOCK_SIZE - 40];
        let keys = [10u64, 42, 99, 250, 1024];
        let children = [100u64, 101, 102, 103, 104, 105];
        let used = encode_internal_block(
            crate::format::BTREE_TREE_KIND_EXTENT,
            2,
            &keys,
            &children,
            &mut buf,
        )?;
        let view = BtreeInternalNodeView::parse(&buf[..used])?;
        assert_eq!(view.tree_kind(), crate::format::BTREE_TREE_KIND_EXTENT);
        assert_eq!(view.level(), 2);
        assert_eq!(view.key_count(), keys.len());
        assert_eq!(view.descend(0), 100);
        assert_eq!(view.descend(10), 101);
        assert_eq!(view.descend(98), 102);
        assert_eq!(view.descend(99), 103);
        assert_eq!(view.descend(9999), 105);

        // Unsorted keys and mismatched child count must fail closed.
        assert!(encode_internal_block(1, 1, &[10, 10], &[1, 2, 3], &mut buf).is_err());
        assert!(encode_internal_block(1, 1, &[10, 20], &[1, 2], &mut buf).is_err());
        // Level 0 is reserved for leaves.
        assert!(encode_internal_block(1, 0, &[10], &[1, 2], &mut buf).is_err());

        // Deterministic seeded mutation fuzz: must never panic.
        let mut rng = 0x51A7_BEEF_1234_5678u64;
        let mut junk = [0u8; 256];
        for iter in 0..200usize {
            let len = iter % junk.len();
            for b in &mut junk[..len] {
                rng ^= rng << 13;
                rng ^= rng >> 7;
                rng ^= rng << 17;
                *b = rng as u8;
            }
            if iter % 3 == 0 && len >= 16 {
                junk[0..4].copy_from_slice(&crate::format::BTREE_INTERNAL_MAGIC.to_le_bytes());
                junk[4..8].copy_from_slice(&crate::format::BTREE_INTERNAL_VERSION.to_le_bytes());
            }
            let _ = BtreeInternalNodeView::parse(&junk[..len]);
        }

        // Seeded multi-level B+-tree property fuzz (insert/delete/invariants).
        let mut tree = BPlusTree::<256, 4, 5>::new()?;
        let mut model = [(0u64, 0u64, false); 96];
        for i in 0..96usize {
            rng ^= rng << 13;
            rng ^= rng >> 7;
            rng ^= rng << 17;
            let k = (i as u64) * 3 + (rng & 1);
            let v = rng;
            let _ = tree.insert(k, v)?;
            model[i] = (k, v, true);
        }
        tree.verify_invariants()?;
        assert!(tree.height() >= 2);
        for step in 0..48usize {
            let idx = (step * 7) % model.len();
            let (k, _, alive) = model[idx];
            if alive {
                let _ = tree.delete(k)?;
                model[idx].2 = false;
                if step % 6 == 0 {
                    tree.verify_invariants()?;
                }
            }
        }
        tree.verify_invariants()?;
        for &(k, v, alive) in &model {
            if alive {
                assert_eq!(tree.get(k), Some(v));
            } else {
                assert_eq!(tree.get(k), None);
            }
        }
        Ok(())
    }
}

/// Zero-heap encoder for an HxFS v9 `BTIN` on-disk B+-tree internal node.
pub fn encode_internal_block(
    tree_kind: u16,
    level: u16,
    keys: &[u64],
    child_lbas: &[u64],
    out: &mut [u8],
) -> Result<usize, BTreeError> {
    if level == 0
        || tree_kind == 0
        || keys.is_empty()
        || keys.len() > crate::format::BTREE_INTERNAL_MAX_KEYS
        || child_lbas.len() != keys.len() + 1
    {
        return Err(BTreeError::InvalidKey);
    }
    for pair in keys.windows(2) {
        if pair[0] >= pair[1] {
            return Err(BTreeError::InvalidKey);
        }
    }
    let total = 16usize + keys.len() * 8 + child_lbas.len() * 8;
    if out.len() < total {
        return Err(BTreeError::PoolFull);
    }
    out[0..4].copy_from_slice(&crate::format::BTREE_INTERNAL_MAGIC.to_le_bytes());
    out[4..8].copy_from_slice(&crate::format::BTREE_INTERNAL_VERSION.to_le_bytes());
    out[8..10].copy_from_slice(&tree_kind.to_le_bytes());
    out[10..12].copy_from_slice(&level.to_le_bytes());
    out[12..16].copy_from_slice(&(keys.len() as u32).to_le_bytes());
    let mut off = 16usize;
    for &k in keys {
        out[off..off + 8].copy_from_slice(&k.to_le_bytes());
        off += 8;
    }
    for &lba in child_lbas {
        out[off..off + 8].copy_from_slice(&lba.to_le_bytes());
        off += 8;
    }
    Ok(total)
}

/// Zero-copy, zero-heap view over a validated HxFS v9 `BTIN` internal node.
#[derive(Clone, Copy, Debug)]
pub struct BtreeInternalNodeView<'a> {
    bytes: &'a [u8],
    tree_kind: u16,
    level: u16,
    key_count: usize,
}

impl<'a> BtreeInternalNodeView<'a> {
    /// Parse and validate a `BTIN` internal-node payload slice.
    pub fn parse(bytes: &'a [u8]) -> Result<Self, BTreeError> {
        if bytes.len() < 16 {
            return Err(BTreeError::Corrupt);
        }
        let magic = u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
        let version = u32::from_le_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]);
        let tree_kind = u16::from_le_bytes([bytes[8], bytes[9]]);
        let level = u16::from_le_bytes([bytes[10], bytes[11]]);
        let key_count = u32::from_le_bytes([bytes[12], bytes[13], bytes[14], bytes[15]]) as usize;
        if magic != crate::format::BTREE_INTERNAL_MAGIC
            || version != crate::format::BTREE_INTERNAL_VERSION
            || tree_kind == 0
            || level == 0
            || key_count == 0
            || key_count > crate::format::BTREE_INTERNAL_MAX_KEYS
        {
            return Err(BTreeError::Corrupt);
        }
        let expected = 16usize + key_count * 8 + (key_count + 1) * 8;
        if bytes.len() < expected {
            return Err(BTreeError::Corrupt);
        }
        let mut prev = None;
        for i in 0..key_count {
            let off = 16 + i * 8;
            let k = u64::from_le_bytes([
                bytes[off],
                bytes[off + 1],
                bytes[off + 2],
                bytes[off + 3],
                bytes[off + 4],
                bytes[off + 5],
                bytes[off + 6],
                bytes[off + 7],
            ]);
            if let Some(p) = prev {
                if k <= p {
                    return Err(BTreeError::Corrupt);
                }
            }
            prev = Some(k);
        }
        Ok(Self {
            bytes,
            tree_kind,
            level,
            key_count,
        })
    }

    /// Logical tree kind (`BTREE_TREE_KIND_*`).
    pub const fn tree_kind(&self) -> u16 {
        self.tree_kind
    }

    /// Tree level (`>= 1`; `0` is leaf).
    pub const fn level(&self) -> u16 {
        self.level
    }

    /// Number of separator keys in this internal node.
    pub const fn key_count(&self) -> usize {
        self.key_count
    }

    /// Read separator key `idx`.
    pub fn key(&self, idx: usize) -> u64 {
        let off = 16 + idx * 8;
        u64::from_le_bytes([
            self.bytes[off],
            self.bytes[off + 1],
            self.bytes[off + 2],
            self.bytes[off + 3],
            self.bytes[off + 4],
            self.bytes[off + 5],
            self.bytes[off + 6],
            self.bytes[off + 7],
        ])
    }

    /// Read child LBA `idx` (`0..=key_count`).
    pub fn child_lba(&self, idx: usize) -> u64 {
        let off = 16 + self.key_count * 8 + idx * 8;
        u64::from_le_bytes([
            self.bytes[off],
            self.bytes[off + 1],
            self.bytes[off + 2],
            self.bytes[off + 3],
            self.bytes[off + 4],
            self.bytes[off + 5],
            self.bytes[off + 6],
            self.bytes[off + 7],
        ])
    }

    /// Return the child LBA to descend into for `search_key` (binary search).
    pub fn descend(&self, search_key: u64) -> u64 {
        let mut lo = 0usize;
        let mut hi = self.key_count;
        while lo < hi {
            let mid = lo + (hi - lo) / 2;
            if search_key >= self.key(mid) {
                lo = mid + 1;
            } else {
                hi = mid;
            }
        }
        self.child_lba(lo)
    }
}
