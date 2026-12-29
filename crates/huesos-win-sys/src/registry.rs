//! Phase 2: per-driver **private HIVE** generator + jail for `Zw*Key`,
//! `Rtl*Registry*`, and `IoOpenDeviceRegistryKey`.
//!
//! The driver sees a virtual `\Registry\Machine\...` view (the paths real WDM
//! drivers use), which is rebased underneath a per-driver jail inside its own
//! `.hcr` tree (`hive-core::TreeNode`):
//!
//! - `System\CurrentControlSet\Services\<own driver>\...` → `/Services/<drv>/...`
//!   (read/write).
//! - `System\CurrentControlSet\Enum\PCI\<own instance>\...` →
//!   `/Enum/PCI/<instance>/...` (read; write only below `Device Parameters`).
//! - Everything else — other services, other PCI instances, `\Registry\Machine`
//!   roots, absolute internal paths (`/meta/...`, `/hives/init.hcr`), `..`
//!   traversal, and `Encrypted` (key-broker) values — is denied. `/meta` is
//!   written by the generator/system only and is unreachable from `Zw*` paths.
//!
//! `ZwLoadKey` is a *jailed* mount: the supplied `.hcr` must validate as a
//! `HiveFile` (commit DAG + Merkle root), may contain no `Encrypted` values or
//! traversal segment names, and is merged strictly below the driver's own
//! `Services/<drv>/...` or `Enum/.../Device Parameters/...` subtree. It can
//! therefore never replace `/meta`, bind data, or another driver's keys.

use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec;
use alloc::vec::Vec;

use huesos_hive::{HiveFile, TreeNode, Value};
use huesos_pe::sys_abi::{
    KEY_ALL_ACCESS, KEY_CREATE_SUB_KEY, KEY_ENUMERATE_SUB_KEYS, KEY_QUERY_VALUE, KEY_SET_VALUE,
    REG_BINARY, REG_CREATED_NEW_KEY, REG_DWORD, REG_EXPAND_SZ, REG_MULTI_SZ, REG_NONE,
    REG_OPENED_EXISTING_KEY, REG_QWORD, REG_SZ, STATUS_ACCESS_DENIED,
    STATUS_INSUFFICIENT_RESOURCES, STATUS_INVALID_HANDLE, STATUS_INVALID_PARAMETER,
    STATUS_KEY_DELETED, STATUS_NOT_SUPPORTED, STATUS_NO_MORE_ENTRIES, STATUS_OBJECT_NAME_NOT_FOUND,
    STATUS_SUCCESS, STATUS_UNSUCCESSFUL,
};

/// Maximum simultaneously open registry key handles per sandbox.
pub const MAX_KEY_HANDLES: usize = 32;
/// Maximum internal path segments (jail resolution depth cap).
pub const MAX_PATH_SEGMENTS: usize = 24;
/// Maximum bytes in a single path segment / value name.
pub const MAX_SEGMENT_BYTES: usize = 128;
/// Maximum `.hcr` blob accepted by jailed `ZwLoadKey`.
pub const MAX_LOAD_HIVE_BYTES: usize = 1 << 20;
/// Maximum nodes in a jailed `ZwLoadKey` payload tree.
pub const MAX_LOADED_NODES: usize = 256;
/// Maximum depth of a jailed `ZwLoadKey` payload tree.
pub const MAX_LOADED_DEPTH: usize = 16;

/// One seeded registry value from the generator spec (relative to the
/// driver's service key, e.g. `subkey = "Parameters"`, `name = "NicTimeout"`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SeedValue {
    pub subkey: String,
    pub name: String,
    pub reg_type: u32,
    pub data: Vec<u8>,
}

/// System-side description of a driver whose private HIVE is generated.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DriverHiveSpec {
    pub driver_id: String,
    /// Lower/upper-case hex SHA-256 of the `.sys` image (computed by the
    /// Phase 4 importer; the shim only validates + stores it).
    pub sha256_hex: String,
    /// Device class token: `net`, `audio`, `display`, or another `[a-z0-9-_]`.
    pub driver_class: String,
    pub bind_pci: Option<(u16, u16)>,
    pub bind_acpi: Option<String>,
    /// Explicit Enum instance segment; derived from `bind_pci` when `None`.
    pub enum_instance: Option<String>,
    pub seed_values: Vec<SeedValue>,
}

/// `ZwQueryKey`-style summary of an open key.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KeyInfo {
    pub subkey_count: usize,
    pub value_count: usize,
    pub max_subkey_bytes: usize,
    pub max_value_name_bytes: usize,
    pub max_value_bytes: usize,
}

#[derive(Debug, Clone)]
struct KeyHandle {
    occupied: bool,
    generation: u32,
    /// Canonical (exact-case) internal hive segments.
    path: Vec<String>,
    access: u32,
}

impl KeyHandle {
    fn empty() -> Self {
        Self {
            occupied: false,
            generation: 0,
            path: Vec::new(),
            access: 0,
        }
    }
}

/// A single driver's jailed private HIVE plus its open `Zw*Key` handles.
pub struct PrivateHive {
    root: TreeNode,
    driver_id: String,
    enum_instance: Option<String>,
    handles: Vec<KeyHandle>,
    mounts: Vec<Vec<String>>,
    denied_ops: u64,
    flush_generation: u64,
}

fn seg_eq(a: &str, b: &str) -> bool {
    a.eq_ignore_ascii_case(b)
}

fn valid_segment(seg: &str) -> bool {
    !seg.is_empty()
        && seg.len() <= MAX_SEGMENT_BYTES
        && seg != "."
        && seg != ".."
        && !seg.contains('/')
        && !seg.contains('\\')
        && !seg.contains('\0')
}

fn valid_driver_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 64
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-' || b == b'.')
        && id != "."
        && id != ".."
}

fn valid_sha256_hex(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit())
}

fn valid_class_token(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 32
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

/// Find the canonical stored key for `seg` under `node` (case-insensitive).
fn find_child_key(node: &TreeNode, seg: &str) -> Option<String> {
    node.children.keys().find(|k| seg_eq(k, seg)).cloned()
}

fn get_node_mut<'a>(root: &'a mut TreeNode, segs: &[String]) -> Option<&'a mut TreeNode> {
    let mut cur = root;
    for s in segs {
        cur = cur.children.get_mut(s)?;
    }
    Some(cur)
}

fn get_node<'a>(root: &'a TreeNode, segs: &[String]) -> Option<&'a TreeNode> {
    let mut cur = root;
    for s in segs {
        cur = cur.children.get(s)?;
    }
    Some(cur)
}

/// Resolve `desired` to canonical segments in place; create missing dirs when
/// `create` is true. Returns `None` when a segment is missing and `!create`.
fn resolve_canonical(root: &mut TreeNode, desired: &[String], create: bool) -> Option<Vec<String>> {
    let mut canonical: Vec<String> = Vec::with_capacity(desired.len());
    let mut cur = root;
    for seg in desired {
        if let Some(key) = find_child_key(cur, seg) {
            canonical.push(key.clone());
            cur = cur.children.get_mut(&key)?;
        } else if create {
            cur.children.insert(seg.clone(), TreeNode::new(seg.clone()));
            canonical.push(seg.clone());
            cur = cur.children.get_mut(seg)?;
        } else {
            return None;
        }
    }
    Some(canonical)
}

fn find_value_key(node: &TreeNode, name: &str) -> Option<String> {
    node.values.keys().find(|k| seg_eq(k, name)).cloned()
}

fn set_value_on_node(node: &mut TreeNode, name: &str, value: Value) {
    if let Some(key) = find_value_key(node, name) {
        node.values.insert(key, value);
    } else {
        node.values.insert(name.to_string(), value);
    }
}

/// `REG_*` → HIVE `Value` (same mapping as win64-runtime `advapi32`).
/// `REG_MULTI_SZ` / `REG_EXPAND_SZ` are rejected, never silently mangled.
fn reg_to_hive(reg_type: u32, data: &[u8]) -> Result<Value, i32> {
    match reg_type {
        REG_SZ => {
            if !data.len().is_multiple_of(2) {
                return Err(STATUS_INVALID_PARAMETER);
            }
            let mut units: Vec<u16> = Vec::with_capacity(data.len() / 2);
            for pair in data.chunks_exact(2) {
                units.push(u16::from_le_bytes([pair[0], pair[1]]));
            }
            if units.last() == Some(&0) {
                units.pop();
            }
            if units.contains(&0) {
                return Err(STATUS_INVALID_PARAMETER);
            }
            let mut s = String::new();
            for ch in char::decode_utf16(units).map(|r| r.map_err(|_| STATUS_INVALID_PARAMETER)) {
                s.push(ch?);
            }
            Ok(Value::Str(s))
        }
        REG_DWORD => {
            if data.len() != 4 {
                return Err(STATUS_INVALID_PARAMETER);
            }
            let v = u32::from_le_bytes([data[0], data[1], data[2], data[3]]);
            Ok(Value::Int(i64::from(v)))
        }
        REG_QWORD => {
            if data.len() != 8 {
                return Err(STATUS_INVALID_PARAMETER);
            }
            let mut b = [0u8; 8];
            b.copy_from_slice(data);
            Ok(Value::Int(i64::from_le_bytes(b)))
        }
        REG_BINARY | REG_NONE => Ok(Value::Bytes(data.to_vec())),
        REG_MULTI_SZ | REG_EXPAND_SZ => Err(STATUS_NOT_SUPPORTED),
        _ => Err(STATUS_NOT_SUPPORTED),
    }
}

/// HIVE `Value` → (`REG_*`, UTF-16LE/binary payload). `Encrypted` values are
/// refused by callers before conversion (key-broker wall).
fn hive_to_reg(value: &Value) -> Result<(u32, Vec<u8>), i32> {
    match value {
        Value::Str(s) | Value::HandleRef(s) | Value::Caps(s) => {
            let mut out: Vec<u8> = Vec::with_capacity((s.len() + 1) * 2);
            for u in s.encode_utf16() {
                out.extend_from_slice(&u.to_le_bytes());
            }
            out.extend_from_slice(&0u16.to_le_bytes());
            Ok((REG_SZ, out))
        }
        Value::Int(n) => {
            if *n >= 0 && *n <= i64::from(u32::MAX) {
                Ok((REG_DWORD, (*n as u32).to_le_bytes().to_vec()))
            } else {
                Ok((REG_QWORD, n.to_le_bytes().to_vec()))
            }
        }
        Value::Bool(b) => Ok((REG_DWORD, u32::from(*b).to_le_bytes().to_vec())),
        Value::Bytes(raw) => Ok((REG_BINARY, raw.clone())),
        Value::Encrypted(_) => Err(STATUS_ACCESS_DENIED),
    }
}

fn validate_loaded_tree(node: &TreeNode, depth: usize, count: &mut usize) -> Result<(), i32> {
    *count = count.saturating_add(1);
    if depth > MAX_LOADED_DEPTH || *count > MAX_LOADED_NODES {
        return Err(STATUS_INVALID_PARAMETER);
    }
    for name in node.values.keys() {
        if name.is_empty() {
            continue; // default value
        }
        if !valid_segment(name) {
            return Err(STATUS_ACCESS_DENIED);
        }
    }
    for v in node.values.values() {
        if matches!(v, Value::Encrypted(_)) {
            return Err(STATUS_ACCESS_DENIED);
        }
    }
    for (name, child) in &node.children {
        if !valid_segment(name) {
            return Err(STATUS_ACCESS_DENIED);
        }
        validate_loaded_tree(child, depth.saturating_add(1), count)?;
    }
    Ok(())
}

fn merge_into(dst: &mut TreeNode, src: &TreeNode) {
    for (k, v) in &src.values {
        set_value_on_node(dst, k, v.clone());
    }
    for (name, child) in &src.children {
        let key = find_child_key(dst, name).unwrap_or_else(|| name.clone());
        if !dst.children.contains_key(&key) {
            dst.children.insert(key.clone(), TreeNode::new(key.clone()));
        }
        if let Some(d) = dst.children.get_mut(&key) {
            merge_into(d, child);
        }
    }
}

fn segs_eq_ci(a: &[String], b: &[String]) -> bool {
    a.len() == b.len() && a.iter().zip(b.iter()).all(|(x, y)| seg_eq(x, y))
}

impl PrivateHive {
    /// Generate a private HIVE tree from a system-side spec.
    pub fn generate(spec: DriverHiveSpec) -> Result<Self, i32> {
        if !valid_driver_id(&spec.driver_id) || !valid_sha256_hex(&spec.sha256_hex) {
            return Err(STATUS_INVALID_PARAMETER);
        }
        if !valid_class_token(&spec.driver_class) {
            return Err(STATUS_INVALID_PARAMETER);
        }
        let bind = match (&spec.bind_pci, &spec.bind_acpi) {
            (Some((vid, did)), _) => Some(format!("pci:{vid:04x}:{did:04x}")),
            (None, Some(acpi)) => {
                if acpi.is_empty() || acpi.len() > 128 || acpi.contains(['/', '\\', '\0']) {
                    return Err(STATUS_INVALID_PARAMETER);
                }
                Some(format!("acpi:{acpi}"))
            }
            (None, None) => None,
        };
        let enum_instance = match (&spec.enum_instance, &spec.bind_pci) {
            (Some(inst), _) => {
                if !valid_segment(inst) {
                    return Err(STATUS_INVALID_PARAMETER);
                }
                Some(inst.clone())
            }
            (None, Some((vid, did))) => Some(format!("VEN_{vid:04X}&DEV_{did:04X}")),
            (None, None) => None,
        };

        let mut root = TreeNode::new("");
        let meta = root.ensure_dir("meta");
        meta.values
            .insert("driver_id".to_string(), Value::Str(spec.driver_id.clone()));
        meta.values.insert(
            "sha256".to_string(),
            Value::Str(spec.sha256_hex.to_ascii_lowercase()),
        );
        meta.values
            .insert("class".to_string(), Value::Str(spec.driver_class.clone()));
        meta.values
            .insert("platform".to_string(), Value::Str("win64-sys".to_string()));
        if let Some(bind) = &bind {
            meta.values
                .insert("bind".to_string(), Value::Str(bind.clone()));
        }

        let services = root.ensure_dir("Services");
        let svc = services.ensure_dir(&spec.driver_id);
        svc.values.insert(
            "ImagePath".to_string(),
            Value::Str(format!(
                "\\SystemRoot\\System32\\drivers\\{}.sys",
                spec.driver_id
            )),
        );
        svc.values.insert(
            "DisplayName".to_string(),
            Value::Str(spec.driver_id.clone()),
        );
        svc.values.insert("Type".to_string(), Value::Int(1));
        svc.values.insert("Start".to_string(), Value::Int(3));
        svc.values.insert("ErrorControl".to_string(), Value::Int(1));

        // Seed values land below the service key (generator is system-privileged).
        let svc_path = vec!["Services".to_string(), spec.driver_id.clone()];
        for seed in &spec.seed_values {
            if seed.name.contains(['/', '\\', '\0']) || seed.name.len() > MAX_SEGMENT_BYTES {
                return Err(STATUS_INVALID_PARAMETER);
            }
            let mut desired: Vec<String> = svc_path.clone();
            if !seed.subkey.is_empty() {
                for seg in seed.subkey.split(['\\', '/']).filter(|s| !s.is_empty()) {
                    if !valid_segment(seg) {
                        return Err(STATUS_INVALID_PARAMETER);
                    }
                    desired.push(seg.to_string());
                }
            }
            let value = reg_to_hive(seed.reg_type, &seed.data)?;
            let canonical =
                resolve_canonical(&mut root, &desired, true).ok_or(STATUS_INVALID_PARAMETER)?;
            let node = get_node_mut(&mut root, &canonical).ok_or(STATUS_INVALID_PARAMETER)?;
            set_value_on_node(node, &seed.name, value);
        }

        if let Some(inst) = &enum_instance {
            let enum_dir = root.ensure_dir("Enum");
            let pci_dir = enum_dir.ensure_dir("PCI");
            let inst_node = pci_dir.ensure_dir(inst);
            inst_node
                .values
                .insert("Class".to_string(), Value::Str(spec.driver_class.clone()));
            inst_node
                .values
                .insert("Driver".to_string(), Value::Str(spec.driver_id.clone()));
            inst_node
                .values
                .insert("Service".to_string(), Value::Str(spec.driver_id.clone()));
            if let Some(bind) = &bind {
                inst_node
                    .values
                    .insert("HardwareID".to_string(), Value::Str(bind.clone()));
            }
            inst_node.ensure_dir("Device Parameters");
        }

        let mut hive = Self {
            root,
            driver_id: spec.driver_id,
            enum_instance,
            handles: (0..MAX_KEY_HANDLES).map(|_| KeyHandle::empty()).collect(),
            mounts: Vec::new(),
            denied_ops: 0,
            flush_generation: 0,
        };
        hive.refresh_merkle();
        Ok(hive)
    }

    /// Rebuild a `PrivateHive` from a previously generated `.hcr` image.
    pub fn from_hcr_bytes(bytes: &[u8]) -> Result<Self, i32> {
        if bytes.len() > MAX_LOAD_HIVE_BYTES {
            return Err(STATUS_INVALID_PARAMETER);
        }
        let file = HiveFile::from_bytes(bytes).map_err(|_| STATUS_INVALID_PARAMETER)?;
        let root = file.head_tree().map_err(|_| STATUS_INVALID_PARAMETER)?;
        let meta = find_child_key(&root, "meta")
            .and_then(|k| root.children.get(&k))
            .ok_or(STATUS_INVALID_PARAMETER)?;
        let driver_id = find_value_key(meta, "driver_id")
            .and_then(|k| meta.values.get(&k))
            .and_then(|v| {
                if let Value::Str(s) = v {
                    Some(s.clone())
                } else {
                    None
                }
            })
            .ok_or(STATUS_INVALID_PARAMETER)?;
        if !valid_driver_id(&driver_id) {
            return Err(STATUS_INVALID_PARAMETER);
        }
        let enum_instance = (|| {
            let enum_key = find_child_key(&root, "Enum")?;
            let enum_node = root.children.get(&enum_key)?;
            let pci_key = find_child_key(enum_node, "PCI")?;
            let pci_node = enum_node.children.get(&pci_key)?;
            pci_node.children.keys().next().cloned()
        })();
        Ok(Self {
            root,
            driver_id,
            enum_instance,
            handles: (0..MAX_KEY_HANDLES).map(|_| KeyHandle::empty()).collect(),
            mounts: Vec::new(),
            denied_ops: 0,
            flush_generation: 0,
        })
    }

    /// Serialize the current tree as a single-commit `.hcr` image.
    pub fn to_hcr_bytes(&self, timestamp: u64) -> Vec<u8> {
        huesos_hive::write_hcr(&self.root, timestamp)
    }

    pub fn root(&self) -> &TreeNode {
        &self.root
    }

    pub fn driver_id(&self) -> &str {
        &self.driver_id
    }

    pub fn enum_instance(&self) -> Option<&str> {
        self.enum_instance.as_deref()
    }

    pub fn denied_ops(&self) -> u64 {
        self.denied_ops
    }

    pub fn flush_generation(&self) -> u64 {
        self.flush_generation
    }

    pub fn open_handle_count(&self) -> usize {
        self.handles.iter().filter(|h| h.occupied).count()
    }

    /// Close every open key handle; returns how many were open.
    pub fn close_all_handles(&mut self) -> usize {
        let mut n = 0;
        for h in &mut self.handles {
            if h.occupied {
                h.occupied = false;
                h.path.clear();
                h.access = 0;
                n += 1;
            }
        }
        n
    }

    /// Merkle root of the tree excluding `/meta/merkle` itself (hex).
    pub fn meta_merkle_hex(&self) -> String {
        let mut probe = self.root.clone();
        if let Some(mk) = find_child_key(&probe, "meta") {
            if let Some(meta) = probe.children.get_mut(&mk) {
                if let Some(vk) = find_value_key(meta, "merkle") {
                    meta.values.remove(&vk);
                }
            }
        }
        huesos_hive::hex(&probe.merkle_root())
    }

    fn refresh_merkle(&mut self) {
        let hex = self.meta_merkle_hex();
        if let Some(mk) = find_child_key(&self.root, "meta") {
            if let Some(meta) = self.root.children.get_mut(&mk) {
                set_value_on_node(meta, "merkle", Value::Str(hex));
            }
        }
    }

    fn deny(&mut self) -> i32 {
        self.denied_ops = self.denied_ops.saturating_add(1);
        STATUS_ACCESS_DENIED
    }

    fn slot_of(&self, handle: u64) -> Result<usize, i32> {
        let slot_plus1 = (handle & 0xFFFF_FFFF) as usize;
        let gen = (handle >> 32) as u32;
        if slot_plus1 == 0 {
            return Err(STATUS_INVALID_HANDLE);
        }
        let slot = slot_plus1 - 1;
        match self.handles.get(slot) {
            Some(h) if h.occupied && h.generation == gen => Ok(slot),
            _ => Err(STATUS_INVALID_HANDLE),
        }
    }

    fn alloc_handle(&mut self, path: Vec<String>, access: u32) -> Result<u64, i32> {
        for (i, h) in self.handles.iter_mut().enumerate() {
            if !h.occupied {
                h.generation = h.generation.wrapping_add(1).max(1);
                h.path = path;
                h.access = access;
                h.occupied = true;
                return Ok(((u64::from(h.generation)) << 32) | ((i as u64) + 1));
            }
        }
        Err(STATUS_INSUFFICIENT_RESOURCES)
    }

    /// Canonical path of a live handle; stale handles (deleted key) fail.
    fn live_path(&self, handle: u64) -> Result<Vec<String>, i32> {
        let slot = self.slot_of(handle)?;
        let path = self.handles[slot].path.clone();
        if get_node(&self.root, &path).is_none() {
            return Err(STATUS_KEY_DELETED);
        }
        Ok(path)
    }

    fn access_of(&self, slot: usize) -> u32 {
        self.handles.get(slot).map(|h| h.access).unwrap_or(0)
    }

    fn is_services_path(&self, segs: &[String]) -> bool {
        segs.len() >= 2 && seg_eq(&segs[0], "Services") && seg_eq(&segs[1], &self.driver_id)
    }

    fn is_device_params_path(&self, segs: &[String]) -> bool {
        match (&self.enum_instance, segs.len()) {
            (Some(inst), n) if n >= 4 => {
                seg_eq(&segs[0], "Enum")
                    && seg_eq(&segs[1], "PCI")
                    && seg_eq(&segs[2], inst)
                    && seg_eq(&segs[3], "Device Parameters")
            }
            _ => false,
        }
    }

    fn can_write(&self, segs: &[String]) -> bool {
        self.is_services_path(segs) || self.is_device_params_path(segs)
    }

    fn is_protected_root(&self, segs: &[String]) -> bool {
        (self.is_services_path(segs) && segs.len() == 2)
            || (segs.len() == 3 && seg_eq(&segs[0], "Enum") && seg_eq(&segs[1], "PCI"))
            || segs.len() <= 1
    }

    /// Parse a driver-facing path into desired internal segments.
    /// Absolute internal paths (`/meta/...`) and `..` are jail escapes: denied.
    fn parse_driver_path(
        &mut self,
        root_handle: Option<u64>,
        path: &str,
    ) -> Result<Vec<String>, i32> {
        if path.contains('\0') {
            return Err(STATUS_INVALID_PARAMETER);
        }
        if path.starts_with('/') {
            return Err(self.deny());
        }
        let raw: Vec<&str> = path
            .split(['\\', '/'])
            .filter(|s| !s.is_empty() && *s != ".")
            .collect();
        if raw.contains(&"..") {
            return Err(self.deny());
        }
        if raw.iter().any(|s| s.len() > MAX_SEGMENT_BYTES) {
            return Err(STATUS_INVALID_PARAMETER);
        }
        if raw.is_empty() {
            return match root_handle {
                Some(h) => self.live_path(h),
                None => Err(STATUS_INVALID_PARAMETER),
            };
        }
        if seg_eq(raw[0], "Registry") {
            if raw.len() < 5
                || !seg_eq(raw[1], "Machine")
                || !seg_eq(raw[2], "System")
                || !(seg_eq(raw[3], "CurrentControlSet") || seg_eq(raw[3], "ControlSet001"))
            {
                return Err(self.deny());
            }
            let rest = &raw[4..];
            if seg_eq(rest[0], "Services") {
                if rest.len() < 2 || !seg_eq(rest[1], &self.driver_id) {
                    return Err(self.deny());
                }
                let mut out = vec!["Services".to_string(), self.driver_id.clone()];
                out.extend(rest[2..].iter().map(|s| s.to_string()));
                return self.check_depth(out);
            }
            if seg_eq(rest[0], "Enum") {
                let Some(inst) = self.enum_instance.clone() else {
                    return Err(STATUS_OBJECT_NAME_NOT_FOUND);
                };
                if rest.len() < 3 || !seg_eq(rest[1], "PCI") || !seg_eq(rest[2], &inst) {
                    return Err(self.deny());
                }
                let mut out = vec!["Enum".to_string(), "PCI".to_string(), inst];
                out.extend(rest[3..].iter().map(|s| s.to_string()));
                return self.check_depth(out);
            }
            return Err(self.deny());
        }
        // Relative path: must be rooted at an open key handle.
        let Some(h) = root_handle else {
            return Err(STATUS_INVALID_PARAMETER);
        };
        let mut base = self.live_path(h)?;
        base.extend(raw.iter().map(|s| s.to_string()));
        self.check_depth(base)
    }

    fn check_depth(&self, segs: Vec<String>) -> Result<Vec<String>, i32> {
        if segs.len() > MAX_PATH_SEGMENTS {
            return Err(STATUS_INVALID_PARAMETER);
        }
        Ok(segs)
    }

    fn require_access(&mut self, handle: u64, bit: u32) -> Result<Vec<String>, i32> {
        let slot = self.slot_of(handle)?;
        if self.access_of(slot) & bit == 0 {
            return Err(self.deny());
        }
        self.live_path(handle)
    }

    pub fn zw_open_key(
        &mut self,
        root_handle: Option<u64>,
        path: &str,
        desired_access: u32,
    ) -> Result<u64, i32> {
        let desired = self.parse_driver_path(root_handle, path)?;
        let canonical = resolve_canonical(&mut self.root, &desired, false)
            .ok_or(STATUS_OBJECT_NAME_NOT_FOUND)?;
        self.alloc_handle(canonical, desired_access)
    }

    pub fn zw_create_key(
        &mut self,
        root_handle: Option<u64>,
        path: &str,
        desired_access: u32,
    ) -> Result<(u64, u32), i32> {
        let desired = self.parse_driver_path(root_handle, path)?;
        if !self.can_write(&desired) {
            return Err(self.deny());
        }
        if let Some(h) = root_handle {
            let slot = self.slot_of(h)?;
            if self.access_of(slot) & KEY_CREATE_SUB_KEY == 0 {
                return Err(self.deny());
            }
        }
        let existed = resolve_canonical(&mut self.root, &desired, false).is_some();
        let canonical =
            resolve_canonical(&mut self.root, &desired, true).ok_or(STATUS_INVALID_PARAMETER)?;
        let handle = self.alloc_handle(canonical, desired_access)?;
        let disposition = if existed {
            REG_OPENED_EXISTING_KEY
        } else {
            REG_CREATED_NEW_KEY
        };
        Ok((handle, disposition))
    }

    pub fn zw_close_key(&mut self, handle: u64) -> i32 {
        match self.slot_of(handle) {
            Ok(slot) => {
                let h = &mut self.handles[slot];
                h.occupied = false;
                h.path.clear();
                h.access = 0;
                STATUS_SUCCESS
            }
            Err(code) => code,
        }
    }

    pub fn zw_set_value_key(&mut self, handle: u64, name: &str, reg_type: u32, data: &[u8]) -> i32 {
        match self.set_value_inner(handle, name, reg_type, data) {
            Ok(()) => STATUS_SUCCESS,
            Err(code) => code,
        }
    }

    fn set_value_inner(
        &mut self,
        handle: u64,
        name: &str,
        reg_type: u32,
        data: &[u8],
    ) -> Result<(), i32> {
        if name.len() > MAX_SEGMENT_BYTES || name.contains(['\0']) {
            return Err(STATUS_INVALID_PARAMETER);
        }
        let path = self.require_access(handle, KEY_SET_VALUE)?;
        if !self.can_write(&path) {
            return Err(self.deny());
        }
        let value = reg_to_hive(reg_type, data)?;
        let node = get_node_mut(&mut self.root, &path).ok_or(STATUS_KEY_DELETED)?;
        set_value_on_node(node, name, value);
        Ok(())
    }

    pub fn zw_query_value_key(&mut self, handle: u64, name: &str) -> Result<(u32, Vec<u8>), i32> {
        let path = self.require_access(handle, KEY_QUERY_VALUE)?;
        let node = get_node(&self.root, &path).ok_or(STATUS_KEY_DELETED)?;
        let key = find_value_key(node, name).ok_or(STATUS_OBJECT_NAME_NOT_FOUND)?;
        let value = node.values.get(&key).ok_or(STATUS_OBJECT_NAME_NOT_FOUND)?;
        if matches!(value, Value::Encrypted(_)) {
            return Err(self.deny());
        }
        hive_to_reg(value)
    }

    pub fn zw_query_key(&mut self, handle: u64) -> Result<KeyInfo, i32> {
        let path = self.live_path(handle)?;
        let node = get_node(&self.root, &path).ok_or(STATUS_KEY_DELETED)?;
        let mut info = KeyInfo {
            subkey_count: node.children.len(),
            value_count: node.values.len(),
            max_subkey_bytes: 0,
            max_value_name_bytes: 0,
            max_value_bytes: 0,
        };
        for k in node.children.keys() {
            info.max_subkey_bytes = info.max_subkey_bytes.max(k.len());
        }
        for (k, v) in &node.values {
            info.max_value_name_bytes = info.max_value_name_bytes.max(k.len());
            let len = match v {
                Value::Str(s) | Value::HandleRef(s) | Value::Caps(s) => (s.len() + 1) * 2,
                Value::Int(_) | Value::Bool(_) => 8,
                Value::Bytes(b) | Value::Encrypted(b) => b.len(),
            };
            info.max_value_bytes = info.max_value_bytes.max(len);
        }
        Ok(info)
    }

    pub fn zw_enumerate_key(&mut self, handle: u64, index: usize) -> Result<String, i32> {
        let path = self.require_access(handle, KEY_ENUMERATE_SUB_KEYS)?;
        let node = get_node(&self.root, &path).ok_or(STATUS_KEY_DELETED)?;
        node.children
            .keys()
            .nth(index)
            .cloned()
            .ok_or(STATUS_NO_MORE_ENTRIES)
    }

    pub fn zw_enumerate_value_key(
        &mut self,
        handle: u64,
        index: usize,
    ) -> Result<(String, u32, Vec<u8>), i32> {
        let path = self.require_access(handle, KEY_QUERY_VALUE)?;
        let node = get_node(&self.root, &path).ok_or(STATUS_KEY_DELETED)?;
        let (name, value) = node
            .values
            .iter()
            .nth(index)
            .ok_or(STATUS_NO_MORE_ENTRIES)?;
        if matches!(value, Value::Encrypted(_)) {
            return Err(self.deny());
        }
        let (reg_type, payload) = hive_to_reg(value)?;
        Ok((name.clone(), reg_type, payload))
    }

    pub fn zw_delete_value_key(&mut self, handle: u64, name: &str) -> i32 {
        let path = match self.require_access(handle, KEY_SET_VALUE) {
            Ok(p) => p,
            Err(code) => return code,
        };
        if !self.can_write(&path) {
            return self.deny();
        }
        let Some(node) = get_node_mut(&mut self.root, &path) else {
            return STATUS_KEY_DELETED;
        };
        let Some(key) = find_value_key(node, name) else {
            return STATUS_OBJECT_NAME_NOT_FOUND;
        };
        node.values.remove(&key);
        STATUS_SUCCESS
    }

    pub fn zw_delete_key(&mut self, handle: u64) -> i32 {
        let slot = match self.slot_of(handle) {
            Ok(s) => s,
            Err(code) => return code,
        };
        if self.access_of(slot) & KEY_SET_VALUE == 0 {
            return self.deny();
        }
        let path = match self.live_path(handle) {
            Ok(p) => p,
            Err(code) => return code,
        };
        if self.is_protected_root(&path) || !self.can_write(&path) {
            return self.deny();
        }
        let Some(node) = get_node(&self.root, &path) else {
            return STATUS_KEY_DELETED;
        };
        if !node.children.is_empty() {
            return STATUS_UNSUCCESSFUL;
        }
        let (Some(last), parent_segs) = (path.last().cloned(), &path[..path.len() - 1]) else {
            return self.deny();
        };
        let Some(parent) = get_node_mut(&mut self.root, parent_segs) else {
            return STATUS_KEY_DELETED;
        };
        parent.children.remove(&last);
        let h = &mut self.handles[slot];
        h.occupied = false;
        h.path.clear();
        h.access = 0;
        STATUS_SUCCESS
    }

    /// Flush: refresh `/meta/merkle` from the live tree and bump generation.
    pub fn zw_flush_key(&mut self, handle: u64) -> i32 {
        if let Err(code) = self.live_path(handle) {
            return code;
        }
        self.refresh_merkle();
        self.flush_generation = self.flush_generation.saturating_add(1);
        STATUS_SUCCESS
    }

    /// Jailed `ZwLoadKey`: validate + merge a `.hcr` payload strictly below
    /// the driver's own writable subtree (never at a protected root).
    pub fn zw_load_key(&mut self, target_path: &str, hive_bytes: &[u8]) -> i32 {
        match self.load_key_inner(target_path, hive_bytes) {
            Ok(()) => STATUS_SUCCESS,
            Err(code) => code,
        }
    }

    fn load_key_inner(&mut self, target_path: &str, hive_bytes: &[u8]) -> Result<(), i32> {
        if hive_bytes.len() > MAX_LOAD_HIVE_BYTES {
            return Err(STATUS_INVALID_PARAMETER);
        }
        let desired = self.parse_driver_path(None, target_path)?;
        let allowed = (self.is_services_path(&desired) && desired.len() > 2)
            || self.is_device_params_path(&desired);
        if !allowed {
            return Err(self.deny());
        }
        let file = HiveFile::from_bytes(hive_bytes).map_err(|_| STATUS_INVALID_PARAMETER)?;
        let loaded = file.head_tree().map_err(|_| STATUS_INVALID_PARAMETER)?;
        let mut count = 0usize;
        validate_loaded_tree(&loaded, 0, &mut count).inspect_err(|&code| {
            if code == STATUS_ACCESS_DENIED {
                self.denied_ops = self.denied_ops.saturating_add(1);
            }
        })?;
        let canonical =
            resolve_canonical(&mut self.root, &desired, true).ok_or(STATUS_INVALID_PARAMETER)?;
        if let Some(node) = get_node_mut(&mut self.root, &canonical) {
            merge_into(node, &loaded);
        }
        if !self.mounts.iter().any(|m| segs_eq_ci(m, &canonical)) {
            self.mounts.push(canonical);
        }
        Ok(())
    }

    /// Remove a subtree previously mounted by jailed `ZwLoadKey`.
    pub fn zw_unload_key(&mut self, target_path: &str) -> i32 {
        let desired = match self.parse_driver_path(None, target_path) {
            Ok(d) => d,
            Err(code) => return code,
        };
        let Some(canonical) = resolve_canonical(&mut self.root, &desired, false) else {
            return STATUS_OBJECT_NAME_NOT_FOUND;
        };
        if !self.mounts.iter().any(|m| segs_eq_ci(m, &canonical)) {
            return self.deny();
        }
        if self.is_protected_root(&canonical) {
            return self.deny();
        }
        let (Some(last), parent_segs) =
            (canonical.last().cloned(), &canonical[..canonical.len() - 1])
        else {
            return self.deny();
        };
        match get_node_mut(&mut self.root, parent_segs) {
            Some(parent) => {
                parent.children.remove(&last);
            }
            None => return STATUS_KEY_DELETED,
        }
        self.mounts.retain(|m| !segs_eq_ci(m, &canonical));
        STATUS_SUCCESS
    }

    /// `IoOpenDeviceRegistryKey`: handle rooted at this device's Enum key.
    pub fn io_open_device_registry_key(&mut self, desired_access: u32) -> Result<u64, i32> {
        let Some(inst) = self.enum_instance.clone() else {
            return Err(STATUS_OBJECT_NAME_NOT_FOUND);
        };
        let desired = vec!["Enum".to_string(), "PCI".to_string(), inst];
        let canonical = resolve_canonical(&mut self.root, &desired, false)
            .ok_or(STATUS_OBJECT_NAME_NOT_FOUND)?;
        self.alloc_handle(canonical, desired_access)
    }

    pub fn rtl_create_registry_key(&mut self, handle: u64, subkey_path: &str) -> i32 {
        match self.zw_create_key(Some(handle), subkey_path, KEY_ALL_ACCESS) {
            Ok((created, _)) => self.zw_close_key(created),
            Err(code) => code,
        }
    }

    pub fn rtl_write_registry_value(
        &mut self,
        handle: u64,
        subkey_path: &str,
        name: &str,
        reg_type: u32,
        data: &[u8],
    ) -> i32 {
        if subkey_path.is_empty() {
            return self.zw_set_value_key(handle, name, reg_type, data);
        }
        match self.zw_open_key(Some(handle), subkey_path, KEY_ALL_ACCESS) {
            Ok(sub) => {
                let code = self.zw_set_value_key(sub, name, reg_type, data);
                let _ = self.zw_close_key(sub);
                code
            }
            Err(code) => code,
        }
    }

    pub fn rtl_query_registry_value(
        &mut self,
        handle: u64,
        subkey_path: &str,
        name: &str,
    ) -> Result<(u32, Vec<u8>), i32> {
        if subkey_path.is_empty() {
            return self.zw_query_value_key(handle, name);
        }
        let sub = self.zw_open_key(Some(handle), subkey_path, KEY_ALL_ACCESS)?;
        let out = self.zw_query_value_key(sub, name);
        let _ = self.zw_close_key(sub);
        out
    }
}
