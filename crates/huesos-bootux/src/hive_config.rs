//! Parse `/etc/init.hcr` into [`InitConfig`].
//!
//! Deliberately a *minimal, allocation-free* walker over the .hcr v1
//! snapshot (see docs/HIVE_FORMAT.md): boot code must not depend on the
//! general `huesos-hive` crate (which needs `alloc`), so this module
//! mirrors only the read path: header -> head commit -> snapshot ->
//! BFS nodes/values. It is cross-checked against `huesos-hive`'s writer
//! by the unit tests at the bottom of this file (dev-dependency).
//!
//! Path mapping (hive path -> existing text key in
//! [`InitConfig::apply`]):
//! ```text
//! /init/log/screen      -> log.screen
//! /init/splash          -> splash
//! /init/splash/spinner  -> splash.spinner
//! /init/splash/top|bottom|accent|version
//! /init/timeout/default -> timeout.default
//! /init/timeout/<id>    -> timeout.<id>
//! /init/stage/<id>      -> stage.<id>        (weight, int)
//! /init/stage/<id>/label
//! /init/stage/<id>/timeout
//! ```
//! Values are rendered back to text (`true`/`false`, decimal, raw
//! string) and fed through the exact same `apply` the text parser uses,
//! so semantics (stage creation, clamping, bad-value accounting) match
//! `init.conf` one-to-one.

use crate::config::InitConfig;

const MAGIC: &[u8; 8] = b"HUESHCR1";
const VERSION: u32 = 1;
const HEADER_LEN: usize = 96;
const NODE_SIZE: usize = 64;
const VALUE_SIZE: usize = 32;
const COMMIT_SIZE: usize = 128;
const NONE_U32: u32 = u32::MAX;
/// `.hcr` value kinds (see docs/HIVE_FORMAT.md), re-exported for
/// [`for_each_hive_value`] consumers.
pub const KIND_STRING: u8 = 0;
pub const KIND_INT: u8 = 1;
pub const KIND_BOOL: u8 = 2;
pub const KIND_BYTES: u8 = 3;
pub const KIND_HANDLE_REF: u8 = 4;
pub const KIND_CAPS: u8 = 5;

const MAX_PATH: usize = 160;
const MAX_DEPTH: usize = 16;

fn le_u32(b: &[u8], off: usize) -> Option<u32> {
    let s = b.get(off..off + 4)?;
    Some(u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
}

fn le_u64(b: &[u8], off: usize) -> Option<u64> {
    let s = b.get(off..off + 8)?;
    Some(u64::from_le_bytes([
        s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7],
    ]))
}

fn le_u16(b: &[u8], off: usize) -> Option<u16> {
    let s = b.get(off..off + 2)?;
    Some(u16::from_le_bytes([s[0], s[1]]))
}

struct Snapshot<'a> {
    bytes: &'a [u8],
    node_count: u32,
    value_count: u32,
}

impl<'a> Snapshot<'a> {
    fn node_field_u32(&self, idx: u32, off: usize) -> Option<u32> {
        if idx >= self.node_count {
            return None;
        }
        le_u32(self.bytes, idx as usize * NODE_SIZE + off)
    }

    fn pool(&self, off: u32, len: usize) -> Option<&'a [u8]> {
        self.bytes.get(off as usize..off as usize + len)
    }

    fn node_name(&self, idx: u32) -> Option<&'a [u8]> {
        let off = self.node_field_u32(idx, 8)?;
        let len = le_u16(self.bytes, idx as usize * NODE_SIZE + 12)? as usize;
        self.pool(off, len)
    }

    /// Value run `[start, end)` of node `idx`.
    fn value_range(&self, idx: u32) -> Option<(u32, u32)> {
        let start = self.node_field_u32(idx, 16)?;
        if start == NONE_U32 {
            return Some((NONE_U32, NONE_U32));
        }
        let mut ni = idx + 1;
        while ni < self.node_count {
            let fv = self.node_field_u32(ni, 16)?;
            if fv != NONE_U32 {
                return Some((start, fv));
            }
            ni += 1;
        }
        Some((start, self.value_count))
    }

    fn value_entry(&self, idx: u32) -> Option<ValueView<'a>> {
        if idx >= self.value_count {
            return None;
        }
        let base = self.node_count as usize * NODE_SIZE + idx as usize * VALUE_SIZE;
        let name_off = le_u32(self.bytes, base)?;
        let name_len = le_u16(self.bytes, base + 4)? as usize;
        let kind = *self.bytes.get(base + 6)?;
        let data_off = le_u32(self.bytes, base + 8)?;
        let data_len = le_u32(self.bytes, base + 12)? as usize;
        let int_value = le_u64(self.bytes, base + 16)? as i64;
        Some(ValueView {
            name: self.pool(name_off, name_len)?,
            kind,
            data: self.pool(data_off, data_len)?,
            int_value,
        })
    }
}

struct ValueView<'a> {
    name: &'a [u8],
    kind: u8,
    data: &'a [u8],
    int_value: i64,
}

impl InitConfig {
    /// Apply an `/etc/init.hcr` image. Returns `true` when the image was
    /// a valid .hcr (even if it set no keys), `false` when it is absent
    /// or malformed — callers fall back to the built-in defaults then.
    pub fn parse_hive_image(&mut self, image: &[u8]) -> bool {
        let Some(snap) = decode_head(image) else {
            return false;
        };
        let mut path = [0u8; MAX_PATH];
        let mut cb = |p: &[u8], kind: u8, data: &[u8], int_value: i64| {
            apply_hive_value(&mut *self, p, kind, data, int_value);
        };
        walk(&snap, 0, &mut path, 0, 0, &mut cb);
        true
    }
}

fn decode_head(image: &[u8]) -> Option<Snapshot<'_>> {
    if image.len() < HEADER_LEN || image.get(0..8) != Some(&MAGIC[..]) {
        return None;
    }
    if le_u32(image, 8)? != VERSION {
        return None;
    }
    let commit_count = le_u32(image, 28)?;
    let head = le_u32(image, 32)?;
    if commit_count == 0 || head >= commit_count {
        return None;
    }
    let cbase = HEADER_LEN + head as usize * COMMIT_SIZE;
    let snap_off = le_u64(image, cbase + 104)? as usize;
    let snap_len = le_u64(image, cbase + 112)? as usize;
    let node_count = le_u32(image, cbase + 120)?;
    let value_count = le_u32(image, cbase + 124)?;
    let bytes = image.get(snap_off..snap_off + snap_len)?;
    // Minimal shape check: tables must fit inside the snapshot.
    let need = node_count as usize * NODE_SIZE + value_count as usize * VALUE_SIZE;
    if bytes.len() < need {
        return None;
    }
    Some(Snapshot {
        bytes,
        node_count,
        value_count,
    })
}

/// One value of a HEAD snapshot, borrowed from the image. `data` is
/// the raw payload for string/bytes/handle/caps kinds; `int_value`
/// carries int and bool kinds.
pub struct HiveValue<'a> {
    pub kind: u8,
    pub data: &'a [u8],
    pub int_value: i64,
}

/// Walk every value of the HEAD snapshot of `image` (allocation-free),
/// invoking `f` with the full `/path` and the borrowed value. Returns
/// `false` when the image is absent/malformed. This is the generic
/// entry point init uses for the service registry and driver-manifest
/// grants; [`InitConfig::parse_hive_image`] is the init-config view.
pub fn for_each_hive_value<F: FnMut(&[u8], HiveValue<'_>)>(image: &[u8], mut f: F) -> bool {
    let Some(snap) = decode_head(image) else {
        return false;
    };
    let mut path = [0u8; MAX_PATH];
    let mut cb = |p: &[u8], kind: u8, data: &[u8], int_value: i64| {
        f(
            p,
            HiveValue {
                kind,
                data,
                int_value,
            },
        );
    };
    walk(&snap, 0, &mut path, 0, 0, &mut cb);
    true
}

fn walk<F: FnMut(&[u8], u8, &[u8], i64)>(
    snap: &Snapshot<'_>,
    idx: u32,
    path: &mut [u8; MAX_PATH],
    path_len: usize,
    depth: usize,
    cb: &mut F,
) {
    if depth > MAX_DEPTH || idx >= snap.node_count {
        return;
    }
    // Values owned by this node: /<path>/<value-name>
    if let Some((start, end)) = snap.value_range(idx) {
        if start != NONE_U32 {
            let mut vi = start;
            while vi < end {
                if let Some(ValueView {
                    name,
                    kind,
                    data,
                    int_value,
                }) = snap.value_entry(vi)
                {
                    // `path` is the owning node's path without a trailing
                    // slash (empty for the root): value path is
                    // `<path>/<name>`, or `/<name>` at the root.
                    let mut full = [0u8; MAX_PATH];
                    let mut n = 0usize;
                    if path_len == 0 {
                        full[n] = b'/';
                        n += 1;
                    } else {
                        let mut i = 0;
                        while i < path_len && n < MAX_PATH {
                            full[n] = path[i];
                            n += 1;
                            i += 1;
                        }
                        if n < MAX_PATH {
                            full[n] = b'/';
                            n += 1;
                        }
                    }
                    for &b in name {
                        if n < MAX_PATH {
                            full[n] = b;
                            n += 1;
                        }
                    }
                    cb(&full[..n], kind, data, int_value);
                }
                vi += 1;
            }
        }
    }
    // Children (contiguous run).
    let first_child = snap.node_field_u32(idx, 20).unwrap_or(NONE_U32);
    let child_count = snap.node_field_u32(idx, 24).unwrap_or(0);
    if first_child != NONE_U32 {
        let mut i = 0;
        while i < child_count {
            let child_idx = first_child + i;
            if child_idx <= idx {
                return; // malformed: fail closed
            }
            if let Some(name) = snap.node_name(child_idx) {
                let mut child_path = [0u8; MAX_PATH];
                let mut n = 0usize;
                let mut j = 0;
                while j < path_len && n < MAX_PATH {
                    child_path[n] = path[j];
                    n += 1;
                    j += 1;
                }
                if n < MAX_PATH {
                    child_path[n] = b'/';
                    n += 1;
                }
                for &b in name {
                    if n < MAX_PATH {
                        child_path[n] = b;
                        n += 1;
                    }
                }
                walk(snap, child_idx, &mut child_path, n, depth + 1, cb);
            }
            i += 1;
        }
    }
}

fn render_int(v: i64, out: &mut [u8; 24]) -> &[u8] {
    if v == 0 {
        out[0] = b'0';
        return &out[..1];
    }
    let neg = v < 0;
    let mut u = if neg { v.unsigned_abs() } else { v as u64 };
    let mut digits = [0u8; 20];
    let mut n = 0usize;
    while u > 0 {
        digits[n] = b'0' + (u % 10) as u8;
        u /= 10;
        n += 1;
    }
    let mut o = 0usize;
    if neg {
        out[o] = b'-';
        o += 1;
    }
    while n > 0 {
        n -= 1;
        out[o] = digits[n];
        o += 1;
    }
    &out[..o]
}

fn apply_hive_value(config: &mut InitConfig, path: &[u8], kind: u8, data: &[u8], int_value: i64) {
    // Render the value to text once (small fixed buffer), then map the
    // path to the legacy text key and reuse `apply`.
    let mut num_buf = [0u8; 24];
    let (key, value): (&[u8], &[u8]) = match kind {
        KIND_BOOL => (
            b"",
            if int_value != 0 {
                b"true" as &[u8]
            } else {
                b"false"
            },
        ),
        KIND_INT => (b"", render_int(int_value, &mut num_buf)),
        KIND_STRING | KIND_HANDLE_REF | KIND_CAPS => (b"", data),
        _ => return,
    };
    let _ = key;
    let text_key = match path {
        b"/init/log/screen" => b"log.screen" as &[u8],
        b"/init/splash" => b"splash",
        b"/init/splash/spinner" => b"splash.spinner",
        b"/init/splash/top" => b"splash.top",
        b"/init/splash/bottom" => b"splash.bottom",
        b"/init/splash/accent" => b"splash.accent",
        b"/init/splash/version" => b"splash.version",
        b"/init/timeout/default" => b"timeout.default",
        _ => {
            if let Some(rest) = strip_prefix(path, b"/init/timeout/") {
                // timeout.<id> — needs an owned key buffer.
                let mut kbuf = [0u8; MAX_PATH];
                kbuf[..8].copy_from_slice(b"timeout.");
                let mut n = 8usize;
                for &c in rest {
                    if n < MAX_PATH {
                        kbuf[n] = if c == b'/' { b'.' } else { c };
                        n += 1;
                    }
                }
                config.apply(&kbuf[..n], value);
                return;
            }
            if let Some(rest) = strip_prefix(path, b"/init/stage/") {
                let mut kbuf = [0u8; MAX_PATH];
                kbuf[..6].copy_from_slice(b"stage.");
                let mut n = 6usize;
                for &c in rest {
                    if n < MAX_PATH {
                        kbuf[n] = if c == b'/' { b'.' } else { c };
                        n += 1;
                    }
                }
                config.apply(&kbuf[..n], value);
                return;
            }
            return;
        }
    };
    config.apply(text_key, value);
}

fn strip_prefix<'a>(bytes: &'a [u8], prefix: &[u8]) -> Option<&'a [u8]> {
    if bytes.len() > prefix.len() && &bytes[..prefix.len()] == prefix {
        Some(&bytes[prefix.len()..])
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use huesos_hive::tree::TreeNode;
    use huesos_hive::Value;

    fn sample_image() -> Vec<u8> {
        let mut t = TreeNode::new("");
        t.set("/init/log/screen", Value::Bool(true));
        t.set("/init/splash/top", Value::Str("#112233".to_string()));
        t.set("/init/stage/storage", Value::Int(42));
        t.set(
            "/init/stage/storage/label",
            Value::Str("Slow disk".to_string()),
        );
        t.set("/init/timeout/default", Value::Int(99));
        huesos_hive::write_hcr(&t, 0)
    }

    #[test]
    fn hive_image_applies_known_keys() {
        let img = sample_image();
        let mut config = InitConfig::new().with_production_stages();
        assert!(config.parse_hive_image(&img));
        assert!(config.log_screen);
        assert_eq!(config.top.r, 0x11);
        assert_eq!(config.default_timeout_secs, 99);
        let storage = config.stages().iter().find(|s| s.id.eq_bytes(b"storage"));
        match storage {
            Some(s) => {
                assert_eq!(s.weight, 42);
                assert!(s.label.eq_bytes(b"Slow disk"));
            }
            None => assert!(false, "storage stage missing"),
        }
    }

    #[test]
    fn for_each_hive_value_walks_all_kinds() {
        let mut t = TreeNode::new("");
        t.set("/services/hived/critical", Value::Bool(false));
        t.set(
            "/drivers/input-host/caps/ioport",
            Value::Caps("@caps(Resource:ioport:96:1:excl)".to_string()),
        );
        t.set("/drivers/input-host/irq", Value::Int(1));
        let img = huesos_hive::write_hcr(&t, 0);
        let mut seen_bool = false;
        let mut seen_caps = false;
        let mut seen_int = false;
        let ok = for_each_hive_value(&img, |path, v| match path {
            b"/services/hived/critical" => {
                seen_bool = v.kind == KIND_BOOL && v.int_value == 0;
            }
            b"/drivers/input-host/caps/ioport" => {
                seen_caps = v.kind == KIND_CAPS && v.data == b"@caps(Resource:ioport:96:1:excl)";
            }
            b"/drivers/input-host/irq" => {
                seen_int = v.kind == KIND_INT && v.int_value == 1;
            }
            _ => {}
        });
        assert!(ok && seen_bool && seen_caps && seen_int);
        assert!(!for_each_hive_value(b"junk", |_, _| {}));
    }

    #[test]
    fn malformed_images_are_rejected() {
        let mut config = InitConfig::new();
        assert!(!config.parse_hive_image(b""));
        assert!(!config.parse_hive_image(b"HUESHCR1"));
        assert!(!config.parse_hive_image(&[0u8; 200]));
        let mut img = sample_image();
        if !img.is_empty() {
            img[0] = b'X';
        }
        assert!(!config.parse_hive_image(&img));
    }
}
