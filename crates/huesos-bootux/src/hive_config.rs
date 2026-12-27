//! Parse `/etc/init.hcr` into [`InitConfig`] via the shared zero-allocation
//! [`hive_reader`] crate (single source of truth for `.hcr` v1 decoding).
//!
//! Path mapping (hive path -> existing text key in [`InitConfig::apply`]):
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

use crate::config::InitConfig;

pub use hive_reader::{
    KIND_BOOL, KIND_BYTES, KIND_CAPS, KIND_HANDLE_REF, KIND_INT, KIND_STRING,
};

const MAX_PATH: usize = 160;

/// One value of a HEAD snapshot, borrowed from the image.
pub struct HiveValue<'a> {
    pub kind: u8,
    pub data: &'a [u8],
    pub int_value: i64,
}

impl InitConfig {
    /// Apply every recognized `/init/...` key in an `.hcr` v1 image.
    /// Returns `false` if the image is malformed or truncated.
    pub fn parse_hive_image(&mut self, image: &[u8]) -> bool {
        for_each_hive_value(image, |path, v| {
            apply_hive_value(self, path, v.kind, v.data, v.int_value);
        })
    }
}

/// Walk every value of the HEAD snapshot of `image` (allocation-free),
/// invoking `f` with the full `/path` and borrowed value. Returns `false`
/// when the image is absent or malformed.
pub fn for_each_hive_value<F: FnMut(&[u8], HiveValue<'_>)>(image: &[u8], mut f: F) -> bool {
    hive_reader::for_each_value(image, |path, view| {
        f(
            path,
            HiveValue {
                kind: view.kind,
                data: view.data,
                int_value: view.int_value,
            },
        );
    })
    .is_ok()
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
    let mut num_buf = [0u8; 24];
    let value: &[u8] = match kind {
        KIND_BOOL => {
            if int_value != 0 {
                b"true"
            } else {
                b"false"
            }
        }
        KIND_INT => render_int(int_value, &mut num_buf),
        KIND_STRING | KIND_HANDLE_REF | KIND_CAPS => data,
        _ => return,
    };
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
