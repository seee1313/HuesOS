//! HIVE-backed driver manifests.
//!
//! `/manifests/drivers.hcr` (hives/drivers/drivers.hrl) is the source
//! of truth for DriverHost manifests (hard cutover: the legacy
//! `/manifests/*.hdriver` text files are neither shipped nor read).

use alloc::format;
use alloc::string::String;

use huesos_hive::caps::parse_caps;
use huesos_hive::{HiveImage, Value};

use crate::bootfs::BootFs;
use crate::manifest::{parse_resource_grant, DynamicDriverHostManifest, IoPortRange};

/// BOOTFS path of the compiled driver-manifest hive.
pub const DRIVERS_HIVE_PATH: &str = "/manifests/drivers.hcr";
/// Cap on the hive image read into a stack buffer (shipped file ~2 KiB).
const MAX_HIVE_BYTES: usize = 4096;

/// Load `host`'s manifest from `/manifests/drivers.hcr` in BOOTFS.
pub fn load_manifest(bootfs: &BootFs, host: &str) -> Option<DynamicDriverHostManifest> {
    let mut buf = [0u8; MAX_HIVE_BYTES];
    let n = bootfs.read_file(DRIVERS_HIVE_PATH, &mut buf).ok()?;
    manifest_from_hive_image(&buf[..n], host)
}

/// Convert one `/drivers/<host>/...` subtree into a manifest.
/// Returns `None` when the subtree or its `elf` key is missing.
pub fn manifest_from_hive_image(image: &[u8], host: &str) -> Option<DynamicDriverHostManifest> {
    let img = HiveImage::new(image).ok()?;
    let base = format!("/drivers/{host}");
    let elf = img.get_str(&format!("{base}/elf")).ok()?;

    let mut manifest = DynamicDriverHostManifest::empty();
    copy_capped(&mut manifest.name, &mut manifest.name_len, host.as_bytes());
    copy_capped(
        &mut manifest.elf_path,
        &mut manifest.elf_path_len,
        elf.as_bytes(),
    );

    if let Ok(v) = img.get(&format!("{base}/critical")) {
        manifest.critical = v.as_bool().unwrap_or(false);
    }
    if let Ok(irq) = img.get_int(&format!("{base}/irq")) {
        if irq >= 0 && manifest.irq_count < 8 {
            manifest.irqs[manifest.irq_count] = irq as u32;
            manifest.irq_count += 1;
        }
    }
    if let Ok(ioport) = img.get_str(&format!("{base}/ioport")) {
        if let Some(range) = parse_ioport_range(ioport) {
            if manifest.io_port_count < 8 {
                manifest.io_ports[manifest.io_port_count] = range;
                manifest.io_port_count += 1;
            }
        }
    }
    if let Ok(provides) = img.get_str(&format!("{base}/provides")) {
        for part in provides.split(',') {
            let part = part.trim();
            if part.is_empty() || manifest.service_count >= 8 {
                continue;
            }
            let slot = &mut manifest.services[manifest.service_count];
            copy_capped(&mut slot.name, &mut slot.name_len, part.as_bytes());
            slot.required = true;
            manifest.service_count += 1;
        }
    }
    // Fine-grained grants live under /caps/<name> as @caps(...) values.
    if let Ok(caps_names) = img.ls(&format!("{base}/caps")) {
        for name in caps_names {
            if manifest.resource_count >= 8 {
                break;
            }
            let Ok(Value::Caps(text)) = img.get(&format!("{base}/caps/{name}")) else {
                continue;
            };
            if let Some(grant) = grant_from_caps(&text) {
                manifest.resources[manifest.resource_count] = grant;
                manifest.resource_count += 1;
            }
        }
    }
    Some(manifest)
}

fn copy_capped(dst: &mut [u8], len: &mut usize, src: &[u8]) {
    let n = src.len().min(dst.len());
    dst[..n].copy_from_slice(&src[..n]);
    *len = n;
}

fn parse_ioport_range(text: &str) -> Option<IoPortRange> {
    let (base_s, len_s) = text.split_once(':')?;
    let base = parse_u64_lit(base_s)? as u16;
    let len = parse_u64_lit(len_s)? as u16;
    Some(IoPortRange { base, len })
}

fn parse_u64_lit(s: &str) -> Option<u64> {
    if let Some(hex) = s.strip_prefix("0x") {
        u64::from_str_radix(hex, 16).ok()
    } else {
        s.parse::<u64>().ok()
    }
}

/// `@caps(Resource:ioport:96:1:excl)` -> ResourceGrantManifest via the
/// shared grant parser (kind/base/len/mode after the `Resource` tag).
fn grant_from_caps(text: &str) -> Option<crate::manifest::ResourceGrantManifest> {
    let (kind, args) = parse_caps(text)?;
    if kind != "Resource" || args.len() != 4 {
        return None;
    }
    let joined: String = args.join(":");
    parse_resource_grant(joined.as_bytes())
}
