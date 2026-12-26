//! `@caps` and handle-reference parsing.
//!
//! Syntax: `@caps(<Kind>:<arg>[:<arg>...])` e.g.
//! `@caps(MmioPartitionCap:0x1000:0x1000)`, `@caps(IrqMintCap:12)`,
//! `@caps(DeviceLease:3)`, `@caps(key-broker:wifi)`.
//! Handle refs: `<Kind>:<id>` e.g. `DeviceLease:3`.

use alloc::string::{String, ToString};
use alloc::vec::Vec;

/// Parse `@caps(...)` into `(kind, args)`. Returns `None` if not a caps expr.
pub fn parse_caps(s: &str) -> Option<(String, Vec<String>)> {
    let inner = s.strip_prefix("@caps(")?.strip_suffix(')')?;
    let mut parts = inner.split(':');
    let kind = parts.next()?.to_string();
    let args: Vec<String> = parts.map(|p| p.to_string()).collect();
    Some((kind, args))
}

/// Whether `s` is a `@caps(...)` annotation.
pub fn is_caps(s: &str) -> bool {
    s.starts_with("@caps(") && s.ends_with(')')
}

/// Parse a handle ref `Kind:id` into `(kind, id)`.
pub fn parse_handle_ref(s: &str) -> Option<(String, String)> {
    let mut parts = s.splitn(2, ':');
    let kind = parts.next()?.to_string();
    let id = parts.next()?.to_string();
    if kind.is_empty() || id.is_empty() {
        return None;
    }
    Some((kind, id))
}

/// Known handle/cap kinds in HuesOS.
pub const HANDLE_KINDS: &[&str] = &[
    "Handle",
    "VMO",
    "Channel",
    "Port",
    "DeviceLease",
    "MmioPartitionCap",
    "IrqMintCap",
    "IommuBindCap",
    "Resource",
    "Job",
    "Process",
    "Thread",
];

/// Whether `kind` is a linear/affine handle type (move-only, no copy).
pub fn is_linear_handle(kind: &str) -> bool {
    matches!(
        kind,
        "Handle"
            | "VMO"
            | "Channel"
            | "Port"
            | "DeviceLease"
            | "MmioPartitionCap"
            | "IrqMintCap"
            | "IommuBindCap"
            | "Resource"
    )
}
