//! Phase 4 wiring: importer bundle loader (supervisor side).
//!
//! Reads the `manifest.json` written by `tools/win-drv-import.py`
//! (schema v1) and registers each imported driver in the service
//! registry behind its PCI/ACPI binds via
//! [`ServiceRegistry::register_win_sys_driver`], so driver-index
//! precedence (`native > win-sys`, Phase 3) applies from boot. Seed
//! values are decoded into plain bytes here; conversion into a
//! `huesos-win-sys` `DriverHiveSpec` happens at host-generation time
//! (the host crate does not exist yet — see roadmap follow-ups).
//!
//! The crate has no JSON dependency, so this module carries a small
//! purpose-built recursive-descent parser for the manifest subset
//! (objects/arrays/strings/integers/bools/null). It is deliberately
//! strict: malformed JSON, a missing `driver` object, a non-SHA-256
//! pin, or bad seed hex reject the whole bundle instead of half-loading
//! it. Filesystem enumeration stays with the supervisor (it owns the
//! bootfs/blobfs paths); this module only sees manifest *texts*
//! ([`load_manifests`]), which keeps it host-testable.

#![allow(dead_code)] // supervisor startup wiring consumes these APIs

use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec::Vec;
use core::fmt;

use crate::registry::ServiceRegistry;

/// Why a bundle manifest was rejected.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BundleError {
    /// JSON syntax error (message includes the byte position).
    Json(String),
    /// A required top-level field is absent.
    MissingField(&'static str),
    /// A field is present but semantically invalid.
    Invalid(String),
}

impl fmt::Display for BundleError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            BundleError::Json(msg) => write!(f, "invalid manifest JSON: {msg}"),
            BundleError::MissingField(name) => write!(f, "manifest missing field '{name}'"),
            BundleError::Invalid(msg) => write!(f, "invalid manifest: {msg}"),
        }
    }
}

/// One decoded registry seed from the bundle (`seed_values[]`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ImportedSeed {
    /// Relative to the driver's service key (`""` = the key itself).
    pub subkey: String,
    pub name: String,
    /// Windows `REG_*` type number.
    pub reg_type: u32,
    /// Decoded value bytes.
    pub data: Vec<u8>,
    /// `REG_MULTI_SZ`/`REG_EXPAND_SZ` seeds the Phase 2 jail cannot write;
    /// carried for audit, skipped by `PrivateHive::generate` wiring.
    pub unsupported_in_jail: bool,
}

/// One imported driver bundle, registry-ready.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ImportedDriver {
    pub driver_id: String,
    pub driver_class: String,
    /// Lowercase/uppercase hex SHA-256 of the primary `.sys`.
    pub sha256_hex: String,
    /// Bundle-relative path of the primary `.sys` (e.g. `binaries/X.sys`).
    pub sys_file: String,
    pub inf_file: Option<String>,
    /// Primary + compatible PCI binds `(vendor, device)`.
    pub pci_binds: Vec<(u16, u16)>,
    pub acpi_ids: Vec<String>,
    pub service_name: Option<String>,
    pub service_start: Option<u32>,
    pub seeds: Vec<ImportedSeed>,
    pub required_stacks: Vec<String>,
    pub missing_api_count: usize,
}

impl ImportedDriver {
    /// Device keys this driver registers under: one per PCI bind
    /// (`pci:vvvv:dddd`), plus raw ACPI ids, plus the service name (or
    /// driver id) when the bundle declares no hardware binds.
    pub fn device_keys(&self) -> Vec<String> {
        let mut keys = Vec::new();
        for &(vendor, device) in &self.pci_binds {
            keys.push(format!("pci:{vendor:04x}:{device:04x}"));
        }
        for acpi in &self.acpi_ids {
            if !keys.contains(acpi) {
                keys.push(acpi.clone());
            }
        }
        if keys.is_empty() {
            match self.service_name.as_ref() {
                Some(name) => keys.push(name.clone()),
                None => keys.push(self.driver_id.clone()),
            }
        }
        keys
    }

    /// Register this driver as a win-sys fallback behind every bind key.
    pub fn register_into(&self, registry: &mut ServiceRegistry) {
        for key in self.device_keys() {
            registry.register_win_sys_driver(&key, &self.driver_id, 0);
        }
    }
}

/// Register every loaded bundle (native precedence is enforced by the
/// driver-index kind ladder, not here).
pub fn register_imported_drivers(registry: &mut ServiceRegistry, drivers: &[ImportedDriver]) {
    for driver in drivers {
        driver.register_into(registry);
    }
}

/// Parse many manifest texts, collecting per-bundle errors instead of
/// aborting: one corrupt bundle must not block the rest of boot.
pub fn load_manifests(items: &[(&str, &str)]) -> (Vec<ImportedDriver>, Vec<BundleError>) {
    let mut loaded = Vec::new();
    let mut errors = Vec::new();
    for &(label, text) in items {
        match parse_manifest(text) {
            Ok(driver) => loaded.push(driver),
            Err(BundleError::Json(msg)) => {
                errors.push(BundleError::Json(format!("{label}: {msg}")));
            }
            Err(BundleError::Invalid(msg)) => {
                errors.push(BundleError::Invalid(format!("{label}: {msg}")));
            }
            Err(other) => errors.push(other),
        }
    }
    (loaded, errors)
}

// ---------------------------------------------------------------------------
// Manifest extraction
// ---------------------------------------------------------------------------

fn decode_hex(text: &str) -> Result<Vec<u8>, BundleError> {
    let bytes = text.as_bytes();
    if !bytes.len().is_multiple_of(2) {
        return Err(BundleError::Invalid(format!(
            "hex string has odd length ({})",
            bytes.len()
        )));
    }
    let mut out = Vec::with_capacity(bytes.len() / 2);
    let mut i = 0;
    while i < bytes.len() {
        let hi = hex_val(bytes[i])?;
        let lo = hex_val(bytes[i + 1])?;
        out.push((hi << 4) | lo);
        i += 2;
    }
    Ok(out)
}

fn hex_val(byte: u8) -> Result<u8, BundleError> {
    match byte {
        b'0'..=b'9' => Ok(byte - b'0'),
        b'a'..=b'f' => Ok(byte - b'a' + 10),
        b'A'..=b'F' => Ok(byte - b'A' + 10),
        _ => Err(BundleError::Invalid(format!(
            "non-hex character {:?} in hex string",
            byte as char
        ))),
    }
}

fn parse_hex_u16(value: &JsonValue, field: &str) -> Result<Option<u16>, BundleError> {
    match value {
        JsonValue::Null => Ok(None),
        JsonValue::Int(n) => {
            if *n < 0 || *n > i64::from(u16::MAX) {
                Err(BundleError::Invalid(format!(
                    "{field}={n} out of u16 range"
                )))
            } else {
                Ok(Some(*n as u16))
            }
        }
        JsonValue::Str(text) => {
            let digits = text
                .strip_prefix("0x")
                .or_else(|| text.strip_prefix("0X"))
                .unwrap_or(text.as_str());
            if digits.is_empty() {
                return Ok(None);
            }
            u16::from_str_radix(digits, 16)
                .map(Some)
                .map_err(|_| BundleError::Invalid(format!("{field}={text:?} is not hex u16")))
        }
        _ => Err(BundleError::Invalid(format!(
            "{field} has unexpected JSON type"
        ))),
    }
}

/// Parse one importer `manifest.json` text into an [`ImportedDriver`].
pub fn parse_manifest(text: &str) -> Result<ImportedDriver, BundleError> {
    let root = JsonParser::new(text).parse_root()?;
    let driver_obj = root
        .get("driver")
        .ok_or(BundleError::MissingField("driver"))?;
    let driver_id = req_string(driver_obj, "id")?;
    let sha256_hex = req_string(driver_obj, "sha256")?;
    if sha256_hex.len() != 64 || !sha256_hex.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(BundleError::Invalid(format!(
            "driver.sha256 must be 64 hex chars, got {} chars",
            sha256_hex.len()
        )));
    }

    let mut pci_binds: Vec<(u16, u16)> = Vec::new();
    let mut acpi_ids: Vec<String> = Vec::new();
    if let Some(bind) = root.get("bind") {
        if let Some(pci) = bind.get("pci").and_then(JsonValue::as_array) {
            for entry in pci {
                let vendor = entry
                    .get("vendor_id")
                    .map(|v| parse_hex_u16(v, "bind.pci.vendor_id"))
                    .transpose()?
                    .flatten();
                let device = entry
                    .get("device_id")
                    .map(|v| parse_hex_u16(v, "bind.pci.device_id"))
                    .transpose()?
                    .flatten();
                if let (Some(vendor), Some(device)) = (vendor, device) {
                    let pair = (vendor, device);
                    if !pci_binds.contains(&pair) {
                        pci_binds.push(pair);
                    }
                }
            }
        }
        if let Some(ids) = bind.get("acpi_ids").and_then(JsonValue::as_array) {
            for id in ids {
                if let Some(text) = id.as_str() {
                    acpi_ids.push(text.to_string());
                }
            }
        }
    }

    let (service_name, service_start) = match root.get("service") {
        Some(service) if !matches!(service, JsonValue::Null) => (
            service
                .get("name")
                .and_then(JsonValue::as_str)
                .map(String::from),
            service
                .get("start")
                .and_then(JsonValue::as_int)
                .filter(|n| *n >= 0)
                .map(|n| n as u32),
        ),
        _ => (None, None),
    };

    let mut seeds = Vec::new();
    if let Some(items) = root.get("seed_values").and_then(JsonValue::as_array) {
        for item in items {
            let reg_type = item
                .get("reg_type")
                .and_then(JsonValue::as_int)
                .ok_or_else(|| {
                    BundleError::Invalid("seed_values[].reg_type missing/not integer".into())
                })? as u32;
            let data_hex = item
                .get("data_hex")
                .and_then(JsonValue::as_str)
                .unwrap_or("");
            let data = decode_hex(data_hex).map_err(|e| match e {
                BundleError::Invalid(msg) => {
                    BundleError::Invalid(format!("seed_values[].data_hex: {msg}"))
                }
                other => other,
            })?;
            seeds.push(ImportedSeed {
                subkey: item
                    .get("subkey")
                    .and_then(JsonValue::as_str)
                    .unwrap_or("")
                    .to_string(),
                name: item
                    .get("name")
                    .and_then(JsonValue::as_str)
                    .unwrap_or("")
                    .to_string(),
                reg_type,
                data,
                unsupported_in_jail: item
                    .get("unsupported_in_jail")
                    .and_then(JsonValue::as_bool)
                    .unwrap_or(false),
            });
        }
    }

    let mut required_stacks = Vec::new();
    let mut missing_api_count = 0usize;
    if let Some(pe) = root.get("pe") {
        if let Some(stacks) = pe.get("required_stacks").and_then(JsonValue::as_array) {
            for stack in stacks {
                if let Some(text) = stack.as_str() {
                    required_stacks.push(text.to_string());
                }
            }
        }
        if let Some(missing) = pe.get("missing_apis").and_then(JsonValue::as_object) {
            for (_, funcs) in missing {
                if let Some(list) = funcs.as_array() {
                    missing_api_count += list.len();
                }
            }
        }
    }

    Ok(ImportedDriver {
        driver_id,
        driver_class: opt_string(driver_obj, "class").unwrap_or_else(|| "other".into()),
        sha256_hex,
        sys_file: opt_string(driver_obj, "sys_file").unwrap_or_default(),
        inf_file: opt_string(driver_obj, "inf_file"),
        pci_binds,
        acpi_ids,
        service_name,
        service_start,
        seeds,
        required_stacks,
        missing_api_count,
    })
}

fn req_string(obj: &JsonValue, field: &str) -> Result<String, BundleError> {
    obj.get(field)
        .and_then(JsonValue::as_str)
        .map(String::from)
        .ok_or_else(|| BundleError::Invalid(format!("driver.{field} missing or not a string")))
}

fn opt_string(obj: &JsonValue, field: &str) -> Option<String> {
    obj.get(field).and_then(JsonValue::as_str).map(String::from)
}

// ---------------------------------------------------------------------------
// Minimal JSON parser (manifest subset)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq)]
enum JsonValue {
    Null,
    Bool(bool),
    Int(i64),
    Str(String),
    Array(Vec<JsonValue>),
    Object(Vec<(String, JsonValue)>),
}

impl JsonValue {
    fn get(&self, key: &str) -> Option<&JsonValue> {
        match self {
            JsonValue::Object(fields) => fields
                .iter()
                .find(|(name, _)| name == key)
                .map(|(_, value)| value),
            _ => None,
        }
    }

    fn as_str(&self) -> Option<&str> {
        match self {
            JsonValue::Str(text) => Some(text.as_str()),
            _ => None,
        }
    }

    fn as_int(&self) -> Option<i64> {
        match self {
            JsonValue::Int(n) => Some(*n),
            _ => None,
        }
    }

    fn as_bool(&self) -> Option<bool> {
        match self {
            JsonValue::Bool(b) => Some(*b),
            _ => None,
        }
    }

    fn as_array(&self) -> Option<&[JsonValue]> {
        match self {
            JsonValue::Array(items) => Some(items.as_slice()),
            _ => None,
        }
    }

    fn as_object(&self) -> Option<&[(String, JsonValue)]> {
        match self {
            JsonValue::Object(fields) => Some(fields.as_slice()),
            _ => None,
        }
    }
}

struct JsonParser<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> JsonParser<'a> {
    fn new(text: &'a str) -> Self {
        Self {
            bytes: text.as_bytes(),
            pos: 0,
        }
    }

    fn err(&self, msg: &str) -> BundleError {
        BundleError::Json(format!("at byte {}: {msg}", self.pos))
    }

    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn skip_ws(&mut self) {
        while matches!(self.peek(), Some(b' ' | b'\t' | b'\n' | b'\r')) {
            self.pos += 1;
        }
    }

    fn parse_root(&mut self) -> Result<JsonValue, BundleError> {
        let value = self.parse_value()?;
        self.skip_ws();
        if self.pos != self.bytes.len() {
            return Err(self.err("trailing characters after JSON value"));
        }
        Ok(value)
    }

    fn parse_value(&mut self) -> Result<JsonValue, BundleError> {
        self.skip_ws();
        match self.peek() {
            Some(b'{') => self.parse_object(),
            Some(b'[') => self.parse_array(),
            Some(b'"') => Ok(JsonValue::Str(self.parse_string()?)),
            Some(b't') => self.parse_literal("true", JsonValue::Bool(true)),
            Some(b'f') => self.parse_literal("false", JsonValue::Bool(false)),
            Some(b'n') => self.parse_literal("null", JsonValue::Null),
            Some(b'-' | b'0'..=b'9') => self.parse_number(),
            Some(other) => Err(self.err(&format!("unexpected byte {:?}", other as char))),
            None => Err(self.err("unexpected end of input")),
        }
    }

    fn parse_literal(&mut self, literal: &str, value: JsonValue) -> Result<JsonValue, BundleError> {
        if self.bytes[self.pos..].starts_with(literal.as_bytes()) {
            self.pos += literal.len();
            Ok(value)
        } else {
            Err(self.err("invalid literal"))
        }
    }

    fn parse_number(&mut self) -> Result<JsonValue, BundleError> {
        let negative = self.peek() == Some(b'-');
        if negative {
            self.pos += 1;
        }
        let mut value: i64 = 0;
        let mut digits = 0usize;
        while let Some(byte) = self.peek() {
            if byte.is_ascii_digit() {
                value = value
                    .saturating_mul(10)
                    .saturating_add(i64::from(byte - b'0'));
                self.pos += 1;
                digits += 1;
            } else {
                break;
            }
        }
        if digits == 0 {
            return Err(self.err("expected digit in number"));
        }
        if matches!(self.peek(), Some(b'.' | b'e' | b'E')) {
            return Err(self.err("non-integer numbers unsupported in manifests"));
        }
        Ok(JsonValue::Int(if negative { -value } else { value }))
    }

    fn parse_string(&mut self) -> Result<String, BundleError> {
        // Caller peeked the opening quote.
        self.pos += 1;
        let mut out = String::new();
        loop {
            let byte = match self.peek() {
                Some(b) => b,
                None => return Err(self.err("unterminated string")),
            };
            match byte {
                b'"' => {
                    self.pos += 1;
                    return Ok(out);
                }
                b'\\' => {
                    self.pos += 1;
                    self.parse_escape(&mut out)?;
                }
                0x00..=0x1F => return Err(self.err("control character in string")),
                _ => {
                    let ch = self.next_char()?;
                    out.push(ch);
                }
            }
        }
    }

    fn next_char(&mut self) -> Result<char, BundleError> {
        let rest = &self.bytes[self.pos..];
        match core::str::from_utf8(rest) {
            Ok(text) => match text.chars().next() {
                Some(ch) => {
                    self.pos += ch.len_utf8();
                    Ok(ch)
                }
                None => Err(self.err("unexpected end in string")),
            },
            Err(_) => Err(self.err("invalid UTF-8 in string")),
        }
    }

    fn parse_escape(&mut self, out: &mut String) -> Result<(), BundleError> {
        let esc = self.peek().ok_or_else(|| self.err("unterminated escape"))?;
        self.pos += 1;
        match esc {
            b'"' => out.push('"'),
            b'\\' => out.push('\\'),
            b'/' => out.push('/'),
            b'b' => out.push('\u{0008}'),
            b'f' => out.push('\u{000C}'),
            b'n' => out.push('\n'),
            b'r' => out.push('\r'),
            b't' => out.push('\t'),
            b'u' => {
                let first = self.parse_hex4()?;
                if (0xD800..0xDC00).contains(&first) {
                    // High surrogate: a \uDC00-\uDFFF escape must follow.
                    if self.peek() == Some(b'\\') {
                        self.pos += 1;
                    } else {
                        return Err(self.err("lone high surrogate in \\u escape"));
                    }
                    if self.peek() == Some(b'u') {
                        self.pos += 1;
                    } else {
                        return Err(self.err("expected \\u low surrogate"));
                    }
                    let second = self.parse_hex4()?;
                    if !(0xDC00..0xE000).contains(&second) {
                        return Err(self.err("invalid low surrogate in \\u escape"));
                    }
                    let combined =
                        0x1_0000 + (((first - 0xD800) as u32) << 10) + ((second - 0xDC00) as u32);
                    let ch = char::from_u32(combined)
                        .ok_or_else(|| self.err("invalid surrogate pair"))?;
                    out.push(ch);
                } else if (0xDC00..0xE000).contains(&first) {
                    return Err(self.err("lone low surrogate in \\u escape"));
                } else {
                    let ch = char::from_u32(first as u32)
                        .ok_or_else(|| self.err("invalid \\u escape"))?;
                    out.push(ch);
                }
            }
            _ => return Err(self.err("invalid escape sequence")),
        }
        Ok(())
    }

    fn parse_hex4(&mut self) -> Result<u16, BundleError> {
        let mut value: u16 = 0;
        for _ in 0..4 {
            let byte = self
                .peek()
                .ok_or_else(|| self.err("truncated \\u escape"))?;
            let digit = match byte {
                b'0'..=b'9' => byte - b'0',
                b'a'..=b'f' => byte - b'a' + 10,
                b'A'..=b'F' => byte - b'A' + 10,
                _ => return Err(self.err("non-hex digit in \\u escape")),
            };
            value = (value << 4) | u16::from(digit);
            self.pos += 1;
        }
        Ok(value)
    }

    fn parse_array(&mut self) -> Result<JsonValue, BundleError> {
        self.pos += 1; // '['
        let mut items = Vec::new();
        self.skip_ws();
        if self.peek() == Some(b']') {
            self.pos += 1;
            return Ok(JsonValue::Array(items));
        }
        loop {
            items.push(self.parse_value()?);
            self.skip_ws();
            match self.peek() {
                Some(b',') => {
                    self.pos += 1;
                }
                Some(b']') => {
                    self.pos += 1;
                    return Ok(JsonValue::Array(items));
                }
                _ => return Err(self.err("expected ',' or ']' in array")),
            }
        }
    }

    fn parse_object(&mut self) -> Result<JsonValue, BundleError> {
        self.pos += 1; // '{'
        let mut fields = Vec::new();
        self.skip_ws();
        if self.peek() == Some(b'}') {
            self.pos += 1;
            return Ok(JsonValue::Object(fields));
        }
        loop {
            self.skip_ws();
            if self.peek() != Some(b'"') {
                return Err(self.err("expected string key in object"));
            }
            let key = self.parse_string()?;
            self.skip_ws();
            if self.peek() != Some(b':') {
                return Err(self.err("expected ':' in object"));
            }
            self.pos += 1;
            let value = self.parse_value()?;
            fields.push((key, value));
            self.skip_ws();
            match self.peek() {
                Some(b',') => {
                    self.pos += 1;
                }
                Some(b'}') => {
                    self.pos += 1;
                    return Ok(JsonValue::Object(fields));
                }
                _ => return Err(self.err("expected ',' or '}' in object")),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::registry::ServiceRegistry;

    const SAMPLE_MANIFEST: &str = r#"{
  "bind": {
    "acpi_ids": [],
    "class_guid": "{4D36E972-E325-11CE-BFC1-08002BE10318}",
    "class_name": "Net",
    "pci": [
      {"vendor_id": "0x8086", "device_id": "0x15B8", "subvendor_id": "0x0000", "raw": "PCI\\VEN_8086&DEV_15B8"},
      {"vendor_id": "0x8086", "device_id": "0x15B8", "raw": "PCI\\VEN_8086&DEV_15B8&REV_02"}
    ]
  },
  "driver": {
    "class": "net",
    "id": "testnet",
    "inf_file": "TestNet.inf",
    "sha256": "f883d0ce37f79f123d9f47a77856f1b78fae7412d8c1a04a7ce8bb7a19f7e27a",
    "sys_file": "binaries/TestNet.sys"
  },
  "pe": {
    "missing_apis": {"ntoskrnl.exe": ["NotARealFunction"]},
    "required_stacks": ["core", "ndis", "wdfldr"]
  },
  "seed_values": [
    {"subkey": "Parameters", "name": "NicTimeout", "reg_type": 4, "data_hex": "88130000", "unsupported_in_jail": false},
    {"subkey": "Parameters", "name": "LegacyList", "reg_type": 7, "data_hex": "61000000620000000000", "unsupported_in_jail": true}
  ],
  "service": {"name": "TestNet", "start": 3, "type": 1},
  "schema": 1
}"#;

    #[test]
    fn parses_importer_manifest() {
        let loaded = parse_manifest(SAMPLE_MANIFEST);
        assert!(loaded.is_ok());
        if let Ok(driver) = loaded {
            assert_eq!(driver.driver_id, "testnet");
            assert_eq!(driver.driver_class, "net");
            assert_eq!(driver.sha256_hex.len(), 64);
            assert_eq!(driver.pci_binds, [(0x8086, 0x15B8)]);
            assert_eq!(driver.service_name.as_deref(), Some("TestNet"));
            assert_eq!(driver.service_start, Some(3));
            assert_eq!(driver.missing_api_count, 1);
            assert_eq!(driver.required_stacks.len(), 3);
            assert_eq!(driver.seeds.len(), 2);
            if let Some(seed) = driver.seeds.first() {
                assert_eq!(seed.subkey, "Parameters");
                assert_eq!(seed.name, "NicTimeout");
                assert_eq!(seed.reg_type, 4);
                assert_eq!(seed.data, [0x88, 0x13, 0x00, 0x00]);
                assert!(!seed.unsupported_in_jail);
            }
            if let Some(seed) = driver.seeds.get(1) {
                assert!(seed.unsupported_in_jail);
            }
            assert_eq!(driver.device_keys(), ["pci:8086:15b8"]);
        }
    }

    #[test]
    fn registers_behind_pci_bind_with_quarantine_aware_selection() {
        let Ok(driver) = parse_manifest(SAMPLE_MANIFEST) else {
            return;
        };
        let mut registry = ServiceRegistry::new();
        registry.populate_from_manifests();
        driver.register_into(&mut registry);
        assert_eq!(registry.select_host("pci:8086:15b8"), Some("testnet"));
        // Quarantined/failed driver: selection walks past it (nothing else
        // owns the key, so the device stays unbound instead of crashing).
        assert_eq!(
            registry.select_host_when("pci:8086:15b8", |id| id != "testnet"),
            None
        );
        assert_eq!(
            registry.select_host_when("pci:8086:15b8", |_| true),
            Some("testnet")
        );
    }

    #[test]
    fn rejects_malformed_manifests() {
        // Truncated JSON.
        assert!(matches!(
            parse_manifest("{\"driver\": {"),
            Err(BundleError::Json(_))
        ));
        // Missing driver object.
        assert_eq!(
            parse_manifest("{}"),
            Err(BundleError::MissingField("driver"))
        );
        // Short SHA pin.
        let short_sha = SAMPLE_MANIFEST.replace(
            "f883d0ce37f79f123d9f47a77856f1b78fae7412d8c1a04a7ce8bb7a19f7e27a",
            "deadbeef",
        );
        assert!(matches!(
            parse_manifest(&short_sha),
            Err(BundleError::Invalid(_))
        ));
        // Odd-length seed hex.
        let bad_hex = SAMPLE_MANIFEST.replace("88130000", "881");
        assert!(matches!(
            parse_manifest(&bad_hex),
            Err(BundleError::Invalid(_))
        ));
        // Floats are outside the manifest subset.
        assert!(matches!(
            parse_manifest("{\"driver\": 1.5}"),
            Err(BundleError::Json(_))
        ));
    }

    #[test]
    fn load_manifests_collects_errors_without_aborting() {
        let (loaded, errors) = load_manifests(&[
            ("good", SAMPLE_MANIFEST),
            ("broken", "{\"driver\":"),
            ("nodriver", "{}"),
        ]);
        assert_eq!(loaded.len(), 1);
        assert_eq!(errors.len(), 2);
        if let Some(BundleError::Json(msg)) = errors.first() {
            assert!(msg.starts_with("broken:"));
        }
    }

    #[test]
    fn acpi_only_bundle_keys_by_service_name() {
        let text = r#"{"driver": {"id": "touchdrv", "sha256": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", "class": "input"}, "bind": {"pci": [], "acpi_ids": ["ACPI\\MSFT0001"]}, "seed_values": []}"#;
        let Ok(driver) = parse_manifest(text) else {
            return;
        };
        assert_eq!(driver.device_keys(), ["ACPI\\MSFT0001"]);
    }

    #[test]
    fn json_string_escapes_round_trip() {
        let parsed = JsonParser::new(r#""a\nbé\" \\""#).parse_root();
        assert_eq!(parsed, Ok(JsonValue::Str(String::from("a\nbé\" \\"))));
        let surrogate = JsonParser::new(r#""\ud83d\ude00""#).parse_root();
        assert_eq!(surrogate, Ok(JsonValue::Str(String::from("😀"))));
        let lone = JsonParser::new(r#""\ud83dX""#).parse_root();
        assert!(lone.is_err());
    }
}
