//! Typed hive values.

use alloc::string::String;
use alloc::vec::Vec;

/// A typed value stored at a hive path.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Value {
    Str(String),
    Int(i64),
    Bool(bool),
    Bytes(Vec<u8>),
    /// Reference to a kernel handle, e.g. `DeviceLease:3`, `MmioPartitionCap:0x1000:0x1000`.
    HandleRef(String),
    /// `@caps(...)` annotation, e.g. `@caps(MmioPartitionCap:0x1000:0x1000)`.
    Caps(String),
    /// AES-256-GCM encrypted blob (`nonce||ct||tag`).
    Encrypted(Vec<u8>),
}

impl Value {
    pub fn kind_name(&self) -> &'static str {
        match self {
            Value::Str(_) => "string",
            Value::Int(_) => "int",
            Value::Bool(_) => "bool",
            Value::Bytes(_) => "bytes",
            Value::HandleRef(_) => "handle",
            Value::Caps(_) => "caps",
            Value::Encrypted(_) => "encrypted",
        }
    }

    pub fn as_str(&self) -> Option<&str> {
        match self {
            Value::Str(s) => Some(s),
            Value::HandleRef(s) | Value::Caps(s) => Some(s),
            _ => None,
        }
    }

    pub fn as_i64(&self) -> Option<i64> {
        match self {
            Value::Int(v) => Some(*v),
            Value::Bool(b) => Some(if *b { 1 } else { 0 }),
            _ => None,
        }
    }

    pub fn as_bool(&self) -> Option<bool> {
        match self {
            Value::Bool(b) => Some(*b),
            Value::Int(v) => Some(*v != 0),
            _ => None,
        }
    }

    pub fn as_bytes(&self) -> Option<&[u8]> {
        match self {
            Value::Bytes(b) | Value::Encrypted(b) => Some(b),
            Value::Str(s) => Some(s.as_bytes()),
            _ => None,
        }
    }
}
