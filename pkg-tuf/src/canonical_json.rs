//! Canonical JSON serialization for TUF signing.
//!
//! Per the TUF spec, the bytes that get signed for a metadata role are the
//! canonical-JSON encoding of the `signed` object. Canonical JSON:
//!
//! - Object keys are sorted lexicographically by code point.
//! - No insignificant whitespace.
//! - Strings escape only `\"` and `\\`; all other UTF-8 passes through.
//! - Numbers are integers only; floats are rejected.
//! - UTF-8 output.
//!
//! We canonicalize via `serde_json::Value` and walk the tree explicitly.
//! Key order is enforced by sorting at encode time inside `write_value`
//! rather than relying on `serde_json::Map`'s underlying type: cargo
//! feature unification is global, and any crate anywhere in the
//! workspace graph that turns on `serde_json/preserve_order` would
//! flip `Map<String, Value>` to `IndexMap` and silently break the
//! canonical-key-order requirement. Explicit sorting makes the encoder
//! robust against that feature graph regardless of who downstream
//! pulls what in.

use serde::Serialize;
use serde_json::Value;

use crate::Error;

pub fn to_bytes<T: Serialize>(v: &T) -> Result<Vec<u8>, Error> {
    let value = serde_json::to_value(v)?;
    let mut out = Vec::new();
    write_value(&mut out, &value)?;
    Ok(out)
}

fn write_value(out: &mut Vec<u8>, v: &Value) -> Result<(), Error> {
    match v {
        Value::Null => out.extend_from_slice(b"null"),
        Value::Bool(true) => out.extend_from_slice(b"true"),
        Value::Bool(false) => out.extend_from_slice(b"false"),
        Value::Number(n) => {
            if let Some(i) = n.as_i64() {
                let s = i.to_string();
                out.extend_from_slice(s.as_bytes());
            } else if let Some(u) = n.as_u64() {
                let s = u.to_string();
                out.extend_from_slice(s.as_bytes());
            } else {
                return Err(Error::NonIntegerNumber);
            }
        }
        Value::String(s) => write_string(out, s),
        Value::Array(arr) => {
            out.push(b'[');
            for (i, item) in arr.iter().enumerate() {
                if i > 0 {
                    out.push(b',');
                }
                write_value(out, item)?;
            }
            out.push(b']');
        }
        Value::Object(map) => {
            // Sort keys explicitly here rather than relying on
            // serde_json::Map's underlying type being BTreeMap. Cargo
            // feature unification is global: any crate anywhere in
            // the workspace graph that turns on
            // serde_json/preserve_order flips Map<String, Value> to
            // IndexMap (insertion-ordered), which would silently
            // produce non-canonical bytes here. Sorting in the
            // encoder makes the output robust regardless of which
            // feature graph is active downstream.
            let mut entries: Vec<(&String, &Value)> = map.iter().collect();
            entries.sort_by(|a, b| a.0.cmp(b.0));
            out.push(b'{');
            for (i, (k, val)) in entries.iter().enumerate() {
                if i > 0 {
                    out.push(b',');
                }
                write_string(out, k);
                out.push(b':');
                write_value(out, val)?;
            }
            out.push(b'}');
        }
    }
    Ok(())
}

fn write_string(out: &mut Vec<u8>, s: &str) {
    out.push(b'"');
    for ch in s.chars() {
        match ch {
            '"' => out.extend_from_slice(b"\\\""),
            '\\' => out.extend_from_slice(b"\\\\"),
            c => {
                let mut buf = [0u8; 4];
                let encoded = c.encode_utf8(&mut buf);
                out.extend_from_slice(encoded.as_bytes());
            }
        }
    }
    out.push(b'"');
}
