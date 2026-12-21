#![forbid(unsafe_code)]
//! Canonical encodings.
//!
//! - [`CanonicalV1Legacy`] reproduces the byte string hashed by the current
//!   Python `Event._compute_hash()` so historical events remain verifiable.
//! - [`CanonicalV2`] is the strict encoding for new writes: compact JSON,
//!   sorted object keys, no floats, lowercase hex, explicit nulls.

use std::fmt::Write as _;

use agentrsi_types::{EventContent, Hash256, SchemaVersion};
use serde_json::Value;

pub const EVENT_DOMAIN_V2: &[u8] = b"AgentRSI/event/v2\0";
pub const SIGNATURE_DOMAIN_V2: &[u8] = b"AgentRSI/event-signature/v2\0";
pub const APPROVAL_DOMAIN_V2: &[u8] = b"AgentRSI/approval/v2\0";
pub const CHECKPOINT_DOMAIN_V2: &[u8] = b"AgentRSI/checkpoint/v2\0";
/// V3 checkpoint digest and witness-signature domain. The V3 head binds the
/// full stream identity `(tenant, stream_id, version, head_hash)` so two
/// tenants with the same stream id can never collapse into the same digest.
pub const CHECKPOINT_DOMAIN_V3: &[u8] = b"AgentRSI/checkpoint/v3\0";
pub const SNAPSHOT_DOMAIN_V2: &[u8] = b"AgentRSI/snapshot/v2\0";
/// V3 snapshot provenance domain, binding tenant alongside stream id,
/// version and head hash.
pub const SNAPSHOT_DOMAIN_V3: &[u8] = b"AgentRSI/snapshot/v3\0";
pub const TRANSPARENCY_ENTRY_DOMAIN_V2: &[u8] = b"AgentRSI/transparency-entry/v2\0";
pub const TRANSPARENCY_TREE_HEAD_DOMAIN_V2: &[u8] = b"AgentRSI/transparency-tree-head/v2\0";
/// V2 archive entry and tree-head domains used by archives whose checkpoints
/// carry V3 tenant-bound stream heads. V1 archives keep the V2 domains above.
pub const TRANSPARENCY_ENTRY_DOMAIN_V3: &[u8] = b"AgentRSI/transparency-entry/v3\0";
pub const TRANSPARENCY_TREE_HEAD_DOMAIN_V3: &[u8] = b"AgentRSI/transparency-tree-head/v3\0";
/// Supply-chain release manifest domain (ADR-015). Distinct from event,
/// snapshot, checkpoint and transparency domains so no signature is
/// interchangeable between them.
pub const RELEASE_MANIFEST_DOMAIN_V1: &[u8] = b"AgentRSI/release-manifest/v1\0";

pub const LEGACY_CANON_VERSION: &str = "1.0";

/// Untrusted input limits (ADR-002, blueprint §7.1 rule 12).
pub const MAX_CANON_BYTES: usize = 4 * 1024 * 1024;
pub const MAX_CANON_DEPTH: usize = 32;
pub const MAX_CANON_ITEMS: usize = 100_000;
pub const MAX_CANON_KEY_LEN: usize = 1024;

#[derive(Debug, thiserror::Error, Clone, PartialEq, Eq)]
pub enum CodecError {
    #[error("unsupported schema version {0}")]
    UnsupportedSchema(u32),
    #[error("value is not allowed in canonical encoding: {0}")]
    InvalidValue(String),
    #[error("input exceeds limit: {0}")]
    LimitExceeded(String),
    #[error("payload nesting depth exceeds {0}")]
    DepthExceeded(usize),
}

// ---------------------------------------------------------------------------
// Canonical value: a restricted JSON value with no floating point.
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, PartialEq)]
pub enum CanonicalValue {
    Null,
    Bool(bool),
    Int(i64),
    UInt(u64),
    Str(String),
    Array(Vec<CanonicalValue>),
    Object(BTreeMap<String, CanonicalValue>),
}

pub type BTreeMap<K, V> = std::collections::BTreeMap<K, V>;

impl CanonicalValue {
    pub fn encode(&self) -> String {
        let mut out = String::new();
        self.write(&mut out, 0)
            .expect("writing to String cannot fail");
        out
    }

    fn write(&self, out: &mut String, depth: usize) -> std::fmt::Result {
        if depth > 64 {
            return Err(std::fmt::Error);
        }
        match self {
            Self::Null => out.push_str("null"),
            Self::Bool(v) => out.push_str(if *v { "true" } else { "false" }),
            Self::Int(v) => write!(out, "{v}")?,
            Self::UInt(v) => write!(out, "{v}")?,
            Self::Str(v) => write_json_string(out, v)?,
            Self::Array(items) => {
                out.push('[');
                for (i, item) in items.iter().enumerate() {
                    if i > 0 {
                        out.push(',');
                    }
                    item.write(out, depth + 1)?;
                }
                out.push(']');
            }
            Self::Object(map) => {
                out.push('{');
                for (i, (key, value)) in map.iter().enumerate() {
                    if i > 0 {
                        out.push(',');
                    }
                    write_json_string(out, key)?;
                    out.push(':');
                    value.write(out, depth + 1)?;
                }
                out.push('}');
            }
        }
        Ok(())
    }
}

fn write_json_string(out: &mut String, value: &str) -> std::fmt::Result {
    out.push('"');
    for c in value.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '\u{08}' => out.push_str("\\b"),
            '\u{0c}' => out.push_str("\\f"),
            c if (c as u32) < 0x20 => write!(out, "\\u{:04x}", c as u32)?,
            c => out.push(c),
        }
    }
    out.push('"');
    Ok(())
}

/// Convert a serde_json value to CanonicalValue, rejecting floats and
/// normalizing object keys via BTreeMap ordering.
pub fn to_canonical(value: &Value) -> Result<CanonicalValue, CodecError> {
    to_canonical_inner(value, 0)
}

fn to_canonical_inner(value: &Value, depth: usize) -> Result<CanonicalValue, CodecError> {
    if depth > MAX_CANON_DEPTH {
        return Err(CodecError::DepthExceeded(MAX_CANON_DEPTH));
    }
    match value {
        Value::Null => Ok(CanonicalValue::Null),
        Value::Bool(v) => Ok(CanonicalValue::Bool(*v)),
        Value::Number(n) => {
            if let Some(v) = n.as_i64() {
                Ok(CanonicalValue::Int(v))
            } else if let Some(v) = n.as_u64() {
                Ok(CanonicalValue::UInt(v))
            } else {
                Err(CodecError::InvalidValue("floating point number".into()))
            }
        }
        Value::String(v) => Ok(CanonicalValue::Str(v.clone())),
        Value::Array(items) => {
            if items.len() > MAX_CANON_ITEMS {
                return Err(CodecError::LimitExceeded(format!(
                    "array length {} > {MAX_CANON_ITEMS}",
                    items.len()
                )));
            }
            let mut out = Vec::with_capacity(items.len());
            for item in items {
                out.push(to_canonical_inner(item, depth + 1)?);
            }
            Ok(CanonicalValue::Array(out))
        }
        Value::Object(map) => {
            if map.len() > MAX_CANON_ITEMS {
                return Err(CodecError::LimitExceeded(format!(
                    "object key count {} > {MAX_CANON_ITEMS}",
                    map.len()
                )));
            }
            let mut out = BTreeMap::new();
            for (key, value) in map {
                if key.len() > MAX_CANON_KEY_LEN {
                    return Err(CodecError::LimitExceeded(format!(
                        "key length {} > {MAX_CANON_KEY_LEN}",
                        key.len()
                    )));
                }
                out.insert(key.clone(), to_canonical_inner(value, depth + 1)?);
            }
            Ok(CanonicalValue::Object(out))
        }
    }
}

// ---------------------------------------------------------------------------
// CanonicalV2 — new writes
// ---------------------------------------------------------------------------

pub struct CanonicalV2;

impl CanonicalV2 {
    /// Canonical bytes of an event content. Keys are emitted in the fixed
    /// order defined by the schema (alphabetical), payload is a typed object.
    pub fn encode_event_content(content: &EventContent) -> Result<Vec<u8>, CodecError> {
        if content.schema_version != SchemaVersion::V2 {
            return Err(CodecError::UnsupportedSchema(content.schema_version.0));
        }
        let payload = content.payload.body_json();
        let payload = to_canonical(&payload)?;
        let preliminary =
            CanonicalValue::Object(BTreeMap::new()).encode().len() + payload.encode().len();
        if preliminary > MAX_CANON_BYTES {
            return Err(CodecError::LimitExceeded(format!(
                "event content exceeds {MAX_CANON_BYTES} bytes"
            )));
        }
        let mut map = BTreeMap::new();
        map.insert(
            "actor".to_string(),
            CanonicalValue::Str(content.actor.as_str().into()),
        );
        map.insert(
            "causation_id".to_string(),
            opt_string(content.causation_id.as_ref().map(|v| v.as_str())),
        );
        map.insert(
            "command_id".to_string(),
            CanonicalValue::Str(content.command_id.as_str().into()),
        );
        map.insert(
            "correlation_id".to_string(),
            CanonicalValue::Str(content.correlation_id.as_str().into()),
        );
        map.insert(
            "event_id".to_string(),
            CanonicalValue::Str(content.event_id.as_str().into()),
        );
        map.insert(
            "event_type".to_string(),
            CanonicalValue::Str(content.payload.event_type().into()),
        );
        map.insert("payload".to_string(), payload);
        map.insert(
            "policy_ref".to_string(),
            match &content.policy_ref {
                Some(p) => {
                    to_canonical(&serde_json::to_value(p).expect("policy ref serializable"))?
                }
                None => CanonicalValue::Null,
            },
        );
        map.insert(
            "previous_event_id".to_string(),
            opt_string(content.previous_event_id.as_ref().map(|v| v.as_str())),
        );
        map.insert(
            "previous_hash".to_string(),
            match content.previous_hash {
                Some(h) => CanonicalValue::Str(h.to_hex()),
                None => CanonicalValue::Null,
            },
        );
        map.insert(
            "recorded_at".to_string(),
            CanonicalValue::Str(content.recorded_at.clone()),
        );
        map.insert(
            "schema_version".to_string(),
            CanonicalValue::UInt(content.schema_version.0 as u64),
        );
        map.insert(
            "stream_id".to_string(),
            CanonicalValue::Str(content.stream_id.as_str().into()),
        );
        map.insert(
            "stream_version".to_string(),
            CanonicalValue::UInt(content.stream_version.0),
        );
        map.insert(
            "tenant".to_string(),
            CanonicalValue::Str(content.tenant.as_str().into()),
        );
        Ok(CanonicalValue::Object(map).encode().into_bytes())
    }

    /// Domain-separated event hash (caller hashes bytes with SHA-256).
    pub fn domain_prefixed_event(bytes: &[u8]) -> Vec<u8> {
        let mut out = Vec::with_capacity(EVENT_DOMAIN_V2.len() + bytes.len());
        out.extend_from_slice(EVENT_DOMAIN_V2);
        out.extend_from_slice(bytes);
        out
    }

    pub fn domain_prefixed_signature(hash: Hash256) -> Vec<u8> {
        let mut out = Vec::with_capacity(SIGNATURE_DOMAIN_V2.len() + 32);
        out.extend_from_slice(SIGNATURE_DOMAIN_V2);
        out.extend_from_slice(hash.as_bytes());
        out
    }
}

fn opt_string(value: Option<&str>) -> CanonicalValue {
    match value {
        Some(v) => CanonicalValue::Str(v.into()),
        None => CanonicalValue::Null,
    }
}

/// Canonical encoding of a decision/envelope-independent value.
pub fn encode_json_value(value: &Value) -> Result<Vec<u8>, CodecError> {
    Ok(to_canonical(value)?.encode().into_bytes())
}

// ---------------------------------------------------------------------------
// CanonicalV1Legacy — must byte-match Python json.dumps(sort_keys=True)
// ---------------------------------------------------------------------------

pub struct CanonicalV1Legacy;

/// Python's `json.dumps(obj, sort_keys=True, default=str)` uses separators
/// `", "` and `": "`, escapes non-ASCII as `\\uXXXX` by default (ensure_ascii
/// is True), and emits floats via repr. This implementation covers the exact
/// subset present in v1 event hashes (strings, ints, null, arrays, objects,
/// and floats rounded to 6 decimals).
pub fn legacy_json_dumps(value: &LegacyValue) -> String {
    let mut out = String::new();
    write_legacy(value, &mut out);
    out
}

#[derive(Clone, Debug, PartialEq)]
pub enum LegacyValue {
    Null,
    Bool(bool),
    Int(i64),
    Float(f64),
    Str(String),
    Array(Vec<LegacyValue>),
    Object(BTreeMap<String, LegacyValue>),
}

fn write_legacy(value: &LegacyValue, out: &mut String) {
    match value {
        LegacyValue::Null => out.push_str("null"),
        LegacyValue::Bool(v) => out.push_str(if *v { "true" } else { "false" }),
        LegacyValue::Int(v) => {
            let _ = write!(out, "{v}");
        }
        LegacyValue::Float(v) => out.push_str(&python_float_repr(*v)),
        LegacyValue::Str(v) => write_legacy_string(out, v),
        LegacyValue::Array(items) => {
            out.push('[');
            for (i, item) in items.iter().enumerate() {
                if i > 0 {
                    out.push_str(", ");
                }
                write_legacy(item, out);
            }
            out.push(']');
        }
        LegacyValue::Object(map) => {
            out.push('{');
            for (i, (key, value)) in map.iter().enumerate() {
                if i > 0 {
                    out.push_str(", ");
                }
                write_legacy_string(out, key);
                out.push_str(": ");
                write_legacy(value, out);
            }
            out.push('}');
        }
    }
}

fn write_legacy_string(out: &mut String, value: &str) {
    out.push('"');
    for c in value.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '\u{08}' => out.push_str("\\b"),
            '\u{0c}' => out.push_str("\\f"),
            c if (c as u32) < 0x20 => {
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c if (c as u32) > 0x7f => {
                // Python ensure_ascii=True emits surrogate pairs for astral chars.
                let cp = c as u32;
                if cp <= 0xffff {
                    let _ = write!(out, "\\u{cp:04x}");
                } else {
                    let v = cp - 0x10000;
                    let hi = 0xd800 + (v >> 10);
                    let lo = 0xdc00 + (v & 0x3ff);
                    let _ = write!(out, "\\u{hi:04x}\\u{lo:04x}");
                }
            }
            c => out.push(c),
        }
    }
    out.push('"');
}

/// Round to 6 decimal places and format like Python's repr for the values
/// that occur in practice. Round-half-to-even matches Python's `round`.
pub fn python_float_repr(value: f64) -> String {
    if !value.is_finite() {
        return "NaN".into();
    }
    let scaled = (value * 1_000_000.0).round_ties_even() / 1_000_000.0;
    if scaled == 0.0 && value.is_sign_negative() {
        return "-0.0".into();
    }
    let mut s = format!("{scaled}");
    if !s.contains('.') && !s.contains('e') && !s.contains('E') {
        s.push_str(".0");
    }
    s
}

impl CanonicalV1Legacy {
    /// Reproduce `Event._compute_hash()` input object from raw fields.
    #[allow(clippy::too_many_arguments)]
    pub fn event_content_object(
        event_id: &str,
        concept_id: &str,
        event_type: &str,
        actor: &str,
        timestamp: &str,
        payload: &Value,
        previous_event_id: Option<&str>,
        prev_hash: &str,
    ) -> LegacyValue {
        let mut map = BTreeMap::new();
        map.insert("event_id".into(), LegacyValue::Str(event_id.into()));
        map.insert("concept_id".into(), LegacyValue::Str(concept_id.into()));
        map.insert("event_type".into(), LegacyValue::Str(event_type.into()));
        map.insert("actor".into(), LegacyValue::Str(actor.into()));
        map.insert("timestamp".into(), LegacyValue::Str(timestamp.into()));
        map.insert("payload".into(), legacy_round_floats(payload, 6));
        map.insert(
            "previous_event_id".into(),
            match previous_event_id {
                Some(v) => LegacyValue::Str(v.into()),
                None => LegacyValue::Null,
            },
        );
        map.insert("prev_hash".into(), LegacyValue::Str(prev_hash.into()));
        map.insert(
            "canon_version".into(),
            LegacyValue::Str(LEGACY_CANON_VERSION.into()),
        );
        LegacyValue::Object(map)
    }

    /// Serialize legacy event content to the exact bytes SHA-256'd by Python.
    #[allow(clippy::too_many_arguments)]
    pub fn event_content_bytes(
        event_id: &str,
        concept_id: &str,
        event_type: &str,
        actor: &str,
        timestamp: &str,
        payload: &Value,
        previous_event_id: Option<&str>,
        prev_hash: &str,
    ) -> Vec<u8> {
        legacy_json_dumps(&Self::event_content_object(
            event_id,
            concept_id,
            event_type,
            actor,
            timestamp,
            payload,
            previous_event_id,
            prev_hash,
        ))
        .into_bytes()
    }

    /// Canonical bytes for the Maat anchor/approval domains, which use
    /// `json.dumps(..., sort_keys=True, default=str)` in Python.
    pub fn json_bytes(value: &Value) -> Vec<u8> {
        legacy_json_dumps(&json_to_legacy(value)).into_bytes()
    }
}

fn legacy_round_floats(value: &Value, ndigits: u32) -> LegacyValue {
    let factor = 10f64.powi(ndigits as i32);
    match value {
        Value::Null => LegacyValue::Null,
        Value::Bool(v) => LegacyValue::Bool(*v),
        Value::Number(n) => {
            if let Some(v) = n.as_i64() {
                LegacyValue::Int(v)
            } else if let Some(v) = n.as_f64() {
                LegacyValue::Float((v * factor).round_ties_even() / factor)
            } else {
                LegacyValue::Int(0)
            }
        }
        Value::String(v) => LegacyValue::Str(v.clone()),
        Value::Array(items) => LegacyValue::Array(
            items
                .iter()
                .map(|v| legacy_round_floats(v, ndigits))
                .collect(),
        ),
        Value::Object(map) => {
            let mut out = BTreeMap::new();
            for (k, v) in map {
                out.insert(k.clone(), legacy_round_floats(v, ndigits));
            }
            LegacyValue::Object(out)
        }
    }
}

fn json_to_legacy(value: &Value) -> LegacyValue {
    match value {
        Value::Null => LegacyValue::Null,
        Value::Bool(v) => LegacyValue::Bool(*v),
        Value::Number(n) => {
            if let Some(v) = n.as_i64() {
                LegacyValue::Int(v)
            } else if let Some(v) = n.as_u64() {
                if v <= i64::MAX as u64 {
                    LegacyValue::Int(v as i64)
                } else {
                    LegacyValue::Float(v as f64)
                }
            } else {
                LegacyValue::Float(n.as_f64().unwrap_or(f64::NAN))
            }
        }
        Value::String(v) => LegacyValue::Str(v.clone()),
        Value::Array(items) => LegacyValue::Array(items.iter().map(json_to_legacy).collect()),
        Value::Object(map) => {
            let mut out = BTreeMap::new();
            for (k, v) in map {
                out.insert(k.clone(), json_to_legacy(v));
            }
            LegacyValue::Object(out)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn legacy_json_matches_python_separators_and_sorting() {
        let mut map = BTreeMap::new();
        map.insert("b".to_string(), LegacyValue::Int(2));
        map.insert("a".to_string(), LegacyValue::Str("x".into()));
        let value = LegacyValue::Object(map);
        assert_eq!(legacy_json_dumps(&value), r#"{"a": "x", "b": 2}"#);
    }

    #[test]
    fn legacy_json_non_ascii_uses_ensure_ascii() {
        assert_eq!(
            legacy_json_dumps(&LegacyValue::Str("中".into())),
            r#""\u4e2d""#
        );
    }

    #[test]
    fn python_float_repr_cases() {
        assert_eq!(python_float_repr(0.5), "0.5");
        assert_eq!(python_float_repr(1.0), "1.0");
        assert_eq!(python_float_repr(0.0000004), "0.0");
    }

    #[test]
    fn canonical_value_rejects_float() {
        let v = serde_json::json!({"a": 1.5});
        assert!(to_canonical(&v).is_err());
    }

    #[test]
    fn canonical_enforces_depth_and_collection_limits() {
        let mut nested = serde_json::json!(0);
        for _ in 0..(MAX_CANON_DEPTH + 5) {
            nested = serde_json::json!([nested]);
        }
        assert!(matches!(
            to_canonical(&nested),
            Err(CodecError::DepthExceeded(_))
        ));
        let wide = serde_json::json!(vec![0u64; MAX_CANON_ITEMS + 1]);
        assert!(matches!(
            to_canonical(&wide),
            Err(CodecError::LimitExceeded(_))
        ));
        let long_key = "k".repeat(MAX_CANON_KEY_LEN + 1);
        let map = serde_json::json!({ long_key: 1 });
        assert!(matches!(
            to_canonical(&map),
            Err(CodecError::LimitExceeded(_))
        ));
    }
}
