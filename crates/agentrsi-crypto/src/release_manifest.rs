//! Supply-chain release manifest signing and verification (ADR-015).
//!
//! The manifest bytes are signed directly under
//! [`RELEASE_MANIFEST_DOMAIN_V1`]; the detached signature record pins the
//! manifest SHA-256, the key id, the algorithm and the registered public key.
//! Verification is fail-closed: a key that is not registered in the keyring is
//! `MissingEvidence`, any malformed field, digest mismatch, key mismatch or
//! bad signature is `Fail`.

use agentrsi_codec::RELEASE_MANIFEST_DOMAIN_V1;
use ed25519_dalek::VerifyingKey;
use serde_json::{Map, Value};
use thiserror::Error;

use crate::{public_key_hex, sha256_hex, sign_domain, signing_key_from_hex, verify_domain};

pub const RELEASE_MANIFEST_SCHEMA_VERSION: u32 = 1;
pub const RELEASE_MANIFEST_DOMAIN_NAME: &str = "AgentRSI/release-manifest/v1";
pub const RELEASE_MANIFEST_ALGORITHM: &str = "ed25519";

#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum ReleaseManifestError {
    #[error("missing release evidence: {0}")]
    MissingEvidence(String),
    #[error("release manifest verification failed: {0}")]
    Fail(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReleaseSignature {
    pub schema_version: u32,
    pub domain: String,
    pub key_id: String,
    pub algorithm: String,
    pub public_key_hex: String,
    pub manifest_sha256: String,
    pub signature_hex: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReleaseKey {
    pub key_id: String,
    pub public_key_hex: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReleaseKeyring {
    pub schema_version: u32,
    pub domain: String,
    pub keys: Vec<ReleaseKey>,
}

const SIGNATURE_FIELDS: [&str; 7] = [
    "schema_version",
    "domain",
    "key_id",
    "algorithm",
    "public_key_hex",
    "manifest_sha256",
    "signature_hex",
];

fn require_string(obj: &Map<String, Value>, field: &str) -> Result<String, ReleaseManifestError> {
    let value = obj
        .get(field)
        .ok_or_else(|| ReleaseManifestError::Fail(format!("missing field `{field}`")))?;
    let text = value
        .as_str()
        .ok_or_else(|| ReleaseManifestError::Fail(format!("field `{field}` must be a string")))?;
    Ok(text.to_string())
}

fn require_hex(
    obj: &Map<String, Value>,
    field: &str,
    bytes: usize,
) -> Result<String, ReleaseManifestError> {
    let text = require_string(obj, field)?;
    if text.len() != bytes * 2 || !text.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
        return Err(ReleaseManifestError::Fail(format!(
            "field `{field}` must be {} lowercase hex characters",
            bytes * 2
        )));
    }
    Ok(text)
}

fn reject_unknown_fields(
    obj: &Map<String, Value>,
    allowed: &[&str],
) -> Result<(), ReleaseManifestError> {
    for key in obj.keys() {
        if !allowed.contains(&key.as_str()) {
            return Err(ReleaseManifestError::Fail(format!(
                "unexpected field `{key}`"
            )));
        }
    }
    Ok(())
}

fn require_schema_version(obj: &Map<String, Value>) -> Result<u32, ReleaseManifestError> {
    let value = obj
        .get("schema_version")
        .ok_or_else(|| ReleaseManifestError::Fail("missing field `schema_version`".into()))?;
    let version = value.as_u64().ok_or_else(|| {
        ReleaseManifestError::Fail("field `schema_version` must be an integer".into())
    })?;
    if version != u64::from(RELEASE_MANIFEST_SCHEMA_VERSION) {
        return Err(ReleaseManifestError::Fail(format!(
            "unsupported release manifest schema version {version}"
        )));
    }
    Ok(RELEASE_MANIFEST_SCHEMA_VERSION)
}

fn require_domain(obj: &Map<String, Value>) -> Result<String, ReleaseManifestError> {
    let domain = require_string(obj, "domain")?;
    if domain != RELEASE_MANIFEST_DOMAIN_NAME {
        return Err(ReleaseManifestError::Fail(format!(
            "unexpected release manifest domain `{domain}`"
        )));
    }
    Ok(domain)
}

impl ReleaseSignature {
    /// Deterministic JSON rendering (sorted keys, pretty printed, trailing LF).
    pub fn to_json_string(&self) -> String {
        let value = serde_json::json!({
            "schema_version": self.schema_version,
            "domain": self.domain,
            "key_id": self.key_id,
            "algorithm": self.algorithm,
            "public_key_hex": self.public_key_hex,
            "manifest_sha256": self.manifest_sha256,
            "signature_hex": self.signature_hex,
        });
        format!("{}\n", serde_json::to_string_pretty(&value).expect("json"))
    }

    pub fn from_json_str(text: &str) -> Result<Self, ReleaseManifestError> {
        let value: Value = serde_json::from_str(text)
            .map_err(|e| ReleaseManifestError::Fail(format!("malformed signature JSON: {e}")))?;
        let obj = value.as_object().ok_or_else(|| {
            ReleaseManifestError::Fail("signature record must be an object".into())
        })?;
        reject_unknown_fields(obj, &SIGNATURE_FIELDS)?;
        let schema_version = require_schema_version(obj)?;
        let domain = require_domain(obj)?;
        let algorithm = require_string(obj, "algorithm")?;
        if algorithm != RELEASE_MANIFEST_ALGORITHM {
            return Err(ReleaseManifestError::Fail(format!(
                "unsupported signature algorithm `{algorithm}`"
            )));
        }
        let key_id = require_string(obj, "key_id")?;
        if key_id.is_empty() {
            return Err(ReleaseManifestError::Fail("empty key id".into()));
        }
        Ok(Self {
            schema_version,
            domain,
            key_id,
            algorithm,
            public_key_hex: require_hex(obj, "public_key_hex", 32)?,
            manifest_sha256: require_hex(obj, "manifest_sha256", 32)?,
            signature_hex: require_hex(obj, "signature_hex", 64)?,
        })
    }
}

const KEYRING_FIELDS: [&str; 3] = ["schema_version", "domain", "keys"];
const KEY_FIELDS: [&str; 2] = ["key_id", "public_key_hex"];

impl ReleaseKeyring {
    /// Deterministic JSON rendering (sorted keys, pretty printed, trailing LF).
    pub fn to_json_string(&self) -> String {
        let keys: Vec<Value> = self
            .keys
            .iter()
            .map(|key| {
                serde_json::json!({
                    "key_id": key.key_id,
                    "public_key_hex": key.public_key_hex,
                })
            })
            .collect();
        let value = serde_json::json!({
            "schema_version": self.schema_version,
            "domain": self.domain,
            "keys": keys,
        });
        format!("{}\n", serde_json::to_string_pretty(&value).expect("json"))
    }

    pub fn from_json_str(text: &str) -> Result<Self, ReleaseManifestError> {
        let value: Value = serde_json::from_str(text)
            .map_err(|e| ReleaseManifestError::Fail(format!("malformed keyring JSON: {e}")))?;
        let obj = value
            .as_object()
            .ok_or_else(|| ReleaseManifestError::Fail("keyring must be an object".into()))?;
        reject_unknown_fields(obj, &KEYRING_FIELDS)?;
        let schema_version = require_schema_version(obj)?;
        let domain = require_domain(obj)?;
        let entries = obj
            .get("keys")
            .and_then(Value::as_array)
            .ok_or_else(|| ReleaseManifestError::Fail("field `keys` must be an array".into()))?;
        let mut keys = Vec::with_capacity(entries.len());
        for entry in entries {
            let item = entry.as_object().ok_or_else(|| {
                ReleaseManifestError::Fail("keyring entry must be an object".into())
            })?;
            reject_unknown_fields(item, &KEY_FIELDS)?;
            let key_id = require_string(item, "key_id")?;
            if key_id.is_empty() {
                return Err(ReleaseManifestError::Fail("empty keyring key id".into()));
            }
            if keys.iter().any(|k: &ReleaseKey| k.key_id == key_id) {
                return Err(ReleaseManifestError::Fail(format!(
                    "duplicate key id `{key_id}` in keyring"
                )));
            }
            keys.push(ReleaseKey {
                key_id,
                public_key_hex: require_hex(item, "public_key_hex", 32)?,
            });
        }
        Ok(Self {
            schema_version,
            domain,
            keys,
        })
    }
}

/// Derive the public keyring entry for a signing seed (provisioning helper).
pub fn keyring_from_seed_hex(
    seed_hex: &str,
    key_id: &str,
) -> Result<ReleaseKeyring, ReleaseManifestError> {
    if key_id.is_empty() {
        return Err(ReleaseManifestError::Fail("empty key id".into()));
    }
    let key = signing_key_from_hex(seed_hex)
        .map_err(|e| ReleaseManifestError::Fail(format!("invalid signing key: {e}")))?;
    Ok(ReleaseKeyring {
        schema_version: RELEASE_MANIFEST_SCHEMA_VERSION,
        domain: RELEASE_MANIFEST_DOMAIN_NAME.to_string(),
        keys: vec![ReleaseKey {
            key_id: key_id.to_string(),
            public_key_hex: public_key_hex(&key),
        }],
    })
}

/// Sign a release manifest (raw bytes) with the release key seed.
pub fn sign_release_manifest(
    seed_hex: &str,
    key_id: &str,
    manifest: &[u8],
) -> Result<ReleaseSignature, ReleaseManifestError> {
    if key_id.is_empty() {
        return Err(ReleaseManifestError::Fail("empty key id".into()));
    }
    let key = signing_key_from_hex(seed_hex)
        .map_err(|e| ReleaseManifestError::Fail(format!("invalid signing key: {e}")))?;
    Ok(ReleaseSignature {
        schema_version: RELEASE_MANIFEST_SCHEMA_VERSION,
        domain: RELEASE_MANIFEST_DOMAIN_NAME.to_string(),
        key_id: key_id.to_string(),
        algorithm: RELEASE_MANIFEST_ALGORITHM.to_string(),
        public_key_hex: public_key_hex(&key),
        manifest_sha256: sha256_hex(manifest),
        signature_hex: sign_domain(&key, RELEASE_MANIFEST_DOMAIN_V1, manifest),
    })
}

fn decode_public_key(hex_value: &str) -> Result<VerifyingKey, ReleaseManifestError> {
    let bytes = hex::decode(hex_value)
        .map_err(|e| ReleaseManifestError::Fail(format!("invalid public key hex: {e}")))?;
    let fixed: [u8; 32] = bytes
        .try_into()
        .map_err(|_| ReleaseManifestError::Fail("public key must be 32 bytes".into()))?;
    VerifyingKey::from_bytes(&fixed)
        .map_err(|e| ReleaseManifestError::Fail(format!("invalid public key: {e}")))
}

/// Verify a detached release signature against the keyring and manifest bytes.
pub fn verify_release_manifest(
    keyring: &ReleaseKeyring,
    manifest: &[u8],
    signature: &ReleaseSignature,
) -> Result<(), ReleaseManifestError> {
    if keyring.schema_version != RELEASE_MANIFEST_SCHEMA_VERSION
        || keyring.domain != RELEASE_MANIFEST_DOMAIN_NAME
    {
        return Err(ReleaseManifestError::Fail(
            "keyring schema/domain mismatch".into(),
        ));
    }
    if signature.schema_version != RELEASE_MANIFEST_SCHEMA_VERSION
        || signature.domain != RELEASE_MANIFEST_DOMAIN_NAME
    {
        return Err(ReleaseManifestError::Fail(
            "signature schema/domain mismatch".into(),
        ));
    }
    let registered = keyring
        .keys
        .iter()
        .find(|key| key.key_id == signature.key_id)
        .ok_or_else(|| {
            ReleaseManifestError::MissingEvidence(format!(
                "release key `{}` is not registered in the keyring",
                signature.key_id
            ))
        })?;
    if registered.public_key_hex != signature.public_key_hex {
        return Err(ReleaseManifestError::Fail(
            "signature public key does not match the registered key".into(),
        ));
    }
    let verifying_key = decode_public_key(&registered.public_key_hex)?;
    let actual_sha256 = sha256_hex(manifest);
    if actual_sha256 != signature.manifest_sha256 {
        return Err(ReleaseManifestError::Fail(format!(
            "manifest sha256 mismatch: declared {}, actual {actual_sha256}",
            signature.manifest_sha256
        )));
    }
    verify_domain(
        &verifying_key,
        RELEASE_MANIFEST_DOMAIN_V1,
        manifest,
        &signature.signature_hex,
    )
    .map_err(|e| ReleaseManifestError::Fail(format!("signature invalid: {e}")))
}
