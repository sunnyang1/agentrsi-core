#![forbid(unsafe_code)]
//! External transparency archive (ADR-013): an append-only log of
//! witness-signed checkpoints committed by a Merkle tree, with compact
//! inclusion and consistency proofs and witness-signed tree heads.
//!
//! An archive alone cannot prove that no other archive exists; it moves the
//! trust anchor from "the operator's local file" to "witnesses whose
//! signatures and append-only history an independent auditor can verify"
//! (blueprint §12.4, L7 external evidence). Verification reports distinguish
//! `pass` / `fail` / `missing_evidence` / `unsupported` and never downgrade
//! one into another silently.

use std::collections::BTreeSet;

use agentrsi_audit::Keyring;
use agentrsi_codec::{
    TRANSPARENCY_ENTRY_DOMAIN_V2, TRANSPARENCY_ENTRY_DOMAIN_V3, TRANSPARENCY_TREE_HEAD_DOMAIN_V2,
    TRANSPARENCY_TREE_HEAD_DOMAIN_V3,
};
use agentrsi_crypto::{sha256, sign_domain, verify_domain};
use agentrsi_evolution::{
    checkpoint_digest, checkpoint_digest_v3, parse_checkpoint_heads_v3,
    verify_checkpoint_signature, verify_checkpoint_signature_v3, CheckpointHeadV3, EvolutionError,
};
use agentrsi_types::{ActorId, EventSignature, Hash256};
use ed25519_dalek::{SigningKey, VerifyingKey};
use serde::{Deserialize, Deserializer, Serialize};
use thiserror::Error;

pub mod merkle;
pub use merkle::{
    consistency_proof, inclusion_proof, leaf_hash, merkle_root, verify_consistency_proof,
    verify_inclusion_proof,
};

pub const ARCHIVE_SCHEMA: &str = "agentrsi.transparency-archive.v1";
/// Archive schema that commits V3 tenant-bound checkpoint stream heads. The
/// legacy V1 schema remains verifiable read-only and is never rewritten. The
/// schema is versioned as v3 to match the V3 checkpoint heads; a v2 archive
/// schema was never defined and remains unsupported.
pub const ARCHIVE_SCHEMA_V3: &str = "agentrsi.transparency-archive.v3";
/// Alias schema used by early V3 archive drafts. It is accepted only when the
/// document actually carries V3 tenant-bound stream heads; a legacy-shaped
/// archive merely renamed to `.v2` remains unsupported.
pub const ARCHIVE_SCHEMA_V2: &str = "agentrsi.transparency-archive.v2";

#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum TransparencyError {
    #[error("transparency archive is empty")]
    EmptyArchive,
    #[error("invalid transparency input: {0}")]
    Invalid(String),
    #[error("duplicate checkpoint entry: {0}")]
    DuplicateCheckpoint(String),
    #[error("crypto error: {0}")]
    Crypto(String),
}

impl From<agentrsi_crypto::CryptoError> for TransparencyError {
    fn from(value: agentrsi_crypto::CryptoError) -> Self {
        Self::Crypto(value.to_string())
    }
}

fn put_len_prefixed(buf: &mut Vec<u8>, value: &str) {
    buf.extend_from_slice(&(value.len() as u64).to_be_bytes());
    buf.extend_from_slice(value.as_bytes());
}

/// Entry hash binding log id, index, previous entry hash, checkpoint id and
/// canonical checkpoint digest. Length prefixes remove concatenation ambiguity.
pub fn compute_entry_hash(
    log_id: &str,
    index: u64,
    prev_entry_hash: Hash256,
    checkpoint_id: &str,
    checkpoint_digest: Hash256,
) -> Hash256 {
    let mut buf = Vec::new();
    buf.extend_from_slice(TRANSPARENCY_ENTRY_DOMAIN_V2);
    put_len_prefixed(&mut buf, log_id);
    buf.extend_from_slice(&index.to_be_bytes());
    buf.extend_from_slice(prev_entry_hash.as_bytes());
    put_len_prefixed(&mut buf, checkpoint_id);
    buf.extend_from_slice(checkpoint_digest.as_bytes());
    sha256(&buf)
}

/// V2-image archive entry hash for entries whose checkpoint digest is a V3
/// tenant-bound digest. Uses a separate domain from V1 archives so an entry
/// hash computed under one archive format can never be replayed under another.
pub fn compute_entry_hash_v3(
    log_id: &str,
    index: u64,
    prev_entry_hash: Hash256,
    checkpoint_id: &str,
    checkpoint_digest: Hash256,
) -> Hash256 {
    let mut buf = Vec::new();
    buf.extend_from_slice(TRANSPARENCY_ENTRY_DOMAIN_V3);
    put_len_prefixed(&mut buf, log_id);
    buf.extend_from_slice(&index.to_be_bytes());
    buf.extend_from_slice(prev_entry_hash.as_bytes());
    put_len_prefixed(&mut buf, checkpoint_id);
    buf.extend_from_slice(checkpoint_digest.as_bytes());
    sha256(&buf)
}

/// Domain-separated message witnesses sign for a transparency tree head.
/// Binds log id (length-prefixed), tree size and Merkle root.
pub fn tree_head_signing_message(log_id: &str, tree_size: u64, root_hash: Hash256) -> Vec<u8> {
    let mut out = Vec::new();
    put_len_prefixed(&mut out, log_id);
    out.extend_from_slice(&tree_size.to_be_bytes());
    out.extend_from_slice(root_hash.as_bytes());
    out
}

/// Sign a tree head for `(log_id, tree_size, root_hash)`.
pub fn sign_tree_head(
    log_id: &str,
    tree_size: u64,
    root_hash: Hash256,
    key: &SigningKey,
    signer: ActorId,
    key_version: u32,
) -> EventSignature {
    let signature_hex = sign_domain(
        key,
        TRANSPARENCY_TREE_HEAD_DOMAIN_V2,
        &tree_head_signing_message(log_id, tree_size, root_hash),
    );
    EventSignature {
        signer,
        key_version,
        signature_hex,
    }
}

/// Verify a witness signature over a tree head.
pub fn verify_tree_head_signature(
    key: &VerifyingKey,
    log_id: &str,
    tree_size: u64,
    root_hash: Hash256,
    signature: &EventSignature,
) -> Result<(), TransparencyError> {
    verify_domain(
        key,
        TRANSPARENCY_TREE_HEAD_DOMAIN_V2,
        &tree_head_signing_message(log_id, tree_size, root_hash),
        &signature.signature_hex,
    )
    .map_err(|_| TransparencyError::Crypto("tree head witness signature invalid".into()))
}

/// Sign a V2-image archive tree head (whose checkpoints carry V3 heads) in a
/// separate domain from V1 archives.
pub fn sign_tree_head_v3(
    log_id: &str,
    tree_size: u64,
    root_hash: Hash256,
    key: &SigningKey,
    signer: ActorId,
    key_version: u32,
) -> EventSignature {
    let signature_hex = sign_domain(
        key,
        TRANSPARENCY_TREE_HEAD_DOMAIN_V3,
        &tree_head_signing_message(log_id, tree_size, root_hash),
    );
    EventSignature {
        signer,
        key_version,
        signature_hex,
    }
}

pub fn verify_tree_head_signature_v3(
    key: &VerifyingKey,
    log_id: &str,
    tree_size: u64,
    root_hash: Hash256,
    signature: &EventSignature,
) -> Result<(), TransparencyError> {
    verify_domain(
        key,
        TRANSPARENCY_TREE_HEAD_DOMAIN_V3,
        &tree_head_signing_message(log_id, tree_size, root_hash),
        &signature.signature_hex,
    )
    .map_err(|_| TransparencyError::Crypto("tree head witness signature invalid".into()))
}

/// One committed checkpoint in the transparency log.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ArchiveEntry {
    pub index: u64,
    pub checkpoint_id: String,
    pub stream_heads: Vec<(String, u64, Hash256)>,
    pub checkpoint_digest: Hash256,
    pub prev_entry_hash: Hash256,
    pub entry_hash: Hash256,
    pub witness_signatures: Vec<EventSignature>,
}

/// Archive entry whose stream heads carry the complete V3 stream identity.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ArchiveEntryV3 {
    pub index: u64,
    pub checkpoint_id: String,
    #[serde(deserialize_with = "deserialize_checkpoint_heads_v3")]
    pub stream_heads: Vec<CheckpointHeadV3>,
    pub checkpoint_digest: Hash256,
    pub prev_entry_hash: Hash256,
    pub entry_hash: Hash256,
    pub witness_signatures: Vec<EventSignature>,
}

fn deserialize_checkpoint_heads_v3<'de, D>(
    deserializer: D,
) -> Result<Vec<CheckpointHeadV3>, D::Error>
where
    D: Deserializer<'de>,
{
    let value = serde_json::Value::deserialize(deserializer)?;
    parse_checkpoint_heads_v3(&value).map_err(serde::de::Error::custom)
}

/// Witness-signed commitment to the whole archive.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TreeHead {
    pub tree_size: u64,
    pub root_hash: Hash256,
    pub witness_signatures: Vec<EventSignature>,
}

/// On-disk transparency archive document.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Archive {
    pub schema: String,
    pub log_id: String,
    pub entries: Vec<ArchiveEntry>,
    pub tree_head: TreeHead,
}

/// V2-image archive document (schema `agentrsi.transparency-archive.v2`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ArchiveV3 {
    pub schema: String,
    pub log_id: String,
    pub entries: Vec<ArchiveEntryV3>,
    pub tree_head: TreeHead,
}

impl ArchiveV3 {
    pub fn entry_hashes(&self) -> Vec<Hash256> {
        self.entries.iter().map(|e| e.entry_hash).collect()
    }
}

impl Archive {
    pub fn entry_hashes(&self) -> Vec<Hash256> {
        self.entries.iter().map(|e| e.entry_hash).collect()
    }
}

/// Builder that computes entry hashes, previous-hash links and the Merkle root.
pub struct ArchiveDraft {
    log_id: String,
    entries: Vec<ArchiveEntry>,
    seen: BTreeSet<(String, Hash256)>,
}

impl ArchiveDraft {
    pub fn new(log_id: &str) -> Result<Self, TransparencyError> {
        if log_id.trim().is_empty() {
            return Err(TransparencyError::Invalid(
                "log_id must not be empty".into(),
            ));
        }
        Ok(Self {
            log_id: log_id.to_string(),
            entries: Vec::new(),
            seen: BTreeSet::new(),
        })
    }

    pub fn log_id(&self) -> &str {
        &self.log_id
    }

    pub fn entries(&self) -> &[ArchiveEntry] {
        &self.entries
    }

    /// Append a checkpoint. Rejects empty ids/heads and duplicate
    /// `(checkpoint_id, digest)` pairs so inclusion lookup stays unambiguous.
    pub fn append(
        &mut self,
        checkpoint_id: &str,
        stream_heads: Vec<(String, u64, Hash256)>,
        witness_signatures: Vec<EventSignature>,
    ) -> Result<&ArchiveEntry, TransparencyError> {
        if checkpoint_id.trim().is_empty() {
            return Err(TransparencyError::Invalid(
                "checkpoint_id must not be empty".into(),
            ));
        }
        if stream_heads.is_empty() {
            return Err(TransparencyError::Invalid(
                "stream_heads must not be empty".into(),
            ));
        }
        let digest = checkpoint_digest(&stream_heads)
            .map_err(|e| TransparencyError::Invalid(format!("bad stream heads: {e}")))?;
        if !self.seen.insert((checkpoint_id.to_string(), digest)) {
            return Err(TransparencyError::DuplicateCheckpoint(format!(
                "{checkpoint_id} {}",
                digest.to_hex()
            )));
        }
        let index = self.entries.len() as u64;
        let prev_entry_hash = self
            .entries
            .last()
            .map(|e| e.entry_hash)
            .unwrap_or(Hash256::ZERO);
        let entry_hash =
            compute_entry_hash(&self.log_id, index, prev_entry_hash, checkpoint_id, digest);
        self.entries.push(ArchiveEntry {
            index,
            checkpoint_id: checkpoint_id.to_string(),
            stream_heads,
            checkpoint_digest: digest,
            prev_entry_hash,
            entry_hash,
            witness_signatures,
        });
        Ok(self.entries.last().expect("entry just pushed"))
    }

    pub fn entry_hashes(&self) -> Vec<Hash256> {
        self.entries.iter().map(|e| e.entry_hash).collect()
    }

    pub fn root(&self) -> Result<Hash256, TransparencyError> {
        if self.entries.is_empty() {
            return Err(TransparencyError::EmptyArchive);
        }
        merkle_root(&self.entry_hashes())
            .map_err(|e| TransparencyError::Invalid(format!("merkle root: {e}")))
    }

    /// Seal the archive with the tree head computed over all entries.
    pub fn seal(
        self,
        tree_head_witness_signatures: Vec<EventSignature>,
    ) -> Result<Archive, TransparencyError> {
        let root_hash = self.root()?;
        Ok(Archive {
            schema: ARCHIVE_SCHEMA.to_string(),
            log_id: self.log_id,
            tree_head: TreeHead {
                tree_size: self.entries.len() as u64,
                root_hash,
                witness_signatures: tree_head_witness_signatures,
            },
            entries: self.entries,
        })
    }
}

/// Builder for the tenant-bound archive schema. It mirrors [`ArchiveDraft`]
/// but uses V3 checkpoints, V3 witness domains and V3 entry hashes.
pub struct ArchiveDraftV3 {
    log_id: String,
    entries: Vec<ArchiveEntryV3>,
    seen: BTreeSet<(String, Hash256)>,
}

impl ArchiveDraftV3 {
    pub fn new(log_id: &str) -> Result<Self, TransparencyError> {
        if log_id.trim().is_empty() {
            return Err(TransparencyError::Invalid(
                "log_id must not be empty".into(),
            ));
        }
        Ok(Self {
            log_id: log_id.to_string(),
            entries: Vec::new(),
            seen: BTreeSet::new(),
        })
    }

    pub fn log_id(&self) -> &str {
        &self.log_id
    }

    pub fn entries(&self) -> &[ArchiveEntryV3] {
        &self.entries
    }

    pub fn append(
        &mut self,
        checkpoint_id: &str,
        stream_heads: Vec<CheckpointHeadV3>,
        witness_signatures: Vec<EventSignature>,
    ) -> Result<&ArchiveEntryV3, TransparencyError> {
        if checkpoint_id.trim().is_empty() {
            return Err(TransparencyError::Invalid(
                "checkpoint_id must not be empty".into(),
            ));
        }
        if stream_heads.is_empty() {
            return Err(TransparencyError::Invalid(
                "stream_heads must not be empty".into(),
            ));
        }
        let digest = checkpoint_digest_v3(&stream_heads)
            .map_err(|e| TransparencyError::Invalid(format!("bad stream heads: {e}")))?;
        if !self.seen.insert((checkpoint_id.to_string(), digest)) {
            return Err(TransparencyError::DuplicateCheckpoint(format!(
                "{checkpoint_id} {}",
                digest.to_hex()
            )));
        }
        let index = self.entries.len() as u64;
        let prev_entry_hash = self
            .entries
            .last()
            .map(|e| e.entry_hash)
            .unwrap_or(Hash256::ZERO);
        let entry_hash =
            compute_entry_hash_v3(&self.log_id, index, prev_entry_hash, checkpoint_id, digest);
        self.entries.push(ArchiveEntryV3 {
            index,
            checkpoint_id: checkpoint_id.to_string(),
            stream_heads,
            checkpoint_digest: digest,
            prev_entry_hash,
            entry_hash,
            witness_signatures,
        });
        Ok(self.entries.last().expect("entry just pushed"))
    }

    pub fn entry_hashes(&self) -> Vec<Hash256> {
        self.entries.iter().map(|e| e.entry_hash).collect()
    }

    pub fn root(&self) -> Result<Hash256, TransparencyError> {
        if self.entries.is_empty() {
            return Err(TransparencyError::EmptyArchive);
        }
        merkle_root(&self.entry_hashes())
            .map_err(|e| TransparencyError::Invalid(format!("merkle root: {e}")))
    }

    pub fn seal(
        self,
        tree_head_witness_signatures: Vec<EventSignature>,
    ) -> Result<ArchiveV3, TransparencyError> {
        let root_hash = self.root()?;
        Ok(ArchiveV3 {
            schema: ARCHIVE_SCHEMA_V3.to_string(),
            log_id: self.log_id,
            tree_head: TreeHead {
                tree_size: self.entries.len() as u64,
                root_hash,
                witness_signatures: tree_head_witness_signatures,
            },
            entries: self.entries,
        })
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ArchiveStatus {
    Pass,
    Fail,
    MissingEvidence,
    Unsupported,
}

impl ArchiveStatus {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Pass => "pass",
            Self::Fail => "fail",
            Self::MissingEvidence => "missing_evidence",
            Self::Unsupported => "unsupported",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct CheckpointInclusionReport {
    pub checkpoint_id: String,
    pub checkpoint_digest: Hash256,
    pub included: bool,
    pub verified: bool,
    pub entry_index: u64,
    pub entry_hash: Hash256,
    pub leaf_hash: Hash256,
    pub tree_size: u64,
    pub root_hash: Hash256,
    pub proof: Vec<Hash256>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct ConsistencyReport {
    pub log_id: String,
    pub prior_tree_size: u64,
    pub current_tree_size: u64,
    pub prior_root_hash: Hash256,
    pub current_root_hash: Hash256,
    pub prior_witness_signatures_verified: u64,
    pub verified: bool,
    pub proof: Vec<Hash256>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct ArchiveReport {
    pub status: ArchiveStatus,
    pub log_id: String,
    pub tree_size: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub root_hash: Option<Hash256>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub declared_root_hash: Option<Hash256>,
    pub entries_verified: u64,
    pub entry_witness_signatures_checked: u64,
    pub entry_witness_signatures_verified: u64,
    pub tree_head_witness_signatures_checked: u64,
    pub tree_head_witness_signatures_verified: u64,
    pub tree_head_distinct_witnesses: u64,
    pub min_witnesses: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub checkpoint_inclusion: Option<CheckpointInclusionReport>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub consistency: Option<ConsistencyReport>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub first_divergence: Option<serde_json::Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub evidence_gap: Option<String>,
}

fn empty_report(
    log_id: &str,
    tree_size: u64,
    declared_root: Option<Hash256>,
    min_witnesses: usize,
) -> ArchiveReport {
    ArchiveReport {
        status: ArchiveStatus::Pass,
        log_id: log_id.to_string(),
        tree_size,
        root_hash: None,
        declared_root_hash: declared_root,
        entries_verified: 0,
        entry_witness_signatures_checked: 0,
        entry_witness_signatures_verified: 0,
        tree_head_witness_signatures_checked: 0,
        tree_head_witness_signatures_verified: 0,
        tree_head_distinct_witnesses: 0,
        min_witnesses: min_witnesses as u64,
        checkpoint_inclusion: None,
        consistency: None,
        first_divergence: None,
        evidence_gap: None,
    }
}

fn structure_failure(
    value: &serde_json::Value,
    status: ArchiveStatus,
    divergence: serde_json::Value,
    min_witnesses: usize,
) -> ArchiveReport {
    let log_id = value
        .get("log_id")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();
    let tree_size = value
        .get("entries")
        .and_then(|v| v.as_array())
        .map(|a| a.len() as u64)
        .unwrap_or(0);
    let declared_root = value
        .get("tree_head")
        .and_then(|t| t.get("root_hash"))
        .and_then(|v| v.as_str())
        .and_then(|s| Hash256::from_hex(s).ok());
    let mut report = empty_report(&log_id, tree_size, declared_root, min_witnesses);
    report.status = status;
    report.first_divergence = Some(divergence);
    report
}

/// True when the first archive entry uses V3 tenant-bound stream heads
/// (objects or 4-element `[tenant, stream_id, version, head_hash]` arrays).
fn archive_has_v3_heads(value: &serde_json::Value) -> bool {
    let Some(heads) = value
        .get("entries")
        .and_then(|v| v.as_array())
        .and_then(|entries| entries.first())
        .and_then(|entry| entry.get("stream_heads"))
        .and_then(|v| v.as_array())
    else {
        return false;
    };
    !heads.is_empty()
        && heads.iter().all(|head| match head {
            serde_json::Value::Object(_) => true,
            serde_json::Value::Array(parts) => parts.len() == 4,
            _ => false,
        })
}

/// Verify a raw archive JSON document (structure, entry chain, Merkle root,
/// entry witness signatures and tree head witness signatures).
pub fn verify_archive_value(
    value: &serde_json::Value,
    keyring: &Keyring,
    min_witnesses: usize,
) -> ArchiveReport {
    let min_witnesses = min_witnesses.max(1);
    let schema = value.get("schema").and_then(|v| v.as_str());
    match schema {
        None => {
            return structure_failure(
                value,
                ArchiveStatus::Fail,
                serde_json::json!({"error_code": "archive_schema_missing"}),
                min_witnesses,
            )
        }
        Some(schema)
            if schema == ARCHIVE_SCHEMA_V3
                || (schema == ARCHIVE_SCHEMA_V2 && archive_has_v3_heads(value)) =>
        {
            let archive: ArchiveV3 = match serde_json::from_value(value.clone()) {
                Ok(archive) => archive,
                Err(e) => {
                    return structure_failure(
                        value,
                        ArchiveStatus::Fail,
                        serde_json::json!({"error_code": "invalid_archive", "detail": e.to_string()}),
                        min_witnesses,
                    )
                }
            };
            return verify_parsed_archive_v3(&archive, keyring, min_witnesses);
        }
        Some(schema) if schema != ARCHIVE_SCHEMA => {
            return structure_failure(
                value,
                ArchiveStatus::Unsupported,
                serde_json::json!({
                    "error_code": "unsupported_archive_schema",
                    "schema": schema,
                    "expected": ARCHIVE_SCHEMA,
                }),
                min_witnesses,
            )
        }
        _ => {}
    }
    let archive: Archive = match serde_json::from_value(value.clone()) {
        Ok(archive) => archive,
        Err(e) => {
            return structure_failure(
                value,
                ArchiveStatus::Fail,
                serde_json::json!({"error_code": "invalid_archive", "detail": e.to_string()}),
                min_witnesses,
            )
        }
    };
    verify_parsed_archive(&archive, keyring, min_witnesses)
}

/// Verify an already-parsed archive (same checks as [`verify_archive_value`]).
pub fn verify_parsed_archive(
    archive: &Archive,
    keyring: &Keyring,
    min_witnesses: usize,
) -> ArchiveReport {
    let min_witnesses = min_witnesses.max(1);
    let mut report = empty_report(
        &archive.log_id,
        archive.entries.len() as u64,
        Some(archive.tree_head.root_hash),
        min_witnesses,
    );

    // ---- L1 structure, canonical checkpoint digest and hash chain ----
    if archive.schema != ARCHIVE_SCHEMA {
        report.status = ArchiveStatus::Unsupported;
        report.first_divergence = Some(serde_json::json!({
            "error_code": "unsupported_archive_schema",
            "schema": archive.schema,
            "expected": ARCHIVE_SCHEMA,
        }));
        return report;
    }
    if archive.log_id.trim().is_empty() {
        report.status = ArchiveStatus::Fail;
        report.first_divergence = Some(serde_json::json!({"error_code": "empty_log_id"}));
        return report;
    }
    if archive.entries.is_empty() {
        report.status = ArchiveStatus::Fail;
        report.first_divergence = Some(serde_json::json!({"error_code": "empty_archive"}));
        return report;
    }

    let mut seen: BTreeSet<(String, Hash256)> = BTreeSet::new();
    let mut hashes: Vec<Hash256> = Vec::with_capacity(archive.entries.len());
    for (pos, entry) in archive.entries.iter().enumerate() {
        let index = pos as u64;
        let expected_prev = hashes.last().copied().unwrap_or(Hash256::ZERO);
        if entry.index != index {
            report.status = ArchiveStatus::Fail;
            report.first_divergence = Some(serde_json::json!({
                "error_code": "entry_index_mismatch",
                "position": pos,
                "expected_index": index,
                "declared_index": entry.index,
            }));
            return report;
        }
        if entry.checkpoint_id.trim().is_empty() {
            report.status = ArchiveStatus::Fail;
            report.first_divergence = Some(serde_json::json!({
                "error_code": "empty_checkpoint_id",
                "entry_index": entry.index,
            }));
            return report;
        }
        if entry.stream_heads.is_empty() {
            report.status = ArchiveStatus::Fail;
            report.first_divergence = Some(serde_json::json!({
                "error_code": "empty_stream_heads",
                "entry_index": entry.index,
                "checkpoint_id": entry.checkpoint_id,
            }));
            return report;
        }
        // The V1 checkpoint head carries no tenant. A legacy entry that names
        // the same stream id twice cannot be interpreted without guessing
        // which tenant owned which head, so it is explicitly unsupported
        // rather than verified under an ambiguous identity.
        let mut legacy_streams: BTreeSet<&str> = BTreeSet::new();
        if entry
            .stream_heads
            .iter()
            .any(|(id, _, _)| !legacy_streams.insert(id.as_str()))
        {
            report.status = ArchiveStatus::Unsupported;
            report.first_divergence = Some(serde_json::json!({
                "error_code": "ambiguous_tenant_identity",
                "entry_index": entry.index,
                "checkpoint_id": entry.checkpoint_id,
                "detail": "legacy V2 stream heads repeat a stream_id without tenant identity",
            }));
            return report;
        }
        let computed_digest = match checkpoint_digest(&entry.stream_heads) {
            Ok(digest) => digest,
            Err(e) => {
                report.status = ArchiveStatus::Fail;
                report.first_divergence = Some(serde_json::json!({
                    "error_code": "invalid_stream_heads",
                    "entry_index": entry.index,
                    "detail": e.to_string(),
                }));
                return report;
            }
        };
        if computed_digest != entry.checkpoint_digest {
            report.status = ArchiveStatus::Fail;
            report.first_divergence = Some(serde_json::json!({
                "error_code": "entry_checkpoint_digest_mismatch",
                "entry_index": entry.index,
                "checkpoint_id": entry.checkpoint_id,
                "expected_digest": computed_digest.to_hex(),
                "declared_digest": entry.checkpoint_digest.to_hex(),
            }));
            return report;
        }
        if entry.prev_entry_hash != expected_prev {
            report.status = ArchiveStatus::Fail;
            report.first_divergence = Some(serde_json::json!({
                "error_code": "entry_prev_hash_mismatch",
                "entry_index": entry.index,
                "expected_prev": expected_prev.to_hex(),
                "declared_prev": entry.prev_entry_hash.to_hex(),
            }));
            return report;
        }
        let computed_hash = compute_entry_hash(
            &archive.log_id,
            index,
            expected_prev,
            &entry.checkpoint_id,
            computed_digest,
        );
        if computed_hash != entry.entry_hash {
            report.status = ArchiveStatus::Fail;
            report.first_divergence = Some(serde_json::json!({
                "error_code": "entry_hash_mismatch",
                "entry_index": entry.index,
                "checkpoint_id": entry.checkpoint_id,
                "expected_hash": computed_hash.to_hex(),
                "declared_hash": entry.entry_hash.to_hex(),
            }));
            return report;
        }
        if !seen.insert((entry.checkpoint_id.clone(), computed_digest)) {
            report.status = ArchiveStatus::Fail;
            report.first_divergence = Some(serde_json::json!({
                "error_code": "duplicate_checkpoint_entry",
                "entry_index": entry.index,
                "checkpoint_id": entry.checkpoint_id,
                "checkpoint_digest": computed_digest.to_hex(),
            }));
            return report;
        }
        report.entries_verified += 1;
        hashes.push(computed_hash);
    }

    let computed_root = match merkle_root(&hashes) {
        Ok(root) => root,
        Err(e) => {
            report.status = ArchiveStatus::Fail;
            report.first_divergence = Some(serde_json::json!({
                "error_code": "merkle_root_failed",
                "detail": e.to_string(),
            }));
            return report;
        }
    };
    report.root_hash = Some(computed_root);
    if archive.tree_head.tree_size != archive.entries.len() as u64 {
        report.status = ArchiveStatus::Fail;
        report.first_divergence = Some(serde_json::json!({
            "error_code": "tree_head_size_mismatch",
            "declared_tree_size": archive.tree_head.tree_size,
            "entry_count": archive.entries.len(),
        }));
        return report;
    }
    if archive.tree_head.root_hash != computed_root {
        report.status = ArchiveStatus::Fail;
        report.first_divergence = Some(serde_json::json!({
            "error_code": "tree_head_root_mismatch",
            "declared_root_hash": archive.tree_head.root_hash.to_hex(),
            "computed_root_hash": computed_root.to_hex(),
        }));
        return report;
    }

    // ---- L3 witness signatures: entry checkpoints first, then tree head ----
    let mut first_fail: Option<serde_json::Value> = None;
    let mut first_missing: Option<(serde_json::Value, String)> = None;

    for entry in &archive.entries {
        let mut entry_distinct: BTreeSet<String> = BTreeSet::new();
        for (wit_idx, sig) in entry.witness_signatures.iter().enumerate() {
            report.entry_witness_signatures_checked += 1;
            if sig.signer.as_str().trim().is_empty() {
                first_fail.get_or_insert_with(|| {
                    serde_json::json!({
                        "error_code": "invalid_witness_entry",
                        "scope": "entry",
                        "entry_index": entry.index,
                        "witness_index": wit_idx,
                        "detail": "empty signer",
                    })
                });
                continue;
            }
            match keyring.lookup(sig.signer.as_str(), sig.key_version) {
                None => {
                    first_missing.get_or_insert_with(|| {
                        (
                            serde_json::json!({
                                "error_code": "missing_public_key",
                                "scope": "entry",
                                "entry_index": entry.index,
                                "witness_index": wit_idx,
                                "signer": sig.signer.as_str(),
                                "key_version": sig.key_version,
                            }),
                            format!(
                                "missing witness key {}@v{}",
                                sig.signer.as_str(),
                                sig.key_version
                            ),
                        )
                    });
                }
                Some(key) => match verify_checkpoint_signature(
                    key,
                    &entry.checkpoint_id,
                    entry.checkpoint_digest,
                    sig,
                ) {
                    Ok(()) => {
                        report.entry_witness_signatures_verified += 1;
                        entry_distinct.insert(sig.signer.as_str().to_string());
                    }
                    Err(e) => {
                        let detail = match e {
                            EvolutionError::Approval(_) => "signature invalid".to_string(),
                            other => other.to_string(),
                        };
                        first_fail.get_or_insert_with(|| {
                            serde_json::json!({
                                "error_code": "entry_witness_signature_invalid",
                                "scope": "entry",
                                "entry_index": entry.index,
                                "checkpoint_id": entry.checkpoint_id,
                                "witness_index": wit_idx,
                                "signer": sig.signer.as_str(),
                                "key_version": sig.key_version,
                                "detail": detail,
                            })
                        });
                    }
                },
            }
        }
        if entry.witness_signatures.is_empty() {
            first_missing.get_or_insert_with(|| {
                (
                    serde_json::json!({
                        "error_code": "missing_entry_witnesses",
                        "scope": "entry",
                        "entry_index": entry.index,
                        "checkpoint_id": entry.checkpoint_id,
                    }),
                    format!("entry {} has no witness signatures", entry.index),
                )
            });
        } else if entry_distinct.len() < min_witnesses {
            first_missing.get_or_insert_with(|| {
                (
                    serde_json::json!({
                        "error_code": "insufficient_entry_witnesses",
                        "scope": "entry",
                        "entry_index": entry.index,
                        "checkpoint_id": entry.checkpoint_id,
                        "required": min_witnesses,
                        "verified_distinct": entry_distinct.len(),
                    }),
                    format!(
                        "entry {} verified {} distinct witness signatures, required {}",
                        entry.index,
                        entry_distinct.len(),
                        min_witnesses
                    ),
                )
            });
        }
    }

    let mut tree_head_distinct: BTreeSet<String> = BTreeSet::new();
    for (wit_idx, sig) in archive.tree_head.witness_signatures.iter().enumerate() {
        report.tree_head_witness_signatures_checked += 1;
        if sig.signer.as_str().trim().is_empty() {
            first_fail.get_or_insert_with(|| {
                serde_json::json!({
                    "error_code": "invalid_witness_entry",
                    "scope": "tree_head",
                    "witness_index": wit_idx,
                    "detail": "empty signer",
                })
            });
            continue;
        }
        match keyring.lookup(sig.signer.as_str(), sig.key_version) {
            None => {
                first_missing.get_or_insert_with(|| {
                    (
                        serde_json::json!({
                            "error_code": "missing_public_key",
                            "scope": "tree_head",
                            "witness_index": wit_idx,
                            "signer": sig.signer.as_str(),
                            "key_version": sig.key_version,
                        }),
                        format!(
                            "missing tree head witness key {}@v{}",
                            sig.signer.as_str(),
                            sig.key_version
                        ),
                    )
                });
            }
            Some(key) => match verify_tree_head_signature(
                key,
                &archive.log_id,
                archive.tree_head.tree_size,
                archive.tree_head.root_hash,
                sig,
            ) {
                Ok(()) => {
                    report.tree_head_witness_signatures_verified += 1;
                    tree_head_distinct.insert(sig.signer.as_str().to_string());
                }
                Err(e) => {
                    first_fail.get_or_insert_with(|| {
                        serde_json::json!({
                            "error_code": "tree_head_signature_invalid",
                            "scope": "tree_head",
                            "witness_index": wit_idx,
                            "signer": sig.signer.as_str(),
                            "key_version": sig.key_version,
                            "detail": e.to_string(),
                        })
                    });
                }
            },
        }
    }
    report.tree_head_distinct_witnesses = tree_head_distinct.len() as u64;
    if archive.tree_head.witness_signatures.is_empty() {
        first_missing.get_or_insert_with(|| {
            (
                serde_json::json!({"error_code": "missing_tree_head_witnesses"}),
                "tree head has no witness signatures".to_string(),
            )
        });
    } else if tree_head_distinct.len() < min_witnesses {
        first_missing.get_or_insert_with(|| {
            (
                serde_json::json!({
                    "error_code": "insufficient_tree_head_witnesses",
                    "required": min_witnesses,
                    "verified_distinct": tree_head_distinct.len(),
                }),
                format!(
                    "tree head verified {} distinct witness signatures, required {}",
                    tree_head_distinct.len(),
                    min_witnesses
                ),
            )
        });
    }

    if let Some(fail) = first_fail {
        report.status = ArchiveStatus::Fail;
        report.first_divergence = Some(fail);
    } else if let Some((missing, gap)) = first_missing {
        report.status = ArchiveStatus::MissingEvidence;
        report.first_divergence = Some(missing);
        report.evidence_gap = Some(gap);
    }
    report
}

/// Verify a tenant-bound archive document (schema v2). This is the read/write
/// format for new archives; it uses V3 checkpoint digests and V3 witness
/// domains throughout. The legacy V1 verifier is never modified.
pub fn verify_parsed_archive_v3(
    archive: &ArchiveV3,
    keyring: &Keyring,
    min_witnesses: usize,
) -> ArchiveReport {
    let min_witnesses = min_witnesses.max(1);
    let mut report = empty_report(
        &archive.log_id,
        archive.entries.len() as u64,
        Some(archive.tree_head.root_hash),
        min_witnesses,
    );

    // ---- L1 structure, canonical V3 checkpoint digest and hash chain ----
    if archive.schema != ARCHIVE_SCHEMA_V3 && archive.schema != ARCHIVE_SCHEMA_V2 {
        report.status = ArchiveStatus::Unsupported;
        report.first_divergence = Some(serde_json::json!({
            "error_code": "unsupported_archive_schema",
            "schema": archive.schema,
            "expected": ARCHIVE_SCHEMA_V3,
        }));
        return report;
    }
    if archive.log_id.trim().is_empty() {
        report.status = ArchiveStatus::Fail;
        report.first_divergence = Some(serde_json::json!({"error_code": "empty_log_id"}));
        return report;
    }
    if archive.entries.is_empty() {
        report.status = ArchiveStatus::Fail;
        report.first_divergence = Some(serde_json::json!({"error_code": "empty_archive"}));
        return report;
    }

    let mut seen: BTreeSet<(String, Hash256)> = BTreeSet::new();
    let mut hashes: Vec<Hash256> = Vec::with_capacity(archive.entries.len());
    for (pos, entry) in archive.entries.iter().enumerate() {
        let index = pos as u64;
        let expected_prev = hashes.last().copied().unwrap_or(Hash256::ZERO);
        if entry.index != index {
            report.status = ArchiveStatus::Fail;
            report.first_divergence = Some(serde_json::json!({
                "error_code": "entry_index_mismatch",
                "position": pos,
                "expected_index": index,
                "declared_index": entry.index,
            }));
            return report;
        }
        if entry.checkpoint_id.trim().is_empty() {
            report.status = ArchiveStatus::Fail;
            report.first_divergence = Some(serde_json::json!({
                "error_code": "empty_checkpoint_id",
                "entry_index": entry.index,
            }));
            return report;
        }
        if entry.stream_heads.is_empty() {
            report.status = ArchiveStatus::Fail;
            report.first_divergence = Some(serde_json::json!({
                "error_code": "empty_stream_heads",
                "entry_index": entry.index,
                "checkpoint_id": entry.checkpoint_id,
            }));
            return report;
        }
        let mut identities: BTreeSet<(&str, &str)> = BTreeSet::new();
        if entry
            .stream_heads
            .iter()
            .any(|head| !identities.insert((head.tenant.as_str(), head.stream_id.as_str())))
        {
            report.status = ArchiveStatus::Fail;
            report.first_divergence = Some(serde_json::json!({
                "error_code": "duplicate_stream_identity",
                "entry_index": entry.index,
                "checkpoint_id": entry.checkpoint_id,
            }));
            return report;
        }
        let computed_digest = match checkpoint_digest_v3(&entry.stream_heads) {
            Ok(digest) => digest,
            Err(e) => {
                report.status = ArchiveStatus::Fail;
                report.first_divergence = Some(serde_json::json!({
                    "error_code": "invalid_stream_heads",
                    "entry_index": entry.index,
                    "detail": e.to_string(),
                }));
                return report;
            }
        };
        if computed_digest != entry.checkpoint_digest {
            report.status = ArchiveStatus::Fail;
            report.first_divergence = Some(serde_json::json!({
                "error_code": "entry_checkpoint_digest_mismatch",
                "entry_index": entry.index,
                "checkpoint_id": entry.checkpoint_id,
                "expected_digest": computed_digest.to_hex(),
                "declared_digest": entry.checkpoint_digest.to_hex(),
            }));
            return report;
        }
        if entry.prev_entry_hash != expected_prev {
            report.status = ArchiveStatus::Fail;
            report.first_divergence = Some(serde_json::json!({
                "error_code": "entry_prev_hash_mismatch",
                "entry_index": entry.index,
                "expected_prev": expected_prev.to_hex(),
                "declared_prev": entry.prev_entry_hash.to_hex(),
            }));
            return report;
        }
        let computed_hash = compute_entry_hash_v3(
            &archive.log_id,
            index,
            expected_prev,
            &entry.checkpoint_id,
            computed_digest,
        );
        if computed_hash != entry.entry_hash {
            report.status = ArchiveStatus::Fail;
            report.first_divergence = Some(serde_json::json!({
                "error_code": "entry_hash_mismatch",
                "entry_index": entry.index,
                "checkpoint_id": entry.checkpoint_id,
                "expected_hash": computed_hash.to_hex(),
                "declared_hash": entry.entry_hash.to_hex(),
            }));
            return report;
        }
        if !seen.insert((entry.checkpoint_id.clone(), computed_digest)) {
            report.status = ArchiveStatus::Fail;
            report.first_divergence = Some(serde_json::json!({
                "error_code": "duplicate_checkpoint_entry",
                "entry_index": entry.index,
                "checkpoint_id": entry.checkpoint_id,
                "checkpoint_digest": computed_digest.to_hex(),
            }));
            return report;
        }
        report.entries_verified += 1;
        hashes.push(computed_hash);
    }

    let computed_root = match merkle_root(&hashes) {
        Ok(root) => root,
        Err(e) => {
            report.status = ArchiveStatus::Fail;
            report.first_divergence = Some(serde_json::json!({
                "error_code": "merkle_root_failed",
                "detail": e.to_string(),
            }));
            return report;
        }
    };
    report.root_hash = Some(computed_root);
    if archive.tree_head.tree_size != archive.entries.len() as u64 {
        report.status = ArchiveStatus::Fail;
        report.first_divergence = Some(serde_json::json!({
            "error_code": "tree_head_size_mismatch",
            "declared_tree_size": archive.tree_head.tree_size,
            "entry_count": archive.entries.len(),
        }));
        return report;
    }
    if archive.tree_head.root_hash != computed_root {
        report.status = ArchiveStatus::Fail;
        report.first_divergence = Some(serde_json::json!({
            "error_code": "tree_head_root_mismatch",
            "declared_root_hash": archive.tree_head.root_hash.to_hex(),
            "computed_root_hash": computed_root.to_hex(),
        }));
        return report;
    }

    // ---- L3 witness signatures: entry checkpoints first, then tree head ----
    let mut first_fail: Option<serde_json::Value> = None;
    let mut first_missing: Option<(serde_json::Value, String)> = None;

    for entry in &archive.entries {
        let mut entry_distinct: BTreeSet<String> = BTreeSet::new();
        for (wit_idx, sig) in entry.witness_signatures.iter().enumerate() {
            report.entry_witness_signatures_checked += 1;
            if sig.signer.as_str().trim().is_empty() {
                first_fail.get_or_insert_with(|| {
                    serde_json::json!({
                        "error_code": "invalid_witness_entry",
                        "scope": "entry",
                        "entry_index": entry.index,
                        "witness_index": wit_idx,
                        "detail": "empty signer",
                    })
                });
                continue;
            }
            match keyring.lookup(sig.signer.as_str(), sig.key_version) {
                None => {
                    first_missing.get_or_insert_with(|| {
                        (
                            serde_json::json!({
                                "error_code": "missing_public_key",
                                "scope": "entry",
                                "entry_index": entry.index,
                                "witness_index": wit_idx,
                                "signer": sig.signer.as_str(),
                                "key_version": sig.key_version,
                            }),
                            format!(
                                "missing witness key {}@v{}",
                                sig.signer.as_str(),
                                sig.key_version
                            ),
                        )
                    });
                }
                Some(key) => match verify_checkpoint_signature_v3(
                    key,
                    &entry.checkpoint_id,
                    entry.checkpoint_digest,
                    sig,
                ) {
                    Ok(()) => {
                        report.entry_witness_signatures_verified += 1;
                        entry_distinct.insert(sig.signer.as_str().to_string());
                    }
                    Err(e) => {
                        let detail = match e {
                            EvolutionError::Approval(_) => "signature invalid".to_string(),
                            other => other.to_string(),
                        };
                        first_fail.get_or_insert_with(|| {
                            serde_json::json!({
                                "error_code": "entry_witness_signature_invalid",
                                "scope": "entry",
                                "entry_index": entry.index,
                                "checkpoint_id": entry.checkpoint_id,
                                "witness_index": wit_idx,
                                "signer": sig.signer.as_str(),
                                "key_version": sig.key_version,
                                "detail": detail,
                            })
                        });
                    }
                },
            }
        }
        if entry.witness_signatures.is_empty() {
            first_missing.get_or_insert_with(|| {
                (
                    serde_json::json!({
                        "error_code": "missing_entry_witnesses",
                        "scope": "entry",
                        "entry_index": entry.index,
                        "checkpoint_id": entry.checkpoint_id,
                    }),
                    format!("entry {} has no witness signatures", entry.index),
                )
            });
        } else if entry_distinct.len() < min_witnesses {
            first_missing.get_or_insert_with(|| {
                (
                    serde_json::json!({
                        "error_code": "insufficient_entry_witnesses",
                        "scope": "entry",
                        "entry_index": entry.index,
                        "checkpoint_id": entry.checkpoint_id,
                        "required": min_witnesses,
                        "verified_distinct": entry_distinct.len(),
                    }),
                    format!(
                        "entry {} verified {} distinct witness signatures, required {}",
                        entry.index,
                        entry_distinct.len(),
                        min_witnesses
                    ),
                )
            });
        }
    }

    let mut tree_head_distinct: BTreeSet<String> = BTreeSet::new();
    for (wit_idx, sig) in archive.tree_head.witness_signatures.iter().enumerate() {
        report.tree_head_witness_signatures_checked += 1;
        if sig.signer.as_str().trim().is_empty() {
            first_fail.get_or_insert_with(|| {
                serde_json::json!({
                    "error_code": "invalid_witness_entry",
                    "scope": "tree_head",
                    "witness_index": wit_idx,
                    "detail": "empty signer",
                })
            });
            continue;
        }
        match keyring.lookup(sig.signer.as_str(), sig.key_version) {
            None => {
                first_missing.get_or_insert_with(|| {
                    (
                        serde_json::json!({
                            "error_code": "missing_public_key",
                            "scope": "tree_head",
                            "witness_index": wit_idx,
                            "signer": sig.signer.as_str(),
                            "key_version": sig.key_version,
                        }),
                        format!(
                            "missing tree head witness key {}@v{}",
                            sig.signer.as_str(),
                            sig.key_version
                        ),
                    )
                });
            }
            Some(key) => match verify_tree_head_signature_v3(
                key,
                &archive.log_id,
                archive.tree_head.tree_size,
                archive.tree_head.root_hash,
                sig,
            ) {
                Ok(()) => {
                    report.tree_head_witness_signatures_verified += 1;
                    tree_head_distinct.insert(sig.signer.as_str().to_string());
                }
                Err(e) => {
                    first_fail.get_or_insert_with(|| {
                        serde_json::json!({
                            "error_code": "tree_head_signature_invalid",
                            "scope": "tree_head",
                            "witness_index": wit_idx,
                            "signer": sig.signer.as_str(),
                            "key_version": sig.key_version,
                            "detail": e.to_string(),
                        })
                    });
                }
            },
        }
    }
    report.tree_head_distinct_witnesses = tree_head_distinct.len() as u64;
    if archive.tree_head.witness_signatures.is_empty() {
        first_missing.get_or_insert_with(|| {
            (
                serde_json::json!({"error_code": "missing_tree_head_witnesses"}),
                "tree head has no witness signatures".to_string(),
            )
        });
    } else if tree_head_distinct.len() < min_witnesses {
        first_missing.get_or_insert_with(|| {
            (
                serde_json::json!({
                    "error_code": "insufficient_tree_head_witnesses",
                    "required": min_witnesses,
                    "verified_distinct": tree_head_distinct.len(),
                }),
                format!(
                    "tree head verified {} distinct witness signatures, required {}",
                    tree_head_distinct.len(),
                    min_witnesses
                ),
            )
        });
    }

    if let Some(fail) = first_fail {
        report.status = ArchiveStatus::Fail;
        report.first_divergence = Some(fail);
    } else if let Some((missing, gap)) = first_missing {
        report.status = ArchiveStatus::MissingEvidence;
        report.first_divergence = Some(missing);
        report.evidence_gap = Some(gap);
    }
    report
}

enum Issue {
    Fail(serde_json::Value),
    Missing(serde_json::Value, String),
}

fn apply_issues(report: &mut ArchiveReport, issues: Vec<Issue>) {
    let mut fail: Option<serde_json::Value> = None;
    let mut missing: Option<(serde_json::Value, String)> = None;
    for issue in issues {
        match issue {
            Issue::Fail(v) => {
                if fail.is_none() {
                    fail = Some(v);
                }
            }
            Issue::Missing(v, gap) => {
                if missing.is_none() {
                    missing = Some((v, gap));
                }
            }
        }
    }
    if let Some(v) = fail {
        report.status = ArchiveStatus::Fail;
        report.first_divergence = Some(v);
        report.evidence_gap = None;
    } else if let Some((v, gap)) = missing {
        report.status = ArchiveStatus::MissingEvidence;
        if report.first_divergence.is_none() {
            report.first_divergence = Some(v);
        }
        report.evidence_gap = Some(gap);
    }
}

fn check_checkpoint_inclusion(
    archive: &Archive,
    entry_hashes: &[Hash256],
    checkpoint: &serde_json::Value,
) -> Result<CheckpointInclusionReport, Issue> {
    let invalid = |detail: String| {
        Issue::Fail(serde_json::json!({
            "error_code": "invalid_checkpoint",
            "detail": detail,
        }))
    };
    let checkpoint_id = checkpoint
        .get("checkpoint_id")
        .and_then(|v| v.as_str())
        .filter(|s| !s.trim().is_empty())
        .ok_or_else(|| invalid("missing checkpoint_id".into()))?;
    let heads_value = checkpoint
        .get("stream_heads")
        .ok_or_else(|| invalid("missing stream_heads".into()))?;
    let heads: Vec<(String, u64, Hash256)> = serde_json::from_value(heads_value.clone())
        .map_err(|e| invalid(format!("bad stream_heads: {e}")))?;
    if heads.is_empty() {
        return Err(invalid("empty stream_heads".into()));
    }
    let computed = checkpoint_digest(&heads).map_err(|e| invalid(e.to_string()))?;
    let declared = checkpoint
        .get("digest")
        .and_then(|v| v.as_str())
        .and_then(|s| Hash256::from_hex(s).ok())
        .ok_or_else(|| invalid("missing or invalid digest".into()))?;
    if declared != computed {
        return Err(Issue::Fail(serde_json::json!({
            "error_code": "invalid_checkpoint_digest",
            "checkpoint_id": checkpoint_id,
            "expected_digest": computed.to_hex(),
            "declared_digest": declared.to_hex(),
        })));
    }
    let matches: Vec<usize> = archive
        .entries
        .iter()
        .enumerate()
        .filter(|(_, e)| e.checkpoint_id == checkpoint_id && e.checkpoint_digest == computed)
        .map(|(index, _)| index)
        .collect();
    let index = match matches.as_slice() {
        [] => {
            return Err(Issue::Fail(serde_json::json!({
                "error_code": "checkpoint_not_in_archive",
                "checkpoint_id": checkpoint_id,
                "checkpoint_digest": computed.to_hex(),
            })))
        }
        [only] => *only,
        _ => {
            return Err(Issue::Fail(serde_json::json!({
                "error_code": "ambiguous_checkpoint_entry",
                "checkpoint_id": checkpoint_id,
                "checkpoint_digest": computed.to_hex(),
            })))
        }
    };
    let tree_size = archive.entries.len();
    let entry_hash = entry_hashes[index];
    let root_hash = archive.tree_head.root_hash;
    let proof = inclusion_proof(entry_hashes, index).map_err(|e| {
        Issue::Fail(serde_json::json!({
            "error_code": "inclusion_proof_failed",
            "detail": e.to_string(),
        }))
    })?;
    if !verify_inclusion_proof(&entry_hash, index, tree_size, &proof, &root_hash) {
        return Err(Issue::Fail(serde_json::json!({
            "error_code": "inclusion_proof_invalid",
            "checkpoint_id": checkpoint_id,
            "entry_index": index,
        })));
    }
    Ok(CheckpointInclusionReport {
        checkpoint_id: checkpoint_id.to_string(),
        checkpoint_digest: computed,
        included: true,
        verified: true,
        entry_index: index as u64,
        entry_hash,
        leaf_hash: leaf_hash(&entry_hash),
        tree_size: tree_size as u64,
        root_hash,
        proof,
    })
}

fn check_checkpoint_inclusion_v3(
    archive: &ArchiveV3,
    entry_hashes: &[Hash256],
    checkpoint: &serde_json::Value,
) -> Result<CheckpointInclusionReport, Issue> {
    let invalid = |detail: String| {
        Issue::Fail(serde_json::json!({
            "error_code": "invalid_checkpoint",
            "detail": detail,
        }))
    };
    let checkpoint_id = checkpoint
        .get("checkpoint_id")
        .and_then(|v| v.as_str())
        .filter(|s| !s.trim().is_empty())
        .ok_or_else(|| invalid("missing checkpoint_id".into()))?;
    let heads_value = checkpoint
        .get("stream_heads")
        .ok_or_else(|| invalid("missing stream_heads".into()))?;
    let heads: Vec<CheckpointHeadV3> = parse_checkpoint_heads_v3(heads_value)
        .map_err(|e| invalid(format!("bad stream_heads: {e}")))?;
    if heads.is_empty() {
        return Err(invalid("empty stream_heads".into()));
    }
    let computed = checkpoint_digest_v3(&heads).map_err(|e| invalid(e.to_string()))?;
    let declared = checkpoint
        .get("digest")
        .and_then(|v| v.as_str())
        .and_then(|s| Hash256::from_hex(s).ok())
        .ok_or_else(|| invalid("missing or invalid digest".into()))?;
    if declared != computed {
        return Err(Issue::Fail(serde_json::json!({
            "error_code": "invalid_checkpoint_digest",
            "checkpoint_id": checkpoint_id,
            "expected_digest": computed.to_hex(),
            "declared_digest": declared.to_hex(),
        })));
    }
    let matches: Vec<usize> = archive
        .entries
        .iter()
        .enumerate()
        .filter(|(_, e)| e.checkpoint_id == checkpoint_id && e.checkpoint_digest == computed)
        .map(|(index, _)| index)
        .collect();
    let index = match matches.as_slice() {
        [] => {
            return Err(Issue::Fail(serde_json::json!({
                "error_code": "checkpoint_not_in_archive",
                "checkpoint_id": checkpoint_id,
                "checkpoint_digest": computed.to_hex(),
            })))
        }
        [only] => *only,
        _ => {
            return Err(Issue::Fail(serde_json::json!({
                "error_code": "ambiguous_checkpoint_entry",
                "checkpoint_id": checkpoint_id,
                "checkpoint_digest": computed.to_hex(),
            })))
        }
    };
    let tree_size = archive.entries.len();
    let entry_hash = entry_hashes[index];
    let root_hash = archive.tree_head.root_hash;
    let proof = inclusion_proof(entry_hashes, index).map_err(|e| {
        Issue::Fail(serde_json::json!({
            "error_code": "inclusion_proof_failed",
            "detail": e.to_string(),
        }))
    })?;
    if !verify_inclusion_proof(&entry_hash, index, tree_size, &proof, &root_hash) {
        return Err(Issue::Fail(serde_json::json!({
            "error_code": "inclusion_proof_invalid",
            "checkpoint_id": checkpoint_id,
            "entry_index": index,
        })));
    }
    Ok(CheckpointInclusionReport {
        checkpoint_id: checkpoint_id.to_string(),
        checkpoint_digest: computed,
        included: true,
        verified: true,
        entry_index: index as u64,
        entry_hash,
        leaf_hash: leaf_hash(&entry_hash),
        tree_size: tree_size as u64,
        root_hash,
        proof,
    })
}

#[derive(Deserialize)]
struct PriorTreeHead {
    log_id: String,
    tree_size: u64,
    root_hash: Hash256,
    #[serde(default)]
    witness_signatures: Vec<EventSignature>,
}

#[derive(Clone, Copy)]
struct PriorTreeHeadContext<'a> {
    log_id: &'a str,
    current_size: u64,
    current_root: Hash256,
    v3: bool,
}

fn check_prior_tree_head(
    context: &PriorTreeHeadContext<'_>,
    entry_hashes: &[Hash256],
    value: &serde_json::Value,
    keyring: &Keyring,
    min_witnesses: usize,
) -> (Option<ConsistencyReport>, Vec<Issue>) {
    let PriorTreeHeadContext {
        log_id,
        current_size,
        current_root,
        v3,
    } = *context;
    let mut issues: Vec<Issue> = Vec::new();
    let prior: PriorTreeHead = match serde_json::from_value(value.clone()) {
        Ok(prior) => prior,
        Err(e) => {
            return (
                None,
                vec![Issue::Fail(serde_json::json!({
                    "error_code": "invalid_prior_tree_head",
                    "detail": e.to_string(),
                }))],
            )
        }
    };
    if prior.log_id.trim().is_empty() || prior.log_id != log_id {
        return (
            None,
            vec![Issue::Fail(serde_json::json!({
                "error_code": "prior_tree_head_log_mismatch",
                "expected_log_id": log_id,
                "declared_log_id": prior.log_id,
            }))],
        );
    }
    if prior.tree_size == 0 {
        return (
            None,
            vec![Issue::Fail(serde_json::json!({
                "error_code": "invalid_prior_tree_head",
                "detail": "tree_size must be >= 1",
            }))],
        );
    }
    if prior.tree_size > current_size {
        return (
            None,
            vec![Issue::Fail(serde_json::json!({
                "error_code": "tree_head_rollback",
                "prior_tree_size": prior.tree_size,
                "current_tree_size": current_size,
            }))],
        );
    }

    let mut verified_sigs = 0usize;
    let mut distinct: BTreeSet<String> = BTreeSet::new();
    let mut sig_fail: Option<serde_json::Value> = None;
    let mut sig_missing: Option<(serde_json::Value, String)> = None;
    for (wit_idx, sig) in prior.witness_signatures.iter().enumerate() {
        if sig.signer.as_str().trim().is_empty() {
            sig_fail.get_or_insert_with(|| {
                serde_json::json!({
                    "error_code": "invalid_witness_entry",
                    "scope": "prior_tree_head",
                    "witness_index": wit_idx,
                    "detail": "empty signer",
                })
            });
            continue;
        }
        match keyring.lookup(sig.signer.as_str(), sig.key_version) {
            None => {
                sig_missing.get_or_insert_with(|| {
                    (
                        serde_json::json!({
                            "error_code": "missing_public_key",
                            "scope": "prior_tree_head",
                            "witness_index": wit_idx,
                            "signer": sig.signer.as_str(),
                            "key_version": sig.key_version,
                        }),
                        format!(
                            "missing prior tree head witness key {}@v{}",
                            sig.signer.as_str(),
                            sig.key_version
                        ),
                    )
                });
            }
            Some(key) => match if v3 {
                verify_tree_head_signature_v3(
                    key,
                    &prior.log_id,
                    prior.tree_size,
                    prior.root_hash,
                    sig,
                )
            } else {
                verify_tree_head_signature(
                    key,
                    &prior.log_id,
                    prior.tree_size,
                    prior.root_hash,
                    sig,
                )
            } {
                Ok(()) => {
                    verified_sigs += 1;
                    distinct.insert(sig.signer.as_str().to_string());
                }
                Err(e) => {
                    sig_fail.get_or_insert_with(|| {
                        serde_json::json!({
                            "error_code": "prior_tree_head_signature_invalid",
                            "scope": "prior_tree_head",
                            "witness_index": wit_idx,
                            "signer": sig.signer.as_str(),
                            "key_version": sig.key_version,
                            "detail": e.to_string(),
                        })
                    });
                }
            },
        }
    }
    if prior.witness_signatures.is_empty() {
        sig_missing.get_or_insert_with(|| {
            (
                serde_json::json!({"error_code": "missing_prior_tree_head_witnesses"}),
                "prior tree head has no witness signatures".to_string(),
            )
        });
    } else if distinct.len() < min_witnesses {
        sig_missing.get_or_insert_with(|| {
            (
                serde_json::json!({
                    "error_code": "insufficient_prior_tree_head_witnesses",
                    "required": min_witnesses,
                    "verified_distinct": distinct.len(),
                }),
                format!(
                    "prior tree head verified {} distinct witness signatures, required {}",
                    distinct.len(),
                    min_witnesses
                ),
            )
        });
    }
    if let Some(fail) = sig_fail {
        issues.push(Issue::Fail(fail));
    }
    if let Some((missing, gap)) = sig_missing {
        issues.push(Issue::Missing(missing, gap));
    }

    let mut proof: Vec<Hash256> = Vec::new();
    let mut verified = false;
    if prior.tree_size == current_size {
        if prior.root_hash == current_root {
            verified = true;
        } else {
            issues.push(Issue::Fail(serde_json::json!({
                "error_code": "tree_head_equivocation",
                "tree_size": prior.tree_size,
                "prior_root_hash": prior.root_hash.to_hex(),
                "current_root_hash": current_root.to_hex(),
            })));
        }
    } else {
        match consistency_proof(entry_hashes, prior.tree_size as usize) {
            Ok(candidate) => {
                let ok = verify_consistency_proof(
                    prior.tree_size as usize,
                    current_size as usize,
                    &prior.root_hash,
                    &current_root,
                    &candidate,
                );
                if ok {
                    verified = true;
                    proof = candidate;
                } else {
                    issues.push(Issue::Fail(serde_json::json!({
                        "error_code": "consistency_invalid",
                        "prior_tree_size": prior.tree_size,
                        "current_tree_size": current_size,
                        "prior_root_hash": prior.root_hash.to_hex(),
                        "current_root_hash": current_root.to_hex(),
                    })));
                }
            }
            Err(e) => issues.push(Issue::Fail(serde_json::json!({
                "error_code": "consistency_proof_failed",
                "detail": e.to_string(),
            }))),
        }
    }

    let report = ConsistencyReport {
        log_id: prior.log_id.clone(),
        prior_tree_size: prior.tree_size,
        current_tree_size: current_size,
        prior_root_hash: prior.root_hash,
        current_root_hash: current_root,
        prior_witness_signatures_verified: verified_sigs as u64,
        verified,
        proof,
    };
    (Some(report), issues)
}

/// Full external-evidence verification: archive plus optional checkpoint
/// inclusion proof and optional append-only consistency against a prior
/// witness-signed tree head.
pub fn verify_archive_with_evidence(
    archive_value: &serde_json::Value,
    checkpoint_value: Option<&serde_json::Value>,
    prior_tree_head_value: Option<&serde_json::Value>,
    keyring: &Keyring,
    min_witnesses: usize,
) -> ArchiveReport {
    let min_witnesses = min_witnesses.max(1);
    let mut report = verify_archive_value(archive_value, keyring, min_witnesses);
    if report.status != ArchiveStatus::Pass {
        return report;
    }
    if archive_value
        .get("schema")
        .and_then(|v| v.as_str())
        .is_some_and(|schema| {
            schema == ARCHIVE_SCHEMA_V3
                || (schema == ARCHIVE_SCHEMA_V2 && archive_has_v3_heads(archive_value))
        })
    {
        return verify_archive_with_evidence_v3(
            archive_value,
            checkpoint_value,
            prior_tree_head_value,
            keyring,
            min_witnesses,
        );
    }
    let archive: Archive = match serde_json::from_value(archive_value.clone()) {
        Ok(archive) => archive,
        Err(e) => {
            report.status = ArchiveStatus::Fail;
            report.first_divergence = Some(serde_json::json!({
                "error_code": "invalid_archive",
                "detail": e.to_string(),
            }));
            return report;
        }
    };
    let entry_hashes = archive
        .entries
        .iter()
        .map(|e| e.entry_hash)
        .collect::<Vec<_>>();
    let mut issues: Vec<Issue> = Vec::new();
    if let Some(checkpoint) = checkpoint_value {
        match check_checkpoint_inclusion(&archive, &entry_hashes, checkpoint) {
            Ok(inclusion) => report.checkpoint_inclusion = Some(inclusion),
            Err(issue) => issues.push(issue),
        }
    }
    if let Some(prior) = prior_tree_head_value {
        let (consistency, prior_issues) = check_prior_tree_head(
            &PriorTreeHeadContext {
                log_id: &archive.log_id,
                current_size: archive.entries.len() as u64,
                current_root: archive.tree_head.root_hash,
                v3: false,
            },
            &entry_hashes,
            prior,
            keyring,
            min_witnesses,
        );
        report.consistency = consistency;
        issues.extend(prior_issues);
    }
    apply_issues(&mut report, issues);
    report
}

/// Full external-evidence verification for the V2-image archive. The base
/// archive verifier has already run, so this only checks optional checkpoint
/// inclusion and append-only consistency using V3 domains.
fn verify_archive_with_evidence_v3(
    archive_value: &serde_json::Value,
    checkpoint_value: Option<&serde_json::Value>,
    prior_tree_head_value: Option<&serde_json::Value>,
    keyring: &Keyring,
    min_witnesses: usize,
) -> ArchiveReport {
    let min_witnesses = min_witnesses.max(1);
    let mut report = verify_archive_value(archive_value, keyring, min_witnesses);
    if report.status != ArchiveStatus::Pass {
        return report;
    }
    let archive: ArchiveV3 = match serde_json::from_value(archive_value.clone()) {
        Ok(archive) => archive,
        Err(e) => {
            report.status = ArchiveStatus::Fail;
            report.first_divergence = Some(serde_json::json!({
                "error_code": "invalid_archive",
                "detail": e.to_string(),
            }));
            return report;
        }
    };
    let entry_hashes = archive.entry_hashes();
    let mut issues: Vec<Issue> = Vec::new();
    if let Some(checkpoint) = checkpoint_value {
        match check_checkpoint_inclusion_v3(&archive, &entry_hashes, checkpoint) {
            Ok(inclusion) => report.checkpoint_inclusion = Some(inclusion),
            Err(issue) => issues.push(issue),
        }
    }
    if let Some(prior) = prior_tree_head_value {
        let (consistency, prior_issues) = check_prior_tree_head(
            &PriorTreeHeadContext {
                log_id: &archive.log_id,
                current_size: archive.entries.len() as u64,
                current_root: archive.tree_head.root_hash,
                v3: true,
            },
            &entry_hashes,
            prior,
            keyring,
            min_witnesses,
        );
        report.consistency = consistency;
        issues.extend(prior_issues);
    }
    apply_issues(&mut report, issues);
    report
}

#[cfg(test)]
mod tests {
    use super::*;
    use agentrsi_evolution::sign_checkpoint;

    const LOG_ID: &str = "did:key:test-transparency-log";
    const WITNESS_A: &str = "did:key:test-witness-a";
    const WITNESS_B: &str = "did:key:test-witness-b";

    fn key(seed: u8) -> SigningKey {
        SigningKey::from_bytes(&[seed; 32])
    }

    fn keyring(witnesses: &[(&str, u8)]) -> Keyring {
        let mut ring = Keyring::new();
        for (signer, seed) in witnesses {
            ring.insert(*signer, 1, key(*seed).verifying_key());
        }
        ring
    }

    fn checkpoint(
        id: &str,
        seed: u8,
        witness_seeds: &[(&str, u8)],
    ) -> (Vec<(String, u64, Hash256)>, Vec<EventSignature>) {
        let heads = vec![(
            format!("task:{id}"),
            1 + seed as u64,
            Hash256::from_bytes([seed; 32]),
        )];
        let digest = checkpoint_digest(&heads).unwrap();
        let signatures = witness_seeds
            .iter()
            .map(|(signer, key_seed)| {
                sign_checkpoint(
                    id,
                    digest,
                    &key(*key_seed),
                    ActorId::from_verified(*signer),
                    1,
                )
            })
            .collect();
        (heads, signatures)
    }

    fn build_archive(entries: &[(&str, u8)], witness_seeds: &[(&str, u8)]) -> Archive {
        let mut draft = ArchiveDraft::new(LOG_ID).unwrap();
        for (id, seed) in entries {
            let (heads, sigs) = checkpoint(id, *seed, witness_seeds);
            draft.append(id, heads, sigs).unwrap();
        }
        let root = draft.root().unwrap();
        let size = draft.entries().len() as u64;
        let head_sigs = witness_seeds
            .iter()
            .map(|(signer, key_seed)| {
                sign_tree_head(
                    LOG_ID,
                    size,
                    root,
                    &key(*key_seed),
                    ActorId::from_verified(*signer),
                    1,
                )
            })
            .collect();
        draft.seal(head_sigs).unwrap()
    }

    fn archive_value(archive: &Archive) -> serde_json::Value {
        serde_json::to_value(archive).unwrap()
    }

    #[test]
    fn signed_archive_verifies_with_quorum() {
        let ring = keyring(&[(WITNESS_A, 11), (WITNESS_B, 12)]);
        let archive = build_archive(
            &[("cp-1", 1), ("cp-2", 2)],
            &[(WITNESS_A, 11), (WITNESS_B, 12)],
        );
        let value = archive_value(&archive);
        let report = verify_archive_value(&value, &ring, 2);
        assert_eq!(report.status, ArchiveStatus::Pass, "{report:?}");
        assert_eq!(report.entries_verified, 2);
        assert_eq!(report.entry_witness_signatures_verified, 4);
        assert_eq!(report.tree_head_witness_signatures_verified, 2);
        assert_eq!(report.tree_head_distinct_witnesses, 2);
        assert!(report.first_divergence.is_none());

        // Quorum 3 cannot be met by two witnesses.
        let report = verify_archive_value(&value, &ring, 3);
        assert_eq!(report.status, ArchiveStatus::MissingEvidence);
        assert_eq!(
            report.first_divergence.unwrap()["error_code"],
            "insufficient_entry_witnesses"
        );
    }

    #[test]
    fn missing_key_is_missing_evidence_not_pass() {
        let archive = build_archive(&[("cp-1", 1)], &[(WITNESS_A, 11), (WITNESS_B, 12)]);
        let value = archive_value(&archive);
        let partial = keyring(&[(WITNESS_A, 11)]);
        let report = verify_archive_value(&value, &partial, 1);
        assert_eq!(report.status, ArchiveStatus::MissingEvidence);
        assert!(report.evidence_gap.unwrap().contains("missing witness key"));
        let empty = verify_archive_value(&value, &Keyring::new(), 1);
        assert_eq!(empty.status, ArchiveStatus::MissingEvidence);
        assert!(empty.tree_head_witness_signatures_verified == 0);
    }

    #[test]
    fn forged_witness_signature_is_fail() {
        let mut archive = build_archive(&[("cp-1", 1)], &[(WITNESS_A, 11)]);
        archive.entries[0].witness_signatures[0].signature_hex = "00".repeat(64);
        let ring = keyring(&[(WITNESS_A, 11)]);
        let report = verify_archive_value(&archive_value(&archive), &ring, 1);
        assert_eq!(report.status, ArchiveStatus::Fail);
        assert_eq!(
            report.first_divergence.unwrap()["error_code"],
            "entry_witness_signature_invalid"
        );
    }

    #[test]
    fn mutating_any_entry_field_breaks_verification() {
        let ring = keyring(&[(WITNESS_A, 11)]);
        let archive = build_archive(&[("cp-1", 1), ("cp-2", 2)], &[(WITNESS_A, 11)]);
        let value = archive_value(&archive);

        let mut changed_heads = value.clone();
        changed_heads["entries"][1]["stream_heads"][0][1] = serde_json::json!(99);
        let report = verify_archive_value(&changed_heads, &ring, 1);
        assert_eq!(report.status, ArchiveStatus::Fail);
        assert_eq!(
            report.first_divergence.unwrap()["error_code"],
            "entry_checkpoint_digest_mismatch"
        );

        let mut changed_hash = value.clone();
        changed_hash["entries"][0]["entry_hash"] = serde_json::json!("00".repeat(32));
        let report = verify_archive_value(&changed_hash, &ring, 1);
        assert_eq!(report.status, ArchiveStatus::Fail);
        assert_eq!(
            report.first_divergence.unwrap()["error_code"],
            "entry_hash_mismatch"
        );

        let mut swapped = value.clone();
        let first = swapped["entries"][0].clone();
        let second = swapped["entries"][1].clone();
        swapped["entries"][0] = second;
        swapped["entries"][1] = first;
        let report = verify_archive_value(&swapped, &ring, 1);
        assert_eq!(report.status, ArchiveStatus::Fail);
        assert_eq!(
            report.first_divergence.unwrap()["error_code"],
            "entry_index_mismatch"
        );

        let mut dropped = value.clone();
        dropped["tree_head"]["tree_size"] = serde_json::json!(3);
        let report = verify_archive_value(&dropped, &ring, 1);
        assert_eq!(report.status, ArchiveStatus::Fail);
        assert_eq!(
            report.first_divergence.unwrap()["error_code"],
            "tree_head_size_mismatch"
        );

        let mut bad_root = value.clone();
        bad_root["tree_head"]["root_hash"] = serde_json::json!("11".repeat(32));
        let report = verify_archive_value(&bad_root, &ring, 1);
        assert_eq!(report.status, ArchiveStatus::Fail);
        assert_eq!(
            report.first_divergence.unwrap()["error_code"],
            "tree_head_root_mismatch"
        );

        let mut bad_schema = value.clone();
        bad_schema["schema"] = serde_json::json!("agentrsi.transparency-archive.v99");
        let report = verify_archive_value(&bad_schema, &ring, 1);
        assert_eq!(report.status, ArchiveStatus::Unsupported);
        assert_eq!(
            report.first_divergence.unwrap()["error_code"],
            "unsupported_archive_schema"
        );
    }

    #[test]
    fn duplicate_checkpoint_entry_is_rejected_at_append() {
        let mut draft = ArchiveDraft::new(LOG_ID).unwrap();
        let (heads, sigs) = checkpoint("cp-1", 1, &[(WITNESS_A, 11)]);
        draft.append("cp-1", heads.clone(), sigs.clone()).unwrap();
        assert!(matches!(
            draft.append("cp-1", heads, sigs),
            Err(TransparencyError::DuplicateCheckpoint(_))
        ));
    }

    #[test]
    fn tree_head_signature_is_domain_separated() {
        let root = merkle_root(&[Hash256::from_bytes([7; 32])]).unwrap();
        let signing_key = key(11);
        let header_sig = sign_tree_head(
            LOG_ID,
            1,
            root,
            &signing_key,
            ActorId::from_verified(WITNESS_A),
            1,
        );
        // A checkpoint-domain signature over the same digest must not verify
        // as a tree head signature.
        let checkpoint_sig = sign_checkpoint(
            LOG_ID,
            root,
            &signing_key,
            ActorId::from_verified(WITNESS_A),
            1,
        );
        assert!(verify_tree_head_signature(
            &signing_key.verifying_key(),
            LOG_ID,
            1,
            root,
            &header_sig
        )
        .is_ok());
        assert!(verify_tree_head_signature(
            &signing_key.verifying_key(),
            LOG_ID,
            1,
            root,
            &checkpoint_sig
        )
        .is_err());
        // Different log id / size / root fail.
        assert!(verify_tree_head_signature(
            &signing_key.verifying_key(),
            "did:key:other-log",
            1,
            root,
            &header_sig
        )
        .is_err());
        assert!(verify_tree_head_signature(
            &signing_key.verifying_key(),
            LOG_ID,
            2,
            root,
            &header_sig
        )
        .is_err());
    }

    #[test]
    fn inclusion_and_consistency_evidence_verify_for_growing_archive() {
        let ring = keyring(&[(WITNESS_A, 11), (WITNESS_B, 12)]);
        let archive = build_archive(
            &[("cp-1", 1), ("cp-2", 2), ("cp-3", 3)],
            &[(WITNESS_A, 11), (WITNESS_B, 12)],
        );
        let value = archive_value(&archive);
        let (heads, sigs) = checkpoint("cp-2", 2, &[(WITNESS_A, 11), (WITNESS_B, 12)]);
        let checkpoint_value = serde_json::json!({
            "checkpoint_id": "cp-2",
            "stream_heads": heads,
            "digest": checkpoint_digest(&heads).unwrap(),
            "witness_signatures": sigs,
        });

        // Prior tree head over the first two entries.
        let prior_root = merkle_root(&archive.entry_hashes()[..2]).unwrap();
        let prior_sig = sign_tree_head(
            LOG_ID,
            2,
            prior_root,
            &key(11),
            ActorId::from_verified(WITNESS_A),
            1,
        );
        let prior = serde_json::json!({
            "log_id": LOG_ID,
            "tree_size": 2,
            "root_hash": prior_root,
            "witness_signatures": [prior_sig],
        });

        let report =
            verify_archive_with_evidence(&value, Some(&checkpoint_value), Some(&prior), &ring, 1);
        assert_eq!(report.status, ArchiveStatus::Pass, "{report:?}");
        let inclusion = report.checkpoint_inclusion.unwrap();
        assert!(inclusion.included && inclusion.verified);
        assert_eq!(inclusion.entry_index, 1);
        assert_eq!(inclusion.tree_size, 3);
        let consistency = report.consistency.unwrap();
        assert!(consistency.verified);
        assert_eq!(consistency.prior_tree_size, 2);
        assert_eq!(consistency.current_tree_size, 3);
        assert!(!consistency.proof.is_empty());
    }

    #[test]
    fn inclusion_rejects_unknown_or_mistyped_checkpoints() {
        let ring = keyring(&[(WITNESS_A, 11)]);
        let archive = build_archive(&[("cp-1", 1)], &[(WITNESS_A, 11)]);
        let value = archive_value(&archive);

        let (heads, sigs) = checkpoint("cp-other", 9, &[(WITNESS_A, 11)]);
        let unknown = serde_json::json!({
            "checkpoint_id": "cp-other",
            "stream_heads": heads,
            "digest": checkpoint_digest(&heads).unwrap(),
            "witness_signatures": sigs,
        });
        let report = verify_archive_with_evidence(&value, Some(&unknown), None, &ring, 1);
        assert_eq!(report.status, ArchiveStatus::Fail);
        assert_eq!(
            report.first_divergence.unwrap()["error_code"],
            "checkpoint_not_in_archive"
        );

        let mut wrong_digest = serde_json::json!({
            "checkpoint_id": "cp-1",
            "stream_heads": checkpoint("cp-1", 1, &[(WITNESS_A, 11)]).0,
            "digest": "33".repeat(32),
            "witness_signatures": Vec::<EventSignature>::new(),
        });
        wrong_digest["digest"] = serde_json::json!("33".repeat(32));
        let report = verify_archive_with_evidence(&value, Some(&wrong_digest), None, &ring, 1);
        assert_eq!(report.status, ArchiveStatus::Fail);
        assert_eq!(
            report.first_divergence.unwrap()["error_code"],
            "invalid_checkpoint_digest"
        );
    }

    #[test]
    fn consistency_rejects_rollback_equivocation_and_forged_prior_heads() {
        let ring = keyring(&[(WITNESS_A, 11)]);
        let archive = build_archive(&[("cp-1", 1), ("cp-2", 2)], &[(WITNESS_A, 11)]);
        let value = archive_value(&archive);
        let root_two = archive.tree_head.root_hash;

        // Rollback: prior head claims a larger tree.
        let priors_over = serde_json::json!({
            "log_id": LOG_ID,
            "tree_size": 3,
            "root_hash": root_two,
            "witness_signatures": [sign_tree_head(LOG_ID, 3, root_two, &key(11), ActorId::from_verified(WITNESS_A), 1)],
        });
        let report = verify_archive_with_evidence(&value, None, Some(&priors_over), &ring, 1);
        assert_eq!(report.status, ArchiveStatus::Fail);
        assert_eq!(
            report.first_divergence.unwrap()["error_code"],
            "tree_head_rollback"
        );

        // Equivocation: same size, different root.
        let wrong_root = Hash256::from_bytes([9; 32]);
        let equivocation = serde_json::json!({
            "log_id": LOG_ID,
            "tree_size": 2,
            "root_hash": wrong_root,
            "witness_signatures": [sign_tree_head(LOG_ID, 2, wrong_root, &key(11), ActorId::from_verified(WITNESS_A), 1)],
        });
        let report = verify_archive_with_evidence(&value, None, Some(&equivocation), &ring, 1);
        assert_eq!(report.status, ArchiveStatus::Fail);
        assert_eq!(
            report.first_divergence.unwrap()["error_code"],
            "tree_head_equivocation"
        );

        // Prior head for size 1 with a root that is not the root of entry 0.
        let forged_root = Hash256::from_bytes([8; 32]);
        let forged_prior = serde_json::json!({
            "log_id": LOG_ID,
            "tree_size": 1,
            "root_hash": forged_root,
            "witness_signatures": [sign_tree_head(LOG_ID, 1, forged_root, &key(11), ActorId::from_verified(WITNESS_A), 1)],
        });
        let report = verify_archive_with_evidence(&value, None, Some(&forged_prior), &ring, 1);
        assert_eq!(report.status, ArchiveStatus::Fail);
        assert_eq!(
            report.first_divergence.unwrap()["error_code"],
            "consistency_invalid"
        );

        // Unsigned prior head is missing_evidence even if the proof matches.
        let genuine_root = merkle_root(&archive.entry_hashes()[..1]).unwrap();
        let unsigned_prior = serde_json::json!({
            "log_id": LOG_ID,
            "tree_size": 1,
            "root_hash": genuine_root,
            "witness_signatures": [],
        });
        let report = verify_archive_with_evidence(&value, None, Some(&unsigned_prior), &ring, 1);
        assert_eq!(report.status, ArchiveStatus::MissingEvidence);
        assert_eq!(
            report.first_divergence.unwrap()["error_code"],
            "missing_prior_tree_head_witnesses"
        );
        assert!(report.consistency.unwrap().verified);

        // Wrong log id fails closed.
        let wrong_log = serde_json::json!({
            "log_id": "did:key:another-log",
            "tree_size": 1,
            "root_hash": genuine_root,
            "witness_signatures": [sign_tree_head("did:key:another-log", 1, genuine_root, &key(11), ActorId::from_verified(WITNESS_A), 1)],
        });
        let report = verify_archive_with_evidence(&value, None, Some(&wrong_log), &ring, 1);
        assert_eq!(report.status, ArchiveStatus::Fail);
        assert_eq!(
            report.first_divergence.unwrap()["error_code"],
            "prior_tree_head_log_mismatch"
        );
    }

    fn v3_heads(seed: u8) -> Vec<CheckpointHeadV3> {
        vec![
            CheckpointHeadV3 {
                tenant: "tenant-a".into(),
                stream_id: "task:shared".into(),
                stream_version: 1,
                head_hash: Hash256::from_bytes([seed; 32]),
            },
            CheckpointHeadV3 {
                tenant: "tenant-b".into(),
                stream_id: "task:shared".into(),
                stream_version: 1,
                head_hash: Hash256::from_bytes([seed + 1; 32]),
            },
        ]
    }

    fn build_v3_archive() -> ArchiveV3 {
        let heads = v3_heads(1);
        let digest = checkpoint_digest_v3(&heads).unwrap();
        let sigs = vec![agentrsi_evolution::sign_checkpoint_v3(
            "cp-v3",
            digest,
            &key(11),
            ActorId::from_verified(WITNESS_A),
            1,
        )];
        let mut draft = ArchiveDraftV3::new(LOG_ID).unwrap();
        draft.append("cp-v3", heads, sigs).unwrap();
        let root = draft.root().unwrap();
        let size = draft.entries().len() as u64;
        let tree_sigs = vec![sign_tree_head_v3(
            LOG_ID,
            size,
            root,
            &key(11),
            ActorId::from_verified(WITNESS_A),
            1,
        )];
        draft.seal(tree_sigs).unwrap()
    }

    #[test]
    fn v3_archive_is_tenant_bound_and_order_independent() {
        let ring = keyring(&[(WITNESS_A, 11)]);
        let archive = build_v3_archive();
        let value = serde_json::to_value(&archive).unwrap();
        let report = verify_archive_value(&value, &ring, 1);
        assert_eq!(report.status, ArchiveStatus::Pass, "{report:?}");

        // Reordering V3 heads leaves the canonical digest unchanged, so the
        // same signed entry and inclusion proof remain valid.
        let mut reordered = value.clone();
        reordered["entries"][0]["stream_heads"]
            .as_array_mut()
            .unwrap()
            .reverse();
        let report = verify_archive_value(&reordered, &ring, 1);
        assert_eq!(report.status, ArchiveStatus::Pass, "{report:?}");

        // The same stream id/version under tenant A and B cannot collapse:
        // changing only a tenant field invalidates the entry digest and the
        // previous signed commitment.
        let mut changed = value.clone();
        changed["entries"][0]["stream_heads"][0]["tenant"] = serde_json::json!("tenant-c");
        let report = verify_archive_value(&changed, &ring, 1);
        assert_eq!(report.status, ArchiveStatus::Fail);
        assert_eq!(
            report.first_divergence.unwrap()["error_code"],
            "entry_checkpoint_digest_mismatch"
        );

        // A signed checkpoint and its inclusion proof for tenant A do not
        // verify when the tenant is changed.
        let heads = v3_heads(1);
        let digest = checkpoint_digest_v3(&heads).unwrap();
        let signatures = vec![agentrsi_evolution::sign_checkpoint_v3(
            "cp-v3",
            digest,
            &key(11),
            ActorId::from_verified(WITNESS_A),
            1,
        )];
        let checkpoint = serde_json::json!({
            "checkpoint_version": 3,
            "checkpoint_id": "cp-v3",
            "stream_heads": heads,
            "digest": digest.to_hex(),
            "witness_signatures": signatures,
        });
        let report = verify_archive_with_evidence(&value, Some(&checkpoint), None, &ring, 1);
        assert_eq!(report.status, ArchiveStatus::Pass, "{report:?}");
        assert!(report.checkpoint_inclusion.unwrap().verified);
        let mut changed_checkpoint = checkpoint.clone();
        changed_checkpoint["stream_heads"][0]["tenant"] = serde_json::json!("tenant-z");
        let report =
            verify_archive_with_evidence(&value, Some(&changed_checkpoint), None, &ring, 1);
        assert_eq!(report.status, ArchiveStatus::Fail);
        assert_eq!(
            report.first_divergence.unwrap()["error_code"],
            "invalid_checkpoint_digest"
        );
    }

    #[test]
    fn legacy_v2_archive_with_ambiguous_tenant_identity_is_unsupported() {
        let heads = vec![
            (
                "task:shared".to_string(),
                1u64,
                Hash256::from_bytes([1; 32]),
            ),
            (
                "task:shared".to_string(),
                1u64,
                Hash256::from_bytes([2; 32]),
            ),
        ];
        let digest = checkpoint_digest(&heads).unwrap();
        let sigs = vec![sign_checkpoint(
            "cp-legacy",
            digest,
            &key(11),
            ActorId::from_verified(WITNESS_A),
            1,
        )];
        let mut draft = ArchiveDraft::new(LOG_ID).unwrap();
        draft.append("cp-legacy", heads, sigs).unwrap();
        let root = draft.root().unwrap();
        let tree_sigs = vec![sign_tree_head(
            LOG_ID,
            1,
            root,
            &key(11),
            ActorId::from_verified(WITNESS_A),
            1,
        )];
        let archive = draft.seal(tree_sigs).unwrap();
        let ring = keyring(&[(WITNESS_A, 11)]);
        let report = verify_archive_value(&serde_json::to_value(&archive).unwrap(), &ring, 1);
        assert_eq!(report.status, ArchiveStatus::Unsupported);
        assert_eq!(
            report.first_divergence.unwrap()["error_code"],
            "ambiguous_tenant_identity"
        );
    }
}
