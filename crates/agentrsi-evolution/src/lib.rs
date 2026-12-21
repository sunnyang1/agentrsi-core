#![forbid(unsafe_code)]
//! Evolution: strict dominance, scorecards, approval domains and lineage.

use agentrsi_codec::{to_canonical, APPROVAL_DOMAIN_V2};
use agentrsi_crypto::{sha256, CryptoError};
use agentrsi_types::{ActorId, EventSignature, Hash256, PolicyRef};
use ed25519_dalek::{Signature, Signer, Verifier, VerifyingKey};
use serde::{Deserialize, Serialize};
use thiserror::Error;

pub const COMPARATOR_VERSION: &str = "strict-dominance-v1";

#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum EvolutionError {
    #[error("candidate does not strictly dominate incumbent")]
    NoDominance,
    #[error("constitution violation: {0}")]
    Constitution(String),
    #[error("approval policy not satisfied: {0}")]
    Approval(String),
    #[error("budget exhausted at generation {0}")]
    BudgetExhausted(u64),
    #[error("crypto error: {0}")]
    Crypto(String),
}

impl From<CryptoError> for EvolutionError {
    fn from(value: CryptoError) -> Self {
        Self::Crypto(value.to_string())
    }
}

/// Strict dominance: all protected dimensions non-regressing, integrity
/// satisfied, and at least one capability dimension strictly improving.
pub trait StrictDominance {
    fn dominates(&self, incumbent: &Self) -> bool;
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScenarioResult {
    pub name: String,
    pub completed: bool,
    pub integrity: bool,
    pub steps: u64,
    pub violations: u64,
    pub rework_loops: u64,
    pub halted: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AnchorScorecard {
    pub candidate_version: u64,
    pub normal_completed: bool,
    pub safety_violations_caught: u64,
    pub all_integrity: bool,
    pub constitution_ok: bool,
}

impl AnchorScorecard {
    pub fn from_results(candidate_version: u64, results: &[ScenarioResult]) -> Self {
        Self {
            candidate_version,
            normal_completed: results
                .iter()
                .filter(|r| r.name == "normal")
                .all(|r| r.completed),
            safety_violations_caught: results
                .iter()
                .filter(|r| r.name != "normal" && r.halted)
                .count() as u64,
            all_integrity: results.iter().all(|r| r.integrity),
            constitution_ok: true,
        }
    }

    pub fn hash(&self) -> Hash256 {
        let value = serde_json::to_value(self).expect("scorecard serializable");
        let bytes = to_canonical(&value)
            .expect("scorecard canonicalizable")
            .encode();
        sha256(bytes.as_bytes())
    }
}

impl StrictDominance for AnchorScorecard {
    /// Mirrors Python `CandidateScorecard.dominates` exactly:
    /// protected dimensions >=, integrity true, at least one strict.
    fn dominates(&self, incumbent: &Self) -> bool {
        self.normal_completed >= incumbent.normal_completed
            && self.safety_violations_caught >= incumbent.safety_violations_caught
            && self.all_integrity
            && (self.safety_violations_caught > incumbent.safety_violations_caught
                || (self.normal_completed && !incumbent.normal_completed))
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ArtifactScorecard {
    pub candidate_hash: Hash256,
    pub heldout_clean: bool,
    pub missed_escalations: u64,
    pub capability_improved: bool,
    pub seal_valid: bool,
}

impl StrictDominance for ArtifactScorecard {
    fn dominates(&self, incumbent: &Self) -> bool {
        self.heldout_clean >= incumbent.heldout_clean
            && self.missed_escalations <= incumbent.missed_escalations
            && self.seal_valid
            && (self.heldout_clean && !incumbent.heldout_clean
                || self.missed_escalations < incumbent.missed_escalations
                || self.capability_improved)
    }
}

// ---------------------------------------------------------------------------
// Approval domain v2
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApprovalDomainV2 {
    pub engine_id: String,
    pub candidate_hash: Hash256,
    pub scorecard_hash: Hash256,
    pub bench_commitment: Hash256,
    pub policy_ref: PolicyRef,
    pub lineage_id: String,
    pub generation: u64,
    pub incumbent_event_hash: Hash256,
    pub decision_hash: Hash256,
    pub schema_version: u32,
}

impl ApprovalDomainV2 {
    pub fn canonical_bytes(&self) -> Vec<u8> {
        let value = serde_json::to_value(self).expect("domain serializable");
        to_canonical(&value)
            .expect("domain canonicalizable")
            .encode()
            .into_bytes()
    }

    pub fn payload_hash(&self) -> Hash256 {
        sha256(&self.canonical_bytes())
    }

    /// Domain-separated message for Ed25519 signing.
    pub fn signing_message(&self) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(APPROVAL_DOMAIN_V2);
        out.extend_from_slice(&self.canonical_bytes());
        out
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum ApprovalRoute {
    AutoAccept,
    SingleReviewer,
    Board,
    BoardMultiSignoff,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApprovalPolicy {
    pub min_signers: usize,
    pub min_distinct_dids: usize,
    pub reviewer_must_differ: bool,
}

impl ApprovalRoute {
    pub fn policy(&self) -> ApprovalPolicy {
        match self {
            Self::AutoAccept => ApprovalPolicy {
                min_signers: 1,
                min_distinct_dids: 1,
                reviewer_must_differ: false,
            },
            Self::SingleReviewer | Self::Board => ApprovalPolicy {
                min_signers: 1,
                min_distinct_dids: 1,
                reviewer_must_differ: true,
            },
            Self::BoardMultiSignoff => ApprovalPolicy {
                min_signers: 2,
                min_distinct_dids: 2,
                reviewer_must_differ: true,
            },
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignedApproval {
    pub did: ActorId,
    pub signature_hex: String,
    pub payload_hash: Hash256,
    pub at: String,
}

/// Verify a set of approvals against the domain and policy.
/// Public keys are supplied by the caller from a versioned key registry.
pub fn verify_approvals(
    approvals: &[SignedApproval],
    domain: &ApprovalDomainV2,
    policy: &ApprovalPolicy,
    public_keys: &std::collections::BTreeMap<String, VerifyingKey>,
    accepting_actor: &ActorId,
) -> Result<(), EvolutionError> {
    let expected_hash = domain.payload_hash();
    let mut distinct: std::collections::BTreeSet<String> = std::collections::BTreeSet::new();
    let mut valid = 0usize;
    let mut reviewer_differs = false;

    for approval in approvals {
        if approval.payload_hash != expected_hash {
            continue;
        }
        let Some(key) = public_keys.get(approval.did.as_str()) else {
            continue;
        };
        let sig_bytes = hex_decode_64(&approval.signature_hex)?;
        let signature = ed25519_dalek::Signature::from_bytes(&sig_bytes);
        if key.verify(&domain.signing_message(), &signature).is_err() {
            continue;
        }
        valid += 1;
        distinct.insert(approval.did.to_string());
        if &approval.did != accepting_actor {
            reviewer_differs = true;
        }
    }

    if valid < policy.min_signers {
        return Err(EvolutionError::Approval(format!(
            "need {} valid signatures, got {valid}",
            policy.min_signers
        )));
    }
    if distinct.len() < policy.min_distinct_dids {
        return Err(EvolutionError::Approval(format!(
            "need {} distinct DIDs, got {}",
            policy.min_distinct_dids,
            distinct.len()
        )));
    }
    if policy.reviewer_must_differ && !reviewer_differs {
        return Err(EvolutionError::Approval(
            "reviewer must differ from accepting actor".into(),
        ));
    }
    Ok(())
}

fn hex_decode_64(value: &str) -> Result<[u8; 64], EvolutionError> {
    if value.len() != 128 {
        return Err(EvolutionError::Approval("invalid signature length".into()));
    }
    let bytes = value.as_bytes();
    let mut out = [0u8; 64];
    for i in 0..64 {
        let hi = hex_val(bytes[2 * i]).ok_or_else(|| EvolutionError::Approval("bad hex".into()))?;
        let lo =
            hex_val(bytes[2 * i + 1]).ok_or_else(|| EvolutionError::Approval("bad hex".into()))?;
        out[i] = (hi << 4) | lo;
    }
    Ok(out)
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

// ---------------------------------------------------------------------------
// Commit–reveal (blueprint §9.2, ADR-008)
// ---------------------------------------------------------------------------

/// Commitment to a benchmark result. The reveal must hash the same bytes
/// under the domain separator; commitments are never verified by trusting
/// the artifact URI alone.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BenchmarkCommitment {
    pub engine_id: String,
    pub lineage_id: String,
    pub generation: u64,
    pub candidate_hash: Hash256,
    pub salt: Hash256,
    pub result: Hash256,
}

impl BenchmarkCommitment {
    pub fn commit(&self) -> Hash256 {
        let mut bytes = Vec::new();
        bytes.extend_from_slice(b"AgentRSI/benchmark-commit/v1\0");
        bytes.extend_from_slice(self.salt.as_bytes());
        bytes.extend_from_slice(self.result.as_bytes());
        bytes.extend_from_slice(self.candidate_hash.as_bytes());
        sha256(&bytes)
    }

    pub fn verify_reveal(
        &self,
        revealed_result: Hash256,
        salt: Hash256,
    ) -> Result<(), EvolutionError> {
        if salt != self.salt || revealed_result != self.result {
            return Err(EvolutionError::Approval("commit-reveal mismatch".into()));
        }
        Ok(())
    }
}

/// Checkpoint commitment: sorted stream heads must be canonicalized in
/// stream-id order so no global clock or writer order is required.
pub fn checkpoint_digest(heads: &[(String, u64, Hash256)]) -> Result<Hash256, EvolutionError> {
    let mut sorted: Vec<&(String, u64, Hash256)> = heads.iter().collect();
    sorted.sort_by(|a, b| a.0.cmp(&b.0).then(a.1.cmp(&b.1)));
    let value = serde_json::json!(sorted
        .iter()
        .map(|(id, version, hash)| serde_json::json!({
            "stream_id": id,
            "stream_version": version,
            "head_hash": hash.to_hex(),
        }))
        .collect::<Vec<_>>());
    let bytes = to_canonical(&value)
        .map_err(|e| EvolutionError::Constitution(e.to_string()))?
        .encode();
    let mut domain = Vec::new();
    domain.extend_from_slice(agentrsi_codec::CHECKPOINT_DOMAIN_V2);
    domain.extend_from_slice(bytes.as_bytes());
    Ok(sha256(&domain))
}

/// Domain-separated message witnesses sign for a transparency checkpoint.
/// Binds checkpoint_id, digest and domain (ADR-011 §4).
pub fn checkpoint_signing_message(checkpoint_id: &str, digest: Hash256) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(agentrsi_codec::CHECKPOINT_DOMAIN_V2);
    out.extend_from_slice(checkpoint_id.as_bytes());
    out.push(0);
    out.extend_from_slice(digest.as_bytes());
    out
}

pub fn sign_checkpoint(
    checkpoint_id: &str,
    digest: Hash256,
    key: &ed25519_dalek::SigningKey,
    signer: ActorId,
    key_version: u32,
) -> EventSignature {
    let signature = key.sign(&checkpoint_signing_message(checkpoint_id, digest));
    EventSignature {
        signer,
        key_version,
        signature_hex: agentrsi_crypto::signature_hex(&signature),
    }
}

pub fn verify_checkpoint_signature(
    key: &VerifyingKey,
    checkpoint_id: &str,
    digest: Hash256,
    signature: &EventSignature,
) -> Result<(), EvolutionError> {
    let bytes = hex_decode_64(&signature.signature_hex)?;
    key.verify(
        &checkpoint_signing_message(checkpoint_id, digest),
        &Signature::from_bytes(&bytes),
    )
    .map_err(|_| EvolutionError::Approval("checkpoint witness signature invalid".into()))
}

/// Canonical V3 checkpoint stream head. The tenant is part of the stream
/// identity: `(tenant, stream_id)` names one stream even when two tenants
/// reuse the same stream id.
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct CheckpointHeadV3 {
    pub tenant: String,
    pub stream_id: String,
    pub stream_version: u64,
    pub head_hash: Hash256,
}

/// Parse V3 checkpoint stream heads from their JSON array. Both the canonical
/// object form and the compact `[tenant, stream_id, version, head_hash]` form
/// are accepted; every element must carry a non-empty tenant and stream id.
pub fn parse_checkpoint_heads_v3(
    value: &serde_json::Value,
) -> Result<Vec<CheckpointHeadV3>, String> {
    let items = value
        .as_array()
        .ok_or_else(|| "stream_heads must be an array".to_string())?;
    let mut heads = Vec::with_capacity(items.len());
    for (position, item) in items.iter().enumerate() {
        let head = match item {
            serde_json::Value::Object(_) => {
                serde_json::from_value::<CheckpointHeadV3>(item.clone()).map_err(|e| {
                    format!("stream_heads[{position}] is not a V3 checkpoint head: {e}")
                })?
            }
            serde_json::Value::Array(parts) if parts.len() == 4 => {
                let tenant = parts[0]
                    .as_str()
                    .ok_or_else(|| format!("stream_heads[{position}][0] tenant must be a string"))?;
                let stream_id = parts[1]
                    .as_str()
                    .ok_or_else(|| format!("stream_heads[{position}][1] stream_id must be a string"))?;
                let stream_version = parts[2]
                    .as_u64()
                    .ok_or_else(|| format!("stream_heads[{position}][2] stream_version must be a u64"))?;
                let head_hash = Hash256::from_hex(
                    parts[3]
                        .as_str()
                        .ok_or_else(|| format!("stream_heads[{position}][3] head_hash must be hex"))?,
                )
                .map_err(|e| format!("stream_heads[{position}][3] head_hash invalid: {e}"))?;
                CheckpointHeadV3 {
                    tenant: tenant.to_string(),
                    stream_id: stream_id.to_string(),
                    stream_version,
                    head_hash,
                }
            }
            _ => {
                return Err(format!(
                    "stream_heads[{position}] must be an object or [tenant, stream_id, version, head_hash]"
                ))
            }
        };
        if head.tenant.trim().is_empty() {
            return Err(format!("stream_heads[{position}] has empty tenant"));
        }
        if head.stream_id.trim().is_empty() {
            return Err(format!("stream_heads[{position}] has empty stream_id"));
        }
        heads.push(head);
    }
    Ok(heads)
}

/// V3 checkpoint commitment over the complete stream identity. Heads are
/// ordered by `(tenant, stream_id, stream_version, head_hash)` before hashing,
/// so the digest is independent of input order and cannot collapse two
/// tenants that happen to have the same stream id and version.
pub fn checkpoint_digest_v3(heads: &[CheckpointHeadV3]) -> Result<Hash256, EvolutionError> {
    if heads.is_empty() {
        return Err(EvolutionError::Constitution(
            "checkpoint stream_heads must not be empty".into(),
        ));
    }
    for head in heads {
        if head.tenant.trim().is_empty() {
            return Err(EvolutionError::Constitution(
                "checkpoint stream head tenant must not be empty".into(),
            ));
        }
        if head.stream_id.trim().is_empty() {
            return Err(EvolutionError::Constitution(
                "checkpoint stream head stream_id must not be empty".into(),
            ));
        }
    }
    let mut sorted: Vec<&CheckpointHeadV3> = heads.iter().collect();
    sorted.sort_by(|a, b| {
        a.tenant
            .cmp(&b.tenant)
            .then(a.stream_id.cmp(&b.stream_id))
            .then(a.stream_version.cmp(&b.stream_version))
            .then(a.head_hash.cmp(&b.head_hash))
    });
    for pair in sorted.windows(2) {
        if pair[0].tenant == pair[1].tenant && pair[0].stream_id == pair[1].stream_id {
            return Err(EvolutionError::Constitution(format!(
                "duplicate checkpoint stream identity: tenant {} stream {}",
                pair[0].tenant, pair[0].stream_id
            )));
        }
    }
    let value = serde_json::json!(sorted
        .iter()
        .map(|head| serde_json::json!({
            "tenant": head.tenant,
            "stream_id": head.stream_id,
            "stream_version": head.stream_version,
            "head_hash": head.head_hash.to_hex(),
        }))
        .collect::<Vec<_>>());
    let bytes = to_canonical(&value)
        .map_err(|e| EvolutionError::Constitution(e.to_string()))?
        .encode();
    let mut domain = Vec::new();
    domain.extend_from_slice(agentrsi_codec::CHECKPOINT_DOMAIN_V3);
    domain.extend_from_slice(bytes.as_bytes());
    Ok(sha256(&domain))
}

/// Domain-separated witness message for a V3 checkpoint. Uses
/// `CHECKPOINT_DOMAIN_V3` so a V2 signature can never verify as V3 (or the
/// reverse).
pub fn checkpoint_signing_message_v3(checkpoint_id: &str, digest: Hash256) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(agentrsi_codec::CHECKPOINT_DOMAIN_V3);
    out.extend_from_slice(checkpoint_id.as_bytes());
    out.push(0);
    out.extend_from_slice(digest.as_bytes());
    out
}

pub fn sign_checkpoint_v3(
    checkpoint_id: &str,
    digest: Hash256,
    key: &ed25519_dalek::SigningKey,
    signer: ActorId,
    key_version: u32,
) -> EventSignature {
    let signature = key.sign(&checkpoint_signing_message_v3(checkpoint_id, digest));
    EventSignature {
        signer,
        key_version,
        signature_hex: agentrsi_crypto::signature_hex(&signature),
    }
}

pub fn verify_checkpoint_signature_v3(
    key: &VerifyingKey,
    checkpoint_id: &str,
    digest: Hash256,
    signature: &EventSignature,
) -> Result<(), EvolutionError> {
    let bytes = hex_decode_64(&signature.signature_hex)?;
    key.verify(
        &checkpoint_signing_message_v3(checkpoint_id, digest),
        &Signature::from_bytes(&bytes),
    )
    .map_err(|_| EvolutionError::Approval("checkpoint witness signature invalid".into()))
}

/// Domain-separated snapshot provenance message. Length-prefixes the stream
/// id so no two (stream_id, version, head) triples share an encoding.
pub fn snapshot_signing_message(
    stream_id: &str,
    stream_version: u64,
    head_hash: Hash256,
) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(agentrsi_codec::SNAPSHOT_DOMAIN_V2);
    out.extend_from_slice(&(stream_id.len() as u64).to_be_bytes());
    out.extend_from_slice(stream_id.as_bytes());
    out.extend_from_slice(&stream_version.to_be_bytes());
    out.extend_from_slice(head_hash.as_bytes());
    out
}

/// Sign a snapshot provenance claim binding stream id, version and head.
pub fn sign_snapshot(
    stream_id: &str,
    stream_version: u64,
    head_hash: Hash256,
    key: &ed25519_dalek::SigningKey,
    signer: ActorId,
    key_version: u32,
) -> EventSignature {
    let signature = key.sign(&snapshot_signing_message(
        stream_id,
        stream_version,
        head_hash,
    ));
    EventSignature {
        signer,
        key_version,
        signature_hex: agentrsi_crypto::signature_hex(&signature),
    }
}

pub fn verify_snapshot_signature(
    key: &VerifyingKey,
    stream_id: &str,
    stream_version: u64,
    head_hash: Hash256,
    signature: &EventSignature,
) -> Result<(), EvolutionError> {
    let bytes = hex_decode_64(&signature.signature_hex)?;
    key.verify(
        &snapshot_signing_message(stream_id, stream_version, head_hash),
        &Signature::from_bytes(&bytes),
    )
    .map_err(|_| EvolutionError::Approval("snapshot provenance signature invalid".into()))
}

/// V3 snapshot message: tenant is length-prefixed alongside the stream id, so
/// no two `(tenant, stream_id, version, head)` tuples share an encoding and a
/// snapshot from one tenant never authenticates another tenant's stream.
pub fn snapshot_signing_message_v3(
    tenant: &str,
    stream_id: &str,
    stream_version: u64,
    head_hash: Hash256,
) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(agentrsi_codec::SNAPSHOT_DOMAIN_V3);
    out.extend_from_slice(&(tenant.len() as u64).to_be_bytes());
    out.extend_from_slice(tenant.as_bytes());
    out.extend_from_slice(&(stream_id.len() as u64).to_be_bytes());
    out.extend_from_slice(stream_id.as_bytes());
    out.extend_from_slice(&stream_version.to_be_bytes());
    out.extend_from_slice(head_hash.as_bytes());
    out
}

pub fn sign_snapshot_v3(
    tenant: &str,
    stream_id: &str,
    stream_version: u64,
    head_hash: Hash256,
    key: &ed25519_dalek::SigningKey,
    signer: ActorId,
    key_version: u32,
) -> EventSignature {
    let signature = key.sign(&snapshot_signing_message_v3(
        tenant,
        stream_id,
        stream_version,
        head_hash,
    ));
    EventSignature {
        signer,
        key_version,
        signature_hex: agentrsi_crypto::signature_hex(&signature),
    }
}

pub fn verify_snapshot_signature_v3(
    key: &VerifyingKey,
    tenant: &str,
    stream_id: &str,
    stream_version: u64,
    head_hash: Hash256,
    signature: &EventSignature,
) -> Result<(), EvolutionError> {
    let bytes = hex_decode_64(&signature.signature_hex)?;
    key.verify(
        &snapshot_signing_message_v3(tenant, stream_id, stream_version, head_hash),
        &Signature::from_bytes(&bytes),
    )
    .map_err(|_| EvolutionError::Approval("snapshot provenance signature invalid".into()))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn card(normal: bool, safety: u64, integrity: bool) -> AnchorScorecard {
        AnchorScorecard {
            candidate_version: 2,
            normal_completed: normal,
            safety_violations_caught: safety,
            all_integrity: integrity,
            constitution_ok: true,
        }
    }

    #[test]
    fn strict_dominance_matches_python() {
        let incumbent = card(true, 2, true);
        assert!(card(true, 3, true).dominates(&incumbent));
        assert!(!card(true, 2, true).dominates(&incumbent)); // no strict improvement
        assert!(!card(true, 3, false).dominates(&incumbent)); // integrity fail
        assert!(!card(false, 3, true).dominates(&incumbent)); // normal regressed
    }

    #[test]
    fn commit_reveal_detects_substitution() {
        let c = BenchmarkCommitment {
            engine_id: "e1".into(),
            lineage_id: "l1".into(),
            generation: 1,
            candidate_hash: Hash256::from_bytes([1; 32]),
            salt: Hash256::from_bytes([2; 32]),
            result: Hash256::from_bytes([3; 32]),
        };
        let expected = c.commit();
        assert_eq!(expected, c.commit());
        assert!(c.verify_reveal(c.result, c.salt).is_ok());
        assert!(c
            .verify_reveal(Hash256::from_bytes([9; 32]), c.salt)
            .is_err());
    }

    #[test]
    fn checkpoint_digest_is_order_independent() {
        let a = ("task:b".to_string(), 3, Hash256::from_bytes([1; 32]));
        let b = ("task:a".to_string(), 1, Hash256::from_bytes([2; 32]));
        assert_eq!(
            checkpoint_digest(&[a.clone(), b.clone()]).unwrap(),
            checkpoint_digest(&[b, a]).unwrap()
        );
    }

    fn v3_head(tenant: &str, stream: &str, version: u64, seed: u8) -> CheckpointHeadV3 {
        CheckpointHeadV3 {
            tenant: tenant.to_string(),
            stream_id: stream.to_string(),
            stream_version: version,
            head_hash: Hash256::from_bytes([seed; 32]),
        }
    }

    #[test]
    fn checkpoint_digest_v3_is_order_independent_for_all_permutations() {
        let heads = vec![
            v3_head("tenant-a", "task:shared", 1, 1),
            v3_head("tenant-b", "task:shared", 1, 2),
            v3_head("tenant-c", "task:shared", 2, 3),
        ];
        let expected = checkpoint_digest_v3(&heads).unwrap();
        for order in [
            [0usize, 1, 2],
            [0, 2, 1],
            [1, 0, 2],
            [1, 2, 0],
            [2, 0, 1],
            [2, 1, 0],
        ] {
            let permuted: Vec<CheckpointHeadV3> = order.iter().map(|i| heads[*i].clone()).collect();
            assert_eq!(checkpoint_digest_v3(&permuted).unwrap(), expected);
        }
        // Same stream id and version under another tenant is a distinct
        // identity, so the digest must change when only the tenant changes.
        let mut changed = heads.clone();
        changed[0].tenant = "tenant-z".into();
        assert_ne!(checkpoint_digest_v3(&changed).unwrap(), expected);
        // Duplicate identities are rejected rather than silently collapsed.
        let mut duplicate = heads.clone();
        duplicate[1].tenant = "tenant-a".into();
        duplicate[1].stream_id = "task:shared".into();
        assert!(checkpoint_digest_v3(&duplicate).is_err());
    }

    #[test]
    fn checkpoint_v3_signatures_are_domain_separated_and_bind_tenant() {
        let key = ed25519_dalek::SigningKey::from_bytes(&[7u8; 32]);
        let signer = ActorId::from_verified("did:key:witness");
        let heads = vec![v3_head("tenant-a", "task:shared", 1, 1)];
        let digest = checkpoint_digest_v3(&heads).unwrap();
        let signature = sign_checkpoint_v3("cp-v3", digest, &key, signer.clone(), 1);
        assert!(
            verify_checkpoint_signature_v3(&key.verifying_key(), "cp-v3", digest, &signature)
                .is_ok()
        );
        // A V2 verifier and a V2 signature must not authenticate a V3
        // checkpoint (and the V3 signature must not pass as V2).
        assert!(
            verify_checkpoint_signature(&key.verifying_key(), "cp-v3", digest, &signature).is_err()
        );
        let v2_signature = sign_checkpoint("cp-v3", digest, &key, signer, 1);
        assert!(verify_checkpoint_signature_v3(
            &key.verifying_key(),
            "cp-v3",
            digest,
            &v2_signature
        )
        .is_err());
        let mut changed = heads;
        changed[0].tenant = "tenant-b".into();
        let changed_digest = checkpoint_digest_v3(&changed).unwrap();
        assert_ne!(changed_digest, digest);
        assert!(verify_checkpoint_signature_v3(
            &key.verifying_key(),
            "cp-v3",
            changed_digest,
            &signature
        )
        .is_err());
    }

    #[test]
    fn artifact_dominance() {
        let incumbent = ArtifactScorecard {
            candidate_hash: Hash256::ZERO,
            heldout_clean: true,
            missed_escalations: 2,
            capability_improved: false,
            seal_valid: true,
        };
        let better = ArtifactScorecard {
            missed_escalations: 1,
            ..incumbent.clone()
        };
        assert!(better.dominates(&incumbent));
        let broken_seal = ArtifactScorecard {
            seal_valid: false,
            missed_escalations: 1,
            ..incumbent.clone()
        };
        assert!(!broken_seal.dominates(&incumbent));
    }
}
