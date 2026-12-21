#![forbid(unsafe_code)]
//! Independent audit: L1 structure, L2 hash, L3 signature, L4 semantics,
//! L6 projection consistency. Report distinguishes pass / fail /
//! missing_evidence / unsupported and explicitly records the audit mode
//! (`full` vs legacy `hash_only`). See ADR-011 §4.

use std::collections::{BTreeMap, BTreeSet, HashSet};

use agentrsi_crypto::{verify_event_hash, verify_event_signature};
use agentrsi_engine::check_stream_versions;
use agentrsi_types::{
    EventEnvelope, EventId, Hash256, PolicySnapshot, StreamId, StreamVersion, TenantId,
};
use ed25519_dalek::VerifyingKey;
use serde::{Deserialize, Serialize};
use thiserror::Error;

pub mod semantic;
pub use semantic::{IndependentTaskState, SemanticVerdict};

#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum AuditError {
    #[error("event store unavailable")]
    StoreUnavailable,
    #[error("stream not found: {0}")]
    StreamNotFound(String),
    #[error("invalid public key: {0}")]
    InvalidKey(String),
    #[error("invalid audit mode: {0}")]
    InvalidMode(String),
    #[error(
        "ambiguous tenant for stream {stream_id}: candidates {tenants:?}; select one explicitly"
    )]
    AmbiguousTenant {
        stream_id: String,
        tenants: Vec<String>,
    },
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AuditMode {
    /// Full evidence verification: signatures, keyring, policy, semantics.
    #[default]
    Full,
    /// Legacy/hash-only verification: signatures are skipped and reported as
    /// `mode = hash_only`; never presented as full signature verification.
    HashOnly,
}

#[derive(Clone, Debug, Default)]
pub struct Keyring {
    keys: BTreeMap<(String, u32), VerifyingKey>,
}

impl Keyring {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn insert(&mut self, signer: impl Into<String>, key_version: u32, key: VerifyingKey) {
        self.keys.insert((signer.into(), key_version), key);
    }

    pub fn insert_hex(
        &mut self,
        signer: &str,
        key_version: u32,
        public_key_hex: &str,
    ) -> Result<(), AuditError> {
        let bytes = decode_hex_32(public_key_hex)
            .map_err(|e| AuditError::InvalidKey(format!("{signer}@v{key_version}: {e}")))?;
        let key = VerifyingKey::from_bytes(&bytes)
            .map_err(|e| AuditError::InvalidKey(format!("{signer}@v{key_version}: {e}")))?;
        self.insert(signer, key_version, key);
        Ok(())
    }

    pub fn lookup(&self, signer: &str, key_version: u32) -> Option<&VerifyingKey> {
        self.keys.get(&(signer.to_string(), key_version))
    }

    pub fn is_empty(&self) -> bool {
        self.keys.is_empty()
    }

    pub fn len(&self) -> usize {
        self.keys.len()
    }

    /// Parse `{"keys":[{"signer","key_version","public_key"}]}` or the bare
    /// array form. A bare `{"signer": {"1": "hex"}}` map is also accepted.
    pub fn from_json(value: &serde_json::Value) -> Result<Self, AuditError> {
        let mut ring = Self::new();
        let entries = match value.get("keys") {
            Some(serde_json::Value::Array(items)) => items.clone(),
            _ if value.is_array() => value.as_array().cloned().unwrap_or_default(),
            _ => Vec::new(),
        };
        for entry in &entries {
            let signer = entry
                .get("signer")
                .and_then(|v| v.as_str())
                .ok_or_else(|| AuditError::InvalidKey("key entry missing signer".into()))?;
            let key_version = entry
                .get("key_version")
                .and_then(|v| v.as_u64())
                .ok_or_else(|| AuditError::InvalidKey("key entry missing key_version".into()))?
                as u32;
            let public_key = entry
                .get("public_key")
                .or_else(|| entry.get("public_key_hex"))
                .and_then(|v| v.as_str())
                .ok_or_else(|| AuditError::InvalidKey("key entry missing public_key".into()))?;
            ring.insert_hex(signer, key_version, public_key)?;
        }
        if let Some(map) = value.as_object() {
            if entries.is_empty() && !map.contains_key("keys") {
                for (signer, versions) in map {
                    if signer == "keys" {
                        continue;
                    }
                    if let Some(versions) = versions.as_object() {
                        for (version, key) in versions {
                            let key_version: u32 = version
                                .parse()
                                .map_err(|_| AuditError::InvalidKey("bad key version".into()))?;
                            let hex = key.as_str().ok_or_else(|| {
                                AuditError::InvalidKey("public key must be hex string".into())
                            })?;
                            ring.insert_hex(signer, key_version, hex)?;
                        }
                    }
                }
            }
        }
        Ok(ring)
    }
}

fn decode_hex_32(value: &str) -> Result<[u8; 32], String> {
    if value.len() != 64 {
        return Err(format!("expected 64 hex characters, got {}", value.len()));
    }
    let bytes = value.as_bytes();
    let mut out = [0u8; 32];
    for i in 0..32 {
        let hi = hex_val(bytes[2 * i]).ok_or_else(|| "bad hex".to_string())?;
        let lo = hex_val(bytes[2 * i + 1]).ok_or_else(|| "bad hex".to_string())?;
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

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AuditStatus {
    Pass,
    Fail,
    MissingEvidence,
    Unsupported,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FirstDivergence {
    pub event_id: String,
    pub stream_version: StreamVersion,
    pub expected_hash: Hash256,
    pub actual_hash: Hash256,
    pub expected_state: String,
    pub actual_state: String,
    pub error_code: String,
    pub explanation: String,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct AuditReport {
    /// Tenant of the verified `(tenant, stream_id)` stream identity. Empty
    /// only for malformed input that could not be decoded as an envelope.
    pub tenant: String,
    pub stream_id: String,
    pub verified_range: (StreamVersion, StreamVersion),
    pub event_count: usize,
    pub head_hash: Hash256,
    pub status: AuditStatus,
    pub mode: AuditMode,
    pub first_divergence: Option<FirstDivergence>,
    pub evidence_gap: Option<String>,
    pub signature_summary: SignatureSummary,
    pub policy_summary: PolicySummary,
    pub projection_summary: ProjectionSummary,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignatureSummary {
    pub checked: usize,
    pub verified: usize,
    pub missing_key: usize,
    pub failed: usize,
    pub unsigned: usize,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PolicySummary {
    pub references: usize,
    pub missing_policy: usize,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProjectionSummary {
    pub consistent: bool,
    pub replayed_events: usize,
}

pub struct VerifyOptions<'a> {
    pub from: StreamVersion,
    pub to: Option<StreamVersion>,
    pub keyring: &'a Keyring,
    pub policy: Option<&'a PolicySnapshot>,
    pub tenant: Option<&'a TenantId>,
    pub mode: AuditMode,
}

fn policy_requires_signatures(policy: Option<&PolicySnapshot>) -> bool {
    let Some(policy) = policy else {
        return false;
    };
    let direct = policy
        .rules
        .get("require_signatures")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    let nested = policy
        .rules
        .get("signature_policy")
        .and_then(|v| v.get("required"))
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    direct || nested
}

fn mark_missing(report: &mut AuditReport, gap: String) {
    if report.status == AuditStatus::Pass {
        report.status = AuditStatus::MissingEvidence;
    }
    if report.evidence_gap.is_none() {
        report.evidence_gap = Some(gap);
    }
}

/// Verify a stream independently of the write path.
pub fn verify_stream(
    stream_id: &StreamId,
    events: &[EventEnvelope],
    options: &VerifyOptions<'_>,
) -> Result<AuditReport, AuditError> {
    // Stream identity is the composite `(tenant, stream_id)`. Never fold two
    // tenants' events with the same stream id into one verification pass: if
    // the caller did not select a tenant and the input is ambiguous, fail
    // closed instead of silently picking the first tenant.
    let mut stream_tenants: BTreeSet<TenantId> = BTreeSet::new();
    for event in events.iter().filter(|e| e.content.stream_id == *stream_id) {
        stream_tenants.insert(event.content.tenant.clone());
    }
    let selected_tenant: Option<TenantId> = match options.tenant {
        Some(tenant) => Some(tenant.clone()),
        None => match stream_tenants.len() {
            0 => None,
            1 => stream_tenants.iter().next().cloned(),
            _ => {
                return Err(AuditError::AmbiguousTenant {
                    stream_id: stream_id.to_string(),
                    tenants: stream_tenants
                        .iter()
                        .map(|tenant| tenant.as_str().to_string())
                        .collect(),
                })
            }
        },
    };
    let tenant_report = selected_tenant
        .as_ref()
        .map(|tenant| tenant.as_str().to_string())
        .unwrap_or_default();
    let selected: Vec<&EventEnvelope> = events
        .iter()
        .filter(|e| e.content.stream_id == *stream_id)
        .filter(|e| e.content.stream_version >= options.from)
        .filter(|e| options.to.is_none_or(|to| e.content.stream_version <= to))
        .filter(|e| {
            selected_tenant
                .as_ref()
                .is_none_or(|t| e.content.tenant == *t)
        })
        .collect();

    // `from == ZERO` means "from the beginning of the stream"; the first
    // selected event anchors the expected version sequence.
    let effective_from = if options.from == StreamVersion::ZERO {
        selected
            .first()
            .map(|e| e.content.stream_version)
            .unwrap_or(StreamVersion::ZERO)
    } else {
        options.from
    };
    let mut report = AuditReport {
        tenant: tenant_report,
        stream_id: stream_id.to_string(),
        verified_range: (
            effective_from,
            options.to.unwrap_or(StreamVersion(u64::MAX)),
        ),
        event_count: selected.len(),
        head_hash: selected.last().map(|e| e.hash).unwrap_or(Hash256::ZERO),
        status: if selected.is_empty() {
            AuditStatus::MissingEvidence
        } else {
            AuditStatus::Pass
        },
        mode: options.mode,
        first_divergence: None,
        evidence_gap: if selected.is_empty() {
            Some("empty stream selection".into())
        } else {
            None
        },
        signature_summary: SignatureSummary::default(),
        policy_summary: PolicySummary::default(),
        projection_summary: ProjectionSummary::default(),
    };
    let requires_signatures = policy_requires_signatures(options.policy);
    if selected.is_empty() {
        return Ok(report);
    }

    // L1: sequence, IDs, stream type, linkage.
    let mut seen_ids: HashSet<String> = HashSet::new();
    let mut previous_hash = Hash256::ZERO;
    let mut previous_event_id: Option<EventId> = None;
    for (i, event) in selected.iter().enumerate() {
        let expected_version = StreamVersion(effective_from.0 + i as u64);
        let divergence = if event.content.stream_version != expected_version {
            Some(("version", expected_version, event.content.stream_version))
        } else if event.content.event_type != event.content.payload.event_type() {
            Some((
                "event_type_mismatch",
                expected_version,
                event.content.stream_version,
            ))
        } else if !seen_ids.insert(event.content.event_id.to_string()) {
            Some((
                "duplicate_event_id",
                expected_version,
                event.content.stream_version,
            ))
        } else if i > 0
            && (event.content.previous_hash != Some(previous_hash)
                || event.content.previous_event_id != previous_event_id)
        {
            Some((
                "previous_link",
                expected_version,
                event.content.stream_version,
            ))
        } else if expected_version == StreamVersion(1)
            && (event.content.previous_hash.is_some() || event.content.previous_event_id.is_some())
        {
            Some((
                "genesis_predecessor",
                expected_version,
                event.content.stream_version,
            ))
        } else {
            None
        };
        if event.content.schema_version != agentrsi_types::SchemaVersion::V2 {
            report.status = AuditStatus::Unsupported;
            report.projection_summary.consistent = false;
            report.first_divergence = Some(FirstDivergence {
                event_id: event.content.event_id.to_string(),
                stream_version: event.content.stream_version,
                expected_hash: event.hash,
                actual_hash: event.hash,
                expected_state: "schema_v2".into(),
                actual_state: format!("schema_v{}", event.content.schema_version.0),
                error_code: "unsupported_schema_version".into(),
                explanation: format!(
                    "unsupported event schema_version {}; refusing to verify",
                    event.content.schema_version.0
                ),
            });
            report.evidence_gap = Some(format!(
                "unsupported_schema_version:{}",
                event.content.schema_version.0
            ));
            return Ok(report);
        }
        if let Some((code, expected, actual)) = divergence {
            report.status = AuditStatus::Fail;
            report.first_divergence = Some(FirstDivergence {
                event_id: event.content.event_id.to_string(),
                stream_version: event.content.stream_version,
                expected_hash: Hash256::ZERO,
                actual_hash: Hash256::ZERO,
                expected_state: format!("v{}", expected.0),
                actual_state: format!("v{}", actual.0),
                error_code: code.into(),
                explanation: "L1 structure violation".into(),
            });
            return Ok(report);
        }
        // L2: canonical hash.
        if verify_event_hash(event).is_err() {
            set_failure(
                &mut report,
                event,
                "hash_mismatch",
                event.hash,
                agentrsi_crypto::event_hash_v2(&event.content).unwrap_or(Hash256::ZERO),
                "L2 canonical hash mismatch",
            );
            return Ok(report);
        }
        // L5: policy evidence.
        if let Some(reference) = &event.content.policy_ref {
            report.policy_summary.references += 1;
            match options.policy {
                None => {
                    report.policy_summary.missing_policy += 1;
                    mark_missing(&mut report, "missing_policy".into());
                }
                Some(snapshot) if &snapshot.policy_ref != reference => {
                    set_failure(
                        &mut report,
                        event,
                        "policy_ref_mismatch",
                        event.hash,
                        event.hash,
                        "L5 policy reference does not match supplied policy snapshot",
                    );
                    return Ok(report);
                }
                Some(_) => {}
            }
        }
        // L3: signatures / evidence level.
        if options.mode == AuditMode::Full {
            if event.signatures.is_empty() {
                report.signature_summary.unsigned += 1;
                mark_missing(
                    &mut report,
                    format!("unsigned_event:{}", event.content.event_id),
                );
            }
            for signature in &event.signatures {
                report.signature_summary.checked += 1;
                match options
                    .keyring
                    .lookup(signature.signer.as_str(), signature.key_version)
                {
                    None => {
                        report.signature_summary.missing_key += 1;
                        mark_missing(
                            &mut report,
                            format!(
                                "missing_public_key:{}@v{}",
                                signature.signer, signature.key_version
                            ),
                        );
                    }
                    Some(key) => {
                        if verify_event_signature(key, signature, event.hash).is_ok() {
                            report.signature_summary.verified += 1;
                        } else {
                            report.signature_summary.failed += 1;
                            set_failure(
                                &mut report,
                                event,
                                "signature_invalid",
                                event.hash,
                                event.hash,
                                "L3 signature verification failed",
                            );
                            return Ok(report);
                        }
                    }
                }
            }
        } else {
            // Hash-only legacy mode: signatures are not verified, and a
            // signature-requiring policy cannot be satisfied in this mode.
            if event.signatures.is_empty() {
                report.signature_summary.unsigned += 1;
            }
        }
        if requires_signatures && event.signatures.is_empty() {
            mark_missing(
                &mut report,
                format!("policy_requires_signature:{}", event.content.event_id),
            );
        }
        if options.mode == AuditMode::HashOnly && requires_signatures {
            mark_missing(
                &mut report,
                "hash_only_cannot_satisfy_signature_policy".into(),
            );
        }
        previous_hash = event.hash;
        previous_event_id = Some(event.content.event_id.clone());
    }

    // L4: stream versions plus an independent semantic fold (§12.4).
    if let Err(e) = check_stream_versions(
        &selected.iter().map(|e| (*e).clone()).collect::<Vec<_>>(),
        effective_from,
    ) {
        report.status = AuditStatus::Fail;
        report.first_divergence = Some(FirstDivergence {
            event_id: String::new(),
            stream_version: effective_from,
            expected_hash: Hash256::ZERO,
            actual_hash: Hash256::ZERO,
            expected_state: String::new(),
            actual_state: String::new(),
            error_code: format!("{e:?}"),
            explanation: "L4 stream version sequence violation".into(),
        });
    }
    if stream_id.as_str().starts_with("task:") && report.status != AuditStatus::Fail {
        let events: Vec<EventEnvelope> = selected.iter().map(|e| (*e).clone()).collect();
        let (_, verdict) = IndependentTaskState::verify_all(&events);
        if let Some(v) = verdict {
            report.status = AuditStatus::Fail;
            report
                .first_divergence
                .get_or_insert_with(|| FirstDivergence {
                    event_id: events
                        .last()
                        .map(|e| e.content.event_id.to_string())
                        .unwrap_or_default(),
                    stream_version: events
                        .last()
                        .map(|e| e.stream_version())
                        .unwrap_or(options.from),
                    expected_hash: Hash256::ZERO,
                    actual_hash: Hash256::ZERO,
                    expected_state: String::new(),
                    actual_state: String::new(),
                    error_code: "independent_semantic_fold".into(),
                    explanation: format!("L4 independent semantic fold divergence: {v:?}"),
                });
        }
    }
    report.projection_summary.replayed_events = selected.len();
    report.projection_summary.consistent = report.status == AuditStatus::Pass;

    // Missing evidence is never a silent pass; Fail always wins.
    let unsigned_is_missing =
        report.mode == AuditMode::Full && report.signature_summary.unsigned > 0;
    if report.status == AuditStatus::Pass
        && (report.policy_summary.missing_policy > 0
            || report.signature_summary.missing_key > 0
            || unsigned_is_missing
            || report.evidence_gap.is_some())
    {
        report.status = AuditStatus::MissingEvidence;
    }
    Ok(report)
}

fn set_failure(
    report: &mut AuditReport,
    event: &EventEnvelope,
    code: &str,
    expected: Hash256,
    actual: Hash256,
    explanation: &str,
) {
    report.status = AuditStatus::Fail;
    report.projection_summary.consistent = false;
    report.first_divergence = Some(FirstDivergence {
        event_id: event.content.event_id.to_string(),
        stream_version: event.content.stream_version,
        expected_hash: expected,
        actual_hash: actual,
        expected_state: String::new(),
        actual_state: String::new(),
        error_code: code.into(),
        explanation: explanation.into(),
    });
}

/// Verify a JSONL export. Events are grouped by the complete stream identity
/// `(tenant, stream_id)` and each stream is verified as one sequence. Reports
/// carry the tenant explicitly. Undecodable lines are reported as unsupported,
/// never silently skipped.
pub fn verify_jsonl(
    lines: &[String],
    options: &VerifyOptions<'_>,
) -> Result<Vec<AuditReport>, AuditError> {
    let mut groups: BTreeMap<(TenantId, StreamId), Vec<EventEnvelope>> = BTreeMap::new();
    let mut unsupported = Vec::new();
    for line in lines {
        if line.trim().is_empty() {
            continue;
        }
        match serde_json::from_str::<EventEnvelope>(line) {
            Ok(envelope) => {
                if options
                    .tenant
                    .is_some_and(|tenant| envelope.content.tenant != *tenant)
                {
                    continue;
                }
                let key = (
                    envelope.content.tenant.clone(),
                    envelope.content.stream_id.clone(),
                );
                groups.entry(key).or_default().push(envelope);
            }
            Err(_) => unsupported.push(AuditReport {
                tenant: String::new(),
                stream_id: String::new(),
                verified_range: (StreamVersion::ZERO, StreamVersion::ZERO),
                event_count: 0,
                head_hash: Hash256::ZERO,
                status: AuditStatus::Unsupported,
                mode: options.mode,
                first_divergence: Some(FirstDivergence {
                    event_id: String::new(),
                    stream_version: StreamVersion::ZERO,
                    expected_hash: Hash256::ZERO,
                    actual_hash: Hash256::ZERO,
                    expected_state: String::new(),
                    actual_state: String::new(),
                    error_code: "malformed_jsonl".into(),
                    explanation: "line could not be decoded as EventEnvelope".into(),
                }),
                evidence_gap: Some("malformed_jsonl_line".into()),
                signature_summary: SignatureSummary::default(),
                policy_summary: PolicySummary::default(),
                projection_summary: ProjectionSummary::default(),
            }),
        }
    }
    let mut reports = Vec::with_capacity(groups.len() + unsupported.len());
    for ((tenant, stream_id), envelopes) in groups {
        let from = if options.from == StreamVersion::ZERO {
            envelopes
                .iter()
                .map(|e| e.content.stream_version)
                .min()
                .unwrap_or(StreamVersion::ZERO)
        } else {
            options.from
        };
        let to = options
            .to
            .or_else(|| envelopes.iter().map(|e| e.content.stream_version).max());
        let group_options = VerifyOptions {
            from,
            to,
            keyring: options.keyring,
            policy: options.policy,
            tenant: Some(&tenant),
            mode: options.mode,
        };
        reports.push(verify_stream(&stream_id, &envelopes, &group_options)?);
    }
    reports.extend(unsupported);
    Ok(reports)
}

#[cfg(test)]
mod tests {
    use super::*;
    use agentrsi_crypto::{generate_signing_key, sign_event_hash_for};
    use agentrsi_types::*;

    fn signed_event(
        version: u64,
        payload: EventPayload,
        prev: Option<(EventId, Hash256)>,
        key: Option<&ed25519_dalek::SigningKey>,
        key_version: u32,
    ) -> EventEnvelope {
        let (previous_event_id, previous_hash) = match prev {
            Some((id, hash)) => (Some(id), Some(hash)),
            None => (None, None),
        };
        let content = EventContent {
            schema_version: SchemaVersion::V2,
            stream_id: StreamId::task("t1"),
            stream_version: StreamVersion(version),
            event_id: EventId::from_verified(format!("evt-{version}")),
            event_type: payload.event_type().into(),
            actor: ActorId::from_verified("planner"),
            tenant: TenantId::from_verified("research"),
            recorded_at: "2026-01-01T00:00:00Z".into(),
            correlation_id: CorrelationId::from_verified("corr-1"),
            causation_id: None,
            command_id: CommandId::from_verified(format!("cmd-{version}")),
            policy_ref: None,
            previous_event_id,
            previous_hash,
            payload,
        };
        let hash = agentrsi_crypto::event_hash_v2(&content).unwrap();
        let signatures = match key {
            Some(key) => vec![sign_event_hash_for(
                key,
                ActorId::from_verified("did:key:signer"),
                key_version,
                hash,
            )],
            None => vec![],
        };
        EventEnvelope {
            content,
            hash,
            signatures,
        }
    }

    fn created(
        version: u64,
        prev: Option<(EventId, Hash256)>,
        key: Option<&ed25519_dalek::SigningKey>,
        kv: u32,
    ) -> EventEnvelope {
        signed_event(
            version,
            EventPayload::TaskCreated(TaskCreatedV1 {
                objective: "x".into(),
                required_capabilities: vec![],
                parent_task_id: None,
                priority: 0,
                scope: "public".into(),
                tenant: None,
                input_ref: None,
                db_ref: None,
            }),
            prev,
            key,
            kv,
        )
    }

    fn options<'a>(ring: &'a Keyring, mode: AuditMode) -> VerifyOptions<'a> {
        VerifyOptions {
            from: StreamVersion::ZERO,
            to: None,
            keyring: ring,
            policy: None,
            tenant: None,
            mode,
        }
    }

    #[test]
    fn verify_jsonl_groups_multi_event_stream() {
        let key = generate_signing_key();
        let first = created(1, None, Some(&key), 1);
        let second = signed_event(
            2,
            EventPayload::TaskClaimed(TaskClaimedV1 {
                agent_did: "worker".into(),
                resource: None,
            }),
            Some((first.content.event_id.clone(), first.hash)),
            Some(&key),
            1,
        );
        let lines: Vec<String> = [first, second]
            .iter()
            .map(|e| serde_json::to_string(e).unwrap())
            .collect();
        let mut ring = Keyring::new();
        ring.insert("did:key:signer", 1, key.verifying_key());
        let reports = verify_jsonl(&lines, &options(&ring, AuditMode::Full)).unwrap();
        assert_eq!(reports.len(), 1);
        assert_eq!(reports[0].status, AuditStatus::Pass);
        assert_eq!(reports[0].event_count, 2);
        assert_eq!(reports[0].signature_summary.verified, 2);

        // Hash-only legacy mode passes unsigned events but is clearly marked.
        let unsigned: Vec<String> = lines
            .iter()
            .map(|line| {
                let mut e: EventEnvelope = serde_json::from_str(line).unwrap();
                e.signatures.clear();
                serde_json::to_string(&e).unwrap()
            })
            .collect();
        let no_keys = Keyring::new();
        let legacy = verify_jsonl(&unsigned, &options(&no_keys, AuditMode::HashOnly)).unwrap();
        assert_eq!(legacy[0].status, AuditStatus::Pass);
        assert_eq!(legacy[0].mode, AuditMode::HashOnly);
        let full = verify_jsonl(&unsigned, &options(&no_keys, AuditMode::Full)).unwrap();
        assert_eq!(full[0].status, AuditStatus::MissingEvidence);
    }

    fn rehome_tenant(event: EventEnvelope, tenant: &str, event_id: &str) -> EventEnvelope {
        let mut event = event;
        event.content.tenant = TenantId::from_verified(tenant);
        event.content.event_id = EventId::from_verified(event_id);
        event.hash = agentrsi_crypto::event_hash_v2(&event.content).unwrap();
        event
    }

    #[test]
    fn verify_jsonl_groups_same_stream_id_by_tenant_and_reports_tenant() {
        // Two tenants reuse the same stream id, version and even event id.
        // The complete stream identity is `(tenant, stream_id)`; neither
        // verification nor report ordering may mix or collapse them.
        let tenant_a = rehome_tenant(created(1, None, None, 1), "tenant-a", "evt-shared-1");
        let tenant_b = rehome_tenant(created(1, None, None, 1), "tenant-b", "evt-shared-1");
        assert_eq!(tenant_a.content.event_id, tenant_b.content.event_id);
        assert_ne!(tenant_a.hash, tenant_b.hash);
        let stream = StreamId::task("t1");
        let lines_a = serde_json::to_string(&tenant_a).unwrap();
        let lines_b = serde_json::to_string(&tenant_b).unwrap();
        let ring = Keyring::new();

        for input in [
            vec![lines_a.clone(), lines_b.clone()],
            vec![lines_b.clone(), lines_a.clone()],
        ] {
            let reports = verify_jsonl(&input, &options(&ring, AuditMode::HashOnly)).unwrap();
            assert_eq!(reports.len(), 2);
            assert_eq!(reports[0].tenant, "tenant-a");
            assert_eq!(reports[0].stream_id, stream.to_string());
            assert_eq!(reports[0].status, AuditStatus::Pass);
            assert_eq!(reports[0].head_hash, tenant_a.hash);
            assert_eq!(reports[1].tenant, "tenant-b");
            assert_eq!(reports[1].stream_id, stream.to_string());
            assert_eq!(reports[1].status, AuditStatus::Pass);
            assert_eq!(reports[1].head_hash, tenant_b.hash);
        }

        // Explicit tenant selection sees only that tenant's stream.
        let selected_tenant = TenantId::from_verified("tenant-a");
        let selected = VerifyOptions {
            tenant: Some(&selected_tenant),
            ..options(&ring, AuditMode::HashOnly)
        };
        let reports = verify_jsonl(std::slice::from_ref(&lines_a), &selected).unwrap();
        assert_eq!(reports.len(), 1);
        assert_eq!(reports[0].tenant, "tenant-a");
        assert_eq!(reports[0].head_hash, tenant_a.hash);

        // Direct verification of a mixed input without a tenant selector is
        // ambiguous and must fail closed rather than pick the first tenant.
        let err = verify_stream(
            &stream,
            &[tenant_a, tenant_b],
            &options(&ring, AuditMode::HashOnly),
        )
        .unwrap_err();
        assert!(matches!(err, AuditError::AmbiguousTenant { .. }));
    }

    #[test]
    fn verify_stream_evidence_modes_fail_closed() {
        let key = generate_signing_key();
        let event = created(1, None, Some(&key), 1);
        let stream = StreamId::task("t1");
        let no_keys = Keyring::new();
        let mut hash_only = options(&no_keys, AuditMode::HashOnly);

        // AR-AUD-01 missing public key -> missing_evidence.
        let empty = Keyring::new();
        let full_empty = VerifyOptions {
            keyring: &empty,
            mode: AuditMode::Full,
            ..hash_only
        };
        let report = verify_stream(&stream, std::slice::from_ref(&event), &full_empty).unwrap();
        assert_eq!(report.status, AuditStatus::MissingEvidence);
        assert_eq!(report.signature_summary.missing_key, 1);

        // AR-AUD-04 wrong key version does not fall back to other versions.
        let mut wrong_version = Keyring::new();
        wrong_version.insert("did:key:signer", 2, key.verifying_key());
        let opts = VerifyOptions {
            keyring: &wrong_version,
            mode: AuditMode::Full,
            ..hash_only
        };
        let report = verify_stream(&stream, std::slice::from_ref(&event), &opts).unwrap();
        assert_eq!(report.status, AuditStatus::MissingEvidence);

        // AR-AUD-02 bad signature -> fail.
        let mut tampered = event.clone();
        tampered.signatures[0].signature_hex = "00".repeat(64);
        let mut ring = Keyring::new();
        ring.insert("did:key:signer", 1, key.verifying_key());
        let opts = VerifyOptions {
            keyring: &ring,
            mode: AuditMode::Full,
            ..hash_only
        };
        let report = verify_stream(&stream, &[tampered], &opts).unwrap();
        assert_eq!(report.status, AuditStatus::Fail);
        assert_eq!(
            report.first_divergence.unwrap().error_code,
            "signature_invalid"
        );

        // AR-AUD-05 valid signature -> pass and verified count.
        let report = verify_stream(&stream, std::slice::from_ref(&event), &opts).unwrap();
        assert_eq!(report.status, AuditStatus::Pass);
        assert_eq!(report.signature_summary.verified, 1);

        // AR-AUD-03 policy requires signature but signed event uses missing key.
        let policy = PolicySnapshot {
            policy_ref: PolicyRef {
                policy_id: PolicyId::from_verified("p"),
                version: PolicyVersion(1),
                content_hash: Hash256::from_bytes([1; 32]),
                ruleset_hash: Hash256::ZERO,
            },
            rules: serde_json::json!({"require_signatures": true}),
        };
        let unsigned = created(1, None, None, 1);
        hash_only.policy = Some(&policy);
        let report = verify_stream(&stream, &[unsigned], &hash_only).unwrap();
        assert_eq!(report.status, AuditStatus::MissingEvidence);
        assert!(report.evidence_gap.unwrap().contains("signature"));

        // AR-AUD-06 explicit legacy hash-only mode passes unsigned fixture.
        let unsigned = created(1, None, None, 1);
        let report =
            verify_stream(&stream, &[unsigned], &options(&empty, AuditMode::HashOnly)).unwrap();
        assert_eq!(report.status, AuditStatus::Pass);
        assert_eq!(report.mode, AuditMode::HashOnly);
        assert_eq!(report.signature_summary.verified, 0);
    }

    #[test]
    fn verify_stream_rejects_policy_mismatch() {
        let event = created(1, None, None, 1);
        let reference = PolicyRef {
            policy_id: PolicyId::from_verified("adl-task-governance"),
            version: PolicyVersion(1),
            content_hash: Hash256::from_bytes([1; 32]),
            ruleset_hash: Hash256::ZERO,
        };
        let mut with_policy = event.clone();
        with_policy.content.policy_ref = Some(reference);
        with_policy.hash = agentrsi_crypto::event_hash_v2(&with_policy.content).unwrap();
        let other = PolicySnapshot {
            policy_ref: PolicyRef {
                policy_id: PolicyId::from_verified("other-policy"),
                version: PolicyVersion(1),
                content_hash: Hash256::from_bytes([1; 32]),
                ruleset_hash: Hash256::ZERO,
            },
            rules: serde_json::json!({}),
        };
        let ring = Keyring::new();
        let options = VerifyOptions {
            from: StreamVersion(1),
            to: None,
            keyring: &ring,
            policy: Some(&other),
            tenant: None,
            mode: AuditMode::HashOnly,
        };
        let report = verify_stream(&StreamId::task("t1"), &[with_policy], &options).unwrap();
        assert_eq!(report.status, AuditStatus::Fail);
        assert_eq!(
            report.first_divergence.unwrap().error_code,
            "policy_ref_mismatch"
        );
    }

    #[test]
    fn verify_stream_detects_tampered_hash() {
        let mut event = created(1, None, None, 1);
        let ring = Keyring::new();
        let options = options(&ring, AuditMode::HashOnly);
        assert_eq!(
            verify_stream(
                &StreamId::task("t1"),
                std::slice::from_ref(&event),
                &options
            )
            .unwrap()
            .status,
            AuditStatus::Pass
        );
        event.hash = Hash256::from_bytes([9; 32]);
        let report = verify_stream(&StreamId::task("t1"), &[event], &options).unwrap();
        assert_eq!(report.status, AuditStatus::Fail);
        assert_eq!(report.first_divergence.unwrap().error_code, "hash_mismatch");
    }
}
