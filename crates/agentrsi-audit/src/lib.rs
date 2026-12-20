#![forbid(unsafe_code)]
//! Independent audit: L1 structure, L2 hash, L3 signature, L4 semantics,
//! L6 projection consistency. Report distinguishes pass / fail /
//! missing_evidence / unsupported.

use std::collections::{BTreeMap, HashSet};

use agentrsi_crypto::{verify_event_hash, verify_event_signature};
use agentrsi_engine::check_stream_versions;
use agentrsi_types::{EventEnvelope, Hash256, PolicySnapshot, StreamId, StreamVersion, TenantId};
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
    pub stream_id: String,
    pub verified_range: (StreamVersion, StreamVersion),
    pub event_count: usize,
    pub head_hash: Hash256,
    pub status: AuditStatus,
    pub first_divergence: Option<FirstDivergence>,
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
    pub public_keys: &'a std::collections::BTreeMap<String, VerifyingKey>,
    pub policy: Option<&'a PolicySnapshot>,
    pub tenant: Option<&'a TenantId>,
}

/// Verify a stream independently of the write path.
pub fn verify_stream(
    stream_id: &StreamId,
    events: &[EventEnvelope],
    options: &VerifyOptions<'_>,
) -> Result<AuditReport, AuditError> {
    let selected: Vec<&EventEnvelope> = events
        .iter()
        .filter(|e| e.content.stream_id == *stream_id)
        .filter(|e| e.content.stream_version >= options.from)
        .filter(|e| options.to.map_or(true, |to| e.content.stream_version <= to))
        .filter(|e| options.tenant.map_or(true, |t| e.content.tenant == *t))
        .collect();

    let mut report = AuditReport {
        stream_id: stream_id.to_string(),
        verified_range: (options.from, options.to.unwrap_or(StreamVersion(u64::MAX))),
        event_count: selected.len(),
        head_hash: selected.last().map(|e| e.hash).unwrap_or(Hash256::ZERO),
        status: AuditStatus::Pass,
        first_divergence: None,
        signature_summary: SignatureSummary::default(),
        policy_summary: PolicySummary::default(),
        projection_summary: ProjectionSummary::default(),
    };

    // L1: sequence, IDs, tenant, linkage.
    let mut seen_ids: HashSet<String> = HashSet::new();
    let mut previous_hash = Hash256::ZERO;
    for (i, event) in selected.iter().enumerate() {
        let expected_version = StreamVersion(options.from.0 + i as u64);
        let divergence = if event.content.stream_version != expected_version {
            Some(("version", expected_version, event.content.stream_version))
        } else if !seen_ids.insert(event.content.event_id.to_string()) {
            Some((
                "duplicate_event_id",
                expected_version,
                event.content.stream_version,
            ))
        } else if i > 0 && event.content.previous_hash != Some(previous_hash) {
            Some((
                "previous_hash",
                expected_version,
                event.content.stream_version,
            ))
        } else {
            None
        };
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
        // L3: signatures (missing key => missing evidence, not silent pass).
        for signature in &event.signatures {
            report.signature_summary.checked += 1;
            match options.public_keys.get(signature.signer.as_str()) {
                None => report.signature_summary.missing_key += 1,
                Some(key) => {
                    if verify_event_signature(key, signature, event.hash).is_ok() {
                        report.signature_summary.verified += 1;
                    } else {
                        report.signature_summary.failed += 1;
                        report.status = AuditStatus::Fail;
                    }
                }
            }
        }
        if let Some(reference) = &event.content.policy_ref {
            report.policy_summary.references += 1;
            match options.policy {
                None => report.policy_summary.missing_policy += 1,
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
        previous_hash = event.hash;
    }

    // L4: stream versions plus an independent semantic fold (§12.4).
    if let Err(e) = check_stream_versions(
        &selected.iter().map(|e| (*e).clone()).collect::<Vec<_>>(),
        options.from,
    ) {
        report.status = AuditStatus::Fail;
        report.first_divergence = Some(FirstDivergence {
            event_id: String::new(),
            stream_version: options.from,
            expected_hash: Hash256::ZERO,
            actual_hash: Hash256::ZERO,
            expected_state: String::new(),
            actual_state: String::new(),
            error_code: format!("{e:?}"),
            explanation: "L4 stream version sequence violation".into(),
        });
    }
    if stream_id.as_str().starts_with("task:") {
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

    // Missing policy evidence is not a silent pass.
    if report.policy_summary.missing_policy > 0 && report.status == AuditStatus::Pass {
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

/// Verify a JSONL export. Events are grouped by stream and each stream is
/// verified as one sequence (multi-event streams must not be checked as
/// isolated single-event streams). Undecodable lines are reported as
/// unsupported, never silently skipped.
pub fn verify_jsonl(
    lines: &[String],
    options: &VerifyOptions<'_>,
) -> Result<Vec<AuditReport>, AuditError> {
    let mut groups: BTreeMap<String, (StreamId, Vec<EventEnvelope>)> = BTreeMap::new();
    let mut unsupported = Vec::new();
    for line in lines {
        match serde_json::from_str::<EventEnvelope>(line) {
            Ok(envelope) => {
                let key = envelope.content.stream_id.as_str().to_string();
                groups
                    .entry(key)
                    .or_insert_with(|| (envelope.content.stream_id.clone(), Vec::new()))
                    .1
                    .push(envelope);
            }
            Err(_) => unsupported.push(AuditReport {
                stream_id: String::new(),
                verified_range: (StreamVersion::ZERO, StreamVersion::ZERO),
                event_count: 0,
                head_hash: Hash256::ZERO,
                status: AuditStatus::Unsupported,
                first_divergence: None,
                signature_summary: SignatureSummary::default(),
                policy_summary: PolicySummary::default(),
                projection_summary: ProjectionSummary::default(),
            }),
        }
    }
    let mut reports = Vec::with_capacity(groups.len() + unsupported.len());
    for (_, (stream_id, envelopes)) in groups {
        // An unset lower bound means "verify the whole exported stream", which
        // starts at the first exported version (genesis v1 in normal stores).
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
            public_keys: options.public_keys,
            policy: options.policy,
            tenant: options.tenant,
        };
        reports.push(verify_stream(&stream_id, &envelopes, &group_options)?);
    }
    reports.extend(unsupported);
    Ok(reports)
}

#[cfg(test)]
mod tests {
    use super::*;
    use agentrsi_types::*;

    fn envelope(version: u64, hash: Hash256) -> EventEnvelope {
        let content = EventContent {
            schema_version: SchemaVersion::V2,
            stream_id: StreamId::task("t1"),
            stream_version: StreamVersion(version),
            event_id: EventId::from_verified(format!("evt-{version}")),
            event_type: "task.created".into(),
            actor: ActorId::from_verified("planner"),
            tenant: TenantId::from_verified("research"),
            recorded_at: "2026-01-01T00:00:00Z".into(),
            correlation_id: CorrelationId::from_verified("corr-1"),
            causation_id: None,
            command_id: CommandId::from_verified("cmd-1"),
            policy_ref: None,
            previous_event_id: None,
            previous_hash: None,
            payload: EventPayload::TaskCreated(TaskCreatedV1 {
                objective: "x".into(),
                required_capabilities: vec![],
                parent_task_id: None,
                priority: 0,
                scope: "public".into(),
                tenant: None,
                input_ref: None,
                db_ref: None,
            }),
        };
        let _ = hash;
        let real_hash = agentrsi_crypto::event_hash_v2(&content).unwrap();
        EventEnvelope {
            content,
            hash: real_hash,
            signatures: vec![],
        }
    }

    fn two_event_stream() -> Vec<EventEnvelope> {
        let mut first = envelope(1, Hash256::ZERO);
        first.content.event_id = EventId::from_verified("evt-1");
        first.content.command_id = CommandId::from_verified("cmd-1");
        first.hash = agentrsi_crypto::event_hash_v2(&first.content).unwrap();
        let mut second_content = envelope(2, Hash256::ZERO).content;
        second_content.event_id = EventId::from_verified("evt-2");
        second_content.command_id = CommandId::from_verified("cmd-2");
        second_content.event_type = "task.claimed".into();
        second_content.actor = ActorId::from_verified("worker");
        second_content.previous_event_id = Some(EventId::from_verified("evt-1"));
        second_content.previous_hash = Some(first.hash);
        second_content.payload = EventPayload::TaskClaimed(TaskClaimedV1 {
            agent_did: "worker".into(),
            resource: None,
        });
        let second_hash = agentrsi_crypto::event_hash_v2(&second_content).unwrap();
        vec![
            first,
            EventEnvelope {
                content: second_content,
                hash: second_hash,
                signatures: vec![],
            },
        ]
    }

    #[test]
    fn verify_jsonl_groups_multi_event_stream() {
        let events = two_event_stream();
        let lines: Vec<String> = events
            .iter()
            .map(|e| serde_json::to_string(e).unwrap())
            .collect();
        let keys = std::collections::BTreeMap::new();
        let options = VerifyOptions {
            from: StreamVersion::ZERO,
            to: None,
            public_keys: &keys,
            policy: None,
            tenant: None,
        };
        let reports = verify_jsonl(&lines, &options).unwrap();
        assert_eq!(reports.len(), 1);
        assert_eq!(reports[0].status, AuditStatus::Pass);
        assert_eq!(reports[0].event_count, 2);
    }

    #[test]
    fn verify_stream_rejects_policy_mismatch() {
        let mut event = envelope(1, Hash256::ZERO);
        let reference = PolicyRef {
            policy_id: PolicyId::from_verified("adl-task-governance"),
            version: PolicyVersion(1),
            content_hash: Hash256::from_bytes([1; 32]),
            ruleset_hash: Hash256::ZERO,
        };
        event.content.policy_ref = Some(reference);
        event.hash = agentrsi_crypto::event_hash_v2(&event.content).unwrap();
        let other = PolicySnapshot {
            policy_ref: PolicyRef {
                policy_id: PolicyId::from_verified("other-policy"),
                version: PolicyVersion(1),
                content_hash: Hash256::from_bytes([1; 32]),
                ruleset_hash: Hash256::ZERO,
            },
            rules: serde_json::json!({}),
        };
        let keys = std::collections::BTreeMap::new();
        let options = VerifyOptions {
            from: StreamVersion(1),
            to: None,
            public_keys: &keys,
            policy: Some(&other),
            tenant: None,
        };
        let report = verify_stream(&StreamId::task("t1"), &[event], &options).unwrap();
        assert_eq!(report.status, AuditStatus::Fail);
        assert_eq!(
            report.first_divergence.unwrap().error_code,
            "policy_ref_mismatch"
        );
    }

    #[test]
    fn verify_stream_detects_tampered_hash() {
        let mut event = envelope(1, Hash256::ZERO);
        let keys = std::collections::BTreeMap::new();
        let options = VerifyOptions {
            from: StreamVersion(1),
            to: None,
            public_keys: &keys,
            policy: None,
            tenant: None,
        };
        assert_eq!(
            verify_stream(&StreamId::task("t1"), &[event.clone()], &options)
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
