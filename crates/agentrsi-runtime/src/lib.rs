#![forbid(unsafe_code)]
//! Runtime: command execution, envelope construction, idempotency and
//! optimistic concurrency on top of the pure kernel.
//!
//! `commit_outcome` is the single receipt-writing routine shared by
//! `execute_on_stream`, `KernelService` and the PyO3 `KernelSession`
//! (ADR-011). It validates the lookup context, folds the decision's events
//! before persistence, builds canonical V2 envelopes, records command
//! receipts/decision evidence and commits one atomic `AppendRequest`.

use agentrsi_codec::{to_canonical, CanonicalV2};
use agentrsi_crypto::{event_hash_v2, sha256, EventSigner};
use agentrsi_engine::{compute_decision_hash, rejection_decision_hash, Aggregate, EngineError};
use agentrsi_governance::{AnchorSpec, ResourceState};
use agentrsi_store::EventStore;
use agentrsi_types::{
    AppendError, AppendReceipt, AppendRequest, CommandContext, CommandOutcome, DecisionOutcome,
    EventContent, EventEnvelope, EventId, EventPayload, Hash256, OutboxMessage, PolicySnapshot,
    Rejection, SchemaVersion, StreamId, StreamVersion, TenantId,
};
use thiserror::Error;

pub mod outbox;
pub mod quota;
pub mod saga;
pub mod service;
pub use outbox::{OutboxBatch, OutboxConsumer, OutboxRunReport};
pub use quota::{QuotaError, QuotaLimits, QuotaRegistry, UsageCounters};
pub use saga::{IdempotentConsumer, SagaState, SagaStepStatus};
pub use service::{assert_tenant, KernelService, ServiceError};

#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum RuntimeError {
    #[error("append failed: {0}")]
    Append(#[from] AppendError),
    #[error("command rejected: {0}")]
    Rejected(String),
    #[error("version conflict: expected {expected}, actual {actual}")]
    VersionConflict {
        expected: StreamVersion,
        actual: StreamVersion,
    },
    #[error("prospective events cannot be folded: {0}")]
    FoldFailed(String),
    #[error("codec error: {0}")]
    Codec(String),
    #[error("invalid context: {0}")]
    InvalidContext(String),
    #[error("resource conflict: {0}")]
    ResourceConflict(String),
}

impl From<EngineError> for RuntimeError {
    fn from(value: EngineError) -> Self {
        Self::Codec(value.to_string())
    }
}

/// Envelope factory. The runtime supplies event IDs and timestamps; the
/// kernel never reads a clock or generates randomness.
pub struct EnvelopeFactory {
    pub id_prefix: String,
    signer: Option<EventSigner>,
}

impl EnvelopeFactory {
    pub fn new(id_prefix: impl Into<String>) -> Self {
        Self {
            id_prefix: id_prefix.into(),
            signer: None,
        }
    }

    /// Attach a writer identity; every envelope built afterwards carries a
    /// domain-separated Ed25519 signature over its own event hash.
    pub fn with_signer(mut self, signer: EventSigner) -> Self {
        self.signer = Some(signer);
        self
    }

    pub fn build(
        &self,
        context: &CommandContext,
        stream_id: &StreamId,
        stream_version: StreamVersion,
        previous_event_id: Option<agentrsi_types::EventId>,
        previous_hash: Option<Hash256>,
        payload: EventPayload,
    ) -> Result<EventEnvelope, RuntimeError> {
        let content = EventContent {
            schema_version: SchemaVersion::V2,
            stream_id: stream_id.clone(),
            stream_version,
            event_id: agentrsi_types::EventId::from_verified(format!(
                "{}-{}",
                self.id_prefix, stream_version.0
            )),
            event_type: payload.event_type().into(),
            actor: context.actor.clone(),
            tenant: context.tenant.clone(),
            recorded_at: context.supplied_timestamp.clone(),
            correlation_id: context.correlation_id.clone(),
            causation_id: context.causation_id.clone(),
            command_id: context.command_id.clone(),
            policy_ref: Some(context.policy_ref.clone()),
            previous_event_id,
            previous_hash,
            payload,
        };
        let hash = event_hash_v2(&content).map_err(|e| RuntimeError::Codec(e.to_string()))?;
        let signatures = self
            .signer
            .as_ref()
            .map(|signer| vec![signer.sign_event_hash(hash)])
            .unwrap_or_default();
        Ok(EventEnvelope {
            content,
            hash,
            signatures,
        })
    }
}

/// Result of one authoritative command attempt (new or idempotent replay).
#[derive(Clone, Debug)]
pub struct CommandResult<A> {
    pub outcome: CommandOutcome,
    pub decision_hash: Hash256,
    pub rejection: Option<Rejection>,
    pub receipt: AppendReceipt,
    pub events: Vec<EventEnvelope>,
    pub state: A,
}

/// Compute a domain-separated request hash for a serializable command.
/// Explicit `Result`: serialization/canonicalization failures never degrade
/// into an empty hash.
pub fn request_hash(command: &impl serde::Serialize) -> Result<Hash256, RuntimeError> {
    let value = serde_json::to_value(command).map_err(|e| RuntimeError::Codec(e.to_string()))?;
    let bytes = to_canonical(&value)
        .map_err(|e| RuntimeError::Codec(e.to_string()))?
        .encode();
    let mut domain = Vec::with_capacity(CANON_DOMAIN.len() + bytes.len());
    domain.extend_from_slice(b"AgentRSI/request/v2\0");
    domain.extend_from_slice(bytes.as_bytes());
    Ok(sha256(&domain))
}

const CANON_DOMAIN: &[u8] = b"AgentRSI/request/v2\0";

/// Request fingerprint bound to stream, actor, tenant, policy revision and
/// command payload (ADR-011 §1). `expected_version` and timestamps are not
/// included so retries after state advances still replay the original result.
pub fn request_fingerprint(
    command: &impl serde::Serialize,
    stream_id: &StreamId,
    context: &CommandContext,
    policy: &PolicySnapshot,
) -> Result<Hash256, RuntimeError> {
    if context.policy_ref != policy.policy_ref {
        return Err(RuntimeError::InvalidContext(
            "context.policy_ref does not match the injected policy snapshot".into(),
        ));
    }
    let command_value =
        serde_json::to_value(command).map_err(|e| RuntimeError::Codec(e.to_string()))?;
    let command_canon = to_canonical(&command_value)
        .map_err(|e| RuntimeError::Codec(e.to_string()))?
        .encode();
    let policy_ref_value =
        serde_json::to_value(&policy.policy_ref).map_err(|e| RuntimeError::Codec(e.to_string()))?;
    let policy_canon = to_canonical(&policy_ref_value)
        .map_err(|e| RuntimeError::Codec(e.to_string()))?
        .encode();
    let value = serde_json::json!({
        "command": command_value,
        "stream_id": stream_id.as_str(),
        "actor": context.actor.as_str(),
        "tenant": context.tenant.as_str(),
        "policy_ref": policy.policy_ref,
        "command_canonical": command_canon,
        "policy_ref_canonical": policy_canon,
    });
    // Re-canonicalize the envelope around the already-canonical strings so
    // floats in command (if any) cannot sneak in.
    let canonical = to_canonical(&value)
        .map_err(|e| RuntimeError::Codec(e.to_string()))?
        .encode();
    let mut bytes = Vec::with_capacity(CANON_DOMAIN.len() + canonical.len());
    bytes.extend_from_slice(CANON_DOMAIN);
    bytes.extend_from_slice(canonical.as_bytes());
    Ok(sha256(&bytes))
}

/// Clone the supplied context, verify policy binding and attach the request
/// fingerprint.
pub fn prepare_context<C: serde::Serialize>(
    command: &C,
    stream_id: &StreamId,
    context: &CommandContext,
    policy: &PolicySnapshot,
) -> Result<CommandContext, RuntimeError> {
    let fingerprint = request_fingerprint(command, stream_id, context, policy)?;
    let mut prepared = context.clone();
    prepared.request_hash = fingerprint;
    Ok(prepared)
}

fn resource_state_hash(state: &ResourceState) -> Hash256 {
    let text = format!(
        "AgentRSI/resource-state/v2\0{}|{}|{}|{}",
        state.resource_id,
        state
            .holder
            .as_ref()
            .map(|h| h.to_string())
            .unwrap_or_default(),
        state
            .task_id
            .as_ref()
            .map(|t| t.to_string())
            .unwrap_or_default(),
        state.version.0
    );
    sha256(text.as_bytes())
}

#[allow(clippy::type_complexity)]
fn plan_resource_events<S: EventStore>(
    store: &S,
    stream_id: &StreamId,
    policy: &PolicySnapshot,
    events: &[EventPayload],
    actor: &agentrsi_types::ActorId,
) -> Result<(Vec<ResourceState>, Vec<EventPayload>), RuntimeError> {
    let Ok(anchor) = serde_json::from_value::<AnchorSpec>(policy.rules.clone()) else {
        return Ok((Vec::new(), events.to_vec()));
    };
    let mut updates: std::collections::BTreeMap<String, ResourceState> =
        std::collections::BTreeMap::new();
    let mut ordered: Vec<EventPayload> = Vec::with_capacity(events.len());
    for payload in events {
        match payload {
            EventPayload::TaskClaimed(v) => {
                if let Some(resource) = &v.resource {
                    if anchor
                        .shared_resources
                        .iter()
                        .any(|r| r == &resource.resource_id)
                    {
                        let current = match updates.get(&resource.resource_id) {
                            Some(state) => state.clone(),
                            None => store
                                .resource_state(&resource.resource_id)?
                                .unwrap_or_else(|| ResourceState::new(&resource.resource_id)),
                        };
                        let mut next = current
                            .acquire(actor.clone(), stream_id.clone())
                            .map_err(|e| RuntimeError::ResourceConflict(e.to_string()))?;
                        if next != current {
                            // Resource transitions are committed events placed
                            // before the task event that triggered them, so the
                            // stream is the authoritative resource history.
                            ordered.push(EventPayload::ResourceClaimed(
                                agentrsi_types::ResourceClaimedV1 {
                                    resource_id: resource.resource_id.clone(),
                                    holder: next.holder.clone().unwrap_or_else(|| actor.clone()),
                                    task_id: stream_id.clone(),
                                    lease_until: None,
                                },
                            ));
                            next.head_hash = resource_state_hash(&next);
                            updates.insert(resource.resource_id.clone(), next);
                        }
                    }
                }
                ordered.push(payload.clone());
            }
            EventPayload::TaskValidated(v) if !v.accepted => {
                ordered.extend(release_task_resources(
                    store,
                    stream_id,
                    &mut updates,
                    actor,
                    "validation_rejected",
                )?);
                ordered.push(payload.clone());
            }
            EventPayload::TaskClosed(_) => {
                ordered.extend(release_task_resources(
                    store,
                    stream_id,
                    &mut updates,
                    actor,
                    "task_closed",
                )?);
                ordered.push(payload.clone());
            }
            _ => ordered.push(payload.clone()),
        }
    }
    Ok((updates.into_values().collect(), ordered))
}

fn release_task_resources<S: EventStore>(
    store: &S,
    task_id: &StreamId,
    updates: &mut std::collections::BTreeMap<String, ResourceState>,
    actor: &agentrsi_types::ActorId,
    reason: &str,
) -> Result<Vec<EventPayload>, RuntimeError> {
    let mut states: std::collections::BTreeMap<String, ResourceState> = store
        .resource_states()?
        .into_iter()
        .map(|s| (s.resource_id.clone(), s))
        .collect();
    for (id, state) in updates.iter() {
        states.insert(id.clone(), state.clone());
    }
    let mut released = Vec::new();
    for (id, current) in states {
        if current.task_id.as_ref() == Some(task_id) {
            let mut next = current.release_for_task(task_id);
            let changed = next != current;
            // release_for_task increments version only when held by task.
            if changed {
                released.push(EventPayload::ResourceReleased(
                    agentrsi_types::ResourceReleasedV1 {
                        resource_id: id.clone(),
                        holder: current.holder.clone().unwrap_or_else(|| actor.clone()),
                        task_id: task_id.clone(),
                        reason: reason.into(),
                    },
                ));
                next.head_hash = resource_state_hash(&next);
                updates.insert(id, next);
            }
        }
    }
    Ok(released)
}

fn read_original_range<S: EventStore>(
    store: &S,
    tenant: &TenantId,
    stream_id: &StreamId,
    range: Option<(StreamVersion, StreamVersion)>,
) -> Result<Vec<EventEnvelope>, RuntimeError> {
    let Some((first, last)) = range else {
        return Ok(Vec::new());
    };
    if last.0 < first.0 {
        return Ok(Vec::new());
    }
    let limit = (last.0 - first.0 + 1) as usize;
    let events = store.read_stream(tenant, stream_id, first, limit)?;
    Ok(events
        .into_iter()
        .filter(|e| e.stream_version() <= last)
        .collect())
}

/// Commit an already-decided outcome. Shared by runtime executors and the
/// PyO3 session. Folds every prospective payload before touching storage,
/// writes audit/decision evidence/receipt atomically, and replays the
/// original record on duplicate commands.
pub fn commit_outcome<A, S>(
    aggregate: &A,
    stream_id: &StreamId,
    outcome: DecisionOutcome<EventPayload>,
    context: &CommandContext,
    policy: &PolicySnapshot,
    store: &S,
    factory: &EnvelopeFactory,
) -> Result<CommandResult<A>, RuntimeError>
where
    A: Aggregate<Event = EventPayload> + Clone,
    S: EventStore,
{
    let policy_ref = Some(policy.policy_ref.clone());
    let recorded_at = context.supplied_timestamp.clone();
    if recorded_at.trim().is_empty() {
        return Err(RuntimeError::InvalidContext(
            "recorded_at/supplied_timestamp must not be empty".into(),
        ));
    }

    // Idempotent replay precedes version checks: a retry after the stream
    // advanced returns the original recorded outcome, decision hash and
    // events (ADR-011 §1) instead of a fresh VersionConflict.
    if let Some(mut receipt) = store.command_record(&context.tenant, &context.command_id)? {
        let same_fingerprint = receipt.request_hash == context.request_hash
            && receipt.stream_id == *stream_id
            && receipt.actor == context.actor
            && receipt.tenant == context.tenant
            && receipt.policy_ref == policy_ref;
        if !same_fingerprint {
            return Err(RuntimeError::Append(
                AppendError::DuplicateCommandDifferentPayload,
            ));
        }
        receipt.replay_from_cache = true;
        let original_events =
            read_original_range(store, &context.tenant, stream_id, receipt.event_range)?;
        return Ok(CommandResult {
            outcome: receipt.outcome,
            decision_hash: receipt.decision_hash,
            rejection: receipt.rejection.clone(),
            events: original_events,
            receipt,
            state: aggregate.clone(),
        });
    }

    let head = store.head(&context.tenant, stream_id)?;
    let head_version = head
        .as_ref()
        .map(|h| h.version)
        .unwrap_or(StreamVersion::ZERO);
    if context.expected_version != head_version {
        return Err(RuntimeError::VersionConflict {
            expected: context.expected_version,
            actual: head_version,
        });
    }

    match outcome {
        DecisionOutcome::Rejected { reason, audit } => {
            let decision_hash =
                rejection_decision_hash(stream_id, context, &policy.policy_ref, &reason)?;
            let audit_record = audit.map(|mut record| {
                record.decision_hash = decision_hash;
                if record.recorded_at.trim().is_empty() {
                    record.recorded_at = recorded_at.clone();
                }
                if record.policy_ref.is_none() {
                    record.policy_ref = policy_ref.clone();
                }
                record
            });
            let evidence = serde_json::json!({
                "outcome": "rejected",
                "expected_version": context.expected_version.0,
                "reason": reason,
                "audit": audit_record,
                "decision_hash": decision_hash.to_hex(),
            });
            let request = AppendRequest {
                stream_id: stream_id.clone(),
                expected_version: context.expected_version,
                command_id: context.command_id.clone(),
                request_hash: context.request_hash,
                events: Vec::new(),
                audit_records: audit_record.into_iter().collect(),
                outbox: Vec::new(),
                tenant: context.tenant.clone(),
                actor: context.actor.clone(),
                policy_ref,
                outcome: CommandOutcome::Rejected,
                decision_hash,
                rejection: Some(reason.clone()),
                recorded_at,
                decision_evidence: Some(evidence),
                resource_updates: Vec::new(),
            };
            let receipt = store.append(request)?;
            if receipt.replay_from_cache {
                // A duplicate rejected retry returns the original record.
                return Ok(CommandResult {
                    outcome: receipt.outcome,
                    decision_hash: receipt.decision_hash,
                    rejection: receipt.rejection.clone(),
                    events: Vec::new(),
                    receipt,
                    state: aggregate.clone(),
                });
            }
            Ok(CommandResult {
                outcome: CommandOutcome::Rejected,
                decision_hash,
                rejection: Some(reason),
                receipt,
                events: Vec::new(),
                state: aggregate.clone(),
            })
        }
        DecisionOutcome::Accepted(decision) => {
            if decision.expected_version != context.expected_version {
                return Err(RuntimeError::InvalidContext(format!(
                    "decision expected_version {} != context {}",
                    decision.expected_version, context.expected_version
                )));
            }
            let computed = compute_decision_hash(&decision)?;
            if computed != decision.decision_hash || computed == Hash256::ZERO {
                return Err(RuntimeError::InvalidContext(
                    "decision hash does not match the decision content".into(),
                ));
            }
            // Plan resource transition events before folding/persisting so
            // the committed stream (task + resource events) is complete and
            // fold-checked as one unit.
            let (resource_updates, ordered_payloads) =
                plan_resource_events(store, stream_id, policy, &decision.events, &context.actor)?;
            // Fold validation before any persistence: a decision that cannot
            // be replayed must never land in the store.
            let mut next_state = aggregate.clone();
            for payload in &ordered_payloads {
                next_state = next_state.fold(payload).map_err(|_| {
                    RuntimeError::FoldFailed(format!(
                        "fold rejected {} on stream {}",
                        payload.event_type(),
                        stream_id
                    ))
                })?;
            }

            let mut version = head_version;
            let mut prev_hash = head.as_ref().map(|h| h.head_hash);
            let mut prev_id = if head_version == StreamVersion::ZERO {
                None
            } else {
                let last = store.read_stream(&context.tenant, stream_id, head_version, 1)?;
                let last = last.last().ok_or_else(|| {
                    RuntimeError::InvalidContext(
                        "head exists but stream has no event at head version".into(),
                    )
                })?;
                Some(last.content.event_id.clone())
            };
            let mut envelopes = Vec::with_capacity(ordered_payloads.len());
            for payload in &ordered_payloads {
                let envelope = factory.build(
                    context,
                    stream_id,
                    version.next(),
                    prev_id.clone(),
                    prev_hash,
                    payload.clone(),
                )?;
                version = version.next();
                prev_hash = Some(envelope.hash);
                prev_id = Some(envelope.content.event_id.clone());
                envelopes.push(envelope);
            }
            let final_version = version;
            let outbox: Vec<OutboxMessage> = decision
                .outbox_intents
                .iter()
                .map(|intent| OutboxMessage {
                    tenant: context.tenant.clone(),
                    // Outbox identity is tenant-scoped even though the
                    // decision intent id only names the command.
                    message_id: EventId::from_verified(format!(
                        "{}:{}",
                        context.tenant.as_str(),
                        intent.message_id.as_str()
                    )),
                    stream_id: stream_id.clone(),
                    stream_version: final_version,
                    destination: intent.destination.clone(),
                    payload: intent.payload.clone(),
                })
                .collect();
            // Audit records always carry the real caller timestamp and a
            // real decision hash; stored bytes commit to these values.
            let audit_records: Vec<agentrsi_types::AuditRecord> = decision
                .audit_records
                .iter()
                .cloned()
                .map(|mut record| {
                    if record.recorded_at.trim().is_empty() {
                        record.recorded_at = recorded_at.clone();
                    }
                    if record.decision_hash == Hash256::ZERO {
                        record.decision_hash = computed;
                    }
                    record
                })
                .collect();
            let mut evidence_decision = decision.clone();
            evidence_decision.audit_records = audit_records.clone();
            let evidence = serde_json::to_value(&evidence_decision)
                .map_err(|e| RuntimeError::Codec(e.to_string()))?;
            let request = AppendRequest {
                stream_id: stream_id.clone(),
                expected_version: context.expected_version,
                command_id: context.command_id.clone(),
                request_hash: context.request_hash,
                events: envelopes.clone(),
                audit_records,
                outbox,
                tenant: context.tenant.clone(),
                actor: context.actor.clone(),
                policy_ref,
                outcome: CommandOutcome::Accepted,
                decision_hash: computed,
                rejection: None,
                recorded_at,
                decision_evidence: Some(evidence),
                resource_updates,
            };
            let receipt = store.append(request)?;
            if receipt.replay_from_cache {
                let original_events =
                    read_original_range(store, &context.tenant, stream_id, receipt.event_range)?;
                return Ok(CommandResult {
                    outcome: receipt.outcome,
                    decision_hash: receipt.decision_hash,
                    rejection: receipt.rejection.clone(),
                    events: original_events,
                    receipt,
                    state: aggregate.clone(),
                });
            }
            Ok(CommandResult {
                outcome: CommandOutcome::Accepted,
                decision_hash: computed,
                rejection: None,
                receipt,
                events: envelopes,
                state: next_state,
            })
        }
    }
}

/// Execute one command through the pure kernel and commit the result.
pub fn execute_command_on_stream<A, S>(
    aggregate: &A,
    stream_id: &StreamId,
    command: A::Command,
    context: &CommandContext,
    policy: &PolicySnapshot,
    store: &S,
    factory: &EnvelopeFactory,
) -> Result<CommandResult<A>, RuntimeError>
where
    A: Aggregate<Event = EventPayload> + Clone,
    A::Command: serde::Serialize,
    S: EventStore,
{
    let prepared = prepare_context(&command, stream_id, context, policy)?;
    let outcome = aggregate.decide(command, &prepared, policy);
    commit_outcome(
        aggregate, stream_id, outcome, &prepared, policy, store, factory,
    )
}

/// Explicit-stream executor (preferred). Returns the receipt on accepted
/// commands and `RuntimeError::Rejected` after persisting a rejection receipt.
pub fn execute_on_stream<A, S>(
    aggregate: &A,
    stream_id: &StreamId,
    command: A::Command,
    context: &CommandContext,
    policy: &PolicySnapshot,
    store: &S,
    factory: &EnvelopeFactory,
) -> Result<AppendReceipt, RuntimeError>
where
    A: Aggregate<Event = EventPayload> + Clone,
    A::Command: serde::Serialize,
    S: EventStore,
{
    let result = execute_command_on_stream(
        aggregate, stream_id, command, context, policy, store, factory,
    )?;
    if result.outcome == CommandOutcome::Rejected {
        let reason = result
            .rejection
            .as_ref()
            .map(|r| format!("{:?}: {}", r.code, r.detail))
            .unwrap_or_else(|| "rejected".into());
        return Err(RuntimeError::Rejected(reason));
    }
    Ok(result.receipt)
}

/// Domain-separated canonical prefix helper for external callers.
pub fn event_domain_prefix(bytes: &[u8]) -> Vec<u8> {
    CanonicalV2::domain_prefixed_event(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;
    use agentrsi_types::*;

    fn context() -> CommandContext {
        CommandContext {
            command_id: CommandId::from_verified("cmd-1"),
            actor: ActorId::from_verified("planner"),
            tenant: TenantId::from_verified("research"),
            correlation_id: CorrelationId::from_verified("corr-1"),
            causation_id: None,
            supplied_timestamp: "2026-01-01T00:00:00Z".into(),
            expected_version: StreamVersion::ZERO,
            policy_ref: PolicyRef {
                policy_id: PolicyId::from_verified("adl-task-governance"),
                version: PolicyVersion(1),
                content_hash: Hash256::ZERO,
                ruleset_hash: Hash256::ZERO,
            },
            request_hash: Hash256::from_bytes([1; 32]),
        }
    }

    #[test]
    fn envelope_factory_builds_verifiable_hash() {
        let factory = EnvelopeFactory::new("evt");
        let ctx = context();
        let stream = StreamId::task("t1");
        let payload = EventPayload::TaskCreated(TaskCreatedV1 {
            objective: "x".into(),
            required_capabilities: vec![],
            parent_task_id: None,
            priority: 0,
            scope: "public".into(),
            tenant: None,
            input_ref: None,
            db_ref: None,
        });
        let envelope = factory
            .build(&ctx, &stream, StreamVersion(1), None, None, payload)
            .unwrap();
        assert_eq!(agentrsi_crypto::verify_event_hash(&envelope), Ok(()));
    }

    #[test]
    fn request_hash_is_explicit_result() {
        let value = serde_json::json!({"a": 1});
        let first = request_hash(&value).unwrap();
        let second = request_hash(&value).unwrap();
        assert_eq!(first, second);
        assert_ne!(first, Hash256::ZERO);
    }
}
