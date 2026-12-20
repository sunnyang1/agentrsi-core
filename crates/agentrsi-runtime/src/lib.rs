#![forbid(unsafe_code)]
//! Runtime: command execution, envelope construction, idempotency and
//! optimistic concurrency on top of the pure kernel.

use agentrsi_codec::CanonicalV2;
use agentrsi_crypto::{event_hash_v2, sha256};
use agentrsi_engine::Aggregate;
use agentrsi_store::EventStore;
use agentrsi_types::{
    AppendError, AppendRequest, CommandContext, DecisionOutcome, EventContent, EventEnvelope,
    EventPayload, Hash256, OutboxMessage, PolicySnapshot, SchemaVersion, StreamVersion,
};
use thiserror::Error;

pub mod quota;
pub mod saga;
pub mod service;
pub use quota::{QuotaError, QuotaLimits, QuotaRegistry, UsageCounters};
pub use saga::{IdempotentConsumer, SagaState, SagaStepStatus};
pub use service::{assert_tenant, KernelService, ServiceError};

#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum RuntimeError {
    #[error("append failed: {0}")]
    Append(#[from] AppendError),
    #[error("command rejected: {0:?}")]
    Rejected(String),
    #[error("codec error: {0}")]
    Codec(String),
}

/// Envelope factory. The runtime supplies event IDs and timestamps; the
/// kernel never reads a clock or generates randomness.
pub struct EnvelopeFactory {
    pub id_prefix: String,
}

impl EnvelopeFactory {
    pub fn new(id_prefix: impl Into<String>) -> Self {
        Self {
            id_prefix: id_prefix.into(),
        }
    }

    pub fn build(
        &self,
        context: &CommandContext,
        stream_id: &agentrsi_types::StreamId,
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
        Ok(EventEnvelope {
            content,
            hash,
            signatures: vec![],
        })
    }
}

/// Explicit-stream executor (preferred).
pub fn execute_on_stream<A, S>(
    aggregate: &A,
    stream_id: &agentrsi_types::StreamId,
    command: A::Command,
    context: &CommandContext,
    policy: &PolicySnapshot,
    store: &S,
    factory: &EnvelopeFactory,
) -> Result<agentrsi_types::AppendReceipt, RuntimeError>
where
    A: Aggregate<Event = EventPayload>,
    S: EventStore,
{
    let outcome = aggregate.decide(command, context, policy);
    let decision = match outcome {
        DecisionOutcome::Accepted(decision) => decision,
        DecisionOutcome::Rejected { reason, audit } => {
            if let Some(record) = audit {
                // Rejected attempts go to the independent audit stream, not
                // the task stream. The store commits them atomically with
                // the (empty) domain event set.
                let request = AppendRequest {
                    stream_id: stream_id.clone(),
                    expected_version: context.expected_version,
                    command_id: context.command_id.clone(),
                    request_hash: context.request_hash,
                    events: vec![],
                    audit_records: vec![record],
                    outbox: vec![],
                };
                store.append(request)?;
            }
            return Err(RuntimeError::Rejected(format!(
                "{:?}: {}",
                reason.code, reason.detail
            )));
        }
    };

    let head = store.head(stream_id)?;
    let mut version = head
        .as_ref()
        .map(|h| h.version)
        .unwrap_or(StreamVersion::ZERO);
    let mut prev_hash = head.as_ref().map(|h| h.head_hash);
    let mut prev_id = store
        .read_stream(stream_id, version, 1)
        .ok()
        .and_then(|v| v.last().map(|e| e.content.event_id.clone()));

    let mut envelopes = Vec::with_capacity(decision.events.len());
    for payload in decision.events {
        let envelope = factory.build(
            context,
            stream_id,
            version.next(),
            prev_id.clone(),
            prev_hash,
            payload,
        )?;
        prev_hash = Some(envelope.hash);
        prev_id = Some(envelope.content.event_id.clone());
        version = version.next();
        envelopes.push(envelope);
    }

    let outbox: Vec<OutboxMessage> = decision
        .outbox_intents
        .iter()
        .map(|intent| OutboxMessage {
            message_id: intent.message_id.clone(),
            stream_id: stream_id.clone(),
            stream_version: context.expected_version,
            destination: intent.destination.clone(),
            payload: intent.payload.clone(),
        })
        .collect();

    let request = AppendRequest {
        stream_id: stream_id.clone(),
        expected_version: context.expected_version,
        command_id: context.command_id.clone(),
        request_hash: context.request_hash,
        events: envelopes,
        audit_records: decision.audit_records,
        outbox,
    };
    Ok(store.append(request)?)
}

/// Compute the request hash for a command (runtime-side, before injection).
pub fn request_hash(command: &impl serde::Serialize) -> Hash256 {
    let value = serde_json::to_value(command).unwrap_or(serde_json::Value::Null);
    let bytes = agentrsi_codec::encode_json_value(&value).unwrap_or_default();
    sha256(&bytes)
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
}
