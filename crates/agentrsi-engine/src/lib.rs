#![forbid(unsafe_code)]
//! Pure decision / fold / replay engine.
//!
//! No IO, no clock, no randomness. `decide` never appends events; `fold`
//! never verifies signatures. Persistence belongs to the runtime.

use agentrsi_codec::{to_canonical, CanonicalV2};
use agentrsi_crypto::sha256;
use agentrsi_types::{
    ApplyError, AuditRecord, CommandContext, Decision, DecisionOutcome, EventEnvelope,
    EventPayload, Hash256, PolicyRef, PolicySnapshot, Rejection, StreamId, StreamVersion,
};
use serde_json::Value;
use thiserror::Error;

#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum EngineError {
    #[error("canonicalization failed: {0}")]
    Codec(String),
    #[error("invalid decision: {0}")]
    InvalidDecision(String),
}

pub trait Aggregate: Sized {
    type Command;
    type Event;
    type Rejection;
    type ApplyError;

    fn decide(
        &self,
        command: Self::Command,
        context: &CommandContext,
        policy: &PolicySnapshot,
    ) -> DecisionOutcome<Self::Event>;

    fn fold(&self, event: &Self::Event) -> Result<Self, Self::ApplyError>;
}

/// Compute a decision hash from events, audit records and outbox intents.
/// The decision hash is a content commitment, not a signature. Serialization
/// or canonicalization failure is an explicit error — never an empty hash.
pub fn compute_decision_hash<D>(decision: &Decision<D>) -> Result<Hash256, EngineError>
where
    D: serde::Serialize,
{
    let mut value = serde_json::Map::new();
    value.insert(
        "audit_records".into(),
        serde_json::to_value(&decision.audit_records)
            .map_err(|e| EngineError::Codec(e.to_string()))?,
    );
    value.insert(
        "events".into(),
        serde_json::to_value(&decision.events).map_err(|e| EngineError::Codec(e.to_string()))?,
    );
    value.insert(
        "outbox_intents".into(),
        serde_json::to_value(&decision.outbox_intents)
            .map_err(|e| EngineError::Codec(e.to_string()))?,
    );
    value.insert(
        "expected_version".into(),
        serde_json::json!(decision.expected_version.0),
    );
    let canonical = to_canonical(&Value::Object(value))
        .map_err(|e| EngineError::Codec(e.to_string()))?
        .encode();
    Ok(sha256(&CanonicalV2::domain_prefixed_event(
        canonical.as_bytes(),
    )))
}

/// Deterministic decision hash for a rejected command. Rejections are
/// evidence too: they carry a real non-zero decision hash bound to the
/// stream, command context, policy revision and rejection reason.
pub fn rejection_decision_hash(
    stream_id: &StreamId,
    context: &CommandContext,
    policy_ref: &PolicyRef,
    reason: &Rejection,
) -> Result<Hash256, EngineError> {
    let value = serde_json::json!({
        "outcome": "rejected",
        "stream_id": stream_id.as_str(),
        "expected_version": context.expected_version.0,
        "command_id": context.command_id.as_str(),
        "actor": context.actor.as_str(),
        "tenant": context.tenant.as_str(),
        "policy_ref": policy_ref,
        "code": format!("{:?}", reason.code),
        "detail": reason.detail,
    });
    let canonical = to_canonical(&value)
        .map_err(|e| EngineError::Codec(e.to_string()))?
        .encode();
    Ok(sha256(&CanonicalV2::domain_prefixed_event(
        canonical.as_bytes(),
    )))
}

/// Replay an event stream from an initial state using `fold`.
pub fn replay<A>(initial: A, events: &[A::Event]) -> Result<A, A::ApplyError>
where
    A: Aggregate,
{
    let mut state = initial;
    for event in events {
        state = state.fold(event)?;
    }
    Ok(state)
}

/// Replay envelopes into a projected state using a projection function.
pub fn replay_with<A, F>(
    initial: A,
    events: &[EventEnvelope],
    mut select: F,
) -> Result<A, ApplyError>
where
    A: Aggregate<Event = EventPayload, ApplyError = ApplyError>,
    F: FnMut(&EventEnvelope) -> Option<EventPayload>,
{
    let mut state = initial;
    for envelope in events {
        if let Some(payload) = select(envelope) {
            state = state.fold(&payload)?;
        }
    }
    Ok(state)
}

/// Validate that a sequence of payloads occupies consecutive stream versions.
pub fn check_stream_versions(
    events: &[EventEnvelope],
    from: StreamVersion,
) -> Result<(), ApplyError> {
    for (i, event) in events.iter().enumerate() {
        let expected = StreamVersion(from.0 + i as u64);
        if event.stream_version() != expected {
            return Err(ApplyError::WrongVersion {
                expected,
                actual: event.stream_version(),
            });
        }
    }
    Ok(())
}

/// Decide helper: attach a decision hash to a Decision built by an aggregate.
pub fn finalize_decision<D>(mut decision: Decision<D>) -> Result<Decision<D>, EngineError>
where
    D: serde::Serialize,
{
    decision.decision_hash = compute_decision_hash(&decision)?;
    Ok(decision)
}

/// Build a rejected outcome with an optional typed audit record.
pub fn rejected<E>(reason: Rejection, audit: Option<AuditRecord>) -> DecisionOutcome<E> {
    DecisionOutcome::Rejected { reason, audit }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn replay_empty_returns_initial() {
        #[derive(Clone)]
        struct Counter(u64);
        impl Aggregate for Counter {
            type Command = ();
            type Event = u64;
            type Rejection = Rejection;
            type ApplyError = ApplyError;
            fn decide(
                &self,
                _: (),
                _: &CommandContext,
                _: &PolicySnapshot,
            ) -> DecisionOutcome<u64> {
                rejected(
                    Rejection::new(
                        agentrsi_types::RejectionCode::InvalidState,
                        "not implemented",
                    ),
                    None,
                )
            }
            fn fold(&self, event: &u64) -> Result<Self, ApplyError> {
                Ok(Counter(self.0 + *event))
            }
        }
        assert_eq!(replay(Counter(0), &[]).unwrap().0, 0);
        assert_eq!(replay(Counter(0), &[1, 2, 3]).unwrap().0, 6);
    }
}
