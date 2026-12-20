//! Independent L4 semantic verifier.
//!
//! This fold is deliberately implemented separately from
//! `agentrsi-governance::TaskState::fold` so a shared implementation defect
//! cannot make both the writer and auditor wrong in the same way (blueprint
//! §12.4). It checks the task transition table and rework monotonicity using
//! a minimal, independently written state machine.

use agentrsi_types::{ApplyError, EventEnvelope, EventPayload, StreamVersion};

/// Independent status enum. Deliberately not `agentrsi_governance::TaskStatus`:
/// the auditor must not share the writer's type (blueprint §12.4).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Status {
    #[default]
    Open,
    Assigned,
    InProgress,
    Submitted,
    Validated,
    Rejected,
    Closed,
}
use serde::{Deserialize, Serialize};

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct IndependentTaskState {
    pub status: Status,
    pub version: StreamVersion,
    pub rework: u64,
    pub holder: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SemanticVerdict {
    Consistent,
    InvalidTransition {
        from: Status,
        to: Status,
    },
    NonMonotoneRework,
    VersionGap {
        expected: StreamVersion,
        actual: StreamVersion,
    },
}

fn independent_close_allowed(status: Status, outcome: &str) -> bool {
    match outcome {
        "accepted" | "completed" => status == Status::Validated,
        "rejected" => status == Status::Rejected,
        "cancelled" => status != Status::Closed,
        _ => false,
    }
}

fn independent_transition_allowed(from: Status, to: Status) -> bool {
    matches!(
        (from, to),
        (Status::Open, Status::Assigned | Status::InProgress)
            | (Status::Assigned, Status::InProgress)
            | (Status::InProgress, Status::InProgress | Status::Submitted)
            | (Status::Submitted, Status::Validated | Status::Rejected)
            | (Status::Rejected, Status::InProgress)
    )
}

impl IndependentTaskState {
    /// Independent fold. Returns a verdict rather than mutating silently.
    pub fn fold_independent(&self, event: &EventEnvelope) -> (Self, SemanticVerdict) {
        let expected = self.version.next();
        if event.stream_version() != expected {
            return (
                self.clone(),
                SemanticVerdict::VersionGap {
                    expected,
                    actual: event.stream_version(),
                },
            );
        }
        let (target, allowed) = match &event.content.payload {
            EventPayload::TaskCreated(_) => {
                let allowed = self.version == StreamVersion::ZERO && self.status == Status::Open;
                (Status::Open, allowed)
            }
            EventPayload::TaskAssigned(_) => (
                Status::Assigned,
                independent_transition_allowed(self.status, Status::Assigned),
            ),
            EventPayload::TaskClaimed(_) => (
                Status::InProgress,
                independent_transition_allowed(self.status, Status::InProgress),
            ),
            EventPayload::TaskSubmitted(_) => (
                Status::Submitted,
                independent_transition_allowed(self.status, Status::Submitted),
            ),
            EventPayload::TaskValidated(v) => {
                let target = if v.accepted {
                    Status::Validated
                } else {
                    Status::Rejected
                };
                (target, independent_transition_allowed(self.status, target))
            }
            EventPayload::TaskClosed(v) => (
                Status::Closed,
                independent_close_allowed(self.status, &v.outcome),
            ),
            // Non-task payloads on a task stream carry no transition.
            _ => (self.status, true),
        };
        if !allowed {
            return (
                self.clone(),
                SemanticVerdict::InvalidTransition {
                    from: self.status,
                    to: target,
                },
            );
        }
        let rework = self.rework
            + u64::from(self.status == Status::Rejected && target == Status::InProgress);
        if rework < self.rework {
            return (self.clone(), SemanticVerdict::NonMonotoneRework);
        }
        let holder = match &event.content.payload {
            EventPayload::TaskClaimed(v) => Some(v.agent_did.clone()),
            EventPayload::TaskValidated(v) if !v.accepted => None,
            EventPayload::TaskClosed(_) => None,
            _ => self.holder.clone(),
        };
        (
            Self {
                status: target,
                version: expected,
                rework,
                holder,
            },
            SemanticVerdict::Consistent,
        )
    }

    pub fn verify_all(events: &[EventEnvelope]) -> (Self, Option<SemanticVerdict>) {
        let mut state = Self::default();
        for event in events {
            let (next, verdict) = state.fold_independent(event);
            if verdict != SemanticVerdict::Consistent {
                return (state, Some(verdict));
            }
            state = next;
        }
        (state, None)
    }
}

/// Convert an independent verdict into an error compatible with the engine.
pub fn verdict_to_apply_error(v: &SemanticVerdict) -> Option<ApplyError> {
    match v {
        SemanticVerdict::Consistent => None,
        other => Some(ApplyError::Semantic(format!("{other:?}"))),
    }
}

#[cfg(test)]
mod tests {
    use super::Status;
    use super::*;
    use agentrsi_types::*;

    fn env(version: u64, payload: EventPayload) -> EventEnvelope {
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
            command_id: CommandId::from_verified("cmd-1"),
            policy_ref: None,
            previous_event_id: None,
            previous_hash: None,
            payload,
        };
        let hash = agentrsi_crypto::event_hash_v2(&content).unwrap();
        EventEnvelope {
            content,
            hash,
            signatures: vec![],
        }
    }

    fn created() -> EventPayload {
        EventPayload::TaskCreated(TaskCreatedV1 {
            objective: "x".into(),
            required_capabilities: vec![],
            parent_task_id: None,
            priority: 0,
            scope: "public".into(),
            tenant: None,
            input_ref: None,
            db_ref: None,
        })
    }

    #[test]
    fn independent_fold_detects_invalid_transition() {
        let events = vec![
            env(1, created()),
            env(
                2,
                EventPayload::TaskClosed(TaskClosedV1 {
                    outcome: "cancelled".into(),
                    reason: "cancelled before work".into(),
                }),
            ),
            env(
                3,
                EventPayload::TaskClaimed(TaskClaimedV1 {
                    agent_did: "did:key:zA".into(),
                    resource: None,
                }),
            ),
        ];
        let (_, verdict) = IndependentTaskState::verify_all(&events);
        assert_eq!(
            verdict,
            Some(SemanticVerdict::InvalidTransition {
                from: Status::Closed,
                to: Status::InProgress,
            })
        );
    }

    #[test]
    fn independent_fold_counts_rework() {
        let events = vec![
            env(1, created()),
            env(
                2,
                EventPayload::TaskClaimed(TaskClaimedV1 {
                    agent_did: "a".into(),
                    resource: None,
                }),
            ),
            env(
                3,
                EventPayload::TaskSubmitted(TaskSubmittedV1 {
                    result_ref: "r1".into(),
                    summary: "s".into(),
                    confidence: Confidence::ZERO,
                }),
            ),
            env(
                4,
                EventPayload::TaskValidated(TaskValidatedV1 {
                    accepted: false,
                    confidence: Confidence::ZERO,
                    critique: String::new(),
                }),
            ),
            env(
                5,
                EventPayload::TaskClaimed(TaskClaimedV1 {
                    agent_did: "a".into(),
                    resource: None,
                }),
            ),
        ];
        let (state, verdict) = IndependentTaskState::verify_all(&events);
        assert_eq!(verdict, None);
        assert_eq!(state.rework, 1);
    }
}
