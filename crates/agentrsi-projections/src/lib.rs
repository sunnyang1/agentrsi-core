#![forbid(unsafe_code)]
//! Read models rebuilt from event streams. Projections are never authoritative.

use agentrsi_types::{EventEnvelope, EventPayload, Hash256, StreamId, StreamVersion};
use thiserror::Error;

#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum ProjectionError {
    #[error("unsupported event schema")]
    UnsupportedSchema,
    #[error("invalid transition {from} -> {to}")]
    InvalidTransition { from: String, to: String },
    #[error("event version gap: expected {expected}, got {actual}")]
    VersionGap {
        expected: StreamVersion,
        actual: StreamVersion,
    },
    #[error("projection error: {0}")]
    Other(String),
}

fn transition_allowed(from: &str, to: &str) -> bool {
    matches!(
        (from, to),
        ("open", "assigned" | "in_progress")
            | ("assigned", "in_progress")
            | ("in_progress", "in_progress" | "submitted")
            | ("submitted", "validated" | "rejected")
            | ("rejected", "in_progress")
    )
}

fn close_outcome_allowed(from: &str, outcome: &str) -> bool {
    match outcome {
        "accepted" | "completed" => from == "validated",
        "rejected" => from == "rejected",
        "cancelled" => from != "closed",
        _ => false,
    }
}

pub trait Projection {
    type State;
    type Error;
    fn initial(&self) -> Self::State;
    fn apply(&self, state: &Self::State, event: &EventEnvelope)
        -> Result<Self::State, Self::Error>;
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct TaskProjection {
    pub stream_id: String,
    pub status: String,
    pub version: StreamVersion,
    pub head_hash: Hash256,
    pub rework_loops: usize,
    pub holder: Option<String>,
    pub result_ref: Option<String>,
}

impl TaskProjection {
    pub fn apply_payload(&mut self, payload: &EventPayload) -> Result<(), ProjectionError> {
        let target = match payload {
            EventPayload::TaskCreated(_) => {
                if self.version != StreamVersion::ZERO || !self.status.is_empty() {
                    return Err(ProjectionError::InvalidTransition {
                        from: self.status.clone(),
                        to: "open".into(),
                    });
                }
                self.holder = None;
                "open"
            }
            EventPayload::TaskAssigned(v) => {
                if !transition_allowed(&self.status, "assigned") {
                    return Err(ProjectionError::InvalidTransition {
                        from: self.status.clone(),
                        to: "assigned".into(),
                    });
                }
                self.holder = Some(v.agent_did.clone());
                "assigned"
            }
            EventPayload::TaskClaimed(v) => {
                if !transition_allowed(&self.status, "in_progress") {
                    return Err(ProjectionError::InvalidTransition {
                        from: self.status.clone(),
                        to: "in_progress".into(),
                    });
                }
                self.holder = Some(v.agent_did.clone());
                if self.status == "rejected" {
                    self.rework_loops += 1;
                }
                "in_progress"
            }
            EventPayload::TaskSubmitted(v) => {
                if !transition_allowed(&self.status, "submitted") {
                    return Err(ProjectionError::InvalidTransition {
                        from: self.status.clone(),
                        to: "submitted".into(),
                    });
                }
                self.result_ref = Some(v.result_ref.clone());
                "submitted"
            }
            EventPayload::TaskValidated(v) => {
                let target = if v.accepted { "validated" } else { "rejected" };
                if !transition_allowed(&self.status, target) {
                    return Err(ProjectionError::InvalidTransition {
                        from: self.status.clone(),
                        to: target.into(),
                    });
                }
                if !v.accepted {
                    self.holder = None;
                }
                target
            }
            EventPayload::TaskClosed(v) => {
                if !close_outcome_allowed(&self.status, &v.outcome) {
                    return Err(ProjectionError::InvalidTransition {
                        from: self.status.clone(),
                        to: format!("closed({})", v.outcome),
                    });
                }
                self.holder = None;
                "closed"
            }
            _ => return Err(ProjectionError::UnsupportedSchema),
        };
        self.status = target.into();
        self.version = self.version.next();
        Ok(())
    }

    pub fn from_events(
        events: &[EventEnvelope],
        stream_id: &StreamId,
    ) -> Result<Self, ProjectionError> {
        let mut state = Self {
            stream_id: stream_id.to_string(),
            ..Default::default()
        };
        for event in events {
            if &event.content.stream_id != stream_id {
                return Err(ProjectionError::Other("event stream mismatch".into()));
            }
            let expected = state.version.next();
            if event.stream_version() != expected {
                return Err(ProjectionError::VersionGap {
                    expected,
                    actual: event.stream_version(),
                });
            }
            state.apply_payload(&event.content.payload)?;
            state.head_hash = event.hash;
        }
        Ok(state)
    }
}

/// Projected trust state: fixed-point counters, never floating point.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct TrustProjection {
    pub confirmations: u64,
    pub refutations: u64,
    pub last_anchor: Hash256,
}

#[cfg(test)]
mod tests {
    use super::*;
    use agentrsi_types::StreamId;

    #[test]
    fn task_projection_rebuilds_from_empty() {
        let projection = TaskProjection::from_events(&[], &StreamId::task("t1")).unwrap();
        assert_eq!(projection.status, "");
        assert_eq!(projection.version, StreamVersion::ZERO);
    }
}
