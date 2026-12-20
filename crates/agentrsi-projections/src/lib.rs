#![forbid(unsafe_code)]
//! Read models rebuilt from event streams. Projections are never authoritative.

use agentrsi_types::{EventEnvelope, EventPayload, Hash256, StreamId, StreamVersion};
use thiserror::Error;

#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum ProjectionError {
    #[error("unsupported event schema")]
    UnsupportedSchema,
    #[error("projection error: {0}")]
    Other(String),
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
        match payload {
            EventPayload::TaskCreated(v) => {
                self.status = "open".into();
                self.holder = None;
                let _ = v;
            }
            EventPayload::TaskAssigned(v) => {
                self.status = "assigned".into();
                self.holder = Some(v.agent_did.clone());
            }
            EventPayload::TaskClaimed(v) => {
                self.status = "in_progress".into();
                self.holder = Some(v.agent_did.clone());
            }
            EventPayload::TaskSubmitted(v) => {
                self.status = "submitted".into();
                self.result_ref = Some(v.result_ref.clone());
            }
            EventPayload::TaskValidated(v) => {
                self.status = if v.accepted { "validated" } else { "rejected" }.into();
                if !v.accepted {
                    self.holder = None;
                }
                self.rework_loops += usize::from(!v.accepted);
            }
            EventPayload::TaskClosed(_) => {
                self.status = "closed".into();
                self.holder = None;
            }
            _ => return Err(ProjectionError::UnsupportedSchema),
        }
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
