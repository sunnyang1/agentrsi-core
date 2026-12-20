//! Deterministic Process Manager for cross-stream operations (ADR-007).
//!
//! A single append touches exactly one stream. Cascades are planned from a
//! projection and executed as independent commands sharing correlation and
//! causation ids. The saga never mutates another stream directly.

use std::collections::BTreeMap;

use agentrsi_types::{CommandId, EventId, Hash256, StreamId, StreamVersion};
use serde::{Deserialize, Serialize};
use thiserror::Error;

#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum SagaError {
    #[error("plan already exists with a different fingerprint")]
    PlanMismatch,
    #[error("step {0} not found")]
    UnknownStep(String),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SagaStepStatus {
    Pending,
    Completed,
    Conflict,
    Failed,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SagaStep {
    pub target_stream: StreamId,
    pub command_id: CommandId,
    pub expected_version: StreamVersion,
    pub status: SagaStepStatus,
    pub result_head_hash: Option<Hash256>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SagaState {
    pub plan_id: EventId,
    pub correlation_id: String,
    pub causation_id: Option<String>,
    pub steps: Vec<SagaStep>,
}

impl SagaState {
    /// Derive a stable plan id from the task tree. Order-independent: the
    /// caller supplies the tree as a set; it is sorted before hashing.
    pub fn plan(root: &StreamId, targets: &[StreamId], correlation_id: &str) -> Self {
        let mut sorted: Vec<String> = targets.iter().map(|s| s.to_string()).collect();
        sorted.sort();
        sorted.dedup();
        let mut bytes = Vec::new();
        bytes.extend_from_slice(root.as_str().as_bytes());
        bytes.extend_from_slice(b"\0");
        bytes.extend_from_slice(correlation_id.as_bytes());
        for target in &sorted {
            bytes.extend_from_slice(b"\0");
            bytes.extend_from_slice(target.as_bytes());
        }
        let digest = agentrsi_crypto::sha256(&bytes);
        Self {
            plan_id: EventId::from_verified(format!("saga-{}", digest.to_hex())),
            correlation_id: correlation_id.into(),
            causation_id: Some(root.to_string()),
            steps: sorted
                .into_iter()
                .enumerate()
                .map(|(i, target)| SagaStep {
                    target_stream: StreamId::from_verified(target),
                    command_id: CommandId::from_verified(format!("{}-{}", digest.to_hex(), i)),
                    expected_version: StreamVersion::ZERO,
                    status: SagaStepStatus::Pending,
                    result_head_hash: None,
                })
                .collect(),
        }
    }

    pub fn record_result(
        &mut self,
        target: &StreamId,
        status: SagaStepStatus,
        head: Option<Hash256>,
    ) -> Result<(), SagaError> {
        let step = self
            .steps
            .iter_mut()
            .find(|s| s.target_stream == *target)
            .ok_or_else(|| SagaError::UnknownStep(target.to_string()))?;
        step.status = status;
        step.result_head_hash = head;
        Ok(())
    }

    pub fn summary(&self) -> BTreeMap<String, usize> {
        let mut out = BTreeMap::new();
        for step in &self.steps {
            *out.entry(format!("{:?}", step.status)).or_insert(0) += 1;
        }
        out
    }
}

/// At-least-once outbox publishing: a consumer deduplicates by message id.
/// This helper models the consumer-side projection so redelivery is a no-op.
#[derive(Default)]
pub struct IdempotentConsumer {
    seen: std::collections::BTreeSet<String>,
}

impl IdempotentConsumer {
    pub fn deliver(&mut self, message_id: &str) -> bool {
        self.seen.insert(message_id.to_string())
    }

    pub fn seen_count(&self) -> usize {
        self.seen.len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn plan_is_order_independent_and_stable() {
        let root = StreamId::task("root");
        let a = SagaState::plan(&root, &[StreamId::task("a"), StreamId::task("b")], "corr");
        let b = SagaState::plan(&root, &[StreamId::task("b"), StreamId::task("a")], "corr");
        assert_eq!(a, b);
        assert_eq!(a.steps.len(), 2);
        assert_eq!(a.causation_id.as_deref(), Some("task:root"));
    }

    #[test]
    fn redelivery_is_a_noop() {
        let mut consumer = IdempotentConsumer::default();
        assert!(consumer.deliver("msg-1"));
        assert!(!consumer.deliver("msg-1"));
        assert_eq!(consumer.seen_count(), 1);
    }

    #[test]
    fn saga_records_conflict_branch() {
        let root = StreamId::task("root");
        let mut saga = SagaState::plan(&root, &[StreamId::task("a")], "corr");
        saga.record_result(
            &StreamId::task("a"),
            SagaStepStatus::Conflict,
            Some(Hash256::from_bytes([1; 32])),
        )
        .unwrap();
        assert_eq!(saga.summary().get("Conflict"), Some(&1));
        assert!(saga
            .record_result(&StreamId::task("missing"), SagaStepStatus::Failed, None)
            .is_err());
    }
}
