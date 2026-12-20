#![forbid(unsafe_code)]
//! EventStore trait and in-memory implementation.
//!
//! The append transaction in [`InMemoryEventStore::append`] commits events,
//! audit records and outbox messages atomically under a single lock, and
//! enforces command idempotency and optimistic concurrency.

use std::collections::{BTreeMap, HashMap};
use std::sync::{Arc, RwLock};

use agentrsi_crypto::verify_event_hash;
use agentrsi_types::{
    AppendError, AppendReceipt, AppendRequest, AuditRecord, CommandId, EventEnvelope, Hash256,
    OutboxMessage, StreamHead, StreamId, StreamVersion,
};
use thiserror::Error;

/// Storage abstraction. Kept synchronous: async belongs to service adapters.
pub trait EventStore: Send + Sync {
    fn read_stream(
        &self,
        stream_id: &StreamId,
        from: StreamVersion,
        limit: usize,
    ) -> Result<Vec<EventEnvelope>, AppendError>;

    fn head(&self, stream_id: &StreamId) -> Result<Option<StreamHead>, AppendError>;

    fn append(&self, request: AppendRequest) -> Result<AppendReceipt, AppendError>;

    fn audit_records(&self) -> Vec<AuditRecord>;

    fn outbox(&self) -> Vec<OutboxMessage>;
}

#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum StoreInitError {
    #[error("lock poisoned")]
    Poisoned,
}

#[derive(Default)]
struct StoreInner {
    streams: BTreeMap<StreamId, Vec<EventEnvelope>>,
    heads: BTreeMap<StreamId, StreamHead>,
    commands: HashMap<CommandId, (Hash256, AppendReceipt)>,
    audit: Vec<AuditRecord>,
    outbox: Vec<OutboxMessage>,
}

#[derive(Clone, Default)]
pub struct InMemoryEventStore {
    inner: Arc<RwLock<StoreInner>>,
}

impl InMemoryEventStore {
    pub fn new() -> Self {
        Self::default()
    }

    /// Number of events currently stored in a stream (test helper).
    pub fn stream_len(&self, stream_id: &StreamId) -> usize {
        self.inner
            .read()
            .map(|inner| inner.streams.get(stream_id).map_or(0, Vec::len))
            .unwrap_or(0)
    }

    /// Look up a previously committed command for idempotent retries.
    pub fn command_receipt(&self, command_id: &CommandId) -> Option<(Hash256, AppendReceipt)> {
        self.inner
            .read()
            .ok()
            .and_then(|inner| inner.commands.get(command_id).cloned())
    }
}

impl EventStore for InMemoryEventStore {
    fn read_stream(
        &self,
        stream_id: &StreamId,
        from: StreamVersion,
        limit: usize,
    ) -> Result<Vec<EventEnvelope>, AppendError> {
        let inner = self
            .inner
            .read()
            .map_err(|_| AppendError::StorageUnavailable)?;
        let events = inner
            .streams
            .get(stream_id)
            .ok_or(AppendError::InvalidChain)?;
        let start = from.0 as usize;
        if start > events.len() {
            return Err(AppendError::InvalidChain);
        }
        Ok(events[start..].iter().take(limit).cloned().collect())
    }

    fn head(&self, stream_id: &StreamId) -> Result<Option<StreamHead>, AppendError> {
        let inner = self
            .inner
            .read()
            .map_err(|_| AppendError::StorageUnavailable)?;
        Ok(inner.heads.get(stream_id).cloned())
    }

    fn append(&self, request: AppendRequest) -> Result<AppendReceipt, AppendError> {
        let mut inner = self
            .inner
            .write()
            .map_err(|_| AppendError::StorageUnavailable)?;

        // 1. Command idempotency.
        if let Some((stored_hash, receipt)) = inner.commands.get(&request.command_id) {
            if *stored_hash == request.request_hash {
                return Ok(receipt.clone());
            }
            return Err(AppendError::DuplicateCommandDifferentPayload);
        }

        // 2/3. Optimistic concurrency + chain linkage.
        let current_version = inner
            .heads
            .get(&request.stream_id)
            .map(|h| h.version)
            .unwrap_or(StreamVersion::ZERO);
        if current_version != request.expected_version {
            return Err(AppendError::VersionConflict {
                expected: request.expected_version,
                actual: current_version,
            });
        }

        let mut expected_prev = inner
            .heads
            .get(&request.stream_id)
            .map(|h| h.head_hash)
            .unwrap_or(Hash256::ZERO);
        let mut expected_version = request.expected_version;
        for event in &request.events {
            if event.content.schema_version != agentrsi_types::SchemaVersion::V2 {
                return Err(AppendError::UnsupportedSchema);
            }
            verify_event_hash(event).map_err(|_| AppendError::InvalidChain)?;
            if event.stream_version() != expected_version.next() {
                return Err(AppendError::InvalidChain);
            }
            let prev = event.content.previous_hash.unwrap_or(Hash256::ZERO);
            let first = expected_version == StreamVersion::ZERO;
            if !first && prev != expected_prev {
                return Err(AppendError::InvalidChain);
            }
            expected_prev = event.hash;
            expected_version = expected_version.next();
        }

        // 4-7. Atomic commit.
        let events = inner.streams.entry(request.stream_id.clone()).or_default();
        for event in &request.events {
            events.push(event.clone());
        }
        let head = StreamHead {
            stream_id: request.stream_id.clone(),
            version: expected_version,
            head_hash: expected_prev,
        };
        inner.heads.insert(request.stream_id.clone(), head.clone());
        inner.audit.extend(request.audit_records);
        inner.outbox.extend(request.outbox);
        let receipt = AppendReceipt {
            stream_id: request.stream_id.clone(),
            version: expected_version,
            head_hash: expected_prev,
            command_id: request.command_id.clone(),
            replay_from_cache: false,
        };
        inner
            .commands
            .insert(request.command_id, (request.request_hash, receipt.clone()));
        Ok(receipt)
    }

    fn audit_records(&self) -> Vec<AuditRecord> {
        self.inner
            .read()
            .map(|inner| inner.audit.clone())
            .unwrap_or_default()
    }

    fn outbox(&self) -> Vec<OutboxMessage> {
        self.inner
            .read()
            .map(|inner| inner.outbox.clone())
            .unwrap_or_default()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use agentrsi_types::*;

    fn envelope(stream: &StreamId, version: u64, cmd: &str) -> EventEnvelope {
        let content = EventContent {
            schema_version: SchemaVersion::V2,
            stream_id: stream.clone(),
            stream_version: StreamVersion(version),
            event_id: EventId::from_verified(format!("evt-{version}")),
            event_type: "task.created".into(),
            actor: ActorId::from_verified("planner"),
            tenant: TenantId::from_verified("research"),
            recorded_at: "2026-01-01T00:00:00Z".into(),
            correlation_id: CorrelationId::from_verified("corr-1"),
            causation_id: None,
            command_id: CommandId::from_verified(cmd),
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
        let hash = agentrsi_crypto::event_hash_v2(&content).unwrap();
        EventEnvelope {
            content,
            hash,
            signatures: vec![],
        }
    }

    #[test]
    fn competing_appends_only_one_succeeds() {
        let store = InMemoryEventStore::new();
        let stream = StreamId::task("t1");
        let request = AppendRequest {
            stream_id: stream.clone(),
            expected_version: StreamVersion::ZERO,
            command_id: CommandId::from_verified("cmd-1"),
            request_hash: Hash256::from_bytes([1; 32]),
            events: vec![envelope(&stream, 1, "cmd-1")],
            audit_records: vec![],
            outbox: vec![],
        };
        assert!(store.append(request.clone()).is_ok());
        let mut competing = request;
        competing.command_id = CommandId::from_verified("cmd-2");
        assert!(matches!(
            store.append(competing),
            Err(AppendError::VersionConflict { .. })
        ));
    }

    #[test]
    fn duplicate_command_same_payload_is_idempotent() {
        let store = InMemoryEventStore::new();
        let stream = StreamId::task("t1");
        let request = AppendRequest {
            stream_id: stream.clone(),
            expected_version: StreamVersion::ZERO,
            command_id: CommandId::from_verified("cmd-1"),
            request_hash: Hash256::from_bytes([1; 32]),
            events: vec![envelope(&stream, 1, "cmd-1")],
            audit_records: vec![],
            outbox: vec![],
        };
        let first = store.append(request.clone()).unwrap();
        let second = store.append(request).unwrap();
        assert_eq!(first, second);
        assert_eq!(store.stream_len(&stream), 1);
    }

    #[test]
    fn duplicate_command_different_payload_conflicts() {
        let store = InMemoryEventStore::new();
        let stream = StreamId::task("t1");
        let request = AppendRequest {
            stream_id: stream.clone(),
            expected_version: StreamVersion::ZERO,
            command_id: CommandId::from_verified("cmd-1"),
            request_hash: Hash256::from_bytes([1; 32]),
            events: vec![envelope(&stream, 1, "cmd-1")],
            audit_records: vec![],
            outbox: vec![],
        };
        store.append(request).unwrap();
        let mut different = AppendRequest {
            stream_id: stream,
            expected_version: StreamVersion::ZERO,
            command_id: CommandId::from_verified("cmd-1"),
            request_hash: Hash256::from_bytes([2; 32]),
            events: vec![],
            audit_records: vec![],
            outbox: vec![],
        };
        different.request_hash = Hash256::from_bytes([2; 32]);
        assert_eq!(
            store.append(different),
            Err(AppendError::DuplicateCommandDifferentPayload)
        );
    }

    #[test]
    fn failed_append_leaves_no_partial_chain() {
        // Simulates a crash/validation failure before commit: a request with
        // an invalid second event must leave the stream completely untouched.
        let store = InMemoryEventStore::new();
        let stream = StreamId::task("t1");
        let good = AppendRequest {
            stream_id: stream.clone(),
            expected_version: StreamVersion::ZERO,
            command_id: CommandId::from_verified("cmd-1"),
            request_hash: Hash256::from_bytes([1; 32]),
            events: vec![envelope(&stream, 1, "cmd-1")],
            audit_records: vec![],
            outbox: vec![],
        };
        store.append(good).unwrap();

        let head_hash = store.head(&stream).unwrap().unwrap().head_hash;
        let mut bad_event = envelope(&stream, 2, "cmd-2");
        bad_event.content.previous_hash = Some(Hash256::from_bytes([9; 32])); // wrong link
        bad_event.hash = agentrsi_crypto::event_hash_v2(&bad_event.content).unwrap();
        let bad = AppendRequest {
            stream_id: stream.clone(),
            expected_version: StreamVersion(1),
            command_id: CommandId::from_verified("cmd-2"),
            request_hash: Hash256::from_bytes([2; 32]),
            events: vec![bad_event],
            audit_records: vec![],
            outbox: vec![],
        };
        assert!(store.append(bad).is_err());

        // No partial events, head unchanged, command receipt not recorded.
        assert_eq!(store.stream_len(&stream), 1);
        assert_eq!(
            store.head(&stream).unwrap().unwrap().version,
            StreamVersion(1)
        );
        let mut good_event = envelope(&stream, 2, "cmd-2");
        good_event.content.previous_hash = Some(head_hash); // correct link
        good_event.hash = agentrsi_crypto::event_hash_v2(&good_event.content).unwrap();
        let retry_same = AppendRequest {
            stream_id: stream.clone(),
            expected_version: StreamVersion(1),
            command_id: CommandId::from_verified("cmd-2"),
            request_hash: Hash256::from_bytes([3; 32]),
            events: vec![good_event],
            audit_records: vec![],
            outbox: vec![],
        };
        assert!(store.append(retry_same).is_ok());
        assert_eq!(store.stream_len(&stream), 2);
    }

    #[test]
    fn concurrent_appends_are_serialized() {
        use std::thread;
        let store = InMemoryEventStore::new();
        let stream = StreamId::task("t1");
        let mut handles = Vec::new();
        for i in 0..8 {
            let store = store.clone();
            let stream = stream.clone();
            handles.push(thread::spawn(move || {
                let request = AppendRequest {
                    stream_id: stream,
                    expected_version: StreamVersion::ZERO,
                    command_id: CommandId::from_verified(format!("cmd-{i}")),
                    request_hash: Hash256::from_bytes([i as u8; 32]),
                    events: vec![envelope(&StreamId::task("t1"), 1, &format!("cmd-{i}"))],
                    audit_records: vec![],
                    outbox: vec![],
                };
                store.append(request).is_ok()
            }));
        }
        let successes = handles
            .into_iter()
            .map(|h| h.join().unwrap())
            .filter(|ok| *ok)
            .count();
        assert_eq!(successes, 1);
        assert_eq!(store.stream_len(&stream), 1);
    }
}
