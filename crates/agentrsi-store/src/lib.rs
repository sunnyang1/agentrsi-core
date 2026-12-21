#![forbid(unsafe_code)]
//! EventStore trait and in-memory implementation.
//!
//! The append transaction in [`InMemoryEventStore::append`] commits events,
//! audit records, outbox messages, command receipts, decision evidence and
//! shared-resource state atomically under a single lock. It enforces command
//! idempotency (tenant-scoped, fingerprint-bound), optimistic concurrency,
//! event chain integrity and record-id collision rules (ADR-011).

use std::collections::{BTreeMap, HashMap};
use std::sync::{Arc, RwLock};

use agentrsi_crypto::verify_event_hash;
use agentrsi_types::{
    AppendError, AppendReceipt, AppendRequest, AuditRecord, CommandId, CommandOutcome,
    EventEnvelope, EventId, EventPayload, Hash256, OutboxMessage, ResourceState,
    StoreMigrationData, StreamHead, StreamId, StreamVersion, TenantId,
};
use thiserror::Error;

/// Storage abstraction. Kept synchronous: async belongs to service adapters.
pub trait EventStore: Send + Sync {
    /// Events with `stream_version >= from`, up to `limit`, in version order,
    /// inside the `(tenant, stream_id)` namespace. A stream owned by another
    /// tenant is indistinguishable from a missing stream.
    fn read_stream(
        &self,
        tenant: &TenantId,
        stream_id: &StreamId,
        from: StreamVersion,
        limit: usize,
    ) -> Result<Vec<EventEnvelope>, AppendError>;

    /// Head of `(tenant, stream_id)` only; never returns another tenant's head.
    fn head(
        &self,
        tenant: &TenantId,
        stream_id: &StreamId,
    ) -> Result<Option<StreamHead>, AppendError>;

    fn append(&self, request: AppendRequest) -> Result<AppendReceipt, AppendError>;

    /// Read failures are explicit errors, never silently degraded into an
    /// empty collection (ADR-011 §11.2).
    fn audit_records(&self) -> Result<Vec<AuditRecord>, AppendError>;

    /// Audit records owned by one tenant. Memory/SQLite key rows by
    /// `(tenant, audit_id)`; PostgreSQL enforces the same boundary through
    /// RLS and an explicit `tenant_id` predicate.
    fn audit_records_for(&self, tenant: &TenantId) -> Result<Vec<AuditRecord>, AppendError>;

    fn outbox(&self) -> Result<Vec<OutboxMessage>, AppendError>;

    /// Outbox messages owned by one tenant (published and pending).
    fn outbox_for(&self, tenant: &TenantId) -> Result<Vec<OutboxMessage>, AppendError>;

    /// Lease up to `limit` due messages for one tenant. Pending messages with
    /// `available_at <= now` and expired leases are eligible. A successful
    /// claim increments `attempt_count`, sets the consumer id and moves
    /// `available_at` to `lease_until` (the lease expiry).
    fn claim_outbox(
        &self,
        tenant: &TenantId,
        consumer_id: &str,
        limit: usize,
        now: &str,
        lease_until: &str,
    ) -> Result<Vec<OutboxMessage>, AppendError>;

    /// Acknowledge successful delivery. Returns false if another consumer
    /// owns the lease (stale ack) or the message is unknown.
    fn ack_outbox(
        &self,
        tenant: &TenantId,
        message_id: &EventId,
        consumer_id: &str,
        _at: &str,
    ) -> Result<bool, AppendError>;

    /// Release a failed delivery back to pending for retry at `retry_at`.
    /// Returns false when the caller no longer owns the lease.
    fn fail_outbox(
        &self,
        tenant: &TenantId,
        message_id: &EventId,
        consumer_id: &str,
        retry_at: &str,
    ) -> Result<bool, AppendError>;

    /// Recorded command processing result (accepted or rejected). A storage
    /// failure is an error, distinct from `Ok(None)` (unknown command).
    fn command_record(
        &self,
        tenant: &TenantId,
        command_id: &CommandId,
    ) -> Result<Option<AppendReceipt>, AppendError>;

    /// Canonical decision evidence JSON bytes stored with the command.
    fn decision_evidence(
        &self,
        tenant: &TenantId,
        command_id: &CommandId,
    ) -> Result<Option<Vec<u8>>, AppendError>;

    fn resource_state(&self, resource_id: &str) -> Result<Option<ResourceState>, AppendError>;

    fn resource_states(&self) -> Result<Vec<ResourceState>, AppendError>;
}

/// Deterministic digest of a store migration snapshot, used to verify that a
/// target store matches the source exactly and to make re-runs idempotent.
pub fn migration_digest(data: &StoreMigrationData) -> Result<Hash256, AppendError> {
    let bytes = serde_json::to_vec(data).map_err(|e| AppendError::Other(e.to_string()))?;
    Ok(agentrsi_crypto::sha256(&bytes))
}

#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum StoreInitError {
    #[error("lock poisoned")]
    Poisoned,
}

#[derive(Default)]
struct StoreInner {
    // Streams and heads are keyed by the composite (tenant, stream_id)
    // namespace; audit bytes are keyed by (tenant, audit_id).
    streams: BTreeMap<(TenantId, StreamId), Vec<EventEnvelope>>,
    heads: BTreeMap<(TenantId, StreamId), StreamHead>,
    commands: HashMap<(TenantId, CommandId), AppendReceipt>,
    decision_evidence: HashMap<(TenantId, CommandId), Vec<u8>>,
    audit: Vec<(TenantId, AuditRecord)>,
    audit_bytes: HashMap<(TenantId, String), Vec<u8>>,
    outbox: Vec<OutboxMessage>,
    outbox_bytes: HashMap<(TenantId, String), Vec<u8>>,
    outbox_delivery: HashMap<(TenantId, String), OutboxDelivery>,
    resources: BTreeMap<String, ResourceState>,
}

#[derive(Clone, Debug)]
enum OutboxDelivery {
    Pending {
        available_at: String,
        attempts: u64,
    },
    Claimed {
        consumer_id: String,
        lease_until: String,
        attempts: u64,
    },
    Published,
}

#[derive(Clone, Default)]
pub struct InMemoryEventStore {
    inner: Arc<RwLock<StoreInner>>,
}

impl InMemoryEventStore {
    pub fn new() -> Self {
        Self::default()
    }

    /// Number of events currently stored for `(tenant, stream_id)` (test helper).
    pub fn stream_len(&self, tenant: &TenantId, stream_id: &StreamId) -> usize {
        self.inner
            .read()
            .map(|inner| {
                inner
                    .streams
                    .get(&(tenant.clone(), stream_id.clone()))
                    .map_or(0, Vec::len)
            })
            .unwrap_or(0)
    }

    /// Look up a previously committed command for idempotent retries.
    pub fn command_receipt(&self, command_id: &CommandId) -> Option<(Hash256, AppendReceipt)> {
        self.inner.read().ok().and_then(|inner| {
            inner
                .commands
                .values()
                .find(|r| &r.command_id == command_id)
                .map(|r| (r.request_hash, r.clone()))
        })
    }
}

fn check_unique<K: Eq + std::hash::Hash>(
    bytes: &HashMap<K, Vec<u8>>,
    key: &K,
    id: &str,
    new_bytes: &[u8],
) -> Result<bool, AppendError> {
    match bytes.get(key) {
        None => Ok(true),
        Some(existing) if existing.as_slice() == new_bytes => Ok(false),
        Some(_) => Err(AppendError::Conflict(format!(
            "record id {id} already exists with different content"
        ))),
    }
}

fn validate_request(inner: &StoreInner, request: &AppendRequest) -> Result<(), AppendError> {
    if request.tenant.as_str().trim().is_empty() {
        return Err(AppendError::Other("tenant must not be empty".into()));
    }
    if request.decision_hash == Hash256::ZERO {
        return Err(AppendError::Other(
            "decision hash must be a real non-zero commitment".into(),
        ));
    }
    if request.decision_evidence.is_none() {
        return Err(AppendError::Other(
            "decision evidence is required for every command record".into(),
        ));
    }
    match request.outcome {
        CommandOutcome::Accepted => {
            if request.rejection.is_some() {
                return Err(AppendError::Other(
                    "accepted command must not carry a rejection".into(),
                ));
            }
        }
        CommandOutcome::Rejected => {
            if request.rejection.is_none()
                || !request.events.is_empty()
                || !request.outbox.is_empty()
            {
                return Err(AppendError::Other(
                    "rejected command must carry a rejection and no events/outbox".into(),
                ));
            }
        }
    }

    let stream_key = (request.tenant.clone(), request.stream_id.clone());
    let existing_head = inner.heads.get(&stream_key);
    let current_version = existing_head.map_or(StreamVersion::ZERO, |h| h.version);
    if current_version != request.expected_version {
        return Err(AppendError::VersionConflict {
            expected: request.expected_version,
            actual: current_version,
        });
    }
    let mut expected_version = current_version;
    let mut expected_prev_hash = existing_head.map_or(Hash256::ZERO, |h| h.head_hash);
    let mut expected_prev_id = if current_version == StreamVersion::ZERO {
        None
    } else {
        inner
            .streams
            .get(&stream_key)
            .and_then(|events| events.last())
            .map(|e| e.content.event_id.clone())
    };

    for event in &request.events {
        if event.content.schema_version != agentrsi_types::SchemaVersion::V2 {
            return Err(AppendError::UnsupportedSchema);
        }
        if event.content.stream_id != request.stream_id {
            return Err(AppendError::InvalidChain);
        }
        if event.content.event_type != event.content.payload.event_type() {
            return Err(AppendError::InvalidChain);
        }
        if event.content.tenant != request.tenant {
            return Err(AppendError::InvalidChain);
        }
        if event.content.command_id != request.command_id {
            return Err(AppendError::InvalidChain);
        }
        verify_event_hash(event).map_err(|_| AppendError::InvalidChain)?;
        let next_version = expected_version.next();
        if event.stream_version() != next_version {
            return Err(AppendError::InvalidChain);
        }
        if matches!(event.content.payload, EventPayload::TaskCreated(_))
            && next_version != StreamVersion(1)
        {
            return Err(AppendError::InvalidChain);
        }
        if expected_version == StreamVersion::ZERO {
            // Genesis event must not claim a predecessor.
            if event.content.previous_hash.is_some() || event.content.previous_event_id.is_some() {
                return Err(AppendError::InvalidChain);
            }
        } else {
            if event.content.previous_hash != Some(expected_prev_hash) {
                return Err(AppendError::InvalidChain);
            }
            if event.content.previous_event_id != expected_prev_id {
                return Err(AppendError::InvalidChain);
            }
        }
        expected_prev_hash = event.hash;
        expected_prev_id = Some(event.content.event_id.clone());
        expected_version = next_version;
    }

    let mut pending_audit: HashMap<String, Vec<u8>> = HashMap::new();
    for record in &request.audit_records {
        if record.stream_id != request.stream_id {
            return Err(AppendError::InvalidChain);
        }
        let bytes = serde_json::to_vec(record).map_err(|e| AppendError::Other(e.to_string()))?;
        let id = record.audit_id.to_string();
        let audit_key = (request.tenant.clone(), id.clone());
        check_unique(&inner.audit_bytes, &audit_key, id.as_str(), &bytes)?;
        if let Some(pending) = pending_audit.get(&id) {
            if pending != &bytes {
                return Err(AppendError::Conflict(format!(
                    "duplicate audit id {id} in request with different content"
                )));
            }
        } else {
            pending_audit.insert(id, bytes);
        }
    }
    let mut pending_outbox: HashMap<String, Vec<u8>> = HashMap::new();
    for message in &request.outbox {
        if message.tenant != request.tenant {
            return Err(AppendError::InvalidChain);
        }
        if message.stream_id != request.stream_id {
            return Err(AppendError::InvalidChain);
        }
        let bytes = serde_json::to_vec(message).map_err(|e| AppendError::Other(e.to_string()))?;
        let id = message.message_id.to_string();
        let key = (request.tenant.clone(), id.clone());
        check_unique(&inner.outbox_bytes, &key, id.as_str(), &bytes)?;
        if let Some(pending) = pending_outbox.get(&id) {
            if pending != &bytes {
                return Err(AppendError::Conflict(format!(
                    "duplicate outbox message id {id} in request with different content"
                )));
            }
        } else {
            pending_outbox.insert(id, bytes);
        }
    }
    for update in &request.resource_updates {
        match inner.resources.get(&update.resource_id) {
            Some(current) if update.version < current.version => {
                return Err(AppendError::Conflict(format!(
                    "stale resource state for {}: {} < {}",
                    update.resource_id, update.version, current.version
                )))
            }
            Some(current)
                if update.version == current.version
                    && (update.holder != current.holder || update.task_id != current.task_id) =>
            {
                return Err(AppendError::Conflict(format!(
                    "resource state collision for {} at version {}",
                    update.resource_id, update.version
                )))
            }
            _ => {}
        }
    }
    Ok(())
}

impl EventStore for InMemoryEventStore {
    fn read_stream(
        &self,
        tenant: &TenantId,
        stream_id: &StreamId,
        from: StreamVersion,
        limit: usize,
    ) -> Result<Vec<EventEnvelope>, AppendError> {
        let inner = self
            .inner
            .read()
            .map_err(|_| AppendError::StorageUnavailable)?;
        let Some(events) = inner.streams.get(&(tenant.clone(), stream_id.clone())) else {
            return Ok(Vec::new());
        };
        Ok(events
            .iter()
            .filter(|e| e.stream_version() >= from)
            .take(limit)
            .cloned()
            .collect())
    }

    fn head(
        &self,
        tenant: &TenantId,
        stream_id: &StreamId,
    ) -> Result<Option<StreamHead>, AppendError> {
        let inner = self
            .inner
            .read()
            .map_err(|_| AppendError::StorageUnavailable)?;
        Ok(inner
            .heads
            .get(&(tenant.clone(), stream_id.clone()))
            .cloned())
    }

    fn append(&self, request: AppendRequest) -> Result<AppendReceipt, AppendError> {
        let mut inner = self
            .inner
            .write()
            .map_err(|_| AppendError::StorageUnavailable)?;

        // 1. Command idempotency: tenant-scoped + full fingerprint.
        if let Some(existing) = inner
            .commands
            .get(&(request.tenant.clone(), request.command_id.clone()))
        {
            if existing.request_hash == request.request_hash
                && existing.stream_id == request.stream_id
                && existing.actor == request.actor
                && existing.tenant == request.tenant
                && existing.policy_ref == request.policy_ref
            {
                let mut replay = existing.clone();
                replay.replay_from_cache = true;
                return Ok(replay);
            }
            return Err(AppendError::DuplicateCommandDifferentPayload);
        }

        // 2. Validate entire request before mutating anything.
        validate_request(&inner, &request)?;

        let first_version = request
            .events
            .first()
            .map(|e| e.stream_version())
            .unwrap_or(StreamVersion::ZERO);
        let last_version = request
            .events
            .last()
            .map(|e| e.stream_version())
            .unwrap_or(request.expected_version);
        let final_version = last_version;
        let stream_key = (request.tenant.clone(), request.stream_id.clone());
        let head_hash = if let Some(last) = request.events.last() {
            last.hash
        } else {
            inner
                .heads
                .get(&stream_key)
                .map_or(Hash256::ZERO, |h| h.head_hash)
        };

        // 3. Atomic commit.
        let bytes = serde_json::to_vec(&request.decision_evidence)
            .map_err(|e| AppendError::Other(e.to_string()))?;
        if !request.events.is_empty() {
            let events = inner.streams.entry(stream_key.clone()).or_default();
            events.extend(request.events.iter().cloned());
            inner.heads.insert(
                stream_key,
                StreamHead {
                    stream_id: request.stream_id.clone(),
                    version: final_version,
                    head_hash,
                },
            );
        }
        for record in &request.audit_records {
            let bytes =
                serde_json::to_vec(record).map_err(|e| AppendError::Other(e.to_string()))?;
            let key = (request.tenant.clone(), record.audit_id.to_string());
            let inserted = match inner.audit_bytes.entry(key) {
                std::collections::hash_map::Entry::Vacant(entry) => {
                    entry.insert(bytes);
                    true
                }
                std::collections::hash_map::Entry::Occupied(_) => false,
            };
            if inserted {
                inner.audit.push((request.tenant.clone(), record.clone()));
            }
        }
        for message in &request.outbox {
            let bytes =
                serde_json::to_vec(message).map_err(|e| AppendError::Other(e.to_string()))?;
            let id = message.message_id.to_string();
            let key = (request.tenant.clone(), id.clone());
            let inserted = match inner.outbox_bytes.entry(key.clone()) {
                std::collections::hash_map::Entry::Vacant(entry) => {
                    entry.insert(bytes);
                    true
                }
                std::collections::hash_map::Entry::Occupied(_) => false,
            };
            if inserted {
                inner.outbox_delivery.insert(
                    key,
                    OutboxDelivery::Pending {
                        available_at: request.recorded_at.clone(),
                        attempts: 0,
                    },
                );
                inner.outbox.push(message.clone());
            }
        }
        for update in &request.resource_updates {
            inner
                .resources
                .insert(update.resource_id.clone(), update.clone());
        }

        let receipt = AppendReceipt {
            stream_id: request.stream_id.clone(),
            version: final_version,
            head_hash,
            command_id: request.command_id.clone(),
            replay_from_cache: false,
            tenant: request.tenant.clone(),
            actor: request.actor.clone(),
            request_hash: request.request_hash,
            policy_ref: request.policy_ref.clone(),
            outcome: request.outcome,
            decision_hash: request.decision_hash,
            rejection: request.rejection.clone(),
            event_range: if request.events.is_empty() {
                None
            } else {
                Some((first_version, last_version))
            },
            recorded_at: request.recorded_at.clone(),
        };
        inner.commands.insert(
            (request.tenant.clone(), request.command_id.clone()),
            receipt.clone(),
        );
        inner
            .decision_evidence
            .insert((request.tenant.clone(), request.command_id.clone()), bytes);
        Ok(receipt)
    }

    fn audit_records(&self) -> Result<Vec<AuditRecord>, AppendError> {
        let inner = self
            .inner
            .read()
            .map_err(|_| AppendError::StorageUnavailable)?;
        Ok(inner
            .audit
            .iter()
            .map(|(_, record)| record.clone())
            .collect())
    }

    fn audit_records_for(&self, tenant: &TenantId) -> Result<Vec<AuditRecord>, AppendError> {
        let inner = self
            .inner
            .read()
            .map_err(|_| AppendError::StorageUnavailable)?;
        Ok(inner
            .audit
            .iter()
            .filter(|(owner, _)| owner == tenant)
            .map(|(_, record)| record.clone())
            .collect())
    }

    fn outbox(&self) -> Result<Vec<OutboxMessage>, AppendError> {
        let inner = self
            .inner
            .read()
            .map_err(|_| AppendError::StorageUnavailable)?;
        Ok(inner.outbox.clone())
    }

    fn outbox_for(&self, tenant: &TenantId) -> Result<Vec<OutboxMessage>, AppendError> {
        let inner = self
            .inner
            .read()
            .map_err(|_| AppendError::StorageUnavailable)?;
        Ok(inner
            .outbox
            .iter()
            .filter(|message| &message.tenant == tenant)
            .cloned()
            .collect())
    }

    fn claim_outbox(
        &self,
        tenant: &TenantId,
        consumer_id: &str,
        limit: usize,
        now: &str,
        lease_until: &str,
    ) -> Result<Vec<OutboxMessage>, AppendError> {
        let mut inner = self
            .inner
            .write()
            .map_err(|_| AppendError::StorageUnavailable)?;
        if limit == 0 {
            return Ok(Vec::new());
        }
        let messages = inner.outbox.clone();
        let mut claimed = Vec::new();
        for message in messages {
            if &message.tenant != tenant {
                continue;
            }
            let key = (tenant.clone(), message.message_id.to_string());
            let (eligible, attempts) = match inner.outbox_delivery.get(&key) {
                Some(OutboxDelivery::Pending {
                    available_at,
                    attempts,
                }) if available_at.as_str() <= now => (true, *attempts),
                Some(OutboxDelivery::Claimed {
                    lease_until: until,
                    attempts,
                    ..
                }) if until.as_str() <= now => (true, *attempts),
                _ => (false, 0),
            };
            if !eligible {
                continue;
            }
            inner.outbox_delivery.insert(
                key,
                OutboxDelivery::Claimed {
                    consumer_id: consumer_id.to_string(),
                    lease_until: lease_until.to_string(),
                    attempts: attempts + 1,
                },
            );
            claimed.push(message);
            if claimed.len() >= limit {
                break;
            }
        }
        Ok(claimed)
    }

    fn ack_outbox(
        &self,
        tenant: &TenantId,
        message_id: &EventId,
        consumer_id: &str,
        _at: &str,
    ) -> Result<bool, AppendError> {
        let mut inner = self
            .inner
            .write()
            .map_err(|_| AppendError::StorageUnavailable)?;
        let key = (tenant.clone(), message_id.to_string());
        match inner.outbox_delivery.get_mut(&key) {
            Some(OutboxDelivery::Published) => Ok(true),
            Some(state @ OutboxDelivery::Claimed { .. }) => {
                let owned = matches!(
                    state,
                    OutboxDelivery::Claimed { consumer_id: owner, .. } if owner == consumer_id
                );
                if !owned {
                    return Ok(false);
                }
                *state = OutboxDelivery::Published;
                Ok(true)
            }
            _ => Ok(false),
        }
    }

    fn fail_outbox(
        &self,
        tenant: &TenantId,
        message_id: &EventId,
        consumer_id: &str,
        retry_at: &str,
    ) -> Result<bool, AppendError> {
        let mut inner = self
            .inner
            .write()
            .map_err(|_| AppendError::StorageUnavailable)?;
        let key = (tenant.clone(), message_id.to_string());
        match inner.outbox_delivery.get_mut(&key) {
            Some(state @ OutboxDelivery::Claimed { .. }) => {
                let attempts = match state {
                    OutboxDelivery::Claimed {
                        consumer_id: owner,
                        attempts,
                        ..
                    } if owner == consumer_id => *attempts,
                    _ => return Ok(false),
                };
                *state = OutboxDelivery::Pending {
                    available_at: retry_at.to_string(),
                    attempts,
                };
                Ok(true)
            }
            _ => Ok(false),
        }
    }

    fn command_record(
        &self,
        tenant: &TenantId,
        command_id: &CommandId,
    ) -> Result<Option<AppendReceipt>, AppendError> {
        let inner = self
            .inner
            .read()
            .map_err(|_| AppendError::StorageUnavailable)?;
        Ok(inner
            .commands
            .get(&(tenant.clone(), command_id.clone()))
            .cloned())
    }

    fn decision_evidence(
        &self,
        tenant: &TenantId,
        command_id: &CommandId,
    ) -> Result<Option<Vec<u8>>, AppendError> {
        let inner = self
            .inner
            .read()
            .map_err(|_| AppendError::StorageUnavailable)?;
        Ok(inner
            .decision_evidence
            .get(&(tenant.clone(), command_id.clone()))
            .cloned())
    }

    fn resource_state(&self, resource_id: &str) -> Result<Option<ResourceState>, AppendError> {
        let inner = self
            .inner
            .read()
            .map_err(|_| AppendError::StorageUnavailable)?;
        Ok(inner.resources.get(resource_id).cloned())
    }

    fn resource_states(&self) -> Result<Vec<ResourceState>, AppendError> {
        let inner = self
            .inner
            .read()
            .map_err(|_| AppendError::StorageUnavailable)?;
        Ok(inner.resources.values().cloned().collect())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use agentrsi_types::*;

    fn envelope(
        stream: &StreamId,
        version: u64,
        cmd: &str,
        prev: Option<(EventId, Hash256)>,
    ) -> EventEnvelope {
        let (previous_event_id, previous_hash) = match prev {
            Some((id, hash)) => (Some(id), Some(hash)),
            None => (None, None),
        };
        let content = EventContent {
            schema_version: SchemaVersion::V2,
            stream_id: stream.clone(),
            stream_version: StreamVersion(version),
            event_id: EventId::from_verified(format!("evt-{}-{version}", stream)),
            event_type: "task.created".into(),
            actor: ActorId::from_verified("planner"),
            tenant: TenantId::from_verified("research"),
            recorded_at: "2026-01-01T00:00:00Z".into(),
            correlation_id: CorrelationId::from_verified("corr-1"),
            causation_id: None,
            command_id: CommandId::from_verified(cmd),
            policy_ref: None,
            previous_event_id,
            previous_hash,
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

    fn request(stream: &StreamId, cmd: &str, hash: [u8; 32]) -> AppendRequest {
        let cmd_id = CommandId::from_verified(format!("cmd-{cmd}"));
        AppendRequest {
            stream_id: stream.clone(),
            expected_version: StreamVersion::ZERO,
            command_id: cmd_id,
            request_hash: Hash256::from_bytes(hash),
            events: vec![envelope(stream, 1, &format!("cmd-{cmd}"), None)],
            audit_records: vec![],
            outbox: vec![],
            tenant: TenantId::from_verified("research"),
            actor: ActorId::from_verified("planner"),
            policy_ref: None,
            outcome: CommandOutcome::Accepted,
            decision_hash: Hash256::from_bytes([9; 32]),
            rejection: None,
            recorded_at: "2026-01-01T00:00:00Z".into(),
            decision_evidence: Some(serde_json::json!({"outcome": "accepted"})),
            resource_updates: vec![],
        }
    }

    #[test]
    fn competing_appends_only_one_succeeds() {
        let store = InMemoryEventStore::new();
        let stream = StreamId::task("t1");
        let first = request(&stream, "1", [1; 32]);
        assert!(store.append(first).is_ok());
        let mut competing = request(&stream, "2", [2; 32]);
        competing.events[0] = envelope(
            &stream,
            2,
            "cmd-2",
            Some((
                EventId::from_verified(format!("evt-{stream}-1")),
                store
                    .head(&TenantId::from_verified("research"), &stream)
                    .unwrap()
                    .unwrap()
                    .head_hash,
            )),
        );
        // Needs a non-TaskCreated payload at v2; use a claimed event instead.
        competing.events[0].content.payload = EventPayload::TaskClaimed(TaskClaimedV1 {
            agent_did: "worker".into(),
            resource: None,
        });
        competing.events[0].content.event_type = "task.claimed".into();
        competing.events[0].hash =
            agentrsi_crypto::event_hash_v2(&competing.events[0].content).unwrap();
        assert!(matches!(
            store.append(competing),
            Err(AppendError::VersionConflict { .. })
        ));
    }

    #[test]
    fn duplicate_command_same_payload_is_idempotent() {
        let store = InMemoryEventStore::new();
        let stream = StreamId::task("t1");
        let request = request(&stream, "1", [1; 32]);
        let first = store.append(request.clone()).unwrap();
        let mut second = store.append(request).unwrap();
        assert!(second.replay_from_cache);
        second.replay_from_cache = false;
        assert_eq!(first, second);
        assert_eq!(
            store.stream_len(&TenantId::from_verified("research"), &stream),
            1
        );
        assert!(store
            .command_record(
                &TenantId::from_verified("research"),
                &CommandId::from_verified("cmd-1")
            )
            .unwrap()
            .is_some());
    }

    #[test]
    fn duplicate_command_different_payload_conflicts() {
        let store = InMemoryEventStore::new();
        let stream = StreamId::task("t1");
        store.append(request(&stream, "1", [1; 32])).unwrap();
        let different = request(&stream, "1", [2; 32]);
        assert_eq!(
            store.append(different),
            Err(AppendError::DuplicateCommandDifferentPayload)
        );
    }

    #[test]
    fn failed_append_leaves_no_partial_chain() {
        let store = InMemoryEventStore::new();
        let stream = StreamId::task("t1");
        store.append(request(&stream, "1", [1; 32])).unwrap();

        // Wrong predecessor hash must fail with no partial events.
        let mut bad_event = envelope(
            &stream,
            2,
            "cmd-2",
            Some((
                EventId::from_verified("wrong"),
                Hash256::from_bytes([9; 32]),
            )),
        );
        bad_event.content.payload = EventPayload::TaskClaimed(TaskClaimedV1 {
            agent_did: "worker".into(),
            resource: None,
        });
        bad_event.content.event_type = "task.claimed".into();
        bad_event.hash = agentrsi_crypto::event_hash_v2(&bad_event.content).unwrap();
        let mut bad = request(&stream, "2", [2; 32]);
        bad.expected_version = StreamVersion(1);
        bad.events = vec![bad_event];
        assert!(store.append(bad).is_err());
        assert_eq!(
            store.stream_len(&TenantId::from_verified("research"), &stream),
            1
        );
        assert_eq!(
            store
                .head(&TenantId::from_verified("research"), &stream)
                .unwrap()
                .unwrap()
                .version,
            StreamVersion(1)
        );

        let head = store
            .head(&TenantId::from_verified("research"), &stream)
            .unwrap()
            .unwrap();
        let last = store
            .read_stream(
                &TenantId::from_verified("research"),
                &stream,
                StreamVersion(1),
                1,
            )
            .unwrap();
        let prev_id = last.last().unwrap().content.event_id.clone();
        let mut good_event = envelope(&stream, 2, "cmd-2", Some((prev_id, head.head_hash)));
        good_event.content.payload = EventPayload::TaskClaimed(TaskClaimedV1 {
            agent_did: "worker".into(),
            resource: None,
        });
        good_event.content.event_type = "task.claimed".into();
        good_event.hash = agentrsi_crypto::event_hash_v2(&good_event.content).unwrap();
        let mut retry = request(&stream, "2", [3; 32]);
        retry.expected_version = StreamVersion(1);
        retry.events = vec![good_event];
        assert!(store.append(retry).is_ok());
        assert_eq!(
            store.stream_len(&TenantId::from_verified("research"), &stream),
            2
        );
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
                let request = request(&stream, &i.to_string(), [i as u8; 32]);
                store.append(request).is_ok()
            }));
        }
        let successes = handles
            .into_iter()
            .map(|h| h.join().unwrap())
            .filter(|ok| *ok)
            .count();
        assert_eq!(successes, 1);
        assert_eq!(
            store.stream_len(&TenantId::from_verified("research"), &stream),
            1
        );
    }
}
