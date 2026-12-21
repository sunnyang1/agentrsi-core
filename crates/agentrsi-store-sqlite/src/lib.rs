#![forbid(unsafe_code)]
//! SQLite persistence for the authoritative event kernel.
//!
//! Implements blueprint §11.1–11.2 and ADR-011: one IMMEDIATE transaction
//! atomically commits events, stream head, command receipt, decision
//! evidence, audit chain records, outbox rows and shared-resource state.
//! Unknown schemas, chain breaks, record-id collisions and stale resource
//! updates abort the whole transaction.

use std::path::Path;
use std::time::Duration;

use agentrsi_crypto::{sha256, verify_event_hash};
use agentrsi_store::EventStore;
use agentrsi_types::{
    AppendError, AppendReceipt, AppendRequest, AuditRecord, CommandId, CommandOutcome,
    EventEnvelope, EventId, EventPayload, Hash256, MigrationAuditRecord, MigrationCommand,
    MigrationDecisionEvidence, MigrationEvent, MigrationOutbox, MigrationPolicyRevision,
    MigrationResourceLock, MigrationSnapshot, MigrationStream, OutboxMessage, PolicyRef, Rejection,
    ResourceState, SchemaVersion, StoreMigrationData, StreamHead, StreamId, StreamVersion,
    TenantId,
};
use rusqlite::{params, Connection, OptionalExtension, Transaction, TransactionBehavior};
use thiserror::Error;

/// (version, state bytes, state hash, head event hash)
type SnapshotRow = (StreamVersion, Vec<u8>, Hash256, Hash256);
type LegacyOutboxRow = (
    String,
    String,
    i64,
    String,
    Vec<u8>,
    String,
    i64,
    String,
    Option<String>,
);

const AUDIT_RECORD_DOMAIN: &[u8] = b"AgentRSI/audit-record/v2\0";

#[derive(Debug, Error)]
pub enum SqliteStoreError {
    #[error("sqlite: {0}")]
    Sqlite(#[from] rusqlite::Error),
    #[error("io: {0}")]
    Io(#[from] std::io::Error),
}

pub struct SqliteEventStore {
    conn: std::sync::Mutex<Connection>,
}

impl SqliteEventStore {
    pub fn open(path: &Path) -> Result<Self, SqliteStoreError> {
        let conn = Connection::open(path)?;
        conn.busy_timeout(Duration::from_secs(5))?;
        conn.execute_batch("PRAGMA journal_mode=WAL; PRAGMA foreign_keys=ON;")?;
        let store = Self {
            conn: std::sync::Mutex::new(conn),
        };
        store.create_schema()?;
        Ok(store)
    }

    pub fn in_memory() -> Result<Self, SqliteStoreError> {
        let conn = Connection::open_in_memory()?;
        conn.busy_timeout(Duration::from_secs(5))?;
        conn.execute_batch("PRAGMA foreign_keys=ON;")?;
        let store = Self {
            conn: std::sync::Mutex::new(conn),
        };
        store.create_schema()?;
        Ok(store)
    }

    fn create_schema(&self) -> Result<(), SqliteStoreError> {
        const SCHEMA_SQL: &str = r#"
            CREATE TABLE IF NOT EXISTS streams (
                tenant_id TEXT NOT NULL,
                stream_id TEXT NOT NULL,
                stream_type TEXT NOT NULL,
                current_version INTEGER NOT NULL,
                head_hash TEXT NOT NULL,
                PRIMARY KEY (tenant_id, stream_id)
            );
            CREATE TABLE IF NOT EXISTS events (
                tenant_id TEXT NOT NULL,
                stream_id TEXT NOT NULL,
                stream_version INTEGER NOT NULL,
                event_id TEXT NOT NULL,
                event_type TEXT NOT NULL,
                schema_version INTEGER NOT NULL,
                actor TEXT NOT NULL,
                recorded_at TEXT NOT NULL,
                command_id TEXT NOT NULL,
                policy_hash TEXT NOT NULL,
                previous_hash TEXT NOT NULL,
                content_bytes BLOB NOT NULL,
                envelope_bytes BLOB NOT NULL,
                event_hash TEXT NOT NULL,
                PRIMARY KEY (tenant_id, stream_id, stream_version),
                UNIQUE (tenant_id, event_id)
            );
            CREATE TABLE IF NOT EXISTS commands (
                tenant_id TEXT NOT NULL,
                command_id TEXT NOT NULL,
                stream_id TEXT NOT NULL,
                actor TEXT NOT NULL,
                request_hash TEXT NOT NULL,
                policy_ref TEXT,
                outcome TEXT NOT NULL,
                decision_hash TEXT NOT NULL,
                rejection TEXT,
                event_from INTEGER,
                event_to INTEGER,
                result_version INTEGER NOT NULL,
                head_hash TEXT NOT NULL,
                recorded_at TEXT NOT NULL,
                PRIMARY KEY (tenant_id, command_id)
            );
            CREATE TABLE IF NOT EXISTS decision_evidence (
                tenant_id TEXT NOT NULL,
                command_id TEXT NOT NULL,
                stream_id TEXT NOT NULL,
                decision_hash TEXT NOT NULL,
                evidence_bytes BLOB NOT NULL,
                recorded_at TEXT NOT NULL,
                PRIMARY KEY (tenant_id, command_id)
            );
            CREATE TABLE IF NOT EXISTS audit_records (
                tenant_id TEXT NOT NULL,
                audit_id TEXT NOT NULL,
                stream_id TEXT NOT NULL,
                engine_id TEXT NOT NULL,
                sequence INTEGER NOT NULL,
                decision_hash TEXT NOT NULL,
                command_hash TEXT NOT NULL,
                policy_hash TEXT NOT NULL,
                record_bytes BLOB NOT NULL,
                record_hash TEXT NOT NULL,
                previous_hash TEXT NOT NULL,
                recorded_at TEXT NOT NULL,
                PRIMARY KEY (tenant_id, audit_id),
                UNIQUE (tenant_id, stream_id, sequence)
            );
            CREATE TABLE IF NOT EXISTS outbox (
                tenant_id TEXT NOT NULL,
                message_id TEXT NOT NULL,
                stream_id TEXT NOT NULL,
                stream_version INTEGER NOT NULL,
                destination TEXT NOT NULL,
                payload_bytes BLOB NOT NULL,
                status TEXT NOT NULL,
                attempt_count INTEGER NOT NULL,
                available_at TEXT NOT NULL,
                claimed_by TEXT,
                published_at TEXT,
                PRIMARY KEY (tenant_id, message_id)
            );
            CREATE TABLE IF NOT EXISTS resource_locks (
                resource_id TEXT PRIMARY KEY,
                holder TEXT,
                task_id TEXT,
                version INTEGER NOT NULL,
                head_hash TEXT NOT NULL,
                contention_count INTEGER NOT NULL
            );
            CREATE TABLE IF NOT EXISTS snapshots (
                tenant_id TEXT NOT NULL,
                stream_id TEXT NOT NULL,
                stream_version INTEGER NOT NULL,
                state_schema_version INTEGER NOT NULL,
                state_bytes BLOB NOT NULL,
                state_hash TEXT NOT NULL,
                head_event_hash TEXT NOT NULL,
                policy_interpreter_version TEXT NOT NULL,
                PRIMARY KEY (tenant_id, stream_id, stream_version)
            );
            CREATE TABLE IF NOT EXISTS policy_revisions (
                policy_id TEXT NOT NULL,
                version INTEGER NOT NULL,
                content_hash TEXT NOT NULL,
                ruleset_hash TEXT NOT NULL,
                canonical_bytes BLOB NOT NULL,
                approval_context TEXT NOT NULL,
                PRIMARY KEY (policy_id, version)
            );
            "#;
        let mut conn = self
            .conn
            .lock()
            .map_err(|_| SqliteStoreError::Io(std::io::Error::other("lock poisoned")))?;
        // Schema v1 keyed streams/events/audit rows by stream_id (or audit_id)
        // alone. Detect it by streams having a non-PK tenant_id column and
        // migrate all rows into the composite (tenant_id, ...) namespace.
        let legacy_v1 = conn
            .prepare("PRAGMA table_info(streams)")?
            .query_map([], |row| {
                Ok((row.get::<_, String>(1)?, row.get::<_, i64>(5)?))
            })?
            .filter_map(Result::ok)
            .any(|(name, pk)| name == "tenant_id" && pk == 0);
        let legacy_outbox = {
            let mut stmt = conn.prepare("PRAGMA table_info(outbox)")?;
            let mut rows = stmt.query([])?;
            let mut has_table = false;
            let mut has_tenant = false;
            while let Some(row) = rows.next()? {
                has_table = true;
                if row.get::<_, String>(1)? == "tenant_id" {
                    has_tenant = true;
                }
            }
            has_table && !has_tenant
        };
        let tx = conn.transaction()?;
        if legacy_v1 {
            tx.execute_batch(
                "ALTER TABLE streams RENAME TO streams_legacy_v1;
                 ALTER TABLE events RENAME TO events_legacy_v1;
                 ALTER TABLE audit_records RENAME TO audit_records_legacy_v1;
                 ALTER TABLE snapshots RENAME TO snapshots_legacy_v1;",
            )?;
        }
        if legacy_outbox {
            tx.execute_batch("ALTER TABLE outbox RENAME TO outbox_legacy_v2;")?;
        }
        tx.execute_batch(SCHEMA_SQL)?;
        if legacy_v1 {
            tx.execute_batch(
                "INSERT INTO streams (tenant_id, stream_id, stream_type, current_version, head_hash)
                 SELECT tenant_id, stream_id, stream_type, current_version, head_hash FROM streams_legacy_v1;
                 INSERT INTO events (tenant_id, stream_id, stream_version, event_id, event_type, schema_version, actor, recorded_at, command_id, policy_hash, previous_hash, content_bytes, envelope_bytes, event_hash)
                 SELECT s.tenant_id, e.stream_id, e.stream_version, e.event_id, e.event_type, e.schema_version, e.actor, e.recorded_at, e.command_id, e.policy_hash, e.previous_hash, e.content_bytes, e.envelope_bytes, e.event_hash
                 FROM events_legacy_v1 e JOIN streams_legacy_v1 s ON s.stream_id = e.stream_id;
                 INSERT INTO audit_records (tenant_id, audit_id, stream_id, engine_id, sequence, decision_hash, command_hash, policy_hash, record_bytes, record_hash, previous_hash, recorded_at)
                 SELECT COALESCE(s.tenant_id, ''), a.audit_id, a.stream_id, a.engine_id, a.sequence, a.decision_hash, a.command_hash, a.policy_hash, a.record_bytes, a.record_hash, a.previous_hash, a.recorded_at
                 FROM audit_records_legacy_v1 a LEFT JOIN streams_legacy_v1 s ON s.stream_id = a.stream_id;
                 INSERT INTO snapshots (tenant_id, stream_id, stream_version, state_schema_version, state_bytes, state_hash, head_event_hash, policy_interpreter_version)
                 SELECT COALESCE(s.tenant_id, ''), sn.stream_id, sn.stream_version, sn.state_schema_version, sn.state_bytes, sn.state_hash, sn.head_event_hash, sn.policy_interpreter_version
                 FROM snapshots_legacy_v1 sn LEFT JOIN streams_legacy_v1 s ON s.stream_id = sn.stream_id;
                 DROP TABLE events_legacy_v1;
                 DROP TABLE audit_records_legacy_v1;
                 DROP TABLE snapshots_legacy_v1;
                 DROP TABLE streams_legacy_v1;",
            )?;
        }
        if legacy_outbox {
            let rows: Vec<LegacyOutboxRow> = {
                let mut stmt = tx.prepare(
                    "SELECT message_id, stream_id, stream_version, destination, payload_bytes, status, attempt_count, available_at, published_at FROM outbox_legacy_v2 ORDER BY rowid",
                )?;
                let mapped = stmt.query_map([], |row| {
                    Ok((
                        row.get(0)?,
                        row.get(1)?,
                        row.get(2)?,
                        row.get(3)?,
                        row.get(4)?,
                        row.get(5)?,
                        row.get(6)?,
                        row.get(7)?,
                        row.get(8)?,
                    ))
                })?;
                mapped.collect::<Result<Vec<_>, _>>()?
            };
            for (
                message_id,
                stream_id,
                stream_version,
                destination,
                payload_bytes,
                status,
                attempt_count,
                available_at,
                published_at,
            ) in rows
            {
                let tenants: Vec<String> = {
                    let mut stmt = tx.prepare(
                        "SELECT DISTINCT tenant_id FROM streams WHERE stream_id = ?1 ORDER BY tenant_id",
                    )?;
                    let mapped = stmt.query_map(params![stream_id], |row| row.get(0))?;
                    mapped.collect::<Result<Vec<String>, _>>()?
                };
                // Legacy rows have no tenant column. Only accept an
                // unambiguous owner (one stream owner, or exactly one tenant
                // prefix in the runtime-generated message id); otherwise keep
                // the row under the empty tenant so no valid tenant can
                // claim it by accident.
                let tenant = if tenants.len() == 1 {
                    tenants[0].clone()
                } else {
                    let matches: Vec<&String> = tenants
                        .iter()
                        .filter(|tenant| message_id.starts_with(&format!("{tenant}:")))
                        .collect();
                    if matches.len() == 1 {
                        matches[0].clone()
                    } else {
                        String::new()
                    }
                };
                tx.execute(
                    "INSERT INTO outbox (tenant_id, message_id, stream_id, stream_version, destination, payload_bytes, status, attempt_count, available_at, claimed_by, published_at) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, NULL, ?10)",
                    params![
                        tenant,
                        message_id,
                        stream_id,
                        stream_version,
                        destination,
                        payload_bytes,
                        status,
                        attempt_count,
                        available_at,
                        published_at,
                    ],
                )?;
            }
            tx.execute_batch("DROP TABLE outbox_legacy_v2;")?;
        }
        tx.execute_batch("PRAGMA user_version = 3;")?;
        tx.commit()?;
        Ok(())
    }

    /// Number of outbox rows still pending (at-least-once publishing).
    pub fn pending_outbox_count(&self) -> Result<usize, SqliteStoreError> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| SqliteStoreError::Io(std::io::Error::other("lock poisoned")))?;
        let count: i64 = conn.query_row(
            "SELECT COUNT(*) FROM outbox WHERE status = 'pending'",
            [],
            |row| row.get(0),
        )?;
        Ok(count as usize)
    }

    /// Mark a message published at the supplied timestamp. Idempotent.
    pub fn mark_published(&self, message_id: &str, at: &str) -> Result<(), SqliteStoreError> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| SqliteStoreError::Io(std::io::Error::other("lock poisoned")))?;
        conn.execute(
            "UPDATE outbox SET status = 'published', published_at = COALESCE(published_at, ?1) WHERE message_id = ?2",
            params![at, message_id],
        )?;
        Ok(())
    }

    /// Persist a snapshot used only to accelerate replay (blueprint §10.3).
    #[allow(clippy::too_many_arguments)]
    pub fn save_snapshot(
        &self,
        tenant: &TenantId,
        stream_id: &StreamId,
        version: StreamVersion,
        state_schema_version: u32,
        state_bytes: &[u8],
        state_hash: Hash256,
        head_event_hash: Hash256,
        policy_interpreter_version: &str,
    ) -> Result<(), SqliteStoreError> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| SqliteStoreError::Io(std::io::Error::other("lock poisoned")))?;
        conn.execute(
            "INSERT OR REPLACE INTO snapshots (tenant_id, stream_id, stream_version, state_schema_version, state_bytes, state_hash, head_event_hash, policy_interpreter_version) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
            params![
                tenant.as_str(),
                stream_id.as_str(),
                version.0 as i64,
                state_schema_version as i64,
                state_bytes,
                state_hash.to_hex(),
                head_event_hash.to_hex(),
                policy_interpreter_version,
            ],
        )?;
        Ok(())
    }

    pub fn load_snapshot(
        &self,
        tenant: &TenantId,
        stream_id: &StreamId,
    ) -> Result<Option<SnapshotRow>, SqliteStoreError> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| SqliteStoreError::Io(std::io::Error::other("lock poisoned")))?;
        let row = conn
            .query_row(
                "SELECT stream_version, state_bytes, state_hash, head_event_hash FROM snapshots WHERE tenant_id = ?1 AND stream_id = ?2 ORDER BY stream_version DESC LIMIT 1",
                params![tenant.as_str(), stream_id.as_str()],
                |row| {
                    Ok((
                        row.get::<_, i64>(0)?,
                        row.get::<_, Vec<u8>>(1)?,
                        row.get::<_, String>(2)?,
                        row.get::<_, String>(3)?,
                    ))
                },
            )
            .optional()?;
        row.map(|(v, bytes, hash, head)| {
            let hash = Hash256::from_hex(&hash).map_err(|e| {
                SqliteStoreError::Io(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    format!("invalid snapshot state_hash: {e}"),
                ))
            })?;
            let head = Hash256::from_hex(&head).map_err(|e| {
                SqliteStoreError::Io(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    format!("invalid snapshot head_event_hash: {e}"),
                ))
            })?;
            Ok((StreamVersion(v as u64), bytes, hash, head))
        })
        .transpose()
    }
}

fn map_sqlite(e: rusqlite::Error) -> AppendError {
    match e {
        rusqlite::Error::SqliteFailure(ref err, _)
            if err.code == rusqlite::ErrorCode::ConstraintViolation =>
        {
            AppendError::Conflict("sqlite constraint violation".into())
        }
        _ => AppendError::StorageUnavailable,
    }
}

fn lookup_command(
    tx: &Transaction<'_>,
    tenant: &TenantId,
    command_id: &CommandId,
) -> Result<Option<AppendReceipt>, AppendError> {
    let row = tx
        .query_row(
            "SELECT stream_id, actor, request_hash, policy_ref, outcome, decision_hash, rejection, event_from, event_to, result_version, head_hash, recorded_at FROM commands WHERE tenant_id = ?1 AND command_id = ?2",
            params![tenant.as_str(), command_id.as_str()],
            |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, String>(2)?,
                    row.get::<_, Option<String>>(3)?,
                    row.get::<_, String>(4)?,
                    row.get::<_, String>(5)?,
                    row.get::<_, Option<String>>(6)?,
                    row.get::<_, Option<i64>>(7)?,
                    row.get::<_, Option<i64>>(8)?,
                    row.get::<_, i64>(9)?,
                    row.get::<_, String>(10)?,
                    row.get::<_, String>(11)?,
                ))
            },
        )
        .optional()
        .map_err(map_sqlite)?;
    let Some((
        stream_id,
        actor,
        request_hash,
        policy_ref,
        outcome,
        decision_hash,
        rejection,
        event_from,
        event_to,
        result_version,
        head_hash,
        recorded_at,
    )) = row
    else {
        return Ok(None);
    };
    let policy_ref: Option<PolicyRef> = policy_ref
        .as_deref()
        .map(serde_json::from_str)
        .transpose()
        .map_err(|e| AppendError::Other(e.to_string()))?;
    let rejection: Option<Rejection> = rejection
        .as_deref()
        .map(serde_json::from_str)
        .transpose()
        .map_err(|e| AppendError::Other(e.to_string()))?;
    let outcome = match outcome.as_str() {
        "accepted" => CommandOutcome::Accepted,
        "rejected" => CommandOutcome::Rejected,
        other => {
            return Err(AppendError::Other(format!(
                "unknown command outcome {other}"
            )))
        }
    };
    Ok(Some(AppendReceipt {
        stream_id: StreamId::from_verified(stream_id),
        version: StreamVersion(result_version as u64),
        head_hash: Hash256::from_hex(&head_hash).map_err(|_| AppendError::InvalidChain)?,
        command_id: command_id.clone(),
        replay_from_cache: false,
        tenant: tenant.clone(),
        actor: agentrsi_types::ActorId::from_verified(actor),
        request_hash: Hash256::from_hex(&request_hash).map_err(|_| AppendError::InvalidChain)?,
        policy_ref,
        outcome,
        decision_hash: Hash256::from_hex(&decision_hash).map_err(|_| AppendError::InvalidChain)?,
        rejection,
        event_range: match (event_from, event_to) {
            (Some(f), Some(t)) => Some((StreamVersion(f as u64), StreamVersion(t as u64))),
            _ => None,
        },
        recorded_at,
    }))
}

#[allow(clippy::too_many_arguments)]
fn record_matches(receipt: &AppendReceipt, request: &AppendRequest) -> bool {
    receipt.stream_id == request.stream_id
        && receipt.actor == request.actor
        && receipt.tenant == request.tenant
        && receipt.request_hash == request.request_hash
        && receipt.policy_ref == request.policy_ref
}

fn validate_request(tx: &Transaction<'_>, request: &AppendRequest) -> Result<(), AppendError> {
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

    let current: Option<(i64, String)> = tx
        .query_row(
            "SELECT current_version, head_hash FROM streams WHERE tenant_id = ?1 AND stream_id = ?2",
            params![request.tenant.as_str(), request.stream_id.as_str()],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .optional()
        .map_err(map_sqlite)?;
    let (current_version, head_hash) = match current {
        Some((v, h)) => (
            StreamVersion(v as u64),
            Hash256::from_hex(&h).map_err(|_| AppendError::InvalidChain)?,
        ),
        None => (StreamVersion::ZERO, Hash256::ZERO),
    };
    if current_version != request.expected_version {
        return Err(AppendError::VersionConflict {
            expected: request.expected_version,
            actual: current_version,
        });
    }
    let last_event_id: Option<agentrsi_types::EventId> = if current_version == StreamVersion::ZERO {
        None
    } else {
        tx.query_row(
            "SELECT event_id FROM events WHERE tenant_id = ?1 AND stream_id = ?2 AND stream_version = ?3",
            params![
                request.tenant.as_str(),
                request.stream_id.as_str(),
                current_version.0 as i64
            ],
            |row| row.get::<_, String>(0),
        )
        .optional()
        .map_err(map_sqlite)?
        .map(agentrsi_types::EventId::from_verified)
    };
    let mut expected_version = current_version;
    let mut expected_prev_hash = head_hash;
    let mut expected_prev_id = last_event_id;

    for event in &request.events {
        if event.content.schema_version != SchemaVersion::V2 {
            return Err(AppendError::UnsupportedSchema);
        }
        if event.content.stream_id != request.stream_id
            || event.content.event_type != event.content.payload.event_type()
            || event.content.command_id != request.command_id
        {
            return Err(AppendError::InvalidChain);
        }
        if event.content.tenant != request.tenant {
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
            if event.content.previous_hash.is_some() || event.content.previous_event_id.is_some() {
                return Err(AppendError::InvalidChain);
            }
        } else {
            if event.content.previous_hash != Some(expected_prev_hash)
                || event.content.previous_event_id != expected_prev_id
            {
                return Err(AppendError::InvalidChain);
            }
        }
        expected_prev_hash = event.hash;
        expected_prev_id = Some(event.content.event_id.clone());
        expected_version = next_version;
    }

    let mut pending_audit: std::collections::BTreeMap<String, Vec<u8>> =
        std::collections::BTreeMap::new();
    for record in &request.audit_records {
        if record.stream_id != request.stream_id {
            return Err(AppendError::InvalidChain);
        }
        let bytes = serde_json::to_vec(record).map_err(|e| AppendError::Other(e.to_string()))?;
        if let Some(existing) = tx
            .query_row(
                "SELECT record_bytes FROM audit_records WHERE tenant_id = ?1 AND audit_id = ?2",
                params![request.tenant.as_str(), record.audit_id.as_str()],
                |row| row.get::<_, Vec<u8>>(0),
            )
            .optional()
            .map_err(map_sqlite)?
        {
            if existing != bytes {
                return Err(AppendError::Conflict(format!(
                    "audit id {} already exists with different content",
                    record.audit_id
                )));
            }
        } else if let Some(pending) = pending_audit.get(record.audit_id.as_str()) {
            if pending != &bytes {
                return Err(AppendError::Conflict(format!(
                    "duplicate audit id {} in request with different content",
                    record.audit_id
                )));
            }
        } else {
            pending_audit.insert(record.audit_id.to_string(), bytes);
        }
    }

    let mut pending_outbox: std::collections::BTreeMap<String, Vec<u8>> =
        std::collections::BTreeMap::new();
    for message in &request.outbox {
        if message.tenant != request.tenant {
            return Err(AppendError::InvalidChain);
        }
        if message.stream_id != request.stream_id {
            return Err(AppendError::InvalidChain);
        }
        let canonical = serde_json::json!({
            "message_id": message.message_id.as_str(),
            "stream_id": message.stream_id.as_str(),
            "stream_version": message.stream_version.0,
            "destination": message.destination,
            "payload": message.payload,
        });
        let bytes =
            serde_json::to_vec(&canonical).map_err(|e| AppendError::Other(e.to_string()))?;
        if let Some(existing) = tx
            .query_row(
                "SELECT stream_id, stream_version, destination, payload_bytes FROM outbox WHERE tenant_id = ?1 AND message_id = ?2",
                params![request.tenant.as_str(), message.message_id.as_str()],
                |row| {
                    Ok((
                        row.get::<_, String>(0)?,
                        row.get::<_, i64>(1)?,
                        row.get::<_, String>(2)?,
                        row.get::<_, Vec<u8>>(3)?,
                    ))
                },
            )
            .optional()
            .map_err(map_sqlite)?
        {
            let (stream, version, destination, payload) = existing;
            let payload: serde_json::Value =
                serde_json::from_slice(&payload).map_err(|_| AppendError::InvalidChain)?;
            let same = stream == message.stream_id.as_str()
                && version as u64 == message.stream_version.0
                && destination == message.destination
                && payload == message.payload;
            if !same {
                return Err(AppendError::Conflict(format!(
                    "outbox message id {} already exists with different content",
                    message.message_id
                )));
            }
        } else if let Some(pending) = pending_outbox.get(message.message_id.as_str()) {
            if pending != &bytes {
                return Err(AppendError::Conflict(format!(
                    "duplicate outbox message id {} in request with different content",
                    message.message_id
                )));
            }
        } else {
            pending_outbox.insert(message.message_id.to_string(), bytes);
        }
    }

    for update in &request.resource_updates {
        let existing: Option<(i64, Option<String>, Option<String>)> = tx
            .query_row(
                "SELECT version, holder, task_id FROM resource_locks WHERE resource_id = ?1",
                params![update.resource_id],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
            )
            .optional()
            .map_err(map_sqlite)?;
        if let Some((version, holder, task_id)) = existing {
            let version = version as u64;
            if update.version.0 < version {
                return Err(AppendError::Conflict(format!(
                    "stale resource state for {}: {} < {}",
                    update.resource_id, update.version.0, version
                )));
            }
            if update.version.0 == version
                && (holder.as_deref() != update.holder.as_ref().map(|h| h.as_str())
                    || task_id.as_deref() != update.task_id.as_ref().map(|t| t.as_str()))
            {
                return Err(AppendError::Conflict(format!(
                    "resource state collision for {} at version {}",
                    update.resource_id, version
                )));
            }
        }
    }
    Ok(())
}

fn append_in_transaction(
    tx: &Transaction<'_>,
    request: &AppendRequest,
) -> Result<AppendReceipt, AppendError> {
    // 1. Idempotency lookup within the tenant namespace.
    if let Some(mut existing) = lookup_command(tx, &request.tenant, &request.command_id)? {
        if record_matches(&existing, request) {
            existing.replay_from_cache = true;
            return Ok(existing);
        }
        return Err(AppendError::DuplicateCommandDifferentPayload);
    }

    // 2. Validate every part of the request before writing.
    validate_request(tx, request)?;

    let current: Option<(i64, String)> = tx
        .query_row(
            "SELECT current_version, head_hash FROM streams WHERE tenant_id = ?1 AND stream_id = ?2",
            params![request.tenant.as_str(), request.stream_id.as_str()],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .optional()
        .map_err(map_sqlite)?;
    let current_head = current
        .as_ref()
        .map(|(_, h)| Hash256::from_hex(h).map_err(|_| AppendError::InvalidChain))
        .transpose()?
        .unwrap_or(Hash256::ZERO);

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
    let head_hash = request
        .events
        .last()
        .map(|e| e.hash)
        .unwrap_or(current_head);

    // 3. Stream row + events. Rejected commands (no events) must not
    //    create a stream row or move the head at all.
    if !request.events.is_empty() {
        let stream_type = request
            .stream_id
            .as_str()
            .split(':')
            .next()
            .unwrap_or("unknown");
        tx.execute(
            "INSERT OR IGNORE INTO streams (tenant_id, stream_id, stream_type, current_version, head_hash) VALUES (?1, ?2, ?3, 0, ?4)",
            params![
                request.tenant.as_str(),
                request.stream_id.as_str(),
                stream_type,
                Hash256::ZERO.to_hex()
            ],
        )
        .map_err(map_sqlite)?;
        for event in &request.events {
            let content_bytes = serde_json::to_vec(&event.content)
                .map_err(|_| AppendError::Other("serialize".into()))?;
            let envelope_bytes =
                serde_json::to_vec(event).map_err(|_| AppendError::Other("serialize".into()))?;
            let policy_hash = event
                .content
                .policy_ref
                .as_ref()
                .map(|p| p.content_hash.to_hex())
                .unwrap_or_default();
            tx.execute(
                "INSERT INTO events (tenant_id, stream_id, stream_version, event_id, event_type, schema_version, actor, recorded_at, command_id, policy_hash, previous_hash, content_bytes, envelope_bytes, event_hash) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14)",
                params![
                    request.tenant.as_str(),
                    request.stream_id.as_str(),
                    event.stream_version().0 as i64,
                    event.content.event_id.as_str(),
                    event.content.event_type,
                    event.content.schema_version.0 as i64,
                    event.content.actor.as_str(),
                    event.content.recorded_at,
                    event.content.command_id.as_str(),
                    policy_hash,
                    event.content.previous_hash.map(|h| h.to_hex()).unwrap_or_default(),
                    content_bytes,
                    envelope_bytes,
                    event.hash.to_hex(),
                ],
            )
            .map_err(map_sqlite)?;
        }
        tx.execute(
            "UPDATE streams SET current_version = ?1, head_hash = ?2 WHERE tenant_id = ?3 AND stream_id = ?4",
            params![
                last_version.0 as i64,
                head_hash.to_hex(),
                request.tenant.as_str(),
                request.stream_id.as_str()
            ],
        )
        .map_err(map_sqlite)?;
    }

    // 4. Audit records with per-stream sequence and record hash chain.
    for record in &request.audit_records {
        let bytes =
            serde_json::to_vec(record).map_err(|_| AppendError::Other("serialize".into()))?;
        let existing: Option<Vec<u8>> = tx
            .query_row(
                "SELECT record_bytes FROM audit_records WHERE tenant_id = ?1 AND audit_id = ?2",
                params![request.tenant.as_str(), record.audit_id.as_str()],
                |row| row.get(0),
            )
            .optional()
            .map_err(map_sqlite)?;
        if existing.is_some() {
            continue; // identical content was validated above
        }
        let last: Option<(i64, String)> = tx
            .query_row(
                "SELECT sequence, record_hash FROM audit_records WHERE tenant_id = ?1 AND stream_id = ?2 ORDER BY sequence DESC LIMIT 1",
                params![request.tenant.as_str(), request.stream_id.as_str()],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .optional()
            .map_err(map_sqlite)?;
        let (sequence, previous_hash) = match last {
            Some((seq, hash)) => (seq + 1, hash),
            None => (0, Hash256::ZERO.to_hex()),
        };
        let mut preimage = Vec::with_capacity(AUDIT_RECORD_DOMAIN.len() + bytes.len());
        preimage.extend_from_slice(AUDIT_RECORD_DOMAIN);
        preimage.extend_from_slice(&bytes);
        let record_hash = sha256(&preimage).to_hex();
        let policy_hash = record
            .policy_ref
            .as_ref()
            .map(|p| p.content_hash.to_hex())
            .unwrap_or_default();
        tx.execute(
            "INSERT INTO audit_records (tenant_id, audit_id, stream_id, engine_id, sequence, decision_hash, command_hash, policy_hash, record_bytes, record_hash, previous_hash, recorded_at) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12)",
            params![
                request.tenant.as_str(),
                record.audit_id.as_str(),
                request.stream_id.as_str(),
                record.engine_id,
                sequence,
                record.decision_hash.to_hex(),
                record.command_hash.to_hex(),
                policy_hash,
                bytes,
                record_hash,
                previous_hash,
                if record.recorded_at.trim().is_empty() {
                    request.recorded_at.as_str()
                } else {
                    record.recorded_at.as_str()
                },
            ],
        )
        .map_err(map_sqlite)?;
    }

    // 5. Outbox rows (collision checked above; identical ids skipped).
    for message in &request.outbox {
        let exists: Option<i64> = tx
            .query_row(
                "SELECT 1 FROM outbox WHERE tenant_id = ?1 AND message_id = ?2",
                params![request.tenant.as_str(), message.message_id.as_str()],
                |row| row.get(0),
            )
            .optional()
            .map_err(map_sqlite)?;
        if exists.is_some() {
            continue;
        }
        let payload = serde_json::to_vec(&message.payload)
            .map_err(|_| AppendError::Other("serialize".into()))?;
        tx.execute(
            "INSERT INTO outbox (tenant_id, message_id, stream_id, stream_version, destination, payload_bytes, status, attempt_count, available_at, claimed_by) VALUES (?1, ?2, ?3, ?4, ?5, ?6, 'pending', 0, ?7, NULL)",
            params![
                request.tenant.as_str(),
                message.message_id.as_str(),
                message.stream_id.as_str(),
                message.stream_version.0 as i64,
                message.destination,
                payload,
                request.recorded_at,
            ],
        )
        .map_err(map_sqlite)?;
    }

    // 6. Shared-resource state updates.
    for update in &request.resource_updates {
        let existing: Option<i64> = tx
            .query_row(
                "SELECT version FROM resource_locks WHERE resource_id = ?1",
                params![update.resource_id],
                |row| row.get(0),
            )
            .optional()
            .map_err(map_sqlite)?;
        if existing == Some(update.version.0 as i64) {
            continue;
        }
        tx.execute(
            "INSERT INTO resource_locks (resource_id, holder, task_id, version, head_hash, contention_count) VALUES (?1, ?2, ?3, ?4, ?5, ?6) ON CONFLICT(resource_id) DO UPDATE SET holder = excluded.holder, task_id = excluded.task_id, version = excluded.version, head_hash = excluded.head_hash, contention_count = excluded.contention_count",
            params![
                update.resource_id,
                update.holder.as_ref().map(|h| h.as_str()),
                update.task_id.as_ref().map(|t| t.as_str()),
                update.version.0 as i64,
                update.head_hash.to_hex(),
                update.contention_count as i64,
            ],
        )
        .map_err(map_sqlite)?;
    }

    // 7. Command record + real decision evidence.
    let policy_ref_json = request
        .policy_ref
        .as_ref()
        .map(serde_json::to_string)
        .transpose()
        .map_err(|e| AppendError::Other(e.to_string()))?;
    let rejection_json = request
        .rejection
        .as_ref()
        .map(serde_json::to_string)
        .transpose()
        .map_err(|e| AppendError::Other(e.to_string()))?;
    let (event_from, event_to) = if request.events.is_empty() {
        (None, None)
    } else {
        (Some(first_version.0 as i64), Some(last_version.0 as i64))
    };
    tx.execute(
        "INSERT INTO commands (tenant_id, command_id, stream_id, actor, request_hash, policy_ref, outcome, decision_hash, rejection, event_from, event_to, result_version, head_hash, recorded_at) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14)",
        params![
            request.tenant.as_str(),
            request.command_id.as_str(),
            request.stream_id.as_str(),
            request.actor.as_str(),
            request.request_hash.to_hex(),
            policy_ref_json,
            request.outcome.as_str(),
            request.decision_hash.to_hex(),
            rejection_json,
            event_from,
            event_to,
            last_version.0 as i64,
            head_hash.to_hex(),
            request.recorded_at.as_str(),
        ],
    )
    .map_err(map_sqlite)?;
    let evidence = request
        .decision_evidence
        .as_ref()
        .map(serde_json::to_vec)
        .transpose()
        .map_err(|e| AppendError::Other(e.to_string()))?
        .ok_or_else(|| AppendError::Other("decision evidence missing".into()))?;
    tx.execute(
        "INSERT INTO decision_evidence (tenant_id, command_id, stream_id, decision_hash, evidence_bytes, recorded_at) VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
        params![
            request.tenant.as_str(),
            request.command_id.as_str(),
            request.stream_id.as_str(),
            request.decision_hash.to_hex(),
            evidence,
            request.recorded_at.as_str(),
        ],
    )
    .map_err(map_sqlite)?;

    Ok(AppendReceipt {
        stream_id: request.stream_id.clone(),
        version: last_version,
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
    })
}

impl SqliteEventStore {
    /// Export a consistent, row-level snapshot of every kernel table for a
    /// SQLite -> PostgreSQL migration. Raw receipt/evidence/audit bytes and
    /// insertion order for audit/outbox rows are preserved.
    pub fn export_migration(&self) -> Result<StoreMigrationData, SqliteStoreError> {
        let mut conn = self
            .conn
            .lock()
            .map_err(|_| SqliteStoreError::Io(std::io::Error::other("lock poisoned")))?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Deferred)?;
        let streams = {
            let mut stmt = tx.prepare(
                "SELECT tenant_id, stream_id, stream_type, current_version, head_hash FROM streams ORDER BY tenant_id, stream_id",
            )?;
            let rows = stmt.query_map([], |row| {
                Ok(MigrationStream {
                    tenant_id: row.get(0)?,
                    stream_id: row.get(1)?,
                    stream_type: row.get(2)?,
                    current_version: row.get(3)?,
                    head_hash: row.get(4)?,
                })
            })?;
            rows.collect::<Result<Vec<_>, _>>()?
        };
        let events = {
            let mut stmt = tx.prepare(
                "SELECT tenant_id, stream_id, stream_version, event_id, event_type, schema_version, actor, recorded_at, command_id, policy_hash, previous_hash, content_bytes, envelope_bytes, event_hash FROM events ORDER BY tenant_id, stream_id, stream_version",
            )?;
            let rows = stmt.query_map([], |row| {
                Ok(MigrationEvent {
                    tenant_id: row.get(0)?,
                    stream_id: row.get(1)?,
                    stream_version: row.get(2)?,
                    event_id: row.get(3)?,
                    event_type: row.get(4)?,
                    schema_version: row.get(5)?,
                    actor: row.get(6)?,
                    recorded_at: row.get(7)?,
                    command_id: row.get(8)?,
                    policy_hash: row.get(9)?,
                    previous_hash: row.get(10)?,
                    content_bytes: row.get(11)?,
                    envelope_bytes: row.get(12)?,
                    event_hash: row.get(13)?,
                })
            })?;
            rows.collect::<Result<Vec<_>, _>>()?
        };
        let commands = {
            let mut stmt = tx.prepare(
                "SELECT tenant_id, command_id, stream_id, actor, request_hash, policy_ref, outcome, decision_hash, rejection, event_from, event_to, result_version, head_hash, recorded_at FROM commands ORDER BY tenant_id, command_id",
            )?;
            let rows = stmt.query_map([], |row| {
                Ok(MigrationCommand {
                    tenant_id: row.get(0)?,
                    command_id: row.get(1)?,
                    stream_id: row.get(2)?,
                    actor: row.get(3)?,
                    request_hash: row.get(4)?,
                    policy_ref: row.get(5)?,
                    outcome: row.get(6)?,
                    decision_hash: row.get(7)?,
                    rejection: row.get(8)?,
                    event_from: row.get(9)?,
                    event_to: row.get(10)?,
                    result_version: row.get(11)?,
                    head_hash: row.get(12)?,
                    recorded_at: row.get(13)?,
                })
            })?;
            rows.collect::<Result<Vec<_>, _>>()?
        };
        let decision_evidence = {
            let mut stmt = tx.prepare(
                "SELECT tenant_id, command_id, stream_id, decision_hash, evidence_bytes, recorded_at FROM decision_evidence ORDER BY tenant_id, command_id",
            )?;
            let rows = stmt.query_map([], |row| {
                Ok(MigrationDecisionEvidence {
                    tenant_id: row.get(0)?,
                    command_id: row.get(1)?,
                    stream_id: row.get(2)?,
                    decision_hash: row.get(3)?,
                    evidence_bytes: row.get(4)?,
                    recorded_at: row.get(5)?,
                })
            })?;
            rows.collect::<Result<Vec<_>, _>>()?
        };
        let audit_records = {
            let mut stmt = tx.prepare(
                "SELECT tenant_id, audit_id, stream_id, engine_id, sequence, decision_hash, command_hash, policy_hash, record_bytes, record_hash, previous_hash, recorded_at FROM audit_records ORDER BY rowid",
            )?;
            let rows = stmt.query_map([], |row| {
                Ok(MigrationAuditRecord {
                    tenant_id: row.get(0)?,
                    audit_id: row.get(1)?,
                    stream_id: row.get(2)?,
                    engine_id: row.get(3)?,
                    sequence: row.get(4)?,
                    decision_hash: row.get(5)?,
                    command_hash: row.get(6)?,
                    policy_hash: row.get(7)?,
                    record_bytes: row.get(8)?,
                    record_hash: row.get(9)?,
                    previous_hash: row.get(10)?,
                    recorded_at: row.get(11)?,
                })
            })?;
            rows.collect::<Result<Vec<_>, _>>()?
        };
        let outbox = {
            let mut stmt = tx.prepare(
                "SELECT tenant_id, message_id, stream_id, stream_version, destination, payload_bytes, status, attempt_count, available_at, claimed_by, published_at FROM outbox ORDER BY rowid",
            )?;
            let rows = stmt.query_map([], |row| {
                Ok(MigrationOutbox {
                    tenant_id: row.get(0)?,
                    message_id: row.get(1)?,
                    stream_id: row.get(2)?,
                    stream_version: row.get(3)?,
                    destination: row.get(4)?,
                    payload_bytes: row.get(5)?,
                    status: row.get(6)?,
                    attempt_count: row.get(7)?,
                    available_at: row.get(8)?,
                    claimed_by: row.get(9)?,
                    published_at: row.get(10)?,
                })
            })?;
            rows.collect::<Result<Vec<_>, _>>()?
        };
        let resource_locks = {
            let mut stmt = tx.prepare(
                "SELECT resource_id, holder, task_id, version, head_hash, contention_count FROM resource_locks ORDER BY resource_id",
            )?;
            let rows = stmt.query_map([], |row| {
                Ok(MigrationResourceLock {
                    resource_id: row.get(0)?,
                    holder: row.get(1)?,
                    task_id: row.get(2)?,
                    version: row.get(3)?,
                    head_hash: row.get(4)?,
                    contention_count: row.get(5)?,
                })
            })?;
            rows.collect::<Result<Vec<_>, _>>()?
        };
        let snapshots = {
            let mut stmt = tx.prepare(
                "SELECT tenant_id, stream_id, stream_version, state_schema_version, state_bytes, state_hash, head_event_hash, policy_interpreter_version FROM snapshots ORDER BY tenant_id, stream_id, stream_version",
            )?;
            let rows = stmt.query_map([], |row| {
                Ok(MigrationSnapshot {
                    tenant_id: row.get(0)?,
                    stream_id: row.get(1)?,
                    stream_version: row.get(2)?,
                    state_schema_version: row.get(3)?,
                    state_bytes: row.get(4)?,
                    state_hash: row.get(5)?,
                    head_event_hash: row.get(6)?,
                    policy_interpreter_version: row.get(7)?,
                })
            })?;
            rows.collect::<Result<Vec<_>, _>>()?
        };
        let policy_revisions = {
            let mut stmt = tx.prepare(
                "SELECT policy_id, version, content_hash, ruleset_hash, canonical_bytes, approval_context FROM policy_revisions ORDER BY policy_id, version",
            )?;
            let rows = stmt.query_map([], |row| {
                Ok(MigrationPolicyRevision {
                    policy_id: row.get(0)?,
                    version: row.get(1)?,
                    content_hash: row.get(2)?,
                    ruleset_hash: row.get(3)?,
                    canonical_bytes: row.get(4)?,
                    approval_context: row.get(5)?,
                })
            })?;
            rows.collect::<Result<Vec<_>, _>>()?
        };
        tx.commit()?;
        let mut data = StoreMigrationData {
            streams,
            events,
            commands,
            decision_evidence,
            audit_records,
            outbox,
            resource_locks,
            snapshots,
            policy_revisions,
        };
        data.sort_deterministic();
        Ok(data)
    }
}

impl EventStore for SqliteEventStore {
    fn read_stream(
        &self,
        tenant: &TenantId,
        stream_id: &StreamId,
        from: StreamVersion,
        limit: usize,
    ) -> Result<Vec<EventEnvelope>, AppendError> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| AppendError::StorageUnavailable)?;
        let mut stmt = conn
            .prepare(
                "SELECT envelope_bytes FROM events WHERE tenant_id = ?1 AND stream_id = ?2 AND stream_version >= ?3 ORDER BY stream_version LIMIT ?4",
            )
            .map_err(map_sqlite)?;
        let rows = stmt
            .query_map(
                params![
                    tenant.as_str(),
                    stream_id.as_str(),
                    from.0 as i64,
                    limit as i64
                ],
                |row| row.get::<_, Vec<u8>>(0),
            )
            .map_err(map_sqlite)?;
        let mut out = Vec::new();
        for row in rows {
            let bytes = row.map_err(map_sqlite)?;
            out.push(
                serde_json::from_slice::<EventEnvelope>(&bytes)
                    .map_err(|_| AppendError::InvalidChain)?,
            );
        }
        Ok(out)
    }

    fn head(
        &self,
        tenant: &TenantId,
        stream_id: &StreamId,
    ) -> Result<Option<StreamHead>, AppendError> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| AppendError::StorageUnavailable)?;
        let row = conn
            .query_row(
                "SELECT stream_id, current_version, head_hash FROM streams WHERE tenant_id = ?1 AND stream_id = ?2",
                params![tenant.as_str(), stream_id.as_str()],
                |row| {
                    Ok((
                        row.get::<_, String>(0)?,
                        row.get::<_, i64>(1)?,
                        row.get::<_, String>(2)?,
                    ))
                },
            )
            .optional()
            .map_err(map_sqlite)?;
        row.map(|(id, v, hash)| {
            Ok(StreamHead {
                stream_id: StreamId::from_verified(id),
                version: StreamVersion(v as u64),
                head_hash: Hash256::from_hex(&hash).map_err(|_| AppendError::InvalidChain)?,
            })
        })
        .transpose()
    }

    fn append(&self, request: AppendRequest) -> Result<AppendReceipt, AppendError> {
        let mut conn = self
            .conn
            .lock()
            .map_err(|_| AppendError::StorageUnavailable)?;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(map_sqlite)?;
        let receipt = append_in_transaction(&tx, &request)?;
        tx.commit().map_err(map_sqlite)?;
        Ok(receipt)
    }

    fn audit_records(&self) -> Result<Vec<AuditRecord>, AppendError> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| AppendError::StorageUnavailable)?;
        let mut stmt = conn
            .prepare("SELECT record_bytes FROM audit_records ORDER BY rowid")
            .map_err(map_sqlite)?;
        let rows = stmt
            .query_map([], |row| row.get::<_, Vec<u8>>(0))
            .map_err(map_sqlite)?;
        let mut out = Vec::new();
        for row in rows {
            let bytes = row.map_err(map_sqlite)?;
            let record = serde_json::from_slice::<AuditRecord>(&bytes)
                .map_err(|e| AppendError::Other(format!("corrupt persisted audit record: {e}")))?;
            out.push(record);
        }
        Ok(out)
    }

    fn audit_records_for(&self, tenant: &TenantId) -> Result<Vec<AuditRecord>, AppendError> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| AppendError::StorageUnavailable)?;
        let mut stmt = conn
            .prepare("SELECT record_bytes FROM audit_records WHERE tenant_id = ?1 ORDER BY rowid")
            .map_err(map_sqlite)?;
        let rows = stmt
            .query_map(params![tenant.as_str()], |row| row.get::<_, Vec<u8>>(0))
            .map_err(map_sqlite)?;
        let mut out = Vec::new();
        for row in rows {
            let bytes = row.map_err(map_sqlite)?;
            let record = serde_json::from_slice::<AuditRecord>(&bytes)
                .map_err(|e| AppendError::Other(format!("corrupt persisted audit record: {e}")))?;
            out.push(record);
        }
        Ok(out)
    }

    fn outbox(&self) -> Result<Vec<OutboxMessage>, AppendError> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| AppendError::StorageUnavailable)?;
        let mut stmt = conn
            .prepare(
                "SELECT tenant_id, message_id, stream_id, stream_version, destination, payload_bytes FROM outbox ORDER BY rowid",
            )
            .map_err(map_sqlite)?;
        let rows = stmt
            .query_map([], |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, String>(2)?,
                    row.get::<_, i64>(3)?,
                    row.get::<_, String>(4)?,
                    row.get::<_, Vec<u8>>(5)?,
                ))
            })
            .map_err(map_sqlite)?;
        let mut out = Vec::new();
        for row in rows {
            let (tenant, id, stream, version, destination, payload) = row.map_err(map_sqlite)?;
            let payload = serde_json::from_slice::<serde_json::Value>(&payload).map_err(|e| {
                AppendError::Other(format!("corrupt persisted outbox payload {id}: {e}"))
            })?;
            out.push(OutboxMessage {
                tenant: TenantId::from_verified(tenant),
                message_id: agentrsi_types::EventId::from_verified(id),
                stream_id: StreamId::from_verified(stream),
                stream_version: StreamVersion(version as u64),
                destination,
                payload,
            });
        }
        Ok(out)
    }

    fn outbox_for(&self, tenant: &TenantId) -> Result<Vec<OutboxMessage>, AppendError> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| AppendError::StorageUnavailable)?;
        let mut stmt = conn
            .prepare(
                "SELECT tenant_id, message_id, stream_id, stream_version, destination, payload_bytes FROM outbox WHERE tenant_id = ?1 ORDER BY rowid",
            )
            .map_err(map_sqlite)?;
        let rows = stmt
            .query_map(params![tenant.as_str()], |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, String>(2)?,
                    row.get::<_, i64>(3)?,
                    row.get::<_, String>(4)?,
                    row.get::<_, Vec<u8>>(5)?,
                ))
            })
            .map_err(map_sqlite)?;
        let mut out = Vec::new();
        for row in rows {
            let (owner, id, stream, version, destination, payload) = row.map_err(map_sqlite)?;
            let payload = serde_json::from_slice::<serde_json::Value>(&payload).map_err(|e| {
                AppendError::Other(format!("corrupt persisted outbox payload {id}: {e}"))
            })?;
            out.push(OutboxMessage {
                tenant: TenantId::from_verified(owner),
                message_id: EventId::from_verified(id),
                stream_id: StreamId::from_verified(stream),
                stream_version: StreamVersion(version as u64),
                destination,
                payload,
            });
        }
        Ok(out)
    }

    fn claim_outbox(
        &self,
        tenant: &TenantId,
        consumer_id: &str,
        limit: usize,
        now: &str,
        lease_until: &str,
    ) -> Result<Vec<OutboxMessage>, AppendError> {
        if limit == 0 {
            return Ok(Vec::new());
        }
        let mut conn = self
            .conn
            .lock()
            .map_err(|_| AppendError::StorageUnavailable)?;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(map_sqlite)?;
        let limit_i = i64::try_from(limit).unwrap_or(i64::MAX);
        let rows: Vec<(String, String, i64, String, Vec<u8>)> = {
            let mut stmt = tx
                .prepare(
                    "SELECT message_id, stream_id, stream_version, destination, payload_bytes FROM outbox WHERE tenant_id = ?1 AND status IN ('pending', 'claimed') AND available_at <= ?2 ORDER BY rowid LIMIT ?3",
                )
                .map_err(map_sqlite)?;
            let mapped = stmt
                .query_map(params![tenant.as_str(), now, limit_i], |row| {
                    Ok((
                        row.get::<_, String>(0)?,
                        row.get::<_, String>(1)?,
                        row.get::<_, i64>(2)?,
                        row.get::<_, String>(3)?,
                        row.get::<_, Vec<u8>>(4)?,
                    ))
                })
                .map_err(map_sqlite)?;
            mapped.collect::<Result<Vec<_>, _>>().map_err(map_sqlite)?
        };
        let mut out = Vec::with_capacity(rows.len());
        for (id, stream, version, destination, payload) in rows {
            tx.execute(
                "UPDATE outbox SET status = 'claimed', attempt_count = attempt_count + 1, available_at = ?1, claimed_by = ?2 WHERE tenant_id = ?3 AND message_id = ?4",
                params![lease_until, consumer_id, tenant.as_str(), id.as_str()],
            )
            .map_err(map_sqlite)?;
            let payload = serde_json::from_slice::<serde_json::Value>(&payload).map_err(|e| {
                AppendError::Other(format!("corrupt persisted outbox payload {id}: {e}"))
            })?;
            out.push(OutboxMessage {
                tenant: tenant.clone(),
                message_id: EventId::from_verified(id),
                stream_id: StreamId::from_verified(stream),
                stream_version: StreamVersion(version as u64),
                destination,
                payload,
            });
        }
        tx.commit().map_err(map_sqlite)?;
        Ok(out)
    }

    fn ack_outbox(
        &self,
        tenant: &TenantId,
        message_id: &EventId,
        consumer_id: &str,
        at: &str,
    ) -> Result<bool, AppendError> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| AppendError::StorageUnavailable)?;
        let changed = conn
            .execute(
                "UPDATE outbox SET status = 'published', published_at = COALESCE(published_at, ?1), claimed_by = NULL WHERE tenant_id = ?2 AND message_id = ?3 AND ((status = 'claimed' AND claimed_by = ?4) OR status = 'published')",
                params![at, tenant.as_str(), message_id.as_str(), consumer_id],
            )
            .map_err(map_sqlite)?;
        Ok(changed > 0)
    }

    fn fail_outbox(
        &self,
        tenant: &TenantId,
        message_id: &EventId,
        consumer_id: &str,
        retry_at: &str,
    ) -> Result<bool, AppendError> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| AppendError::StorageUnavailable)?;
        let changed = conn
            .execute(
                "UPDATE outbox SET status = 'pending', available_at = ?1, claimed_by = NULL WHERE tenant_id = ?2 AND message_id = ?3 AND status = 'claimed' AND claimed_by = ?4",
                params![retry_at, tenant.as_str(), message_id.as_str(), consumer_id],
            )
            .map_err(map_sqlite)?;
        Ok(changed > 0)
    }

    fn command_record(
        &self,
        tenant: &TenantId,
        command_id: &CommandId,
    ) -> Result<Option<AppendReceipt>, AppendError> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| AppendError::StorageUnavailable)?;
        lookup_command_locked(&conn, tenant, command_id)
    }

    fn decision_evidence(
        &self,
        tenant: &TenantId,
        command_id: &CommandId,
    ) -> Result<Option<Vec<u8>>, AppendError> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| AppendError::StorageUnavailable)?;
        conn.query_row(
            "SELECT evidence_bytes FROM decision_evidence WHERE tenant_id = ?1 AND command_id = ?2",
            params![tenant.as_str(), command_id.as_str()],
            |row| row.get::<_, Vec<u8>>(0),
        )
        .optional()
        .map_err(map_sqlite)
    }

    fn resource_state(&self, resource_id: &str) -> Result<Option<ResourceState>, AppendError> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| AppendError::StorageUnavailable)?;
        query_resource(&conn, resource_id)
    }

    fn resource_states(&self) -> Result<Vec<ResourceState>, AppendError> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| AppendError::StorageUnavailable)?;
        let mut stmt = conn
            .prepare(
                "SELECT resource_id, holder, task_id, version, head_hash, contention_count FROM resource_locks ORDER BY resource_id",
            )
            .map_err(map_sqlite)?;
        let rows = stmt
            .query_map([], |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, Option<String>>(1)?,
                    row.get::<_, Option<String>>(2)?,
                    row.get::<_, i64>(3)?,
                    row.get::<_, String>(4)?,
                    row.get::<_, i64>(5)?,
                ))
            })
            .map_err(map_sqlite)?;
        let mut out = Vec::new();
        for row in rows {
            let (id, holder, task, version, hash, contention) = row.map_err(map_sqlite)?;
            out.push(ResourceState {
                resource_id: id,
                holder: holder.map(agentrsi_types::ActorId::from_verified),
                task_id: task.map(StreamId::from_verified),
                version: StreamVersion(version as u64),
                head_hash: Hash256::from_hex(&hash).map_err(|_| AppendError::InvalidChain)?,
                contention_count: contention as u64,
            });
        }
        Ok(out)
    }
}

fn query_resource(
    conn: &Connection,
    resource_id: &str,
) -> Result<Option<ResourceState>, AppendError> {
    let row = conn
        .query_row(
            "SELECT resource_id, holder, task_id, version, head_hash, contention_count FROM resource_locks WHERE resource_id = ?1",
            params![resource_id],
            |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, Option<String>>(1)?,
                    row.get::<_, Option<String>>(2)?,
                    row.get::<_, i64>(3)?,
                    row.get::<_, String>(4)?,
                    row.get::<_, i64>(5)?,
                ))
            },
        )
        .optional()
        .map_err(map_sqlite)?;
    row.map(|(id, holder, task, version, hash, contention)| {
        Ok(ResourceState {
            resource_id: id,
            holder: holder.map(agentrsi_types::ActorId::from_verified),
            task_id: task.map(StreamId::from_verified),
            version: StreamVersion(version as u64),
            head_hash: Hash256::from_hex(&hash).map_err(|_| AppendError::InvalidChain)?,
            contention_count: contention as u64,
        })
    })
    .transpose()
}

fn lookup_command_locked(
    conn: &Connection,
    tenant: &TenantId,
    command_id: &CommandId,
) -> Result<Option<AppendReceipt>, AppendError> {
    let row = conn
        .query_row(
            "SELECT stream_id, actor, request_hash, policy_ref, outcome, decision_hash, rejection, event_from, event_to, result_version, head_hash, recorded_at FROM commands WHERE tenant_id = ?1 AND command_id = ?2",
            params![tenant.as_str(), command_id.as_str()],
            |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, String>(2)?,
                    row.get::<_, Option<String>>(3)?,
                    row.get::<_, String>(4)?,
                    row.get::<_, String>(5)?,
                    row.get::<_, Option<String>>(6)?,
                    row.get::<_, Option<i64>>(7)?,
                    row.get::<_, Option<i64>>(8)?,
                    row.get::<_, i64>(9)?,
                    row.get::<_, String>(10)?,
                    row.get::<_, String>(11)?,
                ))
            },
        )
        .optional()
        .map_err(map_sqlite)?;
    let Some((
        stream_id,
        actor,
        request_hash,
        policy_ref,
        outcome,
        decision_hash,
        rejection,
        event_from,
        event_to,
        result_version,
        head_hash,
        recorded_at,
    )) = row
    else {
        return Ok(None);
    };
    let policy_ref: Option<PolicyRef> = policy_ref
        .as_deref()
        .map(serde_json::from_str)
        .transpose()
        .map_err(|e| AppendError::Other(e.to_string()))?;
    let rejection: Option<Rejection> = rejection
        .as_deref()
        .map(serde_json::from_str)
        .transpose()
        .map_err(|e| AppendError::Other(e.to_string()))?;
    let outcome = match outcome.as_str() {
        "accepted" => CommandOutcome::Accepted,
        "rejected" => CommandOutcome::Rejected,
        other => {
            return Err(AppendError::Other(format!(
                "unknown command outcome {other}"
            )))
        }
    };
    Ok(Some(AppendReceipt {
        stream_id: StreamId::from_verified(stream_id),
        version: StreamVersion(result_version as u64),
        head_hash: Hash256::from_hex(&head_hash).map_err(|_| AppendError::InvalidChain)?,
        command_id: command_id.clone(),
        replay_from_cache: false,
        tenant: tenant.clone(),
        actor: agentrsi_types::ActorId::from_verified(actor),
        request_hash: Hash256::from_hex(&request_hash).map_err(|_| AppendError::InvalidChain)?,
        policy_ref,
        outcome,
        decision_hash: Hash256::from_hex(&decision_hash).map_err(|_| AppendError::InvalidChain)?,
        rejection,
        event_range: match (event_from, event_to) {
            (Some(f), Some(t)) => Some((StreamVersion(f as u64), StreamVersion(t as u64))),
            _ => None,
        },
        recorded_at,
    }))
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

    fn request(stream: &StreamId) -> AppendRequest {
        AppendRequest {
            stream_id: stream.clone(),
            expected_version: StreamVersion::ZERO,
            command_id: CommandId::from_verified("cmd-1"),
            request_hash: Hash256::from_bytes([1; 32]),
            events: vec![envelope(stream, 1, "cmd-1")],
            audit_records: vec![],
            outbox: vec![OutboxMessage {
                tenant: TenantId::from_verified("research"),
                message_id: EventId::from_verified("msg-1"),
                stream_id: stream.clone(),
                stream_version: StreamVersion(1),
                destination: "test".into(),
                payload: serde_json::json!({"k": 1}),
            }],
            tenant: TenantId::from_verified("research"),
            actor: ActorId::from_verified("planner"),
            policy_ref: None,
            outcome: CommandOutcome::Accepted,
            decision_hash: Hash256::from_bytes([7; 32]),
            rejection: None,
            recorded_at: "2026-01-01T00:00:00Z".into(),
            decision_evidence: Some(serde_json::json!({"outcome": "accepted"})),
            resource_updates: vec![],
        }
    }

    #[test]
    fn sqlite_append_is_idempotent_and_atomic() {
        let store = SqliteEventStore::in_memory().unwrap();
        let stream = StreamId::task("t1");
        let first = store.append(request(&stream)).unwrap();
        let second = store.append(request(&stream)).unwrap();
        assert_eq!(first.version, second.version);
        assert!(second.replay_from_cache);
        assert_eq!(store.pending_outbox_count().unwrap(), 1);
        store
            .mark_published("msg-1", "2026-01-01T00:00:01Z")
            .unwrap();
        store
            .mark_published("msg-1", "2026-01-01T00:00:02Z")
            .unwrap();
        assert_eq!(store.pending_outbox_count().unwrap(), 0);
        let record = store
            .command_record(
                &TenantId::from_verified("research"),
                &CommandId::from_verified("cmd-1"),
            )
            .unwrap()
            .expect("command record");
        assert_eq!(record.decision_hash, Hash256::from_bytes([7; 32]));
        assert!(store
            .decision_evidence(
                &TenantId::from_verified("research"),
                &CommandId::from_verified("cmd-1")
            )
            .unwrap()
            .is_some());
    }

    #[test]
    fn sqlite_detects_version_conflict() {
        let store = SqliteEventStore::in_memory().unwrap();
        let stream = StreamId::task("t1");
        store.append(request(&stream)).unwrap();
        let mut competing = request(&stream);
        competing.command_id = CommandId::from_verified("cmd-2");
        competing.events[0].content.command_id = CommandId::from_verified("cmd-2");
        competing.events[0].hash =
            agentrsi_crypto::event_hash_v2(&competing.events[0].content).unwrap();
        assert!(matches!(
            store.append(competing),
            Err(AppendError::VersionConflict { .. })
        ));
    }

    #[test]
    fn snapshot_roundtrip() {
        let store = SqliteEventStore::in_memory().unwrap();
        let stream = StreamId::task("t1");
        let tenant = TenantId::from_verified("research");
        store
            .save_snapshot(
                &tenant,
                &stream,
                StreamVersion(3),
                1,
                b"state",
                Hash256::from_bytes([4; 32]),
                Hash256::from_bytes([5; 32]),
                "v1",
            )
            .unwrap();
        let (v, bytes, hash, head) = store.load_snapshot(&tenant, &stream).unwrap().unwrap();
        assert_eq!(v, StreamVersion(3));
        assert_eq!(bytes, b"state");
        assert_eq!(hash, Hash256::from_bytes([4; 32]));
        assert_eq!(head, Hash256::from_bytes([5; 32]));
    }
}
