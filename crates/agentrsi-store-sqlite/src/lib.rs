#![forbid(unsafe_code)]
//! SQLite persistence for the authoritative event kernel.
//!
//! Implements blueprint §11.1–11.2: one transaction atomically commits
//! events, audit records, outbox rows, the stream head and the command
//! receipt. Unknown schemas and chain breaks abort the transaction.

use std::path::Path;

use agentrsi_crypto::verify_event_hash;
use agentrsi_store::EventStore;
use agentrsi_types::{
    AppendError, AppendReceipt, AppendRequest, AuditRecord, EventEnvelope, Hash256, OutboxMessage,
    SchemaVersion, StreamHead, StreamId, StreamVersion,
};
use rusqlite::{params, Connection, OptionalExtension, Transaction};
use thiserror::Error;

/// (version, state bytes, state hash, head event hash)
type SnapshotRow = (StreamVersion, Vec<u8>, Hash256, Hash256);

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
        conn.execute_batch("PRAGMA journal_mode=WAL; PRAGMA foreign_keys=ON;")?;
        let store = Self {
            conn: std::sync::Mutex::new(conn),
        };
        store.create_schema()?;
        Ok(store)
    }

    pub fn in_memory() -> Result<Self, SqliteStoreError> {
        let conn = Connection::open_in_memory()?;
        conn.execute_batch("PRAGMA foreign_keys=ON;")?;
        let store = Self {
            conn: std::sync::Mutex::new(conn),
        };
        store.create_schema()?;
        Ok(store)
    }

    fn create_schema(&self) -> Result<(), SqliteStoreError> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| SqliteStoreError::Io(std::io::Error::other("lock poisoned")))?;
        conn.execute_batch(
            r#"
            CREATE TABLE IF NOT EXISTS streams (
                stream_id TEXT PRIMARY KEY,
                stream_type TEXT NOT NULL,
                tenant_id TEXT NOT NULL,
                current_version INTEGER NOT NULL,
                head_hash TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS events (
                stream_id TEXT NOT NULL,
                stream_version INTEGER NOT NULL,
                event_id TEXT NOT NULL UNIQUE,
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
                PRIMARY KEY (stream_id, stream_version),
                UNIQUE (stream_id, command_id)
            );
            CREATE TABLE IF NOT EXISTS commands (
                command_id TEXT PRIMARY KEY,
                request_hash TEXT NOT NULL,
                decision_hash TEXT NOT NULL,
                stream_id TEXT NOT NULL,
                result_version INTEGER NOT NULL,
                status TEXT NOT NULL,
                created_at TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS audit_records (
                audit_id TEXT PRIMARY KEY,
                engine_id TEXT NOT NULL,
                sequence INTEGER NOT NULL,
                decision_hash TEXT NOT NULL,
                command_hash TEXT NOT NULL,
                policy_hash TEXT NOT NULL,
                record_bytes BLOB NOT NULL,
                record_hash TEXT NOT NULL,
                previous_hash TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS outbox (
                message_id TEXT PRIMARY KEY,
                stream_id TEXT NOT NULL,
                stream_version INTEGER NOT NULL,
                destination TEXT NOT NULL,
                payload_bytes BLOB NOT NULL,
                status TEXT NOT NULL,
                attempt_count INTEGER NOT NULL,
                available_at TEXT NOT NULL,
                published_at TEXT
            );
            CREATE TABLE IF NOT EXISTS snapshots (
                stream_id TEXT NOT NULL,
                stream_version INTEGER NOT NULL,
                state_schema_version INTEGER NOT NULL,
                state_bytes BLOB NOT NULL,
                state_hash TEXT NOT NULL,
                head_event_hash TEXT NOT NULL,
                policy_interpreter_version TEXT NOT NULL,
                PRIMARY KEY (stream_id, stream_version)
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
            "#,
        )?;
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

    /// Mark a message published. Idempotent: repeated calls are no-ops.
    pub fn mark_published(&self, message_id: &str) -> Result<(), SqliteStoreError> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| SqliteStoreError::Io(std::io::Error::other("lock poisoned")))?;
        conn.execute(
            "UPDATE outbox SET status = 'published', published_at = COALESCE(published_at, ?1) WHERE message_id = ?2",
            params!["2026-01-01T00:00:00Z", message_id],
        )?;
        Ok(())
    }

    /// Persist a snapshot used only to accelerate replay (blueprint §10.3).
    #[allow(clippy::too_many_arguments)]
    pub fn save_snapshot(
        &self,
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
            "INSERT OR REPLACE INTO snapshots (stream_id, stream_version, state_schema_version, state_bytes, state_hash, head_event_hash, policy_interpreter_version) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            params![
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
        stream_id: &StreamId,
    ) -> Result<Option<SnapshotRow>, SqliteStoreError> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| SqliteStoreError::Io(std::io::Error::other("lock poisoned")))?;
        let row = conn
            .query_row(
                "SELECT stream_version, state_bytes, state_hash, head_event_hash FROM snapshots WHERE stream_id = ?1 ORDER BY stream_version DESC LIMIT 1",
                params![stream_id.as_str()],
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
            Ok((
                StreamVersion(v as u64),
                bytes,
                Hash256::from_hex(&hash).unwrap_or(Hash256::ZERO),
                Hash256::from_hex(&head).unwrap_or(Hash256::ZERO),
            ))
        })
        .transpose()
    }
}

fn map_sqlite(e: rusqlite::Error) -> AppendError {
    match e {
        rusqlite::Error::SqliteFailure(ref err, _)
            if err.code == rusqlite::ErrorCode::ConstraintViolation =>
        {
            AppendError::DuplicateCommandDifferentPayload
        }
        _ => AppendError::StorageUnavailable,
    }
}

impl EventStore for SqliteEventStore {
    fn read_stream(
        &self,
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
                "SELECT envelope_bytes FROM events WHERE stream_id = ?1 AND stream_version >= ?2 ORDER BY stream_version LIMIT ?3",
            )
            .map_err(map_sqlite)?;
        let rows = stmt
            .query_map(
                params![stream_id.as_str(), from.0 as i64, limit as i64],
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

    fn head(&self, stream_id: &StreamId) -> Result<Option<StreamHead>, AppendError> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| AppendError::StorageUnavailable)?;
        let row = conn
            .query_row(
                "SELECT stream_id, current_version, head_hash FROM streams WHERE stream_id = ?1",
                params![stream_id.as_str()],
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
        let tx = conn.transaction().map_err(map_sqlite)?;
        let receipt = append_in_transaction(&tx, &request)?;
        tx.commit().map_err(map_sqlite)?;
        Ok(receipt)
    }

    fn audit_records(&self) -> Vec<AuditRecord> {
        let Ok(conn) = self.conn.lock() else {
            return Vec::new();
        };
        let Ok(mut stmt) = conn.prepare("SELECT record_bytes FROM audit_records ORDER BY sequence")
        else {
            return Vec::new();
        };
        let Ok(rows) = stmt.query_map([], |row| row.get::<_, Vec<u8>>(0)) else {
            return Vec::new();
        };
        rows.filter_map(|r| r.ok())
            .filter_map(|bytes| serde_json::from_slice(&bytes).ok())
            .collect()
    }

    fn outbox(&self) -> Vec<OutboxMessage> {
        let Ok(conn) = self.conn.lock() else {
            return Vec::new();
        };
        let Ok(mut stmt) = conn.prepare(
            "SELECT message_id, stream_id, stream_version, destination, payload_bytes FROM outbox ORDER BY message_id",
        ) else {
            return Vec::new();
        };
        let Ok(rows) = stmt.query_map([], |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, i64>(2)?,
                row.get::<_, String>(3)?,
                row.get::<_, Vec<u8>>(4)?,
            ))
        }) else {
            return Vec::new();
        };
        rows.filter_map(|r| r.ok())
            .map(
                |(id, stream, version, destination, payload)| OutboxMessage {
                    message_id: agentrsi_types::EventId::from_verified(id),
                    stream_id: StreamId::from_verified(stream),
                    stream_version: StreamVersion(version as u64),
                    destination,
                    payload: serde_json::from_slice(&payload).unwrap_or(serde_json::Value::Null),
                },
            )
            .collect()
    }
}

fn append_in_transaction(
    tx: &Transaction<'_>,
    request: &AppendRequest,
) -> Result<AppendReceipt, AppendError> {
    // 1. Idempotency lookup.
    let existing: Option<(String, i64, String)> = tx
        .query_row(
            "SELECT request_hash, result_version, stream_id FROM commands WHERE command_id = ?1",
            params![request.command_id.as_str()],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
        )
        .optional()
        .map_err(map_sqlite)?;
    if let Some((hash, version, stream_id)) = existing {
        if hash == request.request_hash.to_hex() {
            let head_hash: String = tx
                .query_row(
                    "SELECT head_hash FROM streams WHERE stream_id = ?1",
                    params![stream_id],
                    |row| row.get(0),
                )
                .map_err(map_sqlite)?;
            return Ok(AppendReceipt {
                stream_id: request.stream_id.clone(),
                version: StreamVersion(version as u64),
                head_hash: Hash256::from_hex(&head_hash).map_err(|_| AppendError::InvalidChain)?,
                command_id: request.command_id.clone(),
                replay_from_cache: true,
            });
        }
        return Err(AppendError::DuplicateCommandDifferentPayload);
    }

    // 2. Stream head under transaction.
    let current: Option<(i64, String)> = tx
        .query_row(
            "SELECT current_version, head_hash FROM streams WHERE stream_id = ?1",
            params![request.stream_id.as_str()],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .optional()
        .map_err(map_sqlite)?;
    let (current_version, mut head_hash) = match current {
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

    // 3. Validate chain and schema.
    let mut expected_version = current_version;
    for event in &request.events {
        if event.content.schema_version != SchemaVersion::V2 {
            return Err(AppendError::UnsupportedSchema);
        }
        verify_event_hash(event).map_err(|_| AppendError::InvalidChain)?;
        if event.stream_version() != expected_version.next() {
            return Err(AppendError::InvalidChain);
        }
        let prev = event.content.previous_hash.unwrap_or(Hash256::ZERO);
        if expected_version != StreamVersion::ZERO && prev != head_hash {
            return Err(AppendError::InvalidChain);
        }
        head_hash = event.hash;
        expected_version = expected_version.next();
    }

    // 4. Insert stream row if new.
    let stream_type = request
        .stream_id
        .as_str()
        .split(':')
        .next()
        .unwrap_or("unknown");
    tx.execute(
        "INSERT OR IGNORE INTO streams (stream_id, stream_type, tenant_id, current_version, head_hash) VALUES (?1, ?2, '', 0, ?3)",
        params![request.stream_id.as_str(), stream_type, Hash256::ZERO.to_hex()],
    )
    .map_err(map_sqlite)?;

    // 5. Events.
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
            "INSERT INTO events (stream_id, stream_version, event_id, event_type, schema_version, actor, recorded_at, command_id, policy_hash, previous_hash, content_bytes, envelope_bytes, event_hash) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13)",
            params![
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

    // 6. Audit records.
    for (i, record) in request.audit_records.iter().enumerate() {
        let bytes =
            serde_json::to_vec(record).map_err(|_| AppendError::Other("serialize".into()))?;
        tx.execute(
            "INSERT OR IGNORE INTO audit_records (audit_id, engine_id, sequence, decision_hash, command_hash, policy_hash, record_bytes, record_hash, previous_hash) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
            params![
                record.audit_id.as_str(),
                record.engine_id,
                i as i64,
                record.decision_hash.to_hex(),
                record.command_hash.to_hex(),
                record.policy_ref.as_ref().map(|p| p.content_hash.to_hex()).unwrap_or_default(),
                bytes,
                record.decision_hash.to_hex(),
                Hash256::ZERO.to_hex(),
            ],
        )
        .map_err(map_sqlite)?;
    }

    // 7. Outbox.
    for message in &request.outbox {
        let payload = serde_json::to_vec(&message.payload)
            .map_err(|_| AppendError::Other("serialize".into()))?;
        tx.execute(
            "INSERT OR IGNORE INTO outbox (message_id, stream_id, stream_version, destination, payload_bytes, status, attempt_count, available_at) VALUES (?1, ?2, ?3, ?4, ?5, 'pending', 0, '2026-01-01T00:00:00Z')",
            params![
                message.message_id.as_str(),
                message.stream_id.as_str(),
                message.stream_version.0 as i64,
                message.destination,
                payload,
            ],
        )
        .map_err(map_sqlite)?;
    }

    // 8. Update head and command result (transactional).
    tx.execute(
        "UPDATE streams SET current_version = ?1, head_hash = ?2 WHERE stream_id = ?3",
        params![
            expected_version.0 as i64,
            head_hash.to_hex(),
            request.stream_id.as_str()
        ],
    )
    .map_err(map_sqlite)?;
    tx.execute(
        "INSERT INTO commands (command_id, request_hash, decision_hash, stream_id, result_version, status, created_at) VALUES (?1, ?2, ?3, ?4, ?5, 'accepted', '2026-01-01T00:00:00Z')",
        params![
            request.command_id.as_str(),
            request.request_hash.to_hex(),
            Hash256::ZERO.to_hex(),
            request.stream_id.as_str(),
            expected_version.0 as i64,
        ],
    )
    .map_err(map_sqlite)?;

    Ok(AppendReceipt {
        stream_id: request.stream_id.clone(),
        version: expected_version,
        head_hash,
        command_id: request.command_id.clone(),
        replay_from_cache: false,
    })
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
                message_id: EventId::from_verified("msg-1"),
                stream_id: stream.clone(),
                stream_version: StreamVersion(1),
                destination: "test".into(),
                payload: serde_json::json!({"k": 1}),
            }],
        }
    }

    #[test]
    fn sqlite_append_is_idempotent_and_atomic() {
        let store = SqliteEventStore::in_memory().unwrap();
        let stream = StreamId::task("t1");
        let first = store.append(request(&stream)).unwrap();
        let retry = store.append(request(&stream)).unwrap();
        assert_eq!(first.version, retry.version);
        assert!(retry.replay_from_cache);
        assert_eq!(store.pending_outbox_count().unwrap(), 1);
        store.mark_published("msg-1").unwrap();
        store.mark_published("msg-1").unwrap(); // redelivery-safe
        assert_eq!(store.pending_outbox_count().unwrap(), 0);
    }

    #[test]
    fn sqlite_detects_version_conflict() {
        let store = SqliteEventStore::in_memory().unwrap();
        let stream = StreamId::task("t1");
        store.append(request(&stream)).unwrap();
        let mut competing = request(&stream);
        competing.command_id = CommandId::from_verified("cmd-2");
        assert!(matches!(
            store.append(competing),
            Err(AppendError::VersionConflict { .. })
        ));
    }

    #[test]
    fn snapshot_roundtrip() {
        let store = SqliteEventStore::in_memory().unwrap();
        let stream = StreamId::task("t1");
        store
            .save_snapshot(
                &stream,
                StreamVersion(3),
                1,
                b"state",
                Hash256::from_bytes([4; 32]),
                Hash256::from_bytes([5; 32]),
                "v1",
            )
            .unwrap();
        let (v, bytes, hash, head) = store.load_snapshot(&stream).unwrap().unwrap();
        assert_eq!(v, StreamVersion(3));
        assert_eq!(bytes, b"state");
        assert_eq!(hash, Hash256::from_bytes([4; 32]));
        assert_eq!(head, Hash256::from_bytes([5; 32]));
    }
}
