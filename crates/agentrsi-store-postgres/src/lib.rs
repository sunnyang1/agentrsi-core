#![forbid(unsafe_code)]
//! PostgreSQL persistence for the authoritative event kernel (ADR-014).
//!
//! Implements the same store contract as `agentrsi-store-sqlite` for
//! multi-instance deployments: one READ COMMITTED transaction atomically
//! commits events, stream head, command receipt, decision evidence, audit
//! chain records, outbox rows and shared-resource state. Per-stream (and
//! per-resource) transaction-scoped advisory locks serialize concurrent
//! appenders across instances. Tenant-scoped tables additionally enforce
//! row-level security against `agentrsi_app` using the transaction-local
//! `agentrsi.tenant` setting.

use std::collections::BTreeMap;
use std::sync::Mutex;

use agentrsi_crypto::{sha256, verify_event_hash};
use agentrsi_store::{migration_digest, EventStore};
use agentrsi_types::{
    AppendError, AppendReceipt, AppendRequest, AuditRecord, CommandId, CommandOutcome,
    EventEnvelope, EventId, EventPayload, Hash256, MigrationAuditRecord, MigrationCommand,
    MigrationDecisionEvidence, MigrationEvent, MigrationOutbox, MigrationPolicyRevision,
    MigrationReport, MigrationResourceLock, MigrationSnapshot, MigrationStream, OutboxMessage,
    PolicyRef, Rejection, ResourceState, SchemaVersion, StoreMigrationData, StreamHead, StreamId,
    StreamVersion, TenantId,
};
use postgres::{Client, NoTls, Transaction};
use thiserror::Error;

/// Installed schema version (`agentrsi_schema.version`).
pub const SCHEMA_VERSION: i64 = 3;
/// Restricted, non-superuser role that owns application connections.
pub const APP_ROLE: &str = "agentrsi_app";
/// Transaction-local setting carrying the active tenant for RLS policies.
pub const TENANT_SETTING: &str = "agentrsi.tenant";

/// (version, state bytes, state hash, head event hash)
pub type SnapshotRow = (StreamVersion, Vec<u8>, Hash256, Hash256);

const AUDIT_RECORD_DOMAIN: &[u8] = b"AgentRSI/audit-record/v2\0";
const LOCK_DOMAIN: &[u8] = b"agentrsi.pg.lock\0";

#[derive(Debug, Error)]
pub enum PostgresStoreError {
    #[error("postgres: {0}")]
    Postgres(#[from] postgres::Error),
    #[error("schema: {0}")]
    Schema(String),
    #[error("corrupt stored data: {0}")]
    Corrupt(String),
    #[error("lock poisoned")]
    Poisoned,
}

const SCHEMA_SQL: &str = r#"
CREATE TABLE IF NOT EXISTS agentrsi_schema (
    id SMALLINT PRIMARY KEY,
    version BIGINT NOT NULL
);
CREATE TABLE IF NOT EXISTS agentrsi_streams (
    tenant_id TEXT NOT NULL,
    stream_id TEXT NOT NULL,
    stream_type TEXT NOT NULL,
    current_version BIGINT NOT NULL,
    head_hash TEXT NOT NULL,
    PRIMARY KEY (tenant_id, stream_id)
);
CREATE TABLE IF NOT EXISTS agentrsi_events (
    tenant_id TEXT NOT NULL,
    stream_id TEXT NOT NULL,
    stream_version BIGINT NOT NULL,
    event_id TEXT NOT NULL,
    event_type TEXT NOT NULL,
    schema_version BIGINT NOT NULL,
    actor TEXT NOT NULL,
    recorded_at TEXT NOT NULL,
    command_id TEXT NOT NULL,
    policy_hash TEXT NOT NULL,
    previous_hash TEXT NOT NULL,
    content_bytes BYTEA NOT NULL,
    envelope_bytes BYTEA NOT NULL,
    event_hash TEXT NOT NULL,
    PRIMARY KEY (tenant_id, stream_id, stream_version),
    UNIQUE (tenant_id, event_id)
);
CREATE TABLE IF NOT EXISTS agentrsi_commands (
    tenant_id TEXT NOT NULL,
    command_id TEXT NOT NULL,
    stream_id TEXT NOT NULL,
    actor TEXT NOT NULL,
    request_hash TEXT NOT NULL,
    policy_ref TEXT,
    outcome TEXT NOT NULL,
    decision_hash TEXT NOT NULL,
    rejection TEXT,
    event_from BIGINT,
    event_to BIGINT,
    result_version BIGINT NOT NULL,
    head_hash TEXT NOT NULL,
    recorded_at TEXT NOT NULL,
    PRIMARY KEY (tenant_id, command_id)
);
CREATE TABLE IF NOT EXISTS agentrsi_decision_evidence (
    tenant_id TEXT NOT NULL,
    command_id TEXT NOT NULL,
    stream_id TEXT NOT NULL,
    decision_hash TEXT NOT NULL,
    evidence_bytes BYTEA NOT NULL,
    recorded_at TEXT NOT NULL,
    PRIMARY KEY (tenant_id, command_id)
);
CREATE TABLE IF NOT EXISTS agentrsi_audit_records (
    ord BIGSERIAL NOT NULL,
    tenant_id TEXT NOT NULL,
    audit_id TEXT NOT NULL,
    stream_id TEXT NOT NULL,
    engine_id TEXT NOT NULL,
    sequence BIGINT NOT NULL,
    decision_hash TEXT NOT NULL,
    command_hash TEXT NOT NULL,
    policy_hash TEXT NOT NULL,
    record_bytes BYTEA NOT NULL,
    record_hash TEXT NOT NULL,
    previous_hash TEXT NOT NULL,
    recorded_at TEXT NOT NULL,
    PRIMARY KEY (tenant_id, audit_id),
    UNIQUE (tenant_id, stream_id, sequence)
);
CREATE TABLE IF NOT EXISTS agentrsi_outbox (
    ord BIGSERIAL NOT NULL,
    tenant_id TEXT NOT NULL,
    message_id TEXT NOT NULL,
    stream_id TEXT NOT NULL,
    stream_version BIGINT NOT NULL,
    destination TEXT NOT NULL,
    payload_bytes BYTEA NOT NULL,
    status TEXT NOT NULL,
    attempt_count BIGINT NOT NULL,
    available_at TEXT NOT NULL,
    claimed_by TEXT,
    published_at TEXT,
    PRIMARY KEY (tenant_id, message_id)
);
CREATE TABLE IF NOT EXISTS agentrsi_resource_locks (
    resource_id TEXT PRIMARY KEY,
    holder TEXT,
    task_id TEXT,
    version BIGINT NOT NULL,
    head_hash TEXT NOT NULL,
    contention_count BIGINT NOT NULL
);
CREATE TABLE IF NOT EXISTS agentrsi_snapshots (
    tenant_id TEXT NOT NULL,
    stream_id TEXT NOT NULL,
    stream_version BIGINT NOT NULL,
    state_schema_version BIGINT NOT NULL,
    state_bytes BYTEA NOT NULL,
    state_hash TEXT NOT NULL,
    head_event_hash TEXT NOT NULL,
    policy_interpreter_version TEXT NOT NULL,
    PRIMARY KEY (tenant_id, stream_id, stream_version)
);
CREATE TABLE IF NOT EXISTS agentrsi_policy_revisions (
    policy_id TEXT NOT NULL,
    version BIGINT NOT NULL,
    content_hash TEXT NOT NULL,
    ruleset_hash TEXT NOT NULL,
    canonical_bytes BYTEA NOT NULL,
    approval_context TEXT NOT NULL,
    PRIMARY KEY (policy_id, version)
);
"#;

const TENANT_TABLES: [&str; 6] = [
    "agentrsi_streams",
    "agentrsi_events",
    "agentrsi_commands",
    "agentrsi_decision_evidence",
    "agentrsi_audit_records",
    "agentrsi_snapshots",
];

fn rls_sql() -> String {
    let mut sql = String::new();
    for table in TENANT_TABLES {
        sql.push_str(&format!(
            "ALTER TABLE {table} ENABLE ROW LEVEL SECURITY;\n\
             ALTER TABLE {table} FORCE ROW LEVEL SECURITY;\n\
             DROP POLICY IF EXISTS agentrsi_tenant_isolation ON {table};\n\
             CREATE POLICY agentrsi_tenant_isolation ON {table} \
               USING (tenant_id = current_setting('agentrsi.tenant', true)) \
               WITH CHECK (tenant_id = current_setting('agentrsi.tenant', true));\n"
        ));
    }
    // Roles are cluster-wide while `install_schema` runs per database, so
    // concurrent installs against sibling databases can race on CREATE ROLE.
    // The role is idempotent: tolerate a concurrent creator winning.
    sql.push_str(&format!(
        "DO $agentrsi_role$\n\
         BEGIN\n\
           IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = '{APP_ROLE}') THEN\n\
             BEGIN\n\
               CREATE ROLE {APP_ROLE} NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOBYPASSRLS;\n\
             EXCEPTION WHEN duplicate_object OR unique_violation THEN\n\
               NULL;\n\
             END;\n\
           END IF;\n\
         END\n\
         $agentrsi_role$;\n\
         GRANT USAGE ON SCHEMA public TO {APP_ROLE};\n\
         GRANT SELECT ON agentrsi_schema TO {APP_ROLE};\n\
         GRANT SELECT, INSERT ON agentrsi_events, agentrsi_commands, agentrsi_decision_evidence, agentrsi_audit_records, agentrsi_policy_revisions TO {APP_ROLE};\n\
         GRANT SELECT, INSERT, UPDATE ON agentrsi_streams, agentrsi_outbox, agentrsi_resource_locks, agentrsi_snapshots TO {APP_ROLE};\n\
         GRANT USAGE, SELECT ON SEQUENCE agentrsi_audit_records_ord_seq, agentrsi_outbox_ord_seq TO {APP_ROLE};\n"
    ));
    sql
}

/// Install (or re-affirm) the schema, RLS policies, app role and grants.
/// Requires schema-owner privileges and the ability to create/grant the app
/// role. Idempotent; refuses to touch a database with an unknown version.
pub fn install_schema(client: &mut Client) -> Result<(), PostgresStoreError> {
    let mut tx = client.transaction()?;
    tx.execute(
        "SELECT pg_advisory_xact_lock($1)",
        &[&advisory_key(&["schema"])],
    )?;
    tx.batch_execute(SCHEMA_SQL)?;
    let existing: Option<i64> = tx
        .query_opt("SELECT version FROM agentrsi_schema WHERE id = 1", &[])?
        .map(|row| row.get(0));
    match existing {
        None => {
            tx.execute(
                "INSERT INTO agentrsi_schema (id, version) VALUES (1, $1)",
                &[&SCHEMA_VERSION],
            )?;
        }
        Some(2) => {
            // v2 -> v3: outbox identity becomes (tenant_id, message_id) and
            // gains an explicit lease owner. Derive the tenant only when it is
            // unambiguous from stream ownership (preferred) or the runtime
            // tenant prefixed message id; otherwise park the row under the
            // empty tenant so no valid tenant can consume it accidentally.
            tx.batch_execute(
                "ALTER TABLE agentrsi_outbox ADD COLUMN IF NOT EXISTS tenant_id TEXT;
                 ALTER TABLE agentrsi_outbox ADD COLUMN IF NOT EXISTS claimed_by TEXT;
                 UPDATE agentrsi_outbox o SET tenant_id = CASE
                   WHEN (SELECT COUNT(*) FROM agentrsi_streams s WHERE s.stream_id = o.stream_id) = 1
                     THEN (SELECT s.tenant_id FROM agentrsi_streams s WHERE s.stream_id = o.stream_id LIMIT 1)
                   WHEN (SELECT COUNT(*) FROM agentrsi_streams s WHERE s.stream_id = o.stream_id AND left(o.message_id, length(s.tenant_id) + 1) = s.tenant_id || ':') = 1
                     THEN (SELECT s.tenant_id FROM agentrsi_streams s WHERE s.stream_id = o.stream_id AND left(o.message_id, length(s.tenant_id) + 1) = s.tenant_id || ':' LIMIT 1)
                   ELSE ''
                 END
                 WHERE tenant_id IS NULL;
                 ALTER TABLE agentrsi_outbox ALTER COLUMN tenant_id SET NOT NULL;
                 ALTER TABLE agentrsi_outbox DROP CONSTRAINT IF EXISTS agentrsi_outbox_pkey;
                 ALTER TABLE agentrsi_outbox ADD PRIMARY KEY (tenant_id, message_id);
                 UPDATE agentrsi_schema SET version = 3 WHERE id = 1;",
            )?;
        }
        Some(version) if version == SCHEMA_VERSION => {}
        Some(version) => {
            return Err(PostgresStoreError::Schema(format!(
                "unsupported schema version {version}, expected {SCHEMA_VERSION}"
            )));
        }
    }
    tx.batch_execute(&rls_sql())?;
    tx.commit()?;
    Ok(())
}

pub struct PostgresEventStore {
    client: Mutex<Client>,
}

impl PostgresEventStore {
    /// Connect and verify the installed schema version (never migrates).
    pub fn connect(url: &str) -> Result<Self, PostgresStoreError> {
        let client = Client::connect(url, NoTls)?;
        Self::from_client(client)
    }

    /// Wrap an existing client (e.g. one that already ran `SET ROLE
    /// agentrsi_app`). Validates the schema version.
    pub fn from_client(mut client: Client) -> Result<Self, PostgresStoreError> {
        let row = client
            .query_opt("SELECT version FROM agentrsi_schema WHERE id = 1", &[])
            .map_err(|e| {
                PostgresStoreError::Schema(format!(
                    "schema metadata unavailable (run install_schema): {e}"
                ))
            })?;
        match row.map(|r| r.get::<_, i64>(0)) {
            Some(version) if version == SCHEMA_VERSION => {}
            Some(version) => {
                return Err(PostgresStoreError::Schema(format!(
                    "unsupported schema version {version}, expected {SCHEMA_VERSION}"
                )));
            }
            None => {
                return Err(PostgresStoreError::Schema(
                    "schema version row missing".into(),
                ));
            }
        }
        Ok(Self {
            client: Mutex::new(client),
        })
    }

    fn lock(&self) -> Result<std::sync::MutexGuard<'_, Client>, PostgresStoreError> {
        self.client.lock().map_err(|_| PostgresStoreError::Poisoned)
    }

    /// Number of outbox rows still pending (at-least-once publishing).
    pub fn pending_outbox_count(&self) -> Result<usize, PostgresStoreError> {
        let mut client = self.lock()?;
        let row = client.query_one(
            "SELECT COUNT(*) FROM agentrsi_outbox WHERE status = 'pending'",
            &[],
        )?;
        let count: i64 = row.get(0);
        Ok(count as usize)
    }

    /// Mark a message published at the supplied timestamp. Idempotent.
    pub fn mark_published(&self, message_id: &str, at: &str) -> Result<(), PostgresStoreError> {
        let mut client = self.lock()?;
        client.execute(
            "UPDATE agentrsi_outbox SET status = 'published', published_at = COALESCE(published_at, $1) WHERE message_id = $2",
            &[&at, &message_id],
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
    ) -> Result<(), PostgresStoreError> {
        let mut client = self.lock()?;
        let mut tx = client.transaction()?;
        set_tenant(&mut tx, tenant)?;
        let v = version.0 as i64;
        let sv = state_schema_version as i64;
        let state_hash_hex = state_hash.to_hex();
        let head_hex = head_event_hash.to_hex();
        tx.execute(
            "INSERT INTO agentrsi_snapshots (tenant_id, stream_id, stream_version, state_schema_version, state_bytes, state_hash, head_event_hash, policy_interpreter_version) VALUES ($1, $2, $3, $4, $5, $6, $7, $8) ON CONFLICT (tenant_id, stream_id, stream_version) DO UPDATE SET state_schema_version = EXCLUDED.state_schema_version, state_bytes = EXCLUDED.state_bytes, state_hash = EXCLUDED.state_hash, head_event_hash = EXCLUDED.head_event_hash, policy_interpreter_version = EXCLUDED.policy_interpreter_version",
            &[
                &tenant.as_str(),
                &stream_id.as_str(),
                &v,
                &sv,
                &state_bytes,
                &state_hash_hex,
                &head_hex,
                &policy_interpreter_version,
            ],
        )?;
        tx.commit()?;
        Ok(())
    }

    pub fn load_snapshot(
        &self,
        tenant: &TenantId,
        stream_id: &StreamId,
    ) -> Result<Option<SnapshotRow>, PostgresStoreError> {
        let mut client = self.lock()?;
        let mut tx = client.transaction()?;
        set_tenant(&mut tx, tenant)?;
        let row = tx.query_opt(
            "SELECT stream_version, state_bytes, state_hash, head_event_hash FROM agentrsi_snapshots WHERE tenant_id = $1 AND stream_id = $2 ORDER BY stream_version DESC LIMIT 1",
            &[&tenant.as_str(), &stream_id.as_str()],
        )?;
        let Some(row) = row else {
            return Ok(None);
        };
        let version: i64 = row.get(0);
        let bytes: Vec<u8> = row.get(1);
        let hash: String = row.get(2);
        let head: String = row.get(3);
        let hash = Hash256::from_hex(&hash).map_err(|e| {
            PostgresStoreError::Corrupt(format!("invalid snapshot state_hash: {e}"))
        })?;
        let head = Hash256::from_hex(&head).map_err(|e| {
            PostgresStoreError::Corrupt(format!("invalid snapshot head_event_hash: {e}"))
        })?;
        Ok(Some((StreamVersion(version as u64), bytes, hash, head)))
    }

    /// Audit records visible to one tenant (RLS-enforced for `agentrsi_app`).
    pub fn audit_records_for(&self, tenant: &TenantId) -> Result<Vec<AuditRecord>, AppendError> {
        let mut client = self
            .client
            .lock()
            .map_err(|_| AppendError::StorageUnavailable)?;
        let mut tx = client.transaction().map_err(map_pg)?;
        set_tenant_append(&mut tx, tenant)?;
        let rows = tx
            .query(
                "SELECT record_bytes FROM agentrsi_audit_records WHERE tenant_id = $1 ORDER BY ord",
                &[&tenant.as_str()],
            )
            .map_err(map_pg)?;
        let mut out = Vec::with_capacity(rows.len());
        for row in rows {
            let bytes: Vec<u8> = row.get(0);
            let record = serde_json::from_slice::<AuditRecord>(&bytes)
                .map_err(|e| AppendError::Other(format!("corrupt persisted audit record: {e}")))?;
            out.push(record);
        }
        Ok(out)
    }

    /// Export the installed PostgreSQL store as a row-level snapshot for
    /// migration verification and idempotent re-runs.
    pub fn export_migration(&self) -> Result<StoreMigrationData, AppendError> {
        let mut client = self
            .client
            .lock()
            .map_err(|_| AppendError::StorageUnavailable)?;
        let mut tx = client.transaction().map_err(map_pg)?;
        let data = export_migration_tx(&mut tx)?;
        tx.commit().map_err(map_pg)?;
        Ok(data)
    }

    /// Atomically import a SQLite migration snapshot into an empty PostgreSQL
    /// store. The whole import is one transaction, verified by re-exporting
    /// and comparing the deterministic digest. A re-run against an already
    /// identical target is a no-op; a non-empty, different target is refused.
    ///
    /// The connection must be the schema owner, a superuser, or have BYPASSRLS
    /// because the migration must see and verify every tenant's rows.
    pub fn import_migration(
        &self,
        data: &StoreMigrationData,
    ) -> Result<MigrationReport, AppendError> {
        let source_digest = migration_digest(data)?.to_hex();
        let mut client = self
            .client
            .lock()
            .map_err(|_| AppendError::StorageUnavailable)?;
        let mut tx = client.transaction().map_err(map_pg)?;
        let can_bypass: bool = tx
            .query_one(
                "SELECT current_setting('is_superuser') = 'on' OR (SELECT rolbypassrls FROM pg_roles WHERE rolname = current_user) OR EXISTS (SELECT 1 FROM pg_tables WHERE schemaname = current_schema() AND tablename = 'agentrsi_streams' AND tableowner = current_user)",
                &[],
            )
            .map_err(map_pg)?
            .get(0);
        if !can_bypass {
            return Err(AppendError::Other(
                "migration requires a schema owner, superuser, or BYPASSRLS connection".into(),
            ));
        }
        let existing = export_migration_tx(&mut tx)?;
        if existing == *data {
            tx.commit().map_err(map_pg)?;
            return Ok(migration_report(
                "already_migrated",
                &source_digest,
                &source_digest,
                data,
            ));
        }
        if existing != StoreMigrationData::default() {
            return Err(AppendError::Conflict(
                "target PostgreSQL store is not empty; refusing to merge a migration".into(),
            ));
        }

        for row in &data.streams {
            tx.execute(
                "INSERT INTO agentrsi_streams (tenant_id, stream_id, stream_type, current_version, head_hash) VALUES ($1, $2, $3, $4, $5)",
                &[
                    &row.tenant_id,
                    &row.stream_id,
                    &row.stream_type,
                    &row.current_version,
                    &row.head_hash,
                ],
            )
            .map_err(map_pg)?;
        }
        for row in &data.events {
            tx.execute(
                "INSERT INTO agentrsi_events (tenant_id, stream_id, stream_version, event_id, event_type, schema_version, actor, recorded_at, command_id, policy_hash, previous_hash, content_bytes, envelope_bytes, event_hash) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14)",
                &[
                    &row.tenant_id,
                    &row.stream_id,
                    &row.stream_version,
                    &row.event_id,
                    &row.event_type,
                    &row.schema_version,
                    &row.actor,
                    &row.recorded_at,
                    &row.command_id,
                    &row.policy_hash,
                    &row.previous_hash,
                    &row.content_bytes,
                    &row.envelope_bytes,
                    &row.event_hash,
                ],
            )
            .map_err(map_pg)?;
        }
        for row in &data.commands {
            tx.execute(
                "INSERT INTO agentrsi_commands (tenant_id, command_id, stream_id, actor, request_hash, policy_ref, outcome, decision_hash, rejection, event_from, event_to, result_version, head_hash, recorded_at) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14)",
                &[
                    &row.tenant_id,
                    &row.command_id,
                    &row.stream_id,
                    &row.actor,
                    &row.request_hash,
                    &row.policy_ref,
                    &row.outcome,
                    &row.decision_hash,
                    &row.rejection,
                    &row.event_from,
                    &row.event_to,
                    &row.result_version,
                    &row.head_hash,
                    &row.recorded_at,
                ],
            )
            .map_err(map_pg)?;
        }
        for row in &data.decision_evidence {
            tx.execute(
                "INSERT INTO agentrsi_decision_evidence (tenant_id, command_id, stream_id, decision_hash, evidence_bytes, recorded_at) VALUES ($1, $2, $3, $4, $5, $6)",
                &[
                    &row.tenant_id,
                    &row.command_id,
                    &row.stream_id,
                    &row.decision_hash,
                    &row.evidence_bytes,
                    &row.recorded_at,
                ],
            )
            .map_err(map_pg)?;
        }
        for row in &data.audit_records {
            tx.execute(
                "INSERT INTO agentrsi_audit_records (tenant_id, audit_id, stream_id, engine_id, sequence, decision_hash, command_hash, policy_hash, record_bytes, record_hash, previous_hash, recorded_at) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12)",
                &[
                    &row.tenant_id,
                    &row.audit_id,
                    &row.stream_id,
                    &row.engine_id,
                    &row.sequence,
                    &row.decision_hash,
                    &row.command_hash,
                    &row.policy_hash,
                    &row.record_bytes,
                    &row.record_hash,
                    &row.previous_hash,
                    &row.recorded_at,
                ],
            )
            .map_err(map_pg)?;
        }
        for row in &data.outbox {
            tx.execute(
                "INSERT INTO agentrsi_outbox (tenant_id, message_id, stream_id, stream_version, destination, payload_bytes, status, attempt_count, available_at, claimed_by, published_at) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)",
                &[
                    &row.tenant_id,
                    &row.message_id,
                    &row.stream_id,
                    &row.stream_version,
                    &row.destination,
                    &row.payload_bytes,
                    &row.status,
                    &row.attempt_count,
                    &row.available_at,
                    &row.claimed_by,
                    &row.published_at,
                ],
            )
            .map_err(map_pg)?;
        }
        for row in &data.resource_locks {
            tx.execute(
                "INSERT INTO agentrsi_resource_locks (resource_id, holder, task_id, version, head_hash, contention_count) VALUES ($1, $2, $3, $4, $5, $6)",
                &[
                    &row.resource_id,
                    &row.holder,
                    &row.task_id,
                    &row.version,
                    &row.head_hash,
                    &row.contention_count,
                ],
            )
            .map_err(map_pg)?;
        }
        for row in &data.snapshots {
            tx.execute(
                "INSERT INTO agentrsi_snapshots (tenant_id, stream_id, stream_version, state_schema_version, state_bytes, state_hash, head_event_hash, policy_interpreter_version) VALUES ($1, $2, $3, $4, $5, $6, $7, $8)",
                &[
                    &row.tenant_id,
                    &row.stream_id,
                    &row.stream_version,
                    &row.state_schema_version,
                    &row.state_bytes,
                    &row.state_hash,
                    &row.head_event_hash,
                    &row.policy_interpreter_version,
                ],
            )
            .map_err(map_pg)?;
        }
        for row in &data.policy_revisions {
            tx.execute(
                "INSERT INTO agentrsi_policy_revisions (policy_id, version, content_hash, ruleset_hash, canonical_bytes, approval_context) VALUES ($1, $2, $3, $4, $5, $6)",
                &[
                    &row.policy_id,
                    &row.version,
                    &row.content_hash,
                    &row.ruleset_hash,
                    &row.canonical_bytes,
                    &row.approval_context,
                ],
            )
            .map_err(map_pg)?;
        }

        let verified = export_migration_tx(&mut tx)?;
        let target_digest = migration_digest(&verified)?.to_hex();
        if verified != *data {
            return Err(AppendError::Other(format!(
                "migration verification mismatch: source {source_digest} target {target_digest}"
            )));
        }
        tx.commit().map_err(map_pg)?;
        Ok(migration_report(
            "migrated",
            &source_digest,
            &target_digest,
            data,
        ))
    }
}

fn migration_report(
    status: &str,
    source_digest: &str,
    target_digest: &str,
    data: &StoreMigrationData,
) -> MigrationReport {
    MigrationReport {
        status: status.into(),
        source_digest: source_digest.into(),
        target_digest: target_digest.into(),
        streams: data.streams.len(),
        events: data.events.len(),
        commands: data.commands.len(),
        audit_records: data.audit_records.len(),
        outbox: data.outbox.len(),
        snapshots: data.snapshots.len(),
    }
}

fn export_migration_tx(tx: &mut Transaction<'_>) -> Result<StoreMigrationData, AppendError> {
    let stream_rows = tx.query(
        "SELECT tenant_id, stream_id, stream_type, current_version, head_hash FROM agentrsi_streams",
        &[],
    ).map_err(map_pg)?;
    let streams = stream_rows
        .iter()
        .map(|row| MigrationStream {
            tenant_id: row.get(0),
            stream_id: row.get(1),
            stream_type: row.get(2),
            current_version: row.get(3),
            head_hash: row.get(4),
        })
        .collect();
    let event_rows = tx.query(
        "SELECT tenant_id, stream_id, stream_version, event_id, event_type, schema_version, actor, recorded_at, command_id, policy_hash, previous_hash, content_bytes, envelope_bytes, event_hash FROM agentrsi_events",
        &[],
    ).map_err(map_pg)?;
    let events = event_rows
        .iter()
        .map(|row| MigrationEvent {
            tenant_id: row.get(0),
            stream_id: row.get(1),
            stream_version: row.get(2),
            event_id: row.get(3),
            event_type: row.get(4),
            schema_version: row.get(5),
            actor: row.get(6),
            recorded_at: row.get(7),
            command_id: row.get(8),
            policy_hash: row.get(9),
            previous_hash: row.get(10),
            content_bytes: row.get(11),
            envelope_bytes: row.get(12),
            event_hash: row.get(13),
        })
        .collect();
    let command_rows = tx.query(
        "SELECT tenant_id, command_id, stream_id, actor, request_hash, policy_ref, outcome, decision_hash, rejection, event_from, event_to, result_version, head_hash, recorded_at FROM agentrsi_commands",
        &[],
    ).map_err(map_pg)?;
    let commands = command_rows
        .iter()
        .map(|row| MigrationCommand {
            tenant_id: row.get(0),
            command_id: row.get(1),
            stream_id: row.get(2),
            actor: row.get(3),
            request_hash: row.get(4),
            policy_ref: row.get(5),
            outcome: row.get(6),
            decision_hash: row.get(7),
            rejection: row.get(8),
            event_from: row.get(9),
            event_to: row.get(10),
            result_version: row.get(11),
            head_hash: row.get(12),
            recorded_at: row.get(13),
        })
        .collect();
    let evidence_rows = tx.query(
        "SELECT tenant_id, command_id, stream_id, decision_hash, evidence_bytes, recorded_at FROM agentrsi_decision_evidence",
        &[],
    ).map_err(map_pg)?;
    let decision_evidence = evidence_rows
        .iter()
        .map(|row| MigrationDecisionEvidence {
            tenant_id: row.get(0),
            command_id: row.get(1),
            stream_id: row.get(2),
            decision_hash: row.get(3),
            evidence_bytes: row.get(4),
            recorded_at: row.get(5),
        })
        .collect();
    let audit_rows = tx.query(
        "SELECT tenant_id, audit_id, stream_id, engine_id, sequence, decision_hash, command_hash, policy_hash, record_bytes, record_hash, previous_hash, recorded_at FROM agentrsi_audit_records ORDER BY ord",
        &[],
    ).map_err(map_pg)?;
    let audit_records = audit_rows
        .iter()
        .map(|row| MigrationAuditRecord {
            tenant_id: row.get(0),
            audit_id: row.get(1),
            stream_id: row.get(2),
            engine_id: row.get(3),
            sequence: row.get(4),
            decision_hash: row.get(5),
            command_hash: row.get(6),
            policy_hash: row.get(7),
            record_bytes: row.get(8),
            record_hash: row.get(9),
            previous_hash: row.get(10),
            recorded_at: row.get(11),
        })
        .collect();
    let outbox_rows = tx.query(
        "SELECT tenant_id, message_id, stream_id, stream_version, destination, payload_bytes, status, attempt_count, available_at, claimed_by, published_at FROM agentrsi_outbox ORDER BY ord",
        &[],
    ).map_err(map_pg)?;
    let outbox = outbox_rows
        .iter()
        .map(|row| MigrationOutbox {
            tenant_id: row.get(0),
            message_id: row.get(1),
            stream_id: row.get(2),
            stream_version: row.get(3),
            destination: row.get(4),
            payload_bytes: row.get(5),
            status: row.get(6),
            attempt_count: row.get(7),
            available_at: row.get(8),
            claimed_by: row.get(9),
            published_at: row.get(10),
        })
        .collect();
    let resource_rows = tx.query(
        "SELECT resource_id, holder, task_id, version, head_hash, contention_count FROM agentrsi_resource_locks",
        &[],
    ).map_err(map_pg)?;
    let resource_locks = resource_rows
        .iter()
        .map(|row| MigrationResourceLock {
            resource_id: row.get(0),
            holder: row.get(1),
            task_id: row.get(2),
            version: row.get(3),
            head_hash: row.get(4),
            contention_count: row.get(5),
        })
        .collect();
    let snapshot_rows = tx.query(
        "SELECT tenant_id, stream_id, stream_version, state_schema_version, state_bytes, state_hash, head_event_hash, policy_interpreter_version FROM agentrsi_snapshots",
        &[],
    ).map_err(map_pg)?;
    let snapshots = snapshot_rows
        .iter()
        .map(|row| MigrationSnapshot {
            tenant_id: row.get(0),
            stream_id: row.get(1),
            stream_version: row.get(2),
            state_schema_version: row.get(3),
            state_bytes: row.get(4),
            state_hash: row.get(5),
            head_event_hash: row.get(6),
            policy_interpreter_version: row.get(7),
        })
        .collect();
    let policy_rows = tx.query(
        "SELECT policy_id, version, content_hash, ruleset_hash, canonical_bytes, approval_context FROM agentrsi_policy_revisions",
        &[],
    ).map_err(map_pg)?;
    let policy_revisions = policy_rows
        .iter()
        .map(|row| MigrationPolicyRevision {
            policy_id: row.get(0),
            version: row.get(1),
            content_hash: row.get(2),
            ruleset_hash: row.get(3),
            canonical_bytes: row.get(4),
            approval_context: row.get(5),
        })
        .collect();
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

fn advisory_key(parts: &[&str]) -> i64 {
    let mut buf = Vec::with_capacity(LOCK_DOMAIN.len() + 64);
    buf.extend_from_slice(LOCK_DOMAIN);
    for part in parts {
        buf.extend_from_slice(&(part.len() as u64).to_be_bytes());
        buf.extend_from_slice(part.as_bytes());
    }
    let hex = sha256(&buf).to_hex();
    u64::from_str_radix(&hex[..16], 16).expect("hex digest prefix") as i64
}

fn set_tenant(tx: &mut Transaction<'_>, tenant: &TenantId) -> Result<(), PostgresStoreError> {
    tx.execute(
        "SELECT set_config($1, $2, true)",
        &[&TENANT_SETTING, &tenant.as_str()],
    )?;
    Ok(())
}

fn set_tenant_append(tx: &mut Transaction<'_>, tenant: &TenantId) -> Result<(), AppendError> {
    tx.execute(
        "SELECT set_config($1, $2, true)",
        &[&TENANT_SETTING, &tenant.as_str()],
    )
    .map_err(map_pg)?;
    Ok(())
}

fn map_pg(e: postgres::Error) -> AppendError {
    if let Some(db) = e.as_db_error() {
        if db.code().code().starts_with("23") {
            return AppendError::Conflict(format!(
                "postgres constraint violation {}",
                db.code().code()
            ));
        }
    }
    AppendError::StorageUnavailable
}

fn lookup_command(
    tx: &mut Transaction<'_>,
    tenant: &TenantId,
    command_id: &CommandId,
) -> Result<Option<AppendReceipt>, AppendError> {
    let row = tx
        .query_opt(
            "SELECT stream_id, actor, request_hash, policy_ref, outcome, decision_hash, rejection, event_from, event_to, result_version, head_hash, recorded_at FROM agentrsi_commands WHERE tenant_id = $1 AND command_id = $2",
            &[&tenant.as_str(), &command_id.as_str()],
        )
        .map_err(map_pg)?;
    let Some(row) = row else {
        return Ok(None);
    };
    let stream_id: String = row.get(0);
    let actor: String = row.get(1);
    let request_hash: String = row.get(2);
    let policy_ref: Option<String> = row.get(3);
    let outcome: String = row.get(4);
    let decision_hash: String = row.get(5);
    let rejection: Option<String> = row.get(6);
    let event_from: Option<i64> = row.get(7);
    let event_to: Option<i64> = row.get(8);
    let result_version: i64 = row.get(9);
    let head_hash: String = row.get(10);
    let recorded_at: String = row.get(11);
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
            )));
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

fn record_matches(receipt: &AppendReceipt, request: &AppendRequest) -> bool {
    receipt.stream_id == request.stream_id
        && receipt.actor == request.actor
        && receipt.tenant == request.tenant
        && receipt.request_hash == request.request_hash
        && receipt.policy_ref == request.policy_ref
}

fn validate_request(tx: &mut Transaction<'_>, request: &AppendRequest) -> Result<(), AppendError> {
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

    let current = tx
        .query_opt(
            "SELECT current_version, head_hash FROM agentrsi_streams WHERE tenant_id = $1 AND stream_id = $2",
            &[&request.tenant.as_str(), &request.stream_id.as_str()],
        )
        .map_err(map_pg)?;
    let (current_version, head_hash) = match current {
        Some(row) => {
            let v: i64 = row.get(0);
            let h: String = row.get(1);
            (
                StreamVersion(v as u64),
                Hash256::from_hex(&h).map_err(|_| AppendError::InvalidChain)?,
            )
        }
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
        let version = current_version.0 as i64;
        tx.query_opt(
            "SELECT event_id FROM agentrsi_events WHERE tenant_id = $1 AND stream_id = $2 AND stream_version = $3",
            &[&request.tenant.as_str(), &request.stream_id.as_str(), &version],
        )
        .map_err(map_pg)?
        .map(|row| agentrsi_types::EventId::from_verified(row.get::<_, String>(0)))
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
        } else if event.content.previous_hash != Some(expected_prev_hash)
            || event.content.previous_event_id != expected_prev_id
        {
            return Err(AppendError::InvalidChain);
        }
        expected_prev_hash = event.hash;
        expected_prev_id = Some(event.content.event_id.clone());
        expected_version = next_version;
    }

    let mut pending_audit: BTreeMap<String, Vec<u8>> = BTreeMap::new();
    for record in &request.audit_records {
        if record.stream_id != request.stream_id {
            return Err(AppendError::InvalidChain);
        }
        let bytes = serde_json::to_vec(record).map_err(|e| AppendError::Other(e.to_string()))?;
        let existing = tx
            .query_opt(
                "SELECT record_bytes FROM agentrsi_audit_records WHERE tenant_id = $1 AND audit_id = $2",
                &[&request.tenant.as_str(), &record.audit_id.as_str()],
            )
            .map_err(map_pg)?;
        if let Some(row) = existing {
            let existing: Vec<u8> = row.get(0);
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

    let mut pending_outbox: BTreeMap<String, Vec<u8>> = BTreeMap::new();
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
        let existing = tx
            .query_opt(
                "SELECT stream_id, stream_version, destination, payload_bytes FROM agentrsi_outbox WHERE tenant_id = $1 AND message_id = $2",
                &[&request.tenant.as_str(), &message.message_id.as_str()],
            )
            .map_err(map_pg)?;
        if let Some(row) = existing {
            let stream: String = row.get(0);
            let version: i64 = row.get(1);
            let destination: String = row.get(2);
            let payload: Vec<u8> = row.get(3);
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
        let existing = tx
            .query_opt(
                "SELECT version, holder, task_id FROM agentrsi_resource_locks WHERE resource_id = $1",
                &[&update.resource_id],
            )
            .map_err(map_pg)?;
        if let Some(row) = existing {
            let version: i64 = row.get(0);
            let holder: Option<String> = row.get(1);
            let task_id: Option<String> = row.get(2);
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
    tx: &mut Transaction<'_>,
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

    let current = tx
        .query_opt(
            "SELECT current_version, head_hash FROM agentrsi_streams WHERE tenant_id = $1 AND stream_id = $2",
            &[&request.tenant.as_str(), &request.stream_id.as_str()],
        )
        .map_err(map_pg)?;
    let current_head = match current {
        Some(row) => {
            let h: String = row.get(1);
            Hash256::from_hex(&h).map_err(|_| AppendError::InvalidChain)?
        }
        None => Hash256::ZERO,
    };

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

    // 3. Stream row + events. Rejected commands (no events) must not create
    //    a stream row or move the head at all.
    if !request.events.is_empty() {
        let stream_type = request
            .stream_id
            .as_str()
            .split(':')
            .next()
            .unwrap_or("unknown");
        let zero_hex = Hash256::ZERO.to_hex();
        tx.execute(
            "INSERT INTO agentrsi_streams (tenant_id, stream_id, stream_type, current_version, head_hash) VALUES ($1, $2, $3, 0, $4) ON CONFLICT (tenant_id, stream_id) DO NOTHING",
            &[
                &request.tenant.as_str(),
                &request.stream_id.as_str(),
                &stream_type,
                &zero_hex,
            ],
        )
        .map_err(map_pg)?;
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
            let version = event.stream_version().0 as i64;
            let schema_version = event.content.schema_version.0 as i64;
            let previous_hash = event
                .content
                .previous_hash
                .map(|h| h.to_hex())
                .unwrap_or_default();
            let event_hash = event.hash.to_hex();
            tx.execute(
                "INSERT INTO agentrsi_events (tenant_id, stream_id, stream_version, event_id, event_type, schema_version, actor, recorded_at, command_id, policy_hash, previous_hash, content_bytes, envelope_bytes, event_hash) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14)",
                &[
                    &request.tenant.as_str(),
                    &request.stream_id.as_str(),
                    &version,
                    &event.content.event_id.as_str(),
                    &event.content.event_type,
                    &schema_version,
                    &event.content.actor.as_str(),
                    &event.content.recorded_at,
                    &event.content.command_id.as_str(),
                    &policy_hash,
                    &previous_hash,
                    &content_bytes,
                    &envelope_bytes,
                    &event_hash,
                ],
            )
            .map_err(map_pg)?;
        }
        let last_version_i = last_version.0 as i64;
        let head_hex = head_hash.to_hex();
        tx.execute(
            "UPDATE agentrsi_streams SET current_version = $1, head_hash = $2 WHERE tenant_id = $3 AND stream_id = $4",
            &[
                &last_version_i,
                &head_hex,
                &request.tenant.as_str(),
                &request.stream_id.as_str(),
            ],
        )
        .map_err(map_pg)?;
    }

    // 4. Audit records with per-stream sequence and record hash chain.
    for record in &request.audit_records {
        let bytes =
            serde_json::to_vec(record).map_err(|_| AppendError::Other("serialize".into()))?;
        let existing = tx
            .query_opt(
                "SELECT record_bytes FROM agentrsi_audit_records WHERE tenant_id = $1 AND audit_id = $2",
                &[&request.tenant.as_str(), &record.audit_id.as_str()],
            )
            .map_err(map_pg)?;
        if existing.is_some() {
            continue; // identical content was validated above
        }
        let last = tx
            .query_opt(
                "SELECT sequence, record_hash FROM agentrsi_audit_records WHERE tenant_id = $1 AND stream_id = $2 ORDER BY sequence DESC LIMIT 1",
                &[&request.tenant.as_str(), &request.stream_id.as_str()],
            )
            .map_err(map_pg)?;
        let (sequence, previous_hash) = match last {
            Some(row) => {
                let seq: i64 = row.get(0);
                let hash: String = row.get(1);
                (seq + 1, hash)
            }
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
        let recorded_at = if record.recorded_at.trim().is_empty() {
            request.recorded_at.as_str()
        } else {
            record.recorded_at.as_str()
        };
        tx.execute(
            "INSERT INTO agentrsi_audit_records (tenant_id, audit_id, stream_id, engine_id, sequence, decision_hash, command_hash, policy_hash, record_bytes, record_hash, previous_hash, recorded_at) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12)",
            &[
                &request.tenant.as_str(),
                &record.audit_id.as_str(),
                &request.stream_id.as_str(),
                &record.engine_id,
                &sequence,
                &record.decision_hash.to_hex(),
                &record.command_hash.to_hex(),
                &policy_hash,
                &bytes,
                &record_hash,
                &previous_hash,
                &recorded_at,
            ],
        )
        .map_err(map_pg)?;
    }

    // 5. Outbox rows (collision checked above; identical ids skipped).
    for message in &request.outbox {
        let exists = tx
            .query_opt(
                "SELECT 1 FROM agentrsi_outbox WHERE tenant_id = $1 AND message_id = $2",
                &[&request.tenant.as_str(), &message.message_id.as_str()],
            )
            .map_err(map_pg)?;
        if exists.is_some() {
            continue;
        }
        let payload = serde_json::to_vec(&message.payload)
            .map_err(|_| AppendError::Other("serialize".into()))?;
        let version = message.stream_version.0 as i64;
        tx.execute(
            "INSERT INTO agentrsi_outbox (tenant_id, message_id, stream_id, stream_version, destination, payload_bytes, status, attempt_count, available_at, claimed_by) VALUES ($1, $2, $3, $4, $5, $6, 'pending', 0, $7, NULL)",
            &[
                &request.tenant.as_str(),
                &message.message_id.as_str(),
                &message.stream_id.as_str(),
                &version,
                &message.destination,
                &payload,
                &request.recorded_at.as_str(),
            ],
        )
        .map_err(map_pg)?;
    }

    // 6. Shared-resource state updates.
    for update in &request.resource_updates {
        let existing = tx
            .query_opt(
                "SELECT version FROM agentrsi_resource_locks WHERE resource_id = $1",
                &[&update.resource_id],
            )
            .map_err(map_pg)?;
        let existing_version = existing.map(|row| row.get::<_, i64>(0));
        if existing_version == Some(update.version.0 as i64) {
            continue;
        }
        let version = update.version.0 as i64;
        let holder = update.holder.as_ref().map(|h| h.as_str());
        let task_id = update.task_id.as_ref().map(|t| t.as_str());
        let head_hash = update.head_hash.to_hex();
        let contention = update.contention_count as i64;
        tx.execute(
            "INSERT INTO agentrsi_resource_locks (resource_id, holder, task_id, version, head_hash, contention_count) VALUES ($1, $2, $3, $4, $5, $6) ON CONFLICT (resource_id) DO UPDATE SET holder = EXCLUDED.holder, task_id = EXCLUDED.task_id, version = EXCLUDED.version, head_hash = EXCLUDED.head_hash, contention_count = EXCLUDED.contention_count",
            &[
                &update.resource_id,
                &holder,
                &task_id,
                &version,
                &head_hash,
                &contention,
            ],
        )
        .map_err(map_pg)?;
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
    let last_version_i = last_version.0 as i64;
    let head_hex = head_hash.to_hex();
    tx.execute(
        "INSERT INTO agentrsi_commands (tenant_id, command_id, stream_id, actor, request_hash, policy_ref, outcome, decision_hash, rejection, event_from, event_to, result_version, head_hash, recorded_at) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14)",
        &[
            &request.tenant.as_str(),
            &request.command_id.as_str(),
            &request.stream_id.as_str(),
            &request.actor.as_str(),
            &request.request_hash.to_hex(),
            &policy_ref_json,
            &request.outcome.as_str(),
            &request.decision_hash.to_hex(),
            &rejection_json,
            &event_from,
            &event_to,
            &last_version_i,
            &head_hex,
            &request.recorded_at.as_str(),
        ],
    )
    .map_err(map_pg)?;
    let evidence = request
        .decision_evidence
        .as_ref()
        .map(serde_json::to_vec)
        .transpose()
        .map_err(|e| AppendError::Other(e.to_string()))?
        .ok_or_else(|| AppendError::Other("decision evidence missing".into()))?;
    tx.execute(
        "INSERT INTO agentrsi_decision_evidence (tenant_id, command_id, stream_id, decision_hash, evidence_bytes, recorded_at) VALUES ($1, $2, $3, $4, $5, $6)",
        &[
            &request.tenant.as_str(),
            &request.command_id.as_str(),
            &request.stream_id.as_str(),
            &request.decision_hash.to_hex(),
            &evidence,
            &request.recorded_at.as_str(),
        ],
    )
    .map_err(map_pg)?;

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

fn row_to_resource(row: &postgres::Row) -> Result<ResourceState, AppendError> {
    let id: String = row.get(0);
    let holder: Option<String> = row.get(1);
    let task: Option<String> = row.get(2);
    let version: i64 = row.get(3);
    let hash: String = row.get(4);
    let contention: i64 = row.get(5);
    Ok(ResourceState {
        resource_id: id,
        holder: holder.map(agentrsi_types::ActorId::from_verified),
        task_id: task.map(StreamId::from_verified),
        version: StreamVersion(version as u64),
        head_hash: Hash256::from_hex(&hash).map_err(|_| AppendError::InvalidChain)?,
        contention_count: contention as u64,
    })
}

impl EventStore for PostgresEventStore {
    fn read_stream(
        &self,
        tenant: &TenantId,
        stream_id: &StreamId,
        from: StreamVersion,
        limit: usize,
    ) -> Result<Vec<EventEnvelope>, AppendError> {
        let mut client = self
            .client
            .lock()
            .map_err(|_| AppendError::StorageUnavailable)?;
        let mut tx = client.transaction().map_err(map_pg)?;
        set_tenant_append(&mut tx, tenant)?;
        let from_i = from.0 as i64;
        // `usize::MAX` means "no limit" to callers such as the PyO3 session.
        // Casting it to i64 produces -1, which PostgreSQL rejects; clamp to
        // the largest valid LIMIT instead.
        let limit_i = i64::try_from(limit).unwrap_or(i64::MAX);
        let rows = tx
            .query(
                "SELECT envelope_bytes FROM agentrsi_events WHERE tenant_id = $1 AND stream_id = $2 AND stream_version >= $3 ORDER BY stream_version LIMIT $4",
                &[&tenant.as_str(), &stream_id.as_str(), &from_i, &limit_i],
            )
            .map_err(map_pg)?;
        let mut out = Vec::with_capacity(rows.len());
        for row in rows {
            let bytes: Vec<u8> = row.get(0);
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
        let mut client = self
            .client
            .lock()
            .map_err(|_| AppendError::StorageUnavailable)?;
        let mut tx = client.transaction().map_err(map_pg)?;
        set_tenant_append(&mut tx, tenant)?;
        let row = tx
            .query_opt(
                "SELECT stream_id, current_version, head_hash FROM agentrsi_streams WHERE tenant_id = $1 AND stream_id = $2",
                &[&tenant.as_str(), &stream_id.as_str()],
            )
            .map_err(map_pg)?;
        let Some(row) = row else {
            return Ok(None);
        };
        let id: String = row.get(0);
        let version: i64 = row.get(1);
        let hash: String = row.get(2);
        Ok(Some(StreamHead {
            stream_id: StreamId::from_verified(id),
            version: StreamVersion(version as u64),
            head_hash: Hash256::from_hex(&hash).map_err(|_| AppendError::InvalidChain)?,
        }))
    }

    fn append(&self, request: AppendRequest) -> Result<AppendReceipt, AppendError> {
        let mut client = self
            .client
            .lock()
            .map_err(|_| AppendError::StorageUnavailable)?;
        let mut tx = client.transaction().map_err(map_pg)?;
        set_tenant_append(&mut tx, &request.tenant)?;
        let stream_key = advisory_key(&[
            "stream",
            request.tenant.as_str(),
            request.stream_id.as_str(),
        ]);
        tx.execute("SELECT pg_advisory_xact_lock($1)", &[&stream_key])
            .map_err(map_pg)?;
        let mut resource_keys: Vec<i64> = request
            .resource_updates
            .iter()
            .map(|u| advisory_key(&["resource", u.resource_id.as_str()]))
            .collect();
        resource_keys.sort_unstable();
        resource_keys.dedup();
        for key in resource_keys {
            tx.execute("SELECT pg_advisory_xact_lock($1)", &[&key])
                .map_err(map_pg)?;
        }
        let receipt = append_in_transaction(&mut tx, &request)?;
        tx.commit().map_err(map_pg)?;
        Ok(receipt)
    }

    fn audit_records(&self) -> Result<Vec<AuditRecord>, AppendError> {
        let mut client = self
            .client
            .lock()
            .map_err(|_| AppendError::StorageUnavailable)?;
        let rows = client
            .query(
                "SELECT record_bytes FROM agentrsi_audit_records ORDER BY ord",
                &[],
            )
            .map_err(map_pg)?;
        let mut out = Vec::with_capacity(rows.len());
        for row in rows {
            let bytes: Vec<u8> = row.get(0);
            let record = serde_json::from_slice::<AuditRecord>(&bytes)
                .map_err(|e| AppendError::Other(format!("corrupt persisted audit record: {e}")))?;
            out.push(record);
        }
        Ok(out)
    }

    fn audit_records_for(&self, tenant: &TenantId) -> Result<Vec<AuditRecord>, AppendError> {
        PostgresEventStore::audit_records_for(self, tenant)
    }

    fn outbox(&self) -> Result<Vec<OutboxMessage>, AppendError> {
        let mut client = self
            .client
            .lock()
            .map_err(|_| AppendError::StorageUnavailable)?;
        let rows = client
            .query(
                "SELECT tenant_id, message_id, stream_id, stream_version, destination, payload_bytes FROM agentrsi_outbox ORDER BY ord",
                &[],
            )
            .map_err(map_pg)?;
        let mut out = Vec::with_capacity(rows.len());
        for row in rows {
            let tenant: String = row.get(0);
            let id: String = row.get(1);
            let stream: String = row.get(2);
            let version: i64 = row.get(3);
            let destination: String = row.get(4);
            let payload: Vec<u8> = row.get(5);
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
        let mut client = self
            .client
            .lock()
            .map_err(|_| AppendError::StorageUnavailable)?;
        let rows = client
            .query(
                "SELECT tenant_id, message_id, stream_id, stream_version, destination, payload_bytes FROM agentrsi_outbox WHERE tenant_id = $1 ORDER BY ord",
                &[&tenant.as_str()],
            )
            .map_err(map_pg)?;
        let mut out = Vec::with_capacity(rows.len());
        for row in rows {
            let owner: String = row.get(0);
            let id: String = row.get(1);
            let stream: String = row.get(2);
            let version: i64 = row.get(3);
            let destination: String = row.get(4);
            let payload: Vec<u8> = row.get(5);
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
        let mut client = self
            .client
            .lock()
            .map_err(|_| AppendError::StorageUnavailable)?;
        let mut tx = client.transaction().map_err(map_pg)?;
        let limit_i = i64::try_from(limit).unwrap_or(i64::MAX);
        let rows = tx
            .query(
                "SELECT message_id, stream_id, stream_version, destination, payload_bytes FROM agentrsi_outbox WHERE tenant_id = $1 AND status IN ('pending', 'claimed') AND available_at <= $2 ORDER BY ord FOR UPDATE SKIP LOCKED LIMIT $3",
                &[&tenant.as_str(), &now, &limit_i],
            )
            .map_err(map_pg)?;
        let mut out = Vec::with_capacity(rows.len());
        for row in rows {
            let id: String = row.get(0);
            let stream: String = row.get(1);
            let version: i64 = row.get(2);
            let destination: String = row.get(3);
            let payload: Vec<u8> = row.get(4);
            tx.execute(
                "UPDATE agentrsi_outbox SET status = 'claimed', attempt_count = attempt_count + 1, available_at = $1, claimed_by = $2 WHERE tenant_id = $3 AND message_id = $4",
                &[&lease_until, &consumer_id, &tenant.as_str(), &id.as_str()],
            )
            .map_err(map_pg)?;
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
        tx.commit().map_err(map_pg)?;
        Ok(out)
    }

    fn ack_outbox(
        &self,
        tenant: &TenantId,
        message_id: &EventId,
        consumer_id: &str,
        at: &str,
    ) -> Result<bool, AppendError> {
        let mut client = self
            .client
            .lock()
            .map_err(|_| AppendError::StorageUnavailable)?;
        let changed = client
            .execute(
                "UPDATE agentrsi_outbox SET status = 'published', published_at = COALESCE(published_at, $1), claimed_by = NULL WHERE tenant_id = $2 AND message_id = $3 AND ((status = 'claimed' AND claimed_by = $4) OR status = 'published')",
                &[&at, &tenant.as_str(), &message_id.as_str(), &consumer_id],
            )
            .map_err(map_pg)?;
        Ok(changed > 0)
    }

    fn fail_outbox(
        &self,
        tenant: &TenantId,
        message_id: &EventId,
        consumer_id: &str,
        retry_at: &str,
    ) -> Result<bool, AppendError> {
        let mut client = self
            .client
            .lock()
            .map_err(|_| AppendError::StorageUnavailable)?;
        let changed = client
            .execute(
                "UPDATE agentrsi_outbox SET status = 'pending', available_at = $1, claimed_by = NULL WHERE tenant_id = $2 AND message_id = $3 AND status = 'claimed' AND claimed_by = $4",
                &[&retry_at, &tenant.as_str(), &message_id.as_str(), &consumer_id],
            )
            .map_err(map_pg)?;
        Ok(changed > 0)
    }

    fn command_record(
        &self,
        tenant: &TenantId,
        command_id: &CommandId,
    ) -> Result<Option<AppendReceipt>, AppendError> {
        let mut client = self
            .client
            .lock()
            .map_err(|_| AppendError::StorageUnavailable)?;
        let mut tx = client.transaction().map_err(map_pg)?;
        set_tenant_append(&mut tx, tenant)?;
        lookup_command(&mut tx, tenant, command_id)
    }

    fn decision_evidence(
        &self,
        tenant: &TenantId,
        command_id: &CommandId,
    ) -> Result<Option<Vec<u8>>, AppendError> {
        let mut client = self
            .client
            .lock()
            .map_err(|_| AppendError::StorageUnavailable)?;
        let mut tx = client.transaction().map_err(map_pg)?;
        set_tenant_append(&mut tx, tenant)?;
        let row = tx
            .query_opt(
                "SELECT evidence_bytes FROM agentrsi_decision_evidence WHERE tenant_id = $1 AND command_id = $2",
                &[&tenant.as_str(), &command_id.as_str()],
            )
            .map_err(map_pg)?;
        Ok(row.map(|row| row.get::<_, Vec<u8>>(0)))
    }

    fn resource_state(&self, resource_id: &str) -> Result<Option<ResourceState>, AppendError> {
        let mut client = self
            .client
            .lock()
            .map_err(|_| AppendError::StorageUnavailable)?;
        let row = client
            .query_opt(
                "SELECT resource_id, holder, task_id, version, head_hash, contention_count FROM agentrsi_resource_locks WHERE resource_id = $1",
                &[&resource_id],
            )
            .map_err(map_pg)?;
        row.as_ref().map(row_to_resource).transpose()
    }

    fn resource_states(&self) -> Result<Vec<ResourceState>, AppendError> {
        let mut client = self
            .client
            .lock()
            .map_err(|_| AppendError::StorageUnavailable)?;
        let rows = client
            .query(
                "SELECT resource_id, holder, task_id, version, head_hash, contention_count FROM agentrsi_resource_locks ORDER BY resource_id",
                &[],
            )
            .map_err(map_pg)?;
        rows.iter().map(row_to_resource).collect()
    }
}
