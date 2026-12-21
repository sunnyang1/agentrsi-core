#![forbid(unsafe_code)]
// PyO3's #[pyfunction] macro expands into an inferred conversion that clippy
// flags as redundant; this is generated code, not a hand-written conversion.
#![allow(clippy::useless_conversion)]
//! PyO3 binding (ADR-010/ADR-011). Exposes JSON functions only.
//! No governance logic lives here: decisions, receipts and evidence are
//! produced by the Rust kernel, runtime and atomic stores.

use std::path::Path;
use std::sync::Mutex;

use pyo3::exceptions::PyValueError;
use pyo3::prelude::*;

use agentrsi_audit::{verify_jsonl, AuditMode, AuditReport, Keyring, VerifyOptions};
use agentrsi_crypto::EventSigner;
use agentrsi_engine::Aggregate;
use agentrsi_governance::{
    DecisionContextSnapshot, GateEnv, TaskCommand, TaskState, DECISION_CONTEXT_SCHEMA_VERSION,
};
use agentrsi_runtime::{
    commit_outcome, prepare_context, CommandResult, EnvelopeFactory, RuntimeError,
};
use agentrsi_store::{EventStore, InMemoryEventStore};
use agentrsi_store_postgres::PostgresEventStore;
use agentrsi_store_sqlite::SqliteEventStore;
use agentrsi_types::{
    AppendError, AppendReceipt, AppendRequest, AuditRecord, CommandContext, CommandOutcome,
    EventEnvelope, EventId, MigrationReport, OutboxMessage, PolicySnapshot, ResourceState,
    StreamHead, StreamId, StreamVersion, TenantId,
};

/// decide_json(command_json, state_json, context_json, policy_json,
///             context_snapshot_json=None) -> JSON
///
/// Without a snapshot the external gate registries are absent and gates fail
/// closed; callers supply an immutable `DecisionContextSnapshot` for evidence.
#[pyfunction]
#[pyo3(signature = (command_json, state_json, context_json, policy_json, context_snapshot_json=None))]
fn decide_json(
    command_json: &str,
    state_json: &str,
    context_json: &str,
    policy_json: &str,
    context_snapshot_json: Option<&str>,
) -> PyResult<String> {
    let command: TaskCommand = serde_json::from_str(command_json)
        .map_err(|e| PyValueError::new_err(format!("invalid command: {e}")))?;
    let state: TaskState = serde_json::from_str(state_json)
        .map_err(|e| PyValueError::new_err(format!("invalid state: {e}")))?;
    let context: CommandContext = serde_json::from_str(context_json)
        .map_err(|e| PyValueError::new_err(format!("invalid context: {e}")))?;
    let policy: PolicySnapshot = serde_json::from_str(policy_json)
        .map_err(|e| PyValueError::new_err(format!("invalid policy: {e}")))?;
    let env = match context_snapshot_json {
        None => GateEnv::default(),
        Some(text) => {
            let snapshot: DecisionContextSnapshot = serde_json::from_str(text)
                .map_err(|e| PyValueError::new_err(format!("invalid context snapshot: {e}")))?;
            snapshot
                .validate_for(&context, &policy)
                .map_err(PyValueError::new_err)?;
            snapshot.gate_env_for(resource_id_for_command(&command))
        }
    };

    let outcome = state.decide_with_env(command, &context, &policy, &env);
    let value = match outcome {
        agentrsi_types::DecisionOutcome::Accepted(d) => serde_json::json!({
            "outcome": "accepted",
            "expected_version": d.expected_version.0,
            "events": d.events,
            "audit_records": d.audit_records,
            "outbox_intents": d.outbox_intents,
            "decision_hash": d.decision_hash.to_hex(),
        }),
        agentrsi_types::DecisionOutcome::Rejected { reason, audit } => serde_json::json!({
            "outcome": "rejected",
            "code": format!("{:?}", reason.code),
            "detail": reason.detail,
            "audit": audit,
        }),
    };
    serde_json::to_string(&value).map_err(|e| PyValueError::new_err(e.to_string()))
}

/// fold_json(state_json, event_json) -> JSON
#[pyfunction]
fn fold_json(state_json: &str, event_json: &str) -> PyResult<String> {
    let event: EventEnvelope = serde_json::from_str(event_json)
        .map_err(|e| PyValueError::new_err(format!("invalid event: {e}")))?;
    if let Ok(state) = serde_json::from_str::<TaskState>(state_json) {
        let next = state
            .fold(&event.content.payload)
            .map_err(|e| PyValueError::new_err(format!("fold failed: {e}")))?;
        let mut value =
            serde_json::to_value(&next).map_err(|e| PyValueError::new_err(e.to_string()))?;
        let obj = value
            .as_object_mut()
            .ok_or_else(|| PyValueError::new_err("folded state must be an object"))?;
        obj.insert(
            "version".into(),
            serde_json::json!(event.stream_version().0),
        );
        obj.insert("head_hash".into(), serde_json::json!(event.hash.to_hex()));
        return serde_json::to_string(&value).map_err(|e| PyValueError::new_err(e.to_string()));
    }
    let mut state: serde_json::Value = serde_json::from_str(state_json)
        .map_err(|e| PyValueError::new_err(format!("invalid state: {e}")))?;
    let obj = state
        .as_object_mut()
        .ok_or_else(|| PyValueError::new_err("state must be an object"))?;
    obj.insert(
        "version".into(),
        serde_json::json!(event.stream_version().0),
    );
    obj.insert("head_hash".into(), serde_json::json!(event.hash.to_hex()));
    serde_json::to_string(&state).map_err(|e| PyValueError::new_err(e.to_string()))
}

fn parse_mode(raw: &serde_json::Value) -> PyResult<AuditMode> {
    let value = raw
        .get("mode")
        .or_else(|| raw.get("audit_mode"))
        .or_else(|| raw.get("evidence_mode"));
    match value.and_then(|v| v.as_str()) {
        None | Some("full") => Ok(AuditMode::Full),
        Some("hash_only") | Some("hash-only") | Some("legacy") => Ok(AuditMode::HashOnly),
        Some(other) => Err(PyValueError::new_err(format!(
            "invalid audit mode {other} (expected full|hash_only)"
        ))),
    }
}

fn load_keyring_from_options(raw: &serde_json::Value) -> PyResult<Keyring> {
    if let Some(path_value) = raw.get("keyring_path") {
        let path = path_value
            .as_str()
            .ok_or_else(|| PyValueError::new_err("keyring_path must be a string"))?;
        let text = std::fs::read_to_string(path)
            .map_err(|e| PyValueError::new_err(format!("cannot read keyring {path}: {e}")))?;
        let value: serde_json::Value = serde_json::from_str(&text)
            .map_err(|e| PyValueError::new_err(format!("invalid keyring JSON {path}: {e}")))?;
        return Keyring::from_json(&value)
            .map_err(|e| PyValueError::new_err(format!("invalid keyring {path}: {e}")));
    }
    match raw.get("keyring") {
        None | Some(serde_json::Value::Null) => Ok(Keyring::new()),
        Some(serde_json::Value::String(path)) => {
            let text = std::fs::read_to_string(path)
                .map_err(|e| PyValueError::new_err(format!("cannot read keyring {path}: {e}")))?;
            let value: serde_json::Value = serde_json::from_str(&text)
                .map_err(|e| PyValueError::new_err(format!("invalid keyring JSON {path}: {e}")))?;
            Keyring::from_json(&value)
                .map_err(|e| PyValueError::new_err(format!("invalid keyring {path}: {e}")))
        }
        Some(value) => Keyring::from_json(value)
            .map_err(|e| PyValueError::new_err(format!("invalid keyring: {e}"))),
    }
}

/// verify_jsonl_binding(path, options_json) -> JSON list of audit reports
///
/// `options_json` accepts `{"policy": <PolicySnapshot>, "tenant": <str>,
/// "from": <u64>, "to": <u64>, "keyring": <keyring JSON or path>,
/// "mode": "full" | "hash_only"}`. Default mode is `full` (signatures are
/// required evidence); `hash_only` is the explicit legacy mode.
#[pyfunction]
fn verify_jsonl_binding(path: &str, options_json: &str) -> PyResult<String> {
    let text = std::fs::read_to_string(path)
        .map_err(|e| PyValueError::new_err(format!("cannot read {path}: {e}")))?;
    let lines: Vec<String> = text.lines().map(String::from).collect();
    let raw: serde_json::Value = if options_json.trim().is_empty() {
        serde_json::json!({})
    } else {
        serde_json::from_str(options_json)
            .map_err(|e| PyValueError::new_err(format!("invalid options: {e}")))?
    };
    let policy: Option<PolicySnapshot> = match raw.get("policy") {
        Some(value) if !value.is_null() => Some(
            serde_json::from_value(value.clone())
                .map_err(|e| PyValueError::new_err(format!("invalid policy: {e}")))?,
        ),
        _ => None,
    };
    let tenant: Option<TenantId> = match raw.get("tenant").and_then(|v| v.as_str()) {
        Some(value) => Some(
            TenantId::new(value)
                .map_err(|e| PyValueError::new_err(format!("invalid tenant: {e}")))?,
        ),
        None => None,
    };
    let from = raw
        .get("from")
        .and_then(|v| v.as_u64())
        .map(StreamVersion)
        .unwrap_or(StreamVersion::ZERO);
    let to = raw.get("to").and_then(|v| v.as_u64()).map(StreamVersion);
    let keyring = load_keyring_from_options(&raw)?;
    let mode = parse_mode(&raw)?;
    let options = VerifyOptions {
        from,
        to,
        keyring: &keyring,
        policy: policy.as_ref(),
        tenant: tenant.as_ref(),
        mode,
    };
    let reports: Vec<AuditReport> =
        verify_jsonl(&lines, &options).map_err(|e| PyValueError::new_err(e.to_string()))?;
    serde_json::to_string(&reports).map_err(|e| PyValueError::new_err(e.to_string()))
}

/// legacy_hash_json(event_json) -> hex hash (read-only v1 verifier)
#[pyfunction]
fn legacy_hash_json(event_json: &str) -> PyResult<String> {
    let value: serde_json::Value = serde_json::from_str(event_json)
        .map_err(|e| PyValueError::new_err(format!("invalid event: {e}")))?;
    let get = |key: &str| -> PyResult<String> {
        value
            .get(key)
            .and_then(|v| v.as_str())
            .map(str::to_owned)
            .ok_or_else(|| PyValueError::new_err(format!("missing {key}")))
    };
    let previous_event_id = value
        .get("previous_event_id")
        .and_then(|v| v.as_str())
        .or_else(|| value.get("previousEventId").and_then(|v| v.as_str()));
    let hash = agentrsi_crypto::event_hash_v1_legacy(
        &get("event_id")?,
        &get("concept_id")?,
        &get("event_type")?,
        &get("actor")?,
        &get("timestamp")?,
        value
            .get("payload")
            .ok_or_else(|| PyValueError::new_err("missing payload"))?,
        previous_event_id,
        value
            .get("prev_hash")
            .and_then(|v| v.as_str())
            .unwrap_or(""),
    );
    Ok(hash.to_hex())
}

/// migrate_sqlite_to_postgres_json(sqlite_path, postgres_url) -> JSON report
///
/// One atomic, verified row-level migration. Re-running against an already
/// identical PostgreSQL target returns `{"status":"already_migrated"}`;
/// a non-empty, different target is refused. The PostgreSQL connection must
/// be the schema owner or have BYPASSRLS.
#[pyfunction]
fn migrate_sqlite_to_postgres_json(sqlite_path: &str, postgres_url: &str) -> PyResult<String> {
    let source = SqliteEventStore::open(Path::new(sqlite_path))
        .map_err(|e| PyValueError::new_err(format!("open SQLite migration source: {e}")))?;
    let data = source
        .export_migration()
        .map_err(|e| PyValueError::new_err(format!("export SQLite migration source: {e}")))?;
    let target = PostgresEventStore::connect(postgres_url)
        .map_err(|e| PyValueError::new_err(format!("connect PostgreSQL migration target: {e}")))?;
    let report: MigrationReport = target
        .import_migration(&data)
        .map_err(|e| PyValueError::new_err(format!("import PostgreSQL migration target: {e}")))?;
    serde_json::to_string(&report).map_err(|e| PyValueError::new_err(e.to_string()))
}

/// Authoritative store backend for one session: SQLite, PostgreSQL, or
/// in-memory (tests / ephemeral use). Every write goes through one atomic
/// `EventStore::append` transaction; there is no JSONL write path.
enum BackendStore {
    Memory(InMemoryEventStore),
    Sqlite(SqliteEventStore),
    Postgres(PostgresEventStore),
}

impl EventStore for BackendStore {
    fn read_stream(
        &self,
        tenant: &TenantId,
        stream_id: &StreamId,
        from: StreamVersion,
        limit: usize,
    ) -> Result<Vec<EventEnvelope>, AppendError> {
        match self {
            Self::Memory(store) => store.read_stream(tenant, stream_id, from, limit),
            Self::Sqlite(store) => store.read_stream(tenant, stream_id, from, limit),
            Self::Postgres(store) => store.read_stream(tenant, stream_id, from, limit),
        }
    }

    fn head(
        &self,
        tenant: &TenantId,
        stream_id: &StreamId,
    ) -> Result<Option<StreamHead>, AppendError> {
        match self {
            Self::Memory(store) => store.head(tenant, stream_id),
            Self::Sqlite(store) => store.head(tenant, stream_id),
            Self::Postgres(store) => store.head(tenant, stream_id),
        }
    }

    fn append(&self, request: AppendRequest) -> Result<AppendReceipt, AppendError> {
        match self {
            Self::Memory(store) => store.append(request),
            Self::Sqlite(store) => store.append(request),
            Self::Postgres(store) => store.append(request),
        }
    }

    fn audit_records(&self) -> Result<Vec<AuditRecord>, AppendError> {
        match self {
            Self::Memory(store) => store.audit_records(),
            Self::Sqlite(store) => store.audit_records(),
            Self::Postgres(store) => store.audit_records(),
        }
    }

    fn audit_records_for(&self, tenant: &TenantId) -> Result<Vec<AuditRecord>, AppendError> {
        match self {
            Self::Memory(store) => store.audit_records_for(tenant),
            Self::Sqlite(store) => store.audit_records_for(tenant),
            Self::Postgres(store) => store.audit_records_for(tenant),
        }
    }

    fn outbox(&self) -> Result<Vec<OutboxMessage>, AppendError> {
        match self {
            Self::Memory(store) => store.outbox(),
            Self::Sqlite(store) => store.outbox(),
            Self::Postgres(store) => store.outbox(),
        }
    }

    fn outbox_for(&self, tenant: &TenantId) -> Result<Vec<OutboxMessage>, AppendError> {
        match self {
            Self::Memory(store) => store.outbox_for(tenant),
            Self::Sqlite(store) => store.outbox_for(tenant),
            Self::Postgres(store) => store.outbox_for(tenant),
        }
    }

    fn claim_outbox(
        &self,
        tenant: &TenantId,
        consumer_id: &str,
        limit: usize,
        now: &str,
        lease_until: &str,
    ) -> Result<Vec<OutboxMessage>, AppendError> {
        match self {
            Self::Memory(store) => store.claim_outbox(tenant, consumer_id, limit, now, lease_until),
            Self::Sqlite(store) => store.claim_outbox(tenant, consumer_id, limit, now, lease_until),
            Self::Postgres(store) => {
                store.claim_outbox(tenant, consumer_id, limit, now, lease_until)
            }
        }
    }

    fn ack_outbox(
        &self,
        tenant: &TenantId,
        message_id: &EventId,
        consumer_id: &str,
        at: &str,
    ) -> Result<bool, AppendError> {
        match self {
            Self::Memory(store) => store.ack_outbox(tenant, message_id, consumer_id, at),
            Self::Sqlite(store) => store.ack_outbox(tenant, message_id, consumer_id, at),
            Self::Postgres(store) => store.ack_outbox(tenant, message_id, consumer_id, at),
        }
    }

    fn fail_outbox(
        &self,
        tenant: &TenantId,
        message_id: &EventId,
        consumer_id: &str,
        retry_at: &str,
    ) -> Result<bool, AppendError> {
        match self {
            Self::Memory(store) => store.fail_outbox(tenant, message_id, consumer_id, retry_at),
            Self::Sqlite(store) => store.fail_outbox(tenant, message_id, consumer_id, retry_at),
            Self::Postgres(store) => store.fail_outbox(tenant, message_id, consumer_id, retry_at),
        }
    }

    fn command_record(
        &self,
        tenant: &TenantId,
        command_id: &agentrsi_types::CommandId,
    ) -> Result<Option<AppendReceipt>, AppendError> {
        match self {
            Self::Memory(store) => store.command_record(tenant, command_id),
            Self::Sqlite(store) => store.command_record(tenant, command_id),
            Self::Postgres(store) => store.command_record(tenant, command_id),
        }
    }

    fn decision_evidence(
        &self,
        tenant: &TenantId,
        command_id: &agentrsi_types::CommandId,
    ) -> Result<Option<Vec<u8>>, AppendError> {
        match self {
            Self::Memory(store) => store.decision_evidence(tenant, command_id),
            Self::Sqlite(store) => store.decision_evidence(tenant, command_id),
            Self::Postgres(store) => store.decision_evidence(tenant, command_id),
        }
    }

    fn resource_state(&self, resource_id: &str) -> Result<Option<ResourceState>, AppendError> {
        match self {
            Self::Memory(store) => store.resource_state(resource_id),
            Self::Sqlite(store) => store.resource_state(resource_id),
            Self::Postgres(store) => store.resource_state(resource_id),
        }
    }

    fn resource_states(&self) -> Result<Vec<ResourceState>, AppendError> {
        match self {
            Self::Memory(store) => store.resource_states(),
            Self::Sqlite(store) => store.resource_states(),
            Self::Postgres(store) => store.resource_states(),
        }
    }
}

struct SessionInner {
    store: BackendStore,
    keyring: Option<Keyring>,
    signer: Option<EventSigner>,
}

impl SessionInner {
    fn replay_state(
        &self,
        tenant: &TenantId,
        stream_id: &StreamId,
    ) -> Result<(TaskState, Option<StreamHead>), String> {
        let head = self
            .store
            .head(tenant, stream_id)
            .map_err(|e| format!("store head failed: {e}"))?;
        let mut state = TaskState {
            stream_id: stream_id.clone(),
            ..TaskState::default()
        };
        if let Some(h) = &head {
            let events = self
                .store
                .read_stream(tenant, stream_id, StreamVersion::ZERO, usize::MAX)
                .map_err(|e| format!("store read failed: {e}"))?;
            for event in &events {
                state = state
                    .fold(&event.content.payload)
                    .map_err(|e| format!("state fold failed: {e}"))?;
            }
            state.version = h.version;
            state.head_hash = h.head_hash;
        }
        Ok((state, head))
    }
}

fn receipt_json(receipt: &AppendReceipt) -> serde_json::Value {
    serde_json::json!({
        "stream_id": receipt.stream_id.as_str(),
        "version": receipt.version.0,
        "head_hash": receipt.head_hash.to_hex(),
        "command_id": receipt.command_id.as_str(),
        "tenant": receipt.tenant.as_str(),
        "actor": receipt.actor.as_str(),
        "request_hash": receipt.request_hash.to_hex(),
        "policy_ref": receipt.policy_ref,
        "outcome": receipt.outcome.as_str(),
        "decision_hash": receipt.decision_hash.to_hex(),
        "rejection": receipt.rejection,
        "event_range": receipt.event_range.map(|(a, b)| serde_json::json!([a.0, b.0])),
        "recorded_at": receipt.recorded_at,
        "idempotent_replay": receipt.replay_from_cache,
    })
}

fn rejected_json(code: &str, detail: &str) -> String {
    serde_json::json!({
        "outcome": "rejected",
        "code": code,
        "detail": detail,
    })
    .to_string()
}

fn runtime_error_json(error: &RuntimeError) -> String {
    match error {
        RuntimeError::Append(AppendError::DuplicateCommandDifferentPayload) => {
            rejected_json("DuplicateCommandDifferentPayload", &error.to_string())
        }
        RuntimeError::Append(AppendError::VersionConflict { expected, actual }) => rejected_json(
            "VersionConflict",
            &format!("expected {}, actual {}", expected.0, actual.0),
        ),
        RuntimeError::VersionConflict { expected, actual } => rejected_json(
            "VersionConflict",
            &format!("expected {}, actual {}", expected.0, actual.0),
        ),
        RuntimeError::InvalidContext(message) => rejected_json("InvalidContext", message),
        RuntimeError::FoldFailed(message) => rejected_json("FoldFailed", message),
        RuntimeError::ResourceConflict(message) => rejected_json("ResourceConflict", message),
        RuntimeError::Codec(message) => rejected_json("CodecError", message),
        RuntimeError::Rejected(message) => rejected_json("Rejected", message),
        RuntimeError::Append(other) => rejected_json("StoreError", &other.to_string()),
    }
}

fn validate_snapshot_resources(
    store: &BackendStore,
    snapshot: &DecisionContextSnapshot,
) -> Result<(), String> {
    for state in snapshot.resources() {
        let current = store
            .resource_state(&state.resource_id)
            .map_err(|e| format!("resource state read failed: {e}"))?
            .unwrap_or_else(|| ResourceState::new(state.resource_id.clone()));
        if state.version != current.version
            || state.head_hash != current.head_hash
            || state.holder != current.holder
            || state.task_id != current.task_id
        {
            return Err(format!(
                "stale resource snapshot for {}: snapshot v{}/{} vs store v{}/{}",
                state.resource_id,
                state.version,
                state.head_hash,
                current.version,
                current.head_hash
            ));
        }
    }
    Ok(())
}

fn resource_id_for_command(command: &TaskCommand) -> Option<&str> {
    match command {
        TaskCommand::Claim {
            resource: Some(resource),
            ..
        } => Some(resource.resource_id.as_str()),
        _ => None,
    }
}

fn command_result_json(
    result: CommandResult<TaskState>,
    replay_override: bool,
) -> PyResult<String> {
    let receipt = receipt_json(&result.receipt);
    let state =
        serde_json::to_value(&result.state).map_err(|e| PyValueError::new_err(e.to_string()))?;
    let value = match result.outcome {
        CommandOutcome::Accepted => serde_json::json!({
            "outcome": "accepted",
            "idempotent_replay": replay_override || result.receipt.replay_from_cache,
            "decision_hash": result.decision_hash.to_hex(),
            "receipt": receipt,
            "events": result.events,
            "state": state,
        }),
        CommandOutcome::Rejected => {
            let code = result
                .rejection
                .as_ref()
                .map(|r| format!("{:?}", r.code))
                .unwrap_or_else(|| "Rejected".into());
            let detail = result
                .rejection
                .as_ref()
                .map(|r| r.detail.clone())
                .unwrap_or_default();
            serde_json::json!({
                "outcome": "rejected",
                "idempotent_replay": replay_override || result.receipt.replay_from_cache,
                "code": code,
                "detail": detail,
                "decision_hash": result.decision_hash.to_hex(),
                "receipt": receipt,
                "rejection": result.rejection,
                "state": state,
            })
        }
    };
    serde_json::to_string(&value).map_err(|e| PyValueError::new_err(e.to_string()))
}

/// Authoritative Rust kernel session.
///
/// With `db_path`, commits are persisted by `SqliteEventStore` in one IMMEDIATE
/// transaction (events, head, receipt, evidence, audit, outbox, resources).
/// With `postgres_url`, the same commit contract is served by
/// `PostgresEventStore` (schema must already be installed). Passing both is an
/// error. Without either the session is an ephemeral in-memory store for
/// tests. The JSONL `journal_path` is an export-only format and is rejected as
/// a write store.
#[pyclass]
struct KernelSession {
    inner: Mutex<SessionInner>,
}

#[pymethods]
impl KernelSession {
    #[new]
    #[pyo3(signature = (db_path=None, journal_path=None, keyring_path=None, signing_key_path=None, postgres_url=None))]
    fn new(
        db_path: Option<String>,
        journal_path: Option<String>,
        keyring_path: Option<String>,
        signing_key_path: Option<String>,
        postgres_url: Option<String>,
    ) -> PyResult<Self> {
        if journal_path.is_some() {
            return Err(PyValueError::new_err(
                "journal_path is an export-only format; authoritative commits require db_path (SQLite) or postgres_url (PostgreSQL)",
            ));
        }
        if db_path.is_some() && postgres_url.is_some() {
            return Err(PyValueError::new_err(
                "pass exactly one authoritative store: db_path (SQLite) or postgres_url (PostgreSQL)",
            ));
        }
        let store = if let Some(path) = db_path {
            if path.trim().is_empty() {
                return Err(PyValueError::new_err("db_path must not be empty"));
            }
            let sqlite = if path == ":memory:" {
                SqliteEventStore::in_memory()
            } else {
                SqliteEventStore::open(Path::new(&path))
            }
            .map_err(|e| PyValueError::new_err(format!("cannot open database {path}: {e}")))?;
            BackendStore::Sqlite(sqlite)
        } else if let Some(url) = postgres_url {
            if url.trim().is_empty() {
                return Err(PyValueError::new_err("postgres_url must not be empty"));
            }
            let postgres = PostgresEventStore::connect(&url).map_err(|e| {
                PyValueError::new_err(format!("cannot connect to PostgreSQL store: {e}"))
            })?;
            BackendStore::Postgres(postgres)
        } else {
            BackendStore::Memory(InMemoryEventStore::new())
        };
        let keyring =
            match keyring_path {
                Some(path) => {
                    if path.trim().is_empty() {
                        return Err(PyValueError::new_err("keyring_path must not be empty"));
                    }
                    let text = std::fs::read_to_string(&path).map_err(|e| {
                        PyValueError::new_err(format!("cannot read keyring {path}: {e}"))
                    })?;
                    let value: serde_json::Value = serde_json::from_str(&text).map_err(|e| {
                        PyValueError::new_err(format!("invalid keyring JSON {path}: {e}"))
                    })?;
                    Some(Keyring::from_json(&value).map_err(|e| {
                        PyValueError::new_err(format!("invalid keyring {path}: {e}"))
                    })?)
                }
                None => None,
            };
        let signer = match signing_key_path {
            Some(path) => {
                if path.trim().is_empty() {
                    return Err(PyValueError::new_err("signing_key_path must not be empty"));
                }
                let text = std::fs::read_to_string(&path).map_err(|e| {
                    PyValueError::new_err(format!("cannot read signing key {path}: {e}"))
                })?;
                let value: serde_json::Value = serde_json::from_str(&text).map_err(|e| {
                    PyValueError::new_err(format!("invalid signing key JSON {path}: {e}"))
                })?;
                let signer_id = value
                    .get("signer")
                    .and_then(|v| v.as_str())
                    .ok_or_else(|| {
                        PyValueError::new_err(format!(
                            "signing key {path} missing string field signer"
                        ))
                    })?;
                let actor = agentrsi_types::ActorId::new(signer_id).map_err(|e| {
                    PyValueError::new_err(format!("invalid signing key signer in {path}: {e}"))
                })?;
                let key_version = value
                    .get("key_version")
                    .and_then(|v| v.as_u64())
                    .and_then(|v| u32::try_from(v).ok())
                    .ok_or_else(|| {
                        PyValueError::new_err(format!(
                            "signing key {path} missing positive integer key_version"
                        ))
                    })?;
                let secret_hex = value
                    .get("private_key_hex")
                    .and_then(|v| v.as_str())
                    .ok_or_else(|| {
                        PyValueError::new_err(format!(
                            "signing key {path} missing string field private_key_hex"
                        ))
                    })?;
                let signer =
                    EventSigner::from_seed_hex(actor, key_version, secret_hex).map_err(|e| {
                        PyValueError::new_err(format!("invalid signing key {path}: {e}"))
                    })?;
                if let Some(ring) = &keyring {
                    let registered = ring
                        .lookup(signer.signer().as_str(), signer.key_version())
                        .ok_or_else(|| {
                            PyValueError::new_err(format!(
                                "keyring does not register signing key {}@v{}; refusing startup",
                                signer.signer().as_str(),
                                signer.key_version()
                            ))
                        })?;
                    if *registered != signer.verifying_key() {
                        return Err(PyValueError::new_err(format!(
                            "keyring public key for {}@v{} does not match the signing key; refusing startup",
                            signer.signer().as_str(),
                            signer.key_version()
                        )));
                    }
                }
                Some(signer)
            }
            None => None,
        };
        Ok(Self {
            inner: Mutex::new(SessionInner {
                store,
                keyring,
                signer,
            }),
        })
    }

    /// signing_enabled() -> whether this session attaches event signatures
    fn signing_enabled(&self) -> PyResult<bool> {
        let inner = self
            .inner
            .lock()
            .map_err(|_| PyValueError::new_err("kernel session lock poisoned"))?;
        Ok(inner.signer.is_some())
    }

    /// keyring_len() -> number of loaded public keys (0 when unconfigured)
    fn keyring_len(&self) -> PyResult<usize> {
        let inner = self
            .inner
            .lock()
            .map_err(|_| PyValueError::new_err("kernel session lock poisoned"))?;
        Ok(inner.keyring.as_ref().map_or(0, Keyring::len))
    }

    /// commit(stream_id, command_json, context_json, policy_json,
    ///        context_snapshot_json=None) -> JSON
    #[pyo3(signature = (stream_id, command_json, context_json, policy_json, context_snapshot_json=None))]
    fn commit(
        &self,
        stream_id: &str,
        command_json: &str,
        context_json: &str,
        policy_json: &str,
        context_snapshot_json: Option<&str>,
    ) -> PyResult<String> {
        let command: TaskCommand = serde_json::from_str(command_json)
            .map_err(|e| PyValueError::new_err(format!("invalid command: {e}")))?;
        let context: CommandContext = serde_json::from_str(context_json)
            .map_err(|e| PyValueError::new_err(format!("invalid context: {e}")))?;
        let policy: PolicySnapshot = serde_json::from_str(policy_json)
            .map_err(|e| PyValueError::new_err(format!("invalid policy: {e}")))?;
        let sid = StreamId::new(stream_id)
            .map_err(|e| PyValueError::new_err(format!("invalid stream id: {e}")))?;
        let snapshot: Option<DecisionContextSnapshot> = match context_snapshot_json {
            None => None,
            Some(text) => {
                if text.trim().is_empty() {
                    return Err(PyValueError::new_err("empty context snapshot JSON"));
                }
                Some(
                    serde_json::from_str::<DecisionContextSnapshot>(text).map_err(|e| {
                        PyValueError::new_err(format!("invalid context snapshot: {e}"))
                    })?,
                )
            }
        };
        let inner = self
            .inner
            .lock()
            .map_err(|_| PyValueError::new_err("kernel session lock poisoned"))?;
        let store = &inner.store;

        let prepared = match prepare_context(&command, &sid, &context, &policy) {
            Ok(prepared) => prepared,
            Err(error) => return Ok(runtime_error_json(&error)),
        };
        if let Some(snapshot) = &snapshot {
            if let Err(message) = snapshot.validate_for(&prepared, &policy) {
                return Ok(rejected_json("InvalidContext", &message));
            }
        }

        // 1. Decide/fold happen on the authoritative persisted stream.
        let (state, head) = match inner.replay_state(&prepared.tenant, &sid) {
            Ok(v) => v,
            Err(message) => return Ok(rejected_json("FoldFailed", &message)),
        };
        let head_version = head
            .as_ref()
            .map(|h| h.version)
            .unwrap_or(StreamVersion::ZERO);

        // 2. Idempotency lookup *before* version checks: a retry after the
        //    stream advanced must return the original recorded result.
        let existing = match store.command_record(&prepared.tenant, &prepared.command_id) {
            Ok(record) => record,
            Err(error) => {
                return Ok(rejected_json(
                    "StoreError",
                    &format!("store command read failed: {error}"),
                ))
            }
        };
        if let Some(mut receipt) = existing {
            let same_fingerprint = receipt.request_hash == prepared.request_hash
                && receipt.stream_id == sid
                && receipt.actor == prepared.actor
                && receipt.tenant == prepared.tenant
                && receipt.policy_ref.as_ref() == Some(&policy.policy_ref);
            if !same_fingerprint {
                return Ok(rejected_json(
                    "DuplicateCommandDifferentPayload",
                    "command id already used with a different stream, actor, tenant, policy or payload",
                ));
            }
            let original_events = match receipt.event_range {
                Some((first, last)) if last.0 >= first.0 => store
                    .read_stream(
                        &prepared.tenant,
                        &sid,
                        first,
                        (last.0 - first.0 + 1) as usize,
                    )
                    .map_err(|e| PyValueError::new_err(format!("store read failed: {e}")))?
                    .into_iter()
                    .filter(|e| e.stream_version() <= last)
                    .collect::<Vec<_>>(),
                _ => Vec::new(),
            };
            receipt.replay_from_cache = true;
            // Rebuild current state for the response (the stream may have
            // advanced after the original command).
            let (current_state, _) = match inner.replay_state(&prepared.tenant, &sid) {
                Ok(v) => v,
                Err(message) => return Ok(rejected_json("FoldFailed", &message)),
            };
            let replay_result = CommandResult {
                outcome: receipt.outcome,
                decision_hash: receipt.decision_hash,
                rejection: receipt.rejection.clone(),
                receipt,
                events: original_events,
                state: current_state,
            };
            return command_result_json(replay_result, true);
        }

        // 3. Pre-commit validation: version, snapshot freshness, pure decide.
        if prepared.expected_version != head_version {
            return Ok(rejected_json(
                "VersionConflict",
                &format!(
                    "expected {}, actual {}",
                    prepared.expected_version.0, head_version.0
                ),
            ));
        }
        if let Some(snapshot) = &snapshot {
            if let Err(message) = validate_snapshot_resources(store, snapshot) {
                return Ok(rejected_json("StaleDecisionContext", &message));
            }
        }
        let env: GateEnv = match &snapshot {
            Some(snapshot) => snapshot.gate_env_for(resource_id_for_command(&command)),
            None => GateEnv::default(),
        };
        let outcome = state.decide_with_env(command, &prepared, &policy, &env);

        // 4. One shared runtime commit path (envelopes, fold check, receipt,
        //    evidence, audit, outbox and store transaction).
        let stream_digest = agentrsi_crypto::sha256(sid.as_str().as_bytes()).to_hex();
        let mut factory = EnvelopeFactory::new(format!("evt-{}", &stream_digest[..12]));
        if let Some(signer) = &inner.signer {
            factory = factory.with_signer(signer.clone());
        }
        match commit_outcome(&state, &sid, outcome, &prepared, &policy, store, &factory) {
            Ok(mut result) => {
                if result.outcome == CommandOutcome::Accepted {
                    if let Some(last) = result.events.last() {
                        result.state.stream_id = sid.clone();
                        result.state.version = last.stream_version();
                        result.state.head_hash = last.hash;
                    }
                }
                command_result_json(result, false)
            }
            Err(error) => Ok(runtime_error_json(&error)),
        }
    }

    /// head_json(stream_id, tenant="research") -> JSON or "null"
    #[pyo3(signature = (stream_id, tenant = "research"))]
    fn head_json(&self, stream_id: &str, tenant: &str) -> PyResult<String> {
        let sid = StreamId::new(stream_id)
            .map_err(|e| PyValueError::new_err(format!("invalid stream id: {e}")))?;
        let tenant = TenantId::new(tenant)
            .map_err(|e| PyValueError::new_err(format!("invalid tenant: {e}")))?;
        let inner = self
            .inner
            .lock()
            .map_err(|_| PyValueError::new_err("kernel session lock poisoned"))?;
        let head = inner
            .store
            .head(&tenant, &sid)
            .map_err(|e| PyValueError::new_err(format!("store head failed: {e}")))?;
        serde_json::to_string(&head).map_err(|e| PyValueError::new_err(e.to_string()))
    }

    /// stream_events_json(stream_id, tenant="research") -> JSON list of committed envelopes
    #[pyo3(signature = (stream_id, tenant = "research"))]
    fn stream_events_json(&self, stream_id: &str, tenant: &str) -> PyResult<String> {
        let sid = StreamId::new(stream_id)
            .map_err(|e| PyValueError::new_err(format!("invalid stream id: {e}")))?;
        let tenant = TenantId::new(tenant)
            .map_err(|e| PyValueError::new_err(format!("invalid tenant: {e}")))?;
        let inner = self
            .inner
            .lock()
            .map_err(|_| PyValueError::new_err("kernel session lock poisoned"))?;
        let events: Vec<EventEnvelope> = match inner
            .store
            .head(&tenant, &sid)
            .map_err(|e| PyValueError::new_err(format!("store head failed: {e}")))?
        {
            Some(_) => inner
                .store
                .read_stream(&tenant, &sid, StreamVersion::ZERO, usize::MAX)
                .map_err(|e| PyValueError::new_err(format!("store read failed: {e}")))?,
            None => vec![],
        };
        serde_json::to_string(&events).map_err(|e| PyValueError::new_err(e.to_string()))
    }

    /// audit_records_json() -> JSON list of committed audit records
    fn audit_records_json(&self) -> PyResult<String> {
        let inner = self
            .inner
            .lock()
            .map_err(|_| PyValueError::new_err("kernel session lock poisoned"))?;
        let records = inner
            .store
            .audit_records()
            .map_err(|e| PyValueError::new_err(format!("store audit read failed: {e}")))?;
        serde_json::to_string(&records).map_err(|e| PyValueError::new_err(e.to_string()))
    }

    /// audit_records_for_json(tenant) -> JSON list of that tenant's audit records
    fn audit_records_for_json(&self, tenant: &str) -> PyResult<String> {
        let tenant = TenantId::new(tenant)
            .map_err(|e| PyValueError::new_err(format!("invalid tenant: {e}")))?;
        let inner = self
            .inner
            .lock()
            .map_err(|_| PyValueError::new_err("kernel session lock poisoned"))?;
        let records = inner
            .store
            .audit_records_for(&tenant)
            .map_err(|e| PyValueError::new_err(format!("store audit read failed: {e}")))?;
        serde_json::to_string(&records).map_err(|e| PyValueError::new_err(e.to_string()))
    }

    /// outbox_json() -> JSON list of committed outbox messages
    fn outbox_json(&self) -> PyResult<String> {
        let inner = self
            .inner
            .lock()
            .map_err(|_| PyValueError::new_err("kernel session lock poisoned"))?;
        let messages = inner
            .store
            .outbox()
            .map_err(|e| PyValueError::new_err(format!("store outbox read failed: {e}")))?;
        serde_json::to_string(&messages).map_err(|e| PyValueError::new_err(e.to_string()))
    }

    /// outbox_for_json(tenant) -> JSON list of that tenant's outbox messages
    fn outbox_for_json(&self, tenant: &str) -> PyResult<String> {
        let tenant = TenantId::new(tenant)
            .map_err(|e| PyValueError::new_err(format!("invalid tenant: {e}")))?;
        let inner = self
            .inner
            .lock()
            .map_err(|_| PyValueError::new_err("kernel session lock poisoned"))?;
        let messages = inner
            .store
            .outbox_for(&tenant)
            .map_err(|e| PyValueError::new_err(format!("store outbox read failed: {e}")))?;
        serde_json::to_string(&messages).map_err(|e| PyValueError::new_err(e.to_string()))
    }

    /// claim_outbox_json(tenant, consumer_id, limit, now, lease_until)
    fn claim_outbox_json(
        &self,
        tenant: &str,
        consumer_id: &str,
        limit: usize,
        now: &str,
        lease_until: &str,
    ) -> PyResult<String> {
        let tenant = TenantId::new(tenant)
            .map_err(|e| PyValueError::new_err(format!("invalid tenant: {e}")))?;
        let inner = self
            .inner
            .lock()
            .map_err(|_| PyValueError::new_err("kernel session lock poisoned"))?;
        let messages = inner
            .store
            .claim_outbox(&tenant, consumer_id, limit, now, lease_until)
            .map_err(|e| PyValueError::new_err(format!("store outbox claim failed: {e}")))?;
        serde_json::to_string(&messages).map_err(|e| PyValueError::new_err(e.to_string()))
    }

    /// ack_outbox(tenant, message_id, consumer_id, at) -> bool
    fn ack_outbox(
        &self,
        tenant: &str,
        message_id: &str,
        consumer_id: &str,
        at: &str,
    ) -> PyResult<bool> {
        let tenant = TenantId::new(tenant)
            .map_err(|e| PyValueError::new_err(format!("invalid tenant: {e}")))?;
        let message_id = EventId::new(message_id)
            .map_err(|e| PyValueError::new_err(format!("invalid message id: {e}")))?;
        let inner = self
            .inner
            .lock()
            .map_err(|_| PyValueError::new_err("kernel session lock poisoned"))?;
        inner
            .store
            .ack_outbox(&tenant, &message_id, consumer_id, at)
            .map_err(|e| PyValueError::new_err(format!("store outbox ack failed: {e}")))
    }

    /// fail_outbox(tenant, message_id, consumer_id, retry_at) -> bool
    fn fail_outbox(
        &self,
        tenant: &str,
        message_id: &str,
        consumer_id: &str,
        retry_at: &str,
    ) -> PyResult<bool> {
        let tenant = TenantId::new(tenant)
            .map_err(|e| PyValueError::new_err(format!("invalid tenant: {e}")))?;
        let message_id = EventId::new(message_id)
            .map_err(|e| PyValueError::new_err(format!("invalid message id: {e}")))?;
        let inner = self
            .inner
            .lock()
            .map_err(|_| PyValueError::new_err("kernel session lock poisoned"))?;
        inner
            .store
            .fail_outbox(&tenant, &message_id, consumer_id, retry_at)
            .map_err(|e| PyValueError::new_err(format!("store outbox fail failed: {e}")))
    }

    /// state_json(stream_id, tenant="research") -> JSON folded from the Rust store
    #[pyo3(signature = (stream_id, tenant = "research"))]
    fn state_json(&self, stream_id: &str, tenant: &str) -> PyResult<String> {
        let sid = StreamId::new(stream_id)
            .map_err(|e| PyValueError::new_err(format!("invalid stream id: {e}")))?;
        let tenant = TenantId::new(tenant)
            .map_err(|e| PyValueError::new_err(format!("invalid tenant: {e}")))?;
        let inner = self
            .inner
            .lock()
            .map_err(|_| PyValueError::new_err("kernel session lock poisoned"))?;
        let (state, _) = inner
            .replay_state(&tenant, &sid)
            .map_err(PyValueError::new_err)?;
        serde_json::to_string(&state).map_err(|e| PyValueError::new_err(e.to_string()))
    }

    /// command_record_json(tenant, command_id) -> receipt JSON or "null"
    fn command_record_json(&self, tenant: &str, command_id: &str) -> PyResult<String> {
        let tenant = TenantId::new(tenant)
            .map_err(|e| PyValueError::new_err(format!("invalid tenant: {e}")))?;
        let command_id = agentrsi_types::CommandId::new(command_id)
            .map_err(|e| PyValueError::new_err(format!("invalid command id: {e}")))?;
        let inner = self
            .inner
            .lock()
            .map_err(|_| PyValueError::new_err("kernel session lock poisoned"))?;
        let record = inner
            .store
            .command_record(&tenant, &command_id)
            .map_err(|e| PyValueError::new_err(format!("store command read failed: {e}")))?;
        let value = match record {
            Some(receipt) => receipt_json(&receipt),
            None => serde_json::Value::Null,
        };
        serde_json::to_string(&value).map_err(|e| PyValueError::new_err(e.to_string()))
    }

    /// decision_evidence_json(tenant, command_id) -> stored evidence or "null"
    fn decision_evidence_json(&self, tenant: &str, command_id: &str) -> PyResult<String> {
        let tenant = TenantId::new(tenant)
            .map_err(|e| PyValueError::new_err(format!("invalid tenant: {e}")))?;
        let command_id = agentrsi_types::CommandId::new(command_id)
            .map_err(|e| PyValueError::new_err(format!("invalid command id: {e}")))?;
        let inner = self
            .inner
            .lock()
            .map_err(|_| PyValueError::new_err("kernel session lock poisoned"))?;
        let stored = inner
            .store
            .decision_evidence(&tenant, &command_id)
            .map_err(|e| PyValueError::new_err(format!("store evidence read failed: {e}")))?;
        let value = match stored {
            Some(bytes) => serde_json::from_slice::<serde_json::Value>(&bytes)
                .map_err(|e| PyValueError::new_err(format!("invalid stored evidence: {e}")))?,
            None => serde_json::Value::Null,
        };
        serde_json::to_string(&value).map_err(|e| PyValueError::new_err(e.to_string()))
    }

    /// resource_states_json() -> JSON list of shared-resource states
    fn resource_states_json(&self) -> PyResult<String> {
        let inner = self
            .inner
            .lock()
            .map_err(|_| PyValueError::new_err("kernel session lock poisoned"))?;
        let states = inner
            .store
            .resource_states()
            .map_err(|e| PyValueError::new_err(format!("store read failed: {e}")))?;
        serde_json::to_string(&states).map_err(|e| PyValueError::new_err(e.to_string()))
    }
}

#[pymodule]
fn agentrsi_py(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add_function(wrap_pyfunction!(decide_json, m)?)?;
    m.add_function(wrap_pyfunction!(fold_json, m)?)?;
    m.add_function(wrap_pyfunction!(verify_jsonl_binding, m)?)?;
    m.add_function(wrap_pyfunction!(legacy_hash_json, m)?)?;
    m.add_function(wrap_pyfunction!(migrate_sqlite_to_postgres_json, m)?)?;
    m.add_class::<KernelSession>()?;
    m.add(
        "DECISION_CONTEXT_SCHEMA_VERSION",
        DECISION_CONTEXT_SCHEMA_VERSION,
    )?;
    m.add("KERNEL_CONTRACT_VERSION", KERNEL_CONTRACT_VERSION)?;
    m.add("__version__", env!("CARGO_PKG_VERSION"))?;
    Ok(())
}

/// Binding contract version checked by Python on load so a stale `.pyd`
/// build (pre-tenant-namespace or pre-ADR-011) fails closed instead of being
/// silently used.
pub const KERNEL_CONTRACT_VERSION: &str = "adr-011-p2.0-migration-v8";
