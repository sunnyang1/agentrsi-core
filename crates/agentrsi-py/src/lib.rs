#![forbid(unsafe_code)]
// PyO3's #[pyfunction] macro expands into an inferred conversion that clippy
// flags as redundant; this is generated code, not a hand-written conversion.
#![allow(clippy::useless_conversion)]
//! PyO3 migration binding (ADR-010). Exposes JSON functions only.
//! This is a migration interface for pytest / differential testing, not a
//! permanent hot path; no governance logic lives here.

use std::fs::OpenOptions;
use std::io::Write;
use std::sync::Mutex;

use pyo3::exceptions::PyValueError;
use pyo3::prelude::*;

use agentrsi_audit::{verify_jsonl, AuditReport, VerifyOptions};
use agentrsi_engine::Aggregate;
use agentrsi_governance::{TaskCommand, TaskState};
use agentrsi_runtime::{request_hash, EnvelopeFactory};
use agentrsi_store::{EventStore, InMemoryEventStore};
use agentrsi_types::{
    AppendRequest, CommandContext, EventEnvelope, OutboxMessage, PolicySnapshot, StreamId,
    StreamVersion, TenantId,
};

/// decide_json(command_json, state_json, context_json, policy_json) -> JSON
///
/// Calls the Rust authoritative `decide` through the governance aggregate and
/// returns the structured decision outcome as a JSON string.
#[pyfunction]
fn decide_json(
    command_json: &str,
    state_json: &str,
    context_json: &str,
    policy_json: &str,
) -> PyResult<String> {
    use agentrsi_engine::Aggregate;
    use agentrsi_governance::{TaskCommand, TaskState};
    use agentrsi_types::{CommandContext, PolicySnapshot};

    let command: TaskCommand = serde_json::from_str(command_json)
        .map_err(|e| PyValueError::new_err(format!("invalid command: {e}")))?;
    let state: TaskState = serde_json::from_str(state_json)
        .map_err(|e| PyValueError::new_err(format!("invalid state: {e}")))?;
    let context: CommandContext = serde_json::from_str(context_json)
        .map_err(|e| PyValueError::new_err(format!("invalid context: {e}")))?;
    let policy: PolicySnapshot = serde_json::from_str(policy_json)
        .map_err(|e| PyValueError::new_err(format!("invalid policy: {e}")))?;

    let outcome = state.decide(command, &context, &policy);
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
///
/// When `state_json` is a complete `TaskState`, this performs the real
/// semantic fold (`Aggregate::fold`) and links the resulting head to the
/// envelope. A partial state object (legacy migration callers that only pass
/// a status map) gets the head-link update only; it is never silently
/// upgraded to a semantic fold.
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

/// verify_jsonl(path, options_json) -> JSON list of audit reports
///
/// `options_json` accepts `{"policy": <PolicySnapshot>, "tenant": <str>,
/// "from": <u64>, "to": <u64>}`. An empty object verifies with no policy
/// snapshot (events carrying a policy_ref then report `missing_evidence`,
/// never `pass`).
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
    let keys = std::collections::BTreeMap::new();
    let options = VerifyOptions {
        from,
        to,
        public_keys: &keys,
        policy: policy.as_ref(),
        tenant: tenant.as_ref(),
    };
    let reports: Vec<AuditReport> =
        verify_jsonl(&lines, &options).map_err(|e| PyValueError::new_err(e.to_string()))?;
    serde_json::to_string(&reports).map_err(|e| PyValueError::new_err(e.to_string()))
}

/// legacy_hash_json(event_json) -> hex hash
///
/// Read-only compatibility verifier for pre-rewrite (v1) events. The hash is
/// computed by the Rust kernel with `CanonicalV1Legacy`, never by Python.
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

struct SessionInner {
    store: InMemoryEventStore,
    journal: Option<String>,
}

impl SessionInner {
    fn append_request(
        &self,
        request: &AppendRequest,
    ) -> Result<agentrsi_types::AppendReceipt, String> {
        let receipt = self
            .store
            .append(request.clone())
            .map_err(|e| format!("store append failed: {e}"))?;
        if let Some(path) = &self.journal {
            let line = serde_json::to_string(request).map_err(|e| e.to_string())?;
            let mut file = OpenOptions::new()
                .create(true)
                .append(true)
                .open(path)
                .map_err(|e| format!("journal open failed: {e}"))?;
            writeln!(file, "{line}").map_err(|e| format!("journal write failed: {e}"))?;
            file.sync_all()
                .map_err(|e| format!("journal sync failed: {e}"))?;
        }
        Ok(receipt)
    }

    fn replay_state(
        &self,
        stream_id: &StreamId,
    ) -> Result<(TaskState, Option<agentrsi_types::StreamHead>), String> {
        let head = self
            .store
            .head(stream_id)
            .map_err(|e| format!("store head failed: {e}"))?;
        let mut state = TaskState {
            stream_id: stream_id.clone(),
            ..TaskState::default()
        };
        if let Some(h) = &head {
            let events = self
                .store
                .read_stream(stream_id, StreamVersion::ZERO, usize::MAX)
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

fn load_journal(store: &InMemoryEventStore, path: &str) -> PyResult<()> {
    let text = match std::fs::read_to_string(path) {
        Ok(text) => text,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(e) => {
            return Err(PyValueError::new_err(format!(
                "cannot read journal {path}: {e}"
            )))
        }
    };
    let lines: Vec<&str> = text
        .lines()
        .filter(|line| !line.trim().is_empty())
        .collect();
    for (idx, line) in lines.iter().enumerate() {
        let request: AppendRequest = match serde_json::from_str(line) {
            Ok(request) => request,
            Err(e) => {
                // A crash can leave a torn final line; earlier corruption is fatal.
                if idx + 1 == lines.len() {
                    break;
                }
                return Err(PyValueError::new_err(format!(
                    "journal line {}: {e}",
                    idx + 1
                )));
            }
        };
        store
            .append(request)
            .map_err(|e| PyValueError::new_err(format!("journal line {}: {e}", idx + 1)))?;
    }
    Ok(())
}

/// Authoritative Rust kernel session.
///
/// Owns an in-memory `EventStore` (optionally journaled to an append-only
/// JSONL file). `commit` is the only write path: it folds the stored stream
/// into `TaskState`, runs `decide`, creates canonical V2 envelopes, and
/// appends them atomically. Python receives the committed envelopes and can
/// only project them.
#[pyclass]
struct KernelSession {
    inner: Mutex<SessionInner>,
}

#[pymethods]
impl KernelSession {
    #[new]
    #[pyo3(signature = (journal_path=None))]
    fn new(journal_path: Option<String>) -> PyResult<Self> {
        let store = InMemoryEventStore::new();
        if let Some(path) = &journal_path {
            load_journal(&store, path)?;
        }
        Ok(Self {
            inner: Mutex::new(SessionInner {
                store,
                journal: journal_path,
            }),
        })
    }

    /// commit(stream_id, command_json, context_json, policy_json) -> JSON
    fn commit(
        &self,
        stream_id: &str,
        command_json: &str,
        context_json: &str,
        policy_json: &str,
    ) -> PyResult<String> {
        let command: TaskCommand = serde_json::from_str(command_json)
            .map_err(|e| PyValueError::new_err(format!("invalid command: {e}")))?;
        let mut context: CommandContext = serde_json::from_str(context_json)
            .map_err(|e| PyValueError::new_err(format!("invalid context: {e}")))?;
        let policy: PolicySnapshot = serde_json::from_str(policy_json)
            .map_err(|e| PyValueError::new_err(format!("invalid policy: {e}")))?;
        let sid = StreamId::new(stream_id)
            .map_err(|e| PyValueError::new_err(format!("invalid stream id: {e}")))?;
        let request_digest = request_hash(&command);
        let inner = self
            .inner
            .lock()
            .map_err(|_| PyValueError::new_err("kernel session lock poisoned"))?;

        // 1. Idempotent replay of an already committed command.
        if let Some((stored_hash, receipt)) = inner.store.command_receipt(&context.command_id) {
            if stored_hash != request_digest {
                return Ok(serde_json::json!({
                    "outcome": "rejected",
                    "code": "DuplicateCommandDifferentPayload",
                    "detail": "command id already used with a different payload",
                })
                .to_string());
            }
            let from = StreamVersion(receipt.version.0.saturating_sub(1));
            let events: Vec<EventEnvelope> = inner
                .store
                .read_stream(&sid, from, usize::MAX)
                .unwrap_or_default()
                .into_iter()
                .filter(|e| e.content.command_id == context.command_id)
                .collect();
            return serde_json::to_string(&serde_json::json!({
                "outcome": "accepted",
                "idempotent_replay": true,
                "decision_hash": serde_json::Value::Null,
                "receipt": {
                    "stream_id": receipt.stream_id.as_str(),
                    "version": receipt.version.0,
                    "head_hash": receipt.head_hash.to_hex(),
                    "command_id": receipt.command_id.as_str(),
                },
                "events": events,
            }))
            .map_err(|e| PyValueError::new_err(e.to_string()));
        }

        // 2. State is derived from the Rust store, never trusted from Python.
        let (state, head) = inner.replay_state(&sid).map_err(PyValueError::new_err)?;
        let head_version = head
            .as_ref()
            .map(|h| h.version)
            .unwrap_or(StreamVersion::ZERO);
        if context.expected_version != head_version {
            return Ok(serde_json::json!({
                "outcome": "rejected",
                "code": "VersionConflict",
                "detail": format!(
                    "expected {}, actual {}",
                    context.expected_version.0, head_version.0
                ),
            })
            .to_string());
        }
        context.request_hash = request_digest;

        // 3. Pure decision.
        let outcome = state.decide(command, &context, &policy);
        let decision = match outcome {
            agentrsi_types::DecisionOutcome::Accepted(decision) => decision,
            agentrsi_types::DecisionOutcome::Rejected { reason, audit } => {
                if let Some(record) = audit {
                    let request = AppendRequest {
                        stream_id: sid.clone(),
                        expected_version: head_version,
                        command_id: context.command_id.clone(),
                        request_hash: context.request_hash,
                        events: vec![],
                        audit_records: vec![record],
                        outbox: vec![],
                    };
                    inner
                        .append_request(&request)
                        .map_err(PyValueError::new_err)?;
                }
                return Ok(serde_json::json!({
                    "outcome": "rejected",
                    "code": format!("{:?}", reason.code),
                    "detail": reason.detail,
                })
                .to_string());
            }
        };

        // 4. Rust creates the authoritative envelopes. Event IDs are scoped by
        // a deterministic digest of the stream id so they are unique across
        // streams while staying reproducible from the store.
        let stream_digest = agentrsi_crypto::sha256(sid.as_str().as_bytes()).to_hex();
        let factory = EnvelopeFactory::new(format!("evt-{}", &stream_digest[..12]));
        let mut version = head_version;
        let mut prev_hash = head.as_ref().map(|h| h.head_hash);
        let mut prev_id = if head.is_some() {
            inner
                .store
                .read_stream(&sid, StreamVersion(head_version.0.saturating_sub(1)), 1)
                .ok()
                .and_then(|events| events.last().map(|e| e.content.event_id.clone()))
        } else {
            None
        };
        let mut envelopes = Vec::with_capacity(decision.events.len());
        for payload in &decision.events {
            let envelope = factory
                .build(
                    &context,
                    &sid,
                    version.next(),
                    prev_id.clone(),
                    prev_hash,
                    payload.clone(),
                )
                .map_err(|e| PyValueError::new_err(format!("envelope build failed: {e}")))?;
            version = version.next();
            prev_hash = Some(envelope.hash);
            prev_id = Some(envelope.content.event_id.clone());
            envelopes.push(envelope);
        }
        let outbox: Vec<OutboxMessage> = decision
            .outbox_intents
            .iter()
            .map(|intent| OutboxMessage {
                message_id: intent.message_id.clone(),
                stream_id: sid.clone(),
                stream_version: head_version,
                destination: intent.destination.clone(),
                payload: intent.payload.clone(),
            })
            .collect();
        let request = AppendRequest {
            stream_id: sid.clone(),
            expected_version: head_version,
            command_id: context.command_id.clone(),
            request_hash: context.request_hash,
            events: envelopes.clone(),
            audit_records: decision.audit_records.clone(),
            outbox,
        };
        let receipt = inner
            .append_request(&request)
            .map_err(PyValueError::new_err)?;

        let mut next_state = state;
        for envelope in &envelopes {
            next_state = next_state
                .fold(&envelope.content.payload)
                .map_err(|e| PyValueError::new_err(format!("state fold failed: {e}")))?;
        }
        next_state.version = receipt.version;
        next_state.head_hash = receipt.head_hash;

        serde_json::to_string(&serde_json::json!({
            "outcome": "accepted",
            "decision_hash": decision.decision_hash.to_hex(),
            "receipt": {
                "stream_id": receipt.stream_id.as_str(),
                "version": receipt.version.0,
                "head_hash": receipt.head_hash.to_hex(),
                "command_id": receipt.command_id.as_str(),
            },
            "events": envelopes,
            "state": next_state,
        }))
        .map_err(|e| PyValueError::new_err(e.to_string()))
    }

    /// head_json(stream_id) -> JSON or "null"
    fn head_json(&self, stream_id: &str) -> PyResult<String> {
        let sid = StreamId::new(stream_id)
            .map_err(|e| PyValueError::new_err(format!("invalid stream id: {e}")))?;
        let inner = self
            .inner
            .lock()
            .map_err(|_| PyValueError::new_err("kernel session lock poisoned"))?;
        let head = inner
            .store
            .head(&sid)
            .map_err(|e| PyValueError::new_err(format!("store head failed: {e}")))?;
        serde_json::to_string(&head).map_err(|e| PyValueError::new_err(e.to_string()))
    }

    /// stream_events_json(stream_id) -> JSON list of committed envelopes
    fn stream_events_json(&self, stream_id: &str) -> PyResult<String> {
        let sid = StreamId::new(stream_id)
            .map_err(|e| PyValueError::new_err(format!("invalid stream id: {e}")))?;
        let inner = self
            .inner
            .lock()
            .map_err(|_| PyValueError::new_err("kernel session lock poisoned"))?;
        let events: Vec<EventEnvelope> = match inner
            .store
            .head(&sid)
            .map_err(|e| PyValueError::new_err(format!("store head failed: {e}")))?
        {
            Some(_) => inner
                .store
                .read_stream(&sid, StreamVersion::ZERO, usize::MAX)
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
        serde_json::to_string(&inner.store.audit_records())
            .map_err(|e| PyValueError::new_err(e.to_string()))
    }

    /// outbox_json() -> JSON list of committed outbox messages
    fn outbox_json(&self) -> PyResult<String> {
        let inner = self
            .inner
            .lock()
            .map_err(|_| PyValueError::new_err("kernel session lock poisoned"))?;
        serde_json::to_string(&inner.store.outbox())
            .map_err(|e| PyValueError::new_err(e.to_string()))
    }

    /// state_json(stream_id) -> JSON folded from the Rust store
    fn state_json(&self, stream_id: &str) -> PyResult<String> {
        let sid = StreamId::new(stream_id)
            .map_err(|e| PyValueError::new_err(format!("invalid stream id: {e}")))?;
        let inner = self
            .inner
            .lock()
            .map_err(|_| PyValueError::new_err("kernel session lock poisoned"))?;
        let (state, _) = inner.replay_state(&sid).map_err(PyValueError::new_err)?;
        serde_json::to_string(&state).map_err(|e| PyValueError::new_err(e.to_string()))
    }
}

#[pymodule]
fn agentrsi_py(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add_function(wrap_pyfunction!(decide_json, m)?)?;
    m.add_function(wrap_pyfunction!(fold_json, m)?)?;
    m.add_function(wrap_pyfunction!(verify_jsonl_binding, m)?)?;
    m.add_function(wrap_pyfunction!(legacy_hash_json, m)?)?;
    m.add_class::<KernelSession>()?;
    m.add("__version__", env!("CARGO_PKG_VERSION"))?;
    Ok(())
}
