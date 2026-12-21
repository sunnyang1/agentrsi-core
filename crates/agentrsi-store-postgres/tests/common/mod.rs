#![allow(dead_code)]
use agentrsi_store_postgres::{install_schema, PostgresEventStore};
use agentrsi_types::*;
use postgres::{Client, NoTls};
use std::sync::atomic::{AtomicU64, Ordering};

static SEQ: AtomicU64 = AtomicU64::new(0);

pub fn policy_ref() -> PolicyRef {
    PolicyRef {
        policy_id: PolicyId::from_verified("adl-task-governance"),
        version: PolicyVersion(1),
        content_hash: Hash256::from_bytes([4; 32]),
        ruleset_hash: Hash256::ZERO,
    }
}

pub fn created_payload(objective: &str) -> EventPayload {
    EventPayload::TaskCreated(TaskCreatedV1 {
        objective: objective.into(),
        required_capabilities: vec![],
        parent_task_id: None,
        priority: 0,
        scope: "public".into(),
        tenant: None,
        input_ref: None,
        db_ref: None,
    })
}

pub fn claimed_payload(agent: &str) -> EventPayload {
    EventPayload::TaskClaimed(TaskClaimedV1 {
        agent_did: agent.into(),
        resource: None,
    })
}

pub fn event(
    stream: &StreamId,
    version: u64,
    command_id: &str,
    payload: EventPayload,
    prev: Option<(EventId, Hash256)>,
) -> EventEnvelope {
    event_with_id(
        stream,
        version,
        command_id,
        payload,
        prev,
        &format!(
            "evt-{}-{version}-{command_id}",
            stream.as_str().replace(':', "_")
        ),
    )
}

pub fn event_with_id(
    stream: &StreamId,
    version: u64,
    command_id: &str,
    payload: EventPayload,
    prev: Option<(EventId, Hash256)>,
    event_id: &str,
) -> EventEnvelope {
    let (previous_event_id, previous_hash) = match prev {
        Some((id, hash)) => (Some(id), Some(hash)),
        None => (None, None),
    };
    let content = EventContent {
        schema_version: SchemaVersion::V2,
        stream_id: stream.clone(),
        stream_version: StreamVersion(version),
        event_id: EventId::from_verified(event_id),
        event_type: payload.event_type().into(),
        actor: ActorId::from_verified("planner"),
        tenant: TenantId::from_verified("research"),
        recorded_at: "2026-01-01T00:00:00Z".into(),
        correlation_id: CorrelationId::from_verified("corr-1"),
        causation_id: None,
        command_id: CommandId::from_verified(command_id),
        policy_ref: Some(policy_ref()),
        previous_event_id,
        previous_hash,
        payload,
    };
    let hash = agentrsi_crypto::event_hash_v2(&content).unwrap();
    EventEnvelope {
        content,
        hash,
        signatures: vec![],
    }
}

/// Re-home an event's tenant and payload tenant without re-signing; callers
/// must recompute the hash via `reseal` when building cross-tenant probes.
pub fn event_for_tenant(
    tenant: &str,
    stream: &StreamId,
    version: u64,
    command_id: &str,
    payload: EventPayload,
    prev: Option<(EventId, Hash256)>,
    event_id: &str,
) -> EventEnvelope {
    let mut envelope = event_with_id(stream, version, command_id, payload, prev, event_id);
    envelope.content.tenant = TenantId::from_verified(tenant);
    envelope.hash = agentrsi_crypto::event_hash_v2(&envelope.content).unwrap();
    envelope
}

pub fn audit_record(
    audit_id: &str,
    stream: &StreamId,
    decision_hash: Hash256,
    recorded_at: &str,
) -> AuditRecord {
    AuditRecord {
        audit_id: EventId::from_verified(audit_id),
        engine_id: "governance".into(),
        kind: AuditRecordKind::RejectedAttempt,
        command_hash: Hash256::from_bytes([5; 32]),
        decision_hash,
        stream_id: stream.clone(),
        expected_version: StreamVersion::ZERO,
        policy_ref: Some(policy_ref()),
        recorded_at: recorded_at.into(),
        detail: serde_json::json!({"detail": "x"}),
    }
}

pub fn outbox_message(
    message_id: &str,
    stream: &StreamId,
    stream_version: u64,
    payload: serde_json::Value,
) -> OutboxMessage {
    OutboxMessage {
        tenant: TenantId::from_verified("research"),
        message_id: EventId::from_verified(message_id),
        stream_id: stream.clone(),
        stream_version: StreamVersion(stream_version),
        destination: "governance.decisions".into(),
        payload,
    }
}

pub fn resource_state(
    resource_id: &str,
    version: u64,
    holder: Option<&str>,
    task: Option<&str>,
) -> ResourceState {
    ResourceState {
        resource_id: resource_id.into(),
        holder: holder.map(ActorId::from_verified),
        task_id: task.map(StreamId::from_verified),
        version: StreamVersion(version),
        head_hash: Hash256::from_bytes([3; 32]),
        contention_count: 0,
    }
}

pub fn accepted_request(
    stream: &StreamId,
    tenant: &str,
    actor: &str,
    command_id: &str,
    expected: u64,
    events: Vec<EventEnvelope>,
) -> AppendRequest {
    AppendRequest {
        stream_id: stream.clone(),
        expected_version: StreamVersion(expected),
        command_id: CommandId::from_verified(command_id),
        request_hash: Hash256::from_bytes([9; 32]),
        events,
        audit_records: vec![],
        outbox: vec![],
        tenant: TenantId::from_verified(tenant),
        actor: ActorId::from_verified(actor),
        policy_ref: Some(policy_ref()),
        outcome: CommandOutcome::Accepted,
        decision_hash: Hash256::from_bytes([1; 32]),
        rejection: None,
        recorded_at: "2026-01-01T00:00:00Z".into(),
        decision_evidence: Some(serde_json::json!({"outcome": "accepted"})),
        resource_updates: vec![],
    }
}

pub fn rejected_request(
    stream: &StreamId,
    tenant: &str,
    actor: &str,
    command_id: &str,
    expected: u64,
) -> AppendRequest {
    let mut req = accepted_request(stream, tenant, actor, command_id, expected, vec![]);
    req.outcome = CommandOutcome::Rejected;
    req.decision_hash = Hash256::from_bytes([2; 32]);
    req.rejection = Some(Rejection::new(RejectionCode::InvalidTransition, "rejected"));
    req.decision_evidence = Some(serde_json::json!({"outcome": "rejected"}));
    req
}

// ---------------------------------------------------------------------------
// PostgreSQL test harness
// ---------------------------------------------------------------------------

fn base_url() -> String {
    std::env::var("AGENTRSI_POSTGRES_TEST_URL").unwrap_or_else(|_| {
        panic!(
            "AGENTRSI_POSTGRES_TEST_URL must point at a PostgreSQL server \
             (e.g. postgresql://postgres@127.0.0.1:5432/postgres); tests fail \
             loudly instead of skipping"
        )
    })
}

fn database_url(base: &str, db: &str) -> String {
    let scheme_end = base.find("://").map(|i| i + 3).unwrap_or(0);
    let rest = &base[scheme_end..];
    let path = rest.find('/').map(|i| scheme_end + i);
    match path {
        Some(idx) => format!("{}{}", &base[..=idx], db),
        None => format!("{base}/{db}"),
    }
}

pub struct TestDb {
    pub name: String,
    pub url: String,
    pub admin_url: String,
    /// Raw owner URL before schema install (for "not installed" probes).
    pub bare_url: String,
}

impl TestDb {
    /// Create an isolated database and install the schema (as owner).
    pub fn new(tag: &str) -> Self {
        let admin_url = base_url();
        let n = SEQ.fetch_add(1, Ordering::SeqCst);
        let name = format!("agentrsi_{}_{}_{}", tag, std::process::id(), n);
        let mut admin = Client::connect(&admin_url, NoTls).expect("connect admin database");
        admin
            .batch_execute(&format!("CREATE DATABASE {name}"))
            .expect("create test database");
        let url = database_url(&admin_url, &name);
        let mut owner = Client::connect(&url, NoTls).expect("connect test database");
        install_schema(&mut owner).expect("install schema");
        TestDb {
            name,
            url: url.clone(),
            admin_url,
            bare_url: url,
        }
    }

    /// Create an isolated database without installing the schema.
    pub fn bare(tag: &str) -> Self {
        let admin_url = base_url();
        let n = SEQ.fetch_add(1, Ordering::SeqCst);
        let name = format!("agentrsi_{}_{}_{}", tag, std::process::id(), n);
        let mut admin = Client::connect(&admin_url, NoTls).expect("connect admin database");
        admin
            .batch_execute(&format!("CREATE DATABASE {name}"))
            .expect("create test database");
        let url = database_url(&admin_url, &name);
        TestDb {
            name,
            url: url.clone(),
            admin_url,
            bare_url: url,
        }
    }

    /// Store connected as the schema owner (RLS bypassed; Rust checks active).
    pub fn store(&self) -> PostgresEventStore {
        PostgresEventStore::connect(&self.url).expect("connect store")
    }

    /// Store connected with `SET ROLE agentrsi_app` so PostgreSQL RLS applies.
    pub fn app_store(&self) -> PostgresEventStore {
        let mut client = Client::connect(&self.url, NoTls).expect("connect app");
        client
            .batch_execute("SET ROLE agentrsi_app")
            .expect("set role agentrsi_app");
        PostgresEventStore::from_client(client).expect("app store")
    }

    /// Raw client as owner.
    pub fn owner_client(&self) -> Client {
        Client::connect(&self.url, NoTls).expect("connect owner client")
    }

    /// Raw client switched to the restricted application role.
    pub fn app_client(&self) -> Client {
        let mut client = Client::connect(&self.url, NoTls).expect("connect app client");
        client
            .batch_execute("SET ROLE agentrsi_app")
            .expect("set role agentrsi_app");
        client
    }
}

impl Drop for TestDb {
    fn drop(&mut self) {
        if std::env::var_os("AGENTRSI_POSTGRES_KEEP_TEST_DBS").is_some() {
            return;
        }
        if let Ok(mut admin) = Client::connect(&self.admin_url, NoTls) {
            let _ = admin.batch_execute(&format!(
                "DROP DATABASE IF EXISTS {} WITH (FORCE)",
                self.name
            ));
        }
    }
}

pub fn full_request(stream: &StreamId, cmd: &str, audit: &str) -> AppendRequest {
    let event = event(stream, 1, cmd, created_payload("x"), None);
    let mut req = accepted_request(stream, "research", "planner", cmd, 0, vec![event]);
    req.audit_records = vec![audit_record(
        audit,
        stream,
        req.decision_hash,
        "2033-03-03T03:03:03Z",
    )];
    req.outbox = vec![outbox_message(
        &format!("outbox-{audit}"),
        stream,
        1,
        serde_json::json!({"k": "v"}),
    )];
    req.resource_updates = vec![resource_state(
        &format!("res-{cmd}"),
        1,
        Some("planner"),
        Some(stream.as_str()),
    )];
    req
}
