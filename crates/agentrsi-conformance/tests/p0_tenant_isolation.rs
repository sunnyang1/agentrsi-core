//! P0.1 tenant boundary adversarial regression tests (memory backend).
//! AR-TEN-01 .. AR-TEN-03: stream ownership, cross-tenant claim rejection,
//! and tenant-scoped rejected-command audit identity.

use agentrsi_engine::Aggregate;
use agentrsi_governance::{AnchorSpec, TaskCommand, TaskState};
use agentrsi_runtime::{
    execute_command_on_stream, CommandResult, EnvelopeFactory, OutboxBatch, OutboxConsumer,
    RuntimeError,
};
use agentrsi_store::{EventStore, InMemoryEventStore};
use agentrsi_types::*;

fn policy() -> PolicySnapshot {
    let reference = PolicyRef {
        policy_id: PolicyId::from_verified("adl-task-governance"),
        version: PolicyVersion(1),
        content_hash: Hash256::from_bytes([1; 32]),
        ruleset_hash: Hash256::ZERO,
    };
    let anchor = AnchorSpec {
        enforce_identity: false,
        enforce_lineage: false,
        enforce_circuit_breaker: false,
        shared_resources: vec![],
        ..Default::default()
    };
    anchor.to_policy_snapshot(reference)
}

fn context(command_id: &str, actor: &str, tenant: &str, expected_version: u64) -> CommandContext {
    CommandContext {
        command_id: CommandId::from_verified(command_id),
        actor: ActorId::from_verified(actor),
        tenant: TenantId::from_verified(tenant),
        correlation_id: CorrelationId::from_verified("corr-1"),
        causation_id: None,
        supplied_timestamp: "2026-01-01T00:00:00Z".into(),
        expected_version: StreamVersion(expected_version),
        policy_ref: PolicyRef {
            policy_id: PolicyId::from_verified("adl-task-governance"),
            version: PolicyVersion(1),
            content_hash: Hash256::from_bytes([1; 32]),
            ruleset_hash: Hash256::ZERO,
        },
        request_hash: Hash256::ZERO,
    }
}

fn create_cmd() -> TaskCommand {
    TaskCommand::Create {
        objective: "tenant boundary".into(),
        required_capabilities: vec![],
        parent_task_id: None,
        priority: 0,
        scope: "public".into(),
        tenant: None,
        input_ref: None,
        db_ref: None,
    }
}

fn claim_cmd() -> TaskCommand {
    TaskCommand::Claim {
        agent_did: "worker".into(),
        resource: None,
    }
}

fn submit_cmd() -> TaskCommand {
    TaskCommand::Submit {
        result_ref: "r1".into(),
        summary: "s".into(),
        confidence: Confidence::ZERO,
    }
}

fn factory(stream: &StreamId) -> EnvelopeFactory {
    EnvelopeFactory::new(format!("evt-{}", stream.as_str().replace(':', "-")))
}

fn replay_state(store: &InMemoryEventStore, tenant: &str, stream: &StreamId) -> TaskState {
    let tenant = TenantId::from_verified(tenant);
    let events = store
        .read_stream(&tenant, stream, StreamVersion::ZERO, usize::MAX)
        .unwrap();
    let mut state = TaskState {
        stream_id: stream.clone(),
        ..TaskState::default()
    };
    for event in &events {
        state = state.fold(&event.content.payload).unwrap();
    }
    state.version = events
        .last()
        .map(|e| e.stream_version())
        .unwrap_or(StreamVersion::ZERO);
    state
}

fn exec(
    store: &InMemoryEventStore,
    tenant: &str,
    stream: &StreamId,
    command: TaskCommand,
    ctx: &CommandContext,
    policy: &PolicySnapshot,
) -> Result<CommandResult<TaskState>, RuntimeError> {
    let state = replay_state(store, tenant, stream);
    execute_command_on_stream(
        &state,
        stream,
        command,
        ctx,
        policy,
        store,
        &factory(stream),
    )
}

#[test]
fn ar_ten_01_memory_cross_tenant_claim_is_rejected_and_stream_not_shared() {
    let store = InMemoryEventStore::new();
    let stream = StreamId::task("tenant-shared");
    let p = policy();

    let a_create = context("cmd-a-create", "planner", "tenant-a", 0);
    let first = exec(&store, "tenant-a", &stream, create_cmd(), &a_create, &p)
        .expect("tenant A genesis accepted");
    assert_eq!(first.outcome, CommandOutcome::Accepted);
    assert_eq!(first.receipt.version, StreamVersion(1));

    // Probe 1: tenant B supplies the version it saw (1) for a Claim on the
    // same stream id. It must not land in tenant A's stream.
    let b_claim = context("cmd-b-claim", "worker", "tenant-b", 1);
    let result = exec(&store, "tenant-b", &stream, claim_cmd(), &b_claim, &p);
    assert!(
        matches!(
            result,
            Err(RuntimeError::VersionConflict {
                expected: StreamVersion(1),
                actual: StreamVersion(0)
            })
        ),
        "cross-tenant claim must be rejected as version conflict, got {result:?}"
    );
    let tenant_a = TenantId::from_verified("tenant-a");
    let tenant_b = TenantId::from_verified("tenant-b");
    assert_eq!(
        store.head(&tenant_a, &stream).unwrap().unwrap().version,
        StreamVersion(1)
    );
    assert_eq!(
        store
            .read_stream(&tenant_a, &stream, StreamVersion::ZERO, 16)
            .unwrap()
            .len(),
        1
    );
    // Tenant B cannot read tenant A's stream: it is indistinguishable from a
    // missing stream in B's namespace.
    assert!(store.head(&tenant_b, &stream).unwrap().is_none());
    assert!(store
        .read_stream(&tenant_b, &stream, StreamVersion::ZERO, 16)
        .unwrap()
        .is_empty());

    // B may create its own independent stream under the same stream id.
    let b_create = context("cmd-b-create", "planner", "tenant-b", 0);
    let second = exec(&store, "tenant-b", &stream, create_cmd(), &b_create, &p)
        .expect("tenant B genesis in its own namespace accepted");
    assert_eq!(second.receipt.version, StreamVersion(1));

    let events_a = store
        .read_stream(&tenant_a, &stream, StreamVersion::ZERO, 16)
        .unwrap();
    let events_b = store
        .read_stream(&tenant_b, &stream, StreamVersion::ZERO, 16)
        .unwrap();
    assert_eq!(events_a.len(), 1, "each tenant keeps its own event history");
    assert_eq!(events_b.len(), 1, "each tenant keeps its own event history");
    assert!(
        events_a
            .iter()
            .all(|e| e.content.tenant.as_str() == "tenant-a"
                && e.stream_version() == StreamVersion(1))
    );
    assert!(
        events_b
            .iter()
            .all(|e| e.content.tenant.as_str() == "tenant-b"
                && e.stream_version() == StreamVersion(1))
    );
    // The runtime factory derives ids from the stream id only, so both
    // tenants legitimately produced the same event_id. Storage identity is
    // the composite (tenant, stream_id); the hashes still differ.
    assert_eq!(events_a[0].content.event_id, events_b[0].content.event_id);
    assert_ne!(events_a[0].hash, events_b[0].hash);
    assert!(!events_b
        .iter()
        .any(|e| e.content.payload.event_type() == "task.claimed"));
}

#[test]
fn ar_ten_02_memory_same_command_id_rejections_have_isolated_receipts_and_audits() {
    let store = InMemoryEventStore::new();
    let p = policy();
    let stream_a = StreamId::task("tenant-a-reject");
    let stream_b = StreamId::task("tenant-b-reject");

    for (tenant, stream, create_id) in [
        ("tenant-a", &stream_a, "cmd-a-create"),
        ("tenant-b", &stream_b, "cmd-b-create"),
    ] {
        let ctx = context(create_id, "planner", tenant, 0);
        let created =
            exec(&store, tenant, stream, create_cmd(), &ctx, &p).expect("genesis accepted");
        assert_eq!(created.outcome, CommandOutcome::Accepted);
    }

    // Both tenants reuse the same command id for a rejected command.
    for (tenant, stream) in [("tenant-a", &stream_a), ("tenant-b", &stream_b)] {
        let ctx = context("cmd-reject-same", "worker", tenant, 1);
        let rejected = exec(&store, tenant, stream, submit_cmd(), &ctx, &p)
            .expect("rejection is a normal receipt, not a store error");
        assert_eq!(rejected.outcome, CommandOutcome::Rejected);
        assert!(rejected.receipt.rejection.is_some());
        assert_ne!(rejected.decision_hash, Hash256::ZERO);
        let record = store
            .command_record(
                &TenantId::from_verified(tenant),
                &CommandId::from_verified("cmd-reject-same"),
            )
            .unwrap()
            .expect("rejected receipt persisted for this tenant");
        assert_eq!(record.decision_hash, rejected.decision_hash);
        assert_eq!(record.outcome, CommandOutcome::Rejected);
    }

    let audit = store.audit_records().unwrap();
    assert_eq!(
        audit.len(),
        2,
        "both rejected attempts persist an audit record"
    );
    let ids: Vec<&str> = audit.iter().map(|a| a.audit_id.as_str()).collect();
    assert_ne!(
        ids[0], ids[1],
        "rejection audit ids must not collide across tenants"
    );
    assert!(ids.iter().any(|id| id.contains("tenant-a")));
    assert!(ids.iter().any(|id| id.contains("tenant-b")));
    for tenant in ["tenant-a", "tenant-b"] {
        let scoped = store
            .audit_records_for(&TenantId::from_verified(tenant))
            .unwrap();
        assert_eq!(scoped.len(), 1);
        assert_eq!(
            scoped[0].audit_id.as_str(),
            format!("audit-{tenant}-cmd-reject-same")
        );
    }
}

#[test]
fn ar_ten_03_memory_store_layer_rejects_foreign_stream_append_and_read() {
    use agentrsi_types::*;

    let store = InMemoryEventStore::new();
    let stream = StreamId::task("store-tenant");
    let p = policy();
    let a_ctx = context("cmd-a-create", "planner", "tenant-a", 0);
    let first = exec(&store, "tenant-a", &stream, create_cmd(), &a_ctx, &p).unwrap();
    assert_eq!(first.outcome, CommandOutcome::Accepted);

    // Direct store request from tenant B using the observed head version and
    // chaining onto tenant A's head hash must still be rejected.
    let tenant_a = TenantId::from_verified("tenant-a");
    let a_head = store.head(&tenant_a, &stream).unwrap().unwrap();
    let claimed_payload = EventPayload::TaskClaimed(TaskClaimedV1 {
        agent_did: "worker".into(),
        resource: None,
    });
    let b_event = agentrsi_types::EventEnvelope {
        content: agentrsi_types::EventContent {
            schema_version: SchemaVersion::V2,
            stream_id: stream.clone(),
            stream_version: StreamVersion(2),
            event_id: EventId::from_verified("evt-b-2"),
            event_type: "task.claimed".into(),
            actor: ActorId::from_verified("worker"),
            tenant: TenantId::from_verified("tenant-b"),
            recorded_at: "2026-01-01T00:00:00Z".into(),
            correlation_id: CorrelationId::from_verified("corr-b"),
            causation_id: None,
            command_id: CommandId::from_verified("cmd-b-claim-direct"),
            policy_ref: Some(p.policy_ref.clone()),
            previous_event_id: Some(
                store
                    .read_stream(&tenant_a, &stream, StreamVersion(1), 1)
                    .unwrap()[0]
                    .content
                    .event_id
                    .clone(),
            ),
            previous_hash: Some(a_head.head_hash),
            payload: claimed_payload,
        },
        hash: Hash256::ZERO,
        signatures: vec![],
    };
    let mut b_event = b_event;
    b_event.hash = agentrsi_crypto::event_hash_v2(&b_event.content).unwrap();
    let request = AppendRequest {
        stream_id: stream.clone(),
        expected_version: StreamVersion(1),
        command_id: CommandId::from_verified("cmd-b-claim-direct"),
        request_hash: Hash256::from_bytes([7; 32]),
        events: vec![b_event],
        audit_records: vec![],
        outbox: vec![],
        tenant: TenantId::from_verified("tenant-b"),
        actor: ActorId::from_verified("worker"),
        policy_ref: Some(p.policy_ref.clone()),
        outcome: CommandOutcome::Accepted,
        decision_hash: Hash256::from_bytes([8; 32]),
        rejection: None,
        recorded_at: "2026-01-01T00:00:00Z".into(),
        decision_evidence: Some(serde_json::json!({"outcome": "accepted"})),
        resource_updates: vec![],
    };
    let error = store.append(request).unwrap_err();
    assert!(
        matches!(
            error,
            AppendError::VersionConflict {
                expected: StreamVersion(1),
                actual: StreamVersion(0)
            }
        ),
        "store layer must reject foreign-tenant append, got {error:?}"
    );
    assert_eq!(
        store.head(&tenant_a, &stream).unwrap().unwrap().version,
        StreamVersion(1)
    );
    assert_eq!(
        store.head(&tenant_a, &stream).unwrap().unwrap().head_hash,
        a_head.head_hash
    );
    assert!(store
        .head(&TenantId::from_verified("tenant-b"), &stream)
        .unwrap()
        .is_none());
}

#[test]
fn ar_ten_08_memory_outbox_consumer_is_tenant_scoped_and_leased() {
    let store = InMemoryEventStore::new();
    let stream = StreamId::task("outbox-tenant");
    let p = policy();
    for (command_id, tenant) in [("cmd-a-create", "tenant-a"), ("cmd-b-create", "tenant-b")] {
        let ctx = context(command_id, "planner", tenant, 0);
        let result = exec(&store, tenant, &stream, create_cmd(), &ctx, &p).unwrap();
        assert_eq!(result.outcome, CommandOutcome::Accepted);
    }
    let tenant_a = TenantId::from_verified("tenant-a");
    let tenant_b = TenantId::from_verified("tenant-b");
    let outbox_a = store.outbox_for(&tenant_a).unwrap();
    let outbox_b = store.outbox_for(&tenant_b).unwrap();
    assert_eq!(outbox_a.len(), 1);
    assert_eq!(outbox_b.len(), 1);
    assert_eq!(outbox_a[0].tenant, tenant_a);
    assert_eq!(outbox_b[0].tenant, tenant_b);
    assert_ne!(outbox_a[0].message_id, outbox_b[0].message_id);

    let consumer = OutboxConsumer::new(&store, "consumer-a").unwrap();
    let batch = OutboxBatch {
        tenant: &tenant_a,
        now: "2026-01-01T00:00:01Z",
        lease_until: "2026-01-01T00:01:00Z",
        retry_at: "2026-01-01T00:00:30Z",
        limit: 10,
    };
    let report = consumer
        .run_once(&batch, |message| {
            assert_eq!(message.tenant, tenant_a);
            Err("transient destination failure".into())
        })
        .unwrap();
    assert_eq!(report.claimed, 1);
    assert_eq!(report.failed, 1);
    assert_eq!(report.published, 0);

    let before_retry = OutboxBatch {
        now: "2026-01-01T00:00:10Z",
        ..batch
    };
    let report = consumer.run_once(&before_retry, |_| Ok(())).unwrap();
    assert_eq!(report.claimed, 0);

    let retry = OutboxBatch {
        now: "2026-01-01T00:00:31Z",
        ..batch
    };
    let report = consumer
        .run_once(&retry, |message| {
            assert_eq!(message.tenant, tenant_a);
            Ok(())
        })
        .unwrap();
    assert_eq!(report.claimed, 1);
    assert_eq!(report.published, 1);
    assert_eq!(report.failed, 0);
    // Tenant B's equally named stream/message remains pending and isolated.
    assert_eq!(store.outbox_for(&tenant_b).unwrap().len(), 1);
    assert_eq!(store.outbox_for(&tenant_a).unwrap().len(), 1);
    let consumer_b = OutboxConsumer::new(&store, "consumer-b").unwrap();
    let batch_b = OutboxBatch {
        tenant: &tenant_b,
        ..batch
    };
    let report = consumer_b
        .run_once(&batch_b, |message| {
            assert_eq!(message.tenant, tenant_b);
            Ok(())
        })
        .unwrap();
    assert_eq!(report.claimed, 1);
    assert_eq!(report.published, 1);
}
