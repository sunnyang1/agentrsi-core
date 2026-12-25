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
