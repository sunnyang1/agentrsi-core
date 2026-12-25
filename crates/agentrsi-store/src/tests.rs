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
