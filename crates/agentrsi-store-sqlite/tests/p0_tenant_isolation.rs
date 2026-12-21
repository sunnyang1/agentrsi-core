//! P0.1 tenant boundary adversarial regression tests (SQLite backend).
//! AR-TEN-04 .. AR-TEN-05: cross-tenant stream ownership and tenant-scoped
//! rejected-command audit identity at the storage interface.

mod common;

use agentrsi_crypto::event_hash_v2;
use agentrsi_store::EventStore;
use agentrsi_store_sqlite::SqliteEventStore;
use agentrsi_types::*;
use common::*;

fn event_for_tenant(
    tenant: &str,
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
        actor: ActorId::from_verified("worker"),
        tenant: TenantId::from_verified(tenant),
        recorded_at: "2026-01-01T00:00:00Z".into(),
        correlation_id: CorrelationId::from_verified("corr-1"),
        causation_id: None,
        command_id: CommandId::from_verified(command_id),
        policy_ref: Some(policy_ref()),
        previous_event_id,
        previous_hash,
        payload,
    };
    let hash = event_hash_v2(&content).unwrap();
    EventEnvelope {
        content,
        hash,
        signatures: vec![],
    }
}

#[test]
fn ar_ten_04_sqlite_rejects_foreign_tenant_append_and_isolates_reads() {
    let store = SqliteEventStore::in_memory().unwrap();
    let stream = StreamId::task("sqlite-tenant");

    let first_event = event_for_tenant(
        "tenant-a",
        &stream,
        1,
        "cmd-a-create",
        created_payload("owned by A"),
        None,
        "evt-a-1",
    );
    let req_a = accepted_request(
        &stream,
        "tenant-a",
        "planner",
        "cmd-a-create",
        0,
        vec![first_event.clone()],
    );
    let receipt_a = store.append(req_a).expect("tenant A genesis accepted");
    assert_eq!(receipt_a.version, StreamVersion(1));

    // Tenant B observed A's head (version 1, hash) and tries to append a
    // Claim chained onto it. Must fail as a version conflict in B's namespace.
    let b_event = event_for_tenant(
        "tenant-b",
        &stream,
        2,
        "cmd-b-claim",
        claimed_payload("worker"),
        Some((first_event.content.event_id.clone(), first_event.hash)),
        "evt-b-2",
    );
    let mut req_b = accepted_request(
        &stream,
        "tenant-b",
        "worker",
        "cmd-b-claim",
        1,
        vec![b_event],
    );
    req_b.request_hash = Hash256::from_bytes([11; 32]);
    let error = store
        .append(req_b)
        .expect_err("cross-tenant append must fail");
    assert!(
        matches!(
            error,
            AppendError::VersionConflict {
                expected: StreamVersion(1),
                actual: StreamVersion(0)
            }
        ),
        "expected VersionConflict against tenant B head, got {error:?}"
    );

    let tenant_a = TenantId::from_verified("tenant-a");
    let tenant_b = TenantId::from_verified("tenant-b");
    let head_a = store
        .head(&tenant_a, &stream)
        .unwrap()
        .expect("A stream exists");
    assert_eq!(head_a.version, StreamVersion(1));
    assert_eq!(
        store
            .read_stream(&tenant_a, &stream, StreamVersion(1), 10)
            .unwrap()
            .len(),
        1
    );
    // Tenant B cannot observe tenant A's head or events before creating its own.
    assert!(store.head(&tenant_b, &stream).unwrap().is_none());
    assert!(store
        .read_stream(&tenant_b, &stream, StreamVersion::ZERO, 10)
        .unwrap()
        .is_empty());

    // Tenant B creates its own stream under the same stream id, independent.
    let b_own = event_for_tenant(
        "tenant-b",
        &stream,
        1,
        "cmd-b-create",
        created_payload("owned by B"),
        None,
        "evt-b-1",
    );
    let mut req_b_create = accepted_request(
        &stream,
        "tenant-b",
        "planner",
        "cmd-b-create",
        0,
        vec![b_own],
    );
    req_b_create.request_hash = Hash256::from_bytes([12; 32]);
    let receipt_b = store
        .append(req_b_create)
        .expect("tenant B genesis in its own namespace accepted");
    assert_eq!(receipt_b.version, StreamVersion(1));

    let events_a = store
        .read_stream(&tenant_a, &stream, StreamVersion::ZERO, 10)
        .unwrap();
    let events_b = store
        .read_stream(&tenant_b, &stream, StreamVersion::ZERO, 10)
        .unwrap();
    assert_eq!(events_a.len(), 1, "tenant A stream carries only A events");
    assert_eq!(events_b.len(), 1, "tenant B stream carries only B events");
    assert!(events_a
        .iter()
        .all(|e| e.content.tenant.as_str() == "tenant-a"));
    assert!(events_b
        .iter()
        .all(|e| e.content.tenant.as_str() == "tenant-b"));
    // A's head is not affected by B's independent stream.
    assert_eq!(
        store.head(&tenant_a, &stream).unwrap().unwrap().head_hash,
        head_a.head_hash
    );
}

#[test]
fn ar_ten_07_sqlite_same_event_id_is_tenant_scoped() {
    let store = SqliteEventStore::in_memory().unwrap();
    let stream = StreamId::task("sqlite-same-event-id");
    let event_a = event_for_tenant(
        "tenant-a",
        &stream,
        1,
        "cmd-a-create",
        created_payload("owned by A"),
        None,
        "evt-collision-1",
    );
    let event_b = event_for_tenant(
        "tenant-b",
        &stream,
        1,
        "cmd-b-create",
        created_payload("owned by B"),
        None,
        "evt-collision-1",
    );
    assert_eq!(event_a.content.event_id, event_b.content.event_id);
    assert_ne!(event_a.hash, event_b.hash);
    store
        .append(accepted_request(
            &stream,
            "tenant-a",
            "planner",
            "cmd-a-create",
            0,
            vec![event_a.clone()],
        ))
        .unwrap();
    let mut req_b = accepted_request(
        &stream,
        "tenant-b",
        "planner",
        "cmd-b-create",
        0,
        vec![event_b.clone()],
    );
    req_b.request_hash = Hash256::from_bytes([14; 32]);
    store.append(req_b).unwrap();
    let tenant_a = TenantId::from_verified("tenant-a");
    let tenant_b = TenantId::from_verified("tenant-b");
    let events_a = store
        .read_stream(&tenant_a, &stream, StreamVersion::ZERO, 10)
        .unwrap();
    let events_b = store
        .read_stream(&tenant_b, &stream, StreamVersion::ZERO, 10)
        .unwrap();
    assert_eq!(events_a, vec![event_a]);
    assert_eq!(events_b, vec![event_b]);
    assert_eq!(events_a[0].content.event_id, events_b[0].content.event_id);
    assert_ne!(
        store.head(&tenant_a, &stream).unwrap().unwrap().head_hash,
        store.head(&tenant_b, &stream).unwrap().unwrap().head_hash
    );
}

#[test]
fn ar_ten_05_sqlite_same_command_id_rejection_audits_are_tenant_scoped() {
    let store = SqliteEventStore::in_memory().unwrap();
    let stream_a = StreamId::task("sqlite-a");
    let stream_b = StreamId::task("sqlite-b");

    for (tenant, stream, create_cmd) in [
        ("tenant-a", &stream_a, "cmd-a-create"),
        ("tenant-b", &stream_b, "cmd-b-create"),
    ] {
        let genesis = event_for_tenant(
            tenant,
            stream,
            1,
            create_cmd,
            created_payload("reject setup"),
            None,
            &format!("evt-{create_cmd}"),
        );
        store
            .append(accepted_request(
                stream,
                tenant,
                "planner",
                create_cmd,
                0,
                vec![genesis],
            ))
            .unwrap();
    }

    // Both tenants reuse the same command id and even the same audit id.
    // The tenant namespace must keep them independent (no StoreError, one
    // receipt and one audit record per tenant).
    for (tenant, stream) in [("tenant-a", &stream_a), ("tenant-b", &stream_b)] {
        let mut req = rejected_request(stream, tenant, "worker", "cmd-reject-same", 1);
        req.audit_records = vec![audit_record(
            "audit-shared",
            stream,
            Hash256::from_bytes([2; 32]),
            "2026-01-01T00:00:00Z",
        )];
        let receipt = store
            .append(req)
            .unwrap_or_else(|e| panic!("tenant {tenant} rejection must persist, got {e:?}"));
        assert_eq!(receipt.outcome, CommandOutcome::Rejected);
        assert_eq!(receipt.version, StreamVersion(1));
        let record = store
            .command_record(
                &TenantId::from_verified(tenant),
                &CommandId::from_verified("cmd-reject-same"),
            )
            .unwrap()
            .expect("rejected receipt persisted per tenant");
        assert_eq!(record.decision_hash, Hash256::from_bytes([2; 32]));
        // Second identical replay is idempotent within the tenant.
        let mut retry = rejected_request(stream, tenant, "worker", "cmd-reject-same", 1);
        retry.audit_records = vec![audit_record(
            "audit-shared",
            stream,
            Hash256::from_bytes([2; 32]),
            "2026-01-01T00:00:00Z",
        )];
        let replay = store.append(retry).expect("idempotent rejected replay");
        assert!(replay.replay_from_cache);
    }

    let audits = store.audit_records().unwrap();
    assert_eq!(audits.len(), 2, "one audit record per tenant rejection");
    assert!(audits.iter().all(|a| a.audit_id.as_str() == "audit-shared"));
    for tenant in ["tenant-a", "tenant-b"] {
        let scoped = store
            .audit_records_for(&TenantId::from_verified(tenant))
            .unwrap();
        assert_eq!(scoped.len(), 1);
        assert_eq!(scoped[0].audit_id.as_str(), "audit-shared");
    }
}

#[test]
fn ar_ten_06_sqlite_legacy_v1_schema_migrates_into_tenant_namespace() {
    let mut path = std::env::temp_dir();
    path.push(format!(
        "agentrsi-mig-{}-{}.sqlite",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let stream = StreamId::task("migrated-stream");
    let legacy = event_for_tenant(
        "research",
        &stream,
        1,
        "cmd-legacy",
        created_payload("legacy row"),
        None,
        "evt-legacy-1",
    );
    {
        let conn = rusqlite::Connection::open(&path).unwrap();
        conn.execute_batch(
            "CREATE TABLE streams (
                stream_id TEXT PRIMARY KEY,
                stream_type TEXT NOT NULL,
                tenant_id TEXT NOT NULL,
                current_version INTEGER NOT NULL,
                head_hash TEXT NOT NULL
            );
            CREATE TABLE events (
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
                PRIMARY KEY (stream_id, stream_version)
            );
            CREATE TABLE audit_records (
                audit_id TEXT PRIMARY KEY,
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
                UNIQUE (stream_id, sequence)
            );
            CREATE TABLE snapshots (
                stream_id TEXT NOT NULL,
                stream_version INTEGER NOT NULL,
                state_schema_version INTEGER NOT NULL,
                state_bytes BLOB NOT NULL,
                state_hash TEXT NOT NULL,
                head_event_hash TEXT NOT NULL,
                policy_interpreter_version TEXT NOT NULL,
                PRIMARY KEY (stream_id, stream_version)
            );
            PRAGMA user_version = 1;",
        )
        .unwrap();
        conn.execute(
            "INSERT INTO streams (stream_id, stream_type, tenant_id, current_version, head_hash) VALUES (?1, 'task', 'research', 1, ?2)",
            rusqlite::params![stream.as_str(), legacy.hash.to_hex()],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO events (stream_id, stream_version, event_id, event_type, schema_version, actor, recorded_at, command_id, policy_hash, previous_hash, content_bytes, envelope_bytes, event_hash) VALUES (?1, 1, ?2, ?3, 2, ?4, ?5, ?6, ?7, '', ?8, ?9, ?10)",
            rusqlite::params![
                stream.as_str(),
                legacy.content.event_id.as_str(),
                legacy.content.event_type,
                legacy.content.actor.as_str(),
                legacy.content.recorded_at,
                legacy.content.command_id.as_str(),
                "",
                serde_json::to_vec(&legacy.content).unwrap(),
                serde_json::to_vec(&legacy).unwrap(),
                legacy.hash.to_hex(),
            ],
        )
        .unwrap();
        let audit = audit_record(
            "audit-legacy",
            &stream,
            Hash256::from_bytes([2; 32]),
            "2026-01-01T00:00:00Z",
        );
        conn.execute(
            "INSERT INTO audit_records (audit_id, stream_id, engine_id, sequence, decision_hash, command_hash, policy_hash, record_bytes, record_hash, previous_hash, recorded_at) VALUES (?1, ?2, 'governance', 0, ?3, ?4, '', ?5, ?6, ?7, ?8)",
            rusqlite::params![
                audit.audit_id.as_str(),
                stream.as_str(),
                audit.decision_hash.to_hex(),
                audit.command_hash.to_hex(),
                serde_json::to_vec(&audit).unwrap(),
                Hash256::from_bytes([3; 32]).to_hex(),
                Hash256::ZERO.to_hex(),
                audit.recorded_at,
            ],
        )
        .unwrap();
    }

    let store = SqliteEventStore::open(&path).unwrap();
    let tenant = TenantId::from_verified("research");
    let head = store
        .head(&tenant, &stream)
        .unwrap()
        .expect("migrated head");
    assert_eq!(head.version, StreamVersion(1));
    assert_eq!(head.head_hash, legacy.hash);
    let events = store
        .read_stream(&tenant, &stream, StreamVersion::ZERO, 10)
        .unwrap();
    assert_eq!(events.len(), 1);
    assert_eq!(events[0].hash, legacy.hash);
    let audits = store.audit_records().unwrap();
    assert_eq!(audits.len(), 1);
    assert_eq!(audits[0].audit_id.as_str(), "audit-legacy");
    // Other tenants remain isolated from the migrated rows.
    assert!(store
        .head(&TenantId::from_verified("other"), &stream)
        .unwrap()
        .is_none());
    let conn = rusqlite::Connection::open(&path).unwrap();
    let version: i64 = conn
        .query_row("PRAGMA user_version", [], |row| row.get(0))
        .unwrap();
    assert_eq!(version, 3);
    let _ = std::fs::remove_file(&path);
}

#[test]
fn ar_ten_09_sqlite_v2_outbox_migrates_with_tenant_and_lease_columns() {
    let mut path = std::env::temp_dir();
    path.push(format!(
        "agentrsi-outbox-mig-{}-{}.sqlite",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    {
        let conn = rusqlite::Connection::open(&path).unwrap();
        conn.execute_batch(
            "CREATE TABLE streams (
                tenant_id TEXT NOT NULL,
                stream_id TEXT NOT NULL,
                stream_type TEXT NOT NULL,
                current_version INTEGER NOT NULL,
                head_hash TEXT NOT NULL,
                PRIMARY KEY (tenant_id, stream_id)
            );
            CREATE TABLE outbox (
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
            INSERT INTO streams VALUES ('tenant-a', 'task:migrated-outbox', 'task', 0, '00');
            INSERT INTO streams VALUES ('tenant-b', 'task:migrated-outbox', 'task', 0, '00');
            INSERT INTO outbox VALUES ('tenant-a:outbox-1', 'task:migrated-outbox', 1, 'dest', X'7b7d', 'pending', 0, '2026-01-01T00:00:00Z', NULL);
            INSERT INTO outbox VALUES ('tenant-b:outbox-1', 'task:migrated-outbox', 1, 'dest', X'7b7d', 'pending', 0, '2026-01-01T00:00:00Z', NULL);
            INSERT INTO outbox VALUES ('ambiguous-row', 'task:migrated-outbox', 1, 'dest', X'7b7d', 'pending', 0, '2026-01-01T00:00:00Z', NULL);
            PRAGMA user_version = 2;",
        )
        .unwrap();
    }
    let store = SqliteEventStore::open(&path).unwrap();
    let tenant_a = TenantId::from_verified("tenant-a");
    let tenant_b = TenantId::from_verified("tenant-b");
    let outbox_a = store.outbox_for(&tenant_a).unwrap();
    let outbox_b = store.outbox_for(&tenant_b).unwrap();
    assert_eq!(outbox_a.len(), 1);
    assert_eq!(outbox_a[0].message_id.as_str(), "tenant-a:outbox-1");
    assert_eq!(outbox_b.len(), 1);
    assert_eq!(outbox_b[0].message_id.as_str(), "tenant-b:outbox-1");
    assert_eq!(store.outbox().unwrap().len(), 3);
    assert!(store
        .outbox()
        .unwrap()
        .iter()
        .any(|message| message.message_id.as_str() == "ambiguous-row"
            && message.tenant.as_str().is_empty()));
    assert_eq!(
        store
            .claim_outbox(
                &tenant_a,
                "consumer-a",
                10,
                "2026-01-01T00:00:01Z",
                "2026-01-01T00:01:00Z",
            )
            .unwrap()
            .len(),
        1
    );
    let conn = rusqlite::Connection::open(&path).unwrap();
    let version: i64 = conn
        .query_row("PRAGMA user_version", [], |row| row.get(0))
        .unwrap();
    assert_eq!(version, 3);
    let _ = std::fs::remove_file(&path);
}
