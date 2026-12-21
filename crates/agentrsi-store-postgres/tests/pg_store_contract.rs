//! PostgreSQL store contract tests (parity with the memory / SQLite stores).
//! AR-PG-ST-01 .. AR-PG-ST-04.

mod common;

use agentrsi_crypto::sha256;
use agentrsi_store::EventStore;
use agentrsi_types::*;
use common::*;

const AUDIT_DOMAIN: &[u8] = b"AgentRSI/audit-record/v2\0";

fn tenant(id: &str) -> TenantId {
    TenantId::from_verified(id)
}

fn read_all<S: EventStore + ?Sized>(
    store: &S,
    tenant_id: &str,
    stream: &StreamId,
) -> Vec<EventEnvelope> {
    store
        .read_stream(&tenant(tenant_id), stream, StreamVersion::ZERO, 100)
        .unwrap()
}

#[test]
fn pg_st_01_read_stream_and_head_semantics() {
    let db = TestDb::new("st01");
    let store = db.store();
    let stream = StreamId::task("pg-st-01");
    let missing = StreamId::task("pg-st-01-missing");
    let research = tenant("research");

    assert!(read_all(&store, "research", &stream).is_empty());
    assert!(store.head(&research, &stream).unwrap().is_none());
    assert!(store.head(&research, &missing).unwrap().is_none());

    let e1 = event(&stream, 1, "cmd-1", created_payload("x"), None);
    let prev = Some((e1.content.event_id.clone(), e1.hash));
    let e2 = event(&stream, 2, "cmd-1", claimed_payload("agent-a"), prev);
    let head_e2 = e2.hash;
    let receipt = store
        .append(accepted_request(
            &stream,
            "research",
            "planner",
            "cmd-1",
            0,
            vec![e1.clone(), e2.clone()],
        ))
        .unwrap();
    assert_eq!(receipt.version, StreamVersion(2));
    assert_eq!(receipt.head_hash, head_e2);
    assert_eq!(
        receipt.event_range,
        Some((StreamVersion(1), StreamVersion(2)))
    );
    assert!(!receipt.replay_from_cache);

    let head = store.head(&research, &stream).unwrap().expect("head");
    assert_eq!(head.stream_id, stream);
    assert_eq!(head.version, StreamVersion(2));
    assert_eq!(head.head_hash, head_e2);

    assert_eq!(
        read_all(&store, "research", &stream),
        vec![e1.clone(), e2.clone()]
    );
    let from_two = store
        .read_stream(&research, &stream, StreamVersion(2), 100)
        .unwrap();
    assert_eq!(from_two, vec![e2.clone()]);
    let limited = store
        .read_stream(&research, &stream, StreamVersion::ZERO, 1)
        .unwrap();
    assert_eq!(limited, vec![e1.clone()]);
    let beyond = store
        .read_stream(&research, &stream, StreamVersion(3), 100)
        .unwrap();
    assert!(beyond.is_empty());

    // A foreign tenant sees nothing and gets no head for the same stream id.
    assert!(read_all(&store, "other-tenant", &stream).is_empty());
    assert!(store
        .head(&tenant("other-tenant"), &stream)
        .unwrap()
        .is_none());
    assert!(store.head(&research, &missing).unwrap().is_none());

    // Separate connection (second instance) observes the committed stream.
    let second = db.store();
    assert_eq!(read_all(&second, "research", &stream), vec![e1, e2]);
    assert_eq!(
        second.head(&research, &stream).unwrap().unwrap().head_hash,
        head_e2
    );
}

#[test]
fn pg_st_05_same_event_id_is_tenant_scoped() {
    let db = TestDb::new("st05");
    let store = db.store();
    let stream = StreamId::task("pg-same-event-id");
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
    assert_eq!(read_all(&store, "tenant-a", &stream), vec![event_a]);
    assert_eq!(read_all(&store, "tenant-b", &stream), vec![event_b]);
    assert_ne!(
        store
            .head(&tenant("tenant-a"), &stream)
            .unwrap()
            .unwrap()
            .head_hash,
        store
            .head(&tenant("tenant-b"), &stream)
            .unwrap()
            .unwrap()
            .head_hash
    );
}

#[test]
fn pg_st_02_invalid_requests_are_rejected_without_partial_state() {
    let db = TestDb::new("st02");
    let store = db.store();
    let research = tenant("research");

    let assert_clean = |stream: &StreamId, cmd: &str| {
        assert!(read_all(&store, "research", stream).is_empty(), "{cmd}");
        assert!(store.head(&research, stream).unwrap().is_none(), "{cmd}");
        assert!(
            store
                .command_record(&research, &CommandId::from_verified(cmd))
                .unwrap()
                .is_none(),
            "{cmd}"
        );
        assert!(
            store
                .decision_evidence(&research, &CommandId::from_verified(cmd))
                .unwrap()
                .is_none(),
            "{cmd}"
        );
        assert!(store
            .audit_records()
            .unwrap()
            .iter()
            .all(|a| a.stream_id != *stream));
        assert!(store
            .outbox()
            .unwrap()
            .iter()
            .all(|m| m.stream_id != *stream));
    };

    // Empty tenant.
    let stream = StreamId::task("pg-st-02-empty-tenant");
    let e = event(&stream, 1, "c1", created_payload("x"), None);
    let mut req = accepted_request(&stream, "   ", "planner", "c1", 0, vec![e]);
    req.tenant = TenantId::from_verified("   ");
    assert!(matches!(store.append(req), Err(AppendError::Other(_))));
    assert_clean(&stream, "c1");

    // Zero decision hash.
    let stream = StreamId::task("pg-st-02-zero-hash");
    let e = event(&stream, 1, "c2", created_payload("x"), None);
    let mut req = accepted_request(&stream, "research", "planner", "c2", 0, vec![e]);
    req.decision_hash = Hash256::ZERO;
    assert!(matches!(store.append(req), Err(AppendError::Other(_))));
    assert_clean(&stream, "c2");

    // Missing decision evidence.
    let stream = StreamId::task("pg-st-02-no-evidence");
    let e = event(&stream, 1, "c3", created_payload("x"), None);
    let mut req = accepted_request(&stream, "research", "planner", "c3", 0, vec![e]);
    req.decision_evidence = None;
    assert!(matches!(store.append(req), Err(AppendError::Other(_))));
    assert_clean(&stream, "c3");

    // Accepted command carrying a rejection.
    let stream = StreamId::task("pg-st-02-accepted-rejection");
    let e = event(&stream, 1, "c4", created_payload("x"), None);
    let mut req = accepted_request(&stream, "research", "planner", "c4", 0, vec![e]);
    req.rejection = Some(Rejection::new(RejectionCode::InvalidTransition, "no"));
    assert!(matches!(store.append(req), Err(AppendError::Other(_))));
    assert_clean(&stream, "c4");

    // Rejected command with events.
    let stream = StreamId::task("pg-st-02-rejected-events");
    let e = event(&stream, 1, "c5", created_payload("x"), None);
    let mut req = rejected_request(&stream, "research", "worker", "c5", 0);
    req.events = vec![e];
    assert!(matches!(store.append(req), Err(AppendError::Other(_))));
    assert_clean(&stream, "c5");

    // Non-V2 event schema.
    let stream = StreamId::task("pg-st-02-v1-schema");
    let mut e = event(&stream, 1, "c6", created_payload("x"), None);
    // Schema validation must reject before hash verification; do not
    // recompute a V2 hash over the V1 content.
    e.content.schema_version = SchemaVersion(1);
    let req = accepted_request(&stream, "research", "planner", "c6", 0, vec![e]);
    assert!(matches!(
        store.append(req),
        Err(AppendError::UnsupportedSchema)
    ));
    assert_clean(&stream, "c6");

    // Tampered event hash.
    let stream = StreamId::task("pg-st-02-tampered-hash");
    let mut e = event(&stream, 1, "c7", created_payload("x"), None);
    e.hash = Hash256::from_bytes([0xAA; 32]);
    let req = accepted_request(&stream, "research", "planner", "c7", 0, vec![e]);
    assert!(matches!(store.append(req), Err(AppendError::InvalidChain)));
    assert_clean(&stream, "c7");

    // Event bound to a foreign tenant.
    let stream = StreamId::task("pg-st-02-foreign-event");
    let e = event_for_tenant(
        "other-tenant",
        &stream,
        1,
        "c8",
        created_payload("x"),
        None,
        "evt-c8",
    );
    let req = accepted_request(&stream, "research", "planner", "c8", 0, vec![e]);
    assert!(matches!(store.append(req), Err(AppendError::InvalidChain)));
    assert_clean(&stream, "c8");

    // Event with an unexpected previous hash (non-genesis link).
    let stream = StreamId::task("pg-st-02-bad-prev");
    let e = event(
        &stream,
        1,
        "c9",
        created_payload("x"),
        Some((
            EventId::from_verified("ghost"),
            Hash256::from_bytes([7; 32]),
        )),
    );
    let req = accepted_request(&stream, "research", "planner", "c9", 0, vec![e]);
    assert!(matches!(store.append(req), Err(AppendError::InvalidChain)));
    assert_clean(&stream, "c9");

    // task.created at a non-genesis version (stream already at v1).
    let stream = StreamId::task("pg-st-02-created-v2");
    let base = event_with_id(
        &stream,
        1,
        "c10-base",
        claimed_payload("agent-a"),
        None,
        "evt-c10-base",
    );
    store
        .append(accepted_request(
            &stream,
            "research",
            "planner",
            "c10-base",
            0,
            vec![base.clone()],
        ))
        .unwrap();
    let e = event_with_id(
        &stream,
        2,
        "c10",
        created_payload("x"),
        Some((base.content.event_id.clone(), base.hash)),
        "evt-c10",
    );
    let req = accepted_request(&stream, "research", "planner", "c10", 1, vec![e]);
    assert!(matches!(store.append(req), Err(AppendError::InvalidChain)));
    assert!(store
        .command_record(&research, &CommandId::from_verified("c10"))
        .unwrap()
        .is_none());
    assert_eq!(
        store.head(&research, &stream).unwrap().unwrap().version,
        StreamVersion(1)
    );
    assert!(store.outbox().unwrap().is_empty());
    assert!(store.audit_records().unwrap().is_empty());

    // Optimistic concurrency conflict on an existing stream.
    let stream = StreamId::task("pg-st-02-occ");
    let genesis = event(&stream, 1, "c11", created_payload("x"), None);
    store
        .append(accepted_request(
            &stream,
            "research",
            "planner",
            "c11",
            0,
            vec![genesis],
        ))
        .unwrap();
    let next = event(&stream, 2, "c12", claimed_payload("a"), None);
    let stale = accepted_request(&stream, "research", "planner", "c12", 0, vec![next]);
    assert!(matches!(
        store.append(stale),
        Err(AppendError::VersionConflict {
            expected: StreamVersion(0),
            actual: StreamVersion(1)
        })
    ));
    // The failed attempt left no receipt, evidence, outbox or audit rows.
    let st = db.store();
    assert!(st
        .command_record(&research, &CommandId::from_verified("c12"))
        .unwrap()
        .is_none());
    assert!(st
        .decision_evidence(&research, &CommandId::from_verified("c12"))
        .unwrap()
        .is_none());
    assert!(st.outbox().unwrap().is_empty());
    assert!(st.audit_records().unwrap().is_empty());
    assert_eq!(read_all(&st, "research", &stream).len(), 1);
}

#[test]
fn pg_st_03_record_id_collisions_are_idempotent_or_explicit_conflict() {
    let db = TestDb::new("st03");
    let store = db.store();
    let research = tenant("research");
    let stream = StreamId::task("pg-st-03");
    let e1 = event_with_id(&stream, 1, "cmd-1", created_payload("x"), None, "evt-s03-1");
    let mut req = accepted_request(&stream, "research", "planner", "cmd-1", 0, vec![e1.clone()]);
    req.audit_records = vec![audit_record(
        "audit-1",
        &stream,
        req.decision_hash,
        "2033-03-03T03:03:03Z",
    )];
    req.outbox = vec![outbox_message(
        "outbox-audit-1",
        &stream,
        1,
        serde_json::json!({"k": "v"}),
    )];
    req.resource_updates = vec![resource_state(
        "res-cmd-1",
        1,
        Some("planner"),
        Some(stream.as_str()),
    )];
    let _ = full_request; // shared helper is exercised by pg_atomicity tests

    let first = store.append(req.clone()).unwrap();
    assert!(!first.replay_from_cache);
    // Identical retry replays from the persisted receipt: no duplicate rows.
    let replay = store.append(req.clone()).unwrap();
    assert!(replay.replay_from_cache);
    assert_eq!(replay.version, first.version);
    assert_eq!(replay.decision_hash, first.decision_hash);
    assert_eq!(store.audit_records().unwrap().len(), 1);
    assert_eq!(store.outbox().unwrap().len(), 1);
    let evidence = store
        .decision_evidence(&research, &CommandId::from_verified("cmd-1"))
        .unwrap()
        .expect("evidence");
    assert_eq!(
        serde_json::from_slice::<serde_json::Value>(&evidence).unwrap()["outcome"],
        "accepted"
    );

    // Same command id with a different fingerprint is refused.
    let mut different = req.clone();
    different.request_hash = Hash256::from_bytes([0x11; 32]);
    assert!(matches!(
        store.append(different),
        Err(AppendError::DuplicateCommandDifferentPayload)
    ));

    // New command reusing the same audit id with identical content: no dup.
    let e2 = event_with_id(
        &stream,
        2,
        "cmd-2",
        claimed_payload("agent-a"),
        Some((e1.content.event_id.clone(), first.head_hash)),
        "evt-s03-2",
    );
    let e2_prev = (e2.content.event_id.clone(), e2.hash);
    let mut second = accepted_request(&stream, "research", "planner", "cmd-2", 1, vec![e2]);
    second.audit_records = req.audit_records.clone();
    let r2 = store.append(second).unwrap();
    assert_eq!(r2.version, StreamVersion(2));
    assert_eq!(store.audit_records().unwrap().len(), 1);

    // Same audit id with different content collides explicitly.
    let mut collide = accepted_request(
        &stream,
        "research",
        "planner",
        "cmd-3",
        2,
        vec![event_with_id(
            &stream,
            3,
            "cmd-3",
            claimed_payload("agent-b"),
            Some(e2_prev.clone()),
            "evt-s03-3",
        )],
    );
    collide.audit_records = vec![audit_record(
        "audit-1",
        &stream,
        Hash256::from_bytes([0x77; 32]),
        "2033-03-03T03:03:03Z",
    )];
    assert!(matches!(
        store.append(collide),
        Err(AppendError::Conflict(_))
    ));

    // New command reusing the outbox id with identical payload: no duplicate.
    let mut reuse_outbox = accepted_request(
        &stream,
        "research",
        "planner",
        "cmd-4",
        2,
        vec![event_with_id(
            &stream,
            3,
            "cmd-4",
            claimed_payload("agent-c"),
            Some(e2_prev.clone()),
            "evt-s03-4",
        )],
    );
    reuse_outbox.outbox = req.outbox.clone();
    let r4 = store.append(reuse_outbox).unwrap();
    assert_eq!(store.outbox().unwrap().len(), 1);

    // Outbox id with a different payload collides explicitly.
    let mut outbox_collide = accepted_request(
        &stream,
        "research",
        "planner",
        "cmd-5",
        3,
        vec![event_with_id(
            &stream,
            4,
            "cmd-5",
            claimed_payload("agent-d"),
            Some((EventId::from_verified("evt-s03-4"), r4.head_hash)),
            "evt-s03-5",
        )],
    );
    outbox_collide.outbox = vec![outbox_message(
        "outbox-audit-1",
        &stream,
        1,
        serde_json::json!({"k": "changed"}),
    )];
    assert!(matches!(
        store.append(outbox_collide),
        Err(AppendError::Conflict(_))
    ));

    // Resource updates: same version/same holder is idempotent, same version
    // with another holder collides, a stale version collides.
    let stream_res = StreamId::task("pg-st-03-res");
    let res_e1 = event_with_id(
        &stream_res,
        1,
        "cmd-res-1",
        created_payload("x"),
        None,
        "evt-res-1",
    );
    let mut res_req = accepted_request(
        &stream_res,
        "research",
        "planner",
        "cmd-res-1",
        0,
        vec![res_e1.clone()],
    );
    res_req.resource_updates = vec![resource_state(
        "res-shared",
        2,
        Some("planner"),
        Some(stream_res.as_str()),
    )];
    store.append(res_req).unwrap();
    let stored = store.resource_state("res-shared").unwrap().unwrap();
    assert_eq!(stored.version, StreamVersion(2));
    assert_eq!(stored.holder, Some(ActorId::from_verified("planner")));
    assert_eq!(stored.task_id, Some(stream_res.clone()));

    let head = store
        .head(&research, &stream_res)
        .unwrap()
        .unwrap()
        .head_hash;
    assert_eq!(head, res_e1.hash);
    let res_e2 = event_with_id(
        &stream_res,
        2,
        "cmd-res-2",
        claimed_payload("a"),
        Some((res_e1.content.event_id.clone(), head)),
        "evt-res-2",
    );
    let res_e2_prev = (res_e2.content.event_id.clone(), res_e2.hash);
    let mut same = accepted_request(
        &stream_res,
        "research",
        "planner",
        "cmd-res-2",
        1,
        vec![res_e2],
    );
    same.resource_updates = vec![resource_state(
        "res-shared",
        2,
        Some("planner"),
        Some(stream_res.as_str()),
    )];
    let ok = store.append(same).unwrap();

    let mut stale = accepted_request(
        &stream_res,
        "research",
        "planner",
        "cmd-res-3",
        2,
        vec![event_with_id(
            &stream_res,
            3,
            "cmd-res-3",
            claimed_payload("a"),
            Some(res_e2_prev.clone()),
            "evt-res-3",
        )],
    );
    stale.resource_updates = vec![resource_state(
        "res-shared",
        1,
        Some("planner"),
        Some(stream_res.as_str()),
    )];
    assert!(matches!(store.append(stale), Err(AppendError::Conflict(_))));

    let mut collision = accepted_request(
        &stream_res,
        "research",
        "planner",
        "cmd-res-4",
        2,
        vec![event_with_id(
            &stream_res,
            3,
            "cmd-res-4",
            claimed_payload("a"),
            Some(res_e2_prev.clone()),
            "evt-res-4",
        )],
    );
    collision.resource_updates = vec![resource_state(
        "res-shared",
        2,
        Some("other-agent"),
        Some(stream_res.as_str()),
    )];
    assert!(matches!(
        store.append(collision),
        Err(AppendError::Conflict(_))
    ));
    assert_eq!(
        store
            .head(&research, &stream_res)
            .unwrap()
            .unwrap()
            .head_hash,
        ok.head_hash
    );
    assert_eq!(
        store.head(&research, &stream_res).unwrap().unwrap().version,
        StreamVersion(2)
    );
}

#[test]
fn pg_st_04_receipts_evidence_and_audit_chain_are_complete() {
    let db = TestDb::new("st04");
    let store = db.store();
    let research = tenant("research");
    let stream = StreamId::task("pg-st-04");
    let genesis = event(&stream, 1, "cmd-genesis", created_payload("x"), None);
    let genesis_receipt = store
        .append(accepted_request(
            &stream,
            "research",
            "planner",
            "cmd-genesis",
            0,
            vec![genesis],
        ))
        .unwrap();

    // Two rejected attempts on the same stream produce a chained audit log.
    for (idx, cmd) in ["cmd-reject-1", "cmd-reject-2"].into_iter().enumerate() {
        let mut req = rejected_request(&stream, "research", "worker", cmd, 1);
        req.audit_records = vec![audit_record(
            &format!("audit-{idx}"),
            &stream,
            req.decision_hash,
            &format!("2033-03-03T03:03:0{idx}Z"),
        )];
        let receipt = store.append(req).unwrap();
        assert_eq!(receipt.outcome, CommandOutcome::Rejected);
        assert_eq!(receipt.version, StreamVersion(1));
        assert_eq!(receipt.head_hash, genesis_receipt.head_hash);
        assert_eq!(receipt.event_range, None);
        assert!(receipt.rejection.is_some());
        assert!(!receipt.replay_from_cache);

        let stored = store
            .command_record(&research, &CommandId::from_verified(cmd))
            .unwrap()
            .expect("rejected receipt persisted");
        assert_eq!(stored, receipt);
        assert_eq!(stored.outcome, CommandOutcome::Rejected);
        assert_eq!(stored.decision_hash, Hash256::from_bytes([2; 32]));
        assert!(stored.rejection.is_some());
    }
    // Rejected commands never create a stream or move the head.
    assert_eq!(
        store.head(&research, &stream).unwrap().unwrap().version,
        StreamVersion(1)
    );
    // Rejected commits still store decision evidence.
    let evidence = store
        .decision_evidence(&research, &CommandId::from_verified("cmd-reject-1"))
        .unwrap()
        .expect("rejection evidence");
    assert_eq!(
        serde_json::from_slice::<serde_json::Value>(&evidence).unwrap()["outcome"],
        "rejected"
    );

    // Audit chain: sequence 0 then 1, hash-chained, insertion ordered.
    let audits = store.audit_records().unwrap();
    assert_eq!(audits.len(), 2);
    assert_eq!(audits[0].audit_id.as_str(), "audit-0");
    assert_eq!(audits[1].audit_id.as_str(), "audit-1");
    assert_eq!(audits[0].stream_id, stream);
    // Recompute record hashes directly from stored JSON bytes to prove the
    // chain is derived from persisted content, not just ids.
    let mut raw = db.owner_client();
    let rows = raw
        .query(
            "SELECT sequence, record_bytes, record_hash, previous_hash FROM agentrsi_audit_records ORDER BY ord",
            &[],
        )
        .unwrap();
    assert_eq!(rows.len(), 2);
    let mut prev_hash = Hash256::ZERO.to_hex();
    for (idx, row) in rows.iter().enumerate() {
        let sequence: i64 = row.get(0);
        let bytes: Vec<u8> = row.get(1);
        let record_hash: String = row.get(2);
        let previous_hash: String = row.get(3);
        assert_eq!(sequence as usize, idx);
        assert_eq!(previous_hash, prev_hash);
        let mut preimage = AUDIT_DOMAIN.to_vec();
        preimage.extend_from_slice(&bytes);
        let expected = sha256(&preimage).to_hex();
        assert_eq!(record_hash, expected);
        prev_hash = record_hash;
    }
    // Tenant-scoped audit listing agrees with the global one.
    assert_eq!(store.audit_records_for(&research).unwrap().len(), 2);
    assert!(store
        .audit_records_for(&tenant("other-tenant"))
        .unwrap()
        .is_empty());
}

#[test]
fn pg_st_07_v2_outbox_migrates_to_tenant_scoped_leases() {
    let db = TestDb::new("outboxmig");
    let mut owner = postgres::Client::connect(&db.url, postgres::NoTls).unwrap();
    owner
        .batch_execute(
            "DROP TABLE agentrsi_outbox;
             CREATE TABLE agentrsi_outbox (
                 ord BIGSERIAL NOT NULL,
                 message_id TEXT PRIMARY KEY,
                 stream_id TEXT NOT NULL,
                 stream_version BIGINT NOT NULL,
                 destination TEXT NOT NULL,
                 payload_bytes BYTEA NOT NULL,
                 status TEXT NOT NULL,
                 attempt_count BIGINT NOT NULL,
                 available_at TEXT NOT NULL,
                 published_at TEXT
             );
             UPDATE agentrsi_schema SET version = 2 WHERE id = 1;
             INSERT INTO agentrsi_streams (tenant_id, stream_id, stream_type, current_version, head_hash) VALUES
                 ('tenant-a', 'task:migrated-pg-outbox', 'task', 0, repeat('0', 64)),
                 ('tenant-b', 'task:migrated-pg-outbox', 'task', 0, repeat('0', 64));
             INSERT INTO agentrsi_outbox (message_id, stream_id, stream_version, destination, payload_bytes, status, attempt_count, available_at) VALUES
                 ('tenant-a:outbox-1', 'task:migrated-pg-outbox', 1, 'dest', decode('7b7d', 'hex'), 'pending', 0, '2026-01-01T00:00:00Z'),
                 ('tenant-b:outbox-1', 'task:migrated-pg-outbox', 1, 'dest', decode('7b7d', 'hex'), 'pending', 0, '2026-01-01T00:00:00Z'),
                 ('ambiguous-row', 'task:migrated-pg-outbox', 1, 'dest', decode('7b7d', 'hex'), 'pending', 0, '2026-01-01T00:00:00Z');",
        )
        .unwrap();
    agentrsi_store_postgres::install_schema(&mut owner).unwrap();
    let version: i64 = owner
        .query_one("SELECT version FROM agentrsi_schema WHERE id = 1", &[])
        .unwrap()
        .get(0);
    assert_eq!(version, agentrsi_store_postgres::SCHEMA_VERSION);
    let store = db.store();
    let tenant_a = tenant("tenant-a");
    let tenant_b = tenant("tenant-b");
    let out_a = store.outbox_for(&tenant_a).unwrap();
    let out_b = store.outbox_for(&tenant_b).unwrap();
    assert_eq!(out_a.len(), 1);
    assert_eq!(out_a[0].message_id.as_str(), "tenant-a:outbox-1");
    assert_eq!(out_b.len(), 1);
    assert_eq!(out_b[0].message_id.as_str(), "tenant-b:outbox-1");
    let all = store.outbox().unwrap();
    assert_eq!(all.len(), 3);
    assert!(all.iter().any(|message| {
        message.message_id.as_str() == "ambiguous-row" && message.tenant.as_str().is_empty()
    }));
    let claimed = store
        .claim_outbox(
            &tenant_a,
            "consumer-a",
            10,
            "2026-01-01T00:00:01Z",
            "2026-01-01T00:01:00Z",
        )
        .unwrap();
    assert_eq!(claimed.len(), 1);
}

#[test]
fn pg_st_06_outbox_is_tenant_scoped_and_leased() {
    let db = TestDb::new("outbox");
    let store = db.store();
    let stream = StreamId::task("outbox-shared");
    let tenant_a = tenant("tenant-a");
    let tenant_b = tenant("tenant-b");

    for (tenant_id, command, event_id) in [
        (&tenant_a, "cmd-a", "evt-a-1"),
        (&tenant_b, "cmd-b", "evt-b-1"),
    ] {
        let mut message = outbox_message(
            "outbox-shared",
            &stream,
            1,
            serde_json::json!({"owner": tenant_id.as_str()}),
        );
        message.tenant = tenant_id.clone();
        let mut request = accepted_request(
            &stream,
            tenant_id.as_str(),
            "planner",
            command,
            0,
            vec![event_for_tenant(
                tenant_id.as_str(),
                &stream,
                1,
                command,
                created_payload("tenant outbox"),
                None,
                event_id,
            )],
        );
        request.outbox = vec![message];
        store.append(request).unwrap();
    }

    assert_eq!(store.outbox_for(&tenant_a).unwrap().len(), 1);
    assert_eq!(store.outbox_for(&tenant_b).unwrap().len(), 1);
    let claimed = store
        .claim_outbox(
            &tenant_a,
            "consumer-a",
            10,
            "2026-01-01T00:00:01Z",
            "2026-01-01T00:01:00Z",
        )
        .unwrap();
    assert_eq!(claimed.len(), 1);
    assert_eq!(claimed[0].tenant, tenant_a);
    let message_id = claimed[0].message_id.clone();
    assert!(!store
        .ack_outbox(&tenant_a, &message_id, "consumer-b", "2026-01-01T00:00:03Z")
        .unwrap());
    assert!(store
        .fail_outbox(&tenant_a, &message_id, "consumer-a", "2026-01-01T00:00:30Z",)
        .unwrap());
    assert!(store
        .claim_outbox(
            &tenant_a,
            "consumer-b",
            10,
            "2026-01-01T00:00:10Z",
            "2026-01-01T00:02:00Z",
        )
        .unwrap()
        .is_empty());
    let retried = store
        .claim_outbox(
            &tenant_a,
            "consumer-b",
            10,
            "2026-01-01T00:00:31Z",
            "2026-01-01T00:02:00Z",
        )
        .unwrap();
    assert_eq!(retried.len(), 1);
    assert!(store
        .ack_outbox(
            &tenant_a,
            &retried[0].message_id,
            "consumer-b",
            "2026-01-01T00:00:32Z",
        )
        .unwrap());
    assert_eq!(store.outbox_for(&tenant_b).unwrap().len(), 1);

    let claimed_b = store
        .claim_outbox(
            &tenant_b,
            "consumer-c",
            10,
            "2026-01-01T00:00:01Z",
            "2026-01-01T00:01:00Z",
        )
        .unwrap();
    assert_eq!(claimed_b.len(), 1);
    let reclaimed = store
        .claim_outbox(
            &tenant_b,
            "consumer-d",
            10,
            "2026-01-01T00:01:01Z",
            "2026-01-01T00:02:00Z",
        )
        .unwrap();
    assert_eq!(reclaimed.len(), 1);
    assert!(!store
        .ack_outbox(
            &tenant_b,
            &claimed_b[0].message_id,
            "consumer-c",
            "2026-01-01T00:01:02Z",
        )
        .unwrap());
}
