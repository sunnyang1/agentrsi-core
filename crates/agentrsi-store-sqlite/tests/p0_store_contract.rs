//! P0-02/03 store contract parity tests (memory vs SQLite).
//! AR-ST-01 .. AR-ST-04.

mod common;

use agentrsi_crypto::sha256;
use agentrsi_store::{EventStore, InMemoryEventStore};
use agentrsi_store_sqlite::SqliteEventStore;
use agentrsi_types::*;
use common::*;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

static SEQ: AtomicU64 = AtomicU64::new(0);

fn db_path(tag: &str) -> PathBuf {
    let n = SEQ.fetch_add(1, Ordering::SeqCst);
    let mut path = std::env::temp_dir();
    path.push(format!(
        "agentrsi-p0-{}-{}-{}.sqlite",
        tag,
        std::process::id(),
        n
    ));
    path
}

fn stores(tag: &str) -> (InMemoryEventStore, SqliteEventStore) {
    (
        InMemoryEventStore::new(),
        SqliteEventStore::open(&db_path(tag)).unwrap(),
    )
}

fn append_created(store: &dyn EventStore, stream: &StreamId, cmd: &str) {
    let event = event(stream, 1, cmd, created_payload("x"), None);
    let receipt = store
        .append(accepted_request(
            stream,
            "research",
            "planner",
            cmd,
            0,
            vec![event],
        ))
        .unwrap();
    assert_eq!(receipt.version, StreamVersion(1));
}

#[test]
fn ar_st_01_read_stream_semantics_are_identical() {
    let (mem, sqlite) = stores("read");
    let stream = StreamId::task("st-01");
    let other = StreamId::task("st-01-missing");
    for store in [&mem as &dyn EventStore, &sqlite as &dyn EventStore] {
        assert_eq!(
            store
                .read_stream(
                    &TenantId::from_verified("research"),
                    &stream,
                    StreamVersion::ZERO,
                    10
                )
                .unwrap(),
            vec![]
        );
        assert_eq!(
            store
                .read_stream(
                    &TenantId::from_verified("research"),
                    &other,
                    StreamVersion::ZERO,
                    10
                )
                .unwrap(),
            vec![]
        );
    }
    append_created(&mem, &stream, "cmd-read-1");
    append_created(&sqlite, &stream, "cmd-read-1");
    let e1 = mem
        .read_stream(
            &TenantId::from_verified("research"),
            &stream,
            StreamVersion::ZERO,
            10,
        )
        .unwrap()[0]
        .clone();
    let claim = event(
        &stream,
        2,
        "cmd-read-2",
        claimed_payload("worker"),
        Some((e1.content.event_id.clone(), e1.hash)),
    );
    for store in [&mem as &dyn EventStore, &sqlite as &dyn EventStore] {
        store
            .append(accepted_request(
                &stream,
                "research",
                "worker",
                "cmd-read-2",
                1,
                vec![claim.clone()],
            ))
            .unwrap();
    }
    for store in [&mem as &dyn EventStore, &sqlite as &dyn EventStore] {
        let all = store
            .read_stream(
                &TenantId::from_verified("research"),
                &stream,
                StreamVersion::ZERO,
                10,
            )
            .unwrap();
        assert_eq!(all.len(), 2);
        assert_eq!(all[0].stream_version(), StreamVersion(1));
        assert_eq!(all[1].stream_version(), StreamVersion(2));
        let from2 = store
            .read_stream(
                &TenantId::from_verified("research"),
                &stream,
                StreamVersion(2),
                10,
            )
            .unwrap();
        assert_eq!(from2.len(), 1);
        assert_eq!(from2[0].stream_version(), StreamVersion(2));
        let past = store
            .read_stream(
                &TenantId::from_verified("research"),
                &stream,
                StreamVersion(99),
                10,
            )
            .unwrap();
        assert!(past.is_empty());
        let limited = store
            .read_stream(
                &TenantId::from_verified("research"),
                &stream,
                StreamVersion::ZERO,
                1,
            )
            .unwrap();
        assert_eq!(limited.len(), 1);
        assert!(store
            .read_stream(
                &TenantId::from_verified("research"),
                &other,
                StreamVersion::ZERO,
                10
            )
            .unwrap()
            .is_empty());
    }
    assert_eq!(
        mem.read_stream(
            &TenantId::from_verified("research"),
            &stream,
            StreamVersion::ZERO,
            10
        )
        .unwrap(),
        sqlite
            .read_stream(
                &TenantId::from_verified("research"),
                &stream,
                StreamVersion::ZERO,
                10
            )
            .unwrap()
    );
}

#[test]
fn ar_st_02_invalid_requests_are_rejected_without_partial_state() {
    let (mem, sqlite) = stores("invalid");
    for (label, store) in [
        ("mem", &mem as &dyn EventStore),
        ("sqlite", &sqlite as &dyn EventStore),
    ] {
        let stream = StreamId::task(&format!("st-02-{label}"));
        let valid = event(&stream, 1, "cmd-base", created_payload("x"), None);
        let base = accepted_request(
            &stream,
            "research",
            "planner",
            "cmd-base",
            0,
            vec![valid.clone()],
        );
        assert!(store.append(base).is_ok());
        let head = store
            .head(&TenantId::from_verified("research"), &stream)
            .unwrap()
            .unwrap();
        let len = store
            .read_stream(
                &TenantId::from_verified("research"),
                &stream,
                StreamVersion::ZERO,
                100,
            )
            .unwrap()
            .len();

        let mut bad_cases: Vec<(&str, AppendRequest)> = Vec::new();

        // Wrong schema version.
        let mut e = valid.clone();
        e.content.schema_version = SchemaVersion(1);
        // Schema validation must reject before hash verification; do not
        // recompute a V2 hash over the V1 content.
        bad_cases.push((
            "schema",
            accepted_request(
                &StreamId::task(&format!("st-02-bad-schema-{label}")),
                "research",
                "planner",
                "cmd-bad-1",
                0,
                vec![e],
            ),
        ));

        // Stream mismatch between request and event.
        let other_stream = StreamId::task("other-stream");
        let e_other = event(&other_stream, 1, "cmd-bad-2", created_payload("x"), None);
        bad_cases.push((
            "stream mismatch",
            accepted_request(
                &StreamId::task(&format!("st-02-bad-stream-{label}")),
                "research",
                "planner",
                "cmd-bad-2",
                0,
                vec![e_other],
            ),
        ));

        // Event type does not match payload type.
        let mut e = valid.clone();
        e.content.event_type = "task.claimed".into();
        e.hash = agentrsi_crypto::event_hash_v2(&e.content).unwrap();
        bad_cases.push((
            "event_type",
            accepted_request(
                &StreamId::task(&format!("st-02-bad-type-{label}")),
                "research",
                "planner",
                "cmd-bad-3",
                0,
                vec![e],
            ),
        ));

        // Command id mismatch.
        let mut e = valid.clone();
        e.content.command_id = CommandId::from_verified("cmd-other");
        e.hash = agentrsi_crypto::event_hash_v2(&e.content).unwrap();
        bad_cases.push((
            "command_id",
            accepted_request(
                &StreamId::task(&format!("st-02-bad-cmd-{label}")),
                "research",
                "planner",
                "cmd-bad-4",
                0,
                vec![e],
            ),
        ));

        // Genesis event with a predecessor hash.
        let mut e = valid.clone();
        e.content.previous_hash = Some(Hash256::from_bytes([9; 32]));
        e.hash = agentrsi_crypto::event_hash_v2(&e.content).unwrap();
        bad_cases.push((
            "genesis predecessor",
            accepted_request(
                &StreamId::task(&format!("st-02-bad-genesis-{label}")),
                "research",
                "planner",
                "cmd-bad-5",
                0,
                vec![e],
            ),
        ));

        // Tampered hash.
        let stream_tampered = StreamId::task(&format!("st-02-bad-hash-{label}"));
        let mut e = event(&stream_tampered, 1, "cmd-bad-6", created_payload("x"), None);
        e.hash = Hash256::from_bytes([8; 32]);
        bad_cases.push((
            "hash",
            accepted_request(
                &stream_tampered,
                "research",
                "planner",
                "cmd-bad-6",
                0,
                vec![e],
            ),
        ));

        // Wrong previous link.
        let stream_link = StreamId::task(&format!("st-02-bad-link-{label}"));
        let mut e = event(&stream_link, 1, "cmd-bad-7", created_payload("x"), None);
        e.content.previous_hash = Some(Hash256::from_bytes([7; 32]));
        e.hash = agentrsi_crypto::event_hash_v2(&e.content).unwrap();
        bad_cases.push((
            "previous link",
            accepted_request(&stream_link, "research", "planner", "cmd-bad-7", 0, vec![e]),
        ));

        // TaskCreated is genesis-only (version 2 on a non-empty stream).
        let stream_create = StreamId::task(&format!("st-02-bad-create-{label}"));
        let first = event(&stream_create, 1, "cmd-first", created_payload("x"), None);
        store
            .append(accepted_request(
                &stream_create,
                "research",
                "planner",
                "cmd-first",
                0,
                vec![first.clone()],
            ))
            .unwrap();
        let again = event(
            &stream_create,
            2,
            "cmd-create-2",
            created_payload("again"),
            Some((first.content.event_id.clone(), first.hash)),
        );
        bad_cases.push((
            "create v2",
            accepted_request(
                &stream_create,
                "research",
                "planner",
                "cmd-create-2",
                1,
                vec![again],
            ),
        ));

        // Zero decision hash and missing evidence are never stored.
        let zstream = StreamId::task(&format!("st-02-bad-zero-{label}"));
        let zevent = event(&zstream, 1, "cmd-zero", created_payload("x"), None);
        let mut req =
            accepted_request(&zstream, "research", "planner", "cmd-zero", 0, vec![zevent]);
        req.decision_hash = Hash256::ZERO;
        bad_cases.push(("zero decision hash", req));
        let estream = StreamId::task(&format!("st-02-bad-evidence-{label}"));
        let eevent = event(&estream, 1, "cmd-noev", created_payload("x"), None);
        let mut req =
            accepted_request(&estream, "research", "planner", "cmd-noev", 0, vec![eevent]);
        req.decision_evidence = None;
        bad_cases.push(("missing evidence", req));

        for (name, request) in bad_cases {
            let before_len = store
                .read_stream(
                    &TenantId::from_verified("research"),
                    &request.stream_id,
                    StreamVersion::ZERO,
                    100,
                )
                .unwrap()
                .len();
            let before_head = store
                .head(&TenantId::from_verified("research"), &request.stream_id)
                .unwrap();
            let err = store
                .append(request.clone())
                .expect_err(&format!("{label}: {name} must be rejected"));
            assert!(
                matches!(
                    err,
                    AppendError::InvalidChain
                        | AppendError::UnsupportedSchema
                        | AppendError::Other(_)
                        | AppendError::VersionConflict { .. }
                ),
                "{label}: {name} unexpected error {err:?}"
            );
            assert_eq!(
                store
                    .read_stream(
                        &TenantId::from_verified("research"),
                        &request.stream_id,
                        StreamVersion::ZERO,
                        100
                    )
                    .unwrap()
                    .len(),
                before_len,
                "{label}: {name} appended events"
            );
            assert_eq!(
                store
                    .head(&TenantId::from_verified("research"), &request.stream_id)
                    .unwrap(),
                before_head,
                "{label}: {name} moved head"
            );
            assert!(
                store
                    .command_record(&request.tenant, &request.command_id)
                    .unwrap()
                    .is_none(),
                "{label}: {name} recorded a command"
            );
        }
        // Base stream untouched by all rejected requests.
        assert_eq!(
            store
                .read_stream(
                    &TenantId::from_verified("research"),
                    &stream,
                    StreamVersion::ZERO,
                    100
                )
                .unwrap()
                .len(),
            len
        );
        assert_eq!(
            store
                .head(&TenantId::from_verified("research"), &stream)
                .unwrap()
                .unwrap(),
            head
        );
    }
}

#[test]
fn ar_st_03_record_id_collisions_are_idempotent_or_explicit_conflict() {
    let (mem, sqlite) = stores("collision");
    for (label, store) in [
        ("mem", &mem as &dyn EventStore),
        ("sqlite", &sqlite as &dyn EventStore),
    ] {
        let stream = StreamId::task(&format!("st-03-{label}"));
        let e1 = event(&stream, 1, "cmd-a", created_payload("x"), None);
        let audit = audit_record(
            "audit-shared",
            &stream,
            Hash256::from_bytes([1; 32]),
            "2030-01-01T00:00:00Z",
        );
        let msg = outbox_message("outbox-shared", &stream, 1, serde_json::json!({"k": 1}));
        let mut req1 =
            accepted_request(&stream, "research", "planner", "cmd-a", 0, vec![e1.clone()]);
        req1.audit_records = vec![audit.clone()];
        req1.outbox = vec![msg.clone()];
        store.append(req1).unwrap();
        assert_eq!(store.audit_records().unwrap().len(), 1);
        assert_eq!(store.outbox().unwrap().len(), 1);

        // Identical record ids in a new command are idempotent, not duplicated.
        let e2 = event(
            &stream,
            2,
            "cmd-b",
            claimed_payload("worker"),
            Some((e1.content.event_id.clone(), e1.hash)),
        );
        let mut req2 =
            accepted_request(&stream, "research", "worker", "cmd-b", 1, vec![e2.clone()]);
        req2.audit_records = vec![audit.clone()];
        req2.outbox = vec![msg.clone()];
        store.append(req2).unwrap();
        assert_eq!(store.audit_records().unwrap().len(), 1);
        assert_eq!(store.outbox().unwrap().len(), 1);
        assert_eq!(
            store
                .read_stream(
                    &TenantId::from_verified("research"),
                    &stream,
                    StreamVersion::ZERO,
                    100
                )
                .unwrap()
                .len(),
            2
        );

        // Same audit id with different content conflicts; nothing is written.
        let e3 = event(
            &stream,
            3,
            "cmd-c",
            submitted_payload(),
            Some((e2.content.event_id.clone(), e2.hash)),
        );
        let mut bad_audit = audit.clone();
        bad_audit.detail = serde_json::json!({"detail": "different"});
        let mut req3 =
            accepted_request(&stream, "research", "worker", "cmd-c", 2, vec![e3.clone()]);
        req3.audit_records = vec![bad_audit];
        let err = store.append(req3).unwrap_err();
        assert!(matches!(err, AppendError::Conflict(_)), "{label}: {err:?}");
        assert_eq!(
            store
                .read_stream(
                    &TenantId::from_verified("research"),
                    &stream,
                    StreamVersion::ZERO,
                    100
                )
                .unwrap()
                .len(),
            2
        );
        assert!(store
            .command_record(
                &TenantId::from_verified("research"),
                &CommandId::from_verified("cmd-c")
            )
            .unwrap()
            .is_none());

        // Same outbox id with different payload conflicts.
        let mut bad_msg = msg.clone();
        bad_msg.payload = serde_json::json!({"k": 2});
        let e_d = event(
            &stream,
            3,
            "cmd-d",
            submitted_payload(),
            Some((e2.content.event_id.clone(), e2.hash)),
        );
        let mut req4 = accepted_request(&stream, "research", "worker", "cmd-d", 2, vec![e_d]);
        req4.outbox = vec![bad_msg];
        let err = store.append(req4).unwrap_err();
        assert!(matches!(err, AppendError::Conflict(_)), "{label}: {err:?}");
        assert_eq!(
            store
                .read_stream(
                    &TenantId::from_verified("research"),
                    &stream,
                    StreamVersion::ZERO,
                    100
                )
                .unwrap()
                .len(),
            2
        );

        // Duplicate audit id with different content inside one request conflicts.
        let e4 = event(
            &stream,
            3,
            "cmd-e",
            submitted_payload(),
            Some((e2.content.event_id.clone(), e2.hash)),
        );
        let a1 = audit_record(
            "audit-dup-in-request",
            &stream,
            Hash256::from_bytes([6; 32]),
            "2030-01-01T00:00:00Z",
        );
        let mut a2 = a1.clone();
        a2.detail = serde_json::json!({"detail": "second"});
        let mut req5 = accepted_request(&stream, "research", "worker", "cmd-e", 2, vec![e4]);
        req5.audit_records = vec![a1, a2];
        let err = store.append(req5).unwrap_err();
        assert!(matches!(err, AppendError::Conflict(_)), "{label}: {err:?}");
        assert_eq!(
            store
                .read_stream(
                    &TenantId::from_verified("research"),
                    &stream,
                    StreamVersion::ZERO,
                    100
                )
                .unwrap()
                .len(),
            2
        );
    }
}

#[test]
fn ar_st_04_command_record_evidence_and_audit_chain_are_complete() {
    let (mem, sqlite) = stores("record");
    let path = db_path("audit-chain");
    let file_sqlite = SqliteEventStore::open(&path).unwrap();
    for (label, store) in [
        ("mem", &mem as &dyn EventStore),
        ("sqlite", &sqlite as &dyn EventStore),
    ] {
        let stream = StreamId::task(&format!("st-04-{label}"));
        let mut req = rejected_request(&stream, "research", "validator", "cmd-rej", 0);
        req.recorded_at = "2031-02-03T04:05:06Z".into();
        req.audit_records = vec![audit_record(
            &format!("audit-rej-{label}"),
            &stream,
            req.decision_hash,
            "2031-02-03T04:05:06Z",
        )];
        let receipt = store.append(req.clone()).unwrap();
        assert_eq!(receipt.outcome, CommandOutcome::Rejected);
        assert_eq!(receipt.decision_hash, req.decision_hash);
        assert_ne!(receipt.decision_hash, Hash256::ZERO);
        assert_eq!(receipt.rejection, req.rejection);
        assert_eq!(receipt.event_range, None);
        assert_eq!(receipt.recorded_at, "2031-02-03T04:05:06Z");
        assert_eq!(receipt.request_hash, req.request_hash);
        assert_eq!(receipt.policy_ref, req.policy_ref);

        let stored = store
            .command_record(&req.tenant, &req.command_id)
            .unwrap()
            .expect("record persisted");
        assert_eq!(stored, receipt);
        let evidence: serde_json::Value = serde_json::from_slice(
            &store
                .decision_evidence(&req.tenant, &req.command_id)
                .unwrap()
                .unwrap(),
        )
        .unwrap();
        assert_eq!(evidence, req.decision_evidence.clone().unwrap());
        let audits = store.audit_records().unwrap();
        assert_eq!(audits.len(), 1);
        assert_eq!(audits[0].recorded_at, "2031-02-03T04:05:06Z");
        assert_eq!(audits[0].decision_hash, req.decision_hash);

        // Retrying the same rejected request replays without extra rows.
        let replay = store.append(req.clone()).unwrap();
        assert!(replay.replay_from_cache);
        assert_eq!(replay.decision_hash, receipt.decision_hash);
        assert_eq!(store.audit_records().unwrap().len(), 1);
        assert!(store
            .head(&TenantId::from_verified("research"), &stream)
            .unwrap()
            .is_none());

        // Different payload under the same command id is a duplicate error.
        let mut different = req.clone();
        different.request_hash = Hash256::from_bytes([8; 32]);
        let err = store.append(different).unwrap_err();
        assert!(matches!(err, AppendError::DuplicateCommandDifferentPayload));

        // Same command id in another tenant is independent.
        let other_stream = StreamId::task(&format!("st-04-other-{label}"));
        let mut other = rejected_request(&other_stream, "other", "validator", "cmd-rej", 0);
        other.decision_hash = Hash256::from_bytes([7; 32]);
        assert!(store.append(other).is_ok());
    }

    // Accepted resource update + audit chain details on SQLite.
    let stream = StreamId::task("st-04-file");
    let e1 = event(&stream, 1, "cmd-f1", created_payload("x"), None);
    let mut req1 = accepted_request(
        &stream,
        "research",
        "planner",
        "cmd-f1",
        0,
        vec![e1.clone()],
    );
    req1.audit_records = vec![audit_record(
        "audit-f1",
        &stream,
        req1.decision_hash,
        "2032-01-01T00:00:00Z",
    )];
    req1.resource_updates = vec![resource_state(
        "db-1",
        1,
        Some("planner"),
        Some("task:st-04-file"),
    )];
    file_sqlite.append(req1.clone()).unwrap();
    let e2 = event(
        &stream,
        2,
        "cmd-f2",
        claimed_payload("worker"),
        Some((e1.content.event_id.clone(), e1.hash)),
    );
    let mut req2 = accepted_request(&stream, "research", "worker", "cmd-f2", 1, vec![e2]);
    req2.audit_records = vec![audit_record(
        "audit-f2",
        &stream,
        req2.decision_hash,
        "2032-01-01T00:00:01Z",
    )];
    file_sqlite.append(req2).unwrap();

    let receipt1 = file_sqlite
        .command_record(
            &TenantId::from_verified("research"),
            &CommandId::from_verified("cmd-f1"),
        )
        .unwrap()
        .unwrap();
    assert_eq!(
        receipt1.event_range,
        Some((StreamVersion(1), StreamVersion(1)))
    );
    assert_eq!(receipt1.head_hash, e1.hash);
    let resource = file_sqlite.resource_state("db-1").unwrap().unwrap();
    assert_eq!(resource.version, StreamVersion(1));
    assert_eq!(resource.holder, Some(ActorId::from_verified("planner")));

    // Raw SQLite audit columns: per-stream sequence, previous-hash chain and
    // record_hash = sha256(domain || record_bytes).
    let conn = rusqlite::Connection::open(&path).unwrap();
    type AuditColumnRow = (String, i64, Vec<u8>, String, String, String, String);
    let rows: Vec<AuditColumnRow> = conn
        .prepare("SELECT audit_id, sequence, record_bytes, record_hash, previous_hash, recorded_at, decision_hash FROM audit_records ORDER BY rowid")
        .unwrap()
        .query_map([], |row| {
            Ok((
                row.get(0)?,
                row.get(1)?,
                row.get(2)?,
                row.get(3)?,
                row.get(4)?,
                row.get(5)?,
                row.get(6)?,
            ))
        })
        .unwrap()
        .map(|r| r.unwrap())
        .collect();
    assert_eq!(rows.len(), 2);
    assert_eq!(rows[0].0, "audit-f1");
    assert_eq!(rows[0].1, 0);
    assert_eq!(rows[0].4, Hash256::ZERO.to_hex());
    assert_eq!(rows[1].0, "audit-f2");
    assert_eq!(rows[1].1, 1);
    assert_eq!(rows[1].4, rows[0].3);
    for row in &rows {
        let mut preimage = Vec::from(b"AgentRSI/audit-record/v2\0".as_slice());
        preimage.extend_from_slice(&row.2);
        assert_eq!(
            sha256(&preimage).to_hex(),
            row.3,
            "record_hash must commit to bytes"
        );
        assert_ne!(row.5, "", "recorded_at must be persisted");
        let record: AuditRecord = serde_json::from_slice(&row.2).unwrap();
        assert_eq!(record.decision_hash.to_hex(), row.6);
        assert_eq!(record.recorded_at, row.5);
    }
}

fn event_for_tenant(
    tenant: &TenantId,
    stream: &StreamId,
    version: u64,
    command_id: &str,
) -> EventEnvelope {
    let mut event = event(
        stream,
        version,
        command_id,
        created_payload("tenant outbox"),
        None,
    );
    event.content.tenant = tenant.clone();
    event.hash = agentrsi_crypto::event_hash_v2(&event.content).unwrap();
    event
}

#[test]
fn ar_st_06_sqlite_outbox_is_tenant_scoped_and_leased() {
    let store = SqliteEventStore::in_memory().unwrap();
    let stream = StreamId::task("outbox-shared");
    let tenant_a = TenantId::from_verified("tenant-a");
    let tenant_b = TenantId::from_verified("tenant-b");

    for (tenant, command) in [(&tenant_a, "cmd-a"), (&tenant_b, "cmd-b")] {
        let mut message = outbox_message(
            "outbox-shared",
            &stream,
            1,
            serde_json::json!({"owner": tenant.as_str()}),
        );
        message.tenant = tenant.clone();
        let mut request = accepted_request(
            &stream,
            tenant.as_str(),
            "planner",
            command,
            0,
            vec![event_for_tenant(tenant, &stream, 1, command)],
        );
        request.outbox = vec![message];
        store.append(request).unwrap();
    }

    assert_eq!(store.outbox_for(&tenant_a).unwrap().len(), 1);
    assert_eq!(
        store.outbox_for(&tenant_b).unwrap().len(),
        1,
        "all outbox rows: {:?}",
        store.outbox().unwrap()
    );
    assert_eq!(store.outbox().unwrap().len(), 2);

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
    assert!(store
        .claim_outbox(
            &tenant_a,
            "consumer-b",
            10,
            "2026-01-01T00:00:02Z",
            "2026-01-01T00:02:00Z",
        )
        .unwrap()
        .is_empty());
    assert!(!store
        .ack_outbox(&tenant_a, &message_id, "consumer-b", "2026-01-01T00:00:03Z")
        .unwrap());
    assert!(!store
        .fail_outbox(&tenant_a, &message_id, "consumer-b", "2026-01-01T00:00:30Z",)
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
    // Repeated ack after publish is idempotent; other tenant is untouched.
    assert!(store
        .ack_outbox(
            &tenant_a,
            &retried[0].message_id,
            "consumer-b",
            "2026-01-01T00:00:33Z",
        )
        .unwrap());
    assert_eq!(store.outbox_for(&tenant_b).unwrap().len(), 1);
    assert!(store
        .outbox_for(&tenant_b)
        .unwrap()
        .iter()
        .all(|m| m.tenant == tenant_b));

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
    assert!(store
        .claim_outbox(
            &tenant_b,
            "consumer-d",
            10,
            "2026-01-01T00:00:30Z",
            "2026-01-01T00:02:00Z",
        )
        .unwrap()
        .is_empty());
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
