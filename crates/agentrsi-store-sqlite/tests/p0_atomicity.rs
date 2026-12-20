//! P0-02 SQLite atomicity / durability / concurrency tests.
//! AR-TX-01 .. AR-TX-07 (ADR-011 §2-3).

mod common;

use agentrsi_store::EventStore;
use agentrsi_store_sqlite::SqliteEventStore;
use agentrsi_types::*;
use common::*;
use rusqlite::Connection;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Barrier};

static SEQ: AtomicU64 = AtomicU64::new(0);

fn db_path(tag: &str) -> PathBuf {
    let n = SEQ.fetch_add(1, Ordering::SeqCst);
    let mut path = std::env::temp_dir();
    path.push(format!(
        "agentrsi-tx-{}-{}-{}.sqlite",
        tag,
        std::process::id(),
        n
    ));
    path
}

fn count_rows(conn: &Connection, sql: &str) -> i64 {
    conn.query_row(sql, [], |row| row.get(0)).unwrap()
}

fn full_request(stream: &StreamId, cmd: &str, audit: &str) -> AppendRequest {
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

#[test]
fn ar_tx_01_every_table_failure_rolls_back_the_whole_commit() {
    let path = db_path("tx01");
    let store = SqliteEventStore::open(&path).unwrap();
    // Fail at each table in turn; each attempt must leave zero trace.
    for (idx, table) in [
        "streams",
        "events",
        "commands",
        "decision_evidence",
        "audit_records",
        "outbox",
        "resource_locks",
    ]
    .into_iter()
    .enumerate()
    {
        let trigger = format!("fail_{table}");
        let setup = Connection::open(&path).unwrap();
        setup
            .execute_batch(&format!(
                "CREATE TRIGGER {trigger} BEFORE INSERT ON {table} BEGIN SELECT RAISE(ABORT, 'injected failure on {table}'); END;"
            ))
            .unwrap();
        drop(setup);

        let stream = StreamId::task(&format!("tx01-{table}"));
        let cmd = format!("cmd-{idx}");
        let audit = format!("audit-{idx}");
        let req = full_request(&stream, &cmd, &audit);
        let err = store.append(req).unwrap_err();
        assert!(
            matches!(
                err,
                AppendError::StorageUnavailable | AppendError::Conflict(_)
            ),
            "unexpected error for {table}: {err:?}"
        );

        // Nothing from this attempt is observable through the store API.
        assert!(store
            .read_stream(
                &TenantId::from_verified("research"),
                &stream,
                StreamVersion::ZERO,
                100
            )
            .unwrap()
            .is_empty());
        assert!(store
            .head(&TenantId::from_verified("research"), &stream)
            .unwrap()
            .is_none());
        let tenant = TenantId::from_verified("research");
        let command_id = CommandId::from_verified(&cmd);
        assert!(store
            .command_record(&tenant, &command_id)
            .unwrap()
            .is_none());
        assert!(store
            .decision_evidence(&tenant, &command_id)
            .unwrap()
            .is_none());
        assert!(store
            .audit_records()
            .unwrap()
            .iter()
            .all(|a| a.audit_id.as_str() != audit));
        assert!(store
            .outbox()
            .unwrap()
            .iter()
            .all(|m| !m.message_id.as_str().contains(&audit)));
        assert!(store
            .resource_state(&format!("res-{cmd}"))
            .unwrap()
            .is_none());

        // And nothing leaked through the underlying tables either.
        let conn = Connection::open(&path).unwrap();
        assert_eq!(
            count_rows(&conn, "SELECT COUNT(*) FROM streams"),
            0,
            "{table}"
        );
        assert_eq!(
            count_rows(&conn, "SELECT COUNT(*) FROM events"),
            0,
            "{table}"
        );
        assert_eq!(
            count_rows(&conn, "SELECT COUNT(*) FROM commands"),
            0,
            "{table}"
        );
        assert_eq!(
            count_rows(&conn, "SELECT COUNT(*) FROM decision_evidence"),
            0,
            "{table}"
        );
        assert_eq!(
            count_rows(&conn, "SELECT COUNT(*) FROM audit_records"),
            0,
            "{table}"
        );
        assert_eq!(
            count_rows(&conn, "SELECT COUNT(*) FROM outbox"),
            0,
            "{table}"
        );
        assert_eq!(
            count_rows(&conn, "SELECT COUNT(*) FROM resource_locks"),
            0,
            "{table}"
        );
        conn.execute_batch(&format!("DROP TRIGGER {trigger};"))
            .unwrap();
    }

    // After removing all failure injections the same commit lands fully.
    let stream = StreamId::task("tx01-ok");
    let req = full_request(&stream, "cmd-ok", "audit-ok");
    let receipt = store.append(req.clone()).unwrap();
    assert_eq!(receipt.version, StreamVersion(1));
    assert!(!receipt.replay_from_cache);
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
    assert_eq!(store.audit_records().unwrap().len(), 1);
    assert_eq!(store.outbox().unwrap().len(), 1);
    assert!(store.resource_state("res-cmd-ok").unwrap().is_some());
    let tenant = TenantId::from_verified("research");
    let command_id = CommandId::from_verified("cmd-ok");
    assert_eq!(
        store.command_record(&tenant, &command_id).unwrap(),
        Some(receipt)
    );
    assert!(store
        .decision_evidence(&tenant, &command_id)
        .unwrap()
        .is_some());
}

#[test]
fn ar_tx_02_reopen_persists_receipt_evidence_audit_outbox_and_resource() {
    let path = db_path("tx02");
    let stream = StreamId::task("tx02-stream");
    {
        let store = SqliteEventStore::open(&path).unwrap();
        let req = full_request(&stream, "cmd-reopen", "audit-reopen");
        store.append(req).unwrap();
    }
    let reopened = SqliteEventStore::open(&path).unwrap();
    let tenant = TenantId::from_verified("research");
    let command_id = CommandId::from_verified("cmd-reopen");
    let receipt = reopened
        .command_record(&tenant, &command_id)
        .unwrap()
        .expect("receipt after reopen");
    assert_eq!(receipt.command_id, command_id);
    assert_eq!(receipt.version, StreamVersion(1));
    assert_eq!(receipt.outcome, CommandOutcome::Accepted);
    assert_eq!(receipt.decision_hash, Hash256::from_bytes([1; 32]));
    assert!(!receipt.replay_from_cache);

    let events = reopened
        .read_stream(
            &TenantId::from_verified("research"),
            &stream,
            StreamVersion::ZERO,
            100,
        )
        .unwrap();
    assert_eq!(events.len(), 1);
    assert_eq!(
        reopened
            .head(&TenantId::from_verified("research"), &stream)
            .unwrap()
            .unwrap()
            .head_hash,
        events[0].hash
    );
    let evidence = reopened
        .decision_evidence(&tenant, &command_id)
        .unwrap()
        .expect("stored decision evidence");
    let evidence: serde_json::Value = serde_json::from_slice(&evidence).unwrap();
    assert_eq!(evidence["outcome"], "accepted");
    let audits = reopened.audit_records().unwrap();
    assert_eq!(audits.len(), 1);
    assert_eq!(audits[0].recorded_at, "2033-03-03T03:03:03Z");
    let outbox = reopened.outbox().unwrap();
    assert_eq!(outbox.len(), 1);
    assert_eq!(reopened.pending_outbox_count().unwrap(), 1);
    let resource = reopened.resource_state("res-cmd-reopen").unwrap().unwrap();
    assert_eq!(resource.holder, Some(ActorId::from_verified("planner")));
    assert_eq!(resource.task_id, Some(stream.clone()));

    // Publishing is durable and replaying the command never re-enqueues.
    reopened
        .mark_published(&outbox[0].message_id.to_string(), "2033-03-03T04:00:00Z")
        .unwrap();
    assert_eq!(reopened.pending_outbox_count().unwrap(), 0);
    let req = full_request(&stream, "cmd-reopen", "audit-reopen");
    // The replay request has the same fingerprint; use exact stored receipt
    // by re-sending the original request payload shape.
    let original = {
        let event = event(&stream, 1, "cmd-reopen", created_payload("x"), None);
        let mut req =
            accepted_request(&stream, "research", "planner", "cmd-reopen", 0, vec![event]);
        req.audit_records = vec![audit_record(
            "audit-reopen",
            &stream,
            req.decision_hash,
            "2033-03-03T03:03:03Z",
        )];
        req.outbox = vec![outbox_message(
            "outbox-audit-reopen",
            &stream,
            1,
            serde_json::json!({"k": "v"}),
        )];
        req.resource_updates = vec![resource_state(
            "res-cmd-reopen",
            1,
            Some("planner"),
            Some(stream.as_str()),
        )];
        req
    };
    let _ = req; // full_request already used above; replay below uses identical fingerprint.
    let replay = reopened
        .append(accepted_request(
            &stream,
            "research",
            "planner",
            "cmd-reopen",
            0,
            vec![event(&stream, 1, "cmd-reopen", created_payload("x"), None)],
        ))
        .unwrap();
    assert!(replay.replay_from_cache);
    assert_eq!(reopened.outbox().unwrap().len(), 1);
    assert_eq!(reopened.audit_records().unwrap().len(), 1);
    assert_eq!(reopened.pending_outbox_count().unwrap(), 0);
    drop(original);

    drop(reopened);
    let again = SqliteEventStore::open(&path).unwrap();
    assert_eq!(again.pending_outbox_count().unwrap(), 0);
    assert_eq!(
        again
            .read_stream(
                &TenantId::from_verified("research"),
                &stream,
                StreamVersion::ZERO,
                100
            )
            .unwrap()
            .len(),
        1
    );
}

#[test]
fn ar_tx_03_concurrent_appenders_serialize_and_duplicates_replay() {
    let path = db_path("tx03");
    let store = Arc::new(SqliteEventStore::open(&path).unwrap());

    // Two distinct commands race for version 1 of the same stream.
    let barrier = Arc::new(Barrier::new(2));
    let stream = StreamId::task("tx03-race");
    let mut handles = Vec::new();
    for idx in 0..2 {
        let store = Arc::clone(&store);
        let barrier = Arc::clone(&barrier);
        let stream = stream.clone();
        handles.push(std::thread::spawn(move || {
            let cmd = format!("cmd-race-{idx}");
            let req = full_request(&stream, &cmd, &format!("audit-race-{idx}"));
            barrier.wait();
            (idx, store.append(req))
        }));
    }
    let results: Vec<_> = handles.into_iter().map(|h| h.join().unwrap()).collect();
    let winners: Vec<_> = results.iter().filter(|(_, r)| r.is_ok()).collect();
    let losers: Vec<_> = results.iter().filter(|(_, r)| r.is_err()).collect();
    assert_eq!(winners.len(), 1, "exactly one appender must win");
    assert_eq!(losers.len(), 1);
    assert!(matches!(
        losers[0].1,
        Err(AppendError::VersionConflict { .. })
    ));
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

    // Two identical requests race: one commits, both return the same receipt,
    // and only one copy of every row exists.
    let barrier = Arc::new(Barrier::new(2));
    let dup_stream = StreamId::task("tx03-dup");
    let mut handles = Vec::new();
    for _ in 0..2 {
        let store = Arc::clone(&store);
        let barrier = Arc::clone(&barrier);
        let stream = dup_stream.clone();
        handles.push(std::thread::spawn(move || {
            let req = full_request(&stream, "cmd-dup", "audit-dup");
            barrier.wait();
            store.append(req)
        }));
    }
    let results: Vec<AppendReceipt> = handles
        .into_iter()
        .map(|h| h.join().unwrap().expect("identical retry must replay"))
        .collect();
    assert_eq!(results[0].decision_hash, results[1].decision_hash);
    assert_eq!(results[0].command_id, results[1].command_id);
    assert!(results.iter().any(|r| !r.replay_from_cache));
    assert!(results.iter().any(|r| r.replay_from_cache));
    assert_eq!(
        store
            .read_stream(
                &TenantId::from_verified("research"),
                &dup_stream,
                StreamVersion::ZERO,
                100
            )
            .unwrap()
            .len(),
        1
    );
    assert_eq!(
        store
            .audit_records()
            .unwrap()
            .iter()
            .filter(|a| a.audit_id.as_str() == "audit-dup")
            .count(),
        1
    );
    assert_eq!(
        store
            .outbox()
            .unwrap()
            .iter()
            .filter(|m| m.message_id.as_str().contains("audit-dup"))
            .count(),
        1
    );
    let conn = Connection::open(&path).unwrap();
    let cmd_count = count_rows(
        &conn,
        "SELECT COUNT(*) FROM commands WHERE command_id = 'cmd-dup'",
    );
    assert_eq!(cmd_count, 1);
}

#[test]
fn ar_tx_04_rejected_commands_do_not_create_streams_or_heads() {
    let path = db_path("tx04");
    let store = SqliteEventStore::open(&path).unwrap();
    let stream = StreamId::task("tx04-rejected");
    let mut req = rejected_request(&stream, "research", "validator", "cmd-rej", 0);
    req.recorded_at = "2034-04-04T04:04:04Z".into();
    req.audit_records = vec![audit_record(
        "audit-rej-tx",
        &stream,
        req.decision_hash,
        "2034-04-04T04:04:04Z",
    )];
    let receipt = store.append(req.clone()).unwrap();
    assert_eq!(receipt.outcome, CommandOutcome::Rejected);
    assert_eq!(receipt.event_range, None);
    assert_eq!(receipt.decision_hash, req.decision_hash);
    assert_ne!(receipt.decision_hash, Hash256::ZERO);

    assert!(store
        .head(&TenantId::from_verified("research"), &stream)
        .unwrap()
        .is_none());
    assert!(store
        .read_stream(
            &TenantId::from_verified("research"),
            &stream,
            StreamVersion::ZERO,
            100
        )
        .unwrap()
        .is_empty());
    let conn = Connection::open(&path).unwrap();
    assert_eq!(count_rows(&conn, "SELECT COUNT(*) FROM streams"), 0);
    assert_eq!(count_rows(&conn, "SELECT COUNT(*) FROM events"), 0);
    assert_eq!(count_rows(&conn, "SELECT COUNT(*) FROM commands"), 1);
    assert_eq!(
        count_rows(&conn, "SELECT COUNT(*) FROM decision_evidence"),
        1
    );
    assert_eq!(count_rows(&conn, "SELECT COUNT(*) FROM audit_records"), 1);
    assert_eq!(count_rows(&conn, "SELECT COUNT(*) FROM outbox"), 0);

    // Retrying the recorded rejection is a true replay, even though a failed
    // accepted-looking request with the same id/different fingerprint conflicts.
    let replay = store.append(req.clone()).unwrap();
    assert!(replay.replay_from_cache);
    assert_eq!(replay.decision_hash, receipt.decision_hash);
    let mut conflicting = req.clone();
    conflicting.actor = ActorId::from_verified("planner");
    assert!(matches!(
        store.append(conflicting).unwrap_err(),
        AppendError::DuplicateCommandDifferentPayload
    ));
    assert_eq!(store.audit_records().unwrap().len(), 1);
    assert!(store
        .head(&TenantId::from_verified("research"), &stream)
        .unwrap()
        .is_none());

    // A failing accepted request (bad chain) leaves no command/audit trace.
    let s2 = StreamId::task("tx04-bad");
    let bad_event = event(&s2, 2, "cmd-bad", created_payload("x"), None);
    let bad = accepted_request(&s2, "research", "planner", "cmd-bad", 0, vec![bad_event]);
    assert!(store.append(bad).is_err());
    let tenant = TenantId::from_verified("research");
    assert!(store
        .command_record(&tenant, &CommandId::from_verified("cmd-bad"))
        .unwrap()
        .is_none());
    assert_eq!(count_rows(&conn, "SELECT COUNT(*) FROM streams"), 0);
}

#[test]
fn ar_tx_05_outbox_is_committed_with_events_and_publish_lifecycle_is_idempotent() {
    let path = db_path("tx05");
    let store = SqliteEventStore::open(&path).unwrap();
    let stream = StreamId::task("tx05-outbox");
    let req = full_request(&stream, "cmd-outbox", "audit-outbox");
    store.append(req.clone()).unwrap();
    assert_eq!(store.pending_outbox_count().unwrap(), 1);
    assert_eq!(store.outbox().unwrap().len(), 1);

    // Publishing is idempotent: first timestamp is retained.
    let outbox = store.outbox().unwrap();
    let id = outbox[0].message_id.to_string();
    store.mark_published(&id, "2035-01-01T00:00:00Z").unwrap();
    store.mark_published(&id, "2035-01-01T00:00:01Z").unwrap();
    assert_eq!(store.pending_outbox_count().unwrap(), 0);
    let conn = Connection::open(&path).unwrap();
    let (status, published_at): (String, Option<String>) = conn
        .query_row(
            "SELECT status, published_at FROM outbox WHERE message_id = ?1",
            rusqlite::params![id],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .unwrap();
    assert_eq!(status, "published");
    assert_eq!(published_at.as_deref(), Some("2035-01-01T00:00:00Z"));

    // Replaying the command does not duplicate or resurrect the outbox row.
    let replay = store.append(req).unwrap();
    assert!(replay.replay_from_cache);
    assert_eq!(store.outbox().unwrap().len(), 1);
    assert_eq!(store.pending_outbox_count().unwrap(), 0);

    // A second command's outbox row is independent and still pending.
    let e2 = event(
        &stream,
        2,
        "cmd-outbox-2",
        claimed_payload("worker"),
        Some((
            store
                .read_stream(
                    &TenantId::from_verified("research"),
                    &stream,
                    StreamVersion::ZERO,
                    10,
                )
                .unwrap()[0]
                .content
                .event_id
                .clone(),
            store
                .read_stream(
                    &TenantId::from_verified("research"),
                    &stream,
                    StreamVersion::ZERO,
                    10,
                )
                .unwrap()[0]
                .hash,
        )),
    );
    let mut req2 = accepted_request(&stream, "research", "worker", "cmd-outbox-2", 1, vec![e2]);
    req2.outbox = vec![outbox_message(
        "outbox-cmd-outbox-2",
        &stream,
        2,
        serde_json::json!({"k": "v2"}),
    )];
    store.append(req2).unwrap();
    assert_eq!(store.outbox().unwrap().len(), 2);
    assert_eq!(store.pending_outbox_count().unwrap(), 1);
}

#[test]
fn ar_tx_06_audit_chain_is_per_stream_survives_rollback_and_never_restarts() {
    let path = db_path("tx06");
    let store = SqliteEventStore::open(&path).unwrap();
    let a = StreamId::task("tx06-a");
    let b = StreamId::task("tx06-b");

    // Stream A writes two audit records; stream B writes one in between.
    let req_a1 = full_request(&a, "cmd-a1", "audit-a1");
    store.append(req_a1).unwrap();
    let req_b1 = full_request(&b, "cmd-b1", "audit-b1");
    store.append(req_b1).unwrap();
    let ev_a1 = store
        .read_stream(
            &TenantId::from_verified("research"),
            &a,
            StreamVersion::ZERO,
            10,
        )
        .unwrap()[0]
        .clone();
    let ev_a2 = event(
        &a,
        2,
        "cmd-a2",
        claimed_payload("worker"),
        Some((ev_a1.content.event_id.clone(), ev_a1.hash)),
    );
    let mut req_a2 = accepted_request(&a, "research", "worker", "cmd-a2", 1, vec![ev_a2.clone()]);
    req_a2.audit_records = vec![audit_record(
        "audit-a2",
        &a,
        req_a2.decision_hash,
        "2036-01-01T00:00:02Z",
    )];
    store.append(req_a2).unwrap();

    // A failing stream-A request must not consume a sequence number or alter
    // the head of the chain.
    let ev_a3 = event(
        &a,
        3,
        "cmd-a3-bad",
        submitted_payload(),
        Some((ev_a2.content.event_id.clone(), ev_a2.hash)),
    );
    let mut req_bad = accepted_request(&a, "research", "worker", "cmd-a3-bad", 2, vec![ev_a3]);
    req_bad.audit_records = vec![
        audit_record(
            "audit-a3-bad",
            &a,
            req_bad.decision_hash,
            "2036-01-01T00:00:03Z",
        ),
        // Duplicate id with different content inside one request triggers
        // rollback after the first audit row was already staged.
        audit_record(
            "audit-a3-bad",
            &a,
            Hash256::from_bytes([7; 32]),
            "2036-01-01T00:00:04Z",
        ),
    ];
    assert!(matches!(
        store.append(req_bad).unwrap_err(),
        AppendError::Conflict(_)
    ));

    // The next valid stream-A audit continues at sequence 2, chained to the
    // last committed record (no gap, no restart).
    let ev_good = event(
        &a,
        3,
        "cmd-a3",
        submitted_payload(),
        Some((ev_a2.content.event_id.clone(), ev_a2.hash)),
    );
    let mut req_good = accepted_request(&a, "research", "worker", "cmd-a3", 2, vec![ev_good]);
    req_good.audit_records = vec![audit_record(
        "audit-a3",
        &a,
        req_good.decision_hash,
        "2036-01-01T00:00:05Z",
    )];
    store.append(req_good).unwrap();

    let conn = Connection::open(&path).unwrap();
    let rows: Vec<(String, String, i64, String, String)> = conn
        .prepare("SELECT audit_id, stream_id, sequence, record_hash, previous_hash FROM audit_records ORDER BY stream_id, sequence")
        .unwrap()
        .query_map([], |row| {
            Ok((
                row.get(0)?,
                row.get(1)?,
                row.get(2)?,
                row.get(3)?,
                row.get(4)?,
            ))
        })
        .unwrap()
        .map(|r| r.unwrap())
        .collect();
    let a_rows: Vec<_> = rows.iter().filter(|r| r.1 == a.as_str()).collect();
    let b_rows: Vec<_> = rows.iter().filter(|r| r.1 == b.as_str()).collect();
    assert_eq!(a_rows.len(), 3);
    assert_eq!(b_rows.len(), 1);
    assert_eq!(
        a_rows.iter().map(|r| r.2).collect::<Vec<_>>(),
        vec![0, 1, 2]
    );
    assert_eq!(b_rows[0].2, 0);
    assert_eq!(b_rows[0].4, Hash256::ZERO.to_hex());
    assert_eq!(a_rows[0].4, Hash256::ZERO.to_hex());
    assert_eq!(a_rows[1].4, a_rows[0].3);
    assert_eq!(a_rows[2].4, a_rows[1].3);
    assert!(rows.iter().all(|r| r.0 != "audit-a3-bad"));
}

#[test]
fn ar_tx_07_command_receipt_evidence_and_rows_commit_consistently() {
    let path = db_path("tx07");
    let store = SqliteEventStore::open(&path).unwrap();
    let stream = StreamId::task("tx07-consistency");
    let mut req = full_request(&stream, "cmd-consistent", "audit-consistent");
    req.recorded_at = "2037-07-07T07:07:07Z".into();
    let receipt = store.append(req.clone()).unwrap();

    let conn = Connection::open(&path).unwrap();
    let (stream_version, head_hash): (i64, String) = conn
        .query_row(
            "SELECT current_version, head_hash FROM streams WHERE stream_id = ?1",
            rusqlite::params![stream.as_str()],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .unwrap();
    assert_eq!(stream_version, 1);
    assert_eq!(head_hash, receipt.head_hash.to_hex());

    let (cmd_version, cmd_decision, cmd_recorded): (i64, String, String) = conn
        .query_row(
            "SELECT result_version, decision_hash, recorded_at FROM commands WHERE tenant_id = 'research' AND command_id = 'cmd-consistent'",
            [],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
        )
        .unwrap();
    assert_eq!(cmd_version, 1);
    assert_eq!(cmd_decision, receipt.decision_hash.to_hex());
    assert_eq!(cmd_recorded, "2037-07-07T07:07:07Z");

    let (ev_decision, ev_recorded, ev_bytes): (String, String, Vec<u8>) = conn
        .query_row(
            "SELECT decision_hash, recorded_at, evidence_bytes FROM decision_evidence WHERE tenant_id = 'research' AND command_id = 'cmd-consistent'",
            [],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
        )
        .unwrap();
    assert_eq!(ev_decision, receipt.decision_hash.to_hex());
    assert_eq!(ev_recorded, "2037-07-07T07:07:07Z");
    assert!(!ev_bytes.is_empty());

    let event_count: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM events WHERE stream_id = ?1 AND command_id = 'cmd-consistent'",
            rusqlite::params![stream.as_str()],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(event_count, 1);
    let outbox_count: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM outbox WHERE stream_id = ?1",
            rusqlite::params![stream.as_str()],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(outbox_count, 1);
    let audit_count: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM audit_records WHERE stream_id = ?1",
            rusqlite::params![stream.as_str()],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(audit_count, 1);
    let lock_count: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM resource_locks WHERE resource_id = 'res-cmd-consistent'",
            [],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(lock_count, 1);
}
