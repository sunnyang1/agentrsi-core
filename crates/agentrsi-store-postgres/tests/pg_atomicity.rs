//! PostgreSQL atomicity, concurrency and multi-instance durability tests.
//! AR-PG-TX-01 .. AR-PG-TX-04.

mod common;

use agentrsi_store::EventStore;
use agentrsi_store_postgres::PostgresEventStore;
use agentrsi_types::*;
use common::*;
use std::sync::{Arc, Barrier};

fn tenant(id: &str) -> TenantId {
    TenantId::from_verified(id)
}

fn table_counts(client: &mut postgres::Client) -> Vec<(&'static str, i64)> {
    [
        "agentrsi_streams",
        "agentrsi_events",
        "agentrsi_commands",
        "agentrsi_decision_evidence",
        "agentrsi_audit_records",
        "agentrsi_outbox",
        "agentrsi_resource_locks",
    ]
    .into_iter()
    .map(|table| {
        let row = client
            .query_one(&format!("SELECT COUNT(*) FROM {table}"), &[])
            .unwrap();
        (table, row.get::<_, i64>(0))
    })
    .collect()
}

#[test]
fn pg_tx_01_failed_writes_roll_back_every_table() {
    let db = TestDb::new("tx01");
    let store = db.store();
    let mut owner = db.owner_client();
    owner
        .batch_execute(
            "CREATE OR REPLACE FUNCTION agentrsi_test_fail() RETURNS trigger AS $$
             BEGIN
               RAISE EXCEPTION 'injected failure on %', TG_TABLE_NAME;
             END
             $$ LANGUAGE plpgsql;",
        )
        .unwrap();

    for (idx, table) in [
        "agentrsi_streams",
        "agentrsi_events",
        "agentrsi_commands",
        "agentrsi_decision_evidence",
        "agentrsi_audit_records",
        "agentrsi_outbox",
        "agentrsi_resource_locks",
    ]
    .into_iter()
    .enumerate()
    {
        let trigger = format!("fail_{idx}");
        owner
            .batch_execute(&format!(
                "CREATE TRIGGER {trigger} BEFORE INSERT ON {table} FOR EACH ROW EXECUTE FUNCTION agentrsi_test_fail();"
            ))
            .unwrap();

        let stream = StreamId::task(&format!("pg-tx01-{idx}"));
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

        // No trace observable through the store API.
        assert!(store
            .read_stream(&tenant("research"), &stream, StreamVersion::ZERO, 100)
            .unwrap()
            .is_empty());
        assert!(store.head(&tenant("research"), &stream).unwrap().is_none());
        let command_id = CommandId::from_verified(&cmd);
        assert!(store
            .command_record(&tenant("research"), &command_id)
            .unwrap()
            .is_none());
        assert!(store
            .decision_evidence(&tenant("research"), &command_id)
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

        // Nothing leaked through any underlying table either.
        for (table_name, count) in table_counts(&mut owner) {
            assert_eq!(count, 0, "{table} injection leaked into {table_name}");
        }

        owner
            .batch_execute(&format!("DROP TRIGGER {trigger} ON {table};"))
            .unwrap();
    }

    // With no failure injection the same full commit lands atomically.
    let stream = StreamId::task("pg-tx01-ok");
    let req = full_request(&stream, "cmd-ok", "audit-ok");
    let receipt = store.append(req.clone()).unwrap();
    assert_eq!(receipt.version, StreamVersion(1));
    assert!(!receipt.replay_from_cache);
    assert_eq!(
        store
            .read_stream(&tenant("research"), &stream, StreamVersion::ZERO, 100)
            .unwrap()
            .len(),
        1
    );
    assert_eq!(
        store
            .head(&tenant("research"), &stream)
            .unwrap()
            .unwrap()
            .version,
        StreamVersion(1)
    );
    assert_eq!(store.audit_records().unwrap().len(), 1);
    assert_eq!(store.outbox().unwrap().len(), 1);
    assert_eq!(store.pending_outbox_count().unwrap(), 1);
    let resource = store
        .resource_state("res-cmd-ok")
        .unwrap()
        .expect("resource");
    assert_eq!(resource.holder, Some(ActorId::from_verified("planner")));
    let command_id = CommandId::from_verified("cmd-ok");
    assert_eq!(
        store
            .command_record(&tenant("research"), &command_id)
            .unwrap(),
        Some(receipt.clone())
    );
    assert!(store
        .decision_evidence(&tenant("research"), &command_id)
        .unwrap()
        .is_some());
    // Replaying the same request after the successful commit is idempotent.
    let replay = store.append(req).unwrap();
    assert!(replay.replay_from_cache);
    assert_eq!(replay.version, receipt.version);
    for (table_name, count) in table_counts(&mut owner) {
        let expected = match table_name {
            "agentrsi_streams"
            | "agentrsi_events"
            | "agentrsi_commands"
            | "agentrsi_decision_evidence"
            | "agentrsi_audit_records"
            | "agentrsi_outbox"
            | "agentrsi_resource_locks" => 1,
            _ => 0,
        };
        assert_eq!(count, expected, "unexpected row count in {table_name}");
    }
}

#[test]
fn pg_tx_02_multi_instance_concurrent_appenders_serialize_and_replay() {
    let db = TestDb::new("tx02");
    let store_a = Arc::new(db.store());
    let store_b = Arc::new(db.store());

    // Two instances race for version 1 of the same stream with distinct
    // commands: exactly one commit wins, the other sees a version conflict.
    let stream = StreamId::task("pg-tx02-race");
    let barrier = Arc::new(Barrier::new(2));
    let mut handles = Vec::new();
    for (idx, store) in [store_a.clone(), store_b.clone()].into_iter().enumerate() {
        let barrier = Arc::clone(&barrier);
        let stream = stream.clone();
        handles.push(std::thread::spawn(move || {
            let cmd = format!("cmd-race-{idx}");
            let req = accepted_request(
                &stream,
                "research",
                "planner",
                &cmd,
                0,
                vec![event(&stream, 1, &cmd, created_payload("x"), None)],
            );
            barrier.wait();
            (idx, store.append(req))
        }));
    }
    let mut successes = 0;
    let mut conflicts = 0;
    for handle in handles {
        match handle.join().unwrap().1 {
            Ok(receipt) => {
                successes += 1;
                assert_eq!(receipt.version, StreamVersion(1));
                assert!(!receipt.replay_from_cache);
            }
            Err(AppendError::VersionConflict {
                expected: StreamVersion(0),
                actual: StreamVersion(1),
            }) => conflicts += 1,
            other => panic!("unexpected race outcome: {other:?}"),
        }
    }
    assert_eq!((successes, conflicts), (1, 1));
    assert_eq!(
        store_a
            .read_stream(&tenant("research"), &stream, StreamVersion::ZERO, 100)
            .unwrap()
            .len(),
        1
    );
    assert!(store_b
        .head(&tenant("research"), &stream)
        .unwrap()
        .is_some());

    // Identical command delivered concurrently to both instances: one commits,
    // the other replays the stored receipt; no duplicate rows anywhere.
    let dup_stream = StreamId::task("pg-tx02-dup");
    let dup_e1 = event_with_id(
        &dup_stream,
        1,
        "cmd-dup",
        created_payload("x"),
        None,
        "evt-dup-1",
    );
    let dup_req = {
        let mut req = accepted_request(
            &dup_stream,
            "research",
            "planner",
            "cmd-dup",
            0,
            vec![dup_e1.clone()],
        );
        req.audit_records = vec![audit_record(
            "audit-dup",
            &dup_stream,
            req.decision_hash,
            "2033-03-03T03:03:03Z",
        )];
        req.outbox = vec![outbox_message(
            "outbox-dup",
            &dup_stream,
            1,
            serde_json::json!({"k": "v"}),
        )];
        req
    };
    let barrier = Arc::new(Barrier::new(2));
    let mut handles = Vec::new();
    for store in [store_a.clone(), store_b.clone()].into_iter() {
        let barrier = Arc::clone(&barrier);
        let req = dup_req.clone();
        handles.push(std::thread::spawn(move || {
            barrier.wait();
            store.append(req)
        }));
    }
    let mut fresh = 0;
    let mut replayed = 0;
    for handle in handles {
        let receipt = handle
            .join()
            .unwrap()
            .expect("duplicate delivery must commit or replay");
        assert_eq!(receipt.version, StreamVersion(1));
        if receipt.replay_from_cache {
            replayed += 1;
        } else {
            fresh += 1;
        }
    }
    assert_eq!((fresh, replayed), (1, 1));
    assert_eq!(
        store_a
            .audit_records()
            .unwrap()
            .iter()
            .filter(|a| a.audit_id.as_str() == "audit-dup")
            .count(),
        1
    );
    assert_eq!(
        store_b
            .outbox()
            .unwrap()
            .iter()
            .filter(|m| m.message_id.as_str() == "outbox-dup")
            .count(),
        1
    );

    // Sequential chain across instances: each instance sees the other's head.
    let head = store_a
        .head(&tenant("research"), &dup_stream)
        .unwrap()
        .unwrap();
    assert_eq!(head.head_hash, dup_e1.hash);
    let e2 = event_with_id(
        &dup_stream,
        2,
        "cmd-chain-2",
        claimed_payload("agent-a"),
        Some((dup_e1.content.event_id.clone(), head.head_hash)),
        "evt-chain-2",
    );
    let e2_prev = (e2.content.event_id.clone(), e2.hash);
    let r2 = store_b
        .append(accepted_request(
            &dup_stream,
            "research",
            "planner",
            "cmd-chain-2",
            1,
            vec![e2],
        ))
        .unwrap();
    assert_eq!(r2.version, StreamVersion(2));
    let e3 = event_with_id(
        &dup_stream,
        3,
        "cmd-chain-3",
        claimed_payload("agent-b"),
        Some(e2_prev),
        "evt-chain-3",
    );
    let r3 = store_a
        .append(accepted_request(
            &dup_stream,
            "research",
            "planner",
            "cmd-chain-3",
            2,
            vec![e3],
        ))
        .unwrap();
    assert_eq!(r3.version, StreamVersion(3));
    assert_eq!(
        store_b
            .head(&tenant("research"), &dup_stream)
            .unwrap()
            .unwrap()
            .head_hash,
        r3.head_hash
    );
}

#[test]
fn pg_tx_03_rejected_commands_and_audit_chains_are_per_stream_and_rollback_safe() {
    let db = TestDb::new("tx03");
    let store = db.store();
    let mut owner = db.owner_client();
    let research = tenant("research");

    // Rejected commands on a missing stream succeed as receipts without
    // creating a stream row, head, events or outbox rows.
    let stream_a = StreamId::task("pg-tx03-a");
    let stream_b = StreamId::task("pg-tx03-b");
    for (stream, audit) in [(&stream_a, "audit-a"), (&stream_b, "audit-b")] {
        let mut req = rejected_request(
            stream,
            "research",
            "worker",
            &format!("cmd-reject-{audit}"),
            0,
        );
        req.audit_records = vec![audit_record(
            audit,
            stream,
            req.decision_hash,
            "2033-03-03T03:03:03Z",
        )];
        let receipt = store.append(req).unwrap();
        assert_eq!(receipt.outcome, CommandOutcome::Rejected);
        assert_eq!(receipt.version, StreamVersion(0));
        assert!(store.head(&research, stream).unwrap().is_none());
        assert!(store
            .read_stream(&research, stream, StreamVersion::ZERO, 100)
            .unwrap()
            .is_empty());
    }
    // Both streams start their audit sequence at 0 independently.
    let seqs: Vec<(String, i64, String)> = owner
        .query(
            "SELECT stream_id, sequence, previous_hash FROM agentrsi_audit_records ORDER BY ord",
            &[],
        )
        .unwrap()
        .into_iter()
        .map(|row| (row.get(0), row.get(1), row.get(2)))
        .collect();
    assert_eq!(
        seqs,
        vec![
            (stream_a.as_str().to_string(), 0, Hash256::ZERO.to_hex()),
            (stream_b.as_str().to_string(), 0, Hash256::ZERO.to_hex()),
        ]
    );

    // A failed commit must not consume an audit sequence number or break the
    // chain: inject a failure on outbox insert, then succeed.
    let stream = StreamId::task("pg-tx03-chain");
    let genesis_e = event_with_id(
        &stream,
        1,
        "cmd-genesis",
        created_payload("x"),
        None,
        "evt-chain-genesis",
    );
    let genesis_prev = (genesis_e.content.event_id.clone(), genesis_e.hash);
    let genesis = accepted_request(
        &stream,
        "research",
        "planner",
        "cmd-genesis",
        0,
        vec![genesis_e],
    );
    store.append(genesis).unwrap();
    let a0_e = event_with_id(
        &stream,
        2,
        "cmd-a0",
        claimed_payload("a"),
        Some(genesis_prev),
        "evt-chain-a0",
    );
    let a0_prev = (a0_e.content.event_id.clone(), a0_e.hash);
    let mut a0 = accepted_request(&stream, "research", "planner", "cmd-a0", 1, vec![a0_e]);
    a0.audit_records = vec![audit_record(
        "audit-chain-0",
        &stream,
        a0.decision_hash,
        "2033-03-03T03:03:03Z",
    )];
    store.append(a0).unwrap();

    owner
        .batch_execute(
            "CREATE OR REPLACE FUNCTION agentrsi_test_fail() RETURNS trigger AS $$
             BEGIN RAISE EXCEPTION 'injected outbox failure'; END $$ LANGUAGE plpgsql;
             CREATE TRIGGER fail_outbox BEFORE INSERT ON agentrsi_outbox FOR EACH ROW EXECUTE FUNCTION agentrsi_test_fail();",
        )
        .unwrap();
    let head_v2 = store.head(&research, &stream).unwrap().unwrap();
    assert_eq!(head_v2.version, StreamVersion(2));
    let mut failed = accepted_request(
        &stream,
        "research",
        "planner",
        "cmd-fail",
        2,
        vec![event_with_id(
            &stream,
            3,
            "cmd-fail",
            claimed_payload("b"),
            Some(a0_prev.clone()),
            "evt-chain-fail",
        )],
    );
    failed.audit_records = vec![audit_record(
        "audit-chain-failed",
        &stream,
        failed.decision_hash,
        "2033-03-03T03:03:04Z",
    )];
    failed.outbox = vec![outbox_message(
        "outbox-fail",
        &stream,
        3,
        serde_json::json!({"k": "v"}),
    )];
    assert!(matches!(
        store.append(failed),
        Err(AppendError::StorageUnavailable)
    ));
    owner
        .batch_execute("DROP TRIGGER fail_outbox ON agentrsi_outbox;")
        .unwrap();
    // The failed attempt left no audit row, event or head change.
    let failed_audits: i64 = owner
        .query_one(
            "SELECT COUNT(*) FROM agentrsi_audit_records WHERE audit_id = 'audit-chain-failed'",
            &[],
        )
        .unwrap()
        .get(0);
    assert_eq!(failed_audits, 0);
    assert_eq!(
        store.head(&research, &stream).unwrap().unwrap().version,
        StreamVersion(2)
    );

    // The next commit continues the chain at sequence 1 with the previous
    // record's hash — the rollback never restarted or skipped the sequence.
    let mut next = accepted_request(
        &stream,
        "research",
        "planner",
        "cmd-next",
        2,
        vec![event_with_id(
            &stream,
            3,
            "cmd-next",
            claimed_payload("c"),
            Some(a0_prev.clone()),
            "evt-chain-next",
        )],
    );
    next.audit_records = vec![audit_record(
        "audit-chain-1",
        &stream,
        next.decision_hash,
        "2033-03-03T03:03:05Z",
    )];
    store.append(next).unwrap();
    let chain: Vec<(String, i64, String)> = owner
        .query(
            "SELECT audit_id, sequence, previous_hash FROM agentrsi_audit_records WHERE stream_id = $1 ORDER BY sequence",
            &[&stream.as_str()],
        )
        .unwrap()
        .into_iter()
        .map(|row| (row.get(0), row.get(1), row.get(2)))
        .collect();
    assert_eq!(chain.len(), 2);
    assert_eq!(chain[0].0, "audit-chain-0");
    assert_eq!(chain[0].1, 0);
    assert_eq!(chain[0].2, Hash256::ZERO.to_hex());
    assert_eq!(chain[1].0, "audit-chain-1");
    assert_eq!(chain[1].1, 1);
    let first_record_hash: String = owner
        .query_one(
            "SELECT record_hash FROM agentrsi_audit_records WHERE audit_id = 'audit-chain-0'",
            &[],
        )
        .unwrap()
        .get(0);
    assert_eq!(chain[1].2, first_record_hash);
}

#[test]
fn pg_tx_04_reconnect_and_new_instance_observe_durable_state() {
    let db = TestDb::new("tx04");
    let stream = StreamId::task("pg-tx04");
    let research = tenant("research");

    {
        let store = db.store();
        let req = full_request(&stream, "cmd-durable", "audit-durable");
        let receipt = store.append(req).unwrap();
        assert_eq!(receipt.version, StreamVersion(1));
        store
            .save_snapshot(
                &research,
                &stream,
                StreamVersion(1),
                1,
                b"state",
                Hash256::from_bytes([4; 32]),
                receipt.head_hash,
                "v1",
            )
            .unwrap();
    }
    // The first instance is gone; a fresh connection sees the committed state.
    let second: PostgresEventStore = db.store();
    let command_id = CommandId::from_verified("cmd-durable");
    let receipt = second
        .command_record(&research, &command_id)
        .unwrap()
        .expect("receipt after reconnect");
    assert_eq!(receipt.outcome, CommandOutcome::Accepted);
    assert_eq!(receipt.version, StreamVersion(1));
    assert!(!receipt.replay_from_cache);
    let events = second
        .read_stream(&research, &stream, StreamVersion::ZERO, 100)
        .unwrap();
    assert_eq!(events.len(), 1);
    assert_eq!(
        second.head(&research, &stream).unwrap().unwrap().head_hash,
        events[0].hash
    );
    assert!(second
        .decision_evidence(&research, &command_id)
        .unwrap()
        .is_some());
    assert_eq!(second.audit_records().unwrap().len(), 1);
    assert_eq!(second.outbox().unwrap().len(), 1);
    assert_eq!(second.pending_outbox_count().unwrap(), 1);
    assert_eq!(
        second
            .resource_state("res-cmd-durable")
            .unwrap()
            .unwrap()
            .version,
        StreamVersion(1)
    );
    let snapshot = second
        .load_snapshot(&research, &stream)
        .unwrap()
        .expect("snapshot after reconnect");
    assert_eq!(snapshot.0, StreamVersion(1));
    assert_eq!(snapshot.1, b"state");
    assert_eq!(snapshot.2, Hash256::from_bytes([4; 32]));
    assert_eq!(snapshot.3, events[0].hash);
    assert!(second
        .load_snapshot(&tenant("other-tenant"), &stream)
        .unwrap()
        .is_none());

    // Publish once; a third connection sees the durable lifecycle state.
    second
        .mark_published("outbox-audit-durable", "2033-03-03T04:00:00Z")
        .unwrap();
    second
        .mark_published("outbox-audit-durable", "2033-03-03T05:00:00Z")
        .unwrap();
    let third = db.store();
    assert_eq!(third.pending_outbox_count().unwrap(), 0);
    // Replaying the original request on the third instance replays the stored
    // receipt and never re-enqueues the published outbox message.
    let replay = third
        .append(full_request(&stream, "cmd-durable", "audit-durable"))
        .unwrap();
    assert!(replay.replay_from_cache);
    assert_eq!(third.outbox().unwrap().len(), 1);
    assert_eq!(third.audit_records().unwrap().len(), 1);
    assert_eq!(third.pending_outbox_count().unwrap(), 0);
}
