//! PostgreSQL schema-version and read-fault semantics tests (ADR-014 §4).
//! AR-PG-FAULT-01 .. AR-PG-FAULT-03.

mod common;

use agentrsi_store::EventStore;
use agentrsi_store_postgres::{
    install_schema, PostgresEventStore, PostgresStoreError, SCHEMA_VERSION,
};
use agentrsi_types::*;
use common::*;
use postgres::{Client, NoTls};

fn tenant(id: &str) -> TenantId {
    TenantId::from_verified(id)
}

#[test]
fn pg_fault_01_connect_requires_installed_schema_and_refuses_unknown_version() {
    // A database without the schema is refused at connect (no implicit migrate).
    let bare = TestDb::bare("f01");
    let err = PostgresEventStore::connect(&bare.url)
        .err()
        .expect("must refuse");
    assert!(
        matches!(err, PostgresStoreError::Schema(_)),
        "unexpected error: {err:?}"
    );

    // install_schema is idempotent and data survives a re-install.
    let db = TestDb::new("f01b");
    let store = db.store();
    store
        .append(full_request(
            &StreamId::task("pg-f01"),
            "cmd-f01",
            "audit-f01",
        ))
        .unwrap();
    let mut owner = db.owner_client();
    install_schema(&mut owner).expect("re-install");
    let reopened = db.store();
    assert_eq!(
        reopened
            .read_stream(
                &tenant("research"),
                &StreamId::task("pg-f01"),
                StreamVersion::ZERO,
                100
            )
            .unwrap()
            .len(),
        1
    );
    assert_eq!(reopened.audit_records().unwrap().len(), 1);

    // Unknown schema versions are refused by connect and by install_schema.
    owner
        .execute("UPDATE agentrsi_schema SET version = 99 WHERE id = 1", &[])
        .unwrap();
    let err = PostgresEventStore::connect(&db.url)
        .err()
        .expect("must refuse");
    match err {
        PostgresStoreError::Schema(msg) => assert!(msg.contains("99"), "{msg}"),
        other => panic!("unexpected error: {other:?}"),
    }
    match install_schema(&mut owner) {
        Err(PostgresStoreError::Schema(msg)) => assert!(msg.contains("99"), "{msg}"),
        other => panic!("install_schema must refuse unknown version: {other:?}"),
    }
    // A missing version row is also refused.
    owner
        .execute("DELETE FROM agentrsi_schema WHERE id = 1", &[])
        .unwrap();
    assert!(matches!(
        PostgresEventStore::connect(&db.url),
        Err(PostgresStoreError::Schema(_))
    ));
    // Restoring the expected version makes the store usable again.
    owner
        .execute(
            "INSERT INTO agentrsi_schema (id, version) VALUES (1, $1)",
            &[&SCHEMA_VERSION],
        )
        .unwrap();
    assert!(PostgresEventStore::connect(&db.url).is_ok());
}

#[test]
fn pg_fault_02_corrupt_rows_are_errors_not_empty_or_none() {
    let db = TestDb::new("f02");
    let store = db.store();
    let stream = StreamId::task("pg-fault-02");
    store
        .append(full_request(&stream, "cmd-f02", "audit-f02"))
        .unwrap();
    store
        .save_snapshot(
            &tenant("research"),
            &stream,
            StreamVersion(1),
            1,
            b"state",
            Hash256::from_bytes([4; 32]),
            Hash256::from_bytes([5; 32]),
            "v1",
        )
        .unwrap();
    let mut owner = db.owner_client();

    // Corrupt the persisted audit record bytes.
    owner
        .execute(
            "UPDATE agentrsi_audit_records SET record_bytes = $1 WHERE audit_id = 'audit-f02'",
            &[&b"not-json".to_vec()],
        )
        .unwrap();
    assert!(matches!(store.audit_records(), Err(AppendError::Other(_))));
    assert!(matches!(
        store.audit_records_for(&tenant("research")),
        Err(AppendError::Other(_))
    ));

    // Corrupt the persisted outbox payload bytes.
    owner
        .execute(
            "UPDATE agentrsi_outbox SET payload_bytes = $1 WHERE message_id = 'outbox-audit-f02'",
            &[&b"not-json".to_vec()],
        )
        .unwrap();
    assert!(matches!(store.outbox(), Err(AppendError::Other(_))));

    // Corrupt the persisted event envelope bytes: read is an explicit error.
    owner
        .execute(
            "UPDATE agentrsi_events SET envelope_bytes = $1 WHERE stream_id = $2",
            &[&b"not-json".to_vec(), &stream.as_str()],
        )
        .unwrap();
    assert!(matches!(
        store.read_stream(&tenant("research"), &stream, StreamVersion::ZERO, 100),
        Err(AppendError::InvalidChain)
    ));

    // Corrupt stored hashes: snapshot hash and stream head hash.
    owner
        .execute(
            "UPDATE agentrsi_snapshots SET state_hash = 'zz' WHERE stream_id = $1",
            &[&stream.as_str()],
        )
        .unwrap();
    assert!(matches!(
        store.load_snapshot(&tenant("research"), &stream),
        Err(PostgresStoreError::Corrupt(_))
    ));
    owner
        .execute(
            "UPDATE agentrsi_streams SET head_hash = 'not-hex' WHERE stream_id = $1",
            &[&stream.as_str()],
        )
        .unwrap();
    assert!(matches!(
        store.head(&tenant("research"), &stream),
        Err(AppendError::InvalidChain)
    ));
    // The command receipt row is untouched by those corruptions.
    assert!(store
        .command_record(&tenant("research"), &CommandId::from_verified("cmd-f02"))
        .unwrap()
        .is_some());
}

#[test]
fn pg_fault_03_missing_tables_never_masquerade_as_empty_or_none() {
    let db = TestDb::new("f03");
    let store = db.store();
    let stream = StreamId::task("pg-fault-03");
    store
        .append(full_request(&stream, "cmd-f03", "audit-f03"))
        .unwrap();
    let research = tenant("research");
    let command_id = CommandId::from_verified("cmd-f03");
    let mut owner = db.owner_client();

    for (table, probe) in [
        ("agentrsi_outbox", 0usize),
        ("agentrsi_audit_records", 1),
        ("agentrsi_events", 2),
        ("agentrsi_streams", 3),
        ("agentrsi_commands", 4),
        ("agentrsi_decision_evidence", 5),
        ("agentrsi_resource_locks", 6),
    ] {
        owner.batch_execute(&format!("DROP TABLE {table}")).unwrap();
        let result: Result<(), AppendError> = match probe {
            0 => store.outbox().map(|_| ()),
            1 => store.audit_records().map(|_| ()),
            2 => store
                .read_stream(&research, &stream, StreamVersion::ZERO, 100)
                .map(|_| ()),
            3 => store.head(&research, &stream).map(|_| ()),
            4 => store.command_record(&research, &command_id).map(|_| ()),
            5 => store.decision_evidence(&research, &command_id).map(|_| ()),
            _ => store.resource_states().map(|_| ()),
        };
        assert!(
            matches!(result, Err(AppendError::StorageUnavailable)),
            "{table}: expected StorageUnavailable, got {result:?}"
        );
    }

    // A fresh connection still opens (schema metadata exists) but appends fail
    // with StorageUnavailable rather than pretending success.
    let fresh = PostgresEventStore::connect(&db.url).unwrap();
    assert!(matches!(
        fresh.append(full_request(
            &StreamId::task("pg-fault-03-next"),
            "cmd-f03-next",
            "audit-f03-next"
        )),
        Err(AppendError::StorageUnavailable)
    ));
    // Silence unused import warning if Client is only needed indirectly.
    let _ = Client::connect(&db.url, NoTls);
}
