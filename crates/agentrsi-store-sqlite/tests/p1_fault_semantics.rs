//! P1.2 storage read fault semantics (SQLite):
//! a poisoned/corrupt/unavailable read must be an explicit `Err`, never an
//! empty `Ok(vec![])` / `Ok(None)` masquerading as "no records".

mod common;

use std::path::PathBuf;

use agentrsi_store::EventStore;
use agentrsi_store_sqlite::SqliteEventStore;
use agentrsi_types::*;
use common::*;

fn temp_path(tag: &str) -> PathBuf {
    let mut path = std::env::temp_dir();
    path.push(format!(
        "agentrsi-fault-{tag}-{}-{}.sqlite",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    path
}

fn seeded(tag: &str) -> (PathBuf, SqliteEventStore, StreamId) {
    let path = temp_path(tag);
    let store = SqliteEventStore::open(&path).unwrap();
    let stream = StreamId::task("fault-stream");
    let event = event(
        &stream,
        1,
        "cmd-fault",
        created_payload("fault semantics"),
        None,
    );
    let mut req = accepted_request(&stream, "research", "planner", "cmd-fault", 0, vec![event]);
    req.audit_records = vec![audit_record(
        "audit-fault",
        &stream,
        Hash256::from_bytes([1; 32]),
        "2026-01-01T00:00:00Z",
    )];
    req.outbox = vec![outbox_message(
        "research:outbox-fault",
        &stream,
        1,
        serde_json::json!({"kind": "fault"}),
    )];
    store.append(req).unwrap();
    // Healthy reads succeed before corruption.
    assert_eq!(store.audit_records().unwrap().len(), 1);
    assert_eq!(store.outbox().unwrap().len(), 1);
    assert!(store
        .command_record(
            &TenantId::from_verified("research"),
            &CommandId::from_verified("cmd-fault")
        )
        .unwrap()
        .is_some());
    (path, store, stream)
}

fn raw(path: &std::path::Path, sql: &str) {
    let conn = rusqlite::Connection::open(path).unwrap();
    conn.execute_batch(sql).unwrap();
}

#[test]
fn ar_fault_01_corrupt_audit_or_outbox_rows_are_errors_not_empty() {
    let (path, store, _stream) = seeded("corrupt-audit");
    raw(&path, "UPDATE audit_records SET record_bytes = X'C3'");
    let err = store
        .audit_records()
        .expect_err("corrupt audit row must fail the read");
    assert!(matches!(err, AppendError::Other(_)), "{err:?}");
    // Other reads are unaffected; outbox still healthy.
    assert_eq!(store.outbox().unwrap().len(), 1);
    drop(store);
    let _ = std::fs::remove_file(&path);

    let (path, store, _stream) = seeded("corrupt-outbox");
    raw(&path, "UPDATE outbox SET payload_bytes = X'C3'");
    let err = store
        .outbox()
        .expect_err("corrupt outbox row must fail the read");
    assert!(matches!(err, AppendError::Other(_)), "{err:?}");
    assert_eq!(store.audit_records().unwrap().len(), 1);
    drop(store);
    let _ = std::fs::remove_file(&path);
}

#[test]
fn ar_fault_02_missing_tables_never_masquerade_as_none_or_empty() {
    let tenant = TenantId::from_verified("research");
    let command = CommandId::from_verified("cmd-fault");

    let (path, store, _stream) = seeded("drop-commands");
    raw(&path, "DROP TABLE commands");
    let err = store
        .command_record(&tenant, &command)
        .expect_err("dropped commands table must error, not Ok(None)");
    assert!(matches!(
        err,
        AppendError::StorageUnavailable | AppendError::Other(_)
    ));
    drop(store);
    let _ = std::fs::remove_file(&path);

    let (path, store, _stream) = seeded("drop-evidence");
    raw(&path, "DROP TABLE decision_evidence");
    let err = store
        .decision_evidence(&tenant, &command)
        .expect_err("dropped evidence table must error, not Ok(None)");
    assert!(matches!(
        err,
        AppendError::StorageUnavailable | AppendError::Other(_)
    ));
    drop(store);
    let _ = std::fs::remove_file(&path);

    let (path, store, _stream) = seeded("drop-audit");
    raw(&path, "DROP TABLE audit_records");
    assert!(matches!(
        store
            .audit_records()
            .expect_err("dropped audit table must error, not empty list"),
        AppendError::StorageUnavailable | AppendError::Other(_)
    ));
    drop(store);
    let _ = std::fs::remove_file(&path);

    let (path, store, _stream) = seeded("drop-outbox");
    raw(&path, "DROP TABLE outbox");
    assert!(store.outbox().is_err(), "dropped outbox table must error");
    drop(store);
    let _ = std::fs::remove_file(&path);
}
