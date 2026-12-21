//! SQLite -> PostgreSQL replay migration: exact row copy, verification,
//! idempotent re-run, non-empty target refusal and transaction rollback.

mod common;

use std::path::{Path, PathBuf};

use agentrsi_store::{migration_digest, EventStore};
use agentrsi_store_sqlite::SqliteEventStore;
use agentrsi_types::*;
use common::*;

fn sqlite_path(tag: &str) -> PathBuf {
    let mut path = std::env::temp_dir();
    path.push(format!(
        "agentrsi-migration-{tag}-{}-{}.sqlite",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    path
}

fn populated_sqlite_source(path: &Path) -> (SqliteEventStore, StreamId) {
    let source = SqliteEventStore::open(path).unwrap();
    let stream = StreamId::task("migration-source");
    let request = full_request(&stream, "mig-cmd", "mig-audit");
    source.append(request).unwrap();
    let tenant = TenantId::from_verified("research");
    let head = source.head(&tenant, &stream).unwrap().unwrap();
    source
        .save_snapshot(
            &tenant,
            &stream,
            StreamVersion(1),
            1,
            b"{\"state\":1}",
            Hash256::from_bytes([6; 32]),
            head.head_hash,
            "v1",
        )
        .unwrap();
    (source, stream)
}

#[test]
fn pg_mig_01_sqlite_to_postgres_roundtrip_atomic_and_idempotent() {
    let path = sqlite_path("roundtrip");
    let (source, stream) = populated_sqlite_source(&path);
    let data = source.export_migration().unwrap();
    assert_eq!(data.streams.len(), 1);
    assert_eq!(data.events.len(), 1);
    assert_eq!(data.commands.len(), 1);
    assert_eq!(data.decision_evidence.len(), 1);
    assert_eq!(data.audit_records.len(), 1);
    assert_eq!(data.outbox.len(), 1);
    assert_eq!(data.resource_locks.len(), 1);
    assert_eq!(data.snapshots.len(), 1);
    assert_eq!(data.policy_revisions.len(), 0);
    assert!(migration_digest(&data).is_ok());

    let dst_db = TestDb::new("migration_dst");
    let dst = dst_db.store();
    assert_eq!(
        dst.export_migration().unwrap(),
        StoreMigrationData::default()
    );
    let report = dst.import_migration(&data).unwrap();
    assert_eq!(report.status, "migrated");
    assert_eq!(report.source_digest, report.target_digest);
    assert_eq!(
        report.source_digest,
        migration_digest(&data).unwrap().to_hex()
    );
    assert_eq!(report.streams, 1);
    assert_eq!(report.events, 1);
    assert_eq!(report.commands, 1);
    assert_eq!(report.audit_records, 1);
    assert_eq!(report.outbox, 1);
    assert_eq!(report.snapshots, 1);
    assert_eq!(dst.export_migration().unwrap(), data);

    // Re-running the same migration is an idempotent no-op.
    let again = dst.import_migration(&data).unwrap();
    assert_eq!(again.status, "already_migrated");
    assert_eq!(again.source_digest, again.target_digest);

    // The migrated data is visible through the normal store API.
    let tenant = TenantId::from_verified("research");
    let events = dst
        .read_stream(&tenant, &stream, StreamVersion::ZERO, 10)
        .unwrap();
    assert_eq!(events.len(), 1);
    assert_eq!(events[0].hash.to_hex(), data.streams[0].head_hash);
    assert_eq!(
        dst.head(&tenant, &stream).unwrap().unwrap().version,
        StreamVersion(1)
    );
    assert!(dst
        .command_record(&tenant, &CommandId::from_verified("mig-cmd"))
        .unwrap()
        .is_some());
    assert_eq!(dst.outbox_for(&tenant).unwrap().len(), 1);
    assert!(dst.resource_state("res-mig-cmd").unwrap().is_some());
    assert!(dst.load_snapshot(&tenant, &stream).unwrap().is_some());

    // A non-empty, different target is never merged or overwritten.
    let other_db = TestDb::new("migration_other");
    let other = other_db.store();
    other
        .append(full_request(
            &StreamId::task("other-source"),
            "other-cmd",
            "other-audit",
        ))
        .unwrap();
    let before = other.export_migration().unwrap();
    let error = other.import_migration(&data).unwrap_err();
    assert!(matches!(error, AppendError::Conflict(_)), "{error:?}");
    assert_eq!(other.export_migration().unwrap(), before);

    // A mid-import constraint failure rolls back every earlier insert.
    let rollback_db = TestDb::new("migration_rollback");
    let rollback = rollback_db.store();
    let mut corrupt = data.clone();
    corrupt.events.push(corrupt.events[0].clone());
    assert!(rollback.import_migration(&corrupt).is_err());
    assert_eq!(
        rollback.export_migration().unwrap(),
        StoreMigrationData::default(),
        "transaction must roll back streams/events/commands after failure"
    );

    drop(rollback);
    drop(rollback_db);
    drop(other);
    drop(other_db);
    drop(dst);
    drop(dst_db);
    let _ = std::fs::remove_file(&path);
}
